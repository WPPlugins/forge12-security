<?php
/**
 * @package Forge12Security
 * @since   3.5.7
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Forge12_Security;

/**
 * The addresses whose forwarding headers this site believes.
 *
 * Not to be confused with {@see TrustedIPs}, which lists addresses exempt from
 * filtering. This one answers a different question: when a request arrives
 * carrying `X-Forwarded-For`, was it put there by something entitled to speak
 * for the visitor, or by the visitor?
 *
 * Until 3.5.7 nothing asked. `get_client_ip()` read the forwarding headers
 * *before* REMOTE_ADDR and took the leftmost entry of the list — the one the
 * client writes. It needed no proxy and no misconfiguration: one header was
 * enough to be whoever you liked, and every measure keyed on address followed
 * along, rate limit, login lockout and block list alike.
 *
 * The preset is why this can ship without breaking sites. A site behind
 * Cloudflare connects from a *public* Cloudflare address, so "believe nobody"
 * would collapse every visitor onto that one address and the rate limiter
 * would close the shop. Cloudflare's published ranges are therefore trusted out
 * of the box, and anything else the operator adds by hand.
 *
 * @since 3.5.7
 */
final class TrustedProxies
{
    /** Setting holding the operator's own proxy addresses, one per line. */
    public const OPTION = 'firewall_trusted_proxies';

    /** @var array<int, string>|null Memoized list for the current request. */
    private static ?array $ranges = null;

    /** @var array<int, string>|null Memoized Cloudflare ranges for the current request. */
    private static ?array $cloudflare = null;

    /**
     * Every trusted range: the shipped preset plus whatever the operator added.
     *
     * @return array<int, string> CIDR blocks and bare addresses.
     * @since  3.5.7
     */
    public static function ranges(): array
    {
        if (null !== self::$ranges) {
            return self::$ranges;
        }

        $ranges = self::preset();

        foreach (self::configured() as $entry) {
            $ranges[] = $entry;
        }

        /**
         * Filters the addresses whose forwarding headers are believed.
         *
         * The extension point a hosting company needs: its load balancer sits
         * in front of every site it runs, and asking each customer to type the
         * range in is not a plan.
         *
         * @param array<int, string> $ranges CIDR blocks and bare addresses.
         * @since 3.5.7
         */
        $ranges = (array) apply_filters('forge12_security/firewall/trusted_proxies', $ranges);

        // An entry that is neither an address nor a well-formed block is
        // skipped. It must never widen into "everybody": a forwarding header
        // believed from anywhere is an address anybody can choose.
        $ranges = array_filter(array_map('trim', array_map('strval', $ranges)), [self::class, 'is_valid_entry']);

        self::$ranges = array_values(array_unique($ranges));

        return self::$ranges;
    }

    /**
     * Whether a line of an address list is an address or a well-formed block.
     *
     * @param string $entry One line, trimmed.
     * @return bool
     * @since  3.11.5
     */
    public static function is_valid_entry(string $entry): bool
    {
        if (false !== strpos($entry, '/')) {
            return BotVerification::is_valid_cidr($entry);
        }

        return (bool) filter_var($entry, FILTER_VALIDATE_IP);
    }

    /**
     * The ranges the operator typed in, one per line.
     *
     * Split on any whitespace as well as on line breaks and commas: the
     * settings endpoint stores this field through sanitize_text_field(), which
     * joins the lines with a single space, and a list of two proxies then
     * became one entry that matched nothing.
     *
     * @return array<int, string>
     * @since  3.5.7
     */
    private static function configured(): array
    {
        $settings = Forge12_Security::getInstance()->get_settings();
        $raw      = (string) ($settings[self::OPTION] ?? '');

        if ('' === trim($raw)) {
            return [];
        }

        // A comment runs to the end of its line, so it is removed before the
        // lines are split further.
        $raw   = (string) preg_replace('/#[^\r\n]*/', '', $raw);
        $lines = preg_split('/[\s,]+/', $raw) ?: [];

        return array_values(array_filter(array_map('trim', $lines), static function (string $line): bool {
            return '' !== $line;
        }));
    }

    /**
     * Cloudflare's published ranges, from the list shipped in data/.
     *
     * A missing file is not fatal: the list is then whatever the operator
     * configured, which is the honest answer rather than a guess.
     *
     * @return array<int, string>
     * @since  3.5.7
     */
    private static function preset(): array
    {
        if (null !== self::$cloudflare) {
            return self::$cloudflare;
        }

        $file = F12_SECURITY_DIR . 'data/cloudflare-ip-ranges.php';
        $data = file_exists($file) ? require $file : [];
        $out  = [];

        foreach (['v4', 'v6'] as $family) {
            foreach ((array) ($data[$family] ?? []) as $prefix) {
                if (is_string($prefix) && BotVerification::is_valid_cidr($prefix)) {
                    $out[] = $prefix;
                }
            }
        }

        self::$cloudflare = $out;

        return $out;
    }

    /**
     * Whether the connection comes from Cloudflare's edge.
     *
     * Asked separately from {@see self::contains()}, because only Cloudflare
     * writes CF-Connecting-IP. A proxy on this host or one the operator entered
     * forwards whatever the client put there, and believing the header from
     * them let any visitor choose his address. Deliberately not open to the
     * filter: a hosting company's balancer is a proxy, not Cloudflare.
     *
     * @param string $ip The connection address.
     * @return bool
     * @since  3.11.5
     */
    public static function is_cloudflare(string $ip): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        foreach (self::preset() as $cidr) {
            if (BotVerification::ip_in_cidr($ip, $cidr)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether the connection comes from a proxy somebody entered.
     *
     * The operator's own list or an add-on through the filter, not the
     * Cloudflare preset and not merely a private address. Only such a proxy is
     * believed when it names the visitor in X-Real-IP: that header has no list
     * to read from the right, so it is exactly what the client sent unless the
     * proxy in front overwrites it, and only somebody who entered the proxy
     * can know that it does.
     *
     * @param string $ip The connection address.
     * @return bool
     * @since  3.11.5
     */
    public static function is_entered(string $ip): bool
    {
        return self::contains($ip) && !self::is_cloudflare($ip);
    }

    /**
     * Whether an address belongs to something allowed to speak for a visitor.
     *
     * @param string $ip The address to test.
     * @return bool
     * @since  3.5.7
     */
    public static function contains(string $ip): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        foreach (self::ranges() as $entry) {
            if (false !== strpos($entry, '/')) {
                if (BotVerification::ip_in_cidr($ip, $entry)) {
                    return true;
                }
                continue;
            }

            if (0 === strcasecmp($entry, $ip)) {
                return true;
            }
        }

        return false;
    }

    /**
     * An address that reaches this site from outside any network of ours.
     *
     * A private or reserved address on the connection means something in front
     * is terminating the request — a proxy on the same host or in the same
     * network — and its forwarding header is the only way to the visitor.
     *
     * @param string $ip The address to test.
     * @return bool True when the address is publicly routable.
     * @since  3.5.7
     */
    public static function is_public(string $ip): bool
    {
        return (bool) filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        );
    }

    /**
     * Drop the memoized list. For tests and for settings changes.
     *
     * @return void
     * @since  3.5.7
     */
    public static function flush(): void
    {
        self::$ranges = null;
        self::$cloudflare = null;
        self::$ignored = null;
    }

    /** Option holding addresses whose forwarding headers were discarded. */
    public const OPTION_IGNORED = 'f12sec_ignored_forwarders';

    /** How many distinct addresses are remembered. */
    private const MAX_IGNORED = 10;

    /** @var array<string, array<string, mixed>>|null Memoized observations. */
    private static ?array $ignored = null;

    /**
     * Whether this request came through a proxy that nobody entered: a forwarding header is there, but its
     * sender is a public address that is neither Cloudflare nor on the operator's list.
     *
     * Then the address the plugin sees is the proxy's, not the visitor's. Everything keyed on it (a rate limit
     * counts the proxy as one visitor) is merely coarse. A hash that is shared with other sites is worse than
     * coarse: every visitor would carry the proxy's network segment, so a report would accuse all of them, and a
     * list entry for that segment would challenge all of them. Such a request is therefore left out of the
     * network, in both directions.
     *
     * @return bool
     * @since  3.9.11
     */
    public static function forwarding_unresolved(): bool
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- presence check only; the value is never read here.
        $has_header = !empty($_SERVER['HTTP_X_FORWARDED_FOR']) || !empty($_SERVER['HTTP_CF_CONNECTING_IP']) || !empty($_SERVER['HTTP_X_REAL_IP']);

        if (!$has_header) {
            return false;
        }

        $remote = isset($_SERVER['REMOTE_ADDR']) ? trim(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR']))) : '';

        return self::is_public($remote) && !self::contains($remote);
    }

    /**
     * Note that a forwarding header arrived from an address nobody vouched for.
     *
     * This is the whole early-warning half of the proxy work. Since 3.5.7 such
     * a header is discarded and the connection decides, which is correct — and
     * silent. A site behind a CDN nobody entered sees every visitor collapse
     * onto one address, and the first anybody hears of it is the rate limiter
     * closing the shop. Recording who is sending those headers turns that into
     * something the operator can read *before* it bites.
     *
     * Deliberately not called from get_client_ip(): that runs at
     * plugins_loaded:2 on every request, and putting a write path there is how
     * a hot code path acquires a database round trip. This is called on `init`
     * instead, from the same superglobals.
     *
     * @return void
     * @since  3.5.9
     */
    public static function note_ignored_forwarder(): void
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- presence check only; the value is never read here.
        $has_header = !empty($_SERVER['HTTP_X_FORWARDED_FOR'])
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- see above.
            || !empty($_SERVER['HTTP_CF_CONNECTING_IP'])
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- see above.
            || !empty($_SERVER['HTTP_X_REAL_IP']);

        if (!$has_header) {
            return;
        }

        $remote = isset($_SERVER['REMOTE_ADDR'])
            ? trim(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])))
            : '';

        // A public, untrusted peer is news. A private one is a proxy on this
        // host, and its X-Forwarded-For is believed already. Its X-Real-IP and
        // CF-Connecting-IP are not (since 3.11.5): a proxy that sends only one
        // of those therefore collapses every visitor onto its own address, and
        // that has to be visible where the proxy can be entered.
        if (self::contains($remote) || !filter_var($remote, FILTER_VALIDATE_IP)) {
            return;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- presence check only; the value is never read here.
        if (!self::is_public($remote) && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            return;
        }

        // At most one write per address per hour. Without this an installation
        // behind an unlisted CDN would write an option on every single request.
        $guard = 'f12sec_forwarder_seen_' . md5($remote);

        if (get_transient($guard)) {
            return;
        }

        set_transient($guard, 1, HOUR_IN_SECONDS);

        $seen = self::ignored_forwarders();
        $now  = gmdate('Y-m-d H:i:s');

        if (isset($seen[$remote])) {
            $seen[$remote]['hours'] = (int) $seen[$remote]['hours'] + 1;
            $seen[$remote]['last']  = $now;
        } else {
            $seen[$remote] = ['hours' => 1, 'first' => $now, 'last' => $now];
        }

        // Newest first, and bounded: this is a hint, not an audit trail.
        uasort($seen, static fn (array $a, array $b): int => strcmp((string) $b['last'], (string) $a['last']));
        $seen = array_slice($seen, 0, self::MAX_IGNORED, true);

        update_option(self::OPTION_IGNORED, $seen, false);
        self::$ignored = $seen;
    }

    /**
     * Option holding the local proxies that name visitors only in X-Real-IP.
     *
     * Shape: {<peer address>: {detected, last_seen: UTC datetime, dismissed: bool}}, at
     * most MAX_REAL_IP_PEERS entries. A list rather than one address, because
     * one host often has several such peers that take turns (127.0.0.1 and ::1,
     * or several containers): with a single slot they overwrote each other on
     * every request and undid a dismissal. Not autoloaded: it is read on admin
     * screens and, behind such a proxy, once per request on `init`.
     */
    public const OPTION_REAL_IP_PEER = 'f12sec_real_ip_proxy';

    /**
     * How many such proxies are remembered. A full list takes a new one only
     * by giving up a sighting older than REAL_IP_PEER_STALE_AFTER.
     */
    private const MAX_REAL_IP_PEERS = 5;

    /**
     * Age of a sighting after which it may give way to a new proxy, in seconds.
     * Container addresses change on every redeploy; without this the list was
     * full after five redeploys and a real new proxy was never reported again.
     */
    private const REAL_IP_PEER_STALE_AFTER = 30 * DAY_IN_SECONDS;

    /** How old `last_seen` must be before a new sighting refreshes it, in seconds. */
    private const REAL_IP_PEER_REFRESH_AFTER = DAY_IN_SECONDS;

    /**
     * The local proxy of this request, when it names the visitor only in X-Real-IP.
     *
     * The case 3.11.5 broke on upgrade: nginx or a container proxy on this host
     * or network (private or loopback peer) that sets X-Real-IP to a public
     * address and sends no X-Forwarded-For. X-Real-IP is believed only from an
     * entered proxy, so until the operator enters it every visitor carries the
     * proxy's own address. Nothing here changes that rule; it only recognises
     * the situation so the operator can decide.
     *
     * @return string The peer address, or an empty string when the request is not that case.
     * @since  3.11.5
     */
    public static function real_ip_only_peer_of_request(): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- presence check only; the value is never read here.
        if (empty($_SERVER['HTTP_X_REAL_IP']) || !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            return '';
        }

        $remote = isset($_SERVER['REMOTE_ADDR']) ? trim(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR']))) : '';

        if (!filter_var($remote, FILTER_VALIDATE_IP) || self::is_public($remote) || self::contains($remote)) {
            return '';
        }

        $real = trim(sanitize_text_field(wp_unslash($_SERVER['HTTP_X_REAL_IP'])));

        // A private X-Real-IP names nobody from outside; a collapse onto the
        // proxy is then not what is happening.
        if (!self::is_public($real)) {
            return '';
        }

        return $remote;
    }

    /**
     * Remember a local proxy that names visitors only in X-Real-IP.
     *
     * Runs on `init`, like {@see self::note_ignored_forwarder()}. Behind such a
     * proxy every request looks the same, so the option is written only when a
     * proxy is seen for the first time, and to refresh its last sighting at
     * most once a day. Proxies that take turns are each
     * remembered once and cause no further writes that day; a dismissal stays with its
     * proxy. A full list takes a new proxy only in place of its oldest
     * sighting, and only if that is older than REAL_IP_PEER_STALE_AFTER
     * (dismissed ones included); otherwise nothing is written, so even many
     * alternating peers cannot turn this into a write per request.
     *
     * The read behind such a proxy is one get_option() per request. A transient
     * as a throttle would cost the same read, so there is none.
     *
     * @return void
     * @since  3.11.5
     */
    public static function note_real_ip_only_proxy(): void
    {
        $peer = self::real_ip_only_peer_of_request();

        if ('' === $peer) {
            return;
        }

        $seen = self::real_ip_only_proxies();

        $now = gmdate('Y-m-d H:i:s');

        if (isset($seen[$peer])) {
            // Keep the last sighting current, so a proxy still in use is not
            // given up for a new one. At most one write a day per proxy.
            if (self::last_sighting($seen[$peer]) >= time() - self::REAL_IP_PEER_REFRESH_AFTER) {
                return;
            }

            $seen[$peer]['last_seen'] = $now;
            update_option(self::OPTION_REAL_IP_PEER, $seen, false);

            return;
        }

        if (count($seen) >= self::MAX_REAL_IP_PEERS) {
            $oldest = self::oldest_stale_real_ip_peer($seen);

            if ('' === $oldest) {
                return;
            }

            unset($seen[$oldest]);
        }

        $seen[$peer] = ['detected' => $now, 'last_seen' => $now, 'dismissed' => false];

        update_option(self::OPTION_REAL_IP_PEER, $seen, false);
    }

    /**
     * When a remembered proxy was last seen, as a Unix timestamp.
     *
     * Uses `last_seen`, falling back to `detected` for entries written before
     * that field existed. No readable date gives 0, the oldest of all.
     *
     * @param array{detected: string, last_seen?: string, dismissed: bool} $meta One remembered proxy.
     * @return int Unix timestamp, or 0.
     * @since  3.11.5
     */
    private static function last_sighting(array $meta): int
    {
        foreach ([$meta['last_seen'] ?? '', $meta['detected']] as $date) {
            if ('' === $date) {
                continue;
            }

            $at = strtotime($date . ' UTC');

            if (false !== $at) {
                return $at;
            }
        }

        return 0;
    }

    /**
     * The remembered proxy with the oldest last sighting, if that is stale.
     *
     * @param array<string, array{detected: string, last_seen: string, dismissed: bool}> $seen The remembered proxies.
     * @return string The proxy address, or an empty string when no sighting is stale.
     * @since  3.11.5
     */
    private static function oldest_stale_real_ip_peer(array $seen): string
    {
        $cutoff = time() - self::REAL_IP_PEER_STALE_AFTER;
        $oldest = '';
        $when   = PHP_INT_MAX;

        foreach ($seen as $peer => $meta) {
            $at = self::last_sighting($meta);

            if ($at < $cutoff && $at < $when) {
                $oldest = (string) $peer;
                $when   = $at;
            }
        }

        return $oldest;
    }

    /**
     * The remembered local proxies that name visitors only in X-Real-IP.
     *
     * @return array<string, array{detected: string, last_seen: string, dismissed: bool}> Keyed by proxy address.
     * @since  3.11.5
     */
    public static function real_ip_only_proxies(): array
    {
        $stored = get_option(self::OPTION_REAL_IP_PEER, []);
        $out    = [];

        if (!is_array($stored)) {
            return $out;
        }

        foreach ($stored as $peer => $meta) {
            if (!is_string($peer) || !filter_var($peer, FILTER_VALIDATE_IP) || !is_array($meta)) {
                continue;
            }

            $out[$peer] = [
                'detected'  => (string) ($meta['detected'] ?? ''),
                'last_seen' => (string) ($meta['last_seen'] ?? ''),
                'dismissed' => !empty($meta['dismissed']),
            ];
        }

        return $out;
    }

    /**
     * Hide the notice for one remembered proxy. The others keep theirs.
     *
     * @param string $peer The proxy address.
     * @return bool True when the proxy was remembered and is now dismissed.
     * @since  3.11.5
     */
    public static function dismiss_real_ip_only_proxy(string $peer): bool
    {
        $seen = self::real_ip_only_proxies();

        if (!isset($seen[$peer])) {
            return false;
        }

        $seen[$peer]['dismissed'] = true;
        update_option(self::OPTION_REAL_IP_PEER, $seen, false);

        return true;
    }

    /**
     * Forget one remembered proxy, once it is trusted.
     *
     * @param string $peer The proxy address.
     * @return void
     * @since  3.11.5
     */
    public static function forget_real_ip_only_proxy(string $peer): void
    {
        $seen = self::real_ip_only_proxies();

        if (!isset($seen[$peer])) {
            return;
        }

        unset($seen[$peer]);

        if ([] === $seen) {
            delete_option(self::OPTION_REAL_IP_PEER);
            return;
        }

        update_option(self::OPTION_REAL_IP_PEER, $seen, false);
    }

    /**
     * Addresses seen sending forwarding headers that were not believed.
     *
     * @return array<string, array<string, mixed>> Keyed by address.
     * @since  3.5.9
     */
    public static function ignored_forwarders(): array
    {
        if (null === self::$ignored) {
            $stored = get_option(self::OPTION_IGNORED, []);
            self::$ignored = is_array($stored) ? $stored : [];
        }

        return self::$ignored;
    }

    /**
     * Forget an address, once it has been entered or dismissed.
     *
     * @param string $ip The address to drop, or an empty string for all.
     * @return void
     * @since  3.5.9
     */
    public static function forget_ignored_forwarder(string $ip = ''): void
    {
        if ('' === $ip) {
            delete_option(self::OPTION_IGNORED);
            self::$ignored = [];
            return;
        }

        $seen = self::ignored_forwarders();
        unset($seen[$ip]);

        update_option(self::OPTION_IGNORED, $seen, false);
        self::$ignored = $seen;
    }
}

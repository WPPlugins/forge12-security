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

    /** Feeds in data/bot-ip-ranges.json that make up the shipped preset. */
    private const PRESET_FEEDS = ['cloudflare', 'cloudflare-v6'];

    /** @var array<int, string>|null Memoized list for the current request. */
    private static ?array $ranges = null;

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

        self::$ranges = array_values(array_unique(array_filter(array_map('strval', $ranges))));

        return self::$ranges;
    }

    /**
     * The ranges the operator typed in, one per line.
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

        $lines = preg_split('/[\r\n,]+/', $raw) ?: [];

        return array_values(array_filter(array_map('trim', $lines), static function (string $line): bool {
            return '' !== $line && 0 !== strpos($line, '#');
        }));
    }

    /**
     * Cloudflare's published ranges, as imported into the shipped data file.
     *
     * Read from the same file the bot verification uses, so one import keeps
     * both current. A missing file is not fatal: the list is then whatever the
     * operator configured, which is the honest answer rather than a guess.
     *
     * @return array<int, string>
     * @since  3.5.7
     */
    private static function preset(): array
    {
        $file = F12_SECURITY_DIR . 'data/bot-ip-ranges.json';

        if (!file_exists($file)) {
            return [];
        }

        $data = json_decode((string) file_get_contents($file), true);

        if (!is_array($data) || empty($data['feeds'])) {
            return [];
        }

        $out = [];

        foreach (self::PRESET_FEEDS as $feed) {
            foreach ((array) ($data['feeds'][$feed]['prefixes'] ?? []) as $prefix) {
                if (is_string($prefix) && '' !== $prefix) {
                    $out[] = $prefix;
                }
            }
        }

        return $out;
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

        // Only a public, untrusted peer is news. A private one is a proxy on
        // this host and its header is believed already.
        if (!self::is_public($remote) || self::contains($remote)) {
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

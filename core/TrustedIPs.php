<?php
/**
 * @package Forge12Security
 * @since   3.3.9
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Controller\ControllerGDPR;
use Forge12\Security\Forge12_Security;

/**
 * The one place that answers "is this visitor exempt from traffic filtering?".
 *
 * A trusted-address list existed before this class, under
 * `f12_security_rate_limit_whitelist`, but only the rate limiter, the IP block
 * list and Pro's 404 limiter ever read it. The firewall did not — so an
 * administrator could put their own office address on the list and still be
 * blocked by a WAF signature matching something in their session cookie, on
 * every request including the front page. There was also no way to edit the
 * list without the Pro plugin, which is where the REST routes lived.
 *
 * Addresses are kept as HMAC hashes, never in the clear, because the same GDPR
 * rule applies here as everywhere else in the plugin: the list is a set of
 * fingerprints, and it can only ever answer "is it this visitor", never "who
 * was on the list".
 *
 * What the list does NOT do is switch off authentication defences. Brute-force
 * lockout and two-factor stay in force for a trusted address: those protect
 * against someone who already reached the login form, and an office address is
 * exactly where a stolen laptop sits.
 *
 * @since 3.3.9
 */
class TrustedIPs
{
    /**
     * Option holding the hashed trusted addresses.
     *
     * Deliberately the option the rate limiter has always used, so existing
     * entries keep working and there is one list rather than two.
     *
     * @since 3.3.9
     */
    public const OPTION = 'f12_security_rate_limit_whitelist';

    /**
     * Memoized verdict for the current request.
     *
     * @var bool|null
     * @since 3.3.9
     */
    private static ?bool $current_is_trusted = null;

    /**
     * Whether the visitor making this request is on the trusted list.
     *
     * Safe to call from anywhere in the request, including before the GDPR
     * controller exists: without it there is no way to hash an address, and
     * the honest answer is then "not trusted" rather than a guess.
     *
     * @return bool True if this request comes from a trusted address.
     * @since 3.3.9
     */
    public static function is_current_request_trusted(): bool
    {
        if (self::$current_is_trusted !== null) {
            return self::$current_is_trusted;
        }

        self::$current_is_trusted = false;

        // Asked before the list, and it is the only entry here that nobody
        // can put themselves on: the site talking to itself.
        if (self::is_own_cron_request()) {
            self::$current_is_trusted = true;

            return true;
        }

        $list = self::get_all();
        if (empty($list)) {
            return false;
        }

        $hash = self::current_hash();
        if ('' === $hash) {
            return false;
        }

        self::$current_is_trusted = in_array($hash, $list, true);

        return self::$current_is_trusted;
    }

    /**
     * Is this the site fetching its own wp-cron.php?
     *
     * WP-Cron is not a scheduler that runs; it fires by the site requesting
     * its own wp-cron.php over HTTP. That request arrives at this firewall
     * like any other — from an address with no session, no cookies and no
     * referrer, hitting the same URL every few minutes. Nothing exempted it:
     * the rate limiter skips only logged-in administrators, and the WAF
     * allowlist is per rule and parameter. A site that rate-limited or scored
     * its own cron spawn simply stopped running scheduled work, and the
     * symptom is indistinguishable from an outbound connection being blocked:
     * updates are never checked, scans pause and never resume, reports never
     * arrive. This is the same class of defect as the WAF locking out
     * administrators, and it hides better, because nobody is watching.
     *
     * Two conditions, and the exemption needs both:
     *
     * - The request is for wp-cron.php itself: the path, without the query
     *   string, ends in /wp-cron.php, and so does the script PHP runs. Until
     *   3.11.5 it was enough for "/wp-cron.php" to appear anywhere in the
     *   URI, query string included, so `/?id=<payload>&x=/wp-cron.php` was
     *   the cron spawn as far as this method was concerned.
     * - The request carries the token WordPress generated moments before it
     *   spawned the call. wp-cron.php checks the same value against the same
     *   transient and refuses to run without it, so this asks exactly what
     *   WordPress itself asks.
     *
     * The connection address is not a proof. It was until 3.11.5: a loopback
     * or the server's own address granted the exemption without the token.
     * Behind a reverse proxy on the same host (nginx in front of Apache,
     * Varnish, a container) every request arrives from 127.0.0.1, so on those
     * hosts every visitor had it, and with it WAF, block list and rate limit
     * switched off. WordPress' own spawn always sends the token, so nothing
     * legitimate depends on the address. A system cron that calls wp-cron.php
     * without it is an ordinary request and is filtered like one.
     *
     * ALTERNATE_WP_CRON is deliberately not covered: there the schedule runs
     * on a visitor's redirected request to the front page, which is an
     * ordinary visit and has to be filtered like one.
     *
     * @return bool True when this request is the site's own cron spawn.
     * @since 3.3.36
     */
    public static function is_own_cron_request(): bool
    {
        $script = isset($_SERVER['SCRIPT_NAME'])
            ? basename(sanitize_text_field(wp_unslash($_SERVER['SCRIPT_NAME'])))
            : '';

        if ('' !== $script && 'wp-cron.php' !== $script) {
            return false;
        }

        // The path as sent, without the query string. Not sanitize_text_field():
        // it decodes percent escapes, which would let /wp-%63ron.php answer
        // this question with yes.
        $path = (string) wp_parse_url(RequestInput::uri(), PHP_URL_PATH);

        if ('/wp-cron.php' !== substr($path, -12)) {
            return false;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Not a form submission: this is WordPress' own cron token, and it is compared against the transient that produced it.
        $token = isset($_GET['doing_wp_cron']) ? sanitize_text_field(wp_unslash($_GET['doing_wp_cron'])) : '';

        if ('' === $token || !function_exists('get_transient')) {
            return false;
        }

        $expected = get_transient('doing_cron');

        return is_string($expected) && '' !== $expected && hash_equals($expected, $token);
    }

    /**
     * Forget the memoized verdict.
     *
     * A request only ever has one client address, so the memo is safe in
     * production — but a test process runs many "requests" and rolls the
     * database back between them, which would leave the memo describing a
     * list that no longer exists.
     *
     * @return void
     * @since 3.3.9
     */
    public static function flush(): void
    {
        self::$current_is_trusted = null;
    }

    /**
     * Hash of the address this request comes from.
     *
     * @return string The HMAC hash, or an empty string if it cannot be built.
     * @since 3.3.9
     */
    public static function current_hash(): string
    {
        $anonymizer = self::anonymizer();
        if (!$anonymizer) {
            return '';
        }

        $ip = $anonymizer->get_client_ip();
        if ('' === $ip) {
            return '';
        }

        return $anonymizer->hash_ip($ip);
    }

    /**
     * Hash an arbitrary address the same way the request path hashes it.
     *
     * @param string $ip The address in plain form.
     * @return string The HMAC hash, or an empty string if it cannot be built.
     * @since 3.3.9
     */
    public static function hash(string $ip): string
    {
        $anonymizer = self::anonymizer();
        if (!$anonymizer || '' === $ip) {
            return '';
        }

        return $anonymizer->hash_ip($ip);
    }

    /**
     * All trusted hashes.
     *
     * @return string[] The stored hashes.
     * @since 3.3.9
     */
    public static function get_all(): array
    {
        $list = get_option(self::OPTION, []);

        return is_array($list) ? array_values(array_filter($list, 'is_string')) : [];
    }

    /**
     * Add an address to the trusted list.
     *
     * @param string $ip The address in plain form.
     * @return bool True if it was added, false if it was already there or
     *              could not be hashed.
     * @since 3.3.9
     */
    public static function add(string $ip): bool
    {
        $hash = self::hash($ip);
        if ('' === $hash) {
            return false;
        }

        $list = self::get_all();
        if (in_array($hash, $list, true)) {
            return false;
        }

        /**
         * An address is about to be put on the trusted list.
         *
         * Fired with the address in the clear so an add-on can keep a copy under
         * its own key (the loader of Extended Protection cannot use the stored
         * hash). Nothing may store the address itself.
         *
         * @since 3.10.2
         *
         * @param string $ip The address.
         */
        do_action('forge12_security/trusted_ip/added', $ip);

        $list[] = $hash;
        update_option(self::OPTION, $list);
        self::$current_is_trusted = null;

        do_action('forge12_security/firewall_data_changed');

        return true;
    }

    /**
     * Add the address this request came from.
     *
     * Resolved on the server rather than sent by the browser: the address the
     * firewall will compare against is the one the server sees, and behind a
     * proxy that is not the one the browser would report.
     *
     * @return bool True if it was added, false if already trusted or
     *              unresolvable.
     * @since 3.3.9
     */
    public static function add_current(): bool
    {
        $anonymizer = self::anonymizer();
        if (!$anonymizer) {
            return false;
        }

        return self::add($anonymizer->get_client_ip());
    }

    /**
     * Remove a hash from the trusted list.
     *
     * Takes the hash rather than the address: the plain address is not stored,
     * so the admin interface can only ever offer the fingerprints back.
     *
     * @param string $hash The stored hash to remove.
     * @return bool True if something was removed.
     * @since 3.3.9
     */
    public static function remove(string $hash): bool
    {
        $list = self::get_all();
        $filtered = array_values(array_diff($list, [$hash]));

        if (count($filtered) === count($list)) {
            return false;
        }

        update_option(self::OPTION, $filtered);
        self::$current_is_trusted = null;

        do_action('forge12_security/firewall_data_changed');

        return true;
    }

    /**
     * Fetch the IP anonymizer, or null when it is not available yet.
     *
     * @return object|null The anonymizer extension.
     * @since 3.3.9
     */
    private static function anonymizer(): ?object
    {
        $app = Forge12_Security::getInstance();
        $gdpr = $app->get_controller(ControllerGDPR::class);

        if (!$gdpr) {
            return null;
        }

        $anonymizer = $gdpr->get_extension('ip_anonymizer');

        return is_object($anonymizer) ? $anonymizer : null;
    }
}

<?php
/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\BlockPage;
use Forge12\Security\Core\BotVerification;
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\TrustedIPs;
use Forge12\Security\Core\TrustedProxies;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_IPBlock;

/**
 * IP blocking extension that checks incoming requests against blocked IP addresses.
 *
 * Supports both permanent and time-limited blocks with whitelisting capability.
 *
 * @since 1.0.0
 */
class Extension_Firewall_IPBlock extends BaseControllerComponent
{
    /**
     * Register the early IP block check hook.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_action('plugins_loaded', [$this, 'check_ip_block'], 2);
    }

    /**
     * Check whether the current visitor's IP is blocked and deny access if so.
     *
     * Skips the check for authenticated admins and whitelisted IPs.
     *
     * @return void
     */
    public function check_ip_block(): void
    {
        // Whatever kind of request it is, not only a wp-admin page load.
        //
        // `is_admin()` is false for a REST call, and this plugin's entire admin
        // interface is REST calls. An administrator whose address ended up on
        // the block list could therefore still open the page but not load a
        // single thing on it — including the screen that lifts the block. The
        // same trade the WAF makes applies: somebody who has taken over an
        // administrator account can already install a plugin, so refusing their
        // requests buys nothing against this failure mode.
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }

        $app = Forge12_Security::getInstance();

        if (!$app->is_module_enabled('firewall')) {
            return;
        }

        $settings = $app->get_settings();
        if (empty($settings['firewall_enabled'])) {
            return;
        }

        /** @var ControllerGDPR $gdpr */
        $gdpr = $app->get_controller(ControllerGDPR::class);
        if (!$gdpr) {
            return;
        }

        $anonymizer = $gdpr->get_extension('ip_anonymizer');
        if (!$anonymizer) {
            return;
        }

        $client_ip = $anonymizer->get_client_ip();
        $ip_hash = $anonymizer->hash_ip($client_ip);

        // Check global IP allowlist (bypasses all rules)
        $allowlist_raw = $settings['firewall_ip_allowlist'] ?? '';
        if (!empty($allowlist_raw)) {
            $allowed_ips = array_filter(array_map('trim', explode("\n", $allowlist_raw)));
            foreach ($allowed_ips as $allowed) {
                if (str_contains($allowed, '/')) {
                    if ($this->ip_in_cidr($client_ip, $allowed)) {
                        return;
                    }
                } elseif ($client_ip === $allowed) {
                    return;
                }
            }
        }

        // Check the trusted list first
        if (TrustedIPs::is_current_request_trusted()) {
            return;
        }

        // Check cache first
        $cached_blocks = wp_cache_get('f12sec_ip_blocks', 'forge12-security');
        if ($cached_blocks === false) {
            // Only rows in force, and none of the types the request limit, the
            // lockout and the decoy URLs wrote before 3.10.0: those are no
            // decision of the operator.
            $cached_blocks = [];
            foreach ((new Model_IPBlock($app))->get_enforced() as $row) {
                $hash  = (string) ($row['ip_hash'] ?? '');
                $entry = [
                    'expires_at' => $row['expires_at'] ?? null,
                    'reason'     => (string) ($row['reason'] ?? ''),
                    // Needed to answer "how long has this address been refused",
                    // which decides whether a crawler is still being defended
                    // against or already being removed from the index.
                    'created_at' => (string) ($row['created_at'] ?? ''),
                ];

                // One slot per address, and the strongest row keeps it. Until
                // 3.11.5 every row overwrote the slot, so whichever came last
                // decided, and an expired row could lift a permanent block.
                if (!isset($cached_blocks[$hash]) || self::outlasts($entry, $cached_blocks[$hash])) {
                    $cached_blocks[$hash] = $entry;
                }
            }
            wp_cache_set('f12sec_ip_blocks', $cached_blocks, 'forge12-security', 300);
        }

        // An IPv6 visitor is also looked up by his /64 (since 3.11.5): a block
        // on one address of it was beaten by taking the next one. A row keyed
        // on the full address, as written before, still applies.
        $net_hash = $anonymizer->hash_ip(Extension_GDPR_IPAnonymizer::network_key($client_ip));

        if (!isset($cached_blocks[$ip_hash]) && $net_hash !== $ip_hash && isset($cached_blocks[$net_hash])) {
            $ip_hash = $net_hash;
        }

        if (isset($cached_blocks[$ip_hash])) {
            $block = $cached_blocks[$ip_hash];

            // Check if expired
            if (!empty($block['expires_at']) && strtotime($block['expires_at']) < time()) {
                return;
            }

            // Who is knocking decides how this is answered, and after a while
            // whether it is answered at all.
            //
            // Google removes a page from its index after any 4xx except 429 —
            // and after a 429 or 503 that lasts longer than two days. A block
            // is therefore also a clock. The shape this comes from is ordinary:
            // a broken image produces a 404 on every page view, Googlebot reads
            // twenty pages, trips the 404 limiter and lands on the block list.
            // Answering it 403 for an hour is a defence against nothing and a
            // deletion from search.
            //
            // Checked only here, on a request that is already being refused, so
            // the reverse lookup costs nothing on ordinary traffic.
            $is_crawler = BotVerification::is_verified_crawler_request($client_ip);

            if ($is_crawler) {
                $since = !empty($block['created_at']) ? (int) strtotime((string) $block['created_at']) : 0;

                if ($since > 0 && (time() - $since) > BotVerification::CRAWLER_MAX_REFUSAL) {
                    // Past two days the refusal has stopped protecting the site
                    // and started removing it. The block stands for everyone
                    // else; this one visitor is let through and it is said out
                    // loud, because an operator who blocked an address on
                    // purpose deserves to know it no longer covers crawlers.
                    do_action(
                        'forge12_security/log',
                        'ip_block_crawler_released',
                        sprintf(
                            /* translators: %s: truncated IP hash */
                            __('Verified crawler let through: the block on %s has lasted longer than two days, and refusing it further would remove pages from search.', 'forge12-security'),
                            substr($ip_hash, 0, 12) . '...'
                        ),
                        'warning',
                        [
                            LogText::KEY => LogText::of('Verified crawler let through: the block on %s has lasted longer than two days, and refusing it further would remove pages from search.', [substr($ip_hash, 0, 12) . '...']),
                            'coalesce_window' => (int) apply_filters('forge12_security/log/coalesce_window', 3600, 'ip_block_crawler_released'),
                        ]
                    );

                    return;
                }
            }

            // Once per request, for as long as the block lasts. A browser on a
            // page that reloads, or a bot that does not give up, writes this
            // hundreds of times an hour and says nothing new after the first.
            // Repeats within five minutes are folded into the row that already
            // describes them.
            do_action(
                'forge12_security/log',
                'ip_blocked',
                /* translators: %s: truncated IP hash */
                sprintf(__('Blocked IP access attempt (hash: %s)', 'forge12-security'), substr($ip_hash, 0, 12) . '...'),
                'warning',
                [
                    LogText::KEY => LogText::of('Blocked IP access attempt (hash: %s)', [substr($ip_hash, 0, 12) . '...']),
                    'coalesce_window' => (int) apply_filters('forge12_security/log/coalesce_window', 300, 'ip_blocked'),
                ]
            );

            $this->render_block_page(
                $block['reason'] ?? __('Your IP address has been blocked.', 'forge12-security'),
                $is_crawler
            );
        }
    }

    /**
     * Block an IP address by storing it in the database.
     *
     * @param string $ip       The raw IP address to block.
     * @param string $reason   Human-readable reason for the block.
     * @param string $type     Block type identifier (e.g. 'auto', 'brute_force', 'rate_limit').
     * @param int    $duration Block duration in seconds. 0 for permanent.
     * @return void
     */
    public function block_ip(string $ip, string $reason = '', string $type = 'auto', int $duration = 0): void
    {
        $app = Forge12_Security::getInstance();

        /** @var ControllerGDPR $gdpr */
        $gdpr = $app->get_controller(ControllerGDPR::class);

        // An IPv6 address is blocked as its /64 (since 3.11.5), which is what
        // one sender holds. The stored row then names the /64, not the address.
        $key     = Extension_GDPR_IPAnonymizer::network_key($ip);
        $ip_data = ['hash' => hash_hmac('sha256', $key, wp_salt('auth')), 'encrypted' => ''];

        if ($gdpr) {
            $anonymizer = $gdpr->get_extension('ip_anonymizer');
            if ($anonymizer) {
                $ip_data = $anonymizer->process_ip($key);
            }
        }

        $expires_at = null;
        if ($duration > 0) {
            $expires_at = gmdate('Y-m-d H:i:s', time() + $duration);
        }

        /**
         * An address is about to be put on the block list.
         *
         * Fired with the address in the clear, because that is the only moment
         * an add-on that keeps its own keyed fingerprint of it (the loader of
         * Extended Protection runs before WordPress and cannot use the stored
         * one) can compute that fingerprint. Nothing may store the address.
         *
         * @since 3.10.2
         *
         * @param string $ip       The address.
         * @param string $type     Block type.
         * @param int    $duration Seconds, 0 for permanent.
         */
        do_action('forge12_security/ip_block/added', $ip, $type, $duration);

        $model = new Model_IPBlock($app, [
            'ip_hash'      => $ip_data['hash'],
            'ip_encrypted' => $ip_data['encrypted'],
            'block_type'   => $type,
            'reason'       => $reason,
            'expires_at'   => $expires_at,
        ]);

        $model->save();
        wp_cache_delete('f12sec_ip_blocks', 'forge12-security');

        /* translators: 1: truncated IP hash, 2: block type */
        // ip_block_created, not ip_blocked. The two were the same event type for
        // three years, and they are not the same thing: this fires once, when a
        // decision is made, while ip_blocked fires on every request the address
        // makes afterwards. Everything that counted, mailed or reported
        // "ip_blocked" was therefore counting a visitor pressing F5, and the
        // firewall overview called the result "Brute Force" — on one customer
        // site 195,912 of 205,119 log rows, almost all of them the office
        // reloading after a 404 block.
        /* translators: 1: shortened hash of the blocked address, 2: block type */
        do_action('forge12_security/log', 'ip_block_created', sprintf(__('IP blocked: %1$s (type: %2$s)', 'forge12-security'), substr($ip_data['hash'], 0, 12) . '...', $type), 'warning', [
            'reason'     => $reason,
            'duration'   => $duration,
            'block_type' => $type,
        ]);
    }

    /**
     * Show the visitor why they were turned away, and end the request.
     *
     * The status code depends on who is knocking, and that is not cosmetic.
     * Google removes a page from its index after any 4xx except 429, so 403 to
     * a crawler is a deletion from search dressed as a defence. 429 says the
     * same thing — refused, come back later — without that consequence. For
     * anyone else 403 stays right: it is the truthful answer, and an attacker's
     * place in a search index is nobody's concern.
     *
     * @param string $reason     The stored block reason, unescaped.
     * @param bool   $is_crawler Whether the visitor proved it is a crawler.
     * @return void
     */
    private function render_block_page(string $reason, bool $is_crawler = false): void
    {
        if ($is_crawler) {
            if (!headers_sent()) {
                header('Retry-After: ' . BotVerification::CRAWLER_MAX_REFUSAL);
            }

            BlockPage::render(
                429,
                __('Too many requests', 'forge12-security'),
                __('Your access to this website has been restricted for a short time.', 'forge12-security'),
                $reason
            );

            return;
        }

        BlockPage::render(
            403,
            __('Access denied', 'forge12-security'),
            __('Your access to this website has been restricted.', 'forge12-security'),
            $reason
        );
    }

    /**
     * Whether a stored address hash stands for the visitor making this request.
     *
     * For every place that blocks by hash rather than by address, such as a
     * log line, so it can refuse to lock the operator out of his own site the
     * way the block list page does. Compares against the full address and,
     * for IPv6, against the /64 a block is stored under.
     *
     * @param string $hash The stored hash of the address to be blocked.
     * @return bool True when blocking it would block this request.
     * @since  3.11.5
     */
    public static function is_own_address_hash(string $hash): bool
    {
        $gdpr       = Forge12_Security::getInstance()->get_controller(ControllerGDPR::class);
        $anonymizer = $gdpr ? $gdpr->get_extension('ip_anonymizer') : null;

        if (!$anonymizer || '' === $hash) {
            return false;
        }

        $own = (string) $anonymizer->get_client_ip();

        if ('' === $own) {
            return false;
        }

        return hash_equals($anonymizer->hash_ip($own), $hash)
            || hash_equals($anonymizer->hash_ip(Extension_GDPR_IPAnonymizer::network_key($own)), $hash);
    }

    /**
     * Whether one block lasts longer than another.
     *
     * @param array $candidate A cached block with expires_at.
     * @param array $current   The block that holds the slot.
     * @return bool True when the candidate should take the slot.
     */
    private static function outlasts(array $candidate, array $current): bool
    {
        if (empty($current['expires_at'])) {
            return false;
        }

        if (empty($candidate['expires_at'])) {
            return true;
        }

        return (int) strtotime((string) $candidate['expires_at']) > (int) strtotime((string) $current['expires_at']);
    }

    /**
     * Whether an address matches one line of the allowlist.
     *
     * A line that is not a well-formed block matches nothing. Until 3.11.5 the
     * mask was read with (int): `1.2.3.4/` and `/abc` became length 0 and let
     * every address past the block list, and `/33` shifted by a negative
     * number and ended every request of a visitor with an ArithmeticError.
     *
     * @param string $ip   The client address.
     * @param string $cidr One line of the list, trimmed.
     * @return bool
     */
    private function ip_in_cidr(string $ip, string $cidr): bool
    {
        if (!str_contains($cidr, '/')) {
            return $ip === $cidr;
        }

        return BotVerification::is_valid_cidr($cidr) && BotVerification::ip_in_cidr($ip, $cidr);
    }

    /**
     * The lines of an address list that are neither an address nor a block.
     *
     * For the settings endpoint, which has to refuse such a list rather than
     * store it; the request path skips the same lines on its own. Empty lines
     * and lines starting with `#` are not entries and are never reported.
     *
     * @param string $raw The list, one entry per line.
     * @return string[] The offending lines, trimmed, in their original order.
     * @since  3.11.5
     */
    public static function invalid_list_entries(string $raw): array
    {
        $invalid = [];

        foreach (preg_split('/\r\n|\r|\n/', $raw) ?: [] as $line) {
            $line = trim($line);

            if ('' === $line || 0 === strpos($line, '#')) {
                continue;
            }

            if (!TrustedProxies::is_valid_entry($line)) {
                $invalid[] = $line;
            }
        }

        return $invalid;
    }
}

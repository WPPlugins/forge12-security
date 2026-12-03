<?php
/**
 * @package Forge12Security
 * @since   3.3.48
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Services a site owner deliberately lets past the firewall.
 *
 * The screen offering this has existed for a long time — twelve checkboxes,
 * "These services will bypass rate limiting and WAF rules", Jetpack among them.
 * Not one line of PHP ever read the setting, and the setting was not in the
 * defaults either, so the endpoint that saves settings dropped it on the way
 * in: ticking a box changed nothing and did not even survive a reload. Somebody
 * whose WordPress.com connection was being blocked ticked "Jetpack", saw
 * "settings saved", and was no better off.
 *
 * What makes it work now is the mechanism built for bot verification: the
 * service's own published address ranges, shipped with the plugin. A request is
 * let through because it demonstrably comes from that service — not because it
 * says so in a header, which is what a "user agent contains Jetpack" rule would
 * have amounted to.
 *
 * That also decides which services are on the list. Five of the twelve publish
 * a machine-readable range list; the rest do not, and for those a checkbox
 * could only ever have been decoration. They are gone, and the trusted address
 * list is the honest way to admit them.
 *
 * @since 3.3.48
 */
class ServiceAllowlist
{
    /**
     * Setting holding the enabled service keys, comma separated.
     *
     * @since 3.3.48
     */
    public const SETTING = 'firewall_service_allowlist';

    /**
     * Service key mapped to the range feeds that prove it.
     *
     * @var array<string, array<string>>
     * @since 3.3.48
     */
    private const SERVICES = [
        // Infrastructure the site itself depends on.
        // Cloudflare was offered here until 3.11.5 and is gone (F12S-33): its
        // ranges carry every Worker anybody writes on a free account, so they
        // prove nothing about who is asking. A stored "cloudflare" is simply
        // not a known key any more and enabled() leaves it out. Visitors behind
        // Cloudflare are a matter of TrustedProxies, not of this list.
        'wordpress_com' => ['wordpress-com'],
        'uptime_robot'  => ['uptimerobot'],
        'google'        => ['google-crawlers', 'google-special', 'google-user'],
        'bing'          => ['bing'],

        // Assistants and their crawlers. Their ranges have been in
        // data/bot-ip-ranges.json since the bot verification work — this only
        // maps them to a checkbox. A site that wants its own agent to reach the
        // REST API had no way to say so short of switching the whole
        // restriction off, which is what the site that asked for this did.
        //
        // Since 3.11.5 ticking one of these lifts the rate limit only; the
        // firewall looks at their requests like at anybody else's (see
        // WAF_EXEMPT below).
        'anthropic'     => ['anthropic'],
        'openai'        => ['openai-gptbot', 'openai-searchbot', 'openai-chatgpt-user'],
        'perplexity'    => ['perplexity-bot', 'perplexity-user'],
        'duckduckgo'    => ['duckduckgo'],
    ];

    /**
     * The services whose requests may skip the WAF, the Vulnerability Shield
     * and the REST/user API hardening when ticked.
     *
     * Only infrastructure the site itself depends on. A published range proves
     * where a request comes from, not what is in it: ChatGPT-User and
     * Perplexity-User fetch whatever URL a user or a GPT Action names, a search
     * crawler follows any link somebody planted. Until 3.11.4 any of these,
     * once ticked, switched the firewall off for whatever came from that range
     * (F12S-33). All other services, including ones added through
     * the services filter, lift the rate limit only.
     *
     * Deliberately not filterable: an extension may add a service, it may not
     * turn a service into a firewall exception.
     *
     * @var string[]
     * @since 3.11.5
     */
    private const WAF_EXEMPT = ['wordpress_com', 'uptime_robot'];

    /**
     * Memoized verdicts for the current request, per kind ('waf', 'rate_limit').
     *
     * @var array<string, bool>
     */
    private static array $current = [];

    /**
     * The services that can be offered, with the feeds behind them.
     *
     * @return array<string, array<string>>
     * @since  3.3.48
     */
    public static function services(): array
    {
        /**
         * Filter the services that may be allowlisted.
         *
         * @since 3.3.48
         *
         * @param array $services Service key mapped to range feed ids.
         */
        return (array) apply_filters('forge12_security/service_allowlist/services', self::SERVICES);
    }

    /**
     * Which services this site has allowed.
     *
     * @return array<string> Service keys.
     * @since  3.3.48
     */
    public static function enabled(): array
    {
        $raw = (string) (\Forge12\Security\Forge12_Security::getInstance()->get_settings()[self::SETTING] ?? '');

        if ('' === trim($raw)) {
            return [];
        }

        $keys = array_filter(array_map('trim', explode(',', $raw)));

        return array_values(array_intersect($keys, array_keys(self::services())));
    }

    /**
     * The ticked services that may skip the firewall: infrastructure only.
     *
     * Also what an add-on with its own firewall stage (Pro's loader) should
     * let past, rather than enabled().
     *
     * @return array<string> Service keys.
     * @since  3.11.5
     */
    public static function waf_exempt_enabled(): array
    {
        return array_values(array_intersect(self::enabled(), self::WAF_EXEMPT));
    }

    /**
     * May this request skip the WAF, the Vulnerability Shield and the API hardening?
     *
     * True only for a ticked infrastructure service (WordPress.com, UptimeRobot),
     * proven by its published ranges. Crawlers and assistants are inspected
     * like everybody else, whether ticked or not; see WAF_EXEMPT.
     *
     * @return bool True when the visitor's address is in a ticked infrastructure service's published ranges.
     * @since  3.3.48 Every ticked service; since 3.11.5 infrastructure only.
     */
    public static function is_current_request_allowed(): bool
    {
        return self::matches('waf', self::waf_exempt_enabled());
    }

    /**
     * May this request skip the rate limit?
     *
     * True for any ticked service, crawlers and assistants included: a site that
     * is shared a lot sees many requests from the same assistant at once.
     *
     * @return bool True when the visitor's address is in a ticked service's published ranges.
     * @since  3.11.5
     */
    public static function is_current_request_rate_limit_exempt(): bool
    {
        return self::matches('rate_limit', self::enabled());
    }

    /**
     * Is the visitor's address in the published ranges of one of these services?
     *
     * @param string        $kind    Memo slot for this request.
     * @param array<string> $enabled Service keys to look at.
     * @return bool
     * @since  3.11.5
     */
    private static function matches(string $kind, array $enabled): bool
    {
        if (isset(self::$current[$kind])) {
            return self::$current[$kind];
        }

        self::$current[$kind] = false;

        if (empty($enabled)) {
            return false;
        }

        $ip = self::client_ip();

        if ('' === $ip) {
            return false;
        }

        $feeds    = BotVerification::get_ranges();
        $services = self::services();

        foreach ($enabled as $key) {
            foreach ((array) ($services[$key] ?? []) as $feed_id) {
                foreach ((array) ($feeds[$feed_id]['prefixes'] ?? []) as $cidr) {
                    if (BotVerification::ip_in_cidr($ip, (string) $cidr)) {
                        self::$current[$kind] = true;

                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * The visitor's address, through the proxy-aware resolver.
     *
     * @return string The address, or an empty string.
     * @since  3.3.48
     */
    private static function client_ip(): string
    {
        $gdpr = \Forge12\Security\Forge12_Security::getInstance()
            ->get_controller(\Forge12\Security\Controller\ControllerGDPR::class);

        if (!$gdpr) {
            return '';
        }

        $anonymizer = $gdpr->get_extension('ip_anonymizer');

        return $anonymizer ? (string) $anonymizer->get_client_ip() : '';
    }

    /**
     * Forget the verdict for this request.
     *
     * @return void
     * @since  3.3.48
     */
    public static function flush(): void
    {
        self::$current = [];
    }
}

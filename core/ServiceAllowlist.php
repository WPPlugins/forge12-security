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
        'wordpress_com' => ['wordpress-com'],
        'cloudflare'    => ['cloudflare'],
        'uptime_robot'  => ['uptimerobot'],
        'google'        => ['google-crawlers', 'google-special', 'google-user'],
        'bing'          => ['bing'],

        // Assistants and their crawlers. Their ranges have been in
        // data/bot-ip-ranges.json since the bot verification work — this only
        // maps them to a checkbox. A site that wants its own agent to reach the
        // REST API had no way to say so short of switching the whole
        // restriction off, which is what the site that asked for this did.
        //
        // Worth knowing before ticking one: this list lifts rate limiting as
        // well as the WAF, and a crawler is the one visitor a rate limit is
        // usually for. The screen says so; the grouping there keeps the two
        // kinds of entry from looking like the same decision.
        'anthropic'     => ['anthropic'],
        'openai'        => ['openai-gptbot', 'openai-searchbot', 'openai-chatgpt-user'],
        'perplexity'    => ['perplexity-bot', 'perplexity-user'],
        'duckduckgo'    => ['duckduckgo'],
    ];

    /**
     * Memoized verdict for the current request.
     *
     * @var bool|null
     */
    private static ?bool $current = null;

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
     * Does this request come from a service the operator allowed?
     *
     * @return bool True when the visitor's address is in an allowed service's published ranges.
     * @since  3.3.48
     */
    public static function is_current_request_allowed(): bool
    {
        if (null !== self::$current) {
            return self::$current;
        }

        self::$current = false;

        $enabled = self::enabled();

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
                        self::$current = true;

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
        self::$current = null;
    }
}

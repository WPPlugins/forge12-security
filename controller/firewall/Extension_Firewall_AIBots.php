<?php
/**
 * @package Forge12Security
 * @since   3.3.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\BotVerification;
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\TrustedIPs;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_AIBotHit;

/**
 * Detects AI crawlers, classifies them by purpose and records what they fetch.
 *
 * Ordinary bot detection asks "is this a bot and is it lying?". This asks a
 * different question: what is the crawler going to do with the content. A model
 * trainer, an assistant fetching a page for someone who asked about it, and an
 * AI search index all have very different consequences for a site owner, so
 * they are classified separately and can be decided on separately.
 *
 * Detection, classification, the decision and the enforcement all live here, so
 * there is exactly one code path that can block a request. Where no decision
 * has been stored for a crawler or its category, it is recorded and otherwise
 * left alone.
 *
 * @since 3.3.0
 */
class Extension_Firewall_AIBots extends BaseControllerComponent
{
    /**
     * Decision that records a crawler without interfering with it.
     *
     * @since 3.3.0
     */
    public const DECISION_MONITOR = 'monitor';

    /**
     * Decision that lets a crawler through without recording a policy action.
     *
     * @since 3.3.0
     */
    public const DECISION_ALLOW = 'allow';

    /**
     * Decision that denies the request.
     *
     * @since 3.3.0
     */
    public const DECISION_BLOCK = 'block';

    /**
     * The crawler catalog, loaded lazily from data/ai-bots.json.
     *
     * @var array|null
     */
    private ?array $catalog = null;

    /**
     * Register detection and cleanup hooks.
     *
     * Runs at priority 4 — after the WAF and IP blocking, before the generic
     * bot detection at 5, so that a request already rejected for being an
     * attack is not also counted as crawler traffic.
     *
     * @return void
     * @since  3.3.0
     */
    public function on_init(): void
    {
        add_action('plugins_loaded', [$this, 'check_ai_bot'], 4);
        add_action('f12sec_ai_bot_cleanup', [$this, 'cleanup']);
        add_filter('robots_txt', [$this, 'add_robots_rules'], 10, 2);

        if (!wp_next_scheduled('f12sec_ai_bot_cleanup')) {
            wp_schedule_event(time() + (2 * HOUR_IN_SECONDS), 'daily', 'f12sec_ai_bot_cleanup');
        }
    }

    /**
     * Drop crawler history beyond the retention window.
     *
     * @return void
     * @since  3.3.0
     */
    public function cleanup(): void
    {
        $app = Forge12_Security::getInstance();
        $days = (int) ($app->get_settings()['ai_bots_retention_days'] ?? 90);

        (new Model_AIBotHit($app))->cleanup_old($days);
    }

    /**
     * Inspect the current request and act on it if it comes from an AI crawler.
     *
     * @return void
     * @since  3.3.0
     */
    public function check_ai_bot(): void
    {
        $app = Forge12_Security::getInstance();

        if (!$app->is_module_enabled('ai_bots')) {
            return;
        }

        // Never get in the way of a logged-in administrator.
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }

        if (TrustedIPs::is_current_request_trusted()) {
            return;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized on the next line.
        $user_agent = isset($_SERVER['HTTP_USER_AGENT'])
            ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT']))
            : '';

        $bot = $this->classify($user_agent);

        if (null === $bot) {
            return;
        }

        $request_uri = isset($_SERVER['REQUEST_URI'])
            ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))
            : '';

        // Whether the crawler is who it says it is. Anyone can put ClaudeBot in
        // a header, so a rule about ClaudeBot is only worth as much as the
        // check behind the name — and the decision below is where that matters,
        // because "allow Claude" must not become "allow anyone who types it".
        // Address ranges only: this runs on every request the module sees, and
        // a reverse DNS lookup would hold each one open for as long as the
        // resolver takes. Bot detection, which an operator switches on
        // deliberately, does the full check.
        $bot['verification'] = BotVerification::verify_claim(
            BotVerification::identify($user_agent) ?? ['name' => $bot['name'], 'vendor' => $bot['vendor']],
            $this->get_client_ip(),
            false
        );

        $decision = $this->get_decision($bot);

        (new Model_AIBotHit($app))->record_hit($bot, $request_uri, $decision);

        /**
         * Fires after an AI crawler request has been classified and recorded.
         *
         * @since 3.3.0
         *
         * @param array  $bot      Bot descriptor: id, name, type, vendor, verification.
         * @param string $decision The decision applied to this request.
         * @param string $url      The requested URL.
         */
        do_action('forge12_security/ai_bots/detected', $bot, $decision, $request_uri);

        if (self::DECISION_BLOCK !== $decision) {
            return;
        }

        do_action(
            'forge12_security/log',
            'ai_bot_blocked',
            sprintf(
                /* translators: 1: crawler name, 2: crawler category */
                __('AI crawler blocked: %1$s (%2$s)', 'forge12-security'),
                $bot['name'],
                $bot['type']
            ),
            'info',
            [
                LogText::KEY => LogText::of('AI crawler blocked: %1$s (%2$s)', [$bot['name'], $bot['type']]),
                'bot_id'     => $bot['id'],
                'bot_type'   => $bot['type'],
                'user_agent' => $user_agent,
                'url'        => $request_uri,
            ]
        );

        status_header(403);
        nocache_headers();
        wp_die(
            esc_html__('This site does not allow automated AI access.', 'forge12-security'),
            esc_html__('Forbidden', 'forge12-security'),
            ['response' => 403]
        );
    }

    /**
     * The visitor's address, through the proxy-aware resolver.
     *
     * @return string The client address, or an empty string when it cannot be determined.
     * @since  3.3.46
     */
    private function get_client_ip(): string
    {
        $gdpr = Forge12_Security::getInstance()->get_controller(ControllerGDPR::class);

        if (!$gdpr) {
            return '';
        }

        $anonymizer = $gdpr->get_extension('ip_anonymizer');

        return $anonymizer ? (string) $anonymizer->get_client_ip() : '';
    }

    /**
     * Decide what to do about a crawler.
     *
     * A decision set for the individual crawler always wins over the decision
     * set for its category, so a site can refuse model training in general and
     * still let one named crawler through. Where nothing is set, the crawler is
     * recorded and otherwise left alone.
     *
     * @param array $bot Bot descriptor with id and type keys.
     * @return string One of 'allow', 'monitor' or 'block'.
     * @since  3.3.0
     */
    public function get_decision(array $bot): string
    {
        $decision  = self::DECISION_MONITOR;
        $decisions = Extension_REST_AIBots::get_stored_decisions();

        $bot_id = sanitize_key((string) ($bot['id'] ?? ''));
        $type   = sanitize_key((string) ($bot['type'] ?? ''));

        if ('' !== $bot_id && isset($decisions['bots'][$bot_id])) {
            $decision = (string) $decisions['bots'][$bot_id];
        } elseif ('' !== $type && isset($decisions['types'][$type])) {
            $decision = (string) $decisions['types'][$type];
        }

        /**
         * Filter the decision applied to an AI crawler request.
         *
         * Returning 'block' denies the request.
         *
         * @since 3.3.0
         *
         * @param string $decision The decision read from the stored policy.
         * @param array  $bot      Bot descriptor: id, name, type, vendor, verification.
         */
        $decision = apply_filters('forge12_security/ai_bots/decision', $decision, $bot);

        $allowed = [self::DECISION_ALLOW, self::DECISION_MONITOR, self::DECISION_BLOCK];

        return in_array($decision, $allowed, true) ? $decision : self::DECISION_MONITOR;
    }

    /**
     * Announce the blocked crawlers in robots.txt.
     *
     * Blocking at the request level always works but costs a request; a
     * robots.txt entry stops the compliant crawlers before they ask. Both are
     * needed: robots.txt for the ones that honour it, the 403 for the ones that
     * do not.
     *
     * @param string $output The robots.txt body produced so far.
     * @param bool   $public Whether the site is set to be indexed.
     * @return string The robots.txt body with the AI crawler rules appended.
     * @since  3.5.0
     */
    public function add_robots_rules(string $output, $public): string
    {
        if (!Forge12_Security::getInstance()->is_module_enabled('ai_bots')) {
            return $output;
        }

        $lines = [];

        foreach ($this->get_catalog() as $bot) {
            $token = trim((string) ($bot['robots_token'] ?? ''));

            if ('' === $token) {
                continue;
            }

            $descriptor = [
                'id'   => (string) ($bot['id'] ?? ''),
                'name' => (string) ($bot['name'] ?? ''),
                'type' => (string) ($bot['type'] ?? 'unknown'),
            ];

            if (self::DECISION_BLOCK !== $this->get_decision($descriptor)) {
                continue;
            }

            $lines[] = 'User-agent: ' . $token;
            $lines[] = 'Disallow: /';
            $lines[] = '';
        }

        if (empty($lines)) {
            return $output;
        }

        return rtrim($output) . "\n\n# Forge12 Security: AI crawler policy\n" . implode("\n", $lines);
    }

    /**
     * Match a User-Agent against the crawler catalog.
     *
     * @param string $user_agent The User-Agent header value.
     * @return array|null Bot descriptor with id, name, type, vendor — or null when it is not an AI crawler.
     * @since  3.3.0
     */
    public function classify(string $user_agent): ?array
    {
        if ('' === trim($user_agent)) {
            return null;
        }

        foreach ($this->get_catalog() as $bot) {
            $pattern = (string) ($bot['pattern'] ?? '');

            if ('' === $pattern) {
                continue;
            }

            $matched = !empty($bot['regex'])
                ? (bool) @preg_match('/' . $pattern . '/i', $user_agent)
                : (false !== stripos($user_agent, $pattern));

            if ($matched) {
                return [
                    'id'     => (string) ($bot['id'] ?? ''),
                    'name'   => (string) ($bot['name'] ?? ''),
                    'type'   => (string) ($bot['type'] ?? 'unknown'),
                    'vendor' => (string) ($bot['vendor'] ?? ''),
                ];
            }
        }

        return null;
    }

    /**
     * The known crawler catalog.
     *
     * Kept as data rather than code so the list can be refreshed without a
     * plugin release, in the same way the malware signatures are.
     *
     * @return array List of crawler descriptors.
     * @since  3.3.0
     */
    public function get_catalog(): array
    {
        if (null !== $this->catalog) {
            return $this->catalog;
        }

        $this->catalog = [];
        $file = F12_SECURITY_DIR . 'data/ai-bots.json';

        if (file_exists($file)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local plugin data file.
            $raw = file_get_contents($file);
            $data = json_decode((string) $raw, true);

            if (is_array($data) && !empty($data['bots']) && is_array($data['bots'])) {
                $this->catalog = $data['bots'];
            }
        }

        /**
         * Filter the AI crawler catalog.
         *
         * @since 3.3.0
         *
         * @param array $catalog List of crawler descriptors.
         */
        $this->catalog = (array) apply_filters('forge12_security/ai_bots/catalog', $this->catalog);

        return $this->catalog;
    }

    /**
     * The crawler categories, with a human readable explanation each.
     *
     * @return array<string, string> Category slug mapped to its description.
     * @since  3.3.0
     */
    public function get_types(): array
    {
        return [
            'training'  => __('Collects content to train or fine-tune AI models.', 'forge12-security'),
            'assistant' => __('Fetches a page because a person asked an AI assistant about it.', 'forge12-security'),
            'search'    => __('Indexes content for an AI-powered search or answer engine.', 'forge12-security'),
            'unknown'   => __('Identifies as an AI agent but its purpose is not documented.', 'forge12-security'),
        ];
    }
}

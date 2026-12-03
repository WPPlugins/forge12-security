<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\BotVerification;
use Forge12\Security\Core\Challenge_Flow;
use Forge12\Security\Core\Challenge_Gate;
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\RequestInput;
use Forge12\Security\Core\TrustedIPs;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_BotHit;

/**
 * Bot detection extension: does the visitor behind a crawler's name belong to
 * the vendor whose name it is using?
 *
 * The checking itself lives in {@see BotVerification}, which knows how each
 * vendor can be verified — published address ranges for the AI crawlers,
 * forward-confirmed reverse DNS for the search engines, and nothing at all for
 * the ones who document neither. This class does what happens next, and since
 * 3.3.46 it acts on one verdict only: a claim that was actively disproven.
 *
 * Before that it blocked on "not verified", which is a different thing and hit
 * the wrong traffic. ClaudeBot and GPTBot cannot be verified by reverse DNS —
 * they crawl from cloud addresses whose PTR records belong to the cloud
 * provider, when there is a PTR record at all — so with fake-bot blocking left
 * on by default, every genuine request from either was answered with a 403 and
 * a 24 hour block of the crawler's address.
 *
 * @since 3.0.0
 */
class Extension_Firewall_BotDetect extends BaseControllerComponent
{
    /**
     * Daily task that removes bot statistics beyond their retention.
     *
     * @since 3.11.5
     */
    public const STATS_CLEANUP_HOOK = 'f12sec_bot_stats_cleanup';

    /**
     * The verdict on the current request's bot claim, once one has been made.
     *
     * @var array|null
     * @since 3.3.46
     */
    private ?array $last_verification = null;

    /**
     * Extended bot patterns for User-Agent classification (name + type).
     *
     * Ported from the Pro plugin so consumers (e.g. Live Traffic) can classify
     * a request's bot type via this extension.
     *
     * @var array<string, array{string, string}>
     * @since 3.2.0
     */
    private array $extended_bot_patterns = [
        // Search engines
        'Googlebot'            => ['Googlebot', 'search_engine'],
        'Bingbot'              => ['Bingbot', 'search_engine'],
        'bingbot'              => ['Bingbot', 'search_engine'],
        'Yandex'               => ['Yandex', 'search_engine'],
        'Baiduspider'          => ['Baiduspider', 'search_engine'],
        'DuckDuckBot'          => ['DuckDuckBot', 'search_engine'],
        'Slurp'                => ['Yahoo Slurp', 'search_engine'],
        // Social
        'facebookexternalhit'  => ['Facebook', 'social'],
        'Twitterbot'           => ['Twitter', 'social'],
        'LinkedInBot'          => ['LinkedIn', 'social'],
        'WhatsApp'             => ['WhatsApp', 'social'],
        'TelegramBot'          => ['Telegram', 'social'],
        // Monitoring
        'UptimeRobot'          => ['UptimeRobot', 'monitoring'],
        'Pingdom'              => ['Pingdom', 'monitoring'],
        'StatusCake'           => ['StatusCake', 'monitoring'],
        'Site24x7'             => ['Site24x7', 'monitoring'],
        // Generic crawlers
        'bot'                  => ['Unknown Bot', 'crawler'],
        'crawl'                => ['Unknown Crawler', 'crawler'],
        'spider'               => ['Unknown Spider', 'crawler'],
        'feedfetcher'          => ['Feed Fetcher', 'crawler'],
    ];

    /**
     * Classify a User-Agent string as a bot with a name and type.
     *
     * @param string $user_agent The User-Agent string to classify.
     * @return array{is_bot: bool, bot_name: string, bot_type: string}
     * @since  3.2.0
     */
    public function classify_user_agent(string $user_agent): array
    {
        if (empty($user_agent)) {
            return ['is_bot' => false, 'bot_name' => '', 'bot_type' => ''];
        }

        foreach ($this->extended_bot_patterns as $pattern => $info) {
            if (stripos($user_agent, $pattern) !== false) {
                return [
                    'is_bot'   => true,
                    'bot_name' => $info[0],
                    'bot_type' => $info[1],
                ];
            }
        }

        return ['is_bot' => false, 'bot_name' => '', 'bot_type' => ''];
    }

    /**
     * Register the bot detection hook.
     *
     * @return void
     * @since  3.0.0
     */
    public function on_init(): void
    {
        add_action('plugins_loaded', [$this, 'check_bot'], 5);
        add_action(BotVerification::CRON_HOOK, [BotVerification::class, 'refresh_ranges']);
        add_action('admin_init', [$this, 'sync_range_refresh_schedule']);
        add_action(self::STATS_CLEANUP_HOOK, [$this, 'cleanup_bot_stats']);
        add_action('admin_init', [$this, 'sync_bot_stats_cleanup_schedule']);
    }

    /**
     * Keep the hourly task of the bot statistics scheduled.
     *
     * On admin_init, like the range refresh: a front-end request should not
     * pay for a schedule lookup. Installations that scheduled it daily move
     * to hourly: the task also writes the counters buffered in the object cache.
     *
     * @return void
     * @since  3.11.5
     */
    public function sync_bot_stats_cleanup_schedule(): void
    {
        $scheduled = wp_next_scheduled(self::STATS_CLEANUP_HOOK);

        if ($scheduled && 'hourly' !== wp_get_schedule(self::STATS_CLEANUP_HOOK)) {
            wp_clear_scheduled_hook(self::STATS_CLEANUP_HOOK);
            $scheduled = false;
        }

        if (!$scheduled) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'hourly', self::STATS_CLEANUP_HOOK);
        }
    }

    /**
     * Write buffered bot statistics and remove days beyond the retention.
     *
     * @return void
     * @since  3.11.5
     */
    public function cleanup_bot_stats(): void
    {
        $stats = $this->bot_stats();
        $stats->flush_buffer();
        $stats->cleanup_old(Model_BotHit::RETENTION_DAYS);
    }

    /**
     * The bot statistics model. Replaced in tests.
     *
     * @return Model_BotHit
     * @since  3.11.5
     */
    protected function bot_stats(): Model_BotHit
    {
        return new Model_BotHit(Forge12_Security::getInstance());
    }

    /**
     * Keep the weekly range refresh in step with the setting.
     *
     * Done on admin_init rather than on every front-end request: the schedule
     * only ever changes when somebody changes the setting, and that happens in
     * the admin.
     *
     * @return void
     * @since  3.3.46
     */
    public function sync_range_refresh_schedule(): void
    {
        $enabled   = !empty(Forge12_Security::getInstance()->get_settings()['firewall_bot_ranges_autoupdate']);
        $scheduled = wp_next_scheduled(BotVerification::CRON_HOOK);

        // Installations that scheduled the refresh while it was daily move to weekly.
        if ($enabled && $scheduled && 'weekly' !== wp_get_schedule(BotVerification::CRON_HOOK)) {
            wp_clear_scheduled_hook(BotVerification::CRON_HOOK);
            $scheduled = false;
        }

        if ($enabled && !$scheduled) {
            // Offset so that not every installation asks the same vendor at
            // the same minute.
            wp_schedule_event(time() + wp_rand(0, 24 * HOUR_IN_SECONDS), 'weekly', BotVerification::CRON_HOOK);

            return;
        }

        if (!$enabled && $scheduled) {
            wp_clear_scheduled_hook(BotVerification::CRON_HOOK);
        }
    }

    /**
     * Check the current request for bot activity and verify legitimacy.
     *
     * Skips admin users. If the User-Agent claims a bot from the verification
     * catalog, the claim is checked; a claim that was disproven is blocked when
     * the setting is on, one that could not be checked is only recorded.
     * Also uses the CrawlerDetect library for broader detection if available.
     *
     * @return void
     * @since  3.0.0
     */
    public function check_bot(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['firewall_bot_detection'])) {
            return;
        }

        // Not only wp-admin page loads: a REST call is not is_admin(), and the
        // admin interface is built out of them. Same form as the WAF, the AI
        // bot filter and the shield.
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }

        if (TrustedIPs::is_current_request_trusted()) {
            return;
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $user_agent = isset($_SERVER['HTTP_USER_AGENT'])
            ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT']))
            : '';

        if (empty($user_agent)) {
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

        // Check against known bot signatures
        $claim = BotVerification::identify($user_agent);

        if ($claim !== null) {
            // Reverse DNS only within the site-wide budget (since 3.11.5): a
            // sender with a fresh address per request made a blocking lookup
            // per request. Past the budget a DNS-only claim stays unverified,
            // which is let through like any visitor and accuses nobody.
            $result = BotVerification::verify_claim_bounded($claim, $client_ip);

            $this->last_verification = $result;

            // Counted here because only here is the verdict known. Name,
            // vendor and counters; the address is not part of it. Buffered or
            // sampled, never a row lock on every request (see Model_BotHit::record()).
            $stats  = $this->bot_stats();
            $weight = $stats->record((string) $result['claimed'], (string) $result['vendor'], (string) $result['verdict']);

            /**
             * Fires once a bot claim has been checked.
             *
             * @since 3.3.46
             *
             * @param array  $result     Verdict, method and reason.
             * @param array  $claim      The catalog entry that was checked.
             * @param string $user_agent The User-Agent header value.
             */
            do_action('forge12_security/bot/verified', $result, $claim, $user_agent);

            // Only a disproven claim is a fake bot. "We could not check" used
            // to end up here too, and that is what blocked every genuine
            // ClaudeBot and GPTBot request: neither vendor can be verified by
            // reverse DNS, so the check never succeeded and the crawler was
            // treated as an impostor. See BotVerification for the three states.
            if (BotVerification::FORGED !== $result['verdict']) {
                if (BotVerification::UNVERIFIABLE === $result['verdict']) {
                    do_action('forge12_security/log', 'bot_unverified', sprintf(
                        /* translators: %s: claimed bot name */
                        __('Bot claim could not be verified: %s', 'forge12-security'),
                        $result['claimed']
                    ), 'info', [
                        'claimed_bot' => $result['claimed'],
                        'reason'      => $result['reason'],
                        LogText::KEY  => LogText::of('Bot claim could not be verified: %s', [$result['claimed']]),
                        'user_agent'  => $user_agent,
                        'ip_hash'     => substr($ip_hash, 0, 12) . '...',
                    ]);
                }

                return;
            }

            if (!empty($settings['firewall_bot_block_fake_bots'])) {
                $this->challenge_forged_claim($result, $user_agent, $ip_hash, $client_ip, $stats, $weight);
            }

            return;
        }

        // Additional detection via CrawlerDetect library if available
        if (class_exists('\Jaybizzle\CrawlerDetect\CrawlerDetect')) {
            $crawler_detect = new \Jaybizzle\CrawlerDetect\CrawlerDetect();
            if ($crawler_detect->isCrawler($user_agent)) {
                do_action('forge12_security/log', 'bot_detected', sprintf(
                    /* translators: %s: detected crawler name */
                    __('Crawler detected: %s', 'forge12-security'),
                    $crawler_detect->getMatches()
                ), 'info', [
                    'user_agent' => $user_agent,
                    'ip_hash'    => substr($ip_hash, 0, 12) . '...',
                ]);
            }
        }
    }

    /**
     * Answer a disproven bot claim with the challenge. The address is not blocked.
     *
     * A disproven claim says the request did not come from where its User-Agent
     * says, not that a person is behind it. A translation proxy forwards the
     * User-Agent of whoever it fetches for, from its own address, so blocking
     * that address shut every visitor of the translated pages out for a day.
     *
     * What happens is decided by Challenge_Gate: a visitor who solved the check
     * holds a pass kept on this server (no cookie), one who answers wrongly too
     * often or asks too fast gets the help page, one who is shown the page again
     * and again without answering is let through, and everybody else gets the
     * challenge. The challenge ends in every case.
     *
     * Only page views and the plugin's own two forms are answered with a page.
     * A form post of the site, an AJAX call or a request for a file goes on
     * untouched, since an interstitial there destroys what was sent.
     *
     * @param array  $result     Verdict of BotVerification::verify_claim().
     * @param string $user_agent The User-Agent header value.
     * @param string $ip_hash    Hash of the client address.
     * @param string       $client_ip The client address.
     * @param Model_BotHit $stats     Bot statistics of this request.
     * @param int          $weight    What $stats->record() returned for this request.
     * @return void
     * @since  3.9.12
     */
    private function challenge_forged_claim(array $result, string $user_agent, string $ip_hash, string $client_ip, Model_BotHit $stats, int $weight): void
    {
        Challenge_Flow::run($client_ip, $user_agent, [
            'trigger'     => Challenge_Gate::TRIGGER_FAKE_BOT,
            'terminate'   => function (): void {
                $this->terminate();
            },
            'on_decision' => static function (array $decision) use ($result, $user_agent, $ip_hash, $stats, $weight): void {
                // Only a request about to be shown the challenge or the help
                // page gets here; one that holds a pass returned before.
                $stats->record_challenge((string) $result['claimed'], $weight);

                do_action('forge12_security/log', 'bot_blocked', sprintf(
                    /* translators: 1: bot name being impersonated, 2: how it was disproven */
                    __('Fake bot challenged: impersonating %1$s (disproven by %2$s)', 'forge12-security'),
                    $result['claimed'],
                    $result['method']
                ), 'warning', [
                    'claimed_bot'     => $result['claimed'],
                    'method'          => $result['method'],
                    LogText::KEY      => LogText::of('Fake bot challenged: impersonating %1$s (disproven by %2$s)', [$result['claimed'], $result['method']]),
                    'reason'          => $result['reason'],
                    'outcome'         => $decision['action'] . ':' . $decision['reason'],
                    'user_agent'      => $user_agent,
                    'ip_hash'         => substr($ip_hash, 0, 12) . '...',
                    'coalesce_window' => (int) apply_filters('forge12_security/log/coalesce_window', 300, 'bot_blocked'),
                ]);
            },
        ]);
    }
    /**
     * End the request.
     *
     * @return void
     * @since  3.9.12
     */
    protected function terminate(): void
    {
        exit;
    }

    /**
     * The verdict on the bot claim made by the current request.
     *
     * Live Traffic and the Pro plugin read this so a listing can say "verified
     * Googlebot" rather than repeating whatever the User-Agent claimed.
     *
     * @return array|null The verdict, or null when this request claimed nothing.
     * @since  3.3.46
     */
    public function get_last_verification(): ?array
    {
        return $this->last_verification;
    }
}

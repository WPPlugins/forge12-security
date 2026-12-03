<?php
/**
 * Collects bot hints for SilentShield and sends them in batches.
 *
 * Everything here is opt-in twice over: SilentShield has to be configured
 * (switch and key), and one of the two report switches has to be on. Without
 * both nothing is queued and nothing is sent.
 *
 * What is collected is deliberately small. A hostile request becomes a keyed
 * fingerprint of network prefix and User-Agent plus one of four reasons; a
 * verified good bot becomes its service name. The details array that comes
 * with a log event (User-Agent, shortened address hash) is never read here,
 * and the queue's allowlist drops anything that is not explicitly permitted.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\BotVerification;
use Forge12\Security\Core\SilentShield_Fingerprint;
use Forge12\Security\Core\SilentShield_Pepper;
use Forge12\Security\Core\SilentShield_Queue;
use Forge12\Security\Core\SilentShield_Transport_Factory;
use Forge12\Security\Forge12_Security;

class Extension_Hardening_SilentShieldSignals extends BaseControllerComponent
{
    /** Cron hook that sends the queue. */
    public const SEND_HOOK = 'f12sec_ss_send';

    /** Option holding the per-installation schedule offset. */
    public const OFFSET_OPTION = 'f12sec_ss_send_offset';

    /**
     * Log event types that become a bot hint, and the reason they carry.
     *
     * Only an event that says the visitor was refused or caught belongs here. The service takes a
     * reason without asking what it came from, and this class reads only the type, so the type has
     * to be unambiguous: bot_unverified is "could not be checked" (the genuine ClaudeBot and
     * GPTBot land there) and rate_limited_crawler is a proved crawler over the limit. Neither is
     * listed, and neither may be added.
     */
    private const REASONS = [
        'waf_blocked'        => 'waf',
        'honeypot_triggered' => 'honeypot',
        'rate_limited'       => 'rate',
        'bot_blocked'        => 'verify',
    ];

    /**
     * The event types that become a hint, for the test that fixes the decision per type.
     *
     * @return array<string, string> Event type => reason.
     */
    public static function reported_types(): array
    {
        return self::REASONS;
    }

    /** @var array<string, true> Kinds already queued in this request. */
    private static array $queued = [];

    /**
     * Hook the listeners and the send cron when reporting is switched on.
     *
     * @return void
     */
    public function on_init(): void
    {
        // A switch turned off has to take what was collected under it with it,
        // at the moment it is saved rather than at the next send.
        add_action('update_option_f12_security_settings', [$this, 'purge'], 10, 0);

        if (!$this->reports_bots() && !$this->reports_humans()) {
            // Only touches the database when something is left over: the cron
            // list is autoloaded, so this check costs nothing on a site that
            // never switched reporting on.
            if (wp_next_scheduled(self::SEND_HOOK)) {
                $this->purge();
            }

            return;
        }

        add_action('forge12_security/log', [$this, 'on_log'], 20, 4);
        add_action('forge12_security/bot/verified', [$this, 'on_bot_verified'], 10, 3);
        add_action('forge12_security/silentshield/human_verified', [$this, 'on_human_verified'], 10, 1);
        add_action(self::SEND_HOOK, [$this, 'send']);
        add_action('init', [$this, 'maybe_schedule'], 20);
    }

    /**
     * Turn a hostile log event into a bot hint.
     *
     * Only the event type is used. The description and the details array are
     * never read, so nothing a log entry carries can end up in a signal.
     *
     * @param string $type        Event type.
     * @param string $description Human-readable description (ignored).
     * @param string $severity    Severity (ignored).
     * @param array  $details     Event details (ignored).
     * @return void
     */
    public function on_log(string $type, string $description, string $severity = 'info', array $details = []): void
    {
        if (!isset(self::REASONS[$type]) || !$this->reports_bots()) {
            return;
        }

        $reason = self::REASONS[$type];
        $key    = 'bot:' . $reason;

        if (isset(self::$queued[$key])) {
            return;
        }

        $fp = SilentShield_Fingerprint::for_current_request();

        if ('' === $fp) {
            return;
        }

        self::$queued[$key] = true;

        SilentShield_Queue::add([
            'kind'   => 'bot',
            'fp'     => $fp,
            'reason' => $reason,
            'ts'     => time(),
        ]);
    }

    /**
     * Report a verified good bot by its service name.
     *
     * Only a verified claim counts. A claim that could not be checked or was
     * disproven says nothing about whether the bot is good.
     *
     * @param array  $result     Verdict, method and reason.
     * @param array  $claim      The catalog entry that was checked.
     * @param string $user_agent The User-Agent header value (ignored).
     * @return void
     */
    public function on_bot_verified(array $result, array $claim, string $user_agent): void
    {
        if (BotVerification::VERIFIED !== ($result['verdict'] ?? '') || !$this->reports_bots()) {
            return;
        }

        $name = (string) ($result['claimed'] ?? ($claim['name'] ?? ''));

        if ('' === $name || isset(self::$queued['good_bot:' . $name])) {
            return;
        }

        self::$queued['good_bot:' . $name] = true;

        SilentShield_Queue::add(['kind' => 'good_bot', 'name' => $name]);
    }

    /**
     * Report anonymous features of a login the service judged human.
     *
     * Needs its own switch. The queue's allowlist decides which features may
     * be kept; an item without any surviving feature is dropped there.
     *
     * @param array $features Feature values.
     * @return void
     */
    public function on_human_verified(array $features): void
    {
        if (!$this->reports_humans() || isset(self::$queued['human'])) {
            return;
        }

        if (SilentShield_Queue::add(['kind' => 'human', 'features' => $features])) {
            self::$queued['human'] = true;
        }
    }

    /**
     * Put the hourly send on the schedule, with a fixed per-installation offset.
     *
     * @return void
     */
    public function maybe_schedule(): void
    {
        if (wp_next_scheduled(self::SEND_HOOK)) {
            return;
        }

        $offset = (int) get_option(self::OFFSET_OPTION, 0);

        if ($offset < 1) {
            $offset = wp_rand(1, HOUR_IN_SECONDS);
            update_option(self::OFFSET_OPTION, $offset, false);
        }

        wp_schedule_event(time() + $offset, 'hourly', self::SEND_HOOK);
    }

    /**
     * Send one batch from the queue.
     *
     * Without a pepper there is no service to talk to, so nothing is sent and
     * the queue is kept. A failed send drops the batch rather than putting it
     * back: the queue is bounded, and hints that are an hour old are worth
     * less than room for new ones.
     *
     * @return void
     */
    public function send(): void
    {
        // Items of a kind whose switch is off are never sent; with both off
        // this also removes the queue and the schedule.
        $this->purge();

        if (!$this->reports_bots() && !$this->reports_humans()) {
            return;
        }

        if ('' === SilentShield_Pepper::ensure()) {
            return;
        }

        $batch = SilentShield_Queue::drain(SilentShield_Queue::MAX_BATCH);

        if ([] === $batch) {
            return;
        }

        try {
            $ok = SilentShield_Transport_Factory::get()->send_signals($batch);
        } catch (\Throwable $e) {
            // Dropped like any other failed send.
            $ok = false;
        }

        $this->record_send($batch, (bool) $ok);
    }

    /**
     * Write down what was sent, in the audit trail and for the page.
     *
     * The batch is the allowlisted one that left the site: hashes, reasons,
     * hours, a verified crawler's name, the two coarse human features. The row
     * keeps a summary and the first few items with the hash cut short, so the
     * operator can see what the service received without a copy of everything.
     *
     * @param array $batch The batch as it was handed to the transport.
     * @param bool  $ok    Whether the service accepted it.
     * @return void
     */
    private function record_send(array $batch, bool $ok): void
    {
        $count = count($batch);

        update_option(\Forge12\Security\Core\SilentShield_Status::SEND_LAST_OPTION, ['time' => time(), 'count' => $count, 'ok' => $ok], false);

        $summary = ['kinds' => [], 'reasons' => [], 'features' => [], 'crawlers' => [], 'sample' => []];

        foreach ($batch as $item) {
            $kind = (string) ($item['kind'] ?? '');
            $summary['kinds'][$kind] = ($summary['kinds'][$kind] ?? 0) + 1;

            if (isset($item['reason'])) {
                $summary['reasons'][$item['reason']] = ($summary['reasons'][$item['reason']] ?? 0) + 1;
            }

            foreach ((array) ($item['features'] ?? []) as $name => $value) {
                $summary['features'][$name][$value] = ($summary['features'][$name][$value] ?? 0) + 1;
            }

            if (isset($item['name'])) {
                $summary['crawlers'][$item['name']] = ($summary['crawlers'][$item['name']] ?? 0) + 1;
            }

            if (count($summary['sample']) < 5) {
                $summary['sample'][] = array_filter([
                    'kind'     => $kind,
                    'reason'   => $item['reason'] ?? null,
                    'hash'     => isset($item['fp']) ? substr((string) $item['fp'], 0, 12) : null,
                    'hour'     => $item['ts'] ?? null,
                    'name'     => $item['name'] ?? null,
                    'features' => $item['features'] ?? null,
                ], static fn($v) => null !== $v);
            }
        }

        $parts = [];
        foreach ($summary['kinds'] as $kind => $n) {
            $parts[] = $kind . ' ' . $n;
        }
        $kinds = implode(', ', $parts);

        if ($ok) {
            $single   = 'SilentShield: %1$d hint sent to the service (%2$s)';
            $plural   = 'SilentShield: %1$d hints sent to the service (%2$s)';
            /* translators: 1: number of items, 2: kinds and counts such as "bot 3, good_bot 1" */
            $message  = sprintf(_n('SilentShield: %1$d hint sent to the service (%2$s)', 'SilentShield: %1$d hints sent to the service (%2$s)', (int) $count, 'forge12-security'), $count, $kinds);
            $event    = 'silentshield_signals_sent';
            $severity = 'info';
        } else {
            $single   = 'SilentShield: %1$d hint could not be sent and was dropped (%2$s)';
            $plural   = 'SilentShield: %1$d hints could not be sent and were dropped (%2$s)';
            /* translators: 1: number of items, 2: kinds and counts such as "bot 3, good_bot 1" */
            $message  = sprintf(_n('SilentShield: %1$d hint could not be sent and was dropped (%2$s)', 'SilentShield: %1$d hints could not be sent and were dropped (%2$s)', (int) $count, 'forge12-security'), $count, $kinds);
            $event    = 'silentshield_signals_failed';
            $severity = 'warning';
        }

        do_action('forge12_security/log', $event, $message, $severity, [
            \Forge12\Security\Core\LogText::KEY => \Forge12\Security\Core\LogText::plural($single, $plural, (int) $count, [$count, $kinds]),
            'summary' => $summary,
            'count'   => $count,
        ]);
    }

    /**
     * Remove what the current switches no longer allow.
     *
     * Both switches off (or SilentShield not configured): the send cron and
     * the whole queue go. One switch off: the items of that kind go.
     *
     * @return void
     */
    public function purge(): void
    {
        $bots   = $this->reports_bots();
        $humans = $this->reports_humans();

        if (!$bots && !$humans) {
            wp_clear_scheduled_hook(self::SEND_HOOK);
            delete_option(SilentShield_Queue::OPTION);

            return;
        }

        $drop = [];

        if (!$bots) {
            $drop = ['bot', 'good_bot'];
        }

        if (!$humans) {
            $drop[] = 'human';
        }

        if ([] === $drop) {
            return;
        }

        $queue = get_option(SilentShield_Queue::OPTION, []);

        if (!is_array($queue) || [] === $queue) {
            return;
        }

        $kept = array_values(array_filter($queue, static function ($item) use ($drop): bool {
            return is_array($item) && !in_array($item['kind'] ?? '', $drop, true);
        }));

        if (count($kept) !== count($queue)) {
            update_option(SilentShield_Queue::OPTION, $kept, false);
        }
    }

    /**
     * Forget which kinds were queued in this request (tests).
     *
     * @return void
     */
    public static function reset_for_tests(): void
    {
        self::$queued = [];
    }

    /**
     * Whether SilentShield is switched on and has a key.
     *
     * Same condition as Extension_Hardening_SilentShield::is_configured().
     *
     * @return bool
     */
    private function is_configured(): bool
    {
        $s = Forge12_Security::getInstance()->get_settings();

        return !empty($s['hardening_silentshield_enabled']) && !empty($s['hardening_silentshield_api_key']);
    }

    /**
     * Whether bot hints may be collected.
     *
     * @return bool
     */
    private function reports_bots(): bool
    {
        return $this->is_configured()
            && !empty(Forge12_Security::getInstance()->get_settings()['hardening_silentshield_report_bots']);
    }

    /**
     * Whether human features may be collected.
     *
     * @return bool
     */
    private function reports_humans(): bool
    {
        return $this->is_configured()
            && !empty(Forge12_Security::getInstance()->get_settings()['hardening_silentshield_report_humans']);
    }
}

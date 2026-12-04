<?php
/**
 * What the SilentShield page shows: the state of the connection, the list, the
 * reports and the recent activity, gathered from what the plugin already keeps.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_SecurityLog;

if (!defined('ABSPATH')) { exit; }

/**
 * Read-only. Nothing here talks to the service or writes anything.
 */
final class SilentShield_Status
{
    /** Option holding the outcome of the last send: time, count, ok. */
    public const SEND_LAST_OPTION = 'f12sec_ss_send_last';

    /** Option holding the outcome of the last list fetch: time, status, detail. */
    public const FEED_LAST_OPTION = 'f12sec_ss_feed_last';

    /** Days shown in the activity chart. */
    public const ACTIVITY_DAYS = 14;

    /** Most log rows read for the chart; a busy site stops here, the totals say "at least". */
    private const ROW_CAP = 5000;

    /**
     * Gate events, and the bucket each belongs to in the chart.
     */
    private const ACTIVITY_EVENTS = [
        'silentshield_would_block'      => 'would',
        'silentshield_would_challenge'  => 'would',
        'silentshield_blocked'          => 'blocked',
        'silentshield_challenged'       => 'challenged',
        'silentshield_block_downgraded' => 'challenged',
        'silentshield_skipped'          => 'passed',
    ];

    /** Events written about what the plugin sent to or fetched from the service. */
    private const TRAFFIC_EVENTS = [
        'silentshield_signals_sent',
        'silentshield_signals_failed',
        'silentshield_feed_updated',
        'silentshield_pepper_fetched',
        'silentshield_service_paused',
        'silentshield_unchecked',
        'silentshield_exchange',
    ];

    /**
     * Everything the page needs in one answer.
     *
     * @return array
     */
    public static function collect(): array
    {
        $s = Forge12_Security::getInstance()->get_settings();

        return [
            'now'        => time(),
            'debug_until' => SilentShield_Debug::until(),
            'configured' => [
                'enabled'     => !empty($s['hardening_silentshield_enabled']),
                'website_key' => !empty($s['hardening_silentshield_api_key']),
                'server_key'  => !empty($s['hardening_silentshield_server_key']),
            ],
            'switches'   => [
                'report_bots'   => !empty($s['hardening_silentshield_report_bots']),
                'report_humans' => !empty($s['hardening_silentshield_report_humans']),
                'use_feed'      => !empty($s['hardening_silentshield_use_feed']),
                'feed_mode'     => 'enforce' === ($s['hardening_silentshield_feed_mode'] ?? 'log') ? 'enforce' : 'log',
            ],
            'connection' => self::connection(),
            'diagnosis'  => SilentShield_Diagnosis::stored(),
            'feed'       => self::feed(),
            'reports'    => self::reports(),
            'activity'   => self::activity(),
            'traffic'    => self::traffic(),
            'unchecked'  => self::unchecked(),
        ];
    }

    /**
     * The latest warning that logins were let through without the behaviour check.
     *
     * Only the last 24 hours count; older warnings are in the log, not on the page.
     * The reason is the code the login check wrote (quota|paused|key|rate|service|unreadable).
     *
     * @return array{time: int, reason: string}|null
     * @since  3.11.7
     */
    private static function unchecked(): ?array
    {
        global $wpdb;

        $table = (new Model_SecurityLog(Forge12_Security::getInstance()))->get_table_name();
        $since = gmdate('Y-m-d H:i:s', time() - DAY_IN_SECONDS);

        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is the plugin's own table.
        $row = $wpdb->get_row($wpdb->prepare(
            "SELECT details, created_at FROM $table WHERE event_type = %s AND created_at >= %s ORDER BY id DESC LIMIT 1",
            'silentshield_unchecked',
            $since
        ), ARRAY_A);

        if (!is_array($row)) {
            return null;
        }

        $details = json_decode((string) $row['details'], true);
        $details = is_array($details) ? $details : [];

        return [
            'time'   => (int) strtotime($row['created_at'] . ' UTC'),
            'reason' => sanitize_key((string) ($details['reason'] ?? '')),
        ];
    }

    /**
     * The pepper, the pauses and what the service said about the agreement.
     *
     * @return array
     */
    private static function connection(): array
    {
        $now    = time();
        $pepper = get_option(SilentShield_Pepper::OPTION, []);
        $pauses = get_option(SilentShield_Transport_Http::PAUSE_OPTION, []);
        $active = [];

        if (is_array($pauses)) {
            foreach ($pauses as $endpoint => $until) {
                if ((int) $until > $now) {
                    $active[(string) $endpoint] = (int) $until;
                }
            }
        }

        return [
            'avv_required'     => SilentShield_Transport_Http::avv_required(),
            'paused'           => $active,
            'pepper_until'     => is_array($pepper) ? (int) ($pepper['valid_until'] ?? 0) : 0,
            'pepper_failed_at' => (int) get_option(SilentShield_Pepper::FAILURE_OPTION, 0),
        ];
    }

    /**
     * The stored list: how old, how many, and how the last fetch went.
     *
     * @return array
     */
    private static function feed(): array
    {
        $meta = get_option(SilentShield_Feed::OPTION_META, []);
        $meta = is_array($meta) ? $meta : [];
        $list = get_option(SilentShield_Feed::OPTION_FEED, []);
        $list = is_array($list) ? $list : [];
        $now  = time();

        $counts = ['block' => 0, 'challenge' => 0];
        foreach ($list as $entry) {
            if (is_array($entry) && (int) ($entry['exp'] ?? 0) >= $now && isset($counts[$entry['level'] ?? ''])) {
                $counts[$entry['level']]++;
            }
        }

        $last = get_option(self::FEED_LAST_OPTION, []);

        return [
            'has_list' => SilentShield_Feed::has_current_list(),
            // A list was stored and has run out: it is not used any more, which is not the same as having none.
            'expired'  => (int) ($meta['expires'] ?? 0) > 0 && !SilentShield_Feed::has_current_list(),
            'seq'      => (int) ($meta['seq'] ?? 0),
            'issued'   => (int) ($meta['issued'] ?? 0),
            'expires'  => (int) ($meta['expires'] ?? 0),
            'entries'  => $counts,
            'last'     => is_array($last) && isset($last['time']) ? [
                'time'   => (int) $last['time'],
                'status' => (string) ($last['status'] ?? ''),
                'detail' => (string) ($last['detail'] ?? ''),
            ] : null,
        ];
    }

    /**
     * What waits to be sent, and the outcome of the last send.
     *
     * @return array
     */
    private static function reports(): array
    {
        $queue = get_option(SilentShield_Queue::OPTION, []);
        $last  = get_option(self::SEND_LAST_OPTION, []);

        return [
            'queued' => is_array($queue) ? count($queue) : 0,
            'last'   => is_array($last) && isset($last['time']) ? [
                'time'  => (int) $last['time'],
                'count' => (int) ($last['count'] ?? 0),
                'ok'    => !empty($last['ok']),
            ] : null,
        ] + self::sent_summary();
    }

    /**
     * What was sent over the last days, read from the audit rows written at each send.
     *
     * Only counts and coarse values: hints per day, the reasons they carried and the
     * browser families of human logins. Nothing here is a hash.
     *
     * @return array{days: array<int, array{day: string, count: int}>, total: int, reasons: array<string,int>, browsers: array<string,int>}
     */
    private static function sent_summary(): array
    {
        global $wpdb;

        $days = [];
        for ($i = self::ACTIVITY_DAYS - 1; $i >= 0; $i--) {
            $days[gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS)] = 0;
        }

        $table = (new Model_SecurityLog(Forge12_Security::getInstance()))->get_table_name();
        $since = gmdate('Y-m-d H:i:s', time() - self::ACTIVITY_DAYS * DAY_IN_SECONDS);

        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is the plugin's own table.
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT details, created_at FROM $table WHERE event_type = %s AND created_at >= %s ORDER BY id DESC LIMIT %d",
            'silentshield_signals_sent',
            $since,
            self::ROW_CAP
        ), ARRAY_A);

        $total    = 0;
        $reasons  = [];
        $browsers = [];

        foreach ((array) $rows as $row) {
            $details = json_decode((string) $row['details'], true);
            $details = is_array($details) ? $details : [];
            $day     = substr((string) $row['created_at'], 0, 10);
            $count   = max(0, (int) ($details['count'] ?? 0));

            if (!isset($days[$day])) {
                continue;
            }

            $days[$day] += $count;
            $total      += $count;

            $summary = isset($details['summary']) && is_array($details['summary']) ? $details['summary'] : [];

            foreach ((array) ($summary['reasons'] ?? []) as $reason => $n) {
                $reasons[(string) $reason] = ($reasons[(string) $reason] ?? 0) + (int) $n;
            }

            foreach ((array) (($summary['features'] ?? [])['ua_family'] ?? []) as $family => $n) {
                $browsers[(string) $family] = ($browsers[(string) $family] ?? 0) + (int) $n;
            }
        }

        $series = [];
        foreach ($days as $day => $count) {
            $series[] = ['day' => $day, 'count' => $count];
        }

        arsort($reasons);
        arsort($browsers);

        return ['days' => $series, 'total' => $total, 'reasons' => $reasons, 'browsers' => $browsers];
    }

    /**
     * What the gate did over the last days: counts per day and the latest rows.
     *
     * A row the log folded repeats into carries `occurrences`; it counts that many.
     *
     * @return array
     */
    private static function activity(): array
    {
        global $wpdb;

        $days = [];
        for ($i = self::ACTIVITY_DAYS - 1; $i >= 0; $i--) {
            $days[gmdate('Y-m-d', time() - $i * DAY_IN_SECONDS)] = ['would' => 0, 'blocked' => 0, 'challenged' => 0, 'passed' => 0];
        }

        $totals = ['would' => 0, 'blocked' => 0, 'challenged' => 0, 'passed' => 0];
        $recent = [];
        $table  = (new Model_SecurityLog(Forge12_Security::getInstance()))->get_table_name();
        $since  = gmdate('Y-m-d H:i:s', time() - self::ACTIVITY_DAYS * DAY_IN_SECONDS);
        $marks  = implode(',', array_fill(0, count(self::ACTIVITY_EVENTS), '%s'));

        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is the plugin's own table, $marks only placeholders.
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT event_type, description, details, created_at FROM $table WHERE event_type IN ($marks) AND created_at >= %s ORDER BY id DESC LIMIT %d",
            array_merge(array_keys(self::ACTIVITY_EVENTS), [$since, self::ROW_CAP])
        ), ARRAY_A);

        foreach ((array) $rows as $row) {
            $bucket  = self::ACTIVITY_EVENTS[$row['event_type']] ?? null;
            $details = json_decode((string) $row['details'], true);
            $details = is_array($details) ? $details : [];
            $count   = max(1, (int) ($details['occurrences'] ?? 1));
            $day     = substr((string) $row['created_at'], 0, 10);

            if (null === $bucket || !isset($days[$day])) {
                continue;
            }

            $days[$day][$bucket] += $count;
            $totals[$bucket]     += $count;

            if (count($recent) < 10) {
                $recent[] = [
                    'time'        => (int) strtotime($row['created_at'] . ' UTC'),
                    'event_type'  => $row['event_type'],
                    'description' => LogText::render((string) $row['description'], $details),
                    'count'       => $count,
                ];
            }
        }

        $series = [];
        foreach ($days as $day => $buckets) {
            $series[] = ['day' => $day] + $buckets;
        }

        return [
            'days'   => $series,
            'totals' => $totals,
            'recent' => $recent,
            'capped' => is_array($rows) && count($rows) >= self::ROW_CAP,
        ];
    }

    /**
     * The latest rows about what was sent to, or fetched from, the service.
     *
     * @return array
     */
    private static function traffic(): array
    {
        global $wpdb;

        $table = (new Model_SecurityLog(Forge12_Security::getInstance()))->get_table_name();
        $marks = implode(',', array_fill(0, count(self::TRAFFIC_EVENTS), '%s'));

        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is the plugin's own table, $marks only placeholders.
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT event_type, severity, description, details, created_at FROM $table WHERE event_type IN ($marks) ORDER BY id DESC LIMIT 15",
            self::TRAFFIC_EVENTS
        ), ARRAY_A);

        $out = [];
        foreach ((array) $rows as $row) {
            $details = json_decode((string) $row['details'], true);
            $details = is_array($details) ? $details : [];

            $out[] = [
                'time'        => (int) strtotime($row['created_at'] . ' UTC'),
                'event_type'  => $row['event_type'],
                'severity'    => $row['severity'],
                'description' => LogText::render((string) $row['description'], $details),
                'summary'     => isset($details['summary']) && is_array($details['summary']) ? $details['summary'] : null,
            ];
        }

        return $out;
    }
}

<?php
/**
 * @package Forge12Security
 * @since   3.3.34
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Whether the scheduler this plugin depends on actually fires.
 *
 * WP-Cron is not a scheduler that runs; it is a list somebody has to come and
 * read. On a site with no visitors nobody comes, and on a site behind HTTP
 * auth, a staging password or a firewall the request that would come is
 * swallowed. That matters more here than in most plugins: the scan is
 * deliberately interruptible and books its own continuation as a cron event.
 * Where cron does not fire, a paused scan stays paused — honestly reported as
 * "paused", and forever.
 *
 * A beat is proof of a caller, and its age is the rate. With DISABLE_WP_CRON
 * set the two are separate questions and have to be answered separately: a
 * heartbeat seven hours old means something outside is running the schedule
 * far too slowly, not that nothing took over. Telling an operator whose scan
 * has just finished that nothing this plugin schedules is happening is how a
 * diagnostic loses the reader it needs.
 *
 * Reading DISABLE_WP_CRON answers nothing, which is why this class does not
 * stop there: the recommended setup *sets* that constant and has a server cron
 * call wp-cron.php instead. The question is not whether the built-in mechanism
 * is switched off but whether anything replaced it, and the only honest way to
 * know is to own an event and see whether it ever ran.
 *
 * There is deliberately no loopback test. Fetching our own wp-cron.php fails on
 * plenty of hosts where cron works perfectly — outbound requests to the site's
 * own hostname, DNS pointing at a public IP, a load balancer that will not
 * hairpin. Such a test can only ever produce "unknown", never "broken", and a
 * diagnostic that cries wolf gets switched off.
 *
 * @since 3.3.34
 */
class CronHealth
{
    /**
     * Our own event. What is being measured is whether this ever fires.
     *
     * @var string
     */
    public const HOOK = 'f12sec_cron_heartbeat';

    /**
     * When the heartbeat last fired. Autoloaded: a single integer, read on
     * admin requests.
     *
     * @var string
     */
    public const BEAT_OPTION = 'f12sec_cron_last_beat';

    /**
     * When we started expecting a beat. Without it, a site updated ten minutes
     * ago looks exactly like a site whose cron is dead.
     *
     * @var string
     */
    public const WATCH_OPTION = 'f12sec_cron_watch_since';

    /**
     * How often the heartbeat is scheduled, in seconds.
     *
     * @var int
     */
    private const INTERVAL = 3600; // hourly

    /**
     * How many intervals may pass before a missing beat means something.
     *
     * Three is deliberate. WP-Cron is imprecise by design — an hourly event on
     * a quiet site easily runs ninety minutes late — and a tight threshold
     * would report every low-traffic site as broken.
     *
     * @var int
     */
    private const STALE_FACTOR = 3;

    /**
     * How long a beat may be missing before the caller behind it is treated
     * as gone rather than merely slow, in seconds.
     *
     * With DISABLE_WP_CRON in force a beat can only have come from outside:
     * page loads do not spawn the scheduler when that constant is set. So a
     * beat, however old, is proof that something took the job on. Thirty-six
     * hours leaves a nightly cron — a common setting on shared hosting, and
     * far too slow for this plugin, but not nothing — a full margin before it
     * is called dead.
     *
     * @var int
     * @since 3.3.38
     */
    private const CALLER_GONE_AFTER = 129600;

    /**
     * How late another event has to be before it counts as stuck, in seconds.
     *
     * Generous for the same reason: an event due ten minutes ago is normal.
     *
     * @var int
     */
    private const OVERDUE_GRACE = 3600;

    /**
     * The report for this request, so several callers cost one measurement.
     *
     * @var array|null
     */
    private static ?array $cache = null;

    /**
     * Register the heartbeat.
     *
     * The handler goes on at load time because wp-cron.php fires its due hooks
     * after the load has finished; the scheduling waits for `init` so it cannot
     * run before the custom schedules are registered.
     *
     * @return void
     * @since  3.3.34
     */
    public static function boot(): void
    {
        add_action(self::HOOK, [self::class, 'beat']);
        add_action('init', [self::class, 'schedule'], 20);
    }

    /**
     * Make sure the heartbeat sits on the schedule.
     *
     * @return void
     * @since  3.3.34
     */
    public static function schedule(): void
    {
        if (!wp_next_scheduled(self::HOOK)) {
            // Five minutes out rather than an hour: the first beat is what
            // turns "unknown" into an answer, and an hour of waiting means the
            // first scan report has nothing to say.
            wp_schedule_event(time() + 300, 'hourly', self::HOOK);
        }

        if (!get_option(self::WATCH_OPTION)) {
            add_option(self::WATCH_OPTION, time(), '', true);
        }
    }

    /**
     * Record that cron reached us.
     *
     * @return void
     * @since  3.3.34
     */
    public static function beat(): void
    {
        self::$cache = null;

        update_option(self::BEAT_OPTION, time(), true);
    }

    /**
     * Start the clock again and schedule the heartbeat.
     *
     * Belongs on activation. A site that was switched off for a week comes back
     * with a week-old beat and a months-old watch clock, which reads exactly
     * like a dead cron — and the one thing this check must not do is accuse a
     * working host on its first request.
     *
     * @return void
     * @since  3.3.34
     */
    public static function restart_watch(): void
    {
        delete_option(self::BEAT_OPTION);
        update_option(self::WATCH_OPTION, time(), true);

        self::$cache = null;

        if (!wp_next_scheduled(self::HOOK)) {
            wp_schedule_event(time() + 300, 'hourly', self::HOOK);
        }
    }

    /**
     * Remove the heartbeat and everything it recorded.
     *
     * @return void
     * @since  3.3.34
     */
    public static function unschedule(): void
    {
        wp_clear_scheduled_hook(self::HOOK);

        delete_option(self::BEAT_OPTION);
        delete_option(self::WATCH_OPTION);

        self::$cache = null;
    }

    /**
     * Forget this request's measurement.
     *
     * @return void
     * @since  3.3.34
     */
    public static function flush(): void
    {
        self::$cache = null;
    }

    /**
     * Is the scheduler in the state that breaks the scanner?
     *
     * @return bool True only when measured, never when merely unproven.
     * @since  3.3.34
     */
    public static function is_critical(): bool
    {
        return 'critical' === self::report()['state'];
    }

    /**
     * What is known about the scheduler on this site.
     *
     * @return array {
     *     @type string    $state          good, ok, unknown, warning or critical.
     *     @type string    $severity       success, info, warning or error — for the scan log.
     *     @type string    $summary        One sentence naming the state.
     *     @type bool|null $healthy        Whether cron fires; null while unproven.
     *     @type string    $mechanism      external, alternate or wp.
     *     @type int|null  $last_beat      Unix time of the last heartbeat.
     *     @type int|null  $beat_age       Seconds since it, null if there never was one.
     *     @type int       $watching_since Unix time we started expecting beats.
     *     @type int       $overdue_events How many other events are stuck.
     *     @type array     $overdue_hooks  The first few of their names.
     *     @type array     $constants      The wp-config switches involved.
     *     @type array     $notes          Extra sentences, worst first.
     * }
     * @since 3.3.34
     */
    public static function report(): array
    {
        if (null !== self::$cache) {
            return self::$cache;
        }

        $overdue = self::overdue_events();

        return self::$cache = self::evaluate([
            'disable_wp_cron'   => defined('DISABLE_WP_CRON') && DISABLE_WP_CRON,
            'alternate_wp_cron' => defined('ALTERNATE_WP_CRON') && ALTERNATE_WP_CRON,
            'last_beat'         => (int) get_option(self::BEAT_OPTION, 0),
            'watching_since'    => (int) get_option(self::WATCH_OPTION, 0),
            'overdue_events'    => $overdue['count'],
            'overdue_hooks'     => $overdue['hooks'],
        ]);
    }

    /**
     * Judge a set of gathered facts.
     *
     * Separate from report() because the two constants involved cannot be
     * changed at runtime: a test that has to redefine DISABLE_WP_CRON to reach
     * three of the four states cannot be written at all, and three of four
     * states left unproven is where this kind of check goes wrong.
     *
     * @param array $facts {
     *     @type bool  $disable_wp_cron   Whether DISABLE_WP_CRON is in force.
     *     @type bool  $alternate_wp_cron Whether ALTERNATE_WP_CRON is in force.
     *     @type int   $last_beat         Unix time of the last heartbeat, 0 for never.
     *     @type int   $watching_since    Unix time we started expecting beats.
     *     @type int   $overdue_events    How many other events are stuck.
     *     @type array $overdue_hooks     Names of some of them.
     *     @type int   $now               Reference time; defaults to now.
     * }
     * @return array The report described by {@see report()}.
     * @since  3.3.34
     */
    public static function evaluate(array $facts): array
    {
        $disabled  = !empty($facts['disable_wp_cron']);
        $alternate = !empty($facts['alternate_wp_cron']);
        $now       = (int) ($facts['now'] ?? time());
        $last_beat = (int) ($facts['last_beat'] ?? 0);
        $watching  = (int) ($facts['watching_since'] ?? 0);

        if ($watching <= 0) {
            // Nobody started the clock yet. Treat this moment as the start
            // rather than judging against a zero timestamp.
            $watching = $now;
        }

        $stale_after = self::INTERVAL * self::STALE_FACTOR;
        $beat_age    = $last_beat > 0 ? max(0, $now - $last_beat) : null;
        $beating     = null !== $beat_age && $beat_age < $stale_after;
        $waited      = $now - $watching;

        // A site updated ten minutes ago has not had time to prove anything.
        // Saying so is the difference between a diagnostic and a guess.
        $proven = $beating || $waited >= $stale_after;

        $report = [
            'state'          => 'unknown',
            'severity'       => 'info',
            'summary'        => '',
            'healthy'        => $proven ? $beating : null,
            'mechanism'      => $disabled ? 'external' : ($alternate ? 'alternate' : 'wp'),
            'last_beat'      => $last_beat > 0 ? $last_beat : null,
            'beat_age'       => $beat_age,
            'watching_since' => $watching,
            'overdue_events' => (int) ($facts['overdue_events'] ?? 0),
            'overdue_hooks'  => (array) ($facts['overdue_hooks'] ?? []),
            'constants'      => [
                'DISABLE_WP_CRON'   => $disabled,
                'ALTERNATE_WP_CRON' => $alternate,
            ],
            'notes'          => [],
        ];

        return self::interpret($report, $beating, $proven, $now);
    }

    /**
     * Events that were due and are still sitting there.
     *
     * Our own hook is left out: a fresh beat means it just ran, and a stale one
     * is already the headline rather than a second finding.
     *
     * @return array{count: int, hooks: array<int, string>}
     * @since  3.3.34
     */
    private static function overdue_events(): array
    {
        if (!function_exists('_get_cron_array')) {
            return ['count' => 0, 'hooks' => []];
        }

        $cron = _get_cron_array();

        if (!is_array($cron)) {
            return ['count' => 0, 'hooks' => []];
        }

        $cutoff = time() - self::OVERDUE_GRACE;
        $count  = 0;
        $hooks  = [];

        foreach ($cron as $timestamp => $events) {
            if ((int) $timestamp > $cutoff || !is_array($events)) {
                continue;
            }

            foreach (array_keys($events) as $hook) {
                if (self::HOOK === $hook) {
                    continue;
                }

                $count++;

                if (count($hooks) < 5 && !in_array((string) $hook, $hooks, true)) {
                    $hooks[] = (string) $hook;
                }
            }
        }

        return ['count' => $count, 'hooks' => $hooks];
    }

    /**
     * Turn the measurement into the four states an operator can act on.
     *
     * DISABLE_WP_CRON on its own is not a verdict in either direction: with a
     * server cron behind it, it is the recommended setup and the best of the
     * four; without one, nothing this plugin schedules ever runs.
     *
     * @param array $report  The gathered figures.
     * @param bool  $beating Whether a recent heartbeat exists.
     * @param bool  $proven  Whether enough time has passed to judge.
     * @param int   $now     Reference time.
     * @return array The report with state, severity, summary and notes filled in.
     * @since  3.3.34
     */
    private static function interpret(array $report, bool $beating, bool $proven, int $now): array
    {
        $disabled = $report['constants']['DISABLE_WP_CRON'];
        $ago      = null === $report['beat_age'] ? '' : human_time_diff($report['last_beat'], $now);

        if (!$proven) {
            $report['state']    = 'unknown';
            $report['severity'] = 'info';
            $report['summary']  = __('WP-Cron — not measured yet. The heartbeat needs a few hours before its absence means anything.', 'forge12-security');

            return $report;
        }

        if ($disabled && $beating) {
            $report['state']    = 'good';
            $report['severity'] = 'success';
            $report['summary']  = sprintf(
                /* translators: %s: human-readable interval, e.g. "12 minutes" */
                __('WP-Cron — built-in scheduler off, server cron working (last run %s ago). This is the recommended setup.', 'forge12-security'),
                $ago
            );
        } elseif ($disabled && null !== $report['beat_age'] && $report['beat_age'] < self::CALLER_GONE_AFTER) {
            // Something is running the schedule. With DISABLE_WP_CRON set,
            // nothing else could have produced a beat — page loads do not
            // spawn the scheduler when that constant is in force. Saying
            // "nothing took over" here is simply false, and it was: reported
            // from a customer's site whose scan had just run, against a
            // message telling them nothing this plugin schedules happens.
            //
            // What is actually wrong is the rate. This plugin books its own
            // continuation as a cron event, so a scan that pauses waits for
            // the next run, and a schedule that turns up once a night makes
            // a paused scan take nights.
            $report['state']    = 'warning';
            $report['severity'] = 'warning';
            $report['summary']  = sprintf(
                /* translators: %s: human-readable interval, e.g. "7 hours" */
                __('WP-Cron — the built-in scheduler is off and something outside is running the schedule, but it last did so %s ago instead of hourly. Scheduled work happens at that rate: a scan that pauses waits that long to be picked up again, and reports go out late.', 'forge12-security'),
                $ago
            );

            $report['notes'][] = [
                'severity' => 'warning',
                'message'  => __('Either the cron job is set to a long interval — every five minutes is what the scanner is built for — or most of its calls are not arriving. A caller that is being blocked or rate-limited looks exactly like this from here.', 'forge12-security'),
            ];
        } elseif ($disabled) {
            $report['state']    = 'critical';
            $report['severity'] = 'error';
            $report['summary']  = null === $report['beat_age']
                ? __('WP-Cron is switched off in wp-config.php and nothing took over: the scheduled heartbeat has never run once. Nothing this plugin schedules is happening — a scan stops where it pauses, and reports are never sent.', 'forge12-security')
                : sprintf(
                    /* translators: %s: human-readable interval, e.g. "4 days" */
                    __('WP-Cron is switched off in wp-config.php and whatever was running the schedule has stopped: the heartbeat last ran %s ago. Nothing this plugin schedules is happening — a scan stops where it pauses, and reports are never sent.', 'forge12-security'),
                    $ago
                );

            $report['notes'][] = [
                'severity' => 'warning',
                'message'  => __('Either add a server cron that calls wp-cron.php every five minutes, or remove DISABLE_WP_CRON from wp-config.php so WordPress runs the schedule on page loads again.', 'forge12-security'),
            ];
        } elseif ($beating) {
            $report['state']    = 'ok';
            $report['severity'] = 'success';
            $report['summary']  = sprintf(
                /* translators: %s: human-readable interval, e.g. "12 minutes" */
                __('WP-Cron — firing (last run %s ago).', 'forge12-security'),
                $ago
            );

            $report['notes'][] = [
                'severity' => 'info',
                'message'  => __('It runs on page loads, so its timing follows the traffic. A server cron calling wp-cron.php every five minutes is steadier and keeps the work out of a visitor request.', 'forge12-security'),
            ];
        } else {
            $report['state']    = 'warning';
            $report['severity'] = 'warning';
            $report['summary']  = null === $report['beat_age']
                ? __('WP-Cron — the scheduled heartbeat has never run. Either this site gets almost no traffic, or the request to wp-cron.php is being blocked; scheduled scans and reports are not happening.', 'forge12-security')
                : sprintf(
                    /* translators: %s: human-readable interval, e.g. "4 days" */
                    __('WP-Cron — the scheduled heartbeat last ran %s ago, far later than the hour it is scheduled for. Either this site gets almost no traffic, or the request to wp-cron.php is being blocked.', 'forge12-security'),
                    $ago
                );
        }

        if ($report['constants']['ALTERNATE_WP_CRON']) {
            $report['notes'][] = [
                'severity' => 'info',
                'message'  => __('ALTERNATE_WP_CRON is set. It works, but it hangs scheduled work off visitor requests through a redirect and sits badly with page caching.', 'forge12-security'),
            ];
        }

        // Only worth saying while the heartbeat itself is fine: where cron is
        // dead, every event is overdue and the count adds nothing.
        if ($beating && $report['overdue_events'] > 0) {
            $report['notes'][] = [
                'severity' => 'warning',
                'message'  => sprintf(
                    /* translators: 1: number of events, 2: comma-separated hook names */
                    _n(
                        '%1$d scheduled event is more than an hour overdue although cron is running (%2$s). An event that keeps failing stays on the schedule and never completes.',
                        '%1$d scheduled events are more than an hour overdue although cron is running (%2$s). An event that keeps failing stays on the schedule and never completes.',
                        $report['overdue_events'],
                        'forge12-security'
                    ),
                    $report['overdue_events'],
                    implode(', ', $report['overdue_hooks'])
                ),
            ];
        }

        return $report;
    }
}

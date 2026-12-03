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
     * The fatal error that last ended a cron run: time, message, file, line.
     *
     * @var string
     * @since 3.9.5
     */
    public const DEATH_OPTION = 'f12sec_cron_last_death';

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
     * How far ahead of the clock the cron lock may be dated before it counts as stuck, in seconds.
     *
     * A lock is the time at which a run started, so a working one is never
     * ahead of now. A few minutes of slack cover a clock that was stepped back
     * by NTP; beyond that something wrote a date that will keep every run out.
     *
     * @var int
     * @since 3.9.4
     */
    private const LOCK_SKEW = 300;

    /**
     * Filters that make WordPress see a different schedule than the stored one.
     *
     * Any callback on these can answer "nothing is due" for every request, which
     * is indistinguishable from a cron that never fires.
     *
     * @var string[]
     * @since 3.9.4
     */
    private const SILENCING_FILTERS = ['pre_get_ready_cron_jobs', 'pre_option_cron'];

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

        // A cron run that dies on one event leaves nothing behind where
        // display_errors is off: no page to show it on, and a log somebody has
        // to have switched on. wp-cron.php defines DOING_CRON before it loads
        // WordPress, so this is known by the time the plugin is included.
        if (function_exists('wp_doing_cron') && wp_doing_cron()) {
            register_shutdown_function([self::class, 'record_death']);
        }
    }

    /**
     * Remember the fatal error that ended a cron run, if one did.
     *
     * @return void
     * @since  3.9.5
     */
    public static function record_death(): void
    {
        $error = error_get_last();

        if (is_array($error)) {
            self::record_fatal($error);
        }
    }

    /**
     * Store a fatal error as the last thing that killed cron.
     *
     * Warnings and notices are ignored: they do not end a run, and a site full
     * of deprecations would overwrite the one entry that matters.
     *
     * @param array $error An error as returned by error_get_last().
     * @return bool True when it was stored.
     * @since  3.9.5
     */
    public static function record_fatal(array $error): bool
    {
        $fatal = [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR];

        if (!in_array((int) ($error['type'] ?? 0), $fatal, true)) {
            return false;
        }

        try {
            update_option(self::DEATH_OPTION, [
                'time'    => time(),
                'message' => substr((string) ($error['message'] ?? ''), 0, 300),
                'file'    => PathMap::to_relative(str_replace('\\', '/', (string) ($error['file'] ?? ''))),
                'line'    => (int) ($error['line'] ?? 0),
            ], false);
        } catch (\Throwable $e) {
            return false;
        }

        self::$cache = null;

        return true;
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

        // The heartbeat ran, so whatever killed an earlier run is no longer what stops cron.
        delete_option(self::DEATH_OPTION);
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
     *     @type array     $summary_i18n   The summary as LogText keeps it, for the scan log.
     *     @type bool|null $healthy        Whether cron fires; null while unproven.
     *     @type string    $mechanism      external, alternate or wp.
     *     @type int|null  $last_beat      Unix time of the last heartbeat.
     *     @type int|null  $beat_age       Seconds since it, null if there never was one.
     *     @type int       $watching_since Unix time we started expecting beats.
     *     @type int       $overdue_events How many other events are stuck.
     *     @type array     $overdue_hooks  The first few of their names.
     *     @type array     $constants      The wp-config switches involved.
     *     @type array     $notes          Extra sentences, worst first: severity, message and i18n (LogText).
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
            'oldest_overdue'    => $overdue['oldest'],
            'last_death'        => self::last_death(),
            'malformed'         => self::malformed_events(),
            'lock'              => self::lock(),
            'blockers'          => self::blockers(),
        ]);
    }

    /**
     * The fatal error that last ended a cron run, as recorded by record_fatal().
     *
     * @return array{time: int, message: string, file: string, line: int}|null
     * @since  3.9.5
     */
    public static function last_death(): ?array
    {
        $stored = get_option(self::DEATH_OPTION, null);

        if (!is_array($stored) || empty($stored['time'])) {
            return null;
        }

        return [
            'time'    => (int) $stored['time'],
            'message' => (string) ($stored['message'] ?? ''),
            'file'    => (string) ($stored['file'] ?? ''),
            'line'    => (int) ($stored['line'] ?? 0),
        ];
    }

    /**
     * The marker WordPress keeps while a cron run is in progress.
     *
     * wp-cron.php answers 200 and does nothing when this marker is newer than
     * a minute, which is how a run that crashed before it could remove it, or a
     * marker written with a date in the future, keeps every later run out
     * without a single error anywhere. Read the way WordPress reads it, so what
     * is reported here is what wp-cron.php will decide.
     *
     * @param int|null $now Reference time; defaults to now.
     * @return array{value: float|null, seconds_ahead: int, held: bool, stuck: bool}
     * @since  3.9.4
     */
    public static function lock(?int $now = null): array
    {
        $now = $now ?? time();
        $raw = function_exists('_get_cron_lock') ? _get_cron_lock() : get_transient('doing_cron');

        $value   = is_numeric($raw) ? (float) $raw : 0.0;
        $timeout = defined('WP_CRON_LOCK_TIMEOUT') ? (int) WP_CRON_LOCK_TIMEOUT : 60;

        return [
            'value'         => $value > 0 ? $value : null,
            'seconds_ahead' => $value > $now ? (int) round($value - $now) : 0,
            'held'          => $value > 0 && ($value + $timeout) > $now,
            'stuck'         => $value > ($now + self::LOCK_SKEW),
        ];
    }

    /**
     * Take the marker away, so the next call to wp-cron.php can start a run.
     *
     * @return bool True when no marker is left.
     * @since  3.9.4
     */
    public static function release_lock(): bool
    {
        delete_transient('doing_cron');

        self::$cache = null;

        return null === self::lock()['value'];
    }

    /**
     * Entries in the stored schedule that WordPress cannot run.
     *
     * wp-cron.php hands the stored arguments of an event straight to its hook.
     * Where there are none, or they are not an array, PHP 8 ends the run with a
     * fatal TypeError, and because the schedule is worked through oldest first
     * the same entry kills every later run at the same place: nothing behind
     * it, the heartbeat and the scan included, ever executes. Such entries
     * come from a migrated or restored database, or from code that wrote the
     * option directly.
     *
     * @return array{count: int, items: array<int, array{hook: string, due: int}>} The first few of them are listed.
     * @since  3.9.6
     */
    public static function malformed_events(): array
    {
        $cron = function_exists('_get_cron_array') ? _get_cron_array() : [];

        if (!is_array($cron)) {
            return ['count' => 0, 'items' => []];
        }

        $count = 0;
        $items = [];

        foreach ($cron as $timestamp => $hooks) {
            if (!is_array($hooks)) {
                continue;
            }

            foreach ($hooks as $hook => $events) {
                foreach ((array) $events as $event) {
                    if (is_array($event) && isset($event['args']) && is_array($event['args'])) {
                        continue;
                    }

                    $count++;

                    if (count($items) < 5) {
                        $items[] = ['hook' => (string) $hook, 'due' => (int) $timestamp];
                    }
                }
            }
        }

        return ['count' => $count, 'items' => $items];
    }

    /**
     * Remove the entries described by malformed_events().
     *
     * Only those. A schedule entry that WordPress cannot run is invalid by
     * definition, and WordPress puts its own events back on the next request
     * (update checks, the privacy export cleanup and the rest are scheduled on
     * `init` when missing), so nothing is lost that was working.
     *
     * @return string[] Hook names that lost an entry, one per removed entry.
     * @since  3.9.6
     */
    public static function repair_malformed(): array
    {
        $cron = function_exists('_get_cron_array') ? _get_cron_array() : [];

        if (!is_array($cron)) {
            return [];
        }

        $removed = [];

        foreach ($cron as $timestamp => $hooks) {
            if (!is_array($hooks)) {
                unset($cron[$timestamp]);
                continue;
            }

            foreach ($hooks as $hook => $events) {
                foreach ((array) $events as $key => $event) {
                    if (is_array($event) && isset($event['args']) && is_array($event['args'])) {
                        continue;
                    }

                    unset($cron[$timestamp][$hook][$key]);
                    $removed[] = (string) $hook;
                }

                if ([] === $cron[$timestamp][$hook]) {
                    unset($cron[$timestamp][$hook]);
                }
            }

            if ([] === $cron[$timestamp]) {
                unset($cron[$timestamp]);
            }
        }

        if ([] !== $removed) {
            _set_cron_array($cron);
        }

        self::$cache = null;

        return $removed;
    }

    /**
     * Code that sits between WordPress and the stored schedule.
     *
     * Named by file, not judged: some of these are legitimate, and the
     * operator is the one who knows which.
     *
     * @return array<int, array{hook: string, source: string}>
     * @since  3.9.4
     */
    public static function blockers(): array
    {
        global $wp_filter;

        $found = [];

        foreach (self::SILENCING_FILTERS as $hook) {
            if (!isset($wp_filter[$hook]) || !is_object($wp_filter[$hook])) {
                continue;
            }

            foreach ($wp_filter[$hook]->callbacks as $callbacks) {
                foreach ($callbacks as $callback) {
                    $found[] = ['hook' => $hook, 'source' => self::source_of($callback['function'] ?? null)];
                }
            }
        }

        return $found;
    }

    /**
     * Where a hooked callback is defined, relative to the installation.
     *
     * @param mixed $function The callback as stored by add_filter().
     * @return string File and line, or a short note when it cannot be read.
     * @since  3.9.4
     */
    private static function source_of($function): string
    {
        try {
            if (is_array($function) && isset($function[0], $function[1])) {
                $reflection = new \ReflectionMethod($function[0], (string) $function[1]);
            } elseif ($function instanceof \Closure || is_string($function)) {
                $reflection = new \ReflectionFunction($function);
            } else {
                return 'unknown';
            }
        } catch (\Throwable $e) {
            return 'unknown';
        }

        $file = (string) $reflection->getFileName();

        if ('' === $file) {
            return 'PHP';
        }

        return PathMap::to_relative(str_replace('\\', '/', $file)) . ':' . $reflection->getStartLine();
    }

    /**
     * Fold the lock and the silencing filters into a finished report.
     *
     * A stuck lock is a measured fact, not an inference from a missing beat, so
     * it overrides the state: the heartbeat can only say that nothing arrives,
     * this says why.
     *
     * @param array $report The report from interpret().
     * @param array $lock   Result of lock().
     * @param array $blockers Result of blockers().
     * @param int   $now    Reference time.
     * @return array The report with lock and blockers filled in.
     * @since  3.9.4
     */
    private static function apply_lock_and_blockers(array $report, array $lock, array $blockers, int $now): array
    {
        $report['lock']     = $lock;
        $report['blockers'] = $blockers;

        // Entries that end every run at the same place. Cron is not working until
        // they are gone, so while it is not proven to work this is the state.
        $broken = (int) ($report['malformed']['count'] ?? 0);

        if ($broken > 0 && true !== $report['healthy']) {
            $first = (string) ($report['malformed']['items'][0]['hook'] ?? '');

            if (empty($lock['stuck'])) {
                $report['state']    = 'critical';
                $report['severity'] = 'error';
                $report['healthy']  = false;
                $report['summary']  = sprintf(
                    /* translators: 1: number of broken entries, 2: hook name of the first one */
                    _n('WP-Cron cannot get past %1$d broken entry in its schedule, "%2$s": a run that reaches it ends with a fatal PHP error, so nothing behind it ever runs. Repairing removes only this entry; WordPress creates its own events again by itself.', 'WP-Cron cannot get past %1$d broken entries in its schedule, the first being "%2$s": a run that reaches one ends with a fatal PHP error, so nothing behind it ever runs. Repairing removes only these entries; WordPress creates its own events again by itself.', $broken, 'forge12-security'),
                    $broken,
                    $first
                );
                $report['summary_i18n'] = LogText::plural('WP-Cron cannot get past %1$d broken entry in its schedule, "%2$s": a run that reaches it ends with a fatal PHP error, so nothing behind it ever runs. Repairing removes only this entry; WordPress creates its own events again by itself.', 'WP-Cron cannot get past %1$d broken entries in its schedule, the first being "%2$s": a run that reaches one ends with a fatal PHP error, so nothing behind it ever runs. Repairing removes only these entries; WordPress creates its own events again by itself.', $broken, [$broken, $first]);
            }
        } elseif ($broken > 0) {
            $report['notes'][] = [
                'severity' => 'warning',
                'message'  => sprintf(
                    /* translators: %d: number of broken entries */
                    _n('%d entry in the WP-Cron schedule cannot be run and will end any run that reaches it. It can be removed from the cron notice or the diagnostics.', '%d entries in the WP-Cron schedule cannot be run and will end any run that reaches them. They can be removed from the cron notice or the diagnostics.', $broken, 'forge12-security'),
                    $broken
                ),
                LogText::KEY => LogText::plural('%d entry in the WP-Cron schedule cannot be run and will end any run that reaches it. It can be removed from the cron notice or the diagnostics.', '%d entries in the WP-Cron schedule cannot be run and will end any run that reaches them. They can be removed from the cron notice or the diagnostics.', $broken, [$broken]),
            ];
        }

        // The strongest evidence there is: PHP itself said why a run ended. First
        // in the list, ahead of the guess about the oldest event below.
        $death = $report['last_death'];

        if (is_array($death) && true !== $report['healthy']) {
            array_unshift($report['notes'], [
                'severity' => 'error',
                'message'  => sprintf(
                    /* translators: 1: PHP error message, 2: file, 3: line, 4: how long ago */
                    __('The last WP-Cron run ended with a fatal PHP error: "%1$s" in %2$s on line %3$d, %4$s ago. That is what keeps the scheduled events from completing: fix or update the code in that file.', 'forge12-security'),
                    (string) $death['message'],
                    (string) $death['file'],
                    (int) $death['line'],
                    human_time_diff((int) $death['time'], $now)
                ),
                LogText::KEY => LogText::of('The last WP-Cron run ended with a fatal PHP error: "%1$s" in %2$s on line %3$d, %4$s ago. That is what keeps the scheduled events from completing: fix or update the code in that file.', [(string) $death['message'], (string) $death['file'], (int) $death['line'], LogText::duration($now - (int) $death['time'])]),
            ]);
        }

        // Where runs start but never finish, the first event in the queue is the
        // one to look at: a run that dies on it never reaches the others, this
        // plugin's heartbeat included. Said only while cron is not proven to work;
        // with a fresh beat an overdue event is a different story, told below.
        $oldest = $report['oldest_overdue'];

        if (is_array($oldest) && true !== $report['healthy'] && $report['overdue_events'] > 0) {
            $report['notes'][] = [
                'severity' => 'warning',
                'message'  => sprintf(
                    /* translators: 1: hook name of an event, 2: how long it has been due, 3: number of overdue events */
                    __('The oldest scheduled event still waiting is "%1$s", due %2$s ago. Overdue in total: %3$d. A run that dies on that event never reaches the others, this plugin\'s heartbeat included: look at what it does, or switch off the plugin it belongs to for a moment.', 'forge12-security'),
                    (string) $oldest['hook'],
                    human_time_diff((int) $oldest['due'], $now),
                    (int) $report['overdue_events']
                ),
                LogText::KEY => LogText::of('The oldest scheduled event still waiting is "%1$s", due %2$s ago. Overdue in total: %3$d. A run that dies on that event never reaches the others, this plugin\'s heartbeat included: look at what it does, or switch off the plugin it belongs to for a moment.', [(string) $oldest['hook'], LogText::duration($now - (int) $oldest['due']), (int) $report['overdue_events']]),
            ];
        }

        if (!empty($lock['stuck'])) {
            $report['state']    = 'critical';
            $report['severity'] = 'error';
            $report['healthy']  = false;
            $report['summary']  = sprintf(
                /* translators: %s: human-readable interval, e.g. "3 days" */
                __('WP-Cron is blocked: the marker WordPress sets while a run is in progress is dated %s in the future, so wp-cron.php answers every call without doing anything. Nothing this plugin schedules is happening until the marker is released.', 'forge12-security'),
                human_time_diff($now, $now + (int) $lock['seconds_ahead'])
            );
            $report['summary_i18n'] = LogText::of('WP-Cron is blocked: the marker WordPress sets while a run is in progress is dated %s in the future, so wp-cron.php answers every call without doing anything. Nothing this plugin schedules is happening until the marker is released.', [LogText::duration((int) $lock['seconds_ahead'])]);

            array_unshift($report['notes'], [
                'severity' => 'error',
                'message'  => __('Release the marker from the notice in the WordPress admin, or delete the option "_transient_doing_cron". It is a lock, not data: WordPress writes a new one at the start of the next run.', 'forge12-security'),
                LogText::KEY => LogText::of('Release the marker from the notice in the WordPress admin, or delete the option "_transient_doing_cron". It is a lock, not data: WordPress writes a new one at the start of the next run.'),
            ]);
        }

        if ([] !== $blockers && true !== $report['healthy']) {
            $sources = array_map(static fn(array $b): string => $b['hook'] . ' (' . $b['source'] . ')', $blockers);

            $report['notes'][] = [
                'severity' => 'warning',
                'message'  => sprintf(
                    /* translators: %s: comma-separated list of filter names and the files that hook them */
                    __('Code hooked into the stored schedule can make every run find nothing due: %s. Disable it for a moment to see whether cron starts.', 'forge12-security'),
                    implode(', ', $sources)
                ),
                LogText::KEY => LogText::of('Code hooked into the stored schedule can make every run find nothing due: %s. Disable it for a moment to see whether cron starts.', [implode(', ', $sources)]),
            ];
        }

        return $report;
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
            'summary_i18n'   => [],
            'healthy'        => $proven ? $beating : null,
            'mechanism'      => $disabled ? 'external' : ($alternate ? 'alternate' : 'wp'),
            'last_beat'      => $last_beat > 0 ? $last_beat : null,
            'beat_age'       => $beat_age,
            'watching_since' => $watching,
            'overdue_events' => (int) ($facts['overdue_events'] ?? 0),
            'overdue_hooks'  => (array) ($facts['overdue_hooks'] ?? []),
            'oldest_overdue' => $facts['oldest_overdue'] ?? null,
            'last_death'     => $facts['last_death'] ?? null,
            'malformed'      => (array) ($facts['malformed'] ?? ['count' => 0, 'items' => []]),
            'constants'      => [
                'DISABLE_WP_CRON'   => $disabled,
                'ALTERNATE_WP_CRON' => $alternate,
            ],
            'notes'          => [],
        ];

        $report = self::interpret($report, $beating, $proven, $now);

        return self::apply_lock_and_blockers(
            $report,
            (array) ($facts['lock'] ?? ['value' => null, 'seconds_ahead' => 0, 'held' => false, 'stuck' => false]),
            (array) ($facts['blockers'] ?? []),
            $now
        );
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
            return ['count' => 0, 'hooks' => [], 'oldest' => null];
        }

        $cron = _get_cron_array();

        if (!is_array($cron)) {
            return ['count' => 0, 'hooks' => [], 'oldest' => null];
        }

        $cutoff = time() - self::OVERDUE_GRACE;
        $count  = 0;
        $hooks  = [];
        $oldest = null;

        // The array is sorted by due time, so the first hit is the oldest.
        foreach ($cron as $timestamp => $events) {
            if ((int) $timestamp > $cutoff || !is_array($events)) {
                continue;
            }

            foreach (array_keys($events) as $hook) {
                if (self::HOOK === $hook) {
                    continue;
                }

                $count++;

                if (null === $oldest) {
                    $oldest = ['hook' => (string) $hook, 'due' => (int) $timestamp];
                }

                if (count($hooks) < 5 && !in_array((string) $hook, $hooks, true)) {
                    $hooks[] = (string) $hook;
                }
            }
        }

        return ['count' => $count, 'hooks' => $hooks, 'oldest' => $oldest];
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
        $since    = LogText::duration((int) $report['beat_age']);

        if (!$proven) {
            $report['state']    = 'unknown';
            $report['severity'] = 'info';
            $report['summary']  = __('WP-Cron — not measured yet. The heartbeat needs a few hours before its absence means anything.', 'forge12-security');
            $report['summary_i18n'] = LogText::of('WP-Cron — not measured yet. The heartbeat needs a few hours before its absence means anything.');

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
            $report['summary_i18n'] = LogText::of('WP-Cron — built-in scheduler off, server cron working (last run %s ago). This is the recommended setup.', [$since]);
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
            $report['summary_i18n'] = LogText::of('WP-Cron — the built-in scheduler is off and something outside is running the schedule, but it last did so %s ago instead of hourly. Scheduled work happens at that rate: a scan that pauses waits that long to be picked up again, and reports go out late.', [$since]);

            $report['notes'][] = [
                'severity' => 'warning',
                'message'  => __('Either the cron job is set to a long interval — every five minutes is what the scanner is built for — or most of its calls are not arriving. A caller that is being blocked or rate-limited looks exactly like this from here.', 'forge12-security'),
                LogText::KEY => LogText::of('Either the cron job is set to a long interval — every five minutes is what the scanner is built for — or most of its calls are not arriving. A caller that is being blocked or rate-limited looks exactly like this from here.'),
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
            $report['summary_i18n'] = null === $report['beat_age']
                ? LogText::of('WP-Cron is switched off in wp-config.php and nothing took over: the scheduled heartbeat has never run once. Nothing this plugin schedules is happening — a scan stops where it pauses, and reports are never sent.')
                : LogText::of('WP-Cron is switched off in wp-config.php and whatever was running the schedule has stopped: the heartbeat last ran %s ago. Nothing this plugin schedules is happening — a scan stops where it pauses, and reports are never sent.', [$since]);

            $report['notes'][] = [
                'severity' => 'warning',
                'message'  => __('Either add a server cron that calls wp-cron.php every five minutes, or remove DISABLE_WP_CRON from wp-config.php so WordPress runs the schedule on page loads again.', 'forge12-security'),
                LogText::KEY => LogText::of('Either add a server cron that calls wp-cron.php every five minutes, or remove DISABLE_WP_CRON from wp-config.php so WordPress runs the schedule on page loads again.'),
            ];
        } elseif ($beating) {
            $report['state']    = 'ok';
            $report['severity'] = 'success';
            $report['summary']  = sprintf(
                /* translators: %s: human-readable interval, e.g. "12 minutes" */
                __('WP-Cron — firing (last run %s ago).', 'forge12-security'),
                $ago
            );
            $report['summary_i18n'] = LogText::of('WP-Cron — firing (last run %s ago).', [$since]);

            $report['notes'][] = [
                'severity' => 'info',
                'message'  => __('It runs on page loads, so its timing follows the traffic. A server cron calling wp-cron.php every five minutes is steadier and keeps the work out of a visitor request.', 'forge12-security'),
                LogText::KEY => LogText::of('It runs on page loads, so its timing follows the traffic. A server cron calling wp-cron.php every five minutes is steadier and keeps the work out of a visitor request.'),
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
            $report['summary_i18n'] = null === $report['beat_age']
                ? LogText::of('WP-Cron — the scheduled heartbeat has never run. Either this site gets almost no traffic, or the request to wp-cron.php is being blocked; scheduled scans and reports are not happening.')
                : LogText::of('WP-Cron — the scheduled heartbeat last ran %s ago, far later than the hour it is scheduled for. Either this site gets almost no traffic, or the request to wp-cron.php is being blocked.', [$since]);
        }

        if ($report['constants']['ALTERNATE_WP_CRON']) {
            $report['notes'][] = [
                'severity' => 'info',
                'message'  => __('ALTERNATE_WP_CRON is set. It works, but it hangs scheduled work off visitor requests through a redirect and sits badly with page caching.', 'forge12-security'),
                LogText::KEY => LogText::of('ALTERNATE_WP_CRON is set. It works, but it hangs scheduled work off visitor requests through a redirect and sits badly with page caching.'),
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
                LogText::KEY => LogText::plural(
                    '%1$d scheduled event is more than an hour overdue although cron is running (%2$s). An event that keeps failing stays on the schedule and never completes.',
                    '%1$d scheduled events are more than an hour overdue although cron is running (%2$s). An event that keeps failing stays on the schedule and never completes.',
                    (int) $report['overdue_events'],
                    [$report['overdue_events'], implode(', ', $report['overdue_hooks'])]
                ),
            ];
        }

        return $report;
    }
}

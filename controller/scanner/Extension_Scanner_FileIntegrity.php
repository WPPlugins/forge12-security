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
use Forge12\Security\Core\KnownArtifacts;
use Forge12\Security\Core\KnownBadFiles;
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\ReportLevel;
use Forge12\Security\Core\PathMap;
use Forge12\Security\Core\ScanExclusions;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_FileChecksum;

class Extension_Scanner_FileIntegrity extends BaseControllerComponent
{
    private const STATE_OPTION = 'f12sec_file_scan_state';
    private const MAX_LOG_ENTRIES = 200;

    /**
     * The untranslated name of each scan step.
     *
     * init_state() stores the name translated, in the language of the request
     * that starts the scan — usually cron. These are what a reader's language
     * is looked up from. They must stay identical to the __() literals in
     * init_state(), which are what the extractor sees.
     *
     * @since 3.11.6
     */
    private const STEP_LABELS = [
        'server_state'      => 'Server State',
        'core_integrity'    => 'File Changes',
        'malware_scan'      => 'Malware Scan',
        'known_hashes'      => 'Unpublished Files',
        'content_safety'    => 'Content Safety',
        'public_files'      => 'Public Files',
        'password_strength' => 'Password Strength',
        'vulnerability'     => 'Vulnerability Scan',
        'user_audit'        => 'User & Option Audit',
        'persistence'       => 'Persistence',
    ];

    /**
     * The name of a scan step in the current language.
     *
     * @param string $step_key The step's key in the scan state.
     * @param string $stored   The name as stored, for a step not listed.
     * @return string The name to show.
     * @since  3.11.6
     */
    public static function step_label(string $step_key, string $stored = ''): string
    {
        if (!isset(self::STEP_LABELS[$step_key])) {
            return $stored;
        }

        // The literals are in init_state(), for the extractor.
        // phpcs:ignore WordPress.WP.I18n.LowLevelTranslationFunction, WordPress.WP.I18n.NonSingularStringLiteralText
        return translate(self::STEP_LABELS[$step_key], 'forge12-security');
    }

    /**
     * The name of a scan step as a LogText argument, translated when read.
     *
     * @param string $step_key The step's key in the scan state.
     * @param string $stored   The name as stored, used for a step not listed.
     * @return array|string A LogText term, or the stored name.
     * @since  3.11.6
     */
    public static function step_term(string $step_key, string $stored)
    {
        return isset(self::STEP_LABELS[$step_key]) ? LogText::term(self::STEP_LABELS[$step_key]) : $stored;
    }

    /**
     * How many times one request may re-enter the malware walk.
     *
     * The walk stops on its own time guard, so finishing an installation takes
     * several passes. This is not the number needed — `should_pause()` decides
     * that — but the backstop that keeps a walk which reports neither progress
     * nor completion from spinning for the length of the request.
     *
     * @since 3.3.34
     */
    private const MALWARE_WALK_MAX_PASSES = 50;
    public const SCAN_HOOK = 'f12sec_file_integrity_scan';
    private const SCAN_SCHEDULE = 'f12sec_file_scan';
    private const MIN_SCAN_INTERVAL = 900;

    /**
     * Cron arguments that mark an event as "continue the paused scan".
     *
     * The recurring event carries no arguments, which makes this a different
     * event as far as WordPress is concerned — see pause_scan() for why that
     * distinction is what keeps a paused scan alive.
     *
     * @var array
     * @since 3.3.2
     */
    public const CONTINUE_ARGS = ['resume'];

    /**
     * Answers of published_origin().
     *
     * @since 3.11.5
     */
    public const ORIGIN_ORIGINAL     = 'original';
    public const ORIGIN_NOT_ORIGINAL = 'not_original';
    public const ORIGIN_UNVERIFIABLE = 'unverifiable';

    /**
     * The PHP files a WordPress package puts into the installation root.
     *
     * Used only to tell which root files could be vouched for by the core
     * manifest when that manifest cannot be loaded.
     *
     * @since 3.11.5
     */
    private const CORE_ROOT_FILES = [
        'index.php',
        'wp-activate.php',
        'wp-blog-header.php',
        'wp-comments-post.php',
        'wp-config-sample.php',
        'wp-cron.php',
        'wp-links-opml.php',
        'wp-load.php',
        'wp-login.php',
        'wp-mail.php',
        'wp-settings.php',
        'wp-signup.php',
        'wp-trackback.php',
        'xmlrpc.php',
    ];

    /**
     * The scripts a WordPress package puts directly into wp-admin, wp-admin/network and wp-admin/user.
     *
     * The fallback for an installation that has never loaded the core
     * manifest: these may be requested directly, so they are the files whose
     * origin "cannot be checked" rather than "is not the original" while
     * wordpress.org is out of reach. Any other name there is judged as a file
     * nobody published. Taken from WordPress 7.1.
     *
     * @since 3.11.5
     */
    private const WP_ADMIN_SHIPPED = [
        'about.php', 'admin-ajax.php', 'admin-footer.php', 'admin-functions.php', 'admin-header.php',
        'admin-post.php', 'admin.php', 'async-upload.php', 'authorize-application.php', 'comment.php',
        'contribute.php', 'credits.php', 'custom-background.php', 'custom-header.php', 'customize.php',
        'edit-comments.php', 'edit-form-advanced.php', 'edit-form-blocks.php', 'edit-form-comment.php',
        'edit-link-form.php', 'edit-tag-form.php', 'edit-tags.php', 'edit.php', 'erase-personal-data.php',
        'export-personal-data.php', 'export.php', 'font-library.php', 'freedoms.php', 'import.php', 'index.php',
        'install-helper.php', 'install.php', 'link-add.php', 'link-manager.php', 'link-parse-opml.php', 'link.php',
        'load-scripts.php', 'load-styles.php', 'media-new.php', 'media-upload.php', 'media.php', 'menu-header.php',
        'menu.php', 'moderation.php', 'ms-admin.php', 'ms-delete-site.php', 'ms-edit.php', 'ms-options.php',
        'ms-sites.php', 'ms-themes.php', 'ms-upgrade-network.php', 'ms-users.php', 'my-sites.php', 'nav-menus.php',
        'network.php', 'options-connectors.php', 'options-discussion.php', 'options-general.php',
        'options-head.php', 'options-media.php', 'options-permalink.php', 'options-privacy.php',
        'options-reading.php', 'options-writing.php', 'options.php', 'plugin-editor.php', 'plugin-install.php',
        'plugins.php', 'post-new.php', 'post.php', 'press-this.php', 'privacy-policy-guide.php', 'privacy.php',
        'profile.php', 'revision.php', 'setup-config.php', 'site-editor.php', 'site-health-info.php',
        'site-health.php', 'term.php', 'theme-editor.php', 'theme-install.php', 'themes.php', 'tools.php',
        'update-core.php', 'update.php', 'upgrade-functions.php', 'upgrade.php', 'upload.php', 'user-edit.php',
        'user-new.php', 'users.php', 'widgets-form-blocks.php', 'widgets-form.php', 'widgets.php',
        'network/about.php', 'network/admin.php', 'network/contribute.php', 'network/credits.php',
        'network/edit.php', 'network/freedoms.php', 'network/index.php', 'network/menu.php',
        'network/plugin-editor.php', 'network/plugin-install.php', 'network/plugins.php', 'network/privacy.php',
        'network/profile.php', 'network/settings.php', 'network/setup.php', 'network/site-info.php',
        'network/site-new.php', 'network/site-settings.php', 'network/site-themes.php', 'network/site-users.php',
        'network/sites.php', 'network/theme-editor.php', 'network/theme-install.php', 'network/themes.php',
        'network/update-core.php', 'network/update.php', 'network/upgrade.php', 'network/user-edit.php',
        'network/user-new.php', 'network/users.php',
        'user/about.php', 'user/admin.php', 'user/contribute.php', 'user/credits.php', 'user/freedoms.php',
        'user/index.php', 'user/menu.php', 'user/privacy.php', 'user/profile.php', 'user/user-edit.php',
    ];

    /**
     * The paths of the last core manifest that loaded, kept beyond its transient.
     *
     * array{version: string, locale: string, paths: string[]}. Not autoloaded:
     * it is read only when the manifest cannot be loaded right now, and then
     * only to tell a file WordPress ships from one nobody published.
     *
     * @since 3.11.5
     */
    public const OPTION_CORE_MANIFEST = 'f12sec_core_manifest_paths';

    /**
     * Seconds a single run may spend when nothing says otherwise.
     *
     * Small on purpose — see time_budget() for why the limit PHP reports is
     * not the limit that applies.
     *
     * @var int
     */
    private const DEFAULT_TIME_BUDGET = 20;

    /**
     * The shortest budget worth running: below this, the overhead is the work.
     *
     * @var int
     */
    private const MIN_TIME_BUDGET = 5;

    /**
     * Where the budget learned from a killed run is kept.
     *
     * @var string
     */
    private const BUDGET_OPTION = 'f12sec_scan_time_budget';

    /**
     * Files whose published checksum cannot be trusted, and need not be.
     *
     * WordPress.org builds a plugin's checksums from trunk when its readme
     * names a stable tag, but ships the tag. Authors edit the readme in trunk
     * constantly, so the file that arrives routinely differs from the hash that
     * was published for it — on a site with thirty plugins that is thirty
     * "modified file" findings, every scan, none of them meaning anything.
     *
     * WP-CLI's own checksum command reaches the same conclusion and calls these
     * soft changes, reporting them only under --strict. It compares the name
     * case-sensitively and therefore misses README.txt; this does not.
     *
     * A readme is also not executed. There is nothing an attacker gains by
     * editing one, which is what makes ignoring it safe rather than merely
     * convenient.
     *
     * @var string[]
     * @since 3.3.6
     */
    private const SOFT_CHANGE_FILES = ['readme.txt'];

    /**
     * The small option carrying what the scan is doing right now.
     *
     * Separate from the scan state on purpose. That state holds two hundred log
     * entries, every step and every cursor, and writing it costs enough that it
     * is only written once per chunk — which is why the progress display moved
     * in jumps of five hundred files and, during the directory walk, often did
     * not move at all. This one is a handful of scalars and can be written
     * several times a second without anybody noticing.
     *
     * @var string
     * @since 3.3.4
     */
    public const PROGRESS_OPTION = 'f12sec_file_scan_progress';

    /**
     * Seconds a paused scan is left alone before anyone else picks it up.
     *
     * Long enough that the gap between one bite ending and the next starting
     * is not mistaken for a stall.
     *
     * @since 3.3.17
     */
    public const CONTINUE_GRACE = 5;

    /**
     * Seconds the run lock is held, and after which a lock counts as stale.
     *
     * @since 3.7.4
     */
    private const LOCK_TTL = 120;

    /**
     * How long after a run starts its safety-net continuation falls due.
     *
     * Past the lock on purpose: a continuation that fires while the lock of the
     * run it is meant to rescue still stands turns round and does nothing.
     *
     * @since 3.7.4
     */
    private const WATCHDOG_DELAY = self::LOCK_TTL + 15;

    /**
     * Killed runs in a row, without anything moving, after which the scan stops.
     *
     * @since 3.7.4
     */
    private const MAX_STALLED_KILLS = 3;

    /**
     * Pauses for lack of memory, in a row and without anything moving, after
     * which the scan stops.
     *
     * A pause for time always gets further on the next run. A pause for memory
     * does not when the site is already past the line before the first step
     * starts: the next run loads the same plugins, lands on the same number and
     * pauses at the same place, for as long as nobody notices.
     *
     * @since 3.8.4
     */
    private const MAX_MEMORY_PAUSES = 3;

    /**
     * Where a cancellation is recorded for the process that may still be running.
     *
     * Holds the id of the cancelled scan. A separate option rather than a field
     * in the state: the running process holds the state in memory and writes
     * all of it back, so a flag set there by another request would simply be
     * overwritten by the next chunk.
     *
     * @since 3.7.4
     */
    public const CANCEL_OPTION = 'f12sec_file_scan_cancel';

    /**
     * Milliseconds between progress writes.
     *
     * Fast enough to read as live at a two-second poll, slow enough that the
     * writing is not the work.
     *
     * @var float
     */
    private const PROGRESS_INTERVAL = 0.4;

    /**
     * Seconds of throughput the reported rate is averaged over.
     *
     * A rate measured across the whole run would be dragged down for ever by
     * one slow directory. This follows what the scan is doing now.
     *
     * @var float
     */
    private const RATE_WINDOW = 5.0;

    /** @var float When the last progress write happened. */
    private float $last_progress = 0.0;

    /** @var float Start of the current throughput window. */
    private float $window_start = 0.0;

    /** @var int Files already scanned when the current window opened. */
    private int $window_files = 0;

    /** @var float Files per second over the most recent window. */
    private float $rate = 0.0;

    /** @var float Working seconds accumulated by earlier requests of this scan. */
    private float $carried_seconds = 0.0;

    private array $state = [];
    private float $start_time = 0;
    private float $max_time = 30;
    private int $limit_bytes = 0;
    private bool $paused = false;

    /** @var bool Whether an administrator cancelled the scan this process is running. */
    private bool $cancelled = false;

    public function on_init(): void
    {
        add_action(self::SCAN_HOOK, [$this, 'run_scan']);
        add_filter('cron_schedules', [$this, 'add_scan_interval']);
        // On `init`, not on `forge12_security/after_init`: the plugin bootstraps
        // while it is being included, so after_init fires before `init` — and
        // reading the schedules there translated a string before WordPress will
        // load a text domain, which is a notice on every request since 6.7.
        add_action('init', [$this, 'sync_scan_schedule'], 20);

        // Any admin page carries a stalled scan forward. Without this the only
        // reliable driver was the scanner screen's polling loop, and a browser
        // throttles timers in a background tab — so the scan ran only while
        // somebody was looking at it.
        add_action('admin_init', [$this, 'continue_on_admin_request']);
    }

    /**
     * Register the configured scan interval as a cron schedule.
     *
     * Settings > Scanner has always offered a "File Scan Interval" but nothing
     * here honoured it: the recurring scan was scheduled as `twicedaily` at
     * activation and stayed there. Only the Pro plugin read the setting, for a
     * second cron of its own.
     *
     * @param array $schedules The existing WordPress cron schedules.
     * @return array The schedules array with the file scan interval added.
     */
    public function add_scan_interval(array $schedules): array
    {
        $settings = Forge12_Security::getInstance()->get_settings();
        $interval = (int) ($settings['file_scan_interval'] ?? 0);
        if ($interval <= 0) {
            $interval = 21600;
        }

        // `cron_schedules` runs whenever anyone reads the schedules, and other
        // plugins do that long before `init`. Translating then loads the text
        // domain too early, which WordPress 6.7 reports as a notice — so the
        // label stays untranslated until translation is allowed at all.
        $label = did_action('init')
            ? __('Forge12 File Scan Interval', 'forge12-security')
            : 'Forge12 File Scan Interval';

        $schedules[self::SCAN_SCHEDULE] = [
            'interval' => max(self::MIN_SCAN_INTERVAL, $interval),
            'display'  => $label,
        ];

        return $schedules;
    }

    /**
     * Move the recurring scan onto the configured interval when it drifts.
     *
     * Covers three cases with one check: installations activated before this
     * existed (still on `twicedaily`), a changed setting, and a leftover event
     * from the Pro plugin's former scan cron.
     *
     * A missing event is planned again while the scanner is enabled: activation
     * is the only other place that creates it, so an event lost once — a write
     * of the cron option from a concurrent request overtaking the move below,
     * or a reset that cleared the hook — would otherwise stay lost. A disabled
     * scanner stays without one.
     *
     * @return void
     */
    public function sync_scan_schedule(): void
    {
        $event = wp_get_scheduled_event(self::SCAN_HOOK);
        if (!$event) {
            $this->restore_scan_schedule();
            return;
        }

        // A continuation booked by pause_scan() carries arguments and so never
        // turns up in this lookup. One booked by a version before those
        // arguments existed still can, and touching it would strand the scan
        // it belongs to; the recurring event surfaces here again on a later
        // request anyway.
        if (empty($event->schedule)) {
            return;
        }

        $schedules = wp_get_schedules();
        $wanted = (int) ($schedules[self::SCAN_SCHEDULE]['interval'] ?? 0);
        if ($wanted <= 0) {
            return;
        }

        if ($event->schedule === self::SCAN_SCHEDULE && (int) $event->interval === $wanted) {
            return;
        }

        // Keep the next run where it is; only pull it in when the old interval
        // would make it wait longer than the configured one. Rescheduling must
        // neither postpone a scan that is already due nor invent one that is.
        $next = $event->timestamp;
        if ($next > time() + $wanted) {
            $next = time() + $wanted;
        }

        wp_unschedule_event($event->timestamp, self::SCAN_HOOK);
        wp_schedule_event($next, self::SCAN_SCHEDULE, self::SCAN_HOOK);
    }

    /**
     * Plan the recurring scan again after it went missing.
     *
     * The first run is one interval slot away, not due at once: a scan due
     * now sets wp-cron off in parallel, which is how the event got lost in the
     * first place. The slot is aligned to the interval so that two requests
     * healing at the same moment land on the same timestamp and share one
     * entry instead of leaving two recurring scans behind.
     *
     * @return void
     * @since  3.11.5
     */
    private function restore_scan_schedule(): void
    {
        if (!Forge12_Security::getInstance()->is_module_enabled('file_scanner')) {
            return;
        }

        $schedules = wp_get_schedules();
        $wanted = (int) ($schedules[self::SCAN_SCHEDULE]['interval'] ?? 0);
        if ($wanted <= 0) {
            return;
        }

        $now  = time();
        $next = (intdiv($now, $wanted) + 1) * $wanted;
        if ($next - $now < self::MIN_SCAN_INTERVAL) {
            $next += $wanted;
        }

        wp_schedule_event($next, self::SCAN_SCHEDULE, self::SCAN_HOOK);
    }

    private function init_state(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        $step = fn(string $label, bool $enabled) => ['label' => $label, 'status' => $enabled ? 'pending' : 'skipped', 'files' => 0, 'issues' => 0];
        $on = fn(string $key) => ($settings[$key] ?? true) !== false && ($settings[$key] ?? true) !== 0;

        $steps = [
            'server_state'     => $step(__('Server State', 'forge12-security'), $on('scanner_step_server_state')),
            'core_integrity'   => $step(__('File Changes', 'forge12-security'), $on('scanner_step_core_integrity')),
            'malware_scan'     => $step(__('Malware Scan', 'forge12-security'), $on('scanner_step_malware')),
            'known_hashes'     => $step(__('Unpublished Files', 'forge12-security'), $on('scanner_step_known_hashes')),
            'content_safety'   => $step(__('Content Safety', 'forge12-security'), $on('scanner_step_content_safety')),
            'public_files'     => $step(__('Public Files', 'forge12-security'), $on('scanner_step_public_files')),
            'password_strength' => $step(__('Password Strength', 'forge12-security'), $on('scanner_step_password_strength')),
            'vulnerability'    => $step(__('Vulnerability Scan', 'forge12-security'), $on('scanner_step_vulnerability')),
            'user_audit'       => $step(__('User & Option Audit', 'forge12-security'), $on('scanner_step_user_audit')),
            'persistence'      => $step(__('Persistence', 'forge12-security'), $on('scanner_step_persistence')),
        ];

        $this->state = [
            'status'            => 'running',
            'current_step'      => '',
            'steps'             => $steps,
            'log'               => [],
            'files_scanned'     => 0,
            'issues_found'      => 0,
            'current_directory' => '',
            'last_path'         => '',
            'total_files'       => 0,
            'started_at'        => current_time('mysql', true),
            'scan_id'           => wp_generate_uuid4(),
            'updated_at'        => time(),
            'active_seconds'    => 0,
            'completed'         => false,
            'completed_at'      => '',
            'cursor'            => self::EMPTY_CURSOR,
            'recovery_attempts' => 0,
        ];

        delete_option(self::PROGRESS_OPTION);
    }

    /**
     * Where each step of a fresh scan starts from.
     *
     * A scan outlives the request that started it: every step that walks a
     * long list writes its position here, so the run that picks the scan up
     * again continues instead of starting the list from the top. Without it a
     * scan too big for one execution slot repeats its first minute forever.
     *
     * @var array
     * @since 3.3.2
     */
    private const EMPTY_CURSOR = [
        'core_index'    => 0,
        'core_total'    => 0,
        'core_modified' => 0,
        'core_missing'  => 0,
        'core_bundled'  => 0,
        'added_dir'      => 0,
        'added_offset'   => 0,
        'added_found'    => 0,
        'added_root_done' => 0,
        'data_dir'        => 0,
        'data_offset'     => 0,
        'data_root_done'  => 0,
        'data_done'       => 0,
        'plugin_index'  => 0,
        'theme_index'   => 0,
    ];

    /**
     * Read a saved position, tolerating a state written before cursors existed.
     *
     * @param string $key One of the EMPTY_CURSOR keys.
     * @return int The saved position, or 0.
     * @since  3.3.2
     */
    private function cursor(string $key): int
    {
        return (int) ($this->state['cursor'][$key] ?? 0);
    }

    /**
     * Record a position for the next run to continue from.
     *
     * Held in memory until the next save_state() — callers advance the cursor
     * per item but only pay for a write per chunk.
     *
     * @param string $key   One of the EMPTY_CURSOR keys.
     * @param int    $value The new position.
     * @return void
     * @since  3.3.2
     */
    private function set_cursor(string $key, int $value): void
    {
        $this->state['cursor'][$key] = $value;
    }

    /**
     * Add a line to this scan's log.
     *
     * @param string $message The line, translated as it is written.
     * @param string $type    info, success, warning or error.
     * @param array  $i18n    LogText::of()/plural() of the same line, or a list
     *                        of them for a line put together from several
     *                        sentences. See render_log().
     * @return void
     */
    private function add_log(string $message, string $type = 'info', array $i18n = []): void
    {
        $this->state = self::append_log($this->state, $message, $type, $i18n);
    }

    /**
     * Add a line to a scan state's log, and count it.
     *
     * The log keeps only its most recent entries, so its length says nothing
     * about how many were ever written. Readers ask for "everything after the
     * entries I have", and while that was answered with the length, the answer
     * stopped moving at the cap: from the two hundredth entry on, a client that
     * asked for everything after entry 200 was told there was nothing, for the
     * rest of the scan. On a live site the log stood still for the last ten
     * minutes of a seven-hour scan and the scan looked dead while it worked.
     *
     * `log_seq` is the running count. It is what `log_total` reports, and what
     * a reader's offset is measured against.
     *
     * Static because the REST controller writes into the same state without an
     * instance of this class, and two ways of appending is how the count and
     * the entries stop agreeing.
     *
     * The line is stored translated, in whatever language the request that
     * wrote it had loaded: the site language for cron, which is where a scan
     * runs. With `$i18n` the template and values are kept next to it, and
     * render_log() puts the line together again in the reader's language.
     *
     * @param array  $state   The scan state.
     * @param string $message The log line.
     * @param string $type    info, success, warning or error.
     * @param array  $i18n    LogText::of()/plural() of the same line, or a
     *                        list of them joined by a space. Empty for a line
     *                        that has no template (a message from elsewhere).
     * @return array The state with the line appended.
     * @since  3.7.4
     */
    public static function append_log(array $state, string $message, string $type = 'info', array $i18n = []): array
    {
        $log = is_array($state['log'] ?? null) ? $state['log'] : [];

        // A state written before the count existed has never trimmed past what
        // it holds, so its length is the count.
        $seq = max((int) ($state['log_seq'] ?? 0), count($log));

        $entry = [
            'time'    => current_time('H:i:s'),
            'message' => $message,
            'type'    => $type,
        ];

        if (!empty($i18n)) {
            $entry[LogText::KEY] = $i18n;
        }

        $log[] = $entry;

        if (count($log) > self::MAX_LOG_ENTRIES) {
            $log = array_slice($log, -self::MAX_LOG_ENTRIES);
        }

        $state['log'] = $log;
        $state['log_seq'] = $seq + 1;

        return $state;
    }

    /**
     * The entries a reader has not seen yet.
     *
     * @param array $state  The scan state.
     * @param int   $offset How many entries the reader has already received,
     *                      counted over the whole scan (the `log_total` it was
     *                      last given).
     * @return array The unseen entries still held in the log.
     * @since  3.7.4
     */
    public static function log_after(array $state, int $offset): array
    {
        $log = is_array($state['log'] ?? null) ? $state['log'] : [];
        $total = self::log_total($state);

        // Sequence number of the oldest entry still held.
        $first = $total - count($log);
        $skip = max(0, $offset - $first);

        return $skip >= count($log) ? [] : array_values(array_slice($log, $skip));
    }

    /**
     * How many log entries this scan has written, trimmed ones included.
     *
     * @param array $state The scan state.
     * @return int The running count.
     * @since  3.7.4
     */
    public static function log_total(array $state): int
    {
        $log = is_array($state['log'] ?? null) ? $state['log'] : [];

        return max((int) ($state['log_seq'] ?? 0), count($log));
    }

    /**
     * Log entries as a reader gets them: each line in the reader's language.
     *
     * A line written with a template is put together again from it; a line
     * without one, which includes every line written before templates were
     * kept, is shown as it was stored. The template itself is not handed out,
     * so the entries keep the fields the page has always read.
     *
     * @param array $log Entries as stored in the scan state.
     * @return array Entries with time, message and type.
     * @since  3.11.5
     */
    public static function render_log(array $log): array
    {
        $out = [];

        foreach ($log as $entry) {
            if (!is_array($entry)) {
                continue;
            }

            $stored = (string) ($entry['message'] ?? '');
            $i18n   = $entry[LogText::KEY] ?? null;
            $text   = $stored;

            if (is_array($i18n) && isset($i18n['t'])) {
                $text = LogText::render($stored, [LogText::KEY => $i18n]);
            } elseif (is_array($i18n) && !empty($i18n) && array_is_list($i18n)) {
                // Several sentences in one line. One part that cannot be put
                // together makes the stored line the safer answer.
                $parts = [];

                foreach ($i18n as $part) {
                    $rendered = is_array($part) ? LogText::render('', [LogText::KEY => $part]) : '';

                    if ('' === $rendered) {
                        $parts = null;
                        break;
                    }

                    $parts[] = $rendered;
                }

                if (null !== $parts) {
                    $text = implode(' ', $parts);
                }
            }

            $out[] = [
                'time'    => $entry['time'] ?? '',
                'message' => $text,
                'type'    => $entry['type'] ?? 'info',
            ];
        }

        return $out;
    }

    private function set_step(string $step_key): void
    {
        if (!isset($this->state['steps'][$step_key])) {
            return;
        }

        // A step that is already running is being picked up after a pause, not
        // started. Announcing it again would put a second "Starting step" in
        // the log for every execution slot the step needed.
        $resuming = 'running' === $this->state['steps'][$step_key]['status'];

        $this->state['current_step'] = $step_key;
        $this->state['steps'][$step_key]['status'] = 'running';

        if (!$resuming) {
            $this->add_log(
                /* translators: %s: name of the scan step */
                sprintf(__('Starting step: %s', 'forge12-security'), $this->state['steps'][$step_key]['label']),
                'info',
                LogText::of('Starting step: %s', [self::step_term($step_key, (string) $this->state['steps'][$step_key]['label'])])
            );
        }

        $this->save_state();
    }

    private function complete_step(string $step_key): void
    {
        if (isset($this->state['steps'][$step_key])) {
            $step = &$this->state['steps'][$step_key];
            $step['status'] = 'completed';
            $this->add_log(
                sprintf(
                    /* translators: 1: name of the scan step, 2: number of files checked, 3: number of issues */
                    __('Step completed: %1$s — %2$s files checked, %3$s issues', 'forge12-security'),
                    $step['label'],
                    number_format_i18n($step['files']),
                    $step['issues']
                ),
                $step['issues'] > 0 ? 'warning' : 'success',
                LogText::of('Step completed: %1$s — %2$s files checked, %3$s issues', [self::step_term($step_key, (string) $step['label']), LogText::number($step['files']), $step['issues']])
            );
            $this->save_state();
        }
    }

    private function is_step_enabled(string $step_key): bool
    {
        return isset($this->state['steps'][$step_key])
            && $this->state['steps'][$step_key]['status'] !== 'skipped';
    }

    /**
     * Persist the scan state, stamped with the time it was written.
     *
     * That stamp is the scan's pulse. A run killed by the server leaves the
     * state saying "running" with nobody running it, and the only way to tell
     * that apart from a scan that is merely busy is how long ago it last had
     * something to say.
     *
     * @return void
     * @since  3.0.0
     */
    private function save_state(): void
    {
        // A cancelled scan has already been written as such by the request
        // that cancelled it. Writing this process's copy over it would put the
        // scan back to "running" a chunk later.
        if ($this->cancel_requested()) {
            return;
        }

        $this->state['updated_at'] = time();
        update_option(self::STATE_OPTION, $this->state, false);
    }

    /**
     * The id a cancellation is addressed to.
     *
     * Scans started before 3.7.4 carry no id; their start time serves, and it
     * is the same string in the state this process holds and in the one the
     * cancelling request reads.
     *
     * @param array $state A scan state.
     * @return string The scan's id.
     * @since  3.7.4
     */
    public static function scan_id(array $state): string
    {
        return (string) ($state['scan_id'] ?? ($state['started_at'] ?? ''));
    }

    /**
     * Has an administrator cancelled the scan this process is running?
     *
     * Read past the options cache on purpose. The cancellation is written by a
     * different request; this process's cache holds what it read at the start
     * — or, for an option that did not exist then, a note that it does not
     * exist — and would go on saying so for the rest of the run.
     *
     * Called where the state is written, which is once per chunk, not per file.
     *
     * @return bool True once the scan has been cancelled.
     * @since  3.7.4
     */
    private function cancel_requested(): bool
    {
        if ($this->cancelled) {
            return true;
        }

        $id = self::scan_id($this->state);

        if ('' === $id) {
            return false;
        }

        global $wpdb;

        $value = $wpdb->get_var(
            $wpdb->prepare(
                "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1",
                self::CANCEL_OPTION
            )
        );

        if (null === $value || (string) $value !== $id) {
            return false;
        }

        $this->cancelled = true;
        $this->paused = true;

        return true;
    }

    /**
     * What this scan has to show for itself, reduced to one string.
     *
     * Compared across a run that was killed: if the run that died left this
     * unchanged, it did no work that survived it. Covers the step statuses,
     * every cursor of the scan and the malware walk's own position, which moves
     * without the scan state being written.
     *
     * @return string A fingerprint of the scan's progress.
     * @since  3.7.4
     */
    private function progress_mark(): string
    {
        $walk = get_option('f12sec_malware_scan_state', []);
        $steps = [];

        foreach ((array) ($this->state['steps'] ?? []) as $key => $step) {
            $steps[$key] = is_array($step) ? [(string) ($step['status'] ?? ''), (int) ($step['files'] ?? 0)] : [];
        }

        return md5((string) wp_json_encode([
            $steps,
            $this->state['cursor'] ?? [],
            (int) ($this->state['files_scanned'] ?? 0),
            is_array($walk) ? [(int) ($walk['walked'] ?? 0), (int) ($walk['offset'] ?? 0), !empty($walk['completed'])] : [],
        ]));
    }

    /**
     * Book the continuation that rescues this run if the server kills it.
     *
     * The regular continuation is booked when a run pauses. A run the server
     * ends first never gets there, and until now nothing else would carry the
     * scan on but the next page anybody opened in wp-admin — on a live site the
     * scan stood still from 06:40 until the recurring event six hours later.
     * So every run books its own rescue as it starts, due once its lock has
     * gone, and a run that ends properly moves or clears it.
     *
     * @return void
     * @since  3.7.4
     */
    private function book_watchdog(): void
    {
        wp_clear_scheduled_hook(self::SCAN_HOOK, self::CONTINUE_ARGS);
        wp_schedule_single_event(time() + self::WATCHDOG_DELAY, self::SCAN_HOOK, self::CONTINUE_ARGS);
    }

    /**
     * Deal with the run before this one, if the server killed it.
     *
     * A run marks itself open as it starts and clears the mark when it pauses,
     * finishes or fails. Finding the mark still there means the previous run
     * ended without doing any of those, and the only thing that does that is
     * the server ending the process.
     *
     * Until now that went unrecorded. Every run that picked the scan up wrote
     * "resumed" and with it a fresh heartbeat, so the stall recovery — which
     * gives up on a heartbeat that does not change — never gave up: a scan
     * killed in the same place over and over stayed "running" for ever, and the
     * button to start a new one stayed disabled with it.
     *
     * @return bool True when the scan has been given up and this run must stop.
     * @since  3.7.4
     */
    private function account_for_killed_run(): bool
    {
        $open = $this->state['run_open'] ?? null;

        if (!is_array($open)) {
            return false;
        }

        $moved = (string) ($open['mark'] ?? '') !== $this->progress_mark();
        $stalled = $moved ? 0 : (int) ($this->state['stalled_kills'] ?? 0) + 1;
        $this->state['stalled_kills'] = $stalled;

        // Being killed is the only evidence of the real ceiling there is.
        $budget = self::reduce_time_budget();
        $this->max_time = min($this->max_time, (float) $budget);

        $this->add_log(
            sprintf(
                /* translators: %d: new length of a stretch in seconds */
                __('The previous stretch was ended by the server before it could pause. The next stretches will be shorter (%d s).', 'forge12-security'),
                $budget
            ),
            'warning',
            LogText::of('The previous stretch was ended by the server before it could pause. The next stretches will be shorter (%d s).', [$budget])
        );

        if ($stalled < self::MAX_STALLED_KILLS) {
            return false;
        }

        $step_key = (string) ($this->state['current_step'] ?? '');
        $step = (string) ($this->state['steps'][$step_key]['label'] ?? $step_key);
        $walk = get_option('f12sec_malware_scan_state', []);
        $last = 'malware_scan' === $step_key && is_array($walk) && !empty($walk['last_path'])
            ? PathMap::to_relative((string) $walk['last_path'])
            : (string) ($this->state['last_path'] ?? '');

        $message = sprintf(
            /* translators: 1: number of runs, 2: name of the scan step, 3: the last file reached */
            _n('The server ended the scan %1$d time during "%2$s" without it getting any further, so it has been stopped and a new scan can be started. Last file reached: %3$s', 'The server ended the scan %1$d times in a row during "%2$s" without it getting any further, so it has been stopped and a new scan can be started. Last file reached: %3$s', (int) $stalled, 'forge12-security'),
            $stalled,
            $step,
            '' !== $last ? $last : '—'
        );

        $this->fail_scan($message, $step_key, LogText::plural('The server ended the scan %1$d time during "%2$s" without it getting any further, so it has been stopped and a new scan can be started. Last file reached: %3$s', 'The server ended the scan %1$d times in a row during "%2$s" without it getting any further, so it has been stopped and a new scan can be started. Last file reached: %3$s', (int) $stalled, [$stalled, self::step_term($step_key, $step), '' !== $last ? $last : '—']));

        return true;
    }

    /**
     * Stop the scan for good: failed, unlocked, nothing booked to continue it.
     *
     * @param string $message  What the operator is told.
     * @param string $step_key The step the scan was in.
     * @return void
     * @since  3.8.4
     */
    private function fail_scan(string $message, string $step_key, array $i18n = []): void
    {
        unset($this->state['run_open']);
        $this->add_log($message, 'error', $i18n);
        $this->state['status'] = 'failed';
        $this->state['completed'] = false;
        $this->state['failed_at'] = current_time('mysql', true);
        $this->state['error'] = $message;
        $this->state['current_step'] = '';
        $this->state['current_directory'] = '';
        $this->save_state();

        delete_transient('f12sec_file_scan_lock');
        delete_option(self::PROGRESS_OPTION);
        wp_clear_scheduled_hook(self::SCAN_HOOK, self::CONTINUE_ARGS);

        /** This action is documented in run_scan(). */
        do_action('forge12_security/scanner/scan_failed', [
            'files_scanned' => (int) ($this->state['files_scanned'] ?? 0),
            'step'          => $step_key,
            'error'         => $message,
        ]);
    }

    /**
     * Seconds one run of the malware walk may take when nothing else drives it.
     *
     * The same budget a scan run gets, for the same reason: the walk on its own
     * schedule is killed by the same server as the scan.
     *
     * @return float Seconds.
     * @since  3.7.4
     */
    public static function run_seconds(): float
    {
        return self::time_budget(Forge12_Security::getInstance()->get_settings()) * 0.8;
    }

    /**
     * The moment this run has to have stopped by.
     *
     * @return float A microtime() value.
     * @since  3.7.4
     */
    private function deadline(): float
    {
        return $this->start_time + $this->max_time * 0.8;
    }

    /**
     * How many seconds this run may take before it stops and books a successor.
     *
     * Deliberately not derived from max_execution_time alone, which is what the
     * first attempt at this did and why a customer's scan died in the same
     * place for hours. The REST trigger raises the limit with set_time_limit()
     * and ini_get() then dutifully reports the raised value — but PHP-FPM's
     * request_terminate_timeout is a separate ceiling that set_time_limit()
     * cannot lift and that nothing in PHP will admit to. Believing the reported
     * limit means being killed before the pause check ever runs, and a killed
     * run books nothing to continue it.
     *
     * So the budget starts small, is capped by any real limit that is smaller
     * still, and shrinks further when a run is seen to have died. Being
     * conservative costs a few more requests; being wrong costs a scan that
     * never finishes.
     *
     * @param array $settings The plugin settings.
     * @return float Seconds this run may spend.
     * @since  3.3.3
     */
    private static function time_budget(array $settings): float
    {
        $budget = (int) ($settings['scan_time_budget'] ?? 0);

        if ($budget <= 0) {
            $budget = self::DEFAULT_TIME_BUDGET;
        }

        // Lowered by the recovery each time a run is found to have been killed,
        // so a host with a tight ceiling converges on a bite it can chew.
        $learned = (int) get_option(self::BUDGET_OPTION, 0);

        if ($learned > 0) {
            $budget = min($budget, $learned);
        }

        $reported = (int) ini_get('max_execution_time');

        if ($reported > 0) {
            $budget = min($budget, $reported);
        }

        return (float) max(self::MIN_TIME_BUDGET, $budget);
    }

    /**
     * Take a smaller bite next time, because the last one was not swallowed.
     *
     * Called when a run is found to have stopped without booking a successor,
     * which is the only evidence available that the real ceiling is lower than
     * the one PHP reports.
     *
     * @return int The new budget in seconds.
     * @since  3.3.3
     */
    public static function reduce_time_budget(): int
    {
        $current = (int) get_option(self::BUDGET_OPTION, 0);

        if ($current <= 0) {
            $current = self::DEFAULT_TIME_BUDGET;
        }

        $reduced = max(self::MIN_TIME_BUDGET, (int) floor($current / 2));
        update_option(self::BUDGET_OPTION, $reduced, false);

        return $reduced;
    }

    /**
     * Note the file being looked at, and publish it if enough time has passed.
     *
     * Called for every file the scan touches, not only for the ones it has
     * something to say about. That distinction was the whole problem with the
     * old display: during the walk for unknown files, the path shown was the
     * last *finding*, so on a healthy installation it sat unchanged for the
     * length of the walk and the scan looked stuck while it was working
     * perfectly.
     *
     * @param string $relative_path The path being examined, relative to ABSPATH.
     * @return void
     * @since  3.3.4
     */
    private function tick(string $relative_path): void
    {
        $this->state['last_path'] = $relative_path;

        $now = microtime(true);

        if (($now - $this->last_progress) < self::PROGRESS_INTERVAL) {
            return;
        }

        $this->last_progress = $now;

        $window = $now - $this->window_start;
        $scanned = (int) ($this->state['files_scanned'] ?? 0);

        if ($window >= 0.5) {
            $this->rate = max(0.0, ($scanned - $this->window_files) / $window);
        }

        if ($window >= self::RATE_WINDOW) {
            $this->window_start = $now;
            $this->window_files = $scanned;
        }

        update_option(self::PROGRESS_OPTION, [
            'last_path'         => $relative_path,
            'current_directory' => (string) ($this->state['current_directory'] ?? ''),
            'current_step'      => (string) ($this->state['current_step'] ?? ''),
            'files_scanned'     => $scanned,
            'issues_found'      => (int) ($this->state['issues_found'] ?? 0),
            'rate'              => round($this->rate, 1),
            'active_seconds'    => round($this->active_seconds(), 1),
            'updated_at'        => time(),
        ], false);
    }

    /**
     * Seconds this scan has spent working, across every request it has taken.
     *
     * Wall-clock time since the scan started would count the gaps between
     * requests, which on a site waiting for its next continuation is most of
     * it. This counts only the time something was actually running, so the
     * figure means the same thing whether a scan took one request or forty.
     *
     * @return float Seconds of work.
     * @since  3.3.4
     */
    private function active_seconds(): float
    {
        return $this->carried_seconds + (microtime(true) - $this->start_time);
    }

    private function should_pause(): bool
    {
        return '' !== $this->pause_reason();
    }

    /**
     * Why this run has to stop, if it does.
     *
     * Told apart because the three are not the same to the operator: a pause for
     * time moves the scan on, a pause for memory does not unless something
     * changes, and a cancellation is a decision.
     *
     * @return string 'cancelled', 'time', 'memory', or '' when the run may go on.
     * @since  3.8.4
     */
    private function pause_reason(): string
    {
        if ($this->cancelled) {
            return 'cancelled';
        }
        if (microtime(true) > $this->deadline()) {
            return 'time';
        }
        if ($this->limit_bytes > 0 && memory_get_usage(true) > $this->limit_bytes * 0.8) {
            return 'memory';
        }
        return '';
    }

    /**
     * Stop this run at a safe point and book the request that continues it.
     *
     * The continuation carries an argument the recurring event does not, so
     * WordPress files it as a separate event. That matters:
     * `wp_schedule_single_event()` silently refuses a booking within ten
     * minutes of an existing event for the same hook *and* arguments, and the
     * scan interval goes as low as fifteen minutes — so a scan pausing shortly
     * before its own next recurring run would have had its continuation
     * dropped on the floor, with nothing left to resume it.
     *
     * @return void
     * @since  3.3.2
     */
    /**
     * Is a scan sitting here paused with nobody running it?
     *
     * The lock is held for the length of a run and dropped when a run pauses,
     * so its absence under a "running" state means the scan has stopped
     * between bites. The few seconds of grace keep a second request from
     * jumping into the gap between one bite finishing and the next starting.
     *
     * @return bool True when somebody should run the next stretch.
     * @since  3.3.17
     */
    public function can_continue(): bool
    {
        $state = get_option(self::STATE_OPTION, []);

        if (!is_array($state) || ($state['status'] ?? '') !== 'running' || empty($state['steps'])) {
            return false;
        }

        if (get_transient('f12sec_file_scan_lock')) {
            return false;
        }

        $heartbeat = (int) ($state['updated_at'] ?? 0);

        return $heartbeat > 0 && (time() - $heartbeat) >= self::CONTINUE_GRACE;
    }

    /**
     * Carry a stalled scan forward on the back of an ordinary admin request.
     *
     * A scan outlives the request that starts it and moves in bites. Until now
     * the only thing reliably asking for the next bite was the scanner screen's
     * polling loop — and browsers throttle timers in a background tab, so
     * switching away from that tab stopped the scan dead. Watching it made it
     * work, which is the wrong way round and looks exactly like the hang a
     * customer reported in July.
     *
     * Any page in wp-admin will do. The work runs on `shutdown`, after the
     * response has gone, so the page the administrator actually asked for is
     * not held up by it.
     *
     * @return void
     * @since  3.3.17
     */
    public function continue_on_admin_request(): void
    {
        // admin_init also runs for anonymous calls to admin-post.php and
        // admin-ajax.php. Only an administrator's page load carries the scan;
        // anyone else could drive it as often as they liked (F12S-62).
        if (!current_user_can('manage_options')) {
            return;
        }

        // Not on the scanner screen itself: its polling loop is already asking,
        // and two askers means two runs racing for the same lock.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if (isset($_GET['page']) && 'f12-security' === sanitize_key(wp_unslash($_GET['page']))) {
            return;
        }

        if (wp_doing_ajax() || wp_doing_cron() || !$this->can_continue()) {
            return;
        }

        // Only where the response can genuinely be let go of first.
        //
        // `shutdown` runs after the output, but the connection stays open until
        // PHP exits — so without fastcgi_finish_request() the administrator
        // waits out the whole stretch before their page appears. That is up to
        // twenty seconds on a login, and it is exactly what a scan step did to
        // the browser test that caught this. A slow admin area is not a fair
        // price for a scan that finishes sooner; where the response cannot be
        // released, the booked cron event remains the way forward.
        /**
         * Whether this request can send its response and carry on working.
         *
         * @param bool $can True when the response can be released early.
         * @since 3.3.17
         */
        $can_release = (bool) apply_filters(
            'forge12_security/scanner/can_release_response',
            function_exists('fastcgi_finish_request')
        );

        if (!$can_release) {
            return;
        }

        // One nudge at a time. Several admin requests can land in the same
        // second, and each of them finding the same stalled scan would start
        // the same stretch several times over.
        if (!$this->claim_nudge()) {
            return;
        }

        add_action('shutdown', function (): void {
            // Hand the page over before doing any work.
            if (function_exists('fastcgi_finish_request')) {
                fastcgi_finish_request();
            }

            $this->run_scan();
        }, 999);
    }

    /**
     * Take the right to nudge the scan, for a few seconds.
     *
     * @return bool True when this request may run the next stretch.
     * @since  3.3.17
     */
    private function claim_nudge(): bool
    {
        $key = 'f12sec_file_scan_nudge';

        if (get_transient($key)) {
            return false;
        }

        set_transient($key, time(), 30);

        return true;
    }

    private function pause_scan(): void
    {
        $this->paused = true;

        if ($this->cancel_requested()) {
            return;
        }

        // Ended in order: the next run is not picking up after a killing.
        unset($this->state['run_open']);
        $this->state['stalled_kills'] = 0;
        $this->state['active_seconds'] = round($this->active_seconds(), 1);

        $memory = 'memory' === $this->pause_reason();
        $used   = (int) round(memory_get_usage(true) / 1048576);
        $limit  = (int) round($this->limit_bytes / 1048576);

        if ($memory) {
            // Counted only while nothing moves. A long scan that pauses for
            // memory now and then and gets further each time is working; one
            // that pauses again at the same mark will do so for ever.
            $mark  = $this->progress_mark();
            $same  = (string) ($this->state['memory_pause_mark'] ?? '') === $mark;
            $count = $same ? (int) ($this->state['memory_pauses'] ?? 0) + 1 : 1;

            $this->state['memory_pause_mark'] = $mark;
            $this->state['memory_pauses']     = $count;

            if ($count >= self::MAX_MEMORY_PAUSES) {
                $step_key = (string) ($this->state['current_step'] ?? '');
                $step     = (string) ($this->state['steps'][$step_key]['label'] ?? $step_key);

                $this->fail_scan(
                    sprintf(
                        /* translators: 1: number of pauses, 2: name of the scan step, 3: memory in use in MB, 4: memory limit in MB */
                        _n(
                            'The scan paused %1$d time during "%2$s" because PHP\'s memory was nearly used up (%3$d MB of %4$d MB), and it got no further, so it has been stopped. Raise WP_MEMORY_LIMIT or the memory_limit of the server (256M is usually enough) and start a new scan.',
                            'The scan paused %1$d times in a row during "%2$s" because PHP\'s memory was nearly used up (%3$d MB of %4$d MB), and it got no further, so it has been stopped. Raise WP_MEMORY_LIMIT or the memory_limit of the server (256M is usually enough) and start a new scan.',
                            (int) $count,
                            'forge12-security'
                        ),
                        $count,
                        '' !== $step ? $step : '—',
                        $used,
                        $limit
                    ),
                    $step_key,
                    LogText::plural(
                        'The scan paused %1$d time during "%2$s" because PHP\'s memory was nearly used up (%3$d MB of %4$d MB), and it got no further, so it has been stopped. Raise WP_MEMORY_LIMIT or the memory_limit of the server (256M is usually enough) and start a new scan.',
                        'The scan paused %1$d times in a row during "%2$s" because PHP\'s memory was nearly used up (%3$d MB of %4$d MB), and it got no further, so it has been stopped. Raise WP_MEMORY_LIMIT or the memory_limit of the server (256M is usually enough) and start a new scan.',
                        (int) $count,
                        [$count, '' !== $step ? self::step_term($step_key, $step) : '—', $used, $limit]
                    )
                );

                return;
            }
        } else {
            unset($this->state['memory_pause_mark'], $this->state['memory_pauses']);
        }

        // A pause is only a pause if something comes back. Where the heartbeat
        // proves that nothing does, "will resume automatically" is a promise the
        // operator has no way to check.
        $cron = \Forge12\Security\Core\CronHealth::report();

        if ('critical' === $cron['state']) {
            $this->add_log(
                $memory
                    /* translators: 1: memory in use in MB, 2: memory limit in MB */
                    ? sprintf(__('Memory limit reached (%1$d MB of %2$d MB in use) — the scan is paused, and nothing on this site will resume it.', 'forge12-security'), $used, $limit)
                    : __('Execution limit reached — the scan is paused, and nothing on this site will resume it.', 'forge12-security'),
                'error',
                $memory
                    ? LogText::of('Memory limit reached (%1$d MB of %2$d MB in use) — the scan is paused, and nothing on this site will resume it.', [$used, $limit])
                    : LogText::of('Execution limit reached — the scan is paused, and nothing on this site will resume it.')
            );
            $this->add_log($cron['summary'], 'error', (array) ($cron['summary_i18n'] ?? []));
        } else {
            $this->add_log(
                $memory
                    /* translators: 1: memory in use in MB, 2: memory limit in MB */
                    ? sprintf(__('Memory limit reached (%1$d MB of %2$d MB in use) — scan will resume automatically', 'forge12-security'), $used, $limit)
                    : __('Execution limit reached — scan will resume automatically', 'forge12-security'),
                'info',
                $memory
                    ? LogText::of('Memory limit reached (%1$d MB of %2$d MB in use) — scan will resume automatically', [$used, $limit])
                    : LogText::of('Execution limit reached — scan will resume automatically')
            );

            if (defined('DISABLE_WP_CRON') && DISABLE_WP_CRON) {
                $this->add_log(
                    __('WP-Cron is disabled here — the scan continues when the server cron next calls wp-cron.php.', 'forge12-security'),
                    'info',
                    LogText::of('WP-Cron is disabled here — the scan continues when the server cron next calls wp-cron.php.')
                );
            }
        }

        $this->save_state();

        // Rebooked, not merely booked if missing: the continuation already on
        // the books is this run's own safety net, due only after its lock has
        // expired, and keeping it would leave the scan idle for two minutes
        // after every pause.
        wp_clear_scheduled_hook(self::SCAN_HOOK, self::CONTINUE_ARGS);
        wp_schedule_single_event(time() + 5, self::SCAN_HOOK, self::CONTINUE_ARGS);
    }

    public function run_scan(): void
    {
        $lock_key = 'f12sec_file_scan_lock';
        $existing_lock = get_transient($lock_key);

        if ($existing_lock) {
            $lock_age = time() - (int) $existing_lock;
            if ($lock_age < self::LOCK_TTL) {
                return;
            }
            // Stale lock — clear it
            delete_transient($lock_key);
        }

        // A continuation is only ever meant to continue. One that fires after
        // its scan finished, failed or was cancelled would otherwise fall
        // through to the fresh-scan branch below and start a whole new scan
        // nobody asked for. WP-Cron hands the booking's arguments to the hook.
        $existing = get_option(self::STATE_OPTION);
        $running  = is_array($existing)
            && ($existing['status'] ?? '') === 'running'
            && !empty($existing['steps']) && is_array($existing['steps']);

        if (!$running && in_array(self::CONTINUE_ARGS[0], func_get_args(), true)) {
            return;
        }

        set_transient($lock_key, time(), self::LOCK_TTL);

        $app = Forge12_Security::getInstance();

        if (!$app->is_module_enabled('file_scanner')) {
            delete_transient($lock_key);
            $this->write_error_state(__('Module file_scanner is disabled. Enable it in Settings → Modules.', 'forge12-security'));
            return;
        }

        $settings = $app->get_settings();
        $chunk_size = (int) ($settings['scan_chunk_size'] ?? 500);

        $this->start_time = microtime(true);
        $this->max_time = self::time_budget($settings);
        $this->last_progress = 0.0;
        $this->window_start = $this->start_time;
        $this->rate = 0.0;

        $memory_limit = ini_get('memory_limit');
        $this->limit_bytes = wp_convert_hr_to_bytes($memory_limit);
        $this->paused = false;

        // A resume of a paused scan has steps with progress.
        $is_resume = $running;
        $this->cancelled = false;

        if ($is_resume) {
            $this->state = $existing;
            $this->carried_seconds = (float) ($existing['active_seconds'] ?? 0);
            $this->window_files = (int) ($existing['files_scanned'] ?? 0);
            $this->add_log(__('Scan resumed after execution pause', 'forge12-security'), 'info', LogText::of('Scan resumed after execution pause'));

            if ($this->account_for_killed_run()) {
                return;
            }

            $this->save_state();
        } else {
            // Before the clearing, and it has to be: a finding whose file has
            // gone since the last scan is the trace of a cleanup somebody did
            // by hand, and the path is worth watching afterwards. One line
            // later the row that names it no longer exists.
            $scanner_controller = $app->get_controller(ControllerScanner::class);
            $persistence = $scanner_controller ? $scanner_controller->get_extension('persistence') : null;
            $watched = $persistence ? $persistence->note_removed_findings() : 0;

            // Fresh scan: clear previous findings so the results list only shows
            // what this run detects. Baselines, ignored (false positives) and
            // quarantined entries are preserved.
            $cleared = (new Model_FileChecksum($app))->delete_findings();
            $this->init_state();
            $this->add_log(__('Security scan started', 'forge12-security'), 'info', LogText::of('Security scan started'));
            if ($cleared > 0) {
                $this->add_log(
                    /* translators: %d: number of findings removed */
                    sprintf(_n('Cleared %d previous finding', 'Cleared %d previous findings', (int) $cleared, 'forge12-security'), $cleared),
                    'info',
                    LogText::plural('Cleared %d previous finding', 'Cleared %d previous findings', (int) $cleared, [$cleared])
                );
            }
            if ($watched > 0) {
                $this->add_log(
                    sprintf(
                        /* translators: %d: number of files */
                        _n('%d reported file is gone since the last scan. Nothing here removed it, so the path is watched from now on — a file that comes back on its own is put back by something.', '%d reported files are gone since the last scan. Nothing here removed them, so the paths are watched from now on — a file that comes back on its own is put back by something.', (int) $watched, 'forge12-security'),
                        $watched
                    ),
                    'info',
                    LogText::plural('%d reported file is gone since the last scan. Nothing here removed it, so the path is watched from now on — a file that comes back on its own is put back by something.', '%d reported files are gone since the last scan. Nothing here removed them, so the paths are watched from now on — a file that comes back on its own is put back by something.', (int) $watched, [$watched])
                );
            }
            $this->add_log(
                /* translators: 1: WordPress version, 2: PHP version, 3: max_execution_time in seconds */
                sprintf(__('WordPress %1$s | PHP %2$s | max_execution_time=%3$ss', 'forge12-security'), get_bloginfo('version'), PHP_VERSION, $this->max_time),
                'info',
                LogText::of('WordPress %1$s | PHP %2$s | max_execution_time=%3$ss', [get_bloginfo('version'), PHP_VERSION, $this->max_time])
            );
            $this->save_state();
        }

        // Open this run. Cleared again when it pauses, completes or fails; a
        // run that finds it still set knows its predecessor was killed.
        $this->state['run_open'] = [
            'at'   => time(),
            'mark' => $this->progress_mark(),
        ];
        $this->save_state();
        $this->book_watchdog();

        /**
         * Fires when a file scan begins, before the first step runs.
         *
         * A resume is not a new scan: it continues one that hit the execution
         * limit mid-way, so listeners keeping their own counters must not reset
         * them here.
         *
         * @param bool $is_resume True when continuing a paused scan.
         * @since 3.3.0
         */
        do_action('forge12_security/scanner/scan_started', $is_resume);

        try {

        $model = new Model_FileChecksum($app);

        $steps_to_run = [
            ['server_state',     fn() => $this->run_server_state()],
            ['core_integrity',   fn() => $this->run_file_changes($model, $chunk_size, $settings)],
            ['malware_scan',     fn() => $this->run_malware_scan_step()],
            // After the malware scan, never before: the inventory comparison
            // rides along on that walk, so its results do not exist until it
            // has finished.
            ['known_hashes',     fn() => $this->run_known_hashes_step()],
            ['content_safety',   fn() => $this->run_content_safety_step()],
            ['public_files',     fn() => $this->run_public_files_step()],
            ['password_strength', fn() => $this->run_password_strength_step()],
            ['vulnerability',    fn() => $this->run_vulnerability_step()],
            ['user_audit',       fn() => $this->run_user_audit_step()],
            ['persistence',      fn() => $this->run_persistence_step()],
        ];

        foreach ($steps_to_run as [$key, $runner]) {
            if ($this->paused) {
                break;
            }
            $step_status = $this->state['steps'][$key]['status'] ?? 'pending';
            if ($step_status === 'completed' || $step_status === 'skipped') {
                continue;
            }
            if (!$this->is_step_enabled($key)) {
                continue;
            }

            // Every step but the file walk runs start to finish or not at all —
            // the malware and vulnerability scanners keep their own state and
            // cannot be interrupted here. Starting one with seconds left on the
            // clock is how a scan gets killed by the server instead of paused,
            // and a killed scan books nothing to continue it.
            if ($this->should_pause()) {
                $this->pause_scan();
                break;
            }

            $runner();
        }

        if ($this->paused) {
            delete_transient($lock_key);
            return;
        }

        // Mark scan complete
        unset($this->state['run_open']);
        $this->state['stalled_kills'] = 0;
        $this->state['status'] = 'completed';
        $this->state['completed'] = true;
        $this->state['completed_at'] = current_time('mysql', true);
        $this->state['current_step'] = '';
        $this->state['current_directory'] = '';
        $this->state['active_seconds'] = round($this->active_seconds(), 1);
        $this->state['cursor'] = self::EMPTY_CURSOR;

        // The live figures belong to a scan that is happening. Leaving them
        // behind would have the finished report quoting a rate from whichever
        // moment the last write landed on.
        delete_option(self::PROGRESS_OPTION);

        // A run that pauses and is then finished off by the recurring event
        // leaves its own continuation still on the books. Firing it would start
        // a second scan minutes after this one reported it was done.
        wp_clear_scheduled_hook(self::SCAN_HOOK, self::CONTINUE_ARGS);

        // Working time over every stretch of the scan. Measured from the start
        // of this request, a scan that took seven hours in forty stretches
        // reported itself done "in 27.6 s".
        $elapsed = $this->state['active_seconds'];
        $this->add_log('——————————————', 'info');
        $this->add_log(
            sprintf(
                /* translators: 1: number of files, 2: number of issues, 3: duration in seconds */
                __('Scan complete. %1$s files scanned, %2$s issues found in %3$ss.', 'forge12-security'),
                number_format_i18n($this->state['files_scanned']),
                $this->state['issues_found'],
                $elapsed
            ),
            'success',
            LogText::of('Scan complete. %1$s files scanned, %2$s issues found in %3$ss.', [LogText::number($this->state['files_scanned']), $this->state['issues_found'], $elapsed])
        );
        $this->save_state();

        delete_transient($lock_key);

        do_action(
            'forge12_security/log',
            'file_scan_completed',
            /* translators: %d: number of files checked */
            sprintf(_n('File integrity scan completed. %d file checked.', 'File integrity scan completed. %d files checked.', (int) $this->state['files_scanned'], 'forge12-security'), $this->state['files_scanned']),
            'info',
            [
                'total_files'  => $this->state['files_scanned'],
                'issues_found' => $this->state['issues_found'],
                'completed'    => current_time('mysql', true),
            ]
        );

        /**
         * Fires once a file scan has run every enabled step to the end.
         *
         * @param array $summary files_scanned and issues_found for this run.
         * @since 3.3.0
         */
        do_action('forge12_security/scanner/scan_completed', [
            'files_scanned' => (int) $this->state['files_scanned'],
            'issues_found'  => (int) $this->state['issues_found'],
        ]);

        } catch (\Throwable $e) {
            // Cancelled mid-run: the request that cancelled it wrote the final
            // state already, and whatever went wrong afterwards is not news.
            if ($this->cancelled) {
                delete_transient($lock_key);

                return;
            }

            $message = sprintf(
                /* translators: 1: error message, 2: file path, 3: line number */
                __('SCAN ERROR: %1$s in %2$s:%3$d', 'forge12-security'),
                $e->getMessage(),
                basename($e->getFile()),
                $e->getLine()
            );

            $this->add_log($message, 'error', LogText::of('SCAN ERROR: %1$s in %2$s:%3$d', [$e->getMessage(), basename($e->getFile()), $e->getLine()]));

            // Read before the live fields are cleared below — which step was in
            // hand is the most useful thing about a failure.
            $failed_step = (string) ($this->state['current_step'] ?? '');
            $scanned     = (int) ($this->state['files_scanned'] ?? 0);

            // Not 'completed'. A run that died partway has steps it never
            // reached, and calling that finished is the most misleading thing
            // this scanner can do: the screen said "completed, 100%" while six
            // of nine steps had never started, so nobody had any reason to
            // doubt the result — including a vulnerability check that never
            // ran. 'failed' is a terminal state too, so the poller stops and
            // `can_continue()` (which requires 'running') will not resume it.
            unset($this->state['run_open']);
            $this->state['status'] = 'failed';
            $this->state['completed'] = false;
            $this->state['failed_at'] = current_time('mysql', true);
            $this->state['error'] = $message;
            $this->state['current_step'] = '';
            $this->state['current_directory'] = '';
            $this->save_state();
            delete_transient($lock_key);
            delete_option(self::PROGRESS_OPTION);

            // The run's safety net would otherwise fire into a failed scan.
            wp_clear_scheduled_hook(self::SCAN_HOOK, self::CONTINUE_ARGS);

            do_action(
                'forge12_security/log',
                'file_scan_failed',
                sprintf(
                    /* translators: 1: number of files scanned, 2: the error */
                    _n('File integrity scan stopped after %1$d file: %2$s', 'File integrity scan stopped after %1$d files: %2$s', (int) $scanned, 'forge12-security'),
                    $scanned,
                    $e->getMessage()
                ),
                'high',
                [
                    'files_scanned' => $scanned,
                    'step'          => $failed_step,
                    'file'          => basename($e->getFile()) . ':' . $e->getLine(),
                ]
            );

            /**
             * Fires when a scan ended without reaching the end.
             *
             * The counterpart to `scan_completed`, and the reason it exists:
             * anything mirroring the scan's state — the Pro plugin's status
             * transient, which its CLI reads to decide whether a scan is
             * already under way — would otherwise sit on 'running' for ever,
             * because the only news it ever got was of a scan finishing.
             *
             * @param array $summary files_scanned, the step in hand, and the error.
             * @since 3.3.14
             */
            do_action('forge12_security/scanner/scan_failed', [
                'files_scanned' => $scanned,
                'step'          => $failed_step,
                'error'         => $e->getMessage(),
            ]);
        }
    }

    private function write_error_state(string $message): void
    {
        update_option(self::STATE_OPTION, [
            // A scan that could not start has not finished either. The screen
            // reads this state, and 'completed' put a green tick and a fresh
            // timestamp on a run that never happened.
            'status'       => 'failed',
            'completed'    => false,
            'failed_at'    => current_time('mysql', true),
            'error'        => $message,
            'steps'        => [],
            'log'          => [['time' => current_time('H:i:s'), 'message' => $message, 'type' => 'error']],
            'files_scanned' => 0,
            'issues_found'  => 0,
            'current_step'  => '',
            'current_directory' => '',
            'last_path'     => '',
            'total_files'   => 0,
            'started_at'    => current_time('mysql', true),
        ], false);
    }

    /**
     * Record what this scan found about one file, and say so out loud.
     *
     * The single point where a scan writes its verdict for a file. Anything
     * that wants to act per file — the Pro plugin's content snapshots, for one
     * — listens here instead of walking the filesystem a second time. That
     * second walk is what this consolidates away: two scanners over the same
     * tree meant every protection rule had to be written twice, and the one
     * that was missed reported WordPress core as malware.
     *
     * Deliberately not called by the restore paths. Putting a file back is not
     * a scan finding, and a listener that snapshotted on restore would capture
     * the state we just replaced.
     *
     * @param Model_FileChecksum $model         The checksum model to write through.
     * @param string             $relative_path ABSPATH-relative path with forward slashes.
     * @param array              $data          The row payload, including 'status'.
     * @return void
     * @since  3.3.0
     */
    private function record_file(Model_FileChecksum $model, string $relative_path, array $data): void
    {
        $model->upsert_by_path($relative_path, $data);

        /**
         * Fires once per file as a scan records its verdict.
         *
         * @param string $relative_path ABSPATH-relative path.
         * @param string $absolute_path Absolute path to the same file.
         * @param string $status        clean, modified, missing, added or suspicious.
         * @param array  $data          The full row payload that was written.
         * @since 3.3.0
         */
        do_action(
            'forge12_security/scanner/file_recorded',
            $relative_path,
            PathMap::to_absolute($relative_path),
            (string) ($data['status'] ?? ''),
            $data
        );
    }

    private function run_file_changes(Model_FileChecksum $model, int $chunk_size, array $settings): void
    {
        $this->set_step('core_integrity');

        // Before the manifest, and on purpose: this one asks about places
        // no manifest can describe, so it is the only part of the step that
        // still works on a host with no outbound HTTP — where every other
        // check here is skipped for want of checksums.
        $this->run_data_files_sub($model, $chunk_size, $settings);

        if ($this->paused) {
            return;
        }

        $resumed = $this->cursor('core_index') > 0;

        if (!$resumed) {
            $this->add_log(__('Fetching WordPress core checksums...', 'forge12-security'), 'info', LogText::of('Fetching WordPress core checksums...'));
            $this->save_state();
        }

        $checksums = $this->get_core_checksums();

        if (empty($checksums)) {
            $this->add_log(__('Could not fetch core checksums from WordPress.org', 'forge12-security'), 'error', LogText::of('Could not fetch core checksums from WordPress.org'));
            $this->state['steps']['core_integrity']['status'] = 'error';
            $this->save_state();
            return;
        }

        $files = array_keys($checksums);
        $total = count($files);
        $this->state['total_files'] = $total;

        // The manifest is cached for a day, so a resume normally walks the very
        // same list and the saved index still points at the same file. If the
        // list changed — a core update landed mid-scan — that index means
        // nothing any more and the only honest move is to walk it again.
        $start = $this->cursor('core_index');

        if ($this->cursor('core_total') !== $total) {
            $start = 0;
            $this->set_cursor('core_total', $total);
            $this->set_cursor('core_modified', 0);
            $this->set_cursor('core_missing', 0);
            $this->set_cursor('core_bundled', 0);
            $this->set_cursor('core_excluded', 0);
        }

        if (!$resumed) {
            $this->add_log(
                /* translators: %s: number of checksums */
                sprintf(__('Received %s core checksums from WordPress.org', 'forge12-security'), number_format_i18n($total)),
                'success',
                LogText::of('Received %s core checksums from WordPress.org', [LogText::number($total)])
            );
        }

        $this->save_state();

        $modified_count = $this->cursor('core_modified');
        $missing_count  = $this->cursor('core_missing');
        $bundled_count  = $this->cursor('core_bundled');
        $excluded_count = $this->cursor('core_excluded');
        $last_dir = '';

        for ($i = $start; $i < $total; $i++) {
            $file = $files[$i];
            $absolute_path = PathMap::to_absolute($file);
            $expected_hash = $checksums[$file];
            $this->tick($file);

            $dir = dirname($file);
            if ($dir !== $last_dir) {
                $last_dir = $dir;
                $this->state['current_directory'] = $dir;
                $this->add_log(
                    /* translators: %s: directory path */
                    sprintf(__('Scanning directory: %s/', 'forge12-security'), $dir),
                    'info', LogText::of('Scanning directory: %s/', [$dir])
                );
            }

            // Asked first, and of every file: an excluded path is one the
            // operator has taken responsibility for, and the answer has to be
            // the same whichever check would otherwise have judged it.
            if (ScanExclusions::matches($file)) {
                $excluded_count++;
            } elseif (!file_exists($absolute_path)) {
                // The manifest lists what WordPress ships *with* as well as
                // what it is made of: the default themes, Akismet, hello.php.
                // Deleting those is routine housekeeping, not tampering, and
                // reporting them buried one customer's 28 real findings under
                // 580 invented ones. is_core_path() draws that line already —
                // anything under wp-content is bundled extra, not core.
                if ($this->is_core_path($absolute_path)) {
                    $this->record_file($model, $file, [
                        'expected_hash' => $expected_hash,
                        'current_hash'  => '',
                        'status'        => 'missing',
                        'file_size'     => 0,
                        'last_scanned'  => current_time('mysql', true),
                    ]);
                    $missing_count++;
                    $this->state['issues_found']++;
                    $this->state['steps']['core_integrity']['issues']++;
                    $this->add_log(
                        /* translators: %s: path of the missing WordPress core file */
                        sprintf(__('Missing core file: %s', 'forge12-security'), $file),
                        'warning',
                        LogText::of('Missing core file: %s', [$file])
                    );
                } else {
                    $bundled_count++;
                }
            } elseif (!$this->is_core_path($absolute_path)) {
                // The same line the missing branch draws, for the same reason.
                // Asking for the manifest with a locale gets the translation
                // files back in it — wp-content/languages/de_DE.mo and some
                // seventy .json files — and WordPress updates those on their
                // own schedule, independently of the release they were
                // published beside. Every German installation therefore
                // reported dozens of "modified core files" that were nothing of
                // the sort. Bundled default themes are the same story: their
                // own step judges them, and it knows what a theme update is.
                //
                // Not `continue`: the cursor and the time check at the foot of
                // this loop have to run for every entry. Skipping them is what
                // once let a stretch of 580 consecutive entries pass without
                // the time limit being looked at.
                $bundled_count++;
            } else {
                $current_hash = md5_file($absolute_path);
                $file_size = (int) filesize($absolute_path);

                if ($current_hash === $expected_hash) {
                    $status = 'clean';
                } else {
                    $status = 'modified';
                    $modified_count++;
                    $this->state['issues_found']++;
                    $this->state['steps']['core_integrity']['issues']++;
                    $this->add_log(
                        /* translators: %s: path of the modified WordPress core file */
                        sprintf(__('Modified core file: %s', 'forge12-security'), $file),
                        'warning',
                        LogText::of('Modified core file: %s', [$file])
                    );

                    do_action(
                        'forge12_security/log',
                        'file_modified',
                        /* translators: %s: path of the modified WordPress core file */
                        sprintf(__('Modified core file detected: %s', 'forge12-security'), $file),
                        'warning',
                        ['file' => $file, 'expected_hash' => $expected_hash, 'current_hash' => $current_hash]
                    );
                }

                $this->record_file($model, $file, [
                    'expected_hash' => $expected_hash,
                    'current_hash'  => $current_hash,
                    'status'        => $status,
                    'file_size'     => $file_size,
                    'last_scanned'  => current_time('mysql', true),
                ]);

                $this->state['files_scanned']++;
                $this->state['steps']['core_integrity']['files']++;
            }

            $this->set_cursor('core_index', $i + 1);
            $this->set_cursor('core_modified', $modified_count);
            $this->set_cursor('core_missing', $missing_count);
            $this->set_cursor('core_bundled', $bundled_count);
            $this->set_cursor('core_excluded', $excluded_count);

            if (($i + 1) % $chunk_size === 0) {
                $this->add_log($this->core_progress_line($i + 1, $total, $modified_count, $missing_count), 'info', $this->core_progress_text($i + 1, $total, $modified_count, $missing_count));
                $this->save_state();

                if (!empty($settings['scanner_low_resource'])) {
                    usleep(500000);
                }
            }

            // Asked for every file, present or absent. A missing file used to
            // skip straight to the next one, and this site is missing 580
            // consecutive manifest entries — the whole of a deleted default
            // theme — so the limit went unchecked for that entire stretch.
            if ($this->should_pause()) {
                $this->pause_scan();
                return;
            }
        }

        if ($start < $total) {
            $this->add_log($this->core_progress_line($total, $total, $modified_count, $missing_count), 'info', $this->core_progress_text($total, $total, $modified_count, $missing_count));

            if ($excluded_count > 0) {
                $this->add_log(
                    sprintf(
                        /* translators: %s: number of files */
                        __('%s core file(s) were not judged — they sit under an excluded path', 'forge12-security'),
                        number_format_i18n($excluded_count)
                    ),
                    'info', LogText::of('%s core file(s) were not judged — they sit under an excluded path', [LogText::number($excluded_count)])
                );
            }

            if ($bundled_count > 0) {
                $this->add_log(
                    sprintf(
                        /* translators: %s: number of files */
                        __('%s entries under wp-content were left to their own steps — bundled themes, Akismet, and the translation files the manifest lists for this locale', 'forge12-security'),
                        number_format_i18n($bundled_count)
                    ),
                    'info', LogText::of('%s entries under wp-content were left to their own steps — bundled themes, Akismet, and the translation files the manifest lists for this locale', [LogText::number($bundled_count)])
                );
            }
        }

        // Continue with added files, plugins, themes under same step. Each can
        // run out of time on its own, and a step is only complete once all of
        // them have been through.
        $this->run_added_files_sub($model, $chunk_size, $settings);

        if ($this->paused) {
            return;
        }

        $this->run_plugin_integrity_sub($model, $settings);

        if ($this->paused) {
            return;
        }

        $this->run_theme_integrity_sub($model);

        if ($this->paused) {
            return;
        }

        $this->complete_step('core_integrity');
    }

    /**
     * The recurring "checked X of Y" line for the core file walk.
     *
     * @param int $done     Files handled so far, counting from the manifest.
     * @param int $total    Files in the manifest.
     * @param int $modified Files whose contents differ from the published hash.
     * @param int $missing  Core files that are not on disk.
     * @return string The formatted log line.
     * @since  3.3.2
     */
    /**
     * Every md5 WordPress.org publishes for one file.
     *
     * The checksum files usually hold one string. For a file whose published
     * revision changed within one release they hold a list, and the installed
     * file may match any of its entries. Reading only the first, or the list as
     * if it were a string, reported such a file as modified while it was
     * byte for byte what the author shipped.
     *
     * @param mixed $entry The manifest entry: a hash, or an array with an "md5" that is a hash or a list.
     * @return array<int, string> Lowercase hashes, empty when none is published.
     * @since  3.9.9
     */
    public static function published_md5s($entry): array
    {
        $field = is_array($entry) ? ($entry['md5'] ?? '') : $entry;
        $list  = is_array($field) ? $field : [$field];
        $out   = [];

        foreach ($list as $hash) {
            $hash = is_string($hash) ? strtolower(trim($hash)) : '';

            if (1 === preg_match('/^[a-f0-9]{32}$/D', $hash) && !in_array($hash, $out, true)) {
                $out[] = $hash;
            }
        }

        return $out;
    }

    /**
     * Is a difference in this file worth reporting?
     *
     * @param string $relative_path The file's path.
     * @return bool True when a mismatch here means nothing.
     * @since  3.3.6
     */
    public static function is_soft_change(string $relative_path): bool
    {
        return in_array(strtolower(basename($relative_path)), self::SOFT_CHANGE_FILES, true);
    }

    private function core_progress_line(int $done, int $total, int $modified, int $missing): string
    {
        return sprintf(
            /* translators: 1: files checked, 2: files in total, 3: modified count, 4: missing count */
            __('Checked %1$s / %2$s core files (%3$s modified, %4$s missing)', 'forge12-security'),
            number_format_i18n($done),
            number_format_i18n($total),
            $modified,
            $missing
        );
    }

    /**
     * The template and values of core_progress_line(), for LogText.
     *
     * @param int $done     Files checked.
     * @param int $total    Files in total.
     * @param int $modified Modified count.
     * @param int $missing  Missing count.
     * @return array The LogText entry.
     */
    private function core_progress_text(int $done, int $total, int $modified, int $missing): array
    {
        return LogText::of('Checked %1$s / %2$s core files (%3$s modified, %4$s missing)', [LogText::number($done), LogText::number($total), $modified, $missing]);
    }

    private function run_added_files_sub(Model_FileChecksum $model, int $chunk_size, array $settings): void
    {
        if (($settings['scanner_step_added_files'] ?? true) === false || ($settings['scanner_step_added_files'] ?? true) === 0) {
            return;
        }

        $checksums = $this->get_core_checksums();

        // This step decides "unknown" by absence from the manifest. With no
        // manifest every single core file is absent from it, so carrying on
        // would report the whole of wp-admin/ and wp-includes/ as unknown
        // files. Say we could not check instead of inventing thousands of
        // findings.
        if (empty($checksums)) {
            $this->add_log(
                __('Could not fetch core checksums from WordPress.org — skipping the unknown-file check', 'forge12-security'),
                'error',
                LogText::of('Could not fetch core checksums from WordPress.org — skipping the unknown-file check')
            );
            $this->state['steps']['core_integrity']['status'] = 'error';
            $this->save_state();

            return;
        }

        $directories = self::unknown_file_directories($checksums);
        $added_count = $this->cursor('added_found');

        // The installation root is walked separately because it must not be
        // walked recursively: everything below it is either covered by one of
        // the directories above or is wp-content, which has no manifest.
        if (!$this->cursor('added_root_done')) {
            $added_count += $this->report_unknown_root_files($model, $checksums);
            $this->set_cursor('added_root_done', 1);
            $this->set_cursor('added_found', $added_count);
            $this->save_state();
        }

        for ($d = $this->cursor('added_dir'); $d < count($directories); $d++) {
            $dir = $directories[$d];
            $full_path = PathMap::to_absolute($dir);
            $skip = $this->cursor('added_offset');

            if (!is_dir($full_path)) {
                $this->add_log(
                    /* translators: %s: directory path */
                    sprintf(__('Directory not found: %s — skipping', 'forge12-security'), $dir),
                    'warning',
                    LogText::of('Directory not found: %s — skipping', [$dir])
                );
                $this->set_cursor('added_dir', $d + 1);
                $this->set_cursor('added_offset', 0);
                continue;
            }

            $this->state['current_directory'] = $dir;

            if (0 === $skip) {
                $this->add_log(
                    /* translators: %s: directory path */
                    sprintf(__('Scanning for unknown files in: %s/', 'forge12-security'), $dir),
                    'info', LogText::of('Scanning for unknown files in: %s/', [$dir])
                );
            }

            $this->save_state();

            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($full_path, \RecursiveDirectoryIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::SELF_FIRST
            );

            $buffer = [];
            $visited = 0;

            foreach ($iterator as $file_info) {
                if ($file_info->isDir()) {
                    continue;
                }

                $visited++;

                // A directory walk cannot be seeked, so a resume replays the
                // listing up to where the last run stopped. Listing is nearly
                // free; hashing the file and writing its row is the expensive
                // part, and that is what gets skipped.
                if ($visited <= $skip) {
                    continue;
                }

                $relative_path = $dir . '/' . str_replace('\\', '/', $iterator->getSubPathname());

                // Reported whether or not it turns out to be interesting. The
                // display used to follow the findings, so on an installation
                // with nothing unknown in it the path never moved and the walk
                // looked like a hang.
                $this->tick($relative_path);

                if (!isset($checksums[$relative_path])) {
                    $buffer[] = $relative_path;
                }

                // Deliberately counted against files seen, not files buffered:
                // an installation with no unknown files at all would otherwise
                // walk both directories without ever checking the clock.
                if (0 !== $visited % $chunk_size) {
                    continue;
                }

                $added_count += $this->process_added_files($model, $buffer);
                $buffer = [];

                $this->set_cursor('added_offset', $visited);
                $this->set_cursor('added_found', $added_count);
                $this->add_log(
                    sprintf(
                        /* translators: 1: number of files, 2: directory path, 3: number of unknown files */
                        __('Scanned %1$s files in %2$s/ — %3$s unknown files found so far', 'forge12-security'),
                        number_format_i18n($visited),
                        $dir,
                        $added_count
                    ),
                    'info', LogText::of('Scanned %1$s files in %2$s/ — %3$s unknown files found so far', [LogText::number($visited), $dir, $added_count])
                );
                $this->save_state();

                if ($this->should_pause()) {
                    $this->pause_scan();
                    return;
                }
            }

            $added_count += $this->process_added_files($model, $buffer);

            $this->set_cursor('added_found', $added_count);
            $this->set_cursor('added_dir', $d + 1);
            $this->set_cursor('added_offset', 0);

            $this->add_log(
                sprintf(
                    /* translators: 1: directory path, 2: number of unknown files */
                    __('Finished %1$s/ — %2$s unknown files found', 'forge12-security'),
                    $dir,
                    $added_count
                ),
                'info', LogText::of('Finished %1$s/ — %2$s unknown files found', [$dir, $added_count])
            );
            $this->save_state();

            if ($this->should_pause()) {
                $this->pause_scan();
                return;
            }
        }
    }

    /**
     * Record a batch of files that the core manifest does not know about.
     *
     * @param Model_FileChecksum $model The checksum model to write through.
     * @param array              $files ABSPATH-relative paths to record.
     * @return int How many were still there to record.
     * @since  3.0.0
     */
    /**
     * Files in the installation root that belong to somebody other than WordPress.
     *
     * The root is where a great many legitimate strangers live — the web
     * server's own configuration, ownership proofs for search engines and ad
     * networks, a robots.txt somebody wrote by hand. None of them is in the
     * manifest and none of them is a finding. Reporting them would make the
     * check useless on the first real installation it met.
     *
     * @var string[]
     * @since 3.3.34
     */
    private const ROOT_STRANGERS_ALLOWED = [
        '.htaccess', '.user.ini', 'php.ini', '.ftpquota', '.well-known', '.rnd',
        'robots.txt', 'favicon.ico', 'favicon.png', 'ads.txt', 'app-ads.txt',
        'sitemap.xml', 'sitemap_index.xml', 'sitemap.xml.gz', 'humans.txt',
        'wp-config.php', 'wp-config-sample.php', 'liesmich.html', 'readme.html',
        'license.txt', 'licencia.txt', 'error_log', 'index.html',
        'browserconfig.xml', 'manifest.json', 'site.webmanifest', 'BingSiteAuth.xml',
    ];

    /**
     * Is this a file in the installation root that belongs to somebody other than WordPress, and is not code?
     *
     * The same list the unknown-file walk uses, offered to the other checks that
     * would otherwise report one of its members under a different name — the
     * persistence audit calling an allowed `.rnd` a file that "came back".
     *
     * @param string $relative Installation-relative path.
     * @return bool True for a top-level file on the allowed list.
     * @since  3.9.1
     */
    public static function is_allowed_root_file(string $relative): bool
    {
        $relative = ltrim(str_replace('\\', '/', $relative), '/');

        return false === strpos($relative, '/')
            && (in_array(strtolower($relative), array_map('strtolower', self::ROOT_STRANGERS_ALLOWED), true)
                || (ReportLevel::skips_known_artifacts() && KnownArtifacts::is_hosting_root_file($relative)));
    }

    /**
     * Which directories the unknown-file walk can judge from the core manifest.
     *
     * Long read as "wp-admin and wp-includes", which is less than the manifest
     * actually covers. Measured against 6.8: of its 3,229 entries, 431 sit
     * under wp-content — the bundled themes and wp-content/index.php among
     * them. A file added to a bundled theme was therefore invisible to a check
     * that had every hash it needed to see it.
     *
     * The bundled themes are read out of the manifest rather than listed here,
     * because the list changes with every December release and a hardcoded one
     * would be wrong within the year.
     *
     * @param array $checksums The core manifest.
     * @return string[] Installation-relative directories to walk.
     * @since  3.3.34
     */
    private static function unknown_file_directories(array $checksums): array
    {
        $directories = ['wp-admin', 'wp-includes'];
        $themes = [];

        foreach (array_keys($checksums) as $path) {
            if (0 !== strpos($path, 'wp-content/themes/')) {
                continue;
            }

            $parts = explode('/', $path);

            if (isset($parts[2]) && '' !== $parts[2] && false === strpos($parts[2], '.')) {
                $themes[$parts[2]] = true;
            }
        }

        foreach (array_keys($themes) as $slug) {
            $directories[] = 'wp-content/themes/' . $slug;
        }

        return $directories;
    }

    /**
     * Report files sitting in the installation root that WordPress did not ship.
     *
     * Not recursive, and not a walk of wp-content: this asks only about the one
     * directory where a dropped file is both trivially reachable over the web
     * and covered by a manifest that says exactly what belongs.
     *
     * @param Model_FileChecksum $model     The checksum store.
     * @param array              $checksums The core manifest.
     * @return int The number of findings recorded.
     * @since  3.3.34
     */
    private function report_unknown_root_files(Model_FileChecksum $model, array $checksums): int
    {
        $handle = @opendir(PathMap::abspath());

        if (!$handle) {
            return 0;
        }

        $unknown = [];

        while (false !== ($entry = readdir($handle))) {
            if ('.' === $entry || '..' === $entry) {
                continue;
            }

            if (is_dir(PathMap::abspath() . $entry)) {
                continue;
            }

            if (isset($checksums[$entry])) {
                continue;
            }

            if (in_array(strtolower($entry), array_map('strtolower', self::ROOT_STRANGERS_ALLOWED), true)) {
                continue;
            }

            // A script the hosting provider or a firewall plugin put in the root.
            if (ReportLevel::skips_known_artifacts() && KnownArtifacts::is_hosting_root_file($entry)) {
                continue;
            }

            $unknown[] = $entry;
        }

        closedir($handle);

        if (empty($unknown)) {
            $this->add_log(__('Installation root — nothing unaccounted for', 'forge12-security'), 'success', LogText::of('Installation root — nothing unaccounted for'));

            return 0;
        }

        $this->add_log(
            sprintf(
                /* translators: %s: number of files */
                __('Installation root — %s file(s) WordPress did not ship', 'forge12-security'),
                number_format_i18n(count($unknown))
            ),
            'warning',
            LogText::of('Installation root — %s file(s) WordPress did not ship', [LogText::number(count($unknown))])
        );

        return $this->process_added_files($model, $unknown);
    }

    private function process_added_files(Model_FileChecksum $model, array $files): int
    {
        $count = 0;

        foreach ($files as $relative_path) {
            $absolute_path = PathMap::to_absolute($relative_path);

            if (!file_exists($absolute_path)) {
                continue;
            }

            if (ScanExclusions::matches($relative_path)) {
                continue;
            }

            $current_hash = md5_file($absolute_path);
            $file_size = (int) filesize($absolute_path);

            $row = [
                'expected_hash' => '',
                'current_hash'  => $current_hash,
                'status'        => 'added',
                'file_size'     => $file_size,
                'last_scanned'  => current_time('mysql', true),
            ];

            // Everything WordPress ships is in the manifest, so a script that
            // is not in it has no business in wp-admin, wp-includes or the
            // installation root. A key, a log or a stray image in those places
            // stays a plain "added"; code, and the files that decide how code
            // runs, say so — the same statement a package gets in
            // report_unpublished_files(), because it is the same question.
            $executable = self::is_executable_name(basename($relative_path)) && !self::is_inert_server_config($absolute_path);

            // A name that only malware uses is called that, not "not part of core".
            $bad_name = $executable ? KnownBadFiles::rule_for($relative_path) : '';

            // A hosting provider's file name with a hash nobody has checked:
            // only the name and the place speak against it (F12S-31).
            $provider_name = $executable && '' === $bad_name && Extension_Scanner_Malware::provider_name_left_to_walk($relative_path, $absolute_path);

            if ($executable) {
                $row['matched_rule']     = '' !== $bad_name
                    ? $bad_name
                    : ($provider_name
                        ? __('File name a hosting provider uses; its content has not been verified', 'forge12-security')
                        : __('Executable file not part of WordPress core', 'forge12-security'));
                $row['matched_category'] = '' !== $bad_name ? 'Malware' : 'Integrity';
                $row['matched_kind']     = 'unpublished';

                if ($provider_name) {
                    $row['matched_severity'] = 'medium';
                }
            }

            $this->record_file($model, $relative_path, $row);

            if ('' !== $bad_name) {
                do_action(
                    'forge12_security/log',
                    'malware_detected',
                    /* translators: 1: malware signature name, 2: file path */
                    sprintf(__('Malware signature "%1$s" detected in: %2$s', 'forge12-security'), $bad_name, $relative_path),
                    'critical',
                    [
                        'file'     => $relative_path,
                        'rule'     => $bad_name,
                        'category' => 'Malware',
                        'severity' => 'critical',
                    ]
                );
            } elseif ($executable) {
                do_action(
                    'forge12_security/log',
                    'unpublished_core_file',
                    sprintf(
                        /* translators: %s: path of the file */
                        __('An executable file that WordPress never published was found in its core directories: %s', 'forge12-security'),
                        $relative_path
                    ),
                    // A suspicion, not a verdict: nothing here says what the file does.
                    // Critical is kept for what a signature has confirmed, unless the
                    // operator chose to see everything as it was before 3.11.4. A
                    // provider's file name is medium at either level: the name alone.
                    $provider_name ? 'medium' : ReportLevel::severity('high', 'critical'),
                    ['file' => $relative_path, 'package' => 'wordpress-core']
                );
            }

            $this->state['last_path'] = $relative_path;

            // Counted here rather than in one lump when the step ends: the walk
            // can now pause part-way through, and a total added at the end is a
            // total the paused run never reaches.
            $this->state['files_scanned']++;
            $this->state['steps']['core_integrity']['files']++;
            $this->state['issues_found']++;
            $this->state['steps']['core_integrity']['issues']++;
            $count++;
        }

        return $count;
    }

    /**
     * Directories that hold data, where executable code is a finding on the
     * strength of its location alone.
     *
     * There can be no manifest for these — nobody publishes a list of what a
     * media library contains — so the place has to carry the statement instead
     * of a hash. That is the whole reason the laboratory bait in
     * wp-content/uploads walked straight through a scan that had just found
     * the same bait in wp-includes: one directory had a manifest and the other
     * could not have one.
     *
     * wp-content/languages is deliberately *not* here. Measured across the
     * eight reference installations it holds 662 legitimate `.l10n.php` files —
     * WordPress itself has compiled translations to PHP since 6.5, and
     * translation plugins add more. A location rule there would be wrong on
     * every modern installation, so that directory needs the inventory
     * approach, not this one.
     *
     * @return array<string, string> Installation-relative path => absolute path.
     * @since  3.3.34
     */
    private static function data_directories(): array
    {
        $targets = [];
        $uploads = wp_upload_dir(null, false);

        // Read from WordPress rather than assumed: the uploads directory moves
        // with the UPLOADS constant and the upload_path option, and on
        // multisite every site has its own below it.
        if (empty($uploads['error']) && !empty($uploads['basedir']) && is_dir($uploads['basedir'])) {
            $targets[Extension_Scanner_Inventory::relative($uploads['basedir'])] = $uploads['basedir'];
        }

        foreach (['cache', 'upgrade'] as $name) {
            $path = PathMap::content_dir() . '/' . $name;

            if (is_dir($path)) {
                $targets[Extension_Scanner_Inventory::relative($path)] = $path;
            }
        }

        unset($targets['']);

        /**
         * Filter the data directories the location rule walks.
         *
         * @param array<string, string> $targets Installation-relative path => absolute path.
         * @since 3.3.34
         */
        return (array) apply_filters('forge12_security/scanner/data_directories', $targets);
    }

    /**
     * Absolute directory prefixes the location rule must not judge.
     *
     * The first entries are this plugin's own: the firewall loader Pro writes
     * into the working directory in uploads, and its configuration. They are
     * named by exact path. The index.php stubs written there pass as stubs; any
     * other PHP file in the working directory is judged like one anywhere else
     * in uploads.
     *
     * @return string[] Normalised absolute prefixes, each with a trailing slash.
     * @since  3.3.34
     */
    public static function data_dir_exclusions(): array
    {
        $norm = static function (string $path): string {
            return rtrim(str_replace('\\', '/', $path), '/') . '/';
        };

        $exclusions = [];

        // The firewall loader and its configuration, by exact path: with the
        // trailing slash added here, is_expected_in_data_dir() matches the
        // file itself and nothing that merely starts with its name. The whole
        // working directory used to be exempt, so a shell put into it was
        // never judged by its location and the hourly look released it again.
        // Its index.php stubs pass as stubs, like anywhere else.
        foreach (ScanExclusions::own_loader_files() as $file) {
            $exclusions[] = $norm($file);
        }

        // Where quarantine and backups lived before 3.4.6. Still excluded: an
        // installation that was upgraded still has files there, and a
        // quarantined backdoor found again by the scan that put it there is a
        // report nobody can act on. The current locations are covered by the
        // uploads/f12-security exclusion above.
        $exclusions[] = $norm(PathMap::content_dir() . '/f12-security-quarantine');
        $exclusions[] = $norm(PathMap::content_dir() . '/f12-security-backups');

        // WordPress' own rollback copies of the plugins it is updating. The
        // same files are examined where they actually live, so a finding here
        // is a second report of one the operator has already read.
        $exclusions[] = $norm(PathMap::content_dir() . '/upgrade-temp-backup');

        /**
         * Filter the prefixes excluded from the data-directory location rule.
         *
         * @param string[] $exclusions Normalised absolute prefixes.
         * @since 3.3.34
         */
        return (array) apply_filters('forge12_security/scanner/data_dir_exclusions', $exclusions);
    }

    /**
     * Whether the location rule has nothing to say about a PHP file in a data directory.
     *
     * The one decision both walks share: the full scan and the hourly look at
     * uploads. They used to carry their own copies of it, and the hourly one
     * had none of it, so this plugin's own WAF loader — PHP, in uploads, not a
     * stub — was reported and put on the block list by the check that exists to
     * protect it. Whatever is decided here applies to both or to neither.
     *
     * Three things make a file expected. It lies in a directory this plugin
     * works in (see data_dir_exclusions()). It holds nothing that could run:
     * WordPress and a good part of the plugin ecosystem drop
     * `<?php // Silence is golden.` into every directory they create, and
     * reported once per stub that is dozens of messages about nothing. Or it
     * does nothing but answer 404. The stubs are decided on the token stream
     * rather than the name, so an index.php with code in it is still a
     * finding — dropping a backdoor into a file everybody has learned to
     * ignore is an obvious move.
     *
     * The operator's own list is not asked here; each caller asks it first,
     * with the path shape it already has.
     *
     * @param string        $absolute   Absolute path with forward slashes.
     * @param string[]|null $exclusions Prefixes from data_dir_exclusions(); looked up when null.
     * @return bool True when the file is not a finding.
     * @since  3.9.3
     */
    public static function is_expected_in_data_dir(string $absolute, ?array $exclusions = null): bool
    {
        $absolute = str_replace('\\', '/', $absolute);

        foreach ($exclusions ?? self::data_dir_exclusions() as $prefix) {
            if (0 === strpos($absolute . '/', $prefix) || 0 === strpos($absolute, $prefix)) {
                return true;
            }
        }

        // What a well-known plugin writes here by design, and only while that
        // plugin is installed. It is a statement about where the file may sit;
        // the malware scan still reads it like any other.
        if (ReportLevel::skips_known_artifacts() && KnownArtifacts::is_plugin_artifact(PathMap::to_relative($absolute))) {
            return true;
        }

        return self::is_inert_php($absolute) || self::is_guard_stub_php($absolute);
    }

    /**
     * Files directly in wp-content that are somebody's business other than this
     * check's.
     *
     * The drop-ins are the interesting half of that list and they are handled by
     * File Guard, which watches them on every request rather than once a scan —
     * they are the files WordPress loads without being asked, so a change there
     * cannot wait for the next scheduled run.
     *
     * @return string[] Lowercase filenames.
     * @since  3.3.34
     */
    private static function wp_content_allowed(): array
    {
        return array_merge(
            ['index.php'],
            array_map('strtolower', array_keys(Extension_Scanner_Persistence::DROPINS))
        );
    }

    /**
     * Walk the data directories and report executables by their location.
     *
     * Runs before the core manifest is fetched, and needs no network at all.
     * That is deliberate: on a host with no outbound HTTP the manifest-based
     * checks are all skipped, and this used to leave the scan with nothing to
     * say about the two places the incidents actually happened in.
     *
     * Candidates are collected during the walk and reported once at the end,
     * because the reporting decision is a group decision — see
     * report_data_dir_executables() for why.
     *
     * @param Model_FileChecksum $model      The checksum store.
     * @param int                $chunk_size Files between clock checks.
     * @param array              $settings   The plugin settings.
     * @return void
     * @since  3.3.34
     */
    private function run_data_files_sub(Model_FileChecksum $model, int $chunk_size, array $settings): void
    {
        if (($settings['scanner_step_added_files'] ?? true) === false || ($settings['scanner_step_added_files'] ?? true) === 0) {
            return;
        }

        if ($this->cursor('data_done')) {
            return;
        }

        $targets = self::data_directories();
        $labels = array_keys($targets);
        $exclusions = self::data_dir_exclusions();

        if (!$this->cursor('data_root_done')) {
            $this->collect_wp_content_strangers();
            $this->set_cursor('data_root_done', 1);
            $this->save_state();
        }

        for ($d = $this->cursor('data_dir'); $d < count($labels); $d++) {
            $label = $labels[$d];
            $full_path = $targets[$label];
            $skip = $this->cursor('data_offset');

            if (0 === $skip) {
                $this->add_log(
                    sprintf(
                        /* translators: %s: directory path */
                        __('Looking for executable files in: %s/', 'forge12-security'),
                        $label
                    ),
                    'info', LogText::of('Looking for executable files in: %s/', [$label])
                );
                $this->save_state();
            }

            try {
                $iterator = new \RecursiveIteratorIterator(
                    new \RecursiveDirectoryIterator($full_path, \RecursiveDirectoryIterator::SKIP_DOTS),
                    \RecursiveIteratorIterator::LEAVES_ONLY
                );
            } catch (\Throwable $e) {
                $this->set_cursor('data_dir', $d + 1);
                $this->set_cursor('data_offset', 0);
                continue;
            }

            $visited = 0;

            foreach ($iterator as $file_info) {
                if (!$file_info->isFile()) {
                    continue;
                }

                $visited++;

                // A directory walk cannot be seeked, so a resume replays the
                // listing to where the last run stopped. Listing is nearly
                // free; the decision and the row are what get skipped.
                if ($visited <= $skip) {
                    continue;
                }

                $relative_path = $label . '/' . str_replace('\\', '/', $iterator->getSubPathname());

                $this->tick($relative_path);

                $this->consider_data_dir_file($file_info, $relative_path, $exclusions);

                if (0 !== $visited % $chunk_size) {
                    continue;
                }

                $this->set_cursor('data_offset', $visited);
                $this->save_state();

                if ($this->should_pause()) {
                    $this->pause_scan();
                    return;
                }
            }

            $this->set_cursor('data_dir', $d + 1);
            $this->set_cursor('data_offset', 0);
            $this->save_state();

            if ($this->should_pause()) {
                $this->pause_scan();
                return;
            }
        }

        $this->report_data_dir_executables($model);
        $this->set_cursor('data_done', 1);
        $this->save_state();
    }

    /**
     * Decide whether one file in a data directory is a candidate, and remember it.
     *
     * Nothing is hashed and nothing is opened here. The question is the name and
     * the place, and a walk over a media library has to stay cheap enough to
     * finish.
     *
     * @param \SplFileInfo $file_info     The file.
     * @param string       $relative_path Installation-relative path.
     * @param string[]     $exclusions    Normalised absolute prefixes to skip.
     * @return void
     * @since  3.3.34
     */
    private function consider_data_dir_file(\SplFileInfo $file_info, string $relative_path, array $exclusions): void
    {
        // Extension only, not is_executable_name(): .htaccess and .user.ini are
        // left out on purpose. Measured on the reference installations, every
        // one of them in a data directory was a *deny* rule — WordPress' own
        // advice for uploads, and four more from a staging plugin. Telling an
        // operator their hardening is a finding is worse than saying nothing.
        // Whether an .htaccess switches execution *on* is a question about its
        // contents, and it belongs to the persistence step.
        if (!in_array(strtolower((string) pathinfo($relative_path, PATHINFO_EXTENSION)), self::EXECUTABLE_EXTENSIONS, true)) {
            return;
        }

        // The operator's own list, asked before anything else this rule knows.
        // A location rule is exactly the check somebody excludes a path for:
        // a cache directory full of compiled templates is executable code in a
        // data directory, it is meant to be, and no amount of explaining makes
        // the finding actionable. Until 3.7.1 the box on the settings screen
        // did not reach this check at all, so the exclusion changed nothing and
        // the mail kept coming.
        if (ScanExclusions::matches($relative_path)) {
            return;
        }

        $absolute = str_replace('\\', '/', (string) $file_info->getPathname());

        // A name only malware uses is not excused by the place or by looking harmless.
        $bad_name = '' !== KnownBadFiles::rule_for($relative_path);

        if (!$bad_name && self::is_expected_in_data_dir($absolute, $exclusions)) {
            return;
        }

        // wp-content/upgrade holds an extraction in progress while WordPress
        // installs something, and that extraction is a whole package of PHP.
        // A scan that lands in the middle of an update would otherwise report
        // hundreds of files that are about to delete themselves. Anything still
        // there a day later is not an extraction in progress.
        if (false !== strpos($relative_path, '/upgrade/')) {
            $mtime = (int) @$file_info->getMTime();

            if ($mtime > 0 && (time() - $mtime) < self::UPGRADE_SETTLE_SECONDS) {
                return;
            }
        }

        $candidates = (array) ($this->state['data_candidates'] ?? []);

        if (!$bad_name && count($candidates) >= self::DATA_DIR_MAX_CANDIDATES) {
            $this->state['data_truncated'] = true;

            return;
        }

        $candidates[] = $relative_path;
        $this->state['data_candidates'] = $candidates;
    }

    /**
     * Files directly in wp-content that nobody installed.
     *
     * Not recursive: everything below wp-content is either a package with a
     * manifest, a data directory the walk above covers, or mu-plugins, which
     * File Guard watches on every request.
     *
     * @return void
     * @since  3.3.34
     */
    private function collect_wp_content_strangers(): void
    {
        $handle = @opendir(PathMap::content_dir());

        if (!$handle) {
            return;
        }

        $allowed = self::wp_content_allowed();
        $exclusions = self::data_dir_exclusions();

        while (false !== ($entry = readdir($handle))) {
            if ('.' === $entry || '..' === $entry) {
                continue;
            }

            $absolute = PathMap::content_dir() . '/' . $entry;

            if (is_dir($absolute)) {
                continue;
            }

            if (in_array(strtolower($entry), $allowed, true)) {
                continue;
            }

            $info = new \SplFileInfo($absolute);
            $this->consider_data_dir_file($info, Extension_Scanner_Inventory::relative($absolute), $exclusions);
        }

        closedir($handle);
    }

    /**
     * Whether a PHP file holds nothing that could ever run.
     *
     * Comments, whitespace and the tags around them, and nothing else. A file
     * like that has no statements, so there is nothing for the location rule
     * to be suspicious of — the question this check asks is whether code sits
     * where only data belongs, and an empty stub is not code.
     *
     * PHP's own tokeniser decides it, not a pattern. Nothing is executed and
     * nothing is included: `token_get_all()` reads the text and hands back a
     * list. A regex would have to be talked out of `// eval($x)` and into
     * `?><?php eval($x);` on its own, and it would lose.
     *
     * Inline HTML counts as content on purpose. A stub that is really a page
     * is not a stub, and a directory of uploads is not where a page belongs.
     *
     * @param string $absolute Absolute path to the file.
     * @return bool True when the file contains no executable statement.
     * @since  3.3.37
     */
    private static function is_inert_php(string $absolute): bool
    {
        if (!in_array(strtolower((string) pathinfo($absolute, PATHINFO_EXTENSION)), self::INERT_EXTENSIONS, true)) {
            return false;
        }

        $size = @filesize($absolute);

        // A stub is tiny. Reading a large file to prove it is empty is the
        // wrong trade, and a large file is not what this exemption is for.
        if (false === $size || $size > self::INERT_MAX_BYTES) {
            return false;
        }

        $contents = (string) @file_get_contents($absolute);

        if ('' === trim($contents)) {
            return true;
        }

        // Malformed PHP makes the tokeniser complain. It still returns what it
        // read, and a file it cannot make sense of is not one to wave through:
        // anything unrecognised falls through to the default below.
        $tokens = @token_get_all($contents);

        if (!is_array($tokens) || [] === $tokens) {
            return false;
        }

        foreach ($tokens as $token) {
            if (!is_array($token)) {
                // A bare character: a semicolon, a brace, an operator. Every
                // one of them is part of a statement.
                return false;
            }

            if (in_array($token[0], [T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }

            // `<?= ` is an echo, and text outside the tags is output. Both are
            // things the file does.
            if (T_INLINE_HTML === $token[0] && '' === trim((string) $token[1])) {
                continue;
            }

            return false;
        }

        return true;
    }

    /**
     * Whether a PHP file does nothing but answer "404 Not Found".
     *
     * The other directory-index stub. Many plugins write one into every
     * directory they create, and not all of them write a comment: WPForms
     * writes `header( $_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );
     * header( 'Status: 404 Not Found' );`, BackWPup something very like it.
     * That is a statement, so is_inert_php() rightly says no — and the stub
     * was then reported as critical on every installation that has the plugin.
     *
     * The exemption is a grammar, not a name and not a size. Every statement
     * has to be a header() call whose whole value is a status line, an
     * http_response_code() with a literal number, or exit/die — and the only
     * variable allowed anywhere is $_SERVER['SERVER_PROTOCOL']. A header that
     * sets a Location, a call that reads any other input, an include, an eval
     * or one more statement of any kind makes the file an ordinary finding
     * again, so a backdoor appended to a stub does not inherit the stub's
     * excuse.
     *
     * @param string $absolute Absolute path to the file.
     * @return bool True when the file is a 404 stub and nothing else.
     * @since  3.8.6
     */
    private static function is_guard_stub_php(string $absolute): bool
    {
        if (!in_array(strtolower((string) pathinfo($absolute, PATHINFO_EXTENSION)), self::INERT_EXTENSIONS, true)) {
            return false;
        }

        $size = @filesize($absolute);

        if (false === $size || $size < 1 || $size > self::INERT_MAX_BYTES) {
            return false;
        }

        $tokens = @token_get_all((string) @file_get_contents($absolute));

        if (!is_array($tokens) || [] === $tokens) {
            return false;
        }

        $code = '';

        foreach ($tokens as $token) {
            if (!is_array($token)) {
                $code .= $token;
                continue;
            }

            if (in_array($token[0], [T_COMMENT, T_DOC_COMMENT, T_WHITESPACE], true)) {
                $code .= ' ';
                continue;
            }

            // `<?= ` echoes, and text outside the tags is output.
            if (T_OPEN_TAG_WITH_ECHO === $token[0] || (T_INLINE_HTML === $token[0] && '' !== trim((string) $token[1]))) {
                return false;
            }

            $code .= $token[1];
        }

        $piece     = '(?:\'[^\'\\\\]*\'|"[^"\\\\$\{]*"|\$_SERVER\[\s*[\'"]SERVER_PROTOCOL[\'"]\s*\])';
        $argument  = $piece . '(?:\s*\.\s*' . $piece . ')*';
        $statement = '(?:header\(\s*' . $argument . '\s*\)|http_response_code\(\s*\d{3}\s*\)|(?:exit|die)(?:\(\s*\))?)\s*;';

        if (1 !== preg_match('/^<\?php\s*(?:' . $statement . '\s*)+(?:\?>\s*)?$/i', trim($code))) {
            return false;
        }

        // The shape is right; the value of every header() still has to be a status line.
        if (!preg_match_all('/header\(\s*(' . $argument . ')\s*\)/i', $code, $calls)) {
            return true; // Only http_response_code() or exit.
        }

        foreach ($calls[1] as $argument_text) {
            preg_match_all('/' . $piece . '/', $argument_text, $parts);

            $value = '';

            foreach ($parts[0] as $part) {
                $value .= '$' === $part[0] ? 'HTTP/1.1' : substr($part, 1, -1);
            }

            if (1 !== preg_match('/^(?:HTTP\/\d(?:\.\d)? \d{3}[ A-Za-z]*|Status: \d{3}[ A-Za-z]*)$/', $value)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Report the collected candidates, grouped by where they sit.
     *
     * Grouped rather than listed, and the reason is measured. One of the eight
     * reference installations runs WPML, which compiles its Twig templates to
     * PHP inside wp-content/uploads/cache — 47 files spread over forty
     * directories named after their own hashes. Reported one by one that is 47
     * findings for one plugin's cache, and an operator who meets that on their
     * first scan learns to skip the step. Grouped by the first directory below
     * the data directory it is one finding that names the place and the count,
     * which is a thing somebody can actually decide about.
     *
     * A dropper does not hide in forty directories: below the group limit every
     * file is still named individually, so the single planted file that this
     * check exists for is reported exactly as precisely as before.
     *
     * @param Model_FileChecksum $model The checksum store.
     * @return int The number of findings recorded.
     * @since  3.3.34
     */
    private function report_data_dir_executables(Model_FileChecksum $model): int
    {
        $candidates = (array) ($this->state['data_candidates'] ?? []);

        unset($this->state['data_candidates']);

        if (!empty($this->state['data_truncated'])) {
            $this->add_log(
                sprintf(
                    /* translators: %s: number of files */
                    __('More than %s executable files were found in data directories — the rest were not examined. That is not a clean installation; look at the ones reported before trusting the count.', 'forge12-security'),
                    number_format_i18n(self::DATA_DIR_MAX_CANDIDATES)
                ),
                'warning',
                LogText::of('More than %s executable files were found in data directories — the rest were not examined. That is not a clean installation; look at the ones reported before trusting the count.', [LogText::number(self::DATA_DIR_MAX_CANDIDATES)])
            );
        }

        if (empty($candidates)) {
            $this->add_log(
                __('Data directories — no executable files where only data belongs', 'forge12-security'),
                'success',
                LogText::of('Data directories — no executable files where only data belongs')
            );

            return 0;
        }

        $groups   = [];
        $findings = 0;

        foreach ($candidates as $relative_path) {
            // A name only malware uses is reported on its own, never folded into a group of look-alikes.
            if ('' !== KnownBadFiles::rule_for($relative_path)) {
                $findings += $this->record_data_dir_finding($model, $relative_path, 1, self::data_dir_group($relative_path));

                continue;
            }

            $groups[self::data_dir_group($relative_path)][] = $relative_path;
        }

        foreach ($groups as $group => $files) {
            if (count($files) <= self::DATA_DIR_GROUP_LIMIT) {
                foreach ($files as $relative_path) {
                    $findings += $this->record_data_dir_finding($model, $relative_path, count($files), $group);
                }

                continue;
            }

            // One row, on a real file, saying how many share the place with it.
            $findings += $this->record_data_dir_finding($model, $files[0], count($files), $group);

            $this->add_log(
                sprintf(
                    /* translators: 1: number of files, 2: directory path */
                    __('%1$s executable files sit below %2$s/ — reported once, as one place to look at rather than one finding each.', 'forge12-security'),
                    number_format_i18n(count($files)),
                    $group
                ),
                'warning',
                LogText::of('%1$s executable files sit below %2$s/ — reported once, as one place to look at rather than one finding each.', [LogText::number(count($files)), $group])
            );
        }

        return $findings;
    }

    /**
     * The place a candidate is reported under: the first directory below the
     * data directory it was found in.
     *
     * @param string $relative_path Installation-relative path.
     * @return string The group path.
     * @since  3.3.34
     */
    private static function data_dir_group(string $relative_path): string
    {
        foreach (array_keys(self::data_directories()) as $label) {
            if (0 !== strpos($relative_path, $label . '/')) {
                continue;
            }

            $inside = substr($relative_path, strlen($label) + 1);
            $parts = explode('/', $inside);

            // A file directly in the data directory is its own group, so it
            // gets named rather than collapsed into the directory above it.
            return count($parts) > 1 ? $label . '/' . $parts[0] : $label;
        }

        return dirname($relative_path);
    }

    /**
     * Record one location finding.
     *
     * @param Model_FileChecksum $model         The checksum store.
     * @param string             $relative_path Installation-relative path.
     * @param int                $group_size    How many files share its place.
     * @param string             $group         The place.
     * @return int 1 when a row was written, 0 when the file had gone.
     * @since  3.3.34
     */
    private function record_data_dir_finding(Model_FileChecksum $model, string $relative_path, int $group_size, string $group): int
    {
        $absolute_path = PathMap::to_absolute($relative_path);

        if (!is_file($absolute_path)) {
            return 0;
        }

        $rule = $group_size > self::DATA_DIR_GROUP_LIMIT
            ? sprintf(
                /* translators: 1: number of files, 2: directory path */
                __('Executable code where only data belongs — %1$s files below %2$s/', 'forge12-security'),
                number_format_i18n($group_size),
                $group
            )
            : __('Executable code in a directory that should only hold data', 'forge12-security');

        $bad_name = KnownBadFiles::rule_for($relative_path);

        $this->record_file($model, $relative_path, [
            'expected_hash'    => '',
            'current_hash'     => (string) md5_file($absolute_path),
            'status'           => 'added',
            'file_size'        => (int) filesize($absolute_path),
            'last_scanned'     => current_time('mysql', true),
            'matched_rule'     => '' !== $bad_name ? $bad_name : $rule,
            'matched_category' => '' !== $bad_name ? 'Malware' : 'Location',
            // Thirteen characters: the column holds twenty, and a kind that is
            // silently truncated stops matching anywhere it is compared.
            'matched_kind'     => 'data_dir_exec',
        ]);

        $this->state['last_path'] = $relative_path;
        $this->state['files_scanned']++;
        $this->state['steps']['core_integrity']['files']++;
        $this->state['issues_found']++;
        $this->state['steps']['core_integrity']['issues']++;

        $this->add_log(
            sprintf(
                /* translators: %s: file path */
                __('%s is executable code in a directory that should only hold data', 'forge12-security'),
                $relative_path
            ),
            'warning',
            LogText::of('%s is executable code in a directory that should only hold data', [$relative_path])
        );

        if ('' !== $bad_name) {
            do_action(
                'forge12_security/log',
                'malware_detected',
                /* translators: 1: malware signature name, 2: file path */
                sprintf(__('Malware signature "%1$s" detected in: %2$s', 'forge12-security'), $bad_name, $relative_path),
                'critical',
                [
                    'file'     => $relative_path,
                    'rule'     => $bad_name,
                    'category' => 'Malware',
                    'severity' => 'critical',
                ]
            );

            return 1;
        }

        do_action(
            'forge12_security/log',
            'executable_in_data_dir',
            sprintf(
                /* translators: %s: file path */
                __('An executable file was found where only data belongs: %s. Nothing publishes a list of what a media directory should contain, so the location is the finding — whatever the file turns out to do.', 'forge12-security'),
                $relative_path
            ),
            // The place is the finding, and a place is a suspicion; see the core-file rule above.
            ReportLevel::severity('high', 'critical'),
            ['file' => $relative_path, 'group' => $group]
        );

        return 1;
    }

    private function run_plugin_integrity_sub(Model_FileChecksum $model, array $settings): void
    {
        if (empty($settings['scanner_check_plugins'])) {
            return;
        }

        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $all_plugins = get_plugins();
        $plugin_files = array_keys($all_plugins);
        $plugin_count = count($plugin_files);
        $start = $this->cursor('plugin_index');

        if (0 === $start) {
            $this->add_log(__('--- Plugin integrity check ---', 'forge12-security'), 'info', LogText::of('--- Plugin integrity check ---'));
            $this->add_log(
                /* translators: %s: number of plugins */
                sprintf(__('Found %s installed plugins to check', 'forge12-security'), $plugin_count),
                'info', LogText::of('Found %s installed plugins to check', [$plugin_count])
            );
            $this->save_state();
        }

        for ($p = $start; $p < $plugin_count; $p++) {
            // Asked before the plugin rather than after it: checking one means
            // a request to WordPress.org that can take thirty seconds on its
            // own, so the decision to start another has to be made while there
            // is still time left to spend.
            if ($this->should_pause()) {
                $this->set_cursor('plugin_index', $p);
                $this->pause_scan();
                return;
            }

            $plugin_file = $plugin_files[$p];
            $this->check_plugin_files($model, $plugin_file, $all_plugins[$plugin_file]);

            $this->set_cursor('plugin_index', $p + 1);
            $this->save_state();
        }
    }

    /**
     * Compare one installed plugin against the hashes WordPress.org publishes.
     *
     * @param Model_FileChecksum $model       The checksum model to write through.
     * @param string             $plugin_file Plugin file relative to the plugins directory.
     * @param array              $plugin_data The plugin header data.
     * @return void
     * @since  3.3.2
     */
    private function check_plugin_files(Model_FileChecksum $model, string $plugin_file, array $plugin_data): void
    {
        $slug = dirname($plugin_file);
        if ($slug === '.') {
            $slug = basename($plugin_file, '.php');
        }

        $version = $plugin_data['Version'] ?? '';
        $display_name = $plugin_data['Name'] ?? $slug;

        if (empty($version)) {
            $this->add_log(
                /* translators: %s: plugin or theme name */
                sprintf(__('Skipping %s — no version info', 'forge12-security'), $display_name),
                'info', LogText::of('Skipping %s — no version info', [$display_name])
            );
            return;
        }

        $checksums = $this->get_plugin_checksums($slug, $version);

        if (empty($checksums)) {
            $this->add_log(
                sprintf(
                    /* translators: 1: plugin or theme name, 2: version number */
                    __('No checksums available for %1$s (v%2$s) — skipping', 'forge12-security'),
                    $display_name,
                    $version
                ),
                'info', LogText::of('No checksums available for %1$s (v%2$s) — skipping', [$display_name, $version])
            );
            return;
        }

        $file_count = count($checksums);
        $this->add_log(
            sprintf(
                /* translators: 1: plugin name, 2: version number, 3: number of files */
                __('Scanning plugin: %1$s (v%2$s) — %3$s files', 'forge12-security'),
                $display_name,
                $version,
                $file_count
            ),
            'info', LogText::of('Scanning plugin: %1$s (v%2$s) — %3$s files', [$display_name, $version, $file_count])
        );
        $this->state['current_directory'] = 'wp-content/plugins/' . $slug;
        $this->save_state();

        $plugin_issues = 0;
        $soft_changes = 0;
        $excluded = 0;

        foreach ($checksums as $file => $hash_info) {
            // WordPress.org may publish several valid hashes for one file (a list under "md5").
            $published = self::published_md5s($hash_info);

            if ([] === $published) {
                continue;
            }

            $expected_hash = $published[0];

            $relative_path = 'wp-content/plugins/' . $slug . '/' . $file;
            $absolute_path = PathMap::to_absolute($relative_path);
            $this->tick($relative_path);

            // The operator said not to judge this path. Said once, on the
            // settings screen, and meant for every file check — not only the
            // malware scanner, which was the sole reader of that box until
            // 3.7.1.
            if (ScanExclusions::matches($relative_path)) {
                $excluded++;
                continue;
            }

            if (!file_exists($absolute_path)) {
                $this->record_file($model, $relative_path, [
                    'expected_hash' => $expected_hash,
                    'current_hash'  => '',
                    'status'        => 'missing',
                    'file_size'     => 0,
                    'last_scanned'  => current_time('mysql', true),
                ]);
                $plugin_issues++;
                $this->add_log(
                    /* translators: %s: path of the missing file */
                    sprintf(__('Missing plugin file: %s', 'forge12-security'), $relative_path),
                    'warning',
                    LogText::of('Missing plugin file: %s', [$relative_path])
                );
                continue;
            }

            $current_hash = md5_file($absolute_path);
            $file_size = (int) filesize($absolute_path);

            if (in_array($current_hash, $published, true)) {
                $status        = 'clean';
                $expected_hash = $current_hash;
            } elseif (self::is_soft_change($relative_path)) {
                // Recorded as clean, not as a finding: the published hash is
                // for a different revision of this file than the one that was
                // shipped. See SOFT_CHANGE_FILES.
                $status = 'clean';
                $soft_changes++;
            } else {
                $status = 'modified';
                $plugin_issues++;
                $this->add_log(
                    /* translators: %s: path of the modified file */
                    sprintf(__('Modified plugin file: %s', 'forge12-security'), $relative_path),
                    'warning',
                    LogText::of('Modified plugin file: %s', [$relative_path])
                );

                do_action(
                    'forge12_security/log',
                    'file_modified',
                    /* translators: %s: path of the modified file */
                    sprintf(__('Modified plugin file detected: %s', 'forge12-security'), $relative_path),
                    'warning',
                    ['file' => $relative_path, 'plugin' => $slug, 'expected_hash' => $expected_hash, 'current_hash' => $current_hash]
                );
            }

            $this->record_file($model, $relative_path, [
                'expected_hash' => $expected_hash,
                'current_hash'  => $current_hash,
                'status'        => $status,
                'file_size'     => $file_size,
                'last_scanned'  => current_time('mysql', true),
            ]);

            $this->state['last_path'] = $relative_path;
            $this->state['files_scanned']++;
            $this->state['steps']['core_integrity']['files']++;
        }

        // The loop above only ever asked about files the manifest names, so a
        // file *added* to the directory could not appear in it. That is the
        // shape a backdoor in a plugin folder actually has — nothing published
        // is touched, one file arrives. The manifest is already in hand; the
        // comparison in the other direction costs a directory walk and no
        // further request.
        $plugin_issues += $this->report_unpublished_files(
            $model,
            PathMap::plugins_dir() . '/' . $slug,
            'wp-content/plugins/' . $slug,
            $checksums,
            $display_name
        );

        $this->state['steps']['core_integrity']['issues'] += $plugin_issues;
        $this->state['issues_found'] += $plugin_issues;

        if ($excluded > 0) {
            $this->add_log(
                sprintf(
                    /* translators: 1: number of files, 2: plugin name */
                    __('%1$s file(s) in %2$s were not judged — they sit under an excluded path', 'forge12-security'),
                    number_format_i18n($excluded),
                    $display_name
                ),
                'info', LogText::of('%1$s file(s) in %2$s were not judged — they sit under an excluded path', [LogText::number($excluded), $display_name])
            );
        }

        if ($plugin_issues > 0) {
            $this->add_log(
                sprintf(
                    /* translators: 1: plugin name, 2: number of issues */
                    __('Plugin %1$s: %2$s issues found', 'forge12-security'),
                    $display_name,
                    $plugin_issues
                ),
                'warning',
                LogText::of('Plugin %1$s: %2$s issues found', [$display_name, $plugin_issues])
            );
        } elseif ($soft_changes > 0) {
            $this->add_log(
                sprintf(
                    /* translators: %s: plugin name */
                    __('Plugin %s: OK (its readme differs from the published hash, which is normal and not reported)', 'forge12-security'),
                    $display_name
                ),
                'success',
                LogText::of('Plugin %s: OK (its readme differs from the published hash, which is normal and not reported)', [$display_name])
            );
        } else {
            $this->add_log(
                /* translators: %s: plugin name */
                sprintf(__('Plugin %s: OK', 'forge12-security'), $display_name),
                'success',
                LogText::of('Plugin %s: OK', [$display_name])
            );
        }

        $this->save_state();
    }

    /**
     * File extensions that make an unpublished file a finding rather than noise.
     *
     * The distinction is what keeps this check usable. A published package that
     * has grown a `cache/` directory, a log or an `index.php` silence file has
     * simply been running; reporting every difference would bury the operator
     * on the first scan and teach them to ignore the step. What a package has
     * no business growing is *code* — a file the author never published that
     * the server will nonetheless execute.
     *
     * `.htaccess` and `.user.ini` are here for the same reason: neither is
     * code, but both decide what the server executes.
     *
     * @var string[]
     * @since 3.3.34
     */
    private const EXECUTABLE_EXTENSIONS = [
        'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phps', 'phar', 'pht',
    ];

    /**
     * Filenames that decide execution without being code themselves.
     *
     * @var string[]
     * @since 3.3.34
     */
    private const EXECUTION_CONFIG_FILES = ['.htaccess', '.user.ini', 'php.ini'];

    /**
     * How many executables one place may hold before they are reported as a
     * place rather than one finding each.
     *
     * @var int
     * @since 3.3.34
     */
    private const DATA_DIR_GROUP_LIMIT = 3;

    /**
     * Where collecting candidates stops. Reached only on an installation that
     * has a much larger problem than this check was written for, and the log
     * says so rather than presenting a truncated list as the whole of it.
     *
     * @var int
     * @since 3.3.34
     */
    private const DATA_DIR_MAX_CANDIDATES = 250;

    /**
     * Extensions PHP's tokeniser can speak for.
     *
     * A subset of EXECUTABLE_EXTENSIONS: `.phar` is an archive and `.phps` is
     * source meant to be displayed, and neither is a thing to declare inert on
     * the strength of a token list.
     *
     * @var string[]
     * @since 3.3.37
     */
    private const INERT_EXTENSIONS = ['php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'pht'];

    /**
     * How large a file may be and still be checked for being empty, in bytes.
     *
     * The stub this exists for is under a hundred bytes. Four kilobytes leaves
     * room for a licence header above the one comment line.
     *
     * @var int
     * @since 3.3.37
     */
    private const INERT_MAX_BYTES = 4096;

    /**
     * How long a file in wp-content/upgrade is treated as an extraction in
     * progress rather than something left behind, in seconds.
     *
     * @var int
     * @since 3.3.34
     */
    private const UPGRADE_SETTLE_SECONDS = 86400;

    /**
     * Report executable files inside a package that its author never published.
     *
     * Measured on the laboratory installation: Akismet ships 47 files, 48 were
     * on disk, and the one difference was the planted bait. That is the whole
     * value of this check — the manifest makes "should not be here" an exact
     * question rather than a judgement, and no signature has to match for the
     * answer to be useful.
     *
     * Non-executable extras are counted and logged but never reported. See
     * EXECUTABLE_EXTENSIONS for why.
     *
     * @param Model_FileChecksum $model         The checksum store.
     * @param string             $directory     Absolute path to the package.
     * @param string             $relative_base Package path relative to the installation.
     * @param array              $checksums     The published manifest, keyed by package-relative path.
     * @param string             $display_name  The package name, for the log.
     * @return int The number of findings recorded.
     * @since  3.3.34
     */
    private function report_unpublished_files(
        Model_FileChecksum $model,
        string $directory,
        string $relative_base,
        array $checksums,
        string $display_name
    ): int {
        if (empty($checksums) || !is_dir($directory)) {
            return 0;
        }

        $findings = 0;
        $ignored = 0;

        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($directory, \RecursiveDirectoryIterator::SKIP_DOTS)
            );
        } catch (\Throwable $e) {
            return 0;
        }

        foreach ($iterator as $file_info) {
            if (!$file_info->isFile()) {
                continue;
            }

            $inside = str_replace('\\', '/', $iterator->getSubPathname());

            // Published. Whether it still matches its hash is the other loop's
            // question, and it has already been asked.
            if (isset($checksums[$inside])) {
                continue;
            }

            if (!self::is_executable_name($file_info->getFilename()) || self::is_inert_server_config($file_info->getPathname())) {
                $ignored++;
                continue;
            }

            $relative_path = $relative_base . '/' . $inside;
            $bad_name      = KnownBadFiles::rule_for($relative_path);

            // A directory-index stub: nothing in it runs, or all it does is answer 404.
            // Not for a name only malware uses; a harmless-looking body does not excuse it.
            if ('' === $bad_name && (self::is_inert_php($file_info->getPathname()) || self::is_guard_stub_php($file_info->getPathname()))) {
                continue;
            }

            if (ScanExclusions::matches($relative_path)) {
                continue;
            }

            $this->record_file($model, $relative_path, [
                'expected_hash'    => '',
                'current_hash'     => (string) md5_file($file_info->getPathname()),
                'status'           => 'added',
                'file_size'        => (int) $file_info->getSize(),
                'last_scanned'     => current_time('mysql', true),
                'matched_rule'     => '' !== $bad_name ? $bad_name : __('Executable file not part of the published package', 'forge12-security'),
                'matched_category' => '' !== $bad_name ? 'Malware' : 'Integrity',
                'matched_kind'     => 'unpublished',
            ]);

            $this->state['last_path'] = $relative_path;
            $this->state['files_scanned']++;
            $this->state['steps']['core_integrity']['files']++;
            $findings++;

            $this->add_log(
                sprintf(
                    /* translators: 1: file path, 2: package name */
                    __('%1$s is not part of the published %2$s package', 'forge12-security'),
                    $relative_path,
                    $display_name
                ),
                'warning',
                LogText::of('%1$s is not part of the published %2$s package', [$relative_path, $display_name])
            );

            if ('' !== $bad_name) {
                do_action(
                    'forge12_security/log',
                    'malware_detected',
                    /* translators: 1: malware signature name, 2: file path */
                    sprintf(__('Malware signature "%1$s" detected in: %2$s', 'forge12-security'), $bad_name, $relative_path),
                    'critical',
                    [
                        'file'     => $relative_path,
                        'rule'     => $bad_name,
                        'category' => 'Malware',
                        'severity' => 'critical',
                    ]
                );

                continue;
            }

            do_action(
                'forge12_security/log',
                'unpublished_package_file',
                sprintf(
                    /* translators: 1: file path, 2: package name */
                    __('An executable file that %2$s never published was found in its directory: %1$s', 'forge12-security'),
                    $relative_path,
                    $display_name
                ),
                // Suspicion until a signature says otherwise.
                ReportLevel::severity('high', 'critical'),
                ['file' => $relative_path, 'package' => $relative_base]
            );
        }

        if ($ignored > 0) {
            $this->add_log(
                sprintf(
                    /* translators: 1: number of files, 2: package name */
                    __('%1$s file(s) in %2$s are not in the published package but are not executable — not reported.', 'forge12-security'),
                    number_format_i18n($ignored),
                    $display_name
                ),
                'info', LogText::of('%1$s file(s) in %2$s are not in the published package but are not executable — not reported.', [LogText::number($ignored), $display_name])
            );
        }

        return $findings;
    }

    /**
     * A server configuration file that cannot make anything run: a .htaccess that only restricts
     * access, or a php.ini / .user.ini that only sets limits.
     *
     * The name alone puts .htaccess among the files that decide how code runs,
     * and a stray one in a core directory is a real warning: that is how a
     * planted file makes images run as PHP. But a security plugin writes one
     * into wp-admin on purpose (a password prompt, a deny rule), and calling it
     * critical teaches the operator to ignore the one that matters.
     *
     * Decided by an allowlist, not a blocklist: every line has to be one of the
     * access directives below, and anything else (a handler, a type, a PHP
     * value, a prepend, a rewrite, a redirect, a header, a continuation line, a
     * file that is large or not text) makes the file count as it did before.
     *
     * @param string $absolute_path Absolute path of the file.
     * @return bool True only for a .htaccess that holds nothing but access control, or a php.ini / .user.ini that holds nothing but limits and OPcache settings.
     * @since  3.9.10
     */
    public static function is_inert_server_config(string $absolute_path): bool
    {
        $name = strtolower(basename($absolute_path));

        if (!in_array($name, ['.htaccess', 'php.ini', '.user.ini'], true)) {
            return false;
        }

        // The size is read from the file as it is now, not from what an earlier look in this request cached.
        clearstatcache(true, $absolute_path);

        if (!is_file($absolute_path) || filesize($absolute_path) > 16384) {
            return false;
        }

        $text = (string) @file_get_contents($absolute_path);

        if ('' === trim($text) || false !== strpos($text, "\0") || 1 !== preg_match('//u', $text)) {
            return false;
        }

        $allowed = '/^(?:<\/?(?:IfModule|Files|FilesMatch|RequireAll|RequireAny|RequireNone|LimitExcept|Limit)\b[^>\n]*>'
            . '|(?:Require|Order|Deny|Allow|Satisfy|AuthType|AuthName|AuthUserFile|AuthGroupFile|AuthBasicProvider|ErrorDocument)\s+\S[^\n]*'
            . '|Options\s+(?:-(?:Indexes|ExecCGI|Includes|MultiViews|FollowSymLinks)\s*)+)$/i';

        if ('.htaccess' !== $name) {
            return self::is_inert_ini($text);
        }

        foreach (preg_split('/\r\n|\n|\r/', $text) as $line) {
            $line = trim($line);

            if ('' === $line || '#' === $line[0]) {
                continue;
            }

            if ('\\' === substr($line, -1) || 1 !== preg_match($allowed, $line)) {
                return false;
            }
        }

        return true;
    }

    /**
     * A php.ini or .user.ini that only sets limits, error handling and OPcache.
     *
     * By allowlist. Whatever can load code or change what runs is not in it:
     * auto_prepend_file, auto_append_file, extension, any zend_extension but the
     * bare name of OPcache (a path is how a planted module is loaded), user_ini,
     * open_basedir, disable_functions, allow_url_include.
     *
     * @param string $text The file.
     * @return bool
     * @since  3.9.10
     */
    private static function is_inert_ini(string $text): bool
    {
        $keys = '(?:memory_limit|upload_max_filesize|post_max_size|max_execution_time|max_input_time|max_input_vars|max_file_uploads'
            . '|file_uploads|display_errors|display_startup_errors|log_errors|error_reporting|html_errors|date\.timezone|default_charset'
            . '|short_open_tag|safe_mode|output_buffering|zlib\.output_compression|realpath_cache_size|realpath_cache_ttl'
            . '|session\.[a-z_.]+|opcache\.[a-z_.]+)';

        $seen = false;

        foreach (preg_split('/\r\n|\n|\r/', $text) as $line) {
            $line = trim($line);

            if ('' === $line || ';' === $line[0] || '#' === $line[0] || 1 === preg_match('/^\[[A-Za-z0-9 _.\-]+\]$/', $line)) {
                continue;
            }

            if (1 === preg_match('/^zend_extension\s*=\s*["\']?(?:opcache(?:\.so|\.dll)?)["\']?\s*(?:[;#].*)?$/i', $line)) {
                $seen = true;
                continue;
            }

            if (1 !== preg_match('/^' . $keys . '\s*=\s*[^\r\n]{0,200}$/i', $line)) {
                return false;
            }

            $seen = true;
        }

        return $seen;
    }

    /**
     * Would the server execute a file by this name, or let it decide what runs?
     *
     * @param string $filename The basename.
     * @return bool True for code and for the configuration that invokes it.
     * @since  3.3.34
     */
    private static function is_executable_name(string $filename): bool
    {
        if (in_array(strtolower($filename), self::EXECUTION_CONFIG_FILES, true)) {
            return true;
        }

        return in_array(
            strtolower((string) pathinfo($filename, PATHINFO_EXTENSION)),
            self::EXECUTABLE_EXTENSIONS,
            true
        );
    }

    private function run_theme_integrity_sub(Model_FileChecksum $model): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();
        if (empty($settings['scanner_check_themes'])) {
            return;
        }
        $themes = wp_get_themes();
        $theme_slugs = array_keys($themes);
        $theme_count = count($theme_slugs);
        $start = $this->cursor('theme_index');

        if (0 === $start) {
            $this->add_log(__('--- Theme integrity check ---', 'forge12-security'), 'info', LogText::of('--- Theme integrity check ---'));
            $this->add_log(
                /* translators: %s: number of themes */
                sprintf(__('Found %s installed themes to check', 'forge12-security'), $theme_count),
                'info', LogText::of('Found %s installed themes to check', [$theme_count])
            );
            $this->save_state();
        }

        for ($t = $start; $t < $theme_count; $t++) {
            // As with plugins: the checksum lookup is a network request, so ask
            // before starting one, not after it has already overrun.
            if ($this->should_pause()) {
                $this->set_cursor('theme_index', $t);
                $this->pause_scan();
                return;
            }

            $this->check_theme_files($model, $theme_slugs[$t], $themes[$theme_slugs[$t]]);

            $this->set_cursor('theme_index', $t + 1);
            $this->save_state();
        }
    }

    /**
     * Compare one installed theme against the hashes WordPress.org publishes.
     *
     * @param Model_FileChecksum $model      The checksum model to write through.
     * @param string             $theme_slug The theme's directory name.
     * @param \WP_Theme          $theme      The theme object.
     * @return void
     * @since  3.3.2
     */
    private function check_theme_files(Model_FileChecksum $model, string $theme_slug, \WP_Theme $theme): void
    {
        $version = $theme->get('Version');
        $display_name = $theme->get('Name') ?: $theme_slug;

        if (empty($version)) {
            $this->add_log(
                /* translators: %s: plugin or theme name */
                sprintf(__('Skipping %s — no version info', 'forge12-security'), $display_name),
                'info', LogText::of('Skipping %s — no version info', [$display_name])
            );
            return;
        }

        $checksums = $this->get_theme_checksums($theme_slug, $version);

        if (empty($checksums)) {
            $this->add_log(
                sprintf(
                    /* translators: 1: plugin or theme name, 2: version number */
                    __('No checksums available for %1$s (v%2$s) — skipping', 'forge12-security'),
                    $display_name,
                    $version
                ),
                'info', LogText::of('No checksums available for %1$s (v%2$s) — skipping', [$display_name, $version])
            );
            return;
        }

        $file_count = count($checksums);
        $this->add_log(
            sprintf(
                /* translators: 1: theme name, 2: version number, 3: number of files */
                __('Scanning theme: %1$s (v%2$s) — %3$s files', 'forge12-security'),
                $display_name,
                $version,
                $file_count
            ),
            'info', LogText::of('Scanning theme: %1$s (v%2$s) — %3$s files', [$display_name, $version, $file_count])
        );
        $this->state['current_directory'] = 'wp-content/themes/' . $theme_slug;
        $this->save_state();

        $theme_issues = 0;
        $soft_changes = 0;
        $excluded = 0;

        foreach ($checksums as $file => $hash_info) {
            // WordPress.org may publish several valid hashes for one file (a list under "md5").
            $published = self::published_md5s($hash_info);

            if ([] === $published) {
                continue;
            }

            $expected_hash = $published[0];

            $relative_path = 'wp-content/themes/' . $theme_slug . '/' . $file;
            $absolute_path = PathMap::to_absolute($relative_path);
            $this->tick($relative_path);

            if (ScanExclusions::matches($relative_path)) {
                $excluded++;
                continue;
            }

            if (!file_exists($absolute_path)) {
                $this->record_file($model, $relative_path, [
                    'expected_hash' => $expected_hash,
                    'current_hash'  => '',
                    'status'        => 'missing',
                    'file_size'     => 0,
                    'last_scanned'  => current_time('mysql', true),
                ]);
                $theme_issues++;
                $this->add_log(
                    /* translators: %s: path of the missing file */
                    sprintf(__('Missing theme file: %s', 'forge12-security'), $relative_path),
                    'warning',
                    LogText::of('Missing theme file: %s', [$relative_path])
                );
                continue;
            }

            $current_hash = md5_file($absolute_path);
            $file_size = (int) filesize($absolute_path);

            if (in_array($current_hash, $published, true)) {
                $status        = 'clean';
                $expected_hash = $current_hash;
            } elseif (self::is_soft_change($relative_path)) {
                $status = 'clean';
                $soft_changes++;
            } else {
                $status = 'modified';
                $theme_issues++;
                $this->add_log(
                    /* translators: %s: path of the modified file */
                    sprintf(__('Modified theme file: %s', 'forge12-security'), $relative_path),
                    'warning',
                    LogText::of('Modified theme file: %s', [$relative_path])
                );

                do_action(
                    'forge12_security/log',
                    'file_modified',
                    /* translators: %s: path of the modified file */
                    sprintf(__('Modified theme file detected: %s', 'forge12-security'), $relative_path),
                    'warning',
                    ['file' => $relative_path, 'theme' => $theme_slug, 'expected_hash' => $expected_hash, 'current_hash' => $current_hash]
                );
            }

            $this->record_file($model, $relative_path, [
                'expected_hash' => $expected_hash,
                'current_hash'  => $current_hash,
                'status'        => $status,
                'file_size'     => $file_size,
                'last_scanned'  => current_time('mysql', true),
            ]);

            $this->state['last_path'] = $relative_path;
            $this->state['files_scanned']++;
            $this->state['steps']['core_integrity']['files']++;
        }

        // Same comparison as for plugins, in the other direction. It does
        // nothing for the bundled themes, whose manifest is the core one rather
        // than a theme manifest — those are covered by the unknown-file walk.
        // It costs nothing to ask, and it is here for the day the
        // theme-checksums endpoint exists.
        $theme_issues += $this->report_unpublished_files(
            $model,
            get_theme_root($theme_slug) . '/' . $theme_slug,
            'wp-content/themes/' . $theme_slug,
            $checksums,
            $theme_slug
        );

        $this->state['steps']['core_integrity']['issues'] += $theme_issues;
        $this->state['issues_found'] += $theme_issues;

        if ($excluded > 0) {
            $this->add_log(
                sprintf(
                    /* translators: 1: number of files, 2: theme name */
                    __('%1$s file(s) in %2$s were not judged — they sit under an excluded path', 'forge12-security'),
                    number_format_i18n($excluded),
                    $display_name
                ),
                'info', LogText::of('%1$s file(s) in %2$s were not judged — they sit under an excluded path', [LogText::number($excluded), $display_name])
            );
        }

        if ($theme_issues > 0) {
            $this->add_log(
                sprintf(
                    /* translators: 1: theme name, 2: number of issues */
                    __('Theme %1$s: %2$s issues found', 'forge12-security'),
                    $display_name,
                    $theme_issues
                ),
                'warning',
                LogText::of('Theme %1$s: %2$s issues found', [$display_name, $theme_issues])
            );
        } elseif ($soft_changes > 0) {
            $this->add_log(
                sprintf(
                    /* translators: %s: theme name */
                    __('Theme %s: OK (its readme differs from the published hash, which is normal and not reported)', 'forge12-security'),
                    $display_name
                ),
                'success',
                LogText::of('Theme %s: OK (its readme differs from the published hash, which is normal and not reported)', [$display_name])
            );
        } else {
            $this->add_log(
                /* translators: %s: theme name */
                sprintf(__('Theme %s: OK', 'forge12-security'), $display_name),
                'success',
                LogText::of('Theme %s: OK', [$display_name])
            );
        }

        $this->save_state();
    }

    // -------------------------------------------------------------------------
    // NEW STEPS: Server State, Malware, Content Safety, Public Files,
    //            Password Strength, Vulnerability, User & Option Audit
    // -------------------------------------------------------------------------

    private function run_server_state(): void
    {
        $this->set_step('server_state');
        $issues = 0;
        $checks = 0;

        // PHP version
        $checks++;
        if (version_compare(PHP_VERSION, '8.1', '<')) {
            $issues++;
            /* translators: %s: the PHP version in use */
            $this->add_log(sprintf(__('PHP %s is outdated — 8.1+ recommended', 'forge12-security'), PHP_VERSION), 'warning', LogText::of('PHP %s is outdated — 8.1+ recommended', [PHP_VERSION]));
        } else {
            /* translators: %s: the PHP version in use */
            $this->add_log(sprintf(__('PHP %s — OK', 'forge12-security'), PHP_VERSION), 'success', LogText::of('PHP %s — OK', [PHP_VERSION]));
        }

        // WordPress version
        $checks++;
        $wp_version = get_bloginfo('version');
        $latest = get_transient('f12sec_latest_wp_version');
        if (false === $latest) {
            $response = wp_remote_get('https://api.wordpress.org/core/version-check/1.7/', ['timeout' => 10]);
            if (!is_wp_error($response)) {
                $body = json_decode(wp_remote_retrieve_body($response), true);
                $latest = $body['offers'][0]['version'] ?? '';
                if ($latest) {
                    set_transient('f12sec_latest_wp_version', $latest, DAY_IN_SECONDS);
                }
            }
        }
        if ($latest && version_compare($wp_version, $latest, '<')) {
            $issues++;
            /* translators: 1: installed WordPress version, 2: available version */
            $this->add_log(sprintf(__('WordPress %1$s — update to %2$s available', 'forge12-security'), $wp_version, $latest), 'warning', LogText::of('WordPress %1$s — update to %2$s available', [$wp_version, $latest]));
        } else {
            /* translators: %s: the WordPress version in use */
            $this->add_log(sprintf(__('WordPress %s — up to date', 'forge12-security'), $wp_version), 'success', LogText::of('WordPress %s — up to date', [$wp_version]));
        }

        // HTTPS
        $checks++;
        if (is_ssl()) {
            $this->add_log(__('HTTPS — active', 'forge12-security'), 'success', LogText::of('HTTPS — active'));
        } else {
            $issues++;
            $this->add_log(__('HTTPS — NOT active', 'forge12-security'), 'warning', LogText::of('HTTPS — NOT active'));
        }

        // WP_DEBUG
        $checks++;
        if (defined('WP_DEBUG') && WP_DEBUG) {
            $issues++;
            $this->add_log(__('WP_DEBUG is enabled — disable in production', 'forge12-security'), 'warning', LogText::of('WP_DEBUG is enabled — disable in production'));
        } else {
            $this->add_log(__('WP_DEBUG — disabled', 'forge12-security'), 'success', LogText::of('WP_DEBUG — disabled'));
        }

        // File editor
        $checks++;
        if (defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT) {
            $this->add_log(__('File editor — disabled', 'forge12-security'), 'success', LogText::of('File editor — disabled'));
        } else {
            $issues++;
            $this->add_log(__('File editor — enabled (add DISALLOW_FILE_EDIT to wp-config.php)', 'forge12-security'), 'warning', LogText::of('File editor — enabled (add DISALLOW_FILE_EDIT to wp-config.php)'));
        }

        // DB prefix
        $checks++;
        global $wpdb;
        if ($wpdb->prefix === 'wp_') {
            $issues++;
            $this->add_log(__('Database prefix — default "wp_" (consider changing)', 'forge12-security'), 'warning', LogText::of('Database prefix — default "wp_" (consider changing)'));
        } else {
            /* translators: %s: the database table prefix */
            $this->add_log(sprintf(__('Database prefix — "%s"', 'forge12-security'), $wpdb->prefix), 'success', LogText::of('Database prefix — "%s"', [$wpdb->prefix]));
        }

        // PHP extensions
        $checks++;
        $required_ext = ['openssl', 'curl', 'mbstring', 'json'];
        $missing_ext = array_filter($required_ext, fn($e) => !extension_loaded($e));
        if (!empty($missing_ext)) {
            $issues++;
            /* translators: %s: comma-separated list of extension names */
            $this->add_log(sprintf(__('Missing PHP extensions: %s', 'forge12-security'), implode(', ', $missing_ext)), 'warning', LogText::of('Missing PHP extensions: %s', [implode(', ', $missing_ext)]));
        } else {
            $this->add_log(__('PHP extensions — all required present', 'forge12-security'), 'success', LogText::of('PHP extensions — all required present'));
        }

        // wp-config.php permissions
        $checks++;
        $wp_config = PathMap::wp_config();
        if (file_exists($wp_config)) {
            $perms = fileperms($wp_config) & 0777;
            if ($perms > 0644) {
                $issues++;
                /* translators: %o: file permissions in octal */
                $this->add_log(sprintf(__('wp-config.php permissions: %o — should be 644 or less', 'forge12-security'), $perms), 'warning', LogText::of('wp-config.php permissions: %o — should be 644 or less', [$perms]));
            } else {
                /* translators: %o: file permissions in octal */
                $this->add_log(sprintf(__('wp-config.php permissions: %o — OK', 'forge12-security'), $perms), 'success', LogText::of('wp-config.php permissions: %o — OK', [$perms]));
            }
        }

        // Write access. Not a hardening item — this is the one that explains
        // why installs, updates and backups fail on a site where FTP works
        // fine, and it is where a nailed-down file would show itself.
        $checks++;
        $write = \Forge12\Security\Core\WriteAccess::report();

        if (empty($write['issues'])) {
            $this->add_log(__('File writing — WordPress can write where it needs to', 'forge12-security'), 'success', LogText::of('File writing — WordPress can write where it needs to'));
        } else {
            foreach ($write['issues'] as $issue) {
                $severity = (string) ($issue['severity'] ?? 'info');

                if ('info' !== $severity) {
                    $issues++;
                }

                $this->add_log(
                    (string) ($issue['message'] ?? ''),
                    'critical' === $severity ? 'error' : ('warning' === $severity ? 'warning' : 'info'),
                    (array) ($issue[LogText::KEY] ?? [])
                );
            }
        }

        // WP-Cron. Not a hardening item either: this one is about the scanner
        // itself. A scan that runs out of time books its continuation as a cron
        // event, so on a site where cron never fires the scan pauses honestly and
        // then stays paused. Core\CronHealth explains why reading DISABLE_WP_CRON
        // is not an answer in either direction.
        $checks++;
        $cron = \Forge12\Security\Core\CronHealth::report();

        if (in_array($cron['severity'], ['warning', 'error'], true)) {
            $issues++;
        }

        $this->add_log($cron['summary'], $cron['severity'], (array) ($cron['summary_i18n'] ?? []));

        foreach ($cron['notes'] as $note) {
            $severity = (string) ($note['severity'] ?? 'info');

            if ('info' !== $severity) {
                $issues++;
            }

            $this->add_log((string) ($note['message'] ?? ''), $severity, (array) ($note[LogText::KEY] ?? []));
        }

        // XML-RPC
        $checks++;
        if (has_filter('xmlrpc_enabled', '__return_false')) {
            $this->add_log(__('XML-RPC — disabled', 'forge12-security'), 'success', LogText::of('XML-RPC — disabled'));
        } else {
            $issues++;
            $this->add_log(__('XML-RPC — enabled (consider disabling)', 'forge12-security'), 'warning', LogText::of('XML-RPC — enabled (consider disabling)'));
        }

        $this->state['steps']['server_state']['files'] = $checks;
        $this->state['steps']['server_state']['issues'] = $issues;
        $this->state['issues_found'] += $issues;
        $this->complete_step('server_state');
    }

    private function run_malware_scan_step(): void
    {
        $this->set_step('malware_scan');

        $app = Forge12_Security::getInstance();
        $scanner_controller = $app->get_controller(ControllerScanner::class);

        if (!$scanner_controller) {
            $this->add_log(__('Scanner controller not available', 'forge12-security'), 'error', LogText::of('Scanner controller not available'));
            $this->state['steps']['malware_scan']['status'] = 'error';
            $this->save_state();
            return;
        }

        $malware_scanner = $scanner_controller->get_extension('malware');

        if (!$malware_scanner) {
            $this->add_log(__('Malware scanner not available', 'forge12-security'), 'error', LogText::of('Malware scanner not available'));
            $this->state['steps']['malware_scan']['status'] = 'error';
            $this->save_state();
            return;
        }

        $this->add_log(__('Running malware signature scan...', 'forge12-security'), 'info', LogText::of('Running malware signature scan...'));
        $this->save_state();

        $before = $this->count_suspicious_files();

        // The malware scanner announces its own start and finish when it runs
        // on its own schedule. Here it is one step of this scan, and a second
        // announcement would tell listeners the run had restarted, then that it
        // had finished — while this scan still has steps to go.
        add_filter('forge12_security/scanner/suppress_lifecycle', '__return_true');
        $walk_completed = $this->drive_malware_walk($malware_scanner);
        remove_filter('forge12_security/scanner/suppress_lifecycle', '__return_true');

        $after = $this->count_suspicious_files();
        $new_findings = max(0, $after - $before);

        // The files the walk has read. This held the number of suspicious
        // files, so a clean installation closed the step with "0 files checked"
        // after reading fifteen thousand of them.
        $this->state['steps']['malware_scan']['files'] = $this->malware_walk_progress();
        $this->state['steps']['malware_scan']['issues'] = $new_findings;
        $this->state['issues_found'] += $new_findings;

        // The walk stopped because this request ran out of time, not because it
        // reached the end. Saying "no threats detected" here is saying it about
        // the files it has not opened yet: measured on an infected
        // installation, the step reported success — and the whole scan reported
        // completed — with the walk standing at file 500 of 1,538, still inside
        // the plugin's own vendor directory. The dropper in wp-content/mu-plugins
        // was in the part it never reached.
        //
        // So the step stays open and the scan pauses on it. The continuation
        // re-enters here and the walk resumes from its own cursor.
        if (!$walk_completed) {
            $this->add_log(
                sprintf(
                    /* translators: %s: number of files walked so far */
                    __('Malware scan paused at %s files — it will continue where it stopped.', 'forge12-security'),
                    number_format_i18n($this->malware_walk_progress())
                ),
                'info',
                LogText::of('Malware scan paused at %s files — it will continue where it stopped.', [LogText::number($this->malware_walk_progress())])
            );
            $this->save_state();
            $this->pause_scan();

            return;
        }

        // Directories the walk could not open. Their files may still be
        // included by name, so "no threats detected" would be a statement
        // about files nobody read.
        $walk_state = get_option('f12sec_malware_scan_state', []);
        $unreadable = is_array($walk_state) ? (array) ($walk_state['unreadable_dirs'] ?? []) : [];

        if (!empty($unreadable)) {
            $this->add_log(
                sprintf(
                    /* translators: 1: number of directories, 2: list of directory paths */
                    _n(
                        'Malware scan not complete: %1$d directory could not be opened and its files were not checked: %2$s',
                        'Malware scan not complete: %1$d directories could not be opened and their files were not checked: %2$s',
                        count($unreadable),
                        'forge12-security'
                    ),
                    count($unreadable),
                    implode(', ', array_slice($unreadable, 0, 10))
                ),
                'warning',
                LogText::plural('Malware scan not complete: %1$d directory could not be opened and its files were not checked: %2$s', 'Malware scan not complete: %1$d directories could not be opened and their files were not checked: %2$s', (int) count($unreadable), [count($unreadable), implode(', ', array_slice($unreadable, 0, 10))])
            );
        }

        if ($new_findings > 0) {
            /* translators: %d: number of suspicious files */
            $this->add_log(sprintf(_n('Malware scan found %d suspicious file', 'Malware scan found %d suspicious files', (int) $new_findings, 'forge12-security'), $new_findings), 'warning', LogText::plural('Malware scan found %d suspicious file', 'Malware scan found %d suspicious files', (int) $new_findings, [$new_findings]));
        } elseif (empty($unreadable)) {
            $this->add_log(__('Malware scan — no threats detected', 'forge12-security'), 'success', LogText::of('Malware scan — no threats detected'));
        }

        $this->complete_step('malware_scan');
    }

    /**
     * How many files the malware walk has behind it.
     *
     * @return int Position of the walk's cursor, or zero when it has no state.
     * @since  3.3.34
     */
    private function malware_walk_progress(): int
    {
        $state = get_option('f12sec_malware_scan_state', []);

        return is_array($state) ? (int) ($state['offset'] ?? 0) : 0;
    }

    /**
     * Run the malware walk until it finishes or this request has to stop.
     *
     * The walk carries its own cursor and gives up on its own time guard, which
     * trips well before this scan's does — one call therefore covers a batch,
     * not the installation. Calling it once and declaring the step done is what
     * let a scan announce a clean result over a third of wp-content.
     *
     * The walk is given this run's own deadline, so the step cannot take the
     * request past the budget the scan has learned for this server. It used to
     * keep a clock of its own, started when the walk started, and a step that
     * began ten seconds into a run could go on for another twenty-four.
     *
     * Only a walk that cannot run at all ends the step without moving — the
     * scanner's own `scanner_malware_check` toggle is separate from this
     * step's, so that is a real configuration, and waiting on it would hang the
     * scan on this step for ever. A walk that ran out of time is not that, and
     * used to be mistaken for it: an unchanged position was read as "will
     * never move" and the step was closed over files nobody had opened.
     *
     * @param object $malware_scanner The malware extension.
     * @return bool True when the walk reported itself finished.
     * @since  3.3.34
     */
    private function drive_malware_walk(object $malware_scanner): bool
    {
        $walk_finished = static function (): bool {
            $state = get_option('f12sec_malware_scan_state', []);

            return is_array($state) && !empty($state['completed']);
        };

        // The first time this scan enters the step, whatever the walk holds
        // belongs to an earlier scan — finished or not. Resuming a walk left
        // behind by a scan that failed or was cancelled made the new scan read
        // only the files the old one had not reached.
        //
        // Written down before the first walk, not after it: a first walk the
        // server kills would otherwise throw away its own position again on
        // every attempt to pick it up.
        if (empty($this->state['steps']['malware_scan']['dispatched'])) {
            delete_option('f12sec_malware_scan_state');
            $this->state['steps']['malware_scan']['dispatched'] = true;
            $this->save_state();
        }

        for ($pass = 0; $pass < self::MALWARE_WALK_MAX_PASSES; $pass++) {
            if ($walk_finished()) {
                return true;
            }

            // Clear the lock either side of the call: the walk also runs on its
            // own schedule, and neither run should block the other.
            delete_transient('f12sec_malware_scan_lock');
            $result = $malware_scanner->run_scan_until($this->deadline());
            delete_transient('f12sec_malware_scan_lock');

            if (Extension_Scanner_Malware::RUN_COMPLETED === $result || $walk_finished()) {
                return true;
            }

            if (Extension_Scanner_Malware::RUN_DISABLED === $result) {
                $this->add_log(
                    __('Malware scan made no progress and was left where it stood.', 'forge12-security'),
                    'warning',
                    LogText::of('Malware scan made no progress and was left where it stood.')
                );

                return true;
            }

            if ($this->should_pause()) {
                return false;
            }
        }

        return false;
    }

    private function run_content_safety_step(): void
    {
        $this->set_step('content_safety');

        $app = Forge12_Security::getInstance();
        $scanner_controller = $app->get_controller(ControllerScanner::class);
        $db_scanner = $scanner_controller ? $scanner_controller->get_extension('database') : null;

        if (!$db_scanner) {
            $this->add_log(__('Database scanner not available', 'forge12-security'), 'error', LogText::of('Database scanner not available'));
            $this->state['steps']['content_safety']['status'] = 'error';
            $this->save_state();
            return;
        }

        $this->add_log(__('Scanning posts, comments, and options for malicious content...', 'forge12-security'), 'info', LogText::of('Scanning posts, comments, and options for malicious content...'));
        $this->save_state();

        // Clear lock so the scanner runs even if recently executed via cron
        delete_transient('f12sec_db_scan_lock');

        $before = $this->count_db_findings();
        $db_scanner->run_scan();

        // Clear lock again so cron-based runs are not blocked
        delete_transient('f12sec_db_scan_lock');
        $after = $this->count_db_findings();
        $new_findings = max(0, $after - $before);

        global $wpdb;
        $post_count = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_status = 'publish'");
        $comment_count = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->comments} WHERE comment_approved = '1'");

        $this->state['steps']['content_safety']['files'] = $post_count + $comment_count;
        $this->state['steps']['content_safety']['issues'] = $new_findings;
        $this->state['issues_found'] += $new_findings;

        /* translators: 1: number of posts, 2: number of comments */
        $this->add_log(sprintf(__('Checked %1$s posts, %2$s comments', 'forge12-security'), number_format_i18n($post_count), number_format_i18n($comment_count)), 'info', LogText::of('Checked %1$s posts, %2$s comments', [LogText::number($post_count), LogText::number($comment_count)]));

        if ($new_findings > 0) {
            /* translators: %d: number of findings */
            $this->add_log(sprintf(_n('Content safety: %d finding', 'Content safety: %d findings', (int) $new_findings, 'forge12-security'), $new_findings), 'warning', LogText::plural('Content safety: %d finding', 'Content safety: %d findings', (int) $new_findings, [$new_findings]));
        } else {
            $this->add_log(__('Content safety — clean', 'forge12-security'), 'success', LogText::of('Content safety — clean'));
        }

        $this->complete_step('content_safety');
    }

    private function run_public_files_step(): void
    {
        $this->set_step('public_files');

        $site_url = site_url();
        $sensitive_paths = [
            '/.env'                         => '.env file',
            '/.git/config'                  => 'Git config',
            '/wp-config.php.bak'            => 'wp-config backup',
            '/wp-config.php.old'            => 'wp-config backup',
            '/wp-config.php~'               => 'wp-config backup',
            '/debug.log'                    => 'Debug log',
            '/wp-content/debug.log'         => 'Debug log',
            '/phpinfo.php'                  => 'PHP info',
            '/adminer.php'                  => 'Database admin',
            '/readme.html'                  => 'WordPress readme',
            '/wp-content/uploads/dump.sql'  => 'SQL dump',
            '/wp-content/backups/'          => 'Backup directory',
        ];

        $issues = 0;
        $checked = 0;

        /* translators: %d: number of paths being checked */
        $this->add_log(sprintf(_n('Checking %d sensitive path...', 'Checking %d sensitive paths...', count($sensitive_paths), 'forge12-security'), count($sensitive_paths)), 'info', LogText::plural('Checking %d sensitive path...', 'Checking %d sensitive paths...', (int) count($sensitive_paths), [count($sensitive_paths)]));
        $this->save_state();

        // A request to this site itself, so the same rule as core's own
        // loopback requests: verification follows https_local_ssl_verify
        // rather than being switched off outright (F12S-87).
        /** This filter is documented in wp-includes/class-wp-http-streams.php */
        $sslverify = (bool) apply_filters('https_local_ssl_verify', false);

        foreach ($sensitive_paths as $path => $label) {
            $checked++;
            $url = $site_url . $path;

            $response = wp_remote_head($url, [
                'timeout'     => 5,
                'redirection' => 0,
                'sslverify'   => $sslverify,
            ]);

            if (is_wp_error($response)) {
                continue;
            }

            $code = wp_remote_retrieve_response_code($response);

            if ($code === 200) {
                $issues++;
                $this->add_log(
                    /* translators: 1: the reachable path, 2: what that path is */
                    sprintf(__('Publicly accessible: %1$s (%2$s)', 'forge12-security'), $path, $label),
                    'warning',
                    LogText::of('Publicly accessible: %1$s (%2$s)', [$path, $label])
                );
            }
        }

        $this->state['steps']['public_files']['files'] = $checked;
        $this->state['steps']['public_files']['issues'] = $issues;
        $this->state['issues_found'] += $issues;

        if ($issues === 0) {
            $this->add_log(__('No sensitive files publicly accessible — OK', 'forge12-security'), 'success', LogText::of('No sensitive files publicly accessible — OK'));
        }

        $this->complete_step('public_files');
    }

    private function run_password_strength_step(): void
    {
        $this->set_step('password_strength');

        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();
        $min_length = (int) ($settings['hardening_password_min_length'] ?? 12);

        $admins = get_users(['role' => 'administrator', 'fields' => ['ID', 'user_login', 'user_pass', 'user_registered']]);
        /* translators: %d: number of administrator accounts */
        $this->add_log(sprintf(_n('Checking %d administrator account...', 'Checking %d administrator accounts...', count($admins), 'forge12-security'), count($admins)), 'info', LogText::plural('Checking %d administrator account...', 'Checking %d administrator accounts...', (int) count($admins), [count($admins)]));
        $this->save_state();

        $issues = 0;

        foreach ($admins as $user) {
            $hash = $user->user_pass;

            // Check for old MD5 hashes (32 char hex) — weak
            if (preg_match('/^[a-f0-9]{32}$/i', $hash)) {
                $issues++;
                $this->add_log(
                    /* translators: %s: the user login name */
                    sprintf(__('User "%s": password uses weak MD5 hash — must reset', 'forge12-security'), $user->user_login),
                    'warning',
                    LogText::of('User "%s": password uses weak MD5 hash — must reset', [$user->user_login])
                );
                continue;
            }

            // Check for old-style phpass hashes that might indicate very old passwords
            $last_set = get_user_meta($user->ID, 'f12sec_password_last_changed', true);
            if (empty($last_set)) {
                $registered = strtotime($user->user_registered);
                $days_old = (time() - $registered) / DAY_IN_SECONDS;
                if ($days_old > 365) {
                    $issues++;
                    $this->add_log(
                        /* translators: %s: the user login name */
                        sprintf(__('User "%s": password may be older than 1 year — consider resetting', 'forge12-security'), $user->user_login),
                        'warning',
                        LogText::of('User "%s": password may be older than 1 year — consider resetting', [$user->user_login])
                    );
                }
            } elseif ((time() - strtotime($last_set)) > 365 * DAY_IN_SECONDS) {
                $issues++;
                $this->add_log(
                    /* translators: %s: the user login name */
                    sprintf(__('User "%s": password not changed in over 1 year', 'forge12-security'), $user->user_login),
                    'warning',
                    LogText::of('User "%s": password not changed in over 1 year', [$user->user_login])
                );
            }
        }

        $this->state['steps']['password_strength']['files'] = count($admins);
        $this->state['steps']['password_strength']['issues'] = $issues;
        $this->state['issues_found'] += $issues;

        if ($issues === 0) {
            $this->add_log(__('All admin passwords — OK', 'forge12-security'), 'success', LogText::of('All admin passwords — OK'));
        }

        $this->complete_step('password_strength');
    }

    private function run_vulnerability_step(): void
    {
        $this->set_step('vulnerability');

        $app = Forge12_Security::getInstance();
        $scanner_controller = $app->get_controller(ControllerScanner::class);
        $vuln_scanner = $scanner_controller ? $scanner_controller->get_extension('vulnerability') : null;

        if (!$vuln_scanner) {
            $this->add_log(__('Vulnerability scanner not available', 'forge12-security'), 'error', LogText::of('Vulnerability scanner not available'));
            $this->state['steps']['vulnerability']['status'] = 'error';
            $this->save_state();
            return;
        }

        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $plugin_count = count(get_plugins());
        $theme_count = count(wp_get_themes());

        $this->add_log(
            __('Checking WordPress core, plugins and themes for vulnerabilities...', 'forge12-security')
            . ' '
            /* translators: %d: number of installed plugins */
            . sprintf(_n('%d plugin installed.', '%d plugins installed.', (int) $plugin_count, 'forge12-security'), $plugin_count)
            . ' '
            /* translators: %d: number of installed themes */
            . sprintf(_n('%d theme installed.', '%d themes installed.', (int) $theme_count, 'forge12-security'), $theme_count),
            'info',
            [
                LogText::of('Checking WordPress core, plugins and themes for vulnerabilities...'),
                LogText::plural('%d plugin installed.', '%d plugins installed.', (int) $plugin_count, [$plugin_count]),
                LogText::plural('%d theme installed.', '%d themes installed.', (int) $theme_count, [$theme_count]),
            ]
        );
        $this->save_state();

        $vuln_scanner->run_scan();

        // Count results from the plugin_status table
        $model = new \Forge12\Security\Model\Model_PluginStatus($app);
        $vulnerable = $model->get_count(['vuln_status' => 'vulnerable']);
        $outdated = $model->get_count(['vuln_status' => 'outdated']);
        $total_issues = $vulnerable + $outdated;

        $this->state['steps']['vulnerability']['files'] = $plugin_count + $theme_count;
        $this->state['steps']['vulnerability']['issues'] = $total_issues;
        $this->state['issues_found'] += $total_issues;

        if ($vulnerable > 0) {
            /* translators: %d: number of vulnerable plugins and themes */
            $this->add_log(sprintf(_n('%d vulnerable plugin/theme found!', '%d vulnerable plugins/themes found!', (int) $vulnerable, 'forge12-security'), $vulnerable), 'warning', LogText::plural('%d vulnerable plugin/theme found!', '%d vulnerable plugins/themes found!', (int) $vulnerable, [$vulnerable]));
        }
        if ($outdated > 0) {
            /* translators: %d: number of outdated plugins and themes */
            $this->add_log(sprintf(_n('%d outdated plugin/theme', '%d outdated plugins/themes', (int) $outdated, 'forge12-security'), $outdated), 'warning', LogText::plural('%d outdated plugin/theme', '%d outdated plugins/themes', (int) $outdated, [$outdated]));
        }
        if ($total_issues === 0) {
            $this->add_log(__('All plugins and themes — up to date, no known vulnerabilities', 'forge12-security'), 'success', LogText::of('All plugins and themes — up to date, no known vulnerabilities'));
        }

        $this->complete_step('vulnerability');
    }

    private function run_user_audit_step(): void
    {
        $this->set_step('user_audit');

        $issues = 0;
        $admins = get_users(['role' => 'administrator']);
        /* translators: %d: number of administrator accounts */
        $this->add_log(sprintf(_n('Auditing %d administrator account...', 'Auditing %d administrator accounts...', count($admins), 'forge12-security'), count($admins)), 'info', LogText::plural('Auditing %d administrator account...', 'Auditing %d administrator accounts...', (int) count($admins), [count($admins)]));
        $this->save_state();

        $suspicious_names = ['admin', 'test', 'administrator', 'root', 'user', 'demo', 'guest', 'support', 'manager', 'superadmin', 'sysadmin', 'webmaster', 'backup', 'temp', 'default', 'system'];

        foreach ($admins as $user) {
            if (in_array(strtolower($user->user_login), $suspicious_names, true)) {
                $issues++;
                $this->add_log(
                    /* translators: %s: the administrator login name */
                    sprintf(__('Suspicious admin username: "%s"', 'forge12-security'), $user->user_login),
                    'warning',
                    LogText::of('Suspicious admin username: "%s"', [$user->user_login])
                );
            }

            $registered = strtotime($user->user_registered);
            if ((time() - $registered) < 48 * HOUR_IN_SECONDS) {
                $issues++;
                $this->add_log(
                    /* translators: 1: the administrator login name, 2: the registration date */
                    sprintf(__('Recently created admin: "%1$s" (created %2$s)', 'forge12-security'), $user->user_login, $user->user_registered),
                    'warning',
                    LogText::of('Recently created admin: "%1$s" (created %2$s)', [$user->user_login, $user->user_registered])
                );
            }
        }

        // Check non-admin users with elevated capabilities
        $all_users = get_users(['role__not_in' => ['administrator'], 'fields' => ['ID', 'user_login']]);
        $dangerous_caps = ['edit_plugins', 'edit_themes', 'edit_files', 'install_plugins', 'install_themes', 'upload_plugins', 'upload_themes', 'delete_plugins', 'delete_themes', 'update_core', 'unfiltered_html', 'unfiltered_upload'];

        foreach ($all_users as $user) {
            $user_obj = new \WP_User($user->ID);
            foreach ($dangerous_caps as $cap) {
                if ($user_obj->has_cap($cap)) {
                    $issues++;
                    $this->add_log(
                        /* translators: 1: the user login name, 2: the capability name */
                        sprintf(__('Non-admin "%1$s" has elevated capability: %2$s', 'forge12-security'), $user->user_login, $cap),
                        'warning',
                        LogText::of('Non-admin "%1$s" has elevated capability: %2$s', [$user->user_login, $cap])
                    );
                    break;
                }
            }
        }

        $this->state['steps']['user_audit']['files'] = count($admins) + count($all_users);
        $this->state['steps']['user_audit']['issues'] = $issues;
        $this->state['issues_found'] += $issues;

        if ($issues === 0) {
            $this->add_log(__('User audit — no suspicious accounts found', 'forge12-security'), 'success', LogText::of('User audit — no suspicious accounts found'));
        }

        $this->complete_step('user_audit');
    }

    /**
     * Ask whether the infection has a way back in.
     *
     * Runs last on purpose. It reads what the earlier steps decided — a file
     * is only known to have returned once something removed it — and it is the
     * step whose findings mean the cleanup is not over.
     *
     * @return void
     * @since  3.3.3
     */
    /**
     * Check what no published checksum covers: this plugin, and everything else
     * nobody publishes an original for.
     *
     * @return void
     * @since  3.3.25
     */
    private function run_known_hashes_step(): void
    {
        $this->set_step('known_hashes');

        $app = Forge12_Security::getInstance();
        $scanner_controller = $app->get_controller(ControllerScanner::class);
        $known = $scanner_controller ? $scanner_controller->get_extension('known_hashes') : null;

        if (!$known) {
            $this->add_log(__('Hash comparison not available', 'forge12-security'), 'error', LogText::of('Hash comparison not available'));
            $this->state['steps']['known_hashes']['status'] = 'error';
            $this->save_state();
            return;
        }

        $issues = 0;
        $checked = 0;

        // 1. This plugin against the list its own release shipped with.
        foreach ($known->verify_shipped() as $report) {
            $checked += (int) $report['checked'];

            foreach ($report['modified'] as $file) {
                $issues++;
                $message = sprintf(
                    /* translators: 1: plugin folder name, 2: file path inside it */
                    __('%1$s: %2$s does not match the file that was released.', 'forge12-security'),
                    $report['plugin'],
                    $file
                );
                $this->add_log($message, 'error', LogText::of('%1$s: %2$s does not match the file that was released.', [$report['plugin'], $file]));
                do_action('forge12_security/log', 'own_file_modified', $message, 'critical', [
                    'file'   => $report['plugin'] . '/' . $file,
                    'plugin' => $report['plugin'],
                ]);
            }

            foreach ($report['unexpected'] as $file) {
                $issues++;
                $message = sprintf(
                    /* translators: 1: plugin folder name, 2: file path inside it */
                    __('%1$s: %2$s is a PHP file the release never contained.', 'forge12-security'),
                    $report['plugin'],
                    $file
                );
                $this->add_log($message, 'error', LogText::of('%1$s: %2$s is a PHP file the release never contained.', [$report['plugin'], $file]));
                do_action('forge12_security/log', 'own_file_unexpected', $message, 'critical', [
                    'file'   => $report['plugin'] . '/' . $file,
                    'plugin' => $report['plugin'],
                ]);
            }

            if (empty($report['modified']) && empty($report['unexpected'])) {
                $this->add_log(
                    sprintf(
                        /* translators: 1: plugin folder name, 2: number of files */
                        _n('%1$s matches its released contents (%2$d file).', '%1$s matches its released contents (%2$d files).', (int) $report['checked'], 'forge12-security'),
                        $report['plugin'],
                        (int) $report['checked']
                    ),
                    'success',
                    LogText::plural('%1$s matches its released contents (%2$d file).', '%1$s matches its released contents (%2$d files).', (int) $report['checked'], [$report['plugin'], (int) $report['checked']])
                );
            }
        }

        if (0 === $checked) {
            // Said out loud. A step that silently examines nothing reads
            // exactly like a step that examined everything and found nothing.
            $this->add_log(
                __('No released checksum list found, so this plugin could not be checked against one. That is normal for a development checkout.', 'forge12-security'),
                'warning',
                LogText::of('No released checksum list found, so this plugin could not be checked against one. That is normal for a development checkout.')
            );
        }

        // 2. Everything else with no published original, via the malware walk.
        $changed = $known->changed_since_recorded();
        $checked += count($changed['files']);

        foreach ($changed['files'] as $file) {
            $issues++;
            $message = sprintf(
                /* translators: %s: file path */
                __('%s has changed since this installation recorded it, and nobody publishes an original to compare it against.', 'forge12-security'),
                $file
            );
            $this->add_log($message, 'warning', LogText::of('%s has changed since this installation recorded it, and nobody publishes an original to compare it against.', [$file]));
            // Nothing to compare against is not a statement about the file; the
            // malware scan reads the same file independently and has its own severity.
            do_action('forge12_security/log', 'unpublished_file_modified', $message, ReportLevel::severity('medium', 'high'), ['file' => $file]);
        }

        $hidden = (int) $changed['total'] - count($changed['files']);

        if ($hidden > 0) {
            // Never a silent cap: a mass injector rewrites everything it can
            // reach, and "50 files changed" would describe that as a smaller
            // event than it is.
            $this->add_log(
                sprintf(
                    /* translators: %d: number of further changed files not listed */
                    _n('%d further changed file is not listed individually.', '%d further changed files are not listed individually.', (int) $hidden, 'forge12-security'),
                    $hidden
                ),
                'warning',
                LogText::plural('%d further changed file is not listed individually.', '%d further changed files are not listed individually.', (int) $hidden, [$hidden])
            );
        }

        $this->state['steps']['known_hashes']['files'] = $checked;
        $this->state['steps']['known_hashes']['issues'] = $issues;
        $this->state['issues_found'] += $issues;

        if (0 === $issues) {
            $this->add_log(__('Unpublished files — everything matches the hash recorded for it', 'forge12-security'), 'success', LogText::of('Unpublished files — everything matches the hash recorded for it'));
        }

        $this->complete_step('known_hashes');
    }

    private function run_persistence_step(): void
    {
        $this->set_step('persistence');

        $app = Forge12_Security::getInstance();
        $scanner_controller = $app->get_controller(ControllerScanner::class);
        $persistence = $scanner_controller ? $scanner_controller->get_extension('persistence') : null;

        if (!$persistence) {
            $this->add_log(__('Persistence scanner not available', 'forge12-security'), 'error', LogText::of('Persistence scanner not available'));
            $this->state['steps']['persistence']['status'] = 'error';
            $this->save_state();
            return;
        }

        $this->add_log(__('Checking scheduled events, drop-ins and removed files...', 'forge12-security'), 'info', LogText::of('Checking scheduled events, drop-ins and removed files...'));
        $this->save_state();

        $report = $persistence->run_audit();
        $issues = 0;

        foreach ($report['findings'] as $finding) {
            $severity = (string) ($finding['severity'] ?? 'info');
            $message = (string) ($finding['message'] ?? '');

            if ('info' !== $severity) {
                $issues++;
            }

            $this->add_log(
                $message,
                'critical' === $severity ? 'error' : ('warning' === $severity ? 'warning' : 'info')
            );

            // The scan log is read by whoever opens the scan. That is the wrong
            // audience for this step: a must-use plugin that appeared after the
            // installation was last in order is the shape of a backdoor, and it
            // was previously one line among hundreds that nobody was told
            // about. Anything above 'info' now goes down the same path as every
            // other alert, so it reaches the operator rather than waiting to be
            // found.
            if ('info' === $severity) {
                continue;
            }

            do_action(
                'forge12_security/log',
                'persistence_' . (string) ($finding['type'] ?? 'finding'),
                $message,
                $severity,
                [
                    'file' => (string) ($finding['file'] ?? ''),
                    'type' => (string) ($finding['type'] ?? ''),
                ]
            );
        }

        $orphans = count($report['cron']['orphans'] ?? []);

        if ($orphans > 0) {
            // Said out loud but not counted. Every site that has uninstalled a
            // plugin has these, and calling them findings would teach the
            // operator to skim past the step that catches the real thing.
            $this->add_log(
                sprintf(
                    /* translators: %d: number of scheduled events with no callback */
                    _n('%d scheduled event has no code listening to it — usually a leftover from a removed plugin.', '%d scheduled events have no code listening to them — usually leftovers from removed plugins.', (int) $orphans, 'forge12-security'),
                    $orphans
                ),
                'info', LogText::plural('%d scheduled event has no code listening to it — usually a leftover from a removed plugin.', '%d scheduled events have no code listening to them — usually leftovers from removed plugins.', (int) $orphans, [$orphans])
            );
        }

        $this->state['steps']['persistence']['files'] = (int) $report['checks'];
        $this->state['steps']['persistence']['issues'] = $issues;
        $this->state['issues_found'] += $issues;

        if (0 === $issues) {
            // Phrased around what was actually examined. The server's own
            // schedule is unreadable on most shared hosting, and a clean
            // verdict that quietly covers a check which never ran is the kind
            // of reassurance that gets a site left infected.
            $checked_system = 'checked' === ($report['system_cron']['status'] ?? '');

            $this->add_log(
                $checked_system
                    ? __('Persistence — nothing scheduled, installed or returned that should not be', 'forge12-security')
                    : __('Persistence — nothing found in WordPress. The server\'s own schedule could not be read and remains unknown.', 'forge12-security'),
                $checked_system ? 'success' : 'warning',
                $checked_system
                    ? LogText::of('Persistence — nothing scheduled, installed or returned that should not be')
                    : LogText::of('Persistence — nothing found in WordPress. The server\'s own schedule could not be read and remains unknown.')
            );
        }

        $this->complete_step('persistence');
    }

    private function count_suspicious_files(): int
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);
        return $model->get_count(['status' => 'suspicious']);
    }

    private function count_db_findings(): int
    {
        $app = Forge12_Security::getInstance();
        $model = new \Forge12\Security\Model\Model_DatabaseFinding($app);
        return $model->get_count();
    }

    public function get_scan_status(): array
    {
        $state = get_option(self::STATE_OPTION);

        if (empty($state) || !is_array($state)) {
            return [
                'status'            => 'idle',
                'current_step'      => '',
                'steps'             => [],
                'log'               => [],
                'files_scanned'     => 0,
                'issues_found'      => 0,
                'current_directory' => '',
                'last_path'         => '',
                'total_files'       => 0,
                'started_at'        => '',
                'completed'         => false,
                'completed_at'      => '',
            ];
        }

        return $state;
    }

    // -------------------------------------------------------------------------
    // Checksum fetching (unchanged logic, extracted for reuse)
    // -------------------------------------------------------------------------

    /**
     * The published md5 map for this WordPress version, or an empty array.
     *
     * A failed fetch is cached too, as an empty array and for a short while.
     * Without that, an outage costs one 30-second request *per core file*: a
     * scan that should take a minute never finishes, and every caller below
     * silently degrades for the whole run instead of for five minutes.
     *
     * @return array Map of ABSPATH-relative path to md5; empty when unavailable.
     * @since  3.0.0
     */
    /**
     * The locale of the WordPress package that is actually installed.
     *
     * Not `get_locale()`, which answers a different question: what language the
     * site is displayed in. The manifest has to match what was *unpacked*, and
     * the two part company the moment somebody installs the en_US package and
     * then switches the site to German.
     *
     * The difference is not academic. Measured against 6.8, the de_DE manifest
     * lists 3,443 files against en_US's 3,229 — 214 of them bundled theme files
     * that an en_US installation has never had. Asking with the display locale
     * would have reported every one of them as missing.
     *
     * `$wp_local_package` is set in wp-includes/version.php by localised
     * packages only; its absence is exactly what an en_US installation looks
     * like, which is why the fallback is a constant and not a guess.
     *
     * @return string The locale to ask the checksums API for.
     * @since  3.3.34
     */
    public static function core_package_locale(): string
    {
        $local = $GLOBALS['wp_local_package'] ?? '';

        if (!is_string($local) || '' === $local) {
            $local = 'en_US';
        }

        /**
         * Filter the locale used to fetch the core checksum manifest.
         *
         * @param string $local The locale of the installed package.
         */
        return (string) apply_filters('forge12_security/scanner/core_package_locale', $local);
    }

    private function get_core_checksums(): array
    {
        $cached = get_transient('f12sec_core_checksums');

        if (is_array($cached)) {
            return $cached;
        }

        $url = 'https://api.wordpress.org/core/checksums/1.0/?version=' . get_bloginfo('version')
            . '&locale=' . self::core_package_locale();

        $response = wp_remote_get($url, ['timeout' => 30]);

        if (is_wp_error($response)) {
            set_transient('f12sec_core_checksums', [], 5 * MINUTE_IN_SECONDS);

            return [];
        }

        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);

        if (empty($data['checksums']) || !is_array($data['checksums'])) {
            set_transient('f12sec_core_checksums', [], 5 * MINUTE_IN_SECONDS);

            return [];
        }

        $checksums = $data['checksums'];
        set_transient('f12sec_core_checksums', $checksums, DAY_IN_SECONDS);
        self::keep_core_manifest_paths($checksums, (string) get_bloginfo('version'), self::core_package_locale());

        return $checksums;
    }

    /**
     * Keep the names of a manifest that loaded, for when the next one does not.
     *
     * The transient holding the manifest expires, and a failed reload caches an
     * empty answer. Without a record of what WordPress publishes, "cannot be
     * checked" had to be granted to anything under wp-admin, a shell dropped
     * there included. Written only when the version or locale changes, so the
     * daily reload costs no write.
     *
     * @param array  $checksums Path => md5 as the API returned it.
     * @param string $version   WordPress version it was asked for.
     * @param string $locale    Package locale it was asked for.
     * @return void
     * @since  3.11.5
     */
    private static function keep_core_manifest_paths(array $checksums, string $version, string $locale): void
    {
        $stored = get_option(self::OPTION_CORE_MANIFEST, []);

        if (is_array($stored) && ($stored['version'] ?? '') === $version && ($stored['locale'] ?? '') === $locale && !empty($stored['paths'])) {
            return;
        }

        $paths = array_values(array_filter(array_map('strval', array_keys($checksums)), static function (string $path): bool {
            return '' !== $path && false === strpos($path, '..');
        }));

        update_option(self::OPTION_CORE_MANIFEST, [
            'version' => $version,
            'locale'  => $locale,
            'paths'   => $paths,
        ], false);
    }

    /**
     * Whether the last core manifest that loaded listed this path.
     *
     * @param string $relative ABSPATH-relative path with forward slashes.
     * @return bool
     * @since  3.11.5
     */
    private static function last_manifest_lists(string $relative): bool
    {
        // Asked only when the manifest cannot be loaded and the file is new to
        // the inventory, so a linear look through a few thousand names is fine.
        $stored = get_option(self::OPTION_CORE_MANIFEST, []);
        $paths  = is_array($stored) && isset($stored['paths']) && is_array($stored['paths']) ? $stored['paths'] : [];

        return in_array($relative, $paths, true);
    }

    /**
     * Can we currently tell a file WordPress shipped from one it did not?
     *
     * Every core verdict this class and the malware scanner produce rests on
     * the published manifest. When it cannot be loaded there is no oracle, and
     * the honest answer about a core file is "unknown" — not "suspicious".
     *
     * @return bool True when the manifest for this version is loaded.
     * @since  3.3.0
     */
    public function core_checksums_available(): bool
    {
        return !empty($this->get_core_checksums());
    }

    /**
     * Is this path core territory — something WordPress.org publishes for?
     *
     * wp-content is deliberately excluded: uploads, mu-plugins and drop-ins
     * have no published original at the best of times, so they stay judged on
     * their own merits regardless of what the manifest is doing.
     *
     * @param string $absolute_path Absolute path to the file.
     * @return bool True for wp-admin/, wp-includes/ and core root files.
     * @since  3.3.0
     */
    public function is_core_path(string $absolute_path): bool
    {
        $relative = PathMap::to_relative($absolute_path);

        if ('' === $relative || 0 === strpos($relative, 'wp-content/')) {
            return false;
        }

        return 0 === strpos($relative, 'wp-admin/')
            || 0 === strpos($relative, 'wp-includes/')
            || false === strpos($relative, '/');
    }

    /**
     * The published md5 map for one plugin version, or an empty array.
     *
     * Like the core manifest, a miss is remembered too. Plugins that do not
     * come from WordPress.org — anything custom, premium or renamed — have no
     * published hashes and never will, and without a negative cache each of
     * them cost a thirty-second request on every single scan.
     *
     * @param string $slug    The plugin's directory name.
     * @param string $version The installed version.
     * @return array Map of plugin-relative path to hash info; empty when unavailable.
     * @since  3.0.0
     */
    private function get_plugin_checksums(string $slug, string $version): array
    {
        $transient_key = 'f12sec_plugin_checksums_' . md5($slug . '_' . $version);
        $cached = get_transient($transient_key);

        if (false !== $cached && is_array($cached)) {
            return $cached;
        }

        $url = 'https://downloads.wordpress.org/plugin-checksums/' . $slug . '/' . $version . '.json';
        $response = wp_remote_get($url, ['timeout' => 30]);

        if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
            set_transient($transient_key, [], HOUR_IN_SECONDS);

            return [];
        }

        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);

        if (empty($data['files']) || !is_array($data['files'])) {
            set_transient($transient_key, [], HOUR_IN_SECONDS);

            return [];
        }

        $checksums = $data['files'];
        set_transient($transient_key, $checksums, DAY_IN_SECONDS);

        return $checksums;
    }

    /**
     * The published md5 map for one theme version, or an empty array.
     *
     * A miss is cached for the same reason as in get_plugin_checksums(): most
     * sites run at least one theme WordPress.org has never seen.
     *
     * @param string $slug    The theme's directory name.
     * @param string $version The installed version.
     * @return array Map of theme-relative path to hash info; empty when unavailable.
     * @since  3.0.0
     */
    private function get_theme_checksums(string $slug, string $version): array
    {
        $transient_key = 'f12sec_theme_checksums_' . md5($slug . '_' . $version);
        $cached = get_transient($transient_key);

        if (false !== $cached && is_array($cached)) {
            return $cached;
        }

        $url = 'https://downloads.wordpress.org/theme-checksums/' . $slug . '/' . $version . '.json';
        $response = wp_remote_get($url, ['timeout' => 30]);

        if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
            set_transient($transient_key, [], HOUR_IN_SECONDS);

            return [];
        }

        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);

        if (empty($data['files']) || !is_array($data['files'])) {
            set_transient($transient_key, [], HOUR_IN_SECONDS);

            return [];
        }

        $checksums = $data['files'];
        set_transient($transient_key, $checksums, DAY_IN_SECONDS);

        return $checksums;
    }

    // -------------------------------------------------------------------------
    // Repair and diff
    // -------------------------------------------------------------------------

    /*
     * Putting the published original over a modified file writes into the
     * WordPress core, plugin and theme folders. The plugin directory does not
     * accept that from this plugin, so since 3.7.7 repairing is part of
     * Forge12 Security Pro. The three methods stay as answers without side
     * effects: Pro releases before 3.6.10 call them directly, and a missing
     * method there would be a fatal error in the middle of a scan.
     */

    /**
     * @param string $relative_path Stored path of a core file.
     * @return array{success: bool, message: string}
     */
    public function restore_core_file(string $relative_path): array
    {
        return self::repair_unavailable();
    }

    /**
     * @param string $plugin_slug   Plugin folder.
     * @param string $relative_path Stored path of the file.
     * @return array{success: bool, message: string}
     */
    public function restore_plugin_file(string $plugin_slug, string $relative_path): array
    {
        return self::repair_unavailable();
    }

    /**
     * @param string $theme_slug    Theme folder.
     * @param string $relative_path Stored path of the file.
     * @return array{success: bool, message: string}
     */
    public function restore_theme_file(string $theme_slug, string $relative_path): array
    {
        return self::repair_unavailable();
    }

    /**
     * @return array{success: bool, message: string}
     */
    private static function repair_unavailable(): array
    {
        return [
            'success' => false,
            'message' => __('Repairing files is not part of this edition. Reinstall or update the affected plugin, theme or WordPress itself to replace the file.', 'forge12-security'),
        ];
    }

    public function get_file_diff(string $relative_path): array
    {
        $absolute = PathMap::to_absolute($relative_path);

        if (!file_exists($absolute)) {
            return ['error' => 'File not found locally.'];
        }

        $current_content = file_get_contents($absolute);
        $original_content = null;

        if ($this->is_core_file($relative_path)) {
            $original_content = $this->fetch_core_original($relative_path);
        } elseif ($this->is_plugin_file($relative_path)) {
            $plugin_info = $this->extract_plugin_info($relative_path);
            if ($plugin_info) {
                $original_content = $this->fetch_plugin_original($plugin_info['slug'], $plugin_info['version'], $relative_path);
            }
        } elseif ($this->is_theme_file($relative_path)) {
            $theme_info = $this->extract_theme_info($relative_path);
            if ($theme_info) {
                $original_content = $this->fetch_theme_original($theme_info['slug'], $theme_info['version'], $relative_path);
            }
        }

        if ($original_content === null) {
            return ['error' => 'Could not fetch original file for comparison.'];
        }

        $diff = $this->compute_unified_diff($original_content, $current_content, $relative_path);

        return [
            'original' => $original_content,
            'current'  => $current_content,
            'diff'     => $diff,
            // The diff folds \r\n into \n, the hash check compares the bytes. A file
            // that differs only there is reported as changed and shows no changed line.
            'line_endings_only' => self::differs_only_in_line_endings($original_content, $current_content),
        ];
    }

    // Keep scan_plugin_integrity and scan_theme_integrity as public for backward compat
    public function scan_plugin_integrity(): void
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);
        $settings = $app->get_settings();
        $this->run_plugin_integrity_sub($model, $settings);
    }

    public function scan_theme_integrity(): void
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);
        $this->run_theme_integrity_sub($model);
    }

    // -------------------------------------------------------------------------
    // Helper methods for file type detection and original fetching
    // -------------------------------------------------------------------------

    private function is_core_file(string $relative_path): bool
    {
        $path = ltrim($relative_path, '/');
        return strpos($path, 'wp-admin/') === 0
            || strpos($path, 'wp-includes/') === 0
            || (strpos($path, 'wp-') === 0 && strpos($path, '/') === false);
    }

    private function is_plugin_file(string $relative_path): bool
    {
        return strpos(ltrim($relative_path, '/'), 'wp-content/plugins/') === 0;
    }

    private function is_theme_file(string $relative_path): bool
    {
        return strpos(ltrim($relative_path, '/'), 'wp-content/themes/') === 0;
    }

    private function extract_plugin_info(string $relative_path): ?array
    {
        $path = ltrim($relative_path, '/');
        $prefix = 'wp-content/plugins/';

        if (strpos($path, $prefix) !== 0) {
            return null;
        }

        $after_prefix = substr($path, strlen($prefix));
        $parts = explode('/', $after_prefix, 2);
        $slug = $parts[0] ?? '';

        if (empty($slug)) {
            return null;
        }

        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $all_plugins = get_plugins();

        foreach ($all_plugins as $plugin_file => $plugin_data) {
            if (strpos($plugin_file, $slug . '/') === 0 || $plugin_file === $slug . '.php') {
                return [
                    'slug'    => $slug,
                    'version' => $plugin_data['Version'] ?? '',
                ];
            }
        }

        return null;
    }

    private function extract_theme_info(string $relative_path): ?array
    {
        $path = ltrim($relative_path, '/');
        $prefix = 'wp-content/themes/';

        if (strpos($path, $prefix) !== 0) {
            return null;
        }

        $after_prefix = substr($path, strlen($prefix));
        $parts = explode('/', $after_prefix, 2);
        $slug = $parts[0] ?? '';

        if (empty($slug)) {
            return null;
        }

        $theme = wp_get_theme($slug);

        if (!$theme->exists()) {
            return null;
        }

        return [
            'slug'    => $slug,
            'version' => $theme->get('Version'),
        ];
    }

    private function fetch_core_original(string $relative_path): ?string
    {
        $version = get_bloginfo('version');
        $svn_url = 'https://core.svn.wordpress.org/tags/' . $version . '/' . ltrim($relative_path, '/');
        $response = wp_remote_get($svn_url, ['timeout' => 30]);

        if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
            return null;
        }

        return wp_remote_retrieve_body($response);
    }

    private function fetch_plugin_original(string $slug, string $version, string $relative_path): ?string
    {
        $zip_url = 'https://downloads.wordpress.org/plugin/' . $slug . '.' . $version . '.zip';
        $tmp_file = download_url($zip_url, 60);

        if (is_wp_error($tmp_file)) {
            return null;
        }

        $zip = new \ZipArchive();

        if ($zip->open($tmp_file) !== true) {
            wp_delete_file($tmp_file);
            return null;
        }

        $plugin_dir_prefix = 'wp-content/plugins/';
        $inner_path = ltrim($relative_path, '/');

        if (strpos($inner_path, $plugin_dir_prefix) === 0) {
            $inner_path = substr($inner_path, strlen($plugin_dir_prefix));
        }

        $content = $zip->getFromName($inner_path);

        if ($content === false) {
            $content = $zip->getFromName($slug . '/' . basename($relative_path));
        }

        $zip->close();
        wp_delete_file($tmp_file);

        return $content !== false ? $content : null;
    }

    private function fetch_theme_original(string $slug, string $version, string $relative_path): ?string
    {
        $zip_url = 'https://downloads.wordpress.org/theme/' . $slug . '.' . $version . '.zip';
        $tmp_file = download_url($zip_url, 60);

        if (is_wp_error($tmp_file)) {
            return null;
        }

        $zip = new \ZipArchive();

        if ($zip->open($tmp_file) !== true) {
            wp_delete_file($tmp_file);
            return null;
        }

        $theme_dir_prefix = 'wp-content/themes/';
        $inner_path = ltrim($relative_path, '/');

        if (strpos($inner_path, $theme_dir_prefix) === 0) {
            $inner_path = substr($inner_path, strlen($theme_dir_prefix));
        }

        $content = $zip->getFromName($inner_path);

        if ($content === false) {
            $content = $zip->getFromName($slug . '/' . basename($relative_path));
        }

        $zip->close();
        wp_delete_file($tmp_file);

        return $content !== false ? $content : null;
    }

    /**
     * Whether two texts are the same apart from their line endings.
     *
     * @param string $original The published text.
     * @param string $current  The text on disk.
     * @return bool True when the bytes differ but the text does not.
     */
    public static function differs_only_in_line_endings(string $original, string $current): bool
    {
        if ($original === $current) {
            return false;
        }

        $fold = static fn(string $text): string => str_replace(["\r\n", "\r"], "\n", $text);

        return $fold($original) === $fold($current);
    }

    private function compute_unified_diff(string $original, string $current, string $filename = ''): array
    {
        $original_lines = explode("\n", str_replace("\r\n", "\n", $original));
        $current_lines = explode("\n", str_replace("\r\n", "\n", $current));

        $diff_lines = [];
        $diff_lines[] = '--- a/' . $filename;
        $diff_lines[] = '+++ b/' . $filename;

        $max = max(count($original_lines), count($current_lines));
        $hunk_start = null;
        $hunk_lines = [];
        $orig_offset = 0;
        $curr_offset = 0;
        $context_size = 3;

        for ($i = 0; $i < $max; $i++) {
            $orig_line = $original_lines[$i] ?? null;
            $curr_line = $current_lines[$i] ?? null;

            if ($orig_line === $curr_line) {
                if ($hunk_start !== null) {
                    $hunk_lines[] = ' ' . ($orig_line ?? '');
                    $orig_offset++;
                    $curr_offset++;

                    $trailing_context = 0;

                    for ($j = count($hunk_lines) - 1; $j >= 0; $j--) {
                        if (strpos($hunk_lines[$j], ' ') === 0) {
                            $trailing_context++;
                        } else {
                            break;
                        }
                    }

                    if ($trailing_context >= $context_size && ($i + 1 >= $max || ($original_lines[$i + 1] ?? null) === ($current_lines[$i + 1] ?? null))) {
                        $diff_lines[] = sprintf('@@ -%d,%d +%d,%d @@', $hunk_start + 1, $orig_offset, $hunk_start + 1, $curr_offset);
                        $diff_lines = array_merge($diff_lines, $hunk_lines);
                        $hunk_start = null;
                        $hunk_lines = [];
                        $orig_offset = 0;
                        $curr_offset = 0;
                    }
                }
            } else {
                if ($hunk_start === null) {
                    $hunk_start = max(0, $i - $context_size);

                    for ($c = $hunk_start; $c < $i; $c++) {
                        if (isset($original_lines[$c])) {
                            $hunk_lines[] = ' ' . $original_lines[$c];
                            $orig_offset++;
                            $curr_offset++;
                        }
                    }
                }

                if ($orig_line !== null && $curr_line !== null) {
                    $hunk_lines[] = '-' . $orig_line;
                    $hunk_lines[] = '+' . $curr_line;
                    $orig_offset++;
                    $curr_offset++;
                } elseif ($orig_line === null) {
                    $hunk_lines[] = '+' . $curr_line;
                    $curr_offset++;
                } else {
                    $hunk_lines[] = '-' . $orig_line;
                    $orig_offset++;
                }
            }
        }

        if ($hunk_start !== null && !empty($hunk_lines)) {
            $diff_lines[] = sprintf('@@ -%d,%d +%d,%d @@', $hunk_start + 1, $orig_offset, $hunk_start + 1, $curr_offset);
            $diff_lines = array_merge($diff_lines, $hunk_lines);
        }

        return $diff_lines;
    }

    /**
     * Is this file byte-identical to the version its author published?
     *
     * WordPress.org publishes a checksum manifest for core and for every
     * hosted plugin and theme. A file that still matches its entry is, by
     * definition, the file the author shipped — reporting it as malware can
     * only ever be a false positive, however much its contents resemble an
     * attack pattern out of context. Yoast's ORM assigns properties
     * dynamically, WP Mail SMTP's report mail hides an element with CSS, and
     * wp-login.php contains a password form.
     *
     * Malware does not survive this check: it either adds files, which have no
     * manifest entry, or changes existing ones, which then no longer match.
     *
     * @param string $absolute_path Absolute path to the file.
     * @return bool True when the file matches the published checksum.
     * @since  3.3.0
     */
    public function is_published_original(string $absolute_path): bool
    {
        $relative = PathMap::to_relative($absolute_path);

        if ('' === $relative || !is_readable($absolute_path)) {
            return false;
        }

        $expected = $this->published_checksum_for($relative);

        if ([] === $expected) {
            return false;
        }

        return in_array((string) md5_file($absolute_path), $expected, true);
    }

    /**
     * Where a file stands against its published checksum, in three answers.
     *
     * is_published_original() can only say yes or no, and an empty manifest
     * makes it say no. For a scan that is the right side to err on. For a
     * decision taken on a live request it is not: when wordpress.org could not
     * be reached, a core entry point that was merely new to the inventory was
     * "not original" and File Guard refused the site's front page. Being unable
     * to check is a different answer from having checked, and this keeps them
     * apart.
     *
     * Only core can be unverifiable. A plugin or theme without published
     * hashes is, far more often than not, one WordPress.org has never seen, so
     * an empty answer there stays "not original" exactly as before. In the root,
     * only the names WordPress itself ships count: a file dropped beside them
     * has no claim to be core just because the manifest is out of reach.
     *
     * @param string $absolute_path Absolute path to the file.
     * @return string One of the ORIGIN_* constants.
     * @since  3.11.5
     */
    public function published_origin(string $absolute_path): string
    {
        $relative = PathMap::to_relative($absolute_path);

        if ('' === $relative || PathMap::is_absolute($relative) || !is_readable($absolute_path)) {
            return self::ORIGIN_NOT_ORIGINAL;
        }

        $expected = $this->published_checksum_for($relative);

        if ([] !== $expected) {
            return in_array((string) md5_file($absolute_path), $expected, true)
                ? self::ORIGIN_ORIGINAL
                : self::ORIGIN_NOT_ORIGINAL;
        }

        if (self::is_shipped_core_name($relative) && !$this->core_checksums_available()) {
            return self::ORIGIN_UNVERIFIABLE;
        }

        return self::ORIGIN_NOT_ORIGINAL;
    }

    /**
     * Does WordPress ship a file under this name?
     *
     * Answered from the last core manifest that loaded, and from two fixed
     * lists — the root files of a package and the scripts directly in wp-admin
     * — that hold even on an installation that never loaded one. Every name
     * under wp-admin and wp-includes used to qualify, so while the manifest was
     * out of reach a shell dropped at wp-admin/x.php was "cannot be checked":
     * not blocked, logged once a day as a warning.
     *
     * @param string $relative ABSPATH-relative path with forward slashes.
     * @return bool
     * @since  3.11.5
     */
    private static function is_shipped_core_name(string $relative): bool
    {
        if (in_array($relative, self::CORE_ROOT_FILES, true)) {
            return true;
        }

        if (0 === strpos($relative, 'wp-admin/') && in_array(substr($relative, strlen('wp-admin/')), self::WP_ADMIN_SHIPPED, true)) {
            return true;
        }

        return self::last_manifest_lists($relative);
    }

    /**
     * Does WordPress.org publish a version of this file?
     *
     * Unlike is_published_original() this does not care whether the file still
     * matches — only whether there is an original to put back. That is what
     * decides whether a damaged file can be repaired or only quarantined.
     *
     * @param string $absolute_path Absolute path to the file.
     * @return bool True when a published version exists.
     * @since  3.3.0
     */
    public function has_published_original(string $absolute_path): bool
    {
        $relative = PathMap::to_relative($absolute_path);

        return '' !== $relative && [] !== $this->published_checksum_for($relative);
    }

    /**
     * The published md5 for an ABSPATH-relative path, or an empty string.
     *
     * @param string $relative ABSPATH-relative path with forward slashes.
     * @return array<int, string> The published md5 values, empty when nothing is published for it.
     * @since  3.3.0
     */
    private function published_checksum_for(string $relative): array
    {
        foreach ([['wp-content/plugins/', 'plugin'], ['wp-content/themes/', 'theme']] as [$prefix, $type]) {
            if (0 !== strpos($relative, $prefix)) {
                continue;
            }

            $rest = substr($relative, strlen($prefix));
            $slash = strpos($rest, '/');

            if (false === $slash) {
                return []; // A loose file directly in plugins/ or themes/.
            }

            $slug = substr($rest, 0, $slash);
            $inner = substr($rest, $slash + 1);
            $version = $this->installed_version($type, $slug);

            if ('' === $version) {
                return [];
            }

            $checksums = ('plugin' === $type)
                ? $this->get_plugin_checksums($slug, $version)
                : $this->get_theme_checksums($slug, $version);

            $entry = $checksums[$inner] ?? null;

            if (null === $entry) {
                return [];
            }

            return self::published_md5s($entry);
        }

        // A plugin the host dropped into mu-plugins is still that plugin, and
        // WordPress.org still publishes hashes for it.
        if (0 === strpos($relative, 'wp-content/mu-plugins/')) {
            return $this->mu_plugin_checksum_for(substr($relative, strlen('wp-content/mu-plugins/')));
        }

        // Anything else is core territory.
        $core = $this->get_core_checksums();

        return isset($core[$relative]) ? self::published_md5s($core[$relative]) : [];
    }

    /**
     * The published md5 for a file below mu-plugins, or an empty string.
     *
     * mu-plugins is not a flat list of plugins. A host puts its own wrapper
     * directory there and installs inside it, so the path that actually names a
     * plugin can be one or two levels down: Raidboxes ships LiteSpeed Cache as
     * `raidboxes-mu-plugins/litespeed-cache/`, and it is the second segment that
     * WordPress.org has ever heard of. Each candidate directory is tried in
     * turn, shallowest first.
     *
     * The version cannot come from get_plugins() — that lists the plugins
     * directory, and a must-use plugin nested in a subdirectory appears in
     * neither that list nor get_mu_plugins(). It is read from the plugin's own
     * header instead, which is the same place WordPress would read it.
     *
     * A wrong guess costs nothing: an unknown slug means WordPress.org answers
     * 404, the miss is cached like every other, and the file is judged exactly
     * as it was before.
     *
     * @param string $relative Path relative to wp-content/mu-plugins/.
     * @return array<int, string> The published md5 values, empty when nothing is published for it.
     * @since  3.3.49
     */
    private function mu_plugin_checksum_for(string $relative): array
    {
        $segments = explode('/', $relative);

        // The last segment is the file itself, so it can never be the slug,
        // and two directory levels is as deep as this guessing goes.
        $depth = min(2, count($segments) - 1);

        for ($i = 0; $i < $depth; $i++) {
            $slug = $segments[$i];
            $inner = implode('/', array_slice($segments, $i + 1));
            $directory = PathMap::mu_plugins_dir() . '/' . implode('/', array_slice($segments, 0, $i + 1));
            $version = $this->mu_plugin_version($directory, $slug);

            if ('' === $version) {
                continue;
            }

            $checksums = $this->get_plugin_checksums($slug, $version);
            $entry = $checksums[$inner] ?? null;

            if (null === $entry) {
                continue;
            }

            return self::published_md5s($entry);
        }

        return [];
    }

    /**
     * Version from a plugin directory's own header, or ''.
     *
     * Looks at the two files a plugin's header is realistically in — one named
     * after the directory, and the loader WordPress itself would find first —
     * rather than reading every PHP file in the tree looking for a header.
     *
     * @param string $directory Absolute path to the candidate plugin directory.
     * @param string $slug      Its directory name.
     * @return string The version, or '' when there is no plugin header here.
     * @since  3.3.49
     */
    private function mu_plugin_version(string $directory, string $slug): string
    {
        static $cache = [];

        if (isset($cache[$directory])) {
            return $cache[$directory];
        }

        $cache[$directory] = '';

        if (!is_dir($directory)) {
            return '';
        }

        if (!function_exists('get_plugin_data')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        foreach ([$slug . '.php', 'index.php', 'plugin.php'] as $candidate) {
            $path = $directory . '/' . $candidate;

            if (!is_readable($path)) {
                continue;
            }

            $data = get_plugin_data($path, false, false);

            if (!empty($data['Name']) && !empty($data['Version'])) {
                $cache[$directory] = (string) $data['Version'];
                break;
            }
        }

        return $cache[$directory];
    }

    /**
     * Installed version of a plugin or theme, by slug.
     *
     * @param string $type Either 'plugin' or 'theme'.
     * @param string $slug The directory slug.
     * @return string The version, or '' when it cannot be determined.
     * @since  3.3.0
     */
    private function installed_version(string $type, string $slug): string
    {
        static $cache = [];

        $key = $type . ':' . $slug;

        if (isset($cache[$key])) {
            return $cache[$key];
        }

        $version = '';

        if ('theme' === $type) {
            $theme = wp_get_theme($slug);

            if ($theme->exists()) {
                $version = (string) $theme->get('Version');
            }
        } else {
            if (!function_exists('get_plugins')) {
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
            }

            foreach (get_plugins() as $plugin_file => $plugin_data) {
                $plugin_slug = dirname($plugin_file);

                if ('.' === $plugin_slug) {
                    $plugin_slug = basename($plugin_file, '.php');
                }

                if ($plugin_slug === $slug) {
                    $version = (string) ($plugin_data['Version'] ?? '');
                    break;
                }
            }
        }

        $cache[$key] = $version;

        return $version;
    }
}

<?php
/**
 * @package Forge12Security
 * @since   3.9.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\BlockPage;
use Forge12\Security\Core\KnownArtifacts;
use Forge12\Security\Core\KnownBadFiles;
use Forge12\Security\Core\ReportLevel;
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\PathMap;
use Forge12\Security\Core\RequestInput;
use Forge12\Security\Core\ScanExclusions;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_FileChecksum;

/**
 * Keeps a file the scan found to be code that does not belong from running.
 *
 * A finding is a statement about a file, and until now nothing acted on it: the
 * file stayed reachable until somebody read the report and deleted it. For a
 * backdoor that is the whole window. This closes it the way a firewall rule
 * would — by refusing the request, not by touching the file.
 *
 * **What it blocks, and nothing else.** Only a script that is both a critical
 * finding and unknown to this installation: a file that matched a malware rule,
 * a PHP file in the installation root or in a core directory that WordPress
 * never shipped, or code in a directory that holds only data. A plugin's own
 * endpoint is not on that list however it is called, so the self-inflicted
 * outage that keeps File Guard's blocking switch off cannot happen here. Core
 * entry points are never added, whatever a scan says about them.
 *
 * **Only requests that execute the file.** The check looks at the script that
 * is handling the request, so a plugin that includes a flagged file is not
 * affected. That is also its limit: it runs inside WordPress, and a file that
 * brings its own code and never loads WordPress is not reached from here.
 * Forge12 Security Pro runs the same list in front of PHP (Extended Protection)
 * and covers that case; this class publishes the list for it through
 * {@see self::ACTION_CHANGED}.
 *
 * **Nothing is deleted or moved.** The block is a list entry the operator can
 * lift from the log, the firewall page or the block page itself. Lifting it
 * records the file's hash as allowed, so a scan does not put it straight back;
 * a changed file is judged again.
 *
 * The same class also runs the hourly look at the places a dropped file lands
 * first, because a daily scan leaves up to a day between drop and finding.
 *
 * @since 3.9.0
 */
class Extension_Scanner_FileBlock extends BaseControllerComponent
{
    /** Option holding the blocked files: relative path => entry. */
    public const OPTION_BLOCKS = 'f12_security_file_blocks';

    /** Option holding files the operator lifted a block for: relative path => md5 at that moment. */
    public const OPTION_ALLOWED = 'f12_security_file_allowed';

    /** Cron hook of the hourly look at the installation root and uploads. */
    public const CRON_HOOK = 'f12sec_root_watch';

    /**
     * Fires after the list changed, with the whole list.
     *
     * The public hook a Pro loader mirrors into a file it can read before WordPress exists.
     */
    public const ACTION_CHANGED = 'forge12_security/file_blocks/changed';

    /** How many files one pass over the uploads folder looks at. */
    private const WATCH_FILE_LIMIT = 4000;

    /** Seconds one pass over the uploads folder may take. */
    private const WATCH_TIME_LIMIT = 4;

    /** Entry points WordPress is reached through; never blocked, whatever a scan says. */
    /** Where a block comes from when the plugin set it itself; only these go with their finding. */
    private const AUTOMATIC_SOURCES = ['scan', 'watch'];

    /**
     * How many provider-named root files one hourly look reads (F12S-31).
     *
     * The name pattern does not limit how many such files there can be; every
     * one beyond this is judged like any other script in the root, never
     * passed as medium unread.
     */
    private const MAX_PROVIDER_INSPECTIONS = 5;

    /** Finding statuses that still stand behind a block. */
    private const OPEN_FINDING_STATUSES = ['suspicious', 'added', 'modified'];

    /**
     * Severities a scan finding is only reported with, never listed for (F12S-112).
     *
     * Named the other way round on purpose: a finding without a severity, or
     * with one this list does not know, is still blocked (fail closed).
     */
    private const REPORT_ONLY_SEVERITIES = ['medium', 'low', 'info'];

    /**
     * Categories whose findings are blocked whatever their severity.
     *
     * A medium rule of one of these kinds describes what a shell, a miner or
     * hidden code does, not a page that merely links somewhere it should not.
     * Compared without case and without separators, so "Crypto-Miner" from an
     * older set and "Cryptominer" are the same category.
     */
    private const BLOCK_ALWAYS_CATEGORIES = ['webshell', 'backdoor', 'obfuscation', 'cryptominer', 'fileoperation', 'uploader', 'dropper'];

    private const NEVER_BLOCK = [
        'index.php', 'wp-login.php', 'wp-cron.php', 'wp-comments-post.php', 'wp-signup.php',
        'wp-activate.php', 'wp-trackback.php', 'wp-links-opml.php', 'wp-mail.php', 'xmlrpc.php',
        'wp-load.php', 'wp-blog-header.php', 'wp-settings.php', 'wp-config.php', 'wp-config-sample.php',
        'wp-admin/admin-ajax.php', 'wp-admin/admin-post.php', 'wp-admin/index.php',
    ];

    private const EXECUTABLE_EXTENSIONS = ['php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phps', 'phar', 'pht'];

    /** @var array<string, array>|null The list for this request. */
    private ?array $blocks = null;

    /**
     * Register the check, the sync after a scan and the hourly watch.
     *
     * @return void
     * @since  3.9.0
     */
    public function on_init(): void
    {
        // Priority 2, not 1: the controllers (this one included) are built by the
        // app at plugins_loaded priority 1, and WordPress does not run a callback
        // that is added to the priority currently being run. At 1 this was
        // registered, listed by has_action(), and never called — a flagged shell
        // that loads WordPress answered 200 and ran. See FileBlockTest.
        add_action('plugins_loaded', [$this, 'enforce'], 2);

        add_action('forge12_security/scanner/scan_completed', [$this, 'sync']);
        add_action(self::CRON_HOOK, [$this, 'root_watch']);
        add_action('init', [$this, 'schedule']);
    }

    /**
     * Is blocking switched on?
     *
     * On by default: it only ever acts on a critical finding that is unknown to the installation.
     *
     * @return bool
     * @since  3.9.0
     */
    public function enabled(): bool
    {
        $settings = Forge12_Security::getInstance()->get_settings();

        return !array_key_exists('file_block_enabled', $settings) || !empty($settings['file_block_enabled']);
    }

    /**
     * Make sure the hourly watch is scheduled, or removed when blocking is off.
     *
     * @return void
     * @since  3.9.0
     */
    public function schedule(): void
    {
        $next = wp_next_scheduled(self::CRON_HOOK);

        if (!$this->enabled()) {
            if ($next) {
                wp_unschedule_event($next, self::CRON_HOOK);
            }

            return;
        }

        if (!$next) {
            // Offset from the full hour so that many installations do not all look at once.
            wp_schedule_event(time() + 600 + wp_rand(0, 900), 'hourly', self::CRON_HOOK);
        }
    }

    // ---------------------------------------------------------------- the list

    /**
     * The blocked files.
     *
     * @return array<string, array{since: int, reason: string, source: string, hash: string}>
     * @since  3.9.0
     */
    public function blocks(): array
    {
        if (null === $this->blocks) {
            $stored       = get_option(self::OPTION_BLOCKS, []);
            $this->blocks = is_array($stored) ? $stored : [];
        }

        return $this->blocks;
    }

    /**
     * What the block list says about one file right now.
     *
     * For a report that has to say what was done about a finding when the
     * same scan did not block the file itself, because it was listed before.
     * The check compares paths, not contents, so a file changed after it was
     * listed is still refused; the entry then holds the hash of the old
     * content, and that is worth saying.
     *
     * @param string $relative ABSPATH-relative path.
     * @param array  $settings The plugin settings.
     * @return string '' not listed, 'blocked' listed and refused, 'changed'
     *                listed for older content and refused, 'off' listed but
     *                blocking is switched off.
     * @since  3.11.7
     */
    public static function state_of(string $relative, array $settings): string
    {
        $relative = self::normalise($relative);
        $stored   = get_option(self::OPTION_BLOCKS, []);

        if ('' === $relative || !is_array($stored) || !isset($stored[$relative]) || !is_array($stored[$relative])) {
            return '';
        }

        if (array_key_exists('file_block_enabled', $settings) && empty($settings['file_block_enabled'])) {
            return 'off';
        }

        $hash     = (string) ($stored[$relative]['hash'] ?? '');
        $absolute = PathMap::to_absolute($relative);
        $current  = is_file($absolute) ? (string) md5_file($absolute) : '';

        return '' !== $hash && '' !== $current && $hash !== $current ? 'changed' : 'blocked';
    }

    /**
     * @return array<string, string>
     * @since  3.9.0
     */
    private function allowed(): array
    {
        $stored = get_option(self::OPTION_ALLOWED, []);

        return is_array($stored) ? $stored : [];
    }

    /**
     * Put a file on the list.
     *
     * @param string $relative ABSPATH-relative path.
     * @param string $reason   Why, as a short sentence.
     * @param string $source   'scan' or 'watch'.
     * @return bool True when the file was added now; false when it was there, allowed, or not eligible.
     * @since  3.9.0
     */
    public function block(string $relative, string $reason, string $source = 'scan'): bool
    {
        $relative = self::normalise($relative);
        $absolute = PathMap::to_absolute($relative);

        if ('' === $relative || !is_file($absolute) || $this->never_block($relative)) {
            return false;
        }

        $hash   = (string) md5_file($absolute);
        $blocks = $this->blocks();

        if (isset($blocks[$relative])) {
            return false;
        }

        $allowed = $this->allowed();

        if (isset($allowed[$relative]) && $allowed[$relative] === $hash) {
            return false;
        }

        $blocks[$relative] = [
            'since'  => time(),
            'reason' => $reason,
            'source' => $source,
            'hash'   => $hash,
        ];

        $this->store($blocks);

        /**
         * Fires when a file was put on the block list.
         *
         * Pro acts on it when automatic quarantine of foreign code is switched on.
         *
         * @since 3.9.0
         *
         * @param string $relative ABSPATH-relative path.
         * @param array  $entry    since, reason, source, hash.
         */
        do_action('forge12_security/file_blocks/added', $relative, $blocks[$relative]);

        do_action(
            'forge12_security/log',
            'file_blocked',
            sprintf(
                /* translators: 1: file path, 2: reason */
                __('A file was put on the block list: %1$s (%2$s). Requests that execute it are refused until you lift the block.', 'forge12-security'),
                $relative,
                $reason
            ),
            // The block is the plugin's answer to a finding that has its own
            // severity; counting it as critical again made one suspicion two.
            ReportLevel::severity('high', 'critical'),
            [
                'file'   => $relative,
                'reason' => $reason,
                'source' => $source,
                LogText::KEY => LogText::of('A file was put on the block list: %1$s (%2$s). Requests that execute it are refused until you lift the block.', [$relative, $reason]),
            ]
        );

        return true;
    }

    /**
     * Lift a block, and remember the file's current content as allowed.
     *
     * @param string $relative ABSPATH-relative path.
     * @return bool True when there was a block to lift.
     * @since  3.9.0
     */
    public function unblock(string $relative): bool
    {
        $relative = self::normalise($relative);
        $blocks   = $this->blocks();

        if (!isset($blocks[$relative])) {
            return false;
        }

        $absolute = PathMap::to_absolute($relative);
        $allowed  = $this->allowed();

        if (is_file($absolute)) {
            $allowed[$relative] = (string) md5_file($absolute);
            update_option(self::OPTION_ALLOWED, $allowed, false);
        }

        unset($blocks[$relative]);
        $this->store($blocks);

        do_action(
            'forge12_security/log',
            'file_unblocked',
            sprintf(
                /* translators: %s: file path */
                __('The block on %s was lifted by an administrator.', 'forge12-security'),
                $relative
            ),
            'warning',
            [
                'file' => $relative,
                LogText::KEY => LogText::of('The block on %s was lifted by an administrator.', [$relative]),
            ]
        );

        return true;
    }

    /**
     * @param array<string, array> $blocks The whole list.
     * @return void
     * @since  3.9.0
     */
    private function store(array $blocks): void
    {
        $this->blocks = $blocks;
        update_option(self::OPTION_BLOCKS, $blocks, true);

        /**
         * Fires after the block list changed.
         *
         * @since 3.9.0
         *
         * @param array<string, array> $blocks Relative path => entry (since, reason, source, hash).
         */
        do_action(self::ACTION_CHANGED, $blocks);
    }

    private static function normalise(string $relative): string
    {
        return ltrim(str_replace('\\', '/', $relative), '/');
    }

    /**
     * A finding's category in the form BLOCK_ALWAYS_CATEGORIES is written in.
     *
     * @param string $category The stored matched_category.
     * @return string Lower case, letters and digits only.
     * @since  3.11.5
     */
    private static function category_key(string $category): string
    {
        return (string) preg_replace('/[^a-z0-9]/', '', strtolower($category));
    }

    private function never_block(string $relative): bool
    {
        return in_array($relative, self::NEVER_BLOCK, true);
    }

    // ------------------------------------------------------------ enforcement

    /**
     * Refuse the request when the script handling it is on the list.
     *
     * @return void
     * @since  3.9.0
     */
    public function enforce(): void
    {
        if (!$this->enabled() || empty($this->blocks())) {
            return;
        }

        // Read without a text sanitiser, which renamed the file it was asked
        // about; see RequestInput::script_filename(). This runs at
        // plugins_loaded, before WordPress slashes $_SERVER, and the helper
        // knows that.
        $script = RequestInput::script_filename();

        if ('' === $script) {
            return;
        }

        $script = wp_normalize_path($script);

        $blocks   = $this->blocks();
        $relative = '';

        // The name as the server gave it, and the file it resolves to: a
        // detour through ".." names the same file under a key the list does
        // not hold.
        $real = realpath($script);

        foreach (array_unique([$script, false !== $real ? wp_normalize_path($real) : '']) as $candidate) {
            if ('' === $candidate) {
                continue;
            }

            $candidate = PathMap::to_relative($candidate);

            if (!PathMap::is_absolute($candidate) && isset($blocks[$candidate])) {
                $relative = $candidate;
                break;
            }
        }

        if ('' === $relative) {
            return;
        }

        $entry = $blocks[$relative];
        $this->log_request($relative, $entry);

        $is_admin = function_exists('current_user_can') && current_user_can('manage_options');

        BlockPage::render(
            403,
            __('Blocked by Forge12 Security', 'forge12-security'),
            __('This file was found to be code that does not belong on this website, and requests to it are refused.', 'forge12-security'),
            (string) ($entry['reason'] ?? ''),
            $is_admin ? [
                'text'  => __('You are signed in as an administrator. If this file is yours, lift the block here:', 'forge12-security'),
                'code'  => $relative,
                'url'   => admin_url('admin.php?page=f12-security#/firewall'),
                'label' => __('Open the block list', 'forge12-security'),
            ] : []
        );
    }

    /**
     * One log line per file and quarter hour, not per request: a shell is hit by bots all day.
     *
     * @param string $relative The blocked file.
     * @param array  $entry    Its list entry.
     * @return void
     * @since  3.9.0
     */
    private function log_request(string $relative, array $entry): void
    {
        $key = 'f12sec_fb_' . md5($relative);

        if (get_transient($key)) {
            return;
        }

        set_transient($key, 1, 15 * MINUTE_IN_SECONDS);

        do_action(
            'forge12_security/log',
            'file_block_hit',
            sprintf(
                /* translators: %s: file path */
                __('A request to the blocked file %s was refused.', 'forge12-security'),
                $relative
            ),
            'warning',
            [
                'file'   => $relative,
                'reason' => (string) ($entry['reason'] ?? ''),
                LogText::KEY => LogText::of('A request to the blocked file %s was refused.', [$relative]),
            ]
        );
    }

    // ----------------------------------------------------------------- sync

    /**
     * Bring the list in line with what the scan found.
     *
     * Adds a critical, unknown file; drops an entry whose file is gone, whose
     * finding the operator ignored, or, when the plugin set it, whose finding
     * no longer exists.
     *
     * @return void
     * @since  3.9.0
     */
    public function sync(): void
    {
        if (!$this->enabled()) {
            return;
        }

        $app       = Forge12_Security::getInstance();
        $model     = new Model_FileChecksum($app);
        $inventory = $this->inventory();
        $seen      = [];

        $this->release_expected($model);

        foreach (['suspicious', 'added'] as $status) {
            for ($offset = 0; $offset < 4000; $offset += 200) {
                $rows = $model->get_by_status($status, 200, $offset);

                foreach ($rows as $row) {
                    $relative = self::normalise((string) $row->get_property_value('file_path'));
                    $kind     = (string) $row->get_property_value('matched_kind');
                    $severity = (string) $row->get_property_value('matched_severity');
                    $category = (string) $row->get_property_value('matched_category');

                    if (!$this->is_candidate($relative, $status, $kind, $inventory, $severity, $category)) {
                        continue;
                    }

                    $seen[$relative] = true;
                    $this->block($relative, $this->reason_for($status, $kind), 'scan');
                }

                if (count($rows) < 200) {
                    break;
                }
            }
        }

        // Entries that no longer have a finding behind them.
        $blocks          = $this->blocks();
        $changed         = false;
        $after_full_scan = $this->after_completed_full_scan();

        foreach ($blocks as $relative => $entry) {
            if (!is_file(PathMap::to_absolute($relative))) {
                unset($blocks[$relative]);
                $changed = true;
                continue;
            }

            if (isset($seen[$relative])) {
                continue;
            }

            $row = $model->get_by_path($relative);

            // Ignoring the finding is the operator saying the file is theirs.
            if ($row && 'ignored' === (string) $row->get_property_value('status')) {
                unset($blocks[$relative]);
                $changed = true;
                continue;
            }

            // A block the plugin set for a finding goes when the finding has:
            // a later scan excluded the path, found the file to be the
            // original, or no longer matched it. Only blocks a scan or the
            // hourly look set, and only right after a full scan that ran to
            // the end (see after_completed_full_scan()).
            $status = $row ? (string) $row->get_property_value('status') : '';

            if ($after_full_scan
                && in_array((string) ($entry['source'] ?? 'scan'), self::AUTOMATIC_SOURCES, true)
                && !in_array($status, self::OPEN_FINDING_STATUSES, true)
            ) {
                unset($blocks[$relative]);
                $changed = true;
                $this->log_released($relative);
            }
        }

        if ($changed) {
            $this->store($blocks);
        }
    }

    /**
     * Is this sync the one that follows a full file scan run to the end?
     *
     * A full scan clears every finding when it starts and records them again
     * as it goes. While it runs, and after it failed or was cancelled, the
     * list is half-built, and a block judged against it would be lifted for a
     * file that is still flagged. The malware walk on its own schedule
     * announces scan_completed as well, but reads only its own part; it is
     * told apart by its completion time: run as a step of the full scan, the
     * walk finishes before the scan does, on its own it finishes after.
     *
     * @return bool
     * @since  3.11.5
     */
    private function after_completed_full_scan(): bool
    {
        $controller = Forge12_Security::getInstance()->get_controller(ControllerScanner::class);
        $integrity  = $controller ? $controller->get_extension('file_integrity') : null;

        if (!$integrity instanceof Extension_Scanner_FileIntegrity) {
            return false;
        }

        $full       = $integrity->get_scan_status();
        $full_at    = (string) ($full['completed_at'] ?? '');
        $started_at = (string) ($full['started_at'] ?? '');

        if ('completed' !== (string) ($full['status'] ?? '') || '' === $full_at || '' === $started_at) {
            return false;
        }

        // A scan that skipped its malware step, or could not run it, did not
        // look again at what the walk had flagged.
        if ('completed' !== (string) ($full['steps']['malware_scan']['status'] ?? '')) {
            return false;
        }

        $walk    = get_option('f12sec_malware_scan_state', []);
        $walk_at = is_array($walk) ? (string) ($walk['completed_at'] ?? '') : '';

        // A walk that never finished, or finished before this scan began,
        // is not this scan's walk. All three are UTC in MySQL format, so they
        // compare as strings.
        return '' !== $walk_at
            && strcmp($walk_at, $started_at) >= 0
            && strcmp($full_at, $walk_at) >= 0;
    }

    /**
     * Record that a block went with its finding.
     *
     * @param string $relative The file.
     * @return void
     * @since  3.11.5
     */
    private function log_released(string $relative): void
    {
        do_action(
            'forge12_security/log',
            'file_unblocked',
            sprintf(
                /* translators: %s: file path */
                __('The block on %s was lifted: the scan no longer reports the file.', 'forge12-security'),
                $relative
            ),
            'info',
            [
                'file'   => $relative,
                'source' => 'scan',
                LogText::KEY => LogText::of('The block on %s was lifted: the scan no longer reports the file.', [$relative]),
            ]
        );
    }

    /**
     * Take back what an earlier version listed for being in a place it should not have judged.
     *
     * Before 3.9.3 the hourly look reported this plugin's own WAF loader as
     * code in a data directory and blocked it. The walks no longer do, but the
     * entry and the finding they left stay until somebody removes them, and a
     * blocked loader is a firewall that does not load. Only entries judged by
     * location are looked at: a file that matched a malware rule stays listed
     * wherever it lies.
     *
     * @param Model_FileChecksum $model The findings store.
     * @return void
     * @since  3.9.3
     */
    private function release_expected(Model_FileChecksum $model): void
    {
        $blocks     = $this->blocks();
        $exclusions = Extension_Scanner_FileIntegrity::data_dir_exclusions();
        $changed    = false;

        foreach ($blocks as $relative => $entry) {
            $row = $model->get_by_path($relative);

            if (!$row || 'data_dir_exec' !== (string) $row->get_property_value('matched_kind')) {
                continue;
            }

            // Never take back a name only malware uses, whatever the place says.
            if ('' !== KnownBadFiles::rule_for($relative)) {
                continue;
            }

            $absolute = wp_normalize_path(PathMap::to_absolute($relative));

            if (!is_file($absolute) || !Extension_Scanner_FileIntegrity::is_expected_in_data_dir($absolute, $exclusions)) {
                continue;
            }

            unset($blocks[$relative]);
            $model->delete_by_path($relative);
            $changed = true;
        }

        if ($changed) {
            $this->store($blocks);
        }
    }

    /**
     * Is this finding one that should be blocked?
     *
     * @param string                          $relative  The file.
     * @param string                          $status    Finding status.
     * @param string                          $kind      How it was judged.
     * @param Extension_Scanner_Inventory|null $inventory What this installation is known to contain.
     * @param string                          $severity  The finding's matched_severity; '' when none was recorded.
     * @param string                          $category  The finding's matched_category; '' when none was recorded.
     * @return bool
     * @since  3.9.0
     */
    private function is_candidate(string $relative, string $status, string $kind, ?Extension_Scanner_Inventory $inventory, string $severity = '', string $category = ''): bool
    {
        if ('' === $relative || $this->never_block($relative)) {
            return false;
        }

        if (!in_array(strtolower((string) pathinfo($relative, PATHINFO_EXTENSION)), self::EXECUTABLE_EXTENSIONS, true)) {
            return false;
        }

        // A name only malware uses is listed wherever it sits.
        if ('' !== KnownBadFiles::rule_for($relative)) {
            return true;
        }

        // Only high and critical findings are refused; a lower one is reported
        // and left to the operator, because a rule that reaches too far would
        // otherwise take a working file offline (F12S-112). Not so for a rule
        // that describes a shell, a miner or hidden code: that is the dropped
        // file whatever severity its author gave the rule.
        if (in_array(strtolower(trim($severity)), self::REPORT_ONLY_SEVERITIES, true)
            && !in_array(self::category_key($category), self::BLOCK_ALWAYS_CATEGORIES, true)) {
            return false;
        }

        if ('data_dir_exec' === $kind) {
            // The same question the walk asked, so a finding recorded before
            // it knew the answer does not put the file back on the list.
            return !Extension_Scanner_FileIntegrity::is_expected_in_data_dir(PathMap::to_absolute($relative));
        }

        if ('unpublished' === $kind) {
            // A hosting provider's file name, content not verified: reported as
            // medium, never listed (F12S-31). A rule match on its content is
            // recorded as 'suspicious' by the malware scan and judged below.
            if ('added' === $status && Extension_Scanner_Malware::provider_name_left_to_walk($relative)) {
                return false;
            }

            // Packages under wp-content bring files their author never listed; only core territory and the root count.
            return false === strpos($relative, 'wp-content/');
        }

        // A file that matched a rule: blocked only when this installation never contained it.
        return 'suspicious' === $status && $inventory && $inventory->is_ready() && !$inventory->knows($relative);
    }

    private function reason_for(string $status, string $kind): string
    {
        if ('data_dir_exec' === $kind) {
            return __('executable code in a directory that should only hold data', 'forge12-security');
        }

        if ('unpublished' === $kind) {
            return __('a script WordPress never shipped, in its own directories', 'forge12-security');
        }

        return __('matched a malware rule and is not part of this installation', 'forge12-security');
    }

    /**
     * Have the malware scan judge one file now.
     *
     * @param string $absolute The file on disk.
     * @return bool|null See Extension_Scanner_Malware::inspect_file(); null without the scanner.
     * @since  3.11.5
     */
    private function inspect(string $absolute): ?bool
    {
        $controller = Forge12_Security::getInstance()->get_controller(ControllerScanner::class);
        $malware    = $controller ? $controller->get_extension('malware') : null;

        return $malware instanceof Extension_Scanner_Malware ? $malware->inspect_file($absolute) : null;
    }

    private function inventory(): ?Extension_Scanner_Inventory
    {
        $controller = Forge12_Security::getInstance()->get_controller(ControllerScanner::class);
        $inventory  = $controller ? $controller->get_extension('inventory') : null;

        return $inventory instanceof Extension_Scanner_Inventory ? $inventory : null;
    }

    // ------------------------------------------------------------ hourly watch

    /**
     * Look at the places a dropped file lands first, between two full scans.
     *
     * The installation root (every file in it is either on WordPress's list or
     * foreign) and the uploads folder (a PHP file there is foreign by location).
     * It is cheap on purpose: one directory listing, and a bounded walk that
     * stops at a file count and a time limit rather than risk a slow request.
     * What it finds is recorded as a finding like a full scan would, put on the
     * block list, and logged as critical so the alert mail goes out.
     *
     * @return void
     * @since  3.9.0
     */
    public function root_watch(): void
    {
        if (!$this->enabled()) {
            return;
        }

        $found = [];

        $this->release_expected(new Model_FileChecksum(Forge12_Security::getInstance()));

        foreach ($this->root_candidates() as $relative) {
            $found[$relative] = 'unpublished';
        }

        foreach ($this->uploads_candidates() as $relative) {
            $found[$relative] = 'data_dir_exec';
        }

        if (!$found) {
            return;
        }

        $model       = new Model_FileChecksum(Forge12_Security::getInstance());
        $inspections = 0;

        foreach ($found as $relative => $kind) {
            $absolute = PathMap::to_absolute($relative);

            if (ScanExclusions::matches($relative) || !is_file($absolute)) {
                continue;
            }

            $hash    = (string) md5_file($absolute);
            $allowed = $this->allowed();

            if (isset($allowed[$relative]) && $allowed[$relative] === $hash) {
                continue;
            }

            $blocks = $this->blocks();

            if (isset($blocks[$relative])) {
                continue;
            }

            $existing = $model->get_by_path($relative);

            // A finding the operator already looked at stays theirs to decide.
            if ($existing && in_array((string) $existing->get_property_value('status'), ['ignored'], true)) {
                continue;
            }

            $bad_name = 'unpublished' === $kind ? KnownBadFiles::rule_for($relative) : '';

            // A hosting provider's file name with a hash nobody has checked:
            // reported as medium, not listed, no critical alarm (F12S-31).
            // Not when a scan already matched its content against a rule. The
            // content is judged here and now rather than left to the next
            // walk, which may be a day away or the file replaced since.
            if ('unpublished' === $kind
                && '' === $bad_name
                && !($existing && 'suspicious' === (string) $existing->get_property_value('status'))
                && $inspections < self::MAX_PROVIDER_INSPECTIONS
                && Extension_Scanner_Malware::provider_name_left_to_walk($relative, $absolute)
            ) {
                $inspections++;
                $verdict = $this->inspect($absolute);

                // A content finding: recorded and logged by the malware scan
                // exactly as the walk does it; listed like any rule match.
                if (true === $verdict) {
                    $this->block($relative, __('matched a malware rule and is not part of this installation', 'forge12-security'), 'watch');

                    continue;
                }

                if (false === $verdict) {
                    // Logged once, when first seen: it is never listed, so the
                    // check that skips a listed file would not stop a repeat.
                    if (!$existing) {
                        $this->report_provider_name($model, $relative, $absolute, $hash);
                    }

                    continue;
                }

                // Not read after all: judged like any other script in the root.
            }

            if (!$existing) {
                $model->upsert_by_path($relative, [
                    'expected_hash'    => '',
                    'current_hash'     => $hash,
                    'status'           => 'added',
                    'file_size'        => (int) filesize($absolute),
                    'last_scanned'     => current_time('mysql', true),
                    'matched_rule'     => '' !== $bad_name
                        ? $bad_name
                        : ('data_dir_exec' === $kind
                            ? __('Executable code in a directory that should only hold data', 'forge12-security')
                            : __('Executable file not part of WordPress core', 'forge12-security')),
                    'matched_category' => '' !== $bad_name ? 'Malware' : ('data_dir_exec' === $kind ? 'Location' : 'Integrity'),
                    'matched_kind'     => $kind,
                    // The severity it is logged and listed with.
                    'matched_severity' => '' !== $bad_name ? 'critical' : ReportLevel::severity('high', 'critical'),
                ]);
            }

            if ('' !== $bad_name) {
                do_action(
                    'forge12_security/log',
                    'malware_detected',
                    /* translators: 1: malware signature name, 2: file path */
                    sprintf(__('Malware signature "%1$s" detected in: %2$s', 'forge12-security'), $bad_name, $relative),
                    'critical',
                    [
                        'file'     => $relative,
                        'rule'     => $bad_name,
                        'category' => 'Malware',
                        'severity' => 'critical',
                        'source'   => 'root_watch',
                    ]
                );

                $this->block($relative, __('matched a malware rule and is not part of this installation', 'forge12-security'), 'watch');

                continue;
            }

            do_action(
                'forge12_security/log',
                'data_dir_exec' === $kind ? 'executable_in_data_dir' : 'unpublished_core_file',
                sprintf(
                    /* translators: %s: path of the file */
                    __('The hourly check found an executable file that does not belong here: %s', 'forge12-security'),
                    $relative
                ),
                ReportLevel::severity('high', 'critical'),
                [
                    'file'   => $relative,
                    'source' => 'root_watch',
                    LogText::KEY => LogText::of('The hourly check found an executable file that does not belong here: %s', [$relative]),
                ]
            );

            $this->block($relative, $this->reason_for('added', $kind), 'watch');
        }
    }

    /**
     * Record and log a hosting provider's file name whose content nobody has verified.
     *
     * Medium, and never put on the list: only the name and the place speak
     * against the file, and blocking it would switch off something the hosting
     * may rely on. Ends once the provider's real hash is on
     * KnownArtifacts::HOSTING_FILE_HASHES (F12S-31).
     *
     * @param Model_FileChecksum $model    The findings store.
     * @param string             $relative The file, relative to the installation root.
     * @param string             $absolute The same file on disk.
     * @param string             $hash     Its MD5, as the findings store keeps it.
     * @return void
     * @since  3.11.5
     */
    private function report_provider_name(Model_FileChecksum $model, string $relative, string $absolute, string $hash): void
    {
        $model->upsert_by_path($relative, [
            'expected_hash'    => '',
            'current_hash'     => $hash,
            'status'           => 'added',
            'file_size'        => (int) filesize($absolute),
            'last_scanned'     => current_time('mysql', true),
            'matched_rule'     => __('File name a hosting provider uses; its content has not been verified', 'forge12-security'),
            'matched_category' => 'Integrity',
            'matched_kind'     => 'unpublished',
            'matched_severity' => 'medium',
        ]);

        do_action(
            'forge12_security/log',
            'unpublished_core_file',
            sprintf(
                /* translators: %s: path of the file */
                __('The hourly check found an executable file that does not belong here: %s', 'forge12-security'),
                $relative
            ),
            'medium',
            [
                'file'   => $relative,
                'source' => 'root_watch',
                LogText::KEY => LogText::of('The hourly check found an executable file that does not belong here: %s', [$relative]),
            ]
        );
    }

    /**
     * PHP files in the installation root that WordPress did not ship.
     *
     * @return string[] Relative paths.
     * @since  3.9.0
     */
    private function root_candidates(): array
    {
        $known = $this->core_root_files();
        $out   = [];
        $dir   = @opendir(PathMap::abspath());

        if (!$dir) {
            return [];
        }

        while (false !== ($entry = readdir($dir))) {
            if ('.' === $entry || '..' === $entry || is_dir(PathMap::abspath() . $entry)) {
                continue;
            }

            if (!in_array(strtolower((string) pathinfo($entry, PATHINFO_EXTENSION)), self::EXECUTABLE_EXTENSIONS, true)) {
                continue;
            }

            if (in_array(strtolower($entry), $known, true)) {
                continue;
            }

            // A provider's script: never offered for the block list, which would
            // switch off something the hosting itself relies on.
            if (ReportLevel::skips_known_artifacts() && KnownArtifacts::is_hosting_root_file($entry)) {
                continue;
            }

            $out[] = $entry;
        }

        closedir($dir);

        return $out;
    }

    /**
     * The files WordPress puts in the root, lower-cased.
     *
     * The published list when it is cached, plus the fixed set that has been
     * stable for a decade, so a failed download does not turn every core file
     * into a finding.
     *
     * @return string[]
     * @since  3.9.0
     */
    private function core_root_files(): array
    {
        $files = [
            'index.php', 'wp-activate.php', 'wp-blog-header.php', 'wp-comments-post.php', 'wp-config-sample.php',
            'wp-config.php', 'wp-cron.php', 'wp-links-opml.php', 'wp-load.php', 'wp-login.php', 'wp-mail.php',
            'wp-settings.php', 'wp-signup.php', 'wp-trackback.php', 'xmlrpc.php',
        ];

        $manifest = get_transient('f12sec_core_checksums');

        if (is_array($manifest)) {
            foreach (array_keys($manifest) as $path) {
                if (false === strpos((string) $path, '/')) {
                    $files[] = (string) $path;
                }
            }
        }

        /**
         * Filter the files in the installation root that are not reported.
         *
         * Hosting providers put a management script there; add its name rather than switching the check off.
         *
         * @since 3.9.0
         *
         * @param string[] $files File names.
         */
        $files = (array) apply_filters('forge12_security/scanner/root_files_allowed', $files);

        return array_map('strtolower', array_map('strval', $files));
    }

    /**
     * Executable files below the uploads folder, within a file and time budget.
     *
     * @return string[] Relative paths.
     * @since  3.9.0
     */
    private function uploads_candidates(): array
    {
        $uploads = wp_upload_dir(null, false);

        if (!empty($uploads['error']) || empty($uploads['basedir']) || !is_dir($uploads['basedir'])) {
            return [];
        }

        $out        = [];
        $seen       = 0;
        $started    = microtime(true);
        $exclusions = Extension_Scanner_FileIntegrity::data_dir_exclusions();

        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($uploads['basedir'], \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::LEAVES_ONLY,
                \RecursiveIteratorIterator::CATCH_GET_CHILD
            );
        } catch (\Exception $e) {
            return [];
        }

        foreach ($iterator as $item) {
            if (++$seen > self::WATCH_FILE_LIMIT || (microtime(true) - $started) > self::WATCH_TIME_LIMIT) {
                break;
            }

            if (!$item->isFile()) {
                continue;
            }

            if (!in_array(strtolower($item->getExtension()), self::EXECUTABLE_EXTENSIONS, true)) {
                continue;
            }

            $relative = Extension_Scanner_Inventory::relative($item->getPathname());

            // The empty index.php every folder carries tells nothing.
            if ('index.php' === strtolower($item->getFilename()) && $item->getSize() < 100) {
                continue;
            }

            // What the full scan already treats as expected: this plugin's own
            // working directory (its WAF loader lives there), empty stubs, 404 stubs.
            if (Extension_Scanner_FileIntegrity::is_expected_in_data_dir(wp_normalize_path($item->getPathname()), $exclusions)) {
                continue;
            }

            $out[] = $relative;
        }

        return $out;
    }
}

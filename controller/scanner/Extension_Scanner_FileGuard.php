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
use Forge12\Security\Core\PathMap;
use Forge12\Security\Core\RequestInput;
use Forge12\Security\Core\ScanExclusions;
use Forge12\Security\Forge12_Security;

/**
 * Notices a dropped PHP file the moment someone calls it.
 *
 * A scheduled scan finds a backdoor on its next run. Between the drop and that
 * run the attacker has the site to themselves, and on a daily schedule that
 * window is up to a day wide. This closes it from the other side: instead of
 * looking for the file, it watches for the request.
 *
 * The check is deliberately cheap — a couple of string comparisons and at most
 * one indexed lookup — because it runs on requests that reach PHP directly. It
 * asks two questions about the script that is executing: is this a normal way
 * into WordPress, and does this installation know it contains this file.
 *
 * That second question used to be asked of the file's modification time,
 * against a stored moment. It is now asked of the inventory, because both
 * halves of the old answer were the attacker's to write: `touch -r` copies a
 * timestamp from any neighbouring file, and the stored moment was pushed to
 * *now* by every update, activation and theme switch — which quietly adopted
 * anything dropped before it. The timestamp survives only as the fallback for
 * an installation that has not yet been inventoried.
 *
 * The default is to report, not to block. Plugins do legitimately expose their
 * own PHP endpoints, and silently returning 403 on one of them would be a
 * self-inflicted outage. Blocking is available for people who know their
 * installation does not do that.
 *
 * A second check covers the case the first cannot see at all. Must-use plugins
 * and drop-ins are never the script handling a request — WordPress includes
 * them — so inspect_request() was blind to exactly the place where putting a
 * file is the same as running it. The backdoor this was built from sat in
 * wp-content/mu-plugins for six days while this class ran on every request and
 * had nothing to say. inspect_always_loaded() compares that set against the
 * inventory instead, and reports rather than blocks, because those files have
 * already run by the time any hook fires.
 *
 * **How far this reaches, and where it stops.** These hooks are on
 * plugins_loaded, so by themselves they only see requests that boot WordPress.
 * That covers most dropped shells, which want the database — user creation,
 * option writes — and therefore load WordPress themselves. It does not cover a
 * shell that brings its own code and needs nothing: measured, a standalone file
 * answered 200 with its own output and left no log entry, while the same file
 * with a wp-load.php require was reported.
 *
 * Since 3.5.8 that half is covered by the Extended Protection loader, which PHP
 * runs through auto_prepend_file ahead of everything. It carries the two
 * verdicts that need no database — a file executing out of uploads, and one in
 * wp-includes called directly — and queues what it finds to a file that
 * {@see self::drain_loader_queue()} folds into the security log on the next
 * request that does boot WordPress.
 *
 * **The rest of assess() cannot move there.** Its other verdicts ask the file
 * inventory whether a path was ever part of this installation, and the loader
 * has no database. A standalone shell dropped into a plugin directory is
 * therefore still outside what this can see. So is everything, on a host that
 * does not allow auto_prepend_file — which is why the readme and the settings
 * screen say the reach depends on Extended Protection rather than implying it
 * is unconditional.
 *
 * @since 3.3.0
 */
class Extension_Scanner_FileGuard extends BaseControllerComponent
{
    /**
     * Option holding the moment the installation was last known to be sane.
     *
     * @since 3.3.0
     */
    public const OPTION_BASELINE = 'f12_security_file_guard_baseline';

    /**
     * Fingerprint of the files that load on every request, as last examined.
     *
     * Autoloaded on purpose. It is read on every request and compared against
     * what is on disk, and the whole point of the comparison is that it costs
     * nothing when the answer is "unchanged".
     *
     * @since 3.3.22
     */
    public const OPTION_ALWAYS_LOADED = 'f12_security_always_loaded';

    /**
     * Core files that could not be checked, and when that was last said.
     *
     * Path => Unix timestamp (UTC). Not autoloaded: it is only read on the
     * rare request where a core file is new to the inventory and the checksum
     * manifest cannot be loaded.
     *
     * @since 3.11.5
     */
    public const OPTION_UNVERIFIABLE = 'f12_security_file_guard_unverifiable';

    /**
     * How long a note about an unverifiable file stands before it is repeated.
     *
     * index.php is requested on nearly every page view. A note per request
     * would be the flood that once put 1,663 critical entries into one log.
     *
     * @since 3.11.5
     */
    private const UNVERIFIABLE_NOTE_INTERVAL = 86400;

    /**
     * At most this many paths are remembered for the note above.
     *
     * @since 3.11.5
     */
    private const UNVERIFIABLE_NOTE_MAX = 100;

    /**
     * Entry points WordPress itself is expected to be reached through.
     *
     * @since 3.3.0
     */
    private const CORE_ENTRY_POINTS = [
        'index.php',
        'wp-login.php',
        'wp-cron.php',
        'wp-comments-post.php',
        'wp-signup.php',
        'wp-activate.php',
        'wp-trackback.php',
        'wp-links-opml.php',
        'wp-mail.php',
        'xmlrpc.php',
    ];

    /**
     * Register the guard and the events that refresh its baseline.
     *
     * @return void
     * @since  3.3.0
     */
    public function on_init(): void
    {
        add_action('plugins_loaded', [$this, 'inspect_request'], 2);
        add_action('plugins_loaded', [$this, 'inspect_always_loaded'], 3);

        // What the loader saw while WordPress was not running. Late on purpose:
        // by then the log target exists and this request's own inspection is
        // done, so a queued alert never overtakes a live one.
        add_action('plugins_loaded', [$this, 'drain_loader_queue'], 20);

        // Installing or updating anything rewrites file timestamps wholesale.
        // Without refreshing the baseline afterwards, the next update would
        // make the guard shout about every file it touched.
        add_action('upgrader_process_complete', [$this, 'refresh_baseline'], 10, 0);
        add_action('activated_plugin', [$this, 'refresh_baseline'], 10, 0);
        add_action('switch_theme', [$this, 'refresh_baseline'], 10, 0);
        add_action('f12sec_file_integrity_scan', [$this, 'ensure_baseline'], 1);
    }

    /**
     * The timestamp before which files are considered part of the installation.
     *
     * @return int A Unix timestamp.
     * @since  3.3.0
     */
    public function baseline(): int
    {
        $baseline = (int) get_option(self::OPTION_BASELINE, 0);

        if ($baseline <= 0) {
            $baseline = time();
            update_option(self::OPTION_BASELINE, $baseline, false);
        }

        return $baseline;
    }

    /**
     * Set the baseline to now.
     *
     * @return void
     * @since  3.3.0
     */
    public function refresh_baseline(): void
    {
        update_option(self::OPTION_BASELINE, time(), false);
    }

    /**
     * Create the baseline on first use without moving an existing one.
     *
     * @return void
     * @since  3.3.0
     */
    public function ensure_baseline(): void
    {
        $this->baseline();
    }

    /**
     * Examine the script handling this request.
     *
     * @return void
     * @since  3.3.0
     */
    /**
     * Record what the extended-protection loader saw before WordPress existed.
     *
     * A dropped shell that contains no WordPress never reaches
     * {@see self::inspect_request()} — the guard hooks plugins_loaded, and
     * nothing hooks anything on a request that boots no WordPress. Since 3.5.8
     * the loader, which PHP runs through auto_prepend_file ahead of everything,
     * makes that judgement itself and writes it to a queue file, because it has
     * no database to write to. This drains the queue into the security log on
     * the next request that does boot.
     *
     * The alert is therefore recorded a little after the fact. That is the
     * whole trade: an entry that arrives late beats one that never arrives.
     *
     * @return void
     * @since  3.5.8
     */
    public function drain_loader_queue(): void
    {
        // data_dir_path(), not get_data_dir(): this runs on every request and
        // only wants to name the file. The creating variant would make the
        // folder as whoever happens to be running — root under WP-CLI on many
        // hosts — after which the web server cannot write inside it. That is
        // the failure that once left the quarantine silently unusable.
        $queue = Forge12_Security::getInstance()->data_dir_path('waf') . 'file-guard-queue.log';

        if (!is_file($queue) || !is_readable($queue)) {
            return;
        }

        // Read and remove in one go. A second request draining the same lines
        // would report the same shell twice.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_get_contents -- queue written by the standalone loader, which has no WP filesystem either.
        $raw = (string) @file_get_contents($queue);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- same file, same reason.
        @unlink($queue);

        if ('' === trim($raw)) {
            return;
        }

        foreach (array_slice(array_filter(array_map('trim', explode("\n", $raw))), -50) as $line) {
            $entry = json_decode($line, true);

            if (!is_array($entry) || empty($entry['file'])) {
                continue;
            }

            $relative = sanitize_text_field((string) $entry['file']);
            $reason   = sanitize_text_field((string) ($entry['reason'] ?? ''));

            // The loader judged this before WordPress existed and cannot read the
            // operator's list. What it merely noted is held to that list here; what
            // it blocked is always reported, because a block is something that happened.
            if (empty($entry['blocked']) && self::honours_exclusion($relative) && ScanExclusions::matches($relative)) {
                continue;
            }

            do_action(
                'forge12_security/log',
                'file_guard_alert',
                sprintf(
                    /* translators: 1: file path, 2: reason */
                    __('Unexpected PHP file executed: %1$s (%2$s)', 'forge12-security'),
                    $relative,
                    $reason
                ),
                'critical',
                [
                    'file'    => $relative,
                    'reason'  => $reason,
                    'blocked' => !empty($entry['blocked']),
                    // Says where it was seen, which matters: this one ran
                    // without WordPress, so nothing else could have noticed it.
                    'source'  => 'extended_protection_loader',
                ]
            );

            /** This action is documented in this class. */
            do_action('forge12_security/file_guard/alert', $relative, $reason);
        }
    }

    public function inspect_request(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['file_guard_enabled'])) {
            return;
        }

        $script = self::executing_script();

        if ('' === $script || !is_file($script)) {
            return;
        }

        // A path with a detour in it ("uploads/../plugins/x.php") would be
        // judged by the directory it names first rather than the one it ends
        // in. Only then is it resolved: resolving every path would also follow
        // symlinks, and a plugin linked in from elsewhere would then count as
        // outside the installation.
        if (preg_match('#(^|/)\.{1,2}(/|$)#', $script)) {
            $real = realpath($script);

            if (false === $real) {
                return;
            }

            $script = wp_normalize_path($real);
        }

        // Through PathMap, so that a content directory outside the WordPress
        // root still counts as part of the installation. Measured against
        // ABSPATH alone, a shell executing from an uploads directory that had
        // been moved out was "outside the installation" — and the one verdict
        // this guard exists to reach was never reached.
        $relative = PathMap::to_relative($script);

        if (PathMap::is_absolute($relative)) {
            return; // Outside the installation; not ours to judge.
        }
        $verdict = $this->assess($script, $relative);

        if (null === $verdict) {
            return;
        }

        $block = !empty($settings['file_guard_block']);

        do_action(
            'forge12_security/log',
            'file_guard_alert',
            sprintf(
                /* translators: 1: file path, 2: reason */
                __('Unexpected PHP file executed: %1$s (%2$s)', 'forge12-security'),
                $relative,
                $verdict
            ),
            'critical',
            [
                'file'    => $relative,
                'reason'  => $verdict,
                'blocked' => $block,
            ]
        );

        /**
         * Fires when a PHP file that should not be an entry point is executed.
         *
         * @since 3.3.0
         *
         * @param string $relative ABSPATH-relative path of the script.
         * @param string $verdict  Why it was considered unexpected.
         */
        do_action('forge12_security/file_guard/alert', $relative, $verdict);

        if (!$block) {
            return;
        }

        status_header(403);
        nocache_headers();
        wp_die(
            esc_html__('This file is not an allowed entry point.', 'forge12-security'),
            esc_html__('Forbidden', 'forge12-security'),
            ['response' => 403]
        );
    }

    /**
     * Notice a file that runs on every request without ever being requested.
     *
     * inspect_request() judges the script handling the request. A must-use
     * plugin is never that script — WordPress includes it — so the check that
     * exists to catch a dropped PHP file never had a turn on the one that
     * mattered. The backdoor this was written for sat in wp-content/mu-plugins
     * for six days while File Guard ran on every one of those requests.
     *
     * Must-use plugins and drop-ins are the two places where putting a file is
     * the same as running it: they load on every request, they cannot be
     * deactivated from any screen, and nothing lists them anywhere an operator
     * routinely looks.
     *
     * **This reports; it cannot prevent.** Drop-ins and must-use plugins are
     * loaded before plugins_loaded fires, so by the time this runs the code has
     * already executed. Refusing the request afterwards would stop nothing that
     * has not already happened, so this does not block even when blocking is
     * switched on. What it buys is the six days.
     *
     * The comparison is against a fingerprint of the file names and sizes,
     * stored in an autoloaded option, so an unchanged installation costs one
     * directory listing and no database query at all. A file replaced by
     * another of exactly the same name and size does not change the
     * fingerprint — that is a content change rather than an arrival, and the
     * integrity scan is what looks for those.
     *
     * @return void
     * @since  3.3.22
     */
    public function inspect_always_loaded(): void
    {
        $settings = Forge12_Security::getInstance()->get_settings();

        if (empty($settings['file_guard_enabled'])) {
            return;
        }

        $files = $this->always_loaded_files();
        $fingerprint = $this->fingerprint($files);

        if ((string) get_option(self::OPTION_ALWAYS_LOADED, '') === $fingerprint) {
            return;
        }

        // Written before the alerts rather than after them. These files load on
        // every request, so a failure between noticing and recording would
        // report the same arrival again on the next request, and the next, for
        // as long as the file sat there.
        update_option(self::OPTION_ALWAYS_LOADED, $fingerprint, true);

        $inventory = $this->inventory();

        // Without a list there is nothing to compare against, and every
        // must-use plugin on the installation would be reported as an intruder.
        // The fingerprint is still stored, so this settles rather than
        // repeating once a scan has run.
        if (!$inventory || !$inventory->is_ready()) {
            return;
        }

        foreach ($files as $relative => $absolute) {
            if ($inventory->knows($relative)) {
                continue;
            }

            do_action(
                'forge12_security/log',
                'always_loaded_appeared',
                sprintf(
                    /* translators: %s: file path */
                    __('A file that runs on every request appeared without being installed: %s. Must-use plugins and drop-ins cannot be switched off from any screen, and this one is not part of what this installation is known to contain.', 'forge12-security'),
                    $relative
                ),
                'critical',
                ['file' => $relative]
            );

            /**
             * Fires when a file that loads on every request is not accounted for.
             *
             * @since 3.3.22
             *
             * @param string $relative ABSPATH-relative path of the file.
             */
            do_action('forge12_security/file_guard/always_loaded', $relative);
        }
    }

    /**
     * The files this installation runs on every request without being asked.
     *
     * @return array<string, string> ABSPATH-relative path => absolute path.
     * @since  3.3.22
     */
    private function always_loaded_files(): array
    {
        $files = [];

        $mu_dir = PathMap::mu_plugins_dir();

        // Top-level .php only, because that is what WordPress itself loads from
        // this directory. A file one level down is inert unless something
        // includes it, which makes it the ordinary scanner's business.
        foreach ((array) glob($mu_dir . '/*.php') as $path) {
            if (is_string($path) && is_file($path)) {
                $files[Extension_Scanner_Inventory::relative($path)] = $path;
            }
        }

        foreach (array_keys(Extension_Scanner_Persistence::DROPINS) as $name) {
            $path = PathMap::content_dir() . '/' . $name;

            if (is_file($path)) {
                $files[Extension_Scanner_Inventory::relative($path)] = $path;
            }
        }

        unset($files['']);
        ksort($files);

        return $files;
    }

    /**
     * A cheap summary of that set, for telling "unchanged" from "look again".
     *
     * @param array<string, string> $files Relative path => absolute path.
     * @return string The fingerprint.
     * @since  3.3.22
     */
    private function fingerprint(array $files): string
    {
        $parts = [];

        foreach ($files as $relative => $absolute) {
            $parts[] = $relative . ':' . (int) @filesize($absolute);
        }

        return md5(implode('|', $parts));
    }

    /**
     * Decide whether the executing script is unexpected, and why.
     *
     * @param string $absolute_path Absolute path to the script.
     * @param string $relative      ABSPATH-relative path.
     * @return string|null A reason, or null when the script is unremarkable.
     * @since  3.3.0
     */
    public function assess(string $absolute_path, string $relative): ?string
    {
        // A path the operator excluded is not judged. Every other file check
        // reads that list; this one did not, so a legitimate connector outside
        // the usual directories was reported as critical on each of its
        // requests — 1,663 times on one installation — with no way to stop it.
        if (self::honours_exclusion($relative) && ScanExclusions::matches($relative)) {
            return null;
        }

        $is_new = $this->does_not_belong_here($absolute_path, $relative);

        // wp-admin serves dozens of legitimate scripts directly.
        if (0 === strpos($relative, 'wp-admin/')) {
            return $this->judge_new(
                $absolute_path,
                $relative,
                $is_new,
                __('a wp-admin file that is neither original nor part of the installation', 'forge12-security')
            );
        }

        if (in_array($relative, self::CORE_ENTRY_POINTS, true)) {
            return $this->judge_new(
                $absolute_path,
                $relative,
                $is_new,
                __('a modified core entry point', 'forge12-security')
            );
        }

        // wp-includes is a library directory. Nothing in it should ever be the
        // script handling a request.
        if (0 === strpos($relative, 'wp-includes/')) {
            return __('a file in wp-includes called directly', 'forge12-security');
        }

        // Uploads are data. A PHP file there executing is the classic shape of
        // a dropped shell, whatever its age.
        if (false !== strpos($relative, 'wp-content/uploads/')) {
            return __('a PHP file executing from the uploads directory', 'forge12-security');
        }

        // Plugins and themes may expose their own endpoints. Only complain when
        // the file appeared after the installation was last known to be sane
        // and is not something its author published.
        if (0 === strpos($relative, 'wp-content/plugins/') || 0 === strpos($relative, 'wp-content/themes/')) {
            return $this->judge_new(
                $absolute_path,
                $relative,
                $is_new,
                __('a PHP file that appeared after the last known-good point', 'forge12-security')
            );
        }

        // Anything else executing inside the installation is unusual by itself —
        // unless WordPress itself publishes that very file and it still matches.
        //
        // wp-load.php, wp-blog-header.php and the rest of the root are core, and
        // a host's monitor, a loopback or a cron runner may well request one
        // directly. The inventory only learns the root files after a core update
        // that went through WordPress' own updater, so on an installation that
        // was updated any other way every one of them is "new" and each request
        // was reported as critical. The checksum answers from the other side: a
        // modified copy does not match, and is reported exactly as before.
        return $this->judge_new(
            $absolute_path,
            $relative,
            $is_new,
            __('an unrecognised PHP file outside the usual directories', 'forge12-security')
        );
    }

    /**
     * The verdict for a file that may be new, asked of its published checksum.
     *
     * A known checksum decides: matching clears the file, not matching keeps
     * the reason. When the checksum source cannot be reached for a file
     * WordPress itself ships, there is no answer either way, and refusing the
     * request on that basis took a site's front page offline whenever
     * wordpress.org was out of reach. So the file goes through and the fact
     * that it could not be checked is written to the log instead.
     *
     * @param string $absolute_path Absolute path to the script.
     * @param string $relative      ABSPATH-relative path.
     * @param bool   $is_new        Whether the inventory accounts for the file.
     * @param string $reason        What to report when it is not the original.
     * @return string|null The reason, or null when there is nothing to report.
     * @since  3.11.5
     */
    private function judge_new(string $absolute_path, string $relative, bool $is_new, string $reason): ?string
    {
        if (!$is_new) {
            return null;
        }

        $origin = $this->published_origin($absolute_path);

        if (Extension_Scanner_FileIntegrity::ORIGIN_ORIGINAL === $origin) {
            return null;
        }

        if (Extension_Scanner_FileIntegrity::ORIGIN_UNVERIFIABLE === $origin) {
            $this->note_unverifiable($relative);

            return null;
        }

        return $reason;
    }

    /**
     * Say once that a core file could not be checked.
     *
     * Once per file and day, not once per request: index.php is behind nearly
     * every page view, and the outage that causes this tends to last.
     *
     * @param string $relative ABSPATH-relative path.
     * @return void
     * @since  3.11.5
     */
    private function note_unverifiable(string $relative): void
    {
        $noted = get_option(self::OPTION_UNVERIFIABLE, []);
        $noted = is_array($noted) ? $noted : [];
        $now   = time();

        if (isset($noted[$relative]) && ($now - (int) $noted[$relative]) < self::UNVERIFIABLE_NOTE_INTERVAL) {
            return;
        }

        // Written before the entry, like the always-loaded fingerprint: a
        // failure in between must not turn into an entry on every request.
        $noted[$relative] = $now;
        arsort($noted);
        $noted = array_slice($noted, 0, self::UNVERIFIABLE_NOTE_MAX, true);
        update_option(self::OPTION_UNVERIFIABLE, $noted, false);

        do_action(
            'forge12_security/log',
            'file_guard_unverifiable',
            sprintf(
                /* translators: %s: file path */
                __('File Guard could not check %s: the checksums published by WordPress.org could not be loaded. The file was not blocked; it is checked again once the checksums are available.', 'forge12-security'),
                $relative
            ),
            'warning',
            [
                'file'    => $relative,
                'reason'  => 'checksums_unavailable',
                'blocked' => false,
            ]
        );
    }

    /**
     * Whether the operator's excluded-paths list applies to a path at all.
     *
     * Not in uploads and not in wp-includes. Those are where a dropped shell
     * sits, and the list matches on a substring: one broad entry would silence
     * the guard in the one place it exists for. It is a check that runs on every
     * request, which is why it is stricter here than a scan is.
     *
     * @param string $relative ABSPATH-relative path.
     * @return bool
     * @since  3.11.4
     */
    private static function honours_exclusion(string $relative): bool
    {
        return 0 !== strpos($relative, 'wp-includes/') && false === strpos($relative, 'wp-content/uploads/');
    }

    /**
     * The file PHP is executing for this request, named as it is on disk.
     *
     * SCRIPT_FILENAME is set by the web server, not sent by the client, and it
     * is compared against the filesystem and against stored paths. Any change
     * to it makes that comparison miss, and the name of a dropped file is the
     * attacker's to choose. sanitize_text_field() deletes percent-encoded
     * octets, collapses whitespace and strips anything shaped like a tag, so
     * "a%41b.php" or "x  y.php" was looked up under a name that did not exist
     * and both this guard and the block list let it run. wp_unslash() in front
     * of it removed every backslash of a Windows path.
     *
     * So the value is read through RequestInput::script_filename(), which
     * only checks it and removes slashes only once WordPress has added them.
     * Separators are normalised here, which is what wp_normalize_path() does
     * to the stored paths as well.
     *
     * @return string Absolute path with forward slashes, or '' when unusable.
     * @since  3.11.5
     */
    public static function executing_script(): string
    {
        $script = RequestInput::script_filename();

        return '' === $script ? '' : wp_normalize_path($script);
    }

    /**
     * Is this file absent from what the installation knows it contains?
     *
     * The question used to be "is it newer than a stored moment", and both
     * halves of that were answerable by the attacker. A modification time is
     * writable — `touch -r wp-load.php shell.php` makes a dropped file as old
     * as WordPress — and the stored moment was pushed to *now* by every update,
     * activation and theme switch, so anything dropped beforehand stopped being
     * new as soon as anything else was installed.
     *
     * The inventory answers it from the other side: a file is new when nothing
     * ever recorded it as part of this installation. Nothing an attacker can
     * write to a file changes that answer.
     *
     * The timestamp remains as the fallback, and only as that. An installation
     * that has never completed a scan has no inventory, and treating every file
     * it owns as an intruder would be worse than the imperfect answer.
     *
     * @param string $absolute_path Absolute path to the script.
     * @param string $relative      ABSPATH-relative path.
     * @return bool True when nothing accounts for this file.
     * @since  3.3.22
     */
    private function does_not_belong_here(string $absolute_path, string $relative): bool
    {
        $inventory = $this->inventory();

        if ($inventory && $inventory->is_ready()) {
            return !$inventory->knows($relative);
        }

        return (int) @filemtime($absolute_path) > $this->baseline();
    }

    /**
     * The inventory component, if the scanner is loaded.
     *
     * @return Extension_Scanner_Inventory|null The component, or null.
     * @since  3.3.22
     */
    private function inventory(): ?Extension_Scanner_Inventory
    {
        $controller = Forge12_Security::getInstance()->get_controller(ControllerScanner::class);
        $inventory = $controller ? $controller->get_extension('inventory') : null;

        return $inventory instanceof Extension_Scanner_Inventory ? $inventory : null;
    }

    /**
     * Ask the integrity scanner where the file stands against its checksum.
     *
     * @param string $absolute_path Absolute path to the file.
     * @return string One of Extension_Scanner_FileIntegrity::ORIGIN_*.
     * @since  3.11.5
     */
    private function published_origin(string $absolute_path): string
    {
        $controller = Forge12_Security::getInstance()->get_controller(ControllerScanner::class);
        $integrity = $controller ? $controller->get_extension('file_integrity') : null;

        if ($integrity && method_exists($integrity, 'published_origin')) {
            return (string) $integrity->published_origin($absolute_path);
        }

        // Something else answers for file integrity and only knows yes or no.
        if ($integrity && method_exists($integrity, 'is_published_original')) {
            return $integrity->is_published_original($absolute_path)
                ? Extension_Scanner_FileIntegrity::ORIGIN_ORIGINAL
                : Extension_Scanner_FileIntegrity::ORIGIN_NOT_ORIGINAL;
        }

        return Extension_Scanner_FileIntegrity::ORIGIN_NOT_ORIGINAL;
    }
}

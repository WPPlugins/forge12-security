<?php
/**
 * @package Forge12Security
 * @since   3.3.25
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_FileChecksum;
use Forge12\Security\Model\Model_FileInventory;
use Forge12\Security\Core\PathMap;
use Forge12\Security\Core\ReportLevel;

/**
 * Checks files against a hash somebody already wrote down for them.
 *
 * The integrity scan answers "does this file match what its author published?"
 * — which it can only ask where an author published anything. WordPress.org
 * publishes checksums for core and for the plugins and themes it hosts. For a
 * premium plugin, a theme written for one client, or this plugin itself, there
 * is no published original anywhere, so that scan has nothing to compare
 * against and says nothing at all. That silence covered every line of code on a
 * site that was not downloaded from wordpress.org.
 *
 * Two sources of known-good hashes fill it:
 *
 * 1. **A list shipped inside the release.** Every build writes `checksums.json`
 *    into the package, so the plugin carries a hash for each of its own files,
 *    produced before the package ever left the build. This is the only source
 *    here an attacker on the site did not create.
 *
 * 2. **The file inventory.** Since 3.3.22 every file recorded carries the MD5
 *    it had when it was recorded. The column was written and never read, so a
 *    file could change its entire contents without the list noticing, as long
 *    as its path stayed the same.
 *
 * **What this cannot do**, said here rather than implied: whoever can rewrite a
 * PHP file on the site can usually rewrite a database row too, so the inventory
 * half proves nothing against somebody who knows this plugin is here. It
 * catches what actually happens most often — an injector appending itself to
 * every PHP file it can open, indifferent to what any of them are. The shipped
 * half is stronger, because forging it means editing a file inside the release
 * as well, but it is not proof either: the code doing the comparison is sitting
 * in the same directory it is checking.
 *
 * @since 3.3.25
 */
class Extension_Scanner_KnownHashes extends BaseControllerComponent
{
    /**
     * The file each release carries its own hashes in.
     *
     * @since 3.3.25
     */
    public const MANIFEST = 'checksums.json';

    /** Option holding slug => version of the plugins as the last scan saw them. */
    public const VERSIONS_OPTION = 'f12_security_known_plugin_versions';

    /** Option holding slug => {from, to} of the plugins whose version changed since the scan before. */
    public const UPDATED_OPTION = 'f12_security_known_plugins_updated';

    /**
     * Option holding the one-time re-recording of files changed before updates were tracked.
     *
     * An array with `state` ('pending' while the window is open, 'done' after),
     * `since` (when it opened) and `adopted` (plugin or theme folder => files).
     */
    public const ADOPTION_OPTION = 'f12_security_known_legacy_adoption';

    /** How long the window stays open, in seconds. It closes earlier when a scan completes. */
    private const ADOPTION_WINDOW = DAY_IN_SECONDS;

    /**
     * Most mismatches to remember in one scan.
     *
     * A mass injector rewrites everything it can reach, and listing fourteen
     * thousand files helps nobody. The count is reported in full; the list is
     * what fits on a screen.
     *
     * @since 3.3.25
     */
    private const MAX_REPORTED = 50;

    /**
     * Files whose content no longer matches the inventory, this scan.
     *
     * @var array<int, string>
     */
    private array $changed = [];

    /**
     * How many mismatches were seen, including those past MAX_REPORTED.
     *
     * @var int
     */
    private int $changed_total = 0;

    /**
     * Paths with a published original, loaded once per scan.
     *
     * @var array<string, true>|null
     */
    private ?array $published = null;

    /**
     * Path => recorded hash, loaded once per scan.
     *
     * @var array<string, string>|null
     */
    private ?array $recorded = null;

    /**
     * Plugins whose version changed since the scan before, slug => {from, to}.
     *
     * @var array<string, array{from: string, to: string}>|null
     */
    private ?array $updated = null;

    /** @var array<string, true> Plugins already announced in this request. */
    private array $announced = [];

    /**
     * Whether files that changed before updates were tracked are being taken over in this scan.
     *
     * @var bool
     */
    private ?bool $adopting = null;

    /**
     * What was taken over in this request, folder => number of files.
     *
     * @var array<string, int>
     */
    private array $adopted = [];

    /**
     * Listen to the malware scan's walk.
     *
     * The comparison rides along on that walk on purpose. It has already found
     * the file, already decided the file is worth opening, and already carries
     * the time budget and the resume cursor for doing so across requests. A
     * second walk of the same installation would double the cost of a scan to
     * answer a question the first walk was one hash away from answering.
     *
     * @return void
     * @since  3.3.25
     */
    public function on_init(): void
    {
        add_action('forge12_security/scanner/file_inspected', [$this, 'compare_against_inventory'], 10, 3);
        add_action('forge12_security/scanner/scan_started', [$this, 'reset'], 10, 0);
        add_action('forge12_security/scanner/scan_completed', [$this, 'close_adoption'], 10, 0);
        add_action('shutdown', [$this, 'persist_adoption'], 10, 0);
    }

    /**
     * Start a scan with nothing carried over from the last one.
     *
     * @return void
     * @since  3.3.25
     */
    public function reset(): void
    {
        $this->changed = [];
        $this->changed_total = 0;
        $this->published = null;
        $this->recorded = null;
        $this->announced = [];
        $this->adopted = [];
        $this->updated = self::detect_updated_plugins();
        $this->adopting = $this->adoption_window_is_open();
    }

    /**
     * Whether this scan takes over files that changed before updates were tracked.
     *
     * Until 3.9.10 a plugin that a remote tool updated never passed the hook that
     * records its files again, and nothing noticed the new version. Every such
     * installation kept a recorded hash for files the plugin had since replaced,
     * and reported them as changed, scan after scan, for as long as the plugin
     * stayed. From 3.9.10 an update is recognised by its version, which cannot
     * help for one that happened before the version was first written down.
     *
     * So, once, on an installation that already has an inventory, the files that
     * differ from it are taken over as they are — provided the malware scan
     * found nothing in them, they are in a plugin or a theme, and the operator
     * has not asked for everything. It is the same trust a first scan places in
     * what is on disk, extended once to what was already recorded. The window
     * closes when a scan completes or after a day, and what was taken over is
     * written to the log with the folder it belongs to.
     *
     * An installation with no inventory yet has nothing to take over, so the
     * window is closed at once: a change a day after the first scan must still
     * be reported as one.
     *
     * @return bool
     * @since  3.11.4
     */
    private function adoption_window_is_open(): bool
    {
        if (ReportLevel::is_all()) {
            return false;
        }

        $state = get_option(self::ADOPTION_OPTION, null);

        if (null === $state) {
            $inventory = $this->Controller->get_extension('inventory');

            if (!($inventory instanceof Extension_Scanner_Inventory) || !$inventory->is_ready()) {
                update_option(self::ADOPTION_OPTION, ['state' => 'done', 'since' => time(), 'adopted' => []], false);

                return false;
            }

            update_option(self::ADOPTION_OPTION, ['state' => 'pending', 'since' => time(), 'adopted' => []], false);

            return true;
        }

        if (!is_array($state) || 'pending' !== ($state['state'] ?? '')) {
            return false;
        }

        if ((time() - (int) ($state['since'] ?? 0)) >= self::ADOPTION_WINDOW) {
            $this->finish_adoption($state);

            return false;
        }

        return true;
    }

    /**
     * Whether files are being taken over now, in this request.
     *
     * A scan resumed in a new request has no memory of the one that started it,
     * so the answer is read from the stored state instead of from reset().
     *
     * @return bool
     * @since  3.11.4
     */
    private function is_adopting(): bool
    {
        if (null === $this->adopting) {
            $state = get_option(self::ADOPTION_OPTION, null);

            $this->adopting = !ReportLevel::is_all()
                && is_array($state)
                && 'pending' === ($state['state'] ?? '')
                && (time() - (int) ($state['since'] ?? 0)) < self::ADOPTION_WINDOW;
        }

        return $this->adopting;
    }

    /**
     * Whether a path is in a plugin or a theme, and which folder.
     *
     * Nothing else is taken over: a must-use plugin or a drop-in runs on every
     * request, which is exactly what File Guard watches them for.
     *
     * @param string $relative_path ABSPATH-relative path.
     * @return string Folder such as "plugins/acme", or '' when the path is elsewhere.
     * @since  3.11.4
     */
    private static function adoptable_folder(string $relative_path): string
    {
        foreach (['plugins', 'themes'] as $kind) {
            $prefix = 'wp-content/' . $kind . '/';

            if (0 === strpos($relative_path, $prefix)) {
                $folder = (string) strtok(substr($relative_path, strlen($prefix)), '/');

                return '' === $folder ? '' : $kind . '/' . $folder;
            }
        }

        return '';
    }

    /**
     * Close the window when a scan has completed, and say what was taken over.
     *
     * @return void
     * @since  3.11.4
     */
    public function close_adoption(): void
    {
        $this->persist_adoption();

        $state = get_option(self::ADOPTION_OPTION, null);

        if (is_array($state) && 'pending' === ($state['state'] ?? '')) {
            $this->finish_adoption($state);
        }

        $this->adopting = false;
    }

    /**
     * Keep what this request took over, added to what earlier requests did.
     *
     * A scan runs across several requests and each one has its own memory.
     *
     * @return void
     * @since  3.11.4
     */
    public function persist_adoption(): void
    {
        if ([] === $this->adopted) {
            return;
        }

        $state = get_option(self::ADOPTION_OPTION, null);

        if (!is_array($state) || 'pending' !== ($state['state'] ?? '')) {
            $this->adopted = [];

            return;
        }

        $total = (array) ($state['adopted'] ?? []);

        foreach ($this->adopted as $folder => $count) {
            $total[$folder] = (int) ($total[$folder] ?? 0) + $count;
        }

        $state['adopted'] = $total;
        update_option(self::ADOPTION_OPTION, $state, false);
        $this->adopted = [];
    }

    /**
     * Mark the window done and write down what it covered.
     *
     * @param array $state The option as it was.
     * @return void
     * @since  3.11.4
     */
    private function finish_adoption(array $state): void
    {
        $adopted = array_filter(array_map('intval', (array) ($state['adopted'] ?? [])));

        update_option(self::ADOPTION_OPTION, ['state' => 'done', 'since' => (int) ($state['since'] ?? time()), 'adopted' => $adopted], false);

        if ([] === $adopted) {
            return;
        }

        arsort($adopted);

        $parts = [];

        foreach (array_slice($adopted, 0, 20, true) as $folder => $count) {
            $parts[] = $folder . ' (' . $count . ')';
        }

        do_action(
            'forge12_security/log',
            'inventory_rebaselined',
            sprintf(
                /* translators: %d: number of files */
                _n(
                    '%d file had changed since this installation recorded it, with nothing to compare it against. The malware scan found nothing in it, so it was recorded again as it is now.',
                    '%d files had changed since this installation recorded them, with nothing to compare them against. The malware scan found nothing in them, so they were recorded again as they are now.',
                    (int) array_sum($adopted),
                    'forge12-security'
                ),
                array_sum($adopted)
            )
            . ' '
            . sprintf(
                /* translators: 1: number of plugins and themes, 2: list of folders with the number of files */
                _n('Plugin or theme concerned (%1$d): %2$s.', 'Plugins and themes concerned (%1$d): %2$s.', count($adopted), 'forge12-security'),
                count($adopted),
                implode(', ', $parts)
            )
            . ' '
            . __('This happens once, after updating to a version that keeps track of updates made outside WordPress.', 'forge12-security'),
            'info',
            ['folders' => $adopted]
        );
    }

    /**
     * Which plugins changed version since the scan before, and remember the versions now.
     *
     * A premium plugin that a remote tool updates never passes the hook that
     * re-records its files, so every file the update replaced was reported as
     * changed, scan after scan, with nothing to compare it against. A changed
     * version number is what tells an update from an edit. It is not proof (whoever
     * can edit a file can edit the header), so the update is written to the log,
     * and a file that changes while the version stays the same is reported as
     * before. The first scan only takes the snapshot.
     *
     * @return array<string, array{from: string, to: string}>
     * @since  3.9.10
     */
    private static function detect_updated_plugins(): array
    {
        $now = self::installed_versions();
        $before = get_option(self::VERSIONS_OPTION, null);
        $updated = [];

        if (is_array($before)) {
            foreach ($now as $slug => $version) {
                if (isset($before[$slug]) && (string) $before[$slug] !== $version) {
                    $updated[$slug] = ['from' => (string) $before[$slug], 'to' => $version];
                }
            }
        }

        update_option(self::VERSIONS_OPTION, $now, false);
        update_option(self::UPDATED_OPTION, $updated, false);

        return $updated;
    }

    /**
     * Slug => installed version, for every plugin WordPress knows.
     *
     * @return array<string, string>
     * @since  3.9.10
     */
    private static function installed_versions(): array
    {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $versions = [];

        foreach (get_plugins() as $basename => $data) {
            $slug = false !== strpos((string) $basename, '/') ? dirname((string) $basename) : basename((string) $basename, '.php');
            $versions[$slug] = (string) ($data['Version'] ?? '');
        }

        /**
         * The versions of the installed plugins, for tests.
         *
         * @param array<string, string> $versions Slug => version.
         * @since 3.9.10
         */
        return (array) apply_filters('forge12_security/scanner/installed_plugin_versions', $versions);
    }

    /**
     * The plugin a file belongs to, when it is one that was updated since the scan before.
     *
     * @param string $relative_path ABSPATH-relative path.
     * @return string Slug, or '' when it is not such a file.
     * @since  3.9.10
     */
    private function updated_plugin_of(string $relative_path): string
    {
        $prefix = 'wp-content/plugins/';

        if (0 !== strpos($relative_path, $prefix)) {
            return '';
        }

        if (null === $this->updated) {
            // A resumed scan runs in a new request; the verdict was stored when the scan started.
            $stored = get_option(self::UPDATED_OPTION, []);
            $this->updated = is_array($stored) ? $stored : [];
        }

        $slug = (string) strtok(substr($relative_path, strlen($prefix)), '/');

        return isset($this->updated[$slug]) ? $slug : '';
    }

    /**
     * Compare one inspected file against the hash the inventory recorded.
     *
     * @param string $relative_path ABSPATH-relative path.
     * @param string $absolute_path Absolute path on disk.
     * @return void
     * @since  3.3.25
     */
    public function compare_against_inventory(string $relative_path, string $absolute_path, string $verdict = 'clean'): void
    {
        // A file whose author published a checksum is the integrity scan's
        // business, and it reports a mismatch there with the better evidence:
        // what the file should contain, not merely that it changed.
        if ($this->has_published_original($relative_path)) {
            return;
        }

        // A compiled translation is rewritten by every language update, and the
        // update does not go through the hook the inventory listens to when it
        // is started from a remote tool, so these were reported as changed by
        // the hundred. A file that is nothing but a literal array has no
        // statement to be suspicious of; one that gains a call or a variable is
        // no longer data and is reported like any other.
        if (self::is_translation_data($relative_path, $absolute_path)) {
            return;
        }

        if (null === $this->recorded) {
            $this->recorded = $this->inventory_model()->all_hashes();
        }

        $recorded = $this->recorded[$relative_path] ?? '';

        // Unknown to the inventory is a different finding — "this file arrived
        // from nowhere" — and the file guard already makes it.
        if ('' === $recorded) {
            return;
        }

        $current = @md5_file($absolute_path);

        if (false === $current || $current === $recorded) {
            return;
        }

        // The plugin was updated since the scan before: this is what the update brought, not an edit.
        $slug = $this->updated_plugin_of($relative_path);

        if ('' !== $slug) {
            $this->inventory_model()->remember_one($relative_path, $current, (int) @filesize($absolute_path), 'plugin-update');
            $this->recorded[$relative_path] = $current;

            if (!isset($this->announced[$slug])) {
                $this->announced[$slug] = true;
                do_action(
                    'forge12_security/log',
                    'plugin_updated_outside_wordpress',
                    sprintf(
                        /* translators: 1: plugin folder, 2: old version, 3: new version */
                        __('%1$s changed from version %2$s to %3$s outside the WordPress updater; its files were recorded again.', 'forge12-security'),
                        $slug,
                        $this->updated[$slug]['from'],
                        $this->updated[$slug]['to']
                    ),
                    'info',
                    ['plugin' => $slug, 'from' => $this->updated[$slug]['from'], 'to' => $this->updated[$slug]['to']]
                );
            }

            return;
        }

        // A change from before updates were tracked, taken over once. Only what
        // the malware scan found nothing in: a flagged file stays reported here
        // as well, because the two findings corroborate each other.
        $folder = self::adoptable_folder($relative_path);

        if ('' !== $folder && 'suspicious' !== $verdict && $this->is_adopting()) {
            $this->inventory_model()->remember_one($relative_path, $current, (int) @filesize($absolute_path), 'legacy-adopt');
            $this->recorded[$relative_path] = $current;
            $this->adopted[$folder] = ($this->adopted[$folder] ?? 0) + 1;

            return;
        }

        $this->changed_total++;

        if (count($this->changed) < self::MAX_REPORTED) {
            $this->changed[] = $relative_path;
        }
    }

    /**
     * Whether a file is a compiled translation that holds nothing but data.
     *
     * @param string $relative_path Installation-relative path.
     * @param string $absolute_path Absolute path on disk.
     * @return bool
     * @since  3.8.6
     */
    private static function is_translation_data(string $relative_path, string $absolute_path): bool
    {
        if (false === strpos($relative_path, '/languages/') || '.l10n.php' !== substr($relative_path, -9)) {
            return false;
        }

        $size = @filesize($absolute_path);

        // Large ones exist (WooCommerce); a file past this is not worth reading to excuse it.
        if (false === $size || $size < 1 || $size > 8 * MB_IN_BYTES) {
            return false;
        }

        return Extension_Scanner_Malware::is_literal_data((string) @file_get_contents($absolute_path));
    }

    /**
     * Files whose contents changed since the inventory recorded them.
     *
     * @return array{files: array<int, string>, total: int}
     * @since  3.3.25
     */
    public function changed_since_recorded(): array
    {
        return ['files' => $this->changed, 'total' => $this->changed_total];
    }

    /**
     * Check this plugin's own files against the list its release shipped with.
     *
     * Reports two different things, because they mean different things. A file
     * that does not match its shipped hash has been edited in place. A PHP file
     * inside the directory that the release never contained was put there by
     * somebody — and this directory is the one place the malware scan
     * deliberately refuses to look, because this plugin's signature data is
     * indistinguishable from the attacks it describes. That exclusion is what
     * makes this check worth having.
     *
     * @return array<int, array{plugin: string, version: string, modified: array<int, string>, unexpected: array<int, string>, checked: int}>
     * @since  3.3.25
     */
    public function verify_shipped(): array
    {
        $reports = [];

        foreach ($this->plugin_directories() as $slug => $directory) {
            $manifest_path = $directory . '/' . self::MANIFEST;

            // A git checkout has no manifest — it is written at build time and
            // never committed. Saying nothing is right: the alternative is a
            // developer being told their own working tree is compromised.
            if (!is_readable($manifest_path)) {
                continue;
            }

            $manifest = json_decode((string) @file_get_contents($manifest_path), true);
            $expected = is_array($manifest) && isset($manifest['files']) && is_array($manifest['files'])
                ? $manifest['files']
                : null;

            if (null === $expected) {
                continue;
            }

            $algo = (string) ($manifest['algo'] ?? 'sha256');
            $modified = [];

            foreach ($expected as $relative => $hash) {
                $path = $directory . '/' . $relative;

                if (!is_file($path)) {
                    // A missing file is not an attack worth shouting about —
                    // it breaks the plugin loudly enough by itself — but it
                    // does mean the release on disk is not the release built.
                    $modified[] = $relative;
                    continue;
                }

                if (!hash_equals((string) $hash, (string) @hash_file($algo, $path))) {
                    // A text, translation or image file that differs cannot run.
                    // readme.txt in particular is rewritten by distribution
                    // channels, and reporting it as "the plugin was modified" is
                    // how this check lost the operator's trust on a clean install.
                    if (ReportLevel::skips_known_artifacts()
                        && !in_array(strtolower((string) pathinfo($relative, PATHINFO_EXTENSION)), ['php', 'phtml', 'phar', 'inc', 'js', 'mjs', 'html', 'htm'], true)) {
                        continue;
                    }

                    $modified[] = $relative;
                }
            }

            $reports[] = [
                'plugin'     => $slug,
                'version'    => (string) ($manifest['version'] ?? ''),
                'modified'   => array_slice($modified, 0, self::MAX_REPORTED),
                'unexpected' => $this->unexpected_php_files($directory, $expected),
                'checked'    => count($expected),
            ];
        }

        return $reports;
    }

    /**
     * PHP files inside the directory that the release did not put there.
     *
     * @param string               $directory Absolute plugin directory.
     * @param array<string,string> $expected  The shipped path => hash map.
     * @return array<int, string> Relative paths.
     * @since  3.3.25
     */
    private function unexpected_php_files(string $directory, array $expected): array
    {
        $found = [];

        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($directory, \RecursiveDirectoryIterator::SKIP_DOTS)
            );

            foreach ($iterator as $file_info) {
                if (!$file_info->isFile() || 'php' !== strtolower($file_info->getExtension())) {
                    continue;
                }

                $relative = ltrim(str_replace('\\', '/', substr($file_info->getPathname(), strlen($directory))), '/');

                if ('' === $relative || isset($expected[$relative])) {
                    continue;
                }

                $found[] = $relative;

                if (count($found) >= self::MAX_REPORTED) {
                    break;
                }
            }
        } catch (\Throwable $e) {
            return $found;
        }

        return $found;
    }

    /**
     * This plugin and its commercial sibling, wherever they are installed.
     *
     * @return array<string, string> Slug => absolute directory.
     * @since  3.3.25
     */
    private function plugin_directories(): array
    {
        $plugins_dir = PathMap::plugins_dir();
        $directories = [];

        // Found by walking up from this file rather than by assuming the
        // directory name: a plugin renamed on disk still has to check itself.
        $own = rtrim(str_replace('\\', '/', dirname(__DIR__, 2)), '/');
        $directories[basename($own)] = $own;

        foreach (['forge12-security', 'f12-security', 'f12-security-pro'] as $slug) {
            $path = rtrim(str_replace('\\', '/', $plugins_dir), '/') . '/' . $slug;

            if (is_dir($path)) {
                $directories[$slug] = $path;
            }
        }

        /**
         * Filter the directories checked against a shipped checksum list.
         *
         * Any plugin that ships a checksums.json in this format can be added
         * here and will be checked the same way.
         *
         * @param array<string, string> $directories Slug => absolute directory.
         */
        return (array) apply_filters('forge12_security/scanner/known_hash_dirs', $directories);
    }

    /**
     * Does WordPress.org publish a checksum for this path?
     *
     * @param string $relative_path ABSPATH-relative path.
     * @return bool True when the integrity scan has an expected hash for it.
     * @since  3.3.25
     */
    private function has_published_original(string $relative_path): bool
    {
        if (null === $this->published) {
            $this->published = $this->load_published_paths();
        }

        return isset($this->published[$relative_path]);
    }

    /**
     * Every path the integrity scan holds an expected hash for.
     *
     * One query. The alternative is a query per file, and the walk this hangs
     * off visits every PHP file on the installation.
     *
     * @return array<string, true>
     * @since  3.3.25
     */
    private function load_published_paths(): array
    {
        global $wpdb;

        $model = new Model_FileChecksum(Forge12_Security::getInstance());
        $table = $model->get_table_name();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Read once per scan; no caching layer applies.
        $paths = $wpdb->get_col("SELECT file_path FROM `$table` WHERE expected_hash <> ''");

        return empty($paths) ? [] : array_fill_keys($paths, true);
    }

    /**
     * The inventory model.
     *
     * @return Model_FileInventory The model.
     * @since  3.3.25
     */
    private function inventory_model(): Model_FileInventory
    {
        return new Model_FileInventory(Forge12_Security::getInstance());
    }
}

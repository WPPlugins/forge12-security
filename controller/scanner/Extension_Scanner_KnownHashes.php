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
        add_action('forge12_security/scanner/file_inspected', [$this, 'compare_against_inventory'], 10, 2);
        add_action('forge12_security/scanner/scan_started', [$this, 'reset'], 10, 0);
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
        $this->updated = self::detect_updated_plugins();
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
    public function compare_against_inventory(string $relative_path, string $absolute_path): void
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

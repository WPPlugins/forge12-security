<?php
/**
 * @package Forge12Security
 * @since   3.7.1
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Forge12_Security;

/**
 * The one place that answers "did the operator say to leave this path alone?".
 *
 * The list behind it is the "Excluded Paths" box on the scanner settings, and
 * until 3.7.1 exactly one check read it — the malware scanner. Every other file
 * check had its own idea of what to skip and none of them included the
 * operator's, so a path written into that box was still judged by the
 * location rule, by the unknown-file walk and by the package comparisons. The
 * report that led here was a site running WPML, which compiles Twig templates
 * to PHP inside wp-content/uploads/cache: the operator excluded the directory,
 * read the box as meaning what it says, and kept receiving "Executable in data
 * dir" mail about the very path they had excluded.
 *
 * An exclusion means "do not judge this", not "this does not exist". Files
 * under an excluded path are still walked and still recorded in the inventory —
 * that is what lets File Guard tell a file somebody chose not to scan from one
 * that nothing installed. Only the verdict is withheld.
 *
 * Matching is a substring test on the installation-relative path, which is the
 * semantics the malware scanner has always had: `plugins/acme` matches
 * `wp-content/plugins/acme/foo.php`, and a bare `cache` matches every path with
 * that word in it. Deliberately kept, because tightening it would silently
 * un-exclude paths people already rely on.
 *
 * @since 3.7.1
 */
class ScanExclusions
{
    /**
     * Parsed fragment lists, keyed by the raw setting they came from.
     *
     * A scan asks this question once per file across several hundred thousand
     * files, and the answer only changes when the setting does.
     *
     * @var array<string, string[]>
     * @since 3.7.1
     */
    private static array $cache = [];

    /**
     * The list as the saved settings have it, once per request.
     *
     * Separate from the cache above because reading it is the expensive part:
     * get_settings() merges the defaults and runs a filter over them, and a
     * walk asks this question once per file. The parsed answer is cheap; asking
     * WordPress for the settings two hundred thousand times is not.
     *
     * @var string[]|null
     * @since 3.7.1
     */
    private static ?array $current = null;

    /**
     * The operator's excluded path fragments, normalised.
     *
     * @param array|null $settings The plugin settings, or null to read them.
     * @return string[] Fragments with forward slashes and no surrounding slashes.
     * @since  3.7.1
     */
    public static function fragments(?array $settings = null): array
    {
        if (null === $settings) {
            if (null === self::$current) {
                $saved = Forge12_Security::getInstance()->get_settings();
                self::$current = self::parse((string) ($saved['scanner_exclude_paths'] ?? ''));
            }

            return self::$current;
        }

        return self::parse((string) ($settings['scanner_exclude_paths'] ?? ''));
    }

    /**
     * One path per line into a list of fragments.
     *
     * @param string $raw The setting as the operator typed it.
     * @return string[] The fragments.
     * @since  3.7.1
     */
    private static function parse(string $raw): array
    {
        if (isset(self::$cache[$raw])) {
            return self::$cache[$raw];
        }

        $fragments = [];

        foreach (preg_split('/[\r\n]+/', $raw) as $line) {
            $line = trim(trim(str_replace('\\', '/', $line)), '/');

            if ('' !== $line) {
                $fragments[] = $line;
            }
        }

        self::$cache[$raw] = $fragments;

        return $fragments;
    }

    /**
     * Whether a path sits under one of the operator's excluded paths.
     *
     * Takes either an absolute path or one already relative to the
     * installation, because the callers have one or the other and converting
     * in the caller is how the two halves drift apart.
     *
     * @param string     $path     Absolute or installation-relative path.
     * @param array|null $settings The plugin settings, or null to read them.
     * @return bool True when nothing should judge this path.
     * @since  3.7.1
     */
    public static function matches(string $path, ?array $settings = null): bool
    {
        $fragments = self::fragments($settings);

        if (empty($fragments)) {
            return false;
        }

        $relative = self::relative($path);

        if ('' === $relative) {
            return false;
        }

        foreach ($fragments as $fragment) {
            if (self::contains($relative, $fragment)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether an installation-relative path lies at or below a fragment.
     *
     * Whole path segments, not characters. The fragment was compared as a
     * substring, so excluding `wp-content/uploads/borlabs-cookie` also excluded
     * `wp-content/uploads/borlabs-cookie-evil/shell.php` and
     * `wp-content/uploads/borlabs-cookie.php` — a directory or file an attacker
     * can name whatever they like, standing in the one place nothing looks.
     * The fragment still may sit anywhere in the path (a multisite upload tree
     * has a prefix), but it has to start and end on a slash or at an end.
     *
     * @param string $relative Installation-relative path with forward slashes.
     * @param string $fragment Excluded path, no surrounding slashes.
     * @return bool
     * @since  3.8.6
     */
    public static function contains(string $relative, string $fragment): bool
    {
        if ('' === $fragment) {
            return false;
        }

        $length = strlen($fragment);
        $at     = strpos($relative, $fragment);

        while (false !== $at) {
            $before = 0 === $at || '/' === $relative[$at - 1];
            $end    = $at + $length;
            $after  = strlen($relative) === $end || '/' === $relative[$end];

            if ($before && $after) {
                return true;
            }

            $at = strpos($relative, $fragment, $at + 1);
        }

        return false;
    }

    /**
     * The installation-relative form of a path.
     *
     * @param string $path Absolute or already-relative path.
     * @return string The path relative to ABSPATH, without a leading slash.
     * @since  3.7.1
     */
    public static function relative(string $path): string
    {
        $normalised = str_replace('\\', '/', $path);
        $root = PathMap::root();

        if (0 === strpos($normalised, $root)) {
            return substr($normalised, strlen($root));
        }

        return ltrim($normalised, '/');
    }

    /**
     * Forget the parsed lists.
     *
     * For tests, and for the settings write that changes the answer inside the
     * same request.
     *
     * @return void
     * @since  3.7.1
     */
    public static function flush(): void
    {
        self::$cache = [];
        self::$current = null;
    }

    // -------------------------------------------------------------------------
    // The list as something to manage, not only to ask
    // -------------------------------------------------------------------------

    /**
     * Where the entries live, with everything the setting cannot carry.
     *
     * The setting itself stays what it always was — one path per line in
     * `scanner_exclude_paths` — because other things write it: the settings
     * screen, the settings import, and Pro's remote administration. This option
     * holds what a line of text cannot: where an entry came from, when it was
     * added, and entries that are switched *off*, which by definition are not
     * in the setting at all.
     *
     * @since 3.7.1
     */
    public const OPTION_ENTRIES = 'f12_security_scan_exclusions';

    /**
     * Somebody typed it, on the exclusions page or in the settings box.
     *
     * @since 3.7.1
     */
    public const SOURCE_MANUAL = 'manual';

    /**
     * Ticked from the list of known candidates.
     *
     * @since 3.7.1
     */
    public const SOURCE_PRESET = 'preset';

    /**
     * Taken from a finding, on the scanner page or the exclusions page.
     *
     * @since 3.7.1
     */
    public const SOURCE_FINDING = 'finding';

    /**
     * How many entries are kept.
     *
     * A ceiling, not an expectation. An exclusion list in the hundreds is not a
     * list any more, and every entry is asked of every file.
     *
     * @since 3.7.1
     */
    public const MAX_ENTRIES = 200;

    /**
     * The full list, reconciled with the setting.
     *
     * The setting is the authority on what is *in force*: it is what the
     * scanner reads, and other things write it. So the stored entries are
     * brought into line with it on every read — a path that has vanished from
     * the setting was deleted somewhere else and goes, a path in the setting
     * that nothing here knows about is adopted as a manual entry. Switched-off
     * entries are not in the setting by definition and are left alone.
     *
     * @return array<int, array{path:string,enabled:bool,source:string,label:string,added:string}>
     * @since  3.7.1
     */
    public static function entries(): array
    {
        $stored = get_option(self::OPTION_ENTRIES, []);
        $stored = is_array($stored) ? $stored : [];

        $active = self::fragments();
        $entries = [];
        $seen = [];

        foreach ($stored as $entry) {
            if (!is_array($entry) || empty($entry['path'])) {
                continue;
            }

            $path = self::normalise_path((string) $entry['path']);

            if ('' === $path || isset($seen[$path])) {
                continue;
            }

            $was_enabled = !empty($entry['enabled']);
            $is_active = in_array($path, $active, true);

            // Enabled here, gone from the setting: somebody removed the line on
            // the settings screen or through the API. That is a deletion, and
            // resurrecting it as a parked entry would be this page arguing with
            // the box next door.
            if ($was_enabled && !$is_active) {
                continue;
            }

            $seen[$path] = true;
            $entries[] = [
                'path'    => $path,
                'enabled' => $is_active,
                'source'  => (string) ($entry['source'] ?? self::SOURCE_MANUAL),
                'label'   => (string) ($entry['label'] ?? ''),
                'added'   => (string) ($entry['added'] ?? ''),
            ];
        }

        // In force, but nothing here describes it: typed into the settings box,
        // imported, or pushed by remote administration.
        foreach ($active as $path) {
            if (isset($seen[$path])) {
                continue;
            }

            $seen[$path] = true;
            $entries[] = [
                'path'    => $path,
                'enabled' => true,
                'source'  => self::SOURCE_MANUAL,
                'label'   => '',
                'added'   => '',
            ];
        }

        return $entries;
    }

    /**
     * Add a path, or switch an existing one back on.
     *
     * @param string $path   Absolute or installation-relative path.
     * @param string $source One of the SOURCE_* constants.
     * @param string $label  Optional human name, for a preset.
     * @return bool True when the list changed.
     * @since  3.7.1
     */
    public static function add(string $path, string $source = self::SOURCE_MANUAL, string $label = ''): bool
    {
        $path = self::normalise_path($path);

        if ('' === $path) {
            return false;
        }

        $entries = self::entries();

        foreach ($entries as $index => $entry) {
            if ($entry['path'] !== $path) {
                continue;
            }

            if ($entry['enabled']) {
                return false;
            }

            $entries[$index]['enabled'] = true;

            return self::save($entries);
        }

        if (count($entries) >= self::MAX_ENTRIES) {
            return false;
        }

        $entries[] = [
            'path'    => $path,
            'enabled' => true,
            'source'  => $source,
            'label'   => $label,
            'added'   => current_time('mysql', true),
        ];

        return self::save($entries);
    }

    /**
     * Take a path off the list entirely.
     *
     * @param string $path Absolute or installation-relative path.
     * @return bool True when the list changed.
     * @since  3.7.1
     */
    public static function remove(string $path): bool
    {
        $path = self::normalise_path($path);
        $entries = self::entries();
        $kept = array_values(array_filter($entries, static fn(array $e): bool => $e['path'] !== $path));

        if (count($kept) === count($entries)) {
            return false;
        }

        return self::save($kept);
    }

    /**
     * Switch one entry on or off without losing it.
     *
     * The reason this exists rather than "delete and type it again": an
     * exclusion is a decision somebody made about their own installation, and
     * finding out whether it is what hides a finding means turning it off for
     * one scan. Retyping a path from memory is how the wrong path comes back.
     *
     * @param string $path    Absolute or installation-relative path.
     * @param bool   $enabled Whether it should be in force.
     * @return bool True when the list changed.
     * @since  3.7.1
     */
    public static function set_enabled(string $path, bool $enabled): bool
    {
        $path = self::normalise_path($path);
        $entries = self::entries();
        $changed = false;

        foreach ($entries as $index => $entry) {
            if ($entry['path'] !== $path || $entry['enabled'] === $enabled) {
                continue;
            }

            $entries[$index]['enabled'] = $enabled;
            $changed = true;
        }

        return $changed && self::save($entries);
    }

    /**
     * Write the list, and the setting the scanner actually reads with it.
     *
     * @param array $entries The full list.
     * @return bool True.
     * @since  3.7.1
     */
    private static function save(array $entries): bool
    {
        $entries = array_slice(array_values($entries), 0, self::MAX_ENTRIES);

        update_option(self::OPTION_ENTRIES, $entries, false);

        $active = [];

        foreach ($entries as $entry) {
            if (!empty($entry['enabled'])) {
                $active[] = $entry['path'];
            }
        }

        // Through the settings API rather than straight into the option: that
        // is what the audit trail, the remote administration and the caches
        // above are hooked to.
        Forge12_Security::getInstance()->update_settings([
            'scanner_exclude_paths' => implode("\n", $active),
        ]);

        self::flush();

        return true;
    }

    /**
     * A path in the one shape the list stores.
     *
     * @param string $path Absolute or installation-relative path.
     * @return string The normalised path, or an empty string if it is unusable.
     * @since  3.7.1
     */
    public static function normalise_path(string $path): string
    {
        $path = self::relative(trim($path));
        $path = trim(preg_replace('#/+#', '/', $path), '/');

        // A traversal fragment excludes by accident and reads as a mistake in a
        // list somebody is meant to be able to check at a glance.
        if ('' === $path || false !== strpos($path, '..')) {
            return '';
        }

        return $path;
    }

    /**
     * The directories nothing can judge, whatever the list says.
     *
     * Shown on the page rather than only enforced in code: an operator looking
     * for why their quarantine directory is never reported deserves to read it
     * somewhere other than the source.
     *
     * @return array<int, array{path:string,reason:string}>
     * @since  3.7.1
     */
    public static function always(): array
    {
        $content = self::relative(PathMap::content_dir());
        $rows = [];

        // Named, not only pathed. On the page these sit under one another, and
        // two rows reading "f12-security" with no other difference look like
        // the same entry twice — which is what a reader reported. They are the
        // program and the working directory, and saying so is the whole job of
        // this list.
        $rows[] = [
            'label'  => __('This plugin, the program itself', 'forge12-security'),
            // The directory this file is really in, not "wp-content/plugins"
            // plus its name. Those are the same thing on an ordinary
            // installation and not on one where the plugin is symlinked or
            // mounted somewhere else — and there the page would print a path
            // that does not exist while claiming the scanner honours it.
            'path'   => self::relative(dirname(__DIR__)),
            'reason' => __('Its signature list holds attack patterns as data, which is exactly what a scanner must not judge — it would report itself on every scan.', 'forge12-security'),
        ];

        // Only the folder Pro is actually running from. A folder that merely
        // carries the name is scanned like any other: it is where somebody who
        // knows this product would put a shell.
        $pro = self::pro_dir();

        if ('' !== $pro) {
            $rows[] = [
                'label'  => __('Forge12 Security Pro', 'forge12-security'),
                'path'   => self::relative($pro),
                'reason' => __('The same reason as above: it carries rules and signatures as data.', 'forge12-security'),
            ];
        }

        // The working directory itself is scanned; quarantined files there are
        // encrypted and cannot match anything. Only the firewall loader is
        // exempt, by its exact name.
        $loader_labels = [
            __('Firewall loader (Extended Protection)', 'forge12-security'),
            __('Firewall loader configuration (Extended Protection)', 'forge12-security'),
        ];

        foreach (array_values(self::own_loader_files()) as $i => $file) {
            if (is_file($file)) {
                $rows[] = [
                    'label'  => $loader_labels[$i] ?? basename($file),
                    'path'   => self::relative($file),
                    'reason' => __('Written by Forge12 Security Pro and run before every request; it holds firewall rules as data. Only this file is exempt, every other PHP file in the working directory is scanned.', 'forge12-security'),
                ];
            }
        }

        // Only when they are actually there. Before 3.4.6 quarantine and
        // backups lived beside wp-content, and an installation that was
        // upgraded still has files there. Listing them on an installation that
        // never had them would be this page inventing places.
        foreach ([
            'f12-security-quarantine' => __('Quarantine, where it lived before 3.4.6', 'forge12-security'),
            'f12-security-backups'    => __('Backups, where they lived before 3.4.6', 'forge12-security'),
        ] as $dir => $label) {
            if (is_dir(PathMap::content_dir() . '/' . $dir)) {
                $rows[] = [
                    'label'  => $label,
                    'path'   => $content . '/' . $dir,
                    'reason' => __('Still here because this installation was upgraded. Same reason as the working directory above.', 'forge12-security'),
                ];
            }
        }

        $rows[] = [
            'label'  => __('WordPress\' own rollback copies', 'forge12-security'),
            'path'   => $content . '/upgrade-temp-backup',
            'reason' => __('What WordPress keeps of a plugin while it updates it. The same files are examined where they really live, so a finding here would be the same one twice.', 'forge12-security'),
        ];

        if (self::foreign_store_in_use('wflogs')) {
            $rows[] = [
                'label'  => __('Wordfence\'s signature store', 'forge12-security'),
                'path'   => $content . '/wflogs',
                'reason' => __('Another scanner\'s rule set. It holds attack patterns as data for the same reason this plugin does.', 'forge12-security'),
            ];
        }

        if (self::foreign_store_in_use('imunify-security')) {
            $rows[] = [
                'label'  => __('Imunify\'s rule store', 'forge12-security'),
                'path'   => $content . '/imunify-security',
                'reason' => __('Another security product\'s rule set. It holds attack patterns as data for the same reason this plugin does.', 'forge12-security'),
            ];
        }

        return $rows;
    }

    /**
     * Another security product's store below wp-content => the plugin folder that writes it.
     *
     * @since 3.11.5
     */
    private const FOREIGN_STORES = [
        'wflogs'           => 'wordfence',
        'imunify-security' => 'imunify-security',
    ];

    /**
     * The folder Forge12 Security Pro is running from, or '' when it is not running.
     *
     * Asked of Pro's own constant rather than of a folder name: a folder called
     * f12-security-pro proves nothing about what is inside it.
     *
     * @return string Absolute path without trailing slash, or ''.
     * @since  3.11.5
     */
    public static function pro_dir(): string
    {
        if (!defined('F12_SECURITY_PRO_DIR') || !is_string(F12_SECURITY_PRO_DIR) || '' === F12_SECURITY_PRO_DIR) {
            return '';
        }

        return untrailingslashit(wp_normalize_path(F12_SECURITY_PRO_DIR));
    }

    /**
     * This plugin's own PHP files in its working directory, by exact path.
     *
     * The firewall loader Pro writes there and its configuration. Everything
     * else in the working directory is scanned: quarantined files are
     * encrypted, the guard stubs hold nothing, and any other PHP file there
     * was not put there by this plugin.
     *
     * @return string[] Absolute paths with forward slashes.
     * @since  3.11.5
     */
    public static function own_loader_files(): array
    {
        $waf = wp_normalize_path(Forge12_Security::getInstance()->data_dir_path('waf'));

        return [$waf . 'waf-loader.php', $waf . 'waf-loader-config.php'];
    }

    /**
     * Whether another product's store below wp-content is there and that product is installed.
     *
     * A store without its product is a folder anybody could have made.
     *
     * @param string $store Folder name below wp-content.
     * @return bool
     * @since  3.11.5
     */
    public static function foreign_store_in_use(string $store): bool
    {
        $owner = self::FOREIGN_STORES[$store] ?? '';

        return '' !== $owner
            && is_dir(PathMap::content_dir() . '/' . $store)
            && KnownArtifacts::folder_installed($owner);
    }

    /**
     * Places that legitimately hold generated PHP, offered rather than applied.
     *
     * @return array<int, array{id:string,label:string,path:string,detail:string}>
     * @since  3.7.1
     */
    public static function presets(): array
    {
        $presets = require dirname(__DIR__) . '/data/exclusion-presets.php';

        /**
         * Filter the offered exclusion candidates.
         *
         * @param array $presets Each with id, label, path and detail.
         * @since 3.7.1
         */
        return (array) apply_filters('forge12_security/scanner/exclusion_presets', $presets);
    }
}

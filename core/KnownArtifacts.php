<?php
/**
 * @package Forge12Security
 * @since   3.11.4
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Files that a hosting provider or a well-known plugin puts where a scanner looks.
 *
 * The location rules say "executable code where none belongs". That is the right
 * statement for an unknown file and the wrong one for a cache a plugin writes by
 * design, or a script the hosting provider drops in the installation root. Both
 * were reported as critical on installations that were nowhere near compromised.
 *
 * Two rules keep this list from becoming a hiding place:
 *
 * - A plugin's data file is only expected when that plugin is installed. A
 *   `borlabs-cookie` folder without Borlabs Cookie is not a cache.
 * - Nothing here removes a file from the malware signature scan. These are
 *   statements about *where* a file may sit, never that its content is safe.
 *
 * @since 3.11.4
 */
final class KnownArtifacts
{
    /**
     * Directory below wp-content => plugin folders (or theme folders) one of which must be installed.
     *
     * An empty list means the directory is expected on its own: Redux is a
     * framework that many themes and plugins bundle, so there is no single
     * folder to ask for.
     *
     * @var array<string, string[]>
     */
    private const DATA_DIRECTORIES = [
        'uploads/borlabs-cookie/'               => ['borlabs-cookie'],
        'uploads/wpforms/'                      => ['wpforms-lite', 'wpforms'],
        'uploads/redux/'                        => [],
        'uploads/cache/wpml/'                   => ['sitepress-multilingual-cms'],
        'uploads/wp-staging/'                   => ['wp-staging', 'wp-staging-pro'],
        'uploads/mailpoet/'                     => ['mailpoet'],
        'uploads/matomo/'                       => ['matomo', 'wp-piwik'],
        'cache/matomo/'                         => ['matomo', 'wp-piwik'],
        'uploads/smush/'                        => ['wp-smushit', 'wp-smush-pro'],
        'uploads/fusion-builder-avada-pages/'   => ['fusion-builder', 'avada'],
        'uploads/learndash/'                    => ['sfwd-lms'],
        'uploads/mailchimp-for-wp/'             => ['mailchimp-for-wp'],
        'cache/supercache/'                     => ['wp-super-cache'],
        'cache/autoptimize/'                    => ['autoptimize'],
        'cache/wp-rocket/'                      => ['wp-rocket'],
    ];

    /**
     * Single files directly in wp-content => the plugin that writes them.
     *
     * @var array<string, string[]>
     */
    private const CONTENT_FILES = [
        'wp-cache-config.php'         => ['wp-super-cache'],
        'autoptimize_404_handler.php' => ['autoptimize'],
    ];

    /**
     * Names a hosting provider drops in the installation root.
     *
     * Reported by the operator as provider files (a Strato installation and one
     * at another provider), so they are expected in the root and nowhere else.
     * The pattern for the hidden loader is deliberately narrow: `.ht`, three to
     * twelve letters or digits, `.appconfig.php`.
     *
     * @var string[]
     */
    private const HOSTING_ROOT_PATTERNS = [
        '/^it-api\.php$/',
        '/^wp-itapi\.php$/',
        '/^\.ht[a-z0-9]{3,12}\.appconfig\.php$/',
        '/^wordfence-waf\.php$/',
    ];

    /**
     * Whether a file in the installation root is one a hosting provider or a
     * firewall plugin puts there.
     *
     * @param string $relative Installation-relative path.
     * @return bool True only for a bare name in the root, never for a path below it.
     * @since  3.11.4
     */
    public static function is_hosting_root_file(string $relative): bool
    {
        $relative = ltrim(str_replace('\\', '/', $relative), '/');

        if (false !== strpos($relative, '/')) {
            return false;
        }

        $name = strtolower($relative);

        foreach (self::HOSTING_ROOT_PATTERNS as $pattern) {
            if (1 === preg_match($pattern, $name)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a file is the data or cache a known plugin writes by design.
     *
     * @param string        $relative  Installation-relative path (`wp-content/…`).
     * @param callable|null $installed Takes a folder name, returns whether that plugin or theme is installed. Looked up on disk when null.
     * @return bool
     * @since  3.11.4
     */
    public static function is_plugin_artifact(string $relative, ?callable $installed = null): bool
    {
        $relative = ltrim(str_replace('\\', '/', $relative), '/');
        $prefix   = 'wp-content/';

        if (0 !== strpos($relative, $prefix)) {
            return false;
        }

        $inside    = strtolower(substr($relative, strlen($prefix)));
        $installed = $installed ?? [self::class, 'folder_installed'];

        if (isset(self::CONTENT_FILES[$inside])) {
            return self::any_installed(self::CONTENT_FILES[$inside], $installed);
        }

        foreach (self::DATA_DIRECTORIES as $directory => $folders) {
            if (0 !== strpos($inside, $directory)) {
                continue;
            }

            // Nothing may climb out of the folder it is allowed in.
            if (false !== strpos($inside, '../')) {
                return false;
            }

            return [] === $folders || self::any_installed($folders, $installed);
        }

        return false;
    }

    /**
     * @param string[] $folders   Candidate folders.
     * @param callable $installed Lookup.
     * @return bool
     */
    private static function any_installed(array $folders, callable $installed): bool
    {
        foreach ($folders as $folder) {
            if ($installed($folder)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a plugin or theme folder exists on disk.
     *
     * @param string $folder Folder name.
     * @return bool
     * @since  3.11.4
     */
    public static function folder_installed(string $folder): bool
    {
        $folder = strtolower($folder);

        foreach ([PathMap::plugins_dir(), PathMap::content_dir() . '/themes'] as $base) {
            if ('' === $base || '/themes' === $base) {
                continue;
            }

            // Compared without case: the theme is called "Avada", the slug is not.
            foreach ((array) @scandir($base) as $entry) {
                if (strtolower((string) $entry) === $folder && is_dir($base . '/' . $entry)) {
                    return true;
                }
            }
        }

        return false;
    }
}

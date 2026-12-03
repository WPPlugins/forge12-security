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
     * Redux is a framework that many themes and plugins bundle, so besides its
     * own plugin folder a loaded Redux class counts as installed (see
     * FRAMEWORK_CLASSES). Without either, the folder is just a place to put
     * things and is checked like any other.
     *
     * @var array<string, string[]>
     */
    private const DATA_DIRECTORIES = [
        'uploads/borlabs-cookie/'               => ['borlabs-cookie'],
        'uploads/wpforms/'                      => ['wpforms-lite', 'wpforms'],
        'uploads/redux/'                        => ['redux-framework'],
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
     * Data directory => classes whose presence means the framework is installed.
     *
     * @var array<string, string[]>
     */
    private const FRAMEWORK_CLASSES = [
        'uploads/redux/' => ['ReduxFramework', 'Redux'],
    ];

    /**
     * Names a hosting provider drops in the installation root.
     *
     * Reported by the operator as provider files (a Strato installation and one
     * at another provider). The name is only half of it: a name is the first
     * thing somebody who knows this list would borrow, so these are expected
     * only when their SHA-256 is on HOSTING_FILE_HASHES. The pattern for the
     * hidden loader is deliberately narrow: `.ht`, three to twelve letters or
     * digits, `.appconfig.php`. Only one real name is on record
     * (`.htdg2idn.appconfig.php`, one installation); one sample does not show
     * which part is random, so the pattern is not narrowed further.
     *
     * @var string[]
     */
    private const HOSTING_ROOT_PATTERNS = [
        '/^it-api\.php$/',
        '/^wp-itapi\.php$/',
        '/^\.ht[a-z0-9]{3,12}\.appconfig\.php$/',
    ];

    /**
     * Copies of wp-config.php a hosting panel writes into the root for WP-CLI.
     *
     * They hold the site's own database credentials and salts, so no hash of
     * them can ever be on HOSTING_FILE_HASHES. What stands in for the hash is
     * the shape of the content: only constant definitions with literal values
     * and the table prefix, plus the closing lines of every wp-config.php
     * (see {@see self::holds_only_definitions()}). With
     * anything else in it, the name is treated like any other (F12S-115).
     *
     * @var string[]
     */
    private const CONFIG_COPY_PATTERNS = [
        '/^\.wp-config\.wp-cli(?:-full)?\.php$/',
    ];

    /**
     * Bytes of a config copy that are read. Such a copy is a few kilobytes;
     * a larger file is not one.
     */
    private const CONFIG_COPY_MAX_BYTES = 65536;

    /**
     * SHA-256 of provider files whose content was read and found to be the provider's => what it is.
     *
     * Empty until such a file has been looked at. A provider file with a hash
     * that is not here is still reported, as a medium finding that is not
     * blocked while the malware walk reads its content, otherwise like any
     * other script in the root (see {@see self::is_unverified_hosting_name()}
     * and Extension_Scanner_Malware::provider_name_left_to_walk()). Once a
     * provider's file is on this list it is expected and not reported at all.
     *
     * @var array<string, string>
     */
    private const HOSTING_FILE_HASHES = [];

    /**
     * Is this a file in the root that carries a provider's name, but no hash on HOSTING_FILE_HASHES?
     *
     * Such a finding rests on the name and the place alone: nothing about the
     * content has been checked against the provider's file. Until the hashes
     * of the real provider files are on HOSTING_FILE_HASHES, the scanner
     * reports it as medium, does not put it on the block list and raises no
     * critical alarm (F12S-31). Whether the content matched a malware rule is
     * a separate finding of the malware scan and is not weakened by this.
     *
     * The config copies a hosting panel writes for WP-CLI (CONFIG_COPY_PATTERNS)
     * count as well, but only while their content is nothing but definitions.
     *
     * @param string      $relative Installation-relative path.
     * @param string|null $absolute The file on disk. Taken from the installation root when null.
     * @param array|null  $hashes   SHA-256 => label of known provider files. HOSTING_FILE_HASHES when null.
     * @return bool True only for a bare name in the root.
     * @since  3.11.5
     * @since  3.11.6 The WP-CLI config copies.
     */
    public static function is_unverified_hosting_name(string $relative, ?string $absolute = null, ?array $hashes = null): bool
    {
        $relative = ltrim(str_replace('\\', '/', $relative), '/');

        if ('' === $relative || false !== strpos($relative, '/')) {
            return false;
        }

        $name = strtolower($relative);

        foreach (self::CONFIG_COPY_PATTERNS as $pattern) {
            if (1 === preg_match($pattern, $name)) {
                $absolute = $absolute ?? PathMap::abspath() . $relative;
                $size     = is_file($absolute) ? @filesize($absolute) : false;

                return false !== $size
                    && $size <= self::CONFIG_COPY_MAX_BYTES
                    && self::holds_only_definitions((string) @file_get_contents($absolute));
            }
        }

        foreach (self::HOSTING_ROOT_PATTERNS as $pattern) {
            if (1 === preg_match($pattern, $name)) {
                $absolute = $absolute ?? PathMap::abspath() . $relative;
                $hash     = is_file($absolute) ? (string) @hash_file('sha256', $absolute) : '';

                return '' === $hash || !isset(($hashes ?? self::HOSTING_FILE_HASHES)[$hash]);
            }
        }

        return false;
    }

    /**
     * Does this content say nothing but `define()` and `$table_prefix = …;`?
     *
     * Read as PHP tokens with comments and whitespace dropped. A defined name
     * is a single quoted constant name; ABSPATH only as this file's own
     * directory (`dirname(__FILE__) . '/'` or `__DIR__ . '/'`). A value may be
     * a single-quoted string, a double-quoted one without `$` or a backslash
     * (nothing PHP would expand), a number, true/false/null, `__DIR__` or
     * `__FILE__`, joined with `.`. After them only the standard closing lines
     * of wp-config.php may follow: `if (!defined('ABSPATH'))` defining ABSPATH
     * as `dirname(__FILE__) . '/'` or `__DIR__ . '/'` (with or without braces),
     * then `require_once ABSPATH . 'wp-settings.php';` (with or without
     * parentheses). Any other call, condition, variable, include or text
     * outside the PHP tags and the content is not a config copy.
     *
     * @param string $content The file's content.
     * @return bool
     * @since  3.11.6
     */
    private static function holds_only_definitions(string $content): bool
    {
        if ('' === $content || !function_exists('token_get_all')) {
            return false;
        }

        $code = '';
        foreach (@token_get_all($content) as $token) {
            if (is_array($token)) {
                if (in_array($token[0], [T_COMMENT, T_DOC_COMMENT, T_WHITESPACE, T_OPEN_TAG, T_CLOSE_TAG], true)) {
                    continue;
                }
                if (T_INLINE_HTML === $token[0] && '' === trim($token[1])) {
                    continue;
                }
                $code .= $token[1];
            } else {
                $code .= $token;
            }
        }

        if ('' === $code) {
            return false;
        }

        $single = <<<'RE'
'(?:[^'\\]|\\.)*+'
RE;
        $double = <<<'RE'
"[^"\\$]*+"
RE;
        $scalar = '(?:' . $single . '|' . $double . '|-?\d+(?:\.\d+)?|true|false|null|__DIR__|__FILE__)';
        $value  = $scalar . '(?:\.' . $scalar . ')*+';

        // The closing lines every wp-config.php ends with, and nothing looser:
        // ABSPATH set to this file's own directory when it is not yet set,
        // then wp-settings.php from there.
        $here    = '(?:dirname\(__FILE__\)|__DIR__)\.(?:\'/\'|"/")';
        $abspath = '(?:\'ABSPATH\'|"ABSPATH")';
        $define  = 'define\(' . $abspath . ',' . $here . '\);';
        $guard   = 'if\(!defined\(' . $abspath . '\)\)(?:' . $define . '|\{' . $define . '\})';
        $file    = '(?:\'wp-settings\.php\'|"wp-settings\.php")';
        $require = 'require_once(?:\(ABSPATH\.' . $file . '\)|ABSPATH\.' . $file . ');';

        // A defined name is one quoted constant name, never joined: 'AB'.'SPATH'
        // is ABSPATH. ABSPATH itself is taken only as this file's own
        // directory; pointed anywhere else (an upload, a phar://) the closing
        // require loads whatever lies there.
        //
        // The same goes for every other directory WordPress loads code or
        // translations from: set in a copy that ends in wp-settings.php, any
        // of them turns it into a loader, so a copy that sets one is not taken.
        $dirs    = '(?:ABSPATH|WP_CONTENT_DIR|WP_PLUGIN_DIR|WPMU_PLUGIN_DIR|PLUGINDIR|MUPLUGINDIR|WP_LANG_DIR|UPLOADS|TEMPLATEPATH|STYLESHEETPATH)';
        $name    = '(?:\'(?!' . $dirs . '\')[A-Za-z_][A-Za-z0-9_]*\'|"(?!' . $dirs . '")[A-Za-z_][A-Za-z0-9_]*")';
        $entry   = 'define\(' . $name . ',' . $value . '\);|' . $define . '|\$table_prefix=' . $value . ';';

        $pattern = '~^(?:' . $entry . ')++'
            . '(?:' . $guard . ')?(?:' . $require . ')?$~i';

        if (1 !== preg_match($pattern, $code)) {
            return false;
        }

        // No value names a stream wrapper (phar://, data://, ...), not even
        // one put together from pieces: adjacent literals joined, __DIR__ and
        // __FILE__ taken as the absolute paths they stand for.
        // A plain web address is the one exception: hosts' copies often carry
        // WP_HOME or WP_SITEURL, and http(s) cannot be included by a config
        // that may not touch the directory constants anyway.
        $joined = preg_replace(
            ['~(?:__DIR__|__FILE__)~i', '~[\'"]\.[\'"]~', '~(?<![a-z0-9.+\-])https?://~i'],
            ["'/'", '', ''],
            $code
        );

        return is_string($joined) && false === strpos($joined, '://');
    }

    /**
     * Whether a file in the installation root is one a hosting provider or a
     * firewall plugin puts there.
     *
     * Never by name alone (F12S-31). Wordfence's loader is expected while
     * Wordfence is installed and the file holds nothing but what Wordfence
     * writes there; a provider script only with a hash on HOSTING_FILE_HASHES.
     *
     * @param string        $relative  Installation-relative path.
     * @param string|null   $absolute  The file on disk. Taken from the installation root when null.
     * @param callable|null $installed Takes a folder name, returns whether that plugin is installed. Looked up on disk when null.
     * @param array|null    $hashes    SHA-256 => label of known provider files. HOSTING_FILE_HASHES when null.
     * @param string|null   $plugins   The plugin directory Wordfence's loader has to point into. PathMap::plugins_dir() when null.
     * @return bool True only for a bare name in the root, never for a path below it.
     * @since  3.11.4
     * @since  3.11.5 $plugins.
     */
    public static function is_hosting_root_file(string $relative, ?string $absolute = null, ?callable $installed = null, ?array $hashes = null, ?string $plugins = null): bool
    {
        $relative = ltrim(str_replace('\\', '/', $relative), '/');

        if ('' === $relative || false !== strpos($relative, '/')) {
            return false;
        }

        $name     = strtolower($relative);
        $absolute = $absolute ?? PathMap::abspath() . $relative;

        if ('wordfence-waf.php' === $name) {
            $installed = $installed ?? [self::class, 'folder_installed'];

            if (!$installed('wordfence')) {
                return false;
            }

            $bootstrap = self::wordfence_loader_target((string) @file_get_contents($absolute, false, null, 0, 8192));

            return null !== $bootstrap
                && self::is_wordfence_bootstrap($bootstrap, dirname($absolute), $plugins ?? PathMap::plugins_dir());
        }

        foreach (self::HOSTING_ROOT_PATTERNS as $pattern) {
            if (1 === preg_match($pattern, $name)) {
                $hash = is_file($absolute) ? (string) @hash_file('sha256', $absolute) : '';

                return '' !== $hash && isset(($hashes ?? self::HOSTING_FILE_HASHES)[$hash]);
            }
        }

        return false;
    }

    /**
     * Does this content say nothing but what Wordfence writes into wordfence-waf.php?
     *
     * Read as PHP tokens with comments and whitespace dropped: one block that
     * loads a `wordfence/waf/bootstrap.php` when it exists, after defining
     * WFWAF_* constants to plain strings. Anything else — another include, a
     * call, a variable — and the file is checked like any other. Where that
     * bootstrap.php lies is for {@see self::is_wordfence_bootstrap()} to judge.
     *
     * @param string $content The file's content.
     * @return string|null The path expression it loads, as written (a literal,
     *                     optionally after `__DIR__.`); null when the content
     *                     is anything but that block.
     */
    private static function wordfence_loader_target(string $content): ?string
    {
        if ('' === $content || !function_exists('token_get_all')) {
            return null;
        }

        $code = '';
        foreach (@token_get_all($content) as $token) {
            if (is_array($token)) {
                if (in_array($token[0], [T_COMMENT, T_DOC_COMMENT, T_WHITESPACE, T_OPEN_TAG, T_CLOSE_TAG], true)) {
                    continue;
                }
                $code .= $token[1];
            } else {
                $code .= $token;
            }
        }

        // A literal without anything PHP would expand: single quotes, or
        // double quotes without $, { or a backslash.
        $literal   = "(?:'[^'\\\\]*'|\"[^\"\\\\\$\\{]*\")";
        $bootstrap = "(?:__DIR__\\.)?(?:'[^'\\\\]*/wordfence/waf/bootstrap\\.php'|\"[^\"\\\\\$\\{]*/wordfence/waf/bootstrap\\.php\")";
        $value     = "(?:__DIR__\\.)?{$literal}";

        $pattern = '~^if\\(file_exists\\((' . $bootstrap . ')\\)\\)\\{'
            . '(?:define\\((?:\'WFWAF_[A-Z_]+\'|"WFWAF_[A-Z_]+"),' . $value . '\\);)*'
            . '(?:include_once|require_once|include|require)\\(?\\1\\)?;'
            . '\\}$~';

        return 1 === preg_match($pattern, $code, $match) ? $match[1] : null;
    }

    /**
     * Whether the path a loader includes is Wordfence's own bootstrap.php.
     *
     * The name alone says nothing: `…/uploads/x/wordfence/waf/bootstrap.php`
     * ends the same way. It has to be the file in this installation's plugin
     * directory, written without `.` or `..` segments that could lead out of it.
     *
     * @param string $expression What the loader includes, as returned by wordfence_loader_target().
     * @param string $dir        The directory of the loader, which `__DIR__` stands for.
     * @param string $plugins    The plugin directory.
     * @return bool
     * @since  3.11.5
     */
    private static function is_wordfence_bootstrap(string $expression, string $dir, string $plugins): bool
    {
        if ('' === $plugins) {
            return false;
        }

        $relative = 0 === strpos($expression, '__DIR__.');
        $literal  = $relative ? substr($expression, strlen('__DIR__.')) : $expression;
        $path     = substr($literal, 1, -1);

        if ($relative) {
            $path = PathMap::normalise($dir) . $path;
        }

        $path = str_replace('\\', '/', $path);

        foreach (explode('/', $path) as $segment) {
            if ('.' === $segment || '..' === $segment) {
                return false;
            }
        }

        $expected = PathMap::normalise($plugins) . '/wordfence/waf/bootstrap.php';

        if ($path === $expected) {
            return true;
        }

        // The plugin directory reached through a link: Wordfence writes the
        // path PHP resolved, which may not be the one WordPress was given.
        $real_path     = @realpath($path);
        $real_expected = @realpath($expected);

        return false !== $real_path && false !== $real_expected && $real_path === $real_expected;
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

            foreach (self::FRAMEWORK_CLASSES[$directory] ?? [] as $class) {
                if (class_exists($class, false)) {
                    return true;
                }
            }

            return self::any_installed($folders, $installed);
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

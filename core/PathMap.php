<?php
/**
 * @package Forge12Security
 * @since   3.7.3
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Translates between a file on disk and the short path this plugin stores.
 *
 * Everything the scanner records — `f12sec_file_checksums`, `f12sec_file_inventory`,
 * quarantine entries, findings in the REST API, the paths shown on screen — is a
 * short path such as `wp-content/plugins/akismet/akismet.php`. Two lines of
 * arithmetic produced it, in thirty places:
 *
 *     $relative = str_replace(ABSPATH, '', $absolute);
 *     $absolute = ABSPATH . $relative;
 *
 * That is right for the WordPress core, and wrong for everything else, because
 * `wp-content` does not have to sit below ABSPATH. WordPress supports moving it
 * (`WP_CONTENT_DIR` in wp-config.php), managed hosts and multi-site setups do
 * move it, and on those installations the subtraction simply does not match:
 * the "relative" path stays absolute, the row is written that way, and every
 * lookup afterwards is against a key nothing else produces. The wordpress.org
 * review of 2026-09-10 raised this against 74 places in the code.
 *
 * ## What this class promises
 *
 * **On every installation that works today, it returns byte for byte what the
 * arithmetic above returned.** That is not a hope, it is the shape of the code:
 * when a path lies below ABSPATH — which on a standard installation is true of
 * `wp-content`, of the plugin directory, of everything — the ABSPATH branch is
 * taken and nothing else runs. A renamed content directory keeps producing the
 * name it produces today. No stored row changes meaning, so there is nothing to
 * migrate and nothing gets reported as new.
 *
 * The rest only comes into play where the old arithmetic produced nonsense: a
 * root that lies outside ABSPATH gets a stable name of its own, and that name
 * is the one every other installation already uses — `wp-content/plugins/…`
 * rather than `/srv/content/plugins/…`. That is also how this codebase already
 * identifies a plugin everywhere else, so a relocated installation ends up
 * speaking the same vocabulary as every other one, rather than its own.
 *
 * A path that belongs to neither is handed back untouched, which again is what
 * `str_replace()` did with it.
 *
 * @since 3.7.3
 */
final class PathMap
{
    /**
     * Roots outside ABSPATH, longest absolute path first.
     *
     * Empty on a standard installation, and that is the point.
     *
     * @var array<string, string>|null Prefix => absolute directory, no trailing slash.
     */
    private static ?array $outside = null;

    /**
     * Forward slashes, no trailing one.
     *
     * @param string $path Any path.
     * @return string The same path, comparable.
     * @since  3.7.3
     */
    public static function normalise(string $path): string
    {
        return rtrim(str_replace('\\', '/', $path), '/');
    }

    /**
     * The WordPress root, normalised, with one trailing slash.
     *
     * @return string ABSPATH, comparable.
     * @since  3.7.3
     */
    public static function root(): string
    {
        return self::normalise(self::abspath()) . '/';
    }

    /*
     * The four accessors below are the only place in this plugin that reads
     * ABSPATH, WP_CONTENT_DIR, WP_PLUGIN_DIR and WPMU_PLUGIN_DIR.
     *
     * The handbook asks plugins to use functions rather than these constants,
     * and for URLs and for a plugin's own files that is what this plugin does.
     * For the directories a file scanner has to walk there is no function:
     * content_url() and plugins_url() return addresses, get_home_path() returns
     * the site root rather than the WordPress root, and core itself builds
     * every one of these paths from the constants (wp-includes/default-constants.php,
     * wp-includes/plugin.php). Reading them here, once, and nowhere else keeps
     * that dependency in one reviewed place.
     *
     * Each one returns the constant verbatim, so replacing a direct use with
     * one of these changes nothing about the path that comes out.
     */

    /**
     * The WordPress root exactly as WordPress defines it.
     *
     * @return string ABSPATH, with its trailing slash.
     * @since  3.7.6
     */
    public static function abspath(): string
    {
        return ABSPATH;
    }

    /**
     * The content directory exactly as WordPress defines it.
     *
     * @return string WP_CONTENT_DIR, no trailing slash.
     * @since  3.7.6
     */
    public static function content_dir(): string
    {
        return defined('WP_CONTENT_DIR') ? WP_CONTENT_DIR : '';
    }

    /**
     * The plugin directory exactly as WordPress defines it.
     *
     * @return string WP_PLUGIN_DIR, no trailing slash.
     * @since  3.7.6
     */
    public static function plugins_dir(): string
    {
        return defined('WP_PLUGIN_DIR') ? WP_PLUGIN_DIR : '';
    }

    /**
     * The must-use plugin directory exactly as WordPress defines it.
     *
     * @return string WPMU_PLUGIN_DIR, no trailing slash.
     * @since  3.7.6
     */
    public static function mu_plugins_dir(): string
    {
        return defined('WPMU_PLUGIN_DIR') ? WPMU_PLUGIN_DIR : '';
    }

    /**
     * The file WordPress reads its configuration from.
     *
     * The same search wp-load.php makes: beside WordPress, or one level up as
     * long as that level is not itself another WordPress installation.
     *
     * @return string Absolute path; the first candidate when neither exists.
     * @since  3.7.6
     */
    public static function wp_config(): string
    {
        $beside = self::abspath() . 'wp-config.php';

        if (file_exists($beside)) {
            return $beside;
        }

        $above = dirname(self::abspath());

        if (file_exists($above . '/wp-config.php') && !file_exists($above . '/wp-settings.php')) {
            return $above . '/wp-config.php';
        }

        return $beside;
    }

    /**
     * The site root: where .htaccess and .user.ini belong.
     *
     * get_home_path() is WordPress's answer, and core writes its own rewrite
     * rules there. It differs from ABSPATH when WordPress lives in a folder of
     * its own — and then a directive beside ABSPATH never covers the site's
     * front page. get_home_path() reads the running script's path, which is
     * meaningless under WP-CLI and cron; there the same subtraction is made
     * from the two URLs directly.
     *
     * @return string Absolute path with forward slashes and a trailing slash.
     * @since  3.7.6
     */
    public static function home_dir(): string
    {
        $cli = (defined('WP_CLI') && WP_CLI) || wp_doing_cron();

        if (!$cli) {
            if (!function_exists('get_home_path')) {
                require_once self::abspath() . 'wp-admin/includes/file.php';
            }

            return trailingslashit(str_replace('\\', '/', get_home_path()));
        }

        $root    = self::root();
        $home    = set_url_scheme((string) get_option('home'), 'http');
        $siteurl = set_url_scheme((string) get_option('siteurl'), 'http');

        if ('' === $home || 0 === strcasecmp($home, $siteurl)) {
            return $root;
        }

        $relative = trim(str_ireplace($home, '', $siteurl), '/');

        if ('' !== $relative && str_ends_with(rtrim($root, '/'), '/' . $relative)) {
            return substr(rtrim($root, '/'), 0, -strlen($relative));
        }

        return $root;
    }

    /**
     * The roots that do not lie below ABSPATH, with the name each one gets.
     *
     * The names are the ones this plugin has always used for these places, so a
     * relocated installation stores what an ordinary one stores.
     *
     * @return array<string, string> Prefix => absolute directory.
     * @since  3.7.3
     */
    public static function outside_roots(): array
    {
        if (null !== self::$outside) {
            return self::$outside;
        }

        $root = self::root();

        $candidates = [
            // Longest first: the plugin directory can be moved on its own, and
            // when it is, it has to win over the content directory it is
            // normally inside.
            'wp-content/plugins'    => self::plugins_dir(),
            'wp-content/mu-plugins' => self::mu_plugins_dir(),
            'wp-content'            => self::content_dir(),
        ];

        $found = [];

        foreach ($candidates as $prefix => $directory) {
            if ('' === $directory) {
                continue;
            }

            $normalised = self::normalise($directory);

            if ('' === $normalised) {
                continue;
            }

            // Below ABSPATH means the plain subtraction already handles it, and
            // handling it here instead would change what is stored on an
            // installation that has simply renamed its content directory.
            if (0 === strpos($normalised . '/', $root)) {
                continue;
            }

            $found[$prefix] = $normalised;
        }

        // Longest absolute path first, so a plugin directory inside a relocated
        // content directory is recognised as the plugin directory.
        uasort($found, static function (string $a, string $b): int {
            return strlen($b) <=> strlen($a);
        });

        self::$outside = $found;

        return self::$outside;
    }

    /**
     * Does this installation keep anything outside the WordPress root?
     *
     * @return bool True when at least one root had to be mapped.
     * @since  3.7.3
     */
    public static function has_outside_roots(): bool
    {
        return [] !== self::outside_roots();
    }

    /**
     * The short path for a file on disk.
     *
     * @param string $absolute A path on disk.
     * @return string The stored form, or the path unchanged when it belongs to
     *                no root of this installation.
     * @since  3.7.3
     */
    public static function to_relative(string $absolute): string
    {
        $path = str_replace('\\', '/', $absolute);
        $root = self::root();

        if (0 === strpos($path, $root)) {
            return ltrim(substr($path, strlen($root)), '/');
        }

        foreach (self::outside_roots() as $prefix => $directory) {
            if ($path === $directory) {
                return $prefix;
            }

            if (0 === strpos($path, $directory . '/')) {
                return $prefix . '/' . ltrim(substr($path, strlen($directory) + 1), '/');
            }
        }

        // Neither below the root nor below a mapped one. Handing it back
        // untouched is what str_replace() did, and the callers that care
        // already recognise a path that did not shorten.
        return $absolute;
    }

    /**
     * The file on disk for a short path.
     *
     * @param string $relative A stored path.
     * @return string The absolute path.
     * @since  3.7.3
     */
    public static function to_absolute(string $relative): string
    {
        $path = str_replace('\\', '/', $relative);

        // Rows written before 3.7.3 on a relocated installation are absolute,
        // because the subtraction that should have shortened them did not
        // match. Prefixing ABSPATH to one of those produces a path that cannot
        // exist; handing it back is at least the file that was meant.
        if (self::is_absolute($path)) {
            return $path;
        }

        foreach (self::outside_roots() as $prefix => $directory) {
            if ($path === $prefix) {
                return $directory;
            }

            if (0 === strpos($path, $prefix . '/')) {
                return $directory . '/' . substr($path, strlen($prefix) + 1);
            }
        }

        return self::root() . ltrim($path, '/');
    }

    /**
     * Every directory a full file scan has to start from.
     *
     * ABSPATH alone is enough on a standard installation. Where a root was
     * moved out, walking only ABSPATH means the content directory — the one
     * place a compromise actually lands — is never looked at, and the scan
     * reports a clean result because it never went there.
     *
     * @return string[] Absolute directories, no trailing slash, none inside another.
     * @since  3.7.3
     */
    public static function scan_roots(): array
    {
        $roots = [rtrim(self::root(), '/')];

        // Shortest first here, the other way round from outside_roots():
        // folding a list of directories into the outermost ones only works
        // if the outermost is seen first. Longest-first would add
        // /srv/content/plugins and then fail to notice that /srv/content
        // swallows it, and the plugin directory would be walked twice.
        $candidates = self::outside_roots();
        usort($candidates, static function (string $a, string $b): int {
            return strlen($a) <=> strlen($b);
        });

        foreach ($candidates as $directory) {
            foreach ($roots as $known) {
                if ($directory === $known || 0 === strpos($directory . '/', $known . '/')) {
                    continue 2;
                }
            }

            $roots[] = $directory;
        }

        return $roots;
    }

    /**
     * Is this a path from the root of a filesystem rather than a stored one?
     *
     * to_relative() hands back a path it could not place, so this is how a
     * caller asks whether it was placed: a stored path never begins at the
     * root of a filesystem.
     *
     * @param string $path Any path.
     * @return bool True for /srv/x and for C:/srv/x.
     * @since  3.7.3
     */
    public static function is_absolute(string $path): bool
    {
        $path = str_replace('\\', '/', $path);

        return 0 === strpos($path, '/') || 1 === preg_match('#^[A-Za-z]:/#', $path);
    }

    /**
     * Forget the worked-out roots, or put a set of them in place.
     *
     * Only the tests need this, and they need it because there is no other
     * way in: the answer comes from constants, constants cannot be changed
     * inside a request, and a test that cannot produce a relocated
     * installation cannot show that this class handles one.
     *
     * @param array<string, string>|null $override Prefix => absolute directory,
     *                                             or null to work them out again.
     * @return void
     * @since  3.7.3
     */
    public static function reset(?array $override = null): void
    {
        if (null === $override) {
            self::$outside = null;

            return;
        }

        $normalised = [];

        foreach ($override as $prefix => $directory) {
            $normalised[trim((string) $prefix, '/')] = self::normalise((string) $directory);
        }

        uasort($normalised, static function (string $a, string $b): int {
            return strlen($b) <=> strlen($a);
        });

        self::$outside = $normalised;
    }
}

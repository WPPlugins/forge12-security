<?php
/**
 * @package Forge12Security
 * @since   3.7.6
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Takes the pre-WordPress loader out again.
 *
 * Extended Protection installs an `auto_prepend_file` directive in `.user.ini`
 * or `.htaccess` and a loader plus its configuration under uploads/. This class
 * only ever removes those — it writes no loader and no configuration — so it
 * ships in every build, including the one for the plugin directory, which
 * leaves Extended Protection itself out.
 *
 * ## The order matters
 *
 * PHP-FPM caches `.user.ini` for `user_ini.cache_ttl` seconds, five minutes by
 * default. A loader deleted in the same breath as its directive is therefore
 * still named by `auto_prepend_file` for up to five minutes, and a missing
 * prepend file is a fatal error on every request to the site. Until 3.7.6 the
 * uninstall did exactly that.
 *
 * So: the directive goes first, then the configuration — without it the loader
 * returns on its first line and does nothing — and the loader itself only once
 * the cache has certainly expired.
 *
 * @since 3.7.6
 */
final class PrependCleanup
{
    /** Cron event that deletes the loader once `.user.ini` is out of every cache. */
    public const CRON_HOOK = 'f12sec_prepend_loader_cleanup';

    private const USER_INI_BLOCK = '/; BEGIN F12 Security.*?; END F12 Security\s*/s';
    private const HTACCESS_BLOCK = '/# BEGIN F12 Security Extended.*?# END F12 Security Extended\s*/s';

    /** Names the loader and its configuration have had. */
    private const LOADER_FILE = 'waf-loader.php';
    private const CONFIG_FILE = 'waf-loader-config.php';

    /**
     * Register the delayed deletion.
     *
     * @return void
     * @since  3.7.6
     */
    public static function boot(): void
    {
        add_action(self::CRON_HOOK, [self::class, 'delete_loaders']);
    }

    /**
     * Where a directive can have been written.
     *
     * The site root since 3.7.6, the WordPress root before. Both are checked,
     * because an installation that was set up earlier has it in the old place.
     *
     * @return string[] Directories with a trailing slash, no duplicates.
     * @since  3.7.6
     */
    public static function directive_dirs(): array
    {
        return array_values(array_unique([
            trailingslashit(PathMap::home_dir()),
            PathMap::root(),
        ]));
    }

    /**
     * Where the loader and its configuration can have been written.
     *
     * @param string|null $plugin_dir This plugin's folder, for callers that run
     *                                without the plugin loaded (uninstall.php).
     * @return string[] Directories with a trailing slash.
     * @since  3.7.6
     */
    public static function loader_dirs(?string $plugin_dir = null): array
    {
        $uploads = trailingslashit((string) (wp_upload_dir()['basedir'] ?? ''));
        $dirs    = [
            $uploads . 'f12-security/waf/',
            $uploads . 'forge12-security/waf/',
        ];

        // Before 3.5.0 the pair lived in the plugin folder itself.
        $plugin_dir = $plugin_dir ?? (defined('F12_SECURITY_DIR') ? F12_SECURITY_DIR : null);

        if (null !== $plugin_dir) {
            $dirs[] = trailingslashit($plugin_dir);
        }

        return $dirs;
    }

    /**
     * Remove this plugin's block from the text of a `.user.ini`.
     *
     * @param string $content The file as read.
     * @return string The file without the block.
     * @since  3.7.6
     */
    public static function strip_user_ini(string $content): string
    {
        return (string) preg_replace(self::USER_INI_BLOCK, '', $content);
    }

    /**
     * Remove this plugin's Extended Protection block from an `.htaccess`.
     *
     * @param string $content The file as read.
     * @return string The file without the block.
     * @since  3.7.6
     */
    public static function strip_htaccess(string $content): string
    {
        return (string) preg_replace(self::HTACCESS_BLOCK, '', $content);
    }

    /**
     * Take every directive out.
     *
     * @return bool True when a `.user.ini` directive was removed, which is the
     *              case that has to wait for the cache.
     * @since  3.7.6
     */
    public static function remove_directives(): bool
    {
        $user_ini_removed = false;

        foreach (self::directive_dirs() as $dir) {
            if (self::strip_file($dir . '.user.ini', [self::class, 'strip_user_ini'])) {
                $user_ini_removed = true;
            }

            self::strip_file($dir . '.htaccess', [self::class, 'strip_htaccess']);
        }

        return $user_ini_removed;
    }

    /**
     * Take Extended Protection out completely, in the order that keeps the site up.
     *
     * @return void
     * @since  3.7.6
     */
    public static function retire(): void
    {
        $wait = self::remove_directives();

        foreach (self::loader_dirs() as $dir) {
            if (file_exists($dir . self::CONFIG_FILE)) {
                wp_delete_file($dir . self::CONFIG_FILE);
            }
        }

        if (!$wait) {
            self::delete_loaders();

            return;
        }

        wp_clear_scheduled_hook(self::CRON_HOOK);
        wp_schedule_single_event(time() + self::cache_ttl() + MINUTE_IN_SECONDS, self::CRON_HOOK);
    }

    /**
     * Delete the loaders. Harmless on its own: without a configuration a loader
     * does nothing, and without a directive nothing runs it.
     *
     * @return void
     * @since  3.7.6
     */
    public static function delete_loaders(): void
    {
        foreach (self::loader_dirs() as $dir) {
            if (file_exists($dir . self::LOADER_FILE)) {
                wp_delete_file($dir . self::LOADER_FILE);
            }
        }
    }

    /**
     * How long PHP may keep serving an old `.user.ini`.
     *
     * @return int Seconds.
     * @since  3.7.6
     */
    private static function cache_ttl(): int
    {
        $ttl = (int) ini_get('user_ini.cache_ttl');

        return $ttl > 0 ? $ttl : 300;
    }

    /**
     * Rewrite a file through a stripping callback, when that changes anything.
     *
     * @param string   $path  Absolute path.
     * @param callable $strip Returns the content without our block.
     * @return bool True when the file was changed.
     * @since  3.7.6
     */
    private static function strip_file(string $path, callable $strip): bool
    {
        if (!is_readable($path)) {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local server configuration file.
        $content = file_get_contents($path);

        if (false === $content) {
            return false;
        }

        $stripped = $strip($content);

        if ($stripped === $content) {
            return false;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- runs from cron and uninstall, where WP_Filesystem may have no credentials to ask for.
        return false !== file_put_contents($path, trim($stripped) . "\n");
    }
}

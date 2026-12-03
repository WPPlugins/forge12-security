<?php

/**
 * @package Forge12Security
 * @since   3.11.5
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * The default file and folder modes WordPress' filesystem classes rely on.
 *
 * FS_CHMOD_FILE and FS_CHMOD_DIR are defined by WP_Filesystem() and nowhere
 * else. WP_Filesystem_Direct reads them itself whenever it is given no mode:
 * put_contents() and copy() pass a missing mode on to chmod(), mkdir() falls
 * back to FS_CHMOD_DIR. A page view, a cron run or WP-CLI that never called
 * WP_Filesystem() then ends in a fatal error, after the file was written.
 *
 * WP_Filesystem() itself is not the answer for the vault: it may pick FTP or
 * SSH, which has no credentials outside a form, and it defines the modes only
 * after it has connected. So the modes are defined the way it defines them.
 *
 * @package Forge12Security
 * @since   3.11.5
 */
final class FilesystemModes
{
    /**
     * Define FS_CHMOD_DIR and FS_CHMOD_FILE as WP_Filesystem() would, unless
     * a site or WP_Filesystem() has already done so.
     *
     * @return void
     * @since  3.11.5
     */
    public static function ensure(): void
    {
        $root = PathMap::abspath();

        if (!defined('FS_CHMOD_DIR')) {
            define('FS_CHMOD_DIR', (self::perms($root) & 0777 | 0755));
        }

        if (!defined('FS_CHMOD_FILE')) {
            define('FS_CHMOD_FILE', (self::perms($root . 'index.php') & 0777 | 0644));
        }
    }

    /**
     * The permission bits of a path, 0 where they cannot be read.
     *
     * Where WordPress' fileperms() would warn and yield false, the result is
     * the same: only the base mode 0755 or 0644 remains.
     *
     * @param string $path Absolute path.
     * @return int
     */
    private static function perms(string $path): int
    {
        $perms = file_exists($path) ? fileperms($path) : false;

        return false === $perms ? 0 : $perms;
    }
}

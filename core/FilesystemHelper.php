<?php

/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Trait providing convenience methods for WordPress filesystem operations.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
trait FilesystemHelper
{
    /**
     * Retrieve the WordPress filesystem instance, initializing it if necessary.
     *
     * @return \WP_Filesystem_Base|null The filesystem instance or null on failure.
     * @since 1.0.0
     */
    protected function get_filesystem(): ?\WP_Filesystem_Base
    {
        global $wp_filesystem;

        // An object set up elsewhere comes back below without WP_Filesystem()
        // having run here, and the direct class reads the modes itself.
        FilesystemModes::ensure();

        // WP_Filesystem() assigns the global before it knows whether the
        // method works, and leaves it there when it does not: an FTP method on
        // a server without the FTP extension, or without credentials. Writing
        // through such an object ends the request with a fatal error, on every
        // request, since this runs at startup. An object that carries errors
        // is no filesystem.
        if ($wp_filesystem instanceof \WP_Filesystem_Base) {
            return self::usable($wp_filesystem) ? $wp_filesystem : null;
        }

        require_once ABSPATH . 'wp-admin/includes/file.php';

        if (WP_Filesystem() && self::usable($wp_filesystem)) {
            return $wp_filesystem;
        }

        return null;
    }

    /**
     * Whether a filesystem object came up without errors.
     *
     * @param \WP_Filesystem_Base $fs The filesystem object.
     * @return bool
     * @since  3.7.16
     */
    private static function usable(\WP_Filesystem_Base $fs): bool
    {
        return !($fs->errors instanceof \WP_Error && $fs->errors->has_errors());
    }

    /**
     * Read the contents of a file using the WordPress filesystem API.
     *
     * @param string $file The absolute path to the file.
     * @return string|null The file contents or null if the file does not exist or cannot be read.
     * @since 1.0.0
     */
    protected function fs_get_contents(string $file): ?string
    {
        $fs = $this->get_filesystem();

        if ($fs && $fs->exists($file)) {
            $content = $fs->get_contents($file);
            return $content !== false ? $content : null;
        }

        return null;
    }

    /**
     * Write contents to a file using the WordPress filesystem API.
     *
     * @param string $file    The absolute path to the file.
     * @param string $content The content to write.
     * @return bool True on success, false on failure.
     * @since 1.0.0
     */
    protected function fs_put_contents(string $file, string $content): bool
    {
        $fs = $this->get_filesystem();

        if ($fs) {
            // get_filesystem() has made sure FS_CHMOD_FILE exists. Passing
            // false instead does not help: the direct class then reads the
            // constant itself.
            return $fs->put_contents($file, $content, \FS_CHMOD_FILE);
        }

        return false;
    }

    /**
     * Check whether a file exists using the WordPress filesystem API.
     *
     * @param string $file The absolute path to the file.
     * @return bool True if the file exists, false otherwise.
     * @since 1.0.0
     */
    protected function fs_exists(string $file): bool
    {
        $fs = $this->get_filesystem();

        if ($fs) {
            return $fs->exists($file);
        }

        return false;
    }
}

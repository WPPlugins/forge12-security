<?php
/**
 * @package Forge12Security
 * @since   3.7.7
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Whether Forge12 Security Pro is part of this site.
 *
 * Some features live in Pro only, and Free cleans up after them when Pro is
 * gone: the loader that runs before WordPress, and the rules in the site
 * root's .htaccess. "Gone" has to mean that the administrator switched Pro
 * off, not that this one request happened to run without it. While an update
 * replaces Pro's files, WordPress still lists it as active but cannot load it;
 * cleaning up then would remove protection nobody asked to remove.
 *
 * @since 3.7.7
 */
final class ProPresence
{
    /** Pro's main file, whatever its folder is called. */
    private const MAIN_FILE = '/forge12-security-pro.php';

    /**
     * Is Pro running, or listed as active?
     *
     * @return bool
     * @since  3.7.7
     */
    public static function active(): bool
    {
        if (defined('F12_SECURITY_PRO')) {
            return true;
        }

        $listed = (array) get_option('active_plugins', []);

        if (is_multisite()) {
            $listed = array_merge($listed, array_keys((array) get_site_option('active_sitewide_plugins', [])));
        }

        foreach ($listed as $basename) {
            if (is_string($basename) && str_ends_with($basename, self::MAIN_FILE)) {
                return true;
            }
        }

        return false;
    }
}

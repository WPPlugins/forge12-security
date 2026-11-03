<?php
/**
 * @package Forge12Security
 * @since   3.9.12
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * File names that only malware uses.
 *
 * A script WordPress never shipped, in its own directories, is reported as
 * "not part of WordPress core". That is the right statement for a file nobody
 * can name, and too weak for one that two unrelated installations turned up
 * with under the same names: a hidden loader called `.ht<random>.appconfig.php`
 * next to an `it-api.php` or `wp-itapi.php`. Apache refuses to serve names that
 * start with `.ht`, but only for the file's own name; nothing in WordPress, a
 * theme or a plugin has any reason to create a PHP file with one.
 *
 * The rules are about the name and the place, never the content, so a file
 * is named as what it is without being opened.
 *
 * @since 3.9.12
 */
final class KnownBadFiles
{
    /**
     * The directories where a bare name is judged: the installation root and WordPress's own two.
     *
     * Below wp-content a plugin may call a file anything, so a bare name is
     * not evidence there.
     */
    private const CORE_PLACES = ['', 'wp-admin', 'wp-includes'];

    /** Names that count in the core places only. */
    private const CORE_NAMES = ['it-api.php', 'wp-itapi.php'];

    /**
     * Which rule, if any, a file name matches.
     *
     * @param string $relative Installation-relative path.
     * @return string The name of the rule, or '' when the name says nothing.
     * @since  3.9.12
     */
    public static function rule_for(string $relative): string
    {
        $relative = ltrim(str_replace('\\', '/', $relative), '/');
        $name     = strtolower(basename($relative));
        $dir      = strtolower(trim(dirname($relative), './'));

        // A hidden name with a script extension, wherever it sits.
        if (1 === preg_match('/^\.ht[a-z0-9]{3,12}\.appconfig\.php$/', $name)) {
            return 'Backdoor - hidden .ht*.appconfig.php loader';
        }

        if (in_array($dir, self::CORE_PLACES, true) && in_array($name, self::CORE_NAMES, true)) {
            return 'Backdoor - it-api / wp-itapi dropper name';
        }

        return '';
    }
}

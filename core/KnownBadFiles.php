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
 * The list is empty on purpose. From 3.9.12 it named `it-api.php`, `wp-itapi.php`
 * and a hidden `.ht<random>.appconfig.php`, on the strength of the name alone and
 * of two installations that had all three. Both turned out to be files the hosting
 * providers of those installations put there (see {@see KnownArtifacts}), and the
 * rule reported them as critical malware and offered them for the block list.
 *
 * A name belongs here only once the content of the file has been read and shown
 * to be malicious. A name is never evidence by itself: a place where several
 * unrelated installations share a hosting provider shares its files too.
 *
 * @since 3.9.12
 */
final class KnownBadFiles
{
    /**
     * Which rule, if any, a file name matches.
     *
     * @param string $relative Installation-relative path.
     * @return string The name of the rule, or '' when the name says nothing.
     * @since  3.9.12
     */
    public static function rule_for(string $relative): string
    {
        unset($relative);

        return '';
    }
}

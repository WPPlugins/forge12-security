<?php
/**
 * Taking this plugin's rules out of uploads/.htaccess again.
 *
 * The block that denies PHP in uploads has had two shapes: up to 3.11.4 a
 * marker followed by two <Files> sections with a blank line between them,
 * since then one <FilesMatch> section. Uninstall removed "from the marker to
 * the first blank line", which took only the first half of the old block and
 * left `<Files *.phtml>` behind.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

class UploadsHtaccess
{
    /** The line every version of the block starts with. */
    public const MARKER = '# Forge12 Security - Block PHP execution';

    /**
     * Remove every version of the block, and nothing the site owner wrote.
     *
     * The marker and the sections this plugin wrote under it — <Files *.php>,
     * <Files *.phtml> and <FilesMatch "(?i)\.(php…">, blank lines in between
     * allowed — go. A <Files> section of the site owner's that happens to
     * follow is a different opener and stays.
     *
     * @param string $content The current .htaccess content.
     * @return string The content without the plugin's block, trimmed.
     */
    public static function strip(string $content): string
    {
        $stripped = preg_replace(
            '/' . preg_quote(self::MARKER, '/') . '[^\r\n]*\R(?:\s*<(Files|FilesMatch)\s+(?:\*\.(?:php|phtml)>|"\(\?i\)\\\\\.\(php[^>]*>).*?<\/\1>)*\R*/s',
            '',
            $content
        );

        return trim(null === $stripped ? $content : $stripped);
    }
}

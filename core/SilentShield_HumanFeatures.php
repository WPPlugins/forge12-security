<?php
/**
 * The two coarse features reported for a login the service judged human.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * Browser family and main language, each reduced to a short closed vocabulary.
 *
 * Nothing here can single a visitor out: the family is one of six words and
 * the language is two or three letters. The User-Agent and the address are
 * read only to be reduced, in the visitor's own request, and neither is kept
 * or passed on. The send path never sees them (SilentShieldNoRawDataTest).
 */
final class SilentShield_HumanFeatures
{
    /** The only values `ua_family` can take. */
    public const FAMILIES = ['chrome', 'firefox', 'safari', 'edge', 'opera', 'other'];

    /**
     * The features of the current request.
     *
     * @return array<string,string> `ua_family` and `lang`, each only when it could be read.
     */
    public static function from_request(): array
    {
        $features = [];

        $family = self::family(RequestInput::user_agent());
        if ('' !== $family) {
            $features['ua_family'] = $family;
        }

        $language = self::language(RequestInput::accept_language());
        if ('' !== $language) {
            $features['lang'] = $language;
        }

        return $features;
    }

    /**
     * Reduce a User-Agent to a browser family.
     *
     * Order matters: Edge and Opera say "Chrome" too, and Chrome says "Safari".
     *
     * @param string $user_agent The User-Agent header.
     * @return string One of FAMILIES, or '' for an empty header.
     */
    public static function family(string $user_agent): string
    {
        if ('' === trim($user_agent)) {
            return '';
        }

        if (preg_match('~\b(?:Edg|EdgA|EdgiOS|Edge)/~', $user_agent)) {
            return 'edge';
        }

        if (preg_match('~\b(?:OPR|OPT|Opera)\b|OPiOS/~', $user_agent)) {
            return 'opera';
        }

        if (preg_match('~\b(?:Firefox|FxiOS)/~', $user_agent)) {
            return 'firefox';
        }

        if (preg_match('~\b(?:Chrome|CriOS|Chromium)/~', $user_agent)) {
            return 'chrome';
        }

        if (preg_match('~\bSafari/~', $user_agent)) {
            return 'safari';
        }

        return 'other';
    }

    /**
     * Reduce an Accept-Language header to the first language, without the region.
     *
     * "de-DE,de;q=0.9,en;q=0.8" gives "de". A wildcard or anything that is not
     * two or three letters gives ''.
     *
     * @param string $header The Accept-Language header.
     * @return string Lower-case language code, or ''.
     */
    public static function language(string $header): string
    {
        $first = trim((string) strtok($header, ',;'));
        $code  = strtolower((string) strtok($first, '-_'));

        return 1 === preg_match('/^[a-z]{2,3}$/', $code) ? $code : '';
    }
}

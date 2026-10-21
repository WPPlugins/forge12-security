<?php
/**
 * Addresses on the SilentShield site a person can follow from the plugin.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * The service's pages are served per language: https://silentshield.io/<lang>/...
 * The plugin only ever links to them; nothing here is loaded in a browser.
 */
final class SilentShield_Links
{
    /** The site itself. */
    public const SITE = 'https://silentshield.io';

    /** The languages the service is published in; anything else falls back to English. */
    public const LANGUAGES = [
        'de', 'en', 'fr', 'es', 'it', 'nl', 'ja', 'sk', 'ko', 'pt',
        'el', 'pl', 'ro', 'cs', 'hu', 'sv', 'bg', 'da', 'fi', 'hr',
        'lt', 'sl', 'lv', 'et', 'mt',
    ];

    /**
     * The service's language for a WordPress locale.
     *
     * "de_DE", "de_DE_formal" and "de" all give "de"; "pt_BR" gives "pt"; a
     * language the service does not offer gives "en".
     *
     * @param string $locale A WordPress locale such as "fr_CA".
     * @return string One of LANGUAGES.
     */
    public static function language(string $locale): string
    {
        $code = strtolower((string) strtok(str_replace('-', '_', $locale), '_'));

        return in_array($code, self::LANGUAGES, true) ? $code : 'en';
    }

    /**
     * The page where a refused visitor asks for the block to be lifted, with the code filled in.
     *
     * @param string      $code   "<account_scope>.<fingerprint>", built by SilentShield_Gate.
     * @param string|null $locale Locale of the visitor; the site's when null.
     * @return string For example "https://silentshield.io/de/unblock?code=…".
     */
    public static function unblock(string $code, ?string $locale = null): string
    {
        return self::SITE . '/' . self::language($locale ?? determine_locale()) . '/unblock?code=' . rawurlencode($code);
    }

    /**
     * The address every link starts with, in the language of the signed-in person.
     *
     * @param string|null $locale Locale to use; the current user's when null.
     * @return string For example "https://silentshield.io/de".
     */
    public static function base(?string $locale = null): string
    {
        return self::SITE . '/' . self::language($locale ?? get_user_locale());
    }
}

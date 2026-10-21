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
 * Reads request values that have to be seen as they were sent.
 *
 * `sanitize_text_field()` is the right sanitiser for a value that is stored or
 * shown, and the wrong one for a value that is compared against a path or
 * matched by a firewall rule: it deletes percent-encoded octets (so
 * `/%77p-login.php` no longer equals anything) and it deletes tags (so a rule
 * looking for `<script` in a User-Agent never sees one).
 *
 * The sanitiser here is lossless instead: every byte that has no business in
 * the value as text — control characters, and anything that is not valid
 * UTF-8 — is percent-encoded. The result is printable, cannot carry a raw
 * control byte into a log or a comparison, and still holds every byte that was
 * sent, which the firewall recovers when it decodes the value for matching.
 *
 * Nothing returned from here is fit for output as it is. It is escaped where it
 * is printed, like any other value.
 *
 * @since 3.7.6
 */
final class RequestInput
{
    /** Longest value kept. Web servers refuse request lines far shorter than this. */
    private const MAX_LENGTH = 16384;

    /** The $_SERVER keys that hold part of the request URI. */
    private const URI_KEYS = ['REQUEST_URI', 'QUERY_STRING', 'SCRIPT_NAME'];

    /**
     * A URI component from $_SERVER: REQUEST_URI, QUERY_STRING or SCRIPT_NAME.
     *
     * A URI consists of printable ASCII only (RFC 3986), so here a space and
     * any byte above 0x7E are encoded as well — the form the value would have
     * had if the client had followed the standard. Existing percent-encoding is
     * left alone, so the value still compares equal to what WordPress builds.
     *
     * @param string $key One of the three keys named above.
     * @return string The sanitised value, or '' when absent or not allowed.
     * @since  3.7.6
     */
    public static function uri(string $key = 'REQUEST_URI'): string
    {
        if (!in_array($key, self::URI_KEYS, true) || !isset($_SERVER[$key]) || !is_string($_SERVER[$key])) {
            return '';
        }

        return self::encode('/[^\x21-\x7E]/', wp_unslash($_SERVER[$key]));
    }

    /**
     * The User-Agent as sent, for pattern matching.
     *
     * Markup is kept, because markup in a User-Agent is precisely what the
     * firewall rules for this header exist to find.
     *
     * @return string The sanitised value, or ''.
     * @since  3.7.6
     */
    public static function user_agent(): string
    {
        if (!isset($_SERVER['HTTP_USER_AGENT']) || !is_string($_SERVER['HTTP_USER_AGENT'])) {
            return '';
        }

        return self::for_matching(wp_unslash($_SERVER['HTTP_USER_AGENT']));
    }

    /**
     * The request method as sent.
     *
     * Not upper-cased: methods are case-sensitive, and a caller asking for GET
     * must not get a yes for "get". Anything outside printable ASCII is
     * encoded, as in a URI.
     *
     * @return string The sanitised value, or ''.
     */
    public static function method(): string
    {
        if (!isset($_SERVER['REQUEST_METHOD']) || !is_string($_SERVER['REQUEST_METHOD'])) {
            return '';
        }

        return self::encode('/[^\x21-\x7E]/', wp_unslash($_SERVER['REQUEST_METHOD']));
    }

    /**
     * The Accept header as sent, for matching.
     *
     * @return string The sanitised value, or ''.
     */
    public static function accept(): string
    {
        if (!isset($_SERVER['HTTP_ACCEPT']) || !is_string($_SERVER['HTTP_ACCEPT'])) {
            return '';
        }

        return self::for_matching(wp_unslash($_SERVER['HTTP_ACCEPT']));
    }

    /**
     * The Accept-Language header as sent, for matching.
     *
     * @return string The sanitised value, or ''.
     */
    public static function accept_language(): string
    {
        if (!isset($_SERVER['HTTP_ACCEPT_LANGUAGE']) || !is_string($_SERVER['HTTP_ACCEPT_LANGUAGE'])) {
            return '';
        }

        return self::for_matching(wp_unslash($_SERVER['HTTP_ACCEPT_LANGUAGE']));
    }

    /**
     * Any request value, prepared for pattern matching.
     *
     * Control characters are encoded; valid UTF-8 text stays as it is. A value
     * that is not valid UTF-8 has every byte above 0x7E encoded too, so that
     * no half of a multi-byte sequence reaches a regular expression or a log.
     *
     * @param mixed $value A value taken from the request.
     * @return string The sanitised value; '' for anything that is not scalar.
     * @since  3.7.6
     */
    public static function for_matching($value): string
    {
        if (!is_scalar($value)) {
            return '';
        }

        $value = (string) $value;

        $pattern = function_exists('mb_check_encoding') && mb_check_encoding($value, 'UTF-8')
            ? '/[\x00-\x1F\x7F]/'
            : '/[\x00-\x1F\x7F-\xFF]/';

        return self::encode($pattern, $value);
    }

    /**
     * Percent-encode every byte the pattern matches, then cap the length.
     *
     * @param string $pattern Single-byte character class.
     * @param string $value   The value.
     * @return string
     * @since  3.7.6
     */
    private static function encode(string $pattern, string $value): string
    {
        $encoded = (string) preg_replace_callback(
            $pattern,
            static fn(array $m): string => rawurlencode($m[0]),
            $value
        );

        return substr($encoded, 0, self::MAX_LENGTH);
    }
}

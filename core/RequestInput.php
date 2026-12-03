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
     * The requested path: no query, no fragment, percent-decoded exactly once.
     *
     * This is the path a web server hands to the file system and the one a
     * rule about "requests for /xmlrpc.php" means — `/%78mlrpc.php` is the
     * same request and has to compare equal. Decoded once, not repeatedly:
     * `%2541` becomes `%41`, as it does for the server, and not `A`.
     *
     * Lossless: after decoding, control bytes and invalid UTF-8 are encoded
     * again (see for_matching()), nothing is removed. An absolute-form request
     * line (scheme, host and path in one) is reduced to its path.
     *
     * @return string The path, starting with '/' when the request had one; '' when absent.
     * @since  3.11.5
     */
    public static function path(): string
    {
        $uri = self::uri('REQUEST_URI');

        if ('' === $uri) {
            return '';
        }

        $uri = (string) preg_replace('#^[a-z][a-z0-9+.\-]*://[^/?\#]*#i', '', $uri);
        $cut = strcspn($uri, '?#');
        $path = substr($uri, 0, $cut);

        return self::for_matching(self::remove_dot_segments(rawurldecode($path)));
    }

    /**
     * Resolve `.` and `..` segments (RFC 3986, section 5.2.4).
     *
     * Apache and nginx do this before they map a path to a file, REQUEST_URI
     * keeps the segments as sent: /wp-admin/./admin-ajax.php runs
     * admin-ajax.php, and a comparison against the unresolved path misses it.
     * Applied to the decoded path, so `%2e` counts as a dot, as it does for
     * the servers. Dots that are not a whole segment stay; nothing else in the
     * path is touched.
     *
     * @param string $path A decoded URL path.
     * @return string The path without dot segments.
     * @since  3.11.5
     */
    private static function remove_dot_segments(string $path): string
    {
        if (!preg_match('#(?:^|/)\.\.?(?:/|$)#', $path)) {
            return $path;
        }

        $input = $path;
        $output = '';

        while ('' !== $input) {
            if (str_starts_with($input, '../')) {
                $input = substr($input, 3);
            } elseif (str_starts_with($input, './')) {
                $input = substr($input, 2);
            } elseif (str_starts_with($input, '/./')) {
                $input = substr($input, 2);
            } elseif ('/.' === $input) {
                $input = '/';
            } elseif (str_starts_with($input, '/../')) {
                $input = substr($input, 3);
                $output = self::drop_last_segment($output);
            } elseif ('/..' === $input) {
                $input = '/';
                $output = self::drop_last_segment($output);
            } elseif ('.' === $input || '..' === $input) {
                $input = '';
            } else {
                $next = strpos($input, '/', 1);
                $segment = false === $next ? $input : substr($input, 0, $next);
                $output .= $segment;
                $input = (string) substr($input, strlen($segment));
            }
        }

        return $output;
    }

    /**
     * Remove the last segment and its preceding '/' from a path buffer.
     *
     * @param string $output The path built so far.
     * @return string
     * @since  3.11.5
     */
    private static function drop_last_segment(string $output): string
    {
        $slash = strrpos($output, '/');

        return false === $slash ? '' : substr($output, 0, $slash);
    }

    /**
     * The REST route WordPress will dispatch this request to, or ''.
     *
     * Resolved the way WP::parse_request() and rest_api_loaded() do it, in the
     * same order: `rest_route` from the POST body, else from the query string
     * (an empty value there means "no REST request", even on /wp-json/), else
     * from the /wp-json/… or /index.php/wp-json/… path — the latter only while
     * pretty permalinks are on, because only then are rewrite rules applied.
     * A path is matched raw first and decoded second, like WordPress does, and
     * the captured part is decoded the way parse_str() decodes it.
     *
     * Lower-cased, because WordPress matches routes with the `i` modifier: a
     * rule about /wp/v2/users that compared case-sensitively was a rule that
     * /wp/v2/USERS walked past. The trailing slash comes off (untrailingslashit()
     * in core); the bare prefix is the root route '/'.
     *
     * Lossless in the same sense as for_matching(): nothing is removed, control
     * bytes are encoded. A query string inside the route stays part of it — it
     * is part of what WordPress matches, not a second route.
     *
     * @return string The route, e.g. '/wp/v2/users', or '' for a request that is not a REST request.
     * @since  3.11.5
     */
    public static function rest_route(): string
    {
        $route = null;

        if (isset($_POST['rest_route'])) {
            $route = is_string($_POST['rest_route']) ? self::for_matching(wp_unslash($_POST['rest_route'])) : '';
        } elseif (isset($_GET['rest_route'])) {
            $route = is_string($_GET['rest_route']) ? self::for_matching(wp_unslash($_GET['rest_route'])) : '';
        } else {
            $route = self::rest_route_from_path();
        }

        // rest_api_loaded() asks empty(): '0' is no route either.
        if (null === $route || '' === $route || '0' === $route) {
            return '';
        }

        $route = untrailingslashit($route);

        return '' === $route ? '/' : strtolower($route);
    }

    /**
     * The route the REST rewrite rules would extract from the path, or null.
     *
     * @return string|null The decoded route, or null when the path is not a REST path.
     * @since  3.11.5
     */
    private static function rest_route_from_path(): ?string
    {
        if ('' === (string) get_option('permalink_structure')) {
            return null;
        }

        $uri = (string) preg_replace('#^[a-z][a-z0-9+.\-]*://[^/?\#]*#i', '', self::uri('REQUEST_URI'));
        $path = substr($uri, 0, strcspn($uri, '?#'));
        $path = trim($path, '/');

        // WordPress removes the home path before it applies the rules.
        $home = trim((string) wp_parse_url(home_url(), PHP_URL_PATH), '/');

        if ('' !== $home) {
            $path = trim((string) preg_replace('|^' . preg_quote($home, '|') . '|i', '', $path), '/');
        }

        $pattern = '#^(?:index\.php/)?' . preg_quote(rest_get_url_prefix(), '#') . '(?:/?$|/(.*))#';

        // Core tries the decoded path when the raw one matches no rule. The
        // capture then goes through parse_str(), which decodes it (again).
        if (preg_match($pattern, $path, $matches) || preg_match($pattern, urldecode($path), $matches)) {
            return self::for_matching('/' . urldecode($matches[1] ?? ''));
        }

        return null;
    }

    /**
     * SCRIPT_FILENAME as the server set it, for comparing against the disk.
     *
     * Checked, never changed: a string, not empty, of a length a path can
     * have, without a NUL byte. The name of a dropped file is the attacker's
     * to choose, and any rewriting makes the lookup miss — sanitize_text_field()
     * strips percent sequences, whitespace runs and anything shaped like a tag,
     * and for_matching() would encode a control byte or a Latin-1 name, both
     * of which a Linux file system accepts. A rewritten name is the name of a
     * file that does not exist, and the check asking about it says nothing.
     *
     * Slashes are removed only once WordPress has added them. wp_magic_quotes()
     * slashes $_SERVER after plugins_loaded, directly before it fires
     * `sanitize_comment_cookies`; an early caller (the block list, File Guard)
     * sees the value as the server sent it, and unslashing that took every
     * backslash out of a Windows path.
     *
     * Never output as it is; escape it where it is printed.
     *
     * @return string The path, or '' when absent or impossible.
     * @since  3.11.5
     */
    public static function script_filename(): string
    {
        if (!isset($_SERVER['SCRIPT_FILENAME']) || !is_string($_SERVER['SCRIPT_FILENAME'])) {
            return '';
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- A filesystem path set by the server, validated below and never output; see the docblock for why it must not be altered.
        $script = $_SERVER['SCRIPT_FILENAME'];

        if (did_action('sanitize_comment_cookies')) {
            $script = wp_unslash($script);
        }

        if ('' === $script || strlen($script) > 4096 || false !== strpos($script, "\0")) {
            return '';
        }

        return $script;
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

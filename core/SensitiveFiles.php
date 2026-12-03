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
 * Files a scanner action must handle differently from any other finding.
 *
 * Two kinds:
 *
 * - **Entry points.** The files WordPress starts through. Quarantining or
 *   deleting one does not clean a site, it ends it — and without wp-config.php
 *   WordPress offers its setup screen to the first visitor, who can point the
 *   site at a database of their own. An infected entry point is cleaned in
 *   place, never removed. Free cannot put a quarantined file back.
 * - **Files that hold credentials.** A configuration file is shown and
 *   exported with its secret values blacked out; a file that is nothing but
 *   secrets (.env, a database dump) is not shown or exported at all.
 *
 * @since 3.11.5
 */
final class SensitiveFiles
{
    /** The WP_Error code a refused quarantine or deletion carries. */
    public const PROTECTED_CODE = 'f12sec_protected_core_file';

    /** The WP_Error code a refused quarantine or deletion of a published original carries. */
    public const ORIGINAL_CODE = 'f12sec_published_original_file';

    /** What a blacked-out value is replaced with. */
    public const REDACTED = "'[redacted]'";

    /**
     * Entry points below the WordPress root.
     *
     * The same list FileBlock never blocks, without wp-config-sample.php:
     * WordPress never loads the sample, so removing an infected one is safe.
     */
    private const ENTRY_POINTS = [
        'index.php', 'wp-login.php', 'wp-cron.php', 'wp-comments-post.php', 'wp-signup.php',
        'wp-activate.php', 'wp-trackback.php', 'wp-links-opml.php', 'wp-mail.php', 'xmlrpc.php',
        'wp-load.php', 'wp-blog-header.php', 'wp-settings.php', 'wp-config.php',
        'wp-admin/admin-ajax.php', 'wp-admin/admin-post.php', 'wp-admin/index.php', 'wp-admin/admin.php',
    ];

    /**
     * Does WordPress start through this file?
     *
     * Compared on the path as given and on the resolved one, so neither a
     * symlink nor a "../" segment walks around the list.
     *
     * @param string $absolute Absolute path.
     * @return bool
     * @since  3.11.5
     */
    public static function is_entry_point(string $absolute): bool
    {
        $candidates = [PathMap::normalise($absolute)];
        $resolved = realpath($absolute);

        if (false !== $resolved) {
            $candidates[] = PathMap::normalise($resolved);
        }

        foreach ($candidates as $candidate) {
            if (in_array($candidate, self::protected_paths(), true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Every absolute path that counts as an entry point on this installation.
     *
     * @return string[] Normalised absolute paths.
     */
    private static function protected_paths(): array
    {
        $root = PathMap::root();
        $paths = [];

        foreach (self::ENTRY_POINTS as $relative) {
            $paths[] = $root . $relative;
        }

        // wp-load.php also reads the configuration one level above WordPress.
        $paths[] = PathMap::normalise(PathMap::wp_config());

        // With WordPress in a folder of its own, the site's front controller
        // is an index.php in the site root that requires wp-blog-header.php.
        $home = PathMap::home_dir();

        if ('' !== $home && $home !== $root) {
            $paths[] = $home . 'index.php';
        }

        return array_values(array_unique($paths));
    }

    /**
     * The words the screen shows when an entry point is refused.
     *
     * @return string
     * @since  3.11.5
     */
    public static function refusal_message(): string
    {
        return __('This file is one WordPress starts through. Quarantining or deleting it would take the site down, and without wp-config.php anyone could set the site up again. Clean it instead: open it with "View", remove the injected code, or replace it with a clean copy of the same WordPress version.', 'forge12-security');
    }

    /**
     * Why a file exactly as WordPress.org published it is not taken away.
     *
     * @return string Translated sentence for the screen.
     */
    public static function original_refusal_message(): string
    {
        return __('This file is exactly as WordPress.org published it, so there is no injected code in it to remove. Quarantining or deleting it would only break WordPress or the plugin or theme it belongs to. If it was reported, the report is a false alarm.', 'forge12-security');
    }

    /**
     * How a file that may hold credentials is to be treated.
     *
     * @param string $path Absolute or installation-relative path.
     * @return string 'config' (show with secrets blacked out), 'secret' (do not
     *                show at all) or '' (an ordinary file).
     * @since  3.11.5
     */
    public static function credential_kind(string $path): string
    {
        $name = strtolower(basename(str_replace('\\', '/', $path)));

        if ('' === $name) {
            return '';
        }

        if (str_starts_with($name, '.env')
            || '.htpasswd' === $name
            || 1 === preg_match('/\.sql(?:\.(?:gz|bz2|zip|xz))?$/', $name)) {
            return 'secret';
        }

        // The configuration and every copy of it a host or an operator leaves
        // behind: wp-config.php.bak, wp-config-old.php, wp-config.php~.
        if (str_starts_with($name, 'wp-config')) {
            return 'config';
        }

        if (PathMap::is_absolute($path) && PathMap::normalise($path) === PathMap::normalise(PathMap::wp_config())) {
            return 'config';
        }

        return '';
    }

    /**
     * Black out the values of every constant and variable that carries a secret.
     *
     * The database credentials, every key and salt, and anything whose name
     * says it holds a password, a secret or a token: a define(), a `const`, a
     * variable or property it is assigned to. The statement stays, with its
     * name, so the file still reads as what it is. Inside the value only the
     * literals go (every one of a concatenation, numbers too); a call or a
     * variable someone put there stays visible, because that is what the
     * reader is looking for.
     *
     * Read as PHP tokens. Comments and text outside the PHP tags, and a file
     * without an opening PHP tag at all, are not code to the tokenizer and
     * get the define() pattern instead.
     *
     * @param string $content PHP source.
     * @return string The same source with the secret values replaced.
     * @since  3.11.5
     */
    public static function redact(string $content): string
    {
        if (function_exists('token_get_all')) {
            $tokens = @token_get_all($content);

            foreach ($tokens as $token) {
                if (is_array($token) && in_array($token[0], [T_OPEN_TAG, T_OPEN_TAG_WITH_ECHO], true)) {
                    return self::redact_tokens($tokens);
                }
            }
        }

        return self::redact_defines($content);
    }

    /**
     * Whether a constant or variable name says it holds a secret.
     *
     * @param string $name The name, without `$` or quotes.
     * @return bool
     */
    private static function is_secret_name(string $name): bool
    {
        return 1 === preg_match('/^(?:DB_(?:NAME|USER|PASSWORD|HOST)|[A-Z0-9_]*(?:KEY|SALT|PASS|SECRET|TOKEN)[A-Z0-9_]*)$/i', $name);
    }

    /**
     * The tokenizer pass of redact().
     *
     * @param array<int, mixed> $tokens Result of token_get_all().
     * @return string
     */
    private static function redact_tokens(array $tokens): string
    {
        $text = [];
        $code = [];

        foreach ($tokens as $index => $token) {
            $text[$index] = is_array($token) ? $token[1] : $token;

            // A define() commented out or outside the PHP tags is not code,
            // but its value is still the password: the define() pattern.
            if (is_array($token) && in_array($token[0], [T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML], true)) {
                $text[$index] = self::redact_defines($token[1]);
            }

            if (!is_array($token) || !in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                $code[] = $index;
            }
        }

        $kind = static function (int $k) use ($code, $tokens) {
            if (!isset($code[$k])) {
                return null;
            }

            $token = $tokens[$code[$k]];

            return is_array($token) ? $token[0] : $token;
        };

        $count = count($code);

        for ($k = 0; $k < $count; $k++) {
            $token = $tokens[$code[$k]];

            if (!is_array($token)) {
                continue;
            }

            // define( 'NAME', <value> )
            if (in_array($token[0], [T_STRING, T_NAME_FULLY_QUALIFIED], true)
                && 'define' === strtolower(ltrim($token[1], '\\'))
                && '(' === $kind($k + 1)
                && T_CONSTANT_ENCAPSED_STRING === $kind($k + 2)
                && ',' === $kind($k + 3)
                && self::is_secret_name(substr($tokens[$code[$k + 2]][1], 1, -1))) {
                $k = self::blank_value($tokens, $code, $text, $k + 4, [')', ';']);
                continue;
            }

            // const NAME = <value>, OTHER = <value>;  (also typed class constants)
            if (T_CONST === $token[0]) {
                $j = $k + 1;

                while ($j < $count && ';' !== $kind($j)) {
                    if ('=' === $kind($j)) {
                        $name = $tokens[$code[$j - 1]];

                        if (is_array($name) && self::is_secret_name($name[1])) {
                            $j = self::blank_value($tokens, $code, $text, $j + 1, [',', ';']);
                        } else {
                            $j = self::skip_value($tokens, $code, $j + 1, [',', ';']);
                        }

                        if (',' === $kind($j)) {
                            $j++;
                        }

                        continue;
                    }

                    $j++;
                }

                $k = $j;
                continue;
            }

            // $name = <value>;  $name .= <value>;  $name ??= <value>;
            if (T_VARIABLE === $token[0]
                && in_array($kind($k + 1), ['=', T_CONCAT_EQUAL, T_COALESCE_EQUAL], true)
                && self::is_secret_name(substr($token[1], 1))) {
                $k = self::blank_value($tokens, $code, $text, $k + 2, [';', ',', ')', ']']);
            }
        }

        return implode('', $text);
    }

    /**
     * Replace every literal of one value expression, up to its end.
     *
     * @param array<int, mixed>  $tokens Result of token_get_all().
     * @param int[]              $code   Indexes of the tokens that are code.
     * @param array<int, string> $text   The output, token by token; changed in place.
     * @param int                $k      Position in $code where the value starts.
     * @param array<int, string> $ends   Characters that end the value outside brackets.
     * @return int Position in $code of the token that ended the value.
     */
    private static function blank_value(array $tokens, array $code, array &$text, int $k, array $ends): int
    {
        return self::walk_value($tokens, $code, $k, $ends, static function (int $index, $token) use (&$text): void {
            if (!is_array($token)) {
                return;
            }

            if (in_array($token[0], [T_CONSTANT_ENCAPSED_STRING, T_LNUMBER, T_DNUMBER], true)) {
                $text[$index] = self::REDACTED;
            } elseif (T_ENCAPSED_AND_WHITESPACE === $token[0]) {
                // Inside quotes or a heredoc: no quotes of its own, and the
                // line break a heredoc needs before its closing name stays.
                $text[$index] = '[redacted]' . (str_ends_with($token[1], "\n") ? "\n" : '');
            }
        });
    }

    /**
     * Find the end of one value expression without changing it.
     *
     * @param array<int, mixed>  $tokens Result of token_get_all().
     * @param int[]              $code   Indexes of the tokens that are code.
     * @param int                $k      Position in $code where the value starts.
     * @param array<int, string> $ends   Characters that end the value outside brackets.
     * @return int Position in $code of the token that ended the value.
     */
    private static function skip_value(array $tokens, array $code, int $k, array $ends): int
    {
        return self::walk_value($tokens, $code, $k, $ends, static function (): void {
        });
    }

    /**
     * Walk one value expression, bracket by bracket, and hand each token on.
     *
     * @param array<int, mixed>  $tokens Result of token_get_all().
     * @param int[]              $code   Indexes of the tokens that are code.
     * @param int                $k      Position in $code where the value starts.
     * @param array<int, string> $ends   Characters that end the value outside brackets.
     * @param callable           $visit  Called with the token index and the token.
     * @return int Position in $code of the token that ended the value.
     */
    private static function walk_value(array $tokens, array $code, int $k, array $ends, callable $visit): int
    {
        $depth = 0;
        $count = count($code);

        for (; $k < $count; $k++) {
            $index = $code[$k];
            $token = $tokens[$index];
            $char  = is_array($token) ? null : $token;

            if (is_array($token) && T_CLOSE_TAG === $token[0]) {
                return $k;
            }

            if (0 === $depth && null !== $char && in_array($char, $ends, true)) {
                return $k;
            }

            if (in_array($char, ['(', '[', '{'], true)
                || (is_array($token) && in_array($token[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true))) {
                $depth++;
            } elseif (in_array($char, [')', ']', '}'], true)) {
                if (0 === $depth) {
                    return $k;
                }

                $depth--;
            }

            $visit($index, $token);
        }

        return $count;
    }

    /**
     * The define() pattern, for content the tokenizer does not read as code.
     *
     * @param string $content The content.
     * @return string
     */
    private static function redact_defines(string $content): string
    {
        $redacted = preg_replace(
            '/(\bdefine\s*\(\s*([\'"])(?:DB_(?:NAME|USER|PASSWORD|HOST)|[A-Z0-9_]*(?:KEY|SALT|PASS|SECRET|TOKEN)[A-Z0-9_]*)\2\s*,\s*)'
            . '(\'(?:[^\'\\\\]|\\\\.)*\'|"(?:[^"\\\\]|\\\\.)*"|[^,;)]+)/i',
            '$1' . self::REDACTED,
            $content
        );

        // A failed match on a huge or malformed file must not hand the
        // original back: nothing at all is the safe answer then.
        return null === $redacted ? '' : $redacted;
    }
}

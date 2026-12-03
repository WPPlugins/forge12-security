<?php
/**
 * @package Forge12Security
 * @since   3.3.46
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Keeps a log entry readable in the language of whoever is reading it.
 *
 * An event is written wherever it happens: in a front-end request, in cron, in
 * an admin screen. The sentence describing it was translated at that moment and
 * stored as finished text — so the language of a row was decided by whatever
 * locale happened to be loaded when the thing occurred, which for cron and
 * front-end requests is not the language of the person who later opens the log.
 * A site that switched language, or an installation whose text domain was not
 * loaded yet, ended up with a history in two languages and no way back: the
 * original wording was gone.
 *
 * The fix is to keep the ingredients rather than the finished sentence. The
 * caller adds the untranslated template and its values to the details it is
 * already storing, and the sentence is assembled when somebody looks at it.
 *
 *     do_action( 'forge12_security/log', 'bot_blocked',
 *         sprintf( __( 'Fake bot blocked: %s', 'forge12-security' ), $name ),
 *         'warning',
 *         [ 'i18n' => LogText::of( 'Fake bot blocked: %s', [ $name ] ) ]
 *     );
 *
 * The already-translated string stays as it is. It is what older rows hold, it
 * is what the Pro plugin and any listener on the action still receive, and it
 * is the fallback whenever the template is missing from the catalogue.
 *
 * The literal must stay inside __() at the call site as well, otherwise the
 * string extractor never sees it and there is nothing to translate to.
 *
 * @since 3.3.46
 */
class LogText
{
    /**
     * The details key the template is stored under.
     *
     * @since 3.3.46
     */
    public const KEY = 'i18n';

    /**
     * Package a template and its values for storage.
     *
     * @param string $template The untranslated message, with sprintf placeholders.
     * @param array  $args     The values for the placeholders, in order.
     * @return array The entry to store under LogText::KEY.
     * @since  3.3.46
     */
    public static function of(string $template, array $args = []): array
    {
        return [
            't' => $template,
            'a' => array_values(array_map(static fn($v) => is_scalar($v) || self::is_typed($v) ? $v : wp_json_encode($v), $args)),
        ];
    }

    /**
     * Package a value that is itself a word to translate, for use as an argument.
     *
     * Some placeholders are filled with a fixed word rather than a name or a
     * number: the kind of endpoint a rate limit was counted on, or the name of
     * a scan step. Stored as the finished word, it stays in the language of the
     * request that wrote the row. Stored as a term, it is translated together
     * with the sentence around it.
     *
     * The word has to appear as a literal in a __() call (no context) or an
     * _x() call with the same context somewhere in the code, for the extractor.
     *
     * @param string $msgid   The untranslated word.
     * @param string $context The gettext context it is given to _x() with, or
     *                        '' for a word given to __().
     * @return array The argument to pass to of() or plural().
     * @since  3.11.5
     */
    public static function term(string $msgid, string $context = ''): array
    {
        return ['t' => $msgid, 'c' => $context];
    }

    /**
     * Package a number, formatted for the reader rather than for the writer.
     *
     * For a placeholder that number_format_i18n() fills: "1,234" in English is
     * "1.234" in German.
     *
     * @param int|float $number The number.
     * @return array The argument to pass to of() or plural().
     * @since  3.11.5
     */
    public static function number($number): array
    {
        return ['num' => is_numeric($number) ? 0 + $number : 0];
    }

    /**
     * Package a length of time, worded for the reader rather than for the writer.
     *
     * For a placeholder that human_time_diff() fills with a fixed interval
     * ("3 days"). Only the length is kept, so the wording is the same whenever
     * it is read — it does not count on from the moment it was written.
     *
     * @param int $seconds The length in seconds.
     * @return array The argument to pass to of() or plural().
     * @since  3.11.5
     */
    public static function duration(int $seconds): array
    {
        return ['dur' => abs($seconds)];
    }

    /**
     * Whether a value is an argument built by term(), number() or duration().
     *
     * @param mixed $value The argument.
     * @return bool True for one of them.
     */
    private static function is_typed($value): bool
    {
        if (!is_array($value)) {
            return false;
        }

        if (2 === count($value) && isset($value['t'], $value['c'])) {
            return is_string($value['t']) && is_string($value['c']);
        }

        if (1 === count($value) && isset($value['num'])) {
            return is_int($value['num']) || is_float($value['num']);
        }

        return 1 === count($value) && isset($value['dur']) && is_int($value['dur']);
    }

    /**
     * The text for an argument built by term(), number() or duration().
     *
     * @param array $value The argument, checked by is_typed().
     * @return string The text in the current language.
     */
    private static function typed_text(array $value): string
    {
        if (isset($value['num'])) {
            return number_format_i18n($value['num']);
        }

        if (isset($value['dur'])) {
            return human_time_diff(0, $value['dur']);
        }

        if ('' === $value['c']) {
            // phpcs:ignore WordPress.WP.I18n.LowLevelTranslationFunction, WordPress.WP.I18n.NonSingularStringLiteralText
            return translate($value['t'], 'forge12-security');
        }

        // phpcs:ignore WordPress.WP.I18n.LowLevelTranslationFunction, WordPress.WP.I18n.NonSingularStringLiteralText, WordPress.WP.I18n.NonSingularStringLiteralContext
        return translate_with_gettext_context($value['t'], $value['c'], 'forge12-security');
    }

    /**
     * Package a counted template (the two forms given to _n()) for storage.
     *
     * The literal _n() call has to stay at the call site too, for the
     * extractor; this keeps the count so the right form is picked when the
     * row is read.
     *
     * @param string $single The untranslated singular form.
     * @param string $plural The untranslated plural form.
     * @param int    $count  The number that decides the form.
     * @param array  $args   The values for the placeholders, in order.
     * @return array The entry to store under LogText::KEY.
     */
    public static function plural(string $single, string $plural, int $count, array $args = []): array
    {
        return self::of($single, $args) + ['p' => $plural, 'n' => $count];
    }

    /**
     * The sentence for a stored row, in the current language.
     *
     * @param string       $stored  The description as it was written.
     * @param array|string $details The row's details, decoded or as stored JSON.
     * @return string The message to show.
     * @since  3.3.46
     */
    public static function render(string $stored, $details): string
    {
        $data = is_string($details) ? json_decode($details, true) : $details;

        if (!is_array($data) || empty($data[self::KEY]['t'])) {
            return $stored;
        }

        $template = (string) $data[self::KEY]['t'];
        $args     = isset($data[self::KEY]['a']) ? (array) $data[self::KEY]['a'] : [];

        if (isset($data[self::KEY]['p'], $data[self::KEY]['n'])) {
            // A counted sentence, stored by plural(). The extractor is fed by
            // the _n() at the call site.
            // phpcs:ignore WordPress.WP.I18n.NonSingularStringLiteralSingular, WordPress.WP.I18n.NonSingularStringLiteralPlural
            $translated = _n($template, (string) $data[self::KEY]['p'], (int) $data[self::KEY]['n'], 'forge12-security');
        } else {
            // translate() rather than __(): the string is a variable here, and the
            // extractor is fed by the __() at the call site that wrote the row.
            // phpcs:ignore WordPress.WP.I18n.LowLevelTranslationFunction, WordPress.WP.I18n.NonSingularStringLiteralText
            $translated = translate($template, 'forge12-security');
        }

        if (empty($args)) {
            return $translated;
        }

        // A word, number or length stored by term(), number() or duration() is
        // put into the reader's language like the sentence around it. Anything
        // else that is not a plain value cannot be printed.
        $args = array_map(static function ($arg) {
            if (self::is_typed($arg)) {
                return self::typed_text($arg);
            }

            return is_scalar($arg) ? $arg : '';
        }, $args);

        // A template whose placeholders no longer match what was stored — a
        // string edited between two releases — must not turn a log entry into
        // a PHP error. Since PHP 8 that mismatch is a ValueError rather than a
        // false return, so @ is not enough to catch it. The stored sentence is
        // still true; fall back to it.
        try {
            return vsprintf($translated, $args);
        } catch (\Throwable $e) {
            return $stored;
        }
    }
}

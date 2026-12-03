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
            'a' => array_values(array_map(static fn($v) => is_scalar($v) ? $v : wp_json_encode($v), $args)),
        ];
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

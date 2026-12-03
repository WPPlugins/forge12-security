<?php
/**
 * The way out of the challenge: a page that works without JavaScript and takes a request for help.
 *
 * @package Forge12Security
 * @since   3.10.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * Shown to a visitor who answered wrongly too often or asked too fast. It never
 * gives another task. It says what can be done, and takes a request the
 * operator reads and may grant.
 *
 * The form is signed (the key, an end time and a secret of this installation),
 * so it cannot be posted from nowhere or kept for days, and it carries a field
 * no person fills in. A request is counted against the visitor's rate like
 * every other call of the challenge.
 */
final class Challenge_Help
{
    public const FIELD_TOKEN   = 'f12sec_help_token';
    public const FIELD_EMAIL   = 'f12sec_help_email';
    public const FIELD_MESSAGE = 'f12sec_help_message';
    public const FIELD_TRAP    = 'f12sec_help_website';

    /** Seconds the form can be sent after it was shown. */
    public const TOKEN_TTL = 3600;

    /** Fewest seconds between showing and sending. A script that posts at once is not a person reading. */
    public const MIN_SECONDS = 3;

    /** Requests one network (/24, /48) may send per hour, whatever User-Agents it uses. */
    public const MAX_PER_PREFIX = 3;

    /** Requests the whole site takes per hour, so the list cannot be filled at once. */
    public const MAX_PER_HOUR = 30;

    private const STYLE_HANDLE = 'forge12-security-challenge-help';

    /** @var int|null Fixed clock, tests only. */
    private static ?int $now = null;

    /**
     * Signed token for the form of one visitor.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return string Start, end and signature.
     */
    public static function token(string $key): string
    {
        $start = self::clock();
        $end   = $start + self::TOKEN_TTL;

        return $start . '.' . $end . '.' . self::mac($key, $start, $end);
    }

    /**
     * Whether a token belongs to the visitor, was shown long enough ago and has not ended.
     *
     * @param string $key   Key from Challenge_Identity::key().
     * @param string $token Value posted back.
     * @return bool
     */
    public static function token_is_valid(string $key, string $token): bool
    {
        return 'valid' === self::token_state($key, $token);
    }

    /**
     * What is the matter with a token, so the visitor can be told the right thing.
     *
     * @param string $key   Key from Challenge_Identity::key().
     * @param string $token Value posted back.
     * @return string 'valid', 'early' (signed for this visitor, but sent before MIN_SECONDS),
     *                or 'invalid' (malformed, foreign or past its end).
     * @since  3.11.5
     */
    private static function token_state(string $key, string $token): string
    {
        if (1 !== preg_match('/^(\d{1,12})\.(\d{1,12})\.([a-f0-9]{64})$/D', $token, $m)) {
            return 'invalid';
        }

        if (!hash_equals(self::mac($key, (int) $m[1], (int) $m[2]), $m[3])) {
            return 'invalid';
        }

        $now = self::clock();

        if ($now > (int) $m[2]) {
            return 'invalid';
        }

        return $now >= (int) $m[1] + self::MIN_SECONDS ? 'valid' : 'early';
    }

    /**
     * Take what the form posted and store it as a request.
     *
     * @param string $key     Key of the visitor.
     * @param string $token   Posted token.
     * @param string $email   Posted e-mail address, may be empty.
     * @param string $message Posted message, may be empty.
     * @param string $trap    Posted value of the field no person fills in.
     * @param string $ip      Client address, for the limit per network; '' leaves only the limit per hour.
     * @return array{ok: bool, error: string, reference: string, field: string} A message for the visitor in 'error' when it did not work;
     *         'field' names the form field the error belongs to ('email'), '' when it belongs to the whole form.
     */
    public static function submit(string $key, string $token, string $email, string $message, string $trap, string $ip = ''): array
    {
        $reference = Challenge_Requests::reference($key);

        if ('' === $key || '' === $reference) {
            return self::result(false, __('This request cannot be saved from here. Please contact the operator of this website.', 'forge12-security'), '');
        }

        if (!Challenge_Attempts::within_rate($key)) {
            return self::result(false, __('Too many requests in a short time. Please wait a minute and try again.', 'forge12-security'), $reference);
        }

        // A bot fills in the field; it is told the same as everybody and nothing is stored.
        if ('' !== trim($trap)) {
            return self::result(true, '', $reference);
        }

        $state = self::token_state($key, $token);

        // Sent within MIN_SECONDS: a script, or a person who was quick with the
        // keyboard. The second must not be told the form expired; it did not.
        if ('early' === $state) {
            return self::result(false, __('The form was sent very quickly after the page opened. Please wait a moment and send it once more. Your entries are still in the form.', 'forge12-security'), $reference);
        }

        if ('valid' !== $state) {
            return self::result(false, __('The form has expired. Please read the page again and send it once more.', 'forge12-security'), $reference);
        }

        // The key changes with the User-Agent, so the rate above does not hold one
        // network back; and the list of open requests is shared by everybody. Both
        // are limited here, after the token, so posts that store nothing cost nothing.
        $network = Challenge_Identity::network_key($ip);

        $limits = self::limits();

        if ('' !== $network && AtomicTransient::increment('f12sec_chh_' . $network, HOUR_IN_SECONDS) > $limits['per_prefix']) {
            return self::result(false, __('Too many requests in a short time. Please wait a minute and try again.', 'forge12-security'), $reference);
        }

        if (AtomicTransient::increment('f12sec_chh_all', HOUR_IN_SECONDS) > $limits['per_hour']) {
            return self::result(false, __('The operator has many open requests at the moment. Please try again later or contact them directly.', 'forge12-security'), $reference);
        }

        $stored = Challenge_Requests::add($key, $email, $message, $network);

        if (is_wp_error($stored)) {
            // Only the address is a field the visitor can correct; every other refusal belongs to the form.
            $field = 'email_invalid' === $stored->get_error_code() ? 'email' : '';

            return self::result(false, $stored->get_error_message(), $reference, $field);
        }

        return self::result(true, '', $reference);
    }

    /**
     * The hourly limits on help requests, after the filter.
     *
     * A value that is not a whole number of at least one keeps the shipped
     * limit: zero would close the form for everybody, and a word is no limit.
     *
     * @return array{per_prefix: int, per_hour: int}
     * @since  3.11.5
     */
    private static function limits(): array
    {
        $defaults = ['per_prefix' => self::MAX_PER_PREFIX, 'per_hour' => self::MAX_PER_HOUR];

        /**
         * Hourly limits of the help form on the challenge page.
         *
         * @since 3.11.5
         *
         * @param array{per_prefix: int, per_hour: int} $limits Requests one network
         *        (/24, /48) may send per hour, and requests the whole site takes per hour.
         */
        $filtered = apply_filters('forge12_security/challenge/help_limits', $defaults);
        $limits   = $defaults;

        if (is_array($filtered)) {
            foreach ($defaults as $name => $default) {
                $value = $filtered[$name] ?? null;

                if (is_int($value) || (is_string($value) && ctype_digit($value))) {
                    $limits[$name] = (int) $value >= 1 ? (int) $value : $default;
                }
            }
        }

        return $limits;
    }

    /**
     * Print the help page.
     *
     * Only prints. Status code and the end of the request belong to the caller.
     *
     * @param string $key   Key of the visitor, '' when there is none.
     * @param string $state 'form' for the page with the form, 'thanks' once a request was saved.
     * @param string $error  What went wrong with the last attempt, '' for nothing.
     * @param array  $values What the visitor typed in the last attempt ('email', 'message'),
     *                       put back into the form so a failed attempt costs nothing. Escaped by the partial.
     * @param string $invalid Field the error belongs to ('email'), marked as invalid; '' when it belongs to the whole form.
     * @return void
     */
    public static function render(string $key, string $state = 'form', string $error = '', array $values = [], string $invalid = ''): void
    {
        $invalid = 'form' === $state && '' !== $error && in_array($invalid, ['email'], true) ? $invalid : '';
        $email   = 'form' === $state && isset($values['email']) && is_string($values['email']) ? $values['email'] : '';
        $message = 'form' === $state && isset($values['message']) && is_string($values['message']) ? $values['message'] : '';
        $minutes = (int) floor(self::TOKEN_TTL / 60);
        $title   = __('We could not check your browser', 'forge12-security');

        // A screen reader reads the title first; a live region present at load is often not announced.
        if ('thanks' === $state) {
            /* translators: %s: title of the page */
            $title = sprintf(__('Request sent: %s', 'forge12-security'), $title);
        } elseif ('' !== $error) {
            /* translators: %s: title of the page */
            $title = sprintf(__('Error: %s', 'forge12-security'), $title);
        }

        $lang      = str_replace('_', '-', (string) get_bloginfo('language'));
        $charset   = (string) get_bloginfo('charset');
        $site      = (string) get_bloginfo('name');
        $reference = Challenge_Requests::reference($key);
        $token     = '' !== $key ? self::token($key) : '';
        $action    = self::form_action();
        $style     = self::style_tag();
        $fields    = [
            'token'   => self::FIELD_TOKEN,
            'email'   => self::FIELD_EMAIL,
            'message' => self::FIELD_MESSAGE,
            'trap'    => self::FIELD_TRAP,
        ];
        $max_message = Challenge_Requests::MAX_MESSAGE;

        include F12_SECURITY_DIR . 'controller/firewall/partials/challenge-help.php';
    }

    /**
     * Fix the clock, or release it with null. Tests only.
     *
     * @param int|null $now Unix time or null.
     * @return void
     */
    public static function set_now_for_tests(?int $now): void
    {
        self::$now = $now;
    }

    private static function clock(): int
    {
        return self::$now ?? time();
    }

    private static function mac(string $key, int $start, int $end): string
    {
        return hash_hmac('sha256', 'help|' . $key . '|' . $start . '|' . $end, wp_salt('auth'));
    }

    /**
     * @return array{ok: bool, error: string, reference: string, field: string}
     */
    private static function result(bool $ok, string $error, string $reference, string $field = ''): array
    {
        return ['ok' => $ok, 'error' => $error, 'reference' => $reference, 'field' => $field];
    }

    private static function form_action(): string
    {
        $uri = RequestInput::uri();

        return str_starts_with($uri, '/') && !str_starts_with($uri, '//') && !str_starts_with($uri, '/\\') ? $uri : home_url('/');
    }

    private static function style_tag(): string
    {
        $styles = wp_styles();

        if (!$styles->query(self::STYLE_HANDLE, 'registered')) {
            $styles->add(self::STYLE_HANDLE, false, [], F12_SECURITY_VERSION);
            $styles->add_inline_style(self::STYLE_HANDLE, self::styles());
        }

        $styles->done = array_diff($styles->done, [self::STYLE_HANDLE]);

        ob_start();
        $styles->do_items([self::STYLE_HANDLE]);

        return (string) ob_get_clean();
    }

    /**
     * The stylesheet. No font import, no image. Contrast and target sizes follow WCAG 2.2 AA:
     * text #1d2327 on #fff (about 16:1), a focus ring that is never removed, controls at least 44 px high.
     */
    private static function styles(): string
    {
        return '*{margin:0;padding:0;box-sizing:border-box}'
            . 'body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;'
            . 'background:#f0f2f5;color:#1d2327;display:flex;align-items:center;'
            . 'justify-content:center;min-height:100vh;padding:24px}'
            . 'main{background:#fff;border-radius:12px;padding:40px;max-width:560px;width:100%;box-shadow:0 1px 3px rgba(0,0,0,.08)}'
            . 'h1{font-size:24px;margin-bottom:12px}h2{font-size:18px;margin:24px 0 8px}'
            . 'p,li{font-size:16px;line-height:1.5;margin-bottom:12px;color:#1d2327}'
            . 'ul{padding-left:24px;margin-bottom:12px}'
            . 'label{display:block;font-weight:600;margin-bottom:4px}'
            . '.hint{font-size:14px;color:#50575e;margin-bottom:6px}'
            . 'input[type=email],textarea{display:block;width:100%;font:inherit;padding:10px 12px;min-height:44px;'
            . 'border:2px solid #50575e;border-radius:6px;background:#fff;color:#1d2327;margin-bottom:16px}'
            . 'textarea{min-height:120px;resize:vertical}'
            . 'button{font:inherit;font-weight:600;min-height:44px;padding:10px 20px;border-radius:6px;border:2px solid #1d2327;background:#1d2327;color:#fff;cursor:pointer}'
            . 'input:focus-visible,textarea:focus-visible,button:focus-visible,a:focus-visible{outline:3px solid #2271b1;outline-offset:2px}'
            . '.reference{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:18px;font-weight:700;letter-spacing:1px}'
            . '.error{background:#fcf0f1;border:2px solid #b32d2e;color:#1d2327;padding:12px 16px;border-radius:8px;margin-bottom:16px}'
            . '.ok{background:#edfaef;border:2px solid #1e6b32;color:#1d2327;padding:12px 16px;border-radius:8px;margin-bottom:16px}'
            . '.trap{position:absolute;left:-10000px;width:1px;height:1px;overflow:hidden}'
            . '@media (prefers-color-scheme:dark){'
            . 'body{background:#1d2327;color:#f0f0f1}main{background:#2c3338;box-shadow:none}'
            . 'p,li,.error,.ok{color:#f0f0f1}.hint{color:#c3c4c7}'
            . 'input[type=email],textarea{background:#1d2327;color:#f0f0f1;border-color:#c3c4c7}'
            . 'button{background:#f0f0f1;color:#1d2327;border-color:#f0f0f1}'
            . '.error{background:#3a2426;border-color:#f86368}.ok{background:#1f3326;border-color:#68de7c}'
            . 'input:focus-visible,textarea:focus-visible,button:focus-visible,a:focus-visible{outline-color:#72aee6}'
            . '}';
    }
}

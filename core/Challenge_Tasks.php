<?php
/**
 * The tasks of the challenge: a sum and a question.
 *
 * @package Forge12Security
 * @since   3.10.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * A person who cannot or does not want to run the automatic check gets a task
 * they can do with the means they have: read a sum or answer a question,
 * with a screen reader or without. Every task is checked on the server and nothing is
 * stored: the task is a signed token that carries its own expiry.
 *
 * What a task proves is that a person (or a program that reads) took the trouble
 * to answer; it is not a barrier against a determined program, and it is not
 * sold as one. Its job is to let a person through who was challenged by mistake.
 */
final class Challenge_Tasks
{
    public const FORM_MATH = 'math';

    public const FORM_TEXT = 'text';

    public const FIELD_TOKEN = 'f12sec_ch_token';

    public const FIELD_ANSWER = 'f12sec_ch_answer';

    /** Seconds a task can be answered. Long on purpose: reading and typing take time. */
    public const TTL = 900;

    /** Longest answer that is looked at. */
    private const ANSWER_MAX = 60;

    /** @var int|null Fixed clock, tests only. */
    private static ?int $now = null;

    /** @var array<string, array<int, array{q: string, a: array<int, string>}>>|null */
    private static ?array $pool = null;

    /**
     * The forms that can be offered in a language.
     *
     * @param string $lang Language code such as 'de' or 'en-US'.
     * @return array<int, string>
     */
    public static function forms(string $lang): array
    {
        return [self::FORM_MATH, self::FORM_TEXT];
    }

    /**
     * A new task.
     *
     * @param string $form FORM_MATH or FORM_TEXT.
     * @param string $lang Language code of the visitor.
     * @return array{form: string, token: string, prompt: string}|null Null when the form is not available.
     *         'prompt' is the sum or the question.
     */
    public static function issue(string $form, string $lang)
    {
        $lang    = self::language($lang);
        $expires = self::clock() + self::TTL;
        $nonce   = bin2hex(random_bytes(8));

        if (self::FORM_MATH === $form) {
            $a  = random_int(2, 12);
            $b  = random_int(2, 9);
            $op = 0 === random_int(0, 1) ? '+' : '-';

            if ('-' === $op && $b > $a) {
                [$a, $b] = [$b, $a];
            }

            $answer = (string) ('+' === $op ? $a + $b : $a - $b);

            return [
                'form'   => $form,
                'token'  => self::token_for_answer($form, $lang, $expires, $nonce, $answer),
                'prompt' => $a . ' ' . ('+' === $op ? '+' : '−') . ' ' . $b,
            ];
        }

        if (self::FORM_TEXT === $form) {
            $questions = self::questions($lang);
            $index     = random_int(0, count($questions) - 1);

            return [
                'form'   => $form,
                'token'  => self::token_for_index($form, $lang, $expires, $nonce, $index),
                'prompt' => $questions[$index]['q'],
            ];
        }

        return null;
    }

    /**
     * Whether an answer is right for a task.
     *
     * @param string $token  Token from issue().
     * @param string $answer What the visitor typed.
     * @return bool False for a wrong answer, an expired or altered token.
     */
    public static function verify(string $token, string $answer): bool
    {
        $parts = explode('.', $token);

        if (6 !== count($parts) || 1 !== preg_match('/^(math|text)$/D', $parts[0])) {
            return false;
        }

        [$form, $lang, $expires, $nonce, $subject, $mac] = $parts;

        if (1 !== preg_match('/^[a-z]{2,3}$/D', $lang) || 1 !== preg_match('/^\d{1,12}$/D', $expires) || 1 !== preg_match('/^[a-f0-9]{16}$/D', $nonce)) {
            return false;
        }

        if ((int) $expires < self::clock() || strlen($answer) > 4 * self::ANSWER_MAX) {
            return false;
        }

        $given = self::normalise($answer);

        if ('' === $given) {
            return false;
        }

        if (self::FORM_TEXT === $form) {
            // The subject is the number of the question, covered by the signature.
            if (1 !== preg_match('/^\d{1,3}$/D', $subject) || !hash_equals(self::mac($form . '|' . $lang . '|' . $expires . '|' . $nonce . '|' . $subject), $mac)) {
                return false;
            }

            $questions = self::questions($lang);
            $index     = (int) $subject;

            if (!isset($questions[$index])) {
                return false;
            }

            foreach ($questions[$index]['a'] as $accepted) {
                if (hash_equals(self::normalise($accepted), $given)) {
                    return true;
                }
            }

            return false;
        }

        // Sum: the subject is a keyed hash of the right answer. Spaces do not count ("1 2 3 4" is 1234).
        $given = str_replace(' ', '', $given);

        return hash_equals(self::mac($form . '|' . $lang . '|' . $expires . '|' . $nonce . '|' . $given), $subject)
            && hash_equals(self::mac($form . '|' . $lang . '|' . $expires . '|' . $nonce . '|' . $subject), $mac);
    }

    /**
     * Whether a token is genuine and its time has run out.
     *
     * Only a signed token counts: an altered or invented one is not "expired", it is wrong,
     * so nobody can dodge the count of wrong answers by sending garbage.
     *
     * @param string $token Token from issue().
     * @return bool
     */
    public static function is_expired(string $token): bool
    {
        $parts = explode('.', $token);

        if (6 !== count($parts) || 1 !== preg_match('/^(math|text)$/D', $parts[0])) {
            return false;
        }

        [$form, $lang, $expires, $nonce, $subject, $mac] = $parts;

        if (1 !== preg_match('/^[a-z]{2,3}$/D', $lang) || 1 !== preg_match('/^\d{1,12}$/D', $expires) || 1 !== preg_match('/^[a-f0-9]{16}$/D', $nonce) || strlen($subject) > 70) {
            return false;
        }

        if (!hash_equals(self::mac($form . '|' . $lang . '|' . $expires . '|' . $nonce . '|' . $subject), $mac)) {
            return false;
        }

        return (int) $expires < self::clock();
    }

    /**
     * An answer in the form it is compared in.
     *
     * Lower case, accents and punctuation dropped, umlauts written out, spaces
     * collapsed, a leading article removed, digits kept as they are.
     *
     * @param string $text Answer as typed or as listed.
     * @return string
     */
    public static function normalise(string $text): string
    {
        $text = mb_strtolower(trim($text), 'UTF-8');
        $text = strtr($text, ['ä' => 'ae', 'ö' => 'oe', 'ü' => 'ue', 'ß' => 'ss']);

        if (function_exists('remove_accents')) {
            $text = remove_accents($text);
        }

        $text = (string) preg_replace('/[^a-z0-9 ]+/', ' ', $text);
        $text = trim((string) preg_replace('/\s+/', ' ', $text));
        $text = (string) preg_replace('/^(der|die|das|ein|eine|einen|the|a|an) /', '', $text);

        return mb_substr($text, 0, self::ANSWER_MAX);
    }

    /**
     * The two-letter language of a locale, or 'en'.
     *
     * @param string $locale Such as 'de_DE', 'de-CH' or ''.
     * @return string
     */
    public static function language(string $locale): string
    {
        $code = strtolower(substr(preg_replace('/[^A-Za-z]/', '', substr($locale, 0, 3)) ?? '', 0, 2));

        if ('' === $code) {
            return 'en';
        }

        return isset(self::pool()[$code]) ? $code : 'en';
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

    private static function mac(string $body): string
    {
        return hash_hmac('sha256', 'f12sec_challenge_task|' . $body, wp_salt('auth'));
    }

    private static function token_for_answer(string $form, string $lang, int $expires, string $nonce, string $answer): string
    {
        $subject = self::mac($form . '|' . $lang . '|' . $expires . '|' . $nonce . '|' . str_replace(' ', '', self::normalise($answer)));

        return implode('.', [$form, $lang, $expires, $nonce, $subject, self::mac($form . '|' . $lang . '|' . $expires . '|' . $nonce . '|' . $subject)]);
    }

    private static function token_for_index(string $form, string $lang, int $expires, string $nonce, int $index): string
    {
        return implode('.', [$form, $lang, $expires, $nonce, (string) $index, self::mac($form . '|' . $lang . '|' . $expires . '|' . $nonce . '|' . $index)]);
    }

    /**
     * @return array<string, array<int, array{q: string, a: array<int, string>}>>
     */
    private static function pool(): array
    {
        if (null === self::$pool) {
            $loaded     = include F12_SECURITY_DIR . 'data/challenge-questions.php';
            self::$pool = is_array($loaded) ? $loaded : [];
        }

        return self::$pool;
    }

    /**
     * @return array<int, array{q: string, a: array<int, string>}>
     */
    private static function questions(string $lang): array
    {
        $pool = self::pool();

        return $pool[$lang] ?? $pool['en'];
    }
}

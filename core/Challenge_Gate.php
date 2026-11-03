<?php
/**
 * The decision for one request: let it through, show the challenge, or send the visitor to the way out.
 *
 * @package Forge12Security
 * @since   3.10.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * Pure decision, no output. Whoever asks does what the answer says.
 *
 * The order is the point of the class:
 *
 * 1. Things that are never challenged: the command line, cron, REST, a signed-in
 *    person, the sign-in and recovery page, the callbacks of payment services.
 * 2. Exceptions the operator made, each with a reason and an end date.
 * 3. A visitor there is no key for (address private or unusable) is let through.
 * 4. A visitor who already holds a pass is let through.
 * 5. A visitor who asks faster than a person, who is in the timeout after the
 *    operator's number of wrong answers, or who answered wrongly too often,
 *    gets the way out (the help page), never one more task.
 * 6. A browser that was shown the page several times without ever answering is
 *    let through: the challenge failed it, it did not fail the challenge.
 * 7. Otherwise the challenge.
 */
final class Challenge_Gate
{
    public const PASS      = 'pass';
    public const CHALLENGE = 'challenge';
    public const HELP      = 'help';

    /**
     * Paths of payment services and the sign-in page: never challenged.
     *
     * @var string[]
     */
    private const NEVER = ['/wp-login.php', '/xmlrpc.php'];

    /**
     * Substrings of a request URI that belong to a payment or order flow.
     *
     * @var string[]
     */
    private const NEVER_IN_URI = ['wc-api=', 'wc-ajax=', '/wc-api/', '/wp-json/wc/', 'rest_route=/wc/', '/wp-json/wc-'];

    /**
     * Decide on one request.
     *
     * @param string               $ip    Client address.
     * @param string               $ua    User-Agent header.
     * @param string               $uri   Request URI, with the query.
     * @param array<string, mixed> $flags Overrides of what is read from the environment (tests): cli, cron, rest, logged_in. 'allow_login' lets the sign-in page be challenged.
     * @return array{action: string, reason: string, key: string}
     */
    public static function decide(string $ip, string $ua, string $uri, array $flags = []): array
    {
        $path = (string) wp_parse_url($uri, PHP_URL_PATH);
        $key  = Challenge_Identity::key($ip, $ua);

        if (self::flag($flags, 'cli', defined('WP_CLI') && WP_CLI)) {
            return self::answer(self::PASS, 'exempt_cli', $key);
        }
        if (self::flag($flags, 'cron', function_exists('wp_doing_cron') && wp_doing_cron())) {
            return self::answer(self::PASS, 'exempt_cron', $key);
        }
        if (self::flag($flags, 'rest', self::is_rest($uri))) {
            return self::answer(self::PASS, 'exempt_rest', $key);
        }
        if (self::flag($flags, 'logged_in', function_exists('is_user_logged_in') && is_user_logged_in())) {
            return self::answer(self::PASS, 'exempt_signed_in', $key);
        }
        // The sign-in page is never challenged, unless the login protection asks for exactly that.
        $never = self::flag($flags, 'allow_login', false) ? ['/xmlrpc.php'] : self::NEVER;

        if (in_array($path, $never, true) || self::in_never_uri($uri)) {
            return self::answer(self::PASS, 'exempt_service_path', $key);
        }

        if (null !== Challenge_Exceptions::match($ip, $path, $key)) {
            return self::answer(self::PASS, 'exempt_exception', $key);
        }

        if ('' === $key) {
            return self::answer(self::PASS, 'no_identity', $key);
        }

        if (Challenge_Pass::has($key)) {
            return self::answer(self::PASS, 'proof', $key);
        }

        if (!Challenge_Attempts::within_rate($key)) {
            return self::answer(self::HELP, 'rate_exceeded', $key);
        }

        if (Challenge_Attempts::is_locked($key)) {
            return self::answer(self::HELP, 'locked_out', $key);
        }

        $state = Challenge_Attempts::state($key);

        if ($state['failed'] >= (int) apply_filters('forge12_security/challenge/max_failed', Challenge_Attempts::MAX_FAILED)) {
            return self::answer(self::HELP, 'attempts_used_up', $key);
        }

        if ($state['shown'] >= (int) apply_filters('forge12_security/challenge/max_shown', Challenge_Attempts::MAX_SHOWN)) {
            return self::answer(self::PASS, 'released_without_verdict', $key);
        }

        return self::answer(self::CHALLENGE, 'challenge', $key);
    }

    /**
     * Take a posted solution.
     *
     * A solution that holds files a pass and clears the counters; one that does not counts as a wrong answer.
     * Nothing is set in the browser.
     *
     * @param string $ip    Client address.
     * @param string $ua    User-Agent header.
     * @param string $seed  Seed field.
     * @param string $nonce Nonce field.
     * @return bool Whether the solution held.
     */
    public static function submit(string $ip, string $ua, string $seed, string $nonce): bool
    {
        $key = Challenge_Identity::key($ip, $ua);

        if ('' === $key) {
            return false;
        }

        if (!Challenge_Attempts::within_rate($key) || Challenge_Attempts::is_locked($key)) {
            return false;
        }

        if (!SilentShield_Challenge::verify_solution($seed, $nonce)) {
            Challenge_Attempts::record_failure($key);

            return false;
        }

        Challenge_Pass::issue($key);
        Challenge_Attempts::clear($key);

        return true;
    }

    /**
     * Check the answer to a task and, when it is right, give the pass.
     *
     * Counted like the automatic check: a wrong answer is a failed attempt, five
     * of them lead to the help page, and a right one clears the count.
     *
     * @param string $ip     Client address.
     * @param string $ua     User agent.
     * @param string $token  Token of the task.
     * @param string $answer What the visitor typed.
     * @return bool True when the pass was given.
     */
    public static function submit_task(string $ip, string $ua, string $token, string $answer): bool
    {
        $key = Challenge_Identity::key($ip, $ua);

        if ('' === $key || !Challenge_Attempts::within_rate($key) || Challenge_Attempts::is_locked($key)) {
            return false;
        }

        // A task that ran out of time is not a wrong answer: it costs the visitor nothing and is not counted.
        if (Challenge_Tasks::is_expired($token)) {
            return false;
        }

        if (!Challenge_Tasks::verify($token, $answer)) {
            Challenge_Attempts::record_failure($key);

            return false;
        }

        Challenge_Pass::issue($key);
        Challenge_Attempts::clear($key);

        return true;
    }

    /**
     * Count that the challenge page was shown.
     *
     * @param string $key Key from decide().
     * @return void
     */
    public static function note_shown(string $key): void
    {
        Challenge_Attempts::record_shown($key);
    }

    /**
     * @param array<string, mixed> $flags
     */
    private static function flag(array $flags, string $name, bool $default): bool
    {
        return array_key_exists($name, $flags) ? (bool) $flags[$name] : $default;
    }

    private static function is_rest(string $uri): bool
    {
        return (defined('REST_REQUEST') && REST_REQUEST)
            || str_contains($uri, '/wp-json/')
            || str_contains($uri, 'rest_route=');
    }

    private static function in_never_uri(string $uri): bool
    {
        foreach (self::NEVER_IN_URI as $needle) {
            if (str_contains($uri, $needle)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array{action: string, reason: string, key: string}
     */
    private static function answer(string $action, string $reason, string $key): array
    {
        return ['action' => $action, 'reason' => $reason, 'key' => $key];
    }
}

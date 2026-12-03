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
 * 6. A browser that was shown the page several times without ever answering:
 *    what happens is the operator's setting (challenge_unanswered_action) —
 *    let through (the default: the challenge failed it, it did not fail the
 *    challenge), keep asking with the help page, or a timeout. Letting through
 *    is only ever for a page view, never after a honeypot hit or a disproven
 *    crawler claim, and never for a network that has left the page unanswered
 *    under many User-Agents. An add-on may make the answer stricter, not milder.
 * 7. Otherwise the challenge.
 */
final class Challenge_Gate
{
    public const PASS      = 'pass';
    public const CHALLENGE = 'challenge';
    public const HELP      = 'help';

    /** What asked for the challenge, passed to Challenge_Flow::run() as 'trigger'. */
    public const TRIGGER_HONEYPOT   = 'honeypot';
    public const TRIGGER_FAKE_BOT   = 'fake_bot';
    public const TRIGGER_RATE_LIMIT = 'rate_limit';
    public const TRIGGER_LOGIN      = 'login';
    public const TRIGGER_OTHER      = 'other';

    /** After the page went unanswered: let a page view through (A), keep asking (B), timeout (C). */
    public const UNANSWERED_PASS = 'pass';
    public const UNANSWERED_HELP = 'help';
    public const UNANSWERED_LOCK = 'lock';

    /**
     * Unanswered actions from mild to strict; the index is the strictness.
     *
     * @var string[]
     */
    private const UNANSWERED_ORDER = [self::UNANSWERED_PASS, self::UNANSWERED_HELP, self::UNANSWERED_LOCK];

    /**
     * Triggers after which the page is never given up: they are the case the
     * challenge exists for, and a script only has to not answer.
     *
     * @var string[]
     */
    private const STRICT_TRIGGERS = [self::TRIGGER_HONEYPOT, self::TRIGGER_FAKE_BOT];

    /**
     * How many showings one network may leave unanswered, across all its
     * User-Agents, before nobody there is let through unanswered any more.
     * Three browsers without script in one office (three times three
     * showings) are let through; a fourth gets the help page.
     */
    public const MAX_SHOWN_NETWORK = 10;

    /**
     * Paths of payment services and the sign-in page: never challenged.
     *
     * @var string[]
     */
    private const NEVER = ['/wp-login.php', '/xmlrpc.php'];

    /**
     * Markers of a payment or order flow. The ones starting with a slash are
     * matched in the path; the others are the query parameters in_never_uri()
     * reads by name.
     *
     * @var string[]
     */
    private const NEVER_IN_URI = ['wc-api=', 'wc-ajax=', '/wc-api/', '/wp-json/wc/', 'rest_route=/wc/', '/wp-json/wc-'];

    /**
     * Decide on the current request.
     *
     * Path, REST route and query are read from the request through RequestInput,
     * the way WordPress routes it: decoded once, the route also from the POST
     * body (F12S-42).
     *
     * @param string               $ip    Client address.
     * @param string               $ua    User-Agent header.
     * @param array<string, mixed> $flags Overrides of what is read from the environment (tests): cli, cron, rest,
     *                                    logged_in, page_view. 'allow_login' lets the sign-in page be challenged;
     *                                    'trigger' names what asked for the challenge (TRIGGER_*).
     * @return array{action: string, reason: string, key: string}
     * @since  3.10.0 With the URI as third parameter; since 3.11.5 read from the request.
     */
    public static function decide(string $ip, string $ua, array $flags = []): array
    {
        $path = self::path();
        $key  = Challenge_Identity::key($ip, $ua);

        if (self::flag($flags, 'cli', defined('WP_CLI') && WP_CLI)) {
            return self::answer(self::PASS, 'exempt_cli', $key);
        }
        if (self::flag($flags, 'cron', function_exists('wp_doing_cron') && wp_doing_cron())) {
            return self::answer(self::PASS, 'exempt_cron', $key);
        }
        if (self::flag($flags, 'rest', self::is_rest())) {
            return self::answer(self::PASS, 'exempt_rest', $key);
        }
        if (self::flag($flags, 'logged_in', function_exists('is_user_logged_in') && is_user_logged_in())) {
            return self::answer(self::PASS, 'exempt_signed_in', $key);
        }
        // The sign-in page is never challenged, unless the login protection asks for exactly that.
        $never = self::flag($flags, 'allow_login', false) ? ['/xmlrpc.php'] : self::NEVER;

        if (in_array($path, $never, true) || self::in_never_uri()) {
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
            return self::unanswered($ip, $key, $flags);
        }

        return self::answer(self::CHALLENGE, 'challenge', $key);
    }

    /**
     * The answer once the page was shown often enough without a reply.
     *
     * @param string               $ip    Client address.
     * @param string               $key   Visitor key.
     * @param array<string, mixed> $flags Flags of decide().
     * @return array{action: string, reason: string, key: string}
     * @since  3.11.5
     */
    private static function unanswered(string $ip, string $key, array $flags): array
    {
        $trigger = isset($flags['trigger']) && is_string($flags['trigger']) && '' !== $flags['trigger']
            ? $flags['trigger']
            : self::TRIGGER_OTHER;

        $action = self::unanswered_setting();

        // Never let through after a honeypot hit or a disproven crawler claim,
        // and never anything but a page view: a script that does not answer is
        // exactly what those are about.
        $page_view = self::flag($flags, 'page_view', self::is_page_view());
        $network   = Challenge_Identity::network_key($ip);
        $crowded   = '' !== $network
            && Challenge_Attempts::network_shown($network) >= max(1, (int) apply_filters('forge12_security/challenge/max_shown_network', self::MAX_SHOWN_NETWORK));

        $reason = 'unanswered';

        if (self::UNANSWERED_PASS === $action) {
            if (in_array($trigger, self::STRICT_TRIGGERS, true) || !$page_view) {
                $action = self::UNANSWERED_HELP;
            } elseif ($crowded) {
                // Said apart: an operator reading the log has to be able to
                // tell the network count from the setting.
                $action = self::UNANSWERED_HELP;
                $reason = 'unanswered_network';
            }
        }

        /**
         * Filter what happens after the challenge page went unanswered.
         *
         * An add-on can be stricter than the operator's setting (e.g. per
         * trigger or during an attack); an answer milder than the one Free
         * arrived at is ignored, so no extension can switch this protection off.
         *
         * @since 3.11.5
         *
         * @param string $action  'pass', 'help' or 'lock'.
         * @param string $trigger What asked for the challenge (Challenge_Gate::TRIGGER_*).
         * @param string $key     Visitor key (keyed hash of network prefix and User-Agent).
         */
        $filtered = apply_filters('forge12_security/challenge/unanswered_action', $action, $trigger, $key);

        if (is_string($filtered) && self::strictness($filtered) > self::strictness($action)) {
            $action = $filtered;
        }

        if (self::UNANSWERED_LOCK === $action) {
            Challenge_Attempts::lock($key);

            return self::answer(self::HELP, 'unanswered_timeout', $key);
        }

        if (self::UNANSWERED_HELP === $action) {
            return self::answer(self::HELP, $reason, $key);
        }

        return self::answer(self::PASS, 'released_without_verdict', $key);
    }

    /**
     * The operator's choice for an unanswered page; anything unknown is the default.
     *
     * @return string One of the UNANSWERED_* values.
     * @since  3.11.5
     */
    public static function unanswered_setting(): string
    {
        $value = self::UNANSWERED_PASS;

        if (class_exists(\Forge12\Security\Forge12_Security::class)) {
            $settings = (array) \Forge12\Security\Forge12_Security::getInstance()->get_settings();
            $value    = (string) ($settings['challenge_unanswered_action'] ?? self::UNANSWERED_PASS);
        }

        return in_array($value, self::UNANSWERED_ORDER, true) ? $value : self::UNANSWERED_PASS;
    }

    /**
     * How strict an unanswered action is; -1 for anything unknown.
     *
     * @param string $action Action.
     * @return int
     */
    private static function strictness(string $action): int
    {
        $index = array_search($action, self::UNANSWERED_ORDER, true);

        return false === $index ? -1 : (int) $index;
    }

    /**
     * Whether the request is a browser asking for a page: GET and Accept text/html.
     *
     * @return bool
     * @since  3.11.5
     */
    public static function is_page_view(): bool
    {
        return 'GET' === RequestInput::method() && false !== stripos(RequestInput::accept(), 'text/html');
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

        // A right solution that was already spent gives nothing, and costs nothing:
        // the browser that solved it may have sent the form twice.
        if (!SilentShield_Challenge::redeem_solution($seed, $nonce)) {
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
     * Counted for the visitor and, when the address is given, for its network
     * as a whole: a new User-Agent gives a new key, not a clean slate for the network.
     *
     * @param string $key Key from decide().
     * @param string $ip  Client address; '' counts the key only.
     * @return void
     */
    public static function note_shown(string $key, string $ip = ''): void
    {
        Challenge_Attempts::record_shown($key);

        if ('' !== $ip) {
            Challenge_Attempts::record_network_shown(Challenge_Identity::network_key($ip));
        }
    }

    /**
     * @param array<string, mixed> $flags
     */
    private static function flag(array $flags, string $name, bool $default): bool
    {
        return array_key_exists($name, $flags) ? (bool) $flags[$name] : $default;
    }

    /**
     * Whether the request is one for the REST API.
     *
     * Read from the route WordPress will dispatch (RequestInput::rest_route()),
     * not from any text in the URL: the rest_route parameter in the query or the
     * POST body, or the REST prefix in the path while rewrite rules apply. A
     * query value that merely mentions /wp-json/, or rest_route= on
     * wp-login.php, used to count as REST and was let past every check here.
     *
     * @return bool
     */
    private static function is_rest(): bool
    {
        if (defined('REST_REQUEST') && REST_REQUEST) {
            return true;
        }

        if (!self::is_front_controller(self::path())) {
            return false;
        }

        return '' !== RequestInput::rest_route();
    }

    /**
     * Whether the request belongs to a payment or order flow.
     *
     * Same rule as is_rest(): the parameter has to reach the front controller,
     * where WooCommerce reads it, and a path has to be the path, not a value.
     *
     * @return bool
     */
    private static function in_never_uri(): bool
    {
        $path = self::path();

        if (!self::is_front_controller($path)) {
            return false;
        }

        // Only whether the parameter is there; its value is not read.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Presence check, no action is taken on the value.
        if (isset($_GET['wc-api']) || isset($_GET['wc-ajax'])) {
            return true;
        }

        if (str_starts_with(RequestInput::rest_route(), '/wc/')) {
            return true;
        }

        foreach (self::NEVER_IN_URI as $needle) {
            if (str_starts_with($needle, '/') && str_contains($path, $needle)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The requested path, decoded once (RequestInput::path()); '' when there is none.
     *
     * @return string
     */
    private static function path(): string
    {
        return RequestInput::path();
    }

    /**
     * Whether the path is served by WordPress's index.php rather than by another script.
     *
     * /wp-login.php?rest_route=… and /wp-login.php/wp-json/… run wp-login.php;
     * neither the REST API nor WooCommerce ever sees them.
     */
    private static function is_front_controller(string $path): bool
    {
        $rest = preg_replace('#/index\.php(?=/|$)#i', '', $path);

        return false === stripos((string) $rest, '.php');
    }

    /**
     * @return array{action: string, reason: string, key: string}
     */
    private static function answer(string $action, string $reason, string $key): array
    {
        return ['action' => $action, 'reason' => $reason, 'key' => $key];
    }
}

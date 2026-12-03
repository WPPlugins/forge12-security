<?php
/**
 * The one way every part of the firewall asks a visitor to prove something instead of shutting them out.
 *
 * @package Forge12Security
 * @since   3.10.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * Bot detection, the rate limit, the honeypot and the login protection used to
 * end in a block on the address. They end here now: the challenge page for a
 * visitor looking at a page, the help page when the challenge is used up, the
 * pass for whoever has solved it. Nothing is stored about the address, and no
 * cookie is set.
 *
 * Only a request that can show a page gets one. A form post of the site, an AJAX
 * call or a file request is told so (NOT_APPLICABLE) and the caller decides what
 * to do with that one request; a page there would destroy what was sent.
 */
final class Challenge_Flow
{
    /** The request is not one a page can be shown to; the caller decides. */
    public const NOT_APPLICABLE = 'not_applicable';

    /** The visitor may go on: a pass, an exception, or the challenge has run its course. */
    public const CONTINUE = 'continue';

    /** A page was sent and the request ended. */
    public const ENDED = 'ended';

    /**
     * Handle a request that is to be challenged.
     *
     * Takes what a visitor posts to the challenge or the help page, decides, and
     * either lets the request go on or sends a page and ends it.
     *
     * @param string               $ip      Client address.
     * @param string               $ua      User-Agent header.
     * @param array<string, mixed> $options 'page' (bool): treat this request as one that can show a page, even
     *                                      if it is a form post (the sign-in form); 'login' (bool): the sign-in
     *                                      page may be challenged; 'terminate' (callable): ends the request, exit
     *                                      by default; 'on_decision' (callable): called with the decision before
     *                                      a challenge or help page is sent, for logging; 'flags' (array): fixed
     *                                      values for the gate's cli, cron, rest and logged_in, instead of what
     *                                      is read from the request; 'trigger' (string): what asked for the
     *                                      check, one of Challenge_Gate::TRIGGER_* ('other' when not given).
     * @return array{state: string, action: string, reason: string, key: string}
     */
    public static function run(string $ip, string $ua, array $options = []): array
    {
        $terminate = isset($options['terminate']) && is_callable($options['terminate'])
            ? $options['terminate']
            : static function (): void {
                exit;
            };

        $method    = RequestInput::method();
        $page_view = ('GET' === $method && false !== stripos(RequestInput::accept(), 'text/html')) || !empty($options['page']);

        // phpcs:disable WordPress.Security.NonceVerification.Missing -- The forms carry a signed seed or a signed token, verified by Challenge_Gate and Challenge_Help.
        $solution  = 'POST' === $method && isset($_POST[SilentShield_Challenge::FIELD_SEED]);
        $task_form = 'POST' === $method && isset($_POST[Challenge_Tasks::FIELD_TOKEN]);
        $help_form = 'POST' === $method && isset($_POST[Challenge_Help::FIELD_TOKEN]);
        // phpcs:enable WordPress.Security.NonceVerification.Missing

        $key = Challenge_Identity::key($ip, $ua);

        if (!$page_view && !$solution && !$task_form && !$help_form) {
            return self::outcome(self::NOT_APPLICABLE, '', 'not_a_page', $key);
        }

        if ($help_form) {
            $sent = Challenge_Help::submit(
                $key,
                self::posted(Challenge_Help::FIELD_TOKEN),
                self::posted(Challenge_Help::FIELD_EMAIL),
                self::posted(Challenge_Help::FIELD_MESSAGE),
                self::posted(Challenge_Help::FIELD_TRAP),
                $ip
            );

            // On a failed attempt the visitor gets the form back with what they typed.
            $typed = [
                'email'   => self::posted(Challenge_Help::FIELD_EMAIL),
                'message' => self::posted(Challenge_Help::FIELD_MESSAGE),
            ];

            self::respond(static function () use ($key, $sent, $typed): void {
                Challenge_Help::render($key, $sent['ok'] ? 'thanks' : 'form', $sent['error'], $sent['ok'] ? [] : $typed, $sent['ok'] ? '' : ($sent['field'] ?? ''));
            }, $sent['ok'] ? 200 : 403, $terminate);

            return self::outcome(self::ENDED, Challenge_Gate::HELP, 'help_form', $key);
        }

        $wrong   = false;
        $expired = false;

        if ($solution || $task_form) {
            $expired = $task_form && Challenge_Tasks::is_expired(self::posted(Challenge_Tasks::FIELD_TOKEN));

            $held = $task_form
                ? Challenge_Gate::submit_task($ip, $ua, self::posted(Challenge_Tasks::FIELD_TOKEN), self::posted(Challenge_Tasks::FIELD_ANSWER))
                : Challenge_Gate::submit($ip, $ua, self::posted(SilentShield_Challenge::FIELD_SEED), self::posted(SilentShield_Challenge::FIELD_NONCE));

            if ($held) {
                $uri    = RequestInput::uri();
                $target = str_starts_with($uri, '/') && !str_starts_with($uri, '//') && !str_starts_with($uri, '/\\')
                    ? $uri
                    : home_url('/');

                nocache_headers();
                wp_safe_redirect($target, 303);
                $terminate();

                return self::outcome(self::ENDED, Challenge_Gate::PASS, 'solved', $key);
            }

            // A wrong answer: the decision below says what comes next. Only a person typing is told it was wrong.
            $wrong = $task_form && !$expired;
        }

        $flags = [];
        if (isset($options['flags']) && is_array($options['flags'])) {
            $flags = array_intersect_key($options['flags'], array_flip(['cli', 'cron', 'rest', 'logged_in']));
        }
        $flags['allow_login'] = !empty($options['login']);
        // What asked for the check, and whether this is a browser asking for a
        // page: the sign-in form counts as a page above, but only a real page
        // view may ever be let through unanswered.
        $flags['trigger']   = isset($options['trigger']) && is_string($options['trigger']) ? $options['trigger'] : Challenge_Gate::TRIGGER_OTHER;
        $flags['page_view'] = Challenge_Gate::is_page_view();

        $decision = Challenge_Gate::decide($ip, $ua, $flags);

        if (Challenge_Gate::PASS === $decision['action']) {
            return self::outcome(self::CONTINUE, Challenge_Gate::PASS, $decision['reason'], $decision['key']);
        }

        if (isset($options['on_decision']) && is_callable($options['on_decision'])) {
            $options['on_decision']($decision);
        }

        if (Challenge_Gate::HELP === $decision['action']) {
            self::respond(static function () use ($key): void {
                Challenge_Help::render($key, 'form', '');
            }, 403, $terminate);

            return self::outcome(self::ENDED, Challenge_Gate::HELP, $decision['reason'], $decision['key']);
        }

        Challenge_Gate::note_shown($decision['key'], $ip);

        self::respond(static function () use ($wrong, $expired): void {
            Challenge_Page::render($wrong, $expired);
        }, 403, $terminate);

        return self::outcome(self::ENDED, Challenge_Gate::CHALLENGE, $decision['reason'], $decision['key']);
    }

    /**
     * Whether an outcome of run() means the visitor proved the check.
     *
     * CONTINUE alone does not say that: an exception, an address without a key or
     * a browser the page was shown to often enough are let through as well. A
     * caller that forgives something on a pass — the sign-in lockout — asks this.
     *
     * @param array{state: string, action: string, reason: string, key: string} $outcome What run() returned.
     * @return bool
     */
    public static function is_solved(array $outcome): bool
    {
        return Challenge_Gate::PASS === ($outcome['action'] ?? '')
            && in_array($outcome['reason'] ?? '', ['proof', 'solved'], true);
    }

    /**
     * Send a page and end the request.
     *
     * Rendered before anything is sent, so a page that cannot be built leaves
     * no status code and no half response behind. 403 for the pages that stand
     * in for the content, so a crawler does not index them and a cache does not
     * keep them. Nothing is set in the browser.
     *
     * @param callable $render    Prints the page.
     * @param int      $status    HTTP status code.
     * @param callable $terminate Ends the request.
     * @return void
     */
    private static function respond(callable $render, int $status, callable $terminate): void
    {
        $level = ob_get_level();
        ob_start();

        try {
            $render();
        } catch (\Throwable $e) {
            while (ob_get_level() > $level) {
                ob_end_clean();
            }

            return;
        }

        $page = '';
        while (ob_get_level() > $level) {
            $page = (string) ob_get_clean() . $page;
        }

        if ('' === $page) {
            return;
        }

        if (!defined('DONOTCACHEPAGE')) {
            define('DONOTCACHEPAGE', true);
        }

        status_header($status);
        nocache_headers();
        if (!headers_sent()) {
            header('X-Robots-Tag: noindex, nofollow');
        }

        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built by Challenge_Page::render() or Challenge_Help::render(), whose partials escape every value.
        echo $page;

        $terminate();
    }

    /**
     * A posted field as a plain string.
     *
     * @param string $name Field name.
     * @return string
     */
    private static function posted(string $name): string
    {
        if (Challenge_Help::FIELD_MESSAGE === $name) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Signed form; the receiving class verifies the token.
            return isset($_POST[$name]) && is_string($_POST[$name]) ? sanitize_textarea_field(wp_unslash($_POST[$name])) : '';
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Signed form; the receiving class verifies the token or the proof of work.
        return isset($_POST[$name]) && is_string($_POST[$name]) ? sanitize_text_field(wp_unslash($_POST[$name])) : '';
    }

    /**
     * @return array{state: string, action: string, reason: string, key: string}
     */
    private static function outcome(string $state, string $action, string $reason, string $key): array
    {
        return ['state' => $state, 'action' => $action, 'reason' => $reason, 'key' => $key];
    }
}

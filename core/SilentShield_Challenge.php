<?php
/**
 * Local challenge page with a proof-of-work and a short-lived pass cookie.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

use Forge12\Security\Controller\ControllerGDPR;
use Forge12\Security\Forge12_Security;

if (!defined('ABSPATH')) { exit; }

/**
 * The page a suspicious visitor gets instead of the site, and the pass that
 * lets the visitor through afterwards.
 *
 * The page asks the browser to find a number that, appended to a signed seed,
 * gives a SHA-256 hash with 16 leading zero bits. A browser does that in well
 * under a second; a simple bot that does not run JavaScript never gets there.
 * That is all it does: it slows simple bots down. It does not stop a client
 * that runs a real browser engine, and nothing on the page says otherwise.
 *
 * Everything is served by this plugin itself. The page has no font, image or
 * script from anywhere else, and the cookie carries only an expiry and a
 * signature, nothing that identifies the visitor.
 *
 * Runs on plugins_loaded, before init. The text domain is loaded at
 * plugins_loaded priority 1 (BaseApp::load_textdomain()), so __() is safe here;
 * script and style are put through the methods of the registries rather than
 * the wp_register_* wrappers, which report any call before init.
 */
final class SilentShield_Challenge
{
    /** Name of the pass cookie. */
    public const COOKIE = 'f12sec_ss_pass';

    /** Form field holding the seed. */
    public const FIELD_SEED = 'f12sec_ss_seed';

    /** Form field holding the solution. */
    public const FIELD_NONCE = 'f12sec_ss_nonce';

    /** How long a seed may be solved, in seconds. */
    public const SEED_TTL = 300;

    /** How long the pass cookie is valid, in seconds. */
    public const COOKIE_TTL = 1800;

    /** Leading zero bits the hash of seed and nonce must have. */
    public const DIFFICULTY_BITS = 16;

    /** Longest nonce accepted. */
    public const NONCE_MAX = 64;

    /** Context mixed into the cookie signature, so a seed never passes as a cookie. */
    private const COOKIE_CONTEXT = 'f12sec_ss_pass|';

    /** Script handle of the page. */
    private const SCRIPT_HANDLE = 'forge12-security-challenge';

    /** Style handle of the page. */
    private const STYLE_HANDLE = 'forge12-security-challenge';

    /** @var int|null Fixed clock for tests, null for the real one. */
    private static ?int $now = null;

    /**
     * A fresh seed: expiry, random part and their signature.
     *
     * @return string "expires.random.hmac".
     */
    public static function seed(): string
    {
        $expires = self::clock() + self::SEED_TTL;
        $random  = bin2hex(random_bytes(16));

        return $expires . '.' . $random . '.' . self::seed_mac($expires . '.' . $random);
    }

    /**
     * Whether the nonce solves the seed.
     *
     * The seed must carry a valid signature of this site and not be expired,
     * and sha256(seed . nonce) must start with DIFFICULTY_BITS zero bits. This
     * only checks; whoever hands out a pass for a solution asks
     * redeem_solution(), which also spends the seed.
     *
     * @param string $seed  Seed as issued by seed().
     * @param string $nonce Solution found by the browser.
     * @return bool
     */
    public static function verify_solution(string $seed, string $nonce): bool
    {
        if (!preg_match('/^(\d{1,12})\.([a-f0-9]{32})\.([a-f0-9]{64})$/D', $seed, $m)) {
            return false;
        }
        if (!preg_match('/^[\x21-\x7E]{1,' . self::NONCE_MAX . '}$/D', $nonce)) {
            return false;
        }
        if (!hash_equals(self::seed_mac($m[1] . '.' . $m[2]), $m[3])) {
            return false;
        }
        if ((int) $m[1] < self::clock()) {
            return false;
        }

        return self::has_leading_zero_bits(hash('sha256', $seed . $nonce, true), self::DIFFICULTY_BITS);
    }

    /**
     * Whether the nonce solves the seed, and the seed has not been used for a pass before.
     *
     * The one call that may hand something out for a solution. A solved seed is
     * spent by the first pass it earns: passed on to a fleet of bots, it used to
     * earn each of them its own for five minutes.
     *
     * @param string $seed  Seed as issued by seed().
     * @param string $nonce Solution found by the browser.
     * @return bool True only for the first caller with a valid solution.
     * @since  3.11.5
     */
    public static function redeem_solution(string $seed, string $nonce): bool
    {
        if (!self::verify_solution($seed, $nonce)) {
            return false;
        }

        return AtomicTransient::claim('f12sec_seed_used_' . substr(hash('sha256', $seed), 0, 40), self::SEED_TTL + 60);
    }

    /**
     * Set the pass cookie, for the browser and for the rest of this request.
     *
     * When headers are already out (CLI, tests) only the request copy is set.
     *
     * @return void
     */
    public static function issue_cookie(): void
    {
        $expires = self::clock() + self::COOKIE_TTL;
        $value   = $expires . '.' . self::cookie_mac((string) $expires);

        if (!headers_sent()) {
            setcookie(self::COOKIE, $value, self::cookie_options($expires));
        }

        $_COOKIE[self::COOKIE] = $value;
    }

    /**
     * Options for setcookie(): HttpOnly, SameSite=Lax, Secure on SSL.
     *
     * @param int $expires Unix time the cookie ends.
     * @return array{expires: int, path: string, domain: string, secure: bool, httponly: bool, samesite: string}
     */
    public static function cookie_options(int $expires): array
    {
        $path   = defined('COOKIEPATH') && '' !== (string) COOKIEPATH ? (string) COOKIEPATH : '/';
        $domain = defined('COOKIE_DOMAIN') && is_string(COOKIE_DOMAIN) ? COOKIE_DOMAIN : '';

        return [
            'expires'  => $expires,
            'path'     => $path,
            'domain'   => $domain,
            'secure'   => is_ssl(),
            'httponly' => true,
            'samesite' => 'Lax',
        ];
    }

    /**
     * Whether the request carries a valid, unexpired pass cookie.
     *
     * @return bool
     */
    public static function has_valid_cookie(): bool
    {
        $value = isset($_COOKIE[self::COOKIE]) && is_string($_COOKIE[self::COOKIE]) ? sanitize_text_field(wp_unslash($_COOKIE[self::COOKIE])) : '';

        if (!preg_match('/^(\d{1,12})\.([a-f0-9]{64})$/D', $value, $m)) {
            return false;
        }
        if (!hash_equals(self::cookie_mac($m[1]), $m[2])) {
            return false;
        }

        return (int) $m[1] >= self::clock();
    }

    /**
     * Check a posted solution and, when it holds, set the pass cookie.
     *
     * Neither redirects nor exits: the caller sends the visitor on.
     *
     * @return bool True when the cookie was issued.
     */
    public static function handle_submission(): bool
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The signed seed is what is verified here, not a CSRF token.
        $seed = isset($_POST[self::FIELD_SEED]) && is_string($_POST[self::FIELD_SEED]) ? sanitize_text_field(wp_unslash($_POST[self::FIELD_SEED])) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The proof-of-work is what is verified here, not a CSRF token.
        $nonce = isset($_POST[self::FIELD_NONCE]) && is_string($_POST[self::FIELD_NONCE]) ? sanitize_text_field(wp_unslash($_POST[self::FIELD_NONCE])) : '';

        if ('' === $seed || '' === $nonce || !self::redeem_solution($seed, $nonce)) {
            return false;
        }

        self::issue_cookie();

        return true;
    }

    /**
     * Print the challenge page.
     *
     * Only prints. Status code, no-cache headers and the end of the request
     * belong to the caller, which knows why the page is shown.
     *
     * @param array{text?: string, code?: string, url?: string, label?: string} $unblock          What to offer a person wrongly challenged; empty for nothing.
     * @param array{text?: string, code?: string, url?: string, label?: string} $noscript_unblock The same, printed only inside <noscript>; empty for nothing.
     * @return void
     */
    public static function render(array $unblock = [], array $noscript_unblock = []): void
    {
        $lang    = str_replace('_', '-', (string) get_bloginfo('language'));
        $charset = (string) get_bloginfo('charset');
        $seed    = self::seed();
        $action  = self::form_action();
        $style   = self::style_tag();
        $script  = self::script_tag();

        include F12_SECURITY_DIR . 'controller/firewall/partials/silentshield-challenge.php';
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

    /**
     * Reset static state. Tests only.
     *
     * @return void
     */
    public static function reset_for_tests(): void
    {
        self::$now = null;
    }

    /**
     * Current time, or the fixed test clock.
     *
     * @return int
     */
    private static function clock(): int
    {
        return self::$now ?? time();
    }

    /**
     * Signature of a seed body.
     *
     * @param string $body "expires.random".
     * @return string Hex HMAC.
     */
    private static function seed_mac(string $body): string
    {
        return hash_hmac('sha256', $body, wp_salt('auth'));
    }

    /**
     * Signature of a cookie expiry, in its own context.
     *
     * @param string $expires Expiry as digits.
     * @return string Hex HMAC.
     */
    private static function cookie_mac(string $expires): string
    {
        return hash_hmac('sha256', self::COOKIE_CONTEXT . $expires . '|' . self::visitor_key(), wp_salt('auth'));
    }

    /**
     * Whom a cookie is for: the challenge key of this request's network prefix and User-Agent.
     *
     * Part of the signature only, never of the value, so the cookie still
     * carries nothing that identifies the visitor — but one that was solved in
     * one browser is not valid in another, or from another network.
     *
     * @return string Challenge_Identity::key(), '' when the address has no usable prefix.
     */
    private static function visitor_key(): string
    {
        return Challenge_Identity::key(self::client_ip(), RequestInput::user_agent());
    }

    /**
     * The visitor's address, resolved the way the rest of the plugin resolves it.
     *
     * @return string
     */
    private static function client_ip(): string
    {
        $app        = class_exists(Forge12_Security::class) ? Forge12_Security::getInstance() : null;
        $gdpr       = $app ? $app->get_controller(ControllerGDPR::class) : null;
        $anonymizer = $gdpr ? $gdpr->get_extension('ip_anonymizer') : null;

        if ($anonymizer && method_exists($anonymizer, 'get_client_ip')) {
            return (string) $anonymizer->get_client_ip();
        }

        $remote = isset($_SERVER['REMOTE_ADDR']) ? trim(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR']))) : '';

        return filter_var($remote, FILTER_VALIDATE_IP) ? $remote : '';
    }

    /**
     * Whether a binary hash starts with the given number of zero bits.
     *
     * @param string $hash Raw binary hash.
     * @param int    $bits Number of leading zero bits.
     * @return bool
     */
    private static function has_leading_zero_bits(string $hash, int $bits): bool
    {
        $full = intdiv($bits, 8);
        if (str_repeat("\0", $full) !== substr($hash, 0, $full)) {
            return false;
        }

        $rest = $bits % 8;
        if (0 === $rest) {
            return true;
        }

        return 0 === (ord($hash[$full]) >> (8 - $rest));
    }

    /**
     * The URL the form posts back to: the page that was asked for.
     *
     * @return string Unescaped URL.
     */
    private static function form_action(): string
    {
        $uri = RequestInput::uri();

        // Only a path on this site; anything else falls back to the front page.
        return str_starts_with($uri, '/') && !str_starts_with($uri, '//') && !str_starts_with($uri, '/\\') ? $uri : home_url('/');
    }

    /**
     * The page stylesheet as one style element, through the style registry.
     *
     * @return string
     */
    private static function style_tag(): string
    {
        $styles = wp_styles();

        if (!$styles->query(self::STYLE_HANDLE, 'registered')) {
            $styles->add(self::STYLE_HANDLE, false, [], F12_SECURITY_VERSION);
            $styles->add_inline_style(self::STYLE_HANDLE, self::styles());
        }

        // The registry prints a handle once per process; a second page in the
        // same process still needs its own copy.
        $styles->done = array_diff($styles->done, [self::STYLE_HANDLE]);

        ob_start();
        $styles->do_items([self::STYLE_HANDLE]);

        return (string) ob_get_clean();
    }

    /**
     * The script element, through the script registry.
     *
     * @return string
     */
    private static function script_tag(): string
    {
        $scripts = wp_scripts();

        if (!$scripts->query(self::SCRIPT_HANDLE, 'registered')) {
            $scripts->add(self::SCRIPT_HANDLE, F12_SECURITY_URL . 'assets/silentshield-challenge.js', [], F12_SECURITY_VERSION);
        }

        $scripts->done = array_diff($scripts->done, [self::SCRIPT_HANDLE]);

        ob_start();
        $scripts->do_items([self::SCRIPT_HANDLE]);

        return (string) ob_get_clean();
    }

    /**
     * The stylesheet. No font import, no image.
     *
     * @return string CSS, without the surrounding tag.
     */
    private static function styles(): string
    {
        return '*{margin:0;padding:0;box-sizing:border-box}'
            . 'body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;'
            . 'background:#f0f2f5;color:#1d2327;display:flex;align-items:center;'
            . 'justify-content:center;min-height:100vh;padding:24px}'
            . '.container{background:#fff;border-radius:12px;padding:48px;max-width:500px;'
            . 'text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.08)}'
            . 'h1{font-size:24px;margin-bottom:8px}'
            . 'p{color:#646970;font-size:15px;line-height:1.5;margin-bottom:16px}'
            . '.status:empty{margin:0}'
            . '.notice{background:#fcf9e8;color:#1d2327;padding:12px 16px;border-radius:8px;font-size:14px}'
            . 'button{font:inherit;padding:8px 16px;border-radius:6px;border:1px solid #8c8f94;background:#f6f7f7;cursor:pointer}'
            . 'a{color:#2271b1}'
            . '@media (prefers-color-scheme:dark){'
            . 'body{background:#1d2327;color:#f0f0f1}'
            . '.container{background:#2c3338;box-shadow:none}'
            . 'p{color:#c3c4c7}'
            . '.notice{background:#3a3524;color:#f0f0f1}'
            . 'a{color:#72aee6}'
            . '}';
    }
}

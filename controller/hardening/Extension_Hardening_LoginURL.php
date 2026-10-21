<?php
/**
 * @package Forge12Security
 * @since   3.5.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\Secret;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Core\PathMap;
use Forge12\Security\Core\RequestInput;

/**
 * Move the login page to an address of the operator's choosing.
 *
 * `wp-login.php` is the one URL every WordPress installation shares, which
 * makes it the one URL every credential-stuffing tool starts at. Moving it does
 * not make a weak password strong, and anyone who reads the HTML carefully
 * enough will find the new address — but it removes this site from the list of
 * things a script can try without looking, and that is most of the traffic.
 *
 * Until 3.4.9 the address could be typed into the settings screen but only the
 * paid add-on acted on it: the field saved happily and the login page did not
 * move. A setting that records an intention nobody carries out is worse than no
 * setting, so the behaviour lives here now.
 *
 * @since 3.5.0
 */
class Extension_Hardening_LoginURL extends BaseControllerComponent
{
    /**
     * How long a visit to the custom address grants access to wp-login.php.
     *
     * Long enough to submit the form and follow a redirect, short enough that a
     * shared address does not leave the door open behind whoever used it.
     *
     * @since 3.5.0
     */
    private const TICKET_LIFETIME = 300;

    /**
     * The configured slug, without slashes.
     *
     * @var string
     */
    private string $slug = '';

    /**
     * The paths this guard compares against, worked out once per request.
     *
     * @var array<string, mixed>|null
     */
    private ?array $paths = null;

    /**
     * Register the rewrite and the guards, if a slug is set.
     *
     * @return void
     * @since  3.5.0
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();
        $this->slug = $this->normalize_slug((string) ($app->get_settings()['hardening_custom_login_slug'] ?? ''));

        if ('' === $this->slug || !$app->is_module_enabled('hardening')) {
            return;
        }

        add_action('init', [$this, 'add_rewrite_rule'], 1);
        add_action('wp_loaded', [$this, 'guard_login']);
        add_filter('login_url', [$this, 'filter_login_url'], 10, 3);
        add_filter('site_url', [$this, 'filter_site_url'], 10, 4);
        add_filter('wp_redirect', [$this, 'filter_redirect'], 10, 2);
    }

    /**
     * Reduce a configured slug to something safe to put in a path.
     *
     * @param string $raw The value as stored.
     * @return string The slug, or an empty string when it is unusable.
     * @since  3.5.0
     */
    public static function normalize_slug(string $raw): string
    {
        $slug = sanitize_title(trim($raw, "/ \t\n\r\0\x0B"));

        // Names WordPress already owns would shadow a real path.
        $reserved = ['wp-admin', 'wp-login', 'wp-content', 'wp-includes', 'admin', 'login'];

        return in_array($slug, $reserved, true) ? '' : $slug;
    }

    /**
     * Point the custom address at wp-login.php.
     *
     * @return void
     * @since  3.5.0
     */
    public function add_rewrite_rule(): void
    {
        add_rewrite_rule('^' . preg_quote($this->slug, '/') . '/?$', 'wp-login.php', 'top');

        // A rewrite rule added on init does nothing until the rules are
        // rebuilt. Without this the address answers 404 until somebody happens
        // to save the permalink settings — which reads as "the feature is
        // broken", and the operator has by then already been locked out of
        // wp-login.php.
        if (get_option('f12sec_login_slug_active') !== $this->slug) {
            flush_rewrite_rules(false);
            update_option('f12sec_login_slug_active', $this->slug, false);
        }
    }


    /**
     * The paths this guard compares against, as this installation serves them.
     *
     * Every one of these used to be written out by hand — '/wp-login.php',
     * '/wp-admin', '/wp-admin/admin-ajax.php', '/' . $slug. On a WordPress that
     * does not sit at the root of its domain, not one of them ever matched: on
     * example.com/blog/ the request path is /blog/wp-login.php, every
     * comparison below failed, and the whole guard did nothing while the
     * settings screen reported that the login page had moved. The wordpress.org
     * review of 2026-09-10 named the admin-ajax line; the other three were the
     * same mistake and nobody had reported them, because there was no test.
     *
     * Derived rather than assembled, and from two different roots on purpose:
     * wp-login.php and wp-admin live under site_url(), the rewrite rule for the
     * custom slug lives under home_url(), and on an installation that gives
     * WordPress its own directory those two are not the same place.
     *
     * site_url() is asked without a path deliberately. filter_site_url() below
     * rewrites any path containing wp-login.php into the custom slug, so asking
     * it for that path would hand back the custom address and leave this
     * comparing the address against itself.
     *
     * @return array<string, mixed> Keys: login, login_bare, admin, slug, passthrough.
     * @since  3.7.3
     */
    private function paths(): array
    {
        if (null !== $this->paths) {
            return $this->paths;
        }

        $path_of = static function (string $url): string {
            return rtrim((string) (wp_parse_url($url, PHP_URL_PATH) ?: ''), '/');
        };

        $site = $path_of(site_url());

        $this->paths = [
            'login'      => $site . '/wp-login.php',

            // Somebody who types the address without the extension, and any
            // permalink shape that drops it.
            'login_bare' => $site . '/wp-login',

            'admin'      => $path_of(admin_url()),
            'slug'       => $path_of(home_url($this->slug)),

            // The two entry points below wp-admin that load plugins and are
            // meant for visitors who are not logged in: wp_ajax_nopriv_* and
            // admin_post_nopriv_*. Refusing these would break contact forms and
            // consent banners on the front end of every site using a custom
            // login address.
            //
            // Nothing else under wp-admin needs listing. load-styles.php and
            // load-scripts.php never load WordPress — they require a handful of
            // files directly and no plugin among them, so this code does not
            // run there at all. Everything else below wp-admin is a static file
            // the web server answers without PHP.
            'passthrough' => [
                $path_of(admin_url('admin-ajax.php')),
                $path_of(admin_url('admin-post.php')),
            ],
        ];

        return $this->paths;
    }

    /**
     * Answer 404 for the standard login address, and serve the custom one.
     *
     * @return void
     * @since  3.5.0
     */
    public function guard_login(): void
    {
        // As sent. sanitize_text_field() decodes percent escapes, and the whole
        // question here is which path was actually requested — /wp-%6Cogin.php
        // must be recognised as wp-login.php, not turned into it after the
        // comparison has already been made.
        $request_uri = RequestInput::uri();
        $parsed = wp_parse_url($request_uri);
        $path = rtrim((string) ($parsed['path'] ?? ''), '/');
        $paths = $this->paths();

        // wp-admin for anonymous visitors is the other half of the same door:
        // without this, /wp-admin redirects straight to the login page and the
        // Location header names the address that was just hidden.
        //
        // This half runs first, and that is the fix rather than a detail. It
        // used to sit at the bottom of the method, below an `if (is_admin())
        // return;`, and therefore never ran at all: wp-admin/admin.php defines
        // WP_ADMIN on its line 15 and only then loads WordPress on line 35, so
        // is_admin() is already true when wp_loaded fires and the method
        // returned before reaching it. Every request this branch was written to
        // refuse walked past it, on every installation, since 3.5.0.
        //
        // The trailing slash on both sides keeps /wp-adminfoo out: it is
        // compared as '/wp-adminfoo/' against '/wp-admin/'.
        if (str_starts_with($path . '/', $paths['admin'] . '/')) {
            if (is_user_logged_in() || in_array($path, $paths['passthrough'], true)) {
                return;
            }

            $this->send_404();
        }

        if (is_admin()) {
            return;
        }

        // The custom address itself: hand out a short-lived ticket and load the
        // login page in place.
        if ($path === $paths['slug']) {
            set_transient($this->ticket_key(), 1, self::TICKET_LIFETIME);
            require_once PathMap::abspath() . 'wp-login.php';
            exit;
        }

        if (in_array($path, [$paths['login'], $paths['login_bare']], true)) {
            $query = (string) ($parsed['query'] ?? '');
            parse_str($query, $params);

            // Password-protected posts post here and have nothing to do with
            // logging in.
            if (isset($params['action']) && 'postpass' === $params['action']) {
                return;
            }

            // Logging out has to work from the admin bar, where the link points
            // at wp-login.php and the visitor is already authenticated.
            if (is_user_logged_in()) {
                return;
            }

            if (get_transient($this->ticket_key())) {
                return;
            }

            $this->send_404();
        }
    }

    /**
     * Rewrite the login URL WordPress hands out.
     *
     * @param string $login_url    The URL WordPress built.
     * @param string $redirect     Where to go after logging in.
     * @param bool   $force_reauth Whether re-authentication is being forced.
     * @return string The custom address.
     * @since  3.5.0
     */
    public function filter_login_url(string $login_url, string $redirect, bool $force_reauth): string
    {
        $url = home_url($this->slug);

        if ('' !== $redirect) {
            $url = add_query_arg('redirect_to', rawurlencode($redirect), $url);
        }

        if ($force_reauth) {
            $url = add_query_arg('reauth', '1', $url);
        }

        return $url;
    }

    /**
     * Replace wp-login.php in URLs WordPress builds from site_url().
     *
     * @param string      $url     The complete URL.
     * @param string      $path    The path that was requested.
     * @param string|null $scheme  The scheme.
     * @param int|null    $blog_id The site ID.
     * @return string The rewritten URL.
     * @since  3.5.0
     */
    public function filter_site_url(string $url, string $path, ?string $scheme, ?int $blog_id): string
    {
        if (str_contains($path, 'wp-login.php')) {
            $url = str_replace('wp-login.php', $this->slug, $url);
        }

        return $url;
    }

    /**
     * Replace wp-login.php in redirects.
     *
     * @param string $location Where WordPress is about to send the visitor.
     * @param int    $status   The HTTP status.
     * @return string The rewritten location.
     * @since  3.5.0
     */
    public function filter_redirect(string $location, int $status): string
    {
        if (str_contains($location, 'wp-login.php')) {
            $location = str_replace('wp-login.php', $this->slug, $location);
        }

        return $location;
    }

    /**
     * Answer as though the address did not exist.
     *
     * @return void
     * @since  3.5.0
     */
    private function send_404(): void
    {
        status_header(404);
        nocache_headers();

        $template = get_query_template('404');

        if ('' !== $template && file_exists($template)) {
            include $template;
        } else {
            echo '<!DOCTYPE html><html><head><title>404</title><meta name="robots" content="noindex"></head>'
                . '<body><h1>' . esc_html__('Not Found', 'forge12-security') . '</h1></body></html>';
        }

        exit;
    }

    /**
     * Transient key identifying the visitor who came through the custom address.
     *
     * Keyed on address and User-Agent, signed with a secret this plugin owns.
     * Not wp_salt('auth'): that salt signs session cookies, and nothing outside
     * WordPress's own authentication has any business deriving values from it.
     *
     * @return string The transient key.
     * @since  3.5.0
     */
    private function ticket_key(): string
    {
        $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';

        return 'f12sec_login_ticket_' . hash_hmac('sha256', $ip . '|' . $ua, Secret::get('login_url'));
    }
}

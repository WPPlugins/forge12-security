<?php
/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\RequestInput;
use Forge12\Security\Core\ServiceAllowlist;
use Forge12\Security\Core\TrustedIPs;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_RestRoute;

/**
 * User API hardening extension that prevents user enumeration and restricts REST API access.
 *
 * @since 1.0.0
 */
class Extension_Hardening_UserAPI extends BaseControllerComponent
{
    /**
     * Register user enumeration prevention and REST API restriction hooks.
     *
     * @return void
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();

        if (!$app->is_module_enabled('hardening')) {
            return;
        }

        $settings = $app->get_settings();

        if (!empty($settings['hardening_prevent_user_enum'])) {
            add_filter('redirect_canonical', [$this, 'block_user_enum_redirect'], 10, 2);
            add_filter('rest_endpoints', [$this, 'remove_user_endpoints']);
        }

        // Hooked whenever the hardening module is on, not only when the
        // restriction is. Two things depend on that. Routes closed by hand have
        // to stay closed even with the global restriction off — otherwise
        // "never answer this anonymously" would be a setting that only applies
        // while a different setting is on. And the list of observed routes has
        // to fill up *before* the restriction is switched on, or an operator
        // could only learn what the restriction breaks by breaking it.
        add_filter('rest_authentication_errors', [$this, 'restrict_rest_api']);

        add_action('f12sec_rest_routes_trim', [$this, 'trim_routes']);

        if (!wp_next_scheduled('f12sec_rest_routes_trim')) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', 'f12sec_rest_routes_trim');
        }
    }

    /**
     * Block author archive enumeration redirects (e.g. ?author=1).
     *
     * `$redirect_url` may already be false. WordPress sets it so a few lines
     * above the filter, whenever the redirect would point at a post the visitor
     * is not allowed to read, and the filter's own documentation invites any
     * plugin to do the same ("Returning false to this filter will cancel the
     * redirect"). Declaring `string` made that a TypeError, and a TypeError on
     * the front end is a blank page in place of a URL that was merely not going
     * to redirect. A cancelled redirect is passed back unchanged.
     *
     * @param string|false $redirect_url  The canonical redirect URL, or false when already cancelled.
     * @param string       $requested_url The originally requested URL.
     * @return string|false The redirect URL or false to cancel the redirect.
     */
    public function block_user_enum_redirect(string|false $redirect_url, string $requested_url): string|false
    {
        // Any author parameter, in any position and however it is encoded —
        // the query is parsed the way PHP fills $_GET, which is what
        // canonical.php reads. A regex for "?author=<digits>" let
        // ?x=1&author=1 and ?author=%31 through (F12S-42).
        $query = (string) wp_parse_url($requested_url, PHP_URL_QUERY);

        if ('' !== $query) {
            parse_str($query, $args);

            if (array_key_exists('author', array_change_key_case($args, CASE_LOWER))) {
                return false;
            }
        }

        return $redirect_url;
    }

    /**
     * Remove user-related REST API endpoints for unauthenticated requests.
     *
     * @param array $endpoints The registered REST API endpoints.
     * @return array Filtered endpoints with user routes removed for guests.
     */
    public function remove_user_endpoints(array $endpoints): array
    {
        if (is_user_logged_in()) {
            return $endpoints;
        }

        $user_routes = ['/wp/v2/users', '/wp/v2/users/(?P<id>[\d]+)'];

        foreach ($user_routes as $route) {
            if (isset($endpoints[$route])) {
                unset($endpoints[$route]);
            }
        }

        return $endpoints;
    }

    /**
     * Restrict REST API access to authenticated users only.
     *
     * The parameter is as wide as WordPress says it is, and no narrower. Core's
     * own docblock on the filter reads `WP_Error|null|true` — true meaning an
     * earlier callback authenticated the request and nobody else need look. A
     * signature of `?\WP_Error` therefore fatals the moment anything returns
     * true, which is not hypothetical: core's own rest_cookie_check_errors()
     * returns true, and so does rest_application_password_check_errors().
     *
     * Today that never reaches us because this callback runs at priority 10 and
     * those two run at 100 and 90. That is an accident of ordering, not a
     * guarantee — any plugin filtering below 10 and succeeding would have taken
     * the whole REST API down with a TypeError. It is the same defect as the
     * one in block_user_enum_redirect() above, found the same way.
     *
     * @param \WP_Error|bool|null $result The current authentication result.
     * @return \WP_Error|bool|null A WP_Error if access is denied, or the result unchanged.
     */
    public function restrict_rest_api(\WP_Error|bool|null $result): \WP_Error|bool|null
    {
        if ($result !== null) {
            return $result;
        }

        if (is_user_logged_in()) {
            return $result;
        }

        // Shown in the log and handed to the filter below, as before. It is not
        // what the decision is made on.
        $request_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';

        // The route WordPress dispatches to: from the POST body, the query or
        // the path, decoded, lower-cased. Deciding on the sanitised URI let
        // /wp/v2/USERS, ?rest_route=/wp/v2/%75sers and a POST body with
        // rest_route past a route closed on the page (F12S-13). Empty only
        // when this filter runs outside a request WordPress serves as REST.
        $route = RequestInput::rest_route();

        if ('' === $route) {
            $route = Model_RestRoute::normalise(RequestInput::uri());
        }

        $decision = Model_RestRoute::decision_for_route($route, $this->routes_typed_by_hand());

        // Closed by hand. Applies whether or not the global restriction is on:
        // an operator who shuts one route has said something more specific than
        // the switch, and a route they closed must not reopen because they
        // later turned the switch off.
        if (Model_RestRoute::DECISION_BLOCK === $decision) {
            return $this->refuse($request_uri, $route);
        }

        $settings = Forge12_Security::getInstance()->get_settings();

        if (empty($settings['hardening_restrict_rest_api'])) {
            $this->record_route($route, false);

            return $result;
        }

        // Opened by hand, on the page or in the settings field.
        if (Model_RestRoute::DECISION_ALLOW === $decision) {
            $this->record_route($route, false);

            return $result;
        }

        // Allow oembed endpoints for external embeds. The route, not the URL:
        // a "/oembed/" anywhere in the query opened every other route.
        if (str_starts_with(strtolower($route), '/oembed/')) {
            $this->record_route($route, false);

            return $result;
        }

        // The same two exemptions the firewall grants, in the same order and
        // from the same lists. This rule had neither, so an operator who had
        // already told the plugin to trust an address still had no way to let
        // an integration through — the only remedy was switching the whole
        // setting off, which is what the site that reported this ended up
        // doing.
        if (TrustedIPs::is_current_request_trusted()) {
            $this->record_route($route, false);

            return $result;
        }

        if (ServiceAllowlist::is_current_request_allowed()) {
            $this->record_route($route, false);

            return $result;
        }

        /**
         * Let an anonymous REST request through.
         *
         * The allowlists above are addressed by IP, which answers for a crawler
         * or a monitoring service and not for an integration that calls one
         * route from anywhere. This is where such a route says so.
         *
         * Since 3.7.0 the same thing can be done on the REST Routes page
         * without writing any code, and that is the way to point somebody who
         * asks. The filter stays because it is the one that works from a
         * mu-plugin, before this plugin's settings are readable.
         *
         * @since 3.3.49
         *
         * @param bool   $allow       Whether to permit the request. Default false.
         * @param string $request_uri The requested URI.
         */
        if (apply_filters('forge12_security/hardening/allow_anonymous_rest', false, $request_uri)) {
            $this->record_route($route, false);

            return $result;
        }

        return $this->refuse($request_uri, $route);
    }

    /**
     * Refuse one anonymous REST request, and write down that it happened.
     *
     * @param string $request_uri The requested URI, for the log.
     * @param string $route       The route the decision was made on, for the observed list.
     * @return \WP_Error The refusal.
     * @since  3.7.0
     */
    private function refuse(string $request_uri, string $route): \WP_Error
    {
        $this->record_route($route, true);
        $this->log_rest_block($request_uri);

        return new \WP_Error(
            'rest_forbidden',
            __('REST API access restricted to authenticated users.', 'forge12-security'),
            // 403, not 401. This plugin answers a refusal with 403 or 429 and
            // nothing else, and a 401 without a WWW-Authenticate header asks
            // the client to start an authentication exchange that is not on
            // offer — so every well-behaved client retried, and the operator
            // reading the response could not tell our refusal from the site's.
            ['status' => 403]
        );
    }

    /**
     * Note that a route was asked for, and how it was answered.
     *
     * @param string $route   The requested route.
     * @param bool   $blocked Whether the request was refused.
     * @return void
     * @since  3.7.0
     */
    private function record_route(string $route, bool $blocked): void
    {
        $settings = Forge12_Security::getInstance()->get_settings();

        if (empty($settings['hardening_rest_routes_log'])) {
            return;
        }

        (new Model_RestRoute(Forge12_Security::getInstance()))->record($route, $blocked);
    }

    /**
     * The routes an operator typed into the settings field.
     *
     * The page lists what has been seen; this field is for what has not been
     * seen yet — an integration that is about to be installed, or one that
     * only calls its route once a month.
     *
     * @return string[] Routes, one per line, empty lines dropped.
     * @since  3.7.0
     */
    private function routes_typed_by_hand(): array
    {
        $settings = Forge12_Security::getInstance()->get_settings();
        $raw = (string) ($settings['hardening_rest_allow_routes'] ?? '');

        if ('' === trim($raw)) {
            return [];
        }

        $lines = preg_split('/\r\n|\r|\n/', $raw) ?: [];

        return array_values(array_filter(array_map('trim', $lines), static fn(string $line): bool => '' !== $line));
    }

    /**
     * Keep the observed-routes table from growing without end.
     *
     * @return void
     * @since  3.7.0
     */
    public function trim_routes(): void
    {
        (new Model_RestRoute(Forge12_Security::getInstance()))->trim();
    }
    /**
     * Record a refused REST request, at most once per address per window.
     *
     * Written because the rule did not write anything at all. A site reported
     * its integration being blocked while both the security log and the audit
     * log stayed empty, which left the operator comparing screenshots to guess
     * who had refused the request — us, the host, or WordPress.
     *
     * Throttled because this rule can fire on every anonymous request a public
     * site receives, and an unthrottled entry per request would bury the log it
     * is meant to fill. Logged at info: it belongs in the log, and it is not
     * news worth mailing about. An operator who does want mail for it can raise
     * it through the usual filter on the log event.
     *
     * @param string $request_uri The requested URI.
     * @return void
     * @since  3.3.49
     */
    private function log_rest_block(string $request_uri): void
    {
        $ip = TrustedIPs::current_hash();
        $key = 'f12sec_rest_block_' . md5($ip . '|' . $request_uri);

        if (false !== get_transient($key)) {
            return;
        }

        set_transient($key, 1, 15 * MINUTE_IN_SECONDS);

        do_action(
            'forge12_security/log',
            'rest_blocked',
            sprintf(
                /* translators: %s: the requested REST route */
                __('REST request refused — the API is restricted to authenticated users: %s', 'forge12-security'),
                $request_uri
            ),
            'info',
            [
                LogText::KEY  => LogText::of('REST request refused — the API is restricted to authenticated users: %s', [$request_uri]),
                'request_uri' => $request_uri,
                'method'      => isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : '',
                'setting'     => 'hardening_restrict_rest_api',
            ]
        );
    }
}

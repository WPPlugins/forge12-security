<?php
/**
 * Bot protection on the login, registration and password-reset forms.
 *
 * Replaces the reCAPTCHA integration that stood here until 3.3.44. That one
 * loaded Google's script into every visitor's browser, which handed Google the
 * address of everybody who so much as opened the login page and set Google's
 * cookies while doing it — a disclosure to a third country that the site
 * operator then had to explain in their privacy policy, for a form only they
 * ever use. SilentShield is Forge12's own service, so the same protection is a
 * contract an operator can actually sign rather than a paragraph they have to
 * justify.
 *
 * What has not changed is the shape of the thing, and it is worth being plain
 * about it: this is still a third-party script running in the visitor's
 * browser, and the visitor's address still reaches somebody else. The
 * difference is who that somebody is and what recourse the operator has, not
 * that the transfer stopped happening. The data protection page says exactly
 * that rather than implying the problem went away.
 *
 * How it works: a loader is enqueued on the login screen and pulls the
 * behaviour client from the API host. That client watches how the form is
 * filled in and leaves a `behavior_nonce` on it. On submission this class asks
 * the API what that nonce was worth.
 *
 * It fails open, deliberately and by default. This guards the door an operator
 * uses to reach their own site, and an outage at the API — or a blocked
 * outbound request, or an expired key — must never be the reason nobody can log
 * in. A site that cannot be administered is a worse outcome than one bot that
 * got a login attempt. Sites that would rather be locked out than let a bot
 * through can invert it with the filter below.
 *
 * @package Forge12Security
 * @since   3.3.44
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\SilentShield_Diagnosis;
use Forge12\Security\Core\SilentShield_Exchange;
use Forge12\Security\Core\SilentShield_HumanFeatures;
use Forge12\Security\Core\SilentShield_Pepper;
use Forge12\Security\Core\SilentShield_Transport_Http;
use Forge12\Security\Core\TrustedIPs;
use Forge12\Security\Forge12_Security;

class Extension_Hardening_SilentShield extends BaseControllerComponent
{
    /**
     * The European endpoint, and the default on purpose.
     *
     * SilentShield answers on two hosts. `api.silentshield.io` sits behind
     * Cloudflare, which terminates TLS and therefore sees the address of every
     * visitor the check is run for; `api-eu.silentshield.io` is served directly
     * from Germany with no CDN in front of it. Since the entire reason
     * reCAPTCHA was removed in 3.3.44 was to stop routing visitors through a
     * third party in another jurisdiction, defaulting to the Cloudflare host
     * would have reintroduced most of what the change set out to fix — quietly,
     * and under a privacy page claiming the opposite.
     *
     * Installations outside the EU can point this at the other host with the
     * F12_SECURITY_SILENTSHIELD_API_URL constant (the older name
     * F12_SILENTSHIELD_API_URL is still read). The data protection page reports
     * whichever one is actually in use rather than assuming this one.
     */
    private const DEFAULT_API_URL = 'https://api-eu.silentshield.io';

    /** The field the behaviour client leaves on the form. */
    private const NONCE_FIELD = 'behavior_nonce';

    /** The field the loader adds once the client has loaded ("loaded") or failed to ("failed"). */
    private const CLIENT_FIELD = 'f12sec_behaviour_client';

    /**
     * Hook the login forms.
     *
     * @return void
     * @since  3.3.44
     */
    public function on_init(): void
    {
        // Registered whatever the settings say, because its whole purpose is to
        // tell an operator why the settings are not working yet.
        add_action('rest_api_init', [$this, 'register_routes']);

        if (!$this->is_configured()) {
            return;
        }

        add_action('login_enqueue_scripts', [$this, 'enqueue_client']);

        add_filter('authenticate', [$this, 'verify_login'], 20, 3);
        add_filter('registration_errors', [$this, 'verify_registration'], 5, 3);
        add_action('lostpassword_post', [$this, 'verify_lostpassword'], 10, 1);
    }

    /**
     * Register the key check.
     *
     * @return void
     * @since  3.3.44
     */
    public function register_routes(): void
    {
        register_rest_route(ControllerREST::NAMESPACE, '/hardening/silentshield/test', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'rest_test_key'],
                'permission_callback' => [Extension_REST_Settings::class, 'can_manage_settings'],
                'args'                => [
                    // So a key can be checked as typed, before the debounced
                    // save has stored it.
                    'key' => ['type' => 'string', 'default' => ''],
                ],
            ],
        ]);
    }

    /**
     * Ask the service about the website key and the server key, and say what came back.
     *
     * What it reports is only what can honestly be determined: whether the host
     * answered at all, and what it said about each key. The verdict for the
     * dummy nonce sent along is deliberately ignored: of course it is not a
     * human, it was never a browser. Pressing the button is also the operator
     * asking the reputation service again, for instance after accepting the
     * agreement in the dashboard.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response What the service said.
     * @since  3.3.44
     */
    public function rest_test_key(\WP_REST_Request $request): \WP_REST_Response
    {
        $key = trim((string) $request->get_param('key'));

        if ('' === $key) {
            $key = (string) (Forge12_Security::getInstance()->get_settings()['hardening_silentshield_api_key'] ?? '');
        }

        $probe  = SilentShield_Diagnosis::probe_website($key);
        $server = SilentShield_Diagnosis::probe_server();

        SilentShield_Diagnosis::remember($probe['code'], $server, $probe['error']);

        $data                 = $this->message_for($probe);
        $about_server         = $this->server_message_for($server);
        $data['ok']           = $data['ok'] && $about_server['ok'];
        $data['message']      = $data['message'] . ' ' . $about_server['message'];
        $data['avv_required'] = SilentShield_Transport_Http::avv_required();
        $data['website']      = $probe['code'];
        $data['server']       = $server;

        return new \WP_REST_Response($data, 200);
    }

    /**
     * The sentence for what the server key's probe found.
     *
     * @param string $code One of the server codes.
     * @return array{ok: bool, message: string}
     */
    private function server_message_for(string $code): array
    {
        switch ($code) {
            case 'ok':
                return ['ok' => true, 'message' => __('The server key works: the reputation list is available.', 'forge12-security')];

            case 'invalid_key':
                return ['ok' => false, 'message' => __('The service refused the server key.', 'forge12-security')];

            case 'avv_required':
                return ['ok' => false, 'message' => __('The server key needs the data processing agreement first (Billing & invoices in the SilentShield dashboard).', 'forge12-security')];

            case 'feature_off':
                return ['ok' => false, 'message' => __('The reputation list is not switched on for this account.', 'forge12-security')];

            case 'rate_limited':
                return ['ok' => false, 'message' => __('The service asks to wait before the next call with the server key.', 'forge12-security')];

            case 'unreachable':
                return ['ok' => false, 'message' => __('The service could not be reached with the server key.', 'forge12-security')];

            case 'login_off':
                return ['ok' => false, 'message' => __('The server key is only used while the login check is on.', 'forge12-security')];

            case 'none':
                return ['ok' => false, 'message' => __('No server key entered.', 'forge12-security')];
        }

        return ['ok' => false, 'message' => __('The service answered the server key with an error.', 'forge12-security')];
    }

    /**
     * The sentence for what the login check's key probe found.
     *
     * @param array{code: string, http: int, error: string} $probe The probe's answer.
     * @return array{ok: bool, message: string}
     */
    private function message_for(array $probe): array
    {
        switch ($probe['code']) {
            case 'none':
                return ['ok' => false, 'message' => __('No key to check. Enter one first.', 'forge12-security')];

            case 'unreachable':
                return [
                    'ok'      => false,
                    'message' => sprintf(
                        /* translators: %s: the error reported by the HTTP request */
                        __('Could not reach the service: %s. Until it can be reached, logins are allowed through unchecked.', 'forge12-security'),
                        $probe['error']
                    ),
                ];

            case 'invalid':
                return ['ok' => false, 'message' => __('The service refused this key. Check it, or get a new one from silentshield.io. Until then, logins are allowed through unchecked.', 'forge12-security')];

            case 'ok':
                return ['ok' => true, 'message' => __('The service accepted this key. The login, registration and password reset forms are checked wherever the browser runs the check; a form sent without it is let through and logged.', 'forge12-security')];
        }

        return [
            'ok'      => false,
            'message' => sprintf(
                /* translators: %d: HTTP status code */
                __('The service answered with an unexpected status (%d). Logins are allowed through unchecked until this is resolved.', 'forge12-security'),
                $probe['http']
            ),
        ];
    }
    /**
     * Whether the operator has switched this on and given it a key.
     *
     * Both are required. A key without the switch is somebody who turned it off
     * on purpose; a switch without a key cannot verify anything, and treating
     * that as "block everything" would lock the site the moment the field is
     * cleared.
     *
     * @return bool True when protection can run.
     * @since  3.3.44
     */
    private function is_configured(): bool
    {
        $s = Forge12_Security::getInstance()->get_settings();

        return !empty($s['hardening_silentshield_enabled']) && !empty($s['hardening_silentshield_api_key']);
    }

    /**
     * The API host.
     *
     * @return string The base URL without a trailing slash.
     * @since  3.3.44
     */
    public static function resolved_api_url(): string
    {
        return self::api_url_from(
            defined('F12_SECURITY_SILENTSHIELD_API_URL') ? (string) constant('F12_SECURITY_SILENTSHIELD_API_URL') : null,
            defined('F12_SILENTSHIELD_API_URL') ? (string) constant('F12_SILENTSHIELD_API_URL') : null
        );
    }

    /**
     * The API host, from the values of the two constants that can set it.
     *
     * F12_SECURITY_SILENTSHIELD_API_URL carries the plugin's prefix and wins.
     * F12_SILENTSHIELD_API_URL is the name used until 3.11.4 and is still
     * read, so a wp-config.php written for it keeps working.
     *
     * @param string|null $current Value of F12_SECURITY_SILENTSHIELD_API_URL, or null.
     * @param string|null $legacy  Value of F12_SILENTSHIELD_API_URL, or null.
     * @return string The base URL without a trailing slash.
     * @since  3.11.5
     */
    public static function api_url_from(?string $current, ?string $legacy): string
    {
        $url = $current ?? $legacy ?? self::DEFAULT_API_URL;

        return rtrim($url, '/');
    }

    /**
     * Load the behaviour client on the login screen.
     *
     * Only here. The protection covers the login, registration and lost-password
     * forms, so there is no reason for the script to appear on the pages actual
     * visitors read — and every reason for it not to.
     *
     * @return void
     * @since  3.3.44
     */
    public function enqueue_client(): void
    {
        $s = Forge12_Security::getInstance()->get_settings();

        wp_enqueue_script(
            'f12sec-silentshield',
            F12_SECURITY_URL . 'assets/silentshield-client.js',
            [],
            F12_SECURITY_VERSION,
            true
        );

        wp_localize_script('f12sec-silentshield', 'f12secSilentShield', [
            'key' => (string) $s['hardening_silentshield_api_key'],
            'url' => self::resolved_api_url(),
        ]);
    }

    /**
     * Refuse a login the service says was not made by a person.
     *
     * @param null|\WP_User|\WP_Error $user     The user so far.
     * @param string                  $username The submitted username.
     * @param string                  $password The submitted password.
     * @return null|\WP_User|\WP_Error The user, or an error.
     * @since  3.3.44
     */
    public function verify_login($user, string $username, string $password)
    {
        // Nothing submitted yet, or an earlier filter already refused. Asking
        // the service about an empty attempt would spend a request to learn
        // nothing.
        if (empty($username) && empty($password)) {
            return $user;
        }

        if (is_wp_error($user)) {
            return $user;
        }

        if (false === $this->passes()) {
            do_action('forge12_security/log', 'silentshield_failed', sprintf('Login attempt for "%s" refused by behaviour check.', $username), 'warning');

            return new \WP_Error(
                'f12sec_silentshield',
                __('<strong>Error:</strong> This login attempt looked automated and was refused. Please try again.', 'forge12-security')
            );
        }

        return $user;
    }

    /**
     * The same for registration.
     *
     * @param \WP_Error $errors               Errors so far.
     * @param string    $sanitized_user_login The submitted login.
     * @param string    $user_email           The submitted address.
     * @return \WP_Error The errors, with ours added where it applies.
     * @since  3.3.44
     */
    public function verify_registration(\WP_Error $errors, string $sanitized_user_login, string $user_email): \WP_Error
    {
        if (false === $this->passes()) {
            $errors->add(
                'f12sec_silentshield',
                __('<strong>Error:</strong> This registration looked automated and was refused. Please try again.', 'forge12-security')
            );
        }

        return $errors;
    }

    /**
     * And for the password reset form.
     *
     * @param \WP_Error $errors Errors so far.
     * @return void
     * @since  3.3.44
     */
    public function verify_lostpassword(\WP_Error $errors): void
    {
        if (false === $this->passes()) {
            $errors->add(
                'f12sec_silentshield',
                __('<strong>Error:</strong> This request looked automated and was refused. Please try again.', 'forge12-security')
            );
        }
    }

    /**
     * What a submission without a behaviour nonce is worth.
     *
     * A missing nonce is what a scripted POST looks like — and also what a
     * visitor without JavaScript looks like, and every visitor while the API
     * host cannot be reached and its client never loads. Refusing all of them
     * would turn an outage at somebody else's server into a locked door at
     * ours. So the loader marks the form once the client has actually loaded
     * (or failed to): only when it says the client was there and running is
     * a missing nonce refused (F12S-51), and never for a trusted address.
     * Everything else is let through, and said so in the log rather than
     * passed in silence; the firewall and the rate limiter stand between a
     * scripted login and the site.
     *
     * @return bool|null False to refuse, null to let through unchecked.
     * @since  3.11.5
     */
    private function judge_missing_nonce(): ?bool
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- A marker set by the loader script, compared against one literal value.
        $client = isset($_POST[self::CLIENT_FIELD]) ? sanitize_key(wp_unslash($_POST[self::CLIENT_FIELD])) : '';

        if ('loaded' === $client && !TrustedIPs::is_current_request_trusted()) {
            do_action(
                'forge12_security/log',
                'silentshield_no_nonce',
                __('Form submitted without the behaviour check although the check had loaded; refused.', 'forge12-security'),
                'warning',
                [
                    LogText::KEY      => LogText::of('Form submitted without the behaviour check although the check had loaded; refused.'),
                    'client'          => 'loaded',
                    'coalesce_window' => 300,
                ]
            );

            return false;
        }

        do_action(
            'forge12_security/log',
            'silentshield_no_nonce',
            __('Form submitted without the behaviour check (no JavaScript, the check could not load, or a script); let through unchecked.', 'forge12-security'),
            'info',
            [
                LogText::KEY      => LogText::of('Form submitted without the behaviour check (no JavaScript, the check could not load, or a script); let through unchecked.'),
                'client'          => in_array($client, ['loaded', 'failed'], true) ? $client : 'none',
                'coalesce_window' => 300,
            ]
        );

        return null;
    }

    /**
     * Ask the service what the submitted nonce was worth.
     *
     * Three outcomes, and only one of them refuses anything: true for a verdict
     * of "human", false for anything the service actively judged otherwise, and
     * null wherever the answer could not be obtained. Callers treat null as a
     * pass, which is what fail-open means here.
     *
     * @return bool|null True when verified, false when refused, null when unknown.
     * @since  3.3.44
     */
    private function passes(): ?bool
    {
        if (!$this->is_configured()) {
            return null;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- This is the value being verified, not a CSRF check.
        $nonce = isset($_POST[self::NONCE_FIELD]) ? sanitize_text_field(wp_unslash($_POST[self::NONCE_FIELD])) : '';

        if ('' === $nonce) {
            return $this->judge_missing_nonce();
        }

        $website_key = (string) Forge12_Security::getInstance()->get_settings()['hardening_silentshield_api_key'];
        $started     = microtime(true);
        $request     = wp_json_encode(['nonce' => $nonce]);
        $response    = wp_remote_post(self::resolved_api_url() . '/v1/verify', [
            'headers' => [
                'Content-Type' => 'application/json',
                'api-key'      => $website_key,
            ],
            'body'    => $request,
            'timeout' => 5,
        ]);

        $status = is_wp_error($response) ? 0 : (int) wp_remote_retrieve_response_code($response);
        SilentShield_Exchange::record(
            'POST',
            '/v1/verify',
            $website_key,
            $started,
            $status,
            0 === $status ? 'unreachable' : SilentShield_Diagnosis::website_code($status, is_wp_error($response) ? '' : (string) wp_remote_retrieve_body($response)),
            strlen((string) $request),
            is_wp_error($response) ? 0 : strlen((string) wp_remote_retrieve_body($response)),
            $request,
            is_wp_error($response) ? '' : (string) wp_remote_retrieve_body($response)
        );

        if (is_wp_error($response)) {
            do_action('forge12_security/log', 'silentshield_api_error', $response->get_error_message(), 'warning');

            /**
             * Filter whether an unreachable service should refuse the attempt.
             *
             * False by default and that default is load-bearing: this guards
             * the login form, so failing closed means an outage at the service
             * locks every administrator out of their own site.
             *
             * @since 3.3.44
             *
             * @param bool $fail_closed Whether to refuse when the check cannot run.
             */
            return apply_filters('forge12_security/silentshield/fail_closed', false) ? false : null;
        }

        $body = json_decode(wp_remote_retrieve_body($response), true);

        if (!is_array($body) || empty($body['ok'])) {
            return null;
        }

        $human = isset($body['verdict']) && 'human' === $body['verdict'];

        if ($human) {
            /**
             * Filter the anonymous features reported for a human login.
             *
             * By default the browser family and the main language. Only keys
             * on the signal queue's allowlist, with values it accepts, survive.
             *
             * @param array $features Feature values.
             */
            $features = apply_filters('forge12_security/silentshield/human_features', SilentShield_HumanFeatures::from_request());

            /**
             * Fires after the service judged a submission human.
             *
             * @param array $features Feature values.
             */
            do_action('forge12_security/silentshield/human_verified', is_array($features) ? $features : []);
        }

        return $human;
    }
}

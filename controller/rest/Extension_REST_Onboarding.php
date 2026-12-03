<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;

/**
 * REST API extension for the onboarding wizard.
 *
 * @package Forge12Security
 * @since   3.0.0
 */
class Extension_REST_Onboarding extends BaseControllerComponent
{
    /**
     * @return void
     * @since  3.0.0
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * @return void
     * @since  3.0.0
     */
    public function register_routes(): void
    {
        register_rest_route(ControllerREST::NAMESPACE, '/onboarding/status', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_status'],
                'permission_callback' => [$this, 'check_permission'],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/onboarding/complete', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'mark_complete'],
                'permission_callback' => [$this, 'check_permission'],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/onboarding/apply', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'apply_preset'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'level' => [
                        'type'    => 'string',
                        'enum'    => ['basic', 'standard', 'maximum'],
                        'default' => 'basic',
                    ],
                ],
            ],
        ]);
    }

    /**
     * @return bool
     * @since  3.0.0
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     * @since  3.0.0
     */
    public function get_status(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        return new \WP_REST_Response([
            'complete' => !empty($settings['onboarding_complete']),
        ], 200);
    }

    /**
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     * @since  3.0.0
     */
    public function mark_complete(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $app->update_settings(['onboarding_complete' => true]);
        update_option('f12_security_onboarding_complete', true);

        return new \WP_REST_Response([
            'message' => __('Onboarding completed.', 'forge12-security'),
        ], 200);
    }

    /**
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     * @since  3.0.0
     */
    public function apply_preset(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $params = $request->get_json_params();
        // Declared with its values on the route, so WordPress has refused
        // anything else before this runs.
        $level = sanitize_key((string) $request->get_param('level'));

        $presets = [
            'basic' => [
                'module_firewall'              => true,
                'module_hardening'             => true,
                'module_file_scanner'          => true,
                'module_logging'               => true,
                'hardening_disable_xmlrpc'     => true,
                'hardening_security_headers'   => true,
                'hardening_block_php_uploads'  => true,
                'hardening_login_honeypot'     => true,
            ],
            'standard' => [
                'module_firewall'              => true,
                'module_rate_limit'            => true,
                'module_hardening'             => true,
                'module_file_scanner'          => true,
                'module_logging'               => true,
                'hardening_disable_xmlrpc'     => true,
                'hardening_disable_file_edit'  => true,
                'hardening_security_headers'   => true,
                'hardening_block_php_uploads'  => true,
                'hardening_prevent_user_enum'  => true,
                'hardening_login_honeypot'     => true,
                'hardening_comment_honeypot'   => true,
                'hardening_strong_passwords'   => true,
                'firewall_bot_detection'       => true,
                'notification_on_block'        => true,
            ],
            'maximum' => [
                'module_firewall'              => true,
                'module_rate_limit'            => true,
                'module_2fa'                   => true,
                'module_hardening'             => true,
                'module_file_scanner'          => true,
                'module_logging'               => true,
                'hardening_disable_xmlrpc'     => true,
                'hardening_disable_file_edit'  => true,
                'hardening_security_headers'   => true,
                'hardening_block_php_uploads'  => true,
                'hardening_prevent_user_enum'  => true,
                'hardening_restrict_rest_api'  => true,
                'hardening_login_honeypot'     => true,
                'hardening_comment_honeypot'   => true,
                'hardening_strong_passwords'   => true,
                'hardening_hibp_check'         => true,
                'hardening_force_ssl_admin'    => true,
                'hardening_disable_app_passwords' => true,
                'firewall_bot_detection'       => true,
                'live_traffic_enabled'         => true,
                'audit_log_enabled'            => true,
                'notification_on_block'        => true,
            ],
        ];

        if (!isset($presets[$level])) {
            $level = 'basic';
        }
        $settings = $presets[$level];

        // Merge any explicit per-setting overrides sent by the wizard
        // (e.g. individual login-protection toggles, notification email).
        // They go through the same validation as /settings: known keys only,
        // ranges held, multi-line fields kept, a masked secret left alone.
        // A copy of its own here let a lockout duration of 0 through, which
        // set_transient() reads as "never expires".
        $overrides = is_array($params) ? $params : [];
        unset($overrides['level']);

        $settings_ext = $this->get_controller()->get_extension('settings');
        if (!$settings_ext instanceof Extension_REST_Settings) {
            return new \WP_REST_Response(['message' => __('The settings could not be validated.', 'forge12-security')], 500);
        }
        $sanitized = $settings_ext->sanitize_settings($overrides);

        // The wizard asks for one address and has always held it to that.
        if (isset($sanitized['notification_email'])) {
            $sanitized['notification_email'] = sanitize_email($sanitized['notification_email']);
        }

        $settings = array_merge($settings, $sanitized);

        $app->update_settings($settings);

        return new \WP_REST_Response([
            /* translators: %s: security level name (basic, standard, maximum) */
            'message'  => sprintf(__('Security level "%s" applied.', 'forge12-security'), $level),
            'settings' => Extension_REST_Settings::mask_secrets($app->get_settings()),
        ], 200);
    }
}

<?php
/**
 * @package Forge12Security
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\SilentShield_Debug;
use Forge12\Security\Core\SilentShield_Status;

/**
 * REST endpoint behind the SilentShield page: one read-only status answer.
 *
 * Settings are saved through the ordinary settings endpoint; this only reports
 * what the plugin knows about the connection, the list, the reports and the
 * recent activity.
 */
class Extension_REST_SilentShield extends BaseControllerComponent
{
    /**
     * @return void
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * @return void
     */
    public function register_routes(): void
    {
        register_rest_route(ControllerREST::NAMESPACE, '/silentshield/status', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_status'],
                'permission_callback' => [$this, 'check_permission'],
            ],
        ]);
        register_rest_route(ControllerREST::NAMESPACE, '/silentshield/debug', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'set_debug'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    // Declared, so "false" arrives as false: a plain (bool)
                    // cast turned the request to switch off into one to switch on.
                    'on' => [
                        'type'    => 'boolean',
                        'default' => false,
                    ],
                ],
            ],
        ]);
    }

    /**
     * @return bool
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * @param \WP_REST_Request $request The request.
     * @return \WP_REST_Response
     */
    public function set_debug(\WP_REST_Request $request): \WP_REST_Response
    {
        SilentShield_Debug::set(true === rest_sanitize_boolean($request->get_param('on')));

        return new \WP_REST_Response(['debug_until' => SilentShield_Debug::until()], 200);
    }

    /**
     * @param \WP_REST_Request $request The request.
     * @return \WP_REST_Response
     */
    public function get_status(\WP_REST_Request $request): \WP_REST_Response
    {
        return new \WP_REST_Response(SilentShield_Status::collect(), 200);
    }
}

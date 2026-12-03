<?php
/**
 * @package Forge12Security
 * @since   1.4.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_LiveTraffic;
use Forge12\Security\Model\Model_IPBlock;

/**
 * REST API extension for live traffic monitoring endpoints.
 *
 * @since 1.4.0
 */
class Extension_REST_LiveTraffic extends BaseControllerComponent
{
    /**
     * Initialize the extension and hook into the REST API.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register all live traffic REST API routes.
     *
     * @return void
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        register_rest_route($ns, '/live-traffic', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_traffic'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'page'         => ['type' => 'integer', 'default' => 1, 'sanitize_callback' => 'absint'],
                    'per_page'     => ['type' => 'integer', 'default' => 50, 'sanitize_callback' => 'absint'],
                    'type'         => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                    'is_bot'       => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                    'response_min' => ['type' => 'integer', 'default' => 0, 'sanitize_callback' => 'absint'],
                    'response_max' => ['type' => 'integer', 'default' => 0, 'sanitize_callback' => 'absint'],
                    'exclude_self' => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                    'ip_hash'      => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
        ]);

        register_rest_route($ns, '/live-traffic/recent', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_recent'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'since_id'     => ['type' => 'integer', 'default' => 0, 'sanitize_callback' => 'absint'],
                    'limit'        => ['type' => 'integer', 'default' => 50, 'sanitize_callback' => 'absint'],
                    'exclude_self' => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
        ]);

        register_rest_route($ns, '/live-traffic/summary', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_summary'],
                'permission_callback' => [$this, 'check_permission'],
            ],
        ]);

        register_rest_route($ns, '/live-traffic/block/(?P<id>\d+)', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'block_from_traffic'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/live-traffic/top-ips', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_top_ips'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'limit' => ['type' => 'integer', 'default' => 10, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/live-traffic/failed-logins', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_failed_logins'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'limit' => ['type' => 'integer', 'default' => 10, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/live-traffic/clear', [
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'clear_traffic'],
                'permission_callback' => [$this, 'check_permission'],
            ],
        ]);
    }

    /**
     * Check whether the current user has permission to access live traffic endpoints.
     *
     * @return bool
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * Retrieve paginated live traffic data with optional filters.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     */
    public function get_traffic(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_LiveTraffic($app);

        $page = (int)$request->get_param('page') ?: 1;
        $per_page = min((int)$request->get_param('per_page') ?: 50, 100);

        $filters = [];
        if ($request->get_param('type')) {
            $filters['request_type'] = sanitize_text_field($request->get_param('type'));
        }
        if ($request->get_param('is_bot') !== '') {
            $is_bot = $request->get_param('is_bot');
            if ($is_bot === '1' || $is_bot === '0') {
                $filters['is_bot'] = $is_bot;
            }
        }
        if ($request->get_param('response_min')) {
            $filters['response_code_min'] = (int)$request->get_param('response_min');
        }
        if ($request->get_param('response_max')) {
            $filters['response_code_max'] = (int)$request->get_param('response_max');
        }
        if ($request->get_param('ip_hash')) {
            $filters['ip_hash'] = sanitize_text_field($request->get_param('ip_hash'));
        }
        if ($request->get_param('exclude_self') === '1') {
            $server_ip_hash = $this->get_server_ip_hash();
            if ($server_ip_hash) {
                $filters['exclude_ip_hash'] = $server_ip_hash;
            }
        }

        $result = $model->get_paginated($page, $per_page, $filters);

        return new \WP_REST_Response([
            'items'    => array_map([$this, 'format_entry'], $result['items']),
            'total'    => $result['total'],
            'page'     => $result['page'],
            'per_page' => $result['per_page'],
            'pages'    => $result['pages'],
        ], 200);
    }

    /**
     * Retrieve recent traffic entries since a given ID (for polling).
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     */
    public function get_recent(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_LiveTraffic($app);

        $since_id = (int)$request->get_param('since_id');
        $limit = min((int)$request->get_param('limit') ?: 50, 100);

        $exclude_ip = null;
        if ($request->get_param('exclude_self') === '1') {
            $exclude_ip = $this->get_server_ip_hash();
        }

        $entries = $model->get_recent($since_id, $limit, $exclude_ip);

        return new \WP_REST_Response([
            'items' => array_map([$this, 'format_entry'], $entries),
        ], 200);
    }

    /**
     * Get summary statistics for the last 24 hours.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     */
    public function get_summary(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_LiveTraffic($app);

        return new \WP_REST_Response($model->get_summary(), 200);
    }

    /**
     * Block an IP address from a live traffic entry.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     */
    public function block_from_traffic(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $traffic_id = (int)$request->get_param('id');

        $traffic_model = new Model_LiveTraffic($app);
        $entry = $traffic_model->get_by_id($traffic_id);

        if ($entry === null) {
            return new \WP_REST_Response(['message' => __('Traffic entry not found.', 'forge12-security')], 404);
        }

        $ip_hash = $entry->get_property_value('ip_hash');
        $ip_encrypted = $entry->get_property_value('ip_encrypted');

        if (empty($ip_hash)) {
            return new \WP_REST_Response(['message' => __('No IP data available for this entry.', 'forge12-security')], 400);
        }

        // The same guard as the block list page and the log: an administrator
        // must not lock himself out with a click on his own traffic row.
        if (Extension_Firewall_IPBlock::is_own_address_hash((string)$ip_hash)) {
            return new \WP_REST_Response(
                ['message' => __('That is the address you are connecting from. Blocking it would lock you out.', 'forge12-security')],
                400
            );
        }

        $block_model = new Model_IPBlock($app);
        if ($block_model->is_blocked($ip_hash)) {
            return new \WP_REST_Response(['message' => __('This IP is already blocked.', 'forge12-security')], 409);
        }

        $block = new Model_IPBlock($app, [
            'ip_hash'      => $ip_hash,
            'ip_encrypted' => $ip_encrypted ?: '',
            'block_type'   => 'manual',
            'reason'       => __('Blocked from Live Traffic', 'forge12-security'),
            'country_code' => $entry->get_property_value('country_code'),
        ]);

        $block->save();
        wp_cache_delete('f12sec_ip_blocks', 'forge12-security');

        do_action('forge12_security/log', 'ip_block_created', sprintf(
            /* translators: %s: the hashed IP address */
            __('IP blocked from Live Traffic (hash: %s)', 'forge12-security'),
            substr($ip_hash, 0, 12) . '...'
        ), 'info');

        return new \WP_REST_Response([
            'message' => __('IP blocked successfully.', 'forge12-security'),
            'id'      => $block->get_id(),
        ], 201);
    }

    /**
     * Get top IPs by request count in the last 24 hours.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     */
    public function get_top_ips(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_LiveTraffic($app);
        $limit = min((int)$request->get_param('limit') ?: 10, 50);

        $items = $model->get_top_ips($limit);

        return new \WP_REST_Response(['items' => $items], 200);
    }

    /**
     * Get failed login attempts grouped by IP in the last 24 hours.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     */
    public function get_failed_logins(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_LiveTraffic($app);
        $limit = min((int)$request->get_param('limit') ?: 10, 50);

        $items = $model->get_failed_logins($limit);

        return new \WP_REST_Response(['items' => $items], 200);
    }

    /**
     * Clear all live traffic data.
     *
     * @param \WP_REST_Request $request
     * @return \WP_REST_Response
     */
    public function clear_traffic(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_LiveTraffic($app);
        $model->reset_table();

        return new \WP_REST_Response([
            'message' => __('Live traffic data cleared.', 'forge12-security'),
        ], 200);
    }

    /**
     * Get the hashed server IP address to exclude self-traffic.
     *
     * @return string|null The hashed server IP, or null if unavailable.
     */
    private function get_server_ip_hash(): ?string
    {
        $app = Forge12_Security::getInstance();
        $gdpr = $app->get_controller(ControllerGDPR::class);

        if ($gdpr === null) {
            return null;
        }

        $anonymizer = $gdpr->get_extension('ip_anonymizer');
        if ($anonymizer === null) {
            return null;
        }

        $server_ip = isset($_SERVER['SERVER_ADDR'])
            ? sanitize_text_field(wp_unslash($_SERVER['SERVER_ADDR']))
            : '';
        if (empty($server_ip)) {
            $server_ip = gethostbyname(gethostname());
        }

        if (empty($server_ip) || $server_ip === '0.0.0.0') {
            return null;
        }

        return $anonymizer->hash_ip($server_ip);
    }

    /**
     * Format a traffic entry for the REST response.
     *
     * @param Model_LiveTraffic $entry
     * @return array
     */
    private function format_entry(Model_LiveTraffic $entry): array
    {
        return [
            'id'            => $entry->get_id(),
            'ip_hash'       => $entry->get_property_value('ip_hash'),
            'url'           => $entry->get_property_value('url'),
            'http_method'   => $entry->get_property_value('http_method'),
            'response_code' => (int)$entry->get_property_value('response_code'),
            'user_agent'    => $entry->get_property_value('user_agent'),
            'referer'       => $entry->get_property_value('referer'),
            'user_id'       => (int)$entry->get_property_value('user_id'),
            'request_type'  => $entry->get_property_value('request_type'),
            'is_bot'        => (int)$entry->get_property_value('is_bot'),
            'bot_name'      => $entry->get_property_value('bot_name'),
            'country_code'  => $entry->get_property_value('country_code'),
            'city'          => $entry->get_property_value('city'),
            'load_time'     => (float)$entry->get_property_value('load_time'),
            'created_at'    => $entry->get_property_value('created_at'),
        ];
    }
}

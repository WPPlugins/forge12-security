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
use Forge12\Security\Core\CsvCell;
use Forge12\Security\Core\LogText;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_SecurityLog;
use Forge12\Security\Model\Model_IPBlock;

/**
 * REST API extension for security log retrieval, export, and IP blocking from log entries.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
class Extension_REST_Logs extends BaseControllerComponent
{
    /**
     * Initialize the extension and hook into the REST API.
     *
     * @return void
     * @since  1.0.0
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register all log-related REST API routes.
     *
     * @return void
     * @since  1.0.0
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        register_rest_route($ns, '/logs', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_logs'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'page'       => ['type' => 'integer', 'default' => 1, 'sanitize_callback' => 'absint'],
                    'per_page'   => ['type' => 'integer', 'default' => 20, 'sanitize_callback' => 'absint'],
                    'event_type' => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                    'severity'   => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                    'date_from'  => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                    'date_to'    => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
        ]);

        register_rest_route($ns, '/logs/export', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'export_logs'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/logs/login', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_login_logs'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'page'      => ['type' => 'integer', 'default' => 1, 'sanitize_callback' => 'absint'],
                    'per_page'  => ['type' => 'integer', 'default' => 20, 'sanitize_callback' => 'absint'],
                    'date_from' => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                    'date_to'   => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
        ]);

        register_rest_route($ns, '/logs/block-ip', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'block_ip_from_log'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'ip_hash' => ['type' => 'string', 'required' => true, 'sanitize_callback' => 'sanitize_text_field'],
                    'reason'  => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
        ]);
    }

    /**
     * Check whether the current user has permission to access log endpoints.
     *
     * @return bool True if the user can manage options.
     * @since  1.0.0
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * Retrieve paginated security logs with optional filtering by event type, severity, and date range.
     *
     * @param \WP_REST_Request $request The REST request with pagination and filter params.
     * @return \WP_REST_Response Paginated log entries.
     * @since  1.0.0
     */
    public function get_logs(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_SecurityLog($app);

        $page = (int)$request->get_param('page') ?: 1;
        $per_page = (int)$request->get_param('per_page') ?: 20;

        $filters = [];
        if ($request->get_param('event_type')) {
            $filters['event_type'] = sanitize_text_field($request->get_param('event_type'));
        }
        if ($request->get_param('severity')) {
            $filters['severity'] = sanitize_text_field($request->get_param('severity'));
        }
        if ($request->get_param('date_from')) {
            $filters['date_from'] = sanitize_text_field($request->get_param('date_from'));
        }
        if ($request->get_param('date_to')) {
            $filters['date_to'] = sanitize_text_field($request->get_param('date_to'));
        }

        $result = $model->get_paginated($page, $per_page, $filters);

        $data = array_map(function ($item) {
            return [
                'id'          => $item->get_id(),
                'event_type'  => $item->get_property_value('event_type'),
                'severity'    => $item->get_property_value('severity'),
                'ip_hash'     => $item->get_property_value('ip_hash'),
                'user_id'     => (int)$item->get_property_value('user_id'),
                'description' => LogText::render((string) $item->get_property_value('description'), $item->get_property_value('details')),
                'details'     => $item->get_property_value('details'),
                'created_at'  => $item->get_property_value('created_at'),
            ];
        }, $result['items']);

        return new \WP_REST_Response([
            'items'    => $data,
            'total'    => $result['total'],
            'page'     => $result['page'],
            'per_page' => $result['per_page'],
            'pages'    => $result['pages'],
        ], 200);
    }

    /**
     * Retrieve paginated login-related security logs (successes, failures, lockouts).
     *
     * @param \WP_REST_Request $request The REST request with pagination and date filter params.
     * @return \WP_REST_Response Paginated login log entries.
     * @since  1.0.0
     */
    public function get_login_logs(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_SecurityLog($app);

        $page = (int)$request->get_param('page') ?: 1;
        $per_page = (int)$request->get_param('per_page') ?: 20;

        $filters = [
            'event_type' => 'login_success,login_failed,login_locked',
        ];

        if ($request->get_param('date_from')) {
            $filters['date_from'] = sanitize_text_field($request->get_param('date_from'));
        }
        if ($request->get_param('date_to')) {
            $filters['date_to'] = sanitize_text_field($request->get_param('date_to'));
        }

        $result = $model->get_paginated($page, $per_page, $filters);

        $data = array_map(function ($item) {
            return [
                'id'          => $item->get_id(),
                'event_type'  => $item->get_property_value('event_type'),
                'severity'    => $item->get_property_value('severity'),
                'ip_hash'     => $item->get_property_value('ip_hash'),
                'user_id'     => (int)$item->get_property_value('user_id'),
                'description' => LogText::render((string) $item->get_property_value('description'), $item->get_property_value('details')),
                'details'     => $item->get_property_value('details'),
                'created_at'  => $item->get_property_value('created_at'),
            ];
        }, $result['items']);

        return new \WP_REST_Response([
            'items'    => $data,
            'total'    => $result['total'],
            'page'     => $result['page'],
            'per_page' => $result['per_page'],
            'pages'    => $result['pages'],
        ], 200);
    }

    /**
     * Export all security logs as CSV data.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The CSV content and suggested filename.
     * @since  1.0.0
     */
    public function export_logs(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_SecurityLog($app);

        $items = $model->get_all(10000);

        $csv_lines = [];
        $csv_lines[] = 'ID,Event Type,Severity,IP Hash,User ID,Description,Created At';

        // Every cell through CsvCell: a description starting with = or @ would
        // otherwise run as a formula when the file is opened in a spreadsheet.
        foreach ($items as $item) {
            $csv_lines[] = CsvCell::line([
                $item->get_id(),
                $item->get_property_value('event_type'),
                $item->get_property_value('severity'),
                $item->get_property_value('ip_hash'),
                $item->get_property_value('user_id'),
                $item->get_property_value('description'),
                $item->get_property_value('created_at'),
            ]);
        }

        return new \WP_REST_Response([
            'csv'      => implode("\n", $csv_lines),
            'filename' => 'security-logs-' . gmdate('Y-m-d') . '.csv',
        ], 200);
    }

    /**
     * Block an IP address directly from a security log entry using its hash.
     *
     * @param \WP_REST_Request $request The REST request containing 'ip_hash' and optional 'reason'.
     * @return \WP_REST_Response Success message with block ID, or error/conflict message.
     * @since  1.0.0
     */
    public function block_ip_from_log(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $params = $request->get_json_params();

        $ip_hash = sanitize_text_field($params['ip_hash'] ?? '');
        $reason = sanitize_text_field($params['reason'] ?? __('Blocked from security logs', 'forge12-security'));

        if (empty($ip_hash)) {
            return new \WP_REST_Response(['message' => __('IP hash required.', 'forge12-security')], 400);
        }

        // The same guard as the block list page: an administrator must not be
        // able to lock himself out with a click on his own log line.
        if (Extension_Firewall_IPBlock::is_own_address_hash($ip_hash)) {
            return new \WP_REST_Response(
                ['message' => __('That is the address you are connecting from. Blocking it would lock you out.', 'forge12-security')],
                400
            );
        }

        $model = new Model_IPBlock($app);
        if ($model->is_blocked($ip_hash)) {
            return new \WP_REST_Response(['message' => __('This IP is already blocked.', 'forge12-security')], 409);
        }

        $block = new Model_IPBlock($app, [
            'ip_hash'      => $ip_hash,
            'ip_encrypted' => '',
            'block_type'   => 'manual',
            'reason'       => $reason,
            'country_code' => '',
        ]);

        $block->save();
        wp_cache_delete('f12sec_ip_blocks', 'forge12-security');

        // Tells an add-on that keeps its own copy of the list (the loader of
        // Extended Protection) to refresh it, as the block list page does.
        do_action('forge12_security/firewall_data_changed');

        return new \WP_REST_Response([
            'message' => __('IP blocked successfully.', 'forge12-security'),
            'id'      => $block->get_id(),
        ], 201);
    }
}

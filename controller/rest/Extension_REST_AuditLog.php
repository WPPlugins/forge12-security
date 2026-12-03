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
use Forge12\Security\Core\CsvCell;
use Forge12\Security\Core\LogText;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_SecurityLog;

/**
 * REST API extension for audit log retrieval and export.
 *
 * Provides endpoints to retrieve paginated audit log entries and export them
 * as CSV. An entry belongs to the audit trail when its event_type starts with
 * 'audit_' — the actions this plugin observes in WordPress — or when it is one
 * of the plugin's own security events named in
 * Extension_Logging_AuditLog::SECURITY_EVENT_TYPES.
 *
 * @since 3.0.0
 */
class Extension_REST_AuditLog extends BaseControllerComponent
{
    /**
     * Build the WHERE clause that defines the audit trail.
     *
     * Kept in one place because the list and the export have to agree: an
     * event visible on screen but missing from the CSV is worse than either
     * being wrong, since the CSV is what leaves the site for an auditor.
     *
     * @return array{0:string,1:array<string>} The clause and its bound values.
     * @since 3.3.24
     */
    private function audit_scope(): array
    {
        $types        = Extension_Logging_AuditLog::SECURITY_EVENT_TYPES;
        $placeholders = implode(',', array_fill(0, count($types), '%s'));

        // The clause always carries bound values now, so it always goes through
        // $wpdb->prepare() — where a literal percent has to be written twice.
        // `\_` keeps the underscore a character rather than a LIKE wildcard.
        return ["(event_type LIKE 'audit\\_%%' OR event_type IN ($placeholders))", $types];
    }

    /**
     * Register REST API routes on rest_api_init.
     *
     * @return void
     * @since 3.0.0
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register all audit log REST API routes.
     *
     * @return void
     * @since 3.0.0
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        register_rest_route($ns, '/audit-log', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_audit_log'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'page'       => ['type' => 'integer', 'default' => 1, 'sanitize_callback' => 'absint'],
                    'per_page'   => ['type' => 'integer', 'default' => 20, 'sanitize_callback' => 'absint'],
                    'event_type' => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                    'date_from'  => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                    'date_to'    => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
        ]);

        register_rest_route($ns, '/audit-log/export', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'export_audit_log'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'date_from' => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                    'date_to'   => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
        ]);
    }

    /**
     * Check whether the current user has permission to access audit log endpoints.
     *
     * @return bool True if the user can manage options.
     * @since 3.0.0
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * Retrieve paginated audit log entries.
     *
     * Only returns entries where event_type starts with 'audit_'. Supports
     * optional filtering by specific event_type and date range.
     *
     * @param \WP_REST_Request $request The REST request with pagination and filter params.
     * @return \WP_REST_Response Paginated audit log entries.
     * @since 3.0.0
     */
    public function get_audit_log(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;

        $app   = Forge12_Security::getInstance();
        $model = new Model_SecurityLog($app);
        $table = $model->get_table_name();

        $page     = max(1, (int)$request->get_param('page'));
        $per_page = min(100, max(1, (int)$request->get_param('per_page')));
        $offset   = ($page - 1) * $per_page;

        [$where, $values] = $this->audit_scope();

        // Filter: specific audit event type
        $event_type = $request->get_param('event_type');
        if (!empty($event_type)) {
            $where   .= ' AND event_type = %s';
            $values[] = $event_type;
        }

        // Filter: date_from
        $date_from = $request->get_param('date_from');
        if (!empty($date_from)) {
            $where   .= ' AND created_at >= %s';
            $values[] = $date_from;
        }

        // Filter: date_to
        $date_to = $request->get_param('date_to');
        if (!empty($date_to)) {
            $where   .= ' AND created_at <= %s';
            $values[] = $date_to;
        }

        // Count
        $count_sql = "SELECT COUNT(*) FROM $table WHERE $where";
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table comes from the model; $where is built only from literal SQL with %s/%d placeholders, and every user value travels in $values through prepare().
        $total     = (int)$wpdb->get_var($wpdb->prepare($count_sql, ...$values));

        // Data
        $data_sql    = "SELECT * FROM $table WHERE $where ORDER BY created_at DESC LIMIT %d OFFSET %d";
        $data_values = array_merge($values, [$per_page, $offset]);
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table comes from the model; $where is built only from literal SQL with %s/%d placeholders, and every user value travels in $values through prepare().
        $rows        = $wpdb->get_results($wpdb->prepare($data_sql, ...$data_values), ARRAY_A);

        $items = array_map(function ($row) {
            return [
                'id'          => (int)$row['id'],
                'event_type'  => $row['event_type'],
                'severity'    => $row['severity'],
                'ip_hash'     => $row['ip_hash'],
                'user_id'     => (int)$row['user_id'],
                'description' => LogText::render((string) $row['description'], $row['details']),
                'details'     => $row['details'],
                'created_at'  => $row['created_at'],
            ];
        }, $rows ?: []);

        return new \WP_REST_Response([
            'items'    => $items,
            'total'    => $total,
            'page'     => $page,
            'per_page' => $per_page,
            'pages'    => (int)ceil($total / $per_page),
        ], 200);
    }

    /**
     * Export audit log entries as CSV.
     *
     * Returns all audit log entries (up to 50,000) as CSV content.
     * Supports optional date range filtering.
     *
     * @param \WP_REST_Request $request The REST request with optional date filter params.
     * @return \WP_REST_Response The CSV content and suggested filename.
     * @since 3.0.0
     */
    public function export_audit_log(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;

        $app   = Forge12_Security::getInstance();
        $model = new Model_SecurityLog($app);
        $table = $model->get_table_name();

        [$where, $values] = $this->audit_scope();

        $date_from = $request->get_param('date_from');
        if (!empty($date_from)) {
            $where   .= ' AND created_at >= %s';
            $values[] = $date_from;
        }

        $date_to = $request->get_param('date_to');
        if (!empty($date_to)) {
            $where   .= ' AND created_at <= %s';
            $values[] = $date_to;
        }

        $sql  = "SELECT * FROM $table WHERE $where ORDER BY created_at DESC LIMIT 50000";
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table comes from the model; $where is built only from literal SQL with %s/%d placeholders, and every user value travels in $values through prepare().
        $rows = $wpdb->get_results($wpdb->prepare($sql, ...$values), ARRAY_A);

        $csv_lines   = [];
        $csv_lines[] = 'ID,Event Type,Severity,IP Hash,User ID,Description,Details,Created At';

        // Every cell through CsvCell: a description starting with = or @ would
        // otherwise run as a formula when the file is opened in a spreadsheet.
        foreach ($rows ?: [] as $row) {
            $csv_lines[] = CsvCell::line([
                $row['id'],
                $row['event_type'],
                $row['severity'],
                $row['ip_hash'],
                $row['user_id'],
                $row['description'],
                $row['details'],
                $row['created_at'],
            ]);
        }

        return new \WP_REST_Response([
            'csv'      => implode("\n", $csv_lines),
            'filename' => 'audit-log-' . gmdate('Y-m-d') . '.csv',
        ], 200);
    }
}

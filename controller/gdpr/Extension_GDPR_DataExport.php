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

/**
 * GDPR personal data export extension.
 *
 * Registers a WordPress privacy exporter for everything the plugin keeps about
 * one person: 2FA status, security log entries (by user ID and by name or
 * address in the text), Live Traffic rows and challenge help requests.
 *
 * @since 1.0.0
 */
class Extension_GDPR_DataExport extends BaseControllerComponent
{
    /**
     * Rows per page and per table. WordPress calls the exporter again with the
     * next page until it answers done.
     */
    private const PER_PAGE = 100;

    /**
     * Register the privacy data exporter hook.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_filter('wp_privacy_personal_data_exporters', [$this, 'register_exporter']);
    }

    /**
     * Register the Forge12 Security data exporter with WordPress privacy tools.
     *
     * @param array $exporters Existing registered exporters.
     * @return array Modified exporters array with Forge12 Security exporter added.
     */
    public function register_exporter(array $exporters): array
    {
        $exporters['f12-security'] = [
            'exporter_friendly_name' => __('Forge12 Security Data', 'forge12-security'),
            'callback'               => [$this, 'export_user_data'],
        ];

        return $exporters;
    }

    /**
     * Export one page of personal data for a given email address.
     *
     * Page 1 carries the 2FA status and the help requests; every page carries
     * up to PER_PAGE security log entries and Live Traffic rows. done is true
     * only once both tables have run out.
     *
     * @param string $email_address The email address to export data for.
     * @param int    $page          Page number for paginated export, from 1.
     * @return array{data: array, done: bool} Export result with data items and completion flag.
     */
    public function export_user_data(string $email_address, int $page = 1): array
    {
        global $wpdb;

        $page         = max(1, $page);
        $offset       = ($page - 1) * self::PER_PAGE;
        $user         = get_user_by('email', $email_address) ?: null;
        $user_id      = $user ? (int) $user->ID : 0;
        $export_items = [];

        if (1 === $page) {
            $export_items = array_merge($export_items, $this->two_factor_items($user_id), $this->help_request_items($email_address));
        }

        // Security log: by user ID, and by name or address in the text — a
        // failed login is logged with user ID 0 and the name it tried.
        $names            = GDPR_PersonalData::names($email_address, $user);
        [$where, $values] = GDPR_PersonalData::log_where($user_id, $names);
        $values[] = self::PER_PAGE;
        $values[] = $offset;
        $table    = $wpdb->prefix . 'f12sec_security_log';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- $table is the plugin's own table; $where holds only placeholders, every value goes through prepare().
        $logs = (array) $wpdb->get_results($wpdb->prepare("SELECT id, user_id, event_type, description, details, created_at FROM {$table} WHERE {$where} ORDER BY id ASC LIMIT %d OFFSET %d", ...$values), ARRAY_A);

        foreach ($logs as $log) {
            // The query is a pre-selection; a name inside a longer one is
            // someone else's line.
            if (!GDPR_PersonalData::row_matches($log, $user_id, $names)) {
                continue;
            }

            $export_items[] = [
                'group_id'          => 'forge12-security-logs',
                'group_label'       => __('Security Event Logs', 'forge12-security'),
                'group_description' => __('Security events logged by Forge12 Security.', 'forge12-security'),
                'item_id'           => 'log-' . $log['id'],
                'data'              => [
                    ['name' => __('Event Type', 'forge12-security'), 'value' => $log['event_type']],
                    ['name' => __('Description', 'forge12-security'), 'value' => $log['description']],
                    ['name' => __('Date', 'forge12-security'), 'value' => $log['created_at']],
                ],
            ];
        }

        $traffic = [];
        if ($user_id > 0 && GDPR_PersonalData::has_live_traffic()) {
            $traffic_table = $wpdb->prefix . 'f12sec_live_traffic';
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- the plugin's own table, values through prepare().
            $traffic = (array) $wpdb->get_results($wpdb->prepare("SELECT id, url, http_method, response_code, user_agent, created_at FROM {$traffic_table} WHERE user_id = %d ORDER BY id ASC LIMIT %d OFFSET %d", $user_id, self::PER_PAGE, $offset), ARRAY_A);

            foreach ($traffic as $row) {
                $export_items[] = [
                    'group_id'          => 'forge12-security-live-traffic',
                    'group_label'       => __('Live Traffic', 'forge12-security'),
                    'group_description' => __('Requests recorded by Forge12 Security while you were signed in.', 'forge12-security'),
                    'item_id'           => 'traffic-' . $row['id'],
                    'data'              => [
                        ['name' => __('Address', 'forge12-security'), 'value' => $row['url']],
                        ['name' => __('Method', 'forge12-security'), 'value' => $row['http_method']],
                        ['name' => __('Response', 'forge12-security'), 'value' => $row['response_code']],
                        ['name' => __('Browser', 'forge12-security'), 'value' => $row['user_agent']],
                        ['name' => __('Date', 'forge12-security'), 'value' => $row['created_at']],
                    ],
                ];
            }
        }

        return [
            'data' => $export_items,
            'done' => count($logs) < self::PER_PAGE && count($traffic) < self::PER_PAGE,
        ];
    }

    /**
     * The 2FA status of the account.
     *
     * @param int $user_id The account, 0 for none.
     * @return array
     */
    private function two_factor_items(int $user_id): array
    {
        if ($user_id <= 0 || !class_exists(\Forge12\Security\Model\Model_TwoFactorUser::class)) {
            return [];
        }

        $two_factor = new \Forge12\Security\Model\Model_TwoFactorUser(\Forge12\Security\Forge12_Security::getInstance());
        $tf_data    = $two_factor->find_one_by(['user_id' => $user_id]);

        if (!$tf_data) {
            return [];
        }

        return [[
            'group_id'          => 'forge12-security-2fa',
            'group_label'       => __('Two-Factor Authentication', 'forge12-security'),
            'group_description' => __('Two-factor authentication data stored by Forge12 Security.', 'forge12-security'),
            'item_id'           => 'two-factor-' . $user_id,
            'data'              => [
                ['name' => __('Status', 'forge12-security'), 'value' => $tf_data->get_property_value('is_enabled') ? __('Enabled', 'forge12-security') : __('Disabled', 'forge12-security')],
                ['name' => __('Setup Date', 'forge12-security'), 'value' => $tf_data->get_property_value('created_at')],
            ],
        ]];
    }

    /**
     * Help requests sent from the challenge page with this address.
     *
     * @param string $email The address.
     * @return array
     */
    private function help_request_items(string $email): array
    {
        $items = [];

        foreach (GDPR_PersonalData::help_requests($email) as $request) {
            $items[] = [
                'group_id'          => 'forge12-security-help-requests',
                'group_label'       => __('Access requests', 'forge12-security'),
                'group_description' => __('Requests for access sent from the Forge12 Security check page.', 'forge12-security'),
                'item_id'           => 'help-request-' . sanitize_key((string) ($request['id'] ?? '')),
                'data'              => [
                    ['name' => __('Reference', 'forge12-security'), 'value' => (string) ($request['ref'] ?? '')],
                    ['name' => __('E-mail', 'forge12-security'), 'value' => (string) ($request['email'] ?? '')],
                    ['name' => __('Message', 'forge12-security'), 'value' => (string) ($request['message'] ?? '')],
                    ['name' => __('Status', 'forge12-security'), 'value' => (string) ($request['status'] ?? '')],
                    ['name' => __('Date', 'forge12-security'), 'value' => gmdate('Y-m-d H:i:s', (int) ($request['created'] ?? 0))],
                ],
            ];
        }

        return $items;
    }
}

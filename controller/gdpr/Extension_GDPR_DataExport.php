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
 * Registers a WordPress privacy exporter that exports 2FA status
 * and security event logs associated with a user's email address.
 *
 * @since 1.0.0
 */
class Extension_GDPR_DataExport extends BaseControllerComponent
{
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
     * Export personal data (2FA status and security logs) for a given email address.
     *
     * @param string $email_address The email address to export data for.
     * @param int    $page          Page number for paginated export.
     * @return array{data: array, done: bool} Export result with data items and completion flag.
     */
    public function export_user_data(string $email_address, int $page = 1): array
    {
        $user = get_user_by('email', $email_address);
        $export_items = [];

        if ($user) {
            $app = \Forge12\Security\Forge12_Security::getInstance();

            // Export 2FA status
            if (class_exists(\Forge12\Security\Model\Model_TwoFactorUser::class)) {
                $two_factor = new \Forge12\Security\Model\Model_TwoFactorUser($app);
                $tf_data = $two_factor->find_one_by(['user_id' => $user->ID]);

                if ($tf_data) {
                    $export_items[] = [
                        'group_id'          => 'forge12-security-2fa',
                        'group_label'       => __('Two-Factor Authentication', 'forge12-security'),
                        'group_description' => __('Two-factor authentication data stored by Forge12 Security.', 'forge12-security'),
                        'item_id'           => 'two-factor-' . $user->ID,
                        'data'              => [
                            ['name' => __('Status', 'forge12-security'), 'value' => $tf_data->get_property_value('is_enabled') ? __('Enabled', 'forge12-security') : __('Disabled', 'forge12-security')],
                            ['name' => __('Setup Date', 'forge12-security'), 'value' => $tf_data->get_property_value('created_at')],
                        ],
                    ];
                }
            }

            // Export security logs for this user
            $log_model = new \Forge12\Security\Model\Model_SecurityLog($app);
            $logs = $log_model->find(['user_id' => $user->ID], 100);

            foreach ($logs as $log) {
                $export_items[] = [
                    'group_id'          => 'forge12-security-logs',
                    'group_label'       => __('Security Event Logs', 'forge12-security'),
                    'group_description' => __('Security events logged by Forge12 Security.', 'forge12-security'),
                    'item_id'           => 'log-' . $log->get_id(),
                    'data'              => [
                        ['name' => __('Event Type', 'forge12-security'), 'value' => $log->get_property_value('event_type')],
                        ['name' => __('Description', 'forge12-security'), 'value' => $log->get_property_value('description')],
                        ['name' => __('Date', 'forge12-security'), 'value' => $log->get_property_value('created_at')],
                    ],
                ];
            }
        }

        return [
            'data' => $export_items,
            'done' => true,
        ];
    }
}

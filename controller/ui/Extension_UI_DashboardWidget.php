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
 * Dashboard widget extension that adds a security overview widget to the
 * WordPress admin dashboard.
 *
 * Displays the security score, events logged today, blocked IPs today,
 * and the last file scan timestamp.
 *
 * @since 3.0.0
 */
class Extension_UI_DashboardWidget extends BaseControllerComponent
{
    /**
     * Register the dashboard setup hook.
     *
     * @return void
     * @since 3.0.0
     */
    public function on_init(): void
    {
        add_action('wp_dashboard_setup', [$this, 'add_widget']);
    }

    /**
     * Register the Forge12 Security dashboard widget.
     *
     * @return void
     * @since 3.0.0
     */
    public function add_widget(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }

        wp_add_dashboard_widget(
            'f12_security_overview',
            __('Forge12 Security', 'forge12-security'),
            [$this, 'render_widget']
        );
    }

    /**
     * Render the dashboard widget HTML.
     *
     * Queries the security log table directly for today's event count and
     * blocked IP count, retrieves the security score from settings, and
     * shows the last scan timestamp.
     *
     * @return void
     * @since 3.0.0
     */
    public function render_widget(): void
    {
        global $wpdb;

        $app      = Forge12_Security::getInstance();
        $settings = $app->get_settings();
        $table    = $wpdb->prefix . 'f12sec_security_log';
        // The column holds UTC since 3.4.7, while "today" is a question about
        // the calendar the operator reads. DATE(created_at) against a local
        // date compares two different clocks and counts the wrong window at
        // both ends of the day — two hours' worth in Berlin.
        $since = \Forge12\Security\Model\Model_SecurityLog::local_day_start_utc();

        // Events today
        $events_today = (int)$wpdb->get_var(
            $wpdb->prepare(
                "SELECT COUNT(*) FROM $table WHERE created_at >= %s",
                $since
            )
        );

        // Blocked IPs today
        $blocked_today = (int)$wpdb->get_var(
            $wpdb->prepare(
                "SELECT COUNT(DISTINCT ip_hash) FROM $table
                 WHERE created_at >= %s
                   AND event_type IN ('ip_block_created', 'login_locked', 'rate_limited')
                   AND ip_hash != ''",
                $since
            )
        );

        // Security score (simple calculation based on enabled modules)
        $score = $this->calculate_score($settings);

        // Last scan time
        $last_scan_row = $wpdb->get_var(
            "SELECT created_at FROM $table
             WHERE event_type IN ('file_scan_complete', 'db_scan_complete')
             ORDER BY created_at DESC LIMIT 1"
        );
        $last_scan = $last_scan_row
            ? wp_date(get_option('date_format') . ' ' . get_option('time_format'), strtotime($last_scan_row))
            : __('Never', 'forge12-security');

        // Score color
        $score_color = '#28a745';
        if ($score < 50) {
            $score_color = '#dc3545';
        } elseif ($score < 75) {
            $score_color = '#ffc107';
        }

        $dashboard_url = admin_url('admin.php?page=f12-security');
        ?>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px;">
            <div style="background:#f0f4f8;padding:16px;border-radius:6px;text-align:center;">
                <div style="font-size:32px;font-weight:bold;color:<?php echo esc_attr($score_color); ?>;">
                    <?php echo esc_html($score); ?><span style="font-size:14px;color:#666;">/100</span>
                </div>
                <div style="font-size:12px;color:#666;margin-top:4px;">
                    <?php esc_html_e('Security Score', 'forge12-security'); ?>
                </div>
            </div>
            <div style="background:#f0f4f8;padding:16px;border-radius:6px;text-align:center;">
                <div style="font-size:32px;font-weight:bold;color:#1e3a5f;">
                    <?php echo esc_html($events_today); ?>
                </div>
                <div style="font-size:12px;color:#666;margin-top:4px;">
                    <?php esc_html_e('Events Today', 'forge12-security'); ?>
                </div>
            </div>
        </div>

        <table style="width:100%;border-collapse:collapse;">
            <tr>
                <td style="padding:8px 0;border-bottom:1px solid #eee;color:#555;">
                    <?php esc_html_e('Blocked IPs Today', 'forge12-security'); ?>
                </td>
                <td style="padding:8px 0;border-bottom:1px solid #eee;text-align:right;font-weight:bold;">
                    <?php echo esc_html($blocked_today); ?>
                </td>
            </tr>
            <tr>
                <td style="padding:8px 0;color:#555;">
                    <?php esc_html_e('Last Scan', 'forge12-security'); ?>
                </td>
                <td style="padding:8px 0;text-align:right;font-weight:bold;">
                    <?php echo esc_html($last_scan); ?>
                </td>
            </tr>
        </table>

        <p style="margin:16px 0 0;text-align:center;">
            <a href="<?php echo esc_url($dashboard_url); ?>" class="button button-primary">
                <?php esc_html_e('Open Security Dashboard', 'forge12-security'); ?>
            </a>
        </p>
        <?php
    }

    /**
     * Calculate a simple security score based on enabled modules and hardening settings.
     *
     * @param array $settings The plugin settings.
     * @return int The calculated score (0-100).
     * @since 3.0.0
     */
    private function calculate_score(array $settings): int
    {
        $score = 0;

        $module_points = [
            'module_firewall'     => 15,
            'module_rate_limit'   => 10,
            'module_2fa'          => 15,
            'module_hardening'    => 15,
            'module_file_scanner' => 10,
            'module_db_scanner'   => 5,
            'module_logging'      => 10,
        ];

        foreach ($module_points as $key => $points) {
            if (!empty($settings[$key])) {
                $score += $points;
            }
        }

        $hardening_toggles = [
            'hardening_disable_xmlrpc',
            'hardening_disable_file_edit',
            'hardening_security_headers',
            'hardening_block_php_uploads',
            'hardening_prevent_user_enum',
        ];

        foreach ($hardening_toggles as $toggle) {
            if (!empty($settings[$toggle])) {
                $score += 2;
            }
        }

        if (!empty($settings['gdpr_ip_anonymize'])) {
            $score += 10;
        }

        return min($score, 100);
    }
}

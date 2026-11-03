<?php
/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseController;
use Forge12\Security\Forge12_Security;

require_once __DIR__ . '/Extension_Logging_EventLog.php';
require_once __DIR__ . '/Extension_Logging_EmailNotify.php';
require_once __DIR__ . '/Extension_Logging_AuditLog.php';
require_once __DIR__ . '/Extension_Logging_LiveTraffic.php';
require_once __DIR__ . '/Extension_Logging_WeeklyReport.php';
require_once __DIR__ . '/Extension_Logging_AttackAlert.php';

/**
 * Logging controller that manages security event logging and email notifications.
 *
 * @since 1.0.0
 */
class ControllerLogging extends BaseController
{
    /**
     * Initialize logging extensions and register cron hooks.
     *
     * Registers event logging (free) and email notifications (pro).
     *
     * @return void
     */
    protected function on_init(): void
    {
        // Free: basic event logging, email alerts and audit log
        $this->extensions['event_log'] = new Extension_Logging_EventLog($this);
        $this->extensions['email_notify'] = new Extension_Logging_EmailNotify($this);
        $this->extensions['audit_log'] = new Extension_Logging_AuditLog($this);
        $this->extensions['live_traffic'] = new Extension_Logging_LiveTraffic($this);

        // The weekly summary is free: alerts only speak when something is
        // wrong, so a healthy site would otherwise never hear from this plugin
        // at all — and silence reads the same as a plugin that has stopped.
        $this->extensions['weekly_report'] = new Extension_Logging_WeeklyReport($this);

        // The mail that says an attack is going on now, driven by the events themselves.
        $this->extensions['attack_alert'] = new Extension_Logging_AttackAlert($this);

        // Pro extensions (digest, reports, audit trail) are registered by the
        // Pro plugin via the forge12_security/logging/init hook.
        do_action('forge12_security/logging/init', $this);

        // Cron for log cleanup (Free)
        add_action('f12sec_log_cleanup', [$this, 'cleanup_logs']);
    }

    /**
     * Clean up old security log entries based on the configured retention period.
     *
     * @return void
     */
    public function cleanup_logs(): void
    {
        $app = $this->get_app();
        $settings = $app->get_settings();
        $days = (int)($settings['log_retention_days'] ?? 90);

        $model = new \Forge12\Security\Model\Model_SecurityLog($app);
        $model->cleanup_old($days);
    }
}

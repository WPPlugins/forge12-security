<?php
/**
 * Every cron hook this plugin schedules, in one place.
 *
 * Deactivation and uninstall each kept their own list of hooks to clear, and
 * both fell behind: six events survived an uninstall and seven a deactivation.
 * Both now read this list, and CronHooksListTest compares it with every
 * wp_schedule_event() / wp_schedule_single_event() call in the code, so a new
 * event that is not added here fails the suite.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

class CronHooks
{
    /**
     * Hooks the plugin schedules today.
     *
     * @var string[]
     */
    public const HOOKS = [
        'f12sec_ai_bot_cleanup',
        'f12sec_alert_batch',
        'f12sec_bot_ranges_refresh',
        'f12sec_bot_stats_cleanup',
        'f12sec_cron_heartbeat',
        'f12sec_db_scan',
        'f12sec_file_integrity_scan',
        'f12sec_ip_block_cleanup',
        'f12sec_live_traffic_cleanup',
        'f12sec_log_cleanup',
        'f12sec_malware_scan',
        'f12sec_prepend_loader_cleanup',
        'f12sec_rate_limit_cleanup',
        'f12sec_rest_routes_trim',
        'f12sec_root_watch',
        'f12sec_signature_feed_fetch',
        'f12sec_ss_feed_fetch',
        'f12sec_ss_send',
        'f12sec_vault_migrate',
        'f12sec_vulnerability_scan',
        'f12sec_weekly_report',
    ];

    /**
     * Hooks earlier versions, or the Pro add-on before it moved them, left in
     * the cron option. Nothing schedules them any more; they are cleared so an
     * upgraded site loses them too.
     *
     * @var string[]
     */
    public const LEGACY = [
        'f12sec_db_integrity_scan',
        'f12sec_db_scan_chunk',
        'f12sec_file_scan_chunk',
        'f12sec_geoip_update',
        'f12sec_learning_mode_end',
        'f12sec_monitoring_outbox_retry',
        'f12sec_notification_digest',
        'f12sec_pro_file_scan',
    ];

    /**
     * Hooks that survive a deactivation.
     *
     * The loader clean-up deletes a WAF loader only after PHP has stopped
     * serving the old .user.ini. Clearing it on deactivation would leave the
     * loader on disk for good; it is harmless to let it run.
     *
     * @var string[]
     */
    public const KEEP_ON_DEACTIVATE = [
        'f12sec_prepend_loader_cleanup',
    ];

    /**
     * Remove every event of every hook, whatever arguments it was booked with.
     *
     * wp_clear_scheduled_hook() only removes events whose arguments match the
     * ones passed, so a scan continuation booked with arguments would stay.
     * wp_unschedule_hook() removes them all.
     *
     * @param bool $deactivating True on deactivation: keep KEEP_ON_DEACTIVATE.
     * @return void
     */
    public static function clear_all(bool $deactivating = false): void
    {
        foreach (array_merge(self::HOOKS, self::LEGACY) as $hook) {
            if ($deactivating && in_array($hook, self::KEEP_ON_DEACTIVATE, true)) {
                continue;
            }
            wp_unschedule_hook($hook);
        }
    }
}

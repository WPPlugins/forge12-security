<?php
/**
 * Forge12 Security uninstall script.
 *
 * Removes all custom database tables, plugin options, transients,
 * scheduled cron hooks, and .htaccess rules created by the plugin.
 *
 * @package Forge12Security
 * @since   1.0.0
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

// This plugin has been installed under two folder names: f12-security from our
// own update channel, forge12-security from the plugin directory. Both copies
// use the same tables, options and schedules. When the copy being deleted is
// not the only one, whatever follows would take the data of the copy that is
// still installed with it, so only this copy's files go — WordPress removes
// those after this script — and everything else stays.
$f12sec_self = realpath(__DIR__);
foreach (['f12-security', 'forge12-security'] as $f12sec_folder) {
    $f12sec_other = dirname(__DIR__) . '/' . $f12sec_folder;
    if (realpath($f12sec_other) === $f12sec_self || !is_file($f12sec_other . '/forge12-security.php')) {
        continue;
    }
    $f12sec_head = (string) file_get_contents($f12sec_other . '/forge12-security.php', false, null, 0, 4096);
    if (str_contains($f12sec_head, 'F12_SECURITY_VERSION')) {
        return;
    }
}

require_once __DIR__ . '/core/PathMap.php';
require_once __DIR__ . '/core/PrependCleanup.php';

// Extended Protection first, before any file of it is touched. The directive
// in .user.ini or .htaccess belongs to the network, and a loader deleted while
// a directive still names it is a fatal error on every request. PHP-FPM keeps
// serving a cached .user.ini for up to five minutes after it changed, and this
// plugin will not be around to delete the loader later. So when a .user.ini
// directive was removed, the loader stays where it is: without its
// configuration, which goes now, it returns on its first line.
$f12sec_keep_loader = \Forge12\Security\Core\PrependCleanup::remove_directives();

$f12sec_remove_site = static function () use ($f12sec_keep_loader): void {
global $wpdb;

// Remove all custom tables
$f12sec_tables = [
    $wpdb->prefix . 'f12sec_ip_blocks',
    $wpdb->prefix . 'f12sec_security_log',
    $wpdb->prefix . 'f12sec_file_checksums',
    $wpdb->prefix . 'f12sec_file_inventory',
    // Was created by the plugin but never removed by it — an uninstall that
    // leaves a table behind has not uninstalled.
    $wpdb->prefix . 'f12sec_database_findings',
    // Same again, found in 3.5.0: Model_PluginStatus creates this on every
    // install and nothing here dropped it, so an uninstalled site kept a table
    // recording which of its plugins are abandoned or vulnerable.
    $wpdb->prefix . 'f12sec_plugin_status',
    $wpdb->prefix . 'f12sec_file_backups',
    $wpdb->prefix . 'f12sec_db_snapshots',
    $wpdb->prefix . 'f12sec_rate_limits',
    $wpdb->prefix . 'f12sec_two_factor',
    $wpdb->prefix . 'f12sec_firewall_rules',
    $wpdb->prefix . 'f12sec_country_blocks',
    $wpdb->prefix . 'f12sec_waf_learning',
    $wpdb->prefix . 'f12sec_ai_bot_hits',
    $wpdb->prefix . 'f12sec_rest_routes',
    $wpdb->prefix . 'f12sec_live_traffic',
];

foreach ($f12sec_tables as $f12sec_table) {
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table names cannot be parameterized; names are from our own hardcoded array.
    $wpdb->query("DROP TABLE IF EXISTS `$f12sec_table`");
}

// Remove options
delete_option('f12_security_settings');
delete_option('f12sec_rest_route_decisions');
delete_option('f12_security_scan_exclusions');
delete_option('f12_security_file_blocks');
delete_option('f12_security_file_allowed');
wp_clear_scheduled_hook('f12sec_root_watch');
delete_option('f12_security_scan_exclusion_hints');
delete_option('f12_security_scan_serial');
delete_option('f12_security_version');
delete_option('f12_security_default_rules_loaded');
delete_option('f12_security_rate_limit_whitelist');
delete_option('f12_security_2fa_enforced_roles');
delete_option('f12_security_maxmind_license_key');
delete_option('f12_security_geoip_last_update');
delete_option('f12_security_monitoring_token');
delete_option('f12_security_monitoring_panel_url');
delete_option('f12_security_monitoring_site_id');
delete_option('f12_security_monitoring_outbox');
delete_option('f12sec_challenge_exceptions');
delete_option('f12sec_challenge_requests');
delete_option('f12sec_ss_pepper');
delete_option('f12sec_ss_pepper_failed');
delete_option('f12sec_ss_http_pause');
delete_option('f12sec_ss_avv_required');
delete_option('f12sec_ss_diagnosis');
delete_option('f12sec_ss_debug_until');
delete_option('f12sec_ss_send_last');
delete_option('f12sec_ss_feed_last');
delete_option('f12sec_ss_feed_etag');
delete_option('f12sec_ss_queue');
delete_option('f12sec_ss_send_offset');
delete_option('f12sec_ss_feed');
delete_option('f12sec_ss_feed_meta');
delete_option('f12sec_ss_feed_offset');
delete_option('f12sec_ss_feed_failed');
delete_option('f12sec_alert_prompt');

// Written by the Pro add-on, cleaned up here as well as there: a site that
// removes Pro by deleting its folder never runs Pro's uninstall, and the
// webhook secrets would sit in this database for as long as it exists.
delete_option('f12_security_webhooks');
delete_option('f12_security_webhook_outbox');

// Named one at a time, this list was never going to keep up: the file guard
// baseline, the fingerprint of what loads on every request and the persistence
// report were all created by the plugin and all left behind by it. Everything
// the plugin writes carries one of its two prefixes, so removing by prefix is
// both the shorter statement and the one that stays true as options are added.
// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Uninstall cleanup requires direct queries.
$wpdb->query(
    $wpdb->prepare(
        "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
        $wpdb->esc_like('f12_security_') . '%',
        $wpdb->esc_like('f12sec_') . '%'
    )
);


// Remove transients
$f12sec_like_transient = $wpdb->esc_like('_transient_f12sec_') . '%';
$f12sec_like_timeout = $wpdb->esc_like('_transient_timeout_f12sec_') . '%';
// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Uninstall cleanup requires direct queries.
$wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $f12sec_like_transient));
// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Uninstall cleanup requires direct queries.
$wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $f12sec_like_timeout));

// Clear scheduled hooks
wp_clear_scheduled_hook('f12sec_vault_migrate');
wp_clear_scheduled_hook('f12sec_file_integrity_scan');
wp_clear_scheduled_hook('f12sec_db_integrity_scan');
wp_clear_scheduled_hook('f12sec_rate_limit_cleanup');
wp_clear_scheduled_hook('f12sec_ip_block_cleanup');
wp_clear_scheduled_hook('f12sec_log_cleanup');
wp_clear_scheduled_hook('f12sec_geoip_update');
wp_clear_scheduled_hook('f12sec_live_traffic_cleanup');
wp_clear_scheduled_hook('f12sec_notification_digest');
wp_clear_scheduled_hook('f12sec_file_scan_chunk');
wp_clear_scheduled_hook('f12sec_cron_heartbeat');
wp_clear_scheduled_hook('f12sec_db_scan_chunk');
wp_clear_scheduled_hook('f12sec_learning_mode_end');
wp_clear_scheduled_hook('f12sec_monitoring_outbox_retry');
wp_clear_scheduled_hook('f12sec_malware_scan');
wp_clear_scheduled_hook('f12sec_vulnerability_scan');
wp_clear_scheduled_hook('f12sec_db_scan');
wp_clear_scheduled_hook('f12sec_ai_bot_cleanup');
wp_clear_scheduled_hook('f12sec_pro_file_scan');
wp_clear_scheduled_hook('f12sec_ss_send');
wp_clear_scheduled_hook('f12sec_ss_feed_fetch');

// Extended Protection: the configuration always, the loader unless PHP may
// still be naming it (see above). Both uploads/ and, for installations older
// than 3.5.0, the plugin directory.
foreach (\Forge12\Security\Core\PrependCleanup::loader_dirs(plugin_dir_path(__FILE__)) as $f12sec_loader_dir) {
    foreach ($f12sec_keep_loader ? ['waf-loader-config.php'] : ['waf-loader.php', 'waf-loader-config.php'] as $f12sec_loader_file) {
        if (file_exists($f12sec_loader_dir . $f12sec_loader_file)) {
            wp_delete_file($f12sec_loader_dir . $f12sec_loader_file);
        }
    }
}

// Remove .htaccess rules from uploads
$f12sec_upload_dir = wp_upload_dir();
$f12sec_htaccess_path = $f12sec_upload_dir['basedir'] . '/.htaccess';

require_once ABSPATH . 'wp-admin/includes/file.php';

// Remove the plugin data directory (GeoIP databases, generated data). It lives
// under uploads/ rather than in the plugin folder so that plugin updates do not
// delete it — which means uninstall has to clean it up explicitly.
$f12sec_data_dir = trailingslashit($f12sec_upload_dir['basedir']) . 'f12-security';

if (is_dir($f12sec_data_dir)) {
    $f12sec_items = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($f12sec_data_dir, RecursiveDirectoryIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );

    foreach ($f12sec_items as $f12sec_item) {
        if ($f12sec_keep_loader && 'waf-loader.php' === $f12sec_item->getFilename()) {
            continue;
        }

        if ($f12sec_item->isDir() && !$f12sec_item->isLink()) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- uninstall.php runs standalone; WordPress has no wrapper for removing a directory.
            @rmdir($f12sec_item->getPathname());
        } else {
            wp_delete_file($f12sec_item->getPathname());
        }
    }

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- uninstall.php runs standalone; WordPress has no wrapper for removing a directory.
    @rmdir($f12sec_data_dir);
}

global $wp_filesystem;
if (WP_Filesystem()) {
    if ($wp_filesystem->exists($f12sec_htaccess_path)) {
        $f12sec_content = $wp_filesystem->get_contents($f12sec_htaccess_path);
        if ($f12sec_content !== false) {
            $f12sec_content = preg_replace('/# Forge12 Security.*?(?=\n\n|\z)/s', '', $f12sec_content);
            $wp_filesystem->put_contents($f12sec_htaccess_path, trim($f12sec_content), FS_CHMOD_FILE);
        }
    }
}
};

if (is_multisite()) {
    $f12sec_offset = 0;
    do {
        $f12sec_site_ids = get_sites(['fields' => 'ids', 'number' => 100, 'offset' => $f12sec_offset]);
        foreach ($f12sec_site_ids as $f12sec_site_id) {
            switch_to_blog((int) $f12sec_site_id);
            try {
                $f12sec_remove_site();
            } finally {
                restore_current_blog();
            }
        }
        $f12sec_offset += count($f12sec_site_ids);
    } while (100 === count($f12sec_site_ids));
} else {
    $f12sec_remove_site();
}
unset($f12sec_remove_site);

// User metadata and server directives belong to the network, not a subsite.
delete_metadata('user', 0, 'f12sec_2fa_enforcement_started', '', true);

// Rules earlier versions wrote into the site root's .htaccess. Since 3.7.7 they
// belong to Forge12 Security Pro, but an installation that had them keeps them
// until something takes them out. Both roots, as with the directive above.
foreach (\Forge12\Security\Core\PrependCleanup::directive_dirs() as $f12sec_root) {
    $f12sec_root_htaccess = $f12sec_root . '.htaccess';
    if (!is_readable($f12sec_root_htaccess)) {
        continue;
    }
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local server configuration file.
    $f12sec_root_content = (string) file_get_contents($f12sec_root_htaccess);
    $f12sec_root_stripped = (string) preg_replace([
        '/# Forge12 Security - Disable Directory Listing.*?# END Forge12 Security - Disable Directory Listing\n*/s',
        '/# Forge12 Security - Block Sensitive Files.*?# END Forge12 Security - Block Sensitive Files\n*/s',
    ], '', $f12sec_root_content);
    if ($f12sec_root_stripped !== $f12sec_root_content) {
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- uninstall runs without the plugin's filesystem helpers.
        file_put_contents($f12sec_root_htaccess, trim($f12sec_root_stripped) . "\n");
    }
}

// Quarantine and backups lived directly under wp-content until 3.4.6. An
// installation that was upgraded still has them, and uninstall is the last
// chance to clear them out.
foreach (['f12-security-quarantine', 'f12-security-backups'] as $f12sec_legacy) {
    $f12sec_legacy_dir = \Forge12\Security\Core\PathMap::content_dir() . '/' . $f12sec_legacy;

    if (!is_dir($f12sec_legacy_dir)) {
        continue;
    }

    $f12sec_legacy_items = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($f12sec_legacy_dir, RecursiveDirectoryIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );

    foreach ($f12sec_legacy_items as $f12sec_legacy_item) {
        if ($f12sec_legacy_item->isDir() && !$f12sec_legacy_item->isLink()) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- uninstall runs before WP_Filesystem is set up here.
            @rmdir($f12sec_legacy_item->getPathname());
        } else {
            wp_delete_file($f12sec_legacy_item->getPathname());
        }
    }

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- uninstall runs before WP_Filesystem is set up here.
    @rmdir($f12sec_legacy_dir);
}

// The move from our own update channel keeps its state network-wide.
delete_site_option('f12sec_migration_state');
delete_site_option('f12sec_migration_done');

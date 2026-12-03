<?php
/**
 * Names for the events an alert can carry, and the words for how serious they are.
 *
 * @package Forge12Security
 * @since   3.11.6
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * What a person reads where the log has a key.
 *
 * The alert mail used to fall back to the key with its underscores turned into
 * spaces, so "update_integrity_failed" arrived as "Update integrity failed" —
 * words from the log, not a description. Every event that can reach the mail
 * now has a name here (AlertLabelsCoverageTest reads the code and checks), and
 * anything that still slips through reads "Security event", never the key.
 *
 * Shared by the mail and, through the report passed to
 * `forge12_security/alerts/dispatch`, by every other channel.
 *
 * @since 3.11.6
 */
final class AlertLabels
{
    /**
     * Severity groups of the mail, worst first, with their rank.
     *
     * `warning` is what most of the code logs for "medium"; both land in one
     * group. `info` is not a group: it never causes a mail.
     */
    public const RANK = [
        'info'     => 0,
        'low'      => 1,
        'medium'   => 2,
        'warning'  => 2,
        'high'     => 3,
        'critical' => 4,
    ];

    /** The four groups a mail can have, worst first. */
    public const LEVELS = ['critical', 'high', 'medium', 'low'];

    /**
     * The group an event severity belongs to.
     *
     * @param string $severity As logged.
     * @return string critical, high, medium, low or info.
     */
    public static function level(string $severity): string
    {
        $severity = strtolower($severity);

        if ('warning' === $severity || 'error' === $severity) {
            return 'medium';
        }

        return isset(self::RANK[$severity]) ? $severity : 'medium';
    }

    /**
     * A human name for an event type.
     *
     * @param string $event_type The event type identifier.
     * @return string
     */
    public static function label(string $event_type): string
    {
        $labels = self::all();

        if (isset($labels[$event_type])) {
            return $labels[$event_type];
        }

        // Never the raw key: "audit_security_malware" read as words is still
        // a word from the log. The coverage test keeps this from being needed.
        return __('Security event', 'forge12-security');
    }

    /**
     * Whether an event type has a name of its own.
     *
     * @param string $event_type The event type identifier.
     * @return bool
     */
    public static function has(string $event_type): bool
    {
        return isset(self::all()[$event_type]);
    }

    /**
     * Every name, the add-on's included.
     *
     * @return array<string, string>
     */
    public static function all(): array
    {
        $labels = self::own();

        /**
         * Names for event types an add-on logs.
         *
         * Additive: a name can be added for a type this plugin does not know,
         * never changed for one it does.
         *
         * @param array<string, string> $labels Event type => name. Empty on entry.
         * @since 3.11.6
         */
        $extra = apply_filters('forge12_security/alerts/labels', []);

        if (is_array($extra)) {
            foreach ($extra as $type => $name) {
                if (is_string($type) && is_string($name) && '' !== trim($name) && !isset($labels[$type])) {
                    $labels[$type] = $name;
                }
            }
        }

        return $labels;
    }

    /**
     * The group name as a word.
     *
     * @param string $level critical, high, medium or low.
     * @return string
     */
    public static function level_word(string $level): string
    {
        switch ($level) {
            case 'critical':
                return _x('Critical', 'severity group in the alert mail', 'forge12-security');
            case 'high':
                return _x('High', 'severity group in the alert mail', 'forge12-security');
            case 'low':
                return _x('Low', 'severity group in the alert mail', 'forge12-security');
            default:
                return _x('Medium', 'severity group in the alert mail', 'forge12-security');
        }
    }

    /**
     * The severity in front of "finding" when a mail is about one finding.
     *
     * @param string $level critical, high, medium or low.
     * @return string
     */
    public static function level_adjective(string $level): string
    {
        switch ($level) {
            case 'critical':
                return _x('Critical', 'one finding in the alert mail subject, followed by the word for finding', 'forge12-security');
            case 'high':
                return _x('High', 'one finding in the alert mail subject, followed by the word for finding', 'forge12-security');
            case 'low':
                return _x('Low', 'one finding in the alert mail subject, followed by the word for finding', 'forge12-security');
            default:
                return _x('Medium', 'one finding in the alert mail subject, followed by the word for finding', 'forge12-security');
        }
    }

    /**
     * "2 critical", "1 medium": a count with its group, for the subject.
     *
     * @param string $level critical, high, medium or low.
     * @param int    $count How many.
     * @return string
     */
    public static function level_count(string $level, int $count): string
    {
        switch ($level) {
            case 'critical':
                /* translators: %d: number of critical findings */
                return sprintf(_n('%d critical', '%d critical', $count, 'forge12-security'), $count);
            case 'high':
                /* translators: %d: number of findings of high severity */
                return sprintf(_n('%d high', '%d high', $count, 'forge12-security'), $count);
            case 'low':
                /* translators: %d: number of findings of low severity */
                return sprintf(_n('%d low', '%d low', $count, 'forge12-security'), $count);
            default:
                /* translators: %d: number of findings of medium severity */
                return sprintf(_n('%d medium', '%d medium', $count, 'forge12-security'), $count);
        }
    }

    /**
     * This plugin's own names.
     *
     * @return array<string, string>
     */
    private static function own(): array
    {
        return [
            // Findings.
            'malware_detected'           => __('Malware found', 'forge12-security'),
            'malware_behaviour_detected' => __('Malicious behaviour in a file', 'forge12-security'),
            'heuristic_detection'        => __('Unusual file', 'forge12-security'),
            'vulnerability_detected'     => __('Vulnerable plugin or theme', 'forge12-security'),
            'file_modified'              => __('File differs from the published original', 'forge12-security'),
            'own_file_modified'          => __('Forge12 Security itself was changed', 'forge12-security'),
            'own_file_unexpected'        => __('A file was added to Forge12 Security', 'forge12-security'),
            'unpublished_file_modified'  => __('A file changed that nothing can vouch for', 'forge12-security'),
            'unpublished_core_file'      => __('Script in the WordPress directories that WordPress never shipped', 'forge12-security'),
            'unpublished_package_file'   => __('File that is not part of the published package', 'forge12-security'),
            'executable_in_data_dir'     => __('Executable code in a folder meant for data', 'forge12-security'),
            'file_blocked'               => __('File put on the block list', 'forge12-security'),
            'file_returned'              => __('A removed file came back', 'forge12-security'),
            'update_integrity_failed'    => __('Plugin update does not match what WordPress.org published', 'forge12-security'),
            'always_loaded_appeared'     => __('Code that runs on every request appeared', 'forge12-security'),
            'file_guard_alert'           => __('An unexpected PHP file ran', 'forge12-security'),
            'file_guard_unverifiable'    => __('File Guard could not check a file', 'forge12-security'),
            'db_suspicious'              => __('Suspicious database content', 'forge12-security'),
            'surface_changed'            => __('Attack surface changed', 'forge12-security'),
            'safe_browsing_flagged'      => __('Flagged by Google Safe Browsing', 'forge12-security'),

            // Code that keeps itself on the site (persistence check).
            'persistence_returned_file'        => __('A removed file came back', 'forge12-security'),
            'persistence_cron_event'           => __('Unknown scheduled task', 'forge12-security'),
            'persistence_update_check_missing' => __('The WordPress update check was removed', 'forge12-security'),
            'persistence_system_cron_entry'    => __('Entry in the server\'s scheduled tasks', 'forge12-security'),
            'persistence_dropin_appeared'      => __('A drop-in appeared', 'forge12-security'),
            'persistence_muplugin_appeared'    => __('A must-use plugin appeared', 'forge12-security'),
            'persistence_ini_loads_code'       => __('PHP settings load extra code', 'forge12-security'),

            // Requests and sign-ins.
            'waf_blocked'           => __('Request blocked by the firewall', 'forge12-security'),
            'ip_block_created'      => __('Address blocked', 'forge12-security'),
            'ip_blocked'            => __('Request from a blocked address', 'forge12-security'),
            'rate_limited'          => __('Address rate limited', 'forge12-security'),
            'rate_limited_crawler'  => __('Verified crawler over the rate limit (not blocked)', 'forge12-security'),
            'rate_limited_404'      => __('Address rate limited after too many 404s', 'forge12-security'),
            'country_blocked'       => __('Request blocked by country', 'forge12-security'),
            'login_locked'          => __('Login locked after failed attempts', 'forge12-security'),
            'honeypot_triggered'    => __('Trap address requested', 'forge12-security'),
            'shield_blocked'        => __('Attack on a vulnerable plugin refused', 'forge12-security'),
            'egress_blocked'        => __('Outgoing connection blocked', 'forge12-security'),
            '2fa_bruteforce'        => __('Repeated wrong two-factor codes', 'forge12-security'),
            '2fa_replay'            => __('A two-factor code was used twice', 'forge12-security'),

            // The plugin's own operation.
            'file_scan_completed'          => __('Scan found changes', 'forge12-security'),
            'db_scan_completed'            => __('Database scan found changes', 'forge12-security'),
            'file_scan_failed'             => __('A scan stopped before it finished', 'forge12-security'),
            'malware_scan_dirs_unreadable' => __('Folders the malware scan could not read', 'forge12-security'),
            'vault_migration_failed'       => __('The quarantine could not be moved', 'forge12-security'),
        ];
    }
}

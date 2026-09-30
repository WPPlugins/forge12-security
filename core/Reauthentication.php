<?php
/** @package Forge12Security */
namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/** Atomic per-account quota; parallel requests cannot overwrite one another's attempts. */
final class Reauthentication
{
    public static function allow_attempt(int $user_id, string $purpose): bool
    {
        global $wpdb;
        $key = 'f12sec_reauth_' . sanitize_key($purpose) . '_' . $user_id;
        $bucket = (int) floor(time() / (5 * MINUTE_IN_SECONDS));
        $value = $bucket . ':1';
        $result = $wpdb->query($wpdb->prepare(
            "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')
             ON DUPLICATE KEY UPDATE option_value = IF(
                SUBSTRING_INDEX(option_value, ':', 1) = %s,
                CONCAT(%s, ':', CAST(SUBSTRING_INDEX(option_value, ':', -1) AS UNSIGNED) + 1),
                %s)",
            $key, $value, (string) $bucket, (string) $bucket, $value
        ));
        if (false === $result) { return false; }
        // Read directly: option caches must never decide an authentication quota.
        $stored = (string) $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $key));
        $parts = explode(':', $stored);
        return count($parts) === 2 && (int) $parts[0] === $bucket && (int) $parts[1] <= 5;
    }
}

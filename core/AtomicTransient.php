<?php
/**
 * Counters and one-time marks that parallel requests cannot overwrite.
 *
 * @package Forge12Security
 * @since   3.11.5
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * A transient read, raised and written back loses every write that lands in
 * between. For a failed-login count that is the window of the password check,
 * about a tenth of a second: a hundred parallel posts read the same number and
 * the lockout came after hundreds of tries instead of five.
 *
 * Both operations here are a single statement in the store that holds the
 * transients — the options table, or the persistent object cache when one is
 * in use — so the database or the cache server orders them, not PHP.
 *
 * The rows are ordinary transients: `_transient_<key>` and
 * `_transient_timeout_<key>`. delete_transient() removes them, and the daily
 * clean-up of expired transients removes what is left behind.
 */
final class AtomicTransient
{
    /** Object cache group WordPress uses for transients. */
    private const GROUP = 'transient';

    /**
     * Raise a counter by one and return the new count.
     *
     * The window runs from the first count and is not renewed by later ones,
     * so it cannot be kept alive by counting again.
     *
     * @param string $key Transient name, without the `_transient_` prefix. At most 150 characters.
     * @param int    $ttl Seconds the window lasts.
     * @return int The count in the current window, this one included; at least 1.
     */
    public static function increment(string $key, int $ttl): int
    {
        global $wpdb;

        $ttl = max(1, $ttl);

        if (wp_using_ext_object_cache()) {
            wp_cache_add($key, 0, self::GROUP, $ttl);
            $count = wp_cache_incr($key, 1, self::GROUP);

            return false === $count ? 1 : max(1, (int) $count);
        }

        $now     = time();
        $expires = $now + $ttl;
        $name    = '_transient_' . $key;
        $first   = $expires . ':1';

        // One statement: start a window, or count into the running one, or start
        // a new one when the last has ended. The value is "expires:count".
        $written = $wpdb->query($wpdb->prepare(
            "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')
             ON DUPLICATE KEY UPDATE option_value = IF(
                LOCATE(':', option_value) > 0 AND CAST(SUBSTRING_INDEX(option_value, ':', 1) AS UNSIGNED) >= %d,
                CONCAT(SUBSTRING_INDEX(option_value, ':', 1), ':', CAST(SUBSTRING_INDEX(option_value, ':', -1) AS UNSIGNED) + 1),
                %s)",
            $name,
            $first,
            $now,
            $first
        ));

        if (false === $written) {
            return self::increment_fallback($key, $ttl);
        }

        $stored = (string) $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $name));
        $parts  = explode(':', $stored);
        $until  = 2 === count($parts) ? (int) $parts[0] : $expires;
        $count  = 2 === count($parts) ? (int) $parts[1] : 1;

        self::write_timeout($key, $until);
        self::forget_cached($key);

        return max(1, $count);
    }

    /**
     * Set a mark that can only be set once.
     *
     * @param string $key Transient name, without the `_transient_` prefix. At most 150 characters.
     * @param int    $ttl Seconds the mark is kept.
     * @return bool True for the one caller that set it, false for every other.
     */
    public static function claim(string $key, int $ttl): bool
    {
        global $wpdb;

        $ttl = max(1, $ttl);

        if (wp_using_ext_object_cache()) {
            return (bool) wp_cache_add($key, 1, self::GROUP, $ttl);
        }

        $expires = time() + $ttl;

        $inserted = $wpdb->query($wpdb->prepare(
            "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
            '_transient_' . $key,
            $expires . ':1'
        ));

        if (1 !== $inserted) {
            return false;
        }

        self::write_timeout($key, $expires);
        self::forget_cached($key);

        return true;
    }

    /**
     * Read-raise-write, for a database that refused the statement above.
     *
     * Not atomic, but a count that works is better than none.
     *
     * @param string $key Transient name.
     * @param int    $ttl Seconds.
     * @return int
     */
    private static function increment_fallback(string $key, int $ttl): int
    {
        $count = (int) get_transient($key) + 1;
        set_transient($key, $count, $ttl);

        return $count;
    }

    /**
     * Store the expiry where WordPress's transient clean-up looks for it.
     *
     * @param string $key   Transient name.
     * @param int    $until Unix time.
     * @return void
     */
    private static function write_timeout(string $key, int $until): void
    {
        global $wpdb;

        $wpdb->query($wpdb->prepare(
            "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')
             ON DUPLICATE KEY UPDATE option_value = %s",
            '_transient_timeout_' . $key,
            (string) $until,
            (string) $until
        ));
    }

    /**
     * Drop what this request may have cached about the two rows, so a later get_transient() reads them.
     *
     * @param string $key Transient name.
     * @return void
     */
    private static function forget_cached(string $key): void
    {
        $names = ['_transient_' . $key, '_transient_timeout_' . $key];

        foreach ($names as $name) {
            wp_cache_delete($name, 'options');
        }

        $missing = wp_cache_get('notoptions', 'options');

        if (is_array($missing)) {
            foreach ($names as $name) {
                unset($missing[$name]);
            }
            wp_cache_set('notoptions', $missing, 'options');
        }
    }
}

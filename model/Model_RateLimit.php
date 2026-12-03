<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Model;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseModel;

/**
 * Represents a rate limit tracking record for throttling requests by IP and endpoint.
 *
 * @package Forge12Security
 * @since   3.0.0
 */
class Model_RateLimit extends BaseModel
{
    protected string $ip_hash = '';
    protected string $endpoint_type = 'general';
    protected int $request_count = 1;
    protected string $window_start = '';
    protected string $created_at = '';

    /**
     * Get the database table name for rate limits.
     *
     * @return string Fully prefixed table name.
     * @since  3.0.0
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_rate_limits';
    }

    /**
     * Update an existing rate limit record in the database.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  3.0.0
     */
    protected function update(): mixed
    {
        return $this->Database->update(
            $this->get_table_name(),
            [
                'ip_hash'       => $this->ip_hash,
                'endpoint_type' => $this->endpoint_type,
                'request_count' => $this->request_count,
                'window_start'  => $this->window_start,
            ],
            ['id' => $this->id],
            ['%s', '%s', '%d', '%s'],
            ['%d']
        );
    }

    /**
     * Insert a new rate limit record into the database.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  3.0.0
     */
    protected function insert(): mixed
    {
        return $this->Database->insert(
            $this->get_table_name(),
            [
                'ip_hash'       => $this->ip_hash,
                'endpoint_type' => $this->endpoint_type,
                'request_count' => $this->request_count,
                'window_start'  => $this->window_start,
                'created_at'    => current_time('mysql', true),
            ],
            ['%s', '%s', '%d', '%s', '%s']
        );
    }

    /**
     * Increment the request count for an IP and endpoint type within a time window.
     *
     * Uses INSERT ... ON DUPLICATE KEY UPDATE to atomically upsert the entry.
     *
     * @param string $ip_hash The hashed IP address.
     * @param string $type    The endpoint type identifier.
     * @param string $window  The window start datetime.
     * @return void
     * @since  3.0.0
     */
    public function increment(string $ip_hash, string $type, string $window): void
    {
        $table = $this->get_table_name();
        $now = current_time('mysql', true);

        // The upsert needs a unique key over the three columns that identify a
        // bucket, and the table had none until 3.6.2 — so ON DUPLICATE KEY
        // never fired and every single request of the site inserted its own
        // row. The count still came out right, because it is read with SUM(),
        // which is why nothing looked wrong; the table just grew by one row per
        // request forever.
        $this->Database->query(
            $this->Database->prepare(
                "INSERT INTO $table (ip_hash, endpoint_type, request_count, window_start, created_at)
                VALUES (%s, %s, 1, %s, %s)
                ON DUPLICATE KEY UPDATE request_count = request_count + 1",
                $ip_hash,
                $type,
                $window,
                $now
            )
        );
    }

    /**
     * Get the total request count for an IP and endpoint type within a specific window.
     *
     * @param string $ip_hash      The hashed IP address.
     * @param string $type         The endpoint type identifier.
     * @param string $window_start The window start datetime.
     * @return int The total request count.
     * @since  3.0.0
     */
    public function get_count_in_window(string $ip_hash, string $type, string $window_start): int
    {
        $table = $this->get_table_name();

        $result = $this->Database->get_var(
            $this->Database->prepare(
                "SELECT SUM(request_count) FROM $table WHERE ip_hash = %s AND endpoint_type = %s AND window_start >= %s",
                $ip_hash,
                $type,
                $window_start
            )
        );

        return (int)$result;
    }

    /**
     * Remove rate limit entries older than the given age.
     *
     * The caller has passed `$window * 2` since 3.0 and this method took no
     * parameter, so PHP dropped the argument without a word and the age was
     * always five minutes. With a 3600-second window configured, counters were
     * being deleted while they were still being counted.
     *
     * @param int $max_age_seconds How much history to keep. Minimum 60.
     * @return int The number of rows deleted.
     * @since  3.0.0
     */
    public function cleanup_expired(int $max_age_seconds = 300): int
    {
        $table = $this->get_table_name();

        $cutoff = gmdate('Y-m-d H:i:s', time() - max(60, $max_age_seconds));

        // window_start is a UTC bucket label. It used to be compared against
        // current_time('mysql'), which is the site's local time — two hours
        // ahead in Berlin in summer, so every row looked older than it was and
        // the whole table was emptied on each run.
        return (int)$this->Database->query(
            $this->Database->prepare(
                "DELETE FROM $table WHERE window_start < %s",
                $cutoff
            )
        );
    }

    /**
     * Delete at most $limit buckets that start before $cutoff.
     *
     * Meant for the request path: the range runs on idx_window_start and the
     * LIMIT caps what a single request can be made to pay, however large the
     * table has grown. Which rows go first does not matter, all of them are
     * past every window.
     *
     * @param string $cutoff UTC datetime; buckets starting earlier are deleted.
     * @param int    $limit  Most rows deleted in one call, at least 1.
     * @return int The number of rows deleted.
     * @since  3.11.5
     */
    public function sweep_expired(string $cutoff, int $limit): int
    {
        $table = $this->get_table_name();

        return (int)$this->Database->query(
            $this->Database->prepare(
                "DELETE FROM $table WHERE window_start < %s LIMIT %d",
                $cutoff,
                max(1, $limit)
            )
        );
    }

    /**
     * Get the SQL schema for creating the rate limits table.
     *
     * @return string The CREATE TABLE SQL statement.
     * @since  3.0.0
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_rate_limits';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            ip_hash varchar(64) NOT NULL,
            endpoint_type varchar(50) NOT NULL DEFAULT 'general',
            request_count bigint(20) unsigned NOT NULL DEFAULT 1,
            window_start datetime NOT NULL,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY uniq_bucket (ip_hash, endpoint_type, window_start),
            KEY idx_window_start (window_start)
        ) $charset_collate;";
    }
}

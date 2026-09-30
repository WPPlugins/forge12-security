<?php
/**
 * @package Forge12Security
 * @since   3.3.0
 */

namespace Forge12\Security\Model;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseModel;

/**
 * One row per AI crawler per day, with a hit counter.
 *
 * AI crawlers can request thousands of URLs a day, so storing one row per
 * request would dwarf every other table in the plugin. Aggregating by bot and
 * day keeps the table small while still answering the questions the dashboard
 * asks: who came, how often, what did we do about it.
 *
 * @package Forge12Security
 * @since   3.3.0
 */
class Model_AIBotHit extends BaseModel
{
    protected string $bot_id = '';
    protected string $bot_name = '';
    protected string $bot_type = 'unknown';
    protected string $vendor = '';
    protected string $hit_date = '';
    protected int $hit_count = 0;
    protected int $blocked_count = 0;
    protected string $last_url = '';
    protected string $last_action = 'monitor';
    protected string $last_seen = '';
    protected string $created_at = '';

    /**
     * Get the database table name for AI bot hits.
     *
     * @return string Fully prefixed table name.
     * @since  3.3.0
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_ai_bot_hits';
    }

    /**
     * Update an existing AI bot hit row.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  3.3.0
     */
    protected function update(): mixed
    {
        return $this->Database->update(
            $this->get_table_name(),
            [
                'bot_id'        => $this->bot_id,
                'bot_name'      => $this->bot_name,
                'bot_type'      => $this->bot_type,
                'vendor'        => $this->vendor,
                'hit_date'      => $this->hit_date,
                'hit_count'     => $this->hit_count,
                'blocked_count' => $this->blocked_count,
                'last_url'      => $this->last_url,
                'last_action'   => $this->last_action,
                'last_seen'     => $this->last_seen,
            ],
            ['id' => $this->id],
            ['%s', '%s', '%s', '%s', '%s', '%d', '%d', '%s', '%s', '%s'],
            ['%d']
        );
    }

    /**
     * Insert a new AI bot hit row.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  3.3.0
     */
    protected function insert(): mixed
    {
        return $this->Database->insert(
            $this->get_table_name(),
            [
                'bot_id'        => $this->bot_id,
                'bot_name'      => $this->bot_name,
                'bot_type'      => $this->bot_type,
                'vendor'        => $this->vendor,
                'hit_date'      => $this->hit_date,
                'hit_count'     => $this->hit_count,
                'blocked_count' => $this->blocked_count,
                'last_url'      => $this->last_url,
                'last_action'   => $this->last_action,
                'last_seen'     => $this->last_seen,
                'created_at'    => current_time('mysql', true),
            ],
            ['%s', '%s', '%s', '%s', '%s', '%d', '%d', '%s', '%s', '%s', '%s']
        );
    }

    /**
     * Record a single request from an AI crawler.
     *
     * Increments today's counter for this bot, creating the row on first sight.
     * Written as one atomic INSERT ... ON DUPLICATE KEY UPDATE so that parallel
     * requests from the same crawler cannot lose counts to a read-then-write
     * race.
     *
     * @param array  $bot     Bot descriptor with id, name, type and vendor keys.
     * @param string $url     The requested URL.
     * @param string $action  The action taken: 'allow', 'monitor' or 'block'.
     * @return void
     * @since  3.3.0
     */
    public function record_hit(array $bot, string $url, string $action): void
    {
        $table = $this->get_table_name();
        $now = current_time('mysql', true);
        $blocked = ('block' === $action) ? 1 : 0;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is ours; all values are prepared.
        $this->Database->query(
            $this->Database->prepare(
                "INSERT INTO $table
                    (bot_id, bot_name, bot_type, vendor, hit_date, hit_count, blocked_count, last_url, last_action, last_seen, created_at)
                 VALUES (%s, %s, %s, %s, %s, 1, %d, %s, %s, %s, %s)
                 ON DUPLICATE KEY UPDATE
                    hit_count = hit_count + 1,
                    blocked_count = blocked_count + %d,
                    last_url = VALUES(last_url),
                    last_action = VALUES(last_action),
                    last_seen = VALUES(last_seen)",
                substr($bot['id'] ?? '', 0, 60),
                substr($bot['name'] ?? '', 0, 100),
                substr($bot['type'] ?? 'unknown', 0, 20),
                substr($bot['vendor'] ?? '', 0, 100),
                // The bucket key, in UTC like every cutoff that reads it.
                // It was the site's local date while get_summary(),
                // get_totals() and cleanup_old() all built their boundary with
                // gmdate() — so in Berlin every hit between midnight and 02:00
                // was filed under a day the queries counted as tomorrow, and
                // the retention cutoff cut a day early. The day boundary of
                // this bucket is therefore UTC midnight, which is a rolling
                // window's business and not a date anybody reads off a wall.
                gmdate('Y-m-d'),
                $blocked,
                substr($url, 0, 2048),
                $action,
                $now,
                $now,
                $blocked
            )
        );
    }

    /**
     * Summarise crawler activity per bot over a number of days.
     *
     * @param int $days How many days back to look, including today.
     * @return array Rows with bot_id, bot_name, bot_type, vendor, hits, blocked, last_seen.
     * @since  3.3.0
     */
    public function get_summary(int $days = 30): array
    {
        $table = $this->get_table_name();
        $since = gmdate('Y-m-d', time() - (max(1, $days) * DAY_IN_SECONDS));

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is ours.
        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT bot_id, bot_type,
                        MAX(bot_name) AS bot_name,
                        MAX(vendor) AS vendor,
                        SUM(hit_count) AS hits,
                        SUM(blocked_count) AS blocked,
                        MAX(last_seen) AS last_seen,
                        MAX(last_action) AS last_action
                 FROM $table
                 WHERE hit_date >= %s
                 GROUP BY bot_id, bot_type
                 ORDER BY hits DESC",
                $since
            ),
            ARRAY_A
        );

        return $rows ?: [];
    }

    /**
     * Summarise crawler activity per type over a number of days.
     *
     * @param int $days How many days back to look, including today.
     * @return array Rows with bot_type, hits, blocked and the number of distinct bots.
     * @since  3.3.0
     */
    public function get_type_summary(int $days = 30): array
    {
        $table = $this->get_table_name();
        $since = gmdate('Y-m-d', time() - (max(1, $days) * DAY_IN_SECONDS));

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is ours.
        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT bot_type,
                        COUNT(DISTINCT bot_id) AS bots,
                        SUM(hit_count) AS hits,
                        SUM(blocked_count) AS blocked
                 FROM $table
                 WHERE hit_date >= %s
                 GROUP BY bot_type
                 ORDER BY hits DESC",
                $since
            ),
            ARRAY_A
        );

        return $rows ?: [];
    }

    /**
     * Daily totals for charting.
     *
     * @param int $days How many days back to look, including today.
     * @return array Rows with hit_date, hits and blocked.
     * @since  3.3.0
     */
    public function get_daily_totals(int $days = 30): array
    {
        $table = $this->get_table_name();
        $since = gmdate('Y-m-d', time() - (max(1, $days) * DAY_IN_SECONDS));

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is ours.
        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT hit_date,
                        SUM(hit_count) AS hits,
                        SUM(blocked_count) AS blocked
                 FROM $table
                 WHERE hit_date >= %s
                 GROUP BY hit_date
                 ORDER BY hit_date ASC",
                $since
            ),
            ARRAY_A
        );

        return $rows ?: [];
    }

    /**
     * Delete rows older than the given number of days.
     *
     * @param int $days Days of history to keep.
     * @return int The number of rows deleted.
     * @since  3.3.0
     */
    public function cleanup_old(int $days = 90): int
    {
        $table = $this->get_table_name();
        $cutoff = gmdate('Y-m-d', time() - (max(1, $days) * DAY_IN_SECONDS));

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is ours.
        return (int) $this->Database->query(
            $this->Database->prepare("DELETE FROM $table WHERE hit_date < %s", $cutoff)
        );
    }

    /**
     * Get the CREATE TABLE statement for dbDelta.
     *
     * @return string The schema SQL.
     * @since  3.3.0
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_ai_bot_hits';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            bot_id varchar(60) NOT NULL DEFAULT '',
            bot_name varchar(100) NOT NULL DEFAULT '',
            bot_type varchar(20) NOT NULL DEFAULT 'unknown',
            vendor varchar(100) NOT NULL DEFAULT '',
            hit_date date NOT NULL,
            hit_count bigint(20) unsigned NOT NULL DEFAULT 0,
            blocked_count bigint(20) unsigned NOT NULL DEFAULT 0,
            last_url varchar(2048) NOT NULL DEFAULT '',
            last_action varchar(10) NOT NULL DEFAULT 'monitor',
            last_seen datetime DEFAULT NULL,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY idx_bot_day (bot_id,hit_date),
            KEY idx_hit_date (hit_date),
            KEY idx_bot_type (bot_type)
        ) $charset_collate;";
    }
}

<?php
/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Model;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseModel;

/**
 * Represents a security log entry for auditing and monitoring security events.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
class Model_SecurityLog extends BaseModel
{
    protected string $event_type = '';
    protected string $severity = 'info';
    protected string $ip_hash = '';
    protected string $ip_encrypted = '';
    protected int $user_id = 0;
    protected string $description = '';
    protected string $details = '';
    protected string $created_at = '';

    /**
     * Get the database table name for security logs.
     *
     * @return string Fully prefixed table name.
     * @since  1.0.0
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_security_log';
    }

    /**
     * Update an existing security log record in the database.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  1.0.0
     */
    protected function update(): mixed
    {
        return $this->Database->update(
            $this->get_table_name(),
            [
                'event_type'   => $this->event_type,
                'severity'     => $this->severity,
                'ip_hash'      => $this->ip_hash,
                'ip_encrypted' => $this->ip_encrypted,
                'user_id'      => $this->user_id,
                'description'  => $this->description,
                'details'      => $this->details,
            ],
            ['id' => $this->id],
            ['%s', '%s', '%s', '%s', '%d', '%s', '%s'],
            ['%d']
        );
    }

    /**
     * Insert a new security log record into the database.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  1.0.0
     */
    protected function insert(): mixed
    {
        return $this->Database->insert(
            $this->get_table_name(),
            [
                'event_type'   => $this->event_type,
                'severity'     => $this->severity,
                'ip_hash'      => $this->ip_hash,
                'ip_encrypted' => $this->ip_encrypted,
                'user_id'      => $this->user_id,
                'description'  => $this->description,
                'details'      => $this->details,
                'created_at'   => current_time('mysql', true),
            ],
            ['%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s']
        );
    }

    /**
     * Fold a repeat of an event into the row that already describes it.
     *
     * Some events fire once per request by their nature. `ip_blocked` is the
     * clearest: it is written every time an address that is already on the
     * block list asks for something, so one office pressing F5 after a lockout
     * wrote 195,912 of one site's 205,119 log rows in a month. Every one of them
     * said the same sentence about the same address.
     *
     * The audit log has had coalescing since 3.0, but it buffers within a single
     * request and flushes at shutdown — which cannot help here, because each of
     * those rows *is* a separate request. This is the other half: it looks for a
     * row already on disk.
     *
     * A run of repeats becomes one row carrying `occurrences` and `first_seen`.
     * The run ends after `$window` seconds of silence, or after an hour in any
     * case, so a week-long block does not collapse into a single line that says
     * nothing about when anything happened.
     *
     * @param string $event_type  The event type identifier.
     * @param string $ip_hash     The hashed address; folding needs one.
     * @param int    $window      Seconds of silence that end a run.
     * @param string $description The description of this occurrence.
     * @param string $severity    Severity of this occurrence.
     * @param array  $details     Details of this occurrence.
     * @return bool True if it was folded into an existing row.
     * @since  3.4.7
     */
    public function coalesce_repeat(
        string $event_type,
        string $ip_hash,
        int $window,
        string $description,
        string $severity,
        array $details
    ): bool {
        if ($window < 1 || '' === $ip_hash) {
            return false;
        }

        $table = $this->get_table_name();
        $since = gmdate('Y-m-d H:i:s', time() - $window);

        $row = $this->Database->get_row(
            $this->Database->prepare(
                "SELECT id, details, created_at FROM $table
                 WHERE event_type = %s AND ip_hash = %s AND created_at >= %s
                 ORDER BY id DESC LIMIT 1",
                $event_type,
                $ip_hash,
                $since
            ),
            ARRAY_A
        );

        if (empty($row)) {
            return false;
        }

        $stored = json_decode((string)($row['details'] ?? ''), true);
        $stored = is_array($stored) ? $stored : [];

        $first_seen = (string)($stored['first_seen'] ?? $row['created_at']);

        // An open-ended run would keep moving its own created_at forward and
        // never roll over, leaving the operator one line for an entire week.
        if (strtotime($first_seen . ' UTC') < time() - HOUR_IN_SECONDS) {
            return false;
        }

        $merged = array_merge($stored, $details, [
            'occurrences' => max(1, (int)($stored['occurrences'] ?? 1)) + 1,
            'first_seen'  => $first_seen,
        ]);

        $updated = $this->Database->update(
            $table,
            [
                'description' => $description,
                'severity'    => $severity,
                'details'     => wp_json_encode($merged),
                'created_at'  => current_time('mysql', true),
            ],
            ['id' => (int)$row['id']],
            ['%s', '%s', '%s', '%s'],
            ['%d']
        );

        return false !== $updated;
    }

    /**
     * Retrieve a paginated list of security log entries with optional filters.
     *
     * @param int   $page     The page number (1-based).
     * @param int   $per_page The number of entries per page.
     * @param array $filters  Optional associative array of filters: 'event_type', 'severity', 'date_from', 'date_to'.
     * @return array Associative array with keys: 'items', 'total', 'page', 'per_page', 'pages'.
     * @since  1.0.0
     */
    public function get_paginated(int $page = 1, int $per_page = 20, array $filters = []): array
    {
        $table = $this->get_table_name();
        $offset = ($page - 1) * $per_page;

        $where = '1=1';
        $values = [];

        if (!empty($filters['event_type'])) {
            $where .= ' AND event_type = %s';
            $values[] = $filters['event_type'];
        }

        if (!empty($filters['severity'])) {
            $where .= ' AND severity = %s';
            $values[] = $filters['severity'];
        }

        if (!empty($filters['date_from'])) {
            $where .= ' AND created_at >= %s';
            $values[] = $filters['date_from'];
        }

        if (!empty($filters['date_to'])) {
            $where .= ' AND created_at <= %s';
            $values[] = $filters['date_to'];
        }

        $count_sql = "SELECT COUNT(*) FROM $table WHERE $where";
        $data_sql = "SELECT * FROM $table WHERE $where ORDER BY created_at DESC LIMIT %d OFFSET %d";

        $values_with_limit = array_merge($values, [$per_page, $offset]);

        if (!empty($values)) {
            $total = (int)$this->Database->get_var($this->Database->prepare($count_sql, ...$values));
            $rows = $this->Database->get_results($this->Database->prepare($data_sql, ...$values_with_limit), ARRAY_A);
        } else {
            $total = (int)$this->Database->get_var($count_sql);
            $rows = $this->Database->get_results(
                $this->Database->prepare("SELECT * FROM $table WHERE 1=1 ORDER BY created_at DESC LIMIT %d OFFSET %d", $per_page, $offset),
                ARRAY_A
            );
        }

        $results = [];
        foreach ($rows as $row) {
            $results[] = new static($this->Controller, $row);
        }

        return [
            'items'    => $results,
            'total'    => $total,
            'page'     => $page,
            'per_page' => $per_page,
            'pages'    => ceil($total / $per_page),
        ];
    }

    /**
     * Delete security log entries older than a specified number of days.
     *
     * @param int $days The number of days to retain. Entries older than this are deleted.
     * @return int The number of rows deleted.
     * @since  1.0.0
     */
    public function cleanup_old(int $days = 90): int
    {
        $table = $this->get_table_name();

        return (int)$this->Database->query(
            $this->Database->prepare(
                "DELETE FROM $table WHERE created_at < DATE_SUB(%s, INTERVAL %d DAY)",
                current_time('mysql', true),
                $days
            )
        );
    }

    /**
     * Count entries written since a point in time.
     *
     * The dashboard asked for "today" with get_count(['created_at' => '2026-08-26']),
     * which builds `created_at = '2026-08-26'` — an equality against a DATETIME
     * column, matched only by a row written at exactly midnight. "Events today"
     * was therefore zero on every site, every day, no matter how much had
     * happened; a headline number that is structurally always zero says nothing
     * and looks like the plugin is asleep.
     *
     * @param string $since_utc Lower bound as a UTC 'Y-m-d H:i:s' string, inclusive.
     * @return int The number of entries at or after that moment.
     * @since  3.4.8
     */
    public function count_since(string $since_utc): int
    {
        $table = $this->get_table_name();

        return (int)$this->Database->get_var(
            $this->Database->prepare(
                "SELECT COUNT(*) FROM `$table` WHERE created_at >= %s",
                $since_utc
            )
        );
    }

    /**
     * The start of the operator's current day, expressed in UTC.
     *
     * The column holds UTC since 3.4.7 while "today" is a question about the
     * calendar on the operator's wall. In Berlin those differ by two hours, so
     * comparing a UTC column against a local date counts the wrong window at
     * both ends of the day.
     *
     * @return string A UTC 'Y-m-d H:i:s' string.
     * @since  3.4.8
     */
    public static function local_day_start_utc(): string
    {
        return get_gmt_from_date(current_time('Y-m-d') . ' 00:00:00');
    }

    /**
     * Get the SQL schema for creating the security log table.
     *
     * @return string The CREATE TABLE SQL statement.
     * @since  1.0.0
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_security_log';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            event_type varchar(50) NOT NULL,
            severity varchar(10) NOT NULL DEFAULT 'info',
            ip_hash varchar(64) DEFAULT '',
            ip_encrypted text DEFAULT '',
            user_id bigint(20) unsigned DEFAULT 0,
            description text DEFAULT '',
            details longtext DEFAULT '',
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY idx_event_type (event_type),
            KEY idx_severity (severity),
            KEY idx_created_at (created_at),
            KEY idx_ip_hash (ip_hash)
        ) $charset_collate;";
    }
}

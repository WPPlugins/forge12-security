<?php
/**
 * @package Forge12Security
 * @since   1.4.0
 */

namespace Forge12\Security\Model;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseModel;

/**
 * Represents a live traffic log entry for real-time request monitoring.
 *
 * @package Forge12Security
 * @since   1.4.0
 */
class Model_LiveTraffic extends BaseModel
{
    protected string $ip_hash = '';
    protected string $ip_encrypted = '';
    protected string $url = '';
    protected string $http_method = 'GET';
    protected int $response_code = 200;
    protected string $user_agent = '';
    protected string $referer = '';
    protected int $user_id = 0;
    protected string $request_type = 'page';
    protected int $is_bot = 0;
    protected string $bot_name = '';
    protected string $country_code = '';
    protected string $city = '';
    protected float $load_time = 0;
    protected string $created_at = '';

    /**
     * Get the database table name for live traffic.
     *
     * @return string Fully prefixed table name.
     * @since  1.4.0
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_live_traffic';
    }

    /**
     * Update an existing live traffic record in the database.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  1.4.0
     */
    protected function update(): mixed
    {
        return $this->Database->update(
            $this->get_table_name(),
            [
                'ip_hash'       => $this->ip_hash,
                'ip_encrypted'  => $this->ip_encrypted,
                'url'           => $this->url,
                'http_method'   => $this->http_method,
                'response_code' => $this->response_code,
                'user_agent'    => $this->user_agent,
                'referer'       => $this->referer,
                'user_id'       => $this->user_id,
                'request_type'  => $this->request_type,
                'is_bot'        => $this->is_bot,
                'bot_name'      => $this->bot_name,
                'country_code'  => $this->country_code,
                'city'          => $this->city,
                'load_time'     => $this->load_time,
            ],
            ['id' => $this->id],
            ['%s', '%s', '%s', '%s', '%d', '%s', '%s', '%d', '%s', '%d', '%s', '%s', '%s', '%f'],
            ['%d']
        );
    }

    /**
     * Insert a new live traffic record into the database.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  1.4.0
     */
    protected function insert(): mixed
    {
        return $this->Database->insert(
            $this->get_table_name(),
            [
                'ip_hash'       => $this->ip_hash,
                'ip_encrypted'  => $this->ip_encrypted,
                'url'           => $this->url,
                'http_method'   => $this->http_method,
                'response_code' => $this->response_code,
                'user_agent'    => $this->user_agent,
                'referer'       => $this->referer,
                'user_id'       => $this->user_id,
                'request_type'  => $this->request_type,
                'is_bot'        => $this->is_bot,
                'bot_name'      => $this->bot_name,
                'country_code'  => $this->country_code,
                'city'          => $this->city,
                'load_time'     => $this->load_time,
                'created_at'    => current_time('mysql', true),
            ],
            ['%s', '%s', '%s', '%s', '%d', '%s', '%s', '%d', '%s', '%d', '%s', '%s', '%s', '%f', '%s']
        );
    }

    /**
     * Retrieve a paginated list of live traffic entries with optional filters.
     *
     * @param int   $page     The page number (1-based).
     * @param int   $per_page The number of entries per page.
     * @param array $filters  Optional filters: 'request_type', 'response_code_min', 'response_code_max', 'is_bot', 'ip_hash'.
     * @return array Associative array with keys: 'items', 'total', 'page', 'per_page', 'pages'.
     * @since  1.4.0
     */
    public function get_paginated(int $page = 1, int $per_page = 20, array $filters = []): array
    {
        $table = $this->get_table_name();
        $offset = ($page - 1) * $per_page;

        $where = '1=1';
        $values = [];

        if (!empty($filters['request_type'])) {
            $where .= ' AND request_type = %s';
            $values[] = $filters['request_type'];
        }

        if (isset($filters['response_code_min'])) {
            $where .= ' AND response_code >= %d';
            $values[] = (int)$filters['response_code_min'];
        }

        if (isset($filters['response_code_max'])) {
            $where .= ' AND response_code <= %d';
            $values[] = (int)$filters['response_code_max'];
        }

        if (isset($filters['is_bot']) && $filters['is_bot'] !== '') {
            $where .= ' AND is_bot = %d';
            $values[] = (int)$filters['is_bot'];
        }

        if (!empty($filters['ip_hash'])) {
            $where .= ' AND ip_hash = %s';
            $values[] = $filters['ip_hash'];
        }

        if (!empty($filters['exclude_ip_hash'])) {
            $where .= ' AND ip_hash != %s';
            $values[] = $filters['exclude_ip_hash'];
        }

        $count_sql = "SELECT COUNT(*) FROM $table WHERE $where";
        $data_sql = "SELECT * FROM $table WHERE $where ORDER BY id DESC LIMIT %d OFFSET %d";

        $values_with_limit = array_merge($values, [$per_page, $offset]);

        if (!empty($values)) {
            $total = (int)$this->Database->get_var($this->Database->prepare($count_sql, ...$values));
            $rows = $this->Database->get_results($this->Database->prepare($data_sql, ...$values_with_limit), ARRAY_A);
        } else {
            $total = (int)$this->Database->get_var($count_sql);
            $rows = $this->Database->get_results(
                $this->Database->prepare("SELECT * FROM $table WHERE 1=1 ORDER BY id DESC LIMIT %d OFFSET %d", $per_page, $offset),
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
            'pages'    => (int)ceil($total / $per_page),
        ];
    }

    /**
     * Retrieve recent entries with id greater than the given since_id.
     *
     * @param int         $since_id    The last known entry ID.
     * @param int         $limit       Maximum number of entries to return.
     * @param string|null $exclude_ip  Optional IP hash to exclude from results.
     * @return array Array of model instances.
     * @since  1.4.0
     */
    public function get_recent(int $since_id, int $limit = 50, ?string $exclude_ip = null): array
    {
        $table = $this->get_table_name();

        if ($exclude_ip) {
            $rows = $this->Database->get_results(
                $this->Database->prepare(
                    "SELECT * FROM $table WHERE id > %d AND ip_hash != %s ORDER BY id DESC LIMIT %d",
                    $since_id,
                    $exclude_ip,
                    $limit
                ),
                ARRAY_A
            );
        } else {
            $rows = $this->Database->get_results(
                $this->Database->prepare(
                    "SELECT * FROM $table WHERE id > %d ORDER BY id DESC LIMIT %d",
                    $since_id,
                    $limit
                ),
                ARRAY_A
            );
        }

        $results = [];
        foreach ($rows as $row) {
            $results[] = new static($this->Controller, $row);
        }

        return $results;
    }

    /**
     * Delete live traffic entries older than the specified number of hours.
     *
     * @param int $hours The number of hours to retain.
     * @return int The number of rows deleted.
     * @since  1.4.0
     */
    public function cleanup_old(int $hours = 24): int
    {
        $table = $this->get_table_name();

        return (int)$this->Database->query(
            $this->Database->prepare(
                "DELETE FROM $table WHERE created_at < DATE_SUB(%s, INTERVAL %d HOUR)",
                current_time('mysql', true),
                $hours
            )
        );
    }

    /**
     * Get summary statistics for the last 24 hours.
     *
     * @return array Associative array with keys: total_24h, humans, bots, logins, errors_4xx, blocks.
     * @since  1.4.0
     */
    public function get_summary(): array
    {
        $table = $this->get_table_name();
        $since = gmdate('Y-m-d H:i:s', time() - 86400);

        $total = (int)$this->Database->get_var(
            $this->Database->prepare("SELECT COUNT(*) FROM $table WHERE created_at >= %s", $since)
        );

        $bots = (int)$this->Database->get_var(
            $this->Database->prepare("SELECT COUNT(*) FROM $table WHERE created_at >= %s AND is_bot = 1", $since)
        );

        $logins = (int)$this->Database->get_var(
            $this->Database->prepare("SELECT COUNT(*) FROM $table WHERE created_at >= %s AND request_type = 'login'", $since)
        );

        $errors_4xx = (int)$this->Database->get_var(
            $this->Database->prepare("SELECT COUNT(*) FROM $table WHERE created_at >= %s AND response_code >= 400 AND response_code < 500", $since)
        );

        $blocks = (int)$this->Database->get_var(
            $this->Database->prepare("SELECT COUNT(*) FROM $table WHERE created_at >= %s AND response_code = 403", $since)
        );

        return [
            'total_24h'  => $total,
            'humans'     => $total - $bots,
            'bots'       => $bots,
            'logins'     => $logins,
            'errors_4xx' => $errors_4xx,
            'blocks'     => $blocks,
        ];
    }

    /**
     * Get top IPs by request count in the last 24 hours.
     *
     * @param int $limit Maximum number of results.
     * @return array
     * @since  1.4.0
     */
    public function get_top_ips(int $limit = 10): array
    {
        $table = $this->get_table_name();
        $since = gmdate('Y-m-d H:i:s', time() - 86400);

        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT ip_hash, country_code, city, is_bot,
                        COUNT(*) as request_count,
                        MAX(created_at) as last_seen,
                        SUM(CASE WHEN response_code >= 400 THEN 1 ELSE 0 END) as error_count
                 FROM $table
                 WHERE created_at >= %s AND ip_hash != ''
                 GROUP BY ip_hash
                 ORDER BY request_count DESC
                 LIMIT %d",
                $since,
                $limit
            ),
            ARRAY_A
        );

        return $rows ?: [];
    }

    /**
     * Get failed login attempts grouped by IP in the last 24 hours.
     *
     * @param int $limit Maximum number of results.
     * @return array
     * @since  1.4.0
     */
    public function get_failed_logins(int $limit = 10): array
    {
        $table = $this->get_table_name();
        $since = gmdate('Y-m-d H:i:s', time() - 86400);

        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT ip_hash, country_code, city,
                        COUNT(*) as attempt_count,
                        MAX(created_at) as last_attempt
                 FROM $table
                 WHERE created_at >= %s
                   AND request_type = 'login'
                   AND response_code >= 400
                   AND ip_hash != ''
                 GROUP BY ip_hash
                 ORDER BY attempt_count DESC
                 LIMIT %d",
                $since,
                $limit
            ),
            ARRAY_A
        );

        return $rows ?: [];
    }

    /**
     * Get detected bots aggregated by bot_name.
     *
     * @param int $hours Time range in hours.
     * @return array Array of bot summary rows with keys: bot_name, total_requests, blocked_requests, last_seen.
     * @since  2.1.0
     */
    public function get_bot_summary(int $hours = 24): array
    {
        $table = $this->get_table_name();
        $since = gmdate('Y-m-d H:i:s', time() - ($hours * 3600));

        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT bot_name,
                        COUNT(*) as total_requests,
                        SUM(CASE WHEN response_code = 403 THEN 1 ELSE 0 END) as blocked_requests,
                        MAX(created_at) as last_seen
                 FROM $table
                 WHERE is_bot = 1
                   AND bot_name != ''
                   AND created_at >= %s
                 GROUP BY bot_name
                 ORDER BY total_requests DESC",
                $since
            ),
            ARRAY_A
        );

        return $rows ?: [];
    }

    /**
     * Get the SQL schema for creating the live traffic table.
     *
     * @return string The CREATE TABLE SQL statement.
     * @since  1.4.0
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_live_traffic';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            ip_hash varchar(64) NOT NULL DEFAULT '',
            ip_encrypted text DEFAULT '',
            url varchar(2048) NOT NULL DEFAULT '',
            http_method varchar(10) NOT NULL DEFAULT 'GET',
            response_code smallint unsigned NOT NULL DEFAULT 200,
            user_agent varchar(512) NOT NULL DEFAULT '',
            referer varchar(2048) NOT NULL DEFAULT '',
            user_id bigint(20) unsigned DEFAULT 0,
            request_type varchar(20) NOT NULL DEFAULT 'page',
            is_bot tinyint(1) NOT NULL DEFAULT 0,
            bot_name varchar(50) NOT NULL DEFAULT '',
            country_code varchar(2) NOT NULL DEFAULT '',
            city varchar(100) NOT NULL DEFAULT '',
            load_time float unsigned DEFAULT 0,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY idx_created_at (created_at),
            KEY idx_ip_hash (ip_hash),
            KEY idx_request_type (request_type),
            KEY idx_response_code (response_code),
            KEY idx_is_bot (is_bot)
        ) $charset_collate;";
    }
}

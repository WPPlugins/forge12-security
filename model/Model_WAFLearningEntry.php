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
 * Represents a WAF learning mode entry for tracking observed request patterns.
 *
 * @package Forge12Security
 * @since   3.0.0
 */
class Model_WAFLearningEntry extends BaseModel
{
    protected string $pattern_hash = '';
    protected string $target = '';
    protected string $sample_value = '';
    protected int $rule_id = 0;
    protected string $request_uri = '';
    protected int $seen_count = 1;
    protected string $first_seen = '';
    protected string $last_seen = '';

    /**
     * Get the database table name for WAF learning entries.
     *
     * @return string Fully prefixed table name.
     * @since  3.0.0
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_waf_learning';
    }

    /**
     * Update an existing WAF learning entry record in the database.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  3.0.0
     */
    protected function update(): mixed
    {
        return $this->Database->update(
            $this->get_table_name(),
            [
                'pattern_hash' => $this->pattern_hash,
                'target'       => $this->target,
                'sample_value' => $this->sample_value,
                'rule_id'      => $this->rule_id,
                'request_uri'  => $this->request_uri,
                'seen_count'   => $this->seen_count,
                'last_seen'    => current_time('mysql', true),
            ],
            ['id' => $this->id],
            ['%s', '%s', '%s', '%d', '%s', '%d', '%s'],
            ['%d']
        );
    }

    /**
     * Insert a new WAF learning entry record into the database.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  3.0.0
     */
    protected function insert(): mixed
    {
        $now = current_time('mysql', true);

        return $this->Database->insert(
            $this->get_table_name(),
            [
                'pattern_hash' => $this->pattern_hash,
                'target'       => $this->target,
                'sample_value' => $this->sample_value,
                'rule_id'      => $this->rule_id,
                'request_uri'  => $this->request_uri,
                'seen_count'   => $this->seen_count,
                'first_seen'   => $now,
                'last_seen'    => $now,
            ],
            ['%s', '%s', '%s', '%d', '%s', '%d', '%s', '%s']
        );
    }

    /**
     * Record a new pattern or increment the seen count for an existing one.
     *
     * Uses INSERT ... ON DUPLICATE KEY UPDATE to atomically upsert the entry.
     *
     * @param string $hash        The pattern hash to record.
     * @param string $target      The request target (e.g. parameter name).
     * @param string $sample      A sample value that triggered the pattern.
     * @param int    $rule_id     The rule that matched. Needed to turn the entry
     *                            into an exception later; without it the
     *                            recorded match cannot be whitelisted.
     * @param string $request_uri The path the match happened on, without query.
     * @return void
     * @since  3.0.0
     */
    public function record_or_increment(
        string $hash,
        string $target,
        string $sample,
        int $rule_id = 0,
        string $request_uri = ''
    ): void {
        $table = $this->get_table_name();
        $now = current_time('mysql', true);

        $this->Database->query(
            $this->Database->prepare(
                "INSERT INTO $table (pattern_hash, target, sample_value, rule_id, request_uri, seen_count, first_seen, last_seen)
                VALUES (%s, %s, %s, %d, %s, 1, %s, %s)
                ON DUPLICATE KEY UPDATE seen_count = seen_count + 1, last_seen = %s",
                $hash,
                $target,
                $sample,
                $rule_id,
                $request_uri,
                $now,
                $now,
                $now
            )
        );
    }

    /**
     * Retrieve patterns that have been seen at least a minimum number of times.
     *
     * @param int $min_count The minimum seen count threshold.
     * @return array Array of model instances for frequently seen patterns.
     * @since  3.0.0
     */
    public function get_frequent_patterns(int $min_count = 3): array
    {
        $table = $this->get_table_name();

        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT * FROM $table WHERE seen_count >= %d ORDER BY seen_count DESC",
                $min_count
            ),
            ARRAY_A
        );

        $results = [];
        foreach ($rows as $row) {
            $results[] = new static($this->Controller, $row);
        }

        return $results;
    }

    /**
     * Delete all WAF learning entries from the database.
     *
     * @return int The number of rows deleted.
     * @since  3.0.0
     */
    public function cleanup(): int
    {
        $table = $this->get_table_name();

        return (int)$this->Database->query("DELETE FROM $table");
    }

    /**
     * Get the SQL schema for creating the WAF learning table.
     *
     * @return string The CREATE TABLE SQL statement.
     * @since  3.0.0
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_waf_learning';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            pattern_hash varchar(64) NOT NULL,
            target varchar(255) NOT NULL,
            sample_value text DEFAULT '',
            rule_id bigint(20) unsigned NOT NULL DEFAULT 0,
            request_uri varchar(255) NOT NULL DEFAULT '',
            seen_count bigint(20) unsigned NOT NULL DEFAULT 1,
            first_seen datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_seen datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY pattern_hash (pattern_hash),
            KEY idx_seen_count (seen_count)
        ) $charset_collate;";
    }
}

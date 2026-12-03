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
 * Represents an IP address block entry for access control.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
class Model_IPBlock extends BaseModel
{
    /**
     * Block types that firewall parts used to write by themselves.
     *
     * Up to 3.9.13 the request limit, the 404 limit, the sign-in lockout and the
     * decoy URLs put an address on the block list for minutes or a day. Nothing
     * does since 3.10.0: they ask for the check instead. What is left of those
     * rows is not an operator's decision, and it is neither enforced nor handed
     * to the loader. 'manual' and any type an add-on chooses are not in this list.
     *
     * @var string[]
     * @since 3.10.1
     */
    public const AUTOMATIC_TYPES = ['rate_limit', 'rate_limit_404', 'rate_limit_404_asset', 'brute_force', 'waf', '404_rate_limit'];

    protected string $ip_hash = '';
    protected string $ip_encrypted = '';
    protected string $block_type = 'manual';
    protected string $reason = '';
    protected string $country_code = '';
    protected ?string $expires_at = null;
    protected string $created_at = '';

    /**
     * Get the database table name for IP blocks.
     *
     * @return string Fully prefixed table name.
     * @since  1.0.0
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_ip_blocks';
    }

    /**
     * Update an existing IP block record in the database.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  1.0.0
     */
    protected function update(): mixed
    {
        $data = [
            'ip_hash'      => $this->ip_hash,
            'ip_encrypted' => $this->ip_encrypted,
            'block_type'   => $this->block_type,
            'reason'       => $this->reason,
            'country_code' => $this->country_code,
        ];
        $format = ['%s', '%s', '%s', '%s', '%s'];

        if (!empty($this->expires_at)) {
            $data['expires_at'] = $this->expires_at;
            $format[] = '%s';
        }

        return $this->Database->update(
            $this->get_table_name(),
            $data,
            ['id' => $this->id],
            $format,
            ['%d']
        );
    }

    /**
     * Insert a new IP block record into the database.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  1.0.0
     */
    protected function insert(): mixed
    {
        $data = [
            'ip_hash'      => $this->ip_hash,
            'ip_encrypted' => $this->ip_encrypted,
            'block_type'   => $this->block_type,
            'reason'       => $this->reason,
            'country_code' => $this->country_code,
            'created_at'   => current_time('mysql', true),
        ];
        $format = ['%s', '%s', '%s', '%s', '%s', '%s'];

        if (!empty($this->expires_at)) {
            $data['expires_at'] = $this->expires_at;
            $format[] = '%s';
        }

        return $this->Database->insert($this->get_table_name(), $data, $format);
    }

    /**
     * Check whether a given IP hash is currently blocked.
     *
     * @param string $ip_hash The hashed IP address to check.
     * @return bool True if the IP is blocked and not expired, false otherwise.
     * @since  1.0.0
     */
    public function is_blocked(string $ip_hash): bool
    {
        $table = $this->get_table_name();

        $result = $this->Database->get_row(
            $this->Database->prepare(
                "SELECT id FROM $table WHERE ip_hash = %s AND (expires_at IS NULL OR expires_at > %s)",
                $ip_hash,
                current_time('mysql', true)
            )
        );

        return !empty($result);
    }

    /**
     * Every row the block check has to enforce right now.
     *
     * Not expired and not of a type in AUTOMATIC_TYPES, without a limit. The
     * check used to read the newest 10,000 rows of any kind, so a site with
     * more rows than that stopped enforcing its oldest blocks without a word.
     *
     * @return array<int, array{ip_hash: string, expires_at: ?string, reason: string, created_at: string}>
     * @since  3.11.5
     */
    public function get_enforced(): array
    {
        $table = $this->get_table_name();
        $marks = implode(', ', array_fill(0, count(self::AUTOMATIC_TYPES), '%s'));
        $args  = array_merge(self::AUTOMATIC_TYPES, [current_time('mysql', true)]);

        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- the table name is built from the prefix and the placeholders are generated above.
        $sql = $this->Database->prepare("SELECT ip_hash, expires_at, reason, created_at FROM {$table} WHERE block_type NOT IN ({$marks}) AND (expires_at IS NULL OR expires_at > %s) ORDER BY id ASC", ...$args);

        return (array) $this->Database->get_results($sql, ARRAY_A);
    }

    /**
     * Remove the rows of the types in AUTOMATIC_TYPES, expired or not.
     *
     * @return int The number of rows deleted.
     * @since  3.10.1
     */
    public static function delete_automatic(): int
    {
        global $wpdb;

        $table  = $wpdb->prefix . 'f12sec_ip_blocks';
        $marks  = implode(', ', array_fill(0, count(self::AUTOMATIC_TYPES), '%s'));

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- the table name is built from the prefix and the placeholders are generated above.
        return (int) $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE block_type IN ({$marks})", ...self::AUTOMATIC_TYPES));
    }

    /**
     * Remove all expired IP block entries from the database.
     *
     * @return int The number of rows deleted.
     * @since  1.0.0
     */
    public function cleanup_expired(): int
    {
        $table = $this->get_table_name();

        return (int)$this->Database->query(
            $this->Database->prepare(
                "DELETE FROM $table WHERE expires_at IS NOT NULL AND expires_at < %s",
                current_time('mysql', true)
            )
        );
    }

    /**
     * Get the SQL schema for creating the IP blocks table.
     *
     * @return string The CREATE TABLE SQL statement.
     * @since  1.0.0
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_ip_blocks';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            ip_hash varchar(64) NOT NULL,
            ip_encrypted text DEFAULT '',
            block_type varchar(20) NOT NULL DEFAULT 'manual',
            reason varchar(255) DEFAULT '',
            country_code varchar(2) DEFAULT '',
            expires_at datetime DEFAULT NULL,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY idx_ip_hash (ip_hash),
            KEY idx_block_type (block_type),
            KEY idx_expires_at (expires_at)
        ) $charset_collate;";
    }
}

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

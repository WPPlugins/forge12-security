<?php
/**
 * @package Forge12Security
 * @since   1.3.0
 */

namespace Forge12\Security\Model;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseModel;

/**
 * Represents a plugin/theme status record for vulnerability and abandonment tracking.
 *
 * @package Forge12Security
 * @since   1.3.0
 */
class Model_PluginStatus extends BaseModel
{
    protected string $slug = '';
    protected string $type = 'plugin';
    protected string $display_name = '';
    protected string $installed_version = '';
    protected string $vuln_status = 'unknown';
    protected ?string $vulnerabilities = null;
    protected string $highest_severity = '';
    protected string $abandon_status = 'unknown';
    protected string $last_updated_wp = '';
    protected int $days_since_update = 0;
    protected ?string $checked_at = null;
    protected string $created_at = '';
    protected string $updated_at = '';

    /**
     * Get the database table name for plugin status.
     *
     * @return string Fully prefixed table name.
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_plugin_status';
    }

    /**
     * Update an existing plugin status record.
     *
     * @return mixed The number of rows updated, or false on error.
     */
    protected function update(): mixed
    {
        return $this->Database->update(
            $this->get_table_name(),
            [
                'slug'              => $this->slug,
                'type'              => $this->type,
                'display_name'      => $this->display_name,
                'installed_version' => $this->installed_version,
                'vuln_status'       => $this->vuln_status,
                'vulnerabilities'   => $this->vulnerabilities,
                'highest_severity'  => $this->highest_severity,
                'abandon_status'    => $this->abandon_status,
                'last_updated_wp'   => $this->last_updated_wp,
                'days_since_update' => $this->days_since_update,
                'checked_at'        => $this->checked_at,
                'updated_at'        => current_time('mysql', true),
            ],
            ['id' => $this->id],
            ['%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s'],
            ['%d']
        );
    }

    /**
     * Insert a new plugin status record.
     *
     * @return mixed The number of rows inserted, or false on error.
     */
    protected function insert(): mixed
    {
        $now = current_time('mysql', true);
        return $this->Database->insert(
            $this->get_table_name(),
            [
                'slug'              => $this->slug,
                'type'              => $this->type,
                'display_name'      => $this->display_name,
                'installed_version' => $this->installed_version,
                'vuln_status'       => $this->vuln_status,
                'vulnerabilities'   => $this->vulnerabilities,
                'highest_severity'  => $this->highest_severity,
                'abandon_status'    => $this->abandon_status,
                'last_updated_wp'   => $this->last_updated_wp,
                'days_since_update' => $this->days_since_update,
                'checked_at'        => $this->checked_at,
                'created_at'        => $now,
                'updated_at'        => $now,
            ],
            ['%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s']
        );
    }

    /**
     * Upsert a plugin status record by slug and type.
     *
     * @param array $data The data to insert or update.
     * @return bool True on success.
     */
    public function upsert(array $data): bool
    {
        $slug = $data['slug'] ?? '';
        $type = $data['type'] ?? 'plugin';

        if (empty($slug)) {
            return false;
        }

        $existing = $this->find_one_by(['slug' => $slug, 'type' => $type]);

        if ($existing) {
            foreach ($data as $key => $value) {
                $existing->set_property_value($key, $value);
            }
            return $existing->update() !== false;
        }

        $app = $this->Controller;
        $new_entry = new self($app, $data);
        return $new_entry->save() !== false;
    }

    /**
     * Get the SQL schema for creating the plugin status table.
     *
     * @return string The CREATE TABLE SQL statement.
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_plugin_status';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            slug varchar(191) NOT NULL,
            type varchar(10) NOT NULL DEFAULT 'plugin',
            display_name varchar(255) NOT NULL DEFAULT '',
            installed_version varchar(20) NOT NULL DEFAULT '',
            vuln_status varchar(20) NOT NULL DEFAULT 'unknown',
            vulnerabilities longtext DEFAULT NULL,
            highest_severity varchar(10) NOT NULL DEFAULT '',
            abandon_status varchar(20) NOT NULL DEFAULT 'unknown',
            last_updated_wp varchar(20) NOT NULL DEFAULT '',
            days_since_update int unsigned DEFAULT 0,
            checked_at datetime DEFAULT NULL,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY idx_slug_type (slug, type),
            KEY idx_vuln_status (vuln_status),
            KEY idx_abandon_status (abandon_status)
        ) $charset_collate;";
    }
}

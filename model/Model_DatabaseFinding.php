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
 * Represents a database finding record for database content scanning.
 *
 * @package Forge12Security
 * @since   3.0.0
 */
class Model_DatabaseFinding extends BaseModel
{
    protected string $table_name_value = '';
    protected int $record_id = 0;
    protected string $column_name = '';
    protected string $finding_type = '';
    protected string $finding_detail = '';
    protected string $severity = 'medium';
    protected string $status = 'new';
    protected string $created_at = '';

    /**
     * Override set_property_value to map database column 'table_name' to property 'table_name_value'.
     *
     * This mapping is necessary because the BaseModel method get_table_name() would conflict
     * with a property named 'table_name'.
     *
     * @param string $name  The property name.
     * @param mixed  $value The value to assign.
     * @return void
     * @since  3.0.0
     */
    public function set_property_value(string $name, mixed $value): void
    {
        if ($name === 'table_name') {
            $this->table_name_value = $value;
            return;
        }

        parent::set_property_value($name, $value);
    }

    /**
     * Override get_property_value to map 'table_name' to 'table_name_value'.
     *
     * @param string $name    The property name.
     * @param mixed  $default The default value if the property is not set.
     * @return mixed The property value or the default.
     * @since  3.0.0
     */
    public function get_property_value(string $name, mixed $default = ''): mixed
    {
        if ($name === 'table_name') {
            return $this->table_name_value;
        }

        return parent::get_property_value($name, $default);
    }

    /**
     * Get the database table name for database findings.
     *
     * @return string Fully prefixed table name.
     * @since  3.0.0
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_database_findings';
    }

    /**
     * Update an existing database finding record in the database.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  3.0.0
     */
    protected function update(): mixed
    {
        $data = [
            'table_name'     => $this->table_name_value,
            'record_id'      => $this->record_id,
            'column_name'    => $this->column_name,
            'finding_type'   => $this->finding_type,
            'finding_detail' => $this->finding_detail,
            'severity'       => $this->severity,
            'status'         => $this->status,
        ];
        $format = ['%s', '%d', '%s', '%s', '%s', '%s', '%s'];

        return $this->Database->update(
            $this->get_table_name(),
            $data,
            ['id' => $this->id],
            $format,
            ['%d']
        );
    }

    /**
     * What makes two findings the same finding.
     *
     * Everything that identifies the observation: which row, which column, what
     * was concluded and on what evidence. Two scans that reach the same
     * conclusion about the same row produce the same key, and a scan that finds
     * something else about it produces a different one.
     *
     * @return string A 32-character key.
     * @since  3.3.22
     */
    private function finding_key(): string
    {
        return md5(implode('|', [
            $this->table_name_value,
            (string) $this->record_id,
            $this->column_name,
            $this->finding_type,
            $this->finding_detail,
        ]));
    }

    /**
     * Record a finding, or note that an existing one is still there.
     *
     * Every scan used to insert a row, so a daily scan wrote the same finding
     * out again every day. On the installation this was rewritten from, the
     * table held twenty-seven rows describing four things — and would have held
     * a hundred by the end of the month, growing for as long as the problem
     * went unfixed. The report an operator reads is the same four either way;
     * the difference is entirely in how much of it is the same sentence.
     *
     * A repeat updates when it was last seen and counts it. The status is left
     * alone on purpose: an operator who marked a finding as ignored has said
     * something about it, and having the next scan silently promote it back to
     * "new" would make that decision worthless.
     *
     * @return mixed The number of rows written, or false on error.
     * @since  3.0.0
     */
    protected function insert(): mixed
    {
        $table = $this->get_table_name();
        $key = $this->finding_key();
        $now = current_time('mysql', true);

        $existing = $this->Database->get_var(
            $this->Database->prepare("SELECT id FROM $table WHERE finding_key = %s LIMIT 1", $key)
        );

        if ($existing) {
            return $this->Database->query(
                $this->Database->prepare(
                    "UPDATE $table SET last_seen = %s, occurrences = occurrences + 1, severity = %s WHERE id = %d",
                    $now,
                    $this->severity,
                    (int) $existing
                )
            );
        }

        $data = [
            'table_name'     => $this->table_name_value,
            'record_id'      => $this->record_id,
            'column_name'    => $this->column_name,
            'finding_type'   => $this->finding_type,
            'finding_detail' => $this->finding_detail,
            'finding_key'    => $key,
            'severity'       => $this->severity,
            'status'         => $this->status,
            'created_at'     => $now,
            'last_seen'      => $now,
            'occurrences'    => 1,
        ];
        $format = ['%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d'];

        return $this->Database->insert($table, $data, $format);
    }

    /**
     * Remove findings that a completed scan no longer reproduces.
     *
     * Nothing ever deleted a database finding. A row written once stayed for
     * good, so the screen kept showing conclusions the scan had since stopped
     * drawing — including, on one installation, two articles reported as
     * webshells by a rule that has since been taken off prose entirely. The
     * cause was fixed and the accusation stayed on screen.
     *
     * "No longer reproduces" is decided by last_seen: a scan that still finds
     * something updates that column, so anything older than the pass that just
     * finished was not found again. Scoped to the tables the pass actually
     * examined, because a phase that is switched off finds nothing there and
     * must not be read as finding nothing wrong.
     *
     * Rows the operator marked as ignored are kept. That is a decision somebody
     * made, and this method is about the scanner's conclusions, not theirs.
     *
     * @param array<int, string> $tables      Tables the scan examined.
     * @param string             $seen_before Rows last seen before this are stale.
     * @return int The number of rows removed.
     * @since  3.3.23
     */
    public function delete_stale(array $tables, string $seen_before): int
    {
        $tables = array_values(array_filter(array_map('strval', $tables)));

        if (empty($tables) || '' === $seen_before) {
            return 0;
        }

        $table = $this->get_table_name();
        $placeholders = implode(',', array_fill(0, count($tables), '%s'));
        $args = array_merge($tables, [$seen_before]);

        return (int) $this->Database->query(
            $this->Database->prepare(
                "DELETE FROM $table
                 WHERE table_name IN ($placeholders)
                   AND status <> 'ignored'
                   AND (last_seen IS NULL OR last_seen < %s)",
                ...$args
            )
        );
    }

    /**
     * Remove one finding outright.
     *
     * @param int $id The finding to remove.
     * @return int The number of rows removed.
     * @since  3.3.23
     */
    public function delete_by_id(int $id): int
    {
        return (int) $this->Database->query(
            $this->Database->prepare("DELETE FROM {$this->get_table_name()} WHERE id = %d", $id)
        );
    }

    /**
     * Retrieve database finding records filtered by status with pagination.
     *
     * @param string $status The status to filter by.
     * @param int    $limit  Maximum number of records to return.
     * @param int    $offset Number of records to skip.
     * @return array Array of model instances matching the status.
     * @since  3.0.0
     */
    public function get_by_status(string $status, int $limit = 100, int $offset = 0): array
    {
        $table = $this->get_table_name();

        // Newest finding first, by when it was last established rather than by
        // row id, for the same reason as Model_FileChecksum: a finding that was
        // already known keeps its id and only has last_seen rewritten, so
        // ordering by id put a finding the running scan had just re-confirmed
        // behind every row inserted since. The id stays as the tie-breaker so
        // the order is stable within one second.

        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT * FROM $table WHERE status = %s ORDER BY last_seen DESC, id DESC LIMIT %d OFFSET %d",
                $status,
                $limit,
                $offset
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
     * Get a summary of database findings grouped by finding_type with counts.
     *
     * @return array Array of associative arrays with 'finding_type' and 'count' keys.
     * @since  3.0.0
     */
    public function get_summary(): array
    {
        $table = $this->get_table_name();

        return $this->Database->get_results(
            "SELECT finding_type, COUNT(*) as count FROM $table GROUP BY finding_type",
            ARRAY_A
        );
    }

    /**
     * Delete all database finding entries with status 'resolved'.
     *
     * @return int The number of rows deleted.
     * @since  3.0.0
     */
    public function cleanup_resolved(): int
    {
        $table = $this->get_table_name();

        return (int) $this->Database->query(
            $this->Database->prepare(
                "DELETE FROM $table WHERE status = %s",
                'resolved'
            )
        );
    }

    /**
     * Get the SQL schema for creating the database findings table.
     *
     * @return string The CREATE TABLE SQL statement.
     * @since  3.0.0
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_database_findings';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            table_name varchar(191) NOT NULL DEFAULT '',
            record_id bigint(20) unsigned NOT NULL DEFAULT 0,
            column_name varchar(191) NOT NULL DEFAULT '',
            finding_type varchar(100) NOT NULL DEFAULT '',
            finding_detail text NOT NULL,
            finding_key varchar(32) NOT NULL DEFAULT '',
            severity varchar(20) NOT NULL DEFAULT 'medium',
            status varchar(20) NOT NULL DEFAULT 'new',
            occurrences int unsigned NOT NULL DEFAULT 1,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_seen datetime NULL DEFAULT NULL,
            PRIMARY KEY (id),
            KEY idx_table_record (table_name(191), record_id),
            KEY idx_finding_type (finding_type),
            KEY idx_severity (severity),
            KEY idx_status (status),
            KEY idx_finding_key (finding_key)
        ) $charset_collate;";
    }
}

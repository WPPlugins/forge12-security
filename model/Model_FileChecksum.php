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
 * Represents a file checksum record for integrity monitoring and change detection.
 *
 * @package Forge12Security
 * @since   3.0.0
 */
class Model_FileChecksum extends BaseModel
{
    protected string $file_path = '';
    protected string $expected_hash = '';
    protected string $current_hash = '';
    protected string $status = 'unknown';
    protected int $file_size = 0;
    protected ?string $last_scanned = null;
    protected string $created_at = '';
    protected string $original_path = '';

    /**
     * What matched, for the rows where something did.
     *
     * The table recorded that a file was suspicious and never what had said so.
     * Everything downstream — the screen, the alert, the explanation — could
     * therefore only say "suspicious", which is a verdict without evidence: the
     * reader could not tell a rule describing what a file *does* from one
     * describing how it happens to be *written*, and those carry completely
     * different weight.
     *
     * @since 3.3.26
     */
    protected string $matched_rule = '';
    protected string $matched_category = '';
    protected string $matched_kind = '';

    /**
     * What the file declares itself to be, from its own header.
     *
     * A dropped shell says nothing about itself. A hosting provider's
     * management tool says "Installatron Worker 1.120, Author: Installatron" in
     * the first twenty lines — which is the whole answer to "what is this
     * file", and the scanner was throwing it away.
     */
    protected string $claimed_by = '';

    /**
     * How severe the rule that fired rates the finding, and which signature set it came from.
     *
     * @since 3.9.11
     */
    protected string $matched_severity = '';
    protected int $matched_seq = 0;

    /**
     * What the operator said about an ignored file: '' (only hid it) or 'false_positive'.
     *
     * Files ignored before 3.9.11 have '' and so count as merely ignored.
     *
     * @since 3.9.11
     */
    protected string $operator_verdict = '';

    /**
     * Statuses that describe a finding, and so have something that matched.
     *
     * Anything else — clean, modified, missing — either never had a rule or was
     * decided by a checksum, and must not keep an old rule name lying beside
     * it. A file that was cleared has to stop carrying the accusation.
     *
     * `added` was in that second group and should not have been. It became a
     * verdict of its own once files started being reported for *where* they are
     * rather than for failing a hash: an executable in a media directory and an
     * extra file inside a published package are both `added`, and the sentence
     * saying which is the entire content of the finding. Dropped here, the
     * screen showed a path, the word "added", and no reason at all.
     *
     * @since 3.3.26
     */
    private const STATUSES_WITH_A_RULE = ['suspicious', 'quarantined', 'ignored', 'added'];

    /**
     * Get the database table name for file checksums.
     *
     * @return string Fully prefixed table name.
     * @since  3.0.0
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_file_checksums';
    }

    /**
     * Update an existing file checksum record in the database.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  3.0.0
     */
    protected function update(): mixed
    {
        $data = [
            'file_path'     => $this->file_path,
            'expected_hash' => $this->expected_hash,
            'current_hash'  => $this->current_hash,
            'status'        => $this->status,
            'file_size'     => $this->file_size,
            'original_path' => $this->original_path,
        ];
        $format = ['%s', '%s', '%s', '%s', '%d', '%s'];

        if (!empty($this->last_scanned)) {
            $data['last_scanned'] = $this->last_scanned;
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
     * Insert a new file checksum record into the database.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  3.0.0
     */
    protected function insert(): mixed
    {
        $data = [
            'file_path'     => $this->file_path,
            'expected_hash' => $this->expected_hash,
            'current_hash'  => $this->current_hash,
            'status'        => $this->status,
            'file_size'     => $this->file_size,
            'original_path' => $this->original_path,
            'created_at'    => current_time('mysql', true),
        ];
        $format = ['%s', '%s', '%s', '%s', '%d', '%s', '%s'];

        if (!empty($this->last_scanned)) {
            $data['last_scanned'] = $this->last_scanned;
            $format[] = '%s';
        }

        return $this->Database->insert($this->get_table_name(), $data, $format);
    }

    /**
     * Insert or update a file checksum record by file path.
     *
     * Uses INSERT ... ON DUPLICATE KEY UPDATE to atomically upsert the entry.
     *
     * @param string $path The file path to upsert.
     * @param array  $data Associative array of column values to set.
     * @return void
     * @since  3.0.0
     */
    public function upsert_by_path(string $path, array $data): void
    {
        $table = $this->get_table_name();
        $now = current_time('mysql', true);

        $expected_hash = $data['expected_hash'] ?? '';
        $current_hash = $data['current_hash'] ?? '';
        $status = $data['status'] ?? 'unknown';
        $file_size = $data['file_size'] ?? 0;
        $original_path = (string) ($data['original_path'] ?? '');
        $last_scanned = $data['last_scanned'] ?? $now;

        // Every writer goes through here, which is why the clearing lives here
        // rather than at the call sites: a file that stops being a finding has
        // to stop naming a rule, and relying on eight callers to remember that
        // is how a cleared file keeps an accusation from three scans ago.
        $keeps_rule = in_array($status, self::STATUSES_WITH_A_RULE, true);

        $matched_rule = $keeps_rule ? (string) ($data['matched_rule'] ?? '') : '';
        $matched_category = $keeps_rule ? (string) ($data['matched_category'] ?? '') : '';
        $matched_kind = $keeps_rule ? (string) ($data['matched_kind'] ?? '') : '';

        // What the file says about itself, for the same reason and with the same
        // lifetime as the rule that flagged it: it is part of the accusation and
        // has to be cleared with it.
        $claimed_by = $keeps_rule ? (string) ($data['claimed_by'] ?? '') : '';

        $matched_rule = mb_substr($matched_rule, 0, 255);
        $matched_category = mb_substr($matched_category, 0, 100);
        $matched_kind = mb_substr($matched_kind, 0, 20);
        $claimed_by = mb_substr($claimed_by, 0, 255);

        // Severity and the signature set that fired belong to the accusation like the rule does.
        $matched_severity = $keeps_rule ? mb_substr(strtolower((string) ($data['matched_severity'] ?? '')), 0, 10) : '';
        $matched_seq      = $keeps_rule ? max(0, (int) ($data['matched_seq'] ?? 0)) : 0;

        $this->Database->query(
            $this->Database->prepare(
                "INSERT INTO $table (file_path, expected_hash, current_hash, status, file_size, original_path, last_scanned, created_at, matched_rule, matched_category, matched_kind, claimed_by, matched_severity, matched_seq)
                VALUES (%s, %s, %s, %s, %d, %s, %s, %s, %s, %s, %s, %s, %s, %d)
                ON DUPLICATE KEY UPDATE expected_hash = %s, current_hash = %s, status = %s, file_size = %d, original_path = %s, last_scanned = %s, matched_rule = %s, matched_category = %s, matched_kind = %s, claimed_by = %s, matched_severity = %s, matched_seq = %d, operator_verdict = IF(%s = 'ignored', operator_verdict, '')",
                $path,
                $expected_hash,
                $current_hash,
                $status,
                $file_size,
                $original_path,
                $last_scanned,
                $now,
                $matched_rule,
                $matched_category,
                $matched_kind,
                $claimed_by,
                $matched_severity,
                $matched_seq,
                $expected_hash,
                $current_hash,
                $status,
                $file_size,
                $original_path,
                $last_scanned,
                $matched_rule,
                $matched_category,
                $matched_kind,
                $claimed_by,
                $matched_severity,
                $matched_seq,
                $status
            )
        );
    }

    /**
     * Record what the operator said about an ignored file.
     *
     * Empty means they only wanted it out of sight, which says nothing about
     * the rule. 'false_positive' is the explicit "that is a false alarm".
     * Any write that moves the row out of 'ignored' clears it again.
     *
     * @param int    $id      Row id.
     * @param string $verdict '' or 'false_positive'.
     * @return void
     * @since  3.9.11
     */
    public function set_operator_verdict(int $id, string $verdict): void
    {
        $verdict = 'false_positive' === $verdict ? $verdict : '';

        $this->Database->update($this->get_table_name(), ['operator_verdict' => $verdict], ['id' => $id], ['%s'], ['%d']);
    }

    /**
     * Retrieve file checksum records filtered by status with pagination.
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

        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT * FROM $table WHERE status = %s LIMIT %d OFFSET %d",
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
     * Retrieve records carrying any of several statuses.
     *
     * The plural of get_by_status(), and worth its own method rather than a
     * loop over it: "everything this scan reported" is three statuses, and
     * paging three separate queries against one another gets the offsets wrong
     * in a way nobody notices until a page of findings is missing.
     *
     * @param string[] $statuses The statuses to include.
     * @param int      $limit    Maximum number of records to return.
     * @param int      $offset   Number of records to skip.
     * @return array Array of model instances.
     * @since  3.7.1
     */
    public function get_by_statuses(array $statuses, int $limit = 100, int $offset = 0): array
    {
        $statuses = array_values(array_filter(array_map('strval', $statuses)));

        if (empty($statuses)) {
            return [];
        }

        $table = $this->get_table_name();
        $placeholders = implode(',', array_fill(0, count($statuses), '%s'));
        $args = array_merge($statuses, [$limit, $offset]);

        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT * FROM $table WHERE status IN ($placeholders) ORDER BY id ASC LIMIT %d OFFSET %d",
                ...$args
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
     * Retrieve a single file checksum record by its file path.
     *
     * @param string $path The relative file path.
     * @return static|null The model instance or null if not found.
     * @since  3.0.0
     */
    public function get_by_path(string $path): ?static
    {
        $table = $this->get_table_name();

        $row = $this->Database->get_row(
            $this->Database->prepare("SELECT * FROM $table WHERE file_path = %s LIMIT 1", $path),
            ARRAY_A
        );

        if (!$row) {
            return null;
        }

        return new static($this->Controller, $row);
    }

    /**
     * Retrieve file checksum records excluding specified statuses with pagination.
     *
     * @param array $exclude_statuses Statuses to exclude.
     * @param int   $limit            Maximum number of records to return.
     * @param int   $offset           Number of records to skip.
     * @return array Array of model instances.
     * @since  3.0.0
     */
    public function get_excluding_statuses(array $exclude_statuses, int $limit = 100, int $offset = 0): array
    {
        $table = $this->get_table_name();
        $placeholders = implode(',', array_fill(0, count($exclude_statuses), '%s'));
        $args = array_merge($exclude_statuses, [$limit, $offset]);

        // Newest finding first, by when it was last established rather than by
        // row id. A file that was already known keeps its id and only has its
        // last_scanned rewritten, so ordering by id put a finding the running
        // scan just confirmed behind every row inserted since — which is what
        // made a live scan look like it was finding nothing. The id is kept as
        // the tie-breaker so the order stays stable within one second.
        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT * FROM $table WHERE status NOT IN ($placeholders) ORDER BY last_scanned DESC, id DESC LIMIT %d OFFSET %d",
                ...$args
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
     * Count file checksum records excluding specified statuses.
     *
     * @param array $exclude_statuses Statuses to exclude.
     * @return int The count of matching records.
     * @since  3.0.0
     */
    public function get_count_excluding_statuses(array $exclude_statuses): int
    {
        $table = $this->get_table_name();
        $placeholders = implode(',', array_fill(0, count($exclude_statuses), '%s'));

        return (int) $this->Database->get_var(
            $this->Database->prepare(
                "SELECT COUNT(*) FROM $table WHERE status NOT IN ($placeholders)",
                ...$exclude_statuses
            )
        );
    }

    /**
     * Get a summary of file checksum statuses with counts per status.
     *
     * @return array Array of associative arrays with 'status' and 'count' keys.
     * @since  3.0.0
     */
    public function get_scan_summary(): array
    {
        $table = $this->get_table_name();

        return $this->Database->get_results(
            "SELECT status, COUNT(*) as count FROM $table GROUP BY status",
            ARRAY_A
        );
    }

    /**
     * Delete all file checksum entries with status 'missing'.
     *
     * @return int The number of rows deleted.
     * @since  3.0.0
     */
    public function cleanup_missing(): int
    {
        $table = $this->get_table_name();

        return (int)$this->Database->query(
            $this->Database->prepare(
                "DELETE FROM $table WHERE status = %s",
                'missing'
            )
        );
    }

    /**
     * Delete all previous scan findings so a fresh scan starts from a clean list.
     *
     * Only actual finding statuses are removed. Baselines (clean), the
     * false-positive allowlist (ignored) and quarantined files are preserved.
     *
     * @return int The number of rows deleted.
     * @since  3.2.0
     */
    public function delete_findings(): int
    {
        $table = $this->get_table_name();

        return (int) $this->Database->query(
            "DELETE FROM $table WHERE status IN ('suspicious', 'modified', 'added', 'missing')"
        );
    }

    /**
     * Delete the file checksum record for a given relative path.
     *
     * @param string $path The relative file path.
     * @return int The number of rows deleted.
     * @since  3.2.0
     */
    public function delete_by_path(string $path): int
    {
        $table = $this->get_table_name();

        return (int) $this->Database->query(
            $this->Database->prepare(
                "DELETE FROM $table WHERE file_path = %s",
                $path
            )
        );
    }

    /**
     * Drop every finding recorded beneath a path prefix.
     *
     * The malware walk used to answer "is there a stale finding here?" once per
     * excluded file, which cost one query per file and was paid on every scan
     * for as long as the exclusion stood. The question is the same for the
     * whole subtree, so it is asked once for the subtree instead.
     *
     * Only findings are removed. A `clean` row is a fact about a file that
     * happens to sit under an excluded path, and deleting it would make the
     * next scan re-derive what it already knew.
     *
     * @param string $prefix Relative path prefix, e.g. 'wp-content/plugins/f12-security/'.
     * @return int The number of rows deleted.
     * @since  3.3.34
     */
    public function delete_findings_under(string $prefix): int
    {
        $prefix = ltrim(str_replace('\\', '/', $prefix), '/');

        if ('' === $prefix) {
            return 0;
        }

        $table = $this->get_table_name();

        return (int) $this->Database->query(
            $this->Database->prepare(
                "DELETE FROM $table
                 WHERE status IN ('suspicious', 'ignored')
                   AND file_path LIKE %s",
                $this->Database->esc_like($prefix) . '%'
            )
        );
    }

    /**
     * Get the SQL schema for creating the file checksums table.
     *
     * @return string The CREATE TABLE SQL statement.
     * @since  3.0.0
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_file_checksums';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            file_path varchar(500) NOT NULL,
            expected_hash varchar(64) DEFAULT '',
            current_hash varchar(64) DEFAULT '',
            status varchar(20) NOT NULL DEFAULT 'unknown',
            file_size bigint(20) unsigned DEFAULT 0,
            original_path varchar(500) DEFAULT '',
            matched_rule varchar(255) DEFAULT '',
            matched_category varchar(100) DEFAULT '',
            matched_kind varchar(20) DEFAULT '',
            claimed_by varchar(255) DEFAULT '',
            matched_severity varchar(10) DEFAULT '',
            matched_seq int(10) unsigned DEFAULT 0,
            operator_verdict varchar(20) DEFAULT '',
            last_scanned datetime DEFAULT NULL,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY idx_file_path (file_path(191)),
            KEY idx_status (status)
        ) $charset_collate;";
    }
}

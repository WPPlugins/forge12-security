<?php
/**
 * @package Forge12Security
 * @since   3.3.22
 */

namespace Forge12\Security\Model;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseModel;

/**
 * What belongs to this installation.
 *
 * Everything that decided whether a file was new used to ask its modification
 * time. That question has two bad answers. A timestamp is writable — `touch -r`
 * copies one from the file next door and costs nothing — and the point it was
 * compared against moved forward on every plugin update, activation and theme
 * switch, which retroactively made anything dropped beforehand look like part
 * of the installation. On a site that updates weekly, the window was shut
 * before anyone looked through it.
 *
 * This answers the question the other way round. A file is new when it is not
 * on the list, and the list only grows when something installs a file. It does
 * not move.
 *
 * The hash is kept because a path alone cannot tell that a file which does
 * belong here has since been replaced — the case no manifest covers, because
 * premium plugins publish none.
 *
 * **What this cannot do.** The list is written from what is on disk the first
 * time a scan completes, so an installation that was already compromised
 * records the intruder as part of itself. No baseline of any kind escapes
 * that; the difference is that this one stops drifting afterwards. The one
 * exception the scan makes: a file it has a finding for is never written
 * here, so a shell it recognises is not adopted along with everything else.
 *
 * @since 3.3.22
 */
class Model_FileInventory extends BaseModel
{
    protected string $file_path = '';
    protected string $file_hash = '';
    protected int $file_size = 0;
    protected string $source = 'scan';
    protected string $first_seen = '';
    protected string $last_confirmed = '';

    /**
     * Get the database table name for the inventory.
     *
     * @return string Fully prefixed table name.
     * @since  3.3.22
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_file_inventory';
    }

    /**
     * Update an existing inventory row.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  3.3.22
     */
    protected function update(): mixed
    {
        return $this->Database->update(
            $this->get_table_name(),
            [
                'file_path'      => $this->file_path,
                'file_hash'      => $this->file_hash,
                'file_size'      => $this->file_size,
                'source'         => $this->source,
                'last_confirmed' => current_time('mysql', true),
            ],
            ['id' => $this->id],
            ['%s', '%s', '%d', '%s', '%s'],
            ['%d']
        );
    }

    /**
     * Insert a new inventory row.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  3.3.22
     */
    protected function insert(): mixed
    {
        $now = current_time('mysql', true);

        return $this->Database->insert(
            $this->get_table_name(),
            [
                'file_path'      => $this->file_path,
                'file_hash'      => $this->file_hash,
                'file_size'      => $this->file_size,
                'source'         => $this->source,
                'first_seen'     => $now,
                'last_confirmed' => $now,
            ],
            ['%s', '%s', '%d', '%s', '%s', '%s']
        );
    }

    /**
     * Is this path on the list?
     *
     * The question File Guard asks on a request that is already suspicious, so
     * it is one indexed lookup and nothing more.
     *
     * @param string $path ABSPATH-relative path with forward slashes.
     * @return bool True when the installation is known to contain this file.
     * @since  3.3.22
     */
    public function knows(string $path): bool
    {
        $table = $this->get_table_name();

        return (bool) $this->Database->get_var(
            $this->Database->prepare("SELECT 1 FROM $table WHERE file_path = %s LIMIT 1", $path)
        );
    }

    /**
     * Is there a list at all?
     *
     * Distinguishes "this file does not belong here" from "nothing has ever
     * been written down", which are the same query result and opposite
     * conclusions. Without this an installation that has never completed a
     * scan would treat every file it has as an intruder.
     *
     * @return bool True when at least one file has been recorded.
     * @since  3.3.22
     */
    public function is_ready(): bool
    {
        $table = $this->get_table_name();

        return (bool) $this->Database->get_var("SELECT 1 FROM $table LIMIT 1");
    }

    /**
     * The recorded hash for a path, if there is one.
     *
     * @param string $path ABSPATH-relative path.
     * @return string|null The hash, or null when the path is unknown.
     * @since  3.3.22
     */
    public function hash_for(string $path): ?string
    {
        $table = $this->get_table_name();

        $hash = $this->Database->get_var(
            $this->Database->prepare("SELECT file_hash FROM $table WHERE file_path = %s LIMIT 1", $path)
        );

        return null === $hash ? null : (string) $hash;
    }

    /**
     * Every recorded path with its hash.
     *
     * Same reason as known_paths(): the caller is about to ask about every file
     * on the installation, and hash_for() per file is one query per file.
     *
     * @return array<string, string> Path => recorded hash.
     * @since  3.3.25
     */
    public function all_hashes(): array
    {
        $table = $this->get_table_name();
        $rows  = $this->Database->get_results("SELECT file_path, file_hash FROM $table", ARRAY_A);

        $hashes = [];

        foreach ($rows ?: [] as $row) {
            $hashes[(string) $row['file_path']] = (string) $row['file_hash'];
        }

        return $hashes;
    }

    /**
     * Every recorded path, as a lookup set.
     *
     * A scan asks about every file it walks. One query and an array flip beats
     * fourteen thousand round trips.
     *
     * @return array<string, true> Paths as keys.
     * @since  3.3.22
     */
    public function known_paths(): array
    {
        $table = $this->get_table_name();
        $paths = $this->Database->get_col("SELECT file_path FROM $table");

        return empty($paths) ? [] : array_fill_keys($paths, true);
    }

    /**
     * How many files are on the list.
     *
     * @return int The number of recorded files.
     * @since  3.3.22
     */
    public function count(): int
    {
        $table = $this->get_table_name();

        return (int) $this->Database->get_var("SELECT COUNT(*) FROM $table");
    }

    /**
     * Write files onto the list, leaving any that are already on it alone.
     *
     * INSERT IGNORE rather than an upsert on purpose: first_seen is the answer
     * to "since when has this been here", and rewriting it every scan would
     * destroy the only record of that.
     *
     * @param array<int, array{path: string, hash: string, size: int}> $files  The files to record.
     * @param string                                                   $source What put them there.
     * @return int The number of rows actually added.
     * @since  3.3.22
     */
    public function remember(array $files, string $source = 'scan'): int
    {
        if (empty($files)) {
            return 0;
        }

        $table = $this->get_table_name();
        $now = current_time('mysql', true);

        $rows = [];
        $values = [];

        foreach ($files as $file) {
            $path = (string) ($file['path'] ?? '');

            if ('' === $path) {
                continue;
            }

            $rows[] = '(%s, %s, %d, %s, %s, %s)';
            $values[] = $path;
            $values[] = (string) ($file['hash'] ?? '');
            $values[] = (int) ($file['size'] ?? 0);
            $values[] = $source;
            $values[] = $now;
            $values[] = $now;
        }

        if (empty($rows)) {
            return 0;
        }

        return (int) $this->Database->query(
            $this->Database->prepare(
                "INSERT IGNORE INTO $table (file_path, file_hash, file_size, source, first_seen, last_confirmed)
                VALUES " . implode(', ', $rows),
                ...$values
            )
        );
    }

    /**
     * Record one file, replacing what was known about it.
     *
     * Used where something legitimately installs over a file that is already
     * on the list — an update, a repair — so the recorded hash keeps up.
     *
     * @param string $path   ABSPATH-relative path.
     * @param string $hash   The file's hash.
     * @param int    $size   The file's size in bytes.
     * @param string $source What put it there.
     * @return void
     * @since  3.3.22
     */
    public function remember_one(string $path, string $hash, int $size, string $source = 'scan'): void
    {
        $table = $this->get_table_name();
        $now = current_time('mysql', true);

        $this->Database->query(
            $this->Database->prepare(
                "INSERT INTO $table (file_path, file_hash, file_size, source, first_seen, last_confirmed)
                VALUES (%s, %s, %d, %s, %s, %s)
                ON DUPLICATE KEY UPDATE file_hash = %s, file_size = %d, source = %s, last_confirmed = %s",
                $path,
                $hash,
                $size,
                $source,
                $now,
                $now,
                $hash,
                $size,
                $source,
                $now
            )
        );
    }

    /**
     * Take a path off the list.
     *
     * @param string $path ABSPATH-relative path.
     * @return int The number of rows removed.
     * @since  3.3.22
     */
    public function forget(string $path): int
    {
        $table = $this->get_table_name();

        return (int) $this->Database->query(
            $this->Database->prepare("DELETE FROM $table WHERE file_path = %s", $path)
        );
    }

    /**
     * Empty the list.
     *
     * For the operator who knows the installation was recorded while it was
     * already compromised, and wants to start again from a clean one.
     *
     * @return int The number of rows removed.
     * @since  3.3.22
     */
    public function forget_everything(): int
    {
        return (int) $this->Database->query("DELETE FROM {$this->get_table_name()}");
    }

    /**
     * Get the SQL schema for creating the inventory table.
     *
     * @return string The CREATE TABLE SQL statement.
     * @since  3.3.22
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_file_inventory';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            file_path varchar(500) NOT NULL,
            file_hash varchar(64) NOT NULL DEFAULT '',
            file_size bigint(20) unsigned NOT NULL DEFAULT 0,
            source varchar(20) NOT NULL DEFAULT 'scan',
            first_seen datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_confirmed datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY idx_file_path (file_path(191))
        ) $charset_collate;";
    }
}

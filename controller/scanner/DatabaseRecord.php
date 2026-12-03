<?php
/**
 * @package Forge12Security
 * @since   3.9.1
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Model\Model_DatabaseFinding;

/**
 * Reads, edits and removes the record a database finding is about.
 *
 * A finding used to stop at a sixty-character excerpt. The one that showed up on
 * a live shop was PHP kept in an option — a command channel waiting for
 * something to load it — and the operator could neither read the rest of it nor
 * do anything about it from the screen that named it.
 *
 * **Narrow on purpose.** Only the three places the scan reads stored content
 * from: an option's value, a post's content and a comment's content. The table
 * and column come from this class, never from the finding row or the request,
 * so a crafted finding cannot point it at wp_users. Everything needs the same
 * capability as the rest of the scanner screens.
 *
 * **What it will not do.** It does not delete an option WordPress itself needs
 * (the list below), it does not edit a value it was only shown part of, and it
 * does not let an edit turn a serialized value into one that no longer
 * unserializes, which is how a careless edit takes a site down. A post or a
 * comment is moved to the trash rather than deleted.
 *
 * **A copy first.** Before an option is edited or deleted the previous value is
 * kept (the last few, each capped), so a mistake is something that can be put
 * back by hand.
 *
 * @since 3.9.1
 */
final class DatabaseRecord
{
    /** Option holding the last values that were replaced or removed. */
    public const BACKUP_OPTION = 'f12_security_db_removed';

    /** How much of a value is shown, in bytes. A longer one is cut and cannot be edited. */
    public const MAX_BYTES = 262144;

    /** How many copies are kept. */
    private const KEEP = 10;

    /** How much of one copy is kept, in bytes. */
    private const KEEP_BYTES = 262144;

    /**
     * How long a copy is kept, in seconds.
     *
     * A kept copy is the old value of a record that was edited or removed —
     * often because it held something it should not, credentials included.
     * Thirty days is long enough to notice a mistake and put the value back by
     * hand; after that it is only a copy of something that was taken out on
     * purpose (F12S-64).
     */
    public const KEEP_SECONDS = 30 * DAY_IN_SECONDS;

    /**
     * Options that must not be deleted from here: without them the site does not load.
     */
    private const PROTECTED_OPTIONS = [
        'siteurl', 'home', 'blogname', 'blogdescription', 'admin_email', 'active_plugins', 'template', 'stylesheet',
        'current_theme', 'wp_user_roles', 'db_version', 'initial_db_version', 'default_role', 'users_can_register',
        'permalink_structure', 'rewrite_rules', 'cron', 'upload_path', 'uploads_use_yearmonth_folders', 'WPLANG',
        'f12_security_settings', 'f12_security_license_key',
    ];

    /**
     * Where the record of a finding lives, or null when this class does not handle it.
     *
     * @param string $table  The table name stored on the finding.
     * @param int    $record Primary key of the row.
     * @return array{kind: string, table: string, key: string, column: string, label: string, id: int}|null
     * @since  3.9.1
     */
    public static function locate(string $table, int $record): ?array
    {
        global $wpdb;

        if ($record <= 0) {
            return null;
        }

        $map = [
            $wpdb->options  => ['kind' => 'option', 'key' => 'option_id', 'column' => 'option_value', 'label' => 'option_name'],
            $wpdb->posts    => ['kind' => 'post', 'key' => 'ID', 'column' => 'post_content', 'label' => 'post_title'],
            $wpdb->comments => ['kind' => 'comment', 'key' => 'comment_ID', 'column' => 'comment_content', 'label' => 'comment_author'],
        ];

        if (!isset($map[$table])) {
            return null;
        }

        return ['table' => $table, 'id' => $record] + $map[$table];
    }

    /**
     * Whether a record can be edited and removed from the screen.
     *
     * @param array|null $location As returned by {@see self::locate()}.
     * @return array{edit: bool, remove: bool, remove_label: string}
     * @since  3.9.1
     */
    public static function abilities(?array $location): array
    {
        if (null === $location) {
            return ['edit' => false, 'remove' => false, 'remove_label' => ''];
        }

        $trash = 'option' !== $location['kind'];

        return [
            'edit'         => true,
            'remove'       => true,
            'remove_label' => $trash ? 'trash' : 'delete',
        ];
    }

    /**
     * The whole value, up to {@see self::MAX_BYTES}, and where the scan's rules match inside it.
     *
     * @param array $location As returned by {@see self::locate()}.
     * @return array{label: string, value: string, bytes: int, truncated: bool, serialized: bool, marks: array<int, array{0: int, 1: int}>}|null Null when the row is gone.
     * @since  3.9.1
     */
    public static function read(array $location): ?array
    {
        global $wpdb;

        // Table and column names come from locate(), a fixed map; only the id is a value.
        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- identifiers from a fixed map, the id is prepared.
        $row = $wpdb->get_row(
            $wpdb->prepare(
                "SELECT SUBSTRING({$location['column']}, 1, %d) AS value, LENGTH({$location['column']}) AS bytes, CHAR_LENGTH({$location['column']}) AS chars, {$location['label']} AS label FROM {$location['table']} WHERE {$location['key']} = %d",
                self::MAX_BYTES,
                $location['id']
            ),
            ARRAY_A
        );

        if (!$row) {
            return null;
        }

        $value = (string) $row['value'];
        $bytes = (int) $row['bytes'];

        // A cut in the middle of a multi-byte character would make the JSON unreadable.
        if (function_exists('mb_convert_encoding')) {
            $value = (string) mb_convert_encoding($value, 'UTF-8', 'UTF-8');
        }

        return [
            'label'      => (string) $row['label'],
            'value'      => $value,
            'bytes'      => $bytes,
            'truncated'  => (int) $row['chars'] > self::MAX_BYTES,
            'serialized' => is_serialized($value),
            'marks'      => self::marks($location['kind'], $value),
        ];
    }

    /**
     * Where the scan's own rules match, so the screen can point at the passage.
     *
     * Character offsets rather than bytes, because the screen counts characters.
     *
     * @param string $kind  option, post or comment.
     * @param string $value The value shown.
     * @return array<int, array{0: int, 1: int}> Start and length of each match.
     * @since  3.9.1
     */
    private static function marks(string $kind, string $value): array
    {
        $patterns = 'option' === $kind
            ? Extension_Scanner_Database::option_patterns()
            : Extension_Scanner_Database::stored_content_patterns();

        $marks = [];

        foreach ($patterns as $pattern) {
            if (empty($pattern['pattern'])) {
                continue;
            }

            $hit = [];

            if (!preg_match($pattern['pattern'], $value, $hit, PREG_OFFSET_CAPTURE)) {
                continue;
            }

            $before = substr($value, 0, (int) $hit[0][1]);
            $start  = function_exists('mb_strlen') ? mb_strlen($before, 'UTF-8') : strlen($before);
            $length = function_exists('mb_strlen') ? mb_strlen((string) $hit[0][0], 'UTF-8') : strlen((string) $hit[0][0]);

            $marks[] = [$start, $length];
        }

        usort($marks, static fn(array $a, array $b): int => $a[0] <=> $b[0]);

        return array_slice($marks, 0, 20);
    }

    /**
     * Replace the value.
     *
     * @param array  $location As returned by {@see self::locate()}.
     * @param string $value    The new value.
     * @return true|\WP_Error
     * @since  3.9.1
     */
    public static function update(array $location, string $value)
    {
        global $wpdb;

        $current = self::raw($location);

        if (null === $current) {
            return new \WP_Error('f12_record_gone', __('This record no longer exists.', 'forge12-security'), ['status' => 404]);
        }

        if ((function_exists('mb_strlen') ? mb_strlen($current, 'UTF-8') : strlen($current)) > self::MAX_BYTES) {
            return new \WP_Error('f12_record_too_long', __('This value is too long to be edited here. It was only shown in part, and saving would cut it.', 'forge12-security'), ['status' => 400]);
        }

        // A serialized value is a structure, and its string lengths are part of it.
        // An edit that no longer unserializes makes WordPress read the option as
        // false, which has taken sites down.
        if (is_serialized($current) && false === @unserialize($value, ['allowed_classes' => false]) && 'b:0;' !== $value) {
            return new \WP_Error('f12_record_not_serialized', __('This value is serialized data, and what you entered is not valid serialized data any more. Saving it would break whatever reads it. Remove the record instead, or keep the lengths in the data correct.', 'forge12-security'), ['status' => 400]);
        }

        self::keep($location, $current, 'edited');

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the table and column are the fixed ones from locate().
        $done = $wpdb->update($location['table'], [$location['column'] => $value], [$location['key'] => $location['id']], ['%s'], ['%d']);

        if (false === $done) {
            return new \WP_Error('f12_record_not_saved', __('The record could not be saved.', 'forge12-security'), ['status' => 500]);
        }

        self::flush($location);

        // The findings about this record go only if the new value no longer
        // matches anything. An edit that leaves the passage in place has not
        // cleaned it, and the screen must not say so; the next scan decides.
        if ([] === self::marks($location['kind'], $value)) {
            self::forget_findings($location);
        }

        do_action(
            'forge12_security/log',
            'db_record_edited',
            sprintf(
                /* translators: 1: kind of record, 2: its name */
                __('A stored %1$s was edited from the scan results: %2$s. The previous value was kept.', 'forge12-security'),
                self::kind_label($location['kind']),
                self::label_of($location)
            ),
            'warning',
            ['table' => $location['table'], 'record' => $location['id']]
        );

        return true;
    }

    /**
     * Remove the record: an option is deleted, a post or comment goes to the trash.
     *
     * @param array $location As returned by {@see self::locate()}.
     * @return true|\WP_Error
     * @since  3.9.1
     */
    public static function remove(array $location)
    {
        global $wpdb;

        $label = self::label_of($location);

        if ('option' === $location['kind']) {
            if (in_array($label, self::PROTECTED_OPTIONS, true)) {
                return new \WP_Error('f12_record_protected', __('WordPress needs this option to load. It cannot be removed from here; edit it instead.', 'forge12-security'), ['status' => 403]);
            }

            $current = self::raw($location);

            if (null === $current) {
                return new \WP_Error('f12_record_gone', __('This record no longer exists.', 'forge12-security'), ['status' => 404]);
            }

            self::keep($location, $current, 'deleted');

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the table is the fixed options table; the row is addressed by its id.
            $done = $wpdb->delete($location['table'], [$location['key'] => $location['id']], ['%d']);

            if (!$done) {
                return new \WP_Error('f12_record_not_removed', __('The record could not be removed.', 'forge12-security'), ['status' => 500]);
            }
        } elseif ('post' === $location['kind']) {
            if (!wp_trash_post($location['id'])) {
                return new \WP_Error('f12_record_not_removed', __('The post could not be moved to the trash.', 'forge12-security'), ['status' => 500]);
            }
        } else {
            if (!wp_trash_comment($location['id'])) {
                return new \WP_Error('f12_record_not_removed', __('The comment could not be moved to the trash.', 'forge12-security'), ['status' => 500]);
            }
        }

        self::flush($location, $label);
        self::forget_findings($location);

        do_action(
            'forge12_security/log',
            'db_record_removed',
            sprintf(
                /* translators: 1: kind of record, 2: its name */
                __('A stored %1$s was removed from the scan results: %2$s.', 'forge12-security'),
                self::kind_label($location['kind']),
                $label
            ),
            'warning',
            ['table' => $location['table'], 'record' => $location['id']]
        );

        return true;
    }

    /**
     * The values that were kept before an edit or a removal, newest first.
     *
     * @return array<int, array{at: int, kind: string, record: int, label: string, action: string, value: string}>
     * @since  3.9.1
     */
    public static function kept(): array
    {
        $stored = get_option(self::BACKUP_OPTION, []);

        return is_array($stored) ? self::fresh($stored) : [];
    }

    /**
     * The copies that are still within their keeping period.
     *
     * @param array $kept As stored.
     * @return array The same list without the expired copies.
     */
    private static function fresh(array $kept): array
    {
        $cutoff = time() - self::KEEP_SECONDS;

        return array_values(array_filter(
            $kept,
            static fn($copy): bool => is_array($copy) && (int) ($copy['at'] ?? 0) > $cutoff
        ));
    }

    /**
     * Remove expired copies from the database, not only from the screen.
     *
     * Runs with the daily log cleanup. When nothing is left the option goes.
     *
     * @return void
     * @since  3.11.5
     */
    public static function prune(): void
    {
        $stored = get_option(self::BACKUP_OPTION, null);

        if (!is_array($stored)) {
            return;
        }

        $fresh = self::fresh($stored);

        if ([] === $fresh) {
            delete_option(self::BACKUP_OPTION);
            return;
        }

        if (count($fresh) !== count($stored)) {
            update_option(self::BACKUP_OPTION, $fresh, false);
        }
    }

    private static function raw(array $location): ?string
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- identifiers from a fixed map, the id is prepared.
        $value = $wpdb->get_var($wpdb->prepare("SELECT {$location['column']} FROM {$location['table']} WHERE {$location['key']} = %d", $location['id']));

        return null === $value ? null : (string) $value;
    }

    private static function label_of(array $location): string
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- identifiers from a fixed map, the id is prepared.
        $label = $wpdb->get_var($wpdb->prepare("SELECT {$location['label']} FROM {$location['table']} WHERE {$location['key']} = %d", $location['id']));

        return (string) $label;
    }

    private static function kind_label(string $kind): string
    {
        switch ($kind) {
            case 'post':
                return __('post', 'forge12-security');
            case 'comment':
                return __('comment', 'forge12-security');
            default:
                return __('option', 'forge12-security');
        }
    }

    /**
     * Keep the value that is about to be replaced.
     *
     * @param array  $location As returned by {@see self::locate()}.
     * @param string $value    The value as it is now.
     * @param string $action   edited or deleted.
     * @return void
     * @since  3.9.1
     */
    private static function keep(array $location, string $value, string $action): void
    {
        $kept = self::kept();

        array_unshift($kept, [
            'at'     => time(),
            'kind'   => $location['kind'],
            'record' => $location['id'],
            'label'  => self::label_of($location),
            'action' => $action,
            'value'  => substr($value, 0, self::KEEP_BYTES),
        ]);

        update_option(self::BACKUP_OPTION, array_slice($kept, 0, self::KEEP), false);
    }

    /**
     * Drop the cached copies WordPress holds, or the old value is served until the cache expires.
     *
     * @param array       $location As returned by {@see self::locate()}.
     * @param string|null $name     The option name, when the row is already gone.
     * @return void
     * @since  3.9.1
     */
    private static function flush(array $location, ?string $name = null): void
    {
        if ('option' === $location['kind']) {
            $name = $name ?? self::label_of($location);

            wp_cache_delete($name, 'options');
            wp_cache_delete('alloptions', 'options');
            wp_cache_delete('notoptions', 'options');
        } elseif ('post' === $location['kind']) {
            clean_post_cache($location['id']);
        } else {
            clean_comment_cache($location['id']);
        }
    }

    /**
     * The findings about a record are about a value that is no longer there.
     *
     * @param array $location As returned by {@see self::locate()}.
     * @return void
     * @since  3.9.1
     */
    private static function forget_findings(array $location): void
    {
        global $wpdb;

        $table = (new Model_DatabaseFinding(\Forge12\Security\Forge12_Security::getInstance()))->get_table_name();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own table.
        $wpdb->delete($table, ['table_name' => $location['table'], 'record_id' => $location['id']], ['%s', '%d']);
    }
}

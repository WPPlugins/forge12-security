<?php
/**
 * Where this plugin keeps data about one person, for export and erasure.
 *
 * Shared by the exporter and the eraser so both look in the same places:
 * the security log (by user ID and by login name or address in the text,
 * because a failed login is logged with user ID 0), Live Traffic (by user ID) and the
 * challenge help requests (by e-mail address).
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\Challenge_Requests;

class GDPR_PersonalData
{
    /**
     * Names shorter than this are not searched for in log text: "al" would
     * match half the log.
     */
    private const MIN_NAME_LENGTH = 3;

    /**
     * The identifiers of a person that may appear in log text.
     *
     * Only what belongs to the account and to nobody else: the address and
     * the login name, both unique on the site. The display name is chosen by
     * the user and can be any word ("attempt", "admin"), so it would pull
     * other people's log lines into an export and let an erasure rewrite them.
     *
     * @param string        $email The address the request was made for.
     * @param \WP_User|null $user  The account, when there is one.
     * @return string[]
     */
    public static function names(string $email, ?\WP_User $user): array
    {
        $names = [$email];

        if ($user) {
            $names[] = (string) $user->user_login;
            $names[] = (string) $user->user_email;
        }

        $names = array_filter(array_map('trim', $names), static function (string $name): bool {
            return strlen($name) >= self::MIN_NAME_LENGTH;
        });

        $unique = [];
        foreach ($names as $name) {
            $unique[strtolower($name)] = $name;
        }

        return array_values($unique);
    }

    /**
     * Whether a security log row really belongs to this person.
     *
     * log_where() is only a pre-selection: LIKE also finds a name inside a
     * longer one. A row belongs to the person when it carries the user ID, or
     * when a name stands in it as a whole word — in the description, or in a
     * value of the details.
     *
     * @param array    $row     With user_id, description, details (each optional).
     * @param int      $user_id The account ID, 0 when there is none.
     * @param string[] $names   From names().
     * @return bool
     */
    public static function row_matches(array $row, int $user_id, array $names): bool
    {
        if ($user_id > 0 && isset($row['user_id']) && (int) $row['user_id'] === $user_id) {
            return true;
        }

        if (empty($names)) {
            return false;
        }

        $pattern = self::name_pattern($names);

        if (preg_match($pattern, (string) ($row['description'] ?? ''))) {
            return true;
        }

        $details = (string) ($row['details'] ?? '');
        $decoded = json_decode($details, true);

        if (!is_array($decoded)) {
            return (bool) preg_match($pattern, $details);
        }

        $found = false;
        array_walk_recursive($decoded, static function ($value) use ($pattern, &$found): void {
            if (is_string($value) && preg_match($pattern, $value)) {
                $found = true;
            }
        });

        return $found;
    }

    /**
     * Replace the person's names in a log text.
     *
     * @param string   $text        The description.
     * @param string[] $names       From names().
     * @param string   $placeholder What stands there afterwards.
     * @return string
     */
    public static function scrub_text(string $text, array $names, string $placeholder): string
    {
        if (empty($names) || '' === $text) {
            return $text;
        }

        $result = preg_replace(self::name_pattern($names), $placeholder, $text);

        return is_string($result) ? $result : $text;
    }

    /**
     * Replace the person's names and user ID in the details of a log row.
     *
     * The JSON is decoded, the values are changed and it is encoded again;
     * keys and every other value stay as they were. Details that are not JSON
     * are treated as text.
     *
     * @param string   $details     The stored details.
     * @param int      $user_id     The account ID, 0 when there is none.
     * @param string[] $names       From names().
     * @param string   $placeholder What stands there afterwards.
     * @return string
     */
    public static function scrub_details(string $details, int $user_id, array $names, string $placeholder): string
    {
        if ('' === $details) {
            return $details;
        }

        $decoded = json_decode($details, true);

        if (!is_array($decoded)) {
            return self::scrub_text($details, $names, $placeholder);
        }

        $encoded = wp_json_encode(self::scrub_value($decoded, $user_id, $names, $placeholder));

        return is_string($encoded) ? $encoded : $details;
    }

    /**
     * Walk the decoded details and replace values, never keys.
     *
     * @param array    $data        Decoded details.
     * @param int      $user_id     The account ID.
     * @param string[] $names       From names().
     * @param string   $placeholder Replacement.
     * @return array
     */
    private static function scrub_value(array $data, int $user_id, array $names, string $placeholder): array
    {
        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = self::scrub_value($value, $user_id, $names, $placeholder);
            } elseif ('user_id' === $key && $user_id > 0 && is_numeric($value) && (int) $value === $user_id) {
                $data[$key] = 0;
            } elseif (is_string($value)) {
                $data[$key] = self::scrub_text($value, $names, $placeholder);
            }
        }

        return $data;
    }

    /**
     * A pattern that finds any of the names as a whole word, case-insensitive.
     *
     * Login names may contain letters, digits, "_", "-", "." and "@"; a name
     * directly next to one of these is a different name. A full stop that
     * ends a sentence does not count.
     *
     * @param string[] $names From names(), not empty.
     * @return string
     */
    private static function name_pattern(array $names): string
    {
        usort($names, static function (string $a, string $b): int {
            return strlen($b) <=> strlen($a);
        });

        $quoted = array_map(static function (string $name): string {
            return preg_quote($name, '/');
        }, $names);

        return '/(?<![\p{L}\p{N}_@.\-])(?:' . implode('|', $quoted) . ')(?![\p{L}\p{N}_@\-]|\.[\p{L}\p{N}])/iu';
    }

    /**
     * WHERE clause and values for the security log rows of one person.
     *
     * A pre-selection; every row has to pass row_matches() as well.
     *
     * @param int      $user_id The account ID, 0 when there is none.
     * @param string[] $names   From names().
     * @return array{0:string,1:array}
     */
    public static function log_where(int $user_id, array $names): array
    {
        global $wpdb;

        $parts  = [];
        $values = [];

        if ($user_id > 0) {
            $parts[]  = 'user_id = %d';
            $values[] = $user_id;
        }

        foreach ($names as $name) {
            $like     = '%' . $wpdb->esc_like($name) . '%';
            $parts[]  = 'description LIKE %s';
            $values[] = $like;
            $parts[]  = 'details LIKE %s';
            $values[] = $like;

            // The details are JSON, where "/" and non-ASCII characters are
            // stored escaped.
            $encoded = substr((string) wp_json_encode($name), 1, -1);
            if ('' !== $encoded && $encoded !== $name) {
                $parts[]  = 'details LIKE %s';
                $values[] = '%' . $wpdb->esc_like($encoded) . '%';
            }
        }

        if (empty($parts)) {
            return ['1 = 0', []];
        }

        return ['(' . implode(' OR ', $parts) . ')', $values];
    }

    /**
     * Whether the Live Traffic table exists on this site.
     *
     * @return bool
     */
    public static function has_live_traffic(): bool
    {
        global $wpdb;

        $table = $wpdb->prefix . 'f12sec_live_traffic';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- existence check of the plugin's own table.
        return $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) === $table;
    }

    /**
     * The challenge help requests sent with this address.
     *
     * @param string $email The address.
     * @return array<int,array>
     */
    public static function help_requests(string $email): array
    {
        $stored = get_option(Challenge_Requests::OPTION, []);

        if (!is_array($stored) || '' === $email) {
            return [];
        }

        return array_values(array_filter($stored, static function ($request) use ($email): bool {
            return is_array($request) && isset($request['email']) && 0 === strcasecmp((string) $request['email'], $email);
        }));
    }

    /**
     * Remove the help requests sent with this address.
     *
     * @param string $email The address.
     * @return int How many were removed.
     */
    public static function remove_help_requests(string $email): int
    {
        $stored = get_option(Challenge_Requests::OPTION, []);

        if (!is_array($stored) || '' === $email) {
            return 0;
        }

        $kept = array_values(array_filter($stored, static function ($request) use ($email): bool {
            return !(is_array($request) && isset($request['email']) && 0 === strcasecmp((string) $request['email'], $email));
        }));

        $removed = count($stored) - count($kept);

        if ($removed > 0) {
            update_option(Challenge_Requests::OPTION, $kept, false);
        }

        return $removed;
    }
}

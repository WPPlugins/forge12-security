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
 * Represents a two-factor authentication record for a WordPress user.
 *
 * @package Forge12Security
 * @since   3.0.0
 */
class Model_TwoFactorUser extends BaseModel
{
    protected int $user_id = 0;
    protected string $secret_encrypted = '';
    protected int $is_enabled = 0;
    protected string $recovery_codes = '';
    protected string $created_at = '';
    protected ?string $last_used = null;

    /**
     * The TOTP time slice this user last signed in with.
     *
     * Deliberately not written by update() or insert(): consume_timeslice() is
     * the only writer, and it writes conditionally. A save() from an object
     * loaded a moment earlier would otherwise put the old value back and hand
     * the replay window straight back to whoever is watching.
     *
     * @var int
     * @since 3.5.4
     */
    protected int $last_timeslice = 0;

    /**
     * Get the database table name for two-factor authentication records.
     *
     * @return string Fully prefixed table name.
     * @since  3.0.0
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_two_factor';
    }

    /**
     * Update an existing two-factor authentication record in the database.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  3.0.0
     */
    protected function update(): mixed
    {
        $data = [
            'user_id'          => $this->user_id,
            'secret_encrypted' => $this->secret_encrypted,
            'is_enabled'       => $this->is_enabled,
            'recovery_codes'   => $this->recovery_codes,
        ];
        $format = ['%d', '%s', '%d', '%s'];

        if (!empty($this->last_used)) {
            $data['last_used'] = $this->last_used;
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
     * Insert a new two-factor authentication record into the database.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  3.0.0
     */
    protected function insert(): mixed
    {
        $data = [
            'user_id'          => $this->user_id,
            'secret_encrypted' => $this->secret_encrypted,
            'is_enabled'       => $this->is_enabled,
            'recovery_codes'   => $this->recovery_codes,
            'created_at'       => current_time('mysql', true),
        ];
        $format = ['%d', '%s', '%d', '%s', '%s'];

        if (!empty($this->last_used)) {
            $data['last_used'] = $this->last_used;
            $format[] = '%s';
        }

        return $this->Database->insert($this->get_table_name(), $data, $format);
    }

    /**
     * Find a two-factor authentication record by WordPress user ID.
     *
     * @param int $user_id The WordPress user ID.
     * @return self|null The model instance or null if not found.
     * @since  3.0.0
     */
    public function get_by_user_id(int $user_id): ?self
    {
        $table = $this->get_table_name();

        $row = $this->Database->get_row(
            $this->Database->prepare(
                "SELECT * FROM $table WHERE user_id = %d LIMIT 1",
                $user_id
            ),
            ARRAY_A
        );

        if (!empty($row)) {
            return new static($this->Controller, $row);
        }

        return null;
    }

    /**
     * Enable two-factor authentication for a specific user.
     *
     * @param int $user_id The WordPress user ID.
     * @return bool True if the update was successful, false otherwise.
     * @since  3.0.0
     */
    public function enable(int $user_id): bool
    {
        $table = $this->get_table_name();

        $result = $this->Database->query(
            $this->Database->prepare(
                "UPDATE $table SET is_enabled = 1 WHERE user_id = %d",
                $user_id
            )
        );

        return $result !== false;
    }

    /**
     * Disable two-factor authentication for a specific user.
     *
     * @param int $user_id The WordPress user ID.
     * @return bool True if the update was successful, false otherwise.
     * @since  3.0.0
     */
    public function disable(int $user_id): bool
    {
        $table = $this->get_table_name();

        $result = $this->Database->query(
            $this->Database->prepare(
                "UPDATE $table SET is_enabled = 0 WHERE user_id = %d",
                $user_id
            )
        );

        return $result !== false;
    }

    /**
     * Verify and consume a recovery code for a specific user.
     *
     * Checks if the code exists in the user's JSON-encoded recovery codes array.
     * If found, removes the code and updates the database.
     *
     * @param int    $user_id The WordPress user ID.
     * @param string $code    The recovery code to verify.
     * @return bool True if the code was valid and consumed, false otherwise.
     * @since  3.0.0
     */
    public function verify_recovery_code(int $user_id, string $code): bool
    {
        $entry = $this->get_by_user_id($user_id);

        if (null === $entry) {
            return false;
        }

        $stored = (string) $entry->get_property_value('recovery_codes', '[]');
        $codes = json_decode($stored, true);

        if (!is_array($codes)) {
            return false;
        }

        // Recovery codes are stored hashed (wp_hash_password), so the plaintext
        // code can never match a stored value directly — verify each hash with
        // wp_check_password and consume the first that matches.
        $index = false;
        foreach ($codes as $i => $stored_hash) {
            if (is_string($stored_hash) && wp_check_password($code, $stored_hash)) {
                $index = $i;
                break;
            }
        }

        if ($index === false) {
            return false;
        }

        array_splice($codes, $index, 1);

        $table = $this->get_table_name();

        // Spent only if the list is still the one read above. Two requests
        // carrying the same code both find it in their copy; reading and then
        // writing unconditionally let both succeed (F12S-38). With the old
        // value in the WHERE clause the second write matches no row.
        $result = $this->Database->query(
            $this->Database->prepare(
                "UPDATE $table SET recovery_codes = %s, last_used = %s WHERE user_id = %d AND recovery_codes = %s",
                wp_json_encode(array_values($codes)),
                current_time('mysql', true),
                $user_id,
                $stored
            )
        );

        return is_numeric($result) && (int) $result > 0;
    }

    /**
     * Claim a TOTP time slice for this user, if nobody has claimed it yet.
     *
     * A TOTP is accepted across three slices — the current one and its two
     * neighbours — so a code stays usable for up to ninety seconds. Until
     * 3.5.4 nothing recorded *which* slice had been spent, so anyone who saw
     * a code once could spend it again inside that window: over a shoulder,
     * through a proxy, through a phishing relay that forwards the login.
     *
     * The check and the write are one statement on purpose. Reading the stored
     * slice and then updating it leaves a gap two simultaneous requests both
     * fit through, which is exactly the shape of a relay attack — the code is
     * replayed the instant it is captured, not a minute later.
     *
     * A slice equal to the stored one is refused as well: that is the replay.
     * Only a strictly newer slice is a new code.
     *
     * @param int $user_id   The WordPress user ID.
     * @param int $timeslice The slice the submitted code belongs to.
     * @return bool True if this request claimed the slice, false if it was spent.
     * @since  3.5.4
     */
    public function consume_timeslice(int $user_id, int $timeslice): bool
    {
        if ($timeslice <= 0) {
            return false;
        }

        $table = $this->get_table_name();

        $updated = $this->Database->query(
            $this->Database->prepare(
                "UPDATE $table SET last_timeslice = %d, last_used = %s WHERE user_id = %d AND last_timeslice < %d",
                $timeslice,
                current_time('mysql', true),
                $user_id,
                $timeslice
            )
        );

        return is_numeric($updated) && (int) $updated > 0;
    }

    /**
     * Forget the spent slice, because a new secret makes it meaningless.
     *
     * Enrolment issues a fresh secret, so no code from the old one can be
     * replayed against the new one. Leaving the old slice behind would refuse
     * the first codes of the new secret whenever the clock happened to be
     * behind it.
     *
     * @param int $user_id The WordPress user ID.
     * @return void
     * @since  3.5.4
     */
    public function reset_timeslice(int $user_id): void
    {
        $table = $this->get_table_name();

        $this->Database->query(
            $this->Database->prepare(
                "UPDATE $table SET last_timeslice = 0 WHERE user_id = %d",
                $user_id
            )
        );
    }

    /**
     * Get the SQL schema for creating the two-factor authentication table.
     *
     * @return string The CREATE TABLE SQL statement.
     * @since  3.0.0
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_two_factor';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            user_id bigint(20) unsigned NOT NULL DEFAULT 0,
            secret_encrypted text DEFAULT '',
            is_enabled tinyint(1) NOT NULL DEFAULT 0,
            recovery_codes longtext DEFAULT '',
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_used datetime DEFAULT NULL,
            last_timeslice bigint(20) unsigned NOT NULL DEFAULT 0,
            PRIMARY KEY (id),
            UNIQUE KEY idx_user_id (user_id)
        ) $charset_collate;";
    }
}

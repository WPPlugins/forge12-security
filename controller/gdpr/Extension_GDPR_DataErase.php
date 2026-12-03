<?php
/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;

/**
 * GDPR personal data erasure extension.
 *
 * Registers a WordPress privacy eraser. What it does with each kind of data:
 *
 * - Security log: kept, but pseudonymised — user ID set to 0, name and address
 *   taken out of the text. The log is how an attack is reconstructed, which is
 *   a legitimate interest under Art. 17(3) GDPR; who it was is not needed for
 *   that. Reported as retained, with the reason.
 * - 2FA configuration: kept. Erasing personal data does not delete the
 *   account, and removing its second factor would leave the account weaker
 *   without anybody noticing. It goes when the account is deleted.
 * - Live Traffic rows of the account and challenge help requests with the
 *   address: deleted.
 *
 * @since 1.0.0
 */
class Extension_GDPR_DataErase extends BaseControllerComponent
{
    /** Log rows handled per call. WordPress calls again until done. */
    private const BATCH = 500;

    /** What a removed name or address is replaced with in the log text. */
    private const PLACEHOLDER = '[removed]';

    /**
     * Register the privacy data eraser hook.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_filter('wp_privacy_personal_data_erasers', [$this, 'register_eraser']);
    }

    /**
     * Register the Forge12 Security data eraser with WordPress privacy tools.
     *
     * @param array $erasers Existing registered erasers.
     * @return array Modified erasers array with Forge12 Security eraser added.
     */
    public function register_eraser(array $erasers): array
    {
        $erasers['f12-security'] = [
            'eraser_friendly_name' => __('Forge12 Security Data', 'forge12-security'),
            'callback'             => [$this, 'erase_user_data'],
        ];

        return $erasers;
    }

    /**
     * Erase or pseudonymise the personal data of one email address.
     *
     * @param string $email_address The email address to erase data for.
     * @param int    $page          Page number for paginated erasure, from 1.
     * @return array{items_removed: bool, items_retained: bool, messages: array, done: bool} Erasure result.
     */
    public function erase_user_data(string $email_address, int $page = 1): array
    {
        global $wpdb;

        $page     = max(1, $page);
        $user     = get_user_by('email', $email_address) ?: null;
        $user_id  = $user ? (int) $user->ID : 0;
        $names    = GDPR_PersonalData::names($email_address, $user);
        $removed  = false;
        $retained = false;
        $messages = [];

        // Rows that stay matching after the rewrite (a name inside a longer
        // word, say) must not be picked up again on the next page, or the
        // eraser would never finish. The cursor remembers the last row.
        $cursor_key = 'f12sec_gdpr_erase_' . md5(strtolower($email_address));
        $cursor     = 1 === $page ? 0 : (int) get_transient($cursor_key);

        if (1 === $page) {
            if ($user_id > 0 && GDPR_PersonalData::has_live_traffic()) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own table.
                if ($wpdb->delete($wpdb->prefix . 'f12sec_live_traffic', ['user_id' => $user_id], ['%d'])) {
                    $removed = true;
                }
            }

            if (GDPR_PersonalData::remove_help_requests($email_address) > 0) {
                $removed = true;
            }

            if ($user_id > 0 && $this->has_two_factor($user_id)) {
                $retained   = true;
                $messages[] = __('The two-factor authentication of this account was kept: removing it would weaken the account without anyone noticing. It is deleted together with the account.', 'forge12-security');
            }
        }

        [$where, $values] = GDPR_PersonalData::log_where($user_id, $names);
        $values[] = $cursor;
        $values[] = self::BATCH;
        $table    = $wpdb->prefix . 'f12sec_security_log';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- $table is the plugin's own table; $where holds only placeholders, every value goes through prepare().
        $rows = (array) $wpdb->get_results($wpdb->prepare("SELECT id, user_id, description, details FROM {$table} WHERE {$where} AND id > %d ORDER BY id ASC LIMIT %d", ...$values), ARRAY_A);

        // The query is a pre-selection; a row it found only because a name
        // stands inside a longer one belongs to someone else and stays as is.
        $matched = 0;

        foreach ($rows as $row) {
            $cursor = max($cursor, (int) $row['id']);

            if (!GDPR_PersonalData::row_matches($row, $user_id, $names)) {
                continue;
            }

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own table.
            $wpdb->update(
                $table,
                [
                    'user_id'     => 0,
                    'description' => GDPR_PersonalData::scrub_text((string) $row['description'], $names, self::PLACEHOLDER),
                    'details'     => GDPR_PersonalData::scrub_details((string) $row['details'], $user_id, $names, self::PLACEHOLDER),
                ],
                ['id' => (int) $row['id']],
                ['%d', '%s', '%s'],
                ['%d']
            );
            $matched++;
        }

        if ($matched > 0) {
            $removed    = true;
            $retained   = true;
            $messages[] = sprintf(
                /* translators: %d: number of log entries */
                _n(
                    '%d security log entry was kept for the protection of the site (Art. 17(3) GDPR); the name, e-mail address and user ID were removed from it.',
                    '%d security log entries were kept for the protection of the site (Art. 17(3) GDPR); the name, e-mail address and user ID were removed from them.',
                    $matched,
                    'forge12-security'
                ),
                $matched
            );
        }

        $done = count($rows) < self::BATCH;

        if ($done) {
            delete_transient($cursor_key);
        } else {
            set_transient($cursor_key, $cursor, HOUR_IN_SECONDS);
        }

        return [
            'items_removed'  => $removed,
            'items_retained' => $retained,
            'messages'       => $messages,
            'done'           => $done,
        ];
    }

    /**
     * Whether the account has a 2FA configuration stored.
     *
     * @param int $user_id The account.
     * @return bool
     */
    private function has_two_factor(int $user_id): bool
    {
        global $wpdb;

        $table = $wpdb->prefix . 'f12sec_two_factor';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- the plugin's own table.
        return (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$table} WHERE user_id = %d", $user_id)) > 0;
    }
}

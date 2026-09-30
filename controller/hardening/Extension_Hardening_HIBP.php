<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;

/**
 * Have I Been Pwned (HIBP) password check extension.
 *
 * Uses the HIBP Pwned Passwords API (k-anonymity model) to check whether
 * passwords have been found in known data breaches. Integrates with
 * registration, password reset, and profile update flows.
 *
 * @since 3.0.0
 */
class Extension_Hardening_HIBP extends BaseControllerComponent
{
    /**
     * Register password validation hooks if the HIBP check setting is enabled.
     *
     * @return void
     * @since  3.0.0
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['hardening_hibp_check'])) {
            return;
        }

        if (!$app->is_module_enabled('hardening')) {
            return;
        }

        add_filter('registration_errors', [$this, 'check_registration'], 10, 3);
        add_action('validate_password_reset', [$this, 'check_password_reset'], 10, 2);
        add_action('user_profile_update_errors', [$this, 'check_profile_update'], 10, 3);
    }

    /**
     * Check whether a password appears in known data breaches via the HIBP API.
     *
     * Uses the k-anonymity model: only the first 5 characters of the SHA-1 hash
     * are sent to the API. Responses are cached in transients for 24 hours.
     *
     * @param string $password The password to check.
     * @return int|false The breach count if found, 0 if clean, or false on error.
     * @since  3.0.0
     */
    public function is_password_pwned(string $password)
    {
        $hash = strtoupper(sha1($password));
        $prefix = substr($hash, 0, 5);
        $suffix = substr($hash, 5);

        // Check transient cache
        $cache_key = 'f12sec_hibp_' . $prefix;
        $cached_response = get_transient($cache_key);

        if ($cached_response === false) {
            $response = wp_remote_get(
                'https://api.pwnedpasswords.com/range/' . $prefix,
                [
                    'timeout' => 5,
                    'headers' => [
                        'Add-Padding' => 'true',
                    ],
                ]
            );

            if (is_wp_error($response)) {
                // Fail-open: do not block the user on API errors
                return false;
            }

            $status_code = wp_remote_retrieve_response_code($response);
            if ($status_code !== 200) {
                return false;
            }

            $cached_response = wp_remote_retrieve_body($response);

            // Cache for 24 hours
            set_transient($cache_key, $cached_response, DAY_IN_SECONDS);
        }

        // Parse response lines
        $lines = explode("\n", $cached_response);

        foreach ($lines as $line) {
            $line = trim($line);
            if (empty($line)) {
                continue;
            }

            $parts = explode(':', $line, 2);
            if (count($parts) !== 2) {
                continue;
            }

            $response_suffix = trim($parts[0]);
            $count = (int)trim($parts[1]);

            if (hash_equals($suffix, $response_suffix)) {
                return $count;
            }
        }

        return 0;
    }

    /**
     * Check password during user registration.
     *
     * @param \WP_Error $errors           The registration error object.
     * @param string    $sanitized_login   The sanitized username.
     * @param string    $user_email        The user email address.
     * @return \WP_Error The error object, potentially with a breach error added.
     * @since  3.0.0
     */
    public function check_registration(\WP_Error $errors, string $sanitized_login, string $user_email): \WP_Error
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by WordPress core
        if (empty($_POST['user_pass']) || !is_string($_POST['user_pass'])) {
            return $errors;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a password is used exactly as typed; WordPress core does not sanitise it either, and any change would test a different password.
        $password = wp_unslash($_POST['user_pass']);
        $this->add_breach_error($password, $errors);

        return $errors;
    }

    /**
     * Check password during password reset.
     *
     * @param \WP_Error $errors The password reset error object.
     * @param \WP_User  $user   The user resetting their password.
     * @return void
     * @since  3.0.0
     */
    public function check_password_reset(\WP_Error $errors, \WP_User $user): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by WordPress core
        if (empty($_POST['pass1']) || !is_string($_POST['pass1'])) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a password is used exactly as typed; WordPress core does not sanitise it either, and any change would test a different password.
        $password = wp_unslash($_POST['pass1']);
        $this->add_breach_error($password, $errors);
    }

    /**
     * Check password during profile update.
     *
     * @param \WP_Error $errors The profile update error object.
     * @param bool      $update Whether this is an update.
     * @param \stdClass $user   The user object being updated.
     * @return void
     * @since  3.0.0
     */
    public function check_profile_update(\WP_Error &$errors, bool $update, \stdClass &$user): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by WordPress core
        if (empty($_POST['pass1']) || !is_string($_POST['pass1'])) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a password is used exactly as typed; WordPress core does not sanitise it either, and any change would test a different password.
        $password = wp_unslash($_POST['pass1']);
        $this->add_breach_error($password, $errors);
    }

    /**
     * Check a password against HIBP and add an error if breached.
     *
     * @param string    $password The password to check.
     * @param \WP_Error $errors   The error object to add errors to.
     * @return void
     * @since  3.0.0
     */
    private function add_breach_error(string $password, \WP_Error $errors): void
    {
        $breach_count = $this->is_password_pwned($password);

        if ($breach_count !== false && $breach_count > 0) {
            $errors->add(
                'breached_password',
                sprintf(
                    /* translators: %s: number of times the password appeared in breaches */
                    __('This password has been found in %s data breach(es) and cannot be used. Please choose a different password.', 'forge12-security'),
                    number_format_i18n($breach_count)
                )
            );
        }
    }
}

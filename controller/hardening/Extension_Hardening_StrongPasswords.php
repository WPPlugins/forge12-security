<?php
/**
 * @package Forge12Security
 * @since   1.0.1
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;

/**
 * Strong password enforcement extension.
 *
 * Validates passwords against configurable rules (minimum length, uppercase,
 * numbers, special characters) on profile update, password reset, and registration.
 *
 * @since 1.0.1
 */
class Extension_Hardening_StrongPasswords extends BaseControllerComponent
{
    /**
     * Register WordPress hooks for password validation.
     *
     * @return void
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['hardening_strong_passwords']) || !$app->is_module_enabled('hardening')) {
            return;
        }

        add_action('user_profile_update_errors', [$this, 'validate_profile_password'], 10, 3);
        add_action('validate_password_reset', [$this, 'validate_reset_password'], 10, 2);
        add_filter('registration_errors', [$this, 'validate_registration_password'], 10, 3);
    }

    /**
     * Validate password on profile update.
     *
     * @param \WP_Error $errors The error object.
     * @param bool      $update Whether this is an update.
     * @param \stdClass $user   The user object being updated.
     * @return void
     */
    public function validate_profile_password(\WP_Error &$errors, bool $update, \stdClass &$user): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by WordPress core
        if (empty($_POST['pass1']) || !is_string($_POST['pass1'])) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a password is used exactly as typed; WordPress core does not sanitise it either, and any change would test a different password.
        $password = wp_unslash($_POST['pass1']);
        $this->check_password_strength($password, $errors);
    }

    /**
     * Validate password on password reset.
     *
     * @param \WP_Error $errors The error object.
     * @param \WP_User  $user   The user resetting their password.
     * @return void
     */
    public function validate_reset_password(\WP_Error $errors, \WP_User $user): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by WordPress core
        if (empty($_POST['pass1']) || !is_string($_POST['pass1'])) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a password is used exactly as typed; WordPress core does not sanitise it either, and any change would test a different password.
        $password = wp_unslash($_POST['pass1']);
        $this->check_password_strength($password, $errors);
    }

    /**
     * Validate password on registration.
     *
     * @param \WP_Error $errors               The error object.
     * @param string    $sanitized_user_login  The sanitized username.
     * @param string    $user_email            The user email.
     * @return \WP_Error The error object with any password errors added.
     */
    public function validate_registration_password(\WP_Error $errors, string $sanitized_user_login, string $user_email): \WP_Error
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Nonce verified by WordPress core
        if (empty($_POST['pass1']) || !is_string($_POST['pass1'])) {
            return $errors;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a password is used exactly as typed; WordPress core does not sanitise it either, and any change would test a different password.
        $password = wp_unslash($_POST['pass1']);
        $this->check_password_strength($password, $errors);

        return $errors;
    }

    /**
     * Check password against configured strength requirements.
     *
     * @param string    $password The password to validate.
     * @param \WP_Error $errors   The error object to add errors to.
     * @return void
     */
    private function check_password_strength(string $password, \WP_Error $errors): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        $min_length = max(1, (int)($settings['hardening_password_min_length'] ?? 12));

        if (mb_strlen($password) < $min_length) {
            $errors->add(
                'f12sec_password_length',
                /* translators: %d: minimum password length */
                sprintf(_n('Password must be at least %d character long.', 'Password must be at least %d characters long.', (int) $min_length, 'forge12-security'), $min_length)
            );
        }

        if (!empty($settings['hardening_password_require_uppercase']) && !preg_match('/[A-Z]/', $password)) {
            $errors->add(
                'f12sec_password_uppercase',
                __('Password must contain at least one uppercase letter.', 'forge12-security')
            );
        }

        if (!empty($settings['hardening_password_require_numbers']) && !preg_match('/[0-9]/', $password)) {
            $errors->add(
                'f12sec_password_numbers',
                __('Password must contain at least one number.', 'forge12-security')
            );
        }

        if (!empty($settings['hardening_password_require_special']) && !preg_match('/[^a-zA-Z0-9]/', $password)) {
            $errors->add(
                'f12sec_password_special',
                __('Password must contain at least one special character.', 'forge12-security')
            );
        }
    }
}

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
use Forge12\Security\Forge12_Security;

/**
 * Login honeypot extension that detects and blocks automated bot login attempts.
 *
 * Renders a hidden form field that legitimate users will not fill in.
 * If the field contains a value, the login attempt is flagged as a bot.
 *
 * @since 1.0.0
 */
class Extension_Auth_Honeypot extends BaseControllerComponent
{
    /** @var int Field name rotation interval in seconds (6 hours). */
    const ROTATION_INTERVAL = 21600; // 6 hours

    /**
     * Register WordPress hooks for the login honeypot.
     *
     * @return void
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['hardening_login_honeypot'])) {
            return;
        }

        add_action('login_form', [$this, 'render_honeypot_field']);
        add_filter('authenticate', [$this, 'check_honeypot'], 25, 3);
    }

    /**
     * Render the hidden honeypot input field on the login form.
     *
     * @return void
     */
    public function render_honeypot_field(): void
    {
        $field_name = $this->get_field_name();
        echo '<div style="display:none !important;position:absolute;left:-9999px;" aria-hidden="true">';
        echo '<input type="text" name="' . esc_attr($field_name) . '" value="" tabindex="-1" autocomplete="off" />';
        echo '</div>';
    }

    /**
     * Check whether the honeypot field was filled in during authentication.
     *
     * @param \WP_User|\WP_Error|null $user     The user object, error, or null.
     * @param string                  $username The submitted username.
     * @param string                  $password The submitted password.
     * @return \WP_User|\WP_Error|null The original user or a WP_Error if honeypot triggered.
     */
    public function check_honeypot($user, string $username, string $password)
    {
        if (empty($username)) {
            return $user;
        }

        $field_name = $this->get_field_name();

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if (isset($_POST[$field_name]) && sanitize_text_field(wp_unslash($_POST[$field_name])) !== '') {
            // A name that is no account may be a password typed into the
            // wrong field: the attempt is recorded, the name is not.
            if (Extension_Auth_LoginProtection::is_account_name($username)) {
                /* translators: %s: username */
                do_action('forge12_security/log', 'bot_blocked', sprintf(__('Login honeypot triggered for user: %s', 'forge12-security'), $username), 'warning');
            } else {
                do_action('forge12_security/log', 'bot_blocked', __('Login honeypot triggered for an unknown username', 'forge12-security'), 'warning');
            }

            return new \WP_Error(
                'f12sec_honeypot',
                __('Something went wrong. Please try again.', 'forge12-security')
            );
        }

        return $user;
    }

    private function get_field_name(): string
    {
        $field_name = get_transient('f12sec_login_honeypot_field');

        if (empty($field_name)) {
            $field_name = 'f12_hp_' . wp_generate_password(8, false);
            set_transient('f12sec_login_honeypot_field', $field_name, self::ROTATION_INTERVAL);
        }

        return $field_name;
    }
}

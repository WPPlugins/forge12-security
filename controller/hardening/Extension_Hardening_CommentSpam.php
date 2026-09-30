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
 * Comment spam honeypot extension that detects and blocks automated spam comments.
 *
 * Renders a hidden form field in the comment form. If the field contains a value,
 * the comment submission is blocked as spam.
 *
 * @since 1.0.0
 */
class Extension_Hardening_CommentSpam extends BaseControllerComponent
{
    /** @var int Field name rotation interval in seconds (6 hours). */
    const ROTATION_INTERVAL = 21600; // 6 hours

    /**
     * Register comment form honeypot hooks.
     *
     * @return void
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['hardening_comment_honeypot']) || !$app->is_module_enabled('hardening')) {
            return;
        }

        add_action('comment_form', [$this, 'render_honeypot_field']);
        add_filter('preprocess_comment', [$this, 'check_honeypot']);
    }

    /**
     * Render the hidden honeypot input field in the comment form.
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
     * Check whether the honeypot field was filled in during comment submission.
     *
     * @param array $commentdata The comment data array.
     * @return array The unmodified comment data if valid. Terminates via wp_die if honeypot triggered.
     */
    public function check_honeypot(array $commentdata): array
    {
        $field_name = $this->get_field_name();

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if (isset($_POST[$field_name]) && (is_array($_POST[$field_name]) || '' !== sanitize_text_field(wp_unslash($_POST[$field_name])))) {
            do_action('forge12_security/log', 'comment_spam_blocked', 'Comment spam honeypot triggered', 'warning');

            wp_die(
                esc_html__('Your comment could not be submitted. Please try again.', 'forge12-security'),
                esc_html__('Comment Blocked', 'forge12-security'),
                ['response' => 403, 'back_link' => true]
            );
        }

        return $commentdata;
    }

    private function get_field_name(): string
    {
        $field_name = get_transient('f12sec_comment_honeypot_field');

        if (empty($field_name)) {
            $field_name = 'f12_chp_' . wp_generate_password(8, false);
            set_transient('f12sec_comment_honeypot_field', $field_name, self::ROTATION_INTERVAL);
        }

        return $field_name;
    }
}

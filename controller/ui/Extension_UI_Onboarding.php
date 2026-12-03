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

/**
 * Onboarding extension that displays an admin notice guiding new users
 * to the plugin settings page for initial configuration.
 *
 * The notice is shown until the f12_security_onboarding_complete option
 * is set to true (e.g. after the user saves settings for the first time).
 *
 * @since 3.0.0
 */
class Extension_UI_Onboarding extends BaseControllerComponent
{
    /**
     * Register the admin notice hook if onboarding is not yet complete.
     *
     * @return void
     * @since 3.0.0
     */
    public function on_init(): void
    {
        if (get_option('f12_security_onboarding_complete', false)) {
            return;
        }

        add_action('admin_enqueue_scripts', [$this, 'enqueue_dismiss_script']);
        add_action('admin_notices', [$this, 'show_wizard_notice']);
        add_action('wp_ajax_f12_security_dismiss_onboarding', [$this, 'dismiss_onboarding']);
    }

    /**
     * Whether the notice is going to be drawn on this request.
     *
     * @return bool True when the notice belongs on this screen.
     * @since  3.5.0
     */
    private function should_show(): bool
    {
        if (!current_user_can('manage_options')) {
            return false;
        }

        // Dashboard and plugin list only, like the alert prompt: guideline 11
        // asks notices not to follow the administrator through every screen.
        // The plugin's own pages have the settings in front of them already.
        $screen = function_exists('get_current_screen') ? get_current_screen() : null;

        return $screen && in_array($screen->id, ['dashboard', 'plugins'], true);
    }

    /**
     * Attach the dismiss handler to a script WordPress already loads.
     *
     * Printed inline after the notice until 3.4.9, which put a `<script>` tag
     * in the admin outside the enqueue system. Registered on
     * `admin_enqueue_scripts` rather than from the notice itself, because by
     * the time `admin_notices` runs, `common` has already been printed and an
     * inline addition to it would go nowhere.
     *
     * @return void
     * @since  3.5.0
     */
    public function enqueue_dismiss_script(): void
    {
        if (!$this->should_show()) {
            return;
        }

        $dismiss_url = wp_nonce_url(
            admin_url('admin-ajax.php?action=f12_security_dismiss_onboarding'),
            'f12_security_dismiss_onboarding'
        );

        wp_enqueue_script('common');

        wp_add_inline_script(
            'common',
            sprintf(
                '(function () {
    var notice = document.getElementById("f12-security-onboarding");
    if (!notice) { return; }
    notice.addEventListener("click", function (e) {
        if (e.target.classList.contains("notice-dismiss")) {
            var xhr = new XMLHttpRequest();
            xhr.open("GET", %s, true);
            xhr.send();
        }
    });
})();',
                wp_json_encode($dismiss_url)
            )
        );
    }

    /**
     * Display the onboarding admin notice.
     *
     * Only shown to users with manage_options capability, on the dashboard
     * and the plugin list.
     *
     * @return void
     * @since 3.0.0
     */
    public function show_wizard_notice(): void
    {
        if (!$this->should_show()) {
            return;
        }

        $settings_url = admin_url('admin.php?page=f12-security#/settings');
        ?>
        <div class="notice notice-info is-dismissible" id="f12-security-onboarding">
            <p>
                <strong><?php esc_html_e('Forge12 Security', 'forge12-security'); ?></strong>
                &mdash;
                <?php
                printf(
                    /* translators: %s: link to settings page */
                    esc_html__('Thank you for installing Forge12 Security! Please %s to configure the initial security settings for your site.', 'forge12-security'),
                    '<a href="' . esc_url($settings_url) . '">' . esc_html__('visit the settings page', 'forge12-security') . '</a>'
                );
                ?>
            </p>
        </div>
        <?php
    }

    /**
     * AJAX handler to dismiss the onboarding notice permanently.
     *
     * @return void
     * @since 3.0.0
     */
    public function dismiss_onboarding(): void
    {
        check_ajax_referer('f12_security_dismiss_onboarding');

        if (!current_user_can('manage_options')) {
            wp_send_json_error();
        }

        update_option('f12_security_onboarding_complete', true);
        wp_send_json_success();
    }
}

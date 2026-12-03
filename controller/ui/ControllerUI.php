<?php
/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseController;
use Forge12\Security\Core\SilentShield_Links;
use Forge12\Security\Core\SilentShield_Transport_Http;

require_once __DIR__ . '/Extension_UI_Menu.php';
require_once __DIR__ . '/Extension_UI_DashboardWidget.php';
require_once __DIR__ . '/Extension_UI_Onboarding.php';
require_once __DIR__ . '/Extension_UI_CronNotice.php';
require_once __DIR__ . '/Extension_UI_AlertPrompt.php';
require_once __DIR__ . '/Extension_UI_ProxyNotice.php';

/**
 * UI controller that manages the admin interface, menu registration, and asset enqueuing.
 *
 * @since 1.0.0
 */
class ControllerUI extends BaseController
{
    /** @var Extension_UI_Menu|null The admin menu extension instance. */
    private ?Extension_UI_Menu $menu = null;

    /**
     * Initialize the menu extension and register the asset enqueuing hook.
     *
     * @return void
     */
    protected function on_init(): void
    {
        $this->menu = new Extension_UI_Menu($this);
        $this->extensions['dashboard_widget'] = new Extension_UI_DashboardWidget($this);
        $this->extensions['onboarding'] = new Extension_UI_Onboarding($this);
        $this->extensions['cron_notice'] = new Extension_UI_CronNotice($this);
        $this->extensions['alert_prompt'] = new Extension_UI_AlertPrompt($this);
        $this->extensions['proxy_notice'] = new Extension_UI_ProxyNotice($this);

        add_action('admin_enqueue_scripts', [$this, 'enqueue_assets']);
    }

    /**
     * Get the admin menu extension instance.
     *
     * @return Extension_UI_Menu The menu extension.
     */
    public function get_menu(): Extension_UI_Menu
    {
        return $this->menu;
    }

    /**
     * Enqueue admin JavaScript and CSS assets for plugin pages.
     *
     * @param string $hook The current admin page hook suffix.
     * @return void
     */
    public function enqueue_assets(string $hook): void
    {
        // Only load on our plugin pages
        if (strpos($hook, 'f12-security') === false) {
            return;
        }

        $asset_file = F12_SECURITY_DIR . 'build/index.asset.php';

        if (!file_exists($asset_file)) {
            return;
        }

        $asset = require $asset_file;

        $cache_bust = $asset['version'] . '.' . filemtime(F12_SECURITY_DIR . 'build/index.js');

        wp_enqueue_script(
            'f12-security-admin',
            F12_SECURITY_URL . 'build/index.js',
            $asset['dependencies'],
            $cache_bust,
            true
        );

        // Translations for the React interface. Without this the strings in
        // build/index.js stay English however complete the .po file is: a
        // browser has no gettext, so WordPress hands each script handle a JSON
        // catalogue instead, which is what this arranges. The catalogues are
        // generated from the .po at build time and sit in languages/ beside the
        // .mo that covers the PHP half.
        wp_set_script_translations(
            'f12-security-admin',
            'forge12-security',
            F12_SECURITY_DIR . 'languages'
        );

        wp_enqueue_style(
            'f12-security-admin',
            F12_SECURITY_URL . 'build/index.css',
            ['wp-components'],
            $cache_bust
        );

        $app = $this->get_app();

        // The enrolment screen is open to every role, so it gets its own,
        // much smaller payload. The full one carries every security setting of
        // the site — thresholds, allowlists, hardening switches — and handing
        // that to an editor because they came to set up their own second
        // factor would be giving away the map to save a round trip.
        if (!current_user_can('manage_options') || (is_multisite() && !is_super_admin())) {
            wp_add_inline_script('f12-security-admin', 'var f12Security = ' . wp_json_encode([
                'restUrl'        => esc_url_raw(rest_url('forge12-security/v1')),
                'nonce'          => wp_create_nonce('wp_rest'),
                'version'        => F12_SECURITY_VERSION,
                'standalone'     => '2fa',
                'canManageUsers' => false,
                'adminUrl'       => admin_url(),
            ]) . ';', 'before');

            return;
        }

        $settings = $this->page_settings();

        $standalone = strpos($hook, Extension_Auth_TwoFactor::ENROLMENT_SLUG) !== false ? '2fa' : '';

        wp_add_inline_script('f12-security-admin', 'var f12Security = ' . wp_json_encode([
            'restUrl'        => esc_url_raw(rest_url('forge12-security/v1')),
            'nonce'          => wp_create_nonce('wp_rest'),
            'version'        => F12_SECURITY_VERSION,
            'isLicensed'     => $app->is_licensed(),
            'settings'       => $settings,
            'adminUrl'       => admin_url(),
            'adminEmail'     => get_option('admin_email', ''),
            'homeUrl'        => esc_url_raw(trailingslashit(home_url('/'))),
            'pluginUrl'      => F12_SECURITY_URL,
            'standalone'     => $standalone,
            'silentshield'   => ['base' => SilentShield_Links::base()],
            'canManageUsers' => true,
        ]) . ';', 'before');
    }

    /**
     * The settings handed to the admin page as window.f12Security.settings.
     *
     * No credential goes into the page source. The SilentShield keys reach the
     * screen as flags, which is what it reads; every other secret as the same
     * mask GET /settings answers with, so a field shows "set" either way.
     *
     * @return array
     * @since  3.11.5
     */
    public function page_settings(): array
    {
        $settings = $this->get_app()->get_settings();
        // The screen still has to know that the keys exist and what the service
        // last said about the account, or a freshly loaded page shows neither
        // the key section nor its notice.
        $settings['hardening_silentshield_api_key_saved']    = !empty($settings['hardening_silentshield_api_key']);
        $settings['hardening_silentshield_server_key_saved'] = !empty($settings['hardening_silentshield_server_key']);
        $settings['hardening_silentshield_avv_required']     = SilentShield_Transport_Http::avv_required();
        unset($settings['hardening_silentshield_api_key'], $settings['hardening_silentshield_server_key']);

        return Extension_REST_Settings::mask_secrets($settings);
    }

    /**
     * Render the React application root container element.
     *
     * @return void
     */
    public function render_app(): void
    {
        echo '<div id="f12-security-app" class="f12-security-wrap"></div>';
    }
}

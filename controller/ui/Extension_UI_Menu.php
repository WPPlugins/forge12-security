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
 * Admin menu extension that registers the top-level menu and submenu pages.
 *
 * All submenus point to the same React application renderer; client-side
 * routing is handled via URL hash fragments.
 *
 * @since 1.0.0
 */
class Extension_UI_Menu extends BaseControllerComponent
{
    /**
     * Register the admin menu hook.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_action('admin_menu', [$this, 'register_menu']);

        // Used to live on the updater, which is absent from the wordpress.org
        // build — and the first thing anybody looks for on the plugins screen
        // is the way into the settings. It has nothing to do with updates.
        add_filter('plugin_action_links_' . F12_SECURITY_BASENAME, [$this, 'plugin_action_links']);
    }

    /**
     * Put a "Settings" link in front of the plugin's row actions.
     *
     * @param array $links The existing action links.
     * @return array The links with ours first.
     * @since  3.4.6
     */
    public function plugin_action_links(array $links): array
    {
        array_unshift(
            $links,
            sprintf(
                '<a href="%s">%s</a>',
                esc_url(admin_url('admin.php?page=f12-security')),
                esc_html__('Settings', 'forge12-security')
            )
        );

        return $links;
    }

    /**
     * Register the top-level admin menu page and all submenu pages.
     *
     * @return void
     */
    public function register_menu(): void
    {
        /** @var ControllerUI $controller */
        $controller = $this->Controller;

        $icon = 'data:image/svg+xml;base64,' . base64_encode(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>'
        );

        // Top-level menu
        add_menu_page(
            __('Forge12 Security', 'forge12-security'),
            __('Forge12 Security', 'forge12-security'),
            'manage_options',
            'f12-security',
            [$controller, 'render_app'],
            $icon,
            65
        );

        // Submenus - all point to the same render_app, routing is handled by React
        $submenus = [
            'f12-security'            => __('Dashboard', 'forge12-security'),
            'f12-security#/firewall'  => __('Firewall', 'forge12-security'),
            'f12-security#/ddos'      => __('DDoS Protection', 'forge12-security'),
            'f12-security#/2fa'       => __('Two-Factor Auth', 'forge12-security'),
            'f12-security#/hardening' => __('Hardening', 'forge12-security'),
            'f12-security#/silentshield' => __('SilentShield', 'forge12-security'),
            'f12-security#/rest-routes' => __('REST Routes', 'forge12-security'),
            'f12-security#/exclusions' => __('Excluded Paths', 'forge12-security'),
            'f12-security#/file-integrity' => __('File Integrity', 'forge12-security'),
            'f12-security#/database'  => __('Database Integrity', 'forge12-security'),
            'f12-security#/logs'      => __('Logs', 'forge12-security'),
            'f12-security#/privacy'   => __('Data Protection', 'forge12-security'),
            'f12-security#/settings'  => __('Settings', 'forge12-security'),
        ];

        // The first entry carries the top-level slug, which is WordPress's way
        // of naming the submenu item that opens the parent page itself. It used
        // to be skipped, and WordPress then filled the slot with a copy of the
        // menu title, so the menu read "Forge12 Security" twice.
        foreach ($submenus as $slug => $title) {
            add_submenu_page(
                'f12-security',
                $title . ' - ' . __('Forge12 Security', 'forge12-security'),
                $title,
                'manage_options',
                $slug,
                [$controller, 'render_app']
            );
        }

        $this->register_enrolment_page();
    }

    /**
     * Register the enrolment screen every role can reach.
     *
     * Setting up your own second factor is not an administrative act, but the
     * only screen that offered it lived under a menu gated on `manage_options`
     * — so an editor could not enrol, and one covered by the role enforcement
     * was redirected to a page that answered "Sorry, you are not allowed to
     * access this page" while every other admin page bounced them back to it.
     *
     * It goes where WordPress already puts personal settings: under Users for
     * anybody who administers them, and under Profile — which is what that
     * menu becomes — for everybody else.
     *
     * @return void
     * @since  3.6.2
     */
    private function register_enrolment_page(): void
    {
        /** @var ControllerUI $controller */
        $controller = $this->Controller;

        $parent = current_user_can('list_users') ? 'users.php' : 'profile.php';

        add_submenu_page(
            $parent,
            __('Two-Factor Authentication', 'forge12-security') . ' - ' . __('Forge12 Security', 'forge12-security'),
            __('Two-Factor Auth', 'forge12-security'),
            'read',
            Extension_Auth_TwoFactor::ENROLMENT_SLUG,
            [$controller, 'render_app']
        );
    }
}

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
 * WordPress configuration hardening extension.
 *
 * Disables XML-RPC, file editing, application passwords, and other WordPress features
 * based on plugin settings. Also removes the WordPress version generator tag.
 *
 * @since 1.0.0
 */
class Extension_Hardening_WPConfig extends BaseControllerComponent
{
    /**
     * Apply WordPress configuration hardening based on plugin settings.
     *
     * @return void
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();

        if (!$app->is_module_enabled('hardening')) {
            return;
        }

        $settings = $app->get_settings();

        if (!empty($settings['hardening_disable_xmlrpc'])) {
            add_filter('xmlrpc_enabled', '__return_false');
            // xmlrpc_enabled only covers methods that need a login.
            // pingback.ping and system.multicall stay callable without one
            // unless they are taken out of the method list (F12S-53).
            add_filter('xmlrpc_methods', [$this, 'strip_xmlrpc_methods']);
            add_filter('wp_headers', function ($headers) {
                unset($headers['X-Pingback']);
                return $headers;
            });
        }

        if (!empty($settings['hardening_disable_file_edit'])) {
            if (!defined('DISALLOW_FILE_EDIT')) {
                // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- WordPress core constant.
                define('DISALLOW_FILE_EDIT', true);
            }
        }

        if (!empty($settings['hardening_force_ssl_admin']) && !defined('FORCE_SSL_ADMIN')) {
            // Only where HTTPS demonstrably works. FORCE_SSL_ADMIN makes
            // WordPress redirect every admin request to https://, and on a site
            // without a working certificate — or behind a proxy that terminates
            // TLS without setting X-Forwarded-Proto — that redirect either
            // fails or loops. Either way the administrator is locked out of
            // their own site by a checkbox in a security plugin, which is the
            // opposite of what it was ticked for.
            //
            // is_ssl() already understands the usual proxy headers when the
            // site is configured for them; asking it is the same question
            // WordPress asks itself.
            if (is_ssl() || 'https' === wp_parse_url(home_url(), PHP_URL_SCHEME)) {
                // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- WordPress core constant.
                define('FORCE_SSL_ADMIN', true);
            } else {
                do_action(
                    'forge12_security/log',
                    'hardening',
                    __('"Force SSL for admin" is switched on but this site is not reachable over HTTPS, so it was not applied. Enabling it here would redirect the admin area to an address that does not answer.', 'forge12-security'),
                    'warning'
                );
            }
        }

        if (!empty($settings['hardening_disable_app_passwords'])) {
            add_filter('wp_is_application_passwords_available', '__return_false');
        }

        if (!empty($settings['hardening_auto_update_core'])) {
            add_filter('allow_major_auto_core_updates', '__return_true');
            add_filter('allow_minor_auto_core_updates', '__return_true');
        }

        // Remove WordPress version from head and feeds
        remove_action('wp_head', 'wp_generator');
        add_filter('the_generator', '__return_empty_string');
    }

    /**
     * Remove the anonymous XML-RPC methods while XML-RPC is switched off.
     *
     * Only pingback.ping, pingback.extensions.getPingbacks and
     * system.multicall: those answer without a login, the rest of core's
     * methods are already closed by xmlrpc_enabled. Everything else stays —
     * the setting is on by default, and an integration that brings its own
     * methods (Jetpack and the like) must not stop working without a word.
     *
     * The parameter is untyped on purpose: another plugin on the same filter
     * may hand over something other than an array, and a TypeError here would
     * take xmlrpc.php down with a fatal.
     *
     * @param mixed $methods The methods WordPress would offer.
     * @return mixed The methods without the three above; anything else unchanged.
     * @since  3.11.5
     */
    public function strip_xmlrpc_methods($methods)
    {
        if (!is_array($methods)) {
            return $methods;
        }

        unset(
            $methods['pingback.ping'],
            $methods['pingback.extensions.getPingbacks'],
            $methods['system.multicall']
        );

        return $methods;
    }

    /**
     * Get the current status of WordPress configuration hardening options.
     *
     * @return array<string, bool> Associative array of configuration statuses.
     */
    public function get_config_status(): array
    {
        return [
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core filter.
            'xmlrpc_disabled'     => !apply_filters('xmlrpc_enabled', true),
            'file_edit_disabled'  => defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT,
            'debug_mode'          => defined('WP_DEBUG') && WP_DEBUG,
            'debug_display'       => defined('WP_DEBUG_DISPLAY') && WP_DEBUG_DISPLAY,
            'ssl_admin'           => defined('FORCE_SSL_ADMIN') && FORCE_SSL_ADMIN,
        ];
    }
}

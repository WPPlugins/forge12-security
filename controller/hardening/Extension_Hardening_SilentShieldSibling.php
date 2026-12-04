<?php
/**
 * Living next to the sister plugin that speaks to the same service.
 *
 * "Captcha for Contact Form 7" (sold as SilentShield - Captcha & Anti-Spam)
 * protects the WordPress login and registration forms with SilentShield as
 * well once its API mode is on. With both plugins active the sign-in page got
 * two behaviour clients that write the same `behavior_nonce` field, and every
 * login asked two hosts about one nonce: the sister plugin on
 * `wp_authenticate_user` (api.silentshield.io unless configured otherwise),
 * this plugin on `authenticate` (api-eu.silentshield.io). On the WooCommerce
 * login form, where only the sister plugin's client runs, our check asked our
 * host about a nonce it never issued.
 *
 * The rule now: one client per page, one check per form.
 *
 * - wp-login.php (login and registration) belongs to this plugin while its own
 *   check is set up, because it asks the European host. The sister plugin is
 *   told so through the filter its every form already runs through
 *   (`f12_cf7_captcha_is_installed_<form>`), and its loader is taken off the
 *   page only when ours is on it.
 * - The WooCommerce login form belongs to the sister plugin, which has a
 *   client there; once it has checked the form, ours steps aside for that
 *   request.
 *
 * Nothing here takes a form away unless the other side covers it: with our
 * check off, or the sister plugin on its own captcha instead of SilentShield,
 * both plugins work as before.
 *
 * @package Forge12Security
 * @since   3.11.7
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;

class Extension_Hardening_SilentShieldSibling extends BaseControllerComponent
{
    /** Where the sister plugin keeps its settings. */
    public const SIBLING_OPTION = 'f12-cf7-captcha-settings';

    /** The sister plugin's loader on the sign-in page. */
    public const SIBLING_CLIENT = 'f12-cf7-captcha-client';

    /** Our loader (Extension_Hardening_SilentShield::enqueue_client()). */
    private const OUR_CLIENT = 'f12sec-silentshield';

    /** The sister plugin's ids of the forms our check covers on wp-login.php. */
    private const OUR_FORMS = ['wordpress_login', 'wordpress_registration'];

    /**
     * Hook the points where the two plugins meet.
     *
     * Registered whatever the settings say; each callback decides when it
     * runs, so a key entered later needs no second request to take effect.
     * Without the sister plugin none of these hooks is ever fired.
     *
     * @return void
     * @since  3.11.7
     */
    public function on_init(): void
    {
        foreach (self::OUR_FORMS as $form) {
            add_filter('f12_cf7_captcha_is_installed_' . $form, [$this, 'take_over_form']);
        }

        // After the sister plugin (10) and our own loader (10).
        add_action('login_enqueue_scripts', [$this, 'drop_sibling_client'], 100);

        // After the sister plugin's WooCommerce login check (10).
        add_filter('woocommerce_process_login_errors', [$this, 'leave_woocommerce_login'], 20, 1);
    }

    /**
     * Tell the sister plugin that a wp-login.php form is checked here.
     *
     * @param mixed $active Whether the sister plugin would protect the form.
     * @return bool False when our check covers the form, otherwise unchanged.
     * @since  3.11.7
     */
    public function take_over_form($active): bool
    {
        if ($active && $this->ours_is_on() && self::sibling_uses_silentshield()) {
            return false;
        }

        return (bool) $active;
    }

    /**
     * Take the sister plugin's loader off the sign-in page when ours is on it.
     *
     * @return void
     * @since  3.11.7
     */
    public function drop_sibling_client(): void
    {
        if (!wp_script_is(self::OUR_CLIENT, 'enqueued') || !wp_script_is(self::SIBLING_CLIENT, 'enqueued')) {
            return;
        }

        wp_dequeue_script(self::SIBLING_CLIENT);
    }

    /**
     * Leave a WooCommerce login the sister plugin has checked to it.
     *
     * WooCommerce calls wp_signon() only when this filter left no error, so
     * reaching our `authenticate` check afterwards means the sister plugin
     * found the form fine. Asking our host about its nonce would be a second
     * check of the same form, with a nonce issued for another key.
     *
     * @param mixed $errors The errors so far, passed through untouched.
     * @return mixed The same errors.
     * @since  3.11.7
     */
    public function leave_woocommerce_login($errors)
    {
        if (!self::sibling_uses_silentshield() || !apply_filters('f12_cf7_captcha_wc_login_validated', false)) {
            return $errors;
        }

        $shield = $this->Controller->get_extension('silentshield');

        if ($shield) {
            remove_filter('authenticate', [$shield, 'verify_login'], Extension_Hardening_SilentShield::VERIFY_PRIORITY);
        }

        return $errors;
    }

    /**
     * Whether the sister plugin checks its forms with SilentShield.
     *
     * Read the way its own Api::is_enabled() does: a key is required, and a
     * switch that was never saved counts as on.
     *
     * @return bool True when its API mode is on with a key.
     * @since  3.11.7
     */
    public static function sibling_uses_silentshield(): bool
    {
        $settings = get_option(self::SIBLING_OPTION);
        $beta     = is_array($settings) && isset($settings['beta']) && is_array($settings['beta']) ? $settings['beta'] : [];

        if (empty($beta['beta_captcha_api_key'])) {
            return false;
        }

        $enable = $beta['beta_captcha_enable'] ?? null;

        return null === $enable || '' === $enable || (bool) $enable;
    }

    /**
     * Whether our own check runs on wp-login.php.
     *
     * @return bool True with the switch on and a key entered.
     */
    private function ours_is_on(): bool
    {
        $s = Forge12_Security::getInstance()->get_settings();

        return !empty($s['hardening_silentshield_enabled']) && !empty($s['hardening_silentshield_api_key']);
    }
}

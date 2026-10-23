<?php
/**
 * The one question about alert mail, asked once.
 *
 * Without an address nothing is collected and nothing is sent, and a site that
 * nobody told about that is a site that believes it is being watched. A silent
 * fallback to the administrator address is the other way to solve it, and it is
 * the wrong one here: on a site an agency looks after, that address is the
 * customer's, and nobody asked them. So the address is proposed, in plain view,
 * and one click makes it the recipient.
 *
 * The answer is "critical only". A scan on a large installation can report a
 * lot that is merely worth a look, and the point of asking is that a person who
 * configured nothing still hears about the things that cannot wait. Everything
 * else stays in the plugin's own screens, and the setting is one select away.
 *
 * Not shown when an address or another channel is already set up (which is how
 * a site managed from a panel looks), after it has been answered either way, or
 * to anybody who cannot change the settings.
 *
 * @package Forge12Security
 * @since   3.8.6
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\AlertRecipients;
use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;

class Extension_UI_AlertPrompt extends BaseControllerComponent
{
    /** admin-post action of the form. */
    public const ACTION = 'f12sec_alert_prompt';

    /** Option holding {choice, time} once the question was answered. */
    public const OPTION = 'f12sec_alert_prompt';

    /** The severity floor the proposal sets. */
    public const PROPOSED_FLOOR = 'critical';

    /**
     * Register the notice and the handler of its form.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_action('admin_post_' . self::ACTION, [$this, 'handle']);

        if (!is_admin() || wp_doing_ajax()) {
            return;
        }

        add_action('admin_notices', [$this, 'show']);
    }

    /**
     * Whether the question belongs on this screen for this person.
     *
     * @return bool
     */
    public function should_show(): bool
    {
        if (!current_user_can('manage_options') || is_array(get_option(self::OPTION, false))) {
            return false;
        }

        $settings = Forge12_Security::getInstance()->get_settings();

        if ([] !== AlertRecipients::active((string) ($settings['notification_email'] ?? ''))) {
            return false;
        }

        /** This filter is documented in Extension_Logging_EmailNotify::has_channel(). */
        if ((bool) apply_filters('forge12_security/alerts/has_channel', false, $settings)) {
            return false;
        }

        $screen = function_exists('get_current_screen') ? get_current_screen() : null;

        if (!$screen) {
            return false;
        }

        return in_array($screen->id, ['dashboard', 'plugins'], true)
            || false !== strpos($screen->id, 'f12-security')
            || false !== strpos($screen->id, 'forge12-security');
    }

    /**
     * Draw the notice.
     *
     * @return void
     */
    public function show(): void
    {
        if (!$this->should_show()) {
            return;
        }

        $invalid = isset($_GET['f12sec_alert_prompt']) && 'invalid' === sanitize_key(wp_unslash($_GET['f12sec_alert_prompt'])); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
        ?>
        <div class="notice notice-info" id="f12-security-alert-prompt">
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <input type="hidden" name="action" value="<?php echo esc_attr(self::ACTION); ?>">
                <?php wp_nonce_field(self::ACTION, 'f12sec_alert_nonce'); ?>
                <p>
                    <strong><?php esc_html_e('Forge12 Security', 'forge12-security'); ?></strong>
                    &mdash;
                    <?php esc_html_e('Should it email you when it finds something critical, such as a known malware signature or a changed WordPress core file? No address is set yet, so nothing is sent at the moment.', 'forge12-security'); ?>
                </p>
                <?php if ($invalid) : ?>
                    <p><strong><?php esc_html_e('That is not a valid email address.', 'forge12-security'); ?></strong></p>
                <?php endif; ?>
                <p>
                    <label for="f12sec-alert-email"><?php esc_html_e('Send alerts to', 'forge12-security'); ?></label>
                    <input type="email" id="f12sec-alert-email" name="f12sec_alert_email" class="regular-text" value="<?php echo esc_attr((string) get_option('admin_email', '')); ?>">
                    <button type="submit" name="f12sec_alert_choice" value="enable" class="button button-primary"><?php esc_html_e('Send critical alerts to this address', 'forge12-security'); ?></button>
                    <button type="submit" name="f12sec_alert_choice" value="decline" class="button"><?php esc_html_e('No emails, thanks', 'forge12-security'); ?></button>
                </p>
                <p class="description"><?php esc_html_e('Only critical findings are sent. You can change the address and what is sent under Settings, Notifications, at any time.', 'forge12-security'); ?></p>
            </form>
        </div>
        <?php
    }

    /**
     * Take the answer. Capability and nonce first.
     *
     * @return void
     */
    public function handle(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You do not have permission to do this.', 'forge12-security'), '', ['response' => 403]);
        }

        check_admin_referer(self::ACTION, 'f12sec_alert_nonce');

        $back   = wp_get_referer() ?: admin_url();
        $choice = isset($_POST['f12sec_alert_choice']) ? sanitize_key(wp_unslash($_POST['f12sec_alert_choice'])) : '';

        if ('enable' === $choice) {
            $email = isset($_POST['f12sec_alert_email']) ? sanitize_email(wp_unslash($_POST['f12sec_alert_email'])) : '';

            if (!is_email($email)) {
                // Not an answer yet: the question stays, with the reason.
                wp_safe_redirect(add_query_arg('f12sec_alert_prompt', 'invalid', remove_query_arg('f12sec_alert_prompt', $back)));
                exit;
            }

            Forge12_Security::getInstance()->update_settings([
                'notification_email'        => $email,
                'notification_min_severity' => self::PROPOSED_FLOOR,
            ]);

            do_action(
                'forge12_security/log',
                'settings_changed',
                __('Alert emails switched on from the first-run question.', 'forge12-security'),
                'info',
                ['changed_keys' => ['notification_email', 'notification_min_severity']]
            );
        } elseif ('decline' !== $choice) {
            wp_safe_redirect(remove_query_arg('f12sec_alert_prompt', $back));
            exit;
        }

        update_option(self::OPTION, ['choice' => $choice, 'time' => time()], false);

        wp_safe_redirect(remove_query_arg('f12sec_alert_prompt', $back));
        exit;
    }
}

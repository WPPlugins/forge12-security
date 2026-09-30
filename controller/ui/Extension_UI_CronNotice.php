<?php
/**
 * @package Forge12Security
 * @since   3.3.34
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\CronHealth;
use Forge12\Security\Core\PathMap;

/**
 * Tell the operator when nothing this plugin schedules is running.
 *
 * The scan report says it too, but a report is something somebody has to open,
 * and the state this notice exists for is exactly the one where the scan never
 * finishes and the weekly mail never arrives. So it says so where an
 * administrator cannot miss it.
 *
 * Only the critical state gets a notice: DISABLE_WP_CRON with nothing behind
 * it, measured over hours, not guessed from a constant. Everything softer than
 * that stays in the scan report, because an admin notice nobody can act on is
 * the fastest way to teach people to ignore admin notices.
 *
 * @since 3.3.34
 */
class Extension_UI_CronNotice extends BaseControllerComponent
{
    /**
     * When the notice was last dismissed. Not permanent: the condition is a
     * broken site, not a preference, and it reappears if nobody fixed it.
     */
    private const DISMISSED = 'f12sec_cron_notice_dismissed';

    /**
     * How long a dismissal holds, in seconds.
     */
    private const SNOOZE = 2592000; // 30 days

    /**
     * Register the notice on admin requests only.
     *
     * @return void
     * @since  3.3.34
     */
    public function on_init(): void
    {
        add_action('wp_ajax_f12_security_dismiss_cron_notice', [$this, 'dismiss']);

        if (!is_admin() || wp_doing_ajax()) {
            return;
        }

        add_action('admin_enqueue_scripts', [$this, 'enqueue_dismiss_script']);
        add_action('admin_notices', [$this, 'show']);
    }

    /**
     * Whether the notice is going to be drawn on this request.
     *
     * @return bool True when the scheduler is measurably dead and the notice is
     *              not snoozed.
     * @since  3.5.0
     */
    private function should_show(): bool
    {
        if (!current_user_can('manage_options')) {
            return false;
        }

        $dismissed = (int) get_option(self::DISMISSED, 0);

        if ($dismissed > 0 && (time() - $dismissed) < self::SNOOZE) {
            return false;
        }

        return CronHealth::is_critical();
    }

    /**
     * Show the notice when the scheduler has been measured as dead.
     *
     * @return void
     * @since  3.3.34
     */
    public function show(): void
    {
        if (!$this->should_show()) {
            return;
        }

        $report = CronHealth::report();
        ?>
        <div class="notice notice-error is-dismissible" id="f12-security-cron-notice">
            <p>
                <strong><?php esc_html_e('Forge12 Security', 'forge12-security'); ?></strong>
                &mdash;
                <?php echo esc_html((string) $report['summary']); ?>
            </p>
            <p>
                <?php esc_html_e('Add one of these to the server\'s crontab, with the path to this installation:', 'forge12-security'); ?>
            </p>
            <p>
                <code>*/5 * * * * cd <?php echo esc_html(PathMap::abspath()); ?> &amp;&amp; wp cron event run --due-now --quiet</code><br>
                <code>*/5 * * * * /usr/bin/php <?php echo esc_html(PathMap::abspath()); ?>wp-cron.php &gt;/dev/null 2&gt;&amp;1</code>
            </p>
            <p>
                <?php esc_html_e('Without WP-CLI or shell access, most control panels (cPanel, Plesk) can call a URL on a schedule instead. Removing DISABLE_WP_CRON from wp-config.php also works: WordPress then runs the schedule on page loads, which is less reliable but better than nothing.', 'forge12-security'); ?>
            </p>
        </div>
        <?php
    }

    /**
     * Attach the dismiss handler to a script WordPress already loads.
     *
     * The handler used to be printed as an inline `<script>` tag right after
     * the notice. It works, but it bypasses the enqueue system: nothing can
     * see it, defer it, or apply a script filter to it, and it is exactly what
     * the plugin directory asks authors not to do.
     *
     * It hangs off `common`, the admin bundle that draws the dismiss button in
     * the first place, and is registered on `admin_enqueue_scripts` — adding an
     * inline script from `admin_notices` would be too late, because `common`
     * has already been printed by then.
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
            admin_url('admin-ajax.php?action=f12_security_dismiss_cron_notice'),
            'f12_security_dismiss_cron_notice'
        );

        wp_enqueue_script('common');

        wp_add_inline_script(
            'common',
            sprintf(
                '(function () {
    var notice = document.getElementById("f12-security-cron-notice");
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
     * Snooze the notice for a month.
     *
     * @return void
     * @since  3.3.34
     */
    public function dismiss(): void
    {
        check_ajax_referer('f12_security_dismiss_cron_notice');

        if (!current_user_can('manage_options')) {
            wp_send_json_error();
        }

        update_option(self::DISMISSED, time(), false);
        wp_send_json_success();
    }
}

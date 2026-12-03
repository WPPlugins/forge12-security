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
use Forge12\Security\Core\LogText;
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
        add_action('admin_post_f12_security_release_cron_lock', [$this, 'handle_release']);
        add_action('admin_post_f12_security_repair_cron_schedule', [$this, 'handle_repair']);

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
            <?php if (!empty($report['lock']['stuck'])) : ?>
                <p>
                    <?php esc_html_e('This is a lock left behind by a run that never finished, not a missing cron job. Releasing it is safe: WordPress writes a new one at the start of the next run.', 'forge12-security'); ?>
                </p>
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                    <input type="hidden" name="action" value="f12_security_release_cron_lock">
                    <?php wp_nonce_field('f12_security_release_cron_lock'); ?>
                    <?php submit_button(__('Release the lock', 'forge12-security'), 'primary', 'submit', false); ?>
                </form>
            <?php elseif (!empty($report['malformed']['count'])) : ?>
                <p>
                    <?php esc_html_e('These entries were left in the schedule by a migration, a restore or code that wrote it directly. Removing them is safe: only entries WordPress cannot run are touched, and WordPress schedules its own events again.', 'forge12-security'); ?>
                </p>
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                    <input type="hidden" name="action" value="f12_security_repair_cron_schedule">
                    <?php wp_nonce_field('f12_security_repair_cron_schedule'); ?>
                    <?php submit_button(__('Repair the schedule', 'forge12-security'), 'primary', 'submit', false); ?>
                </form>
            <?php else : ?>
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
            <?php endif; ?>
            <?php foreach ((array) $report['notes'] as $note) : ?>
                <?php if ('error' === ($note['severity'] ?? '') || 'warning' === ($note['severity'] ?? '')) : ?>
                    <p><?php echo esc_html((string) ($note['message'] ?? '')); ?></p>
                <?php endif; ?>
            <?php endforeach; ?>
        </div>
        <?php
    }

    /**
     * Release a stuck cron lock on request and go back to where the request came from.
     *
     * @return void
     * @since  3.9.4
     */
    public function handle_release(): void
    {
        $released = $this->release_lock_on_request();

        wp_safe_redirect(add_query_arg('f12_cron_lock', $released ? 'released' : 'failed', wp_get_referer() ?: admin_url()));
        exit;
    }

    /**
     * Remove the unrunnable schedule entries on request and go back.
     *
     * @return void
     * @since  3.9.6
     */
    public function handle_repair(): void
    {
        $removed = $this->repair_schedule_on_request();

        wp_safe_redirect(add_query_arg('f12_cron_schedule', $removed > 0 ? 'repaired' : 'failed', wp_get_referer() ?: admin_url()));
        exit;
    }

    /**
     * The decision behind handle_repair(), without the redirect.
     *
     * Capability and nonce are checked here, and nothing is touched unless the
     * schedule really holds entries WordPress cannot run.
     *
     * @return int How many entries were removed.
     * @since  3.9.6
     */
    public function repair_schedule_on_request(): int
    {
        if (!current_user_can('manage_options')) {
            return 0;
        }

        $nonce = isset($_POST['_wpnonce']) ? sanitize_text_field(wp_unslash($_POST['_wpnonce'])) : '';

        if (!wp_verify_nonce($nonce, 'f12_security_repair_cron_schedule')) {
            return 0;
        }

        $removed = CronHealth::repair_malformed();

        if ([] !== $removed) {
            $hooks = implode(', ', array_slice(array_unique($removed), 0, 10));

            do_action(
                'forge12_security/log',
                'cron_schedule_repaired',
                sprintf(
                    /* translators: 1: number of removed entries, 2: comma-separated hook names */
                    _n('%1$d unrunnable WP-Cron entry was removed by an administrator: %2$s', '%1$d unrunnable WP-Cron entries were removed by an administrator: %2$s', count($removed), 'forge12-security'),
                    count($removed),
                    $hooks
                ),
                'warning',
                [LogText::KEY => LogText::plural('%1$d unrunnable WP-Cron entry was removed by an administrator: %2$s', '%1$d unrunnable WP-Cron entries were removed by an administrator: %2$s', count($removed), [count($removed), $hooks])]
            );
        }

        return count($removed);
    }

    /**
     * The decision behind handle_release(), without the redirect.
     *
     * Capability and nonce are checked here, and the lock is only touched when
     * it really is stuck: the button must not be a way to break a run that is
     * genuinely in progress.
     *
     * @return bool True when the lock was stuck and is gone.
     * @since  3.9.4
     */
    public function release_lock_on_request(): bool
    {
        if (!current_user_can('manage_options')) {
            return false;
        }

        $nonce = isset($_POST['_wpnonce']) ? sanitize_text_field(wp_unslash($_POST['_wpnonce'])) : '';

        if (!wp_verify_nonce($nonce, 'f12_security_release_cron_lock')) {
            return false;
        }

        if (!CronHealth::lock()['stuck']) {
            return false;
        }

        $released = CronHealth::release_lock();

        if ($released) {
            do_action(
                'forge12_security/log',
                'cron_lock_released',
                __('A stuck WP-Cron lock was released by an administrator.', 'forge12-security'),
                'warning',
                [LogText::KEY => LogText::of('A stuck WP-Cron lock was released by an administrator.', [])]
            );
        }

        return $released;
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

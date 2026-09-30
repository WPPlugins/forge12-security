<?php
/**
 * @package Forge12Security
 * @since   3.3.15
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\AlertRecipients;
use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\CronHealth;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_SecurityLog;

/**
 * The weekly summary: what this plugin did while nobody was watching.
 *
 * Free on purpose. Alerts only ever arrive when something is wrong, so a site
 * where nothing is wrong hears nothing at all — and silence is indistinguishable
 * from a plugin that has stopped working. Wordfence sends this summary in its
 * free tier for the same reason, and a customer who cannot see the thing
 * working has no reason to keep paying for the part that costs money.
 *
 * Add-ons extend it through `forge12_security/report/sections` rather than
 * sending a second report of their own.
 *
 * @since 3.3.15
 */
class Extension_Logging_WeeklyReport extends BaseControllerComponent
{
    /**
     * The cron hook. Named as it was when this lived in the Pro plugin, so an
     * installation that already has the event scheduled keeps it.
     */
    public const HOOK = 'f12sec_weekly_report';

    /**
     * When the last report went out. Autoloaded: it is read on every admin
     * request and is a single integer.
     */
    private const LAST_SENT = 'f12sec_last_weekly_report';

    /**
     * How long a report is claimed for while it is being built and sent.
     */
    private const CLAIM = 'f12sec_weekly_report_claim';

    /**
     * Register the cron hook, and the way that works when cron does not.
     *
     * @return void
     * @since  3.3.15
     */
    public function on_init(): void
    {
        add_action(self::HOOK, [$this, 'send_report']);

        $settings = Forge12_Security::getInstance()->get_settings();

        if (empty($settings['report_email_enabled'])) {
            return;
        }

        if (!wp_next_scheduled(self::HOOK)) {
            wp_schedule_event(time() + WEEK_IN_SECONDS, 'weekly', self::HOOK);
        }

        // WP-Cron is a scheduler that needs somebody to knock: it fires by
        // fetching wp-cron.php over HTTP, which firewalls, HTTP auth and
        // staging passwords all swallow, and which nothing does at all on a
        // site with no visitors. A weekly report that quietly never arrives is
        // worse than none: silence is what this report exists to fill, so an
        // absent one reads as "nothing happened" rather than "nobody sent it".
        //
        // The due date therefore comes from a timestamp, not from an event
        // sitting on a schedule, and any admin page can act on it.
        add_action('admin_init', [$this, 'send_if_due']);
    }

    /**
     * Send the report if a week has gone by since the last one.
     *
     * @return void
     * @since  3.3.19
     */
    public function send_if_due(): void
    {
        if (wp_doing_ajax() || wp_doing_cron() || !$this->is_due()) {
            return;
        }

        // Same rule as the scanner: never make somebody wait for a page while
        // background work happens. Where the response cannot be released
        // first, the cron event stays the only route.
        $can_release = (bool) apply_filters(
            'forge12_security/scanner/can_release_response',
            function_exists('fastcgi_finish_request')
        );

        if (!$can_release || !$this->claim()) {
            return;
        }

        add_action('shutdown', function (): void {
            if (function_exists('fastcgi_finish_request')) {
                fastcgi_finish_request();
            }

            $this->send_report();
        }, 999);
    }

    /**
     * Has a week passed since the last report?
     *
     * A site that has never sent one starts its week now rather than sending
     * immediately: the first report should cover a week, not the minute since
     * the plugin was switched on.
     *
     * @return bool
     * @since  3.3.19
     */
    public function is_due(): bool
    {
        $app = Forge12_Security::getInstance();

        // Both checks that send_report() makes before it does anything. Asking
        // them here too keeps a switched-off report from being found due on
        // every admin request for ever, since a run that returns early never
        // gets as far as stamping the date.
        if (!$app->is_module_enabled('logging')) {
            return false;
        }

        $settings = $app->get_settings();

        if (empty($settings['report_email_enabled'])) {
            return false;
        }

        $last = (int) get_option(self::LAST_SENT, 0);

        if (0 === $last) {
            update_option(self::LAST_SENT, time(), true);

            return false;
        }

        return (time() - $last) >= WEEK_IN_SECONDS;
    }

    /**
     * Take the right to send this week's report.
     *
     * Cron and an admin request can both find the same report due; without
     * this both would send it.
     *
     * @return bool True when this caller may send.
     * @since  3.3.19
     */
    private function claim(): bool
    {
        if (get_transient(self::CLAIM)) {
            return false;
        }

        set_transient(self::CLAIM, time(), 5 * MINUTE_IN_SECONDS);

        return true;
    }

    /**
     * Build the week's summary and send it.
     *
     * @return void
     * @since  3.3.15
     */
    public function send_report(): void
    {
        $app = Forge12_Security::getInstance();

        if (!$app->is_module_enabled('logging')) {
            return;
        }

        $settings = $app->get_settings();

        if (empty($settings['report_email_enabled'])) {
            return;
        }

        $to = !empty($settings['notification_email'])
            ? (string) $settings['notification_email']
            : (string) get_option('admin_email');

        $recipients = AlertRecipients::active($to);

        // Stamped before the send, and stamped even when there is nobody to
        // send to. The stamp answers "when was this last dealt with", not "when
        // did a mail leave" — without that, a site with no recipient would
        // find the report due on every single admin request for ever.
        update_option(self::LAST_SENT, time(), true);

        if (empty($recipients)) {
            return;
        }

        $data = $this->gather();
        $host = wp_parse_url(home_url(), PHP_URL_HOST) ?: get_bloginfo('name');

        $subject = sprintf(
            /* translators: 1: the site's host name, 2: start date, 3: end date */
            __('[Forge12 Security] Weekly report for %1$s (%2$s to %3$s)', 'forge12-security'),
            $host,
            $data['from'],
            $data['to']
        );

        foreach ($recipients as $email) {
            wp_mail(
                $email,
                $subject,
                $this->build_html($data, $host, $email),
                ['Content-Type: text/html; charset=UTF-8']
            );
        }
    }

    /**
     * The week's figures.
     *
     * @return array
     * @since  3.3.15
     */
    private function gather(): array
    {
        global $wpdb;

        $app   = Forge12_Security::getInstance();
        $table = (new Model_SecurityLog($app))->get_table_name();
        $now   = current_time('mysql', true);

        // phpcs:disable WordPress.DB.DirectDatabaseQuery -- Aggregates over the plugin's own log; no caching layer applies to a weekly report.
        $by_type = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT event_type, COUNT(*) AS count FROM $table
                 WHERE created_at >= DATE_SUB(%s, INTERVAL 7 DAY)
                 GROUP BY event_type ORDER BY count DESC",
                $now
            ),
            ARRAY_A
        );

        // One encrypted sample per address, so a readable address can be shown
        // where the site stores one. MAX() picks an arbitrary row of the group,
        // which is all that is needed: every row for one hash is the same
        // address.
        $top_ips = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT ip_hash, MAX(ip_encrypted) AS sample, COUNT(*) AS count FROM $table
                 WHERE created_at >= DATE_SUB(%s, INTERVAL 7 DAY)
                   AND ip_hash != ''
                   AND event_type IN ('ip_block_created', 'waf_blocked', 'login_failed', 'login_locked', 'rate_limited', 'bot_blocked', 'country_blocked')
                 GROUP BY ip_hash ORDER BY count DESC LIMIT 10",
                $now
            ),
            ARRAY_A
        );

        // Event names spelled as they are actually logged. The Pro version of
        // this report counted 'file_scan_complete' and 'file_suspicious',
        // neither of which is ever written, so those figures read zero on every
        // site for as long as the report has existed.
        $totals = $wpdb->get_row(
            $wpdb->prepare(
                "SELECT
                    SUM(CASE WHEN event_type IN ('login_success','audit_login_success') THEN 1 ELSE 0 END) AS logins_ok,
                    SUM(CASE WHEN event_type IN ('login_failed','audit_login_failed') THEN 1 ELSE 0 END) AS logins_failed,
                    SUM(CASE WHEN event_type = 'login_locked' THEN 1 ELSE 0 END) AS lockouts,
                    SUM(CASE WHEN event_type IN ('waf_blocked','ip_block_created','rate_limited','rate_limited_404','country_blocked','bot_blocked') THEN 1 ELSE 0 END) AS blocked,
                    SUM(CASE WHEN event_type = 'file_scan_completed' THEN 1 ELSE 0 END) AS scans,
                    SUM(CASE WHEN event_type = 'malware_detected' THEN 1 ELSE 0 END) AS malware,
                    SUM(CASE WHEN event_type = 'file_modified' THEN 1 ELSE 0 END) AS files_changed,
                    COUNT(*) AS total
                 FROM $table WHERE created_at >= DATE_SUB(%s, INTERVAL 7 DAY)",
                $now
            ),
            ARRAY_A
        );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery

        return [
            'from'    => gmdate('Y-m-d', strtotime('-7 days')),
            'to'      => gmdate('Y-m-d'),
            'by_type' => is_array($by_type) ? $by_type : [],
            'top_ips' => is_array($top_ips) ? $top_ips : [],
            'totals'  => is_array($totals) ? $totals : [],
            // A report that reads "nothing happened" while the scheduler is dead
            // is the worst thing this mail can say: nothing happened because
            // nothing ran. It goes above the figures, not below them.
            'cron'    => CronHealth::report(),
        ];
    }

    /**
     * A readable address for a log row, or null when only the hash exists.
     *
     * This plugin hashes addresses by default and can be told to keep an
     * encrypted copy as well. Where it has one, the report shows the address —
     * a table of `633591bfb343…` tells the reader nothing whatever. Where it
     * has not, the row is counted rather than dressed up.
     *
     * @param string $encrypted The stored ip_encrypted value.
     * @return string|null
     * @since  3.3.15
     */
    private function readable_ip(string $encrypted): ?string
    {
        if ('' === $encrypted) {
            return null;
        }

        $controller = Forge12_Security::getInstance()->get_controller(ControllerGDPR::class);
        $anonymizer = $controller ? $controller->get_extension('ip_anonymizer') : null;

        if (!$anonymizer || !method_exists($anonymizer, 'decrypt_ip')) {
            return null;
        }

        $ip = (string) $anonymizer->decrypt_ip($encrypted);

        return '' !== $ip ? $ip : null;
    }

    /**
     * @param array  $data      The gathered figures.
     * @param string $host      The site's host name.
     * @param string $recipient The address this copy goes to.
     * @return string
     * @since  3.3.15
     */
    /**
     * Whose report is this, and who says so at the bottom.
     *
     * An agency sends this to its own customers, and a message headed with the
     * name of a plugin they have never heard of is one they have to explain.
     * The paid add-on can put its operator's name, logo and closing line here
     * instead; nothing else about the report changes, and a site without the
     * add-on sees exactly what it saw before.
     *
     * Kept deliberately small: a name, a picture, one sentence. Anything more
     * and this becomes a template engine, which is a different product.
     *
     * @return array{name: string, logo_url: string, footer: string}
     * @since  3.4.4
     */
    private function branding(): array
    {
        $defaults = [
            'name'     => 'Forge12 Security',
            'logo_url' => '',
            'footer'   => __('This is an automated message from Forge12 Security.', 'forge12-security'),
        ];

        /**
         * The sender this report presents itself as.
         *
         * @param array $branding name, logo_url and footer.
         * @since 3.4.4
         */
        $branding = apply_filters('forge12_security/report/branding', $defaults);

        if (!is_array($branding)) {
            return $defaults;
        }

        $branding = array_merge($defaults, $branding);

        // A logo is put into an <img src> in a mail. Anything that is not a
        // plain http(s) URL is dropped rather than escaped into place.
        $logo = esc_url_raw((string) $branding['logo_url']);

        if ('' !== $logo && !preg_match('#^https?://#i', $logo)) {
            $logo = '';
        }

        return [
            'name'     => trim((string) $branding['name']) !== '' ? (string) $branding['name'] : $defaults['name'],
            'logo_url' => $logo,
            'footer'   => trim((string) $branding['footer']) !== '' ? (string) $branding['footer'] : $defaults['footer'],
        ];
    }

    private function build_html(array $data, string $host, string $recipient): string
    {
        $t = $data['totals'];

        $tiles = $this->tiles([
            __('Requests blocked', 'forge12-security')  => (int) ($t['blocked'] ?? 0),
            __('Failed logins', 'forge12-security')     => (int) ($t['logins_failed'] ?? 0),
            __('Malware found', 'forge12-security')     => (int) ($t['malware'] ?? 0),
            __('Files changed', 'forge12-security')     => (int) ($t['files_changed'] ?? 0),
        ]);

        $ip_rows = '';
        $unresolved = 0;

        foreach ($data['top_ips'] as $row) {
            $address = $this->readable_ip((string) ($row['sample'] ?? ''));

            if (null === $address) {
                $unresolved++;
                continue;
            }

            $ip_rows .= '<tr>'
                . '<td style="padding:6px 8px;border-bottom:1px solid #eee;font-family:monospace;">' . esc_html($address) . '</td>'
                . '<td style="padding:6px 8px;border-bottom:1px solid #eee;text-align:right;">' . esc_html((string) $row['count']) . '</td>'
                . '</tr>';
        }

        $ip_block = '';
        if ('' !== $ip_rows) {
            $ip_block = '<h2 style="font-size:16px;color:#1d2327;margin:24px 0 8px;">'
                . esc_html__('Addresses blocked most often', 'forge12-security') . '</h2>'
                . '<table style="width:100%;border-collapse:collapse;font-size:14px;">' . $ip_rows . '</table>';
        }

        if ($unresolved > 0) {
            $ip_block .= '<p style="color:#a7aaad;font-size:13px;">'
                . esc_html(sprintf(
                    /* translators: %d: number of addresses that cannot be shown */
                    _n(
                        '%d further address is counted but cannot be shown: this site stores addresses hashed, which cannot be reversed.',
                        '%d further addresses are counted but cannot be shown: this site stores addresses hashed, which cannot be reversed.',
                        $unresolved,
                        'forge12-security'
                    ),
                    $unresolved
                ))
                . '</p>';
        }

        /**
         * Extra sections for the weekly report.
         *
         * Where an add-on has data the free plugin does not — which countries
         * the traffic came from, who owns an address — it appends here instead
         * of sending a report of its own.
         *
         * @param string $sections HTML appended after the standard sections.
         * @param array  $data     The figures this report was built from.
         * @since 3.3.15
         */
        $extra = (string) apply_filters('forge12_security/report/sections', '', $data);

        $cron_block = '';

        if ('critical' === ($data['cron']['state'] ?? '')) {
            $cron_block = '<div style="background:#fcf0f1;border-left:4px solid #d63638;padding:12px 16px;margin:0 0 20px;">'
                . '<div style="font-weight:700;color:#8a2424;font-size:14px;">' . esc_html__('Scheduled work is not running on this site', 'forge12-security') . '</div>'
                . '<p style="margin:6px 0 0;color:#50575e;font-size:13px;">' . esc_html((string) $data['cron']['summary']) . '</p>'
                . '<p style="margin:6px 0 0;color:#50575e;font-size:13px;">'
                . esc_html__('Everything below was measured, but nothing scheduled — scans, cleanups, this report — is happening on time until a server cron calls wp-cron.php.', 'forge12-security')
                . '</p></div>';
        }

        $quiet = '';
        if ((int) ($t['total'] ?? 0) === 0) {
            $quiet = '<p style="color:#50575e;">'
                . esc_html__('Nothing happened this week that was worth recording. That is the result you want.', 'forge12-security')
                . '</p>';
        }

        $brand = $this->branding();

        $logo_block = '' === $brand['logo_url']
            ? ''
            : '<img src="' . esc_url($brand['logo_url']) . '" alt="' . esc_attr($brand['name'])
                . '" style="max-height:40px;max-width:220px;display:block;margin:0 0 8px;">';

        return '<!DOCTYPE html><html><head><meta charset="UTF-8"></head>'
            . '<body style="font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,sans-serif;background:#f0f2f5;padding:20px;">'
            . '<div style="max-width:680px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,0.08);">'
            . '<div style="background:#1e3a5f;padding:20px 24px;color:#fff;">'
            . $logo_block
            . '<div style="font-size:13px;opacity:.85;">' . esc_html($brand['name']) . '</div>'
            . '<h1 style="margin:4px 0 0;font-size:20px;">' . esc_html__('Weekly report', 'forge12-security') . '</h1>'
            . '<p style="margin:6px 0 0;opacity:.85;font-size:13px;">'
            . esc_html($host) . ' &mdash; ' . esc_html($data['from']) . ' ' . esc_html__('to', 'forge12-security') . ' ' . esc_html($data['to'])
            . '</p></div>'
            . '<div style="padding:24px;">' . $cron_block . $quiet . $tiles . $ip_block . $extra
            . '<div style="margin-top:24px;text-align:center;">'
            . '<a href="' . esc_url(admin_url('admin.php?page=f12-security')) . '" style="display:inline-block;background:#2271b1;color:#fff;padding:10px 24px;border-radius:4px;text-decoration:none;font-weight:600;">'
            . esc_html__('Open the dashboard', 'forge12-security') . '</a></div></div>'
            . '<div style="padding:16px 24px;text-align:center;color:#a7aaad;font-size:12px;border-top:1px solid #f0f0f0;">'
            . esc_html($brand['footer']) . '<br>'
            . '<a href="' . esc_url(AlertRecipients::unsubscribe_url($recipient)) . '" style="color:#a7aaad;">'
            . esc_html__('No longer responsible for this site? Stop receiving these reports.', 'forge12-security')
            . '</a></div></div></body></html>';
    }

    /**
     * @param array<string,int> $figures Label => value.
     * @return string
     * @since  3.3.15
     */
    private function tiles(array $figures): string
    {
        $cells = '';

        foreach ($figures as $label => $value) {
            $cells .= '<td style="padding:12px;text-align:center;background:#f6f7f7;border-radius:6px;">'
                . '<div style="font-size:26px;font-weight:700;color:#1e3a5f;">' . esc_html((string) $value) . '</div>'
                . '<div style="font-size:12px;color:#646970;margin-top:2px;">' . esc_html($label) . '</div>'
                . '</td><td style="width:8px;"></td>';
        }

        return '<table style="width:100%;border-collapse:separate;"><tr>' . $cells . '</tr></table>';
    }
}

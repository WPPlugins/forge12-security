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
use Forge12\Security\Core\MailLayout;
use Forge12\Security\Core\ReportData;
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
                array_merge(['Content-Type: text/html; charset=UTF-8'], AlertRecipients::mail_headers($email))
            );
        }
    }

    /**
     * Send the report now, as a test, to the addresses given.
     *
     * With the figures of the last seven days of this site, so that what arrives is what the weekly mail will
     * look like. Nothing is stamped: the week's schedule is not touched.
     *
     * @param string[] $recipients Addresses.
     * @return bool Whether every copy was handed to the mail system.
     * @since  3.11.3
     */
    public function send_test(array $recipients): bool
    {
        $data = $this->gather();
        $host = wp_parse_url(home_url(), PHP_URL_HOST) ?: get_bloginfo('name');

        $subject = sprintf(
            /* translators: 1: the site's host name */
            __('[Forge12 Security] Test: weekly report for %1$s', 'forge12-security'),
            $host
        );

        $all_sent = [] !== $recipients;

        foreach ($recipients as $email) {
            $all_sent = wp_mail($email, $subject, $this->build_html($data, $host, $email, true), array_merge(['Content-Type: text/html; charset=UTF-8'], AlertRecipients::mail_headers($email))) && $all_sent;
        }

        return $all_sent;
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
        $since = gmdate('Y-m-d H:i:s', time() - WEEK_IN_SECONDS);

        // Event names spelled as they are actually logged. The Pro version of
        // this report counted 'file_scan_complete' and 'file_suspicious',
        // neither of which is ever written, so those figures read zero on every
        // site for as long as the report has existed.
        // phpcs:disable WordPress.DB.DirectDatabaseQuery -- Aggregates over the plugin's own log; no caching layer applies to a weekly report.
        $totals = $wpdb->get_row(
            $wpdb->prepare(
                "SELECT
                    SUM(CASE WHEN event_type IN ('login_success','audit_login_success') THEN 1 ELSE 0 END) AS logins_ok,
                    SUM(CASE WHEN event_type = 'login_locked' THEN 1 ELSE 0 END) AS lockouts,
                    SUM(CASE WHEN event_type = 'file_scan_completed' THEN 1 ELSE 0 END) AS scans,
                    SUM(CASE WHEN event_type = 'malware_detected' THEN 1 ELSE 0 END) AS malware,
                    COUNT(*) AS total
                 FROM $table WHERE created_at >= DATE_SUB(%s, INTERVAL 7 DAY)",
                $now
            ),
            ARRAY_A
        );
        // phpcs:enable WordPress.DB.DirectDatabaseQuery

        $totals = is_array($totals) ? $totals : [];

        // The lists, from the same rows, so a figure and the table under it cannot disagree.
        $events = ReportData::attacks($since);
        $logins = ReportData::failed_logins($since, 10);
        $files  = ReportData::changed_files($since, 10);

        $totals['blocked']       = ReportData::total($events);
        $totals['logins_failed'] = $logins['total'];
        $totals['files_changed'] = count($files['rows']) + $files['more'];

        return [
            'from'      => gmdate('Y-m-d', strtotime('-7 days')),
            'to'        => gmdate('Y-m-d'),
            'totals'    => $totals,
            'events'    => $events,
            'addresses' => ReportData::top_addresses($events, 10),
            'hidden'    => ReportData::unresolved($events),
            'countries' => ReportData::top_countries($events, 10),
            'reasons'   => ReportData::top_reasons($events, 10),
            'recent'    => ReportData::recent($events, 10),
            'logins'    => $logins,
            'files'     => $files,
            'updates'   => $this->updates_needed(),
            // Failures of the plugin's own machinery. No alert mail takes them,
            // so this is the one place they are named.
            'problems'  => ReportData::operational_problems($since),
            // A report that reads "nothing happened" while the scheduler is dead
            // is the worst thing this mail can say: nothing happened because
            // nothing ran. It goes above the figures, not below them.
            'cron'      => CronHealth::report(),
        ];
    }

    /**
     * Plugins and themes with an update waiting, from what WordPress already knows.
     *
     * @return array<int, array{kind: string, name: string, version: string}>
     * @since  3.11.0
     */
    private function updates_needed(): array
    {
        $out = [];

        foreach (['plugin' => 'update_plugins', 'theme' => 'update_themes'] as $kind => $transient) {
            $info = get_site_transient($transient);

            foreach ((array) ($info->response ?? []) as $key => $item) {
                $item = (array) $item;
                $slug = (string) ($item['slug'] ?? $item['theme'] ?? dirname((string) $key));

                $out[] = [
                    'kind'    => $kind,
                    'name'    => '' !== $slug && '.' !== $slug ? $slug : (string) $key,
                    'version' => (string) ($item['new_version'] ?? ''),
                ];
            }
        }

        return $out;
    }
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
        return MailLayout::brand();
    }

    /**
     * @param array  $data      The gathered figures.
     * @param string $host      The site's host name.
     * @param string $recipient The address this copy goes to.
     * @return string
     * @since  3.3.15
     */
    private function build_html(array $data, string $host, string $recipient, bool $test = false): string
    {
        // Whoever builds the data (a filter, a test) need not know every list; what is missing is empty.
        $data += [
            'totals'    => [],
            'addresses' => [],
            'hidden'    => 0,
            'countries' => [],
            'reasons'   => [],
            'recent'    => [],
            'logins'    => ['rows' => [], 'total' => 0],
            'files'     => ['rows' => [], 'more' => 0],
            'updates'   => [],
            'problems'  => [],
            'cron'      => [],
        ];

        $t     = $data['totals'];
        $brand = $this->branding();
        $body  = '';

        if ($test) {
            $body .= MailLayout::notice(
                __('This is a test', 'forge12-security'),
                __('Sent from the settings with the figures of the last seven days. The weekly report looks like this.', 'forge12-security')
            );
        }

        if ('critical' === ($data['cron']['state'] ?? '')) {
            $body .= MailLayout::notice(
                __('Scheduled work is not running on this site', 'forge12-security'),
                (string) $data['cron']['summary'] . ' ' . __('Everything below was measured, but nothing scheduled — scans, cleanups, this report — is happening on time until a server cron calls wp-cron.php.', 'forge12-security'),
                'critical'
            );
        }

        if ((int) ($t['total'] ?? 0) === 0) {
            $body .= MailLayout::paragraph(__('Nothing happened this week that was worth recording. That is the result you want.', 'forge12-security'));
        }

        $body .= MailLayout::tiles([
            __('Requests blocked', 'forge12-security') => (int) ($t['blocked'] ?? 0),
            __('Failed logins', 'forge12-security')    => (int) ($t['logins_failed'] ?? 0),
            __('Malware found', 'forge12-security')    => (int) ($t['malware'] ?? 0),
            __('Files changed', 'forge12-security')    => (int) ($t['files_changed'] ?? 0),
        ]);

        // Top addresses. The country column is there only where something records one.
        $has_country = [] !== array_filter(array_column($data['addresses'], 'country'));

        if ([] !== $data['addresses']) {
            $rows = [];

            foreach ($data['addresses'] as $r) {
                $row = [$r['address']];

                if ($has_country) {
                    $row[] = '' !== $r['country'] ? ReportData::country_name($r['country']) : '-';
                }

                $row[] = (string) $r['count'];
                $rows[] = $row;
            }

            $head  = $has_country
                ? [__('Address', 'forge12-security'), __('Country', 'forge12-security'), __('Blocked', 'forge12-security')]
                : [__('Address', 'forge12-security'), __('Blocked', 'forge12-security')];
            $align = $has_country ? ['left', 'left', 'right'] : ['left', 'right'];

            $body .= MailLayout::heading(__('Top 10 addresses turned away', 'forge12-security'))
                . MailLayout::table($head, $rows, $align, [true]);
        }

        if ((int) $data['hidden'] > 0) {
            $body .= MailLayout::paragraph(
                sprintf(
                    /* translators: %d: number of addresses that cannot be shown */
                    _n(
                        '%d further address is counted but cannot be shown: this site stores addresses hashed, which cannot be reversed.',
                        '%d further addresses are counted but cannot be shown: this site stores addresses hashed, which cannot be reversed.',
                        (int) $data['hidden'],
                        'forge12-security'
                    ),
                    (int) $data['hidden']
                ),
                true
            );
        }

        if ([] !== $data['countries']) {
            $rows = [];

            foreach ($data['countries'] as $r) {
                $rows[] = [ReportData::country_name($r['country']), (string) $r['addresses'], (string) $r['count']];
            }

            $body .= MailLayout::heading(__('Top 10 countries turned away', 'forge12-security'))
                . MailLayout::table([__('Country', 'forge12-security'), __('Addresses', 'forge12-security'), __('Blocked', 'forge12-security')], $rows, ['left', 'right', 'right']);
        }

        if ([] !== $data['logins']['rows']) {
            $rows = [];

            foreach ($data['logins']['rows'] as $r) {
                $rows[] = [$r['name'], (string) $r['attempts'], $r['exists'] ? __('Yes', 'forge12-security') : __('No', 'forge12-security')];
            }

            $body .= MailLayout::heading(__('Top 10 failed sign-ins', 'forge12-security'))
                . MailLayout::table([__('User name', 'forge12-security'), __('Attempts', 'forge12-security'), __('Existing user', 'forge12-security')], $rows, ['left', 'right', 'left']);
        }

        if ([] !== $data['reasons']) {
            $rows = [];

            foreach ($data['reasons'] as $r) {
                $rows[] = [$r['reason'], (string) $r['count']];
            }

            $body .= MailLayout::heading(__('Top 10 attacks turned away', 'forge12-security'))
                . MailLayout::table([__('Kind', 'forge12-security'), __('Blocked', 'forge12-security')], $rows, ['left', 'right']);
        }

        if ([] !== $data['recent']) {
            $rows = [];

            foreach ($data['recent'] as $r) {
                $who    = '' !== $r['address'] ? $r['address'] : '-';
                $who   .= '' !== $r['country'] ? ' (' . ReportData::country_name($r['country']) . ')' : '';
                $rows[] = [ReportData::local_time($r['at']), $who, $r['reason']];
            }

            $body .= MailLayout::heading(__('Recent attacks turned away', 'forge12-security'))
                . MailLayout::table([__('Time', 'forge12-security'), __('Address', 'forge12-security'), __('Reason', 'forge12-security')], $rows);

            $more = max(0, (int) ($t['blocked'] ?? 0) - array_sum(array_column($data['recent'], 'weight')));

            if ($more > 0) {
                $body .= MailLayout::paragraph(
                    /* translators: %d: number of further attacks */
                    sprintf(_n('and %d further attack', 'and %d further attacks', $more, 'forge12-security'), $more),
                    true
                );
            }
        }

        if ([] !== $data['files']['rows']) {
            $rows = [];

            foreach ($data['files']['rows'] as $r) {
                $rows[] = [ReportData::local_time($r['at']), $r['file']];
            }

            $body .= MailLayout::heading(__('Recently changed files', 'forge12-security'))
                . MailLayout::table([__('Changed', 'forge12-security'), __('File', 'forge12-security')], $rows, [], [false, true]);

            if ((int) $data['files']['more'] > 0) {
                $body .= MailLayout::paragraph(
                    /* translators: %d: number of further files */
                    sprintf(_n('and %d further file', 'and %d further files', (int) $data['files']['more'], 'forge12-security'), (int) $data['files']['more']),
                    true
                );
            }

            $body .= MailLayout::paragraph(__('This list can contain updates of WordPress, plugins and themes, error logs, cache files and other ordinary changes.', 'forge12-security'), true);
        }

        if ([] !== $data['updates']) {
            $rows = [];

            foreach ($data['updates'] as $u) {
                $rows[] = [
                    'theme' === $u['kind'] ? __('Theme', 'forge12-security') : __('Plugin', 'forge12-security'),
                    $u['name'],
                    $u['version'],
                ];
            }

            $body .= MailLayout::heading(__('Updates waiting', 'forge12-security'))
                . MailLayout::table([__('Kind', 'forge12-security'), __('Name', 'forge12-security'), __('New version', 'forge12-security')], $rows);
        }

        if ([] !== $data['problems']) {
            $body .= MailLayout::heading(__('Operational problems', 'forge12-security'));

            foreach ($data['problems'] as $p) {
                $count = (int) $p['count'];

                $body .= MailLayout::paragraph(sprintf(
                    /* translators: 1: what failed, 2: how many times, 3: date and time of the most recent one */
                    _n('%1$s: %2$d time, most recent on %3$s', '%1$s: %2$d times, most recent on %3$s', $count, 'forge12-security'),
                    (string) $p['label'],
                    $count,
                    ReportData::local_time((string) $p['last'])
                ));
            }

            $body .= MailLayout::paragraph(__('Details are in the security log.', 'forge12-security'), true);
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
        $body .= (string) apply_filters('forge12_security/report/sections', '', $data);

        $body .= MailLayout::button(admin_url('admin.php?page=f12-security'), __('Open the dashboard', 'forge12-security'));

        return MailLayout::page(
            $brand,
            __('Weekly report', 'forge12-security'),
            $host . ' — ' . $data['from'] . ' ' . __('to', 'forge12-security') . ' ' . $data['to'],
            $body,
            AlertRecipients::unsubscribe_url($recipient),
            __('No longer responsible for this site? Stop receiving these reports.', 'forge12-security')
        );
    }
}

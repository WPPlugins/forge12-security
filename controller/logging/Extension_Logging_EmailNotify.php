<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\AlertQueue;
use Forge12\Security\Core\AlertRecipients;
use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;

/**
 * The one place this plugin sends alert mail from.
 *
 * Events are collected for a short while and go out as a single message that
 * says what happened and how often, rather than one message per event. A scan
 * finds nine things at once, and nine mails about one scan is how a mailbox
 * learns to ignore this plugin.
 *
 * Other channels — Slack, Telegram, whatever an add-on brings — receive the
 * same batch through `forge12_security/alerts/dispatch` instead of listening
 * to the raw event themselves. Two listeners on the raw event is how this site
 * came to send two mails for every finding, in two different layouts.
 *
 * @since 3.0.0
 */
class Extension_Logging_EmailNotify extends BaseControllerComponent
{
    /**
     * The cron hook that sends whatever has collected.
     */
    private const FLUSH_HOOK = 'f12sec_alert_batch';

    /**
     * How long events are collected before the mail goes out, in seconds.
     *
     * Long enough that one scan produces one mail, short enough that nobody
     * waits for news. Mail is not a real-time channel; a site that needs
     * seconds needs the monitoring connector, not an inbox.
     */
    private const DEFAULT_WINDOW = 300;

    /**
     * How long a running scan may keep criticals waiting, in seconds.
     *
     * A ceiling, not a duration: the scan lifts the hold itself when it
     * finishes. This is for when it never does — the process is killed, the
     * host cuts the request, the walk dies on a file. Without it, a scan that
     * died in its first minute would mute every critical alert on the site
     * until somebody noticed, which is worse than the noise this ends.
     */
    private const SCAN_HOLD = 1800;

    /**
     * Register the collector, the sender and the unsubscribe link.
     *
     * @return void
     * @since  3.0.0
     */
    public function on_init(): void
    {
        add_action('forge12_security/event_logged', [$this, 'maybe_notify'], 10, 4);
        // `flush_if_due`, not `send_batch`: the booking may have been made
        // before a scan started, and a flush that fires mid-walk would cut the
        // report in half and mail the first part.
        add_action(self::FLUSH_HOOK, [$this, 'flush_if_due']);
        add_action('init', [$this, 'maybe_handle_unsubscribe']);

        // A third way out, and the one that does not depend on anything.
        // WP-Cron needs an HTTP request to wp-cron.php that many hosts never
        // make, and the next-event flush needs a next event — on a quiet site
        // there may not be one for days. An administrator opening any admin
        // page is a request that provably happened.
        add_action('admin_init', [$this, 'flush_if_due']);

        // A scan finds in bulk, and nearly everything it finds is critical.
        // Without this, the immediate-send rule below turns one walk into one
        // mail per finding — the exact pile the batching was built to end,
        // reached by the one route that skipped it.
        add_action('forge12_security/scanner/scan_started', [$this, 'hold_for_scan']);
        add_action('forge12_security/scanner/scan_completed', [$this, 'release_after_scan']);
        add_action('forge12_security/scanner/scan_failed', [$this, 'release_after_scan']);

        /**
         * Anything else that finds in bulk can ask for the same restraint.
         *
         * The file and malware walks announce themselves through the
         * scanner lifecycle above, which carries meaning beyond alerts — a
         * listener resets its inventory on it, another mirrors the scan
         * status. A run that only wants its findings collected says so
         * here instead: the database walk in the Pro add-on goes through
         * its tables in chunks over cron, a row at a time, and without
         * this its findings arrive in as many mails as the walk has
         * windows. Every hold must be matched by a release; the ceiling in
         * AlertQueue::hold() is what happens when it is not.
         *
         * @since 3.3.37
         */
        add_action('forge12_security/alerts/hold', [$this, 'hold_for_scan']);
        add_action('forge12_security/alerts/release', [$this, 'release_after_scan']);
    }

    /**
     * Collect an event if it is worth telling anybody about.
     *
     * @param string $event_type  The event type identifier.
     * @param string $severity    'info', 'warning', 'high' or 'critical'.
     * @param string $description Human-readable description of the event.
     * @param array  $details     Optional additional event details.
     * @return void
     * @since  3.0.0
     */
    public function maybe_notify(string $event_type, string $severity, string $description, array $details = []): void
    {
        $settings = Forge12_Security::getInstance()->get_settings();

        if (!$this->has_channel($settings)) {
            return;
        }

        if (!$this->should_notify($event_type, $severity, $settings, $details)) {
            return;
        }

        AlertQueue::add($event_type, $severity, $description, $details);

        // While a scan runs, nothing leaves — not on severity, not on the
        // window running out. This is not news arriving one piece at a time,
        // it is a report being written, and a walk over a large installation
        // takes longer than any collecting window. Both rules below would cut
        // it into pieces and mail them: the first after the first finding, the
        // second every five minutes for as long as the walk lasts.
        //
        // The scan sends the whole thing itself when it reports done. The
        // booking here is the safety net for a walk that never gets there.
        $held_until = AlertQueue::held_until();

        if ($held_until > 0) {
            $this->schedule_flush($held_until);

            return;
        }

        // A backdoor on disk is not news that waits five minutes. Anything
        // critical goes out at once, and takes whatever else has collected with
        // it — the reader gets the worst finding and its context in one message
        // rather than one now and the rest later.
        if ('critical' === $severity) {
            $this->send_batch();
            return;
        }

        $window = $this->window($settings);

        if (AlertQueue::age() >= $window) {
            $this->send_batch();
            return;
        }

        $this->schedule_flush(time() + $window);
    }

    /**
     * Send the batch if it has been waiting longer than the window.
     *
     * @return void
     * @since  3.3.15
     */
    public function flush_if_due(): void
    {
        if (0 === AlertQueue::count()) {
            return;
        }

        $held_until = AlertQueue::held_until();

        if ($held_until > 0) {
            // Mid-scan. Sending now would split one walk across two mails and
            // leave the second half to whatever happens to fire next.
            $this->schedule_flush($held_until);

            return;
        }

        $window = $this->window(Forge12_Security::getInstance()->get_settings());
        $age    = AlertQueue::age();

        if ($age < $window) {
            // Too early — an admin page load, or a booking made for a hold that
            // has since lifted. Put it back on the books for the rest of the
            // window rather than leaving the batch without a way out.
            $this->schedule_flush(time() + ($window - $age));

            return;
        }

        $this->send_batch();
    }

    /**
     * Send everything collected as one message.
     *
     * @return void
     * @since  3.3.15
     */
    public function send_batch(): void
    {
        $batch  = AlertQueue::take();
        $events = (array) ($batch['events'] ?? []);

        if (empty($events)) {
            return;
        }

        $app       = Forge12_Security::getInstance();
        $settings  = $app->get_settings();
        $recipients = AlertRecipients::active((string) ($settings['notification_email'] ?? ''));

        $groups   = AlertQueue::group($events);
        $overflow = (int) ($batch['overflow'] ?? 0);
        $subject  = $this->build_subject($groups, count($events) + $overflow);

        foreach ($recipients as $email) {
            wp_mail(
                $email,
                $subject,
                $this->build_email_body($groups, $overflow, $email),
                array_merge(['Content-Type: text/html; charset=UTF-8'], AlertRecipients::mail_headers($email))
            );
        }

        /**
         * Fires once per batch, for channels other than email.
         *
         * Add-ons listen here rather than to the raw event, so everything that
         * reports gets the same grouped picture and the same restraint.
         *
         * @param array  $groups   Events grouped by type, worst severity first.
         * @param int    $overflow How many events are counted but not listed.
         * @param string $subject  The one-line summary used as the mail subject.
         * @since 3.3.15
         */
        do_action('forge12_security/alerts/dispatch', $groups, $overflow, $subject);
    }

    /**
     * Take an address off the list when an unsubscribe link is followed.
     *
     * @return void
     * @since  3.3.15
     */
    public function maybe_handle_unsubscribe(): void
    {
        // The token in the link is the credential; the reader has no session,
        // so there is no nonce to check. What keeps link scanners out is that
        // only a POST changes anything.
        // phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.NonceVerification.Missing
        $token = isset($_POST[AlertRecipients::QUERY_ARG]) ? sanitize_text_field(wp_unslash($_POST[AlertRecipients::QUERY_ARG])) : '';
        if ('' === $token) {
            $token = isset($_GET[AlertRecipients::QUERY_ARG]) ? sanitize_text_field(wp_unslash($_GET[AlertRecipients::QUERY_ARG])) : '';
        }
        if ('' === $token) {
            return;
        }

        $method    = isset($_SERVER['REQUEST_METHOD']) ? strtoupper(sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD']))) : 'GET';
        $confirmed = isset($_POST['f12sec_unsubscribe_confirm']) && '1' === sanitize_text_field(wp_unslash($_POST['f12sec_unsubscribe_confirm']));
        // RFC 8058: the mail client posts "List-Unsubscribe=One-Click".
        $one_click = isset($_POST['List-Unsubscribe']) && 'One-Click' === sanitize_text_field(wp_unslash($_POST['List-Unsubscribe']));
        // phpcs:enable

        $email = AlertRecipients::lookup($token);

        if (null === $email) {
            wp_die(
                esc_html__('This unsubscribe link is no longer valid. It may already have been used. Ask an administrator of the site to remove your address.', 'forge12-security'),
                esc_html__('Security alerts', 'forge12-security'),
                ['response' => 200, 'back_link' => false]
            );
        }

        if ('POST' !== $method || (!$confirmed && !$one_click)) {
            $this->render_unsubscribe_confirmation($token, $email);
            return;
        }

        AlertRecipients::unsubscribe($token);
        $this->announce_unsubscribe($email);

        wp_die(
            esc_html(
                sprintf(
                    /* translators: %s: the email address */
                    __('%s will not receive security alerts from this site any more. An administrator can undo this under Forge12 Security, Settings, Notifications.', 'forge12-security'),
                    $email
                )
            ),
            esc_html__('Security alerts', 'forge12-security'),
            ['response' => 200, 'back_link' => false]
        );
    }

    /**
     * Show the page that asks before anything is changed.
     *
     * A GET never unsubscribes: mail gateways open every link in a message
     * before the person does. The form posts the token back.
     *
     * @param string $token The token from the link.
     * @param string $email The address it belongs to.
     * @return void
     */
    private function render_unsubscribe_confirmation(string $token, string $email): void
    {
        $action = add_query_arg(AlertRecipients::QUERY_ARG, $token, home_url('/'));

        $html = '<p>' . esc_html(
            sprintf(
                /* translators: %s: the email address */
                __('Stop sending security alerts from this site to %s?', 'forge12-security'),
                $email
            )
        ) . '</p>'
            . '<form method="post" action="' . esc_url($action) . '">'
            . '<input type="hidden" name="' . esc_attr(AlertRecipients::QUERY_ARG) . '" value="' . esc_attr($token) . '" />'
            . '<input type="hidden" name="f12sec_unsubscribe_confirm" value="1" />'
            . '<p><button type="submit" class="button">' . esc_html__('Unsubscribe', 'forge12-security') . '</button></p>'
            . '</form>';

        wp_die(
            wp_kses(
                $html,
                [
                    'p'      => [],
                    'form'   => ['method' => true, 'action' => true],
                    'input'  => ['type' => true, 'name' => true, 'value' => true],
                    'button' => ['type' => true, 'class' => true],
                ]
            ),
            esc_html__('Security alerts', 'forge12-security'),
            ['response' => 200, 'back_link' => false]
        );
    }

    /**
     * Tell the rest of the list that an address left it.
     *
     * The others get a short mail; when nobody is left the site has gone silent, which
     * is logged as a warning so the dashboard shows it.
     *
     * @param string $email The address that unsubscribed.
     * @return void
     */
    private function announce_unsubscribe(string $email): void
    {
        $settings  = Forge12_Security::getInstance()->get_settings();
        $remaining = AlertRecipients::active((string) ($settings['notification_email'] ?? ''));

        do_action(
            'forge12_security/log',
            'alert_unsubscribed',
            empty($remaining)
                ? sprintf(
                    /* translators: %s: the email address */
                    __('Security alerts unsubscribed for %s. No address receives alert mail any more.', 'forge12-security'),
                    $email
                )
                : sprintf(
                    /* translators: %s: the email address */
                    __('Security alerts unsubscribed for %s', 'forge12-security'),
                    $email
                ),
            empty($remaining) ? 'warning' : 'info',
            ['email' => $email]
        );

        if (empty($remaining)) {
            return;
        }

        $site    = wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES);
        $subject = sprintf(
            /* translators: %s: site name */
            __('[%s] An address left the security alerts', 'forge12-security'),
            $site
        );
        $body = sprintf(
            /* translators: 1: the email address, 2: site address */
            __("%1\$s has unsubscribed from the security alerts of %2\$s and will not receive them any more.\n\nIf that was not intended, an administrator can undo it under Forge12 Security, Settings, Notifications.", 'forge12-security'),
            $email,
            home_url('/')
        );

        foreach ($remaining as $recipient) {
            wp_mail($recipient, $subject, $body);
        }
    }

    /**
     * Hold everything back for as long as a scan is running.
     *
     * Both scanners fire this hook, and a walk that pauses at the time guard
     * fires it again on every continuation. Refreshing the ceiling each time
     * is deliberate: a long scan keeps its hold, a dead one loses it.
     *
     * @return void
     * @since  3.3.37
     */
    public function hold_for_scan(): void
    {
        AlertQueue::hold(self::SCAN_HOLD);
    }

    /**
     * Send the scan's findings, all of them, as one message.
     *
     * Runs on the failed path too. A scan that stopped halfway still found
     * what it found on the way, and holding those back because the walk never
     * reached the end is the one outcome nobody wants.
     *
     * @return void
     * @since  3.3.37
     */
    public function release_after_scan(): void
    {
        AlertQueue::release();

        $this->send_batch();
    }

    /**
     * Whether anybody would receive a batch if one went out now.
     *
     * Until 3.7.10 an empty address field ended collection outright, so a
     * site that reported to Slack or Telegram only and left the mail field
     * blank never heard of anything: those channels listen to the batch, and
     * no batch was ever made. There is still no fallback to the site's admin
     * address. On a site an agency looks after that is the customer, and
     * nobody asked them.
     *
     * @param array $settings The plugin settings.
     * @return bool
     * @since  3.7.10
     */
    private function has_channel(array $settings): bool
    {
        if (!empty(AlertRecipients::active((string) ($settings['notification_email'] ?? '')))) {
            return true;
        }

        /**
         * Whether a channel other than email is set up to receive alerts.
         *
         * Additive: consulted only when no address would get the mail, and a
         * listener can only add a channel, never remove the email one.
         *
         * @param bool  $has_channel False on entry.
         * @param array $settings    The plugin settings.
         * @since 3.7.10
         */
        return (bool) apply_filters('forge12_security/alerts/has_channel', false, $settings);
    }

    /**
     * Book the flush for a moment, unless one is already on the books.
     *
     * @param int $timestamp When the batch should go out.
     * @return void
     * @since  3.3.37
     */
    private function schedule_flush(int $timestamp): void
    {
        if (wp_next_scheduled(self::FLUSH_HOOK)) {
            return;
        }

        wp_schedule_single_event(max($timestamp, time() + 1), self::FLUSH_HOOK);
    }

    /**
     * How long to collect before sending, in seconds.
     *
     * @param array $settings The plugin settings.
     * @return int
     * @since  3.3.15
     */
    private function window(array $settings): int
    {
        $minutes = (int) ($settings['notification_batch_minutes'] ?? 0);

        if ($minutes <= 0) {
            return self::DEFAULT_WINDOW;
        }

        // A floor, because a one-second window is the old behaviour wearing a
        // different name: one mail per event.
        return max(60, $minutes * MINUTE_IN_SECONDS);
    }

    /**
     * Determine whether a given event should be collected.
     *
     * @param string $event_type The event type identifier.
     * @param string $severity   The event severity level.
     * @param array  $settings   The plugin settings array.
     * @param array  $details    Additional event details.
     * @return bool True if the event belongs in the next alert.
     * @since  3.0.0
     */
    private function should_notify(string $event_type, string $severity, array $settings, array $details = []): bool
    {
        // An unsubscribe is logged, not mailed about. Telling the list that
        // somebody left the list is exactly the noise this is meant to end.
        if ('alert_unsubscribed' === $event_type) {
            return false;
        }

        // The vulnerability lookup logs what is still true on every run, daily
        // and in every full scan. The first finding was mailed; repeating it
        // at each run only teaches people to ignore the mail. Checked before
        // severity, or a known CVE would still go out every day.
        if ('vulnerability_detected' === $event_type && !empty($details['already_reported'])) {
            return false;
        }

        // "Critical only", as the first-run question proposes. A scan that
        // stopped before it finished is not a finding but a report that there
        // will be none, and is kept.
        if ('critical' === ($settings['notification_min_severity'] ?? 'high')
            && 'critical' !== $severity
            && 'file_scan_failed' !== $event_type
        ) {
            return false;
        }

        if (in_array($severity, ['critical', 'high'], true)) {
            return true;
        }

        // Except as information. "Not listed on WordPress.org" is logged under
        // the same event type, deliberately as info, for every premium and
        // private plugin on every run — mailing it anyway sent the same list
        // several times a day with no switch to stop it.
        if (in_array($event_type, ['malware_detected', 'vulnerability_detected'], true)) {
            return 'info' !== $severity;
        }

        if (in_array($event_type, ['waf_blocked', 'ip_block_created', 'rate_limited', 'rate_limited_crawler', 'rate_limited_404', 'country_blocked'], true)) {
            return !empty($settings['notification_on_block']);
        }

        if (in_array($event_type, ['file_scan_completed', 'db_scan_completed'], true)) {
            if (empty($settings['notification_on_scan_changes'])) {
                return false;
            }

            $issues = (int) ($details['issues_count'] ?? $details['issues_found'] ?? $details['issues'] ?? 0);
            $issues += (int) ($details['modified'] ?? 0) + (int) ($details['added'] ?? 0) + (int) ($details['suspicious'] ?? 0);

            return $issues > 0;
        }

        if ('file_scan_failed' === $event_type) {
            return true;
        }

        return false;
    }

    /**
     * The one line that has to survive being read on a phone.
     *
     * Leads with the product, because that is what the reader is filtering on,
     * then what happened in words, then which site. The event key — the
     * `malware_detected` that used to be the whole subject — is for the log.
     *
     * @param array $groups Grouped events, worst first.
     * @param int   $total  How many events the batch covers.
     * @return string
     * @since  3.3.15
     */
    private function build_subject(array $groups, int $total): string
    {
        $host  = wp_parse_url(home_url(), PHP_URL_HOST) ?: get_bloginfo('name');
        $first = key($groups);
        $lead  = $this->label((string) $first);
        $kinds = count($groups);

        if ($kinds > 1) {
            $headline = sprintf(
                /* translators: 1: what the worst finding was, 2: how many other kinds of finding there were */
                _n('%1$s and %2$d other issue', '%1$s and %2$d other issues', $kinds - 1, 'forge12-security'),
                $lead,
                $kinds - 1
            );
        } elseif ($total > 1) {
            $headline = sprintf(
                /* translators: 1: what was found, 2: how many times */
                _n('%1$s (%2$d time)', '%1$s (%2$d times)', (int) $total, 'forge12-security'),
                $lead,
                $total
            );
        } else {
            $headline = $lead;
        }

        return sprintf(
            /* translators: 1: what happened, 2: the site's host name */
            __('[Forge12 Security] %1$s on %2$s', 'forge12-security'),
            $headline,
            $host
        );
    }

    /**
     * A human name for an event type.
     *
     * @param string $event_type The event type identifier.
     * @return string
     * @since  3.3.15
     */
    private function label(string $event_type): string
    {
        $labels = [
            'malware_detected'       => __('Malware found', 'forge12-security'),
            'vulnerability_detected' => __('Vulnerable plugin or theme', 'forge12-security'),
            'file_modified'          => __('A file was changed', 'forge12-security'),
            'own_file_modified'      => __('Forge12 Security itself was changed', 'forge12-security'),
            'own_file_unexpected'    => __('A file was added to Forge12 Security', 'forge12-security'),
            'unpublished_file_modified' => __('A file changed that nothing can vouch for', 'forge12-security'),
            'file_guard_alert'       => __('An unexpected PHP file ran', 'forge12-security'),
            'file_guard_unverifiable' => __('File Guard could not check a file', 'forge12-security'),
            'db_suspicious'          => __('Suspicious database content', 'forge12-security'),
            'waf_blocked'            => __('Request blocked by the firewall', 'forge12-security'),
            'ip_block_created'       => __('Address blocked', 'forge12-security'),
            'ip_blocked'             => __('Request from a blocked address', 'forge12-security'),
            'rate_limited'           => __('Address rate limited', 'forge12-security'),
            'rate_limited_crawler'   => __('Verified crawler over the rate limit (not blocked)', 'forge12-security'),
            'rate_limited_404'       => __('Address rate limited after too many 404s', 'forge12-security'),
            'country_blocked'        => __('Request blocked by country', 'forge12-security'),
            'login_locked'           => __('Login locked after failed attempts', 'forge12-security'),
            'file_scan_completed'    => __('Scan found changes', 'forge12-security'),
            'db_scan_completed'      => __('Database scan found changes', 'forge12-security'),
            'file_scan_failed'       => __('A scan stopped before it finished', 'forge12-security'),
            'safe_browsing_flagged'  => __('Flagged by Google Safe Browsing', 'forge12-security'),
        ];

        if (isset($labels[$event_type])) {
            return $labels[$event_type];
        }

        // Unknown keys still have to read as something: audit_security_malware
        // becomes "Audit security malware" rather than being shown raw.
        return ucfirst(str_replace('_', ' ', $event_type));
    }

    /**
     * Build the HTML body for one batch.
     *
     * @param array  $groups    Grouped events, worst first.
     * @param int    $overflow  Events counted but not listed.
     * @param string $recipient The address this copy goes to.
     * @return string
     * @since  3.0.0
     */
    private function build_email_body(array $groups, int $overflow, string $recipient): string
    {
        $colors = [
            'info'     => '#2271b1',
            'warning'  => '#dba617',
            'high'     => '#d63638',
            'critical' => '#8b0000',
        ];

        $worst = (string) (reset($groups)['severity'] ?? 'info');
        $color = $colors[$worst] ?? '#2271b1';
        $host  = wp_parse_url(home_url(), PHP_URL_HOST) ?: get_bloginfo('name');
        $admin = admin_url('admin.php?page=f12-security#/logs');

        $rows = '';
        foreach ($groups as $type => $group) {
            $badge = $colors[$group['severity']] ?? '#2271b1';

            $samples = '';
            foreach ($group['samples'] as $sample) {
                $samples .= '<div style="color:#50575e;font-size:13px;padding:2px 0;">'
                    . esc_html((string) ($sample['description'] ?? ''))
                    . '</div>';
            }

            if ($group['count'] > count($group['samples'])) {
                $samples .= '<div style="color:#a7aaad;font-size:13px;padding:2px 0;">'
                    . esc_html(sprintf(
                        /* translators: %d: how many further events of this kind there were */
                        _n('and %d more of the same kind', 'and %d more of the same kind', $group['count'] - count($group['samples']), 'forge12-security'),
                        $group['count'] - count($group['samples'])
                    ))
                    . '</div>';
            }

            $rows .= '<tr>'
                . '<td style="padding:12px 0;border-bottom:1px solid #f0f0f0;">'
                . '<div style="font-weight:600;color:#1d2327;">'
                . esc_html($this->label((string) $type))
                . ' <span style="background:' . esc_attr($badge) . ';color:#fff;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:400;">'
                . esc_html((string) $group['count'])
                . '</span></div>'
                . $samples
                . '</td></tr>';
        }

        $overflow_note = '';
        if ($overflow > 0) {
            $overflow_note = '<p style="color:#a7aaad;font-size:13px;">'
                . esc_html(sprintf(
                    /* translators: %d: number of events not listed individually */
                    _n(
                        'A further %d event is counted here but not listed. The security log has all of them.',
                        'A further %d events are counted here but not listed. The security log has all of them.',
                        $overflow,
                        'forge12-security'
                    ),
                    $overflow
                ))
                . '</p>';
        }

        $unsubscribe = AlertRecipients::unsubscribe_url($recipient);

        return '<!DOCTYPE html>'
            . '<html><head><meta charset="UTF-8"></head>'
            . '<body style="font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,sans-serif;background:#f0f2f5;padding:20px;">'
            . '<div style="max-width:640px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,0.08);">'
            . '<div style="background:' . esc_attr($color) . ';padding:20px 24px;color:#fff;">'
            . '<div style="font-size:13px;opacity:.85;">Forge12 Security</div>'
            . '<h1 style="margin:4px 0 0;font-size:18px;">'
            . esc_html(sprintf(
                /* translators: %s: the site's host name */
                __('Security activity on %s', 'forge12-security'),
                $host
            ))
            . '</h1></div>'
            . '<div style="padding:8px 24px 24px;">'
            . '<table style="width:100%;border-collapse:collapse;">' . $rows . '</table>'
            . $overflow_note
            . '<div style="margin-top:24px;text-align:center;">'
            . '<a href="' . esc_url($admin) . '" style="display:inline-block;background:#2271b1;color:#fff;padding:10px 24px;border-radius:4px;text-decoration:none;font-weight:600;">'
            . esc_html__('View the security log', 'forge12-security')
            . '</a></div></div>'
            . '<div style="padding:16px 24px;text-align:center;color:#a7aaad;font-size:12px;border-top:1px solid #f0f0f0;">'
            . esc_html__('This is an automated message from Forge12 Security.', 'forge12-security') . '<br>'
            . '<a href="' . esc_url($unsubscribe) . '" style="color:#a7aaad;">'
            . esc_html__('No longer responsible for this site? Stop receiving these alerts.', 'forge12-security')
            . '</a>'
            . '</div></div></body></html>';
    }
}

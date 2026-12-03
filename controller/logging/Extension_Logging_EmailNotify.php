<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\AlertLabels;
use Forge12\Security\Core\AlertMail;
use Forge12\Security\Core\AlertQueue;
use Forge12\Security\Core\AlertRecipients;
use Forge12\Security\Core\AlertReport;
use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\PathMap;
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
     * What a finished scan says about itself: when it ran, how much it looked at.
     *
     * Context for the header of the next mail, never the reason for one.
     */
    private const CONTEXT_TYPES = ['file_scan_completed', 'db_scan_completed', 'malware_scan_completed'];

    /**
     * Where the findings a mail already reported are remembered.
     *
     * Per entry the file, and the content hash and level it was reported
     * with. Not autoloaded: it is read when a finding comes in.
     */
    public const REPORTED_OPTION = 'f12sec_alert_reported';

    /** How many reported findings are remembered. Past this the oldest go. */
    private const REPORTED_MAX = 500;

    /**
     * Findings a scan logs again on every run for as long as the file is there.
     *
     * Remembering them is what keeps the second scan from mailing the first
     * scan's backdoor again. The block list, a returned file or a File Guard
     * alert describe something that happened, not something that is there,
     * and are not on this list.
     */
    private const REPEATING_TYPES = [
        'malware_detected',
        'malware_behaviour_detected',
        'heuristic_detection',
        'file_modified',
        'own_file_modified',
        'own_file_unexpected',
        'unpublished_file_modified',
        'unpublished_core_file',
        'unpublished_package_file',
        'executable_in_data_dir',
    ];

    /** The detail key that carries a finding's memory entry through the queue. */
    private const MEMO_KEY = 'alert_memo';

    /**
     * After everything else a scan does when it completes.
     *
     * The block list is synced on the same hook. When the mail left first, it
     * said "reported only" about a file the same scan blocked a moment later,
     * and the block followed as a mail of its own.
     */
    private const RELEASE_PRIORITY = 100;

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
        add_action('forge12_security/scanner/scan_started', [$this, 'note_scan_start']);
        add_action('forge12_security/scanner/scan_completed', [$this, 'release_after_scan'], self::RELEASE_PRIORITY);
        add_action('forge12_security/scanner/scan_failed', [$this, 'release_after_scan'], self::RELEASE_PRIORITY);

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
     * @param string $severity    'info', 'low', 'medium', 'warning', 'high' or 'critical'.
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

        switch (self::classify($event_type, $severity, $settings, $details)) {
            case 'event':
                $memo = self::memo_of($event_type, $severity, $details);

                // Reported before, and nothing about it has changed: the same
                // file, the same content, the same rule, no worse a verdict.
                // Counted for the next mail like any other known finding.
                if (null !== $memo && self::was_reported($memo)) {
                    AlertQueue::add_known(md5($memo['key']));
                    return;
                }

                if (null !== $memo) {
                    $details[self::MEMO_KEY] = $memo;
                }
                break;
            case 'known':
                // Counted for the next mail, never the reason for one.
                AlertQueue::add_known(md5($event_type . '|' . $description));
                return;
            case 'context':
                AlertQueue::add_context($event_type, $details);
                return;
            case 'counted':
                AlertQueue::add_counter('login_locked_unknown');
                return;
            default:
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
        //
        // So does a lockout of an account that exists: somebody who belongs
        // to the site may be standing in front of a locked door.
        if ('critical' === $severity || ('login_locked' === $event_type && !empty($details['account_exists']))) {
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
        // Nothing but context — a scan summary, known findings found again —
        // is no news. It is thrown away with the batch, not kept for a later
        // mail it would not describe.
        if (0 === AlertQueue::count()) {
            AlertQueue::discard_context();

            return;
        }

        $batch  = AlertQueue::take();
        $events = (array) ($batch['events'] ?? []);

        if (empty($events)) {
            return;
        }

        $app        = Forge12_Security::getInstance();
        $settings   = $app->get_settings();
        $recipients = AlertRecipients::active((string) ($settings['notification_email'] ?? ''));

        $groups   = AlertQueue::group($events);
        $overflow = (int) ($batch['overflow'] ?? 0);

        self::remember_reported($events);

        foreach ($recipients as $email) {
            // In the language of the account the address belongs to, or of
            // the site. A batch flushed on an admin page load would otherwise
            // arrive in whatever language that administrator had chosen.
            $this->in_locale($this->locale_for($email), function () use ($batch, $settings, $email): void {
                $report = AlertReport::build($batch, $settings);

                $this->deliver(
                    $email,
                    AlertMail::subject($report),
                    AlertMail::html($report, $email),
                    AlertMail::text($report, $email)
                );
            });
        }

        $report  = [];
        $subject = '';

        $this->in_locale(get_locale(), static function () use ($batch, $settings, &$report, &$subject): void {
            $report  = AlertReport::build($batch, $settings);
            $subject = AlertMail::subject($report);
        });

        /**
         * Fires once per batch, for channels other than email.
         *
         * Add-ons listen here rather than to the raw event, so everything that
         * reports gets the same grouped picture and the same restraint.
         *
         * @param array  $groups   Events grouped by type, worst severity first.
         * @param int    $overflow How many events are counted but not listed.
         * @param string $subject  The one-line summary used as the mail subject.
         * @param array  $report   Since 3.11.6: the same batch as the mail shows it, in the site language —
         *                         groups by severity with label, place, what was done and what to do per row,
         *                         the scan it came from, known findings and counted noise. See AlertReport::build().
         * @since 3.3.15
         */
        do_action('forge12_security/alerts/dispatch', $groups, $overflow, $subject, $report);
    }

    /**
     * Send one copy, with a plain-text part beside the HTML.
     *
     * wp_mail() has no argument for the plain-text part. It is set on the
     * mailer for this one message and taken off again straight after, or it
     * would be attached to the next mail anything else on the site sends.
     *
     * @param string $email   Recipient.
     * @param string $subject Subject.
     * @param string $html    HTML part.
     * @param string $text    Plain-text part.
     * @return void
     * @since  3.11.6
     */
    private function deliver(string $email, string $subject, string $html, string $text): void
    {
        $alt = static function ($phpmailer) use ($text): void {
            if (is_object($phpmailer)) {
                $phpmailer->AltBody = $text;
            }
        };

        add_action('phpmailer_init', $alt);

        try {
            wp_mail(
                $email,
                $subject,
                $html,
                array_merge(['Content-Type: text/html; charset=UTF-8'], AlertRecipients::mail_headers($email))
            );
        } finally {
            remove_action('phpmailer_init', $alt);
        }
    }

    /**
     * The language a copy for this address is written in.
     *
     * @param string $email Recipient.
     * @return string A locale such as de_DE.
     * @since  3.11.6
     */
    private function locale_for(string $email): string
    {
        $user = get_user_by('email', $email);

        return $user instanceof \WP_User ? get_user_locale($user) : get_locale();
    }

    /**
     * Run something in a language, and switch back afterwards.
     *
     * @param string   $locale The locale.
     * @param callable $build  What to run.
     * @return void
     * @since  3.11.6
     */
    private function in_locale(string $locale, callable $build): void
    {
        $switched = '' !== $locale && $locale !== determine_locale() && switch_to_locale($locale);

        try {
            $build();
        } finally {
            if ($switched) {
                restore_previous_locale();
            }
        }
    }

    /**
     * Note when a scan began, for the time the mail names.
     *
     * @return void
     * @since  3.11.6
     */
    public function note_scan_start(): void
    {
        if (!$this->has_channel(Forge12_Security::getInstance()->get_settings())) {
            return;
        }

        AlertQueue::mark_scan_started();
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
        self::forget_removed();
    }

    /**
     * What identifies a finding that repeats on every scan, and what it looked like.
     *
     * The key is the event type, the file and the rule: another rule on the
     * same file is another finding. The state is the file's content hash and
     * the level it was reported at, so a changed file or a worse verdict is
     * reported again. The stamp is the file's change time and inode: a file
     * deleted and dropped again with the same content before the next scan is
     * a new file, and reported again too.
     *
     * @param string $event_type The event type.
     * @param string $severity   As logged.
     * @param array  $details    The event details.
     * @return array{key: string, file: string, hash: string, stamp: string, level: string}|null Null when the finding does not repeat.
     * @since  3.11.6
     */
    private static function memo_of(string $event_type, string $severity, array $details): ?array
    {
        if (!in_array($event_type, self::REPEATING_TYPES, true)) {
            return null;
        }

        $file = is_scalar($details['file'] ?? null) ? (string) $details['file'] : '';

        if ('' === $file) {
            return null;
        }

        $rule     = is_scalar($details['rule'] ?? null) ? (string) $details['rule'] : '';
        $absolute = PathMap::to_absolute($file);
        $hash     = is_file($absolute) && is_readable($absolute) ? (string) md5_file($absolute) : '';
        $stamp    = '';

        if ('' !== $hash) {
            clearstatcache(true, $absolute);
            $stat  = @stat($absolute);
            $stamp = is_array($stat) ? $stat['ctime'] . ':' . $stat['ino'] : '';
        }

        return [
            'key'   => $event_type . '|' . $file . '|' . $rule,
            'file'  => $file,
            'hash'  => $hash,
            'stamp' => $stamp,
            'level' => AlertReport::level_of($event_type, $severity, $details),
        ];
    }

    /**
     * Whether a mail already reported this finding as it is now.
     *
     * @param array $memo As memo_of() returns it.
     * @return bool
     * @since  3.11.6
     */
    private static function was_reported(array $memo): bool
    {
        $reported = get_option(self::REPORTED_OPTION, []);
        $entry    = is_array($reported) ? ($reported[md5($memo['key'])] ?? null) : null;

        if (!is_array($entry)
            || (string) ($entry['hash'] ?? '') !== $memo['hash']
            || (string) ($entry['stamp'] ?? '') !== (string) ($memo['stamp'] ?? '')
        ) {
            return false;
        }

        $before = (string) ($entry['level'] ?? '');
        $rank   = AlertLabels::RANK;

        // A worse verdict is news; the same or a milder one is not.
        return isset($rank[$before], $rank[$memo['level']]) && $rank[$memo['level']] <= $rank[$before];
    }

    /**
     * Remember the repeating findings of a batch that is going out.
     *
     * @param array $events The events of the batch.
     * @return void
     * @since  3.11.6
     */
    private static function remember_reported(array $events): void
    {
        $reported = get_option(self::REPORTED_OPTION, []);
        $reported = is_array($reported) ? $reported : [];
        $changed  = false;

        foreach ($events as $event) {
            $memo = is_array($event) ? ($event['details'][self::MEMO_KEY] ?? null) : null;

            if (!is_array($memo) || !isset($memo['key'], $memo['file'], $memo['hash'], $memo['level'])) {
                continue;
            }

            $id = md5((string) $memo['key']);

            // Put at the end again, so the oldest entries are the first to go.
            unset($reported[$id]);
            $reported[$id] = [
                'file'  => (string) $memo['file'],
                'hash'  => (string) $memo['hash'],
                'stamp' => (string) ($memo['stamp'] ?? ''),
                'level' => (string) $memo['level'],
            ];
            $changed = true;
        }

        if (!$changed) {
            return;
        }

        if (count($reported) > self::REPORTED_MAX) {
            $reported = array_slice($reported, -self::REPORTED_MAX, null, true);
        }

        update_option(self::REPORTED_OPTION, $reported, false);
    }

    /**
     * Forget findings whose file is gone.
     *
     * A backdoor that was deleted and is dropped again with the same content
     * is news. Run at the end of each scan, when the walk has just looked.
     *
     * @return void
     * @since  3.11.6
     */
    private static function forget_removed(): void
    {
        $reported = get_option(self::REPORTED_OPTION, []);

        if (!is_array($reported) || empty($reported)) {
            return;
        }

        $kept = array_filter($reported, static function ($entry): bool {
            return is_array($entry)
                && '' !== (string) ($entry['file'] ?? '')
                && is_file(PathMap::to_absolute((string) $entry['file']));
        });

        if (count($kept) !== count($reported)) {
            update_option(self::REPORTED_OPTION, $kept, false);
        }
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
     * What to do with an event: send it, count it, keep it as context, or drop it.
     *
     * - event:   collected, and the reason a mail goes out.
     * - known:   a finding an earlier mail reported; counted, never a reason.
     * - context: what a finished scan says about itself; shown, never a reason.
     * - counted: a lockout for a user name nobody has; one number in the mail.
     * - skip:    not for the inbox.
     *
     * Information never sends a mail unless a switch the site ticked asks for
     * that kind of event (AlertReport::requested_by_switch()); the mail then
     * lists it for information. Before 3.11.6 a scan summary counted as
     * news whenever the scan found anything at all, known findings included,
     * so a site with one modified file got the same mail after every scan.
     *
     * @param string $event_type The event type identifier.
     * @param string $severity   As logged.
     * @param array  $settings   The plugin settings.
     * @param array  $details    The event details.
     * @return string event, known, context, counted or skip.
     * @since  3.11.6
     */
    public static function classify(string $event_type, string $severity, array $settings, array $details = []): string
    {
        // An unsubscribe is logged, not mailed about. Telling the list that
        // somebody left the list is exactly the noise this is meant to end.
        if ('alert_unsubscribed' === $event_type) {
            return 'skip';
        }

        if (in_array($event_type, self::CONTEXT_TYPES, true)) {
            return 'context';
        }

        // A scan that stopped before it finished is not a finding but a report
        // that there will be none. It is kept at every floor.
        if ('file_scan_failed' === $event_type) {
            return 'event';
        }

        if (!self::passes($event_type, $severity, $settings, $details)) {
            return 'skip';
        }

        // The vulnerability lookup logs what is still true on every run, daily
        // and in every full scan. The first finding was mailed; repeating it at
        // each run only teaches people to ignore the mail.
        if ('vulnerability_detected' === $event_type && !empty($details['already_reported'])) {
            return 'known';
        }

        // Somebody trying names that do not exist is password guessing, not a
        // person who forgot theirs. A number in the next mail is enough.
        if ('login_locked' === $event_type && array_key_exists('account_exists', $details) && empty($details['account_exists'])) {
            return 'counted';
        }

        return 'event';
    }

    /**
     * Whether an event is serious enough for the floor the site has chosen.
     *
     * @param string $event_type The event type identifier.
     * @param string $severity   As logged.
     * @param array  $settings   The plugin settings.
     * @param array  $details    The event details.
     * @return bool
     * @since  3.11.6
     */
    private static function passes(string $event_type, string $severity, array $settings, array $details): bool
    {
        $level = AlertReport::level_of($event_type, $severity, $details);

        // Changed files are what the "scan changes" switch is about.
        if ('file_modified' === $event_type && empty($settings['notification_on_scan_changes'])) {
            return false;
        }

        $floor = AlertReport::floor($settings);

        // Information only where a switch the site ticked asks for exactly
        // that kind of event, such as a verified crawler over the rate limit
        // under "notify on block". It is then listed for information, never
        // as an alarm. Everything else at info stays out: "not listed on
        // WordPress.org" is logged under the vulnerability event,
        // deliberately as info, for every premium plugin on every run.
        if ('info' === $level) {
            return 'critical' !== $floor && AlertReport::requested_by_switch($event_type, $settings);
        }

        // "Critical only", as the first-run question proposes. The type-specific
        // rules below do not override it.
        if ('critical' === $floor) {
            return 'critical' === $level;
        }

        if (AlertLabels::RANK[$level] >= AlertLabels::RANK['high']) {
            return true;
        }

        // Refused requests below high are their own switch, whatever the floor.
        if (in_array($event_type, AlertReport::TRAFFIC_TYPES, true)) {
            return !empty($settings['notification_on_block']);
        }

        // Medium and low are about findings. A failed password or a blocked
        // bot is logged as a warning too, and mailing every one of them is the
        // noise the floor is there to keep out.
        return AlertReport::is_finding($event_type) && AlertLabels::RANK[$level] >= AlertLabels::RANK[$floor];
    }

    /**
     * Whether an event belongs in the next alert.
     *
     * @param string $event_type The event type identifier.
     * @param string $severity   The event severity level.
     * @param array  $settings   The plugin settings array.
     * @param array  $details    Additional event details.
     * @return bool True if the event is collected as a reason to send.
     * @since  3.0.0
     */
    private function should_notify(string $event_type, string $severity, array $settings, array $details = []): bool
    {
        return 'event' === self::classify($event_type, $severity, $settings, $details);
    }
}

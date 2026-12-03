<?php
/**
 * @package Forge12Security
 * @since   3.11.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\AlertRecipients;
use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\MailLayout;
use Forge12\Security\Core\ReportData;
use Forge12\Security\Forge12_Security;

/**
 * The mail that says an attack is going on now.
 *
 * The weekly report looks back, an alert for a single finding looks at one
 * event. Neither says "far more requests than usual are being turned away this
 * very minute", which is the one thing an operator wants to hear while it can
 * still be acted on. This counts what the firewall refused in the last ten
 * minutes, and when that passes the operator's limit it sends one mail with the
 * kinds of attack, the addresses and the newest requests, then keeps quiet for
 * the operator's pause so a long attack is one mail and not hundreds.
 *
 * It is driven by the events themselves rather than by a schedule: an attack
 * is the one moment the site is certain to run PHP, while a cron that is not
 * running (which the weekly report warns about) would never send it.
 *
 * Like every alert it goes to the notification address only. Nothing falls
 * back to the administrator address, and with no address and no other channel
 * nothing is collected.
 *
 * @since 3.11.0
 */
class Extension_Logging_AttackAlert extends BaseControllerComponent
{
    /** Minutes the count looks back. */
    public const WINDOW_MINUTES = 10;

    /** Seconds between two evaluations, however many events arrive. */
    private const EVERY = 30;

    /** Option with the moment of the last alert. */
    private const STATE = 'f12sec_attack_alert_state';

    /** Option with the last count and when it was made; the badge in the interface reads it. */
    private const LEVEL = 'f12sec_attack_alert_level';

    /** Option that holds the claim while a mail is being built. */
    private const CLAIM = 'f12sec_attack_alert_claim';

    /**
     * Listen for events that turned a request away.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_action('forge12_security/event_logged', [$this, 'on_event'], 20, 2);
    }

    /**
     * An event was logged.
     *
     * @param string $event_type Event type.
     * @param string $severity   Severity (unused).
     * @return void
     */
    public function on_event(string $event_type, string $severity = ''): void
    {
        if (!in_array($event_type, ReportData::BLOCKED, true)) {
            return;
        }

        $app      = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['attack_alert_enabled']) || !$app->is_module_enabled('logging')) {
            return;
        }

        // Evaluated at most every half minute: an attack is hundreds of events a minute and the count need not be exact.
        if (false !== get_transient('f12sec_attack_check')) {
            return;
        }

        set_transient('f12sec_attack_check', 1, self::EVERY);

        $this->evaluate($settings);
    }

    /**
     * Count the last ten minutes and send the alert when it is due.
     *
     * @param array<string, mixed> $settings The plugin settings.
     * @return bool Whether a mail went out.
     */
    public function evaluate(array $settings): bool
    {
        $threshold = max(10, (int) ($settings['attack_alert_threshold'] ?? 100));
        $pause     = max(5, (int) ($settings['attack_alert_pause_minutes'] ?? 60)) * MINUTE_IN_SECONDS;
        $state     = get_option(self::STATE, []);
        $last      = is_array($state) ? (int) ($state['last'] ?? 0) : 0;

        // Counted first, whoever is told: the badge in the interface shows an attack that is going on
        // whether or not a mail is due, and a site with nobody to mail still wants to see it.
        $events = ReportData::attacks(gmdate('Y-m-d H:i:s', time() - self::WINDOW_MINUTES * MINUTE_IN_SECONDS), 5000);
        $count  = ReportData::total($events);

        update_option(self::LEVEL, ['at' => time(), 'count' => $count, 'threshold' => $threshold], false);

        if ($count < $threshold || time() - $last < $pause) {
            return false;
        }

        $recipients = AlertRecipients::active((string) ($settings['notification_email'] ?? ''));

        // Where there is nobody to tell, nothing is collected and nothing is stamped.
        if ([] === $recipients && !(bool) apply_filters('forge12_security/alerts/has_channel', false, $settings)) {
            return false;
        }

        if (!$this->claim()) {
            return false;
        }

        update_option(self::STATE, ['last' => time(), 'count' => $count], false);

        $host = wp_parse_url(home_url(), PHP_URL_HOST) ?: get_bloginfo('name');
        $data = [
            'host'      => $host,
            'count'     => $count,
            'usual'     => $this->usual($count),
            'events'    => $events,
            'reasons'   => ReportData::top_reasons($events, 5),
            'addresses' => ReportData::top_addresses($events, 5),
            'hidden'    => ReportData::unresolved($events),
            'countries' => ReportData::top_countries($events, 5),
            'recent'    => ReportData::recent($events, 10),
        ];

        /**
         * An attack alert is about to go out.
         *
         * Pro delivers it to Slack and Telegram from here.
         *
         * @since 3.11.0
         *
         * @param array<string, mixed> $data     What the alert says.
         * @param array<string, mixed> $settings The plugin settings.
         */
        do_action('forge12_security/attack_alert', $data, $settings);

        $subject = sprintf(
            /* translators: 1: the site's host name, 2: number of refused requests */
            _n('[Forge12 Security] Increased attack rate on %1$s: %2$d request turned away in ten minutes', '[Forge12 Security] Increased attack rate on %1$s: %2$d requests turned away in ten minutes', (int) $count, 'forge12-security'),
            $host,
            $count
        );

        foreach ($recipients as $email) {
            wp_mail($email, $subject, $this->html($data, $email), array_merge(['Content-Type: text/html; charset=UTF-8'], AlertRecipients::mail_headers($email)));
        }

        delete_option(self::CLAIM);

        return true;
    }

    /**
     * Whether an attack is going on, for the badge in the interface.
     *
     * Read from the count the last evaluation made. While requests are being turned away the count is renewed
     * at least every half minute; when they stop nothing renews it, and a count older than the window it looked
     * back over no longer says anything, so the badge goes by itself.
     *
     * @param array<string, mixed> $settings The plugin settings.
     * @return array{active: bool, count: int, threshold: int, window: int, updated: int}
     */
    public static function status(array $settings): array
    {
        $level     = get_option(self::LEVEL, []);
        $level     = is_array($level) ? $level : [];
        $at        = (int) ($level['at'] ?? 0);
        $count     = (int) ($level['count'] ?? 0);
        $threshold = max(10, (int) ($settings['attack_alert_threshold'] ?? 100));
        $fresh     = time() - $at <= self::WINDOW_MINUTES * MINUTE_IN_SECONDS;

        return [
            'active'    => !empty($settings['attack_alert_enabled']) && $fresh && $count >= $threshold,
            'count'     => $fresh ? $count : 0,
            'threshold' => $threshold,
            'window'    => self::WINDOW_MINUTES,
            'updated'   => $at,
        ];
    }

    /**
     * Send the alert now, as a test, to the addresses given.
     *
     * From what this site turned away in the last seven days; where that is nothing, with example figures,
     * and the mail says which. Nothing is stamped, nobody else is told (no channel, no hook) and the pause
     * of a real alert is not started.
     *
     * @param string[] $recipients Addresses.
     * @return bool Whether every copy was handed to the mail system.
     * @since  3.11.3
     */
    public function send_test(array $recipients): bool
    {
        $host   = wp_parse_url(home_url(), PHP_URL_HOST) ?: get_bloginfo('name');
        $events = ReportData::attacks(gmdate('Y-m-d H:i:s', time() - WEEK_IN_SECONDS), 5000);
        $real   = [] !== $events;

        if ($real) {
            $data = [
                'host'      => $host,
                'count'     => ReportData::total($events),
                'usual'     => 0,
                'events'    => $events,
                'reasons'   => ReportData::top_reasons($events, 5),
                'addresses' => ReportData::top_addresses($events, 5),
                'hidden'    => ReportData::unresolved($events),
                'countries' => ReportData::top_countries($events, 5),
                'recent'    => ReportData::recent($events, 10),
            ];
        } else {
            $data = [
                'host'      => $host,
                'count'     => 218,
                'usual'     => 7,
                'events'    => [],
                'reasons'   => [['reason' => __('Example rule', 'forge12-security'), 'count' => 150], ['reason' => __('Request limit', 'forge12-security'), 'count' => 68]],
                'addresses' => [['address' => '203.0.113.0/24', 'country' => '', 'count' => 200]],
                'hidden'    => 0,
                'countries' => [],
                'recent'    => [['at' => gmdate('Y-m-d H:i:s'), 'type' => 'waf_blocked', 'hash' => '', 'address' => '203.0.113.0/24', 'country' => '', 'reason' => __('Example rule', 'forge12-security'), 'weight' => 1]],
            ];
        }

        $subject = sprintf(
            /* translators: %s: the site's host name */
            __('[Forge12 Security] Test: increased attack rate on %s', 'forge12-security'),
            $host
        );

        $all_sent = [] !== $recipients;

        foreach ($recipients as $email) {
            $all_sent = wp_mail($email, $subject, $this->html($data, $email, $real ? 'real' : 'example'), array_merge(['Content-Type: text/html; charset=UTF-8'], AlertRecipients::mail_headers($email))) && $all_sent;
        }

        return $all_sent;
    }

    /**
     * What the last day looked like before this alert: refused requests per ten minutes.
     *
     * @param int $now_count The count of the last ten minutes, left out of the average.
     * @return int
     */
    private function usual(int $now_count): int
    {
        $day   = ReportData::total(ReportData::attacks(gmdate('Y-m-d H:i:s', time() - DAY_IN_SECONDS), 20000));
        $slots = (DAY_IN_SECONDS / (self::WINDOW_MINUTES * MINUTE_IN_SECONDS)) - 1;

        return (int) round(max(0, $day - $now_count) / $slots);
    }

    /**
     * Take the claim to send. Two requests that evaluate at once send one mail.
     *
     * @return bool
     */
    private function claim(): bool
    {
        // add_option() fails when the option exists, which makes it the atomic part.
        if (add_option(self::CLAIM, (string) time(), '', false)) {
            return true;
        }

        // A claim older than five minutes belongs to a request that died while sending.
        if (time() - (int) get_option(self::CLAIM, 0) > 5 * MINUTE_IN_SECONDS) {
            update_option(self::CLAIM, (string) time(), false);

            return true;
        }

        return false;
    }

    /**
     * The mail.
     *
     * @param array<string, mixed> $data      From evaluate().
     * @param string               $recipient The address this copy goes to.
     * @return string
     */
    private function html(array $data, string $recipient, string $test = ''): string
    {
        $body = '';

        if ('' !== $test) {
            $body .= MailLayout::notice(
                __('This is a test', 'forge12-security'),
                'real' === $test
                    ? __('Sent from the settings with what this site turned away in the last seven days. A real alert looks like this.', 'forge12-security')
                    : __('Sent from the settings with example figures, because nothing was turned away in the last seven days. A real alert looks like this.', 'forge12-security')
            );
        }

        $body .= MailLayout::paragraph(
            sprintf(
                /* translators: %d: number of refused requests */
                _n('In the last ten minutes this site turned away %d request. That is more than usual, so you are told now and not in the weekly report.', 'In the last ten minutes this site turned away %d requests. That is more than usual, so you are told now and not in the weekly report.', (int) $data['count'], 'forge12-security'),
                (int) $data['count']
            )
        );

        $body .= MailLayout::tiles([
            /* translators: %d: minutes */
            sprintf(_n('Turned away in %d minute', 'Turned away in %d minutes', self::WINDOW_MINUTES, 'forge12-security'), self::WINDOW_MINUTES) => (int) $data['count'],
            __('Usual per ten minutes', 'forge12-security')                                   => (int) $data['usual'],
        ]);

        if ([] !== $data['reasons']) {
            $rows = [];

            foreach ($data['reasons'] as $r) {
                $rows[] = [$r['reason'], (string) $r['count']];
            }

            $body .= MailLayout::heading(__('Kinds of attack', 'forge12-security'))
                . MailLayout::table([__('Kind', 'forge12-security'), __('Blocked', 'forge12-security')], $rows, ['left', 'right']);
        }

        if ([] !== $data['addresses']) {
            $has_country = [] !== array_filter(array_column($data['addresses'], 'country'));
            $rows        = [];

            foreach ($data['addresses'] as $r) {
                $row = [$r['address']];

                if ($has_country) {
                    $row[] = '' !== $r['country'] ? ReportData::country_name($r['country']) : '-';
                }

                $row[]  = (string) $r['count'];
                $rows[] = $row;
            }

            $body .= MailLayout::heading(__('Addresses turned away most often', 'forge12-security'))
                . MailLayout::table(
                    $has_country
                        ? [__('Address', 'forge12-security'), __('Country', 'forge12-security'), __('Blocked', 'forge12-security')]
                        : [__('Address', 'forge12-security'), __('Blocked', 'forge12-security')],
                    $rows,
                    $has_country ? ['left', 'left', 'right'] : ['left', 'right'],
                    [true]
                );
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

        if ([] !== $data['recent']) {
            $rows = [];

            foreach ($data['recent'] as $r) {
                $who    = '' !== $r['address'] ? $r['address'] : '-';
                $who   .= '' !== $r['country'] ? ' (' . ReportData::country_name($r['country']) . ')' : '';
                $rows[] = [ReportData::local_time($r['at']), $who, $r['reason']];
            }

            $body .= MailLayout::heading(__('The newest requests turned away', 'forge12-security'))
                . MailLayout::table([__('Time', 'forge12-security'), __('Address', 'forge12-security'), __('Reason', 'forge12-security')], $rows);
        }

        $body .= MailLayout::paragraph(
            sprintf(
                /* translators: %d: minutes */
                _n(
                    'The firewall turned these requests away; nothing has to be done for that. The next alert comes after a pause of at least %d minute, however long this goes on. Look at the sign-in page and at what is being asked for if you want to know what the attackers are after.',
                    'The firewall turned these requests away; nothing has to be done for that. The next alert comes after a pause of at least %d minutes, however long this goes on. Look at the sign-in page and at what is being asked for if you want to know what the attackers are after.',
                    max(5, (int) (Forge12_Security::getInstance()->get_settings()['attack_alert_pause_minutes'] ?? 60)),
                    'forge12-security'
                ),
                max(5, (int) (Forge12_Security::getInstance()->get_settings()['attack_alert_pause_minutes'] ?? 60))
            ),
            true
        );

        $body .= MailLayout::button(admin_url('admin.php?page=f12-security'), __('Open the dashboard', 'forge12-security'));

        return MailLayout::page(
            MailLayout::brand(),
            __('Increased attack rate', 'forge12-security'),
            $data['host'] . ' — ' . wp_date('Y-m-d H:i'),
            $body,
            AlertRecipients::unsubscribe_url($recipient),
            __('No longer responsible for this site? Stop receiving these alerts.', 'forge12-security')
        );
    }
}

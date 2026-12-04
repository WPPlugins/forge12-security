<?php
/**
 * One batch of alert events, turned into a report a person can act on.
 *
 * @package Forge12Security
 * @since   3.11.6
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Controller\Extension_Scanner_FileBlock;
use Forge12\Security\Controller\Extension_Scanner_FindingGuide;

/**
 * What the alert mail says, before it is set as HTML or text.
 *
 * The mail used to be the batch grouped by event type: a heading per key and up
 * to five raw descriptions under it. It said what the log said, in the log's
 * order, and nothing about what had been done or what to do. This puts the
 * same events into the order of the scanner screen (critical, high, medium,
 * low), gives every finding a place, an answer and a next step, folds request
 * noise into one counted line per kind, and keeps what is only context (the
 * scan the findings came from, how many known findings came up again) apart
 * from the alert.
 *
 * Built in the language that is active when it is called, so the caller
 * switches to the recipient's language first. Handed to other channels as the
 * fourth argument of `forge12_security/alerts/dispatch`.
 *
 * @since 3.11.6
 */
final class AlertReport
{
    /** Rows shown in full per group; the rest are counted. */
    public const ROWS_PER_GROUP = 5;

    /**
     * Event types that are findings: something on the site that is wrong,
     * rather than something that happened to it.
     */
    public const FINDING_TYPES = [
        'malware_detected',
        'malware_behaviour_detected',
        'heuristic_detection',
        'vulnerability_detected',
        'file_modified',
        'own_file_modified',
        'own_file_unexpected',
        'unpublished_file_modified',
        'unpublished_core_file',
        'unpublished_package_file',
        'executable_in_data_dir',
        'file_returned',
        'file_blocked',
        'always_loaded_appeared',
        'file_guard_alert',
        'db_suspicious',
        'surface_changed',
    ];

    /** Requests turned away: one counted line per kind, never one line per request. */
    public const TRAFFIC_TYPES = [
        'waf_blocked',
        'ip_block_created',
        'rate_limited',
        'rate_limited_crawler',
        'rate_limited_404',
        'country_blocked',
        // Logged by the add-on's address-range block: a refused request like the others.
        'ip_range_blocked',
    ];

    /** Events that are the plugin refusing a request. */
    private const REFUSALS = ['honeypot_triggered', 'shield_blocked', 'egress_blocked', 'ip_blocked'];

    /** Finding category per event type, for the explanation of what to do. */
    private const CATEGORY = [
        'malware_behaviour_detected' => 'behaviour',
        'heuristic_detection'        => 'heuristic',
        'file_modified'              => 'modified',
        'own_file_modified'          => 'modified',
        'unpublished_file_modified'  => 'modified',
        'own_file_unexpected'        => 'added',
        'unpublished_core_file'      => 'integrity',
        'unpublished_package_file'   => 'integrity',
        'executable_in_data_dir'     => 'location',
    ];

    /** What the remediation note is asked about, per event type. */
    private const KIND = [
        'malware_detected'           => 'signature',
        'malware_behaviour_detected' => 'behaviour',
        'heuristic_detection'        => 'heuristic',
        'executable_in_data_dir'     => 'data_dir_exec',
        'unpublished_core_file'      => 'unpublished',
        'unpublished_package_file'   => 'unpublished',
    ];

    /**
     * Whether an event type is a finding.
     *
     * @param string $event_type The event type.
     * @return bool
     */
    public static function is_finding(string $event_type): bool
    {
        return in_array($event_type, self::FINDING_TYPES, true) || str_starts_with($event_type, 'persistence_');
    }

    /**
     * Whether a switch the site ticked asks for this kind of event.
     *
     * Such an event is mailed even when it is logged as information, and is
     * then listed for information, not as an alarm: "notify on block" asks for
     * refused requests, a verified crawler over the limit among them, and
     * "scan changes" asks for changed files.
     *
     * @param string $event_type The event type.
     * @param array  $settings   The plugin settings.
     * @return bool
     * @since  3.11.6
     */
    public static function requested_by_switch(string $event_type, array $settings): bool
    {
        if (in_array($event_type, self::TRAFFIC_TYPES, true)) {
            return !empty($settings['notification_on_block']);
        }

        if ('file_modified' === $event_type) {
            return !empty($settings['notification_on_scan_changes']);
        }

        return false;
    }

    /**
     * The mail group an event belongs to.
     *
     * The logged severity, with one correction: a changed file is logged as
     * a warning wherever it is, but a changed WordPress core file is what the
     * "high" floor promises to report, and a changed plugin file is not.
     *
     * @param string $event_type The event type.
     * @param string $severity   As logged.
     * @param array  $details    The event details.
     * @return string critical, high, medium, low or info.
     */
    public static function level_of(string $event_type, string $severity, array $details = []): string
    {
        $level = AlertLabels::level($severity);

        if ('file_modified' === $event_type && 'medium' === $level && self::is_core_path($details)) {
            return 'high';
        }

        return $level;
    }

    /**
     * The report for one batch.
     *
     * @param array $batch    As taken from AlertQueue.
     * @param array $settings The plugin settings.
     * @return array<string, mixed>
     */
    public static function build(array $batch, array $settings): array
    {
        $events = array_values(array_filter((array) ($batch['events'] ?? []), 'is_array'));

        // Files the plugin blocked in this batch. The block is the answer to a
        // finding about the same file and is shown on that finding's row.
        $blocked  = [];
        $findings = [];

        foreach ($events as $event) {
            $file = self::file_of($event);

            if ('' === $file) {
                continue;
            }

            if ('file_blocked' === ($event['type'] ?? '')) {
                $blocked[$file] = true;
            } else {
                $findings[$file] = true;
            }
        }

        $groups  = [];
        $traffic = [];
        $failed  = [];
        $times   = [];
        $count   = ['findings' => 0, 'events' => 0];
        $levels  = [];
        $guided  = [];
        $notes   = [];

        foreach ($events as $event) {
            $type     = (string) ($event['type'] ?? '');
            $severity = (string) ($event['severity'] ?? 'info');
            $details  = (array) ($event['details'] ?? []);
            $time     = self::timestamp((string) ($event['time'] ?? ''));

            if ($time > 0) {
                $times[] = $time;
            }

            if ('file_scan_failed' === $type) {
                $failed[] = [
                    'text' => self::clean(LogText::render((string) ($event['description'] ?? ''), $details)),
                    'time' => $time,
                ];
                continue;
            }

            if ('file_blocked' === $type && isset($findings[self::file_of($event)])) {
                continue;
            }

            $level = self::level_of($type, $severity, $details);

            // Information is in the batch only because a switch asked for it.
            // It is listed below the alarm, counted per kind, and never makes
            // a severity group, the headline or the subject.
            if ('info' === $level) {
                if (!isset($notes[$type])) {
                    $notes[$type] = ['label' => AlertLabels::label($type), 'count' => 0, 'last' => ''];
                }

                $notes[$type]['count']++;
                $notes[$type]['last'] = self::clean(LogText::render((string) ($event['description'] ?? ''), $details));
                continue;
            }

            if (in_array($type, self::TRAFFIC_TYPES, true)) {
                if (!isset($traffic[$type])) {
                    $traffic[$type] = ['level' => $level, 'count' => 0, 'last' => ''];
                }

                $traffic[$type]['count']++;
                $traffic[$type]['last'] = self::clean(LogText::render((string) ($event['description'] ?? ''), $details));

                if (AlertLabels::RANK[$level] > AlertLabels::RANK[$traffic[$type]['level']]) {
                    $traffic[$type]['level'] = $level;
                }

                continue;
            }

            if ('login_locked' === $type && !empty($details['account_exists'])) {
                $row = self::lockout_row($details, $time);
            } else {
                $row = self::row($type, $event, $details, $settings, isset($blocked[self::file_of($event)]), $guided);
            }

            $row['level'] = $level;
            $groups[$level]['rows'][] = $row;

            if ($row['finding']) {
                $count['findings']++;
                $levels[$level] = ($levels[$level] ?? 0) + 1;
            } else {
                $count['events']++;
            }
        }

        foreach ($traffic as $type => $entry) {
            $groups[$entry['level']]['rows'][] = self::traffic_row($type, $entry);
            $count['events'] += $entry['count'];
        }

        $ordered = [];

        foreach (AlertLabels::LEVELS as $level) {
            if (empty($groups[$level]['rows'])) {
                continue;
            }

            $rows     = $groups[$level]['rows'];
            $findings_in = count(array_filter($rows, static fn (array $r): bool => $r['finding']));
            $events_in   = 0;

            foreach ($rows as $row) {
                if (!$row['finding']) {
                    $events_in += (int) ($row['times'] ?? 1);
                }
            }

            // How many of each kind, so a group cut after five rows still says
            // what the rest were.
            $kinds = [];
            foreach ($rows as $row) {
                $kinds[$row['label']] = ($kinds[$row['label']] ?? 0) + (int) ($row['times'] ?? 1);
            }
            arsort($kinds);

            $ordered[$level] = [
                'level'    => $level,
                'title'    => AlertLabels::level_word($level),
                'findings' => $findings_in,
                'events'   => $events_in,
                'rows'     => array_slice($rows, 0, self::ROWS_PER_GROUP),
                'more'     => max(0, count($rows) - self::ROWS_PER_GROUP),
                'kinds'    => $kinds,
            ];
        }

        $levels_ordered = [];
        foreach (AlertLabels::LEVELS as $level) {
            if (!empty($levels[$level])) {
                $levels_ordered[$level] = $levels[$level];
            }
        }

        $known    = count((array) ($batch['known'] ?? []));
        $counters = (array) ($batch['counters'] ?? []);
        $locked   = (int) ($counters['login_locked_unknown']['count'] ?? 0);

        return [
            'host'      => self::host(),
            'brand'     => MailLayout::brand()['name'],
            'findings'  => $count['findings'],
            'events'    => $count['events'],
            'levels'    => $levels_ordered,
            'groups'    => $ordered,
            'failed'    => $failed,
            'scan'      => self::scan($batch),
            'period'    => empty($times) ? [] : [min($times), max($times)],
            'known'     => $known,
            'lockouts_unknown' => $locked,
            'notes'     => array_values($notes),
            'overflow'  => (int) ($batch['overflow'] ?? 0),
            'floor'     => self::floor($settings),
            'links'     => [
                'scanner'  => admin_url('admin.php?page=f12-security#/scanner'),
                'logs'     => admin_url('admin.php?page=f12-security#/logs'),
                'settings' => admin_url('admin.php?page=f12-security#/settings'),
                'firewall' => admin_url('admin.php?page=f12-security#/firewall'),
            ],
        ];
    }

    /**
     * The floor a site has chosen, one of the four.
     *
     * @param array $settings The plugin settings.
     * @return string critical, high, medium or low.
     */
    public static function floor(array $settings): string
    {
        $floor = (string) ($settings['notification_min_severity'] ?? 'high');

        return in_array($floor, AlertLabels::LEVELS, true) ? $floor : 'high';
    }

    /**
     * Text from the log, made safe to put on a line of its own.
     *
     * Paths, user names and rule names are chosen by whoever caused the event.
     * A line break in a file name would otherwise start a line of the mail's
     * own text in the plain-text part.
     *
     * @param string $text  The value.
     * @param int    $limit Longest length kept.
     * @return string
     */
    public static function clean(string $text, int $limit = 300): string
    {
        $text = (string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $text);
        $text = trim((string) preg_replace('/ {2,}/', ' ', $text));

        if (mb_strlen($text) > $limit) {
            $text = rtrim(mb_substr($text, 0, $limit - 1)) . "\u{2026}";
        }

        return $text;
    }

    /**
     * One row for a finding or an event.
     *
     * @param string $type     The event type.
     * @param array  $event    The stored event.
     * @param array  $details  Its details.
     * @param array  $settings The plugin settings.
     * @param bool   $blocked  Whether the same batch put the file on the block list.
     * @param array  $guided   Next steps already given in this mail, by category; updated.
     * @return array<string, mixed>
     */
    private static function row(string $type, array $event, array $details, array $settings, bool $blocked, array &$guided): array
    {
        $finding     = self::is_finding($type);
        $file        = self::file_of($event);
        $description = self::clean(LogText::render((string) ($event['description'] ?? ''), $details));
        $category    = self::category($type, $details);

        $label = in_array($type, ['malware_detected', 'db_suspicious'], true) && '' !== $category && class_exists(Extension_Scanner_FindingGuide::class) && Extension_Scanner_FindingGuide::has_label($category)
            ? Extension_Scanner_FindingGuide::label($category)
            : AlertLabels::label($type);

        // The stored sentence of a vulnerability is English whenever the
        // check ran in a cron request, and it repeats the CVE prefix and the
        // raw severity. The event carries the parts, so the line is built
        // here, in the reader's language.
        $component = 'vulnerability_detected' === $type ? self::component_line($details) : '';

        if ('vulnerability_detected' === $type) {
            if ('outdated' === ($details['vuln_status'] ?? '') && empty($details['cve'])) {
                $label       = __('Outdated plugin or theme', 'forge12-security');
                $description = __('A newer version is available.', 'forge12-security');
            } elseif ('abandoned' === ($details['abandon_status'] ?? '') && empty($details['cve'])) {
                $days        = (int) ($details['days_since_update'] ?? 0);
                $label       = __('Plugin or theme possibly abandoned', 'forge12-security');
                $description = $days > 0
                    ? sprintf(
                        /* translators: %s: number of days, already formatted */
                        _n('Last updated %s day ago.', 'Last updated %s days ago.', $days, 'forge12-security'),
                        number_format_i18n($days)
                    )
                    : '';
            } elseif ('' !== $component) {
                $description = '';
            }
        }

        // What to do: once per kind of finding in a mail, the later rows of the
        // same kind point back to it.
        $key  = '' !== $category ? 'category:' . $category : 'type:' . $type . ':' . self::clean((string) ($details['vuln_status'] ?? '') . (string) ($details['abandon_status'] ?? ''), 40);
        $next = '';
        $ref  = '';

        if (isset($guided[$key])) {
            $ref = $guided[$key];
        } else {
            $next         = self::next($type, $category, $details);
            $guided[$key] = $label;
        }

        $links = [];

        if ($finding) {
            $links[] = ['url' => admin_url('admin.php?page=f12-security#/scanner'), 'label' => __('View findings in the scanner', 'forge12-security')];

            if ('vulnerability_detected' === $type) {
                $links[] = [
                    'url'   => 'theme' === ($details['type'] ?? '') ? admin_url('themes.php') : admin_url('plugins.php'),
                    'label' => __('Update plugins and themes', 'forge12-security'),
                ];
            }
        } else {
            $links[] = ['url' => admin_url('admin.php?page=f12-security#/logs'), 'label' => __('Open the security log', 'forge12-security')];
        }

        return [
            'type'    => $type,
            'finding' => $finding,
            'label'   => self::clean($label, 120),
            'subject' => '' !== $file ? self::clean($file) : ('' !== $component ? $component : $description),
            'mono'    => '' !== $file,
            'detail'  => '' !== $file
                ? (!in_array($type, ['file_modified', 'malware_detected', 'executable_in_data_dir', 'unpublished_core_file', 'file_blocked', 'file_returned'], true) ? $description : '')
                : ('' !== $component ? $description : ''),
            'context' => self::context($type, $details),
            'done'    => self::done($type, $settings, $blocked, $finding && !$blocked && '' !== $file && class_exists(Extension_Scanner_FileBlock::class) ? Extension_Scanner_FileBlock::state_of($file, $settings) : ''),
            'next'    => $next,
            'next_ref' => $ref,
            'links'   => $links,
            'times'   => 1,
        ];
    }

    /**
     * The row for a lockout of an account that exists.
     *
     * @param array $details The event details.
     * @param int   $time    When it was logged.
     * @return array<string, mixed>
     */
    private static function lockout_row(array $details, int $time): array
    {
        $name  = self::clean((string) ($details['username'] ?? ''), 60);
        $net   = self::clean((string) ($details['net'] ?? ''), 60);
        $until = (int) ($details['locked_until'] ?? 0);

        $context = '' !== $net
            ? sprintf(
                /* translators: %s: network part of an address, such as 203.0.113.0/24 */
                __('The account exists on this site. The attempts came from the network %s.', 'forge12-security'),
                $net
            )
            : __('The account exists on this site.', 'forge12-security');

        return [
            'type'     => 'login_locked',
            'finding'  => false,
            'label'    => __('Possibly a real user locked out', 'forge12-security'),
            'subject'  => sprintf(
                /* translators: %s: the user name that was tried */
                __('User name: %s', 'forge12-security'),
                $name
            ),
            'mono'     => false,
            'detail'   => '',
            'context'  => $context,
            'done'     => $until > 0
                ? sprintf(
                    self::twelve_hour_clock()
                        /* translators: 1: date and time the lockout ends, with am/pm, 2: time zone. Do not add a word for "o'clock" after the time. */
                        ? _x('Sign-in from this address is locked until %1$s (%2$s).', 'time with am/pm', 'forge12-security')
                        /* translators: 1: date and time the lockout ends, 2: time zone. German adds "Uhr" after the time, as in the header. */
                        : __('Sign-in from this address is locked until %1$s (%2$s).', 'forge12-security'),
                    self::when($until),
                    wp_timezone_string()
                )
                : __('Sign-in from this address is locked for a while.', 'forge12-security'),
            'next'     => __('If you know this account, the person may simply have forgotten the password: the lockout ends by itself at the time above. If it is your own address, add it to the trusted addresses under Firewall so it is never locked out.', 'forge12-security'),
            'next_ref' => '',
            'links'    => [['url' => admin_url('admin.php?page=f12-security#/firewall'), 'label' => __('Open the firewall settings', 'forge12-security')]],
            'times'    => 1,
            'time'     => $time,
        ];
    }

    /**
     * The one counted line for a kind of refused request.
     *
     * @param string $type  The event type.
     * @param array  $entry level, count, last.
     * @return array<string, mixed>
     */
    private static function traffic_row(string $type, array $entry): array
    {
        $count = (int) $entry['count'];

        return [
            'type'     => $type,
            'finding'  => false,
            'level'    => $entry['level'],
            'label'    => AlertLabels::label($type),
            'subject'  => sprintf(
                /* translators: %d: how many times it happened */
                _n('%d time', '%d times', $count, 'forge12-security'),
                $count
            ),
            'mono'     => false,
            'detail'   => '' !== $entry['last']
                ? sprintf(
                    /* translators: %s: description of the most recent one */
                    __('Most recent: %s', 'forge12-security'),
                    $entry['last']
                )
                : '',
            'context'  => '',
            'done'     => 'rate_limited_crawler' === $type
                ? __('Reported only.', 'forge12-security')
                : __('The requests were refused.', 'forge12-security'),
            'next'     => __('Nothing, the block is in effect. If your own address is among them, add it to the trusted addresses under Firewall.', 'forge12-security'),
            'next_ref' => '',
            'links'    => [['url' => admin_url('admin.php?page=f12-security#/firewall'), 'label' => __('Open the firewall settings', 'forge12-security')]],
            'times'    => $count,
        ];
    }

    /**
     * The finding category behind an event, '' where it has none.
     *
     * @param string $type    The event type.
     * @param array  $details The event details.
     * @return string
     */
    private static function category(string $type, array $details): string
    {
        if (isset(self::CATEGORY[$type])) {
            return self::CATEGORY[$type];
        }

        if (in_array($type, ['malware_detected', 'db_suspicious'], true)) {
            $category = (string) ($details['category'] ?? '');

            return '' !== $category && class_exists(Extension_Scanner_FindingGuide::class)
                ? Extension_Scanner_FindingGuide::normalise($category)
                : 'suspicious';
        }

        return '';
    }

    /**
     * What to do about it.
     *
     * @param string $type     The event type.
     * @param string $category The finding category, or ''.
     * @param array  $details  The event details.
     * @return string
     */
    private static function next(string $type, string $category, array $details): string
    {
        if ('' !== $category && class_exists(Extension_Scanner_FindingGuide::class)) {
            // A signature category without a text of its own is explained as
            // what it is underneath: a file that matched a rule.
            $known = Extension_Scanner_FindingGuide::has_explanation($category) ? $category : 'suspicious';

            return (string) (Extension_Scanner_FindingGuide::explain($known)['next'] ?? '');
        }

        switch ($type) {
            case 'vulnerability_detected':
                $fixed = self::clean((string) ($details['fixed_in'] ?? ''), 40);

                return '' !== $fixed
                    ? sprintf(
                        /* translators: %s: version number */
                        __('Update to version %s or later.', 'forge12-security'),
                        $fixed
                    )
                    : __('Update it, or remove it if there is no fixed version.', 'forge12-security');
            case 'file_blocked':
                return __('Look at the file in the scanner. The block stays until you lift it there.', 'forge12-security');
            case 'file_returned':
            case 'persistence_returned_file':
                return __('Something on the site puts this file back. Remove it again and look for what writes it: scheduled tasks, must-use plugins and files changed at the same time.', 'forge12-security');
            case 'update_integrity_failed':
                return __('Reinstall the plugin from WordPress.org, unless you changed these files yourself.', 'forge12-security');
            default:
                return __('The security log has the details.', 'forge12-security');
        }
    }

    /**
     * What the plugin did about it. Never left out: silence reads as "dealt with".
     *
     * @param string $type     The event type.
     * @param array  $settings The plugin settings.
     * @param bool   $blocked  Whether the file was put on the block list in this batch.
     * @param string $listed   What the block list says about the file now, when this
     *                         batch did not put it there; see Extension_Scanner_FileBlock::state_of().
     * @return string
     */
    private static function done(string $type, array $settings, bool $blocked, string $listed = ''): string
    {
        if ($blocked || 'file_blocked' === $type) {
            return __('Put on the block list. Requests to this file are refused, the file itself is unchanged.', 'forge12-security');
        }

        // Listed by an earlier scan: this one had nothing to add, and "reported
        // only" would hide the block that stands (F12S-116).
        switch ($listed) {
            case 'blocked':
                return __('Already on the block list. Requests to this file are refused, the file itself is unchanged.', 'forge12-security');
            case 'changed':
                return __('Already on the block list; the file was changed after it was blocked. Requests to it are still refused, the file itself is unchanged.', 'forge12-security');
            case 'off':
                return __('On the block list, but file blocking is switched off, so requests to this file are not refused. The file itself is unchanged.', 'forge12-security');
        }

        if (isset(self::KIND[$type]) && class_exists(Extension_Scanner_FindingGuide::class)) {
            return (string) (Extension_Scanner_FindingGuide::remediation('', self::KIND[$type], $settings)['note'] ?? '');
        }

        if (in_array($type, self::REFUSALS, true)) {
            return __('The request was refused.', 'forge12-security');
        }

        return __('Reported only.', 'forge12-security');
    }

    /**
     * One line on what the finding belongs to.
     *
     * @param string $type    The event type.
     * @param array  $details The event details.
     * @return string
     */
    private static function context(string $type, array $details): string
    {
        $parts = [];
        $owner = 'vulnerability_detected' === $type ? '' : self::owner_line($type, $details);

        if ('' !== $owner) {
            $parts[] = $owner;
        }

        if ('vulnerability_detected' === $type) {
            $fixed = self::clean((string) ($details['fixed_in'] ?? ''), 40);

            if ('' !== $fixed) {
                $parts[] = sprintf(
                    /* translators: %s: version number */
                    __('Fixed in version %s', 'forge12-security'),
                    $fixed
                );
            }
        }

        return implode(' · ', $parts);
    }

    /**
     * "Belongs to: Demo Forms 2.4.1", or that it belongs to nothing.
     *
     * The plugin or theme by the name the admin sees on the Plugins screen,
     * not by its folder. A file that nothing installed claims is said to be
     * that: for a backdoor in the uploads folder it is the most useful fact.
     *
     * @param string $type    The event type.
     * @param array  $details The event details.
     * @return string '' when there is nothing to say.
     */
    private static function owner_line(string $type, array $details): string
    {
        $kind = '';
        $slug = '';

        foreach (['plugin', 'theme'] as $key) {
            $value = is_scalar($details[$key] ?? null) ? (string) $details[$key] : '';

            if ('' !== $value) {
                $kind = $key;
                $slug = $value;
                break;
            }
        }

        $file = is_scalar($details['file'] ?? null) ? (string) $details['file'] : '';

        if ('' === $kind && '' !== $file) {
            if ('file_modified' === $type && self::is_core_path($details)) {
                return self::belongs_to('WordPress', (string) get_bloginfo('version'));
            }

            $owner = ScannerFeedback::owner(PathMap::to_absolute($file), true, ['plugins' => [], 'themes' => []]);

            switch ($owner['owner_kind']) {
                case 'upload':
                case 'other':
                    return __('Belongs to nothing installed on this site', 'forge12-security');
                case 'plugin':
                case 'theme':
                case 'mu':
                    $kind = $owner['owner_kind'];
                    $slug = (string) ($owner['owner_slug'] ?? '');
                    break;
                default:
                    return '';
            }
        }

        if ('' === $slug) {
            return '';
        }

        [$name, $version] = self::component($kind, $slug);

        if ('' === $version) {
            $version = self::clean((string) ($details['version'] ?? ''), 40);
        }

        return self::belongs_to($name, $version);
    }

    /**
     * "Belongs to: Name Version".
     *
     * @param string $name    Plugin, theme or WordPress.
     * @param string $version Its version, or ''.
     * @return string
     */
    private static function belongs_to(string $name, string $version): string
    {
        return sprintf(
            /* translators: %s: plugin or theme, possibly with its version */
            __('Belongs to: %s', 'forge12-security'),
            '' !== $version ? $name . ' ' . $version : $name
        );
    }

    /**
     * "Demo Slider 3.1.0 · CVE-2026-00000" for a vulnerability event.
     *
     * @param array $details The event details.
     * @return string '' when the event names neither a component nor a CVE.
     */
    private static function component_line(array $details): string
    {
        $kind = (string) ($details['type'] ?? 'plugin');
        $slug = is_scalar($details['slug'] ?? null) ? (string) $details['slug'] : '';
        $line = '';

        if ('' !== $slug || 'core' === $kind) {
            [$name, $version] = self::component($kind, $slug);
            $logged = self::clean((string) ($details['installed_version'] ?? ''), 40);

            $line = trim($name . ' ' . ('' !== $logged ? $logged : $version));
        }

        $cve = self::clean((string) ($details['cve'] ?? ''), 40);

        if ('' !== $cve) {
            $line = '' !== $line ? $line . " \u{00B7} " . $cve : $cve;
        }

        return $line;
    }

    /**
     * Name and installed version of a plugin, theme or WordPress itself.
     *
     * @param string $kind plugin, theme, mu or core.
     * @param string $slug Folder name; for a plugin without a folder, the file name without .php.
     * @return array{0: string, 1: string} The slug and '' when it is not installed (any more).
     */
    private static function component(string $kind, string $slug): array
    {
        if ('core' === $kind) {
            return ['WordPress', self::clean((string) get_bloginfo('version'), 40)];
        }

        $fallback = [self::clean($slug, 80), ''];

        if ('theme' === $kind) {
            $theme = wp_get_theme($slug);

            return $theme->exists()
                ? [self::clean((string) $theme->get('Name'), 80), self::clean((string) $theme->get('Version'), 40)]
                : $fallback;
        }

        if ('plugin' !== $kind) {
            return $fallback;
        }

        if (!function_exists('get_plugins')) {
            require_once PathMap::abspath() . '/wp-admin/includes/plugin.php';
        }

        foreach (get_plugins() as $file => $data) {
            $folder = dirname((string) $file);

            if ($folder === $slug || ('.' === $folder && basename((string) $file, '.php') === $slug)) {
                $name = self::clean((string) ($data['Name'] ?? ''), 80);

                return ['' !== $name ? $name : $fallback[0], self::clean((string) ($data['Version'] ?? ''), 40)];
            }
        }

        return $fallback;
    }

    /**
     * When the scan the findings came from ran, and how much it looked at.
     *
     * @param array $batch The batch.
     * @return array{started: int, completed: int, files: int}|array{}
     */
    private static function scan(array $batch): array
    {
        $context = (array) ($batch['context'] ?? []);
        $entry   = $context['file_scan_completed'] ?? ($context['malware_scan_completed'] ?? null);

        if (!is_array($entry)) {
            return [];
        }

        $details   = (array) ($entry['details'] ?? []);
        $completed = self::timestamp((string) ($details['completed'] ?? ''));

        if ($completed <= 0) {
            $completed = (int) ($entry['time'] ?? 0);
        }

        // A summary from a scan long before the first event of this batch
        // describes some other run.
        $opened = (int) ($batch['opened_at'] ?? 0);
        if ($opened > 0 && $completed > 0 && $completed < $opened - 6 * HOUR_IN_SECONDS) {
            return [];
        }

        $started = (int) ($batch['scan_started'] ?? 0);

        return [
            'started'   => $started > 0 && $started <= $completed ? $started : 0,
            'completed' => $completed,
            'files'     => (int) ($details['total_files'] ?? $details['files'] ?? 0),
        ];
    }

    /**
     * Date and time in the site's format and time zone.
     *
     * @param int $timestamp Unix time.
     * @return string
     */
    public static function when(int $timestamp): string
    {
        return wp_date(get_option('date_format') . ' ' . get_option('time_format'), $timestamp);
    }

    /**
     * Whether the site's time format shows am or pm.
     *
     * The German sentences put "Uhr" after the time, which reads right after
     * 14:05 and wrong after 2:05 pm. Sentences with a time therefore come in
     * a second form for a twelve-hour clock, translated without the word.
     *
     * @return bool
     * @since  3.11.6
     */
    public static function twelve_hour_clock(): bool
    {
        // A backslash shows the next character as it is; "\a" is a letter a, not am/pm.
        $format = (string) preg_replace('/\\\\./s', '', (string) get_option('time_format'));

        return 1 === preg_match('/[aA]/', $format);
    }

    /**
     * Whether a changed file is part of WordPress itself.
     *
     * @param array $details The event details.
     * @return bool
     */
    private static function is_core_path(array $details): bool
    {
        if (!empty($details['plugin']) || !empty($details['theme'])) {
            return false;
        }

        $file = ltrim(str_replace('\\', '/', (string) ($details['file'] ?? '')), '/');

        if ('' === $file) {
            return false;
        }

        return str_starts_with($file, 'wp-admin/') || str_starts_with($file, 'wp-includes/') || !str_contains($file, '/');
    }

    /**
     * The site path an event is about, '' where it is about none.
     *
     * @param array $event The stored event.
     * @return string
     */
    private static function file_of(array $event): string
    {
        // file_scan_failed carries the place in this plugin's code that failed.
        if ('file_scan_failed' === ($event['type'] ?? '')) {
            return '';
        }

        $details = (array) ($event['details'] ?? []);

        return is_scalar($details['file'] ?? null) ? (string) $details['file'] : '';
    }

    /**
     * A stored UTC time as a Unix timestamp.
     *
     * @param string $mysql 'Y-m-d H:i:s' in UTC.
     * @return int 0 when empty or unreadable.
     */
    private static function timestamp(string $mysql): int
    {
        if ('' === $mysql) {
            return 0;
        }

        $time = strtotime($mysql . ' UTC');

        return false === $time ? 0 : $time;
    }

    /**
     * The site's host name.
     *
     * @return string
     */
    private static function host(): string
    {
        $host = wp_parse_url(home_url(), PHP_URL_HOST);

        return is_string($host) && '' !== $host ? $host : wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
    }
}

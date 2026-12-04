<?php
/**
 * The alert report as a mail: subject, HTML and plain text.
 *
 * @package Forge12Security
 * @since   3.11.6
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Sets an AlertReport as a message.
 *
 * Both parts carry the same content. The plain text is not an afterthought
 * stripped from the HTML: it is what a mail program shows that does not
 * render HTML, what a screen reader in plain-text mode reads, and what a help
 * desk quotes. Nothing in either part is loaded from anywhere — no image, no
 * font, no tracking — and every link leads to this site.
 *
 * @since 3.11.6
 */
final class AlertMail
{
    /** Width of a line of the plain-text part. */
    private const TEXT_WIDTH = 72;

    /**
     * The one line that has to survive being read on a phone.
     *
     * The result, not an event name: how many new findings, how bad, on which
     * site. The bracketed product name leads because mail filters match on it.
     *
     * @param array $report From AlertReport::build().
     * @return string
     */
    public static function subject(array $report): string
    {
        return sprintf('[%1$s] %2$s', $report['brand'], self::headline($report, true));
    }

    /**
     * The headline, used in the subject and as the title of the mail.
     *
     * @param array $report      From AlertReport::build().
     * @param bool  $with_detail Whether to add the breakdown or the name of a single finding.
     * @return string
     */
    public static function headline(array $report, bool $with_detail = false): string
    {
        $host     = (string) $report['host'];
        $findings = (int) $report['findings'];
        $levels   = (array) $report['levels'];

        if (1 === $findings) {
            $level = (string) array_key_first($levels);
            $title = sprintf(
                /* translators: 1: severity such as "Critical", 2: the site's host name */
                __('%1$s finding on %2$s', 'forge12-security'),
                AlertLabels::level_adjective($level),
                $host
            );

            return $with_detail ? $title . ': ' . self::first_finding_label($report) . self::plus_events($report) : $title;
        }

        if ($findings > 1) {
            $title = sprintf(
                /* translators: 1: number of new findings, 2: the site's host name */
                _n('%1$d new finding on %2$s', '%1$d new findings on %2$s', $findings, 'forge12-security'),
                $findings,
                $host
            );

            return $with_detail ? $title . ': ' . self::breakdown($levels, ', ') . self::plus_events($report) : $title;
        }

        if (!empty($report['failed']) && 0 === (int) $report['events']) {
            return sprintf(
                /* translators: %s: the site's host name */
                __('Scan on %s stopped before it finished', 'forge12-security'),
                $host
            );
        }

        $events = (int) $report['events'];
        $label  = 1 === $events ? self::first_event_label($report) : '';

        // Only information a switch asked for: it never counts beside an
        // alarm, but a mail that carries nothing else still has to say what.
        if (0 === $events) {
            $notes  = (array) ($report['notes'] ?? []);
            $events = (int) array_sum(array_column($notes, 'count'));
            $label  = 1 === $events ? (string) $notes[0]['label'] : '';
        }

        // One entry has a name, and "1 security event" says nothing about it.
        if ('' !== $label) {
            return sprintf(
                /* translators: 1: what happened, such as "Possibly a real user locked out", 2: the site's host name */
                __('%1$s on %2$s', 'forge12-security'),
                $label,
                $host
            );
        }

        $events = max(1, $events);

        return sprintf(
            /* translators: 1: number of events, 2: the site's host name */
            _n('%1$d security event on %2$s', '%1$d security events on %2$s', $events, 'forge12-security'),
            $events,
            $host
        );
    }

    /**
     * The HTML part.
     *
     * @param array  $report    From AlertReport::build().
     * @param string $recipient The address this copy goes to.
     * @return string
     */
    public static function html(array $report, string $recipient): string
    {
        $links   = (array) $report['links'];
        $content = MailLayout::paragraph(self::sender($report)) . MailLayout::paragraph(self::links_note($report), true);

        $content .= self::has_findings($report) || !empty($report['failed'])
            ? MailLayout::button($links['scanner'], __('View findings in the scanner', 'forge12-security'))
            : MailLayout::button($links['logs'], __('Open the security log', 'forge12-security'));

        foreach ((array) $report['failed'] as $failed) {
            $content .= MailLayout::notice(
                __('The scan stopped before it finished', 'forge12-security'),
                trim($failed['text'] . ' ' . __('Whatever it found up to that point is listed below; the rest of the installation was not checked.', 'forge12-security'))
                    . ' ' . self::what_to_do(__('Start the scan again. If it stops again, the scan log shows at which file.', 'forge12-security')),
                'info'
            );
        }

        foreach ((array) $report['groups'] as $group) {
            $rows = '';

            foreach ($group['rows'] as $row) {
                $rows .= MailLayout::finding(self::row_for_layout($row));
            }

            if ($group['more'] > 0) {
                $rows .= MailLayout::paragraph(self::more($group['more']), true)
                    . MailLayout::paragraph(self::kinds($group), true)
                    . MailLayout::text_link($links['scanner'], __('View findings in the scanner', 'forge12-security'));
            }

            $content .= MailLayout::severity_group($group['level'], self::group_title($group), $rows);
        }

        $info = self::info_lines($report);

        if (!empty($info)) {
            $content .= MailLayout::divider() . MailLayout::minor_heading(__('For your information', 'forge12-security'));

            foreach ($info as $line) {
                $content .= MailLayout::paragraph($line, true);
            }

            if ((int) $report['known'] > 0) {
                $content .= MailLayout::text_link($links['scanner'], __('All open findings in the scanner', 'forge12-security'));
            }
        }

        $content .= MailLayout::divider()
            . MailLayout::paragraph(self::floor_line($report), true)
            . MailLayout::text_link($links['settings'], __('Change this under Forge12 Security, Settings, Notifications.', 'forge12-security'))
            . MailLayout::paragraph(__('No longer responsible for this site?', 'forge12-security'), true)
            . MailLayout::button(AlertRecipients::unsubscribe_url($recipient), __('Stop these alerts', 'forge12-security'), 'secondary');

        $subtitle = self::subtitle($report);

        return MailLayout::page(MailLayout::brand(), self::headline($report), $subtitle, $content, '', '', '', $subtitle);
    }

    /**
     * The plain-text part, the same content without markup.
     *
     * @param array  $report    From AlertReport::build().
     * @param string $recipient The address this copy goes to.
     * @return string
     */
    public static function text(array $report, string $recipient): string
    {
        $links = (array) $report['links'];
        $out   = [];

        $out[] = function_exists('mb_strtoupper') ? mb_strtoupper((string) $report['brand']) : strtoupper((string) $report['brand']);
        $out[] = self::wrap(self::headline($report, true));
        $out[] = self::wrap(self::subtitle($report));
        $out[] = '';
        $out[] = self::wrap(self::sender($report));
        $out[] = self::wrap(self::links_note($report));
        $out[] = '';

        if (self::has_findings($report) || !empty($report['failed'])) {
            $out[] = __('View findings in the scanner', 'forge12-security') . ':';
            $out[] = $links['scanner'];
        } else {
            $out[] = __('Open the security log', 'forge12-security') . ':';
            $out[] = $links['logs'];
        }

        foreach ((array) $report['failed'] as $failed) {
            $out[] = '';
            $out[] = '== ' . self::upper(__('The scan stopped before it finished', 'forge12-security')) . ' ==';
            $out[] = self::wrap($failed['text'] . ' ' . __('Whatever it found up to that point is listed below; the rest of the installation was not checked.', 'forge12-security'));
            $out[] = self::wrap(self::what_to_do(__('Start the scan again. If it stops again, the scan log shows at which file.', 'forge12-security')));
        }

        foreach ((array) $report['groups'] as $group) {
            $out[] = '';
            $out[] = '== ' . self::upper($group['title']) . ' (' . self::group_count($group) . ') ==';

            foreach ($group['rows'] as $row) {
                $out[] = '';
                $out[] = '* ' . $row['label'];
                $out[] = self::wrap($row['subject'], '  ');

                foreach (['detail', 'context'] as $key) {
                    if ('' !== $row[$key]) {
                        $out[] = self::wrap($row[$key], '  ');
                    }
                }

                $out[] = self::wrap(self::done_line($row['done']), '  ');
                $out[] = self::wrap(self::next_line($row), '  ');

                foreach ($row['links'] as $link) {
                    $out[] = '  ' . $link['label'] . ':';
                    $out[] = '  ' . $link['url'];
                }
            }

            if ($group['more'] > 0) {
                $out[] = '';
                $out[] = self::wrap(self::more($group['more']), '  ');
                $out[] = self::wrap(self::kinds($group), '  ');
            }
        }

        $info = self::info_lines($report);

        if (!empty($info)) {
            $out[] = '';
            $out[] = '-- ' . __('For your information', 'forge12-security') . ' --';

            foreach ($info as $line) {
                $out[] = self::wrap($line);
            }
        }

        $out[] = '';
        $out[] = '--';
        $out[] = self::wrap(self::floor_line($report));
        $out[] = __('Change this under Forge12 Security, Settings, Notifications.', 'forge12-security');
        $out[] = $links['settings'];
        $out[] = __('Stop these alerts', 'forge12-security') . ':';
        $out[] = AlertRecipients::unsubscribe_url($recipient);
        $out[] = '';
        $out[] = self::wrap(MailLayout::brand()['footer']);

        return implode("\n", $out) . "\n";
    }

    /**
     * Whether the report lists any finding.
     *
     * @param array $report The report.
     * @return bool
     */
    private static function has_findings(array $report): bool
    {
        return (int) $report['findings'] > 0;
    }

    /**
     * The sentence that says who sends this and why the reader gets it.
     *
     * @param array $report The report.
     * @return string
     */
    private static function sender(array $report): string
    {
        return sprintf(
            /* translators: 1: product or agency name, 2: the site's host name */
            __('This message comes from %1$s, the security plugin on %2$s. You receive it because your address is entered there for security alerts.', 'forge12-security'),
            $report['brand'],
            $report['host']
        );
    }

    /**
     * Why a link leads to a sign-in screen.
     *
     * @param array $report The report.
     * @return string
     */
    private static function links_note(array $report): string
    {
        return sprintf(
            /* translators: %s: the site's host name */
            __('The links lead to the admin area of %s and ask you to sign in there.', 'forge12-security'),
            $report['host']
        );
    }

    /**
     * The line under the headline: what, and when.
     *
     * @param array $report The report.
     * @return string
     */
    private static function subtitle(array $report): string
    {
        $parts = [];

        if (!empty($report['levels'])) {
            $parts[] = self::breakdown((array) $report['levels'], ' · ') . self::plus_events($report);
        }

        $scan = (array) $report['scan'];
        $zone = wp_timezone_string();

        if (!empty($scan['completed'])) {
            $date = wp_date((string) get_option('date_format'), (int) $scan['completed']);
            $end  = wp_date((string) get_option('time_format'), (int) $scan['completed']);

            // "Uhr" in German only after a 24-hour time; see AlertReport::twelve_hour_clock().
            $twelve = AlertReport::twelve_hour_clock();

            $when = !empty($scan['started'])
                ? sprintf(
                    $twelve
                        /* translators: 1: date, 2: start time with am/pm, 3: end time with am/pm, 4: time zone. Do not add a word for "o'clock" after the time. */
                        ? _x('scan on %1$s, %2$s to %3$s (%4$s)', 'time with am/pm', 'forge12-security')
                        /* translators: 1: date, 2: start time, 3: end time, 4: time zone */
                        : __('scan on %1$s, %2$s to %3$s (%4$s)', 'forge12-security'),
                    $date,
                    wp_date((string) get_option('time_format'), (int) $scan['started']),
                    $end,
                    $zone
                )
                : sprintf(
                    $twelve
                        /* translators: 1: date, 2: time with am/pm, 3: time zone. Do not add a word for "o'clock" after the time. */
                        ? _x('scan finished on %1$s at %2$s (%3$s)', 'time with am/pm', 'forge12-security')
                        /* translators: 1: date, 2: time, 3: time zone */
                        : __('scan finished on %1$s at %2$s (%3$s)', 'forge12-security'),
                    $date,
                    $end,
                    $zone
                );

            if (!empty($scan['files'])) {
                $when .= ', ' . sprintf(
                    /* translators: %s: number of files, already formatted */
                    _n('%s file checked', '%s files checked', (int) $scan['files'], 'forge12-security'),
                    number_format_i18n((int) $scan['files'])
                );
            }

            $parts[] = $when;
        } elseif (!empty($report['period'])) {
            [$first, $last] = $report['period'];

            // Same as the scan times above: German adds "Uhr" only after a 24-hour time (F12S-116).
            $twelve = AlertReport::twelve_hour_clock();

            $parts[] = $last - $first < MINUTE_IN_SECONDS
                ? sprintf(
                    $twelve
                        /* translators: 1: date and time with am/pm, 2: time zone. Do not add a word for "o'clock" after the time. */
                        ? _x('at %1$s (%2$s)', 'time with am/pm', 'forge12-security')
                        /* translators: 1: date and time, 2: time zone. German adds "Uhr" after the time, as in the lockout line. */
                        : __('at %1$s (%2$s)', 'forge12-security'),
                    AlertReport::when((int) $first),
                    $zone
                )
                : sprintf(
                    $twelve
                        /* translators: 1: date and time of the first event with am/pm, 2: same for the last, 3: time zone. Do not add a word for "o'clock" after the time. */
                        ? _x('between %1$s and %2$s (%3$s)', 'time with am/pm', 'forge12-security')
                        /* translators: 1: date and time of the first event, 2: date and time of the last, 3: time zone. German adds "Uhr" after the last time. */
                        : __('between %1$s and %2$s (%3$s)', 'forge12-security'),
                    AlertReport::when((int) $first),
                    AlertReport::when((int) $last),
                    $zone
                );
        }

        return implode(' — ', $parts);
    }

    /**
     * ", plus 1 event" after the findings, so the headline does not hide a
     * group of events below them. '' when there are only findings or only events.
     *
     * @param array $report The report.
     * @return string
     */
    private static function plus_events(array $report): string
    {
        $events = (int) $report['events'];

        if ($events <= 0 || (int) $report['findings'] <= 0) {
            return '';
        }

        return ', ' . sprintf(
            /* translators: %d: number of events listed beside the findings, such as a sign-in lockout */
            _n('plus %d event', 'plus %d events', $events, 'forge12-security'),
            $events
        );
    }

    /**
     * "1 critical, 2 medium", worst first.
     *
     * @param array  $levels    level => count.
     * @param string $separator Between the entries.
     * @return string
     */
    private static function breakdown(array $levels, string $separator): string
    {
        $parts = [];

        foreach (AlertLabels::LEVELS as $level) {
            if (!empty($levels[$level])) {
                $parts[] = AlertLabels::level_count($level, (int) $levels[$level]);
            }
        }

        return implode($separator, $parts);
    }

    /**
     * The label of the only finding, for a subject about one.
     *
     * @param array $report The report.
     * @return string
     */
    private static function first_finding_label(array $report): string
    {
        foreach ((array) $report['groups'] as $group) {
            foreach ($group['rows'] as $row) {
                if ($row['finding']) {
                    return $row['label'];
                }
            }
        }

        return '';
    }

    /**
     * The label of the only event, for a subject about one.
     *
     * @param array $report The report.
     * @return string
     */
    private static function first_event_label(array $report): string
    {
        foreach ((array) $report['groups'] as $group) {
            foreach ($group['rows'] as $row) {
                if (!$row['finding']) {
                    return (string) $row['label'];
                }
            }
        }

        return '';
    }

    /**
     * "Critical — 1 finding".
     *
     * @param array $group A group of the report.
     * @return string
     */
    private static function group_title(array $group): string
    {
        return $group['title'] . ' — ' . self::group_count($group);
    }

    /**
     * "1 finding", "2 findings, 14 events".
     *
     * @param array $group A group of the report.
     * @return string
     */
    private static function group_count(array $group): string
    {
        $parts = [];

        if ($group['findings'] > 0) {
            $parts[] = sprintf(
                /* translators: %d: number of findings */
                _n('%d finding', '%d findings', (int) $group['findings'], 'forge12-security'),
                (int) $group['findings']
            );
        }

        if ($group['events'] > 0) {
            $parts[] = sprintf(
                /* translators: %d: number of events */
                _n('%d event', '%d events', (int) $group['events'], 'forge12-security'),
                (int) $group['events']
            );
        }

        return implode(', ', $parts);
    }

    /**
     * "and 12 more in this group".
     *
     * @param int $more How many are not listed.
     * @return string
     */
    private static function more(int $more): string
    {
        return sprintf(
            /* translators: %d: how many further entries of this severity there are */
            _n('And %d more in this group, all of them in the scanner.', 'And %d more in this group, all of them in the scanner.', $more, 'forge12-security'),
            $more
        );
    }

    /**
     * "In this group: Executable code ... (40), Malware found (1)".
     *
     * @param array $group A group of the report.
     * @return string
     */
    private static function kinds(array $group): string
    {
        $parts = [];

        foreach ((array) ($group['kinds'] ?? []) as $label => $count) {
            $parts[] = $label . ' (' . number_format_i18n((int) $count) . ')';
        }

        return sprintf(
            /* translators: %s: kinds of finding with their number, such as "Backdoor (3), Unusual file (1)" */
            __('In this group: %s', 'forge12-security'),
            implode(', ', $parts)
        );
    }

    /**
     * The lines of the "For your information" part.
     *
     * @param array $report The report.
     * @return string[]
     */
    private static function info_lines(array $report): array
    {
        $lines = [];

        // Events a switch asked for although they are only information, one
        // counted line per kind.
        foreach ((array) ($report['notes'] ?? []) as $note) {
            $line = $note['label'] . ' — ' . sprintf(
                /* translators: %d: how many times it happened */
                _n('%d time', '%d times', (int) $note['count'], 'forge12-security'),
                (int) $note['count']
            );

            if ('' !== $note['last']) {
                $line .= '. ' . sprintf(
                    /* translators: %s: description of the most recent one */
                    __('Most recent: %s', 'forge12-security'),
                    $note['last']
                );
            }

            $lines[] = $line;
        }

        if ((int) $report['known'] > 0) {
            $lines[] = sprintf(
                /* translators: %d: number of findings an earlier mail already reported */
                _n('%d known finding was found again and is not listed here.', '%d known findings were found again and are not listed here.', (int) $report['known'], 'forge12-security'),
                (int) $report['known']
            );
        }

        if ((int) $report['lockouts_unknown'] > 0) {
            $lines[] = sprintf(
                /* translators: %d: number of sign-in lockouts */
                _n(
                    '%d sign-in lockout for a user name that does not exist on this site. That is the usual noise of password guessing and needs nothing from you.',
                    '%d sign-in lockouts for user names that do not exist on this site. That is the usual noise of password guessing and needs nothing from you.',
                    (int) $report['lockouts_unknown'],
                    'forge12-security'
                ),
                (int) $report['lockouts_unknown']
            );
        }

        if ((int) $report['overflow'] > 0) {
            $lines[] = sprintf(
                /* translators: %d: number of events not listed individually */
                _n(
                    'A further %d event is counted here but not listed. The security log has all of them.',
                    'A further %d events are counted here but not listed. The security log has all of them.',
                    (int) $report['overflow'],
                    'forge12-security'
                ),
                (int) $report['overflow']
            );
        }

        return $lines;
    }

    /**
     * Which floor this mail was sent under.
     *
     * @param array $report The report.
     * @return string
     */
    private static function floor_line(array $report): string
    {
        if ('critical' === $report['floor']) {
            return __('You receive critical alerts only, and a note when a scan stops.', 'forge12-security');
        }

        return sprintf(
            /* translators: %s: a severity such as "High" */
            __('You receive alerts from "%s" upward.', 'forge12-security'),
            AlertLabels::level_word((string) $report['floor'])
        );
    }

    /**
     * A row in the shape MailLayout::finding() takes.
     *
     * @param array $row A row of the report.
     * @return array<string, mixed>
     */
    private static function row_for_layout(array $row): array
    {
        return [
            'label'   => $row['label'],
            'subject' => $row['subject'],
            'mono'    => $row['mono'],
            'lines'   => array_values(array_filter([$row['detail'], $row['context']], static fn ($l): bool => '' !== $l)),
            'done'    => self::done_line($row['done']),
            'next'    => self::next_line($row),
            'links'   => $row['links'],
        ];
    }

    /**
     * "Done: ...".
     *
     * @param string $done What was done.
     * @return string
     */
    private static function done_line(string $done): string
    {
        return sprintf(
            /* translators: %s: what the plugin did about a finding */
            __('Done: %s', 'forge12-security'),
            $done
        );
    }

    /**
     * "What to do: ...", or the pointer to the row that has it.
     *
     * @param array $row A row of the report.
     * @return string
     */
    private static function next_line(array $row): string
    {
        if ('' !== $row['next_ref']) {
            return self::what_to_do(sprintf(
                /* translators: %s: the name of the earlier finding */
                __('as for the finding above (%s).', 'forge12-security'),
                $row['next_ref']
            ));
        }

        return self::what_to_do($row['next']);
    }

    /**
     * "What to do: ...".
     *
     * @param string $text The step.
     * @return string
     */
    private static function what_to_do(string $text): string
    {
        return sprintf(
            /* translators: %s: what the reader should do next */
            __('What to do: %s', 'forge12-security'),
            $text
        );
    }

    /**
     * Upper case, for the group lines of the plain text.
     *
     * @param string $text The text.
     * @return string
     */
    private static function upper(string $text): string
    {
        return function_exists('mb_strtoupper') ? mb_strtoupper($text) : strtoupper($text);
    }

    /**
     * A paragraph broken into lines of the plain-text width.
     *
     * Words are never split, so an address longer than a line stays whole.
     *
     * @param string $text   The paragraph.
     * @param string $indent Put in front of every line.
     * @return string
     */
    private static function wrap(string $text, string $indent = ''): string
    {
        $text = AlertReport::clean($text, 2000);

        if ('' === $text) {
            return '';
        }

        $lines = [];
        $line  = '';

        foreach (explode(' ', $text) as $word) {
            $candidate = '' === $line ? $word : $line . ' ' . $word;

            if ('' !== $line && mb_strlen($indent . $candidate) > self::TEXT_WIDTH) {
                $lines[] = $indent . $line;
                $line    = $word;
            } else {
                $line = $candidate;
            }
        }

        $lines[] = $indent . $line;

        return implode("\n", $lines);
    }
}

<?php
/**
 * The events waiting to go out in the next alert mail.
 *
 * A scan does not find one thing, it finds nine. Sending nine mails for one
 * scan is what turned a single afternoon's findings into twenty tickets in two
 * minutes, and the old answer to that — stop sending after ten and send a mail
 * saying so — left the reader with ten fragments and no idea how many there had
 * been. This holds events for a short while so one mail can describe all of
 * them, counted and grouped.
 *
 * Deliberately an option rather than a transient: a transient can be evicted by
 * an object cache under memory pressure, and a dropped queue is a dropped
 * security alert.
 *
 * @package Forge12Security
 * @since   3.3.15
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

class AlertQueue
{
    /**
     * Where the pending events live.
     */
    private const OPTION = 'f12sec_alert_queue';

    /**
     * How many events are kept in full.
     *
     * Past this the queue counts rather than stores, and the mail says how many
     * it is not showing. A cap that silently drops the rest would make the mail
     * a worse record than the log it is meant to summarise.
     */
    private const MAX_STORED = 100;

    /**
     * Where the "something is still finding things" flag lives.
     */
    private const HOLD_TRANSIENT = 'f12sec_alert_hold';

    /**
     * How many known findings are told apart. Past this they are not counted further.
     */
    private const MAX_KNOWN = 500;

    /**
     * Add one event to the queue.
     *
     * @param string $event_type  The event type identifier.
     * @param string $severity    info, low, medium, warning, high or critical.
     * @param string $description Human-readable description.
     * @param array  $details     Optional additional detail.
     * @return void
     */
    public static function add(string $event_type, string $severity, string $description, array $details = []): void
    {
        $queue = self::read();

        $queue['overflow'] = (int) ($queue['overflow'] ?? 0);
        $queue['events']   = (array) ($queue['events'] ?? []);

        if (count($queue['events']) >= self::MAX_STORED) {
            $queue['overflow']++;
        } else {
            $queue['events'][] = [
                'type'        => $event_type,
                'severity'    => $severity,
                'description' => $description,
                'details'     => $details,
                // UTC, like every stored time; converted for display only.
                'time'        => current_time('mysql', true),
            ];
        }

        if (empty($queue['opened_at'])) {
            $queue['opened_at'] = time();
        }

        self::write($queue);
    }

    /**
     * Everything waiting, as ['events' => [...], 'overflow' => int, 'opened_at' => int].
     *
     * @return array
     */
    public static function read(): array
    {
        $queue = get_option(self::OPTION, []);

        return is_array($queue) ? $queue : [];
    }

    /**
     * Take everything waiting and leave the queue empty.
     *
     * Read and clear in one step so an event arriving while the mail is being
     * built joins the next batch instead of being thrown away with this one.
     *
     * @return array The queue as it was.
     */
    public static function take(): array
    {
        $queue = self::read();

        delete_option(self::OPTION);

        return $queue;
    }

    /**
     * How many events are waiting, including those past the cap.
     *
     * @return int
     */
    public static function count(): int
    {
        $queue = self::read();

        return count((array) ($queue['events'] ?? [])) + (int) ($queue['overflow'] ?? 0);
    }

    /**
     * Seconds since the first event of this batch arrived, or 0 when empty.
     *
     * @return int
     */
    public static function age(): int
    {
        $queue = self::read();

        return empty($queue['opened_at']) ? 0 : max(0, time() - (int) $queue['opened_at']);
    }

    /**
     * Group a batch's events by type, keeping counts and the worst severity.
     *
     * @param array $events The stored events.
     * @return array type => ['count' => int, 'severity' => string, 'samples' => array]
     */
    public static function group(array $events): array
    {
        // medium and low were missing here, so they ranked as information and
        // an unpublished core file logged as medium was sorted below it.
        $order  = AlertLabels::RANK;
        $groups = [];

        foreach ($events as $event) {
            $type = (string) ($event['type'] ?? 'unknown');

            if (!isset($groups[$type])) {
                $groups[$type] = ['count' => 0, 'severity' => 'info', 'samples' => []];
            }

            $groups[$type]['count']++;

            $severity = (string) ($event['severity'] ?? 'info');
            if (($order[$severity] ?? 0) > ($order[$groups[$type]['severity']] ?? 0)) {
                $groups[$type]['severity'] = $severity;
            }

            // A handful of examples is enough to recognise the pattern; the log
            // has the rest, and the mail links to it.
            if (count($groups[$type]['samples']) < 5) {
                $groups[$type]['samples'][] = $event;
            }
        }

        uasort($groups, static function (array $a, array $b) use ($order): int {
            $by_severity = ($order[$b['severity']] ?? 0) <=> ($order[$a['severity']] ?? 0);

            return 0 !== $by_severity ? $by_severity : ($b['count'] <=> $a['count']);
        });

        return $groups;
    }

    /**
     * Count a finding that an earlier mail already reported.
     *
     * Never a reason to send: it opens no batch and books no flush. The next
     * mail that goes out anyway says how many there were, so "nothing new"
     * does not read as "nothing there". Counted by fingerprint, so the same
     * finding reported twice is one.
     *
     * @param string $fingerprint Identifies the finding.
     * @return void
     * @since 3.11.6
     */
    public static function add_known(string $fingerprint): void
    {
        $queue = self::read();
        $known = (array) ($queue['known'] ?? []);

        if (isset($known[$fingerprint]) || count($known) >= self::MAX_KNOWN) {
            return;
        }

        $known[$fingerprint] = 1;
        $queue['known']      = $known;

        self::write($queue);
    }

    /**
     * Keep what a finished scan says about itself, for the next mail's header.
     *
     * Context, not news: it opens no batch. A newer one of the same type
     * replaces the older.
     *
     * @param string $event_type file_scan_completed and the like.
     * @param array  $details    The event details.
     * @return void
     * @since 3.11.6
     */
    public static function add_context(string $event_type, array $details): void
    {
        $queue = self::read();

        $queue['context']              = (array) ($queue['context'] ?? []);
        $queue['context'][$event_type] = ['details' => $details, 'time' => time()];

        self::write($queue);
    }

    /**
     * Count something that is noise one by one and worth one line as a number.
     *
     * Opens no batch either.
     *
     * @param string $key What is counted.
     * @return void
     * @since 3.11.6
     */
    public static function add_counter(string $key): void
    {
        $queue    = self::read();
        $counters = (array) ($queue['counters'] ?? []);

        if (!isset($counters[$key]) || !is_array($counters[$key])) {
            $counters[$key] = ['count' => 0, 'since' => time()];
        }

        $counters[$key]['count'] = (int) ($counters[$key]['count'] ?? 0) + 1;
        $queue['counters']       = $counters;

        self::write($queue);
    }

    /**
     * Note when a scan began, once per scan.
     *
     * The scan announces itself again on every continuation; only the first
     * announcement is its start.
     *
     * @return void
     * @since 3.11.6
     */
    public static function mark_scan_started(): void
    {
        $queue = self::read();

        if (!empty($queue['scan_started'])) {
            return;
        }

        $queue['scan_started'] = time();

        self::write($queue);
    }

    /**
     * Throw away what only describes a batch, when the batch has nothing to say.
     *
     * A scan that found only known things leaves its summary and its count of
     * known findings behind. Shown in a later mail they would describe a scan
     * that mail is not about. Counters stay: they are noise counted over
     * time, not part of one scan.
     *
     * @return void
     * @since 3.11.6
     */
    public static function discard_context(): void
    {
        $queue = self::read();

        unset($queue['context'], $queue['known'], $queue['scan_started']);

        if (empty($queue['events']) && empty($queue['overflow']) && empty($queue['counters'])) {
            delete_option(self::OPTION);

            return;
        }

        self::write($queue);
    }

    /**
     * Keep the queue closed until a run that finds in bulk has finished.
     *
     * A scan is not a stream of unrelated news. It walks the installation once
     * and reports everything it meets on the way, and most of what it meets is
     * critical by definition - malware, a backdoor, code where only data
     * belongs. The rule that a critical finding leaves at once was written for
     * a live event, and applied to a scan it produced exactly what the
     * collecting window was built to end: one mail per finding, dozens of
     * them, and the reader with no idea how many there had been in total.
     *
     * While the hold stands, criticals collect like everything else. The scan
     * lifts it when it reports done, and the whole walk goes out as one mail.
     *
     * A transient, not an option, and the opposite choice from the queue
     * itself on purpose: if an object cache drops this, the next critical
     * sends immediately - the old behaviour, and no alert lost. Dropping the
     * queue would lose the alert, which is why that one is an option.
     *
     * @param int $seconds The ceiling. A scan that dies mid-walk must not
     *                     silence the mailbox for ever.
     * @return void
     * @since 3.3.37
     */
    public static function hold(int $seconds): void
    {
        $seconds = max(MINUTE_IN_SECONDS, $seconds);

        set_transient(self::HOLD_TRANSIENT, time() + $seconds, $seconds + MINUTE_IN_SECONDS);
    }

    /**
     * When the hold runs out, or 0 when nothing is holding the queue.
     *
     * @return int A unix timestamp in the future, or 0.
     * @since 3.3.37
     */
    public static function held_until(): int
    {
        $until = (int) get_transient(self::HOLD_TRANSIENT);

        return $until > time() ? $until : 0;
    }

    /**
     * Whether something that finds in bulk is running right now.
     *
     * @return bool
     * @since 3.3.37
     */
    public static function is_held(): bool
    {
        return self::held_until() > 0;
    }

    /**
     * Let the queue go again.
     *
     * @return void
     * @since 3.3.37
     */
    public static function release(): void
    {
        delete_transient(self::HOLD_TRANSIENT);
    }

    /**
     * Discard everything waiting.
     *
     * @return void
     */
    public static function clear(): void
    {
        delete_option(self::OPTION);
    }

    /**
     * @param array $queue The queue to persist.
     * @return void
     */
    private static function write(array $queue): void
    {
        // Never autoloaded: this option is written on events and read once per
        // batch, and autoloading it would put every pending alert into memory
        // on every request of every visitor.
        update_option(self::OPTION, $queue, false);
    }
}

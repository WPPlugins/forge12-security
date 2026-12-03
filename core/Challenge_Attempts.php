<?php
/**
 * How often a visitor was shown the challenge, answered it wrongly, and asked for a task.
 *
 * @package Forge12Security
 * @since   3.10.0
 */

namespace Forge12\Security\Core;

use Forge12\Security\Forge12_Security;

if (!defined('ABSPATH')) { exit; }

/**
 * Counters, kept on the server and expiring on their own.
 *
 * They are what makes the challenge end. Three numbers per visitor key, all
 * within one window:
 *
 * - shown:  how many times the page was shown. A browser that is shown it again
 *           and again without ever answering has no working script or cannot
 *           answer; that is the challenge's own failure, and it is let through.
 * - failed: how many answers were wrong. That is an answer the visitor gave, and
 *           it holds: once the limit is reached the visitor gets the way to ask
 *           for help, not another task.
 * - asked:  requests for a task or an answer within a minute, the rate limit.
 *
 * On top of these sits the timeout: wrong answers are also added up over a day,
 * and when the operator's limit is reached the visitor is held back for the
 * operator's number of minutes, however many series of five that took. It is
 * kept per visitor key, never per account, so nobody can lock another person out.
 */
final class Challenge_Attempts
{
    /** Wrong answers after which no further task is given. */
    public const MAX_FAILED = 5;

    /** Times the page is shown to a browser that never answers, before it is let through. */
    public const MAX_SHOWN = 3;

    /** Task requests allowed per minute. */
    public const MAX_PER_MINUTE = 20;

    /** Seconds all counters of a visitor live. This is also the time limit of a task. */
    public const WINDOW = 900;

    private const PREFIX = 'f12sec_cha_';

    private const LOCK_PREFIX = 'f12sec_chl_';

    /** Showings per network, across User-Agents. */
    private const NETWORK_PREFIX = 'f12sec_chn_';

    /** Wrong answers after which a visitor is held back; the operator can change it, 0 switches the timeout off. */
    public const LOCKOUT_FAILURES = 20;

    /** Minutes of the timeout. */
    public const LOCKOUT_MINUTES = 15;

    /** Seconds over which wrong answers are added up for the timeout. */
    public const LOCKOUT_WINDOW = 86400;

    /** @var int|null Fixed clock, tests only. */
    private static ?int $now = null;

    /**
     * Counters of a visitor.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return array{shown: int, failed: int}
     */
    public static function state(string $key): array
    {
        $row = self::read($key);

        return ['shown' => $row['shown'], 'failed' => $row['failed']];
    }

    /**
     * Count one showing of the challenge page.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return int Times shown, this one included.
     */
    public static function record_shown(string $key): int
    {
        $row = self::read($key);
        $row['shown']++;
        self::write($key, $row);

        return $row['shown'];
    }

    /**
     * Count one wrong answer.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return int Wrong answers so far, this one included.
     */
    public static function record_failure(string $key): int
    {
        $row = self::read($key);
        $row['failed']++;
        self::write($key, $row);
        self::add_strike($key);

        return $row['failed'];
    }

    /**
     * Count one showing of the challenge page for a network, whatever its User-Agent.
     *
     * Lives as long as the visitor's own counters (WINDOW, from the first count).
     *
     * @param string $network Key from Challenge_Identity::network_key().
     * @return int Showings for the network, this one included.
     * @since  3.11.5
     */
    public static function record_network_shown(string $network): int
    {
        if (!self::is_key($network)) {
            return 0;
        }

        $row = self::read_network($network);
        $row['shown']++;

        set_transient(self::NETWORK_PREFIX . $network, $row, max(1, self::WINDOW - (self::clock() - $row['since'])));

        return $row['shown'];
    }

    /**
     * Showings of the challenge page to a network within the window.
     *
     * @param string $network Key from Challenge_Identity::network_key().
     * @return int
     * @since  3.11.5
     */
    public static function network_shown(string $network): int
    {
        return self::is_key($network) ? self::read_network($network)['shown'] : 0;
    }

    /**
     * Start the timeout for a visitor now, for the operator's number of minutes.
     *
     * The same timeout wrong answers lead to; it ends by itself. A timeout that
     * is already running is left as it is.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return void
     * @since  3.11.5
     */
    public static function lock(string $key): void
    {
        if (!self::is_key($key)) {
            return;
        }

        $now = self::clock();
        $row = self::read_lock($key);

        if ($row['until'] > $now) {
            return;
        }

        self::write_lock($key, ['count' => 0, 'since' => $now, 'until' => $now + self::lockout_seconds()]);
    }

    /**
     * Whether the visitor is in the timeout.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return bool
     */
    public static function is_locked(string $key): bool
    {
        return self::locked_for($key) > 0;
    }

    /**
     * Seconds left of the timeout.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return int 0 when there is none.
     */
    public static function locked_for(string $key): int
    {
        $row = self::read_lock($key);

        return max(0, $row['until'] - self::clock());
    }

    /**
     * Wrong answers allowed before the timeout, as the operator set it.
     *
     * @return int 0 means no timeout.
     */
    public static function lockout_failures(): int
    {
        $value = self::setting('challenge_lockout_failures', self::LOCKOUT_FAILURES);

        return max(0, min(1000, (int) apply_filters('forge12_security/challenge/lockout_failures', $value)));
    }

    /**
     * Length of the timeout in seconds, as the operator set it.
     *
     * @return int
     */
    public static function lockout_seconds(): int
    {
        $minutes = self::setting('challenge_lockout_minutes', self::LOCKOUT_MINUTES);

        return 60 * max(1, min(10080, (int) apply_filters('forge12_security/challenge/lockout_minutes', $minutes)));
    }

    /**
     * Count one request for a task or an answer, and say whether it is within the rate.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return bool False when the visitor asks faster than a person would.
     */
    public static function within_rate(string $key): bool
    {
        $row = self::read($key);
        $now = self::clock();

        if ($now - $row['minute'] >= 60) {
            $row['minute'] = $now;
            $row['asked']  = 0;
        }

        $row['asked']++;
        self::write($key, $row);

        return $row['asked'] <= (int) apply_filters('forge12_security/challenge/max_per_minute', self::MAX_PER_MINUTE);
    }

    /**
     * Forget a visitor, after a solved challenge.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return void
     */
    public static function clear(string $key): void
    {
        if (self::is_key($key)) {
            delete_transient(self::PREFIX . $key);

            // A solved check ends the count towards the timeout; a timeout that is running stays until it ends.
            $lock = self::read_lock($key);

            if ($lock['until'] > self::clock()) {
                self::write_lock($key, ['count' => 0, 'since' => $lock['since'], 'until' => $lock['until']]);
            } else {
                delete_transient(self::LOCK_PREFIX . $key);
            }
        }
    }

    /**
     * Fix the clock, or release it with null. Tests only.
     *
     * @param int|null $now Unix time or null.
     * @return void
     */
    public static function set_now_for_tests(?int $now): void
    {
        self::$now = $now;
    }

    private static function clock(): int
    {
        return self::$now ?? time();
    }

    /**
     * @param mixed $default
     * @return mixed
     */
    private static function setting(string $name, $default)
    {
        if (!class_exists(Forge12_Security::class) || !method_exists(Forge12_Security::class, 'getInstance')) {
            return $default;
        }

        $settings = Forge12_Security::getInstance()->get_settings();

        return $settings[$name] ?? $default;
    }

    private static function add_strike(string $key): void
    {
        $limit = self::lockout_failures();

        if ($limit < 1 || !self::is_key($key)) {
            return;
        }

        $now = self::clock();
        $row = self::read_lock($key);

        if ($row['until'] > $now) {
            return;
        }

        $row['count']++;

        if ($row['count'] >= $limit) {
            $row = ['count' => 0, 'since' => $now, 'until' => $now + self::lockout_seconds()];
        }

        self::write_lock($key, $row);
    }

    /**
     * @return array{count: int, since: int, until: int}
     */
    private static function read_lock(string $key): array
    {
        $empty = ['count' => 0, 'since' => self::clock(), 'until' => 0];

        if (!self::is_key($key)) {
            return $empty;
        }

        $row = get_transient(self::LOCK_PREFIX . $key);

        if (!is_array($row)) {
            return $empty;
        }

        $row = array_merge($empty, array_map('intval', array_intersect_key($row, $empty)));

        if ($row['until'] <= self::clock() && self::clock() - $row['since'] >= self::LOCKOUT_WINDOW) {
            return $empty;
        }

        return $row;
    }

    /**
     * @param array{count: int, since: int, until: int} $row
     */
    private static function write_lock(string $key, array $row): void
    {
        if (!self::is_key($key)) {
            return;
        }

        $left = max($row['until'] - self::clock(), self::LOCKOUT_WINDOW - (self::clock() - $row['since']), 1);

        set_transient(self::LOCK_PREFIX . $key, $row, $left);
    }

    /**
     * Network counter, empty once its window has run out.
     *
     * @param string $network Network key.
     * @return array{shown: int, since: int}
     */
    private static function read_network(string $network): array
    {
        $empty = ['shown' => 0, 'since' => self::clock()];
        $row   = get_transient(self::NETWORK_PREFIX . $network);

        if (!is_array($row)) {
            return $empty;
        }

        $row = array_merge($empty, array_map('intval', array_intersect_key($row, $empty)));

        if (self::clock() - $row['since'] >= self::WINDOW) {
            return $empty;
        }

        return $row;
    }

    private static function is_key(string $key): bool
    {
        return 1 === preg_match('/^[a-f0-9]{64}$/D', $key);
    }

    /**
     * @return array{shown: int, failed: int, asked: int, minute: int, since: int}
     */
    private static function read(string $key): array
    {
        $empty = ['shown' => 0, 'failed' => 0, 'asked' => 0, 'minute' => 0, 'since' => self::clock()];

        if (!self::is_key($key)) {
            return $empty;
        }

        $row = get_transient(self::PREFIX . $key);

        if (!is_array($row)) {
            return $empty;
        }

        $row = array_merge($empty, array_map('intval', array_intersect_key($row, $empty)));

        // The window runs from the first count and is not renewed by later ones:
        // a visitor cannot keep the counters alive by asking again.
        if (self::clock() - $row['since'] >= self::WINDOW) {
            return $empty;
        }

        return $row;
    }

    /**
     * @param array{shown: int, failed: int, asked: int, minute: int, since: int} $row
     */
    private static function write(string $key, array $row): void
    {
        if (!self::is_key($key)) {
            return;
        }

        $left = max(1, self::WINDOW - (self::clock() - $row['since']));

        set_transient(self::PREFIX . $key, $row, $left);
    }
}

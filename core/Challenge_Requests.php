<?php
/**
 * Requests for help from visitors the challenge could not let through, kept on this server.
 *
 * @package Forge12Security
 * @since   3.10.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * What the form on the help page stores, and what the operator does with it.
 *
 * A request holds the visitor's key and a reference derived from it, never an
 * address. Its optional e-mail address and message are personal data the visitor
 * chose to give; they are kept only until the request is decided and a grace
 * period has passed (RETENTION_DAYS), and they are removed with the plugin.
 *
 * "Grant" files an exception for that one visitor (Challenge_Exceptions, type
 * 'visitor'), with a reason and an end date, like every other exception.
 */
final class Challenge_Requests
{
    public const OPTION = 'f12sec_challenge_requests';

    public const MAX_OPEN = 100;

    public const MAX_MESSAGE = 500;

    /** Days a decided request is kept before it is removed. */
    public const RETENTION_DAYS = 90;

    /** @var int|null Fixed clock, tests only. */
    private static ?int $now = null;

    /**
     * Short reference a visitor can quote, derived from the key.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return string Such as 'CH-3F9A27BC'; '' without a key.
     */
    public static function reference(string $key): string
    {
        if (1 !== preg_match('/^[a-f0-9]{64}$/D', $key)) {
            return '';
        }

        return 'CH-' . strtoupper(substr(hash_hmac('sha256', 'reference|' . $key, wp_salt('auth')), 0, 8));
    }

    /**
     * Store a request. A visitor has one open request; a second one replaces the first.
     *
     * So does a network: a request from the same /24 (or /48) replaces the open
     * one from there, whatever User-Agent each was sent with. Otherwise one
     * address could fill the list by changing its User-Agent, and the people the
     * list is for would be told it is full.
     *
     * @param string $key     Key of the visitor.
     * @param string $email   Optional e-mail address, '' for none.
     * @param string $message Optional message, '' for none.
     * @param string $network Challenge_Identity::network_key() of the visitor, '' when unknown.
     * @return array|\WP_Error The stored request, or why it was refused.
     */
    public static function add(string $key, string $email, string $message, string $network = '')
    {
        $reference = self::reference($key);

        if ('' === $reference) {
            return new \WP_Error('no_key', __('This request cannot be saved from here.', 'forge12-security'));
        }

        $email = trim($email);

        // Checked before it is sanitised: sanitising turns a bad address into '', which would pass as "none given".
        if ('' !== $email && (!is_email($email) || '' === sanitize_email($email))) {
            return new \WP_Error('email_invalid', __('That e-mail address does not look right. You can also leave it empty.', 'forge12-security'));
        }

        $email = '' === $email ? '' : sanitize_email($email);

        $message = mb_substr(trim(sanitize_textarea_field($message)), 0, self::MAX_MESSAGE);

        $all = self::all();

        $open = 0;
        foreach ($all as $i => $row) {
            if ('open' !== $row['status']) {
                continue;
            }

            $same_network = '' !== $network && isset($row['net']) && is_string($row['net']) && hash_equals($row['net'], $network);

            if (hash_equals($row['key'], $key) || $same_network) {
                unset($all[$i]);
                continue;
            }

            $open++;
        }

        if ($open >= self::MAX_OPEN) {
            return new \WP_Error('full', __('The operator has many open requests at the moment. Please try again later or contact them directly.', 'forge12-security'));
        }

        $request = [
            'id'        => substr(hash('sha256', $key . '|' . self::clock() . '|' . wp_rand()), 0, 16),
            'ref'       => $reference,
            'key'       => $key,
            'net'       => 1 === preg_match('/^[a-f0-9]{64}$/D', $network) ? $network : '',
            'email'     => $email,
            'message'   => $message,
            'created'   => self::clock(),
            'status'    => 'open',
            'decided'   => 0,
            'decision'  => '',
        ];

        $all[] = $request;
        update_option(self::OPTION, array_values($all), false);

        return $request;
    }

    /**
     * All requests, with decided ones past their retention removed.
     *
     * @return array<int, array{id: string, ref: string, key: string, email: string, message: string, created: int, status: string, decided: int, decision: string}>
     */
    public static function all(): array
    {
        $stored = get_option(self::OPTION, []);

        if (!is_array($stored)) {
            return [];
        }

        $limit = self::clock() - self::RETENTION_DAYS * DAY_IN_SECONDS;

        return array_values(array_filter($stored, static function ($r) use ($limit): bool {
            if (!is_array($r) || !isset($r['id'], $r['ref'], $r['key'], $r['status'], $r['created'])) {
                return false;
            }

            return 'open' === $r['status'] || (int) ($r['decided'] ?? 0) >= $limit;
        }));
    }

    /**
     * Let the visitor of a request through for a number of days.
     *
     * @param string $id     Id of the request.
     * @param int    $days   Days the exception lasts.
     * @param string $reason Why. Required, as for every exception.
     * @return array|\WP_Error The exception, or why it was refused.
     */
    public static function grant(string $id, int $days, string $reason)
    {
        $request = self::find($id);

        if (null === $request) {
            return new \WP_Error('not_found', __('There is no such request.', 'forge12-security'));
        }

        $exception = Challenge_Exceptions::add('visitor', $request['key'], $reason, $days);

        if (is_wp_error($exception)) {
            return $exception;
        }

        self::decide($id, 'granted', $reason);

        return $exception;
    }

    /**
     * Turn a request down.
     *
     * @param string $id     Id of the request.
     * @param string $reason Why, kept with the request.
     * @return bool False when there is no such request.
     */
    public static function decline(string $id, string $reason): bool
    {
        if (null === self::find($id)) {
            return false;
        }

        self::decide($id, 'declined', $reason);

        return true;
    }

    /**
     * Remove what is past its retention from the database, not only from the list.
     *
     * all() already leaves such requests out; this makes the rows themselves go,
     * which is what the privacy page promises. Run by the daily cleanup.
     *
     * @return void
     */
    public static function purge(): void
    {
        $stored = get_option(self::OPTION, []);

        if (!is_array($stored) || [] === $stored) {
            return;
        }

        $kept = self::all();

        if (count($kept) !== count($stored)) {
            update_option(self::OPTION, $kept, false);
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

    private static function find(string $id): ?array
    {
        foreach (self::all() as $row) {
            if (hash_equals($row['id'], $id)) {
                return $row;
            }
        }

        return null;
    }

    private static function decide(string $id, string $status, string $reason): void
    {
        $all = self::all();

        foreach ($all as $i => $row) {
            if (hash_equals($row['id'], $id)) {
                $all[$i]['status']   = $status;
                $all[$i]['decided']  = self::clock();
                $all[$i]['decision'] = mb_substr(trim(sanitize_text_field($reason)), 0, 200);
                // What the visitor wrote is not needed once it is decided.
                $all[$i]['email']    = '';
                $all[$i]['message']  = '';
            }
        }

        update_option(self::OPTION, $all, false);
    }
}

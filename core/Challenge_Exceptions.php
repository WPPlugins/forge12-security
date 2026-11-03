<?php
/**
 * Exceptions the operator sets for the challenge: an address range or a path, with a reason and an end date.
 *
 * @package Forge12Security
 * @since   3.10.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * Local to this installation. An exception sends nothing anywhere.
 *
 * Every entry has a reason and an end date, so none outlives the reason it was
 * made for, and an address range can never be wider than a /24 (IPv4) or a /48
 * (IPv6), which keeps an exception from turning the challenge off for a
 * provider's whole network.
 */
final class Challenge_Exceptions
{
    public const OPTION = 'f12sec_challenge_exceptions';

    public const MAX_DAYS = 365;

    public const MAX_ENTRIES = 200;

    /** @var int|null Fixed clock, tests only. */
    private static ?int $now = null;

    /**
     * Add an exception.
     *
     * @param string $type   'range' for an address or address range, 'path' for the beginning of a path,
     *                       'visitor' for the key of one visitor.
     * @param string $value  Address, range such as 203.0.113.0/24, a path such as /wp-json/shop/, or a visitor key.
     * @param string $reason Why. Required.
     * @param int    $days   Days it lasts, 1 to MAX_DAYS.
     * @return array|\WP_Error The stored entry, or the reason it was refused.
     */
    public static function add(string $type, string $value, string $reason, int $days)
    {
        $reason = trim(wp_strip_all_tags($reason));
        $value  = trim($value);

        if ('' === $reason) {
            return new \WP_Error('reason_required', __('An exception needs a reason.', 'forge12-security'));
        }

        if ($days < 1 || $days > self::MAX_DAYS) {
            return new \WP_Error('days_out_of_range', __('An exception lasts at least one day and at most a year.', 'forge12-security'));
        }

        if ('range' === $type) {
            $value = self::normalise_range($value);

            if ('' === $value) {
                return new \WP_Error('range_invalid', __('That is not an address, or the range is wider than a /24 (IPv4) or a /48 (IPv6).', 'forge12-security'));
            }
        } elseif ('visitor' === $type) {
            // One visitor's key, as written on a help request. It holds no address, so there is no range to cap.
            if (1 !== preg_match('/^[a-f0-9]{64}$/D', $value)) {
                return new \WP_Error('visitor_invalid', __('That is not the key of a visitor.', 'forge12-security'));
            }
        } elseif ('path' === $type) {
            if (1 !== preg_match('#^/[A-Za-z0-9._~!$&\'()+,;=:@%/-]{0,199}$#D', $value)) {
                return new \WP_Error('path_invalid', __('A path starts with a slash and contains no spaces or wildcards.', 'forge12-security'));
            }
        } else {
            return new \WP_Error('type_invalid', __('Unknown kind of exception.', 'forge12-security'));
        }

        $all = self::all();

        if (count($all) >= self::MAX_ENTRIES) {
            return new \WP_Error('too_many', __('There are too many exceptions. Remove one that is no longer needed.', 'forge12-security'));
        }

        $entry = [
            'id'      => substr(hash('sha256', $type . '|' . $value . '|' . self::clock() . '|' . wp_rand()), 0, 16),
            'type'    => $type,
            'value'   => $value,
            'reason'  => mb_substr($reason, 0, 200),
            'created' => self::clock(),
            'until'   => self::clock() + $days * DAY_IN_SECONDS,
        ];

        $all[] = $entry;
        update_option(self::OPTION, $all, false);

        return $entry;
    }

    /**
     * Take an exception away.
     *
     * @param string $id Id from add().
     * @return bool False when there was none with that id.
     */
    public static function remove(string $id): bool
    {
        $all  = self::all();
        $kept = array_values(array_filter($all, static fn(array $e): bool => $e['id'] !== $id));

        if (count($kept) === count($all)) {
            return false;
        }

        update_option(self::OPTION, $kept, false);

        return true;
    }

    /**
     * The exceptions that have not ended.
     *
     * @return array<int, array{id: string, type: string, value: string, reason: string, created: int, until: int}>
     */
    public static function all(): array
    {
        $stored = get_option(self::OPTION, []);

        if (!is_array($stored)) {
            return [];
        }

        $now = self::clock();

        return array_values(array_filter($stored, static function ($e) use ($now): bool {
            return is_array($e)
                && isset($e['id'], $e['type'], $e['value'], $e['reason'], $e['created'], $e['until'])
                && is_string($e['id']) && is_string($e['type']) && is_string($e['value'])
                && (int) $e['until'] >= $now;
        }));
    }

    /**
     * The exception that covers a request, if any.
     *
     * @param string $ip   Client address.
     * @param string $path Request path, without the query.
     * @param string $key  Key of the visitor, '' when there is none.
     * @return array|null The entry, or null.
     */
    public static function match(string $ip, string $path, string $key = ''): ?array
    {
        foreach (self::all() as $entry) {
            if ('range' === $entry['type'] && self::in_range($ip, $entry['value'])) {
                return $entry;
            }

            if ('visitor' === $entry['type'] && '' !== $key && hash_equals($entry['value'], $key)) {
                return $entry;
            }

            if ('path' === $entry['type'] && '' !== $path && str_starts_with($path, $entry['value'])) {
                return $entry;
            }
        }

        return null;
    }

    /**
     * Remove ended exceptions from the database, not only from the list.
     *
     * Run by the daily cleanup.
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

    /**
     * An address or range in its canonical form, or '' when it is invalid or too wide.
     */
    private static function normalise_range(string $value): string
    {
        $parts = explode('/', $value, 2);
        $packed = @inet_pton($parts[0]);

        if (false === $packed) {
            return '';
        }

        $bits  = strlen($packed) * 8;
        $min   = 4 === strlen($packed) ? 24 : 48;
        $mask  = isset($parts[1]) ? $parts[1] : (string) $bits;

        if (1 !== preg_match('/^\d{1,3}$/D', $mask) || (int) $mask < $min || (int) $mask > $bits) {
            return '';
        }

        $text = inet_ntop($packed);

        return false === $text ? '' : $text . '/' . (int) $mask;
    }

    private static function in_range(string $ip, string $range): bool
    {
        [$base, $mask] = explode('/', $range, 2) + [1 => ''];

        $a = @inet_pton($ip);
        $b = @inet_pton($base);

        if (false === $a || false === $b || strlen($a) !== strlen($b)) {
            return false;
        }

        $bits  = (int) $mask;
        $whole = intdiv($bits, 8);

        if (0 !== strncmp($a, $b, $whole)) {
            return false;
        }

        $rest = $bits % 8;

        if (0 === $rest) {
            return true;
        }

        $keep = (0xFF << (8 - $rest)) & 0xFF;

        return (ord($a[$whole]) & $keep) === (ord($b[$whole]) & $keep);
    }
}

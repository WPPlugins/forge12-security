<?php
/**
 * Allowlist and bounded queue for SilentShield signals.
 *
 * This is the privacy boundary: whatever is not explicitly allowed here is
 * dropped before it is ever stored, so it cannot be sent later either.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * Sanitises signal items against a fixed allowlist and keeps them in a capped option.
 */
final class SilentShield_Queue
{
    public const OPTION    = 'f12sec_ss_queue';
    public const MAX_QUEUE = 500;
    public const MAX_BATCH = 200;

    /** Reasons a bot signal may carry. */
    private const REASONS = ['waf', 'honeypot', 'rate', 'verify'];

    /** Sub-keys a human item may carry, each with the only values it may take. */
    private const HUMAN_FEATURE_PATTERNS = [
        'ua_family' => '/^(?:chrome|firefox|safari|edge|opera|other)$/D',
        'lang'      => '/^[a-z]{2,3}$/D',
    ];

    /**
     * Reduce an item to the allowed keys, or null when it is not usable.
     *
     * @param array $item Raw item.
     * @return array|null
     */
    public static function sanitize(array $item): ?array
    {
        $kind = isset($item['kind']) && is_string($item['kind']) ? $item['kind'] : '';

        switch ($kind) {
            case 'bot':
                $fp = isset($item['fp']) && is_string($item['fp']) ? strtolower($item['fp']) : '';
                if (!preg_match('/^[0-9a-f]{64}$/', $fp)) {
                    return null;
                }
                $out = ['kind' => 'bot', 'fp' => $fp];
                if (isset($item['reason']) && is_string($item['reason']) && in_array($item['reason'], self::REASONS, true)) {
                    $out['reason'] = $item['reason'];
                }
                $ts       = isset($item['ts']) ? (int) $item['ts'] : time();
                $out['ts'] = $ts - ($ts % 3600);
                return $out;

            case 'good_bot':
                $name = isset($item['name']) && is_string($item['name']) ? sanitize_text_field($item['name']) : '';
                if ($name === '') {
                    return null;
                }
                return ['kind' => 'good_bot', 'name' => mb_substr($name, 0, 64)];

            case 'human':
                $features = [];
                if (isset($item['features']) && is_array($item['features'])) {
                    foreach (self::HUMAN_FEATURE_PATTERNS as $key => $pattern) {
                        // A value that is not exactly one of the allowed words is dropped.
                        if (isset($item['features'][$key]) && is_string($item['features'][$key]) && 1 === preg_match($pattern, $item['features'][$key])) {
                            $features[$key] = $item['features'][$key];
                        }
                    }
                }
                if ($features === []) {
                    return null;
                }
                return ['kind' => 'human', 'features' => $features];
        }

        return null;
    }

    /**
     * Sanitise and append an item; the oldest entries fall out beyond the cap.
     * An item already queued is not added a second time.
     *
     * @param array $item Raw item.
     * @return bool True when the item was queued.
     */
    public static function add(array $item): bool
    {
        $clean = self::sanitize($item);
        if ($clean === null) {
            return false;
        }

        $queue = self::read();

        // The same hint again (same hash, reason and hour) says nothing new. Not
        // queued and not written: an attacker repeating one request would
        // otherwise cost a write per request and push every other hint out.
        if (in_array($clean, $queue, true)) {
            return true;
        }

        $queue[] = $clean;
        if (count($queue) > self::MAX_QUEUE) {
            $queue = array_slice($queue, -self::MAX_QUEUE);
        }
        update_option(self::OPTION, $queue, false);

        return true;
    }

    /**
     * Take up to $max items from the front of the queue and remove them.
     *
     * @param int $max Maximum number of items.
     * @return array
     */
    public static function drain(int $max = self::MAX_BATCH): array
    {
        $max = max(0, min($max, self::MAX_BATCH));
        $queue = self::read();
        if ($max === 0 || $queue === []) {
            return [];
        }

        $taken = array_slice($queue, 0, $max);
        $rest  = array_slice($queue, $max);
        update_option(self::OPTION, $rest, false);

        return $taken;
    }

    /**
     * Stored queue as a list.
     *
     * @return array
     */
    private static function read(): array
    {
        $queue = get_option(self::OPTION, []);

        if (!is_array($queue)) {
            return [];
        }

        // Whatever sits in the option is checked again against the allowlist,
        // so what leaves the site never depends on who wrote the option.
        $clean = [];
        foreach ($queue as $item) {
            $item = is_array($item) ? self::sanitize($item) : null;
            if (null !== $item) {
                $clean[] = $item;
            }
        }

        return $clean;
    }
}

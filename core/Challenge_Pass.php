<?php
/**
 * The proof that a visitor answered the challenge, held by this server, without a cookie.
 *
 * @package Forge12Security
 * @since   3.10.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * A short-lived entry on the server, filed under the visitor's key.
 *
 * Nothing is sent to the browser: the answer to a solved challenge carries no
 * Set-Cookie header. The next request is recognised by the same key it was
 * answered under, which is bound to the connection (network prefix and
 * User-Agent) and to this installation's secret. The entry is signed, so a row
 * written into the options table by anything but this class is not a pass.
 */
final class Challenge_Pass
{
    /** Seconds a solved challenge counts. */
    public const TTL = 1800;

    private const PREFIX = 'f12sec_chp_';

    /** @var int|null Fixed clock, tests only. */
    private static ?int $now = null;

    /**
     * Record that the visitor behind a key solved the challenge.
     *
     * @param string   $key Key from Challenge_Identity::key().
     * @param int|null $ttl Seconds the pass is valid; the default is TTL.
     * @return bool False when there is no key to file it under.
     */
    public static function issue(string $key, ?int $ttl = null): bool
    {
        if (!self::is_key($key)) {
            return false;
        }

        $ttl     = max(1, $ttl ?? self::TTL);
        $expires = self::clock() + $ttl;

        return set_transient(self::PREFIX . $key, $expires . '.' . self::mac($key, $expires), $ttl);
    }

    /**
     * Whether the key has a valid, unexpired pass.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return bool
     */
    public static function has(string $key): bool
    {
        if (!self::is_key($key)) {
            return false;
        }

        $value = get_transient(self::PREFIX . $key);

        if (!is_string($value) || 1 !== preg_match('/^(\d{1,12})\.([a-f0-9]{64})$/D', $value, $m)) {
            return false;
        }

        if (!hash_equals(self::mac($key, (int) $m[1]), $m[2])) {
            return false;
        }

        return (int) $m[1] >= self::clock();
    }

    /**
     * Take a pass back.
     *
     * @param string $key Key from Challenge_Identity::key().
     * @return void
     */
    public static function revoke(string $key): void
    {
        if (self::is_key($key)) {
            delete_transient(self::PREFIX . $key);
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

    private static function is_key(string $key): bool
    {
        return 1 === preg_match('/^[a-f0-9]{64}$/D', $key);
    }

    private static function mac(string $key, int $expires): string
    {
        return hash_hmac('sha256', 'pass|' . $key . '|' . $expires, wp_salt('auth'));
    }
}

<?php
/**
 * Diagnostic mode for the SilentShield audit lines: what was sent and what came back.
 *
 * Off by default and switches itself off after a short time. While it is on, the
 * exchange line carries the request and the response body, with everything that
 * identifies a visitor or opens the account written as "[redacted]" and the rest
 * cut to a fixed length.
 *
 * @package Forge12\Security\Core
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

final class SilentShield_Debug
{
    /** Option holding the time (unix) the mode ends. */
    public const OPTION = 'f12sec_ss_debug_until';

    /** How long the mode stays on once switched on, in seconds. */
    public const DURATION = 1800;

    /** Most characters kept of one body. */
    public const MAX_CHARS = 2048;

    /** Field names whose value is never written down. */
    private const SECRET_FIELD = '/pepper|secret|token|signature|password|key|nonce|fingerprint|hash|^fp$|^ip$/i';

    /**
     * Is the mode on right now?
     *
     * @return bool
     */
    public static function active(): bool
    {
        return self::until() > time();
    }

    /**
     * Time the mode ends, 0 when it is off.
     *
     * @return int
     */
    public static function until(): int
    {
        return (int) get_option(self::OPTION, 0);
    }

    /**
     * Switch the mode on or off.
     *
     * @param bool $on True for DURATION seconds, false to end it now.
     * @return void
     */
    public static function set(bool $on): void
    {
        if ($on) {
            update_option(self::OPTION, time() + self::DURATION, false);

            return;
        }

        delete_option(self::OPTION);
    }

    /**
     * A body as it may be written to the log.
     *
     * JSON keeps its shape with the sensitive fields replaced; anything else is
     * stripped of long token-like runs. Either way it is cut to MAX_CHARS.
     *
     * @param string $body The raw body.
     * @return string
     */
    public static function redact(string $body): string
    {
        if ('' === $body) {
            return '';
        }

        $data = json_decode($body, true);

        if (is_array($data)) {
            $text = (string) wp_json_encode(self::scrub($data));
        } else {
            $text = (string) preg_replace('/[A-Za-z0-9+\/_=-]{24,}/', '[redacted]', $body);
        }

        if (strlen($text) > self::MAX_CHARS) {
            $text = mb_strcut($text, 0, self::MAX_CHARS) . '… (cut)';
        }

        return $text;
    }

    /**
     * Replace the value of every sensitive field, at any depth.
     *
     * @param array $data Decoded JSON.
     * @return array
     */
    private static function scrub(array $data): array
    {
        foreach ($data as $name => $value) {
            if (is_string($name) && 1 === preg_match(self::SECRET_FIELD, $name)) {
                $data[$name] = '[redacted]';
            } elseif (is_array($value)) {
                $data[$name] = self::scrub($value);
            }
        }

        return $data;
    }
}

<?php
/**
 * One line in the audit log for every call the plugin makes to the SilentShield service.
 *
 * Written so an operator can read what left the site and what came back: the
 * endpoint, the status, the code the service named, how long it took and how big
 * each side was. Never a whole key. A body is written only while the diagnostic
 * mode is on, and then with keys, the pepper, fingerprints and nonces replaced:
 * the answer to the pepper call is the pepper, and the log is readable by more
 * people than the key store.
 *
 * @package Forge12\Security\Core
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

final class SilentShield_Exchange
{
    /** The audit event written for each call. */
    public const EVENT = 'silentshield_exchange';

    /**
     * Write the line for one finished call.
     *
     * @param string $method   GET or POST.
     * @param string $path     Path on the service, without host and without query.
     * @param string $key      The key sent. Only its first four characters are kept.
     * @param float  $started  microtime(true) taken before the call.
     * @param int    $http     HTTP status, 0 when nothing came back.
     * @param string $code     What the call came to: ok, invalid_key, avv_required, unreachable …
     * @param int    $sent     Size of the request body in bytes.
     * @param int    $received Size of the response body in bytes.
     * @param string|null $sent_body     Request body, written (redacted) only while the diagnostic mode is on.
     * @param string|null $received_body Response body, same rule.
     * @return void
     */
    public static function record(string $method, string $path, string $key, float $started, int $http, string $code, int $sent, int $received, ?string $sent_body = null, ?string $received_body = null): void
    {
        $ms   = max(0, (int) round((microtime(true) - $started) * 1000));
        $hint = self::hint($key);
        $ok   = 'ok' === $code;

        /* translators: 1: HTTP method, 2: path on the service, 3: start of the key, 4: HTTP status, 5: result code, 6: milliseconds */
        $template = 'SilentShield: %1$s %2$s with key %3$s answered %4$s (%5$s) in %6$s ms';
        $status   = 0 === $http ? '-' : (string) $http;

        $extra = [];

        if (SilentShield_Debug::active()) {
            $extra['request']  = SilentShield_Debug::redact((string) $sent_body);
            $extra['response'] = SilentShield_Debug::redact((string) $received_body);
        }

        do_action('forge12_security/log', self::EVENT, sprintf(
            /* translators: 1: HTTP method, 2: path on the service, 3: start of the key, 4: HTTP status, 5: result code, 6: milliseconds */
            __('SilentShield: %1$s %2$s with key %3$s answered %4$s (%5$s) in %6$s ms', 'forge12-security'),
            $method,
            $path,
            $hint,
            $status,
            $code,
            $ms
        ), $ok ? 'info' : 'warning', $extra + [
            LogText::KEY => LogText::of($template, [$method, $path, $hint, $status, $code, $ms]),
            'http'       => $http,
            'code'       => $code,
            'ms'         => $ms,
            'sent'       => $sent,
            'received'   => $received,
        ]);
    }

    /**
     * The part of a key that is safe to write down.
     *
     * @param string $key The key.
     * @return string Four characters and an ellipsis, or a word when there is none.
     */
    public static function hint(string $key): string
    {
        if ('' === $key) {
            return '(none)';
        }

        return strlen($key) <= 8 ? '…' : substr($key, 0, 4) . '…';
    }
}

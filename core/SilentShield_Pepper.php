<?php
/**
 * Pepper used to key the request fingerprint.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * Keeps the service-issued pepper in an option and refreshes it when it expires.
 *
 * Reading and fetching are two different calls on purpose. get() only reads
 * what is stored and is what a visitor's request uses; it never touches the
 * network. ensure() may ask the service and is meant for the background jobs.
 * Until 3.7.19 get() did both, so while the service was down or the pepper had
 * run out, every page view waited for the service's timeout.
 */
final class SilentShield_Pepper
{
    public const OPTION = 'f12sec_ss_pepper';

    /** Option holding the time of the last fetch that gave nothing usable. */
    public const FAILURE_OPTION = 'f12sec_ss_pepper_failed';

    /** @var bool Whether a fetch was already attempted in this request. */
    private static bool $attempted = false;

    /**
     * The stored pepper if it is still valid, otherwise ''. Never fetches.
     *
     * @return string
     */
    public static function get(): string
    {
        $stored = get_option(self::OPTION, []);

        if (is_array($stored) && !empty($stored['pepper']) && is_string($stored['pepper']) && (int) ($stored['valid_until'] ?? 0) > time()) {
            return $stored['pepper'];
        }

        return '';
    }

    /**
     * The stored pepper, fetched from the service when there is none. Background jobs only.
     *
     * A fetch that gave nothing is remembered for an hour, so a service that is
     * down is asked once an hour and not once per job.
     *
     * @return string
     */
    public static function ensure(): string
    {
        $stored = self::get();

        if ('' !== $stored || self::$attempted) {
            return $stored;
        }

        $failed_at = (int) get_option(self::FAILURE_OPTION, 0);

        if ($failed_at > 0 && (time() - $failed_at) < HOUR_IN_SECONDS) {
            return '';
        }

        self::$attempted = true;

        try {
            $fresh = SilentShield_Transport_Factory::get()->fetch_pepper();
        } catch (\Throwable $e) {
            $fresh = null;
        }

        // An already expired pepper is as good as none: storing it would only
        // send the next job back to the service.
        if (
            !is_array($fresh)
            || empty($fresh['pepper'])
            || !is_string($fresh['pepper'])
            || (int) ($fresh['valid_until'] ?? 0) <= time()
        ) {
            update_option(self::FAILURE_OPTION, time(), false);

            return '';
        }

        update_option(self::OPTION, [
            'pepper'      => $fresh['pepper'],
            'valid_until' => (int) $fresh['valid_until'],
        ], false);
        delete_option(self::FAILURE_OPTION);

        $until = gmdate('Y-m-d H:i', (int) $fresh['valid_until']) . ' UTC';

        /* translators: %s: date and time until which the key is valid */
        $message = sprintf(__('SilentShield: key for the hashes fetched, valid until %s', 'forge12-security'), $until);

        do_action('forge12_security/log', 'silentshield_pepper_fetched', $message, 'info', [
            LogText::KEY => LogText::of('SilentShield: key for the hashes fetched, valid until %s', [$until]),
        ]);

        return $fresh['pepper'];
    }

    /**
     * Forget every pause and the missing-agreement state, and ask the service now.
     *
     * For the operator's own actions: a different key was saved, or "Check key"
     * was pressed. The answer decides the state: a 200 clears it, a refusal for a
     * missing agreement sets it again, any other failure leaves it cleared. One
     * call with the usual timeout, and only when a real transport is in use.
     *
     * @return string The pepper, or '' when none could be had.
     */
    public static function ask_again(): string
    {
        SilentShield_Transport_Http::reset_pauses();

        if (!(SilentShield_Transport_Factory::get() instanceof SilentShield_Transport_Http)) {
            return '';
        }

        self::forget();
        delete_option(self::FAILURE_OPTION);

        return self::ensure();
    }

    /**
     * Throw the stored pepper away (the service says it no longer applies).
     *
     * @return void
     */
    public static function forget(): void
    {
        delete_option(self::OPTION);
        self::$attempted = false;
    }

    /**
     * Forget the once-per-request guard (tests).
     *
     * @return void
     */
    public static function reset_for_tests(): void
    {
        self::$attempted = false;
    }
}

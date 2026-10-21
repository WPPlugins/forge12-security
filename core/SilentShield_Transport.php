<?php
/**
 * Transport seam to the SilentShield service (pepper, signals, feed).
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

use Forge12\Security\Controller\Extension_Hardening_SilentShield;
use Forge12\Security\Forge12_Security;

if (!defined('ABSPATH')) { exit; }

/**
 * Everything the signals feature needs from the remote service.
 */
interface SilentShield_Transport
{
    /**
     * Fetch the current pepper.
     *
     * @return array{pepper: string, valid_until: int}|null Null when unavailable.
     */
    public function fetch_pepper(): ?array;

    /**
     * Send a batch of signals.
     *
     * @param array $batch Signals to send.
     * @return bool True when the service accepted the batch.
     */
    public function send_signals(array $batch): bool;

    /**
     * Fetch the raw feed envelope.
     *
     * @return string|null Raw envelope, null when unavailable.
     */
    public function fetch_feed(): ?string;
}

/**
 * Default transport: the service is not reachable, nothing succeeds.
 */
final class SilentShield_Transport_Unavailable implements SilentShield_Transport
{
    /**
     * @return array|null
     */
    public function fetch_pepper(): ?array
    {
        return null;
    }

    /**
     * @param array $batch Signals to send.
     * @return bool
     */
    public function send_signals(array $batch): bool
    {
        return false;
    }

    /**
     * @return string|null
     */
    public function fetch_feed(): ?string
    {
        return null;
    }
}

/**
 * Test double holding fixtures and recording what was sent.
 */
final class SilentShield_Transport_Stub implements SilentShield_Transport
{
    /** @var array|null Pepper fixture. */
    public ?array $pepper = null;

    /** @var string|null Feed envelope fixture. */
    public ?string $feed = null;

    /** @var array Recorded batches. */
    public array $sent = [];

    /**
     * @return array|null
     */
    public function fetch_pepper(): ?array
    {
        return $this->pepper;
    }

    /**
     * @param array $batch Signals to send.
     * @return bool
     */
    public function send_signals(array $batch): bool
    {
        $this->sent[] = $batch;
        return true;
    }

    /**
     * @return string|null
     */
    public function fetch_feed(): ?string
    {
        return $this->feed;
    }
}

/**
 * The real transport: three calls to the SilentShield API with the server key.
 *
 * Nothing here runs for a visitor's request; the callers are background jobs.
 * Every failure is quiet and answers "nothing happened", which the callers
 * treat as "let everything through". Some answers also start a pause for that
 * one endpoint: 404 (the feature is off for this account) for a day, 429 for
 * as long as Retry-After says.
 */
final class SilentShield_Transport_Http implements SilentShield_Transport
{
    /** Option holding endpoint => unix time until which it is left alone. */
    public const PAUSE_OPTION = 'f12sec_ss_http_pause';

    /** Option holding the time of the last 403 "avv_required"; present while the account has no agreement on record. */
    public const AVV_OPTION = 'f12sec_ss_avv_required';

    /** Option holding the ETag of the last feed that verified. */
    public const ETAG_OPTION = 'f12sec_ss_feed_etag';

    private const TIMEOUT   = 5;
    private const PAUSE_OFF = DAY_IN_SECONDS;
    private const PAUSE_MIN = 60;
    private const PAUSE_MAX = DAY_IN_SECONDS;
    private const MAX_SMALL = 65536;

    /** @var string */
    private string $base;

    /** @var string */
    private string $key;

    /** @var bool Whether the last feed request was answered 304. */
    private bool $not_modified = false;

    /** @var string ETag of the last feed answer, kept until it has been verified. */
    private string $pending_etag = '';

    /** @var string Why the last call gave nothing, for a log line. Never holds the key. */
    private string $outcome = '';

    /** @var string The last call as one word: ok, no_key, paused, unreachable, feature_off, rate_limited, avv_required, invalid_key or http_error. */
    private string $code = '';

    /**
     * @param string $base Base URL of the API without a trailing slash.
     * @param string $key  The server key.
     */
    public function __construct(string $base, string $key)
    {
        $this->base = rtrim($base, '/');
        $this->key  = $key;
    }

    /**
     * Same account, same address?
     *
     * @param string $base Base URL.
     * @param string $key  Server key.
     * @return bool
     */
    public function is_for(string $base, string $key): bool
    {
        return rtrim($base, '/') === $this->base && $key === $this->key;
    }

    /**
     * @return array{pepper: string, valid_until: int}|null
     */
    public function fetch_pepper(): ?array
    {
        $data = $this->decode($this->request('pepper', 'GET', null, self::MAX_SMALL));

        if (!is_array($data) || empty($data['pepper']) || !is_string($data['pepper'])) {
            return null;
        }

        return ['pepper' => $data['pepper'], 'valid_until' => (int) ($data['valid_until'] ?? 0)];
    }

    /**
     * @param array $batch Signals to send: the bare list, as the queue hands it out.
     * @return bool True only for HTTP 200.
     */
    public function send_signals(array $batch): bool
    {
        $body = wp_json_encode(array_values($batch));

        if (!is_string($body)) {
            return false;
        }

        $response = $this->request('reports', 'POST', $body, self::MAX_SMALL);

        return null !== $response && 200 === $response['code'];
    }

    /**
     * The raw envelope, unchanged. Null for 304, for any failure and while paused.
     *
     * @return string|null
     */
    public function fetch_feed(): ?string
    {
        $this->not_modified = false;
        $this->pending_etag = '';

        $headers  = [];
        $previous = (string) get_option(self::ETAG_OPTION, '');

        // Only for a list that still holds. A stored list that has expired protects nobody; answering it with 304 would keep it expired
        // for as long as the service's list does not change.
        if ('' !== $previous && SilentShield_Feed::has_current_list()) {
            $headers['If-None-Match'] = $previous;
        }

        $response = $this->request('feed', 'GET', null, SilentShield_Feed::MAX_BODY_BYTES, $headers);

        if (null === $response) {
            return null;
        }

        if (304 === $response['code']) {
            $this->not_modified = true;

            return null;
        }

        if (200 !== $response['code'] || '' === $response['body']) {
            return null;
        }

        $this->pending_etag = $response['etag'];

        return $response['body'];
    }

    /**
     * Why the last call gave nothing: no key, paused, a transport error or the status code.
     *
     * @return string Empty after a call that was answered 200.
     */
    public function last_outcome(): string
    {
        return $this->outcome;
    }

    /**
     * The last call as one word, for the page that says what is wrong.
     *
     * @return string ok, no_key, paused, unreachable, feature_off, rate_limited, avv_required, invalid_key or http_error.
     */
    public function last_code(): string
    {
        return $this->code;
    }

    /**
     * Whether the last feed request found nothing new (304).
     *
     * @return bool
     */
    public function not_modified(): bool
    {
        return $this->not_modified;
    }

    /**
     * Remember the ETag of the feed just fetched. Called once it has verified:
     * an ETag kept for a feed that was refused would answer 304 for ever.
     *
     * @return void
     */
    public function confirm_etag(): void
    {
        if ('' !== $this->pending_etag) {
            update_option(self::ETAG_OPTION, $this->pending_etag, false);
        }

        $this->pending_etag = '';
    }

    /**
     * One call. Null when nothing came back or the endpoint is paused.
     *
     * @param string               $endpoint pepper|reports|feed.
     * @param string               $method   GET or POST.
     * @param string|null          $body     JSON body for POST.
     * @param int                  $limit    Largest response read, in bytes.
     * @param array<string,string> $extra    Extra request headers.
     * @return array{code: int, body: string, etag: string}|null
     */
    private function request(string $endpoint, string $method, ?string $body, int $limit, array $extra = []): ?array
    {
        $this->outcome = '';
        $this->code    = '';

        if ('' === $this->key) {
            $this->outcome = 'no server key';
            $this->code    = 'no_key';

            return null;
        }

        if ($this->is_paused($endpoint)) {
            $this->outcome = $endpoint . ' is paused';
            $this->code    = 'paused';

            return null;
        }

        $started = microtime(true);

        // No Origin header, no cookies, nothing that names a visitor.
        $args = [
            'method'              => $method,
            'timeout'             => self::TIMEOUT,
            'redirection'         => 0,
            'limit_response_size' => $limit,
            'headers'             => array_merge([
                'X-API-Key'    => $this->key,
                'Accept'       => 'application/json',
                'Content-Type' => 'application/json',
            ], $extra),
        ];

        if (null !== $body) {
            $args['body'] = $body;
        }

        $url = $this->base . '/api/v1/reputation/' . $endpoint;

        try {
            $response = 'POST' === $method ? wp_remote_post($url, $args) : wp_remote_get($url, $args);
        } catch (\Throwable $e) {
            $this->outcome = 'the request raised ' . get_class($e);
            $this->code    = 'unreachable';
            $this->record($method, $endpoint, $started, 0, $body, '');

            return null;
        }

        if (is_wp_error($response)) {
            $this->outcome = 'no connection: ' . $response->get_error_code() . ': ' . $response->get_error_message();
            $this->code    = 'unreachable';
            $this->record($method, $endpoint, $started, 0, $body, '');

            return null;
        }

        $code = (int) wp_remote_retrieve_response_code($response);

        if (200 !== $code) {
            $this->outcome = 'HTTP ' . $code;
            $this->code    = in_array($code, [401, 403], true) ? 'invalid_key' : (404 === $code ? 'feature_off' : (429 === $code ? 'rate_limited' : 'http_error'));
        } else {
            $this->code = 'ok';
        }

        if (200 === $code) {
            // Whatever was wrong with the account is not any more.
            if (false !== get_option(self::AVV_OPTION, false)) {
                delete_option(self::AVV_OPTION);
            }
        } elseif (403 === $code && self::is_avv_refusal((string) wp_remote_retrieve_body($response))) {
            // Not a fault of the plugin and waiting does not cure it: the account
            // has to accept the agreement. Remembered so the settings can say so,
            // and the endpoint is left alone for a day.
            update_option(self::AVV_OPTION, time(), false);
            $this->pause($endpoint, self::PAUSE_OFF, 'avv_required');
            $this->outcome = 'the SilentShield account has no data processing agreement on record (avv_required)';
            $this->code    = 'avv_required';
        } elseif (404 === $code) {
            $this->pause($endpoint, self::PAUSE_OFF, 'feature_off');
        } elseif (429 === $code) {
            $after = (int) wp_remote_retrieve_header($response, 'retry-after');
            $this->pause($endpoint, max(self::PAUSE_MIN, min(self::PAUSE_MAX, $after)), 'rate_limited');
        } elseif (400 === $code && 'reports' === $endpoint) {
            // The pepper version the service holds is not the one we have.
            SilentShield_Pepper::forget();
        }

        $this->record($method, $endpoint, $started, $code, $body, (string) wp_remote_retrieve_body($response));

        return [
            'code' => $code,
            'body' => (string) wp_remote_retrieve_body($response),
            'etag' => (string) wp_remote_retrieve_header($response, 'etag'),
        ];
    }

    /**
     * Write the audit line for a finished call.
     *
     * @param string      $method   GET or POST.
     * @param string      $endpoint pepper|reports|feed.
     * @param float       $started  microtime(true) before the call.
     * @param int         $http     HTTP status, 0 when nothing came back.
     * @param string|null $sent     Request body.
     * @param string      $received Response body.
     * @return void
     */
    private function record(string $method, string $endpoint, float $started, int $http, ?string $sent, string $received): void
    {
        SilentShield_Exchange::record($method, '/api/v1/reputation/' . $endpoint, $this->key, $started, $http, $this->code, strlen((string) $sent), strlen($received), $sent, $received);
    }

    /**
     * Is this 403 the service saying the agreement is missing? Only that exact code counts.
     *
     * @param string $body Response body.
     * @return bool
     */
    private static function is_avv_refusal(string $body): bool
    {
        $data = json_decode($body, true);

        return is_array($data) && isset($data['code']) && 'avv_required' === $data['code'];
    }

    /**
     * Does the service currently say this account has no agreement on record?
     *
     * @return bool
     */
    public static function avv_required(): bool
    {
        return false !== get_option(self::AVV_OPTION, false);
    }

    /**
     * Forget every pause and the missing-agreement state, so the next job asks again.
     *
     * Called when the operator saves the SilentShield settings: after accepting the
     * agreement in the dashboard that is the way to ask now instead of tomorrow.
     *
     * @return void
     */
    public static function reset_pauses(): void
    {
        delete_option(self::PAUSE_OPTION);
        delete_option(self::AVV_OPTION);
    }

    /**
     * @param array|null $response A request() result.
     * @return array|null
     */
    private function decode(?array $response): ?array
    {
        if (null === $response || 200 !== $response['code']) {
            return null;
        }

        $data = json_decode($response['body'], true);

        return is_array($data) ? $data : null;
    }

    /**
     * @param string $endpoint Endpoint name.
     * @return bool
     */
    private function is_paused(string $endpoint): bool
    {
        $pauses = get_option(self::PAUSE_OPTION, []);

        return is_array($pauses) && (int) ($pauses[$endpoint] ?? 0) > time();
    }

    /**
     * @param string $endpoint Endpoint name.
     * @param int    $seconds  How long to leave it alone.
     * @param string $reason   Why: avv_required, feature_off or rate_limited.
     * @return void
     */
    private function pause(string $endpoint, int $seconds, string $reason): void
    {
        $pauses = get_option(self::PAUSE_OPTION, []);
        $pauses = is_array($pauses) ? $pauses : [];

        $pauses[$endpoint] = time() + $seconds;

        update_option(self::PAUSE_OPTION, $pauses, false);

        $until = gmdate('Y-m-d H:i', $pauses[$endpoint]) . ' UTC';

        /* translators: 1: name of the call, 2: date and time the pause ends, 3: reason code */
        $message = sprintf(__('SilentShield: calls for "%1$s" paused until %2$s (%3$s)', 'forge12-security'), $endpoint, $until, $reason);

        do_action('forge12_security/log', 'silentshield_service_paused', $message, 'avv_required' === $reason ? 'warning' : 'info', [
            LogText::KEY => LogText::of('SilentShield: calls for "%1$s" paused until %2$s (%3$s)', [$endpoint, $until, $reason]),
            'summary'    => ['endpoint' => $endpoint, 'reason' => $reason, 'until' => $pauses[$endpoint]],
        ]);
    }
}

/**
 * Hands out the transport. Only tests can swap it; production gets the real transport once SilentShield
 * is switched on and a server key is set, and Unavailable otherwise.
 */
final class SilentShield_Transport_Factory
{
    /** @var SilentShield_Transport|null */
    private static ?SilentShield_Transport $override = null;

    /** @var SilentShield_Transport_Http|null The real transport, kept for the request. */
    private static ?SilentShield_Transport_Http $http = null;

    /**
     * @return SilentShield_Transport
     */
    public static function get(): SilentShield_Transport
    {
        if (null !== self::$override) {
            return self::$override;
        }

        $settings = Forge12_Security::getInstance()->get_settings();
        $key      = isset($settings['hardening_silentshield_server_key']) && is_string($settings['hardening_silentshield_server_key'])
            ? $settings['hardening_silentshield_server_key']
            : '';

        // Without the switch and the server key there is nobody to talk to.
        if ('' === $key || empty($settings['hardening_silentshield_enabled'])) {
            return new SilentShield_Transport_Unavailable();
        }

        $base = Extension_Hardening_SilentShield::resolved_api_url();

        if (null === self::$http || !self::$http->is_for($base, $key)) {
            self::$http = new SilentShield_Transport_Http($base, $key);
        }

        return self::$http;
    }

    /**
     * Replace the transport (tests only); null resets.
     *
     * @param SilentShield_Transport|null $t Transport or null.
     * @return void
     */
    public static function set_for_tests(?SilentShield_Transport $t): void
    {
        self::$override = $t;
    }
}

<?php
/**
 * Asks the service what it makes of the two keys, and remembers the answer.
 *
 * A key typed into a field changes nothing anybody can see. The service is only
 * asked in the background, and a "no" (the function is off for the account, the
 * agreement is missing, the key is wrong) looks the same as a "yes" from the
 * outside. This is the part that asks on purpose, when a key is saved or the
 * check is pressed, and keeps one word per key for the page to turn into a sentence.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

use Forge12\Security\Controller\Extension_Hardening_SilentShield;
use Forge12\Security\Forge12_Security;

if (!defined('ABSPATH')) { exit; }

/**
 * Codes, per key:
 *
 *  website: ok, invalid, unreachable, unexpected, none
 *  server:  ok, feature_off, avv_required, invalid_key, rate_limited, unreachable,
 *           http_error, login_off, none
 */
final class SilentShield_Diagnosis
{
    /** Option holding the last answer: time, website, server. */
    public const OPTION = 'f12sec_ss_diagnosis';

    /**
     * Ask about the website key with one call to the login check.
     *
     * @param string $key The key to ask about.
     * @return array{code: string, http: int, error: string}
     */
    public static function probe_website(string $key): array
    {
        if ('' === $key) {
            return ['code' => 'none', 'http' => 0, 'error' => ''];
        }

        $started = microtime(true);
        $body    = wp_json_encode(['nonce' => 'f12sec-connection-test']);
        $response = wp_remote_post(Extension_Hardening_SilentShield::resolved_api_url() . '/v1/verify', [
            'headers' => [
                'Content-Type' => 'application/json',
                'api-key'      => $key,
            ],
            'body'    => $body,
            'timeout' => 8,
        ]);

        if (is_wp_error($response)) {
            SilentShield_Exchange::record('POST', '/v1/verify', $key, $started, 0, 'unreachable', strlen((string) $body), 0, $body, '');

            return ['code' => 'unreachable', 'http' => 0, 'error' => $response->get_error_message()];
        }

        $http = (int) wp_remote_retrieve_response_code($response);

        $answer = (string) wp_remote_retrieve_body($response);
        $result = self::website_code($http, $answer);
        SilentShield_Exchange::record('POST', '/v1/verify', $key, $started, $http, $result, strlen((string) $body), strlen($answer), $body, $answer);

        return ['code' => $result, 'http' => $http, 'error' => ''];
    }

    /**
     * What an answer from the login check says about the website key.
     *
     * The probe sends a nonce that was never issued, so a key the service accepts
     * is answered with a 403 that carries a verdict ("nonce not found" or the bot
     * verdict): the request got as far as judging the nonce, which only happens
     * past the key check. Only 401 and the named refusals of the key or the
     * account mean the key is not accepted.
     *
     * @param int    $http HTTP status.
     * @param string $body Response body.
     * @return string ok|invalid|unexpected.
     */
    public static function website_code(int $http, string $body): string
    {
        if ($http >= 200 && $http < 300) {
            return 'ok';
        }

        if (401 === $http) {
            return 'invalid';
        }

        if (403 === $http) {
            $data  = json_decode($body, true);
            $error = is_array($data) && isset($data['error']) && is_string($data['error']) ? $data['error'] : '';

            if ('nonce not found' === $error || (is_array($data) && isset($data['verdict']))) {
                return 'ok';
            }

            if (in_array($error, ['api_key_inactive', 'account_suspended'], true)) {
                return 'invalid';
            }
        }

        return 'unexpected';
    }

    /**
     * Ask about the server key by asking for the pepper, right now.
     *
     * Without the login check switched on the plugin never speaks to the service
     * with this key, so nothing is asked and the answer says so.
     *
     * @return string One of the server codes.
     */
    public static function probe_server(): string
    {
        $settings = Forge12_Security::getInstance()->get_settings();

        // Pressing the check or saving a key is the operator saying "ask again":
        // whatever was paused is let go, whether or not anything can be asked.
        SilentShield_Transport_Http::reset_pauses();

        if (empty($settings['hardening_silentshield_server_key'])) {
            return 'none';
        }

        if (empty($settings['hardening_silentshield_enabled'])) {
            return 'login_off';
        }

        SilentShield_Pepper::ask_again();

        $transport = SilentShield_Transport_Factory::get();

        if (!($transport instanceof SilentShield_Transport_Http)) {
            return 'login_off';
        }

        $code = $transport->last_code();

        return '' === $code || 'paused' === $code ? 'ok' : $code;
    }

    /**
     * Ask, remember and hand back what was found.
     *
     * @param bool        $website Ask about the website key.
     * @param bool        $server  Ask about the server key.
     * @param string|null $typed   The website key as typed, when it is not saved yet.
     * @return array The stored diagnosis.
     */
    public static function run(bool $website, bool $server, ?string $typed = null): array
    {
        $stored = self::stored();
        $result = ['time' => time(), 'website' => $stored['website'], 'server' => $stored['server'], 'error' => ''];

        if ($website) {
            $key = trim((string) $typed);
            if ('' === $key) {
                $key = (string) (Forge12_Security::getInstance()->get_settings()['hardening_silentshield_api_key'] ?? '');
            }
            $probe             = self::probe_website($key);
            $result['website'] = $probe['code'];
            $result['error']   = $probe['error'];
            $result['http']    = $probe['http'];
        }

        if ($server) {
            $result['server'] = self::probe_server();
        }

        self::remember($result['website'], $result['server'], $result['error']);

        return self::stored();
    }

    /**
     * Keep an answer for the page.
     *
     * @param string $website The website key's code.
     * @param string $server  The server key's code.
     * @param string $error   The text of a connection error, if there was one.
     * @return void
     */
    public static function remember(string $website, string $server, string $error = ''): void
    {
        update_option(self::OPTION, ['time' => time(), 'website' => $website, 'server' => $server, 'error' => $error], false);
    }

    /**
     * The last answer.
     *
     * @return array{time: int, website: string, server: string}
     */
    public static function stored(): array
    {
        $stored = get_option(self::OPTION, []);
        $stored = is_array($stored) ? $stored : [];

        return [
            'time'    => (int) ($stored['time'] ?? 0),
            'website' => (string) ($stored['website'] ?? ''),
            'server'  => (string) ($stored['server'] ?? ''),
        ];
    }
}

<?php
/**
 * Privacy-preserving request fingerprint: keyed hash of network prefix and User-Agent.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

use Forge12\Security\Controller\ControllerGDPR;
use Forge12\Security\Forge12_Security;

if (!defined('ABSPATH')) { exit; }

/**
 * Builds fingerprints that never contain the address itself.
 */
final class SilentShield_Fingerprint
{
    /**
     * Network prefix of an address: /24 for IPv4, /48 for IPv6.
     *
     * @param string $ip Client address.
     * @return string Prefix such as '203.0.113.0/24'; '' when invalid, private or reserved.
     */
    public static function prefix(string $ip): string
    {
        $packed = @inet_pton(trim($ip));
        if ($packed === false) {
            return '';
        }

        if (strlen($packed) === 16 && strncmp($packed, str_repeat("\0", 10) . "\xff\xff", 12) === 0) {
            $packed = substr($packed, 12);
        }

        $text = inet_ntop($packed);
        if ($text === false) {
            return '';
        }

        $flags = FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
        if (filter_var($text, FILTER_VALIDATE_IP, $flags) === false) {
            return '';
        }

        if (strlen($packed) === 4) {
            return inet_ntop(substr($packed, 0, 3) . "\0") . '/24';
        }

        return inet_ntop(substr($packed, 0, 6) . str_repeat("\0", 10)) . '/48';
    }

    /**
     * Keyed fingerprint of prefix and User-Agent.
     *
     * @param string $ip         Client address.
     * @param string $user_agent User-Agent header (may be empty).
     * @param string $pepper     Service-issued pepper.
     * @return string 64 hex characters; '' when prefix or pepper is empty.
     */
    public static function make(string $ip, string $user_agent, string $pepper): string
    {
        $prefix = self::prefix($ip);
        if ($prefix === '' || $pepper === '') {
            return '';
        }

        return hash_hmac('sha256', $prefix . "\n" . $user_agent, $pepper);
    }

    /**
     * Fingerprint of the current request; fails open with ''.
     *
     * @return string
     */
    public static function for_current_request(): string
    {
        try {
            $pepper = SilentShield_Pepper::get();
            if ($pepper === '') {
                return '';
            }

            // Behind a proxy nobody entered, the address is the proxy's: no visitor to speak of.
            if (TrustedProxies::forwarding_unresolved()) {
                return '';
            }

            $gdpr = Forge12_Security::getInstance()->get_controller(ControllerGDPR::class);
            $anonymizer = $gdpr ? $gdpr->get_extension('ip_anonymizer') : null;
            if (!$anonymizer) {
                return '';
            }

            return self::make((string) $anonymizer->get_client_ip(), RequestInput::user_agent(), $pepper);
        } catch (\Throwable $e) {
            return '';
        }
    }
}

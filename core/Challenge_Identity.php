<?php
/**
 * Who a challenge is about: a keyed hash of network prefix and User-Agent.
 *
 * @package Forge12Security
 * @since   3.10.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * The key every challenge record is filed under.
 *
 * It is derived on this server, from this installation's own secret, so the
 * standalone challenge needs nothing from SilentShield, not even a pepper. The
 * address itself is never stored: only the keyed hash of its network prefix
 * (/24 for IPv4, /48 for IPv6) together with the User-Agent.
 */
final class Challenge_Identity
{
    /**
     * Key for a visitor.
     *
     * @param string $ip         Client address.
     * @param string $user_agent User-Agent header, may be empty.
     * @return string 64 hex characters; '' when the address has no usable prefix (invalid, private or reserved).
     */
    public static function key(string $ip, string $user_agent): string
    {
        $prefix = SilentShield_Fingerprint::prefix($ip);

        if ('' === $prefix) {
            return '';
        }

        return hash_hmac('sha256', $prefix . "\n" . $user_agent, wp_salt('auth') . '|f12sec_challenge');
    }

    /**
     * Key for a network, whatever User-Agent it sends.
     *
     * A new User-Agent gives a new key(); limits that must hold for one network
     * as a whole are kept under this one instead.
     *
     * @param string $ip Client address.
     * @return string 64 hex characters; '' when the address has no usable prefix.
     * @since  3.11.5
     */
    public static function network_key(string $ip): string
    {
        $prefix = SilentShield_Fingerprint::prefix($ip);

        if ('' === $prefix) {
            return '';
        }

        return hash_hmac('sha256', $prefix, wp_salt('auth') . '|f12sec_challenge_network');
    }
}

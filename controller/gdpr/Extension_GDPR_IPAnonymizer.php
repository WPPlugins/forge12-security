<?php
/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\TrustedProxies;
use Forge12\Security\Forge12_Security;

/**
 * IP anonymization extension for GDPR compliance.
 *
 * Provides hashing, encryption, and decryption of IP addresses so that raw IPs
 * are never stored in plain text. Also resolves the client IP from various proxy headers.
 *
 * @since 1.0.0
 */
class Extension_GDPR_IPAnonymizer extends BaseControllerComponent
{
    /** @var string HMAC key derived from WordPress auth salt. */
    private string $hmac_key = '';

    /** @var string Encryption key derived from WordPress secure_auth salt. */
    private string $encryption_key = '';

    /**
     * Initialize cryptographic keys from WordPress salts.
     *
     * These two are the exception to the rule in {@see \Forge12\Security\Core\Secret}.
     * The salts are used here the way WordPress uses them itself in wp_hash():
     * as the key of an HMAC that never leaves this server. What is stored is the
     * digest of a visitor's address, from which the key cannot be recovered; the
     * salt itself is never written to a file, a log, a response or a request.
     * The firewall loader did write it to a file, and that is what Secret exists
     * for — this is not that.
     *
     * They stay on the salts rather than moving to a key of our own because both
     * are already applied to stored data: every blocked address is looked up by
     * its digest, and the encrypted addresses in the log can only be read back
     * with the key they were written with. Changing the key would unblock every
     * currently blocked address and make the stored addresses permanently
     * unreadable.
     *
     * @return void
     */
    public function on_init(): void
    {
        $this->hmac_key = wp_salt('auth');
        $this->encryption_key = wp_salt('secure_auth');

        // Late on purpose. Discarding a forwarding header from an unlisted
        // address is correct and silent, and silence is how a site behind an
        // unentered CDN first learns of it from the rate limiter. This records
        // who is sending them so the Firewall screen can say so — but on
        // `init`, not from get_client_ip(), which runs at plugins_loaded:2 on
        // every request and has no business writing to the database.
        add_action('init', [TrustedProxies::class, 'note_ignored_forwarder'], 20);

        // A local proxy that names the visitor only in X-Real-IP collapses all
        // visitors onto its own address until it is entered (since 3.11.5).
        // Recognised here, decided by the operator in an admin notice.
        add_action('init', [TrustedProxies::class, 'note_real_ip_only_proxy'], 20);
    }

    /**
     * Generate a one-way HMAC-SHA256 hash of an IP address.
     *
     * @param string $ip The IP address to hash.
     * @return string The hashed IP.
     */
    public function hash_ip(string $ip): string
    {
        return hash_hmac('sha256', $ip, $this->hmac_key);
    }

    /**
     * Encrypt an IP address using AES-256-CBC.
     *
     * @param string $ip The IP address to encrypt.
     * @return string Base64-encoded encrypted data with IV.
     */
    public function encrypt_ip(string $ip): string
    {
        $key = hash('sha256', $this->encryption_key, true);
        $iv = random_bytes(16);
        $encrypted = openssl_encrypt($ip, 'aes-256-cbc', $key, 0, $iv);

        return base64_encode($iv . '::' . $encrypted);
    }

    /**
     * Decrypt a previously encrypted IP address.
     *
     * @param string $encrypted_data Base64-encoded encrypted data with IV.
     * @return string The decrypted IP address, or empty string on failure.
     */
    public function decrypt_ip(string $encrypted_data): string
    {
        $key = hash('sha256', $this->encryption_key, true);
        $data = base64_decode($encrypted_data);

        if ($data === false) {
            return '';
        }

        $parts = explode('::', $data, 2);
        if (count($parts) !== 2) {
            return '';
        }

        $iv = $parts[0];
        $encrypted = $parts[1];

        $decrypted = openssl_decrypt($encrypted, 'aes-256-cbc', $key, 0, $iv);

        return $decrypted !== false ? $decrypted : '';
    }

    /**
     * Process an IP address by hashing and optionally encrypting it based on settings.
     *
     * @param string $ip The raw IP address.
     * @return array{hash: string, encrypted: string} Associative array with hash and optional encrypted IP.
     */
    public function process_ip(string $ip): array
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        $result = [
            'hash'      => $this->hash_ip($ip),
            'encrypted' => '',
        ];

        if (!empty($settings['gdpr_store_encrypted_ip'])) {
            $result['encrypted'] = $this->encrypt_ip($ip);
        }

        return $result;
    }

    /**
     * The unit a visitor is counted and blocked by: the address for IPv4, the
     * /64 for IPv6.
     *
     * Every VPS and most home connections are handed a whole IPv6 /64, so one
     * sender can take a fresh address for every request. A limit or a block
     * per full address is beaten that way. An IPv4 address mapped into IPv6
     * (`::ffff:192.0.2.1`) is the IPv4 address.
     *
     * Only ever hashed: the result is a key, not something to show or store in
     * the clear.
     *
     * @param string $ip A validated address.
     * @return string The address itself for IPv4, `<prefix>::/64` for IPv6, the input unchanged when it is no address.
     * @since  3.11.5
     */
    public static function network_key(string $ip): string
    {
        $packed = @inet_pton($ip);

        if (false === $packed || 16 !== strlen($packed)) {
            return $ip;
        }

        if (str_repeat("\0", 10) . "\xff\xff" === substr($packed, 0, 12)) {
            return (string) inet_ntop(substr($packed, 12));
        }

        return inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    /**
     * Determine the address this request came from.
     *
     * REMOTE_ADDR decides, unless the connection came from something entitled
     * to speak for a visitor: a proxy on the trust list, or a private address,
     * which means the request was terminated on this host or in this network.
     * Only then is a forwarding header read, and then from the right — see
     * {@see self::forwarded_client_ip()}.
     *
     * @return string The validated client IP address, or '0.0.0.0' if not determinable.
     */
    public function get_client_ip(): string
    {
        $remote = isset($_SERVER['REMOTE_ADDR'])
            ? trim(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])))
            : '';

        if (!filter_var($remote, FILTER_VALIDATE_IP)) {
            return '0.0.0.0';
        }

        // The connection itself, believed unless something entitled to speak
        // for the visitor is in front of it.
        //
        // Until 3.5.7 this method read the forwarding headers *first* and took
        // `$ips[0]` out of X-Forwarded-For — the leftmost entry, which is the
        // one the client writes. It needed neither a proxy nor a
        // misconfiguration: a single header made any visitor into any address,
        // and the rate limit, the login lockout and the block list all followed
        // that claim.
        //
        // Two conditions let a header outrank the connection, and both mean the
        // connection cannot be the visitor:
        //   - the peer is a configured or preset proxy, or
        //   - the peer is a private address, so something on this host or in
        //     this network terminated the request.
        //
        // Which header counts depends on who is in front (since 3.11.5). Until
        // then CF-Connecting-IP and X-Real-IP were read from any proxy or
        // private peer. A local nginx, Traefik or a load balancer pass both
        // through as the client sent them, so behind any of those a visitor
        // chose his own address again.
        $from_proxy = TrustedProxies::contains($remote);

        if (!$from_proxy && TrustedProxies::is_public($remote)) {
            return $remote;
        }

        $forwarded = $this->forwarded_client_ip(
            TrustedProxies::is_cloudflare($remote),
            TrustedProxies::is_entered($remote)
        );

        return '' !== $forwarded ? $forwarded : $remote;
    }

    /**
     * The visitor address out of the forwarding headers, read from the right.
     *
     * `X-Forwarded-For` grows left to right: each proxy appends the address it
     * received the request from. The rightmost entry is therefore the one the
     * last proxy wrote and the client could not, while the leftmost is whatever
     * the client claimed. Reading it backwards and skipping the entries that
     * belong to known proxies lands on the first address nobody vouched for —
     * which is the visitor.
     *
     * The last remaining entry is never skipped. With an empty trust list this
     * still yields the rightmost address, which is strictly better than the
     * leftmost and is what makes this safe before anything is configured.
     *
     * @param bool $from_cloudflare Whether the connection comes from Cloudflare's edge.
     * @param bool $from_entered    Whether the connection comes from a proxy somebody entered.
     * @return string A validated address, or an empty string when there is none.
     * @since  3.5.7
     */
    private function forwarded_client_ip(bool $from_cloudflare = false, bool $from_entered = false): string
    {
        // Cloudflare writes exactly one address and does not append, so there
        // is nothing to walk. Only Cloudflare writes it: from anybody else it
        // is whatever the client put there.
        if ($from_cloudflare && !empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
            $cf = trim(sanitize_text_field(wp_unslash($_SERVER['HTTP_CF_CONNECTING_IP'])));

            if (filter_var($cf, FILTER_VALIDATE_IP)) {
                return $cf;
            }
        }

        if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            $raw  = sanitize_text_field(wp_unslash($_SERVER['HTTP_X_FORWARDED_FOR']));
            $list = array_values(array_filter(array_map('trim', explode(',', $raw))));

            // Keys are preserved, so $index stays the position in the header as
            // it was sent: 0 is the leftmost. Walking the reversed list means
            // walking from the right.
            foreach (array_reverse($list, true) as $index => $candidate) {
                // Strip a port; "1.2.3.4:5678" is a shape real proxies emit.
                if (!filter_var($candidate, FILTER_VALIDATE_IP)) {
                    $candidate = (string) preg_replace('/:\d+$/', '', $candidate);
                }

                if (!filter_var($candidate, FILTER_VALIDATE_IP)) {
                    continue;
                }

                // The leftmost entry is never skipped, however the list looks:
                // walking off the end would leave no address at all, and one
                // bucket for everybody is the collapse this exists to prevent.
                if ($index > 0 && TrustedProxies::contains($candidate)) {
                    continue;
                }

                return $candidate;
            }
        }

        // One address and no list to read from the right: only a proxy that
        // somebody entered is known to overwrite it rather than pass it on.
        if ($from_entered && !empty($_SERVER['HTTP_X_REAL_IP'])) {
            $real = trim(sanitize_text_field(wp_unslash($_SERVER['HTTP_X_REAL_IP'])));

            if (filter_var($real, FILTER_VALIDATE_IP)) {
                return $real;
            }
        }

        return '';
    }
}

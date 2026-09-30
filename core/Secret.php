<?php
/**
 * @package Forge12Security
 * @since   3.5.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Secrets this plugin owns.
 *
 * Everywhere a keyed hash is needed — a visitor fingerprint, an address hashed
 * into the standalone firewall loader — the obvious key is `wp_salt('auth')`.
 * It is the wrong one. That salt is what WordPress signs session cookies with:
 * anything that copies it out of `wp-config.php`, into a file or a log or a
 * request, hands over the ability to forge a logged-in session for any user on
 * the site. The firewall loader did exactly that, and wrote the salt into a
 * PHP file inside the plugin directory.
 *
 * Nothing here needs WordPress's salt. It needs *a* secret that is stable for
 * this installation and unknown outside it, which is what this class hands out.
 *
 * @since 3.5.0
 */
class Secret
{
    /**
     * Option holding this installation's own secrets, keyed by purpose.
     *
     * @since 3.5.0
     */
    public const OPTION = 'f12_security_secrets';

    /**
     * A secret for one purpose, created on first use and kept afterwards.
     *
     * Separate purposes get separate secrets, so a value that has to be written
     * somewhere readable — the firewall loader's config, for instance — cannot
     * be used to forge anything that another part of the plugin signs.
     *
     * @param string $purpose Identifier for what the secret is used for.
     * @return string A 64 character hex secret.
     * @since  3.5.0
     */
    public static function get(string $purpose): string
    {
        $purpose = sanitize_key($purpose);

        if ('' === $purpose) {
            $purpose = 'default';
        }

        $secrets = get_option(self::OPTION, []);

        if (!is_array($secrets)) {
            $secrets = [];
        }

        if (!empty($secrets[$purpose]) && is_string($secrets[$purpose])) {
            return $secrets[$purpose];
        }

        $secret = bin2hex(self::random_bytes(32));

        $secrets[$purpose] = $secret;
        // Not autoloaded: these are read on the few requests that need them,
        // not on every page load.
        update_option(self::OPTION, $secrets, false);

        return $secret;
    }

    /**
     * Forget a secret so the next call mints a new one.
     *
     * @param string $purpose Identifier for what the secret is used for.
     * @return void
     * @since  3.5.0
     */
    public static function rotate(string $purpose): void
    {
        $purpose = sanitize_key($purpose);
        $secrets = get_option(self::OPTION, []);

        if (!is_array($secrets) || !isset($secrets[$purpose])) {
            return;
        }

        unset($secrets[$purpose]);
        update_option(self::OPTION, $secrets, false);
    }

    /**
     * Random bytes, with a fallback for hosts where the CSPRNG throws.
     *
     * @param int $length Number of bytes.
     * @return string The random bytes.
     * @since  3.5.0
     */
    private static function random_bytes(int $length): string
    {
        try {
            return random_bytes($length);
        } catch (\Exception $e) {
            // wp_generate_password() draws on the same sources WordPress uses
            // for nonces and password resets. Reaching this line at all means
            // the platform has no CSPRNG, which is worth knowing about.
            return substr(hash('sha256', wp_generate_password(64, true, true), true), 0, $length);
        }
    }
}

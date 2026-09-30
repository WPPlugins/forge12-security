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
use Forge12\Security\Forge12_Security;

/**
 * Security headers extension that adds HTTP security headers to frontend responses.
 *
 * Includes X-Content-Type-Options, X-Frame-Options, X-XSS-Protection, Referrer-Policy,
 * Permissions-Policy, HSTS, and optional Content-Security-Policy.
 *
 * @since 1.0.0
 */
class Extension_Hardening_Headers extends BaseControllerComponent
{
    /**
     * Register security header hooks based on plugin settings.
     *
     * @return void
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();

        if (!$app->is_module_enabled('hardening')) {
            return;
        }

        $settings = $app->get_settings();

        if (!empty($settings['hardening_security_headers'])) {
            add_action('send_headers', [$this, 'add_security_headers']);
        }

        $csp = trim($settings['hardening_csp_header'] ?? '');
        if (!empty($csp)) {
            // Strip newlines and null bytes to prevent header injection
            $csp = str_replace(["\r", "\n", "\0"], '', $csp);
            if (preg_match('/^[\x20-\x7E]+$/', $csp)) {
                add_action('send_headers', function () use ($csp) {
                    if (!is_admin()) {
                        header('Content-Security-Policy: ' . $csp);
                    }
                });
            }
        }
    }

    /**
     * Send HTTP security headers on frontend requests.
     *
     * @return void
     */
    public function add_security_headers(): void
    {
        if (is_admin()) {
            return;
        }

        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: SAMEORIGIN');
        header('X-XSS-Protection: 1; mode=block');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Permissions-Policy: camera=(), microphone=(), geolocation=()');

        if (is_ssl()) {
            header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        }
    }

    /**
     * Get the current status of security headers.
     *
     * @return array<string, bool> Associative array of header statuses.
     */
    public function get_headers_status(): array
    {
        return [
            'x_content_type'  => true,
            'x_frame_options' => true,
            'x_xss_protection' => true,
            'referrer_policy' => true,
            'permissions_policy' => true,
            'hsts'             => is_ssl(),
        ];
    }
}

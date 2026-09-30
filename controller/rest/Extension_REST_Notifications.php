<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;

/**
 * REST API extension for notification management and testing.
 *
 * Provides an endpoint to send test emails to the configured notification address.
 *
 * @since 3.0.0
 */
class Extension_REST_Notifications extends BaseControllerComponent
{
    /**
     * Initialize the extension and hook into the REST API.
     *
     * @return void
     * @since  3.0.0
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register notification-related REST API routes.
     *
     * @return void
     * @since  3.0.0
     */
    public function register_routes(): void
    {
        register_rest_route(ControllerREST::NAMESPACE, '/notifications/test/email', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'send_test_email'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        // Somebody can take themselves off the alert list from any message,
        // without an account. This is where that is visible and reversible —
        // otherwise an address would go quiet with nothing on any screen to
        // say why, which is worse than the flood it fixes.
        register_rest_route(ControllerREST::NAMESPACE, '/notifications/opt-outs', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'list_opt_outs'],
                'permission_callback' => [$this, 'check_permission'],
            ],
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'delete_opt_out'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'email' => [
                        'required'          => true,
                        'type'              => 'string',
                        'sanitize_callback' => 'sanitize_email',
                    ],
                ],
            ],
        ]);
    }

    /**
     * The addresses that have unsubscribed from alerts.
     *
     * @return \WP_REST_Response
     * @since  3.3.15
     */
    public function list_opt_outs(): \WP_REST_Response
    {
        return new \WP_REST_Response(
            ['emails' => \Forge12\Security\Core\AlertRecipients::opted_out()],
            200
        );
    }

    /**
     * Put an address back on the alert list.
     *
     * @param \WP_REST_Request $request The request.
     * @return \WP_REST_Response
     * @since  3.3.15
     */
    public function delete_opt_out(\WP_REST_Request $request): \WP_REST_Response
    {
        $email = (string) $request->get_param('email');

        if (!is_email($email)) {
            return new \WP_REST_Response(
                ['success' => false, 'message' => __('That is not a valid email address.', 'forge12-security')],
                400
            );
        }

        $restored = \Forge12\Security\Core\AlertRecipients::resubscribe($email);

        return new \WP_REST_Response(
            [
                'success' => $restored,
                'message' => $restored
                    ? __('That address will receive security alerts again, if it is still on the recipient list.', 'forge12-security')
                    : __('That address had not unsubscribed.', 'forge12-security'),
            ],
            200
        );
    }

    /**
     * Check whether the current user has permission to access notification endpoints.
     *
     * @return bool True if the user can manage options.
     * @since  3.0.0
     */
    public function check_permission(): bool
    {
        return current_user_can('manage_options');
    }

    /**
     * Send a test email to the configured notification address.
     *
     * Verifies that the notification email setting is configured, then sends
     * a test message to confirm delivery works correctly.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Success or failure response.
     * @since  3.0.0
     */
    public function send_test_email(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        $email = $settings['notification_email'] ?? '';

        if (empty($email)) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('No notification email address configured. Please set one in the settings first.', 'forge12-security'),
            ], 400);
        }

        if (!is_email($email)) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('The configured notification email address is not valid.', 'forge12-security'),
            ], 400);
        }

        $site_name = get_bloginfo('name');
        $timestamp = current_time('Y-m-d H:i:s');

        /* translators: %s: site name */
        $subject = sprintf(__('[%s] Security Notification Test', 'forge12-security'), $site_name);

        $body = '<!DOCTYPE html>'
            . '<html lang="en"><head><meta charset="UTF-8"></head>'
            . '<body style="font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,sans-serif;background:#f0f2f5;padding:20px;">'
            . '<div style="max-width:600px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,0.08);">'
            . '<div style="background:#2271b1;padding:20px 24px;color:#fff;">'
            . '<h1 style="margin:0;font-size:18px;">&#128737; ' . esc_html($site_name) . ' Security</h1>'
            . '</div>'
            . '<div style="padding:24px;">'
            . '<h2 style="margin:0 0 16px;color:#1d2327;font-size:16px;">' . esc_html__('Test Notification', 'forge12-security') . '</h2>'
            . '<p style="color:#50575e;line-height:1.6;">'
            . esc_html__('This is a test email from Forge12 Security. If you received this message, your email notifications are configured correctly.', 'forge12-security')
            . '</p>'
            . '<p style="color:#a7aaad;font-size:13px;margin-top:16px;">'
            /* translators: %s: timestamp */
            . sprintf(esc_html__('Sent at: %s', 'forge12-security'), esc_html($timestamp))
            . '</p>'
            . '</div>'
            . '<div style="padding:16px 24px;text-align:center;color:#a7aaad;font-size:12px;border-top:1px solid #f0f0f0;">'
            . esc_html__('This is an automated notification from Forge12 Security.', 'forge12-security')
            . '</div>'
            . '</div>'
            . '</body></html>';

        $headers = ['Content-Type: text/html; charset=UTF-8'];

        $sent = wp_mail($email, $subject, $body, $headers);

        if ($sent) {
            return new \WP_REST_Response([
                'success' => true,
                'message' => sprintf(
                    /* translators: %s: email address */
                    __('Test email sent successfully to %s.', 'forge12-security'),
                    $email
                ),
            ], 200);
        }

        return new \WP_REST_Response([
            'success' => false,
            'message' => __('Failed to send test email. Please check your WordPress email configuration.', 'forge12-security'),
        ], 500);
    }
}

<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\AlertRecipients;
use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\MailLayout;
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

        // The weekly report and the attack alert, sent now to the notification address, so what the mails look like
        // can be seen without waiting for a week or for an attack.
        register_rest_route(ControllerREST::NAMESPACE, '/notifications/test/report', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'send_test_report'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/notifications/test/attack', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'send_test_attack'],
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
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * Send the weekly report now, as a test.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.11.3
     */
    public function send_test_report(\WP_REST_Request $request): \WP_REST_Response
    {
        $to = $this->test_recipients();

        if ($to instanceof \WP_REST_Response) {
            return $to;
        }

        $report = Forge12_Security::getInstance()->get_controller(ControllerLogging::class)->get_extension('weekly_report');

        return $this->test_answer(null !== $report && $report->send_test($to), $to);
    }

    /**
     * Send the attack alert now, as a test.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.11.3
     */
    public function send_test_attack(\WP_REST_Request $request): \WP_REST_Response
    {
        $to = $this->test_recipients();

        if ($to instanceof \WP_REST_Response) {
            return $to;
        }

        $alert = Forge12_Security::getInstance()->get_controller(ControllerLogging::class)->get_extension('attack_alert');

        return $this->test_answer(null !== $alert && $alert->send_test($to), $to);
    }

    /**
     * The addresses a test goes to: the notification address, as the test email does, one copy each.
     *
     * @return string[]|\WP_REST_Response The addresses, or the answer to give when there are none.
     */
    private function test_recipients()
    {
        $settings = Forge12_Security::getInstance()->get_settings();
        $to       = AlertRecipients::active((string) ($settings['notification_email'] ?? ''));

        if ([] === $to) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('No notification email address configured. Please set one in the settings first.', 'forge12-security'),
            ], 400);
        }

        return $to;
    }

    /**
     * @param bool     $sent Whether the mail system took every copy.
     * @param string[] $to   The addresses.
     * @return \WP_REST_Response
     */
    private function test_answer(bool $sent, array $to): \WP_REST_Response
    {
        if ($sent) {
            return new \WP_REST_Response([
                'success' => true,
                'message' => sprintf(
                    /* translators: %s: email address(es) */
                    __('Test email sent successfully to %s.', 'forge12-security'),
                    implode(', ', $to)
                ),
            ], 200);
        }

        return new \WP_REST_Response([
            'success' => false,
            'message' => __('Failed to send test email. Please check your WordPress email configuration.', 'forge12-security'),
        ], 500);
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
        // One copy for each address of the setting. The list is comma separated, and a list is not one valid address.
        $to = $this->test_recipients();

        if ($to instanceof \WP_REST_Response) {
            return $to;
        }

        $site_name = get_bloginfo('name');
        $timestamp = current_time('Y-m-d H:i:s');

        /* translators: %s: site name */
        $subject = sprintf(__('[%s] Security Notification Test', 'forge12-security'), $site_name);

        // Same tables as the report and the alert: the first version of this mail was built of divs and
        // arrived without margins in help desks and Outlook.
        $body = MailLayout::page(
            MailLayout::brand(),
            __('Test Notification', 'forge12-security'),
            $site_name,
            MailLayout::paragraph(__('This is a test email from Forge12 Security. If you received this message, your email notifications are configured correctly.', 'forge12-security'))
            . MailLayout::paragraph(sprintf(
                /* translators: %s: timestamp */
                __('Sent at: %s', 'forge12-security'),
                $timestamp
            ), true)
        );

        $headers = ['Content-Type: text/html; charset=UTF-8'];

        $sent = true;

        foreach ($to as $email) {
            $sent = wp_mail($email, $subject, $body, $headers) && $sent;
        }

        return $this->test_answer($sent, $to);
    }
}

<?php
/**
 * The operator's side of the challenge: help requests and exceptions.
 *
 * @package Forge12Security
 * @since   3.10.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\Challenge_Exceptions;
use Forge12\Security\Core\Challenge_Requests;

/**
 * Lists the requests visitors left on the help page, lets an administrator
 * grant or decline them, and manages the exceptions (address range or path).
 *
 * A visitor's key is never part of an answer: the operator sees the reference
 * the visitor quotes, and acts on the request id.
 */
class Extension_REST_Challenge extends BaseControllerComponent
{
    /**
     * Hook the REST API.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register the routes.
     *
     * @return void
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        register_rest_route($ns, '/challenge/requests', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_requests'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/challenge/requests/grant', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'grant_request'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id'     => ['type' => 'string', 'required' => true],
                    'days'   => ['type' => 'integer', 'required' => true],
                    'reason' => ['type' => 'string', 'required' => true],
                ],
            ],
        ]);

        register_rest_route($ns, '/challenge/requests/decline', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'decline_request'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id'     => ['type' => 'string', 'required' => true],
                    'reason' => ['type' => 'string', 'required' => false],
                ],
            ],
        ]);

        register_rest_route($ns, '/challenge/exceptions', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_exceptions'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'add_exception'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'type'   => ['type' => 'string', 'required' => true, 'enum' => ['range', 'path']],
                    'value'  => ['type' => 'string', 'required' => true],
                    'reason' => ['type' => 'string', 'required' => true],
                    'days'   => ['type' => 'integer', 'required' => true],
                ],
            ],
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'remove_exception'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'string', 'required' => true],
                ],
            ],
        ]);
    }

    /**
     * Only administrators.
     *
     * @return bool True when the current user may manage this.
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * The requests, newest first. Without the visitor's key.
     *
     * @return \WP_REST_Response
     */
    public function get_requests(): \WP_REST_Response
    {
        $rows = [];

        foreach (array_reverse(Challenge_Requests::all()) as $row) {
            $rows[] = [
                'id'       => $row['id'],
                'ref'      => $row['ref'],
                'email'    => (string) ($row['email'] ?? ''),
                'message'  => (string) ($row['message'] ?? ''),
                'created'  => (int) $row['created'],
                'status'   => (string) $row['status'],
                'decided'  => (int) ($row['decided'] ?? 0),
                'decision' => (string) ($row['decision'] ?? ''),
            ];
        }

        return new \WP_REST_Response(['requests' => $rows], 200);
    }

    /**
     * Let the visitor of a request through for a number of days.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response|\WP_Error
     */
    public function grant_request(\WP_REST_Request $request)
    {
        $result = Challenge_Requests::grant(
            sanitize_text_field((string) $request->get_param('id')),
            absint($request->get_param('days')),
            sanitize_text_field((string) $request->get_param('reason'))
        );

        if (is_wp_error($result)) {
            return $this->fail($result);
        }

        return new \WP_REST_Response(['success' => true, 'exception' => $this->present($result)], 200);
    }

    /**
     * Turn a request down.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response|\WP_Error
     */
    public function decline_request(\WP_REST_Request $request)
    {
        $done = Challenge_Requests::decline(
            sanitize_text_field((string) $request->get_param('id')),
            sanitize_text_field((string) $request->get_param('reason'))
        );

        if (!$done) {
            return new \WP_Error('f12_not_found', __('There is no such request.', 'forge12-security'), ['status' => 404]);
        }

        return new \WP_REST_Response(['success' => true], 200);
    }

    /**
     * The exceptions that have not ended.
     *
     * @return \WP_REST_Response
     */
    public function get_exceptions(): \WP_REST_Response
    {
        $rows = [];

        foreach (Challenge_Exceptions::all() as $entry) {
            $rows[] = $this->present($entry);
        }

        return new \WP_REST_Response(['exceptions' => $rows], 200);
    }

    /**
     * Add an exception for an address range or a path.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response|\WP_Error
     */
    public function add_exception(\WP_REST_Request $request)
    {
        $result = Challenge_Exceptions::add(
            sanitize_key((string) $request->get_param('type')),
            sanitize_text_field((string) $request->get_param('value')),
            sanitize_text_field((string) $request->get_param('reason')),
            absint($request->get_param('days'))
        );

        if (is_wp_error($result)) {
            return $this->fail($result);
        }

        return new \WP_REST_Response(['success' => true, 'exception' => $this->present($result)], 200);
    }

    /**
     * Take an exception away.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response|\WP_Error
     */
    public function remove_exception(\WP_REST_Request $request)
    {
        if (!Challenge_Exceptions::remove(sanitize_text_field((string) $request->get_param('id')))) {
            return new \WP_Error('f12_not_found', __('There is no such exception.', 'forge12-security'), ['status' => 404]);
        }

        return new \WP_REST_Response(['success' => true], 200);
    }

    /**
     * An exception as the page shows it. A visitor key is replaced by its reference.
     *
     * @param array $entry Entry from Challenge_Exceptions.
     * @return array
     */
    private function present(array $entry): array
    {
        $value = (string) $entry['value'];

        if ('visitor' === $entry['type']) {
            $value = Challenge_Requests::reference($value);
        }

        return [
            'id'      => (string) $entry['id'],
            'type'    => (string) $entry['type'],
            'value'   => $value,
            'reason'  => (string) $entry['reason'],
            'created' => (int) $entry['created'],
            'until'   => (int) $entry['until'],
        ];
    }

    /**
     * A refusal from the core classes as a 400 answer.
     *
     * @param \WP_Error $error The refusal.
     * @return \WP_Error
     */
    private function fail(\WP_Error $error): \WP_Error
    {
        return new \WP_Error('f12_' . $error->get_error_code(), $error->get_error_message(), ['status' => 'not_found' === $error->get_error_code() ? 404 : 400]);
    }
}

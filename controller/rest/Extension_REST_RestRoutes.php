<?php
/**
 * The REST routes this site has been asked for, and what to do about each.
 *
 * "Restrict REST API" is a switch that refuses every anonymous request, and
 * until now the only way to make an exception was a filter in a mu-plugin. That
 * is a fine answer for a developer and no answer at all for the operator who
 * notices their cookie banner has stopped recording consent. This is the page
 * that answers it instead: what has been asked for, how often, what happened,
 * and a decision per route.
 *
 * @package Forge12Security
 * @since   3.7.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_RestRoute;

class Extension_REST_RestRoutes extends BaseControllerComponent
{
    /**
     * Hook the REST API.
     *
     * @return void
     * @since  3.7.0
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register the routes.
     *
     * @return void
     * @since  3.7.0
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        register_rest_route($ns, '/hardening/rest-routes', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_routes'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/hardening/rest-routes/decision', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'set_decision'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'route'    => [
                        'type'     => 'string',
                        'required' => true,
                    ],
                    'decision' => [
                        'type'     => 'string',
                        'required' => true,
                        'enum'     => [
                            Model_RestRoute::DECISION_DEFAULT,
                            Model_RestRoute::DECISION_ALLOW,
                            Model_RestRoute::DECISION_BLOCK,
                        ],
                    ],
                ],
            ],
        ]);

        register_rest_route($ns, '/hardening/rest-routes/observed', [
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'forget_observed'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);
    }

    /**
     * Only administrators.
     *
     * @return bool True when the current user may manage this.
     * @since  3.7.0
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * The model, with the app it needs.
     *
     * @return Model_RestRoute The model.
     * @since  3.7.0
     */
    private function model(): Model_RestRoute
    {
        return new Model_RestRoute(Forge12_Security::getInstance());
    }

    /**
     * The presets, loaded only when somebody looks at the page.
     *
     * Required here rather than at plugin load on purpose. The file calls __()
     * for its descriptions, and this plugin builds its controllers before
     * `init` — a translation asked for that early comes back in English and
     * earns a notice from WordPress for the trouble.
     *
     * @return array<int, array<string, string>> The presets.
     * @since  3.7.0
     */
    private function presets(): array
    {
        $file = F12_SECURITY_DIR . 'data/rest-route-presets.php';

        if (!is_readable($file)) {
            return [];
        }

        $presets = require $file;

        return is_array($presets) ? $presets : [];
    }

    /**
     * What the page shows.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response The observed routes, the presets and the state.
     * @since  3.7.0
     */
    public function get_routes(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;

        $model = $this->model();
        $table = $model->get_table_name();
        $settings = (array) Forge12_Security::getInstance()->get_settings();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Reading the plugin's own table.
        $rows = $wpdb->get_results(
            "SELECT route, rest_namespace, decision, hits, blocked_hits, first_seen, last_seen
             FROM `{$table}`
             ORDER BY blocked_hits DESC, hits DESC, route ASC
             LIMIT 500",
            ARRAY_A
        );

        $observed = array_map(
            static function (array $row): array {
                return [
                    'route'        => (string) $row['route'],
                    'namespace'    => (string) $row['rest_namespace'],
                    'decision'     => (string) $row['decision'],
                    'hits'         => (int) $row['hits'],
                    'blocked_hits' => (int) $row['blocked_hits'],
                    // Stored in UTC; the page prints these as they come, so
                    // they leave here in the site's local time.
                    'first_seen'   => '' !== (string) $row['first_seen'] ? get_date_from_gmt((string) $row['first_seen']) : '',
                    'last_seen'    => '' !== (string) $row['last_seen'] ? get_date_from_gmt((string) $row['last_seen']) : '',
                ];
            },
            (array) $rows
        );

        $decisions = Model_RestRoute::decisions();

        // A preset is "in force" when its route carries an allow decision,
        // whether it was ticked here or the route was opened in the list. One
        // fact, read one way, so the tick cannot disagree with the behaviour.
        $presets = array_map(
            static function (array $preset) use ($decisions): array {
                $preset['enabled'] = Model_RestRoute::DECISION_ALLOW === ($decisions[$preset['route']] ?? '');

                return $preset;
            },
            $this->presets()
        );

        return new \WP_REST_Response([
            'restriction_enabled' => !empty($settings['hardening_restrict_rest_api']),
            'recording_enabled'   => !empty($settings['hardening_rest_routes_log']),
            'typed_routes'        => (string) ($settings['hardening_rest_allow_routes'] ?? ''),
            'observed'            => $observed,
            'presets'             => array_values($presets),
            'decisions'           => $decisions,
        ], 200);
    }

    /**
     * Open or close one route, or hand it back to the global setting.
     *
     * The row is created when it does not exist, so a preset or a route typed
     * by hand can be decided about before anything has ever called it.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response What is now in force.
     * @since  3.7.0
     */
    public function set_decision(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;

        $route = Model_RestRoute::normalise((string) $request->get_param('route'));
        $decision = (string) $request->get_param('decision');

        if ('' === $route) {
            return new \WP_REST_Response(
                ['message' => __('That is not a route.', 'forge12-security')],
                400
            );
        }

        $model = $this->model();
        $table = $model->get_table_name();
        $now = current_time('mysql', true);

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- Prepared below.
        $wpdb->query(
            $wpdb->prepare(
                "INSERT INTO `{$table}` (route, rest_namespace, decision, hits, blocked_hits, first_seen, last_seen)
                 VALUES (%s, %s, %s, 0, 0, %s, %s)
                 ON DUPLICATE KEY UPDATE decision = %s",
                $route,
                Model_RestRoute::namespace_of($route),
                $decision,
                $now,
                $now,
                $decision
            )
        );

        $decisions = $model->sync_decisions();

        do_action('forge12_security/log', 'rest_route_decision', sprintf(
            /* translators: 1: the REST route, 2: the decision, one of default, allow or block */
            __('REST route %1$s set to "%2$s".', 'forge12-security'),
            $route,
            $decision
        ), 'info');

        return new \WP_REST_Response([
            'route'     => $route,
            'decision'  => $decision,
            'decisions' => $decisions,
        ], 200);
    }

    /**
     * Forget what has been observed, keeping every decision.
     *
     * Two different things live in one table: what the site has been asked for,
     * and what the operator decided about it. Only the first is disposable, and
     * a button that threw away the second along with it would be a trap.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response How many rows were forgotten.
     * @since  3.7.0
     */
    public function forget_observed(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;

        $table = $this->model()->get_table_name();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Housekeeping on the plugin's own table.
        $removed = (int) $wpdb->query(
            $wpdb->prepare("DELETE FROM `{$table}` WHERE decision = %s", Model_RestRoute::DECISION_DEFAULT)
        );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Housekeeping on the plugin's own table.
        $wpdb->query(
            $wpdb->prepare("UPDATE `{$table}` SET hits = 0, blocked_hits = 0 WHERE decision <> %s", Model_RestRoute::DECISION_DEFAULT)
        );

        return new \WP_REST_Response([
            'removed'  => $removed,
            'message'  => sprintf(
                /* translators: %d: number of routes */
                _n('%d observed route forgotten. Your decisions are untouched.', '%d observed routes forgotten. Your decisions are untouched.', $removed, 'forge12-security'),
                $removed
            ),
        ], 200);
    }
}

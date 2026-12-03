<?php
/**
 * @package Forge12Security
 * @since   3.3.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_AIBotHit;

/**
 * REST endpoints for AI crawler detection.
 *
 * Reading the overview, the catalog and the stored decisions, and writing a new
 * decision, all happen here. Extension_Firewall_AIBots is what acts on what is
 * written.
 *
 * @package Forge12Security
 * @since   3.3.0
 */
class Extension_REST_AIBots extends BaseControllerComponent
{
    /**
     * Option holding the per-bot and per-category decisions.
     *
     * @since 3.3.0
     */
    public const OPTION_DECISIONS = 'f12_security_ai_bot_decisions';

    /**
     * Initialize the extension and hook into the REST API.
     *
     * @return void
     * @since  3.3.0
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register the AI crawler routes.
     *
     * @return void
     * @since  3.3.0
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        register_rest_route($ns, '/ai-bots/overview', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_overview'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'days' => ['type' => 'integer', 'default' => 30, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/ai-bots/catalog', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_catalog'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        $decisions = [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_decisions'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ];

        // The decision is read and enforced by Extension_Firewall_AIBots, so it
        // can always be written. It used to be registered only where the add-on
        // answered a filter, which made storing a decision a paid step for a
        // block the plugin performs itself.
        $decisions[] = [
            'methods'             => 'POST',
            'callback'            => [$this, 'update_decisions'],
            'permission_callback' => [$this, 'check_permission'],
            'args'                => [
                'bots'  => ['type' => 'object', 'default' => []],
                'types' => ['type' => 'object', 'default' => []],
            ],
        ];

        register_rest_route($ns, '/ai-bots/decisions', $decisions);
    }

    /**
     * Check whether the current user may manage AI crawler settings.
     *
     * @return bool True if the user can manage options.
     * @since  3.3.0
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * Crawler activity grouped by bot and by category.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The overview payload.
     * @since  3.3.0
     */
    public function get_overview(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $days = max(1, min(365, (int) $request->get_param('days')));
        $model = new Model_AIBotHit($app);

        $by_bot = array_map(static function (array $row): array {
            return [
                'bot_id'      => $row['bot_id'],
                'bot_name'    => $row['bot_name'],
                'bot_type'    => $row['bot_type'],
                'vendor'      => $row['vendor'],
                'hits'        => (int) $row['hits'],
                'blocked'     => (int) $row['blocked'],
                'last_seen'   => $row['last_seen'],
                'last_action' => $row['last_action'],
            ];
        }, $model->get_summary($days));

        $by_type = array_map(static function (array $row): array {
            return [
                'bot_type' => $row['bot_type'],
                'bots'     => (int) $row['bots'],
                'hits'     => (int) $row['hits'],
                'blocked'  => (int) $row['blocked'],
            ];
        }, $model->get_type_summary($days));

        $daily = array_map(static function (array $row): array {
            return [
                'date'    => $row['hit_date'],
                'hits'    => (int) $row['hits'],
                'blocked' => (int) $row['blocked'],
            ];
        }, $model->get_daily_totals($days));

        return new \WP_REST_Response([
            'days'       => $days,
            'enabled'    => $app->is_module_enabled('ai_bots'),
            'can_decide' => true,
            'totals'     => [
                'hits'    => array_sum(array_column($by_bot, 'hits')),
                'blocked' => array_sum(array_column($by_bot, 'blocked')),
                'bots'    => count($by_bot),
            ],
            'by_bot'  => $by_bot,
            'by_type' => $by_type,
            'daily'   => $daily,
        ], 200);
    }

    /**
     * The known crawler catalog and its categories.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The catalog payload.
     * @since  3.3.0
     */
    public function get_catalog(\WP_REST_Request $request): \WP_REST_Response
    {
        $ext = $this->get_ai_extension();

        if (!$ext) {
            return new \WP_REST_Response(['message' => __('AI crawler detection not available.', 'forge12-security')], 500);
        }

        $bots = array_map(static function (array $bot): array {
            return [
                'id'     => $bot['id'] ?? '',
                'name'   => $bot['name'] ?? '',
                'type'   => $bot['type'] ?? 'unknown',
                'vendor' => $bot['vendor'] ?? '',
                'docs'   => $bot['docs'] ?? '',
            ];
        }, $ext->get_catalog());

        return new \WP_REST_Response([
            'bots'  => $bots,
            'types' => $ext->get_types(),
        ], 200);
    }

    /**
     * The stored per-bot and per-category decisions.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The decisions payload.
     * @since  3.3.0
     */
    public function get_decisions(\WP_REST_Request $request): \WP_REST_Response
    {
        return new \WP_REST_Response(array_merge(
            self::get_stored_decisions(),
            ['can_decide' => true]
        ), 200);
    }

    /**
     * Store per-bot and per-category decisions.
     *
     * @param \WP_REST_Request $request The REST request with 'bots' and 'types' maps.
     * @return \WP_REST_Response The stored decisions.
     * @since  3.3.0
     */
    public function update_decisions(\WP_REST_Request $request): \WP_REST_Response
    {
        // No licence check here any more: the route this answers is registered
        // only where the decisions are acted on — see register_routes().
        $stored = self::get_stored_decisions();

        $stored['bots'] = $this->sanitize_decision_map((array) $request->get_param('bots'));
        $stored['types'] = $this->sanitize_decision_map((array) $request->get_param('types'));

        update_option(self::OPTION_DECISIONS, $stored, false);

        do_action(
            'forge12_security/log',
            'ai_bot_policy_changed',
            __('AI crawler policy updated.', 'forge12-security'),
            'info',
            ['bots' => count($stored['bots']), 'types' => count($stored['types'])]
        );

        return new \WP_REST_Response($stored, 200);
    }

    /**
     * Read the stored decisions with a stable shape.
     *
     * @return array{bots: array<string, string>, types: array<string, string>}
     * @since  3.3.0
     */
    public static function get_stored_decisions(): array
    {
        $stored = get_option(self::OPTION_DECISIONS, []);

        return [
            'bots'  => is_array($stored['bots'] ?? null) ? $stored['bots'] : [],
            'types' => is_array($stored['types'] ?? null) ? $stored['types'] : [],
        ];
    }

    /**
     * Keep only known keys and valid decisions.
     *
     * @param array $map Raw decision map from the request.
     * @return array<string, string> The sanitized map.
     * @since  3.3.0
     */
    private function sanitize_decision_map(array $map): array
    {
        $valid = [
            Extension_Firewall_AIBots::DECISION_ALLOW,
            Extension_Firewall_AIBots::DECISION_MONITOR,
            Extension_Firewall_AIBots::DECISION_BLOCK,
        ];

        $clean = [];

        foreach ($map as $key => $decision) {
            $key = sanitize_key((string) $key);
            $decision = sanitize_key((string) $decision);

            if ('' !== $key && in_array($decision, $valid, true)) {
                $clean[$key] = $decision;
            }
        }

        return $clean;
    }

    /**
     * Resolve the AI crawler firewall extension.
     *
     * @return Extension_Firewall_AIBots|null The extension, or null when the firewall is unavailable.
     * @since  3.3.0
     */
    private function get_ai_extension(): ?Extension_Firewall_AIBots
    {
        $firewall = Forge12_Security::getInstance()->get_controller(ControllerFirewall::class);

        if (!$firewall) {
            return null;
        }

        $ext = $firewall->get_extension('ai_bots');

        return $ext instanceof Extension_Firewall_AIBots ? $ext : null;
    }
}

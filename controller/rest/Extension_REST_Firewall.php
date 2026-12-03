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
use Forge12\Security\Core\BotVerification;
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\TrustedIPs;
use Forge12\Security\Core\TrustedProxies;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_BotHit;
use Forge12\Security\Model\Model_FirewallRule;
use Forge12\Security\Model\Model_IPBlock;
use Forge12\Security\Model\Model_SecurityLog;
use Forge12\Security\Model\Model_WAFLearningEntry;

/**
 * REST API extension for managing WAF firewall rules and learning mode.
 *
 * Provides CRUD endpoints for firewall rules, default rule management,
 * and learning mode controls.
 *
 * @package Forge12Security
 * @since   3.0.0
 */
class Extension_REST_Firewall extends BaseControllerComponent
{
    /**
     * What a rule may do when it matches: count towards a block, or only be logged.
     *
     * @since 3.11.5
     */
    private const RULE_ACTIONS = ['block', 'log'];

    /**
     * Refuse a pattern that is not a valid regular expression or runs away.
     *
     * One check for create and update. The probe runs under the same
     * backtracking limit the firewall itself uses when it matches, so a
     * pattern that would give up on a request gives up here first; a match
     * that fails for that reason, or takes longer than a tenth of a second on
     * a thousand characters, is refused.
     *
     * @param mixed $pattern The pattern as sent.
     * @return \WP_REST_Response|null A 400 answer, or null when the pattern is fine.
     * @since  3.11.5
     */
    private static function check_pattern(mixed $pattern): ?\WP_REST_Response
    {
        if (!is_string($pattern) || '' === $pattern || @preg_match($pattern, '') === false) {
            return new \WP_REST_Response(['message' => __('Invalid regex pattern.', 'forge12-security')], 400);
        }

        $old_limit = function_exists('ini_get') ? ini_get('pcre.backtrack_limit') : false;
        $bounded   = false !== $old_limit && function_exists('ini_set');

        if ($bounded) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- the same bound the firewall applies to one match; restored below.
            ini_set('pcre.backtrack_limit', '10000');
        }

        $start   = microtime(true);
        $outcome = @preg_match($pattern, str_repeat('a', 1000));
        $elapsed = microtime(true) - $start;

        if ($bounded) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- restores the limit lowered above.
            ini_set('pcre.backtrack_limit', (string) $old_limit);
        }

        if (false === $outcome || $elapsed > 0.1) {
            return new \WP_REST_Response(['message' => __('Pattern is too complex (potential ReDoS).', 'forge12-security')], 400);
        }

        return null;
    }

    /**
     * Initialize the extension and hook into the REST API.
     *
     * @return void
     * @since 3.0.0
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);

        // Priority 20: after every plugin that registers at the default, so
        // the block-list routes can stand down where Pro already provides them.
        add_action('rest_api_init', [$this, 'register_block_list_routes'], 20);
    }

    /**
     * The routes behind the IP block list — but only if nobody else has them.
     *
     * Free blocks addresses from three places (bot detection, rate limiting,
     * the WAF) and until 3.3.46 the routes that list, add and lift a block
     * lived only in Pro. The screen was built and shipped all the same, so a
     * free site was told "no blocked IP addresses" however many it had, and
     * somebody locked out by their own firewall could neither see the entry nor
     * remove it.
     *
     * Pro's versions do more (editing, expiry, country data), so where Pro is
     * installed its registration at the default priority wins and this one
     * finds the route taken and leaves it alone.
     *
     * @return void
     * @since  3.3.46
     */
    public function register_block_list_routes(): void
    {
        $ns     = ControllerREST::NAMESPACE;
        $routes = rest_get_server()->get_routes();

        if (isset($routes[$ns . '/firewall/ip-blocks'])) {
            return;
        }

        register_rest_route($ns, '/firewall/ip-blocks', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_ip_blocks'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'page'     => ['type' => 'integer', 'default' => 1, 'sanitize_callback' => 'absint'],
                    'per_page' => ['type' => 'integer', 'default' => 20, 'sanitize_callback' => 'absint'],
                ],
            ],
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'add_ip_block'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'ip'     => ['type' => 'string', 'required' => true, 'sanitize_callback' => 'sanitize_text_field'],
                    'reason' => ['type' => 'string', 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
        ]);

        register_rest_route($ns, '/firewall/ip-blocks/bulk', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'bulk_ip_blocks'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'action' => ['type' => 'string', 'required' => true, 'sanitize_callback' => 'sanitize_key'],
                    'ids'    => ['type' => 'array', 'required' => true],
                ],
            ],
        ]);

        register_rest_route($ns, '/firewall/ip-blocks/(?P<id>\d+)', [
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'delete_ip_block'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);
    }

    /**
     * Register all firewall-related REST API routes.
     *
     * @return void
     * @since 3.0.0
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        // ---- Trusted addresses ----------------------------------------------
        //
        // The route keeps the path the Pro plugin used, so its DDoS screen goes
        // on working unchanged. It moved here because the list is enforced
        // here: a free installation could be locked out by its own firewall
        // with no way to add an exception, since the only editor lived in Pro.

        register_rest_route($ns, '/ddos/whitelist', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_trusted_ips'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'add_trusted_ip'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'ip' => [
                        'type'              => 'string',
                        'required'          => true,
                        'sanitize_callback' => 'sanitize_text_field',
                    ],
                ],
            ],
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'delete_trusted_ip'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'hash' => [
                        'type'              => 'string',
                        'required'          => true,
                        'sanitize_callback' => 'sanitize_text_field',
                    ],
                ],
            ],
        ]);

        // ---- Rules CRUD -----------------------------------------------------

        // ---- Bot verification -----------------------------------------------

        register_rest_route($ns, '/firewall/proxies', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_proxy_status'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/firewall/proxies/dismiss', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'dismiss_ignored_forwarder'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'ip' => ['type' => 'string', 'required' => false],
                ],
            ],
        ]);

        register_rest_route($ns, '/firewall/egress', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_egress'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/firewall/egress/allow', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'allow_egress_host'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'host' => ['type' => 'string', 'required' => true],
                ],
            ],
        ]);

        register_rest_route($ns, '/firewall/shield', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_shields'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/firewall/shield/raise', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'raise_shield'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'plugin' => ['type' => 'string', 'required' => true],
                ],
            ],
        ]);

        register_rest_route($ns, '/firewall/shield/lift', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'lift_shield'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    // Absent means every shield at once — the way out when
                    // something is wrong and nobody wants to work out which.
                    'plugin' => ['type' => 'string', 'required' => false],
                ],
            ],
        ]);

        register_rest_route($ns, '/firewall/bot-verification', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_bot_verification'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/firewall/bot-verification/refresh', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'refresh_bot_verification'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        // Read only: counters per claimed bot, no address.
        register_rest_route($ns, '/firewall/bot-stats', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_bot_stats'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'days' => ['type' => 'integer', 'default' => 7, 'minimum' => 1, 'maximum' => Model_BotHit::RETENTION_DAYS, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/firewall/bot-verification/test', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'test_bot_verification'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'user_agent' => ['type' => 'string', 'required' => true],
                    'ip'         => ['type' => 'string', 'required' => true],
                ],
            ],
        ]);

        register_rest_route($ns, '/firewall/rules', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_rules'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'group'   => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                    'enabled' => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'create_rule'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'rule_name'  => ['type' => 'string', 'required' => true, 'sanitize_callback' => 'sanitize_text_field'],
                    'pattern'    => ['type' => 'string', 'required' => true],
                    'rule_group' => ['type' => 'string', 'default' => 'custom', 'sanitize_callback' => 'sanitize_text_field'],
                    'target'     => ['type' => 'string', 'default' => 'all', 'sanitize_callback' => 'sanitize_text_field'],
                    'action'     => ['type' => 'string', 'default' => 'block', 'sanitize_callback' => 'sanitize_text_field'],
                    'priority'   => ['type' => 'integer', 'default' => 10, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/firewall/rules/(?P<id>\d+)', [
            [
                'methods'             => 'PATCH',
                'callback'            => [$this, 'update_rule'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id'         => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                    'rule_name'  => ['type' => 'string', 'sanitize_callback' => 'sanitize_text_field'],
                    'pattern'    => ['type' => 'string'],
                    'target'     => ['type' => 'string', 'sanitize_callback' => 'sanitize_text_field'],
                    'action'     => ['type' => 'string', 'sanitize_callback' => 'sanitize_text_field'],
                    'priority'   => ['type' => 'integer', 'sanitize_callback' => 'absint'],
                    'is_enabled' => ['type' => 'integer', 'sanitize_callback' => 'absint'],
                ],
            ],
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'delete_rule'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/firewall/rules/reset-defaults', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'reset_defaults'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        // ---- Learning Mode --------------------------------------------------

        register_rest_route($ns, '/firewall/learning/status', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_learning_status'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/firewall/learning/start', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'start_learning'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/firewall/learning/stop', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'stop_learning'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/firewall/learning/entries', [
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'clear_learning_entries'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        // Turning recorded matches into exceptions used to live in Pro, so a
        // free site saw the button and got a 404. Recording without being able
        // to act on the recording is half a feature; both halves are here now.
        register_rest_route($ns, '/firewall/learning/generate', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'generate_whitelist'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'min_seen' => [
                        'type'              => 'integer',
                        'default'           => 3,
                        'minimum'           => 1,
                        'sanitize_callback' => 'absint',
                    ],
                ],
            ],
        ]);

        // ---- Whitelist --------------------------------------------------------

        register_rest_route($ns, '/firewall/whitelist', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_whitelist'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'add_whitelist_entry'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'url_pattern' => ['type' => 'string', 'required' => true],
                    'param'       => ['type' => 'string', 'required' => true, 'sanitize_callback' => 'sanitize_text_field'],
                    'rule_ids'    => ['type' => 'array', 'required' => true, 'items' => ['type' => 'integer', 'minimum' => 1]],
                ],
            ],
        ]);

        register_rest_route($ns, '/firewall/whitelist/(?P<id>\d+)', [
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'delete_whitelist_entry'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id'          => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                    // The entry the caller means, by the fingerprint from the
                    // list or by its content. The handler checks both itself,
                    // since the remote-control route forwards here without
                    // these args.
                    'fingerprint' => ['type' => 'string', 'required' => false, 'pattern' => '^[0-9a-fA-F]{64}$'],
                    'url_pattern' => ['type' => 'string', 'required' => false],
                    'param'       => ['type' => 'string', 'required' => false],
                    'rule_ids'    => ['type' => 'array', 'required' => false, 'items' => ['type' => 'integer', 'minimum' => 1]],
                ],
            ],
        ]);

        // Extended Protection registers its own routes, so that a build
        // without it (the one for the plugin directory) has none of them.

        // ---- Stats / Dashboard ------------------------------------------------
        register_rest_route($ns, '/firewall/stats', [
            ['methods' => 'GET', 'callback' => [$this, 'get_firewall_stats'], 'permission_callback' => [$this, 'check_permission']],
        ]);

        register_rest_route($ns, '/firewall/stats/top-ips', [
            ['methods' => 'GET', 'callback' => [$this, 'get_top_ips'], 'permission_callback' => [$this, 'check_permission'],
             'args' => ['period' => ['type' => 'string', 'default' => '24h', 'sanitize_callback' => 'sanitize_text_field']]],
        ]);

        register_rest_route($ns, '/firewall/stats/top-countries', [
            ['methods' => 'GET', 'callback' => [$this, 'get_top_countries'], 'permission_callback' => [$this, 'check_permission'],
             'args' => ['period' => ['type' => 'string', 'default' => '7d', 'sanitize_callback' => 'sanitize_text_field']]],
        ]);

        register_rest_route($ns, '/firewall/stats/login-attempts', [
            ['methods' => 'GET', 'callback' => [$this, 'get_login_attempts'], 'permission_callback' => [$this, 'check_permission'],
             'args' => [
                 'status'   => ['type' => 'string', 'default' => 'failed', 'sanitize_callback' => 'sanitize_text_field'],
                 'per_page' => ['type' => 'integer', 'default' => 10, 'sanitize_callback' => 'absint'],
             ]],
        ]);
    }

    /**
     * Check whether the current user has permission to access firewall endpoints.
     *
     * @return bool True if the user can manage options.
     * @since 3.0.0
     */
    public function check_file_permission(): bool
    {
        return \Forge12\Security\Core\WriteAccess::can_modify();
    }

    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    // -------------------------------------------------------------------------
    // The block list
    // -------------------------------------------------------------------------

    /**
     * The addresses this site is currently blocking.
     *
     * @param \WP_REST_Request $request The REST request carrying page and per_page.
     * @return \WP_REST_Response One page of the block list.
     * @since  3.3.46
     */
    public function get_ip_blocks(\WP_REST_Request $request): \WP_REST_Response
    {
        $app   = Forge12_Security::getInstance();
        $model = new Model_IPBlock($app);

        $page     = max(1, (int) $request->get_param('page'));
        $per_page = min(100, max(1, (int) $request->get_param('per_page') ?: 20));

        $items = $model->get_all($per_page, ($page - 1) * $per_page);

        $data = array_map(static function ($item): array {
            return [
                'id'           => $item->get_id(),
                'ip_hash'      => $item->get_property_value('ip_hash'),
                'block_type'   => $item->get_property_value('block_type'),
                'reason'       => $item->get_property_value('reason'),
                'country_code' => $item->get_property_value('country_code'),
                'expires_at'   => $item->get_property_value('expires_at'),
                'created_at'   => $item->get_property_value('created_at'),
            ];
        }, $items);

        return new \WP_REST_Response([
            'items'    => $data,
            'total'    => $model->get_count(),
            'page'     => $page,
            'per_page' => $per_page,
        ], 200);
    }

    /**
     * Block an address by hand.
     *
     * The address is stored the way every other address in this plugin is: as a
     * fingerprint. Nothing here can hand it back in the clear afterwards.
     *
     * @param \WP_REST_Request $request The REST request carrying `ip` and an optional `reason`.
     * @return \WP_REST_Response The new entry's id, or an error.
     * @since  3.3.46
     */
    public function add_ip_block(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $ip  = sanitize_text_field((string) $request->get_param('ip'));

        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return new \WP_REST_Response(['message' => __('That is not a valid IP address.', 'forge12-security')], 400);
        }

        // An IPv6 address is blocked as its /64, like every other block since
        // 3.11.5: the request path looks the sender up by it, and a block on
        // the full address was beaten by taking the next one.
        $key        = Extension_GDPR_IPAnonymizer::network_key($ip);
        $gdpr       = $app->get_controller(ControllerGDPR::class);
        $anonymizer = $gdpr ? $gdpr->get_extension('ip_anonymizer') : null;
        $ip_data    = $anonymizer ? $anonymizer->process_ip($key) : [];
        $ip_hash    = $ip_data['hash'] ?? hash_hmac('sha256', $key, wp_salt('auth'));

        // Refuse to lock the operator out of their own site with their own
        // button. The firewall exempts the current visitor nowhere else. Asked
        // by hash, so another address of the operator's own /64 counts too.
        if (Extension_Firewall_IPBlock::is_own_address_hash($ip_hash)) {
            return new \WP_REST_Response(
                ['message' => __('That is the address you are connecting from. Blocking it would lock you out.', 'forge12-security')],
                400
            );
        }

        // Same announcement as block_ip(): the address in the clear, once, for a keyed copy the caller must not store.
        do_action('forge12_security/ip_block/added', $ip, 'manual', 0);

        $model = new Model_IPBlock($app, [
            'ip_hash'      => $ip_hash,
            'ip_encrypted' => $ip_data['encrypted'] ?? '',
            'block_type'   => 'manual',
            'reason'       => sanitize_text_field((string) $request->get_param('reason')),
            'country_code' => '',
            'expires_at'   => '',
        ]);

        $model->save();
        wp_cache_delete('f12sec_ip_blocks', 'forge12-security');
        do_action('forge12_security/firewall_data_changed');

        do_action(
            'forge12_security/log',
            'ip_block_created',
            __('IP address blocked by an administrator.', 'forge12-security'),
            'info',
            [
                'block_type' => 'manual',
                LogText::KEY => LogText::of('IP address blocked by an administrator.'),
            ]
        );

        return new \WP_REST_Response([
            'message' => __('Address blocked.', 'forge12-security'),
            'id'      => $model->get_id(),
        ], 201);
    }

    /**
     * Lift a single block.
     *
     * @param \WP_REST_Request $request The REST request carrying the entry id.
     * @return \WP_REST_Response Success message.
     * @since  3.3.46
     */
    public function delete_ip_block(\WP_REST_Request $request): \WP_REST_Response
    {
        $app   = Forge12_Security::getInstance();
        $model = new Model_IPBlock($app);

        $model->delete_by(['id' => (int) $request->get_param('id')]);
        wp_cache_delete('f12sec_ip_blocks', 'forge12-security');
        do_action('forge12_security/firewall_data_changed');

        return new \WP_REST_Response(['message' => __('Block removed.', 'forge12-security')], 200);
    }

    /**
     * Lift several blocks at once.
     *
     * @param \WP_REST_Request $request The REST request carrying `action` and `ids`.
     * @return \WP_REST_Response How many entries were affected.
     * @since  3.3.46
     */
    public function bulk_ip_blocks(\WP_REST_Request $request): \WP_REST_Response
    {
        $action = sanitize_key((string) $request->get_param('action'));

        if ('delete' !== $action) {
            return new \WP_REST_Response(['message' => __('Unknown action.', 'forge12-security')], 400);
        }

        $ids = array_filter(array_map('absint', (array) $request->get_param('ids')));

        if (empty($ids)) {
            return new \WP_REST_Response(['message' => __('Nothing selected.', 'forge12-security')], 400);
        }

        $model = new Model_IPBlock(Forge12_Security::getInstance());

        foreach ($ids as $id) {
            $model->delete_by(['id' => $id]);
        }

        wp_cache_delete('f12sec_ip_blocks', 'forge12-security');
        do_action('forge12_security/firewall_data_changed');

        return new \WP_REST_Response([
            /* translators: %d: number of blocks that were lifted */
            'message'  => sprintf(_n('%d block removed.', '%d blocks removed.', count($ids), 'forge12-security'), count($ids)),
            'affected' => count($ids),
        ], 200);
    }

    // -------------------------------------------------------------------------
    // Bot verification
    // -------------------------------------------------------------------------

    /**
     * What the plugin knows about proving a crawler's identity.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Feed ages, per-bot methods and the last refresh.
     * @since  3.3.46
     */
    /**
     * The firewall extension by key, or null.
     *
     * @param string $key Extension key.
     * @return mixed
     * @since  3.4.0
     */
    private function firewall_extension(string $key): mixed
    {
        $controller = Forge12_Security::getInstance()->get_controller(ControllerFirewall::class);

        return $controller ? $controller->get_extension($key) : null;
    }

    /**
     * Where this site sends requests, and whether the baseline is settled.
     *
     * Measured on a test installation with five popular plugins: one external
     * host. The list being short is what makes an unfamiliar entry mean
     * something, so the screen shows all of it rather than a top ten.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.4.0
     */
    /**
     * What the plugin currently believes about who is in front of this site.
     *
     * Shows both readings of the same request side by side, which is the only
     * form in which the answer is checkable by the person configuring it: the
     * address the connection came from, and the address the forwarding header
     * claims. Where those differ and the peer is not trusted, the first one is
     * used and the second is discarded — correct, and invisible until the rate
     * limiter starts counting a whole CDN as one visitor.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.5.9
     */
    public function get_proxy_status(\WP_REST_Request $request): \WP_REST_Response
    {
        $app  = Forge12_Security::getInstance();
        $gdpr = $app->get_controller(ControllerGDPR::class);
        $anonymizer = $gdpr ? $gdpr->get_extension('ip_anonymizer') : null;

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized on the next line.
        $remote = isset($_SERVER['REMOTE_ADDR'])
            ? trim(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])))
            : '';

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized on the next line.
        $forwarded = isset($_SERVER['HTTP_X_FORWARDED_FOR'])
            ? trim(sanitize_text_field(wp_unslash($_SERVER['HTTP_X_FORWARDED_FOR'])))
            : '';

        $ignored = [];
        foreach (TrustedProxies::ignored_forwarders() as $ip => $meta) {
            $ignored[] = [
                'ip'    => (string) $ip,
                'hours' => (int) ($meta['hours'] ?? 0),
                'first' => (string) ($meta['first'] ?? ''),
                'last'  => (string) ($meta['last'] ?? ''),
            ];
        }

        return new \WP_REST_Response([
            // What this very request looks like from both sides.
            'this_request' => [
                'connection'  => $remote,
                'forwarded'   => $forwarded,
                'resolved'    => $anonymizer ? $anonymizer->get_client_ip() : $remote,
                'peer_trusted' => TrustedProxies::contains($remote),
                'peer_public'  => TrustedProxies::is_public($remote),
            ],
            'trusted_count' => count(TrustedProxies::ranges()),
            // Addresses that sent a forwarding header we did not believe. An
            // entry here is the warning that a CDN is missing from the list —
            // before the rate limiter turns every visitor behind it into one.
            'ignored'       => $ignored,
        ], 200);
    }

    /**
     * Drop an observed forwarder, once it has been entered or judged irrelevant.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.5.9
     */
    public function dismiss_ignored_forwarder(\WP_REST_Request $request): \WP_REST_Response
    {
        $ip = (string) $request->get_param('ip');

        TrustedProxies::forget_ignored_forwarder(sanitize_text_field($ip));

        return new \WP_REST_Response(['success' => true], 200);
    }

    public function get_egress(\WP_REST_Request $request): \WP_REST_Response
    {
        $egress = $this->firewall_extension('egress');

        if (!$egress) {
            return new \WP_REST_Response(['message' => __('The outbound traffic observer is not available.', 'forge12-security')], 500);
        }

        $items = [];

        foreach ($egress->get_hosts() as $host => $entry) {
            $items[] = [
                'host'       => (string) $host,
                'first_seen' => (int) ($entry['first_seen'] ?? 0),
                'last_seen'  => (int) ($entry['last_seen'] ?? 0),
                'count'      => (int) ($entry['count'] ?? 0),
                'origins'    => array_values((array) ($entry['origins'] ?? [])),
                // A host first seen after the learning phase counts as known
                // only once someone confirms it (F12S-49); the screen says so.
                'unconfirmed' => !empty($entry['unconfirmed']),
            ];
        }

        // Newest first: a destination that turned up today is the one worth
        // looking at, whatever the counts say.
        usort($items, static fn (array $a, array $b): int => $b['first_seen'] <=> $a['first_seen']);

        $settings = Forge12_Security::getInstance()->get_settings();

        return new \WP_REST_Response([
            'enabled'   => !empty($settings['firewall_egress_enabled']),
            'mode'      => (string) ($settings['firewall_egress_mode'] ?? 'observe'),
            'readiness' => $egress->baseline_readiness(),
            'items'     => $items,
        ], 200);
    }

    /**
     * Accept a destination, so it is never questioned again.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.4.0
     */
    public function allow_egress_host(\WP_REST_Request $request): \WP_REST_Response
    {
        $egress = $this->firewall_extension('egress');

        if (!$egress) {
            return new \WP_REST_Response(['message' => __('The outbound traffic observer is not available.', 'forge12-security')], 500);
        }

        $host = sanitize_text_field((string) $request->get_param('host'));

        if ('' === $host || !$egress->allow($host)) {
            return new \WP_REST_Response(['message' => __('That destination could not be accepted.', 'forge12-security')], 400);
        }

        return new \WP_REST_Response([
            'message' => sprintf(
                /* translators: %s: hostname */
                __('%s is now a known destination.', 'forge12-security'),
                $host
            ),
        ], 200);
    }

    /**
     * Which plugins are shielded, and which could be.
     *
     * The candidates come from the vulnerability scan: a plugin with a
     * published vulnerability and no update installed. Offering a shield over
     * anything else would invite somebody to close a door for no reason.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.4.0
     */
    public function get_shields(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;

        $shield = $this->firewall_extension('shield');

        if (!$shield) {
            return new \WP_REST_Response(['message' => __('The shield is not available.', 'forge12-security')], 500);
        }

        $state = $shield->get_state();
        $table = $wpdb->prefix . 'f12sec_plugin_status';

        $rows = (array) $wpdb->get_results(
            $wpdb->prepare(
                "SELECT slug, display_name, installed_version, highest_severity
                 FROM $table
                 WHERE vuln_status = %s AND type = %s
                 ORDER BY slug ASC",
                'vulnerable',
                'plugin'
            ),
            ARRAY_A
        );

        $items = [];

        foreach ($rows as $row) {
            $slug = (string) $row['slug'];

            $items[] = [
                'plugin'   => $slug,
                'name'     => (string) ($row['display_name'] ?: $slug),
                'version'  => (string) $row['installed_version'],
                'severity' => (string) $row['highest_severity'],
                'shielded' => isset($state[$slug]),
                'since'    => (int) ($state[$slug]['raised_at'] ?? 0),
            ];
        }

        $settings = Forge12_Security::getInstance()->get_settings();

        return new \WP_REST_Response([
            'enabled' => !empty($settings['firewall_shield_enabled']),
            'raised'  => count($state),
            'items'   => $items,
        ], 200);
    }

    /**
     * Raise a shield over one vulnerable plugin.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.4.0
     */
    public function raise_shield(\WP_REST_Request $request): \WP_REST_Response
    {
        $shield = $this->firewall_extension('shield');

        if (!$shield) {
            return new \WP_REST_Response(['message' => __('The shield is not available.', 'forge12-security')], 500);
        }

        $plugin = sanitize_key((string) $request->get_param('plugin'));

        if ('' === $plugin || !$shield->raise($plugin)) {
            return new \WP_REST_Response([
                'message' => __('No shield could be raised: this plugin is not one the scan knows about.', 'forge12-security'),
            ], 400);
        }

        return new \WP_REST_Response([
            'message' => sprintf(
                /* translators: %s: plugin slug */
                __('A shield is up over %s. It lifts itself as soon as the plugin is updated.', 'forge12-security'),
                $plugin
            ),
        ], 200);
    }

    /**
     * Take one shield down, or all of them.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.4.0
     */
    public function lift_shield(\WP_REST_Request $request): \WP_REST_Response
    {
        $shield = $this->firewall_extension('shield');

        if (!$shield) {
            return new \WP_REST_Response(['message' => __('The shield is not available.', 'forge12-security')], 500);
        }

        $plugin = sanitize_key((string) $request->get_param('plugin'));

        if ('' === $plugin) {
            $count = $shield->lift_all();

            return new \WP_REST_Response([
                'message' => sprintf(
                    /* translators: %d: number of shields */
                    _n('%d shield was taken down.', '%d shields were taken down.', $count, 'forge12-security'),
                    $count
                ),
            ], 200);
        }

        $shield->lift($plugin);

        return new \WP_REST_Response([
            'message' => sprintf(
                /* translators: %s: plugin slug */
                __('The shield over %s was taken down.', 'forge12-security'),
                $plugin
            ),
        ], 200);
    }

    /**
     * Requests per claimed bot over the last days, with the verdicts of the bot check.
     *
     * Counted by the bot check itself (Model_BotHit), so nothing is counted
     * while it is switched off; `counting` tells the screen. The status sums
     * up the verdicts and never turns "could not check" into "forged", nor
     * into "verified":
     * - verified: every request was proven, none disproven, none unchecked;
     * - partly_unverifiable: some proven, none disproven, some not checkable;
     * - forged: some disproven, none proven;
     * - mixed: proven and disproven requests under one name;
     * - unknown: nothing proven or disproven.
     *
     * Counters buffered in a persistent object cache are written first, so
     * the answer is current. Without such a cache the counts are a weighted
     * sample (`estimated`, `sample_rate`).
     *
     * @param \WP_REST_Request $request The request, with `days`.
     * @return \WP_REST_Response Counters per bot; no address, no URL, no browser string.
     * @since  3.11.5
     */
    public function get_bot_stats(\WP_REST_Request $request): \WP_REST_Response
    {
        $app  = Forge12_Security::getInstance();
        $days = max(1, min(Model_BotHit::RETENTION_DAYS, (int) $request->get_param('days')));

        $model = new Model_BotHit($app);
        $model->flush_buffer();

        $bots = array_map(static function (array $row): array {
            $verified     = (int) $row['verified'];
            $forged       = (int) $row['forged'];
            $unverifiable = (int) $row['unverifiable'];

            if ($verified > 0 && $forged > 0) {
                $status = 'mixed';
            } elseif ($forged > 0) {
                $status = 'forged';
            } elseif ($verified > 0 && $unverifiable > 0) {
                $status = 'partly_unverifiable';
            } elseif ($verified > 0) {
                $status = 'verified';
            } else {
                $status = 'unknown';
            }

            return [
                'name'         => (string) $row['bot_name'],
                'vendor'       => (string) $row['vendor'],
                'requests'     => (int) $row['requests'],
                'verified'     => $verified,
                'forged'       => $forged,
                'unverifiable' => $unverifiable,
                'challenged'   => (int) $row['challenged'],
                // Stored in UTC; the screen shows it in local time.
                'last_seen'    => (string) $row['last_seen'],
                'status'       => $status,
                'estimated'    => !empty($row['estimated']),
            ];
        }, $model->get_summary($days, Model_BotHit::MAX_ROWS));

        return new \WP_REST_Response([
            'counting'       => !empty($app->get_settings()['firewall_bot_detection']),
            'days'           => $days,
            'retention_days' => Model_BotHit::RETENTION_DAYS,
            'estimated'      => in_array(true, array_column($bots, 'estimated'), true),
            'sample_rate'    => Model_BotHit::SAMPLE_RATE,
            'bots'           => $bots,
        ], 200);
    }

    public function get_bot_verification(\WP_REST_Request $request): \WP_REST_Response
    {
        $settings = Forge12_Security::getInstance()->get_settings();
        $status   = BotVerification::get_status();

        $status['settings'] = [
            'detection_enabled' => !empty($settings['firewall_bot_detection']),
            'block_fake_bots'   => !empty($settings['firewall_bot_block_fake_bots']),
            'autoupdate'        => !empty($settings['firewall_bot_ranges_autoupdate']),
            'next_refresh'      => wp_next_scheduled(BotVerification::CRON_HOOK) ?: null,
        ];

        return new \WP_REST_Response($status, 200);
    }

    /**
     * Fetch the vendors' published address lists again, now.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The per-feed report.
     * @since  3.3.46
     */
    public function refresh_bot_verification(\WP_REST_Request $request): \WP_REST_Response
    {
        $report = BotVerification::refresh_ranges();

        return new \WP_REST_Response([
            'report' => $report,
            'status' => BotVerification::get_status(),
        ], 200);
    }

    /**
     * Try a User-Agent and address against the verification catalog.
     *
     * The question an operator actually has is "why was this request blocked",
     * and the honest way to answer it is to run the same check on the same
     * pair rather than describe what it would have done.
     *
     * @param \WP_REST_Request $request The REST request carrying `user_agent` and `ip`.
     * @return \WP_REST_Response The verdict.
     * @since  3.3.46
     */
    public function test_bot_verification(\WP_REST_Request $request): \WP_REST_Response
    {
        $user_agent = sanitize_text_field((string) $request->get_param('user_agent'));
        $ip         = sanitize_text_field((string) $request->get_param('ip'));

        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return new \WP_REST_Response(['message' => __('That is not a valid IP address.', 'forge12-security')], 400);
        }

        $claim = BotVerification::identify($user_agent);

        if (null === $claim) {
            return new \WP_REST_Response([
                'claimed' => '',
                'verdict' => 'no_claim',
                'message' => __('This User-Agent does not claim to be any bot the plugin verifies.', 'forge12-security'),
            ], 200);
        }

        $result = BotVerification::verify_claim($claim, $ip);

        $result['would_block'] = BotVerification::FORGED === $result['verdict'];

        return new \WP_REST_Response($result, 200);
    }

    // -------------------------------------------------------------------------
    // Trusted addresses
    // -------------------------------------------------------------------------

    /**
     * List the trusted address fingerprints, plus this request's own.
     *
     * The stored values are HMAC hashes — the plain addresses were never kept,
     * so the list cannot be shown back as addresses. `current` lets the screen
     * tell the admin whether the machine they are sitting at is already on it,
     * which is the only question that gets asked in practice.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The list of hashes.
     * @since  3.3.9
     */
    public function get_trusted_ips(\WP_REST_Request $request): \WP_REST_Response
    {
        $list = TrustedIPs::get_all();
        $current = TrustedIPs::current_hash();

        return new \WP_REST_Response([
            'items'      => $list,
            'current'    => $current,
            'is_trusted' => '' !== $current && in_array($current, $list, true),
        ], 200);
    }

    /**
     * Add an address to the trusted list.
     *
     * @param \WP_REST_Request $request The REST request carrying `ip`.
     * @return \WP_REST_Response Success or error message.
     * @since  3.3.9
     */
    public function add_trusted_ip(\WP_REST_Request $request): \WP_REST_Response
    {
        $ip = sanitize_text_field((string) $request->get_param('ip'));

        if ('' === $ip) {
            return new \WP_REST_Response(['message' => __('An address is required.', 'forge12-security')], 400);
        }

        // "current" means the address this request came from, resolved on the
        // server: behind a proxy that is not the address the browser knows,
        // and the firewall compares against what the server sees.
        if ('current' === $ip) {
            if (!TrustedIPs::add_current()) {
                return new \WP_REST_Response(['message' => __('This address is already trusted.', 'forge12-security')], 200);
            }

            do_action(
                'forge12_security/log',
                'settings_changed',
                __('The address of the current administrator was added to the trusted list.', 'forge12-security'),
                'warning',
                []
            );

            return new \WP_REST_Response(['message' => __('This computer is now trusted.', 'forge12-security')], 201);
        }

        // Rejecting a malformed address here beats storing the hash of a typo,
        // which would look identical to a working entry for ever after.
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return new \WP_REST_Response(['message' => __('That is not a valid IP address.', 'forge12-security')], 400);
        }

        if (!TrustedIPs::add($ip)) {
            return new \WP_REST_Response(['message' => __('That address is already trusted.', 'forge12-security')], 200);
        }

        do_action(
            'forge12_security/log',
            'settings_changed',
            /* translators: %s: the IP address that was added */
            sprintf(__('IP address added to the trusted list: %s', 'forge12-security'), $ip),
            'warning',
            ['ip' => $ip]
        );

        return new \WP_REST_Response(['message' => __('Address added to the trusted list.', 'forge12-security')], 201);
    }

    /**
     * Remove an address fingerprint from the trusted list.
     *
     * @param \WP_REST_Request $request The REST request carrying `hash`.
     * @return \WP_REST_Response Success message.
     * @since  3.3.9
     */
    public function delete_trusted_ip(\WP_REST_Request $request): \WP_REST_Response
    {
        $hash = sanitize_text_field((string) $request->get_param('hash'));

        if (!TrustedIPs::remove($hash)) {
            return new \WP_REST_Response(['message' => __('That entry is not on the trusted list.', 'forge12-security')], 404);
        }

        do_action(
            'forge12_security/log',
            'settings_changed',
            __('An IP address was removed from the trusted list.', 'forge12-security'),
            'warning',
            ['hash' => substr($hash, 0, 12) . '...']
        );

        return new \WP_REST_Response(['message' => __('Address removed from the trusted list.', 'forge12-security')], 200);
    }

    // -------------------------------------------------------------------------
    // Rules CRUD
    // -------------------------------------------------------------------------

    /**
     * Retrieve all firewall rules with optional filtering by group and enabled status.
     *
     * @param \WP_REST_Request $request The REST request with optional group/enabled filters.
     * @return \WP_REST_Response The list of firewall rules.
     * @since 3.0.0
     */
    public function get_rules(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FirewallRule($app);

        $group = sanitize_text_field($request->get_param('group'));
        $enabled = $request->get_param('enabled');

        $filters = [];
        if (!empty($group)) {
            $filters['rule_group'] = $group;
        }
        if ($enabled !== '' && $enabled !== null) {
            $filters['is_enabled'] = (int)$enabled;
        }

        if (!empty($filters)) {
            $items = $model->find($filters);
        } else {
            $items = $model->get_all(-1, 0, 'priority', 'ASC');
        }

        $data = array_map(function ($item) {
            return [
                'id'         => $item->get_id(),
                'rule_name'  => $item->get_property_value('rule_name'),
                'pattern'    => $item->get_property_value('pattern'),
                'target'     => $item->get_property_value('target'),
                'action'     => $item->get_property_value('action'),
                'priority'   => (int)$item->get_property_value('priority'),
                'is_enabled' => (int)$item->get_property_value('is_enabled'),
                'rule_group' => $item->get_property_value('rule_group'),
                'hit_count'  => (int)$item->get_property_value('hit_count'),
                'score'      => (int)$item->get_property_value('score'),
                'category'   => $item->get_property_value('category'),
                'created_at' => $item->get_property_value('created_at'),
                'updated_at' => $item->get_property_value('updated_at'),
            ];
        }, $items);

        return new \WP_REST_Response([
            'items' => $data,
            'total' => count($data),
        ], 200);
    }

    /**
     * Create a new custom firewall rule.
     *
     * Validates the regex pattern before insertion.
     *
     * @param \WP_REST_Request $request The REST request containing rule data.
     * @return \WP_REST_Response The created rule or an error message.
     * @since 3.0.0
     */
    public function create_rule(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();

        $rule_name = sanitize_text_field($params['rule_name'] ?? '');
        $pattern = $params['pattern'] ?? '';
        $target = sanitize_text_field($params['target'] ?? 'all');
        $action = sanitize_text_field($params['action'] ?? 'block');
        $priority = absint($params['priority'] ?? 10);

        if (empty($rule_name)) {
            return new \WP_REST_Response(['message' => __('Rule name is required.', 'forge12-security')], 400);
        }

        if (empty($pattern)) {
            return new \WP_REST_Response(['message' => __('Pattern is required.', 'forge12-security')], 400);
        }

        $refused = self::check_pattern($pattern);
        if (null !== $refused) {
            return $refused;
        }

        if (!in_array($action, self::RULE_ACTIONS, true)) {
            return new \WP_REST_Response(['message' => __('Invalid action. Allowed: block, log.', 'forge12-security')], 400);
        }

        $allowed_targets = ['request_uri', 'query_string', 'request_body', 'json_body', 'user_agent', 'cookies', 'headers', 'files', 'all'];
        if (!in_array($target, $allowed_targets, true)) {
            return new \WP_REST_Response(['message' => __('Invalid target. Allowed: request_uri, query_string, request_body, json_body, user_agent, cookies, headers, files, all.', 'forge12-security')], 400);
        }

        $score = absint($params['score'] ?? 100);
        $category = sanitize_text_field($params['category'] ?? 'general');

        $allowed_categories = ['sqli', 'xss', 'rce', 'traversal', 'injection', 'general'];
        if (!in_array($category, $allowed_categories, true)) {
            $category = 'general';
        }

        $rule_group = sanitize_text_field($params['rule_group'] ?? 'custom');
        if ('' === $rule_group) {
            $rule_group = 'custom';
        }

        // Only "custom" is a group a person creates rules in. A rule created
        // as "default" can no longer be deleted (the route refuses default
        // rules) and is wiped by the next reset; "feed" belongs to the
        // signature feed, which replaces its rules wholesale.
        if ('custom' !== $rule_group) {
            return new \WP_REST_Response(['message' => __('Invalid rule group. New rules are always created in the group "custom".', 'forge12-security')], 400);
        }

        $app = Forge12_Security::getInstance();
        $rule = new Model_FirewallRule($app, [
            'rule_name'  => $rule_name,
            'pattern'    => $pattern,
            'target'     => $target,
            'action'     => $action,
            'priority'   => $priority,
            'is_enabled' => 1,
            'rule_group' => $rule_group,
            'hit_count'  => 0,
            'score'      => $score,
            'category'   => $category,
        ]);

        $rule->save();

        // Add-ons that keep their own copy of the rules write it again on this
        // action.
        do_action('forge12_security/firewall_data_changed');

        return new \WP_REST_Response([
            'message' => __('Rule created successfully.', 'forge12-security'),
            'id'      => $rule->get_id(),
        ], 201);
    }

    /**
     * Update an existing firewall rule.
     *
     * Validates the regex pattern if it is being changed.
     *
     * @param \WP_REST_Request $request The REST request containing the rule ID and updated fields.
     * @return \WP_REST_Response The updated rule or an error message.
     * @since 3.0.0
     */
    public function update_rule(\WP_REST_Request $request): \WP_REST_Response
    {
        $id = (int)$request->get_param('id');
        $params = $request->get_json_params();

        $app = Forge12_Security::getInstance();
        $model = new Model_FirewallRule($app);
        $rule = $model->get_by_id($id);

        if ($rule === null) {
            return new \WP_REST_Response(['message' => __('Rule not found.', 'forge12-security')], 404);
        }

        // Validate pattern if provided. The same checks as on create: until
        // 3.11.5 an edit skipped the runaway-pattern probe, and a pattern that
        // was not a string ended in a TypeError.
        if (isset($params['pattern'])) {
            $refused = self::check_pattern($params['pattern']);
            if (null !== $refused) {
                return $refused;
            }
            $rule->set_property_value('pattern', $params['pattern']);
        }

        if (isset($params['action']) && !in_array($params['action'], self::RULE_ACTIONS, true)) {
            return new \WP_REST_Response(['message' => __('Invalid action. Allowed: block, log.', 'forge12-security')], 400);
        }

        // Validate target if provided
        if (isset($params['target'])) {
            $allowed_targets = ['request_uri', 'query_string', 'request_body', 'json_body', 'user_agent', 'cookies', 'headers', 'files', 'all'];
            $target = sanitize_text_field($params['target']);
            if (!in_array($target, $allowed_targets, true)) {
                return new \WP_REST_Response(['message' => __('Invalid target.', 'forge12-security')], 400);
            }
            $rule->set_property_value('target', $target);
        }

        // Validate category if provided
        if (isset($params['category'])) {
            $allowed_categories = ['sqli', 'xss', 'rce', 'traversal', 'injection', 'general'];
            $category = sanitize_text_field($params['category']);
            if (!in_array($category, $allowed_categories, true)) {
                $category = 'general';
            }
            $rule->set_property_value('category', $category);
        }

        $updatable = ['rule_name', 'action', 'priority', 'is_enabled', 'score'];
        foreach ($updatable as $field) {
            if (isset($params[$field])) {
                $value = $field === 'rule_name' || $field === 'action'
                    ? sanitize_text_field($params[$field])
                    : (int)$params[$field];
                $rule->set_property_value($field, $value);
            }
        }

        $rule->save();

        // Add-ons that keep their own copy of the rules write it again on this
        // action.
        do_action('forge12_security/firewall_data_changed');

        return new \WP_REST_Response([
            'message' => __('Rule updated successfully.', 'forge12-security'),
            'rule'    => [
                'id'         => $rule->get_id(),
                'rule_name'  => $rule->get_property_value('rule_name'),
                'pattern'    => $rule->get_property_value('pattern'),
                'target'     => $rule->get_property_value('target'),
                'action'     => $rule->get_property_value('action'),
                'priority'   => (int)$rule->get_property_value('priority'),
                'is_enabled' => (int)$rule->get_property_value('is_enabled'),
                'rule_group' => $rule->get_property_value('rule_group'),
                'hit_count'  => (int)$rule->get_property_value('hit_count'),
                'score'      => (int)$rule->get_property_value('score'),
                'category'   => $rule->get_property_value('category'),
            ],
        ], 200);
    }

    /**
     * Delete a firewall rule.
     *
     * Only custom rules may be deleted. Default rules must be removed via the
     * reset-defaults endpoint.
     *
     * @param \WP_REST_Request $request The REST request containing the rule ID.
     * @return \WP_REST_Response Success or error message.
     * @since 3.0.0
     */
    public function delete_rule(\WP_REST_Request $request): \WP_REST_Response
    {
        $id = (int)$request->get_param('id');

        $app = Forge12_Security::getInstance();
        $model = new Model_FirewallRule($app);
        $rule = $model->get_by_id($id);

        if ($rule === null) {
            return new \WP_REST_Response(['message' => __('Rule not found.', 'forge12-security')], 404);
        }

        if ($rule->get_property_value('rule_group') === 'default') {
            return new \WP_REST_Response([
                'message' => __('Default rules cannot be deleted individually. Use the reset-defaults endpoint to reload them.', 'forge12-security'),
            ], 403);
        }

        $model->delete_by(['id' => $id]);

        // Add-ons that keep their own copy of the rules write it again on this
        // action.
        do_action('forge12_security/firewall_data_changed');

        return new \WP_REST_Response([
            'message' => __('Rule deleted successfully.', 'forge12-security'),
        ], 200);
    }

    /**
     * Delete all default rules and reload them from the data file.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The number of rules reloaded.
     * @since 3.0.0
     */
    public function reset_defaults(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FirewallRule($app);

        // Delete all existing default rules
        $model->delete_by(['rule_group' => 'default']);

        // Reload from file
        /** @var ControllerFirewall $firewall */
        $firewall = $app->get_controller(ControllerFirewall::class);
        $waf = $firewall ? $firewall->get_extension('waf') : null;

        $inserted = 0;
        if ($waf instanceof Extension_Firewall_WAF) {
            $inserted = $waf->load_default_rules();
        }

        // Add-ons that keep their own copy of the rules write it again on this
        // action.
        do_action('forge12_security/firewall_data_changed');

        return new \WP_REST_Response([
            /* translators: %d: number of rules reloaded */
            'message' => sprintf(_n('%d default rule reloaded.', '%d default rules reloaded.', (int) $inserted, 'forge12-security'), $inserted),
            'count'   => $inserted,
        ], 200);
    }

    // -------------------------------------------------------------------------
    // Learning Mode
    // -------------------------------------------------------------------------

    /**
     * Retrieve the current learning mode status and statistics.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The learning mode status, start time, and entry count.
     * @since 3.0.0
     */
    public function get_learning_status(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        $learning_model = new Model_WAFLearningEntry($app);
        $entry_count = $learning_model->get_count();

        $duration_days = max(1, (int)($settings['waf_learning_duration_days'] ?? 7));
        $started_at    = (string)($settings['waf_learning_started_at'] ?? '');
        $started_ts    = '' !== $started_at ? strtotime($started_at . ' UTC') : false;

        $days_remaining = $duration_days;

        if (false !== $started_ts) {
            $ends_at        = $started_ts + ($duration_days * DAY_IN_SECONDS);
            $days_remaining = max(0, (int) ceil(($ends_at - time()) / DAY_IN_SECONDS));
        }

        // The keys the admin screen reads are days_remaining, duration_days and
        // entry_count. Free used to answer with duration and entries, so the
        // panel rendered "undefined / undefined" for anybody without Pro, whose
        // extension replaces this route. The old keys stay for that extension's
        // sake; the new ones are what the screen was always asking for.
        return new \WP_REST_Response([
            'enabled'        => !empty($settings['waf_learning_enabled']),
            'started_at'     => $started_at,
            'duration'       => $duration_days,
            'duration_days'  => $duration_days,
            'days_remaining' => $days_remaining,
            'entries'        => $entry_count,
            'entry_count'    => $entry_count,
            // Kept in the payload so an older admin bundle still renders the
            // button; it is true for everyone now.
            'can_generate'   => true,
        ], 200);
    }

    /**
     * Enable learning mode and record the start timestamp.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Success message.
     * @since 3.0.0
     */
    public function start_learning(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();

        // The screen has always sent a duration and this endpoint has always
        // dropped it, so every free run lasted the default — and, since nothing
        // ended it either, in practice forever.
        $duration = (int) $request->get_param('duration_days');
        $duration = $duration > 0 ? min(30, $duration) : 7;

        $app->update_settings([
            'waf_learning_enabled'       => true,
            'waf_learning_started_at'    => current_time('mysql', true),
            'waf_learning_duration_days' => $duration,
        ]);

        do_action(
            'forge12_security/log',
            'learning_mode_started',
            sprintf(
                /* translators: %d: number of days learning mode will run for */
                _n('WAF learning mode started for %d day. Requests are recorded, not blocked.', 'WAF learning mode started for %d days. Requests are recorded, not blocked.', (int) $duration, 'forge12-security'),
                $duration
            ),
            'warning',
            [
                'duration_days' => $duration,
                LogText::KEY     => LogText::plural('WAF learning mode started for %d day. Requests are recorded, not blocked.', 'WAF learning mode started for %d days. Requests are recorded, not blocked.', (int) $duration, [$duration]),
            ]
        );

        return new \WP_REST_Response([
            'message'       => __('Learning mode enabled.', 'forge12-security'),
            'enabled'       => true,
            'duration_days' => $duration,
        ], 200);
    }

    /**
     * Disable learning mode.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Success message.
     * @since 3.0.0
     */
    public function stop_learning(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();

        $app->update_settings([
            'waf_learning_enabled' => false,
        ]);

        return new \WP_REST_Response([
            'message' => __('Learning mode disabled.', 'forge12-security'),
            'enabled' => false,
        ], 200);
    }

    /**
     * Clear all learning mode entries from the database.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The number of entries removed.
     * @since 3.0.0
     */
    public function clear_learning_entries(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_WAFLearningEntry($app);

        $deleted = $model->cleanup();

        return new \WP_REST_Response([
            /* translators: %d: number of learning entries removed */
            'message' => sprintf(_n('%d learning entry cleared.', '%d learning entries cleared.', (int) $deleted, 'forge12-security'), $deleted),
            'deleted' => $deleted,
        ], 200);
    }

    /**
     * Turn recorded learning matches into firewall exceptions.
     *
     * @param \WP_REST_Request $request The REST request, carrying `min_seen`.
     * @return \WP_REST_Response The number of exceptions added.
     * @since 3.5.0
     */
    public function generate_whitelist(\WP_REST_Request $request): \WP_REST_Response
    {
        $min_seen = max(1, (int) $request->get_param('min_seen'));

        $waf = $this->get_waf_extension();

        if (!$waf) {
            return new \WP_REST_Response([
                'message' => __('The firewall module is not available.', 'forge12-security'),
            ], 500);
        }

        $added   = $waf->generate_whitelist_rules($min_seen);
        $skipped = $waf->get_learning_skipped();

        $message = sprintf(
            /* translators: %d: number of firewall exceptions created */
            _n(
                '%d firewall exception created.',
                '%d firewall exceptions created.',
                $added,
                'forge12-security'
            ),
            $added
        );

        if ($skipped > 0) {
            $message .= ' ' . sprintf(
                /* translators: %d: number of learned matches that were not turned into exceptions */
                _n(
                    '%d match was left out: it came from fewer than three different networks, or its rule (SQL injection, code execution, XSS) is only ever excepted by hand.',
                    '%d matches were left out: they came from fewer than three different networks, or their rule (SQL injection, code execution, XSS) is only ever excepted by hand.',
                    $skipped,
                    'forge12-security'
                ),
                $skipped
            );
        }

        return new \WP_REST_Response([
            'message' => $message,
            'created' => $added,
            'skipped' => $skipped,
        ], 200);
    }

    /**
     * The firewall's WAF extension, if the module is loaded.
     *
     * @return Extension_Firewall_WAF|null The extension, or null.
     * @since  3.5.0
     */
    private function get_waf_extension(): ?Extension_Firewall_WAF
    {
        $controller = Forge12_Security::getInstance()->get_controller('firewall');

        if (!$controller) {
            return null;
        }

        $waf = $controller->get_extension('waf');

        return $waf instanceof Extension_Firewall_WAF ? $waf : null;
    }

    // -------------------------------------------------------------------------
    // Whitelist
    // -------------------------------------------------------------------------

    /**
     * Retrieve all WAF whitelist entries.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The whitelist entries.
     * @since 3.0.0
     */
    public function get_whitelist(\WP_REST_Request $request): \WP_REST_Response
    {
        $whitelist = get_option('f12sec_waf_whitelist', []);

        if (!is_array($whitelist)) {
            $whitelist = [];
        }

        $items = [];
        foreach ($whitelist as $entry) {
            if (is_array($entry)) {
                $entry['fingerprint'] = self::whitelist_fingerprint($entry);
            }
            $items[] = $entry;
        }

        return new \WP_REST_Response([
            'items' => $items,
            'total' => count($items),
        ], 200);
    }

    /**
     * Fingerprint of a whitelist entry's content.
     *
     * Stable for as long as the entry is unchanged and independent of its
     * position, so a delete can name the entry it means. Never stored; it is
     * computed from url_pattern, param and rule_ids on every read.
     *
     * @param array $entry The whitelist entry.
     * @return string Lowercase SHA-256 hex digest.
     */
    public static function whitelist_fingerprint(array $entry): string
    {
        $rule_ids = array_values(array_filter(array_map('absint', (array) ($entry['rule_ids'] ?? []))));
        sort($rule_ids);

        return hash('sha256', (string) wp_json_encode([
            (string) ($entry['url_pattern'] ?? ''),
            (string) ($entry['param'] ?? ''),
            $rule_ids,
        ]));
    }

    /**
     * Add a new whitelist entry for WAF rule bypass.
     *
     * Each entry specifies a URL pattern, parameter (target), and a list of rule IDs
     * that should be skipped when matching requests to that URL and parameter.
     *
     * @param \WP_REST_Request $request The REST request with url_pattern, param, and rule_ids.
     * @return \WP_REST_Response Success or error message.
     * @since 3.0.0
     */
    public function add_whitelist_entry(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();

        $url_pattern = $params['url_pattern'] ?? '';
        $param = sanitize_text_field($params['param'] ?? '');
        $rule_ids = $params['rule_ids'] ?? [];

        if (empty($url_pattern) || empty($param) || empty($rule_ids)) {
            return new \WP_REST_Response([
                'message' => __('url_pattern, param, and rule_ids are required.', 'forge12-security'),
            ], 400);
        }

        // Validate regex pattern
        if (@preg_match($url_pattern, '') === false) {
            return new \WP_REST_Response([
                'message' => __('Invalid URL pattern regex.', 'forge12-security'),
            ], 400);
        }

        // Sanitize rule_ids to integers
        $rule_ids = array_map('absint', (array) $rule_ids);
        $rule_ids = array_values(array_filter($rule_ids));

        if (empty($rule_ids)) {
            return new \WP_REST_Response([
                'message' => __('At least one valid rule ID is required.', 'forge12-security'),
            ], 400);
        }

        $whitelist = get_option('f12sec_waf_whitelist', []);

        if (!is_array($whitelist)) {
            $whitelist = [];
        }

        $whitelist[] = [
            'url_pattern' => $url_pattern,
            'param'       => $param,
            'rule_ids'    => $rule_ids,
        ];

        update_option('f12sec_waf_whitelist', $whitelist);

        return new \WP_REST_Response([
            'message' => __('Whitelist entry added successfully.', 'forge12-security'),
            'index'   => count($whitelist) - 1,
        ], 201);
    }

    /**
     * Delete a whitelist entry, identified by its content.
     *
     * The caller names the entry by the `fingerprint` from the list or by its
     * content (`url_pattern`, `param`, `rule_ids`); the index in the path is
     * then only a hint. If the list changed since it was read, the entry is
     * looked up wherever it now is; if it is gone, nothing is deleted and the
     * answer is 409. A delete by index alone is still accepted so existing
     * callers keep working, but it answers with a `warning`: between reading
     * the list and deleting, that position may name a different entry.
     *
     * @param \WP_REST_Request $request The REST request with the index (id) and the expected entry.
     * @return \WP_REST_Response|\WP_Error Success or error message; a WP_Error
     *                                    with status 409 when the entry is gone.
     * @since 3.0.0
     * @since 3.11.5 The 409 is a WP_Error.
     */
    public function delete_whitelist_entry(\WP_REST_Request $request): \WP_REST_Response|\WP_Error
    {
        $index = absint($request->get_param('id'));

        $expected = $this->expected_whitelist_fingerprint($request);
        if ($expected instanceof \WP_REST_Response) {
            return $expected;
        }

        $whitelist = get_option('f12sec_waf_whitelist', []);

        if (!is_array($whitelist)) {
            $whitelist = [];
        }
        $whitelist = array_values($whitelist);

        $warning = '';

        if (null === $expected) {
            if (!isset($whitelist[$index])) {
                return new \WP_REST_Response([
                    'message' => __('Whitelist entry not found.', 'forge12-security'),
                ], 404);
            }

            $warning = __('Deleted by position only. Send the entry\'s fingerprint or content as well, otherwise a list changed in the meantime loses the wrong entry.', 'forge12-security');
        } else {
            $found = null;

            // The position is the first guess; the content decides.
            if (isset($whitelist[$index]) && is_array($whitelist[$index])
                && hash_equals($expected, self::whitelist_fingerprint($whitelist[$index]))) {
                $found = $index;
            } else {
                foreach ($whitelist as $position => $entry) {
                    if (is_array($entry) && hash_equals($expected, self::whitelist_fingerprint($entry))) {
                        $found = $position;
                        break;
                    }
                }
            }

            if (null === $found) {
                // A REST error in WordPress' own shape: code and message at the
                // top as before, and data.status like every other error.
                return new \WP_Error(
                    'f12sec_whitelist_entry_changed',
                    __('The whitelist entry no longer exists. The list has changed; nothing was deleted.', 'forge12-security'),
                    ['status' => 409]
                );
            }

            $index = $found;
        }

        array_splice($whitelist, $index, 1);

        update_option('f12sec_waf_whitelist', $whitelist);

        $data = [
            'message' => __('Whitelist entry removed successfully.', 'forge12-security'),
            'index'   => $index,
        ];
        if ('' !== $warning) {
            $data['warning'] = $warning;
        }

        return new \WP_REST_Response($data, 200);
    }

    /**
     * Read which whitelist entry a delete request means.
     *
     * @param \WP_REST_Request $request The delete request.
     * @return string|null|\WP_REST_Response The expected fingerprint, null when the
     *                                       request names no entry, or a 400 answer.
     */
    private function expected_whitelist_fingerprint(\WP_REST_Request $request): string|null|\WP_REST_Response
    {
        $fingerprint = $request->get_param('fingerprint');

        if (null !== $fingerprint && '' !== $fingerprint) {
            $fingerprint = is_string($fingerprint) ? strtolower(trim($fingerprint)) : '';

            if (!preg_match('/^[0-9a-f]{64}$/', $fingerprint)) {
                return new \WP_REST_Response([
                    'message' => __('Invalid whitelist entry fingerprint.', 'forge12-security'),
                ], 400);
            }

            return $fingerprint;
        }

        $url_pattern = $request->get_param('url_pattern');
        $param       = $request->get_param('param');
        $rule_ids    = $request->get_param('rule_ids');

        if (null === $url_pattern && null === $param && null === $rule_ids) {
            return null;
        }

        // Normalised like add_whitelist_entry() stores it, so the same input
        // gives the same fingerprint.
        return self::whitelist_fingerprint([
            'url_pattern' => is_string($url_pattern) ? $url_pattern : '',
            'param'       => sanitize_text_field(is_string($param) ? $param : ''),
            'rule_ids'    => (array) $rule_ids,
        ]);
    }

    // -------------------------------------------------------------------------
    // Firewall Statistics / Dashboard
    // -------------------------------------------------------------------------

    private function period_to_date(string $period): string
    {
        return match ($period) {
            '24h' => gmdate('Y-m-d H:i:s', strtotime('-24 hours')),
            '7d'  => gmdate('Y-m-d H:i:s', strtotime('-7 days')),
            '30d' => gmdate('Y-m-d H:i:s', strtotime('-30 days')),
            default => gmdate('Y-m-d H:i:s', strtotime('-24 hours')),
        };
    }

    public function get_firewall_stats(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;
        $app = Forge12_Security::getInstance();
        $log_table = (new Model_SecurityLog($app))->get_table_name();
        $block_table = (new Model_IPBlock($app))->get_table_name();
        $rule_model = new Model_FirewallRule($app);
        $settings = $app->get_settings();

        // Every row here answers "why was this request refused". The old table
        // booked ip_blocked — one row per request from an address that was
        // already on the block list — under "Brute Force", which on one customer
        // site turned their own office pressing F5 into 195,912 reported attacks.
        //
        // Those requests are worth showing; they were only in the wrong row and
        // under the wrong name. They now have their own, and Brute Force means
        // what it says: a login lockout.
        $block_events = [
            'waf_blocked',
            'login_locked',
            'rate_limited',
            'rate_limited_404',
            'bot_blocked',
            'ai_bot_blocked',
            'country_blocked',
            'ip_blocked',
        ];
        $event_in = "'" . implode("','", $block_events) . "'";

        $count_by_period = function (string $since) use ($wpdb, $log_table, $event_in) {
            $rows = $wpdb->get_results($wpdb->prepare(
                "SELECT event_type, COUNT(*) as cnt FROM $log_table WHERE event_type IN ($event_in) AND created_at >= %s GROUP BY event_type",
                $since
            ), ARRAY_A);
            $result = [
                'waf'         => 0,
                'brute_force' => 0,
                'rate_limit'  => 0,
                'bot'         => 0,
                'country'     => 0,
                'known_bad'   => 0,
                'total'       => 0,
            ];
            foreach ($rows as $r) {
                $c = (int) $r['cnt'];
                match ($r['event_type']) {
                    'waf_blocked' => $result['waf'] += $c,
                    'login_locked' => $result['brute_force'] += $c,
                    'rate_limited', 'rate_limited_404' => $result['rate_limit'] += $c,
                    'bot_blocked', 'ai_bot_blocked' => $result['bot'] += $c,
                    'country_blocked' => $result['country'] += $c,
                    // Rows written before 3.4.7 carry this name for both the
                    // decision and every repeat afterwards. Almost all of them
                    // are repeats, so they belong here rather than in a row
                    // claiming that many separate decisions were made.
                    'ip_blocked' => $result['known_bad'] += $c,
                    default => null,
                };
                $result['total'] += $c;
            }
            return $result;
        };

        // expires_at is written in UTC; MySQL's NOW() is the database server's
        // local time. On a site in Berlin that is two hours apart in summer, and
        // the screen read "Active blocks: 0" while the firewall was turning
        // people away. Compare against the same clock the value was written on.
        $active_blocks = (int) $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM $block_table WHERE expires_at IS NULL OR expires_at > %s",
            gmdate('Y-m-d H:i:s')
        ));
        $waf_rules_active = $rule_model->get_count(['is_enabled' => 1]);

        return new \WP_REST_Response([
            'blocks' => [
                'today' => $count_by_period(gmdate('Y-m-d H:i:s', strtotime('-24 hours'))),
                'week'  => $count_by_period(gmdate('Y-m-d H:i:s', strtotime('-7 days'))),
                'month' => $count_by_period(gmdate('Y-m-d H:i:s', strtotime('-30 days'))),
            ],
            'active_blocks'   => $active_blocks,
            'waf_rules_active' => $waf_rules_active,
            'learning_mode'   => !empty($settings['waf_learning_enabled']),
            'firewall_enabled' => !empty($settings['firewall_enabled']),
            // Whether anything on this site can turn an address into a country.
            // Without it the screen has been showing a column of question marks.
            'geoip_available' => $this->has_geoip_lookup(),
        ], 200);
    }

    /**
     * Whether an address can be resolved to a country on this site.
     *
     * The lookup and the MaxMind database it needs are part of the add-on. In
     * the free plugin the column has always been there and has always been
     * empty, which the screen rendered as a question mark next to every one of
     * ten addresses — a table that looks broken rather than a feature that is
     * not installed.
     *
     * @return bool True when something can fill country_code.
     * @since  3.4.7
     */
    private function has_geoip_lookup(): bool
    {
        $firewall = Forge12_Security::getInstance()->get_controller(ControllerFirewall::class);

        /**
         * Filters whether country lookup is available.
         *
         * @param bool $available Whether an address can be resolved to a country.
         * @since 3.4.7
         */
        return (bool) apply_filters(
            'forge12_security/firewall/geoip_available',
            $firewall && $firewall->get_extension('geoip')
        );
    }

    public function get_top_ips(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;
        $app = Forge12_Security::getInstance();
        $log_table = (new Model_SecurityLog($app))->get_table_name();
        $since = $this->period_to_date($request->get_param('period'));

        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT ip_hash, COUNT(*) as block_count
             FROM $log_table
             WHERE event_type IN ('ip_blocked','ip_block_created','waf_blocked','rate_limited','rate_limited_404','bot_blocked','ai_bot_blocked','country_blocked')
             AND created_at >= %s AND ip_hash != ''
             GROUP BY ip_hash ORDER BY block_count DESC LIMIT 10",
            $since
        ), ARRAY_A);

        $has_geoip = $this->has_geoip_lookup();
        $block_table = (new Model_IPBlock($app))->get_table_name();

        foreach ($rows as &$row) {
            $row['block_count'] = (int) $row['block_count'];
            $row['country_code'] = '';

            if (!$has_geoip) {
                continue;
            }

            $country = $wpdb->get_var($wpdb->prepare(
                "SELECT country_code FROM $block_table WHERE ip_hash = %s AND country_code != '' LIMIT 1",
                $row['ip_hash']
            ));
            $row['country_code'] = (string) ($country ?: '');
        }

        return new \WP_REST_Response($rows, 200);
    }

    public function get_top_countries(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;
        $app = Forge12_Security::getInstance();
        $block_table = (new Model_IPBlock($app))->get_table_name();
        $since = $this->period_to_date($request->get_param('period'));

        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT country_code, COUNT(*) as block_count
             FROM $block_table
             WHERE country_code != '' AND created_at >= %s
             GROUP BY country_code ORDER BY block_count DESC LIMIT 10",
            $since
        ), ARRAY_A);

        foreach ($rows as &$row) {
            $row['block_count'] = (int) $row['block_count'];
        }

        return new \WP_REST_Response($rows, 200);
    }

    public function get_login_attempts(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;
        $app = Forge12_Security::getInstance();
        $log_table = (new Model_SecurityLog($app))->get_table_name();
        $status = $request->get_param('status');
        $per_page = min((int) $request->get_param('per_page'), 50);

        $event_type = $status === 'success' ? 'login_success' : 'login_failed';

        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT description, ip_hash, created_at FROM $log_table WHERE event_type = %s ORDER BY created_at DESC LIMIT %d",
            $event_type,
            $per_page
        ), ARRAY_A);

        $items = array_map(function ($row) {
            $username = '';
            if (preg_match('/(?:user|User)[:\s]+["\']?(\S+)/i', $row['description'], $m)) {
                $username = $m[1];
            }
            return [
                'username'   => $username,
                'ip_hash'    => $row['ip_hash'],
                'created_at' => $row['created_at'],
            ];
        }, $rows);

        return new \WP_REST_Response(['items' => $items], 200);
    }
}

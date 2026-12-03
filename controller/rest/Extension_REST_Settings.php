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
use Forge12\Security\Core\PathMap;
use Forge12\Security\Core\SilentShield_Diagnosis;
use Forge12\Security\Core\SilentShield_Pepper;
use Forge12\Security\Core\SilentShield_Transport_Http;

/**
 * REST API extension for plugin settings, modules, dashboard stats, and import/export.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
class Extension_REST_Settings extends BaseControllerComponent
{
    /**
     * Placeholder returned in place of a stored secret.
     *
     * A field that already holds a value is sent to the client as this string,
     * and any incoming value equal to it is dropped rather than saved — so a
     * client that reads the settings and writes them straight back cannot
     * overwrite a real secret with the placeholder it was shown.
     */
    public const SECRET_MASK = '••••••••';

    /**
     * Settings whose value is a credential and must never round-trip.
     *
     * @var string[]
     */
    public const SECRET_KEYS = [
        'hardening_silentshield_api_key',
        'hardening_silentshield_server_key',
        'notification_telegram_bot_token',
        'notification_slack_webhook',

        // Safe Browsing is gone and the update deletes its key, but a site
        // that has not run the update yet (or an old export being imported)
        // still carries one. Kept masked until then; entfernen frühestens 2027.
        'safe_browsing_api_key',
    ];

    /**
     * Settings whose value spans multiple lines.
     *
     * sanitize_text_field() collapses newlines, which would silently join every
     * entry of a one-per-line list into a single unusable value.
     *
     * @var string[]
     */
    private const TEXTAREA_KEYS = ['scanner_exclude_paths', 'firewall_honeypot_urls', 'firewall_ip_allowlist', 'firewall_trusted_proxies', 'geoip_bypass_urls', 'hardening_csp_header', 'rate_limit_404_ignore_paths', 'hardening_rest_allow_routes'];

    /**
     * Settings that take one of a fixed list of values.
     *
     * @var array<string, string[]>
     * @since 3.11.6
     */
    private const CHOICE_KEYS = [
        // From which severity on an alert mail is sent. 'high' and 'critical'
        // were the only values before 3.11.6 and keep their meaning.
        'notification_min_severity' => ['critical', 'high', 'medium', 'low'],
    ];

    /**
     * Lists of addresses and blocks, one per line.
     *
     * The request path skips a line that is neither, so storing one would
     * leave an entry on the page that never takes effect. A save carrying such
     * a line is refused as a whole and names the lines.
     *
     * @var string[]
     * @since 3.11.5
     */
    private const ADDRESS_LIST_KEYS = ['firewall_ip_allowlist', 'firewall_trusted_proxies'];

    /**
     * Numeric settings that only make sense inside a range, as [min, max].
     *
     * The `min` and `max` attributes on a number field are a courtesy to the
     * person typing, not a rule — the browser does not enforce them on a
     * scripted change, and nothing at all stands between an imported settings
     * file and the database. A zero in a window field reached a division and
     * ended every request of the site with a DivisionByZeroError.
     *
     * @var array<string, array{0: int, 1: int}>
     * @since 3.4.7
     */
    private const NUMERIC_RANGES = [
        // Windows are divisors. Zero is not a setting here, it is a fatal
        // error on every request of the site.
        'rate_limit_window'             => [10, 3600],
        'rate_limit_404_window'         => [10, 3600],
        'rate_limit_rest_window'        => [10, 3600],

        // Counts start at zero on purpose: every consumer reads zero as
        // "do not enforce this one", and taking that away would remove the
        // only way to switch a single limit off.
        'rate_limit_requests'           => [0, 100000],
        'rate_limit_404_requests'       => [0, 100000],
        'rate_limit_404_asset_requests' => [0, 100000],
        'rate_limit_rest_requests'      => [0, 100000],
        'rate_limit_crawler_requests'   => [0, 100000],
        'rate_limit_login_requests'     => [0, 1000],

        'rate_limit_block_duration'     => [60, 604800],

        // 0 switches the challenge timeout off; the minutes have to be at least one.
        'challenge_lockout_failures'    => [0, 1000],
        'attack_alert_threshold'        => [10, 100000],
        'attack_alert_pause_minutes'    => [5, 1440],
        'challenge_lockout_minutes'     => [1, 10080],

        // The readme has promised 0-90 since this setting existed; the endpoint
        // simply never held anybody to it.
        'auth_2fa_grace_period_days'     => [0, 90],
        'firewall_block_duration'       => [60, 604800],

        // Also a divisor of sorts: the counting window is handed to
        // set_transient(), where zero means "never expires" — the failure
        // counter would then accumulate for the life of the site and every
        // address that ever reached the threshold would stay one mistake away
        // from a lockout forever.
        'brute_force_count_window'      => [60, 86400],
        'brute_force_lockout_duration'  => [60, 604800],
        'brute_force_max_attempts'      => [1, 1000],

        // Zero is a setting here and means "keep everything", which some
        // operators are required to do. Ten years is the ceiling because a
        // number beyond it is a typo, not an intention.
        'audit_log_retention_days'      => [0, 3650],

        // The scanner will not go below five seconds either; above five
        // minutes no host lets a request live.
        'scan_time_budget'              => [5, 300],
    ];

    /**
     * Initialize the extension and hook into the REST API.
     *
     * @return void
     * @since  1.0.0
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register all settings-related REST API routes.
     *
     * @return void
     * @since  1.0.0
     */
    public function register_routes(): void
    {
        register_rest_route(ControllerREST::NAMESPACE, '/settings', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_settings'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'update_settings'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/settings/modules', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_modules'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
            [
                'methods'             => 'PATCH',
                'callback'            => [$this, 'update_module'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'module' => [
                        'type'              => 'string',
                        'required'          => true,
                        'sanitize_callback' => 'sanitize_text_field',
                    ],
                    'enabled' => [
                        'type'     => 'boolean',
                        'required' => true,
                    ],
                ],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/settings/export', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'export_settings'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/settings/import', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'import_settings'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/dashboard/stats', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_dashboard_stats'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/dashboard/score', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_security_score'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/dashboard/attack', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_attack_status'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/security-audit', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_security_audit'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/dashboard/chart-data', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_dashboard_chart_data'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

    }

    /**
     * Check whether the current user has permission to access settings endpoints.
     *
     * @return bool True if the user can manage options.
     * @since  1.0.0
     */
    public function check_permission(): bool
    {
        return self::can_manage_settings();
    }

    /**
     * The one gate for every route that reads or changes how the site is protected.
     *
     * On a network the protection is shared by every site, so a site
     * administrator holding manage_options is not enough: the routes that
     * checked only that let a site administrator write through a side door
     * what /settings refuses them, for instance take paths out of the scan.
     *
     * @return bool True for an administrator, on a network only for a network administrator.
     * @since  3.11.5
     */
    public static function can_manage_settings(): bool
    {
        return current_user_can('manage_options') && (!is_multisite() || is_super_admin());
    }

    /**
     * Replace every stored credential by the mask, or by '' when none is set.
     *
     * Everything that hands settings to a browser goes through here: the
     * answers of /settings, /settings/import and /onboarding/apply and the
     * settings in the admin page. The field then says "set" without carrying
     * the value into page sources, caches or screenshots.
     *
     * @param array $settings Settings as stored.
     * @return array The same settings with each secret masked.
     * @since  3.11.5
     */
    public static function mask_secrets(array $settings): array
    {
        foreach (self::SECRET_KEYS as $secret) {
            if (array_key_exists($secret, $settings)) {
                $settings[$secret] = !empty($settings[$secret]) ? self::SECRET_MASK : '';
            }
        }

        return $settings;
    }

    /**
     * Whether an incoming secret is the mask, or the mask with something typed beside it.
     *
     * A password field that shows the mask keeps it when somebody types into
     * it without clearing it first. No real key, token or webhook contains the
     * bullet, so such a value is dropped like the bare mask.
     *
     * @param mixed $value Incoming value.
     * @return bool True if the value must not replace the stored secret.
     * @since  3.11.5
     */
    public static function is_masked($value): bool
    {
        return is_string($value) && false !== strpos($value, "\u{2022}");
    }

    /**
     * Retrieve all plugin settings.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The settings data.
     * @since  1.0.0
     */
    public function get_settings(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        // Mask secret keys — never expose them to the frontend
        $settings = self::mask_secrets($settings);
        // Not a setting: what the service last said about the account, for a notice.
        $settings['hardening_silentshield_avv_required'] = SilentShield_Transport_Http::avv_required();

        return new \WP_REST_Response($settings, 200);
    }

    /**
     * Coerce raw settings input to the types the defaults declare.
     *
     * The single place where untrusted settings input is validated. Keys that
     * do not exist in the defaults are dropped, every value is cast to the type
     * its default has, and a secret sent back as its own mask is discarded so
     * it keeps the value already stored.
     *
     * Shared with the Pro remote-management endpoint, which filters the input
     * down to the keys it is willing to expose and then hands the remainder
     * here. Two copies of this would drift the moment a multi-line setting is
     * added — the remote path would start eating newlines and nothing would say
     * so.
     *
     * @param array $params Raw key-value pairs from the request.
     * @return array The sanitized subset that may be written.
     * @since  3.3.29
     */
    public function sanitize_settings(array $params): array
    {
        $defaults = Forge12_Security::getInstance()->get_default_settings();
        $sanitized = [];

        foreach ($params as $key => $value) {
            if (!is_string($key) || !array_key_exists($key, $defaults)) {
                continue;
            }

            if (in_array($key, self::SECRET_KEYS, true) && self::is_masked($value)) {
                continue;
            }

            // No setting holds an array, an object or null. Casting one would
            // store nonsense, and handing it to sanitize_text_field() ends the
            // request with a type error — which a remote caller can trigger at
            // will by sending a list where a string belongs.
            if (!is_scalar($value)) {
                continue;
            }

            if (is_bool($defaults[$key])) {
                $sanitized[$key] = (bool)$value;
            } elseif (is_int($defaults[$key])) {
                $number = (int)$value;

                if (isset(self::NUMERIC_RANGES[$key])) {
                    [$min, $max] = self::NUMERIC_RANGES[$key];
                    $number = max($min, min($max, $number));
                }

                $sanitized[$key] = $number;
            } elseif (in_array($key, self::TEXTAREA_KEYS, true)) {
                $sanitized[$key] = sanitize_textarea_field($value);
            } elseif (isset(self::CHOICE_KEYS[$key])) {
                // A value outside the list is not stored: the mail would read
                // it as the default and the screen would show something else.
                $choice = sanitize_key((string) $value);

                if (in_array($choice, self::CHOICE_KEYS[$key], true)) {
                    $sanitized[$key] = $choice;
                }
            } else {
                $sanitized[$key] = sanitize_text_field($value);
            }
        }

        return $sanitized;
    }

    /**
     * A 400 answer naming the invalid lines of the address lists, or null.
     *
     * A list that arrives exactly as it is stored is not checked: the page
     * sends every setting with each save, and a line stored before this check
     * existed would otherwise refuse every save on the page, whatever it was
     * about.
     *
     * @param array $sanitized The values about to be written.
     * @return \WP_REST_Response|null
     * @since  3.11.5
     */
    private static function refuse_invalid_address_lists(array $sanitized): ?\WP_REST_Response
    {
        $invalid = [];
        $stored  = Forge12_Security::getInstance()->get_settings();

        foreach (self::ADDRESS_LIST_KEYS as $key) {
            if (!isset($sanitized[$key]) || (string)$sanitized[$key] === (string)($stored[$key] ?? '')) {
                continue;
            }

            $raw = (string)$sanitized[$key];

            if ('firewall_trusted_proxies' === $key) {
                // Read the way TrustedProxies reads it: a comment runs to the end
                // of its line, and entries are separated by any whitespace or comma.
                $raw = implode("\n", preg_split('/[\s,]+/', (string)preg_replace('/#[^\r\n]*/', '', $raw)) ?: []);
            }

            $lines = Extension_Firewall_IPBlock::invalid_list_entries($raw);

            if (!empty($lines)) {
                $invalid[$key] = $lines;
            }
        }

        if (empty($invalid)) {
            return null;
        }

        return new \WP_REST_Response([
            'code'    => 'f12sec_invalid_address_list',
            'message' => sprintf(
                /* translators: %s: the rejected lines, separated by commas */
                __('Not saved: these lines are neither an IP address nor a block in CIDR notation: %s', 'forge12-security'),
                implode(', ', array_merge(...array_values($invalid)))
            ),
            'invalid' => $invalid,
        ], 400);
    }

    /**
     * Update plugin settings with sanitized values.
     *
     * @param \WP_REST_Request $request The REST request containing settings key-value pairs.
     * @return \WP_REST_Response The updated settings or an error message.
     * @since  1.0.0
     */
    public function update_settings(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $params = $request->get_json_params();

        if (empty($params)) {
            return new \WP_REST_Response(['message' => __('No settings provided.', 'forge12-security')], 400);
        }

        $sanitized = $this->sanitize_settings((array)$params);

        $refused = self::refuse_invalid_address_lists($sanitized);
        if (null !== $refused) {
            return $refused;
        }

        $before = $app->get_settings();

        $app->update_settings($sanitized);

        // Changing a SilentShield setting is how an operator says "ask again", for
        // instance after entering the server key anew. The service is asked right
        // away, so the notice in the answer below is the current one. A save that
        // leaves every SilentShield value as it was says nothing, and must not
        // wipe the notice before anybody has read it.
        $silentshield_changed = false;
        $website_key_changed  = false;
        $server_side_changed  = false;

        foreach ($sanitized as $saved_key => $saved_value) {
            if (0 === strpos($saved_key, 'hardening_silentshield_') && ($before[$saved_key] ?? null) !== $saved_value) {
                $silentshield_changed = true;
                $website_key_changed  = $website_key_changed || 'hardening_silentshield_api_key' === $saved_key;
                // Only the server key and the switch that lets it be used change
                // what the service would answer. The other switches do not.
                $server_side_changed  = $server_side_changed || in_array($saved_key, ['hardening_silentshield_server_key', 'hardening_silentshield_enabled'], true);
            }
        }

        if ($silentshield_changed) {
            // A change of any value lets go of what was paused, which costs nothing.
            SilentShield_Transport_Http::reset_pauses();
        }

        if ($website_key_changed || $server_side_changed) {
            // The service is asked now, and only about what changed, so what the
            // page says next is what it said. One entry of a key used to ask twice
            // and every later switch asked again.
            SilentShield_Diagnosis::run($website_key_changed, $server_side_changed);
        }

        do_action('forge12_security/log', 'settings_changed',
            __('Security settings updated via admin panel.', 'forge12-security'),
            'info',
            ['changed_keys' => array_keys($sanitized)]
        );

        $updated = $app->get_settings();
        $updated = self::mask_secrets($updated);
        $updated['hardening_silentshield_avv_required'] = SilentShield_Transport_Http::avv_required();

        return new \WP_REST_Response([
            'message'  => __('Settings updated.', 'forge12-security'),
            'settings' => $updated,
        ], 200);
    }

    /**
     * Retrieve all module statuses (enabled/disabled).
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response A map of module names to their enabled state.
     * @since  1.0.0
     */
    public function get_modules(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        $modules = [];
        foreach ($settings as $key => $value) {
            if (strpos($key, 'module_') === 0) {
                $modules[str_replace('module_', '', $key)] = (bool)$value;
            }
        }

        return new \WP_REST_Response($modules, 200);
    }

    /**
     * Enable or disable a specific module.
     *
     * @param \WP_REST_Request $request The REST request containing 'module' and 'enabled' params.
     * @return \WP_REST_Response Success or error message.
     * @since  1.0.0
     */
    public function update_module(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $params = $request->get_json_params();

        $module = sanitize_text_field($params['module'] ?? '');
        $enabled = (bool)($params['enabled'] ?? false);

        if (empty($module)) {
            return new \WP_REST_Response(['message' => __('Module name required.', 'forge12-security')], 400);
        }

        $key = 'module_' . $module;
        $defaults = $app->get_default_settings();

        if (!array_key_exists($key, $defaults)) {
            return new \WP_REST_Response(['message' => __('Unknown module.', 'forge12-security')], 400);
        }

        $app->update_settings([$key => $enabled]);

        do_action('forge12_security/log', 'module_toggled',
            /* translators: 1: module name, 2: the word "enabled" or "disabled" */
            sprintf(__('Module "%1$s" %2$s.', 'forge12-security'), $module, $enabled ? 'enabled' : 'disabled'),
            'info',
            ['module' => $module, 'enabled' => $enabled]
        );

        return new \WP_REST_Response([
            /* translators: 1: module name, 2: enabled/disabled status */
            'message' => sprintf(__('Module %1$s %2$s.', 'forge12-security'), $module, $enabled ? __('enabled', 'forge12-security') : __('disabled', 'forge12-security')),
            'module'  => $module,
            'enabled' => $enabled,
        ], 200);
    }

    /**
     * Export all plugin settings along with the current version.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The exported settings and plugin version.
     * @since  1.0.0
     */
    public function export_settings(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();

        // An export goes to support, to a colleague, into a ticket. Credentials
        // stay on the site; an import leaves the ones already there alone.
        $settings = $app->get_settings();
        foreach (self::SECRET_KEYS as $secret) {
            unset($settings[$secret]);
        }

        return new \WP_REST_Response([
            'settings' => $settings,
            'version'  => F12_SECURITY_VERSION,
        ], 200);
    }

    /**
     * Import settings from a previously exported payload.
     *
     * @param \WP_REST_Request $request The REST request containing the settings to import.
     * @return \WP_REST_Response The import result with the updated settings.
     * @since  1.0.0
     */
    public function import_settings(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $params = $request->get_json_params();
        $imported = $params['settings'] ?? $params;

        if (empty($imported) || !is_array($imported)) {
            return new \WP_REST_Response(['message' => __('Invalid settings data.', 'forge12-security')], 400);
        }

        $sanitized = $this->sanitize_settings((array)$imported);

        // A file without a credential does not mean "remove it": exports carry
        // none, and an empty field in an older file would otherwise wipe the
        // key the site uses.
        foreach (self::SECRET_KEYS as $secret) {
            if (array_key_exists($secret, $sanitized) && '' === $sanitized[$secret]) {
                unset($sanitized[$secret]);
            }
        }

        if (empty($sanitized)) {
            return new \WP_REST_Response(['message' => __('No valid settings found in import data.', 'forge12-security')], 400);
        }

        $refused = self::refuse_invalid_address_lists($sanitized);
        if (null !== $refused) {
            return $refused;
        }

        $app->update_settings($sanitized);

        return new \WP_REST_Response([
            /* translators: %d: number of imported settings */
            'message'  => sprintf(_n('%d setting imported successfully.', '%d settings imported successfully.', count($sanitized), 'forge12-security'), count($sanitized)),
            'settings' => self::mask_secrets($app->get_settings()),
        ], 200);
    }

    /**
     * Retrieve dashboard statistics including blocked IPs, events, and active rules.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The dashboard statistics.
     * @since  1.0.0
     */
    public function get_dashboard_stats(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();

        $ip_block_model = new \Forge12\Security\Model\Model_IPBlock($app);
        $log_model = new \Forge12\Security\Model\Model_SecurityLog($app);

        $active_rules = 0;
        if (class_exists(\Forge12\Security\Model\Model_FirewallRule::class)) {
            $rule_model = new \Forge12\Security\Model\Model_FirewallRule($app);
            $active_rules = $rule_model->get_count(['is_enabled' => 1]);
        }

        $stats = [
            'blocked_ips'      => $ip_block_model->get_count(),
            'total_events'     => $log_model->get_count(),
            'active_rules'     => $active_rules,
            'events_today'     => $log_model->count_since(
                \Forge12\Security\Model\Model_SecurityLog::local_day_start_utc()
            ),
            'modules_enabled'  => count(array_filter($app->get_settings(), function ($v, $k) {
                return strpos($k, 'module_') === 0 && $v;
            }, ARRAY_FILTER_USE_BOTH)),
        ];

        return new \WP_REST_Response($stats, 200);
    }

    /**
     * Whether an attack is going on: refused requests in the last ten minutes against the alert threshold.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response active, count, threshold, window and updated.
     * @since  3.11.1
     */
    public function get_attack_status(\WP_REST_Request $request): \WP_REST_Response
    {
        $response = new \WP_REST_Response(\Forge12\Security\Controller\Extension_Logging_AttackAlert::status(Forge12_Security::getInstance()->get_settings()));

        // Asked again every minute by the page header; an answer kept by a cache would show an attack that is over.
        $response->header('Cache-Control', 'no-store');

        return $response;
    }

    /**
     * Calculate and return the overall security score based on enabled modules and hardening settings.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The security score, max score, and individual check results.
     * @since  1.0.0
     */
    public function get_security_score(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        $score = 0;
        $max_score = 100;
        $checks = [];

        // Module checks (each enabled module adds points)
        $module_points = [
            'module_firewall'     => 15,
            'module_rate_limit'   => 10,
            'module_2fa'          => 15,
            'module_hardening'    => 15,
            'module_file_scanner' => 10,
            'module_db_scanner'   => 5,
            'module_logging'      => 10,
        ];

        foreach ($module_points as $key => $points) {
            $enabled = !empty($settings[$key]);
            if ($enabled) {
                $score += $points;
            }
            $checks[] = [
                'name'    => str_replace('module_', '', $key),
                'enabled' => $enabled,
                'points'  => $points,
            ];
        }

        // Hardening checks
        $hardening_toggles = [
            'hardening_disable_xmlrpc',
            'hardening_disable_file_edit',
            'hardening_security_headers',
            'hardening_block_php_uploads',
            'hardening_prevent_user_enum',
            'hardening_restrict_rest_api',
            'hardening_disable_pingbacks',
            'hardening_disable_emojis',
            'hardening_limit_revisions',
            'hardening_short_sessions',
            'hardening_limit_sessions',
            'hardening_disable_directory_listing',
            'hardening_block_sensitive_files',
            'hardening_force_ssl_admin',
            'hardening_disable_app_passwords',
            'hardening_auto_update_core',
            'hardening_strong_passwords',
            'hardening_silentshield_enabled',
        ];

        // Only when the module is on. Every hardening extension leaves its
        // on_init() while it is off, so those switches change nothing on the
        // site — and a score that counts them tells an operator their site is
        // hardened when not one of the measures is running.
        if ($app->is_module_enabled('hardening')) {
            foreach ($hardening_toggles as $toggle) {
                if (!empty($settings[$toggle])) {
                    $score += 1;
                }
            }
        }

        // Custom Login URL bonus. Scored wherever a slug is set, because since
        // 3.5.0 setting one moves the login page — it used to be scored only
        // with a licence, since only the add-on acted on the value.
        if (!empty(trim($settings['hardening_custom_login_slug'] ?? ''))) {
            $score += 2;
        }

        // Honeypot and header bonuses — hardening measures as well, and just as
        // inert while the module is off.
        if ($app->is_module_enabled('hardening')) {
            if (!empty($settings['hardening_login_honeypot'])) {
                $score += 1;
            }
            if (!empty($settings['hardening_comment_honeypot'])) {
                $score += 1;
            }
            if (!empty(trim($settings['hardening_csp_header'] ?? ''))) {
                $score += 5;
            }
        }

        if (!empty($settings['gdpr_ip_anonymize'])) {
            $score += 10;
        }

        return new \WP_REST_Response([
            'score'     => min($score, $max_score),
            'max_score' => $max_score,
            'checks'    => $checks,
        ], 200);
    }

    /**
     * Run an environment security audit and return grouped pass/fail checks.
     *
     * These checks inspect the actual server/WordPress environment (PHP config,
     * file permissions, WordPress hardening, database) rather than plugin
     * settings, giving the user concrete, actionable remediation hints.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The list of checks: { category, label, detail, status }.
     * @since  1.6.1
     */
    public function get_security_audit(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;

        $checks = [];

        // --- PHP configuration ---------------------------------------------
        $checks[] = [
            'category' => 'php',
            'label'    => __('Supported PHP version', 'forge12-security'),
            'detail'   => sprintf(
                /* translators: %s: current PHP version */
                __('Running PHP %s (8.0 or newer recommended).', 'forge12-security'),
                PHP_VERSION
            ),
            'status'   => PHP_VERSION_ID >= 80000 ? 'pass' : 'fail',
        ];

        $display_errors = strtolower((string) ini_get('display_errors'));
        $checks[] = [
            'category' => 'php',
            'label'    => __('Error display disabled', 'forge12-security'),
            'detail'   => __('display_errors should be off in production to avoid leaking paths.', 'forge12-security'),
            'status'   => ('' === $display_errors || '0' === $display_errors || 'off' === $display_errors) ? 'pass' : 'fail',
        ];

        $allow_url_include = strtolower((string) ini_get('allow_url_include'));
        $checks[] = [
            'category' => 'php',
            'label'    => __('Remote file includes disabled', 'forge12-security'),
            'detail'   => __('allow_url_include must be off to prevent remote file inclusion (RFI).', 'forge12-security'),
            'status'   => ('' === $allow_url_include || '0' === $allow_url_include || 'off' === $allow_url_include) ? 'pass' : 'fail',
        ];

        // --- File permissions ----------------------------------------------
        $checks[] = [
            'category' => 'files',
            'label'    => __('File editor disabled', 'forge12-security'),
            'detail'   => __('DISALLOW_FILE_EDIT prevents editing plugin/theme code from wp-admin.', 'forge12-security'),
            'status'   => (defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT) ? 'pass' : 'fail',
        ];

        $wp_config = PathMap::wp_config();
        $checks[] = [
            'category' => 'files',
            'label'    => __('wp-config.php not writable', 'forge12-security'),
            'detail'   => __('The configuration file should be read-only for the web server.', 'forge12-security'),
            'status'   => (file_exists($wp_config) && !wp_is_writable($wp_config)) ? 'pass' : 'fail',
        ];

        $checks[] = [
            'category' => 'files',
            'label'    => __('Debug mode disabled', 'forge12-security'),
            'detail'   => __('WP_DEBUG should be off on production sites.', 'forge12-security'),
            'status'   => (!defined('WP_DEBUG') || !WP_DEBUG) ? 'pass' : 'fail',
        ];

        // --- WordPress configuration ---------------------------------------
        $checks[] = [
            'category' => 'wordpress',
            'label'    => __('No default "admin" account', 'forge12-security'),
            'detail'   => __('A user named "admin" is a common brute-force target.', 'forge12-security'),
            'status'   => (false === username_exists('admin')) ? 'pass' : 'fail',
        ];

        $checks[] = [
            'category' => 'wordpress',
            'label'    => __('Force SSL for admin', 'forge12-security'),
            'detail'   => __('FORCE_SSL_ADMIN keeps the dashboard and login over HTTPS.', 'forge12-security'),
            'status'   => (defined('FORCE_SSL_ADMIN') && FORCE_SSL_ADMIN) ? 'pass' : 'fail',
        ];

        $checks[] = [
            'category' => 'wordpress',
            'label'    => __('Automatic core updates', 'forge12-security'),
            'detail'   => __('Automatic background updates keep WordPress core patched.', 'forge12-security'),
            'status'   => (!defined('AUTOMATIC_UPDATER_DISABLED') || !AUTOMATIC_UPDATER_DISABLED) ? 'pass' : 'fail',
        ];

        // --- Database ------------------------------------------------------
        $checks[] = [
            'category' => 'database',
            'label'    => __('Non-default table prefix', 'forge12-security'),
            'detail'   => sprintf(
                /* translators: %s: database table prefix */
                __('Using prefix "%s" (avoid the default "wp_").', 'forge12-security'),
                $wpdb->prefix
            ),
            'status'   => ('wp_' !== $wpdb->prefix) ? 'pass' : 'fail',
        ];

        $revisions_limited = defined('WP_POST_REVISIONS') && true !== WP_POST_REVISIONS;
        $checks[] = [
            'category' => 'database',
            'label'    => __('Post revisions limited', 'forge12-security'),
            'detail'   => __('Limiting WP_POST_REVISIONS keeps the database lean.', 'forge12-security'),
            'status'   => $revisions_limited ? 'pass' : 'fail',
        ];

        /**
         * Filter the security audit checks.
         *
         * Extension point for add-ons that contribute their own checks. Each
         * entry is an array with 'category', 'label', 'detail' and 'status'
         * ('pass' or 'fail'). Add-ons must append rather than register a second
         * /security-audit route — two handlers on one route means the first one
         * registered answers and the other is never reached.
         *
         * @since 3.3.0
         *
         * @param array $checks The audit checks collected so far.
         */
        $checks = apply_filters('forge12_security/security_audit/checks', $checks);

        return new \WP_REST_Response([
            'checks' => array_values(array_filter((array) $checks, 'is_array')),
        ], 200);
    }

    /**
     * Retrieve chart data for the dashboard: events per day and events by severity (last 7 days).
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The chart data.
     * @since  1.1.0
     */
    public function get_dashboard_chart_data(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;

        $app = Forge12_Security::getInstance();
        $log_model = new \Forge12\Security\Model\Model_SecurityLog($app);
        $table = $log_model->get_table_name();

        // Events per day (last 7 days)
        $events_by_day_raw = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT DATE(created_at) as date, COUNT(*) as count
                 FROM $table
                 WHERE created_at >= DATE_SUB(%s, INTERVAL 7 DAY)
                 GROUP BY DATE(created_at)
                 ORDER BY date ASC",
                current_time('mysql', true)
            ),
            ARRAY_A
        );

        // Build a full 7-day array (fill missing days with 0)
        $events_by_day = [];
        $day_map = [];
        foreach ($events_by_day_raw as $row) {
            $day_map[$row['date']] = (int)$row['count'];
        }
        // The labels have to be built on the same clock the rows were grouped
        // by. DATE(created_at) is a UTC date since 3.4.7, while these were
        // counted back from the site's local time — so on a site two hours
        // ahead of UTC the last bucket of the chart was a day that had not
        // started yet in the data, and it drew a zero there every evening.
        for ($i = 6; $i >= 0; $i--) {
            $date = gmdate('Y-m-d', time() - ($i * DAY_IN_SECONDS));
            $events_by_day[] = [
                'date'  => $date,
                'count' => $day_map[$date] ?? 0,
            ];
        }

        // Events by severity (last 7 days)
        $events_by_severity = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT severity, COUNT(*) as count
                 FROM $table
                 WHERE created_at >= DATE_SUB(%s, INTERVAL 7 DAY)
                 GROUP BY severity",
                current_time('mysql', true)
            ),
            ARRAY_A
        );

        foreach ($events_by_severity as &$row) {
            $row['count'] = (int)$row['count'];
        }

        return new \WP_REST_Response([
            'events_by_day'      => $events_by_day,
            'events_by_severity' => $events_by_severity ?: [],
        ], 200);
    }
}

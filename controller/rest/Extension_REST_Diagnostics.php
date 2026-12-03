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
use Forge12\Security\Core\WriteAccess;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Core\PathMap;

/**
 * REST API extension for system diagnostics and WordPress Site Health integration.
 *
 * Provides a comprehensive diagnostics endpoint returning PHP, WordPress,
 * MySQL, and plugin information. Also registers Site Health checks for
 * security headers, XML-RPC, file editor, and debug mode.
 *
 * @since 3.0.0
 */
class Extension_REST_Diagnostics extends BaseControllerComponent
{
    /**
     * Register REST API routes and Site Health checks.
     *
     * @return void
     * @since 3.0.0
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
        add_filter('site_status_tests', [$this, 'register_health_checks']);
    }

    /**
     * Register the diagnostics REST API route.
     *
     * @return void
     * @since 3.0.0
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        register_rest_route($ns, '/diagnostics', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_diagnostics'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);
    }

    /**
     * Check whether the current user has permission to access diagnostics.
     *
     * @return bool True if the user can manage options.
     * @since 3.0.0
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * Retrieve comprehensive system diagnostics.
     *
     * Returns information about PHP, WordPress, MySQL, server configuration,
     * active plugins/theme, security settings, table sizes, PHP extensions,
     * caching, and cron status.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The diagnostics data.
     * @since 3.0.0
     */
    public function get_diagnostics(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;

        $app      = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        // PHP info
        $php_version        = phpversion();
        $memory_limit       = ini_get('memory_limit');
        $max_execution_time = ini_get('max_execution_time');
        $upload_max         = ini_get('upload_max_filesize');

        // WordPress info
        $wp_version = get_bloginfo('version');

        // MySQL info
        $mysql_version = $wpdb->db_version();

        // Active plugins count
        $active_plugins = get_option('active_plugins', []);
        $active_plugins_count = is_array($active_plugins) ? count($active_plugins) : 0;

        // Active theme
        $theme = wp_get_theme();
        $active_theme = $theme->get('Name') . ' ' . $theme->get('Version');

        // HTTPS status
        $is_https = is_ssl();

        // WP_DEBUG status
        $wp_debug = defined('WP_DEBUG') && WP_DEBUG;

        // File permissions on wp-config.php
        $wp_config_path = PathMap::wp_config();
        $wp_config_perms = '';
        if (file_exists($wp_config_path)) {
            $wp_config_perms = substr(sprintf('%o', fileperms($wp_config_path)), -4);
        }

        // F12 Security module statuses
        $module_keys = [
            'firewall', 'rate_limit', 'geoip', '2fa',
            'hardening', 'file_scanner', 'db_scanner', 'logging',
        ];
        $modules = [];
        foreach ($module_keys as $module) {
            $modules[$module] = $app->is_module_enabled($module);
        }

        // Table sizes for f12sec_ tables
        $table_sizes = [];
        $db_name = DB_NAME;
        $tables = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT table_name AS table_name,
                        ROUND((data_length + index_length) / 1024, 2) AS size_kb,
                        table_rows AS row_count
                 FROM information_schema.tables
                 WHERE table_schema = %s
                   AND table_name LIKE %s
                 ORDER BY (data_length + index_length) DESC",
                $db_name,
                $wpdb->prefix . 'f12sec\_%'
            ),
            ARRAY_A
        );

        foreach ($tables ?: [] as $tbl) {
            $table_sizes[] = [
                'table'     => $tbl['table_name'],
                'size_kb'   => (float)$tbl['size_kb'],
                'row_count' => (int)$tbl['row_count'],
            ];
        }

        // PHP extensions
        $required_extensions = ['openssl', 'curl', 'mbstring', 'json', 'dom', 'gd'];
        $php_extensions = [];
        foreach ($required_extensions as $ext) {
            $php_extensions[$ext] = extension_loaded($ext);
        }

        // Object cache status
        $object_cache = wp_using_ext_object_cache();

        // WP Cron status. The constant on its own says nothing: the recommended
        // setup sets it and calls wp-cron.php from a server cron. What matters is
        // whether our own hourly event ever fires. See Core\CronHealth.
        $wp_cron_disabled = defined('DISABLE_WP_CRON') && DISABLE_WP_CRON;
        $cron = \Forge12\Security\Core\CronHealth::report();

        // Server software
        $server_software = isset($_SERVER['SERVER_SOFTWARE'])
            ? sanitize_text_field(wp_unslash($_SERVER['SERVER_SOFTWARE']))
            : __('Unknown', 'forge12-security');

        // Said `true` on every installation, free ones included, since the
        // field existed. A support report whose first line is wrong about which
        // plugins are running costs more time than it saves, and this is the
        // one question every ticket starts with.
        $is_pro = defined('F12_SECURITY_PRO');

        return new \WP_REST_Response([
            'environment' => [
                'php_version'        => $php_version,
                'wp_version'         => $wp_version,
                'mysql_version'      => $mysql_version,
                'server_software'    => $server_software,
                'memory_limit'       => $memory_limit,
                'max_execution_time' => $max_execution_time,
                'upload_max_filesize' => $upload_max,
                'is_https'           => $is_https,
                'wp_debug'           => $wp_debug,
                'object_cache'       => $object_cache,
                'wp_cron_disabled'   => $wp_cron_disabled,
                'cron_healthy'       => $cron['healthy'],
                'cron_lock'          => $cron['lock'],
                'cron_oldest_overdue' => $cron['oldest_overdue'],
                'cron_overdue_hooks' => $cron['overdue_hooks'],
                'cron_last_death'    => $cron['last_death'],
                'cron_malformed'     => $cron['malformed'],
                'cron_blockers'      => $cron['blockers'],
                'cron_state'         => $cron['state'],
                'cron_last_beat'     => $cron['last_beat'],
                'cron_overdue_events' => $cron['overdue_events'],
            ],
            'wordpress' => [
                'active_plugins_count' => $active_plugins_count,
                'active_theme'         => $active_theme,
                'multisite'            => is_multisite(),
                'wp_config_permissions' => $wp_config_perms,
            ],
            // Answers the support question that comes up more than any other:
            // uploading over FTP works, but WordPress and the backup plugin
            // say they cannot write. See Core\WriteAccess for why the two are
            // usually different accounts rather than a break-in.
            'write_access' => WriteAccess::report(),
            'plugin' => [
                'version'  => F12_SECURITY_VERSION,
                'is_pro'   => $is_pro,
                'modules'  => $modules,
            ],
            'database' => [
                'table_sizes' => $table_sizes,
            ],
            'php_extensions' => $php_extensions,
        ], 200);
    }

    /**
     * Register custom Site Health checks.
     *
     * Adds checks for security headers, XML-RPC, file editor, and debug mode.
     *
     * @param array $tests The existing Site Health tests.
     * @return array The modified tests array.
     * @since 3.0.0
     */
    public function register_health_checks(array $tests): array
    {
        $tests['direct']['f12_security_headers'] = [
            'label' => __('Security Headers', 'forge12-security'),
            'test'  => [$this, 'test_security_headers'],
        ];

        $tests['direct']['f12_xmlrpc_disabled'] = [
            'label' => __('XML-RPC Disabled', 'forge12-security'),
            'test'  => [$this, 'test_xmlrpc_disabled'],
        ];

        $tests['direct']['f12_file_editor_disabled'] = [
            'label' => __('File Editor Disabled', 'forge12-security'),
            'test'  => [$this, 'test_file_editor_disabled'],
        ];

        $tests['direct']['f12_debug_mode'] = [
            'label' => __('Debug Mode', 'forge12-security'),
            'test'  => [$this, 'test_debug_mode'],
        ];

        return $tests;
    }

    /**
     * Site Health check: verify that security headers are enabled.
     *
     * @return array The test result array.
     * @since 3.0.0
     */
    /**
     * Is a hardening measure actually in force?
     *
     * Every hardening extension leaves its on_init() when the module is off,
     * so a setting on its own says nothing about the site. These tests read
     * the setting alone and therefore reported "XML-RPC is disabled" on a
     * site where XML-RPC was answering — which is the answer a remote
     * management tool then repeats, while its own outside check disagrees.
     *
     * @param string $key The setting name.
     * @return bool True when the module is on and the measure is switched on.
     * @since  3.3.47
     */
    private function hardening_active(string $key): bool
    {
        $app = Forge12_Security::getInstance();

        return $app->is_module_enabled("hardening") && !empty($app->get_settings()[$key]);
    }

    public function test_security_headers(): array
    {
        $app      = Forge12_Security::getInstance();
        $settings = $app->get_settings();
        $enabled  = $this->hardening_active('hardening_security_headers');

        $result = [
            'label'       => $enabled
                ? __('Security headers are enabled', 'forge12-security')
                : __('Security headers are not enabled', 'forge12-security'),
            'status'      => $enabled ? 'good' : 'recommended',
            'badge'       => [
                'label' => __('Security', 'forge12-security'),
                'color' => $enabled ? 'blue' : 'orange',
            ],
            'description' => $enabled
                ? '<p>' . __('Your site sends security headers (X-Content-Type-Options, X-Frame-Options, etc.) to protect against common attacks.', 'forge12-security') . '</p>'
                : '<p>' . __('Security headers help protect your site against clickjacking, MIME sniffing, and XSS attacks. Enable them in Forge12 Security settings.', 'forge12-security') . '</p>',
            'actions'     => '',
            'test'        => 'f12_security_headers',
        ];

        if (!$enabled) {
            $result['actions'] = sprintf(
                '<a href="%s">%s</a>',
                esc_url(admin_url('admin.php?page=f12-security#/hardening')),
                __('Enable security headers', 'forge12-security')
            );
        }

        return $result;
    }

    /**
     * Site Health check: verify that XML-RPC is disabled.
     *
     * @return array The test result array.
     * @since 3.0.0
     */
    public function test_xmlrpc_disabled(): array
    {
        $app      = Forge12_Security::getInstance();
        $settings = $app->get_settings();
        $disabled = $this->hardening_active('hardening_disable_xmlrpc');

        $result = [
            'label'       => $disabled
                ? __('XML-RPC is disabled', 'forge12-security')
                : __('XML-RPC is enabled', 'forge12-security'),
            'status'      => $disabled ? 'good' : 'recommended',
            'badge'       => [
                'label' => __('Security', 'forge12-security'),
                'color' => $disabled ? 'blue' : 'orange',
            ],
            'description' => $disabled
                ? '<p>' . __('XML-RPC is disabled, reducing the attack surface of your site.', 'forge12-security') . '</p>'
                : '<p>' . __('XML-RPC can be used for brute force and DDoS amplification attacks. Unless you need it for remote publishing, consider disabling it.', 'forge12-security') . '</p>',
            'actions'     => '',
            'test'        => 'f12_xmlrpc_disabled',
        ];

        if (!$disabled) {
            $result['actions'] = sprintf(
                '<a href="%s">%s</a>',
                esc_url(admin_url('admin.php?page=f12-security#/hardening')),
                __('Disable XML-RPC', 'forge12-security')
            );
        }

        return $result;
    }

    /**
     * Site Health check: verify that the file editor is disabled.
     *
     * @return array The test result array.
     * @since 3.0.0
     */
    public function test_file_editor_disabled(): array
    {
        $disabled = defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT;

        $app      = Forge12_Security::getInstance();
        $settings = $app->get_settings();
        $setting  = $this->hardening_active('hardening_disable_file_edit');

        $is_good = $disabled || $setting;

        $result = [
            'label'       => $is_good
                ? __('File editor is disabled', 'forge12-security')
                : __('File editor is enabled', 'forge12-security'),
            'status'      => $is_good ? 'good' : 'critical',
            'badge'       => [
                'label' => __('Security', 'forge12-security'),
                'color' => $is_good ? 'blue' : 'red',
            ],
            'description' => $is_good
                ? '<p>' . __('The built-in theme and plugin file editor is disabled, preventing code injection through the admin panel.', 'forge12-security') . '</p>'
                : '<p>' . __('The file editor allows anyone with admin access to modify plugin and theme files directly. This is a significant security risk. Disable it via Forge12 Security or by adding DISALLOW_FILE_EDIT to wp-config.php.', 'forge12-security') . '</p>',
            'actions'     => '',
            'test'        => 'f12_file_editor_disabled',
        ];

        if (!$is_good) {
            $result['actions'] = sprintf(
                '<a href="%s">%s</a>',
                esc_url(admin_url('admin.php?page=f12-security#/hardening')),
                __('Disable file editor', 'forge12-security')
            );
        }

        return $result;
    }

    /**
     * Site Health check: verify that debug mode is not active in production.
     *
     * @return array The test result array.
     * @since 3.0.0
     */
    public function test_debug_mode(): array
    {
        $debug_on      = defined('WP_DEBUG') && WP_DEBUG;
        $debug_display = defined('WP_DEBUG_DISPLAY') && WP_DEBUG_DISPLAY;

        $is_critical = $debug_on && $debug_display;
        $is_warning  = $debug_on && !$debug_display;

        if ($is_critical) {
            $status = 'critical';
            $label  = __('Debug mode is active with display enabled', 'forge12-security');
            $desc   = '<p>' . __('WP_DEBUG and WP_DEBUG_DISPLAY are both enabled. This exposes error messages to visitors, potentially revealing sensitive information about your server configuration. Disable both in wp-config.php for production sites.', 'forge12-security') . '</p>';
        } elseif ($is_warning) {
            $status = 'recommended';
            $label  = __('Debug mode is active (display disabled)', 'forge12-security');
            $desc   = '<p>' . __('WP_DEBUG is enabled but WP_DEBUG_DISPLAY is disabled. Errors are logged but not shown to visitors. Consider disabling WP_DEBUG entirely on production sites.', 'forge12-security') . '</p>';
        } else {
            $status = 'good';
            $label  = __('Debug mode is disabled', 'forge12-security');
            $desc   = '<p>' . __('Debug mode is disabled. Error messages are not exposed to visitors.', 'forge12-security') . '</p>';
        }

        return [
            'label'       => $label,
            'status'      => $status,
            'badge'       => [
                'label' => __('Security', 'forge12-security'),
                'color' => $status === 'good' ? 'blue' : ($status === 'critical' ? 'red' : 'orange'),
            ],
            'description' => $desc,
            'actions'     => '',
            'test'        => 'f12_debug_mode',
        ];
    }
}

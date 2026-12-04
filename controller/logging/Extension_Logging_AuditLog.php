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
 * Audit log extension that records WordPress administrative actions as security events.
 *
 * Hooks into 25+ WordPress actions (login, logout, role changes, plugin/theme
 * activations, post transitions, user management, core updates, option changes,
 * comments, attachments, menus, and auth failures) and logs each event via the
 * existing forge12_security/log action for storage in Model_SecurityLog.
 * Supports event coalescing to prevent log flooding on bulk operations.
 *
 * @since 3.0.0
 */
class Extension_Logging_AuditLog extends BaseControllerComponent
{
    /**
     * Security-relevant WordPress options that should be monitored for changes.
     *
     * @var array<string>
     * @since 3.0.0
     */
    const MONITORED_OPTIONS = [
        'siteurl',
        'home',
        'blogname',
        'admin_email',
        'users_can_register',
        'default_role',
        'permalink_structure',
        'active_plugins',
        'template',
        'stylesheet',
        'wp_user_roles',
        'WPLANG',
    ];

    /**
     * The plugin's own security events that belong in the audit trail.
     *
     * Until 3.3.24 membership was expressed by writing a second row with an
     * `audit_security_` prefix, because the audit view selected on that prefix.
     * The list now says the same thing without the copy: the audit query reads
     * it and matches these types directly. Anything added here appears in the
     * audit log and its CSV export from the next request onwards.
     *
     * @var array<string>
     * @since 3.3.24
     */
    public const SECURITY_EVENT_TYPES = [
        'ip_block_created', 'waf_blocked', 'rate_limited', 'rate_limited_crawler', 'bot_blocked', 'rest_blocked',
        'file_restored', 'file_quarantined', 'file_deleted',
        'malware_detected', 'file_scan_completed', 'db_scan_completed',
        'vulnerability_detected', '2fa_enabled', '2fa_disabled', '2fa_replay',
        'file_modified', 'silentshield_failed', 'login_locked',
        'settings_changed', 'module_toggled',
        'license_activated', 'license_deactivated',
        'audit_log_disabled',
        // SilentShield gate and feed: what was acted on or refused. The
        // would_* and skipped events are observation, written once per request,
        // and stay in the security log only.
        'silentshield_blocked', 'silentshield_challenged', 'silentshield_block_downgraded',
        'silentshield_feed_refused',
        // What the plugin sent to, or fetched from, the service: written so an
        // operator can read what left the site and when.
        'silentshield_signals_sent', 'silentshield_signals_failed', 'silentshield_feed_updated',
        'silentshield_pepper_fetched', 'silentshield_service_paused', 'silentshield_exchange',
    ];

    /**
     * Pending events buffer for coalescing before flush.
     *
     * @var array
     * @since 3.0.0
     */
    private array $pending_events = [];

    /**
     * Register all WordPress audit hooks.
     *
     * @return void
     * @since 3.0.0
     */
    public function on_init(): void
    {
        // Authentication events
        add_action('wp_login', [$this, 'on_login_success'], 10, 2);
        add_action('wp_login_failed', [$this, 'on_login_failed'], 10, 1);
        add_action('wp_logout', [$this, 'on_logout'], 10, 1);

        // User management events
        add_action('set_user_role', [$this, 'on_role_changed'], 10, 3);
        add_action('profile_update', [$this, 'on_profile_updated'], 10, 2);
        add_action('user_register', [$this, 'on_user_created'], 10, 1);
        add_action('delete_user', [$this, 'on_user_deleted'], 10, 2);

        // Plugin events
        add_action('activated_plugin', [$this, 'on_plugin_activated'], 10, 2);
        add_action('deactivated_plugin', [$this, 'on_plugin_deactivated'], 10, 2);

        // Theme events
        add_action('switch_theme', [$this, 'on_theme_changed'], 10, 3);

        // Post events
        add_action('transition_post_status', [$this, 'on_post_status_changed'], 10, 3);

        // Update events
        add_action('upgrader_process_complete', [$this, 'on_upgrader_complete'], 10, 2);

        // Options monitoring (security-relevant only)
        add_action('update_option', [$this, 'on_option_updated'], 10, 3);
        add_action('add_option', [$this, 'on_option_added'], 10, 2);
        add_action('delete_option', [$this, 'on_option_deleted'], 10, 1);

        // Comments
        add_action('wp_insert_comment', [$this, 'on_comment_created'], 10, 2);
        add_action('delete_comment', [$this, 'on_comment_deleted'], 10, 2);
        add_action('spam_comment', [$this, 'on_comment_spam'], 10, 2);

        // Attachments
        add_action('add_attachment', [$this, 'on_attachment_added'], 10, 1);
        add_action('delete_attachment', [$this, 'on_attachment_deleted'], 10, 1);

        // Menus
        add_action('wp_update_nav_menu', [$this, 'on_menu_updated'], 10, 2);

        // Auth failures
        add_action('auth_cookie_bad_username', [$this, 'on_bad_cookie'], 10, 1);
        add_action('xmlrpc_call', [$this, 'on_xmlrpc_call'], 10, 1);

        // The plugin's own security events are not re-logged here. They are
        // already rows in the same table; SECURITY_EVENT_TYPES is what puts
        // them in the audit view.

        // Event coalescing: flush pending events at shutdown
        register_shutdown_function([$this, 'flush_pending']);
    }

    /**
     * Check whether audit logging is enabled in settings.
     *
     * @return bool True if audit logging is enabled.
     * @since 3.0.0
     */
    private function is_enabled(): bool
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        return !empty($settings['audit_log_enabled']) && $app->is_module_enabled('logging');
    }

    /**
     * Log a successful user login.
     *
     * @param string   $user_login The username.
     * @param \WP_User $user       The user object.
     * @return void
     * @since 3.0.0
     */
    public function on_login_success(string $user_login, \WP_User $user): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        do_action('forge12_security/log', 'audit_login_success', sprintf(
            /* translators: %s: username */
            __('User "%s" logged in successfully.', 'forge12-security'),
            $user_login
        ), 'info', [
            'user_id'    => $user->ID,
            'user_login' => $user_login,
            'roles'      => $user->roles,
        ]);
    }

    /**
     * Log a failed login attempt.
     *
     * @param string $username The attempted username.
     * @return void
     * @since 3.0.0
     */
    public function on_login_failed(string $username): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        // A name that is no account may be a password typed into the wrong
        // field: the attempt is recorded, the name is not.
        $known = class_exists(Extension_Auth_LoginProtection::class)
            && Extension_Auth_LoginProtection::is_account_name($username);

        if (!$known) {
            do_action('forge12_security/log', 'audit_login_failed', __('Failed login attempt for an unknown username', 'forge12-security'), 'warning', [
                'account_exists' => false,
            ]);

            return;
        }

        do_action('forge12_security/log', 'audit_login_failed', sprintf(
            /* translators: %s: username */
            __('Failed login attempt for username "%s".', 'forge12-security'),
            $username
        ), 'warning', [
            'username' => $username,
        ]);
    }

    /**
     * Log a user logout.
     *
     * @param int $user_id The user ID.
     * @return void
     * @since 3.0.0
     */
    public function on_logout(int $user_id): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $user = get_userdata($user_id);
        $user_login = $user ? $user->user_login : __('Unknown', 'forge12-security');

        do_action('forge12_security/log', 'audit_logout', sprintf(
            /* translators: %s: username */
            __('User "%s" logged out.', 'forge12-security'),
            $user_login
        ), 'info', [
            'user_id'    => $user_id,
            'user_login' => $user_login,
        ]);
    }

    /**
     * Log a user role change.
     *
     * @param int    $user_id  The user ID.
     * @param string $new_role The new role.
     * @param array  $old_roles The previous roles.
     * @return void
     * @since 3.0.0
     */
    public function on_role_changed(int $user_id, string $new_role, array $old_roles): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $user = get_userdata($user_id);
        $user_login = $user ? $user->user_login : __('Unknown', 'forge12-security');
        $old_role = !empty($old_roles) ? implode(', ', $old_roles) : __('none', 'forge12-security');

        do_action('forge12_security/log', 'audit_role_changed', sprintf(
            /* translators: 1: username, 2: old role(s), 3: new role */
            __('User "%1$s" role changed from "%2$s" to "%3$s".', 'forge12-security'),
            $user_login,
            $old_role,
            $new_role
        ), 'info', [
            'user_id'    => $user_id,
            'user_login' => $user_login,
            'old_roles'  => $old_roles,
            'new_role'   => $new_role,
        ]);
    }

    /**
     * Log a plugin activation.
     *
     * @param string $plugin       The plugin basename.
     * @param bool   $network_wide Whether activated network-wide.
     * @return void
     * @since 3.0.0
     */
    public function on_plugin_activated(string $plugin, bool $network_wide): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        do_action('forge12_security/log', 'audit_plugin_activated', sprintf(
            /* translators: %s: plugin basename */
            __('Plugin "%s" was activated.', 'forge12-security'),
            $plugin
        ), 'info', [
            'plugin'       => $plugin,
            'network_wide' => $network_wide,
            'user_id'      => get_current_user_id(),
        ]);
    }

    /**
     * Log a plugin deactivation.
     *
     * @param string $plugin       The plugin basename.
     * @param bool   $network_wide Whether deactivated network-wide.
     * @return void
     * @since 3.0.0
     */
    public function on_plugin_deactivated(string $plugin, bool $network_wide): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        do_action('forge12_security/log', 'audit_plugin_deactivated', sprintf(
            /* translators: %s: plugin basename */
            __('Plugin "%s" was deactivated.', 'forge12-security'),
            $plugin
        ), 'info', [
            'plugin'       => $plugin,
            'network_wide' => $network_wide,
            'user_id'      => get_current_user_id(),
        ]);
    }

    /**
     * Log a theme switch.
     *
     * @param string    $new_name  The new theme name.
     * @param \WP_Theme $new_theme The new theme object.
     * @param \WP_Theme $old_theme The previous theme object.
     * @return void
     * @since 3.0.0
     */
    public function on_theme_changed(string $new_name, \WP_Theme $new_theme, \WP_Theme $old_theme): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        do_action('forge12_security/log', 'audit_theme_changed', sprintf(
            /* translators: 1: old theme name, 2: new theme name */
            __('Theme changed from "%1$s" to "%2$s".', 'forge12-security'),
            $old_theme->get('Name'),
            $new_name
        ), 'info', [
            'old_theme' => $old_theme->get_stylesheet(),
            'new_theme' => $new_theme->get_stylesheet(),
            'user_id'   => get_current_user_id(),
        ]);
    }

    /**
     * Log a post status transition.
     *
     * @param string   $new_status The new post status.
     * @param string   $old_status The old post status.
     * @param \WP_Post $post       The post object.
     * @return void
     * @since 3.0.0
     */
    public function on_post_status_changed(string $new_status, string $old_status, \WP_Post $post): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        // Skip auto-drafts and revisions
        if ($post->post_type === 'revision' || $old_status === 'new') {
            return;
        }

        // Only log meaningful transitions
        if ($old_status === $new_status) {
            return;
        }

        do_action('forge12_security/log', 'audit_post_updated', sprintf(
            /* translators: 1: post type, 2: post title, 3: old status, 4: new status */
            __('%1$s "%2$s" status changed from "%3$s" to "%4$s".', 'forge12-security'),
            ucfirst($post->post_type),
            $post->post_title,
            $old_status,
            $new_status
        ), 'info', [
            'post_id'    => $post->ID,
            'post_type'  => $post->post_type,
            'post_title' => $post->post_title,
            'old_status' => $old_status,
            'new_status' => $new_status,
            'user_id'    => get_current_user_id(),
        ]);
    }

    /**
     * Log a user profile update.
     *
     * @param int     $user_id       The user ID.
     * @param \WP_User $old_user_data The user data before the update.
     * @return void
     * @since 3.0.0
     */
    public function on_profile_updated(int $user_id, \WP_User $old_user_data): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $user = get_userdata($user_id);
        $user_login = $user ? $user->user_login : __('Unknown', 'forge12-security');

        do_action('forge12_security/log', 'audit_profile_updated', sprintf(
            /* translators: %s: username */
            __('Profile for user "%s" was updated.', 'forge12-security'),
            $user_login
        ), 'info', [
            'user_id'       => $user_id,
            'user_login'    => $user_login,
            'updated_by'    => get_current_user_id(),
        ]);
    }

    /**
     * Log a new user registration.
     *
     * @param int $user_id The new user ID.
     * @return void
     * @since 3.0.0
     */
    public function on_user_created(int $user_id): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $user = get_userdata($user_id);
        $user_login = $user ? $user->user_login : __('Unknown', 'forge12-security');

        do_action('forge12_security/log', 'audit_user_created', sprintf(
            /* translators: %s: username */
            __('New user "%s" was created.', 'forge12-security'),
            $user_login
        ), 'info', [
            'user_id'    => $user_id,
            'user_login' => $user_login,
            'created_by' => get_current_user_id(),
        ]);
    }

    /**
     * Log a user deletion.
     *
     * @param int      $user_id  The user ID being deleted.
     * @param int|null $reassign The user ID to reassign content to, or null.
     * @return void
     * @since 3.0.0
     */
    public function on_user_deleted(int $user_id, ?int $reassign): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $user = get_userdata($user_id);
        $user_login = $user ? $user->user_login : __('Unknown', 'forge12-security');

        do_action('forge12_security/log', 'audit_user_deleted', sprintf(
            /* translators: %s: username */
            __('User "%s" was deleted.', 'forge12-security'),
            $user_login
        ), 'warning', [
            'user_id'    => $user_id,
            'user_login' => $user_login,
            'reassign'   => $reassign,
            'deleted_by' => get_current_user_id(),
        ]);
    }

    /**
     * Log WordPress core, plugin, or theme updates.
     *
     * @param \WP_Upgrader $upgrader The upgrader instance.
     * @param array        $options  The upgrader options with type and action info.
     * @return void
     * @since 3.0.0
     */
    public function on_upgrader_complete(\WP_Upgrader $upgrader, array $options): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $type   = $options['type'] ?? '';
        $action = $options['action'] ?? '';

        if ($action !== 'update') {
            return;
        }

        switch ($type) {
            case 'core':
                do_action('forge12_security/log', 'audit_core_updated', sprintf(
                    /* translators: %s: WordPress version */
                    __('WordPress core was updated to version %s.', 'forge12-security'),
                    get_bloginfo('version')
                ), 'info', [
                    'version' => get_bloginfo('version'),
                    'user_id' => get_current_user_id(),
                ]);
                break;

            case 'plugin':
                $plugins = $options['plugins'] ?? [];
                foreach ($plugins as $plugin) {
                    do_action('forge12_security/log', 'audit_plugin_updated', sprintf(
                        /* translators: %s: plugin basename */
                        __('Plugin "%s" was updated.', 'forge12-security'),
                        $plugin
                    ), 'info', [
                        'plugin'  => $plugin,
                        'user_id' => get_current_user_id(),
                    ]);
                }
                break;

            case 'theme':
                $themes = $options['themes'] ?? [];
                foreach ($themes as $theme) {
                    do_action('forge12_security/log', 'audit_theme_updated', sprintf(
                        /* translators: %s: theme slug */
                        __('Theme "%s" was updated.', 'forge12-security'),
                        $theme
                    ), 'info', [
                        'theme'   => $theme,
                        'user_id' => get_current_user_id(),
                    ]);
                }
                break;
        }
    }

    /**
     * The settings array from an option value, without ever building an object.
     *
     * update_option hands over the value as it was given, which can be a
     * serialized string. maybe_unserialize() would instantiate any class named
     * in it, and an object's __wakeup()/__destruct() runs code; the settings
     * are plain arrays, so classes are not allowed (same rule as F12S-44).
     *
     * @param mixed $value The option value.
     * @return array|null The array, or null when the value is not one.
     */
    private static function settings_array(mixed $value): ?array
    {
        if (is_array($value)) {
            return $value;
        }

        if (is_string($value) && is_serialized($value)) {
            // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- allowed_classes false: no object is ever created.
            $data = @unserialize($value, ['allowed_classes' => false]);

            return is_array($data) ? $data : null;
        }

        return null;
    }

    /**
     * Log a security-relevant option update.
     *
     * Only logs changes to options listed in MONITORED_OPTIONS. Values are
     * truncated to 200 characters to prevent excessive log sizes.
     *
     * @param string $option    The option name.
     * @param mixed  $old_value The old option value.
     * @param mixed  $new_value The new option value.
     * @return void
     * @since 3.0.0
     */
    public function on_option_updated(string $option, mixed $old_value, mixed $new_value): void
    {
        // Detect audit log being disabled — log BEFORE it takes effect
        if ($option === 'f12_security_settings') {
            $old_settings = self::settings_array($old_value);
            $new_settings = self::settings_array($new_value);
            if (is_array($old_settings) && is_array($new_settings)) {
                if (($old_settings['audit_log_enabled'] ?? false) && !($new_settings['audit_log_enabled'] ?? false)) {
                    // Force log even though audit is being disabled
                    do_action('forge12_security/log', 'audit_log_disabled',
                        __('Audit logging was disabled.', 'forge12-security'), 'warning');
                }
            }
        }

        if (!$this->is_enabled()) {
            return;
        }

        if (!in_array($option, self::MONITORED_OPTIONS, true)) {
            return;
        }

        $old_display = is_array($old_value) || is_object($old_value) ? wp_json_encode($old_value) : (string)$old_value;
        $new_display = is_array($new_value) || is_object($new_value) ? wp_json_encode($new_value) : (string)$new_value;
        $old_display = mb_substr($old_display, 0, 200);
        $new_display = mb_substr($new_display, 0, 200);

        $severity = in_array($option, ['siteurl', 'home', 'admin_email', 'users_can_register', 'default_role', 'active_plugins', 'wp_user_roles'], true) ? 'warning' : 'info';

        $this->pending_events[] = [
            'event_type'  => 'audit_option_changed',
            'description' => sprintf(
                /* translators: 1: option name, 2: old value, 3: new value */
                __('Option "%1$s" changed from "%2$s" to "%3$s".', 'forge12-security'),
                $option,
                $old_display,
                $new_display
            ),
            'severity' => $severity,
            'details'  => [
                'option'    => $option,
                'old_value' => $old_display,
                'new_value' => $new_display,
                'user_id'   => get_current_user_id(),
            ],
        ];
    }

    /**
     * Log when a security-relevant option is added.
     *
     * @param string $option The option name.
     * @param mixed  $value  The option value.
     * @return void
     * @since 3.0.0
     */
    public function on_option_added(string $option, mixed $value): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        if (!in_array($option, self::MONITORED_OPTIONS, true)) {
            return;
        }

        $display = is_array($value) || is_object($value) ? wp_json_encode($value) : (string)$value;
        $display = mb_substr($display, 0, 200);

        $this->pending_events[] = [
            'event_type'  => 'audit_option_added',
            'description' => sprintf(
                /* translators: 1: option name, 2: option value */
                __('Option "%1$s" was added with value "%2$s".', 'forge12-security'),
                $option,
                $display
            ),
            'severity' => 'info',
            'details'  => [
                'option'  => $option,
                'value'   => $display,
                'user_id' => get_current_user_id(),
            ],
        ];
    }

    /**
     * Log when a security-relevant option is deleted.
     *
     * @param string $option The option name.
     * @return void
     * @since 3.0.0
     */
    public function on_option_deleted(string $option): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        if (!in_array($option, self::MONITORED_OPTIONS, true)) {
            return;
        }

        $this->pending_events[] = [
            'event_type'  => 'audit_option_deleted',
            'description' => sprintf(
                /* translators: %s: option name */
                __('Option "%s" was deleted.', 'forge12-security'),
                $option
            ),
            'severity' => 'warning',
            'details'  => [
                'option'  => $option,
                'user_id' => get_current_user_id(),
            ],
        ];
    }

    /**
     * Log a new comment creation.
     *
     * @param int         $comment_id The comment ID.
     * @param \WP_Comment $comment    The comment object.
     * @return void
     * @since 3.0.0
     */
    public function on_comment_created(int $comment_id, \WP_Comment $comment): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $this->pending_events[] = [
            'event_type'  => 'audit_comment_created',
            'description' => sprintf(
                /* translators: 1: comment ID, 2: post ID */
                __('Comment #%1$d was created on post #%2$d.', 'forge12-security'),
                $comment_id,
                $comment->comment_post_ID
            ),
            'severity' => 'info',
            'details'  => [
                'comment_id'   => $comment_id,
                'post_id'      => $comment->comment_post_ID,
                'author'       => $comment->comment_author,
                'author_email' => $comment->comment_author_email,
            ],
        ];
    }

    /**
     * Log a comment deletion.
     *
     * @param int         $comment_id The comment ID.
     * @param \WP_Comment $comment    The comment object.
     * @return void
     * @since 3.0.0
     */
    public function on_comment_deleted(int $comment_id, \WP_Comment $comment): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $this->pending_events[] = [
            'event_type'  => 'audit_comment_deleted',
            'description' => sprintf(
                /* translators: 1: comment ID, 2: post ID */
                __('Comment #%1$d on post #%2$d was deleted.', 'forge12-security'),
                $comment_id,
                $comment->comment_post_ID
            ),
            'severity' => 'info',
            'details'  => [
                'comment_id' => $comment_id,
                'post_id'    => $comment->comment_post_ID,
                'deleted_by' => get_current_user_id(),
            ],
        ];
    }

    /**
     * Log a comment marked as spam.
     *
     * @param int         $comment_id The comment ID.
     * @param \WP_Comment $comment    The comment object.
     * @return void
     * @since 3.0.0
     */
    public function on_comment_spam(int $comment_id, \WP_Comment $comment): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $this->pending_events[] = [
            'event_type'  => 'audit_comment_spam',
            'description' => sprintf(
                /* translators: 1: comment ID, 2: post ID */
                __('Comment #%1$d on post #%2$d was marked as spam.', 'forge12-security'),
                $comment_id,
                $comment->comment_post_ID
            ),
            'severity' => 'info',
            'details'  => [
                'comment_id' => $comment_id,
                'post_id'    => $comment->comment_post_ID,
                'marked_by'  => get_current_user_id(),
            ],
        ];
    }

    /**
     * Log a new attachment upload.
     *
     * @param int $attachment_id The attachment post ID.
     * @return void
     * @since 3.0.0
     */
    public function on_attachment_added(int $attachment_id): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $attachment = get_post($attachment_id);
        $filename = $attachment ? basename(get_attached_file($attachment_id) ?: '') : '';

        $this->pending_events[] = [
            'event_type'  => 'audit_attachment_added',
            'description' => sprintf(
                /* translators: %s: filename */
                __('Attachment uploaded: %s', 'forge12-security'),
                $filename ?: '#' . $attachment_id
            ),
            'severity' => 'info',
            'details'  => [
                'attachment_id' => $attachment_id,
                'filename'      => $filename,
                'mime_type'     => $attachment ? $attachment->post_mime_type : '',
                'user_id'       => get_current_user_id(),
            ],
        ];
    }

    /**
     * Log an attachment deletion.
     *
     * @param int $attachment_id The attachment post ID.
     * @return void
     * @since 3.0.0
     */
    public function on_attachment_deleted(int $attachment_id): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $this->pending_events[] = [
            'event_type'  => 'audit_attachment_deleted',
            'description' => sprintf(
                /* translators: %d: attachment ID */
                __('Attachment #%d was deleted.', 'forge12-security'),
                $attachment_id
            ),
            'severity' => 'info',
            'details'  => [
                'attachment_id' => $attachment_id,
                'deleted_by'    => get_current_user_id(),
            ],
        ];
    }

    /**
     * Log a navigation menu update.
     *
     * @param int        $menu_id   The menu ID.
     * @param array|null $menu_data The menu data array (optional).
     * @return void
     * @since 3.0.0
     */
    public function on_menu_updated(int $menu_id, array|null $menu_data = null): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $menu_name = '';
        if (!empty($menu_data['menu-name'])) {
            $menu_name = $menu_data['menu-name'];
        } else {
            $menu = wp_get_nav_menu_object($menu_id);
            $menu_name = $menu ? $menu->name : '';
        }

        do_action('forge12_security/log', 'audit_menu_updated', sprintf(
            /* translators: 1: menu name, 2: menu ID */
            __('Navigation menu "%1$s" (#%2$d) was updated.', 'forge12-security'),
            $menu_name,
            $menu_id
        ), 'info', [
            'menu_id'   => $menu_id,
            'menu_name' => $menu_name,
            'user_id'   => get_current_user_id(),
        ]);
    }

    /**
     * Log a bad authentication cookie attempt.
     *
     * @param array $cookie_elements The cookie elements array.
     * @return void
     * @since 3.0.0
     */
    public function on_bad_cookie(array $cookie_elements): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        $username = (string) ($cookie_elements['username'] ?? '');

        // WordPress fires this for a cookie whose name belongs to no account.
        // That name came from the client and is not kept.
        if (!Extension_Auth_LoginProtection::is_account_name($username)) {
            do_action('forge12_security/log', 'audit_bad_cookie', __('Bad authentication cookie for an unknown username', 'forge12-security'), 'warning', [
                'account_exists' => false,
            ]);

            return;
        }

        do_action('forge12_security/log', 'audit_bad_cookie', sprintf(
            /* translators: %s: username from cookie */
            __('Bad authentication cookie for username "%s".', 'forge12-security'),
            $username
        ), 'warning', [
            'username' => $username,
        ]);
    }

    /**
     * Log an XML-RPC method call.
     *
     * @param string $method The XML-RPC method being called.
     * @return void
     * @since 3.0.0
     */
    public function on_xmlrpc_call(string $method): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        do_action('forge12_security/log', 'audit_xmlrpc_call', sprintf(
            /* translators: %s: XML-RPC method name */
            __('XML-RPC method called: %s', 'forge12-security'),
            $method
        ), 'info', [
            'method' => $method,
        ]);
    }

    /**
     * Flush pending events at shutdown, coalescing repeated event types.
     *
     * Groups pending events by event_type. If the same type appears more than
     * 3 times, they are coalesced into a single log entry with a count.
     * Otherwise, each event is logged individually.
     *
     * @return void
     * @since 3.0.0
     */
    public function flush_pending(): void
    {
        if (empty($this->pending_events)) {
            return;
        }

        // Group by event_type
        $grouped = [];
        foreach ($this->pending_events as $event) {
            $type = $event['event_type'];
            if (!isset($grouped[$type])) {
                $grouped[$type] = [];
            }
            $grouped[$type][] = $event;
        }

        foreach ($grouped as $event_type => $events) {
            $count = count($events);

            if ($count > 3) {
                // Coalesce into a single entry
                $first = $events[0];
                $highest_severity = 'info';
                $severity_order = ['info' => 0, 'warning' => 1, 'high' => 2, 'critical' => 3];

                foreach ($events as $event) {
                    $event_sev = $event['severity'] ?? 'info';
                    if (($severity_order[$event_sev] ?? 0) > ($severity_order[$highest_severity] ?? 0)) {
                        $highest_severity = $event_sev;
                    }
                }

                do_action('forge12_security/log', $event_type, sprintf(
                    /* translators: 1: event count, 2: event type */
                    _n('%1$d event of type "%2$s" occurred (coalesced).', '%1$d events of type "%2$s" occurred (coalesced).', (int) $count, 'forge12-security'),
                    $count,
                    $event_type
                ), $highest_severity, [
                    'coalesced_count' => $count,
                    'first_event'     => $first['description'] ?? '',
                    'user_id'         => $first['details']['user_id'] ?? 0,
                ]);
            } else {
                // Log each individually
                foreach ($events as $event) {
                    do_action(
                        'forge12_security/log',
                        $event['event_type'],
                        $event['description'],
                        $event['severity'] ?? 'info',
                        $event['details'] ?? []
                    );
                }
            }
        }

        $this->pending_events = [];
    }
}

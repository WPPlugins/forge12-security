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
use Forge12\Security\Model\Model_TwoFactorUser;

/**
 * REST API extension for two-factor authentication management.
 *
 * Provides endpoints for 2FA setup, verification, status checks,
 * recovery code regeneration, and admin user management.
 *
 * @package Forge12Security
 * @since   3.0.0
 */
class Extension_REST_TwoFactor extends BaseControllerComponent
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
     * Register all 2FA-related REST API routes.
     *
     * @return void
     * @since  3.0.0
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        // Enrolling, checking and cancelling a second factor is something an
        // account does to itself, so being signed in is the whole requirement.
        // These all read get_current_user_id() and can touch no other account.
        //
        // They asked for `manage_options` until 3.6.2, which meant only
        // administrators could ever switch 2FA on — and an editor covered by
        // the role enforcement was sent to a screen they were not allowed to
        // open, with every other admin page bouncing them back to it.
        $own = [$this, 'check_own_account'];

        // Seeing and resetting *other* people's second factor stays with the
        // administrator, because that is the account-recovery power.
        $manage = [$this, 'check_permission'];

        // POST /2fa/setup — initiate 2FA setup for the current user.
        register_rest_route($ns, '/2fa/setup', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'setup'],
                'permission_callback' => $own,
                'args'                => [
                    'force' => ['type' => 'boolean', 'required' => false, 'default' => false],
                ],
            ],
        ]);

        // POST /2fa/verify — verify a TOTP code and enable 2FA.
        register_rest_route($ns, '/2fa/verify', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'verify'],
                'permission_callback' => $own,
                'args'                => [
                    'code' => [
                        'type'              => 'string',
                        'required'          => true,
                        'sanitize_callback' => 'sanitize_text_field',
                    ],
                ],
            ],
        ]);

        // POST /2fa/disable — disable 2FA for the current user.
        register_rest_route($ns, '/2fa/disable', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'disable'],
                'permission_callback' => $own,
                'args'                => [],
            ],
        ]);

        // GET /2fa/status — retrieve 2FA status for the current user.
        register_rest_route($ns, '/2fa/status', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'status'],
                'permission_callback' => $own,
                'args'                => [],
            ],
        ]);

        // POST /2fa/recovery-codes/regenerate — generate new recovery codes.
        //
        // /2fa/recovery-codes is the same endpoint under the name the admin
        // screen has been calling since 3.0.0. It was never registered, so the
        // "Regenerate Recovery Codes" button answered 404 and reported a
        // failure; keeping both spellings costs one line and breaks nobody who
        // wrote the short form into a script of their own.
        foreach (['/2fa/recovery-codes/regenerate', '/2fa/recovery-codes'] as $route) {
            register_rest_route($ns, $route, [
                [
                    'methods'             => 'POST',
                    'callback'            => [$this, 'regenerate_recovery_codes'],
                    'permission_callback' => $own,
                    'args'                => [],
                ],
            ]);
        }

        // GET/POST /2fa/enforce — which roles must carry a second factor.
        //
        // The setting has existed since 3.1.0 and the login side has always
        // acted on it, but nothing in this plugin could write it: the roles
        // could only be set with a hand-written REST call or an
        // update_option(), which is not a feature, however well it works.
        register_rest_route($ns, '/2fa/enforce', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_enforcement'],
                'permission_callback' => $manage,
                'args'                => [],
            ],
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'set_enforcement'],
                'permission_callback' => $manage,
                'args'                => [
                    'roles' => [
                        'type'     => 'array',
                        'required' => true,
                        'items'    => ['type' => 'string'],
                    ],
                    'grace_period_days' => [
                        'type'              => 'integer',
                        'required'          => false,
                        'sanitize_callback' => 'absint',
                    ],
                ],
            ],
        ]);

        // GET /2fa/users — list all users with their 2FA status (admin only).
        register_rest_route($ns, '/2fa/users', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'list_users'],
                'permission_callback' => $manage,
                'args'                => [
                    'page'     => ['type' => 'integer', 'default' => 1, 'sanitize_callback' => 'absint'],
                    'per_page' => ['type' => 'integer', 'default' => 20, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        // DELETE /2fa/users/(?P<id>\d+) — admin resets/disables 2FA for a given user.
        register_rest_route($ns, '/2fa/users/(?P<id>\d+)', [
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'reset_user'],
                'permission_callback' => $manage,
                'args'                => [
                    'id' => [
                        'type'              => 'integer',
                        'required'          => true,
                        'sanitize_callback' => 'absint',
                    ],
                ],
            ],
        ]);
    }

    /**
     * Check whether the current user may manage other people's second factor.
     *
     * @return bool True if the user can manage options.
     * @since  3.0.0
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * Check whether there is an account to act on at all.
     *
     * Every route guarded by this one operates on the signed-in account and
     * takes no user id, so there is nothing here to escalate into.
     *
     * @return bool
     * @since  3.6.2
     */
    public function check_own_account(): bool
    {
        return is_user_logged_in();
    }

    /**
     * Whether the account already has a confirmed second factor.
     *
     * @param int $user_id The account to check.
     * @return bool
     * @since  3.6.2
     */
    private function is_enabled_for(int $user_id): bool
    {
        $model = new Model_TwoFactorUser(Forge12_Security::getInstance());
        $entry = $model->get_by_user_id($user_id);

        return null !== $entry && (bool) (int) $entry->get_property_value('is_enabled');
    }

    /**
     * Whether the login actually asks for a second factor on this site.
     *
     * Only the login hooks hang off `module_2fa`. The enrolment routes used to
     * ignore it, so with the module off — the default on a fresh install —
     * somebody could set up a factor, read "Enabled", and then sign in with
     * the password alone. The routes ask this before they promise anything.
     *
     * @return bool
     * @since  3.11.5
     */
    private function is_module_on(): bool
    {
        $settings = Forge12_Security::getInstance()->get_settings();

        return !empty($settings['module_2fa']);
    }

    /**
     * The refusal sent while the module is off.
     *
     * 409 rather than 403: the account may do this, the site is just not in a
     * state where it would mean anything.
     *
     * A WP_Error, so the answer has the shape of every other refusal of the
     * REST API: `code` and `message` at the top, as the screen reads them,
     * and the status in `data`.
     *
     * @return \WP_Error
     * @since  3.11.5
     */
    private function module_off_error(): \WP_Error
    {
        return new \WP_Error(
            'f12_2fa_module_off',
            __('Two-factor authentication is switched off on this site, so the login would not ask for a code. An administrator has to switch it on under Forge12 Security > Dashboard > Security Modules first.', 'forge12-security'),
            ['status' => 409]
        );
    }

    /**
     * Retrieve the 2FA extension from the auth controller.
     *
     * @return Extension_Auth_TwoFactor|null The 2FA extension instance or null.
     * @since  3.0.0
     */
    private function get_2fa_extension(): ?Extension_Auth_TwoFactor
    {
        $app = Forge12_Security::getInstance();
        $auth_controller = $app->get_controller(ControllerAuth::class);

        if (null === $auth_controller) {
            return null;
        }

        $extension = $auth_controller->get_extension('two_factor');

        if ($extension instanceof Extension_Auth_TwoFactor) {
            return $extension;
        }

        return null;
    }

    /**
     * Initiate 2FA setup for the current user.
     *
     * Generates a new secret, the otpauth:// URI the SPA renders the QR code from, and recovery codes.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response|\WP_Error The secret, the otpauth URI and the recovery codes, or an error.
     * @since  3.0.0
     */
    public function setup(\WP_REST_Request $request): \WP_REST_Response|\WP_Error
    {
        $extension = $this->get_2fa_extension();

        if (null === $extension) {
            return new \WP_REST_Response(
                ['message' => __('Two-factor authentication module is not available.', 'forge12-security')],
                503
            );
        }

        if (!$this->is_module_on()) {
            return $this->module_off_error();
        }

        $user_id = get_current_user_id();

        // Starting enrolment issues a new secret and clears the enabled flag,
        // so on an account that already has a working second factor it is a
        // switch-off — and the admin screen offered exactly that button to
        // such an account, because it read the wrong field and believed 2FA
        // was off. One click and the site was back to a password alone, with
        // the table beside it still saying "Enabled".
        //
        // Re-enrolment stays possible; it just has to be asked for.
        if (!$request->get_param('force') && $this->is_enabled_for($user_id)) {
            return new \WP_Error(
                'f12_2fa_already_enabled',
                __('Two-factor authentication is already active for this account. Setting it up again replaces the current secret and switches protection off until the new one is confirmed.', 'forge12-security'),
                ['status' => 409]
            );
        }

        if ($this->is_enabled_for($user_id) && !$this->confirm_change($request, $extension)) {
            return $this->confirmation_error();
        }
        try {
            $result = $extension->setup_2fa($user_id);
            if ($extension->is_enforced_for(wp_get_current_user()) && $request->get_param('force')) {
                update_user_meta($user_id, Extension_Auth_TwoFactor::META_ENFORCEMENT_STARTED, time() - $extension->get_grace_period_days() * DAY_IN_SECONDS);
            }
        } catch (\RuntimeException $e) {
            return new \WP_REST_Response(
                ['message' => $e->getMessage()],
                500
            );
        }

        // The SPA needs all three: it renders the QR code locally from the
        // otpauth:// URI (nothing leaves the browser) and shows the secret as
        // the manual entry key for people whose app cannot scan.
        return new \WP_REST_Response([
            'secret'         => $result['secret'],
            'otpauth_uri'    => $result['otpauth_uri'],
            'recovery_codes' => $result['recovery_codes'],
        ], 200);
    }

    /**
     * Verify a TOTP code and enable 2FA for the current user.
     *
     * @param \WP_REST_Request $request The REST request containing the 'code' parameter.
     * @return \WP_REST_Response|\WP_Error Success or failure message.
     * @since  3.0.0
     */
    public function verify(\WP_REST_Request $request): \WP_REST_Response|\WP_Error
    {
        $extension = $this->get_2fa_extension();

        if (null === $extension) {
            return new \WP_REST_Response(
                ['message' => __('Two-factor authentication module is not available.', 'forge12-security')],
                503
            );
        }

        if (!$this->is_module_on()) {
            return $this->module_off_error();
        }

        $code = sanitize_text_field((string) $request->get_param('code'));

        if ('' === $code) {
            return new \WP_REST_Response(
                ['message' => __('Verification code is required.', 'forge12-security')],
                400
            );
        }

        $success = $extension->verify_and_enable(get_current_user_id(), $code);

        if (!$success) {
            return new \WP_REST_Response(
                ['message' => __('Invalid verification code. Please try again.', 'forge12-security')],
                400
            );
        }

        return new \WP_REST_Response([
            'message' => __('Two-factor authentication has been enabled.', 'forge12-security'),
        ], 200);
    }

    /**
     * Disable 2FA for the current user.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Success or failure message.
     * @since  3.0.0
     */
    public function disable(\WP_REST_Request $request): \WP_REST_Response
    {
        $extension = $this->get_2fa_extension();

        if (null === $extension) {
            return new \WP_REST_Response(
                ['message' => __('Two-factor authentication module is not available.', 'forge12-security')],
                503
            );
        }

        if ($extension->is_enforced_for(wp_get_current_user())) {
            return new \WP_REST_Response(['message' => __('Your role requires two-factor authentication.', 'forge12-security')], 403);
        }
        if (!$this->confirm_change($request, $extension)) {
            return $this->confirmation_error();
        }
        $success = $extension->disable_2fa(get_current_user_id());

        if (!$success) {
            return new \WP_REST_Response(
                ['message' => __('Failed to disable two-factor authentication.', 'forge12-security')],
                500
            );
        }

        return new \WP_REST_Response([
            'message' => __('Two-factor authentication has been disabled.', 'forge12-security'),
        ], 200);
    }

    /**
     * Retrieve the 2FA status for the current user.
     *
     * @param \WP_REST_Request $request The REST request object.
     * `is_enabled` says whether the account has a confirmed second factor on
     * record. `module_enabled` says whether the login asks for one at all, and
     * `protected` is the two together — the only one that means the password
     * alone no longer gets in. An account that enrolled before the module was
     * switched off keeps its record and is protected again once it is back on.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The 2FA status: is_enabled, module_enabled, protected and last_used.
     * @since  3.0.0
     */
    public function status(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_TwoFactorUser($app);
        $entry = $model->get_by_user_id(get_current_user_id());
        $module_on = $this->is_module_on();

        $is_enabled = null !== $entry && (bool) (int) $entry->get_property_value('is_enabled');

        return new \WP_REST_Response([
            'is_enabled'     => $is_enabled,
            'module_enabled' => $module_on,
            'protected'      => $is_enabled && $module_on,
            'last_used'      => null !== $entry ? $entry->get_property_value('last_used', null) : null,
        ], 200);
    }

    /**
     * Regenerate recovery codes for the current user.
     *
     * Generates 10 new plain-text recovery codes, hashes them, and stores the
     * hashed versions in the database. The plain-text codes are returned once.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The new recovery codes or an error.
     * @since  3.0.0
     */
    public function regenerate_recovery_codes(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_TwoFactorUser($app);
        $user_id = get_current_user_id();
        $entry = $model->get_by_user_id($user_id);

        if (null === $entry || !(int) $entry->get_property_value('is_enabled')) {
            return new \WP_REST_Response(
                ['message' => __('Two-factor authentication is not enabled for this account.', 'forge12-security')],
                400
            );
        }

        $extension = $this->get_2fa_extension();
        if (!$extension || !$this->confirm_change($request, $extension)) {
            return $this->confirmation_error();
        }
        $plain_codes = [];
        $hashed_codes = [];

        for ($i = 0; $i < 10; $i++) {
            $code = strtolower(wp_generate_password(8, false, false));
            $plain_codes[] = $code;
            $hashed_codes[] = wp_hash_password($code);
        }

        $entry->set_property_value('recovery_codes', wp_json_encode($hashed_codes));
        $entry->save();

        return new \WP_REST_Response([
            'message'        => __('Recovery codes have been regenerated.', 'forge12-security'),
            'recovery_codes' => $plain_codes,
        ], 200);
    }

    /**
     * Roles that must carry a second factor, and the roles this site has.
     *
     * The list of roles is read from the site rather than written down here, so
     * a shop manager, a membership role or anything else a plugin registers can
     * be covered too.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The enforced role slugs, the roles available, and the grace period.
     * @since  3.6.3
     */
    public function get_enforcement(\WP_REST_Request $request): \WP_REST_Response
    {
        $roles = get_option(Extension_Auth_TwoFactor::OPTION_ENFORCED_ROLES, []);
        $roles = is_array($roles) ? array_values(array_filter(array_map('strval', $roles))) : [];

        $available = [];

        foreach (wp_roles()->get_names() as $slug => $label) {
            $available[$slug] = translate_user_role($label);
        }

        $settings = Forge12_Security::getInstance()->get_settings();

        return new \WP_REST_Response([
            'roles'             => $roles,
            'available'         => $available,
            'grace_period_days' => max(0, (int) ($settings['auth_2fa_grace_period_days'] ?? 0)),
        ], 200);
    }

    /**
     * Set which roles must carry a second factor.
     *
     * A slug that is no longer a role on this site is kept rather than dropped:
     * a role can come back with the plugin that registered it, and silently
     * forgetting a requirement is the wrong direction for a security setting to
     * fail in.
     *
     * @param \WP_REST_Request $request The REST request carrying an array of role slugs.
     * @return \WP_REST_Response|\WP_Error The stored roles, or an error when the payload is not a list.
     * @since  3.6.3
     */
    public function set_enforcement(\WP_REST_Request $request)
    {
        $roles = $request->get_param('roles');

        if (!is_array($roles)) {
            return new \WP_Error(
                'f12_security_invalid_roles',
                __('Roles must be a list of role names.', 'forge12-security'),
                ['status' => 400]
            );
        }

        $sanitized = [];

        foreach ($roles as $role) {
            $slug = sanitize_key((string) $role);

            if ('' !== $slug && !in_array($slug, $sanitized, true)) {
                $sanitized[] = $slug;
            }
        }

        update_option(Extension_Auth_TwoFactor::OPTION_ENFORCED_ROLES, $sanitized);

        // The grace period travels with the roles rather than through the
        // settings endpoint: they are one decision, and setting a requirement
        // without saying how long people have to meet it is how an enrolment
        // screen arrives unannounced on a Monday morning.
        if (null !== $request->get_param('grace_period_days')) {
            $days = max(0, min(90, (int) $request->get_param('grace_period_days')));

            Forge12_Security::getInstance()->update_settings(['auth_2fa_grace_period_days' => $days]);
        }

        do_action(
            'forge12_security/log',
            '2fa_enforcement_changed',
            $sanitized
                ? sprintf(
                    /* translators: %s: comma-separated list of role names */
                    __('Two-factor authentication is now required for: %s', 'forge12-security'),
                    implode(', ', $sanitized)
                )
                : __('Two-factor authentication is no longer required for any role', 'forge12-security'),
            'info'
        );

        return new \WP_REST_Response(['roles' => $sanitized], 200);
    }

    /**
     * List all WordPress users with their 2FA status.
     *
     * Returns paginated user data including whether 2FA is enabled and last used.
     *
     * @param \WP_REST_Request $request The REST request with optional pagination params.
     * @return \WP_REST_Response The paginated user list with 2FA status.
     * @since  3.0.0
     */
    public function list_users(\WP_REST_Request $request): \WP_REST_Response
    {
        $page = (int) $request->get_param('page') ?: 1;
        $per_page = (int) $request->get_param('per_page') ?: 20;
        $offset = ($page - 1) * $per_page;

        $user_query = new \WP_User_Query([
            'number'  => $per_page,
            'offset'  => $offset,
            'orderby' => 'ID',
            'order'   => 'ASC',
        ]);

        $users = $user_query->get_results();
        $total = $user_query->get_total();

        $app = Forge12_Security::getInstance();
        $model = new Model_TwoFactorUser($app);

        // An enrolled account is only protected while the login asks for the
        // code. The table used to read "Enabled" either way.
        $module_on = $this->is_module_on();

        $data = [];

        foreach ($users as $user) {
            $entry = $model->get_by_user_id($user->ID);
            $enrolled = $entry ? (bool) (int) $entry->get_property_value('is_enabled') : false;

            $data[] = [
                'id'           => $user->ID,
                'user_login'   => $user->user_login,
                // The user table reads `username` and `email`, which nothing
                // here sent — so every row on the two-factor screen showed a
                // blank name and a blank address next to its switch, on a page
                // whose only job is to say which account is protected.
                'username'     => $user->user_login,
                'email'        => $user->user_email,
                'display_name' => $user->display_name,
                'user_email'   => $user->user_email,
                'roles'        => $user->roles,
                '2fa_enabled'  => $enrolled,
                'protected'    => $enrolled && $module_on,
                'last_used'    => $entry ? $entry->get_property_value('last_used', null) : null,
            ];
        }

        return new \WP_REST_Response([
            'items'          => $data,
            'total'          => $total,
            'page'           => $page,
            'per_page'       => $per_page,
            'pages'          => (int) ceil($total / $per_page),
            'module_enabled' => $module_on,
        ], 200);
    }

    /**
     * Reset (disable) 2FA for a specific user by admin action.
     *
     * @param \WP_REST_Request $request The REST request containing the user ID.
     * @return \WP_REST_Response Success or failure message.
     * @since  3.0.0
     */
    public function reset_user(\WP_REST_Request $request): \WP_REST_Response
    {
        $user_id = (int) $request->get_param('id');

        if ($user_id <= 0) {
            return new \WP_REST_Response(
                ['message' => __('Invalid user ID.', 'forge12-security')],
                400
            );
        }

        $user = get_userdata($user_id);

        if (!$user) {
            return new \WP_REST_Response(
                ['message' => __('User not found.', 'forge12-security')],
                404
            );
        }

        $extension = $this->get_2fa_extension();

        if (null === $extension) {
            return new \WP_REST_Response(
                ['message' => __('Two-factor authentication module is not available.', 'forge12-security')],
                503
            );
        }

        if (!current_user_can('edit_user', $user_id)
            || (is_multisite() && is_super_admin($user_id) && !is_super_admin())) {
            return new \WP_REST_Response(['message' => __('You cannot reset this account.', 'forge12-security')], 403);
        }
        if ($user_id === get_current_user_id()) {
            return $this->disable($request);
        }
        $password = $request->get_param('password');
        $actor = wp_get_current_user();
        if (!\Forge12\Security\Core\Reauthentication::allow_attempt($actor->ID, 'admin_reset')
            || !is_string($password) || !wp_check_password($password, $actor->user_pass, $actor->ID)) {
            return new \WP_REST_Response(['message' => __('Confirm with your current password. Too many failures require a five-minute wait.', 'forge12-security')], 403);
        }
        $success = $extension->disable_2fa($user_id);

        if (!$success) {
            return new \WP_REST_Response(
                ['message' => __('Failed to reset two-factor authentication for this user.', 'forge12-security')],
                500
            );
        }

        return new \WP_REST_Response([
            /* translators: %s: username */
            'message' => sprintf(__('Two-factor authentication has been reset for user: %s', 'forge12-security'), $user->user_login),
        ], 200);
    }

    private function confirm_change(\WP_REST_Request $request, Extension_Auth_TwoFactor $extension): bool
    {
        $code = $request->get_param('current_code');
        return is_string($code) && $extension->confirm_account_change(wp_get_current_user(), $code);
    }

    private function confirmation_error(): \WP_REST_Response
    {
        return new \WP_REST_Response(['message' => __('Confirm with a current authentication or recovery code. Too many failures require a five-minute wait.', 'forge12-security')], 403);
    }
}

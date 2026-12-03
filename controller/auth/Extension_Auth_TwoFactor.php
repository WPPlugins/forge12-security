<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\AtomicTransient;
use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\LogText;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_TwoFactorUser;

/**
 * Two-factor authentication extension for the login flow.
 *
 * Validates TOTP codes during authentication, renders the TOTP input field
 * on the login form, and manages 2FA setup/teardown for user accounts.
 *
 * @since 3.0.0
 */
class Extension_Auth_TwoFactor extends BaseControllerComponent
{
    /** @var string Cipher used only to read legacy secrets during migration. */
    const CIPHER_METHOD = 'aes-256-cbc';

    /** @var string Option holding the roles for which 2FA is mandatory. */
    const OPTION_ENFORCED_ROLES = 'f12_security_2fa_enforced_roles';

    /** @var string User meta recording when enforcement started for that account. */
    const META_ENFORCEMENT_STARTED = 'f12sec_2fa_enforcement_started';

    /** @var string Transient prefix holding a half-finished login. */
    const PENDING_PREFIX = 'f12sec_2fa_pending_';

    /** @var int How long a half-finished login may sit before it expires. */
    const PENDING_TTL = 300;

    /** @var int Wrong codes a single pending login tolerates before it dies. */
    const PENDING_MAX_TRIES = 5;

    /** @var int Priority of check_2fa on `authenticate`; the second step runs what comes after it. */
    const AUTHENTICATE_PRIORITY = 99;

    /** @var int Second-factor attempts one account gets per window, across all addresses. */
    const ACCOUNT_MAX_ATTEMPTS = 10;

    /** @var int Length of that window in seconds. */
    const ACCOUNT_WINDOW = 900;

    /** @var string Transient prefix of the attempt count per account (AtomicTransient). */
    const ACCOUNT_ATTEMPTS_PREFIX = 'f12sec_2fa_tries_';

    /** @var string Admin page slug carrying the enrolment screen for every role. */
    const ENROLMENT_SLUG = 'f12-security-2fa';

    /**
     * Register WordPress hooks for two-factor authentication.
     *
     * @return void
     * @since  3.0.0
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['module_2fa'])) {
            return;
        }

        // Second step of the login, and it has to run before wp_signon(): by
        // then the password field is gone from the form, so WordPress would
        // refuse the request for an empty password before ever reaching the
        // code. login_form_login fires in wp-login.php just ahead of that.
        add_action('login_form_login', [$this, 'complete_second_step'], 5);

        add_filter('authenticate', [$this, 'check_2fa'], self::AUTHENTICATE_PRIORITY, 3);
        add_action('show_user_profile', [$this, 'render_user_profile_section']);
        add_action('edit_user_profile', [$this, 'render_user_profile_section']);

        // Role enforcement. Deliberately hooked after the login has succeeded
        // rather than into `authenticate`: enrolment lives behind wp-admin, so
        // refusing the login would leave an enforced user with no way to ever
        // satisfy the requirement. See enforce_setup() for what enforcement
        // does instead, and what it does not cover.
        add_action('wp_login', [$this, 'start_enforcement_countdown'], 10, 2);
        add_action('admin_init', [$this, 'enforce_setup'], 1);
        add_action('template_redirect', [$this, 'enforce_frontend'], 0);
        add_filter('rest_pre_dispatch', [$this, 'enforce_rest'], 5, 3);
        add_filter('map_meta_cap', [$this, 'restrict_pending_capabilities'], 100, 4);
        add_action('admin_notices', [$this, 'render_grace_period_notice']);
    }

    // ── Role enforcement and grace period ────────────────────────────────────

    /**
     * Roles for which two-factor authentication is mandatory.
     *
     * @return string[] Role slugs. Empty means enforcement is off.
     * @since  3.1.0
     */
    public function get_enforced_roles(): array
    {
        $roles = get_option(self::OPTION_ENFORCED_ROLES, []);

        return is_array($roles) ? array_values(array_filter(array_map('strval', $roles))) : [];
    }

    /**
     * Whether two-factor authentication is mandatory for the given user.
     *
     * @param \WP_User $user The user to check.
     * @return bool
     * @since  3.1.0
     */
    public function is_enforced_for(\WP_User $user): bool
    {
        $enforced = $this->get_enforced_roles();

        if (empty($enforced)) {
            return false;
        }

        return (bool) array_intersect($user->roles, $enforced);
    }

    /**
     * Whether the user has completed 2FA setup.
     *
     * A record that exists but is not yet enabled counts as "not set up" — the
     * user started enrolment and never confirmed a code.
     *
     * @param int $user_id The WordPress user ID.
     * @return bool
     * @since  3.1.0
     */
    public function has_active_2fa(int $user_id): bool
    {
        $model = new Model_TwoFactorUser(Forge12_Security::getInstance());
        $entry = $model->get_by_user_id($user_id);

        return null !== $entry && (bool) (int) $entry->get_property_value('is_enabled');
    }

    /**
     * Configured grace period in days. Zero means enforcement is immediate.
     *
     * @return int
     * @since  3.1.0
     */
    public function get_grace_period_days(): int
    {
        $settings = Forge12_Security::getInstance()->get_settings();

        return max(0, (int) ($settings['auth_2fa_grace_period_days'] ?? 0));
    }

    /**
     * Start the enforcement countdown the first time an affected user logs in.
     *
     * The countdown is per user rather than global so that an account created
     * after enforcement was switched on still gets its full grace period.
     *
     * @param string   $user_login The username.
     * @param \WP_User $user       The authenticated user.
     * @return void
     * @since  3.1.0
     */
    public function start_enforcement_countdown(string $user_login, \WP_User $user): void
    {
        if (!$this->is_enforced_for($user) || $this->has_active_2fa($user->ID)) {
            return;
        }

        if ('' !== (string) get_user_meta($user->ID, self::META_ENFORCEMENT_STARTED, true)) {
            return;
        }

        update_user_meta($user->ID, self::META_ENFORCEMENT_STARTED, time());

        do_action(
            'forge12_security/log',
            '2fa_enforcement_started',
            sprintf(
                /* translators: 1: username, 2: number of grace days */
                _n('2FA enforcement started for user %1$s (grace period of %2$d day)', '2FA enforcement started for user %1$s (grace period of %2$d days)', (int) $this->get_grace_period_days(), 'forge12-security'),
                $user_login,
                $this->get_grace_period_days()
            ),
            'info'
        );
    }

    /**
     * Days left in the grace period, or null when no countdown applies.
     *
     * @param \WP_User $user The user to check.
     * @return int|null Remaining whole days, 0 once the period has elapsed.
     * @since  3.1.0
     */
    public function get_grace_days_remaining(\WP_User $user): ?int
    {
        $grace_days = $this->get_grace_period_days();

        if ($grace_days <= 0 || !$this->is_enforced_for($user) || $this->has_active_2fa($user->ID)) {
            return null;
        }

        $started = (int) get_user_meta($user->ID, self::META_ENFORCEMENT_STARTED, true);

        if ($started <= 0) {
            return $grace_days;
        }

        $elapsed = (time() - $started) / DAY_IN_SECONDS;

        return max(0, (int) ceil($grace_days - $elapsed));
    }

    /**
     * Whether the user must complete 2FA setup before doing anything else.
     *
     * @param \WP_User $user The user to check.
     * @return bool
     * @since  3.1.0
     */
    public function must_complete_setup(\WP_User $user): bool
    {
        if (!$this->is_enforced_for($user) || $this->has_active_2fa($user->ID)) {
            return false;
        }

        $remaining = $this->get_grace_days_remaining($user);

        // null means no grace period is configured at all — enforce right away.
        return null === $remaining || $remaining <= 0;
    }

    /**
     * Send an enforced user who has not set up 2FA to the setup screen.
     *
     * Only enrollment is available until the requirement is met.
     * REST and frontend requests have matching guards.
     *
     * @return void
     * @since  3.1.0
     */
    public function enforce_setup(): void
    {
        $user = wp_get_current_user();
        if (!$user->ID || !$this->must_complete_setup($user)) {
            return;
        }
        if (wp_doing_ajax()) {
            wp_die(esc_html__('Complete two-factor authentication setup first.', 'forge12-security'), '', ['response' => 403]);
        }
        global $pagenow;
        $page = isset($_GET['page']) && is_string($_GET['page']) ? sanitize_key(wp_unslash($_GET['page'])) : '';
        if (in_array($pagenow, ['users.php', 'profile.php'], true) && self::ENROLMENT_SLUG === $page) {
            return;
        }
        wp_safe_redirect($this->enrolment_url());
        exit;
    }

    /** Capability checks also protect actions running before template_redirect. */
    public function restrict_pending_capabilities(array $caps, string $cap, int $user_id, array $args): array
    {
        if ('read' === $cap || !$user_id) {
            return $caps;
        }
        $user = get_userdata($user_id);
        return $user && $this->must_complete_setup($user) ? ['do_not_allow'] : $caps;
    }

    /** Only enrollment operations are available to an account still required to enroll. */
    public function enforce_rest($result, \WP_REST_Server $server, \WP_REST_Request $request)
    {
        $user = wp_get_current_user();
        if (is_wp_error($result) || !$user->ID || !$this->must_complete_setup($user)) {
            return $result;
        }
        $allowed = [
            '/forge12-security/v1/2fa/status' => 'GET',
            '/forge12-security/v1/2fa/setup' => 'POST',
            '/forge12-security/v1/2fa/verify' => 'POST',
        ];
        $route = rtrim($request->get_route(), '/');
        if (($allowed[$route] ?? '') === $request->get_method()) {
            return $result;
        }
        return new \WP_Error('f12_2fa_setup_required', __('Complete two-factor authentication setup first.', 'forge12-security'), ['status' => 403]);
    }

    public function enforce_frontend(): void
    {
        $user = wp_get_current_user();
        if ($user->ID && $this->must_complete_setup($user)) {
            wp_safe_redirect($this->enrolment_url());
            exit;
        }
    }

    /**
     * Where this user enrols.
     *
     * The screen sits under Users for anybody who administers them and under
     * Profile — the same menu, renamed by WordPress — for everybody else, so
     * the address depends on who is asking.
     *
     * @return string
     * @since  3.6.2
     */
    public function enrolment_url(): string
    {
        $parent = current_user_can('list_users') ? 'users.php' : 'profile.php';

        return admin_url($parent . '?page=' . self::ENROLMENT_SLUG);
    }

    /**
     * Warn an affected user about the remaining grace period.
     *
     * @return void
     * @since  3.1.0
     */
    public function render_grace_period_notice(): void
    {
        $user = wp_get_current_user();

        if (!$user || !$user->ID || $this->has_active_2fa($user->ID) || !$this->is_enforced_for($user)) {
            return;
        }

        $remaining = $this->get_grace_days_remaining($user);
        $setup_url = $this->enrolment_url();

        if (null === $remaining || $remaining <= 0) {
            $message = __('Two-factor authentication is required for your account. Set it up to regain access to the rest of the admin area.', 'forge12-security');
            $class   = 'notice notice-error';
        } else {
            $message = sprintf(
                /* translators: %d: number of days remaining */
                _n(
                    'Two-factor authentication is required for your account. You have %d day left to set it up.',
                    'Two-factor authentication is required for your account. You have %d days left to set it up.',
                    $remaining,
                    'forge12-security'
                ),
                $remaining
            );
            $class = 'notice notice-warning';
        }

        printf(
            '<div class="%1$s"><p>%2$s <a href="%3$s">%4$s</a></p></div>',
            esc_attr($class),
            esc_html($message),
            esc_url($setup_url),
            esc_html__('Set up now', 'forge12-security')
        );
    }

    /**
     * Validate the TOTP code during the WordPress authentication flow.
     *
     * Runs at priority 99 so that username/password validation has already occurred.
     * If the user has 2FA enabled, a valid TOTP or recovery code is required.
     *
     * @param \WP_User|\WP_Error|null $user     The authenticated user, error, or null.
     * @param string                  $username The submitted username.
     * @param string                  $password The submitted password.
     * @return \WP_User|\WP_Error The original user on success or a WP_Error on failure.
     * @since  3.0.0
     */
    public function check_2fa($user, string $username, string $password)
    {
        // Let other authentication errors pass through.
        if (is_wp_error($user) || !($user instanceof \WP_User)) {
            return $user;
        }

        $app = Forge12_Security::getInstance();
        $model = new Model_TwoFactorUser($app);
        $entry = $model->get_by_user_id($user->ID);

        // No 2FA record or not enabled — pass through.
        if (null === $entry || !(int) $entry->get_property_value('is_enabled')) {
            $this->start_enforcement_countdown($user->user_login, $user);
            if ($this->must_complete_setup($user) && !$this->is_interactive_login()) {
                return new \WP_Error('f12_2fa_setup_required', __('Complete two-factor authentication setup in your browser first.', 'forge12-security'));
            }
            return $user;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $code = isset($_POST['f12_totp_code']) ? sanitize_text_field(wp_unslash($_POST['f12_totp_code'])) : '';

        // Nothing submitted. The password is proven at this point, so rather
        // than sending the visitor back to a form that asks for it again, park
        // the login and ask for the second factor alone.
        if ('' === $code) {
            if ($this->is_interactive_login()) {
                $ticket = $this->park_login($user, $username, $password);

                if (is_wp_error($ticket)) {
                    // Refused by a later filter: wp_signon() takes it from here
                    // exactly as it would without 2FA.
                    return $ticket;
                }

                $this->render_second_step($ticket, '');
                // render_second_step() ends the request.
            }

            // Not the login screen — XML-RPC, an application client, a test.
            // Those get an answer, not a form.
            return new \WP_Error(
                'f12_2fa_required',
                __('Please enter your authentication code.', 'forge12-security')
            );
        }

        $verdict = $this->verify_second_factor($user, $code);

        if (is_wp_error($verdict)) {
            return $verdict;
        }

        return $user;
    }

    /**
     * Check one submitted second factor against the account.
     *
     * Shared by both ways in: the one-shot form post that carries credentials
     * and code together (what an API client and the test suite send), and the
     * second step of the interactive login.
     *
     * @param \WP_User $user The account whose password is already proven.
     * @param string   $code The submitted TOTP or recovery code.
     * @return bool|\WP_Error True when the factor holds, WP_Error otherwise.
     * @since  3.6.2
     */
    private function verify_second_factor(\WP_User $user, string $code)
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_TwoFactorUser($app);
        $entry = $model->get_by_user_id($user->ID);

        if (null === $entry) {
            return new \WP_Error(
                'f12_2fa_invalid',
                __('Invalid authentication code.', 'forge12-security')
            );
        }

        // Counted for the account before anything is checked, and in one
        // statement, so parallel requests cannot each find the count below the
        // limit. Without this the only limits were per address and per pending
        // login, and an attacker holding the password spreads the guesses over
        // as many of both as it takes (F12S-38).
        $attempt = $this->claim_account_attempt($user->ID);

        if ($attempt > self::ACCOUNT_MAX_ATTEMPTS) {
            if (self::ACCOUNT_MAX_ATTEMPTS + 1 === $attempt) {
                do_action(
                    'forge12_security/log',
                    '2fa_bruteforce',
                    /* translators: %s: username */
                    sprintf(__('Too many wrong authentication codes, second factor locked for user: %s', 'forge12-security'), $user->user_login),
                    'high',
                    [LogText::KEY => LogText::of('Too many wrong authentication codes, second factor locked for user: %s', [$user->user_login])]
                );
            }

            return new \WP_Error(
                'f12_2fa_locked',
                __('Too many wrong codes for this account. Please try again later.', 'forge12-security')
            );
        }

        $code = trim($code);
        $secret = $this->decrypt_secret($entry->get_property_value('secret_encrypted'));
        $totp_valid = false;

        // Which slice the code belongs to, filled in by the library. Needed
        // because a code is accepted across three of them, and spending one
        // has to rule out spending it again.
        $timeslice = 0;

        if ('' !== $secret && class_exists('\RobThree\Auth\TwoFactorAuth')) {
            $tfa = new \RobThree\Auth\TwoFactorAuth();
            $totp_valid = $tfa->verifyCode($secret, $code, 1, null, $timeslice);
        }

        if ($totp_valid && !$model->consume_timeslice($user->ID, $timeslice)) {
            // The code was right and has already been used. Somebody is holding
            // a code they were not given — worth its own line in the log,
            // because it is not a typo like every other failed second factor.
            do_action(
                'forge12_security/log',
                '2fa_replay',
                /* translators: %s: username */
                sprintf(__('Authentication code reused for user: %s', 'forge12-security'), $user->user_login),
                'high',
                [LogText::KEY => LogText::of('Authentication code reused for user: %s', [$user->user_login])]
            );

            // Same answer as a wrong code, deliberately. Telling the sender
            // that this one *was* valid confirms they captured a real code.
            return new \WP_Error(
                'f12_2fa_invalid',
                __('Invalid authentication code.', 'forge12-security')
            );
        }

        // If TOTP failed, try recovery codes.
        //
        // Only when the submission could be one. Recovery codes are stored as
        // password hashes, so this branch costs ten bcrypt rounds — measured at
        // roughly 340 ms against 130 ms for the whole rest of a failed login.
        // A six-digit string is a TOTP attempt and never a recovery code, so
        // spending that on it hands an attacker a tenfold amplifier on the one
        // endpoint that is guaranteed to be reachable.
        if (!$totp_valid) {
            $recovery_valid = false;

            if ($this->looks_like_recovery_code($code)) {
                // As typed first, then folded to lower case. Enrolment issues
                // them lower case and the check is a password hash, so typing
                // one in capitals — which is how people transcribe something
                // they wrote down — was refused. Trying the submission
                // unchanged first keeps codes that were stored in another case
                // working, and costs nothing when the two are the same.
                $candidates = [$code];

                if (strtolower($code) !== $code) {
                    $candidates[] = strtolower($code);
                }

                foreach ($candidates as $candidate) {
                    if ($model->verify_recovery_code($user->ID, $candidate)) {
                        $recovery_valid = true;
                        break;
                    }
                }
            }

            if (!$recovery_valid) {
                do_action(
                    'forge12_security/log',
                    '2fa_failed',
                    /* translators: %s: username */
                    sprintf(__('Invalid 2FA code for user: %s', 'forge12-security'), $user->user_login),
                    'warning'
                );

                return new \WP_Error(
                    'f12_2fa_invalid',
                    __('Invalid authentication code.', 'forge12-security')
                );
            }
        }

        $this->migrate_secret($user->ID, (string) $entry->get_property_value('secret_encrypted'), $secret);
        $this->reset_account_attempts($user->ID);

        // last_used is written by whichever branch got here: consume_timeslice()
        // for a TOTP, verify_recovery_code() for a recovery code. Stamping it a
        // third time here would only overwrite what they just wrote.

        do_action(
            'forge12_security/log',
            '2fa_success',
            /* translators: %s: username */
            sprintf(__('Successful 2FA verification for user: %s', 'forge12-security'), $user->user_login),
            'info'
        );

        return true;
    }

    /**
     * Count one second-factor attempt for an account and return the count.
     *
     * One statement for increment and window change (AtomicTransient), so
     * parallel requests cannot each find the count below the limit. A window
     * that has ended starts again at one. A database that refuses that
     * statement (the SQLite drop-in, for one) is counted the slow way rather
     * than read as "over the limit": that read locked every account with a
     * second factor out for good.
     *
     * Where set_transient() fails as well, every attempt counts as the first
     * and the account limit does not hold. The limits per address
     * (Extension_Auth_LoginProtection) and per pending login count through
     * the same transient store, so they do not hold then either.
     *
     * @param int $user_id The account.
     * @return int Attempts in the current window, including this one.
     * @since  3.11.5
     */
    private function claim_account_attempt(int $user_id): int
    {
        return AtomicTransient::increment(self::ACCOUNT_ATTEMPTS_PREFIX . $user_id, self::ACCOUNT_WINDOW);
    }

    /**
     * Forget the attempts of an account after a second factor that held.
     *
     * @param int $user_id The account.
     * @return void
     * @since  3.11.5
     */
    private function reset_account_attempts(int $user_id): void
    {
        delete_transient(self::ACCOUNT_ATTEMPTS_PREFIX . $user_id);
    }

    /**
     * Whether a submitted string can be a recovery code at all.
     *
     * Recovery codes are eight alphanumerics; a TOTP is six digits. Telling
     * them apart before hashing is what keeps a wrong TOTP cheap.
     *
     * @param string $code The submitted code.
     * @return bool
     * @since  3.6.2
     */
    private function looks_like_recovery_code(string $code): bool
    {
        return '' !== $code && !preg_match('/^\d{6}$/', $code);
    }

    // ── The second step of an interactive login ──────────────────────────────

    /**
     * Park a login whose password is proven and hand back its ticket.
     *
     * The ticket is worth exactly what the password is worth and no more: it
     * says "this account got past step one", it dies after five minutes or five
     * wrong codes, and it is spent the moment it works.
     *
     * @param int      $user_id The account that passed step one.
     * @param string[] $checked Later authenticate callbacks that already passed in step one.
     * @return string The token to put in the form.
     * @since  3.6.2
     */
    private function open_pending_login(int $user_id, array $checked = []): string
    {
        $token = wp_generate_password(40, false, false);

        set_transient(
            self::PENDING_PREFIX . hash('sha256', $token),
            ['user_id' => $user_id, 'tries' => 0, 'checked' => array_values($checked)],
            self::PENDING_TTL
        );

        return $token;
    }

    /**
     * Step one of an interactive login: ask the rest of the chain, then park it.
     *
     * check_2fa() stops the authenticate chain at its own priority to draw the
     * code form, so the callbacks above it are asked here, while the request
     * still is the password form they were written for — with its fields, the
     * login name and the password. A captcha or a limiter reading its own field
     * gets that field; an account ban gets the account. Which callbacks passed
     * is kept with the ticket, so the second step does not ask them again with
     * a form that lacks their fields (F12S-55).
     *
     * @param \WP_User $user     The account whose password is proven.
     * @param string   $username The submitted login name.
     * @param string   $password The submitted password.
     * @return string|\WP_Error The ticket, or the refusal of a later callback.
     * @since  3.11.5
     */
    private function park_login(\WP_User $user, string $username, string $password)
    {
        [$result, $checked] = $this->run_remaining_authenticate_filters($user, $username, $password, []);

        if (is_wp_error($result)) {
            return $result;
        }

        return $this->open_pending_login($user->ID, $checked);
    }

    /**
     * Finish a login that is waiting for its second factor.
     *
     * Runs on `login_form_login`, before wp-login.php calls wp_signon(). Only a
     * request carrying a pending token belongs here; everything else falls
     * straight through to the normal login.
     *
     * @return void
     * @since  3.6.2
     */
    public function complete_second_step(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the token below is the credential; it is single-use, server-side and expires in five minutes.
        $token = isset($_POST['f12_2fa_token']) ? sanitize_text_field(wp_unslash($_POST['f12_2fa_token'])) : '';

        if ('' === $token) {
            return;
        }

        $key = self::PENDING_PREFIX . hash('sha256', $token);
        $pending = get_transient($key);

        if (!is_array($pending) || empty($pending['user_id'])) {
            $this->render_expired_step(__('Your sign-in has expired. Please start again.', 'forge12-security'));
        }

        $user = get_userdata((int) $pending['user_id']);

        if (!$user) {
            delete_transient($key);
            $this->render_expired_step(__('Your sign-in has expired. Please start again.', 'forge12-security'));
        }

        // An address already serving a lockout does not get to keep guessing
        // the second factor either. Asked of the extension that owns the
        // answer rather than re-deriving it here.
        if ($this->is_address_locked_out()) {
            delete_transient($key);
            $this->render_expired_step(__('Too many failed attempts. Please try again later.', 'forge12-security'));
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- see above.
        $code = isset($_POST['f12_totp_code']) ? sanitize_text_field(wp_unslash($_POST['f12_totp_code'])) : '';

        if ('' === $code) {
            // The step itself, not a failed credential: no counter moves.
            $this->render_second_step($token, __('Please enter your authentication code.', 'forge12-security'));
        }

        $verdict = $this->verify_second_factor($user, $code);

        if (is_wp_error($verdict)) {
            // A wrong code is a failed login and has to count as one, or the
            // second factor is the one credential nobody is rate limited on.
            do_action('wp_login_failed', $user->user_login, $verdict);

            // The account is locked: this half-finished login cannot succeed
            // any more, so it ends here rather than asking again.
            if ('f12_2fa_locked' === $verdict->get_error_code()) {
                delete_transient($key);
                $this->render_expired_step($verdict->get_error_message());
            }

            $pending['tries'] = (int) $pending['tries'] + 1;

            if ($pending['tries'] >= self::PENDING_MAX_TRIES) {
                delete_transient($key);
                $this->render_expired_step(__('Too many wrong codes. Please sign in again.', 'forge12-security'));
            }

            set_transient($key, $pending, self::PENDING_TTL);
            $this->render_second_step($token, $verdict->get_error_message());
        }

        delete_transient($key);

        // What wp_signon() would still have asked. Step one stopped inside the
        // authenticate chain to draw the code form, so everything hung on it
        // after this extension — account bans, account locks of other plugins
        // — never ran for an interactive 2FA login (F12S-55). Those were asked
        // in step one with the password form (park_login()); only a callback
        // that has not passed there is asked now. Asking a captcha again here
        // would lock out every 2FA account: this form carries none of its
        // fields. Answered the way wp_signon() answers a refusal.
        $checked = isset($pending['checked']) && is_array($pending['checked']) ? $pending['checked'] : [];
        [$authenticated] = $this->run_remaining_authenticate_filters($user, $user->user_login, '', $checked);

        if (is_wp_error($authenticated)) {
            do_action('wp_login_failed', $user->user_login, $authenticated);
            $this->render_expired_step($authenticated->get_error_message());
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- carried through from the form the plugin drew itself; both values are validated below.
        $remember = !empty($_POST['rememberme']);
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the second step is bound to a single-use token, checked above.
        $redirect_to = isset($_POST['redirect_to']) && is_string($_POST['redirect_to']) ? self::safe_redirect_target(wp_sanitize_redirect(wp_unslash($_POST['redirect_to']))) : '';

        // Same rule wp-login.php applies before handing the cookie out: a user
        // who has asked for an encrypted admin gets a secure cookie even when
        // they happened to sign in over http, or the redirect to https drops
        // the cookie and they land back on the login form.
        $secure_cookie = is_ssl();

        if (!$secure_cookie && get_user_option('use_ssl', $user->ID)) {
            $secure_cookie = true;
            force_ssl_admin(true);
        }

        wp_set_auth_cookie($user->ID, $remember, $secure_cookie);
        wp_set_current_user($user->ID);

        /** This action is documented in wp-includes/user.php */
        do_action('wp_login', $user->user_login, $user);

        // The "your session expired" box that appears over the editor. It is
        // an iframe, so sending it to the dashboard would replace the page
        // behind it; WordPress answers it with a small success page whose
        // script closes the box, and so do we.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- presence check only, mirroring wp-login.php.
        if (isset($_REQUEST['interim-login'])) {
            $this->render_interim_success();
        }

        if ('' === $redirect_to) {
            $redirect_to = admin_url();
        }

        /** This filter is documented in wp-login.php */
        $redirect_to = apply_filters('login_redirect', $redirect_to, $redirect_to, $user);

        wp_safe_redirect($redirect_to);
        exit;
    }

    /**
     * Run the authenticate callbacks that come after this extension's own.
     *
     * Only those above AUTHENTICATE_PRIORITY. The ones up to it ran in step
     * one and passed — the password, the behaviour check, the honeypot — and
     * would refuse the second-step form, which carries none of their fields.
     * Each gets the user as the chain so far, the login name and the password
     * the caller has: the real one in step one, an empty one in step two.
     * Callbacks named in $skip already passed in step one and are left out.
     *
     * @param \WP_User $user     The account in question.
     * @param string   $username The login name to hand on.
     * @param string   $password The password to hand on ('' in step two).
     * @param string[] $skip     Identifiers of callbacks not to ask again.
     * @return array{0: \WP_User|\WP_Error, 1: string[]} The same account or the
     *         refusal of a callback, and the identifiers of the callbacks asked.
     * @since  3.11.5
     */
    private function run_remaining_authenticate_filters(\WP_User $user, string $username, string $password, array $skip): array
    {
        global $wp_filter;

        $hook = $wp_filter['authenticate'] ?? null;

        if (!$hook instanceof \WP_Hook) {
            return [$user, []];
        }

        $callbacks = $hook->callbacks;
        ksort($callbacks, SORT_NUMERIC);

        $result = $user;
        $args = [$username, $password];
        $asked = [];

        foreach ($callbacks as $priority => $group) {
            if ((int) $priority <= self::AUTHENTICATE_PRIORITY) {
                continue;
            }

            foreach ($group as $callback) {
                $id = self::callback_id((int) $priority, $callback['function']);

                if (in_array($id, $skip, true)) {
                    continue;
                }

                $asked[] = $id;
                $accepted = max(1, (int) ($callback['accepted_args'] ?? 1));
                $result = call_user_func_array($callback['function'], array_slice(array_merge([$result], $args), 0, $accepted));
            }
        }

        if (is_wp_error($result)) {
            return [$result, $asked];
        }

        // Anything but the same account is a refusal: no callback gets to
        // swap the user the second factor was proven for.
        if (!$result instanceof \WP_User || (int) $result->ID !== (int) $user->ID) {
            return [
                new \WP_Error(
                    'f12_2fa_refused',
                    __('<strong>Error:</strong> This sign-in was refused.', 'forge12-security')
                ),
                $asked,
            ];
        }

        return [$result, $asked];
    }

    /**
     * Name an authenticate callback the same way in both login requests.
     *
     * WordPress' own key for a callback (_wp_filter_build_unique_id) is built
     * from spl_object_hash() and need not survive into the next request, so
     * the ticket stores this instead: priority, then function name, class and
     * method, or file and line of a closure. Hashed, to keep the transient
     * small and free of paths.
     *
     * @param int   $priority The priority the callback is hooked at.
     * @param mixed $function The callable as WP_Hook holds it.
     * @return string
     * @since  3.11.5
     */
    private static function callback_id(int $priority, $function): string
    {
        $name = '';

        if (is_string($function)) {
            $name = $function;
        } elseif (is_array($function) && 2 === count($function)) {
            $target = reset($function);
            $method = end($function);
            $name = (is_object($target) ? get_class($target) : (string) $target) . '::' . (string) $method;
        } elseif ($function instanceof \Closure) {
            $reflection = new \ReflectionFunction($function);
            $name = 'closure:' . $reflection->getFileName() . ':' . $reflection->getStartLine();
        } elseif (is_object($function)) {
            $name = get_class($function) . '::__invoke';
        }

        return hash('sha256', $priority . '|' . $name);
    }

    /**
     * Close the "session expired" box the way wp-login.php does.
     *
     * Ends the request.
     *
     * @return void
     * @since  3.6.2
     */
    private function render_interim_success(): void
    {
        // login_header() reads this global to mark the page as the one the
        // auth-check script may close.
        $GLOBALS['interim_login'] = 'success';

        login_header('', '<p class="message">' . __('You have logged in successfully.', 'forge12-security') . '</p>');
        echo '</div>';

        /** This action is documented in wp-login.php */
        do_action('login_footer');

        echo '</body></html>';
        exit;
    }

    /**
     * Whether the brute-force extension is currently refusing this address.
     *
     * @return bool
     * @since  3.6.2
     */
    private function is_address_locked_out(): bool
    {
        $auth = Forge12_Security::getInstance()->get_controller(ControllerAuth::class);
        $protection = $auth ? $auth->get_extension('login_protection') : null;

        if (!$protection instanceof Extension_Auth_LoginProtection) {
            return false;
        }

        return $protection->is_locked_out();
    }

    /**
     * Whether this request is a person logging in through wp-login.php.
     *
     * The two-step screen belongs to that and to nothing else. XML-RPC, an
     * application client and the test suite all reach `authenticate` too, and
     * they need an answer they can read, not a page they cannot.
     *
     * @return bool
     * @since  3.6.2
     */
    private function is_interactive_login(): bool
    {
        return did_action('login_init') > 0 && function_exists('login_header');
    }

    /**
     * Ask for the second factor, and nothing else.
     *
     * Replaces the markup that used to sit inside the ordinary login form
     * behind an inline `display:none`, waiting for JavaScript that has not
     * existed in any released version since 3.0.0 — which is what made the
     * second factor unreachable for anybody who could not open the developer
     * tools. Drawing our own page also means the credential fields are simply
     * absent rather than hidden: the password is already proven and held
     * server-side under the token, so there is nothing left for them to
     * collect, and nothing to be revealed by a stylesheet that fails to load.
     *
     * Ends the request.
     *
     * @param string $token The pending-login ticket.
     * @param string $error Message to show above the field, if any.
     * @return void
     * @since  3.6.2
     */
    /**
     * A redirect target from the login form, sanitised and held to this site.
     *
     * Sanitised with wp_sanitize_redirect() and validated with
     * wp_validate_redirect(), the pair wp_safe_redirect() uses — here as soon
     * as the value is read, not only when it is used.
     *
     * @param string $target The value from the request, already passed through wp_sanitize_redirect().
     * @return string A local redirect target, or '' when there is none.
     * @since  3.7.6
     */
    private static function safe_redirect_target(string $target): string
    {
        return '' === $target ? '' : (string) wp_validate_redirect($target, '');
    }

    private function render_second_step(string $token, string $error): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- carried into a hidden field of the second step, which is bound to a single-use token.
        $redirect_to = isset($_REQUEST['redirect_to']) && is_string($_REQUEST['redirect_to']) ? self::safe_redirect_target(wp_sanitize_redirect(wp_unslash($_REQUEST['redirect_to']))) : '';
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checkbox state only.
        $remember = !empty($_POST['rememberme']);

        $errors = new \WP_Error();

        if ('' !== $error) {
            $errors->add('f12_2fa_step', $error);
        }

        login_header(__('Two-factor authentication', 'forge12-security'), '', $errors);
        ?>
        <form name="f12_2fa_form" id="loginform" action="<?php echo esc_url(wp_login_url()); ?>" method="post">
            <p>
                <label for="f12_totp_code"><?php esc_html_e('Authentication code', 'forge12-security'); ?></label>
                <input type="text" name="f12_totp_code" id="f12_totp_code" class="input" value=""
                       size="20" autocomplete="one-time-code" inputmode="numeric" autocapitalize="off"
                       autocorrect="off" spellcheck="false" autofocus="autofocus" />
            </p>
            <p class="description" style="margin-bottom:16px;">
                <?php esc_html_e('Enter the code from your authenticator app, or one of your recovery codes.', 'forge12-security'); ?>
            </p>
            <input type="hidden" name="f12_2fa_token" value="<?php echo esc_attr($token); ?>" />
            <?php if ($remember) : ?>
                <input type="hidden" name="rememberme" value="forever" />
            <?php endif; ?>
            <?php if ('' !== $redirect_to) : ?>
                <input type="hidden" name="redirect_to" value="<?php echo esc_attr($redirect_to); ?>" />
            <?php endif; ?>
            <?php // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- presence check only, carried through so the session-expired box can close itself. ?>
            <?php if (isset($_REQUEST['interim-login'])) : ?>
                <input type="hidden" name="interim-login" value="1" />
            <?php endif; ?>
            <p class="submit">
                <input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large"
                       value="<?php esc_attr_e('Continue', 'forge12-security'); ?>" />
            </p>
        </form>
        <p id="nav">
            <a href="<?php echo esc_url(wp_login_url()); ?>"><?php esc_html_e('← Start over', 'forge12-security'); ?></a>
        </p>
        <?php
        login_footer('f12_totp_code');
        exit;
    }

    /**
     * Say that the half-finished login is gone, and offer the way back.
     *
     * Ends the request.
     *
     * @param string $message What happened.
     * @return void
     * @since  3.6.2
     */
    private function render_expired_step(string $message): void
    {
        $errors = new \WP_Error();
        $errors->add('f12_2fa_expired', $message);

        login_header(__('Two-factor authentication', 'forge12-security'), '', $errors);
        ?>
        <p id="nav">
            <a href="<?php echo esc_url(wp_login_url()); ?>"><?php esc_html_e('← Back to sign in', 'forge12-security'); ?></a>
        </p>
        <?php
        login_footer();
        exit;
    }

    /**
     * Render the 2FA management section on the user profile page.
     *
     * Shows the current 2FA status and provides enable/disable actions.
     *
     * @param \WP_User $user The user whose profile is being displayed.
     * @return void
     * @since  3.0.0
     */
    public function render_user_profile_section(\WP_User $user): void
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_TwoFactorUser($app);
        $entry = $model->get_by_user_id($user->ID);
        $is_enabled = $entry && (int) $entry->get_property_value('is_enabled');
        $admin_2fa_url = $this->enrolment_url();
        ?>
        <h2><?php esc_html_e('Two-Factor Authentication', 'forge12-security'); ?></h2>
        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php esc_html_e('Status', 'forge12-security'); ?></th>
                <td>
                    <?php if ($is_enabled) : ?>
                        <span class="dashicons dashicons-yes-alt" style="color:#46b450;"></span>
                        <?php esc_html_e('Enabled', 'forge12-security'); ?>
                        <br /><br />
                        <a href="<?php echo esc_url($admin_2fa_url); ?>" class="button button-secondary">
                            <?php esc_html_e('Disable 2FA', 'forge12-security'); ?>
                        </a>
                        <a href="<?php echo esc_url($admin_2fa_url . '&action=regenerate-recovery'); ?>" class="button button-link">
                            <?php esc_html_e('Regenerate Recovery Codes', 'forge12-security'); ?>
                        </a>
                    <?php else : ?>
                        <span class="dashicons dashicons-warning" style="color:#dc3232;"></span>
                        <?php esc_html_e('Not enabled', 'forge12-security'); ?>
                        <br /><br />
                        <a href="<?php echo esc_url($admin_2fa_url); ?>" class="button button-primary">
                            <?php esc_html_e('Enable 2FA', 'forge12-security'); ?>
                        </a>
                    <?php endif; ?>
                </td>
            </tr>
        </table>
        <?php
    }

    /**
     * Issuer shown in the authenticator app for a new enrolment.
     *
     * The site's host (from home_url(), so each multisite subsite names itself),
     * falling back to the site title and finally to the plugin name. Only new
     * enrolments use it; the issuer is not part of the TOTP code, so existing
     * app entries keep working.
     *
     * @return string Issuer without colons (the Key URI format reserves them).
     */
    private function get_totp_issuer(): string
    {
        $candidates = [
            (string) wp_parse_url(home_url(), PHP_URL_HOST),
            wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES),
        ];

        foreach ($candidates as $candidate) {
            $candidate = trim(str_replace(':', '', $candidate));
            if ('' !== $candidate) {
                return $candidate;
            }
        }

        return 'Forge12 Security';
    }

    /**
     * Set up two-factor authentication for a user (generates secret, QR data, and recovery codes).
     *
     * The secret is stored encrypted in the database. The record is saved with is_enabled = 0
     * until the user verifies a code via verify_and_enable().
     *
     * @param int $user_id The WordPress user ID.
     * @return array{secret: string, otpauth_uri: string, recovery_codes: string[]} Setup data.
     * @throws \RuntimeException If the Composer autoloader or TwoFactorAuth library is unavailable.
     * @since  3.0.0
     */
    public function setup_2fa(int $user_id): array
    {
        if (!class_exists('\RobThree\Auth\TwoFactorAuth')) {
            throw new \RuntimeException(
                esc_html__('Two-factor authentication library is not available. Please run Composer install.', 'forge12-security')
            );
        }

        $issuer = $this->get_totp_issuer();
        $tfa = new \RobThree\Auth\TwoFactorAuth($issuer);
        $secret = $tfa->createSecret();

        // Encrypt the secret for database storage.
        $encrypted = $this->encrypt_secret($secret);

        // Build the otpauth:// URI for QR code generation. The label carries the
        // issuer as prefix ("<issuer>:<account>"), as the Key URI format expects,
        // so apps that ignore the issuer parameter still show the site.
        $user = get_userdata($user_id);
        $account = $user ? $user->user_email : 'user-' . $user_id;
        $label = $issuer . ':' . $account;
        $otpauth_uri = $tfa->getQRText($label, $secret);

        // Generate 10 plain-text recovery codes and their hashed counterparts.
        $plain_codes = [];
        $hashed_codes = [];

        for ($i = 0; $i < 10; $i++) {
            $code = wp_generate_password(8, false, false);
            $code = strtolower($code);
            $plain_codes[] = $code;
            $hashed_codes[] = wp_hash_password($code);
        }

        // Persist the pending 2FA record (not yet enabled).
        $app = Forge12_Security::getInstance();
        $model = new Model_TwoFactorUser($app);
        $existing = $model->get_by_user_id($user_id);

        if (null !== $existing) {
            $existing->set_property_value('secret_encrypted', $encrypted);
            $existing->set_property_value('is_enabled', 0);
            $existing->set_property_value('recovery_codes', wp_json_encode($hashed_codes));
            $existing->save();

            // The spent slice belonged to the old secret. Kept, it would refuse
            // the first codes of the new one whenever the clock sat behind it.
            $model->reset_timeslice($user_id);
        } else {
            $new_entry = new Model_TwoFactorUser($app, [
                'user_id'          => $user_id,
                'secret_encrypted' => $encrypted,
                'is_enabled'       => 0,
                'recovery_codes'   => wp_json_encode($hashed_codes),
            ]);
            $new_entry->save();
        }

        return [
            'secret'         => $secret,
            'otpauth_uri'    => $otpauth_uri,
            'recovery_codes' => $plain_codes,
        ];
    }

    /**
     * Verify a TOTP code and enable two-factor authentication for the user.
     *
     * Called after setup_2fa() to confirm the user has correctly configured
     * their authenticator app before 2FA is enforced.
     *
     * @param int    $user_id The WordPress user ID.
     * @param string $code    The TOTP code to verify.
     * @return bool True if the code is valid and 2FA was enabled, false otherwise.
     * @since  3.0.0
     */
    public function verify_and_enable(int $user_id, string $code): bool
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_TwoFactorUser($app);
        $entry = $model->get_by_user_id($user_id);

        if (null === $entry) {
            return false;
        }

        $secret = $this->decrypt_secret($entry->get_property_value('secret_encrypted'));

        if (!class_exists('\RobThree\Auth\TwoFactorAuth')) {
            return false;
        }

        $tfa = new \RobThree\Auth\TwoFactorAuth();

        if ('' === $secret || !$tfa->verifyCode($secret, $code, 1)) {
            return false;
        }

        if (!$model->enable($user_id)) {
            return false;
        }
        $this->migrate_secret($user_id, (string) $entry->get_property_value('secret_encrypted'), $secret);

        // The requirement is satisfied — drop the countdown so a later change
        // of heart (disable, then re-enforce) starts a fresh grace period
        // instead of resuming an expired one.
        delete_user_meta($user_id, self::META_ENFORCEMENT_STARTED);

        do_action(
            'forge12_security/log',
            '2fa_enabled',
            /* translators: %d: user ID */
            sprintf(__('Two-factor authentication enabled for user ID: %d', 'forge12-security'), $user_id),
            'info'
        );

        return true;
    }

    /**
     * Disable two-factor authentication for a user.
     *
     * @param int $user_id The WordPress user ID.
     * @return bool True if 2FA was successfully disabled, false otherwise.
     * @since  3.0.0
     */
    public function disable_2fa(int $user_id): bool
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_TwoFactorUser($app);
        $result = $model->disable($user_id);

        if ($result) {
            do_action(
                'forge12_security/log',
                '2fa_disabled',
                /* translators: %d: user ID */
                sprintf(__('Two-factor authentication disabled for user ID: %d', 'forge12-security'), $user_id),
                'info'
            );
        }

        return $result;
    }

    /**
     * Decrypt an encrypted 2FA secret using the site's AUTH_KEY.
     *
     * @param string $encrypted The encrypted secret string.
     * @return string The decrypted plain-text secret.
     * @since  3.0.0
     */
    public function decrypt_secret(string $encrypted): string
    {
        if (str_starts_with($encrypted, 'f12:')) {
            return \Forge12\Security\Core\Crypto::decrypt($encrypted, AUTH_KEY . AUTH_SALT, 'totp') ?? '';
        }
        $iv = substr(md5(AUTH_SALT), 0, 16);

        $decrypted = openssl_decrypt($encrypted, self::CIPHER_METHOD, AUTH_KEY, 0, $iv);

        return $decrypted !== false ? $decrypted : '';
    }

    /**
     * Encrypt a plain-text 2FA secret using the site's AUTH_KEY.
     *
     * @param string $secret The plain-text secret to encrypt.
     * @return string The encrypted secret string.
     * @since  3.0.0
     */
    private function encrypt_secret(string $secret): string
    {
        return \Forge12\Security\Core\Crypto::encrypt($secret, AUTH_KEY . AUTH_SALT, 'totp');
    }

    /** Migrate only after proof; update just the ciphertext, not replay/recovery state. */
    private function migrate_secret(int $user_id, string $old, string $plain): void
    {
        if ('' === $plain || str_starts_with($old, 'f12:')) {
            return;
        }
        global $wpdb;
        $wpdb->update($wpdb->prefix . 'f12sec_two_factor',
            ['secret_encrypted' => $this->encrypt_secret($plain)],
            ['user_id' => $user_id, 'secret_encrypted' => $old], ['%s'], ['%d', '%s']);
    }

    public function confirm_account_change(\WP_User $user, string $code): bool
    {
        if ('' === trim($code) || !\Forge12\Security\Core\Reauthentication::allow_attempt($user->ID, 'totp_change')) {
            return false;
        }
        return !is_wp_error($this->verify_second_factor($user, $code));
    }
}

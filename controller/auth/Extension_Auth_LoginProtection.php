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
use Forge12\Security\Core\Challenge_Flow;
use Forge12\Security\Core\Challenge_Identity;
use Forge12\Security\Core\Challenge_Pass;
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\TrustedIPs;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Core\RequestInput;

/**
 * Brute-force login protection extension.
 *
 * Tracks failed login attempts per IP hash and enforces temporary lockouts
 * after exceeding the maximum number of allowed attempts.
 *
 * @since 1.0.0
 */
class Extension_Auth_LoginProtection extends BaseControllerComponent
{
    /** Default number of failed attempts allowed before a lockout is triggered. */
    public const MAX_ATTEMPTS = 5;

    /** Default lockout duration in seconds (15 minutes). */
    public const LOCKOUT_DURATION = 900;

    /** Default window in seconds over which failed attempts are counted (5 minutes). */
    public const COUNT_WINDOW = 300;

    /** Error code that replaces every login error revealing whether an account exists. */
    public const MASKED_ERROR_CODE = 'f12sec_invalid_credentials';

    private function get_max_attempts(): int
    {
        $settings = Forge12_Security::getInstance()->get_settings();
        return (int) ($settings['brute_force_max_attempts'] ?? self::MAX_ATTEMPTS);
    }

    private function get_lockout_duration(): int
    {
        $settings = Forge12_Security::getInstance()->get_settings();
        return (int) ($settings['brute_force_lockout_duration'] ?? self::LOCKOUT_DURATION);
    }

    private function get_count_window(): int
    {
        $settings = Forge12_Security::getInstance()->get_settings();
        return (int) ($settings['brute_force_count_window'] ?? self::COUNT_WINDOW);
    }

    /**
     * Register WordPress hooks for login protection.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_filter('authenticate', [$this, 'check_login_attempts'], 30, 3);
        add_action('wp_login_failed', [$this, 'record_failed_login'], 10, 2);
        add_action('wp_login', [$this, 'clear_failed_logins'], 10, 2);
        add_action('login_init', [$this, 'challenge_when_locked'], 1);

        $settings = Forge12_Security::getInstance()->get_settings();

        if (!empty($settings['brute_force_hide_user_enumeration'])) {
            add_filter('rest_authentication_errors', [$this, 'block_user_enumeration_rest']);
            add_action('template_redirect', [$this, 'block_author_scans']);
            add_filter('oembed_response_data', [$this, 'remove_author_from_oembed'], 10, 1);
            add_filter('wp_login_errors', [$this, 'mask_credential_errors']);
            add_filter('shake_error_codes', [$this, 'shake_on_masked_error']);
            add_filter('lostpassword_errors', [$this, 'mask_unknown_account_on_reset'], 10, 2);
        }

        if ($settings['brute_force_block_admin_registration'] ?? true) {
            add_filter('registration_errors', [$this, 'block_admin_registration'], 10, 3);
        }

        if (!empty($settings['brute_force_disable_app_passwords'])) {
            add_filter('wp_is_application_passwords_available', '__return_false');
        }
    }

    public function block_user_enumeration_rest($result)
    {
        // Matched as sent. sanitize_text_field() would decode percent escapes,
        // and /wp/v2/%75sers has to be recognised as the users route it is —
        // recognising it is the whole job of this check.
        if (!is_user_logged_in() && preg_match('/\/wp\/v2\/users/i', RequestInput::uri())) {
            return new \WP_Error('rest_forbidden', __('User enumeration is disabled.', 'forge12-security'), ['status' => 403]);
        }
        return $result;
    }

    public function block_author_scans(): void
    {
        // No nonce, and none is possible: this is a visitor typing
        // ?author=1 into the address bar to find out what an account is
        // called. Nothing is read from the value and nothing is changed —
        // an anonymous request carrying the parameter is sent to the front
        // page instead of being answered.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only redirect for anonymous visitors, see above.
        if (isset($_GET['author']) && !is_user_logged_in()) {
            wp_safe_redirect(home_url(), 301);
            exit;
        }
    }

    /**
     * Replace the login errors that say whether an account exists.
     *
     * WordPress answers "Unknown username" for a name nobody registered and
     * "The password you entered for the username X is incorrect" for one that
     * exists. The difference is a free user list, and it is the one enumeration
     * path the setting did not cover — `?author=`, the REST users route and
     * oEmbed were closed, the login form was not.
     *
     * Only the codes that carry that distinction are replaced. A lockout from
     * `check_login_attempts()`, an empty field, or any message another plugin
     * added stays exactly as it was: masking those would hide from the operator
     * what the login form is actually doing.
     *
     * Runs on `wp_login_errors` rather than `login_errors` because that one
     * still carries the WP_Error and its codes; `login_errors` gets the
     * finished HTML, where the two cases can only be told apart by their text.
     *
     * @param \WP_Error|mixed $errors Errors collected while rendering the form.
     * @return \WP_Error|mixed The errors, with any account-revealing code swapped.
     * @since 3.5.3
     */
    public function mask_credential_errors($errors)
    {
        if (!is_wp_error($errors)) {
            return $errors;
        }

        $revealing = array_intersect(
            ['invalid_username', 'invalid_email', 'incorrect_password', 'invalidcombo'],
            $errors->get_error_codes()
        );

        if (empty($revealing)) {
            return $errors;
        }

        foreach ($revealing as $code) {
            $errors->remove($code);
        }

        $errors->add(
            self::MASKED_ERROR_CODE,
            sprintf(
                /* translators: %s: URL of the password reset form. */
                __('<strong>Error:</strong> The username or password you entered is incorrect. <a href="%s">Lost your password?</a>', 'forge12-security'),
                esc_url(wp_lostpassword_url())
            )
        );

        return $errors;
    }

    /**
     * Keep the login form shaking on the replaced error.
     *
     * Core shakes for `invalid_username` and `incorrect_password`; without this
     * the masked message would sit still where the original moved. Both cases
     * shake alike, so nothing is given away either way — this only keeps the
     * form behaving the way the administrator knows it.
     *
     * @param string[] $codes Error codes that shake the login form.
     * @return string[] The codes, plus ours.
     * @since 3.5.3
     */
    public function shake_on_masked_error(array $codes): array
    {
        $codes[] = self::MASKED_ERROR_CODE;
        return $codes;
    }

    /**
     * Answer the password reset form the same way whether the account exists.
     *
     * The reset form is the second free user list on wp-login.php: core answers
     * "There is no account with that username or email address" for a name
     * nobody registered, and a "check your email" page for one that exists.
     * Masking the login form and leaving this open would just move the question
     * one link along.
     *
     * It cannot be done by editing the message, for two reasons. `invalidcombo`
     * is added *after* this filter runs, so there is nothing to remove yet; and
     * a changed message would still be a different answer. So the request is
     * answered here with exactly what core sends when the account does exist —
     * the redirect to `?checkemail=confirm` — and stops.
     *
     * What is left: an account that exists costs core a mail delivery, so the
     * two answers still differ in timing. Closing that would mean queueing the
     * mail, which is a larger change than this leak is worth.
     *
     * @param \WP_Error|mixed $errors    Errors collected so far by retrieve_password().
     * @param \WP_User|false  $user_data The user, or false when no account matched.
     * @return \WP_Error|mixed The errors, unchanged — or the request never returns.
     * @since 3.5.3
     */
    public function mask_unknown_account_on_reset($errors, $user_data)
    {
        if (!is_wp_error($errors) || false !== $user_data) {
            return $errors;
        }

        // For an address containing "@" core has already added `invalid_email`
        // by this point; that one is ours to swallow. Anything else — an empty
        // field, another plugin's refusal — is a real answer to a real problem
        // and has to reach the person typing.
        if (!empty(array_diff($errors->get_error_codes(), ['invalid_email']))) {
            return $errors;
        }

        // retrieve_password() is core's own only caller today, but a plugin may
        // call it from anywhere, and ending someone else's request would be a
        // fault of ours. This action fires in wp-login.php before the form is
        // handled, so it is only set on the flow this is meant for.
        if (!did_action('login_form_lostpassword')) {
            return $errors;
        }

        // Same destination core picks on success, so the two answers are one
        // response: sanitised, then held to this site, then handed to
        // wp_safe_redirect(), which checks it once more.
        $fallback = 'wp-login.php?checkemail=confirm';
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the lost-password form's own redirect target, read as wp-login.php reads it.
        $redirect_to = isset($_REQUEST['redirect_to']) && is_string($_REQUEST['redirect_to']) ? wp_sanitize_redirect(wp_unslash($_REQUEST['redirect_to'])) : '';
        $redirect_to = '' !== $redirect_to ? wp_validate_redirect($redirect_to, $fallback) : $fallback;

        wp_safe_redirect($redirect_to);
        exit;
    }

    public function remove_author_from_oembed(array $data): array
    {
        unset($data['author_name'], $data['author_url']);
        return $data;
    }

    public function block_admin_registration(\WP_Error $errors, string $sanitized_user_login, string $user_email): \WP_Error
    {
        if (strtolower($sanitized_user_login) === 'admin') {
            $errors->add('admin_blocked', __('The username "admin" is not allowed for security reasons.', 'forge12-security'));
        }
        return $errors;
    }

    /**
     * The visitor's address, as the anonymiser sees it.
     *
     * @return string Empty when the GDPR layer is unavailable.
     * @since  3.6.2
     */
    private function current_ip(): string
    {
        /** @var ControllerGDPR|null $gdpr */
        $gdpr = Forge12_Security::getInstance()->get_controller(ControllerGDPR::class);
        $anonymizer = $gdpr ? $gdpr->get_extension('ip_anonymizer') : null;

        return $anonymizer ? (string) $anonymizer->get_client_ip() : '';
    }

    /**
     * The hash the counters are keyed on.
     *
     * @return string Empty when the GDPR layer is unavailable.
     * @since  3.6.2
     */
    private function current_ip_hash(): string
    {
        /** @var ControllerGDPR|null $gdpr */
        $gdpr = Forge12_Security::getInstance()->get_controller(ControllerGDPR::class);
        $anonymizer = $gdpr ? $gdpr->get_extension('ip_anonymizer') : null;

        if (!$anonymizer) {
            return '';
        }

        $ip = $anonymizer->get_client_ip();

        return '' === (string) $ip ? '' : (string) $anonymizer->hash_ip($ip);
    }

    /**
     * Whether this refusal is the plugin asking for a second factor.
     *
     * @param \WP_Error|mixed $error The refusal WordPress is reporting.
     * @return bool
     * @since  3.6.2
     */
    private function is_second_factor_prompt($error): bool
    {
        return is_wp_error($error) && ['f12_2fa_required'] === $error->get_error_codes();
    }

    /**
     * Whether this address is currently serving a login lockout.
     *
     * Public because the second factor has to ask: its step runs before
     * `authenticate`, so the filter that normally refuses never sees it.
     *
     * @return bool
     * @since  3.6.2
     */
    public function is_locked_out(): bool
    {
        $ip_hash = $this->current_ip_hash();

        if ('' === $ip_hash || TrustedIPs::is_current_request_trusted()) {
            return false;
        }

        return (bool) get_transient('f12sec_login_locked_' . $ip_hash);
    }

    /**
     * Ask a locked-out address for the check instead of showing the sign-in form.
     *
     * Runs when the sign-in page starts. An address that has failed too often is
     * not turned away for a quarter of an hour: it is asked to prove the check, and
     * the lockout ends when it does. The challenge ends in every case (see
     * Challenge_Gate), so nobody is left outside.
     *
     * @return void
     * @since  3.10.0
     */
    public function challenge_when_locked(): void
    {
        if (!$this->is_locked_out()) {
            return;
        }

        $ip_hash = $this->current_ip_hash();
        $ip      = $this->current_ip();

        if ('' === $ip || '' === $ip_hash) {
            return;
        }

        $flow = Challenge_Flow::run($ip, RequestInput::user_agent(), [
            'page'        => true,
            'login'       => true,
            'terminate'   => function (): void {
                $this->terminate();
            },
            'on_decision' => static function (array $decision) use ($ip_hash): void {
                do_action('forge12_security/log', 'login_locked', sprintf(
                    /* translators: %s: truncated IP hash */
                    __('Locked-out address was asked for the check (hash: %s)', 'forge12-security'),
                    substr($ip_hash, 0, 12) . '...'
                ), 'warning', [
                    LogText::KEY => LogText::of('Locked-out address was asked for the check (hash: %s)', [substr($ip_hash, 0, 12) . '...']),
                    'outcome'    => $decision['action'] . ':' . $decision['reason'],
                ]);
            },
        ]);

        if (Challenge_Flow::CONTINUE === $flow['state']) {
            $this->release_lock($ip_hash);
        }
    }

    /**
     * End the lockout of an address, forget its failed attempts, and use up the pass that earned it.
     *
     * @param string $ip_hash Hash the counters are keyed on.
     * @return void
     * @since  3.10.0
     */
    private function release_lock(string $ip_hash): void
    {
        delete_transient('f12sec_login_locked_' . $ip_hash);
        delete_transient('f12sec_login_attempts_' . $ip_hash);

        // The pass is used up. Held for its full half hour it would let somebody who solved the
        // check once try passwords without end; now every series of failed attempts needs a new one.
        Challenge_Pass::revoke(Challenge_Identity::key($this->current_ip(), RequestInput::user_agent()));
    }

    /**
     * End the request. Replaced in tests.
     *
     * @return void
     * @since  3.10.0
     */
    protected function terminate(): void
    {
        exit;
    }
    /**
     * Check whether the current IP is locked out before allowing authentication.
     *
     * @param \WP_User|\WP_Error|null $user     The user object, error, or null.
     * @param string                  $username The submitted username.
     * @param string                  $password The submitted password.
     * @return \WP_User|\WP_Error|null The original user or a WP_Error if locked out.
     */
    public function check_login_attempts($user, string $username, string $password)
    {
        if (empty($username)) {
            return $user;
        }

        $ip_hash = $this->current_ip_hash();

        if ('' === $ip_hash) {
            return $user;
        }

        // The address the operator marked as their own. Every other component
        // that refuses a request — WAF, IP block, rate limit, bot detection,
        // shield — asks this first; this one did not, so an office that had
        // put itself on the list was still locked out of its own login, which
        // is the one place the list is reached for.
        if (TrustedIPs::is_current_request_trusted()) {
            return $user;
        }

        $locked = get_transient('f12sec_login_locked_' . $ip_hash);

        // Somebody who solved the check on the sign-in page is let try again, also here
        // where no page can be shown (XML-RPC, application passwords).
        if ($locked && Challenge_Pass::has(Challenge_Identity::key($this->current_ip(), RequestInput::user_agent()))) {
            $this->release_lock($ip_hash);
            $locked = false;
        }

        if ($locked) {
            /* translators: %s: truncated IP hash */
            do_action('forge12_security/log', 'login_locked', sprintf(__('Login attempt during lockout (hash: %s)', 'forge12-security'), substr($ip_hash, 0, 12) . '...'), 'warning', [LogText::KEY => LogText::of('Login attempt during lockout (hash: %s)', [substr($ip_hash, 0, 12) . '...'])]);

            return new \WP_Error(
                'f12sec_too_many_attempts',
                sprintf(
                    /* translators: %d: lockout duration in minutes */
                    __('Too many failed login attempts. Please try again in %d minutes.', 'forge12-security'),
                    ceil($this->get_lockout_duration() / 60)
                )
            );
        }

        return $user;
    }

    /**
     * Decide whether this failure alone is enough to lock the address out.
     *
     * "Immediately lock out invalid usernames" exists because an attacker
     * spraying names nobody registered is never a customer who mistyped their
     * password — one such attempt says enough.
     *
     * It is switched off while user enumeration is hidden, and that is not a
     * compromise, it is the point: locking out only the names that do *not*
     * exist answers, in a single request, exactly the question the masking
     * refuses to answer. The two settings cannot both be honoured, so the one
     * that conceals wins, and the Firewall screen greys the box out and says
     * why — rather than leaving it ticked and quietly doing nothing.
     *
     * @param string          $username The submitted username.
     * @param \WP_Error|mixed $error    The refusal WordPress produced, if any.
     * @return bool Whether to lock out on this attempt alone.
     * @since 3.5.3
     */
    private function lock_out_unknown_user_now(string $username, $error): bool
    {
        $settings = Forge12_Security::getInstance()->get_settings();

        if (empty($settings['brute_force_lockout_invalid_usernames'])) {
            return false;
        }

        if (!empty($settings['brute_force_hide_user_enumeration'])) {
            return false;
        }

        // WordPress hands the refusal over, so in the normal case no second
        // lookup is needed — and the codes stay readable here because the
        // masking runs on the display side, not on this object.
        if (is_wp_error($error)) {
            return [] !== array_intersect(['invalid_username', 'invalid_email'], $error->get_error_codes());
        }

        if ('' === $username) {
            return false;
        }

        return !get_user_by('login', $username) && !get_user_by('email', $username);
    }

    /**
     * Record a failed login attempt and trigger lockout if threshold is exceeded.
     *
     * @param string          $username The username that failed authentication.
     * @param \WP_Error|mixed $error    The refusal WordPress produced, if any.
     * @return void
     */
    public function record_failed_login(string $username, $error = null): void
    {
        $app = Forge12_Security::getInstance();

        // Being asked for a second factor is a step of the login, not a wrong
        // credential. Counting it meant a 2FA account spent one of its five
        // attempts on every single sign-in — five ordinary logins in a row and
        // the address was locked out for getting its password right.
        if ($this->is_second_factor_prompt($error)) {
            return;
        }

        $ip_hash = $this->current_ip_hash();

        if ('' === $ip_hash) {
            return;
        }

        $client_ip = $this->current_ip();

        $attempts = (int)get_transient('f12sec_login_attempts_' . $ip_hash);
        $attempts++;

        set_transient('f12sec_login_attempts_' . $ip_hash, $attempts, $this->get_count_window());

        /* translators: %s: username */
        do_action('forge12_security/log', 'login_failed', sprintf(__('Failed login attempt for user: %s', 'forge12-security'), $username), 'warning', [LogText::KEY => LogText::of('Failed login attempt for user: %s', [$username])]);

        // Counted and logged either way — an operator still wants to see the
        // attempts — but an address of their own is not locked out over them.
        if (TrustedIPs::is_current_request_trusted()) {
            return;
        }

        // Already serving one. Writing it again moved the release forward by
        // however long the visitor waited before trying, so "try again in 15
        // minutes" was true only for somebody who did nothing for 15 minutes;
        // anybody who tested it at minute 14 started the quarter hour over,
        // and a second block row was written each time.
        if (get_transient('f12sec_login_locked_' . $ip_hash)) {
            return;
        }

        $unknown_user = $this->lock_out_unknown_user_now($username, $error);

        if ($attempts >= $this->get_max_attempts() || $unknown_user) {
            set_transient('f12sec_login_locked_' . $ip_hash, true, $this->get_lockout_duration());

            if ($unknown_user) {
                do_action('forge12_security/log', 'login_locked', __('IP locked on the first attempt: the username does not exist', 'forge12-security'), 'high', [LogText::KEY => LogText::of('IP locked on the first attempt: the username does not exist')]);
            } else {
                /* translators: %d: number of failed attempts */
                do_action('forge12_security/log', 'login_locked', sprintf(__('IP locked after %d failed attempts', 'forge12-security'), $attempts), 'high', [LogText::KEY => LogText::of('IP locked after %d failed attempts', [$attempts])]);
            }

            // The address is not put on the block list. Until the lockout ends, or the
            // visitor solves the check on the sign-in page (challenge_when_locked), the
            // sign-in is refused; the rest of the site stays open.
        }
    }

    /**
     * Clear failed login attempts for the current IP after a successful login.
     *
     * @param string   $user_login The username.
     * @param \WP_User $user       The authenticated user object.
     * @return void
     */
    public function clear_failed_logins(string $user_login, \WP_User $user): void
    {
        $app = Forge12_Security::getInstance();

        /** @var ControllerGDPR $gdpr */
        $gdpr = $app->get_controller(ControllerGDPR::class);
        if (!$gdpr) {
            return;
        }

        $anonymizer = $gdpr->get_extension('ip_anonymizer');
        if (!$anonymizer) {
            return;
        }

        $client_ip = $anonymizer->get_client_ip();
        $ip_hash = $anonymizer->hash_ip($client_ip);

        delete_transient('f12sec_login_attempts_' . $ip_hash);
        delete_transient('f12sec_login_locked_' . $ip_hash);

        /* translators: %s: username */
        do_action('forge12_security/log', 'login_success', sprintf(__('Successful login for user: %s', 'forge12-security'), $user_login), 'info', [LogText::KEY => LogText::of('Successful login for user: %s', [$user_login])]);
    }
}

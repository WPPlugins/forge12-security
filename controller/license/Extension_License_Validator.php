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

/**
 * License validation extension that verifies license keys against the Forge12 API
 * and exposes REST endpoints for activation, deactivation, and status checks.
 *
 * @since 3.0.0
 */
class Extension_License_Validator extends BaseControllerComponent
{
    const API_URL = 'https://api.forge12.com/v1';
    const OPTION_LICENSE_KEY = 'f12_security_license_key';
    const TRANSIENT_VALID = 'f12_security_license_valid';
    const TRANSIENT_REGISTERED = 'f12_security_site_registered';
    const TRANSIENT_DATA = 'f12_security_license_data';
    const PRODUCT_ID = 'f12-security-pro';
    /**
     * The licence types this plugin accepts, as the register endpoint wants them.
     *
     * f12-security-free is the free tier's own type, and it is here rather than
     * being folded into f12-security-personal on purpose. A free key given the
     * personal type would be accepted by the Pro add-on as well — its own list
     * names that type — and would unlock everything paid for. The free tier
     * needs a type of its own precisely so Pro can refuse it.
     *
     * Free keys exist to make update checks work at all: without a stored and
     * accepted key this installation is never offered a release, which is a
     * silent condition and the reason a fix can sit on the server unnoticed.
     */
    const VALID_LICENSE_TYPES = '["f12-security","f12-security-personal","f12-security-pro","f12-security-business","f12-security-agency"]';

    /**
     * Register REST API routes for license management.
     *
     * @return void
     * @since  3.0.0
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);

        if (is_admin()) {
            add_action('admin_notices', [$this, 'render_notice']);
        }
    }

    /**
     * The licence type of the free tier, as the licence server names it.
     *
     * A key exists at this tier for one reason: update checks are refused
     * without an accepted key, so a site with no key is never offered a
     * release. It buys nothing else, and this constant is what keeps it that
     * way — see is_licensed() below.
     *
     * Note that this is a prefix of every paid type: f12-security-personal,
     * f12-security-pro and the rest all begin with it. Every comparison against
     * it must be an exact one, here and in the Pro add-on, or a paid key reads
     * as free and its owner loses what they bought. Both sides use strict
     * comparison today, and a test holds that.
     */
    const FREE_LICENSE_TYPE = 'f12-security';

    /**
     * Where the last known licence state is kept.
     *
     * An option rather than a transient, because it has to outlive an outage
     * of the licence server: when the server cannot be asked, this is the
     * answer. A transient can be evicted at any time by an object cache, and
     * the old one expired after a day, after which an unreachable server read
     * as an invalid licence.
     *
     * @since 3.7.13
     */
    const OPTION_STATE = 'f12_security_license_state';

    /**
     * Seconds between two checks after a successful one.
     */
    const RECHECK_AFTER = DAY_IN_SECONDS;

    /**
     * Seconds between two attempts while the server does not answer.
     *
     * Each attempt can wait up to ten seconds for a timeout. Without this, an
     * unreachable server made every request that asked about the licence wait
     * that long.
     */
    const RETRY_AFTER = HOUR_IN_SECONDS;

    /**
     * Check whether the current site is licensed for the paid features.
     *
     * Not the same question as "is there a valid key", and the difference
     * matters: this one gates full traffic recording, retention, city lookup,
     * the AI crawler decisions and every Pro screen in the admin UI. A free-tier
     * key is a valid key and unlocks none of it.
     *
     * An expired licence whose term began before 2026-09-26 still answers yes;
     * see LicenseEntitlement for the terms behind that.
     *
     * @return bool True if the license covers the paid features.
     * @since  3.0.0
     */
    public function is_licensed(): bool
    {
        if ($this->dev_mode_active()) {
            return self::FREE_LICENSE_TYPE !== $this->license_type();
        }

        if ('' === (string) get_option(self::OPTION_LICENSE_KEY, '')) {
            return false;
        }

        if (!$this->entitlement()['pro']) {
            return false;
        }

        return self::FREE_LICENSE_TYPE !== $this->license_type();
    }

    /**
     * Check whether a key is stored and entitles this site to updates.
     *
     * What the updater asks, because being offered a release is not a paid
     * feature — it is the difference between a fix reaching a site and sitting
     * on the server unnoticed. A free key answers yes. An expired licence
     * answers no, whichever model it falls under: updates end with the term.
     *
     * @return bool True if the key is current, whatever its tier.
     * @since  3.3.32
     */
    public function has_valid_key(): bool
    {
        if ($this->dev_mode_active()) {
            return true;
        }

        if ('' === (string) get_option(self::OPTION_LICENSE_KEY, '')) {
            return false;
        }

        return $this->entitlement()['updates'];
    }

    /**
     * Whether F12_SECURITY_DEV_MODE may stand in for a licence here.
     *
     * Only on a site that declares itself 'local' or 'development'. Until
     * 3.11.4 the constant alone was enough, so whoever could write
     * wp-config.php on a production site unlocked every paid feature with one
     * line. A site without WP_ENVIRONMENT_TYPE counts as production.
     *
     * @return bool True if dev mode is on and the site is local.
     * @since  3.11.5
     */
    public function dev_mode_active(): bool
    {
        if (!defined('F12_SECURITY_DEV_MODE') || !F12_SECURITY_DEV_MODE) {
            return false;
        }

        return in_array($this->environment_type(), ['local', 'development'], true);
    }

    /**
     * The environment type WordPress reports for this site.
     *
     * @return string One of local, development, staging, production.
     * @since  3.11.5
     */
    protected function environment_type(): string
    {
        return (string) wp_get_environment_type();
    }

    /**
     * The tier the server reported for the stored key.
     *
     * @return string The licence type, or an empty string when unknown.
     * @since  3.3.32
     */
    public function license_type(): string
    {
        $record = $this->load_state()['record'];

        return is_array($record) ? (string) ($record['license_type'] ?? '') : '';
    }

    /**
     * What the stored key entitles this site to right now.
     *
     * Asks the server when a check is due and otherwise decides from the last
     * known state and the clock. Deliberately free of the dev-mode bypass, so
     * the decision itself can be exercised in tests.
     *
     * @return array The result of LicenseEntitlement::evaluate().
     * @since  3.7.13
     */
    public function entitlement(): array
    {
        $state = $this->load_state();

        if ('' !== (string) get_option(self::OPTION_LICENSE_KEY, '') && $this->check_due($state)) {
            $state = $this->refresh($state);
        }

        return $this->decide($state);
    }

    /**
     * Ask the server now, regardless of when it was last asked.
     *
     * @return bool True if the stored key entitles this site to updates.
     * @since  3.0.0
     */
    public function validate(): bool
    {
        if ('' === (string) get_option(self::OPTION_LICENSE_KEY, '')) {
            return false;
        }

        $state = $this->refresh($this->load_state());

        return $this->decide($state)['updates'];
    }

    /**
     * A short, stable fingerprint of a key, so the stored state belongs to it.
     *
     * @param string $key The licence key.
     * @return string The fingerprint.
     */
    private static function fingerprint(string $key): string
    {
        return '' === $key ? '' : substr(hash('sha256', $key), 0, 16);
    }

    /**
     * The state for a key that has never been checked.
     *
     * @param string $key The licence key.
     * @return array The empty state.
     */
    private static function empty_state(string $key): array
    {
        return [
            'key'          => self::fingerprint($key),
            'record'       => null,
            'rejected'     => false,
            'last_contact' => 0,
            'last_attempt' => 0,
            'last_answer'  => '',
            'last_error'   => [],
            'skew'         => 0,
        ];
    }

    /**
     * Decide from a stored state, on the licence server's clock.
     *
     * The server sends its time with every answer. The difference to this
     * site's clock is kept, and every later decision is made on the server's
     * time: a WordPress clock that runs wrong, or is set back, neither ends a
     * licence early nor keeps one alive.
     *
     * @param array $state The state.
     * @return array The result of LicenseEntitlement::evaluate().
     */
    private function decide(array $state): array
    {
        $skew         = (int) ($state['skew'] ?? 0);
        $last_contact = (int) $state['last_contact'];

        return LicenseEntitlement::evaluate(
            $state['record'],
            (bool) $state['rejected'],
            $last_contact > 0 ? $last_contact + $skew : 0,
            time() + $skew,
            $this->installed_versions()
        );
    }

    /**
     * The paid products installed here, by the slug the licence server uses.
     *
     * Only the add-on. The free plugin is free to update and never counts
     * against a version bound.
     *
     * @return array<string,string> Slug => version.
     */
    private function installed_versions(): array
    {
        return defined('F12_SECURITY_PRO_VERSION')
            ? [self::PRODUCT_ID => (string) constant('F12_SECURITY_PRO_VERSION')]
            : [];
    }

    /**
     * The last known state for the stored key.
     *
     * Before 3.7.13 the only record was a pair of transients. A site that
     * updates while the server is down must not lose what those said, so they
     * are read once more when no state has been written yet.
     *
     * @return array The state.
     */
    private function load_state(): array
    {
        $key   = (string) get_option(self::OPTION_LICENSE_KEY, '');
        $state = get_option(self::OPTION_STATE);

        if (is_array($state) && '' !== $key && ($state['key'] ?? '') === self::fingerprint($key)) {
            return array_merge(self::empty_state($key), $state);
        }

        $state = self::empty_state($key);

        $data = get_transient(self::TRANSIENT_DATA);
        if (is_array($data) && 'valid' === get_transient(self::TRANSIENT_VALID)) {
            $state['record'] = LicenseEntitlement::record_from_body($data);
        }

        return $state;
    }

    /**
     * Whether the server should be asked on this request.
     *
     * @param array $state The current state.
     * @return bool True when a check is due.
     */
    private function check_due(array $state): bool
    {
        $now = time();

        return ($now - (int) $state['last_attempt']) >= self::RETRY_AFTER
            && ($now - (int) $state['last_contact']) >= self::RECHECK_AFTER;
    }

    /**
     * Ask the server and fold its answer into the state.
     *
     * Only an explicit statement about the key changes what the site is
     * entitled to. An outage, a rate limit or an unreadable reply leaves the
     * last known state exactly as it was.
     *
     * @param array $state The state before the check.
     * @return array The state after it, already stored.
     */
    private function refresh(array $state): array
    {
        $key = (string) get_option(self::OPTION_LICENSE_KEY, '');
        $now = time();

        $response = wp_remote_post(self::API_URL . '/register', [
            'timeout' => 10,
            'headers' => [
                'Content-Type' => 'application/json',
            ],
            'body'    => wp_json_encode([
                'licenseKey'        => $key,
                'validLicenseTypes' => self::VALID_LICENSE_TYPES,
                'url'               => home_url(),
                'wordpressUrl'      => admin_url(),
                'version'           => F12_SECURITY_VERSION,
            ]),
        ]);

        $transport_error = is_wp_error($response);
        $http_code       = $transport_error ? 0 : (int) wp_remote_retrieve_response_code($response);
        $raw_body        = $transport_error ? '' : (string) wp_remote_retrieve_body($response);
        $body            = json_decode($raw_body, true);
        $answer          = LicenseEntitlement::classify($transport_error, $http_code, $body);

        $state['key']          = self::fingerprint($key);
        $state['last_attempt'] = $now;
        $state['last_answer']  = $answer;

        if (LicenseEntitlement::ANSWER_OFFLINE === $answer) {
            $state['last_error'] = [
                'offline'    => true,
                'http_code'  => $http_code,
                'message'    => $transport_error ? $response->get_error_message() : '',
                'raw'        => substr($raw_body, 0, 200),
            ];
        } else {
            $state['last_contact'] = $now;
            $state['last_error']   = [];

            $server_time = LicenseEntitlement::parse_utc((string) ($body['serverTime'] ?? ''));
            $state['skew'] = $server_time > 0 ? $server_time - $now : 0;

            if (LicenseEntitlement::ANSWER_LICENSE === $answer) {
                $state['record']   = LicenseEntitlement::record_from_body($body);
                $state['rejected'] = false;
                set_transient(self::TRANSIENT_REGISTERED, 1, DAY_IN_SECONDS);
            } else {
                $state['last_error'] = [
                    'error'     => (int) ($body['error'] ?? 0),
                    'errorCode' => (string) ($body['errorCode'] ?? ''),
                    'message'   => (string) ($body['message'] ?? ''),
                ];

                if (LicenseEntitlement::ANSWER_REJECTED === $answer) {
                    $state['record']   = null;
                    $state['rejected'] = true;
                }
            }
        }

        update_option(self::OPTION_STATE, $state, false);

        // The transients this state replaces. Left behind they would be read
        // again after a key change, as a record for a key they never described.
        delete_transient(self::TRANSIENT_VALID);
        delete_transient(self::TRANSIENT_DATA);

        return $state;
    }

    /**
     * Register this site with the Forge12 API.
     *
     * Skipped if the site was already registered within the last day.
     *
     * @return void
     * @since  3.0.0
     */
    public function register_site(): void
    {
        if (get_transient(self::TRANSIENT_REGISTERED)) {
            return;
        }

        $key = get_option(self::OPTION_LICENSE_KEY, '');
        if (empty($key)) {
            return;
        }

        wp_remote_post(self::API_URL . '/register', [
            'timeout' => 10,
            'headers' => [
                'Content-Type' => 'application/json',
            ],
            'body'    => wp_json_encode([
                'licenseKey'       => $key,
                'url'              => home_url(),
                'validLicenseTypes' => self::VALID_LICENSE_TYPES,
                'version'          => F12_SECURITY_VERSION,
                'wordpressUrl'     => admin_url(),
            ]),
        ]);

        set_transient(self::TRANSIENT_REGISTERED, 1, DAY_IN_SECONDS);
    }

    /**
     * Activate a license key by saving it and running validation.
     *
     * @param string $key The license key to activate.
     * @return array Result array with 'success' boolean, 'message', and optionally 'data'.
     * @since  3.0.0
     */
    public function activate(string $key): array
    {
        $key = sanitize_text_field($key);

        if (empty($key)) {
            return [
                'success' => false,
                'message' => __('Please enter a license key.', 'forge12-security'),
            ];
        }

        // Save the key
        update_option(self::OPTION_LICENSE_KEY, $key);

        // Start from nothing: whatever was known belonged to the previous key.
        delete_option(self::OPTION_STATE);
        delete_transient(self::TRANSIENT_VALID);
        delete_transient(self::TRANSIENT_REGISTERED);
        delete_transient(self::TRANSIENT_DATA);

        // Including the updater's own cache. Without this, entering a key on a
        // site that had none still produced "no update available" until the
        // twelve-hour cache expired — the one moment an administrator is most
        // likely to be looking for one.
        delete_transient(ControllerLicense::TRANSIENT_UPDATE_INFO);

        $state       = $this->refresh(self::empty_state($key));
        $entitlement = $this->decide($state);

        if ($entitlement['pro'] || $entitlement['updates']) {
            do_action('forge12_security/log', 'license_activated',
                __('License key was activated successfully.', 'forge12-security'),
                'info',
                ['user_id' => get_current_user_id()]
            );

            return [
                'success' => true,
                'message' => __('License activated successfully.', 'forge12-security'),
                'data'    => $this->get_license_data(),
            ];
        }

        // A known licence whose term has ended and whose features are paused.
        // The key stays: it is the right key, and the licence page shows what
        // it would take to resume.
        if (LicenseEntitlement::STATE_PAUSED === $entitlement['state']) {
            return [
                'success' => false,
                'message' => sprintf(
                    /* translators: %s: expiry date of the licence */
                    __('This license expired on %s. The Pro features are paused until a new license is entered; all settings and data are kept.', 'forge12-security'),
                    $this->format_last_day($entitlement['expires_at'])
                ),
                'data'    => $this->get_license_data(),
            ];
        }

        if (LicenseEntitlement::STATE_BLOCKED === $entitlement['state']) {
            return [
                'success' => false,
                'message' => __('This license has been suspended or revoked. The Pro features are off; all settings and data are kept. Please contact forge12 support.', 'forge12-security'),
                'data'    => $this->get_license_data(),
            ];
        }

        if (LicenseEntitlement::STATE_LEGACY_EXCEEDED === $entitlement['state']) {
            return [
                'success' => false,
                'message' => self::legacy_exceeded_message($entitlement),
                'data'    => $this->get_license_data(),
            ];
        }

        $error = $state['last_error'];

        if (!empty($error['offline'])) {
            $error_message = __('The license server could not be reached. Please try again in a few minutes.', 'forge12-security');
        } elseif (($error['errorCode'] ?? '') === 'deprecatedError') {
            $error_message = __('This license key has expired.', 'forge12-security');
        } elseif (($error['errorCode'] ?? '') === 'limitReached') {
            $error_message = __('Maximum number of sites for this license has been reached. Deregister another site first.', 'forge12-security');
        } elseif (!empty($error['message'])) {
            $error_message = sanitize_text_field($error['message']);
        } else {
            $error_message = __('The license key is invalid or has expired.', 'forge12-security');
        }

        delete_option(self::OPTION_LICENSE_KEY);
        delete_option(self::OPTION_STATE);

        return [
            'success' => false,
            'message' => $error_message,
        ];
    }

    /**
     * Deactivate the current license and deregister the site from the API.
     *
     * @return array Result array with 'success' boolean and 'message'.
     * @since  3.0.0
     */
    public function deactivate(): array
    {
        do_action('forge12_security/log', 'license_deactivated',
            __('License key was deactivated.', 'forge12-security'),
            'info',
            ['user_id' => get_current_user_id()]
        );

        $key = get_option(self::OPTION_LICENSE_KEY, '');

        if (!empty($key)) {
            wp_remote_post(self::API_URL . '/deregister', [
                'timeout' => 10,
                'headers' => [
                    'Content-Type' => 'application/json',
                ],
                'body'    => wp_json_encode([
                    'licenseKey'       => $key,
                    'url'              => home_url(),
                    'validLicenseTypes' => self::VALID_LICENSE_TYPES,
                ]),
            ]);
        }

        delete_option(self::OPTION_LICENSE_KEY);
        delete_option(self::OPTION_STATE);
        delete_transient(self::TRANSIENT_VALID);
        delete_transient(self::TRANSIENT_REGISTERED);
        delete_transient(self::TRANSIENT_DATA);

        return [
            'success' => true,
            'message' => __('License deactivated successfully.', 'forge12-security'),
        ];
    }

    /**
     * Retrieve the current license data for the licence page.
     *
     * Reads the stored state and never asks the server itself; the REST route
     * asks is_licensed() first, which does that when a check is due.
     *
     * @return array License information for the admin UI.
     * @since  3.0.0
     */
    public function get_license_data(): array
    {
        $key = (string) get_option(self::OPTION_LICENSE_KEY, '');

        $data = [
            'isActive'        => false,
            'licenseType'     => '',
            'expiresAt'       => '',
            'key'             => '' === $key ? '' : substr($key, 0, 4) . '****',
            'registeredSites' => 0,
            'maxSites'        => 0,
            'state'           => LicenseEntitlement::STATE_NONE,
            'updates'         => false,
            'graceUntil'      => '',
            'lastContact'     => '',
            'noContactNotice' => false,
            'legacyMaxVersion' => '',
            'installedVersion' => '',
        ];

        if ('' === $key) {
            return $data;
        }

        $state       = $this->load_state();
        $entitlement = $this->decide($state);
        $record      = is_array($state['record']) ? $state['record'] : [];

        return array_merge($data, [
            'isActive'        => $entitlement['pro'],
            'licenseType'     => sanitize_text_field((string) ($record['license_type'] ?? '')),
            'expiresAt'       => $this->format_last_day($entitlement['expires_at']),
            'registeredSites' => (int) ($record['registered'] ?? 0),
            'state'           => $entitlement['state'],
            'updates'         => $entitlement['updates'],
            'graceUntil'      => $this->format_last_day($entitlement['grace_until']),
            'lastContact'     => $this->format_date($entitlement['last_contact'], false),
            'noContactNotice' => $entitlement['no_contact_notice'],
            'legacyMaxVersion' => $entitlement['legacy_max_version'],
            'installedVersion' => $entitlement['installed_version'],
        ]);
    }

    /**
     * The explanation for a renewed licence whose A-term version was updated past.
     *
     * @param array $entitlement The result of LicenseEntitlement::evaluate().
     * @return string The message.
     */
    private static function legacy_exceeded_message(array $entitlement): string
    {
        return sprintf(
            /* translators: 1: last Pro version covered by the old licence term, 2: installed Pro version */
            __('Your license has expired. Its earlier term keeps the Pro features for Forge12 Security Pro up to version %1$s for good; version %2$s is installed. Install version %1$s again or renew the license. All settings and data are kept.', 'forge12-security'),
            $entitlement['legacy_max_version'],
            $entitlement['installed_version']
        );
    }

    /**
     * Tell the administrator when the licence server has been out of reach.
     *
     * Two cases, both informational: a model B licence running on its grace
     * period, and a current licence that has not been confirmed for a week.
     * Neither takes anything away. Shown on the plugin's own screens and the
     * plugin list, where somebody who can act on it is looking.
     *
     * @return void
     * @since  3.7.13
     */
    public function render_notice(): void
    {
        if (!current_user_can('manage_options') || '' === (string) get_option(self::OPTION_LICENSE_KEY, '')) {
            return;
        }

        $screen = function_exists('get_current_screen') ? get_current_screen() : null;
        $id     = $screen ? (string) $screen->id : '';

        if ('plugins' !== $id && false === strpos($id, 'f12-security')) {
            return;
        }

        $entitlement = $this->entitlement();

        if (LicenseEntitlement::STATE_GRACE === $entitlement['state']) {
            $message = sprintf(
                /* translators: 1: expiry date of the licence, 2: date until which the Pro features stay on */
                __('Your license expired on %1$s and the license server cannot be reached to confirm a renewal. The Pro features stay active until %2$s.', 'forge12-security'),
                $this->format_last_day($entitlement['expires_at']),
                $this->format_last_day($entitlement['grace_until'])
            );
            $class = 'notice-warning';
        } elseif ($entitlement['no_contact_notice']) {
            $message = sprintf(
                /* translators: %s: date of the last successful licence check */
                __('The license server has not been reachable since %s. The Pro features stay active. Please check that this server may connect to api.forge12.com.', 'forge12-security'),
                $this->format_date($entitlement['last_contact'], false)
            );
            $class = 'notice-info';
        } else {
            return;
        }
        ?>
        <div class="notice <?php echo esc_attr($class); ?>">
            <p>
                <strong><?php esc_html_e('Forge12 Security', 'forge12-security'); ?></strong>
                &mdash;
                <?php echo esc_html($message); ?>
            </p>
        </div>
        <?php
    }

    /**
     * The last day of a period that ends at the given moment.
     *
     * Expiry moments are exclusive: a licence valid until the 26th expires
     * at midnight that begins the 27th. Shown to a person, that is the 26th.
     *
     * @param int $moment Unix timestamp of the end, 0 for none.
     * @return string The date, or an empty string.
     */
    private function format_last_day(int $moment): string
    {
        return $moment > 0 ? $this->format_date($moment - 1) : '';
    }

    /**
     * A timestamp as a date in the site's format.
     *
     * Licence dates are days in the licence timezone and are shown in it, so
     * that a site elsewhere in the world does not see its expiry a day off.
     * The time of the last check is a moment on this site and uses its zone.
     *
     * @param int  $timestamp  Unix timestamp, 0 for none.
     * @param bool $licence_tz Whether to show the date in the licence timezone.
     * @return string The date, or an empty string.
     */
    private function format_date(int $timestamp, bool $licence_tz = true): string
    {
        if ($timestamp <= 0) {
            return '';
        }

        $zone = $licence_tz ? new \DateTimeZone(LicenseEntitlement::TIMEZONE) : null;

        return (string) wp_date((string) get_option('date_format', 'Y-m-d'), $timestamp, $zone);
    }

    /**
     * Register REST API routes for license management.
     *
     * @return void
     * @since  3.0.0
     */
    public function register_routes(): void
    {
        register_rest_route(ControllerREST::NAMESPACE, '/license', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_license_status'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/license/activate', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'handle_activate'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'key' => [
                        'type'              => 'string',
                        'required'          => true,
                        'sanitize_callback' => 'sanitize_text_field',
                    ],
                ],
            ],
        ]);

        register_rest_route(ControllerREST::NAMESPACE, '/license/deactivate', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'handle_deactivate'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);
    }

    /**
     * Check whether the current user has permission to manage licenses.
     *
     * @return bool True if the user can manage options.
     * @since  3.0.0
     */
    public function check_permission(): bool
    {
        return current_user_can('manage_options');
    }

    /**
     * Handle the GET /license endpoint: return current license status.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The license status data.
     * @since  3.0.0
     */
    public function get_license_status(\WP_REST_Request $request): \WP_REST_Response
    {
        return new \WP_REST_Response([
            'licensed' => $this->is_licensed(),
            'data'     => $this->get_license_data(),
        ], 200);
    }

    /**
     * Handle the POST /license/activate endpoint: activate a license key.
     *
     * @param \WP_REST_Request $request The REST request containing the 'key' parameter.
     * @return \WP_REST_Response The activation result.
     * @since  3.0.0
     */
    public function handle_activate(\WP_REST_Request $request): \WP_REST_Response
    {
        $params = $request->get_json_params();
        $key = $params['key'] ?? '';

        $result = $this->activate($key);
        $status = $result['success'] ? 200 : 400;

        return new \WP_REST_Response($result, $status);
    }

    /**
     * Handle the POST /license/deactivate endpoint: deactivate the current license.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The deactivation result.
     * @since  3.0.0
     */
    public function handle_deactivate(\WP_REST_Request $request): \WP_REST_Response
    {
        $result = $this->deactivate();

        return new \WP_REST_Response($result, 200);
    }
}

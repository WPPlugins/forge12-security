<?php
/**
 * @package Forge12Security
 * @since   1.4.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_LiveTraffic;

/**
 * Live traffic logging extension that captures and records HTTP requests in real-time.
 *
 * Free covers what the competition covers for free: security-relevant requests
 * (errors, blocks and login attempts) with a short retention window. Recording
 * every request, longer retention and city-level lookup are Pro.
 *
 * @since 1.4.0
 */
class Extension_Logging_LiveTraffic extends BaseControllerComponent
{
    /**
     * Hours of traffic history kept unless something says otherwise.
     *
     * A default, not a ceiling. Until 3.5.0 this was named FREE_RETENTION_HOURS
     * and the value was clamped to it with min(), which made it a quota on a
     * free installation — the plugin held the rows and deleted them early
     * because nobody had paid. That is the shape guideline 5 forbids, and it
     * was left over from the same idea that had put four other features behind
     * a licence check.
     *
     * @since 3.3.0
     */
    public const DEFAULT_RETENTION_HOURS = 24;

    /**
     * Captured request data, set during plugins_loaded and persisted on shutdown.
     *
     * @var array|null
     */
    private ?array $request_data = null;

    /**
     * Timestamp when the request started (for load_time calculation).
     *
     * @var float
     */
    private float $request_start = 0;

    /**
     * Register hooks for request capture and logging.
     *
     * @return void
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['live_traffic_enabled'])) {
            return;
        }

        $this->request_start = microtime(true);

        add_action('plugins_loaded', [$this, 'capture_request'], 99);
        add_action('shutdown', [$this, 'log_request']);

        add_action('f12sec_live_traffic_cleanup', [$this, 'cleanup']);
        if (!wp_next_scheduled('f12sec_live_traffic_cleanup')) {
            wp_schedule_event(time(), 'hourly', 'f12sec_live_traffic_cleanup');
        }
    }

    /**
     * Recording mode in effect.
     *
     * This build records security-relevant requests — errors, blocks and login
     * attempts. Recording every request is not something this plugin does; an
     * add-on may answer differently through the filter below.
     *
     * Used to read is_licensed() here and hand back 'all' for licensed sites.
     * That put working code in the free plugin behind a payment check, which
     * guideline 5 of the plugin directory does not allow — the decision and the
     * code that acts on it belong in the add-on, not here behind a flag.
     *
     * @return string Either 'all' or 'security'.
     * @since  3.3.0
     */
    public function get_effective_mode(): string
    {
        /**
         * Filters the live-traffic recording mode.
         *
         * @param string $mode     Either 'all' or 'security'.
         * @param array  $settings The current plugin settings.
         * @since 3.4.6
         */
        $mode = (string) apply_filters(
            'forge12_security/live_traffic/mode',
            'security',
            Forge12_Security::getInstance()->get_settings()
        );

        return 'all' === $mode ? 'all' : 'security';
    }

    /**
     * Retention window in hours.
     *
     * Whatever is configured is what is kept. There is no cap: the rows exist,
     * deleting them sooner than asked because no licence is present would be a
     * quota on data this installation already holds.
     *
     * @return int Hours of history to keep.
     * @since  3.3.0
     */
    public function get_effective_retention(): int
    {
        $settings = Forge12_Security::getInstance()->get_settings();
        $hours = (int) ($settings['live_traffic_retention'] ?? self::DEFAULT_RETENTION_HOURS);

        if ($hours < 1) {
            $hours = self::DEFAULT_RETENTION_HOURS;
        }

        /**
         * Filters how many hours of live traffic are kept.
         *
         * @param int   $hours    Hours of history to keep.
         * @param array $settings The current plugin settings.
         * @since 3.4.6
         */
        $hours = (int) apply_filters('forge12_security/live_traffic/retention', $hours, $settings);

        return $hours > 0 ? $hours : self::DEFAULT_RETENTION_HOURS;
    }

    /**
     * Remove live-traffic rows older than the effective retention window.
     *
     * @return void
     */
    public function cleanup(): void
    {
        $app = Forge12_Security::getInstance();

        (new Model_LiveTraffic($app))->cleanup_old($this->get_effective_retention());
    }

    /**
     * Capture request data during plugins_loaded.
     *
     * @return void
     */
    public function capture_request(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['live_traffic_enabled'])) {
            return;
        }

        $request_uri = isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '';

        // Ignore wp-cron requests
        if (strpos($request_uri, '/wp-cron.php') !== false) {
            return;
        }

        // Ignore our own live-traffic REST endpoints
        if (strpos($request_uri, 'forge12-security/v1/live-traffic') !== false) {
            return;
        }

        // Ignore admin-ajax heartbeat
        if (strpos($request_uri, 'admin-ajax.php') !== false) {
            // Read to recognise WordPress' own heartbeat and leave it out of
            // the traffic log. Nothing is processed and nothing is changed —
            // requiring a nonce would mean this logger could not tell the
            // heartbeat apart from anything else and would record one row
            // every fifteen seconds for every open admin tab.
            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- recognising the heartbeat, not processing form data.
            $action = isset($_POST['action']) ? sanitize_text_field(wp_unslash($_POST['action'])) : '';
            if ($action === 'heartbeat') {
                return;
            }
        }

        $user_agent = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : '';
        $referer = isset($_SERVER['HTTP_REFERER']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_REFERER'])) : '';
        $http_method = isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : 'GET';

        $this->request_data = [
            'url'         => substr(self::redact_url($request_uri), 0, 2048),
            'http_method' => substr($http_method, 0, 10),
            'user_agent'  => substr($user_agent, 0, 512),
            'referer'     => substr(self::redact_url($referer), 0, 2048),
            'user_id'     => get_current_user_id(),
        ];
    }

    /**
     * Query parameters whose value is a secret and never reaches the table.
     *
     * A password-reset link carries its key in the address and stays valid
     * until used; unsubscribe tokens, confirmation keys and nonces work the
     * same way. Names are compared in lower case, without a trailing [].
     *
     * @var string[]
     */
    private const SECRET_PARAMS = [
        'key', 'rp_key', 'confirm_key', 'token', 'nonce', '_wpnonce',
        'pass', 'pass1', 'pass2', 'pwd', 'password', 'secret',
        'f12sec_unsubscribe', 'access_token', 'api_key', 'apikey', 'auth',
    ];

    /**
     * Name endings that mark a parameter as secret as well (reset_token,
     * user_password, my_nonce …).
     *
     * @var string[]
     */
    private const SECRET_SUFFIXES = ['_key', '_token', '_nonce', '_pass', '_password', '_secret', '_pwd'];

    /**
     * Blank the value of every secret query parameter in an address.
     *
     * The parameter name stays so the entry still says what the request was;
     * only the value is replaced. Everything else, including the fragment, is
     * kept as it came.
     *
     * @param string $url A request URI or a full URL.
     * @return string The same address with secret values replaced by REDACTED.
     */
    public static function redact_url(string $url): string
    {
        $qpos = strpos($url, '?');
        if ($qpos === false) {
            return $url;
        }

        $fragment = '';
        $hpos     = strpos($url, '#', $qpos);
        if ($hpos !== false) {
            $fragment = substr($url, $hpos);
            $url      = substr($url, 0, $hpos);
        }

        $base  = substr($url, 0, $qpos + 1);
        $query = substr($url, $qpos + 1);
        $pairs = explode('&', $query);

        foreach ($pairs as $i => $pair) {
            $eq = strpos($pair, '=');
            if ($eq === false) {
                continue;
            }
            $name = strtolower(rawurldecode(substr($pair, 0, $eq)));
            $name = (string) preg_replace('/\[.*$/', '', $name);
            if (self::is_secret_param($name)) {
                $pairs[$i] = substr($pair, 0, $eq) . '=REDACTED';
            }
        }

        return $base . implode('&', $pairs) . $fragment;
    }

    /**
     * Whether a (lower-cased) parameter name carries a secret.
     *
     * @param string $name Parameter name, lower case, without [].
     * @return bool
     */
    private static function is_secret_param(string $name): bool
    {
        if (in_array($name, self::SECRET_PARAMS, true)) {
            return true;
        }
        foreach (self::SECRET_SUFFIXES as $suffix) {
            if (substr($name, -strlen($suffix)) === $suffix) {
                return true;
            }
        }
        return false;
    }

    /**
     * Log the captured request to the database on shutdown.
     *
     * @return void
     */
    public function log_request(): void
    {
        if ($this->request_data === null) {
            return;
        }

        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();
        $response_code = http_response_code() ?: 200;
        $mode = $this->get_effective_mode();

        // Determine request type
        $request_type = $this->classify_request_type($this->request_data['url'], $this->request_data['user_agent']);

        // In security mode: only log 4xx/5xx responses or login-related requests
        if ($mode === 'security') {
            $is_login = ($request_type === 'login');
            if ($response_code < 400 && !$is_login) {
                return;
            }
        }

        // Bot classification
        $is_bot = 0;
        $bot_name = '';
        $bot_detect = $this->get_bot_detect_extension();
        if ($bot_detect !== null) {
            $classification = $bot_detect->classify_user_agent($this->request_data['user_agent']);
            $is_bot = $classification['is_bot'] ? 1 : 0;
            $bot_name = $classification['bot_name'];
        }

        // Override request_type if bot
        if ($is_bot && $request_type === 'page') {
            $request_type = 'bot';
        }

        // GeoIP lookup
        $country_code = '';
        $city = '';
        $geoip = $this->get_geoip_extension();

        // IP handling
        $ip_hash = '';
        $ip_encrypted = '';
        $anonymizer = $this->get_ip_anonymizer();

        if ($anonymizer !== null) {
            $client_ip = $anonymizer->get_client_ip();
            $ip_hash = $anonymizer->hash_ip($client_ip);

            if (!empty($settings['gdpr_store_encrypted_ip'])) {
                $ip_encrypted = $anonymizer->encrypt_ip($client_ip);
            }

            // GeoIP needs the real IP
            if ($geoip !== null) {
                /**
                 * Filters whether a city-level GeoIP lookup is performed.
                 *
                 * False here: the city database is part of the add-on's
                 * subscription, so this build resolves the country only.
                 *
                 * @param bool  $enabled  Whether to look up the city.
                 * @param array $settings The current plugin settings.
                 * @since 3.4.6
                 */
                $city_lookup = (bool) apply_filters(
                    'forge12_security/live_traffic/city_lookup',
                    false,
                    $settings
                );

                if (!empty($settings['live_traffic_city_lookup']) && $city_lookup) {
                    $geo_data = $geoip->lookup_city($client_ip);
                    $country_code = $geo_data['country_code'];
                    $city = $geo_data['city'];
                } else {
                    $country_code = $geoip->lookup_country($client_ip);
                }
            }
        }

        // Calculate load time
        $load_time = $this->request_start > 0 ? (microtime(true) - $this->request_start) : 0;

        // Insert into database
        $model = new Model_LiveTraffic($app, [
            'ip_hash'       => $ip_hash,
            'ip_encrypted'  => $ip_encrypted,
            'url'           => $this->request_data['url'],
            'http_method'   => $this->request_data['http_method'],
            'response_code' => $response_code,
            'user_agent'    => $this->request_data['user_agent'],
            'referer'       => $this->request_data['referer'],
            'user_id'       => $this->request_data['user_id'],
            'request_type'  => $request_type,
            'is_bot'        => $is_bot,
            'bot_name'      => $bot_name,
            'country_code'  => $country_code,
            'city'          => $city,
            'load_time'     => round($load_time, 4),
        ]);

        $model->save();
    }

    /**
     * Classify the request type based on URL patterns.
     *
     * @param string $url        The request URL.
     * @param string $user_agent The User-Agent string.
     * @return string One of: 'login', 'rest', 'ajax', 'cron', 'page'.
     */
    private function classify_request_type(string $url, string $user_agent): string
    {
        if (strpos($url, 'wp-login.php') !== false) {
            return 'login';
        }

        if (strpos($url, '/wp-json/') !== false || (defined('REST_REQUEST') && REST_REQUEST)) {
            return 'rest';
        }

        if (strpos($url, 'admin-ajax.php') !== false) {
            return 'ajax';
        }

        if (strpos($url, 'wp-cron.php') !== false) {
            return 'cron';
        }

        return 'page';
    }

    /**
     * Get the BotDetect extension if available.
     *
     * @return Extension_Firewall_BotDetect|null
     */
    private function get_bot_detect_extension(): ?Extension_Firewall_BotDetect
    {
        $app = Forge12_Security::getInstance();
        $firewall = $app->get_controller(ControllerFirewall::class);

        if ($firewall === null) {
            return null;
        }

        $ext = $firewall->get_extension('bot_detect');
        return $ext instanceof Extension_Firewall_BotDetect ? $ext : null;
    }

    /**
     * Get the GeoIP extension if available.
     *
     * Country and city lookup come from the Pro plugin, so this resolves to
     * null on a free installation and the traffic rows simply carry no country.
     *
     * @return object|null The GeoIP extension or null.
     */
    private function get_geoip_extension(): ?object
    {
        $app = Forge12_Security::getInstance();
        $firewall = $app->get_controller(ControllerFirewall::class);

        if ($firewall === null) {
            return null;
        }

        $ext = $firewall->get_extension('geoip');

        return ($ext && method_exists($ext, 'lookup_country')) ? $ext : null;
    }

    /**
     * Get the IP anonymizer extension if available.
     *
     * @return object|null The IP anonymizer extension or null.
     */
    private function get_ip_anonymizer(): ?object
    {
        $app = Forge12_Security::getInstance();
        $gdpr = $app->get_controller(ControllerGDPR::class);

        if ($gdpr === null) {
            return null;
        }

        return $gdpr->get_extension('ip_anonymizer');
    }
}

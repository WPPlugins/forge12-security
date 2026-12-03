<?php
/**
 * @package Forge12Security
 * @since   3.4.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\ServiceAllowlist;
use Forge12\Security\Core\TrustedIPs;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Core\RequestInput;

/**
 * Holding a known-vulnerable door shut until the update arrives.
 *
 * The plugin already says that an installed plugin has a published
 * vulnerability. Then nothing happens. With a weighted median of five hours
 * from disclosure to mass exploitation, and 46 % of vulnerabilities still
 * unpatched on the day they are published, the notice on its own is not much.
 *
 * A shield closes that gap without touching the plugin's code: for a plugin
 * with a known unfixed vulnerability, its *unauthenticated* endpoints — the
 * ones the attack surface module recorded — stop answering until the update is
 * installed.
 *
 * ## What this is not
 *
 * It is not Patchstack. Twelve thousand CVE-exact rules is a data-gathering
 * operation with a team behind it, not a piece of code. This is coarser and
 * says so: it closes the doors of a plugin known to be vulnerable, rather than
 * recognising the individual exploit. That is a worse instrument and a real
 * one.
 *
 * ## The only module here that can break a site
 *
 * So every safeguard is deliberate. A shield is raised **per finding**, never
 * by default and never across the board. It lifts itself the moment the plugin
 * version changes. An administrator is never refused — the reasoning is the
 * firewall's, learned the hard way: a REST call is not is_admin(), so checking
 * only wp-admin pages locked administrators out of the screen that would have
 * let them switch it off. And every refusal carries the module, the finding and
 * the way to lift it, because the silent 401 from the REST hardening cost a
 * customer days.
 *
 * ## Free and Pro
 *
 * A raised shield refuses, in Free. It used to only observe and leave the
 * refusing to Pro — but Pro never implemented its half, so from 3.4.0 until
 * 3.5.2 nothing ever closed: `readme.txt`, `docs/FREE-PRO-SPLIT.md` and the
 * message the operator gets after arming all said the endpoints stop
 * answering, while every request was let through with a would_block log line.
 * Somebody who postponed an update because "a shield is up" was worse off for
 * having us.
 *
 * It also could not stay that way: `refuse()` ships in the free package, so
 * putting only the decision in Pro is a lock in front of free code, which is
 * what wordpress.org guideline 5 forbids (docs/FREE-PRO-SPLIT.md, and the
 * three functions that had to be moved for the same reason in 3.5.0).
 *
 * `forge12_security/shield/decision` stays, and it is still the seam Pro
 * builds on — but for a *narrower* answer, not for permission to act at all:
 * a rule that recognises the individual exploit and lets the endpoint keep
 * working. Returning DECISION_OBSERVE downgrades to watching.
 *
 * ## Depends on the attack surface module
 *
 * Without its recorded map there is nothing to point at: the shield needs to
 * know which endpoint belongs to which plugin, and that map is built by
 * watching real requests. A site that installed this an hour ago has a thin
 * map, which is a reason to be careful rather than a reason to guess.
 *
 * @since 3.4.0
 */
class Extension_Firewall_Shield extends BaseControllerComponent
{
    /**
     * Raised shields: slug => version they were raised for.
     *
     * @var string
     */
    private const OPTION_STATE = 'f12sec_shield_state';

    /** Seen, nothing refused. Reachable only by a filter downgrading. */
    public const DECISION_OBSERVE = 'observe';

    /** Refused. What a raised shield does unless something says otherwise. */
    public const DECISION_BLOCK = 'block';

    /**
     * Register the shield.
     *
     * @return void
     */
    public function on_init(): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        // Priority 4: straight after the firewall, and before init — so before
        // rest_api_init and before the AJAX dispatch, which is where a
        // vulnerable handler would run.
        add_action('plugins_loaded', [$this, 'inspect_request'], 4);
    }

    /**
     * Whether the module should run at all.
     *
     * @return bool
     */
    private function is_enabled(): bool
    {
        if (defined('F12_SECURITY_SAFE_MODE') && F12_SECURITY_SAFE_MODE) {
            return false;
        }

        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        return !empty($settings['firewall_shield_enabled'])
            && $app->is_module_enabled('firewall');
    }

    /**
     * Decide about the request in flight.
     *
     * @return void
     */
    public function inspect_request(): void
    {
        try {
            // An administrator is never refused, whatever kind of request this
            // is. The firewall learned this the expensive way: `is_admin()`
            // only covers wp-admin page loads, so a REST call from an
            // administrator was filtered like anyone else's and a 403 took away
            // the screen that would have switched the thing off. Somebody who
            // has taken over an administrator account can install a plugin
            // anyway, so refusing their requests buys nothing worth that.
            if (is_user_logged_in() && current_user_can('manage_options')) {
                return;
            }

            if (TrustedIPs::is_current_request_trusted()) {
                return;
            }

            if (ServiceAllowlist::is_current_request_allowed()) {
                return;
            }

            $target = $this->target_of_request();

            if (null === $target) {
                return;
            }

            $plugin = $this->plugin_behind($target);

            // No map entry means no idea whose endpoint this is. A shield
            // raised on a guess is the failure mode this module cannot afford.
            if ('' === $plugin) {
                return;
            }

            if (!$this->is_shielded($plugin)) {
                return;
            }

            $context = [
                'plugin'   => $plugin,
                'endpoint' => $target['id'],
                'kind'     => $target['kind'],
            ];

            /**
             * What to do about a request to a shielded plugin's open endpoint.
             *
             * The default refuses: an operator who raised a shield was told
             * the endpoints stop answering, and until 3.5.2 they did not.
             *
             * Returning 'observe' downgrades to watching — which is what a
             * surgical Pro rule does once it has decided this particular
             * request is not the exploit.
             *
             * @since 3.4.0
             * @since 3.5.2 Default changed from 'observe' to 'block'.
             *
             * @param string $decision Default 'block'.
             * @param array  $context  plugin, endpoint, kind.
             */
            $decision = apply_filters('forge12_security/shield/decision', self::DECISION_BLOCK, $context);

            if (self::DECISION_BLOCK === $decision) {
                $this->refuse($context);

                return;
            }

            $this->observe($context);
        } catch (\Throwable $e) {
            // Fail open. This module can take a site down; nothing in it may
            // do so by accident.
            $this->note_failure($e);
        }
    }

    /**
     * Which endpoint is this request for?
     *
     * @return array{kind: string, id: string, namespace: string}|null
     */
    private function target_of_request(): ?array
    {
        // The path the web server resolves, decoded once, and the route
        // WordPress dispatches, both from RequestInput, which answers those
        // two questions for every rule the same way. Until 3.11.5 the raw URI
        // was searched for substrings, so the query could name an endpoint the
        // path did not address, and /wp-admin/admin-%61jax.php or
        // /wp-json/%76uln/v1 reached the handler the shield was raised over.
        $path = self::fold(RequestInput::path());

        // admin-ajax.php names its action in the request itself. Its path is
        // asked for rather than written down: wp-admin is not always at the
        // root of a domain, and a comparison against a literal is a
        // comparison that never matches on an installation in a
        // subdirectory.
        $ajax_path = self::fold((string) (wp_parse_url(admin_url('admin-ajax.php'), PHP_URL_PATH) ?: ''));

        // The file itself, or the file with path info behind it — Apache
        // serves /wp-admin/admin-ajax.php/anything as admin-ajax.php. And
        // whatever the URI says: admin-ajax.php defines DOING_AJAX before
        // WordPress loads, so wp_doing_ajax() names the script that runs.
        $is_ajax_path = '/' !== $ajax_path && ($path === $ajax_path || str_starts_with($path, $ajax_path . '/'));

        if ($is_ajax_path || wp_doing_ajax()) {
            // Read to find out which endpoint is being addressed, nothing
            // more. This runs before the handler and decides whether the
            // request may proceed at all; a nonce check here would refuse
            // every legitimate anonymous AJAX call on the site.
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- identifying the target endpoint, not processing form data.
            $action = isset($_REQUEST['action']) ? sanitize_key(wp_unslash($_REQUEST['action'])) : '';

            return '' === $action ? null : ['kind' => 'ajax', 'id' => $action, 'namespace' => ''];
        }

        $namespace = self::rest_namespace(RequestInput::rest_route());

        if ('' !== $namespace) {
            return ['kind' => 'rest', 'id' => $namespace, 'namespace' => $namespace];
        }

        return null;
    }

    /**
     * A path folded for comparison: single slashes, lower case.
     *
     * Decoding is RequestInput's job and happens once, as on the server.
     * Folded here because the comparison has to hold on every host: a
     * case-insensitive file system serves Admin-Ajax.php, and a web server
     * serves /wp-admin//admin-ajax.php as admin-ajax.php.
     *
     * @param string $path A decoded URL path.
     * @return string
     * @since  3.11.5
     */
    private static function fold(string $path): string
    {
        $path = (string) preg_replace('~[/\\\\]+~', '/', $path);

        return strtolower('/' . ltrim($path, '/'));
    }

    /**
     * The REST namespace a route belongs to.
     *
     * The route is the one WordPress dispatches (RequestInput::rest_route()),
     * so both spellings are covered — /wp-json/wc/store/… and
     * ?rest_route=/wc/store/… — in WordPress' own order: a rest_route
     * parameter, posted or in the query, decides over the path, and a
     * /wp-json/ written into the query addresses nothing.
     *
     * @param string $route The route, e.g. '/wc/store/cart', or ''.
     * @return string Namespace like "wc/store", or ''.
     */
    private static function rest_namespace(string $route): string
    {
        if ('' === $route) {
            return '';
        }

        $parts = array_values(array_filter(explode('/', self::fold($route))));

        if ([] === $parts) {
            return '';
        }

        // A namespace is "vendor/v1"; a few are a single segment.
        return isset($parts[1]) && preg_match('~^v?\d~i', $parts[1])
            ? $parts[0] . '/' . $parts[1]
            : $parts[0];
    }

    /**
     * Whose endpoint is this, according to the recorded surface?
     *
     * @param array $target What the request addresses.
     * @return string Plugin directory, or '' when the map cannot say.
     */
    private function plugin_behind(array $target): string
    {
        $surface = $this->get_controller()->get_app()
            ->get_controller(ControllerScanner::class)
            ->get_extension('attack_surface');

        if (!$surface instanceof Extension_Scanner_AttackSurface) {
            return '';
        }

        $entries = $surface->get_report()['entries'];

        if ('ajax' === $target['kind']) {
            $entry = $entries['AJAX ' . $target['id']] ?? null;

            return $this->owner_of($entry);
        }

        // REST entries are keyed "REST <METHODS> /<namespace>/<route>".
        foreach ($entries as $key => $entry) {
            if (0 !== strpos((string) $key, 'REST ')) {
                continue;
            }

            // Both sides in lower case: the namespace of the request is
            // folded, and the REST server would dispatch either spelling.
            if (str_contains(strtolower((string) $key), '/' . $target['namespace'] . '/')) {
                $owner = $this->owner_of($entry);

                if ('' !== $owner) {
                    return $owner;
                }
            }
        }

        return '';
    }

    /**
     * The plugin named by a surface entry, if it names one worth acting on.
     *
     * @param mixed $entry A surface entry.
     * @return string
     */
    private function owner_of(mixed $entry): string
    {
        if (!is_array($entry)) {
            return '';
        }

        $plugin = (string) ($entry['plugin'] ?? '');

        // "unbekannt" and core are both reasons not to raise anything.
        return in_array($plugin, ['', 'unbekannt', 'wordpress-core'], true) ? '' : $plugin;
    }

    /**
     * Is a shield up for this plugin, and does it still apply?
     *
     * A shield is raised for the version that was vulnerable. The moment the
     * installed version differs, it lifts itself — nobody has to remember to
     * take it down, and an update is never punished by a shield that outlived
     * the reason for it.
     *
     * @param string $plugin Plugin directory.
     * @return bool
     */
    private function is_shielded(string $plugin): bool
    {
        $state = get_option(self::OPTION_STATE, []);

        if (!is_array($state) || !isset($state[$plugin]['version'])) {
            return false;
        }

        $installed = $this->installed_version($plugin);

        if ('' === $installed || $installed !== (string) $state[$plugin]['version']) {
            $this->lift($plugin, 'updated');

            return false;
        }

        return true;
    }

    /**
     * The version WordPress has on disk for a plugin directory.
     *
     * Read from the plugin status table rather than get_plugins(): this runs on
     * every front-end request, and get_plugins() reads the header of every
     * plugin file on the site.
     *
     * @param string $plugin Plugin directory.
     * @return string
     */
    private function installed_version(string $plugin): string
    {
        global $wpdb;

        $table = $wpdb->prefix . 'f12sec_plugin_status';

        $version = $wpdb->get_var(
            $wpdb->prepare("SELECT installed_version FROM $table WHERE slug = %s LIMIT 1", $plugin)
        );

        return is_string($version) ? $version : '';
    }

    /**
     * Raise a shield for a plugin, for the version that is installed now.
     *
     * @param string $plugin Plugin directory.
     * @return bool Whether a shield is now up.
     */
    public function raise(string $plugin): bool
    {
        $version = $this->installed_version($plugin);

        if ('' === $version) {
            return false;
        }

        $state = get_option(self::OPTION_STATE, []);
        $state = is_array($state) ? $state : [];

        $state[$plugin] = ['version' => $version, 'raised_at' => time()];

        update_option(self::OPTION_STATE, $state, false);

        do_action(
            'forge12_security/log',
            'shield_raised',
            sprintf(
                /* translators: 1: plugin slug, 2: version */
                __('A shield was raised over %1$s %2$s until it is updated.', 'forge12-security'),
                $plugin,
                $version
            ),
            'info',
            ['plugin' => $plugin, 'version' => $version]
        );

        return true;
    }

    /**
     * Take a shield down.
     *
     * @param string $plugin Plugin directory.
     * @param string $why    'updated' or 'operator'.
     * @return void
     */
    public function lift(string $plugin, string $why = 'operator'): void
    {
        $state = get_option(self::OPTION_STATE, []);

        if (!is_array($state) || !isset($state[$plugin])) {
            return;
        }

        unset($state[$plugin]);
        update_option(self::OPTION_STATE, $state, false);

        do_action(
            'forge12_security/log',
            'shield_lifted',
            'updated' === $why
                ? sprintf(
                    /* translators: %s: plugin slug */
                    __('The shield over %s lifted itself: the plugin was updated.', 'forge12-security'),
                    $plugin
                )
                : sprintf(
                    /* translators: %s: plugin slug */
                    __('The shield over %s was taken down.', 'forge12-security'),
                    $plugin
                ),
            'info',
            ['plugin' => $plugin, 'reason' => $why]
        );
    }

    /**
     * Take every shield down at once.
     *
     * The way out when something is wrong and nobody wants to work out which
     * shield is responsible.
     *
     * @return int How many were up.
     */
    public function lift_all(): int
    {
        $state = get_option(self::OPTION_STATE, []);
        $count = is_array($state) ? count($state) : 0;

        delete_option(self::OPTION_STATE);

        if ($count > 0) {
            do_action(
                'forge12_security/log',
                'shield_lifted',
                sprintf(
                    /* translators: %d: number of shields */
                    _n('%d shield was taken down at once.', '%d shields were taken down at once.', $count, 'forge12-security'),
                    $count
                ),
                'info',
                ['reason' => 'panic']
            );
        }

        return $count;
    }

    /**
     * Note that somebody tried a shielded endpoint, without refusing them.
     *
     * @param array $context What was seen.
     * @return void
     */
    private function observe(array $context): void
    {
        $key = 'f12sec_shield_seen_' . md5($context['plugin'] . '|' . $context['endpoint']);

        if (get_transient($key)) {
            return;
        }

        set_transient($key, 1, HOUR_IN_SECONDS);

        do_action(
            'forge12_security/log',
            'shield_observed',
            sprintf(
                /* translators: 1: endpoint, 2: plugin slug */
                __('An unauthenticated request reached %1$s of the vulnerable plugin %2$s.', 'forge12-security'),
                $context['endpoint'],
                $context['plugin']
            ),
            'medium',
            array_merge($context, ['would_block' => true])
        );
    }

    /**
     * Refuse the request, and say enough that somebody can undo it.
     *
     * @param array $context What was refused.
     * @return void
     */
    private function refuse(array $context): void
    {
        do_action(
            'forge12_security/log',
            'shield_blocked',
            sprintf(
                /* translators: 1: endpoint, 2: plugin slug */
                __('Refused: %1$s of the vulnerable plugin %2$s.', 'forge12-security'),
                $context['endpoint'],
                $context['plugin']
            ),
            'high',
            array_merge($context, [
                'would_block' => true,
                'module'      => 'shield',
                'setting'     => 'firewall_shield_enabled',
            ])
        );

        $this->send_refusal($context);
    }

    /**
     * Answer 403 and stop.
     *
     * Separated so a test can watch the decision without the process ending.
     *
     * @param array $context What was refused.
     * @return void
     */
    protected function send_refusal(array $context): void
    {
        status_header(403);
        nocache_headers();

        wp_die(
            esc_html(sprintf(
                /* translators: %s: plugin slug */
                __('This request was refused because %s has a published security vulnerability and no update is installed yet. The site owner can lift this under Firewall.', 'forge12-security'),
                $context['plugin']
            )),
            esc_html__('Request refused', 'forge12-security'),
            ['response' => 403]
        );
    }

    /**
     * Record that the shield itself broke, at most once an hour.
     *
     * @param \Throwable $e What went wrong.
     * @return void
     */
    private function note_failure(\Throwable $e): void
    {
        if (get_transient('f12sec_shield_failed')) {
            return;
        }

        set_transient('f12sec_shield_failed', 1, HOUR_IN_SECONDS);

        do_action(
            'forge12_security/log',
            'shield_error',
            sprintf(
                /* translators: %s: error message */
                __('The shield failed and let the request through: %s', 'forge12-security'),
                $e->getMessage()
            ),
            'low',
            ['exception' => get_class($e)]
        );
    }

    /**
     * Which shields are up, for the REST layer and the tests.
     *
     * @return array<string, array{version: string, raised_at: int}>
     */
    public function get_state(): array
    {
        $state = get_option(self::OPTION_STATE, []);

        return is_array($state) ? $state : [];
    }

    /**
     * Take everything down and forget it.
     *
     * @return void
     */
    public function reset(): void
    {
        delete_option(self::OPTION_STATE);
    }
}

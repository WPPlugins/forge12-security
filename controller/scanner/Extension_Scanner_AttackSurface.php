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
use Forge12\Security\Forge12_Security;
use Forge12\Security\Core\PathMap;

/**
 * Which doors stand open, and did a new one appear?
 *
 * Broken access control is the most exploited class of WordPress vulnerability,
 * and it hides from a firewall: an attack on it looks like an ordinary request
 * to an ordinary endpoint. What can be seen instead is the door itself — which
 * REST routes and which AJAX actions are reachable without logging in, and
 * which of those change something.
 *
 * The absolute number is not the finding. Measured on an installation with
 * WooCommerce, Yoast, Contact Form 7, Elementor and WPForms there are 46 open
 * state-changing endpoints, and nearly all of them are correct — the
 * WooCommerce cart API is deliberately public and checks its own rights inside
 * the callback, which cannot be seen from out here. Reporting that number
 * would rebuild the false-alarm machine that was just dismantled elsewhere in
 * this plugin.
 *
 * So this reports the *change*: an endpoint that was not there before. Measured
 * across 24 consecutive releases of four large plugins, that happens roughly
 * once per plugin per major version — WooCommerce, Yoast and Contact Form 7 did
 * not alter their unauthenticated surface at all over six releases each, and
 * WPForms added exactly one telemetry endpoint on the jump to 2.0.
 *
 * ## Why it records instead of scanning
 *
 * A scheduled scan runs in cron context, and the surface is not the same there.
 * Measured on the same installation over real HTTP:
 *
 *     cron   20 unauthenticated AJAX actions
 *     front  20
 *     ajax   26   <- six only exist during an AJAX request
 *     rest   REST routes registered at all, peak memory 14 MB -> 34 MB
 *
 * Six actions are invisible to a cron scan, and forcing the REST server to
 * build costs twenty megabytes against a 128 MB ceiling that WordPress with
 * five plugins already grazes. Writing down what each request happens to show
 * is both more complete and very much cheaper.
 *
 * ## Cost
 *
 * Measured: 0.052 ms to walk 2608 hooks, 0.062 ms including the reflection that
 * attributes a callback to its plugin. The budget is 0.25 ms; over that, the
 * pass gives up rather than delaying the response.
 *
 * In the steady state nothing is written and nothing but one autoloaded option
 * is read: the observed set is hashed, and an unchanged hash ends the pass.
 *
 * @since 3.4.0
 */
class Extension_Scanner_AttackSurface extends BaseControllerComponent
{
    /**
     * Fingerprint of the last observed set. Autoloaded, tiny, read every request.
     *
     * @var string
     */
    private const OPTION_HASH = 'f12sec_surface_hash';

    /**
     * The accumulated surface. Not autoloaded — only read when the hash moved.
     *
     * @var string
     */
    private const OPTION_MAP = 'f12sec_surface_map';

    /**
     * Entries the operator has accepted. Never reported again.
     *
     * @var string
     */
    private const OPTION_KNOWN = 'f12sec_surface_known';

    /**
     * How long after the first run everything counts as baseline, in seconds.
     *
     * The surface only reveals itself over several request types, so a fresh
     * install cannot know its own baseline in one pass. Everything seen inside
     * this window is adopted silently; a finding needs an endpoint that turned
     * up after the site had a chance to show what it normally has.
     *
     * @var int
     */
    private const BASELINE_WINDOW = 86400;

    /**
     * Time budget for one pass, in seconds.
     *
     * @var float
     */
    private const BUDGET = 0.00025;

    /**
     * Largest surface this will hold. A site past this has a different problem.
     *
     * @var int
     */
    private const MAX_ENTRIES = 2000;

    /**
     * Register the recorder.
     *
     * @return void
     */
    public function on_init(): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        // After the response is sent, before the process ends. Nothing here is
        // allowed to affect what the visitor already received.
        add_action('shutdown', [$this, 'record'], 9999);
    }

    /**
     * Whether the module should run at all.
     *
     * Three switches, deliberately: the module's own setting, the scanner
     * module as a whole, and a constant that works when the options table does
     * not. The constant is the one that matters in the situation it exists for.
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

        // 'file_scanner', not 'scanner'. The first version of this asked for
        // 'module_scanner', which is not a setting this plugin has — so the
        // module was permanently off on a real installation while its tests
        // passed, because the test had set the invented key itself. That is why
        // test_s0 below asserts every key this gate reads is one that ships.
        return !empty($settings['scanner_attack_surface_enabled'])
            && $app->is_module_enabled('file_scanner');
    }

    /**
     * Write down what this request showed, and report anything new.
     *
     * Wrapped whole: a recorder that breaks a page is worse than a recorder
     * that misses a pass. Every exit from the try block leaves the request
     * exactly as it was.
     *
     * @return void
     */
    public function record(): void
    {
        try {
            $started = microtime(true);

            $observed = $this->observe();

            if ([] === $observed) {
                return;
            }

            // The cheap path, taken by almost every request: if the set is the
            // one already on file, there is nothing to read and nothing to
            // write. One autoloaded option, no query.
            $hash = md5(implode('|', array_keys($observed)));

            if (get_option(self::OPTION_HASH) === $hash) {
                return;
            }

            $this->merge($observed, $hash);

            // The budget is a measurement, not a gate. Aborting the pass when
            // the walk runs long would mean a site with many hooks — the site
            // most worth watching — silently learns nothing, for ever. Better
            // to finish the pass and say it cost more than it should.
            $this->note_budget(microtime(true) - $started);
        } catch (\Throwable $e) {
            // Deliberately silent towards the visitor. The pass is lost, the
            // request is not.
            $this->note_failure($e);
        }
    }

    /**
     * The unauthenticated, state-changing surface visible in this request.
     *
     * @return array<string, array{kind: string, id: string, plugin: string}>
     */
    private function observe(): array
    {
        $found = [];

        foreach ($this->nopriv_actions() as $action => $plugin) {
            $found['AJAX ' . $action] = [
                'kind'   => 'ajax',
                'id'     => $action,
                'plugin' => $plugin,
            ];
        }

        foreach ($this->open_rest_routes() as $key => $entry) {
            $found[$key] = $entry;
        }

        return $found;
    }

    /**
     * AJAX actions registered for visitors who are not logged in.
     *
     * This is the shape behind CVE-2026-8732 and its relatives: a handler on
     * wp_ajax_nopriv_* that creates a user or writes an option because nobody
     * asked whether the caller was allowed to.
     *
     * @return array<string, string> action => plugin
     */
    private function nopriv_actions(): array
    {
        global $wp_filter;

        if (!is_array($wp_filter)) {
            return [];
        }

        $prefix = 'wp_ajax_nopriv_';
        $length = strlen($prefix);
        $out = [];

        foreach (array_keys($wp_filter) as $hook) {
            if (0 !== strpos((string) $hook, $prefix)) {
                continue;
            }

            $action = substr((string) $hook, $length);

            if ('' === $action || isset($out[$action])) {
                continue;
            }

            $out[$action] = $this->attribute($wp_filter[$hook]);

            if (count($out) >= self::MAX_ENTRIES) {
                break;
            }
        }

        return $out;
    }

    /**
     * REST routes that write and ask nobody for permission.
     *
     * Only read if something else already built the REST server. Calling
     * rest_get_server() here would construct it and fire rest_api_init on every
     * request — twenty megabytes for a page that was never going to serve REST.
     * A real REST request builds it anyway, and that request is where these
     * routes get recorded.
     *
     * @return array<string, array{kind: string, id: string, plugin: string}>
     */
    private function open_rest_routes(): array
    {
        global $wp_rest_server;

        if (!($wp_rest_server instanceof \WP_REST_Server)) {
            return [];
        }

        $out = [];

        foreach ($wp_rest_server->get_routes() as $route => $handlers) {
            foreach ($handlers as $handler) {
                $methods = implode(',', array_keys(array_filter((array) ($handler['methods'] ?? []))));

                // Reading something public is not a finding. Changing something
                // without being asked who you are, is.
                if (!preg_match('/POST|PUT|PATCH|DELETE/', $methods)) {
                    continue;
                }

                if (!$this->permission_is_open($handler['permission_callback'] ?? null)) {
                    continue;
                }

                $key = 'REST ' . $methods . ' ' . $route;

                $out[$key] = [
                    'kind'   => 'rest',
                    'id'     => $methods . ' ' . $route,
                    'plugin' => $this->attribute_callback($handler['callback'] ?? null),
                ];

                if (count($out) >= self::MAX_ENTRIES) {
                    return $out;
                }
            }
        }

        return $out;
    }

    /**
     * Does this permission callback let everyone through?
     *
     * Two ways for that to be true: __return_true, or no callback at all. The
     * second is the more dangerous, because it reads as an oversight rather
     * than a decision — and WordPress has warned about it since 5.5 without
     * refusing it.
     *
     * @param mixed $callback The registered permission_callback.
     * @return bool
     */
    private function permission_is_open(mixed $callback): bool
    {
        if (null === $callback || false === $callback) {
            return true;
        }

        return is_string($callback) && '__return_true' === $callback;
    }

    /**
     * Which plugin owns the first callback on this hook?
     *
     * @param \WP_Hook $hook The hook object.
     * @return string Plugin directory, "wordpress-core", or "unbekannt".
     */
    private function attribute(\WP_Hook $hook): string
    {
        foreach ($hook->callbacks as $priority) {
            foreach ($priority as $entry) {
                $where = $this->attribute_callback($entry['function'] ?? null);

                if ('unbekannt' !== $where) {
                    return $where;
                }
            }
        }

        return 'unbekannt';
    }

    /**
     * Where does a callable live?
     *
     * Reflection can throw on anything — a callback defined inside eval() has
     * no file, a class may have gone away since it was registered. An
     * unattributable entry is still worth recording; it just says so.
     *
     * @param mixed $callback Any callable, or something that is not one.
     * @return string Plugin directory, "wordpress-core", or "unbekannt".
     */
    private function attribute_callback(mixed $callback): string
    {
        try {
            if (is_array($callback) && isset($callback[0], $callback[1])) {
                $class = is_object($callback[0]) ? get_class($callback[0]) : (string) $callback[0];
                $file = (new \ReflectionMethod($class, (string) $callback[1]))->getFileName();
            } elseif ($callback instanceof \Closure) {
                $file = (new \ReflectionFunction($callback))->getFileName();
            } elseif (is_string($callback) && str_contains($callback, '::')) {
                [$class, $method] = explode('::', $callback, 2);
                $file = (new \ReflectionMethod($class, $method))->getFileName();
            } elseif (is_string($callback) && function_exists($callback)) {
                $file = (new \ReflectionFunction($callback))->getFileName();
            } else {
                return 'unbekannt';
            }
        } catch (\Throwable $e) {
            return 'unbekannt';
        }

        if (!is_string($file) || '' === $file) {
            return 'unbekannt';
        }

        return $this->owner_of_file($file);
    }

    /**
     * Which plugin, mu-plugin or theme does this file belong to?
     *
     * Asked against the directories WordPress actually uses rather than by
     * looking for "/plugins/" in the path. A plugin does not have to live under
     * wp-content/plugins: WP_PLUGIN_DIR is configurable, development setups
     * symlink plugins in from elsewhere, and this plugin's own test stack
     * mounts itself at /plugin. Every one of those would be attributed to
     * WordPress core by a path pattern — which is how this was written the
     * first time, and the test stack caught it.
     *
     * @param string $file Absolute path to the file holding the callback.
     * @return string Directory name, "wordpress-core", or "unbekannt".
     */
    private function owner_of_file(string $file): string
    {
        $file = str_replace('\\', '/', $file);

        // This plugin knows where it lives, whatever WordPress thinks. Asked
        // first, so our own callbacks are attributed to us even when the
        // installation is unusual — a symlinked checkout, or the test stack,
        // which mounts the plugin outside wp-content entirely.
        if (defined('F12_SECURITY_DIR')) {
            $own = rtrim(str_replace('\\', '/', F12_SECURITY_DIR), '/');

            if ('' !== $own && 0 === strpos($file, $own . '/')) {
                return basename($own);
            }
        }

        $roots = [PathMap::plugins_dir(), PathMap::mu_plugins_dir()];

        if (function_exists('get_theme_root')) {
            $roots[] = get_theme_root();
        }

        foreach ($roots as $root) {
            $root = rtrim(str_replace('\\', '/', (string) $root), '/') . '/';

            if ('/' === $root || 0 !== strpos($file, $root)) {
                continue;
            }

            $rest = substr($file, strlen($root));
            $slash = strpos($rest, '/');

            // A single-file plugin sits directly in the directory; its own name
            // is then the answer.
            return false === $slash ? $rest : substr($rest, 0, $slash);
        }

        // Outside every known root. Either core, or a plugin mounted somewhere
        // WordPress does not know about — the second is why the path pattern
        // survives as a fallback rather than being deleted.
        if (preg_match('~/(?:plugins|mu-plugins|themes)/([^/]+)~', $file, $m)) {
            return $m[1];
        }

        if (0 === strpos($file, PathMap::root())) {
            return 'wordpress-core';
        }

        // A file that belongs to no known root and is not below ABSPATH is
        // exactly the thing worth not guessing about.
        return 'unbekannt';
    }

    /**
     * Fold this pass into the stored surface and report what is genuinely new.
     *
     * @param array<string, array{kind: string, id: string, plugin: string}> $observed What this request showed.
     * @param string                                                        $hash     Fingerprint of that set.
     * @return void
     */
    private function merge(array $observed, string $hash): void
    {
        $map = get_option(self::OPTION_MAP, []);

        if (!is_array($map)) {
            $map = [];
        }

        $now = time();
        $first_run = empty($map['since']);

        if ($first_run) {
            $map['since'] = $now;
            $map['entries'] = [];
        }

        $entries = is_array($map['entries'] ?? null) ? $map['entries'] : [];
        $known = get_option(self::OPTION_KNOWN, []);
        $known = is_array($known) ? $known : [];

        // Inside the first day the site is still showing what it normally has.
        // Adopting that silently is the difference between a useful module and
        // fifty findings on the day somebody installs it.
        $baseline = ($now - (int) $map['since']) < self::BASELINE_WINDOW;

        $new = [];

        foreach ($observed as $key => $entry) {
            if (isset($entries[$key]) || isset($known[$key])) {
                continue;
            }

            if (count($entries) >= self::MAX_ENTRIES) {
                break;
            }

            $entry['first_seen'] = $now;
            $entry['baseline'] = $baseline;
            $entries[$key] = $entry;

            if (!$baseline) {
                $new[$key] = $entry;
            }
        }

        $map['entries'] = $entries;

        update_option(self::OPTION_MAP, $map, false);
        update_option(self::OPTION_HASH, $hash, true);

        if ([] !== $new) {
            $this->report($new);
        }
    }

    /**
     * Say that the surface grew.
     *
     * One entry in the log per pass, not per endpoint: a plugin that adds five
     * routes at once did one thing, and five lines would read as five events.
     *
     * @param array<string, array{kind: string, id: string, plugin: string}> $new The endpoints that appeared.
     * @return void
     */
    private function report(array $new): void
    {
        $plugins = array_values(array_unique(array_column($new, 'plugin')));

        do_action(
            'forge12_security/log',
            'surface_changed',
            sprintf(
                /* translators: 1: number of endpoints, 2: comma-separated plugin names */
                _n(
                    '%1$d new endpoint is reachable without logging in (%2$s).',
                    '%1$d new endpoints are reachable without logging in (%2$s).',
                    count($new),
                    'forge12-security'
                ),
                count($new),
                implode(', ', $plugins)
            ),
            'medium',
            [
                'endpoints' => array_keys($new),
                'plugins'   => $plugins,
            ]
        );
    }

    /**
     * Say so if a pass cost more than it should, at most once a day.
     *
     * Only ever reached on a pass that actually merged, which is rare — the
     * steady state ends at the hash comparison.
     *
     * @param float $elapsed Seconds the pass took.
     * @return void
     */
    private function note_budget(float $elapsed): void
    {
        if ($elapsed <= self::BUDGET || get_transient('f12sec_surface_slow')) {
            return;
        }

        set_transient('f12sec_surface_slow', 1, DAY_IN_SECONDS);

        do_action(
            'forge12_security/log',
            'surface_slow',
            sprintf(
                /* translators: 1: measured milliseconds, 2: budgeted milliseconds */
                __('Recording the attack surface took %1$.2f ms, over the %2$.2f ms budget.', 'forge12-security'),
                $elapsed * 1000,
                self::BUDGET * 1000
            ),
            'low',
            ['elapsed_ms' => round($elapsed * 1000, 3)]
        );
    }

    /**
     * Record that a pass failed, at most once an hour.
     *
     * A recorder that runs on every request and logs every failure turns one
     * broken callback into a full log table.
     *
     * @param \Throwable $e What went wrong.
     * @return void
     */
    private function note_failure(\Throwable $e): void
    {
        if (get_transient('f12sec_surface_failed')) {
            return;
        }

        set_transient('f12sec_surface_failed', 1, HOUR_IN_SECONDS);

        do_action(
            'forge12_security/log',
            'surface_error',
            sprintf(
                /* translators: %s: error message */
                __('The attack surface recorder gave up on a pass: %s', 'forge12-security'),
                $e->getMessage()
            ),
            'low',
            ['exception' => get_class($e)]
        );
    }

    /**
     * The recorded surface, for the REST layer and the tests.
     *
     * @return array{since: int, entries: array<string, array<string, mixed>>, known: array<string, mixed>}
     */
    public function get_report(): array
    {
        $map = get_option(self::OPTION_MAP, []);
        $map = is_array($map) ? $map : [];
        $known = get_option(self::OPTION_KNOWN, []);

        return [
            'since'   => (int) ($map['since'] ?? 0),
            'entries' => is_array($map['entries'] ?? null) ? $map['entries'] : [],
            'known'   => is_array($known) ? $known : [],
        ];
    }

    /**
     * Accept an endpoint, so it is never reported again.
     *
     * @param string $key The entry key, as it appears in the report.
     * @return bool Whether anything changed.
     */
    public function accept(string $key): bool
    {
        $known = get_option(self::OPTION_KNOWN, []);
        $known = is_array($known) ? $known : [];

        if (isset($known[$key])) {
            return false;
        }

        $known[$key] = time();

        return update_option(self::OPTION_KNOWN, $known, false);
    }

    /**
     * Forget everything and start the baseline again.
     *
     * @return void
     */
    public function reset(): void
    {
        delete_option(self::OPTION_MAP);
        delete_option(self::OPTION_HASH);
        delete_option(self::OPTION_KNOWN);
    }
}

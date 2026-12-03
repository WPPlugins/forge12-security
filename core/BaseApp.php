<?php

/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Abstract base application class that bootstraps managers and components.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
abstract class BaseApp extends BaseObject
{
    protected array $props = [];
    protected array $manager = [];
    protected array $controller = [];

    /**
     * Initialize the application and register the plugins_loaded hook.
     *
     * @since 1.0.0
     */
    public function __construct()
    {
        parent::__construct();

        add_action('plugins_loaded', [$this, 'after_plugins_loaded'], 1);
    }

    /**
     * Log an error message when WP_DEBUG and WP_DEBUG_LOG are enabled.
     *
     * @param array|string $message The message or array to log.
     * @return void
     * @since 1.0.0
     */
    public function error(array|string $message): void
    {
        if (defined('WP_DEBUG') && WP_DEBUG && defined('WP_DEBUG_LOG') && WP_DEBUG_LOG) {
            if (is_array($message)) {
                $message = (string) wp_json_encode($message);
            }
            // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Debug logging behind WP_DEBUG check.
            error_log('[Forge12 Security] ' . $message);
        }
    }

    /**
     * Callback executed after all plugins are loaded. Runs upgrade checks,
     * initialization, manager setup, and component loading.
     *
     * @return void
     * @since 1.0.0
     */
    public function after_plugins_loaded(): void
    {
        $this->load_textdomain();
        $this->maybe_upgrade();
        $this->on_init();
        $this->init_manager();
        $this->init_components();
    }

    /**
     * Load the translations.
     *
     * Nothing called this until 3.3.45, which meant every __() in the plugin
     * returned its English source string no matter what sat in languages/ —
     * a shipped German .po that could never be reached. It runs before
     * on_init() because controllers build their labels as they are
     * constructed, and a string translated after it has already been assigned
     * to a property stays English.
     *
     * It also settles the question for a locale that has no catalogue at all.
     * The firewall answers on plugins_loaded by design, so that a refused
     * request never reaches WordPress, and composing its block page calls
     * __(). Since WordPress 6.7 every such call before `init` sends WordPress
     * off to look for a catalogue and writes "Translation loading was
     * triggered too early" to the log when it does — three lines per refused
     * request on an English installation, forever, because the answer it is
     * looking for does not exist. Recording that answer once stops the
     * question being asked; output is unchanged either way.
     *
     * The return value of load_plugin_textdomain() is deliberately ignored.
     * Since 6.7 that function only files the path away for later and returns
     * true unconditionally — true there means "path noted", never "catalogue
     * loaded", and reading it as the latter is how this went unfixed through
     * two releases. The registry is asked instead, because it is the thing
     * that actually knows.
     *
     * @return void
     * @since 3.3.45
     */
    protected function load_textdomain(): void
    {
        $domain = (string) ($this->props['text_domain'] ?? '');

        if ('' === $domain) {
            return;
        }

        global $l10n, $wp_textdomain_registry;

        load_plugin_textdomain(
            $domain,
            false,
            dirname(plugin_basename($this->props['file'] ?? __FILE__)) . '/languages'
        );

        if (isset($l10n[$domain])) {
            return;
        }

        $locale = determine_locale();
        $path = $wp_textdomain_registry instanceof \WP_Textdomain_Registry
            ? $wp_textdomain_registry->get($domain, $locale)
            : false;

        if (false !== $path) {
            // A catalogue exists for this locale, so read it here and now.
            // load_textdomain() fills $l10n directly and says nothing; only
            // the just-in-time detour below it complains.
            load_textdomain($domain, $path . $domain . '-' . $locale . '.mo', $locale);
        }

        // Still nothing: there is no catalogue for this locale and there never
        // will be. Record that, so no later __() has to go looking again.
        //
        // This writes one entry of the core global $l10n, for this plugin's
        // own text domain only, and only with the empty catalogue WordPress
        // itself uses for "no translation" (get_translations_for_domain()
        // hands out the same NOOP_Translations). No other domain is touched,
        // nothing is overwritten (guarded by isset above), and the output of
        // every __() call is identical with and without it. WordPress has no
        // API for "this domain has no catalogue in this locale"; without the
        // entry each early __() call logs a notice (EarlyTranslationTest).
        if (!isset($l10n[$domain]) && class_exists('NOOP_Translations')) {
            // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- adds the empty catalogue for this plugin's own domain only, see above.
            $l10n[$domain] = new \NOOP_Translations();
        }
    }

    /**
     * Perform upgrade routines if needed. Override in subclasses.
     *
     * @return void
     * @since 1.0.0
     */
    protected function maybe_upgrade(): void
    {
    }

    /**
     * Hook for custom initialization logic. Override in subclasses.
     *
     * @return void
     * @since 1.0.0
     */
    public function on_init(): void
    {
    }

    /**
     * Initialize all managers required by the application.
     *
     * @return void
     * @since 1.0.0
     */
    abstract protected function init_manager(): void;

    /**
     * Retrieve a registered manager by name.
     *
     * @param string $name The manager identifier.
     * @return BaseManager The requested manager instance.
     * @throws \RuntimeException If the manager is not registered.
     * @since 1.0.0
     */
    public function get_manager(string $name): BaseManager
    {
        if (!isset($this->manager[$name])) {
            throw new \RuntimeException(sprintf("Manager %s not found.", esc_attr($name)));
        }

        return $this->manager[$name];
    }

    /**
     * Retrieve a stored application property.
     *
     * @param string $name The property name.
     * @return string|int The property value or an empty string if not set.
     * @since 1.0.0
     */
    public function get_prop(string $name): string|int
    {
        if (!isset($this->props[$name])) {
            return '';
        }
        return $this->props[$name];
    }

    /**
     * Initialize all components required by the application.
     *
     * @return void
     * @since 1.0.0
     */
    abstract protected function init_components(): void;
}

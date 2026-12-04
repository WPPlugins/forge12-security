<?php
/**
 * @formatter:off
 * Plugin Name:       Forge12 Security
 * Description:       Comprehensive WordPress security plugin with firewall, 2FA, file integrity monitoring, malware scanner, rate limiting, and tools to support data protection.
 * Version:           3.11.7
 * Requires at least: 6.2
 * Requires PHP:      8.1
 * Author:            Forge12 Interactive GmbH
 * Author URI:        https://www.forge12.com
 * License:           GPL v2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       forge12-security
 * Domain Path:       /languages
 * @formatter:on
 */

/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security;

if (!defined('ABSPATH')) {
    exit;
}

define('F12_SECURITY_VERSION', '3.11.7');
define('F12_SECURITY_FILE', __FILE__);
define('F12_SECURITY_DIR', plugin_dir_path(__FILE__));
define('F12_SECURITY_URL', plugin_dir_url(__FILE__));
define('F12_SECURITY_BASENAME', plugin_basename(__FILE__));

// Core classes
require_once F12_SECURITY_DIR . 'core/BaseObject.php';
require_once F12_SECURITY_DIR . 'core/BaseApp.php';
require_once F12_SECURITY_DIR . 'core/BaseController.php';
require_once F12_SECURITY_DIR . 'core/BaseControllerComponent.php';
require_once F12_SECURITY_DIR . 'core/BaseManager.php';
require_once F12_SECURITY_DIR . 'core/BaseModel.php';
require_once F12_SECURITY_DIR . 'core/Secret.php';
require_once F12_SECURITY_DIR . 'core/Crypto.php';
require_once F12_SECURITY_DIR . 'core/Reauthentication.php';
require_once F12_SECURITY_DIR . 'core/AtomicTransient.php';
require_once F12_SECURITY_DIR . 'core/FileVault.php';
add_action('admin_init', [\Forge12\Security\Core\FileVault::class, 'migrate_legacy'], 30);
add_action('init', [\Forge12\Security\Core\FileVault::class, 'schedule_migration'], 30);
add_action('f12sec_vault_migrate', [\Forge12\Security\Core\FileVault::class, 'migrate_legacy']);
require_once F12_SECURITY_DIR . 'core/FilesystemHelper.php';
require_once F12_SECURITY_DIR . 'core/PathMap.php';
require_once F12_SECURITY_DIR . 'core/FilesystemModes.php';
require_once F12_SECURITY_DIR . 'core/SensitiveFiles.php';
require_once F12_SECURITY_DIR . 'core/KnownBadFiles.php';
require_once F12_SECURITY_DIR . 'core/KnownArtifacts.php';
require_once F12_SECURITY_DIR . 'core/ReportLevel.php';
require_once F12_SECURITY_DIR . 'core/PrependCleanup.php';
require_once F12_SECURITY_DIR . 'core/ProPresence.php';
require_once F12_SECURITY_DIR . 'core/RequestInput.php';
\Forge12\Security\Core\PrependCleanup::boot();
require_once F12_SECURITY_DIR . 'core/ScanExclusions.php';
require_once F12_SECURITY_DIR . 'core/WriteAccess.php';
require_once F12_SECURITY_DIR . 'core/CronHealth.php';
require_once F12_SECURITY_DIR . 'core/CronHooks.php';
require_once F12_SECURITY_DIR . 'core/UploadsHtaccess.php';
require_once F12_SECURITY_DIR . 'core/CsvCell.php';
require_once F12_SECURITY_DIR . 'core/TrustedIPs.php';
require_once F12_SECURITY_DIR . 'core/TrustedProxies.php';
require_once F12_SECURITY_DIR . 'core/BotVerification.php';
require_once F12_SECURITY_DIR . 'core/LogText.php';
require_once F12_SECURITY_DIR . 'core/ServiceAllowlist.php';
require_once F12_SECURITY_DIR . 'core/BlockPage.php';
require_once F12_SECURITY_DIR . 'core/AlertLabels.php';
require_once F12_SECURITY_DIR . 'core/AlertQueue.php';
require_once F12_SECURITY_DIR . 'core/AlertRecipients.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_Transport.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_Pepper.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_Fingerprint.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_HumanFeatures.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_Queue.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_Status.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_Links.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_Debug.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_Exchange.php';
require_once F12_SECURITY_DIR . 'core/ScannerFeedback.php';
// Answers the filter an add-on can use to collect findings without paths; nothing calls it otherwise.
\Forge12\Security\Core\ScannerFeedback::register();
require_once F12_SECURITY_DIR . 'core/SilentShield_Diagnosis.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_Feed.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_Gate.php';
require_once F12_SECURITY_DIR . 'core/SilentShield_Challenge.php';
require_once F12_SECURITY_DIR . 'core/Challenge_Identity.php';
require_once F12_SECURITY_DIR . 'core/Challenge_Pass.php';
require_once F12_SECURITY_DIR . 'core/Challenge_Attempts.php';
require_once F12_SECURITY_DIR . 'core/Challenge_Exceptions.php';
require_once F12_SECURITY_DIR . 'core/Challenge_Gate.php';
require_once F12_SECURITY_DIR . 'core/Challenge_Requests.php';
require_once F12_SECURITY_DIR . 'core/Challenge_Help.php';
require_once F12_SECURITY_DIR . 'core/Challenge_Tasks.php';
require_once F12_SECURITY_DIR . 'core/MailLayout.php';
require_once F12_SECURITY_DIR . 'core/AlertReport.php';
require_once F12_SECURITY_DIR . 'core/AlertMail.php';
require_once F12_SECURITY_DIR . 'core/ReportData.php';
require_once F12_SECURITY_DIR . 'core/Challenge_Page.php';
require_once F12_SECURITY_DIR . 'core/Challenge_Flow.php';
require_once F12_SECURITY_DIR . 'core/Component.php';

// Manager
require_once F12_SECURITY_DIR . 'manager/ManagerController.php';

// Models
require_once F12_SECURITY_DIR . 'model/Model_IPBlock.php';
require_once F12_SECURITY_DIR . 'model/Model_SecurityLog.php';
require_once F12_SECURITY_DIR . 'model/Model_PluginStatus.php';
require_once F12_SECURITY_DIR . 'model/Model_FirewallRule.php';
require_once F12_SECURITY_DIR . 'model/Model_WAFLearningEntry.php';
require_once F12_SECURITY_DIR . 'model/Model_FileChecksum.php';
require_once F12_SECURITY_DIR . 'model/Model_FileInventory.php';
require_once F12_SECURITY_DIR . 'model/Model_TwoFactorUser.php';
require_once F12_SECURITY_DIR . 'model/Model_RateLimit.php';
require_once F12_SECURITY_DIR . 'model/Model_DatabaseFinding.php';
require_once F12_SECURITY_DIR . 'model/Model_LiveTraffic.php';
require_once F12_SECURITY_DIR . 'model/Model_AIBotHit.php';
require_once F12_SECURITY_DIR . 'model/Model_BotHit.php';
require_once F12_SECURITY_DIR . 'model/Model_RestRoute.php';

// Additional models (FileBackup, DatabaseSnapshot, CountryBlock, IPRange loaded separately)

// Composer autoloader (for 2FA, QR codes, crawler detection)
if (file_exists(F12_SECURITY_DIR . 'vendor/autoload.php')) {
    require_once F12_SECURITY_DIR . 'vendor/autoload.php';
}

use Forge12\Security\Core\BaseApp;
use Forge12\Security\Core\BotVerification;
use Forge12\Security\Core\ScanExclusions;
use Forge12\Security\Core\CronHealth;
use Forge12\Security\Core\BaseController;
use Forge12\Security\Manager\ManagerController;
use Forge12\Security\Controller\ControllerUI;
use Forge12\Security\Controller\ControllerREST;
use Forge12\Security\Controller\ControllerFirewall;
use Forge12\Security\Controller\ControllerLicense;
use Forge12\Security\Controller\ControllerAuth;
use Forge12\Security\Controller\ControllerHardening;
use Forge12\Security\Controller\Extension_Hardening_SilentShieldFeed;
use Forge12\Security\Controller\Extension_Hardening_SilentShieldSignals;
use Forge12\Security\Controller\ControllerScanner;
use Forge12\Security\Controller\ControllerLogging;
use Forge12\Security\Controller\ControllerGDPR;
use Forge12\Security\Model\Model_IPBlock;
use Forge12\Security\Model\Model_SecurityLog;
use Forge12\Security\Model\Model_PluginStatus;
use Forge12\Security\Model\Model_FirewallRule;
use Forge12\Security\Model\Model_WAFLearningEntry;
use Forge12\Security\Model\Model_FileChecksum;
use Forge12\Security\Model\Model_FileInventory;
use Forge12\Security\Model\Model_TwoFactorUser;
use Forge12\Security\Model\Model_RateLimit;
use Forge12\Security\Model\Model_DatabaseFinding;
use Forge12\Security\Model\Model_LiveTraffic;
use Forge12\Security\Model\Model_AIBotHit;
use Forge12\Security\Model\Model_BotHit;
use Forge12\Security\Model\Model_RestRoute;
use Forge12\Security\Controller\Extension_Firewall_WAF;

/**
 * Main plugin class implementing the singleton pattern.
 *
 * Bootstraps the entire Forge12 Security plugin by initializing managers,
 * controllers, database schemas, and plugin lifecycle hooks.
 *
 * @since 1.0.0
 */
class Forge12_Security extends BaseApp
{
    /** @var Forge12_Security|null Singleton instance. */
    private static ?Forge12_Security $instance = null;

    /** @var array<string, BaseController> Registered controller instances. */
    protected array $controllers = [];

    /**
     * Private constructor to enforce singleton pattern.
     */
    private function __construct()
    {
        $this->props = [
            'name'       => 'Forge12 Security',
            'version'    => F12_SECURITY_VERSION,
            'capability' => 'manage_options',
            'text_domain' => 'forge12-security',
            // Needed to resolve languages/ relative to the plugin root.
            // Working it out from BaseApp's own file would point at core/.
            'file'       => F12_SECURITY_FILE,
        ];

        parent::__construct();
    }

    private function __clone()
    {
    }

    /**
     * Get the singleton instance of the plugin.
     *
     * @return Forge12_Security The plugin instance.
     */
    public static function getInstance(): Forge12_Security
    {
        if (self::$instance === null) {
            self::$instance = new static();
        }

        return self::$instance;
    }

    /**
     * Remove the settings the reCAPTCHA integration left behind.
     *
     * Deleting the code was not enough. Stored settings are merged over the
     * defaults, so keys the defaults no longer mention survive in the option
     * and are handed to the admin interface along with everything else — and
     * one of them is a Google secret key, which the interface used to strip by
     * name and, once the name changed, no longer did. Removing the code without
     * removing the data would therefore have printed a customer's secret into
     * the page source of every admin screen.
     *
     * They are worth removing on their own account as well: a key for a service
     * this plugin no longer speaks to is a credential nobody is watching, kept
     * indefinitely, for nothing.
     *
     * @return void
     * @since  3.3.44
     */
    private function forget_recaptcha_settings(): void
    {
        $settings = get_option('f12_security_settings', []);

        if (!is_array($settings)) {
            return;
        }

        $obsolete = [
            'hardening_recaptcha_enabled',
            'hardening_recaptcha_site_key',
            'hardening_recaptcha_secret_key',
            'hardening_recaptcha_threshold',
        ];

        $found = false;

        foreach ($obsolete as $key) {
            if (array_key_exists($key, $settings)) {
                unset($settings[$key]);
                $found = true;
            }
        }

        if ($found) {
            update_option('f12_security_settings', $settings);
        }
    }

    /**
     * Remove the settings of Pro functions that were taken out.
     *
     * Google Safe Browsing and the content scan were removed from Forge12
     * Security Pro, and the switches for them from this plugin. For the same
     * reason as with reCAPTCHA the stored values go too: one of them is an API
     * key for Google, kept for a service nothing here speaks to any more.
     *
     * Not the firewall_404_limit_* keys of Pro's removed 404 limit. Pro carries
     * a switched-on one over into this plugin's 404 limit when it is updated,
     * removes them itself, and this plugin may be updated first.
     *
     * @return void
     */
    private function forget_retired_pro_settings(): void
    {
        $settings = get_option('f12_security_settings', []);

        if (!is_array($settings)) {
            return;
        }

        $obsolete = [
            'safe_browsing_enabled',
            'safe_browsing_api_key',
            'scanner_content_scan',
        ];

        $found = false;

        foreach ($obsolete as $key) {
            if (array_key_exists($key, $settings)) {
                unset($settings[$key]);
                $found = true;
            }
        }

        if ($found) {
            update_option('f12_security_settings', $settings);
        }
    }

    /**
     * Run database schema upgrades when the plugin version changes.
     *
     * @return void
     */
    protected function maybe_upgrade(): void
    {
        // Tables whose definition changed without a version jump in between.
        self::upgrade_revised_schemas();

        $installed_version = get_option('f12_security_version', '0');

        if (version_compare($installed_version, F12_SECURITY_VERSION, '<')) {
            require_once(ABSPATH . 'wp-admin/includes/upgrade.php');

            // Model schemas
            $schemas = [
                Model_IPBlock::get_schema(),
                Model_SecurityLog::get_schema(),
                Model_PluginStatus::get_schema(),
                Model_FirewallRule::get_schema(),
                Model_WAFLearningEntry::get_schema(),
                Model_FileChecksum::get_schema(),
                Model_FileInventory::get_schema(),
                Model_TwoFactorUser::get_schema(),
                Model_RateLimit::get_schema(),
                Model_DatabaseFinding::get_schema(),
                Model_LiveTraffic::get_schema(),
                Model_AIBotHit::get_schema(),
                Model_BotHit::get_schema(),
                Model_RestRoute::get_schema(),
            ];

            // The counter table gains a unique key over (ip_hash, endpoint_type,
            // window_start) in 3.6.2, and dbDelta cannot add one to a table
            // that already holds duplicates — which every installation does,
            // because without the key each request inserted its own row instead
            // of incrementing an existing one. They are throwaway counters with
            // a lifetime of one window, so they are cleared rather than merged.
            self::clear_rate_limit_counters();

            foreach ($schemas as $schema) {
                dbDelta($schema);
            }

            // dbDelta adds columns and indexes but never removes any.
            self::drop_leftover_table_parts();

            $this->forget_recaptcha_settings();
            $this->forget_retired_pro_settings();

            // A login threshold of five counted page views, not attempts, and
            // a two-step 2FA sign-in spends three of them.
            self::widen_untouched_login_rate_limit();

            // Signatures added in a release have to reach installations that
            // are upgrading, not just fresh ones.
            self::seed_firewall_rules();

            // Rows written before 3.3.13 call every plugin that WordPress.org
            // does not host "removed", which is a claim the scan could never
            // support. They would stay wrong until the next scan overwrote
            // them, so they are corrected here.
            self::rename_removed_to_unlisted();

            // Rows written before findings were deduplicated: one per finding
            // per scan, so a daily scan left a year of identical sentences.
            self::collapse_duplicate_findings();

            // Every security event used to be written twice, once under its own
            // name and once with an `audit_security_` prefix.
            self::collapse_duplicate_audit_events();

            // A switch that was renamed keeps the answer its owner gave it.
            self::carry_over_renamed_settings();

            // Firewall and logging timestamps were written in the site's local
            // time and compared against UTC. Both sides speak UTC now, and the
            // rows written before that have to be moved onto the same clock.
            self::shift_firewall_timestamps_to_utc();

            // The scanner, 2FA and crawler tables, for the same reason. They
            // were left out of 3.4.7 because the file scanner reads its own
            // timestamps to decide where to carry on.
            self::shift_scanner_timestamps_to_utc();

            // The observed REST routes, which 3.7.0 added in local time.
            self::shift_rest_route_timestamps_to_utc();

            // Blocks the request limit, the lockout and the decoy URLs wrote before 3.10.0.
            if (version_compare($installed_version, '3.10.1', '<')) {
                self::drop_automatic_ip_blocks();
            }

            // Firewall exceptions written while every pattern saw path and query.
            if (version_compare($installed_version, '3.11.5', '<')) {
                self::mark_legacy_waf_exceptions();
            }

            update_option('f12_security_version', F12_SECURITY_VERSION);
        }
    }

    /**
     * Apply table definitions whose revision is newer than the stored one.
     *
     * dbDelta otherwise runs only on a version jump, and a table built by an
     * earlier build of the same version keeps its old shape: an insert naming
     * a column it lacks fails, and learning mode would record nothing without
     * saying so. The stored revisions are one autoloaded option, so a current
     * installation pays one array lookup per request and no query.
     *
     * A definition that could not be applied (no ALTER privilege, for one) is
     * tried again after an hour rather than on every request.
     *
     * @return void
     * @since  3.11.5
     */
    private static function upgrade_revised_schemas(): void
    {
        $revised = [
            'f12sec_waf_learning' => [
                Model_WAFLearningEntry::SCHEMA_REVISION,
                [Model_WAFLearningEntry::class, 'get_schema'],
                'sources',
            ],
            // A new table: an installation already on this version gets it
            // here, without waiting for the next version jump.
            'f12sec_bot_hits' => [
                Model_BotHit::SCHEMA_REVISION,
                [Model_BotHit::class, 'get_schema'],
                'estimated',
            ],
        ];

        $stored = get_option('f12_security_schema_revisions', []);
        $stored = is_array($stored) ? $stored : [];
        $changed = false;

        foreach ($revised as $table => [$revision, $schema, $column]) {
            if ((int)($stored[$table] ?? 0) >= $revision) {
                continue;
            }

            if (get_transient('f12sec_schema_retry_' . $table)) {
                continue;
            }

            require_once(ABSPATH . 'wp-admin/includes/upgrade.php');
            dbDelta(call_user_func($schema));

            global $wpdb;
            $full = $wpdb->prefix . $table;
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery -- table name composed from the prefix and a literal.
            $present = null !== $wpdb->get_var($wpdb->prepare("SHOW COLUMNS FROM `$full` LIKE %s", $column));

            if ($present) {
                $stored[$table] = $revision;
                $changed = true;
            } else {
                set_transient('f12sec_schema_retry_' . $table, 1, HOUR_IN_SECONDS);
            }
        }

        if ($changed) {
            update_option('f12_security_schema_revisions', $stored, true);
        }
    }

    /**
     * Mark the firewall exceptions written against a parameter before 3.11.5.
     *
     * Since 3.11.5 a pattern without a '?' is compared with the request path
     * only. An exception written earlier against a parameter (`#action=foo#`)
     * would stop holding, and the integration it was made for would be refused
     * after the update. Marked entries are compared with path and query as well.
     * Only patterns containing '=' or '&' are marked; every other one stays
     * matched to the path, see pattern_names_a_parameter().
     * The name is Extension_Firewall_WAF::WHITELIST_LEGACY_KEY; that class is
     * not loaded yet when the upgrade runs.
     *
     * @return void
     * @since  3.11.5
     */
    private static function mark_legacy_waf_exceptions(): void
    {
        $whitelist = get_option('f12sec_waf_whitelist', []);

        if (!is_array($whitelist) || [] === $whitelist) {
            return;
        }

        $changed = false;

        foreach ($whitelist as $index => $entry) {
            if (is_array($entry) && empty($entry['legacy_full_uri']) && self::pattern_names_a_parameter((string) ($entry['url_pattern'] ?? ''))) {
                $whitelist[$index]['legacy_full_uri'] = true;
                $changed = true;
            }
        }

        if ($changed) {
            update_option('f12sec_waf_whitelist', $whitelist);
        }
    }

    /**
     * Whether an exception pattern is recognisably written against the query.
     *
     * Only such a pattern is marked as old: one that names a path without
     * an anchor (`#admin-ajax\.php#`) would, compared with the query as well,
     * let any path through that carries the name as a parameter value.
     *
     * @param string $pattern The stored pattern, with its delimiters.
     * @return bool True when the pattern body contains '=' or '&'.
     * @since  3.11.5
     */
    private static function pattern_names_a_parameter(string $pattern): bool
    {
        if (strlen($pattern) < 2) {
            return false;
        }

        $pairs   = ['(' => ')', '{' => '}', '[' => ']', '<' => '>'];
        $closing = $pairs[$pattern[0]] ?? $pattern[0];
        $end     = strrpos($pattern, $closing);
        $body    = (false !== $end && $end > 0) ? substr($pattern, 1, $end - 1) : $pattern;

        return str_contains($body, '=') || str_contains($body, '&');
    }

    /**
     * Remove the automatic rows from the block list.
     *
     * They would otherwise go on refusing visitors for up to a day after the
     * update that stopped writing them, and the loader of Extended Protection
     * would carry them along.
     *
     * @return void
     * @since  3.10.1
     */
    private static function drop_automatic_ip_blocks(): void
    {
        $deleted = Model_IPBlock::delete_automatic();

        wp_cache_delete('f12sec_ip_blocks', 'forge12-security');

        if ($deleted > 0) {
            // Whoever keeps a copy of the block list (the loader) rewrites it.
            do_action('forge12_security/firewall_data_changed');
        }
    }

    /**
     * Fill the firewall rule table with the shipped default signatures.
     *
     * The WAF returns early on an empty rule set, so an installation whose
     * table was created but never filled inspects every request against
     * nothing. Rules already present are left alone, matched by name — a
     * signature an admin disabled stays disabled.
     *
     * @return void
     * @since 3.3.8
     */
    private static function seed_firewall_rules(): void
    {
        // Both call sites run before the controllers exist, so the class file
        // is not loaded yet.
        require_once F12_SECURITY_DIR . 'controller/firewall/Extension_Firewall_WAF.php';

        Extension_Firewall_WAF::seed_default_rules();

        // Seeding only adds; a signature that shipped too broadly is already in
        // the table under its own name and would never be touched again.
        Extension_Firewall_WAF::replace_overbroad_rules();

        // The rules the pro plugin used to seed from JSON blocked on their own
        // match, because they carried no score. Their coverage is in the
        // default set now, weighted like everything else. Removal runs last so
        // a site is never briefly left without either version.
        Extension_Firewall_WAF::remove_retired_rules();

        // Until 3.7.12 the signature feed stored a second copy of every
        // default rule, and each copy counted. The WAF now checks one row per
        // name either way; this clears the copies out of the rule list.
        Extension_Firewall_WAF::remove_feed_duplicates();
    }

    /**
     * Move firewall and logging timestamps from local time onto UTC.
     *
     * These tables were written with current_time('mysql') — the site's local
     * time — while everything that read them compared against gmdate() or
     * PHP's time(), which are UTC because WordPress puts PHP in UTC. On a site
     * in Berlin the two were two hours apart, and the symptoms were the kind
     * nobody attributes to a clock: "Active blocks: 0" while the firewall was
     * turning people away, a 24-hour panel showing 26 hours, and the whole
     * rate-limit table being deleted on every cleanup run.
     *
     * Only created_at moves. expires_at and window_start were already written
     * with gmdate() and are already UTC; shifting those would break the one
     * pair that was right.
     *
     * The shift uses the offset in force today. Rows written in the other half
     * of the year are an hour out afterwards. That is worth saying plainly: for
     * a log with a ninety-day retention it is a display detail that ages out,
     * and the alternative — leaving two clocks in one column — is worse in a
     * way that does not age out.
     *
     * Public so the migration can be driven from a test. It is idempotent by
     * the guard below, so being callable costs nothing.
     *
     * Guarded by its own option rather than the version number, so that a
     * second upgrade cannot shift the same rows twice.
     *
     * @return void
     * @since 3.4.7
     */
    public static function shift_firewall_timestamps_to_utc(): void
    {
        if (get_option('f12sec_timestamps_utc') === 'done') {
            return;
        }

        global $wpdb;

        $offset = (int) wp_timezone()->getOffset(new \DateTimeImmutable('now'));

        // A site already on UTC has nothing to move, but it still gets the
        // marker — otherwise this runs again on every future upgrade.
        if (0 !== $offset) {
            $tables = [
                $wpdb->prefix . 'f12sec_security_log',
                $wpdb->prefix . 'f12sec_live_traffic',
                $wpdb->prefix . 'f12sec_ip_blocks',
            ];

            foreach ($tables as $table) {
                $exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table));
                if ($exists !== $table) {
                    continue;
                }

                // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix, value is a bound integer.
                $wpdb->query($wpdb->prepare(
                    "UPDATE `$table` SET created_at = DATE_SUB(created_at, INTERVAL %d SECOND)",
                    $offset
                ));
            }
        }

        update_option('f12sec_timestamps_utc', 'done', false);
    }

    /**
     * Move the scanner, 2FA, WAF-learning and crawler timestamps onto UTC.
     *
     * The second half of the change 3.4.7 started. These seven tables were
     * left out of it on purpose: the file scanner reads its own timestamps to
     * decide which files it may skip, so moving them meant touching the walk
     * that carries a scan from one request to the next.
     *
     * That was the one with teeth. `last_scanned` was written in the site's
     * local time and then read with strtotime(), which WordPress puts on UTC —
     * so on a site in Berlin the last scan appeared to have happened two hours
     * in the future, and a file changed during those two hours looked older
     * than the scan and was skipped by the next one. A file altered right
     * after a scan is exactly the case the walk exists for.
     *
     * Only columns PHP writes are moved. `hit_date` in the crawler table is a
     * calendar date, not a moment, and shifting it by an offset of hours would
     * mean nothing; it is written in UTC from now on and the rolling windows
     * that read it always were.
     *
     * The shift uses today's offset, so rows from the other half of the year
     * end up an hour out. For tables whose oldest row is a scan result that
     * the next scan overwrites, that is a display detail that ages out — and
     * the alternative, two clocks in one column, does not.
     *
     * Public so a test can drive it. It is idempotent by the guard below.
     *
     * @return void
     * @since 3.4.9
     */
    public static function shift_scanner_timestamps_to_utc(): void
    {
        if (get_option('f12sec_timestamps_utc_scanner') === 'done') {
            return;
        }

        global $wpdb;

        $offset = (int) wp_timezone()->getOffset(new \DateTimeImmutable('now'));

        // A site already on UTC has nothing to move, but it still gets the
        // marker — otherwise this runs again on every future upgrade.
        if (0 !== $offset) {
            $columns = [
                'f12sec_file_checksums'    => ['created_at', 'last_scanned'],
                'f12sec_file_inventory'    => ['first_seen', 'last_confirmed'],
                'f12sec_database_findings' => ['created_at', 'last_seen'],
                'f12sec_plugin_status'     => ['created_at', 'updated_at', 'checked_at'],
                'f12sec_2fa_users'         => ['created_at', 'last_used'],
                'f12sec_waf_learning'      => ['first_seen', 'last_seen'],
                'f12sec_ai_bot_hits'       => ['created_at', 'last_seen'],
                'f12sec_firewall_rules'    => ['created_at', 'updated_at'],
            ];

            // phpcs:disable WordPress.DB.DirectDatabaseQuery -- One-off migration on upgrade; there is no caching layer in front of a schema-level rewrite.
            foreach ($columns as $suffix => $names) {
                $table  = $wpdb->prefix . $suffix;
                $exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table));

                if ($exists !== $table) {
                    continue;
                }

                // A column added by a later version may be missing on an
                // installation that has not run dbDelta yet; skipping is
                // better than an error that stops the whole upgrade.
                $present = (array) $wpdb->get_col("SHOW COLUMNS FROM `$table`"); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix.

                foreach ($names as $column) {
                    if (!in_array($column, $present, true)) {
                        continue;
                    }

                    // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table and column are from the literal map above; the value is a bound integer.
                    $wpdb->query($wpdb->prepare(
                        "UPDATE `$table` SET `$column` = DATE_SUB(`$column`, INTERVAL %d SECOND) WHERE `$column` IS NOT NULL",
                        $offset
                    ));
                }
            }
            // phpcs:enable WordPress.DB.DirectDatabaseQuery
        }

        update_option('f12sec_timestamps_utc_scanner', 'done', false);
    }

    /**
     * Move the timestamps of the observed REST routes onto UTC.
     *
     * The table came with 3.7.0, after both earlier moves, and was written in
     * the site's local time again. first_seen and last_seen are written in
     * UTC now and shown in local time by the REST answer that lists them.
     *
     * Same rules as the two moves before: today's offset, guarded by its own
     * option so a second upgrade cannot move the same rows twice, public so a
     * test can drive it.
     *
     * @return void
     */
    public static function shift_rest_route_timestamps_to_utc(): void
    {
        if (get_option('f12sec_timestamps_utc_rest_routes') === 'done') {
            return;
        }

        global $wpdb;

        $offset = (int) wp_timezone()->getOffset(new \DateTimeImmutable('now'));
        $table  = $wpdb->prefix . 'f12sec_rest_routes';

        // phpcs:disable WordPress.DB.DirectDatabaseQuery -- One-off migration on upgrade.
        if (0 !== $offset && $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) === $table) {
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name from $wpdb->prefix; the value is a bound integer.
            $wpdb->query($wpdb->prepare(
                "UPDATE `$table` SET first_seen = DATE_SUB(first_seen, INTERVAL %d SECOND), last_seen = DATE_SUB(last_seen, INTERVAL %d SECOND)",
                $offset,
                $offset
            ));
        }
        // phpcs:enable WordPress.DB.DirectDatabaseQuery

        update_option('f12sec_timestamps_utc_rest_routes', 'done', false);
    }

    /**
     * Empty the rate-limit counter table.
     *
     * Called once, ahead of the schema pass that puts a unique key on it. The
     * rows are per-window request counters that the cleanup job discards by age
     * anyway; the most this costs is that one minute's traffic starts counting
     * from zero.
     *
     * @return void
     * @since 3.6.2
     */
    private static function clear_rate_limit_counters(): void
    {
        global $wpdb;

        $table = $wpdb->prefix . 'f12sec_rate_limits';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- one-off upgrade step on the plugin's own table.
        if ((string) $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) === $table) {
            // DELETE, not TRUNCATE: TRUNCATE commits implicitly, which ends any
            // transaction the surrounding request happens to be inside.
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- table name is built from the prefix.
            $wpdb->query("DELETE FROM $table");
        }
    }

    /**
     * Remove columns and indexes that an older add-on release left in tables of this plugin.
     *
     * Up to its release 3.6.15 the Pro add-on ran table definitions of its own
     * for the firewall rule, rate limit and two-factor tables. dbDelta added
     * what those definitions had and this plugin's did not, and never removes
     * anything, so installations that ran both carry a few unused columns and
     * indexes. Nothing reads them; the indexes cost a little on every write.
     *
     * Only the named parts go, and only where they exist. The two rate limit
     * columns go only when the table also has this plugin's own counter
     * columns, so a table built the other way round is never stripped of the
     * columns it counts in.
     *
     * @return void
     * @since 3.7.17
     */
    public static function drop_leftover_table_parts(): void
    {
        global $wpdb;

        $parts = [
            ['firewall_rules', 'index', 'idx_is_enabled'],
            ['firewall_rules', 'index', 'idx_priority'],
            ['rate_limits', 'index', 'idx_ip_endpoint'],
            ['rate_limits', 'column', 'endpoint'],
            ['rate_limits', 'column', 'hit_count'],
            ['two_factor', 'column', 'verified_at'],
        ];

        $has_column = static function (string $table, string $column) use ($wpdb): bool {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name is built from the prefix, the column name is prepared.
            return null !== $wpdb->get_var($wpdb->prepare("SHOW COLUMNS FROM `$table` LIKE %s", $column));
        };

        foreach ($parts as [$name, $kind, $part]) {
            $table = $wpdb->prefix . 'f12sec_' . $name;

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- one-off upgrade step on the plugin's own table.
            if ((string) $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) !== $table) {
                continue;
            }

            if ('rate_limits' === $name && !($has_column($table, 'endpoint_type') && $has_column($table, 'request_count'))) {
                continue;
            }

            if ('index' === $kind) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name is built from the prefix, the key name is prepared.
                $present = null !== $wpdb->get_var($wpdb->prepare("SHOW INDEX FROM `$table` WHERE Key_name = %s", $part));
                $statement = "ALTER TABLE `$table` DROP INDEX `$part`";
            } else {
                $present = $has_column($table, $part);
                $statement = "ALTER TABLE `$table` DROP COLUMN `$part`";
            }

            if (!$present) {
                continue;
            }

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.NotPrepared -- fixed statement over names from the list above.
            $wpdb->query($statement);
        }
    }

    /**
     * Give the login rate limit room for a two-step sign-in.
     *
     * The limit counts *requests to wp-login.php*, not failed attempts, and a
     * 2FA sign-in needs three of them: the form, the password, the code. At
     * five per minute a person who mistyped something twice was answered 429
     * and then blocked — for the whole site, not just the login.
     *
     * Only an installation still carrying the old default is moved. Anybody who
     * chose a number keeps it; a security threshold somebody set deliberately
     * is not ours to rewrite.
     *
     * @return void
     * @since 3.6.2
     */
    private static function widen_untouched_login_rate_limit(): void
    {
        $settings = get_option('f12_security_settings', []);

        if (!is_array($settings) || !isset($settings['rate_limit_login_requests'])) {
            return;
        }

        if (5 !== (int) $settings['rate_limit_login_requests']) {
            return;
        }

        $settings['rate_limit_login_requests'] = 15;
        update_option('f12_security_settings', $settings);
    }

    /**
     * Move a setting's stored answer to its new name.
     *
     * A rename that forgets this is a silent reset: the new key is absent, so
     * the default applies, and a switch somebody deliberately turned on is off
     * again without anything saying so. The old key is left in place rather
     * than deleted — a Pro add-on that has not been updated yet still reads it,
     * and the two agree because they carry the same value.
     *
     * @return void
     * @since 3.3.31
     */
    private static function carry_over_renamed_settings(): void
    {
        $settings = get_option('f12_security_settings', []);

        if (!is_array($settings)) {
            return;
        }

        $renamed = [
            'auto_quarantine_orphans' => 'auto_quarantine_signature',
        ];

        $changed = false;

        foreach ($renamed as $old => $new) {
            if (!array_key_exists($old, $settings) || array_key_exists($new, $settings)) {
                continue;
            }

            $settings[$new] = $settings[$old];
            $changed = true;
        }

        if ($changed) {
            update_option('f12_security_settings', $settings);
        }
    }

    /**
     * Relabel plugin status rows that say "removed" without evidence.
     *
     * WordPress.org answers a lookup for a plugin it never hosted exactly as
     * it answers one for a plugin it took down, so the scanner could not tell
     * the two apart and called both "removed" — at high severity, for every
     * premium and private plugin on the site.
     *
     * @return void
     * @since 3.3.13
     */
    private static function rename_removed_to_unlisted(): void
    {
        global $wpdb;

        $table = $wpdb->prefix . 'f12sec_plugin_status';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- One-off relabel on upgrade; no caching layer applies.
        $wpdb->update(
            $table,
            ['vuln_status' => 'unlisted'],
            ['vuln_status' => 'removed'],
            ['%s'],
            ['%s']
        );
    }

    /**
     * Collapse the database findings that earlier versions wrote once per scan.
     *
     * Findings are identified by what they say about which row, so the same
     * observation repeated is now one row with a count and a last-seen date.
     * Installations upgrading into that carry a backlog: the one this was
     * written from held twenty-seven rows describing four things. The key is
     * filled in for what is already there, the older duplicates are dropped,
     * and the survivor keeps the earliest created_at — which is the useful
     * one, being when the problem actually started.
     *
     * @return void
     * @since 3.3.22
     */
    private static function collapse_duplicate_findings(): void
    {
        global $wpdb;

        $table = $wpdb->prefix . 'f12sec_database_findings';

        // The table is created by dbDelta immediately above; on a fresh install
        // there is nothing to collapse and the queries are harmless no-ops.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- One-off migration on upgrade.
        $wpdb->query(
            "UPDATE `$table`
             SET finding_key = MD5(CONCAT_WS('|', table_name, record_id, column_name, finding_type, finding_detail))
             WHERE finding_key = ''"
        );

        // Keep the oldest row of each set: its created_at is when this was
        // first seen, which is the question an operator asks about a finding.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- One-off migration on upgrade.
        $wpdb->query(
            "DELETE later FROM `$table` later
             INNER JOIN `$table` first
                ON later.finding_key = first.finding_key
               AND later.id > first.id"
        );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- One-off migration on upgrade.
        $wpdb->query("UPDATE `$table` SET last_seen = created_at WHERE last_seen IS NULL");
    }

    /**
     * Drop the second copy every security event used to be written under.
     *
     * The audit view selected rows by an `audit_` prefix on event_type, so
     * membership in the audit trail was expressed by writing the event a second
     * time as `audit_security_malware_detected`. One backdoor was therefore two
     * rows in the log and two entries in the same alert mail, the second
     * appearing under the unreadable name the prefix produced.
     *
     * A copy is only removed where the original is demonstrably still there:
     * same event, same wording, same severity, same minute. That leaves the
     * coalesced summaries — "7 events of type ... occurred" — alone, because
     * those say something no other row says.
     *
     * @return void
     * @since 3.3.24
     */
    private static function collapse_duplicate_audit_events(): void
    {
        global $wpdb;

        $table = $wpdb->prefix . 'f12sec_security_log';

        // The copy was queued as the event was logged and written at shutdown,
        // so the two share a request but not necessarily a second.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- One-off migration on upgrade.
        $wpdb->query(
            "DELETE copy FROM `$table` copy
             INNER JOIN `$table` original
                ON original.event_type  = SUBSTRING(copy.event_type, 16)
               AND original.description = copy.description
               AND original.severity    = copy.severity
               AND ABS(TIMESTAMPDIFF(SECOND, original.created_at, copy.created_at)) <= 60
             WHERE copy.event_type LIKE 'audit\\_security\\_%'"
        );
    }

    /**
     * Initialize the plugin by loading the text domain and firing the run action.
     *
     * @return void
     */
    public function on_init(): void
    {
        do_action('forge12_security/run', $this);
    }

    /**
     * Initialize the controller manager.
     *
     * @return void
     */
    protected function init_manager(): void
    {
        $this->manager = [
            ManagerController::class => new ManagerController($this),
        ];
    }

    /**
     * Initialize all plugin controllers via the controller manager factory.
     *
     * @return void
     */
    protected function init_components(): void
    {
        do_action('forge12_security/init', $this);

        /** @var ManagerController $ManagerController */
        $ManagerController = $this->get_manager(ManagerController::class);

        // License controller always loads (handles activation UI + update checks)
        $licenseController = $ManagerController->factory(ControllerLicense::class);
        $this->add_controller(ControllerLicense::class, $licenseController);

        // Freemium: the core security features load for everyone (free tier).
        // Pro-only controllers are added below when a valid license is present.
        $controllers = [
            ControllerGDPR::class      => $ManagerController->factory(ControllerGDPR::class),
            ControllerLogging::class   => $ManagerController->factory(ControllerLogging::class),
            ControllerFirewall::class  => $ManagerController->factory(ControllerFirewall::class),
            ControllerAuth::class      => $ManagerController->factory(ControllerAuth::class),
            ControllerHardening::class => $ManagerController->factory(ControllerHardening::class),
            ControllerScanner::class   => $ManagerController->factory(ControllerScanner::class),
            ControllerREST::class      => $ManagerController->factory(ControllerREST::class),
            ControllerUI::class        => $ManagerController->factory(ControllerUI::class),
        ];


        $controllers = apply_filters('forge12_security/controllers', $controllers, $ManagerController);

        foreach ($controllers as $className => $controller) {
            $this->add_controller($className, $controller);
        }

        do_action('forge12_security/after_init', $this);
    }

    /**
     * Register a controller instance.
     *
     * @param string         $className  The fully qualified class name.
     * @param BaseController $controller The controller instance.
     * @return void
     */
    public function add_controller(string $className, BaseController $controller): void
    {
        $this->controllers[$className] = $controller;
    }

    /**
     * Retrieve a registered controller by class name.
     *
     * @param string $name The fully qualified class name of the controller.
     * @return BaseController|null The controller instance or null if not found.
     */
    public function get_controller(string $name): ?BaseController
    {
        if (!isset($this->controllers[$name]) || null === $this->controllers[$name]) {
            $this->error(sprintf('Controller %s not found', $name));
            return null;
        }
        return $this->controllers[$name];
    }

    /**
     * Get the plugin basename.
     *
     * @return string The plugin basename path.
     */
    public function get_basename(): string
    {
        return F12_SECURITY_BASENAME;
    }

    /**
     * Get the default plugin settings with sensible defaults.
     *
     * @return array The default settings array.
     */
    public function get_default_settings(): array
    {
        $defaults = [
            // Module toggles
            'module_firewall'          => true,
            'module_rate_limit'        => true,
            'module_geoip'             => false,
            'module_2fa'               => false,
            'module_hardening'         => true,
            'module_file_scanner'      => true,
            'module_db_scanner'        => false,
            'module_logging'           => true,
            'module_ai_bots'           => true,

            // AI crawler detection
            'ai_bots_retention_days'   => 90,

            // File Guard: notice a dropped PHP file when it is first executed,
            // rather than on the next scheduled scan. Reports by default —
            // plugins do expose their own endpoints, and blocking one of those
            // by surprise would be a self-inflicted outage.
            'file_guard_enabled'       => true,
            'file_guard_block'         => false,

            // A file the scan found to be foreign code is refused when it is
            // called. Only critical findings unknown to the installation are
            // ever listed, so unlike file_guard_block this one is on.
            'file_block_enabled'       => true,

            // Scanner sensitivity: minimal (critical only), standard
            // (critical + high) or thorough (everything plus the heuristic).
            'scanner_sensitivity'      => 'standard',

            // Automatic response to a finding (Pro acts on these; the free
            // plugin only reports). Repair restores the published original and
            // cannot break anything, so it is on. Quarantine cannot be undone
            // by the person who most needs it, so it is not.
            'auto_repair_enabled'      => true,
            // Named for the evidence, not for the condition both kinds share.
            // It was auto_quarantine_orphans until 3.3.31, which read as "move
            // files nothing claims" — but a behaviour finding has to be an
            // orphan too, so the old name described the wrong half and the
            // settings screen asked a question nobody could answer correctly.
            'auto_quarantine_signature' => false,

            // A file the scan found to be foreign code (see file_block_enabled)
            // is moved out of the document root as soon as it is listed. Off:
            // some plugins include files from uploads, and moving one takes
            // that feature offline until somebody restores it.
            'auto_quarantine_foreign'  => false,

            // Behaviour matches are held to a different standard than signature
            // matches, and so get a different default. A signature describes how
            // a file is written and fires on legitimate code that happens to be
            // written that way — on the installation this was measured against,
            // nine of ten signature findings were false. A behaviour rule is a
            // conjunction of things a file does, and the shipped set produced no
            // match outside the malware across 28,362 files. Quarantining on
            // that evidence is defensible where quarantining on a single
            // signature is not, and the file is moved rather than deleted, so
            // the decision can be undone.
            'auto_quarantine_behaviour' => true,

            // Firewall
            'firewall_enabled'         => true,
            'firewall_block_duration'  => 3600,

            // Rate limiting
            'rate_limit_requests'           => 60,
            'rate_limit_window'             => 60,
            'rate_limit_block_duration'     => 600,
            // Challenge timeout: wrong answers over a day, then minutes of waiting. 0 failures = no timeout.
            'challenge_lockout_failures'    => 20,
            'challenge_lockout_minutes'     => 15,
            // After the challenge page went unanswered several times: 'pass'
            // lets a page view through (never after a honeypot hit or a
            // disproven crawler claim), 'help' keeps asking and offers the help
            // page, 'lock' starts the timeout above. See Challenge_Gate.
            'challenge_unanswered_action'   => 'pass',
            'rate_limit_crawler_requests'   => 120,
            'rate_limit_login_requests'     => 15,

            // Twenty 404s a minute is not an attack signature, it is an office.
            // A clinic, a school, an agency — everyone there shares one public
            // address, and the counter is per address. Sixty leaves room for
            // that and still catches somebody walking a URL list.
            'rate_limit_404_requests'       => 60,
            'rate_limit_404_window'         => 60,

            // Requests for files that are not there, counted apart from page
            // requests. A single broken image in a menu produces one of these
            // per page view; nobody should be locked out of a website for
            // reading it. Zero switches the counting off entirely.
            'rate_limit_404_asset_requests' => 200,

            // Paths that never count, one glob per line. Every browser asks
            // for these without the page telling it to — counting them means
            // counting a visitor for arriving.
            'rate_limit_404_ignore_paths'   => "/favicon.ico\n"
                . "/apple-touch-icon*.png\n"
                . "/apple-touch-icon*.jpg\n"
                . "/browserconfig.xml\n"
                . "/site.webmanifest\n"
                . "/manifest.json\n"
                . "/robots.txt\n"
                . "/ads.txt\n"
                . "/.well-known/*\n"
                . "*@2x.png\n"
                . "*@2x.jpg",

            'rate_limit_throttle_enabled'   => true,

            // Scanner
            'file_scan_interval'       => 21600,
            'db_scan_interval'         => 43200,
            'scan_chunk_size'          => 500,
            // Seconds one scan request may work before it hands over to the
            // next. Same value as the scanner's own fallback.
            'scan_time_budget'         => 20,

            // Logging
            'log_retention_days'       => 90,

            // GDPR
            'gdpr_ip_anonymize'        => true,
            'gdpr_store_encrypted_ip'  => false,

            // Hardening
            'hardening_disable_xmlrpc'          => true,
            'hardening_disable_file_edit'       => true,
            'hardening_security_headers'        => true,
            // HSTS for subdomains too. Off: it locks every plain-HTTP
            // subdomain out of browsers for a year, beyond WordPress's reach.
            'hardening_hsts_include_subdomains' => false,
            'hardening_block_php_uploads'       => true,
            'hardening_prevent_user_enum'       => true,
            'hardening_restrict_rest_api'       => false,
            // Recording runs on its own, not as part of the restriction. That
            // is what makes "watch first, decide, then switch it on" possible:
            // tying it to the restriction would mean breaking the site in
            // order to learn what breaking it costs.
            'hardening_rest_routes_log'         => true,
            'hardening_rest_allow_routes'       => '',
            'hardening_disable_pingbacks'       => true,
            'hardening_disable_emojis'          => false,
            'hardening_limit_revisions'         => false,
            'hardening_revisions_count'         => 5,
            'hardening_short_sessions'          => false,
            'hardening_session_hours'           => 12,
            'hardening_limit_sessions'          => false,
            'hardening_disable_directory_listing' => true,
            'hardening_block_sensitive_files'   => true,
            'hardening_force_ssl_admin'         => false,
            'hardening_disable_app_passwords'   => true,
            'hardening_auto_update_core'        => false,
            'hardening_csp_header'              => '',

            // Hardening – Custom Login URL (Pro)
            'hardening_custom_login_slug'   => '',

            // Hardening – Honeypots
            'hardening_login_honeypot'      => false,
            'hardening_comment_honeypot'    => false,

            // Hardening – Strong Passwords
            'hardening_strong_passwords'           => false,
            'hardening_password_min_length'        => 12,
            'hardening_password_require_uppercase' => true,
            'hardening_password_require_numbers'   => true,
            'hardening_password_require_special'   => true,

            // Hardening – SilentShield behaviour check on the login forms
            'hardening_silentshield_enabled' => false,
            'hardening_silentshield_api_key' => '',
            // The secret counterpart, for the reputation calls only. Never sent to a browser.
            'hardening_silentshield_server_key' => '',

            // Hardening – SilentShield signals and reputation feed (all opt-in)
            'hardening_silentshield_report_bots'   => false,
            'hardening_silentshield_report_humans' => false,
            'hardening_silentshield_use_feed'      => false,
            'hardening_silentshield_feed_mode'     => 'log',
            // Show a challenged visitor without JavaScript the unblock code inside <noscript>. Off: bots without JavaScript see it too.
            'hardening_silentshield_noscript_code' => false,

            // Hardening – HIBP Passwort-Check
            'hardening_hibp_check' => false,

            // Auth – 2FA Grace Period
            'auth_2fa_grace_period_days' => 0,

            // Scanner – Scan Steps
            'scanner_step_server_state'     => true,
            'scanner_step_core_integrity'   => true,
            'scanner_step_added_files'      => true,
            'scanner_step_malware'          => true,
            'scanner_step_content_safety'   => true,
            'scanner_step_public_files'     => true,
            'scanner_step_password_strength' => true,
            // Off by default, and it is the only scanner step that is. This one
            // asks wpvulnerability.net about every installed plugin and theme,
            // which means it leaves the server — and nothing may contact a
            // third party just because a plugin was installed. The setup wizard
            // asks for it, and until somebody says yes the answer is no.
            'scanner_step_vulnerability'    => false,
            'scanner_step_user_audit'       => true,
            // Both had a switch on the settings screen and no entry here, so
            // sanitize_settings() dropped them on every save: "Saved", and on
            // the next load the step was back on.
            'scanner_step_persistence'      => true,
            'scanner_step_known_hashes'     => true,

            // Scanner – Plugin & Theme integrity
            'scanner_check_plugins'         => true,
            'scanner_check_themes'          => true,

            // Scanner – Malware signatures
            'scanner_malware_check'         => true,

            // Scanner – Vulnerability & Abandonment
            // The daily standalone lookup. Same third party as
            // scanner_step_vulnerability above and therefore the same answer:
            // off until asked. Two keys, one consent — the setup wizard writes
            // both, because from where the administrator sits it is one
            // question.
            'scanner_vuln_check'             => false,
            'scanner_abandon_check'          => true,
            'scanner_abandon_threshold_days' => 730,
            'scanner_heuristic_enabled'      => false,
            'scanner_heuristic_threshold'    => 50,
            'scanner_malware_scope'          => 'full',
            'scanner_low_resource'           => false,
            // Paths excluded from the malware scan (one per line, relative to
            // wp-content or ABSPATH). The plugin's own directories are always
            // excluded in addition to this list. Prevents false positives on
            // trusted security/license code that legitimately contains attack
            // patterns as data.
            'scanner_exclude_paths'          => '',

            // Records which directories the scan keeps reporting, so the
            // exclusions page can offer them instead of asking somebody to
            // type a path. A directory, a count and two dates — nothing
            // about a visitor, so it is on by default.
            'scanner_exclusion_hints'        => true,

            // Scanner – Attack surface. On by default: it records and reports,
            // it can never block anything, and the cost is 0.062 ms per request.
            'scanner_attack_surface_enabled' => true,

            // Scanner – Update integrity. On by default: it only ever reports,
            // and it never stops or reverses an update.
            'scanner_update_guard_enabled'   => true,

            // Firewall – Outbound traffic. On by default in observe mode, which
            // is the only mode Free has; enforcement lives in Pro behind
            // forge12_security/egress/decision.
            'firewall_egress_enabled'        => true,

            // Firewall - Shield over a vulnerable plugin. Off by default: it is
            // the only module that can refuse a request, and a shield is
            // raised per finding rather than across the board.
            'firewall_shield_enabled'        => false,
            // Der Regel-Feed. Aus, bis jemand zustimmt. Er war an, solange die
            // Lizenzprüfung ihn ohnehin verhinderte; ohne diese Prüfung würde
            // eine frische Installation zweimal täglich unaufgefordert
            // api.forge12.com anrufen. Der Einrichtungsassistent fragt danach,
            // so wie er nach der Schwachstellen-Abfrage fragt.
            //
            // Zugleich der Not-Aus: wer einen schlechten Regelsatz vermutet,
            // schaltet ihn hier ab und ist beim ausgelieferten Stand.
            'signature_feed_enabled'          => false,
            'firewall_egress_mode'           => 'observe',

            // Scanner – Database
            'scanner_db_scan_enabled'        => true,
            'scanner_db_scan_interval'       => 43200,
            'scanner_db_scan_posts'          => true,
            'scanner_db_scan_comments'       => true,
            'scanner_db_scan_options'        => true,

            // Rate limiting – REST API
            'rate_limit_rest_requests'      => 120,
            'rate_limit_rest_window'        => 60,

            // GeoIP blocking mode and bypass
            'geoip_block_mode'      => 'blacklist',
            'geoip_bypass_urls'     => '',

            // The brute-force screen's own settings.
            //
            // None of these were listed here, and sanitize_settings() drops
            // every key the defaults do not know — so the whole tab could be
            // filled in, reported "settings saved", and kept nothing. The
            // features themselves ran on the fallbacks their readers carry,
            // which is why nobody noticed: they worked, they just could not be
            // configured. The values below are those same fallbacks, so
            // existing installations do not change behaviour by being able to
            // save at last.
            'brute_force_max_attempts'             => 5,
            'brute_force_lockout_duration'         => 900,
            // The Firewall screen has shown a "count window" control since
            // 3.0 and the key was never in this list, so the sanitizer — which
            // drops anything without a default — threw every value away and
            // the window silently stayed at the five minutes below.
            'brute_force_count_window'             => 300,
            'brute_force_hide_user_enumeration'    => false,
            'brute_force_lockout_invalid_usernames' => false,
            'brute_force_block_admin_registration' => true,
            'brute_force_disable_app_passwords'    => false,
            'firewall_honeypot_urls'               => '',
            'firewall_ip_allowlist'                => '',
            // Empty on purpose: Cloudflare's published ranges are trusted from
            // the shipped data file, and this is what an operator adds on top.
            'firewall_trusted_proxies'             => '',
            'firewall_service_allowlist'           => '',

            // Bot Detection
            'firewall_bot_detection'       => false,
            'firewall_bot_block_fake_bots' => true,
            // On by default, weekly. A shipped list stops counting as proof of
            // absence after 45 days; without a refresh, bot verification
            // would quietly go silent on every site that missed an update.
            // Server side only, one request per vendor list and week.
            'firewall_bot_ranges_autoupdate' => true,
            // Off by default: the lists are public and the download needs
            // nothing about the site. Switched on, the request names the site
            // address in its User-Agent, for operators who want the vendors
            // to see who is asking.
            'firewall_bot_ranges_identify_site' => false,

            // Live Traffic
            'live_traffic_enabled'      => false,
            // 'security', not 'all', because that is what this build does:
            // errors, blocks and login attempts. The default said 'all' while
            // get_effective_mode() answered 'security' — a stored setting that
            // describes something the plugin does not do, which is how a
            // reviewer or a customer concludes it is broken.
            'live_traffic_mode'         => 'security',
            'live_traffic_retention'    => 24,
            'live_traffic_city_lookup'  => false,

            // How much the scanner reports: 'recommended' keeps critical for
            // confirmed malware and leaves out files a hosting provider or a
            // known plugin puts somewhere by design; 'all' reports everything
            // as it was before 3.11.4. See Core\ReportLevel.
            'report_level'                  => 'recommended',

            // Notifications
            'notification_email'            => '',
            // Lowest severity that is mailed: 'high' (critical and high, as it has
            // always been) or 'critical'. The first-run question proposes 'critical'.
            'notification_min_severity'     => 'high',
            'notification_on_block'         => false,
            'notification_on_scan_fail'     => true,
            'notification_on_scan_changes'  => true,
            // How long events are collected before one mail goes out. Not a
            // cap: nothing is dropped, it is grouped and counted.
            //
            // Replaces notification_max_per_hour, which stopped meaning
            // anything when alerts began to be grouped — there is nothing left
            // to suppress. It was still on the settings screen, describing a
            // suppression notice that no longer exists, which is how a site
            // ends up with a control nobody can tell is doing nothing.
            'notification_batch_minutes'    => 5,
            'notification_slack_enabled'    => false,
            'notification_slack_webhook'    => '',
            'notification_telegram_enabled'   => false,
            'notification_telegram_bot_token' => '',
            'notification_telegram_chat_id'   => '',
            'notification_digest_enabled'    => false,
            'notification_digest_frequency'  => 'daily',

            // WAF Learning Mode
            'waf_learning_enabled'          => false,
            'waf_learning_started_at'       => '',
            'waf_learning_duration_days'    => 7,
            'waf_learning_auto_start'       => true,

            // WAF Score Thresholds
            'waf_score_threshold_sqli'      => 100,
            'waf_score_threshold_xss'       => 100,
            'waf_score_threshold_rce'       => 100,
            // These three were hard-coded at 100 while their siblings were
            // adjustable. There is no reason for the difference, and a site
            // blocked by a category it cannot tune has no way out short of
            // switching the firewall off.
            'waf_score_threshold_traversal' => 100,
            'waf_score_threshold_injection' => 100,
            'waf_score_threshold_general'   => 100,

            // WAF Extended Protection (Pro)
            'waf_extended_protection'       => false,
            'waf_extended_server_type'      => '',
            'waf_extended_method'           => '',
            'waf_extended_installed_at'     => '',

            // Audit Log
            'audit_log_enabled'             => false,
            // A year. Long enough that an audit trail can still answer "who
            // changed this" about something noticed late, short enough that it
            // is a retention period rather than an archive. Zero keeps
            // everything, for operators whose own rules require it.
            'audit_log_retention_days'      => 365,

            // Activity Reports & Dashboard Widget
            'report_email_enabled'          => true,
            // The mail that says an attack is going on now: this many refused requests within ten minutes.
            'attack_alert_enabled'          => true,
            'attack_alert_threshold'        => 100,
            'attack_alert_pause_minutes'    => 60,
            // The network part of an address (a.b.c.0/24) is written beside an attack in the log, so the reports can
            // name where it came from on a site that stores addresses only as hashes.
            'log_network_prefix'            => true,
            'report_frequency'              => 'weekly',
            'dashboard_widget_enabled'      => true,

            // Onboarding
            'onboarding_complete'           => false,

            // Multisite (Pro)
            'multisite_shared_blocklist'    => true,
            'multisite_network_settings'    => false,

            // Monitoring / Remote management (external monitoring tool)
            'monitoring_remote_control_enabled' => false,
            'monitoring_allowed_ips'            => '',
            'monitoring_push_enabled'           => true,
        ];

        return apply_filters('forge12_security/default_settings', $defaults);
    }

    /**
     * Get the merged plugin settings (saved values with defaults as fallback).
     *
     * @return array The current settings array.
     */
    public function get_settings(): array
    {
        $defaults = $this->get_default_settings();
        $saved = get_option('f12_security_settings', []);
        $saved = is_array($saved) ? $saved : [];

        // A renamed switch answers to its old name until the upgrade routine
        // has carried the value over — and on a site that never runs it,
        // indefinitely. Reading it here rather than only at upgrade is what
        // makes the rename invisible: every caller sees the answer its owner
        // gave, under whichever name they gave it.
        //
        // Only when the new name has no stored answer of its own. Somebody who
        // switched it off after the rename has said something newer than the
        // old key, and that has to win.
        if (!array_key_exists('auto_quarantine_signature', $saved)
            && array_key_exists('auto_quarantine_orphans', $saved)) {
            $saved['auto_quarantine_signature'] = $saved['auto_quarantine_orphans'];
        }

        return wp_parse_args($saved, $defaults);
    }

    /**
     * Update plugin settings by merging with current values.
     *
     * @param array $settings The settings to update.
     * @return bool True if the option was updated, false otherwise.
     */
    public function update_settings(array $settings): bool
    {
        $current = $this->get_settings();
        $merged = wp_parse_args($settings, $current);

        $result = update_option('f12_security_settings', $merged);

        // A setting that decides whether this site talks to a third party has
        // to take effect when it is saved, not at the next activation. Turning
        // the lookup off and leaving the cron in place would keep the requests
        // going with the switch visibly off.
        self::sync_vulnerability_schedule();

        // The excluded-path list is read once per request and then kept, which
        // is what makes it affordable to ask per file. A save inside that same
        // request has to be the answer everything after it sees.
        ScanExclusions::flush();

        return $result;
    }

    /**
     * Plan or cancel the vulnerability lookup according to its setting.
     *
     * The only scheduled job in this plugin that contacts somebody else's
     * server. Richtlinie 7 of the plugin directory does not allow that without
     * consent, so the schedule follows the consent rather than the install.
     *
     * Static because activation runs before any instance exists.
     *
     * @return void
     * @since  3.4.6
     */
    public static function sync_vulnerability_schedule(): void
    {
        $settings = get_option('f12_security_settings', []);

        // Keyed on scanner_vuln_check, because that is what run_scan() reads.
        // Scheduling on the other key would have produced a job that fires on
        // time and returns without doing anything — the worst of both.
        $wanted = is_array($settings) && !empty($settings['scanner_vuln_check']);
        $scheduled = wp_next_scheduled('f12sec_vulnerability_scan');

        if ($wanted && !$scheduled) {
            wp_schedule_event(time(), 'daily', 'f12sec_vulnerability_scan');
            return;
        }

        if (!$wanted && $scheduled) {
            wp_clear_scheduled_hook('f12sec_vulnerability_scan');
        }
    }

    /**
     * Check whether a specific module is enabled in settings.
     *
     * @param string $module The module name (without 'module_' prefix).
     * @return bool True if the module is enabled.
     */
    public function is_module_enabled(string $module): bool
    {
        $settings = $this->get_settings();
        $key = 'module_' . $module;

        return !empty($settings[$key]);
    }

    /**
     * Resolve a writable data directory that survives plugin updates.
     *
     * Downloaded databases and generated data must not live inside the plugin
     * folder: WordPress deletes and re-extracts that folder on every update, so
     * anything stored there is lost. The directory is created on demand and
     * closed off to direct HTTP access.
     *
     * @param string $subdir Optional sub-directory below the plugin data dir.
     * @return string Absolute path with a trailing slash.
     * @since  3.3.0
     */
    /**
     * Where the data directory is, without creating anything.
     *
     * get_data_dir() creates the directory as a side effect, which is right for
     * a caller about to write into it and wrong for one that only wants to name
     * it. The exclusion lists were the second kind, and the difference was not
     * cosmetic: building that list under WP-CLI creates the folder as whoever
     * ran the command — root, on a great many hosts — and the web server can
     * then no longer create the quarantine folder inside it. The scanner went
     * on finding backdoors and quietly failed to move a single one.
     *
     * @param string $subdir Optional sub-directory below the plugin data dir.
     * @return string Absolute path with a trailing slash. May not exist.
     * @since  3.4.6
     */
    public function data_dir_path(string $subdir = ''): string
    {
        $uploads = wp_upload_dir();
        $base = trailingslashit($uploads['basedir']) . 'f12-security/';

        if ('' === $subdir) {
            return $base;
        }

        return $base . trailingslashit(ltrim($subdir, '/\\'));
    }

    /**
     * A directory below the data dir that this process can actually write to.
     *
     * The preferred location is under uploads/, which is where the plugin
     * directory guidelines want generated data. It is not guaranteed writable:
     * the folder may have been created by a different user (WP-CLI, a cron job
     * running as root), and PHP in a web request is then locked out of it.
     *
     * Until 3.4.9 this fell back to a folder directly under wp-content when
     * uploads/ was not writable. That location is not one a plugin may write
     * to, so the fallback is gone. Where uploads/ cannot be written, the caller
     * gets the preferred path back and its write fails — visibly, in the log —
     * instead of data appearing somewhere nobody looks.
     *
     * @param string $subdir Sub-directory name, e.g. 'quarantine' or 'backups'.
     * @return string Absolute path with a trailing slash.
     * @since  3.4.6
     */
    public function get_writable_data_dir(string $subdir): string
    {
        $preferred = $this->get_data_dir($subdir);

        if (!wp_is_writable($preferred)) {
            do_action(
                'forge12_security/log',
                'filesystem',
                sprintf(
                    /* translators: %s: absolute directory path */
                    __('The plugin cannot write to %s. Quarantine and backups are unavailable until the uploads directory is writable.', 'forge12-security'),
                    $preferred
                ),
                'warning',
                ['path' => $preferred]
            );
        }

        return $preferred;
    }

    public function get_data_dir(string $subdir = ''): string
    {
        $uploads = wp_upload_dir();
        $base = trailingslashit($uploads['basedir']) . 'f12-security/';

        if (!is_dir($base)) {
            wp_mkdir_p($base);
        }

        // Deny direct access on Apache; harmless elsewhere. Checked on every
        // call rather than only when the folder is created, so a guard that
        // went missing, or one an earlier version wrote in Apache 2.2 syntax
        // or as an index.php, is put right (F12S-63, F12S-86).
        if (is_dir($base) && (!file_exists($base . '.htaccess') || !file_exists($base . 'index.html') || file_exists($base . 'index.php'))) {
            \Forge12\Security\Core\FileVault::protect_directory($base);
        }

        if ('' === $subdir) {
            return $base;
        }

        $path = $base . trailingslashit(ltrim($subdir, '/\\'));

        if (!is_dir($path)) {
            wp_mkdir_p($path);
        }

        return $path;
    }

    /**
     * Check whether the plugin has a valid, active license.
     *
     * @return bool True if licensed, false otherwise.
     * @since  3.0.0
     */
    public function is_licensed(): bool
    {
        // F12_SECURITY_DEV_MODE is answered by the validator, which honours it
        // only on a local or development site.
        $license = $this->get_controller(ControllerLicense::class);
        if ($license) {
            return $license->is_licensed();
        }

        return !empty(get_option('f12_security_license_key'));
    }

    /**
     * @deprecated 3.0.0 Use is_licensed() instead.
     */
    public static function is_pro(): bool
    {
        return self::getInstance()->is_licensed();
    }

    /**
     * Plugin activation callback that creates database tables, sets defaults, and schedules cron.
     *
     * @param bool $network_wide Whether the plugin is being activated network-wide.
     * @return void
     */
    public static function activate(bool $network_wide = false): void
    {
        if (is_multisite() && $network_wide) {
            $sites = get_sites(['fields' => 'ids', 'number' => 0]);
            foreach ($sites as $site_id) {
                switch_to_blog($site_id);
                self::activate_single_site();
                restore_current_blog();
            }

            // Hook for new sites created after network activation
            add_action('wp_initialize_site', [__CLASS__, 'on_new_site'], 10, 1);
        } else {
            self::activate_single_site();
        }
    }

    /**
     * Activate the plugin for a single site (or the current blog in multisite).
     *
     * @return void
     */
    private static function activate_single_site(): void
    {
        require_once(ABSPATH . 'wp-admin/includes/upgrade.php');

        // Model schemas
        $schemas = [
            Model_IPBlock::get_schema(),
            Model_SecurityLog::get_schema(),
            Model_PluginStatus::get_schema(),
            Model_FirewallRule::get_schema(),
            Model_WAFLearningEntry::get_schema(),
            Model_FileChecksum::get_schema(),
            Model_FileInventory::get_schema(),
            Model_TwoFactorUser::get_schema(),
            Model_RateLimit::get_schema(),
            Model_DatabaseFinding::get_schema(),
            Model_LiveTraffic::get_schema(),
            Model_AIBotHit::get_schema(),
            Model_BotHit::get_schema(),
            Model_RestRoute::get_schema(),
        ];

        foreach ($schemas as $schema) {
            dbDelta($schema);
        }

        // Set default settings
        if (!get_option('f12_security_settings')) {
            $instance = self::getInstance();
            add_option('f12_security_settings', $instance->get_default_settings(), '', true);
        }

        // Without this the firewall table exists but stays empty, and the WAF
        // silently enforces nothing until somebody finds "reset to defaults".
        self::seed_firewall_rules();

        // Store version for upgrade path
        update_option('f12_security_version', F12_SECURITY_VERSION);


        // Schedule cron events
        if (!wp_next_scheduled('f12sec_ip_block_cleanup')) {
            wp_schedule_event(time(), 'hourly', 'f12sec_ip_block_cleanup');
        }
        if (!wp_next_scheduled('f12sec_log_cleanup')) {
            wp_schedule_event(time(), 'daily', 'f12sec_log_cleanup');
        }
        if (!wp_next_scheduled('f12sec_rate_limit_cleanup')) {
            wp_schedule_event(time(), 'hourly', 'f12sec_rate_limit_cleanup');
        }
        // Deliberately a built-in recurrence: the custom `f12sec_file_scan`
        // schedule is registered on `init`, which has already passed by the
        // time activation runs, and wp_schedule_event() rejects a recurrence it
        // cannot resolve. Extension_Scanner_FileIntegrity::sync_scan_schedule()
        // moves the event onto the configured interval on the next request.
        // The first run waits half an hour (the malware scan follows at an
        // hour): due at once, it set wp-cron off while that move was
        // rewriting the schedule, and the event could be lost.
        if (!wp_next_scheduled('f12sec_file_integrity_scan')) {
            wp_schedule_event(time() + 30 * MINUTE_IN_SECONDS, 'twicedaily', 'f12sec_file_integrity_scan');
        }
        // Not scheduled here. The vulnerability lookup is the one job that
        // talks to a third party, so it is planned when somebody enables it and
        // not a moment earlier — see sync_vulnerability_schedule().
        self::sync_vulnerability_schedule();
        // The malware scanner has always listened on this hook but nothing ever
        // scheduled it, so signature scans only ran when someone pressed the
        // button. Offset by an hour so it does not collide with the integrity
        // scan it usually follows.
        if (!wp_next_scheduled('f12sec_malware_scan')) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', 'f12sec_malware_scan');
        }
        if (!wp_next_scheduled('f12sec_db_scan')) {
            wp_schedule_event(time(), 'twicedaily', 'f12sec_db_scan');
        }

        // Every event above assumes something comes and reads the schedule.
        // This one exists to find out whether anything does, and the clock
        // starts here: a site switched off for a week comes back with a
        // week-old beat, and that must not read as a dead cron.
        CronHealth::restart_watch();

        // f12sec_geoip_update is deliberately NOT scheduled here: GeoIP lives
        // in the Pro plugin, which owns both the handler and the schedule.
        // Scheduling it from the free plugin created a weekly event with no
        // listener on every free-only installation.

        flush_rewrite_rules();
    }

    /**
     * Activate the plugin on newly created sites in a multisite network.
     *
     * @param \WP_Site $new_site The new site object.
     * @return void
     */
    public static function on_new_site(\WP_Site $new_site): void
    {
        if (!is_plugin_active_for_network(F12_SECURITY_BASENAME)) {
            return;
        }

        switch_to_blog($new_site->blog_id);
        self::activate_single_site();
        restore_current_blog();
    }

    /**
     * Plugin deactivation callback that clears all scheduled cron hooks.
     *
     * @return void
     */
    public static function deactivate(): void
    {
        // One list for deactivation and uninstall (core/CronHooks.php); the
        // hand-kept list here had fallen seven hooks behind.
        \Forge12\Security\Core\CronHooks::clear_all(true);

        flush_rewrite_rules();
    }
}

// Activation / Deactivation hooks
register_activation_hook(__FILE__, function ($network_wide = false) {
    Forge12_Security::activate((bool)$network_wide);
});
register_deactivation_hook(__FILE__, [Forge12_Security::class, 'deactivate']);

// Multisite: activate on new sites
if (is_multisite()) {
    add_action('wp_initialize_site', [Forge12_Security::class, 'on_new_site'], 10, 1);
}

// Initialize the plugin
Forge12_Security::getInstance();

// The scan pauses itself and books its continuation as a cron event, so a site
// where cron never fires has a scanner that stops mid-run and stays stopped.
// Measuring that needs an event of our own, and it has to be registered whether
// or not the scanner module is switched on.
\Forge12\Security\Core\CronHealth::boot();

<?php
/**
 * What this installation stores about people, and for how long.
 *
 * Written because the question keeps arriving by email: an operator has to name
 * this plugin in their privacy policy and needs to know which personal data it
 * keeps, on what basis, and when it goes away again. Answering that by hand is
 * both slow and unreliable — the honest answer depends on which modules are
 * switched on and on the retention figures set on that particular site, so a
 * generic reply is wrong for almost everybody who receives it.
 *
 * So the report is assembled from the live configuration rather than written
 * down. A store that belongs to a module which is off is reported as inactive
 * and says so; a retention period is read from the setting actually in force,
 * not from its default. That way the page cannot drift away from the software
 * the way a hand-written document does.
 *
 * The prose template is produced here rather than in the browser for two
 * reasons: it is long, and it has to be available in the reader's language.
 * The admin interface is English regardless of site language, so a template
 * built in JavaScript would be English for a German operator who needs German.
 *
 * This describes the software. It is not legal advice, and the page says so:
 * which lawful basis applies, and whether a given deployment needs anything
 * further, is a question for whoever is accountable for the site.
 *
 * @package Forge12Security
 * @since   3.3.44
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_BotHit;

class Extension_REST_Privacy extends BaseControllerComponent
{
    /**
     * Hook the REST API.
     *
     * @return void
     * @since  3.3.44
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register the routes.
     *
     * @return void
     * @since  3.3.44
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        register_rest_route($ns, '/privacy/report', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_report'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/privacy/policy-text', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_policy_text'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'lang' => ['type' => 'string', 'default' => ''],
                ],
            ],
        ]);
    }

    /**
     * Only administrators.
     *
     * @return bool True when the current user may read the report.
     * @since  3.3.44
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * The settings this site is actually running.
     *
     * @return array The settings array.
     * @since  3.3.44
     */
    private function settings(): array
    {
        return (array) Forge12_Security::getInstance()->get_settings();
    }

    /**
     * Whether Forge12 Security Pro is loaded, which adds its own transfers.
     *
     * A method of its own so a test can answer it without defining the Pro
     * constant, which would stay defined for every later test.
     *
     * @return bool True when the Pro plugin is active.
     * @since  3.11.7
     */
    protected function pro_active(): bool
    {
        return defined('F12_SECURITY_PRO_VERSION');
    }

    /**
     * Whether a module is switched on.
     *
     * @param string $module The module key without its prefix.
     * @return bool True when the module is enabled.
     * @since  3.3.44
     */
    private function module(string $module): bool
    {
        return Forge12_Security::getInstance()->is_module_enabled($module);
    }

    /**
     * How an IP address is written down on this site.
     *
     * Three states, and the difference matters to the reader: a hash alone
     * cannot be turned back into an address, so it is pseudonymous at worst;
     * the reversible copy exists only where an operator has switched it on,
     * because blocking an address is more useful when it can be read back.
     *
     * @return array{mode: string, reversible: bool} How addresses are stored.
     * @since  3.3.44
     */
    private function ip_storage(): array
    {
        $settings = $this->settings();
        $reversible = !empty($settings['gdpr_store_encrypted_ip']);

        return [
            'mode'       => $reversible ? 'hash_and_encrypted' : 'hash_only',
            'reversible' => $reversible,
        ];
    }

    /**
     * The audit trail retention period, but only if it is actually applied.
     *
     * The setting lives here and the deleting is done by the Pro add-on, which
     * ships separately and may be older than this plugin. On that pairing the
     * setting exists, reads 365, and nothing acts on it — and this page would
     * then state a deletion period to an operator who is going to publish it.
     * A privacy policy promising a deletion that does not happen is a worse
     * failure than the missing setting was, so the claim is made only where the
     * capability is present.
     *
     * @return int Days, or zero when nothing is deleting anything.
     * @since  3.6.7
     */
    private function audit_retention_days(): int
    {
        $model = '\Forge12\Security\Pro\Model\Model_AuditLog';

        if (!class_exists($model) || !method_exists($model, 'prune')) {
            return 0;
        }

        return (int) ($this->settings()['audit_log_retention_days'] ?? 365);
    }

    /**
     * Every store this plugin writes, whether it holds personal data, and when
     * it is emptied again.
     *
     * @return array<int, array<string, mixed>> The inventory.
     * @since  3.3.44
     */
    private function stores(): array
    {
        global $wpdb;

        $s = $this->settings();
        $ip = $this->ip_storage();

        $ip_note = $ip['reversible']
            ? __('IP address as a hash and as a reversible encrypted copy (you have switched the encrypted copy on)', 'forge12-security')
            : __('IP address as a hash only, which cannot be turned back into an address', 'forge12-security');

        $log_days = (int) ($s['log_retention_days'] ?? 90);
        $traffic_hours = (int) ($s['live_traffic_retention'] ?? 24);
        $bot_days = (int) ($s['ai_bots_retention_days'] ?? 90);
        $audit_days = $this->audit_retention_days();
        $silentshield_on = !empty($s['hardening_silentshield_enabled']) && !empty($s['hardening_silentshield_api_key']);

        $stores = [
            [
                'id'        => 'security_log',
                'label'     => __('Security log', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_security_log',
                'active'    => $this->module('logging'),
                'personal'  => true,
                'purpose'   => __('Recording security-relevant events so an incident can be reconstructed afterwards.', 'forge12-security'),
                'fields'    => array_values(array_filter([
                    $ip_note,
                    !empty($s['log_network_prefix'])
                        ? __('Network part of the address (for example 203.0.113.0/24), beside refused requests and failed sign-ins', 'forge12-security')
                        : null,
                    __('WordPress user ID, where the event involved a logged-in user', 'forge12-security'),
                    __('At a failed sign-in and at a sign-in lockout: the user name that was tried, or the e-mail address, only where it belongs to an account on this site; otherwise only that the name is unknown. The alert mail to the addresses entered under Notifications names the same, and the address only as its network part, where that is stored.', 'forge12-security'),
                    __('Event type, severity and a description of what happened', 'forge12-security'),
                    __('Date and time', 'forge12-security'),
                ])),
                'retention' => sprintf(
                    /* translators: %d: number of days */
                    _n('Deleted automatically after %d day.', 'Deleted automatically after %d days.', $log_days, 'forge12-security'),
                    $log_days
                ),
                'schedule'  => __('A daily scheduled task removes anything older.', 'forge12-security'),
            ],
            [
                'id'        => 'ip_blocks',
                'label'     => __('IP blocks', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_ip_blocks',
                'active'    => $this->module('firewall'),
                'personal'  => true,
                'purpose'   => __('Keeping an address that attacked the site from reaching it again.', 'forge12-security'),
                'fields'    => [
                    $ip_note,
                    __('Reason for the block and the country code, where known', 'forge12-security'),
                    __('When the block was placed and when it expires', 'forge12-security'),
                ],
                'retention' => __('A temporary block is deleted when it expires. A block placed by hand has no expiry and stays until it is lifted.', 'forge12-security'),
                'schedule'  => __('An hourly scheduled task removes expired blocks.', 'forge12-security'),
            ],
            [
                'id'        => 'live_traffic',
                'label'     => __('Live traffic', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_live_traffic',
                'active'    => !empty($s['live_traffic_enabled']),
                'personal'  => true,
                'purpose'   => __('Showing requests as they arrive, so an attack in progress can be recognised.', 'forge12-security'),
                'fields'    => [
                    $ip_note,
                    __('Requested URL, HTTP method, referring page and browser identification (User-Agent)', 'forge12-security'),
                    __('WordPress user ID, where the request came from a logged-in user', 'forge12-security'),
                    __('Country, and the city where you have switched city lookup on', 'forge12-security'),
                    __('Date and time', 'forge12-security'),
                ],
                'retention' => sprintf(
                    /* translators: %d: number of hours */
                    _n('Deleted automatically after %d hour.', 'Deleted automatically after %d hours.', $traffic_hours, 'forge12-security'),
                    $traffic_hours
                ),
                'schedule'  => __('An hourly scheduled task removes anything older. This is the most detailed record the plugin keeps, which is why it is kept for hours rather than days.', 'forge12-security'),
            ],
            [
                'id'        => 'rate_limits',
                'label'     => __('Rate limiting', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_rate_limits',
                'active'    => $this->module('rate_limit'),
                'personal'  => true,
                'purpose'   => __('Counting requests per address so that too many in a short window can be slowed down.', 'forge12-security'),
                'fields'    => [
                    __('IP address as a hash only', 'forge12-security'),
                    __('A request count and the time window it belongs to', 'forge12-security'),
                ],
                'retention' => __('A counter is discarded once its time window has passed; nothing is kept beyond the current window.', 'forge12-security'),
                'schedule'  => __('An hourly scheduled task removes spent windows.', 'forge12-security'),
            ],
            [
                'id'        => 'ai_bots',
                'label'     => __('AI crawler statistics', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_ai_bot_hits',
                'active'    => $this->module('ai_bots'),
                'personal'  => false,
                'purpose'   => __('Counting visits by AI crawlers so a policy can be set for them.', 'forge12-security'),
                'fields'    => [
                    __('Name and category of the crawler, and how often it called', 'forge12-security'),
                    __('The last URL it requested, and when it was last seen', 'forge12-security'),
                    __('No IP address and no visitor identifier is stored here.', 'forge12-security'),
                ],
                'retention' => sprintf(
                    /* translators: %d: number of days */
                    _n('Deleted automatically after %d day.', 'Deleted automatically after %d days.', $bot_days, 'forge12-security'),
                    $bot_days
                ),
                'schedule'  => __('A daily scheduled task removes anything older.', 'forge12-security'),
            ],
            [
                'id'        => 'bot_stats',
                'label'     => __('Bot statistics', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_bot_hits',
                'active'    => !empty($s['firewall_bot_detection']),
                'personal'  => false,
                'purpose'   => __('Counting requests from visitors that call themselves a known crawler, and whether the bot check confirmed or disproved the name.', 'forge12-security'),
                'fields'    => [
                    __('Name and vendor the crawler claimed, per day how often, how many were verified, forged or not checkable, and how many were shown the challenge', 'forge12-security'),
                    __('When it was last seen', 'forge12-security'),
                    __('No IP address and no visitor identifier is stored here.', 'forge12-security'),
                ],
                'retention' => sprintf(
                    /* translators: %d: number of days */
                    _n('Deleted automatically after %d day.', 'Deleted automatically after %d days.', Model_BotHit::RETENTION_DAYS, 'forge12-security'),
                    Model_BotHit::RETENTION_DAYS
                ),
                'schedule'  => __('A daily scheduled task removes anything older.', 'forge12-security'),
            ],
            [
                // A cookie, not a table. Listed all the same: the page is a
                // list of what this plugin leaves on a visitor's device.
                'id'        => 'silentshield_pass_cookie',
                'label'     => __('Challenge pass cookie', 'forge12-security'),
                'table'     => 'cookie: f12sec_ss_pass',
                'active'    => $silentshield_on
                    && !empty($s['hardening_silentshield_use_feed'])
                    && 'enforce' === ($s['hardening_silentshield_feed_mode'] ?? 'log'),
                'personal'  => true,
                'purpose'   => __('Remembering for a short time that a visitor has solved the check shown to requests the reputation list marks, so the check is not repeated on every page. Strictly necessary for that check; without it the visitor would be shown it again on every request.', 'forge12-security'),
                'fields'    => [
                    __('A signed expiry time and nothing else. The cookie carries no identifier, no address and no value that could single out a visitor.', 'forge12-security'),
                    __('Set only after a visitor has solved the check, and only while the reputation list is in enforce mode. It is never set in log mode.', 'forge12-security'),
                ],
                'retention' => __('Valid for 30 minutes. It expires on its own; nothing is stored on the server.', 'forge12-security'),
                'schedule'  => __('No scheduled task: the browser discards it when it expires.', 'forge12-security'),
            ],
            [
                // The second half of the ticket the custom login address hands
                // out; the first half is a short-lived transient on the server.
                'id'        => 'login_ticket_cookie',
                'label'     => __('Login address ticket cookie', 'forge12-security'),
                'table'     => 'cookie: ' . Extension_Hardening_LoginURL::TICKET_COOKIE,
                'active'    => Forge12_Security::getInstance()->is_module_enabled('hardening')
                    && '' !== Extension_Hardening_LoginURL::normalize_slug((string) ($s['hardening_custom_login_slug'] ?? '')),
                'personal'  => true,
                'purpose'   => __('Letting the browser that opened the custom login address reach the login page for a few minutes. Strictly necessary for signing in while the login page is moved.', 'forge12-security'),
                'fields'    => [
                    __('A random value with no meaning of its own. On the server it is kept together with a keyed hash of the IP address and browser identification, so the ticket only works for the browser that received it.', 'forge12-security'),
                ],
                'retention' => __('Valid for 5 minutes, in the browser and on the server.', 'forge12-security'),
                'schedule'  => __('No scheduled task: both halves expire on their own.', 'forge12-security'),
            ],
            [
                'id'        => 'challenge_pass',
                'label'     => __('Challenge pass', 'forge12-security'),
                'table'     => 'transient: f12sec_chp_*, f12sec_cha_*',
                'active'    => !empty($s['firewall_bot_detection']) && !empty($s['firewall_bot_block_fake_bots']),
                'personal'  => true,
                'purpose'   => __('Remembering for a short time that a visitor whose claim to be a crawler was proven false has solved the check, and counting failed attempts, so the check ends and never locks anyone out. No cookie is used.', 'forge12-security'),
                'fields'    => [
                    __('A keyed hash made from the network part of the address and the browser identification. The address itself is not stored and cannot be recovered from the hash.', 'forge12-security'),
                    __('The number of times the check was shown and answered wrongly, and the time of the pass.', 'forge12-security'),
                ],
                'retention' => __('A pass is valid for 30 minutes, the counters for 15 minutes. They expire on their own.', 'forge12-security'),
                'schedule'  => __('No scheduled task: the entries expire by themselves.', 'forge12-security'),
            ],
            [
                'id'        => 'challenge_requests',
                'label'     => __('Help requests and exceptions of the challenge', 'forge12-security'),
                'table'     => 'option: f12sec_challenge_requests, f12sec_challenge_exceptions',
                'active'    => !empty($s['firewall_bot_detection']) && !empty($s['firewall_bot_block_fake_bots']),
                'personal'  => true,
                'purpose'   => __('Letting a visitor who cannot solve the check ask the operator for access, and letting the operator allow a visitor, an address range or a path for a limited time.', 'forge12-security'),
                'fields'    => [
                    __('A reference and a keyed hash of the visitor, never the address.', 'forge12-security'),
                    __('Only if the visitor chooses to give them: an e-mail address and a short message.', 'forge12-security'),
                    __('The operator\'s decision with its reason; for exceptions the range or path, the reason and the end date.', 'forge12-security'),
                ],
                'retention' => __('E-mail address and message are deleted as soon as the request is decided. A decided request is removed after 90 days, an exception when it ends.', 'forge12-security'),
                'schedule'  => __('The hourly cleanup removes anything past its retention.', 'forge12-security'),
            ],
            [
                'id'        => 'two_factor',
                'label'     => __('Two-factor authentication', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_two_factor',
                'active'    => !empty($s['module_2fa']) || !empty($s['module_two_factor']),
                'personal'  => true,
                'purpose'   => __('Verifying a second factor when a user signs in.', 'forge12-security'),
                'fields'    => [
                    __('WordPress user ID', 'forge12-security'),
                    __('The shared secret, stored encrypted, and recovery codes stored as hashes', 'forge12-security'),
                    __('When it was set up and when it was last used', 'forge12-security'),
                ],
                'retention' => __('Kept for as long as the user has two-factor authentication switched on. Removed when they turn it off, and when the user account is deleted.', 'forge12-security'),
                'schedule'  => __('No scheduled deletion — this record exists because the account does.', 'forge12-security'),
            ],
            [
                'id'        => 'waf_learning',
                'label'     => __('Firewall learning mode', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_waf_learning',
                'active'    => !empty($s['waf_learning_enabled']),
                'personal'  => true,
                'purpose'   => __('Collecting what normal requests look like, so firewall rules can be tuned without blocking real visitors.', 'forge12-security'),
                'fields'    => [
                    __('Sample values taken from requests. These can contain anything a visitor submitted in a form, so treat this store as containing personal data while it is running.', 'forge12-security'),
                    __('Which parameter the sample came from and how often it was seen', 'forge12-security'),
                    __('For each sample, up to five short network tags: the first eight characters of a keyed hash of the anonymised address (IPv4 up to the third number, IPv6 the first four groups). They show how many networks sent the same thing; the address itself is not stored.', 'forge12-security'),
                ],
                'retention' => __('No automatic deletion. Learning mode is meant to run for a limited period and the collected samples are discarded when you end it.', 'forge12-security'),
                'schedule'  => __('Ended and cleared by hand on the Firewall page. Do not leave it running longer than you need it.', 'forge12-security'),
            ],
            [
                // Undeclared until 3.6.6, and this one is the free plugin's own
                // — the omission was never only about the Pro tables. Found by
                // the test that walks the schema instead of trusting this list.
                'id'        => 'firewall_rules',
                'label'     => __('Firewall rules', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_firewall_rules',
                'active'    => $this->module('firewall'),
                'personal'  => false,
                'purpose'   => __('Holding the rules the firewall checks each request against.', 'forge12-security'),
                'fields'    => [
                    __('Rule name, the pattern, what it applies to and what it does', 'forge12-security'),
                    __('How often each rule has matched', 'forge12-security'),
                    __('No visitor data. A rule is something you or the plugin wrote, not a record of anybody\'s visit.', 'forge12-security'),
                ],
                'retention' => __('Kept until you remove the rule. The rules shipped with the plugin are replaced when it is updated.', 'forge12-security'),
                'schedule'  => __('No scheduled deletion.', 'forge12-security'),
            ],
            [
                'id'        => 'rest_routes',
                'label'     => __('REST routes', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_rest_routes',
                'active'    => $this->module('hardening') && !empty($s['hardening_rest_routes_log']),
                'personal'  => false,
                'purpose'   => __('Recording which REST routes anonymous callers ask for, so you can decide which ones stay open when the REST API is restricted.', 'forge12-security'),
                'fields'    => [
                    __('The route, with any identifier in it replaced by a placeholder — /wp/v2/posts/# rather than /wp/v2/posts/17', 'forge12-security'),
                    __('How often it was answered and how often it was refused, and when it was first and last asked for', 'forge12-security'),
                    __('No address, no user, no query string and no payload. What is recorded is the shape of the request, not who made it.', 'forge12-security'),
                ],
                'retention' => __('Kept until you clear the list. A route you have decided about is kept until you undo that decision.', 'forge12-security'),
                'schedule'  => __('A daily scheduled task drops the least recently seen routes once there are more than 500 of them. Routes you have decided about are never dropped.', 'forge12-security'),
            ],
            [
                'id'        => 'scanner',
                'label'     => __('Scanner results', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_file_checksums, ' . $wpdb->prefix . 'f12sec_file_inventory, ' . $wpdb->prefix . 'f12sec_database_findings, ' . $wpdb->prefix . 'f12sec_plugin_status, ' . $wpdb->prefix . 'options: f12_security_db_removed',
                'active'    => $this->module('file_scanner') || $this->module('db_scanner'),
                'personal'  => false,
                'purpose'   => __('Recording which files and database records were examined and what was found.', 'forge12-security'),
                'fields'    => [
                    __('File paths, checksums, and findings about the site\'s own files and content', 'forge12-security'),
                    __('No visitor data. A database finding can quote the record it concerns, so if that record contains personal data — a comment, for instance — the quotation does too.', 'forge12-security'),
                    __('When a record is edited or removed from the scan results, a copy of its previous value (at most ten copies), so a mistake can be undone. That copy can contain personal data or credentials if the record did.', 'forge12-security'),
                ],
                'retention' => __('A finding is deleted once a scan no longer reproduces it. Results are otherwise kept until the file or record is dealt with. A kept copy of an edited or removed record is deleted after 30 days.', 'forge12-security'),
                'schedule'  => __('Cleared with each scan.', 'forge12-security'),
            ],
            [
                // Not a table but an option, and declared all the same. The
                // page is a list of what this plugin stores, and "it is only
                // an option" is a distinction that matters to a developer
                // and to nobody reading this page.
                'id'        => 'scan_exclusions',
                'label'     => __('Excluded paths and the places behind them', 'forge12-security'),
                'table'     => $wpdb->prefix . 'options: f12_security_scan_exclusions, f12_security_scan_exclusion_hints',
                'active'    => $this->module('file_scanner'),
                'personal'  => false,
                'purpose'   => __('Holding the paths you have told the file checks not to judge, and — while the recording is on — which directories the scans keep reporting findings in, so the page can offer them instead of asking you to type a path.', 'forge12-security'),
                'fields'    => [
                    __('The paths you excluded, where each came from and when it was added', 'forge12-security'),
                    __('Per recorded place: the directory, how many files were reported in it, in how many scans in a row, and the first and last date', 'forge12-security'),
                    __('No visitor data. These are directories of your own installation, not a record of anybody\'s visit.', 'forge12-security'),
                ],
                'retention' => __('Kept until you remove an entry. A recorded place is forgotten after three scans that no longer report it, and the whole recording can be cleared on the Excluded Paths page.', 'forge12-security'),
                'schedule'  => __('Written at the end of each scan while the recording is switched on.', 'forge12-security'),
            ],
        ];

        // Declared here rather than by the Pro plugin itself, deliberately.
        // The free plugin ships on its own schedule and pairs with whichever
        // Pro version happens to be installed — if these entries lived in Pro,
        // every site running an older Pro would have a page that quietly says
        // nothing about four tables that exist. A page that under-declares is
        // the defect being fixed, so it must not depend on a version match.
        if (defined('F12_SECURITY_PRO_VERSION')) {
            $stores[] = [
                'id'        => 'audit_log',
                'label'     => __('Audit trail (Pro)', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_audit_log',
                'active'    => !empty($s['audit_log_enabled']),
                'personal'  => true,
                'purpose'   => __('Recording who changed what on this site, chained so that a later edit to the record shows up as a break.', 'forge12-security'),
                'fields'    => [
                    __('WordPress user ID and login name of whoever acted', 'forge12-security'),
                    __('IP address as a hash only', 'forge12-security'),
                    __('What was done, to which object, and a description of the change', 'forge12-security'),
                    __('Date and time, and a checksum tying the entry to the one before it', 'forge12-security'),
                ],
                'retention' => $audit_days > 0
                    ? sprintf(
                        /* translators: %d: number of days */
                        _n('Deleted automatically after %d day, oldest first.', 'Deleted automatically after %d days, oldest first.', $audit_days, 'forge12-security'),
                        $audit_days
                    )
                    : __('You have set this to keep everything, so nothing is deleted. The entries form a chain, and it grows for as long as the audit trail is switched on.', 'forge12-security'),
                'schedule'  => $audit_days > 0
                    ? __('A daily scheduled task removes anything older. Entries go from the oldest end only, and the record notes how many were removed and up to when, so the chain that remains still verifies.', 'forge12-security')
                    : __('No scheduled deletion.', 'forge12-security'),
            ];
            $stores[] = [
                'id'        => 'db_snapshots',
                'label'     => __('Database restore points (Pro)', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_db_snapshots',
                'active'    => $this->module('db_scanner'),
                'personal'  => true,
                'purpose'   => __('Keeping a copy of each database row examined, so a row an attacker changed can be put back.', 'forge12-security'),
                'fields'    => [
                    __('A compressed copy of rows from your settings, posts, post meta data, user records and user meta data', 'forge12-security'),
                    __('Because those rows are copied whole, this store holds whatever personal data they hold — an author name, an email address in a setting, a comment quoted in a post.', 'forge12-security'),
                    __('Password hashes, password reset tokens and login sessions are left out of the copy from Pro 3.6.7 onwards. Copies taken by an earlier version did contain them and are deleted when that update is installed.', 'forge12-security'),
                ],
                'retention' => __('A copy is removed once the row it belongs to is gone, at the end of the next completed scan. Deleting a user removes their copies straight away.', 'forge12-security'),
                'schedule'  => __('Cleared with each completed scan. This needs Pro 3.6.7 or later — before that, nothing ever deleted a copy.', 'forge12-security'),
            ];
            $stores[] = [
                'id'        => 'file_backups',
                'label'     => __('File restore copies (Pro)', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_file_backups',
                'active'    => $this->module('file_scanner'),
                'personal'  => false,
                'purpose'   => __('Keeping a copy of program files WordPress.org publishes no original for, such as premium plugins and custom themes, so such a file can be put back after an attacker changed it.', 'forge12-security'),
                'fields'    => [
                    __('A compressed copy of the site\'s own program files, with their paths and checksums', 'forge12-security'),
                    __('No visitor data. What a copy contains is whatever you have installed.', 'forge12-security'),
                ],
                'retention' => __('At most three copies of each file and 50 MB in total; the oldest copy of each file is always kept, newer ones are removed first. All copies are discarded when you use Reset All Scans on the Settings page.', 'forge12-security'),
                'schedule'  => __('Trimmed at the end of each completed scan, and cleared completely when the scan results are reset.', 'forge12-security'),
            ];
            $stores[] = [
                'id'        => 'geo_and_range_blocks',
                'label'     => __('Country and range blocks (Pro)', 'forge12-security'),
                'table'     => $wpdb->prefix . 'f12sec_country_blocks, ' . $wpdb->prefix . 'f12sec_ip_ranges',
                'active'    => $this->module('firewall') || $this->module('geoip'),
                'personal'  => false,
                'purpose'   => __('Holding the countries and the address ranges you have chosen to block.', 'forge12-security'),
                'fields'    => [
                    __('Country codes you have blocked, and address ranges in CIDR notation with the reason given', 'forge12-security'),
                    __('No visitor data. A range you enter by hand is your own entry rather than a record of anybody\'s visit; the addresses that actually reached the site are in the IP blocks and the security log above.', 'forge12-security'),
                ],
                'retention' => __('Kept until you remove the entry. A range added automatically expires together with the block that created it.', 'forge12-security'),
                'schedule'  => __('No scheduled deletion.', 'forge12-security'),
            ];
        }

        /**
         * Filters in further stores to declare on the privacy page.
         *
         * Add-only, and that is the point: a filter that received the whole
         * inventory could drop an entry from it, and a page that fails to name
         * a store is precisely the fault this extension point exists to
         * prevent. Return additional entries; the built-in ones cannot be
         * removed or rewritten through here.
         *
         * Each entry takes the shape used above — id, label, table, active,
         * personal, purpose, fields, retention, schedule — and may carry a
         * 'policy' key holding ['de' => '…', 'en' => '…'] with the one finished
         * sentence for the policy draft. Without it the store is listed on the
         * page but cannot appear in the draft, because the draft is not passed
         * through the translation layer and a half-translated policy is worse
         * than a short one.
         *
         * @since 3.6.6
         *
         * @param array<int, array<string, mixed>> $extra Additional stores.
         */
        $extra = apply_filters('forge12_security/privacy/stores', []);

        foreach ((array) $extra as $entry) {
            $entry = $this->normalise_entry($entry, ['personal']);

            if (null !== $entry) {
                $stores[] = $entry;
            }
        }

        return $stores;
    }

    /**
     * Make a filtered entry safe to render, or reject it.
     *
     * Anything arriving through a filter is rendered on a page whose whole
     * value is being accurate, so an entry missing the parts that carry the
     * meaning is dropped rather than shown half-empty. A store with no
     * retention line would otherwise read as "kept, no idea how long", which
     * is a statement nobody made.
     *
     * @param mixed    $entry The filtered entry.
     * @param string[] $flags Which boolean keys this kind of entry carries.
     * @return array<string, mixed>|null The entry, or null if unusable.
     * @since  3.6.6
     */
    private function normalise_entry($entry, array $flags): ?array
    {
        if (!is_array($entry)) {
            return null;
        }

        $id = sanitize_key((string) ($entry['id'] ?? ''));

        if ('' === $id || '' === trim((string) ($entry['label'] ?? ''))) {
            return null;
        }

        $clean = [
            'id'    => $id,
            'label' => (string) $entry['label'],
        ];

        foreach (['table', 'host', 'purpose', 'retention', 'schedule', 'data'] as $key) {
            if (isset($entry[$key])) {
                $clean[$key] = (string) $entry[$key];
            }
        }

        foreach (array_merge(['active', 'browser_side', 'third_country'], $flags) as $key) {
            $clean[$key] = !empty($entry[$key]);
        }

        if (isset($entry['fields']) && is_array($entry['fields'])) {
            $clean['fields'] = array_values(array_map('strval', $entry['fields']));
        }

        if (isset($entry['policy']) && is_array($entry['policy'])) {
            foreach (['de', 'en'] as $lang) {
                if (!empty($entry['policy'][$lang]) && is_string($entry['policy'][$lang])) {
                    $clean['policy'][$lang] = $entry['policy'][$lang];
                }
            }
        }

        return $clean;
    }

    /**
     * Everything that leaves this installation, and what goes with it.
     *
     * Two flags carry the whole point of this list, and they are not the same
     * question.
     *
     * `personal_data` says whether anything about a person goes out. Most of
     * these calls carry nothing of the sort — a list of installed plugin
     * versions, a licence key, a database download — and a privacy policy that
     * declares them is padding at best and misleading at worst, because it
     * implies a disclosure of personal data that is not happening. Only the
     * entries where this is true belong in the drafted paragraph.
     *
     * `browser_side` says who makes the request. Everything here is a call the
     * server makes on its own behalf, with one exception: reCAPTCHA is loaded
     * into the visitor's own browser, so Google receives that visitor's IP
     * address directly and would do so even if the server never spoke to Google
     * at all. That is the difference between "our server asked something" and
     * "a third party was given our visitors", and it is why reCAPTCHA needs its
     * own paragraph while a version lookup needs none.
     *
     * @return array<int, array<string, mixed>> The transfers.
     * @since  3.3.44
     */
    private function transfers(): array
    {
        $s = $this->settings();
        $pro = $this->pro_active();

        // Read from the extension that makes the calls, so this cannot describe
        // one endpoint while the site talks to another.
        $silentshield_host = (string) wp_parse_url(
            Extension_Hardening_SilentShield::resolved_api_url(),
            PHP_URL_HOST
        );
        $silentshield_eu = str_starts_with($silentshield_host, 'api-eu.');

        $transfers = [
            [
                'id'            => 'silentshield',
                'label'         => __('SilentShield behaviour check', 'forge12-security'),
                // Whichever host is actually configured, never the one we would
                // prefer to report. An installation pointed at the non-European
                // endpoint has a different disclosure to make, and a page that
                // printed the default regardless would be stating something
                // untrue about that site.
                'host'          => $silentshield_host,
                'active'        => !empty($s['hardening_silentshield_enabled']) && !empty($s['hardening_silentshield_api_key']),
                'personal_data' => true,
                'browser_side'  => true,
                'third_country' => !$silentshield_eu,
                // Said plainly rather than sold. Replacing Google with our own
                // service changed who receives the data and what contract the
                // operator can hold them to; it did not stop a third-party
                // script from running in somebody's browser, and a page whose
                // whole purpose is an accurate disclosure must not imply that
                // it did.
                'data'          => ($silentshield_eu
                    ? __('Loaded into the browser of whoever opens the login screen, so the service receives their IP address directly. This is still a third-party script and still a disclosure you have to declare — what changed in 3.3.44 is who receives it: Forge12 Interactive GmbH, served from Germany with no content delivery network in front of it, rather than Google in the United States. It runs on the login, registration and password reset forms only, never on the pages your visitors read, so in practice it concerns you and anyone who goes looking for your login page.', 'forge12-security')
                    : __('Loaded into the browser of whoever opens the login screen, so the service receives their IP address directly. This installation is pointed at the non-European endpoint, which sits behind Cloudflare — that means Cloudflare terminates the connection and sees those addresses too, and your privacy policy has to account for it. The European endpoint (api-eu.silentshield.io) is served directly from Germany without a content delivery network; unless you have a reason to be on this one, that is the one to use.', 'forge12-security'))
                    // What the check itself sends, from the server: POST /v1/verify.
                    . ' ' . __('When one of these forms is submitted, your server asks the service for its verdict. That request carries the one-time token from the form and the path of your sign-in page (for example /wp-login.php), so the service can show which form was checked; no query string, no host name and nothing the visitor typed.', 'forge12-security'),
            ],
            [
                'id'            => 'silentshield_signals',
                'label'         => __('SilentShield signals and reputation list', 'forge12-security'),
                'host'          => $silentshield_host,
                'active'        => !empty($s['hardening_silentshield_enabled'])
                    && !empty($s['hardening_silentshield_api_key'])
                    && (!empty($s['hardening_silentshield_report_bots'])
                        || !empty($s['hardening_silentshield_report_humans'])
                        || !empty($s['hardening_silentshield_use_feed'])),
                'personal_data' => true,
                'browser_side'  => false,
                'third_country' => !$silentshield_eu,
                // Said as plainly as the entry above. A keyed hash is not a
                // clear-text address, but it is not nothing either, and this
                // page does not get to decide that for the operator.
                'data'          => __('Sent from your server, not from the visitor\'s browser. A report is made when the firewall blocked a request, the rate limiter throttled it, a honeypot caught it, or its claim to be a known crawler failed verification. These signals can be wrong: a legitimate visitor can trip them and is then reported as well. Per report: a keyed hash of the IP address prefix and the User-Agent, a reason code and the time rounded to the hour; for crawlers that proved who they are, their name. No IP address and no User-Agent in clear text. The key is issued per account by SilentShield and rotates, so the hashes cannot be compared between accounts. SilentShield knows the key and can recompute the hash for any address and User-Agent it wants to test, so the hash is pseudonymous to the provider, not anonymous, and can still count as personal data. Purpose: bot defence for this account. Lawful basis: your legitimate interest in security (Art. 6(1)(f) GDPR), which you have to assess yourself. A separate switch sends two coarse features of logins the service judged to be human, without any identifier: the browser family (chrome, firefox, safari, edge, opera or other) and the main language of the browser (for example de). Neither the address, the User-Agent nor a hash is sent with them. The reputation list the service returns is matched on your server; nothing about your visitors is sent for that lookup.', 'forge12-security'),
            ],
            [
                'id'            => 'hibp',
                'label'         => __('Have I Been Pwned password check', 'forge12-security'),
                'host'          => 'api.pwnedpasswords.com',
                'active'        => !empty($s['hardening_hibp_check']),
                'personal_data' => false,
                'browser_side'  => false,
                'third_country' => true,
                'data'          => __('Only the first five characters of a SHA-1 hash of the password are sent, and the service answers with every hash sharing that prefix; the comparison happens on your server. The password itself never leaves the site and the service cannot tell which password was checked.', 'forge12-security'),
            ],
            [
                'id'            => 'bot_ranges',
                'label'         => __('Crawler address lists', 'forge12-security'),
                'host'          => 'developers.google.com, www.bing.com, duckduckgo.com, openai.com, claude.com, www.perplexity.ai, search.developer.apple.com, uptimerobot.com, jetpack.com',
                'active'        => !empty($s['firewall_bot_ranges_autoupdate']),
                'personal_data' => false,
                'browser_side'  => false,
                'third_country' => true,
                // What the request carries depends on a switch, and the page
                // says which: the site address only when it was turned on.
                'data'          => !empty($s['firewall_bot_ranges_identify_site'])
                    ? __('Once a week the address lists that crawler operators publish about themselves are downloaded to your server, so a real crawler can be told from an impostor. You chose to identify the site: the request names the plugin, its version and the address of this website. No visitor data. Switch it off under Firewall, Bot verification; the lists shipped with the plugin are then used until they age out.', 'forge12-security')
                    : __('Once a week the address lists that crawler operators publish about themselves are downloaded to your server, so a real crawler can be told from an impostor. The request names only the plugin and its version, not your site. No visitor data. Switch it off under Firewall, Bot verification; the lists shipped with the plugin are then used until they age out.', 'forge12-security'),
            ],
            [
                'id'            => 'vulnerability',
                'label'         => __('Vulnerability database', 'forge12-security'),
                'host'          => 'www.wpvulnerability.net',
                'active'        => $this->module('file_scanner'),
                'personal_data' => false,
                'browser_side'  => false,
                'third_country' => false,
                'data'          => __('The names and version numbers of the plugins and themes installed here, in order to ask whether any are known to be vulnerable. No visitor data.', 'forge12-security'),
            ],
            [
                'id'            => 'licence',
                'label'         => __('Licence and updates', 'forge12-security'),
                'host'          => 'api.forge12.com',
                'active'        => true,
                'personal_data' => false,
                'browser_side'  => false,
                'third_country' => false,
                'data'          => __('The site address and, for Pro, the licence key, in order to check for updates and validate the licence. No visitor data.', 'forge12-security'),
            ],
            [
                // A request of its own, separate from the licence check:
                // Extension_Scanner_SignatureFeed::fetch(), twice a day.
                'id'            => 'signature_feed',
                'label'         => __('Signed rule feed', 'forge12-security'),
                'host'          => 'api.forge12.com',
                'active'        => !empty($s['signature_feed_enabled']),
                'personal_data' => false,
                'browser_side'  => false,
                'third_country' => false,
                'data'          => __('Twice a day your server asks for the current signed malware and firewall rule set and applies it only after its signature checks out. Sent without a licence key: the plugin version and the tag of the rule set already held. With a licence key: the key, the tag of the rule set, and the WordPress version and address of this website, to validate it. No visitor data.', 'forge12-security'),
            ],
        ];

        if ($pro) {
            $transfers[] = [
                'id'            => 'geoip',
                'label'         => __('GeoIP database (Pro)', 'forge12-security'),
                'host'          => 'download.maxmind.com',
                'active'        => $this->module('geoip'),
                'personal_data' => false,
                'browser_side'  => false,
                'third_country' => true,
                'data'          => __('The database is downloaded to your server and every lookup happens locally. No visitor address is sent anywhere for this.', 'forge12-security'),
            ];
            $transfers[] = [
                'id'            => 'telegram',
                'label'         => __('Telegram alerts (Pro)', 'forge12-security'),
                'host'          => 'api.telegram.org',
                // The keys Pro saves and sends by: switched on, with a bot and a chat.
                'active'        => !empty($s['notification_telegram_enabled'])
                    && !empty($s['notification_telegram_bot_token'])
                    && !empty($s['notification_telegram_chat_id']),
                'personal_data' => true,
                'browser_side'  => false,
                'third_country' => true,
                'data'          => __('Only where you have configured it. Your server sends the alerts to the Telegram Bot API, a service of Telegram, which delivers them to the chat you entered. They can name the kind of event, file paths of findings, counts, what was done and what to do, and links into this admin area. They contain no visitor address, no user name and no description of a visitor, with two exceptions: the alert about an increased attack rate lists up to five of the addresses turned away most often, or their network part, with their country; the alert about a new application password names the administrator account and the name given to the password.', 'forge12-security'),
            ];
            $transfers[] = [
                'id'            => 'monitoring',
                'label'         => __('Remote monitoring (Pro)', 'forge12-security'),
                'host'          => __('the panel you paired the site with', 'forge12-security'),
                'active'        => !empty($s['monitoring_enabled']),
                'personal_data' => true,
                'browser_side'  => false,
                'third_country' => false,
                'data'          => __('Only where you have paired the site. Pairing sends the site address and the administrator email. Status afterwards can include security events, in which IP hashes are shortened before they are sent.', 'forge12-security'),
            ];
            $transfers[] = [
                'id'            => 'slack',
                'label'         => __('Slack alerts (Pro)', 'forge12-security'),
                'host'          => __('the Slack workspace you configured', 'forge12-security'),
                'active'        => !empty($s['notification_slack_enabled']) && !empty($s['notification_slack_webhook']),
                'personal_data' => true,
                'browser_side'  => false,
                'third_country' => true,
                'data'          => __('Only where you have configured it. Your server sends the alerts to the Slack workspace you entered, a service of Slack Technologies. They can name the kind of event, file paths of findings, counts, what was done and what to do, and links into this admin area. They contain no visitor address, no user name and no description of a visitor, with two exceptions: the alert about an increased attack rate lists up to five of the addresses turned away most often, or their network part, with their country; the alert about a new application password names the administrator account and the name given to the password.', 'forge12-security'),
            ];
            $transfers[] = [
                'id'            => 'webhooks',
                'label'         => __('Webhook subscriptions (Pro)', 'forge12-security'),
                'host'          => __('the addresses you subscribed', 'forge12-security'),
                'active'        => !empty(get_option('f12_security_webhooks', [])),
                'personal_data' => true,
                'browser_side'  => false,
                // Declared as leaving the EU because it may: where the address
                // points is your choice, and this page cannot know it. Saying
                // "no" on your behalf would be a statement nobody checked.
                'third_country' => true,
                'data'          => __('Only where you have subscribed an address. Security events are delivered to it as they happen and can carry the address an attack came from, the account concerned and the page that was requested. Where that address leads is your choice, so whether the data leaves the EU is yours to assess. Every subscription is listed in the settings and can be revoked there.', 'forge12-security'),
            ];
            $transfers[] = [
                'id'            => 'rdap',
                'label'         => __('Address lookup (Pro)', 'forge12-security'),
                'host'          => 'rdap.org',
                'active'        => true,
                'personal_data' => true,
                'browser_side'  => false,
                'third_country' => true,
                'data'          => __('Only when an administrator clicks to look up an address in the interface. That address is then sent to the registry to ask who it belongs to. Nothing is looked up automatically.', 'forge12-security'),
            ];
        }

        /**
         * Filters in further third parties to declare on the privacy page.
         *
         * Add-only, for the same reason as the store filter above.
         *
         * @since 3.6.6
         *
         * @param array<int, array<string, mixed>> $extra Additional transfers.
         */
        $extra = apply_filters('forge12_security/privacy/transfers', []);

        foreach ((array) $extra as $entry) {
            $entry = $this->normalise_entry($entry, ['personal_data']);

            if (null !== $entry) {
                $transfers[] = $entry;
            }
        }

        return $transfers;
    }

    /**
     * The report.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response The inventory, the transfers and the surrounding facts.
     * @since  3.3.44
     */
    public function get_report(\WP_REST_Request $request): \WP_REST_Response
    {
        $ip = $this->ip_storage();

        return new \WP_REST_Response([
            'generated_at' => current_time('mysql'),
            'version'      => F12_SECURITY_VERSION,
            'pro'          => defined('F12_SECURITY_PRO_VERSION'),
            'ip_storage'   => $ip,
            'stores'       => $this->stores(),
            'transfers'    => $this->transfers(),
            'rights'       => [
                'export' => __('An export request made through Tools → Export Personal Data includes this plugin\'s data for the account concerned.', 'forge12-security'),
                'erase'  => __('An erasure request made through Tools → Erase Personal Data deletes Live Traffic entries and access requests and removes name, e-mail address and user ID from the security log. The log entries themselves and the account\'s two-factor setup are kept, and the result of the request says so. Both are registered with WordPress\'s own privacy tools, so you do not need a separate process for them.', 'forge12-security'),
            ],
            'locale'       => determine_locale(),
        ], 200);
    }

    /**
     * A draft paragraph for the site's privacy policy, with this site's figures.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response The draft text and the language it is in.
     * @since  3.3.44
     */
    public function get_policy_text(\WP_REST_Request $request): \WP_REST_Response
    {
        $lang = sanitize_key((string) $request->get_param('lang'));

        if ('de' !== $lang && 'en' !== $lang) {
            $lang = str_starts_with(determine_locale(), 'de') ? 'de' : 'en';
        }

        return new \WP_REST_Response([
            'lang' => $lang,
            'text' => 'de' === $lang ? $this->policy_text_de() : $this->policy_text_en(),
        ], 200);
    }

    /**
     * Only the stores and transfers that are actually switched on.
     *
     * A template naming a feature the site does not run is worse than no
     * template: it describes processing that is not happening, which is its own
     * kind of wrong statement to publish.
     *
     * @return array{stores: array, transfers: array} The active entries.
     * @since  3.3.44
     */
    private function active(): array
    {
        return [
            'stores'    => array_values(array_filter($this->stores(), static fn(array $r): bool => !empty($r['active']) && !empty($r['personal']))),
            // Only transfers that actually carry personal data reach the draft.
            // A server asking which plugin versions are known to be vulnerable,
            // or checking a licence key, discloses nothing about anybody —
            // declaring it in a privacy policy would announce a disclosure of
            // personal data that is not taking place, which is its own kind of
            // false statement. They stay visible on the page, where an operator
            // may reasonably want to know what their server calls.
            'transfers' => array_values(array_filter($this->transfers(), static fn(array $r): bool => !empty($r['active']) && !empty($r['personal_data']))),
        ];
    }

    /**
     * The draft's own wording for each store, in the draft's own language.
     *
     * Deliberately not taken from stores() above, even though it says the same
     * things. Those strings go through the translation layer, and this plugin's
     * admin interface has no translations loaded — so reusing them produced a
     * draft with German prose wrapped around English sentences, which is worse
     * than either language on its own and is exactly the sort of thing somebody
     * pastes into a published policy without re-reading. The draft is a
     * document rather than interface text, so it carries its own wording and
     * cannot end up half-translated.
     *
     * @param string $lang Either 'de' or 'en'.
     * @return array<string, string> Store id mapped to one finished line.
     * @since  3.3.44
     */
    private function policy_lines(string $lang): array
    {
        $s = $this->settings();
        $lines = $this->filtered_lines('stores', $lang);

        $log_days = (int) ($s['log_retention_days'] ?? 90);
        $traffic_hours = (int) ($s['live_traffic_retention'] ?? 24);
        $bot_days = (int) ($s['ai_bots_retention_days'] ?? 90);
        $audit_days = $this->audit_retention_days();

        if ('de' === $lang) {
            return array_merge($lines, [
                'security_log' => sprintf('Sicherheitsprotokoll (IP-Adresse, ggf. Benutzerkennung, Ereignis): automatische Löschung nach %d Tagen.', $log_days)
                    . (!empty(Forge12_Security::getInstance()->get_settings()['log_network_prefix'])
                        ? ' Neben abgewiesenen Anfragen und fehlgeschlagenen Anmeldungen wird der Netzabschnitt der Adresse (IPv4 bis zur dritten Stelle, IPv6 die ersten drei Gruppen) gespeichert; er bezeichnet kein einzelnes Gerät.'
                        : '')
                    . ' Bei einer fehlgeschlagenen Anmeldung und bei einer Anmeldesperre wird der versuchte Benutzername oder die E-Mail-Adresse nur gespeichert, wenn ein solches Konto auf dieser Website besteht; andernfalls wird nur vermerkt, dass der Name unbekannt ist. Die Sicherheitsmeldung per E-Mail an die von uns eingetragenen Empfänger nennt dasselbe, die Adresse höchstens als Netzabschnitt.',
                'ip_blocks'    => 'IP-Sperren (IP-Adresse, Grund, Länderkennung): befristete Sperren werden mit Ablauf automatisch gelöscht; manuell gesetzte Sperren bestehen, bis sie aufgehoben werden.',
                'live_traffic' => sprintf('Zugriffsanzeige (IP-Adresse, aufgerufene Adresse, Browserkennung, Herkunftsseite, ggf. Benutzerkennung, Land): automatische Löschung nach %d Stunden.', $traffic_hours),
                'rate_limits'  => 'Anfragebegrenzung (IP-Adresse als Hashwert, Zähler): wird mit Ablauf des jeweiligen Zeitfensters verworfen, eine darüber hinausgehende Speicherung findet nicht statt.',
                'ai_bots'      => sprintf('Statistik zu KI-Crawlern (Name des Crawlers, Anzahl der Zugriffe): automatische Löschung nach %d Tagen; IP-Adressen werden hierbei nicht gespeichert.', $bot_days),
                'bot_stats'    => sprintf('Statistik zu Crawlern (angegebener Name und Anbieter, Anzahl der Zugriffe und Ergebnis der Echtheitsprüfung): automatische Löschung nach %d Tagen; IP-Adressen werden hierbei nicht gespeichert.', Model_BotHit::RETENTION_DAYS),
                'silentshield_pass_cookie' => 'Cookie f12sec_ss_pass (Prüfbescheinigung der Besucherprüfung): enthält nur eine signierte Ablaufzeit und keine Kennung, ist für die Durchführung der Prüfung technisch erforderlich und läuft nach 30 Minuten ab; es wird nur im Durchsetzungsmodus nach gelöster Prüfung gesetzt.',
                'login_ticket_cookie' => 'Cookie f12sec_login_ticket (Zugang zur verlegten Anmeldeseite): enthält nur einen Zufallswert, der serverseitig mit einem verschlüsselten Hashwert aus IP-Adresse und Browserkennung verknüpft ist; technisch erforderlich für die Anmeldung, solange die Anmeldeseite verlegt ist; beide Teile verfallen nach 5 Minuten.',
                'challenge_pass' => 'Prüfnachweis der Challenge (Hash aus Netzpräfix und Browserkennung, Zähler): Speicherung für 15 bis 30 Minuten zur Durchführung der Prüfung; kein Cookie, keine Speicherung der IP-Adresse.',
                'challenge_requests' => 'Hilfeanfragen der Challenge (Referenz, Hash des Besuchers, freiwillig E-Mail-Adresse und Nachricht): E-Mail-Adresse und Nachricht werden mit der Entscheidung gelöscht, die Anfrage selbst nach 90 Tagen; Ausnahmen enden mit ihrem Ablaufdatum.',
                'two_factor'   => 'Zwei-Faktor-Authentifizierung (Benutzerkennung, verschlüsseltes Geheimnis): Speicherung für die Dauer der Aktivierung durch die betroffene Person; Löschung bei Deaktivierung oder Löschung des Benutzerkontos.',
                'waf_learning' => 'Lernmodus der Firewall (Stichproben aus Anfragen, die von Besuchern übermittelte Eingaben enthalten können; je Stichprobe bis zu fünf gekürzte Netzkennungen, gebildet als Hashwert der anonymisierten IP-Adresse, ohne die Adresse selbst): keine automatische Löschung; die Daten werden mit Beendigung des Lernmodus verworfen.',
                'scanner'      => 'Scan-Ergebnisse (Dateipfade, Prüfsummen, Befunde zu eigenen Inhalten): keine Besucherdaten.',
                'audit_log'    => $audit_days > 0
                    ? sprintf('Änderungsprotokoll (Benutzerkennung, Anmeldename, IP-Adresse als Hashwert, vorgenommene Änderung): automatische Löschung nach %d Tagen.', $audit_days)
                    : 'Änderungsprotokoll (Benutzerkennung, Anmeldename, IP-Adresse als Hashwert, vorgenommene Änderung): keine automatische Löschung, solange das Protokoll aktiviert ist.',
                'db_snapshots' => 'Wiederherstellungspunkte der Datenbank (komprimierte Kopien von Einstellungen, Beiträgen und Benutzerdatensätzen; ohne Passwort-Hashwerte, Zurücksetzungs-Token und Sitzungen): eine Kopie wird gelöscht, sobald die zugehörige Zeile nicht mehr besteht.',
            ]);
        }

        return array_merge($lines, [
            'security_log' => sprintf('Security log (IP address, user ID where applicable, event): deleted automatically after %d days.', $log_days)
                . (!empty(Forge12_Security::getInstance()->get_settings()['log_network_prefix'])
                    ? ' Beside refused requests and failed sign-ins the network part of the address (IPv4 up to the third number, IPv6 the first three groups) is stored; it does not identify a single device.'
                    : '')
                . ' At a failed sign-in and at a sign-in lockout the user name that was tried, or the e-mail address, is stored only where such an account exists on this site; otherwise only the fact that the name is unknown is recorded. The security alert sent by e-mail to the recipients we entered names the same, and the address at most as its network part.',
            'ip_blocks'    => 'IP blocks (IP address, reason, country code): a temporary block is deleted when it expires; a block placed by hand stays until it is lifted.',
            'live_traffic' => sprintf('Request view (IP address, requested URL, browser identification, referring page, user ID where applicable, country): deleted automatically after %d hours.', $traffic_hours),
            'rate_limits'  => 'Rate limiting (IP address as a hash, counter): discarded once the time window has passed; nothing is retained beyond it.',
            'ai_bots'      => sprintf('AI crawler statistics (crawler name, number of requests): deleted automatically after %d days; no IP address is stored.', $bot_days),
            'bot_stats'    => sprintf('Crawler statistics (claimed name and vendor, number of requests and the result of the authenticity check): deleted automatically after %d days; no IP address is stored.', Model_BotHit::RETENTION_DAYS),
            'silentshield_pass_cookie' => 'Cookie f12sec_ss_pass (proof the visitor check was solved): holds only a signed expiry time and no identifier, is technically necessary for the check to work and expires after 30 minutes; it is set only in enforce mode and only after the check has been solved.',
            'login_ticket_cookie' => 'Cookie f12sec_login_ticket (access to the moved login page): holds only a random value, which the server links to a keyed hash of the IP address and browser identification; technically necessary for signing in while the login page is moved; both halves expire after 5 minutes.',
            'challenge_pass' => 'Challenge pass (hash of the network part and browser identification, counters): kept for 15 to 30 minutes so the check can work; no cookie, the IP address is not stored.',
            'challenge_requests' => 'Challenge help requests (reference, visitor hash, optionally e-mail address and message): e-mail address and message are deleted with the decision, the request itself after 90 days; exceptions end on their expiry date.',
            'two_factor'   => 'Two-factor authentication (user ID, encrypted secret): kept for as long as the user has it switched on; removed when they disable it or the account is deleted.',
            'waf_learning' => 'Firewall learning mode (samples from requests, which can contain input submitted by visitors; for each sample up to five shortened network tags, a hash of the anonymised IP address, without the address itself): no automatic deletion; the samples are discarded when learning mode is ended.',
            'scanner'      => 'Scan results (file paths, checksums, findings about the site\'s own content): no visitor data.',
            'audit_log'    => $audit_days > 0
                ? sprintf('Audit trail (user ID, login name, IP address as a hash, the change that was made): deleted automatically after %d days.', $audit_days)
                : 'Audit trail (user ID, login name, IP address as a hash, the change that was made): no automatic deletion for as long as the trail is switched on.',
            'db_snapshots' => 'Database restore points (compressed copies of settings, posts and user records; without password hashes, reset tokens or login sessions): a copy is deleted once the row it belongs to no longer exists.',
        ]);
    }

    /**
     * The finished sentences that filtered entries brought with them.
     *
     * Merged underneath the built-in wording rather than over it: an extension
     * adds to this page, it does not restate what the plugin says about its
     * own tables.
     *
     * @param string $kind Either 'stores' or 'transfers'.
     * @param string $lang Either 'de' or 'en'.
     * @return array<string, string> Entry id mapped to one finished line.
     * @since  3.6.6
     */
    private function filtered_lines(string $kind, string $lang): array
    {
        $entries = 'stores' === $kind ? $this->stores() : $this->transfers();
        $lines = [];

        foreach ($entries as $entry) {
            if (!empty($entry['policy'][$lang])) {
                $lines[$entry['id']] = (string) $entry['policy'][$lang];
            }
        }

        return $lines;
    }

    /**
     * The draft's own wording for each third party.
     *
     * Same reasoning as policy_lines(): product names carry across, but the
     * descriptions must not arrive in the wrong language.
     *
     * @param string $lang Either 'de' or 'en'.
     * @return array<string, string> Transfer id mapped to one finished line.
     * @since  3.3.44
     */
    private function policy_transfer_lines(string $lang): array
    {
        $lines = $this->filtered_lines('transfers', $lang);

        // What Pro puts in a Slack or Telegram message, the same for both. The
        // batch carries kinds, paths, counts and links; the attack alert and
        // the application password alert are the two that name more.
        $chat_de = ' Die Meldungen werden von unserem Server übermittelt. Sie können die Art des Ereignisses, Dateipfade von Befunden, Anzahlen, Hinweise auf ergriffene und empfohlene Maßnahmen sowie Links in den Verwaltungsbereich dieser Website enthalten. IP-Adressen von Besuchern, Benutzernamen und Beschreibungen von Besuchern enthalten sie nicht, mit zwei Ausnahmen: Die Meldung über eine erhöhte Angriffsrate nennt bis zu fünf der am häufigsten abgewiesenen IP-Adressen oder deren Netzabschnitt samt Land; die Meldung über ein neues Anwendungspasswort nennt das betroffene Administratorkonto und den Namen des Passworts. Die Übermittlung kann in ein Land außerhalb der EU erfolgen.';
        $chat_en = ' The alerts are sent by our server. They can contain the kind of event, file paths of findings, counts, notes on what was done and what to do, and links into the administration area of this website. They contain no visitor IP addresses, no user names and no descriptions of visitors, with two exceptions: the alert about an increased attack rate names up to five of the IP addresses turned away most often, or their network part, with their country; the alert about a new application password names the administrator account concerned and the name of the password. The transfer can be to a country outside the EU.';

        if ('de' === $lang) {
            return array_merge($lines, [
                'silentshield'  => 'SilentShield (Forge12 Interactive GmbH, Serverstandort Deutschland): Der Anmeldebereich ist durch eine Verhaltensprüfung geschützt. Dabei wird ein Skript des Anbieters im Browser geladen und die IP-Adresse an den Anbieter übermittelt. Die Prüfung erfolgt ausschließlich auf den Formularen für Anmeldung, Registrierung und Passwort-Zurücksetzung. Für das Ergebnis übermittelt unser Server dem Anbieter das Prüfzeichen des Formulars und den Pfad der Anmeldeseite, ohne Eingaben des Besuchers.',
                'silentshield_signals' => 'SilentShield, Meldung auffälliger Zugriffe und Abruf einer Reputationsliste (Forge12 Interactive GmbH, Serverstandort Deutschland): Unser Server meldet eine Anfrage, wenn die Firewall sie blockiert hat, die Anfragebegrenzung sie gebremst hat, ein Honeypot sie erfasst hat oder ihre Angabe, ein bekannter Crawler zu sein, die Überprüfung nicht bestanden hat. Diese Signale können falsch sein; auch ein rechtmäßiger Besucher kann dadurch gemeldet werden. Übermittelt werden ein Hashwert aus Netzabschnitt der IP-Adresse und Browserkennung, ein Grundcode und die auf die Stunde gerundete Zeit, bei Crawlern, die ihre Herkunft bestätigt haben, deren Name; keine IP-Adresse im Klartext und keine Browserkennung im Klartext. Der Schlüssel (Pepper) wird vom Anbieter je Konto vergeben und wechselt, die Hashwerte lassen sich daher nicht zwischen Konten vergleichen; der Anbieter kennt den Schlüssel und kann den Hashwert für jede Adresse und Browserkennung, die er prüfen will, selbst berechnen. Der Hashwert ist für den Anbieter daher pseudonym, nicht anonym, und kann ein personenbezogenes Datum sein. Zweck: Abwehr von Bots auf dieser Website; Rechtsgrundlage: unser berechtigtes Interesse an Sicherheit (Art. 6 Abs. 1 lit. f DSGVO). Ein getrennter Schalter übermittelt zwei grobe Merkmale von Anmeldungen, die der Dienst als menschlich beurteilt hat, ohne jede Kennung: die Browserfamilie (chrome, firefox, safari, edge, opera oder other) und die Hauptsprache des Browsers (zum Beispiel de); weder die Adresse noch die Browserkennung noch ein Hashwert werden mitgesendet. Die Übermittlung erfolgt vom Server, nicht aus dem Browser des Besuchers. Die zurückgelieferte Liste wird auf unserem Server abgeglichen; für den Abruf werden keine Besucherdaten übermittelt.',
                'hibp'          => 'Have I Been Pwned (Passwortprüfung): übermittelt werden ausschließlich die ersten fünf Zeichen eines Hashwerts des Passworts; ein Rückschluss auf das Passwort oder die Person ist ausgeschlossen.',
                'bot_ranges'    => 'Abruf der Adresslisten von Crawler-Betreibern (Google, Microsoft, OpenAI, Anthropic, Perplexity, DuckDuckGo, Apple, UptimeRobot, Jetpack): einmal pro Woche vom Server, damit ein echter Crawler von einem Nachahmer unterschieden werden kann; übermittelt wird nur die Browserkennung des Plugins, keine Besucherdaten.',
                'vulnerability' => 'Abfrage einer Schwachstellendatenbank: übermittelt werden ausschließlich Namen und Versionsnummern der installierten Erweiterungen, keine Besucherdaten.',
                'licence'       => 'Lizenz- und Aktualisierungsprüfung beim Hersteller: übermittelt werden die Adresse dieser Website und ggf. der Lizenzschlüssel, keine Besucherdaten.',
                'geoip'         => 'GeoIP-Datenbank: die Datenbank wird auf unseren Server geladen, die Zuordnung erfolgt lokal; es werden keine Besucherdaten übermittelt.',
                'telegram'      => 'Telegram (Benachrichtigungen; Empfänger ist Telegram als Anbieter des Dienstes Telegram, der die Meldungen an den von uns eingetragenen Chat zustellt):' . $chat_de,
                'monitoring'    => 'Externes Monitoring: übermittelt werden die Adresse dieser Website, die Administrator-E-Mail-Adresse sowie Statusmeldungen; IP-Hashwerte werden vor der Übermittlung gekürzt.',
                'rdap'          => 'Abfrage von Adressinhabern (RDAP): nur auf ausdrückliche Veranlassung eines Administrators; dabei wird die abgefragte IP-Adresse an das Register übermittelt.',
                'slack'         => 'Slack (Benachrichtigungen; Empfänger ist Slack Technologies als Anbieter des Dienstes Slack, in dem von uns eingetragenen Arbeitsbereich):' . $chat_de,
                'webhooks'      => 'Webhook-Abos: Sicherheitsereignisse werden an die von uns eingetragenen Adressen übermittelt und können IP-Adressen, betroffene Benutzerkonten und aufgerufene Adressen enthalten.',
            ]);
        }

        return array_merge($lines, [
            'silentshield'  => 'SilentShield (Forge12 Interactive GmbH, servers in Germany): the login area is protected by a behaviour check. A script from the provider is loaded in the browser and the IP address is transmitted to them. The check runs on the login, registration and password reset forms only. To obtain the result, our server sends the provider the check token of the form and the path of the login page, without anything the visitor entered.',
            'silentshield_signals' => 'SilentShield, reporting of suspicious requests and retrieval of a reputation list (Forge12 Interactive GmbH, servers in Germany): our server reports a request when the firewall blocked it, the rate limiter throttled it, a honeypot caught it, or its claim to be a known crawler failed verification. These signals can be wrong, so a legitimate visitor can be reported as well. Sent are a keyed hash of the IP address prefix and the User-Agent, a reason code and the time rounded to the hour, and for crawlers that proved who they are, their name; no IP address in clear text and no User-Agent in clear text. The key (pepper) is issued per account by the provider and rotates, so the hashes cannot be compared between accounts; the provider knows the key and can recompute the hash for any address and User-Agent it wants to test, so the hash is pseudonymous to the provider, not anonymous, and can still be personal data. Purpose: bot defence for this website; legal basis: our legitimate interest in security (Art. 6(1)(f) GDPR). A separate switch sends two coarse features of logins the service judged to be human, without any identifier: the browser family (chrome, firefox, safari, edge, opera or other) and the main language of the browser (for example de); neither the address, the User-Agent nor a hash is sent with them. The transfer is made by the server, not from the visitor\'s browser. The list that comes back is matched on our server; no visitor data is sent for the retrieval.',
            'hibp'          => 'Have I Been Pwned (password check): only the first five characters of a hash of the password are sent; neither the password nor the person can be derived from it.',
            'bot_ranges'    => 'Retrieval of the address lists published by crawler operators (Google, Microsoft, OpenAI, Anthropic, Perplexity, DuckDuckGo, Apple, UptimeRobot, Jetpack): once a week from the server, so a real crawler can be told from an impostor; only the plugin\'s user agent is sent, no visitor data.',
            'vulnerability' => 'Vulnerability database lookup: only the names and version numbers of installed extensions are sent, no visitor data.',
            'licence'       => 'Licence and update check with the vendor: the address of this website and, where applicable, the licence key; no visitor data.',
            'geoip'         => 'GeoIP database: the database is downloaded to our server and lookups happen locally; no visitor data is transmitted.',
            'telegram'      => 'Telegram (notifications; the recipient is Telegram, as the provider of the Telegram service, which delivers the alerts to the chat we entered):' . $chat_en,
            'monitoring'    => 'External monitoring: the address of this website, the administrator email address and status reports are transmitted; IP hashes are shortened beforehand.',
            'rdap'          => 'Address ownership lookup (RDAP): only when an administrator asks for it; the address being looked up is sent to the registry.',
            'slack'         => 'Slack (notifications; the recipient is Slack Technologies, as the provider of the Slack service, in the workspace we entered):' . $chat_en,
            'webhooks'      => 'Webhook subscriptions: security events are delivered to the addresses we subscribed and can contain IP addresses, the accounts concerned and the pages requested.',
        ]);
    }

    /**
     * The German draft.
     *
     * @return string The draft text.
     * @since  3.3.44
     */
    private function policy_text_de(): string
    {
        $s = $this->settings();
        $active = $this->active();
        $ip = $this->ip_storage();

        $log_days = (int) ($s['log_retention_days'] ?? 90);

        $out = "Sicherheits-Plugin (Forge12 Security)\n\n";
        $out .= "Zum Schutz dieser Website vor Angriffen setzen wir das Plugin Forge12 Security ein. ";
        $out .= "Es verarbeitet dabei personenbezogene Daten, im Wesentlichen die IP-Adresse abrufender Systeme. ";
        $out .= "Rechtsgrundlage ist unser berechtigtes Interesse an einem sicheren und verfügbaren Betrieb dieser Website (Art. 6 Abs. 1 lit. f DSGVO).\n\n";

        $out .= $ip['reversible']
            ? "IP-Adressen werden als Hashwert und zusätzlich verschlüsselt gespeichert. Die verschlüsselte Fassung kann durch uns wieder lesbar gemacht werden, um Sperren nachvollziehen zu können.\n\n"
            : "IP-Adressen werden ausschließlich als Hashwert gespeichert. Ein Hashwert lässt sich nicht in die ursprüngliche Adresse zurückrechnen.\n\n";

        $out .= "Im Einzelnen werden folgende Daten gespeichert und nach den genannten Fristen automatisch gelöscht:\n\n";

        $lines = $this->policy_lines('de');
        foreach ($active['stores'] as $store) {
            if (isset($lines[$store['id']])) {
                $out .= '— ' . $lines[$store['id']] . "\n";
            }
        }

        $out .= "\nDie Löschung erfolgt selbsttätig durch zeitgesteuerte Aufgaben; ";
        $out .= sprintf(
            "Sicherheitsereignisse werden nach %d Tagen entfernt.\n\n",
            $log_days
        );

        if (!empty($active['transfers'])) {
            $t_lines = $this->policy_transfer_lines('de');
            $out .= "Übermittlung an Dritte:\n\n";
            foreach ($active['transfers'] as $t) {
                if (isset($t_lines[$t['id']])) {
                    $out .= '— ' . $t_lines[$t['id']] . "\n";
                }
            }
            $out .= "\n";
        }

        $out .= "Betroffenenrechte: Auskunfts- und Löschersuchen werden über die Datenschutz-Werkzeuge von WordPress beantwortet; ";
        $out .= "die vom Plugin gespeicherten Daten sind darin enthalten.\n";

        return $out;
    }

    /**
     * The English draft.
     *
     * @return string The draft text.
     * @since  3.3.44
     */
    private function policy_text_en(): string
    {
        $s = $this->settings();
        $active = $this->active();
        $ip = $this->ip_storage();

        $log_days = (int) ($s['log_retention_days'] ?? 90);

        $out = "Security plugin (Forge12 Security)\n\n";
        $out .= "We use the Forge12 Security plugin to protect this website against attacks. ";
        $out .= "In doing so it processes personal data, principally the IP address of systems requesting pages. ";
        $out .= "The lawful basis is our legitimate interest in operating this site securely and keeping it available (Art. 6(1)(f) GDPR).\n\n";

        $out .= $ip['reversible']
            ? "IP addresses are stored as a hash and additionally in encrypted form. We are able to read the encrypted copy back in order to review a block.\n\n"
            : "IP addresses are stored as a hash only. A hash cannot be turned back into the original address.\n\n";

        $out .= "The following data is stored, and deleted automatically after the periods given:\n\n";

        $lines = $this->policy_lines('en');
        foreach ($active['stores'] as $store) {
            if (isset($lines[$store['id']])) {
                $out .= '— ' . $lines[$store['id']] . "\n";
            }
        }

        $out .= "\nDeletion happens by itself through scheduled tasks; ";
        $out .= sprintf(
            "security events are removed after %d days.\n\n",
            $log_days
        );

        if (!empty($active['transfers'])) {
            $t_lines = $this->policy_transfer_lines('en');
            $out .= "Disclosure to third parties:\n\n";
            foreach ($active['transfers'] as $t) {
                if (isset($t_lines[$t['id']])) {
                    $out .= '— ' . $t_lines[$t['id']] . "\n";
                }
            }
            $out .= "\n";
        }

        $out .= "Data subject rights: access and erasure requests are answered through WordPress's own privacy tools; ";
        $out .= "the data stored by the plugin is included there.\n";

        return $out;
    }
}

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
use Forge12\Security\Model\Model_DatabaseFinding;

/**
 * Database scanner extension that checks WordPress database content for malicious patterns.
 *
 * Scans options, posts, comments, and users for injected malware, suspicious URLs,
 * and other indicators of compromise stored in database records.
 *
 * @since 3.0.0
 */
class Extension_Scanner_Database extends BaseControllerComponent
{
    /**
     * Batch size for database queries.
     *
     * @since 3.0.0
     */
    private const BATCH_SIZE = 500;

    /**
     * Patterns fit to be run against text a person wrote.
     *
     * The signature set describes PHP source. Posts and comments are prose, and
     * running one against the other produced exactly what that mismatch
     * predicts: two German articles were reported as webshells, at critical
     * severity, because a signature looked for the word "behinder" and the
     * articles discussed Behindertentoiletten and Behinderte. Meanwhile the
     * real backdoor on the same installation was reported as "high".
     *
     * Tightening that one signature was treating the symptom. WordPress does
     * not execute post content as PHP, so a PHP source signature matching an
     * article cannot describe anything that could happen — every match it
     * produces is noise by construction, and the next one would have been a
     * different word. Authored text is checked against patterns written for
     * injected content instead.
     *
     * @var array
     * @since 3.3.22
     */
    private array $content_patterns = [];

    /**
     * Patterns applied to the values of wp_options.
     *
     * @var array
     * @since 3.3.51
     */
    private array $option_patterns = [];

    /**
     * URL blocklist data.
     *
     * @var array
     * @since 3.0.0
     */
    private array $url_blocklist = [];

    /**
     * Initialize the database scanner hooks.
     *
     * @return void
     * @since  3.0.0
     */
    public function on_init(): void
    {
        add_action('f12sec_db_scan', [$this, 'run_scan']);

        // Old values kept after an edit or removal expire with the daily
        // cleanup instead of staying in the database for good (F12S-64).
        add_action('f12sec_log_cleanup', [DatabaseRecord::class, 'prune']);
    }

    /**
     * Run the full database scan across all enabled scan targets.
     *
     * @return void
     * @since  3.0.0
     */
    public function run_scan(): void
    {
        $lock_key = 'f12sec_db_scan_lock';
        if (get_transient($lock_key)) {
            return; // Another scan is already running
        }
        set_transient($lock_key, time(), 600); // 10 min lock

        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['scanner_db_scan_enabled'])) {
            delete_transient($lock_key);
            return;
        }

        // Load patterns and blocklist
        $this->content_patterns = self::stored_content_patterns();
        $this->option_patterns  = self::option_patterns();
        $this->url_blocklist = $this->load_url_blocklist();

        // Initialize scan state
        $state = [
            'phase'      => 'starting',
            'started_at' => current_time('mysql', true),
            'completed'  => false,
            'findings'   => 0,
        ];

        set_transient('f12sec_db_scan_state', wp_json_encode($state), DAY_IN_SECONDS);

        global $wpdb;

        // Taken before the first phase, and used afterwards to decide what this
        // pass did not find again. A finding still present updates last_seen as
        // it is recorded; anything left older than this was not reproduced.
        $started = current_time('mysql', true);
        $examined = [];

        if (!empty($settings['scanner_db_scan_options'])) {
            $state['phase'] = 'options';
            set_transient('f12sec_db_scan_state', wp_json_encode($state), DAY_IN_SECONDS);
            $state['findings'] += $this->scan_options();
            $examined[] = $wpdb->options;
        }

        if (!empty($settings['scanner_db_scan_posts'])) {
            $state['phase'] = 'posts';
            set_transient('f12sec_db_scan_state', wp_json_encode($state), DAY_IN_SECONDS);
            $state['findings'] += $this->scan_posts();
            $examined[] = $wpdb->posts;
        }

        if (!empty($settings['scanner_db_scan_comments'])) {
            $state['phase'] = 'comments';
            set_transient('f12sec_db_scan_state', wp_json_encode($state), DAY_IN_SECONDS);
            $state['findings'] += $this->scan_comments();
            $examined[] = $wpdb->comments;
        }

        $state['phase'] = 'users';
        set_transient('f12sec_db_scan_state', wp_json_encode($state), DAY_IN_SECONDS);
        $state['findings'] += $this->scan_users();
        $examined[] = $wpdb->users;

        // A scan that only ever adds leaves the screen showing conclusions it
        // has since stopped drawing. Findings the pass did not reproduce are
        // removed — but only for the tables it actually looked at, because a
        // phase that is switched off finds nothing there and that is not the
        // same as finding nothing wrong.
        $state['removed'] = (new Model_DatabaseFinding($app))->delete_stale($examined, $started);

        // Mark scan complete
        $state['phase'] = 'complete';
        $state['completed'] = true;
        $state['completed_at'] = current_time('mysql', true);
        set_transient('f12sec_db_scan_state', wp_json_encode($state), DAY_IN_SECONDS);

        delete_transient($lock_key);

        do_action(
            'forge12_security/log',
            'db_scan_completed',
            sprintf(
                /* translators: %d: number of findings */
                _n('Database scan completed. %d finding detected.', 'Database scan completed. %d findings detected.', (int) $state['findings'], 'forge12-security'),
                $state['findings']
            ) . ($state['removed'] > 0
                ? ' ' . sprintf(
                    /* translators: %d: number of findings no longer present */
                    _n('%d earlier finding is no longer present and was removed.', '%d earlier findings are no longer present and were removed.', (int) $state['removed'], 'forge12-security'),
                    $state['removed']
                )
                : ''),
            $state['findings'] > 0 ? 'warning' : 'info',
            [
                'findings'   => $state['findings'],
                'removed'    => $state['removed'],
                'completed'  => current_time('mysql', true),
            ]
        );
    }

    /**
     * Scan the wp_options table for malicious content.
     *
     * @return int Number of findings detected.
     * @since  3.0.0
     */
    private function scan_options(): int
    {
        global $wpdb;

        $app = Forge12_Security::getInstance();
        $model = new Model_DatabaseFinding($app);
        $findings_count = 0;
        $offset = 0;
        $memory_limit = wp_convert_hr_to_bytes(ini_get('memory_limit'));

        do {
            $rows = $wpdb->get_results(
                $wpdb->prepare(
                    "SELECT option_id, option_name, option_value FROM {$wpdb->options} LIMIT %d OFFSET %d",
                    self::BATCH_SIZE,
                    $offset
                ),
                ARRAY_A
            );

            if (empty($rows)) {
                break;
            }

            foreach ($rows as $row) {
                $option_name = $row['option_name'];

                if (self::excluded_option($option_name)) {
                    continue;
                }

                $option_value = $row['option_value'];

                // Handle serialized data — without building any object from it.
                $unserialized = self::read_stored($option_value);
                $strings_to_check = self::extract_strings($unserialized);

                foreach ($strings_to_check as $string) {
                    // Explicitly the option set. Leaving the argument off falls
                    // through to the PHP file signatures, which is what this
                    // did until 3.3.51 — see option_patterns().
                    $matches = $this->check_content_for_patterns($string, $this->option_patterns);

                    foreach ($matches as $match) {
                        $model = new Model_DatabaseFinding($app);
                        $model->set_property_value('table_name_value', $wpdb->options);
                        $model->set_property_value('record_id', (int) $row['option_id']);
                        $model->set_property_value('column_name', 'option_value');
                        $model->set_property_value('finding_type', $match['type']);
                        $model->set_property_value('finding_detail', sprintf(
                            'Option "%s": %s',
                            $row['option_name'],
                            $match['detail']
                        ));
                        $model->set_property_value('severity', $match['severity']);
                        $model->set_property_value('status', 'new');
                        $model->save();
                        unset($model); // Explicit cleanup
                        $findings_count++;
                    }

                    // Check URLs against blocklist
                    $urls = $this->extract_urls($string);
                    $blocked = $this->check_urls_against_blocklist($urls);

                    foreach ($blocked as $blocked_url) {
                        $model = new Model_DatabaseFinding($app);
                        $model->set_property_value('table_name_value', $wpdb->options);
                        $model->set_property_value('record_id', (int) $row['option_id']);
                        $model->set_property_value('column_name', 'option_value');
                        $model->set_property_value('finding_type', 'blocklisted_url');
                        $model->set_property_value('finding_detail', sprintf(
                            'Option "%s": Blocklisted URL found: %s (%s)',
                            $row['option_name'],
                            $blocked_url['url'],
                            $blocked_url['reason']
                        ));
                        $model->set_property_value('severity', 'high');
                        $model->set_property_value('status', 'new');
                        $model->save();
                        unset($model); // Explicit cleanup
                        $findings_count++;
                    }
                }
            }

            // Memory guard: break if memory usage is high
            if (memory_get_usage(true) > $memory_limit * 0.8) {
                break;
            }

            $offset += self::BATCH_SIZE;
        } while (count($rows) === self::BATCH_SIZE);

        return $findings_count;
    }

    /**
     * Scan the wp_posts table for malicious content in published posts.
     *
     * @return int Number of findings detected.
     * @since  3.0.0
     */
    private function scan_posts(): int
    {
        global $wpdb;

        $app = Forge12_Security::getInstance();
        $model = new Model_DatabaseFinding($app);
        $findings_count = 0;
        $offset = 0;
        $memory_limit = wp_convert_hr_to_bytes(ini_get('memory_limit'));

        do {
            $rows = $wpdb->get_results(
                $wpdb->prepare(
                    "SELECT ID, post_title, post_content FROM {$wpdb->posts} WHERE post_status = 'publish' LIMIT %d OFFSET %d",
                    self::BATCH_SIZE,
                    $offset
                ),
                ARRAY_A
            );

            if (empty($rows)) {
                break;
            }

            foreach ($rows as $row) {
                $combined_content = $row['post_title'] . ' ' . $row['post_content'];

                // Authored text: only patterns describing injected content.
                $matches = $this->check_content_for_patterns($combined_content, $this->content_patterns);

                foreach ($matches as $match) {
                    $model = new Model_DatabaseFinding($app);
                    $model->set_property_value('table_name_value', $wpdb->posts);
                    $model->set_property_value('record_id', (int) $row['ID']);
                    $model->set_property_value('column_name', 'post_content');
                    $model->set_property_value('finding_type', $match['type']);
                    $model->set_property_value('finding_detail', sprintf(
                        'Post ID %d: %s',
                        $row['ID'],
                        $match['detail']
                    ));
                    $model->set_property_value('severity', $match['severity']);
                    $model->set_property_value('status', 'new');
                    $model->save();
                    unset($model); // Explicit cleanup
                    $findings_count++;
                }

                // Extract and check URLs
                $urls = $this->extract_urls($combined_content);
                $blocked = $this->check_urls_against_blocklist($urls);

                foreach ($blocked as $blocked_url) {
                    $model = new Model_DatabaseFinding($app);
                    $model->set_property_value('table_name_value', $wpdb->posts);
                    $model->set_property_value('record_id', (int) $row['ID']);
                    $model->set_property_value('column_name', 'post_content');
                    $model->set_property_value('finding_type', 'blocklisted_url');
                    $model->set_property_value('finding_detail', sprintf(
                        'Post ID %d: Blocklisted URL found: %s (%s)',
                        $row['ID'],
                        $blocked_url['url'],
                        $blocked_url['reason']
                    ));
                    $model->set_property_value('severity', 'high');
                    $model->set_property_value('status', 'new');
                    $model->save();
                    unset($model); // Explicit cleanup
                    $findings_count++;
                }
            }

            // Memory guard: break if memory usage is high
            if (memory_get_usage(true) > $memory_limit * 0.8) {
                break;
            }

            $offset += self::BATCH_SIZE;
        } while (count($rows) === self::BATCH_SIZE);

        return $findings_count;
    }

    /**
     * Scan the wp_comments table for malicious content in approved comments.
     *
     * @return int Number of findings detected.
     * @since  3.0.0
     */
    private function scan_comments(): int
    {
        global $wpdb;

        $app = Forge12_Security::getInstance();
        $model = new Model_DatabaseFinding($app);
        $findings_count = 0;
        $offset = 0;
        $memory_limit = wp_convert_hr_to_bytes(ini_get('memory_limit'));

        do {
            $rows = $wpdb->get_results(
                $wpdb->prepare(
                    "SELECT comment_ID, comment_content, comment_author_url FROM {$wpdb->comments} WHERE comment_approved = '1' LIMIT %d OFFSET %d",
                    self::BATCH_SIZE,
                    $offset
                ),
                ARRAY_A
            );

            if (empty($rows)) {
                break;
            }

            foreach ($rows as $row) {
                $combined_content = $row['comment_content'] . ' ' . $row['comment_author_url'];

                // A comment is somebody's prose too, and more of it is written
                // by strangers than a post is.
                $matches = $this->check_content_for_patterns($combined_content, $this->content_patterns);

                foreach ($matches as $match) {
                    $model = new Model_DatabaseFinding($app);
                    $model->set_property_value('table_name_value', $wpdb->comments);
                    $model->set_property_value('record_id', (int) $row['comment_ID']);
                    $model->set_property_value('column_name', 'comment_content');
                    $model->set_property_value('finding_type', $match['type']);
                    $model->set_property_value('finding_detail', sprintf(
                        'Comment ID %d: %s',
                        $row['comment_ID'],
                        $match['detail']
                    ));
                    $model->set_property_value('severity', $match['severity']);
                    $model->set_property_value('status', 'new');
                    $model->save();
                    unset($model); // Explicit cleanup
                    $findings_count++;
                }

                // Extract and check URLs
                $urls = $this->extract_urls($combined_content);
                $blocked = $this->check_urls_against_blocklist($urls);

                foreach ($blocked as $blocked_url) {
                    $model = new Model_DatabaseFinding($app);
                    $model->set_property_value('table_name_value', $wpdb->comments);
                    $model->set_property_value('record_id', (int) $row['comment_ID']);
                    $model->set_property_value('column_name', 'comment_content');
                    $model->set_property_value('finding_type', 'blocklisted_url');
                    $model->set_property_value('finding_detail', sprintf(
                        'Comment ID %d: Blocklisted URL found: %s (%s)',
                        $row['comment_ID'],
                        $blocked_url['url'],
                        $blocked_url['reason']
                    ));
                    $model->set_property_value('severity', 'high');
                    $model->set_property_value('status', 'new');
                    $model->save();
                    unset($model); // Explicit cleanup
                    $findings_count++;
                }
            }

            // Memory guard: break if memory usage is high
            if (memory_get_usage(true) > $memory_limit * 0.8) {
                break;
            }

            $offset += self::BATCH_SIZE;
        } while (count($rows) === self::BATCH_SIZE);

        return $findings_count;
    }

    /**
     * Administrators the tables contain but the user queries do not return.
     *
     * A backdoor that installs an administrator has to stop somebody noticing
     * it, and there is only one place to do that: the queries behind the users
     * screen and the REST API. Whatever meta key it marks the account with and
     * whichever filter it hangs on, the account has to come back from the
     * database and not come back from WP_User_Query. Asking both and comparing
     * is therefore a check on the effect rather than on any particular way of
     * producing it — the same reasoning as the behaviour rules in the file
     * scanner, applied to users.
     *
     * The role is confirmed by reading the capabilities rather than trusting
     * the LIKE that found the row: a custom role named "shop_administrator"
     * matches that pattern and would otherwise be reported as hidden purely
     * because get_users() correctly did not call it an administrator.
     *
     * @param array $admin_users Rows from the users/usermeta join.
     * @return array<int, true> User IDs that are missing from the listings.
     * @since  3.3.22
     */
    private function administrators_hidden_from_listings(array $admin_users): array
    {
        if (empty($admin_users)) {
            return [];
        }

        $listed = array_flip(array_map('intval', (array) get_users([
            'role'   => 'administrator',
            'fields' => 'ID',
            'number' => -1,
        ])));

        $hidden = [];

        foreach ($admin_users as $user) {
            $capabilities = self::read_stored($user['meta_value'] ?? '');

            // Only accounts that genuinely hold the role.
            if (!is_array($capabilities) || empty($capabilities['administrator'])) {
                continue;
            }

            $id = (int) $user['ID'];

            if (!isset($listed[$id])) {
                $hidden[$id] = true;
            }
        }

        return $hidden;
    }

    /**
     * Scan users for suspicious admin accounts and unexpected capabilities.
     *
     * This used to ask which administrators had been created since the last
     * scan, and it is worth being precise about what that cost. On the
     * installation this was rewritten from, a backdoor created a hidden
     * administrator on the 31st. The scan that ran next reported it, once. The
     * six daily scans that followed reported nothing, because the account was
     * no longer new — and the account was still there, still an administrator,
     * still invisible on the users screen. A check that answers "has anything
     * changed since yesterday" cannot answer "is anything wrong", and it is the
     * second question an operator is asking when they open a scan report.
     *
     * So every administrator is examined on every scan, and the reasons are
     * properties of the account rather than of the calendar.
     *
     * @return int Number of findings detected.
     * @since  3.0.0
     */
    private function scan_users(): int
    {
        global $wpdb;

        $app = Forge12_Security::getInstance();
        $findings_count = 0;

        $cap_key = $wpdb->prefix . 'capabilities';

        // Every administrator, read straight from the tables. Deliberately not
        // get_users(): the whole point of the comparison below is that the two
        // can disagree.
        $admin_users = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT u.ID, u.user_login, u.user_email, u.user_registered, um.meta_value
                 FROM {$wpdb->users} u
                 INNER JOIN {$wpdb->usermeta} um ON u.ID = um.user_id
                 WHERE um.meta_key = %s
                 AND um.meta_value LIKE %s",
                $cap_key,
                '%administrator%'
            ),
            ARRAY_A
        );

        $hidden = $this->administrators_hidden_from_listings($admin_users);

        // Suspicious usernames
        $suspicious_usernames = [
            'admin', 'test', 'administrator', 'root', 'user', 'demo',
            'guest', 'support', 'manager', 'superadmin', 'sysadmin',
            'webmaster', 'backup', 'temp', 'default', 'system',
        ];

        foreach ($admin_users as $user) {
            $reasons = [];

            // Each reason carries its own severity, because they are not the
            // same kind of statement. Now that every administrator is examined
            // on every scan rather than only newly created ones, a standing
            // weakness would otherwise be reported at the same level as an
            // active compromise, on every scan, for ever — which is how a
            // report teaches its reader to skim.

            // An administrator the users screen does not list. The one reason
            // here that does not fade: as long as something filters the account
            // out of the queries that would show it, every scan reports it
            // again. It is also the only one describing the attack rather than
            // a circumstance around it — whatever meta key or filter a given
            // backdoor uses, the effect it needs is that the account cannot be
            // seen, and the effect is what this measures.
            if (isset($hidden[(int) $user['ID']])) {
                $reasons[] = [
                    'severity' => 'critical',
                    'text'     => sprintf(
                        /* translators: %s: user login */
                        __('Administrator "%s" exists in the database but is not returned when the users screen asks for the administrators. Something is filtering it out of that query.', 'forge12-security'),
                        $user['user_login']
                    ),
                ];
            }

            // A guessable administrator name. Worth saying once; not an
            // incident, and not something to shout about every twelve hours.
            if (in_array(strtolower($user['user_login']), $suspicious_usernames, true)) {
                $reasons[] = [
                    'severity' => 'medium',
                    'text'     => sprintf(
                        /* translators: %s: user login */
                        __('Administrator with a commonly attacked username: %s. Brute-force attempts start with names like this, so it is worth renaming even though nothing is known to be wrong.', 'forge12-security'),
                        $user['user_login']
                    ),
                ];
            }

            // Recently created. This one is genuinely about the moment, and it
            // stops applying by itself after two days.
            $registered_time = strtotime((string) $user['user_registered']);
            if ($registered_time && $registered_time > strtotime('-48 hours')) {
                $reasons[] = [
                    'severity' => 'high',
                    'text'     => sprintf(
                        /* translators: %s: registration date */
                        __('Administrator account created within the last 48 hours: %s. If you did not create it, treat the site as compromised.', 'forge12-security'),
                        $user['user_registered']
                    ),
                ];
            }

            foreach ($reasons as $reason) {
                $model = new Model_DatabaseFinding($app);
                $model->set_property_value('table_name_value', $wpdb->users);
                $model->set_property_value('record_id', (int) $user['ID']);
                $model->set_property_value('column_name', 'user_login');
                $model->set_property_value('finding_type', 'suspicious_user');
                $model->set_property_value('finding_detail', $reason['text']);
                $model->set_property_value('severity', $reason['severity']);
                $model->set_property_value('status', 'new');
                $model->save();
                unset($model); // Explicit cleanup
                $findings_count++;
            }
        }

        // Check for users with unexpected capabilities (subscriber/contributor with elevated caps)
        $all_users_meta = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT um.user_id, um.meta_value, u.user_login
                 FROM {$wpdb->usermeta} um
                 INNER JOIN {$wpdb->users} u ON u.ID = um.user_id
                 WHERE um.meta_key = %s",
                $cap_key
            ),
            ARRAY_A
        );

        $dangerous_caps = [
            'edit_plugins', 'edit_themes', 'edit_files',
            'install_plugins', 'install_themes', 'upload_plugins',
            'upload_themes', 'delete_plugins', 'delete_themes',
            'update_core', 'unfiltered_html', 'unfiltered_upload',
        ];

        foreach ($all_users_meta as $user_meta) {
            $capabilities = self::read_stored($user_meta['meta_value']);

            if (!is_array($capabilities)) {
                continue;
            }

            // Skip administrators (they should have these caps)
            if (isset($capabilities['administrator']) && $capabilities['administrator']) {
                continue;
            }

            foreach ($dangerous_caps as $cap) {
                if (isset($capabilities[$cap]) && $capabilities[$cap]) {
                    $model = new Model_DatabaseFinding($app);
                    $model->set_property_value('table_name_value', $wpdb->usermeta);
                    $model->set_property_value('record_id', (int) $user_meta['user_id']);
                    $model->set_property_value('column_name', 'meta_value');
                    $model->set_property_value('finding_type', 'unexpected_capability');
                    $model->set_property_value('finding_detail', sprintf(
                        'User "%s" (ID: %d) has unexpected capability: %s',
                        $user_meta['user_login'],
                        $user_meta['user_id'],
                        $cap
                    ));
                    $model->set_property_value('severity', 'high');
                    $model->set_property_value('status', 'new');
                    $model->save();
                    unset($model); // Explicit cleanup
                    $findings_count++;
                }
            }
        }

        // Store last completed scan time
        set_transient('f12sec_db_scan_last_completed', current_time('mysql', true), 0);

        return $findings_count;
    }

    /**
     * Extract all URLs from content using regex.
     *
     * @param string $content The content to extract URLs from.
     * @return array Array of unique URLs found.
     * @since  3.0.0
     */
    public function extract_urls(string $content): array
    {
        if (empty($content)) {
            return [];
        }

        $matches = [];
        preg_match_all('/https?:\/\/[^\s\'"<>\)]+/i', $content, $matches);

        if (empty($matches[0])) {
            return [];
        }

        return array_unique($matches[0]);
    }

    /**
     * Check an array of URLs against the blocklist.
     *
     * @param array $urls Array of URLs to check.
     * @return array Array of matched URLs with 'url' and 'reason' keys.
     * @since  3.0.0
     */
    public function check_urls_against_blocklist(array $urls): array
    {
        if (empty($urls) || empty($this->url_blocklist)) {
            return [];
        }

        $blocked = [];
        $blocklist_domains = $this->url_blocklist['domains'] ?? [];
        // Both lists here. The file scanner takes only the first, because
        // the second describes URL shapes that are ordinary in source code.
        $blocklist_patterns = array_merge(
            (array) ($this->url_blocklist['patterns'] ?? []),
            (array) ($this->url_blocklist['patterns_db_only'] ?? [])
        );

        foreach ($urls as $url) {
            $parsed = wp_parse_url($url);
            $host = $parsed['host'] ?? '';

            if (empty($host)) {
                continue;
            }

            // Check domain against blocklist domains
            foreach ($blocklist_domains as $blocked_domain) {
                if ($host === $blocked_domain || str_ends_with($host, '.' . $blocked_domain)) {
                    $blocked[] = [
                        'url'    => $url,
                        'reason' => sprintf('Domain matches blocklist: %s', $blocked_domain),
                    ];
                    continue 2;
                }
            }

            // Check URL against blocklist patterns
            foreach ($blocklist_patterns as $pattern) {
                if (preg_match($pattern, $url)) {
                    $blocked[] = [
                        'url'    => $url,
                        'reason' => 'URL matches suspicious pattern',
                    ];
                    continue 2;
                }
            }
        }

        return $blocked;
    }

    /**
     * Check content against a pattern set.
     *
     * The set is required. It used to default to the PHP file signatures, and
     * scan_options() omitted it for years without anyone noticing — the values
     * of wp_options were being judged by 282 patterns written to describe
     * source files. A caller that forgets the argument should now fail loudly
     * rather than silently get the widest possible set.
     *
     * @param string $content  The content to check.
     * @param array  $patterns The set to apply.
     * @return array Array of matches with 'type', 'detail', and 'severity' keys.
     * @since  3.0.0
     */
    private function check_content_for_patterns(string $content, array $patterns): array
    {
        if (empty($content) || empty($patterns)) {
            return [];
        }

        $matches = [];

        foreach ($patterns as $pattern) {
            if (empty($pattern['pattern'])) {
                continue;
            }

            $hit = [];

            if (!preg_match($pattern['pattern'], $content, $hit, PREG_OFFSET_CAPTURE)) {
                continue;
            }

            $matches[] = [
                'type'     => $pattern['category'] ?? 'malware_pattern',
                'detail'   => sprintf(
                    /* translators: 1: signature name, 2: the matched text in its surrounding context */
                    __('Pattern matched: %1$s — found: %2$s', 'forge12-security'),
                    $pattern['name'] ?? 'Unknown',
                    self::excerpt($content, (string) $hit[0][0], (int) $hit[0][1])
                ),
                'severity' => $pattern['severity'] ?? 'high',
            ];
        }

        return $matches;
    }

    /**
     * The matched text with enough around it to judge by.
     *
     * These signatures were written for PHP source and are applied here to
     * whatever people wrote in their posts, so some of them will match prose:
     * one of them looked for the bare word "behinder" and duly reported every
     * German page containing "Behinderung" as a webshell. Throwing the match
     * away and reporting only "Pattern matched" left the operator staring at a
     * critical finding with nothing to weigh — and nothing to act on, since the
     * plugin no longer knew what it had objected to either.
     *
     * @param string $content The full content that was searched.
     * @param string $needle  The text that matched.
     * @param int    $offset  Where the match starts, in bytes.
     * @return string A short, escaped excerpt centred on the match.
     * @since  3.3.4
     */
    private static function excerpt(string $content, string $needle, int $offset): string
    {
        $around = 60;
        $start = max(0, $offset - $around);
        $length = strlen($needle) + ($offset - $start) + $around;

        $excerpt = substr($content, $start, $length);
        $excerpt = preg_replace('/\s+/', ' ', (string) $excerpt);
        $excerpt = trim((string) $excerpt);

        // The content may be any encoding at all; a broken tail would make the
        // finding unreadable in JSON.
        if (function_exists('mb_convert_encoding')) {
            $excerpt = (string) mb_convert_encoding($excerpt, 'UTF-8', 'UTF-8');
        }

        $prefix = $start > 0 ? '…' : '';
        $suffix = ($start + $length) < strlen($content) ? '…' : '';

        return sprintf('"%s%s%s"', $prefix, $excerpt, $suffix);
    }

    /**
     * Whether an option is one this scanner does not read as code.
     *
     * Two groups, for two different reasons.
     *
     * Ours. f12sec_feed_rules holds the signature set this scanner works from,
     * rule names included — "Backdoor - eval(base64_decode)", "RCE: assert() as
     * code exec" and three hundred more. Reading those back as stored code made
     * the plugin report its own rule book as twelve high-severity findings on
     * every installation with the feed populated. f12sec_persistence_report is
     * the same shape from the other side: it keeps the crontab lines a scan
     * found, so a genuinely malicious one would be reported a second time, as a
     * finding in our own option. Matched by prefix rather than by name, because
     * a name list is exactly what went stale here: the feed option was added and
     * nobody came back to this one.
     *
     * WordPress's own, and the ones plugins fill with markup on purpose. A
     * transient holds a copy of something fetched from elsewhere, and the
     * elsewhere is what a scan should judge; a text widget holds markup because
     * that is what a text widget is for.
     *
     * Public because the Pro add-on's database walk covers the same table with
     * its own patterns and had none of this: it reported f12sec_feed_rules on
     * every installation, twice a day, until 3.6.5. One list, in the plugin that
     * owns the scan, rather than two that drift apart.
     *
     * @param string $name The option name.
     * @return bool True when the option is not evidence about the site.
     * @since  3.6.5
     */
    public static function excluded_option(string $name): bool
    {
        $prefixes = [
            'f12sec_',
            'f12_security_',
            '_transient_',
            '_site_transient_',
            'auto_updater.',
            '_edd_',
        ];

        foreach ($prefixes as $prefix) {
            if (str_starts_with($name, $prefix)) {
                return true;
            }
        }

        return in_array($name, [
            'widget_text', 'widget_custom_html', 'widget_block',
            'rewrite_rules', 'recently_activated', 'uninstall_plugins',
            // Names of options this scanner does not judge as code, not
            // settings it touches. Nothing here writes to any of them —
            // Plugin Check reads the string "auto_update_plugins" and
            // reports a possible update modification, which this list is
            // the opposite of.
            'active_plugins', 'auto_update_plugins', 'auto_update_themes',
            'recovery_keys', 'theme_mods_' . get_stylesheet(),
            'cron', 'wp_page_for_privacy_policy',
        ], true);
    }

    /**
     * Recursively extract all string values from a potentially nested data structure.
     *
     * @param mixed $data The data to extract strings from.
     * @return array Array of string values.
     * @since  3.0.0
     */
    public static function extract_strings($data): array
    {
        $strings = [];

        if (is_string($data)) {
            if (strlen($data) > 10) {
                $strings[] = $data;
            }
            return $strings;
        }

        if (is_array($data)) {
            foreach ($data as $value) {
                $strings = array_merge($strings, self::extract_strings($value));
            }
        }

        if (is_object($data)) {
            // A cast rather than get_object_vars(): the stored objects arrive
            // as __PHP_Incomplete_Class (see read_stored()), and their private
            // and protected properties are invisible to get_object_vars() from
            // here. A payload kept in one of those would go unread.
            foreach ((array) $data as $value) {
                $strings = array_merge($strings, self::extract_strings($value));
            }
        }

        return $strings;
    }

    /**
     * Read a stored value without bringing any object in it to life.
     *
     * The scan looks at exactly the values somebody may have planted.
     * maybe_unserialize() builds every class PHP knows from a serialized
     * string and runs its __wakeup() and later its __destruct() — in the
     * cron or the admin request, on the plugin's behalf (F12S-44). With
     * allowed_classes => false every object stays an inert
     * __PHP_Incomplete_Class whose properties can still be read.
     *
     * A value that looks serialized but does not unserialize is handed back
     * as the string it is, so whatever it carries is still judged; until now
     * it became false and was not looked at.
     *
     * @param mixed $value The raw column value.
     * @return mixed
     * @since  3.11.5
     */
    public static function read_stored($value)
    {
        if (!is_string($value) || !is_serialized($value)) {
            return $value;
        }

        // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- allowed_classes => false: no object is built from the stored value, which is the point.
        $data = @unserialize(trim($value), ['allowed_classes' => false]);

        if (false === $data && 'b:0;' !== trim($value)) {
            return $value;
        }

        return $data;
    }

    /**
     * Patterns that describe content someone put where content is stored.
     *
     * These are the only ones run against posts and comments. Each describes
     * something that can actually happen to stored content — a script written
     * into an article, an iframe, a PHP block where WordPress stores text — as
     * opposed to the signature set, which describes PHP source files and can
     * only ever match an article by accident.
     *
     * @return array<int, array{name: string, pattern: string, severity: string, category: string}>
     * @since  3.3.22
     */
    public static function stored_content_patterns(): array
    {
        return [
            [
                'name'     => 'eval() in database',
                'pattern'  => '/\beval\s*\(/i',
                'severity' => 'high',
                'category' => 'code_injection',
            ],
            [
                'name'     => 'assert() in database',
                'pattern'  => '/\bassert\s*\(/i',
                'severity' => 'high',
                'category' => 'code_injection',
            ],
            [
                'name'     => 'base64_decode() in database',
                'pattern'  => '/\bbase64_decode\s*\(/i',
                'severity' => 'medium',
                'category' => 'code_injection',
            ],
            [
                'name'     => 'Script tag injection',
                'pattern'  => '/<script[^>]*>.*?<\/script>/is',
                'severity' => 'high',
                'category' => 'script_injection',
            ],
            [
                'name'     => 'Iframe injection',
                'pattern'  => '/<iframe[^>]*>/i',
                'severity' => 'medium',
                'category' => 'iframe_injection',
            ],
            [
                'name'     => 'PHP code block in database',
                'pattern'  => '/<\?php/i',
                'severity' => 'critical',
                'category' => 'code_injection',
            ],
        ];
    }

    /**
     * Patterns for the values of wp_options.
     *
     * An option is configuration written by installed code, not an article and
     * not a PHP file. That makes it a third case, and it needs its own set for
     * two reasons the other two do not have.
     *
     * The first is which set it gets at all. Until 3.3.51 scan_options() called
     * check_content_for_patterns() without a second argument and so fell
     * through to the full PHP signature file — 282 patterns written to describe
     * source files, applied to serialised plugin settings. Measured over 42
     * local installations and 121,468 option rows, that produced 47 findings
     * and every one of them was wrong: Ultimate Member's user cache, Slider
     * Revolution's update record, and NinjaFirewall's own stored rule set,
     * which is a catalogue of attack patterns and therefore matches a scanner
     * hunting for attack patterns. The class already says why this is the wrong
     * set — see stored_content_patterns() — it just was not being applied here.
     *
     * The second is that markup in an option is not evidence. A consent
     * manager, a snippet manager, an analytics plugin and a theme's option
     * panel all store script tags because storing script tags is what they are
     * for. The bare rule produced 82 further findings on the same measurement,
     * including the report that prompted this: Borlabs Cookie's
     * BorlabsCookieLegacyDetectedJavaScripts, an option whose entire purpose is
     * to hold the script tags the plugin found on the page so it can block them
     * before consent. So the rules here ask what is *inside* the tag rather
     * than whether there is one — the same move the file signatures made when
     * they went from naming a dangerous function to requiring it be called.
     *
     * Measured on the 191 option strings that trip the bare rules: these fire
     * on none of them, and still catch an eval/atob payload, a fromCharCode
     * writer, an unescape packer, a hex-escaped redirect and a plain
     * document.location assignment.
     *
     * Posts and comments keep stored_content_patterns(). A script tag in an
     * article really is worth reporting — WordPress strips them from post
     * content for anyone without unfiltered_html.
     *
     * @return array<int, array{name: string, pattern: string, severity: string, category: string}>
     * @since  3.3.51
     */
    public static function option_patterns(): array
    {
        return [
            [
                // The shape of a command channel: something a visitor sends is
                // decoded and then used — to build a request, to run, to be
                // unserialized. Nothing a settings screen stores does that, and
                // it is what a backdoor kept in an option looks like, waiting
                // for whatever loads the option to run it.
                'name'     => 'Request data decoded and used in a setting',
                'pattern'  => '/\b(?:json_decode|unserialize|eval|assert|gzinflate|gzuncompress)\s*\(\s*'
                    . '(?:base64_decode|str_rot13|gzinflate|rawurldecode|hex2bin)\s*\(\s*'
                    . '\$_(?:SERVER|REQUEST|POST|GET|COOKIE)\b/i',
                'severity' => 'critical',
                'category' => 'code_injection',
            ],
            [
                'name'     => 'eval() in database',
                'pattern'  => '/\beval\s*\(/i',
                'severity' => 'high',
                'category' => 'code_injection',
            ],
            [
                'name'     => 'assert() in database',
                'pattern'  => '/\bassert\s*\(/i',
                'severity' => 'high',
                'category' => 'code_injection',
            ],
            [
                'name'     => 'base64_decode() in database',
                'pattern'  => '/\bbase64_decode\s*\(/i',
                'severity' => 'medium',
                'category' => 'code_injection',
            ],
            [
                // The lookbehind keeps `.eval(` and `$eval(` out: a method or a
                // variable that happens to carry the name is not the name.
                'name'     => 'Obfuscated script in a setting',
                'pattern'  => '/<script[^>]*>(?:(?!<\/script>)[\s\S])*?'
                    . '(?:(?<![\w$.])(?:eval|atob|unescape)\s*\('
                    . '|String\.fromCharCode'
                    . '|document\.location\s*='
                    . '|(?:\\\\x[0-9a-fA-F]{2}){8,})/i',
                'severity' => 'high',
                'category' => 'script_injection',
            ],
            [
                // A page builder storing element presets and a firewall storing
                // its rules both put PHP in an option legitimately. What none of
                // them do is call a shell.
                'name'     => 'PHP code block in a setting',
                'pattern'  => '/<\?php\b.{0,2000}?(?<![\w$>\-:])'
                    . '(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open|create_function)\s*\(/is',
                'severity' => 'critical',
                'category' => 'code_injection',
            ],
        ];
    }

    /**
     * Load the URL blocklist from the data file.
     *
     * @return array The blocklist array with 'domains' and 'patterns' keys.
     * @since  3.0.0
     */
    private function load_url_blocklist(): array
    {
        $blocklist_file = dirname(__DIR__, 2) . '/data/url-blocklist.php';

        if (!file_exists($blocklist_file)) {
            return [];
        }

        $blocklist = include $blocklist_file;

        if (!is_array($blocklist)) {
            return [];
        }

        return $blocklist;
    }
}

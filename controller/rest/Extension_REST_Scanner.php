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
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\PathMap;
use Forge12\Security\Core\SensitiveFiles;
use Forge12\Security\Core\WriteAccess;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_FileChecksum;
use Forge12\Security\Model\Model_PluginStatus;
use Forge12\Security\Model\Model_DatabaseFinding;
use Forge12\Security\Controller\ControllerScanner;

/**
 * REST API extension for scanner endpoints: file integrity, malware, and vulnerability results.
 *
 * @package Forge12Security
 * @since   3.0.0
 */
class Extension_REST_Scanner extends BaseControllerComponent
{
    /**
     * How long a running scan may say nothing before it counts as stalled.
     *
     * Generous on purpose. A paused scan waits on WP-Cron, and on a site where
     * cron is driven by the server every fifteen minutes that wait is entirely
     * legitimate — declaring failure during it would leave a real scan running
     * behind the operator's back while they start a second one.
     *
     * @var int
     * @since 3.3.2
     */
    private const STALL_SECONDS = 300;

    /**
     * How often a stalled scan is asked to continue before it is called failed.
     *
     * @var int
     * @since 3.3.2
     */
    private const MAX_RECOVERY_ATTEMPTS = 3;

    /**
     * Initialize the extension and hook into the REST API.
     *
     * @return void
     * @since  3.0.0
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register all scanner-related REST API routes.
     *
     * @return void
     * @since  3.0.0
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        // Rule feed: what state the downloaded rule set is in, and a way to ask
        // for a newer one without waiting for the schedule.
        register_rest_route($ns, '/scanner/feed', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_feed_state'],
                'permission_callback' => [$this, 'check_permission'],
            ],
        ]);

        register_rest_route($ns, '/scanner/feed/fetch', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'fetch_feed_now'],
                'permission_callback' => [$this, 'check_permission'],
            ],
        ]);
        // File Integrity routes
        register_rest_route($ns, '/scanner/file-integrity', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_file_integrity_results'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'page'     => ['type' => 'integer', 'default' => 1, 'sanitize_callback' => 'absint'],
                    'per_page' => ['type' => 'integer', 'default' => 20, 'sanitize_callback' => 'absint'],
                    'status'   => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/file-integrity/scan', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'trigger_file_integrity_scan'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/scanner/file-integrity/reset', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'reset_file_integrity_scan'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/scanner/file-integrity/continue', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'continue_file_integrity_scan'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/scanner/file-integrity/cancel', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'cancel_file_integrity_scan'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/scanner/file-integrity/status', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_file_integrity_status'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'log_offset' => ['type' => 'integer', 'default' => 0, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/file-integrity/summary', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_file_integrity_summary'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        // "Ignore" hides a finding and says nothing about the rule; this one says the rule is wrong here.
        register_rest_route($ns, '/scanner/file-integrity/false-positive/(?P<id>\d+)', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'mark_file_false_positive'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/file-integrity/ignore/(?P<id>\d+)', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'ignore_file'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'unignore_file'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        // Repairing a file and restoring one from quarantine write into core,
        // plugin and theme folders; both routes belong to Forge12 Security Pro.

        register_rest_route($ns, '/scanner/file-integrity/diff/(?P<id>\d+)', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_file_diff'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/file-integrity/mark-fixed/(?P<id>\d+)', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'mark_file_fixed'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        // Vulnerability routes
        register_rest_route($ns, '/scanner/vulnerability', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_vulnerability_results'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'page'     => ['type' => 'integer', 'default' => 1, 'sanitize_callback' => 'absint'],
                    'per_page' => ['type' => 'integer', 'default' => 20, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/vulnerability/scan', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'trigger_vulnerability_scan'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/scanner/vulnerability/summary', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_vulnerability_summary'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        // Quarantine routes
        register_rest_route($ns, '/scanner/file-integrity/quarantine/(?P<id>\d+)', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'quarantine_file'],
                'permission_callback' => [$this, 'check_file_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/file-integrity/delete/(?P<id>\d+)', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'delete_file'],
                'permission_callback' => [$this, 'check_file_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        // Files the scan found to be foreign code, and the way to lift the block on one.
        register_rest_route($ns, '/scanner/file-blocks', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_file_blocks'],
                'permission_callback' => [$this, 'check_permission'],
            ],
        ]);

        register_rest_route($ns, '/scanner/file-blocks/unblock', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'unblock_file'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'file' => ['type' => 'string', 'required' => true, 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/quarantine', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_quarantined_files'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'page'     => ['type' => 'integer', 'default' => 1, 'sanitize_callback' => 'absint'],
                    'per_page' => ['type' => 'integer', 'default' => 20, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        // Unified scanner routes
        register_rest_route($ns, '/scanner/summary', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_unified_summary'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/scanner/reset-all', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'reset_all_scans'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/scanner/export', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'export_findings'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'include_files' => [
                        'type'        => 'boolean',
                        'default'     => false,
                        'description' => 'Put the reported files themselves into the export, as an archive.',
                    ],
                    'include_records' => [
                        'type'        => 'boolean',
                        'default'     => false,
                        'description' => 'Also put the reported database values themselves into the archive. Separate from include_files on purpose: an option value or a comment can carry personal data and credentials, so it takes its own confirmation.',
                    ],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/write-access', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_write_access'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/scanner/persistence', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_persistence_report'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/scanner/attack-surface', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_attack_surface'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/scanner/attack-surface/accept', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'accept_attack_surface_entry'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'key' => ['type' => 'string', 'required' => true],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/update-guard', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_update_guard_report'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        // Database scanner routes
        register_rest_route($ns, '/scanner/database', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_database_results'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'page'     => ['type' => 'integer', 'default' => 1, 'sanitize_callback' => 'absint'],
                    'per_page' => ['type' => 'integer', 'default' => 20, 'sanitize_callback' => 'absint'],
                    'status'   => ['type' => 'string', 'default' => '', 'sanitize_callback' => 'sanitize_text_field'],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/database/scan', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'trigger_database_scan'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

        register_rest_route($ns, '/scanner/database/summary', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_database_summary'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);

// The record a database finding is about: read all of it, replace it, remove it.
        register_rest_route($ns, '/scanner/database/(?P<id>\\d+)/record', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_database_record'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'update_database_record'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id'    => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                    'value' => ['type' => 'string', 'required' => true],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/database/(?P<id>\\d+)/remove', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'remove_database_record'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/database/ignore/(?P<id>\d+)', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'ignore_database_finding'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'id' => ['type' => 'integer', 'required' => true, 'sanitize_callback' => 'absint'],
                ],
            ],
        ]);
    }

    /**
     * Check whether the current user has permission to access scanner endpoints.
     *
     * @return bool True if the user can manage options.
     * @since  3.0.0
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    public function check_file_permission(): bool
    {
        return WriteAccess::can_modify();
    }

    /**
     * Retrieve paginated file integrity results, optionally filtered by status.
     *
     * @param \WP_REST_Request $request The REST request with pagination and filter params.
     * @return \WP_REST_Response Paginated file checksum entries.
     * @since  3.0.0
     */
    public function get_file_integrity_results(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);

        $page = (int) $request->get_param('page') ?: 1;
        $per_page = (int) $request->get_param('per_page') ?: 20;
        $status = sanitize_text_field($request->get_param('status'));
        $exclude = sanitize_text_field($request->get_param('exclude'));
        $offset = ($page - 1) * $per_page;

        if (!empty($exclude)) {
            $exclude_statuses = array_map('trim', explode(',', $exclude));
            $items = $model->get_excluding_statuses($exclude_statuses, $per_page, $offset);
            $total = $model->get_count_excluding_statuses($exclude_statuses);
        } elseif (!empty($status)) {
            $items = $model->get_by_status($status, $per_page, $offset);
            $total = $model->get_count(['status' => $status]);
        } else {
            $items = $model->get_all($per_page, $offset, 'id', 'DESC');
            $total = $model->get_count();
        }

        $data = array_map(function ($item) {
            $status = (string) $item->get_property_value('status');
            $category = (string) $item->get_property_value('matched_category');
            $rule = (string) $item->get_property_value('matched_rule');
            $kind = (string) $item->get_property_value('matched_kind');

            // The category when there is one, the status otherwise. Until the
            // rule was recorded there was only ever the status, so every
            // signature finding on the screen was explained as "suspicious" —
            // the same two sentences for all 283 of them. The category is what
            // the guide is written against.
            $explanation = Extension_Scanner_FindingGuide::explain('' !== $category ? $category : $status);

            // What the plugin did about it by itself. A report that says at
            // length what a backdoor is and nothing about whether the file was
            // touched reads as though it was handled.
            $remediation = Extension_Scanner_FindingGuide::remediation(
                $status,
                $kind,
                Forge12_Security::getInstance()->get_settings()
            );

            return [
                'id'            => $item->get_id(),
                'file_path'     => $item->get_property_value('file_path'),
                'expected_hash' => $item->get_property_value('expected_hash'),
                'current_hash'  => $item->get_property_value('current_hash'),
                'status'        => $status,
                'matched_rule'  => $rule,
                'matched_kind'  => $kind,
                'matched_severity' => (string) $item->get_property_value('matched_severity'),
                'matched_label' => '' !== $category ? Extension_Scanner_FindingGuide::label($category) : '',
                'claimed_by'    => (string) $item->get_property_value('claimed_by'),
                'operator_verdict' => (string) $item->get_property_value('operator_verdict'),
                'action_taken'  => $remediation['state'],
                'action_note'   => $remediation['note'],
                'what_it_means' => $explanation['what'] ?? '',
                'what_to_do'    => $explanation['next'] ?? '',
                'file_size'     => (int) $item->get_property_value('file_size'),
                'last_scanned'  => $item->get_property_value('last_scanned'),
                'created_at'    => $item->get_property_value('created_at'),
            ];
        }, $items);

        return new \WP_REST_Response([
            'items'    => $data,
            'total'    => $total,
            'page'     => $page,
            'per_page' => $per_page,
            'pages'    => $per_page > 0 ? (int) ceil($total / $per_page) : 0,
        ], 200);
    }

    /**
     * Trigger a manual file integrity scan.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Success message confirming the scan was scheduled.
     * @since  3.0.0
     */
    public function reset_file_integrity_scan(\WP_REST_Request $request): \WP_REST_Response
    {
        delete_option('f12sec_file_scan_state');
        delete_transient('f12sec_file_scan_lock');
        delete_transient('f12sec_malware_scan_lock');
        delete_transient('f12sec_db_scan_lock');
        wp_clear_scheduled_hook(Extension_Scanner_FileIntegrity::SCAN_HOOK);

        // Cleared separately: wp_clear_scheduled_hook() only removes events
        // whose arguments match, and a paused scan's continuation carries one.
        // Left behind, it would start a scan again moments after the reset.
        wp_clear_scheduled_hook(
            Extension_Scanner_FileIntegrity::SCAN_HOOK,
            Extension_Scanner_FileIntegrity::CONTINUE_ARGS
        );

        return new \WP_REST_Response([
            'message' => __('Scan state reset.', 'forge12-security'),
        ], 200);
    }

    public function trigger_file_integrity_scan(\WP_REST_Request $request): \WP_REST_Response
    {
        // Prevent starting a second scan while one is running
        $current = get_option('f12sec_file_scan_state');
        if (is_array($current) && !empty($current['status']) && $current['status'] === 'running'
            && !empty($current['steps'])) {
            return new \WP_REST_Response([
                'message' => __('A scan is already running.', 'forge12-security'),
                'already_running' => true,
            ], 200);
        }

        // Clear any stale locks, and the continuation of whatever scan was
        // abandoned before this one — it would otherwise fire into the fresh
        // scan and run a second pass over it.
        delete_transient('f12sec_file_scan_lock');
        wp_clear_scheduled_hook(
            Extension_Scanner_FileIntegrity::SCAN_HOOK,
            Extension_Scanner_FileIntegrity::CONTINUE_ARGS
        );

        // Ensure the file scanner module is enabled when manually triggered
        $app = Forge12_Security::getInstance();
        if (!$app->is_module_enabled('file_scanner')) {
            $app->update_settings(['module_file_scanner' => true]);
        }

        // Run the scan directly after sending the response (shutdown hook)
        $app = Forge12_Security::getInstance();
        $scanner_controller = $app->get_controller(ControllerScanner::class);
        $integrity_scanner = $scanner_controller ? $scanner_controller->get_extension('file_integrity') : null;

        if (!$integrity_scanner) {
            return new \WP_REST_Response([
                'message' => __('Scanner not available.', 'forge12-security'),
            ], 500);
        }

        // Claim the state before answering, not when the work starts. Until the
        // shutdown hook has run, the option still describes the *previous*
        // scan — and a page that begins polling immediately reads "completed"
        // there and concludes the scan it just started has already finished.
        //
        // Steps are left empty on purpose. run_scan() treats running-with-steps
        // as a resume and would skip clearing the previous findings, and the
        // existing sixty-second check for running-with-no-steps is exactly the
        // "background execution never happened" case this could become.
        update_option('f12sec_file_scan_state', [
            'status'            => 'running',
            'current_step'      => '',
            'steps'             => [],
            'log'               => [[
                'time'    => current_time('H:i:s'),
                'message' => __('Scan requested', 'forge12-security'),
                'type'    => 'info',
            ]],
            'files_scanned'     => 0,
            'issues_found'      => 0,
            'current_directory' => '',
            'last_path'         => '',
            'total_files'       => 0,
            'started_at'        => current_time('mysql', true),
            'updated_at'        => time(),
            'completed'         => false,
            'completed_at'      => '',
        ], false);

        // Register scan to run AFTER response is sent to client
        add_action('shutdown', static function () use ($integrity_scanner) {
            // Disconnect client so browser gets response immediately
            if (function_exists('fastcgi_finish_request')) {
                fastcgi_finish_request();
            } else {
                if (!headers_sent()) {
                    header('Connection: close');
                }
                if (ob_get_level()) {
                    ob_end_flush();
                }
                flush();
            }
            ignore_user_abort(true);
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- a full scan legitimately outruns the default limit; suppressed because the call is refused outright in safe_mode-style hosting.
            @set_time_limit(300);
            $integrity_scanner->run_scan();
        }, 999);

        return new \WP_REST_Response([
            'message' => __('File integrity scan started.', 'forge12-security'),
        ], 200);
    }

    /**
     * Run the next stretch of a paused scan, here and now.
     *
     * A paused scan books a WP-Cron event to continue itself, and on a great
     * many sites that event is never executed: WP-Cron fires through a
     * loopback request to wp-cron.php, and firewalls, HTTP authentication on
     * staging and split-horizon DNS all quietly swallow it. The event sits in
     * the queue, the scan waits for ever, and nothing about it looks broken.
     *
     * The browser watching the progress is a request source that demonstrably
     * works — it is how the operator is reading this in the first place. So it
     * drives the scan instead of cron. The scanner's own lock keeps this from
     * colliding with a run that is genuinely in progress.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Whether a continuation was started.
     * @since  3.3.3
     */
    public function continue_file_integrity_scan(\WP_REST_Request $request): \WP_REST_Response
    {
        $state = get_option('f12sec_file_scan_state');

        if (!is_array($state) || ($state['status'] ?? '') !== 'running' || empty($state['steps'])) {
            return new \WP_REST_Response([
                'continued' => false,
                'message'   => __('No paused scan to continue.', 'forge12-security'),
            ], 200);
        }

        if (get_transient('f12sec_file_scan_lock')) {
            return new \WP_REST_Response([
                'continued' => false,
                'message'   => __('The scan is already running.', 'forge12-security'),
            ], 200);
        }

        $app = Forge12_Security::getInstance();
        $scanner_controller = $app->get_controller(ControllerScanner::class);
        $integrity_scanner = $scanner_controller ? $scanner_controller->get_extension('file_integrity') : null;

        if (!$integrity_scanner) {
            return new \WP_REST_Response([
                'continued' => false,
                'message'   => __('Scanner not available.', 'forge12-security'),
            ], 500);
        }

        add_action('shutdown', static function () use ($integrity_scanner) {
            if (function_exists('fastcgi_finish_request')) {
                fastcgi_finish_request();
            } else {
                if (!headers_sent()) {
                    header('Connection: close');
                }
                if (ob_get_level()) {
                    ob_end_flush();
                }
                flush();
            }
            ignore_user_abort(true);
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- a full scan legitimately outruns the default limit; suppressed because the call is refused outright in safe_mode-style hosting.
            @set_time_limit(300);
            $integrity_scanner->run_scan();
        }, 999);

        return new \WP_REST_Response([
            'continued' => true,
            'message'   => __('Continuing the scan.', 'forge12-security'),
        ], 200);
    }

    /**
     * Stop a running scan, so that a new one can be started.
     *
     * While a scan says "running", the button to start one is disabled and the
     * endpoint refuses a second scan — rightly, as long as the scan is going
     * somewhere. When it is not, the operator had no way out but resetting
     * every scanner's results.
     *
     * The state is written as finished here. A process may still be working
     * on the scan, holding its own copy of the state that it writes back after
     * every chunk; the cancellation option is what tells it to stop without
     * doing so. It reads that option past the cache, once per chunk.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Whether a scan was cancelled.
     * @since  3.7.4
     */
    public function cancel_file_integrity_scan(\WP_REST_Request $request): \WP_REST_Response
    {
        $state = get_option('f12sec_file_scan_state');

        if (!is_array($state) || ($state['status'] ?? '') !== 'running') {
            return new \WP_REST_Response([
                'cancelled' => false,
                'message'   => __('No scan is running.', 'forge12-security'),
            ], 200);
        }

        update_option(Extension_Scanner_FileIntegrity::CANCEL_OPTION, Extension_Scanner_FileIntegrity::scan_id($state), false);

        $message = __('Scan cancelled by an administrator. The steps that had not run were not checked.', 'forge12-security');

        unset($state['run_open']);
        $state = Extension_Scanner_FileIntegrity::append_log($state, $message, 'warning', LogText::of('Scan cancelled by an administrator. The steps that had not run were not checked.'));
        $state['status'] = 'failed';
        $state['cancelled'] = true;
        $state['completed'] = false;
        $state['failed_at'] = current_time('mysql', true);
        $state['error'] = $message;
        $failed_step = (string) ($state['current_step'] ?? '');
        $state['current_step'] = '';
        $state['current_directory'] = '';
        $state['updated_at'] = time();

        update_option('f12sec_file_scan_state', $state, false);

        delete_transient('f12sec_file_scan_lock');
        delete_option(Extension_Scanner_FileIntegrity::PROGRESS_OPTION);
        wp_clear_scheduled_hook(
            Extension_Scanner_FileIntegrity::SCAN_HOOK,
            Extension_Scanner_FileIntegrity::CONTINUE_ARGS
        );
        wp_clear_scheduled_hook('f12sec_malware_scan', Extension_Scanner_Malware::CONTINUE_ARGS);

        do_action(
            'forge12_security/log',
            'file_scan_cancelled',
            $message,
            'info',
            [
                'files_scanned' => (int) ($state['files_scanned'] ?? 0),
                'step'          => $failed_step,
                'user_id'       => get_current_user_id(),
            ]
        );

        /** This action is documented in controller/scanner/Extension_Scanner_FileIntegrity.php */
        do_action('forge12_security/scanner/scan_failed', [
            'files_scanned' => (int) ($state['files_scanned'] ?? 0),
            'step'          => $failed_step,
            'error'         => $message,
        ]);

        return new \WP_REST_Response([
            'cancelled' => true,
            'message'   => __('Scan cancelled.', 'forge12-security'),
        ], 200);
    }

    /**
     * Retrieve the current file integrity scan status from the option.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The scan state.
     * @since  3.0.0
     */
    public function get_file_integrity_status(\WP_REST_Request $request): \WP_REST_Response
    {
        $state = get_option('f12sec_file_scan_state');

        if (empty($state) || !is_array($state)) {
            return new \WP_REST_Response([
                'status'            => 'idle',
                'current_step'      => '',
                'steps'             => [],
                'log'               => [],
                'log_total'         => 0,
                'files_scanned'     => 0,
                'issues_found'      => 0,
                'current_directory' => '',
                'last_path'         => '',
                'total_files'       => 0,
                'started_at'        => '',
                'completed'         => false,
                'completed_at'      => '',
            ], 200);
        }

        // Detect stuck scan: running state but no steps after 60 seconds
        if (!empty($state['status']) && $state['status'] === 'running' && empty($state['steps'])) {
            $started_at = (string) ($state['started_at'] ?? '');
            $started    = '' === $started_at ? false : strtotime($started_at . ' UTC');
            if ($started && (time() - $started) > 60) {
                $state['status'] = 'idle';
                $state['completed'] = false;
                $state = Extension_Scanner_FileIntegrity::append_log($state, __('Scan failed to start — server may have blocked background execution. Try again.', 'forge12-security'), 'error', LogText::of('Scan failed to start — server may have blocked background execution. Try again.'));
                update_option('f12sec_file_scan_state', $state, false);
                delete_transient('f12sec_file_scan_lock');
            }
        }

        // Both recoveries run before the log is trimmed, so anything they add
        // reaches a client that is only asking for the entries it has not seen.
        $recovered = $this->recover_stalled_scan($state);

        if (null !== $recovered) {
            $state = $recovered;
        }

        $log_offset = (int) $request->get_param('log_offset');

        // Counted over the whole scan, not over the entries still held: the
        // log keeps only its most recent lines, and a total that stops at the
        // cap told every client asking for "what is new" that nothing was.
        $response = self::with_live_progress($state);
        $response['log_total'] = Extension_Scanner_FileIntegrity::log_total($state);
        $response['can_continue'] = self::can_continue($state);

        if ($log_offset > 0) {
            $response['log'] = Extension_Scanner_FileIntegrity::log_after($state, $log_offset);
        }

        // Written in cron, in the site language; shown in the reader's.
        $response['log'] = Extension_Scanner_FileIntegrity::render_log(is_array($response['log'] ?? null) ? $response['log'] : []);

        // The step names were stored in the language the scan started in.
        if (is_array($response['steps'] ?? null)) {
            foreach ($response['steps'] as $key => $step) {
                if (is_array($step) && isset($step['label'])) {
                    $response['steps'][$key]['label'] = Extension_Scanner_FileIntegrity::step_label((string) $key, (string) $step['label']);
                }
            }
        }

        return new \WP_REST_Response($response, 200);
    }

    /**
     * Lay what the scan is doing right now over what it last committed.
     *
     * The scan state is written once per chunk because it is large; the live
     * figures are written several times a second because they are not. Reading
     * only the state is why the display moved in jumps of five hundred files
     * and, through the directory walk, appeared not to move at all.
     *
     * The live counts can be slightly ahead of the committed ones — work done
     * since the last chunk boundary. If the run is then killed, the totals step
     * back to that boundary, which is the truth: that work has to be redone.
     *
     * @param array $state The committed scan state.
     * @return array The state with live figures merged in.
     * @since  3.3.4
     */
    private static function with_live_progress(array $state): array
    {
        if (($state['status'] ?? '') !== 'running') {
            return $state;
        }

        $live = get_option(Extension_Scanner_FileIntegrity::PROGRESS_OPTION);

        if (!is_array($live) || empty($live['updated_at'])) {
            return $state;
        }

        // Anything older than the last committed write is a leftover from a
        // previous run and has nothing to add.
        if ((int) $live['updated_at'] < (int) ($state['updated_at'] ?? 0)) {
            return $state;
        }

        foreach (['last_path', 'current_directory'] as $key) {
            if (!empty($live[$key])) {
                $state[$key] = $live[$key];
            }
        }

        foreach (['files_scanned', 'issues_found'] as $key) {
            if (isset($live[$key]) && (int) $live[$key] > (int) ($state[$key] ?? 0)) {
                $state[$key] = (int) $live[$key];
            }
        }

        $state['rate'] = (float) ($live['rate'] ?? 0);
        $state['active_seconds'] = (float) ($live['active_seconds'] ?? ($state['active_seconds'] ?? 0));

        return $state;
    }

    /**
     * Is there a paused scan sitting here with nobody running it?
     *
     * The lock is held for the length of a run and dropped when a run pauses,
     * so its absence under a "running" state means exactly that: the scan has
     * stopped between bites. The few seconds of grace keep the browser from
     * jumping in on the gap between one request finishing and the next
     * starting.
     *
     * @param array $state The current scan state.
     * @return bool True when the caller should ask for the next stretch.
     * @since  3.3.3
     */
    private static function can_continue(array $state): bool
    {
        if (($state['status'] ?? '') !== 'running' || empty($state['steps'])) {
            return false;
        }

        if (get_transient('f12sec_file_scan_lock')) {
            return false;
        }

        $heartbeat = (int) ($state['updated_at'] ?? 0);

        return $heartbeat > 0
            && (time() - $heartbeat) >= Extension_Scanner_FileIntegrity::CONTINUE_GRACE;
    }

    /**
     * Nudge — or give up on — a scan whose process died mid-run.
     *
     * A scan outlives the request that started it, and the server can end that
     * request at any point without PHP getting the chance to book a
     * continuation. What is left behind is an option that says "running" with
     * nobody running it: the interface polls a scan that no longer exists, and
     * trigger_file_integrity_scan() refuses to start a new one because as far
     * as it can tell one is already going.
     *
     * The old check here only caught a scan that never produced a single step,
     * so this exact case — the one a customer sat in front of for hours —
     * sailed straight past it. A run that has gone quiet while holding no lock
     * is either waiting on a WP-Cron event that never fired or genuinely dead,
     * and both are answered the same way: schedule the continuation again. If
     * that changes nothing several times over, stop pretending and say the
     * scan failed, so the operator can start a new one.
     *
     * @param array $state The current scan state.
     * @return array|null The updated state, or null when nothing was changed.
     * @since  3.3.2
     */
    private function recover_stalled_scan(array $state): ?array
    {
        if (($state['status'] ?? '') !== 'running' || empty($state['steps'])) {
            return null;
        }

        // The lock is held for the duration of a run and expires two minutes
        // later. While it is there, a process is working — or was, recently
        // enough that this one should keep its hands off.
        if (get_transient('f12sec_file_scan_lock')) {
            return null;
        }

        $heartbeat = (int) ($state['updated_at'] ?? 0);

        if ($heartbeat <= 0) {
            // started_at is UTC since 3.4.9 and is measured here against
            // time(), which is UTC too. While it was the site's local time it
            // read two hours into the future on a site in Berlin, and a scan
            // that had died could not look stalled until those two hours were
            // up. The empty guard matters: strtotime('') is false, but
            // strtotime(' UTC') is now — which would make every scan with no
            // start time look freshly alive.
            $started_at = (string) ($state['started_at'] ?? '');
            $heartbeat  = '' === $started_at ? 0 : (int) strtotime($started_at . ' UTC');
        }

        if ($heartbeat <= 0 || (time() - $heartbeat) < self::STALL_SECONDS) {
            return null;
        }

        $attempts = (int) ($state['recovery_attempts'] ?? 0);

        // A different heartbeat than the one recorded at the last nudge means
        // the scan moved in between: that nudge worked, and this is a fresh
        // stall rather than the same one failing again.
        if ((int) ($state['recovery_heartbeat'] ?? 0) !== $heartbeat) {
            $attempts = 0;
        }

        if ($attempts >= self::MAX_RECOVERY_ATTEMPTS) {
            $step = $state['steps'][$state['current_step'] ?? '']['label'] ?? ($state['current_step'] ?? '');
            $step_term = Extension_Scanner_FileIntegrity::step_term((string) ($state['current_step'] ?? ''), (string) $step);

            // Which of the two it is can be told apart, so tell them apart. A
            // continuation still sitting in the queue means WP-Cron never ran
            // it, and no amount of reducing the chunk size will help with that.
            $queued = wp_next_scheduled(
                Extension_Scanner_FileIntegrity::SCAN_HOOK,
                Extension_Scanner_FileIntegrity::CONTINUE_ARGS
            );

            $message = $queued
                ? sprintf(
                    /* translators: 1: name of the scan step, 2: how long the event has been waiting */
                    __('The scan paused during "%1$s" and has been waiting %2$s for WP-Cron to continue it. The event is queued but nothing is running it — WP-Cron works by calling wp-cron.php over HTTP, which firewalls, staging passwords and HTTP authentication all block. Keep this page open and the scan will be driven from the browser instead, or set up a real server cron for wp-cron.php.', 'forge12-security'),
                    $step,
                    human_time_diff((int) $queued - 5)
                )
                : sprintf(
                    /* translators: %s: name of the scan step, e.g. "File Changes" */
                    __('The scan stopped responding during "%s" and could not be resumed — the server ended the process before it could arrange to carry on. Each attempt now takes a smaller bite; keep this page open and start a new scan.', 'forge12-security'),
                    $step
                );

            $i18n = $queued
                ? LogText::of('The scan paused during "%1$s" and has been waiting %2$s for WP-Cron to continue it. The event is queued but nothing is running it — WP-Cron works by calling wp-cron.php over HTTP, which firewalls, staging passwords and HTTP authentication all block. Keep this page open and the scan will be driven from the browser instead, or set up a real server cron for wp-cron.php.', [$step_term, LogText::duration(time() - ((int) $queued - 5))])
                : LogText::of('The scan stopped responding during "%s" and could not be resumed — the server ended the process before it could arrange to carry on. Each attempt now takes a smaller bite; keep this page open and start a new scan.', [$step_term]);

            // The reported execution limit is not the one that applies on
            // PHP-FPM, and being killed is the only evidence of the real
            // ceiling there is. Take a smaller bite next time.
            if (!$queued) {
                Extension_Scanner_FileIntegrity::reduce_time_budget();
            }

            $state['status'] = 'idle';
            $state['completed'] = false;
            $state = Extension_Scanner_FileIntegrity::append_log($state, $message, 'error', $i18n);

            update_option('f12sec_file_scan_state', $state, false);
            delete_transient('f12sec_file_scan_lock');
            wp_clear_scheduled_hook(
                Extension_Scanner_FileIntegrity::SCAN_HOOK,
                Extension_Scanner_FileIntegrity::CONTINUE_ARGS
            );

            return $state;
        }

        $state['recovery_attempts'] = $attempts + 1;
        $state['recovery_heartbeat'] = $heartbeat;
        $state = Extension_Scanner_FileIntegrity::append_log($state, __('Scan went quiet — asking it to continue', 'forge12-security'), 'info', LogText::of('Scan went quiet — asking it to continue'));

        // Deliberately without touching updated_at: that stamp belongs to the
        // scan, and moving it here would make the next check believe progress
        // had been made and nudge for ever.
        update_option('f12sec_file_scan_state', $state, false);

        if (!wp_next_scheduled(Extension_Scanner_FileIntegrity::SCAN_HOOK, Extension_Scanner_FileIntegrity::CONTINUE_ARGS)) {
            wp_schedule_single_event(
                time(),
                Extension_Scanner_FileIntegrity::SCAN_HOOK,
                Extension_Scanner_FileIntegrity::CONTINUE_ARGS
            );
        }

        return $state;
    }

    /**
     * Retrieve a summary of file integrity scan results grouped by status.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Summary with counts per status.
     * @since  3.0.0
     */
    public function get_file_integrity_summary(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);

        $rows = $model->get_scan_summary();
        $summary = [];
        foreach ($rows as $row) {
            $summary[$row['status']] = (int) $row['count'];
        }

        return new \WP_REST_Response($summary, 200);
    }

    /**
     * Get a unified summary across all scanner types.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Aggregated counts from all scanners.
     * @since  3.0.0
     */
    public function get_unified_summary(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();

        $file_model = new Model_FileChecksum($app);
        $file_rows = $file_model->get_scan_summary();
        $files = [];
        foreach ($file_rows as $row) {
            $files[$row['status']] = (int) $row['count'];
        }

        $vuln_model = new Model_PluginStatus($app);
        global $wpdb;
        $vuln_table = $vuln_model->get_table_name();
        $vuln_rows = $wpdb->get_results("SELECT vuln_status, COUNT(*) as count FROM $vuln_table GROUP BY vuln_status", ARRAY_A);
        $vuln_by_status = [];
        foreach ($vuln_rows as $row) {
            $vuln_by_status[$row['vuln_status']] = (int) $row['count'];
        }
        $vuln_total = array_sum($vuln_by_status);
        $vuln_current = $vuln_by_status['current'] ?? 0;
        $vuln_unknown = $vuln_by_status['unknown'] ?? 0;
        // Not being in the WordPress.org directory is the normal state of every
        // premium plugin, so it does not belong in a count of issues.
        $vuln_unlisted = $vuln_by_status['unlisted'] ?? 0;
        $vulnerabilities = [
            'total'   => $vuln_total,
            'issues'  => $vuln_total - $vuln_current - $vuln_unknown - $vuln_unlisted,
            'current' => $vuln_current,
            'detail'  => $vuln_by_status,
        ];

        $db_model = new Model_DatabaseFinding($app);
        $database = [
            'total' => $db_model->get_count(),
            'new'   => $db_model->get_count(['status' => 'new']),
        ];

        return new \WP_REST_Response([
            'files'           => $files,
            'vulnerabilities' => $vulnerabilities,
            'database'        => $database,
        ], 200);
    }

    /**
     * Whether WordPress can write where it needs to, and if not, why not.
     *
     * Deliberately measured on request rather than cached. A diagnostic that
     * remembers is a diagnostic that keeps reporting a problem after somebody
     * has fixed it, and this one exists to be checked while the fixing is going
     * on. The cost is five files created and deleted.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The write access report.
     * @since  3.3.5
     */
    public function get_write_access(\WP_REST_Request $request): \WP_REST_Response
    {
        return new \WP_REST_Response(WriteAccess::report(), 200);
    }

    /**
     * The findings of the most recent persistence check.
     *
     * Kept separate from the file results because most of what it finds is not
     * a file: a scheduled event, a missing update check, a drop-in that loads
     * ahead of everything else.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The stored report.
     * @since  3.3.3
     */
    public function get_persistence_report(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $scanner_controller = $app->get_controller(ControllerScanner::class);
        $persistence = $scanner_controller ? $scanner_controller->get_extension('persistence') : null;

        if (!$persistence) {
            return new \WP_REST_Response([
                'message' => __('Persistence scanner not available.', 'forge12-security'),
            ], 500);
        }

        return new \WP_REST_Response($persistence->get_report(), 200);
    }

    /**
     * The recorded unauthenticated attack surface, sorted so the news is on top.
     *
     * The raw list is not a finding: on an ordinary installation there are
     * dozens of open endpoints and nearly all are correct. What the screen has
     * to separate is "this has always been here" from "this appeared after an
     * update", so the sorting is part of the answer rather than a nicety.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.4.0
     */
    public function get_attack_surface(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $controller = $app->get_controller(ControllerScanner::class);
        $surface = $controller ? $controller->get_extension('attack_surface') : null;

        if (!$surface) {
            return new \WP_REST_Response(['message' => __('The attack surface recorder is not available.', 'forge12-security')], 500);
        }

        $report = $surface->get_report();
        $items = [];

        foreach ($report['entries'] as $key => $entry) {
            $items[] = [
                'key'        => $key,
                'kind'       => (string) ($entry['kind'] ?? ''),
                'id'         => (string) ($entry['id'] ?? ''),
                'plugin'     => (string) ($entry['plugin'] ?? ''),
                'first_seen' => (int) ($entry['first_seen'] ?? 0),
                'baseline'   => !empty($entry['baseline']),
                'accepted'   => isset($report['known'][$key]),
            ];
        }

        // What appeared after the baseline first, newest first inside that.
        usort($items, static function (array $a, array $b): int {
            if ($a['baseline'] !== $b['baseline']) {
                return $a['baseline'] ? 1 : -1;
            }

            return $b['first_seen'] <=> $a['first_seen'];
        });

        $settings = $app->get_settings();

        return new \WP_REST_Response([
            'enabled'  => !empty($settings['scanner_attack_surface_enabled']),
            'since'    => $report['since'],
            'total'    => count($items),
            'new'      => count(array_filter($items, static fn (array $i): bool => !$i['baseline'] && !$i['accepted'])),
            'items'    => $items,
        ], 200);
    }

    /**
     * Accept one endpoint, so it is never reported again.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.4.0
     */
    public function accept_attack_surface_entry(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $controller = $app->get_controller(ControllerScanner::class);
        $surface = $controller ? $controller->get_extension('attack_surface') : null;

        if (!$surface) {
            return new \WP_REST_Response(['message' => __('The attack surface recorder is not available.', 'forge12-security')], 500);
        }

        $key = sanitize_text_field((string) $request->get_param('key'));

        if ('' === $key) {
            return new \WP_REST_Response(['message' => __('No endpoint was named.', 'forge12-security')], 400);
        }

        $surface->accept($key);

        return new \WP_REST_Response([
            'message' => sprintf(
                /* translators: %s: endpoint identifier */
                __('%s is now treated as known and will not be reported again.', 'forge12-security'),
                $key
            ),
        ], 200);
    }

    /**
     * What the last update check made of the plugins it looked at.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.4.0
     */
    public function get_update_guard_report(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $controller = $app->get_controller(ControllerScanner::class);
        $guard = $controller ? $controller->get_extension('update_guard') : null;

        if (!$guard) {
            return new \WP_REST_Response(['message' => __('The update check is not available.', 'forge12-security')], 500);
        }

        $report = $guard->get_report();
        $items = [];

        foreach ($report['results'] as $slug => $result) {
            $items[] = [
                'plugin'     => $slug,
                'version'    => (string) ($result['version'] ?? ''),
                'verdict'    => (string) ($result['verdict'] ?? ''),
                'checked'    => (int) ($result['checked'] ?? 0),
                'changed'    => array_values((array) ($result['changed'] ?? [])),
                'missing'    => array_values((array) ($result['missing'] ?? [])),
                'extra_code' => array_values((array) ($result['extra_code'] ?? [])),
                'extra'      => (int) ($result['extra'] ?? 0),
                'reason'     => (string) ($result['reason'] ?? ''),
            ];
        }

        // Anything that failed the check first; "could not check" is not a
        // failure and must not sit above one.
        usort($items, static function (array $a, array $b): int {
            $rank = ['changed' => 0, 'incomplete' => 1, 'unverifiable' => 2, 'clean' => 3];

            return ($rank[$a['verdict']] ?? 9) <=> ($rank[$b['verdict']] ?? 9);
        });

        $settings = $app->get_settings();

        return new \WP_REST_Response([
            'enabled' => !empty($settings['scanner_update_guard_enabled']),
            'at'      => $report['at'],
            'items'   => $items,
        ], 200);
    }

    /**
     * Reset all scan results across all scanners.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Success message.
     * @since  3.0.0
     */
    public function reset_all_scans(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();

        $file_model = new Model_FileChecksum($app);
        $file_model->reset_table();

        $vuln_model = new Model_PluginStatus($app);
        $vuln_model->reset_table();

        $db_model = new Model_DatabaseFinding($app);
        $db_model->reset_table();

        delete_option('f12sec_file_scan_state');
        delete_transient('f12sec_file_scan_lock');
        delete_transient('f12sec_malware_scan_lock');
        delete_transient('f12sec_db_scan_lock');
        delete_transient('f12sec_db_scan_state');
        wp_clear_scheduled_hook(
            Extension_Scanner_FileIntegrity::SCAN_HOOK,
            Extension_Scanner_FileIntegrity::CONTINUE_ARGS
        );

        /**
         * Fires after all scan results were reset.
         *
         * The free result tables are empty when this runs. An add-on that keeps
         * data belonging to those results (Pro: its file restore copies)
         * discards it here, so the reset means what the privacy page says.
         */
        do_action('forge12_security/scanner/reset');

        return new \WP_REST_Response([
            'success' => true,
            'message' => __('All scan results have been reset.', 'forge12-security'),
        ], 200);
    }

    /**
     * Update a file checksum entry status to 'ignored'.
     *
     * @param \WP_REST_Request $request The REST request containing the file ID.
     * @return \WP_REST_Response Success or error message.
     * @since  3.0.0
     */
    public function ignore_file(\WP_REST_Request $request): \WP_REST_Response
    {
        return $this->allowlist_file($request, '');
    }

    /**
     * Allow a file and say that the rule which flagged it was wrong.
     *
     * Same effect on the file as ignoring it; the difference is the statement
     * about the rule, which only this action makes.
     *
     * @param \WP_REST_Request $request The REST request containing the file ID.
     * @return \WP_REST_Response Success or error message.
     * @since  3.9.11
     */
    public function mark_file_false_positive(\WP_REST_Request $request): \WP_REST_Response
    {
        return $this->allowlist_file($request, 'false_positive');
    }

    /**
     * @param \WP_REST_Request $request The REST request containing the file ID.
     * @param string           $verdict '' for a plain ignore, 'false_positive' for the explicit statement.
     * @return \WP_REST_Response Success or error message.
     */
    private function allowlist_file(\WP_REST_Request $request, string $verdict): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);

        $id = (int) $request->get_param('id');
        $entry = $model->get_by_id($id);

        if (!$entry) {
            return new \WP_REST_Response([
                'message' => __('File entry not found.', 'forge12-security'),
            ], 404);
        }

        // Pin the allowlist entry to the content the admin actually reviewed.
        // The scanner only honours an 'ignored' row while the file still hashes
        // to this value, so a later change brings the file back into scope
        // instead of granting it a permanent exemption by path.
        $absolute_path = PathMap::to_absolute($entry->get_property_value('file_path'));

        if (is_readable($absolute_path)) {
            $entry->set_property_value('current_hash', (string) md5_file($absolute_path));
        }

        $entry->set_property_value('status', 'ignored');
        $entry->save();
        $model->set_operator_verdict($id, $verdict);

        do_action(
            'forge12_security/log',
            'file_allowlisted',
            sprintf(
                /* translators: %s: file path */
                __('File marked as reviewed and allowed: %s', 'forge12-security'),
                $entry->get_property_value('file_path')
            ),
            'info',
            ['file' => $entry->get_property_value('file_path')]
        );

        return new \WP_REST_Response([
            'message' => __('File marked as reviewed. It will be scanned again if its content changes.', 'forge12-security'),
            'id'      => $id,
        ], 200);
    }

    /**
     * Take a file off the allowlist so it is scanned again.
     *
     * @param \WP_REST_Request $request The REST request with the entry id.
     * @return \WP_REST_Response Success or error message.
     * @since  3.3.0
     */
    public function unignore_file(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);

        $entry = $model->get_by_id((int) $request->get_param('id'));

        if (!$entry) {
            return new \WP_REST_Response([
                'message' => __('File entry not found.', 'forge12-security'),
            ], 404);
        }

        if ('ignored' !== $entry->get_property_value('status')) {
            return new \WP_REST_Response([
                'message' => __('This file is not on the allowlist.', 'forge12-security'),
            ], 400);
        }

        $model->delete_by_path((string) $entry->get_property_value('file_path'));

        return new \WP_REST_Response([
            'message' => __('File removed from the allowlist. It will be scanned again.', 'forge12-security'),
        ], 200);
    }

    /**
     * Mark a file as fixed by updating expected_hash to current_hash and status to clean.
     *
     * @param \WP_REST_Request $request The REST request containing the file ID.
     * @return \WP_REST_Response Success or error message.
     * @since  3.0.0
     */
    public function mark_file_fixed(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);

        $id = (int) $request->get_param('id');
        $entry = $model->get_by_id($id);

        if (!$entry) {
            return new \WP_REST_Response([
                'message' => __('File entry not found.', 'forge12-security'),
            ], 404);
        }

        $current_hash = $entry->get_property_value('current_hash');
        $entry->set_property_value('expected_hash', $current_hash);
        $entry->set_property_value('status', 'clean');
        $entry->save();

        return new \WP_REST_Response([
            'message' => __('File marked as fixed.', 'forge12-security'),
            'id'      => $id,
        ], 200);
    }

    /**
     * Export all current scan findings as a plain-text log for review/sharing.
     *
     * Combines the file-checksum findings (path + status) with the malware and
     * heuristic detection events (which carry the matched signature name), so a
     * false positive can be diagnosed from the signature that flagged it.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response The export filename and log text.
     * @since  3.2.0
     */
    public function export_findings(\WP_REST_Request $request): \WP_REST_Response
    {
        global $wpdb;

        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);

        // All non-clean file findings (suspicious, modified, added, missing,
        // ignored, quarantined).
        $findings = $model->get_excluding_statuses(['clean'], 5000, 0);

        // Malware / heuristic detection events carry the matched signature name.
        $log_table = $wpdb->prefix . 'f12sec_security_log';
        // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $log_table is this plugin's own table name built from $wpdb->prefix, not user input; the only value in the statement is the literal 2000, through prepare().
        $events = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT severity, description, details, created_at
                 FROM $log_table
                 WHERE event_type IN ('malware_detected', 'heuristic_detection')
                 ORDER BY created_at DESC
                 LIMIT %d",
                2000
            ),
            ARRAY_A
        );

        // What the database scan found, in options, posts and comments. This
        // was missing from the export entirely: a site reporting a database
        // finding had nothing to send but a screenshot, which is how a Borlabs
        // Cookie option came to be diagnosed by hand.
        $db_model    = new Model_DatabaseFinding($app);
        $db_table    = $db_model->get_table_name();
        $db_findings = [];

        // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- $db_table is this plugin's own table name from the model, and it travels through prepare() as a %s value here.
        if ($db_table === $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $db_table))) {
            // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- $db_table is this plugin's own table name from the model, not user input; the only value in this statement is the literal 5000, through prepare().
            $db_findings = (array) $wpdb->get_results(
                $wpdb->prepare(
                    "SELECT id, table_name, record_id, column_name, finding_type, finding_detail,
                            severity, status, occurrences, created_at, last_seen
                     FROM $db_table
                     ORDER BY id ASC
                     LIMIT %d",
                    5000
                ),
                ARRAY_A
            );
        }

        $counts = [];
        foreach ($findings as $f) {
            $status = $f->get_property_value('status');
            $counts[$status] = ($counts[$status] ?? 0) + 1;
        }

        $lines = [];
        $lines[] = 'Forge12 Security — Findings Export';
        $lines[] = 'Generated: ' . current_time('mysql');
        $lines[] = 'Site: ' . home_url();
        $lines[] = 'Plugin version: ' . (defined('F12_SECURITY_VERSION') ? F12_SECURITY_VERSION : 'n/a');
        $lines[] = '';
        $lines[] = '== SUMMARY ==';
        if (empty($counts)) {
            $lines[] = 'No findings.';
        } else {
            foreach ($counts as $status => $count) {
                $lines[] = sprintf('%-12s %d', $status . ':', $count);
            }
        }
        $lines[] = '';
        $lines[] = '== FILE FINDINGS ==';
        if (empty($findings)) {
            $lines[] = '(none)';
        } else {
            foreach ($findings as $finding) {
                $lines[] = sprintf(
                    '[%s] %s (size: %d, last scanned: %s)',
                    $finding->get_property_value('status'),
                    $finding->get_property_value('file_path'),
                    (int) $finding->get_property_value('file_size'),
                    (string) $finding->get_property_value('last_scanned')
                );
            }
        }
        $lines[] = '';
        $lines[] = '== MALWARE / HEURISTIC DETECTIONS (signature matches) ==';
        if (empty($events)) {
            $lines[] = '(none)';
        } else {
            foreach ($events as $event) {
                $details = json_decode((string) ($event['details'] ?? ''), true);
                $rule = is_array($details) ? ($details['rule'] ?? '') : '';
                $category = is_array($details) ? ($details['category'] ?? '') : '';
                $file = is_array($details) ? ($details['file'] ?? '') : '';

                $meta = [];
                if ('' !== $rule) {
                    $meta[] = 'signature: "' . $rule . '"';
                }
                if ('' !== $category) {
                    $meta[] = 'category: ' . $category;
                }

                $lines[] = sprintf(
                    '%s [%s] %s%s',
                    (string) $event['created_at'],
                    (string) $event['severity'],
                    '' !== $file ? $file : (string) $event['description'],
                    !empty($meta) ? ' — ' . implode(', ', $meta) : ''
                );
            }
        }

        $lines[] = '';
        $lines[] = '== DATABASE FINDINGS ==';
        if (empty($db_findings)) {
            $lines[] = '(none)';
        } else {
            foreach ($db_findings as $row) {
                $lines[] = sprintf(
                    '[%s] %s.%s #%d [%s] %s (seen %dx, last %s)',
                    (string) $row['status'],
                    (string) $row['table_name'],
                    (string) $row['column_name'],
                    (int) $row['record_id'],
                    (string) $row['severity'],
                    (string) $row['finding_detail'],
                    (int) $row['occurrences'],
                    (string) $row['last_seen']
                );
            }
        }

        $report = implode("\n", $lines);
        $stamp  = gmdate('Ymd-His');

        $with_records = (bool) $request->get_param('include_records');

        if (!$request->get_param('include_files') && !$with_records) {
            return new \WP_REST_Response([
                'filename'   => 'f12-security-findings-' . $stamp . '.txt',
                'log'        => $report,
                'total'      => count($findings),
                'detections' => count($events),
                'database'   => count($db_findings),
            ], 200);
        }

        $bundle = $this->bundle_reported_files(
            $request->get_param('include_files') ? $findings : [],
            $report,
            $stamp,
            $with_records ? $db_findings : []
        );

        if (isset($bundle['error'])) {
            return new \WP_REST_Response([
                'filename'   => 'f12-security-findings-' . $stamp . '.txt',
                'log'        => $report,
                'total'      => count($findings),
                'detections' => count($events),
                'database'   => count($db_findings),
                'error'      => $bundle['error'],
            ], 200);
        }

        return new \WP_REST_Response(array_merge($bundle, [
            'total'      => count($findings),
            'detections' => count($events),
            'database'   => count($db_findings),
        ]), 200);
    }

    /**
     * How large one reported file may be before it is cut short, in bytes.
     *
     * @var int
     * @since 3.3.38
     */
    private const EXPORT_FILE_LIMIT = 2097152;

    /**
     * How much file content the whole archive may carry, in bytes.
     *
     * The archive is handed back through the REST response and rebuilt in the
     * browser, so this is memory on both sides of the request. Twenty
     * megabytes of source is a great deal of source.
     *
     * @var int
     * @since 3.3.38
     */
    private const EXPORT_TOTAL_LIMIT = 20971520;

    /**
     * Put the report and the files it names into one archive.
     *
     * The reason this exists is diagnosis. A finding names a path and a
     * signature, and on somebody else's installation that is not enough to
     * tell a backdoor from a library that happens to contain the same bytes —
     * which is the question nearly every false positive turns out to be. With
     * the file in hand it is a minute's work; without it, guesswork.
     *
     * Nothing here is silent. A file too large to carry is cut short and said
     * to be cut short, one that has gone since the scan is named as gone, and
     * a path that does not resolve inside the installation is refused rather
     * than followed. An archive that quietly holds less than it claims is
     * worse than no archive: the reader concludes the file was fine.
     *
     * @param array  $findings    The findings to collect files for.
     * @param string $report      The plain-text report to put beside them.
     * @param string $stamp       Timestamp for the file name.
     * @param array  $db_findings Database findings whose stored value to carry, empty to carry none.
     * @return array The response body, or ['error' => string] when no archive could be built.
     * @since  3.3.38
     */
    private function bundle_reported_files(array $findings, string $report, string $stamp, array $db_findings = []): array
    {
        /**
         * Filter the per-file and total size limits of a findings export.
         *
         * @param array $limits ['file' => int, 'total' => int] in bytes.
         * @since 3.3.38
         */
        $limits = (array) apply_filters('forge12_security/scanner/export_limits', [
            'file'  => self::EXPORT_FILE_LIMIT,
            'total' => self::EXPORT_TOTAL_LIMIT,
        ]);

        $file_limit  = max(1024, (int) ($limits['file'] ?? self::EXPORT_FILE_LIMIT));
        $total_limit = max($file_limit, (int) ($limits['total'] ?? self::EXPORT_TOTAL_LIMIT));

        // Every root of this installation, resolved. The guard further down
        // exists so that a stored path which turns out to be a symlink cannot
        // carry a file out of the installation and into the archive — which
        // means it has to know where the installation actually is. ABSPATH
        // alone refused every file below a content directory that lives
        // outside the WordPress root: the export came out empty and the
        // manifest said "refused" without being able to say why.
        $roots = [];

        foreach (PathMap::scan_roots() as $candidate) {
            $resolved = realpath($candidate);

            if (false !== $resolved) {
                $roots[] = rtrim(str_replace('\\', '/', $resolved), '/') . '/';
            }
        }

        $entries  = [];
        $manifest = [];
        $carried  = 0;
        $included = 0;
        $skipped  = 0;

        foreach ($findings as $finding) {
            $relative = ltrim((string) $finding->get_property_value('file_path'), '/');

            if ('' === $relative || isset($entries['files/' . $relative])) {
                continue;
            }

            $absolute = realpath(PathMap::to_absolute($relative));

            if (false === $absolute) {
                $manifest[] = sprintf('%-9s %s', 'gone', $relative);
                $skipped++;
                continue;
            }

            $absolute = str_replace('\\', '/', $absolute);

            // A stored path is data, and data that came from a filesystem walk
            // can still be a symlink out of the installation. What leaves here
            // is decided on the resolved path, not on the stored one.
            $inside = false;

            foreach ($roots as $root) {
                if (0 === strpos($absolute, $root)) {
                    $inside = true;
                    break;
                }
            }

            if (!$inside || !is_file($absolute)) {
                $manifest[] = sprintf('%-9s %s', 'refused', $relative . ' (does not resolve inside the installation)');
                $skipped++;
                continue;
            }

            // The archive is made to be handed to somebody else (F12S-27). A
            // file that is nothing but secrets stays here; a configuration
            // travels with its secret values blacked out, because the injected
            // line in it is what the reader needs to see. Decided on both the
            // stored and the resolved name, so a symlink cannot rename it.
            $credentials = SensitiveFiles::credential_kind($absolute) ?: SensitiveFiles::credential_kind($relative);

            if ('secret' === $credentials) {
                $manifest[] = sprintf('%-9s %s', 'refused', $relative . ' (holds credentials)');
                $skipped++;
                continue;
            }

            $size = (int) filesize($absolute);

            if ($carried >= $total_limit) {
                $manifest[] = sprintf('%-9s %s (%d bytes, the archive was already full)', 'skipped', $relative, $size);
                $skipped++;
                continue;
            }

            $room     = min($file_limit, $total_limit - $carried);
            $contents = (string) @file_get_contents($absolute, false, null, 0, $room);

            if ('' === $contents && $size > 0) {
                $manifest[] = sprintf('%-9s %s (unreadable)', 'skipped', $relative);
                $skipped++;
                continue;
            }

            if ('config' === $credentials) {
                $read = strlen($contents);
                $contents = SensitiveFiles::redact($contents);
                $carried += strlen($contents);
                $included++;
                $entries['files/' . $relative] = $contents;

                // No hash: it would be the hash of a file holding the secrets,
                // and the copy in the archive is no longer that file anyway.
                $manifest[] = sprintf(
                    '%-9s %s (%d of %d bytes read, database credentials, keys and salts blacked out)',
                    'redacted',
                    $relative,
                    $read,
                    $size
                );
                continue;
            }

            $carried += strlen($contents);
            $included++;
            $entries['files/' . $relative] = $contents;

            $manifest[] = strlen($contents) < $size
                ? sprintf('%-9s %s (%d of %d bytes, sha256 of the whole file %s)', 'cut', $relative, strlen($contents), $size, hash_file('sha256', $absolute))
                : sprintf('%-9s %s (%d bytes, sha256 %s)', 'whole', $relative, $size, hash_file('sha256', $absolute));
        }

        $records = 0;

        if (!empty($db_findings)) {
            $collected = $this->collect_reported_records($db_findings, $file_limit, $total_limit, $carried);

            $entries  = array_merge($entries, $collected['entries']);
            $manifest = array_merge($manifest, $collected['manifest']);
            $carried  = $collected['carried'];
            $records  = $collected['included'];
            $skipped += $collected['skipped'];
        }

        array_unshift(
            $manifest,
            'Forge12 Security — what this archive carries',
            '',
            sprintf(
                '%d file(s) and %d database value(s) included, %d left out. Every one of them is listed below.',
                $included,
                $records,
                $skipped
            ),
            sprintf('Limits in force: %d bytes per item, %d bytes in total.', $file_limit, $total_limit),
            '',
            'whole    the file as it is on disk',
            'cut      the beginning of it; the hash is of the whole file',
            'gone     named by a finding, no longer on disk',
            'refused  the path did not resolve inside the installation, or the file holds credentials (.env, a database dump)',
            'redacted a configuration file; the values of its credentials, keys and salts are replaced with [redacted]',
            'skipped  unreadable, or there was no room left',
            'record   a value read back out of the database',
            '',
            0 === $included
                ? ''
                : 'The files/ entries are the reported files themselves. Source code can carry addresses,'
                    . ' names and settings of this site — treat this archive accordingly.',
            0 === $records
                ? ''
                : 'The record/ entries are database values, exported because they were asked for.'
                    . ' A stored value can carry personal data and credentials — treat this archive accordingly.',
            ''
        );

        $entries['findings.txt'] = $report;
        $entries['MANIFEST.txt'] = implode("\n", $manifest);

        $archive = self::build_zip($entries);

        if (null === $archive) {
            return ['error' => __('This server cannot build a ZIP archive, so the files could not be included. The report itself is unaffected.', 'forge12-security')];
        }

        return [
            'filename' => 'f12-security-findings-' . $stamp . '.zip',
            'zip'      => base64_encode($archive),
            'log'      => $report,
            'files'    => $included,
            'records'  => $records,
            'left_out' => $skipped,
            'bytes'    => $carried,
        ];
    }

    /**
     * Read the reported database values back out and lay them beside the report.
     *
     * The same reasoning as for files: a finding names a table, a row and a
     * signature, and on somebody else's installation that is not enough to tell
     * an injection from a plugin's own configuration. It was enough to keep a
     * consent manager reported as a script injection on every scan, because the
     * only thing that ever left the site was the finding line.
     *
     * Which rows may be read is decided here, from $wpdb, not from the stored
     * finding. table_name and column_name are values in a table like any other,
     * and a value is not a name until something vouches for it — so an
     * unrecognised pair is refused and said to be refused rather than pasted
     * into a query.
     *
     * @param array $db_findings The findings to read values for.
     * @param int   $item_limit  Largest single value to carry, in bytes.
     * @param int   $total_limit Ceiling for the whole archive, in bytes.
     * @param int   $carried     Bytes already carried by the files.
     * @return array{entries: array<string, string>, manifest: array<int, string>, carried: int, included: int, skipped: int}
     * @since  3.3.51
     */
    private function collect_reported_records(array $db_findings, int $item_limit, int $total_limit, int $carried): array
    {
        global $wpdb;

        // Table => primary key + the columns this scanner ever reports on.
        $readable = [
            $wpdb->options  => ['key' => 'option_id',  'columns' => ['option_value']],
            $wpdb->posts    => ['key' => 'ID',         'columns' => ['post_content', 'post_title', 'post_excerpt']],
            $wpdb->comments => ['key' => 'comment_ID', 'columns' => ['comment_content', 'comment_author', 'comment_author_url']],
        ];

        $entries  = [];
        $manifest = [];
        $included = 0;
        $skipped  = 0;
        $seen     = [];

        foreach ($db_findings as $row) {
            $table  = (string) ($row['table_name'] ?? '');
            $column = (string) ($row['column_name'] ?? '');
            $id     = (int) ($row['record_id'] ?? 0);

            $label = sprintf('%s.%s #%d', $table, $column, $id);

            if (!isset($readable[$table]) || !in_array($column, $readable[$table]['columns'], true)) {
                $manifest[] = sprintf('%-9s %s (not a table and column this export reads)', 'refused', $label);
                $skipped++;
                continue;
            }

            // One row can carry several findings; carry its value once.
            $path = sprintf('records/%s/%d-%s.txt', $table, $id, $column);
            if (isset($seen[$path])) {
                continue;
            }
            $seen[$path] = true;

            if ($carried >= $total_limit) {
                $manifest[] = sprintf('%-9s %s (the archive was already full)', 'skipped', $label);
                $skipped++;
                continue;
            }

            $key   = $readable[$table]['key'];
            $value = $wpdb->get_var(
                $wpdb->prepare("SELECT `$column` FROM `$table` WHERE `$key` = %d", $id)
            );

            if (null === $value) {
                $manifest[] = sprintf('%-9s %s (the row is no longer there)', 'gone', $label);
                $skipped++;
                continue;
            }

            $value = (string) $value;
            $size  = strlen($value);
            $room  = min($item_limit, $total_limit - $carried);
            $part  = substr($value, 0, $room);

            $carried += strlen($part);
            $included++;
            $entries[$path] = $part;

            $manifest[] = strlen($part) < $size
                ? sprintf('%-9s %s (%d of %d bytes, sha256 of the whole value %s)', 'cut', $label, strlen($part), $size, hash('sha256', $value))
                : sprintf('%-9s %s (%d bytes, sha256 %s)', 'record', $label, $size, hash('sha256', $value));
        }

        return [
            'entries'  => $entries,
            'manifest' => $manifest,
            'carried'  => $carried,
            'included' => $included,
            'skipped'  => $skipped,
        ];
    }

    /**
     * Pack named strings into a ZIP archive.
     *
     * ZipArchive only. Until 3.7.6 a host without it fell back to PclZip, which
     * packs files rather than strings and so first wrote every exported file -
     * suspicious PHP included - into a temporary folder in plain text. Writing
     * that code to disk again is the one thing an export of findings must not
     * do, so without ZipArchive the report is offered on its own.
     *
     * @param array<string, string> $entries Archive path => contents.
     * @return string|null The archive, or null when it cannot be built here.
     * @since  3.3.38
     */
    private static function build_zip(array $entries): ?string
    {
        if (!class_exists('\ZipArchive')) {
            return null;
        }

        $target = wp_tempnam('f12sec-export');

        if (!$target) {
            return null;
        }

        $archive = self::write_zip_native($target, $entries);

        wp_delete_file($target);

        return $archive;
    }

    /**
     * @param string                $target  Where to build the archive.
     * @param array<string, string> $entries Archive path => contents.
     * @return string|null
     * @since  3.3.38
     */
    private static function write_zip_native(string $target, array $entries): ?string
    {
        $zip = new \ZipArchive();

        if (true !== $zip->open($target, \ZipArchive::CREATE | \ZipArchive::OVERWRITE)) {
            return null;
        }

        foreach ($entries as $name => $contents) {
            $zip->addFromString($name, $contents);
        }

        $zip->close();

        $archive = @file_get_contents($target);

        return false === $archive ? null : $archive;
    }

    /**
     * Get the unified diff for a file comparing current version to the original.
     *
     * @param \WP_REST_Request $request The REST request containing the file ID.
     * @return \WP_REST_Response The diff result.
     * @since  3.0.0
     */
    public function get_file_diff(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);

        $id = (int) $request->get_param('id');
        $entry = $model->get_by_id($id);

        if (!$entry) {
            return new \WP_REST_Response([
                'error' => __('File entry not found.', 'forge12-security'),
            ], 404);
        }

        $file_path = $entry->get_property_value('file_path');

        // The view hands out the whole file (F12S-60). A file that is nothing
        // but secrets is not shown; a configuration is shown with its secret
        // values blacked out — it is where an operator cleans an infected
        // wp-config.php, which the quarantine refuses to remove.
        $absolute_path = PathMap::to_absolute($file_path);
        $resolved = realpath($absolute_path);
        $credentials = SensitiveFiles::credential_kind($absolute_path)
            ?: (false !== $resolved ? SensitiveFiles::credential_kind($resolved) : '');

        if ('secret' === $credentials) {
            return new \WP_REST_Response([
                'error' => __('This file holds credentials and is not shown here. Open it on the server if you need to read it.', 'forge12-security'),
            ], 403);
        }

        /** @var \Forge12\Security\Controller\ControllerScanner $scanner_controller */
        $scanner_controller = $app->get_controller(ControllerScanner::class);

        if (!$scanner_controller) {
            return new \WP_REST_Response([
                'error' => __('Scanner controller not available.', 'forge12-security'),
            ], 500);
        }

        $integrity_scanner = $scanner_controller->get_extension('file_integrity');

        if (!$integrity_scanner) {
            return new \WP_REST_Response([
                'error' => __('File integrity scanner not available.', 'forge12-security'),
            ], 500);
        }

        $result = $integrity_scanner->get_file_diff($file_path);
        $status = $entry->get_property_value('status');

        if ('config' === $credentials) {
            foreach (['original', 'current', 'diff'] as $field) {
                if (isset($result[$field]) && is_string($result[$field])) {
                    $result[$field] = SensitiveFiles::redact($result[$field]);
                }
            }

            $result['redacted'] = true;
        }

        if (isset($result['error'])) {
            $absolute = PathMap::to_absolute($file_path);
            if (file_exists($absolute)) {
                $content = (string) file_get_contents($absolute);

                if ('config' === $credentials) {
                    $content = SensitiveFiles::redact($content);
                }

                $response = [
                    'current'  => $content,
                    'original' => null,
                    'diff'     => null,
                    'notice'   => $result['error'],
                ];
                if ('config' === $credentials) {
                    $response['redacted'] = true;
                }
                if ('suspicious' === $status) {
                    $response['signature_matches'] = $this->find_signature_matches($content);
                }
                return new \WP_REST_Response($response, 200);
            }

            return new \WP_REST_Response($result, 400);
        }

        if ('suspicious' === $status && !empty($result['current'])) {
            $result['signature_matches'] = $this->find_signature_matches($result['current']);
        }

        return new \WP_REST_Response($result, 200);
    }

    /**
     * Find malware signature matches with line numbers in file content.
     *
     * @param string $content The file content.
     * @return array Array of matches with line, name, and severity.
     * @since  3.0.0
     */
    private function find_signature_matches(string $content): array
    {
        $signatures_file = dirname(__DIR__, 2) . '/data/malware-signatures.json';
        $descriptions = [
            'Backdoor'      => __('A backdoor allows attackers to remotely execute commands on your server. This pattern is commonly injected by hackers to maintain persistent access. If you did not add this code yourself, your site may be compromised.', 'forge12-security'),
            'Webshell'      => __('A web shell is a malicious script that gives an attacker a web-based interface to control your server. Known shells like C99, r57, or WSO are used in real-world attacks. This file should be deleted immediately unless you can verify its legitimacy.', 'forge12-security'),
            'Obfuscation'   => __('Code obfuscation hides the true purpose of code by encoding or scrambling it. While some legitimate software uses minification, patterns like eval(base64_decode(...)) or long hex-encoded strings are a strong indicator of hidden malware.', 'forge12-security'),
            'Phishing'      => __('Phishing code creates fake login pages or redirects visitors to scam sites to steal credentials. If this file is not part of a legitimate form or payment flow, it is likely malicious.', 'forge12-security'),
            'Spam'          => __('Spam injection code abuses your server to send unsolicited emails or inject hidden SEO links. This can get your domain blacklisted and damage your reputation.', 'forge12-security'),
            'Crypto-Miner'  => __('Crypto-mining scripts use your visitors\' browsers or your server\'s CPU to mine cryptocurrency without consent. This slows down your site and increases server costs.', 'forge12-security'),
            'SEO-Spam'      => __('SEO spam injects hidden links, keywords, or cloaked content into your pages to manipulate search rankings. This is typically invisible to visitors but visible to search engines, and can result in Google penalties.', 'forge12-security'),
            'Redirect'      => __('Malicious redirects send your visitors to phishing sites, malware downloads, or scam pages. If you did not set up this redirect intentionally, your site is likely compromised.', 'forge12-security'),
            'WordPress'     => __('This pattern targets WordPress-specific functions to inject malicious behavior — such as creating rogue admin accounts, modifying site URLs, or injecting code into page headers/footers. Legitimate plugins rarely combine these functions with encoding or user input.', 'forge12-security'),
            'FileOperation' => __('Dangerous file operations combined with user input can allow attackers to upload, overwrite, or delete files on your server. This is a common technique for deploying backdoors or defacing sites.', 'forge12-security'),
            'Network'       => __('Suspicious network operations like connecting to remote servers, opening sockets, or exfiltrating data can indicate that your server is being used as part of a botnet or to steal sensitive information.', 'forge12-security'),
            'heuristic'     => __('This was detected by heuristic analysis — the code has unusual characteristics like extremely long lines or high-entropy content (random-looking data). This is common in obfuscated malware but can also appear in minified assets or encoded media. Review the flagged lines to determine if the content is legitimate.', 'forge12-security'),
        ];

        $lines = explode("\n", $content);
        $matches = [];
        $matched_lines = [];

        // 1. Signature-based detection
        if (file_exists($signatures_file)) {
            $signatures = json_decode(file_get_contents($signatures_file), true);
            if (is_array($signatures)) {
                foreach ($signatures as $sig) {
                    if (empty($sig['pattern'])) {
                        continue;
                    }

                    // First check against full content (catches multiline /s patterns)
                    if (!@preg_match($sig['pattern'], $content)) {
                        continue;
                    }

                    $found_line = false;
                    foreach ($lines as $idx => $line) {
                        if (isset($matched_lines[$idx . ':' . $sig['name']])) {
                            continue;
                        }
                        if (@preg_match($sig['pattern'], $line)) {
                            $cat = $sig['category'] ?? '';
                            $matches[] = [
                                'line'        => $idx,
                                'name'        => $sig['name'] ?? '',
                                'severity'    => $sig['severity'] ?? 'high',
                                'category'    => $cat,
                                'description' => $descriptions[$cat] ?? '',
                            ];
                            $matched_lines[$idx . ':' . $sig['name']] = true;
                            $found_line = true;
                        }
                    }

                    // Multiline pattern matched full content but no single line — try to find a keyword
                    if (!$found_line) {
                        $keywords = [];
                        if (preg_match('/\\\\b(\w+)/', $sig['pattern'], $kw)) {
                            $keywords[] = $kw[1];
                        }
                        foreach ($keywords as $keyword) {
                            foreach ($lines as $idx => $line) {
                                if (stripos($line, $keyword) !== false) {
                                    $cat = $sig['category'] ?? '';
                                    $matches[] = [
                                        'line'        => $idx,
                                        'name'        => $sig['name'] ?? '',
                                        'severity'    => $sig['severity'] ?? 'high',
                                        'category'    => $cat,
                                        'description' => $descriptions[$cat] ?? '',
                                    ];
                                    $found_line = true;
                                    break 2;
                                }
                            }
                        }

                        if (!$found_line) {
                            $cat = $sig['category'] ?? '';
                            $matches[] = [
                                'line'        => -1,
                                'name'        => $sig['name'] ?? '',
                                'severity'    => $sig['severity'] ?? 'high',
                                'category'    => $cat,
                                'description' => $descriptions[$cat] ?? '',
                            ];
                        }
                    }
                }
            }
        }

        // 2. Heuristic detection — flag specific suspicious lines
        foreach ($lines as $idx => $line) {
            $len = strlen($line);

            // Long non-HTML lines (> 10000 chars)
            if ($len > 10000) {
                $html_tags = preg_match_all('/<[a-z]/i', $line);
                if ($html_tags < 5) {
                    $matches[] = [
                        'line'        => $idx,
                        'name'        => __('Extremely long line', 'forge12-security') . " ({$len} chars)",
                        'severity'    => 'high',
                        'category'    => 'heuristic',
                        'description' => $descriptions['heuristic'] ?? '',
                    ];
                }
            }
        }

        // 3. High entropy detection per line
        foreach ($lines as $idx => $line) {
            if (strlen($line) < 200) {
                continue;
            }
            // Skip lines that are mostly HTML
            if (preg_match_all('/<[a-z]/i', $line) > 5) {
                continue;
            }
            $freq = [];
            $len = strlen($line);
            for ($i = 0; $i < $len; $i++) {
                $b = ord($line[$i]);
                $freq[$b] = ($freq[$b] ?? 0) + 1;
            }
            $entropy = 0.0;
            foreach ($freq as $count) {
                $p = $count / $len;
                if ($p > 0) {
                    $entropy -= $p * log($p, 2);
                }
            }
            if ($entropy > 6.0) {
                $matches[] = [
                    'line'        => $idx,
                    /* translators: %.1f: measured entropy of the line, in bits */
                    'name'        => sprintf(__('High entropy line (%.1f bits)', 'forge12-security'), $entropy),
                    'severity'    => 'medium',
                    'category'    => 'heuristic',
                    'description' => $descriptions['heuristic'] ?? '',
                ];
            }
        }

        return $matches;
    }

    /**
     * Retrieve paginated vulnerability scan results.
     *
     * @param \WP_REST_Request $request The REST request with pagination params.
     * @return \WP_REST_Response Paginated plugin/theme status entries.
     * @since  3.0.0
     */
    public function get_vulnerability_results(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_PluginStatus($app);

        $page = (int) $request->get_param('page') ?: 1;
        $per_page = (int) $request->get_param('per_page') ?: 20;
        $offset = ($page - 1) * $per_page;

        $items = $model->get_all($per_page, $offset, 'id', 'DESC');
        $total = $model->get_count();

        $data = array_map(function ($item) {
            return [
                'id'                => $item->get_id(),
                'slug'              => $item->get_property_value('slug'),
                'type'              => $item->get_property_value('type'),
                'display_name'      => $item->get_property_value('display_name'),
                'installed_version' => $item->get_property_value('installed_version'),
                'vuln_status'       => $item->get_property_value('vuln_status'),
                'vulnerabilities'   => $item->get_property_value('vulnerabilities'),
                'highest_severity'  => $item->get_property_value('highest_severity'),
                'abandon_status'    => $item->get_property_value('abandon_status'),
                'last_updated_wp'   => $item->get_property_value('last_updated_wp'),
                'days_since_update' => (int) $item->get_property_value('days_since_update'),
                'checked_at'        => $item->get_property_value('checked_at'),
            ];
        }, $items);

        return new \WP_REST_Response([
            'items'    => $data,
            'total'    => $total,
            'page'     => $page,
            'per_page' => $per_page,
            'pages'    => $per_page > 0 ? (int) ceil($total / $per_page) : 0,
        ], 200);
    }

    /**
     * Trigger a manual vulnerability scan.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Success message confirming the scan was scheduled.
     * @since  3.0.0
     */
    public function trigger_vulnerability_scan(\WP_REST_Request $request): \WP_REST_Response
    {
        wp_schedule_single_event(time(), 'f12sec_vulnerability_scan');

        return new \WP_REST_Response([
            'message' => __('Vulnerability scan scheduled.', 'forge12-security'),
        ], 200);
    }

    /**
     * Retrieve a summary of vulnerability scan results grouped by vuln_status.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Summary with counts per vulnerability status.
     * @since  3.0.0
     */
    public function get_vulnerability_summary(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_PluginStatus($app);

        global $wpdb;
        $table = $model->get_table_name();

        $results = $wpdb->get_results(
            "SELECT vuln_status, COUNT(*) as count FROM $table GROUP BY vuln_status",
            ARRAY_A
        );

        $summary = [];
        foreach ($results as $row) {
            $summary[] = [
                'vuln_status' => $row['vuln_status'],
                'count'       => (int) $row['count'],
            ];
        }

        return new \WP_REST_Response($summary, 200);
    }

    // -------------------------------------------------------------------------
    // Quarantine endpoints
    // -------------------------------------------------------------------------

    /**
     * Quarantine a suspicious file by its file checksum entry ID.
     *
     * @param \WP_REST_Request $request The REST request containing the file ID.
     * @return \WP_REST_Response|\WP_Error Result of the quarantine operation; 409 for an entry point.
     * @since  3.0.0
     */
    public function quarantine_file(\WP_REST_Request $request): \WP_REST_Response|\WP_Error
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);

        $id = (int) $request->get_param('id');
        $entry = $model->get_by_id($id);

        if (!$entry) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('File entry not found.', 'forge12-security'),
            ], 404);
        }

        $file_path = $entry->get_property_value('file_path');
        $absolute_path = PathMap::to_absolute($file_path);

        /** @var ControllerScanner $scanner_controller */
        $scanner_controller = $app->get_controller(ControllerScanner::class);

        if (!$scanner_controller) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('Scanner controller not available.', 'forge12-security'),
            ], 500);
        }

        $malware_scanner = $scanner_controller->get_extension('malware');

        if (!$malware_scanner || !method_exists($malware_scanner, 'quarantine_file')) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('Malware scanner not available.', 'forge12-security'),
            ], 500);
        }

        $result = $malware_scanner->quarantine_file($absolute_path);

        return $this->file_action_response($result);
    }

    /**
     * The answer to a quarantine or delete request.
     *
     * A refused entry point is a 409 with its own error code, so the screen
     * can tell "not allowed for this file" from "something went wrong".
     *
     * @param array $result What the malware extension answered.
     * @return \WP_REST_Response|\WP_Error
     * @since  3.11.5
     */
    private function file_action_response(array $result): \WP_REST_Response|\WP_Error
    {
        $code = (string) ($result['code'] ?? '');

        // A published original is refused the same way (F12S-24).
        if (in_array($code, [SensitiveFiles::PROTECTED_CODE, SensitiveFiles::ORIGINAL_CODE], true)) {
            return new \WP_Error(
                $code,
                (string) $result['message'],
                ['status' => 409]
            );
        }

        return new \WP_REST_Response($result, $result['success'] ? 200 : 400);
    }

    /**
     * Delete a suspicious file by its file checksum entry ID.
     *
     * @param \WP_REST_Request $request The REST request containing the file ID.
     * @return \WP_REST_Response|\WP_Error Result of the delete operation; 409 for an entry point.
     * @since  3.0.0
     */
    public function delete_file(\WP_REST_Request $request): \WP_REST_Response|\WP_Error
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);

        $id = (int) $request->get_param('id');
        $entry = $model->get_by_id($id);

        if (!$entry) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('File entry not found.', 'forge12-security'),
            ], 404);
        }

        $file_path = $entry->get_property_value('file_path');
        $absolute_path = PathMap::to_absolute($file_path);

        /** @var ControllerScanner $scanner_controller */
        $scanner_controller = $app->get_controller(ControllerScanner::class);

        if (!$scanner_controller) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('Scanner controller not available.', 'forge12-security'),
            ], 500);
        }

        $malware_scanner = $scanner_controller->get_extension('malware');

        if (!$malware_scanner || !method_exists($malware_scanner, 'delete_file')) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('Malware scanner not available.', 'forge12-security'),
            ], 500);
        }

        $result = $malware_scanner->delete_file($absolute_path);

        return $this->file_action_response($result);
    }

    /**
     * The files on the block list.
     *
     * @param \WP_REST_Request $request The request.
     * @return \WP_REST_Response Blocked files, newest first.
     * @since  3.9.0
     */
    public function get_file_blocks(\WP_REST_Request $request): \WP_REST_Response
    {
        $block = $this->file_block_extension();

        if (!$block) {
            return new \WP_REST_Response(['enabled' => false, 'items' => []], 200);
        }

        $items = [];

        foreach ($block->blocks() as $file => $entry) {
            $items[] = [
                'file'   => (string) $file,
                'since'  => (int) ($entry['since'] ?? 0),
                'reason' => (string) ($entry['reason'] ?? ''),
                'source' => (string) ($entry['source'] ?? 'scan'),
                'exists' => is_file(PathMap::to_absolute((string) $file)),
            ];
        }

        usort($items, static fn(array $a, array $b): int => $b['since'] <=> $a['since']);

        return new \WP_REST_Response(['enabled' => $block->enabled(), 'items' => $items], 200);
    }

    /**
     * Lift the block on a file.
     *
     * @param \WP_REST_Request $request Carries 'file', the path relative to the installation.
     * @return \WP_REST_Response Whether a block was lifted.
     * @since  3.9.0
     */
    public function unblock_file(\WP_REST_Request $request): \WP_REST_Response
    {
        $block = $this->file_block_extension();
        $file  = (string) $request->get_param('file');

        if (!$block || !$block->unblock($file)) {
            return new \WP_REST_Response([
                'success' => false,
                'message' => __('This file is not on the block list.', 'forge12-security'),
            ], 404);
        }

        return new \WP_REST_Response([
            'success' => true,
            'message' => __('The block was lifted.', 'forge12-security'),
        ], 200);
    }

    private function file_block_extension(): ?Extension_Scanner_FileBlock
    {
        $controller = Forge12_Security::getInstance()->get_controller(ControllerScanner::class);
        $extension  = $controller ? $controller->get_extension('file_block') : null;

        return $extension instanceof Extension_Scanner_FileBlock ? $extension : null;
    }

    /**
     * List all quarantined files.
     *
     * @param \WP_REST_Request $request The REST request with pagination params.
     * @return \WP_REST_Response Paginated list of quarantined file entries.
     * @since  3.0.0
     */
    public function get_quarantined_files(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);

        $page = (int) $request->get_param('page') ?: 1;
        $per_page = (int) $request->get_param('per_page') ?: 20;
        $offset = ($page - 1) * $per_page;

        $items = $model->get_by_status('quarantined', $per_page, $offset);
        $total = $model->get_count(['status' => 'quarantined']);

        $data = array_map(function ($item) {
            return [
                'id'            => $item->get_id(),
                'file_path'     => $item->get_property_value('file_path'),
                'original_path' => $item->get_property_value('original_path'),
                'status'        => $item->get_property_value('status'),
                'file_size'     => (int) $item->get_property_value('file_size'),
                'last_scanned'  => $item->get_property_value('last_scanned'),
                'created_at'    => $item->get_property_value('created_at'),
            ];
        }, $items);

        return new \WP_REST_Response([
            'items'    => $data,
            'total'    => $total,
            'page'     => $page,
            'per_page' => $per_page,
            'pages'    => $per_page > 0 ? (int) ceil($total / $per_page) : 0,
        ], 200);
    }

    // -------------------------------------------------------------------------
    // Database scanner endpoints
    // -------------------------------------------------------------------------

    /**
     * Retrieve paginated database scan results, optionally filtered by status.
     *
     * @param \WP_REST_Request $request The REST request with pagination and filter params.
     * @return \WP_REST_Response Paginated database finding entries.
     * @since  3.0.0
     */
    public function get_database_results(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_DatabaseFinding($app);

        $page = (int) $request->get_param('page') ?: 1;
        $per_page = (int) $request->get_param('per_page') ?: 20;
        $status = sanitize_text_field($request->get_param('status'));
        $offset = ($page - 1) * $per_page;

        if (!empty($status)) {
            $items = $model->get_by_status($status, $per_page, $offset);
            $total = $model->get_count(['status' => $status]);
        } else {
            $items = $model->get_all($per_page, $offset, 'id', 'DESC');
            $total = $model->get_count();
        }

        $data = array_map(function ($item) {
            $type = (string) $item->get_property_value('finding_type');
            $table = (string) $item->get_property_value('table_name');
            $record_id = (int) $item->get_property_value('record_id');

            // A finding used to arrive as an internal rule name and one
            // sentence that was identical for every row on the screen. What the
            // reader needs is what this kind of thing does to a site and what
            // to do next, plus a way to reach the record without hunting for it
            // by ID.
            $explanation = Extension_Scanner_FindingGuide::explain($type);

            return [
                'id'             => $item->get_id(),
                'table_name'     => $table,
                'record_id'      => $record_id,
                'column_name'    => $item->get_property_value('column_name'),
                'finding_type'   => $type,
                'finding_label'  => Extension_Scanner_FindingGuide::label($type),
                'finding_detail' => $item->get_property_value('finding_detail'),
                'what_it_means'  => $explanation['what'] ?? '',
                'what_to_do'     => $explanation['next'] ?? '',
                'record_link'    => $this->record_link($table, $record_id),
                'can_edit'       => DatabaseRecord::abilities(DatabaseRecord::locate($table, $record_id))['edit'],
                'can_remove'     => DatabaseRecord::abilities(DatabaseRecord::locate($table, $record_id))['remove'],
                'remove_label'   => DatabaseRecord::abilities(DatabaseRecord::locate($table, $record_id))['remove_label'],
                'severity'       => $item->get_property_value('severity'),
                'status'         => $item->get_property_value('status'),
                'occurrences'    => (int) $item->get_property_value('occurrences', 1),
                'last_seen'      => $item->get_property_value('last_seen'),
                'created_at'     => $item->get_property_value('created_at'),
            ];
        }, $items);

        return new \WP_REST_Response([
            'items'    => $data,
            'total'    => $total,
            'page'     => $page,
            'per_page' => $per_page,
            'pages'    => $per_page > 0 ? (int) ceil($total / $per_page) : 0,
        ], 200);
    }

    /**
     * Where the operator can go to look at the record themselves.
     *
     * The finding names a table and a row number. Turning that into "post 21154
     * in a table whose prefix I would have to look up" is work the plugin can
     * do and the reader should not have to. Nothing is offered for options:
     * there is no safe screen for editing one, and sending somebody to a raw
     * options editor to fix a suspected compromise invites a worse outcome than
     * the finding.
     *
     * @param string $table     The table the finding refers to.
     * @param int    $record_id The row.
     * @return string The edit URL, or '' when there is no sensible screen.
     * @since  3.3.23
     */
    private function record_link(string $table, int $record_id): string
    {
        global $wpdb;

        if ($record_id <= 0) {
            return '';
        }

        $link = '';

        if ($table === $wpdb->posts) {
            $link = (string) get_edit_post_link($record_id, 'raw');
        } elseif ($table === $wpdb->comments) {
            $link = (string) get_edit_comment_link($record_id);
        } elseif ($table === $wpdb->users) {
            $link = (string) get_edit_user_link($record_id);
        }

        return $link;
    }

    /**
     * Trigger a manual database scan.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Success message confirming the scan was scheduled.
     * @since  3.0.0
     */
    public function trigger_database_scan(\WP_REST_Request $request): \WP_REST_Response
    {
        wp_schedule_single_event(time(), 'f12sec_db_scan');

        return new \WP_REST_Response([
            'message' => __('Database scan scheduled.', 'forge12-security'),
        ], 200);
    }

    /**
     * Retrieve a summary of database scan results grouped by finding_type.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response Summary with counts per finding type.
     * @since  3.0.0
     */
    public function get_database_summary(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_DatabaseFinding($app);

        $summary = $model->get_summary();

        return new \WP_REST_Response($summary, 200);
    }

    /**
     * Mark a database finding as ignored.
     *
     * @param \WP_REST_Request $request The REST request containing the finding ID.
     * @return \WP_REST_Response Success or error message.
     * @since  3.0.0
     */
    public function ignore_database_finding(\WP_REST_Request $request): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_DatabaseFinding($app);

        $id = (int) $request->get_param('id');
        $entry = $model->get_by_id($id);

        if (!$entry) {
            return new \WP_REST_Response([
                'message' => __('Finding not found.', 'forge12-security'),
            ], 404);
        }

        $entry->set_property_value('status', 'ignored');
        $entry->save();

        return new \WP_REST_Response([
            'message' => __('Finding marked as ignored.', 'forge12-security'),
            'id'      => $id,
        ], 200);
    }
    /**
     * Where the record behind a database finding lives.
     *
     * @param int $id Finding id.
     * @return array{finding: object, location: array}|\WP_REST_Response The finding and its location, or the answer to send instead.
     * @since  3.9.1
     */
    private function database_record_target(int $id)
    {
        $model   = new Model_DatabaseFinding(Forge12_Security::getInstance());
        $finding = $model->get_by_id($id);

        if (!$finding) {
            return new \WP_REST_Response(['message' => __('Finding not found.', 'forge12-security')], 404);
        }

        $location = DatabaseRecord::locate(
            (string) $finding->get_property_value('table_name'),
            (int) $finding->get_property_value('record_id')
        );

        if (null === $location) {
            return new \WP_REST_Response(['message' => __('This kind of record cannot be opened from here.', 'forge12-security')], 400);
        }

        return ['finding' => $finding, 'location' => $location];
    }

    /**
     * The whole value of the record a database finding is about.
     *
     * @param \WP_REST_Request $request Carries 'id', the finding.
     * @return \WP_REST_Response The value and where the scan's rules match inside it.
     * @since  3.9.1
     */
    public function get_database_record(\WP_REST_Request $request): \WP_REST_Response
    {
        $target = $this->database_record_target((int) $request->get_param('id'));

        if ($target instanceof \WP_REST_Response) {
            return $target;
        }

        $record = DatabaseRecord::read($target['location']);

        if (null === $record) {
            return new \WP_REST_Response(['message' => __('This record no longer exists.', 'forge12-security')], 404);
        }

        return new \WP_REST_Response($record + [
            'kind'      => $target['location']['kind'],
            'table'     => $target['location']['table'],
            'record_id' => $target['location']['id'],
            'column'    => $target['location']['column'],
            'max_bytes' => DatabaseRecord::MAX_BYTES,
        ], 200);
    }

    /**
     * Replace the value of the record a database finding is about.
     *
     * @param \WP_REST_Request $request Carries 'id' and the new 'value'.
     * @return \WP_REST_Response Whether it was saved.
     * @since  3.9.1
     */
    public function update_database_record(\WP_REST_Request $request): \WP_REST_Response
    {
        $target = $this->database_record_target((int) $request->get_param('id'));

        if ($target instanceof \WP_REST_Response) {
            return $target;
        }

        // Raw, on purpose: this is the stored value as it is, and sanitising it
        // would change what the operator is looking at.
        $value = (string) $request->get_param('value');
        $done  = DatabaseRecord::update($target['location'], wp_unslash($value));

        if (is_wp_error($done)) {
            return new \WP_REST_Response(['message' => $done->get_error_message()], (int) ($done->get_error_data()['status'] ?? 400));
        }

        return new \WP_REST_Response(['success' => true, 'message' => __('The record was saved. The previous value was kept.', 'forge12-security')], 200);
    }

    /**
     * Remove the record a database finding is about.
     *
     * @param \WP_REST_Request $request Carries 'id', the finding.
     * @return \WP_REST_Response Whether it was removed.
     * @since  3.9.1
     */
    public function remove_database_record(\WP_REST_Request $request): \WP_REST_Response
    {
        $target = $this->database_record_target((int) $request->get_param('id'));

        if ($target instanceof \WP_REST_Response) {
            return $target;
        }

        $done = DatabaseRecord::remove($target['location']);

        if (is_wp_error($done)) {
            return new \WP_REST_Response(['message' => $done->get_error_message()], (int) ($done->get_error_data()['status'] ?? 400));
        }

        return new \WP_REST_Response(['success' => true, 'message' => __('The record was removed.', 'forge12-security')], 200);
    }

    /**
     * The feed extension, or null when the scanner did not register it.
     *
     * @return object|null
     * @since  3.4.5
     */
    private function feed_extension()
    {
        $controller = Forge12_Security::getInstance()->get_controller(ControllerScanner::class);

        return $controller ? $controller->get_extension('signature_feed') : null;
    }

    /**
     * What the rule set currently is, and where it came from.
     *
     * The channel is worth showing plainly rather than hiding: a free licence
     * gets rules that are thirty days old, and somebody looking at this screen
     * deserves to know that before an incident tells them.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.4.5
     */
    public function get_feed_state(\WP_REST_Request $request): \WP_REST_Response
    {
        $feed = $this->feed_extension();

        if (!$feed) {
            return new \WP_REST_Response(['available' => false], 200);
        }

        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();
        $meta = $feed->status();

        return new \WP_REST_Response([
            'available'  => true,
            'enabled'    => !empty($settings['signature_feed_enabled']),
            'licensed'   => $app->is_licensed(),
            // Fetching no longer depends on it; the flag stays so the screen can
            // say which channel this installation is on.

            // Without sodium nothing can be verified, and an unverified feed is
            // never applied. Saying so is better than an empty screen.
            'verifiable' => function_exists('sodium_crypto_sign_verify_detached'),
            'channel'    => (string) ($meta['channel'] ?? ''),
            'published'  => (string) ($meta['published'] ?? ''),
            'fetched_at' => (string) ($meta['fetched_at'] ?? ''),
            'expires'    => (string) ($meta['expires'] ?? ''),
            'seq'        => (int) ($meta['seq'] ?? 0),
            'rules'      => (int) ($meta['rules'] ?? 0),
            'refused'    => (int) ($meta['refused'] ?? 0),
            // A rule set past its date is no longer in force, and a withdrawn
            // one is not "up to date" — the screen has to be able to say so.
            'expired'    => '' !== (string) ($meta['expires'] ?? '') && !$feed->is_fresh(),
            'withdrawn'  => (string) ($meta['withdrawn'] ?? ''),
            'notice'     => $feed->notice(),
        ], 200);
    }

    /**
     * Ask for a newer rule set now.
     *
     * @param \WP_REST_Request $request The REST request object.
     * @return \WP_REST_Response
     * @since  3.4.5
     */
    public function fetch_feed_now(\WP_REST_Request $request): \WP_REST_Response
    {
        $feed = $this->feed_extension();

        if (!$feed) {
            return new \WP_REST_Response([
                'message' => __('The rule feed is not available.', 'forge12-security'),
            ], 500);
        }

        // The scheduled fetch backs off after a failure so an outage does not
        // turn into constant polling. Somebody pressing the button has asked
        // explicitly, so that wait is cleared for them.
        delete_transient('f12sec_feed_backoff');

        $result = $feed->fetch();

        return new \WP_REST_Response([
            'status'  => (string) ($result['status'] ?? ''),
            'message' => (string) ($result['detail'] ?? ''),
            'state'   => $this->get_feed_state($request)->get_data(),
        ], 200);
    }
}

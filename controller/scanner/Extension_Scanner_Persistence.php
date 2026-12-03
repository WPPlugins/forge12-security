<?php
/**
 * @package Forge12Security
 * @since   3.3.3
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\KnownArtifacts;
use Forge12\Security\Core\PathMap;
use Forge12\Security\Core\ReportLevel;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_FileChecksum;

/**
 * Does the infection come back?
 *
 * Removing a malicious file settles nothing on its own. What keeps a site
 * infected is whatever puts the file back: a scheduled event, a must-use
 * plugin, a drop-in that loads before anything else can object. This looks for
 * that, and it looks for it in the order the evidence is worth something.
 *
 * The strongest signal is not in the cron table. Reading the cron table and
 * guessing which entry is hostile mostly produces false positives — orphaned
 * hooks are usually the litter of uninstalled plugins. The finding that
 * actually proves re-infection is a file that was taken away and is back. That
 * is an observation rather than a guess, and only once it fires is it worth
 * asking which scheduled events ran in the meantime.
 *
 * @since 3.3.3
 */
class Extension_Scanner_Persistence extends BaseControllerComponent
{
    /**
     * Where the last report is kept for the REST layer to read.
     *
     * @var string
     */
    private const REPORT_OPTION = 'f12sec_persistence_report';

    /**
     * Scheduled events WordPress needs in order to notice its own updates.
     *
     * Removing these is a quiet way to keep a site on the version that let the
     * attacker in. It is also what update-management plugins do on purpose,
     * which is why this reports rather than accuses.
     *
     * @var string[]
     */
    private const UPDATE_HOOKS = ['wp_version_check', 'wp_update_plugins', 'wp_update_themes'];

    /**
     * Drop-in files WordPress loads before plugins, and what each is for.
     *
     * A drop-in cannot be deactivated from the plugins screen and most people
     * never open the tab that lists them, which is precisely why they are used
     * to survive a cleanup.
     *
     * @var array<string, string>
     */
    public const DROPINS = [
        'advanced-cache.php'      => 'Page cache',
        'object-cache.php'        => 'Object cache',
        'db.php'                  => 'Database layer',
        'db-error.php'            => 'Database error page',
        'install.php'             => 'Custom install routine',
        'maintenance.php'         => 'Maintenance page',
        'sunrise.php'             => 'Multisite domain mapping',
        'php-error.php'           => 'PHP error page',
        'fatal-error-handler.php' => 'Fatal error handler',
    ];

    /**
     * Argument payloads worth a second look inside a scheduled event.
     *
     * @var string[]
     */
    private const PAYLOAD_MARKERS = [
        'eval(', 'base64_decode', 'gzinflate', 'str_rot13', 'assert(',
        'shell_exec', 'system(', 'passthru', 'file_get_contents(', 'curl_exec',
        'http://', 'https://',
    ];

    public function on_init(): void
    {
        // Nothing to hook: this runs as a step of the file scan, and the REST
        // layer reads the report it leaves behind.
    }

    /**
     * Run every persistence check and return what they found.
     *
     * @return array {
     *     @type int   $checks   How many things were examined.
     *     @type array $findings One entry per finding, worst first.
     *     @type array $cron     The audited schedule, for the report.
     *     @type array $dropins  What is installed ahead of the plugins.
     * }
     * @since 3.3.3
     */
    public function run_audit(): array
    {
        $returned = $this->find_returned_files();
        $watched = $this->find_returned_watchlist_files();
        $cron = $this->audit_cron();
        $system = $this->audit_system_cron();
        $dropins = $this->audit_dropins();
        $ini = $this->audit_directory_config();

        $findings = array_merge(
            $returned['findings'],
            $watched['findings'],
            $cron['findings'],
            $system['findings'],
            $dropins['findings'],
            $ini['findings']
        );

        // A file coming back is the one finding here that proves something. If
        // it happened, the scheduled events become evidence rather than
        // trivia, so they are attached to it.
        if (!empty($returned['findings']) || !empty($watched['findings'])) {
            $findings[] = [
                'severity' => 'info',
                'type'     => 'cron_context',
                'message'  => sprintf(
                    /* translators: %d: number of scheduled events */
                    _n('A removed file returned, so here is what is scheduled to run: %d event. Check whether its callback is missing or its name means nothing to you.', 'A removed file returned, so here is what is scheduled to run: %d events. Look for one whose callback is missing or whose name means nothing to you.', (int) $cron['events'], 'forge12-security'),
                    (int) $cron['events']
                ),
                'context'  => $cron['suspects'],
            ];
        }

        $report = [
            'generated_at' => current_time('mysql', true),
            'checks'       => $returned['checks'] + $watched['checks'] + $cron['events'] + $system['checks'] + $dropins['checks'] + $ini['checks'],
            'findings'     => $findings,
            'cron'         => [
                'events'   => $cron['events'],
                'orphans'  => $cron['orphans'],
                'suspects' => $cron['suspects'],
            ],
            'system_cron'  => [
                'status'  => $system['status'],
                'reason'  => $system['reason'],
                'sources' => $system['sources'],
                'lines'   => $system['lines'],
            ],
            'dropins'      => $dropins['found'],
            'ini_files'    => $ini['groups'],
        ];

        update_option(self::REPORT_OPTION, $report, false);

        return $report;
    }

    /**
     * The report left by the most recent run.
     *
     * @return array The stored report, or an empty one.
     * @since  3.3.3
     */
    public function get_report(): array
    {
        $report = get_option(self::REPORT_OPTION);

        return is_array($report) ? $report : [
            'generated_at' => '',
            'checks'       => 0,
            'findings'     => [],
            'cron'         => ['events' => 0, 'orphans' => [], 'suspects' => []],
            'system_cron'  => ['status' => 'unknown', 'reason' => '', 'sources' => [], 'lines' => 0],
            'dropins'      => [],
            'ini_files'    => [],
        ];
    }

    // -------------------------------------------------------------------------
    // Files that came back
    // -------------------------------------------------------------------------

    /**
     * Look for files that were quarantined or deleted and exist again.
     *
     * The watch list needs no storage of its own: delete_findings() keeps
     * quarantined and deleted rows precisely so that they outlive the scan
     * that produced them. A path in that list is a path that must not be
     * occupied, and one that is occupied again did not get there by itself.
     *
     * @return array{checks: int, findings: array}
     * @since  3.3.3
     */
    private function find_returned_files(): array
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);

        $findings = [];
        $checks = 0;

        foreach (['quarantined', 'deleted'] as $status) {
            foreach ($model->get_by_status($status, 500) as $entry) {
                $relative = (string) $entry->get_property_value('file_path');

                if ('' === $relative) {
                    continue;
                }

                $checks++;
                $absolute = PathMap::to_absolute($relative);

                if (!file_exists($absolute)) {
                    continue;
                }

                $mtime = @filemtime($absolute);

                $findings[] = [
                    'severity' => 'critical',
                    'type'     => 'returned_file',
                    'file'     => $relative,
                    'message'  => sprintf(
                        /* translators: 1: file path, 2: how the file was removed, 3: when it reappeared */
                        __('%1$s was %2$s and exists again (written %3$s). Something on this site put it back — the cleanup is not finished until that is found.', 'forge12-security'),
                        $relative,
                        'quarantined' === $status ? __('quarantined', 'forge12-security') : __('deleted', 'forge12-security'),
                        $mtime ? wp_date('Y-m-d H:i', $mtime) : __('unknown', 'forge12-security')
                    ),
                ];

                // Recorded as a finding of its own so it shows up in the
                // results list with the actions attached, not only in a log.
                $model->upsert_by_path($relative, [
                    'current_hash' => (string) md5_file($absolute),
                    'status'       => 'suspicious',
                    'file_size'    => (int) filesize($absolute),
                    'last_scanned' => current_time('mysql', true),
                ]);

                do_action(
                    'forge12_security/log',
                    'file_returned',
                    /* translators: %s: path of the file that came back */
                    sprintf(__('Removed file reappeared: %s', 'forge12-security'), $relative),
                    'critical',
                    ['file' => $relative, 'removed_as' => $status]
                );
            }
        }

        return ['checks' => $checks, 'findings' => $findings];
    }

    /**
     * Paths that were reported and then removed by somebody other than us.
     *
     * The watch list built from quarantined and deleted rows only covers files
     * this plugin took away. A cleanup almost never looks like that: the
     * operator opens the file manager or an FTP client and deletes the file,
     * and the row that named it goes with the next scan. The most common
     * cleanup on earth was therefore the one case where a file coming back was
     * nobody's finding.
     *
     * So a finding whose file has gone is written down here before its row is
     * dropped. Nothing else in the plugin removed it, which is exactly what
     * makes the path worth watching.
     *
     * @var string
     */
    private const WATCHLIST_OPTION = 'f12sec_removed_watchlist';

    /**
     * How many removed paths are kept, oldest dropped first.
     *
     * @var int
     */
    private const WATCHLIST_MAX = 200;

    /**
     * How long a path stays on the list, in seconds.
     *
     * Ninety days is a guess with a reason: re-infection through a persistence
     * mechanism happens within hours, and a path nobody has touched for a
     * quarter of a year is a cleanup that held.
     *
     * @var int
     */
    private const WATCHLIST_TTL = 7776000;

    /**
     * Findings whose file is gone: record the path, then let the row go.
     *
     * Only findings. A `clean` row losing its file is an ordinary deletion, and
     * `missing` already means the opposite — a file that ought to be there.
     *
     * Must run at the start of a scan, before the previous findings are
     * cleared, and that is why it is not called from the audit below: the
     * persistence step is the last one, by which time the rows this reads have
     * been deleted for the run that is under way. The question it asks is about
     * the *previous* scan — what did that one report that is no longer there.
     *
     * @return int How many paths were added to the list.
     * @since  3.3.35
     */
    public function note_removed_findings(): int
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FileChecksum($app);
        $watchlist = $this->watchlist();
        $added = 0;

        foreach (['suspicious', 'added', 'modified'] as $status) {
            foreach ($model->get_by_status($status, 500) as $entry) {
                $relative = (string) $entry->get_property_value('file_path');

                if ('' === $relative || file_exists(PathMap::to_absolute($relative))) {
                    continue;
                }

                if (!isset($watchlist[$relative])) {
                    $added++;
                }

                $watchlist[$relative] = [
                    'removed_at' => time(),
                    'was'        => $status,
                    'rule'       => (string) $entry->get_property_value('matched_rule'),
                ];

                // The row goes. A finding that names a file which is no longer
                // there is noise on a screen the operator is meant to act on,
                // and the path is now remembered somewhere that survives both
                // the next scan and "clear findings".
                $model->delete_by_path($relative);
            }
        }

        $this->save_watchlist($watchlist);

        return $added;
    }

    /**
     * The watch list, pruned of what has expired.
     *
     * @return array<string, array{removed_at: int, was: string, rule: string}>
     * @since  3.3.35
     */
    private function watchlist(): array
    {
        $stored = get_option(self::WATCHLIST_OPTION, []);

        if (!is_array($stored)) {
            return [];
        }

        $cutoff = time() - self::WATCHLIST_TTL;
        $list = [];

        foreach ($stored as $path => $entry) {
            if (!is_array($entry) || (int) ($entry['removed_at'] ?? 0) < $cutoff) {
                continue;
            }

            $list[(string) $path] = [
                'removed_at' => (int) $entry['removed_at'],
                'was'        => (string) ($entry['was'] ?? ''),
                'rule'       => (string) ($entry['rule'] ?? ''),
            ];
        }

        return $list;
    }

    /**
     * Store the watch list, newest kept when it has to be cut.
     *
     * @param array $list The list to store.
     * @return void
     * @since  3.3.35
     */
    private function save_watchlist(array $list): void
    {
        if (count($list) > self::WATCHLIST_MAX) {
            uasort($list, static fn(array $a, array $b) => $b['removed_at'] <=> $a['removed_at']);
            $list = array_slice($list, 0, self::WATCHLIST_MAX, true);
        }

        // Not autoloaded: read once per scan, and it can hold two hundred paths.
        update_option(self::WATCHLIST_OPTION, $list, false);
    }

    /**
     * Watched paths that exist again.
     *
     * Severity follows what the file was when it was reported, because the one
     * innocent explanation depends on it: a file that belonged to nothing and
     * comes back may simply have arrived with a reinstall of the package it sat
     * in. A file that matched a malware rule has no such reading.
     *
     * @return array{checks: int, findings: array}
     * @since  3.3.35
     */
    private function find_returned_watchlist_files(): array
    {
        $watchlist = $this->watchlist();
        $findings = [];
        $checks = 0;

        foreach ($watchlist as $relative => $entry) {
            $checks++;
            $absolute = PathMap::to_absolute($relative);

            if (!file_exists($absolute)) {
                continue;
            }

            $malware = 'suspicious' === $entry['was'];

            // A file that was only ever "unknown" and sits on the list of root
            // files that are not code (OpenSSL's .rnd is rewritten whenever
            // something generates a key) is not a returned file. Anything that
            // matched a malware rule keeps being reported.
            if (!$malware && Extension_Scanner_FileIntegrity::is_allowed_root_file($relative)) {
                continue;
            }

            $mtime = @filemtime($absolute);

            $findings[] = [
                'severity' => $malware ? 'critical' : 'warning',
                'type'     => 'returned_file',
                'file'     => $relative,
                'message'  => $malware
                    ? sprintf(
                        /* translators: 1: file path, 2: when it was last seen, 3: when it reappeared */
                        __('%1$s matched a malware rule, was gone by %2$s, and exists again (written %3$s). Nothing in this plugin removed it, so somebody cleaned it up by hand — and something on the site has put it back. The cleanup is not finished until that is found.', 'forge12-security'),
                        $relative,
                        wp_date('Y-m-d H:i', $entry['removed_at']),
                        $mtime ? wp_date('Y-m-d H:i', $mtime) : __('unknown', 'forge12-security')
                    )
                    : sprintf(
                        /* translators: 1: file path, 2: when it was last seen, 3: when it reappeared */
                        __('%1$s was reported, was gone by %2$s, and exists again (written %3$s). If you reinstalled the plugin or theme it sits in, that explains it. If you did not, something on this site is putting it back.', 'forge12-security'),
                        $relative,
                        wp_date('Y-m-d H:i', $entry['removed_at']),
                        $mtime ? wp_date('Y-m-d H:i', $mtime) : __('unknown', 'forge12-security')
                    ),
            ];

            do_action(
                'forge12_security/log',
                'file_returned',
                sprintf(
                    /* translators: %s: file path */
                    __('A file that was reported and then removed by hand is back: %s', 'forge12-security'),
                    $relative
                ),
                $malware ? 'critical' : 'warning',
                ['file' => $relative, 'removed_as' => $entry['was'], 'rule' => $entry['rule']]
            );
        }

        return ['checks' => $checks, 'findings' => $findings];
    }

    // -------------------------------------------------------------------------
    // Scheduled events
    // -------------------------------------------------------------------------

    /**
     * Audit the WordPress schedule.
     *
     * Deliberately quiet about orphaned hooks on their own. Every site that
     * has ever uninstalled a plugin has some, and a scanner that calls them
     * all suspicious teaches its owner to ignore it. An orphan is only raised
     * when its name also looks generated, or when it carries something that
     * has no business being an argument.
     *
     * @return array{events: int, orphans: array, suspects: array, findings: array}
     * @since  3.3.3
     */
    private function audit_cron(): array
    {
        $cron = _get_cron_array();
        $events = 0;
        $orphans = [];
        $suspects = [];
        $findings = [];

        if (!is_array($cron)) {
            $cron = [];
        }

        foreach ($cron as $timestamp => $hooks) {
            if (!is_array($hooks)) {
                continue;
            }

            foreach ($hooks as $hook => $instances) {
                if (!is_array($instances)) {
                    continue;
                }

                foreach ($instances as $instance) {
                    $events++;

                    $args = (array) ($instance['args'] ?? []);
                    $schedule = (string) ($instance['schedule'] ?? '');
                    $interval = (int) ($instance['interval'] ?? 0);
                    $orphaned = !has_action($hook);

                    if ($orphaned) {
                        $orphans[] = $hook;
                    }

                    $reasons = [];

                    if ($orphaned && self::looks_generated($hook)) {
                        $reasons[] = __('the name looks generated and nothing answers to it', 'forge12-security');
                    }

                    $payload = self::payload_in($args);

                    if ('' !== $payload) {
                        $reasons[] = sprintf(
                            /* translators: %s: the suspicious fragment found in the event arguments */
                            __('it carries "%s" as an argument', 'forge12-security'),
                            $payload
                        );
                    }

                    if ($interval > 0 && $interval < MINUTE_IN_SECONDS) {
                        $reasons[] = sprintf(
                            /* translators: %d: interval in seconds */
                            _n('it repeats every %d second', 'it repeats every %d seconds', (int) $interval, 'forge12-security'),
                            $interval
                        );
                    }

                    if (empty($reasons)) {
                        continue;
                    }

                    $suspects[] = [
                        'hook'      => $hook,
                        'schedule'  => '' !== $schedule ? $schedule : 'single',
                        'next_run'  => wp_date('Y-m-d H:i', (int) $timestamp),
                        'orphaned'  => $orphaned,
                        'reasons'   => $reasons,
                    ];

                    $findings[] = [
                        'severity' => 'warning',
                        'type'     => 'cron_event',
                        'message'  => sprintf(
                            /* translators: 1: cron hook name, 2: the reasons it stands out */
                            __('Scheduled event "%1$s" stands out: %2$s.', 'forge12-security'),
                            $hook,
                            implode(__(', and ', 'forge12-security'), $reasons)
                        ),
                    ];
                }
            }
        }

        foreach (self::UPDATE_HOOKS as $hook) {
            if (false !== wp_next_scheduled($hook)) {
                continue;
            }

            $findings[] = [
                'severity' => 'warning',
                'type'     => 'update_check_missing',
                'message'  => sprintf(
                    /* translators: %s: the name of the missing scheduled event */
                    __('"%s" is not scheduled, so WordPress is not checking for the updates it covers. Update-management plugins do this deliberately; so does an intruder who wants the way back in to stay open.', 'forge12-security'),
                    $hook
                ),
            ];
        }

        return [
            'events'   => $events,
            'orphans'  => array_values(array_unique($orphans)),
            'suspects' => $suspects,
            'findings' => $findings,
        ];
    }

    /**
     * Does this hook name look machine-made rather than chosen?
     *
     * Plugin authors name hooks after what they do. Generated names are hex or
     * base64-ish runs with no word in them.
     *
     * @param string $hook The cron hook name.
     * @return bool True when the name has the shape of a generated string.
     * @since  3.3.3
     */
    private static function looks_generated(string $hook): bool
    {
        if (preg_match('/^[a-f0-9]{10,}$/i', $hook)) {
            return true;
        }

        // No separators at all and long enough to be a blob, with the digit
        // density of something random rather than a word.
        if (strlen($hook) >= 16 && !preg_match('/[_\-\/]/', $hook)) {
            $digits = preg_match_all('/\d/', $hook);

            return $digits >= 4;
        }

        return false;
    }

    /**
     * Find anything inside event arguments that reads like a payload.
     *
     * @param array $args The event's arguments.
     * @return string The marker that matched, or an empty string.
     * @since  3.3.3
     */
    private static function payload_in(array $args): string
    {
        $flat = '';

        array_walk_recursive($args, static function ($value) use (&$flat): void {
            if (is_scalar($value)) {
                $flat .= ' ' . (string) $value;
            }
        });

        if ('' === trim($flat)) {
            return '';
        }

        foreach (self::PAYLOAD_MARKERS as $marker) {
            if (false !== stripos($flat, $marker)) {
                return $marker;
            }
        }

        // A long unbroken base64-ish run is a payload whatever it decodes to.
        if (preg_match('/[A-Za-z0-9+\/=]{60,}/', $flat)) {
            return __('an encoded block', 'forge12-security');
        }

        return '';
    }

    // -------------------------------------------------------------------------
    // The schedule outside WordPress
    // -------------------------------------------------------------------------

    /**
     * Read the operating system's schedule, and say plainly when it cannot be.
     *
     * WordPress' own schedule is only half the picture: a system crontab entry
     * survives reinstalling the whole site, and it is the more durable place
     * to put a re-infection loop for exactly that reason.
     *
     * Most shared hosting will not allow any of this — open_basedir hides the
     * files, disable_functions removes the commands. That result is reported as
     * "could not check", never folded into a clean pass. A scanner that says
     * "nothing found" when it did not look is worse than one that does not
     * look at all, because it is believed.
     *
     * @param string|null $disabled_functions The disable_functions list to
     *                                        judge by; null reads the ini.
     * @return array{status: string, reason: string, sources: array, lines: int, checks: int, findings: array}
     * @since  3.3.3
     */
    private function audit_system_cron(?string $disabled_functions = null): array
    {
        $result = [
            'status'   => 'unavailable',
            'reason'   => '',
            'sources'  => [],
            'lines'    => 0,
            'checks'   => 0,
            'findings' => [],
        ];

        $entries = [];
        $reasons = [];

        // Files first: reading them needs no shell, and a host that forbids
        // exec() often still allows this.
        foreach (self::crontab_files() as $file) {
            if (!@is_readable($file)) {
                continue;
            }

            $contents = @file_get_contents($file);

            if (false === $contents || '' === trim($contents)) {
                continue;
            }

            $result['sources'][] = $file;

            foreach (self::crontab_lines($contents) as $line) {
                $entries[] = ['source' => $file, 'line' => $line];
            }
        }

        // Then the current user's own crontab, which lives nowhere readable.
        // A fixed command with no interpolation; nothing here comes from a
        // request. Only called when the host allows it; an error, null or an
        // empty answer is simply "nothing read from here".
        if (self::command_available('shell_exec', $disabled_functions)) {
            try {
                $output = @shell_exec('crontab -l 2>/dev/null'); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.system_calls_shell_exec -- fixed command without input; reads the site user's own crontab for persistence entries, only when shell_exec is not disabled.
            } catch (\Throwable $e) {
                $output = null;
            }

            if (is_string($output) && '' !== trim($output)) {
                $result['sources'][] = 'crontab -l';

                foreach (self::crontab_lines($output) as $line) {
                    $entries[] = ['source' => 'crontab -l', 'line' => $line];
                }
            }
        } else {
            $reasons[] = __('the commands that would read it are disabled', 'forge12-security');
        }

        if (empty($result['sources'])) {
            if ('' !== (string) ini_get('open_basedir')) {
                $reasons[] = __('open_basedir keeps the crontab files out of reach', 'forge12-security');
            }

            $result['status'] = 'unavailable';
            $result['reason'] = empty($reasons)
                ? __('nothing readable was found where crontabs normally live', 'forge12-security')
                : implode(__(', and ', 'forge12-security'), $reasons);

            $result['findings'][] = [
                'severity' => 'info',
                'type'     => 'system_cron_unavailable',
                'message'  => sprintf(
                    /* translators: %s: why the system schedule could not be read */
                    __('The server\'s own schedule could not be read (%s), so this check did not run. Treat it as unknown, not as clean — a crontab entry outside WordPress survives reinstalling the site. Ask the host, or run "crontab -l" over SSH.', 'forge12-security'),
                    $result['reason']
                ),
            ];

            return $result;
        }

        $result['status'] = 'checked';
        $result['lines'] = count($entries);
        $result['checks'] = count($entries);

        foreach ($entries as $entry) {
            $reason = self::system_cron_reason((string) $entry['line']);

            if ('' === $reason) {
                continue;
            }

            $result['findings'][] = [
                'severity' => 'warning',
                'type'     => 'system_cron_entry',
                'message'  => sprintf(
                    /* translators: 1: why the entry stands out, 2: where it was found, 3: the crontab line */
                    __('A scheduled command on the server stands out — %1$s (from %2$s): %3$s', 'forge12-security'),
                    $reason,
                    $entry['source'],
                    $entry['line']
                ),
            ];
        }

        return $result;
    }

    /**
     * Where crontabs live on the systems WordPress tends to run on.
     *
     * @return string[] Absolute paths, existing or not.
     * @since  3.3.3
     */
    private static function crontab_files(): array
    {
        $files = ['/etc/crontab'];

        foreach ((array) @glob('/etc/cron.d/*') as $file) {
            if (is_string($file) && @is_file($file)) {
                $files[] = $file;
            }
        }

        $user = '';

        if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
            $info = posix_getpwuid(posix_geteuid());
            $user = is_array($info) ? (string) ($info['name'] ?? '') : '';
        }

        if ('' !== $user) {
            // Debian and Red Hat put the per-user files in different places.
            $files[] = '/var/spool/cron/crontabs/' . $user;
            $files[] = '/var/spool/cron/' . $user;
        }

        return $files;
    }

    /**
     * The meaningful lines of a crontab: no comments, no blanks, no settings.
     *
     * @param string $contents Raw crontab contents.
     * @return string[] The command lines.
     * @since  3.3.3
     */
    public static function crontab_lines(string $contents): array
    {
        $lines = [];

        foreach (preg_split('/\R/', $contents) ?: [] as $line) {
            $line = trim((string) $line);

            if ('' === $line || 0 === strpos($line, '#')) {
                continue;
            }

            // MAILTO=, PATH=, SHELL= and friends schedule nothing.
            if (preg_match('/^[A-Z_]+\s*=/', $line)) {
                continue;
            }

            $lines[] = $line;
        }

        return $lines;
    }

    /**
     * Why one crontab line is worth a second look, if it is.
     *
     * Kept narrow. A site's crontab legitimately calls wp-cron.php and WP-CLI,
     * and flagging those would bury the one line that matters.
     *
     * @param string $line A crontab command line.
     * @return string The reason, or an empty string when nothing stands out.
     * @since  3.3.3
     */
    public static function system_cron_reason(string $line): string
    {
        // Fetching something and handing it straight to an interpreter. There
        // is no benign version of this in a crontab.
        if (preg_match('/\b(curl|wget|fetch)\b[^|]*\|\s*(ba)?sh|\b(curl|wget)\b[^|]*\|\s*php/i', $line)) {
            return __('it downloads something and runs it immediately', 'forge12-security');
        }

        if (preg_match('/\b(base64\s+-d|base64_decode|eval|gzinflate|str_rot13)\b/i', $line)) {
            return __('it decodes or evaluates its own payload', 'forge12-security');
        }

        if (preg_match('/\bphp\s+-r\b/i', $line)) {
            return __('it runs PHP given on the command line rather than a file', 'forge12-security');
        }

        // Something inside the installation that is neither WordPress' own
        // scheduler nor WP-CLI. Worth naming; not by itself proof.
        $root = rtrim(PathMap::root(), '/');

        if ('' !== $root && false !== stripos(str_replace('\\', '/', $line), $root)) {
            if (preg_match('/wp-cron\.php|\bwp\s+cron\b|\bwp-cli\b|\bwp\.phar\b/i', $line)) {
                return '';
            }

            return __('it runs a file inside this WordPress installation that is not the WordPress scheduler', 'forge12-security');
        }

        return '';
    }

    /**
     * Is this command actually callable, or only present?
     *
     * disable_functions leaves the function defined on some builds, so
     * function_exists() alone is not an answer.
     *
     * @param string      $name               The function name.
     * @param string|null $disabled_functions The disable_functions list to
     *                                        judge by; null reads the ini.
     * @return bool True when it can be called.
     * @since  3.3.3
     */
    private static function command_available(string $name, ?string $disabled_functions = null): bool
    {
        if (!function_exists($name)) {
            return false;
        }

        // Function names are case-insensitive in PHP, and hosts write the list
        // either way.
        $list = $disabled_functions ?? (string) ini_get('disable_functions');
        $disabled = array_map('strtolower', array_map('trim', explode(',', $list)));

        return !in_array(strtolower($name), $disabled, true);
    }

    // -------------------------------------------------------------------------
    // Drop-ins and must-use plugins
    // -------------------------------------------------------------------------

    /**
     * Inventory what loads before the plugins do.
     *
     * These are scanned for signatures like everything else under wp-content,
     * but nothing has ever listed them. A drop-in that matches no signature is
     * invisible today, and it runs on every single request.
     *
     * Presence alone is not a finding — object caches are normal. What makes
     * one a finding is arriving after the point the installation was last
     * considered known-good, which is the baseline File Guard already keeps.
     *
     * @return array{checks: int, found: array, findings: array}
     * @since  3.3.3
     */
    private function audit_dropins(): array
    {
        $baseline = $this->baseline();
        $found = [];
        $findings = [];
        $checks = 0;

        foreach (self::DROPINS as $file => $purpose) {
            $path = PathMap::content_dir() . '/' . $file;
            $checks++;

            if (!file_exists($path)) {
                continue;
            }

            $mtime = (int) @filemtime($path);
            $new = $this->arrived_uninvited('wp-content/' . $file, $mtime, $baseline);

            $found[] = [
                'file'    => 'wp-content/' . $file,
                'purpose' => $purpose,
                'mtime'   => $mtime ? wp_date('Y-m-d H:i', $mtime) : '',
                'new'     => $new,
            ];

            if ($new) {
                $findings[] = [
                    'severity' => 'warning',
                    'type'     => 'dropin_appeared',
                    'file'     => 'wp-content/' . $file,
                    'message'  => sprintf(
                        /* translators: 1: drop-in file name, 2: what the drop-in is for, 3: when it appeared */
                        __('The drop-in %1$s (%2$s) appeared after this installation was last known to be in order, on %3$s. Drop-ins load ahead of every plugin and cannot be switched off from the plugins screen.', 'forge12-security'),
                        'wp-content/' . $file,
                        $purpose,
                        wp_date('Y-m-d H:i', $mtime)
                    ),
                ];
            }
        }

        $mu_dir = PathMap::mu_plugins_dir();

        if (is_dir($mu_dir)) {
            foreach ((array) glob($mu_dir . '/*.php') as $path) {
                if (!is_string($path) || !is_file($path)) {
                    continue;
                }

                $checks++;
                $name = basename($path);
                $mtime = (int) @filemtime($path);
                $new = $this->arrived_uninvited('wp-content/mu-plugins/' . $name, $mtime, $baseline);

                $found[] = [
                    'file'    => 'wp-content/mu-plugins/' . $name,
                    'purpose' => __('Must-use plugin', 'forge12-security'),
                    'mtime'   => $mtime ? wp_date('Y-m-d H:i', $mtime) : '',
                    'new'     => $new,
                ];

                if ($new) {
                    $findings[] = [
                        'severity' => 'warning',
                        'type'     => 'muplugin_appeared',
                        'file'     => 'wp-content/mu-plugins/' . $name,
                        'message'  => sprintf(
                            /* translators: 1: must-use plugin file name, 2: when it appeared */
                            __('The must-use plugin %1$s appeared after this installation was last known to be in order, on %2$s. Must-use plugins are always active and cannot be deactivated.', 'forge12-security'),
                            'wp-content/mu-plugins/' . $name,
                            wp_date('Y-m-d H:i', $mtime)
                        ),
                    ];
                }
            }
        }

        return ['checks' => $checks, 'found' => $found, 'findings' => $findings];
    }

    // -------------------------------------------------------------------------
    // Per-directory PHP configuration
    // -------------------------------------------------------------------------

    /**
     * Read the php.ini and .user.ini files scattered through the installation.
     *
     * Nothing has ever looked inside these. The malware scanner walks every PHP
     * file under wp-content and skips everything else, so a file that is not
     * code but decides which code runs went unread — and one line is all it
     * takes:
     *
     *     auto_prepend_file = /path/to/backdoor.php
     *
     * That loads on every single request, ahead of WordPress, and survives
     * replacing every PHP file on the site.
     *
     * They are also perfectly ordinary. Shared hosts apply PHP settings
     * per directory, so some of them copy the same php.ini into every folder;
     * one customer had dozens, all identical. Reporting each of those as an
     * unknown file is how the one that differs gets missed, so identical ones
     * are grouped by checksum and only their content is judged.
     *
     * @return array{checks: int, groups: array, findings: array}
     * @since  3.3.6
     */
    private function audit_directory_config(): array
    {
        $groups = [];
        $findings = [];
        $checks = 0;

        foreach ($this->find_ini_files() as $path) {
            $checks++;

            $contents = @file_get_contents($path);

            if (false === $contents) {
                continue;
            }

            $relative = PathMap::to_relative($path);
            $hash = md5($contents);

            if (!isset($groups[$hash])) {
                $groups[$hash] = [
                    'checksum'  => $hash,
                    'example'   => $relative,
                    'count'     => 0,
                    'directives' => self::loading_directives($contents),
                ];
            }

            $groups[$hash]['count']++;

            if (empty($groups[$hash]['directives']) || $groups[$hash]['count'] > 1) {
                continue;
            }

            // Reported once per distinct content, not once per copy.
            $findings[] = [
                'severity' => 'critical',
                'type'     => 'ini_loads_code',
                'file'     => $relative,
                'message'  => sprintf(
                    /* translators: 1: file path, 2: the directives found in it */
                    __('%1$s tells PHP to load code on every request: %2$s. This runs ahead of WordPress and survives replacing every PHP file on the site. Unless you put it there, treat it as a backdoor.', 'forge12-security'),
                    $relative,
                    implode(', ', $groups[$hash]['directives'])
                ),
            ];
        }

        // An installation whose per-directory configuration is not uniform is
        // worth a second look even when nothing in it loads code: the copies
        // are usually written by the host, all at once, from one template.
        $plain = array_values(array_filter($groups, static fn (array $g): bool => empty($g['directives'])));

        if (count($plain) > 1) {
            $findings[] = [
                'severity' => 'info',
                'type'     => 'ini_inconsistent',
                'message'  => sprintf(
                    /* translators: %d: number of differing versions */
                    __('The per-directory PHP configuration is not uniform: %d different versions are installed. Hosts write these from one template, so the odd one out is worth reading.', 'forge12-security'),
                    count($plain)
                ),
            ];
        }

        return ['checks' => $checks, 'groups' => array_values($groups), 'findings' => $findings];
    }

    /**
     * Every php.ini and .user.ini inside the installation.
     *
     * @return string[] Absolute paths.
     * @since  3.3.6
     */
    private function find_ini_files(): array
    {
        $found = [];

        // Every root, not only ABSPATH. A php.ini or .user.ini dropped into a
        // content directory that lives outside the WordPress root is exactly as
        // effective as one dropped beside wp-config.php, and walking ABSPATH
        // alone means such a file is never seen — while the scan reports the
        // check as done.
        $iterators = [];

        foreach (PathMap::scan_roots() as $root) {
            try {
                $iterators[] = new \RecursiveIteratorIterator(
                    new \RecursiveDirectoryIterator($root, \RecursiveDirectoryIterator::SKIP_DOTS),
                    \RecursiveIteratorIterator::SELF_FIRST
                );
            } catch (\Throwable $e) {
                continue;
            }
        }

        if ([] === $iterators) {
            return [];
        }

        foreach ($iterators as $iterator) {
            foreach ($iterator as $file_info) {
                if ($file_info->isDir()) {
                    continue;
                }

                if (in_array(strtolower($file_info->getFilename()), ['php.ini', '.user.ini'], true)) {
                    $found[] = $file_info->getPathname();
                }
            }
        }

        return array_values(array_unique($found));
    }

    /**
     * Is this the firewall loader Forge12 Security Pro put there itself?
     *
     * Extended Protection runs the firewall ahead of WordPress through exactly
     * the directive this audit exists to be suspicious of, so installing it
     * made the plugin report its own add-on as a backdoor: critical, "treat it
     * as a backdoor". Only the one file, at the one place the add-on writes it,
     * and only while it is really there. The same directive aimed anywhere else,
     * or at that name once the file is gone, is still reported.
     *
     * @param string $path The value of auto_prepend_file or auto_append_file.
     * @return bool True for the add-on's own loader.
     * @since  3.9.2
     */
    private static function is_own_loader(string $path): bool
    {
        $own = Forge12_Security::getInstance()->data_dir_path('waf') . 'waf-loader.php';

        if (!is_file($own)) {
            return false;
        }

        $path = wp_normalize_path($path);
        $own  = wp_normalize_path($own);

        return $path === $own || (false !== realpath($path) && realpath($path) === realpath($own));
    }

    /**
     * Is this the firewall loader that Wordfence put in the installation root?
     *
     * Wordfence's extended protection runs ahead of WordPress through the same
     * directive this audit is suspicious of. Three things have to hold: the
     * name is the one Wordfence writes, the file sits directly in the WordPress
     * root, and the plugin that writes it is installed. The same directive
     * aimed at any other file, or at that name once Wordfence is gone, is still
     * reported as before.
     *
     * @param string $path The value of auto_prepend_file.
     * @return bool
     * @since  3.11.4
     */
    private static function is_wordfence_loader(string $path): bool
    {
        if (!ReportLevel::skips_known_artifacts()) {
            return false;
        }

        $path = wp_normalize_path($path);

        if ('wordfence-waf.php' !== strtolower(basename($path))) {
            return false;
        }

        if (!is_file($path) || !KnownArtifacts::folder_installed('wordfence')) {
            return false;
        }

        $real = realpath($path);
        $root = realpath(PathMap::abspath());

        return false !== $real && false !== $root
            && wp_normalize_path(dirname($real)) === wp_normalize_path($root);
    }

    /**
     * Directives in a PHP configuration file that cause code to be loaded.
     *
     * Narrow on purpose. Upload limits, memory and opcache settings are what
     * these files are normally for, and reporting those would bury the one
     * line that matters. A bare extension name is how extensions are loaded
     * everywhere; a path is not.
     *
     * @param string $contents The file's contents.
     * @return string[] The directives found, for quoting back.
     * @since  3.3.6
     */
    private static function loading_directives(string $contents): array
    {
        $found = [];

        if (preg_match_all('/^\s*(auto_prepend_file|auto_append_file)\s*=\s*(\S+)/mi', $contents, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                $value = trim($match[2], "\"'; \t");

                $is_prepend = 'auto_prepend_file' === strtolower($match[1]);

                if ('' !== $value && 'none' !== strtolower($value) && !($is_prepend && (self::is_own_loader($value) || self::is_wordfence_loader($value)))) {
                    $found[] = $match[1] . '=' . $value;
                }
            }
        }

        if (preg_match_all('/^\s*(zend_)?extension\s*=\s*(\S+)/mi', $contents, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                $value = trim($match[2], "\"'; \t");

                // opcache.so and friends are named, not pathed. A path here is
                // somebody loading their own binary.
                if (false !== strpos($value, '/') || false !== strpos($value, '\\')) {
                    $found[] = $match[1] . 'extension=' . $value;
                }
            }
        }

        return $found;
    }

    /**
     * The point before which files count as part of the installation.
     *
     * Borrowed from File Guard rather than kept a second time, so that an
     * update refreshing the baseline silences both at once.
     *
     * @return int A Unix timestamp, or 0 when File Guard is unavailable.
     * @since  3.3.3
     */
    private function baseline(): int
    {
        $guard = $this->Controller->get_extension('file_guard');

        return ($guard && method_exists($guard, 'baseline')) ? (int) $guard->baseline() : 0;
    }

    /**
     * Did this file arrive without anything installing it?
     *
     * Drop-ins and must-use plugins are the two places a file can be put where
     * it runs on every request and cannot be switched off from any screen, so
     * the question of whether one was invited is the whole point of this check.
     *
     * It used to be answered by the file's modification time, which the party
     * being asked about is free to set, against a moment that moved forward
     * with every update. The inventory answers it from what installed the file
     * instead. The timestamp stays as the fallback for an installation that has
     * not been inventoried yet — an imperfect answer beats none.
     *
     * @param string $relative_path ABSPATH-relative path.
     * @param int    $mtime         The file's modification time.
     * @param int    $baseline      The timestamp baseline, for the fallback.
     * @return bool True when nothing accounts for this file.
     * @since  3.3.22
     */
    private function arrived_uninvited(string $relative_path, int $mtime, int $baseline): bool
    {
        $inventory = $this->Controller->get_extension('inventory');

        if ($inventory instanceof Extension_Scanner_Inventory && $inventory->is_ready()) {
            return !$inventory->knows($relative_path);
        }

        return $baseline > 0 && $mtime > $baseline;
    }
}

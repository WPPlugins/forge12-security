<?php
/**
 * @package Forge12Security
 * @since   3.3.3
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Why WordPress cannot write where FTP can.
 *
 * The usual answer is not an attack. WordPress decides how to write files by
 * creating a probe and comparing its owner with the owner of what is already
 * there; when they differ it refuses the direct route and asks for FTP
 * credentials instead. Uploading over FTP is what makes them differ, because
 * those files belong to the FTP account while PHP runs as someone else. Every
 * FTP upload makes it worse, and backup plugins hit it first because they are
 * the ones writing large files into wp-content.
 *
 * One outcome here is a genuine tampering signal, and it is the reason this
 * class does a real write rather than trusting is_writable(): a file that the
 * permission bits say is writable but that cannot actually be written has
 * either the immutable attribute set (chattr +i, a way to stop anyone
 * replacing a planted file) or sits on a read-only mount.
 *
 * @since 3.3.3
 */
class WriteAccess
{
    /** Site administrators must not modify shared network code or bypass file locks. */
    public static function can_modify(): bool
    {
        return current_user_can('manage_options')
            && current_user_can('update_plugins')
            && current_user_can('update_themes')
            && current_user_can('update_core')
            && (!is_multisite() || is_super_admin())
            && wp_is_file_mod_allowed('forge12_security');
    }

    /**
     * Below this much free space, writing is what fails first.
     *
     * @var int
     */
    private const LOW_DISK_BYTES = 104857600; // 100 MB

    /**
     * Examine every place WordPress needs to write and explain what it finds.
     *
     * @return array {
     *     @type array  $php_user   Name and uid PHP runs as, as far as it can tell.
     *     @type string $method     What WordPress itself decides: direct, ftpext, ssh2…
     *     @type array  $constants  The wp-config switches that forbid writing outright.
     *     @type array  $targets    One entry per directory, with a real write attempt.
     *     @type array  $issues     What is wrong, worst first, in plain sentences.
     * }
     * @since 3.3.3
     */
    public static function report(): array
    {
        $php_user = self::php_user();

        $report = [
            'php_user'   => $php_user,
            'method'     => self::filesystem_method(),
            'constants'  => [
                'DISALLOW_FILE_MODS' => defined('DISALLOW_FILE_MODS') && DISALLOW_FILE_MODS,
                'DISALLOW_FILE_EDIT' => defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT,
                'FS_METHOD'          => defined('FS_METHOD') ? (string) FS_METHOD : '',
            ],
            'open_basedir' => (string) ini_get('open_basedir'),
            'disk_free'    => self::disk_free(),
            'targets'      => [],
            'issues'       => [],
        ];

        foreach (self::targets() as $label => $path) {
            $report['targets'][] = self::inspect($label, $path, $php_user);
        }

        $report['issues'] = self::interpret($report);

        return $report;
    }

    /**
     * The directories WordPress and its plugins need to write into.
     *
     * @return array<string, string> Label to absolute path.
     * @since  3.3.3
     */
    private static function targets(): array
    {
        $uploads = wp_upload_dir(null, false);

        $targets = [
            'WordPress root' => PathMap::abspath(),
            'wp-content'     => PathMap::content_dir(),
            'plugins'        => PathMap::plugins_dir(),
            'themes'         => get_theme_root(),
        ];

        if (empty($uploads['error']) && !empty($uploads['basedir'])) {
            $targets['uploads'] = $uploads['basedir'];
        }

        return $targets;
    }

    /**
     * The system account PHP is running under.
     *
     * posix_* is disabled on plenty of shared hosting, so the uid may be all
     * there is. An unknown name is reported as unknown rather than guessed —
     * the whole point of this report is telling two accounts apart.
     *
     * @return array{name: string, uid: int|null}
     * @since  3.3.3
     */
    private static function php_user(): array
    {
        $uid = function_exists('posix_geteuid') ? posix_geteuid() : null;
        $name = '';

        if (null !== $uid && function_exists('posix_getpwuid')) {
            $info = posix_getpwuid($uid);
            $name = is_array($info) ? (string) ($info['name'] ?? '') : '';
        }

        if ('' === $name) {
            // Falls back to the owner of the running script, which is what
            // get_current_user() actually reports.
            $name = (string) get_current_user();
        }

        return ['name' => $name, 'uid' => $uid];
    }

    /**
     * What WordPress itself concludes about writing files.
     *
     * Anything other than "direct" is the credentials dialog: WordPress has
     * decided it cannot write as itself and wants FTP or SSH to do it instead.
     *
     * @return string The method name, or an empty string if it cannot be asked.
     * @since  3.3.3
     */
    private static function filesystem_method(): string
    {
        if (!function_exists('get_filesystem_method')) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }

        return function_exists('get_filesystem_method') ? (string) get_filesystem_method() : '';
    }

    /**
     * Free space on the volume holding wp-content.
     *
     * @return int|null Bytes, or null when the host will not say.
     * @since  3.3.3
     */
    private static function disk_free(): ?int
    {
        if (!function_exists('disk_free_space')) {
            return null;
        }

        $free = @disk_free_space(PathMap::content_dir());

        return false === $free ? null : (int) $free;
    }

    /**
     * Ownership, permissions and an actual write attempt for one directory.
     *
     * @param string $label    Human-readable name for the directory.
     * @param string $path     Absolute path.
     * @param array  $php_user The account PHP runs as.
     * @return array The findings for this directory.
     * @since  3.3.3
     */
    private static function inspect(string $label, string $path, array $php_user): array
    {
        $target = [
            'label'         => $label,
            'path'          => $path,
            'exists'        => is_dir($path),
            'owner'         => ['name' => '', 'uid' => null],
            'mode'          => '',
            'is_writable'   => false,
            'write_test'    => 'skipped',
            'owner_matches' => null,
        ];

        if (!$target['exists']) {
            return $target;
        }

        $uid = @fileowner($path);

        if (false !== $uid) {
            $name = '';

            if (function_exists('posix_getpwuid')) {
                $info = posix_getpwuid($uid);
                $name = is_array($info) ? (string) ($info['name'] ?? '') : '';
            }

            $target['owner'] = ['name' => $name, 'uid' => (int) $uid];

            if (null !== $php_user['uid']) {
                $target['owner_matches'] = ((int) $uid === (int) $php_user['uid']);
            }
        }

        $perms = @fileperms($path);

        if (false !== $perms) {
            $target['mode'] = substr(sprintf('%o', $perms), -4);
        }

        $target['is_writable'] = wp_is_writable($path);
        // A real write only where this plugin keeps its own data. Creating even
        // a probe file in the WordPress root, wp-content or the plugin and theme
        // folders is a write into places this plugin must not write to; there
        // the permission bits are all that is asked.
        $target['write_test'] = 'uploads' === $label ? self::probe($path) : 'skipped';

        return $target;
    }

    /**
     * Try to actually create, write and remove a file.
     *
     * is_writable() only reads the permission bits. It answers "yes" for a
     * file carrying the immutable attribute and for anything on a read-only
     * mount, so on its own it cannot tell a permission problem from a file
     * somebody nailed down.
     *
     * @param string $dir Absolute directory path.
     * @return string pass, fail, or skipped.
     * @since  3.3.3
     */
    private static function probe(string $dir): string
    {
        $probe = rtrim($dir, '/\\') . '/.f12sec-write-probe-' . wp_generate_password(8, false, false);

        // Deliberately the raw functions. The question this class answers is
        // whether *PHP itself* can write here, because that is what the scanner,
        // the quarantine and the WAF loader all depend on. WP_Filesystem may be
        // configured for FTP or SSH, in which case it would answer about a
        // different account on a different transport — a "yes" that the code
        // relying on it cannot use, and one that is not even asked during cron.
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- probing PHP's own write access; see above.
        $handle = @fopen($probe, 'wb');

        if (false === $handle) {
            return 'fail';
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- see the fopen above.
        $written = @fwrite($handle, 'f12sec');
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- see the fopen above.
        @fclose($handle);

        $ok = (false !== $written) && file_exists($probe);

        wp_delete_file($probe);

        return $ok ? 'pass' : 'fail';
    }

    /**
     * Turn the measurements into sentences an operator can act on.
     *
     * Ordered so that the one thing here that suggests an intruder is not
     * buried under the several that suggest a hosting setup.
     *
     * @param array $report The gathered report.
     * @return array<int, array{severity: string, message: string, i18n: array}> i18n: the message as LogText keeps it.
     * @since  3.3.3
     */
    private static function interpret(array $report): array
    {
        $issues = [];

        foreach ($report['targets'] as $target) {
            if (!$target['exists']) {
                continue;
            }

            // The permission bits promise a write that does not happen. That is
            // not how ownership problems present — those fail the bits too.
            if ($target['is_writable'] && 'fail' === $target['write_test']) {
                $issues[] = [
                    'severity' => 'critical',
                    'message'  => sprintf(
                        /* translators: %s: directory label, e.g. "wp-content" */
                        __('%s reports itself as writable, but writing to it actually fails. That combination points to the immutable attribute (chattr +i) or a read-only mount — the first is a way to stop anyone replacing a planted file, and is worth investigating on the server.', 'forge12-security'),
                        $target['label']
                    ),
                    LogText::KEY => LogText::of('%s reports itself as writable, but writing to it actually fails. That combination points to the immutable attribute (chattr +i) or a read-only mount — the first is a way to stop anyone replacing a planted file, and is worth investigating on the server.', [$target['label']]),
                ];
            }
        }

        if ($report['constants']['DISALLOW_FILE_MODS']) {
            $issues[] = [
                'severity' => 'warning',
                'message'  => __('DISALLOW_FILE_MODS is set, so WordPress refuses every plugin, theme and core change regardless of permissions. If nobody set it deliberately, check wp-config.php and the must-use plugins for where it comes from.', 'forge12-security'),
                LogText::KEY => LogText::of('DISALLOW_FILE_MODS is set, so WordPress refuses every plugin, theme and core change regardless of permissions. If nobody set it deliberately, check wp-config.php and the must-use plugins for where it comes from.'),
            ];
        }

        if ('' !== $report['method'] && 'direct' !== $report['method']) {
            $issues[] = [
                'severity' => 'warning',
                'message'  => sprintf(
                    /* translators: %s: the filesystem method WordPress chose, e.g. "ftpext" */
                    __('WordPress will not write files as itself; it chose "%s" and asks for credentials instead. This is what installs, updates and backups run into.', 'forge12-security'),
                    $report['method']
                ),
                LogText::KEY => LogText::of('WordPress will not write files as itself; it chose "%s" and asks for credentials instead. This is what installs, updates and backups run into.', [$report['method']]),
            ];
        }

        foreach ($report['targets'] as $target) {
            if (!$target['exists'] || false !== $target['owner_matches']) {
                continue;
            }

            if (null === $target['owner_matches']) {
                continue;
            }

            $issues[] = [
                'severity' => 'warning',
                'message'  => sprintf(
                    /* translators: 1: directory label, 2: owning account, 3: account PHP runs as */
                    __('%1$s belongs to "%2$s" but PHP runs as "%3$s". That is the usual reason uploads work over FTP while WordPress cannot write: every file put there over FTP belongs to the FTP account. Have the host correct the ownership rather than loosening the permissions.', 'forge12-security'),
                    $target['label'],
                    '' !== $target['owner']['name'] ? $target['owner']['name'] : (string) $target['owner']['uid'],
                    '' !== $report['php_user']['name'] ? $report['php_user']['name'] : (string) $report['php_user']['uid']
                ),
                LogText::KEY => LogText::of(
                    '%1$s belongs to "%2$s" but PHP runs as "%3$s". That is the usual reason uploads work over FTP while WordPress cannot write: every file put there over FTP belongs to the FTP account. Have the host correct the ownership rather than loosening the permissions.',
                    [
                        $target['label'],
                        '' !== $target['owner']['name'] ? $target['owner']['name'] : (string) $target['owner']['uid'],
                        '' !== $report['php_user']['name'] ? $report['php_user']['name'] : (string) $report['php_user']['uid'],
                    ]
                ),
            ];
        }

        foreach ($report['targets'] as $target) {
            if ($target['exists'] && !$target['is_writable'] && 'pass' !== $target['write_test']) {
                $issues[] = [
                    'severity' => 'warning',
                    'message'  => sprintf(
                        /* translators: 1: directory label, 2: permission bits, e.g. "0755" */
                        __('%1$s is not writable by PHP (permissions %2$s).', 'forge12-security'),
                        $target['label'],
                        '' !== $target['mode'] ? $target['mode'] : '?'
                    ),
                    LogText::KEY => LogText::of('%1$s is not writable by PHP (permissions %2$s).', [$target['label'], '' !== $target['mode'] ? $target['mode'] : '?']),
                ];
            }
        }

        if (null !== $report['disk_free'] && $report['disk_free'] < self::LOW_DISK_BYTES) {
            $issues[] = [
                'severity' => 'warning',
                'message'  => sprintf(
                    /* translators: %s: formatted free disk space, e.g. "42 MB" */
                    __('Only %s of disk space is free. Backups are usually the first thing to fail on a full volume, and they fail with a message about not being able to write.', 'forge12-security'),
                    size_format((int) $report['disk_free'])
                ),
                LogText::KEY => LogText::of('Only %s of disk space is free. Backups are usually the first thing to fail on a full volume, and they fail with a message about not being able to write.', [size_format((int) $report['disk_free'])]),
            ];
        }

        if ('' !== $report['open_basedir']) {
            $issues[] = [
                'severity' => 'info',
                'message'  => sprintf(
                    /* translators: %s: the open_basedir setting */
                    __('open_basedir is in force (%s). Paths outside it cannot be written whatever the permissions say.', 'forge12-security'),
                    $report['open_basedir']
                ),
                LogText::KEY => LogText::of('open_basedir is in force (%s). Paths outside it cannot be written whatever the permissions say.', [$report['open_basedir']]),
            ];
        }

        return $issues;
    }
}

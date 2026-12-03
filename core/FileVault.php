<?php
/** @package Forge12Security */
namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Forge12_Security;

/**
 * Encrypted, bounded-memory storage for files which may contain executable malware.
 *
 * Moving, permissions and deletion go through WP_Filesystem_Direct: quarantine
 * also runs from cron, where the configured filesystem method may have no
 * credentials to ask for, and the vault only ever touches the uploads
 * directory, which WordPress itself writes directly. Reading and writing the
 * contents goes through SplFileObject in chunks, because WP_Filesystem only
 * reads and writes whole files, and a quarantined file can be of any size.
 */
final class FileVault
{
    /**
     * Written since 3.7.6. The content is ciphertext and the extension is
     * .f12q, which no server executes, so the file needs no PHP guard - and a
     * file that begins with <?php is exactly what a reviewer looking for
     * written code will, rightly, stop at.
     */
    private const HEADER = "F12VAULT2\n";
    /** Written by 3.7.5. Same envelope behind a PHP guard; still read. */
    private const LEGACY_HEADER = "<?php exit; ?>\nF12VAULT1\n";
    private const CHUNK = 1048576;
    /** Decrypted content up to this size stays in memory while it is authenticated. */
    private const MEMORY_LIMIT = 8 * 1048576;

    private static ?\WP_Filesystem_Direct $fs = null;

    private static function fs(): \WP_Filesystem_Direct
    {
        if (null === self::$fs) {
            require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
            require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
            self::$fs = new \WP_Filesystem_Direct(null);
        }
        // Without them put_contents(), copy() and a move across devices end
        // in a fatal error wherever WP_Filesystem() has not run.
        FilesystemModes::ensure();
        return self::$fs;
    }

    public static function is_sealed(string $path): bool
    {
        return null !== self::header_of($path);
    }

    /** The header a sealed file begins with, or null when it is not sealed. */
    private static function header_of(string $path): ?string
    {
        if (!is_file($path) || !is_readable($path)) {
            return null;
        }
        try {
            $file = new \SplFileObject($path, 'rb');
            $head = (string) $file->fread(strlen(self::LEGACY_HEADER));
        } catch (\Throwable $error) {
            return null;
        }
        foreach ([self::HEADER, self::LEGACY_HEADER] as $header) {
            if (str_starts_with($head, $header)) {
                return $header;
            }
        }
        return null;
    }

    /** Return a new encrypted file, leaving the source untouched on every failure. */
    public static function store(string $source, string $directory): ?string
    {
        if (is_link($source) || !is_file($source) || !wp_mkdir_p($directory) || is_link($directory) || !is_dir($directory)) {
            return null;
        }
        $dest = null;
        $ok = false;
        try {
            $input = new \SplFileObject($source, 'rb');
            $dest = trailingslashit($directory) . bin2hex(random_bytes(20)) . '.f12q';
            // 'x': never write through an existing file or a planted symlink.
            $output = new \SplFileObject($dest, 'xb');
            $key = Secret::get('file_vault');
            $id = bin2hex(random_bytes(16));
            self::write($output, self::HEADER . $id . "\n");
            $index = 0;
            while (!$input->eof()) {
                $chunk = $input->fread(self::CHUNK);
                if (false === $chunk) {
                    throw new \RuntimeException('Could not read source file.');
                }
                if ('' !== $chunk) {
                    self::write($output, Crypto::encrypt($chunk, $key, $id . ':' . $index++) . "\n");
                }
            }
            // An authenticated terminator detects missing or truncated final chunks.
            self::write($output, Crypto::encrypt('', $key, $id . ':' . $index) . "\n");
            $ok = $output->fflush();
        } catch (\Throwable $error) {
            $ok = false;
        } finally {
            // Release the handles before the file is touched again.
            $input = null;
            $output = null;
        }
        if (!$ok) {
            if (null !== $dest && file_exists($dest)) {
                wp_delete_file($dest);
            }
            return null;
        }
        self::fs()->chmod($dest, 0600);
        return $dest;
    }

    private static function write(\SplFileObject $file, string $bytes): void
    {
        while ('' !== $bytes) {
            $count = $file->fwrite($bytes);
            if (false === $count || 0 === $count) {
                throw new \RuntimeException('Could not write protected file.');
            }
            $bytes = substr($bytes, $count);
        }
    }

    /**
     * The authenticated content of a vault file, or of a file quarantined before
     * encryption existed.
     *
     * Reading only. Putting a file back where it came from writes into plugin,
     * theme or core folders, which the plugin directory does not accept from
     * this plugin; that part lives in Forge12 Security Pro.
     *
     * @param string $source A vault file.
     * @return \SplTempFileObject|null The content, rewound, or null when the
     *                                 file is missing, tampered with or truncated.
     */
    public static function open(string $source): ?\SplTempFileObject
    {
        if (is_link($source) || !is_file($source)) {
            return null;
        }
        try {
            $input = new \SplFileObject($source, 'rb');
            // php://temp: memory up to the limit, a private temporary file beyond it.
            $plain = new \SplTempFileObject(self::MEMORY_LIMIT);
            $header = self::header_of($source);
            if (null === $header) {
                // Quarantined before 3.7.5, stored as it was.
                while (!$input->eof()) {
                    $chunk = (string) $input->fread(self::CHUNK);
                    if ('' === $chunk) {
                        break;
                    }
                    self::write($plain, $chunk);
                }
                $plain->rewind();
                return $plain;
            }
            $input->fread(strlen($header));
            $id = trim((string) $input->fgets());
            if (!preg_match('/^[a-f0-9]{32}$/D', $id)) {
                return null;
            }
            $key = Secret::get('file_vault');
            $index = 0;
            $ended = false;
            while (!$input->eof()) {
                $line = rtrim((string) $input->fgets(), "\r\n");
                if ('' === $line) {
                    continue;
                }
                $chunk = Crypto::decrypt($line, $key, $id . ':' . $index++);
                if (null === $chunk) {
                    return null;
                }
                if ('' === $chunk) {
                    $ended = true;
                    break;
                }
                self::write($plain, $chunk);
            }
            // Nothing may follow the terminator.
            if (!$ended || '' !== trim((string) $input->fread(1))) {
                return null;
            }
            $plain->rewind();
            return $plain;
        } catch (\Throwable $error) {
            return null;
        } finally {
            $input = null;
        }
    }
    /** Replace a file without sacrificing the existing target when the final move fails. */
    private static function replace(string $source, string $target): bool
    {
        $fs = self::fs();
        if (!file_exists($target)) {
            return $fs->move($source, $target);
        }
        try {
            $rollback = $target . '.f12-rollback-' . bin2hex(random_bytes(12));
        } catch (\Throwable $error) {
            return false;
        }
        if (!$fs->move($target, $rollback)) {
            return false;
        }
        if (!$fs->move($source, $target)) {
            $fs->move($rollback, $target);
            return false;
        }
        wp_delete_file($rollback);
        return true;
    }

    /** The .htaccess a protected folder gets: Apache 2.4 and 2.2 each read their own block. */
    private const GUARD_HTACCESS = "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Order deny,allow\n    Deny from all\n</IfModule>\n";

    /** Guards earlier versions wrote. Replaced when found; anything else is left alone. */
    private const LEGACY_GUARDS = ['Deny from all', "Order deny,allow\nDeny from all", "<?php\n// Silence is golden."];

    private static function is_guard(string $path): bool
    {
        $name = basename($path);
        if (!in_array($name, ['.htaccess', 'index.php', 'index.html', 'web.config'], true) || filesize($path) > 256) {
            return false;
        }
        $content = trim((string) self::fs()->get_contents($path));
        if ('index.html' === $name) {
            return '' === $content;
        }
        return in_array($content, self::LEGACY_GUARDS, true) || trim(self::GUARD_HTACCESS) === $content;
    }

    /**
     * Close a folder of this plugin to the web, without writing PHP.
     *
     * An .htaccess for Apache 2.4 and 2.2 (the bare "Deny from all" earlier
     * versions wrote is ignored or a 500 under 2.4 without
     * mod_access_compat) and an empty index.html against listings. An
     * index.php "Silence is golden" of an earlier version is removed: it was
     * PHP written to the disk (F12S-63, F12S-86). A file somebody else wrote
     * is never touched.
     *
     * @param string $directory Absolute path of the folder.
     * @return bool False when the .htaccess could not be written.
     * @since  3.11.5
     */
    public static function protect_directory(string $directory): bool
    {
        $directory = trailingslashit($directory);
        if (!is_dir($directory) || is_link(untrailingslashit($directory))) {
            return false;
        }
        $fs = self::fs();
        $chmod = \FS_CHMOD_FILE;
        $ok = true;

        $htaccess = $directory . '.htaccess';
        if (!file_exists($htaccess) || (self::is_guard($htaccess) && trim(self::GUARD_HTACCESS) !== trim((string) $fs->get_contents($htaccess)))) {
            $ok = $fs->put_contents($htaccess, self::GUARD_HTACCESS, $chmod);
        }

        $legacy_index = $directory . 'index.php';
        if (is_file($legacy_index) && self::is_guard($legacy_index)) {
            wp_delete_file($legacy_index);
        }

        if (!file_exists($directory . 'index.html')) {
            $fs->put_contents($directory . 'index.html', '', $chmod);
        }

        return (bool) $ok;
    }

    public static function schedule_migration(): void
    {
        if (!self::migration_done() && !wp_next_scheduled('f12sec_vault_migrate')) {
            wp_schedule_single_event(time() + 60, 'f12sec_vault_migrate');
        }
    }

    private static function migration_done(): bool
    {
        return get_option('f12sec_vault_migrated') === 'done' && get_option('f12sec_vault_relocated') === 'done';
    }

    /**
     * Protect what earlier versions stored.
     *
     * Inside uploads/f12-security a file is sealed where it is, so the paths in
     * the scanner records stay valid. Before 3.4.6 quarantine and backups lived
     * directly under wp-content; those files are moved into the vault under
     * uploads (sealed on the way, or copied as they are if 3.7.5 had already
     * sealed them there), the records are pointed at the new place, and the old
     * copy is deleted. Nothing is written under wp-content.
     */
    public static function migrate_legacy(): void
    {
        if (!wp_doing_cron() && (!current_user_can('manage_options') || (is_multisite() && !is_super_admin()))) {
            return;
        }
        if (self::migration_done()) {
            return;
        }
        $lock = (int) get_option('f12sec_vault_migration_lock');
        if ($lock && $lock < time() - 15 * MINUTE_IN_SECONDS) {
            delete_option('f12sec_vault_migration_lock');
        }
        if (!add_option('f12sec_vault_migration_lock', time(), '', false)) {
            return;
        }
        try {
            $app = Forge12_Security::getInstance();
            $remaining = 20;

            // In place, inside the plugin's own uploads folder.
            foreach ([$app->data_dir_path('quarantine'), $app->data_dir_path('backups')] as $root) {
                foreach (self::files_below($root) as $path) {
                    if (self::is_guard($path) || self::is_sealed($path)) {
                        continue;
                    }
                    $protected = self::store($path, dirname($path));
                    if (null === $protected || !self::replace($protected, $path)) {
                        if (null !== $protected) { wp_delete_file($protected); }
                        do_action('forge12_security/log', 'vault_migration_failed', 'Could not protect a legacy quarantine or backup file.', 'high');
                        return;
                    }
                    if (--$remaining <= 0) {
                        self::schedule_migration();
                        return;
                    }
                }
            }
            update_option('f12sec_vault_migrated', 'done', false);

            // Out of wp-content, into uploads.
            $legacy = [
                PathMap::content_dir() . '/f12-security-quarantine' => 'quarantine',
                PathMap::content_dir() . '/f12-security-backups'    => 'backups',
            ];
            foreach ($legacy as $root => $kind) {
                $guards = [];
                foreach (self::files_below($root) as $path) {
                    if (self::is_guard($path)) {
                        $guards[] = $path;
                        continue;
                    }
                    if (!self::relocate($path, $root, $app->get_writable_data_dir($kind))) {
                        do_action('forge12_security/log', 'vault_migration_failed', 'Could not move a legacy quarantine or backup file into the uploads folder.', 'high');
                        return;
                    }
                    if (--$remaining <= 0) {
                        self::schedule_migration();
                        return;
                    }
                }
                // The access rules go last, once nothing they protect is left.
                if (array_diff(self::files_below($root), $guards)) {
                    return;
                }
                foreach ($guards as $guard) {
                    wp_delete_file($guard);
                }
                self::remove_empty_dirs($root);
            }
            update_option('f12sec_vault_relocated', 'done', false);
            wp_clear_scheduled_hook('f12sec_vault_migrate');
        } catch (\Throwable $error) {
            do_action('forge12_security/log', 'vault_migration_failed', 'Could not protect legacy security files.', 'high');
            self::schedule_migration();
        } finally {
            delete_option('f12sec_vault_migration_lock');
        }
    }

    /** @return string[] Regular files below a directory, symlinks left out. */
    private static function files_below(string $root): array
    {
        if (!is_dir($root) || is_link($root)) {
            return [];
        }
        $files = [];
        $items = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS));
        foreach ($items as $item) {
            if ($item->isFile() && !$item->isLink()) {
                $files[] = $item->getPathname();
            }
        }
        return $files;
    }

    /** A vault file copied byte for byte into a new vault file; it stays sealed. */
    private static function copy_sealed(string $source, string $directory): ?string
    {
        if (!wp_mkdir_p($directory) || is_link($directory)) {
            return null;
        }
        $dest = null;
        try {
            $input = new \SplFileObject($source, 'rb');
            $dest = trailingslashit($directory) . bin2hex(random_bytes(20)) . '.f12q';
            $output = new \SplFileObject($dest, 'xb');
            while (!$input->eof()) {
                $chunk = (string) $input->fread(self::CHUNK);
                if ('' === $chunk) {
                    break;
                }
                self::write($output, $chunk);
            }
            if (!$output->fflush()) {
                throw new \RuntimeException('Could not flush vault copy.');
            }
        } catch (\Throwable $error) {
            $input = null;
            $output = null;
            if (null !== $dest && file_exists($dest)) {
                wp_delete_file($dest);
            }
            return null;
        }
        $input = null;
        $output = null;
        clearstatcache();
        if (filesize($dest) !== filesize($source)) {
            wp_delete_file($dest);
            return null;
        }
        self::fs()->chmod($dest, 0600);
        return $dest;
    }

    /**
     * Move one legacy file into the vault under uploads.
     *
     * It only counts once the records point at the new copy and the old file is
     * gone. If either step fails, the new copy is taken back and the old file and
     * its records stay as they were, so the next run starts over.
     */
    private static function relocate(string $path, string $root, string $data_dir): bool
    {
        $relative = ltrim(substr(dirname($path), strlen($root)), '/\\');
        $target_dir = $data_dir . 'legacy' . ('' === $relative ? '' : '/' . $relative);
        $moved = self::is_sealed($path) ? self::copy_sealed($path, $target_dir) : self::store($path, $target_dir);
        if (null === $moved) {
            return false;
        }
        if (!self::repoint($path, $moved)) {
            wp_delete_file($moved);
            return false;
        }
        wp_delete_file($path);
        clearstatcache(true, $path);
        if (file_exists($path)) {
            if (self::repoint($moved, $path)) {
                wp_delete_file($moved);
            }
            return false;
        }
        return true;
    }

    /** Point quarantine records at a file's new place. */
    private static function repoint(string $old, string $new): bool
    {
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- a one-time migration of this plugin's own table; nothing to cache.
        return false !== $wpdb->update($wpdb->prefix . 'f12sec_file_checksums', ['original_path' => $new], ['original_path' => $old]);
    }

    /** Remove the legacy folders once they are empty. */
    private static function remove_empty_dirs(string $root): void
    {
        if (!is_dir($root) || is_link($root)) {
            return;
        }
        $fs = self::fs();
        $items = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($items as $item) {
            if ($item->isDir() && !$item->isLink()) {
                $fs->rmdir($item->getPathname());
            }
        }
        $fs->rmdir($root);
    }
}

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
 * An update is an event, not a promise.
 *
 * In April 2026 more than 25 plugins were taken over through the supply chain
 * inside 72 hours — some bought, some through stolen developer accounts, some
 * through shared CI. Installing an update is no longer proof that what arrived
 * is what the author shipped.
 *
 * WordPress.org publishes a per-file checksum manifest for everything it hosts,
 * at downloads.wordpress.org/plugin-checksums/<slug>/<version>.json. Nothing
 * reads it automatically: there is a WP-CLI command, which means it happens by
 * hand, which means never, and never at the moment that matters. Measured
 * across the plugins on a test installation, six of eight had a manifest —
 * WooCommerce with 5872 files, Elementor with 3023.
 *
 * ## What counts as a finding, and what does not
 *
 * A file **in the manifest whose hash differs** is a finding. So is one that is
 * gone.
 *
 * A file that is simply **not in the manifest is not a finding**, and this is
 * the correction that matters most. On a freshly installed set there are none
 * at all — but a site that has been running for a while is full of them,
 * because plugins write into their own directories. The finding report from
 * tannheim.de lists all-in-one-wp-migration/storage/.htaccess and index.php:
 * files that plugin creates itself. The first version of this module would have
 * reported both on every site that has it.
 *
 * The exception is an extra file that is **PHP with something executable in
 * it**. `<?php // Silence is golden` is furniture; a file that actually does
 * something and is not in the published manifest is the shape a planted file
 * takes. The distinction is drawn with the comment stripper written for the
 * false-positive work in 3.3.49, which is already proven against a corpus.
 *
 * ## What it does not do
 *
 * It never stops an update and never rolls one back. The hook fires after the
 * files are on disk, so this is detection; the value is in the minutes after,
 * not before. A guard that could abort an update would eventually abort a
 * security update, which is the wrong way to fail.
 *
 * Premium plugins publish no manifest — and they are 29 % of reported
 * vulnerabilities at three times the exploitation rate. For those the verdict
 * is "not verifiable", which is deliberately neither "clean" nor "changed".
 *
 * @since 3.4.0
 */
class Extension_Scanner_UpdateGuard extends BaseControllerComponent
{
    /**
     * Where the last verification is kept for the REST layer to read.
     *
     * @var string
     */
    private const OPTION_REPORT = 'f12sec_update_guard_report';

    /**
     * Where checksums come from. Public, no key, per file.
     *
     * @var string
     */
    private const MANIFEST_URL = 'https://downloads.wordpress.org/plugin-checksums/%s/%s.json';

    /**
     * How long one verification may take, in seconds.
     *
     * Hashing WooCommerce's 5872 files costs well under a second, so this is
     * not a limit anybody normally meets. It exists so a plugin with a hundred
     * thousand files cannot turn an update into a timeout.
     *
     * @var float
     */
    private const BUDGET = 15.0;

    /**
     * Verdicts.
     */
    public const VERDICT_CLEAN = 'clean';
    public const VERDICT_CHANGED = 'changed';
    public const VERDICT_UNVERIFIABLE = 'unverifiable';
    public const VERDICT_INCOMPLETE = 'incomplete';

    /**
     * Register the guard.
     *
     * @return void
     */
    public function on_init(): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        // Priority 20: after the extensions that refresh their own baselines,
        // so what is verified is the state they have settled on.
        add_action('upgrader_process_complete', [$this, 'on_upgrade'], 20, 2);
    }

    /**
     * Whether the module should run at all.
     *
     * 'file_scanner' — the key this plugin actually ships. Checked rather than
     * assumed: the attack-surface module first shipped gated on a setting that
     * does not exist and was dead on every real installation while its tests
     * passed.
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

        return !empty($settings['scanner_update_guard_enabled'])
            && $app->is_module_enabled('file_scanner');
    }

    /**
     * Verify whatever was just updated.
     *
     * @param mixed $upgrader The upgrader instance. Unused; the payload carries what is needed.
     * @param array $extra    What WordPress says it did.
     * @return void
     */
    public function on_upgrade(mixed $upgrader, array $extra): void
    {
        try {
            if ('plugin' !== ($extra['type'] ?? '')) {
                return;
            }

            $files = [];

            if (!empty($extra['plugins']) && is_array($extra['plugins'])) {
                $files = $extra['plugins'];
            } elseif (!empty($extra['plugin'])) {
                $files = [(string) $extra['plugin']];
            }

            if ([] === $files) {
                return;
            }

            $results = [];

            foreach ($files as $file) {
                $slug = $this->slug_of((string) $file);

                if ('' === $slug) {
                    continue;
                }

                $results[$slug] = $this->verify($slug);
            }

            if ([] !== $results) {
                $this->record($results);
            }
        } catch (\Throwable $e) {
            // An update that completed must stay completed. Nothing here is
            // allowed to make the site worse than it was a moment ago.
            $this->note_failure($e);
        }
    }

    /**
     * The directory a plugin file belongs to.
     *
     * @param string $file Plugin file, as WordPress names it: "slug/plugin.php".
     * @return string Directory name, or '' for a single-file plugin.
     */
    private function slug_of(string $file): string
    {
        $dir = dirname(str_replace('\\', '/', $file));

        // A single-file plugin has no directory, and wordpress.org publishes no
        // manifest for one either. Nothing to verify against.
        return '.' === $dir ? '' : $dir;
    }

    /**
     * Compare one installed plugin against its published manifest.
     *
     * @param string $slug Plugin directory.
     * @return array{verdict: string, version: string, checked: int, changed: array<int, string>, missing: array<int, string>, extra_code: array<int, string>, extra: int, reason: string}
     */
    public function verify(string $slug): array
    {
        $started = microtime(true);

        $result = [
            'verdict'    => self::VERDICT_UNVERIFIABLE,
            'version'    => '',
            'checked'    => 0,
            'changed'    => [],
            'missing'    => [],
            'extra_code' => [],
            'extra'      => 0,
            'reason'     => '',
        ];

        $dir = PathMap::plugins_dir() . '/' . $slug;

        if (!is_dir($dir)) {
            $result['reason'] = __('The plugin directory is not there.', 'forge12-security');

            return $result;
        }

        $version = $this->installed_version($slug);

        if ('' === $version) {
            $result['reason'] = __('The installed version could not be read.', 'forge12-security');

            return $result;
        }

        $result['version'] = $version;

        $manifest = $this->manifest($slug, $version);

        if (null === $manifest) {
            // Either not hosted on wordpress.org, or the service did not
            // answer. Both mean "no source of truth", and neither means the
            // plugin is fine — which is why this is its own verdict.
            $result['reason'] = __('WordPress.org publishes no checksums for this plugin and version.', 'forge12-security');

            return $result;
        }

        foreach ($manifest as $relative => $expected) {
            if ((microtime(true) - $started) > self::BUDGET) {
                $result['verdict'] = self::VERDICT_INCOMPLETE;
                $result['reason'] = __('The check ran out of time and did not cover every file.', 'forge12-security');

                return $result;
            }

            $path = $dir . '/' . $relative;

            if (!is_file($path)) {
                $result['missing'][] = $relative;
                continue;
            }

            $result['checked']++;

            if (!$this->hash_matches($path, $expected)) {
                $result['changed'][] = $relative;
            }
        }

        $this->look_at_extras($dir, $manifest, $result);

        $result['verdict'] = ([] === $result['changed'] && [] === $result['missing'] && [] === $result['extra_code'])
            ? self::VERDICT_CLEAN
            : self::VERDICT_CHANGED;

        return $result;
    }

    /**
     * Does this file match one of the published hashes?
     *
     * The manifest carries md5 and sha256 per file. Either matching is enough;
     * both being absent means there is nothing to compare with, which is not
     * the same as a mismatch.
     *
     * @param string $path     Absolute path.
     * @param array  $expected The manifest entry.
     * @return bool
     */
    private function hash_matches(string $path, array $expected): bool
    {
        // A list holds every hash that is valid for this file; the installed one may be any of them.
        $sha = $this->all_hashes($expected['sha256'] ?? null);

        if ([] !== $sha) {
            return in_array(strtolower((string) @hash_file('sha256', $path)), $sha, true);
        }

        $md5 = $this->all_hashes($expected['md5'] ?? null);

        if ([] !== $md5) {
            return in_array(strtolower((string) @md5_file($path)), $md5, true);
        }

        return true;
    }

    /**
     * Every hash of a manifest field, whichever shape it arrived in.
     *
     * @param mixed $field The manifest value: a hash or a list of hashes.
     * @return array<int, string> Lowercased, trimmed, without empty entries.
     */
    private function all_hashes(mixed $field): array
    {
        $list = is_array($field) ? $field : [$field];
        $out  = [];

        foreach ($list as $hash) {
            $hash = is_string($hash) ? strtolower(trim($hash)) : '';

            if ('' !== $hash) {
                $out[] = $hash;
            }
        }

        return $out;
    }

    /**
     * Count what is on disk but not in the manifest, and pick out the dangerous kind.
     *
     * Being extra is normal. Plugins write into their own directories: caches,
     * logs, the index.php a security plugin drops into every folder. On a
     * customer site the report listed all-in-one-wp-migration/storage/.htaccess
     * and index.php, both created by that plugin itself.
     *
     * What is not normal is an extra PHP file that actually does something. The
     * comment stripper from the false-positive work tells the two apart:
     * "<?php // Silence is golden" leaves nothing behind, a planted file does.
     *
     * @param string $dir      Plugin directory.
     * @param array  $manifest The published file list.
     * @param array  $result   Result being built, by reference.
     * @return void
     */
    private function look_at_extras(string $dir, array $manifest, array &$result): void
    {
        $known = array_change_key_case($manifest, CASE_LOWER);

        $it = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)
        );

        foreach ($it as $file) {
            if (!$file->isFile()) {
                continue;
            }

            $relative = str_replace('\\', '/', substr($file->getPathname(), strlen($dir) + 1));

            if (isset($known[strtolower($relative)])) {
                continue;
            }

            $result['extra']++;

            if ('php' !== strtolower($file->getExtension())) {
                continue;
            }

            if (!$this->does_something($file->getPathname())) {
                continue;
            }

            if (count($result['extra_code']) < 50) {
                $result['extra_code'][] = $relative;
            }
        }
    }

    /**
     * Is there anything in this PHP file but tags, whitespace and comments?
     *
     * @param string $path Absolute path.
     * @return bool
     */
    private function does_something(string $path): bool
    {
        if ($this->size_of($path) > 2 * MB_IN_BYTES) {
            // Too large to be furniture. Worth a look by definition.
            return true;
        }

        $source = (string) @file_get_contents($path);

        if ('' === $source) {
            return false;
        }

        $code = Extension_Scanner_Malware::code_only($source) ?? $source;
        $rest = preg_replace('~<\?php|<\?=|\?>|\s+~', '', $code);

        return '' !== (string) $rest;
    }

    /**
     * @param string $path Absolute path.
     * @return int
     */
    private function size_of(string $path): int
    {
        $size = @filesize($path);

        return is_int($size) ? $size : 0;
    }

    /**
     * The published checksum manifest for one plugin version.
     *
     * @param string $slug    Plugin directory.
     * @param string $version Installed version.
     * @return array<string, array>|null The file list, or null when there is none to be had.
     */
    private function manifest(string $slug, string $version): ?array
    {
        $response = wp_remote_get(
            sprintf(self::MANIFEST_URL, rawurlencode($slug), rawurlencode($version)),
            ['timeout' => 20]
        );

        if (is_wp_error($response) || 200 !== (int) wp_remote_retrieve_response_code($response)) {
            return null;
        }

        $body = json_decode((string) wp_remote_retrieve_body($response), true);

        if (!is_array($body) || !is_array($body['files'] ?? null) || [] === $body['files']) {
            return null;
        }

        return $body['files'];
    }

    /**
     * The version WordPress thinks is installed.
     *
     * @param string $slug Plugin directory.
     * @return string
     */
    private function installed_version(string $slug): string
    {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        foreach (get_plugins() as $file => $meta) {
            if ($this->slug_of($file) !== $slug) {
                continue;
            }

            // The header of the file that is on disk now. get_plugins() is a
            // list kept from before, and right after an update it can still
            // describe the release that was just replaced. The check then
            // fetched the old release's manifest and compared the new files
            // with it: Contact Form 7 6.2.4.1 against 6.2.3 came to 31
            // "mismatches" — 19 files that changed and 12 that were new —
            // on six installations, with every file exactly as published.
            $path = PathMap::plugins_dir() . '/' . $file;

            if (is_file($path)) {
                clearstatcache(true, $path);
                $header = get_file_data($path, ['Version' => 'Version']);

                if (!empty($header['Version'])) {
                    return (string) $header['Version'];
                }
            }

            return (string) ($meta['Version'] ?? '');
        }

        return '';
    }

    /**
     * Keep the result and say something about it.
     *
     * @param array<string, array> $results Verdict per plugin.
     * @return void
     */
    private function record(array $results): void
    {
        update_option(self::OPTION_REPORT, [
            'at'      => time(),
            'results' => $results,
        ], false);

        foreach ($results as $slug => $result) {
            if (self::VERDICT_CHANGED !== $result['verdict']) {
                // Unverifiable and incomplete are worth keeping, not worth
                // waking somebody for. An alert that fires on every premium
                // plugin update is an alert nobody reads.
                continue;
            }

            do_action(
                'forge12_security/log',
                'update_integrity_failed',
                sprintf(
                    /* translators: 1: plugin slug, 2: version, 3: number of files */
                    _n('After updating %1$s to %2$s, %3$d file does not match what WordPress.org published.', 'After updating %1$s to %2$s, %3$d files do not match what WordPress.org published.', count($result['changed']) + count($result['missing']) + count($result['extra_code']), 'forge12-security'),
                    $slug,
                    $result['version'],
                    count($result['changed']) + count($result['missing']) + count($result['extra_code'])
                ),
                'high',
                [
                    'plugin'     => $slug,
                    'version'    => $result['version'],
                    'changed'    => $result['changed'],
                    'missing'    => $result['missing'],
                    'extra_code' => $result['extra_code'],
                    'checked'    => $result['checked'],
                    'module'     => 'update_guard',
                    'setting'    => 'scanner_update_guard_enabled',
                ]
            );
        }
    }

    /**
     * Record that the guard itself broke, at most once an hour.
     *
     * @param \Throwable $e What went wrong.
     * @return void
     */
    private function note_failure(\Throwable $e): void
    {
        if (get_transient('f12sec_update_guard_failed')) {
            return;
        }

        set_transient('f12sec_update_guard_failed', 1, HOUR_IN_SECONDS);

        do_action(
            'forge12_security/log',
            'update_guard_error',
            sprintf(
                /* translators: %s: error message */
                __('The update check failed; the update itself is unaffected: %s', 'forge12-security'),
                $e->getMessage()
            ),
            'low',
            ['exception' => get_class($e)]
        );
    }

    /**
     * The last verification, for the REST layer and the tests.
     *
     * @return array{at: int, results: array<string, array>}
     */
    public function get_report(): array
    {
        $report = get_option(self::OPTION_REPORT, []);

        return [
            'at'      => (int) ($report['at'] ?? 0),
            'results' => is_array($report['results'] ?? null) ? $report['results'] : [],
        ];
    }

    /**
     * Forget the last verification.
     *
     * @return void
     */
    public function reset(): void
    {
        delete_option(self::OPTION_REPORT);
    }
}

<?php
/**
 * @package Forge12Security
 * @since   3.9.11
 */

namespace Forge12\Security\Core;

use Forge12\Security\Model\Model_FileChecksum;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * What the file scanner knows about a finding, in a form that carries no path.
 *
 * This class only prepares data. It sends nothing, asks nobody and keeps no
 * state of its own: an add-on that wants to report findings calls the filter
 * `forge12_security/scanner/feedback_items` and decides for itself whether it
 * may. Without such an add-on nothing ever calls it.
 *
 * An item holds the name of the rule, how the operator judged the finding, the
 * SHA-256 of the file, and what kind of thing the file belongs to. It never
 * holds the path, the content or the address of the site. Findings in the
 * database are not files and are not included.
 *
 * @since 3.9.11
 */
final class ScannerFeedback
{
    /** Version of the item format; the add-on can refuse a newer one. */
    public const FORMAT = 1;

    /** Files above this size are not read; their SHA-256 stays empty. */
    public const MAX_HASH_BYTES = 5 * 1024 * 1024;

    /** The most an add-on may ask for in one call. */
    public const MAX_ITEMS = 200;

    /** What the operator said about an ignored file when they called it a false alarm. */
    public const VERDICT_FALSE_POSITIVE = 'false_positive';

    /** The rule names the service accepts (no slash, no path). */
    private const RULE_PATTERN = '/^[A-Za-z0-9][A-Za-z0-9 _.:()+-]{0,127}$/';

    /** Kinds of match that name a rule; a heuristic names reasons, a location check names a sentence. */
    private const RULE_KINDS = ['signature', 'behaviour'];

    /**
     * Hook the answer into the filter.
     *
     * @return void
     */
    public static function register(): void
    {
        add_filter('forge12_security/scanner/feedback_items', [self::class, 'filter'], 10, 2);
    }

    /**
     * Filter callback.
     *
     * @param mixed $items Items an earlier callback produced.
     * @param mixed $args  {limit?: int, name_consented?: bool, sent_keys?: array<string, mixed>}
     * @return array<int, array{key: string, item: array<string, mixed>}>
     */
    public static function filter($items, $args = []): array
    {
        $items = is_array($items) ? $items : [];
        $args  = is_array($args) ? $args : [];

        return array_merge($items, self::collect(
            (int) ($args['limit'] ?? self::MAX_ITEMS),
            !empty($args['name_consented']),
            is_array($args['sent_keys'] ?? null) ? $args['sent_keys'] : []
        ));
    }

    /**
     * Statements about files, ready to be sent.
     *
     * The key is an opaque value that changes whenever the statement changes
     * (rule, file content, outcome). It is for the caller's own bookkeeping,
     * is not part of what is sent, and gives nothing away about the path.
     * A statement whose key is in $sent_keys is skipped before the file is read.
     *
     * @param int                 $limit          Most items to return (1 to 200).
     * @param bool                $name_consented Whether the operator allows the name of a plugin that is not on wordpress.org.
     * @param array<string, mixed> $sent_keys      Keys already reported, as array keys.
     * @return array<int, array{key: string, item: array<string, mixed>}>
     */
    public static function collect(int $limit, bool $name_consented, array $sent_keys): array
    {
        $limit = max(1, min(self::MAX_ITEMS, $limit));
        $model = new Model_FileChecksum(\Forge12\Security\Forge12_Security::getInstance());
        $rows  = $model->get_by_statuses(['suspicious', 'quarantined', 'ignored'], 1000, 0);
        $known = self::public_catalog();
        $out   = [];

        foreach ($rows as $row) {
            $record = [
                'path'     => (string) $row->get_property_value('file_path'),
                'status'   => (string) $row->get_property_value('status'),
                'verdict'  => (string) $row->get_property_value('operator_verdict'),
                'rule'     => (string) $row->get_property_value('matched_rule'),
                'kind'     => (string) $row->get_property_value('matched_kind'),
                'category' => (string) $row->get_property_value('matched_category'),
                'severity' => (string) $row->get_property_value('matched_severity'),
                'seq'      => (int) $row->get_property_value('matched_seq'),
                'hash'     => (string) $row->get_property_value('current_hash'),
            ];

            $outcome = self::outcome($record['status'], $record['verdict']);

            if (null === $outcome || !self::reportable_rule($record['rule'], $record['kind'])) {
                continue;
            }

            $key = self::key($record, $outcome);

            if (isset($sent_keys[$key])) {
                continue;
            }

            $absolute = PathMap::to_absolute($record['path']);
            $owner    = self::owner($absolute, $name_consented, $known);

            $out[] = [
                'key'  => $key,
                'item' => [
                    'rule'            => $record['rule'],
                    'rule_seq'        => 'signature' === $record['kind'] ? max(0, $record['seq']) : 0,
                    'scanner_version' => F12_SECURITY_VERSION,
                    'category'        => self::category($record['category']),
                    'severity'        => self::severity($record['severity']),
                    'sha256'          => self::sha256($absolute),
                ] + $owner + ['outcome' => $outcome],
            ];

            if (count($out) >= $limit) {
                break;
            }
        }

        return $out;
    }

    /**
     * What the operator's handling of a finding says about the rule.
     *
     * "Ignore" says nothing and is not reported. Only the explicit
     * "that is a false alarm" is. A file ignored before that distinction
     * existed has an empty verdict and so counts as plainly ignored.
     *
     * @param string $status  Status of the row.
     * @param string $verdict Operator verdict of the row.
     * @return string|null open, false_positive or quarantined; null when nothing is to be said.
     */
    public static function outcome(string $status, string $verdict): ?string
    {
        switch ($status) {
            case 'suspicious':
                return 'open';
            case 'quarantined':
                return 'quarantined';
            case 'ignored':
                return self::VERDICT_FALSE_POSITIVE === $verdict ? 'false_positive' : null;
            default:
                return null;
        }
    }

    /**
     * Whether a rule can be named to the service.
     *
     * @param string $rule Rule name from the row.
     * @param string $kind Kind of match.
     * @return bool
     */
    public static function reportable_rule(string $rule, string $kind): bool
    {
        return in_array($kind, self::RULE_KINDS, true) && 1 === preg_match(self::RULE_PATTERN, $rule);
    }

    /**
     * SHA-256 of a file, lower case; empty when the file is too large or unreadable.
     *
     * @param string $absolute Path on disk.
     * @return string 64 hex characters or ''.
     */
    public static function sha256(string $absolute): string
    {
        if (!is_file($absolute) || !is_readable($absolute)) {
            return '';
        }

        $size = filesize($absolute);

        if (false === $size || $size > self::MAX_HASH_BYTES) {
            return '';
        }

        $hash = hash_file('sha256', $absolute);

        return is_string($hash) ? strtolower($hash) : '';
    }

    /**
     * What a file belongs to, without saying where it is.
     *
     * @param string                              $absolute       Path on disk.
     * @param bool                                $name_consented Whether names of non-public plugins may be sent.
     * @param array{plugins: array<string,string>, themes: array<string,string>} $known Public plugins and themes: slug => version.
     * @return array{owner_kind: string, owner_scope: string, owner_slug?: string, owner_version?: string}
     */
    public static function owner(string $absolute, bool $name_consented, array $known): array
    {
        $path    = PathMap::normalise($absolute);
        $plugins = self::strip_trailing(PathMap::plugins_dir());
        $mu      = self::strip_trailing(PathMap::mu_plugins_dir());
        $themes  = self::strip_trailing(self::themes_dir());
        $uploads = self::strip_trailing(self::uploads_dir());

        // Uploads come first: they live below the content directory and could be mistaken for nothing else.
        if ('' !== $uploads && 0 === strpos($path, $uploads . '/')) {
            return ['owner_kind' => 'upload', 'owner_scope' => 'none'];
        }

        foreach (['plugin' => $plugins, 'mu' => $mu, 'theme' => $themes] as $kind => $base) {
            if ('' === $base || 0 !== strpos($path, $base . '/')) {
                continue;
            }

            $rest    = substr($path, strlen($base) + 1);
            $segment = explode('/', $rest)[0];
            $slug    = ('mu' === $kind && false === strpos($rest, '/')) ? (string) preg_replace('/\.php$/i', '', $segment) : $segment;

            // A plugin file sitting loose in the directory has no folder name to give.
            if (('plugin' === $kind || 'theme' === $kind) && false === strpos($rest, '/')) {
                return ['owner_kind' => $kind, 'owner_scope' => 'none'];
            }

            if (1 !== preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/', $slug)) {
                return ['owner_kind' => $kind, 'owner_scope' => 'none'];
            }

            $public = 'plugin' === $kind ? $known['plugins'] : ('theme' === $kind ? $known['themes'] : []);

            if (isset($public[$slug])) {
                return self::named($kind, 'public', $slug, (string) $public[$slug]);
            }

            if ($name_consented) {
                return self::named($kind, 'consented', $slug, self::installed_version($kind, $slug));
            }

            return ['owner_kind' => $kind, 'owner_scope' => 'none'];
        }

        $root = self::strip_trailing(PathMap::abspath());

        if ('' !== $root && 0 === strpos($path, $root . '/')) {
            $rest = substr($path, strlen($root) + 1);

            if (0 === strpos($rest, 'wp-admin/') || 0 === strpos($rest, 'wp-includes/') || 1 === preg_match('#^wp-[a-z-]+\.php$#', $rest)) {
                return ['owner_kind' => 'core', 'owner_scope' => 'none'];
            }
        }

        return ['owner_kind' => 'other', 'owner_scope' => 'none'];
    }

    /**
     * Plugins and themes that WordPress knows to be on wordpress.org, from the update data it already holds.
     *
     * No request is made for this. When WordPress has no such data yet, nothing counts as public and
     * every plugin falls back to "no name".
     *
     * @return array{plugins: array<string,string>, themes: array<string,string>}
     */
    public static function public_catalog(): array
    {
        $catalog = ['plugins' => [], 'themes' => []];

        $plugins = get_site_transient('update_plugins');

        if (is_object($plugins)) {
            foreach ([(array) ($plugins->response ?? []), (array) ($plugins->no_update ?? [])] as $group) {
                foreach ($group as $file => $entry) {
                    $entry = (object) $entry;
                    $id    = (string) ($entry->id ?? '');
                    $slug  = (string) dirname((string) $file);

                    if (0 !== strpos($id, 'w.org/') || '.' === $slug) {
                        continue;
                    }

                    $checked                  = (array) ($plugins->checked ?? []);
                    $catalog['plugins'][$slug] = self::clean_version((string) ($checked[$file] ?? $entry->new_version ?? ''));
                }
            }
        }

        $themes = get_site_transient('update_themes');

        if (is_object($themes)) {
            foreach ([(array) ($themes->response ?? []), (array) ($themes->no_update ?? [])] as $group) {
                foreach ($group as $slug => $entry) {
                    $entry = (array) $entry;
                    $url   = (string) ($entry['url'] ?? '');

                    if (0 !== strpos($url, 'https://wordpress.org/themes/')) {
                        continue;
                    }

                    $checked                       = (array) ($themes->checked ?? []);
                    $catalog['themes'][(string) $slug] = self::clean_version((string) ($checked[$slug] ?? $entry['new_version'] ?? ''));
                }
            }
        }

        return $catalog;
    }

    /**
     * @param string $kind    plugin, theme or mu.
     * @param string $scope   public or consented.
     * @param string $slug    Folder name.
     * @param string $version Version or ''.
     * @return array{owner_kind: string, owner_scope: string, owner_slug: string, owner_version?: string}
     */
    private static function named(string $kind, string $scope, string $slug, string $version): array
    {
        $out = ['owner_kind' => $kind, 'owner_scope' => $scope, 'owner_slug' => $slug];
        $version = self::clean_version($version);

        if ('' !== $version) {
            $out['owner_version'] = $version;
        }

        return $out;
    }

    /**
     * @param string $version Version text.
     * @return string The version, or '' when it is not a plain version string.
     */
    private static function clean_version(string $version): string
    {
        return 1 === preg_match('/^[0-9A-Za-z][0-9A-Za-z.+_-]{0,31}$/', $version) ? $version : '';
    }

    /**
     * Version of a plugin or theme that is not on wordpress.org.
     *
     * @param string $kind plugin, theme or mu.
     * @param string $slug Folder name.
     * @return string
     */
    private static function installed_version(string $kind, string $slug): string
    {
        if ('theme' === $kind) {
            $theme = wp_get_theme($slug);

            return $theme->exists() ? (string) $theme->get('Version') : '';
        }

        if ('plugin' !== $kind) {
            return '';
        }

        if (!function_exists('get_plugins')) {
            require_once PathMap::abspath() . '/wp-admin/includes/plugin.php';
        }

        foreach (get_plugins() as $file => $data) {
            if (dirname((string) $file) === $slug) {
                return (string) ($data['Version'] ?? '');
            }
        }

        return '';
    }

    /**
     * @param array<string, mixed> $record  Row values.
     * @param string               $outcome Outcome.
     * @return string Opaque key of this statement: 32 hex characters.
     */
    private static function key(array $record, string $outcome): string
    {
        return substr(hash('sha256', implode("\n", [$record['path'], $record['rule'], $record['hash'], $outcome])), 0, 32);
    }

    /**
     * @param string $category Category from the row.
     * @return string
     */
    private static function category(string $category): string
    {
        return 1 === preg_match('/^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$/', $category) ? $category : 'other';
    }

    /**
     * @param string $severity Severity from the row.
     * @return string One of the five the service knows.
     */
    private static function severity(string $severity): string
    {
        $severity = strtolower($severity);

        return in_array($severity, ['critical', 'high', 'medium', 'low', 'info'], true) ? $severity : 'high';
    }

    /**
     * @param string $path A directory.
     * @return string Normalised, without a trailing slash.
     */
    private static function strip_trailing(string $path): string
    {
        return rtrim(PathMap::normalise($path), '/');
    }

    /**
     * @return string
     */
    private static function themes_dir(): string
    {
        return function_exists('get_theme_root') ? (string) get_theme_root() : '';
    }

    /**
     * @return string
     */
    private static function uploads_dir(): string
    {
        $uploads = wp_get_upload_dir();

        return is_array($uploads) ? (string) ($uploads['basedir'] ?? '') : '';
    }
}

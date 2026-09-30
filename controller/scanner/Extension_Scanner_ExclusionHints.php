<?php
/**
 * @package Forge12Security
 * @since   3.7.1
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\ScanExclusions;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_FileChecksum;
use Forge12\Security\Core\PathMap;

/**
 * Which places the scan keeps reporting, so excluding one stops being typing.
 *
 * A finding on its own does not tell an operator whether it is worth a
 * decision. Forty-seven files under one cache directory, reported again on
 * every scan for three weeks, does — and that is precisely the shape of a
 * generated directory rather than an intrusion: an attacker's file appears
 * once, a template cache appears every time.
 *
 * So this writes down, at the end of each scan, which directories the findings
 * fell into and how many scans in a row each has appeared in. It is the same
 * idea as the REST-routes recording: watch first, decide afterwards, with the
 * numbers in front of you rather than in your memory.
 *
 * What it never does is exclude anything. The recording produces suggestions;
 * every one of them is a button somebody has to press. A scanner that quietly
 * stops looking at the places it kept reporting would be a scanner that talks
 * itself out of its own findings.
 *
 * Nothing personal is stored: a directory path, a count, two dates.
 *
 * @since 3.7.1
 */
class Extension_Scanner_ExclusionHints extends BaseControllerComponent
{
    /**
     * The recorded places.
     *
     * @since 3.7.1
     */
    public const OPTION = 'f12_security_scan_exclusion_hints';

    /**
     * Counts completed scans, so "in a row" can mean something.
     *
     * @since 3.7.1
     */
    public const OPTION_SERIAL = 'f12_security_scan_serial';

    /**
     * How many places are remembered.
     *
     * @since 3.7.1
     */
    public const MAX_HINTS = 100;

    /**
     * How many scans a place may go unreported before it is forgotten.
     *
     * Not dropped at the first absence: a scan can stop early on its time
     * budget and simply not reach a directory, and a list that empties itself
     * every time that happens is a list nobody can rely on. Three scans in
     * silence is a place that has stopped being reported — because it was
     * cleaned up, because it was excluded, or because whatever generated it is
     * gone — and leaving it on the page with the count it had is the page
     * telling somebody about a problem they no longer have.
     *
     * @since 3.7.1
     */
    public const FORGET_AFTER_SCANS = 3;

    /**
     * Statuses that are a finding somebody is told about.
     *
     * @var string[]
     * @since 3.7.1
     */
    private const FINDING_STATUSES = ['added', 'suspicious', 'modified'];

    /**
     * Record at the end of a scan.
     *
     * @return void
     * @since  3.7.1
     */
    public function on_init(): void
    {
        add_action('forge12_security/scanner/scan_completed', [$this, 'record'], 10, 0);
    }

    /**
     * Fold this scan's findings into the recorded places.
     *
     * @return void
     * @since  3.7.1
     */
    public function record(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (($settings['scanner_exclusion_hints'] ?? true) === false) {
            return;
        }

        $serial = (int) get_option(self::OPTION_SERIAL, 0) + 1;
        update_option(self::OPTION_SERIAL, $serial, false);

        $groups = $this->group_findings(new Model_FileChecksum($app));
        $hints = $this->stored();
        $now = current_time('mysql', true);

        foreach ($groups as $path => $group) {
            $previous = $hints[$path] ?? null;

            // "In a row" is asked of the scan counter, not of the clock: a
            // paused scan that resumes tomorrow is still one scan, and a site
            // scanned hourly must not read as three weeks of evidence by
            // lunchtime.
            $streak = ($previous && (int) $previous['serial'] === $serial - 1)
                ? (int) $previous['streak'] + 1
                : 1;

            $hints[$path] = [
                'files'  => $group['files'],
                'kinds'  => $group['kinds'],
                'streak' => $streak,
                'serial' => $serial,
                'first'  => $previous['first'] ?? $now,
                'last'   => $now,
            ];
        }

        foreach ($hints as $path => $hint) {
            if (!isset($groups[$path]) && ($serial - (int) $hint['serial']) > self::FORGET_AFTER_SCANS) {
                unset($hints[$path]);
            }
        }

        // Newest and most persistent first, then cut. A list that grows without
        // a ceiling on a site with thousands of findings is a second problem,
        // not a help with the first.
        uasort($hints, static function (array $a, array $b): int {
            return [$b['serial'], $b['streak'], $b['files']] <=> [$a['serial'], $a['streak'], $a['files']];
        });

        update_option(self::OPTION, array_slice($hints, 0, self::MAX_HINTS, true), false);
    }

    /**
     * The recorded places, newest first, with their current state.
     *
     * @return array<int, array<string, mixed>>
     * @since  3.7.1
     */
    public function hints(): array
    {
        $out = [];

        foreach ($this->stored() as $path => $hint) {
            $out[] = [
                'path'     => $path,
                'files'    => (int) $hint['files'],
                'kinds'    => (array) $hint['kinds'],
                'streak'   => (int) $hint['streak'],
                'first'    => (string) $hint['first'],
                'last'     => (string) $hint['last'],
                'excluded' => ScanExclusions::matches($path),
            ];
        }

        return $out;
    }

    /**
     * Forget everything recorded.
     *
     * @return int How many places were dropped.
     * @since  3.7.1
     */
    public function forget(): int
    {
        $count = count($this->stored());

        delete_option(self::OPTION);

        return $count;
    }

    /**
     * The raw store.
     *
     * @return array<string, array<string, mixed>>
     * @since  3.7.1
     */
    private function stored(): array
    {
        $hints = get_option(self::OPTION, []);

        if (!is_array($hints)) {
            return [];
        }

        $clean = [];

        foreach ($hints as $path => $hint) {
            if (!is_string($path) || !is_array($hint)) {
                continue;
            }

            $clean[$path] = [
                'files'  => (int) ($hint['files'] ?? 0),
                'kinds'  => (array) ($hint['kinds'] ?? []),
                'streak' => (int) ($hint['streak'] ?? 1),
                'serial' => (int) ($hint['serial'] ?? 0),
                'first'  => (string) ($hint['first'] ?? ''),
                'last'   => (string) ($hint['last'] ?? ''),
            ];
        }

        return $clean;
    }

    /**
     * This scan's findings, gathered by the place they sit in.
     *
     * The grouping is the one the location rule already uses for its own
     * reports — the first directory below a data directory, so forty
     * hash-named subdirectories of one cache read as one place rather than
     * forty. Everywhere else the containing directory is the place.
     *
     * @param Model_FileChecksum $model The finding store.
     * @return array<string, array{files:int,kinds:array<string,int>}>
     * @since  3.7.1
     */
    private function group_findings(Model_FileChecksum $model): array
    {
        $groups = [];
        $offset = 0;

        do {
            $rows = $model->get_by_statuses(self::FINDING_STATUSES, 500, $offset);

            foreach ($rows as $row) {
                $path = (string) $row->get_property_value('file_path');
                $kind = (string) $row->get_property_value('matched_kind');
                $group = self::group_of($path);

                if ('' === $group) {
                    continue;
                }

                if (!isset($groups[$group])) {
                    $groups[$group] = ['files' => 0, 'kinds' => []];
                }

                $groups[$group]['files']++;
                $key = '' !== $kind ? $kind : (string) $row->get_property_value('status');
                $groups[$group]['kinds'][$key] = ($groups[$group]['kinds'][$key] ?? 0) + 1;
            }

            $offset += 500;
        } while (count($rows) === 500);

        return $groups;
    }

    /**
     * The place a finding is grouped under.
     *
     * @param string $relative_path Installation-relative path.
     * @return string The directory, or an empty string when there is none.
     * @since  3.7.1
     */
    public static function group_of(string $relative_path): string
    {
        $relative_path = ScanExclusions::normalise_path($relative_path);

        if ('' === $relative_path) {
            return '';
        }

        foreach (self::data_roots() as $root) {
            if (0 !== strpos($relative_path, $root . '/')) {
                continue;
            }

            $inside = explode('/', substr($relative_path, strlen($root) + 1));

            // A file directly in the data directory is named by its directory,
            // which is the data directory itself. Excluding the whole uploads
            // tree is a decision, and it should look like one.
            return count($inside) > 1 ? $root . '/' . $inside[0] : $root;
        }

        $directory = dirname($relative_path);

        return ('.' === $directory || '' === $directory) ? '' : $directory;
    }

    /**
     * The directories whose first level is the interesting one.
     *
     * @return string[] Installation-relative, no trailing slash.
     * @since  3.7.1
     */
    private static function data_roots(): array
    {
        $roots = [];
        $uploads = wp_upload_dir(null, false);

        if (empty($uploads['error']) && !empty($uploads['basedir'])) {
            $roots[] = ScanExclusions::relative($uploads['basedir']);
        }

        foreach (['cache', 'upgrade'] as $name) {
            $roots[] = ScanExclusions::relative(PathMap::content_dir() . '/' . $name);
        }

        return array_values(array_filter(array_map(
            static fn(string $root): string => rtrim($root, '/'),
            $roots
        )));
    }
}

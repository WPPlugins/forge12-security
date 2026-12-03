<?php
/**
 * The paths the scanner is told not to judge, and what to do about each.
 *
 * The list existed before this page, as a textarea on the settings screen, and
 * it had the two problems a textarea always has: a path has to be typed
 * correctly from memory, and switching one off for a single scan means deleting
 * a line and hoping you can retype it. What it could not show at all was the
 * thing that makes the decision — that this directory has been reported on
 * eleven scans in a row, and that one has been reported once.
 *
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

class Extension_REST_ScanExclusions extends BaseControllerComponent
{
    /**
     * Hook the REST API.
     *
     * @return void
     * @since  3.7.1
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register the routes.
     *
     * @return void
     * @since  3.7.1
     */
    public function register_routes(): void
    {
        $ns = ControllerREST::NAMESPACE;

        register_rest_route($ns, '/scanner/exclusions', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_exclusions'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'add_exclusion'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'path'   => [
                        'type'     => 'string',
                        'required' => true,
                    ],
                    'source' => [
                        'type'     => 'string',
                        'required' => false,
                        'enum'     => [
                            ScanExclusions::SOURCE_MANUAL,
                            ScanExclusions::SOURCE_PRESET,
                            ScanExclusions::SOURCE_FINDING,
                        ],
                    ],
                    'label'  => [
                        'type'     => 'string',
                        'required' => false,
                    ],
                ],
            ],
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'remove_exclusion'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'path' => [
                        'type'     => 'string',
                        'required' => true,
                    ],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/exclusions/toggle', [
            [
                'methods'             => 'POST',
                'callback'            => [$this, 'toggle_exclusion'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [
                    'path'    => [
                        'type'     => 'string',
                        'required' => true,
                    ],
                    'enabled' => [
                        'type'     => 'boolean',
                        'required' => true,
                    ],
                ],
            ],
        ]);

        register_rest_route($ns, '/scanner/exclusions/observed', [
            [
                'methods'             => 'DELETE',
                'callback'            => [$this, 'forget_observed'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);
    }

    /**
     * Only administrators.
     *
     * @return bool True when the current user may manage this.
     * @since  3.7.1
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * What the page shows.
     *
     * @return \WP_REST_Response The page's data.
     * @since  3.7.1
     */
    public function get_exclusions(): \WP_REST_Response
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();
        $entries = ScanExclusions::entries();
        $active = [];

        foreach ($entries as $entry) {
            if ($entry['enabled']) {
                $active[] = $entry['path'];
            }
        }

        $presets = [];

        foreach (ScanExclusions::presets() as $preset) {
            $path = ScanExclusions::normalise_path((string) ($preset['path'] ?? ''));

            if ('' === $path) {
                continue;
            }

            $presets[] = [
                'id'      => (string) ($preset['id'] ?? $path),
                'label'   => (string) ($preset['label'] ?? $path),
                'path'    => $path,
                'detail'  => (string) ($preset['detail'] ?? ''),
                'enabled' => in_array($path, $active, true),
            ];
        }

        return new \WP_REST_Response([
            'entries'           => $this->present_entries($entries),
            'observed'          => $this->observed(),
            'presets'           => $presets,
            'always'            => ScanExclusions::always(),
            'recording_enabled' => ($settings['scanner_exclusion_hints'] ?? true) !== false,
            'scanner_enabled'   => $app->is_module_enabled('file_scanner'),
        ], 200);
    }

    /**
     * Put a path on the list.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response|\WP_Error The result.
     * @since  3.7.1
     */
    public function add_exclusion(\WP_REST_Request $request)
    {
        $path = ScanExclusions::normalise_path((string) $request->get_param('path'));

        if ('' === $path) {
            return new \WP_Error(
                'f12_invalid_path',
                __('That is not a path inside this installation.', 'forge12-security'),
                ['status' => 400]
            );
        }

        $entries = ScanExclusions::entries();

        if (count($entries) >= ScanExclusions::MAX_ENTRIES) {
            return new \WP_Error(
                'f12_too_many',
                sprintf(
                    /* translators: %d: maximum number of entries */
                    _n('The list holds at most %d path. Remove it before adding another.', 'The list holds at most %d paths. Remove one before adding another — and a list that long is usually several entries that could be one directory.', ScanExclusions::MAX_ENTRIES, 'forge12-security'),
                    ScanExclusions::MAX_ENTRIES
                ),
                ['status' => 400]
            );
        }

        $source = (string) ($request->get_param('source') ?: ScanExclusions::SOURCE_MANUAL);
        $label = sanitize_text_field((string) $request->get_param('label'));

        ScanExclusions::add($path, $source, $label);

        do_action(
            'forge12_security/log',
            'scan_exclusion_added',
            sprintf(
                /* translators: %s: excluded path */
                __('A path was excluded from the file checks: %s. Files there are still walked, but nothing judges them.', 'forge12-security'),
                $path
            ),
            'info',
            ['path' => $path, 'source' => $source]
        );

        return $this->get_exclusions();
    }

    /**
     * Take a path off the list.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response The result.
     * @since  3.7.1
     */
    public function remove_exclusion(\WP_REST_Request $request): \WP_REST_Response
    {
        $path = ScanExclusions::normalise_path((string) $request->get_param('path'));

        if ('' !== $path && ScanExclusions::remove($path)) {
            do_action(
                'forge12_security/log',
                'scan_exclusion_removed',
                sprintf(
                    /* translators: %s: path that is judged again */
                    __('A path is judged by the file checks again: %s', 'forge12-security'),
                    $path
                ),
                'info',
                ['path' => $path]
            );
        }

        return $this->get_exclusions();
    }

    /**
     * Switch one entry on or off.
     *
     * @param \WP_REST_Request $request The REST request.
     * @return \WP_REST_Response The result.
     * @since  3.7.1
     */
    public function toggle_exclusion(\WP_REST_Request $request): \WP_REST_Response
    {
        $path = ScanExclusions::normalise_path((string) $request->get_param('path'));
        $enabled = (bool) $request->get_param('enabled');

        if ('' !== $path) {
            ScanExclusions::set_enabled($path, $enabled);

            do_action(
                'forge12_security/log',
                $enabled ? 'scan_exclusion_added' : 'scan_exclusion_removed',
                $enabled
                    ? sprintf(
                        /* translators: %s: excluded path */
                        __('An exclusion is in force again: %s', 'forge12-security'),
                        $path
                    )
                    : sprintf(
                        /* translators: %s: path that is judged again */
                        __('An exclusion was switched off, so the path is judged again: %s', 'forge12-security'),
                        $path
                    ),
                'info',
                ['path' => $path]
            );
        }

        return $this->get_exclusions();
    }

    /**
     * Forget what the scans recorded.
     *
     * @return \WP_REST_Response The result.
     * @since  3.7.1
     */
    public function forget_observed(): \WP_REST_Response
    {
        $extension = $this->hints();
        $count = $extension ? $extension->forget() : 0;

        $response = $this->get_exclusions();
        $data = $response->get_data();
        $data['message'] = sprintf(
            /* translators: %d: number of places forgotten */
            _n(
                '%d place forgotten. The next scan starts the count again.',
                '%d places forgotten. The next scan starts the count again.',
                $count,
                'forge12-security'
            ),
            $count
        );
        $response->set_data($data);

        return $response;
    }

    /**
     * The entries, with the dates in the shape the interface prints.
     *
     * @param array $entries The raw entries.
     * @return array<int, array<string, mixed>> The presented entries.
     * @since  3.7.1
     */
    private function present_entries(array $entries): array
    {
        $out = [];

        foreach ($entries as $entry) {
            $out[] = [
                'path'    => $entry['path'],
                'enabled' => $entry['enabled'],
                'source'  => $entry['source'],
                'label'   => $entry['label'],
                'added'   => $entry['added'],
            ];
        }

        return $out;
    }

    /**
     * What the scans have recorded, most recently reported first.
     *
     * @return array<int, array<string, mixed>> The recorded places.
     * @since  3.7.1
     */
    private function observed(): array
    {
        $extension = $this->hints();

        return $extension ? $extension->hints() : [];
    }

    /**
     * The recorder, if the scanner controller has it.
     *
     * @return Extension_Scanner_ExclusionHints|null The extension.
     * @since  3.7.1
     */
    private function hints(): ?Extension_Scanner_ExclusionHints
    {
        $controller = Forge12_Security::getInstance()->get_controller(ControllerScanner::class);
        $extension = $controller ? $controller->get_extension('exclusion_hints') : null;

        return $extension instanceof Extension_Scanner_ExclusionHints ? $extension : null;
    }
}

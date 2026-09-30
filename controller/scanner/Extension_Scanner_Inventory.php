<?php
/**
 * @package Forge12Security
 * @since   3.3.22
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\PathMap;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_FileInventory;

/**
 * Keeps the list of files that belong to this installation.
 *
 * The question "is this file new?" was answered by comparing its modification
 * time against a stored moment. Both halves of that were wrong. A modification
 * time is writable, so `touch -r wp-load.php shell.php` makes a dropped file as
 * old as WordPress itself. And the moment it was compared against was moved to
 * *now* by every plugin update, every activation and every theme switch — so a
 * backdoor dropped on Monday stopped being new the moment anything was updated
 * on Tuesday. On a site that updates regularly the window was almost always
 * already shut.
 *
 * This class turns the question round. A file is new when it is not on the
 * list, and the list grows only by what actually installs files: a scan writing
 * down what it walked, an update writing down what it unpacked. Nothing about
 * it moves with the clock, and nothing an attacker can write to a file changes
 * the answer.
 *
 * **What it cannot do**, stated here rather than discovered later: the list is
 * first written from what is on disk when a scan completes. An installation
 * that was already compromised records the intruder as one of its own. That is
 * true of every baseline ever built, including the one this replaces — the
 * difference is that this one then stops drifting, so anything arriving
 * afterwards stands out permanently rather than until the next update.
 *
 * @since 3.3.22
 */
class Extension_Scanner_Inventory extends BaseControllerComponent
{
    /**
     * Most files to walk when recording one directory tree.
     *
     * An update hook runs inside somebody's admin request. A plugin with more
     * PHP files than this is not a plugin, and a runaway walk would turn an
     * update into a timeout.
     *
     * @since 3.3.22
     */
    private const MAX_TREE_FILES = 20000;

    /**
     * Paths already on the list, loaded once per request.
     *
     * A scan asks about every file it walks. Asking the database each time
     * turned one query into fourteen thousand.
     *
     * @var array<string, true>|null
     */
    private ?array $known = null;

    /**
     * Whether the list has anything on it, cached for this request.
     *
     * @var bool|null
     */
    private ?bool $ready = null;

    /**
     * Record what an update or an activation just installed.
     *
     * @return void
     * @since  3.3.22
     */
    public function on_init(): void
    {
        add_action('upgrader_process_complete', [$this, 'record_upgrade'], 10, 2);
        add_action('activated_plugin', [$this, 'record_activated_plugin'], 10, 1);
        add_action('switch_theme', [$this, 'record_active_theme'], 10, 0);
    }

    /**
     * The inventory model.
     *
     * @return Model_FileInventory The model.
     * @since  3.3.22
     */
    public function model(): Model_FileInventory
    {
        return new Model_FileInventory(Forge12_Security::getInstance());
    }

    /**
     * Has anything ever been written down?
     *
     * Callers must ask this before trusting knows(), because "not on the list"
     * and "there is no list" are the same answer to a different question. An
     * installation that has never completed a scan would otherwise treat every
     * file it owns as an intruder.
     *
     * @return bool True when the list exists and has entries.
     * @since  3.3.22
     */
    public function is_ready(): bool
    {
        if (null === $this->ready) {
            $this->ready = $this->model()->is_ready();
        }

        return $this->ready;
    }

    /**
     * Does this installation know about this file?
     *
     * @param string $relative_path ABSPATH-relative path.
     * @return bool True when the file is on the list.
     * @since  3.3.22
     */
    public function knows(string $relative_path): bool
    {
        $relative_path = self::normalise($relative_path);

        if (null !== $this->known) {
            return isset($this->known[$relative_path]);
        }

        return $this->model()->knows($relative_path);
    }

    /**
     * Load the whole list into memory for the rest of this request.
     *
     * Called by the scan, which is about to ask about every file it walks.
     *
     * @return void
     * @since  3.3.22
     */
    public function preload(): void
    {
        if (null === $this->known) {
            $this->known = $this->model()->known_paths();
            $this->ready = !empty($this->known);
        }
    }

    /**
     * Forget what was loaded, so the next question hits the database again.
     *
     * @return void
     * @since  3.3.22
     */
    public function reset(): void
    {
        $this->known = null;
        $this->ready = null;
    }

    /**
     * Write files onto the list.
     *
     * @param array<int, string> $absolute_paths Absolute paths to record.
     * @param string             $source         What installed them.
     * @return int How many were added.
     * @since  3.3.22
     */
    public function remember(array $absolute_paths, string $source = 'scan'): int
    {
        $files = [];

        foreach ($absolute_paths as $absolute_path) {
            if (!is_string($absolute_path) || !is_file($absolute_path)) {
                continue;
            }

            $relative = self::relative($absolute_path);

            if ('' === $relative) {
                continue;
            }

            $files[] = [
                'path' => $relative,
                'hash' => (string) @md5_file($absolute_path),
                'size' => (int) @filesize($absolute_path),
            ];

            if (null !== $this->known) {
                $this->known[$relative] = true;
            }
        }

        if (empty($files)) {
            return 0;
        }

        $added = $this->model()->remember($files, $source);

        if ($added > 0) {
            $this->ready = true;
        }

        return $added;
    }

    /**
     * Record every PHP file under one directory.
     *
     * This is what replaces moving the baseline forward. An update used to say
     * "everything older than now belongs here", which covered the whole
     * installation including whatever else had been dropped into it. This says
     * "these particular files belong here", which covers exactly what was
     * installed.
     *
     * @param string $directory Absolute directory path.
     * @param string $source    What installed the files.
     * @return int How many files were added to the list.
     * @since  3.3.22
     */
    public function record_tree(string $directory, string $source = 'update'): int
    {
        if ('' === $directory || !is_dir($directory)) {
            return 0;
        }

        // Only worth doing once there is a list. Before that the timestamp
        // baseline is still the thing being consulted, and recording one
        // plugin's files would make the list "ready" while describing a
        // fraction of the installation — every other file would read as new.
        if (!$this->is_ready()) {
            return 0;
        }

        $paths = [];

        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($directory, \RecursiveDirectoryIterator::SKIP_DOTS)
            );

            foreach ($iterator as $file_info) {
                if (!$file_info->isFile() || 'php' !== strtolower($file_info->getExtension())) {
                    continue;
                }

                $paths[] = $file_info->getPathname();

                if (count($paths) >= self::MAX_TREE_FILES) {
                    break;
                }
            }
        } catch (\Throwable $e) {
            return 0;
        }

        // An update replaces files that are already on the list, so their
        // recorded hash has to keep up — otherwise every updated plugin file
        // would read as "known path, changed content" for ever after.
        $recorded = 0;
        $model = $this->model();

        foreach ($paths as $path) {
            $relative = self::relative($path);

            if ('' === $relative) {
                continue;
            }

            $model->remember_one($relative, (string) @md5_file($path), (int) @filesize($path), $source);

            if (null !== $this->known) {
                $this->known[$relative] = true;
            }

            $recorded++;
        }

        return $recorded;
    }

    /**
     * Record whatever WordPress just finished installing.
     *
     * @param mixed $upgrader   The upgrader instance. Unused.
     * @param array $hook_extra What was installed.
     * @return void
     * @since  3.3.22
     */
    public function record_upgrade($upgrader = null, $hook_extra = []): void
    {
        $hook_extra = (array) $hook_extra;
        $type = (string) ($hook_extra['type'] ?? '');

        if ('plugin' === $type) {
            $plugins = (array) ($hook_extra['plugins'] ?? []);

            if (!empty($hook_extra['plugin'])) {
                $plugins[] = (string) $hook_extra['plugin'];
            }

            foreach (array_unique($plugins) as $basename) {
                $this->record_plugin((string) $basename);
            }

            return;
        }

        if ('theme' === $type) {
            $themes = (array) ($hook_extra['themes'] ?? []);

            if (!empty($hook_extra['theme'])) {
                $themes[] = (string) $hook_extra['theme'];
            }

            foreach (array_unique($themes) as $slug) {
                $this->record_theme((string) $slug);
            }

            return;
        }

        if ('core' === $type) {
            $this->record_tree(PathMap::abspath() . 'wp-admin', 'core-update');
            $this->record_tree(PathMap::abspath() . 'wp-includes', 'core-update');
            $this->remember((array) glob(PathMap::abspath() . '*.php'), 'core-update');
        }
    }

    /**
     * Record a plugin's files when it is activated.
     *
     * @param string $plugin Plugin basename, e.g. "akismet/akismet.php".
     * @return void
     * @since  3.3.22
     */
    public function record_activated_plugin(string $plugin = ''): void
    {
        $this->record_plugin($plugin, 'activation');
    }

    /**
     * Record the theme that has just been switched to.
     *
     * @return void
     * @since  3.3.22
     */
    public function record_active_theme(): void
    {
        $theme = wp_get_theme();

        if ($theme->exists()) {
            $this->record_tree($theme->get_stylesheet_directory(), 'activation');
        }
    }

    /**
     * Record one plugin by basename.
     *
     * @param string $basename Plugin basename.
     * @param string $source   What installed it.
     * @return void
     * @since  3.3.22
     */
    private function record_plugin(string $basename, string $source = 'update'): void
    {
        $basename = ltrim(str_replace('\\', '/', $basename), '/');

        if ('' === $basename) {
            return;
        }

        $plugins_dir = PathMap::plugins_dir();
        $slug = strtok($basename, '/');

        // A single-file plugin has no directory of its own.
        if (false === strpos($basename, '/')) {
            $this->remember([$plugins_dir . '/' . $basename], $source);

            return;
        }

        $this->record_tree($plugins_dir . '/' . $slug, $source);
    }

    /**
     * Record one theme by slug.
     *
     * @param string $slug   Theme slug.
     * @param string $source What installed it.
     * @return void
     * @since  3.3.22
     */
    private function record_theme(string $slug, string $source = 'update'): void
    {
        $slug = trim(str_replace('\\', '/', $slug), '/');

        if ('' === $slug) {
            return;
        }

        $this->record_tree(get_theme_root() . '/' . $slug, $source);
    }

    /**
     * An absolute path as this installation refers to it.
     *
     * @param string $absolute_path Absolute path.
     * @return string ABSPATH-relative path, or '' when it lies outside.
     * @since  3.3.22
     */
    public static function relative(string $absolute_path): string
    {
        $relative = PathMap::to_relative(self::normalise($absolute_path));

        // to_relative() hands back what it could not place, and the contract
        // here is an empty string for that. Anything still absolute belongs to
        // no root of this installation.
        return PathMap::is_absolute($relative) ? '' : $relative;
    }

    /**
     * Forward slashes, no leading slash.
     *
     * @param string $path Any path.
     * @return string The normalised path.
     * @since  3.3.22
     */
    private static function normalise(string $path): string
    {
        return str_replace('\\', '/', $path);
    }
}

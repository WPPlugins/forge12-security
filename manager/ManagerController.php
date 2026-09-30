<?php
/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Manager;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseController;
use Forge12\Security\Core\BaseManager;

/**
 * Controller manager that discovers, instantiates, and provides access to controller classes.
 *
 * Scans the controller directory for files matching the Controller naming convention
 * and creates instances via the factory method.
 *
 * @since 1.0.0
 */
class ManagerController extends BaseManager
{
    /**
     * Get the directories to scan for controller files.
     *
     * @return array List of directory paths.
     */
    protected function get_directory(): array
    {
        return apply_filters('forge12_security/controller/path', [dirname(__FILE__, 2) . '/controller']);
    }

    /**
     * Get the namespace prefix used to resolve controller class names.
     *
     * @return string The fully qualified namespace prefix for controllers.
     */
    protected function get_namespace_prefix(): string
    {
        return 'Forge12\Security\Controller\Controller';
    }

    /**
     * Get the regex patterns used to match controller file names.
     *
     * @return array List of regex patterns for file discovery.
     */
    protected function get_file_regex(): array
    {
        return apply_filters('forge12_security/controller/regex/', ['!Controller([a-zA-Z_0-9]+)\.php!']);
    }

    /**
     * Create a new controller instance by class name.
     *
     * @param string $class  The fully qualified class name.
     * @param array  $params Optional constructor parameters.
     * @return BaseController|null The controller instance.
     * @throws \RuntimeException If the class does not exist.
     */
    public function factory(string $class, array $params = []): ?BaseController
    {
        if (class_exists($class)) {
            return new $class($this->Controller, $params);
        }

        throw new \RuntimeException(sprintf("Class %s does not exist.", esc_attr($class)));
    }
}

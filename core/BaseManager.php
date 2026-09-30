<?php

/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Abstract base manager responsible for discovering and managing components.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
abstract class BaseManager extends BaseController
{
    private array $components = [];

    /**
     * Return the directories to scan for component files.
     *
     * @return array List of directory paths.
     * @since 1.0.0
     */
    abstract protected function get_directory(): array;

    /**
     * Return the namespace prefix used to resolve component class names.
     *
     * @return string The namespace prefix.
     * @since 1.0.0
     */
    abstract protected function get_namespace_prefix(): string;

    /**
     * Return the regex patterns used to match component file names.
     *
     * @return array List of regex pattern strings.
     * @since 1.0.0
     */
    abstract protected function get_file_regex(): array;

    /**
     * Initialize the manager by loading all components from configured directories.
     *
     * @return void
     * @since 1.0.0
     */
    protected function on_init(): void
    {
        $this->load_components();
    }

    /**
     * Register a component if it has not already been added.
     *
     * @param Component $component The component to register.
     * @return void
     * @since 1.0.0
     */
    protected function add_component(Component $component): void
    {
        if (!isset($this->components[$component->get_name()])) {
            require_once($component->get_path());
            $this->components[$component->get_name()] = $component;
        }
    }

    /**
     * Retrieve a registered component by name.
     *
     * @param string $name The fully qualified component class name.
     * @return Component The requested component.
     * @throws \RuntimeException If the component does not exist.
     * @since 1.0.0
     */
    public function get_component(string $name): Component
    {
        if (!$this->has_component($name)) {
            throw new \RuntimeException(sprintf("Component '%s' does not exist", esc_attr($name)));
        }

        return $this->components[$name];
    }

    /**
     * Retrieve all registered components.
     *
     * @return array Associative array of component name to Component instance.
     * @since 1.0.0
     */
    public function get_components(): array
    {
        return $this->components;
    }

    /**
     * Check whether a component is registered and its class exists.
     *
     * @param string $name The fully qualified component class name.
     * @return bool True if the component is registered and the class exists.
     * @since 1.0.0
     */
    public function has_component(string $name): bool
    {
        if (!class_exists($name) || !isset($this->components[$name])) {
            return false;
        }

        return true;
    }

    /**
     * Retrieve the instantiated object from a registered component.
     *
     * @param string $class  The fully qualified class name.
     * @param array  $params Optional parameters (unused in base implementation).
     * @return BaseModel|BaseObject|null The component object or null.
     * @throws \RuntimeException If the component class is not loaded.
     * @since 1.0.0
     */
    public function get(string $class, array $params = []): null|BaseModel|BaseObject
    {
        $Component = $this->get_component($class);

        if (!$Component->has_object()) {
            throw new \RuntimeException(sprintf("Class %s not loaded", esc_attr($class)));
        }

        $object = $Component->get_object();

        if ($object->is_type(BaseObject::class)) {
            return $object;
        }

        return null;
    }

    /**
     * Create and return a new instance of the specified component class.
     *
     * @param string $class  The fully qualified class name.
     * @param array  $params Optional construction parameters.
     * @return object|null The newly created object or null.
     * @since 1.0.0
     */
    abstract public function factory(string $class, array $params = []): ?object;

    private function load_components(): void
    {
        $directories = $this->get_directory();

        foreach ($directories as $directory) {
            $this->load_components_from_directory($directory);
        }
    }

    private function load_components_from_directory(string $directory): void
    {
        if (!is_dir($directory)) {
            $this->Controller->error(sprintf("Directory not found %s", $directory));
            return;
        }

        $handle = opendir($directory);

        if (!$handle) {
            $this->Controller->error(sprintf("Could not open directory %s", $directory));
            return;
        }

        while (false !== ($entry = readdir($handle))) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $path = $directory . '/' . $entry;

            if (is_dir($path)) {
                $this->load_components_from_directory($path);
                continue;
            }

            $regex = $this->get_file_regex();

            if (empty($regex) || !is_array($regex)) {
                continue;
            }

            foreach ($regex as $regex_item) {
                if (!preg_match($regex_item, $entry, $matches)) {
                    continue;
                }

                if (!isset($matches[1])) {
                    continue;
                }

                $name = $this->get_namespace_prefix() . $matches[1];
                $this->add_component(new Component($name, $path));
            }
        }

        closedir($handle);
    }
}

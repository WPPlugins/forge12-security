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
 * Represents a loadable component with a class name, file path, and optional object instance.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
class Component extends BaseObject
{
    protected string $name;
    protected string $path;
    protected ?BaseObject $object = null;

    /**
     * Initialize the component with its class name, file path, and optional object.
     *
     * @param string          $name   The fully qualified class name.
     * @param string          $path   The absolute file path to the component.
     * @param BaseObject|null $object An optional pre-instantiated object.
     * @since 1.0.0
     */
    public function __construct(string $name, string $path, ?BaseObject $object = null)
    {
        parent::__construct();
        $this->name = $name;
        $this->path = $path;
        $this->object = $object;
    }

    /**
     * Retrieve the component class name.
     *
     * @return string The fully qualified class name.
     * @since 1.0.0
     */
    public function get_name(): string
    {
        return $this->name;
    }

    /**
     * Retrieve the component file path.
     *
     * @return string The absolute file path.
     * @since 1.0.0
     */
    public function get_path(): string
    {
        return $this->path;
    }

    /**
     * Load the component file via require_once.
     *
     * @return void
     * @since 1.0.0
     */
    public function load(): void
    {
        if (!empty($this->path)) {
            require_once($this->path);
        }
    }

    /**
     * Retrieve the stored object instance.
     *
     * @return BaseObject|null The object instance or null.
     * @since 1.0.0
     */
    public function get_object(): ?BaseObject
    {
        return $this->object;
    }

    /**
     * Store an object instance for this component.
     *
     * @param BaseObject $object The object to associate with this component.
     * @return void
     * @since 1.0.0
     */
    public function set_object(BaseObject $object): void
    {
        $this->object = $object;
    }

    /**
     * Check whether this component has an associated object instance.
     *
     * @return bool True if an object is set.
     * @since 1.0.0
     */
    public function has_object(): bool
    {
        return null !== $this->object;
    }
}

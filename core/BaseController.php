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
 * Abstract base controller providing property management and application access.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
abstract class BaseController extends BaseObject
{
    protected string $name = '';
    protected string $id = '';
    protected ?BaseApp $Controller;
    protected array $properties = [];
    protected array $extensions = [];

    /**
     * Initialize the controller with the parent application and optional parameters.
     *
     * @param BaseApp $Controller The parent application instance.
     * @param array   $params     Optional key-value pairs to set as properties.
     * @since 1.0.0
     */
    public function __construct(BaseApp $Controller, array $params = [])
    {
        parent::__construct();

        $this->set_params($params);
        $this->Controller = $Controller;
        $this->on_init();
    }

    /**
     * Retrieve the parent application instance.
     *
     * @return BaseApp The application instance.
     * @since 1.0.0
     */
    public function get_app(): BaseApp
    {
        return $this->Controller;
    }

    /**
     * Retrieve a manager from the parent application by name.
     *
     * @param string $name The manager identifier.
     * @return BaseManager The requested manager instance.
     * @since 1.0.0
     */
    public function get_manager(string $name): BaseManager
    {
        return $this->Controller->get_manager($name);
    }

    private function set_params(array $params): void
    {
        foreach ($params as $key => $value) {
            $this->set_property_value($key, $value);
        }
    }

    /**
     * Set a property value on this controller.
     *
     * @param string $name  The property name.
     * @param mixed  $value The value to assign.
     * @return void
     * @since 1.0.0
     */
    public function set_property_value(string $name, mixed $value): void
    {
        if (property_exists($this, $name)) {
            $this->{$name} = $value;
        } else {
            $this->properties[$name] = $value;
        }
    }

    /**
     * Retrieve a property value by name with a default fallback.
     *
     * @param string $name    The property name.
     * @param string $default The default value if the property is not set.
     * @return mixed The property value or the default.
     * @since 1.0.0
     */
    public function get_property_value(string $name, string $default = ''): mixed
    {
        if (property_exists($this, $name) && isset($this->{$name})) {
            return $this->{$name};
        }

        if (isset($this->properties[$name])) {
            return $this->properties[$name];
        }

        return $default;
    }

    /**
     * Check whether a property exists and is non-empty.
     *
     * @param string $name The property name.
     * @return bool True if the property exists and is not empty.
     * @since 1.0.0
     */
    public function has_property(string $name): bool
    {
        return (property_exists($this, $name) && !empty($this->{$name})) || !empty($this->properties[$name]);
    }

    /**
     * Retrieve all object properties as an associative array.
     *
     * @return array All public/protected/private properties and their values.
     * @since 1.0.0
     */
    public function get_properties(): array
    {
        return get_object_vars($this);
    }

    /**
     * Retrieve the controller name.
     *
     * @return string The controller name.
     * @since 1.0.0
     */
    public function get_name(): string
    {
        return $this->name;
    }

    /**
     * Retrieve the controller identifier.
     *
     * @return string The controller ID.
     * @since 1.0.0
     */
    public function get_id(): string
    {
        return $this->id;
    }

    /**
     * Register an extension on this controller.
     *
     * @param string                  $key The extension key.
     * @param BaseControllerComponent $ext The extension instance.
     * @return void
     * @since 1.0.1
     */
    public function add_extension(string $key, BaseControllerComponent $ext): void
    {
        $this->extensions[$key] = $ext;
    }

    /**
     * Retrieve a registered extension by name.
     *
     * @param string $name The extension key.
     * @return object|null The extension instance or null if not found.
     * @since 1.0.1
     */
    public function get_extension(string $name): ?object
    {
        return $this->extensions[$name] ?? null;
    }

    /**
     * Perform controller-specific initialization. Called during construction.
     *
     * @return void
     * @since 1.0.0
     */
    abstract protected function on_init(): void;
}

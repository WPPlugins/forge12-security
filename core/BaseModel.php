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
 * Abstract base model providing CRUD operations against a WordPress database table.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
abstract class BaseModel extends BaseObject
{
    protected int $id = 0;
    protected array $properties = [];
    protected \wpdb $Database;
    protected ?BaseApp $Controller;

    private function sanitize_column_name(string $name): string
    {
        return preg_replace('/[^a-zA-Z0-9_]/', '', $name);
    }

    /**
     * Initialize the model with the application instance and optional parameters.
     *
     * @param BaseApp $Controller The parent application instance.
     * @param array   $params     Optional key-value pairs to populate model properties.
     * @since 1.0.0
     */
    public function __construct(BaseApp $Controller, array $params = [])
    {
        parent::__construct();
        $this->Controller = $Controller;

        global $wpdb;

        if (null === $wpdb) {
            $Controller->error("WPDB not found.");
            wp_die(esc_html__('Database connection not available.', 'forge12-security'), 'Database Error', ['response' => 500]);
        }
        $this->Database = $wpdb;

        $this->set_params($params);
    }

    /**
     * Count rows in the model table, optionally filtered by conditions.
     *
     * @param array $params Optional associative array of column-value conditions.
     * @return int The number of matching rows.
     * @since 1.0.0
     */
    public function get_count(array $params = []): int
    {
        $table_name = $this->get_table_name();

        if (empty($params)) {
            $result = $this->Database->get_var("SELECT COUNT(*) FROM `$table_name`");
        } else {
            $conditions = [];
            $values = [];
            foreach ($params as $key => $value) {
                $col = $this->sanitize_column_name($key);
                $conditions[] = "`$col` = %s";
                $values[] = $value;
            }
            $result = $this->Database->get_var(
                $this->Database->prepare(
                    "SELECT COUNT(*) FROM `$table_name` WHERE " . implode(' AND ', $conditions),
                    ...$values
                )
            );
        }

        return (int)$result;
    }

    private function set_params(array $params): void
    {
        foreach ($params as $key => $value) {
            $this->set_property_value($key, $value);
        }
    }

    /**
     * Set a property value on this model.
     *
     * @param string $name  The property name.
     * @param mixed  $value The value to assign.
     * @return void
     * @since 1.0.0
     */
    public function set_property_value(string $name, mixed $value): void
    {
        if (!property_exists($this, $name)) {
            $this->properties[$name] = $value;
            return;
        }

        // A NULL from the database must not reach a property that is not typed
        // to hold one. Several tables here are written by one plugin and read
        // by the other, each declaring only the columns it uses, so a column
        // one side never fills arrives as NULL on the other. Assigning it is a
        // TypeError, and these models are hydrated inside a scan: one such row
        // ended the whole run, six of nine steps unreached, while the screen
        // said "completed". The declared type is the model's own statement that
        // it does not hold null, so the default it declared is what it gets.
        if (null === $value && !$this->property_accepts_null($name)) {
            return;
        }

        $this->{$name} = $value;
    }

    /**
     * Whether a declared property is typed to accept null.
     *
     * Untyped and mixed properties accept anything; a nullable type says so
     * itself. Reflection is cached per class because models are constructed
     * once per row and a scan hydrates thousands.
     *
     * @param string $name The property name.
     * @return bool True when null may be assigned.
     * @since 3.3.14
     */
    private function property_accepts_null(string $name): bool
    {
        static $cache = [];

        $key = static::class . '::' . $name;

        if (isset($cache[$key])) {
            return $cache[$key];
        }

        try {
            $type = (new \ReflectionProperty($this, $name))->getType();
        } catch (\ReflectionException $e) {
            return $cache[$key] = true;
        }

        return $cache[$key] = (null === $type || $type->allowsNull());
    }

    /**
     * Retrieve a property value by name with a default fallback.
     *
     * @param string $name    The property name.
     * @param mixed  $default The default value if the property is not set.
     * @return mixed The property value or the default.
     * @since 1.0.0
     */
    public function get_property_value(string $name, mixed $default = ''): mixed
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
     * Retrieve the model ID.
     *
     * @return int The model ID.
     * @since 1.0.0
     */
    public function get_id(): int
    {
        return $this->id;
    }

    /**
     * Set the model ID.
     *
     * @param int $id The ID to assign.
     * @return void
     * @since 1.0.0
     */
    public function set_id(int $id): void
    {
        $this->id = $id;
    }

    /**
     * Return the database table name for this model.
     *
     * @return string The fully qualified table name.
     * @since 1.0.0
     */
    abstract public function get_table_name(): string;

    /**
     * Find a single record by its ID.
     *
     * @param int $id The record ID.
     * @return BaseModel|null The model instance or null if not found.
     * @since 1.0.0
     */
    public function get_by_id(int $id): ?BaseModel
    {
        $table = $this->get_table_name();

        $results = $this->Database->get_results(
            $this->Database->prepare("SELECT * FROM `$table` WHERE id = %d", $id),
            ARRAY_A
        );

        if (!empty($results) && !empty($results[0])) {
            return new static($this->Controller, $results[0]);
        }

        return null;
    }

    /**
     * Retrieve all records with optional pagination and ordering.
     *
     * @param int    $limit    Maximum number of records to return (-1 for unlimited).
     * @param int    $offset   Number of records to skip.
     * @param string $order_by Column name to order by.
     * @param string $order    Sort direction (ASC or DESC).
     * @return array Array of model instances.
     * @since 1.0.0
     */
    public function get_all(int $limit = -1, int $offset = 0, string $order_by = 'id', string $order = 'DESC'): array
    {
        $table = $this->get_table_name();

        $allowed_orders = ['ASC', 'DESC'];
        $order = in_array(strtoupper($order), $allowed_orders) ? strtoupper($order) : 'DESC';
        $order_by = $this->sanitize_column_name($order_by);

        $sql = "SELECT * FROM `$table` ORDER BY `$order_by` $order";

        if ($limit > 0) {
            $sql .= $this->Database->prepare(" LIMIT %d OFFSET %d", $limit, $offset);
        }

        $rows = $this->Database->get_results($sql, ARRAY_A);

        $results = [];
        foreach ($rows as $row) {
            $results[] = new static($this->Controller, $row);
        }

        return $results;
    }

    /**
     * Update multiple rows matching the given conditions.
     *
     * @param array $params     Associative array of WHERE conditions (column => value).
     * @param array $properties Associative array of SET values (column => value).
     * @return bool True on success, false on failure or empty conditions.
     * @since 1.0.0
     */
    public function bulk_update(array $params, array $properties): bool
    {
        $table = $this->get_table_name();

        $conditions = [];
        $values = [];
        $property = [];

        foreach ($properties as $key => $value) {
            $col = $this->sanitize_column_name($key);
            $property[] = "`$col` = %s";
            $values[] = $value;
        }

        foreach ($params as $key => $value) {
            $col = $this->sanitize_column_name($key);
            $conditions[] = "`$col` = %s";
            $values[] = $value;
        }

        if (empty($conditions)) {
            return false;
        }

        $query = $this->Database->prepare(
            "UPDATE `$table` SET " . implode(",", $property) . " WHERE " . implode(' AND ', $conditions),
            ...$values
        );

        $result = $this->Database->query($query);

        if ($result === false) {
            $this->Controller->error($this->Database->last_error);
            return false;
        }

        return true;
    }

    /**
     * Delete all rows from the model table.
     *
     * @return bool True on success, false on failure.
     * @since 1.0.0
     */
    public function reset_table(): bool
    {
        $table = $this->get_table_name();

        $result = $this->Database->query("DELETE FROM `$table`");

        if ($result === false) {
            $this->Controller->error($this->Database->last_error);
            return false;
        }

        return true;
    }

    /**
     * Delete rows matching the given conditions.
     *
     * @param array $params Associative array of WHERE conditions (column => value).
     * @return bool True on success, false on failure or empty conditions.
     * @since 1.0.0
     */
    public function delete_by(array $params): bool
    {
        $table = $this->get_table_name();

        $conditions = [];
        $values = [];
        foreach ($params as $key => $value) {
            $col = $this->sanitize_column_name($key);
            $conditions[] = "`$col` = %s";
            $values[] = $value;
        }

        if (empty($conditions)) {
            return false;
        }

        $query = $this->Database->prepare(
            "DELETE FROM `$table` WHERE " . implode(' AND ', $conditions),
            ...$values
        );

        $result = $this->Database->query($query);

        if ($result === false) {
            $this->Controller->error($this->Database->last_error);
            return false;
        }

        return true;
    }

    /**
     * Find a single record matching the given conditions with optional ordering.
     *
     * @param array $params   Associative array of WHERE conditions (column => value).
     * @param array $order_by Optional associative array of column => direction for ordering.
     * @return BaseModel|null The model instance or null if not found.
     * @since 1.0.0
     */
    public function find_one_by(array $params, array $order_by = []): ?BaseModel
    {
        $table = $this->get_table_name();

        $conditions = [];
        $values = [];
        foreach ($params as $key => $value) {
            $col = $this->sanitize_column_name($key);
            $conditions[] = "`$col` = %s";
            $values[] = $value;
        }

        $order_by_query = '';
        if (!empty($order_by)) {
            $order_by_parts = [];
            foreach ($order_by as $field => $direction) {
                $allowed = ['ASC', 'DESC'];
                $dir = in_array(strtoupper($direction), $allowed) ? strtoupper($direction) : 'ASC';
                $col = $this->sanitize_column_name($field);
                $order_by_parts[] = "`$col` $dir";
            }
            $order_by_query = " ORDER BY " . implode(', ', $order_by_parts);
        }

        $query = $this->Database->prepare(
            "SELECT * FROM `$table` WHERE " . implode(' AND ', $conditions) . $order_by_query . " LIMIT 1",
            $values
        );

        $results = $this->Database->get_results($query, ARRAY_A);

        if (!empty($results)) {
            return new static($this->Controller, $results[0]);
        }

        return null;
    }

    /**
     * Find records matching the given conditions with optional pagination.
     *
     * @param array $params     Associative array of WHERE conditions (column => value or array of values for IN).
     * @param int   $chunk_size Maximum number of records to return (-1 for unlimited).
     * @param int   $offset     Number of records to skip.
     * @return array Array of model instances.
     * @since 1.0.0
     */
    public function find(array $params, int $chunk_size = -1, int $offset = 0): array
    {
        $table = $this->get_table_name();

        $conditions = [];
        $values = [];

        foreach ($params as $key => $value) {
            $col = $this->sanitize_column_name($key);
            if (is_array($value)) {
                $placeholders = array_fill(0, count($value), '%s');
                $conditions[] = "`$col` IN (" . implode(',', $placeholders) . ")";
                $values = array_merge($values, $value);
            } else {
                $conditions[] = "`$col` = %s";
                $values[] = $value;
            }
        }

        $sql = "SELECT * FROM `$table` WHERE " . implode(' AND ', $conditions);

        if ($chunk_size > 0) {
            $sql .= ' LIMIT %d OFFSET %d';
            $values[] = $chunk_size;
            $values[] = $offset;
        }

        $query = $this->Database->prepare($sql, $values);

        $rows = $this->Database->get_results($query, ARRAY_A);

        $results = [];
        foreach ($rows as $row) {
            $results[] = new static($this->Controller, $row);
        }

        return $results;
    }

    /**
     * Determine whether this model represents an existing record (update) or a new one (insert).
     *
     * @return bool True if the model has a non-zero ID.
     * @since 1.0.0
     */
    protected function is_update(): bool
    {
        return $this->get_id() !== 0;
    }

    /**
     * Update the existing record in the database.
     *
     * @return mixed Implementation-specific result.
     * @since 1.0.0
     */
    abstract protected function update(): mixed;

    /**
     * Insert a new record into the database.
     *
     * @return mixed Implementation-specific result.
     * @since 1.0.0
     */
    abstract protected function insert(): mixed;

    /**
     * Persist the model by inserting or updating depending on whether an ID exists.
     *
     * @return mixed The result of the insert or update operation.
     * @since 1.0.0
     */
    public function save(): mixed
    {
        if ($this->is_update()) {
            return $this->update();
        } else {
            $result = $this->insert();

            if ($result) {
                $this->set_id($this->Database->insert_id);
            } else {
                $this->Controller->error($this->Database->last_error);
            }

            return $result;
        }
    }
}

<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Model;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseModel;

/**
 * Represents a firewall rule entry for request filtering and access control.
 *
 * @package Forge12Security
 * @since   3.0.0
 */
class Model_FirewallRule extends BaseModel
{
    protected string $rule_name = '';
    protected string $pattern = '';
    protected string $target = 'all';
    protected string $action = 'block';
    protected int $priority = 10;
    protected int $is_enabled = 1;
    protected string $rule_group = 'custom';
    protected int $hit_count = 0;
    protected int $score = 100;
    protected string $category = 'general';
    protected string $created_at = '';
    protected string $updated_at = '';

    /**
     * Get the database table name for firewall rules.
     *
     * @return string Fully prefixed table name.
     * @since  3.0.0
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_firewall_rules';
    }

    /**
     * Update an existing firewall rule record in the database.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  3.0.0
     */
    protected function update(): mixed
    {
        return $this->Database->update(
            $this->get_table_name(),
            [
                'rule_name'  => $this->rule_name,
                'pattern'    => $this->pattern,
                'target'     => $this->target,
                'action'     => $this->action,
                'priority'   => $this->priority,
                'is_enabled' => $this->is_enabled,
                'rule_group' => $this->rule_group,
                'hit_count'  => $this->hit_count,
                'score'      => $this->score,
                'category'   => $this->category,
                'updated_at' => current_time('mysql', true),
            ],
            ['id' => $this->id],
            ['%s', '%s', '%s', '%s', '%d', '%d', '%s', '%d', '%d', '%s', '%s'],
            ['%d']
        );
    }

    /**
     * Insert a new firewall rule record into the database.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  3.0.0
     */
    protected function insert(): mixed
    {
        $now = current_time('mysql', true);

        return $this->Database->insert(
            $this->get_table_name(),
            [
                'rule_name'  => $this->rule_name,
                'pattern'    => $this->pattern,
                'target'     => $this->target,
                'action'     => $this->action,
                'priority'   => $this->priority,
                'is_enabled' => $this->is_enabled,
                'rule_group' => $this->rule_group,
                'hit_count'  => $this->hit_count,
                'score'      => $this->score,
                'category'   => $this->category,
                'created_at' => $now,
                'updated_at' => $now,
            ],
            ['%s', '%s', '%s', '%s', '%d', '%d', '%s', '%d', '%d', '%s', '%s', '%s']
        );
    }

    /**
     * Which group wins when several rows carry the same rule name.
     *
     * Lower wins. A rule the operator wrote comes first, then the feed, which
     * exists to carry corrections, then the shipped default it corrects.
     */
    private const GROUP_RANK = ['feed' => 1, 'default' => 2];

    /**
     * Retrieve the rules the firewall checks, one per rule name, by priority.
     *
     * Until 3.7.12 this returned every enabled row. The signature feed carries
     * the whole default set, so that a corrected pattern reaches installations
     * that shipped the old one, and it was stored next to the defaults instead
     * of in their place. Every rule was then checked twice and its score added
     * twice: rules weighted 50 or 75 as a hint crossed the threshold of 100 on
     * their own, and switching a rule off switched off only one of the copies.
     *
     * So the name decides, not the row. Of the rows sharing a name, the one
     * from the best-ranked group is checked, and none is checked if any of them
     * is switched off, because switching off is always the operator's call.
     *
     * @return array Array of model instances, at most one per rule name.
     * @since  3.0.0
     */
    public function get_enabled_rules(): array
    {
        $table = $this->get_table_name();

        $rows = $this->Database->get_results(
            "SELECT * FROM $table ORDER BY priority ASC, id ASC",
            ARRAY_A
        );

        $results = [];
        foreach (self::effective_rows((array) $rows) as $row) {
            $results[] = new static($this->Controller, $row);
        }

        return $results;
    }

    /**
     * Reduce table rows to the ones that take part in the check.
     *
     * Kept apart from the query so the rule itself can be read in one place:
     * one row per name, the best-ranked group wins, and a name with a switched
     * off row is left out entirely. The order of the input is kept.
     *
     * @param array $rows Table rows as associative arrays, already ordered.
     * @return array The rows that take part, in their original order.
     * @since  3.7.12
     */
    public static function effective_rows(array $rows): array
    {
        $chosen = [];
        $disabled = [];

        foreach ($rows as $index => $row) {
            $name = (string) ($row['rule_name'] ?? '');

            if (empty($row['is_enabled'])) {
                $disabled[$name] = true;
                continue;
            }

            $rank = self::GROUP_RANK[(string) ($row['rule_group'] ?? '')] ?? 0;

            if (!isset($chosen[$name]) || $rank < $chosen[$name]['rank']) {
                $chosen[$name] = ['rank' => $rank, 'index' => $index];
            }
        }

        $keep = [];
        foreach ($chosen as $name => $choice) {
            if (!isset($disabled[$name])) {
                $keep[$choice['index']] = true;
            }
        }

        $result = [];
        foreach ($rows as $index => $row) {
            if (isset($keep[$index])) {
                $result[] = $row;
            }
        }

        return $result;
    }

    /**
     * Whether two rules check the same thing the same way.
     *
     * Priority and bookkeeping are left out: two rows that match the same
     * pattern on the same target with the same weight are the same rule, and
     * a second copy only counts it twice.
     *
     * @param array $a A rule as an associative array.
     * @param array $b Another rule as an associative array.
     * @return bool
     * @since  3.7.12
     */
    public static function same_check(array $a, array $b): bool
    {
        foreach (['pattern', 'target', 'action', 'score', 'category'] as $field) {
            if ((string) ($a[$field] ?? '') !== (string) ($b[$field] ?? '')) {
                return false;
            }
        }

        return true;
    }

    /**
     * Increment the hit count for a specific firewall rule.
     *
     * @param int $id The rule ID to increment.
     * @return void
     * @since  3.0.0
     */
    public function increment_hit_count(int $id): void
    {
        $table = $this->get_table_name();

        $this->Database->query(
            $this->Database->prepare(
                "UPDATE $table SET hit_count = hit_count + 1 WHERE id = %d",
                $id
            )
        );
    }

    /**
     * Retrieve all firewall rules belonging to a specific group.
     *
     * @param string $group The rule group name.
     * @return array Array of model instances matching the group.
     * @since  3.0.0
     */
    public function get_by_group(string $group): array
    {
        $table = $this->get_table_name();

        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT * FROM $table WHERE rule_group = %s",
                $group
            ),
            ARRAY_A
        );

        $results = [];
        foreach ($rows as $row) {
            $results[] = new static($this->Controller, $row);
        }

        return $results;
    }

    /**
     * Get the SQL schema for creating the firewall rules table.
     *
     * @return string The CREATE TABLE SQL statement.
     * @since  3.0.0
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_firewall_rules';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            rule_name varchar(255) NOT NULL,
            pattern text NOT NULL,
            target varchar(50) NOT NULL DEFAULT 'all',
            action varchar(20) NOT NULL DEFAULT 'block',
            priority int NOT NULL DEFAULT 10,
            is_enabled tinyint(1) NOT NULL DEFAULT 1,
            rule_group varchar(50) NOT NULL DEFAULT 'custom',
            hit_count bigint(20) unsigned NOT NULL DEFAULT 0,
            score int NOT NULL DEFAULT 100,
            category varchar(20) NOT NULL DEFAULT 'general',
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            KEY idx_enabled_priority (is_enabled, priority),
            KEY idx_rule_group (rule_group),
            KEY idx_category (category)
        ) $charset_collate;";
    }
}

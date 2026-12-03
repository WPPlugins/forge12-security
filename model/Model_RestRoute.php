<?php
/**
 * @package Forge12Security
 * @since   3.7.0
 */

namespace Forge12\Security\Model;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseModel;

/**
 * One row per REST route an anonymous caller has asked for.
 *
 * "Restrict REST API" is a switch with one position and no way back. It refuses
 * every anonymous request except a handful of hardcoded exceptions, and the
 * operator who turns it on finds out which of their plugins needed the REST API
 * by waiting for something to break — a cookie banner that stops recording
 * consent, a form that stops submitting. The support ticket that prompted this
 * named two routes of Borlabs Cookie, and the only remedy the plugin could
 * offer was a code snippet.
 *
 * The remedy is knowing what is being asked for. This table answers that: one
 * row per route, with counters for how often it was let through and how often
 * it was refused, and a decision the operator can set per route. Aggregated
 * rather than logged per request, for the same reason the crawler statistics
 * are — a busy site makes thousands of REST requests a day across a few dozen
 * distinct routes.
 *
 * No address, no user, no payload. What is stored is the shape of the request,
 * not who made it, which is why the privacy page declares this store as holding
 * no personal data.
 *
 * @package Forge12Security
 * @since   3.7.0
 */
class Model_RestRoute extends BaseModel
{
    /**
     * The route follows whatever the global setting says.
     */
    public const DECISION_DEFAULT = 'default';

    /**
     * Always answered, even with the restriction switched on.
     */
    public const DECISION_ALLOW = 'allow';

    /**
     * Never answered anonymously, even with the restriction switched off.
     */
    public const DECISION_BLOCK = 'block';

    /**
     * How many distinct routes are recorded before recording stops.
     *
     * A ceiling rather than an expectation. Routes are normalised, so an
     * ordinary site settles at a few dozen; a number far above that means
     * something is generating paths rather than calling an API, and the table
     * must not grow with it.
     */
    public const MAX_ROUTES = 500;

    protected string $route = '';
    protected string $rest_namespace = '';
    protected string $decision = self::DECISION_DEFAULT;
    protected int $hits = 0;
    protected int $blocked_hits = 0;
    protected string $first_seen = '';
    protected string $last_seen = '';

    /**
     * Get the database table name for observed REST routes.
     *
     * @return string Fully prefixed table name.
     * @since  3.7.0
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_rest_routes';
    }

    /**
     * Update an existing route row.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  3.7.0
     */
    protected function update(): mixed
    {
        return $this->Database->update(
            $this->get_table_name(),
            [
                'route'          => $this->route,
                'rest_namespace' => $this->rest_namespace,
                'decision'       => $this->decision,
                'hits'           => $this->hits,
                'blocked_hits'   => $this->blocked_hits,
                'last_seen'      => $this->last_seen ?: current_time('mysql', true),
            ],
            ['id' => $this->id],
            ['%s', '%s', '%s', '%d', '%d', '%s'],
            ['%d']
        );
    }

    /**
     * Insert a new route row.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  3.7.0
     */
    protected function insert(): mixed
    {
        $now = current_time('mysql', true);

        return $this->Database->insert(
            $this->get_table_name(),
            [
                'route'          => $this->route,
                'rest_namespace' => $this->rest_namespace,
                'decision'       => $this->decision,
                'hits'           => $this->hits,
                'blocked_hits'   => $this->blocked_hits,
                'first_seen'     => $this->first_seen ?: $now,
                'last_seen'      => $this->last_seen ?: $now,
            ],
            ['%s', '%s', '%s', '%d', '%d', '%s', '%s']
        );
    }

    /**
     * Record one request against a route, creating the row if it is new.
     *
     * One statement rather than a read followed by a write: this runs on every
     * anonymous REST request, and two round trips per request is a cost the
     * feature does not need to carry. The unique key on `route` is what makes
     * the upsert possible, and it is also what keeps a race between two
     * simultaneous requests from producing two rows for the same route.
     *
     * A decision already set by the operator is left alone — the ON DUPLICATE
     * clause touches counters and timestamps only. That is the whole point:
     * traffic must never be able to reopen a route somebody closed.
     *
     * @param string $route   The normalised route, e.g. /borlabs-cookie/v1/consent/log.
     * @param bool   $blocked Whether this request was refused.
     * @return void
     * @since  3.7.0
     */
    public function record(string $route, bool $blocked): void
    {
        // A route, not a URL: nothing is read out of it again.
        $route = self::normalise_route($route);

        if ('' === $route) {
            return;
        }

        $table = $this->get_table_name();
        $now = current_time('mysql', true);

        // Exactly one statement. This runs on every anonymous REST request, so
        // a read followed by a write would double the database traffic of the
        // whole feature for nothing. The ceiling on distinct routes is enforced
        // by trim() below, on a schedule, rather than by a counting query here.
        //
        // The ON DUPLICATE clause touches counters and timestamps only. A
        // decision the operator set is never overwritten by traffic — nothing
        // arriving over HTTP may reopen a route somebody closed.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- Prepared on the next line.
        $this->Database->query(
            $this->Database->prepare(
                "INSERT INTO `{$table}` (route, rest_namespace, decision, hits, blocked_hits, first_seen, last_seen)
                 VALUES (%s, %s, %s, %d, %d, %s, %s)
                 ON DUPLICATE KEY UPDATE
                     hits = hits + %d,
                     blocked_hits = blocked_hits + %d,
                     last_seen = %s",
                $route,
                self::namespace_of($route),
                self::DECISION_DEFAULT,
                $blocked ? 0 : 1,
                $blocked ? 1 : 0,
                $now,
                $now,
                $blocked ? 0 : 1,
                $blocked ? 1 : 0,
                $now
            )
        );
    }

    /**
     * Drop the least recently seen routes once there are too many.
     *
     * Run on a schedule rather than on the write path. A route somebody has
     * decided about is never trimmed — the list of decisions is the operator's,
     * not a cache of recent traffic.
     *
     * @return int Number of rows removed.
     * @since  3.7.0
     */
    public function trim(): int
    {
        $table = $this->get_table_name();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Housekeeping on the plugin's own table.
        $total = (int) $this->Database->get_var(
            $this->Database->prepare("SELECT COUNT(*) FROM `{$table}` WHERE decision = %s", self::DECISION_DEFAULT)
        );

        $excess = $total - self::MAX_ROUTES;

        if ($excess < 1) {
            return 0;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Housekeeping on the plugin's own table.
        return (int) $this->Database->query(
            $this->Database->prepare(
                "DELETE FROM `{$table}` WHERE decision = %s ORDER BY last_seen ASC LIMIT %d",
                self::DECISION_DEFAULT,
                $excess
            )
        );
    }
    /**
     * Reduce a requested path to the route it belongs to.
     *
     * Two things happen here. The REST prefix comes off, so a site using
     * /wp-json/ and one using ?rest_route= produce the same entry. And any
     * segment that identifies one particular thing — a post id, a UUID, a hash
     * — becomes a placeholder, because /wp/v2/posts/17 and /wp/v2/posts/18 are
     * the same route and a table with one row per post is not a list anybody
     * can read.
     *
     * @param string $path A route or a requested path.
     * @return string The normalised route, or an empty string if there is none.
     * @since  3.7.0
     */
    public static function normalise(string $path): string
    {
        // The other way a site can be asked for a route. Without pretty
        // permalinks WordPress answers on /index.php?rest_route=/wp/v2/…, and
        // reading only the path would file every one of those under
        // "/index.php" — one row for the whole REST API, and no decision on
        // this page would ever match anything on such a site.
        $query = (string) wp_parse_url($path, PHP_URL_QUERY);

        if ('' !== $query) {
            parse_str($query, $args);

            if (!empty($args['rest_route']) && is_string($args['rest_route'])) {
                $path = $args['rest_route'];
            }
        }

        $path = (string) wp_parse_url($path, PHP_URL_PATH) ?: $path;
        $path = strtok($path, '?') ?: '';

        // Both ways a site can be asked for a REST route.
        $prefix = trailingslashit(rest_get_url_prefix());
        $position = strpos($path, '/' . $prefix);

        if (false !== $position) {
            $path = substr($path, $position + strlen($prefix));
        }

        return self::normalise_route($path);
    }

    /**
     * Reduce a route — already resolved, not a URL — to its table form.
     *
     * Nothing is parsed out of it: a "?" or a "/wp-json/" inside a route is
     * part of what WordPress matches, and reading a second route out of it
     * would decide on one WordPress never dispatches to.
     *
     * @param string $path A route as WordPress resolves it, e.g. from RequestInput::rest_route().
     * @return string The normalised route, or an empty string if there is none.
     * @since  3.11.5
     */
    public static function normalise_route(string $path): string
    {
        $path = '/' . trim($path, '/');

        if ('/' === $path) {
            return '';
        }

        $segments = array_map(
            static function (string $segment): string {
                if (preg_match('/^\d+$/', $segment)) {
                    return '#';
                }

                if (preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $segment)) {
                    return '#';
                }

                if (preg_match('/^[0-9a-f]{16,}$/i', $segment)) {
                    return '#';
                }

                return sanitize_text_field($segment);
            },
            explode('/', trim($path, '/'))
        );

        // Deep paths are cut rather than stored whole: below the namespace and
        // a couple of segments the tail identifies a thing, not a route.
        $segments = array_slice($segments, 0, 6);

        $route = '/' . implode('/', $segments);

        return strlen($route) > 191 ? substr($route, 0, 191) : $route;
    }

    /**
     * The namespace a route belongs to, as WordPress uses the word.
     *
     * @param string $route A normalised route.
     * @return string The namespace, e.g. wp/v2, or an empty string.
     * @since  3.7.0
     */
    public static function namespace_of(string $route): string
    {
        $segments = explode('/', trim($route, '/'));

        if (count($segments) < 2) {
            return $segments[0] ?? '';
        }

        return $segments[0] . '/' . $segments[1];
    }

    /**
     * Option holding the decisions, so the hot path needs no query.
     *
     * @var string
     */
    public const DECISIONS_OPTION = 'f12sec_rest_route_decisions';

    /**
     * Rebuild the decision list from the table.
     *
     * Called after anything changes a decision. The table is the record of what
     * has been seen; this option is the short list the request path actually
     * consults, and on an ordinary site it holds a handful of entries.
     *
     * @return array<string, string> Route mapped to decision.
     * @since  3.7.0
     */
    public function sync_decisions(): array
    {
        $table = $this->get_table_name();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Reading the plugin's own table.
        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT route, decision FROM `{$table}` WHERE decision <> %s ORDER BY LENGTH(route) DESC",
                self::DECISION_DEFAULT
            ),
            ARRAY_A
        );

        $decisions = [];

        foreach ((array) $rows as $row) {
            $decisions[(string) $row['route']] = (string) $row['decision'];
        }

        update_option(self::DECISIONS_OPTION, $decisions, true);

        return $decisions;
    }

    /**
     * The decisions in force, as the request path sees them.
     *
     * Autoloaded rather than queried. This is consulted on every anonymous REST
     * request, and a query per request to read a list that changes when
     * somebody clicks a switch would be the wrong trade.
     *
     * @return array<string, string> Route mapped to decision.
     * @since  3.7.0
     */
    public static function decisions(): array
    {
        $decisions = get_option(self::DECISIONS_OPTION, null);

        if (!is_array($decisions)) {
            return [];
        }

        return $decisions;
    }

    /**
     * The decision that applies to a requested path.
     *
     * Matched as a prefix, and deliberately so. An operator who opens
     * /borlabs-cookie/v1 means the plugin, not one endpoint of it, and a list
     * that made them enumerate every route of a plugin they did not write would
     * be the code snippet again with extra steps. The longest matching entry
     * wins, so a namespace can be opened and one route within it closed again.
     *
     * @param string $path       The requested path.
     * @param array  $extra      Further routes to treat as allowed, from the
     *                           settings field where routes are typed by hand.
     * @return string One of the DECISION_* constants.
     * @since  3.7.0
     */
    public static function decision_for(string $path, array $extra = []): string
    {
        return self::decide(self::normalise($path), $extra);
    }

    /**
     * The decision that applies to a route WordPress has already resolved.
     *
     * Use this one whenever the route is known, e.g. from
     * RequestInput::rest_route(): it takes the route as it is instead of
     * reading it out of a URL again.
     *
     * @param string $route A resolved route, e.g. '/wp/v2/users'.
     * @param array  $extra Further routes to treat as allowed (typed by hand).
     * @return string One of the DECISION_* constants.
     * @since  3.11.5
     */
    public static function decision_for_route(string $route, array $extra = []): string
    {
        return self::decide(self::normalise_route($route), $extra);
    }

    /**
     * Match a normalised route against the decisions in force.
     *
     * Case-insensitive, because WordPress matches routes with the `i`
     * modifier: a closed /wp/v2/users that /wp/v2/USERS walked past was not
     * closed.
     *
     * @param string $route The normalised route.
     * @param array  $extra Further routes to treat as allowed.
     * @return string One of the DECISION_* constants.
     * @since  3.11.5
     */
    private static function decide(string $route, array $extra): string
    {
        $route = strtolower($route);

        if ('' === $route) {
            return self::DECISION_DEFAULT;
        }

        $candidates = [];

        foreach (self::decisions() as $candidate => $decision) {
            $candidate = strtolower((string) $candidate);

            // Two entries that differ only in case are one route to
            // WordPress; if they disagree, the closed one wins.
            if (!isset($candidates[$candidate]) || self::DECISION_BLOCK === $decision) {
                $candidates[$candidate] = (string) $decision;
            }
        }

        foreach ($extra as $typed) {
            $typed = strtolower(self::normalise((string) $typed));

            // A route typed by hand never overrides one closed on the page.
            // Both are the operator's own instructions, and between two of
            // their own instructions the more restrictive one wins.
            if ('' !== $typed && !isset($candidates[$typed])) {
                $candidates[$typed] = self::DECISION_ALLOW;
            }
        }

        $best = self::DECISION_DEFAULT;
        $longest = -1;

        foreach ($candidates as $candidate => $decision) {
            if ($route !== $candidate && !str_starts_with($route, rtrim($candidate, '/') . '/')) {
                continue;
            }

            if (strlen($candidate) > $longest) {
                $longest = strlen($candidate);
                $best = (string) $decision;
            }
        }

        return $best;
    }
    /**
     * Get the SQL schema for creating the REST routes table.
     *
     * @return string The CREATE TABLE SQL statement.
     * @since  3.7.0
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_rest_routes';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            route varchar(191) NOT NULL,
            rest_namespace varchar(100) NOT NULL DEFAULT '',
            decision varchar(10) NOT NULL DEFAULT 'default',
            hits bigint(20) unsigned NOT NULL DEFAULT 0,
            blocked_hits bigint(20) unsigned NOT NULL DEFAULT 0,
            first_seen datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_seen datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (id),
            UNIQUE KEY route (route),
            KEY idx_decision (decision),
            KEY idx_last_seen (last_seen)
        ) $charset_collate;";
    }
}

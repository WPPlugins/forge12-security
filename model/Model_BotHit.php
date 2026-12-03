<?php
/**
 * @package Forge12Security
 * @since   3.11.5
 */

namespace Forge12\Security\Model;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseModel;
use Forge12\Security\Core\BotVerification;

/**
 * One row per claimed crawler per day, counted where the bot check decides.
 *
 * The traffic log could not answer "which bots came, and were they who they
 * said": it is off by default, keeps only failed requests here, and starts
 * recording after every firewall refusal has already ended the request. So the
 * bot check counts itself, at the moment it has the verdict — and nothing
 * else: a name, a vendor, counters and the time of the last request. No
 * address, no URL, no browser string.
 *
 * Written only while the bot check is switched on, since that is the only
 * place the verdict exists.
 *
 * @package Forge12Security
 * @since   3.11.5
 */
class Model_BotHit extends BaseModel
{
    /**
     * Days of history kept. The screen offers at most this many.
     *
     * @since 3.11.5
     */
    public const RETENTION_DAYS = 30;

    /**
     * Most bots one answer lists. The catalog holds a few dozen names, so this
     * is a ceiling for a filtered catalog rather than a page size.
     *
     * @since 3.11.5
     */
    public const MAX_ROWS = 100;

    /**
     * Revision of the table shape, read by the upgrade that runs without a
     * version jump. 1: the table itself; 2: `estimated` (both 3.11.5).
     *
     * @since 3.11.5
     */
    public const SCHEMA_REVISION = 2;

    /**
     * Without a persistent object cache one request in this many is written,
     * weighted with this number. See record().
     *
     * @since 3.11.5
     */
    public const SAMPLE_RATE = 10;

    /**
     * Object cache group of the buffered counters.
     *
     * @since 3.11.5
     */
    public const CACHE_GROUP = 'forge12_security_bot_stats';

    /**
     * Days of buffered counters flush_buffer() looks at, today included. More
     * than one, so a missed hourly run does not lose yesterday.
     */
    private const BUFFER_DAYS = 3;

    /**
     * Lifetime of a buffered counter in the object cache, in seconds.
     */
    private const BUFFER_TTL = 3 * DAY_IN_SECONDS;

    protected string $bot_name = '';
    protected string $vendor = '';
    protected string $hit_date = '';
    protected int $hit_count = 0;
    protected int $verified_count = 0;
    protected int $forged_count = 0;
    protected int $unverifiable_count = 0;
    protected int $challenged_count = 0;
    protected int $estimated = 0;
    protected string $last_seen = '';
    protected string $created_at = '';

    /**
     * Get the database table name.
     *
     * @return string Fully prefixed table name.
     * @since  3.11.5
     */
    public function get_table_name(): string
    {
        return $this->Database->prefix . 'f12sec_bot_hits';
    }

    /**
     * Update an existing row.
     *
     * @return mixed The number of rows updated, or false on error.
     * @since  3.11.5
     */
    protected function update(): mixed
    {
        return $this->Database->update(
            $this->get_table_name(),
            $this->columns(),
            ['id' => $this->id],
            ['%s', '%s', '%s', '%d', '%d', '%d', '%d', '%d', '%d', '%s'],
            ['%d']
        );
    }

    /**
     * Insert a new row.
     *
     * @return mixed The number of rows inserted, or false on error.
     * @since  3.11.5
     */
    protected function insert(): mixed
    {
        return $this->Database->insert(
            $this->get_table_name(),
            $this->columns() + ['created_at' => current_time('mysql', true)],
            ['%s', '%s', '%s', '%d', '%d', '%d', '%d', '%d', '%d', '%s', '%s']
        );
    }

    /**
     * The writable columns of this row.
     *
     * @return array<string, int|string>
     */
    private function columns(): array
    {
        return [
            'bot_name'           => $this->bot_name,
            'vendor'             => $this->vendor,
            'hit_date'           => $this->hit_date,
            'hit_count'          => $this->hit_count,
            'verified_count'     => $this->verified_count,
            'forged_count'       => $this->forged_count,
            'unverifiable_count' => $this->unverifiable_count,
            'challenged_count'   => $this->challenged_count,
            'estimated'          => $this->estimated,
            'last_seen'          => $this->last_seen,
        ];
    }

    /**
     * Count one checked request, without a row lock on the request path.
     *
     * Two ways, chosen by what the site has:
     *
     * - With a persistent object cache the counters are added there
     *   (wp_cache_incr, atomic in Redis and Memcached) and written to the
     *   table later in one statement per bot by flush_buffer(), from the
     *   hourly task and before the screen reads. Exact.
     * - Without one there is no shared memory between requests, and every
     *   other buffer (options, transients) is itself a database write. So one
     *   request in SAMPLE_RATE is written, weighted with SAMPLE_RATE, the same
     *   way the rate limiter sweeps on one request in SWEEP_CHANCE. The row is
     *   marked estimated and the screen says so.
     *
     * @param string $bot_name The name the request claimed, from the catalog.
     * @param string $vendor   The vendor of that name.
     * @param string $verdict  One of the BotVerification verdicts.
     * @return int Weight to pass on to record_challenge() for the same request:
     *             0 when this request was not part of the sample.
     * @since  3.11.5
     */
    public function record(string $bot_name, string $vendor, string $verdict): int
    {
        if ('' === $bot_name) {
            return 0;
        }

        $counts = [
            'hits'         => 1,
            'verified'     => BotVerification::VERIFIED === $verdict ? 1 : 0,
            'forged'       => BotVerification::FORGED === $verdict ? 1 : 0,
            'unverifiable' => (BotVerification::VERIFIED === $verdict || BotVerification::FORGED === $verdict) ? 0 : 1,
            'challenged'   => 0,
        ];

        if ($this->use_cache()) {
            $this->buffer($bot_name, $vendor, $counts);

            return 1;
        }

        if (!$this->sample_due()) {
            return 0;
        }

        $weighted = array_map(static fn(int $n): int => $n * self::SAMPLE_RATE, $counts);
        $this->write_counts($bot_name, $vendor, gmdate('Y-m-d'), $weighted, current_time('mysql', true), true);

        return self::SAMPLE_RATE;
    }

    /**
     * Count that a request of this bot was answered with the challenge.
     *
     * @param string $bot_name The name the request claimed.
     * @param int    $weight   What record() returned for the same request.
     * @return void
     * @since  3.11.5
     */
    public function record_challenge(string $bot_name, int $weight): void
    {
        if ('' === $bot_name || $weight < 1) {
            return;
        }

        if ($this->use_cache()) {
            $this->buffer($bot_name, '', ['challenged' => 1]);

            return;
        }

        $table = $this->get_table_name();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is ours; all values are prepared.
        $this->Database->query(
            $this->Database->prepare(
                "UPDATE $table SET challenged_count = challenged_count + %d WHERE bot_name = %s AND hit_date = %s",
                $weight,
                substr($bot_name, 0, 100),
                gmdate('Y-m-d')
            )
        );
    }

    /**
     * Whether counters go to a persistent object cache. Replaced in tests.
     *
     * @return bool
     * @since  3.11.5
     */
    protected function use_cache(): bool
    {
        return (bool) wp_using_ext_object_cache();
    }

    /**
     * Whether this request is part of the sample. Replaced in tests.
     *
     * @return bool
     * @since  3.11.5
     */
    protected function sample_due(): bool
    {
        return 1 === mt_rand(1, self::SAMPLE_RATE);
    }

    /**
     * Add counters for today in the object cache.
     *
     * A bot seen for the first time today gets a numbered slot, taken with an
     * atomic increment, so flush_buffer() can find it again — an object cache
     * cannot list its keys.
     *
     * @param string             $bot_name The claimed name.
     * @param string             $vendor   Its vendor ('' to leave it as it is).
     * @param array<string, int> $counts   Counters to add.
     * @return void
     */
    private function buffer(string $bot_name, string $vendor, array $counts): void
    {
        $date = gmdate('Y-m-d');
        $id   = md5($bot_name);

        if (wp_cache_add("s:$date:$id", [substr($bot_name, 0, 100), substr($vendor, 0, 100)], self::CACHE_GROUP, self::BUFFER_TTL)) {
            $slot = $this->cache_add_to("n:$date", 1);
            wp_cache_set("k:$date:$slot", $id, self::CACHE_GROUP, self::BUFFER_TTL);
        }

        foreach ($counts as $field => $n) {
            if ($n > 0) {
                $this->cache_add_to("c:$date:$id:$field", $n);
            }
        }

        if (isset($counts['hits'])) {
            wp_cache_set("l:$date:$id", current_time('mysql', true), self::CACHE_GROUP, self::BUFFER_TTL);
        }
    }

    /**
     * Atomically add to a cache counter, creating it if needed.
     *
     * @param string $key Cache key.
     * @param int    $n   Amount.
     * @return int The new value.
     */
    private function cache_add_to(string $key, int $n): int
    {
        $value = wp_cache_incr($key, $n, self::CACHE_GROUP);

        if (false === $value) {
            if (wp_cache_add($key, $n, self::CACHE_GROUP, self::BUFFER_TTL)) {
                return $n;
            }

            $value = wp_cache_incr($key, $n, self::CACHE_GROUP);
        }

        return (int) $value;
    }

    /**
     * Write the counters buffered in the object cache to the table.
     *
     * Each counter is read and then lowered by what was read, so requests
     * counted meanwhile stay in the buffer for the next run. One statement per
     * bot and day.
     *
     * @return int Rows written.
     * @since  3.11.5
     */
    public function flush_buffer(): int
    {
        if (!$this->use_cache()) {
            return 0;
        }

        $written = 0;

        for ($back = self::BUFFER_DAYS - 1; $back >= 0; $back--) {
            $date  = gmdate('Y-m-d', time() - ($back * DAY_IN_SECONDS));
            $slots = (int) wp_cache_get("n:$date", self::CACHE_GROUP);

            for ($slot = 1; $slot <= $slots; $slot++) {
                $id   = (string) wp_cache_get("k:$date:$slot", self::CACHE_GROUP);
                $meta = '' !== $id ? wp_cache_get("s:$date:$id", self::CACHE_GROUP) : false;

                if (!is_array($meta)) {
                    continue;
                }

                $counts = [];
                foreach (['hits', 'verified', 'forged', 'unverifiable', 'challenged'] as $field) {
                    $key   = "c:$date:$id:$field";
                    $value = (int) wp_cache_get($key, self::CACHE_GROUP);

                    if ($value > 0) {
                        wp_cache_decr($key, $value, self::CACHE_GROUP);
                    }

                    $counts[$field] = $value;
                }

                if (0 === array_sum($counts)) {
                    continue;
                }

                $seen = (string) wp_cache_get("l:$date:$id", self::CACHE_GROUP);
                $this->write_counts((string) $meta[0], (string) $meta[1], $date, $counts, '' !== $seen ? $seen : current_time('mysql', true), false);
                $written++;
            }
        }

        return $written;
    }

    /**
     * Add counters to the row of one bot and day.
     *
     * @param string             $bot_name  The claimed name.
     * @param string             $vendor    Its vendor.
     * @param string             $date      Day bucket, UTC.
     * @param array<string, int> $counts    hits, verified, forged, unverifiable, challenged.
     * @param string             $last_seen UTC.
     * @param bool               $estimated Whether the counts are a weighted sample.
     * @return void
     */
    private function write_counts(string $bot_name, string $vendor, string $date, array $counts, string $last_seen, bool $estimated): void
    {
        $table = $this->get_table_name();
        $c     = static fn(string $k): int => (int) ($counts[$k] ?? 0);

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is ours; all values are prepared.
        $this->Database->query(
            $this->Database->prepare(
                "INSERT INTO $table
                    (bot_name, vendor, hit_date, hit_count, verified_count, forged_count, unverifiable_count, challenged_count, estimated, last_seen, created_at)
                 VALUES (%s, %s, %s, %d, %d, %d, %d, %d, %d, %s, %s)
                 ON DUPLICATE KEY UPDATE
                    hit_count = hit_count + VALUES(hit_count),
                    verified_count = verified_count + VALUES(verified_count),
                    forged_count = forged_count + VALUES(forged_count),
                    unverifiable_count = unverifiable_count + VALUES(unverifiable_count),
                    challenged_count = challenged_count + VALUES(challenged_count),
                    estimated = GREATEST(estimated, VALUES(estimated)),
                    vendor = IF(VALUES(vendor) = '', vendor, VALUES(vendor)),
                    last_seen = GREATEST(COALESCE(last_seen, VALUES(last_seen)), VALUES(last_seen))",
                substr($bot_name, 0, 100),
                substr($vendor, 0, 100),
                $date,
                $c('hits'),
                $c('verified'),
                $c('forged'),
                $c('unverifiable'),
                $c('challenged'),
                $estimated ? 1 : 0,
                $last_seen,
                current_time('mysql', true)
            )
        );
    }

    /**
     * Counters per bot over the last days, most active first.
     *
     * @param int $days  Days back, today included; clamped to 1..RETENTION_DAYS.
     * @param int $limit Most rows returned; clamped to 1..MAX_ROWS.
     * @return array<int, array<string, string>> Rows with bot_name, vendor, requests, verified, forged,
     *                                           unverifiable, challenged, estimated and last_seen (UTC).
     * @since  3.11.5
     */
    public function get_summary(int $days = 7, int $limit = self::MAX_ROWS): array
    {
        $days  = max(1, min(self::RETENTION_DAYS, $days));
        $limit = max(1, min(self::MAX_ROWS, $limit));
        $since = gmdate('Y-m-d', time() - (($days - 1) * DAY_IN_SECONDS));
        $table = $this->get_table_name();

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is ours.
        $rows = $this->Database->get_results(
            $this->Database->prepare(
                "SELECT bot_name,
                        MAX(vendor) AS vendor,
                        SUM(hit_count) AS requests,
                        SUM(verified_count) AS verified,
                        SUM(forged_count) AS forged,
                        SUM(unverifiable_count) AS unverifiable,
                        SUM(challenged_count) AS challenged,
                        MAX(estimated) AS estimated,
                        MAX(last_seen) AS last_seen
                 FROM $table
                 WHERE hit_date >= %s
                 GROUP BY bot_name
                 ORDER BY requests DESC, bot_name ASC
                 LIMIT %d",
                $since,
                $limit
            ),
            ARRAY_A
        );

        return $rows ?: [];
    }

    /**
     * Delete days beyond the retention.
     *
     * @param int $days Days of history to keep.
     * @return int The number of rows deleted.
     * @since  3.11.5
     */
    public function cleanup_old(int $days = self::RETENTION_DAYS): int
    {
        $table  = $this->get_table_name();
        $cutoff = gmdate('Y-m-d', time() - (max(1, $days) * DAY_IN_SECONDS));

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name is ours.
        return (int) $this->Database->query(
            $this->Database->prepare("DELETE FROM $table WHERE hit_date < %s", $cutoff)
        );
    }

    /**
     * Get the CREATE TABLE statement for dbDelta.
     *
     * @return string The schema SQL.
     * @since  3.11.5
     */
    public static function get_schema(): string
    {
        global $wpdb;
        $table_name = $wpdb->prefix . 'f12sec_bot_hits';
        $charset_collate = $wpdb->get_charset_collate();

        return "CREATE TABLE $table_name (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            bot_name varchar(100) NOT NULL DEFAULT '',
            vendor varchar(100) NOT NULL DEFAULT '',
            hit_date date NOT NULL,
            hit_count bigint(20) unsigned NOT NULL DEFAULT 0,
            verified_count bigint(20) unsigned NOT NULL DEFAULT 0,
            forged_count bigint(20) unsigned NOT NULL DEFAULT 0,
            unverifiable_count bigint(20) unsigned NOT NULL DEFAULT 0,
            challenged_count bigint(20) unsigned NOT NULL DEFAULT 0,
            estimated tinyint(1) NOT NULL DEFAULT 0,
            last_seen datetime DEFAULT NULL,
            created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY  (id),
            UNIQUE KEY idx_bot_day (bot_name,hit_date),
            KEY idx_hit_date (hit_date)
        ) $charset_collate;";
    }
}

<?php
/**
 * What the weekly report and the attack alert say about the traffic.
 *
 * @package Forge12Security
 * @since   3.11.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

use Forge12\Security\Controller\ControllerGDPR;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_SecurityLog;

/**
 * Reads the security log once and answers every list from the same rows.
 *
 * The log folds a run of identical events into one row and counts them in
 * `occurrences`; a figure that counted rows would call two hundred refused
 * requests from one address a single one. The lists are therefore added up in
 * PHP from the rows themselves, which is also the same on every database.
 *
 * Addresses are shown the way the site stores them: in the clear where an
 * encrypted copy is kept, otherwise as the network part that was written beside
 * the event (`203.0.113.0/24`), otherwise not at all. The stored fingerprint is
 * never shown.
 */
final class ReportData
{
    /** The events that count as an attack that was turned away. */
    public const BLOCKED = [
        'waf_blocked', 'ip_blocked', 'rate_limited', 'rate_limited_404', 'rate_throttled',
        'bot_blocked', 'honeypot_triggered', 'upload_blocked', 'country_blocked',
    ];

    /**
     * Failures of the plugin's own machinery, logged by the add-on as warnings
     * that are no finding: the country database, Slack/Telegram, webhooks.
     */
    public const OPERATIONAL = ['geoip_error', 'notification_error', 'webhook_disabled', 'webhook_throttled'];

    /** Rows read at most; a week of a very busy site is summed from the newest of them. */
    public const CAP = 20000;

    /** @var array<string, string|null> */
    private static array $readable = [];

    /**
     * The attacks since a moment, newest first.
     *
     * @param string $from_utc 'Y-m-d H:i:s' in UTC.
     * @param int    $cap      Rows read at most.
     * @return array<int, array{at: string, type: string, hash: string, address: string, country: string, reason: string, weight: int}>
     */
    public static function attacks(string $from_utc, int $cap = self::CAP): array
    {
        global $wpdb;

        $table = (new Model_SecurityLog(Forge12_Security::getInstance()))->get_table_name();
        $marks = implode(', ', array_fill(0, count(self::BLOCKED), '%s'));

        // phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Aggregate over the plugin's own log; the table name is built from the prefix and the placeholders are generated above.
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT event_type, ip_hash, ip_encrypted, details, created_at FROM {$table}
                 WHERE created_at >= %s AND event_type IN ({$marks})
                 ORDER BY id DESC LIMIT %d",
                array_merge([$from_utc], self::BLOCKED, [max(1, $cap)])
            ),
            ARRAY_A
        );
        // phpcs:enable

        $out = [];

        foreach ((array) $rows as $row) {
            $details = json_decode((string) ($row['details'] ?? ''), true);
            $details = is_array($details) ? $details : [];
            $hash    = (string) ($row['ip_hash'] ?? '');

            $out[] = [
                'at'      => (string) $row['created_at'],
                'type'    => (string) $row['event_type'],
                'hash'    => $hash,
                'address' => self::address($hash, (string) ($row['ip_encrypted'] ?? ''), (string) ($details['net'] ?? '')),
                'country' => strtoupper(substr(preg_replace('/[^A-Za-z]/', '', (string) ($details['country'] ?? '')) ?? '', 0, 2)),
                'reason'  => self::reason((string) $row['event_type'], $details),
                'weight'  => max(1, (int) ($details['occurrences'] ?? 1)),
            ];
        }

        return $out;
    }

    /**
     * How many attacks, folded runs counted in full.
     *
     * @param array<int, array{weight: int}> $events From attacks().
     * @return int
     */
    public static function total(array $events): int
    {
        return (int) array_sum(array_column($events, 'weight'));
    }

    /**
     * The addresses with the most refused requests.
     *
     * @param array<int, array<string, mixed>> $events From attacks().
     * @param int                              $limit  Rows.
     * @return array<int, array{address: string, country: string, count: int}> Only addresses that can be shown are listed;
     *         the rest is counted in the second element of unresolved().
     */
    public static function top_addresses(array $events, int $limit = 10): array
    {
        $by = [];

        foreach ($events as $e) {
            if ('' === $e['hash']) {
                continue;
            }

            $by[$e['hash']] ??= ['address' => $e['address'], 'country' => $e['country'], 'count' => 0];
            $by[$e['hash']]['count'] += $e['weight'];

            if ('' === $by[$e['hash']]['address'] && '' !== $e['address']) {
                $by[$e['hash']]['address'] = $e['address'];
            }

            if ('' === $by[$e['hash']]['country'] && '' !== $e['country']) {
                $by[$e['hash']]['country'] = $e['country'];
            }
        }

        $rows = array_values(array_filter($by, static fn(array $r): bool => '' !== $r['address']));
        usort($rows, static fn(array $a, array $b): int => $b['count'] <=> $a['count']);

        return array_slice($rows, 0, $limit);
    }

    /**
     * How many addresses are counted but cannot be shown.
     *
     * @param array<int, array<string, mixed>> $events From attacks().
     * @return int
     */
    public static function unresolved(array $events): int
    {
        $hidden = [];

        foreach ($events as $e) {
            if ('' !== $e['hash'] && '' === $e['address']) {
                $hidden[$e['hash']] = true;
            }
        }

        // An address that is shown for one of its rows is not hidden.
        foreach ($events as $e) {
            if ('' !== $e['address']) {
                unset($hidden[$e['hash']]);
            }
        }

        return count($hidden);
    }

    /**
     * The countries with the most refused requests. Empty where nothing records a country (Free alone).
     *
     * @param array<int, array<string, mixed>> $events From attacks().
     * @param int                              $limit  Rows.
     * @return array<int, array{country: string, addresses: int, count: int}>
     */
    public static function top_countries(array $events, int $limit = 10): array
    {
        $by = [];

        foreach ($events as $e) {
            if ('' === $e['country']) {
                continue;
            }

            $by[$e['country']] ??= ['country' => $e['country'], 'hashes' => [], 'count' => 0];
            $by[$e['country']]['count'] += $e['weight'];

            if ('' !== $e['hash']) {
                $by[$e['country']]['hashes'][$e['hash']] = true;
            }
        }

        $rows = [];

        foreach ($by as $r) {
            $rows[] = ['country' => $r['country'], 'addresses' => count($r['hashes']), 'count' => $r['count']];
        }

        usort($rows, static fn(array $a, array $b): int => $b['count'] <=> $a['count']);

        return array_slice($rows, 0, $limit);
    }

    /**
     * The kinds of attack seen most.
     *
     * @param array<int, array<string, mixed>> $events From attacks().
     * @param int                              $limit  Rows.
     * @return array<int, array{reason: string, count: int}>
     */
    public static function top_reasons(array $events, int $limit = 10): array
    {
        $by = [];

        foreach ($events as $e) {
            $by[$e['reason']] = ($by[$e['reason']] ?? 0) + $e['weight'];
        }

        arsort($by);

        $rows = [];

        foreach (array_slice($by, 0, $limit, true) as $reason => $count) {
            $rows[] = ['reason' => (string) $reason, 'count' => (int) $count];
        }

        return $rows;
    }

    /**
     * The newest attacks, one line each.
     *
     * @param array<int, array<string, mixed>> $events From attacks(), newest first.
     * @param int                              $limit  Rows.
     * @return array<int, array<string, mixed>>
     */
    public static function recent(array $events, int $limit = 10): array
    {
        return array_slice($events, 0, $limit);
    }

    /**
     * Failed sign-ins by the name that was tried.
     *
     * @param string $from_utc 'Y-m-d H:i:s' in UTC.
     * @param int    $limit    Rows.
     * @return array{rows: array<int, array{name: string, attempts: int, exists: bool}>, total: int}
     */
    public static function failed_logins(string $from_utc, int $limit = 10): array
    {
        global $wpdb;

        $table = (new Model_SecurityLog(Forge12_Security::getInstance()))->get_table_name();

        // phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Aggregate over the plugin's own log.
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT description, details FROM {$table} WHERE created_at >= %s AND event_type = 'login_failed' ORDER BY id DESC LIMIT %d",
                $from_utc,
                self::CAP
            ),
            ARRAY_A
        );
        // phpcs:enable

        $by    = [];
        $total = 0;

        foreach ((array) $rows as $row) {
            $details = json_decode((string) ($row['details'] ?? ''), true);
            $details = is_array($details) ? $details : [];
            $weight  = max(1, (int) ($details['occurrences'] ?? 1));
            $name    = '';

            $stored = $details[LogText::KEY] ?? null;

            if (is_array($stored)) {
                // No argument means the name was not kept (no such account);
                // the translated description must not be mined for one.
                $name = isset($stored['a'][0]) && is_scalar($stored['a'][0]) ? (string) $stored['a'][0] : '';
            } elseif (1 === preg_match('/:\s*(.+)$/u', (string) $row['description'], $m)) {
                $name = trim($m[1]);
            }

            $name   = mb_substr(trim($name), 0, 60);
            $total += $weight;

            if ('' !== $name) {
                $by[$name] = ($by[$name] ?? 0) + $weight;
            }
        }

        arsort($by);

        $out = [];

        foreach (array_slice($by, 0, $limit, true) as $name => $count) {
            // A name that is not a possible login (a tag, say) is not looked up: WordPress would ask its cache for an empty key.
            $clean = sanitize_user((string) $name, true);

            $out[] = ['name' => (string) $name, 'attempts' => (int) $count, 'exists' => '' !== $clean && false !== username_exists($clean)];
        }

        return ['rows' => $out, 'total' => $total];
    }

    /**
     * Files that were reported as changed.
     *
     * @param string $from_utc 'Y-m-d H:i:s' in UTC.
     * @param int    $limit    Rows.
     * @return array{rows: array<int, array{at: string, file: string}>, more: int}
     */
    public static function changed_files(string $from_utc, int $limit = 10): array
    {
        global $wpdb;

        $table = (new Model_SecurityLog(Forge12_Security::getInstance()))->get_table_name();

        // phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Aggregate over the plugin's own log.
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT details, created_at FROM {$table} WHERE created_at >= %s AND event_type IN ('file_modified', 'own_file_modified', 'unpublished_file_modified') ORDER BY id DESC LIMIT %d",
                $from_utc,
                self::CAP
            ),
            ARRAY_A
        );
        // phpcs:enable

        $seen = [];

        foreach ((array) $rows as $row) {
            $details = json_decode((string) ($row['details'] ?? ''), true);
            $file    = is_array($details) ? (string) ($details['file'] ?? $details['path'] ?? '') : '';

            if ('' !== $file && !isset($seen[$file])) {
                $seen[$file] = (string) $row['created_at'];
            }
        }

        $out = [];

        foreach (array_slice($seen, 0, $limit, true) as $file => $at) {
            $out[] = ['at' => $at, 'file' => mb_substr((string) $file, 0, 140)];
        }

        return ['rows' => $out, 'more' => max(0, count($seen) - $limit)];
    }

    /**
     * Failures of the plugin's own machinery since a moment, counted per kind.
     *
     * Logged as warnings that are no finding, so no alert mail takes them; the
     * weekly report is where they are named. Folded runs count in full.
     *
     * @param string $from_utc 'Y-m-d H:i:s' in UTC.
     * @return array<int, array{type: string, label: string, count: int, last: string}> Most frequent first.
     */
    public static function operational_problems(string $from_utc): array
    {
        global $wpdb;

        $table = (new Model_SecurityLog(Forge12_Security::getInstance()))->get_table_name();
        $marks = implode(', ', array_fill(0, count(self::OPERATIONAL), '%s'));

        // phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- Aggregate over the plugin's own log; the table name is built from the prefix and the placeholders are generated above.
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT event_type, details, created_at FROM {$table}
                 WHERE created_at >= %s AND event_type IN ({$marks})
                 ORDER BY id DESC LIMIT %d",
                array_merge([$from_utc], self::OPERATIONAL, [self::CAP])
            ),
            ARRAY_A
        );
        // phpcs:enable

        $out = [];

        foreach ((array) $rows as $row) {
            $type    = (string) $row['event_type'];
            $details = json_decode((string) ($row['details'] ?? ''), true);
            $weight  = is_array($details) ? max(1, (int) ($details['occurrences'] ?? 1)) : 1;

            if (!isset($out[$type])) {
                $out[$type] = ['type' => $type, 'label' => self::problem_label($type), 'count' => 0, 'last' => ''];
            }

            $out[$type]['count'] += $weight;

            if ((string) $row['created_at'] > $out[$type]['last']) {
                $out[$type]['last'] = (string) $row['created_at'];
            }
        }

        $out = array_values($out);

        usort($out, static fn (array $a, array $b): int => [$b['count'], $a['type']] <=> [$a['count'], $b['type']]);

        return $out;
    }

    /**
     * A short, translated name for a failure of the plugin's own machinery.
     *
     * @param string $type Event type.
     * @return string
     */
    public static function problem_label(string $type): string
    {
        $labels = [
            'geoip_error'        => __('Country database update failed', 'forge12-security'),
            'notification_error' => __('Slack or Telegram message not delivered', 'forge12-security'),
            'webhook_disabled'   => __('Webhook paused after failed deliveries', 'forge12-security'),
            'webhook_throttled'  => __('Webhook hourly limit reached, deliveries held back', 'forge12-security'),
        ];

        return $labels[$type] ?? __('Operational problem', 'forge12-security');
    }

    /**
     * A time from the log, as the site's clock shows it.
     *
     * @param string $utc 'Y-m-d H:i:s' in UTC.
     * @return string
     */
    public static function local_time(string $utc): string
    {
        return (string) get_date_from_gmt($utc, 'Y-m-d H:i');
    }

    /**
     * The name of a country in the language of the site, or its code where the server cannot say.
     *
     * @param string $code Two letters.
     * @return string
     */
    public static function country_name(string $code): string
    {
        $code = strtoupper($code);

        if (class_exists(\Locale::class)) {
            $name = \Locale::getDisplayRegion('-' . $code, (string) determine_locale());

            if (is_string($name) && '' !== $name && $name !== $code) {
                return $name;
            }
        }

        return $code;
    }

    /**
     * The network part of an address: IPv4 up to the third number, IPv6 up to the third group.
     *
     * Not an address of one person: 256 hosts or more share it. It is what the report shows when the site keeps
     * no encrypted copy of the address.
     *
     * @param string $ip The address.
     * @return string 'a.b.c.0/24', 'xxxx:xxxx:xxxx::/48', or '' for something that is not an address.
     */
    public static function network(string $ip): string
    {
        if (false !== filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $p = explode('.', $ip);

            return $p[0] . '.' . $p[1] . '.' . $p[2] . '.0/24';
        }

        $packed = false !== filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? @inet_pton($ip) : false;

        if (false === $packed || 16 !== strlen($packed)) {
            return '';
        }

        $g = str_split(bin2hex(substr($packed, 0, 6)), 4);

        return $g[0] . ':' . $g[1] . ':' . $g[2] . '::/48';
    }

    /**
     * Forget what was read from the log. Tests only.
     *
     * @return void
     */
    public static function reset(): void
    {
        self::$readable = [];
    }

    private static function address(string $hash, string $encrypted, string $net): string
    {
        if ('' !== $hash && array_key_exists($hash, self::$readable)) {
            $known = self::$readable[$hash];
        } else {
            $known = self::decrypt($encrypted);

            if ('' !== $hash) {
                self::$readable[$hash] = $known;
            }
        }

        if (null !== $known) {
            return $known;
        }

        return 1 === preg_match('#^[0-9a-f:.]{3,40}/(24|48)$#i', $net) ? $net : '';
    }

    private static function decrypt(string $encrypted): ?string
    {
        if ('' === $encrypted) {
            return null;
        }

        $controller = Forge12_Security::getInstance()->get_controller(ControllerGDPR::class);
        $anonymizer = $controller ? $controller->get_extension('ip_anonymizer') : null;

        if (!$anonymizer || !method_exists($anonymizer, 'decrypt_ip')) {
            return null;
        }

        $ip = (string) $anonymizer->decrypt_ip($encrypted);

        return '' !== $ip ? $ip : null;
    }

    /**
     * A short, translated name for what turned a request away.
     *
     * @param string               $type    Event type.
     * @param array<string, mixed> $details The row's details.
     * @return string
     */
    private static function reason(string $type, array $details): string
    {
        if ('waf_blocked' === $type) {
            $rule = trim((string) ($details['rule_name'] ?? ''));

            if ('' !== $rule) {
                return mb_substr($rule, 0, 90);
            }
        }

        $labels = [
            'waf_blocked'        => __('Firewall rule', 'forge12-security'),
            'ip_blocked'         => __('Blocked address', 'forge12-security'),
            'rate_limited'       => __('Request limit', 'forge12-security'),
            'rate_limited_404'   => __('Too many missing pages', 'forge12-security'),
            'rate_throttled'     => __('Requests slowed down', 'forge12-security'),
            'bot_blocked'        => __('False crawler claim', 'forge12-security'),
            'honeypot_triggered' => __('Decoy URL', 'forge12-security'),
            'upload_blocked'     => __('Dangerous upload', 'forge12-security'),
            'country_blocked'    => __('Country block', 'forge12-security'),
        ];

        return $labels[$type] ?? $type;
    }
}

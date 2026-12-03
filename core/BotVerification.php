<?php
/**
 * @package Forge12Security
 * @since   3.3.46
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * The one place that answers "is this request really from the bot it claims to be?".
 *
 * It replaces a check that could only ever say yes or no, and said no far too
 * often. The old one took the claimed bot name, looked up the visitor's reverse
 * DNS and demanded a hostname under the vendor's domain. That works for Google,
 * Bing, Yandex, Baidu, DuckDuckGo and Apple, and for nobody else. Anthropic
 * crawls from Google Cloud, where the PTR record reads
 * `…bc.googleusercontent.com`; OpenAI crawls from Azure addresses that have no
 * PTR record at all. Both publish a signed list of their address ranges
 * instead. Verified against reverse DNS, every genuine ClaudeBot and GPTBot
 * request therefore came back "not verified" — and with fake-bot blocking on by
 * default, that meant a 403 and a 24 hour block for the real crawler.
 *
 * The fix is not a longer domain list. It is a third answer:
 *
 * - VERIFIED     the address is in the vendor's published range, or its reverse
 *                DNS confirms it. Proof.
 * - FORGED       the vendor documents how to check, the check ran, and it says
 *                this is somebody else. Also proof — the only state that may
 *                cost a visitor anything.
 * - UNVERIFIABLE we do not know. No published method, DNS did not answer, the
 *                range list on disk is too old to be trusted for a negative.
 *                Recorded, never punished.
 *
 * A negative result is worth less than a positive one and is treated that way.
 * A published range list proves membership forever, but proves non-membership
 * only while it is current — vendors add ranges, and a plugin release is not a
 * subscription. So an address found in a stale list still counts as verified,
 * while an address missing from a stale list decays to unverifiable rather than
 * hardening into "forged". The block that used to fire on "we could not check"
 * now fires only on "we checked, and it is a lie".
 *
 * @since 3.3.46
 */
class BotVerification
{
    /**
     * The claim was proven.
     *
     * @since 3.3.46
     */
    public const VERIFIED = 'verified';

    /**
     * The claim was disproven by a method the vendor documents.
     *
     * @since 3.3.46
     */
    public const FORGED = 'forged';

    /**
     * The claim could not be checked either way.
     *
     * @since 3.3.46
     */
    public const UNVERIFIABLE = 'unverifiable';

    /**
     * Option holding refreshed range lists, keyed by feed id.
     *
     * Only written when an operator leaves the weekly refresh on or presses the
     * update button; without it the bundled file is the whole truth.
     *
     * @since 3.3.46
     */
    public const OPTION_RANGES = 'f12_security_bot_ip_ranges';

    /**
     * Option holding the result of the last refresh run.
     *
     * @since 3.3.46
     */
    public const OPTION_REFRESH_STATE = 'f12_security_bot_ranges_state';

    /**
     * Cron hook that refreshes the range lists.
     *
     * @since 3.3.46
     */
    public const CRON_HOOK = 'f12sec_bot_ranges_refresh';

    /**
     * How long a positive verdict is cached, in seconds.
     *
     * @since 3.3.46
     */
    private const CACHE_VERIFIED = 6 * HOUR_IN_SECONDS;

    /**
     * How long a negative verdict is cached, in seconds.
     *
     * Shorter than a positive one on purpose: the cost of re-checking is a DNS
     * lookup, the cost of caching a wrong "forged" is a blocked crawler.
     *
     * @since 3.3.46
     */
    private const CACHE_FORGED = HOUR_IN_SECONDS;

    /**
     * How long an inconclusive verdict is cached, in seconds.
     *
     * @since 3.3.46
     */
    private const CACHE_UNVERIFIABLE = 10 * MINUTE_IN_SECONDS;

    /**
     * Transient counting the reverse DNS lookups made for ordinary requests.
     *
     * One key for the whole site, not one per address: the point is to bound
     * what a sender with a fresh address per request can cost.
     *
     * @since 3.11.5
     */
    public const DNS_BUDGET_KEY = 'f12sec_botverify_dns_budget';

    /**
     * Lookups allowed per minute on the request path, unless filtered.
     *
     * Ample for real crawlers, whose verdict is kept for hours per address,
     * and small enough that a PTR zone answering slowly on purpose cannot tie
     * up the PHP workers of the site.
     *
     * @since 3.11.5
     */
    private const DNS_BUDGET_PER_MINUTE = 20;

    /**
     * The bot catalog, loaded once per request.
     *
     * @var array|null
     */
    private static ?array $catalog = null;

    /**
     * The address ranges, loaded once per request.
     *
     * @var array|null
     */
    private static ?array $ranges = null;

    /**
     * Which bot a User-Agent claims to be.
     *
     * @param string $user_agent The User-Agent header value.
     * @return array|null The catalog entry, or null when nothing is claimed.
     * @since  3.3.46
     */
    public static function identify(string $user_agent): ?array
    {
        if ('' === trim($user_agent)) {
            return null;
        }

        foreach (self::get_catalog() as $bot) {
            $pattern = (string) ($bot['pattern'] ?? '');

            if ('' !== $pattern && false !== stripos($user_agent, $pattern)) {
                return $bot;
            }
        }

        return null;
    }

    /**
     * How long a crawler may be refused before the refusal costs the site.
     *
     * Google drops a URL from the index after any 4xx except 429 — and after a
     * 429 or 503 that lasts longer than two days. A block is therefore not
     * only a defence but a clock, and past this point it stops protecting the
     * site and starts removing it from search.
     *
     * @since 3.6.0
     */
    public const CRAWLER_MAX_REFUSAL = 172800;

    /**
     * Whether the request being handled is a crawler that has proved it is one.
     *
     * Proof, not a claim: the address is checked against the ranges the vendor
     * publishes, or its reverse DNS. "Could not check" is not proof and does
     * not count — a claim nobody verified gets no special treatment in either
     * direction.
     *
     * Lives here rather than in the rate limiter because three places need the
     * same answer for the same reason. Whoever refuses a request has to know
     * whether the refusal will cost the site its listing: an ordinary visitor
     * gets 403, a proved crawler gets 429, and the difference is whether the
     * page stays in the index.
     *
     * @param string $ip The resolved client address.
     * @return bool True only for a proved crawler.
     * @since  3.6.0
     */
    public static function is_verified_crawler_request(string $ip): bool
    {
        if ('' === $ip) {
            return false;
        }

        // Handed over as sent: the verifier matches against the tokens crawler
        // operators publish, and sanitize_text_field() removes characters those
        // contain. The value is compared and discarded, never stored or shown.
        $user_agent = RequestInput::user_agent();

        if ('' === $user_agent) {
            return false;
        }

        $bot = self::identify($user_agent);

        if (null === $bot) {
            return false;
        }

        // Within the site-wide lookup budget: this runs on requests that are
        // about to be refused, and a sender rotating addresses can make every
        // one of them such a request.
        return self::VERIFIED === (self::verify_claim_bounded($bot, $ip)['verdict'] ?? '');
    }

    /**
     * Check a request against the claim its User-Agent makes.
     *
     * @param string $user_agent The User-Agent header value.
     * @param string $ip         The raw client address.
     * @param bool   $allow_dns  Whether reverse DNS may be used. See verify_claim().
     * @return array{claimed: string, vendor: string, verdict: string, method: string, reason: string}
     * @since  3.3.46
     */
    public static function verify(string $user_agent, string $ip, bool $allow_dns = true): array
    {
        $bot = self::identify($user_agent);

        if (null === $bot) {
            return self::result('', '', self::UNVERIFIABLE, 'none', 'no_claim');
        }

        return self::verify_claim($bot, $ip, $allow_dns);
    }

    /**
     * Check a claim on the request path: ranges always, reverse DNS within a budget.
     *
     * The published ranges are asked first and cost nothing. Only when they do
     * not prove the claim and the vendor offers reverse DNS is a lookup made,
     * and then only if the verdict for this address is not already known and
     * the site has not used up its lookups for this minute. Past the budget
     * the answer is the one the ranges gave — "could not check" for a vendor
     * that publishes none — which accuses nobody.
     *
     * Until 3.11.5 the bot check and the rate limit asked DNS for every new
     * address that claimed a crawler. With an IPv6 /64 every request has a new
     * address, and a PTR zone that answers slowly on purpose held a PHP worker
     * per request until the resolver gave up.
     *
     * @param array  $bot A catalog entry.
     * @param string $ip  The raw client address.
     * @return array{claimed: string, vendor: string, verdict: string, method: string, reason: string}
     * @since  3.11.5
     */
    public static function verify_claim_bounded(array $bot, string $ip): array
    {
        $cheap = self::verify_claim($bot, $ip, false);

        if (self::VERIFIED === $cheap['verdict'] || !self::offers_rdns($bot) || !filter_var($ip, FILTER_VALIDATE_IP)) {
            return $cheap;
        }

        $cached = get_transient(self::cache_key($bot, $ip, true));

        if (is_array($cached) && isset($cached['verdict'])) {
            return $cached;
        }

        if (!self::take_dns_budget()) {
            return $cheap;
        }

        return self::verify_claim($bot, $ip, true);
    }

    /**
     * Whether a catalog entry can be checked by reverse DNS.
     *
     * @param array $bot A catalog entry.
     * @return bool
     */
    private static function offers_rdns(array $bot): bool
    {
        foreach ((array) ($bot['methods'] ?? []) as $method) {
            if ('rdns' === ($method['type'] ?? '')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Take one lookup from the site-wide budget of the current minute.
     *
     * @return bool False when the budget is used up.
     */
    private static function take_dns_budget(): bool
    {
        /**
         * Filters how many reverse DNS lookups ordinary requests may cause per minute.
         *
         * @since 3.11.5
         *
         * @param int $limit Lookups per minute for the whole site. 0 switches them off.
         */
        $limit = (int) apply_filters('forge12_security/bot_verification/dns_budget', self::DNS_BUDGET_PER_MINUTE);

        if ($limit <= 0) {
            return false;
        }

        $minute = intdiv(time(), MINUTE_IN_SECONDS);
        $state  = get_transient(self::DNS_BUDGET_KEY);

        if (!is_array($state) || (int) ($state['minute'] ?? 0) !== $minute) {
            $state = ['minute' => $minute, 'used' => 0];
        }

        if ((int) $state['used'] >= $limit) {
            return false;
        }

        $state['used'] = (int) $state['used'] + 1;
        set_transient(self::DNS_BUDGET_KEY, $state, 2 * MINUTE_IN_SECONDS);

        return true;
    }

    /**
     * The transient key a verdict is cached under.
     *
     * The DNS flag belongs in the key: a verdict reached without asking DNS is
     * a weaker answer, and handing it back to a caller that would have asked
     * would cache away the very check it wanted.
     *
     * @param array  $bot       A catalog entry.
     * @param string $ip        The raw client address.
     * @param bool   $allow_dns Whether DNS was allowed.
     * @return string
     */
    private static function cache_key(array $bot, string $ip, bool $allow_dns): string
    {
        $claimed = (string) ($bot['name'] ?? $bot['pattern'] ?? '');

        return 'f12sec_botverify_' . md5(wp_hash($ip . '|' . $claimed . '|' . ($allow_dns ? 'dns' : 'nodns')));
    }

    /**
     * Check a request against a known catalog entry.
     *
     * @param array  $bot       A catalog entry, or at minimum an array with a pattern key.
     * @param string $ip        The raw client address.
     * @param bool   $allow_dns Whether reverse DNS may be used. Callers that run on
     *                          every request pass false: a resolver that is slow to
     *                          answer would hold the request open while it thinks.
     * @return array{claimed: string, vendor: string, verdict: string, method: string, reason: string}
     * @since  3.3.46
     */
    public static function verify_claim(array $bot, string $ip, bool $allow_dns = true): array
    {
        $claimed = (string) ($bot['name'] ?? $bot['pattern'] ?? '');
        $vendor  = (string) ($bot['vendor'] ?? '');
        $methods = (array) ($bot['methods'] ?? []);

        if (empty($methods)) {
            return self::result($claimed, $vendor, self::UNVERIFIABLE, 'none', 'no_method_published');
        }

        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return self::result($claimed, $vendor, self::UNVERIFIABLE, 'none', 'no_usable_address');
        }

        // Only a verdict that cost a lookup is kept. One reached without DNS is
        // a walk through a list in memory and cheaper than reading it back;
        // storing it was a database write per new address (since 3.11.5 not).
        $cache_key = $allow_dns ? self::cache_key($bot, $ip, true) : '';

        if ('' !== $cache_key) {
            $cached = get_transient($cache_key);

            if (is_array($cached) && isset($cached['verdict'])) {
                return $cached;
            }
        }

        // Ranges first: no network, no waiting, and the only method some
        // vendors offer. Reverse DNS is asked afterwards and only if needed,
        // because it costs the visitor a blocking lookup.
        $result = self::run_methods($methods, $claimed, $vendor, $ip, $allow_dns);

        /**
         * Filter the verdict on a bot claim.
         *
         * @since 3.3.46
         *
         * @param array  $result The verdict, with claimed, vendor, verdict, method and reason.
         * @param array  $bot    The catalog entry that was checked.
         * @param string $ip     The raw client address.
         */
        $result = (array) apply_filters('forge12_security/bot_verification/verdict', $result, $bot, $ip);

        $ttl = self::VERIFIED === $result['verdict']
            ? self::CACHE_VERIFIED
            : (self::FORGED === $result['verdict'] ? self::CACHE_FORGED : self::CACHE_UNVERIFIABLE);

        if ('' !== $cache_key) {
            set_transient($cache_key, $result, $ttl);
        }

        return $result;
    }

    /**
     * Run the published methods for a bot in order of cost.
     *
     * @param array  $methods   The method descriptors from the catalog.
     * @param string $claimed   The claimed bot name.
     * @param string $vendor    The vendor name.
     * @param string $ip        The raw client address.
     * @param bool   $allow_dns Whether reverse DNS may be used.
     * @return array The verdict.
     * @since  3.3.46
     */
    private static function run_methods(array $methods, string $claimed, string $vendor, string $ip, bool $allow_dns = true): array
    {
        $best = self::result($claimed, $vendor, self::UNVERIFIABLE, 'none', 'no_method_answered');

        // Address ranges before DNS: one is a lookup in memory, the other holds
        // up the request while a resolver answers.
        usort($methods, static function (array $a, array $b): int {
            $rank = static fn(array $m): int => ('ip_ranges' === ($m['type'] ?? '')) ? 0 : 1;

            return $rank($a) <=> $rank($b);
        });

        foreach ($methods as $method) {
            $type = (string) ($method['type'] ?? '');

            if ('rdns' === $type && !$allow_dns) {
                if (self::UNVERIFIABLE === $best['verdict']) {
                    $best = self::result($claimed, $vendor, self::UNVERIFIABLE, $type, 'dns_check_skipped');
                }

                continue;
            }

            $verdict = 'ip_ranges' === $type
                ? self::check_ranges($method, $ip)
                : ('rdns' === $type ? self::check_rdns($method, $ip) : null);

            if (null === $verdict) {
                continue;
            }

            if (self::VERIFIED === $verdict['verdict']) {
                return self::result($claimed, $vendor, self::VERIFIED, $type, $verdict['reason']);
            }

            // A disproof only counts as one where the vendor stands behind the
            // method. Everywhere else a mismatch means we learned nothing.
            if (self::FORGED === $verdict['verdict'] && self::UNVERIFIABLE === $best['verdict']) {
                $best = self::result($claimed, $vendor, self::FORGED, $type, $verdict['reason']);
                continue;
            }

            if (self::UNVERIFIABLE === $best['verdict']) {
                $best = self::result($claimed, $vendor, self::UNVERIFIABLE, $type, $verdict['reason']);
            }
        }

        return $best;
    }

    /**
     * Check an address against a vendor's published ranges.
     *
     * @param array  $method The method descriptor, carrying the feed id.
     * @param string $ip     The raw client address.
     * @return array|null Verdict and reason, or null when the feed is unknown.
     * @since  3.3.46
     */
    private static function check_ranges(array $method, string $ip): ?array
    {
        $feed_id = (string) ($method['feed'] ?? '');
        $feeds   = self::get_ranges();
        $feed    = $feeds[$feed_id] ?? null;

        if (null === $feed || empty($feed['prefixes'])) {
            return ['verdict' => self::UNVERIFIABLE, 'reason' => 'range_list_missing'];
        }

        foreach ((array) $feed['prefixes'] as $cidr) {
            if (self::ip_in_cidr($ip, (string) $cidr)) {
                // Membership is proof even if the list is old. A range that was
                // the vendor's yesterday is still the vendor's today.
                return ['verdict' => self::VERIFIED, 'reason' => 'in_published_range'];
            }
        }

        // Absence is only proof while the list is current. Vendors add ranges
        // between our releases, and a site with the weekly refresh switched off
        // must not start rejecting a crawler because its copy aged out.
        if (self::feed_is_stale($feed)) {
            return ['verdict' => self::UNVERIFIABLE, 'reason' => 'range_list_stale'];
        }

        return [
            'verdict' => 'forged' === ($method['on_mismatch'] ?? 'forged') ? self::FORGED : self::UNVERIFIABLE,
            'reason'  => 'not_in_published_range',
        ];
    }

    /**
     * Check an address by forward-confirmed reverse DNS.
     *
     * @param array  $method The method descriptor, carrying the expected suffixes.
     * @param string $ip     The raw client address.
     * @return array|null Verdict and reason.
     * @since  3.3.46
     */
    private static function check_rdns(array $method, string $ip): ?array
    {
        $suffixes = (array) ($method['suffixes'] ?? []);

        if (empty($suffixes)) {
            return ['verdict' => self::UNVERIFIABLE, 'reason' => 'no_suffixes_configured'];
        }

        $hostname = @gethostbyaddr($ip);

        // No PTR record, or the resolver did not answer. That is not evidence
        // of a lie — it is the absence of evidence, and it used to be treated
        // as a confession.
        if (false === $hostname || '' === $hostname || $hostname === $ip) {
            return ['verdict' => self::UNVERIFIABLE, 'reason' => 'no_ptr_record'];
        }

        $hostname = strtolower(rtrim($hostname, '.'));
        $matched  = false;

        foreach ($suffixes as $suffix) {
            $suffix = strtolower((string) $suffix);

            if ('' !== $suffix && substr($hostname, -strlen($suffix)) === $suffix) {
                $matched = true;
                break;
            }
        }

        if (!$matched) {
            return [
                'verdict' => 'forged' === ($method['on_mismatch'] ?? 'forged') ? self::FORGED : self::UNVERIFIABLE,
                'reason'  => 'ptr_outside_vendor_domain',
            ];
        }

        // Forward confirmation: anybody can put a PTR record on their own
        // address, so the hostname has to point back.
        $forward = @gethostbynamel($hostname);

        if (empty($forward)) {
            return ['verdict' => self::UNVERIFIABLE, 'reason' => 'forward_lookup_failed'];
        }

        if (in_array($ip, $forward, true)) {
            return ['verdict' => self::VERIFIED, 'reason' => 'forward_confirmed_rdns'];
        }

        return [
            'verdict' => 'forged' === ($method['on_mismatch'] ?? 'forged') ? self::FORGED : self::UNVERIFIABLE,
            'reason'  => 'forward_lookup_mismatch',
        ];
    }

    /**
     * Is an address inside a CIDR block?
     *
     * Handles IPv4 and IPv6 by comparing the packed forms bit by bit, which is
     * the only way that works for both without special cases.
     *
     * @param string $ip   The address to test.
     * @param string $cidr The block, in prefix/length notation.
     * @return bool True when the address falls inside the block.
     * @since  3.3.46
     */
    public static function ip_in_cidr(string $ip, string $cidr): bool
    {
        if (false === strpos($cidr, '/')) {
            return false;
        }

        [$subnet, $mask] = explode('/', $cidr, 2);

        if (!ctype_digit($mask)) {
            return false;
        }

        $mask       = (int) $mask;
        $ip_packed  = @inet_pton($ip);
        $net_packed = @inet_pton($subnet);

        if (false === $ip_packed || false === $net_packed) {
            return false;
        }

        // An IPv4 address is never inside an IPv6 block and the other way round.
        if (strlen($ip_packed) !== strlen($net_packed)) {
            return false;
        }

        $bits = strlen($ip_packed) * 8;

        if ($mask < 0 || $mask > $bits) {
            return false;
        }

        $whole_bytes = intdiv($mask, 8);
        $rest_bits   = $mask % 8;

        if ($whole_bytes > 0 && strncmp($ip_packed, $net_packed, $whole_bytes) !== 0) {
            return false;
        }

        if (0 === $rest_bits) {
            return true;
        }

        $byte_mask = ~((1 << (8 - $rest_bits)) - 1) & 0xFF;

        return (ord($ip_packed[$whole_bytes]) & $byte_mask) === (ord($net_packed[$whole_bytes]) & $byte_mask);
    }

    /**
     * Whether a string is a well-formed block in prefix/length notation.
     *
     * The address has to be valid and the length a plain number that fits its
     * family: 0 to 32 for IPv4, 0 to 128 for IPv6. `1.2.3.4/`, `/abc` and
     * `1.2.3.4/33` are not blocks, and a check that read them as length 0
     * matched every address there is.
     *
     * @param string $cidr The candidate.
     * @return bool
     * @since  3.11.5
     */
    public static function is_valid_cidr(string $cidr): bool
    {
        $parts = explode('/', trim($cidr));

        if (2 !== count($parts) || !preg_match('/^\d{1,3}$/', $parts[1])) {
            return false;
        }

        $packed = @inet_pton($parts[0]);

        if (false === $packed || !filter_var($parts[0], FILTER_VALIDATE_IP)) {
            return false;
        }

        return (int) $parts[1] <= strlen($packed) * 8;
    }

    /**
     * Is a feed too old to prove a negative?
     *
     * @param array $feed The feed record.
     * @return bool True when absence from this list means nothing any more.
     * @since  3.3.46
     */
    public static function feed_is_stale(array $feed): bool
    {
        $age = self::feed_age_days($feed);

        if (null === $age) {
            return true;
        }

        return $age > self::max_range_age_days();
    }

    /**
     * How old a feed's data is, in days.
     *
     * @param array $feed The feed record.
     * @return int|null Age in days, or null when it carries no usable date.
     * @since  3.3.46
     */
    public static function feed_age_days(array $feed): ?int
    {
        $stamp = (string) ($feed['fetched'] ?? $feed['creationTime'] ?? '');

        if ('' === $stamp) {
            return null;
        }

        $time = strtotime($stamp);

        if (false === $time) {
            return null;
        }

        return (int) floor((time() - $time) / DAY_IN_SECONDS);
    }

    /**
     * The age at which a range list stops being able to disprove a claim.
     *
     * @return int Days.
     * @since  3.3.46
     */
    public static function max_range_age_days(): int
    {
        $catalog = self::get_catalog_file();
        $days    = (int) ($catalog['max_range_age_days'] ?? 45);

        /**
         * Filter how long a published range list stays usable for a negative verdict.
         *
         * @since 3.3.46
         *
         * @param int $days Days. Raising this makes the plugin trust an ageing list longer.
         */
        return max(1, (int) apply_filters('forge12_security/bot_verification/max_range_age_days', $days));
    }

    /**
     * The bot catalog.
     *
     * @return array List of catalog entries.
     * @since  3.3.46
     */
    public static function get_catalog(): array
    {
        if (null !== self::$catalog) {
            return self::$catalog;
        }

        $file = self::get_catalog_file();

        /**
         * Filter the list of bots and how each of them can be verified.
         *
         * @since 3.3.46
         *
         * @param array $bots Catalog entries.
         */
        self::$catalog = (array) apply_filters('forge12_security/bot_verification/catalog', (array) ($file['bots'] ?? []));

        return self::$catalog;
    }

    /**
     * The published address ranges, bundled file overlaid with any refresh.
     *
     * @return array Feed id mapped to its record.
     * @since  3.3.46
     */
    public static function get_ranges(): array
    {
        if (null !== self::$ranges) {
            return self::$ranges;
        }

        $bundled = self::read_json(F12_SECURITY_DIR . 'data/bot-ip-ranges.json');
        $feeds   = (array) ($bundled['feeds'] ?? []);

        $stored = get_option(self::OPTION_RANGES, []);

        if (is_array($stored)) {
            foreach ($stored as $id => $feed) {
                if (!is_array($feed) || empty($feed['prefixes'])) {
                    continue;
                }

                $shipped_age = isset($feeds[$id]) ? self::feed_age_days($feeds[$id]) : null;
                $stored_age  = self::feed_age_days($feed);

                // Only let a refreshed copy win while it is actually newer, so
                // a stale option cannot bury a fresher shipped list after an
                // update.
                if (null === $stored_age) {
                    continue;
                }

                if (null === $shipped_age || $stored_age <= $shipped_age) {
                    $feed['source'] = 'refreshed';
                    $feeds[$id]     = $feed;
                }
            }
        }

        /**
         * Filter the published address ranges used to verify bots.
         *
         * @since 3.3.46
         *
         * @param array $feeds Feed id mapped to its record.
         */
        self::$ranges = (array) apply_filters('forge12_security/bot_verification/ranges', $feeds);

        return self::$ranges;
    }

    /**
     * What the admin screen needs to explain the state of verification.
     *
     * @return array{feeds: array, bots: array, stale_days: int, last_refresh: array}
     * @since  3.3.46
     */
    public static function get_status(): array
    {
        $feeds = [];

        foreach (self::get_ranges() as $id => $feed) {
            $feeds[] = [
                'id'       => (string) $id,
                'vendor'   => (string) ($feed['vendor'] ?? ''),
                'label'    => (string) ($feed['label'] ?? ''),
                'url'      => (string) ($feed['url'] ?? ''),
                'prefixes' => count((array) ($feed['prefixes'] ?? [])),
                'age_days' => self::feed_age_days($feed),
                'stale'    => self::feed_is_stale($feed),
                'source'   => (string) ($feed['source'] ?? 'bundled'),
            ];
        }

        $bots = [];

        foreach (self::get_catalog() as $bot) {
            $types = [];

            foreach ((array) ($bot['methods'] ?? []) as $method) {
                $types[] = (string) ($method['type'] ?? '');
            }

            $bots[] = [
                'name'       => (string) ($bot['name'] ?? $bot['pattern'] ?? ''),
                'pattern'    => (string) ($bot['pattern'] ?? ''),
                'vendor'     => (string) ($bot['vendor'] ?? ''),
                'methods'    => array_values(array_filter($types)),
                'verifiable' => !empty($bot['methods']),
                'note'       => (string) ($bot['note'] ?? ''),
                'docs'       => (string) ($bot['docs'] ?? ''),
            ];
        }

        return [
            'feeds'        => $feeds,
            'bots'         => $bots,
            'stale_days'   => self::max_range_age_days(),
            'last_refresh' => (array) get_option(self::OPTION_REFRESH_STATE, []),
        ];
    }

    /**
     * The User-Agent of the weekly download.
     *
     * The plugin and its version only. The lists are public and nothing about
     * the site is needed to fetch them; until 3.11.4 the site address went to
     * ten vendors every week without anybody having agreed to it. The operator
     * can switch it on (firewall_bot_ranges_identify_site), and the privacy
     * page then says so.
     *
     * @return string The User-Agent header value.
     * @since  3.11.5
     */
    public static function refresh_user_agent(): string
    {
        $agent    = 'forge12-security/' . F12_SECURITY_VERSION;
        $settings = (array) \Forge12\Security\Forge12_Security::getInstance()->get_settings();

        if (!empty($settings['firewall_bot_ranges_identify_site'])) {
            $agent .= '; ' . home_url('/');
        }

        return $agent;
    }

    /**
     * Fetch the published range lists again.
     *
     * Every failure mode here ends with the previous list still in place: a
     * feed that times out, answers with something that is not a prefix list, or
     * suddenly shrinks to a handful of entries changes nothing. The worst case
     * is data that ages, and ageing data stops being able to block anybody
     * rather than starting to block the wrong people.
     *
     * @return array Report per feed.
     * @since  3.3.46
     */
    public static function refresh_ranges(): array
    {
        $current = self::get_ranges();
        $stored  = get_option(self::OPTION_RANGES, []);
        $stored  = is_array($stored) ? $stored : [];
        $report  = [];

        foreach ($current as $id => $feed) {
            $url = (string) ($feed['url'] ?? '');

            if ('' === $url) {
                continue;
            }

            $response = wp_remote_get($url, [
                'timeout'    => 15,
                'user-agent' => self::refresh_user_agent(),
            ]);

            if (is_wp_error($response) || 200 !== (int) wp_remote_retrieve_response_code($response)) {
                $report[$id] = [
                    'status' => 'unreachable',
                    'kept'   => count((array) ($feed['prefixes'] ?? [])),
                ];
                continue;
            }

            $data = json_decode((string) wp_remote_retrieve_body($response), true);

            if (!is_array($data) || empty($data['prefixes']) || !is_array($data['prefixes'])) {
                $report[$id] = [
                    'status' => 'malformed',
                    'kept'   => count((array) ($feed['prefixes'] ?? [])),
                ];
                continue;
            }

            $prefixes = self::normalize_prefixes($data['prefixes']);

            // A list that collapsed to almost nothing is a broken endpoint, not
            // a vendor that gave up its address space.
            if (count($prefixes) < 3) {
                $report[$id] = [
                    'status' => 'implausible',
                    'kept'   => count((array) ($feed['prefixes'] ?? [])),
                ];
                continue;
            }

            $stored[$id] = [
                'vendor'       => (string) ($feed['vendor'] ?? ''),
                'label'        => (string) ($feed['label'] ?? ''),
                'url'          => $url,
                'creationTime' => isset($data['creationTime']) ? (string) $data['creationTime'] : '',
                'fetched'      => gmdate('c'),
                'prefixes'     => $prefixes,
            ];

            $report[$id] = ['status' => 'ok', 'prefixes' => count($prefixes)];
        }

        update_option(self::OPTION_RANGES, $stored, false);
        update_option(self::OPTION_REFRESH_STATE, ['time' => gmdate('c'), 'report' => $report], false);

        self::$ranges = null;

        return $report;
    }

    /**
     * Turn feed entries into a flat list of usable CIDR blocks.
     *
     * @param array $entries Raw entries from a vendor feed.
     * @return array List of CIDR strings.
     * @since  3.3.46
     */
    private static function normalize_prefixes(array $entries): array
    {
        $out = [];

        foreach ($entries as $entry) {
            if (!is_array($entry)) {
                continue;
            }

            foreach (['ipv4Prefix', 'ipv6Prefix'] as $key) {
                if (empty($entry[$key]) || !is_string($entry[$key])) {
                    continue;
                }

                $cidr = trim($entry[$key]);

                if (false === strpos($cidr, '/')) {
                    continue;
                }

                [$subnet, $mask] = explode('/', $cidr, 2);

                if (!ctype_digit($mask) || false === @inet_pton($subnet)) {
                    continue;
                }

                $packed = inet_pton($subnet);
                $mask   = (int) $mask;

                // A block wide enough to cover strangers proves nothing, and a
                // vendor feed should never contain one. Refuse it rather than
                // hand out verified status to a whole /4.
                if (4 === strlen($packed) && ($mask < 8 || $mask > 32)) {
                    continue;
                }

                if (16 === strlen($packed) && ($mask < 19 || $mask > 128)) {
                    continue;
                }

                $out[$cidr] = true;
            }
        }

        return array_keys($out);
    }

    /**
     * The parsed catalog file.
     *
     * @return array The decoded file, or an empty array.
     * @since  3.3.46
     */
    private static function get_catalog_file(): array
    {
        static $file = null;

        if (null === $file) {
            $file = self::read_json(F12_SECURITY_DIR . 'data/bot-verification.json');
        }

        return $file;
    }

    /**
     * Read and decode one of the bundled data files.
     *
     * @param string $path Absolute path.
     * @return array Decoded contents, or an empty array.
     * @since  3.3.46
     */
    private static function read_json(string $path): array
    {
        if (!file_exists($path)) {
            return [];
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local plugin data file.
        $data = json_decode((string) file_get_contents($path), true);

        return is_array($data) ? $data : [];
    }

    /**
     * Shape a verdict.
     *
     * @param string $claimed The claimed bot name.
     * @param string $vendor  The vendor name.
     * @param string $verdict One of the class constants.
     * @param string $method  The method that produced it.
     * @param string $reason  A machine-readable reason.
     * @return array{claimed: string, vendor: string, verdict: string, method: string, reason: string}
     * @since  3.3.46
     */
    private static function result(string $claimed, string $vendor, string $verdict, string $method, string $reason): array
    {
        return [
            'claimed' => $claimed,
            'vendor'  => $vendor,
            'verdict' => $verdict,
            'method'  => $method,
            'reason'  => $reason,
        ];
    }

    /**
     * Forget everything cached in this request.
     *
     * @return void
     * @since  3.3.46
     */
    public static function reset_cache(): void
    {
        self::$catalog = null;
        self::$ranges  = null;
    }
}

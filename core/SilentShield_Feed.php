<?php
/**
 * Signed SilentShield reputation feed: verify, store, look up.
 *
 * Fail-closed throughout: on any doubt verify() answers null and the list
 * already stored stays in place. The payload is never re-serialised; the
 * signature is checked over exactly the bytes that arrived.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * Verifies the feed envelope, keeps the list and answers fingerprint lookups.
 */
final class SilentShield_Feed
{
    public const OPTION_FEED = 'f12sec_ss_feed';
    public const OPTION_META = 'f12sec_ss_feed_meta';
    public const MAX_ENTRIES = 5000;

    /** Largest response body that is looked at, in bytes. 5000 entries come to well under 1 MiB. */
    public const MAX_BODY_BYTES = 2097152;

    /**
     * Pinned Ed25519 public keys (key_id => base64), public values of the
     * production service. A key is added here by a plugin update, never at
     * runtime; verify() refuses any key_id that is not listed.
     */
    public const FEED_PUBLIC_KEYS = [
        'rep-45c7b5d8' => 'btmz3qKtwUgFq3v3iBaQE6GGIuQx142WrWzu3+J+UPY=',
    ];

    /** The feed's account_scope: 16 lowercase hex characters. */
    public const SCOPE_PATTERN = '/^[0-9a-f]{16}$/D';

    private const LEVELS = ['block', 'challenge'];
    private const CONFS  = ['high', 'medium'];

    /** Per-request cache of the stored list (null = not loaded yet). */
    private static ?array $cache = null;

    /** Per-request cache of the stored meta. */
    private static ?array $meta_cache = null;

    /**
     * Can this server check a signature at all?
     *
     * @return bool
     */
    private static function can_verify(): bool
    {
        return function_exists('sodium_crypto_sign_verify_detached')
            && defined('SODIUM_CRYPTO_SIGN_BYTES')
            && defined('SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES');
    }

    /**
     * Verify a raw feed response, in the fixed order.
     *
     * @param string     $body        Raw response body (envelope JSON).
     * @param array|null $public_keys key_id => base64 public key; tests only, otherwise the constant.
     * @return array|null The parsed payload, or null when it must be refused.
     */
    public static function verify(string $body, ?array $public_keys = null): ?array
    {
        if (!self::can_verify()) {
            return null;
        }

        $keys = $public_keys ?? self::FEED_PUBLIC_KEYS;

        // Before anything is decoded: a body this large is not our feed.
        if (strlen($body) > self::MAX_BODY_BYTES) {
            return self::refuse('the response is larger than any feed can be');
        }

        // 1. Envelope well formed; payload MUST be a string.
        $envelope = json_decode($body, true);

        if (!is_array($envelope)) {
            return self::refuse('the envelope is not valid JSON');
        }

        foreach (['payload', 'sig', 'key_id'] as $field) {
            if (!isset($envelope[$field]) || !is_string($envelope[$field]) || '' === $envelope[$field]) {
                return self::refuse("envelope field '$field' is missing or not a string");
            }
        }

        // 2. Pinned key.
        if (!isset($keys[$envelope['key_id']]) || !is_string($keys[$envelope['key_id']])) {
            return self::refuse('the key_id is not pinned');
        }

        $public_key = base64_decode($keys[$envelope['key_id']], true);

        if (false === $public_key || SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES !== strlen($public_key)) {
            return self::refuse('the pinned key is not a valid Ed25519 public key');
        }

        // 3. Signature over the RAW payload bytes.
        $sig = base64_decode($envelope['sig'], true);

        if (false === $sig || SODIUM_CRYPTO_SIGN_BYTES !== strlen($sig)) {
            return self::refuse('the signature is not valid base64 of the right length');
        }

        if (!sodium_crypto_sign_verify_detached($sig, $envelope['payload'], $public_key)) {
            return self::refuse('the signature does not verify');
        }

        // 4. Only now parse the payload.
        $payload = json_decode($envelope['payload'], true);

        if (!is_array($payload)) {
            return self::refuse('the payload is not valid JSON');
        }

        foreach (['seq', 'issued', 'expires', 'entries'] as $field) {
            if (!array_key_exists($field, $payload)) {
                return self::refuse("payload field '$field' is missing");
            }
        }

        foreach (['seq', 'issued', 'expires'] as $field) {
            if (!is_int($payload[$field])) {
                return self::refuse("payload field '$field' is not an integer");
            }
        }

        if (!is_array($payload['entries'])) {
            return self::refuse('payload entries is not an array');
        }

        if (count($payload['entries']) > self::MAX_ENTRIES) {
            return self::refuse('the feed carries more than ' . self::MAX_ENTRIES . ' entries');
        }

        // 5. Every entry valid, or the whole feed is not trusted.
        foreach ($payload['entries'] as $entry) {
            if (!self::entry_is_valid($entry)) {
                return self::refuse('the feed contains a malformed entry');
            }
        }

        // 6. Rollback protection.
        $meta = self::meta();

        if ($payload['seq'] < (int) ($meta['seq'] ?? 0)) {
            return self::refuse('seq ' . $payload['seq'] . ' is below the last accepted one');
        }

        // 7. Still fresh.
        if ($payload['expires'] < time()) {
            return self::refuse('the feed has expired');
        }

        return $payload;
    }

    /**
     * Store a verified payload. The key_id is kept in the meta when given.
     *
     * @param array $payload Verified payload (seq, expires, entries).
     * @return void
     */
    public static function store(array $payload): void
    {
        $map = [];

        foreach ((array) ($payload['entries'] ?? []) as $entry) {
            if (!self::entry_is_valid($entry)) {
                continue;
            }
            $map[$entry['fp']] = [
                'level' => $entry['level'],
                'conf'  => $entry['conf'],
                'exp'   => $entry['exp'],
            ];
        }

        $scope = isset($payload['account_scope']) && is_string($payload['account_scope']) ? $payload['account_scope'] : '';

        $meta = [
            'seq'           => (int) ($payload['seq'] ?? 0),
            'issued'        => (int) ($payload['issued'] ?? 0),
            'expires'       => (int) ($payload['expires'] ?? 0),
            'key_id'        => (string) ($payload['key_id'] ?? ''),
            // The service's name for this account (16 hex). Stored only in the exact form it has; anything else is dropped.
            'account_scope' => 1 === preg_match(self::SCOPE_PATTERN, $scope) ? $scope : '',
            // Whether the service takes requests to lift a block right now. Signed with the list, so it cannot be set from outside;
            // only the boolean true counts.
            'unblock'       => true === ($payload['unblock'] ?? false),
        ];

        update_option(self::OPTION_FEED, $map, false);
        update_option(self::OPTION_META, $meta, false);

        self::$cache      = $map;
        self::$meta_cache = $meta;
    }

    /**
     * Look up a fingerprint. Expired entries and an expired list yield null.
     *
     * @param string $fp 64 lowercase hex characters.
     * @return array|null level, conf, exp.
     */
    public static function lookup(string $fp): ?array
    {
        $now  = time();
        $meta = self::meta();

        if ((int) ($meta['expires'] ?? 0) < $now) {
            return null;
        }

        if (null === self::$cache) {
            $list        = get_option(self::OPTION_FEED, []);
            self::$cache = is_array($list) ? $list : [];
        }

        $entry = self::$cache[$fp] ?? null;

        if (!is_array($entry) || (int) ($entry['exp'] ?? 0) < $now) {
            return null;
        }

        return $entry;
    }

    /**
     * The service's name for this account, taken from the last feed that verified.
     *
     * With it, and the visitor's own fingerprint, a block page can form the code the
     * request-unblocking page on silentshield.io understands: "<scope>.<fingerprint>".
     * Empty when no list is stored, the list has expired, or the feed carried none.
     *
     * @return string 16 hex characters or ''.
     */
    public static function account_scope(): string
    {
        $meta  = self::meta();
        $scope = isset($meta['account_scope']) && is_string($meta['account_scope']) ? $meta['account_scope'] : '';

        if ((int) ($meta['expires'] ?? 0) < time() || 1 !== preg_match(self::SCOPE_PATTERN, $scope)) {
            return '';
        }

        return $scope;
    }

    /**
     * Does the service take requests to lift a block at the moment?
     *
     * The service says so in the signed list. While it does not (the feature is off or
     * not yet released), a block page must not point to a form that cannot answer.
     *
     * @return bool
     */
    public static function unblock_offered(): bool
    {
        $meta = self::meta();

        return true === ($meta['unblock'] ?? false) && '' !== self::account_scope();
    }

    /**
     * Whether a list is stored and has not expired.
     *
     * Cheap: reads the meta only. Lets a caller skip building a fingerprint
     * when there is nothing to look it up in.
     *
     * @return bool
     */
    public static function has_current_list(): bool
    {
        return (int) (self::meta()['expires'] ?? 0) >= time();
    }

    /**
     * Drop the per-request caches.
     *
     * @return void
     */
    public static function reset_for_tests(): void
    {
        self::forget();
    }

    /**
     * Drop the per-request copies of the list and its meta.
     *
     * @return void
     */
    public static function forget(): void
    {
        self::$cache      = null;
        self::$meta_cache = null;
    }

    /**
     * The stored meta, cached per request.
     *
     * @return array
     */
    private static function meta(): array
    {
        if (null === self::$meta_cache) {
            $meta             = get_option(self::OPTION_META, []);
            self::$meta_cache = is_array($meta) ? $meta : [];
        }

        return self::$meta_cache;
    }

    /**
     * Is one feed entry well formed?
     *
     * @param mixed $entry Candidate entry.
     * @return bool
     */
    private static function entry_is_valid($entry): bool
    {
        return is_array($entry)
            && isset($entry['fp'], $entry['level'], $entry['conf'], $entry['exp'])
            && is_string($entry['fp'])
            && 1 === preg_match('/^[0-9a-f]{64}$/', $entry['fp'])
            && in_array($entry['level'], self::LEVELS, true)
            && in_array($entry['conf'], self::CONFS, true)
            && is_int($entry['exp']);
    }

    /**
     * Log why a feed was refused and answer null.
     *
     * @param string $reason Short reason.
     * @return null
     */
    private static function refuse(string $reason)
    {
        do_action('forge12_security/log', 'silentshield_feed_refused', $reason, 'warning');

        return null;
    }
}

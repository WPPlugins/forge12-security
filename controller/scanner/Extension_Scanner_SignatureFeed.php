<?php
/**
 * @package Forge12Security
 * @since   3.4.5
 */

namespace Forge12\Security\Controller;

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_FirewallRule;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Signatures and firewall rules that arrive between releases.
 *
 * Until now the malware signatures were a file inside this plugin, and a new
 * one reached a site only with the next release. That is the difference the
 * paid tier is sold on, and it was never built — the promise sat in both
 * readmes for months with nothing behind it.
 *
 * ## What this trusts, and what it does not
 *
 * The feed carries regular expressions that run on customer sites. Whoever
 * forges it can take a site down or have it delete its own files. So nothing
 * here is trusted because it arrived over HTTPS from the right host: every
 * snapshot is signed at build time with a key that never touches the server,
 * and this class verifies that signature before it looks at the contents.
 *
 * The order of the checks is not a matter of taste, and it is not mine to
 * choose: it is fixed in dokumentation/SIGNATUR-FORMAT.md and mirrored by
 * scripts/feed-verify.php in the API project. Where this class disagrees with
 * that script, this class is wrong.
 *
 * Two of the steps look redundant next to a valid signature and are not:
 *
 * - **seq** guards against rollback. A signature proves authorship, not
 *   freshness. Without it, anyone who controls the connection — or a stuck
 *   cache object — can pin an installation to an old, correctly signed rule
 *   set forever, and from the inside that looks exactly like "up to date".
 * - **expires_at** guards against a feed nobody publishes any more. Rules that
 *   stopped being maintained months ago are worse than no feed, because they
 *   are believed.
 *
 * ## The likelier failure is ours
 *
 * An attacker needs the private key. A catastrophically backtracking
 * expression needs one careless afternoon, and it takes a customer site down
 * just as thoroughly. Everything under "sanity" below exists for that: each
 * pattern is compiled and timed before it is allowed into the active set, the
 * backtrack limit is evaluated at match time so one bad rule disables itself
 * instead of taking the request with it, and there is a switch that falls back
 * to the shipped set.
 *
 * @since 3.4.5
 */
class Extension_Scanner_SignatureFeed extends BaseControllerComponent
{
    /**
     * The public keys this installation will accept a signature from.
     *
     * Always two: the current one and its successor. With a single pinned key
     * there is no rotation path — every installation that misses the plugin
     * update would be locked out the moment the key changes. With two, the
     * rotation is a non-event: the new key ships, the fleet updates, and only
     * then does signing switch over.
     *
     * @since 3.4.5
     */
    private const FEED_PUBLIC_KEYS = [
        '2026-08' => 'Eag0nl/Bh7127Snv2tiE+nAxZlbl5NrmljdUuR170/k=',
        '2026-11' => '67Z3dh4aZZqhOQEmg0IkjmHLya/syP0Tg/eN1oTLaFQ=',
    ];

    /** The product this installation accepts a feed for. */
    private const FEED_SLUG = 'f12-security';

    /** Where the feed is served. */
    private const FEED_URL = 'https://api.forge12.com/v1/signatures/';

    /** Cron hook for the scheduled fetch. */
    public const CRON_HOOK = 'f12sec_signature_feed_fetch';

    // Stored state. Deliberately separate options: the rules are large and read
    // on every scan, the bookkeeping is small and read on every fetch.
    private const OPT_SEQ   = 'f12sec_feed_seq';
    private const OPT_ETAG  = 'f12sec_feed_etag';
    private const OPT_RULES = 'f12sec_feed_rules';
    private const OPT_META  = 'f12sec_feed_meta';

    /**
     * How long a pattern may take on the sample before it is refused, in
     * seconds.
     *
     * Generous on purpose: this runs once per pattern when a feed is taken on,
     * on hardware we do not know. It is meant to catch the expression that
     * takes seconds, not the one that takes a millisecond too long.
     *
     * @since 3.4.5
     */
    private const PATTERN_BUDGET = 0.15;

    /**
     * Text the trial run matches every new pattern against.
     *
     * Short, but shaped like the things that make a bad expression explode:
     * long runs of one character, repeated groups, something that almost
     * matches to the very end.
     *
     * @since 3.4.5
     */
    private function pattern_sample(): string
    {
        // Eine Konstante darf str_repeat() nicht aufrufen, deshalb eine Methode.
        return '<?php $a = "' . str_repeat('a', 50) . '";'
            . ' $b = base64_decode("YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=");'
            . ' foreach ($x as $k => $v) { $out .= str_replace("a", "b", $v); } ?>'
            . str_repeat('aaaaaaaaXY', 40);
    }

    /**
     * Register the schedule and the filters the rules arrive through.
     *
     * @return void
     * @since  3.4.5
     */
    public function on_init(): void
    {
        // The rules are handed to the scanner whether or not the feed is
        // currently licensed: what was legitimately taken on stays until it
        // expires. Only fetching new ones needs a licence. add_feed_signatures()
        // itself checks the switch and the expiry date (F12S-30).
        add_filter('forge12_security/scanner/signatures', [$this, 'add_feed_signatures']);

        add_action(self::CRON_HOOK, [$this, 'fetch']);

        // The switch takes effect when it is saved: the firewall reads its
        // rules from the table, not from the filter above.
        add_action('update_option_f12_security_settings', [$this, 'on_settings_saved'], 10, 2);

        if (!$this->feed_enabled()) {
            return;
        }

        // On `init`, not earlier: scheduling reads settings and writes options,
        // and the plugin bootstraps before WordPress reaches init.
        add_action('init', [$this, 'maybe_schedule'], 20);
    }

    /**
     * Is fetching switched on?
     *
     * No licence check. Which rule set an installation is served is decided at
     * the other end, by the service: without a key it answers with the delayed
     * channel, with one it answers with the current channel. That is a
     * difference in the service, not a lock on code shipped here — the fetching,
     * the signature check and the rule application are the same in both cases,
     * and all of it is in this file.
     *
     * @return bool
     * @since  3.4.5
     */
    private function feed_enabled(): bool
    {
        $settings = Forge12_Security::getInstance()->get_settings();

        // The kill switch. Somebody who suspects a bad rule set turns this off
        // and is back on the shipped signatures with the next page load: the
        // scanner filter asks this, and saving the switch withdraws the
        // firewall rules (see on_settings_saved()).
        return !empty($settings['signature_feed_enabled']);
    }

    /**
     * Is the rule set that was taken on still within its expiry date?
     *
     * A snapshot without a readable expiry date counts as expired: every one
     * this class accepts carries one, so a missing date means the state is not
     * what this class wrote.
     *
     * @return bool
     * @since  3.11.5
     */
    public function is_fresh(): bool
    {
        $expires = $this->expires_at();

        return null !== $expires && $expires > time();
    }

    /**
     * The expiry date of the rule set taken on, as a timestamp.
     *
     * @return int|null Null when none is recorded or it cannot be read.
     */
    private function expires_at(): ?int
    {
        $meta = $this->status();
        $raw = (string) ($meta['expires'] ?? '');

        if ('' === $raw) {
            return null;
        }

        $expires = strtotime($raw);

        return false === $expires ? null : $expires;
    }

    /**
     * Withdraw the feed when its switch is saved as off.
     *
     * @param mixed $old_value The settings before the save.
     * @param mixed $value     The settings after it.
     * @return void
     * @since  3.11.5
     */
    public function on_settings_saved($old_value, $value): void
    {
        if (is_array($value) && !empty($value['signature_feed_enabled'])) {
            return;
        }

        wp_clear_scheduled_hook(self::CRON_HOOK);

        if ($this->holds_rules()) {
            $this->withdraw('disabled');
        }
    }

    /**
     * Is anything from the feed still in force?
     *
     * @return bool
     */
    private function holds_rules(): bool
    {
        if (false !== get_option(self::OPT_RULES, false)) {
            return true;
        }

        $model = new Model_FirewallRule(Forge12_Security::getInstance());

        return [] !== (array) $model->find(['rule_group' => 'feed']);
    }

    /**
     * Take everything the feed brought out of force.
     *
     * The scanner signatures and the firewall rules of the group "feed" go;
     * the ETag goes with them, because with it the next fetch would be told
     * "304, nothing new" and the rules would never come back. The sequence
     * number stays — rollback protection does not end with a withdrawal.
     *
     * @param string $reason 'disabled' or 'expired'.
     * @return void
     * @since  3.11.5
     */
    private function withdraw(string $reason): void
    {
        delete_option(self::OPT_RULES);
        delete_option(self::OPT_ETAG);

        // With an empty set the sync removes every feed row, hands an
        // operator's "off" on to the rule of the same name, and tells Pro's
        // loader to write its copy again.
        $this->sync_waf_rules([]);

        $meta = $this->status();
        $meta['rules'] = 0;
        $meta['withdrawn'] = $reason;
        $meta['withdrawn_at'] = current_time('mysql', true);
        update_option(self::OPT_META, $meta, false);

        do_action(
            'forge12_security/log',
            'feed_withdrawn',
            'expired' === $reason
                ? __('The rule feed expired and was withdrawn. The scanner and the firewall are back on the rules shipped with the plugin.', 'forge12-security')
                : __('The rule feed was switched off and withdrawn. The scanner and the firewall are back on the rules shipped with the plugin.', 'forge12-security'),
            'warning'
        );
    }

    /**
     * What the screen should say about the state of the feed, if anything.
     *
     * @return string Empty when there is nothing to point out.
     * @since  3.11.5
     */
    public function notice(): string
    {
        $meta = $this->status();
        $expires = $this->expires_at();

        if ('expired' === ($meta['withdrawn'] ?? '') || (null !== $expires && $expires <= time())) {
            return sprintf(
                /* translators: %s: date the rule feed expired */
                __('The rule feed expired on %s and is no longer in force. The scanner and the firewall use the rules shipped with the plugin until a fresh rule set arrives.', 'forge12-security'),
                null !== $expires ? wp_date(get_option('date_format'), $expires) : '?'
            );
        }

        if ('disabled' === ($meta['withdrawn'] ?? '')) {
            return __('The rule feed is switched off. The scanner and the firewall use the rules shipped with the plugin.', 'forge12-security');
        }

        return '';
    }

    /**
     * Put the next fetch on the schedule, spread out.
     *
     * Twelve hours give or take three, decided once per installation and kept.
     * Without the spread the whole fleet asks in the same minute after every
     * release, which is indistinguishable from an attack at the receiving end.
     *
     * @return void
     * @since  3.4.5
     */
    public function maybe_schedule(): void
    {
        if (wp_next_scheduled(self::CRON_HOOK)) {
            return;
        }

        $offset = (int) get_option('f12sec_feed_offset', 0);

        if ($offset < 1) {
            $offset = wp_rand(1, 6 * HOUR_IN_SECONDS);
            update_option('f12sec_feed_offset', $offset, false);
        }

        wp_schedule_event(time() + $offset, 'twicedaily', self::CRON_HOOK);
    }

    /**
     * Ask for a newer snapshot and take it on if it holds up.
     *
     * @return array{status: string, detail: string} What happened, for the log and the screen.
     * @since  3.4.5
     */
    public function fetch(): array
    {
        // Before anything else, and whatever the fetch below brings: a rule
        // set past its expiry date is withdrawn here. A feed nobody maintains
        // any more is exactly the one whose server stops answering, so this
        // must not wait for a successful download.
        if (null !== $this->expires_at() && !$this->is_fresh() && $this->holds_rules()) {
            $this->withdraw('expired');
        }

        if (!$this->feed_enabled()) {
            if ($this->holds_rules()) {
                $this->withdraw('disabled');
            }

            return $this->outcome('skipped', __('The rule feed is switched off.', 'forge12-security'));
        }

        // A failure is remembered for an hour so an outage at the other end
        // does not turn into a site that asks every few minutes.
        if (get_transient('f12sec_feed_backoff')) {
            return $this->outcome('backoff', __('Waiting after an earlier failure.', 'forge12-security'));
        }

        if (!$this->can_verify()) {
            return $this->outcome(
                'unavailable',
                __('This server has no sodium extension, so a signature cannot be checked. The shipped rules stay in place.', 'forge12-security')
            );
        }

        $key = (string) get_option('f12_security_license_key', '');

        $headers = ['Accept' => 'application/json'];

        // Sent only when there is one. A request without a key is not an error:
        // it is how an unlicensed installation asks for the delayed channel,
        // and the service answers it.
        if ('' !== $key) {
            // The header, never ?licenseKey= — a key in the query string ends
            // up in every access log and every cache key along the way, and
            // this is asked twice a day.
            $headers['X-License-Key'] = $key;
        }

        $etag = (string) get_option(self::OPT_ETAG, '');

        if ('' !== $etag) {
            $headers['If-None-Match'] = $etag;
        }

        $args = [
            'timeout' => 15,
            'headers' => $headers,
        ];

        // Without a key the request names the plugin and its version, not the
        // site: WordPress' default User-Agent carries home_url(), and nothing
        // about the site is needed for the delayed channel. With a key the
        // default stays, so the validation on the service's side keeps the
        // site address it has always received with the key.
        if ('' === $key) {
            $args['user-agent'] = 'forge12-security/' . F12_SECURITY_VERSION;
        }

        $response = wp_remote_get(self::FEED_URL . self::FEED_SLUG, $args);

        if (is_wp_error($response)) {
            set_transient('f12sec_feed_backoff', 1, HOUR_IN_SECONDS);

            return $this->outcome('error', $response->get_error_message());
        }

        $code = (int) wp_remote_retrieve_response_code($response);

        // 304 is the normal answer, not an event.
        if (304 === $code) {
            return $this->outcome('unchanged', __('No new rules.', 'forge12-security'));
        }

        // Neither of these is a fault, and neither belongs in front of a user
        // as an error: 403 means this licence does not cover the feed, 404 that
        // nothing has been published yet.
        if (403 === $code || 404 === $code) {
            set_transient('f12sec_feed_backoff', 1, 6 * HOUR_IN_SECONDS);

            return $this->outcome('none', __('No rule feed is available for this licence.', 'forge12-security'));
        }

        if (401 === $code) {
            return $this->outcome('unlicensed', __('The licence key was refused.', 'forge12-security'));
        }

        if (429 === $code || $code >= 500) {
            set_transient('f12sec_feed_backoff', 1, 2 * HOUR_IN_SECONDS);

            return $this->outcome('error', sprintf(
                /* translators: %d: HTTP status code */
                __('The rule server answered %d.', 'forge12-security'),
                $code
            ));
        }

        if (200 !== $code) {
            return $this->outcome('error', sprintf(
                /* translators: %d: HTTP status code */
                __('Unexpected answer %d.', 'forge12-security'),
                $code
            ));
        }

        $verified = $this->verify((string) wp_remote_retrieve_body($response));

        if (null === $verified) {
            // Deliberately not backed off: a snapshot that fails verification
            // is a reason to look, not to stop asking.
            return $this->outcome('rejected', __('The rule set was refused and the previous one is still in place.', 'forge12-security'));
        }

        $applied = $this->apply($verified);

        update_option(self::OPT_SEQ, (int) $verified['seq'], false);
        update_option(self::OPT_ETAG, (string) wp_remote_retrieve_header($response, 'etag'), false);

        $this->remember_meta([
            'channel'   => (string) wp_remote_retrieve_header($response, 'x-feed-channel'),
            'published' => (string) wp_remote_retrieve_header($response, 'x-feed-published'),
            'seq'       => (int) $verified['seq'],
            'rules'     => $applied['accepted'],
            'refused'   => $applied['refused'],
            'expires'   => (string) $verified['expires_at'],
        ]);

        return $this->outcome('applied', sprintf(
            /* translators: %d: number of rules taken on */
            _n('%d rule taken on.', '%d rules taken on.', (int) $applied['accepted'], 'forge12-security'),
            $applied['accepted']
        ) . ' ' . sprintf(
            /* translators: %d: number of rules refused */
            _n('%d rule refused.', '%d rules refused.', (int) $applied['refused'], 'forge12-security'),
            $applied['refused']
        ));
    }

    /**
     * Can this server check a signature at all?
     *
     * Without sodium the answer is to keep the shipped rules, never to apply
     * an unverified feed. PHP 8.1 carries the extension in almost every build;
     * where it is missing, the plugin says so rather than quietly doing less.
     *
     * @return bool
     * @since  3.4.5
     */
    private function can_verify(): bool
    {
        return function_exists('sodium_crypto_sign_verify_detached')
            && defined('SODIUM_CRYPTO_SIGN_BYTES')
            && defined('SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES');
    }

    /**
     * The verification, in the order the specification fixes.
     *
     * Every step is fail-closed: on any doubt the answer is null and the rules
     * already in place stay. The payload is never re-serialised — what is
     * checked is exactly what arrived, because re-encoding it would break the
     * signature at the first difference in whitespace, key order or escaping.
     *
     * @param string $body The raw response body.
     * @return array|null The parsed payload, or null when it must be refused.
     * @since  3.4.5
     */
    public function verify(string $body): ?array
    {
        // 0. No way to check — do not start.
        if (!$this->can_verify()) {
            return null;
        }

        // 1. Envelope well formed? payload MUST be a string.
        $envelope = json_decode($body, true);

        if (!is_array($envelope)) {
            return $this->refuse('the envelope is not valid JSON');
        }

        foreach (['payload', 'sig', 'key_id'] as $field) {
            if (!isset($envelope[$field]) || !is_string($envelope[$field]) || '' === $envelope[$field]) {
                return $this->refuse("envelope field '$field' is missing or not a string");
            }
        }

        // 2. Pinned key?
        $pinned = $this->public_keys();

        if (!isset($pinned[$envelope['key_id']]) || !is_string($pinned[$envelope['key_id']])) {
            return $this->refuse("key_id '" . $envelope['key_id'] . "' is not pinned");
        }

        $public_key = base64_decode($pinned[$envelope['key_id']], true);

        if (false === $public_key || SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES !== strlen($public_key)) {
            return $this->refuse('the pinned key is not a valid Ed25519 public key');
        }

        // 3. Signature over the RAW payload bytes.
        $sig = base64_decode($envelope['sig'], true);

        if (false === $sig || SODIUM_CRYPTO_SIGN_BYTES !== strlen($sig)) {
            return $this->refuse('the signature is not valid base64 of the right length');
        }

        if (!sodium_crypto_sign_verify_detached($sig, $envelope['payload'], $public_key)) {
            return $this->refuse('the signature does not verify');
        }

        // 4. ONLY NOW parse the payload. Before this line it was input from
        //    outside with nothing vouching for it.
        $payload = json_decode($envelope['payload'], true);

        if (!is_array($payload)) {
            return $this->refuse('the payload is not valid JSON');
        }

        foreach (['slug', 'seq', 'published_at', 'expires_at', 'rules'] as $field) {
            if (!array_key_exists($field, $payload)) {
                return $this->refuse("payload field '$field' is missing");
            }
        }

        if (!is_array($payload['rules'])) {
            return $this->refuse('payload rules is not an array');
        }

        // 5. Right product? A feed for something else is correctly signed and
        //    still wrong.
        if (self::FEED_SLUG !== $payload['slug']) {
            return $this->refuse("the payload belongs to '" . (string) $payload['slug'] . "'");
        }

        // 6. Rollback protection.
        if ((int) $payload['seq'] < (int) get_option(self::OPT_SEQ, 0)) {
            return $this->refuse('seq ' . (int) $payload['seq'] . ' is below the last accepted one');
        }

        // 7. Still fresh?
        $expires = strtotime((string) $payload['expires_at']);

        if (false === $expires) {
            return $this->refuse('expires_at is not a valid moment');
        }

        if ($expires < time()) {
            return $this->refuse('the feed expired on ' . gmdate('Y-m-d', $expires));
        }

        return $payload;
    }

    /**
     * The keys verify() accepts a signature from.
     *
     * On a site this is the pinned list and nothing else: no filter is asked,
     * so no other plugin can slip in a key of its own and have arbitrary
     * patterns accepted as signed. Only the test suite, which defines
     * F12_SECURITY_TESTING in its bootstrap, may add or replace keys — so the
     * tests can sign a fresh feed at run time instead of depending on a
     * fixture that expires.
     *
     * @return array<string, string> key_id => base64 Ed25519 public key.
     * @since  3.11.6
     */
    private function public_keys(): array
    {
        $keys = self::FEED_PUBLIC_KEYS;

        if (defined('F12_SECURITY_TESTING') && true === F12_SECURITY_TESTING) {
            $filtered = apply_filters('forge12_security/scanner/feed_public_keys', $keys);

            if (is_array($filtered)) {
                $keys = $filtered;
            }
        }

        return $keys;
    }

    /**
     * Record why a snapshot was refused, and answer null.
     *
     * The reason is logged because a refused feed is the kind of thing that
     * otherwise goes unnoticed for months — the site keeps working, on rules
     * that are quietly getting older.
     *
     * @param string $reason Why it was refused.
     * @return null
     * @since  3.4.5
     */
    private function refuse(string $reason)
    {
        do_action(
            'forge12_security/log',
            'feed_rejected',
            sprintf(
                /* translators: %s: the reason a rule set was refused */
                __('A rule set was refused: %s', 'forge12-security'),
                $reason
            ),
            'warning'
        );

        return null;
    }

    /**
     * Take the rules on, minus the ones that cannot be trusted to run.
     *
     * This is where a plugin gets hurt by its own supplier rather than by an
     * attacker: a pattern that backtracks catastrophically stops a site just as
     * effectively as a forged one. Each pattern is therefore compiled and timed
     * against a short sample first, and anything that fails or is slow is left
     * out of the active set instead of being found out on live traffic.
     *
     * @param array $payload The verified payload.
     * @return array{accepted: int, refused: int}
     * @since  3.4.5
     */
    private function apply(array $payload): array
    {
        $accepted = [];
        $refused = 0;

        foreach ($payload['rules'] as $rule) {
            if (!is_array($rule) || empty($rule['pattern']) || !is_string($rule['pattern'])) {
                $refused++;
                continue;
            }

            if (!$this->pattern_is_sane($rule['pattern'])) {
                $refused++;

                do_action(
                    'forge12_security/log',
                    'feed_rule_refused',
                    sprintf(
                        /* translators: %s: the name of a refused rule */
                        __('A rule from the feed was left out because its pattern is unsafe to run: %s', 'forge12-security'),
                        (string) ($rule['name'] ?? $rule['rule_name'] ?? $rule['id'] ?? '?')
                    ),
                    'warning'
                );

                continue;
            }

            $accepted[] = $rule;
        }

        update_option(self::OPT_RULES, $accepted, false);

        $this->sync_waf_rules($accepted);

        return ['accepted' => count($accepted), 'refused' => $refused];
    }

    /**
     * Does this pattern compile, and does it finish in reasonable time?
     *
     * Two failures are caught here. A pattern that does not compile would make
     * every later preg_match() emit a warning and return false — on a scan of
     * fifty thousand files that is fifty thousand warnings. And a pattern that
     * backtracks catastrophically would take the request with it; the budget
     * below is deliberately loose, because the thing worth catching takes
     * seconds, not milliseconds.
     *
     * @param string $pattern The regular expression, delimiters included.
     * @return bool
     * @since  3.4.5
     */
    private function pattern_is_sane(string $pattern): bool
    {
        if ('' === $pattern) {
            return false;
        }

        // Low on purpose for the trial: a pattern that needs more than this on
        // fifty characters of sample will need vastly more on a real file.
        //
        // Guarded and restored only from a value that was read. A host may
        // disable ini_set() through disable_functions, and an unguarded call
        // is then a fatal; ini_get() answering false and being handed back to
        // ini_set() would write an empty limit and leave every later
        // preg_match() in the request refusing to run. The restore below used
        // to substitute 1000000 in that case — a number this code invented,
        // written over whatever the host had configured.
        $previous = function_exists('ini_get') ? ini_get('pcre.backtrack_limit') : false;
        $bounded = false !== $previous && function_exists('ini_set');

        if ($bounded) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- deliberately bounding PCRE backtracking while trialling an untrusted pattern from the feed. Restored below.
            ini_set('pcre.backtrack_limit', '100000');
        }

        $started = microtime(true);
        $result = @preg_match($pattern, $this->pattern_sample());
        $elapsed = microtime(true) - $started;

        $error = preg_last_error();

        if ($bounded) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- restores the limit the call above lowered.
            ini_set('pcre.backtrack_limit', (string) $previous);
        }

        if (false === $result) {
            return false;
        }

        if (PREG_NO_ERROR !== $error) {
            return false;
        }

        return $elapsed <= self::PATTERN_BUDGET;
    }

    /**
     * Put the feed's firewall rules into the table the WAF reads.
     *
     * Signatures reach the scanner through a filter, but the firewall reads its
     * rules from the database — it has to, because an operator can switch a
     * single rule off there and that decision has to survive. So these are
     * written, under their own rule_group, and everything from an earlier feed
     * that is no longer in this one is taken out again.
     *
     * Only rows in the 'feed' group are ever written or removed. A rule the
     * operator wrote, or one of the shipped defaults, lives in another group
     * and is never removed by this — the feed withdraws what the feed brought,
     * and nothing else. The one change such a row can receive is being
     * switched off, when the operator had switched off the feed copy that
     * goes away.
     *
     * A feed rule identical to the stored rule of the same name is not
     * written at all; see Model_FirewallRule::get_enabled_rules() for why two
     * copies of a rule were a fault and not a harmless redundancy.
     *
     * @param array $rules The accepted rules from the feed.
     * @return void
     * @since  3.4.5
     */
    private function sync_waf_rules(array $rules): void
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FirewallRule($app);
        $wanted = [];

        // The scanner can run while the firewall controller is not loaded.
        require_once F12_SECURITY_DIR . 'controller/firewall/Extension_Firewall_WAF.php';

        foreach ($rules as $rule) {
            if (!is_array($rule) || 'waf' !== ($rule['kind'] ?? '')) {
                continue;
            }

            $name = (string) ($rule['rule_name'] ?? $rule['name'] ?? '');

            if ('' === $name) {
                continue;
            }

            // A feed built before this version can still carry a pattern this
            // version corrected; taken on, it would override the correction.
            if (Extension_Firewall_WAF::is_superseded_pattern($name, (string) $rule['pattern'])) {
                continue;
            }

            $wanted[$name] = [
                'rule_name'  => $name,
                'pattern'    => (string) $rule['pattern'],
                'target'     => (string) ($rule['target'] ?? 'all'),
                'action'     => (string) ($rule['action'] ?? 'block'),
                'priority'   => (int) ($rule['priority'] ?? 10),
                'is_enabled' => 1,
                'rule_group' => 'feed',
                'hit_count'  => 0,
                'score'      => (int) ($rule['score'] ?? 100),
                'category'   => (string) ($rule['category'] ?? 'general'),
            ];
        }

        // The feed carries every shipped default rule, so that a corrected
        // pattern reaches installations that shipped the old one. A feed rule
        // that checks exactly what the stored rule of the same name checks is
        // not a correction, only a second copy — and until 3.7.12 a second
        // copy meant the rule was counted twice. It is not written; one
        // written by an earlier version is taken out, and if the operator had
        // switched that copy off, the rule stays off.
        Extension_Firewall_WAF::remove_feed_duplicates();

        foreach ($wanted as $name => $data) {
            foreach ($model->find(['rule_name' => $name]) as $stored) {
                if ('feed' === $stored->get_property_value('rule_group')) {
                    continue;
                }

                $stored_data = [];
                foreach (['pattern', 'target', 'action', 'score', 'category'] as $field) {
                    $stored_data[$field] = $stored->get_property_value($field);
                }

                if (Model_FirewallRule::same_check($data, $stored_data)) {
                    unset($wanted[$name]);
                    break;
                }
            }
        }

        $existing = (array) $model->find(['rule_group' => 'feed']);

        foreach ($existing as $row) {
            $name = (string) $row->get_property_value('rule_name');

            if (isset($wanted[$name])) {
                // Already there. Update it in place so a corrected pattern
                // takes effect without losing the row's identity.
                foreach (['pattern', 'target', 'action', 'priority', 'score', 'category'] as $field) {
                    $row->set_property_value($field, $wanted[$name][$field]);
                }

                $row->save();
                unset($wanted[$name]);
                continue;
            }

            // No longer in the feed. Withdrawn. A copy the operator switched
            // off hands that decision to the rule of the same name that stays.
            if (empty($row->get_property_value('is_enabled'))) {
                foreach ($model->find(['rule_name' => $name]) as $stored) {
                    if ('feed' !== $stored->get_property_value('rule_group')) {
                        $stored->set_property_value('is_enabled', 0);
                        $stored->save();
                    }
                }
            }

            $model->delete_by(['id' => $row->get_id()]);
        }

        foreach ($wanted as $data) {
            $rule = new Model_FirewallRule($app, $data);
            $rule->save();
        }

        // Anything that keeps its own copy of the rules, such as the loader
        // of Forge12 Security Pro, has to write it again.
        do_action('forge12_security/firewall_data_changed');
    }

    /**
     * Hand the feed's signatures to the scanner.
     *
     * A feed signature replaces a shipped one of the same name rather than
     * joining it: otherwise a corrected rule would run next to the version it
     * was correcting, and the old false positive would survive the fix.
     *
     * @param array $signatures The signatures the scanner assembled so far.
     * @return array
     * @since  3.4.5
     */
    public function add_feed_signatures(array $signatures): array
    {
        // The kill switch and the expiry date, checked where the rules are
        // read. Until F12S-30 this filter answered regardless of both.
        if (!$this->feed_enabled() || !$this->is_fresh()) {
            return $signatures;
        }

        $rules = get_option(self::OPT_RULES, []);

        if (!is_array($rules) || [] === $rules) {
            return $signatures;
        }

        $by_name = [];

        foreach ($signatures as $signature) {
            $name = is_array($signature) ? (string) ($signature['name'] ?? '') : '';

            if ('' !== $name) {
                $by_name[$name] = $signature;
            }
        }

        foreach ($rules as $rule) {
            if (!is_array($rule) || 'signature' !== ($rule['kind'] ?? 'signature')) {
                continue;
            }

            $name = (string) ($rule['name'] ?? '');

            if ('' === $name) {
                continue;
            }

            $by_name[$name] = [
                'name'     => $name,
                'pattern'  => (string) $rule['pattern'],
                'severity' => (string) ($rule['severity'] ?? 'high'),
                'category' => (string) ($rule['category'] ?? 'feed'),
                'source'   => 'feed',
            ];
        }

        return array_values($by_name);
    }

    /**
     * What the last fetch did, for the scanner screen.
     *
     * @return array
     * @since  3.4.5
     */
    public function status(): array
    {
        $meta = get_option(self::OPT_META, []);

        return is_array($meta) ? $meta : [];
    }

    /**
     * @param array $meta What to remember about the last accepted snapshot.
     * @return void
     * @since  3.4.5
     */
    private function remember_meta(array $meta): void
    {
        $meta['fetched_at'] = current_time('mysql', true);

        update_option(self::OPT_META, $meta, false);
    }

    /**
     * @param string $status What happened.
     * @param string $detail In words.
     * @return array{status: string, detail: string}
     * @since  3.4.5
     */
    private function outcome(string $status, string $detail): array
    {
        return ['status' => $status, 'detail' => $detail];
    }
}

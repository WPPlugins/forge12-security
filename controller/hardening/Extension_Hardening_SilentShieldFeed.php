<?php
/**
 * Fetches the signed SilentShield reputation feed on a schedule.
 *
 * Opt-in: SilentShield has to be configured (switch and key) and the feed
 * switch has to be on. The request carries nothing about any visitor; the list
 * that comes back belongs to this account. What comes back is stored only when
 * its signature verifies against a pinned key, otherwise the list already in
 * place stays untouched.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\SilentShield_Feed;
use Forge12\Security\Core\SilentShield_Pepper;
use Forge12\Security\Core\SilentShield_Transport_Factory;
use Forge12\Security\Core\SilentShield_Transport_Http;
use Forge12\Security\Forge12_Security;

class Extension_Hardening_SilentShieldFeed extends BaseControllerComponent
{
    /** Cron hook that fetches the feed. */
    public const FETCH_HOOK = 'f12sec_ss_feed_fetch';

    /** Option holding the per-installation schedule offset. */
    public const OFFSET_OPTION = 'f12sec_ss_feed_offset';

    /** Option holding the time of the last failed or refused fetch. */
    public const FAILURE_OPTION = 'f12sec_ss_feed_failed';

    /** @var array<string, string>|null Pinned keys injected by tests; never set in production. */
    private static ?array $test_public_keys = null;

    /**
     * Hook the fetch cron when the feed is switched on.
     *
     * @return void
     */
    public function on_init(): void
    {
        // A switch turned off has to take the stored list with it, at the
        // moment it is saved rather than at the next fetch.
        add_action('update_option_f12_security_settings', [$this, 'purge'], 10, 0);

        if (!$this->uses_feed()) {
            // Only touches the database when something is left over: the cron
            // list is autoloaded, so this check costs nothing on a site that
            // never switched the feed on.
            if (wp_next_scheduled(self::FETCH_HOOK)) {
                $this->purge();
            }

            return;
        }

        add_action(self::FETCH_HOOK, [$this, 'run_cron']);
        add_action('init', [$this, 'maybe_schedule'], 20);
    }

    /**
     * Cron entry point. The result is of no interest to the scheduler.
     *
     * @return void
     */
    public function run_cron(): void
    {
        $this->fetch();
    }

    /** How often the list is asked for. An unchanged list costs one 304 without a body, so hourly is cheap. */
    public const FETCH_INTERVAL = 'hourly';

    /**
     * Put the fetch on the schedule, with a fixed per-installation offset.
     *
     * Hourly since 3.8.2 (twice a day before): a request granted on silentshield.io, and a bot newly listed, reached the site up to twelve
     * hours late. An installation still on the old schedule is moved over here, once.
     *
     * @return void
     */
    public function maybe_schedule(): void
    {
        $event = wp_get_scheduled_event(self::FETCH_HOOK);

        if ($event && self::FETCH_INTERVAL === ($event->schedule ?? '')) {
            return;
        }

        if ($event) {
            wp_clear_scheduled_hook(self::FETCH_HOOK);
        }

        $offset = (int) get_option(self::OFFSET_OPTION, 0);

        // The stored offset of older installations runs up to six hours; the hourly schedule needs it inside one hour.
        if ($offset < 1 || $offset > HOUR_IN_SECONDS) {
            $offset = $offset > HOUR_IN_SECONDS ? 1 + ($offset % HOUR_IN_SECONDS) : wp_rand(1, HOUR_IN_SECONDS);
            update_option(self::OFFSET_OPTION, $offset, false);
        }

        wp_schedule_event(time() + $offset, self::FETCH_INTERVAL, self::FETCH_HOOK);
    }

    /**
     * Fetch, verify and store the feed. Never throws.
     *
     * skipped: not configured, no pepper, or a failure is still remembered.
     * failed:  the service could not be reached.
     * refused: an answer arrived but did not verify; the stored list stays.
     * updated: the new list is stored.
     *
     * @return array{status: string, detail: string}
     */
    public function fetch(): array
    {
        $result = $this->do_fetch();

        // What the page shows as "last fetch". A skipped run did not ask anybody.
        if ('skipped' !== $result['status']) {
            update_option(\Forge12\Security\Core\SilentShield_Status::FEED_LAST_OPTION, [
                'time'   => time(),
                'status' => $result['status'],
                'detail' => $result['detail'],
            ], false);
        }

        if ('updated' === $result['status']) {
            $this->record_update();
        }

        return $result;
    }

    /**
     * Write down that a new list was stored.
     *
     * @return void
     */
    private function record_update(): void
    {
        $meta   = get_option(SilentShield_Feed::OPTION_META, []);
        $list   = get_option(SilentShield_Feed::OPTION_FEED, []);
        $seq    = is_array($meta) ? (int) ($meta['seq'] ?? 0) : 0;
        $counts = ['block' => 0, 'challenge' => 0];

        foreach ((array) $list as $entry) {
            if (is_array($entry) && isset($counts[$entry['level'] ?? ''])) {
                $counts[$entry['level']]++;
            }
        }

        $total = $counts['block'] + $counts['challenge'];

        /* translators: 1: version number of the list, 2: number of entries */
        $message = sprintf(_n('SilentShield: reputation list updated (version %1$d, %2$d entry)', 'SilentShield: reputation list updated (version %1$d, %2$d entries)', $total, 'forge12-security'), $seq, $total);

        do_action('forge12_security/log', 'silentshield_feed_updated', $message, 'info', [
            \Forge12\Security\Core\LogText::KEY => \Forge12\Security\Core\LogText::plural('SilentShield: reputation list updated (version %1$d, %2$d entry)', 'SilentShield: reputation list updated (version %1$d, %2$d entries)', $total, [$seq, $total]),
            'summary' => ['seq' => $seq, 'entries' => $counts],
        ]);
    }

    /**
     * The fetch itself.
     *
     * @return array{status: string, detail: string}
     */
    private function do_fetch(): array
    {
        if (!$this->uses_feed()) {
            return $this->result('skipped', 'the feed is switched off or SilentShield is not configured');
        }

        try {
            if ('' === SilentShield_Pepper::ensure()) {
                return $this->result('skipped', 'no pepper available');
            }

            $failed_at = (int) get_option(self::FAILURE_OPTION, 0);

            if ($failed_at > 0 && (time() - $failed_at) < HOUR_IN_SECONDS) {
                return $this->result('skipped', 'the last fetch failed less than an hour ago');
            }

            // No arguments: nothing about any visitor goes out with this request.
            $transport = SilentShield_Transport_Factory::get();
            $body      = $transport->fetch_feed();

            if (null === $body || '' === $body) {
                // 304: nothing new, the stored list is current. Not a failure.
                if ($transport instanceof SilentShield_Transport_Http && $transport->not_modified()) {
                    return $this->result('unchanged', 'the service has nothing newer');
                }

                $this->remember_failure();

                $why = $transport instanceof SilentShield_Transport_Http ? $transport->last_outcome() : '';

                return $this->result('failed', 'the service did not answer' . ('' !== $why ? ' (' . $why . ')' : ''));
            }

            $payload = SilentShield_Feed::verify($body, self::$test_public_keys);

            if (null === $payload) {
                $this->remember_failure();

                return $this->result('refused', 'the feed did not verify; the stored list is kept');
            }

            // Verified, so the envelope can be read for the key that signed it.
            $envelope = json_decode($body, true);

            if (is_array($envelope) && isset($envelope['key_id']) && is_string($envelope['key_id'])) {
                $payload['key_id'] = $envelope['key_id'];
            }

            SilentShield_Feed::store($payload);
            delete_option(self::FAILURE_OPTION);

            // Only a list that verified may be answered with 304 next time.
            if ($transport instanceof SilentShield_Transport_Http) {
                $transport->confirm_etag();
            }

            return $this->result('updated', 'seq ' . (int) $payload['seq']);
        } catch (\Throwable $e) {
            $this->remember_failure();

            return $this->result('failed', 'the fetch raised an error');
        }
    }

    /**
     * Remove what the current switches no longer allow.
     *
     * Feed switched off (or SilentShield not configured): the cron, the stored
     * list and its meta go, so nothing keeps acting on a list the operator
     * turned off.
     *
     * @return void
     */
    public function purge(): void
    {
        if ($this->uses_feed()) {
            return;
        }

        wp_clear_scheduled_hook(self::FETCH_HOOK);
        delete_option(SilentShield_Feed::OPTION_FEED);
        delete_option(SilentShield_Feed::OPTION_META);
        delete_option(self::FAILURE_OPTION);

        // Drops the per-request copy so a lookup in this request sees the removal.
        SilentShield_Feed::forget();
    }

    /**
     * Inject pinned public keys (tests only); null returns to the constant.
     *
     * Deliberately a static setter and not a filter: nothing outside this
     * class's tests can add a trust anchor.
     *
     * @param array<string, string>|null $keys key_id => base64 public key.
     * @return void
     */
    public static function set_public_keys_for_tests(?array $keys): void
    {
        self::$test_public_keys = $keys;
    }

    /**
     * Remember a failed or refused fetch for an hour.
     *
     * @return void
     */
    private function remember_failure(): void
    {
        update_option(self::FAILURE_OPTION, time(), false);
    }

    /**
     * Build a fetch result.
     *
     * @param string $status Status.
     * @param string $detail Detail.
     * @return array{status: string, detail: string}
     */
    private function result(string $status, string $detail): array
    {
        return ['status' => $status, 'detail' => $detail];
    }

    /**
     * Whether SilentShield is configured and the feed switch is on.
     *
     * @return bool
     */
    private function uses_feed(): bool
    {
        $s = Forge12_Security::getInstance()->get_settings();

        return !empty($s['hardening_silentshield_enabled'])
            && !empty($s['hardening_silentshield_api_key'])
            && !empty($s['hardening_silentshield_use_feed']);
    }
}

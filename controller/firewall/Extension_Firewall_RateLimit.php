<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\BlockPage;
use Forge12\Security\Core\BotVerification;
use Forge12\Security\Core\Challenge_Flow;
use Forge12\Security\Core\Challenge_Gate;
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\ServiceAllowlist;
use Forge12\Security\Core\TrustedIPs;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_RateLimit;
use Forge12\Security\Core\RequestInput;

/**
 * Rate limiting extension that throttles incoming requests per IP and endpoint type.
 *
 * Tracks request counts within configurable time windows and blocks IPs that exceed
 * thresholds. Supports different limits for login, REST API, and general requests.
 *
 * @since 3.0.0
 */
class Extension_Firewall_RateLimit extends BaseControllerComponent
{
    /**
     * One counted request in this many also sweeps expired buckets.
     *
     * @since 3.11.5
     */
    public const SWEEP_CHANCE = 500;

    /**
     * Most expired buckets one sweep deletes.
     *
     * @since 3.11.5
     */
    public const SWEEP_LIMIT = 1000;

    /**
     * File extensions that mark a request as an asset rather than a page.
     *
     * Media, styles, scripts and fonts only. Everything a scanner actually
     * probes for — .php, .txt, .bak, .sql, .zip, .env — is deliberately absent,
     * because separating the two is the whole point of the list.
     *
     * @var array<string>
     * @since 3.4.7
     */
    private const ASSET_EXTENSIONS = [
        'jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'svg', 'ico', 'bmp',
        'css', 'js', 'mjs', 'map',
        'woff', 'woff2', 'ttf', 'otf', 'eot',
        'mp4', 'webm', 'ogg', 'mp3', 'wav',
    ];

    /**
     * Register the rate limit check hook and 404 rate limiting.
     *
     * @return void
     * @since  3.0.0
     */
    public function on_init(): void
    {
        add_action('plugins_loaded', [$this, 'check_rate_limit'], 4);
        add_action('template_redirect', [$this, 'check_404_rate'], 1);
    }

    /**
     * Check the current request against rate limit thresholds and block if exceeded.
     *
     * Determines the endpoint type (login, rest, general), classifies the visitor
     * as human or crawler, increments the request counter, and compares against
     * the configured threshold. Supports throttle mode (slow down before full block).
     * Blocked IPs receive a 429 response with a Retry-After header.
     *
     * @return void
     * @since  3.0.0
     */
    public function check_rate_limit(): void
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['module_rate_limit'])) {
            return;
        }

        // An administrator's own traffic, whatever kind of request it is.
        //
        // This read `is_admin() && current_user_can(...)` until 3.6.0, which
        // only covers wp-admin page loads — and the admin interface of this
        // plugin is a React application that talks over REST, where is_admin()
        // is false. Every screen therefore counted against the REST limit, and
        // once 3.5.6 made the throttle actually end a request, an administrator
        // clicking briskly through their own firewall settings could be
        // answered 429 by the plugin they were configuring. The end-to-end
        // suite found it by doing exactly that.
        //
        // The WAF, the AI bot filter and the shield have all had the correct
        // form for a while; this was the one place left with the old one.
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }

        /** @var ControllerGDPR $gdpr */
        $gdpr = $app->get_controller(ControllerGDPR::class);
        if (!$gdpr) {
            return;
        }

        $anonymizer = $gdpr->get_extension('ip_anonymizer');
        if (!$anonymizer) {
            return;
        }

        $client_ip = $anonymizer->get_client_ip();
        // Counted per /64 for IPv6, since 3.11.5: every VPS has one, and a
        // count per full address was beaten by taking a fresh one per request.
        $ip_hash = $anonymizer->hash_ip(Extension_GDPR_IPAnonymizer::network_key($client_ip));

        // Check the trusted list
        if (TrustedIPs::is_current_request_trusted()) {
            return;
        }

        // Monitoring and platform services the operator allowed. UptimeRobot
        // checking every minute is exactly the traffic shape a rate limiter
        // is built to stop.
        if (ServiceAllowlist::is_current_request_rate_limit_exempt()) {
            return;
        }

        // Determine endpoint type and visitor classification
        $endpoint_type = $this->get_endpoint_type();
        $visitor_type = $this->classify_visitor($client_ip);

        // Get threshold based on visitor type and endpoint
        if ($visitor_type === 'crawler') {
            $threshold = (int)($settings['rate_limit_crawler_requests'] ?? 120);
        } else {
            $threshold = $this->get_threshold($endpoint_type, $settings);
        }

        if ($threshold <= 0) {
            return;
        }

        // Calculate window start. max(1, …) is not cosmetic: a zero window
        // would count nothing and refuse nothing, and before 3.11.5 the bucket
        // divided by it and ended every request with a DivisionByZeroError —
        // from a number field that had no range check behind it.
        //
        // The REST window has had a setting and a default since 3.3, and
        // nothing ever read it; the API limit ran on the general window while
        // its own field sat there looking answerable.
        $window_setting = ('rest' === $endpoint_type)
            ? ($settings['rate_limit_rest_window'] ?? 60)
            : ($settings['rate_limit_window'] ?? 60);

        $window = max(1, (int)$window_setting);
        $retry_after = $this->retry_after($window);

        $count = $this->count_request(new Model_RateLimit($app), $ip_hash, $endpoint_type, $window);

        // The classification above asks no DNS. A crawler that only reverse
        // DNS can prove is therefore checked here, once it is over the limit,
        // and within the site-wide lookup budget (since 3.11.5). Before, every
        // request asked, and a sender with a new address per request held a
        // PHP worker per request while a slow resolver thought about it.
        if ($count > $threshold && 'human' === $visitor_type && $this->is_verified_crawler($client_ip, true)) {
            $visitor_type = 'crawler';
            $threshold    = (int)($settings['rate_limit_crawler_requests'] ?? 120);

            if ($threshold <= 0 || $count <= $threshold) {
                return;
            }
        }

        if ($count > $threshold) {
            // A crawler that has proved who it is never goes on the block
            // list. Google removes a page from the index after any 4xx except
            // 429, and our block page answers 403 — so blocking Googlebot for
            // an hour is not a security measure, it is a deindexing. The
            // volume is still recorded, so an operator can see a crawler
            // running hot and act on it.
            //
            // Answering such a crawler with a real 429 and a Retry-After is
            // the right end state and needs the throttle path to actually
            // reach the client first; that is a separate step.
            //
            // Its own event type, not rate_limited: that one means an address
            // that was refused, and a consumer that reads only the type (the
            // reputation reports of the add-ons do, on purpose) must not take
            // a proved crawler for a hostile one.
            if ('crawler' === $visitor_type) {
                do_action('forge12_security/log', 'rate_limited_crawler', sprintf(
                    /* translators: 1: crawler name, 2: request count, 3: threshold */
                    _n('Verified crawler over the limit, not blocked: %1$s (%2$d request, limit %3$d)', 'Verified crawler over the limit, not blocked: %1$s (%2$d requests, limit %3$d)', (int) $count, 'forge12-security'),
                    (string) ($this->verdict_for($client_ip)['claimed'] ?? 'crawler'),
                    $count,
                    $threshold
                ), 'info', [
                    LogText::KEY      => LogText::plural('Verified crawler over the limit, not blocked: %1$s (%2$d request, limit %3$d)', 'Verified crawler over the limit, not blocked: %1$s (%2$d requests, limit %3$d)', (int) $count, [(string) ($this->verdict_for($client_ip)['claimed'] ?? 'crawler'), $count, $threshold]),
                    'endpoint_type'   => $endpoint_type,
                    'visitor_type'    => $visitor_type,
                    'count'           => $count,
                    'threshold'       => $threshold,
                    'ip_hash'         => substr($ip_hash, 0, 12) . '...',
                    'coalesce_window' => (int) apply_filters('forge12_security/log/coalesce_window', 300, 'rate_limited_crawler'),
                ]);

                return;
            }

            $throttle_enabled = !empty($settings['rate_limit_throttle_enabled']);
            $throttle_ceiling = (int)($threshold * 1.5);

            // Throttle mode: refuse this request, but do not write a block.
            //
            // Until 3.5.3 this branch slept two seconds, called status_header(429)
            // and then *returned* — WordPress carried on rendering and overwrote
            // the status in WP::send_headers(). What went out was 200 with a
            // Retry-After beside it: one line saying "wait", the status line
            // saying "all good". No client, crawler or CDN backs off on that, so
            // the only thing throttling actually did was hold a PHP worker for
            // two seconds per request — the wrong end of the rope against a
            // flood, and invisible to the sender.
            //
            // The sleep is gone with the fix. The status code is the message; a
            // wait that only the host pays for is not.
            if ($throttle_enabled && $count <= $throttle_ceiling) {
                do_action('forge12_security/log', 'rate_throttled', sprintf(
                    /* translators: 1: endpoint type, 2: request count, 3: threshold */
                    _n('Rate throttled: %1$s endpoint (%2$d request, limit %3$d)', 'Rate throttled: %1$s endpoint (%2$d requests, limit %3$d)', (int) $count, 'forge12-security'),
                    self::endpoint_label($endpoint_type),
                    $count,
                    $threshold
                ), 'info', [
                    LogText::KEY    => LogText::plural('Rate throttled: %1$s endpoint (%2$d request, limit %3$d)', 'Rate throttled: %1$s endpoint (%2$d requests, limit %3$d)', (int) $count, [LogText::term($endpoint_type, 'rate limit endpoint'), $count, $threshold]),
                    'endpoint_type' => $endpoint_type,
                    'visitor_type'  => $visitor_type,
                    'count'         => $count,
                    'threshold'     => $threshold,
                    'ip_hash'       => substr($ip_hash, 0, 12) . '...',
                    'coalesce_window' => (int) apply_filters('forge12_security/log/coalesce_window', 300, 'rate_throttled'),
                ]);

                if (!headers_sent()) {
                    // The counter is a sliding window, so the budget is back at
                    // the latest one window from now (see retry_after()). That
                    // is a number the client can act on, unlike the flat 2 it
                    // used to send.
                    header('Retry-After: ' . $retry_after);
                }

                /* translators: 1: endpoint type, 2: request count, 3: threshold */
                $throttle_reason = sprintf(_n('Too many requests on the %1$s endpoint (%2$d request, limit %3$d)', 'Too many requests on the %1$s endpoint (%2$d requests, limit %3$d)', (int) $count, 'forge12-security'), $endpoint_type, $count, $threshold);

                BlockPage::render(
                    429,
                    __('Too many requests', 'forge12-security'),
                    __('Requests are arriving from your address faster than this site accepts them. Please wait a moment and try again — your access has not been blocked.', 'forge12-security'),
                    $throttle_reason
                );
            }

            // Over the limit, and the throttle did not already answer: the address
            // is not put on the block list. A visitor looking at a page is asked
            // to prove the check, anybody else gets a refusal of this one request.
            /* translators: 1: endpoint type, 2: request count, 3: time window in seconds */
            $reason = sprintf(_n('Rate limit exceeded on %1$s endpoint (%2$d request in %3$ds)', 'Rate limit exceeded on %1$s endpoint (%2$d requests in %3$ds)', (int) $count, 'forge12-security'), $endpoint_type, $count, $window);

            do_action('forge12_security/log', 'rate_limited', sprintf(
                /* translators: 1: endpoint type, 2: request count, 3: threshold */
                _n('Rate limit exceeded: %1$s endpoint (%2$d request, limit %3$d)', 'Rate limit exceeded: %1$s endpoint (%2$d requests, limit %3$d)', (int) $count, 'forge12-security'),
                self::endpoint_label($endpoint_type),
                $count,
                $threshold
            ), 'warning', [
                LogText::KEY    => LogText::plural('Rate limit exceeded: %1$s endpoint (%2$d request, limit %3$d)', 'Rate limit exceeded: %1$s endpoint (%2$d requests, limit %3$d)', (int) $count, [LogText::term($endpoint_type, 'rate limit endpoint'), $count, $threshold]),
                'endpoint_type' => $endpoint_type,
                'visitor_type'  => $visitor_type,
                'count'         => $count,
                'threshold'     => $threshold,
                'ip_hash'       => substr($ip_hash, 0, 12) . '...',
                // Written again on every request while the counter stays over
                // the threshold. Repeats fold into the row already on disk.
                'coalesce_window' => (int) apply_filters('forge12_security/log/coalesce_window', 300, 'rate_limited'),
            ]);

            $this->answer_over_limit($client_ip, $count, $threshold, $retry_after, $reason, 'login' === $endpoint_type);
        }
    }
    /**
     * Check the current request for excessive 404 errors and block abusive IPs.
     *
     * Tracks 404 responses per IP within a configurable time window and blocks
     * IPs that exceed the threshold. Helps defend against vulnerability probing
     * and content enumeration attacks.
     *
     * @return void
     * @since  3.0.0
     */
    public function check_404_rate(): void
    {
        if (!is_404()) {
            return;
        }

        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['rate_limit_404_requests']) || (int)$settings['rate_limit_404_requests'] <= 0) {
            return;
        }

        // Anyone who may edit content clicks drafts, previews and links that
        // have moved; producing a 404 is part of that work.
        //
        // What stood here asked is_admin() && current_user_can('manage_options').
        // This method runs on template_redirect, a hook that fires on the front
        // end and nowhere else, so is_admin() is false by definition and the
        // condition could never be true. It let nobody through in three years —
        // on tannheim.de two logged-in editors were among the blocked.
        if (is_user_logged_in() && current_user_can('edit_posts')) {
            return;
        }

        $path = $this->get_request_path();

        // Icons and manifests that browsers ask for on their own, without the
        // page saying so. iOS alone requests several apple-touch-icon variants
        // per visit. Counting those means counting a visitor for showing up.
        if ($this->is_ignored_404_path($path, $settings)) {
            return;
        }

        /** @var ControllerGDPR $gdpr */
        $gdpr = $app->get_controller(ControllerGDPR::class);
        if (!$gdpr) {
            return;
        }

        $anonymizer = $gdpr->get_extension('ip_anonymizer');
        if (!$anonymizer) {
            return;
        }

        $client_ip = $anonymizer->get_client_ip();
        // Per /64 for IPv6, for the same reason as the request limit above.
        $ip_hash = $anonymizer->hash_ip(Extension_GDPR_IPAnonymizer::network_key($client_ip));

        // Check the trusted list
        if (TrustedIPs::is_current_request_trusted()) {
            return;
        }

        // Monitoring and platform services the operator allowed. UptimeRobot
        // checking every minute is exactly the traffic shape a rate limiter
        // is built to stop.
        if (ServiceAllowlist::is_current_request_rate_limit_exempt()) {
            return;
        }

        // A missing image is not a probe. WordPress hands a request for a file
        // that is not there to index.php, so one broken image in a menu costs
        // one 404 per page view — and the browser asks again on the next page,
        // because that 404 carries no-store. Twenty of them is a visitor
        // reading twenty pages.
        //
        // They are still counted, in a bucket of their own with its own
        // threshold, so that walking an upload directory by guessing .jpg
        // names still stands out.
        $is_asset = $this->is_static_asset_path($path);
        $bucket = $is_asset ? '404_asset' : '404';
        $threshold = $is_asset
            ? (int)($settings['rate_limit_404_asset_requests'] ?? 200)
            : (int)($settings['rate_limit_404_requests'] ?? 60);

        // Zero on the asset threshold means the operator does not want missing
        // files counted at all. That is a legitimate answer, not a mistake.
        if ($threshold <= 0) {
            return;
        }

        $window = max(1, (int)($settings['rate_limit_404_window'] ?? 60));
        $count = $this->count_request(new Model_RateLimit($app), $ip_hash, $bucket, $window);

        if ($count > $threshold) {
            // The path that made this whole subject urgent. One broken image
            // in a menu costs a 404 per page view, and a crawler reads a lot
            // of pages — so the counter that is meant to catch someone
            // guessing filenames catches Googlebot instead, puts it on the
            // block list, and answers 403 to every later request. That is the
            // status code Google removes pages from the index for.
            //
            // A crawler that has proved who it is is therefore never blocked
            // here. It is still counted, and the operator is told. Reverse DNS
            // may be asked, within the budget: the request is already over.
            if ($this->is_verified_crawler($client_ip, true)) {
                do_action('forge12_security/log', 'rate_limited_404', sprintf(
                    /* translators: 1: crawler name, 2: request count, 3: threshold */
                    _n('Verified crawler over the 404 limit, not blocked: %1$s (%2$d request, limit %3$d)', 'Verified crawler over the 404 limit, not blocked: %1$s (%2$d requests, limit %3$d)', (int) $count, 'forge12-security'),
                    (string) ($this->verdict_for($client_ip)['claimed'] ?? 'crawler'),
                    $count,
                    $threshold
                ), 'info', [
                    LogText::KEY      => LogText::plural('Verified crawler over the 404 limit, not blocked: %1$s (%2$d request, limit %3$d)', 'Verified crawler over the 404 limit, not blocked: %1$s (%2$d requests, limit %3$d)', (int) $count, [(string) ($this->verdict_for($client_ip)['claimed'] ?? 'crawler'), $count, $threshold]),
                    'bucket'          => $bucket,
                    'count'           => $count,
                    'threshold'       => $threshold,
                    'ip_hash'         => substr($ip_hash, 0, 12) . '...',
                    'coalesce_window' => (int) apply_filters('forge12_security/log/coalesce_window', 300, 'rate_limited_404'),
                ]);

                return;
            }

            $reason = $is_asset
                /* translators: 1: request count, 2: time window in seconds */
                ? sprintf(_n('Excessive requests for missing files (%1$d request in %2$ds)', 'Excessive requests for missing files (%1$d requests in %2$ds)', (int) $count, 'forge12-security'), $count, $window)
                /* translators: 1: request count, 2: time window in seconds */
                : sprintf(_n('Excessive 404 requests (%1$d request in %2$ds)', 'Excessive 404 requests (%1$d requests in %2$ds)', (int) $count, 'forge12-security'), $count, $window);

            do_action('forge12_security/log', 'rate_limited_404', sprintf(
                /* translators: 1: request count, 2: threshold */
                _n('404 rate limit exceeded (%1$d request, limit %2$d)', '404 rate limit exceeded (%1$d requests, limit %2$d)', (int) $count, 'forge12-security'),
                $count,
                $threshold
            ), 'warning', [
                LogText::KEY    => LogText::plural('404 rate limit exceeded (%1$d request, limit %2$d)', '404 rate limit exceeded (%1$d requests, limit %2$d)', (int) $count, [$count, $threshold]),
                'endpoint_type' => $bucket,
                'count'         => $count,
                'threshold'     => $threshold,
                'ip_hash'       => substr($ip_hash, 0, 12) . '...',
                // Written again on every request while the counter stays over
                // the threshold. Repeats fold into the row already on disk.
                'coalesce_window' => (int) apply_filters('forge12_security/log/coalesce_window', 300, 'rate_limited'),
            ]);

            $this->answer_over_limit($client_ip, $count, $threshold, $this->retry_after($window), $reason);
        }
    }

    /**
     * Width of one counter bucket for a window, in seconds.
     *
     * Until 3.11.5 a bucket was as wide as the window itself and only the
     * current one was summed, so the "sliding window" was a fixed clock
     * window: a burst across a full minute started again from one and an
     * address could send twice the limit within two seconds. Sixty buckets
     * per window keep the count close to the real last N seconds while the
     * table holds at most about sixty rows per address and counter.
     *
     * @param int $window Window in seconds, at least 1.
     * @return int Bucket width in seconds, at least 1.
     * @since  3.11.5
     */
    public static function bucket_size(int $window): int
    {
        return max(1, intdiv($window + 59, 60));
    }

    /**
     * Count this request and return how many fell into the last $window seconds.
     *
     * The oldest bucket summed is the one holding the first second of the
     * window. When a bucket is wider than one second it may carry a few
     * seconds from before the window too: the limit can then act slightly
     * early, never late.
     *
     * @param Model_RateLimit $model   Counter storage.
     * @param string          $ip_hash Hashed client address.
     * @param string          $type    Counter name (endpoint type or 404 bucket).
     * @param int             $window  Window in seconds, at least 1.
     * @return int Requests in the window, this one included.
     * @since  3.11.5
     */
    private function count_request(Model_RateLimit $model, string $ip_hash, string $type, int $window): int
    {
        $now  = $this->current_unix_time();
        $size = self::bucket_size($window);

        $model->increment($ip_hash, $type, gmdate('Y-m-d H:i:s', intdiv($now, $size) * $size));

        $oldest = intdiv($now - $window + 1, $size) * $size;

        $count = $model->get_count_in_window($ip_hash, $type, gmdate('Y-m-d H:i:s', $oldest));

        if ($this->sweep_due()) {
            $settings = Forge12_Security::getInstance()->get_settings();
            $model->sweep_expired(
                gmdate('Y-m-d H:i:s', $now - self::retention_seconds($settings)),
                self::SWEEP_LIMIT
            );
        }

        return $count;
    }

    /**
     * How long a bucket has to be kept: the longest configured window plus
     * one bucket, because the oldest bucket summed may start up to one bucket
     * width before the window does. Shared by the hourly cron and the sweep in
     * the request path, so neither deletes what the other still counts.
     *
     * @param array<string,mixed> $settings Plugin settings.
     * @return int Seconds.
     * @since  3.11.5
     */
    public static function retention_seconds(array $settings): int
    {
        $window = max(
            1,
            (int)($settings['rate_limit_window'] ?? 60),
            (int)($settings['rate_limit_rest_window'] ?? 60),
            (int)($settings['rate_limit_404_window'] ?? 60)
        );

        return $window + self::bucket_size($window);
    }

    /**
     * Whether this request also sweeps expired buckets. Replaced in tests.
     *
     * With windows up to a minute the buckets are one second wide, so between
     * two runs of the hourly cron an address leaves up to 3600 rows per
     * counter, and on a site where WP-Cron rarely runs far more. Moving the
     * cron to a five-minute schedule was the other option and was not taken:
     * there is no such schedule registered, it would have to be added and the
     * existing event rescheduled on every installation, and it still depends
     * on WP-Cron running — exactly what fails on the sites where the table
     * grows. Here the cost is one random number per counted request, and on
     * one request in SWEEP_CHANCE an indexed DELETE capped at SWEEP_LIMIT
     * rows. That removes up to two rows per counted request on average, more
     * than the at most one row per counter a request can add.
     *
     * @return bool
     * @since  3.11.5
     */
    protected function sweep_due(): bool
    {
        return 1 === mt_rand(1, self::SWEEP_CHANCE);
    }

    /**
     * Seconds after which every request counted now has left the window.
     *
     * The window itself, plus the part of a bucket that may still be summed
     * after it (see count_request()). With windows up to a minute the buckets
     * are one second wide and this is exactly the window.
     *
     * @param int $window Window in seconds, at least 1.
     * @return int Value for the Retry-After header.
     * @since  3.11.5
     */
    private function retry_after(int $window): int
    {
        return $window + self::bucket_size($window) - 1;
    }

    /**
     * The verification verdict for this request.
     *
     * Asked twice per request — once by the request limiter, once by the 404
     * limiter — and deliberately not memoised on this object. BotVerification
     * caches at the right layer, with a lifetime per verdict, while a memo
     * here would outlive the request in anything that keeps the object alive:
     * WP-CLI, a cron worker, a test run. A verdict that survives the request
     * it was made for is a stale answer waiting for the wrong moment.
     *
     * Without DNS by default: this runs on every request while the limit is
     * on. With `$with_dns` reverse DNS may be asked, within the site-wide
     * budget of BotVerification::verify_claim_bounded().
     *
     * @param string $client_ip The resolved client address.
     * @param bool   $with_dns  Whether reverse DNS may be asked.
     * @return array The BotVerification result: claimed, vendor, verdict, method, reason.
     * @since  3.4.10
     */
    private function verdict_for(string $client_ip, bool $with_dns = false): array
    {
        // Not sanitize_text_field(): the verifier matches the string against
        // the tokens crawler operators publish, and those contain characters
        // that function removes.
        $user_agent = RequestInput::user_agent();

        if (!$with_dns) {
            return BotVerification::verify($user_agent, $client_ip, false);
        }

        $bot = BotVerification::identify($user_agent);

        return null === $bot
            ? BotVerification::verify($user_agent, $client_ip, false)
            : BotVerification::verify_claim_bounded($bot, $client_ip);
    }

    /**
     * Whether this request is a crawler that has proved it is one.
     *
     * Proof, not a claim. BotVerification checks the address against the range
     * list the vendor publishes, or its reverse DNS, and answers in three
     * states — verified, forged, or unverifiable. Only the first counts here:
     * "we could not check" is not a reason to hand anyone a larger budget.
     *
     * @param string $client_ip The resolved client address.
     * @param bool   $with_dns  Whether reverse DNS may be asked. See verdict_for().
     * @return bool True only for a proved crawler.
     * @since  3.4.10
     */
    private function is_verified_crawler(string $client_ip, bool $with_dns = false): bool
    {
        return BotVerification::VERIFIED === ($this->verdict_for($client_ip, $with_dns)['verdict'] ?? '');
    }

    /**
     * Classify the current visitor.
     *
     * Until 3.4.10 this compared the User-Agent against a list of substrings
     * that included `bot`, `spider`, `crawl`, `curl` and `wget`, and a match
     * raised the request's budget from 60 to 120. The attacker therefore chose
     * his own classification, and chose the generous one: writing "bot" into a
     * header doubled what he was allowed to send. The same list did nothing for
     * the crawler that matters, because a higher threshold is still a threshold
     * and Googlebot could be blocked at 121 requests.
     *
     * Both halves are now decided by proof instead of by a string. A claim
     * nobody could verify is treated as an ordinary visitor — no punishment,
     * no reward.
     *
     * @param string $client_ip The resolved client address.
     * @return string 'crawler' for a verified crawler, otherwise 'human'.
     * @since  3.0.0
     */
    private function classify_visitor(string $client_ip): string
    {
        return $this->is_verified_crawler($client_ip) ? 'crawler' : 'human';
    }

    /**
     * Determine the endpoint type based on the current request.
     *
     * Which bucket a request is counted in, so the REST API can have its own
     * limit without the login form and the front end sharing it.
     *
     * Deliberately not sanitize_text_field(), for the reason spelled out at
     * get_request_path(): it deletes every percent-encoded octet outright, and
     * a URL that carries one arrives here as a different URL than the visitor
     * asked for. Neither value is printed — both are only searched for a fixed
     * marker — so what they need is to be left intact, not escaped.
     *
     * The query is parsed rather than searched, because `?rest_route=` only
     * matches when the parameter happens to come first: WordPress serves the
     * same route at `/index.php?p=1&rest_route=/wp/v2/posts`, and that went
     * into the general bucket. WordPress itself decides this on the presence
     * of the parameter, not on its position.
     *
     * @return string One of 'login', 'rest', or 'general'.
     * @since  3.0.0
     */
    private function get_endpoint_type(): string
    {
        // See the note above: sanitize_text_field() deletes the very
        // characters this comparison depends on.
        $request_uri = RequestInput::uri('REQUEST_URI');
        $script_name = RequestInput::uri('SCRIPT_NAME');

        // Control characters have no business in either and would only make a
        // marker miss.
        $request_uri = (string)preg_replace('/[\x00-\x1F\x7F]/', '', $request_uri);
        $script_name = (string)preg_replace('/[\x00-\x1F\x7F]/', '', $script_name);

        if (strpos($script_name, 'wp-login.php') !== false) {
            return 'login';
        }

        // Matched undecoded on purpose. A real REST request never carries the
        // prefix percent-encoded, so decoding first would only let someone
        // write `/x%2Fwp-json%2Fy` and pick the bucket with the larger budget.
        if (strpos((string)wp_parse_url($request_uri, PHP_URL_PATH), '/wp-json/') !== false) {
            return 'rest';
        }

        $query = (string)wp_parse_url($request_uri, PHP_URL_QUERY);
        if ($query !== '') {
            $args = [];
            wp_parse_str($query, $args);

            if (isset($args['rest_route'])) {
                return 'rest';
            }
        }

        return 'general';
    }

    /**
     * The endpoint kind as a word for the log, in the current language.
     *
     * The log row keeps the key as a LogText term with the same context, so a
     * reader in another language sees it translated as well. These literals are
     * what the extractor finds for it.
     *
     * @param string $endpoint_type One of 'login', 'rest', or 'general'.
     * @return string The word to show.
     * @since  3.11.5
     */
    private static function endpoint_label(string $endpoint_type): string
    {
        switch ($endpoint_type) {
            case 'login':
                return _x('login', 'rate limit endpoint', 'forge12-security');
            case 'rest':
                return _x('rest', 'rate limit endpoint', 'forge12-security');
            case 'general':
                return _x('general', 'rate limit endpoint', 'forge12-security');
        }

        return $endpoint_type;
    }

    /**
     * The decoded path of the current request, without query string.
     *
     * Decoded, because a browser may percent-encode a character the operator
     * wrote plainly into the ignore list — and macOS-uploaded filenames arrive
     * decomposed, so `menü.jpg` can reach us as `menu%CC%88.jpg`. Comparing
     * raw would make an ignore pattern miss for reasons nobody can see.
     *
     * @return string The path, always starting with a slash.
     * @since  3.4.7
     */
    private function get_request_path(): string
    {
        // As sent: the path is compared against exemption patterns, and
        // sanitize_text_field() decodes percent escapes, which would let a
        // crafted path match an exemption it was never meant to match.
        $request_uri = RequestInput::uri();

        // Deliberately not sanitize_text_field(). That function deletes every
        // percent-encoded octet outright — `/bilder/%C3%BCbersicht.html` comes
        // back as `/bilder/bersicht.html` — which is exactly the transformation
        // this method exists to undo. The value is compared against patterns
        // and never printed, so what it needs is decoding, not escaping.
        $path = (string) wp_parse_url($request_uri, PHP_URL_PATH);
        $path = rawurldecode($path);

        // Control characters have no business in a path and would only make a
        // pattern miss.
        $path = (string) preg_replace('/[\x00-\x1F\x7F]/', '', $path);

        return $path === '' ? '/' : $path;
    }

    /**
     * Whether the path points at a static asset rather than a page.
     *
     * @param string $path The decoded request path.
     * @return bool True for media, styles, scripts and fonts.
     * @since  3.4.7
     */
    private function is_static_asset_path(string $path): bool
    {
        $extension = strtolower((string) pathinfo($path, PATHINFO_EXTENSION));

        if ($extension === '') {
            return false;
        }

        return in_array($extension, self::ASSET_EXTENSIONS, true);
    }

    /**
     * Whether this 404 is one the operator asked us never to count.
     *
     * @param string $path     The decoded request path.
     * @param array  $settings The current plugin settings.
     * @return bool True if a pattern from the ignore list matches.
     * @since  3.4.7
     */
    private function is_ignored_404_path(string $path, array $settings): bool
    {
        foreach ($this->get_404_ignore_patterns($settings) as $pattern) {
            if ($pattern === $path || $this->path_matches($pattern, $path)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The ignore patterns in effect, one per line, blanks and comments dropped.
     *
     * An empty setting means an empty list. Substituting the defaults for it
     * would make clearing the field impossible, and the operator would have no
     * way to tell that their answer was overruled.
     *
     * @param array $settings The current plugin settings.
     * @return array<string> The patterns.
     * @since  3.4.7
     */
    private function get_404_ignore_patterns(array $settings): array
    {
        $raw = (string) ($settings['rate_limit_404_ignore_paths'] ?? '');

        $lines = preg_split('/\r\n|\r|\n/', $raw);
        $lines = is_array($lines) ? $lines : [];

        $patterns = [];
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || strpos($line, '#') === 0) {
                continue;
            }
            $patterns[] = $line;
        }

        /**
         * Filters the 404 paths that never count toward the rate limit.
         *
         * @param array<string> $patterns Glob patterns matched against the path.
         * @param array         $settings The current plugin settings.
         * @since 3.4.7
         */
        $patterns = apply_filters('forge12_security/firewall/404_ignore_paths', $patterns, $settings);

        return is_array($patterns) ? $patterns : [];
    }

    /**
     * Match a glob pattern against a path.
     *
     * Written out rather than handed to fnmatch(), which is absent from some
     * PHP builds — a rate limiter that silently stops honouring its ignore
     * list on one server out of fifty is worse than no ignore list at all.
     *
     * @param string $pattern The glob pattern, supporting * and ?.
     * @param string $path    The decoded request path.
     * @return bool True on a match.
     * @since  3.4.7
     */
    private function path_matches(string $pattern, string $path): bool
    {
        $regex = '#^' . str_replace(
            ['\*', '\?'],
            ['.*', '.'],
            preg_quote($pattern, '#')
        ) . '$#i';

        return (bool) preg_match($regex, $path);
    }

    /**
     * Get the rate limit threshold for a given endpoint type.
     *
     * @param string $endpoint_type The endpoint type identifier.
     * @param array  $settings      The plugin settings array.
     * @return int The maximum number of requests allowed within the time window.
     * @since  3.0.0
     */
    private function get_threshold(string $endpoint_type, array $settings): int
    {
        switch ($endpoint_type) {
            case 'login':
                return (int)($settings['rate_limit_login_requests'] ?? 5);
            case 'rest':
                return (int)($settings['rate_limit_rest_requests'] ?? 100);
            default:
                return (int)($settings['rate_limit_requests'] ?? 60);
        }
    }

    /**
     * Answer a request that is over a limit, without blocking the address.
     *
     * A visitor looking at a page is asked to prove the check; whoever holds a
     * pass is let through while the count stays within half again of the limit.
     * Beyond that, and for anything that is not a page (a file, an AJAX call, a
     * form post), only this one request is refused, with 429 and the time after
     * which the budget is back. The next request is judged afresh, so the
     * refusal ends on its own when the traffic does.
     *
     * @param string $client_ip The client address.
     * @param int    $count     Requests in the window.
     * @param int    $threshold The limit.
     * @param int    $retry_after Seconds until the budget is back, for Retry-After.
     * @param string $reason    What is shown on the refusal page.
     * @param bool   $login     Whether the limit is the one for the sign-in page.
     * @return void
     * @since  3.10.0
     */
    private function answer_over_limit(string $client_ip, int $count, int $threshold, int $retry_after, string $reason, bool $login = false): void
    {
        $ceiling = (int) ($threshold * 1.5);

        $flow = Challenge_Flow::run($client_ip, RequestInput::user_agent(), [
            // The sign-in page is where the login limit counts, so it is where the check may be asked.
            'login'     => $login,
            'trigger'   => $login ? Challenge_Gate::TRIGGER_LOGIN : Challenge_Gate::TRIGGER_RATE_LIMIT,
            'terminate' => function (): void {
                $this->terminate();
            },
        ]);

        if (Challenge_Flow::ENDED === $flow['state']) {
            return;
        }

        if (Challenge_Flow::CONTINUE === $flow['state']) {
            // An exception the operator made, or an address there is nothing to key on, is not limited.
            if (in_array($flow['reason'], ['exempt_exception', 'no_identity'], true)) {
                return;
            }

            // A pass is for a person; it does not lift the limit for a flood. The other reasons
            // (REST, a payment path, cron) mean only that a page cannot be shown there: the limit stands.
            if (in_array($flow['reason'], ['proof', 'released_without_verdict'], true) && $count <= $ceiling) {
                return;
            }
        }

        if (!headers_sent()) {
            header('Retry-After: ' . $retry_after);
        }

        BlockPage::render(
            429,
            __('Too many requests', 'forge12-security'),
            __('Requests are arriving from your address faster than this site accepts them. Please wait a moment and try again — your access has not been blocked.', 'forge12-security'),
            $reason
        );
    }

    /**
     * The current Unix time. Replaced in tests, so a burst can be placed on a
     * minute boundary on purpose instead of by luck.
     *
     * @return int Seconds since the epoch.
     * @since  3.11.5
     */
    protected function current_unix_time(): int
    {
        return time();
    }

    /**
     * End the request. Replaced in tests.
     *
     * @return void
     * @since  3.10.0
     */
    protected function terminate(): void
    {
        exit;
    }
}
<?php
/**
 * @package Forge12Security
 * @since   3.4.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;

/**
 * Where does this site send data, and to whom?
 *
 * Every attack that is worth mounting has to send something out in the end:
 * credentials, customer records, a callback to whoever is steering, spam. That
 * step is the one nobody watches. WordPress offers exactly one place to stand —
 * the pre_http_request filter, which sees an outbound call before the
 * connection is opened and can refuse it — and no security product uses it for
 * defence. There are logging plugins for developers; there is nothing that
 * treats the answer as a security signal.
 *
 * ## Why a baseline is worth anything here
 *
 * Because it is small. Measured on a test installation with five popular
 * plugins, forcing every update check and cron job: **one external host**,
 * api.wordpress.org. A site talks to the same handful of places forever, so an
 * unfamiliar destination genuinely stands out — which is not true of most
 * signals in this field.
 *
 * ## The two traps, both found by measuring rather than thinking
 *
 * The very first thing a naive version reports is **WordPress talking to
 * itself**: wp-cron spawns by requesting the site's own URL. A tool whose first
 * finding is itself does not get a second look.
 *
 * And a baseline must never be seeded from our own source. `data/url-blocklist.php`
 * contains gvhfdahg.com — a command-and-control domain we ship deliberately,
 * as data. Any learner that reads the codebase for known hosts would adopt it
 * as trustworthy. It is the same shape as NinjaFirewall's stored rules being
 * reported as malware by our own scanner: our data looks like the thing we hunt.
 * So the baseline here comes from observed traffic and from nowhere else.
 *
 * ## What it cannot see
 *
 * Only calls that go through the WordPress HTTP API. Malware using curl or
 * fsockopen directly walks straight past. This catches the careless majority
 * and the plugin that changed hands — not a targeted implant. Anything else
 * would be a promise that does not hold.
 *
 * ## Free and Pro
 *
 * Free sees: baseline, recording, reporting, and the counterfactual that says
 * what enforcement *would* have done. Pro decides, through
 * `forge12_security/egress/decision`. Same split as the AI crawler control, for
 * the same reason — and blocking is the lesser answer anyway: it treats the
 * symptom while the planted file stays and finds another way out. The route to
 * the cause, malware scan and quarantine, is entirely in Free.
 *
 * @since 3.4.0
 */
class Extension_Firewall_Egress extends BaseControllerComponent
{
    /**
     * Observed destinations. Not autoloaded; touched only when something moved.
     *
     * @var string
     */
    private const OPTION_HOSTS = 'f12sec_egress_hosts';

    /**
     * Destinations the operator accepted by hand.
     *
     * @var string
     */
    private const OPTION_ALLOWED = 'f12sec_egress_allowed';

    /** Seen, nothing done. */
    public const DECISION_OBSERVE = 'observe';

    /** Refused. Only Pro returns this. */
    public const DECISION_BLOCK = 'block';

    /**
     * Hosts this plugin must never interfere with.
     *
     * Not a preference and not removable. Blocking wordpress.org stops updates,
     * which makes a site less safe than whatever the block was for; blocking
     * our own endpoints switches off the machinery that feeds this plugin —
     * licence, signatures, breached-password lookups, bot address ranges.
     *
     * A tool that can disable its own updates has a defect, not a feature.
     *
     * @var string[]
     */
    // phpcs:disable PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- host names in an allowlist. Nothing is loaded from any of them here; this array decides which destinations the egress filter must never refuse.
    private const MANDATORY = [
        'api.wordpress.org',
        'downloads.wordpress.org',
        'wordpress.org',
        's.w.org',
        'api.forge12.com',
        'www.forge12.com',
        'forge12.com',
        'www.wpvulnerability.net',
        'wpvulnerability.net',
        'api.pwnedpasswords.com',
        'api-eu.silentshield.io',
    ];
    // phpcs:enable PluginCheck.CodeAnalysis.Offloading.OffloadedContent

    /**
     * Destinations that are counted although they are never judged.
     *
     * They are on the allowlist because refusing them would stop a feature of
     * this plugin, which is a reason not to question them and not a reason to
     * stop looking. A call to one of these is written into the list of
     * destinations (when it was first and last seen, how many hours it was used,
     * which plugin or file made the call) and nowhere else: no log line, no
     * decision, no say in whether the baseline is ready. Matched on label
     * boundaries, so every host below the name counts and a lookalike does not.
     *
     * @var string[]
     * @since 3.9.7
     */
    private const MEASURED = ['silentshield.io'];

    /**
     * How long a destination stays quiet after being reported, in seconds.
     *
     * Without this a plugin polling every minute writes 1440 identical log
     * lines a day, and the log becomes the thing nobody reads.
     *
     * @var int
     */
    private const REPORT_QUIET = 3600;

    /**
     * Largest baseline kept. Past this the site has a different problem.
     *
     * @var int
     */
    private const MAX_HOSTS = 500;

    /**
     * How long no new destination may appear before the baseline counts as covered.
     *
     * @var int
     */
    private const QUIET_PERIOD = 14 * DAY_IN_SECONDS;

    /**
     * The longest the learning phase runs, counted from the first destination.
     *
     * @var int
     */
    private const LEARNING_LIMIT = 30 * DAY_IN_SECONDS;

    /**
     * Register the observer.
     *
     * @return void
     */
    public function on_init(): void
    {
        if (!$this->is_enabled()) {
            return;
        }

        // Priority 0: before anything that might short-circuit the request, so
        // what is recorded is what was actually attempted.
        add_filter('pre_http_request', [$this, 'inspect'], 0, 3);
    }

    /**
     * Whether the module should run at all.
     *
     * 'module_firewall' is a key this plugin actually ships — checked, because
     * the attack-surface module shipped with a gate reading a setting that does
     * not exist and was therefore dead on every real installation while its
     * tests passed.
     *
     * @return bool
     */
    private function is_enabled(): bool
    {
        if (defined('F12_SECURITY_SAFE_MODE') && F12_SECURITY_SAFE_MODE) {
            return false;
        }

        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        return !empty($settings['firewall_egress_enabled'])
            && $app->is_module_enabled('firewall');
    }

    /**
     * Look at one outbound call, and let it through unless told otherwise.
     *
     * @param mixed  $preempt Whatever an earlier filter decided. false means "carry on".
     * @param array  $args    Request arguments.
     * @param string $url     Where it is going.
     * @return mixed The preempt value, or a WP_Error to refuse the call.
     */
    public function inspect(mixed $preempt, array $args, string $url): mixed
    {
        try {
            // Somebody else already answered this request. Recording it would
            // describe a connection that is not going to happen.
            if (false !== $preempt) {
                return $preempt;
            }

            $host = $this->host_of($url);

            if ('' === $host) {
                return $preempt;
            }

            $exempt   = $this->is_exempt($host);
            $measured = $this->is_measured($host);

            if ($exempt && !$measured) {
                return $preempt;
            }

            $context = [
                'host'    => $host,
                'method'  => strtoupper((string) ($args['method'] ?? 'GET')),
                'origin'  => $this->origin(),
                'bytes'   => $this->body_size($args),
                'context' => $this->request_context(),
            ];

            $known = $this->remember($host, $context, $measured);

            // Counted, not judged: it goes through whatever it is.
            if ($exempt) {
                return $preempt;
            }

            // A destination the site has always used is not news.
            if ($known) {
                return $preempt;
            }

            /**
             * What to do about an outbound call to an unfamiliar destination.
             *
             * Free always observes. Pro hooks this to enforce the rules set in
             * the egress screen; returning 'block' refuses the call.
             *
             * @since 3.4.0
             *
             * @param string $decision Default 'observe'.
             * @param array  $context  host, method, origin, bytes, context.
             */
            $decision = apply_filters('forge12_security/egress/decision', self::DECISION_OBSERVE, $context);

            if (self::DECISION_BLOCK === $decision) {
                return $this->refuse($context);
            }

            $this->report($context);

            return $preempt;
        } catch (\Throwable $e) {
            // Fail open, always. A watchdog that stops a site from talking to
            // its payment provider has done more damage than the thing it was
            // watching for.
            $this->note_failure($e);

            return $preempt;
        }
    }

    /**
     * The host part of a URL, lowercased.
     *
     * @param string $url The target.
     * @return string Host, or '' when there is none to speak of.
     */
    private function host_of(string $url): string
    {
        $host = wp_parse_url($url, PHP_URL_HOST);

        if (!is_string($host) || '' === $host) {
            return '';
        }

        return strtolower(rtrim($host, '.'));
    }

    /**
     * Is this destination one we must not touch?
     *
     * @param string $host Lowercased host.
     * @return bool
     */
    private function is_exempt(string $host): bool
    {
        if ($this->is_loopback($host)) {
            return true;
        }

        foreach (self::MANDATORY as $allowed) {
            if ($this->same_host($host, $allowed)) {
                return true;
            }
        }

        $accepted = get_option(self::OPTION_ALLOWED, []);

        if (is_array($accepted)) {
            foreach (array_keys($accepted) as $allowed) {
                if ($this->same_host($host, (string) $allowed)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Is this a destination that is counted although it is never judged?
     *
     * @param string $host Lowercased host.
     * @return bool
     * @since  3.9.7
     */
    private function is_measured(string $host): bool
    {
        foreach (self::MEASURED as $measured) {
            if ($this->same_host($host, $measured)) {
                return true;
            }
        }

        return false;
    }

    /**
     * WordPress calling itself.
     *
     * wp-cron spawns by requesting the site's own URL, and a loopback check is
     * one of several things WordPress does to its own address. Measured: this
     * is the first thing a version without this check reports.
     *
     * @param string $host Lowercased host.
     * @return bool
     */
    private function is_loopback(string $host): bool
    {
        if (in_array($host, ['localhost', '127.0.0.1', '::1'], true)) {
            return true;
        }

        foreach (['home_url', 'site_url'] as $fn) {
            $own = $this->host_of((string) $fn());

            if ('' !== $own && $host === $own) {
                return true;
            }
        }

        return false;
    }

    /**
     * Same host, or a subdomain of it?
     *
     * Compared on label boundaries. "evil-wordpress.org" contains
     * "wordpress.org" as a substring and is not the same host at all — the kind
     * of near-match that turns an allowlist into a hole.
     *
     * @param string $host    The observed host.
     * @param string $pattern The allowed host.
     * @return bool
     */
    private function same_host(string $host, string $pattern): bool
    {
        $pattern = strtolower(trim($pattern, ". \t\n\r\0\x0B"));

        if ('' === $pattern) {
            return false;
        }

        return $host === $pattern || str_ends_with($host, '.' . $pattern);
    }

    /**
     * Note the destination; say whether it was already familiar.
     *
     * Writes are kept down deliberately: a known host inside the same hour
     * changes nothing worth a database round trip. That bounds this to roughly
     * one write per destination per hour, however chatty the site is.
     *
     * @param string $host     Lowercased host.
     * @param array  $context  What was observed.
     * @param bool   $measured Whether it is counted without being judged; such an entry never counts towards the baseline.
     * @return bool Whether this destination was already in the baseline.
     */
    private function remember(string $host, array $context, bool $measured = false): bool
    {
        $hosts = get_option(self::OPTION_HOSTS, []);
        $hosts = is_array($hosts) ? $hosts : [];

        $now = time();
        $hour = $now - ($now % HOUR_IN_SECONDS);
        $known = isset($hosts[$host]);

        // In the list is not the same as in the baseline. A destination that
        // first turned up after the learning phase stays unconfirmed until an
        // administrator accepts it, and keeps being asked about.
        $confirmed = $known && empty($hosts[$host]['unconfirmed']);

        if ($known && (int) ($hosts[$host]['hour'] ?? 0) === $hour) {
            return $confirmed;
        }

        if (!$known && count($hosts) >= self::MAX_HOSTS) {
            // Full. Say so rather than silently stopping to learn.
            return false;
        }

        $entry = $known ? $hosts[$host] : [
            'first_seen' => $now,
            'count'      => 0,
            'origins'    => [],
        ];

        if ($measured) {
            $entry['measured'] = true;
        } elseif (!$known && self::learning_is_over($hosts, $now)) {
            // Until 3.11.5 every new destination joined the baseline on its
            // first call. Some can be triggered by anybody — a pingback, an
            // oEmbed lookup — so an attacker could add their own host, and
            // by adding a new one now and then keep the fourteen quiet days
            // from ever arriving.
            $entry['unconfirmed'] = true;
        }

        $entry['last_seen'] = $now;
        $entry['hour'] = $hour;
        $entry['count'] = (int) ($entry['count'] ?? 0) + 1;

        $origin = (string) $context['origin'];

        if ('' !== $origin && !in_array($origin, (array) $entry['origins'], true) && count((array) $entry['origins']) < 10) {
            $entry['origins'][] = $origin;
        }

        $hosts[$host] = $entry;

        update_option(self::OPTION_HOSTS, $hosts, false);

        return $confirmed;
    }

    /**
     * The destinations that make up the baseline.
     *
     * Neither the ones only counted (MEASURED) nor the ones that appeared
     * after the learning phase and nobody has accepted yet.
     *
     * @param array<string, array<string, mixed>> $hosts The observed destinations.
     * @return array<string, array<string, mixed>>
     * @since  3.11.5
     */
    private static function baseline_hosts(array $hosts): array
    {
        return array_filter(
            $hosts,
            static fn ($entry): bool => is_array($entry) && empty($entry['measured']) && empty($entry['unconfirmed'])
        );
    }

    /**
     * Is the learning phase over?
     *
     * Over once the baseline is covered — the same test the screen applies
     * before enforcement may be armed — or, at the latest, a fixed time after
     * the first destination was seen (thirty days, or the longest schedule on
     * the site and fourteen days more if that is longer). The second half is
     * what keeps a stream of new destinations from holding it open for ever.
     *
     * @param array<string, array<string, mixed>> $hosts The observed destinations.
     * @param int                                 $now   Current time.
     * @return bool
     * @since  3.11.5
     */
    private static function learning_is_over(array $hosts, int $now): bool
    {
        $baseline = self::baseline_hosts($hosts);

        if ([] === $baseline) {
            return false;
        }

        $first_seen = array_map(static fn (array $entry): int => (int) ($entry['first_seen'] ?? $now), $baseline);
        $longest    = self::longest_schedule();

        $quiet_for = $now - max($first_seen);
        if ($quiet_for >= self::QUIET_PERIOD && $quiet_for >= $longest) {
            return true;
        }

        return ($now - min($first_seen)) >= max(self::LEARNING_LIMIT, $longest + self::QUIET_PERIOD);
    }

    /**
     * Which plugin, theme or core file started this call?
     *
     * Measured to work: a plugin-originated call is named, and a core-initiated
     * one — an update check, for instance — comes back as core rather than as a
     * blank, which is the answer that matters when reading a log at speed.
     *
     * @return string Directory name, 'wordpress-core', or ''.
     */
    private function origin(): string
    {
        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- naming the plugin that opened an outbound connection is what this feature is for; the call stack is the only place that answer exists.
        return $this->origin_from_frames(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 12));
    }

    /**
     * The same decision, over frames handed in rather than collected.
     *
     * Split out so it can be asked the question directly. As one method reading
     * a live backtrace it was only ever exercised from a test file, which sits
     * in a different place than a real caller does — and that difference was
     * the bug.
     *
     * The plugin directory is a parameter rather than the constant read inline,
     * because where this plugin sits decides the answer. In production it is
     * under wp-content/plugins and matches the plugin pattern below; in the
     * test container it is not, so a test using the ambient constant passed
     * with the fix removed and proved nothing.
     *
     * @param array       $frames Backtrace frames, nearest first.
     * @param string|null $own    This plugin's directory; null reads the constant.
     * @return string Directory name, 'wordpress-core', or ''.
     */
    private function origin_from_frames(array $frames, ?string $own = null): string
    {
        if (null === $own) {
            $own = defined('F12_SECURITY_DIR') ? F12_SECURITY_DIR : '';
        }

        $own = rtrim(str_replace('\\', '/', $own), '/');

        $saw_own = false;

        foreach ($frames as $frame) {
            $file = str_replace('\\', '/', (string) ($frame['file'] ?? ''));

            if ('' === $file || str_contains($file, '/wp-includes/')) {
                continue;
            }

            // Every outbound call passes through this file on its way out, so
            // the nearest plugin frame is always this plugin. Reading that as
            // the caller put f12-security against all nine destinations on the
            // first site this ran on — Borlabs' licence check and
            // NinjaFirewall's update server included, which this plugin does
            // not call. The tests missed it because a test file is not under
            // /plugins/, so there the nearest frame really was the caller.
            if ('' !== $own && str_starts_with($file, $own . '/')) {
                $saw_own = true;
                continue;
            }

            if (preg_match('~/(?:plugins|mu-plugins|themes)/([^/]+)~', $file, $m)) {
                return $m[1];
            }

            if (str_contains($file, '/wp-admin/') || str_contains($file, 'wp-cron.php')) {
                return 'wordpress-core';
            }
        }

        // Nothing but this plugin's own frames — then it really was this
        // plugin, and saying 'wordpress-core' would be the same lie in reverse.
        return $saw_own && '' !== $own ? basename($own) : 'wordpress-core';
    }

    /**
     * How much is being sent, in bytes.
     *
     * @param array $args Request arguments.
     * @return int
     */
    private function body_size(array $args): int
    {
        $body = $args['body'] ?? '';

        if (is_string($body)) {
            return strlen($body);
        }

        if (is_array($body)) {
            return strlen((string) @http_build_query($body));
        }

        return 0;
    }

    /**
     * Which kind of request this happened in.
     *
     * A callback from cron deserves a sharper look than one from a page a
     * person is looking at: nobody is watching, which is the point of doing it
     * there.
     *
     * @return string
     */
    private function request_context(): string
    {
        if (defined('DOING_CRON') && DOING_CRON) {
            return 'cron';
        }

        if (function_exists('wp_doing_ajax') && wp_doing_ajax()) {
            return 'ajax';
        }

        if (defined('REST_REQUEST') && REST_REQUEST) {
            return 'rest';
        }

        return is_admin() ? 'admin' : 'front';
    }

    /**
     * Say that something went somewhere new, at most once an hour per host.
     *
     * @param array $context What was observed.
     * @return void
     */
    private function report(array $context): void
    {
        $key = 'f12sec_egress_seen_' . md5((string) $context['host']);

        if (get_transient($key)) {
            return;
        }

        set_transient($key, 1, self::REPORT_QUIET);

        do_action(
            'forge12_security/log',
            'egress_observed',
            sprintf(
                /* translators: 1: hostname, 2: originating plugin, 3: request context */
                __('This site sent a request to %1$s for the first time (from %2$s, during %3$s).', 'forge12-security'),
                $context['host'],
                $context['origin'],
                $context['context']
            ),
            'cron' === $context['context'] ? 'medium' : 'low',
            array_merge($context, [
                // The counterfactual. In observe mode this is what enforcement
                // would have done; it is how somebody decides whether arming is
                // safe, without arming it to find out.
                'would_block' => true,
            ])
        );
    }

    /**
     * Refuse the call and say why.
     *
     * @param array $context What was refused.
     * @return \WP_Error
     */
    private function refuse(array $context): \WP_Error
    {
        do_action(
            'forge12_security/log',
            'egress_blocked',
            sprintf(
                /* translators: 1: hostname, 2: originating plugin */
                __('Outbound request to %1$s refused (from %2$s).', 'forge12-security'),
                $context['host'],
                $context['origin']
            ),
            'high',
            array_merge($context, [
                'would_block' => true,
                // Every block says where it came from and how to lift it. The
                // REST hardening that answered 401 without either cost a
                // customer days.
                'module'      => 'egress',
                'setting'     => 'firewall_egress_mode',
            ])
        );

        return new \WP_Error(
            'f12_egress_blocked',
            sprintf(
                /* translators: %s: hostname */
                __('Forge12 Security refused an outbound request to %s. Allow the destination under Firewall to permit it.', 'forge12-security'),
                $context['host']
            )
        );
    }

    /**
     * Record that the observer itself broke, at most once an hour.
     *
     * @param \Throwable $e What went wrong.
     * @return void
     */
    private function note_failure(\Throwable $e): void
    {
        if (get_transient('f12sec_egress_failed')) {
            return;
        }

        set_transient('f12sec_egress_failed', 1, HOUR_IN_SECONDS);

        do_action(
            'forge12_security/log',
            'egress_error',
            sprintf(
                /* translators: %s: error message */
                __('The outbound traffic observer failed and let the request through: %s', 'forge12-security'),
                $e->getMessage()
            ),
            'low',
            ['exception' => get_class($e)]
        );
    }

    /**
     * The observed destinations, for the REST layer and the tests.
     *
     * @return array<string, array<string, mixed>>
     */
    public function get_hosts(): array
    {
        $hosts = get_option(self::OPTION_HOSTS, []);

        return is_array($hosts) ? $hosts : [];
    }

    /**
     * Accept a destination, so it is never questioned again.
     *
     * @param string $host The destination.
     * @return bool Whether anything changed.
     */
    public function allow(string $host): bool
    {
        $host = $this->host_of('http://' . ltrim($host, '/'));

        if ('' === $host) {
            return false;
        }

        $accepted = get_option(self::OPTION_ALLOWED, []);
        $accepted = is_array($accepted) ? $accepted : [];

        if (isset($accepted[$host])) {
            return false;
        }

        $accepted[$host] = time();

        // Accepted is confirmed: the entry in the list says so too.
        $hosts = $this->get_hosts();
        if (isset($hosts[$host]['unconfirmed'])) {
            unset($hosts[$host]['unconfirmed']);
            update_option(self::OPTION_HOSTS, $hosts, false);
        }

        return update_option(self::OPTION_ALLOWED, $accepted, false);
    }

    /**
     * Whether the baseline covers enough to be worth enforcing against.
     *
     * Coverage, not a deadline. A fixed waiting period was the first design and
     * it is wrong: a plugin that phones home monthly is not in a seven-day
     * baseline, so enforcement would refuse it in month two. What matters is
     * that nothing new has turned up for a while *and* that every schedule the
     * site has has had its turn — the monthly one included.
     *
     * @return array{ready: bool, reason: string}
     */
    public function baseline_readiness(): array
    {
        // A destination that is only counted does not say anything about what the
        // site is allowed to do, so it neither fills the baseline nor resets the quiet time.
        // Nor does one that appeared after the learning phase and is still waiting
        // to be accepted — otherwise whoever can make the site call out could keep
        // this answer at "not ready" for good.
        $hosts = self::baseline_hosts($this->get_hosts());

        if ([] === $hosts) {
            return ['ready' => false, 'reason' => __('Nothing has been observed yet.', 'forge12-security')];
        }

        $newest = 0;

        foreach ($hosts as $entry) {
            $newest = max($newest, (int) ($entry['first_seen'] ?? 0));
        }

        $quiet_for = time() - $newest;

        if ($quiet_for < self::QUIET_PERIOD) {
            $days = (int) floor($quiet_for / DAY_IN_SECONDS);

            // On a fresh install this is always zero, and "%d day(s) ago" read
            // as "vor 0 Tag(en)" — the first sentence the feature ever shows.
            return [
                'ready'  => false,
                'reason' => 0 === $days
                    ? __('A new destination appeared today. Fourteen quiet days are needed.', 'forge12-security')
                    : sprintf(
                        /* translators: %d: whole days since the most recent new destination */
                        _n(
                            'The most recent new destination appeared %d day ago. Fourteen quiet days are needed.',
                            'The most recent new destination appeared %d days ago. Fourteen quiet days are needed.',
                            $days,
                            'forge12-security'
                        ),
                        $days
                    ),
            ];
        }

        $longest = self::longest_schedule();

        if ($longest > 0 && $quiet_for < $longest) {
            return [
                'ready'  => false,
                'reason' => __('The longest scheduled job on this site has not run a full cycle yet.', 'forge12-security'),
            ];
        }

        return ['ready' => true, 'reason' => __('The baseline is covered.', 'forge12-security')];
    }

    /**
     * The longest interval any scheduled event on this site uses, in seconds.
     *
     * @return int
     */
    private static function longest_schedule(): int
    {
        if (!function_exists('wp_get_schedules')) {
            return 0;
        }

        $longest = 0;

        foreach (wp_get_schedules() as $schedule) {
            $longest = max($longest, (int) ($schedule['interval'] ?? 0));
        }

        return $longest;
    }

    /**
     * Forget everything observed.
     *
     * @return void
     */
    public function reset(): void
    {
        delete_option(self::OPTION_HOSTS);
        delete_option(self::OPTION_ALLOWED);
    }
}

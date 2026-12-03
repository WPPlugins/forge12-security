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
use Forge12\Security\Model\Model_FirewallRule;
use Forge12\Security\Model\Model_WAFLearningEntry;
use Forge12\Security\Core\RequestInput;

/**
 * Web Application Firewall extension that inspects incoming requests against
 * configurable rule patterns and blocks malicious traffic.
 *
 * Supports a learning mode that logs matches without blocking, and a set of
 * default rules covering OWASP Top 10 basics.
 *
 * @since 3.0.0
 */
class Extension_Firewall_WAF extends BaseControllerComponent
{
    /**
     * How much of a raw request body the WAF reads for inspection, in bytes.
     *
     * A cap is unavoidable — the alternative is holding an arbitrary upload in
     * memory and running every signature over it. It is also a known limit: an
     * attacker who pads the payload past this point moves it out of view. The
     * body is truncated rather than skipped, so padding has to come *before*
     * the payload to hide it.
     *
     * @since 3.3.8
     */
    private const MAX_JSON_BODY = 1048576;

    /**
     * Marks a firewall exception that existed before 3.11.5.
     *
     * Until then every exception pattern was compared with path and query.
     * The upgrade sets this on every entry whose pattern names a parameter
     * ('=' or '&'), so such an exception keeps holding; path patterns and
     * entries written since do not carry it.
     * forge12-security.php writes the same name, before this class is loaded.
     *
     * @since 3.11.5
     */
    public const WHITELIST_LEGACY_KEY = 'legacy_full_uri';

    /**
     * Memoized raw request body, so several rules cost one read.
     *
     * @var string|null
     * @since 3.3.8
     */
    private ?string $raw_body = null;

    /**
     * How often percent-decoding is repeated before matching.
     *
     * Double encoding is ordinary evasion — `%252e` decodes to `%2e` and only
     * then to `.` — so one pass is not enough. It has to stop somewhere all the
     * same: the loop ends as soon as a pass changes nothing, and this is the
     * ceiling for the case where it always changes something.
     *
     * @since 3.5.6
     */
    private const MAX_DECODE_PASSES = 4;

    /**
     * Different networks a learned match must have come from before it can
     * become an exception.
     *
     * @since 3.11.5
     */
    public const LEARNING_MIN_SOURCES = 3;

    /**
     * Rule categories whose matches never become exceptions in bulk.
     *
     * @since 3.11.5
     */
    public const LEARNING_NEVER_BULK = ['sqli', 'rce', 'xss'];

    /** Candidates the last exception run left out, for the screen. */
    private int $learning_skipped = 0;

    /**
     * Decoded form of each target, built once per request.
     *
     * Three hundred rules against the same target would otherwise decode the
     * same string three hundred times.
     *
     * @var array<string, string>
     * @since 3.5.6
     */
    private array $decoded_cache = [];

    /**
     * Register the WAF inspection hook.
     *
     * @return void
     * @since 3.0.0
     */
    public function on_init(): void
    {
        add_action('plugins_loaded', [$this, 'inspect_request'], 3);
    }

    /**
     * Inspect the current request against all enabled WAF rules.
     *
     * Uses a scoring system that accumulates scores per category across all
     * matching rules and blocks only when a category threshold is exceeded.
     * Supports learning mode, parameterized whitelisting, and file upload
     * inspection.
     *
     * @return void
     * @since 3.0.0
     */
    public function inspect_request(): void
    {
        // One request, one set of decoded subjects. Cleared here rather than
        // trusted to a fresh object, because the test harness drives several
        // requests through the same instance and a leftover entry would answer
        // for the wrong one.
        $this->decoded_cache = [];

        // Skip requests from an administrator, whatever kind of request it is.
        //
        // This used to read `is_admin() && current_user_can(...)`, which only
        // covers wp-admin page loads. A REST call is not is_admin(), and
        // neither is the front page — so an administrator's own traffic was
        // matched against every signature, and a match in something as
        // innocent as their session cookie returned 403 for the whole site,
        // including the screen that would have let them switch the firewall
        // off. Extension_Firewall_AIBots has always got this right.
        //
        // The trade is deliberate: someone who has taken over an administrator
        // account can already install a plugin, so filtering their requests
        // buys nothing worth this failure mode.
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }

        $app = Forge12_Security::getInstance();

        // Skip if the firewall module is disabled
        if (!$app->is_module_enabled('firewall')) {
            return;
        }

        $settings = $app->get_settings();
        if (empty($settings['firewall_enabled'])) {
            return;
        }

        // A trusted address is exempt from signature matching. The admin
        // bypass above only covers wp-admin page loads — a REST call is not
        // is_admin(), so an administrator's own requests were matched against
        // every rule, cookies included. That is how a signature looking for
        // "|id" in a shell command matched a WordPress session cookie, which
        // PHP hands over url-decoded, and locked the administrator out of the
        // whole site including the page that would have let them switch the
        // firewall off.
        if (TrustedIPs::is_current_request_trusted()) {
            return;
        }

        // A service the operator allowed, proven by its own published ranges.
        if (ServiceAllowlist::is_current_request_allowed()) {
            return;
        }

        // Honeypot URL check — immediately block IPs accessing decoy URLs
        $honeypot_raw = $settings['firewall_honeypot_urls'] ?? '';
        if (!empty($honeypot_raw)) {
            // Matched raw: a honeypot path is compared against what the visitor
            // actually asked for, and sanitize_text_field() decodes percent
            // escapes, so a decoy at /wp-admin/x would stop matching the moment
            // somebody wrote it as /wp-%61dmin/x.
            $request_uri = RequestInput::uri();
            $honeypot_urls = array_filter(array_map('trim', explode("\n", $honeypot_raw)));
            foreach ($honeypot_urls as $honeypot) {
                if (empty($honeypot) || $honeypot[0] !== '/') {
                    continue;
                }
                $pattern = str_replace('*', '.*', preg_quote($honeypot, '#'));
                if (preg_match('#^' . $pattern . '#i', $request_uri)) {
                    $logged_uri = self::sanitize_sample($request_uri, 255);
                    do_action('forge12_security/log', 'honeypot_triggered',
                        /* translators: %s: the requested URL that matched a honeypot */
                        sprintf(__('Honeypot URL triggered: %s', 'forge12-security'), $logged_uri), 'high',
                        ['url' => $honeypot, 'request_uri' => $logged_uri, LogText::KEY => LogText::of('Honeypot URL triggered: %s', [$logged_uri])]);

                    // A decoy URL is visited by scanners, but a link can lead a person
                    // there too. The address is not blocked: a visitor looking at a page
                    // is asked to prove the check, anything else is refused once.
                    $gdpr       = $app->get_controller(ControllerGDPR::class);
                    $anonymizer = $gdpr ? $gdpr->get_extension('ip_anonymizer') : null;
                    $flow       = null !== $anonymizer
                        ? Challenge_Flow::run($anonymizer->get_client_ip(), RequestInput::user_agent(), [
                            'trigger'   => Challenge_Gate::TRIGGER_HONEYPOT,
                            'terminate' => function (): void {
                                $this->terminate();
                            },
                        ])
                        : null;

                    if (null !== $flow && Challenge_Flow::ENDED === $flow['state']) {
                        // A page was sent and the request is over.
                        return;
                    }

                    if (null !== $flow && Challenge_Flow::CONTINUE === $flow['state']) {
                        // Let through by a pass, an exception or a signed-in
                        // user — through the challenge, not past the firewall.
                        // Returning here used to skip every signature and the
                        // upload check, and a pass is easy to come by: a decoy
                        // path with a payload behind it walked straight through.
                        break;
                    }

                    status_header(403);
                    $this->terminate();
                    return;
                }
            }
        }

        $rule_model = new Model_FirewallRule($app);
        $rules = $rule_model->get_enabled_rules();

        if (empty($rules)) {
            return;
        }

        $learning = $this->is_learning_mode();

        // Exceptions name a path, so they are compared with the path: against
        // the whole URI an exception learned for `#^/x$#` never held for
        // `/x?f=…`, which is where every learned match sits. Decoded once and
        // lossless, so `/caf%C3%A9` and `/café` are one path, and the same
        // value is what learning mode records.
        $request_path = RequestInput::path();

        $request_url = isset($_SERVER['REQUEST_URI'])
            ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI']))
            : '';

        // Score accumulation per category
        $scores = ['sqli' => 0, 'xss' => 0, 'rce' => 0, 'traversal' => 0, 'injection' => 0, 'general' => 0];
        $matched_rules = [];
        $checked_names = [];

        foreach ($rules as $rule) {
            $pattern = $rule->get_property_value('pattern');
            $target = $rule->get_property_value('target');
            $rule_name = $rule->get_property_value('rule_name');
            $rule_id = $rule->get_id();

            // One name, one vote. get_enabled_rules() already hands over one
            // row per name; this holds should anything feed the list twice
            // again, which is how every score came to be counted double.
            if (isset($checked_names[$rule_name])) {
                continue;
            }
            $checked_names[$rule_name] = true;

            // Validate pattern before matching
            if (@preg_match($pattern, '') === false) {
                continue;
            }

            $target_data = $this->get_request_data($target);

            if (empty($target_data)) {
                continue;
            }

            // Check whitelist before scoring
            if ($this->is_whitelisted($request_path, $target, $rule_id, $request_url)) {
                continue;
            }

            // Bound the backtracking for this one match, then put the limit
            // back exactly as it was.
            //
            // Guarded, because a host that disables ini_set() through
            // disable_functions turns a plain call into "Call to undefined
            // function" — a fatal on every request the firewall inspects, which
            // is every request. The core does the same check for the same
            // reason in wp-admin/includes/class-wp-debug-data.php.
            //
            // And restored only from a value that was actually read: handing
            // ini_set() the false that ini_get() returns when it cannot answer
            // would write an empty string into the limit and leave every later
            // preg_match() on this request refusing to run.
            $old_limit = function_exists('ini_get') ? ini_get('pcre.backtrack_limit') : false;
            $bounded = false !== $old_limit && function_exists('ini_set');

            if ($bounded) {
                // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- bounding PCRE backtracking for one match is the point of this call; a runaway pattern on a hostile request is what it prevents. Restored below.
                ini_set('pcre.backtrack_limit', '10000');
            }

            $match = @preg_match($pattern, $target_data);

            // Matched against what was sent *and* against what it means. Until
            // 3.5.6 only the first happened, so a rule looking for
            // `union\s+select` never saw `UNION%20SELECT` and one looking for
            // `../` never saw `%2e%2e%2f`: the attacker picked the spelling and
            // the firewall read it literally.
            //
            // Both forms, not just the decoded one. Some rules aim at the
            // encoding itself — a `%00` or a doubly-encoded traversal is the
            // finding — and decoding first would erase exactly what they look
            // for.
            if (!$match) {
                $decoded = $this->decoded_request_data($target, $target_data);

                if ($decoded !== $target_data) {
                    $match = @preg_match($pattern, $decoded);
                }
            }

            if ($bounded) {
                // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- restores the limit the call above lowered.
                ini_set('pcre.backtrack_limit', (string) $old_limit);
            }

            if ($match) {
                $category = $rule->get_property_value('category') ?: 'general';
                $scores[$category] = ($scores[$category] ?? 0) + self::blocking_score($rule);
                $matched_rules[] = $rule;
                $rule_model->increment_hit_count($rule_id);
            }
        }

        $blocked_category = null;
        foreach ($scores as $cat => $score) {
            if ($score > 0 && $score >= self::score_threshold($settings, (string) $cat)) {
                $blocked_category = $cat;
                break;
            }
        }

        // Learning mode: log all matched rules without blocking
        if ($learning && !empty($matched_rules)) {
            $learning_model = new Model_WAFLearningEntry($app);
            $learning_path  = '' !== $request_path ? $request_path : '/';
            $learning_from  = $this->learning_source();
            foreach ($matched_rules as $rule) {
                $pattern = $rule->get_property_value('pattern');
                $target = $rule->get_property_value('target');
                $value = $this->get_request_data($target);
                $hash = hash('sha256', $pattern . '|' . $target . '|' . $value);
                // The sample is attacker-controlled and ends up on an admin
                // screen. It is inspected raw above — sanitising before the
                // match would eat the very percent-encoding the rules look
                // for — so the cleaning happens here, on the way into storage.
                $sample = self::sanitize_sample($value);
                $learning_model->record_or_increment(
                    $hash,
                    $target,
                    $sample,
                    (int) $rule->get_id(),
                    self::sanitize_sample($learning_path, 255),
                    $learning_from
                );
            }
            return;
        }

        // Block if a category threshold was reached
        if ($blocked_category !== null) {
            $rule_names = array_map(function ($r) {
                return $r->get_property_value('rule_name');
            }, $matched_rules);

            $this->block_request(
                sprintf('%s [%s] (score: %d)', $blocked_category, implode(', ', $rule_names), $scores[$blocked_category])
            );
            return;
        }

        // Low-confidence match: rules matched but no threshold reached
        if (!empty($matched_rules)) {
            $rule_names = array_map(function ($r) {
                return $r->get_property_value('rule_name');
            }, $matched_rules);

            /* translators: %s: comma-separated list of matched rule names */
            do_action('forge12_security/log', 'waf_info', sprintf(
                /* translators: %s: comma-separated list of matched rule names */
                __('WAF low-confidence match — rules: %s', 'forge12-security'),
                implode(', ', $rule_names)
            ), 'info', [
                LogText::KEY  => LogText::of('WAF low-confidence match — rules: %s', [implode(', ', $rule_names)]),
                'scores'      => $scores,
                'request_uri' => $request_url,
                'method'      => isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : '',
            ]);
        }

        // File upload inspection
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if (!empty($_FILES)) {
            foreach ($this->uploaded_names() as $raw_name) {
                // Not sanitize_file_name(): it would rewrite "shell.php.jpg"
                // into something these patterns no longer recognise, and the
                // point is to see what was actually sent.
                //
                // One name at a time. The names of a multi-file field used to
                // be joined with commas and matched as one string, and a
                // nested field (f[a][b]) produced no name at all.
                $filename = self::sanitize_sample($raw_name, 255);
                // Dangerous extensions. .phar runs as PHP under the Apache
                // configuration Debian and Ubuntu ship; .htaccess and
                // .user.ini switch PHP on, or prepend a file to every request,
                // for the directory they land in.
                if (preg_match('/\.(php[0-9]?|phtml|pht|phps|phar|cgi|pl|py|sh|bash|exe|bat|cmd|htaccess)$|(?:^|[\/\\\\.])(?:user|php)\.ini$/i', $raw_name)) {
                    $this->block_request('Dangerous file upload: ' . $filename);
                    return;
                }
                // Double extension attack
                if (preg_match('/\.(php|phtml|pht)[^.]*\.|\.phar\./i', $raw_name)) {
                    $this->block_request('Double extension upload: ' . $filename);
                    return;
                }
            }
        }
    }

    /**
     * Every uploaded file name, however deeply its field is nested.
     *
     * PHP files the names of `f[a][b]` under `$_FILES['f']['name']['a']['b']`;
     * reading only one level deep handed an array to the matcher, which turned
     * it into an empty string.
     *
     * @return array<int, string> Names, prepared for matching.
     * @since  3.11.5
     */
    private function uploaded_names(): array
    {
        $names = [];

        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        foreach ($_FILES as $file) {
            $names = array_merge($names, self::flatten_names(is_array($file) ? ($file['name'] ?? []) : [], 0));
        }

        return $names;
    }

    /**
     * The scalar leaves of one `name` entry of $_FILES.
     *
     * @param mixed $name  A name or a nested array of names.
     * @param int   $depth Recursion guard.
     * @return array<int, string>
     * @since  3.11.5
     */
    private static function flatten_names($name, int $depth): array
    {
        if (is_array($name)) {
            if ($depth > 8) {
                return [];
            }

            $names = [];
            foreach ($name as $inner) {
                $names = array_merge($names, self::flatten_names($inner, $depth + 1));
            }

            return $names;
        }

        $value = RequestInput::for_matching($name);

        return '' === $value ? [] : [$value];
    }

    /**
     * Block the current request with a 403 response.
     *
     * Logs the blocking event and terminates execution.
     *
     * @param string $rule_name The name of the triggered rule.
     * @return void
     * @since 3.0.0
     */
    public function block_request(string $rule_name): void
    {
        /* translators: %s: name of the triggered WAF rule */
        do_action('forge12_security/log', 'waf_blocked', sprintf(
            /* translators: %s: name of the triggered WAF rule */
            __('WAF blocked request — rule: %s', 'forge12-security'),
            $rule_name
        ), 'warning', [
            LogText::KEY  => LogText::of('WAF blocked request — rule: %s', [$rule_name]),
            'rule_name'   => $rule_name,
            'request_uri' => isset($_SERVER['REQUEST_URI']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])) : '',
            'method'      => isset($_SERVER['REQUEST_METHOD']) ? sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'])) : '',
        ]);

        // Refused either way — only the status code differs, and only for a
        // crawler that has proved what it is. Google removes a page from its
        // index after any 4xx except 429, so answering Googlebot 403 on a rule
        // it tripped deletes the page from search. A crawler matching a
        // signature is either a false positive or a compromised crawler, and
        // in both cases losing the listing is the wrong price. For everyone
        // else 403 stays: it is the truthful answer, and an attacker's place
        // in a search index is nobody's concern.
        //
        // Checked here, on a request already being refused, so the reverse
        // lookup costs nothing on ordinary traffic.
        $client_ip = '';
        $gdpr = Forge12_Security::getInstance()->get_controller(ControllerGDPR::class);
        if ($gdpr) {
            $anonymizer = $gdpr->get_extension('ip_anonymizer');
            if ($anonymizer) {
                $client_ip = $anonymizer->get_client_ip();
            }
        }

        if (BotVerification::is_verified_crawler_request($client_ip)) {
            if (!headers_sent()) {
                header('Retry-After: ' . BotVerification::CRAWLER_MAX_REFUSAL);
            }

            BlockPage::render(
                429,
                __('Too many requests', 'forge12-security'),
                __('Your request has been blocked by the firewall.', 'forge12-security'),
                __('If you believe this is an error, please contact the site administrator.', 'forge12-security')
            );

            return;
        }

        BlockPage::render(
            403,
            __('Access denied', 'forge12-security'),
            __('Your request has been blocked by the firewall.', 'forge12-security'),
            // Deliberately not the rule that matched. Telling somebody which
            // signature stopped them tells them what to change.
            __('If you believe this is an error, please contact the site administrator.', 'forge12-security')
        );
    }

    /**
     * Load default WAF rules from the data file and insert them into the database.
     *
     * Called on plugin activation or when no rules exist. Existing default rules
     * are skipped based on rule_name to prevent duplicates.
     *
     * @return int The number of rules inserted.
     * @since 3.0.0
     */
    public function load_default_rules(): int
    {
        return self::seed_default_rules();
    }

    /**
     * Patterns that shipped too broadly, with the replacement for each.
     *
     * Keyed by rule name; each entry is [what we shipped, what replaces it].
     * A rule is only rewritten while it still carries exactly the pattern we
     * shipped — an administrator who tuned it keeps their version.
     *
     * @since 3.3.11
     */
    private const REPLACED_PATTERNS = [
        'Command Injection - OS Info Discovery' => [
            '/(?:;|\||`|\$\()\s*(?:whoami|id|uname|ifconfig|ipconfig|netstat|systeminfo)\b/i',
            '/(?:;|\||`|\$\()\s*(?:whoami|uname|ifconfig|ipconfig|netstat|systeminfo)(?![a-z0-9_-])|(?:;|&&|\|\||`|\$\()\s*id\s*(?:[;&|`)]|$)/i',
        ],
        'SQL Injection - Comment Bypass' => [
            '/(?:\/\*.*?\*\/|--\s|#\s*$|;\s*(?:drop|alter|truncate|delete|insert|update)\s)/i',
            '/(?:\/\*(?:!\d{0,6})?[^\s*]{0,60}\*\/|[\'")\d]\s*--[\s-]|[\'"]\s*#\s*$|;\s*(?:drop|alter|truncate|delete|insert|update)\s)/i',
        ],
        // Widened rather than narrowed: these three shipped in the default set
        // and missed cases the pro rule files covered. Seeding cannot deliver a
        // wider pattern — it skips any name already in the table — so the three
        // go through the same replacement path as an over-broad signature.
        'SQLi: SLEEP / BENCHMARK timing' => [
            '/\b(sleep|benchmark)\s*\(/i',
            '/\b(sleep|benchmark)\s*\(|\bwaitfor\s+delay\b/i',
        ],
        'XSS: Event handler onerror / onload' => [
            '/\bon(error|load|click|mouseover|focus|blur)\s*=/i',
            '/\bon(error|load|click|mouseover|focus|blur|submit|change|input)\s*=/i',
        ],
        'PHP: php:// stream wrapper' => [
            '/php:\/\/(input|filter|stdin|memory|temp)/i',
            '/php:\/\/(input|filter|stdin|stdout|output|memory|temp|fd)/i',
        ],
        // Read "/*,*/" in the Accept header of every image, video and audio
        // request as an SQL comment. See data/default-waf-rules.php.
        'SQLi: Inline comment evasion' => [
            '/\/\*[^\s*]{0,60}\*\//',
            '/\/\*[^\s*,;]{0,60}\*\//',
        ],
    ];

    /**
     * The score at which a category blocks.
     *
     * Public because this is not the only place that has to know. Forge12
     * Security Pro's loader runs before WordPress, blocks on a single match
     * and has no scores; it may only carry rules that block on their own here,
     * and the answer to "on their own" is this number.
     *
     * @param array  $settings The plugin settings.
     * @param string $category A rule category.
     * @return int
     * @since  3.7.12
     */
    public static function score_threshold(array $settings, string $category): int
    {
        if (!in_array($category, ['sqli', 'xss', 'rce', 'traversal', 'injection', 'general'], true)) {
            return 100;
        }

        return (int) ($settings['waf_score_threshold_' . $category] ?? 100);
    }

    /**
     * What a matching rule adds to its category on the way to a block.
     *
     * A rule set to "Log" adds nothing: it is counted, logged and shown as a
     * match, and never brings a request closer to a block. Decided here, from
     * the action, rather than by rewriting the score when the action changes,
     * because the score reaches the table by more ways than one: the edit
     * dialog sends the action without it, creating a rule gives it 100 by
     * default, and an add-on's remote control writes only what it is sent.
     * Until this was read here, every one of those left a "Log" rule blocking
     * with its full weight. Pro's loader already blocks only on "block".
     *
     * Every shipped rule is "block", so none of them changes.
     *
     * @param Model_FirewallRule $rule A matching rule.
     * @return int
     */
    public static function blocking_score(Model_FirewallRule $rule): int
    {
        if ('log' === $rule->get_property_value('action')) {
            return 0;
        }

        return (int) $rule->get_property_value('score');
    }

    /**
     * Whether this plugin already knows a pattern as replaced or retired.
     *
     * The signature feed is built from the rule file of the release it was
     * built with, and an unlicensed installation receives it days late. After
     * an update it can therefore still carry a pattern this version corrected.
     * Stored as a feed rule, it would differ from the corrected default and so
     * count as a correction itself, and win: the fixed false positive would
     * come back with the next download. A feed rule is not taken on when its
     * pattern is one this version has left behind.
     *
     * @param string $rule_name The rule name.
     * @param string $pattern   The pattern the feed carries for it.
     * @return bool
     * @since  3.7.12
     */
    public static function is_superseded_pattern(string $rule_name, string $pattern): bool
    {
        if (isset(self::REPLACED_PATTERNS[$rule_name]) && self::REPLACED_PATTERNS[$rule_name][0] === $pattern) {
            return true;
        }

        $file = F12_SECURITY_DIR . 'data/retired-waf-rules.php';
        $retired = file_exists($file) ? include $file : [];

        return is_array($retired) && isset($retired[$rule_name]) && in_array($pattern, (array) $retired[$rule_name], true);
    }

    /**
     * Replace shipped patterns that turned out to match ordinary traffic.
     *
     * Seeding alone cannot fix this: it skips a rule whose name is already in
     * the table, which is every installation that ever loaded these. Both of
     * these fired together on live sites — `|id` inside a session cookie and
     * any dash-dash-space in any field — and 200 points in one category is a
     * site-wide 403.
     *
     * @return int How many rules were rewritten.
     * @since 3.3.11
     */
    public static function replace_overbroad_rules(): int
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FirewallRule($app);
        $changed = 0;

        foreach (self::REPLACED_PATTERNS as $rule_name => [$old, $new]) {
            // Every row of that name, not the first one found: until 3.7.12 the
            // feed kept a second copy of each default rule, and a correction
            // that reached only one of them left the other matching as before.
            foreach ($model->find(['rule_name' => $rule_name]) as $rule) {
                // Only ours. A pattern somebody adjusted is theirs to keep,
                // even if we think our new one is better.
                if ($rule->get_property_value('pattern') !== $old) {
                    continue;
                }

                $rule->set_property_value('pattern', $new);
                $rule->save();
                $changed++;
            }
        }

        return $changed;
    }

    /**
     * Remove the rules the pro plugin used to seed from its JSON files.
     *
     * Those rules were written without a score or a category, so they took the
     * model defaults — 100 points in `general`, which is the threshold itself.
     * Every one of them blocked on its own match, whatever the administrator
     * had configured, and they sat next to free rules covering the same attack
     * at a deliberate 50 or 75 points. Their coverage is in the default set now.
     *
     * A row is only removed while it still carries a pattern this project
     * shipped under that name — including the pre-3.3.11 version, since an
     * installation may not have passed through that upgrade. Anything an
     * administrator edited stays, disabled or not: a tuned rule is theirs.
     *
     * @return int How many rules were removed.
     * @since 3.3.14
     */
    public static function remove_retired_rules(): int
    {
        $file = F12_SECURITY_DIR . 'data/retired-waf-rules.php';

        if (!file_exists($file)) {
            return 0;
        }

        $retired = include $file;

        if (!is_array($retired) || empty($retired)) {
            return 0;
        }

        $app = Forge12_Security::getInstance();
        $model = new Model_FirewallRule($app);
        $removed = 0;

        foreach ($retired as $rule_name => $patterns) {
            // Every row of that name; see replace_overbroad_rules().
            foreach ($model->find(['rule_name' => $rule_name]) as $rule) {
                if (!in_array($rule->get_property_value('pattern'), $patterns, true)) {
                    continue;
                }

                if ($model->delete_by(['id' => $rule->get_id()])) {
                    $removed++;
                }
            }
        }

        if ($removed > 0) {
            wp_cache_delete('f12sec_firewall_rules', 'forge12-security');
        }

        return $removed;
    }

    /**
     * Remove feed rows that only repeat a rule the table already holds.
     *
     * The signature feed carries the whole default set, and until 3.7.12 it
     * was stored next to the defaults: every installation that took the feed
     * held each default rule twice. get_enabled_rules() now checks one row per
     * name, so the copies are harmless, but they still show up twice in the
     * rule list and split its hit counts. A copy is only removed while it
     * checks exactly what the other row checks; a feed row that differs is a
     * correction and stays.
     *
     * If the operator switched the copy off, that decision moves to the row
     * that stays. Switching off one of two copies was how a rule got switched
     * off before, and removing the copy must not switch it back on.
     *
     * @return int How many rows were removed.
     * @since  3.7.12
     */
    public static function remove_feed_duplicates(): int
    {
        $app = Forge12_Security::getInstance();
        $model = new Model_FirewallRule($app);
        $removed = 0;

        foreach ($model->find(['rule_group' => 'feed']) as $copy) {
            $copy_data = self::rule_data($copy);

            foreach ($model->find(['rule_name' => $copy_data['rule_name']]) as $other) {
                if ('feed' === $other->get_property_value('rule_group')) {
                    continue;
                }

                if (!Model_FirewallRule::same_check($copy_data, self::rule_data($other))) {
                    continue;
                }

                if (empty($copy_data['is_enabled']) && !empty($other->get_property_value('is_enabled'))) {
                    $other->set_property_value('is_enabled', 0);
                    $other->save();
                }

                if ($model->delete_by(['id' => $copy->get_id()])) {
                    $removed++;
                }

                break;
            }
        }

        return $removed;
    }

    /**
     * The fields of a rule row that describe what it checks.
     *
     * @param Model_FirewallRule $rule The stored rule.
     * @return array
     * @since  3.7.12
     */
    private static function rule_data(Model_FirewallRule $rule): array
    {
        $data = [];
        foreach (['rule_name', 'pattern', 'target', 'action', 'score', 'category', 'is_enabled', 'rule_group'] as $field) {
            $data[$field] = $rule->get_property_value($field);
        }

        return $data;
    }

    /**
     * Insert every shipped default rule that is not in the table yet.
     *
     * Static because the two call sites that matter most — activation and the
     * version upgrade — run before any controller exists. Without them the
     * table was created and left empty, and `inspect_request()` returns early
     * on an empty rule set: the firewall inspected every request against
     * nothing until somebody found the "reset to defaults" button.
     *
     * Matching is by `rule_name`, so a rule an admin disabled stays disabled
     * and only genuinely new signatures are added.
     *
     * @return int The number of rules inserted.
     * @since 3.3.8
     */
    public static function seed_default_rules(): int
    {
        $file = F12_SECURITY_DIR . 'data/default-waf-rules.php';

        if (!file_exists($file)) {
            return 0;
        }

        $rules = include $file;

        if (!is_array($rules) || empty($rules)) {
            return 0;
        }

        $app = Forge12_Security::getInstance();
        $model = new Model_FirewallRule($app);
        $inserted = 0;

        foreach ($rules as $rule_data) {
            // Skip if a rule with this name already exists
            $existing = $model->find_one_by(['rule_name' => $rule_data['rule_name']]);
            if ($existing !== null) {
                continue;
            }

            $rule = new Model_FirewallRule($app, [
                'rule_name'  => $rule_data['rule_name'],
                'pattern'    => $rule_data['pattern'],
                'target'     => $rule_data['target'],
                'action'     => $rule_data['action'],
                'priority'   => $rule_data['priority'],
                'is_enabled' => 1,
                'rule_group' => $rule_data['rule_group'],
                'hit_count'  => 0,
                'score'      => $rule_data['score'] ?? 100,
                'category'   => $rule_data['category'] ?? 'general',
            ]);

            $rule->save();
            $inserted++;
        }

        return $inserted;
    }

    /**
     * Check whether WAF learning mode is currently enabled.
     *
     * Learning mode means the firewall watches and writes down instead of
     * blocking, so the window it runs for has to end on its own. Until 3.3.46
     * nothing in the free plugin ended it: the duration was collected in the
     * interface, ignored by the endpoint that started the mode, and enforced
     * only by the Pro extension. A free site that pressed the button therefore
     * had a firewall that logged everything and stopped nothing — for good, and
     * with the interface still reporting the firewall as on.
     *
     * The expiry is checked here rather than on a schedule on purpose. A cron
     * event that does not fire is exactly how this failure would come back.
     *
     * @return bool True if learning mode is enabled.
     * @since 3.0.0
     */
    public function is_learning_mode(): bool
    {
        $app = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        if (empty($settings['waf_learning_enabled'])) {
            return false;
        }

        $started  = (string) ($settings['waf_learning_started_at'] ?? '');
        $duration = max(1, (int) ($settings['waf_learning_duration_days'] ?? 7));

        // No start time means an older installation switched it on before the
        // duration was recorded. Stamp it now rather than run without an end.
        if ('' === $started) {
            $app->update_settings(['waf_learning_started_at' => current_time('mysql', true)]);

            return true;
        }

        $started_ts = strtotime($started . ' UTC');

        if (false === $started_ts || (time() - $started_ts) < ($duration * DAY_IN_SECONDS)) {
            return true;
        }

        $app->update_settings(['waf_learning_enabled' => false]);

        do_action(
            'forge12_security/log',
            'learning_mode_ended',
            sprintf(
                /* translators: %d: number of days learning mode ran for */
                _n('WAF learning mode ended after %d day; the firewall is blocking again.', 'WAF learning mode ended after %d days; the firewall is blocking again.', (int) $duration, 'forge12-security'),
                $duration
            ),
            'info',
            [
                'duration_days' => $duration,
                'started_at'    => $started,
                LogText::KEY     => LogText::plural('WAF learning mode ended after %d day; the firewall is blocking again.', 'WAF learning mode ended after %d days; the firewall is blocking again.', (int) $duration, [$duration]),
            ]
        );

        return false;
    }

    /**
     * Check whether a specific rule match is whitelisted for the given URL and parameter.
     *
     * Whitelist entries are stored in the `f12sec_waf_whitelist` option as a JSON array.
     * Each entry contains a `url_pattern`, `param` (target), and `rule_ids` array.
     *
     * @param string $url     The request path, without query (RequestInput::path()).
     *                        Until 3.11.5 the whole URI, so an exception anchored
     *                        at the end of its path never held with a query.
     * @param string $param   The target parameter (e.g. request_uri, query_string).
     * @param int    $rule_id The rule ID to check against the whitelist.
     * @param string $full    Path and query as before 3.11.5. A pattern that
     *                        contains a '?' was written against that and is
     *                        still compared with it, and so is every entry
     *                        that carries WHITELIST_LEGACY_KEY; '' falls back
     *                        to $url.
     * @return bool True if the rule is whitelisted for this URL and parameter.
     * @since 3.0.0
     * @since 3.11.5 $full.
     */
    public function is_whitelisted(string $url, string $param, int $rule_id, string $full = ''): bool
    {
        $whitelist = get_option('f12sec_waf_whitelist', []);

        if (!is_array($whitelist) || empty($whitelist)) {
            return false;
        }

        foreach ($whitelist as $entry) {
            if (empty($entry['url_pattern']) || empty($entry['param']) || empty($entry['rule_ids'])) {
                continue;
            }

            // A pattern naming a query was written against path and query
            // and keeps that meaning; every other one is matched to the path.
            // An entry from before 3.11.5 (marked on the upgrade) was written
            // when every pattern saw path and query, and holds for either.
            $pattern = (string) $entry['url_pattern'];

            if ('' !== $full && str_contains($pattern, '?')) {
                $matched = @preg_match($pattern, $full) === 1;
            } else {
                $matched = @preg_match($pattern, $url) === 1
                    || ('' !== $full && !empty($entry[self::WHITELIST_LEGACY_KEY]) && @preg_match($pattern, $full) === 1);
            }

            if (!$matched) {
                continue;
            }

            // Check if the parameter (target) matches
            if ($entry['param'] !== $param && $entry['param'] !== 'all') {
                continue;
            }

            // Check if the rule ID is in the whitelist
            if (in_array($rule_id, (array) $entry['rule_ids'], true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Clean an attacker-controlled value on its way into storage or output.
     *
     * The firewall matches against the raw request on purpose: `sanitize_text_field()`
     * decodes and strips, and the percent-encoding it removes is exactly what the
     * signatures are written to find. So nothing is cleaned before the match —
     * it is cleaned here, at the two points where the value leaves the request
     * and becomes durable: a learning sample and a log line.
     *
     * @param string $value  The raw value.
     * @param int    $length Maximum number of characters to keep.
     * @return string A value that is safe to store and to render.
     * @since  3.5.0
     */
    public static function sanitize_sample(string $value, int $length = 500): string
    {
        // Control characters would survive esc_html() and can rewrite a log
        // line in a terminal. The printable form is what an operator needs.
        $value = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $value) ?? '';
        $value = wp_check_invalid_utf8($value, true);

        return mb_substr($value, 0, $length);
    }

    /**
     * Turn recorded learning matches into firewall exceptions.
     *
     * Every match seen at least `$min_seen` times is traffic that keeps
     * happening on this site while nobody is attacking it — the definition of
     * a false positive. Each becomes an entry in the WAF whitelist, scoped to
     * the path it was seen on, the target it matched in, and that one rule.
     * Nothing wider: an exception that covers a whole site or every rule is
     * indistinguishable from switching the firewall off.
     *
     * Since 3.11.5 a match also has to have come from LEARNING_MIN_SOURCES
     * different networks, and matches of an injection, code execution or
     * script rule are left to be excepted by hand. How many were left out,
     * {@see self::get_learning_skipped()} says.
     *
     * @param int $min_seen How often a match must have been recorded.
     * @return int The number of exceptions added.
     * @since 3.5.0
     */
    public function generate_whitelist_rules(int $min_seen = 3): int
    {
        $this->learning_skipped = 0;

        $app      = Forge12_Security::getInstance();
        $model    = new Model_WAFLearningEntry($app);
        $patterns = $model->get_frequent_patterns(max(1, $min_seen));

        if (empty($patterns)) {
            return 0;
        }

        $whitelist = get_option('f12sec_waf_whitelist', []);
        if (!is_array($whitelist)) {
            $whitelist = [];
        }

        // What is already covered must not be added a second time. Without
        // this, pressing the button twice doubles the list and every request
        // pays for the duplicates.
        $known = [];
        foreach ($whitelist as $entry) {
            foreach ((array) ($entry['rule_ids'] ?? []) as $known_rule) {
                $known[($entry['url_pattern'] ?? '') . '|' . ($entry['param'] ?? '') . '|' . (int) $known_rule] = true;
            }
        }

        $added   = 0;
        $skipped = 0;

        // Categories of the rules, by id, looked up once each.
        $rule_model = new Model_FirewallRule($app);
        $categories = [];

        foreach ($patterns as $entry) {
            $rule_id = (int) $entry->get_property_value('rule_id');
            $target  = (string) $entry->get_property_value('target');
            $path    = (string) $entry->get_property_value('request_uri');

            // Entries recorded before 3.5.0 carry neither. They cannot be
            // turned into an exception, because an exception without a rule id
            // would apply to everything. Nor can one without a path: it used
            // to become '#.*#', the rule switched off for the whole site.
            if ($rule_id <= 0 || '' === $target || '' === $path) {
                continue;
            }

            // Repetition is not agreement. Until 3.11.5 the count was of
            // requests, so one visitor sending the same attack three times
            // during the learning window wrote a permanent exception for it.
            // What counts now is how many different networks sent it; an entry
            // recorded before the sources were kept has none and stays out.
            if ($entry->source_count() < self::LEARNING_MIN_SOURCES) {
                $skipped++;
                continue;
            }

            // An exception for an injection, code execution or script
            // signature is a decision about one rule on one page, made by a
            // person who has looked at it — never part of a batch.
            if (!array_key_exists($rule_id, $categories)) {
                $rule = $rule_model->get_by_id($rule_id);
                $categories[$rule_id] = null !== $rule ? (string) $rule->get_property_value('category') : '';
            }

            if (in_array($categories[$rule_id], self::LEARNING_NEVER_BULK, true)) {
                $skipped++;
                continue;
            }

            $url_pattern = '#^' . preg_quote($path, '#') . '$#';

            $key = $url_pattern . '|' . $target . '|' . $rule_id;
            if (isset($known[$key])) {
                continue;
            }

            $whitelist[] = [
                'url_pattern' => $url_pattern,
                'param'       => $target,
                'rule_ids'    => [$rule_id],
                'source'      => 'learning',
                'created_at'  => current_time('mysql', true),
            ];

            $known[$key] = true;
            $added++;
        }

        if ($added > 0) {
            update_option('f12sec_waf_whitelist', $whitelist, false);

            do_action(
                'forge12_security/log',
                'learning_mode',
                sprintf(
                    /* translators: %d: number of firewall exceptions created */
                    _n(
                        '%d firewall exception created from learning mode data.',
                        '%d firewall exceptions created from learning mode data.',
                        $added,
                        'forge12-security'
                    ),
                    $added
                ),
                'info',
                [
                    'added'    => $added,
                    'skipped'  => $skipped,
                    'min_seen' => $min_seen,
                    LogText::KEY => LogText::of(
                        '%d firewall exceptions created from learning mode data.',
                        [$added]
                    ),
                ]
            );
        }

        $this->learning_skipped = $skipped;

        return $added;
    }

    /**
     * How many candidates the last generate_whitelist_rules() call left out.
     *
     * Left out because too few networks sent them, or because their rule is
     * one whose exceptions are only ever made by hand. The screen says so
     * rather than reporting "0 created" as if there had been nothing.
     *
     * @return int
     * @since  3.11.5
     */
    public function get_learning_skipped(): int
    {
        return $this->learning_skipped;
    }

    /**
     * Tag of the network the current request came from, for learning mode.
     *
     * The address is anonymised first (the /24 of IPv4, the /64 of IPv6), then
     * hashed with the site's key and cut to eight hex digits. That tells
     * networks apart and names none of them.
     *
     * @return string Eight hex digits, or '' when the address is unknown.
     * @since  3.11.5
     */
    private function learning_source(): string
    {
        $gdpr       = Forge12_Security::getInstance()->get_controller(ControllerGDPR::class);
        $anonymizer = $gdpr ? $gdpr->get_extension('ip_anonymizer') : null;

        if (null === $anonymizer) {
            return '';
        }

        $ip = (string) $anonymizer->get_client_ip();

        if ('' === $ip || '0.0.0.0' === $ip) {
            return '';
        }

        return substr((string) $anonymizer->hash_ip(wp_privacy_anonymize_ip($ip)), 0, 8);
    }

    /**
     * The cookies worth matching signatures against.
     *
     * Everything WordPress issues itself is left out. Those values are
     * generated by this site — a login token, a session hash, a settings
     * timestamp — and matching attack patterns against them finds nothing an
     * attacker chose, while producing false positives that are impossible to
     * understand from the outside. A live installation returned 403 on every
     * request because a session cookie, which PHP hands over url-decoded,
     * contained a pipe followed by two letters that a command-injection
     * signature reads as an OS command.
     *
     * Cookies from plugins and themes are still inspected: those genuinely can
     * be read straight into a query by vulnerable code, and their names are
     * not ours to enumerate.
     *
     * @return string JSON of the inspectable cookies, or an empty string.
     * @since 3.3.9
     */
    private function get_inspectable_cookies(): string
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if (empty($_COOKIE)) {
            return '';
        }

        $skip_exact = array_filter([
            defined('AUTH_COOKIE') ? AUTH_COOKIE : '',
            defined('SECURE_AUTH_COOKIE') ? SECURE_AUTH_COOKIE : '',
            defined('LOGGED_IN_COOKIE') ? LOGGED_IN_COOKIE : '',
            defined('TEST_COOKIE') ? TEST_COOKIE : '',
            defined('USER_COOKIE') ? USER_COOKIE : '',
            defined('PASS_COOKIE') ? PASS_COOKIE : '',
            'wordpress_test_cookie',
        ]);

        $skip_prefixes = [
            'wordpress_logged_in_',
            'wordpress_sec_',
            'wp-settings-',
            'wp_woocommerce_session_',
            'comment_author_',
        ];

        $inspectable = [];

        // Names and values are sanitised losslessly, not with
        // sanitize_text_field(). A cookie is one of the places a vulnerable
        // plugin reads straight into a query, so the payload has to survive
        // intact to be matched; what is done with the result is a 403 or a
        // sanitised learning sample, never an echo.
        foreach ($_COOKIE as $name => $value) {
            $name = RequestInput::for_matching($name);

            if (in_array($name, $skip_exact, true)) {
                continue;
            }

            foreach ($skip_prefixes as $prefix) {
                if (0 === strpos($name, $prefix)) {
                    continue 2;
                }
            }

            $inspectable[$name] = is_array($value)
                ? array_map([RequestInput::class, 'for_matching'], wp_unslash($value))
                : RequestInput::for_matching(wp_unslash($value));
        }

        return empty($inspectable) ? '' : (string) wp_json_encode($inspectable);
    }

    /**
     * Read the raw request body of a JSON request.
     *
     * PHP only fills `$_POST` for form-encoded and multipart bodies, so every
     * REST call made with `Content-Type: application/json` — which is how the
     * block editor and every REST client talk to WordPress — arrives with an
     * empty `$_POST`. Rules targeting `request_body` therefore never saw a
     * single byte of it.
     *
     * Deliberately kept out of the `all` target: switching every existing
     * signature onto post content saved through the editor is how a rule set
     * starts blocking authors who write about SQL.
     *
     * @return string The raw body, truncated at MAX_JSON_BODY; an empty string
     *                if the request is not JSON or the body is unreadable.
     * @since 3.3.8
     */
    private function get_json_body(): string
    {
        // Consulted before the memo so a filter stays authoritative — and so a
        // test can hand the WAF a different body without a stale answer.
        $injected = apply_filters('forge12_security/firewall/raw_body', null);
        if (is_string($injected)) {
            return $injected;
        }

        if ($this->raw_body !== null) {
            return $this->raw_body;
        }

        $this->raw_body = '';

        $content_type = isset($_SERVER['CONTENT_TYPE'])
            ? strtolower(sanitize_text_field(wp_unslash($_SERVER['CONTENT_TYPE'])))
            : '';

        if (strpos($content_type, 'json') === false) {
            return $this->raw_body;
        }

        // Read at most the cap. php://input stays readable for JSON bodies, so
        // WP_REST_Server still gets the full payload afterwards; only multipart
        // uploads are consumed on read, and those never reach this line.
        $body = file_get_contents('php://input', false, null, 0, self::MAX_JSON_BODY);

        if (is_string($body)) {
            $this->raw_body = $body;
        }

        return $this->raw_body;
    }

    /**
     * The same target with its percent escapes resolved.
     *
     * Memoized per target: the rule set runs into the hundreds and they share a
     * handful of targets between them.
     *
     * @param string $target The target name, used as the cache key.
     * @param string $raw    The raw value, so this never reads the request twice.
     * @return string The decoded form, identical to $raw when there was nothing to decode.
     * @since 3.5.6
     */
    private function decoded_request_data(string $target, string $raw): string
    {
        if (!array_key_exists($target, $this->decoded_cache)) {
            $decoded = self::decode_repeatedly($raw);
            $parsed  = self::parsed_request_data($target, $raw);

            // Appended, not substituted: the percent-decoded form keeps the
            // findings it always had, the parsed form adds what only exists
            // once the request is read the way the application reads it.
            // Joined with the target's own separator so a pattern bounded by
            // it cannot run from the end of one form into the other.
            if ('' !== $parsed && $parsed !== $decoded) {
                $decoded .= ('query_string' === $target ? '&' : ",\n") . $parsed;
            }

            $this->decoded_cache[$target] = $decoded;
        }

        return $this->decoded_cache[$target];
    }

    /**
     * The target as the application parses it, where that differs from the text.
     *
     * Two places where the text a rule reads and the value WordPress acts on
     * part ways:
     *
     * - A JSON body. Any character of a key or a value may be written as a
     *   unicode escape (backslash, u, four hex digits); json_decode() and the
     *   REST API read the character, a pattern over the raw text reads six
     *   other ones. Decoded and written out again without escapes.
     * - A query string. PHP rewrites a dot, a space and an opening bracket in a
     *   parameter name to an underscore, so `author._not_in[]` arrives in
     *   WordPress as `author__not_in`. Parsed the way PHP parses it and written
     *   out again as `name[key]=value`, unencoded.
     *
     * @param string $target The target name.
     * @param string $raw    The raw value of that target.
     * @return string The parsed form, or '' when there is none to add.
     * @since  3.11.5
     */
    private static function parsed_request_data(string $target, string $raw): string
    {
        if ('json_body' === $target) {
            $data = json_decode($raw, true, 64);

            return is_array($data) ? self::canonical_json($data) : '';
        }

        if ('query_string' === $target) {
            $params = [];
            wp_parse_str($raw, $params);

            return is_array($params) && [] !== $params
                ? implode('&', self::canonical_pairs($params))
                : '';
        }

        return '';
    }

    /**
     * Data as JSON with nothing escaped that does not have to be.
     *
     * @param array<mixed> $data Decoded or parsed request data.
     * @return string
     * @since  3.11.5
     */
    private static function canonical_json(array $data): string
    {
        $json = wp_json_encode(
            $data,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR,
            64
        );

        return is_string($json) ? substr($json, 0, self::MAX_JSON_BODY) : '';
    }

    /**
     * The same nested array with every key and scalar value passed through $clean.
     *
     * The structure is what a json_body rule needs, so unlike
     * {@see self::flatten_request_array()} nothing is flattened.
     *
     * No more than MAX_JSON_BODY bytes of keys and values are taken, in the
     * order they were posted, and cut before they are cleaned: the JSON made
     * from the tree is cut there anyway, and cleaning and encoding a large
     * form in full would cost every such request for nothing a rule sees.
     *
     * @param array<mixed>            $data   Request data, usually $_POST.
     * @param callable(mixed): string $clean  The sanitiser for one key or value.
     * @param int                     $depth  Recursion guard.
     * @param int|null                $budget Bytes still to take; MAX_JSON_BODY when null.
     * @return array<mixed>
     * @since  3.11.5
     */
    private static function matching_tree(array $data, callable $clean, int $depth = 0, ?int &$budget = null): array
    {
        $budget ??= self::MAX_JSON_BODY;

        if ($depth > 8) {
            return [];
        }

        $tree = [];

        foreach ($data as $key => $value) {
            if ($budget <= 0) {
                break;
            }

            if (!is_int($key)) {
                $key     = substr((string) $key, 0, $budget);
                $budget -= strlen($key);
                $key     = $clean($key);
            }

            if (is_array($value)) {
                $tree[$key] = self::matching_tree($value, $clean, $depth + 1, $budget);
            } elseif (is_scalar($value) || null === $value) {
                $value       = substr((string) $value, 0, max(0, $budget));
                $budget     -= strlen($value);
                $tree[$key]  = $clean($value);
            }
        }

        return $tree;
    }

    /**
     * Parsed parameters as `name[key]=value`, one entry per scalar value.
     *
     * @param array<mixed> $params Parsed parameters.
     * @param string       $prefix Name of the enclosing parameter.
     * @param int          $depth  Recursion guard.
     * @return array<int, string>
     * @since  3.11.5
     */
    private static function canonical_pairs(array $params, string $prefix = '', int $depth = 0): array
    {
        if ($depth > 8) {
            return [];
        }

        $pairs = [];

        foreach ($params as $key => $value) {
            $name = '' === $prefix ? (string) $key : $prefix . '[' . $key . ']';

            if (is_array($value)) {
                $pairs = array_merge($pairs, self::canonical_pairs($value, $name, $depth + 1));
                continue;
            }

            if (is_scalar($value) || null === $value) {
                $pairs[] = $name . '=' . (string) $value;
            }
        }

        return $pairs;
    }

    /**
     * Percent-decode until the string stops changing.
     *
     * `urldecode()` rather than `rawurldecode()` on purpose: in a query string
     * `+` is a space, and `union+select` is the same evasion as `union%20select`.
     * The cost is that a literal plus elsewhere in the subject reads as a space
     * — which is why the raw form is matched as well and this one only adds
     * findings, never removes any.
     *
     * @param string $raw The value as sent.
     * @return string The decoded value.
     * @since 3.5.6
     */
    private static function decode_repeatedly(string $raw): string
    {
        $current = $raw;

        for ($pass = 0; $pass < self::MAX_DECODE_PASSES; $pass++) {
            $next = urldecode($current);

            if ($next === $current) {
                break;
            }

            $current = $next;
        }

        return $current;
    }

    /**
     * The POST body as its keys and values, in the shape PHP parsed them.
     *
     * `http_build_query($_POST)` used to stand here, and it was worse than
     * "not decoded": PHP had already decoded the body, and re-encoding it put
     * the payload back into a spelling it never arrived in. A space became `+`,
     * so `\s` stopped matching, and an attack sent by POST could walk past a
     * rule that catches it by GET.
     *
     * Keys are included with the values. A payload hidden in a parameter *name*
     * is a real shape, and dropping the names would be a blind spot of the same
     * kind this replaces.
     *
     * @param array<mixed> $data  The array to flatten, usually $_POST.
     * @param int          $depth Recursion guard for nested arrays.
     * @return array<int, string> Keys and scalar values, in order.
     * @since 3.5.6
     */
    private static function flatten_request_array(array $data, int $depth = 0): array
    {
        if ($depth > 8) {
            return [];
        }

        $flat = [];

        foreach ($data as $key => $value) {
            $flat[] = RequestInput::for_matching($key);

            if (is_array($value)) {
                $flat = array_merge($flat, self::flatten_request_array($value, $depth + 1));
                continue;
            }

            if (is_scalar($value) || null === $value) {
                $flat[] = RequestInput::for_matching((string) $value);
            }
        }

        return $flat;
    }

    /**
     * Retrieve request data for the given target type.
     *
     * Everything here is sanitised losslessly, through RequestInput, and not
     * with sanitize_text_field(). A firewall signature is written against what
     * the attacker sent; `sanitize_text_field()` decodes percent escapes,
     * collapses whitespace and strips tags, which is to say it removes
     * precisely the shapes the rules look for. Cleaning the subject that way
     * would not harden this firewall, it would blind it — `%3Cscript%3E` would arrive as `script` and
     * `../../` as `../../` only by luck.
     *
     * The value is therefore never trusted and never stored from here. Both
     * places where it stops being a transient match subject and becomes durable
     * — a learning sample and a log line — put it through
     * {@see self::sanitize_sample()} first.
     *
     * @param string $target One of: request_uri, query_string, request_body, json_body, user_agent, cookies, headers, files, all.
     * @return string The concatenated or individual request data.
     * @since 3.0.0
     */
    public function get_request_data(string $target): string
    {
        // phpcs:disable WordPress.Security.NonceVerification.Missing -- a firewall inspects every request, forms included; nothing here acts on the data.
        switch ($target) {
            case 'request_uri':
                return RequestInput::uri('REQUEST_URI');

            case 'query_string':
                return RequestInput::uri('QUERY_STRING');

            case 'request_body':
                // phpcs:ignore WordPress.Security.NonceVerification.Missing
                return !empty($_POST)
                    ? implode(' ', self::flatten_request_array($_POST))
                    : '';

            case 'json_body':
                // The body as JSON, whichever way it was sent. The REST API
                // takes body parameters from a form as readily as from JSON,
                // so `requests[0][path]=/batch/v1` posted as a form is the
                // same call as the JSON a json_body rule is written against.
                // Until 3.11.5 such a rule never saw a form body at all.
                $json = $this->get_json_body();
                if ('' !== $json) {
                    return $json;
                }

                // phpcs:ignore WordPress.Security.NonceVerification.Missing
                return !empty($_POST) ? self::canonical_json(self::matching_tree((array) $_POST, static fn ($value): string => RequestInput::for_matching($value))) : '';

            case 'user_agent':
                return RequestInput::user_agent();

            case 'cookies':
                return $this->get_inspectable_cookies();

            case 'headers':
                $headers = [];
                foreach ($_SERVER as $key => $value) {
                    // The cookie header belongs to the `cookies` target, which
                    // filters out the values WordPress issues itself. Leaving
                    // it in here would hand the raw, unfiltered header to any
                    // rule aimed at headers.
                    if (strpos($key, 'HTTP_') === 0 && 'HTTP_COOKIE' !== $key) {
                        $headers[$key] = RequestInput::for_matching(wp_unslash($value));
                    }
                }
                return !empty($headers) ? wp_json_encode($headers) : '';

            case 'files':
                // phpcs:ignore WordPress.Security.NonceVerification.Missing
                if (empty($_FILES)) {
                    return '';
                }
                return implode(' ', $this->uploaded_names());

            case 'all':
            default:
                $parts = [];

                $parts[] = RequestInput::uri('REQUEST_URI');
                $parts[] = RequestInput::uri('QUERY_STRING');
                // phpcs:ignore WordPress.Security.NonceVerification.Missing
                if (!empty($_POST)) {
                    $parts = array_merge($parts, self::flatten_request_array($_POST));
                }
                $parts[] = RequestInput::user_agent();
                $cookies = $this->get_inspectable_cookies();
                if ('' !== $cookies) {
                    $parts[] = $cookies;
                }
                // Headers. HTTP_COOKIE is skipped: it is the raw header the
                // cookies above were parsed out of, and appending it here put
                // every value get_inspectable_cookies() had just filtered —
                // the login token included — straight back into the subject.
                // That silently undid the 3.3.9 fix for this target.
                foreach ($_SERVER as $key => $value) {
                    if (strpos($key, 'HTTP_') !== 0) {
                        continue;
                    }
                    if ('HTTP_USER_AGENT' === $key || 'HTTP_COOKIE' === $key) {
                        continue;
                    }
                    $parts[] = RequestInput::for_matching(wp_unslash($value));
                }
                // File names
                // phpcs:ignore WordPress.Security.NonceVerification.Missing
                if (!empty($_FILES)) {
                    $parts = array_merge($parts, $this->uploaded_names());
                }

                return implode(' ', array_filter($parts, 'strlen'));
        }
        // phpcs:enable WordPress.Security.NonceVerification.Missing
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

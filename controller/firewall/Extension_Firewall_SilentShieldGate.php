<?php
/**
 * @package Forge12Security
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\BlockPage;
use Forge12\Security\Core\BotVerification;
use Forge12\Security\Core\LogText;
use Forge12\Security\Core\RequestInput;
use Forge12\Security\Core\SilentShield_Challenge;
use Forge12\Security\Core\SilentShield_Feed;
use Forge12\Security\Core\SilentShield_Fingerprint;
use Forge12\Security\Core\SilentShield_Gate;
use Forge12\Security\Core\SilentShield_Links;
use Forge12\Security\Core\TrustedIPs;
use Forge12\Security\Forge12_Security;

/**
 * Acts on the SilentShield reputation feed for the current request.
 *
 * Runs on plugins_loaded priority 2, before the WAF (3) and the rate limiter,
 * so a challenge submission is answered here and never reaches either.
 *
 * This is the part of the feature that can keep a visitor out of a site, so
 * it fails open: any exemption, any missing piece and any error means the
 * request goes on untouched. Only the evaluation and the preparation of a
 * response are guarded; the exit paths sit outside the guard, so the guard
 * never swallows the end of a request it decided on.
 *
 * In mode "log" (the default) nothing is ever done to a request. The gate
 * only writes what it would have done.
 */
class Extension_Firewall_SilentShieldGate extends BaseControllerComponent
{
    /** Seconds within which repeats of one event from one address fold into one log row. */
    private const COALESCE_WINDOW = 300;

    /**
     * Filter an add-on answers to say the visitor is on another list than the account's.
     *
     * Receives null and returns null or array{fp: string}: the visitor's hash, 64 lowercase
     * hex characters. Whatever the add-on says counts as a challenge and never as a block;
     * the mode, the exemptions and the pass cookie apply as they do to the account list.
     */
    public const NETWORK_MATCH_FILTER = 'forge12_security/silentshield/network_match';

    /** @var string Code for the unblock page of the visitor currently challenged by the network list, '' otherwise. */
    private string $network_code = '';

    /**
     * Register the gate.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_action('plugins_loaded', [$this, 'inspect_request'], 2);
    }

    /**
     * Decide on the current request and carry the decision out.
     *
     * @return void
     */
    public function inspect_request(): void
    {
        try {
            $verdict = $this->evaluate();
            $page    = '';

            if ('challenge' === $verdict['action']) {
                $page = $this->build_challenge_page();
                if ('' === $page) {
                    return;
                }
            }

            $this->log_verdict($verdict);
        } catch (\Throwable $e) {
            return;
        }

        switch ($verdict['action']) {
            case 'block':
                $this->block();
                return;
            case 'challenge':
                $this->challenge($page);
                return;
            case 'redirect':
                $this->redirect_back();
                return;
            default:
                return;
        }
    }

    /**
     * What the gate would do with the current request, without doing it.
     *
     * The only side effect is that a valid challenge submission sets the pass
     * cookie, which is what answering it means.
     *
     * @return array{action: string, would: string|null, reason: string, fp: string, level: string, conf: string, downgraded: bool}
     *         action is none, block, challenge, skip or redirect.
     */
    public function evaluate(): array
    {
        $app      = Forge12_Security::getInstance();
        $settings = $app->get_settings();

        $account_on = $this->is_switched_on($settings);
        $network_on = (bool) has_filter(self::NETWORK_MATCH_FILTER);

        if ((!$account_on && !$network_on) || !$app->is_module_enabled('firewall')) {
            return $this->pass('disabled');
        }

        $this->network_code = '';

        if ($this->is_cli()) {
            return $this->pass('exempt_cli');
        }
        if (wp_doing_cron()) {
            return $this->pass('exempt_cron');
        }
        $rest = $this->is_rest_request();

        if (TrustedIPs::is_current_request_trusted()) {
            return $this->pass($rest ? 'exempt_rest' : 'exempt_trusted_ip');
        }
        if ($this->is_logged_in()) {
            return $this->pass($rest ? 'exempt_rest' : 'exempt_logged_in');
        }

        $verdict = $this->evaluate_listed($settings, $account_on, $network_on);

        if (!$rest) {
            return $verdict;
        }

        // The REST API was exempt as a whole, so an address the service had
        // put on the block list kept calling every anonymous endpoint
        // (F12S-48). A challenge page means nothing to an API client, so a
        // challenge there still lets the request through; a block holds,
        // unless the request signs in with an application password, which is
        // how an operator's own tools reach the API without a cookie.
        if ('block' === $verdict['action'] && !$this->has_valid_application_password()) {
            $verdict['reason'] = 'rest_blocked';

            return $verdict;
        }

        return $this->pass('exempt_rest');
    }

    /**
     * What the lists say about the current request, past the exemptions.
     *
     * @param array $settings   Plugin settings.
     * @param bool  $account_on Whether the account list is switched on.
     * @param bool  $network_on Whether an add-on answers for the network list.
     * @return array The verdict, shaped as evaluate() returns it.
     */
    private function evaluate_listed(array $settings, bool $account_on, bool $network_on): array
    {
        $mode = isset($settings['hardening_silentshield_feed_mode']) && is_string($settings['hardening_silentshield_feed_mode'])
            ? $settings['hardening_silentshield_feed_mode']
            : 'log';

        $fp     = '';
        $entry  = null;
        $source = 'account';

        if ($account_on && SilentShield_Feed::has_current_list()) {
            $fp = SilentShield_Fingerprint::for_current_request();

            if ('' !== $fp) {
                $entry = SilentShield_Feed::lookup($fp);
            }
        }

        // The account list says nothing about this visitor: ask the add-on that keeps the network list.
        if (null === $entry && $network_on) {
            $hit = $this->network_hit();

            if (null !== $hit) {
                $fp     = $hit;
                $source = 'network';
                // Only ever a challenge, whatever the add-on meant: the network's word is not grounds for a block page.
                $entry  = ['level' => 'challenge', 'conf' => 'medium', 'exp' => time() + DAY_IN_SECONDS];

                $this->network_code = 'network.' . $hit;
            }
        }

        if (null === $entry) {
            if ($account_on && !SilentShield_Feed::has_current_list() && !$network_on) {
                return $this->pass('no_feed');
            }

            if ($account_on && '' === $fp && !$network_on) {
                return $this->pass('no_fingerprint');
            }

            return $this->pass('no_entry', $fp);
        }

        $decision = SilentShield_Gate::decide($entry, $mode, $this->can_challenge());

        if ('none' === $decision['action'] && null === $decision['would']) {
            return $this->pass('no_entry', 'network' === $source ? '' : $fp);
        }

        // Asked only now, for a request that is on the list: proving a crawler
        // can cost a reverse DNS lookup, and that is not a price every request
        // claiming to be Googlebot should pay at this point of the load.
        if ($this->is_verified_crawler()) {
            return $this->pass('exempt_verified_bot', 'network' === $source ? '' : $fp);
        }

        $verdict = [
            'action'     => $decision['action'],
            'would'      => $decision['would'],
            'reason'     => 'network' === $source ? 'network_entry' : 'feed_entry',
            'source'     => $source,
            // The network's hash is never written down, not even shortened: the log row names the reason only.
            'fp'         => 'network' === $source ? '' : substr($fp, 0, 12),
            'level'      => (string) $entry['level'],
            'conf'       => (string) $entry['conf'],
            'downgraded' => false,
        ];

        // The login page and wp-admin are the way back in for an operator. A
        // block there could lock an administrator out with no way to undo it
        // from inside the site, so it becomes a challenge: a person gets
        // through, a simple bot is slowed down. POST and non-HTML requests
        // stay "skip" under the same rule as everywhere else.
        if ('block' === $verdict['action'] && $this->is_login_or_admin_navigation()) {
            $verdict['action']     = $this->can_challenge() ? 'challenge' : 'skip';
            $verdict['would']      = 'challenge';
            $verdict['reason']     = 'block_downgraded';
            $verdict['downgraded'] = true;
        }

        // A block stands, whatever the request carries. A pass cookie and a
        // submission only ever answer a challenge: otherwise a client on the
        // block list could post a seed, solve it and walk past its own block.
        if ('challenge' !== $verdict['would']) {
            return $verdict;
        }

        if (SilentShield_Challenge::has_valid_cookie()) {
            return $this->pass('exempt_challenge_cookie', 'network' === $source ? '' : $fp);
        }

        // The challenge form posts back to the page it was shown on. Answered
        // only in mode enforce: in mode log no page is ever shown, so a posted
        // seed there is not ours to answer. Answered here and ended here, so
        // the WAF and the rate limiter never see this POST.
        if ('enforce' === $mode && $this->is_challenge_submission()) {
            if (SilentShield_Challenge::handle_submission()) {
                return array_merge($verdict, ['action' => 'redirect', 'would' => null, 'reason' => 'submission_solved', 'downgraded' => false]);
            }

            return array_merge($verdict, ['action' => 'challenge', 'would' => 'challenge', 'reason' => 'submission_failed', 'downgraded' => false]);
        }

        // A block on the login page that cannot be turned into a challenge —
        // the login POST itself, or a client that does not ask for HTML — used
        // to be let through, so a blocked address kept posting passwords to
        // wp-login.php (F12S-48). The way back in stays open: the login page
        // shows the challenge, and whoever solved it carries the pass cookie
        // that was checked above.
        if (!empty($verdict['downgraded']) && 'skip' === $verdict['action']) {
            return array_merge($verdict, ['action' => 'block', 'would' => 'block', 'reason' => 'block_not_page_view', 'downgraded' => false]);
        }

        return $verdict;
    }

    /**
     * Whether the request signs in with a valid application password.
     *
     * Asked only for a REST request that would otherwise be blocked, so the
     * cost of checking the password is paid by nobody else. At plugins_loaded
     * REST_REQUEST is not defined yet, and WordPress only accepts an
     * application password for an API request; the check is told that this
     * is one for its own duration.
     *
     * @return bool
     */
    private function has_valid_application_password(): bool
    {
        if (!isset($_SERVER['PHP_AUTH_USER']) || !isset($_SERVER['PHP_AUTH_PW']) || !function_exists('wp_validate_application_password')) {
            return false;
        }

        $is_api = static function (): bool {
            return true;
        };
        add_filter('application_password_is_api_request', $is_api, PHP_INT_MAX);

        try {
            $user_id = wp_validate_application_password(false);
        } catch (\Throwable $e) {
            $user_id = false;
        } finally {
            remove_filter('application_password_is_api_request', $is_api, PHP_INT_MAX);
        }

        return is_int($user_id) && $user_id > 0;
    }

    /**
     * Ask the add-on whether this visitor is on the network list.
     *
     * Fails open: an add-on that raises, or answers with anything but a well formed hash, says nothing.
     *
     * @return string|null The visitor's hash, or null.
     */
    private function network_hit(): ?string
    {
        try {
            $answer = apply_filters(self::NETWORK_MATCH_FILTER, null);
        } catch (\Throwable $e) {
            return null;
        }

        $hash = is_array($answer) && isset($answer['fp']) && is_string($answer['fp']) ? $answer['fp'] : '';

        return 1 === preg_match('/^[0-9a-f]{64}$/D', $hash) ? $hash : null;
    }

    /**
     * Whether this request is WP-CLI.
     *
     * @return bool
     */
    protected function is_cli(): bool
    {
        return defined('WP_CLI') && WP_CLI;
    }

    /**
     * Send the no-cache headers.
     *
     * @return void
     */
    protected function send_nocache_headers(): void
    {
        nocache_headers();
    }

    /**
     * Send one header line, unless the headers are already out.
     *
     * @param string $line Complete header line.
     * @return void
     */
    protected function send_header(string $line): void
    {
        if (!headers_sent()) {
            header($line);
        }
    }

    /**
     * Ask page caches not to keep this response.
     *
     * @return void
     */
    protected function mark_uncacheable(): void
    {
        if (!defined('DONOTCACHEPAGE')) {
            define('DONOTCACHEPAGE', true);
        }
    }

    /**
     * End the request.
     *
     * @return void
     */
    protected function terminate(): void
    {
        exit;
    }

    /**
     * SilentShield configured (switch and key) and the feed switched on.
     *
     * Same condition as Extension_Hardening_SilentShieldFeed.
     *
     * @param array $settings Plugin settings.
     * @return bool
     */
    private function is_switched_on(array $settings): bool
    {
        return !empty($settings['hardening_silentshield_enabled'])
            && !empty($settings['hardening_silentshield_api_key'])
            && !empty($settings['hardening_silentshield_use_feed']);
    }

    /**
     * Whether the request is a REST API request.
     *
     * REST_REQUEST is not defined yet at plugins_loaded, so the URI decides:
     * the path below the REST prefix, or a rest_route query parameter
     * anywhere in the query, which is how WordPress itself decides. Compared
     * undecoded; a real REST request never encodes its prefix.
     *
     * The URI alone is not enough. Only the front controller index.php serves
     * the REST API: /wp-login.php?rest_route=1 runs the login page, and
     * /wp-json/../wp-login.php sent with --path-as-is reaches it too. So the
     * script WordPress is running has to be index.php, outside wp-admin, by
     * $pagenow and, where the server names it, by SCRIPT_NAME: $pagenow is
     * taken from PHP_SELF, which path info can extend
     * (/wp-login.php/index.php makes it say index.php while wp-login.php runs).
     *
     * @return bool
     */
    private function is_rest_request(): bool
    {
        if (defined('REST_REQUEST') && REST_REQUEST) {
            return true;
        }

        if ('index.php' !== $this->pagenow() || is_admin()) {
            return false;
        }

        $script = RequestInput::uri('SCRIPT_NAME');
        if ('' !== $script && 'index.php' !== basename($script)) {
            return false;
        }

        $uri  = RequestInput::uri();
        $path = (string) wp_parse_url($uri, PHP_URL_PATH);

        // A dot segment has no business in a REST path and is how a path that
        // starts with the prefix ends up somewhere else.
        if (preg_match('#/\.\.?(/|$)#', $path)) {
            return false;
        }

        $prefix    = '/' . trim((string) rest_get_url_prefix(), '/');
        $home_path = rtrim((string) wp_parse_url(home_url('/'), PHP_URL_PATH), '/');

        foreach (array_unique([$prefix, $home_path . $prefix]) as $candidate) {
            if ($path === $candidate || str_starts_with($path, $candidate . '/')) {
                return true;
            }
        }

        $query = (string) wp_parse_url($uri, PHP_URL_QUERY);
        if ('' !== $query) {
            $args = [];
            wp_parse_str($query, $args);

            if (isset($args['rest_route'])) {
                return true;
            }
        }

        return false;
    }

    /**
     * The script WordPress says it is running, from $pagenow.
     *
     * Set by wp-includes/vars.php, which wp-settings.php loads before the
     * plugins.
     *
     * @return string Basename such as 'index.php', or ''.
     */
    private function pagenow(): string
    {
        return isset($GLOBALS['pagenow']) && is_string($GLOBALS['pagenow']) ? $GLOBALS['pagenow'] : '';
    }

    /**
     * Whether the request is the login page or wp-admin navigation.
     *
     * The login page: $pagenow or SCRIPT_NAME says wp-login.php, or the path
     * is the custom login address of Extension_Hardening_LoginURL (served by
     * index.php until wp_loaded, so neither of the first two names it here).
     * wp-admin: the path lies below the admin URL, except admin-ajax.php and
     * admin-post.php, which are endpoints for the front end rather than the
     * way back into the site. Only logged-out visitors reach this point.
     *
     * @return bool
     */
    private function is_login_or_admin_navigation(): bool
    {
        $script = RequestInput::uri('SCRIPT_NAME');

        if ('wp-login.php' === $this->pagenow() || ('' !== $script && 'wp-login.php' === basename($script))) {
            return true;
        }

        $path    = rtrim((string) wp_parse_url(RequestInput::uri(), PHP_URL_PATH), '/');
        $path_of = static function (string $url): string {
            return rtrim((string) (wp_parse_url($url, PHP_URL_PATH) ?: ''), '/');
        };

        $app  = Forge12_Security::getInstance();
        $slug = $app->is_module_enabled('hardening')
            ? Extension_Hardening_LoginURL::normalize_slug((string) ($app->get_settings()['hardening_custom_login_slug'] ?? ''))
            : '';
        if ('' !== $slug && $path === $path_of(home_url($slug))) {
            return true;
        }

        // A dot segment lets a path that starts below wp-admin end up on the
        // front end ("/wp-admin/../?p=1"), and only a request WordPress itself
        // routes to the admin counts: WP_ADMIN is fixed before plugins_loaded.
        if (preg_match('#/\.\.?(/|$)#', $path) || !is_admin()) {
            return false;
        }

        $admin = $path_of(admin_url());
        if (!str_starts_with($path . '/', $admin . '/')) {
            return false;
        }

        return !in_array($path, [$path_of(admin_url('admin-ajax.php')), $path_of(admin_url('admin-post.php'))], true);
    }

    /**
     * Whether the request carries a valid logged_in cookie.
     *
     * At plugins_loaded no current user is set yet, so the cookie is asked
     * directly. pluggable.php is loaded before plugins_loaded fires.
     *
     * @return bool
     */
    private function is_logged_in(): bool
    {
        return function_exists('wp_validate_auth_cookie') && false !== wp_validate_auth_cookie('', 'logged_in');
    }

    /**
     * Whether this is a POST answering the challenge.
     *
     * @return bool
     */
    private function is_challenge_submission(): bool
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Only presence is checked; the signed seed is verified by SilentShield_Challenge.
        return 'POST' === RequestInput::method() && isset($_POST[SilentShield_Challenge::FIELD_SEED]);
    }

    /**
     * Whether a challenge page can be shown in place of this response.
     *
     * Only a page view: GET, and a client that asks for HTML. An interstitial
     * in place of a form submission or an AJAX answer destroys what was sent.
     *
     * @return bool
     */
    private function can_challenge(): bool
    {
        return 'GET' === RequestInput::method() && false !== stripos(RequestInput::accept(), 'text/html');
    }

    /**
     * Whether the request is a crawler that proved who it is.
     *
     * Only a User-Agent that claims a catalogued crawler is checked, and only
     * the verdict VERIFIED counts. Forged, unverifiable or unknown is an
     * ordinary visitor.
     *
     * @return bool
     */
    private function is_verified_crawler(): bool
    {
        if (null === BotVerification::identify(RequestInput::user_agent())) {
            return false;
        }

        $gdpr       = Forge12_Security::getInstance()->get_controller(ControllerGDPR::class);
        $anonymizer = $gdpr ? $gdpr->get_extension('ip_anonymizer') : null;

        if (!$anonymizer) {
            return false;
        }

        return BotVerification::is_verified_crawler_request((string) $anonymizer->get_client_ip());
    }

    /**
     * The challenge page, rendered into a string.
     *
     * Rendered before anything is sent, so a page that cannot be built leaves
     * no status code and no half response behind.
     *
     * @return string The page, or '' when it could not be built.
     */
    private function build_challenge_page(): string
    {
        $level = ob_get_level();
        ob_start();

        try {
            SilentShield_Challenge::render($this->network_unblock(), $this->noscript_unblock());
        } catch (\Throwable $e) {
            while (ob_get_level() > $level) {
                ob_end_clean();
            }

            return '';
        }

        $page = '';
        while (ob_get_level() > $level) {
            $page = (string) ob_get_clean() . $page;
        }

        return $page;
    }

    /**
     * What a person wrongly challenged by the network list can do about it.
     *
     * @return array{text: string, code: string, url: string, label: string}|array{} Empty for a challenge from the account list.
     */
    private function network_unblock(): array
    {
        if ('' === $this->network_code) {
            return [];
        }

        return [
            'text'  => __('Challenged by mistake? You can ask for this to be lifted. Please quote this code:', 'forge12-security'),
            'code'  => $this->network_code,
            'url'   => SilentShield_Links::unblock($this->network_code),
            'label' => __('Ask for the challenge to be lifted', 'forge12-security'),
        ];
    }

    /**
     * Refuse the request, in the form Extension_Firewall_BotDetect uses.
     *
     * @return void
     */
    private function block(): void
    {
        $this->mark_uncacheable();
        status_header(403);
        $this->send_nocache_headers();

        // The same page every other refusal of this plugin shows (the plain wp_die() page gave a refused person nothing to do).
        BlockPage::render(
            403,
            __('Access denied', 'forge12-security'),
            __('Your access to this website has been restricted.', 'forge12-security'),
            '',
            $this->unblock_pointer()
        );
    }

    /**
     * What a refused person can do about it: the code of this block and the page that takes the request.
     *
     * Only while the service says it takes requests (signed in the list), and only when both halves of the code are known: the
     * service's name for this account, from the list, and the visitor's own fingerprint. The fingerprint is a keyed hash of the
     * network prefix and User-Agent that never leaves this server unless the visitor follows the link; nothing is sent from here.
     *
     * @return array{text: string, code: string, url: string, label: string}|array{} Empty when there is nothing to offer.
     */
    private function unblock_pointer(): array
    {
        $code = $this->account_unblock_code();

        if ('' === $code) {
            return [];
        }

        return [
            'text'  => __('If you are a real person and think this is a mistake, you can ask for the block to be lifted. Please quote this code:', 'forge12-security'),
            'code'  => $code,
            'url'   => SilentShield_Links::unblock($code),
            'label' => __('Ask for the block to be lifted', 'forge12-security'),
        ];
    }

    /**
     * What a visitor without JavaScript, challenged from the account list, can do instead of solving the task.
     *
     * Only when the operator switched it on (hardening_silentshield_noscript_code, off by default): a bot that runs no
     * JavaScript reads the code as well. Printed only inside <noscript>, so a browser running JavaScript never shows it.
     * Same conditions as the pointer on the block page. A challenge from the network list shows its own code openly already.
     *
     * @return array{text: string, code: string, url: string, label: string}|array{} Empty when there is nothing to offer.
     */
    private function noscript_unblock(): array
    {
        if ('' !== $this->network_code) {
            return [];
        }

        $settings = Forge12_Security::getInstance()->get_settings();

        if (empty($settings['hardening_silentshield_noscript_code'])) {
            return [];
        }

        $code = $this->account_unblock_code();

        if ('' === $code) {
            return [];
        }

        return [
            'text'  => __('If you cannot turn on JavaScript, you can ask for this check to be lifted instead. Please quote this code:', 'forge12-security'),
            'code'  => $code,
            'url'   => SilentShield_Links::unblock($code),
            'label' => __('Ask for the challenge to be lifted', 'forge12-security'),
        ];
    }

    /**
     * The code a visitor quotes to have an entry of the account list lifted.
     *
     * Only while the service says it takes requests (signed in the list), and only when both halves of the code are known.
     *
     * @return string "<account_scope>.<fingerprint>", '' when there is none to offer.
     */
    private function account_unblock_code(): string
    {
        try {
            if (!SilentShield_Feed::unblock_offered()) {
                return '';
            }

            $fp = SilentShield_Fingerprint::for_current_request();

            return '' === $fp ? '' : SilentShield_Feed::account_scope() . '.' . $fp;
        } catch (\Throwable $e) {
            return '';
        }
    }

    /**
     * Answer with the challenge page and end the request.
     *
     * 403, not 200: the page is not the content that was asked for. A crawler
     * must not index it, a monitor must not report it as the page, and a
     * cache that ignores the no-cache headers is far less likely to keep a
     * 403 than a 200.
     *
     * @param string $page The rendered page.
     * @return void
     */
    private function challenge(string $page): void
    {
        $this->mark_uncacheable();
        status_header(403);
        $this->send_nocache_headers();
        $this->send_header('X-Robots-Tag: noindex, nofollow');

        // The same as sendable_page(), written out so the escaping is visible here.
        echo '<!DOCTYPE html>', wp_kses(self::page_body($page), self::challenge_page_html());

        $this->terminate();
    }

    /**
     * The challenge page as it may go out.
     *
     * The page is built by this plugin's own partial, which escapes every
     * value it prints; it still goes through wp_kses() with a list of exactly
     * the elements that partial uses, so nothing else can reach the browser
     * of a challenged visitor — no inline code, no frame, no image from
     * another address. The own page passes unchanged.
     *
     * @param string $page The page SilentShield_Challenge::render() printed.
     * @return string The document to send.
     */
    public static function sendable_page(string $page): string
    {
        return '<!DOCTYPE html>' . wp_kses(self::page_body($page), self::challenge_page_html());
    }

    /**
     * The page without its doctype and without elements whose content is code.
     *
     * @param string $page The rendered page.
     * @return string What wp_kses() is given.
     */
    private static function page_body(string $page): string
    {
        $body = (string) preg_replace('/^\s*<!DOCTYPE[^>]*>/i', '', $page);
        // wp_kses() drops a disallowed tag but keeps what is between its
        // tags; for these elements that is code, not text for the page. A
        // script with a src stays (the page's own); one with inline code goes.
        $body = (string) preg_replace('/<(iframe|object|embed|template|svg|math)\b[^>]*>.*?<\/\1\s*>/is', '', $body);

        return (string) preg_replace('/<script\b(?![^>]*\bsrc=)[^>]*>.*?<\/script\s*>/is', '', $body);
    }

    /**
     * The elements the SilentShield challenge page is made of.
     *
     * @return array<string,array<string,bool>> wp_kses() allowed list.
     */
    private static function challenge_page_html(): array
    {
        return [
            'html'     => ['lang' => true],
            'head'     => [],
            'meta'     => ['charset' => true, 'name' => true, 'content' => true],
            'title'    => [],
            'style'    => ['id' => true, 'type' => true, 'media' => true],
            'body'     => [],
            'main'     => ['class' => true],
            'div'      => ['class' => true],
            'h1'       => [],
            'p'        => ['class' => true, 'id' => true, 'role' => true, 'aria-live' => true, 'data-done' => true],
            'form'     => ['id' => true, 'method' => true, 'action' => true],
            'input'    => ['type' => true, 'name' => true, 'value' => true],
            'noscript' => [],
            'code'     => [],
            'br'       => [],
            'a'        => ['href' => true, 'rel' => true],
            'script'   => ['src' => true, 'id' => true, 'type' => true],
        ];
    }

    /**
     * Send the visitor back to the page the solved challenge stood in for.
     *
     * 303, so the browser asks for it with GET and the form is not sent again.
     * Only a path on this site; anything else goes to the front page.
     *
     * @return void
     */
    private function redirect_back(): void
    {
        $uri = RequestInput::uri();

        $target = str_starts_with($uri, '/') && !str_starts_with($uri, '//') && !str_starts_with($uri, '/\\')
            ? $uri
            : home_url('/');

        $this->send_nocache_headers();
        wp_safe_redirect($target, 303);

        $this->terminate();
    }

    /**
     * Write what was decided, or what would have been.
     *
     * The details carry the first twelve characters of the fingerprint, the
     * entry and the reason; never the User-Agent or the address. The log row
     * itself keeps the hashed address, as every other event does.
     *
     * @param array $verdict Result of evaluate().
     * @return void
     */
    private function log_verdict(array $verdict): void
    {
        $action = $verdict['action'];
        $would  = $verdict['would'];
        $label  = '' !== $verdict['fp'] ? $verdict['fp'] : $verdict['reason'];
        $severity = 'info';

        // Every sentence written out twice: translated for the row, and as the
        // untranslated template LogText keeps for showing it in another
        // language later.
        if (!empty($verdict['downgraded']) && 'skip' === $action) {
            // A block on the login page that is not a page view (a POST) is
            // let through, not turned into a challenge: say what happened.
            $event    = 'silentshield_block_downgraded';
            $template = 'SilentShield list: challenge skipped, the request is not a page view (%s)';
            /* translators: %s: first characters of the request fingerprint */
            $message  = sprintf(__('SilentShield list: challenge skipped, the request is not a page view (%s)', 'forge12-security'), $label);
        } elseif (!empty($verdict['downgraded'])) {
            $event    = 'silentshield_block_downgraded';
            $template = 'SilentShield list: block on the login page or wp-admin turned into a challenge (%s)';
            /* translators: %s: first characters of the request fingerprint */
            $message  = sprintf(__('SilentShield list: block on the login page or wp-admin turned into a challenge (%s)', 'forge12-security'), $label);
        } elseif ('block' === $action) {
            $event    = 'silentshield_blocked';
            $severity = 'warning';
            $template = 'SilentShield list: request blocked (%s)';
            /* translators: %s: first characters of the request fingerprint */
            $message  = sprintf(__('SilentShield list: request blocked (%s)', 'forge12-security'), $label);
        } elseif ('challenge' === $action) {
            $event    = 'silentshield_challenged';
            $template = 'SilentShield list: challenge shown (%s)';
            /* translators: %s: first characters of the request fingerprint, or why the page is shown */
            $message  = sprintf(__('SilentShield list: challenge shown (%s)', 'forge12-security'), $label);
        } elseif ('skip' === $action) {
            $event    = 'silentshield_skipped';
            $template = 'SilentShield list: challenge skipped, the request is not a page view (%s)';
            /* translators: %s: first characters of the request fingerprint */
            $message  = sprintf(__('SilentShield list: challenge skipped, the request is not a page view (%s)', 'forge12-security'), $label);
        } elseif ('none' === $action && 'block' === $would) {
            $event    = 'silentshield_would_block';
            $template = 'SilentShield list: request would have been blocked (%s)';
            /* translators: %s: first characters of the request fingerprint */
            $message  = sprintf(__('SilentShield list: request would have been blocked (%s)', 'forge12-security'), $label);
        } elseif ('none' === $action && 'challenge' === $would) {
            $event    = 'silentshield_would_challenge';
            $template = 'SilentShield list: request would have been challenged (%s)';
            /* translators: %s: first characters of the request fingerprint */
            $message  = sprintf(__('SilentShield list: request would have been challenged (%s)', 'forge12-security'), $label);
        } else {
            return;
        }

        do_action('forge12_security/log', $event, $message, $severity, [
            LogText::KEY      => LogText::of($template, [$label]),
            'fp'              => $verdict['fp'],
            'level'           => $verdict['level'],
            'conf'            => $verdict['conf'],
            'reason'          => $verdict['reason'],
            'source'          => $verdict['source'] ?? 'account',
            'action'          => $action,
            'coalesce_window' => (int) apply_filters('forge12_security/log/coalesce_window', self::COALESCE_WINDOW, $event),
        ]);
    }

    /**
     * A verdict that lets the request through.
     *
     * @param string $reason Why.
     * @param string $fp     Fingerprint, when one was built.
     * @return array
     */
    private function pass(string $reason, string $fp = ''): array
    {
        return [
            'action' => 'none',
            'would'  => null,
            'reason' => $reason,
            'fp'     => '' !== $fp ? substr($fp, 0, 12) : '',
            'level'      => '',
            'conf'       => '',
            'downgraded' => false,
        ];
    }
}

<?php
/**
 * @package Forge12Security
 * @since   3.11.5
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Core\TrustedProxies;
use Forge12\Security\Forge12_Security;

/**
 * Tell the operator when a local proxy makes every visitor look the same.
 *
 * Since 3.11.5 X-Real-IP is believed only from a proxy somebody entered. A
 * local nginx or container proxy that sets only that header (no
 * X-Forwarded-For) is therefore not believed, and every visitor arrives with
 * the proxy's own address: one rate-limit bucket, one login counter and one
 * block for everybody. Believing the header again without being asked would
 * let any visitor choose his address behind a proxy that passes it through, so
 * the plugin does not decide this itself. It says so, names the proxy, and
 * offers to enter it with one click.
 *
 * The click is offered only when the administrator's own request shows that
 * the proxy sets the header: it arrives from that proxy and carries a public
 * X-Real-IP, which a browser does not send by itself. A notice raised by a
 * visitor who sent the header through a proxy that merely passes it on then
 * explains, but does not offer to trust.
 *
 * Recognition lives in {@see TrustedProxies::note_real_ip_only_proxy()}.
 *
 * @since 3.11.5
 */
class Extension_UI_ProxyNotice extends BaseControllerComponent
{
    /** admin-post action of the notice's form. */
    public const ACTION = 'f12sec_real_ip_proxy';

    /**
     * Register the notice and the handler of its form.
     *
     * @return void
     * @since  3.11.5
     */
    public function on_init(): void
    {
        add_action('admin_post_' . self::ACTION, [$this, 'handle']);

        if (!is_admin() || wp_doing_ajax()) {
            return;
        }

        add_action('admin_notices', [$this, 'show']);
        add_action('network_admin_notices', [$this, 'show']);
    }

    /**
     * The proxies the notice is about.
     *
     * Not those dismissed, and not those trusted by now, by this notice or by
     * hand.
     *
     * @return array<int, string> Proxy addresses.
     * @since  3.11.5
     */
    public function pending_peers(): array
    {
        if (!current_user_can('manage_options')) {
            return [];
        }

        $out = [];

        foreach (TrustedProxies::real_ip_only_proxies() as $peer => $meta) {
            if ($meta['dismissed'] || TrustedProxies::contains($peer)) {
                continue;
            }

            $out[] = $peer;
        }

        return $out;
    }

    /**
     * Whether the current request proves that this proxy sets X-Real-IP.
     *
     * @param string $peer The proxy address.
     * @return bool
     * @since  3.11.5
     */
    private function request_comes_through(string $peer): bool
    {
        $current = TrustedProxies::real_ip_only_peer_of_request();

        return '' !== $current && hash_equals($peer, $current);
    }

    /**
     * Draw the notice, one block per proxy.
     *
     * @return void
     * @since  3.11.5
     */
    public function show(): void
    {
        foreach ($this->pending_peers() as $peer) {
            $this->show_peer($peer);
        }
    }

    /**
     * Draw the notice for one proxy.
     *
     * @param string $peer The proxy address.
     * @return void
     * @since  3.11.5
     */
    private function show_peer(string $peer): void
    {
        $can_trust = $this->request_comes_through($peer);
        ?>
        <div class="notice notice-warning f12-security-proxy-notice" id="f12-security-proxy-notice-<?php echo esc_attr(md5($peer)); ?>">
            <p>
                <strong><?php esc_html_e('Forge12 Security', 'forge12-security'); ?></strong>
                &mdash;
                <?php
                echo esc_html(sprintf(
                    /* translators: %s: IP address of the proxy in front of this site, e.g. 127.0.0.1 */
                    __('All visitors appear with the address %s.', 'forge12-security'),
                    $peer
                ));
                ?>
            </p>
            <p>
                <?php
                echo esc_html(sprintf(
                    /* translators: %s: IP address of the proxy in front of this site */
                    __('Your server is behind a proxy (%s) that passes the visitor\'s address only in the X-Real-IP header. That header is believed only from a proxy you have entered, because otherwise any visitor could choose his own address. Until then, the rate limit, the login lockout and the block list treat all visitors as one: one blocked address locks everybody out.', 'forge12-security'),
                    $peer
                ));
                ?>
            </p>
            <p>
                <?php esc_html_e('Enter the proxy only if it is your own server software (for example nginx or a container proxy) and it overwrites X-Real-IP with the real visitor address.', 'forge12-security'); ?>
            </p>
            <?php if (!$can_trust) : ?>
                <p>
                    <?php esc_html_e('This page did not reach you through that proxy, so it cannot confirm that the proxy sets the header itself. Open the admin area through the proxy to enter it here, or enter it by hand under Firewall, Trusted Proxies.', 'forge12-security'); ?>
                </p>
            <?php endif; ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                <input type="hidden" name="action" value="<?php echo esc_attr(self::ACTION); ?>">
                <input type="hidden" name="f12sec_proxy_peer" value="<?php echo esc_attr($peer); ?>">
                <?php wp_nonce_field(self::ACTION, 'f12sec_proxy_nonce'); ?>
                <p>
                    <?php if ($can_trust) : ?>
                        <button type="submit" class="button button-primary" name="f12sec_proxy_choice" value="trust">
                            <?php
                            echo esc_html(sprintf(
                                /* translators: %s: IP address of the proxy */
                                __('Enter proxy %s as trusted', 'forge12-security'),
                                $peer
                            ));
                            ?>
                        </button>
                    <?php endif; ?>
                    <button type="submit" class="button" name="f12sec_proxy_choice" value="dismiss">
                        <?php esc_html_e('Dismiss', 'forge12-security'); ?>
                    </button>
                </p>
            </form>
        </div>
        <?php
    }

    /**
     * Handle the notice's form and go back to where it came from.
     *
     * @return void
     * @since  3.11.5
     */
    public function handle(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You do not have permission to do this.', 'forge12-security'), '', ['response' => 403]);
        }

        check_admin_referer(self::ACTION, 'f12sec_proxy_nonce');

        $choice = isset($_POST['f12sec_proxy_choice']) ? sanitize_key(wp_unslash($_POST['f12sec_proxy_choice'])) : '';
        $posted = isset($_POST['f12sec_proxy_peer']) ? trim(sanitize_text_field(wp_unslash($_POST['f12sec_proxy_peer']))) : '';
        $peer   = $this->observed_peer($posted);

        if (null !== $peer) {
            if ('trust' === $choice) {
                $this->trust_observed_peer($peer);
            } elseif ('dismiss' === $choice) {
                TrustedProxies::dismiss_real_ip_only_proxy($peer);
            }
        }

        wp_safe_redirect(wp_get_referer() ?: admin_url());
        exit;
    }

    /**
     * The remembered proxy that the form names, or null.
     *
     * The form says which notice it belongs to; the address that is acted on
     * is the remembered one it matches, never the posted text itself.
     *
     * @param string $posted The address the form sent.
     * @return string|null
     * @since  3.11.5
     */
    private function observed_peer(string $posted): ?string
    {
        if ('' === $posted) {
            return null;
        }

        foreach (array_keys(TrustedProxies::real_ip_only_proxies()) as $peer) {
            if (hash_equals($peer, $posted)) {
                return $peer;
            }
        }

        return null;
    }

    /**
     * Enter an observed proxy in the trusted-proxy list.
     *
     * Only when this very request came through that proxy with a public
     * X-Real-IP: that is what shows the proxy sets the header, rather than
     * passing on whatever a visitor sent.
     *
     * @param string $peer A remembered proxy address.
     * @return bool True when the proxy is trusted afterwards.
     * @since  3.11.5
     */
    private function trust_observed_peer(string $peer): bool
    {
        // Only a private or loopback peer is ever recorded; anything else here
        // is not what the notice offered.
        if (TrustedProxies::is_public($peer) || !$this->request_comes_through($peer)) {
            return false;
        }

        if (!TrustedProxies::contains($peer)) {
            $app      = Forge12_Security::getInstance();
            $settings = $app->get_settings();
            $current  = trim((string) ($settings[TrustedProxies::OPTION] ?? ''));
            $entered  = '' === $current ? $peer : $current . "\n" . $peer;

            $app->update_settings([TrustedProxies::OPTION => $entered]);
            TrustedProxies::flush();

            do_action(
                'forge12_security/log',
                'settings_changed',
                __('A local proxy was entered as trusted from the admin notice.', 'forge12-security'),
                'info',
                ['changed_keys' => [TrustedProxies::OPTION]]
            );
        }

        TrustedProxies::forget_real_ip_only_proxy($peer);
        TrustedProxies::forget_ignored_forwarder($peer);

        return TrustedProxies::contains($peer);
    }
}

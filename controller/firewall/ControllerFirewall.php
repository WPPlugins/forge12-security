<?php
/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseController;
use Forge12\Security\Core\PrependCleanup;
use Forge12\Security\Core\ProPresence;
use Forge12\Security\Forge12_Security;

require_once __DIR__ . '/Extension_Firewall_IPBlock.php';
require_once __DIR__ . '/Extension_Firewall_WAF.php';
require_once __DIR__ . '/Extension_Firewall_RateLimit.php';
require_once __DIR__ . '/Extension_Firewall_BotDetect.php';
require_once __DIR__ . '/Extension_Firewall_AIBots.php';
require_once __DIR__ . '/Extension_Firewall_Egress.php';
require_once __DIR__ . '/Extension_Firewall_Shield.php';
require_once __DIR__ . '/Extension_Firewall_SilentShieldGate.php';

/**
 * Firewall controller that manages IP blocking, WAF rules, rate limiting, bot
 * and AI crawler detection, pre-WordPress protection, and — with Pro — GeoIP
 * blocking and request filtering.
 *
 * @since 1.0.0
 */
class ControllerFirewall extends BaseController
{
    /**
     * Initialize firewall extensions and register cron hooks.
     *
     * @return void
     */
    protected function on_init(): void
    {
        $this->extensions['ip_block'] = new Extension_Firewall_IPBlock($this);
        // Acts on the SilentShield reputation list, on plugins_loaded priority
        // 2, ahead of the WAF. Does nothing unless the list is switched on.
        $this->extensions['silentshield_gate'] = new Extension_Firewall_SilentShieldGate($this);
        $this->extensions['waf'] = new Extension_Firewall_WAF($this);
        $this->extensions['rate_limit'] = new Extension_Firewall_RateLimit($this);
        $this->extensions['bot_detect'] = new Extension_Firewall_BotDetect($this);
        $this->extensions['ai_bots'] = new Extension_Firewall_AIBots($this);
        // Extended Protection, the loader that runs before WordPress, is part
        // of Forge12 Security Pro since 3.7.7: it writes PHP code and a
        // directive into the site root, which the plugin directory does not
        // accept from this plugin. Pro registers it on the hook below. Without
        // Pro, a loader an earlier version installed has to come out — its
        // configuration would go stale, and an address unblocked here would
        // stay blocked before WordPress.
        add_action('forge12_security/after_init', [$this, 'retire_extended_protection']);

        // Outbound rather than inbound: the step every attack has to take in
        // the end, and the one nothing else watches.
        $this->extensions['egress'] = new Extension_Firewall_Egress($this);

        // Holds the open endpoints of a known-vulnerable plugin shut until the
        // update lands. Needs the attack surface map to know whose they are.
        $this->extensions['shield'] = new Extension_Firewall_Shield($this);

        // Pro extensions are registered via the forge12_security/firewall/init hook
        do_action('forge12_security/firewall/init', $this);

        // Cron hooks
        add_action('f12sec_ip_block_cleanup', [$this, 'cleanup_ip_blocks']);
        add_action('f12sec_rate_limit_cleanup', [$this, 'cleanup_rate_limits']);
    }

    /**
     * Remove a loader that an earlier, self-hosted build installed.
     *
     * @return void
     * @since  3.7.6
     */
    public function retire_extended_protection(): void
    {
        if (null !== $this->get_extension('extended_protection') || ProPresence::active()) {
            return;
        }

        $app = Forge12_Security::getInstance();

        if (empty($app->get_settings()['waf_extended_protection'])) {
            return;
        }

        PrependCleanup::retire();

        $app->update_settings([
            'waf_extended_protection'   => false,
            'waf_extended_server_type'  => '',
            'waf_extended_method'       => '',
            'waf_extended_installed_at' => '',
        ]);

        do_action('forge12_security/log', 'extended_protection', __('Extended Protection is part of Forge12 Security Pro and has been removed because Pro is not active. The firewall inside WordPress keeps running.', 'forge12-security'), 'warning');
    }

    /**
     * Clean up expired rate limit entries via cron.
     *
     * Keeps everything the longest configured window still sums. Until 3.11.5
     * this kept twice the general window only, so with the REST or 404 window
     * set longer, counters from the middle of that window were deleted and the
     * limit acted later than configured.
     *
     * @return void
     */
    public function cleanup_rate_limits(): void
    {
        if (!class_exists(\Forge12\Security\Model\Model_RateLimit::class)) {
            return;
        }

        $app = $this->get_app();

        // The same retention the sweep in the request path uses (since 3.11.5,
        // see Extension_Firewall_RateLimit::sweep_due()); this run catches
        // whatever the occasional sweep has not reached yet.
        $max_age = Extension_Firewall_RateLimit::retention_seconds($app->get_settings());

        $model = new \Forge12\Security\Model\Model_RateLimit($app);
        $model->cleanup_expired($max_age);
    }

    /**
     * Clean up expired IP block entries via cron.
     *
     * @return void
     */
    public function cleanup_ip_blocks(): void
    {
        $app = $this->get_app();
        $model = new \Forge12\Security\Model\Model_IPBlock($app);
        $model->cleanup_expired();

        // Same run: help requests and exceptions past their retention leave the database too.
        \Forge12\Security\Core\Challenge_Requests::purge();
        \Forge12\Security\Core\Challenge_Exceptions::purge();
    }
}

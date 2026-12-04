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
use Forge12\Security\Forge12_Security;

require_once __DIR__ . '/Extension_Hardening_WPConfig.php';
require_once __DIR__ . '/Extension_Hardening_PHPExecution.php';
require_once __DIR__ . '/Extension_Hardening_Uploads.php';
require_once __DIR__ . '/Extension_Hardening_Headers.php';
require_once __DIR__ . '/Extension_Hardening_UserAPI.php';
require_once __DIR__ . '/Extension_Hardening_Content.php';
require_once __DIR__ . '/Extension_Hardening_CommentSpam.php';
require_once __DIR__ . '/Extension_Hardening_StrongPasswords.php';
require_once __DIR__ . '/Extension_Hardening_SilentShield.php';
require_once __DIR__ . '/Extension_Hardening_SilentShieldSignals.php';
require_once __DIR__ . '/Extension_Hardening_SilentShieldFeed.php';
require_once __DIR__ . '/Extension_Hardening_SilentShieldSibling.php';
require_once __DIR__ . '/Extension_Hardening_HIBP.php';
require_once __DIR__ . '/Extension_Hardening_LoginURL.php';

/**
 * Hardening controller that manages WordPress security hardening extensions.
 *
 * Includes WP config hardening, PHP execution blocking, upload filtering, security headers,
 * user API restrictions, content hardening, comment spam protection, and custom login URL.
 *
 * @since 1.0.0
 */
class ControllerHardening extends BaseController
{
    /**
     * Initialize hardening extensions.
     *
     * Registers basic hardening extensions (free) and custom login URL (pro).
     *
     * @return void
     */
    protected function on_init(): void
    {
        // Free: basic hardening
        $this->extensions['wp_config'] = new Extension_Hardening_WPConfig($this);
        $this->extensions['php_execution'] = new Extension_Hardening_PHPExecution($this);
        $this->extensions['uploads'] = new Extension_Hardening_Uploads($this);
        $this->extensions['headers'] = new Extension_Hardening_Headers($this);
        $this->extensions['user_api'] = new Extension_Hardening_UserAPI($this);
        $this->extensions['content'] = new Extension_Hardening_Content($this);
        $this->extensions['comment_spam'] = new Extension_Hardening_CommentSpam($this);
        $this->extensions['strong_passwords'] = new Extension_Hardening_StrongPasswords($this);
        $this->extensions['silentshield'] = new Extension_Hardening_SilentShield($this);
        $this->extensions['silentshield_signals'] = new Extension_Hardening_SilentShieldSignals($this);
        $this->extensions['silentshield_feed'] = new Extension_Hardening_SilentShieldFeed($this);
        $this->extensions['silentshield_sibling'] = new Extension_Hardening_SilentShieldSibling($this);
        $this->extensions['hibp'] = new Extension_Hardening_HIBP($this);
        $this->extensions['login_url'] = new Extension_Hardening_LoginURL($this);

        // Pro extensions are registered via the forge12_security/hardening/init hook
        do_action('forge12_security/hardening/init', $this);
    }

}

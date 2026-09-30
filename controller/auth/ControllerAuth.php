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

require_once __DIR__ . '/Extension_Auth_LoginProtection.php';
require_once __DIR__ . '/Extension_Auth_Honeypot.php';
require_once __DIR__ . '/Extension_Auth_TwoFactor.php';

/**
 * Authentication controller that manages login protection, honeypot, and two-factor authentication extensions.
 *
 * @since 1.0.0
 */
class ControllerAuth extends BaseController
{
    /**
     * Initialize authentication extensions.
     *
     * Registers login protection and honeypot (free) and two-factor authentication (pro).
     *
     * @return void
     */
    protected function on_init(): void
    {
        // Free: login protection and honeypot
        $this->extensions['login_protection'] = new Extension_Auth_LoginProtection($this);
        $this->extensions['honeypot'] = new Extension_Auth_Honeypot($this);
        $this->extensions['two_factor'] = new Extension_Auth_TwoFactor($this);

        // Pro extensions are registered via the forge12_security/auth/init hook
        do_action('forge12_security/auth/init', $this);
    }

}

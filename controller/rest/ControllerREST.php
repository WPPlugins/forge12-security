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

require_once __DIR__ . '/Extension_REST_Settings.php';
require_once __DIR__ . '/Extension_REST_Logs.php';
require_once __DIR__ . '/Extension_REST_Firewall.php';
require_once __DIR__ . '/Extension_REST_Scanner.php';
require_once __DIR__ . '/Extension_REST_TwoFactor.php';
require_once __DIR__ . '/Extension_REST_Notifications.php';
require_once __DIR__ . '/Extension_REST_AuditLog.php';
require_once __DIR__ . '/Extension_REST_Diagnostics.php';
require_once __DIR__ . '/Extension_REST_Onboarding.php';
require_once __DIR__ . '/Extension_REST_LiveTraffic.php';
require_once __DIR__ . '/Extension_REST_AIBots.php';
require_once __DIR__ . '/Extension_REST_Privacy.php';
require_once __DIR__ . '/Extension_REST_SilentShield.php';
require_once __DIR__ . '/Extension_REST_RestRoutes.php';
require_once __DIR__ . '/Extension_REST_ScanExclusions.php';
require_once __DIR__ . '/Extension_REST_Challenge.php';
require_once __DIR__ . '/Extension_REST_AppPasswords.php';

/**
 * Main REST API controller that registers and manages all REST API extensions.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
class ControllerREST extends BaseController
{
    const NAMESPACE = 'forge12-security/v1';

    /**
     * Initialize the REST controller and register all API extensions.
     *
     * @return void
     * @since  1.0.0
     */
    protected function on_init(): void
    {
        // Free: settings, logs, and firewall rules API
        $this->extensions['settings'] = new Extension_REST_Settings($this);
        $this->extensions['logs'] = new Extension_REST_Logs($this);
        $this->extensions['firewall'] = new Extension_REST_Firewall($this);
        $this->extensions['scanner'] = new Extension_REST_Scanner($this);
        $this->extensions['two_factor'] = new Extension_REST_TwoFactor($this);
        $this->extensions['notifications'] = new Extension_REST_Notifications($this);
        $this->extensions['audit_log'] = new Extension_REST_AuditLog($this);
        $this->extensions['diagnostics'] = new Extension_REST_Diagnostics($this);
        $this->extensions['onboarding'] = new Extension_REST_Onboarding($this);
        $this->extensions['live_traffic'] = new Extension_REST_LiveTraffic($this);
        $this->extensions['ai_bots'] = new Extension_REST_AIBots($this);
        $this->extensions['privacy'] = new Extension_REST_Privacy($this);
        $this->extensions['silentshield'] = new Extension_REST_SilentShield($this);
        $this->extensions['rest_routes'] = new Extension_REST_RestRoutes($this);
        $this->extensions['scan_exclusions'] = new Extension_REST_ScanExclusions($this);
        $this->extensions['challenge'] = new Extension_REST_Challenge($this);
        $this->extensions['app_passwords'] = new Extension_REST_AppPasswords($this);

        // Pro extensions are registered via the forge12_security/rest/init hook
        do_action('forge12_security/rest/init', $this);
    }

}

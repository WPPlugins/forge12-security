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

require_once __DIR__ . '/Extension_Scanner_FindingGuide.php';
require_once __DIR__ . '/Extension_Scanner_Inventory.php';
require_once __DIR__ . '/Extension_Scanner_FileIntegrity.php';
require_once __DIR__ . '/Extension_Scanner_BehaviourRules.php';
require_once __DIR__ . '/Extension_Scanner_Malware.php';
require_once __DIR__ . '/Extension_Scanner_Vulnerability.php';
require_once __DIR__ . '/Extension_Scanner_Database.php';
require_once __DIR__ . '/Extension_Scanner_FileGuard.php';
require_once __DIR__ . '/Extension_Scanner_FileBlock.php';
require_once __DIR__ . '/DatabaseRecord.php';
require_once __DIR__ . '/Extension_Scanner_Persistence.php';
require_once __DIR__ . '/Extension_Scanner_KnownHashes.php';
require_once __DIR__ . '/Extension_Scanner_SignatureFeed.php';
require_once __DIR__ . '/Extension_Scanner_AttackSurface.php';
require_once __DIR__ . '/Extension_Scanner_UpdateGuard.php';
require_once __DIR__ . '/Extension_Scanner_ExclusionHints.php';

/**
 * Scanner controller that manages file integrity, database integrity, and related extensions.
 *
 * Manages file integrity, malware scanning, and vulnerability scanning extensions.
 *
 * @since 1.0.0
 */
class ControllerScanner extends BaseController
{
    /**
     * Initialize scanner extensions.
     *
     * @return void
     */
    protected function on_init(): void
    {
        // Free: file integrity, malware, vulnerability, and database scanning.
        // The inventory goes first: File Guard and the persistence step both
        // ask it what belongs to this installation.
        $this->extensions['inventory'] = new Extension_Scanner_Inventory($this);
        $this->extensions['file_integrity'] = new Extension_Scanner_FileIntegrity($this);
        $this->extensions['malware'] = new Extension_Scanner_Malware($this);
        $this->extensions['vulnerability'] = new Extension_Scanner_Vulnerability($this);
        $this->extensions['database'] = new Extension_Scanner_Database($this);
        $this->extensions['file_guard'] = new Extension_Scanner_FileGuard($this);

        // Keeps a file the scan found to be foreign code from running, and looks
        // at the root and uploads hourly instead of waiting for the daily scan.
        $this->extensions['file_block'] = new Extension_Scanner_FileBlock($this);
        $this->extensions['persistence'] = new Extension_Scanner_Persistence($this);
        $this->extensions['known_hashes'] = new Extension_Scanner_KnownHashes($this);
        // Zieht Signaturen und Firewall-Regeln zwischen den Releases nach.
        // Läuft nur mit Lizenz und nur, wenn die Signatur eines Feeds gegen
        // einen gepinnten Schlüssel aufgeht — siehe die Klasse.
        $this->extensions['signature_feed'] = new Extension_Scanner_SignatureFeed($this);

        // Records rather than scans: the unauthenticated surface is not the
        // same in every request context, so it is written down as each request
        // reveals it. See the class docblock for the measurement behind that.
        $this->extensions['attack_surface'] = new Extension_Scanner_AttackSurface($this);

        // Checks an update against what WordPress.org published for it. Never
        // stops or reverses one: the hook fires after the files are on disk.
        $this->extensions['update_guard'] = new Extension_Scanner_UpdateGuard($this);

        // Writes down which places the scan keeps reporting, so excluding one
        // is a button rather than a path typed from memory. It records; it
        // never excludes anything by itself.
        $this->extensions['exclusion_hints'] = new Extension_Scanner_ExclusionHints($this);

        // Pro extensions are registered via the forge12_security/scanner/init hook
        do_action('forge12_security/scanner/init', $this);
    }

}

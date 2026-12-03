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

require_once __DIR__ . '/Extension_GDPR_IPAnonymizer.php';
require_once __DIR__ . '/GDPR_PersonalData.php';
require_once __DIR__ . '/Extension_GDPR_DataExport.php';
require_once __DIR__ . '/Extension_GDPR_DataErase.php';

/**
 * GDPR compliance controller that manages IP anonymization, data export, and data erasure.
 *
 * @since 1.0.0
 */
class ControllerGDPR extends BaseController
{
    /**
     * Initialize GDPR extensions for IP anonymization, data export, and data erasure.
     *
     * @return void
     */
    protected function on_init(): void
    {
        $this->extensions['ip_anonymizer'] = new Extension_GDPR_IPAnonymizer($this);
        $this->extensions['data_export'] = new Extension_GDPR_DataExport($this);
        $this->extensions['data_erase'] = new Extension_GDPR_DataErase($this);
    }

}

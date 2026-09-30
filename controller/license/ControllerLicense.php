<?php
/**
 * @package Forge12Security
 * @since   3.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseController;

require_once __DIR__ . '/LicenseEntitlement.php';
require_once __DIR__ . '/Extension_License_Validator.php';

/**
 * License controller that manages license validation and plugin updates.
 *
 * @since 3.0.0
 */
class ControllerLicense extends BaseController
{
    /**
     * Cache key for the answer of the update server.
     *
     * Lives here rather than on the updater because the validator clears it
     * when a key is entered, and the updater is absent from the build that goes
     * to wordpress.org — a class constant on a file that is not shipped is a
     * fatal error the moment somebody saves a licence key.
     *
     * @var string
     * @since 3.4.6
     */
    const TRANSIENT_UPDATE_INFO = 'f12_security_update_info';

    /**
     * Initialize license extensions.
     *
     * Registers the license validator, and the updater if this build has one.
     *
     * The updater is deliberately optional. Plugins hosted on wordpress.org may
     * not bring their own update mechanism — the directory provides it — so
     * `build.sh --wporg` leaves Extension_License_Updater.php out of the
     * package entirely. Plugin Check reads file contents, not registrations, so
     * skipping the registration alone would not be enough.
     *
     * @return void
     */
    protected function on_init(): void
    {
        $this->extensions['validator'] = new Extension_License_Validator($this);

        $updater = __DIR__ . '/Extension_License_Updater.php';
        if (file_exists($updater)) {
            require_once $updater;
            $this->extensions['updater'] = new Extension_License_Updater($this);
        }

        do_action('forge12_security/license/init', $this);
    }

    /**
     * Check whether the current site has a valid license.
     *
     * @return bool True if a valid license is active.
     * @since  3.0.0
     */
    public function is_licensed(): bool
    {
        /** @var Extension_License_Validator $validator */
        $validator = $this->extensions['validator'];
        return $validator->is_licensed();
    }

    /**
     * Whether a key of any tier is stored and accepted.
     *
     * Separate from is_licensed(), which answers whether the paid features are
     * unlocked. Being offered an update is not a paid feature.
     *
     * @return bool True if the stored key is valid, free tier included.
     * @since  3.3.32
     */
    public function has_valid_key(): bool
    {
        /** @var Extension_License_Validator $validator */
        $validator = $this->extensions['validator'];
        return $validator->has_valid_key();
    }

    /**
     * Retrieve the current license data.
     *
     * @return array The license information including status, type, and expiry.
     * @since  3.0.0
     */
    public function get_license_data(): array
    {
        /** @var Extension_License_Validator $validator */
        $validator = $this->extensions['validator'];
        return $validator->get_license_data();
    }
}

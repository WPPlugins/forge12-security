<?php
/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;

/**
 * GDPR personal data erasure extension.
 *
 * Registers a WordPress privacy eraser that removes 2FA data and security logs
 * associated with a user's email address.
 *
 * @since 1.0.0
 */
class Extension_GDPR_DataErase extends BaseControllerComponent
{
    /**
     * Register the privacy data eraser hook.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_filter('wp_privacy_personal_data_erasers', [$this, 'register_eraser']);
    }

    /**
     * Register the Forge12 Security data eraser with WordPress privacy tools.
     *
     * @param array $erasers Existing registered erasers.
     * @return array Modified erasers array with Forge12 Security eraser added.
     */
    public function register_eraser(array $erasers): array
    {
        $erasers['f12-security'] = [
            'eraser_friendly_name' => __('Forge12 Security Data', 'forge12-security'),
            'callback'             => [$this, 'erase_user_data'],
        ];

        return $erasers;
    }

    /**
     * Erase personal data (2FA data and security logs) for a given email address.
     *
     * @param string $email_address The email address to erase data for.
     * @param int    $page          Page number for paginated erasure.
     * @return array{items_removed: int, items_retained: int, messages: array, done: bool} Erasure result.
     */
    public function erase_user_data(string $email_address, int $page = 1): array
    {
        $user = get_user_by('email', $email_address);
        $items_removed = 0;

        if ($user) {
            $app = \Forge12\Security\Forge12_Security::getInstance();

            // Erase 2FA data
            if (class_exists(\Forge12\Security\Model\Model_TwoFactorUser::class)) {
                $two_factor = new \Forge12\Security\Model\Model_TwoFactorUser($app);
                if ($two_factor->delete_by(['user_id' => $user->ID])) {
                    $items_removed++;
                }
            }

            // Erase user security logs
            $log_model = new \Forge12\Security\Model\Model_SecurityLog($app);
            if ($log_model->delete_by(['user_id' => $user->ID])) {
                $items_removed++;
            }
        }

        return [
            'items_removed'  => $items_removed,
            'items_retained' => 0,
            'messages'       => [],
            'done'           => true,
        ];
    }
}

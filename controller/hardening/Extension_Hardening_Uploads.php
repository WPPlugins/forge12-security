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
use Forge12\Security\Forge12_Security;

/**
 * Upload hardening extension that filters dangerous file types and double extensions.
 *
 * @since 1.0.0
 */
class Extension_Hardening_Uploads extends BaseControllerComponent
{
    /**
     * Register upload filtering hooks.
     *
     * @return void
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();

        if (!$app->is_module_enabled('hardening')) {
            return;
        }

        add_filter('upload_mimes', [$this, 'filter_upload_mimes']);
        add_filter('wp_check_filetype_and_ext', [$this, 'check_file_type'], 10, 5);
    }

    /**
     * Remove dangerous MIME types from the allowed upload list.
     *
     * @param array $mimes The allowed MIME types.
     * @return array Filtered MIME types with dangerous extensions removed.
     */
    public function filter_upload_mimes(array $mimes): array
    {
        // Remove potentially dangerous file types
        $dangerous = ['php', 'phtml', 'php3', 'php4', 'php5', 'phps', 'exe', 'bat', 'cmd', 'sh', 'cgi', 'pl'];

        foreach ($dangerous as $ext) {
            unset($mimes[$ext]);
        }

        return $mimes;
    }

    /**
     * Check uploaded files for dangerous double extensions.
     *
     * `$mimes` is nullable because WordPress passes null, and it is worth being
     * precise about how: wp_check_filetype_and_ext() takes `$mimes = null`, never
     * reassigns it, and hands it straight to this filter, while
     * media_handle_upload() supplies no `mimes` override for it to have received.
     * So every ordinary media upload arrives here with null. Declaring `array`
     * turned that into a TypeError, which reached the browser as HTTP 500 — and
     * for an image the uploader renders any failed request as "the server cannot
     * process the image… the server is busy or does not have enough resources",
     * so a type mismatch was reported to customers as a capacity problem.
     *
     * @param array        $data      File data array with ext and type keys.
     * @param string       $file      Full path to the uploaded file.
     * @param string       $filename  The original filename.
     * @param array|null   $mimes     Allowed MIME types, or null when the caller named none.
     * @param string|false $real_mime The real MIME type of the file.
     * @return array Modified file data with ext/type set to false if dangerous.
     */
    public function check_file_type(array $data, string $file, string $filename, ?array $mimes, string|false $real_mime): array
    {
        // Double-extension check
        $parts = explode('.', $filename);

        if (count($parts) > 2) {
            $dangerous_ext = ['php', 'phtml', 'exe', 'sh', 'bat', 'cmd', 'cgi'];
            foreach ($parts as $part) {
                if (in_array(strtolower($part), $dangerous_ext)) {
                    $data['ext'] = false;
                    $data['type'] = false;

                    /* translators: %s: filename */
                    do_action('forge12_security/log', 'upload_blocked', sprintf(__('Blocked dangerous upload: %s', 'forge12-security'), $filename), 'warning');
                    break;
                }
            }
        }

        return $data;
    }
}

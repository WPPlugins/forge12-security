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
use Forge12\Security\Core\FilesystemHelper;
use Forge12\Security\Core\PathMap;
use Forge12\Security\Core\ProPresence;
use Forge12\Security\Forge12_Security;

/**
 * PHP execution hardening extension.
 *
 * Blocks PHP execution in the uploads directory via .htaccess rules.
 *
 * Until 3.7.7 this class also wrote two blocks into the site root's .htaccess
 * (no directory listings, no access to sensitive files). The plugin directory
 * accepts writes to the site root only in narrow cases, so those rules are
 * part of Forge12 Security Pro now. What remains here for them is removal:
 * without Pro, blocks an earlier version wrote are taken out again.
 *
 * @since 1.0.0
 */
class Extension_Hardening_PHPExecution extends BaseControllerComponent
{
    use FilesystemHelper;

    /** How often the site root is checked for rules left by an earlier version. */
    private const RETIRE_CHECK = 'f12sec_root_htaccess_checked';

    /** The two blocks earlier versions wrote into the site root. */
    private const ROOT_BLOCKS = [
        '/# Forge12 Security - Disable Directory Listing.*?# END Forge12 Security - Disable Directory Listing\n*/s',
        '/# Forge12 Security - Block Sensitive Files.*?# END Forge12 Security - Block Sensitive Files\n*/s',
    ];

    /**
     * Apply PHP execution hardening rules based on plugin settings.
     *
     * @return void
     */
    public function on_init(): void
    {
        add_action('admin_init', [$this, 'retire_root_rules']);

        $app = Forge12_Security::getInstance();

        if (!$app->is_module_enabled('hardening')) {
            return;
        }

        $settings = $app->get_settings();

        if (!empty($settings['hardening_block_php_uploads'])) {
            $this->block_php_in_uploads();
        }
    }

    private function block_php_in_uploads(): void
    {
        $upload_dir = wp_upload_dir();
        $htaccess_path = $upload_dir['basedir'] . '/.htaccess';

        // Every extension Apache may hand to PHP: Debian's stock handler is
        // `\.ph(ar|p|tml)$`, other setups add .php5, .php7, .pht. Up to 3.11.4
        // this denied *.php and *.phtml only, so an uploaded .phar or .php7
        // still ran (F12S-52). One block, no blank line inside: uninstall.php
        // removes from the marker to the first blank line.
        $content = "# Forge12 Security - Block PHP execution\n"
            . "<FilesMatch \"(?i)\\.(php[0-9]*|phtml|pht|phar|phps)$\">\n"
            . "    <IfModule mod_authz_core.c>\n"
            . "        Require all denied\n"
            . "    </IfModule>\n"
            . "    <IfModule !mod_authz_core.c>\n"
            . "        Order deny,allow\n"
            . "        Deny from all\n"
            . "    </IfModule>\n"
            . "</FilesMatch>";

        $existing = $this->fs_exists($htaccess_path) ? $this->fs_get_contents($htaccess_path) : '';

        if ($existing === null) {
            $existing = '';
        }

        if (str_contains($existing, $content)) {
            return;
        }

        // An earlier version's block — two <Files> sections under the same
        // marker — is replaced, not left next to the new one.
        $existing = (string) preg_replace(
            '/# Forge12 Security - Block PHP execution\R(?:\s*<Files(?:Match)?\b[^>]*>.*?<\/Files(?:Match)?>)+\R*/s',
            '',
            $existing
        );

        $this->fs_put_contents($htaccess_path, $content . "\n\n" . ltrim($existing));
    }

    /**
     * Take out site-root rules an earlier version wrote, unless Pro keeps them.
     *
     * Checked at most once an hour, in wp-admin only: it reads the site
     * root's .htaccess, and there is no reason to do that on every request.
     *
     * @return void
     * @since  3.7.7
     */
    public function retire_root_rules(): void
    {
        if (ProPresence::active() || get_transient(self::RETIRE_CHECK)) {
            return;
        }

        set_transient(self::RETIRE_CHECK, 1, HOUR_IN_SECONDS);

        $this->remove_root_rules();
    }

    /**
     * Remove the site-root blocks, wherever an earlier version put them.
     *
     * The site root since 3.7.6, the WordPress root before; where WordPress
     * has a folder of its own, an older installation has them there.
     *
     * @return void
     * @since  3.7.7
     */
    public function remove_root_rules(): void
    {
        foreach (array_unique([PathMap::home_dir(), PathMap::root()]) as $root) {
            $htaccess = $root . '.htaccess';

            if (!$this->fs_exists($htaccess)) {
                continue;
            }

            $content = $this->fs_get_contents($htaccess);

            if (null === $content) {
                continue;
            }

            $stripped = (string) preg_replace(self::ROOT_BLOCKS, '', $content);

            if ($stripped !== $content) {
                $this->fs_put_contents($htaccess, trim($stripped));
            }
        }
    }
}

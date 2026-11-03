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
 * Content hardening extension that manages pingbacks, emojis, revisions, and session limits.
 *
 * @since 1.0.0
 */
class Extension_Hardening_Content extends BaseControllerComponent
{
    /**
     * Initialize content hardening based on plugin settings.
     *
     * @return void
     */
    public function on_init(): void
    {
        $app = Forge12_Security::getInstance();

        if (!$app->is_module_enabled('hardening')) {
            return;
        }

        $settings = $app->get_settings();

        if (!empty($settings['hardening_disable_pingbacks'])) {
            $this->disable_pingbacks();
        }

        if (!empty($settings['hardening_disable_emojis'])) {
            $this->disable_emojis();
        }

        if (!empty($settings['hardening_limit_revisions'])) {
            $count = (int) ($settings['hardening_revisions_count'] ?? 5);
            add_filter('wp_revisions_to_keep', function () use ($count) {
                return $count;
            });
        }

        if (!empty($settings['hardening_short_sessions'])) {
            $hours = (int) ($settings['hardening_session_hours'] ?? 12);
            add_filter('auth_cookie_expiration', function () use ($hours) {
                return $hours * 3600;
            });
        }

        if (!empty($settings['hardening_limit_sessions'])) {
            // The new session's token is known when its cookie is set, not yet from the request.
            add_action('set_logged_in_cookie', [$this, 'remember_new_session'], 10, 6);
            add_action('wp_login', [$this, 'destroy_other_sessions'], 10, 2);
        }
    }

    private function disable_pingbacks(): void
    {
        add_filter('xmlrpc_methods', function (array $methods): array {
            unset($methods['pingback.ping']);
            unset($methods['pingback.extensions.getPingbacks']);
            return $methods;
        });

        add_filter('wp_headers', function (array $headers): array {
            unset($headers['X-Pingback']);
            return $headers;
        });

        add_filter('pings_open', '__return_false');
    }

    private function disable_emojis(): void
    {
        remove_action('wp_head', 'print_emoji_detection_script', 7);
        remove_action('admin_print_scripts', 'print_emoji_detection_script');
        remove_action('wp_print_styles', 'print_emoji_styles');
        remove_action('admin_print_styles', 'print_emoji_styles');
        remove_filter('the_content_feed', 'wp_staticize_emoji');
        remove_filter('comment_text_rss', 'wp_staticize_emoji');
        remove_filter('wp_mail', 'wp_staticize_emoji_for_email');

        add_filter('tiny_mce_plugins', function (array $plugins): array {
            return array_diff($plugins, ['wpemoji']);
        });

        add_filter('wp_resource_hints', function (array $urls, string $relation_type): array {
            if ($relation_type === 'dns-prefetch') {
                $urls = array_filter($urls, function ($url) {
                    // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- this line REMOVES WordPress's own emoji dns-prefetch. The check reads the URL and concludes the opposite of what the code does.
                    return strpos((string) $url, 'https://s.w.org/images/core/emoji/') === false;
                });
            }
            return $urls;
        }, 10, 2);
    }

    /** @var string Token of the session that was just opened by this login. */
    private string $new_session_token = '';

    /**
     * Remember the token of the session the login has just opened.
     *
     * @param string $logged_in_cookie Cookie value.
     * @param int    $expire           Expiry of the cookie.
     * @param int    $expiration       Expiry of the session.
     * @param int    $user_id          User ID.
     * @param string $scheme           Cookie scheme.
     * @param string $token            Session token.
     * @return void
     * @since  3.11.3
     */
    public function remember_new_session(string $logged_in_cookie, int $expire, int $expiration, int $user_id, string $scheme, string $token = ''): void
    {
        $this->new_session_token = $token;
    }

    /**
     * Destroy all other sessions for the user on login, enforcing single-session policy.
     *
     * Keeps the session this login opened. Without its token nothing is destroyed: the request does not carry the
     * new cookie yet, and destroying "all but nothing" would end the session just opened.
     *
     * @param string   $user_login The username.
     * @param \WP_User $user       The authenticated user object.
     * @return void
     */
    public function destroy_other_sessions(string $user_login, \WP_User $user): void
    {
        $token = '' !== $this->new_session_token ? $this->new_session_token : wp_get_session_token();

        if ('' === $token) {
            return;
        }

        \WP_Session_Tokens::get_instance($user->ID)->destroy_others($token);
        $this->new_session_token = '';
    }
}

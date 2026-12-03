<?php
/**
 * Every application password on this site, in one list.
 *
 * Application passwords get past two-factor and the login protection by
 * design, and WordPress shows them one profile at a time. A password that was
 * created and forgotten, or planted on an administrator account, keeps a way
 * in open without anyone opening that profile. This route lists them all.
 *
 * It only reads. Nothing is revoked, nothing is copied or stored, no mail is
 * sent; the operator follows the profile link to revoke. The last address
 * is shortened to its network before it leaves the server, and the password
 * hash and the entry's identifier never leave it.
 *
 * @package Forge12Security
 * @since   3.11.5
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;

class Extension_REST_AppPasswords extends BaseControllerComponent
{
    /**
     * Days without use after which an entry is marked.
     */
    const STALE_DAYS = 90;

    /**
     * Upper bound of entries in one answer.
     */
    const MAX_ITEMS = 500;

    /**
     * Hook the REST API.
     *
     * @return void
     * @since  3.11.5
     */
    public function on_init(): void
    {
        add_action('rest_api_init', [$this, 'register_routes']);
    }

    /**
     * Register the route.
     *
     * @return void
     * @since  3.11.5
     */
    public function register_routes(): void
    {
        register_rest_route(ControllerREST::NAMESPACE, '/hardening/application-passwords', [
            [
                'methods'             => 'GET',
                'callback'            => [$this, 'get_inventory'],
                'permission_callback' => [$this, 'check_permission'],
                'args'                => [],
            ],
        ]);
    }

    /**
     * Only administrators; on a multisite network only network administrators.
     *
     * @return bool True when the current user may see the list.
     * @since  3.11.5
     */
    public function check_permission(): bool
    {
        return Extension_REST_Settings::can_manage_settings();
    }

    /**
     * The list.
     *
     * Entries are listed even when application passwords are switched off:
     * they still exist and come back to life the moment the switch is turned
     * off again. `available` says which of the two is the case.
     *
     * @return \WP_REST_Response The inventory.
     * @since  3.11.5
     */
    public function get_inventory(): \WP_REST_Response
    {
        $items = [];
        $users = $this->users_with_passwords();
        $truncated = count($users) > self::MAX_ITEMS;

        foreach (array_slice($users, 0, self::MAX_ITEMS) as $user) {
            // Read straight from the meta: the core getter backfills missing
            // identifiers and writes them back, and this route never writes.
            $passwords = get_user_meta($user->ID, \WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS, true);

            if (!is_array($passwords)) {
                continue;
            }

            foreach ($passwords as $password) {
                if (!is_array($password)) {
                    continue;
                }

                if (count($items) >= self::MAX_ITEMS) {
                    $truncated = true;
                    break 2;
                }

                $items[] = $this->item($user, $password);
            }
        }

        return new \WP_REST_Response([
            'available'  => (bool) wp_is_application_passwords_available(),
            'stale_days' => self::STALE_DAYS,
            'max_items'  => self::MAX_ITEMS,
            'truncated'  => $truncated,
            'items'      => $items,
        ], 200);
    }

    /**
     * Users that have at least one application password stored.
     *
     * The meta key is global, so on a network every user of every site is
     * asked; only a network administrator gets this far there.
     *
     * @return \WP_User[] The users.
     * @since  3.11.5
     */
    private function users_with_passwords(): array
    {
        $users = get_users([
            'blog_id'      => is_multisite() ? 0 : get_current_blog_id(),
            // WordPress keeps an empty array once every password of a user is
            // revoked. Those users are left out, or enough of them would fill
            // the limit and push real entries out of the list.
            'meta_query'   => [ // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query -- One key, bounded by number.
                [
                    'key'     => \WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS,
                    'value'   => maybe_serialize([]),
                    'compare' => '!=',
                ],
            ],
            'orderby'      => 'ID',
            'order'        => 'ASC',
            'number'       => self::MAX_ITEMS + 1,
        ]);

        return is_array($users) ? $users : [];
    }

    /**
     * One entry as it is handed out.
     *
     * @param \WP_User             $user     The owner.
     * @param array<string, mixed> $password The stored entry.
     * @return array<string, mixed> The entry, without hash and identifier.
     * @since  3.11.5
     */
    private function item(\WP_User $user, array $password): array
    {
        $created = isset($password['created']) ? (int) $password['created'] : 0;
        $last_used = !empty($password['last_used']) ? (int) $password['last_used'] : 0;
        $last_ip = isset($password['last_ip']) ? (string) $password['last_ip'] : '';

        return [
            'user_id'        => (int) $user->ID,
            'user_login'     => (string) $user->user_login,
            'display_role'   => $this->display_role($user),
            'is_admin'       => user_can($user, 'manage_options') || is_super_admin($user->ID),
            'name'           => isset($password['name']) ? (string) $password['name'] : '',
            'created'        => $created > 0 ? gmdate('Y-m-d\TH:i:s\Z', $created) : null,
            'last_used'      => $last_used > 0 ? gmdate('Y-m-d\TH:i:s\Z', $last_used) : null,
            'last_ip_masked' => self::mask_ip($last_ip),
            'stale'          => self::is_stale($created, $last_used, time()),
            'profile_url'    => (string) get_edit_user_link($user->ID),
        ];
    }

    /**
     * The translated name of the user's first role on this site.
     *
     * @param \WP_User $user The user.
     * @return string The role name, '' when the user has none here.
     * @since  3.11.5
     */
    private function display_role(\WP_User $user): string
    {
        $role = reset($user->roles);

        if (!is_string($role) || '' === $role) {
            return '';
        }

        $names = wp_roles()->role_names;

        return isset($names[$role]) ? translate_user_role($names[$role]) : $role;
    }

    /**
     * The address shortened to its network: IPv4 /24, IPv6 /64.
     *
     * @param string $ip The stored address.
     * @return string|null The network address, null when none or no valid address is stored.
     * @since  3.11.5
     */
    public static function mask_ip(string $ip): ?string
    {
        if ('' === $ip || false === filter_var($ip, FILTER_VALIDATE_IP)) {
            return null;
        }

        return wp_privacy_anonymize_ip($ip);
    }

    /**
     * Unused for longer than the limit, or never used and older than it.
     *
     * An entry without any date cannot show that it is in use and is marked.
     *
     * @param int $created   Creation time, 0 when unknown.
     * @param int $last_used Last use, 0 when never.
     * @param int $now       The current time.
     * @return bool True when the entry is marked as unused.
     * @since  3.11.5
     */
    public static function is_stale(int $created, int $last_used, int $now): bool
    {
        $reference = $last_used > 0 ? $last_used : $created;

        return $now - $reference > self::STALE_DAYS * DAY_IN_SECONDS;
    }
}

<?php
/**
 * Who gets alert mail, and how somebody stops getting it.
 *
 * The recipient list is a setting, which means changing it needs an
 * administrator login — and the person who most needs to come off the list is
 * often the one who no longer has one: staff who left, an address that was
 * only ever a forward, the agency that handed the site over. Every alert
 * therefore carries a link that takes that one address off the list without
 * signing in to anything.
 *
 * The link carries a random token, not the address. An address in a URL ends up
 * in server logs, in referrer headers and in whatever scans the mailbox, and
 * this is a plugin that tells people to be careful about exactly that.
 *
 * @package Forge12Security
 * @since   3.3.15
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

class AlertRecipients
{
    /**
     * token => email, for the unsubscribe links that have been handed out.
     */
    private const TOKENS = 'f12sec_alert_tokens';

    /**
     * Addresses that asked to be left alone.
     *
     * Kept separately from the recipient setting, and authoritative over it. An
     * address that unsubscribed stays quiet even if it is still written in the
     * setting — a settings import or a colleague pasting the old list back must
     * not start the mail again on someone's behalf. The admin screen is where
     * that gets reversed, deliberately.
     */
    private const OPTED_OUT = 'f12sec_alert_opted_out';

    /**
     * The query argument an unsubscribe link arrives on.
     */
    public const QUERY_ARG = 'f12sec_unsubscribe';

    /**
     * Every address that should receive alerts right now.
     *
     * @param string $setting The raw notification_email setting.
     * @return string[] Valid, de-duplicated addresses that have not opted out.
     */
    public static function active(string $setting): array
    {
        $emails = array_map('trim', explode(',', $setting));
        $emails = array_filter($emails, 'is_email');
        $emails = array_unique($emails);

        $opted_out = array_map('strtolower', self::opted_out());

        return array_values(array_filter(
            $emails,
            static function (string $email) use ($opted_out): bool {
                return !in_array(strtolower($email), $opted_out, true);
            }
        ));
    }

    /**
     * The addresses that have unsubscribed.
     *
     * @return string[]
     */
    public static function opted_out(): array
    {
        $list = get_option(self::OPTED_OUT, []);

        return is_array($list) ? $list : [];
    }

    /**
     * Put an address back on the list.
     *
     * @param string $email The address to allow again.
     * @return bool True when it was on the opt-out list and has been removed.
     */
    public static function resubscribe(string $email): bool
    {
        $list = self::opted_out();
        $kept = array_values(array_filter(
            $list,
            static function (string $stored) use ($email): bool {
                return strtolower($stored) !== strtolower($email);
            }
        ));

        if (count($kept) === count($list)) {
            return false;
        }

        update_option(self::OPTED_OUT, $kept, false);

        return true;
    }

    /**
     * The unsubscribe URL for one address, minting a token on first use.
     *
     * @param string $email The recipient.
     * @return string An absolute URL.
     */
    public static function unsubscribe_url(string $email): string
    {
        $tokens = self::tokens();
        $token  = array_search(strtolower($email), array_map('strtolower', $tokens), true);

        if (false === $token) {
            $token = wp_generate_password(32, false, false);
            $tokens[$token] = $email;
            update_option(self::TOKENS, $tokens, false);
        }

        return add_query_arg(self::QUERY_ARG, $token, home_url('/'));
    }

    /**
     * Act on an unsubscribe token.
     *
     * @param string $token The token from the link.
     * @return string|null The address that was removed, or null when the token
     *                     means nothing — expired, already used, or invented.
     */
    public static function unsubscribe(string $token): ?string
    {
        $tokens = self::tokens();

        if ('' === $token || !isset($tokens[$token])) {
            return null;
        }

        $email = (string) $tokens[$token];

        $opted_out = self::opted_out();
        if (!in_array($email, $opted_out, true)) {
            $opted_out[] = $email;
            update_option(self::OPTED_OUT, $opted_out, false);
        }

        // The token is spent. A link that keeps working is a link that keeps
        // being clicked by every scanner that ever sees the mail.
        unset($tokens[$token]);
        update_option(self::TOKENS, $tokens, false);

        return $email;
    }

    /**
     * @return array<string,string> token => email
     */
    private static function tokens(): array
    {
        $tokens = get_option(self::TOKENS, []);

        return is_array($tokens) ? $tokens : [];
    }
}

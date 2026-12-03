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
     * How long an unsubscribe link stays valid after it was first handed out.
     */
    private const TOKEN_TTL = 90 * DAY_IN_SECONDS;

    /**
     * After this age new mails get a new link. The old one keeps working until
     * TOKEN_TTL, so a link in any mail stays usable for at least 60 days.
     */
    private const TOKEN_ROTATE = 30 * DAY_IN_SECONDS;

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
        $tokens  = self::tokens();
        $found   = null;
        $changed = false;

        foreach ($tokens as $token => $entry) {
            if (strtolower($entry['email']) !== strtolower($email)) {
                continue;
            }
            if (self::expired($entry)) {
                unset($tokens[$token]);
                $changed = true;
                continue;
            }
            if (0 === $entry['issued']) {
                // Entry from before tokens had a date: date it now.
                $tokens[$token]['issued'] = time();
                $entry['issued']          = time();
                $changed                  = true;
            }
            if ($entry['issued'] >= time() - self::TOKEN_ROTATE) {
                $found = (string) $token;
            }
        }

        if (null === $found) {
            $found          = wp_generate_password(32, false, false);
            $tokens[$found] = ['email' => $email, 'issued' => time()];
            $changed        = true;
        }

        if ($changed) {
            update_option(self::TOKENS, $tokens, false);
        }

        return add_query_arg(self::QUERY_ARG, $found, home_url('/'));
    }

    /**
     * Mail headers that let a mail client offer its own unsubscribe button.
     *
     * List-Unsubscribe names the link, List-Unsubscribe-Post (RFC 8058) says
     * that a POST to it is enough. Clients send that POST only when the person
     * presses the button, link scanners never do.
     *
     * @param string $email The recipient.
     * @return string[] Header lines for wp_mail().
     */
    public static function mail_headers(string $email): array
    {
        return [
            'List-Unsubscribe: <' . esc_url_raw(self::unsubscribe_url($email)) . '>',
            'List-Unsubscribe-Post: List-Unsubscribe=One-Click',
        ];
    }

    /**
     * The address an unsubscribe token belongs to, without acting on it.
     *
     * @param string $token The token from the link.
     * @return string|null The address, or null when the token is unknown or expired.
     */
    public static function lookup(string $token): ?string
    {
        $tokens = self::tokens();

        if ('' === $token || !isset($tokens[$token]) || self::expired($tokens[$token])) {
            return null;
        }

        return $tokens[$token]['email'];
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
        $email = self::lookup($token);

        if (null === $email) {
            return null;
        }

        $tokens = self::tokens();

        $opted_out = self::opted_out();
        if (!in_array($email, $opted_out, true)) {
            $opted_out[] = $email;
            update_option(self::OPTED_OUT, $opted_out, false);
        }

        // The token is spent, and so is every other link of this address. A
        // link that keeps working is a link that keeps being clicked by every
        // scanner that ever sees the mail.
        foreach ($tokens as $stored => $entry) {
            if (strtolower($entry['email']) === strtolower($email)) {
                unset($tokens[$stored]);
            }
        }
        update_option(self::TOKENS, $tokens, false);

        return $email;
    }

    /**
     * Whether a token entry is too old to be honoured.
     *
     * @param array{email:string,issued:int} $entry One stored token.
     * @return bool
     */
    private static function expired(array $entry): bool
    {
        return $entry['issued'] > 0 && $entry['issued'] < time() - self::TOKEN_TTL;
    }

    /**
     * The stored tokens in one shape.
     *
     * Up to 3.11.4 a token mapped straight to the address. Those entries have
     * no issue date; they are read with issued = 0 and stay valid until the
     * next mail to that address dates them.
     *
     * @return array<string,array{email:string,issued:int}> token => entry
     */
    private static function tokens(): array
    {
        $tokens = get_option(self::TOKENS, []);

        if (!is_array($tokens)) {
            return [];
        }

        $out = [];
        foreach ($tokens as $token => $entry) {
            if (is_string($entry) && '' !== $entry) {
                $out[(string) $token] = ['email' => $entry, 'issued' => 0];
            } elseif (is_array($entry) && !empty($entry['email'])) {
                $out[(string) $token] = [
                    'email'  => (string) $entry['email'],
                    'issued' => (int) ($entry['issued'] ?? 0),
                ];
            }
        }

        return $out;
    }
}

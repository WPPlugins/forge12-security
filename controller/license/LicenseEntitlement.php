<?php
/**
 * @package Forge12Security
 * @since   3.7.13
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * What a licence entitles this site to, decided from what the licence server
 * last said and from the clock.
 *
 * The terms (agb.v3) distinguish two kinds of licence by when their term
 * began, not by when it ends:
 *
 * - Began before 2026-09-26 (model A): once expired, the version installed at
 *   that moment keeps its Pro features for good. Only updates and support end.
 * - Began on or after 2026-09-26 (model B): once expired, the Pro features
 *   pause until a new licence is bought. Nothing is deleted.
 *
 * The server decides which model a key belongs to and says so in
 * `licenseModel`. When it does not, the licence is treated as model A. That is
 * exact until 2027-09-26, because no model B term can have ended before then,
 * and afterwards it errs in the customer's favour, never against them.
 *
 * An unreachable server never takes anything away. The expiry date from the
 * last answer is still known, so a site that blocks the server does not extend
 * its licence by doing so; but a model B licence that runs out while the
 * server cannot be asked keeps its features for a grace period, because the
 * customer may well have bought a new one that this site simply has not heard
 * about yet.
 *
 * Nothing in here calls WordPress. Every input is passed in, the current time
 * included, so each rule can be tested on its own.
 *
 * @since 3.7.13
 */
final class LicenseEntitlement
{
    /**
     * First day of model B, in the timezone below.
     */
    const CUTOFF = '2026-09-26';

    /**
     * The timezone the terms and the licence dates are written in.
     */
    const TIMEZONE = 'Europe/Berlin';

    /**
     * Days a model B licence keeps its features after expiry while the server
     * cannot be reached.
     */
    const GRACE_DAYS_AFTER_EXPIRY = 14;

    /**
     * Days without a successful check after which the administrator is told.
     * Told, and nothing more: the features stay on.
     */
    const NOTICE_DAYS_WITHOUT_CONTACT = 7;

    const STATE_ACTIVE  = 'active';
    const STATE_LEGACY  = 'expired_legacy';
    const STATE_GRACE   = 'grace';
    const STATE_PAUSED  = 'paused';
    /** Suspended or revoked on the server: off whatever the model. */
    const STATE_BLOCKED = 'blocked';
    /** Renewed from A into B and expired, with a Pro version newer than the A term covers. */
    const STATE_LEGACY_EXCEEDED = 'legacy_version_exceeded';
    const STATE_INVALID = 'invalid';
    const STATE_NONE    = 'none';

    /** The server returned a licence record. */
    const ANSWER_LICENSE = 'license';
    /** The server said this key does not exist or is not for this product. */
    const ANSWER_REJECTED = 'rejected';
    /** The server answered but would not register this site, without saying anything about the licence itself. */
    const ANSWER_REFUSED = 'refused';
    /** No usable answer: transport error, rate limit, server error, anything unreadable. */
    const ANSWER_OFFLINE = 'offline';

    /**
     * Sort a response of POST /register into one of the four answers above.
     *
     * Only an explicit statement about the key counts against it. The server
     * answers most errors with HTTP 200 and an `error` code; a rate limit comes
     * as 429 and an outage as whatever the proxy in front of it chooses, and
     * none of those is a statement about the licence.
     *
     * @param bool  $transport_error Whether the request failed before any response.
     * @param int   $http_code       The HTTP status, 0 when there was none.
     * @param mixed $body            The decoded JSON body.
     * @return string One of the ANSWER_* constants.
     */
    public static function classify(bool $transport_error, int $http_code, $body): string
    {
        if ($transport_error || 200 !== $http_code || !is_array($body)) {
            return self::ANSWER_OFFLINE;
        }

        if (empty($body['error'])) {
            return !empty($body['licenseKey']) ? self::ANSWER_LICENSE : self::ANSWER_OFFLINE;
        }

        $code  = (int) $body['error'];
        $label = (string) ($body['errorCode'] ?? '');

        // 4: unknown key or a type this plugin does not accept.
        // 11: unknown key (validate endpoint).
        if (4 === $code || 11 === $code || 'licenseTypeNotFound' === $label) {
            return self::ANSWER_REJECTED;
        }

        // An expired key on a site it was never registered for. Once the
        // server names the model, this is a licence record like any other and
        // a model A licence can move to a new address.
        if ('deprecatedError' === $label && !empty($body['licenseModel'])) {
            return self::ANSWER_LICENSE;
        }

        // Missing fields (2, 3, 10) are this plugin's fault and say nothing
        // about the key. The rest (limit reached, expired and unregistered,
        // storage failure) refuse this site without describing the licence.
        if (in_array($code, [2, 3, 10], true) || 'rateLimitExceeded' === $label) {
            return self::ANSWER_OFFLINE;
        }

        return self::ANSWER_REFUSED;
    }

    /**
     * Reduce a licence answer to the fields the decision needs.
     *
     * @param array $body A body classified as ANSWER_LICENSE.
     * @return array{license_type:string,valid_until:string,valid_from:string,model:string,legacy:bool,legacy_max:array|null,status:string,expires_at:int,registered:int}
     */
    public static function record_from_body(array $body): array
    {
        // Per covered product, the last version of the model A term (only
        // sent for a key renewed from A into B). A null value, or no map at
        // all, means no bound is known.
        $legacy_max = null;
        if (isset($body['legacyMaxVersion']) && is_array($body['legacyMaxVersion'])) {
            $legacy_max = [];
            foreach ($body['legacyMaxVersion'] as $slug => $version) {
                $legacy_max[(string) $slug] = is_scalar($version) && '' !== (string) $version ? (string) $version : null;
            }
        }

        $valid_from = self::normalize_date((string) ($body['validFrom'] ?? ''));
        $model      = strtoupper((string) ($body['licenseModel'] ?? ''));

        if ('A' !== $model && 'B' !== $model) {
            $model = '';

            if ('' !== $valid_from) {
                $model = $valid_from < self::CUTOFF ? 'A' : 'B';
            }
        }

        return [
            'license_type' => (string) ($body['licenseType'] ?? ''),
            'valid_until'  => self::normalize_date((string) ($body['validUntil'] ?? '')),
            'valid_from'   => $valid_from,
            'model'        => $model,
            'legacy'       => !empty($body['legacyEntitlement']),
            'legacy_max'   => $legacy_max,
            'status'       => strtolower(trim((string) ($body['status'] ?? ''))),
            'expires_at'   => self::parse_utc((string) ($body['expiresAt'] ?? '')),
            'registered'   => (int) ($body['used'] ?? ($body['registeredCount'] ?? 0)),
        ];
    }

    /**
     * Read an ISO 8601 moment as the server sends it (`2027-09-26T22:00:00Z`).
     *
     * @param string $moment The moment.
     * @return int Unix timestamp, or 0 when absent or unreadable.
     */
    public static function parse_utc(string $moment): int
    {
        $moment = trim($moment);

        if ('' === $moment || !preg_match('#^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:?\d{2})$#', $moment)) {
            return 0;
        }

        $parsed = strtotime($moment);

        return false === $parsed ? 0 : $parsed;
    }

    /**
     * Decide what the site gets.
     *
     * @param array|null $record       The last licence record, null when the server never sent one.
     * @param bool       $rejected     Whether the server's last word was that the key is not valid at all.
     * @param int        $last_contact When the server last answered, as a Unix timestamp; 0 if never.
     * @param int        $now          The current Unix timestamp, in server time.
     * @param array      $installed    Installed paid products as slug => version,
     *                                 checked against legacyMaxVersion.
     * @return array{state:string,pro:bool,updates:bool,model:string,valid_until:string,valid_from:string,expires_at:int,grace_until:int,last_contact:int,no_contact_notice:bool,legacy_max_version:string,installed_version:string}
     */
    public static function evaluate(?array $record, bool $rejected, int $last_contact, int $now, array $installed = []): array
    {
        $result = [
            'state'              => self::STATE_NONE,
            'pro'                => false,
            'updates'            => false,
            'model'              => '',
            'valid_until'        => '',
            'valid_from'         => '',
            'expires_at'         => 0,
            'grace_until'        => 0,
            'last_contact'       => $last_contact,
            'no_contact_notice'  => false,
            'legacy_max_version' => '',
            'installed_version'  => '',
        ];

        if ($rejected) {
            $result['state'] = self::STATE_INVALID;
            return $result;
        }

        if (null === $record) {
            return $result;
        }

        $result['model']       = (string) ($record['model'] ?? '');
        $result['valid_until'] = (string) ($record['valid_until'] ?? '');
        $result['valid_from']  = (string) ($record['valid_from'] ?? '');

        // The server's own moment when it sends one; otherwise the same rule
        // it applies, from the date.
        $expires_at = (int) ($record['expires_at'] ?? 0);
        if ($expires_at <= 0) {
            $expires_at = self::expiry_moment($result['valid_until']);
        }
        $result['expires_at'] = $expires_at;

        // A suspended or revoked key (chargeback, withdrawal, abuse) gives
        // nothing, whatever its model and whatever its date says: a suspended
        // key keeps its expiry date on the server. Only "active" and
        // "expired" describe a licence in good standing; an answer without a
        // status predates the field and is judged by its date alone.
        $status = (string) ($record['status'] ?? '');

        if ('' !== $status && 'active' !== $status && 'expired' !== $status) {
            $result['state'] = self::STATE_BLOCKED;
            return $result;
        }

        // The server's word that the term is over stands even where the date,
        // read in this timezone, would still allow a few hours.
        $confirmed_expired = 'expired' === $status;

        // Without an expiry the server has not set one. The free tier and the
        // grandfathered keys carry a far-off date instead; an empty field is
        // not read as "expired".
        if (!$confirmed_expired && (0 === $expires_at || $now < $expires_at)) {
            $result['state']             = self::STATE_ACTIVE;
            $result['pro']               = true;
            $result['updates']           = true;
            $result['no_contact_notice'] = $last_contact > 0
                && ($now - $last_contact) > self::NOTICE_DAYS_WITHOUT_CONTACT * 86400;
            return $result;
        }

        if ('B' !== $result['model']) {
            $result['state'] = self::STATE_LEGACY;
            $result['pro']   = true;
            return $result;
        }

        // Renewed from A into B on the same key, and the B term is over. The
        // right from the A term covers the version installed when that term
        // ended, and the server names it per product. An installed version
        // above that bound is not covered; without a bound, it is.
        if (!empty($record['legacy'])) {
            $bounds = is_array($record['legacy_max'] ?? null) ? $record['legacy_max'] : [];

            foreach ($installed as $slug => $version) {
                $bound = $bounds[$slug] ?? null;

                if (null !== $bound && version_compare((string) $version, $bound, '>')) {
                    $result['state']              = self::STATE_LEGACY_EXCEEDED;
                    $result['legacy_max_version'] = $bound;
                    $result['installed_version']  = (string) $version;
                    return $result;
                }
            }

            $result['state'] = self::STATE_LEGACY;
            $result['pro']   = true;
            return $result;
        }

        // Model B, expired. The grace period is for a licence whose expiry the
        // server has not been able to confirm: its last answer came before the
        // expiry date. Once it has answered after that date, its answer stands.
        $grace_until = $expires_at + self::GRACE_DAYS_AFTER_EXPIRY * 86400;

        if (!$confirmed_expired && $last_contact < $expires_at && $now <= $grace_until) {
            $result['state']       = self::STATE_GRACE;
            $result['pro']         = true;
            $result['grace_until'] = $grace_until;
            return $result;
        }

        $result['state'] = self::STATE_PAUSED;
        return $result;
    }

    /**
     * Read a date in either of the formats the server uses.
     *
     * @param string $date `d.m.Y` or `Y-m-d`, with or without a time.
     * @return string `Y-m-d`, or an empty string when unreadable.
     */
    public static function normalize_date(string $date): string
    {
        $date = trim($date);

        if (preg_match('#^(\d{2})\.(\d{2})\.(\d{4})#', $date, $m)) {
            return checkdate((int) $m[2], (int) $m[1], (int) $m[3]) ? "{$m[3]}-{$m[2]}-{$m[1]}" : '';
        }

        if (preg_match('#^(\d{4})-(\d{2})-(\d{2})#', $date, $m)) {
            return checkdate((int) $m[2], (int) $m[3], (int) $m[1]) ? "{$m[1]}-{$m[2]}-{$m[3]}" : '';
        }

        return '';
    }

    /**
     * The moment a licence with this `validUntil` ends, when the server did
     * not send `expiresAt`.
     *
     * A licence is valid for all of its last day in Berlin and expires at
     * midnight that follows, which is how the licence server decides it. The
     * moment itself is no longer valid.
     *
     * @param string $date A `Y-m-d` date.
     * @return int Unix timestamp, or 0 for an empty date.
     */
    public static function expiry_moment(string $date): int
    {
        if ('' === $date) {
            return 0;
        }

        $moment = \DateTimeImmutable::createFromFormat(
            '!Y-m-d H:i:s',
            $date . ' 00:00:00',
            new \DateTimeZone(self::TIMEZONE)
        );

        return $moment ? $moment->modify('+1 day')->getTimestamp() : 0;
    }
}

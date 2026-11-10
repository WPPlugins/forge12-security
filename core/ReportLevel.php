<?php
/**
 * @package Forge12Security
 * @since   3.11.4
 */

namespace Forge12\Security\Core;

use Forge12\Security\Forge12_Security;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * How much the scanner reports: what the operator chose on the settings screen.
 *
 * Two levels, and nothing in between on purpose.
 *
 * - `recommended` (the default): critical is kept for what a signature has
 *   confirmed. A file nobody can vouch for is a suspicion and is reported as
 *   high; a changed file with nothing to compare it against is reported as
 *   medium. Files that a hosting provider or a well-known plugin puts in a
 *   place by design are not reported at all.
 * - `all`: everything is reported as it was before 3.11.4, with the old
 *   severities and without those exceptions.
 *
 * Neither level touches the malware signature scan. What a signature finds is
 * reported the same at both.
 *
 * @since 3.11.4
 */
final class ReportLevel
{
    public const RECOMMENDED = 'recommended';
    public const ALL         = 'all';

    /**
     * The level in force.
     *
     * Anything that is not exactly "all" is the recommended level: a missing,
     * misspelled or hand-edited value must never widen what is reported to
     * something the operator did not choose, nor narrow it.
     *
     * @return string One of the two constants.
     * @since  3.11.4
     */
    public static function current(): string
    {
        if (!function_exists('get_option') || !class_exists(Forge12_Security::class, false)) {
            return self::RECOMMENDED;
        }

        $settings = Forge12_Security::getInstance()->get_settings();

        return self::ALL === ($settings['report_level'] ?? '') ? self::ALL : self::RECOMMENDED;
    }

    /**
     * Whether everything is reported.
     *
     * @return bool
     * @since  3.11.4
     */
    public static function is_all(): bool
    {
        return self::ALL === self::current();
    }

    /**
     * The severity for a finding that is a suspicion rather than a confirmed one.
     *
     * @param string $recommended Severity at the recommended level.
     * @param string $all         Severity at the "all" level, which is what it was before 3.11.4.
     * @return string
     * @since  3.11.4
     */
    public static function severity(string $recommended, string $all): string
    {
        return self::is_all() ? $all : $recommended;
    }

    /**
     * Whether files that a provider or a known plugin put somewhere by design are left out.
     *
     * @return bool False at the "all" level.
     * @since  3.11.4
     */
    public static function skips_known_artifacts(): bool
    {
        return !self::is_all();
    }
}

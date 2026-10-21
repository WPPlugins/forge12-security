<?php
/**
 * Pure decision logic of the SilentShield gate.
 *
 * No WordPress calls, no options, no I/O: the caller looks up the feed entry,
 * reads the mode and works out whether a challenge can be shown.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

if ( ! defined( 'ABSPATH' ) ) { exit; }

class SilentShield_Gate
{
    /**
     * Decide what to do with a request given its feed entry.
     *
     * Block only for level "block" with confidence "high". A block entry with
     * other confidence, or a challenge entry, leads to a challenge. Only the
     * exact mode "enforce" acts; any other value behaves like "log" and only
     * reports what it would have done. Malformed entries yield none.
     *
     * @param array|null $entry         Feed entry (level, conf, exp) or null.
     * @param string     $mode          Mode setting.
     * @param bool       $can_challenge Whether a challenge can be shown here.
     * @return array{action: string, would: string|null}
     */
    public static function decide( ?array $entry, string $mode, bool $can_challenge ): array
    {
        $none = [ 'action' => 'none', 'would' => null ];

        if ( null === $entry ) {
            return $none;
        }

        $level = $entry['level'] ?? null;
        $conf  = $entry['conf'] ?? null;

        if ( ! is_string( $level ) || ! is_string( $conf ) ) {
            return $none;
        }
        if ( ! in_array( $level, [ 'block', 'challenge' ], true ) || ! in_array( $conf, [ 'high', 'medium' ], true ) ) {
            return $none;
        }

        $would = ( 'block' === $level && 'high' === $conf ) ? 'block' : 'challenge';

        if ( 'enforce' !== $mode ) {
            return [ 'action' => 'none', 'would' => $would ];
        }

        if ( 'block' === $would ) {
            return [ 'action' => 'block', 'would' => 'block' ];
        }

        return [
            'action' => $can_challenge ? 'challenge' : 'skip',
            'would'  => 'challenge',
        ];
    }
}

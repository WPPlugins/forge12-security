<?php
/**
 * The address ranges Cloudflare's edge connects from.
 *
 * Source: https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6
 * As of:  2026-12-01
 *
 * Only a connection from one of these ranges may speak for the visitor through
 * the CF-Connecting-IP header. The list is shipped and never fetched at run
 * time: it decides whose word about an address is believed, and a list that
 * could be changed over the network would make that decision remote. Cloudflare
 * changes it rarely and announces it in advance; it is updated with a release.
 *
 * @package Forge12Security
 * @since   3.11.5
 *
 * @return array{v4: string[], v6: string[]}
 */

if (!defined('ABSPATH')) {
    exit;
}

return [
    'v4' => [
        '173.245.48.0/20',
        '103.21.244.0/22',
        '103.22.200.0/22',
        '103.31.4.0/22',
        '141.101.64.0/18',
        '108.162.192.0/18',
        '190.93.240.0/20',
        '188.114.96.0/20',
        '197.234.240.0/22',
        '198.41.128.0/17',
        '162.158.0.0/15',
        '104.16.0.0/13',
        '104.24.0.0/14',
        '172.64.0.0/13',
        '131.0.72.0/22',
    ],
    'v6' => [
        '2400:cb00::/32',
        '2606:4700::/32',
        '2803:f800::/32',
        '2405:b500::/32',
        '2405:8100::/32',
        '2a06:98c0::/29',
        '2c0f:f248::/32',
    ],
];

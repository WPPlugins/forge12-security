<?php
/**
 * Places that legitimately hold generated PHP, offered as ready-made exclusions.
 *
 * Short on purpose. Only three trees are walked by the rule that reports code
 * where only data belongs — the uploads directory, wp-content/cache and
 * wp-content/upgrade — so a candidate that lies outside them would be a tick
 * that does nothing, which is its own kind of lie. Two of the three below were
 * measured across the eight reference installations; the third is the shape
 * every disk-based page cache has.
 *
 * Offered, never applied. Nothing here is switched on by an update: a plugin
 * that decides on its own which directories not to look at is a plugin that
 * decides on its own where a backdoor may sit.
 *
 * @package Forge12Security
 * @since   3.7.1
 */

if (!defined('ABSPATH')) {
    exit;
}

return [
    [
        'id'     => 'wpml-twig',
        'label'  => __('WPML — compiled templates', 'forge12-security'),
        'path'   => 'wp-content/uploads/cache/wpml',
        'detail' => __('WPML compiles its Twig templates to PHP and writes them here, in directories named after their own hashes. Measured on a reference installation: 47 files, all of them generated, all of them reported by the location rule for as long as they are not excluded.', 'forge12-security'),
    ],
    [
        'id'     => 'wp-staging',
        'label'  => __('WP Staging — site clones', 'forge12-security'),
        'path'   => 'wp-content/uploads/wp-staging',
        'detail' => __('A clone of the site, which means a second copy of every plugin. Reported as unknown code in a data directory, and judged twice — once here and once where the original lives. Exclude only if the clone is one you made.', 'forge12-security'),
    ],
    [
        'id'     => 'page-cache',
        'label'  => __('Disk page caches', 'forge12-security'),
        'path'   => 'wp-content/cache',
        'detail' => __('WP Super Cache, W3 Total Cache and others write PHP into wp-content/cache as part of caching pages. Excluding it means a file dropped there is not reported either — the directory is world-writable on many hosts, so weigh that before ticking it.', 'forge12-security'),
    ],
];

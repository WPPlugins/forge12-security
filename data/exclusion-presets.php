<?php
/**
 * Places that legitimately hold generated PHP, offered as ready-made exclusions.
 *
 * Short on purpose. Only three trees are walked by the rule that reports code
 * where only data belongs — the uploads directory, wp-content/cache and
 * wp-content/upgrade — so a candidate that lies outside them would be a tick
 * that does nothing, which is its own kind of lie. Two of the first three below
 * were measured across the eight reference installations; the third is the
 * shape every disk-based page cache has. The fourth, Borlabs Cookie, was read
 * off a real generated file: it is code, not data, and lives in uploads. The
 * fifth, Avada's page templates, is known from the file names found on live
 * installations; no file of it has been read.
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
        'id'     => 'borlabs-cookie',
        'label'  => __('Borlabs Cookie — generated scripts', 'forge12-security'),
        'path'   => 'wp-content/uploads/borlabs-cookie',
        'detail' => __('Borlabs Cookie writes its scripts and compatibility patches as PHP files named after a UUID into this directory. Each begins with a guard that refuses a direct call and then carries the plugin\'s own code, so the location rule reports every one of them. Tick it only if Borlabs Cookie is installed: a file dropped here is not reported either, and the uploads directory is one the web server can write to.', 'forge12-security'),
    ],
    [
        'id'     => 'avada-pages',
        'label'  => __('Avada — fetched page templates', 'forge12-security'),
        'path'   => 'wp-content/uploads/fusion-builder-avada-pages',
        'detail' => __('Fusion Builder, the page builder of Avada, keeps the page templates it fetches in this directory as PHP files named after the template (classic.php and handmade.php were seen on live sites), and the location rule reports every one of them. Tick it only if Avada is installed: a file dropped here is not reported either, and the uploads directory is one the web server can write to.', 'forge12-security'),
    ],
    [
        'id'     => 'page-cache',
        'label'  => __('Disk page caches', 'forge12-security'),
        'path'   => 'wp-content/cache',
        'detail' => __('WP Super Cache, W3 Total Cache and others write PHP into wp-content/cache as part of caching pages. Excluding it means a file dropped there is not reported either — the directory is world-writable on many hosts, so weigh that before ticking it.', 'forge12-security'),
    ],
];

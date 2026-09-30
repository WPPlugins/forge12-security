<?php
/**
 * WAF rules we shipped and have since withdrawn, kept only so they can be
 * removed from installations that already carry them.
 *
 * Most of them came from the pro plugin's JSON set; the entry at the bottom is
 * a free default rule that turned out to be unable to fire at all. Whatever the
 * origin, the mechanism is the same and lives in
 * `Extension_Firewall_WAF::remove_retired_rules()`.
 *
 * Until 3.3.14 the pro plugin loaded a second set of signatures from
 * `data/waf-rules/*.json` through its own rule engine. That engine ran beside
 * the free one on the same hook and the same table, but it knew nothing about
 * scores, categories, trusted addresses, per-parameter whitelisting or learning
 * mode — it blocked on the first match. The loader also wrote no score and no
 * category, so every one of these landed on the model defaults, 100 points in
 * `general`, which is exactly the threshold: each rule blocked on its own.
 *
 * Their coverage now lives in `default-waf-rules.php` as weighted rules. This
 * file is what lets the upgrade recognise a row it planted itself, so it can be
 * taken out again without touching a signature an administrator wrote or tuned.
 *
 * Keyed by rule name; the value lists every pattern that shipped under that
 * name, oldest first. Two of them were sharpened in 3.3.11, so an installation
 * may carry either version depending on when it last upgraded.
 *
 * @package Forge12Security
 * @since   3.3.14
 */

if (!defined('ABSPATH')) {
    exit;
}

return [
    'Bad Bot - Vulnerability Scanners' => [
        '/(?:nikto|sqlmap|nmap|masscan|acunetix|nessus|openvas|w3af|havij|commix)/i',
    ],
    'Bad Bot - Aggressive Scrapers' => [
        '/(?:MJ12bot|AhrefsBot|SemrushBot|DotBot|BLEXBot|Majestic)/i',
    ],
    'Bad Bot - Empty User Agent' => [
        '/^$/',
    ],
    'Command Injection - Shell Commands' => [
        '/(?:;|\||`|\$\()\s*(?:cat|ls|dir|wget|curl|nc|ncat|bash|sh|zsh|cmd|powershell|python|perl|ruby|php)\b/i',
    ],
    'Command Injection - Backtick Execution' => [
        '/`[^`]*(?:cat|ls|id|whoami|uname|passwd|wget|curl|nc|bash|sh)[^`]*`/i',
    ],
    'Command Injection - OS Info Discovery' => [
        // What shipped before 3.3.11 — the pattern that read a session cookie
        // as a shell command and returned 403 for a whole site.
        '/(?:;|\||`|\$\()\s*(?:whoami|id|uname|ifconfig|ipconfig|netstat|systeminfo)\b/i',
        '/(?:;|\||`|\$\()\s*(?:whoami|uname|ifconfig|ipconfig|netstat|systeminfo)(?![a-z0-9_-])|(?:;|&&|\|\||`|\$\()\s*id\s*(?:[;&|`)]|$)/i',
    ],
    'LFI - Directory Traversal' => [
        '/(?:\.{2}[/\\\\]){2,}/',
    ],
    'LFI - Sensitive Files' => [
        '/(?:\/etc\/(?:passwd|shadow|hosts)|wp-config\.php|\.\.\/.+wp-config)/i',
    ],
    'RFI - Remote File Include' => [
        '/(?:=\s*https?:\/\/|=\s*ftp:\/\/|=\s*php:\/\/|=\s*data:\/\/)/i',
    ],
    'LFI - PHP Wrappers' => [
        '/(?:php:\/\/(?:filter|input|output|fd|memory|temp)|expect:\/\/|glob:\/\/)/i',
    ],
    'SQL Injection - Union Select' => [
        '/(?:union\s+(?:all\s+)?select|select.*from.*information_schema)/i',
    ],
    'SQL Injection - Boolean Based' => [
        '/(?:\'\s*(?:or|and)\s*\'?\d|"\s*(?:or|and)\s*"?\d|\bor\b\s+\d+\s*=\s*\d+)/i',
    ],
    'SQL Injection - Comment Bypass' => [
        // Pre-3.3.11: any dash-dash-space in any field.
        '/(?:\/\*.*?\*\/|--\s|#\s*$|;\s*(?:drop|alter|truncate|delete|insert|update)\s)/i',
        '/(?:\/\*(?:!\d{0,6})?[^\s*]{0,60}\*\/|[\'")\d]\s*--[\s-]|[\'"]\s*#\s*$|;\s*(?:drop|alter|truncate|delete|insert|update)\s)/i',
    ],
    'SQL Injection - Stacked Queries' => [
        '/(?:;\s*(?:select|insert|update|delete|drop|alter|create|exec|execute)\b)/i',
    ],
    'SQL Injection - Benchmark/Sleep' => [
        '/(?:benchmark\s*\(|sleep\s*\(|waitfor\s+delay)/i',
    ],
    'XSS - Script Tags' => [
        '/<script[^>]*>[\s\S]*?<\/script>/i',
    ],
    'XSS - Event Handlers' => [
        '/\bon(?:error|load|click|mouseover|focus|blur|submit|change|input)\s*=\s*["\']/i',
    ],
    'XSS - JavaScript Protocol' => [
        '/(?:javascript|vbscript|data)\s*:/i',
    ],
    'XSS - Expression/Eval' => [
        '/(?:expression\s*\(|eval\s*\(|alert\s*\()/i',
    ],
    // Retired in 3.5.3, and not a pro rule: this one could never fire.
    // install.php defines WP_INSTALLING before WordPress loads, and WordPress
    // skips every plugin while installing — the WAF is not running when the
    // request it aims at arrives. It only ever matched the string standing in
    // some other URI, so every hit it produced was a false one.
    'WP: wp-admin install.php access' => [
        '/wp-admin\/install\.php/i',
    ],
];

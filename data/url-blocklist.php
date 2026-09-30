<?php
/**
 * URL blocklist for the F12 Security database scanner.
 *
 * Contains known malicious domains and URL patterns used for
 * malware distribution, phishing, SEO spam, redirect chains,
 * and crypto mining scripts.
 *
 * @package Forge12Security
 * @since   3.0.0
 * The patterns are keyed by name on purpose. The finding used to be called
 * after the entry's position in the array — "pattern (5)" — so removing an
 * entry renamed every rule below it, including in findings already written
 * to the database. A name survives the list being edited.
 *
 * @return array{domains: string[], patterns: array<string, string>, patterns_db_only: array<string, string>}
 */

if (!defined('ABSPATH')) {
    exit;
}

return [
    // -------------------------------------------------------------------------
    // Known malicious domains
    // -------------------------------------------------------------------------
    'domains' => [
        // Malware distribution
        'malware-traffic-analysis.net',
        'dosfreak.com',
        'greatis.com',
        'afrfrwg.com',
        'akamaihd.net.biz',
        'blackhole-exploit.biz',
        'trojan-downloader.pw',
        'exploit-kit.cc',
        'ransomware-pay.com',
        'darkleech.org',

        // Phishing / credential harvesting
        'secure-login-update.com',
        'account-verify-now.com',
        'login-secure-update.com',
        'paypal-secure.biz',
        'apple-id-verify.com',
        'microsoft-update-auth.com',
        'google-docs-verify.com',
        'amazon-account-security.com',
        'banking-secure-login.com',
        'credentials-verify.net',

        // SEO spam / link injection
        'viagraonline-purchase.com',
        'cheap-pills-online.biz',
        'seo-spam-network.com',
        'linkfarm-seo.net',
        'buy-backlinks-cheap.com',
        'casino-seo-spam.com',
        'pharma-spam-net.com',
        'adult-seo-redirect.com',
        'payday-loans-seo.net',
        'gambling-seo-links.com',

        // Redirect chains / doorway pages
        'redirect-tracker.biz',
        'click-redirect.net',
        'redir-chain.com',
        'url-shortener-spam.com',
        'go-redirect-now.com',
        'fast-redirect.biz',
        'doorway-seo.net',
        'cloaked-redirect.com',
        'redirect-malware.net',
        'tracking-redirect.biz',

        // Crypto mining scripts
        'coinhive.com',
        'coin-hive.com',
        'crypto-loot.com',
        'cryptoloot.pro',
        'jsecoin.com',
        'webminepool.com',
        'mineralt.io',
        'coinimp.com',
        'coinerra.com',
        'papoto.com',
        'rocks.io',
        'coinlab.biz',
        'minero.cc',
        'minero.pw',
        'afminer.com',
        'webmr.de',
        'miner.pr0gramm.com',
        'deepminer.online',
        'coinnebula.com',
        'authedmine.com',

        // Backdoor / C2 servers
        'shell-upload.biz',
        'c2-server-panel.com',
        'backdoor-access.net',
        'remote-shell-admin.com',
        'botnet-control.biz',
        'wso-shell-host.com',
        'c99-shell-host.net',
        'mailer-script.biz',
        'defacement-host.com',
        'hacked-wordpress.net',

        // SEO-parasite loader found on a live installation, 2026-08-18. The
        // dropper decrypted a path, pulled a gzip through compress.zlib:// and
        // fetched its pages from this host, which names its own endpoint
        // /parasiteCode/site/<id>. Recorded with the endpoint rather than only
        // the host, because the host is cheap to change and the path is what
        // the panel behind it serves.
        'code-server.gvhfdahg.com',
        'gvhfdahg.com',

        // Known bad CDN / script hosts
        'statcounter.ws',
        'google-analytics.cm',
        'googletagmanager.eu',
        'cdn-analytics.biz',
        'jquery-cdn.biz',
        'wp-cdn-scripts.com',
        'font-cdn-malware.com',
        'fake-analytics.net',
        'tracking-pixel-spam.com',
        'ad-inject-cdn.com',
    ],

    // -------------------------------------------------------------------------
    // Regex patterns for suspicious URLs
    // -------------------------------------------------------------------------
    'patterns' => [
        'crypto miner script' => '/(?:coinhive|cryptoloot|jsecoin|mineralt|coinimp|webminepool|deepminer|minero)\.(?:com|io|pro|cc|pw|de)/i',

        'host buried under five subdomains' => '/https?:\/\/(?:[a-z0-9\-]+\.){5,}[a-z]{2,}/i',

        'exploit kit gate' => '/\/(?:gate\.php|load\.php|count\.php|stat\.php|track\.php|go\.php)\?[a-z]+=\d+/i',

        // A random-named PHP file dropped straight into wp-content.
        //
        // `wp-includes` used to be in here and is the reason this entry is
        // being rewritten: that directory is full of core files whose names
        // fit the same shape, and `/wp-includes/functions.php` is one of
        // them. Measured on a customer installation, that single string
        // accounted for a bundled library and two dozen firewall logs that
        // had merely recorded ordinary requests — more than half of every
        // finding on the site.
        //
        // A name made only of letters is a word somebody chose. What this
        // is for is the other kind.
        'random-named PHP in wp-content' => '/\/wp-content\/(?![a-z]+\.php)[a-z0-9]{8,12}\.php/i',

        'base64 payload in a URL parameter' => '/\?(?:data|payload|cmd|exec|code)=[A-Za-z0-9+\/=]{50,}/i',

        'PHP fetched from a bare IP address' => '/https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/[a-z0-9]{1,10}\.php/i',

        'file handed out by a download script' => '/\/(?:download|get|fetch|load)\.php\?(?:file|id|key|token)=/i',

        // Phishing URL patterns: hosts that wear a brand's name without
        // being it. The lookahead is the whole point — without it this
        // matched `https://developers.google.com/account` in Google's own
        // API client, which is the one host a phishing rule must never
        // flag. A brand's real domain is the brand token immediately
        // followed by the dot; `google-docs-verify.com` is not.
        'host wearing a brand name' => '/https?:\/\/(?!(?:[^\/]*\.)?(?:paypal|apple|google|googleapis|gstatic|microsoft|live|office|amazon|amazonaws|facebook|instagram|netflix)\.[a-z]{2,6}(?:[\/:]|$))[^\/]*(?:paypal|apple|google|microsoft|amazon|facebook|instagram|netflix|bank)[^\/]*\.[a-z]{2,}\/(?:login|verify|secure|account|update)/i',

        'pharmacy and casino spam link' => '/https?:\/\/[^\/]*(?:viagra|cialis|pharmacy|casino|poker|gambling|payday|loan|cheap-pills)[^\/]*\./i',

        'hidden iframe source' => '/https?:\/\/[^\s\x27\x22<>]+\/(?:ifr|iframe|hidden|invisible|pixel)\.(?:php|html)/i',

        'redirect chain hop' => '/https?:\/\/[^\s\x27\x22<>]+\/(?:go|out|redirect|redir|click|track|r)\.php\?(?:url|to|redirect|target|link)=/i',

        // A `jquery.js` entry used to sit here, matching any host at all.
        // It is gone: that is the most common script URL on the web, and it
        // flagged RevSlider's HTML export for containing a script tag. The
        // technique it was aimed at — a fake jQuery serving a redirect —
        // works by replacing the file WordPress ships, and that is caught
        // where it should be: by the core manifest, which knows the hash of
        // every jQuery file in wp-includes. A hostile host is caught by the
        // domain list above.

        // The SEO-parasite panel's own endpoint. Whoever wrote it named the
        // path after what it does, and that name survives moving the host.
        'SEO parasite panel endpoint' => '/https?:\/\/[^\s\x27\x22<>]+\/parasiteCode\/site\/\d+/i',
    ],

    // -------------------------------------------------------------------------
    // Shapes that mean something in stored content and nothing in source code
    // -------------------------------------------------------------------------
    //
    // The database scanner reads what people and plugins have written into
    // posts, options and meta. A link to a throwaway TLD there is a decent
    // spam signal. The same expression over source code reads a device
    // detector's list of bot domains, a documentation link, a test fixture
    // — measured, it flagged Matomo's own bot-regex cache. Only the file
    // scanner is spared these; the database scan runs both lists.
    'patterns_db_only' => [
        'link to a throwaway TLD' => '/https?:\/\/[a-z0-9\-]+\.(?:tk|ml|ga|cf|gq|buzz|top|xyz|club|work|click|link|stream|download|racing|review|date|accountant|science|party|cricket|faith|bid|trade|win|webcam|loan|men)\//i',
    ],
];

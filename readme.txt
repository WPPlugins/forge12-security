=== Forge12 Security – Firewall, Malware Scanner, 2FA & Login Security ===
Contributors: forge12
Tags: security, firewall, malware scanner, 2fa, login security
Requires at least: 6.2
Tested up to: 7.1
Requires PHP: 8.1
Stable tag: 3.11.5
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Firewall, malware scanner, 2FA and login protection that keeps your visitors' data on your own server. No CDN, no tracking, made in Germany.

== Description ==

**Forge12 Security** is an all-in-one WordPress security plugin built by Forge12 Interactive GmbH in Germany. Firewall, malware and file scanner, login protection with two-factor authentication, hardening and AI crawler control — every module can be switched on and off on its own, so a site runs only the parts it needs.

It is built for sites that have to answer for their visitors' data: IP addresses are stored as hashes (the log keeps only the network part of refused requests, and that can be switched off), the admin loads no fonts, scripts or images from anybody else, and nothing tells a third party about your site or its visitors unless you switch the feature on.

Every feature described below is included and fully functional. Nothing here is
limited by a licence key, a trial period or a usage quota.

= Forge12 Security Pro =

For agencies and business sites, [Forge12 Security Pro](https://www.forge12.com/en/shop/f12-security) adds what the plugin directory does not allow a free plugin to do, and what saves time when you look after many sites:

* **Repair with one click** — put the original back over a modified WordPress, plugin or theme file, one at a time or all at once, and restore files from quarantine
* **Firewall before WordPress** — requests are checked before WordPress and every other plugin load
* **Same-day signatures** — malware signatures and firewall rules the day they are published; the free plugin receives the same rule set 30 days later
* **Country blocking and IP ranges** — allow or block by country, and by IPv4/IPv6 range
* **Tamper-proof audit trail, Slack and Telegram alerts, daily digest**
* **Remote monitoring, WP-CLI and multisite network management** for looking after many sites
* **Database snapshots with restore**, and automatic repair and quarantine instead of a report

Pro is an add-on: it needs this plugin installed and active, and keeps all of its settings. [Compare Free and Pro](https://www.forge12.com/en/shop/f12-security).

= What it does =

* **Web application firewall.** Scores each request against a signature set and
  refuses it when a category threshold is reached. A learning mode records what
  matches without blocking, so the exceptions your own site needs can be created
  from what actually happened.
* **Outbound traffic monitoring.** Watches where this installation sends data
  and to whom, learns which hosts are normal, and reports the new ones. Stolen
  data has to leave the server somehow; this is where that shows.
* **Reinfection, not just infection.** A file that was removed and came back is
  proof of persistence. The scanner looks for what put it back — a scheduled
  event, a must-use plugin, a drop-in — instead of deleting it again.
* **Behaviour rules.** Judges a file by the sequence of things its code does
  (create a user, hand it the administrator role, mark it to be found again),
  not by how it is written. Obfuscation is free to change; the steps are not.
* **AI crawler detection with proof.** Anyone can put "ClaudeBot" in a header.
  Crawlers are checked against the address ranges their operators publish, so a
  claim that cannot be verified is treated as unverified rather than as fact.
  Each crawler, or each category of crawler, can be allowed, watched or refused.
* **Login protection and two-factor authentication.** Rate limiting, lockouts,
  TOTP with locally generated QR codes, and an optional custom login address.

= Requirements =

* WordPress 6.2 or higher
* PHP 8.1 or higher
* MySQL 5.7 / MariaDB 10.3 or higher

== Installation ==

1. Upload the `forge12-security` folder to the `/wp-content/plugins/` directory
2. Activate the plugin through the 'Plugins' menu in WordPress
3. Navigate to the Forge12 Security menu in the admin sidebar
4. Review the Dashboard and enable/disable modules as needed
5. Configure individual module settings through the respective pages

= First Steps After Installation =

1. **Check the Dashboard** - Review your security score and enable recommended modules
2. **Run a File Scan** - Go to File Integrity and create a baseline
3. **Review Hardening** - Enable hardening options that suit your site
4. **Set Up Notifications** - Configure your notification email in Settings
5. **Enable 2FA** - Activate two-factor authentication for admin accounts

== Frequently Asked Questions ==

= What is the difference between Forge12 Security and Forge12 Security Pro? =

Everything described on this page is free and stays free, without a trial period or a limit. [Forge12 Security Pro](https://www.forge12.com/en/shop/f12-security) is an add-on for sites that want problems fixed rather than reported: one-click repair of modified files and restore from quarantine, a firewall stage that runs before WordPress, same-day malware signatures and firewall rules, country blocking, a tamper-proof audit trail, Slack and Telegram alerts, and remote monitoring for many sites.

= Do I need this plugin to use Forge12 Security Pro? =

Yes. Pro extends this plugin and needs it installed and active. Removing Pro leaves this plugin and all of its settings as they were.

= Does this plugin work with caching plugins? =

Yes. Forge12 Security operates at the PHP level and is compatible with all major caching plugins. Its checks run when WordPress loads the plugins. A full-page cache that answers before WordPress starts (advanced-cache.php or rules in .htaccess) serves cached pages without them; requests that reach WordPress, such as logins, forms, REST and admin requests, are always checked.

= Will the custom login URL break my site? =

No. If you forget the custom login URL, you can deactivate the plugin via FTP/file manager and the standard wp-login.php will work again. Password-protected post forms (action=postpass) continue to work normally.

= Does this plugin store IP addresses? =

By default, IP addresses are hashed using HMAC-SHA256 and never stored in plain text. Beside refused requests and failed sign-ins the log also keeps the network part of the address (for example 203.0.113.0/24), so reports can say where an attack came from; this can be switched off under Settings, GDPR / Privacy. Optionally, you can enable AES-256-CBC encrypted storage if you need to identify specific IPs. These options help minimize stored personal data; they do not guarantee GDPR compliance.

= Can I use this with other security plugins? =

While possible, we recommend using only one comprehensive security plugin to avoid conflicts. If you need specific features from another plugin, you can disable overlapping modules in Forge12 Security.

= What happens when the malware scanner finds something? =

Suspicious files are flagged with the detected signature name. You can review the file, move it to encrypted quarantine, or permanently delete it after a separate confirmation. Modified WordPress, plugin and theme files are compared with their published version; to replace one, reinstall or update it from the dashboard. Confirmed false positives can be ignored or excluded.

= How does the honeypot work? =

The honeypot adds an invisible form field to login and comment forms. Real users never see or fill it. Bots that automatically fill all form fields trigger the honeypot and are blocked. The field name rotates every 6 hours to prevent bot adaptation.

= How does the SilentShield bot check work? =

A small client is loaded on your login, registration and password reset forms. It watches how the form is filled in and leaves a token on it; on submission the plugin asks the SilentShield API what that token was worth, and you set the threshold below which a submission is refused. It replaced the Google reCAPTCHA integration in 3.3.44, because that one loaded Google’s script into the browser of everybody who opened your login page, handing Google their address and setting Google’s cookies for a form only your own staff ever use. SilentShield is Forge12’s own service and answers from a German host with no CDN in front of it, so the transfer is one you can put in a contract. What has not changed: it is still a third-party script in the visitor’s browser, and the visitor’s address still reaches somebody else. Like the check it replaced it fails open by default — an outage at the API must never be the reason nobody can log in — and a filter is there for sites that would rather be locked out than let a bot through.

= Does the breached password check send my passwords to an external service? =

No. The HIBP check uses k-Anonymity: only the first 5 characters of the SHA-1 hash of the password are sent to the API. The full password never leaves your server. Results are cached for 24 hours.

= Where do I require two-factor authentication for a role? =

Under Two-Factor Auth, above the user list. Switch on the roles that must carry a second factor, set the grace period beside them, and save. The roles offered are the ones your site actually has, including any a plugin adds.

= What is the 2FA grace period? =

It is how long somebody may go on working before the requirement takes effect: 0 to 90 days, counted from that account's first sign-in after you switch the requirement on. Nobody is ever locked out by it. The sign-in itself succeeds either way; once the period is up, the account is taken to the setup screen and stays there until a second factor is in place, and during the period it sees a notice with the days remaining. A grace period of zero days means the setup screen appears at the next sign-in.

= How does 404 rate limiting work? =

404 rate limiting monitors how many "Page Not Found" errors a single IP generates within a time window. Vulnerability scanners typically probe hundreds of known paths rapidly, generating many 404s. When the threshold is exceeded, a visitor looking at a page is asked to prove a short check and any other request is refused once. The address is not blocked.

= How does bot detection work? =

Bot detection identifies fake search engine crawlers. When a visitor claims to be Googlebot (via User-Agent), the plugin performs a reverse DNS lookup to verify that the IP actually belongs to Google. If the reverse DNS check fails, the bot is flagged as fake and optionally asked to prove a short check. Results are cached for 24 hours.

= What is WAF Learning Mode? =

Learning Mode records normal request patterns (URLs, methods, parameter names) over a configurable period (default: 7 days). After the learning period, you can generate whitelist rules from the observed traffic. These whitelist rules ensure that known-good requests bypass WAF checks, reducing false positives.

= Why can this plugin not repair files or run the firewall before WordPress? =

Both write into places the WordPress plugin directory does not allow this plugin to write to: code into files, and files into the WordPress, plugin and theme folders or the site's root folder. Those features are part of [Forge12 Security Pro](https://www.forge12.com/en/shop/f12-security), which is not distributed through the directory. This plugin still finds, explains and compares every modified file, and quarantines or deletes suspicious ones.

= Can I export my settings to another site? =

Yes. Go to Settings > Import / Export. You can export all settings as a JSON file and import them on another WordPress installation.

== External Services ==

Everything this plugin does happens on your own server, with the exceptions
below. Two of them are on out of the box: WordPress.org, and the address lists
the crawler operators publish. Neither sends anything about your site or its
visitors; every other one runs only once its feature is switched on. The plugin's Data
Protection screen (Forge12 Security > Data Protection) shows which of them are active on your
site.

**WordPress.org** — on by default

File integrity, malware and update checks compare your files with the official
checksums. Sent while a scan runs: plugin and theme slugs, version numbers and
file hashes. No personal data.
Terms: https://wordpress.org/about/license/
Privacy policy: https://wordpress.org/about/privacy/

**WPVulnerability** — off by default

Looks up whether an installed plugin or theme has a published vulnerability.
The setup wizard asks first. Sent once a day and during a full scan: the slug
and version of each installed plugin and theme. Nothing about your site or your
visitors.
Terms: https://www.wpvulnerability.com/license/
Privacy policy: https://www.wpvulnerability.com/privacy/

**Have I Been Pwned (Pwned Passwords)** — off by default

Checks whether a new password appears in a known breach. Only the first five
characters of the password's SHA-1 hash are sent (k-anonymity), never the
password and never a username.
Terms: https://haveibeenpwned.com/API/v3
Privacy policy: https://haveibeenpwned.com/Privacy

**SilentShield** — off by default, needs an API key

A behaviour check on the login, registration and password reset forms, and the
only feature that loads a script into a visitor's browser — on those three forms
only. The visitor's IP address reaches the service. Operated by Forge12
Interactive GmbH from Germany.

Further, separate switches in the Hardening settings, all off by default and all
working from your server rather than from a visitor's browser. The first reports
suspicious requests: your server reports a request when the firewall blocked it,
the rate limiter throttled it, a honeypot caught it, or its claim to be a known
crawler failed verification. These signals can be wrong, so a legitimate visitor
can be reported as well. Sent are a keyed hash of the IP address prefix and the
User-Agent, a reason code and the time rounded to the hour, and for crawlers that
proved who they are, their name. No IP address and no User-Agent are sent in
clear text. The key is issued per account by SilentShield and rotates, so the
hashes cannot be compared between accounts; SilentShield knows the key and can
recompute the hash for any address and User-Agent it wants to test, so the hash
is pseudonymous to the provider, not anonymous, and can still count as personal
data. The purpose is bot defence for your site, the lawful basis is your
legitimate interest in security (Art. 6(1)(f) GDPR), which you have to assess
yourself, and the sentence belongs in your privacy policy; the plugin's Data
Protection screen drafts it. A separate switch sends two coarse features of
logins judged human, without any identifier: the browser family and the main
language of the browser. Neither the address, the User-Agent nor a hash is sent
with them. The last switch fetches a
signed list of known bot fingerprints, which is matched on your server; nothing
about your visitors is sent for that lookup. These three switches need the API
key, and the server key from the SilentShield dashboard (the secret counterpart
of the API key, used only by your server and never shown to a visitor), and do
nothing without them.

Limits are set by the service, not by the plugin: the plugin contains the whole
feature and uses whatever the service returns. At present the service allows an
account up to 5,000 entries in the list and up to 5,000 reports a day. Above the
daily limit it answers that there were too many requests; the plugin then waits
and asks again later, and your site carries on unchanged. These limits can
change on the service's side without a plugin update.
Terms: https://silentshield.io/terms/
Privacy policy: https://silentshield.io/privacy/

**Forge12 signature service** — off by default

Fetches the current signed malware and firewall rule set twice a day and applies
it only after its signature checks out. The setup wizard asks first. Sent without a
licence key: the plugin version and the tag of the rule set already held. With a
licence key: the key, the tag, and the WordPress version and this site's domain, to validate it. Operated by
Forge12 Interactive GmbH from Germany.
Terms: https://www.forge12.com/agb/
Privacy policy: https://www.forge12.com/datenschutz/

**Crawler operators' published address lists** — on by default, can be switched off

The list each crawler operator publishes of its own addresses is
fetched once a week, so that a real crawler can be told from an impostor. The
lists come from the operators themselves: Google, Microsoft Bing, OpenAI,
Anthropic, Perplexity, DuckDuckGo, Apple, UptimeRobot and Jetpack.
The request carries the plugin's user agent without your site's address;
nothing else is sent. A setting can add the site address to it, for operators
who want to know who is fetching. While it is switched off, the lists shipped with the plugin are used and
nothing is fetched. Each operator's own terms and privacy policy apply:

* Google — Terms: https://policies.google.com/terms — Privacy policy: https://policies.google.com/privacy
* Microsoft Bing — Terms: https://www.microsoft.com/servicesagreement — Privacy policy: https://privacy.microsoft.com/privacystatement
* OpenAI — Terms: https://openai.com/policies/terms-of-use — Privacy policy: https://openai.com/policies/privacy-policy
* Anthropic — Terms: https://www.anthropic.com/legal/consumer-terms — Privacy policy: https://www.anthropic.com/legal/privacy
* Perplexity — Terms: https://www.perplexity.ai/hub/legal/terms-of-service — Privacy policy: https://www.perplexity.ai/hub/legal/privacy-policy
* DuckDuckGo — Terms: https://duckduckgo.com/terms — Privacy policy: https://duckduckgo.com/privacy
* Apple — Terms: https://www.apple.com/legal/internet-services/terms/site.html — Privacy policy: https://www.apple.com/legal/privacy/
* UptimeRobot — Terms: https://uptimerobot.com/terms/ — Privacy policy: https://uptimerobot.com/privacy/
* Jetpack (Automattic) — Terms: https://wordpress.com/tos/ — Privacy policy: https://automattic.com/privacy/

== Screenshots ==

1. Dashboard: security score, a week of events, and every module on one switch each
2. Firewall: what was refused and why, split by kind, with the addresses currently blocked
3. Rate limiting: separate limits for pages, the REST API and missing files
4. Hardening: each measure on its own switch, the ones still off marked, and a watch-only position for the REST API
5. Scanner: every step of a run, what it checked, and what it found
6. Logs: filter by severity or event, and export as CSV
7. AI crawlers: who fetched your content and what for - decide by purpose, not by name
8. Data protection: what is stored, where, for how long, and what leaves the server
9. REST routes: which routes anonymous callers ask for, what was refused, and one click to open the ones you need
10. Excluded paths: the places your scans keep reporting, how many runs in a row, and one button to stop judging a directory a plugin generates

== Changelog ==

Only the most recent releases are listed here. The full history is in
changelog.txt, which ships with the plugin.

= 3.11.5 =
A security release: a full review of the plugin closed gaps in login protection, the firewall, the scanner and the REST interface. Several defaults behave differently; read "Changed" first.

* Changed: AI crawlers and assistants on the service allowlist (OpenAI, Anthropic, Perplexity, Google, Bing, DuckDuckGo, Apple) are now exempt from the rate limit only. Cloudflare is no longer offered there, and its address list is no longer downloaded: visitors behind Cloudflare are recognised from the list that ships with the plugin. The firewall rules, the Vulnerability Shield and the user API hardening apply to them like to any visitor. Only WordPress.com (Jetpack) and UptimeRobot keep the full exemption.
* Changed: the address lists of the crawler operators are fetched without your site's address in the user agent. A new setting adds it for operators who want to know who is fetching.
* Changed: a visitor who leaves the challenge unanswered three times is let through only for ordinary page views, never after a honeypot hit or a forged crawler name. A new setting chooses instead to keep checking or to lock the visitor out for a while.
* Changed: IPv6 addresses are counted and blocked per /64 network, by the rate limit, the block list and when blocking by hand. Your own address and network can no longer be blocked from the log or from Live Traffic.
* Changed: Cloudflare's visitor address is trusted only from Cloudflare's own addresses, and X-Real-IP only from proxies listed under Trusted Proxies. If your site sits behind a local proxy that sends only X-Real-IP, a notice in the dashboard names the proxy and adds it to Trusted Proxies with one click. A system cron without the WordPress token now passes the firewall like any other request.
* Changed: on a multisite network, every settings page and REST route of the plugin needs a network administrator.
* Changed: HSTS with includeSubDomains is sent only when its own switch is on.
* Changed: only high and critical findings put a file on the block list automatically. Medium and low ones are reported, except shells, backdoors, uploaders, droppers, miners and hidden code.
* Fixed: the scheduled file scan could go missing after activation or a reset and then never ran again. It is now planned again on the next request, and the first scan after activation starts half an hour later.
* Fixed: the hidden login address, the REST route block, the user enumeration block and the Vulnerability Shield could be bypassed with an encoded, doubled or differently cased path. They now compare the path WordPress resolves.
* Fixed: failed logins are counted per account and atomically, so parallel attempts no longer slip past the limit, and a successful login no longer lifts a lock. Wrong two-factor codes are limited per account, and a recovery code can be used only once.
* Fixed: the second login step with two-factor authentication now runs the other login checks of WordPress and other plugins.
* Fixed: SilentShield blocks also apply to REST requests and to the login form, and a missing check token is refused once the script was loaded.
* Fixed: the firewall rules now see values in JSON and form bodies, a honeypot hit no longer ends the rule check, and the upload check knows .phar, .htaccess and .user.ini.
* Fixed: learned firewall exceptions apply to a path and are no longer created by a single visitor repeating a request.
* Fixed: an invalid line in the IP allowlist matched every address. Such lines are now refused when saving.
* Fixed: quarantine and delete refuse entry points such as wp-config.php and core files that WordPress.org publishes unchanged.
* Fixed: the file view and the findings export no longer show credentials from wp-config.php, and leave out .env files and database dumps.
* Fixed: the rule feed's stop switch and expiry date take effect.
* Fixed: the quarantine and data folders are protected without writing a PHP file, also on Apache 2.4.
* Fixed: Live Traffic removes secret query parameters before storing them, and CSV exports neutralise cells that a spreadsheet would run as a formula.
* Fixed: unsubscribing from alert mails asks first and works only by button or one-click, so a link scanner can no longer unsubscribe you.
* Fixed: personal data export and erasure now cover Live Traffic, help requests and log lines; erasure pseudonymises the log.
* Fixed: settings export masks all credentials, and an import no longer deletes them.
* Fixed: deactivating and uninstalling remove all scheduled tasks and the whole uploads protection block.
* Fixed: on sites where WordPress cron runs rarely, the rate limit table could grow by thousands of rows between two clean-ups. Expired entries are now also removed while requests are counted.

== Upgrade Notice ==

= 3.11.5 =
Security release. AI crawlers on the service allowlist are now checked by the firewall, IPv6 is blocked per /64, and several protections could be bypassed before. Read the changelog before updating.

= 3.11.4 =
Fewer false alarms: critical stays for confirmed malware, and you choose how much is reported under Settings. Also fixes a wrong update check and a one-time clean-up of old file changes.

= 3.11.3 =
Fixes a login problem when "Limit sessions" is switched on, and adds test buttons for the report and the attack alert.

= 3.11.2 =
Asks once for an address for the attack alert where none is set.

= 3.11.1 =
A badge shows in the plugin's pages while an attack is going on.

= 3.11.0 =
A new weekly report and a warning while an attack is going on. Best together with Forge12 Security Pro 3.10.0.

= 3.10.1 =
Visitors that earlier versions blocked automatically are let through again; blocks you set yourself stay.

= 3.10.0 =
No address is blocked by the request limit, a decoy URL, a false bot claim or a sign-in lockout any more. Visitors are asked for a short check instead.

= 3.9.13 =
A false bot claim can no longer leave a visitor in a loop of challenge pages.

= 3.9.12 =
A false bot claim now gets a short challenge page instead of a 24-hour block of the address. Fixes visitors of translated pages being shut out.

== Other Notes ==

= Key Features =

**Web Application Firewall (WAF)**

* Regex-based request filtering with customizable rules
* IP blocking with automatic expiration
* Bot detection with reverse DNS verification for Googlebot, Bingbot, Yandex, Baidu, DuckDuckBot
* Request validation (method, URL length, null byte detection)
* Predefined rule sets for common attack patterns (SQL injection, XSS, path traversal)
* WAF Learning Mode that records what the firewall would have blocked
* Automatic whitelist rule generation from learning mode results

**Outbound Traffic Monitoring**

* Watches where this installation sends data, and to whom
* Learns a baseline of the hosts your site normally talks to, then reports the ones that are new
* Refuses an outbound call before the connection is opened, so exfiltration and callbacks to a command server are stopped rather than logged after the fact
* The step every worthwhile attack has to take in the end — stolen data has to leave the server somehow

**Vulnerability Shield**

* Holds a known-vulnerable plugin shut until its update arrives
* The unauthenticated endpoints of a plugin with a published, unpatched vulnerability stop answering — the plugin’s own code is never touched
* Closes the window between the publication of a vulnerability and the update that fixes it, the time in which most mass exploitation happens

**AI Crawler Detection**

* Recognises crawlers operated by AI companies: OpenAI, Anthropic, Google, Perplexity, Meta, Apple, Amazon, Common Crawl, ByteDance and more
* Sorts them by what they do with your content: model training, assistant fetches on behalf of a user, AI search indexing
* Records which crawler requested what, and how often
* Allow, watch or block each crawler or whole category
* Matching robots.txt directives generated from your decisions

**DDoS & Rate Limiting**

* Configurable request rate limits per IP
* Separate rate limits for REST API endpoints
* 404 rate limiting to detect vulnerability scanners
* A short check, or a single refusal, when a limit is exceeded. No address is blocked.
* IP whitelist for trusted addresses

**Login Protection**

* Brute force prevention: a locked-out address is asked for a short check (5 attempts / 15 min)
* Two-factor authentication (TOTP) with QR code setup
* Recovery codes for 2FA
* Login honeypot for bot detection
* Custom login URL to hide wp-login.php
* SilentShield bot check on the login, registration and password reset forms — Forge12's own service, served from Germany, no Google script in your visitors' browsers
* Login activity logging (success, failure, lockout)

**Password Security**

* Configurable strong password policy (minimum length, uppercase, numbers, special characters)
* Breached password detection via Have I Been Pwned API (k-Anonymity)
* 2FA enforcement per role, with a grace period for gradual rollout

**File Integrity Monitoring**

* SHA-256 checksum baseline of all WordPress core, plugin, and theme files
* Automatic scheduled scans with configurable intervals
* Repository verification against WordPress.org originals
* Automatic scheduled malware and integrity scans
* Quarantine and delete suspicious files
* Excluded paths: a page for the directories no file check should judge — a template cache a plugin fills with generated PHP, a staging clone, code you trust. It records which places your scans keep reporting and how many scans in a row, so excluding one is a button rather than a path typed from memory; entries can be switched off instead of deleted, and known candidates are offered as ticks, never applied on their own

**Malware Signature Scanner**

* Pattern-based malware detection with 283 built-in signatures
* Detects eval/base64 backdoors, shell uploads, code obfuscation, and remote includes
* Heuristic detection via entropy and structure analysis, beyond signature matching
* Three sensitivity levels: critical signatures only, critical and high, or everything including heuristics
* Files that still match the checksum their author published on WordPress.org are never flagged
* Mark a reviewed file as allowed — pinned to its content, so a later change brings it back into scope
* File Guard: an unexpected PHP file is reported the moment it is executed, not on the next scheduled scan. On its own this covers files that load WordPress, which is most of them, because a shell usually wants the database.
* Suspicious file flagging with threat identification
* Extensible signature database (JSON format)

**Reinfection, Attack Surface and Supply Chain**

* Persistence check: finds what puts a removed file back — a scheduled event, a must-use plugin, a drop-in — starting with the evidence that actually proves reinfection, a file that was taken away and is back
* Attack surface: records which REST routes and AJAX actions are reachable without logging in and which of those change something, and reports the door that newly appeared
* Update guard: verifies an installed update against the per-file checksum manifest WordPress.org publishes, so a package that is not what the author shipped is caught on arrival
* Known hashes: covers premium plugins, bespoke themes and this plugin itself, where wordpress.org publishes no original to compare against
* File inventory instead of modification times: a dropped file cannot make itself old with touch, and a plugin update no longer resets what counts as new
* Behaviour rules: judges a file by the sequence of things its code does — create a user, hand it the administrator role, mark it to be found again — not by how it is written
* Every finding says in plain words what it means and what to do about it, instead of naming the rule that fired

**Database Integrity Monitoring**

* Monitors wp_options, wp_posts, wp_postmeta, wp_users, wp_usermeta
* Detects unauthorized modifications, injected scripts and phishing URLs in posts, comments and options

**WordPress Hardening**

* Disable XML-RPC and pingbacks
* Disable file editor
* Force SSL for admin area
* Block PHP execution in uploads directory
* Prevent user enumeration
* Restrict REST API to authenticated users
* Disable application passwords
* Remove WordPress version info
* Configurable Content-Security-Policy header
* Full suite of security headers (HSTS, X-Frame-Options, X-Content-Type-Options, etc.)
* Limit post revisions
* Shorter session lifetimes
* Limit concurrent sessions per user
* Auto-update WordPress core
* Comment spam honeypot protection
* Strong password enforcement with configurable rules
* SilentShield bot protection for login, registration and password reset forms

**Email Notifications**

* Alerts for critical and high severity events
* Findings collected and sent as one message, grouped and counted, instead of one email per finding
* Anything critical sent immediately, with whatever else has collected
* Unsubscribe link in every message, for people who no longer have an account on the site
* Weekly summary of what was blocked, attempted and found — sent whether or not anything went wrong
* Optional notifications for IP blocks
* Scan summary emails when changes are detected
* Configurable notification email address
* A test button to check delivery
* Slack and Telegram alerts and a daily digest are part of Forge12 Security Pro

**Live Traffic**

* Watch requests as they arrive, with response code, request type and bot classification
* Block an IP straight from a traffic entry
* Records security-relevant requests (errors, blocks, login attempts) and keeps 24 hours

**Security Logging**

* Comprehensive event logging for all security actions
* Filterable by event type and severity
* Quick-filter for login activity
* CSV export
* Block IPs directly from log entries
* Configurable log retention (default: 90 days)

**Data Protection**

* IP anonymization via HMAC-SHA256 (no plain IPs stored; the /24 network part of refused requests can be kept for reports, or switched off)
* Optional AES-256-CBC encrypted IP storage
* WordPress privacy exporter integration
* WordPress privacy eraser integration

**Settings Management**

* Import/export settings as JSON
* Security score with detailed breakdown
* Modern React-based admin interface

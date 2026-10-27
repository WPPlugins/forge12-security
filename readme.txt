=== Forge12 Security – Firewall, Malware Scanner, 2FA & Login Security ===
Contributors: forge12
Tags: security, firewall, malware scanner, 2fa, login security
Requires at least: 6.2
Tested up to: 7.1
Requires PHP: 8.1
Stable tag: 3.9.9
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Firewall, malware scanner, 2FA and login protection that keeps your visitors' data on your own server. No CDN, no tracking, made in Germany.

== Description ==

**Forge12 Security** is an all-in-one WordPress security plugin built by Forge12 Interactive GmbH in Germany. Firewall, malware and file scanner, login protection with two-factor authentication, hardening and AI crawler control — every module can be switched on and off on its own, so a site runs only the parts it needs.

It is built for sites that have to answer for their visitors' data: IP addresses are stored as hashes, the admin loads no fonts, scripts or images from anybody else, and nothing contacts a third party unless you switch the feature on.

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
* **Database snapshots with restore, Google Safe Browsing**, and automatic repair and quarantine instead of a report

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

Yes. Forge12 Security operates at the PHP level and is compatible with all major caching plugins. Rate limiting and firewall checks happen before page caching kicks in.

= Will the custom login URL break my site? =

No. If you forget the custom login URL, you can deactivate the plugin via FTP/file manager and the standard wp-login.php will work again. Password-protected post forms (action=postpass) continue to work normally.

= Does this plugin store IP addresses? =

By default, IP addresses are hashed using HMAC-SHA256 and never stored in plain text. Optionally, you can enable AES-256-CBC encrypted storage if you need to identify specific IPs. These options help minimize stored personal data; they do not guarantee GDPR compliance.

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

404 rate limiting monitors how many "Page Not Found" errors a single IP generates within a time window. Vulnerability scanners typically probe hundreds of known paths rapidly, generating many 404s. When the threshold is exceeded, the IP is automatically blocked.

= How does bot detection work? =

Bot detection identifies fake search engine crawlers. When a visitor claims to be Googlebot (via User-Agent), the plugin performs a reverse DNS lookup to verify that the IP actually belongs to Google. If the reverse DNS check fails, the bot is flagged as fake and optionally blocked. Results are cached for 24 hours.

= What is WAF Learning Mode? =

Learning Mode records normal request patterns (URLs, methods, parameter names) over a configurable period (default: 7 days). After the learning period, you can generate whitelist rules from the observed traffic. These whitelist rules ensure that known-good requests bypass WAF checks, reducing false positives.

= Why can this plugin not repair files or run the firewall before WordPress? =

Both write into places the WordPress plugin directory does not allow this plugin to write to: code into files, and files into the WordPress, plugin and theme folders or the site's root folder. Those features are part of [Forge12 Security Pro](https://www.forge12.com/en/shop/f12-security), which is not distributed through the directory. This plugin still finds, explains and compares every modified file, and quarantines or deletes suspicious ones.

= Can I export my settings to another site? =

Yes. Go to Settings > Import / Export. You can export all settings as a JSON file and import them on another WordPress installation.

== External Services ==

Everything this plugin does happens on your own server, with the exceptions
below. None of them runs unless the feature that needs it is switched on; the
only one that is on out of the box talks to WordPress.org. The plugin's Data
Protection screen (Security, Privacy) shows which of them are active on your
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
it only after its signature checks out. The setup wizard asks first. Sent: the
plugin version and the number of the rule set already held. If you enter a
licence key, the key and this site's domain are sent to validate it. Operated by
Forge12 Interactive GmbH from Germany.
Terms: https://www.forge12.com/agb/
Privacy policy: https://www.forge12.com/datenschutz/

**Crawler operators' published address lists** — off by default

Switched on, the list each crawler operator publishes of its own addresses is
fetched once a day, so that a real crawler can be told from an impostor. The
lists come from the operators themselves: Google, Microsoft Bing, OpenAI,
Anthropic, Perplexity, DuckDuckGo, Apple, Cloudflare, UptimeRobot and Jetpack.
The request carries the plugin's user agent, which names your site; nothing
else is sent. While it is off, the lists shipped with the plugin are used and
nothing is fetched. Each operator's own terms and privacy policy apply.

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

= 3.9.9 =
A plugin file that is exactly what its author published is no longer reported as modified.

* WordPress.org sometimes publishes two valid hashes for one file, when its published revision changed within a release. The check read only one of them, or the list as if it were a single value, so an unchanged file was reported as modified while "View differences" showed nothing. A file is now clean when it matches any published hash, for plugins, themes, the check after an update and the test whether a file is the published original. A file that matches none is still reported.

= 3.9.8 =
The lists of what the scanner looks for no longer trip a web host's virus scanner.

* The signature file and the changelog named well-known web shells and the calls a backdoor is made of in plain text, so a host's scanner that matches on text reported both as malware. The signature file now writes one character of each such word as an escape, and the changelog describes such code in words. The scanner reads exactly the same signatures as before.
* Importing signatures keeps the file in that form.

= 3.9.7 =
The list of outgoing destinations now also shows the calls this site makes to SilentShield.

* The service was on the allowlist because refusing it would stop a feature, and so it never appeared anywhere. It is now counted in the list of destinations (first and last use, in how many hours it was used, which plugin or file made the call), still without any judgement: no log line, no decision, and the call always goes through, whatever the rules for other destinations are.
* A counted destination does not count towards the baseline and does not restart its quiet time.
* Only the service and the hosts below its name are counted. A lookalike such as evil-silentshield.io is still an unfamiliar destination.

= 3.9.6 =
The plugin now finds and removes entries in the WP-Cron schedule that WordPress cannot run, which can stop every scheduled task on a site.

* An entry whose stored arguments are missing or not an array ends the cron run with a fatal PHP error under PHP 8. Because the schedule is worked through oldest first, the same entry stops every later run at the same place, and nothing behind it ever runs: no scan, no update check, no report. Such entries come from a migrated or restored database or from code that wrote the schedule directly.
* While cron is not running properly, the report now names these entries as the cause and the cron notice in the WordPress admin offers "Repair the schedule". The button removes only entries that cannot be run, needs an administrator and a valid request, and writes what it removed to the security log. WordPress creates its own events again by itself.
* The diagnostics now include cron_malformed.

= 3.9.5 =
When WP-Cron starts runs that never finish, the plugin now names the event that is in the way and the fatal PHP error that ended the run.

* While cron is not running properly, the diagnostics name the oldest scheduled event that is still waiting, how long it has been due and how many others are overdue. A run that dies on that event never reaches the rest, including the scan.
* A cron run that ends with a fatal PHP error (time limit, memory, a bug in a plugin) is now recorded with the message, file and line, and shown as the first note in the cron report. Display of errors can stay switched off. The record is removed once the plugin's own cron heartbeat arrives again.
* The diagnostics now include cron_oldest_overdue, cron_overdue_hooks and cron_last_death.

= 3.9.4 =
The plugin now says why WP-Cron does nothing when the cause is a stuck lock, and lets an administrator release it with one click.

* WordPress keeps a marker while a cron run is in progress. When a run dies before it can remove it, or the marker carries a date in the future, wp-cron.php answers every call with an empty page and runs nothing, and no scheduled scan, report or cleanup ever happens. The plugin now reads that marker the way WordPress does and reports it as the cause, together with how far ahead it is dated.
* The notice in the WordPress admin offers "Release the lock" in that case, instead of the crontab instructions that would not help. The button works only for an administrator, only with a valid request, and only on a lock that is really stuck: the marker of a run in progress is never touched. Releasing it is written to the security log.
* Code that hooks into the stored schedule (pre_get_ready_cron_jobs, pre_option_cron) is named with its file and line while cron is not running, because it can make every run find nothing due.
* The diagnostics now include the lock and these hooks (cron_lock, cron_blockers).

= 3.9.3 =
The hourly check no longer reports or blocks the firewall loader that Forge12 Security Pro keeps in this plugin's working directory.

* The hourly look at the uploads folder now asks the same question as the full scan: files in this plugin's own working directory, empty directory-index files and files that only answer 404 are not reported. Before, the loader and its configuration file there were reported as executable code in a data directory and put on the block list, which stopped them from loading.
* A loader or configuration file that an earlier version already put on the block list is taken off it again, together with its finding, at the next hourly check or scan. A file that matched a malware rule stays listed wherever it lies.

== Upgrade Notice ==

= 3.9.9 =
Update if a plugin file is reported as modified although View differences shows no difference: the check now accepts every hash WordPress.org publishes for a file.

= 3.9.8 =
The scanner's signature file and changelog no longer look like malware to a web host's virus scanner; detection is unchanged.

= 3.9.7 =
The outgoing destinations list now shows calls to SilentShield, which were not visible before.

= 3.9.6 =
Update if scheduled scans, updates checks or reports never run: the plugin now finds broken entries in the WP-Cron schedule and can remove them.

= 3.9.5 =
Update if scheduled scans or reports never finish: the plugin now names the cron event in the way and the fatal error that ended the run.

= 3.9.4 =
Update if scheduled scans or reports never run: the plugin now detects a stuck WP-Cron lock and can release it.

= 3.9.3 =
Update if the hourly check reported the Forge12 Security Pro loader in the uploads folder as executable code: it is released again.

= 3.9.2 =
The scan no longer calls the Pro firewall loader a backdoor, and the database record window shows the value before it offers to delete it.

= 3.9.1 =
A database option that reads a request and acts on it is now critical, and database findings can be opened in full, edited and removed.

= 3.9.0 =
A file the scan finds to be foreign code is now refused when called, and can be released with one click. A dropped file browser is recognised.

= 3.8.6 =
An add-on can now tell the gate about a second list, and a verified crawler over the rate limit is logged under its own event. Nothing is blocked differently.

= 3.8.4 =
A scan that is stuck because PHP is out of memory now says so and stops with a clear message instead of pausing for ever.

= 3.8.3 =
Two more backdoor families are recognised, and unknown scripts among the WordPress core files say why they are reported.

= 3.8.2 =
A blocked person can ask for the block to be lifted, the reputation list no longer runs out unnoticed, and PHP 8.4 notices are gone.

= 3.8.1 =
The SilentShield page now points to the registration for the server key. Nothing changes for sites that already have their keys.

= 3.8.0 =
New optional SilentShield features, all off by default. Nothing is sent or blocked until you switch them on and enter a server key.

= 3.7.18 =
Tidies up unused table columns and indexes; no settings or records change.

= 3.7.17 =
A rule changed on the rules page now also reaches add-ons that keep their own copy of the rules.

= 3.7.16 =
Fixes a fatal error on servers configured to write files over FTP without the FTP extension.

= 3.7.15 =
Switches installations that received updates from forge12.com over to WordPress.org. All settings and records are kept.

= 3.7.14 =
Scan steps that could not be switched off can be now, saving on one screen no longer undoes changes made on another, and findings are emailed once instead of on every check.

= 3.7.13 =
Expired licenses from before 26 September 2026 keep their Pro features, and an unreachable license server no longer switches Pro off.

= 3.7.12 =
Each firewall rule counts once again, and images, video and audio served through WordPress are no longer refused as SQL injection.

= 3.7.11 =
The block page prints its stylesheet through WordPress instead of its own style tag. No visible change.

= 3.7.10 =
Alerts reach channels other than email, such as Slack or Telegram in Forge12 Security Pro, even when no email address is set.

= 3.7.9 =
Old quarantine and backup folders keep their access rules until every file has moved, and a failed step leaves the file in place.

= 3.7.8 =
Quarantine and backup folders from versions before 3.4.6 move out of wp-content into the encrypted store under uploads.

= 3.7.7 =
Extended Protection, file repair, restoring from quarantine and the site-root .htaccess rules are now part of Forge12 Security Pro. Without Pro they are removed cleanly; scanning, quarantine and deleting stay.
= 3.7.5 =
Security hardening for 2FA, REST and filesystem actions, plus encrypted quarantine with direct browser controls for cleaning malware findings.

= 3.7.4 =
A long scan no longer looks stuck or stands still for hours after the server ends one of its steps, and a running scan can now be stopped.

= 3.7.3 =
The custom login address had no effect on a WordPress in a subdirectory, and wp-admin was never actually refused for anonymous visitors. Both hold now. Every file check also covers a wp-content kept outside the WordPress folder.

= 3.7.2 =
A path in "Excluded paths" was read by the malware scanner and by nothing else, so a directory you excluded kept producing findings and alert mail. Every file check honours the list now, and there is a page for it under Security with the places your scans keep reporting.

= 3.6.0 =
A blocked search engine used to be answered 403, which removes your pages from Google. Verified crawlers now get 429 instead, and a block older than two days stops applying to them. Also fixes this plugin's own screens rate-limiting an administrator like a stranger since 3.5.6.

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
* Closes the window between disclosure and update: the weighted median from publication to mass exploitation is five hours, and 46 % of vulnerabilities are still unpatched on the day they are published

**AI Crawler Detection**

* Recognises crawlers operated by AI companies: OpenAI, Anthropic, Google, Perplexity, Meta, Apple, Amazon, Common Crawl, ByteDance and more
* Sorts them by what they do with your content: model training, assistant fetches on behalf of a user, AI search indexing
* Records which crawler requested what, and how often
* Allow, watch or block each crawler or whole category
* Matching robots.txt directives generated from your decisions

**DDoS & Rate Limiting**

* Configurable request rate limits per IP
* Separate rate limits for REST API endpoints
* 404 rate limiting to detect and block vulnerability scanners
* Automatic IP blocking on limit exceeded
* IP whitelist for trusted addresses

**Login Protection**

* Brute force prevention with automatic lockout (5 attempts / 15 min)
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

* IP anonymization via HMAC-SHA256 (no plain IPs stored)
* Optional AES-256-CBC encrypted IP storage
* WordPress privacy exporter integration
* WordPress privacy eraser integration

**Settings Management**

* Import/export settings as JSON
* Security score with detailed breakdown
* Modern React-based admin interface

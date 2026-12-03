<?php
/**
 * @package Forge12Security
 * @since   3.3.23
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Says what a finding means and what to do about it.
 *
 * A finding used to read "Pattern matched: Imported - shell_antsword", followed
 * by one sentence that was the same for every finding on the screen. That names
 * the rule that fired, which is a fact about this plugin's internals and about
 * nothing the operator owns. Somebody looking at their own site at eleven at
 * night gets told a word they have never seen, a severity of "critical", and no
 * indication of whether their shop is currently robbing its customers or a
 * scanner has misread an article about Godzilla.
 *
 * So each finding now carries two sentences written for the person reading it:
 * what this class of thing does to a site, and what to do next. They are keyed
 * off the category the finding already carried, which means all 283 signatures
 * gain an explanation without 283 explanations having to be written — and a
 * signature that deserves its own wording can still carry one.
 *
 * Deliberately absent: an offer to clean the record automatically. Editing
 * somebody's published article to remove a fragment a pattern objected to is
 * destructive, and the pattern is sometimes wrong — that is the whole reason
 * this class exists. The operator is sent to the record instead, in the editor,
 * where they can see the context the scanner could not.
 *
 * @since 3.3.23
 */
class Extension_Scanner_FindingGuide
{
    /**
     * Spellings that mean the same category.
     *
     * The imported signature set carries both "Seospam" and "SEO-Spam", both
     * "Cryptominer" and "Crypto-Miner". Two spellings of one idea meant two
     * groups on the screen and, here, one of them silently missing its
     * explanation.
     *
     * @since 3.3.23
     */
    private const ALIASES = [
        'seospam'      => 'seo-spam',
        'cryptominer'  => 'crypto-miner',
        'sqli'         => 'sql-injection',
        'lfi'          => 'file-inclusion',
    ];

    /**
     * What a finding of this kind means, and what to do next.
     *
     * @param string $category The finding category or type.
     * @return array{what: string, next: string} Two sentences for the operator.
     * @since  3.3.23
     */
    public static function explain(string $category): array
    {
        $key = self::normalise($category);
        $map = self::map();

        $entry = $map[$key] ?? [
            'what' => __('Something in this record matched a rule describing known malicious code. The rule name is internal to this plugin and is shown so it can be looked up in support.', 'forge12-security'),
            'next' => __('Open the record and read the matched text below in its surrounding context. If it is your own content, mark this finding as ignored.', 'forge12-security'),
        ];

        /**
         * Filter the explanation shown for a finding category.
         *
         * @since 3.3.23
         *
         * @param array  $entry    The 'what' and 'next' sentences.
         * @param string $category The category as recorded.
         */
        return (array) apply_filters('forge12_security/scanner/finding_explanation', $entry, $category);
    }

    /**
     * What the plugin did about this finding by itself, and why.
     *
     * A report that explains at length what a backdoor is, and then says
     * nothing about whether the file was touched, reads as though it was dealt
     * with. It was not: on the alert that prompted this, the file was left
     * exactly where it was — correctly, by a rule the reader could not see.
     * Silence about a deliberate decision is the one thing a security report
     * cannot afford.
     *
     * @param string $status   The recorded status of the finding.
     * @param string $kind     'signature', 'behaviour' or 'heuristic'.
     * @param array  $settings The merged plugin settings.
     * @return array{state: string, note: string} What happened, in one sentence.
     * @since  3.3.31
     */
    public static function remediation(string $status, string $kind, array $settings): array
    {
        if ('quarantined' === $status) {
            return [
                'state' => 'quarantined',
                'note'  => __('Moved out of the document root automatically. Nothing was deleted — it can be put back.', 'forge12-security'),
            ];
        }

        if ('ignored' === $status) {
            return [
                'state' => 'ignored',
                'note'  => __('Marked as reviewed and left alone. It comes back if the file changes.', 'forge12-security'),
            ];
        }

        if (!defined('F12_SECURITY_PRO')) {
            return [
                'state' => 'reported',
                'note'  => __('Reported only. This plugin never moves or deletes a file by itself; acting on a finding is left to you.', 'forge12-security'),
            ];
        }

        // A location finding says where a file is, not what it does. Moving
        // one automatically would mean deleting a plugin's template cache on
        // the strength of its directory, so this one is always reported.
        if (in_array($kind, ['data_dir_exec', 'unpublished'], true)) {
            return [
                'state' => 'reported',
                'note'  => __('Reported only. This finding is about where the file is, not about what it contains, and that is not grounds for this plugin to move anything by itself.', 'forge12-security'),
            ];
        }

        if ('heuristic' === $kind) {
            return [
                'state' => 'reported',
                'note'  => __('Reported only, and deliberately: a heuristic says a file looks unusual, which is no grounds for touching it.', 'forge12-security'),
            ];
        }

        if ('behaviour' === $kind) {
            return empty($settings['auto_quarantine_behaviour'])
                ? [
                    'state' => 'reported',
                    'note'  => __('Reported only — the file was left where it is, because quarantine on what a file does is switched off under Settings.', 'forge12-security'),
                ]
                : [
                    'state' => 'reported',
                    'note'  => __('Reported only. Automatic quarantine is on but did not apply here: it acts on critical findings in files that belong to nothing installed and have no published original to restore instead.', 'forge12-security'),
                ];
        }

        if (empty($settings['auto_quarantine_signature'])) {
            return [
                'state' => 'reported',
                'note'  => __('Reported only — the file was left exactly where it is. Quarantine on a signature match is off by default, because a signature describes how a file is written and ordinary code is often written the same way. Switch it on under Settings if you want findings like this moved automatically.', 'forge12-security'),
            ];
        }

        return [
            'state' => 'reported',
            'note'  => __('Reported only. Automatic quarantine is on but did not apply here: it acts on critical findings in files that belong to nothing installed and have no published original to restore instead.', 'forge12-security'),
        ];
    }

    /**
     * A category name in the form the map is keyed by.
     *
     * @param string $category The raw category.
     * @return string The normalised key.
     * @since  3.3.23
     */
    public static function normalise(string $category): string
    {
        $key = strtolower(trim(str_replace([' ', '_'], '-', $category)));

        return self::ALIASES[$key] ?? $key;
    }

    /**
     * A category name fit to be read.
     *
     * @param string $category The raw category.
     * @return string A display label.
     * @since  3.3.23
     */
    public static function label(string $category): string
    {
        $key = self::normalise($category);

        return self::labels()[$key] ?? ucfirst(str_replace('-', ' ', $key));
    }

    /**
     * Whether a category has a name of its own, rather than its key in words.
     *
     * @param string $category The raw category.
     * @return bool
     * @since  3.11.6
     */
    public static function has_label(string $category): bool
    {
        return isset(self::labels()[self::normalise($category)]);
    }

    /**
     * Whether a category has an explanation of its own, rather than the generic one.
     *
     * @param string $category The raw category.
     * @return bool
     * @since  3.11.6
     */
    public static function has_explanation(string $category): bool
    {
        return isset(self::map()[self::normalise($category)]);
    }

    /**
     * The display names, keyed like the map.
     *
     * @return array<string, string>
     * @since  3.11.6
     */
    private static function labels(): array
    {
        return [
            'webshell'             => __('Web shell', 'forge12-security'),
            'backdoor'             => __('Backdoor', 'forge12-security'),
            'obfuscation'          => __('Disguised code', 'forge12-security'),
            'wordpress'            => __('WordPress abuse', 'forge12-security'),
            'crypto-miner'         => __('Crypto miner', 'forge12-security'),
            'phishing'             => __('Phishing', 'forge12-security'),
            'seo-spam'             => __('SEO spam', 'forge12-security'),
            'spam'                 => __('Spam', 'forge12-security'),
            'redirect'             => __('Hidden redirect', 'forge12-security'),
            'dropper'              => __('Downloader', 'forge12-security'),
            'fileoperation'        => __('File manipulation', 'forge12-security'),
            'network'              => __('Outbound connection', 'forge12-security'),
            'sql-injection'        => __('SQL injection', 'forge12-security'),
            'mailer'               => __('Mass mailer', 'forge12-security'),
            'infodisclosure'       => __('Information disclosure', 'forge12-security'),
            'uploader'             => __('File uploader', 'forge12-security'),
            'file-inclusion'       => __('File inclusion', 'forge12-security'),
            'deserialization'      => __('Deserialisation', 'forge12-security'),
            'code-injection'       => __('Code in stored content', 'forge12-security'),
            'script-injection'     => __('Injected script', 'forge12-security'),
            'iframe-injection'     => __('Injected iframe', 'forge12-security'),
            'blocklisted-url'      => __('Known bad address', 'forge12-security'),
            'suspicious-user'      => __('Administrator account', 'forge12-security'),
            'unexpected-capability' => __('Unexpected permissions', 'forge12-security'),
            'behaviour'            => __('Behaviour', 'forge12-security'),
            'heuristic'            => __('Unusual file', 'forge12-security'),
            'location'             => __('Wrong place for code', 'forge12-security'),
            'integrity'            => __('Not in the published package', 'forge12-security'),
        ];
    }

    /**
     * The explanations, one per category.
     *
     * Written for somebody who owns a website, not for somebody who reads
     * malware for a living. Each says what the thing does if it is real, and
     * each next step is something the reader can actually carry out.
     *
     * @return array<string, array{what: string, next: string}>
     * @since  3.3.23
     */
    private static function map(): array
    {
        return [
            'webshell' => [
                'what' => __('A web shell gives whoever planted it a command line on your server through an ordinary web address. With one, an attacker can read, change or delete anything the website can, including your database and your customers\' data.', 'forge12-security'),
                'next' => __('Treat this as urgent if the file is one you do not recognise. Restore the file from a known-good backup or delete it, then change all administrator passwords, because a shell can read whatever was stored while it was there.', 'forge12-security'),
            ],
            'backdoor' => [
                'what' => __('A backdoor is a way back in that survives you changing your password. It typically hides in a legitimate-looking file and waits for a request only its author knows how to make.', 'forge12-security'),
                'next' => __('If the file belongs to nothing installed on the site, for example in the uploads folder, delete it. If it belongs to a plugin, a theme or WordPress itself, restore the original from its author instead. That alone is not enough, because whatever let it be placed there is still open: change all administrator passwords and look at the list of administrator accounts for one you did not create.', 'forge12-security'),
            ],
            'obfuscation' => [
                'what' => __('Code written to be unreadable — encoded, reversed or assembled from fragments at the moment it runs. Some legitimate software does this to protect licensing, so this alone is a reason to look rather than a verdict.', 'forge12-security'),
                'next' => __('Check whether the file belongs to a plugin or theme you installed on purpose. If it does, this is very likely a false alarm and can be ignored; if nothing on your site claims the file, treat it as a backdoor.', 'forge12-security'),
            ],
            'evasion' => [
                'what' => __('Code that works to stay unseen: hiding an account from the user list, holding back its own output when an administrator is looking, or removing itself from the lists that would report it. Ordinary software has no reason to do any of this — it is the part of an attack that keeps the rest of it working.', 'forge12-security'),
                'next' => __('Treat this as serious even if you cannot see anything wrong with the site, because not being able to see it is what this code is for. Check the administrator accounts against a list of people you know, look at the file, and restore it from a known-good copy or remove it.', 'forge12-security'),
            ],
            'wordpress' => [
                'what' => __('Something is using a WordPress function in a way that ordinary plugins do not — creating users, changing options or writing files from a request. That is how a site gets taken over from the inside.', 'forge12-security'),
                'next' => __('Compare the file against the original from its author. If nothing published this file, remove it and then check your administrator accounts and scheduled tasks.', 'forge12-security'),
            ],
            'crypto-miner' => [
                'what' => __('Code that uses your server, or your visitors\' computers, to mine cryptocurrency for somebody else. It does not usually steal anything; it makes the site slow and expensive to run.', 'forge12-security'),
                'next' => __('Remove the file or the injected script. If it was in a page rather than a file, something with write access put it there, so look for how it got in as well.', 'forge12-security'),
            ],
            'phishing' => [
                'what' => __('A page or script built to imitate somebody else\'s login screen — a bank, a payment provider, a webmail service — and collect what visitors type into it. It is hosted on your domain, so the damage lands on your reputation.', 'forge12-security'),
                'next' => __('Remove it quickly. Hosts and browser vendors blocklist domains that serve phishing, and getting off those lists takes considerably longer than getting on them.', 'forge12-security'),
            ],
            'seo-spam' => [
                'what' => __('Links or text added to your pages to promote somebody else\'s site, usually hidden from visitors and shown only to search engines. Sites carrying it lose their search ranking, and often the owner notices the traffic loss before the spam.', 'forge12-security'),
                'next' => __('Open the record and remove the inserted text. Then check whether it was added to more than one page — this rarely happens once — and request a review in Google Search Console afterwards.', 'forge12-security'),
            ],
            'spam' => [
                'what' => __('Content posted to advertise something, typically in comments or in fields meant for something else.', 'forge12-security'),
                'next' => __('Delete the record. If there is a lot of it, the route it came in by is worth closing before deleting the rest.', 'forge12-security'),
            ],
            'redirect' => [
                'what' => __('Code that sends some of your visitors somewhere else. These are usually written to skip administrators and search engines, which is why the owner is often the last to notice — the site looks normal to you and not to your customers.', 'forge12-security'),
                'next' => __('Open the site in a private window from a phone, on mobile data, to see what a visitor sees. Then remove the code and check whether it was written into more than one place.', 'forge12-security'),
            ],
            'dropper' => [
                'what' => __('Code whose job is to fetch and install other code. It is usually small and harmless-looking, and whatever it fetched is the actual problem.', 'forge12-security'),
                'next' => __('Remove it, then scan again — what it downloaded is a separate file and is very likely still on the site.', 'forge12-security'),
            ],
            'fileoperation' => [
                'what' => __('Code that writes, moves or deletes files based on what a request asks for. That is the mechanism by which one entry point becomes many.', 'forge12-security'),
                'next' => __('Check whether the file belongs to something you installed. If not, remove it and scan again for whatever else it may have written.', 'forge12-security'),
            ],
            'network' => [
                'what' => __('Code that opens a connection out of your server to somewhere else. Plugins do this legitimately all the time; malware does it to report back or to fetch instructions.', 'forge12-security'),
                'next' => __('Look at the address in the matched text. If it belongs to a service you use, this is a false alarm and can be ignored.', 'forge12-security'),
            ],
            'sql-injection' => [
                'what' => __('An attempt to make the site run database commands that were never intended — reading tables, changing them, or creating an account. Finding the attempt stored means it reached as far as your database.', 'forge12-security'),
                'next' => __('Update everything installed, since this usually arrives through a known hole in an outdated plugin, and check your administrator accounts for one you did not create.', 'forge12-security'),
            ],
            'mailer' => [
                'what' => __('Code for sending mail in bulk from your server. Sites are broken into for this specifically: the spam goes out under your domain and your address ends up on blocklists.', 'forge12-security'),
                'next' => __('Remove it, then check whether your domain has been blocklisted — mail to your own customers may already be going to their spam folders.', 'forge12-security'),
            ],
            'infodisclosure' => [
                'what' => __('Code that reveals something about the server that should not be public — configuration, paths, database credentials. On its own it steals nothing; it is what somebody reads before the next step.', 'forge12-security'),
                'next' => __('Remove the file. If database credentials were readable, change them.', 'forge12-security'),
            ],
            'uploader' => [
                'what' => __('A form or script that accepts a file from a request and stores it on your server. Where this is not something you installed on purpose, it is how the next backdoor arrives.', 'forge12-security'),
                'next' => __('Remove it, then look through your uploads directory for PHP files — that is where whatever used it will have landed.', 'forge12-security'),
            ],
            'file-inclusion' => [
                'what' => __('Code that decides which file to load based on what a request asks for, which can be steered into loading something the author never intended.', 'forge12-security'),
                'next' => __('If this is inside a plugin or theme, update it. If nothing claims the file, remove it.', 'forge12-security'),
            ],
            'deserialization' => [
                'what' => __('Code that rebuilds PHP objects out of stored text. Fed the right text, it can be made to run code, and the stored text is often something a visitor supplied.', 'forge12-security'),
                'next' => __('Update the plugin or theme this belongs to. If nothing claims the file, remove it.', 'forge12-security'),
            ],
            'code-injection' => [
                'what' => __('Program code found where your website stores text. WordPress does not run it from there, so it cannot do anything by itself — but it is not something an editor types by accident, and it usually means whatever wrote it had access it should not have.', 'forge12-security'),
                'next' => __('Open the record and look at the marked passage. If you did not write it, remove it — and take the fact that something else could write to your content seriously.', 'forge12-security'),
            ],
            'script-injection' => [
                'what' => __('A script tag inside stored content. If it is not yours, it runs in the browser of every visitor who opens that page, and can read what they type or send them elsewhere.', 'forge12-security'),
                'next' => __('Open the record and check the marked passage. Embedded videos, analytics and chat widgets legitimately look like this, so confirm before removing — and if it is not yours, remove it and check the other pages too.', 'forge12-security'),
            ],
            'iframe-injection' => [
                'what' => __('A frame embedding another page inside yours. Legitimate for maps and videos; a classic way to serve somebody else\'s content, or malware, under your domain.', 'forge12-security'),
                'next' => __('Open the record and look at the address being embedded. If you do not recognise it, remove the frame.', 'forge12-security'),
            ],
            'blocklisted-url' => [
                'what' => __('An address stored in your site appears on a list of addresses known to distribute malware or spam.', 'forge12-security'),
                'next' => __('Open the record and look at where the link points. If you did not add it, remove it; if you did, and the site is legitimate, mark this as ignored.', 'forge12-security'),
            ],
            'suspicious-user' => [
                'what' => __('An administrator account with something unusual about it. An administrator can install code, read every order and change any page, so an account here that you did not create is the most direct route into everything the site holds.', 'forge12-security'),
                'next' => __('Open the users screen and check whether you recognise the account. If you do not, do not simply delete it — first find out how it was created, because whatever made it can make another. Change all administrator passwords either way.', 'forge12-security'),
            ],
            'unexpected-capability' => [
                'what' => __('An account with permissions its role does not normally carry — usually the ability to edit files or install plugins, held by an account that should only be able to write posts.', 'forge12-security'),
                'next' => __('Open the user and set the role back to what it should be. If nobody granted these permissions deliberately, treat it as a break-in rather than a mistake.', 'forge12-security'),
            ],
            'behaviour' => [
                'what' => __('This file was identified by what its code does rather than by how it is written — for instance creating an administrator account and then hiding it from the user list. Several such steps had to be true of one file at once for this to be reported.', 'forge12-security'),
                'next' => __('This is the strongest kind of finding this plugin produces and it very rarely misfires. If the file is not one you deliberately installed, treat the site as compromised: restore from a backup taken before it appeared, and change all administrator passwords.', 'forge12-security'),
            ],
            // File findings are stored with a status rather than the rule that
            // produced them — the rule name reaches the log and the alert, but
            // the row keeps only a verdict. These explain that verdict. Naming
            // the rule per file would need a column on the checksum table.
            'suspicious' => [
                'what' => __('This file matched a rule describing known malicious code, or its contents do not look like ordinary source. It is not part of anything published by WordPress.org, so its authorship cannot be confirmed.', 'forge12-security'),
                'next' => __('Check whether the file belongs to a plugin or theme you installed deliberately — premium plugins are not published anywhere this can verify against, and their files legitimately appear here. If nothing on your site claims it, quarantine or remove it.', 'forge12-security'),
            ],
            'modified' => [
                'what' => __('This file differs from the version its author published. Someone or something changed it after installation — an edit, a failed update, or code added to a file that was already there.', 'forge12-security'),
                'next' => __('Restoring the published original is safe: the result is byte-for-byte what the author shipped. Do that unless you deliberately edited this file, in which case move your change into a child theme or a plugin of your own, where the next update will not overwrite it.', 'forge12-security'),
            ],
            'added' => [
                'what' => __('This file sits inside a plugin, theme or WordPress itself, but is not part of what its author published. Extra files inside somebody else\'s directory are how a backdoor hides in plain sight.', 'forge12-security'),
                'next' => __('Check whether it arrived with a premium plugin or an add-on. If nothing accounts for it, remove it and look at when it appeared, because whatever placed it had write access.', 'forge12-security'),
            ],
            'missing' => [
                'what' => __('A file that WordPress, or a plugin, expects to be there is gone. Usually an incomplete update or a partial upload; occasionally malware removing something that would have exposed it.', 'forge12-security'),
                'next' => __('Reinstall the plugin, theme or WordPress version this file belongs to. That restores everything missing at once and is safer than replacing single files.', 'forge12-security'),
            ],
            'quarantined' => [
                'what' => __('This file was moved out of the document root by this plugin, so it can no longer be reached or run. Nothing has been deleted.', 'forge12-security'),
                'next' => __('If this turns out to have been the wrong call, restore it from the quarantine list. If it was right, there is nothing further to do here — but check how it got onto the site.', 'forge12-security'),
            ],
            'heuristic' => [
                'what' => __('Nothing specific matched. The file simply does not look like ordinary code — unusually dense, or with very long unbroken lines. Minified libraries and licensing code look like this too.', 'forge12-security'),
                'next' => __('This is a hint rather than a verdict, and nothing is done about it automatically. Check whether the file belongs to something you installed; if it does, ignore this.', 'forge12-security'),
            ],
            // Nothing in these two matched a rule about code. They are findings
            // about a place, and they have to say so — otherwise the screen
            // explains a location finding as though a signature had fired.
            'location' => [
                'what' => __('This is executable code in a directory that should only ever hold data — a media library, a cache, an update folder. Nothing publishes a list of what belongs in such a place, so the location is the finding: a PHP file among uploaded images is not something an upload can create. It has not necessarily been examined for what it does.', 'forge12-security'),
                'next' => __('Check whether a plugin put it there — template caches and staging tools do, and those are the usual explanation. If nothing on the site accounts for it, treat it as a way in: remove it, and find out what had write access to that directory.', 'forge12-security'),
            ],
            'integrity' => [
                'what' => __('This file sits inside a package whose author publishes a list of what it contains, and it is not on that list. The comparison is exact rather than a judgement, and no rule about malicious code was involved.', 'forge12-security'),
                'next' => __('Premium add-ons and licence files legitimately appear this way. If nothing you installed accounts for it, reinstalling the package removes it, because a reinstall writes only what the author published.', 'forge12-security'),
            ],
        ];
    }
}

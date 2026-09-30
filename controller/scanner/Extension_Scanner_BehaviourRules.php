<?php
/**
 * @package Forge12Security
 * @since   3.3.22
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Judges a file by what its code does, not by how it is written.
 *
 * The signature set describes appearances: a hex escape, a base64 blob, a call
 * to eval(). Appearances are the part of an attack the author can change for
 * free. The mu-plugin that prompted this class was caught by exactly one
 * signature — "hex escape sequence" — and writing its credentials as
 * 'sys' . '_maint' instead would have reduced that to nothing, while the
 * backdoor kept working unchanged.
 *
 * What it could not change is the sequence of things it had to do: create a
 * user, give it the administrator role, mark it so it can be found again, and
 * hook the queries that would otherwise list it. Each of those steps is
 * unremarkable alone and appears throughout ordinary plugin code. Together, in
 * one file, they do not.
 *
 * Hence a rule here is a conjunction, never a single pattern. Every rule was
 * measured against 28,362 PHP files — both installations including WordPress
 * core, WooCommerce, Jetpack, Wordfence and the themes — and the set shipped
 * here is the one that produced no match outside the malware. That measurement
 * is the reason two of the obvious formulations are not in the file: matching
 * `pre_user_query` together with any exclusion catches WooCommerce, which
 * genuinely excludes users, and matching `wp_head` plus `current_user_can`
 * catches Wordfence and Jetpack. The narrower forms below are what survived.
 *
 * @since 3.3.22
 */
class Extension_Scanner_BehaviourRules
{
    /**
     * Function names worth hiding.
     *
     * Everything here either runs code or unpacks code so that something else
     * can run it. Those are the names a dropper has to write down and would
     * rather not have read.
     *
     * @var string[]
     * @since 3.3.28
     */
    private const EXECUTION_NAMES = [
        'eval',
        'assert',
        'system',
        'exec',
        'shell_exec',
        'passthru',
        'popen',
        'proc_open',
        'pcntl_exec',
        'create_function',
        'call_user_func',
        'call_user_func_array',
        'preg_replace',
        'base64_decode',
        'gzinflate',
        'gzuncompress',
        'gzdecode',
        'str_rot13',
        'hex2bin',
        'convert_uudecode',
    ];

    /**
     * Directories that are not part of any installation.
     *
     * Writable by anything on the host and emptied by the system, which is
     * what makes them useful to a payload and useless to a plugin.
     *
     * @var string
     * @since 3.3.28
     */
    private const SCRATCH_DIRECTORIES = '#^/(?:tmp|var/tmp|dev/shm)/#';

    /**
     * Ways a payload reaches the request it is steered by.
     *
     * A decoded string naming one of these is reaching for whatever the caller
     * sent, which is how a backdoor takes its orders. `<?php` is here for the
     * other half of the same act: a payload written into a file so that a later
     * request can run it.
     *
     * @var string[]
     * @since 3.3.40
     */
    private const REQUEST_MARKERS = [
        '$_GET',
        '$_POST',
        '$_REQUEST',
        '$_COOKIE',
        '$_SERVER',
        '$_FILES',
        '<?php',
    ];

    /**
     * How many escapes in a row are read as one hidden string, in escapes.
     *
     * Not a sensitivity dial. Eight escapes is the shortest run that can carry
     * anything the decoder below looks for - `$_REQUEST` is nine characters,
     * `shell_exec` is ten - so a lower number could only add work, never a
     * finding. A bare function name shorter than that is already covered, and
     * covered better, by has_encoded_execution_name(), which searches for the
     * name's exact hex spelling rather than for a run of any escapes at all.
     *
     * @var int
     * @since 3.3.40
     */
    private const HEX_RUN_MINIMUM = 8;

    /**
     * How many chr() calls in a row are read as one hidden string.
     *
     * Four, because the shortest name worth hiding is `eval`. The rules this
     * replaced counted three and five and judged on the count alone, which is
     * how a character table came to be reported 157 times.
     *
     * @var int
     * @since 3.3.41
     */
    private const CHR_CHAIN_MINIMUM = 4;

    /**
     * Parsed rules, or null until the file has been read.
     *
     * @var array|null
     */
    private static ?array $rules = null;

    /**
     * The rules, loaded once per request.
     *
     * A rule whose patterns do not compile is dropped rather than allowed to
     * abort the scan: a typo in a data file must not stop the installation
     * being looked at.
     *
     * @return array<int, array> Validated rule definitions.
     * @since  3.3.22
     */
    public static function rules(): array
    {
        if (null !== self::$rules) {
            return self::$rules;
        }

        self::$rules = [];

        $file = dirname(__DIR__, 2) . '/data/behaviour-rules.json';

        if (!file_exists($file)) {
            return self::$rules;
        }

        $decoded = json_decode((string) file_get_contents($file), true);

        if (!is_array($decoded)) {
            return self::$rules;
        }

        foreach ($decoded as $rule) {
            if (!is_array($rule) || empty($rule['name'])) {
                continue;
            }

            if (self::patterns_compile($rule)) {
                self::$rules[] = $rule;
            }
        }

        /**
         * Filter the behaviour rules before they are applied.
         *
         * @since 3.3.22
         *
         * @param array $rules The validated rule set.
         */
        self::$rules = (array) apply_filters('forge12_security/scanner/behaviour_rules', self::$rules);

        return self::$rules;
    }

    /**
     * Forget the loaded rules.
     *
     * Only tests need this; a request never reads the file twice.
     *
     * @return void
     * @since  3.3.22
     */
    public static function reset(): void
    {
        self::$rules = null;
    }

    /**
     * Reduce the rule set to the severities a sensitivity level covers.
     *
     * Mirrors what the signature set does, so a level means the same thing
     * whichever kind of rule is doing the judging.
     *
     * @param array  $rules       The rules to filter.
     * @param string $sensitivity One of 'minimal', 'standard' or 'thorough'.
     * @return array The rules that apply at this level.
     * @since  3.3.22
     */
    public static function filter_by_sensitivity(array $rules, string $sensitivity): array
    {
        return array_values(
            array_filter(
                $rules,
                static function (array $rule) use ($sensitivity): bool {
                    // An unlabelled rule is treated as critical, so forgetting
                    // the label cannot quietly switch a rule off.
                    $severity = strtolower((string) ($rule['severity'] ?? 'critical'));

                    return self::severity_covered($severity, $sensitivity);
                }
            )
        );
    }

    /**
     * Whether a severity is looked at by a sensitivity level.
     *
     * @param string $severity    The rule severity.
     * @param string $sensitivity The configured level.
     * @return bool True when the level covers this severity.
     * @since  3.3.22
     */
    private static function severity_covered(string $severity, string $sensitivity): bool
    {
        $covered = [
            'minimal'  => ['critical'],
            'standard' => ['critical', 'high'],
            'thorough' => ['critical', 'high', 'medium'],
        ];

        $levels = $covered[$sensitivity] ?? $covered['standard'];

        return in_array($severity, $levels, true);
    }

    /**
     * Every rule that describes this file.
     *
     * Unlike the signature loop this does not stop at the first hit. A file
     * that creates an administrator, hides it from two places and injects a
     * script is four findings, and reading them together is what tells an
     * operator they are looking at a backdoor rather than an odd file.
     *
     * @param array  $rules         The rules to apply, already filtered.
     * @param string $contents      The file content.
     * @param string $relative_path Path relative to the installation root, for skip_paths.
     * @return array<int, array{name: string, category: string, severity: string, why: string}>
     * @since  3.3.22
     */
    public static function match(array $rules, string $contents, string $relative_path = ''): array
    {
        $matches = [];

        if ('' === $contents) {
            return $matches;
        }

        $relative_path = ltrim(str_replace('\\', '/', $relative_path), '/');

        foreach ($rules as $rule) {
            if (self::path_excluded($rule, $relative_path)) {
                continue;
            }

            if (!self::rule_matches($rule, $contents)) {
                continue;
            }

            $matches[] = [
                'name'     => (string) $rule['name'],
                'category' => (string) ($rule['category'] ?? 'Behaviour'),
                'severity' => strtolower((string) ($rule['severity'] ?? 'critical')),
                'why'      => (string) ($rule['why'] ?? ''),
            ];
        }

        return $matches;
    }

    /**
     * Is this rule switched off for this particular path?
     *
     * A blunt instrument, used sparingly and only where the alternative is
     * worse. The one rule that needs it describes creating an administrator
     * account in code, which is precisely what WordPress's own installer does;
     * no wording of the rule can separate the two, because they are the same
     * act. Excluding the installer by name is honest about that. Excluding a
     * whole directory would not be.
     *
     * @param array  $rule          The rule definition.
     * @param string $relative_path Normalised path relative to the installation root.
     * @return bool True when the rule must not be applied here.
     * @since  3.3.22
     */
    private static function path_excluded(array $rule, string $relative_path): bool
    {
        if (empty($rule['skip_paths']) || '' === $relative_path) {
            return false;
        }

        foreach ((array) $rule['skip_paths'] as $pattern) {
            if (is_string($pattern) && 1 === preg_match($pattern, $relative_path)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Does one rule describe this file?
     *
     * @param array  $rule     A validated rule definition.
     * @param string $contents The file content.
     * @return bool True when every condition holds.
     * @since  3.3.22
     */
    private static function rule_matches(array $rule, string $contents): bool
    {
        $conditions = 0;

        foreach ((array) ($rule['all_of'] ?? []) as $pattern) {
            $conditions++;

            if (1 !== preg_match($pattern, $contents)) {
                return false;
            }
        }

        if (isset($rule['min_matches']['pattern'], $rule['min_matches']['count'])) {
            $conditions++;

            if (preg_match_all($rule['min_matches']['pattern'], $contents) < (int) $rule['min_matches']['count']) {
                return false;
            }
        }

        // A rule with no conditions at all would match every file. That can only
        // be a mistake in the data file, and the safe reading of a mistake is
        // "says nothing", not "flags the installation".
        if (0 === $conditions) {
            return false;
        }

        if (isset($rule['requires']['check'])) {
            return self::extra_check((array) $rule['requires'], $contents, $rule);
        }

        return true;
    }

    /**
     * Conditions that a regular expression cannot express.
     *
     * These exist because the regex-only form of their rule was measured and
     * produced false positives on shipped, legitimate code — or, for the last
     * two, because the condition is a decoding and a regex cannot decode.
     *
     * @param array  $requires The requires block.
     * @param string $contents The file content.
     * @param array  $rule     The whole rule, for checks that read its patterns.
     * @return bool True when the condition holds.
     * @since  3.3.22
     */
    private static function extra_check(array $requires, string $contents, array $rule = []): bool
    {
        switch ((string) $requires['check']) {
            case 'inline_script_line':
                return self::longest_inline_script_line($contents) > (int) ($requires['min'] ?? 5000);

            case 'all_of_within':
                return self::conditions_within(
                    (array) ($rule['all_of'] ?? []),
                    $contents,
                    (int) ($requires['window'] ?? 2000)
                );

            case 'hex_define_printable':
                return self::has_printable_hex_define($contents);

            case 'encoded_execution_name':
                return self::has_encoded_execution_name($contents);

            case 'concealed_include_target':
                return self::has_concealed_include_target($contents);

            case 'hidden_string_decodes_to_code':
                return self::hidden_string_decodes_to_code($contents);
        }

        // An unknown check means this build does not understand the rule. Not
        // matching is the honest answer; matching would be a guess.
        return false;
    }

    /**
     * Do a rule's conditions describe one passage, or the whole file?
     *
     * `all_of` says nothing about where its patterns sit. For most rules that
     * is right — a file that hides an account from the user list and from the
     * REST API does so in two hooks that have no reason to be adjacent. For a
     * rule describing a single *act* it is wrong, and the measurement says how
     * wrong: creating a user, giving it the administrator role and marking it
     * with a meta key spans 126 bytes in the backdoor this rule was written
     * from, and 470 in WordPress' own installer. In Divi's Support Center it
     * spans 22,199 bytes across three unrelated methods of a 2,800-line class —
     * Divi really does create a support account and really can raise it to
     * administrator, in two places that never run together. Reported as a
     * critical backdoor on every Divi installation, which is how an operator
     * learns to stop reading the findings.
     *
     * So the rule keeps its conditions and gains a distance. What this gives up
     * is a backdoor deliberately spread wider than the window; what it buys is
     * that the rule stops describing ordinary account management. The other
     * rules in this file — the account hidden from the user list, from the REST
     * API, looked up by its marker — still speak for such a file.
     *
     * @param string[] $patterns The rule's `all_of` expressions.
     * @param string   $contents The file content.
     * @param int      $window   Largest span in bytes that still counts as one place.
     * @return bool True when one match of every pattern fits inside the window.
     * @since  3.3.34
     */
    private static function conditions_within(array $patterns, string $contents, int $window): bool
    {
        if (empty($patterns) || $window <= 0) {
            return false;
        }

        // One list of (offset, which pattern), in file order. A pattern with no
        // match at all cannot be inside any window, and rule_matches() has
        // already established that every one of them matches somewhere.
        $points = [];

        foreach (array_values($patterns) as $index => $pattern) {
            if (!preg_match_all($pattern, $contents, $found, PREG_OFFSET_CAPTURE)) {
                return false;
            }

            foreach ($found[0] as $hit) {
                $points[] = [(int) $hit[1], $index];
            }
        }

        sort($points);

        // Smallest span covering every pattern at least once: walk the right
        // edge forward, pull the left edge in as far as it will go.
        $needed = count($patterns);
        $seen = [];
        $distinct = 0;
        $left = 0;

        foreach ($points as [$position, $index]) {
            $seen[$index] = ($seen[$index] ?? 0) + 1;

            if (1 === $seen[$index]) {
                $distinct++;
            }

            while ($distinct === $needed) {
                if (($position - $points[$left][0]) <= $window) {
                    return true;
                }

                $leaving = $points[$left][1];
                $seen[$leaving]--;

                if (0 === $seen[$leaving]) {
                    $distinct--;
                }

                $left++;
            }
        }

        return false;
    }

    /**
     * The longest single line inside an inline &lt;script&gt; block.
     *
     * Separates a payload from ordinary code that also happens to withhold
     * output from administrators — Jetpack and the Maintenance plugin both do
     * that legitimately, and neither writes a hundred kilobytes on one line.
     * Blocks with a src attribute are skipped: they carry no content.
     *
     * @param string $contents The file content.
     * @return int Length in bytes, or 0 when there is no inline script.
     * @since  3.3.22
     */
    private static function longest_inline_script_line(string $contents): int
    {
        if (!preg_match_all('#<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>#is', $contents, $blocks)) {
            return 0;
        }

        $longest = 0;

        foreach ($blocks[1] as $block) {
            foreach (explode("\n", $block) as $line) {
                $length = strlen($line);

                if ($length > $longest) {
                    $longest = $length;
                }
            }
        }

        return $longest;
    }

    /**
     * Is there a define() whose hex-escaped value decodes to readable text?
     *
     * The decoding is the whole rule. Hex escapes by themselves are ordinary:
     * sodium_compat is full of them, twelve files of it, because cryptographic
     * test vectors are binary and have to be written somehow. A hex escape that
     * decodes to printable ASCII is a string someone chose to make unreadable —
     * in the case that prompted this, the login name of the account being
     * installed.
     *
     * @param string $contents The file content.
     * @return bool True when such a constant exists.
     * @since  3.3.22
     */
    private static function has_printable_hex_define(string $contents): bool
    {
        if (!preg_match_all('/\bdefine\s*\(\s*[\'"][^\'"]+[\'"]\s*,\s*"((?:\\\\x[0-9a-fA-F]{2}){4,})"/', $contents, $found)) {
            return false;
        }

        foreach ($found[1] as $literal) {
            $decoded = preg_replace_callback(
                '/\\\\x([0-9a-fA-F]{2})/',
                static function (array $hex): string {
                    return chr(hexdec($hex[1]));
                },
                $literal
            );

            if (is_string($decoded) && strlen($decoded) >= 4 && ctype_print($decoded)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Does a hex-escaped string in this file decode to code?
     *
     * This replaces a rule that counted instead of reading. "Hex escape
     * sequence" fired on ten escapes in a row, and that number was a guess.
     * Measured over 216,074 PHP files on eight uninfected installations it
     * reported 255 of them, every one a false positive, and raising the count
     * made it worse rather than better: at fifty escapes the false positives
     * fall to eighteen but the rule stops recognising every realistic payload
     * there is. The reason is visible in what survives - tcpdf, symfony's
     * unicode normaliser, sodium_compat, phpseclib. Those are data tables, and
     * a data table is long *because* it is data. Length selects for the false
     * positive and against the payload.
     *
     * What separates them is not how many escapes there are but what they say.
     * A payload is written in hex so that a human reading the file cannot see
     * the word `eval` or `$_POST`; decode it and the words come back. A crypto
     * test vector decodes to bytes that spell nothing.
     *
     * Both conditions are needed, and the measurement says why. Decoding to
     * readable text alone still reported 58 files: tcpdf writes
     * "Powered by TCPDF (www.tcpdf.org)" in hex escapes, its parser writes the
     * PDF delimiter set `()<>[]{}/%`, phpseclib's DES writes eight at-signs.
     * Legitimate code really does hide readable text this way. What it does not
     * do is hide *code*: adding the requirement that the decoded text names a
     * function that runs or unpacks something, or reaches into a superglobal,
     * took the same corpus to **zero**.
     *
     * What this gives up, and it is worth naming: a URL written in hex escapes
     * is no longer reported on that alone. It cannot be - the example above is
     * tcpdf hex-escaping its own homepage, and nothing in the string separates
     * that from an attacker's. What *loads* from such a URL is code, and code
     * is judged normally.
     *
     * @param string $contents The file content.
     * @return bool True when a hex-escaped run decodes to something executable.
     * @since  3.3.40
     */
    private static function hidden_string_decodes_to_code(string $contents): bool
    {
        foreach (self::hidden_strings($contents) as $decoded) {
            // Printable ASCII, with the whitespace a decoded statement really
            // does contain. ctype_print() would reject a newline and so reject
            // a payload of more than one line.
            if (1 !== preg_match('/^[\x20-\x7E\r\n\t]+$/', $decoded)) {
                continue;
            }

            $lowered = strtolower($decoded);

            foreach (self::EXECUTION_NAMES as $name) {
                if (false !== strpos($lowered, $name)) {
                    return true;
                }
            }

            foreach (self::REQUEST_MARKERS as $marker) {
                if (false !== strpos($decoded, $marker)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Every string in this file that was written so as not to be read.
     *
     * Two spellings, because they are the two an author reaches for and they
     * are interchangeable: `"\x65\x76\x61\x6c"` is what a double-quoted string
     * decodes by itself, and `chr(101).chr(118).chr(97).chr(108)` is what you
     * write when you would rather not have even the backslashes seen. Both are
     * gathered here so the judging above is written once and cannot drift
     * between the two.
     *
     * The chr() half replaced two rules that counted links in the chain -
     * three for one of them, five for the other - and reported 157 files
     * across 216,074 uninfected ones. What they were finding is a character
     * table: Doctrine's Inflector builds its ISO-8859-1 map out of chr(192)
     * onwards, and so does the sentiment analyser bundled with an SEO plugin.
     * Those decode to accented letters. A payload decodes to the word `eval`.
     *
     * @param string $contents The file content.
     * @return string[] The decoded strings, in the order they appear.
     * @since  3.3.41
     */
    private static function hidden_strings(string $contents): array
    {
        $decoded = [];

        if (preg_match_all('/(?:\\\\x[0-9a-fA-F]{2}){' . self::HEX_RUN_MINIMUM . ',}/', $contents, $runs)) {
            foreach ($runs[0] as $run) {
                $plain = preg_replace_callback(
                    '/\\\\x([0-9a-fA-F]{2})/',
                    static function (array $hex): string {
                        return chr(hexdec($hex[1]));
                    },
                    $run
                );

                if (is_string($plain) && '' !== $plain) {
                    $decoded[] = $plain;
                }
            }
        }

        if (preg_match_all('/(?:chr\s*\(\s*\d{1,3}\s*\)\s*\.\s*){' . (self::CHR_CHAIN_MINIMUM - 1) . ',}chr\s*\(\s*\d{1,3}\s*\)/i', $contents, $chains)) {
            foreach ($chains[0] as $chain) {
                if (!preg_match_all('/chr\s*\(\s*(\d{1,3})\s*\)/i', $chain, $codes)) {
                    continue;
                }

                $plain = '';

                foreach ($codes[1] as $code) {
                    $number = (int) $code;

                    // Anything above a byte is not a character this produces;
                    // PHP wraps it, and guessing what the author meant would
                    // be inventing evidence.
                    if ($number > 255) {
                        $plain = '';
                        break;
                    }

                    $plain .= chr($number);
                }

                if ('' !== $plain) {
                    $decoded[] = $plain;
                }
            }
        }

        return $decoded;
    }

    /**
     * Is the name of a code-execution function written in encoded form?
     *
     * The gap this closes was measured, not imagined: a dropper disguised as a
     * cache file passed all 283 signatures and the heuristic. It read
     *
     *     $fn = base64_decode("ZXZhbA==");
     *     $gz = "\x67\x7a\x69\x6e\x66\x6c\x61\x74\x65";
     *     $fn($gz($payload));
     *
     * and every signature looks for eval() and gzinflate() spelled out. The
     * rule that counted hex escapes missed it by one: it wanted ten in a row
     * and "gzinflate" is nine characters long. Lowering that count would have
     * been the wrong repair, and measuring it eventually retired the rule
     * altogether - see hidden_string_decodes_to_code() for what replaced it and
     * why counting could never have worked. What has no innocent reading is
     * the decoded value: there is no legitimate reason to write the word
     * "eval" in base64.
     *
     * So the names are encoded here rather than the file being decoded there.
     * That costs one search per spelling and cannot be confused by whatever
     * surrounds it.
     *
     * The base64 half has to start at a quote, and that restriction is the
     * whole safety of it. base64 works in three-byte groups, so a name whose
     * length divides by three — system, assert, gzinflate, create_function —
     * encodes to a padding-free block that also appears inside the base64 of
     * any longer text carrying that word at the same alignment. A base64
     * document with the word "system" in it would otherwise be reported as
     * critical and quarantined by itself, which is the worst mistake this
     * plugin can make. A constant a dropper decodes is written in quotes; one
     * that turns up mid-blob is not.
     *
     * The cost of that: base64 hidden in a heredoc, or split across a
     * concatenation, is not seen. Both are worth giving up for the above.
     *
     * @param string $contents The file content.
     * @return bool True when an execution function name appears encoded.
     * @since  3.3.28
     */
    private static function has_encoded_execution_name(string $contents): bool
    {
        // Case-sensitive, because base64 is, and padding-free so that both
        // spellings of the same constant are covered by the one pattern.
        if (1 === preg_match(self::base64_pattern(), $contents)) {
            return true;
        }

        foreach (self::EXECUTION_NAMES as $name) {
            // The escape form PHP decodes by itself inside a double-quoted
            // string. Case-insensitive, because the hex digits may be either,
            // and unanchored: these nine bytes in a row are the name whatever
            // stands next to them.
            if (false !== stripos($contents, self::hex_escaped($name))) {
                return true;
            }
        }

        return false;
    }

    /**
     * The execution names in base64, each anchored to an opening quote.
     *
     * @return string A compiled alternation over every name.
     * @since  3.3.28
     */
    private static function base64_pattern(): string
    {
        static $pattern = null;

        if (null !== $pattern) {
            return $pattern;
        }

        $encoded = array_map(
            static function (string $name): string {
                return preg_quote(rtrim(base64_encode($name), '='), '/');
            },
            self::EXECUTION_NAMES
        );

        $pattern = '/[\'"](?:' . implode('|', $encoded) . ')/';

        return $pattern;
    }

    /**
     * A name written as the hex escapes a double-quoted PHP string decodes.
     *
     * @param string $name The function name.
     * @return string The escaped spelling, e.g. \x65\x76\x61\x6c for "eval".
     * @since  3.3.28
     */
    private static function hex_escaped(string $name): string
    {
        $escaped = '';

        foreach (str_split($name) as $character) {
            $escaped .= sprintf('\\x%02x', ord($character));
        }

        return $escaped;
    }

    /**
     * Does an error-suppressed include point somewhere a payload would hide?
     *
     * From the same test run: a theme's functions.php carrying
     * `@include("/tmp/.x")`. Two things are wrong with that line and neither is
     * the include. The target is outside the installation, in a directory
     * anything on the host can write to; and the errors are suppressed, so when
     * the payload is cleaned up the site keeps running and the log stays empty.
     * A plugin including one of its own files wants the opposite of both.
     *
     * Only literal targets are read. A computed path cannot be judged from the
     * source, and guessing at one would trade this rule's precision away.
     *
     * @param string $contents The file content.
     * @return bool True when such an include exists.
     * @since  3.3.28
     */
    private static function has_concealed_include_target(string $contents): bool
    {
        $statements = [];

        // Up to the statement end rather than up to the first quote: the target
        // is regularly built by concatenation, and ABSPATH . '...' would
        // otherwise read as no literal at all.
        if (!preg_match_all('/@\s*(?:include|require)(?:_once)?\b([^;]{0,300})/i', $contents, $statements)) {
            return false;
        }

        foreach ($statements[1] as $statement) {
            $literals = [];

            if (!preg_match_all('/[\'"]([^\'"]{1,200})[\'"]/', $statement, $literals)) {
                continue;
            }

            foreach ($literals[1] as $target) {
                // Quoted text near an include is not necessarily a path. WP
                // Staging ships a regular expression *describing* an include of
                // malcare-waf.php, and the extractor above read the fragment
                //     ]*malcare-waf\.php[\
                // out of it — whose basename is ".php[", a dot-file by the test
                // below. Reported as a critical backdoor on three files across
                // two installations. A bracket, a quantifier or an anchor means
                // the literal is a pattern, and a pattern is not a target.
                if (1 === preg_match('/[\[\]{}()*+?^$|]/', $target)) {
                    continue;
                }

                $target = str_replace('\\', '/', $target);

                if (1 === preg_match(self::SCRATCH_DIRECTORIES, $target)) {
                    return true;
                }

                // A dot-prefixed name keeps the file out of a plain listing,
                // which is the only thing it buys somebody who is not hiding.
                $basename = basename($target);

                if (str_starts_with($basename, '.') && '.' !== $basename && '..' !== $basename) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Do all of a rule's patterns compile?
     *
     * @param array $rule The rule definition.
     * @return bool True when every pattern is a usable expression.
     * @since  3.3.22
     */
    private static function patterns_compile(array $rule): bool
    {
        $patterns = array_merge(
            (array) ($rule['all_of'] ?? []),
            (array) ($rule['skip_paths'] ?? [])
        );

        if (isset($rule['min_matches']['pattern'])) {
            $patterns[] = $rule['min_matches']['pattern'];
        }

        foreach ($patterns as $pattern) {
            if (!is_string($pattern) || @preg_match($pattern, '') === false) {
                return false;
            }
        }

        return true;
    }
}

<?php
/**
 * Default WAF rules covering OWASP Top 10 basics.
 *
 * Each rule contains:
 *   - rule_name   (string) Human-readable name
 *   - pattern     (string) PHP regex with delimiters
 *   - target      (string) request_uri|query_string|request_body|user_agent|all
 *   - action      (string) block
 *   - priority    (int)    Lower = checked first
 *   - rule_group  (string) default
 *   - score       (int)    Scoring weight for threshold-based blocking
 *   - category    (string) sqli|xss|rce|traversal|injection|general
 *
 * @package Forge12Security
 * @since   3.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

return [

    // -------------------------------------------------------------------------
    // SQL Injection
    // -------------------------------------------------------------------------
    [
        'rule_name'  => 'SQLi: UNION SELECT',
        'pattern'    => '/union\s+(all\s+)?select\s/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'sqli',
    ],
    [
        'rule_name'  => 'SQLi: OR 1=1 / AND 1=1',
        'pattern'    => '/\b(or|and)\s+\d+=\d+/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'sqli',
    ],
    [
        'rule_name'  => 'SQLi: Hex payload (0x)',
        'pattern'    => '/0x[0-9a-f]{8,}/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'sqli',
    ],
    [
        'rule_name'  => 'SQLi: Comment injection (--)',
        'pattern'    => '/(\%27|\')\s*(--|#|\/\*)/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 50,
        'category'   => 'sqli',
    ],
    [
        // WAITFOR DELAY is the same attack against SQL Server. WordPress does
        // not run on it, but a plugin reaching an external database does.
        'rule_name'  => 'SQLi: SLEEP / BENCHMARK timing',
        'pattern'    => '/\b(sleep|benchmark)\s*\(|\bwaitfor\s+delay\b/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'sqli',
    ],
    [
        'rule_name'  => 'SQLi: CHAR() obfuscation',
        'pattern'    => '/char\s*\(\s*\d+(\s*,\s*\d+)+\s*\)/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'sqli',
    ],
    [
        'rule_name'  => 'SQLi: CONCAT / GROUP_CONCAT',
        'pattern'    => '/\b(concat|group_concat)\s*\(/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 3,
        'rule_group' => 'default',
        'score'      => 50,
        'category'   => 'sqli',
    ],
    [
        'rule_name'  => 'SQLi: LOAD_FILE / INTO OUTFILE',
        'pattern'    => '/\b(load_file|into\s+(out|dump)file)\b/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'sqli',
    ],
    [
        'rule_name'  => 'SQLi: INFORMATION_SCHEMA access',
        'pattern'    => '/information_schema\b/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'sqli',
    ],
    [
        // A statement separator followed by a second statement. Scored full:
        // there is no honest reason for a semicolon and a SQL verb to arrive
        // in a request parameter.
        'rule_name'  => 'SQLi: Stacked query',
        'pattern'    => '/;\s*(?:select|insert|update|delete|drop|alter|create|truncate|exec|execute)(?![a-z0-9_-])/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'sqli',
    ],
    [
        // A MySQL version comment is not a comment: the server executes what
        // is inside it, which is the whole point of writing one. It has no use
        // outside an evasion attempt, so it blocks on its own. This is also
        // the form that slips past "SQLi: UNION SELECT", which needs
        // whitespace between the keywords -- /*!50000UNION*/select has none.
        'rule_name'  => 'SQLi: MySQL version comment',
        'pattern'    => '/\/\*!\d{0,6}[^\s*]{0,60}\*\//',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'sqli',
    ],
    [
        // An inline comment with no whitespace in it, used to split a keyword:
        // UNION/**/SELECT. Scored as a hint rather than proof, because
        // minified CSS and JavaScript pasted into a post look the same. The
        // bound on whitespace already keeps ordinary comments out -- a licence
        // banner or a code sample carries spaces.
        //
        // Comma and semicolon are excluded as well, since 3.7.12. Browsers ask
        // for images with "image/*,*\/*;q=0.8" in the Accept header, and to the
        // pattern without them "/*,*\/" was an empty comment: every image,
        // video and audio request matched. The tricks this rule is for carry
        // neither character.
        'rule_name'  => 'SQLi: Inline comment evasion',
        'pattern'    => '/\/\*[^\s*,;]{0,60}\*\//',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'sqli',
    ],
    [
        // The quoted form of OR 1=1, which the unquoted rule misses because it
        // requires digits on both sides: ' or '1, " and "1.
        'rule_name'  => 'SQLi: Quoted boolean test',
        'pattern'    => '/[\'"]\s*(?:or|and)\s*[\'"]?\d/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'sqli',
    ],

    // -------------------------------------------------------------------------
    // Cross-Site Scripting (XSS)
    // -------------------------------------------------------------------------
    [
        'rule_name'  => 'XSS: Script tag',
        'pattern'    => '/<\s*script[^>]*>/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'xss',
    ],
    [
        'rule_name'  => 'XSS: javascript: URI',
        'pattern'    => '/javascript\s*:/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'xss',
    ],
    [
        'rule_name'  => 'XSS: Event handler onerror / onload',
        'pattern'    => '/\bon(error|load|click|mouseover|focus|blur|submit|change|input)\s*=/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'xss',
    ],
    [
        'rule_name'  => 'XSS: SVG onload',
        'pattern'    => '/<\s*svg[^>]*\bonload\s*=/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'xss',
    ],
    [
        'rule_name'  => 'XSS: IMG onerror',
        'pattern'    => '/<\s*img[^>]*\bonerror\s*=/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'xss',
    ],
    [
        'rule_name'  => 'XSS: vbscript: URI',
        'pattern'    => '/vbscript\s*:/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'xss',
    ],
    [
        'rule_name'  => 'XSS: Expression / eval in style',
        'pattern'    => '/expression\s*\(|eval\s*\(/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'xss',
    ],

    // -------------------------------------------------------------------------
    // Remote Code Execution (RCE)
    // -------------------------------------------------------------------------
    [
        'rule_name'  => 'RCE: eval() call',
        'pattern'    => '/\beval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'rce',
    ],
    [
        'rule_name'  => 'RCE: system / exec / passthru',
        'pattern'    => '/\b(system|exec|passthru|popen|proc_open)\s*\(/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'rce',
    ],
    [
        'rule_name'  => 'RCE: shell_exec / backtick execution',
        'pattern'    => '/\bshell_exec\s*\(|`[^`]+`/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'rce',
    ],
    [
        'rule_name'  => 'RCE: base64_decode standalone',
        'pattern'    => '/\bbase64_decode\s*\(\s*[\'"][A-Za-z0-9+\/=]{40,}/i',
        'target'     => 'request_body',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'rce',
    ],
    [
        'rule_name'  => 'RCE: assert() as code exec',
        'pattern'    => '/\bassert\s*\(\s*[\'"\$]/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'rce',
    ],

    // -------------------------------------------------------------------------
    // OS Command Injection
    //
    // Carried over from the JSON rule sets the pro plugin used to load, which
    // ran outside the scoring system: every one of them blocked on its own
    // match. Here they are weighted like everything else.
    //
    // The shell separator is the sharpened form from 3.3.11. A single pipe is
    // deliberately not a separator: PHP hands cookie values over url-decoded,
    // and a WordPress session cookie reads as "admin|1785000000|aBc123" — which
    // the original pattern matched as "pipe followed by an OS command" and
    // turned into a site-wide 403.
    // -------------------------------------------------------------------------
    [
        // A downloader after a shell separator is the injection itself: it is
        // how a shell arrives on the machine. Nothing legitimate reads this
        // way, so it stands on its own.
        'rule_name'  => 'CMDi: Remote fetch after separator',
        'pattern'    => '/(?:;|&&|\|\||`|\$\()\s*(?:wget|curl|ncat)(?![a-z0-9_-])/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'rce',
    ],
    [
        // The rest of the command list is short, ordinary words — sh, ls, nc,
        // dir, cmd, php — and the `all` target includes the POST body, which
        // on this platform means post content: a code sample containing
        // "&& cmd()" is not an attack. Scored as a hint. A real injection
        // brings a second signature with it — the file it reads, the host it
        // fetches from — and that is what carries it over the threshold.
        'rule_name'  => 'CMDi: Shell command after separator',
        'pattern'    => '/(?:;|&&|\|\||`|\$\()\s*(?:cat|ls|dir|nc|bash|sh|zsh|cmd|powershell|python|perl|ruby|php)(?![a-z0-9_-])/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'rce',
    ],
    [
        // `id` is split out from the longer commands: it is two letters that
        // occur inside ordinary values, so it only counts when a separator sits
        // in front of it *and* the token ends there.
        'rule_name'  => 'CMDi: OS info discovery',
        'pattern'    => '/(?:;|&&|\|\||`|\$\()\s*(?:whoami|uname|ifconfig|ipconfig|netstat|systeminfo)(?![a-z0-9_-])|(?:;|&&|\|\||`|\$\()\s*id\s*(?:[;&|`)]|$)/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'rce',
    ],

    // -------------------------------------------------------------------------
    // Known scanners
    // -------------------------------------------------------------------------
    [
        // Scores rather than blocks, deliberately. The free tier's contract is
        // that it identifies scanner tooling and records it -- the operator
        // needs to know the site is being probed -- while the WAF stops the
        // payloads the scanner sends, which carry their own signatures. Pro's
        // request filter is what refuses these agents outright. Blocking here
        // would take that decision away from the tier that sells it, and buy
        // little: the header is one line to change.
        'rule_name'  => 'Scanner: Known vulnerability scanner user agent',
        'pattern'    => '/(?:nikto|sqlmap|nmap|masscan|acunetix|nessus|openvas|w3af|havij|commix)(?![a-z0-9])/i',
        'target'     => 'user_agent',
        'action'     => 'block',
        'priority'   => 5,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'general',
    ],

    // -------------------------------------------------------------------------
    // Path Traversal / Local File Inclusion
    // -------------------------------------------------------------------------
    [
        'rule_name'  => 'Path Traversal: ../ sequences',
        'pattern'    => '/(\.\.\/){2,}/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'traversal',
    ],
    [
        'rule_name'  => 'Path Traversal: URL-encoded ..%2f',
        'pattern'    => '/(\.\.%2f|%2e%2e%2f|%2e%2e\/){2,}/i',
        'target'     => 'request_uri',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'traversal',
    ],
    [
        'rule_name'  => 'Path Traversal: Null byte injection',
        'pattern'    => '/%00|\\x00/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'traversal',
    ],
    [
        'rule_name'  => 'Path Traversal: /etc/passwd access',
        'pattern'    => '/\/etc\/(passwd|shadow|hosts)/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'traversal',
    ],
    [
        'rule_name'  => 'Path Traversal: /proc/self access',
        'pattern'    => '/\/proc\/self\/(environ|fd|cmdline)/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'traversal',
    ],

    // -------------------------------------------------------------------------
    // PHP Code Injection / Wrapper Abuse
    // -------------------------------------------------------------------------
    [
        'rule_name'  => 'PHP: php:// stream wrapper',
        'pattern'    => '/php:\/\/(input|filter|stdin|stdout|output|memory|temp|fd)/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'injection',
    ],
    [
        'rule_name'  => 'PHP: data:// URI code execution',
        'pattern'    => '/data:\/?\/?[^,]*;base64,/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'injection',
    ],
    [
        'rule_name'  => 'PHP: expect:// wrapper',
        'pattern'    => '/expect:\/\//i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'injection',
    ],

    // -------------------------------------------------------------------------
    // File Inclusion (Remote)
    // -------------------------------------------------------------------------
    [
        'rule_name'  => 'RFI: include/require with remote URL',
        'pattern'    => '/\b(include|require)(_once)?\s*\(\s*[\'"]https?:\/\//i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'injection',
    ],
    [
        'rule_name'  => 'RFI: Remote file in query parameter',
        'pattern'    => '/(\?|&)(page|file|path|template|action|dir)=https?:\/\//i',
        'target'     => 'query_string',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'injection',
    ],

    // -------------------------------------------------------------------------
    // WordPress-Specific
    // -------------------------------------------------------------------------
    [
        'rule_name'  => 'WP: Direct wp-config.php access',
        'pattern'    => '/wp-config\.php/i',
        'target'     => 'request_uri',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'general',
    ],
    [
        'rule_name'  => 'WP: XMLRPC abuse (multicall)',
        'pattern'    => '/xmlrpc\.php.*system\.multicall/i',
        'target'     => 'all',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'general',
    ],
    [
        'rule_name'  => 'WP: User enumeration via REST API',
        'pattern'    => '/\/wp-json\/wp\/v2\/users\b/i',
        'target'     => 'request_uri',
        'action'     => 'block',
        'priority'   => 3,
        'rule_group' => 'default',
        'score'      => 50,
        'category'   => 'general',
    ],
    [
        'rule_name'  => 'WP: User enumeration via author parameter',
        'pattern'    => '/\?author=\d+/i',
        'target'     => 'request_uri',
        'action'     => 'block',
        'priority'   => 3,
        'rule_group' => 'default',
        'score'      => 50,
        'category'   => 'general',
    ],
    [
        'rule_name'  => 'WP: Debug log exposure',
        'pattern'    => '/wp-content\/debug\.log/i',
        'target'     => 'request_uri',
        'action'     => 'block',
        'priority'   => 2,
        'rule_group' => 'default',
        'score'      => 75,
        'category'   => 'general',
    ],

    // -------------------------------------------------------------------------
    // WordPress Core — wp2shell (CVE-2026-63030 + CVE-2026-60137)
    //
    // Chained, these give an unauthenticated attacker remote code execution on
    // WordPress 6.9.0–7.0.1. CVE-2026-63030 is a route-confusion flaw in the
    // REST batch endpoint: a batch request whose sub-request is itself a batch
    // desynchronises the permission check from the call that actually runs.
    // CVE-2026-60137 is the SQL injection it then reaches, through the
    // `author__not_in` parameter of WP_Query.
    //
    // These rules buy time until the core update is in. They are not a
    // replacement for it — patch to 6.8.6 / 6.9.5 / 7.0.2.
    // -------------------------------------------------------------------------
    [
        // The outer body of a legitimate batch call lists real routes
        // ("/wp/v2/posts"). A batch nested inside a batch has no honest use.
        // The optional backslashes are not decoration: json_encode() escapes
        // forward slashes by default, so the path arrives as "\/batch\/v1".
        'rule_name'  => 'WP: REST batch route confusion (CVE-2026-63030)',
        'pattern'    => '/"path"\s*:\s*"[^"]{0,40}?\\\\?\/batch\\\\?\/v1/i',
        'target'     => 'json_body',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'rce',
    ],
    [
        // author__not_in legitimately carries author IDs and nothing else, so a
        // SQL keyword or a quote next to it is the injection attempt itself.
        // Deliberately matched against the query string rather than `all`:
        // `all` glues the URI, headers and cookies together with spaces, and
        // the bracket in an ordinary browser User-Agent would then sit close
        // enough behind a legitimate author__not_in[]=1 to score as a hit.
        // The keywords are guarded with a lookbehind instead of \b because a
        // percent-encoded payload glues them to a digit — in "%28SELECT" there
        // is no word boundary in front of SELECT, and \b would miss it.
        'rule_name'  => 'WP: SQLi via author__not_in (CVE-2026-60137)',
        'pattern'    => '/author__not_in[^&]{0,200}?((?<![a-z])(select|union|sleep|benchmark)\b|case(?:[\s+]|%20)+when\b|[\'"()])/i',
        'target'     => 'query_string',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'sqli',
    ],
    [
        // Same signature against the JSON body, which is where the batch
        // variant of the attack carries it.
        'rule_name'  => 'WP: SQLi via author__not_in in JSON body (CVE-2026-60137)',
        'pattern'    => '/author__not_in[^,}]{0,200}?((?<![a-z])(select|union|sleep|benchmark)\b|case(?:[\s+]|%20)+when\b|[()])/i',
        'target'     => 'json_body',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'sqli',
    ],

    // -------------------------------------------------------------------------
    // Known implant control channels
    // -------------------------------------------------------------------------
    [
        // The SEO-parasite loader found on a live installation reads
        //     $_GET['action'] === 'build'  +  header X-Code-API-Key
        // from an mu-plugin, ahead of everything, and on a match downloads and
        // writes whatever its panel returns — with no path check on where it
        // writes. The key is hardcoded in the implant, so anyone who obtains a
        // copy can deploy code to every site carrying it.
        //
        // The header is the half worth matching. "action=build" alone is
        // ordinary — admin-ajax carries an action on nearly every request, and
        // a rule on that would block the dashboard, which this WAF has done
        // before. This header name appears in no client, library or plugin.
        'rule_name'  => 'Implant: parasite loader deploy header',
        'pattern'    => '/HTTP_X_CODE_API_KEY/i',
        'target'     => 'headers',
        'action'     => 'block',
        'priority'   => 1,
        'rule_group' => 'default',
        'score'      => 100,
        'category'   => 'rce',
    ],
];

<?php
/**
 * @package Forge12Security
 * @since   3.4.7
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * The page a visitor sees when the firewall turns them away.
 *
 * There were two copies of this, one in the IP block extension and one in the
 * WAF, and both did the same thing wrong. Each built a complete HTML document
 * and handed it to wp_die() through wp_kses_post().
 *
 * Both halves of that are broken. wp_kses removes a <style> tag but keeps its
 * text, so the stylesheet was printed to the visitor as prose — a customer sent
 * in a screenshot of a page that opened with "* { margin: 0; padding: 0;
 * box-sizing: border-box; }". And wp_die()'s default handler writes its own
 * doctype, head and stylesheet around whatever it is given, so what arrived was
 * a document nested inside another document, styled by WordPress rather than by
 * us.
 *
 * This is the one renderer both use now. It keeps wp_die() — other plugins hook
 * it, and the test harness turns it into an exception rather than ending the
 * process — but replaces the handler for the single call, which is the way
 * WordPress offers for exactly this.
 *
 * Not covered here: the standalone loader in Extension_Firewall_ExtendedProtection.
 * That file runs as auto_prepend_file, before WordPress exists, so it has
 * neither wp_die() nor __() and has to keep its own markup.
 *
 * @since 3.4.7
 */
final class BlockPage
{
    /**
     * Send a block page and end the request.
     *
     * @param int    $status  HTTP status code, 403 or 429.
     * @param string $heading Headline, already translated, unescaped.
     * @param string $intro   One sentence of explanation, already translated, unescaped.
     * @param string $reason  Why this request was refused. Empty to omit the box.
     * @param array  $unblock Optional pointer for a refused person: 'text', 'code', 'url', 'label' (all unescaped, already
     *                        translated). Empty to omit. The address is a link for the person to follow, never loaded by the page.
     * @return void
     * @since  3.4.7
     */
    public static function render(int $status, string $heading, string $intro, string $reason = '', array $unblock = []): void
    {
        if (!headers_sent()) {
            status_header($status);
            nocache_headers();
            header('Content-Type: text/html; charset=' . get_bloginfo('charset'));
        }

        $document = self::finalize(self::document($status, $heading, $intro, $reason, $unblock), $status, $reason);

        $handler = static function () use ($document): callable {
            return static function ($message, $title, $args) use ($document): void {
                // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- self::finalize(): either self::document(), every inserted value escaped there, or a filtered replacement that went through wp_kses() with BlockPage::allowed_html().
                echo $document;

                // Core's own handlers check this before ending the request, and
                // a handler that ignores it turns wp_die( …, ['exit' => false] )
                // into a process that stops anyway.
                if (!is_array($args) || !isset($args['exit']) || $args['exit']) {
                    die();
                }
            };
        };

        // Priority 5, deliberately below the default 10. Whoever filters last
        // wins, so this hands the final say to anything registered normally —
        // including the WordPress test harness, which swaps in a handler that
        // throws instead of ending the process. At a higher priority this
        // handler wins there too, echoes the page and calls die(), and the test
        // run stops in the middle with the document printed to stdout. It cost
        // one run to find that out.
        add_filter('wp_die_handler', $handler, 5);

        try {
            // A JSON or AJAX request never reaches this filter — wp_die() picks
            // a different handler for those, and a machine caller is better
            // served by the error object it expects than by our page.
            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $status is an int parameter and is sent as a status code, not printed.
            wp_die('', '', ['response' => $status]);
        } finally {
            // wp_die() normally ends the process, so this looks redundant. It is
            // not: where wp_die() throws instead, a filter left registered would
            // hijack every wp_die() for the rest of the run.
            remove_filter('wp_die_handler', $handler, 5);
        }
    }

    /**
     * Run the block page filter and make whatever comes back safe to send.
     *
     * The document this class builds escapes every value it inserts and goes
     * out as it is. A replacement from the filter is someone else's HTML: it
     * goes through wp_kses() with allowed_html(), which keeps a styled page of
     * text and links and drops scripts, frames, forms and anything that would
     * load from another address (images, stylesheets, fonts) — a refused
     * visitor's browser must not be sent to a third party.
     *
     * @param string $document The document from self::document().
     * @param int    $status   The HTTP status code being sent.
     * @param string $reason   Why the request was refused, unescaped.
     * @return string The document to send.
     */
    public static function finalize(string $document, int $status, string $reason): string
    {
        /**
         * Filters the finished block page before it is sent.
         *
         * The whole document, ready to go out. Replacing it replaces the page —
         * which is what an add-on wanting the operator's own branding here has
         * to be able to do without a second copy of this class. A replacement
         * is filtered through wp_kses() (see BlockPage::allowed_html()).
         *
         * @param string $document The complete HTML document.
         * @param int    $status   The HTTP status code being sent.
         * @param string $reason   Why the request was refused, unescaped.
         * @since 3.4.7
         */
        $filtered = (string) apply_filters('forge12_security/firewall/block_page', $document, $status, $reason);

        if ($filtered === $document) {
            return $document;
        }

        $body = (string) preg_replace('/^\s*<!DOCTYPE[^>]*>/i', '', $filtered);
        // wp_kses() drops a disallowed tag but keeps what is between its
        // tags; for these elements that is code, not text for the page.
        $body = (string) preg_replace('/<(script|iframe|object|embed|noscript|template|svg|math)\b[^>]*>.*?<\/\1\s*>/is', '', $body);
        $safe = wp_kses($body, self::allowed_html());

        // A stylesheet may load from elsewhere too: @import and url() go.
        $safe = (string) preg_replace_callback(
            '/(<style\b[^>]*>)(.*?)(<\/style>)/is',
            static function (array $m): string {
                $css = (string) preg_replace('/@import\b[^;]*;?/i', '', $m[2]);
                $css = (string) preg_replace('/url\s*\([^)]*\)/i', 'none', $css);
                return $m[1] . $css . $m[3];
            },
            $safe
        );

        return '<!DOCTYPE html>' . $safe;
    }

    /**
     * What a replaced block page may contain.
     *
     * @return array<string,array<string,bool>> wp_kses() allowed list.
     */
    public static function allowed_html(): array
    {
        $common = ['class' => true, 'id' => true, 'lang' => true, 'dir' => true, 'aria-hidden' => true, 'role' => true];

        return [
            'html'   => ['lang' => true, 'dir' => true],
            'head'   => [],
            'meta'   => ['charset' => true, 'name' => true, 'content' => true],
            'title'  => [],
            'style'  => [],
            'body'   => $common,
            'main'   => $common,
            'header' => $common,
            'footer' => $common,
            'section' => $common,
            'div'    => $common,
            'span'   => $common,
            'h1'     => $common,
            'h2'     => $common,
            'h3'     => $common,
            'p'      => $common,
            'strong' => [],
            'em'     => [],
            'code'   => $common,
            'br'     => [],
            'ul'     => $common,
            'ol'     => $common,
            'li'     => $common,
            'a'      => ['href' => true, 'rel' => true, 'class' => true, 'target' => true],
        ];
    }

    /**
     * Compose the document. Every inserted value is escaped here.
     *
     * @param int    $status  HTTP status code.
     * @param string $heading Headline, unescaped.
     * @param string $intro   Explanation, unescaped.
     * @param string $reason  Refusal reason, unescaped. Empty to omit.
     * @param array  $unblock Pointer for a refused person (see render()). Empty to omit.
     * @return string The finished HTML document.
     * @since  3.4.7
     */
    private static function document(int $status, string $heading, string $intro, string $reason, array $unblock = []): string
    {
        $lang = str_replace('_', '-', (string) get_bloginfo('language'));
        $site_name = (string) get_bloginfo('name');

        $title = sprintf(
            /* translators: 1: HTTP status code, 2: short reason such as "Access denied" */
            _x('%1$d – %2$s', 'browser title of the block page', 'forge12-security'),
            $status,
            $heading
        );

        // A complete document, not a page in a theme: the request is being
        // refused on plugins_loaded, before WordPress has a front end, and
        // nothing comes after this but exit(). The stylesheet stays inside the
        // page rather than in a file, so a refused visitor is not sent back
        // for a second request.
        $html = '<!DOCTYPE html>'
            . '<html lang="' . esc_attr('' !== $lang ? $lang : 'en') . '">'
            . '<head>'
            . '<meta charset="' . esc_attr(get_bloginfo('charset')) . '">'
            . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
            . '<meta name="robots" content="noindex, nofollow">'
            . '<title>' . esc_html($title) . '</title>'
            . self::stylesheet()
            . '</head>'
            . '<body>'
            . '<main class="container">'
            . '<div class="icon" aria-hidden="true">&#128737;</div>'
            . '<h1>' . esc_html($heading) . '</h1>'
            . '<p>' . esc_html($intro) . '</p>';

        if ('' !== trim($reason)) {
            $html .= '<div class="reason">' . esc_html($reason) . '</div>';
        }

        if (self::unblock_is_usable($unblock)) {
            $html .= '<div class="unblock">'
                . '<p>' . esc_html((string) $unblock['text']) . '</p>'
                . '<p><code>' . esc_html((string) $unblock['code']) . '</code></p>'
                . '<p><a href="' . esc_url((string) $unblock['url'], ['https']) . '" rel="noopener noreferrer">' . esc_html((string) $unblock['label']) . '</a></p>'
                . '</div>';
        }

        if ('' !== $site_name) {
            $html .= '<div class="footer">' . esc_html(sprintf(
                /* translators: %s: name of this website */
                __('Protected by %s', 'forge12-security'),
                $site_name
            )) . '</div>';
        }

        return $html . '</main></body></html>';
    }

    /**
     * Whether the pointer has everything it needs: text, code, an https address and a label.
     *
     * @param array $unblock The pointer.
     * @return bool
     */
    private static function unblock_is_usable(array $unblock): bool
    {
        foreach (['text', 'code', 'url', 'label'] as $key) {
            if (!isset($unblock[$key]) || !is_string($unblock[$key]) || '' === trim($unblock[$key])) {
                return false;
            }
        }

        return 0 === strpos($unblock['url'], 'https://');
    }

    /**
     * The stylesheet as WordPress prints it: a registered handle with the CSS
     * attached inline.
     *
     * Through the methods of the style registry rather than wp_register_style(),
     * wp_add_inline_style() and wp_print_styles(), which do the same through
     * it. Those wrappers report any call before init as _doing_it_wrong, and
     * the firewall refuses requests on plugins_loaded, so with WP_DEBUG on the
     * notice would be printed in front of the doctype.
     *
     * The handle has no source file. What comes out is one style element
     * holding the CSS below, and filters such as style_loader_tag see it the
     * way they see every other stylesheet.
     *
     * @return string The style element.
     * @since  3.7.11
     */
    private static function stylesheet(): string
    {
        $handle = 'forge12-security-block-page';
        $styles = wp_styles();

        if (!$styles->query($handle, 'registered')) {
            $styles->add($handle, false, [], F12_SECURITY_VERSION);
            $styles->add_inline_style($handle, self::styles());
        }

        // The registry prints a handle once per process. A second block page
        // in the same process, as in the test run, still needs its own copy.
        $styles->done = array_diff($styles->done, [$handle]);

        ob_start();
        $styles->do_items([$handle]);

        return (string) ob_get_clean();
    }

    /**
     * The stylesheet, kept apart so the document above stays readable.
     *
     * Self-contained by rule: this page is served to anonymous visitors, and
     * nothing this plugin ships may make a browser contact a foreign domain.
     * No font import, no icon set — the shield is a character.
     *
     * @return string CSS, without the surrounding tag.
     * @since  3.4.7
     */
    private static function styles(): string
    {
        return '*{margin:0;padding:0;box-sizing:border-box}'
            . 'body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;'
            . 'background:#f0f2f5;color:#1d2327;display:flex;align-items:center;'
            . 'justify-content:center;min-height:100vh;padding:24px}'
            . '.container{background:#fff;border-radius:12px;padding:48px;max-width:500px;'
            . 'text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.08)}'
            . '.icon{font-size:48px;margin-bottom:16px;line-height:1}'
            . 'h1{color:#1d2327;font-size:24px;margin-bottom:8px}'
            . 'p{color:#646970;font-size:15px;line-height:1.5;margin-bottom:16px}'
            . '.reason{background:#fef2f2;color:#b32d2e;padding:12px 16px;border-radius:8px;font-size:14px;overflow-wrap:anywhere}'
            . '.unblock{margin-top:20px;padding-top:16px;border-top:1px solid #dcdcde}'
            . '.unblock code{display:inline-block;max-width:100%;overflow-wrap:anywhere;background:#f6f7f7;padding:8px 12px;border-radius:6px;font-size:12px;color:#1d2327}'
            . '.unblock a{color:#2271b1}'
            . '.footer{margin-top:24px;font-size:13px;color:#646970}'
            . '@media (max-width:480px){body{padding:12px}.container{padding:24px}}'
            . '@media (prefers-color-scheme:dark){'
            . 'body{background:#1d2327;color:#f0f0f1}'
            . '.container{background:#2c3338;box-shadow:none}'
            . 'h1{color:#f0f0f1}'
            . 'p{color:#c3c4c7}'
            . '.reason{background:#3c2325;color:#f86368}'
            . '.unblock{border-top-color:#50575e}'
            . '.unblock code{background:#1d2327;color:#f0f0f1}'
            . '.unblock a{color:#72aee6}'
            . '.footer{color:#c3c4c7}'
            . '}';
    }
}

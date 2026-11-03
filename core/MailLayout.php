<?php
/**
 * The building blocks of the plugin's HTML mails.
 *
 * @package Forge12Security
 * @since   3.11.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * Tables and inline styles, nothing else.
 *
 * Mail programs and the preview panes of help desks take away what a web page
 * relies on: they ignore padding, width and centring on a `div`, they drop a
 * `style` element, and some turn a `display:inline-block` link into plain text.
 * The first weekly report was built from `div`s and arrived without any margin,
 * with its figures stretched across the page. Everything here is a table with
 * `cellpadding`, a `bgcolor` next to every background colour, a fixed width of
 * 600 pixels and the colour of every text written on the element itself.
 *
 * Every text handed in is escaped here, so a caller passes plain text. A value
 * that comes from the log (a user name, a path, a rule name) is attacker
 * chosen and must never be able to start a tag.
 */
final class MailLayout
{
    /** Width of the mail in pixels. */
    public const WIDTH = 600;

    private const FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";

    private const INK = '#1d2327';

    private const MUTED = '#646970';

    private const BRAND = '#1e3a5f';

    /**
     * The whole message around the body.
     *
     * @param array{name: string, logo_url: string, footer: string} $brand    Sender, optional logo, closing line.
     * @param string                                                 $title    Headline.
     * @param string                                                 $subtitle One line under it, plain text.
     * @param string                                                 $content  Body, built from the methods below.
     * @param string                                                 $unsub    Unsubscribe URL, or ''.
     * @param string                                                 $unsub_label Text of that link.
     * @return string
     */
    public static function page(array $brand, string $title, string $subtitle, string $content, string $unsub = '', string $unsub_label = ''): string
    {
        $logo = '' === $brand['logo_url']
            ? ''
            : '<img src="' . esc_url($brand['logo_url']) . '" alt="' . esc_attr($brand['name']) . '" height="40" style="display:block;border:0;max-height:40px;max-width:220px;margin:0 0 8px 0;">';

        $footer = '<span style="color:#8c8f94;">' . esc_html($brand['footer']) . '</span>';

        if ('' !== $unsub) {
            $footer .= '<br><a href="' . esc_url($unsub) . '" style="color:#646970;text-decoration:underline;">' . esc_html($unsub_label) . '</a>';
        }

        $w = (string) self::WIDTH;

        return '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html($title) . '</title></head>'
            . '<body style="margin:0;padding:0;background-color:#f0f2f5;" bgcolor="#f0f2f5">'
            . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#f0f2f5" style="background-color:#f0f2f5;"><tr><td align="center" style="padding:20px 10px;">'
            . '<table role="presentation" width="' . $w . '" cellpadding="0" cellspacing="0" border="0" bgcolor="#ffffff" style="width:100%;max-width:' . $w . 'px;background-color:#ffffff;border:1px solid #e0e3e7;">'
            . '<tr><td bgcolor="' . self::BRAND . '" style="background-color:' . self::BRAND . ';padding:22px 28px;font-family:' . self::FONT . ';color:#ffffff;">'
            . $logo
            . '<div style="font-size:13px;line-height:18px;color:#c9d6e6;">' . esc_html($brand['name']) . '</div>'
            . '<div style="font-size:22px;line-height:28px;font-weight:bold;color:#ffffff;padding-top:4px;">' . esc_html($title) . '</div>'
            . ('' !== $subtitle ? '<div style="font-size:13px;line-height:18px;color:#c9d6e6;padding-top:6px;">' . esc_html($subtitle) . '</div>' : '')
            . '</td></tr>'
            . '<tr><td style="padding:24px 28px 8px 28px;font-family:' . self::FONT . ';font-size:14px;line-height:21px;color:' . self::INK . ';">' . $content . '</td></tr>'
            . '<tr><td align="center" style="padding:18px 28px 24px 28px;border-top:1px solid #eceef0;font-family:' . self::FONT . ';font-size:12px;line-height:18px;color:#8c8f94;">' . $footer . '</td></tr>'
            . '</table></td></tr></table></body></html>';
    }

    /**
     * A section heading.
     *
     * @param string $text Plain text.
     * @return string
     */
    public static function heading(string $text): string
    {
        return '<div style="font-family:' . self::FONT . ';font-size:16px;line-height:22px;font-weight:bold;color:' . self::INK . ';padding:22px 0 8px 0;">' . esc_html($text) . '</div>';
    }

    /**
     * A paragraph.
     *
     * @param string $text  Plain text.
     * @param bool   $muted Grey and small, for notes.
     * @return string
     */
    public static function paragraph(string $text, bool $muted = false): string
    {
        $style = $muted
            ? 'font-size:12px;line-height:18px;color:' . self::MUTED . ';'
            : 'font-size:14px;line-height:21px;color:' . self::INK . ';';

        return '<div style="font-family:' . self::FONT . ';' . $style . 'padding:6px 0;">' . esc_html($text) . '</div>';
    }

    /**
     * Figures in boxes, two to a row.
     *
     * @param array<string, int|string> $figures Label => value.
     * @return string
     */
    public static function tiles(array $figures): string
    {
        $cells = [];

        foreach ($figures as $label => $value) {
            $cells[] = '<td width="50%" valign="top">'
                . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#f6f7f7" style="background-color:#f6f7f7;border:1px solid #e6e8ea;"><tr><td align="center" style="padding:14px 8px;font-family:' . self::FONT . ';">'
                . '<div style="font-size:28px;line-height:32px;font-weight:bold;color:' . self::BRAND . ';">' . esc_html((string) $value) . '</div>'
                . '<div style="font-size:12px;line-height:16px;color:' . self::MUTED . ';padding-top:2px;">' . esc_html((string) $label) . '</div>'
                . '</td></tr></table></td>';
        }

        $rows = '';

        foreach (array_chunk($cells, 2) as $pair) {
            if (1 === count($pair)) {
                $pair[] = '<td width="50%"></td>';
            }

            $rows .= '<tr>' . implode('', $pair) . '</tr>';
        }

        return '<table role="presentation" width="100%" cellpadding="0" cellspacing="8" border="0">' . $rows . '</table>';
    }

    /**
     * A table with a header row.
     *
     * @param string[]             $headers Column titles, plain text.
     * @param array<int, string[]> $rows    Cells as plain text.
     * @param array<int, string>   $align   'left' or 'right' per column; the first is left by default.
     * @param array<int, bool>     $mono    Whether a column is set in a monospace face.
     * @return string
     */
    public static function table(array $headers, array $rows, array $align = [], array $mono = []): string
    {
        $th = '';

        foreach ($headers as $i => $title) {
            $th .= '<td align="' . esc_attr($align[$i] ?? 'left') . '" bgcolor="#f0f2f5" style="background-color:#f0f2f5;padding:8px 10px;font-family:' . self::FONT . ';font-size:12px;line-height:16px;font-weight:bold;color:' . self::MUTED . ';border-bottom:1px solid #dcdcde;">' . esc_html((string) $title) . '</td>';
        }

        $body = '';

        foreach ($rows as $row) {
            $body .= '<tr>';

            foreach ($row as $i => $cell) {
                $face = !empty($mono[$i]) ? "font-family:Consolas,Menlo,'Courier New',monospace;" : 'font-family:' . self::FONT . ';';
                $body .= '<td align="' . esc_attr($align[$i] ?? 'left') . '" valign="top" style="padding:8px 10px;' . $face . 'font-size:13px;line-height:18px;color:' . self::INK . ';border-bottom:1px solid #eceef0;word-break:break-all;">' . esc_html((string) $cell) . '</td>';
            }

            $body .= '</tr>';
        }

        return '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border:1px solid #e6e8ea;"><tr>' . $th . '</tr>' . $body . '</table>';
    }

    /**
     * A call to action. A table cell with a background, because a link styled as a box is not one in every program.
     *
     * @param string $url   Where it leads.
     * @param string $label Plain text.
     * @return string
     */
    public static function button(string $url, string $label): string
    {
        return '<table role="presentation" align="center" cellpadding="0" cellspacing="0" border="0" style="margin:22px auto 14px auto;"><tr>'
            . '<td align="center" bgcolor="#2271b1" style="background-color:#2271b1;padding:11px 26px;">'
            . '<a href="' . esc_url($url) . '" style="font-family:' . self::FONT . ';font-size:14px;line-height:20px;font-weight:bold;color:#ffffff;text-decoration:none;display:inline-block;">' . esc_html($label) . '</a>'
            . '</td></tr></table>';
    }

    /**
     * A highlighted note.
     *
     * @param string $title Bold first line, plain text.
     * @param string $text  Plain text.
     * @param string $kind  'critical' (red) or 'info' (blue).
     * @return string
     */
    public static function notice(string $title, string $text, string $kind = 'info'): string
    {
        $red   = 'critical' === $kind;
        $bg    = $red ? '#fcf0f1' : '#f0f6fc';
        $bar   = $red ? '#d63638' : '#2271b1';
        $color = $red ? '#8a2424' : '#1d4a73';

        return '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 16px 0;"><tr>'
            . '<td width="4" bgcolor="' . $bar . '" style="background-color:' . $bar . ';font-size:0;line-height:0;">&nbsp;</td>'
            . '<td bgcolor="' . $bg . '" style="background-color:' . $bg . ';padding:12px 16px;font-family:' . self::FONT . ';">'
            . '<div style="font-size:14px;line-height:20px;font-weight:bold;color:' . $color . ';">' . esc_html($title) . '</div>'
            . ('' !== $text ? '<div style="font-size:13px;line-height:19px;color:#50575e;padding-top:4px;">' . esc_html($text) . '</div>' : '')
            . '</td></tr></table>';
    }

    /**
     * Whose mail this is, and who says so at the bottom.
     *
     * An agency sends these to its own customers, and a message headed with the name of a plugin they have
     * never heard of is one they have to explain. The paid add-on can put its operator's name, logo and
     * closing line here instead. Kept deliberately small: a name, a picture, one sentence.
     *
     * @return array{name: string, logo_url: string, footer: string}
     */
    public static function brand(): array
    {
        $defaults = [
            'name'     => 'Forge12 Security',
            'logo_url' => '',
            'footer'   => __('This is an automated message from Forge12 Security.', 'forge12-security'),
        ];

        /**
         * The sender the plugin's mails present themselves as.
         *
         * @param array $branding name, logo_url and footer.
         * @since 3.4.4
         */
        $branding = apply_filters('forge12_security/report/branding', $defaults);

        if (!is_array($branding)) {
            return $defaults;
        }

        $branding = array_merge($defaults, $branding);

        // A logo is put into an <img src> in a mail. Anything that is not a plain http(s) URL is dropped.
        $logo = esc_url_raw((string) $branding['logo_url']);

        if ('' !== $logo && !preg_match('#^https?://#i', $logo)) {
            $logo = '';
        }

        return [
            'name'     => trim((string) $branding['name']) !== '' ? (string) $branding['name'] : $defaults['name'],
            'logo_url' => $logo,
            'footer'   => trim((string) $branding['footer']) !== '' ? (string) $branding['footer'] : $defaults['footer'],
        ];
    }}

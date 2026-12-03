<?php
/**
 * The page of the challenge: the automatic check and the tasks beside it.
 *
 * @package Forge12Security
 * @since   3.10.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) { exit; }

/**
 * Prints the page only. Status code and the end of the request belong to the caller.
 *
 * The automatic check (proof of work in the script) runs on its own and sends
 * the visitor on. The tasks are for whoever the script cannot carry: without
 * JavaScript every task is on the page, one below the other, each with its own
 * button; with JavaScript a choice shows one at a time without reloading.
 * Nothing is set in the browser and nothing leaves this site.
 */
final class Challenge_Page
{
    private const STYLE_HANDLE = 'forge12-security-challenge-page';

    private const POW_HANDLE = 'forge12-security-challenge';

    private const SCRIPT_HANDLE = 'forge12-security-challenge-tasks';

    /**
     * Print the page.
     *
     * @param bool $wrong   True when the last answer was wrong; the page says so.
     * @param bool $expired True when the last task had run out of time; the page says that instead.
     * @return void
     */
    public static function render(bool $wrong = false, bool $expired = false): void
    {
        $locale  = (string) get_bloginfo('language');
        $lang    = str_replace('_', '-', $locale);
        $charset = (string) get_bloginfo('charset');
        $site    = (string) get_bloginfo('name');
        $seed    = SilentShield_Challenge::seed();
        $action  = self::form_action();
        $style   = self::style_tag();
        $script  = self::script_tag();
        $fields  = [
            'seed'   => SilentShield_Challenge::FIELD_SEED,
            'nonce'  => SilentShield_Challenge::FIELD_NONCE,
            'token'  => Challenge_Tasks::FIELD_TOKEN,
            'answer' => Challenge_Tasks::FIELD_ANSWER,
        ];

        $tasks = [];

        foreach (Challenge_Tasks::forms($locale) as $form) {
            $task = Challenge_Tasks::issue($form, $locale);

            if (null !== $task) {
                $tasks[] = $task;
            }
        }

        include F12_SECURITY_DIR . 'controller/firewall/partials/challenge-page.php';
    }

    /**
     * The URL the forms post back to: the page that was asked for.
     *
     * @return string Unescaped path on this site.
     */
    private static function form_action(): string
    {
        $uri = RequestInput::uri();

        return str_starts_with($uri, '/') && !str_starts_with($uri, '//') && !str_starts_with($uri, '/\\') ? $uri : home_url('/');
    }

    private static function style_tag(): string
    {
        $styles = wp_styles();

        if (!$styles->query(self::STYLE_HANDLE, 'registered')) {
            $styles->add(self::STYLE_HANDLE, false, [], F12_SECURITY_VERSION);
            $styles->add_inline_style(self::STYLE_HANDLE, self::styles());
        }

        $styles->done = array_diff($styles->done, [self::STYLE_HANDLE]);

        ob_start();
        $styles->do_items([self::STYLE_HANDLE]);

        return (string) ob_get_clean();
    }

    /**
     * Both scripts, through the script registry: the automatic check and the task switch.
     */
    private static function script_tag(): string
    {
        $scripts = wp_scripts();

        if (!$scripts->query(self::POW_HANDLE, 'registered')) {
            $scripts->add(self::POW_HANDLE, F12_SECURITY_URL . 'assets/silentshield-challenge.js', [], F12_SECURITY_VERSION);
        }

        if (!$scripts->query(self::SCRIPT_HANDLE, 'registered')) {
            // Loaded first, so the switch can tell the automatic check that a person is answering.
            $scripts->add(self::SCRIPT_HANDLE, F12_SECURITY_URL . 'assets/challenge-tasks.js', [], F12_SECURITY_VERSION);
        }

        $scripts->done = array_diff($scripts->done, [self::POW_HANDLE, self::SCRIPT_HANDLE]);

        ob_start();
        $scripts->do_items([self::SCRIPT_HANDLE, self::POW_HANDLE]);

        return (string) ob_get_clean();
    }

    private static function styles(): string
    {
        return '*{margin:0;padding:0;box-sizing:border-box}'
            . 'body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;'
            . 'background:#f0f2f5;color:#1d2327;display:flex;align-items:center;'
            . 'justify-content:center;min-height:100vh;padding:24px}'
            . 'main{background:#fff;border-radius:12px;padding:40px;max-width:560px;width:100%;box-shadow:0 1px 3px rgba(0,0,0,.08)}'
            . 'h1{font-size:24px;margin-bottom:12px}h2{font-size:18px;margin:0 0 8px}'
            . 'p,li{font-size:16px;line-height:1.5;margin-bottom:12px;color:#1d2327}'
            . '.hint{font-size:14px;color:#50575e;margin-bottom:6px}'
            . 'fieldset{border:0;margin:0 0 16px;padding:0}legend{font-weight:600;margin-bottom:8px}'
            . '.choice{display:flex;flex-wrap:wrap;gap:8px 20px}'
            . '.choice label{display:inline-flex;align-items:center;gap:8px;min-height:44px;font-weight:400;margin:0}'
            . '.choice input{width:24px;height:24px}'
            . '.task{border-top:1px solid #c3c4c7;padding-top:16px;margin-top:16px}'
            . '.task[hidden]{display:none}'
            . '.prompt{font-size:22px;font-weight:700;margin-bottom:12px}'
            . 'label{display:block;font-weight:600;margin-bottom:4px}'
            . 'input[type=text]{display:block;width:100%;font:inherit;padding:10px 12px;min-height:44px;'
            . 'border:2px solid #50575e;border-radius:6px;background:#fff;color:#1d2327;margin-bottom:12px}'
            . 'button{font:inherit;font-weight:600;min-height:44px;padding:10px 20px;border-radius:6px;border:2px solid #1d2327;background:#1d2327;color:#fff;cursor:pointer}'
            . 'input:focus-visible,button:focus-visible,a:focus-visible{outline:3px solid #2271b1;outline-offset:2px}'
            . '.error{background:#fcf0f1;border:2px solid #b32d2e;color:#1d2327;padding:12px 16px;border-radius:8px;margin-bottom:16px}'
            . '.error p{margin:0}'
            . '.note{font-size:14px;color:#50575e}'
            . '.status:empty{margin:0}'
            . '.screen-reader-text{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}'
            . '[data-js-only]{display:none}.js [data-js-only]{display:block}'
            . '@media (prefers-color-scheme:dark){'
            . 'body{background:#1d2327;color:#f0f0f1}main{background:#2c3338;box-shadow:none}'
            . 'p,li,.error{color:#f0f0f1}.hint,.note{color:#c3c4c7}.task{border-color:#50575e}'
            . 'input[type=text]{background:#1d2327;color:#f0f0f1;border-color:#c3c4c7}'
            . 'button{background:#f0f0f1;color:#1d2327;border-color:#f0f0f1}'
            . '.error{background:#3a2426;border-color:#f86368}'
            . 'input:focus-visible,button:focus-visible,a:focus-visible{outline-color:#72aee6}'
            . '}'
            . '@media (prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;transition:none!important}}';
    }
}

<?php
/**
 * Challenge page. Output only; every value comes from SilentShield_Challenge::render().
 *
 * @package Forge12Security
 *
 * @var string $lang    Language attribute.
 * @var string $charset Character set.
 * @var string $seed    Signed seed.
 * @var string $action  URL the form posts back to.
 * @var string $style   Style element printed by the style registry.
 * @var string $script  Script element printed by the script registry.
 * @var array  $unblock Text, code, url and label of the pointer for a person challenged by mistake; empty for none.
 */

if (!defined('ABSPATH')) { exit; }
?><!DOCTYPE html>
<html lang="<?php echo esc_attr('' !== $lang ? $lang : 'en'); ?>">
<head>
<meta charset="<?php echo esc_attr($charset); ?>">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title><?php echo esc_html__('Checking your browser', 'forge12-security'); ?></title>
<?php
// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Element composed by WP_Styles from a fixed stylesheet.
echo $style;
?>
</head>
<body>
<div class="container">
<h1><?php echo esc_html__('Checking your browser', 'forge12-security'); ?></h1>
<p><?php echo esc_html__('This takes a moment. The page continues on its own.', 'forge12-security'); ?></p>
<form id="f12sec-ss-challenge" method="post" action="<?php echo esc_url($action); ?>">
<input type="hidden" name="<?php echo esc_attr(\Forge12\Security\Core\SilentShield_Challenge::FIELD_SEED); ?>" value="<?php echo esc_attr($seed); ?>">
<input type="hidden" name="<?php echo esc_attr(\Forge12\Security\Core\SilentShield_Challenge::FIELD_NONCE); ?>" value="">
</form>
<p class="cookie-note"><?php echo esc_html__('Solving this check sets a short-lived cookie. If this page comes back, please allow cookies for this website.', 'forge12-security'); ?></p>
<noscript>
<p class="notice"><?php echo esc_html__('This check needs JavaScript. Please turn it on and reload the page. If that is not possible, please contact the operator of this website.', 'forge12-security'); ?></p>
</noscript>
<?php if (!empty($unblock['code']) && !empty($unblock['url'])) : ?>
<p class="cookie-note"><?php echo esc_html((string) ($unblock['text'] ?? '')); ?> <code><?php echo esc_html((string) $unblock['code']); ?></code><br><a href="<?php echo esc_url((string) $unblock['url']); ?>" rel="noopener noreferrer"><?php echo esc_html((string) ($unblock['label'] ?? '')); ?></a></p>
<?php endif; ?>
</div>
<?php
// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Element composed by WP_Scripts from the plugin's own script URL.
echo $script;
?>
</body>
</html>

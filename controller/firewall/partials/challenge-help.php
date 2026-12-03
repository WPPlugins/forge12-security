<?php
/**
 * Help page of the challenge. Output only; every value comes from Challenge_Help::render().
 * Works without JavaScript: a plain form, no script element.
 *
 * @package Forge12Security
 *
 * @var string $lang        Language attribute.
 * @var string $charset     Character set.
 * @var string $site        Name of the site.
 * @var string $reference   Reference the visitor can quote, '' when there is none.
 * @var string $token       Signed form token.
 * @var string $action      URL the form posts back to.
 * @var string $style       Style element printed by the style registry.
 * @var array  $fields      Names of the form fields: token, email, message, trap.
 * @var int    $max_message Longest message.
 * @var string $state       'form' or 'thanks'.
 * @var string $error       What went wrong with the last attempt, '' for nothing.
 * @var string $email       E-mail address typed in the last attempt, '' for none.
 * @var string $message     Message typed in the last attempt, '' for none.
 * @var int    $minutes     Minutes the form can be sent after the page was opened.
 * @var string $title       Browser title, naming an error or a sent request first.
 * @var string $invalid     Field the error belongs to ('email'), '' when it belongs to the whole form.
 */

if (!defined('ABSPATH')) { exit; }
?><!DOCTYPE html>
<html lang="<?php echo esc_attr('' !== $lang ? $lang : 'en'); ?>">
<head>
<meta charset="<?php echo esc_attr($charset); ?>">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title><?php echo esc_html($title); ?></title>
<?php
// The element WP_Styles printed, through wp_kses() with the one tag it may be.
echo wp_kses($style, ['style' => ['id' => true, 'type' => true, 'media' => true]]);
?>
</head>
<body>
<main>
<?php if ('' !== $site) : ?>
<p class="hint"><?php echo esc_html($site); ?></p>
<?php endif; ?>
<h1><?php echo esc_html__('We could not check your browser', 'forge12-security'); ?></h1>

<?php if ('thanks' === $state) : ?>
<div class="ok" role="status">
<p><?php echo esc_html__('Thank you. Your request has been saved. The operator of this website will read it and decide.', 'forge12-security'); ?></p>
<?php if ('' !== $reference) : ?>
<p><?php echo esc_html__('Your reference:', 'forge12-security'); ?> <span class="reference"><?php echo esc_html($reference); ?></span></p>
<?php endif; ?>
</div>
<p><?php echo esc_html__('You do not have to do anything else. If you gave an e-mail address, the operator may answer there.', 'forge12-security'); ?></p>
<?php else : ?>
<p><?php echo esc_html__('The check on this website could not be completed for you. You are not locked out for good. Here is what you can do:', 'forge12-security'); ?></p>
<ul>
<li><?php echo esc_html__('Wait a few minutes and open the page again. The check starts afresh after about 15 minutes.', 'forge12-security'); ?></li>
<li><?php echo esc_html__('Turn on JavaScript or try another browser, then open the page again.', 'forge12-security'); ?></li>
<li><?php echo esc_html__('Ask the operator of this website to let you through. The form below works without JavaScript.', 'forge12-security'); ?></li>
</ul>

<?php if ('' !== $error) : ?>
<div class="error" role="alert" id="f12sec-help-error">
<p><?php echo esc_html($error); ?></p>
</div>
<?php endif; ?>

<?php if ('' !== $token) : ?>
<h2 id="f12sec-help-form-title"><?php echo esc_html__('Ask to be let through', 'forge12-security'); ?></h2>
<form method="post" action="<?php echo esc_url($action); ?>" aria-labelledby="f12sec-help-form-title"<?php echo '' !== $error ? ' aria-describedby="f12sec-help-error"' : ''; ?>>
<input type="hidden" name="<?php echo esc_attr($fields['token']); ?>" value="<?php echo esc_attr($token); ?>">

<p><?php echo esc_html__('Your reference:', 'forge12-security'); ?> <span class="reference"><?php echo esc_html($reference); ?></span></p>
<p class="hint"><?php echo esc_html__('The reference is filled in for you and cannot be changed. It tells the operator which request is yours. It contains no address.', 'forge12-security'); ?></p>
<p class="hint" id="f12sec-help-time"><?php
/* translators: %d: minutes the form stays valid */
echo esc_html(sprintf(_n('You can send this form for up to %d minute after the page was opened. If it takes longer, what you typed is kept and you only need to send it once more.', 'You can send this form for up to %d minutes after the page was opened. If it takes longer, what you typed is kept and you only need to send it once more.', (int) $minutes, 'forge12-security'), (int) $minutes));
?></p>

<label for="f12sec-help-email"><?php echo esc_html__('Your e-mail address (optional)', 'forge12-security'); ?></label>
<p class="hint" id="f12sec-help-email-hint"><?php echo esc_html__('Only if you would like an answer. It is kept until the operator has decided and is then removed.', 'forge12-security'); ?></p>
<input type="email" id="f12sec-help-email" name="<?php echo esc_attr($fields['email']); ?>" autocomplete="email" aria-describedby="<?php echo esc_attr('email' === $invalid ? 'f12sec-help-email-hint f12sec-help-error' : 'f12sec-help-email-hint'); ?>"<?php echo 'email' === $invalid ? ' aria-invalid="true"' : ''; ?> maxlength="190" value="<?php echo esc_attr($email); ?>">

<label for="f12sec-help-message"><?php echo esc_html__('What did you want to do? (optional)', 'forge12-security'); ?></label>
<p class="hint" id="f12sec-help-message-hint"><?php
/* translators: %d: longest message in characters */
echo esc_html(sprintf(_n('At most %d character.', 'At most %d characters.', (int) $max_message, 'forge12-security'), (int) $max_message));
?></p>
<textarea id="f12sec-help-message" name="<?php echo esc_attr($fields['message']); ?>" maxlength="<?php echo esc_attr((string) $max_message); ?>" aria-describedby="f12sec-help-message-hint"><?php echo esc_textarea($message); ?></textarea>

<div class="trap" aria-hidden="true">
<label for="f12sec-help-website"><?php echo esc_html__('Leave this field empty', 'forge12-security'); ?></label>
<input type="text" id="f12sec-help-website" name="<?php echo esc_attr($fields['trap']); ?>" value="" tabindex="-1" autocomplete="off">
</div>

<button type="submit"><?php echo esc_html__('Send request', 'forge12-security'); ?></button>
</form>
<?php else : ?>
<p><?php echo esc_html__('Please contact the operator of this website directly.', 'forge12-security'); ?></p>
<?php endif; ?>
<?php endif; ?>
</main>
</body>
</html>

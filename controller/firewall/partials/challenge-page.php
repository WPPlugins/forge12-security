<?php
/**
 * Challenge page. Output only; every value comes from Challenge_Page::render().
 *
 * @package Forge12Security
 *
 * @var string $lang    Language attribute.
 * @var string $charset Character set.
 * @var string $site    Name of the site.
 * @var string $seed    Signed seed of the automatic check.
 * @var string $action  URL the forms post back to.
 * @var string $style   Style element printed by the style registry.
 * @var string $script  Script elements printed by the script registry.
 * @var array  $fields  Names of the fields: seed, nonce, token, answer.
 * @var array  $tasks   Tasks: form, token, prompt.
 * @var bool   $wrong   Whether the last answer was wrong.
 * @var bool   $expired Whether the last task had run out of time.
 */

if (!defined('ABSPATH')) { exit; }

$labels = [
    'math'  => __('Solve a sum', 'forge12-security'),
    'text'  => __('Answer a question', 'forge12-security'),
];
?><!DOCTYPE html>
<html lang="<?php echo esc_attr('' !== $lang ? $lang : 'en'); ?>">
<head>
<meta charset="<?php echo esc_attr($charset); ?>">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title><?php echo esc_html($wrong || $expired ? sprintf(/* translators: %s: title of the page */ __('Error: %s', 'forge12-security'), __('Checking your browser', 'forge12-security')) : __('Checking your browser', 'forge12-security')); ?></title>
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
<h1><?php echo esc_html__('Checking your browser', 'forge12-security'); ?></h1>
<p><?php echo esc_html__('This takes a moment. The page continues on its own. If it does not, solve one of the tasks below instead.', 'forge12-security'); ?></p>

<form id="f12sec-ss-challenge" method="post" action="<?php echo esc_url($action); ?>">
<input type="hidden" name="<?php echo esc_attr($fields['seed']); ?>" value="<?php echo esc_attr($seed); ?>">
<input type="hidden" name="<?php echo esc_attr($fields['nonce']); ?>" value="">
</form>
<p id="f12sec-ss-status" class="status" role="status" aria-live="polite" data-done="<?php echo esc_attr__('Check complete. The page is loading.', 'forge12-security'); ?>"></p>

<?php if ($expired) : ?>
<div class="error" role="alert" id="f12sec-task-error">
<p><?php echo esc_html__('The task ran out of time before it was sent. That is not counted as a wrong answer. Here are new tasks.', 'forge12-security'); ?></p>
</div>
<?php elseif ($wrong) : ?>
<div class="error" role="alert" id="f12sec-task-error">
<p><?php echo esc_html__('That was not right. Try again, or choose another task. Here are new ones.', 'forge12-security'); ?></p>
</div>
<?php endif; ?>

<div id="f12sec-tasks">
<?php if (count($tasks) > 1) : ?>
<fieldset class="choice-set" data-js-only>
<legend><?php echo esc_html__('Choose a task', 'forge12-security'); ?></legend>
<div class="choice">
<?php foreach ($tasks as $i => $task) : ?>
<label><input type="radio" name="f12sec_task_choice" value="f12sec-task-<?php echo esc_attr($task['form']); ?>"<?php echo 0 === $i ? ' checked' : ''; ?>> <?php echo esc_html($labels[$task['form']] ?? $task['form']); ?></label>
<?php endforeach; ?>
</div>
</fieldset>
<?php endif; ?>

<?php foreach ($tasks as $task) :
    $id = 'f12sec-task-' . $task['form'];
    ?>
<section class="task" id="<?php echo esc_attr($id); ?>" aria-labelledby="<?php echo esc_attr($id); ?>-title">
<h2 id="<?php echo esc_attr($id); ?>-title"><?php echo esc_html($labels[$task['form']] ?? $task['form']); ?></h2>
<form method="post" action="<?php echo esc_url($action); ?>" autocomplete="off">
<input type="hidden" name="<?php echo esc_attr($fields['token']); ?>" value="<?php echo esc_attr($task['token']); ?>">
<?php if ('math' === $task['form']) : ?>
<p class="prompt" id="<?php echo esc_attr($id); ?>-prompt"><span class="screen-reader-text"><?php echo esc_html__('What is', 'forge12-security'); ?></span> <?php echo esc_html($task['prompt']); ?> <span aria-hidden="true">=</span> ?</p>
<label for="<?php echo esc_attr($id); ?>-answer"><?php echo esc_html__('Your answer as a number', 'forge12-security'); ?></label>
<input type="text" id="<?php echo esc_attr($id); ?>-answer" name="<?php echo esc_attr($fields['answer']); ?>" inputmode="numeric" maxlength="12" required aria-describedby="<?php echo esc_attr($id . '-prompt' . ($wrong || $expired ? ' f12sec-task-error' : '')); ?>">
<?php else : ?>
<p class="prompt" id="<?php echo esc_attr($id); ?>-prompt"><?php echo esc_html($task['prompt']); ?></p>
<label for="<?php echo esc_attr($id); ?>-answer"><?php echo esc_html__('Your answer in one or two words', 'forge12-security'); ?></label>
<input type="text" id="<?php echo esc_attr($id); ?>-answer" name="<?php echo esc_attr($fields['answer']); ?>" maxlength="60" required aria-describedby="<?php echo esc_attr($id . '-prompt' . ($wrong || $expired ? ' f12sec-task-error' : '')); ?>">
<?php endif; ?>
<button type="submit"><?php echo esc_html__('Send answer', 'forge12-security'); ?></button>
</form>
</section>
<?php endforeach; ?>
</div>

<p class="note"><?php echo esc_html__('Nothing is stored in your browser and nothing is sent to another website. If the tasks do not work for you, a page will follow where you can ask the operator of this website to let you through.', 'forge12-security'); ?></p>
</main>
<?php
// The elements WP_Scripts printed: external scripts of this plugin, no inline code.
echo wp_kses($script, ['script' => ['src' => true, 'id' => true, 'type' => true]]);
?>
</body>
</html>

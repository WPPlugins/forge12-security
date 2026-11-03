<?php
/**
 * Questions of the text task of the challenge, per language.
 *
 * Everyday knowledge a child answers, with one clear answer and the spellings
 * people use. Answers are compared after Challenge_Tasks::normalise(), which
 * lower-cases, drops accents, punctuation and a leading article, so 'weiss',
 * 'Weiß' and 'weiß.' are one answer and need to be listed once.
 *
 * A language without an entry uses 'en'. To add a language, add a key with at
 * least ten questions; the page uses the site language.
 *
 * @package Forge12Security
 */

if (!defined('ABSPATH')) { exit; }

return [
    'de' => [
        ['q' => 'Welche Farbe hat der Himmel an einem klaren Tag?', 'a' => ['blau']],
        ['q' => 'Wie viele Beine hat ein Hund?', 'a' => ['vier', '4']],
        ['q' => 'Was ist das Gegenteil von heiß?', 'a' => ['kalt']],
        ['q' => 'Welcher Wochentag kommt nach dem Montag?', 'a' => ['dienstag']],
        ['q' => 'Wie heißt der Monat nach dem Januar?', 'a' => ['februar']],
        ['q' => 'Welche Farbe hat frisch gefallener Schnee?', 'a' => ['weiss']],
        ['q' => 'Wie viele Tage hat eine Woche?', 'a' => ['sieben', '7']],
        ['q' => 'Womit schreibt man: mit einem Stift oder mit einem Löffel?', 'a' => ['stift']],
        ['q' => 'Wie viele Monate hat ein Jahr?', 'a' => ['zwoelf', '12']],
        ['q' => 'Welche Jahreszeit kommt nach dem Winter?', 'a' => ['fruehling', 'fruehjahr']],
        ['q' => 'Welches Tier macht „Miau“?', 'a' => ['katze', 'kater']],
        ['q' => 'Was ist größer: ein Elefant oder eine Maus?', 'a' => ['elefant']],
        ['q' => 'Wie viele Räder hat ein Fahrrad?', 'a' => ['zwei', '2']],
        ['q' => 'Welche Farbe hat eine reife Banane?', 'a' => ['gelb']],
        ['q' => 'Was scheint tagsüber am Himmel: die Sonne oder der Mond?', 'a' => ['sonne']],
    ],
    'en' => [
        ['q' => 'What colour is the sky on a clear day?', 'a' => ['blue']],
        ['q' => 'How many legs does a dog have?', 'a' => ['four', '4']],
        ['q' => 'What is the opposite of hot?', 'a' => ['cold']],
        ['q' => 'Which day of the week comes after Monday?', 'a' => ['tuesday']],
        ['q' => 'Which month comes after January?', 'a' => ['february']],
        ['q' => 'What colour is freshly fallen snow?', 'a' => ['white']],
        ['q' => 'How many days are there in a week?', 'a' => ['seven', '7']],
        ['q' => 'What do you write with: a pen or a spoon?', 'a' => ['pen', 'a pen']],
        ['q' => 'How many months are there in a year?', 'a' => ['twelve', '12']],
        ['q' => 'Which season comes after winter?', 'a' => ['spring']],
        ['q' => 'Which animal says "meow"?', 'a' => ['cat']],
        ['q' => 'What is bigger: an elephant or a mouse?', 'a' => ['elephant']],
        ['q' => 'How many wheels does a bicycle have?', 'a' => ['two', '2']],
        ['q' => 'What colour is a ripe banana?', 'a' => ['yellow']],
        ['q' => 'What shines in the sky during the day: the sun or the moon?', 'a' => ['sun']],
    ],
];

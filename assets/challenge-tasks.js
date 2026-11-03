/**
 * Forge12 Security: task switch of the challenge page.
 *
 * Without this script every task is on the page, one below the other. With it,
 * the choice at the top shows one task at a time, without reloading. The choice
 * is a group of radio buttons, so the keyboard and screen readers work as they
 * do everywhere. Also tells the automatic check to stop once a person has begun
 * answering, so the page is not taken away in the middle of a sentence.
 * Talks to no server.
 */
(function () {
	'use strict';

	var root = document.getElementById('f12sec-tasks');
	if (!root) {
		return;
	}

	document.documentElement.className += ' js';

	var radios = root.querySelectorAll('input[name="f12sec_task_choice"]');
	var panels = root.querySelectorAll('.task');

	function show(id) {
		for (var i = 0; i < panels.length; i++) {
			panels[i].hidden = panels[i].id !== id;
		}
	}

	for (var i = 0; i < radios.length; i++) {
		radios[i].addEventListener('change', function (event) {
			show(event.target.value);
		});
		if (radios[i].checked) {
			show(radios[i].value);
		}
	}

	// After a wrong answer the page is new: put the reading position on the message,
	// so it is read first and a keyboard user starts from it.
	var problem = document.getElementById('f12sec-task-error');
	if (problem) {
		problem.setAttribute('tabindex', '-1');
		problem.focus();
	}

	// A person is answering: the automatic check must not leave the page now.
	root.addEventListener('focusin', function (event) {
		var tag = event.target && event.target.tagName ? event.target.tagName.toLowerCase() : '';
		var type = event.target && event.target.type ? event.target.type : '';
		if (tag === 'input' && type === 'text') {
			window.f12secChallengeBusy = true;
		}
	});
})();

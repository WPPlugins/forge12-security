/**
 * Forge12 Security: browser check.
 *
 * Finds a number that, appended to the seed on the page, gives a SHA-256 hash
 * with 16 leading zero bits, puts it into the form and sends the form back to
 * the same page. Works in small batches so the tab stays responsive. Talks to
 * no other server: the only request is the form submission to this site.
 */
(function () {
	'use strict';

	var BITS = 16;
	var BATCH = 256;

	var form = document.getElementById('f12sec-ss-challenge');
	if (!form) {
		return;
	}
	var seedField = form.querySelector('input[name="f12sec_ss_seed"]');
	var nonceField = form.querySelector('input[name="f12sec_ss_nonce"]');
	if (!seedField || !nonceField) {
		return;
	}
	var seed = String(seedField.value);
	var encoder = new TextEncoder();

	function hasZeroBits(bytes, bits) {
		var full = Math.floor(bits / 8);
		for (var i = 0; i < full; i++) {
			if (bytes[i] !== 0) {
				return false;
			}
		}
		var rest = bits % 8;
		return rest === 0 || (bytes[full] >> (8 - rest)) === 0;
	}

	// Plain SHA-256 for pages served without HTTPS, where the browser does not
	// offer crypto.subtle.
	var K = [
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
	];

	function sha256Plain(data) {
		var len = data.length;
		var blocks = Math.ceil((len + 9) / 64);
		var buf = new Uint8Array(blocks * 64);
		buf.set(data);
		buf[len] = 0x80;
		var bitLen = len * 8;
		var view = new DataView(buf.buffer);
		view.setUint32(buf.length - 4, bitLen >>> 0);
		view.setUint32(buf.length - 8, Math.floor(bitLen / 0x100000000));

		var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
		var w = new Array(64);

		for (var b = 0; b < blocks; b++) {
			for (var t = 0; t < 16; t++) {
				w[t] = view.getUint32(b * 64 + t * 4);
			}
			for (t = 16; t < 64; t++) {
				var x = w[t - 15];
				var y = w[t - 2];
				var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
				var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
				w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
			}
			var a = h[0], c1 = h[1], c2 = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
			for (t = 0; t < 64; t++) {
				var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
				var ch = (e & f) ^ (~e & g);
				var t1 = (k + S1 + ch + K[t] + w[t]) | 0;
				var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
				var maj = (a & c1) ^ (a & c2) ^ (c1 & c2);
				var t2 = (S0 + maj) | 0;
				k = g;
				g = f;
				f = e;
				e = (d + t1) | 0;
				d = c2;
				c2 = c1;
				c1 = a;
				a = (t1 + t2) | 0;
			}
			h[0] = (h[0] + a) | 0;
			h[1] = (h[1] + c1) | 0;
			h[2] = (h[2] + c2) | 0;
			h[3] = (h[3] + d) | 0;
			h[4] = (h[4] + e) | 0;
			h[5] = (h[5] + f) | 0;
			h[6] = (h[6] + g) | 0;
			h[7] = (h[7] + k) | 0;
		}

		var out = new Uint8Array(32);
		var outView = new DataView(out.buffer);
		for (var i = 0; i < 8; i++) {
			outView.setUint32(i * 4, h[i] >>> 0);
		}
		return out;
	}

	var subtle = window.crypto && window.crypto.subtle ? window.crypto.subtle : null;

	function digest(text) {
		var data = encoder.encode(text);
		if (subtle) {
			return crypto.subtle.digest('SHA-256', data).then(function (buf) {
				return new Uint8Array(buf);
			});
		}
		return Promise.resolve(sha256Plain(data));
	}

	// Status line of the page, announced by screen readers. Its text comes from
	// the page, so it is in the language of the site.
	var status = document.getElementById('f12sec-ss-status');
	var doneText = status ? String(status.getAttribute('data-done') || '') : '';

	function submit(nonce) {
		// A person has begun answering a task on the page: do not take the page away.
		if (window.f12secChallengeBusy) {
			return;
		}
		nonceField.value = String(nonce);
		if (!doneText) {
			form.submit();
			return;
		}
		// Say that the page is about to change, and give the screen reader a
		// moment to begin saying it before the page goes.
		status.textContent = doneText;
		window.setTimeout(function () {
			if (window.f12secChallengeBusy) {
				status.textContent = '';
				return;
			}
			form.submit();
		}, 1000);
	}

	function batch(start) {
		var checks = [];
		for (var n = start; n < start + BATCH; n++) {
			checks.push(digest(seed + n));
		}
		return Promise.all(checks).then(function (hashes) {
			for (var i = 0; i < hashes.length; i++) {
				if (hasZeroBits(hashes[i], BITS)) {
					submit(start + i);
					return;
				}
			}
			// Hand control back to the browser before the next batch.
			window.setTimeout(function () {
				batch(start + BATCH);
			}, 0);
		}).catch(function () {
			// A rejected digest() (no secure context, blocked by policy):
			// fall back to the plain implementation and carry on.
			if (subtle) {
				subtle = null;
				return batch(start);
			}
		});
	}

	batch(0);
})();

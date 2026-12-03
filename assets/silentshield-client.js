/**
 * Loads the SilentShield behaviour client on the login screen.
 *
 * A loader rather than the client itself: the client is versioned and served by
 * the API host, so shipping a copy would pin every site to whatever happened to
 * be current when the plugin was released.
 *
 * Kept here rather than in src/ on purpose. Everything under src/ is compiled
 * into the admin bundle, and this is the one script the plugin puts in front of
 * somebody who is not logged in — it has no business being in the same file as
 * the settings screens, and build/ is not committed, so a generated copy would
 * never reach a customer.
 */
(function () {
    var data = window.f12secSilentShield;

    if (!data || !data.key || !data.url) {
        return;
    }

    // Tell the server whether the client actually loaded. Only then does a
    // form without the behaviour nonce say "script", rather than "no
    // JavaScript" or "the service was down"; the server refuses only that case.
    function mark(state) {
        var forms = document.querySelectorAll('#loginform, #registerform, #lostpasswordform');

        for (var i = 0; i < forms.length; i++) {
            var field = forms[i].querySelector('input[name="f12sec_behaviour_client"]');

            if (!field) {
                field = document.createElement('input');
                field.type = 'hidden';
                field.name = 'f12sec_behaviour_client';
                forms[i].appendChild(field);
            }

            field.value = state;
        }
    }

    var s = document.createElement('script');
    s.src = data.url + '/client.js?k=' + encodeURIComponent(data.key)
        + '&site=' + encodeURIComponent(location.hostname);
    s.async = true;
    s.crossOrigin = 'anonymous';
    s.onload = function () { mark('loaded'); };
    s.onerror = function () { mark('failed'); };
    document.head.appendChild(s);
})();

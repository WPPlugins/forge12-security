import { useState, useEffect, useRef } from '@wordpress/element';
import { __ } from '@wordpress/i18n';

const SAVE_DELAY_MS = 1000;

/**
 * A list of addresses, one per line, saved once the typing stops.
 *
 * Saved on every keystroke, "203.0.113." went to the server on the way to
 * "203.0.113.0/24". Since the server refuses a line that is neither an address
 * nor a CIDR block (F12S-34), every intermediate state would have been refused
 * and rolled back under the cursor. The text stays as typed here; it is sent a
 * second after the last key, or when the field loses focus, and a refusal is
 * shown under the field with the lines the server named, instead of being
 * swallowed.
 *
 * @param {Object}   props               Component props.
 * @param {string}   props.id            Id of the textarea, for its label.
 * @param {string}   props.value         What the server holds.
 * @param {Function} props.onSave        ( text, { onError } ) => Promise<boolean>.
 * @param {string}   [props.placeholder] Example shown while the list is empty.
 * @param {string}   [props.describedBy] Id of the text that explains the field.
 */
const AddressListField = ({ id, value, onSave, placeholder, describedBy }) => {
    const [draft, setDraft] = useState(value || '');
    const [error, setError] = useState('');
    const [status, setStatus] = useState('idle'); // idle | saving | saved

    const timer = useRef(null);
    const dirty = useRef(false);
    const latest = useRef(value || '');
    const save = useRef(onSave);
    save.current = onSave;

    // A value that changes on the server side (another screen, the answer to
    // a save) is taken over, unless something typed here is still pending or
    // was just refused.
    useEffect(() => {
        if (!dirty.current && !error && (value || '') !== latest.current) {
            latest.current = value || '';
            setDraft(value || '');
        }
    }, [value, error]);

    const flush = async () => {
        if (timer.current) {
            clearTimeout(timer.current);
            timer.current = null;
        }

        if (!dirty.current) {
            return;
        }

        dirty.current = false;
        setStatus('saving');

        let refusal = '';
        const ok = await save.current(latest.current, {
            onError: (err) => {
                refusal = err?.message || __('Save failed.', 'forge12-security');
            },
        });

        if (ok) {
            setError('');
            setStatus('saved');
        } else {
            setError(refusal || __('Save failed.', 'forge12-security'));
            setStatus('idle');
        }
    };

    // Leaving the tab with a pending change still sends it.
    useEffect(() => () => {
        if (timer.current) {
            clearTimeout(timer.current);
            timer.current = null;
            if (dirty.current) {
                dirty.current = false;
                save.current(latest.current, {});
            }
        }
    }, []);

    const onChange = (e) => {
        const text = e.target.value;
        latest.current = text;
        dirty.current = true;
        setDraft(text);
        setStatus('idle');

        if (timer.current) {
            clearTimeout(timer.current);
        }
        timer.current = setTimeout(flush, SAVE_DELAY_MS);
    };

    const errorId = `${id}-error`;
    const describers = [describedBy, error ? errorId : ''].filter(Boolean).join(' ');

    return (
        <>
            <textarea
                id={id}
                rows={4}
                value={draft}
                placeholder={placeholder}
                onChange={onChange}
                onBlur={flush}
                aria-invalid={error ? 'true' : undefined}
                aria-describedby={describers || undefined}
                style={{ width: '100%', fontFamily: "'JetBrains Mono', monospace", fontSize: 13 }}
            />
            <div aria-live="polite">
                {error ? (
                    <p id={errorId} className="f12-notice f12-notice--danger" style={{ marginTop: 8 }}>
                        {error}
                    </p>
                ) : (
                    <p className="f12-help-text" style={{ margin: '4px 0 0', minHeight: '1.5em' }}>
                        {status === 'saving' && __('Saving…', 'forge12-security')}
                        {status === 'saved' && __('Saved.', 'forge12-security')}
                    </p>
                )}
            </div>
        </>
    );
};

export default AddressListField;

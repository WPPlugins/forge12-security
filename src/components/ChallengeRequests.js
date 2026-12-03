import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Card from './Card';
import DataTable from './DataTable';
import { showToast } from './Toast';
import useApi from '../hooks/useApi';
import useSettings from '../hooks/useSettings';

const formatTime = (seconds) => (seconds ? new Date(seconds * 1000).toLocaleString() : '-');

/**
 * What a visitor wrote on the help page of the challenge, and the exceptions
 * the operator has made. A visitor is shown by the reference printed on that
 * page; the key behind it never reaches this screen.
 */
const ChallengeRequests = () => {
    const { get, post, del } = useApi();
    const { settings, saveSettings } = useSettings();
    const [requests, setRequests] = useState([]);
    const [exceptions, setExceptions] = useState([]);
    const [loading, setLoading] = useState(true);
    const [busy, setBusy] = useState(null);
    const [decision, setDecision] = useState(null); // { id, mode: 'grant' | 'decline' }
    const [days, setDays] = useState(7);
    const [reason, setReason] = useState('');
    const [form, setForm] = useState({ type: 'range', value: '', reason: '', days: 30 });

    const load = useCallback(async () => {
        try {
            const [r, e] = await Promise.all([get('/challenge/requests'), get('/challenge/exceptions')]);
            setRequests(r?.requests || []);
            setExceptions(e?.exceptions || []);
        } catch (err) {
            console.error(err);
        } finally {
            setLoading(false);
        }
    }, [get]);

    useEffect(() => { load(); }, [load]);

    const decide = async () => {
        if (!decision) {
            return;
        }

        setBusy(decision.id);

        try {
            if ('grant' === decision.mode) {
                await post('/challenge/requests/grant', { id: decision.id, days: Number(days), reason });
                showToast(__('The visitor is let through.', 'forge12-security'));
            } else {
                await post('/challenge/requests/decline', { id: decision.id, reason });
                showToast(__('The request was declined.', 'forge12-security'));
            }

            setDecision(null);
            setReason('');
            await load();
        } catch (err) {
            showToast(err?.message || __('That did not work.', 'forge12-security'), 'error');
        } finally {
            setBusy(null);
        }
    };

    const addException = async (event) => {
        event.preventDefault();
        setBusy('add');

        try {
            await post('/challenge/exceptions', { ...form, days: Number(form.days) });
            showToast(__('The exception was added.', 'forge12-security'));
            setForm({ ...form, value: '', reason: '' });
            await load();
        } catch (err) {
            showToast(err?.message || __('The exception could not be added.', 'forge12-security'), 'error');
        } finally {
            setBusy(null);
        }
    };

    const removeException = async (id) => {
        setBusy(id);

        try {
            await del('/challenge/exceptions', { id });
            showToast(__('The exception was removed.', 'forge12-security'));
            await load();
        } catch (err) {
            showToast(err?.message || __('The exception could not be removed.', 'forge12-security'), 'error');
        } finally {
            setBusy(null);
        }
    };

    const statusLabel = (status) => {
        if ('granted' === status) {
            return __('Let through', 'forge12-security');
        }

        return 'declined' === status ? __('Declined', 'forge12-security') : __('Open', 'forge12-security');
    };

    const typeLabel = (type) => {
        if ('range' === type) {
            return __('Address range', 'forge12-security');
        }

        return 'path' === type ? __('Path', 'forge12-security') : __('One visitor', 'forge12-security');
    };

    const requestColumns = [
        { key: 'ref', label: __('Reference', 'forge12-security'), width: '130px', render: (v) => <code>{v}</code> },
        { key: 'created', label: __('Received', 'forge12-security'), width: '170px', render: (v) => formatTime(v) },
        {
            key: 'message',
            label: __('Message', 'forge12-security'),
            render: (_, row) => (
                <span>
                    {row.message || '-'}
                    {row.email && <><br /><small>{row.email}</small></>}
                </span>
            ),
        },
        { key: 'status', label: __('Status', 'forge12-security'), width: '120px', render: (v) => statusLabel(v) },
        {
            key: 'actions',
            label: '',
            width: '220px',
            render: (_, row) => ('open' === row.status ? (
                <span style={{ display: 'flex', gap: 8 }}>
                    <button className="f12-btn f12-btn--small" onClick={() => { setDecision({ id: row.id, mode: 'grant' }); setReason(''); }}>
                        {__('Let through', 'forge12-security')}
                    </button>
                    <button className="f12-btn f12-btn--small" onClick={() => { setDecision({ id: row.id, mode: 'decline' }); setReason(''); }}>
                        {__('Decline', 'forge12-security')}
                    </button>
                </span>
            ) : (row.decision || '-')),
        },
    ];

    const exceptionColumns = [
        { key: 'type', label: __('Kind', 'forge12-security'), width: '140px', render: (v) => typeLabel(v) },
        { key: 'value', label: __('Value', 'forge12-security'), render: (v) => <code>{v}</code> },
        { key: 'reason', label: __('Why', 'forge12-security') },
        { key: 'until', label: __('Until', 'forge12-security'), width: '170px', render: (v) => formatTime(v) },
        {
            key: 'actions',
            label: '',
            width: '120px',
            render: (_, row) => (
                <button className="f12-btn f12-btn--small" disabled={busy === row.id} onClick={() => removeException(row.id)}>
                    {__('Remove', 'forge12-security')}
                </button>
            ),
        },
    ];

    return (
        <>
            <Card title={__('Help requests', 'forge12-security')}>
                <p className="f12-help-text" style={{ marginBottom: 16 }}>
                    {__('A visitor who cannot solve the check can leave a request here. You see the reference the visitor was shown, and an e-mail address and message only if they chose to give them; both are deleted when you decide. Letting a visitor through creates an exception that ends on its own.', 'forge12-security')}
                </p>

                {decision && (
                    <div className="f12-form-group" role="group" aria-label={__('Decision', 'forge12-security')} style={{ marginBottom: 16 }}>
                        {'grant' === decision.mode && (
                            <>
                                <label htmlFor="f12-challenge-days">{__('Days it lasts (1 to 365)', 'forge12-security')}</label>
                                <input id="f12-challenge-days" type="number" min="1" max="365" value={days} onChange={(e) => setDays(e.target.value)} />
                            </>
                        )}
                        <label htmlFor="f12-challenge-reason">
                            {'grant' === decision.mode ? __('Why (required)', 'forge12-security') : __('Why (optional)', 'forge12-security')}
                        </label>
                        <input id="f12-challenge-reason" type="text" maxLength={200} value={reason} onChange={(e) => setReason(e.target.value)} />
                        <p style={{ display: 'flex', gap: 8, marginTop: 8 }}>
                            <button className="f12-btn f12-btn--primary" disabled={busy === decision.id} onClick={decide}>
                                {'grant' === decision.mode ? __('Let through', 'forge12-security') : __('Decline', 'forge12-security')}
                            </button>
                            <button className="f12-btn" onClick={() => setDecision(null)}>{__('Cancel', 'forge12-security')}</button>
                        </p>
                    </div>
                )}

                <DataTable
                    columns={requestColumns}
                    data={requests}
                    total={requests.length}
                    loading={loading}
                    emptyMessage={__('No requests.', 'forge12-security')}
                />
            </Card>

            <Card title={__('Timeout after wrong answers', 'forge12-security')}>
                <p className="f12-help-text" style={{ marginBottom: 16 }}>
                    {__('A visitor who answers wrongly over and over is held back for a while. Wrong answers are added up over a day for each visitor, never for an account, so nobody can lock another person out. During the timeout the visitor sees the page where they can ask you to let them through. A task that simply ran out of time is not counted.', 'forge12-security')}
                </p>
                <div style={{ display: 'grid', gap: 12, maxWidth: 520 }}>
                    <div className="f12-form-group">
                        <label htmlFor="f12-lockout-failures">{__('Wrong answers before the timeout (0 switches it off)', 'forge12-security')}</label>
                        <input
                            id="f12-lockout-failures"
                            type="number"
                            min="0"
                            max="1000"
                            value={settings.challenge_lockout_failures ?? 20}
                            onChange={(e) => saveSettings({ ...settings, challenge_lockout_failures: Math.max(0, Math.min(1000, Number(e.target.value) || 0)) })}
                        />
                    </div>
                    <div className="f12-form-group">
                        <label htmlFor="f12-lockout-minutes">{__('Length of the timeout in minutes', 'forge12-security')}</label>
                        <input
                            id="f12-lockout-minutes"
                            type="number"
                            min="1"
                            max="10080"
                            value={settings.challenge_lockout_minutes ?? 15}
                            onChange={(e) => saveSettings({ ...settings, challenge_lockout_minutes: Math.max(1, Math.min(10080, Number(e.target.value) || 1)) })}
                        />
                    </div>
                </div>
            </Card>
            <Card title={__('When the check page goes unanswered', 'forge12-security')}>
                <fieldset style={{ border: 0, margin: 0, padding: 0 }}>
                    <legend className="f12-help-text" style={{ marginBottom: 12, padding: 0 }}>
                        {__('What happens after the check page has been shown three times without an answer.', 'forge12-security')}
                    </legend>
                    <div style={{ display: 'grid', gap: 10, maxWidth: 640 }}>
                        {[
                            {
                                value: 'pass',
                                label: __('Let the page view through', 'forge12-security'),
                                help: __('The default. Never after a honeypot hit or a false crawler claim, and never for anything but a page view, such as a login form being sent — those get the help page instead.', 'forge12-security'),
                            },
                            {
                                value: 'help',
                                label: __('Keep asking and offer the help page', 'forge12-security'),
                                help: '',
                            },
                            {
                                value: 'lock',
                                label: __('Start the timeout', 'forge12-security'),
                                help: __('Uses the length of the timeout set above. Never permanent.', 'forge12-security'),
                            },
                        ].map((option) => (
                            <label key={option.value} htmlFor={`f12-challenge-unanswered-${option.value}`} style={{ display: 'flex', alignItems: 'flex-start', gap: 8 }}>
                                <input
                                    id={`f12-challenge-unanswered-${option.value}`}
                                    type="radio"
                                    name="f12-challenge-unanswered"
                                    value={option.value}
                                    checked={(settings.challenge_unanswered_action || 'pass') === option.value}
                                    onChange={() => saveSettings({ challenge_unanswered_action: option.value })}
                                    style={{ marginTop: 3 }}
                                />
                                <span>
                                    <strong>{option.label}</strong>
                                    {option.help && <span className="f12-help-text" style={{ display: 'block' }}>{option.help}</span>}
                                </span>
                            </label>
                        ))}
                    </div>
                </fieldset>
            </Card>
            <Card title={__('Exceptions', 'forge12-security')}>
                <p className="f12-help-text" style={{ marginBottom: 16 }}>
                    {__('Addresses and paths the check is never shown for. Every exception needs a reason and ends on its own after at most a year. An address range is at least a /24 (IPv4) or a /48 (IPv6), so one entry cannot switch the check off for a provider\'s whole network.', 'forge12-security')}
                </p>

                <form onSubmit={addException} style={{ display: 'grid', gap: 12, marginBottom: 16, maxWidth: 520 }}>
                    <div className="f12-form-group">
                        <label htmlFor="f12-exc-type">{__('Kind', 'forge12-security')}</label>
                        <select id="f12-exc-type" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}>
                            <option value="range">{__('Address range', 'forge12-security')}</option>
                            <option value="path">{__('Path', 'forge12-security')}</option>
                        </select>
                    </div>
                    <div className="f12-form-group">
                        <label htmlFor="f12-exc-value">
                            {'range' === form.type ? __('Address or range, such as 203.0.113.0/24', 'forge12-security') : __('Beginning of a path, such as /wp-json/shop/', 'forge12-security')}
                        </label>
                        <input id="f12-exc-value" type="text" required value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} />
                    </div>
                    <div className="f12-form-group">
                        <label htmlFor="f12-exc-reason">{__('Why (required)', 'forge12-security')}</label>
                        <input id="f12-exc-reason" type="text" required maxLength={200} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
                    </div>
                    <div className="f12-form-group">
                        <label htmlFor="f12-exc-days">{__('Days it lasts (1 to 365)', 'forge12-security')}</label>
                        <input id="f12-exc-days" type="number" min="1" max="365" required value={form.days} onChange={(e) => setForm({ ...form, days: e.target.value })} />
                    </div>
                    <div>
                        <button type="submit" className="f12-btn f12-btn--primary" disabled={'add' === busy}>
                            {__('Add exception', 'forge12-security')}
                        </button>
                    </div>
                </form>

                <DataTable
                    columns={exceptionColumns}
                    data={exceptions}
                    total={exceptions.length}
                    loading={loading}
                    emptyMessage={__('No exceptions.', 'forge12-security')}
                />
                <p className="f12-help-text" style={{ marginTop: 12, marginBottom: 0 }}>
                    {sprintf(
                        /* translators: %d: number of exceptions */
                        __('%d exceptions in force.', 'forge12-security'),
                        exceptions.length
                    )}
                </p>
            </Card>
        </>
    );
};

export default ChallengeRequests;

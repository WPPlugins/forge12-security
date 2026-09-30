import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Card from '../components/Card';
import Skeleton from '../components/Skeleton';
import { showToast } from '../components/Toast';
import useApi from '../hooks/useApi';
import { Database, Send, ShieldCheck, Copy } from 'lucide-react';

/**
 * What this installation stores about people, and for how long.
 *
 * Everything here is read from the live configuration: a store belonging to a
 * module that is switched off is shown as inactive, and every retention figure
 * is the one set on this site rather than the shipped default. The point is
 * that an operator can answer a data protection question about their own
 * installation without asking us, and without us guessing at settings we cannot
 * see.
 */
const Privacy = () => {
    const { get } = useApi();
    const [report, setReport] = useState(null);
    const [loading, setLoading] = useState(true);
    const [policy, setPolicy] = useState(null);
    const [lang, setLang] = useState('');

    const load = useCallback(async () => {
        setLoading(true);
        try {
            const data = await get('/privacy/report');
            setReport(data);
        } catch (e) {
            showToast(__('Could not load the data protection report.', 'forge12-security'), 'error');
        } finally {
            setLoading(false);
        }
    }, []);

    const loadPolicy = useCallback(async (which) => {
        try {
            const data = await get('/privacy/policy-text', which ? { lang: which } : {});
            setPolicy(data);
            setLang(data.lang);
        } catch (e) {
            showToast(__('Could not build the draft text.', 'forge12-security'), 'error');
        }
    }, []);

    useEffect(() => { load(); loadPolicy(); }, [load, loadPolicy]);

    const copy = async () => {
        try {
            await navigator.clipboard.writeText(policy.text);
            showToast(__('Draft copied to the clipboard.', 'forge12-security'));
        } catch (e) {
            showToast(__('Could not copy — select the text and copy it by hand.', 'forge12-security'), 'error');
        }
    };

    if (loading) {
        return (
            <div>
                <div className="f12-page-header"><h2>{__('Data Protection', 'forge12-security')}</h2></div>
                <Skeleton rows={6} />
            </div>
        );
    }

    const stores = report?.stores || [];
    const transfers = report?.transfers || [];

    const renderTransfers = (rows) => (rows.length === 0 ? (
        <p className="f12-text-secondary">{__('Nothing in this group.', 'forge12-security')}</p>
    ) : (
        <table className="f12-table">
            <thead>
                <tr>
                    <th>{__('Service', 'forge12-security')}</th>
                    <th>{__('Active here', 'forge12-security')}</th>
                    <th>{__('What is sent', 'forge12-security')}</th>
                </tr>
            </thead>
            <tbody>
                {rows.map((t) => (
                    <tr key={t.id}>
                        <td>
                            <Send size={13} style={{ verticalAlign: 'middle', marginRight: 6 }} />
                            <strong>{t.label}</strong>
                            <div className="f12-text-secondary" style={{ fontSize: 12 }}>{t.host}</div>
                            {t.browser_side && (
                                <span className="f12-badge f12-badge--warning">{__('In the visitor\'s browser', 'forge12-security')}</span>
                            )}
                        </td>
                        <td>
                            {t.active
                                ? <span className="f12-badge f12-badge--warning">{__('Yes', 'forge12-security')}</span>
                                : <span className="f12-text-secondary">{__('No', 'forge12-security')}</span>}
                        </td>
                        <td>{t.data}</td>
                    </tr>
                ))}
            </tbody>
        </table>
    ));

    const activeStores = stores.filter((s) => s.active);
    const inactiveStores = stores.filter((s) => !s.active);

    return (
        <div>
            <div className="f12-page-header">
                <h2>{__('Data Protection', 'forge12-security')}</h2>
                <div className="f12-page-header__actions">
                    <button className="f12-btn f12-btn--small" onClick={load}>{__('Refresh', 'forge12-security')}</button>
                </div>
            </div>

            <div className="f12-notice" style={{ marginBottom: 16 }}>
                {__('This page describes what the plugin stores on this installation, read from the settings currently in force — not from the defaults. It is a factual description of the software to hand to whoever writes your privacy policy. It is not legal advice, and which lawful basis applies to your site is a question for whoever is accountable for it.', 'forge12-security')}
            </div>

            <Card title={__('Personal data stored here', 'forge12-security')}>
                {activeStores.length === 0 ? (
                    <p className="f12-text-secondary">{__('No module storing personal data is currently switched on.', 'forge12-security')}</p>
                ) : activeStores.map((store) => (
                    <div key={store.id} className="f12-privacy-store">
                        <div className="f12-privacy-store__head">
                            <Database size={15} />
                            <strong>{store.label}</strong>
                            {store.personal
                                ? <span className="f12-badge f12-badge--warning">{__('Personal data', 'forge12-security')}</span>
                                : <span className="f12-badge">{__('No personal data', 'forge12-security')}</span>}
                        </div>
                        <p className="f12-text-secondary f12-privacy-store__purpose">{store.purpose}</p>
                        <ul className="f12-privacy-store__fields">
                            {store.fields.map((f, i) => <li key={i}>{f}</li>)}
                        </ul>
                        <p className="f12-privacy-store__retention">
                            <strong>{__('Deletion:', 'forge12-security')}</strong> {store.retention}
                            {' '}<span className="f12-text-secondary">{store.schedule}</span>
                        </p>
                        <code className="f12-privacy-store__table">{store.table}</code>
                    </div>
                ))}
            </Card>

            {inactiveStores.length > 0 && (
                <Card title={__('Switched off, so nothing is stored', 'forge12-security')}>
                    <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                        {__('These belong to modules that are not running here. They are listed so you can see they were considered — and so that switching one on later is a decision you know to revisit your policy for.', 'forge12-security')}
                    </p>
                    <ul className="f12-privacy-store__fields">
                        {inactiveStores.map((s) => (
                            <li key={s.id}>
                                <strong>{s.label}</strong>
                                {' — '}
                                <span className="f12-text-secondary">{s.purpose}</span>
                            </li>
                        ))}
                    </ul>
                </Card>
            )}

            <Card title={__('Disclosures that belong in your privacy policy', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {__('These send personal data to somebody else. Only these belong in the policy — and only while they are switched on here.', 'forge12-security')}
                </p>
                {renderTransfers(transfers.filter((t) => t.personal_data))}
            </Card>

            <Card title={__('Calls that carry no personal data', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {__('Your server makes these on its own behalf. They disclose nothing about any person — a list of installed versions, a licence key, a database download — so they do not belong in a privacy policy: declaring them would announce a disclosure of personal data that is not happening. They are listed here because it is reasonable to want to know what your server talks to.', 'forge12-security')}
                </p>
                {renderTransfers(transfers.filter((t) => !t.personal_data))}
            </Card>

            <Card title={__('Requests from the people concerned', 'forge12-security')}>
                <p style={{ marginTop: 0 }}>
                    <ShieldCheck size={15} style={{ verticalAlign: 'middle', marginRight: 6 }} />
                    {report?.rights?.export}
                </p>
                <p>{report?.rights?.erase}</p>
            </Card>

            <Card title={__('Draft for your privacy policy', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {__('Built from the figures above, so it describes this installation rather than the product in general. Anything switched off is left out, because a policy describing processing that is not happening is its own kind of wrong. Read it before you publish it and adjust the wording to the rest of your document.', 'forge12-security')}
                </p>

                <div className="f12-btn-group" style={{ marginBottom: 12 }}>
                    <button
                        className={`f12-btn f12-btn--small${lang === 'de' ? ' f12-btn--primary' : ''}`}
                        onClick={() => loadPolicy('de')}
                    >
                        {__('German', 'forge12-security')}
                    </button>
                    <button
                        className={`f12-btn f12-btn--small${lang === 'en' ? ' f12-btn--primary' : ''}`}
                        onClick={() => loadPolicy('en')}
                    >
                        {__('English', 'forge12-security')}
                    </button>
                    <button className="f12-btn f12-btn--small" onClick={copy} disabled={!policy}>
                        <Copy size={13} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                        {__('Copy', 'forge12-security')}
                    </button>
                </div>

                <textarea
                    className="f12-privacy-draft"
                    readOnly
                    rows={18}
                    value={policy?.text || ''}
                />
            </Card>

            {report?.generated_at && (
                <p className="f12-text-secondary" style={{ fontSize: 12 }}>
                    {sprintf(
                        /* translators: 1: plugin version, 2: date and time */
                        __('Forge12 Security %1$s, as configured on %2$s.', 'forge12-security'),
                        report.version,
                        report.generated_at
                    )}
                </p>
            )}
        </div>
    );
};

export default Privacy;

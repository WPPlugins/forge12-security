import { useState, useEffect, useCallback, useRef } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import Skeleton from '../components/Skeleton';
import { showToast } from '../components/Toast';
import useApi from '../hooks/useApi';
import { Database, Send, ShieldCheck, Copy, Eye, Info, Clock, Check, ChevronDown, RefreshCw, User } from 'lucide-react';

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
    const [copied, setCopied] = useState('');
    const draftRef = useRef(null);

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

    // The button says what happened, in its own place; where the browser refuses, the text is selected for the person to copy.
    const copy = async () => {
        const done = (text) => {
            setCopied(text);
            setTimeout(() => setCopied(''), 1600);
        };

        try {
            await navigator.clipboard.writeText(policy.text);
            done(__('Copied', 'forge12-security'));
        } catch (e) {
            draftRef.current?.select();
            done(__('Select and copy', 'forge12-security'));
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

    /** A heading with its sentence, above the card it belongs to. */
    const Section = ({ title, children }) => (
        <div className="f12-pv-section">
            <h3>{title}</h3>
            {children && <p>{children}</p>}
        </div>
    );

    /** What is in use shows in full; what is switched off folds into one line, so the policy only lists what happens. */
    const servicesNotUsed = (rows, title) => (rows.length === 0 ? null : (
        <details className="f12-pv-card f12-pv-card--flush f12-pv-off">
            <summary>
                <span className="f12-pv-tile"><Eye size={18} /></span>
                <span>
                    <strong>{title}</strong>
                    <small className="f12-pv-off__count">
                        {sprintf(
                            /* translators: %d: number of services */
                            _n('%d service is not used here', '%d services are not used here', rows.length, 'forge12-security'),
                            rows.length
                        )}
                    </small>
                </span>
                <ChevronDown size={16} className="f12-pv-off__chev" aria-hidden="true" />
            </summary>
            <div className="f12-pv-off__body">
                {rows.map((t) => (
                    <div key={t.id} className="f12-pv-off__row">
                        <strong>{t.label}</strong>
                        <span className="f12-text-secondary">{t.data}</span>
                    </div>
                ))}
            </div>
        </details>
    ));

    /** Disclosures of personal data: one card each, as wide as the page, only those switched on. */
    const renderDisclosures = (rows) => {
        const used = rows.filter((t) => t.active);

        return (
            <>
                {used.length === 0 ? (
                    <div className="f12-pv-card"><p className="f12-text-secondary" style={{ margin: 0 }}>{__('No disclosure of personal data is switched on here.', 'forge12-security')}</p></div>
                ) : (
                    <div className="f12-privacy-grid">
                        {used.map((t) => (
                            <article key={t.id} className="f12-pv-card f12-privacy-store">
                                <div className="f12-privacy-store__head">
                                    <span className="f12-pv-tile"><Send size={18} /></span>
                                    <strong>{t.label}</strong>
                                    {t.browser_side
                                        ? <span className="f12-badge f12-badge--warning f12-privacy-store__flag">{__('In the visitor\'s browser', 'forge12-security')}</span>
                                        : <span className="f12-badge f12-badge--warning f12-privacy-store__flag"><User size={11} style={{ marginRight: 4 }} />{__('Personal data', 'forge12-security')}</span>}
                                </div>
                                <p className="f12-privacy-store__purpose"><strong>{__('What is sent', 'forge12-security')}:</strong> {t.data}</p>
                                <code className="f12-privacy-store__table">{t.host}</code>
                            </article>
                        ))}
                    </div>
                )}
                {servicesNotUsed(rows.filter((t) => !t.active), __('Switched off, so nothing is disclosed', 'forge12-security'))}
            </>
        );
    };

    /** Calls without personal data: a compact list, again only what runs here. */
    const renderCalls = (rows) => {
        const used = rows.filter((t) => t.active);

        return (
            <>
                {used.length === 0 ? (
                    <div className="f12-pv-card"><p className="f12-text-secondary" style={{ margin: 0 }}>{__('None of these calls is made here.', 'forge12-security')}</p></div>
                ) : (
                    <div className="f12-pv-card f12-pv-card--flush f12-pv-calls">
                        {used.map((t) => (
                            <div key={t.id} className="f12-pv-calls__row">
                                <span className="f12-pv-calls__who">
                                    <strong>{t.label}</strong>
                                    <code className="f12-privacy-store__table">{t.host}</code>
                                </span>
                                <span className="f12-text-secondary f12-pv-calls__what">{t.data}</span>
                            </div>
                        ))}
                    </div>
                )}
                {servicesNotUsed(rows.filter((t) => !t.active), __('Not used here, so nothing is called', 'forge12-security'))}
            </>
        );
    };

    const activeStores = stores.filter((s) => s.active);
    const inactiveStores = stores.filter((s) => !s.active);
    const withPersonalData = activeStores.filter((s) => s.personal).length;
    const activeDisclosures = transfers.filter((t) => t.personal_data && t.active).length;

    return (
        <div className="f12-pv">
            <div className="f12-page-header">
                <div>
                    <h2>{__('Data Protection', 'forge12-security')}</h2>
                    <p className="f12-pv-lead">{__('What this website stores about people, how long, and what leaves the server. Read from the settings in force, not from the defaults.', 'forge12-security')}</p>
                </div>
                <div className="f12-page-header__actions">
                    <button className="f12-btn f12-btn--small" onClick={load}>
                        <RefreshCw size={13} style={{ verticalAlign: 'middle', marginRight: 6 }} />
                        {__('Refresh', 'forge12-security')}
                    </button>
                </div>
            </div>

            <div className="f12-pv-note" role="note">
                <Info size={16} aria-hidden="true" />
                <p>{__('A factual description of the software, to hand to whoever writes your privacy policy. It is not legal advice, and which legal basis applies to your site is for whoever is accountable for it.', 'forge12-security')}</p>
            </div>

            <div className="f12-privacy-stats">
                {[
                    [Database, withPersonalData, __('Stores with personal data', 'forge12-security')],
                    [ShieldCheck, activeStores.length - withPersonalData, __('Stores without personal data', 'forge12-security')],
                    [Send, activeDisclosures, __('Disclosures for your policy', 'forge12-security')],
                    [Eye, inactiveStores.length, __('Modules switched off', 'forge12-security')],
                ].map(([Icon, count, label]) => (
                    <div key={label} className="f12-pv-card f12-privacy-stat">
                        <span className="f12-pv-tile"><Icon size={18} /></span>
                        <div><strong>{count}</strong><span>{label}</span></div>
                    </div>
                ))}
            </div>

            <Section title={__('Personal data stored here', 'forge12-security')}>
                {__('Each store belongs to a module that is switched on.', 'forge12-security')}
            </Section>
            {activeStores.length === 0 ? (
                <div className="f12-pv-card"><p className="f12-text-secondary" style={{ margin: 0 }}>{__('No module storing personal data is currently switched on.', 'forge12-security')}</p></div>
            ) : (
                <div className="f12-privacy-grid">
                    {activeStores.map((store) => (
                        <article key={store.id} className="f12-pv-card f12-privacy-store">
                            <div className="f12-privacy-store__head">
                                <span className="f12-pv-tile"><Database size={18} /></span>
                                <strong>{store.label}</strong>
                                {store.personal
                                    ? <span className="f12-badge f12-badge--warning f12-privacy-store__flag"><User size={11} style={{ marginRight: 4 }} />{__('Personal data', 'forge12-security')}</span>
                                    : <span className="f12-badge f12-privacy-store__flag">{__('No personal data', 'forge12-security')}</span>}
                            </div>
                            <p className="f12-text-secondary f12-privacy-store__purpose">{store.purpose}</p>
                            <ul className="f12-privacy-store__fields">
                                {store.fields.map((f, i) => <li key={i}>{f}</li>)}
                            </ul>
                            <div className="f12-privacy-store__retention">
                                <Clock size={14} aria-hidden="true" />
                                <div>
                                    <strong>{__('Deletion:', 'forge12-security')}</strong> {store.retention}
                                    <small>{store.schedule}</small>
                                </div>
                            </div>
                            <code className="f12-privacy-store__table">{store.table}</code>
                        </article>
                    ))}
                </div>
            )}

            {inactiveStores.length > 0 && (
                <details className="f12-pv-card f12-pv-card--flush f12-pv-off">
                    <summary>
                        <span className="f12-pv-tile"><Eye size={18} /></span>
                        <span>
                            <strong>{__('Switched off, so nothing is stored', 'forge12-security')}</strong>
                            <small className="f12-pv-off__count">
                                {sprintf(
                                    /* translators: %d: number of modules */
                                    _n('%d module is not running here', '%d modules are not running here', inactiveStores.length, 'forge12-security'),
                                    inactiveStores.length
                                )}
                            </small>
                        </span>
                        <ChevronDown size={16} className="f12-pv-off__chev" aria-hidden="true" />
                    </summary>
                    <div className="f12-pv-off__body">
                        <p className="f12-text-secondary" style={{ margin: 0 }}>
                            {__('Listed so you can see they were considered. Switching one on later is a reason to revisit your policy.', 'forge12-security')}
                        </p>
                        {inactiveStores.map((s) => (
                            <div key={s.id} className="f12-pv-off__row">
                                <strong>{s.label}</strong>
                                <span className="f12-text-secondary">{s.purpose}</span>
                            </div>
                        ))}
                    </div>
                </details>
            )}

            <Section title={__('Disclosures that belong in your privacy policy', 'forge12-security')}>
                {__('These send personal data to somebody else. Only these belong in the policy, and only while they are switched on.', 'forge12-security')}
            </Section>
            {renderDisclosures(transfers.filter((t) => t.personal_data))}

            <Section title={__('Calls that carry no personal data', 'forge12-security')}>
                {__('Your server makes these on its own behalf. They disclose nothing about any person, so they do not belong in a privacy policy.', 'forge12-security')}
            </Section>
            {renderCalls(transfers.filter((t) => !t.personal_data))}

            <Section title={__('Requests from the people concerned', 'forge12-security')} />
            <div className="f12-pv-card f12-pv-rights">
                <p><Check size={15} aria-hidden="true" /><span>{report?.rights?.export}</span></p>
                <p><Check size={15} aria-hidden="true" /><span>{report?.rights?.erase}</span></p>
            </div>

            <Section title={__('Draft for your privacy policy', 'forge12-security')}>
                {__('Built from the figures above, so it describes this installation. Anything switched off is left out. Read it before you publish it.', 'forge12-security')}
            </Section>
            <div className="f12-pv-card">
                <div className="f12-pv-draftbar">
                    <div className="f12-pv-seg" role="group" aria-label={__('Language', 'forge12-security')}>
                        <button type="button" aria-pressed={lang === 'de'} onClick={() => loadPolicy('de')}>
                            {__('German', 'forge12-security')}
                        </button>
                        <button type="button" aria-pressed={lang === 'en'} onClick={() => loadPolicy('en')}>
                            {__('English', 'forge12-security')}
                        </button>
                    </div>
                    <button className="f12-btn f12-btn--small" onClick={copy} disabled={!policy}>
                        <Copy size={13} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                        {copied || __('Copy', 'forge12-security')}
                    </button>
                </div>

                <textarea
                    ref={draftRef}
                    className="f12-privacy-draft"
                    readOnly
                    rows={18}
                    value={policy?.text || ''}
                    aria-label={__('Draft for your privacy policy', 'forge12-security')}
                />
            </div>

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

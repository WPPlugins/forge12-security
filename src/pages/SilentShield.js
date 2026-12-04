import { useState, useEffect, useRef, useCallback } from '@wordpress/element';
import { __, sprintf, _n } from '@wordpress/i18n';
import { Link } from 'react-router-dom';
import {
    ExternalLink, ShieldCheck, Eye, Lock, Hash, SlidersHorizontal, Check, AlertTriangle, ArrowRight, Network, Zap,
} from 'lucide-react';
import { showToast } from '../components/Toast';
import { AreaChart, Donut, RingGauge, Sparkline, ColumnBars } from '../components/SilentShieldCharts';
import useApi from '../hooks/useApi';
import useSettings from '../hooks/useSettings';
import { ROUTES } from '../utils/constants';
import { getRegisteredRoutes, getSection } from '../utils/extensions';

// The page of the bot network belongs to the Pro add-on. The tile exists only while the add-on has put
// that page here, so the free plugin shows nothing in its place and promises nothing.
const NETWORK_PATH = '/network-reputation';

// The service's own pages, in the language of the signed-in person. Where a key
// is created, the agreement is accepted and the account is configured. Only ever
// a link a person follows.
const SERVICE_BASE = window.f12Security?.silentshield?.base || 'https://silentshield.io/en';
const serviceLink = (path) => SERVICE_BASE + path;

// What stands in for a saved key in what the server sends (see Extension_REST_Settings).
const SECRET_MASK = '••••••••';

const COLORS = {
    would: 'hsl(142, 66%, 40%)',
    blocked: 'hsl(358, 75%, 59%)',
    challenged: 'hsl(38, 92%, 50%)',
    blue: 'hsl(221, 83%, 53%)',
};

// ---- time, in words ----------------------------------------------------------

const ago = (time, now) => {
    const seconds = Math.max(0, now - time);
    if (seconds < 90) {
        return __('just now', 'forge12-security');
    }
    if (seconds < 3600) {
        const m = Math.round(seconds / 60);
        return sprintf(_n('%d minute ago', '%d minutes ago', m, 'forge12-security'), m);
    }
    if (seconds < 86400) {
        const h = Math.round(seconds / 3600);
        return sprintf(_n('%d hour ago', '%d hours ago', h, 'forge12-security'), h);
    }
    const d = Math.round(seconds / 86400);
    return sprintf(_n('%d day ago', '%d days ago', d, 'forge12-security'), d);
};

const timeLeft = (time, now) => {
    const seconds = time - now;
    if (seconds <= 0) {
        return __('expired', 'forge12-security');
    }
    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);
    const dayText = sprintf(_n('%d day', '%d days', days, 'forge12-security'), days);
    const hourText = sprintf(_n('%d hour', '%d hours', hours, 'forge12-security'), hours);
    if (days > 0) {
        return hours > 0 ? `${dayText} ${hourText}` : dayText;
    }
    if (hours > 0) {
        return hourText;
    }
    const m = Math.max(1, Math.round(seconds / 60));
    return sprintf(_n('%d minute', '%d minutes', m, 'forge12-security'), m);
};

const clock = (seconds) => new Date(seconds * 1000).toLocaleString(undefined, {
    day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit',
});

const reasonLabels = () => ({
    waf: __('Firewall block', 'forge12-security'),
    rate: __('Rate limit', 'forge12-security'),
    honeypot: __('Honeypot', 'forge12-security'),
    verify: __('Crawler check', 'forge12-security'),
});

// ---- example figures for the page before a key is set -----------------------

const exampleDays = () => {
    const would = [3, 7, 7, 11, 2, 5, 6, 9, 10, 7, 5, 11, 9, 5];
    const blocked = [0, 0, 1, 2, 0, 0, 1, 1, 2, 1, 0, 2, 1, 0];
    const challenged = [0, 1, 0, 1, 0, 1, 0, 2, 1, 1, 0, 1, 2, 0];
    return would.map((v, i) => {
        const date = new Date(Date.now() - (13 - i) * 86400000);
        const day = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
        return { day, would: v, blocked: blocked[i], challenged: challenged[i] };
    });
};

const EXAMPLE_HINTS = [0, 1, 2, 3, 0, 2, 1, 4, 5, 3, 2, 4, 6, 3];
const EXAMPLE_REASONS = { waf: 14, rate: 9, honeypot: 5, verify: 3 };

// ---- small pieces ------------------------------------------------------------

const sumKey = (days, key) => days.reduce((a, d) => a + (d[key] || 0), 0);

// Last seven days against the seven before: the change shown on a figure tile.
const trend = (values) => {
    const half = Math.floor(values.length / 2);
    const recent = values.slice(-half).reduce((a, v) => a + v, 0);
    const before = values.slice(-2 * half, -half).reduce((a, v) => a + v, 0);
    if (before === 0) {
        return recent > 0 ? { sign: 'up', text: '▲' } : { sign: 'flat', text: '–' };
    }
    const pct = Math.round(((recent - before) / before) * 100);
    if (pct === 0) {
        return { sign: 'flat', text: '= 0 %' };
    }
    return pct > 0 ? { sign: 'up', text: `▲ ${pct} %` } : { sign: 'down', text: `▼ ${Math.abs(pct)} %` };
};

const Figure = ({ id, label, value, values, color, tone, note }) => {
    const t = trend(values);
    const chip = t.sign === 'up' ? tone : 'flat';

    return (
        <div className="f12-ss-card f12-ss-figure">
            <div className="f12-ss-figure__label">{label}</div>
            <div className="f12-ss-figure__row">
                <span className="f12-ss-figure__value">{value}</span>
                <span className={`f12-ss-chip f12-ss-chip--${chip}`}>{t.text}</span>
            </div>
            <Sparkline id={id} values={values} color={color} />
            <div className="f12-ss-figure__note">{note}</div>
        </div>
    );
};

const Legend = ({ items }) => (
    <div className="f12-ss-legend">
        {items.map((item) => (
            <span key={item.label} className="f12-ss-legend__item">
                <span className="f12-ss-dot" style={{ background: item.color }} />
                {item.label}
            </span>
        ))}
    </div>
);

const BarList = ({ rows }) => (
    <div className="f12-ss-bars">
        {rows.map((row, i) => (
            <div key={row.label} className="f12-ss-bars__row">
                <div className="f12-ss-bars__head">
                    <span>{row.label}</span>
                    <span><strong>{row.value}</strong> <span className="f12-ss-muted">{row.pct} %</span></span>
                </div>
                <div className="f12-ss-bars__track">
                    <div className="f12-ss-bars__fill" style={{ width: `${row.pct}%`, background: row.color || COLORS.would, opacity: 1 - i * 0.16 }} />
                </div>
            </div>
        ))}
    </div>
);

const toRows = (map) => {
    const labels = reasonLabels();
    const entries = Object.entries(map || {}).filter(([, n]) => n > 0);
    const total = entries.reduce((a, [, n]) => a + n, 0);
    return entries.map(([key, n]) => ({ label: labels[key] || key, value: n, pct: Math.round((n / Math.max(total, 1)) * 100) }));
};

/**
 * The preview before a key is set: the same tiles and charts as the real page,
 * filled with example numbers.
 */
const ExampleOverview = () => {
    const days = exampleDays();
    const would = days.map((d) => d.would);
    const hits = days.map((d) => d.would + d.blocked + d.challenged);
    const blockedOrChallenged = days.map((d) => d.blocked + d.challenged);

    return (
        <>
            <div className="f12-ss-kpis" style={{ marginBottom: 16 }}>
                <Figure id="ex-k1" label={__('List matches', 'forge12-security')} value="123" values={hits} color={COLORS.challenged} tone="warn" note={__('Requests that matched the list', 'forge12-security')} />
                <Figure id="ex-k2" label={__('Would have acted', 'forge12-security')} value="97" values={would} color={COLORS.would} tone="warn" note={__('Recorded, nothing done (Log only)', 'forge12-security')} />
                <Figure id="ex-k3" label={__('Blocked or challenged', 'forge12-security')} value="26" values={blockedOrChallenged} color={COLORS.blocked} tone="danger" note={__('Mode: Log only', 'forge12-security')} />
                <Figure id="ex-k4" label={__('Hints sent', 'forge12-security')} value="31" values={EXAMPLE_HINTS} color={COLORS.blue} tone="ok" note={__('Nothing sent yet', 'forge12-security')} />
            </div>
            <div className="f12-ss-pv">
                <div className="f12-ss-subcard">
                    <h3>{__('Activity per day', 'forge12-security')}</h3>
                    <AreaChart
                        id="ex-main"
                        label={__('Example: activity per day', 'forge12-security')}
                        days={days}
                        series={[
                            { key: 'would', label: __('Would have acted', 'forge12-security'), color: COLORS.would },
                            { key: 'blocked', label: __('Blocked', 'forge12-security'), color: COLORS.blocked },
                            { key: 'challenged', label: __('Challenge', 'forge12-security'), color: COLORS.challenged },
                        ]}
                    />
                </div>
                <div className="f12-ss-subcard f12-ss-center">
                    <h3 style={{ alignSelf: 'flex-start' }}>{__('Distribution', 'forge12-security')}</h3>
                    <Donut
                        label={__('Example: distribution of the events', 'forge12-security')}
                        caption={__('Events', 'forge12-security')}
                        total={123}
                        segments={[
                            { value: 97, color: COLORS.would },
                            { value: 12, color: COLORS.blocked },
                            { value: 14, color: COLORS.challenged },
                        ]}
                    />
                </div>
                <div className="f12-ss-subcard">
                    <h3>{__('Reasons for the hints', 'forge12-security')}</h3>
                    <BarList rows={toRows(EXAMPLE_REASONS)} />
                </div>
            </div>
        </>
    );
};

// ---- what each key is doing, in words ---------------------------------------

/**
 * One line per key: is it accepted, is it used, and if not, what to do next.
 * `code` is what the last check found (see SilentShield_Diagnosis); a key that
 * has not been checked says so, and the switch that decides whether the server
 * key is used at all is read live, since it can change after the check.
 */
const describeWebsiteKey = (code, hasKey) => {
    if (!hasKey || code === 'none') {
        return { tone: 'idle', title: __('No key entered', 'forge12-security') };
    }
    switch (code) {
        case 'ok':
            return { tone: 'ok', title: __('Accepted by SilentShield', 'forge12-security') };
        case 'invalid':
            return { tone: 'bad', title: __('SilentShield refused this key.', 'forge12-security'), hint: __('Check it, or create a new one in the dashboard.', 'forge12-security') };
        case 'unreachable':
            return { tone: 'warn', title: __('The service could not be reached.', 'forge12-security'), hint: __('Logins are allowed through unchecked until it can be.', 'forge12-security') };
        case 'unexpected':
            return { tone: 'warn', title: __('The service answered with something unexpected.', 'forge12-security') };
        default:
            return { tone: 'idle', title: __('Not checked yet.', 'forge12-security'), hint: __('Press Check key.', 'forge12-security') };
    }
};

const describeServerKey = (code, hasKey, loginCheckOn, agreementMissing) => {
    if (!hasKey || code === 'none') {
        return { tone: 'idle', title: __('No key entered', 'forge12-security') };
    }
    if (!loginCheckOn) {
        return {
            tone: 'warn',
            title: __('Not used yet: the login check is switched off.', 'forge12-security'),
            hint: __('The server key is only used while the login check is on. Switch it on under Parts.', 'forge12-security'),
        };
    }
    if (agreementMissing || code === 'avv_required') {
        return {
            tone: 'warn',
            title: __('Data processing agreement missing.', 'forge12-security'),
            hint: __('Accept it under Billing & invoices, then press Check key.', 'forge12-security'),
            href: serviceLink('/app/settings/billing'),
            linkLabel: __('Open Billing & invoices', 'forge12-security'),
        };
    }
    switch (code) {
        case 'ok':
            return { tone: 'ok', title: __('Connected: the service answers with this key.', 'forge12-security') };
        case 'feature_off':
            return {
                tone: 'warn',
                title: __('Your account does not have this yet.', 'forge12-security'),
                hint: __('SilentShield switches the bot hints and the reputation list on account by account. The plugin asks again once a day.', 'forge12-security'),
            };
        case 'invalid_key':
            return {
                tone: 'bad',
                title: __('SilentShield refused this key.', 'forge12-security'),
                hint: __('Create a new server key under API keys.', 'forge12-security'),
                href: serviceLink('/app/api-keys'),
                linkLabel: __('Open the API keys', 'forge12-security'),
            };
        case 'rate_limited':
            return { tone: 'warn', title: __('The service asked us to wait.', 'forge12-security'), hint: __('The plugin asks again later.', 'forge12-security') };
        case 'unreachable':
            return { tone: 'warn', title: __('The service could not be reached.', 'forge12-security'), hint: __('Nothing is sent until it can be.', 'forge12-security') };
        case 'http_error':
            return { tone: 'warn', title: __('The service answered with something unexpected.', 'forge12-security') };
        default:
            return { tone: 'idle', title: __('Not checked yet.', 'forge12-security'), hint: __('Press Check key.', 'forge12-security') };
    }
};

/**
 * Logins let through without the behaviour check (F12S-122): why, and where to look.
 *
 * @param {string} reason Code the login check wrote to the log (see note_unchecked()).
 * @return {{text: string, href: string, linkLabel: string}} What to say and where to look.
 */
const describeUnchecked = (reason) => {
    switch (reason) {
        case 'quota':
            return {
                text: __('Your SilentShield quota is used up.', 'forge12-security'),
                href: serviceLink('/app/settings/billing'),
                linkLabel: __('Check your plan in the SilentShield dashboard', 'forge12-security'),
            };
        case 'paused':
            return {
                text: __('SilentShield has paused the check for your account.', 'forge12-security'),
                href: serviceLink('/login'),
                linkLabel: __('Check your account in the SilentShield dashboard', 'forge12-security'),
            };
        case 'key':
            return {
                text: __('SilentShield did not accept the website key.', 'forge12-security'),
                href: serviceLink('/app/api-keys'),
                linkLabel: __('Check the key in the SilentShield dashboard', 'forge12-security'),
            };
        case 'rate':
            return {
                text: __('SilentShield asked the plugin to slow down.', 'forge12-security'),
                href: serviceLink('/login'),
                linkLabel: __('Check your account in the SilentShield dashboard', 'forge12-security'),
            };
        default:
            return {
                text: __('SilentShield gave no usable verdict.', 'forge12-security'),
                href: serviceLink('/login'),
                linkLabel: __('Check your account in the SilentShield dashboard', 'forge12-security'),
            };
    }
};

const UncheckedNotice = ({ reason, time, now }) => {
    const info = describeUnchecked(reason);
    return (
        <div className="f12-notice f12-notice--warning f12-ss-notice" role="status">
            <AlertTriangle size={18} aria-hidden="true" />
            <div>
                <strong>
                    {time
                        ? sprintf(
                            /* translators: %s: how long ago, e.g. "5 minutes ago" */
                            __('Logins were let through without the behaviour check (%s).', 'forge12-security'),
                            ago(time, now)
                        )
                        : __('Logins are let through without the behaviour check.', 'forge12-security')}
                </strong>
                {' '}
                {info.text}
                {' '}
                <a href={info.href} target="_blank" rel="noopener noreferrer">
                    {info.linkLabel} <ExternalLink size={11} />
                </a>
                {' · '}
                <Link to={ROUTES.LOGS}>{__('See the log', 'forge12-security')}</Link>
            </div>
        </div>
    );
};

const KeyStatus = ({ info, checked }) => (
    <div className={`f12-ss-keystatus f12-ss-keystatus--${info.tone}`}>
        <span className="f12-ss-dot" />
        <div>
            <strong>{info.title}</strong>
            {info.hint && <span> {info.hint}</span>}
            {info.href && (
                <>
                    {' '}
                    <a href={info.href} target="_blank" rel="noopener noreferrer">{info.linkLabel} <ExternalLink size={11} /></a>
                </>
            )}
            {checked && <span className="f12-ss-muted"> · {checked}</span>}
        </div>
    </div>
);
const SilentShield = () => {
    const { get, post } = useApi();
    const { settings, saveSettings, loadSettings } = useSettings();

    const [status, setStatus] = useState(null);
    const [localValues, setLocalValues] = useState({});
    const touched = useRef(new Set());
    // Saves of a key that are still on their way. Leaving a field and pressing "Check
    // key" are two events a moment apart, and the check must not ask the server before
    // the server has the key.
    const keySaves = useRef(Promise.resolve());
    const [testing, setTesting] = useState(false);
    const [testResult, setTestResult] = useState(null);

    const loadStatus = useCallback(async () => {
        try {
            setStatus(await get('/silentshield/status'));
        } catch (e) {
            setStatus(null);
        }
    }, []);

    useEffect(() => {
        loadStatus();
    }, []);

    // A saved key reaches the browser only as a flag; a typed one is held here.
    const hasWebsiteKey = !!(localValues.hardening_silentshield_api_key || settings.hardening_silentshield_api_key || settings.hardening_silentshield_api_key_saved);
    // What decides which view is shown: only a key that is saved. A typed one counts
    // for the status lines, but switching the view on the first character removes the
    // field being typed in, and its blur - the save - never happens.
    const savedWebsiteKey = !!(settings.hardening_silentshield_api_key || settings.hardening_silentshield_api_key_saved);

    // The first-run view and the connected one hold the key fields at different places,
    // so changing from one to the other while a key is being typed would remove the
    // field in use. The switch waits until no key field has the focus.
    const [editing, setEditing] = useState(false);
    const [connected, setConnected] = useState(savedWebsiteKey);
    useEffect(() => {
        if (!savedWebsiteKey) {
            setConnected(false);
            return undefined;
        }
        if (editing) {
            return undefined;
        }
        const timer = setTimeout(() => setConnected(true), 800);
        return () => clearTimeout(timer);
    }, [savedWebsiteKey, editing]);
    const hasServerKey = !!(localValues.hardening_silentshield_server_key || settings.hardening_silentshield_server_key || settings.hardening_silentshield_server_key_saved);
    const agreementMissing = !!(status?.connection?.avv_required || settings.hardening_silentshield_avv_required);

    const handleToggle = async (key, value) => {
        const result = await saveSettings({ [key]: value });
        if (result) {
            showToast(__('Setting updated.', 'forge12-security'));
            await loadStatus();
        }
    };

    // Keys are saved when the field is left, not while it is typed in: a saved key
    // shows as an empty field, so a half-typed one would replace the real key
    // after the first character.
    const handleSecretInput = (key, value) => {
        touched.current.add(key);
        setLocalValues((prev) => ({ ...prev, [key]: value }));
    };

    const handleSecretBlur = async (key) => {
        if (!touched.current.has(key)) {
            return;
        }
        touched.current.delete(key);

        const value = localValues[key] ?? '';
        if (value === SECRET_MASK) {
            return;
        }

        const job = saveSettings({ [key]: value });
        keySaves.current = Promise.all([keySaves.current, job]);
        const result = await job;
        if (result) {
            showToast(__('Setting updated.', 'forge12-security'));
            await loadStatus();
        }
    };

    // Asks the service about the website key, and asks the reputation service
    // again while it is at it (the endpoint does both).
    const debugUntil = status?.debug_until || 0;
    const debugOn = debugUntil > (status?.now || Math.floor(Date.now() / 1000));

    const toggleDebug = async () => {
        try {
            await post('/silentshield/debug', { on: !debugOn });
            await loadStatus();
        } catch (e) {
            showToast(__('The setting could not be changed.', 'forge12-security'));
        }
    };

    const checkKey = async () => {
        setTesting(true);
        setTestResult(null);
        try {
            // A save that was started by leaving a field is waited for, and whatever
            // was typed and not yet left is saved first, so the check always asks
            // about what is on screen.
            await keySaves.current;
            for (const key of [...touched.current]) {
                touched.current.delete(key);
                const pending = localValues[key] ?? '';
                if (pending !== '' && pending !== SECRET_MASK && !(await saveSettings({ [key]: pending }))) {
                    setTestResult({ ok: false, message: __('The key could not be saved.', 'forge12-security') });
                    return;
                }
            }
            const typed = localValues.hardening_silentshield_api_key ?? '';
            setTestResult(await post('/hardening/silentshield/test', { key: typed === SECRET_MASK ? '' : typed }));
            await loadSettings();
            await loadStatus();
        } catch (e) {
            setTestResult({ ok: false, message: __('The check could not be run.', 'forge12-security') });
        } finally {
            setTesting(false);
        }
    };

    const now = status?.now || Math.floor(Date.now() / 1000);
    const feed = status?.feed;
    const reports = status?.reports;
    const activity = status?.activity;
    const days = (activity?.days || []).map((d) => ({ ...d, hits: d.would + d.blocked + d.challenged }));
    const totals = activity?.totals || { would: 0, blocked: 0, challenged: 0, passed: 0 };
    const enforcing = status?.switches?.feed_mode === 'enforce';

    const stateBadge = () => {
        if (!hasWebsiteKey) {
            return { tone: 'idle', text: __('Not set up', 'forge12-security') };
        }
        if (agreementMissing) {
            return { tone: 'warn', text: __('Agreement missing', 'forge12-security') };
        }
        if (!settings.hardening_silentshield_enabled) {
            return { tone: 'idle', text: __('Switched off', 'forge12-security') };
        }
        return { tone: 'ok', text: __('Active', 'forge12-security') };
    };
    const badge = stateBadge();

    // SS-signals:start
    const diagnosis = status?.diagnosis;
    const checkedText = diagnosis?.time ? sprintf(__('Checked %s', 'forge12-security'), ago(diagnosis.time, now)) : '';
    const websiteStatus = describeWebsiteKey(diagnosis?.website, hasWebsiteKey);
    // Logins let through unchecked: the log of the last 24 h says so, or the last key
    // check found the website key refused while the login check is on (F12S-122).
    const unchecked = status?.unchecked
        || (diagnosis?.website === 'invalid' && settings.hardening_silentshield_enabled ? { reason: 'key', time: 0 } : null);
    const serverStatus = describeServerKey(diagnosis?.server, hasServerKey, !!settings.hardening_silentshield_enabled, agreementMissing);

    // Both keys, always together and always alike, in the first-run view and in the connected one.
    const keyFields = (
        <>
            <div className="f12-form-group">
                <label>{__('Website key', 'forge12-security')}</label>
                <input
                    type="password"
                    value={localValues.hardening_silentshield_api_key ?? ''}
                    onChange={(e) => handleSecretInput('hardening_silentshield_api_key', e.target.value)}
                    onFocus={() => setEditing(true)}
                    onBlur={async () => { await handleSecretBlur('hardening_silentshield_api_key'); setEditing(false); }}
                    placeholder={settings.hardening_silentshield_api_key_saved ? SECRET_MASK : 'ss_...'}
                    autoComplete="off"
                />
                <KeyStatus info={websiteStatus} checked={checkedText} />
                <small>
                    {__('Used by the login check. Without a key nothing is checked and every login proceeds as before.', 'forge12-security')}{' '}
                    <a href={serviceLink('/app/api-keys')} target="_blank" rel="noopener noreferrer">{__('View keys in the dashboard', 'forge12-security')} <ExternalLink size={11} /></a>
                </small>
            </div>
            <div className="f12-form-group">
                <label>{__('Server key', 'forge12-security')}</label>
                <input
                    type="password"
                    value={localValues.hardening_silentshield_server_key ?? ''}
                    onChange={(e) => handleSecretInput('hardening_silentshield_server_key', e.target.value)}
                    onFocus={() => setEditing(true)}
                    onBlur={async () => { await handleSecretBlur('hardening_silentshield_server_key'); setEditing(false); }}
                    placeholder={settings.hardening_silentshield_server_key_saved ? SECRET_MASK : 'ss_...'}
                    autoComplete="off"
                />
                <KeyStatus info={serverStatus} checked={checkedText} />
                <small>
                    {__('For the bot hints and the reputation list, not the website key. It is shown only once.', 'forge12-security')}{' '}
                    <a href={serviceLink('/app/api-keys')} target="_blank" rel="noopener noreferrer">{__('Open the API keys', 'forge12-security')} <ExternalLink size={11} /></a>
                </small>
            </div>
        </>
    );

    // What the check is doing, then what it found. Shown under the button in both views.
    const checkFeedback = testing ? (
        <div className="f12-notice" role="status" style={{ marginTop: 10, display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="f12-spinner" />
            <span>{__('Asking SilentShield about both keys. This takes a few seconds.', 'forge12-security')}</span>
        </div>
    ) : (testResult && (
        <div className={`f12-notice${testResult.ok ? '' : ' f12-notice--warning'}`} role="status" style={{ marginTop: 10 }}>
            {testResult.message}
        </div>
    ));

    const bothKeys = hasWebsiteKey && hasServerKey;
    const checkButton = (
        <>
            <button className="f12-btn f12-btn--small" disabled={testing || !bothKeys} onClick={checkKey}>
                {testing && <span className="f12-spinner" />}
                {testing ? __('Checking…', 'forge12-security') : __('Check key', 'forge12-security')}
            </button>
            {!bothKeys && <span className="f12-ss-muted">{__('Enter both keys to check them.', 'forge12-security')}</span>}
        </>
    );

    const sentDays = (reports?.days || []).map((d) => d.count);
    const browserRows = toRows(reports?.browsers);
    const browserText = browserRows.map((r) => `${r.label} ${r.pct} %`).join(', ');
    const hintsKnown = reports?.last;

    const eventRows = [
        ...((activity?.recent || []).map((r) => ({ time: r.time, text: r.description, count: r.count > 1 ? `${r.count}×` : '' }))),
        ...((status?.traffic || []).map((r) => ({ time: r.time, text: r.description, count: '' }))),
    ].sort((a, b) => b.time - a.time).slice(0, 8);

    const parts = [
        {
            key: 'hardening_silentshield_enabled',
            save: (v) => handleToggle('hardening_silentshield_enabled', v),
            title: __('Login behaviour check', 'forge12-security'),
            text: __('Tells people from scripts on login, registration and password reset forms.', 'forge12-security'),
            sent: __('The IP address of visitors to those forms reaches the service.', 'forge12-security'),
            needsServerKey: false,
        },
        {
            key: 'hardening_silentshield_report_bots',
            save: (v) => handleToggle('hardening_silentshield_report_bots', v),
            title: __('Report bot hints', 'forge12-security'),
            text: __('Reports when the firewall blocks, a honeypot catches or a crawler fails the check. These are hints, not proof: a legitimate visitor who trips the firewall is reported too.', 'forge12-security'),
            sent: __('A keyed hash of the network segment and User-Agent, a reason code and the hour. Never the IP address or the User-Agent.', 'forge12-security'),
            needsServerKey: true,
        },
        {
            key: 'hardening_silentshield_report_humans',
            save: (v) => handleToggle('hardening_silentshield_report_humans', v),
            title: __('Human features', 'forge12-security'),
            text: __('Browser family and main language of logins judged to be human.', 'forge12-security'),
            sent: __('Two coarse values, for example firefox and de. No identifier.', 'forge12-security'),
            needsServerKey: true,
        },
        {
            key: 'hardening_silentshield_use_feed',
            save: (v) => handleToggle('hardening_silentshield_use_feed', v),
            title: __('Use reputation list', 'forge12-security'),
            text: __('Matches requests on your server against known bot fingerprints. A challenge is a computing task in the browser that only slows simple bots down; an attacker willing to compute gets through.', 'forge12-security'),
            sent: __('Nothing about your visitors.', 'forge12-security'),
            needsServerKey: true,
            mode: true,
        },
    ];

    // The state of the bot network is the add-on's to tell: it stands on the tile only when the add-on delivers it.
    const NetworkStatus = getSection('silentshield', 'network_status');

    return (
        <div className="f12-ss f12-animate-fade-in">
            <div className="f12-ss-top">
                <h1>{__('SilentShield', 'forge12-security')}</h1>
                <span className={`f12-ss-badge f12-ss-badge--${badge.tone}`}>{badge.tone === 'ok' ? '● ' : ''}{badge.text}</span>
                <span className="f12-ss-grow" />
                {connected && <span className="f12-ss-range">{__('Last 14 days', 'forge12-security')}</span>}
                <a href={SERVICE_BASE} target="_blank" rel="noopener noreferrer">
                    {__('Open silentshield.io', 'forge12-security')} <ExternalLink size={11} />
                </a>
            </div>

            <div className="f12-ss-tiles">
                <div className="f12-pv-card f12-ss-tile">
                    <span className="f12-pv-tile"><Zap size={18} /></span>
                    <span className="f12-ss-tile__text">
                        <strong>{__('SilentShield Dashboard', 'forge12-security')}</strong>
                        <span>{__('Manage account, API keys & statistics', 'forge12-security')}</span>
                    </span>
                    <a className="f12-btn f12-btn--small" href={serviceLink('/login')} target="_blank" rel="noopener noreferrer">
                        {__('Login', 'forge12-security')} <ExternalLink size={12} />
                    </a>
                </div>
                {getRegisteredRoutes().some((route) => route.path === NETWORK_PATH) && (
                    <div className="f12-pv-card f12-ss-tile f12-ss-tile--net">
                        <span className="f12-pv-tile"><Network size={18} /></span>
                        <span className="f12-ss-tile__text">
                            <strong>{__('Bot network', 'forge12-security')}</strong>
                            <span>{__('Websites share hints about bots', 'forge12-security')}</span>
                        </span>
                        {typeof NetworkStatus === 'function' && <NetworkStatus />}
                        <Link className="f12-btn f12-btn--small" to={NETWORK_PATH}>{__('Open', 'forge12-security')}</Link>
                    </div>
                )}
            </div>

            {!connected && (
                <>
                    <section className="f12-ss-card f12-ss-hero">
                        <div className="f12-ss-hero__copy">
                            <span className="f12-ss-badge f12-ss-badge--ok f12-ss-badge--self">{__('Bot defence by Forge12, operated from Germany', 'forge12-security')}</span>
                            <h2>{__('Tell people from bots apart', 'forge12-security')}</h2>
                            <p>{__('A behaviour check for your login and a reputation list that is matched on your own server. Watch first, decide later: everything stays off until you switch it on.', 'forge12-security')}</p>
                            <div className="f12-ss-cta">
                                <a className="f12-btn f12-btn--primary f12-btn--lg" href={serviceLink('/register')} target="_blank" rel="noopener noreferrer">
                                    {__('Register for free', 'forge12-security')} <ExternalLink size={13} />
                                </a>
                            </div>
                            <div className="f12-ss-muted">
                                <a href={serviceLink('/login')} target="_blank" rel="noopener noreferrer">{__('Already registered? Sign in', 'forge12-security')}</a>
                                {' · '}
                                <a href={serviceLink('/pricing')} target="_blank" rel="noopener noreferrer">{__('Plans and prices', 'forge12-security')}</a>
                            </div>
                        </div>
                        <div className="f12-ss-example">
                            <span className="f12-ss-example__tag">{__('Example', 'forge12-security')}</span>
                            <div className="f12-ss-figure__label">{__('Activity per day', 'forge12-security')}</div>
                            <AreaChart
                                id="ss-hero"
                                label={__('Example: activity per day', 'forge12-security')}
                                days={exampleDays()}
                                series={[
                                    { key: 'would', label: __('Would have acted', 'forge12-security'), color: COLORS.would },
                                    { key: 'blocked', label: __('Blocked', 'forge12-security'), color: COLORS.blocked },
                                ]}
                            />
                            <div className="f12-ss-trio-numbers">
                                <div><strong>97</strong><span>{__('Would have acted', 'forge12-security')}</span></div>
                                <div><strong>12</strong><span>{__('Blocked', 'forge12-security')}</span></div>
                                <div><strong>31</strong><span>{__('Hints sent', 'forge12-security')}</span></div>
                            </div>
                        </div>
                    </section>

                    <section>
                        <h2 className="f12-ss-h2">{__('Why SilentShield', 'forge12-security')}</h2>
                        <div className="f12-ss-grid f12-ss-grid--3">
                            {[
                                [ShieldCheck, __('From Germany, without Google', 'forge12-security'), __('The service runs on servers in Germany. No Google script in your visitors\' browsers.', 'forge12-security')],
                                [Eye, __('Watch first, then decide', 'forge12-security'), __('In "Log only" the list shows who it would affect and never acts.', 'forge12-security')],
                                [Lock, __('Nobody gets locked out', 'forge12-security'), __('On the login page and in wp-admin a block turns into a task. If the service is down, your site carries on as normal.', 'forge12-security')],
                                [Hash, __('Pseudonymous, not anonymous', 'forge12-security'), __('Hints carry a pseudonymous fingerprint instead of the IP address or the User-Agent in clear text. It is pseudonymous, not anonymous: whoever holds the key can recompute the value for an address they already know.', 'forge12-security')],
                                [SlidersHorizontal, __('Every part has its own switch', 'forge12-security'), __('Everything is off until you switch it on. Every send is written to the audit log with what it contained.', 'forge12-security')],
                                [Check, __('Matched on your server', 'forge12-security'), __('The list is compared on your server. Nothing about your visitors goes to the service for that.', 'forge12-security')],
                            ].map(([Icon, title, text]) => (
                                <div key={title} className="f12-ss-card f12-ss-reason">
                                    <span className="f12-ss-icon"><Icon size={20} /></span>
                                    <h3>{title}</h3>
                                    <p>{text}</p>
                                </div>
                            ))}
                        </div>
                    </section>

                    <section className="f12-ss-card f12-ss-big">
                        <div className="f12-ss-head">
                            <h2>{__('How it works', 'forge12-security')}</h2>
                        </div>
                        <p className="f12-ss-muted" style={{ margin: '0 0 18px' }}>
                            {__('Your server stays the one that decides. SilentShield only supplies the knowledge.', 'forge12-security')}
                        </p>
                        <div className="f12-ss-flow">
                            {[
                                ['plain', __('Visitor', 'forge12-security'), __('A request arrives', 'forge12-security'), __('Your website, as usual.', 'forge12-security')],
                                ['own', __('Your server', 'forge12-security'), __('Firewall and honeypot', 'forge12-security'), __('Spot unusual requests.', 'forge12-security')],
                                ['service', __('Hint', 'forge12-security'), __('Only a pseudonymous fingerprint', 'forge12-security'), __('Network segment and User-Agent, never in clear text.', 'forge12-security')],
                                ['service', __('SilentShield', 'forge12-security'), __('Learns and builds the list', 'forge12-security'), __('Signed, for your account only.', 'forge12-security')],
                                ['own', __('Your server', 'forge12-security'), __('Matches locally', 'forge12-security'), __('The decision stays with you.', 'forge12-security')],
                            ].map(([kind, where, title, text], i, all) => (
                                <div key={`${where}${i}`} className="f12-ss-flow__cell">
                                    <div className={`f12-ss-flow__box f12-ss-flow__box--${kind}`}>
                                        <div className="f12-ss-flow__where">{where}</div>
                                        <div className="f12-ss-flow__title">{title}</div>
                                        <div className="f12-ss-flow__text">{text}</div>
                                    </div>
                                    {i < all.length - 1 && <span className="f12-ss-flow__arrow"><ArrowRight size={16} /></span>}
                                </div>
                            ))}
                        </div>
                        <div className="f12-ss-outcomes">
                            <span className="f12-ss-muted">{__('Then your server decides:', 'forge12-security')}</span>
                            <span className="f12-ss-chip f12-ss-chip--ok f12-ss-chip--lg">{__('Let through', 'forge12-security')}</span>
                            <span className="f12-ss-chip f12-ss-chip--warn f12-ss-chip--lg">{__('Short computing task', 'forge12-security')}</span>
                            <span className="f12-ss-chip f12-ss-chip--danger f12-ss-chip--lg">{__('Block', 'forge12-security')}</span>
                            <span className="f12-ss-muted">{__('In "Log only" it only records what would happen.', 'forge12-security')}</span>
                        </div>
                    </section>

                    <section className="f12-ss-card f12-ss-big">
                        <div className="f12-ss-head">
                            <h2>{__('What it could look like for you', 'forge12-security')}</h2>
                            <span className="f12-ss-muted">{__('Example data. Your numbers appear here once you are connected.', 'forge12-security')}</span>
                        </div>
                        <ExampleOverview />
                    </section>

                    <section className="f12-ss-card f12-ss-big">
                        <h2 style={{ margin: '0 0 16px' }}>{__('Get started', 'forge12-security')}</h2>
                        <div className="f12-ss-grid f12-ss-grid--3" style={{ gap: 20 }}>
                            {[
                                [__('Get a key', 'forge12-security'), __('Free at silentshield.io. For the login check it is enough at once.', 'forge12-security')],
                                [__('Enter it here', 'forge12-security'), __('Paste the website key below. Nothing is switched on by itself.', 'forge12-security')],
                                [__('Unlock more', 'forge12-security'), __('Create the server key in the dashboard under API keys and accept the data processing agreement under Billing & invoices.', 'forge12-security')],
                            ].map(([title, text], i) => (
                                <div key={title} className="f12-ss-step">
                                    <span className="f12-ss-step__n">{i + 1}</span>
                                    <div><strong>{title}</strong><div className="f12-ss-muted">{text}</div></div>
                                </div>
                            ))}
                        </div>
                        <div className="f12-ss-keyfield">
                            {keyFields}
                            {checkButton}
                            {checkFeedback}
                        </div>
                    </section>

                    <section className="f12-ss-grid f12-ss-grid--3">
                        {[
                            [__('What does a visitor see?', 'forge12-security'), __('Normally nothing. Only someone who matches the list while the mode is Enforce gets a short computing task in the browser, never picture puzzles.', 'forge12-security')],
                            [__('What if the service cannot be reached?', 'forge12-security'), __('Then everything passes. Your site carries on, the notice appears here, and the plugin asks again later.', 'forge12-security')],
                            [__('What does it cost?', 'forge12-security'), __('Registering costs nothing. Plans and prices are on silentshield.io.', 'forge12-security')],
                        ].map(([q, a]) => (
                            <div key={q} className="f12-ss-card f12-ss-faq"><strong>{q}</strong><div className="f12-ss-muted">{a}</div></div>
                        ))}
                    </section>

                    <p className="f12-ss-muted f12-ss-note">
                        {__('A data processing agreement (AVV) has to be on record for your SilentShield account before the bot hints and the reputation list work. You accept it in the dashboard under Billing & invoices.', 'forge12-security')}{' '}
                        <a href={serviceLink('/dpa')} target="_blank" rel="noopener noreferrer">{__('Read the data processing agreement', 'forge12-security')}</a>
                    </p>
                </>
            )}

            {connected && (
                <>
                    {unchecked && <UncheckedNotice reason={unchecked.reason} time={unchecked.time} now={now} />}

                    {agreementMissing && (
                        <div className="f12-notice f12-notice--warning f12-ss-notice">
                            <AlertTriangle size={18} />
                            <div>
                                {__('SilentShield refused the request because no data processing agreement (AVV) is on record for this account. Accept it in the SilentShield dashboard under Billing & invoices, then press Check key, or enter the server key again, to try again. Until then nothing is sent and no list is loaded; the plugin also asks again by itself once a day.', 'forge12-security')}
                                {' '}
                                <a href={serviceLink('/app/settings/billing')} target="_blank" rel="noopener noreferrer">
                                    {__('Open Billing & invoices', 'forge12-security')} <ExternalLink size={11} />
                                </a>
                            </div>
                        </div>
                    )}

                    <div className="f12-ss-kpis">
                        <Figure
                            id="ss-k1"
                            label={__('List matches', 'forge12-security')}
                            value={sumKey(days, 'hits')}
                            values={days.map((d) => d.hits)}
                            color={COLORS.challenged}
                            tone="warn"
                            note={__('Requests that matched the list', 'forge12-security')}
                        />
                        <Figure
                            id="ss-k2"
                            label={__('Would have acted', 'forge12-security')}
                            value={totals.would}
                            values={days.map((d) => d.would)}
                            color={COLORS.would}
                            tone="warn"
                            note={__('Recorded, nothing done (Log only)', 'forge12-security')}
                        />
                        <Figure
                            id="ss-k3"
                            label={__('Blocked or challenged', 'forge12-security')}
                            value={totals.blocked + totals.challenged}
                            values={days.map((d) => d.blocked + d.challenged)}
                            color={COLORS.blocked}
                            tone="danger"
                            note={enforcing ? __('Mode: Enforce', 'forge12-security') : __('Mode: Log only', 'forge12-security')}
                        />
                        <Figure
                            id="ss-k4"
                            label={__('Hints sent', 'forge12-security')}
                            value={reports?.total || 0}
                            values={sentDays.length ? sentDays : days.map(() => 0)}
                            color={COLORS.blue}
                            tone="ok"
                            note={hintsKnown ? sprintf(__('Last send %s', 'forge12-security'), ago(hintsKnown.time, now)) : __('Nothing sent yet', 'forge12-security')}
                        />
                    </div>

                    <div className="f12-ss-duo">
                        <section className="f12-ss-card f12-ss-chartcard">
                            <div className="f12-ss-head">
                                <h2>{__('Activity per day', 'forge12-security')}</h2>
                                <Legend items={[
                                    { label: __('Would have acted', 'forge12-security'), color: COLORS.would },
                                    { label: __('Blocked', 'forge12-security'), color: COLORS.blocked },
                                    { label: __('Challenge', 'forge12-security'), color: COLORS.challenged },
                                ]}
                                />
                            </div>
                            {days.length > 0 && (
                                <AreaChart
                                    id="ss-main"
                                    label={__('Activity per day, last 14 days', 'forge12-security')}
                                    days={days}
                                    series={[
                                        { key: 'would', label: __('Would have acted', 'forge12-security'), color: COLORS.would },
                                        { key: 'blocked', label: __('Blocked', 'forge12-security'), color: COLORS.blocked },
                                        { key: 'challenged', label: __('Challenge', 'forge12-security'), color: COLORS.challenged },
                                    ]}
                                />
                            )}
                            {activity?.capped && (
                                <p className="f12-ss-muted" style={{ fontSize: 12, margin: 0 }}>
                                    {__('A very busy site: only the newest events are counted, so the totals are a lower bound.', 'forge12-security')}
                                </p>
                            )}
                        </section>

                        <section className="f12-ss-card f12-ss-donutcard">
                            <h2>{__('Distribution', 'forge12-security')}</h2>
                            <div className="f12-ss-center">
                                <Donut
                                    label={__('Distribution of the events', 'forge12-security')}
                                    caption={__('Events', 'forge12-security')}
                                    total={totals.would + totals.blocked + totals.challenged}
                                    segments={[
                                        { value: totals.would, color: COLORS.would },
                                        { value: totals.blocked, color: COLORS.blocked },
                                        { value: totals.challenged, color: COLORS.challenged },
                                    ]}
                                />
                            </div>
                            <div className="f12-ss-donutlist">
                                {[
                                    [__('Would have acted', 'forge12-security'), totals.would, COLORS.would],
                                    [__('Blocked', 'forge12-security'), totals.blocked, COLORS.blocked],
                                    [__('Challenge', 'forge12-security'), totals.challenged, COLORS.challenged],
                                ].map(([label, value, color]) => {
                                    const all = Math.max(1, totals.would + totals.blocked + totals.challenged);
                                    return (
                                        <div key={label} className="f12-ss-donutlist__row">
                                            <span className="f12-ss-dot" style={{ background: color, borderRadius: 3 }} />
                                            <span className="f12-ss-grow">{label}</span>
                                            <strong>{value}</strong>
                                            <span className="f12-ss-muted f12-ss-donutlist__pct">{Math.round((value / all) * 100)} %</span>
                                        </div>
                                    );
                                })}
                            </div>
                        </section>
                    </div>

                    <div className="f12-ss-trio">
                        <section className="f12-ss-card">
                            <h2>{__('Reputation list', 'forge12-security')}</h2>
                            {!settings.hardening_silentshield_use_feed && <p className="f12-ss-muted" style={{ margin: 0 }}>{__('The reputation list is switched off.', 'forge12-security')}</p>}
                            {!!settings.hardening_silentshield_use_feed && feed && !feed.has_list && feed.expired && (
                                <p className="f12-ss-muted" style={{ margin: 0 }}>{__('The list has expired and is no longer used.', 'forge12-security')}</p>
                            )}
                            {!!settings.hardening_silentshield_use_feed && feed && !feed.has_list && !feed.expired && (
                                <p className="f12-ss-muted" style={{ margin: 0 }}>{__('No list stored yet. It is fetched in the background; until then every request passes.', 'forge12-security')}</p>
                            )}
                            {!!settings.hardening_silentshield_use_feed && feed && feed.has_list && (
                                <>
                                    <div className="f12-ss-listrow">
                                        <RingGauge
                                            label={__('How much of the list\'s life is left', 'forge12-security')}
                                            fraction={feed.issued && feed.expires > feed.issued ? (feed.expires - now) / (feed.expires - feed.issued) : 1}
                                            center={feed.entries.block + feed.entries.challenge}
                                            caption={__('Entries', 'forge12-security')}
                                            color={COLORS.would}
                                        />
                                        <div className="f12-ss-listinfo">
                                            <strong>{sprintf(__('Version %d', 'forge12-security'), feed.seq)}</strong>
                                            <span>{sprintf(__('%s left', 'forge12-security'), timeLeft(feed.expires, now))}</span>
                                            {feed.last && <span className="f12-ss-muted">{sprintf(__('Fetched %s', 'forge12-security'), ago(feed.last.time, now))}</span>}
                                        </div>
                                    </div>
                                    <div>
                                        <div className="f12-ss-split">
                                            <span style={{ flex: Math.max(feed.entries.block, 0.0001), background: COLORS.blocked }} />
                                            <span style={{ flex: Math.max(feed.entries.challenge, 0.0001), background: COLORS.challenged }} />
                                        </div>
                                        <div className="f12-ss-split__legend">
                                            <span><strong>{feed.entries.block}</strong> {__('Block', 'forge12-security')}</span>
                                            <span><strong>{feed.entries.challenge}</strong> {__('Challenge', 'forge12-security')}</span>
                                        </div>
                                    </div>
                                </>
                            )}
                        </section>

                        <section className="f12-ss-card">
                            <h2>{__('Reasons for the hints', 'forge12-security')}</h2>
                            {toRows(reports?.reasons).length === 0
                                ? <p className="f12-ss-muted" style={{ margin: 0 }}>{__('Nothing sent yet.', 'forge12-security')}</p>
                                : <BarList rows={toRows(reports?.reasons)} />}
                        </section>

                        <section className="f12-ss-card">
                            <h2>{__('Sent', 'forge12-security')}</h2>
                            <ColumnBars values={sentDays.length ? sentDays : days.map(() => 0)} color={COLORS.blue} />
                            <div className="f12-ss-axis"><span>{__('14 days ago', 'forge12-security')}</span><span>{__('today', 'forge12-security')}</span></div>
                            <div>
                                {hintsKnown
                                    ? sprintf(
                                        /* translators: 1: how long ago, 2: number of hints */
                                        _n('Last send: %1$s, %2$d hint.', 'Last send: %1$s, %2$d hints.', hintsKnown.count, 'forge12-security'),
                                        ago(hintsKnown.time, now),
                                        hintsKnown.count
                                    )
                                    : __('Nothing has been sent yet.', 'forge12-security')}
                                {' '}
                                {sprintf(
                                    /* translators: %d: number of hints waiting */
                                    _n('%d hint is waiting to be sent.', '%d hints are waiting to be sent.', reports?.queued || 0, 'forge12-security'),
                                    reports?.queued || 0
                                )}
                            </div>
                            {browserText && <div className="f12-ss-muted">{sprintf(__('Human logins by browser: %s', 'forge12-security'), browserText)}</div>}
                        </section>
                    </div>

                    <section className="f12-ss-card f12-ss-big">
                        <h2 style={{ margin: '0 0 16px' }}>{__('Connection', 'forge12-security')}</h2>
                        {keyFields}
                        <div className="f12-ss-actions">
                            {checkButton}
                            <a href={serviceLink('/app/settings/billing')} target="_blank" rel="noopener noreferrer">{__('Billing & invoices', 'forge12-security')} <ExternalLink size={11} /></a>
                            <a href={serviceLink('/app/subscription')} target="_blank" rel="noopener noreferrer">{__('Plan', 'forge12-security')} <ExternalLink size={11} /></a>
                        </div>
                        {checkFeedback}
                    </section>

                    <section className="f12-ss-card f12-ss-parts">
                        <h2>{__('Parts', 'forge12-security')}</h2>
                        {parts.map((part) => {
                            const blocked = part.needsServerKey && (!settings.hardening_silentshield_enabled || !hasServerKey);
                            return (
                                <div key={part.key} className="f12-ss-part">
                                    <div className="f12-ss-part__row">
                                        <div className="f12-ss-part__text">
                                            <strong>{part.title}</strong>
                                            <div className="f12-ss-muted">{part.text}</div>
                                            <div className="f12-ss-part__sent"><strong>{__('Sent:', 'forge12-security')}</strong> {part.sent}</div>
                                            {blocked && <div className="f12-ss-part__need">{hasServerKey ? __('Needs the login check switched on.', 'forge12-security') : __('Needs the server key.', 'forge12-security')}</div>}
                                        </div>
                                        <label className="f12-toggle">
                                            <input
                                                type="checkbox"
                                                checked={!!settings[part.key]}
                                                disabled={blocked}
                                                onChange={(e) => part.save(e.target.checked)}
                                                aria-label={part.title}
                                            />
                                            <span className="f12-toggle__slider" />
                                        </label>
                                    </div>
                                    {part.mode && !!settings.hardening_silentshield_use_feed && (
                                        <div className="f12-ss-mode">
                                            <span className="f12-ss-mode__label">{__('Mode', 'forge12-security')}</span>
                                            <div className="f12-ss-segment" role="group" aria-label={__('Mode', 'forge12-security')}>
                                                <button
                                                    type="button"
                                                    className={enforcing ? '' : 'is-active'}
                                                    aria-pressed={!enforcing}
                                                    onClick={() => handleToggle('hardening_silentshield_feed_mode', 'log')}
                                                >
                                                    {__('Log only', 'forge12-security')}
                                                </button>
                                                <button
                                                    type="button"
                                                    className={enforcing ? 'is-active' : ''}
                                                    aria-pressed={enforcing}
                                                    onClick={() => handleToggle('hardening_silentshield_feed_mode', 'enforce')}
                                                >
                                                    {__('Enforce', 'forge12-security')}
                                                </button>
                                            </div>
                                            {enforcing && (
                                                <span className="f12-ss-mode__note">
                                                    {__('Listed visitors are blocked. On the login page and in wp-admin a block becomes a task, so nobody is locked out. Some hosts replace 4xx error pages and hide the task page; do not use Enforce there.', 'forge12-security')}
                                                </span>
                                            )}
                                        </div>
                                    )}
                                    {part.mode && !!settings.hardening_silentshield_use_feed && (
                                        <div className="f12-ss-part__row" style={{ marginTop: 14 }}>
                                            <div className="f12-ss-part__text">
                                                <strong id="f12-ss-noscript-code-title">{__('Show the unblock code without JavaScript', 'forge12-security')}</strong>
                                                <div className="f12-ss-muted" id="f12-ss-noscript-code-text">
                                                    {__('A visitor whose browser runs no JavaScript cannot solve the task. With this on, the task page shows such a visitor the code to ask for the challenge to be lifted. Bots without JavaScript see the code as well, so the task holds back fewer of them.', 'forge12-security')}
                                                </div>
                                            </div>
                                            <label className="f12-toggle">
                                                <input
                                                    type="checkbox"
                                                    checked={!!settings.hardening_silentshield_noscript_code}
                                                    onChange={(e) => handleToggle('hardening_silentshield_noscript_code', e.target.checked)}
                                                    aria-labelledby="f12-ss-noscript-code-title"
                                                    aria-describedby="f12-ss-noscript-code-text"
                                                />
                                                <span className="f12-toggle__slider" />
                                            </label>
                                        </div>
                                    )}
                                </div>
                            );
                        })}
                    </section>

                    <section className="f12-ss-card">
                        <div className="f12-ss-head">
                            <h2>{__('Latest events and sends', 'forge12-security')}</h2>
                            <span className="f12-ss-muted">{__('Also in the audit log, with hashes cut short.', 'forge12-security')}</span>
                        </div>
                        <div className={`f12-notice${debugOn ? ' f12-notice--warning' : ''}`} style={{ marginBottom: 10 }}>
                            {debugOn
                                ? sprintf(__('Diagnostic mode is on. For the next %d minutes the audit log also keeps what is sent to the service and what it answers. Keys, the pepper, fingerprints and nonces are replaced by [redacted]; each body is cut at 2,048 characters.', 'forge12-security'), Math.max(1, Math.ceil((debugUntil - now) / 60)))
                                : __('Diagnostic mode is off. Switch it on to see in the audit log what is sent to the service and what it answers. Keys, the pepper, fingerprints and nonces are never written down. It switches itself off after 30 minutes.', 'forge12-security')}{' '}
                            <button className="f12-btn f12-btn--small" onClick={toggleDebug}>
                                {debugOn ? __('Switch off', 'forge12-security') : __('Switch on for 30 minutes', 'forge12-security')}
                            </button>
                        </div>
                        {eventRows.length === 0 && <p className="f12-ss-muted" style={{ margin: 0 }}>{__('Nothing recorded yet.', 'forge12-security')}</p>}
                        {eventRows.map((row, i) => (
                            <div key={i} className="f12-ss-event">
                                <span className="f12-ss-event__time">{clock(row.time)}</span>
                                <span className="f12-ss-event__text">{row.text}</span>
                                <strong>{row.count}</strong>
                            </div>
                        ))}
                        <p className="f12-ss-links">
                            <Link to={ROUTES.LOGS}>{__('Open the logs', 'forge12-security')}</Link>
                            {' · '}
                            <Link to={ROUTES.PRIVACY}>{__('Privacy details', 'forge12-security')}</Link>
                        </p>
                    </section>
                </>
            )}
            {/* SS-signals:end */}
        </div>
    );
};

export default SilentShield;

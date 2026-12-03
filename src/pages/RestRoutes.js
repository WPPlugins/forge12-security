import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf, _n } from '@wordpress/i18n';
import { Link } from 'react-router-dom';
import Card from '../components/Card';
import Skeleton from '../components/Skeleton';
import Toggle from '../components/Toggle';
import { showToast } from '../components/Toast';
import useApi from '../hooks/useApi';
import useSettings from '../hooks/useSettings';
import { ROUTES } from '../utils/constants';
import { Route as RouteIcon, ShieldOff, ShieldCheck, Eye, Trash2, Plus } from 'lucide-react';

/**
 * Which REST routes anonymous callers ask for, and what happens to each.
 *
 * "Restrict REST API" refuses every anonymous request. That is the right
 * default for most sites and it breaks a handful of perfectly ordinary things:
 * a cookie banner recording consent, a contact form submitting, a shop's
 * checkout. Until this page existed the only way to make an exception was a
 * filter in a mu-plugin, which is an answer for a developer and no answer at
 * all for the person whose consent log has gone quiet.
 *
 * The order on the page is the order of the decision: what has been asked for
 * and refused, then the routes people usually need, then a field for what has
 * not been asked for yet.
 */
const RestRoutes = () => {
    const { get, post, del } = useApi();
    const { settings, saveSettings } = useSettings();

    const [data, setData] = useState(null);
    const [loading, setLoading] = useState(true);
    const [typed, setTyped] = useState('');
    const [typedDirty, setTypedDirty] = useState(false);
    const [busy, setBusy] = useState('');

    const load = useCallback(async () => {
        setLoading(true);
        try {
            const result = await get('/hardening/rest-routes');
            setData(result);
            if (!typedDirty) {
                setTyped(result.typed_routes || '');
            }
        } catch (e) {
            showToast(__('Could not load the REST routes.', 'forge12-security'), 'error');
        } finally {
            setLoading(false);
        }
    }, [typedDirty]);

    useEffect(() => {
        load();
    }, []);

    const decide = async (route, decision) => {
        setBusy(route);
        try {
            await post('/hardening/rest-routes/decision', { route, decision });
            await load();
        } catch (e) {
            showToast(__('Could not save that decision.', 'forge12-security'), 'error');
        } finally {
            setBusy('');
        }
    };

    const forget = async () => {
        try {
            const result = await del('/hardening/rest-routes/observed');
            showToast(result.message, 'success');
            await load();
        } catch (e) {
            showToast(__('Could not clear the list.', 'forge12-security'), 'error');
        }
    };

    const saveTyped = async () => {
        const result = await saveSettings({ ...settings, hardening_rest_allow_routes: typed });
        if (result?.success === false) {
            showToast(__('Could not save.', 'forge12-security'), 'error');
            return;
        }
        setTypedDirty(false);
        showToast(__('Saved.', 'forge12-security'), 'success');
        await load();
    };

    if (loading && !data) {
        return (
            <div>
                <div className="f12-page-header"><h2>{__('REST Routes', 'forge12-security')}</h2></div>
                <Skeleton rows={6} />
            </div>
        );
    }

    const observed = data?.observed || [];
    const presets = data?.presets || [];
    const restricting = !!data?.restriction_enabled;
    const refused = observed.filter((r) => r.blocked_hits > 0);

    const decisionControl = (route, decision) => (
        <div className="f12-btn-group" role="group" style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
            {[
                { value: 'default', label: __('Follow the setting', 'forge12-security') },
                { value: 'allow', label: __('Always open', 'forge12-security') },
                { value: 'block', label: __('Always closed', 'forge12-security') },
            ].map((choice) => (
                <button
                    key={choice.value}
                    type="button"
                    className={`f12-btn f12-btn--small ${decision === choice.value ? 'f12-btn--primary' : ''}`}
                    style={{ whiteSpace: 'nowrap' }}
                    disabled={busy === route}
                    onClick={() => decide(route, choice.value)}
                >
                    {choice.label}
                </button>
            ))}
        </div>
    );

    return (
        <div>
            <div className="f12-page-header">
                <h2>{__('REST Routes', 'forge12-security')}</h2>
                <p className="f12-text-secondary">
                    {__('Which routes of the WordPress REST API anonymous visitors ask for, and which of them stay open when the API is restricted.', 'forge12-security')}
                </p>
            </div>

            <Card title={__('What is in force', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {restricting
                        ? __('The REST API is restricted: anonymous requests are refused unless a route below is open.', 'forge12-security')
                        : __('The REST API is not restricted, so anonymous requests are answered — except for any route you have closed below. Routes are still being recorded, so you can see what a restriction would affect before you switch it on.', 'forge12-security')}
                    {' '}
                    <Link to={ROUTES.HARDENING}>{__('Change that on the Hardening page.', 'forge12-security')}</Link>
                </p>

                <Toggle
                    checked={!!data?.recording_enabled}
                    onChange={async (v) => {
                        await saveSettings({ ...settings, hardening_rest_routes_log: v });
                        await load();
                    }}
                    label={__('Record which routes are asked for', 'forge12-security')}
                    description={__('One row per route with counters, no addresses and no payloads. Leave this on while you decide; switching it off stops the recording and keeps what is already here.', 'forge12-security')}
                />

                {restricting && refused.length === 0 && (
                    <p className="f12-text-secondary" style={{ marginBottom: 0 }}>
                        {__('Nothing has been refused so far.', 'forge12-security')}
                    </p>
                )}
            </Card>

            <Card
                title={__('Routes that were asked for', 'forge12-security')}
                actions={observed.length > 0 && (
                    <button className="f12-btn f12-btn--small" onClick={forget}>
                        <Trash2 size={13} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                        {__('Clear the list', 'forge12-security')}
                    </button>
                )}
            >
                {observed.length === 0 ? (
                    <p className="f12-text-secondary" style={{ margin: 0 }}>
                        {data?.recording_enabled
                            ? __('Nothing yet. Anonymous requests to the REST API will appear here as they arrive — give it a day of normal traffic before deciding anything.', 'forge12-security')
                            : __('Recording is switched off, so nothing is being collected.', 'forge12-security')}
                    </p>
                ) : (
                    <table className="f12-table">
                        <thead>
                            <tr>
                                <th>{__('Route', 'forge12-security')}</th>
                                <th>{__('Answered', 'forge12-security')}</th>
                                <th>{__('Refused', 'forge12-security')}</th>
                                <th>{__('Last asked', 'forge12-security')}</th>
                                <th>{__('Decision', 'forge12-security')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {observed.map((row) => (
                                <tr key={row.route}>
                                    <td>
                                        <RouteIcon size={13} style={{ verticalAlign: 'middle', marginRight: 6 }} />
                                        <code style={{ overflowWrap: 'anywhere' }}>{row.route}</code>
                                        {row.decision === 'allow' && (
                                            <span className="f12-badge f12-badge--success" style={{ marginLeft: 6 }}>
                                                {__('open', 'forge12-security')}
                                            </span>
                                        )}
                                        {row.decision === 'block' && (
                                            <span className="f12-badge f12-badge--critical" style={{ marginLeft: 6 }}>
                                                {__('closed', 'forge12-security')}
                                            </span>
                                        )}
                                    </td>
                                    <td>{row.hits}</td>
                                    <td>
                                        {row.blocked_hits > 0
                                            ? <strong style={{ color: 'var(--f12-danger)' }}>{row.blocked_hits}</strong>
                                            : <span className="f12-text-secondary">0</span>}
                                    </td>
                                    <td className="f12-text-secondary">{row.last_seen}</td>
                                    <td>{decisionControl(row.route, row.decision)}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                )}
            </Card>

            <Card title={__('Routes people usually have to keep open', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {__('Suggestions, not defaults. Tick one only if you use that plugin — opening a namespace means every route in it answers anonymously, which is what it did before the restriction was switched on.', 'forge12-security')}
                </p>
                <table className="f12-table">
                    <tbody>
                        {presets.map((preset) => (
                            <tr key={preset.id}>
                                <td style={{ width: 40 }}>
                                    <input
                                        type="checkbox"
                                        checked={!!preset.enabled}
                                        disabled={busy === preset.route}
                                        onChange={(e) => decide(preset.route, e.target.checked ? 'allow' : 'default')}
                                    />
                                </td>
                                <td>
                                    <strong>{preset.label}</strong>
                                    <div><code style={{ fontSize: 12 }}>{preset.route}</code></div>
                                </td>
                                <td className="f12-text-secondary">{preset.detail}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </Card>

            <Card title={__('Routes that have not been asked for yet', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {__('One route per line. For an integration you are about to install, or one that only calls its route once a month — anything the list above cannot know about yet. A route typed here is opened; it never overrides a route you have closed above.', 'forge12-security')}
                </p>
                <textarea
                    rows={5}
                    value={typed}
                    spellCheck={false}
                    placeholder={'/borlabs-cookie/v1\n/my-plugin/v1/webhook'}
                    onChange={(e) => { setTyped(e.target.value); setTypedDirty(true); }}
                    style={{ width: '100%', fontFamily: "'JetBrains Mono', monospace", fontSize: 13 }}
                />
                <button
                    className="f12-btn f12-btn--primary"
                    disabled={!typedDirty}
                    onClick={saveTyped}
                    style={{ marginTop: 12 }}
                >
                    <Plus size={13} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                    {__('Save routes', 'forge12-security')}
                </button>
            </Card>
        </div>
    );
};

export default RestRoutes;

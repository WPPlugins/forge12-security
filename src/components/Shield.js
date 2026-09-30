import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf, _n } from '@wordpress/i18n';
import Card from './Card';
import StatusBadge from './StatusBadge';
import { showToast } from './Toast';
import useApi from '../hooks/useApi';
import { ShieldAlert, ShieldOff } from 'lucide-react';

/**
 * The advisory's severity, in the reader's language.
 *
 * The API sends the key. Every other screen translates it; this one passed it
 * straight to the badge, so a German site read "high" and "medium" next to the
 * scanner's "Kritisch" for the very same four plugins.
 *
 * @param {string} key The severity key from the API.
 * @return {string} The translated label, or the key if it is not one we know.
 */
const severityLabel = (key) =>
    ({
        critical: __('Critical', 'forge12-security'),
        high: __('High', 'forge12-security'),
        medium: __('Medium', 'forge12-security'),
        low: __('Low', 'forge12-security'),
    })[key] || key;

/**
 * Holding a vulnerable plugin's open doors shut until its update arrives.
 *
 * The only thing in this plugin that can stop a site working, so the screen has
 * to say what will happen *before* it happens rather than after. Every control
 * here names its consequence: which endpoints close, that administrators are
 * never affected, and that the shield lifts itself once the update lands.
 */
const Shield = () => {
    const { get, post } = useApi();
    const [data, setData] = useState(null);
    const [busy, setBusy] = useState('');

    const load = useCallback(async () => {
        try {
            setData(await get('/firewall/shield'));
        } catch {
            setData({ items: [], enabled: false, raised: 0 });
        }
    }, [get]);

    useEffect(() => { load(); }, [load]);

    const act = async (endpoint, body, fallback) => {
        setBusy(body.plugin || 'all');
        try {
            const res = await post(endpoint, body);
            showToast(res?.message || fallback, 'success');
            await load();
        } catch {
            showToast(__('That did not work.', 'forge12-security'), 'error');
        } finally {
            setBusy('');
        }
    };

    const items = data?.items || [];
    const raised = data?.raised || 0;

    return (
        <Card
            title={__('Shield over a vulnerable plugin', 'forge12-security')}
            icon={<ShieldAlert size={18} />}
        >
            <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                {__('When a plugin has a published vulnerability and no fix is installed yet, its endpoints that anyone can reach stop answering. It is a stopgap for the hours between a vulnerability becoming public and the update arriving — half of them are exploited within a day.', 'forge12-security')}
            </p>

            {data && !data.enabled && (
                <p className="f12-notice">
                    {__('Switched off. This is the only part of the plugin that can stop a request, so it stays off until you turn it on.', 'forge12-security')}
                </p>
            )}

            {raised > 0 && (
                <div className="f12-notice f12-notice--warning" style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
                    <span>
                        {sprintf(
                            /* translators: %d: number of shields */
                            _n('%d shield is up.', '%d shields are up.', raised, 'forge12-security'),
                            raised
                        )}
                    </span>
                    <button
                        className="f12-btn f12-btn--small"
                        onClick={() => act('/firewall/shield/lift', {}, __('All shields taken down.', 'forge12-security'))}
                        disabled={busy === 'all'}
                    >
                        {busy === 'all' ? <span className="f12-spinner" /> : <ShieldOff size={14} />}
                        {__('Take all of them down', 'forge12-security')}
                    </button>
                </div>
            )}

            {data && items.length === 0 && (
                <p className="f12-text-secondary">
                    {__('No installed plugin currently has a published vulnerability. Nothing to shield — which is the outcome to hope for.', 'forge12-security')}
                </p>
            )}

            {items.map((item) => (
                <div key={item.plugin} className="f12-finding" style={{ marginBottom: 14 }}>
                    <div style={{ display: 'flex', gap: 10, alignItems: 'baseline', flexWrap: 'wrap' }}>
                        <strong>{item.name}</strong>
                        <span className="f12-text-secondary f12-mono">{item.version}</span>
                        {item.severity && (
                            <StatusBadge status={item.severity} label={severityLabel(item.severity)} />
                        )}
                        {item.shielded && <StatusBadge status="blocked" label={__('Shielded', 'forge12-security')} />}
                    </div>

                    <p className="f12-text-secondary" style={{ margin: '6px 0 8px', fontSize: 13 }}>
                        {item.shielded
                            ? __('Requests from visitors who are not logged in are being refused for this plugin. It lifts itself as soon as the plugin is updated. You are not affected — administrators are never refused.', 'forge12-security')
                            : __('Raising a shield closes this plugin’s endpoints to visitors who are not logged in, until it is updated. Administrators keep full access. If the plugin is part of what visitors use — a form, a cart — check that first.', 'forge12-security')}
                    </p>

                    <button
                        className={item.shielded ? 'f12-btn f12-btn--small' : 'f12-btn f12-btn--small f12-btn--primary'}
                        onClick={() => (item.shielded
                            ? act('/firewall/shield/lift', { plugin: item.plugin }, __('Shield taken down.', 'forge12-security'))
                            : act('/firewall/shield/raise', { plugin: item.plugin }, __('Shield raised.', 'forge12-security')))}
                        disabled={busy === item.plugin || !data.enabled}
                    >
                        {busy === item.plugin && <span className="f12-spinner" />}
                        {item.shielded ? __('Take this shield down', 'forge12-security') : __('Raise a shield', 'forge12-security')}
                    </button>
                </div>
            ))}
        </Card>
    );
};

export default Shield;

import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import Card from './Card';
import DataTable from './DataTable';
import { showToast } from './Toast';
import useApi from '../hooks/useApi';
import { Send, Check } from 'lucide-react';

/**
 * Where this site sends requests.
 *
 * Most operators have never seen this list, and that is the point: a site talks
 * to the same handful of places forever, so an unfamiliar destination genuinely
 * stands out. Measured on a test installation with five popular plugins, the
 * whole list was one external host.
 *
 * Free shows it. Refusing a destination is Pro — and refusing is the weaker
 * answer anyway, because it treats the symptom while the planted file stays put
 * and finds another way out. The route to the cause is the malware scan, which
 * is here in Free.
 */
const Egress = () => {
    const { get, post } = useApi();
    const [data, setData] = useState(null);
    const [busy, setBusy] = useState('');

    const load = useCallback(async () => {
        try {
            setData(await get('/firewall/egress'));
        } catch {
            setData({ items: [], enabled: false, mode: 'observe', readiness: { ready: false, reason: '' } });
        }
    }, [get]);

    useEffect(() => { load(); }, [load]);

    const allow = async (host) => {
        setBusy(host);
        try {
            const res = await post('/firewall/egress/allow', { host });
            showToast(res?.message || __('Destination accepted.', 'forge12-security'), 'success');
            await load();
        } catch {
            showToast(__('That could not be saved.', 'forge12-security'), 'error');
        } finally {
            setBusy('');
        }
    };

    // humanTimeDiff returns the whole phrase already positioned in time — "vor
    // 7 Minuten" in German, "7 minutes ago" in English. Wrapping it in an
    // "%s ago" format added a second preposition and shipped "vor vor 7
    // Minuten". The date fallback reads correctly bare.
    const ago = (ts) => {
        if (!ts) return '—';
        return (
            window.wp?.date?.humanTimeDiff?.(ts * 1000) ||
            new Date(ts * 1000).toLocaleDateString()
        );
    };

    const columns = [
        {
            key: 'host',
            label: __('Destination', 'forge12-security'),
            // A destination that first turned up after the learning phase is
            // listed but not part of the baseline until somebody accepts it
            // (F12S-49). Said in words, not only by colour.
            render: (h, row) => (
                <>
                    <span className="f12-mono">{h}</span>
                    {row?.unconfirmed && (
                        <span className="f12-text-warning" style={{ display: 'block', fontSize: 12 }}>
                            {__('New since the learning phase, not confirmed yet', 'forge12-security')}
                        </span>
                    )}
                </>
            ),
        },
        {
            key: 'origins',
            label: __('Sent by', 'forge12-security'),
            render: (origins) => (origins && origins.length ? origins.join(', ') : __('unknown', 'forge12-security')),
        },
        {
            key: 'first_seen',
            label: __('First seen', 'forge12-security'),
            render: (ts) => <span className="f12-text-secondary">{ago(ts)}</span>,
        },
        { key: 'count', label: __('Times', 'forge12-security') },
        {
            key: 'host',
            label: '',
            render: (host) => (
                <button
                    className="f12-btn f12-btn--small"
                    onClick={() => allow(host)}
                    disabled={busy === host}
                >
                    {busy === host ? <span className="f12-spinner" /> : <Check size={14} />}
                    {__('This one is fine', 'forge12-security')}
                </button>
            ),
        },
    ];

    const items = data?.items || [];
    const ready = data?.readiness?.ready;
    const unconfirmed = items.filter((item) => item.unconfirmed).length;

    return (
        <Card
            title={__('Outgoing connections', 'forge12-security')}
            icon={<Send size={18} />}
        >
            <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                {__('Every request this site sends out, and what asked for it. Stolen data has to leave somehow, and this is the only place it can be seen.', 'forge12-security')}
            </p>

            {data && !data.enabled && (
                <p className="f12-notice f12-notice--warning">
                    {__('This is switched off, so nothing is being recorded.', 'forge12-security')}
                </p>
            )}

            {data && data.enabled && (
                <p className={ready ? 'f12-notice f12-notice--success' : 'f12-notice'}>
                    {ready
                        ? __('The list has settled: nothing new has appeared for a while, and every scheduled job has had its turn. Refusing unknown destinations can be switched on with Pro.', 'forge12-security')
                        : (data.readiness?.reason || __('The list is still filling up.', 'forge12-security'))}
                </p>
            )}

            {unconfirmed > 0 && (
                <p className="f12-notice f12-notice--warning" role="status">
                    {sprintf(
                        /* translators: %d: number of outgoing destinations nobody has confirmed */
                        _n(
                            '%d destination appeared after the learning phase. It is not part of the baseline until you confirm it with "This one is fine".',
                            '%d destinations appeared after the learning phase. They are not part of the baseline until you confirm them with "This one is fine".',
                            unconfirmed,
                            'forge12-security'
                        ),
                        unconfirmed
                    )}
                </p>
            )}

            <p className="f12-text-secondary" style={{ fontSize: 13 }}>
                {__('WordPress.org, this plugin’s own services and the site calling itself are never listed or refused — a security tool that can stop its own updates has a defect, not a feature.', 'forge12-security')}
            </p>

            <DataTable
                columns={columns}
                data={items}
                total={items.length}
                perPage={items.length || 1}
                loading={!data}
                emptyMessage={__('Nothing recorded yet. This fills up as the site runs its scheduled jobs.', 'forge12-security')}
            />
        </Card>
    );
};

export default Egress;

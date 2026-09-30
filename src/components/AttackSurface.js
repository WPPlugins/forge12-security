import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf, _n } from '@wordpress/i18n';
import Card from './Card';
import DataTable from './DataTable';
import StatusBadge from './StatusBadge';
import { showToast } from './Toast';
import useApi from '../hooks/useApi';
import { DoorOpen, Check } from 'lucide-react';

/**
 * Which doors stand open without a login, and which of them are new.
 *
 * The count on its own is not a finding and the screen must not read like one.
 * On an ordinary installation there are dozens of endpoints reachable without
 * logging in, and nearly all of them are supposed to be — the WooCommerce cart
 * API is deliberately public. What the screen separates is "this has always
 * been here" from "this appeared after an update", because only the second is
 * news.
 */
const AttackSurface = () => {
    const { get, post } = useApi();
    const [data, setData] = useState(null);
    const [busy, setBusy] = useState('');

    const load = useCallback(async () => {
        try {
            setData(await get('/scanner/attack-surface'));
        } catch {
            setData({ items: [], total: 0, new: 0, enabled: false });
        }
    }, [get]);

    useEffect(() => { load(); }, [load]);

    const accept = async (key) => {
        setBusy(key);
        try {
            const res = await post('/scanner/attack-surface/accept', { key });
            showToast(res?.message || __('Marked as known.', 'forge12-security'), 'success');
            await load();
        } catch {
            showToast(__('That could not be saved.', 'forge12-security'), 'error');
        } finally {
            setBusy('');
        }
    };

    const columns = [
        {
            key: 'id',
            label: __('Endpoint', 'forge12-security'),
            render: (id, row) => (
                <span className="f12-mono">
                    {row.kind === 'ajax' ? 'admin-ajax' : 'REST'} · {id}
                </span>
            ),
        },
        {
            key: 'plugin',
            label: __('Belongs to', 'forge12-security'),
            render: (plugin) => plugin || __('could not be determined', 'forge12-security'),
        },
        {
            key: 'baseline',
            label: __('Status', 'forge12-security'),
            render: (baseline, row) => {
                if (row.accepted) {
                    return <StatusBadge status="verified" label={__('Known', 'forge12-security')} />;
                }
                if (baseline) {
                    return <StatusBadge status="unknown" label={__('Was already here', 'forge12-security')} />;
                }
                return <StatusBadge status="warning" label={__('Appeared later', 'forge12-security')} />;
            },
        },
        {
            key: 'key',
            label: '',
            render: (key, row) => (
                (row.baseline || row.accepted) ? null : (
                    <button
                        className="f12-btn f12-btn--small"
                        onClick={() => accept(key)}
                        disabled={busy === key}
                    >
                        {busy === key ? <span className="f12-spinner" /> : <Check size={14} />}
                        {__('This is expected', 'forge12-security')}
                    </button>
                )
            ),
        },
    ];

    const items = data?.items || [];

    return (
        <Card
            title={__('Reachable without logging in', 'forge12-security')}
            icon={<DoorOpen size={18} />}
        >
            <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                {__('Endpoints anyone can call, and that change something. Most of them are meant to be open — a shop needs a public cart. What is worth your attention is one that was not here before.', 'forge12-security')}
            </p>

            {data && !data.enabled && (
                <p className="f12-notice f12-notice--warning">
                    {__('This is switched off, so nothing is being recorded.', 'forge12-security')}
                </p>
            )}

            {data && data.enabled && (
                <p style={{ marginBottom: 16 }}>
                    {data.new > 0
                        ? <strong>{sprintf(
                            /* translators: %d: number of endpoints */
                            _n('%d endpoint appeared after this site was first looked at.', '%d endpoints appeared after this site was first looked at.', data.new, 'forge12-security'),
                            data.new
                        )}</strong>
                        : __('Nothing new has appeared.', 'forge12-security')}
                    {' '}
                    <span className="f12-text-secondary">
                        {sprintf(
                            /* translators: %d: total number of endpoints */
                            _n('%d is recorded in total.', '%d are recorded in total.', data.total, 'forge12-security'),
                            data.total
                        )}
                    </span>
                </p>
            )}

            <DataTable
                columns={columns}
                data={items}
                total={items.length}
                perPage={items.length || 1}
                loading={!data}
                emptyMessage={__('Nothing recorded yet. This fills up as the site is used — a few hours of normal traffic is usually enough.', 'forge12-security')}
            />
        </Card>
    );
};

export default AttackSurface;

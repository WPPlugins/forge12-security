import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Card from './Card';
import DataTable from './DataTable';
import { showToast } from './Toast';
import useApi from '../hooks/useApi';

/**
 * Files the scan found to be foreign code. A request that executes one of them
 * is refused until the block is lifted here, from the log, or from the block
 * page an administrator sees.
 */
const FileBlocks = () => {
    const { get, post } = useApi();
    const [state, setState] = useState({ enabled: true, items: [] });
    const [loading, setLoading] = useState(true);
    const [busy, setBusy] = useState(null);

    const load = useCallback(async () => {
        try {
            const data = await get('/scanner/file-blocks');
            setState({ enabled: data?.enabled !== false, items: data?.items || [] });
        } catch (err) {
            console.error(err);
        } finally {
            setLoading(false);
        }
    }, [get]);

    useEffect(() => { load(); }, [load]);

    const unblock = async (file) => {
        setBusy(file);
        try {
            await post('/scanner/file-blocks/unblock', { file });
            showToast(__('The block was lifted.', 'forge12-security'));
            await load();
        } catch (err) {
            showToast(err?.message || __('Could not lift the block.', 'forge12-security'), 'error');
        } finally {
            setBusy(null);
        }
    };

    const columns = [
        { key: 'file', label: __('File', 'forge12-security'), render: (v) => <code>{v}</code> },
        { key: 'reason', label: __('Why', 'forge12-security') },
        {
            key: 'since',
            label: __('Since', 'forge12-security'),
            width: '160px',
            render: (v) => (v ? new Date(v * 1000).toLocaleString() : '-'),
        },
        {
            key: 'actions',
            label: '',
            width: '160px',
            render: (_, row) => (
                <button
                    className="f12-btn f12-btn--small"
                    disabled={busy === row.file}
                    onClick={() => unblock(row.file)}
                >
                    {busy === row.file && <span className="f12-spinner" />}
                    {__('Lift block', 'forge12-security')}
                </button>
            ),
        },
    ];

    return (
        <Card title={__('Blocked files', 'forge12-security')}>
            <p className="f12-help-text" style={{ marginBottom: 16 }}>
                {state.enabled
                    ? __('A file the scan found to be code that does not belong on this website is listed here, and a request that executes it is refused with "Blocked by Forge12 Security". Only files that are both a critical finding and not part of this installation are listed; a plugin\'s own endpoints never are. The file itself is left where it is. Lifting a block remembers the file as it is now; if its content changes, it is judged again.', 'forge12-security')
                    : __('Blocking is switched off under Settings, File Guard. Nothing is refused, and the list below is not applied.', 'forge12-security')}
            </p>
            <DataTable
                columns={columns}
                data={state.items}
                total={state.items.length}
                loading={loading}
                emptyMessage={__('No files are blocked.', 'forge12-security')}
            />
            <p className="f12-help-text" style={{ marginTop: 12, marginBottom: 0 }}>
                {sprintf(
                    /* translators: %d: number of blocked files */
                    __('%d blocked. This only reaches requests that load WordPress. A file that brings its own code is caught by Extended Protection, which runs before WordPress.', 'forge12-security'),
                    state.items.length
                )}
            </p>
        </Card>
    );
};

export default FileBlocks;

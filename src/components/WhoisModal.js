import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import Modal from './Modal';
import useApi from '../hooks/useApi';

const WhoisModal = ({ ipHash, onClose }) => {
    const { get } = useApi();
    const [data, setData] = useState(null);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState(null);
    const [fetched, setFetched] = useState(false);

    const fetchWhois = async () => {
        if (fetched) return;
        setLoading(true);
        setError(null);
        try {
            const result = await get('/whois/' + ipHash);
            setData(result);
        } catch (err) {
            setError(err?.message || __('WHOIS lookup failed.', 'forge12-security'));
        } finally {
            setLoading(false);
            setFetched(true);
        }
    };

    // Fetch on first render
    if (!fetched && !loading) {
        fetchWhois();
    }

    const cellStyle = {
        padding: '8px 12px',
        borderBottom: '1px solid var(--f12-border)',
    };

    return (
        <Modal
            isOpen={true}
            onClose={onClose}
            title={__('WHOIS Lookup', 'forge12-security')}
            actions={
                <button className="f12-btn" onClick={onClose}>
                    {__('Close', 'forge12-security')}
                </button>
            }
        >
            {loading && (
                <div style={{ textAlign: 'center', padding: '24px', color: 'var(--f12-muted-fg)' }}>
                    <span className="f12-spinner" />
                    <p>{__('Looking up IP information...', 'forge12-security')}</p>
                </div>
            )}

            {error && (
                <div style={{ padding: '12px', background: 'hsl(0 72% 51% / 0.1)', borderRadius: 'var(--f12-radius)', border: '1px solid hsl(0 72% 51% / 0.3)', color: 'var(--f12-danger)' }}>
                    {error}
                </div>
            )}

            {data && !error && (
                <div className="f12-whois-details">
                    <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                        <tbody>
                            <tr>
                                <td style={{ ...cellStyle, fontWeight: 600, width: '140px', color: 'var(--f12-muted-fg)' }}>
                                    {__('IP Address', 'forge12-security')}
                                </td>
                                <td style={{ ...cellStyle, fontFamily: "'JetBrains Mono', monospace", fontSize: '13px' }}>
                                    {data.ip}
                                </td>
                            </tr>
                            <tr>
                                <td style={{ ...cellStyle, fontWeight: 600, color: 'var(--f12-muted-fg)' }}>
                                    {__('Network', 'forge12-security')}
                                </td>
                                <td style={{ ...cellStyle, fontFamily: "'JetBrains Mono', monospace", fontSize: '13px' }}>
                                    {data.network || '-'}
                                </td>
                            </tr>
                            <tr>
                                <td style={{ ...cellStyle, fontWeight: 600, color: 'var(--f12-muted-fg)' }}>
                                    {__('Name', 'forge12-security')}
                                </td>
                                <td style={cellStyle}>
                                    {data.name || '-'}
                                </td>
                            </tr>
                            <tr>
                                <td style={{ ...cellStyle, fontWeight: 600, color: 'var(--f12-muted-fg)' }}>
                                    {__('Organization', 'forge12-security')}
                                </td>
                                <td style={cellStyle}>
                                    {data.org || '-'}
                                </td>
                            </tr>
                            <tr>
                                <td style={{ ...cellStyle, fontWeight: 600, color: 'var(--f12-muted-fg)' }}>
                                    {__('Country', 'forge12-security')}
                                </td>
                                <td style={cellStyle}>
                                    {data.country || '-'}
                                </td>
                            </tr>
                            <tr>
                                <td style={{ ...cellStyle, fontWeight: 600, color: 'var(--f12-muted-fg)' }}>
                                    {__('Abuse Contact', 'forge12-security')}
                                </td>
                                <td style={cellStyle}>
                                    {data.abuse_email || '-'}
                                </td>
                            </tr>
                        </tbody>
                    </table>
                    {data.cached && (
                        <p style={{ fontSize: '12px', color: 'var(--f12-muted-fg)', marginTop: '8px' }}>
                            {__('Results from cache (24h TTL).', 'forge12-security')}
                        </p>
                    )}
                </div>
            )}
        </Modal>
    );
};

export default WhoisModal;

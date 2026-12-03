import { useState, useEffect, useCallback } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import Card from '../components/Card';
import DataTable from '../components/DataTable';
import StatusBadge from '../components/StatusBadge';
import Toggle from '../components/Toggle';
import Skeleton from '../components/Skeleton';
import { showToast } from '../components/Toast';
import useApi from '../hooks/useApi';
import useSettings from '../hooks/useSettings';

const DDoS = () => {
    const { get } = useApi();
    const { settings, saveSettings, toggleModule } = useSettings();

    // Rate limit settings
    const [rateLimitGeneral, setRateLimitGeneral] = useState({ requests: '', window: '' });
    const [rateLimitApi, setRateLimitApi] = useState({ requests: '', window: '' });
    const [rateLimit404, setRateLimit404] = useState({ requests: '', window: '' });

    // Recent rate-limited IPs
    const [recentIPs, setRecentIPs] = useState({ items: [], total: 0 });
    const [page, setPage] = useState(1);

    // Loading
    const [loading, setLoading] = useState(true);
    const [tableLoading, setTableLoading] = useState(false);
    const [savingGeneral, setSavingGeneral] = useState(false);
    const [savingApi, setSavingApi] = useState(false);
    const [saving404, setSaving404] = useState(false);

    useEffect(() => {
        loadData().finally(() => setLoading(false));
    }, []);

    useEffect(() => {
        if (!loading) {
            setTableLoading(true);
            loadRecentIPs().finally(() => setTableLoading(false));
        }
    }, [page]);

    const loadData = async () => {
        // Initialize form fields from settings
        setRateLimitGeneral({
            requests: settings.rate_limit_requests || '60',
            window: settings.rate_limit_window || '60',
        });
        setRateLimitApi({
            requests: settings.rate_limit_rest_requests ?? '120',
            window: settings.rate_limit_rest_window || '60',
        });
        setRateLimit404({
            requests: settings.rate_limit_404_requests ?? '60',
            window: settings.rate_limit_404_window || '60',
        });
        await loadRecentIPs();
    };

    const loadRecentIPs = useCallback(async () => {
        try {
            const data = await get('/logs', { page, per_page: 20, event_type: 'rate_limited' });
            setRecentIPs(data);
        } catch (err) {
            console.error(err);
        }
    }, [page]);

    const handleModuleToggle = (enabled) => {
        showToast(
            enabled
                ? __('Rate limiting enabled.', 'forge12-security')
                : __('Rate limiting disabled.', 'forge12-security')
        );
        toggleModule('rate_limit', enabled);
    };

    const handleSaveGeneral = async () => {
        setSavingGeneral(true);
        try {
            const result = await saveSettings({
                rate_limit_requests: rateLimitGeneral.requests,
                rate_limit_window: rateLimitGeneral.window,
            });
            if (result) {
                showToast(__('General rate limit settings saved.', 'forge12-security'));
            } else {
                showToast(__('Failed to save settings.', 'forge12-security'), 'error');
            }
        } finally {
            setSavingGeneral(false);
        }
    };

    const handleSaveApi = async () => {
        setSavingApi(true);
        try {
            const result = await saveSettings({
                rate_limit_rest_requests: rateLimitApi.requests,
                rate_limit_rest_window: rateLimitApi.window,
            });
            if (result) {
                showToast(__('REST API rate limit settings saved.', 'forge12-security'));
            } else {
                showToast(__('Failed to save settings.', 'forge12-security'), 'error');
            }
        } finally {
            setSavingApi(false);
        }
    };

    const handleSave404 = async () => {
        setSaving404(true);
        try {
            const result = await saveSettings({
                rate_limit_404_requests: rateLimit404.requests,
                rate_limit_404_window: rateLimit404.window,
            });
            if (result) {
                showToast(__('404 rate limit settings saved.', 'forge12-security'));
            } else {
                showToast(__('Failed to save settings.', 'forge12-security'), 'error');
            }
        } finally {
            setSaving404(false);
        }
    };

    const ipColumns = [
        { key: 'created_at', label: __('Date', 'forge12-security'), width: '160px' },
        { key: 'ip_hash', label: __('IP Hash', 'forge12-security'), render: (v) => v ? <code>{v.substring(0, 16)}...</code> : '-' },
        { key: 'severity', label: __('Severity', 'forge12-security'), render: (v) => <StatusBadge status={v} /> },
        { key: 'description', label: __('Description', 'forge12-security') },
    ];

    return (
        <div className="f12-ddos f12-animate-fade-in">
            <h2>{__('DDoS & Rate Limiting Protection', 'forge12-security')}</h2>

            {/* Module Toggle */}
            <Card>
                {loading ? (
                    <Skeleton width={300} height={20} />
                ) : (
                    <Toggle
                        checked={!!settings.module_rate_limit}
                        onChange={handleModuleToggle}
                        label={__('Enable Rate Limiting', 'forge12-security')}
                        description={__('Limits request frequency to prevent brute-force and DDoS attacks.', 'forge12-security')}
                        hint={__('Tracks how many requests each IP makes within a time window. An address over the limit is asked to pass a check, or has the request refused until its count drops; it is not put on the block list.', 'forge12-security')}
                    />
                )}
            </Card>

            {/* Settings Cards */}
            <div className="f12-grid f12-grid--3">
                {/* General Rate Limit */}
                <Card title={__('General Rate Limit', 'forge12-security')}>
                    {loading ? (
                        <Skeleton count={3} height={16} />
                    ) : (
                        <>
                            <div className="f12-form-group">
                                <label>{__('Max Requests', 'forge12-security')}</label>
                                <input
                                    type="number"
                                    value={rateLimitGeneral.requests}
                                    onChange={(e) => setRateLimitGeneral({ ...rateLimitGeneral, requests: e.target.value })}
                                    min="1"
                                />
                                <small>{__('Maximum number of requests allowed.', 'forge12-security')}</small>
                            </div>
                            <div className="f12-form-group">
                                <label>{__('Time Window (seconds)', 'forge12-security')}</label>
                                <input
                                    type="number"
                                    value={rateLimitGeneral.window}
                                    onChange={(e) => setRateLimitGeneral({ ...rateLimitGeneral, window: e.target.value })}
                                    min="1"
                                />
                                <small>{__('Time window in seconds for the request limit.', 'forge12-security')}</small>
                            </div>
                            <button className="f12-btn f12-btn--primary" onClick={handleSaveGeneral} disabled={savingGeneral}>
                                {savingGeneral && <span className="f12-spinner" />}
                                {__('Save', 'forge12-security')}
                            </button>
                        </>
                    )}
                </Card>

                {/* REST API Rate Limit */}
                <Card title={__('REST API Rate Limit', 'forge12-security')}>
                    {loading ? (
                        <Skeleton count={3} height={16} />
                    ) : (
                        <>
                            <div className="f12-form-group">
                                <label>{__('Max Requests', 'forge12-security')}</label>
                                <input
                                    type="number"
                                    value={rateLimitApi.requests}
                                    onChange={(e) => setRateLimitApi({ ...rateLimitApi, requests: e.target.value })}
                                    min="1"
                                />
                                <small>{__('Maximum API requests allowed per window.', 'forge12-security')}</small>
                            </div>
                            <div className="f12-form-group">
                                <label>{__('Time Window (seconds)', 'forge12-security')}</label>
                                <input
                                    type="number"
                                    value={rateLimitApi.window}
                                    onChange={(e) => setRateLimitApi({ ...rateLimitApi, window: e.target.value })}
                                    min="1"
                                />
                                <small>{__('Time window in seconds for the API request limit.', 'forge12-security')}</small>
                            </div>
                            <button className="f12-btn f12-btn--primary" onClick={handleSaveApi} disabled={savingApi}>
                                {savingApi && <span className="f12-spinner" />}
                                {__('Save', 'forge12-security')}
                            </button>
                        </>
                    )}
                </Card>

                {/* 404 Rate Limit */}
                <Card title={__('404 Rate Limit', 'forge12-security')}>
                    {loading ? (
                        <Skeleton count={3} height={16} />
                    ) : (
                        <>
                            <div className="f12-form-group">
                                <label>{__('Max 404 Requests', 'forge12-security')}</label>
                                <input
                                    type="number"
                                    value={rateLimit404.requests}
                                    onChange={(e) => setRateLimit404({ ...rateLimit404, requests: e.target.value })}
                                    min="1"
                                />
                                <small>{__('Maximum 404 requests before rate limiting.', 'forge12-security')}</small>
                            </div>
                            <div className="f12-form-group">
                                <label>{__('Time Window (seconds)', 'forge12-security')}</label>
                                <input
                                    type="number"
                                    value={rateLimit404.window}
                                    onChange={(e) => setRateLimit404({ ...rateLimit404, window: e.target.value })}
                                    min="1"
                                />
                                <small>{__('Time window in seconds for the 404 request limit.', 'forge12-security')}</small>
                            </div>
                            <button className="f12-btn f12-btn--primary" onClick={handleSave404} disabled={saving404}>
                                {saving404 && <span className="f12-spinner" />}
                                {__('Save', 'forge12-security')}
                            </button>
                        </>
                    )}
                </Card>
            </div>

            {/* Recent Rate-Limited IPs */}
            <Card title={__('Recent Rate-Limited IPs', 'forge12-security')}>
                <DataTable
                    columns={ipColumns}
                    data={recentIPs.items || []}
                    total={recentIPs.total || 0}
                    page={page}
                    perPage={20}
                    onPageChange={setPage}
                    loading={loading || tableLoading}
                    emptyMessage={__('No rate-limited IPs found.', 'forge12-security')}
                />
            </Card>
        </div>
    );
};

export default DDoS;

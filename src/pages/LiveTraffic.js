import { useState, useEffect, useCallback, useRef } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import Card from '../components/Card';
import WhoisModal from '../components/WhoisModal';
import { showToast } from '../components/Toast';
import useApi from '../hooks/useApi';
import useSettings from '../hooks/useSettings';
import { parseStoredDate } from '../utils/datetime';
import { ChevronLeft } from 'lucide-react';

const STATUS_COLORS = {
    2: 'hsl(160, 84%, 39%)',
    3: 'hsl(38, 92%, 50%)',
    4: 'hsl(0, 72%, 51%)',
    5: 'hsl(0, 72%, 41%)',
};

const TYPE_COLORS = {
    page: 'hsl(217, 91%, 60%)',
    rest: 'hsl(280, 65%, 60%)',
    ajax: 'hsl(215, 20%, 55%)',
    login: 'hsl(38, 92%, 50%)',
    bot: 'hsl(0, 72%, 51%)',
    cron: 'hsl(215, 20%, 65%)',
};

const FILTERS = [
    { key: 'all', label: __('All', 'forge12-security') },
    { key: 'humans', label: __('Humans', 'forge12-security') },
    { key: 'bots', label: __('Bots', 'forge12-security') },
    { key: 'logins', label: __('Logins', 'forge12-security') },
    { key: '404s', label: __('404s', 'forge12-security') },
    { key: 'blocked', label: __('Blocked', 'forge12-security') },
];

const TABS = [
    { key: 'live', label: __('Live Traffic', 'forge12-security') },
    { key: 'top-ips', label: __('Top IPs (24h)', 'forge12-security') },
    { key: 'failed-logins', label: __('Failed Logins', 'forge12-security') },
];

const timeAgo = (dateStr) => {
    const now = new Date();
    // This function has appended the Z for as long as it has existed, which was
    // right about the intent and wrong about the data: the table stored local
    // time until 3.4.7, so on a site two hours ahead of UTC every entry looked
    // like it had happened in the future and read as "just now".
    const date = parseStoredDate(dateStr);
    if (date === null) return '';
    const diff = Math.floor((now - date) / 1000);

    if (diff < 5) return __('just now', 'forge12-security');
    if (diff < 60) return diff + 's ' + __('ago', 'forge12-security');
    if (diff < 3600) return Math.floor(diff / 60) + 'm ' + __('ago', 'forge12-security');
    if (diff < 86400) return Math.floor(diff / 3600) + 'h ' + __('ago', 'forge12-security');
    return Math.floor(diff / 86400) + 'd ' + __('ago', 'forge12-security');
};

const getStatusColor = (code) => {
    const group = Math.floor(code / 100);
    return STATUS_COLORS[group] || 'hsl(215, 20%, 55%)';
};

const countryFlag = (code) => {
    if (!code || code.length !== 2) return '';
    return String.fromCodePoint(...[...code.toUpperCase()].map(c => 0x1F1E6 + c.charCodeAt(0) - 65));
};

const CountryLabel = ({ code, city }) => {
    if (!code) return null;
    return (
        <span className="f12-traffic-row__location" title={city ? `${code} ${city}` : code}>
            {countryFlag(code)} {code}{city ? ` ${city}` : ''}
        </span>
    );
};

const BlockModal = ({ entry, onConfirm, onCancel, loading }) => (
    <div className="f12-modal-overlay" onClick={onCancel}>
        <div className="f12-modal" onClick={(e) => e.stopPropagation()}>
            <div className="f12-modal__header">
                <h3>{__('Block IP Address', 'forge12-security')}</h3>
                <button className="f12-modal__close" onClick={onCancel}>&times;</button>
            </div>
            <div className="f12-modal__body">
                <p>{__('Are you sure you want to block this IP address? This will prevent all future requests from this IP.', 'forge12-security')}</p>
                <div className="f12-detail__meta">
                    <span><strong>{__('IP Hash:', 'forge12-security')}</strong> {entry.ip_hash}</span>
                    {entry.country_code && (
                        <span><strong>{__('Location:', 'forge12-security')}</strong> {countryFlag(entry.country_code)} {entry.country_code}{entry.city ? ` ${entry.city}` : ''}</span>
                    )}
                    {entry.request_count && (
                        <span><strong>{__('Requests (24h):', 'forge12-security')}</strong> {entry.request_count}</span>
                    )}
                    {entry.attempt_count && (
                        <span><strong>{__('Failed Logins:', 'forge12-security')}</strong> {entry.attempt_count}</span>
                    )}
                </div>
            </div>
            <div className="f12-modal__footer">
                <button className="f12-btn f12-btn--secondary" onClick={onCancel} disabled={loading}>
                    {__('Cancel', 'forge12-security')}
                </button>
                <button className="f12-btn f12-btn--danger" onClick={onConfirm} disabled={loading}>
                    {loading && <span className="f12-spinner" />}
                    {__('Block IP', 'forge12-security')}
                </button>
            </div>
        </div>
    </div>
);

const TrafficRow = ({ entry, onWhois, onBlock, onViewIp }) => (
    <div className={`f12-traffic-row ${entry.response_code >= 400 ? 'f12-traffic-row--error' : ''}`}>
        <div className="f12-traffic-row__status">
            <span className="f12-traffic-row__code" style={{ color: getStatusColor(entry.response_code) }}>
                {entry.response_code}
            </span>
            <span className="f12-traffic-row__method">{entry.http_method}</span>
        </div>
        <div className="f12-traffic-row__main">
            <div className="f12-traffic-row__identity">
                {entry.ip_hash && (
                    <span
                        className="f12-traffic-row__ip"
                        title={entry.ip_hash}
                        onClick={() => onViewIp(entry.ip_hash)}
                        style={{ cursor: 'pointer' }}
                    >
                        {entry.ip_hash}
                    </span>
                )}
                <CountryLabel code={entry.country_code} city={entry.city} />
                {entry.is_bot ? (
                    <span className="f12-traffic-row__bot">BOT {entry.bot_name || ''}</span>
                ) : entry.user_id > 0 ? (
                    <span className="f12-traffic-row__user">User #{entry.user_id}</span>
                ) : null}
                <span className="f12-traffic-row__time" title={entry.created_at}>{timeAgo(entry.created_at)}</span>
            </div>
            <div className="f12-traffic-row__url" title={entry.url}>
                <span
                    className="f12-type-badge"
                    style={{ backgroundColor: TYPE_COLORS[entry.request_type] || 'hsl(215, 20%, 55%)' }}
                >
                    {entry.request_type}
                </span>
                {entry.url}
            </div>
        </div>
        <div className="f12-traffic-row__actions">
            {entry.ip_hash && (
                <>
                    <button
                        className="f12-btn f12-btn--icon"
                        onClick={() => onViewIp(entry.ip_hash)}
                        title={__('View all requests', 'forge12-security')}
                    >
                        {'\u{1F4CB}'}
                    </button>
                    <button
                        className="f12-btn f12-btn--icon"
                        onClick={() => onWhois(entry.ip_hash)}
                        title={__('WHOIS', 'forge12-security')}
                    >
                        {'\u{1F50D}'}
                    </button>
                    <button
                        className="f12-btn f12-btn--icon f12-btn--danger"
                        onClick={() => onBlock(entry)}
                        title={__('Block', 'forge12-security')}
                    >
                        {'\u{1F6AB}'}
                    </button>
                </>
            )}
        </div>
    </div>
);

const IpDetailView = ({ ipHash, onBack, onWhois, onBlock }) => {
    const { get } = useApi();
    const [entries, setEntries] = useState([]);
    const [page, setPage] = useState(1);
    const [totalPages, setTotalPages] = useState(1);
    const [loading, setLoading] = useState(true);

    const loadIpTraffic = useCallback(async (p = 1) => {
        setLoading(true);
        try {
            const data = await get('/live-traffic', { page: p, per_page: 50, ip_hash: ipHash });
            setEntries(data.items || []);
            setTotalPages(data.pages || 1);
            setPage(p);
        } catch (err) {
            console.error('Failed to load IP traffic:', err);
        }
        setLoading(false);
    }, [get, ipHash]);

    useEffect(() => {
        loadIpTraffic(1);
    }, [ipHash]);

    const firstEntry = entries[0];

    return (
        <div>
            <div className="f12-page-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                    <button className="f12-btn f12-btn--small" onClick={onBack}>
                        &larr; {__('Back', 'forge12-security')}
                    </button>
                    <h2 style={{ margin: 0 }}>{__('IP Details', 'forge12-security')}</h2>
                </div>
                <div className="f12-page-header__actions">
                    <button className="f12-btn f12-btn--small" onClick={() => onWhois(ipHash)}>
                        {'\u{1F50D}'} {__('WHOIS', 'forge12-security')}
                    </button>
                    {firstEntry && (
                        <button className="f12-btn f12-btn--small f12-btn--danger" onClick={() => onBlock(firstEntry)}>
                            {'\u{1F6AB}'} {__('Block IP', 'forge12-security')}
                        </button>
                    )}
                </div>
            </div>

            <div className="f12-detail__meta" style={{ marginBottom: 16 }}>
                <span><strong>{__('IP Hash:', 'forge12-security')}</strong> <code style={{ fontSize: 12 }}>{ipHash}</code></span>
                {firstEntry?.country_code && (
                    <span><strong>{__('Location:', 'forge12-security')}</strong> {countryFlag(firstEntry.country_code)} {firstEntry.country_code}{firstEntry.city ? ` ${firstEntry.city}` : ''}</span>
                )}
                {firstEntry?.is_bot ? (
                    <span><strong>{__('Type:', 'forge12-security')}</strong> Bot {firstEntry.bot_name ? `(${firstEntry.bot_name})` : ''}</span>
                ) : firstEntry?.user_id > 0 ? (
                    <span><strong>{__('User:', 'forge12-security')}</strong> #{firstEntry.user_id}</span>
                ) : null}
                <span><strong>{__('Total entries:', 'forge12-security')}</strong> {totalPages * 50 > entries.length ? `${(totalPages - 1) * 50 + entries.length}+` : entries.length}</span>
            </div>

            <Card>
                {loading ? (
                    <div style={{ textAlign: 'center', padding: 24 }}>
                        <span className="f12-spinner" style={{ width: 20, height: 20 }} />
                    </div>
                ) : (
                    <>
                        <div className="f12-traffic-list">
                            {entries.length === 0 && (
                                <div className="f12-traffic-empty">
                                    {__('No traffic data for this IP.', 'forge12-security')}
                                </div>
                            )}
                            {entries.map((entry) => (
                                <div key={entry.id} className={`f12-traffic-row ${entry.response_code >= 400 ? 'f12-traffic-row--error' : ''}`}>
                                    <div className="f12-traffic-row__status">
                                        <span className="f12-traffic-row__code" style={{ color: getStatusColor(entry.response_code) }}>
                                            {entry.response_code}
                                        </span>
                                        <span className="f12-traffic-row__method">{entry.http_method}</span>
                                    </div>
                                    <div className="f12-traffic-row__main">
                                        <div className="f12-traffic-row__url" title={entry.url}>
                                            <span
                                                className="f12-type-badge"
                                                style={{ backgroundColor: TYPE_COLORS[entry.request_type] || 'hsl(215, 20%, 55%)' }}
                                            >
                                                {entry.request_type}
                                            </span>
                                            {entry.url}
                                        </div>
                                        <div className="f12-traffic-row__identity">
                                            <span className="f12-traffic-row__time" title={entry.created_at}>{timeAgo(entry.created_at)}</span>
                                            {entry.referer && (
                                                <span style={{ fontSize: 11, color: 'var(--f12-muted-fg)' }} title={entry.referer}>
                                                    Ref: {entry.referer.length > 40 ? entry.referer.substring(0, 40) + '...' : entry.referer}
                                                </span>
                                            )}
                                        </div>
                                    </div>
                                </div>
                            ))}
                        </div>

                        {totalPages > 1 && (
                            <div className="f12-pagination">
                                <button
                                    className="f12-btn f12-btn--small"
                                    disabled={page <= 1}
                                    onClick={() => loadIpTraffic(page - 1)}
                                >
                                    {__('Previous', 'forge12-security')}
                                </button>
                                <span className="f12-pagination__info">
                                    {page} / {totalPages}
                                </span>
                                <button
                                    className="f12-btn f12-btn--small"
                                    disabled={page >= totalPages}
                                    onClick={() => loadIpTraffic(page + 1)}
                                >
                                    {__('Next', 'forge12-security')}
                                </button>
                            </div>
                        )}
                    </>
                )}
            </Card>
        </div>
    );
};

const LiveTraffic = () => {
    const { get, post, del } = useApi();
    const { settings, saveSettings } = useSettings();
    const [entries, setEntries] = useState([]);
    const [summary, setSummary] = useState(null);
    const [isLive, setIsLive] = useState(true);
    const [filter, setFilter] = useState('all');
    const [activeTab, setActiveTab] = useState('live');
    const [page, setPage] = useState(1);
    const [totalPages, setTotalPages] = useState(1);
    const [blockTarget, setBlockTarget] = useState(null);
    const [blocking, setBlocking] = useState(false);
    const [whoisHash, setWhoisHash] = useState(null);
    const [excludeSelf, setExcludeSelf] = useState(true);
    const [topIps, setTopIps] = useState([]);
    const [failedLogins, setFailedLogins] = useState([]);
    const [viewIpHash, setViewIpHash] = useState(null);
    const lastIdRef = useRef(0);
    const pollRef = useRef(null);

    const buildFilterParams = useCallback((f) => {
        const params = {};
        switch (f) {
            case 'humans':
                params.is_bot = '0';
                break;
            case 'bots':
                params.is_bot = '1';
                break;
            case 'logins':
                params.type = 'login';
                break;
            case '404s':
                params.response_min = 404;
                params.response_max = 404;
                break;
            case 'blocked':
                params.response_min = 403;
                params.response_max = 403;
                break;
        }
        return params;
    }, []);

    const loadTraffic = useCallback(async (p = 1) => {
        try {
            const params = { page: p, per_page: 50, ...buildFilterParams(filter) };
            if (excludeSelf) params.exclude_self = '1';
            const data = await get('/live-traffic', params);
            setEntries(data.items || []);
            setTotalPages(data.pages || 1);
            setPage(p);
            if (data.items?.length > 0) {
                lastIdRef.current = data.items[0].id;
            }
        } catch (err) {
            console.error('Failed to load traffic:', err);
        }
    }, [get, filter, excludeSelf, buildFilterParams]);

    const loadSummary = useCallback(async () => {
        try {
            const data = await get('/live-traffic/summary');
            setSummary(data);
        } catch (err) {
            console.error('Failed to load summary:', err);
        }
    }, [get]);

    const loadTopIps = useCallback(async () => {
        try {
            const data = await get('/live-traffic/top-ips', { limit: 15 });
            setTopIps(data.items || []);
        } catch (err) {
            console.error('Failed to load top IPs:', err);
        }
    }, [get]);

    const loadFailedLogins = useCallback(async () => {
        try {
            const data = await get('/live-traffic/failed-logins', { limit: 15 });
            setFailedLogins(data.items || []);
        } catch (err) {
            console.error('Failed to load failed logins:', err);
        }
    }, [get]);

    // Initial load
    useEffect(() => {
        if (viewIpHash) return;
        loadSummary();
        if (activeTab === 'live') {
            loadTraffic(1);
        } else if (activeTab === 'top-ips') {
            loadTopIps();
        } else if (activeTab === 'failed-logins') {
            loadFailedLogins();
        }
    }, [filter, excludeSelf, activeTab, viewIpHash]);

    // Polling
    useEffect(() => {
        if (!isLive || filter !== 'all' || activeTab !== 'live' || viewIpHash) {
            if (pollRef.current) clearInterval(pollRef.current);
            return;
        }

        pollRef.current = setInterval(async () => {
            try {
                const recentParams = { since_id: lastIdRef.current, limit: 50 };
                if (excludeSelf) recentParams.exclude_self = '1';
                const data = await get('/live-traffic/recent', recentParams);
                if (data.items?.length > 0) {
                    lastIdRef.current = data.items[0].id;
                    setEntries((prev) => {
                        const combined = [...data.items, ...prev];
                        return combined.slice(0, 200);
                    });
                }
                const sum = await get('/live-traffic/summary');
                setSummary(sum);
            } catch (err) {
                console.error('Polling error:', err);
            }
        }, 5000);

        return () => {
            if (pollRef.current) clearInterval(pollRef.current);
        };
    }, [isLive, get, filter, excludeSelf, activeTab, viewIpHash]);

    const handleBlock = (entry) => {
        setBlockTarget(entry);
    };

    const confirmBlock = async () => {
        if (!blockTarget) return;
        setBlocking(true);
        try {
            await post('/live-traffic/block/' + blockTarget.id);
            showToast(__('IP blocked successfully.', 'forge12-security'));
            setBlockTarget(null);
            if (activeTab === 'failed-logins') loadFailedLogins();
            if (activeTab === 'top-ips') loadTopIps();
        } catch (err) {
            const msg = err?.message || __('Failed to block IP.', 'forge12-security');
            showToast(msg, 'error');
        }
        setBlocking(false);
    };

    const handleClear = async () => {
        if (!window.confirm(__('Clear all live traffic data?', 'forge12-security'))) return;
        try {
            await del('/live-traffic/clear');
            setEntries([]);
            lastIdRef.current = 0;
            loadSummary();
            showToast(__('Traffic data cleared.', 'forge12-security'));
        } catch (err) {
            showToast(__('Failed to clear data.', 'forge12-security'), 'error');
        }
    };

    // IP Detail View
    if (viewIpHash) {
        return (
            <div className="f12-live-traffic f12-animate-fade-in">
                <IpDetailView
                    ipHash={viewIpHash}
                    onBack={() => setViewIpHash(null)}
                    onWhois={setWhoisHash}
                    onBlock={handleBlock}
                />

                {blockTarget && (
                    <BlockModal
                        entry={blockTarget}
                        onConfirm={confirmBlock}
                        onCancel={() => setBlockTarget(null)}
                        loading={blocking}
                    />
                )}

                {whoisHash && (
                    <WhoisModal ipHash={whoisHash} onClose={() => setWhoisHash(null)} />
                )}
            </div>
        );
    }

    return (
        <div className="f12-live-traffic f12-animate-fade-in">
            <div className="f12-page-header">
                <button className="f12-back-btn" onClick={() => window.location.hash = '#/'}>
                    {ChevronLeft && <ChevronLeft size={16} />} {__('Back to Dashboard', 'forge12-security')}
                </button>
                <h2>{__('Live Traffic', 'forge12-security')}</h2>
                <div className="f12-page-header__actions">
                    <label className="f12-checkbox-label">
                        <input
                            type="checkbox"
                            checked={excludeSelf}
                            onChange={(e) => setExcludeSelf(e.target.checked)}
                        />
                        {__('Hide own server', 'forge12-security')}
                    </label>
                    <button
                        className={`f12-btn f12-btn--small ${isLive ? 'f12-btn--success' : 'f12-btn--secondary'}`}
                        onClick={() => setIsLive(!isLive)}
                    >
                        {isLive ? __('Live', 'forge12-security') : __('Paused', 'forge12-security')}
                    </button>
                    <button className="f12-btn f12-btn--small f12-btn--danger" onClick={handleClear}>
                        {__('Clear', 'forge12-security')}
                    </button>
                </div>
            </div>

            <p className="f12-text-secondary" style={{ marginTop: 0, marginBottom: 16 }}>
                {__('Recording security-relevant requests only (errors, blocks and login attempts), kept as long as set under Settings, Live Traffic.', 'forge12-security')}
            </p>

            {summary && (
                <div className="f12-stats-row">
                    <div className="f12-stat-card">
                        <span className="f12-stat-card__value">{summary.total_24h}</span>
                        <span className="f12-stat-card__label">{__('Total 24h', 'forge12-security')}</span>
                    </div>
                    <div className="f12-stat-card">
                        <span className="f12-stat-card__value">{summary.humans}</span>
                        <span className="f12-stat-card__label">{__('Humans', 'forge12-security')}</span>
                    </div>
                    <div className="f12-stat-card f12-stat-card--warning">
                        <span className="f12-stat-card__value">{summary.bots}</span>
                        <span className="f12-stat-card__label">{__('Bots', 'forge12-security')}</span>
                    </div>
                    <div className="f12-stat-card f12-stat-card--danger">
                        <span className="f12-stat-card__value">{summary.errors_4xx}</span>
                        <span className="f12-stat-card__label">{__('404s', 'forge12-security')}</span>
                    </div>
                    <div className="f12-stat-card f12-stat-card--danger">
                        <span className="f12-stat-card__value">{summary.blocks}</span>
                        <span className="f12-stat-card__label">{__('Blocked', 'forge12-security')}</span>
                    </div>
                </div>
            )}

            {/* Tab Navigation */}
            <div className="f12-filter-bar">
                {TABS.map((t) => (
                    <button
                        key={t.key}
                        className={`f12-filter-btn ${activeTab === t.key ? 'f12-filter-btn--active' : ''}`}
                        onClick={() => setActiveTab(t.key)}
                    >
                        {__(t.label, 'forge12-security')}
                    </button>
                ))}
            </div>

            {/* Live Traffic Tab */}
            {activeTab === 'live' && (
                <Card>
                    <div className="f12-filter-bar">
                        {FILTERS.map((f) => (
                            <button
                                key={f.key}
                                className={`f12-filter-btn ${filter === f.key ? 'f12-filter-btn--active' : ''}`}
                                onClick={() => { setFilter(f.key); setPage(1); }}
                            >
                                {__(f.label, 'forge12-security')}
                            </button>
                        ))}
                    </div>

                    <div className="f12-traffic-list">
                        {entries.length === 0 && (
                            <div className="f12-traffic-empty">
                                {/* "No traffic data yet" was shown even when nothing
                                    was being recorded in the first place. On a site
                                    that was blocking visitors every few minutes, this
                                    screen was the one place the offending URLs would
                                    have been — and it claimed nothing had happened. */}
                                {settings.live_traffic_enabled === false ? (
                                    <>
                                        <p><strong>{__('Recording is switched off.', 'forge12-security')}</strong></p>
                                        <p>{__('Nothing is being written, so this list stays empty — it does not mean nothing happened. Switch it on to see which requests are being refused and why.', 'forge12-security')}</p>
                                        <button
                                            className="f12-btn f12-btn--primary f12-btn--small"
                                            style={{ marginTop: 12 }}
                                            onClick={async () => {
                                                try {
                                                    await saveSettings({ ...settings, live_traffic_enabled: true });
                                                    showToast(__('Recording switched on.', 'forge12-security'));
                                                } catch {
                                                    showToast(__('Could not switch recording on.', 'forge12-security'), 'error');
                                                }
                                            }}
                                        >
                                            {__('Switch recording on', 'forge12-security')}
                                        </button>
                                    </>
                                ) : __('No traffic data yet.', 'forge12-security')}
                            </div>
                        )}
                        {entries.map((entry) => (
                            <TrafficRow
                                key={entry.id}
                                entry={entry}
                                onWhois={setWhoisHash}
                                onBlock={handleBlock}
                                onViewIp={setViewIpHash}
                            />
                        ))}
                    </div>

                    {totalPages > 1 && !isLive && (
                        <div className="f12-pagination">
                            <button
                                className="f12-btn f12-btn--small"
                                disabled={page <= 1}
                                onClick={() => loadTraffic(page - 1)}
                            >
                                {__('Previous', 'forge12-security')}
                            </button>
                            <span className="f12-pagination__info">
                                {page} / {totalPages}
                            </span>
                            <button
                                className="f12-btn f12-btn--small"
                                disabled={page >= totalPages}
                                onClick={() => loadTraffic(page + 1)}
                            >
                                {__('Next', 'forge12-security')}
                            </button>
                        </div>
                    )}
                </Card>
            )}

            {/* Top IPs Tab */}
            {activeTab === 'top-ips' && (
                <Card>
                    <div className="f12-table-wrap">
                        <table className="f12-table">
                            <thead>
                                <tr>
                                    <th>#</th>
                                    <th>{__('IP Hash', 'forge12-security')}</th>
                                    <th>{__('Location', 'forge12-security')}</th>
                                    <th>{__('Requests', 'forge12-security')}</th>
                                    <th>{__('Errors', 'forge12-security')}</th>
                                    <th>{__('Last Seen', 'forge12-security')}</th>
                                    <th>{__('Actions', 'forge12-security')}</th>
                                </tr>
                            </thead>
                            <tbody>
                                {topIps.length === 0 && (
                                    <tr>
                                        <td colSpan="7" className="f12-table__empty">
                                            {__('No data in the last 24 hours.', 'forge12-security')}
                                        </td>
                                    </tr>
                                )}
                                {topIps.map((ip, idx) => (
                                    <tr key={ip.ip_hash}>
                                        <td>{idx + 1}</td>
                                        <td>
                                            <span
                                                style={{ cursor: 'pointer', fontFamily: "'JetBrains Mono', monospace", fontSize: '12px' }}
                                                onClick={() => setViewIpHash(ip.ip_hash)}
                                                title={ip.ip_hash}
                                            >
                                                {ip.ip_hash}
                                            </span>
                                            {ip.is_bot === '1' && (
                                                <span className="f12-badge f12-badge--warning" style={{ marginLeft: 6, fontSize: '10px', padding: '1px 6px' }}>BOT</span>
                                            )}
                                        </td>
                                        <td>{ip.country_code ? `${countryFlag(ip.country_code)} ${ip.country_code}` : '\u2014'}{ip.city ? ` ${ip.city}` : ''}</td>
                                        <td><strong>{ip.request_count}</strong></td>
                                        <td>
                                            {parseInt(ip.error_count) > 0 ? (
                                                <span style={{ color: 'var(--f12-danger)', fontWeight: 600 }}>{ip.error_count}</span>
                                            ) : (
                                                <span style={{ color: 'var(--f12-muted-fg)' }}>0</span>
                                            )}
                                        </td>
                                        <td>{timeAgo(ip.last_seen)}</td>
                                        <td>
                                            <button
                                                className="f12-btn f12-btn--small"
                                                onClick={() => setViewIpHash(ip.ip_hash)}
                                                title={__('View details', 'forge12-security')}
                                            >
                                                {'\u{1F4CB}'}
                                            </button>
                                            <button
                                                className="f12-btn f12-btn--small"
                                                onClick={() => setWhoisHash(ip.ip_hash)}
                                                title={__('WHOIS', 'forge12-security')}
                                                style={{ marginLeft: 4 }}
                                            >
                                                {'\u{1F50D}'}
                                            </button>
                                            <button
                                                className="f12-btn f12-btn--small f12-btn--danger"
                                                onClick={() => setBlockTarget({ ip_hash: ip.ip_hash, country_code: ip.country_code, city: ip.city, request_count: ip.request_count })}
                                                title={__('Block', 'forge12-security')}
                                                style={{ marginLeft: 4 }}
                                            >
                                                {'\u{1F6AB}'}
                                            </button>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </Card>
            )}

            {/* Failed Logins Tab */}
            {activeTab === 'failed-logins' && (
                <Card>
                    <div className="f12-table-wrap">
                        <table className="f12-table">
                            <thead>
                                <tr>
                                    <th>#</th>
                                    <th>{__('IP Hash', 'forge12-security')}</th>
                                    <th>{__('Location', 'forge12-security')}</th>
                                    <th>{__('Failed Attempts', 'forge12-security')}</th>
                                    <th>{__('Last Attempt', 'forge12-security')}</th>
                                    <th>{__('Actions', 'forge12-security')}</th>
                                </tr>
                            </thead>
                            <tbody>
                                {failedLogins.length === 0 && (
                                    <tr>
                                        <td colSpan="6" className="f12-table__empty">
                                            {__('No failed logins in the last 24 hours.', 'forge12-security')}
                                        </td>
                                    </tr>
                                )}
                                {failedLogins.map((fl, idx) => (
                                    <tr key={fl.ip_hash}>
                                        <td>{idx + 1}</td>
                                        <td>
                                            <span
                                                style={{ cursor: 'pointer', fontFamily: "'JetBrains Mono', monospace", fontSize: '12px' }}
                                                onClick={() => setViewIpHash(fl.ip_hash)}
                                                title={fl.ip_hash}
                                            >
                                                {fl.ip_hash}
                                            </span>
                                        </td>
                                        <td>{fl.country_code ? `${countryFlag(fl.country_code)} ${fl.country_code}` : '\u2014'}{fl.city ? ` ${fl.city}` : ''}</td>
                                        <td>
                                            <span style={{ color: parseInt(fl.attempt_count) >= 5 ? 'var(--f12-danger)' : 'var(--f12-warning)', fontWeight: 700, fontSize: '16px' }}>
                                                {fl.attempt_count}
                                            </span>
                                        </td>
                                        <td>{timeAgo(fl.last_attempt)}</td>
                                        <td>
                                            <button
                                                className="f12-btn f12-btn--small"
                                                onClick={() => setViewIpHash(fl.ip_hash)}
                                                title={__('View details', 'forge12-security')}
                                            >
                                                {'\u{1F4CB}'}
                                            </button>
                                            <button
                                                className="f12-btn f12-btn--small"
                                                onClick={() => setWhoisHash(fl.ip_hash)}
                                                title={__('WHOIS', 'forge12-security')}
                                                style={{ marginLeft: 4 }}
                                            >
                                                {'\u{1F50D}'}
                                            </button>
                                            <button
                                                className="f12-btn f12-btn--small f12-btn--danger"
                                                onClick={() => setBlockTarget({ ip_hash: fl.ip_hash, country_code: fl.country_code, city: fl.city, attempt_count: fl.attempt_count })}
                                                title={__('Block', 'forge12-security')}
                                                style={{ marginLeft: 4 }}
                                            >
                                                {'\u{1F6AB}'}
                                            </button>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </Card>
            )}

            {/* Block Confirmation Modal */}
            {blockTarget && (
                <BlockModal
                    entry={blockTarget}
                    onConfirm={confirmBlock}
                    onCancel={() => setBlockTarget(null)}
                    loading={blocking}
                />
            )}

            {whoisHash && (
                <WhoisModal ipHash={whoisHash} onClose={() => setWhoisHash(null)} />
            )}
        </div>
    );
};

export default LiveTraffic;

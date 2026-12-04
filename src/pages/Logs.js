import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Card from '../components/Card';
import DataTable from '../components/DataTable';
import StatusBadge from '../components/StatusBadge';
import Toggle from '../components/Toggle';
import Skeleton from '../components/Skeleton';
import Modal from '../components/Modal';
import WhoisModal from '../components/WhoisModal';
import { showToast } from '../components/Toast';
import { formatStoredDate } from '../utils/datetime';
import useApi from '../hooks/useApi';
import useSettings from '../hooks/useSettings';
import { EVENT_TYPES } from '../utils/constants';
import {
    LogIn, LogOut, UserCheck, UserX, Plug, Settings as SettingsIcon,
    Shield, FileText, AlertTriangle,
} from 'lucide-react';

const ICON_SIZE = 14;
const EVENT_TYPE_ICONS = {
    audit_login_success: LogIn,
    audit_login_failed: LogOut,
    audit_role_changed: UserCheck,
    audit_user_deleted: UserX,
    audit_plugin_activated: Plug,
    audit_plugin_deactivated: Plug,
    audit_settings_changed: SettingsIcon,
    audit_file_changed: FileText,
    malware_detected: Shield,
    vulnerability_detected: Shield,
    file_modified: FileText,
    file_restored: FileText,
    file_quarantined: FileText,
    settings_changed: SettingsIcon,
    module_toggled: SettingsIcon,
};

// The audit trail is what this plugin observed WordPress doing, plus its own
// security events. Those used to appear here as a second row named
// `audit_security_malware_detected`; they are now the same row the security tab
// shows, so the filter names them as they are. Mirrors
// Extension_Logging_AuditLog::SECURITY_EVENT_TYPES — a name missing here can
// still be read in the table, it just cannot be filtered on.
/**
 * Read the details column, which arrives as a JSON string or not at all.
 */
const parseDetails = (raw) => {
    if (!raw || typeof raw !== 'string') {
        return {};
    }
    try {
        const parsed = JSON.parse(raw);
        return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
        return {};
    }
};

const AUDIT_EVENT_TYPES = [
    'audit_login_success', 'audit_login_failed', 'audit_role_changed',
    'audit_plugin_activated', 'audit_plugin_deactivated', 'audit_settings_changed',
    'ip_block_created', 'waf_blocked', 'rate_limited', 'bot_blocked',
    'file_restored', 'file_quarantined', 'file_deleted',
    'malware_detected', 'file_scan_completed', 'db_scan_completed',
    'vulnerability_detected', '2fa_enabled', '2fa_disabled', '2fa_replay',
    'file_modified', 'silentshield_failed', 'login_locked',
    'settings_changed', 'module_toggled',
    'license_activated', 'license_deactivated',
    'audit_log_disabled',
    'silentshield_blocked', 'silentshield_challenged', 'silentshield_block_downgraded',
    'silentshield_feed_refused',
    'silentshield_signals_sent', 'silentshield_signals_failed', 'silentshield_feed_updated',
    'silentshield_pepper_fetched', 'silentshield_service_paused', 'silentshield_exchange',
];

// Readable names for the event filter; a type without one shows its raw name.
const eventTypeLabel = (type) => ({
    silentshield_unchecked: __('SilentShield: login not checked', 'forge12-security'),
}[type] || type);

const Logs = () => {
    const { get, post } = useApi();
    const { settings, saveSettings } = useSettings();
    const [activeTab, setActiveTab] = useState('security');

    // Security logs state
    const [secLogs, setSecLogs] = useState({ items: [], total: 0 });
    const [secPage, setSecPage] = useState(1);
    const [secFilters, setSecFilters] = useState({ event_type: '', severity: '' });
    const [secLoading, setSecLoading] = useState(true);
    const [secTableLoading, setSecTableLoading] = useState(false);
    const [blockingIP, setBlockingIP] = useState(null);
    const [unblockingFile, setUnblockingFile] = useState(null);

    // Audit logs state
    const [auditLogs, setAuditLogs] = useState({ items: [], total: 0 });
    const [auditPage, setAuditPage] = useState(1);
    const [auditFilter, setAuditFilter] = useState('');
    const [auditLoading, setAuditLoading] = useState(true);
    const [auditTableLoading, setAuditTableLoading] = useState(false);
    const [expandedRow, setExpandedRow] = useState(null);
    const detailRow = expandedRow ? (auditLogs.items || []).find((r) => r.id === expandedRow) : null;

    // Shared
    const [confirmAction, setConfirmAction] = useState(null);
    const [confirmLoading, setConfirmLoading] = useState(false);
    const [whoisHash, setWhoisHash] = useState(null);

    // --- Security Logs ---

    const loadSecLogs = useCallback(async () => {
        try {
            const data = await get('/logs', { page: secPage, per_page: 20, ...secFilters });
            setSecLogs(data || { items: [], total: 0 });
        } catch (err) { console.error(err); }
    }, [secPage, secFilters]);

    useEffect(() => {
        if (activeTab === 'security') {
            if (secLoading) {
                loadSecLogs().finally(() => setSecLoading(false));
            } else {
                setSecTableLoading(true);
                loadSecLogs().finally(() => setSecTableLoading(false));
            }
        }
    }, [secPage, secFilters, activeTab]);

    // The file a log entry is about, when the entry says one was blocked.
    const blockedFileOf = (row) => {
        if (row.event_type !== 'file_blocked' && row.event_type !== 'file_block_hit') return '';
        let details = row.details;
        if (typeof details === 'string') { try { details = JSON.parse(details); } catch (e) { details = null; } }
        return details && typeof details.file === 'string' ? details.file : '';
    };

    const unblockFile = async (file) => {
        setUnblockingFile(file);
        try {
            await post('/scanner/file-blocks/unblock', { file });
            showToast(__('The block was lifted.', 'forge12-security'));
        } catch (err) {
            showToast(err?.message || __('This file is not on the block list.', 'forge12-security'), 'warning');
        } finally { setUnblockingFile(null); }
    };

    const blockIP = async (ipHash) => {
        setBlockingIP(ipHash);
        try {
            await post('/logs/block-ip', { ip_hash: ipHash });
            showToast(__('IP blocked successfully.', 'forge12-security'));
        } catch (err) {
            const msg = err?.message || '';
            if (msg.includes('409') || msg.includes('already')) {
                showToast(__('This IP is already blocked.', 'forge12-security'), 'warning');
            } else {
                showToast(__('Failed to block IP.', 'forge12-security'), 'error');
            }
        } finally { setBlockingIP(null); }
    };

    const exportSecCSV = async () => {
        try {
            const data = await get('/logs/export');
            const blob = new Blob([data.csv], { type: 'text/csv' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url; a.download = data.filename; a.click();
            URL.revokeObjectURL(url);
            showToast(__('Logs exported.', 'forge12-security'));
        } catch { showToast(__('Export failed.', 'forge12-security'), 'error'); }
    };

    const secColumns = [
        { key: 'created_at', label: __('Date', 'forge12-security'), width: '140px', render: (v) => formatStoredDate(v) },
        { key: 'event_type', label: __('Event', 'forge12-security'), width: '170px', render: (v) => <code style={{ fontSize: 11 }}>{v}</code> },
        { key: 'severity', label: __('Severity', 'forge12-security'), width: '85px', render: (v) => <StatusBadge status={v} /> },
        {
            key: 'description',
            label: __('Description', 'forge12-security'),
            // A folded row stands for a whole run of identical events. Without
            // saying so it reads as a single occurrence, which is how one line
            // would come to represent four hundred requests silently.
            render: (v, row) => {
                const folded = parseDetails(row.details);
                const count = parseInt(folded.occurrences, 10) || 0;

                if (count < 2) {
                    return v;
                }

                return (
                    <>
                        {v}{' '}
                        <span
                            className="f12-text-secondary"
                            title={folded.first_seen ? sprintf(__('First at %s', 'forge12-security'), formatStoredDate(folded.first_seen)) : ''}
                        >
                            {sprintf(__('× %d', 'forge12-security'), count)}
                        </span>
                    </>
                );
            },
        },
        { key: 'ip_hash', label: __('IP', 'forge12-security'), width: '120px', render: (v) => v ? v.substring(0, 12) + '...' : '-' },
        {
            key: 'actions', label: '', width: '150px',
            render: (_, row) => blockedFileOf(row) ? (
                <div className="f12-btn-group">
                    <button className="f12-btn f12-btn--small" disabled={unblockingFile === blockedFileOf(row)}
                        onClick={() => setConfirmAction({ message: sprintf(__('Lift the block on "%s"? Requests to it will run again.', 'forge12-security'), blockedFileOf(row)), action: () => unblockFile(blockedFileOf(row)) })}>
                        {unblockingFile === blockedFileOf(row) && <span className="f12-spinner" />}
                        {__('Lift block', 'forge12-security')}
                    </button>
                </div>
            ) : row.ip_hash ? (
                <div className="f12-btn-group">
                    <button className="f12-btn f12-btn--small" onClick={() => setWhoisHash(row.ip_hash)} title={__('WHOIS Lookup', 'forge12-security')}>
                        {__('WHOIS', 'forge12-security')}
                    </button>
                    <button className="f12-btn f12-btn--small f12-btn--danger" disabled={blockingIP === row.ip_hash}
                        onClick={() => setConfirmAction({ message: __('Are you sure you want to block this IP?', 'forge12-security'), action: () => blockIP(row.ip_hash) })}>
                        {blockingIP === row.ip_hash && <span className="f12-spinner" />}
                        {__('Block IP', 'forge12-security')}
                    </button>
                </div>
            ) : null,
        },
    ];

    // --- Audit Logs ---

    const loadAuditLogs = useCallback(async () => {
        try {
            const params = { page: auditPage, per_page: 20 };
            if (auditFilter) params.event_type = auditFilter;
            const data = await get('/audit-log', params);
            setAuditLogs(data);
        } catch (err) { console.error(err); }
    }, [auditPage, auditFilter]);

    useEffect(() => {
        if (activeTab === 'audit') {
            if (auditLoading) {
                loadAuditLogs().finally(() => setAuditLoading(false));
            } else {
                setAuditTableLoading(true);
                loadAuditLogs().finally(() => setAuditTableLoading(false));
            }
        }
    }, [auditPage, auditFilter, activeTab]);

    // A setting, not a module: there is no module_audit_log, and the module
    // endpoint answered "Unknown module" while the toast said it had worked.
    const handleAuditToggle = async (enabled) => {
        const result = await saveSettings({ audit_log_enabled: enabled });
        if (result) {
            showToast(enabled ? __('Audit logging enabled.', 'forge12-security') : __('Audit logging disabled.', 'forge12-security'));
        } else {
            showToast(__('Failed to save settings.', 'forge12-security'), 'error');
        }
    };

    const exportAudit = async () => {
        try {
            const data = await get('/audit-log/export');
            const blob = new Blob([typeof data === 'string' ? data : JSON.stringify(data, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url; a.download = 'audit-log-export.json'; a.click();
            URL.revokeObjectURL(url);
            showToast(__('Audit log exported.', 'forge12-security'));
        } catch { showToast(__('Export failed.', 'forge12-security'), 'error'); }
    };

    const getEventIcon = (eventType) => {
        const IconComponent = EVENT_TYPE_ICONS[eventType] || AlertTriangle;
        return <IconComponent size={ICON_SIZE} />;
    };

    const auditColumns = [
        { key: 'created_at', label: __('Time', 'forge12-security'), width: '160px' },
        { key: 'user', label: __('User', 'forge12-security'), width: '140px', render: (v) => v || '-' },
        {
            key: 'event_type', label: __('Event Type', 'forge12-security'), width: '200px',
            render: (v) => (
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    {getEventIcon(v)}<code>{v}</code>
                </span>
            ),
        },
        { key: 'description', label: __('Description', 'forge12-security') },
        {
            key: 'details', label: __('Details', 'forge12-security'), width: '100px',
            render: (v, row) => v ? (
                <button className="f12-btn f12-btn--small" onClick={() => setExpandedRow(row.id)}>
                    {__('Show', 'forge12-security')}
                </button>
            ) : '-',
        },
        { key: 'ip_hash', label: __('IP', 'forge12-security'), width: '140px', render: (v) => v ? <code>{v.substring(0, 12)}...</code> : '-' },
    ];

    // --- Render ---

    return (
        <div className="f12-logs f12-animate-fade-in">
            <h2>{__('Logs', 'forge12-security')}</h2>

            <div className="f12-tabs" style={{ marginBottom: 20 }}>
                <button className={`f12-tabs__tab${activeTab === 'security' ? ' f12-tabs__tab--active' : ''}`} onClick={() => setActiveTab('security')}>
                    {__('Security Logs', 'forge12-security')}
                </button>
                <button className={`f12-tabs__tab${activeTab === 'audit' ? ' f12-tabs__tab--active' : ''}`} onClick={() => setActiveTab('audit')}>
                    {__('Audit Log', 'forge12-security')}
                </button>
            </div>

            {activeTab === 'security' && (
                <Card title={__('Event Log', 'forge12-security')} actions={<button className="f12-btn" onClick={exportSecCSV}>{__('Export CSV', 'forge12-security')}</button>}>
                    <div className="f12-filter-bar">
                        <div className="f12-filter-bar__pills">
                            {[
                                { value: '', label: __('All', 'forge12-security') },
                                { value: 'info', label: __('Info', 'forge12-security') },
                                { value: 'warning', label: __('Warning', 'forge12-security') },
                                { value: 'high', label: __('High', 'forge12-security') },
                                { value: 'critical', label: __('Critical', 'forge12-security') },
                            ].map((sev) => (
                                <button key={sev.value} className={`f12-pill${secFilters.severity === sev.value ? ' f12-pill--active' : ''}`}
                                    onClick={() => { setSecFilters({ ...secFilters, severity: sev.value }); setSecPage(1); }}>
                                    {sev.label}
                                </button>
                            ))}
                        </div>
                        <button className={`f12-btn f12-btn--small ${secFilters.event_type === 'login_success,login_failed,login_locked' ? 'f12-btn--active' : ''}`}
                            onClick={() => {
                                const isActive = secFilters.event_type === 'login_success,login_failed,login_locked';
                                setSecFilters({ ...secFilters, event_type: isActive ? '' : 'login_success,login_failed,login_locked' }); setSecPage(1);
                            }}>
                            {__('Login Activity', 'forge12-security')}
                        </button>
                        <select value={secFilters.event_type === 'login_success,login_failed,login_locked' ? '' : secFilters.event_type}
                            onChange={(e) => { setSecFilters({ ...secFilters, event_type: e.target.value }); setSecPage(1); }}>
                            <option value="">{__('All Events', 'forge12-security')}</option>
                            {EVENT_TYPES.map((t) => <option key={t} value={t}>{eventTypeLabel(t)}</option>)}
                        </select>
                    </div>
                    <DataTable columns={secColumns} data={secLogs.items || []} total={secLogs.total || 0} page={secPage} perPage={20} onPageChange={setSecPage} loading={secLoading || secTableLoading} emptyMessage={__('No log entries found.', 'forge12-security')} />
                </Card>
            )}

            {activeTab === 'audit' && (
                <>
                    <Card>
                        {auditLoading ? <Skeleton width={300} height={20} /> : (
                            <Toggle checked={!!settings.audit_log_enabled} onChange={handleAuditToggle}
                                label={__('Enable Audit Logging', 'forge12-security')}
                                description={__('Records detailed security audit events including logins, plugin changes, and settings modifications.', 'forge12-security')} />
                        )}
                    </Card>
                    <Card title={__('Audit Events', 'forge12-security')} actions={<button className="f12-btn" onClick={exportAudit}>{__('Export', 'forge12-security')}</button>}>
                        <div className="f12-filter-bar">
                            <select value={auditFilter} onChange={(e) => { setAuditFilter(e.target.value); setAuditPage(1); }}>
                                <option value="">{__('All Event Types', 'forge12-security')}</option>
                                {AUDIT_EVENT_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
                            </select>
                        </div>
                        <DataTable columns={auditColumns} data={auditLogs.items || []} total={auditLogs.total || 0} page={auditPage} perPage={20} onPageChange={setAuditPage} loading={auditLoading || auditTableLoading} emptyMessage={__('No audit log entries found.', 'forge12-security')} />
                    </Card>
                </>
            )}

            <Modal isOpen={!!detailRow} onClose={() => setExpandedRow(null)} title={__('Event Details', 'forge12-security')} actions={
                <button className="f12-btn" onClick={() => setExpandedRow(null)}>{__('Close', 'forge12-security')}</button>
            }>
                {detailRow && (
                    <>
                        {detailRow.description && <p style={{ marginTop: 0 }}>{detailRow.description}</p>}
                        <pre style={{ margin: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-all', fontSize: 13 }}>
                            {typeof detailRow.details === 'string' ? detailRow.details : JSON.stringify(detailRow.details, null, 2)}
                        </pre>
                    </>
                )}
            </Modal>

            <Modal isOpen={!!confirmAction} onClose={() => !confirmLoading && setConfirmAction(null)} title={__('Confirm', 'forge12-security')} actions={
                <>
                    <button className="f12-btn" onClick={() => setConfirmAction(null)} disabled={confirmLoading}>{__('Cancel', 'forge12-security')}</button>
                    <button className="f12-btn f12-btn--danger" onClick={async () => {
                        if (confirmAction?.action) { setConfirmLoading(true); try { await confirmAction.action(); } finally { setConfirmLoading(false); } }
                        setConfirmAction(null);
                    }} disabled={confirmLoading}>
                        {confirmLoading && <span className="f12-spinner" />}{__('Confirm', 'forge12-security')}
                    </button>
                </>
            }>
                {confirmAction && <p>{confirmAction.message}</p>}
            </Modal>

            {whoisHash && <WhoisModal ipHash={whoisHash} onClose={() => setWhoisHash(null)} />}
        </div>
    );
};

export default Logs;

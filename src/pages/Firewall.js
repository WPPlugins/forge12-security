import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Card from '../components/Card';
import DataTable from '../components/DataTable';
import StatusBadge from '../components/StatusBadge';
import Modal from '../components/Modal';
import WhoisModal from '../components/WhoisModal';
import { showToast } from '../components/Toast';
import useApi from '../hooks/useApi';
import useSettings from '../hooks/useSettings';
import { Search, Sparkles, GraduationCap } from 'lucide-react';
import { useSearchParams } from 'react-router-dom';
import BotVerification from '../components/BotVerification';
import BotStatistics from '../components/BotStatistics';
import Egress from '../components/Egress';
import Shield from '../components/Shield';
import FileBlocks from '../components/FileBlocks';
import AddressListField from '../components/AddressListField';
import ChallengeRequests from '../components/ChallengeRequests';
import { ProBadge, ProUpsell } from '../components/ProBadge';
import { formatStoredDate } from '../utils/datetime';
import { isProPresent } from '../utils/extensions';


const isCustomRule = (rule) => rule.rule_group === 'custom';

/**
 * Read a number field without letting an empty box become NaN.
 *
 * parseInt('') is NaN, and NaN survives JSON as null — which the settings
 * endpoint then casts to 0. A cleared field must not be a way to save a zero
 * into a value that gets divided by. The server clamps every one of these to
 * its range anyway; this only keeps the trip there honest.
 */
const toNumber = (value) => {
    const parsed = parseInt(value, 10);
    return Number.isNaN(parsed) ? 0 : parsed;
};

const Firewall = () => {
    const { get, post, patch, del } = useApi();
    const { settings, saveSettings } = useSettings();
    const proPresent = isProPresent();

    // IP Blocks state
    const [ipBlocks, setIpBlocks] = useState({ items: [], total: 0 });
    const [ipPage, setIpPage] = useState(1);
    const [selectedIPs, setSelectedIPs] = useState(new Set());
    const [showAddIP, setShowAddIP] = useState(false);
    const [editingIP, setEditingIP] = useState(null);
    const [newIP, setNewIP] = useState({ ip: '', reason: '', block_type: 'manual', expires_at: '' });

    // Trusted IPs state
    const [trusted, setTrusted] = useState({ items: [], current: '', is_trusted: false });
    const [newTrustedIP, setNewTrustedIP] = useState('');
    const [trustedBusy, setTrustedBusy] = useState(false);

    // WAF Rules state
    const [rules, setRules] = useState([]);
    const [selectedRules, setSelectedRules] = useState(new Set());
    const [showAddRule, setShowAddRule] = useState(false);
    const [editingRule, setEditingRule] = useState(null);
    const [viewingRule, setViewingRule] = useState(null);
    const [newRule, setNewRule] = useState({ rule_name: '', pattern: '', target: 'all', action: 'block', priority: 10 });
    const [togglingRules, setTogglingRules] = useState(new Set());

    // IP Ranges state
    const [ipRanges, setIpRanges] = useState([]);
    const [showAddRange, setShowAddRange] = useState(false);
    const [newRange, setNewRange] = useState({ cidr: '', reason: '', expires_at: '' });

    // GeoIP config state
    const [geoipConfig, setGeoipConfig] = useState({ geoip_block_mode: 'blacklist', geoip_bypass_urls: '' });

    // Learning Mode state
    const [learningStatus, setLearningStatus] = useState(null);
    const [learningDuration, setLearningDuration] = useState(7);
    const [learningMinSeen, setLearningMinSeen] = useState(3);
    const [learningLoading, setLearningLoading] = useState(false);
    // The answer to the last "Generate", kept on screen: when matches were
    // left out, the reason is too long for a toast and worth reading (F12S-32).
    const [learningResult, setLearningResult] = useState(null);

    // Dashboard state
    const [fwStats, setFwStats] = useState(null);
    const [topIps, setTopIps] = useState([]);
    const [topCountries, setTopCountries] = useState([]);
    const [loginAttempts, setLoginAttempts] = useState([]);
    const [topIpsPeriod, setTopIpsPeriod] = useState('24h');
    const [loginFilter, setLoginFilter] = useState('failed');

    // Tab & search state. The tab is readable from the URL so other screens can
    // link straight at it — the AI crawler page points here for verification.
    const [searchParams] = useSearchParams();
    const [activeTab, setActiveTab] = useState(() => {
        const requested = searchParams.get('tab');
        const known = [
            'dashboard', 'ip-blocking', 'trusted-ips', 'bot-verification', 'waf-rules',
            'brute-force', 'rate-limiting', 'ip-ranges', 'learning', 'geoip',
            'outbound', 'shield', 'challenge',
        ];

        return known.includes(requested) ? requested : 'dashboard';
    });
    const [searchQuery, setSearchQuery] = useState('');

    // Loading
    const [loading, setLoading] = useState(true);
    const [tableLoading, setTableLoading] = useState(false);
    const [bulkLoading, setBulkLoading] = useState(false);
    const [saving, setSaving] = useState(false);
    const [savingGeoip, setSavingGeoip] = useState(false);

    // The Save button of a settings card. saveSettings() answers false when
    // the server refused instead of throwing, so success is reported only on
    // true, and a refusal shows the server's own reason.
    const handleSaveAll = async () => {
        setSaving(true);
        let refusal = null;
        const ok = await saveSettings(settings, { onError: (err) => { refusal = err; } });
        setSaving(false);
        if (ok) {
            showToast(__('Settings saved.', 'forge12-security'));
        } else {
            showToast(refusal?.message || __('Save failed.', 'forge12-security'), 'error');
        }
    };

    // WHOIS modal
    const [whoisHash, setWhoisHash] = useState(null);

    // Confirm dialog
    const [confirmAction, setConfirmAction] = useState(null);
    const [confirmLoading, setConfirmLoading] = useState(false);

    // What is in front of this site, as far as the plugin can tell.
    const [proxyStatus, setProxyStatus] = useState(null);

    // Initial load
    useEffect(() => {
        loadData().finally(() => setLoading(false));
    }, []);

    useEffect(() => {
        get('/firewall/proxies').then(setProxyStatus).catch(() => setProxyStatus(null));
    }, []);

    // Reload on IP page change
    useEffect(() => {
        if (!loading) {
            setTableLoading(true);
            loadIPBlocks().finally(() => setTableLoading(false));
        }
    }, [ipPage]);

    const loadIPBlocks = useCallback(async () => {
        try {
            const blocks = await get('/firewall/ip-blocks', { page: ipPage, per_page: 20 });
            setIpBlocks(blocks);
        } catch (err) {
            console.error(err);
        }
    }, [ipPage]);

    const loadRules = useCallback(async () => {
        try {
            const rulesData = await get('/firewall/rules');
            setRules(rulesData?.items || rulesData || []);
        } catch (err) {
            console.error(err);
        }
    }, []);

    // Both endpoints below live in Pro. Gating the tabs stopped the dead
    // controls; the requests went out anyway on every page load, so a free
    // site collected two 404s in its console each time somebody opened the
    // firewall — the kind of noise that hides a real error.
    const loadIPRanges = useCallback(async () => {
        if (!proPresent) {
            return;
        }

        try {
            const data = await get('/firewall/ip-ranges');
            setIpRanges(data);
        } catch (err) {
            console.error(err);
        }
    }, []);

    const loadGeoipConfig = useCallback(async () => {
        if (!proPresent) {
            return;
        }

        try {
            const data = await get('/geoip/config');
            setGeoipConfig(data);
        } catch (err) {
            console.error(err);
        }
    }, []);

    const loadLearningStatus = useCallback(async () => {
        try {
            const data = await get('/firewall/learning/status');
            setLearningStatus(data);

            // Show the stored window rather than the built-in default, so the
            // field and the row above it cannot disagree about how long a run
            // lasts.
            if (data?.duration_days > 0) {
                setLearningDuration(data.duration_days);
            }
        } catch (err) {
            console.error(err);
        }
    }, []);

    const loadDashboardData = useCallback(async () => {
        try {
            const [stats, ips, countries, logins] = await Promise.all([
                get('/firewall/stats'),
                get('/firewall/stats/top-ips', { period: topIpsPeriod }),
                get('/firewall/stats/top-countries', { period: '7d' }),
                get('/firewall/stats/login-attempts', { status: loginFilter, per_page: 10 }),
            ]);
            setFwStats(stats);
            setTopIps(ips || []);
            setTopCountries(countries || []);
            setLoginAttempts(logins?.items || []);
        } catch (err) { console.error(err); }
    }, [topIpsPeriod, loginFilter]);

    const loadTrusted = useCallback(async () => {
        try {
            const data = await get('/ddos/whitelist');
            setTrusted({ items: data?.items || [], current: data?.current || '', is_trusted: !!data?.is_trusted });
        } catch (err) { console.error(err); }
    }, []);

    const addTrusted = async (ip) => {
        if (!ip) return;
        setTrustedBusy(true);
        try {
            const res = await post('/ddos/whitelist', { ip });
            showToast(res?.message || __('Address added.', 'forge12-security'));
            setNewTrustedIP('');
            await loadTrusted();
        } catch (err) {
            showToast(err?.message || __('Could not add the address.', 'forge12-security'), 'error');
        } finally { setTrustedBusy(false); }
    };

    const loadData = async () => {
        await Promise.all([loadIPBlocks(), loadRules(), loadIPRanges(), loadGeoipConfig(), loadLearningStatus(), loadDashboardData(), loadTrusted()]);
    };

    useEffect(() => {
        if (!loading && activeTab === 'dashboard') loadDashboardData();
    }, [topIpsPeriod, loginFilter]);

    const confirmAndExecute = (message, action) => {
        setConfirmAction({ message, action });
    };

    const executeConfirmedAction = async () => {
        if (confirmAction?.action) {
            setConfirmLoading(true);
            try {
                await confirmAction.action();
            } finally {
                setConfirmLoading(false);
            }
        }
        setConfirmAction(null);
    };

    // ========== IP Blocks handlers ==========

    const handleAddIP = async () => {
        setSaving(true);
        try {
            await post('/firewall/ip-blocks', newIP);
            showToast(__('IP blocked successfully.', 'forge12-security'));
            setShowAddIP(false);
            setNewIP({ ip: '', reason: '', block_type: 'manual', expires_at: '' });
            setTableLoading(true);
            await loadIPBlocks();
            setTableLoading(false);
        } catch (err) {
            showToast(__('Failed to block IP.', 'forge12-security'), 'error');
        } finally {
            setSaving(false);
        }
    };

    const handleUpdateIP = async () => {
        if (!editingIP) return;
        setSaving(true);
        try {
            await patch(`/firewall/ip-blocks/${editingIP.id}`, {
                reason: editingIP.reason,
                block_type: editingIP.block_type,
                expires_at: editingIP.expires_at || '',
            });
            showToast(__('IP block updated.', 'forge12-security'));
            setEditingIP(null);
            setTableLoading(true);
            await loadIPBlocks();
            setTableLoading(false);
        } catch (err) {
            showToast(__('Failed to update IP block.', 'forge12-security'), 'error');
        } finally {
            setSaving(false);
        }
    };

    const handleDeleteIP = async (id) => {
        try {
            await del(`/firewall/ip-blocks/${id}`);
            showToast(__('IP unblocked.', 'forge12-security'));
            setTableLoading(true);
            await loadIPBlocks();
            setTableLoading(false);
        } catch (err) {
            showToast(__('Failed to unblock IP.', 'forge12-security'), 'error');
        }
    };

    const handleBulkIPAction = async (action) => {
        if (selectedIPs.size === 0) return;
        setBulkLoading(true);
        try {
            await post('/firewall/ip-blocks/bulk', { action, ids: [...selectedIPs] });
            showToast(__('Bulk action completed.', 'forge12-security'));
            setSelectedIPs(new Set());
            setTableLoading(true);
            await loadIPBlocks();
            setTableLoading(false);
        } catch (err) {
            showToast(__('Bulk action failed.', 'forge12-security'), 'error');
        } finally {
            setBulkLoading(false);
        }
    };

    const toggleIPSelection = (id) => {
        setSelectedIPs((prev) => {
            const next = new Set(prev);
            next.has(id) ? next.delete(id) : next.add(id);
            return next;
        });
    };

    const toggleAllIPs = () => {
        const items = ipBlocks.items || [];
        if (selectedIPs.size === items.length) {
            setSelectedIPs(new Set());
        } else {
            setSelectedIPs(new Set(items.map((i) => i.id)));
        }
    };

    // ========== WAF Rules handlers ==========

    const handleAddRule = async () => {
        setSaving(true);
        try {
            await post('/firewall/rules', newRule);
            showToast(__('Rule created.', 'forge12-security'));
            setShowAddRule(false);
            setNewRule({ rule_name: '', pattern: '', target: 'all', action: 'block', priority: 10 });
            await loadRules();
        } catch (err) {
            showToast(__('Failed to create rule.', 'forge12-security'), 'error');
        } finally {
            setSaving(false);
        }
    };

    const handleUpdateRule = async () => {
        if (!editingRule) return;
        setSaving(true);
        try {
            await patch(`/firewall/rules/${editingRule.id}`, {
                rule_name: editingRule.rule_name,
                pattern: editingRule.pattern,
                target: editingRule.target,
                action: editingRule.action,
                priority: editingRule.priority,
            });
            showToast(__('Rule updated.', 'forge12-security'));
            setEditingRule(null);
            await loadRules();
        } catch (err) {
            showToast(__('Failed to update rule.', 'forge12-security'), 'error');
        } finally {
            setSaving(false);
        }
    };

    const handleDeleteRule = async (id) => {
        try {
            await del(`/firewall/rules/${id}`);
            showToast(__('Rule deleted.', 'forge12-security'));
            await loadRules();
        } catch (err) {
            showToast(__('Failed to delete rule.', 'forge12-security'), 'error');
        }
    };

    const handleToggleRule = async (id, currentEnabled) => {
        setTogglingRules((prev) => new Set(prev).add(id));
        try {
            await patch(`/firewall/rules/${id}`, { is_enabled: currentEnabled ? 0 : 1 });
            setRules((prev) => prev.map((r) => r.id === id ? { ...r, is_enabled: !currentEnabled } : r));
            showToast(currentEnabled ? __('Rule disabled.', 'forge12-security') : __('Rule enabled.', 'forge12-security'));
        } catch (err) {
            showToast(__('Failed to update rule.', 'forge12-security'), 'error');
        } finally {
            setTogglingRules((prev) => {
                const next = new Set(prev);
                next.delete(id);
                return next;
            });
        }
    };

    const handleBulkRuleAction = async (action) => {
        if (selectedRules.size === 0) return;
        setBulkLoading(true);
        try {
            await post('/firewall/rules/bulk', { action, ids: [...selectedRules] });
            showToast(__('Bulk action completed.', 'forge12-security'));
            setSelectedRules(new Set());
            await loadRules();
        } catch (err) {
            showToast(__('Bulk action failed.', 'forge12-security'), 'error');
        } finally {
            setBulkLoading(false);
        }
    };

    const toggleRuleSelection = (id) => {
        setSelectedRules((prev) => {
            const next = new Set(prev);
            next.has(id) ? next.delete(id) : next.add(id);
            return next;
        });
    };

    const toggleAllRules = () => {
        if (selectedRules.size === rules.length) {
            setSelectedRules(new Set());
        } else {
            setSelectedRules(new Set(rules.map((r) => r.id)));
        }
    };

    const hasCustomRulesSelected = [...selectedRules].some((id) => {
        const rule = rules.find((r) => r.id === id);
        return rule && isCustomRule(rule);
    });

    // ========== IP Ranges handlers ==========

    const handleAddRange = async () => {
        setSaving(true);
        try {
            await post('/firewall/ip-ranges', newRange);
            showToast(__('IP range added.', 'forge12-security'));
            setShowAddRange(false);
            setNewRange({ cidr: '', reason: '', expires_at: '' });
            await loadIPRanges();
        } catch (err) {
            showToast(err?.message || __('Failed to add IP range.', 'forge12-security'), 'error');
        } finally {
            setSaving(false);
        }
    };

    const handleDeleteRange = async (id) => {
        try {
            await del(`/firewall/ip-ranges/${id}`);
            showToast(__('IP range removed.', 'forge12-security'));
            await loadIPRanges();
        } catch (err) {
            showToast(__('Failed to remove IP range.', 'forge12-security'), 'error');
        }
    };

    // ========== GeoIP Config handlers ==========

    const saveGeoipConfig = async () => {
        setSavingGeoip(true);
        try {
            await post('/geoip/config', geoipConfig);
            showToast(__('GeoIP config saved.', 'forge12-security'));
        } catch (err) {
            showToast(__('Failed to save GeoIP config.', 'forge12-security'), 'error');
        } finally {
            setSavingGeoip(false);
        }
    };

    // ========== Import/Export handlers ==========

    const handleExportRules = async () => {
        try {
            const data = await get('/firewall/rules/export');
            const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'f12-waf-rules.json';
            a.click();
            URL.revokeObjectURL(url);
            showToast(__('Rules exported.', 'forge12-security'));
        } catch (err) {
            showToast(__('Failed to export rules.', 'forge12-security'), 'error');
        }
    };

    const handleImportRules = (e) => {
        const file = e.target.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = async (event) => {
            try {
                const rules = JSON.parse(event.target.result);
                const result = await post('/firewall/rules/import', { rules });
                const msg = result.message || __('Rules imported.', 'forge12-security');
                showToast(msg);
                if (result.errors && result.errors.length > 0) {
                    showToast(result.errors.join('; '), 'error');
                }
                await loadRules();
            } catch (err) {
                showToast(__('Invalid rules file.', 'forge12-security'), 'error');
            }
        };
        reader.readAsText(file);
        e.target.value = '';
    };

    // ========== Learning Mode handlers ==========

    const handleStartLearning = async () => {
        setLearningLoading(true);
        try {
            await post('/firewall/learning/start', { duration_days: learningDuration });
            setLearningResult(null);
            showToast(__('Learning mode started.', 'forge12-security'));
            await loadLearningStatus();
        } catch (err) {
            showToast(__('Failed to start learning mode.', 'forge12-security'), 'error');
        } finally {
            setLearningLoading(false);
        }
    };

    const handleStopLearning = async () => {
        setLearningLoading(true);
        try {
            await post('/firewall/learning/stop');
            showToast(__('Learning mode stopped.', 'forge12-security'));
            await loadLearningStatus();
        } catch (err) {
            showToast(__('Failed to stop learning mode.', 'forge12-security'), 'error');
        } finally {
            setLearningLoading(false);
        }
    };

    const handleGenerateWhitelist = async () => {
        setLearningLoading(true);
        try {
            const result = await post('/firewall/learning/generate', { min_seen: learningMinSeen });
            setLearningResult(result?.skipped > 0 ? result : null);
            showToast(result.message || __('Whitelist rules generated.', 'forge12-security'), result?.created > 0 ? 'success' : 'info');
            await Promise.all([loadRules(), loadLearningStatus()]);
        } catch (err) {
            showToast(__('Failed to generate whitelist rules.', 'forge12-security'), 'error');
        } finally {
            setLearningLoading(false);
        }
    };

    const handleClearLearning = async () => {
        setLearningLoading(true);
        try {
            await del('/firewall/learning/entries');
            showToast(__('Learning data cleared.', 'forge12-security'));
            await loadLearningStatus();
        } catch (err) {
            showToast(__('Failed to clear learning data.', 'forge12-security'), 'error');
        } finally {
            setLearningLoading(false);
        }
    };

    // ========== Columns ==========

    const ipColumns = [
        {
            key: '_checkbox', label: '', width: '40px',
            headerRender: () => (
                <input type="checkbox" checked={(ipBlocks.items || []).length > 0 && selectedIPs.size === (ipBlocks.items || []).length} onChange={toggleAllIPs} />
            ),
            render: (_, row) => (
                <input type="checkbox" checked={selectedIPs.has(row.id)} onChange={() => toggleIPSelection(row.id)} />
            ),
        },
        { key: 'ip_hash', label: __('IP Hash', 'forge12-security'), render: (v) => v ? <code>{v.substring(0, 16)}...</code> : '' },
        { key: 'block_type', label: __('Type', 'forge12-security'), render: (v) => <StatusBadge status={v === 'manual' ? 'warning' : 'danger'} label={v} /> },
        { key: 'reason', label: __('Reason', 'forge12-security') },
        { key: 'expires_at', label: __('Expires', 'forge12-security'), render: (v) => v || __('Never', 'forge12-security') },
        { key: 'created_at', label: __('Created', 'forge12-security'), render: (v) => formatStoredDate(v) },
        {
            key: 'actions', label: '', width: '200px',
            render: (_, row) => (
                <div className="f12-btn-group">
                    <button className="f12-btn f12-btn--small" onClick={() => setWhoisHash(row.ip_hash)} title={__('WHOIS Lookup', 'forge12-security')}>
                        {__('WHOIS', 'forge12-security')}
                    </button>
                    <button className="f12-btn f12-btn--small" onClick={() => setEditingIP({ ...row })}>
                        {__('Edit', 'forge12-security')}
                    </button>
                    <button className="f12-btn f12-btn--small f12-btn--danger" onClick={() => confirmAndExecute(
                        __('Are you sure you want to remove this IP block?', 'forge12-security'),
                        () => handleDeleteIP(row.id)
                    )}>
                        {__('Remove', 'forge12-security')}
                    </button>
                </div>
            ),
        },
    ];

    const ruleColumns = [
        {
            key: '_checkbox', label: '', width: '40px',
            headerRender: () => (
                <input type="checkbox" checked={rules.length > 0 && selectedRules.size === rules.length} onChange={toggleAllRules} />
            ),
            render: (_, row) => (
                <input type="checkbox" checked={selectedRules.has(row.id)} onChange={() => toggleRuleSelection(row.id)} />
            ),
        },
        {
            key: 'rule_name', label: __('Name', 'forge12-security'),
            render: (v, row) => (
                <button className="f12-link-btn" onClick={() => isCustomRule(row) ? setEditingRule({ ...row }) : setViewingRule(row)}>
                    {v}
                </button>
            ),
        },
        { key: 'rule_group', label: __('Group', 'forge12-security'), render: (v) => <StatusBadge status={v === 'custom' ? 'info' : 'default'} label={v} /> },
        { key: 'target', label: __('Target', 'forge12-security') },
        {
            key: 'is_enabled', label: __('Status', 'forge12-security'), width: '120px',
            render: (v, row) => {
                const isToggling = togglingRules.has(row.id);
                return (
                    <button
                        className={`f12-btn f12-btn--small f12-btn--toggle ${v ? 'f12-btn--success' : 'f12-btn--secondary'} ${isToggling ? 'f12-btn--loading' : ''}`}
                        onClick={() => handleToggleRule(row.id, v)}
                        disabled={isToggling}
                    >
                        {isToggling && <span className="f12-spinner" />}
                        {v ? __('Enabled', 'forge12-security') : __('Disabled', 'forge12-security')}
                    </button>
                );
            },
        },
        { key: 'hit_count', label: __('Hits', 'forge12-security') },
        {
            key: 'actions', label: '', width: '140px',
            render: (_, row) => (
                <div className="f12-btn-group">
                    {isCustomRule(row) ? (
                        <>
                            <button className="f12-btn f12-btn--small" onClick={() => setEditingRule({ ...row })}>
                                {__('Edit', 'forge12-security')}
                            </button>
                            <button className="f12-btn f12-btn--small f12-btn--danger" onClick={() => confirmAndExecute(
                                __('Are you sure you want to delete this rule?', 'forge12-security'),
                                () => handleDeleteRule(row.id)
                            )}>
                                {__('Delete', 'forge12-security')}
                            </button>
                        </>
                    ) : (
                        <button className="f12-btn f12-btn--small" onClick={() => setViewingRule(row)}>
                            {__('View', 'forge12-security')}
                        </button>
                    )}
                </div>
            ),
        },
    ];

    const rangeColumns = [
        { key: 'cidr', label: __('CIDR Range', 'forge12-security'), render: (v) => <code>{v}</code> },
        { key: 'reason', label: __('Reason', 'forge12-security') },
        { key: 'expires_at', label: __('Expires', 'forge12-security'), render: (v) => v || __('Never', 'forge12-security') },
        { key: 'created_at', label: __('Created', 'forge12-security'), render: (v) => formatStoredDate(v) },
        {
            key: 'actions', label: '', width: '100px',
            render: (_, row) => (
                <button className="f12-btn f12-btn--small f12-btn--danger" onClick={() => confirmAndExecute(
                    __('Are you sure you want to remove this IP range?', 'forge12-security'),
                    () => handleDeleteRange(row.id)
                )}>
                    {__('Remove', 'forge12-security')}
                </button>
            ),
        },
    ];

    // ========== Rule form fields ==========

    const renderRuleFields = (data, setData, readOnly = false) => (
        <>
            <div className="f12-form-group">
                <label>{__('Rule Name', 'forge12-security')}</label>
                <input type="text" value={data.rule_name} onChange={(e) => setData({ ...data, rule_name: e.target.value })} disabled={readOnly} />
            </div>
            <div className="f12-form-group">
                <label>{__('Pattern (Regex)', 'forge12-security')}</label>
                <input type="text" value={data.pattern} onChange={(e) => setData({ ...data, pattern: e.target.value })} placeholder="/pattern/i" disabled={readOnly} />
            </div>
            <div className="f12-form-group">
                <label>{__('Target', 'forge12-security')}</label>
                <select value={data.target} onChange={(e) => setData({ ...data, target: e.target.value })} disabled={readOnly}>
                    <option value="all">All</option>
                    <option value="request_uri">Request URI</option>
                    <option value="query_string">Query String</option>
                    <option value="user_agent">User Agent</option>
                    <option value="request_body">Request Body</option>
                    <option value="json_body">JSON Body (REST)</option>
                </select>
            </div>
            <div className="f12-form-group">
                <label>{__('Action', 'forge12-security')}</label>
                <select value={data.action} onChange={(e) => setData({ ...data, action: e.target.value })} disabled={readOnly}>
                    <option value="block">Block</option>
                    <option value="log">Log Only</option>
                </select>
            </div>
            <div className="f12-form-group">
                <label>{__('Priority', 'forge12-security')}</label>
                <input type="number" value={data.priority} onChange={(e) => setData({ ...data, priority: parseInt(e.target.value) || 10 })} disabled={readOnly} />
            </div>
        </>
    );

    return (
        <div className="f12-firewall f12-animate-fade-in">
            <h2>{__('Firewall', 'forge12-security')}</h2>

            {/* ===== Tab Navigation ===== */}
            <div className="f12-tabs">
                {[
                    { key: 'dashboard', label: __('Dashboard', 'forge12-security') },
                    { key: 'ip-blocking', label: __('IP Blocking', 'forge12-security') },
                    { key: 'trusted-ips', label: __('Trusted IPs', 'forge12-security') },
                    { key: 'bot-verification', label: __('Bots', 'forge12-security') },
                    { key: 'challenge', label: __('Challenge', 'forge12-security') },
                    { key: 'outbound', label: __('Outgoing', 'forge12-security') },
                    { key: 'shield', label: __('Shield', 'forge12-security') },
                    { key: 'waf-rules', label: __('WAF Rules', 'forge12-security') },
                    { key: 'brute-force', label: __('Brute Force', 'forge12-security') },
                    { key: 'rate-limiting', label: __('Rate Limiting', 'forge12-security') },
                    { key: 'ip-ranges', label: __('IP Ranges', 'forge12-security'), pro: true },
                    { key: 'learning', label: __('Learning Mode', 'forge12-security') },
                    { key: 'geoip', label: __('GeoIP', 'forge12-security'), pro: true },
                ].map((tab) => (
                    <button
                        key={tab.key}
                        className={`f12-tabs__tab${activeTab === tab.key ? ' f12-tabs__tab--active' : ''}`}
                        onClick={() => setActiveTab(tab.key)}
                    >
                        {tab.label}
                        {/* Both tabs are driven by endpoints that only exist in
                            Pro. Rendered as working controls, they answered 404
                            in silence: the range list stayed empty and the
                            country settings would not save. */}
                        {tab.pro && !proPresent && <ProBadge style={{ marginLeft: 6 }} />}
                    </button>
                ))}
            </div>

            {/* ===== Dashboard ===== */}
            {activeTab === 'dashboard' && fwStats && (
                <div className="f12-grid f12-grid--2">
                    <div>
                        {/* Firewall Summary */}
                        <Card title={__('Firewall Summary', 'forge12-security')}>
                            <table className="f12-table" style={{ fontSize: 13 }}>
                                <thead><tr><th>{__('Block Type', 'forge12-security')}</th><th>{__('Today', 'forge12-security')}</th><th>{__('Week', 'forge12-security')}</th><th>{__('Month', 'forge12-security')}</th></tr></thead>
                                <tbody>
                                    {[
                                        { label: 'WAF', key: 'waf' },
                                        { label: __('Brute Force', 'forge12-security'), key: 'brute_force' },
                                        { label: __('Rate Limit', 'forge12-security'), key: 'rate_limit' },
                                        { label: __('Bot', 'forge12-security'), key: 'bot' },
                                        { label: __('Country', 'forge12-security'), key: 'country' },
                                        // Requests from addresses that were already
                                        // on the block list. These used to be added
                                        // to the Brute Force row, where one office
                                        // reloading a page read as 195,912 attacks.
                                        { label: __('Already blocked', 'forge12-security'), key: 'known_bad' },
                                    ].map((r) => (
                                        <tr key={r.key}>
                                            <td style={{ fontWeight: 500 }}>{r.label}</td>
                                            <td>{fwStats.blocks.today[r.key] || 0}</td>
                                            <td>{fwStats.blocks.week[r.key] || 0}</td>
                                            <td>{fwStats.blocks.month[r.key] || 0}</td>
                                        </tr>
                                    ))}
                                    <tr style={{ fontWeight: 700, borderTop: '2px solid var(--f12-border)' }}>
                                        <td>{__('Total', 'forge12-security')}</td>
                                        <td>{fwStats.blocks.today.total}</td>
                                        <td>{fwStats.blocks.week.total}</td>
                                        <td>{fwStats.blocks.month.total}</td>
                                    </tr>
                                </tbody>
                            </table>
                        </Card>

                        {/* Top IPs Blocked */}
                        <Card title={__('Top IPs Blocked', 'forge12-security')}>
                            <div className="f12-filter-pills" style={{ marginBottom: 12 }}>
                                {['24h', '7d', '30d'].map((p) => (
                                    <button key={p} className={`f12-pill${topIpsPeriod === p ? ' f12-pill--active' : ''}`} onClick={() => setTopIpsPeriod(p)}>{p === '24h' ? __('24 Hours', 'forge12-security') : p === '7d' ? __('7 Days', 'forge12-security') : __('30 Days', 'forge12-security')}</button>
                                ))}
                            </div>
                            {topIps.length > 0 ? (
                                <table className="f12-table" style={{ fontSize: 13 }}>
                                    <thead><tr>
                                        <th>{__('IP Hash', 'forge12-security')}</th>
                                        {/* Only where something can actually resolve an
                                            address to a country. Without the lookup this
                                            column held ten question marks. */}
                                        {fwStats.geoip_available && <th>{__('Country', 'forge12-security')}</th>}
                                        <th>{__('Count', 'forge12-security')}</th>
                                    </tr></thead>
                                    <tbody>
                                        {topIps.map((ip, i) => (
                                            <tr key={i}>
                                                <td><code>{ip.ip_hash?.substring(0, 16)}...</code></td>
                                                {fwStats.geoip_available && <td>{ip.country_code || '—'}</td>}
                                                <td style={{ fontWeight: 600 }}>{ip.block_count}</td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            ) : <p className="f12-text-secondary">{__('No blocked IPs in this period.', 'forge12-security')}</p>}
                        </Card>

                        {/* Top Countries — only where the lookup exists at all. */}
                        {fwStats.geoip_available && (
                            <Card title={__('Top Countries by Blocks — Last 7 Days', 'forge12-security')}>
                                {topCountries.length > 0 ? (
                                    <table className="f12-table" style={{ fontSize: 13 }}>
                                        <thead><tr><th>{__('Country', 'forge12-security')}</th><th>{__('Block Count', 'forge12-security')}</th></tr></thead>
                                        <tbody>
                                            {topCountries.map((c, i) => (
                                                <tr key={i}><td>{c.country_code || '—'}</td><td style={{ fontWeight: 600 }}>{c.block_count}</td></tr>
                                            ))}
                                        </tbody>
                                    </table>
                                ) : <p className="f12-text-secondary">{__('No country data available.', 'forge12-security')}</p>}
                            </Card>
                        )}
                    </div>

                    <div>
                        {/* Quick Stats */}
                        <div className="f12-grid f12-grid--2" style={{ marginBottom: 16 }}>
                            <Card><div className="f12-stat"><span className="f12-stat__value" style={{ color: fwStats.firewall_enabled ? 'var(--f12-success)' : 'var(--f12-danger)' }}>{fwStats.firewall_enabled ? __('ON', 'forge12-security') : __('OFF', 'forge12-security')}</span><span className="f12-stat__label">{__('Firewall', 'forge12-security')}</span></div></Card>
                            <Card><div className="f12-stat"><span className="f12-stat__value">{fwStats.active_blocks}</span><span className="f12-stat__label">{__('Active Blocks', 'forge12-security')}</span></div></Card>
                            <Card><div className="f12-stat"><span className="f12-stat__value">{fwStats.waf_rules_active}</span><span className="f12-stat__label">{__('WAF Rules', 'forge12-security')}</span></div></Card>
                            <Card><div className="f12-stat"><span className="f12-stat__value" style={{ color: fwStats.learning_mode ? 'var(--f12-warning)' : 'var(--f12-fg)' }}>{fwStats.learning_mode ? __('ON', 'forge12-security') : __('OFF', 'forge12-security')}</span><span className="f12-stat__label">{__('Learning Mode', 'forge12-security')}</span></div></Card>
                        </div>

                        {/* Login Attempts */}
                        <Card title={__('Login Attempts', 'forge12-security')}>
                            <div className="f12-filter-pills" style={{ marginBottom: 12 }}>
                                <button className={`f12-pill${loginFilter === 'success' ? ' f12-pill--active' : ''}`} onClick={() => setLoginFilter('success')}>{__('Successful', 'forge12-security')}</button>
                                <button className={`f12-pill${loginFilter === 'failed' ? ' f12-pill--active' : ''}`} onClick={() => setLoginFilter('failed')}>{__('Failed', 'forge12-security')}</button>
                            </div>
                            {loginAttempts.length > 0 ? (
                                <table className="f12-table" style={{ fontSize: 13 }}>
                                    <thead><tr><th>{__('Username', 'forge12-security')}</th><th>{__('IP', 'forge12-security')}</th><th>{__('Date', 'forge12-security')}</th></tr></thead>
                                    <tbody>
                                        {loginAttempts.map((a, i) => (
                                            <tr key={i}><td>{a.username || '-'}</td><td><code>{a.ip_hash?.substring(0, 12)}...</code></td><td>{formatStoredDate(a.created_at)}</td></tr>
                                        ))}
                                    </tbody>
                                </table>
                            ) : <p className="f12-text-secondary">{__('No login attempts found.', 'forge12-security')}</p>}
                        </Card>
                    </div>
                </div>
            )}

            {/* ===== IP Blocklist ===== */}
            {activeTab === 'ip-blocking' && (
            <Card
                title={__('IP Blocklist', 'forge12-security')}
                actions={
                    <button className="f12-btn f12-btn--primary" onClick={() => setShowAddIP(true)}>
                        {__('Block IP', 'forge12-security')}
                    </button>
                }
            >
                <div className="f12-toolbar">
                    <div className="f12-search-input">
                        <span className="f12-search-input__icon"><Search size={16} /></span>
                        <input
                            type="text"
                            placeholder={__('Search IPs...', 'forge12-security')}
                            value={searchQuery}
                            onChange={(e) => setSearchQuery(e.target.value)}
                        />
                    </div>
                </div>
                {selectedIPs.size > 0 && (
                    <div className="f12-bulk-bar">
                        <span className="f12-bulk-bar__count">
                            {selectedIPs.size} {__('selected', 'forge12-security')}
                        </span>
                        <button
                            className="f12-btn f12-btn--small f12-btn--danger"
                            onClick={() => confirmAndExecute(
                                __('Are you sure you want to delete the selected IP blocks?', 'forge12-security'),
                                () => handleBulkIPAction('delete')
                            )}
                            disabled={bulkLoading}
                        >
                            {bulkLoading && <span className="f12-spinner" />}
                            {__('Delete Selected', 'forge12-security')}
                        </button>
                    </div>
                )}
                <DataTable
                    columns={ipColumns}
                    data={(ipBlocks.items || []).filter((item) => !searchQuery || JSON.stringify(item).toLowerCase().includes(searchQuery.toLowerCase()))}
                    total={ipBlocks.total || 0}
                    page={ipPage}
                    perPage={20}
                    onPageChange={setIpPage}
                    loading={loading || tableLoading}
                    emptyMessage={__('No blocked IPs.', 'forge12-security')}
                />
            </Card>
            )}

            {/* ===== IP Ranges ===== */}
            {activeTab === 'trusted-ips' && (
                <Card title={__('Trusted IP Addresses', 'forge12-security')}>
                    <p className="f12-help-text" style={{ marginBottom: 16 }}>
                        {__('Requests from these addresses skip the firewall, rate limiting, bot detection and the IP block list. Use it for your own office or a monitoring service — a signature can match something harmless in a session cookie and lock you out of the site, including this page.', 'forge12-security')}
                    </p>
                    <p className="f12-help-text" style={{ marginBottom: 16 }}>
                        <strong>{__('Login protection stays on.', 'forge12-security')}</strong>{' '}
                        {__('Brute-force lockout and two-factor still apply to a trusted address: they guard the login form, and that is exactly where a stolen laptop would be sitting.', 'forge12-security')}
                    </p>

                    <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 16, flexWrap: 'wrap' }}>
                        <input
                            type="text"
                            value={newTrustedIP}
                            placeholder="203.0.113.42"
                            onChange={(e) => setNewTrustedIP(e.target.value)}
                            onKeyDown={(e) => { if (e.key === 'Enter') addTrusted(newTrustedIP.trim()); }}
                            style={{ minWidth: 220 }}
                        />
                        <button className="f12-btn f12-btn--primary" disabled={trustedBusy || !newTrustedIP.trim()} onClick={() => addTrusted(newTrustedIP.trim())}>
                            {trustedBusy && <span className="f12-spinner" />}{__('Add Address', 'forge12-security')}
                        </button>
                        <button className="f12-btn" disabled={trustedBusy || trusted.is_trusted} onClick={() => addTrusted('current')} title={__('Adds the address this request came from, as the server sees it', 'forge12-security')}>
                            {trusted.is_trusted
                                ? __('This computer is already trusted', 'forge12-security')
                                : __('Trust this computer', 'forge12-security')}
                        </button>
                    </div>

                    {trusted.items.length === 0 ? (
                        <p className="f12-help-text">{__('No trusted addresses. Every visitor is filtered.', 'forge12-security')}</p>
                    ) : (
                        <table className="f12-table">
                            <thead>
                                <tr>
                                    <th>{__('Address Fingerprint', 'forge12-security')}</th>
                                    <th style={{ width: 180 }}>{__('This Computer', 'forge12-security')}</th>
                                    <th style={{ width: 120 }} />
                                </tr>
                            </thead>
                            <tbody>
                                {trusted.items.map((hash) => (
                                    <tr key={hash}>
                                        <td><code>{hash.substring(0, 24)}…</code></td>
                                        <td>{hash === trusted.current ? <StatusBadge status="success" label={__('Yes', 'forge12-security')} /> : ''}</td>
                                        <td>
                                            <button
                                                className="f12-btn f12-btn--danger f12-btn--sm"
                                                disabled={trustedBusy}
                                                onClick={() => confirmAndExecute(
                                                    hash === trusted.current
                                                        ? __('This is the address you are connecting from. Removing it means this computer is filtered like any other visitor. Continue?', 'forge12-security')
                                                        : __('Remove this address from the trusted list?', 'forge12-security'),
                                                    async () => {
                                                        setTrustedBusy(true);
                                                        try {
                                                            await del('/ddos/whitelist', { hash });
                                                            showToast(__('Address removed.', 'forge12-security'));
                                                            await loadTrusted();
                                                        } catch {
                                                            showToast(__('Could not remove the address.', 'forge12-security'), 'error');
                                                        } finally { setTrustedBusy(false); }
                                                    }
                                                )}
                                            >
                                                {__('Remove', 'forge12-security')}
                                            </button>
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    )}

                    <p className="f12-help-text" style={{ marginTop: 16 }}>
                        {__('Addresses are stored as one-way fingerprints, never in plain text, so the list can only answer "is it this visitor" — it cannot show who is on it.', 'forge12-security')}
                    </p>
                </Card>
            )}

            {/* ===== Bot verification =====
                Lives here rather than on the AI crawler page: the settings it
                drives are the firewall's own, and it checks Googlebot and
                Bingbot exactly as it checks ClaudeBot. */}
            {activeTab === 'bot-verification' && (
                <>
                    <BotVerification />
                    <BotStatistics />
                </>
            )}
            {activeTab === 'challenge' && <ChallengeRequests />}

            {/* ===== Outgoing traffic and the shield =====
                Both are decisions about traffic rather than about files, so
                they sit with the firewall. Outgoing is the only place stolen
                data can be seen leaving; the shield is the only thing here
                that can stop a request. */}
            {activeTab === 'outbound' && <Egress />}
            {activeTab === 'shield' && <Shield />}

            {activeTab === 'ip-ranges' && !proPresent && (
                <Card title={__('CIDR / IP Range Blocking', 'forge12-security')}>
                    <ProUpsell>
                        {__('Blocking whole address ranges in CIDR notation — a hosting provider, a data centre, a botnet\'s home network — is part of Pro. Single addresses are blocked here in the free version, under IP Blocking.', 'forge12-security')}
                    </ProUpsell>
                </Card>
            )}

            {activeTab === 'ip-ranges' && proPresent && (
            <Card
                title={__('CIDR / IP Range Blocking', 'forge12-security')}
                actions={
                    <button className="f12-btn f12-btn--primary" onClick={() => setShowAddRange(true)}>
                        {__('Add Range', 'forge12-security')}
                    </button>
                }
            >
                <p className="f12-text-secondary">{__('Block entire IP ranges using CIDR notation (e.g. 192.168.1.0/24 or 2001:db8::/32). Supports both IPv4 and IPv6.', 'forge12-security')}</p>
                <DataTable
                    columns={rangeColumns}
                    data={ipRanges}
                    total={ipRanges.length}
                    loading={loading}
                    emptyMessage={__('No IP ranges configured.', 'forge12-security')}
                />
            </Card>
            )}

            {/* ===== WAF Rules ===== */}
            {activeTab === 'waf-rules' && <FileBlocks />}

            {activeTab === 'waf-rules' && (
            <Card title={__('Score Thresholds', 'forge12-security')}>
                <p className="f12-help-text" style={{ marginBottom: 16 }}>
                    {__('A rule does not block on its own. Every rule that matches adds its score to its category, and the request is blocked once a category reaches its threshold. Raise a threshold if legitimate traffic is being caught; lower it to block on weaker evidence.', 'forge12-security')}
                </p>
                <div className="f12-form-grid">
                    {[
                        ['waf_score_threshold_sqli', __('SQL Injection', 'forge12-security')],
                        ['waf_score_threshold_xss', __('Cross-Site Scripting', 'forge12-security')],
                        ['waf_score_threshold_rce', __('Remote Code Execution', 'forge12-security')],
                        ['waf_score_threshold_traversal', __('Path Traversal', 'forge12-security')],
                        ['waf_score_threshold_injection', __('Injection', 'forge12-security')],
                        ['waf_score_threshold_general', __('General', 'forge12-security')],
                    ].map(([key, label]) => (
                        <div className="f12-form-group" key={key}>
                            <label>{label}</label>
                            <input
                                type="number"
                                min="1"
                                value={settings[key] ?? 100}
                                onChange={(e) => saveSettings({ ...settings, [key]: parseInt(e.target.value, 10) || 100 })}
                            />
                        </div>
                    ))}
                </div>
                <p className="f12-help-text" style={{ marginTop: 12 }}>
                    {__('The last three were fixed at 100 until now. A site blocked by one of them had no way to adjust it short of switching the firewall off.', 'forge12-security')}
                </p>
            </Card>
            )}

            {activeTab === 'waf-rules' && (
            <Card
                title={__('WAF Rules', 'forge12-security')}
                actions={
                    <div className="f12-btn-group">
                        <button className="f12-btn f12-btn--small" onClick={handleExportRules}>
                            {__('Export', 'forge12-security')}
                        </button>
                        <label className="f12-btn f12-btn--small">
                            {__('Import', 'forge12-security')}
                            <input type="file" accept=".json" onChange={handleImportRules} style={{ display: 'none' }} />
                        </label>
                        <button className="f12-btn f12-btn--primary" onClick={() => setShowAddRule(true)}>
                            {__('Add Rule', 'forge12-security')}
                        </button>
                    </div>
                }
            >
                {selectedRules.size > 0 && (
                    <div className="f12-bulk-bar">
                        <span className="f12-bulk-bar__count">
                            {selectedRules.size} {__('selected', 'forge12-security')}
                        </span>
                        <button className="f12-btn f12-btn--small f12-btn--success" onClick={() => handleBulkRuleAction('enable')} disabled={bulkLoading}>
                            {__('Enable', 'forge12-security')}
                        </button>
                        <button className="f12-btn f12-btn--small f12-btn--secondary" onClick={() => handleBulkRuleAction('disable')} disabled={bulkLoading}>
                            {__('Disable', 'forge12-security')}
                        </button>
                        {hasCustomRulesSelected && (
                            <button
                                className="f12-btn f12-btn--small f12-btn--danger"
                                onClick={() => confirmAndExecute(
                                    __('Are you sure you want to delete the selected custom rules?', 'forge12-security'),
                                    () => handleBulkRuleAction('delete')
                                )}
                                disabled={bulkLoading}
                            >
                                {__('Delete Custom', 'forge12-security')}
                            </button>
                        )}
                        {bulkLoading && <span className="f12-spinner" />}
                    </div>
                )}
                <DataTable
                    columns={ruleColumns}
                    data={rules}
                    total={rules.length}
                    loading={loading}
                    emptyMessage={__('No firewall rules configured.', 'forge12-security')}
                />
            </Card>
            )}

            {/* ===== WAF Learning Mode ===== */}
            {activeTab === 'learning' && (
            <Card title={__('WAF Learning Mode', 'forge12-security')}>
                        <p className="f12-help-text" style={{ marginTop: 0, marginBottom: 12 }}>
                            {__('Learning mode answers one question: which of your own requests would the firewall have blocked? Every rule keeps running — the firewall writes down what matched instead of acting on it.', 'forge12-security')}
                        </p>
                        <p className="f12-help-text" style={{ marginBottom: 12 }}>
                            <strong>{__('While it runs, the WAF blocks nothing at all.', 'forge12-security')}</strong>{' '}
                            {__('That is what makes it useful, and it is the whole risk: use it to find false positives on a site you already trust, and never to quieten a site you suspect has been broken into. IP blocks, rate limiting and login protection are unaffected — only the WAF steps back.', 'forge12-security')}
                        </p>
                        <p className="f12-help-text" style={{ marginBottom: 12 }}>
                            {__('Each match is stored as the rule that fired, where it matched — URL, query string, request body or User-Agent — and the first 500 characters of the value. Repeats are counted rather than stored again, so a plugin that trips the same rule on every page view leaves one entry with a high count instead of thousands of rows.', 'forge12-security')}
                        </p>
                        <p className="f12-help-text" style={{ marginBottom: 20 }}>
                            {__('It runs for the number of days you set and then stops by itself, so a site cannot be left unprotected by a switch somebody forgot. What was recorded is kept after it ends.', 'forge12-security')}
                        </p>

                        {learningStatus?.enabled && (
                            <div className="f12-notice f12-notice--warning" style={{ marginBottom: 16 }}>
                                {__('Learning mode is running: the WAF is recording and blocking nothing. Stop it as soon as you have what you need.', 'forge12-security')}
                            </div>
                        )}

                        {learningStatus && (
                            <div className={`f12-learning-panel${learningStatus.enabled ? ' f12-learning-panel--active' : ''}`}>
                                <div className="f12-learning-panel__head">
                                    <span className="f12-learning-panel__icon">
                                        {learningStatus.enabled ? <Sparkles size={18} /> : <GraduationCap size={18} />}
                                    </span>
                                    <div className="f12-learning-panel__headline">
                                        <strong>
                                            {learningStatus.enabled
                                                ? __('Watching and writing down', 'forge12-security')
                                                : __('Not watching', 'forge12-security')}
                                        </strong>
                                        <span className="f12-text-secondary">
                                            {learningStatus.enabled
                                                ? __('Every rule still runs. Nothing is being blocked.', 'forge12-security')
                                                : __('The firewall is deciding on requests as usual.', 'forge12-security')}
                                        </span>
                                    </div>
                                    <StatusBadge
                                        status={learningStatus.enabled ? 'success' : 'inactive'}
                                        label={learningStatus.enabled ? __('Active', 'forge12-security') : __('Inactive', 'forge12-security')}
                                    />
                                </div>

                                <table className="f12-table f12-learning-panel__table">
                                    <tbody>
                                        <tr>
                                            <th scope="row">{__('Learning window', 'forge12-security')}</th>
                                            <td>
                                                {learningStatus.enabled ? (
                                                    <>
                                                        {sprintf(
                                                            /* translators: 1: days left, 2: length of the window in days */
                                                            __('%1$d of %2$d days left', 'forge12-security'),
                                                            learningStatus.days_remaining,
                                                            learningStatus.duration_days
                                                        )}
                                                        <span className="f12-learning-panel__bar">
                                                            <span
                                                                className="f12-learning-panel__bar-fill"
                                                                style={{ width: `${Math.max(0, Math.min(100, ((learningStatus.duration_days - learningStatus.days_remaining) / Math.max(1, learningStatus.duration_days)) * 100))}%` }}
                                                            />
                                                        </span>
                                                    </>
                                                ) : (
                                                    sprintf(
                                                        /* translators: %d: length of the window in days */
                                                        __('%d days once started', 'forge12-security'),
                                                        learningStatus.duration_days
                                                    )
                                                )}
                                            </td>
                                        </tr>
                                        <tr>
                                            <th scope="row">{__('Recorded patterns', 'forge12-security')}</th>
                                            <td>
                                                <strong>{learningStatus.entry_count}</strong>
                                                {learningStatus.entry_count === 0 && (
                                                    <span className="f12-text-secondary">
                                                        {' — '}
                                                        {learningStatus.enabled
                                                            ? __('nothing of yours has tripped a rule yet', 'forge12-security')
                                                            : __('nothing recorded', 'forge12-security')}
                                                    </span>
                                                )}
                                            </td>
                                        </tr>
                                        {learningStatus.started_at && (
                                            <tr>
                                                <th scope="row">{__('Last started', 'forge12-security')}</th>
                                                <td>{formatStoredDate(learningStatus.started_at)}</td>
                                            </tr>
                                        )}
                                    </tbody>
                                </table>

                        <div aria-live="polite">
                            {learningResult?.message && (
                                <p className="f12-notice" style={{ marginTop: 12 }}>{learningResult.message}</p>
                            )}
                        </div>

                        <div className="f12-btn-group f12-learning-panel__actions">
                            {learningStatus?.enabled ? (
                                <button className="f12-btn f12-btn--small f12-btn--danger" onClick={handleStopLearning} disabled={learningLoading}>
                                    {learningLoading && <span className="f12-spinner" />}
                                    {__('Stop Learning', 'forge12-security')}
                                </button>
                            ) : (
                                <>
                                    <div className="f12-form-group" style={{ display: 'inline-flex', alignItems: 'center', gap: 8, margin: 0 }}>
                                        <label style={{ margin: 0, whiteSpace: 'nowrap' }}>{__('Duration (days):', 'forge12-security')}</label>
                                        <input type="number" value={learningDuration} onChange={(e) => setLearningDuration(parseInt(e.target.value) || 7)} min="1" max="30" style={{ width: 70 }} />
                                    </div>
                                    <button className="f12-btn f12-btn--primary f12-btn--small" onClick={handleStartLearning} disabled={learningLoading}>
                                        {learningLoading && <span className="f12-spinner" />}
                                        {__('Start Learning', 'forge12-security')}
                                    </button>
                                </>
                            )}
                            {learningStatus && !learningStatus.enabled && learningStatus.entry_count > 0 && (
                                <>
                                    <div className="f12-form-group" style={{ display: 'inline-flex', alignItems: 'center', gap: 8, margin: 0 }}>
                                        <label style={{ margin: 0, whiteSpace: 'nowrap' }}>{__('Min seen:', 'forge12-security')}</label>
                                        <input type="number" value={learningMinSeen} onChange={(e) => setLearningMinSeen(parseInt(e.target.value) || 3)} min="1" style={{ width: 70 }} />
                                    </div>
                                    <button className="f12-btn f12-btn--success f12-btn--small" onClick={handleGenerateWhitelist} disabled={learningLoading}>
                                        {learningLoading && <span className="f12-spinner" />}
                                        {__('Generate Whitelist Rules', 'forge12-security')}
                                    </button>
                                </>
                            )}
                            {learningStatus && learningStatus.entry_count > 0 && (
                                <button className="f12-btn f12-btn--small f12-btn--danger" onClick={() => confirmAndExecute(
                                    __('Are you sure you want to clear all learning data?', 'forge12-security'),
                                    handleClearLearning
                                )} disabled={learningLoading}>
                                    {__('Clear Data', 'forge12-security')}
                                </button>
                            )}
                        </div>
                            </div>
                        )}

            </Card>
            )}

            {/* ===== GeoIP Configuration ===== */}
            {/* ===== Brute Force Protection ===== */}
            {activeTab === 'brute-force' && (
                <Card title={__('Brute Force Protection', 'forge12-security')} actions={
                    <button className="f12-btn f12-btn--primary" disabled={saving} onClick={handleSaveAll}>
                        {saving && <span className="f12-spinner" />}{__('Save', 'forge12-security')}
                    </button>
                }>
                    <div className="f12-form-grid">
                        <div className="f12-form-group">
                            <label>{__('Max Login Failures', 'forge12-security')}</label>
                            <input type="number" min="1" max="100" value={settings.brute_force_max_attempts || 5} onChange={(e) => saveSettings({ ...settings, brute_force_max_attempts: parseInt(e.target.value) })} />
                            <small>{__('Lock out after this many failed login attempts.', 'forge12-security')}</small>
                        </div>
                        <div className="f12-form-group">
                            <label>{__('Lockout Duration (minutes)', 'forge12-security')}</label>
                            <input type="number" min="1" max="1440" value={Math.round((settings.brute_force_lockout_duration || 900) / 60)} onChange={(e) => saveSettings({ ...settings, brute_force_lockout_duration: parseInt(e.target.value) * 60 })} />
                            <small>{__('How long a user is locked out after exceeding the limit.', 'forge12-security')}</small>
                        </div>
                        <div className="f12-form-group">
                            <label>{__('Count Window (minutes)', 'forge12-security')}</label>
                            <input type="number" min="1" max="1440" value={Math.round((settings.brute_force_count_window || 300) / 60)} onChange={(e) => saveSettings({ ...settings, brute_force_count_window: parseInt(e.target.value) * 60 })} />
                            <small>{__('Time period over which failed attempts are counted.', 'forge12-security')}</small>
                        </div>
                    </div>
                    <div style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 12 }}>
                        <div>
                            <label className="f12-checkbox-label">
                                <input type="checkbox" checked={!!settings.brute_force_lockout_invalid_usernames} disabled={!!settings.brute_force_hide_user_enumeration} onChange={(e) => saveSettings({ ...settings, brute_force_lockout_invalid_usernames: e.target.checked })} />
                                {__('Immediately lock out invalid usernames', 'forge12-security')}
                            </label>
                            {!!settings.brute_force_hide_user_enumeration && (
                                <p className="f12-help-text" style={{ margin: '4px 0 0 24px' }}>
                                    {__('Inactive while user enumeration is hidden: locking out only the names that do not exist tells an attacker exactly which ones do.', 'forge12-security')}
                                </p>
                            )}
                        </div>
                        <label className="f12-checkbox-label">
                            <input type="checkbox" checked={settings.brute_force_block_admin_registration !== false} onChange={(e) => saveSettings({ ...settings, brute_force_block_admin_registration: e.target.checked })} />
                            {__('Block registration of "admin" username', 'forge12-security')}
                        </label>
                        <label className="f12-checkbox-label">
                            <input type="checkbox" checked={settings.brute_force_hide_user_enumeration !== false} onChange={(e) => saveSettings({ ...settings, brute_force_hide_user_enumeration: e.target.checked })} />
                            {__('Hide user enumeration (?author=N, REST API, oEmbed, login errors)', 'forge12-security')}
                        </label>
                        <label className="f12-checkbox-label">
                            <input type="checkbox" checked={!!settings.brute_force_disable_app_passwords} onChange={(e) => saveSettings({ ...settings, brute_force_disable_app_passwords: e.target.checked })} />
                            {__('Disable WordPress application passwords', 'forge12-security')}
                        </label>
                    </div>

                    <h4 style={{ marginTop: 24, marginBottom: 12, color: 'var(--f12-fg)' }}>{__('Honeypot URLs', 'forge12-security')}</h4>
                    <p className="f12-text-secondary" style={{ margin: '0 0 8px' }}>{__('IPs accessing these URLs will be immediately blocked. One URL per line, starting with /.', 'forge12-security')}</p>
                    <textarea rows={5} value={settings.firewall_honeypot_urls || ''} placeholder={'/wp-config.php.bak\n/wp-config.txt\n/.env\n/administrator/\n/phpmyadmin/'} onChange={(e) => saveSettings({ ...settings, firewall_honeypot_urls: e.target.value })} style={{ width: '100%', fontFamily: "'JetBrains Mono', monospace", fontSize: 13 }} />

                    <h4 style={{ marginTop: 24, marginBottom: 12, color: 'var(--f12-fg)' }}><label htmlFor="f12-ip-allowlist">{__('Global IP Allowlist', 'forge12-security')}</label></h4>
                    <p id="f12-ip-allowlist-help" className="f12-text-secondary" style={{ margin: '0 0 8px' }}>{__('These IPs bypass ALL firewall rules. One per line, CIDR supported (e.g. 192.168.1.0/24).', 'forge12-security')}</p>
                    <AddressListField
                        id="f12-ip-allowlist"
                        describedBy="f12-ip-allowlist-help"
                        value={settings.firewall_ip_allowlist || ''}
                        onSave={(text, options) => saveSettings({ firewall_ip_allowlist: text }, options)}
                    />

                    <h4 style={{ marginTop: 24, marginBottom: 12, color: 'var(--f12-fg)' }}><label htmlFor="f12-trusted-proxies">{__('Trusted Proxies', 'forge12-security')}</label></h4>
                    <p id="f12-trusted-proxies-help" className="f12-text-secondary" style={{ margin: '0 0 8px' }}>{__('Addresses allowed to say who a visitor is. A request that arrives from one of these is read from its forwarding header instead of from the connection — every other request is counted as the address it actually came from, whatever its headers claim.', 'forge12-security')}</p>
                    <p className="f12-text-secondary" style={{ margin: '0 0 8px' }}>{__('Cloudflare is included already. Add your own CDN or load balancer here if your site sits behind one, otherwise all of its visitors are counted as one address and the rate limit will treat them as a single client. One per line, CIDR supported.', 'forge12-security')}</p>
                    <AddressListField
                        id="f12-trusted-proxies"
                        describedBy="f12-trusted-proxies-help"
                        value={settings.firewall_trusted_proxies || ''}
                        placeholder={'198.51.100.7\n203.0.113.0/24'}
                        onSave={(text, options) => saveSettings({ firewall_trusted_proxies: text }, options)}
                    />

                    {proxyStatus && (
                        <div style={{ marginTop: 12 }}>
                            {proxyStatus.ignored && proxyStatus.ignored.length > 0 && (
                                <div style={{ marginBottom: 12, padding: '12px 14px', border: '1px solid var(--f12-border)', borderLeft: '3px solid var(--f12-warning)', borderRadius: 'var(--f12-radius)', background: 'var(--f12-muted)' }}>
                                    <p style={{ marginTop: 0 }}>
                                        {__('Forwarding headers are arriving from addresses that are not on this list, and they are being ignored. If one of these is your CDN or load balancer, add it above — until then every visitor behind it counts as that one address, and the rate limit will treat them as a single client.', 'forge12-security')}
                                    </p>
                                    <ul style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 13, margin: '8px 0' }}>
                                        {proxyStatus.ignored.map((row) => (
                                            <li key={row.ip}>
                                                {row.ip}
                                                <span className="f12-text-secondary">
                                                    {' — '}
                                                    {sprintf(
                                                        /* translators: %s: a date and time */
                                                        __('last seen %s', 'forge12-security'),
                                                        formatStoredDate(row.last)
                                                    )}
                                                </span>
                                            </li>
                                        ))}
                                    </ul>
                                    <button
                                        className="f12-btn f12-btn--small"
                                        onClick={async () => {
                                            await post('/firewall/proxies/dismiss', {});
                                            setProxyStatus({ ...proxyStatus, ignored: [] });
                                        }}
                                    >
                                        {__('These are not proxies of mine', 'forge12-security')}
                                    </button>
                                </div>
                            )}

                            <p className="f12-help-text" style={{ margin: 0 }}>
                                {sprintf(
                                    /* translators: 1: the address the connection came from, 2: the address actually used */
                                    __('This request reached the site from %1$s, and is counted as %2$s.', 'forge12-security'),
                                    proxyStatus.this_request?.connection || '—',
                                    proxyStatus.this_request?.resolved || '—'
                                )}
                                {proxyStatus.this_request?.forwarded ? (
                                    ' ' + sprintf(
                                        /* translators: %s: the contents of the forwarding header */
                                        __('Its forwarding header says %s.', 'forge12-security'),
                                        proxyStatus.this_request.forwarded
                                    )
                                ) : ''}
                                {proxyStatus.this_request?.peer_trusted
                                    ? ' ' + __('That address is on the trusted list, so the header decides.', 'forge12-security')
                                    : ''}
                            </p>
                        </div>
                    )}

                    <h4 style={{ marginTop: 24, marginBottom: 12, color: 'var(--f12-fg)' }}>{__('Allowlisted Services', 'forge12-security')}</h4>
                    <p className="f12-text-secondary" style={{ margin: '0 0 8px' }}>{__('WordPress.com and UptimeRobot skip rate limiting and the WAF. Google and Bing skip rate limiting only — the WAF still checks every request from them. Each is recognised by the address ranges it publishes itself, not by what its requests claim to be.', 'forge12-security')}</p>
                    <p className="f12-text-secondary" style={{ margin: '0 0 8px' }}>{__('Only services that publish such a list can appear here. For anything else, put its address on the trusted list.', 'forge12-security')}</p>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8 }}>
                        {[
                            { key: 'wordpress_com', label: 'WordPress.com / Jetpack' },
                            { key: 'uptime_robot', label: 'UptimeRobot' },
                            { key: 'google', label: 'Google' },
                            { key: 'bing', label: 'Bing' },
                        ].map((svc) => {
                            const list = (settings.firewall_service_allowlist || '').split(',').filter(Boolean);
                            const checked = list.includes(svc.key);
                            return (
                                <label key={svc.key} className="f12-checkbox-label">
                                    <input type="checkbox" checked={checked} onChange={(e) => {
                                        const updated = e.target.checked ? [...list, svc.key] : list.filter((s) => s !== svc.key);
                                        saveSettings({ ...settings, firewall_service_allowlist: updated.join(',') });
                                    }} />
                                    {svc.label}
                                </label>
                            );
                        })}
                    </div>

                    <h4 style={{ marginTop: 24, marginBottom: 12, color: 'var(--f12-fg)' }}>{__('Assistants and their crawlers', 'forge12-security')}</h4>
                    <p className="f12-text-secondary" style={{ margin: '0 0 8px' }}>{__('Separate from the list above, because these are visitors rather than infrastructure the site depends on. Allowing one lifts rate limiting for it, nothing else: the WAF still checks every request. A crawler is the visitor a rate limit is usually there for. Tick one when you want your own agent or assistant to reach the site, for example over the REST API.', 'forge12-security')}</p>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8 }}>
                        {[
                            { key: 'anthropic', label: 'Anthropic / Claude' },
                            { key: 'openai', label: 'OpenAI / ChatGPT' },
                            { key: 'perplexity', label: 'Perplexity' },
                            { key: 'duckduckgo', label: 'DuckDuckGo' },
                        ].map((svc) => {
                            const list = (settings.firewall_service_allowlist || '').split(',').filter(Boolean);
                            const checked = list.includes(svc.key);
                            return (
                                <label key={svc.key} className="f12-checkbox-label">
                                    <input type="checkbox" checked={checked} onChange={(e) => {
                                        const updated = e.target.checked ? [...list, svc.key] : list.filter((s) => s !== svc.key);
                                        saveSettings({ ...settings, firewall_service_allowlist: updated.join(',') });
                                    }} />
                                    {svc.label}
                                </label>
                            );
                        })}
                    </div>
                </Card>
            )}

            {/* ===== Rate Limiting ===== */}
            {activeTab === 'rate-limiting' && (
                <Card title={__('Rate Limiting', 'forge12-security')} actions={
                    <button className="f12-btn f12-btn--primary" disabled={saving} onClick={handleSaveAll}>
                        {saving && <span className="f12-spinner" />}{__('Save', 'forge12-security')}
                    </button>
                }>
                    <label className="f12-checkbox-label" style={{ marginBottom: 16 }}>
                        <input type="checkbox" checked={settings.module_rate_limit !== false && settings.module_rate_limit !== 0} onChange={(e) => saveSettings({ ...settings, module_rate_limit: e.target.checked })} />
                        <strong>{__('Enable Rate Limiting', 'forge12-security')}</strong>
                    </label>
                    <div className="f12-form-grid">
                        <div className="f12-form-group">
                            <label>{__('General Requests Limit', 'forge12-security')}</label>
                            <input type="number" min="10" max="1000" value={settings.rate_limit_requests || 60} onChange={(e) => saveSettings({ ...settings, rate_limit_requests: parseInt(e.target.value) })} />
                            <small>{__('Max requests per window before blocking.', 'forge12-security')}</small>
                        </div>
                        <div className="f12-form-group">
                            <label>{__('General Window (seconds)', 'forge12-security')}</label>
                            <input type="number" min="10" max="3600" value={settings.rate_limit_window || 60} onChange={(e) => saveSettings({ ...settings, rate_limit_window: parseInt(e.target.value) })} />
                        </div>
                        <div className="f12-form-group">
                            <label>{__('API Requests Limit', 'forge12-security')}</label>
                            <input type="number" min="1" value={settings.rate_limit_rest_requests ?? 120} onChange={(e) => saveSettings({ ...settings, rate_limit_rest_requests: toNumber(e.target.value) })} />
                            <small>{__('REST API requests per window.', 'forge12-security')}</small>
                        </div>
                        <div className="f12-form-group">
                            <label>{__('API Window (seconds)', 'forge12-security')}</label>
                            <input type="number" min="10" max="3600" value={settings.rate_limit_rest_window ?? 60} onChange={(e) => saveSettings({ ...settings, rate_limit_rest_window: toNumber(e.target.value) })} />
                        </div>
                        <div className="f12-form-group">
                            <label>{__('404 Requests Limit', 'forge12-security')}</label>
                            <input type="number" min="1" value={settings.rate_limit_404_requests ?? 60} onChange={(e) => saveSettings({ ...settings, rate_limit_404_requests: toNumber(e.target.value) })} />
                            <small>{__('Requests for pages that do not exist, per window, before blocking. Missing images, stylesheets and fonts are counted separately — see below.', 'forge12-security')}</small>
                        </div>
                        <div className="f12-form-group">
                            <label>{__('404 Window (seconds)', 'forge12-security')}</label>
                            <input type="number" min="10" max="3600" value={settings.rate_limit_404_window ?? 60} onChange={(e) => saveSettings({ ...settings, rate_limit_404_window: toNumber(e.target.value) })} />
                            <small>{__('The counter starts over at each window boundary, so it measures a window that has just begun, not the last N seconds.', 'forge12-security')}</small>
                        </div>
                        <div className="f12-form-group">
                            <label>{__('Missing Files Limit', 'forge12-security')}</label>
                            <input type="number" min="0" value={settings.rate_limit_404_asset_requests ?? 200} onChange={(e) => saveSettings({ ...settings, rate_limit_404_asset_requests: toNumber(e.target.value) })} />
                            <small>{__('One broken image in a menu costs one of these per page view, so this limit is separate and much higher. 0 switches the counting off.', 'forge12-security')}</small>
                        </div>
                        <div className="f12-form-group">
                            <label>{__('Verified Crawler Limit', 'forge12-security')}</label>
                            <input type="number" min="1" value={settings.rate_limit_crawler_requests ?? 120} onChange={(e) => saveSettings({ ...settings, rate_limit_crawler_requests: toNumber(e.target.value) })} />
                            <small>{__('Applies to a crawler that has proved who it is, checked against the address ranges its operator publishes. Going over this is written to the log, not blocked — refusing a search crawler costs the site its place in the index. A visitor who only writes a crawler name into the request counts as an ordinary visitor and gets the ordinary limit.', 'forge12-security')}</small>
                        </div>
                        <div className="f12-form-group">
                            <label>{__('Login Requests Limit', 'forge12-security')}</label>
                            <input type="number" min="1" max="1000" value={settings.rate_limit_login_requests ?? 5} onChange={(e) => saveSettings({ ...settings, rate_limit_login_requests: toNumber(e.target.value) })} />
                            <small>{__('Requests to the login form per window.', 'forge12-security')}</small>
                        </div>
                    </div>
                    <div className="f12-form-group" style={{ marginTop: 16 }}>
                        <label>{__('Paths that never count', 'forge12-security')}</label>
                        <textarea
                            rows={8}
                            value={settings.rate_limit_404_ignore_paths ?? ''}
                            onChange={(e) => saveSettings({ ...settings, rate_limit_404_ignore_paths: e.target.value })}
                        />
                        <small>{__('One path per line, * and ? allowed. Browsers ask for these on their own — a visitor should not be counted for arriving. Lines starting with # are comments.', 'forge12-security')}</small>
                    </div>
                    <div style={{ marginTop: 16 }}>
                        <label className="f12-checkbox-label">
                            <input type="checkbox" checked={!!settings.rate_limit_throttle_enabled} onChange={(e) => saveSettings({ ...settings, rate_limit_throttle_enabled: e.target.checked })} />
                            {__('Enable throttle mode (answer 429 before blocking the address)', 'forge12-security')}
                        </label>
                        <small>{__('Between the limit and one and a half times the limit, requests are refused with "429 Too Many Requests" and a Retry-After header. Nothing is written to the block list, so a client that backs off is served again as soon as its window rolls over.', 'forge12-security')}</small>
                    </div>
                    <p className="f12-text-secondary" style={{ marginTop: 16, fontSize: 13 }}>
                        {__('The counter runs per IP address. Everyone in one office, clinic or school shares a single public address, so their requests add up against the same limit.', 'forge12-security')}
                    </p>
                </Card>
            )}

            {activeTab === 'geoip' && !proPresent && (
                <Card title={__('GeoIP Configuration', 'forge12-security')}>
                    <ProUpsell>
                        {__('Deciding by country — allow these, block those, with exceptions for the paths that must stay reachable — is part of Pro. It needs the MaxMind database and the lookup that goes with it.', 'forge12-security')}
                    </ProUpsell>
                </Card>
            )}

            {activeTab === 'geoip' && proPresent && (
            <Card title={__('GeoIP Configuration', 'forge12-security')}>
                        <div className="f12-form-grid" style={{ marginTop: 8 }}>
                            <div className="f12-form-group">
                                <label>{__('Block Mode', 'forge12-security')}</label>
                                <div style={{ display: 'flex', gap: 16, marginTop: 8 }}>
                                    <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                                        <input type="radio" name="geoip_block_mode" value="blacklist" checked={geoipConfig.geoip_block_mode === 'blacklist'} onChange={() => setGeoipConfig({ ...geoipConfig, geoip_block_mode: 'blacklist' })} />
                                        {__('Blacklist', 'forge12-security')}
                                    </label>
                                    <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                                        <input type="radio" name="geoip_block_mode" value="whitelist" checked={geoipConfig.geoip_block_mode === 'whitelist'} onChange={() => setGeoipConfig({ ...geoipConfig, geoip_block_mode: 'whitelist' })} />
                                        {__('Whitelist', 'forge12-security')}
                                    </label>
                                </div>
                                <small>
                                    {geoipConfig.geoip_block_mode === 'blacklist'
                                        ? __('Selected countries will be blocked. All other countries are allowed.', 'forge12-security')
                                        : __('Only selected countries are allowed. All other countries will be blocked.', 'forge12-security')
                                    }
                                </small>
                            </div>
                            <div className="f12-form-group">
                                <label>{__('Bypass URLs', 'forge12-security')}</label>
                                <textarea
                                    rows={4}
                                    value={geoipConfig.geoip_bypass_urls}
                                    onChange={(e) => setGeoipConfig({ ...geoipConfig, geoip_bypass_urls: e.target.value })}
                                    placeholder={'/wp-json/\n/wp-cron.php'}
                                />
                                <small>{__('URL paths that bypass GeoIP blocking. One path per line or comma-separated.', 'forge12-security')}</small>
                            </div>
                        </div>
                        <button className="f12-btn f12-btn--primary" onClick={saveGeoipConfig} style={{ marginTop: 16 }} disabled={savingGeoip}>
                            {savingGeoip && <span className="f12-spinner" />}
                            {__('Save GeoIP Config', 'forge12-security')}
                        </button>
            </Card>
            )}

            {/* ===== Add IP Modal ===== */}
            <Modal isOpen={showAddIP} onClose={() => setShowAddIP(false)} title={__('Block IP Address', 'forge12-security')} actions={
                <>
                    <button className="f12-btn" onClick={() => setShowAddIP(false)} disabled={saving}>{__('Cancel', 'forge12-security')}</button>
                    <button className="f12-btn f12-btn--primary" onClick={handleAddIP} disabled={saving}>
                        {saving && <span className="f12-spinner" />}
                        {__('Block', 'forge12-security')}
                    </button>
                </>
            }>
                <div className="f12-form-group">
                    <label>{__('IP Address', 'forge12-security')}</label>
                    <input type="text" value={newIP.ip} onChange={(e) => setNewIP({ ...newIP, ip: e.target.value })} placeholder="192.168.1.1" />
                </div>
                <div className="f12-form-group">
                    <label>{__('Reason', 'forge12-security')}</label>
                    <input type="text" value={newIP.reason} onChange={(e) => setNewIP({ ...newIP, reason: e.target.value })} />
                </div>
                <div className="f12-form-group">
                    <label>{__('Expires At', 'forge12-security')}</label>
                    <input type="datetime-local" value={newIP.expires_at} onChange={(e) => setNewIP({ ...newIP, expires_at: e.target.value })} />
                    <small>{__('Leave empty for permanent block.', 'forge12-security')}</small>
                </div>
            </Modal>

            {/* ===== Edit IP Modal ===== */}
            <Modal isOpen={!!editingIP} onClose={() => setEditingIP(null)} title={__('Edit IP Block', 'forge12-security')} actions={
                <>
                    <button className="f12-btn" onClick={() => setEditingIP(null)} disabled={saving}>{__('Cancel', 'forge12-security')}</button>
                    <button className="f12-btn f12-btn--primary" onClick={handleUpdateIP} disabled={saving}>
                        {saving && <span className="f12-spinner" />}
                        {__('Save', 'forge12-security')}
                    </button>
                </>
            }>
                {editingIP && (
                    <>
                        <div className="f12-form-group">
                            <label>{__('IP Hash', 'forge12-security')}</label>
                            <input type="text" value={editingIP.ip_hash || ''} disabled />
                        </div>
                        <div className="f12-form-group">
                            <label>{__('Block Type', 'forge12-security')}</label>
                            <select value={editingIP.block_type} onChange={(e) => setEditingIP({ ...editingIP, block_type: e.target.value })}>
                                <option value="manual">Manual</option>
                                <option value="rate_limit">Rate Limit</option>
                                <option value="waf">WAF</option>
                                <option value="brute_force">Brute Force</option>
                            </select>
                        </div>
                        <div className="f12-form-group">
                            <label>{__('Reason', 'forge12-security')}</label>
                            <input type="text" value={editingIP.reason} onChange={(e) => setEditingIP({ ...editingIP, reason: e.target.value })} />
                        </div>
                        <div className="f12-form-group">
                            <label>{__('Expires At', 'forge12-security')}</label>
                            <input type="datetime-local" value={editingIP.expires_at || ''} onChange={(e) => setEditingIP({ ...editingIP, expires_at: e.target.value })} />
                            <small>{__('Leave empty for permanent block.', 'forge12-security')}</small>
                        </div>
                    </>
                )}
            </Modal>

            {/* ===== Add IP Range Modal ===== */}
            <Modal isOpen={showAddRange} onClose={() => setShowAddRange(false)} title={__('Add IP Range', 'forge12-security')} actions={
                <>
                    <button className="f12-btn" onClick={() => setShowAddRange(false)} disabled={saving}>{__('Cancel', 'forge12-security')}</button>
                    <button className="f12-btn f12-btn--primary" onClick={handleAddRange} disabled={saving}>
                        {saving && <span className="f12-spinner" />}
                        {__('Add', 'forge12-security')}
                    </button>
                </>
            }>
                <div className="f12-form-group">
                    <label>{__('CIDR Range', 'forge12-security')}</label>
                    <input type="text" value={newRange.cidr} onChange={(e) => setNewRange({ ...newRange, cidr: e.target.value })} placeholder="192.168.1.0/24" />
                    <small>{__('IPv4 (e.g. 10.0.0.0/8) or IPv6 (e.g. 2001:db8::/32) CIDR notation.', 'forge12-security')}</small>
                </div>
                <div className="f12-form-group">
                    <label>{__('Reason', 'forge12-security')}</label>
                    <input type="text" value={newRange.reason} onChange={(e) => setNewRange({ ...newRange, reason: e.target.value })} />
                </div>
                <div className="f12-form-group">
                    <label>{__('Expires At', 'forge12-security')}</label>
                    <input type="datetime-local" value={newRange.expires_at} onChange={(e) => setNewRange({ ...newRange, expires_at: e.target.value })} />
                    <small>{__('Leave empty for permanent block.', 'forge12-security')}</small>
                </div>
            </Modal>

            {/* ===== Add Rule Modal ===== */}
            <Modal isOpen={showAddRule} onClose={() => setShowAddRule(false)} title={__('Add Firewall Rule', 'forge12-security')} actions={
                <>
                    <button className="f12-btn" onClick={() => setShowAddRule(false)} disabled={saving}>{__('Cancel', 'forge12-security')}</button>
                    <button className="f12-btn f12-btn--primary" onClick={handleAddRule} disabled={saving}>
                        {saving && <span className="f12-spinner" />}
                        {__('Create', 'forge12-security')}
                    </button>
                </>
            }>
                {renderRuleFields(newRule, setNewRule)}
            </Modal>

            {/* ===== Edit Rule Modal ===== */}
            <Modal isOpen={!!editingRule} onClose={() => setEditingRule(null)} title={__('Edit Firewall Rule', 'forge12-security')} actions={
                <>
                    <button className="f12-btn" onClick={() => setEditingRule(null)} disabled={saving}>{__('Cancel', 'forge12-security')}</button>
                    <button className="f12-btn f12-btn--primary" onClick={handleUpdateRule} disabled={saving}>
                        {saving && <span className="f12-spinner" />}
                        {__('Save', 'forge12-security')}
                    </button>
                </>
            }>
                {editingRule && renderRuleFields(editingRule, setEditingRule)}
            </Modal>

            {/* ===== View Rule Modal ===== */}
            <Modal isOpen={!!viewingRule} onClose={() => setViewingRule(null)} title={__('Rule Details', 'forge12-security')} actions={
                <button className="f12-btn" onClick={() => setViewingRule(null)}>{__('Close', 'forge12-security')}</button>
            }>
                {viewingRule && renderRuleFields(viewingRule, () => {}, true)}
            </Modal>

            {/* ===== WHOIS Modal ===== */}
            {whoisHash && (
                <WhoisModal ipHash={whoisHash} onClose={() => setWhoisHash(null)} />
            )}

            {/* ===== Confirm Dialog ===== */}
            <Modal isOpen={!!confirmAction} onClose={() => !confirmLoading && setConfirmAction(null)} title={__('Confirm', 'forge12-security')} actions={
                <>
                    <button className="f12-btn" onClick={() => setConfirmAction(null)} disabled={confirmLoading}>{__('Cancel', 'forge12-security')}</button>
                    <button className="f12-btn f12-btn--danger" onClick={executeConfirmedAction} disabled={confirmLoading}>
                        {confirmLoading && <span className="f12-spinner" />}
                        {__('Delete', 'forge12-security')}
                    </button>
                </>
            }>
                {confirmAction && <p>{confirmAction.message}</p>}
            </Modal>
        </div>
    );
};

export default Firewall;

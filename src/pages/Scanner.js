import { useState, useEffect, useCallback, useRef } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Card from '../components/Card';
import StatusBadge from '../components/StatusBadge';
import Skeleton from '../components/Skeleton';
import Modal from '../components/Modal';
import ScanProgress from '../components/ScanProgress';
import CodeViewer from '../components/CodeViewer';
import DiffView from '../components/DiffView';
import DatabaseRecordModal from '../components/DatabaseRecordModal';
import { showToast } from '../components/Toast';
import AttackSurface from '../components/AttackSurface';
import UpdateGuard from '../components/UpdateGuard';
import RuleFeed from '../components/RuleFeed';
import useApi from '../hooks/useApi';
import { getSection } from '../utils/extensions';
import { formatStoredDate, parseStoredDate } from '../utils/datetime';
import { safeHref } from '../utils/url';

// --- Helpers ---

const getSeverity = (status) => {
    switch (status) {
        case 'suspicious': return { level: 'critical', label: __('Critical', 'forge12-security') };
        case 'missing': return { level: 'high', label: __('High', 'forge12-security') };
        case 'modified': return { level: 'medium', label: __('Medium', 'forge12-security') };
        case 'added': return { level: 'low', label: __('Low', 'forge12-security') };
        default: return { level: 'info', label: __('Info', 'forge12-security') };
    }
};

// A script WordPress never shipped, lying in the installation root or in
// wp-admin / wp-includes, is code with no business there. The place settles it,
// whatever the code turns out to do, so it is judged and offered the same
// actions as a file whose content matched a rule. Packages under wp-content stay
// as they were: a premium add-on legitimately brings files its author never listed.
// Executable code in a directory that should only hold data (uploads, cache) is
// judged the same way: nothing publishes a list of what a media library contains.
const isForeignCode = (item) => item.matched_kind === 'data_dir_exec'
    || (item.matched_kind === 'unpublished' && !(item.file_path || '').includes('wp-content/'));

// The scanner may record its own severity with a file it found by name only:
// a hosting provider's file name in the root whose content is not verified is
// 'medium', not critical. Only that kind reads it; malware findings keep the
// judgement by status they always had.
const severityStatus = { critical: 'suspicious', high: 'missing', medium: 'modified', low: 'added' };

const severityOf = (item) => {
    if (item.matched_kind === 'unpublished' && severityStatus[item.matched_severity]) {
        return getSeverity(severityStatus[item.matched_severity]);
    }
    return getSeverity(isForeignCode(item) ? 'suspicious' : item.status);
};

const getFileType = (path) => {
    if (path.includes('wp-content/plugins/')) return __('Plugin', 'forge12-security');
    if (path.includes('wp-content/themes/')) return __('Theme', 'forge12-security');
    if (path.startsWith('wp-admin/') || path.startsWith('wp-includes/')) return __('Core', 'forge12-security');
    return __('File', 'forge12-security');
};

const getFileDescription = (status, path) => {
    const typeLabel = getFileType(path);
    switch (status) {
        case 'modified': return sprintf(__('Modified %1$s file: %2$s', 'forge12-security'), typeLabel.toLowerCase(), path);
        case 'added': return sprintf(__('Unknown file found: %s', 'forge12-security'), path);
        case 'missing': return sprintf(__('Missing file: %s', 'forge12-security'), path);
        case 'suspicious': return sprintf(__('Suspicious file detected: %s', 'forge12-security'), path);
        case 'ignored': return sprintf(__('Ignored file: %s', 'forge12-security'), path);
        default: return path;
    }
};

const canRepair = (status) => status === 'modified' || status === 'missing';

// The files WordPress starts through, relative to its root. The server refuses
// to quarantine or delete them with a 409 (F12S-24, core/SensitiveFiles.php,
// ENTRY_POINTS); offering the buttons would only lead to that refusal. Kept in
// step with that list by hand — a file missing here is still refused by the
// server, and the screen then learns it from the answer.
const ENTRY_POINTS = [
    'index.php', 'wp-login.php', 'wp-cron.php', 'wp-comments-post.php', 'wp-signup.php',
    'wp-activate.php', 'wp-trackback.php', 'wp-links-opml.php', 'wp-mail.php', 'xmlrpc.php',
    'wp-load.php', 'wp-blog-header.php', 'wp-settings.php', 'wp-config.php',
    'wp-admin/admin-ajax.php', 'wp-admin/admin-post.php', 'wp-admin/index.php', 'wp-admin/admin.php',
];

// wp-config.php one level above WordPress lies outside the root, so it is
// stored with its absolute path.
const isEntryPoint = (path) => {
    const slashed = (path || '').replace(/\\/g, '/');

    if (ENTRY_POINTS.includes(slashed)) {
        return true;
    }

    const absolute = /^(?:[a-zA-Z]:)?\//.test(slashed);

    return absolute && slashed.endsWith('/wp-config.php') && !slashed.includes('/wp-content/');
};

// The protected-file refusals (409) from the quarantine and delete routes:
// an entry point, and a file WordPress.org publishes unchanged.
const PROTECTED_CODE = 'f12sec_protected_core_file';
const PUBLISHED_ORIGINAL_CODE = 'f12sec_published_original_file';

const formatDuration = (ms) => {
    if (!ms || ms <= 0) return '';
    const s = Math.floor(ms / 1000);
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    const rs = s % 60;
    if (m < 60) return rs > 0 ? `${m}m ${rs}s` : `${m}m`;
    const h = Math.floor(m / 60);
    const rm = m % 60;
    return rm > 0 ? `${h}h ${rm}m` : `${h}h`;
};

const formatFileSize = (bytes) => {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
};

// Statuses that are not findings. 'unlisted' means the plugin is simply
// not in the WordPress.org directory — true of every premium and private
// plugin, and not something to report.
const VULN_NOT_A_FINDING = ['current', 'unknown', 'unlisted'];

const vulnTypeLabel = (type) => {
    if (type === 'core') return __('WordPress Core Vulnerability', 'forge12-security');
    if (type === 'theme') return __('Theme Vulnerability', 'forge12-security');
    return __('Plugin Vulnerability', 'forge12-security');
};

// The scanner records the CVE list as JSON. A malformed value must not take the
// whole results list down with it.
const parseVulnList = (raw) => {
    if (!raw) return [];
    let list = raw;
    if (!Array.isArray(list)) {
        try {
            const parsed = JSON.parse(raw);
            list = Array.isArray(parsed) ? parsed : [];
        } catch (e) {
            return [];
        }
    }

    // What somebody can already do with this outranks what it scores. A flaw
    // with public exploit code is a different situation from one nobody has
    // written an exploit for, whatever the CVSS says.
    const rank = { active: 0, poc: 1, unknown: 2, none: 3 };

    return [...list].sort((a, b) => {
        const byExploit = (rank[a.exploitation] ?? 2) - (rank[b.exploitation] ?? 2);
        return byExploit !== 0 ? byExploit : (b.cvss || 0) - (a.cvss || 0);
    });
};

/**
 * How far along an exploit for this flaw is, in words that say what to do.
 *
 * Four states, and the last two must not blur. "No exploit known" is a
 * statement somebody made; "nothing is known" is the absence of one, and the
 * source carries the block on only about half its advisories.
 *
 * Deliberately not used to trigger anything. CISA lists a flaw once mass
 * exploitation is established — 420 days after disclosure for wp-file-manager,
 * 569 for duplicator. As a label beside a finding that is useful; as an alarm
 * it would be an obituary.
 */
const EXPLOIT_STATES = {
    active: {
        status: 'critical',
        label: __('Being exploited', 'forge12-security'),
        note: __('This flaw is listed as under active exploitation. Update or deactivate now.', 'forge12-security'),
    },
    poc: {
        status: 'warning',
        label: __('Exploit code public', 'forge12-security'),
        note: __('Working exploit code for this flaw has been published, so using it needs no skill.', 'forge12-security'),
    },
    none: {
        status: 'verified',
        label: __('No exploit known', 'forge12-security'),
        note: '',
    },
};

const mapVulnItem = (item) => ({
    _id: `vuln-${item.id}`,
    _source: 'vulnerability',
    _severity: item.vuln_status === 'vulnerable'
        ? { level: 'critical', label: __('Critical', 'forge12-security') }
        : { level: 'medium', label: __('Medium', 'forge12-security') },
    _desc: item.vuln_status === 'vulnerable'
        ? (item.type === 'core'
            ? sprintf(__('WordPress %s has a known security vulnerability.', 'forge12-security'), item.installed_version)
            : sprintf(__('"%s" has a known security vulnerability.', 'forge12-security'), item.display_name))
        : item.vuln_status === 'unlisted'
            ? sprintf(__('"%s" is not listed on WordPress.org, so it cannot be checked there.', 'forge12-security'), item.display_name)
            : sprintf(__('"%1$s" needs an upgrade (%2$s).', 'forge12-security'), item.display_name, item.installed_version),
    _type: vulnTypeLabel(item.type),
    _date: item.checked_at,
    ...item,
});

const mapDbItem = (item) => ({
    _id: `db-${item.id}`,
    _source: 'database',
    _severity: {
        critical: { level: 'critical', label: __('Critical', 'forge12-security') },
        high: { level: 'high', label: __('High', 'forge12-security') },
        medium: { level: 'medium', label: __('Medium', 'forge12-security') },
        low: { level: 'low', label: __('Low', 'forge12-security') },
    }[item.severity] || { level: 'medium', label: __('Medium', 'forge12-security') },
    _desc: item.finding_detail,
    // The readable label the server derives, falling back to the raw type only
    // for rows written before it existed.
    _type: sprintf(
        __('Database: %s', 'forge12-security'),
        item.finding_label || (item.finding_type || '').replace(/_/g, ' ')
    ),
    // last_seen, not created_at. A finding the running scan re-confirms keeps
    // its original created_at and only has last_seen rewritten (see
    // Model_DatabaseFinding::insert), so reading created_at hid every
    // recurring database finding for the whole length of a scan.
    _date: item.last_seen || item.created_at,
    ...item,
});

// When a finding was last established, whichever kind of finding it is.
// The three sources spell it differently; the sort below and the "only this
// run" filter both go through here so they cannot drift apart.
//
// Compared as a string on purpose. Both this and the scan's started_at come
// from the server as 'YYYY-MM-DD HH:MM:SS' in site-local time, and comparing
// them as text avoids inventing a timezone the browser does not know.
const itemTimestamp = (item) => item._date || item.last_scanned || item.created_at || '';

// --- Icons ---

const IconFile = () => (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" /><polyline points="14 2 14 8 20 8" />
    </svg>
);
const IconBug = () => (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <rect x="8" y="6" width="8" height="14" rx="4" /><path d="M19 12h2" /><path d="M3 12h2" /><path d="M19 8h2" /><path d="M3 8h2" /><path d="M19 16h2" /><path d="M3 16h2" /><path d="M9 2l1 4" /><path d="M15 2l-1 4" />
    </svg>
);
const IconDatabase = () => (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <ellipse cx="12" cy="5" rx="9" ry="3" /><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3" /><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5" />
    </svg>
);
const IconRepair = () => (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z" />
    </svg>
);
const IconQuarantine = () => (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M21 8v13H3V8" /><path d="M1 3h22v5H1z" /><path d="M10 12h4" />
    </svg>
);
const IconDelete = () => (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <polyline points="3 6 5 6 21 6" /><path d="M19 6l-1 14H6L5 6" /><path d="M10 11v6" /><path d="M14 11v6" /><path d="M9 6V4h6v2" />
    </svg>
);
const IconIgnore = () => (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" /><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" /><line x1="1" y1="1" x2="23" y2="23" />
    </svg>
);
const IconDetails = () => (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="11" cy="11" r="8" /><line x1="21" y1="21" x2="16.65" y2="16.65" />
    </svg>
);

// --- Component ---

const Scanner = () => {
    const { get, post } = useApi();

    const [summary, setSummary] = useState({ files: {}, vulnerabilities: {}, database: {} });
    const [scanStatus, setScanStatus] = useState(null);
    const [results, setResults] = useState({ items: [], total: 0 });
    const [page, setPage] = useState(1);
    const [activeTab, setActiveTab] = useState('all');
    const [loading, setLoading] = useState(true);
    const [tableLoading, setTableLoading] = useState(false);
    const [scanning, setScanning] = useState(false);
    const [expandedId, setExpandedId] = useState(null);
    const [diffData, setDiffData] = useState({});
    const [diffLoading, setDiffLoading] = useState({});
    const [actionLoading, setActionLoading] = useState({});
    const [viewModal, setViewModal] = useState(null);
    // Findings the server refused to quarantine or delete (409), by id.
    const [protectedIds, setProtectedIds] = useState({});
    // The database finding whose record is open in full.
    const [dbRecord, setDbRecord] = useState(null);
    const [confirmAction, setConfirmAction] = useState(null);
    const [confirmLoading, setConfirmLoading] = useState(false);
    const [exportOpen, setExportOpen] = useState(false);
    const [exportFiles, setExportFiles] = useState(false);
    const [exportRecords, setExportRecords] = useState(false);
    const [exportBusy, setExportBusy] = useState(false);
    const [scanLogs, setScanLogs] = useState([]);
    const [persistence, setPersistence] = useState(null);
    const [writeAccess, setWriteAccess] = useState(null);
    const logOffsetRef = useRef(0);
    const continuingRef = useRef(false);
    const scanStartRef = useRef(null);

    // Refilling the results list while a scan runs, see the poll below.
    // liveResultsRef always holds the current loadResults so a tab switched
    // mid-scan is not refreshed with the previous tab's query; liveBusyRef
    // stops two refreshes overlapping and landing out of order.
    const liveResultsRef = useRef(null);
    const liveBusyRef = useRef(false);
    const liveIssuesRef = useRef(-1);
    const liveTickRef = useRef(0);
    const perPage = 20;

    const f = summary.files || {};
    const v = summary.vulnerabilities || {};
    const d = summary.database || {};
    const fileIssues = (f.modified || 0) + (f.added || 0) + (f.missing || 0);
    const malwareCount = f.suspicious || 0;
    const vulnCount = v.issues || 0;
    const dbCount = d.new || 0;
    const ignoredCount = f.ignored || 0;
    const allCount = fileIssues + malwareCount + vulnCount + dbCount;

    // --- Data Loading ---

    useEffect(() => { loadData().finally(() => setLoading(false)); }, []);
    useEffect(() => { if (!loading) { setTableLoading(true); loadResults().finally(() => setTableLoading(false)); } }, [page, activeTab]);

    const loadSummary = useCallback(async () => {
        try {
            const data = await get('/scanner/summary');
            setSummary(data);
        } catch (err) { console.error(err); }
    }, []);

    const loadStatus = useCallback(async () => {
        try {
            const data = await get('/scanner/file-integrity/status');
            setScanStatus(data);
            if (data?.log?.length > 0) {
                setScanLogs(data.log);
                logOffsetRef.current = data.log_total || data.log.length;
            }
            if (data?.status === 'running') setScanning(true);
        } catch (err) { console.error(err); }
    }, []);

    const loadPersistence = useCallback(async () => {
        try {
            setPersistence(await get('/scanner/persistence'));
        } catch (err) { console.error(err); }
    }, []);

    const loadWriteAccess = useCallback(async () => {
        try {
            setWriteAccess(await get('/scanner/write-access'));
        } catch (err) { console.error(err); }
    }, []);

    const loadResults = useCallback(async () => {
        try {
            if (activeTab === 'all') {
                const [fileData, vulnData, dbData] = await Promise.all([
                    get('/scanner/file-integrity', { exclude: 'clean,ignored', page: 1, per_page: 50 }),
                    get('/scanner/vulnerability', { page: 1, per_page: 50 }),
                    get('/scanner/database', { page: 1, per_page: 50 }),
                ]);
                const fileItems = (fileData.items || []).map((i) => ({ ...i, _source: 'file', _id: `file-${i.id}` }));
                const vulnItems = (vulnData.items || vulnData || []).filter((i) => !VULN_NOT_A_FINDING.includes(i.vuln_status)).map(mapVulnItem);
                const dbItems = (dbData.items || dbData || []).filter((i) => i.status === 'new').map(mapDbItem);
                const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
                const merged = [...fileItems, ...vulnItems, ...dbItems].sort((a, b) => {
                    const sa = severityOrder[a._severity?.level || severityOf(a).level] ?? 4;
                    const sb = severityOrder[b._severity?.level || severityOf(b).level] ?? 4;
                    if (sa !== sb) return sa - sb;
                    const da = parseStoredDate(a._date || a.last_scanned || a.created_at) || new Date(0);
                    const db = parseStoredDate(b._date || b.last_scanned || b.created_at) || new Date(0);
                    return db - da;
                });
                // The whole merged set is kept alongside the page slice. The slice is taken
                // after a severity-first sort, so a finding this run has only just made can
                // sit behind older, higher-severity rows and never reach page one — and the
                // "only this run" filter below would then have nothing to show.
                setResults({ items: merged.slice((page - 1) * perPage, page * perPage), total: merged.length, all: merged });
            } else if (activeTab === 'files') {
                const data = await get('/scanner/file-integrity', { exclude: 'clean,ignored,suspicious', page, per_page: perPage });
                setResults({ items: (data.items || []).map((i) => ({ ...i, _source: 'file', _id: `file-${i.id}` })), total: data.total || 0 });
            } else if (activeTab === 'malware') {
                const data = await get('/scanner/file-integrity', { status: 'suspicious', page, per_page: perPage });
                setResults({ items: (data.items || []).map((i) => ({ ...i, _source: 'file', _id: `file-${i.id}` })), total: data.total || 0 });
            } else if (activeTab === 'vulnerabilities') {
                const data = await get('/scanner/vulnerability', { page, per_page: perPage });
                const filtered = (data.items || data || []).filter((i) => !VULN_NOT_A_FINDING.includes(i.vuln_status));
                setResults({ items: filtered.map(mapVulnItem), total: filtered.length });
            } else if (activeTab === 'database') {
                const data = await get('/scanner/database', { status: 'new', page, per_page: perPage });
                setResults({ items: (data.items || data || []).map(mapDbItem), total: data.total || 0 });
            } else if (activeTab === 'ignored') {
                const data = await get('/scanner/file-integrity', { status: 'ignored', page, per_page: perPage });
                setResults({ items: (data.items || []).map((i) => ({ ...i, _source: 'file', _id: `file-${i.id}` })), total: data.total || 0 });
            }
        } catch (err) { console.error(err); }
    }, [page, activeTab]);

    // The poll needs whichever query the visible tab uses right now.
    useEffect(() => { liveResultsRef.current = loadResults; }, [loadResults]);

    const loadData = async () => { await Promise.all([loadSummary(), loadStatus(), loadResults(), loadPersistence(), loadWriteAccess()]); };

    // --- Scan ---

    // The base64 comes back as one string; Blob wants bytes. Done in a chunked
    // loop because String.fromCharCode(...array) on a twenty-megabyte archive
    // is a stack overflow, not a conversion.
    const decodeBase64 = (value) => {
        const binary = atob(value);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
    };

    const download = (data, filename, type) => {
        const url = URL.createObjectURL(new Blob([data], { type }));
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    };

    const handleExport = async () => {
        setExportBusy(true);
        try {
            const params = {};
            if (exportFiles) params.include_files = 1;
            if (exportRecords) params.include_records = 1;

            const res = await get('/scanner/export', Object.keys(params).length ? params : undefined);
            if (!res?.log) { showToast(__('Nothing to export yet.', 'forge12-security'), 'info'); return; }

            if (res.zip) {
                download(decodeBase64(res.zip), res.filename || 'f12-security-findings.zip', 'application/zip');
                showToast(
                    sprintf(
                        /* translators: 1: files in the archive, 2: database values in the archive, 3: items left out */
                        __('Findings exported with %1$d file(s) and %2$d database value(s); %3$d left out, see MANIFEST.txt.', 'forge12-security'),
                        res.files || 0,
                        res.records || 0,
                        res.left_out || 0
                    ),
                    'success'
                );
            } else {
                download(res.log, res.filename || 'f12-security-findings.txt', 'text/plain;charset=utf-8');
                // The files were asked for and did not come. Saying so beats a
                // success message over a report that is missing half its point.
                if (res.error) showToast(res.error, 'warning');
                else showToast(__('Findings exported.', 'forge12-security'), 'success');
            }

            setExportOpen(false);
        } catch { showToast(__('Export failed.', 'forge12-security'), 'error'); }
        finally { setExportBusy(false); }
    };

    const handleScan = async () => {
        if (isScanActive) return;

        // Switched before the request, not after it. The endpoint that starts a
        // scan runs the first stretch of work on shutdown and relies on
        // fastcgi_finish_request() to send the response first — and that
        // function only exists under PHP-FPM. Everywhere else the connection
        // stays open until the work is done, so awaiting the response left the
        // page untouched for up to twenty seconds, which reads as a dead button.
        setScanning(true);
        logOffsetRef.current = 0;
        setScanLogs([]);
        scanStartRef.current = Date.now();
        setScanStatus({ status: 'running', steps: { ...DEFAULT_STEPS }, files_scanned: 0, issues_found: 0, current_directory: '', last_path: '', total_files: 0 });

        // The list below still held the previous scan's findings, and a stale
        // finding shown while a scan runs reads as a fresh one. Emptied here
        // and refilled by the poll, so what stands there is what this run has
        // reached so far.
        setResults({ items: [], total: 0 });
        setPage(1);
        liveTickRef.current = 0;
        liveIssuesRef.current = -1;

        try {
            const res = await post('/scanner/file-integrity/scan');
            if (res?.already_running) { showToast(__('A scan is already running.', 'forge12-security'), 'info'); }
        } catch {
            setScanning(false);
            showToast(__('Failed to start scan.', 'forge12-security'), 'error');
        }
    };

    useEffect(() => {
        if (!scanning) return;

        // A background tab has its timers throttled to about once a minute, and
        // a frozen one has them stopped altogether — so the poll below, which
        // is also what asks the server for the next stretch, goes quiet the
        // moment you switch away. The scan carries on regardless now (any
        // admin page picks a stalled one up), but the display would still show
        // whatever it saw last. Coming back to the tab asks straight away.
        // Declared up front: a poll triggered by coming back to the tab can run
        // before the first scheduled one, and it has to be able to stop the
        // timer when it finds the scan already finished.
        let interval;

        // A poll already on its way when the scan is cancelled answers with
        // the state from before, and would put the spinner back.
        let stopped = false;

        const catchUp = () => {
            if (document.visibilityState === 'visible') tick();
        };
        document.addEventListener('visibilitychange', catchUp);

        const tick = async () => {
            try {
                const res = await get('/scanner/file-integrity/status', { log_offset: logOffsetRef.current });
                if (stopped) return;
                setScanStatus((prev) => ({ ...res, steps: res.steps && Object.keys(res.steps).length > 0 ? res.steps : (prev?.steps || {}) }));
                if (res?.log?.length > 0) {
                    if (logOffsetRef.current === 0) setScanLogs(res.log);
                    else setScanLogs((prev) => [...prev, ...res.log].slice(-200));
                    logOffsetRef.current = res.log_total || (logOffsetRef.current + res.log.length);
                }
                // Refill the list that starting the scan emptied. Without this
                // the poll only ever moved the progress bar, so the screen said
                // "findings appear here as the scan reaches them" from the first
                // file to the last and then produced all of them at once — the
                // opposite of what somebody watching a scan is there for.
                //
                // Refetched when the issue counter moves, and otherwise every
                // fifth tick: that counter follows the file phases, so findings
                // from the database, vulnerability and user-audit phases would
                // never move it and would never appear on their own.
                liveTickRef.current += 1;
                const issuesNow = Number(res?.issues_found || 0);
                const issuesMoved = issuesNow !== liveIssuesRef.current;
                if (!liveBusyRef.current && (issuesMoved || liveTickRef.current % 5 === 0)) {
                    liveIssuesRef.current = issuesNow;
                    liveBusyRef.current = true;
                    Promise.all([liveResultsRef.current?.(), loadSummary()])
                        .catch(() => {})
                        .finally(() => { liveBusyRef.current = false; });
                }

                // A paused scan books a WP-Cron event to continue itself, and on
                // plenty of hosts that event is never executed — WP-Cron calls
                // wp-cron.php over HTTP and firewalls, staging passwords and
                // HTTP auth all swallow it. This page is a request source that
                // demonstrably works, so it drives the scan too. It is no
                // longer the only one: any admin page picks up a stalled scan,
                // so closing this tab no longer stops it.
                if (res?.can_continue && !continuingRef.current) {
                    continuingRef.current = true;
                    post('/scanner/file-integrity/continue')
                        .catch(() => {})
                        .finally(() => { continuingRef.current = false; });
                }
                if (res?.status === 'completed' || res?.completed) {
                    clearInterval(interval); setScanning(false);
                    const final = await get('/scanner/file-integrity/status');
                    if (final?.log) setScanLogs(final.log);
                    setScanStatus(final || res);
                    await Promise.all([loadResults(), loadSummary(), loadPersistence()]);
                    showToast(__('Scan completed!', 'forge12-security'), 'success');
                } else if (res?.status && res.status !== 'running') {
                    // The scan gave up — the server killed the process, or it
                    // never started. Anything other than 'running' means nobody
                    // is going to move this forward, and polling on would leave
                    // the spinner turning over a scan that no longer exists.
                    clearInterval(interval); setScanning(false);
                    await Promise.all([loadResults(), loadSummary(), loadPersistence()]);
                    showToast(__('Scan stopped before it finished — see the log below.', 'forge12-security'), 'error');
                }
            } catch {}
        };

        interval = setInterval(tick, 2000);

        return () => {
            stopped = true;
            clearInterval(interval);
            document.removeEventListener('visibilitychange', catchUp);
        };
    }, [scanning]);

    // A scan that is not getting anywhere used to leave no way out: the start
    // button stays disabled while a scan runs, and the only other exit was
    // resetting every scanner's results in the settings.
    const handleCancelScan = () => {
        setConfirmAction({
            message: __('Stop the running scan? The steps that have not run yet will not be checked. You can start a new scan straight afterwards.', 'forge12-security'),
            action: async () => {
                try {
                    const res = await post('/scanner/file-integrity/cancel');
                    setScanning(false);
                    await loadStatus();
                    await Promise.all([loadResults(), loadSummary(), loadPersistence()]);
                    showToast(
                        res?.cancelled ? __('Scan cancelled.', 'forge12-security') : (res?.message || __('No scan is running.', 'forge12-security')),
                        res?.cancelled ? 'success' : 'info'
                    );
                } catch {
                    showToast(__('The scan could not be cancelled.', 'forge12-security'), 'error');
                }
            },
        });
    };

    // --- File Actions ---

    // A refused file action: the server's own words, and for an entry point
    // the buttons go away, because asking again gets the same answer.
    const showActionError = (id, err, fallback) => {
        if (err?.code === PROTECTED_CODE || err?.code === PUBLISHED_ORIGINAL_CODE) {
            setProtectedIds((prev) => ({ ...prev, [id]: { code: err.code, message: err?.message || '' } }));
        }
        showToast(err?.message || fallback, 'error');
    };

    const handleQuarantine = async (id) => {
        setActionLoading((prev) => ({ ...prev, [id]: 'quarantine' }));
        try {
            const res = await post(`/scanner/file-integrity/quarantine/${id}`);
            showToast(res?.success ? __('File moved to quarantine.', 'forge12-security') : (res?.message || __('Quarantine failed.', 'forge12-security')), res?.success ? 'success' : 'error');
            if (res?.success && expandedId === `file-${id}`) setExpandedId(null);
            await Promise.all([loadResults(), loadSummary()]);
        } catch (err) { showActionError(id, err, __('Failed to quarantine file.', 'forge12-security')); }
        finally { setActionLoading((prev) => { const n = { ...prev }; delete n[id]; return n; }); }
    };

    const handleDelete = async (id) => {
        setActionLoading((prev) => ({ ...prev, [id]: 'delete' }));
        try {
            const res = await post(`/scanner/file-integrity/delete/${id}`);
            showToast(res?.success ? __('File deleted permanently.', 'forge12-security') : (res?.message || __('Deletion failed.', 'forge12-security')), res?.success ? 'success' : 'error');
            if (res?.success && expandedId === `file-${id}`) setExpandedId(null);
            await Promise.all([loadResults(), loadSummary()]);
        } catch (err) { showActionError(id, err, __('Failed to delete file.', 'forge12-security')); }
        finally { setActionLoading((prev) => { const n = { ...prev }; delete n[id]; return n; }); }
    };

    // "Ignore" only hides a finding. This one also says the rule was wrong here.
    const handleFalsePositive = async (id) => {
        setActionLoading((prev) => ({ ...prev, [id]: 'falsepositive' }));
        try {
            await post(`/scanner/file-integrity/false-positive/${id}`);
            showToast(__('File marked as a false alarm and ignored.', 'forge12-security'), 'success');
            if (expandedId === id) setExpandedId(null);
            await Promise.all([loadResults(), loadSummary()]);
        } catch { showToast(__('Failed to mark file as a false alarm.', 'forge12-security'), 'error'); }
        finally { setActionLoading((prev) => { const n = { ...prev }; delete n[id]; return n; }); }
    };

    const handleIgnore = async (id) => {
        setActionLoading((prev) => ({ ...prev, [id]: 'ignore' }));
        try {
            await post(`/scanner/file-integrity/ignore/${id}`);
            showToast(__('File ignored.', 'forge12-security'), 'success');
            if (expandedId === id) setExpandedId(null);
            await Promise.all([loadResults(), loadSummary()]);
        } catch { showToast(__('Failed to ignore file.', 'forge12-security'), 'error'); }
        finally { setActionLoading((prev) => { const n = { ...prev }; delete n[id]; return n; }); }
    };

    const handleIgnoreDbFinding = async (id) => {
        setActionLoading((prev) => ({ ...prev, [`db-${id}`]: 'ignore' }));
        try {
            await post(`/scanner/database/ignore/${id}`);
            showToast(__('Finding ignored.', 'forge12-security'), 'success');
            if (expandedId === `db-${id}`) setExpandedId(null);
            await Promise.all([loadResults(), loadSummary()]);
        } catch { showToast(__('Failed to ignore finding.', 'forge12-security'), 'error'); }
        finally { setActionLoading((prev) => { const n = { ...prev }; delete n[`db-${id}`]; return n; }); }
    };

    const handleMarkAsFixed = async (id) => {
        setActionLoading((prev) => ({ ...prev, [id]: 'fix' }));
        try {
            await post(`/scanner/file-integrity/mark-fixed/${id}`);
            showToast(__('File marked as fixed.', 'forge12-security'), 'success');
            if (expandedId === id) setExpandedId(null);
            await Promise.all([loadResults(), loadSummary()]);
        } catch { showToast(__('Failed to mark file as fixed.', 'forge12-security'), 'error'); }
        finally { setActionLoading((prev) => { const n = { ...prev }; delete n[id]; return n; }); }
    };

    /* Excluding from a finding rather than from the settings screen: the path
       is right here and correct, which is not true of one typed from memory —
       and a directory a plugin generates is precisely what somebody is looking
       at when they decide they never want to read this finding again. */
    const handleExclude = async (item, whole) => {
        const path = whole ? item.file_path.split('/').slice(0, -1).join('/') : item.file_path;

        if (path === '') {
            return;
        }

        setActionLoading((prev) => ({ ...prev, [item.id]: 'exclude' }));
        try {
            await post('/scanner/exclusions', { path, source: 'finding' });
            showToast(sprintf(__('%s is no longer judged. The next scan will not report it.', 'forge12-security'), path), 'success');
            if (expandedId === item._id) setExpandedId(null);
            await Promise.all([loadResults(), loadSummary()]);
        } catch (e) {
            showToast(e?.message || __('Could not exclude that path.', 'forge12-security'), 'error');
        } finally {
            setActionLoading((prev) => { const n = { ...prev }; delete n[item.id]; return n; });
        }
    };
    const loadFileData = async (id) => {
        if (diffData[id]) return diffData[id];
        setDiffLoading((prev) => ({ ...prev, [id]: true }));
        try {
            const data = await get(`/scanner/file-integrity/diff/${id}`);
            setDiffData((prev) => ({ ...prev, [id]: data }));
            return data;
        } catch (err) { showToast(err?.message || __('Could not load file data.', 'forge12-security'), 'error'); return null; }
        finally { setDiffLoading((prev) => ({ ...prev, [id]: false })); }
    };

    const handleViewFile = async (item) => { const data = await loadFileData(item.id); if (data) setViewModal({ type: 'file', item, content: data.current || __('File content not available.', 'forge12-security'), signatureMatches: data.signature_matches || [], redacted: !!data.redacted, notice: data.notice || '' }); };
    const handleViewDiff = async (item) => { const data = await loadFileData(item.id); if (data) setViewModal({ type: 'diff', item, diff: data.diff, original: data.original, current: data.current, lineEndingsOnly: !!data.line_endings_only, redacted: !!data.redacted, notice: data.notice || '' }); };
    const handleToggleDetails = (id) => { setExpandedId(expandedId === id ? null : id); };

    // --- Derived State ---

    const isScanActive = scanning || (scanStatus?.status === 'running' && !scanStatus?.completed);

    // While a scan runs the list shows that scan and nothing else. Anything
    // older belongs to a previous run, and standing there unmarked it reads as
    // a live problem — which is the whole reason somebody watches this screen.
    //
    // Anchored on the server's own start time rather than the browser clock,
    // because the two disagree by however far the site's timezone and the
    // visitor's have drifted apart.
    const scanRunStart = isScanActive ? (scanStatus?.started_at || '') : '';
    //
    // Filtered over the whole merged set where there is one (the "all" tab), not
    // over the page slice, and not paginated while it runs: the other tabs are
    // paginated by the server newest-first, so this run's findings are already
    // the top of page one.
    const runPool = results.all || results.items;
    const visibleItems = scanRunStart
        ? runPool.filter((item) => itemTimestamp(item) >= scanRunStart)
        : (isScanActive ? [] : results.items);
    const isScanCompleted = !isScanActive && scanStatus && (scanStatus.status === 'completed' || scanStatus.completed);

    // A run that died partway is not a finished one. It used to be recorded as
    // 'completed', so the page showed a green tick and a fresh timestamp over
    // steps that had never started — including the vulnerability check.
    const isScanFailed = !isScanActive && scanStatus?.status === 'failed';

    const DEFAULT_STEPS = {
        server_state: { label: __('Server State', 'forge12-security'), status: 'pending', files: 0, issues: 0 },
        core_integrity: { label: __('File Changes', 'forge12-security'), status: 'pending', files: 0, issues: 0 },
        malware_scan: { label: __('Malware Scan', 'forge12-security'), status: 'pending', files: 0, issues: 0 },
        content_safety: { label: __('Content Safety', 'forge12-security'), status: 'pending', files: 0, issues: 0 },
        public_files: { label: __('Public Files', 'forge12-security'), status: 'pending', files: 0, issues: 0 },
        password_strength: { label: __('Password Strength', 'forge12-security'), status: 'pending', files: 0, issues: 0 },
        vulnerability: { label: __('Vulnerability Scan', 'forge12-security'), status: 'pending', files: 0, issues: 0 },
        user_audit: { label: __('User & Option Audit', 'forge12-security'), status: 'pending', files: 0, issues: 0 },
        persistence: { label: __('Persistence', 'forge12-security'), status: 'pending', files: 0, issues: 0 },
    };

    // The server stores each step's name in whatever language was loaded when
    // the run started, usually a cron request and so usually English. The key
    // says which step it is; its name is looked up here, in the reader's language.
    const STEP_LABELS = {
        server_state: __('Server State', 'forge12-security'),
        core_integrity: __('File Changes', 'forge12-security'),
        malware_scan: __('Malware Scan', 'forge12-security'),
        known_hashes: __('Unpublished Files', 'forge12-security'),
        content_safety: __('Content Safety', 'forge12-security'),
        public_files: __('Public Files', 'forge12-security'),
        password_strength: __('Password Strength', 'forge12-security'),
        vulnerability: __('Vulnerability Scan', 'forge12-security'),
        user_audit: __('User & Option Audit', 'forge12-security'),
        persistence: __('Persistence', 'forge12-security'),
    };

    const displaySteps = scanStatus?.steps && Object.keys(scanStatus.steps).length > 0 ? scanStatus.steps : DEFAULT_STEPS;
    const calcProgress = () => {
        const keys = Object.keys(displaySteps);
        if (keys.length === 0) return undefined;
        const done = keys.filter((k) => displaySteps[k].status === 'completed' || displaySteps[k].status === 'skipped').length;
        const running = keys.filter((k) => displaySteps[k].status === 'running').length;
        return ((done + running * 0.5) / keys.length) * 100;
    };

    const totalPages = Math.ceil((results.total || 0) / perPage);
    const RepairAction = getSection('scanner', 'file_repair_action');
    const RepairAll = getSection('scanner', 'file_repair_all');
    const repairableIds = results.items.filter((i) => i._source === 'file' && canRepair(i.status)).map((i) => i.id);
    const hasRepairable = repairableIds.length > 0;
    const refreshAfterRepair = () => Promise.all([loadResults(), loadSummary(), loadPersistence()]);

    const tabs = [
        { key: 'all', label: __('All Results', 'forge12-security'), count: allCount },
        { key: 'files', label: __('File Changes', 'forge12-security'), count: fileIssues },
        { key: 'malware', label: __('Malware', 'forge12-security'), count: malwareCount },
        { key: 'vulnerabilities', label: __('Vulnerabilities', 'forge12-security'), count: vulnCount },
        { key: 'database', label: __('Database', 'forge12-security'), count: dbCount },
        { key: 'ignored', label: __('Ignored', 'forge12-security'), count: ignoredCount },
    ];

    // --- Render Helpers ---

    const renderFileItem = (item) => {
        const severity = severityOf(item);
        const fileType = getFileType(item.file_path);
        const isExpanded = expandedId === item._id;
        const isQuarantining = actionLoading[item.id] === 'quarantine';
        const isDeleting = actionLoading[item.id] === 'delete';
        const isIgnoring = actionLoading[item.id] === 'ignore';
        const isProtected = isEntryPoint(item.file_path) || !!protectedIds[item.id];
        // An unchanged published file has its own reason; the server words it.
        const publishedReason = !isEntryPoint(item.file_path) && protectedIds[item.id]?.code === PUBLISHED_ORIGINAL_CODE ? protectedIds[item.id].message : '';

        return (
            <div key={item._id} className={`f12-result-item f12-result-item--${severity.level}${isExpanded ? ' f12-result-item--expanded' : ''}`}>
                <div className="f12-result-item__row">
                    <div className="f12-result-item__icon"><IconFile /></div>
                    <div className="f12-result-item__content">
                        <div className="f12-result-item__desc">{getFileDescription(isForeignCode(item) ? 'suspicious' : item.status, item.file_path)}</div>
                        <div className="f12-result-item__type">{sprintf(__('Type: %s', 'forge12-security'), fileType)}</div>
                    </div>
                    <div className="f12-result-item__meta">
                        {item.last_scanned && <div className="f12-result-item__date">{sprintf(__('Issue Found %s', 'forge12-security'), formatStoredDate(item.last_scanned))}</div>}
                        <div className={`f12-result-item__severity f12-result-item__severity--${severity.level}`}><span className="f12-result-item__severity-dot" />{severity.label}</div>
                    </div>
                    <div className="f12-result-item__actions">
                        {/* Putting the original back writes into core, plugin and
                            theme folders, which is part of Forge12 Security Pro. */}
                        {/* A premium or bespoke file has no published original
                            and arrives as suspicious; only a copy kept by the
                            add-on can put it back. The add-on decides per file
                            and says so with offersBackupRestore, so an older
                            add-on never gets a repair button on malware. */}
                        {typeof RepairAction === 'function' && (canRepair(item.status) || (item.status === 'suspicious' && RepairAction.offersBackupRestore === true)) && (
                            <RepairAction item={item} confirm={setConfirmAction} onDone={refreshAfterRepair} Icon={IconRepair} />
                        )}
                        {(item.status === 'suspicious' || isForeignCode(item)) && !isProtected && (
                            <>
                                <button className="f12-result-action" onClick={() => setConfirmAction({ message: sprintf(/* translators: %s: file path */ __('Move "%s" to encrypted quarantine? The original file will be removed and an encrypted copy is kept.', 'forge12-security'), item.file_path), action: () => handleQuarantine(item.id) })} disabled={isQuarantining || isDeleting} title={__('Quarantine', 'forge12-security')}>
                                    {isQuarantining ? <span className="f12-spinner" /> : <IconQuarantine />}<span className="f12-result-action__label">{__('QUARANTINE', 'forge12-security')}</span>
                                </button>
                                <button className="f12-result-action" onClick={() => setConfirmAction({ message: sprintf(/* translators: %s: file path */ __('Delete "%s" permanently? The file and its temporary quarantine copy cannot be restored afterwards.', 'forge12-security'), item.file_path), action: () => handleDelete(item.id), danger: true })} disabled={isQuarantining || isDeleting} title={__('Delete permanently', 'forge12-security')}>
                                    {isDeleting ? <span className="f12-spinner" /> : <IconDelete />}<span className="f12-result-action__label">{__('DELETE', 'forge12-security')}</span>
                                </button>
                            </>
                        )}
                        {activeTab !== 'ignored' && (
                            <button className="f12-result-action" onClick={() => handleIgnore(item.id)} disabled={isIgnoring} title={__('Ignore', 'forge12-security')}>
                                {isIgnoring ? <span className="f12-spinner" /> : <IconIgnore />}<span className="f12-result-action__label">{__('IGNORE', 'forge12-security')}</span>
                            </button>
                        )}
                        {activeTab !== 'ignored' && item.status === 'suspicious' && item.matched_rule && (
                            <button className="f12-result-action" onClick={() => handleFalsePositive(item.id)} disabled={isIgnoring || actionLoading[item.id] === 'falsepositive'} title={__('The rule is wrong for this file. The file is ignored as well.', 'forge12-security')}>
                                {actionLoading[item.id] === 'falsepositive' ? <span className="f12-spinner" /> : <IconIgnore />}<span className="f12-result-action__label">{__('FALSE ALARM', 'forge12-security')}</span>
                            </button>
                        )}
                        <button className={`f12-result-action${isExpanded ? ' f12-result-action--active' : ''}`} onClick={() => handleToggleDetails(item._id)} title={__('Details', 'forge12-security')}>
                            <IconDetails /><span className="f12-result-action__label">{__('DETAILS', 'forge12-security')}</span>
                        </button>
                    </div>
                </div>
                {isExpanded && (
                    <div className="f12-result-item__details">
                        <div className="f12-result-item__detail-grid">
                            <div className="f12-result-item__detail-row"><strong>{__('Filename:', 'forge12-security')}</strong><code>{item.file_path}</code></div>
                            <div className="f12-result-item__detail-row"><strong>{__('File Type:', 'forge12-security')}</strong><span>{fileType}</span></div>
                            {item.file_size > 0 && <div className="f12-result-item__detail-row"><strong>{__('File Size:', 'forge12-security')}</strong><span>{formatFileSize(item.file_size)}</span></div>}
                            {item.expected_hash && <div className="f12-result-item__detail-row"><strong>{__('Expected Hash:', 'forge12-security')}</strong><code>{item.expected_hash}</code></div>}
                            {item.current_hash && <div className="f12-result-item__detail-row"><strong>{__('Current Hash:', 'forge12-security')}</strong><code>{item.current_hash}</code></div>}
                            {/* A file that belongs to nothing installed used to be reported by
                                path, size and hash alone — everything except the one thing that
                                settles it. A hosting provider's management tool arrived as
                                "it-api.php" and read as a backdoor; its own header says who wrote
                                it. Shown as a claim, because a header is trivially copied. */}
                            {item.claimed_by && (
                                <div className="f12-result-item__detail-row">
                                    <strong>{__('File claims to be:', 'forge12-security')}</strong>
                                    <span>{item.claimed_by}</span>
                                </div>
                            )}
                            {item.matched_rule && (
                                <div className="f12-result-item__detail-row">
                                    <strong>{__('What matched:', 'forge12-security')}</strong>
                                    <span>{item.matched_label ? `${item.matched_label} — ${item.matched_rule}` : item.matched_rule}</span>
                                </div>
                            )}
                            {/* Whether anything was done about it. A report that explains what a
                                backdoor is and stays silent on whether the file was touched reads
                                as though it was handled — and on the alert that prompted this, it
                                had deliberately been left alone. */}
                            {item.action_note && (
                                <div className="f12-result-item__detail-row">
                                    <strong>{__('What was done:', 'forge12-security')}</strong>
                                    <span>{item.action_note}</span>
                                </div>
                            )}
                            {/* Signature and behaviour carry very different weight: one describes
                                how a file is written, which an attacker changes for nothing, the
                                other what it does. Saying which is what lets the reader judge. */}
                            {item.matched_kind && (
                                <div className="f12-result-item__detail-row">
                                    <strong>{__('Kind of evidence:', 'forge12-security')}</strong>
                                    <span>{
                                        item.matched_kind === 'behaviour' ? __('What the code does', 'forge12-security')
                                            : item.matched_kind === 'signature' ? __('How the code is written', 'forge12-security')
                                                : (item.matched_kind === 'data_dir_exec' || item.matched_kind === 'unpublished')
                                                    ? __('Where the file is, not what it contains', 'forge12-security')
                                                    : __('Statistical only - no rule matched', 'forge12-security')
                                    }</span>
                                </div>
                            )}
                        </div>
                        {item.what_it_means && (
                            <p className={`f12-result-item__detail-info${item.status === 'suspicious' ? ' f12-text-danger' : ''}`}>
                                <strong>{__('What this means:', 'forge12-security')}</strong> {item.what_it_means}
                            </p>
                        )}
                        {item.what_to_do && (
                            <p className="f12-result-item__detail-info"><strong>{__('What to do:', 'forge12-security')}</strong> {item.what_to_do}</p>
                        )}
                        {isProtected && (item.status === 'suspicious' || isForeignCode(item)) && (
                            <p className="f12-result-item__detail-info" role="note">
                                <strong>{__('Not quarantined or deleted:', 'forge12-security')}</strong> {publishedReason || __('WordPress starts through this file, so removing it would take the site down — and without wp-config.php anyone could set the site up again. Clean it instead: open it with "View file", remove the injected code, or replace it with a clean copy of the same WordPress version.', 'forge12-security')}
                            </p>
                        )}
                        <div className="f12-result-item__detail-actions">
                            <button className="f12-btn f12-btn--small" onClick={() => handleViewFile(item)} disabled={diffLoading[item.id]}>{diffLoading[item.id] && !diffData[item.id] && <span className="f12-spinner" />}{__('VIEW FILE', 'forge12-security')}</button>
                            {item.status === 'modified' && <button className="f12-btn f12-btn--small f12-btn--warning" onClick={() => handleViewDiff(item)} disabled={diffLoading[item.id]}>{diffLoading[item.id] && <span className="f12-spinner" />}{__('VIEW DIFFERENCES', 'forge12-security')}</button>}
                            <button className="f12-btn f12-btn--small f12-btn--secondary" onClick={() => setConfirmAction({ message: sprintf(__('Mark "%s" as fixed?', 'forge12-security'), item.file_path), action: () => handleMarkAsFixed(item.id) })} disabled={actionLoading[item.id] === 'fix'}>{actionLoading[item.id] === 'fix' && <span className="f12-spinner" />}{__('MARK AS FIXED', 'forge12-security')}</button>
                            <button className="f12-btn f12-btn--small f12-btn--secondary" disabled={actionLoading[item.id] === 'exclude'} onClick={() => setConfirmAction({ message: sprintf(/* translators: %s: file path */ __('Never judge "%s" again? The file stays where it is and stays in the inventory — no check reports it any more.', 'forge12-security'), item.file_path), action: () => handleExclude(item, false) })}>{actionLoading[item.id] === 'exclude' && <span className="f12-spinner" />}{__('EXCLUDE THIS FILE', 'forge12-security')}</button>
                            <button className="f12-btn f12-btn--small f12-btn--secondary" disabled={actionLoading[item.id] === 'exclude'} onClick={() => setConfirmAction({ message: sprintf(/* translators: %s: directory path */ __('Never judge anything under "%s" again? Everything below that directory stops being reported, including a file planted there later.', 'forge12-security'), item.file_path.split('/').slice(0, -1).join('/')), action: () => handleExclude(item, true) })}>{__('EXCLUDE ITS FOLDER', 'forge12-security')}</button>
                        </div>
                    </div>
                )}
            </div>
        );
    };

    const renderVulnItem = (item) => {
        const isExpanded = expandedId === item._id;
        const cves = parseVulnList(item.vulnerabilities);
        const isCore = item.type === 'core';
        return (
            <div key={item._id} className={`f12-result-item f12-result-item--${item._severity.level}${isExpanded ? ' f12-result-item--expanded' : ''}`}>
                <div className="f12-result-item__row">
                    <div className="f12-result-item__icon"><IconBug /></div>
                    <div className="f12-result-item__content">
                        <div className="f12-result-item__desc">{item._desc}</div>
                        <div className="f12-result-item__type">{item._type}</div>
                    </div>
                    <div className="f12-result-item__meta">
                        {item._date && <div className="f12-result-item__date">{sprintf(__('Checked %s', 'forge12-security'), formatStoredDate(item._date))}</div>}
                        <div className={`f12-result-item__severity f12-result-item__severity--${item._severity.level}`}><span className="f12-result-item__severity-dot" />{item._severity.label}</div>
                    </div>
                    <div className="f12-result-item__actions">
                        <button className={`f12-result-action${isExpanded ? ' f12-result-action--active' : ''}`} onClick={() => handleToggleDetails(item._id)} title={__('Details', 'forge12-security')}>
                            <IconDetails /><span className="f12-result-action__label">{__('DETAILS', 'forge12-security')}</span>
                        </button>
                    </div>
                </div>
                {isExpanded && (
                    <div className="f12-result-item__details">
                        <div className="f12-result-item__detail-grid">
                            <div className="f12-result-item__detail-row"><strong>{isCore ? __('Component:', 'forge12-security') : __('Plugin/Theme:', 'forge12-security')}</strong><span>{item.display_name}</span></div>
                            {!isCore && <div className="f12-result-item__detail-row"><strong>{__('Slug:', 'forge12-security')}</strong><code>{item.slug}</code></div>}
                            <div className="f12-result-item__detail-row"><strong>{__('Installed Version:', 'forge12-security')}</strong><span>{item.installed_version}</span></div>
                            <div className="f12-result-item__detail-row"><strong>{__('Status:', 'forge12-security')}</strong><StatusBadge status={item.vuln_status === 'vulnerable' ? 'critical' : 'warning'} label={item.vuln_status} /></div>
                            {item.highest_severity && <div className="f12-result-item__detail-row"><strong>{__('Highest Severity:', 'forge12-security')}</strong><StatusBadge status={item.highest_severity} label={item.highest_severity} /></div>}
                            {item.days_since_update > 0 && <div className="f12-result-item__detail-row"><strong>{__('Days Since Update:', 'forge12-security')}</strong><span>{item.days_since_update}</span></div>}
                        </div>
                        {cves.length > 0 && (
                            <div className="f12-result-item__detail-grid">
                                {cves.map((cve, index) => (
                                    <div className="f12-result-item__detail-row" key={`${item._id}-cve-${index}`}>
                                        <strong>{safeHref(cve.link) ? <a href={safeHref(cve.link)} target="_blank" rel="noopener noreferrer">{cve.cve}</a> : cve.cve}</strong>
                                        <span>
                                            {EXPLOIT_STATES[cve.exploitation] && (
                                                <>
                                                    <StatusBadge
                                                        status={EXPLOIT_STATES[cve.exploitation].status}
                                                        label={EXPLOIT_STATES[cve.exploitation].label}
                                                    />
                                                    {' '}
                                                </>
                                            )}
                                            {cve.title || cve.description}
                                            {cve.severity && cve.severity !== 'unknown' && ` — ${cve.severity}${cve.cvss ? ` (CVSS ${cve.cvss})` : ''}`}
                                            {cve.severity === 'unknown' && ` — ${__('severity not rated', 'forge12-security')}`}
                                            {cve.fixed_in && ` — ${sprintf(__('fixed in %s', 'forge12-security'), cve.fixed_in)}`}
                                            {EXPLOIT_STATES[cve.exploitation]?.note && (
                                                <em className="f12-text-secondary"> {EXPLOIT_STATES[cve.exploitation].note}</em>
                                            )}
                                        </span>
                                    </div>
                                ))}
                            </div>
                        )}
                        {item.vuln_status === 'outdated' && <p className="f12-result-item__detail-info">{__('This plugin/theme is outdated. Update to the latest version to receive security patches and bug fixes.', 'forge12-security')}</p>}
                        {item.vuln_status === 'vulnerable' && isCore && <p className="f12-result-item__detail-info f12-text-danger">{__('This WordPress version has known security vulnerabilities. Update the core immediately — a firewall rule can only buy time.', 'forge12-security')}</p>}
                        {item.vuln_status === 'vulnerable' && !isCore && <p className="f12-result-item__detail-info f12-text-danger">{__('This plugin/theme has known security vulnerabilities. Update immediately or deactivate it until a patch is available.', 'forge12-security')}</p>}
                    </div>
                )}
            </div>
        );
    };

    const renderDbItem = (item) => {
        const isExpanded = expandedId === item._id;
        const isIgnoring = actionLoading[item._id] === 'ignore';
        return (
            <div key={item._id} className={`f12-result-item f12-result-item--${item._severity.level}${isExpanded ? ' f12-result-item--expanded' : ''}`}>
                <div className="f12-result-item__row">
                    <div className="f12-result-item__icon"><IconDatabase /></div>
                    <div className="f12-result-item__content">
                        <div className="f12-result-item__desc">{item._desc}</div>
                        <div className="f12-result-item__type">{item._type}</div>
                    </div>
                    <div className="f12-result-item__meta">
                        {item._date && <div className="f12-result-item__date">{sprintf(__('Found %s', 'forge12-security'), formatStoredDate(item._date))}</div>}
                        <div className={`f12-result-item__severity f12-result-item__severity--${item._severity.level}`}><span className="f12-result-item__severity-dot" />{item._severity.label}</div>
                    </div>
                    <div className="f12-result-item__actions">
                        {item.can_edit && (
                            <button className="f12-result-action" onClick={() => setDbRecord(item)} title={__('View the whole record', 'forge12-security')}>
                                <IconFile /><span className="f12-result-action__label">{__('VIEW', 'forge12-security')}</span>
                            </button>
                        )}
                        <button className="f12-result-action" onClick={() => handleIgnoreDbFinding(item.id)} disabled={isIgnoring} title={__('Ignore', 'forge12-security')}>
                            {isIgnoring ? <span className="f12-spinner" /> : <IconIgnore />}<span className="f12-result-action__label">{__('IGNORE', 'forge12-security')}</span>
                        </button>
                        <button className={`f12-result-action${isExpanded ? ' f12-result-action--active' : ''}`} onClick={() => handleToggleDetails(item._id)} title={__('Details', 'forge12-security')}>
                            <IconDetails /><span className="f12-result-action__label">{__('DETAILS', 'forge12-security')}</span>
                        </button>
                    </div>
                </div>
                {isExpanded && (
                    <div className="f12-result-item__details">
                        <div className="f12-result-item__detail-grid">
                            <div className="f12-result-item__detail-row"><strong>{__('Table:', 'forge12-security')}</strong><code>{item.table_name_value || item.table_name}</code></div>
                            {item.record_id > 0 && <div className="f12-result-item__detail-row"><strong>{__('Record ID:', 'forge12-security')}</strong><span>{item.record_id}</span></div>}
                            {item.column_name && <div className="f12-result-item__detail-row"><strong>{__('Column:', 'forge12-security')}</strong><code>{item.column_name}</code></div>}
                            <div className="f12-result-item__detail-row"><strong>{__('Finding:', 'forge12-security')}</strong><span>{item.finding_detail}</span></div>
                            {item.occurrences > 1 && (
                                <div className="f12-result-item__detail-row">
                                    <strong>{__('Seen:', 'forge12-security')}</strong>
                                    <span>{sprintf(__('%d times, most recently %s', 'forge12-security'), item.occurrences, formatStoredDate(item.last_seen, ''))}</span>
                                </div>
                            )}
                        </div>
                        {item.what_it_means && (
                            <p className="f12-result-item__detail-info"><strong>{__('What this means:', 'forge12-security')}</strong> {item.what_it_means}</p>
                        )}
                        {item.what_to_do && (
                            <p className="f12-result-item__detail-info"><strong>{__('What to do:', 'forge12-security')}</strong> {item.what_to_do}</p>
                        )}
                        {!item.what_it_means && (
                            <p className="f12-result-item__detail-info">{__('Suspicious content was detected in the database. Review the record and remove or clean the malicious data if confirmed.', 'forge12-security')}</p>
                        )}
                        {item.can_edit && (
                            <p className="f12-result-item__detail-info">
                                <button className="f12-btn f12-btn--secondary" onClick={() => setDbRecord(item)}>
                                    {__('View the whole record', 'forge12-security')}
                                </button>
                            </p>
                        )}
                        {safeHref(item.record_link) && (
                            <p className="f12-result-item__detail-info">
                                <a className="f12-btn f12-btn--secondary" href={safeHref(item.record_link)} target="_blank" rel="noopener noreferrer">
                                    {__('Open this record', 'forge12-security')}
                                </a>
                            </p>
                        )}
                    </div>
                )}
            </div>
        );
    };

    // Why WordPress cannot write where FTP can. Almost always two different
    // system accounts rather than an attack — but one outcome here is not, and
    // it is the reason the report does a real write instead of reading the
    // permission bits: bits that promise a write which does not happen mean the
    // file has been nailed down.
    const renderWriteAccess = () => {
        const w = writeAccess;
        const issues = w.issues || [];
        const targets = w.targets || [];
        const phpUser = w.php_user?.name || w.php_user?.uid || __('unknown', 'forge12-security');
        const direct = w.method === 'direct';
        const nailed = (t) => t.exists && t.is_writable && t.write_test === 'fail';

        const verdict = (t) => {
            if (!t.exists) return { status: 'unknown', label: __('Missing', 'forge12-security') };
            if (nailed(t)) return { status: 'critical', label: __('Nailed down', 'forge12-security') };
            if (t.write_test === 'pass' || (t.write_test === 'skipped' && t.is_writable)) return { status: 'clean', label: __('Writable', 'forge12-security') };
            return { status: 'warning', label: __('Not writable', 'forge12-security') };
        };

        return (
            <Card title={__('File Writing', 'forge12-security')} className="f12-card--writeaccess">
                <p className="f12-persistence__lead">
                    {direct
                        ? sprintf(
                            /* translators: %s: the system account PHP runs as */
                            __('WordPress writes files as "%s" itself. Installs, updates and backups are not blocked here.', 'forge12-security'),
                            phpUser
                        )
                        : sprintf(
                            /* translators: 1: the method WordPress chose, 2: the system account PHP runs as */
                            __('WordPress will not write as "%2$s" and chose "%1$s" instead — that is the credentials prompt, and what installs, updates and backups run into.', 'forge12-security'),
                            w.method || '?',
                            phpUser
                        )}
                </p>

                {issues.length > 0 && (
                    <ul className="f12-writeaccess__issues">
                        {issues.map((issue, i) => (
                            <li key={i} className={`f12-writeaccess__issue f12-writeaccess__issue--${issue.severity}`}>
                                {issue.message}
                            </li>
                        ))}
                    </ul>
                )}

                <table className="f12-persistence__table">
                    <thead>
                        <tr>
                            <th>{__('Directory', 'forge12-security')}</th>
                            <th>{__('Owner', 'forge12-security')}</th>
                            <th>{__('Permissions', 'forge12-security')}</th>
                            <th>{__('Real write', 'forge12-security')}</th>
                        </tr>
                    </thead>
                    <tbody>
                        {targets.map((t, i) => {
                            const v = verdict(t);
                            return (
                                <tr key={i}>
                                    <td>{t.label}</td>
                                    <td>
                                        {t.owner?.name || t.owner?.uid || '—'}
                                        {t.owner_matches === false && (
                                            <span className="f12-writeaccess__mismatch"> {__('≠ PHP', 'forge12-security')}</span>
                                        )}
                                    </td>
                                    <td>{t.mode || '—'}</td>
                                    <td><StatusBadge status={v.status} label={v.label} /></td>
                                </tr>
                            );
                        })}
                    </tbody>
                </table>

                <div className="f12-persistence__block f12-persistence__block--muted">
                    <p>
                        {__('PHP runs as:', 'forge12-security')} <strong>{phpUser}</strong>
                        {' · '}
                        {__('Method:', 'forge12-security')} <strong>{w.method || '?'}</strong>
                        {w.disk_free !== null && w.disk_free !== undefined && (
                            <>{' · '}{__('Free space:', 'forge12-security')} <strong>{Math.round(w.disk_free / 1048576).toLocaleString()} MB</strong></>
                        )}
                        {w.constants?.DISALLOW_FILE_MODS && (
                            <>{' · '}<strong>DISALLOW_FILE_MODS</strong></>
                        )}
                    </p>
                    <p>
                        {__('"Real write" is a file actually created, written and removed. The permission bits alone report a file as writable even when it carries the immutable attribute, which is how a planted file is protected from being replaced.', 'forge12-security')}
                    </p>
                </div>
            </Card>
        );
    };

    // Ordered the way the evidence is worth something: a file that came back
    // proves the cleanup failed, so it goes first and everything else is
    // context for it. The schedule outside WordPress is reported even when it
    // could not be read — a check that did not run must not read as a clean one.
    const renderPersistence = () => {
        const p = persistence;
        const findings = p.findings || [];
        const by = (type) => findings.filter((f) => f.type === type);
        const returned = by('returned_file');
        const cronSuspects = p.cron?.suspects || [];
        const updatesMissing = by('update_check_missing');
        const dropins = p.dropins || [];
        const system = p.system_cron || {};
        const orphans = p.cron?.orphans?.length || 0;
        const clean = returned.length === 0 && cronSuspects.length === 0
            && updatesMissing.length === 0 && !dropins.some((d) => d.new);

        return (
            <Card title={__('Persistence', 'forge12-security')} className="f12-card--persistence">
                {returned.length > 0 && (
                    <div className="f12-persistence__block f12-persistence__block--critical">
                        <h4>{__('Files that came back', 'forge12-security')}</h4>
                        <p className="f12-persistence__lead">
                            {__('These paths were quarantined or deleted and are occupied again. Something on this site is putting them back — the cleanup is not finished until that is found.', 'forge12-security')}
                        </p>
                        <ul>
                            {returned.map((f, i) => (<li key={i}><code>{f.file}</code><span>{f.message}</span></li>))}
                        </ul>
                    </div>
                )}

                {cronSuspects.length > 0 && (
                    <div className="f12-persistence__block">
                        <h4>{__('Scheduled events worth a look', 'forge12-security')}</h4>
                        <table className="f12-persistence__table">
                            <thead>
                                <tr>
                                    <th>{__('Event', 'forge12-security')}</th>
                                    <th>{__('Schedule', 'forge12-security')}</th>
                                    <th>{__('Next run', 'forge12-security')}</th>
                                    <th>{__('Why', 'forge12-security')}</th>
                                </tr>
                            </thead>
                            <tbody>
                                {cronSuspects.map((s, i) => (
                                    <tr key={i}>
                                        <td><code>{s.hook}</code></td>
                                        <td>{s.schedule}</td>
                                        <td>{s.next_run}</td>
                                        <td>{(s.reasons || []).join(__(', and ', 'forge12-security'))}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}

                {updatesMissing.length > 0 && (
                    <div className="f12-persistence__block">
                        <h4>{__('Update checks that are not scheduled', 'forge12-security')}</h4>
                        <ul>{updatesMissing.map((f, i) => (<li key={i}>{f.message}</li>))}</ul>
                    </div>
                )}

                {dropins.length > 0 && (
                    <div className="f12-persistence__block">
                        <h4>{__('Loaded before the plugins', 'forge12-security')}</h4>
                        <p className="f12-persistence__lead">
                            {__('Drop-ins and must-use plugins run on every request and cannot be switched off from the plugins screen. Being there is normal; having arrived after the installation was last in order is not.', 'forge12-security')}
                        </p>
                        <ul>
                            {dropins.map((d, i) => (
                                <li key={i}>
                                    <code>{d.file}</code>
                                    <span>{d.purpose}{d.mtime ? ` — ${d.mtime}` : ''}</span>
                                    {d.new && <StatusBadge status="warning" label={__('Appeared after the baseline', 'forge12-security')} />}
                                </li>
                            ))}
                        </ul>
                    </div>
                )}

                <div className="f12-persistence__block f12-persistence__block--muted">
                    <h4>{__("The server's own schedule", 'forge12-security')}</h4>
                    {system.status === 'checked' ? (
                        <p>{sprintf(
                            /* translators: 1: number of scheduled commands, 2: where they were read from */
                            __('%1$d scheduled command(s) read from %2$s.', 'forge12-security'),
                            system.lines || 0,
                            (system.sources || []).join(', ')
                        )}</p>
                    ) : (
                        <p className="f12-persistence__unknown">
                            {sprintf(
                                /* translators: %s: the reason the system schedule could not be read */
                                __('Could not be read (%s), so this is unknown rather than clean. A crontab entry outside WordPress survives reinstalling the site — check it over SSH with "crontab -l" or ask the host.', 'forge12-security'),
                                system.reason || __('no reason given', 'forge12-security')
                            )}
                        </p>
                    )}
                    {orphans > 0 && (
                        <p>{sprintf(
                            /* translators: %d: number of scheduled events with no callback */
                            __('%d scheduled WordPress event(s) have no code listening to them — usually leftovers from removed plugins, not reported as findings.', 'forge12-security'),
                            orphans
                        )}</p>
                    )}
                </div>

                {clean && (
                    <p className="f12-persistence__clean">
                        {__('Nothing in WordPress has returned, is scheduled without reason, or was installed ahead of the plugins.', 'forge12-security')}
                    </p>
                )}
            </Card>
        );
    };

    const renderResultItem = (item) => {
        if (item._source === 'vulnerability') return renderVulnItem(item);
        if (item._source === 'database') return renderDbItem(item);
        return renderFileItem(item);
    };

    // --- JSX ---

    return (
        <div className="f12-file-integrity f12-animate-fade-in">
            <h2>{__('Scanner', 'forge12-security')}</h2>

            {/* Stat Cards */}
            <div className="f12-grid f12-grid--stats">
                {loading ? [0,1,2,3,4,5].map((i) => (<Card key={i}><div className="f12-stat"><Skeleton width={40} height={28} /><Skeleton width={60} height={12} className="f12-skeleton--mt" /></div></Card>)) : (
                    <>
                        <Card><div className="f12-stat"><span className="f12-stat__value" style={{ color: 'var(--f12-success)' }}>{f.clean || 0}</span><span className="f12-stat__label">{__('Clean', 'forge12-security')}</span></div></Card>
                        <Card><div className="f12-stat"><span className="f12-stat__value" style={{ color: fileIssues > 0 ? 'var(--f12-warning)' : 'var(--f12-fg)' }}>{fileIssues}</span><span className="f12-stat__label">{__('File Issues', 'forge12-security')}</span></div></Card>
                        <Card><div className="f12-stat"><span className="f12-stat__value" style={{ color: malwareCount > 0 ? 'var(--f12-danger)' : 'var(--f12-fg)' }}>{malwareCount}</span><span className="f12-stat__label">{__('Malware', 'forge12-security')}</span></div></Card>
                        <Card><div className="f12-stat"><span className="f12-stat__value" style={{ color: vulnCount > 0 ? 'var(--f12-danger)' : 'var(--f12-fg)' }}>{vulnCount}</span><span className="f12-stat__label">{__('Vulnerabilities', 'forge12-security')}</span></div></Card>
                        <Card><div className="f12-stat"><span className="f12-stat__value" style={{ color: dbCount > 0 ? 'var(--f12-warning)' : 'var(--f12-fg)' }}>{dbCount}</span><span className="f12-stat__label">{__('DB Findings', 'forge12-security')}</span></div></Card>
                        <Card><div className="f12-stat"><span className="f12-stat__value" style={{ color: 'var(--f12-fg)' }}>{ignoredCount}</span><span className="f12-stat__label">{__('Ignored', 'forge12-security')}</span></div></Card>
                    </>
                )}
            </div>

            {/* Step Indicators */}
            {!loading && (
                <div className="f12-scan-progress" style={{ marginBottom: 16 }}>
                    <div className="f12-scan-progress__steps">
                        {Object.entries(displaySteps).map(([key, step]) => (
                            <div key={key} className="f12-scan-progress__step">
                                <div className={`f12-scan-progress__step-icon f12-scan-progress__step-icon--${step.status}`}>
                                    {step.status === 'completed' ? '✓' : step.status === 'running' ? '↻' : step.status === 'error' ? '✕' : '—'}
                                </div>
                                <span className={`f12-scan-progress__step-label f12-scan-progress__step-label--${step.status}`}>{STEP_LABELS[key] || step.label}</span>
                                {(step.status === 'completed' || step.status === 'running') && step.files > 0 && (
                                    <span className="f12-scan-progress__step-label" style={{ fontSize: 9, opacity: 0.6 }}>
                                        {step.files} {__('files', 'forge12-security')}{step.issues > 0 ? ` · ${step.issues} ${__('issues', 'forge12-security')}` : ''}
                                    </span>
                                )}
                            </div>
                        ))}
                    </div>
                </div>
            )}

            {/* Scan Status & Action */}
            {!loading && scanStatus && (
                <Card>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                            <span>{__('Scan Status:', 'forge12-security')}</span>
                            <StatusBadge
                                status={isScanActive ? 'warning' : isScanFailed ? 'critical' : isScanCompleted ? 'clean' : 'default'}
                                label={isScanActive ? __('Scanning...', 'forge12-security') : isScanFailed ? __('Stopped', 'forge12-security') : isScanCompleted ? __('Completed', 'forge12-security') : __('Idle', 'forge12-security')}
                            />
                            {isScanFailed && (
                                <span style={{ color: '#d63638', fontSize: 13 }}>
                                    {scanStatus.failed_at
                                        ? sprintf(__('Stopped %s — the steps below that never ran were not checked.', 'forge12-security'), formatStoredDate(scanStatus.failed_at))
                                        : __('The steps below that never ran were not checked.', 'forge12-security')}
                                </span>
                            )}
                            {!isScanActive && !isScanFailed && scanStatus.completed_at && (
                                <span style={{ color: 'var(--f12-muted-fg)', fontSize: 13 }}>
                                    {__('Last scan:', 'forge12-security')} {formatStoredDate(scanStatus.completed_at)}
                                    {scanStatus.started_at && scanStatus.completed_at && (() => {
                                        const dur = (parseStoredDate(scanStatus.completed_at) ?? 0) - (parseStoredDate(scanStatus.started_at) ?? 0);
                                        return dur > 0 ? ` (${formatDuration(dur)})` : '';
                                    })()}
                                </span>
                            )}
                            {isScanActive && scanStartRef.current && (() => {
                                const elapsed = Date.now() - scanStartRef.current;
                                const progress = calcProgress();
                                const eta = progress > 5 ? ((elapsed / progress) * (100 - progress)) : 0;
                                return (
                                    <span style={{ color: 'var(--f12-muted-fg)', fontSize: 13 }}>
                                        {sprintf(__('Elapsed: %s', 'forge12-security'), formatDuration(elapsed))}
                                        {eta > 0 && ` · ${sprintf(__('ETA: ~%s', 'forge12-security'), formatDuration(eta))}`}
                                    </span>
                                );
                            })()}
                        </div>
                        <div className="f12-btn-group">
                            <button className="f12-btn f12-btn--secondary" onClick={() => setExportOpen(true)} disabled={isScanActive}>
                                {__('Export Findings', 'forge12-security')}
                            </button>
                            {isScanActive && (
                                <button className="f12-btn f12-btn--danger" onClick={handleCancelScan}>
                                    {__('Stop Scan', 'forge12-security')}
                                </button>
                            )}
                            <button className="f12-btn f12-btn--primary" onClick={handleScan} disabled={isScanActive}>
                                {isScanActive ? __('Scanning...', 'forge12-security') : __('Scan Now', 'forge12-security')}
                            </button>
                        </div>
                    </div>
                    <ScanProgress active={isScanActive} completed={isScanCompleted} label={__('Scan in progress...', 'forge12-security')} progress={calcProgress()} detail={isScanActive && scanStatus.last_path ? `${__('Scanning:', 'forge12-security')} ${scanStatus.last_path}` : undefined} logs={scanLogs} stats={{ files_scanned: scanStatus.files_scanned || 0, issues_found: scanStatus.issues_found || 0, current_directory: isScanActive ? (scanStatus.current_directory || '') : '', rate: scanStatus.rate || 0, active_seconds: scanStatus.active_seconds }} />
                </Card>
            )}

            {/* Result Tabs + Bulk Actions */}
            {!loading && (
                <div className="f12-result-header">
                    <div className="f12-result-tabs">
                        {tabs.map((tab) => (
                            <button key={tab.key} className={`f12-result-tabs__tab${activeTab === tab.key ? ' f12-result-tabs__tab--active' : ''}`} onClick={() => { setActiveTab(tab.key); setPage(1); setExpandedId(null); }}>
                                {sprintf('%s (%d)', tab.label, tab.count)}
                            </button>
                        ))}
                    </div>
                    {(activeTab === 'all' || activeTab === 'files') && hasRepairable && typeof RepairAll === 'function' && (
                        <RepairAll ids={repairableIds} confirm={setConfirmAction} onDone={refreshAfterRepair} />
                    )}
                </div>
            )}

            {!loading && isScanActive && (
                <div className="f12-result-runnotice">
                    {sprintf(
                        /* translators: %d: findings found by the running scan so far */
                        __('Showing what this scan has found so far (%d). Earlier findings are hidden until it finishes.', 'forge12-security'),
                        visibleItems.length
                    )}
                </div>
            )}

            {/* Result List */}
            <div className={`f12-result-list${tableLoading && visibleItems.length > 0 ? ' f12-result-list--loading' : ''}`}>
                {tableLoading && visibleItems.length === 0 ? (
                    [0,1,2,3,4].map((i) => (<div key={i} className="f12-result-item f12-result-item--skeleton"><div className="f12-result-item__row"><Skeleton width={20} height={20} /><div style={{ flex: 1 }}><Skeleton width="80%" height={14} /><Skeleton width="30%" height={10} className="f12-skeleton--mt" /></div><Skeleton width={120} height={14} /></div></div>))
                ) : visibleItems.length === 0 ? (
                    <div className="f12-result-list__empty">{isScanActive ? __('Findings appear here as the scan reaches them.', 'forge12-security') : __('No issues found.', 'forge12-security')}</div>
                ) : visibleItems.map(renderResultItem)}
                {tableLoading && visibleItems.length > 0 && (
                    <div className="f12-result-list__overlay" aria-busy="true" aria-live="polite">
                        <span className="f12-spinner f12-spinner--lg" />
                    </div>
                )}
            </div>

            {/* Pagination */}
            {!isScanActive && totalPages > 1 && (
                <div className="f12-table__pagination">
                    <button className="f12-btn f12-btn--small" disabled={page <= 1} onClick={() => setPage(page - 1)}>‹ {__('Previous', 'forge12-security')}</button>
                    <span className="f12-table__page-info">{sprintf(__('Page %1$d of %2$d', 'forge12-security'), page, totalPages)}</span>
                    <button className="f12-btn f12-btn--small" disabled={page >= totalPages} onClick={() => setPage(page + 1)}>{__('Next', 'forge12-security')} ›</button>
                </div>
            )}


            {/* Both of these sit below the findings on purpose. They are
                context for a scan that has finished, not the thing somebody
                watching a scan is waiting for, and above the list they pushed
                the results off the screen on every run. */}

            {/* Persistence — does the infection have a way back in? */}
            {!loading && persistence?.generated_at && renderPersistence()}

            {/* Why WordPress cannot write where FTP can */}
            {!loading && writeAccess?.targets && renderWriteAccess()}

            {/* ===== What is reachable, and what an update delivered =====
                Both are findings the scan does not produce: the surface is
                written down as requests reveal it, and the update check runs
                when a plugin updates rather than when somebody presses Scan.
                So they sit below the results rather than inside them. */}
            {!loading && <AttackSurface />}
            {!loading && <UpdateGuard />}
            {!loading && <RuleFeed />}

            {/* View File / Diff Modal */}
            {dbRecord && (
                <DatabaseRecordModal
                    finding={dbRecord}
                    onClose={() => setDbRecord(null)}
                    onChanged={() => { setExpandedId(null); Promise.all([loadResults(), loadSummary()]); }}
                />
            )}

            <Modal isOpen={!!viewModal} onClose={() => setViewModal(null)} className="f12-modal--wide" title={viewModal?.type === 'diff' ? sprintf(__('Differences: %s', 'forge12-security'), viewModal?.item?.file_path || '') : sprintf(__('File: %s', 'forge12-security'), viewModal?.item?.file_path || '')} actions={<button className="f12-btn" onClick={() => setViewModal(null)}>{__('Close', 'forge12-security')}</button>}>
                {/* Secret values blacked out by the server (F12S-60), and why
                    only the current file is shown when no original exists. */}
                {viewModal?.redacted && (
                    <p className="f12-notice" role="note">{__('Passwords, keys and salts in this file are blacked out. The lines that set them stay visible, so an injected line next to them still shows.', 'forge12-security')}</p>
                )}
                {viewModal?.notice && (
                    <p className="f12-text-secondary" role="note">{viewModal.notice}</p>
                )}
                {viewModal?.type === 'file' && <CodeViewer content={viewModal.content} filePath={viewModal.item.file_path} showSuspicious={viewModal.item.status === 'suspicious' || viewModal.item.status === 'modified' || viewModal.item.status === 'added'} signatureMatches={viewModal.signatureMatches || []} />}
                {viewModal?.type === 'diff' && viewModal.lineEndingsOnly && (
                    <p className="f12-text-secondary" role="note">{__('The text is the same as the published file. Only the line endings differ, so no line is marked below. That happens when a file is copied in text mode or through a tool that converts line endings. The file is reported because its checksum differs.', 'forge12-security')}</p>
                )}
                {viewModal?.type === 'diff' && (viewModal.original && viewModal.current ? <DiffView oldContent={viewModal.original} newContent={viewModal.current} oldTitle={__('Original', 'forge12-security')} newTitle={__('Current', 'forge12-security')} /> : <p className="f12-text-secondary">{__('No differences available.', 'forge12-security')}</p>)}
            </Modal>

            {/* Export Findings */}
            <Modal
                isOpen={exportOpen}
                onClose={() => !exportBusy && setExportOpen(false)}
                title={__('Export Findings', 'forge12-security')}
                actions={<>
                    <button className="f12-btn" onClick={() => setExportOpen(false)} disabled={exportBusy}>{__('Cancel', 'forge12-security')}</button>
                    <button className="f12-btn f12-btn--primary" onClick={handleExport} disabled={exportBusy}>
                        {exportBusy && <span className="f12-spinner" />}
                        {__('Export', 'forge12-security')}
                    </button>
                </>}
            >
                <p>{__('A plain-text report of every current finding: the path, the status, and the signature that flagged it.', 'forge12-security')}</p>
                <label className="f12-check" style={{ display: 'flex', gap: 10, alignItems: 'flex-start', marginTop: 12 }}>
                    <input type="checkbox" checked={exportFiles} onChange={(e) => setExportFiles(e.target.checked)} disabled={exportBusy} />
                    <span>
                        <strong>{__('Include the reported files themselves', 'forge12-security')}</strong>
                        <br />
                        <span className="f12-text-secondary" style={{ fontSize: 13 }}>
                            {__('The export becomes a ZIP archive carrying the files the report names. A path and a signature name are rarely enough to tell a backdoor from a library that happens to contain the same bytes — with the file, that takes a minute.', 'forge12-security')}
                        </span>
                    </span>
                </label>
                <label className="f12-check" style={{ display: 'flex', gap: 10, alignItems: 'flex-start', marginTop: 12 }}>
                    <input type="checkbox" checked={exportRecords} onChange={(e) => setExportRecords(e.target.checked)} disabled={exportBusy} />
                    <span>
                        <strong>{__('Include the reported database values themselves', 'forge12-security')}</strong>
                        <br />
                        <span className="f12-text-secondary" style={{ fontSize: 13 }}>
                            {__('The same for findings in options, posts and comments. A consent manager stores script tags because that is its purpose, and a firewall stores attack patterns because that is its purpose — telling either from an injection needs the stored value, not just the rule that matched it.', 'forge12-security')}
                        </span>
                    </span>
                </label>
                {(exportFiles || exportRecords) && (
                    <p className="f12-text-secondary" style={{ fontSize: 13, marginTop: 12 }}>
                        {__('This comes from your installation and may hold configuration, keys or personal data — a stored option or a comment especially so. Look at MANIFEST.txt inside the archive before passing it on: it lists everything included, everything left out, and why. Anything too large is cut short and said to be.', 'forge12-security')}
                    </p>
                )}
            </Modal>

            {/* Confirm Dialog */}
            <Modal isOpen={!!confirmAction} onClose={() => !confirmLoading && setConfirmAction(null)} title={__('Confirm', 'forge12-security')} actions={<><button className="f12-btn" onClick={() => setConfirmAction(null)} disabled={confirmLoading}>{__('Cancel', 'forge12-security')}</button><button className={`f12-btn ${confirmAction?.danger ? 'f12-btn--danger' : 'f12-btn--primary'}`} onClick={async () => { if (confirmAction?.action) { setConfirmLoading(true); try { await confirmAction.action(); } finally { setConfirmLoading(false); } } setConfirmAction(null); }} disabled={confirmLoading}>{confirmLoading && <span className="f12-spinner" />}{__('Confirm', 'forge12-security')}</button></>}>
                {confirmAction && <p>{confirmAction.message}</p>}
            </Modal>
        </div>
    );
};

export default Scanner;

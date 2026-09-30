import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf, _n } from '@wordpress/i18n';
import { Link } from 'react-router-dom';
import Card from '../components/Card';
import Skeleton from '../components/Skeleton';
import Toggle from '../components/Toggle';
import { showToast } from '../components/Toast';
import useApi from '../hooks/useApi';
import useSettings from '../hooks/useSettings';
import { ROUTES } from '../utils/constants';
import { formatStoredDate } from '../utils/datetime';
import { FolderMinus, Trash2, Plus, ShieldCheck, Lock } from 'lucide-react';

/**
 * Which paths the file checks are told to leave alone.
 *
 * The list is older than this page and lived in a textarea, where the two
 * things that matter could not be seen: whether a path is actually in force,
 * and why anybody would exclude it. The order here is the order of the
 * decision — what is in force, what the scans keep reporting, the candidates
 * everybody has, and only then a field to type one in.
 *
 * Nothing on this page excludes anything on its own. Every row is a button
 * somebody presses, for the same reason the REST-routes page offers its presets
 * rather than applying them: a scanner that decides by itself where not to look
 * has decided where a backdoor may sit.
 */
const Exclusions = () => {
    const { get, post, del } = useApi();
    const { settings, saveSettings } = useSettings();

    const [data, setData] = useState(null);
    const [loading, setLoading] = useState(true);
    const [failed, setFailed] = useState(false);
    const [typed, setTyped] = useState('');
    const [busy, setBusy] = useState('');

    const load = useCallback(async () => {
        setLoading(true);
        try {
            setData(await get('/scanner/exclusions'));
            setFailed(false);
        } catch (e) {
            setFailed(true);
            showToast(__('Could not load the excluded paths.', 'forge12-security'), 'error');
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        load();
    }, []);

    /**
     * Show the decision before the server has confirmed it.
     *
     * These are controlled inputs, so without this a tick springs back to its
     * old position the moment it is clicked and only settles when the request
     * returns. That reads as a control that did not work, which is how people
     * end up clicking it twice — and clicking twice on an exclusion is how a
     * directory ends up excluded when somebody meant to leave it alone. The
     * server's answer replaces this a moment later either way.
     */
    const flipLocally = (path, enabled) => {
        setData((prev) => (prev ? {
            ...prev,
            presets: (prev.presets || []).map((p) => (p.path === path ? { ...p, enabled } : p)),
            entries: (prev.entries || []).map((e) => (e.path === path ? { ...e, enabled } : e)),
        } : prev));
    };

    const exclude = async (path, source = 'manual', label = '') => {
        setBusy(path);
        flipLocally(path, true);
        try {
            setData(await post('/scanner/exclusions', { path, source, label }));
            showToast(sprintf(__('%s is no longer judged.', 'forge12-security'), path), 'success');
        } catch (e) {
            flipLocally(path, false);
            showToast(e?.message || __('Could not add that path.', 'forge12-security'), 'error');
        } finally {
            setBusy('');
        }
    };

    const drop = async (path) => {
        setBusy(path);
        flipLocally(path, false);
        try {
            setData(await del('/scanner/exclusions', { path }));
        } catch (e) {
            flipLocally(path, true);
            showToast(__('Could not remove that path.', 'forge12-security'), 'error');
        } finally {
            setBusy('');
        }
    };

    const toggle = async (path, enabled) => {
        setBusy(path);
        flipLocally(path, enabled);
        try {
            setData(await post('/scanner/exclusions/toggle', { path, enabled }));
        } catch (e) {
            flipLocally(path, !enabled);
            showToast(__('Could not change that entry.', 'forge12-security'), 'error');
        } finally {
            setBusy('');
        }
    };

    const forget = async () => {
        try {
            const result = await del('/scanner/exclusions/observed');
            setData(result);
            showToast(result.message, 'success');
        } catch (e) {
            showToast(__('Could not clear the list.', 'forge12-security'), 'error');
        }
    };

    const addTyped = async () => {
        const path = typed.trim();

        if (path === '') {
            return;
        }

        await exclude(path, 'manual');
        setTyped('');
    };

    if (loading && !data) {
        return (
            <div>
                <div className="f12-page-header"><h2>{__('Excluded Paths', 'forge12-security')}</h2></div>
                <Skeleton rows={6} />
            </div>
        );
    }

    /* An empty page after a failed request is the worst answer available: it
       reads as "nothing is excluded", which is a statement about this
       installation rather than about the request. Say which of the two it is. */
    if (failed && !data) {
        return (
            <div>
                <div className="f12-page-header"><h2>{__('Excluded Paths', 'forge12-security')}</h2></div>
                <Card title={__('The list could not be loaded', 'forge12-security')}>
                    <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                        {__('This says nothing about your exclusions — whatever is on the list is still in force, and the next scan honours it. Only this page failed to fetch it.', 'forge12-security')}
                    </p>
                    <button className="f12-btn f12-btn--primary" onClick={load}>
                        {__('Try again', 'forge12-security')}
                    </button>
                </Card>
            </div>
        );
    }

    const entries = data?.entries || [];
    const observed = data?.observed || [];
    const presets = data?.presets || [];
    const always = data?.always || [];
    const active = entries.filter((e) => e.enabled);

    /* The kinds a recorded place was reported under, said in words rather than
       in the internal names the finding rows carry. */
    const kindLabel = (kind) => {
        switch (kind) {
            case 'data_dir_exec':
                return __('executable code in a data directory', 'forge12-security');
            case 'unpublished':
                return __('not part of the published package', 'forge12-security');
            case 'signature':
                return __('matched a malware signature', 'forge12-security');
            case 'behaviour':
                return __('what the code does', 'forge12-security');
            case 'modified':
                return __('differs from the published file', 'forge12-security');
            case 'added':
                return __('nothing installed it', 'forge12-security');
            default:
                return kind;
        }
    };

    const kindsOf = (kinds) => Object.keys(kinds || {}).map(kindLabel).join(', ');

    /* Resolved when the row is drawn, never stored. A label written into the
       database at the moment somebody clicked is in whatever language that
       person was using, and it is wrong for everybody else and impossible to
       translate afterwards. The stored one is only the fallback for entries
       made before this, and for a note somebody typed themselves. */
    const nameOf = (entry) => {
        const preset = (data?.presets || []).find((p) => p.path === entry.path);

        return preset ? preset.label : entry.label;
    };

    const sourceLabel = (source) => {
        switch (source) {
            case 'preset':
                return __('from the candidates', 'forge12-security');
            case 'finding':
                return __('from a finding', 'forge12-security');
            default:
                return __('typed in', 'forge12-security');
        }
    };

    return (
        <div>
            <div className="f12-page-header">
                <h2>{__('Excluded Paths', 'forge12-security')}</h2>
                <p className="f12-text-secondary">
                    {__('Places the file checks walk but never judge — a template cache a plugin fills with generated PHP, a staging clone, code you wrote and trust.', 'forge12-security')}
                </p>
            </div>

            <Card title={__('What is in force', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {active.length === 0
                        ? __('Nothing is excluded. Every file check judges every file it walks.', 'forge12-security')
                        : sprintf(
                            /* translators: %d: number of active exclusions */
                            _n(
                                '%d path is excluded. Files under it are still walked and still inventoried — no check judges them, so nothing there is reported and nothing there is mailed.',
                                '%d paths are excluded. Files under them are still walked and still inventoried — no check judges them, so nothing there is reported and nothing there is mailed.',
                                active.length,
                                'forge12-security'
                            ),
                            active.length
                        )}
                    {' '}
                    <Link to={ROUTES.SCANNER}>{__('See what the last scan found.', 'forge12-security')}</Link>
                </p>

                {/* Without this the page reads as though scans were running and
                    honouring the list. They are not, and an exclusion list is
                    exactly the screen somebody lands on while wondering why a
                    finding never comes back. */}
                {data && !data.scanner_enabled && (
                    <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                        <strong>{__('The file scanner module is switched off.', 'forge12-security')}</strong>
                        {' '}
                        {__('Nothing is being scanned at the moment, so nothing is being excluded either. The list below is kept and applies again as soon as the module is on.', 'forge12-security')}
                    </p>
                )}

                <Toggle
                    checked={!!data?.recording_enabled}
                    onChange={async (v) => {
                        await saveSettings({ ...settings, scanner_exclusion_hints: v });
                        await load();
                    }}
                    label={__('Record which places keep being reported', 'forge12-security')}
                    description={__('At the end of each scan, which directories the findings fell into and how many scans in a row each has appeared in. A directory, a count and two dates — nothing about a visitor. Switching it off stops the recording and keeps what is already here.', 'forge12-security')}
                />
            </Card>

            <Card
                title={__('Places the scan keeps reporting', 'forge12-security')}
                actions={observed.length > 0 && (
                    <button className="f12-btn f12-btn--small" onClick={forget}>
                        <Trash2 size={13} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                        {__('Clear the list', 'forge12-security')}
                    </button>
                )}
            >
                {observed.length === 0 ? (
                    <p className="f12-text-secondary" style={{ margin: 0 }}>
                        {data?.recording_enabled
                            ? __('Nothing yet. Directories appear here as scans report findings in them — a place that comes back on every scan is a generated directory far more often than an intrusion, and that is the difference this list is for.', 'forge12-security')
                            : __('Recording is switched off, so nothing is being collected.', 'forge12-security')}
                    </p>
                ) : (
                    <table className="f12-table">
                        <thead>
                            <tr>
                                <th>{__('Place', 'forge12-security')}</th>
                                <th>{__('Files', 'forge12-security')}</th>
                                <th>{__('Reported', 'forge12-security')}</th>
                                <th>{__('Last', 'forge12-security')}</th>
                                <th>{__('Decision', 'forge12-security')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {observed.map((row) => (
                                <tr key={row.path}>
                                    <td>
                                        <code style={{ whiteSpace: 'nowrap' }}>{row.path}</code>
                                        <div className="f12-text-secondary" style={{ fontSize: 12 }}>{kindsOf(row.kinds)}</div>
                                    </td>
                                    <td>{row.files}</td>
                                    <td>
                                        {row.streak > 1
                                            ? <strong>{sprintf(
                                                /* translators: %d: number of consecutive scans */
                                                _n('%d scan in a row', '%d scans in a row', row.streak, 'forge12-security'),
                                                row.streak
                                            )}</strong>
                                            : <span className="f12-text-secondary">{__('once', 'forge12-security')}</span>}
                                    </td>
                                    <td className="f12-text-secondary">{formatStoredDate(row.last)}</td>
                                    <td>
                                        {row.excluded ? (
                                            <span className="f12-badge f12-badge--success">
                                                <ShieldCheck size={12} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                                                {__('excluded', 'forge12-security')}
                                            </span>
                                        ) : (
                                            <button
                                                className="f12-btn f12-btn--small"
                                                disabled={busy === row.path}
                                                onClick={() => exclude(row.path, 'finding')}
                                            >
                                                <FolderMinus size={13} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                                                {__('Stop judging this', 'forge12-security')}
                                            </button>
                                        )}
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                )}
            </Card>

            <Card title={__('Places that usually hold generated code', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {__('Suggestions, not defaults. Tick one only if you use that plugin — an excluded directory is one nothing looks at, including the checks that would have found something planted there.', 'forge12-security')}
                </p>
                <table className="f12-table">
                    <tbody>
                        {presets.map((preset) => (
                            <tr key={preset.id}>
                                <td style={{ width: 40 }}>
                                    <input
                                        type="checkbox"
                                        checked={!!preset.enabled}
                                        disabled={busy === preset.path}
                                        onChange={(e) => (e.target.checked
                                            ? exclude(preset.path, 'preset')
                                            : drop(preset.path))}
                                    />
                                </td>
                                <td>
                                    <strong>{preset.label}</strong>
                                    <div><code style={{ fontSize: 12 }}>{preset.path}</code></div>
                                </td>
                                <td className="f12-text-secondary">{preset.detail}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </Card>

            <Card title={__('Your list', 'forge12-security')}>
                {entries.length === 0 ? (
                    <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                        {__('Empty. Add a path below, or take one from the places above.', 'forge12-security')}
                    </p>
                ) : (
                    <table className="f12-table">
                        <thead>
                            <tr>
                                <th>{__('Path', 'forge12-security')}</th>
                                <th>{__('Added', 'forge12-security')}</th>
                                <th>{__('In force', 'forge12-security')}</th>
                                <th />
                            </tr>
                        </thead>
                        <tbody>
                            {entries.map((entry) => (
                                <tr key={entry.path}>
                                    <td>
                                        <code style={{ whiteSpace: 'nowrap' }}>{entry.path}</code>
                                        <div className="f12-text-secondary" style={{ fontSize: 12 }}>
                                            {nameOf(entry) ? `${nameOf(entry)} — ${sourceLabel(entry.source)}` : sourceLabel(entry.source)}
                                        </div>
                                    </td>
                                    <td className="f12-text-secondary">{entry.added ? formatStoredDate(entry.added) : '—'}</td>
                                    <td>
                                        <Toggle
                                            checked={!!entry.enabled}
                                            disabled={busy === entry.path}
                                            onChange={(v) => toggle(entry.path, v)}
                                        />
                                    </td>
                                    <td style={{ textAlign: 'right' }}>
                                        <button
                                            className="f12-btn f12-btn--small"
                                            disabled={busy === entry.path}
                                            onClick={() => drop(entry.path)}
                                            title={__('Remove', 'forge12-security')}
                                        >
                                            <Trash2 size={13} />
                                        </button>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                )}

                <p className="f12-text-secondary" style={{ marginBottom: 4, marginTop: 20 }}>
                    {__('A path relative to the site root, such as wp-content/uploads/cache/wpml. It matches anywhere it appears in a path, so a directory covers everything below it. Switching an entry off keeps it here for the next time you want to know whether it is what hides a finding.', 'forge12-security')}
                </p>
                <div style={{ display: 'flex', gap: 8 }}>
                    <input
                        type="text"
                        value={typed}
                        spellCheck={false}
                        placeholder="wp-content/uploads/cache/wpml"
                        onChange={(e) => setTyped(e.target.value)}
                        onKeyDown={(e) => { if (e.key === 'Enter') { addTyped(); } }}
                        style={{ flex: 1, fontFamily: "'JetBrains Mono', monospace", fontSize: 13 }}
                    />
                    <button className="f12-btn f12-btn--primary" disabled={typed.trim() === ''} onClick={addTyped}>
                        <Plus size={13} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                        {__('Add path', 'forge12-security')}
                    </button>
                </div>
            </Card>

            <Card title={__('Excluded whatever the list says', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {__('These are not decisions you can make, and they are here so that nobody has to read the source to find out why a directory is never reported.', 'forge12-security')}
                </p>
                <table className="f12-table">
                    <tbody>
                        {always.map((row) => (
                            <tr key={row.path}>
                                <td style={{ width: 24 }}><Lock size={13} className="f12-text-secondary" /></td>
                                <td>
                                    {/* The name first, the path under it. Two of these
                                        directories are called f12-security — the program
                                        and its working directory — and with only the paths
                                        shown they read as the same entry listed twice. */}
                                    <strong>{row.label}</strong>
                                    <div><code style={{ fontSize: 12, whiteSpace: 'nowrap' }}>{row.path}</code></div>
                                </td>
                                <td className="f12-text-secondary">{row.reason}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </Card>
        </div>
    );
};

export default Exclusions;

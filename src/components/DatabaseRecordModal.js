import { useState, useEffect, useMemo } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Modal from './Modal';
import { showToast } from './Toast';
import useApi from '../hooks/useApi';
import { getSection } from '../utils/extensions';

/**
 * The whole record a database finding is about.
 *
 * A finding carries a sixty-character excerpt. The value a scan objected to can
 * be a page of code, and judging it from the excerpt is guessing — so this opens
 * the record itself, points at the passage the scan matched, and lets an
 * administrator replace the value or remove the record. Every change keeps the
 * previous value, and a serialized value cannot be saved in a form that no
 * longer unserializes.
 */
const DatabaseRecordModal = ({ finding, onClose, onChanged }) => {
    const { get, post } = useApi();
    const [record, setRecord] = useState(null);
    const [error, setError] = useState('');
    const [mode, setMode] = useState('view');
    const [draft, setDraft] = useState('');
    const [wrap, setWrap] = useState(true);
    const [busy, setBusy] = useState(false);
    const [confirm, setConfirm] = useState(null);

    useEffect(() => {
        if (!finding) return undefined;
        let cancelled = false;
        setRecord(null);
        setError('');
        setMode('view');

        get(`/scanner/database/${finding.id}/record`)
            .then((data) => { if (!cancelled) { setRecord(data); setDraft(data.value || ''); } })
            .catch((err) => { if (!cancelled) setError(err?.message || __('This record could not be read.', 'forge12-security')); });

        return () => { cancelled = true; };
    }, [finding?.id]);

    // The value cut into plain and marked pieces, so the passage the scan matched can be seen in place.
    const pieces = useMemo(() => {
        if (!record) return [];
        const value = record.value || '';
        const out = [];
        let at = 0;
        (record.marks || []).forEach(([start, length]) => {
            if (start < at) return;
            if (start > at) out.push({ text: value.slice(at, start), marked: false });
            out.push({ text: value.slice(start, start + length), marked: true });
            at = start + length;
        });
        if (at < value.length) out.push({ text: value.slice(at), marked: false });
        return out;
    }, [record]);

    if (!finding) return null;

    const copy = async () => {
        try {
            await navigator.clipboard.writeText(record?.value || '');
            showToast(__('Copied.', 'forge12-security'));
        } catch (e) {
            showToast(__('Could not copy. Select the text and copy it by hand.', 'forge12-security'), 'warning');
        }
    };

    const save = async () => {
        setBusy(true);
        try {
            const res = await post(`/scanner/database/${finding.id}/record`, { value: draft });
            showToast(res?.message || __('The record was saved.', 'forge12-security'));
            onChanged && onChanged();
            onClose();
        } catch (err) {
            showToast(err?.message || __('The record could not be saved.', 'forge12-security'), 'error');
        } finally {
            setBusy(false);
        }
    };

    const remove = async () => {
        setBusy(true);
        try {
            const res = await post(`/scanner/database/${finding.id}/remove`);
            showToast(res?.message || __('The record was removed.', 'forge12-security'));
            onChanged && onChanged();
            onClose();
        } catch (err) {
            showToast(err?.message || __('The record could not be removed.', 'forge12-security'), 'error');
        } finally {
            setBusy(false);
            setConfirm(null);
        }
    };

    // Putting the row back from a restore point is part of Forge12 Security Pro.
    // Without it the slot stays empty: no button, greyed out or otherwise.
    const RestoreAction = getSection('scanner', 'db_restore_action');
    const restored = () => {
        onChanged && onChanged();
        onClose();
    };

    const trash = finding.remove_label === 'trash';
    const removeLabel = trash ? __('Move to trash', 'forge12-security') : __('Delete record', 'forge12-security');
    const removeQuestion = trash
        ? __('Move this record to the trash? It can be restored from there.', 'forge12-security')
        : __('Delete this record? The previous value is kept in the plugin, but whatever uses this option stops getting it.', 'forge12-security');

    const footer = (
        <div className="f12-btn-group" style={{ width: '100%', justifyContent: 'space-between' }}>
            <div className="f12-btn-group">
                {mode === 'view' && record && finding.can_edit && !record.truncated && (
                    <button className="f12-btn" onClick={() => setMode('edit')}>{__('Edit value', 'forge12-security')}</button>
                )}
                {mode === 'edit' && (
                    <>
                        <button className="f12-btn f12-btn--primary" disabled={busy} onClick={save}>
                            {busy && <span className="f12-spinner" />}{__('Save', 'forge12-security')}
                        </button>
                        <button className="f12-btn" disabled={busy} onClick={() => { setMode('view'); setDraft(record.value || ''); }}>{__('Cancel', 'forge12-security')}</button>
                    </>
                )}
                {/* Only once the value is on screen: removing a record nobody has looked at yet is exactly the click this must not invite. */}
                {mode === 'view' && record && finding.can_remove && (
                    <button className="f12-btn f12-btn--danger" disabled={busy} onClick={() => setConfirm(true)}>{removeLabel}</button>
                )}
            </div>
            <button className="f12-btn" onClick={onClose}>{__('Close', 'forge12-security')}</button>
        </div>
    );

    return (
        <>
            <Modal
                isOpen
                onClose={() => !busy && onClose()}
                className="f12-modal--wide"
                title={record ? sprintf(__('Record: %s', 'forge12-security'), record.label) : __('Loading the record …', 'forge12-security')}
                actions={footer}
            >
                {error && <p className="f12-text-danger">{error}</p>}
                {!error && !record && <p className="f12-text-secondary"><span className="f12-spinner" /> {__('Loading the record …', 'forge12-security')}</p>}
                {record && (
                    <>
                        <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                            <code>{record.table}</code> · {sprintf(__('Record %d', 'forge12-security'), record.record_id)} · <code>{record.column}</code> · {sprintf(__('%s bytes', 'forge12-security'), Number(record.bytes).toLocaleString())}
                            {record.serialized ? ' · ' + __('serialized data', 'forge12-security') : ''}
                        </p>
                        {record.truncated && (
                            <p className="f12-text-danger">
                                {sprintf(__('The value is longer than %s characters. Only the beginning is shown, and it cannot be edited here.', 'forge12-security'), Number(record.max_bytes).toLocaleString())}
                            </p>
                        )}
                        {mode === 'view' && typeof RestoreAction === 'function' && (
                            <RestoreAction finding={finding} onDone={restored} />
                        )}
                        {mode === 'view' && (
                            <>
                                <div className="f12-btn-group" style={{ marginBottom: 8 }}>
                                    <button className="f12-btn f12-btn--small" onClick={copy}>{__('Copy', 'forge12-security')}</button>
                                    <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                                        <input type="checkbox" checked={wrap} onChange={(e) => setWrap(e.target.checked)} />
                                        {__('Wrap long lines', 'forge12-security')}
                                    </label>
                                </div>
                                {(record.marks || []).length > 0 && (
                                    <p className="f12-help-text" style={{ marginTop: 0 }}>
                                        {__('The highlighted part is what the scan objected to.', 'forge12-security')}
                                    </p>
                                )}
                                <pre
                                    style={{
                                        maxHeight: '55vh',
                                        overflow: 'auto',
                                        margin: 0,
                                        padding: 12,
                                        background: 'var(--f12-muted, #f4f4f5)',
                                        borderRadius: 6,
                                        fontSize: 12.5,
                                        lineHeight: 1.5,
                                        whiteSpace: wrap ? 'pre-wrap' : 'pre',
                                        wordBreak: wrap ? 'break-all' : 'normal',
                                        userSelect: 'text',
                                    }}
                                >
                                    {pieces.map((piece, i) => (piece.marked
                                        ? <mark key={i} style={{ background: '#fecaca', color: 'inherit', padding: '0 2px', borderRadius: 3 }}>{piece.text}</mark>
                                        : <span key={i}>{piece.text}</span>))}
                                </pre>
                            </>
                        )}
                        {mode === 'edit' && (
                            <>
                                <p className="f12-help-text" style={{ marginTop: 0 }}>
                                    {record.serialized
                                        ? __('This value is serialized data: the numbers in it count characters. Change them along with the text, or the value no longer reads. The plugin refuses to save a value that does not unserialize. The previous value is kept.', 'forge12-security')
                                        : __('Remove the part that does not belong, and save. The previous value is kept.', 'forge12-security')}
                                </p>
                                <textarea
                                    value={draft}
                                    onChange={(e) => setDraft(e.target.value)}
                                    spellCheck={false}
                                    style={{ width: '100%', minHeight: '45vh', fontFamily: 'monospace', fontSize: 12.5, lineHeight: 1.5 }}
                                />
                            </>
                        )}
                    </>
                )}
            </Modal>
            <Modal
                isOpen={!!confirm}
                onClose={() => !busy && setConfirm(null)}
                title={removeLabel}
                actions={(
                    <>
                        <button className="f12-btn f12-btn--danger" disabled={busy} onClick={remove}>{busy && <span className="f12-spinner" />}{removeLabel}</button>
                        <button className="f12-btn" disabled={busy} onClick={() => setConfirm(null)}>{__('Cancel', 'forge12-security')}</button>
                    </>
                )}
            >
                <p>{removeQuestion}</p>
            </Modal>
        </>
    );
};

export default DatabaseRecordModal;

import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf, _n } from '@wordpress/i18n';
import Card from './Card';
import StatusBadge from './StatusBadge';
import useApi from '../hooks/useApi';
import { PackageCheck } from 'lucide-react';

/**
 * Did the last update deliver what its author published?
 *
 * Three verdicts and they must not blur together. "Clean" means every shipped
 * file matched. "Changed" means one did not. "Could not be checked" means
 * WordPress.org publishes nothing for this plugin — which is the case for every
 * premium plugin, and saying "clean" about those would be the most damaging
 * thing this screen could do.
 */
const VERDICTS = {
    clean: {
        status: 'verified',
        label: __('Matches', 'forge12-security'),
        note: __('Every file is what WordPress.org published.', 'forge12-security'),
    },
    changed: {
        status: 'blocked',
        label: __('Does not match', 'forge12-security'),
        note: __('At least one file differs from what was published.', 'forge12-security'),
    },
    unverifiable: {
        status: 'unknown',
        label: __('Could not be checked', 'forge12-security'),
        note: __('No checksums are published for this plugin, so there is nothing to compare against. This is normal for paid plugins and is not a finding.', 'forge12-security'),
    },
    incomplete: {
        status: 'warning',
        label: __('Not fully checked', 'forge12-security'),
        note: __('The check ran out of time before it covered every file.', 'forge12-security'),
    },
};

const UpdateGuard = () => {
    const { get } = useApi();
    const [data, setData] = useState(null);

    const load = useCallback(async () => {
        try {
            setData(await get('/scanner/update-guard'));
        } catch {
            setData({ items: [], enabled: false, at: 0 });
        }
    }, [get]);

    useEffect(() => { load(); }, [load]);

    const items = data?.items || [];

    return (
        <Card
            title={__('The last update, checked', 'forge12-security')}
            icon={<PackageCheck size={18} />}
        >
            <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                {__('After a plugin updates, its files are compared with the checksums WordPress.org publishes for that exact version. An update is an event worth checking, not a promise.', 'forge12-security')}
            </p>

            {data && !data.enabled && (
                <p className="f12-notice f12-notice--warning">
                    {__('This is switched off, so updates are not being checked.', 'forge12-security')}
                </p>
            )}

            {data && items.length === 0 && (
                <p className="f12-text-secondary">
                    {__('Nothing has been updated since this was switched on. The check runs by itself the next time a plugin updates.', 'forge12-security')}
                </p>
            )}

            {items.map((item) => {
                const verdict = VERDICTS[item.verdict] || VERDICTS.unverifiable;
                const files = [
                    ...item.changed.map((f) => ({ f, why: __('differs', 'forge12-security') })),
                    ...item.missing.map((f) => ({ f, why: __('is gone', 'forge12-security') })),
                    ...item.extra_code.map((f) => ({ f, why: __('was not published and runs code', 'forge12-security') })),
                ];

                return (
                    <div key={item.plugin} className="f12-finding" style={{ marginBottom: 18 }}>
                        <div style={{ display: 'flex', gap: 10, alignItems: 'baseline', flexWrap: 'wrap' }}>
                            <strong>{item.plugin}</strong>
                            <span className="f12-text-secondary f12-mono">{item.version}</span>
                            <StatusBadge status={verdict.status} label={verdict.label} />
                        </div>

                        <p className="f12-text-secondary" style={{ margin: '6px 0 0' }}>
                            {verdict.note}
                            {item.checked > 0 && ' ' + sprintf(
                                /* translators: %d: number of files */
                                _n('%d file was compared.', '%d files were compared.', item.checked, 'forge12-security'),
                                item.checked
                            )}
                            {item.extra > 0 && ' ' + sprintf(
                                /* translators: %d: number of files */
                                _n('%d further file is present that was not published — normal, plugins write into their own folders.', '%d further files are present that were not published — normal, plugins write into their own folders.', item.extra, 'forge12-security'),
                                item.extra
                            )}
                        </p>

                        {files.length > 0 && (
                            <ul className="f12-mono" style={{ margin: '10px 0 0', fontSize: 13 }}>
                                {files.slice(0, 20).map(({ f, why }) => (
                                    <li key={f}>{f} — <span className="f12-text-secondary">{why}</span></li>
                                ))}
                                {files.length > 20 && (
                                    <li className="f12-text-secondary">
                                        {sprintf(
                                            /* translators: %d: number of further files */
                                            __('… and %d more. The full list is in the findings export.', 'forge12-security'),
                                            files.length - 20
                                        )}
                                    </li>
                                )}
                            </ul>
                        )}
                    </div>
                );
            })}
        </Card>
    );
};

export default UpdateGuard;

import { useMemo } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { computeDiff } from '../utils/diff';

const DiffView = ({ oldContent, newContent, oldTitle, newTitle }) => {
    const diff = useMemo(() => computeDiff(oldContent, newContent), [oldContent, newContent]);

    const stats = useMemo(() => {
        let added = 0, removed = 0;
        diff.forEach((d) => {
            if (d.type === 'added') added++;
            if (d.type === 'removed') removed++;
        });
        return { added, removed };
    }, [diff]);

    // Build line numbers for old/new sides
    let oldLineNum = 0;
    let newLineNum = 0;

    return (
        <div className="f12-diff">
            <div className="f12-diff__header">
                <span className="f12-diff__title-old">{oldTitle || __('Original', 'forge12-security')}</span>
                <span className="f12-diff__title-new">{newTitle || __('Current', 'forge12-security')}</span>
                <span className="f12-diff__stats">
                    {stats.added > 0 && <span className="f12-diff__stat f12-diff__stat--added">+{stats.added}</span>}
                    {stats.removed > 0 && <span className="f12-diff__stat f12-diff__stat--removed">-{stats.removed}</span>}
                    {stats.added === 0 && stats.removed === 0 && <span className="f12-diff__stat">{__('Identical', 'forge12-security')}</span>}
                </span>
            </div>
            <div className="f12-diff__body">
                <table className="f12-diff__table">
                    <tbody>
                        {diff.map((entry, i) => {
                            if (entry.type === 'equal') {
                                oldLineNum++;
                                newLineNum++;
                            } else if (entry.type === 'removed') {
                                oldLineNum++;
                            } else {
                                newLineNum++;
                            }

                            const rowClass = entry.type === 'added'
                                ? 'f12-diff__row--added'
                                : entry.type === 'removed'
                                    ? 'f12-diff__row--removed'
                                    : '';

                            return (
                                <tr key={i} className={`f12-diff__row ${rowClass}`}>
                                    <td className="f12-diff__gutter">
                                        {entry.type !== 'added' ? oldLineNum : ''}
                                    </td>
                                    <td className="f12-diff__gutter">
                                        {entry.type !== 'removed' ? newLineNum : ''}
                                    </td>
                                    <td className="f12-diff__marker">
                                        {entry.type === 'added' ? '+' : entry.type === 'removed' ? '-' : ' '}
                                    </td>
                                    <td className="f12-diff__line">
                                        <code>{entry.line || '\u00A0'}</code>
                                    </td>
                                </tr>
                            );
                        })}
                    </tbody>
                </table>
            </div>
        </div>
    );
};

export default DiffView;

import { __ } from '@wordpress/i18n';

const SkeletonRow = ({ columns }) => (
    <tr className="f12-table__skeleton-row">
        {columns.map((col) => (
            <td key={col.key}>
                <span className="f12-skeleton" style={col.width ? { width: col.width } : {}} />
            </td>
        ))}
    </tr>
);

const DataTable = ({ columns, data, total = 0, page = 1, perPage = 20, onPageChange, emptyMessage, loading = false, skeletonRows = 5 }) => {
    const totalPages = Math.ceil(total / perPage);

    return (
        <div className="f12-table-wrap">
            <table className="f12-table">
                <thead>
                    <tr>
                        {columns.map((col) => (
                            <th key={col.key} style={col.width ? { width: col.width } : {}}>
                                {col.headerRender ? col.headerRender() : col.label}
                            </th>
                        ))}
                    </tr>
                </thead>
                <tbody>
                    {loading ? (
                        Array.from({ length: skeletonRows }).map((_, i) => (
                            <SkeletonRow key={i} columns={columns} />
                        ))
                    ) : data.length === 0 ? (
                        <tr>
                            <td colSpan={columns.length} className="f12-table__empty">
                                {emptyMessage || __('No data found.', 'forge12-security')}
                            </td>
                        </tr>
                    ) : (
                        data.map((row, i) => (
                            <tr key={row.id || i}>
                                {columns.map((col) => (
                                    <td key={col.key}>
                                        {col.render ? col.render(row[col.key], row) : row[col.key]}
                                    </td>
                                ))}
                            </tr>
                        ))
                    )}
                </tbody>
            </table>

            {!loading && totalPages > 1 && (
                <div className="f12-table__pagination">
                    <button
                        className="f12-btn f12-btn--small"
                        disabled={page <= 1}
                        onClick={() => onPageChange && onPageChange(page - 1)}
                    >
                        {__('Previous', 'forge12-security')}
                    </button>
                    <span className="f12-table__page-info">
                        {__('Page', 'forge12-security')} {page} {__('of', 'forge12-security')} {totalPages}
                    </span>
                    <button
                        className="f12-btn f12-btn--small"
                        disabled={page >= totalPages}
                        onClick={() => onPageChange && onPageChange(page + 1)}
                    >
                        {__('Next', 'forge12-security')}
                    </button>
                </div>
            )}
        </div>
    );
};

export default DataTable;

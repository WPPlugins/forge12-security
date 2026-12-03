import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, _n, sprintf } from '@wordpress/i18n';
import Card from './Card';
import DataTable from './DataTable';
import useApi from '../hooks/useApi';
import { formatStoredDate } from '../utils/datetime';

/**
 * Only an http(s) or site-relative address goes into an href. The server sends
 * get_edit_user_link(), so this is a guard, not a filter that expects to bite.
 *
 * @param {*} url The profile address from the response.
 * @return {boolean} Whether it may be linked.
 */
const isSafeLink = (url) => typeof url === 'string' && /^(https?:\/\/|\/(?!\/))/i.test(url);

/**
 * Every application password on this site, read-only.
 *
 * WordPress shows these one profile at a time. A password somebody created on
 * an administrator account keeps a door open past the login form, so the list
 * shows them all in one place. Revoking stays where WordPress does it, in the
 * user's profile; this card only links there and changes nothing.
 *
 * Field names follow GET /hardening/application-passwords exactly.
 */
const PER_PAGE = 25;

/**
 * @param {Object} props            Component props.
 * @param {number} props.refreshKey Raised by the page after a saved change that decides `available`; the card then reloads.
 */
const AppPasswords = ({ refreshKey = 0 }) => {
    const { get } = useApi();
    const [data, setData] = useState({ available: true, stale_days: 90, truncated: false, max_items: 0, items: [] });
    const [loading, setLoading] = useState(true);
    const [failed, setFailed] = useState(false);
    const [page, setPage] = useState(1);

    const load = useCallback(async () => {
        setLoading(true);
        setFailed(false);
        try {
            const result = await get('/hardening/application-passwords');
            setData({
                available: result?.available !== false,
                stale_days: parseInt(result?.stale_days, 10) || 90,
                truncated: !!result?.truncated,
                max_items: parseInt(result?.max_items, 10) || 0,
                items: Array.isArray(result?.items) ? result.items : [],
            });
            setPage(1);
        } catch (err) {
            setFailed(true);
        } finally {
            setLoading(false);
        }
    }, [get]);

    useEffect(() => { load(); }, [load, refreshKey]);

    const total = data.items.length;
    const adminCount = data.items.filter((item) => item.is_admin).length;
    const staleCount = data.items.filter((item) => item.stale).length;
    const pageItems = data.items.slice((page - 1) * PER_PAGE, page * PER_PAGE);

    const staleLabel = sprintf(
        /* translators: %d: number of days */
        _n('unused for over %d day', 'unused for over %d days', data.stale_days, 'forge12-security'),
        data.stale_days
    );

    const columns = [
        {
            key: 'user_login',
            label: __('User', 'forge12-security'),
            render: (v, row) => (
                <div>
                    <strong>{v}</strong>
                    {isSafeLink(row.profile_url) && (
                        <div style={{ fontSize: 12, marginTop: 2 }}>
                            <a href={row.profile_url}>
                                {__('Open profile', 'forge12-security')}
                                <span className="screen-reader-text">
                                    {' '}
                                    {sprintf(
                                        /* translators: %s: user login name */
                                        __('of %s', 'forge12-security'),
                                        v
                                    )}
                                </span>
                            </a>
                        </div>
                    )}
                </div>
            ),
        },
        {
            key: 'display_role',
            label: __('Role', 'forge12-security'),
            render: (v, row) => (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, alignItems: 'center' }}>
                    <span>{v || '—'}</span>
                    {row.is_admin && (
                        <span className={`f12-badge ${row.stale ? 'f12-badge--warning' : 'f12-badge--info'}`}>
                            {__('Administrator', 'forge12-security')}
                        </span>
                    )}
                </div>
            ),
        },
        { key: 'name', label: __('Name', 'forge12-security'), render: (v) => v || '—' },
        {
            key: 'created',
            label: __('Created', 'forge12-security'),
            render: (v) => formatStoredDate(v),
        },
        {
            key: 'last_used',
            label: __('Last used', 'forge12-security'),
            render: (v, row) => (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, alignItems: 'center' }}>
                    <span>{formatStoredDate(v, __('never', 'forge12-security'))}</span>
                    {row.stale && (
                        <span className="f12-badge f12-badge--warning">{staleLabel}</span>
                    )}
                </div>
            ),
        },
        {
            key: 'last_ip_masked',
            label: __('IP (shortened)', 'forge12-security'),
            render: (v) => (v ? <code>{v}</code> : '—'),
        },
    ];

    return (
        <Card title={__('Application Passwords', 'forge12-security')}>
            <p className="f12-help-text" style={{ marginBottom: 16 }}>
                {__('Application passwords let programs sign in through the REST API or XML-RPC. They never pass the login form, so two-factor authentication does not apply to them. To revoke one, open the user\'s profile.', 'forge12-security')}
            </p>

            {/* One live region for every state; no role="alert"/"status" inside
                it, or a screen reader announces the same sentence twice. */}
            <div aria-live="polite">
                {!loading && !failed && total > 0 && (
                    <p className="f12-help-text" style={{ marginBottom: 16 }}>
                        <strong>
                            {sprintf(
                                /* translators: %d: number of application passwords listed */
                                _n('%d application password', '%d application passwords', total, 'forge12-security'),
                                total
                            )}
                        </strong>
                        {' · '}
                        {sprintf(
                            /* translators: %d: number of application passwords on administrator accounts */
                            _n('%d on an administrator account', '%d on administrator accounts', adminCount, 'forge12-security'),
                            adminCount
                        )}
                        {' · '}
                        {sprintf(
                            /* translators: 1: number of unused application passwords, 2: number of days */
                            _n('%1$d password unused for over %2$d days', '%1$d passwords unused for over %2$d days', staleCount, 'forge12-security'),
                            staleCount,
                            data.stale_days
                        )}
                    </p>
                )}
                {!loading && failed && (
                    <p className="f12-notice f12-notice--danger" style={{ marginBottom: 16 }}>
                        <span style={{ flex: '1 1 320px' }}>
                            {__('The list of application passwords could not be loaded.', 'forge12-security')}
                        </span>
                        <button type="button" className="f12-btn f12-btn--small" onClick={load}>
                            {__('Try again', 'forge12-security')}
                        </button>
                    </p>
                )}
                {!loading && !failed && !data.available && (
                    <p className="f12-notice f12-notice--warning" style={{ marginBottom: 16 }}>
                        {__('Application passwords are switched off. The entries below become valid again when they are switched on.', 'forge12-security')}
                    </p>
                )}
                {!loading && !failed && data.truncated && (
                    <p className="f12-notice f12-notice--warning" style={{ marginBottom: 16 }}>
                        {data.max_items > 0
                            ? sprintf(
                                /* translators: %d: the most entries the list shows */
                                _n('Not every application password is listed: the list stops after %d entry. The rest are in the user profiles.', 'Not every application password is listed: the list stops after %d entries. The rest are in the user profiles.', data.max_items, 'forge12-security'),
                                data.max_items
                            )
                            : __('Not every application password is listed: the list stops at a fixed number of entries. The rest are in the user profiles.', 'forge12-security')}
                    </p>
                )}
            </div>

            {!failed && (
                <DataTable
                    columns={columns}
                    data={pageItems}
                    total={total}
                    page={page}
                    perPage={PER_PAGE}
                    onPageChange={setPage}
                    loading={loading}
                    skeletonRows={2}
                    emptyMessage={__('No user on this site has an application password.', 'forge12-security')}
                />
            )}
        </Card>
    );
};

export default AppPasswords;

import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Card from './Card';
import StatusBadge from './StatusBadge';
import useApi from '../hooks/useApi';
import { formatStoredDate } from '../utils/datetime';
import { AlertTriangle, RefreshCw } from 'lucide-react';

/**
 * What the verdicts of one bot add up to. "Could not check" is never shown as
 * forged, and never as verified: one unchecked request turns "verified" into
 * "partly not checkable".
 */
const STATUS = {
    verified: { status: 'verified', label: __('Verified', 'forge12-security') },
    forged: { status: 'blocked', label: __('Forged', 'forge12-security') },
    mixed: { status: 'warning', label: __('Genuine and forged', 'forge12-security') },
    partly_unverifiable: { status: 'info', label: __('Partly not checkable', 'forge12-security') },
    unknown: { status: 'unknown', label: __('Not checked', 'forge12-security') },
};

const PERIODS = [7, 30];

/**
 * Requests per claimed crawler, with what the bot check found out about them.
 *
 * Counted by the bot check itself, so the table only fills while that check is
 * switched on — the card says so instead of showing an empty table as if no
 * crawler had come.
 */
const BotStatistics = () => {
    const { get } = useApi();
    const [days, setDays] = useState(7);
    const [data, setData] = useState(null);
    const [failed, setFailed] = useState(false);
    const [loading, setLoading] = useState(true);

    const load = useCallback(async () => {
        setLoading(true);
        setFailed(false);
        try {
            setData(await get('/firewall/bot-stats', { days }));
        } catch (e) {
            setFailed(true);
        } finally {
            setLoading(false);
        }
    }, [get, days]);

    useEffect(() => {
        load();
    }, [load]);

    const bots = data?.bots || [];

    return (
        <Card title={__('Bots seen', 'forge12-security')}>
            <p className="f12-help-text" style={{ marginBottom: 16 }}>
                {__('Every request that calls itself a known crawler, per name, and what the check above found out: verified from the vendor\'s own addresses or reverse DNS, proven false, or not checkable. Only names and counters are kept, no addresses.', 'forge12-security')}
            </p>

            <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 16, flexWrap: 'wrap' }}>
                <label htmlFor="f12-bot-stats-days">{__('Period', 'forge12-security')}</label>
                <select
                    id="f12-bot-stats-days"
                    value={days}
                    onChange={(e) => setDays(parseInt(e.target.value, 10))}
                >
                    {PERIODS.map((d) => (
                        <option key={d} value={d}>
                            {sprintf(
                                /* translators: %d: number of days */
                                __('Last %d days', 'forge12-security'),
                                d
                            )}
                        </option>
                    ))}
                </select>
                <button className="f12-btn f12-btn--small" disabled={loading} onClick={load}>
                    {loading ? <span className="f12-spinner" /> : <RefreshCw size={14} />}{' '}
                    {__('Reload', 'forge12-security')}
                </button>
            </div>

            {data && !data.counting && (
                <div className="f12-notice f12-notice--warning" role="status" style={{ marginBottom: 16 }}>
                    <AlertTriangle size={14} style={{ verticalAlign: 'text-bottom' }} />{' '}
                    {__('Nothing is being counted: the statistics come from the bot check, and "Check crawlers that claim a known name" above is switched off. Earlier counts stay visible until they expire.', 'forge12-security')}
                </div>
            )}

            {failed && (
                <div className="f12-notice f12-notice--danger" role="alert" style={{ marginBottom: 16 }}>
                    {__('The bot statistics could not be loaded.', 'forge12-security')}{' '}
                    <button className="f12-btn f12-btn--small" onClick={load}>
                        {__('Try again', 'forge12-security')}
                    </button>
                </div>
            )}

            {!failed && data && bots.length === 0 && (
                <p className="f12-text-secondary">
                    {data.counting
                        ? __('No request that called itself a known crawler in this period.', 'forge12-security')
                        : __('No counts in this period.', 'forge12-security')}
                </p>
            )}

            {!failed && bots.length > 0 && (
                <div className="f12-table-wrap">
                    <table className="f12-table">
                        <thead>
                            <tr>
                                <th>{__('Bot', 'forge12-security')}</th>
                                <th style={{ width: 100 }}>{__('Requests', 'forge12-security')}</th>
                                <th style={{ width: 140 }}>{__('Challenged', 'forge12-security')}</th>
                                <th style={{ width: 200 }}>{__('Last seen', 'forge12-security')}</th>
                                <th style={{ width: 220 }}>{__('Check', 'forge12-security')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {bots.map((bot) => {
                                const meta = STATUS[bot.status] || STATUS.unknown;

                                return (
                                    <tr key={bot.name}>
                                        <td>
                                            <strong>{bot.name}</strong>
                                            {bot.vendor && (
                                                <div className="f12-text-secondary">{bot.vendor}</div>
                                            )}
                                        </td>
                                        <td>{bot.estimated ? '≈ ' : ''}{bot.requests}</td>
                                        <td>{bot.estimated ? '≈ ' : ''}{bot.challenged}</td>
                                        <td>{formatStoredDate(bot.last_seen)}</td>
                                        <td>
                                            <StatusBadge status={meta.status} label={meta.label} />
                                            <div className="f12-text-secondary" style={{ marginTop: 4 }}>
                                                {sprintf(
                                                    /* translators: 1: verified requests, 2: forged requests, 3: requests that could not be checked */
                                                    __('%1$d verified, %2$d forged, %3$d not checkable', 'forge12-security'),
                                                    bot.verified,
                                                    bot.forged,
                                                    bot.unverifiable
                                                )}
                                            </div>
                                        </td>
                                    </tr>
                                );
                            })}
                        </tbody>
                    </table>
                </div>
            )}

            {data && data.estimated && (
                <p className="f12-help-text" style={{ marginTop: 12 }}>
                    {sprintf(
                        /* translators: %d: one request in this many is counted */
                        __('Numbers marked ≈ are estimated: without a persistent object cache only one request in %d is written to the database and counted for all of them, to keep bot traffic cheap. With Redis or Memcached the counts are exact.', 'forge12-security'),
                        data.sample_rate
                    )}
                </p>
            )}

            {data && (
                <p className="f12-help-text" style={{ marginTop: 12 }}>
                    {sprintf(
                        /* translators: %d: number of days the counts are kept */
                        __('"Challenged" counts requests answered with the challenge page, which only happens while "Challenge claims that were proven false" is on. Counts are kept for %d days.', 'forge12-security'),
                        data.retention_days
                    )}
                </p>
            )}
        </Card>
    );
};

export default BotStatistics;

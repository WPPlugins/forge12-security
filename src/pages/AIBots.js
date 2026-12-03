import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Card from '../components/Card';
import { BotVerificationSummary } from '../components/BotVerification';
import Skeleton from '../components/Skeleton';
import { showToast } from '../components/Toast';
import useApi from '../hooks/useApi';
import { getSection } from '../utils/extensions';
import { Bot, ShieldOff, Eye, Check } from 'lucide-react';

// These are label colours, not decoration: the lighter tones measured
// between 2.6 and 3.6:1 against the card. Same hues, readable.
const TYPE_META = {
    training: {
        label: __('Model training', 'forge12-security'),
        hint: __('Collects your content to train or fine-tune AI models.', 'forge12-security'),
        color: 'hsl(0, 72%, 40%)',
    },
    assistant: {
        label: __('Assistant fetch', 'forge12-security'),
        hint: __('Fetches a page because someone asked an AI assistant about it.', 'forge12-security'),
        color: 'hsl(217, 75%, 40%)',
    },
    search: {
        label: __('AI search index', 'forge12-security'),
        hint: __('Indexes your content for an AI-powered search or answer engine.', 'forge12-security'),
        color: 'hsl(160, 84%, 26%)',
    },
    unknown: {
        label: __('Unclassified', 'forge12-security'),
        hint: __('Identifies as an AI agent but does not document its purpose.', 'forge12-security'),
        color: 'hsl(215, 25%, 38%)',
    },
};

const DECISIONS = [
    { key: 'allow', label: __('Allow', 'forge12-security'), icon: Check },
    { key: 'monitor', label: __('Watch', 'forge12-security'), icon: Eye },
    { key: 'block', label: __('Block', 'forge12-security'), icon: ShieldOff },
];

const typeMeta = (type) => TYPE_META[type] || TYPE_META.unknown;

/**
 * Three-way decision control.
 *
 * Part of the free plugin. It is only disabled while a decision is being
 * saved, so the tooltip stays the decision's own name.
 */
const DecisionPicker = ({ value, onChange, disabled }) => (
    <div className="f12-btn-group" role="group">
        {DECISIONS.map(({ key, label, icon: Icon }) => (
            <button
                key={key}
                type="button"
                className={`f12-btn f12-btn--small ${value === key ? 'f12-btn--primary' : ''}`}
                onClick={() => !disabled && onChange(key)}
                disabled={disabled}
                aria-pressed={value === key}
                title={label}
            >
                {Icon && <Icon size={14} />} {label}
            </button>
        ))}
    </div>
);

const AIBots = () => {
    const { get, post } = useApi();
    const [loading, setLoading] = useState(true);
    const [overview, setOverview] = useState(null);
    const [catalog, setCatalog] = useState({ bots: [], types: {} });
    const [decisions, setDecisions] = useState({ bots: {}, types: {} });
    const [days, setDays] = useState(30);
    const [saving, setSaving] = useState(false);

    const canDecide = overview?.can_decide ?? false;

    const load = useCallback(async () => {
        setLoading(true);
        try {
            const [ov, cat, dec] = await Promise.all([
                get('/ai-bots/overview', { days }),
                get('/ai-bots/catalog'),
                get('/ai-bots/decisions'),
            ]);
            setOverview(ov);
            setCatalog(cat);
            setDecisions({ bots: dec.bots || {}, types: dec.types || {} });
        } catch (e) {
            showToast(__('Could not load AI crawler data.', 'forge12-security'), 'error');
        } finally {
            setLoading(false);
        }
    }, [days]);

    useEffect(() => {
        load();
    }, [load]);

    const persist = async (next) => {
        setDecisions(next);
        setSaving(true);
        try {
            await post('/ai-bots/decisions', next);
            showToast(__('AI crawler policy saved.', 'forge12-security'));
        } catch (e) {
            showToast(__('Could not save the policy.', 'forge12-security'), 'error');
            load();
        } finally {
            setSaving(false);
        }
    };

    const setTypeDecision = (type, decision) =>
        persist({ ...decisions, types: { ...decisions.types, [type]: decision } });

    const setBotDecision = (botId, decision) =>
        persist({ ...decisions, bots: { ...decisions.bots, [botId]: decision } });

    // Effective decision for a bot: its own overrides its category, category
    // overrides the default of merely watching.
    const effectiveFor = (bot) =>
        decisions.bots[bot.id] || decisions.types[bot.type] || 'monitor';

    const hitsByBot = {};
    (overview?.by_bot || []).forEach((row) => {
        hitsByBot[row.bot_id] = row;
    });

    if (loading) {
        return (
            <div>
                <div className="f12-page-header"><h2>{__('AI Crawlers', 'forge12-security')}</h2></div>
                <Skeleton rows={6} />
            </div>
        );
    }

    const seenBots = (catalog.bots || []).filter((b) => hitsByBot[b.id]);
    const unseenBots = (catalog.bots || []).filter((b) => !hitsByBot[b.id]);

    return (
        <div>
            <div className="f12-page-header">
                <h2>{__('AI Crawlers', 'forge12-security')}</h2>
                <div className="f12-page-header__actions">
                    <select value={days} onChange={(e) => setDays(parseInt(e.target.value, 10))}>
                        <option value={7}>{__('Last 7 days', 'forge12-security')}</option>
                        <option value={30}>{__('Last 30 days', 'forge12-security')}</option>
                        <option value={90}>{__('Last 90 days', 'forge12-security')}</option>
                    </select>
                    <button className="f12-btn f12-btn--small" onClick={load}>
                        {__('Refresh', 'forge12-security')}
                    </button>
                </div>
            </div>

            {!overview?.enabled && (
                <div className="f12-notice f12-notice--warning" style={{ marginBottom: 16 }}>
                    {__('AI crawler detection is switched off. Enable the module on the Dashboard to start recording.', 'forge12-security')}
                </div>
            )}

            <div className="f12-stats-row">
                <div className="f12-stat-card">
                    <span className="f12-stat-card__value">{overview?.totals?.hits ?? 0}</span>
                    <span className="f12-stat-card__label">{__('AI requests', 'forge12-security')}</span>
                </div>
                <div className="f12-stat-card">
                    <span className="f12-stat-card__value">{overview?.totals?.bots ?? 0}</span>
                    <span className="f12-stat-card__label">{__('Crawlers seen', 'forge12-security')}</span>
                </div>
                <div className="f12-stat-card f12-stat-card--danger">
                    <span className="f12-stat-card__value">{overview?.totals?.blocked ?? 0}</span>
                    <span className="f12-stat-card__label">{__('Blocked', 'forge12-security')}</span>
                </div>
            </div>

            <BotVerificationSummary />

            <Card title={__('By purpose', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {__('What the crawler intends to do with your content matters more than who operates it. Decide per category, then make exceptions for individual crawlers below.', 'forge12-security')}
                </p>
                <table className="f12-table">
                    <thead>
                        <tr>
                            <th>{__('Category', 'forge12-security')}</th>
                            <th>{__('Requests', 'forge12-security')}</th>
                            <th>{__('Crawlers', 'forge12-security')}</th>
                            <th>{__('Decision', 'forge12-security')}</th>
                        </tr>
                    </thead>
                    <tbody>
                        {Object.keys(TYPE_META).map((type) => {
                            const row = (overview?.by_type || []).find((r) => r.bot_type === type);
                            const meta = typeMeta(type);
                            return (
                                <tr key={type}>
                                    <td>
                                        <strong style={{ color: meta.color }}>{meta.label}</strong>
                                        <div className="f12-text-secondary" style={{ fontSize: 12 }}>{meta.hint}</div>
                                    </td>
                                    <td>{row?.hits ?? 0}</td>
                                    <td>{row?.bots ?? 0}</td>
                                    <td>
                                        <DecisionPicker
                                            value={decisions.types[type] || 'monitor'}
                                            onChange={(d) => setTypeDecision(type, d)}
                                            disabled={saving}
                                        />
                                    </td>
                                </tr>
                            );
                        })}
                    </tbody>
                </table>
            </Card>

            <Card title={__('Crawlers seen on this site', 'forge12-security')}>
                {seenBots.length === 0 ? (
                    <p className="f12-text-secondary">
                        {__('No AI crawler has requested a page in this period.', 'forge12-security')}
                    </p>
                ) : (
                    <table className="f12-table">
                        <thead>
                            <tr>
                                <th>{__('Crawler', 'forge12-security')}</th>
                                <th>{__('Category', 'forge12-security')}</th>
                                <th>{__('Requests', 'forge12-security')}</th>
                                <th>{__('Blocked', 'forge12-security')}</th>
                                <th>{__('Last seen', 'forge12-security')}</th>
                                <th>{__('Decision', 'forge12-security')}</th>
                            </tr>
                        </thead>
                        <tbody>
                            {seenBots.map((bot) => {
                                const row = hitsByBot[bot.id];
                                const meta = typeMeta(bot.type);
                                return (
                                    <tr key={bot.id}>
                                        <td>
                                            <Bot size={14} style={{ verticalAlign: 'middle', marginRight: 6 }} />
                                            <strong>{bot.name}</strong>
                                            {bot.vendor && (
                                                <div className="f12-text-secondary" style={{ fontSize: 12 }}>{bot.vendor}</div>
                                            )}
                                        </td>
                                        <td><span style={{ color: meta.color }}>{meta.label}</span></td>
                                        <td>{row.hits}</td>
                                        <td>{row.blocked}</td>
                                        <td>{row.last_seen}</td>
                                        <td>
                                            <DecisionPicker
                                                value={effectiveFor(bot)}
                                                onChange={(d) => setBotDecision(bot.id, d)}
                                                disabled={saving}
                                            />
                                        </td>
                                    </tr>
                                );
                            })}
                        </tbody>
                    </table>
                )}
            </Card>

            <Card title={__('Known crawlers not seen yet', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {sprintf(
                        /* translators: %d: number of crawlers */
                        __('%d further crawlers are recognised. You can decide about them before they ever show up.', 'forge12-security'),
                        unseenBots.length
                    )}
                </p>
                <table className="f12-table">
                    <tbody>
                        {unseenBots.map((bot) => (
                            <tr key={bot.id}>
                                <td>
                                    <strong>{bot.name}</strong>
                                    {bot.vendor && <span className="f12-text-secondary"> — {bot.vendor}</span>}
                                </td>
                                <td><span style={{ color: typeMeta(bot.type).color }}>{typeMeta(bot.type).label}</span></td>
                                <td>
                                    <DecisionPicker
                                        value={effectiveFor(bot)}
                                        onChange={(d) => setBotDecision(bot.id, d)}
                                        disabled={saving}
                                    />
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </Card>

            {(() => {
                // Crawlers this site names itself are provided by the Pro
                // plugin through the section registry; nothing renders on the
                // free tier. It sits last because it is the answer to "the
                // agent I am looking for is not in either list above", which is
                // a question the reader only has once both lists have failed
                // them. Reloading is handed over so a new entry appears in
                // those lists straight away, with a decision to set.
                const CustomCrawlers = getSection('ai_bots', 'custom');
                return CustomCrawlers
                    ? <CustomCrawlers types={catalog.types || {}} canDecide={canDecide} onChange={load} />
                    : null;
            })()}
        </div>
    );
};

export default AIBots;

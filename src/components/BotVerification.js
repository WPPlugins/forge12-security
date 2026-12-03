import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Card from './Card';
import Toggle from './Toggle';
import StatusBadge from './StatusBadge';
import { showToast } from './Toast';
import useApi from '../hooks/useApi';
import useSettings from '../hooks/useSettings';
import { ShieldCheck, RefreshCw, AlertTriangle } from 'lucide-react';

/**
 * Why a claim came out the way it did, in words an operator can act on.
 */
const REASONS = {
    in_published_range: __('The address is in the list the vendor publishes.', 'forge12-security'),
    forward_confirmed_rdns: __('Reverse DNS resolves to the vendor and back to this address.', 'forge12-security'),
    not_in_published_range: __('The address is not in the list the vendor publishes.', 'forge12-security'),
    ptr_outside_vendor_domain: __('Reverse DNS points somewhere that is not the vendor.', 'forge12-security'),
    forward_lookup_mismatch: __('The hostname does not resolve back to this address.', 'forge12-security'),
    no_ptr_record: __('The address has no reverse DNS entry, so nothing could be checked.', 'forge12-security'),
    forward_lookup_failed: __('The forward lookup did not answer.', 'forge12-security'),
    range_list_missing: __('No address list for this vendor is present.', 'forge12-security'),
    range_list_stale: __('The address list is too old to prove that an address does not belong to the vendor.', 'forge12-security'),
    no_method_published: __('This bot publishes no way of being verified.', 'forge12-security'),
    no_usable_address: __('The visitor address could not be determined.', 'forge12-security'),
    no_suffixes_configured: __('No vendor domain is configured for this check.', 'forge12-security'),
    no_method_answered: __('No check produced an answer.', 'forge12-security'),
    dns_check_skipped: __('Only the published address lists were consulted, to keep the request fast.', 'forge12-security'),
};

const VERDICTS = {
    verified: { status: 'verified', label: __('Verified', 'forge12-security') },
    forged: { status: 'blocked', label: __('Forged', 'forge12-security') },
    unverifiable: { status: 'unknown', label: __('Not checkable', 'forge12-security') },
};

const verdictBadge = (verdict) => {
    const meta = VERDICTS[verdict] || VERDICTS.unverifiable;

    return <StatusBadge status={meta.status} label={meta.label} />;
};

/**
 * One line for screens that are not about verification but depend on it.
 *
 * The AI crawler page shows this: everything on that page is a name a crawler
 * chose for itself, and whether that name was checked is decided elsewhere.
 */
export const BotVerificationSummary = () => {
    const { get } = useApi();
    const [status, setStatus] = useState(null);

    useEffect(() => {
        let cancelled = false;

        get('/firewall/bot-verification')
            .then((data) => {
                if (!cancelled) {
                    setStatus(data);
                }
            })
            .catch(() => {});

        return () => {
            cancelled = true;
        };
    }, []);

    if (!status) {
        return null;
    }

    const feeds = status.feeds || [];
    const stale = feeds.filter((f) => f.stale).length;

    return (
        <div className="f12-notice" style={{ marginBottom: 16 }}>
            <span style={{ flex: '1 1 320px' }}>
                {stale === 0
                    ? sprintf(
                        /* translators: %d: number of vendor address lists */
                        __('A crawler is only what it can prove: %d vendor address lists are on file and current, so a request calling itself ClaudeBot or Googlebot is checked against the vendor\'s own addresses before anything else on this page applies to it.', 'forge12-security'),
                        feeds.length
                    )
                    : sprintf(
                        /* translators: 1: number of aged lists, 2: total number of lists */
                        __('%1$d of %2$d vendor address lists have aged out. Those crawlers still pass, but their names are no longer being checked.', 'forge12-security'),
                        stale,
                        feeds.length
                    )}
            </span>
            <a className="f12-btn f12-btn--small" href="#/firewall?tab=bot-verification" style={{ marginLeft: 'auto' }}>
                {__('Bot verification', 'forge12-security')}
            </a>
        </div>
    );
};

const BotVerification = () => {
    const { get, post } = useApi();
    const { settings, saveSettings } = useSettings();
    const [status, setStatus] = useState(null);
    const [busy, setBusy] = useState(false);
    const [testUA, setTestUA] = useState('ClaudeBot/1.0 (+claudebot@anthropic.com)');
    const [testIP, setTestIP] = useState('');
    const [testResult, setTestResult] = useState(null);

    const load = useCallback(async () => {
        try {
            setStatus(await get('/firewall/bot-verification'));
        } catch (e) {
            showToast(__('Could not load the verification status.', 'forge12-security'), 'error');
        }
    }, [get]);

    useEffect(() => {
        load();
    }, [load]);

    const refresh = async () => {
        setBusy(true);
        try {
            const result = await post('/firewall/bot-verification/refresh', {});
            setStatus({ ...result.status, settings: status?.settings });
            const failed = Object.values(result.report || {}).filter((r) => r.status !== 'ok').length;
            showToast(
                failed === 0
                    ? __('Address lists updated.', 'forge12-security')
                    : sprintf(
                        /* translators: %d: number of vendor lists that could not be updated */
                        __('Updated. %d list(s) could not be fetched — the previous data is still in use.', 'forge12-security'),
                        failed
                    ),
                failed === 0 ? 'success' : 'warning'
            );
        } catch (e) {
            showToast(__('Update failed. The lists already on disk are unchanged.', 'forge12-security'), 'error');
        } finally {
            setBusy(false);
        }
    };

    const runTest = async () => {
        setBusy(true);
        setTestResult(null);
        try {
            setTestResult(await post('/firewall/bot-verification/test', { user_agent: testUA, ip: testIP }));
        } catch (e) {
            showToast(__('That pair could not be checked.', 'forge12-security'), 'error');
        } finally {
            setBusy(false);
        }
    };

    if (!status) {
        return null;
    }

    const feeds = status.feeds || [];
    const bots = status.bots || [];
    const unverifiable = bots.filter((b) => !b.verifiable);
    const staleFeeds = feeds.filter((f) => f.stale);
    const detection = !!settings.firewall_bot_detection;

    return (
        <Card title={__('Bot verification', 'forge12-security')}>
            <p className="f12-help-text" style={{ marginBottom: 16 }}>
                {__('Anyone can put "Googlebot" or "ClaudeBot" in a header. This is what the plugin checks the name against — the address lists the vendors publish, and reverse DNS where a vendor supports it.', 'forge12-security')}
            </p>
            <p className="f12-help-text" style={{ marginBottom: 20 }}>
                <strong>{__('A claim that cannot be checked is never punished.', 'forge12-security')}</strong>{' '}
                {__('Only a claim that was actively disproven counts as a fake bot. Anthropic and OpenAI crawl from cloud addresses whose reverse DNS belongs to the cloud provider, so a reverse-DNS-only check called every genuine request from them a forgery.', 'forge12-security')}
            </p>

            <div style={{ display: 'grid', gap: 12, marginBottom: 24 }}>
                <Toggle
                    checked={detection}
                    onChange={(v) => saveSettings({ firewall_bot_detection: v })}
                    label={__('Check crawlers that claim a known name', 'forge12-security')}
                    description={__('Runs the verification and records the result. On its own it blocks nothing.', 'forge12-security')}
                />
                <Toggle
                    checked={!!settings.firewall_bot_block_fake_bots}
                    disabled={!detection}
                    onChange={(v) => saveSettings({ firewall_bot_block_fake_bots: v })}
                    label={__('Challenge claims that were proven false', 'forge12-security')}
                    description={__('A visitor calling itself Googlebot from an address Google does not own gets a short challenge page. A person passes it, a script is slowed down. The address is not blocked.', 'forge12-security')}
                />
                <Toggle
                    checked={!!settings.firewall_bot_ranges_autoupdate}
                    onChange={(v) => saveSettings({ firewall_bot_ranges_autoupdate: v })}
                    label={__('Refresh the published address lists weekly', 'forge12-security')}
                    description={__('On by default: the lists ship with the plugin, but a list past its age limit stops disproving anyone. This fetches each vendor list once a week, from this server and never from a visitor\'s browser, so the lists do not age out between plugin updates. Switched off, nothing is fetched.', 'forge12-security')}
                />
                <Toggle
                    checked={!!settings.firewall_bot_ranges_identify_site}
                    onChange={(v) => saveSettings({ firewall_bot_ranges_identify_site: v })}
                    label={__('Identify this site when downloading the lists', 'forge12-security')}
                    description={__('Off: the request names only the plugin and its version. On: it also carries your site address, so the crawler operators can see who is asking.', 'forge12-security')}
                />
            </div>

            {staleFeeds.length > 0 && (
                <p className="f12-help-text" style={{ marginBottom: 16 }}>
                    <AlertTriangle size={14} style={{ verticalAlign: 'text-bottom' }} />{' '}
                    {sprintf(
                        /* translators: 1: number of vendor lists, 2: age in days at which a list stops counting */
                        __('%1$d address list(s) are older than %2$d days. They still confirm a crawler, but they no longer disprove one — those bots simply pass through unverified.', 'forge12-security'),
                        staleFeeds.length,
                        status.stale_days
                    )}
                </p>
            )}

            <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 12, flexWrap: 'wrap' }}>
                <button className="f12-btn" disabled={busy} onClick={refresh}>
                    {busy ? <span className="f12-spinner" /> : <RefreshCw size={14} />}{' '}
                    {__('Update lists now', 'forge12-security')}
                </button>
                {status.last_refresh?.time && (
                    <span className="f12-text-secondary">
                        {sprintf(
                            /* translators: %s: date and time of the last update */
                            __('Last update: %s', 'forge12-security'),
                            new Date(status.last_refresh.time).toLocaleString()
                        )}
                    </span>
                )}
            </div>

            <table className="f12-table" style={{ marginBottom: 24 }}>
                <thead>
                    <tr>
                        <th>{__('Vendor', 'forge12-security')}</th>
                        <th>{__('Covers', 'forge12-security')}</th>
                        <th style={{ width: 110 }}>{__('Ranges', 'forge12-security')}</th>
                        <th style={{ width: 120 }}>{__('Age', 'forge12-security')}</th>
                        <th style={{ width: 150 }}>{__('State', 'forge12-security')}</th>
                    </tr>
                </thead>
                <tbody>
                    {feeds.map((feed) => (
                        <tr key={feed.id}>
                            <td>{feed.vendor}</td>
                            <td className="f12-text-secondary">{feed.label}</td>
                            <td>{feed.prefixes}</td>
                            <td>
                                {feed.age_days === null
                                    ? '—'
                                    : sprintf(
                                        /* translators: %d: age of the address list in days */
                                        __('%d day(s)', 'forge12-security'),
                                        feed.age_days
                                    )}
                            </td>
                            <td>
                                {feed.stale
                                    ? <StatusBadge status="warning" label={__('Confirms only', 'forge12-security')} />
                                    : <StatusBadge status="active" label={__('Current', 'forge12-security')} />}
                            </td>
                        </tr>
                    ))}
                </tbody>
            </table>

            {unverifiable.length > 0 && (
                <p className="f12-help-text" style={{ marginBottom: 24 }}>
                    <ShieldCheck size={14} style={{ verticalAlign: 'text-bottom' }} />{' '}
                    {sprintf(
                        /* translators: 1: number of bots, 2: comma separated bot names */
                        __('%1$d known bots publish no way of being verified (%2$s). They are recorded, and they are never blocked for failing a check that does not exist.', 'forge12-security'),
                        unverifiable.length,
                        unverifiable.map((b) => b.name).join(', ')
                    )}
                </p>
            )}

            <h4 style={{ marginBottom: 8 }}>{__('Check a visitor', 'forge12-security')}</h4>
            <p className="f12-help-text" style={{ marginBottom: 12 }}>
                {__('Paste a User-Agent and the address it came from — from your access log, or from the block entry — and see the same verdict the firewall would reach.', 'forge12-security')}
            </p>
            <div style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
                <input
                    type="text"
                    value={testUA}
                    onChange={(e) => setTestUA(e.target.value)}
                    placeholder={__('User-Agent', 'forge12-security')}
                    style={{ flex: '1 1 320px' }}
                />
                <input
                    type="text"
                    value={testIP}
                    onChange={(e) => setTestIP(e.target.value)}
                    placeholder="203.0.113.42"
                    style={{ width: 180 }}
                />
                <button className="f12-btn f12-btn--primary" disabled={busy || !testIP.trim()} onClick={runTest}>
                    {busy && <span className="f12-spinner" />}{__('Check', 'forge12-security')}
                </button>
            </div>

            {testResult && (
                <div className="f12-help-text">
                    {testResult.verdict === 'no_claim' ? (
                        <span>{testResult.message}</span>
                    ) : (
                        <span>
                            {verdictBadge(testResult.verdict)}{' '}
                            <strong>{testResult.claimed}</strong>{' '}
                            {REASONS[testResult.reason] || testResult.reason}{' '}
                            {testResult.would_block
                                ? __('This request would be blocked.', 'forge12-security')
                                : __('This request would not be blocked by bot verification.', 'forge12-security')}
                        </span>
                    )}
                </div>
            )}
        </Card>
    );
};

export default BotVerification;

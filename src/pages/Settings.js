import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Link } from 'react-router-dom';
import Card from '../components/Card';
import Toggle from '../components/Toggle';
import Modal from '../components/Modal';
import { getSection, isProPresent } from '../utils/extensions';
import { showToast } from '../components/Toast';
import { ProUpsell } from '../components/ProBadge';
import useSettings from '../hooks/useSettings';
import useApi from '../hooks/useApi';
import { ROUTES } from '../utils/constants';

/**
 * Placeholder shown in place of a Pro-only settings card.
 *
 * The cards used to render for everyone, which meant a free site could switch
 * on Slack alerts that never fired and press buttons whose endpoints only exist
 * in Pro. Showing what the feature does, and that it is paid, is honest; showing
 * dead controls is not.
 */
const ProLockedCard = ({ title, children }) => (
    <Card title={title}>
        <ProUpsell>{children}</ProUpsell>
    </Card>
);

const Settings = () => {
    const proPresent = isProPresent();
    const { settings, saveSettings, saving } = useSettings();
    const { get, post } = useApi();
    const [localSettings, setLocalSettings] = useState(settings);
    const [geoipStatus, setGeoipStatus] = useState(null);
    const [testingChannel, setTestingChannel] = useState(null);

    // Extended Protection state
    const [resetLoading, setResetLoading] = useState(false);
    const [confirmReset, setConfirmReset] = useState(false);

    const handleChange = (key, value) => {
        setLocalSettings((prev) => ({ ...prev, [key]: value }));
    };

    const handleSave = async () => {
        const result = await saveSettings(localSettings);
        if (result) {
            showToast(__('Settings saved.', 'forge12-security'));
        } else {
            showToast(__('Failed to save settings.', 'forge12-security'), 'error');
        }
    };

    const checkGeoIP = async () => {
        try {
            const data = await get('/geoip/status');
            setGeoipStatus(data);
        } catch (err) {
            console.error(err);
        }
    };

    const testNotification = async (channel) => {
        setTestingChannel(channel);
        try {
            const result = await post('/notifications/test/' + channel);
            if (result.success) {
                showToast(result.message);
            } else {
                showToast(result.message, 'error');
            }
        } catch (err) {
            showToast(err?.message || __('Test failed.', 'forge12-security'), 'error');
        } finally {
            setTestingChannel(null);
        }
    };

    const exportSettings = () => {
        const blob = new Blob([JSON.stringify(localSettings, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'forge12-security-settings.json';
        a.click();
        URL.revokeObjectURL(url);
        showToast(__('Settings exported.', 'forge12-security'));
    };

    const importSettings = (e) => {
        const file = e.target.files[0];
        if (!file) return;

        const reader = new FileReader();
        reader.onload = async (event) => {
            try {
                const imported = JSON.parse(event.target.result);
                setLocalSettings(imported);
                await saveSettings(imported);
                showToast(__('Settings imported.', 'forge12-security'));
            } catch (err) {
                showToast(__('Invalid settings file.', 'forge12-security'), 'error');
            }
        };
        reader.readAsText(file);
    };

    return (
        <div className="f12-settings f12-animate-fade-in" style={{ maxWidth: '48rem' }}>
            <h2>{__('Settings', 'forge12-security')}</h2>

            <Card title={__('General Settings', 'forge12-security')}>
                <div className="f12-form-group">
                    <label>{__('Notification Email', 'forge12-security')}</label>
                    <input
                        type="email"
                        value={localSettings.notification_email || ''}
                        onChange={(e) => handleChange('notification_email', e.target.value)}
                        placeholder={__('name@example.com', 'forge12-security')}
                    />
                    <small>{__('Without an address no alert email is sent.', 'forge12-security')}</small>
                </div>

                <div className="f12-form-group">
                    <label>{__('Report level', 'forge12-security')}</label>
                    <select
                        value={localSettings.report_level === 'all' ? 'all' : 'recommended'}
                        onChange={(e) => handleChange('report_level', e.target.value)}
                    >
                        <option value="recommended">{__('Recommended', 'forge12-security')}</option>
                        <option value="all">{__('Everything', 'forge12-security')}</option>
                    </select>
                    <small>
                        {localSettings.report_level === 'all'
                            ? __('Every finding is reported as before: unusual files count as critical and nothing is left out. Malware signatures are reported at every level.', 'forge12-security')
                            : __('Critical is kept for confirmed malware. Files that only look unusual are reported as high, and files a hosting provider or a well-known plugin puts there by design are left out. Malware signatures are reported at every level.', 'forge12-security')}
                    </small>
                </div>

                <fieldset className="f12-form-group" style={{ border: 0, margin: 0, padding: 0 }}>
                    <legend style={{ padding: 0, marginBottom: 8, fontWeight: 600 }}>
                        {__('Send emails for', 'forge12-security')}
                    </legend>
                    <div style={{ display: 'grid', gap: 10 }}>
                        {(() => {
                            // Unknown or missing values show as the default.
                            const current = ['critical', 'high', 'medium', 'low'].includes(localSettings.notification_min_severity)
                                ? localSettings.notification_min_severity
                                : 'high';
                            return [
                                {
                                    value: 'critical',
                                    label: __('Critical only', 'forge12-security'),
                                    help: __('Only confirmed malware and comparable critical findings and events are emailed. The fewest emails.', 'forge12-security'),
                                },
                                {
                                    value: 'high',
                                    label: __('Critical and high', 'forge12-security'),
                                    help: __('The default. Also emails high findings and events that should be looked at soon, such as a lockout of an existing account.', 'forge12-security'),
                                },
                                {
                                    value: 'medium',
                                    label: __('Critical, high and medium', 'forge12-security'),
                                    help: __('Also emails findings that are often harmless. Noticeably more emails.', 'forge12-security'),
                                },
                                {
                                    value: 'low',
                                    label: __('All levels', 'forge12-security'),
                                    help: __('Also emails low findings, which are mostly for information. The most emails.', 'forge12-security'),
                                },
                            ].map((option) => (
                                <label
                                    key={option.value}
                                    htmlFor={`f12-min-severity-${option.value}`}
                                    style={{ display: 'flex', alignItems: 'flex-start', gap: 8, fontWeight: 'normal' }}
                                >
                                    <input
                                        id={`f12-min-severity-${option.value}`}
                                        type="radio"
                                        name="f12-min-severity"
                                        value={option.value}
                                        checked={current === option.value}
                                        onChange={() => handleChange('notification_min_severity', option.value)}
                                        style={{ marginTop: 3 }}
                                    />
                                    <span>
                                        <strong>{option.label}</strong>
                                        <span className="f12-help-text" style={{ display: 'block' }}>{option.help}</span>
                                    </span>
                                </label>
                            ));
                        })()}
                    </div>
                    <small>{__('Findings and events at the chosen level and above are emailed, bundled into one message. Everything else stays in the plugin and in the weekly report. A scan that stopped before it finished is always reported.', 'forge12-security')}</small>
                </fieldset>

                <Toggle
                    checked={!!localSettings.notification_on_block}
                    onChange={(v) => handleChange('notification_on_block', v)}
                    label={__('Notify on IP Block', 'forge12-security')}
                    description={__('Send an email notification when the firewall refuses a request or blocks an address, and when an address goes over a rate limit.', 'forge12-security')}
                    hint={__('Refused requests are counted per kind in the bundled alert email, not sent one by one. On sites with frequent attacks this still means more emails.', 'forge12-security')}
                />

                <Toggle
                    checked={!!localSettings.notification_on_scan_fail}
                    onChange={(v) => handleChange('notification_on_scan_fail', v)}
                    label={__('Notify on Scan Issues', 'forge12-security')}
                    description={__('Send an email notification when file or database integrity scans detect unauthorized changes.', 'forge12-security')}
                    hint={__('Recommended to keep enabled. You will be alerted when files are modified, added, or database records change unexpectedly.', 'forge12-security')}
                />

                <Toggle
                    checked={!!localSettings.notification_on_scan_changes}
                    onChange={(v) => handleChange('notification_on_scan_changes', v)}
                    label={__('Notify on Scan Changes', 'forge12-security')}
                    description={__('Includes files a scan found changed in the bundled alert email: changed WordPress core files as high, changed plugin and theme files as medium.', 'forge12-security')}
                    hint={__('Changes arrive together with everything else from the same scan in one email. Changed plugin and theme files only appear when the level above includes medium.', 'forge12-security')}
                />

                {(() => {
                    // Further alert switches from an add-on (Pro), rendered
                    // with the free ones so every alert sits in one place.
                    // Nothing renders without the add-on.
                    const NotificationAlerts = getSection('settings', 'notification_alerts');
                    return typeof NotificationAlerts === 'function'
                        ? <NotificationAlerts settings={localSettings} onChange={handleChange} />
                        : null;
                })()}

                <div className="f12-form-group" style={{ marginTop: 16 }}>
                    <label>{__('Test Email', 'forge12-security')}</label>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                        <button
                            className="f12-btn f12-btn--small"
                            onClick={() => testNotification('email')}
                            disabled={testingChannel === 'email'}
                        >
                            {testingChannel === 'email' && <span className="f12-spinner" />}
                            {__('Send Test Email', 'forge12-security')}
                        </button>
                        <button
                            className="f12-btn f12-btn--small"
                            onClick={() => testNotification('report')}
                            disabled={testingChannel === 'report'}
                        >
                            {testingChannel === 'report' && <span className="f12-spinner" />}
                            {__('Send Test Report', 'forge12-security')}
                        </button>
                        <button
                            className="f12-btn f12-btn--small"
                            onClick={() => testNotification('attack')}
                            disabled={testingChannel === 'attack'}
                        >
                            {testingChannel === 'attack' && <span className="f12-spinner" />}
                            {__('Send Test Attack Alert', 'forge12-security')}
                        </button>
                    </div>
                    <small>{__('The report and the attack alert go to the notification address with the figures of the last seven days, so you can see how the mails look.', 'forge12-security')}</small>
                </div>
            </Card>

            <Card title={__('Reports and attack alert', 'forge12-security')}>
                <Toggle
                    checked={!!localSettings.report_email_enabled}
                    onChange={(v) => handleChange('report_email_enabled', v)}
                    label={__('Weekly report', 'forge12-security')}
                    description={__('One email a week: blocked requests, the addresses and kinds of attack seen most, failed sign-ins and changed files.', 'forge12-security')}
                />
                <Toggle
                    checked={!!localSettings.attack_alert_enabled}
                    onChange={(v) => handleChange('attack_alert_enabled', v)}
                    label={__('Attack alert', 'forge12-security')}
                    description={__('An email at once when far more requests than usual are being turned away.', 'forge12-security')}
                />
                <div className="f12-form-group">
                    <label htmlFor="f12-attack-threshold">{__('Alert at this many refused requests within ten minutes', 'forge12-security')}</label>
                    <input
                        id="f12-attack-threshold"
                        type="number"
                        value={localSettings.attack_alert_threshold ?? 100}
                        onChange={(e) => handleChange('attack_alert_threshold', Math.max(10, Math.min(100000, parseInt(e.target.value) || 100)))}
                        min="10"
                        max="100000"
                    />
                </div>
                <div className="f12-form-group">
                    <label htmlFor="f12-attack-pause">{__('Pause between two alerts (minutes)', 'forge12-security')}</label>
                    <input
                        id="f12-attack-pause"
                        type="number"
                        value={localSettings.attack_alert_pause_minutes ?? 60}
                        onChange={(e) => handleChange('attack_alert_pause_minutes', Math.max(5, Math.min(1440, parseInt(e.target.value) || 60)))}
                        min="5"
                        max="1440"
                    />
                    <small>{__('While an attack goes on you get one email, then the next only after this pause.', 'forge12-security')}</small>
                </div>
            </Card>

            <Card title={__('Grouping Alerts', 'forge12-security')}>
                <div className="f12-form-group">
                    <label>{__('Collect findings for', 'forge12-security')}</label>
                    <input
                        type="number"
                        value={localSettings.notification_batch_minutes ?? 5}
                        onChange={(e) => handleChange('notification_batch_minutes', Math.max(1, Math.min(60, parseInt(e.target.value) || 5)))}
                        min="1"
                        max="60"
                    />
                    <small>
                        {__('Minutes to collect findings before sending one email about all of them, grouped by kind and counted. A scan finds several things at once, and one email per finding is how a mailbox learns to ignore this plugin. Nothing is dropped: anything not listed individually is still counted. Anything critical is sent immediately, together with whatever has collected so far. Default: 5.', 'forge12-security')}
                    </small>
                </div>
            </Card>

            {/* One prompt for the three paid channels. Three cards in a row,
                each with the same badge and the same button, read as a sales
                page rather than a settings screen. */}
            {!proPresent && (
                <Card title={__('More ways to be told', 'forge12-security')}>
                    <ProUpsell>
                        {__('Alerts by email are included. Pro adds three more ways to hear about them: a Slack channel over a webhook, a Telegram chat through a bot, and a periodic digest with event counts, the addresses blocked most often and the scan results.', 'forge12-security')}
                    </ProUpsell>
                </Card>
            )}

            {proPresent && (
            <Card title={__('Slack Notifications', 'forge12-security')}>
                <Toggle
                    checked={!!localSettings.notification_slack_enabled}
                    onChange={(v) => handleChange('notification_slack_enabled', v)}
                    label={__('Enable Slack Notifications', 'forge12-security')}
                    description={__('Send security alerts to a Slack channel via webhook.', 'forge12-security')}
                />
                <div className="f12-form-group">
                    <label>{__('Webhook URL', 'forge12-security')}</label>
                    <input
                        type="password"
                        value={localSettings.notification_slack_webhook || ''}
                        onChange={(e) => handleChange('notification_slack_webhook', e.target.value)}
                        placeholder="https://hooks.slack.com/services/..."
                    />
                    <small>{__('Create a Slack webhook in your Slack workspace settings under "Incoming Webhooks".', 'forge12-security')}</small>
                </div>
                <button
                    className="f12-btn f12-btn--small"
                    onClick={() => testNotification('slack')}
                    disabled={testingChannel === 'slack'}
                >
                    {testingChannel === 'slack' && <span className="f12-spinner" />}
                    {__('Test Slack', 'forge12-security')}
                </button>
            </Card>
            )}

            {proPresent && (
            <Card title={__('Telegram Notifications', 'forge12-security')}>
                <Toggle
                    checked={!!localSettings.notification_telegram_enabled}
                    onChange={(v) => handleChange('notification_telegram_enabled', v)}
                    label={__('Enable Telegram Notifications', 'forge12-security')}
                    description={__('Send security alerts to a Telegram chat via bot.', 'forge12-security')}
                />
                <div className="f12-form-group">
                    <label>{__('Bot Token', 'forge12-security')}</label>
                    <input
                        type="password"
                        value={localSettings.notification_telegram_bot_token || ''}
                        onChange={(e) => handleChange('notification_telegram_bot_token', e.target.value)}
                        placeholder="123456:ABC-DEF..."
                    />
                    <small>{__('Create a bot via @BotFather on Telegram and paste the token here.', 'forge12-security')}</small>
                </div>
                <div className="f12-form-group">
                    <label>{__('Chat ID', 'forge12-security')}</label>
                    <input
                        type="text"
                        value={localSettings.notification_telegram_chat_id || ''}
                        onChange={(e) => handleChange('notification_telegram_chat_id', e.target.value)}
                        placeholder="-1001234567890"
                    />
                    <small>{__('The chat, group, or channel ID where alerts should be sent. Use @userinfobot to find your chat ID.', 'forge12-security')}</small>
                </div>
                <button
                    className="f12-btn f12-btn--small"
                    onClick={() => testNotification('telegram')}
                    disabled={testingChannel === 'telegram'}
                >
                    {testingChannel === 'telegram' && <span className="f12-spinner" />}
                    {__('Test Telegram', 'forge12-security')}
                </button>
            </Card>
            )}

            {proPresent && (
            <Card title={__('Digest Email', 'forge12-security')}>
                <Toggle
                    checked={!!localSettings.notification_digest_enabled}
                    onChange={(v) => handleChange('notification_digest_enabled', v)}
                    label={__('Enable Digest Email', 'forge12-security')}
                    description={__('Receive periodic security summaries with event counts, top blocked IPs, and scan results.', 'forge12-security')}
                />
                <div className="f12-form-group">
                    <label>{__('Frequency', 'forge12-security')}</label>
                    <select
                        value={localSettings.notification_digest_frequency || 'daily'}
                        onChange={(e) => handleChange('notification_digest_frequency', e.target.value)}
                    >
                        <option value="daily">{__('Daily', 'forge12-security')}</option>
                        <option value="weekly">{__('Weekly (Mondays)', 'forge12-security')}</option>
                    </select>
                    <small>{__('How often the digest email is sent. Daily sends every morning, weekly sends on Mondays.', 'forge12-security')}</small>
                </div>
            </Card>
            )}

            <Card title={__('GDPR / Privacy', 'forge12-security')}>
                <Toggle
                    checked={!!localSettings.gdpr_ip_anonymize}
                    onChange={(v) => handleChange('gdpr_ip_anonymize', v)}
                    label={__('IP Anonymization', 'forge12-security')}
                    description={__('Store IP addresses as HMAC-SHA256 hashes only. Original IPs are never saved.', 'forge12-security')}
                    hint={__('Required for GDPR compliance in most EU countries. When enabled, IPs can still be compared (e.g. for blocking) but cannot be read back. Disable only if you need to view raw IPs in logs.', 'forge12-security')}
                />
                <Toggle
                    checked={!!localSettings.log_network_prefix}
                    onChange={(v) => handleChange('log_network_prefix', v)}
                    label={__('Write the network part of an address to the log', 'forge12-security')}
                    description={__('Beside an attack the log keeps the network the request came from (for example 203.0.113.0/24), so the reports can say where an attack came from. 256 or more addresses share one network; it is not the address of a person.', 'forge12-security')}
                    hint={__('Off: the reports can name an address only where you store encrypted IPs, and count the rest.', 'forge12-security')}
                />
                <Toggle
                    checked={!!localSettings.gdpr_store_encrypted_ip}
                    onChange={(v) => handleChange('gdpr_store_encrypted_ip', v)}
                    label={__('Store Encrypted IPs', 'forge12-security')}
                    description={__('Additionally store AES-256-CBC encrypted IPs so admins can decrypt them when needed.', 'forge12-security')}
                    hint={__('Adds a reversible encrypted copy alongside the hash. Useful when you need to identify specific attackers but still want IPs protected at rest. The decryption key is derived from your WordPress salts. Required for WHOIS lookups.', 'forge12-security')}
                />
            </Card>

            <Card title={__('Scanner Settings', 'forge12-security')}>
                <div className="f12-form-grid">
                    <div className="f12-form-group">
                        <label>{__('File Scan Interval (seconds)', 'forge12-security')}</label>
                        <input type="number" value={localSettings.file_scan_interval || 21600} onChange={(e) => handleChange('file_scan_interval', parseInt(e.target.value))} />
                        <small>{__('How often automatic file scans run. Default: 21600 (6 hours). Lower values detect changes faster but use more server resources.', 'forge12-security')}</small>
                    </div>
                    <div className="f12-form-group">
                        <label>{__('DB Scan Interval (seconds)', 'forge12-security')}</label>
                        <input type="number" value={localSettings.db_scan_interval || 43200} onChange={(e) => handleChange('db_scan_interval', parseInt(e.target.value))} />
                        <small>{__('How often automatic database scans run. Default: 43200 (12 hours). Database scans check for unauthorized changes to posts, options, and user data.', 'forge12-security')}</small>
                    </div>
                    <div className="f12-form-group">
                        <label>{__('Scan Chunk Size', 'forge12-security')}</label>
                        <input type="number" value={localSettings.scan_chunk_size || 500} onChange={(e) => handleChange('scan_chunk_size', parseInt(e.target.value))} />
                        <small>{__('Number of files processed per batch during a scan. Higher values are faster but use more memory. Reduce this if scans cause timeouts.', 'forge12-security')}</small>
                    </div>
                    <div className="f12-form-group">
                        <label>{__('Seconds per Scan Request', 'forge12-security')}</label>
                        <input type="number" value={localSettings.scan_time_budget || 20} onChange={(e) => handleChange('scan_time_budget', parseInt(e.target.value))} />
                        <small>{__('How long a single scan request may work before it stops and continues in the next one. Kept low on purpose: PHP-FPM enforces a limit of its own that PHP will not report, so a scan that trusts the reported limit gets killed before it can arrange to carry on. Lowered automatically when that is seen to happen.', 'forge12-security')}</small>
                    </div>
                    <div className="f12-form-group">
                        <label>{__('Log Retention (days)', 'forge12-security')}</label>
                        <input type="number" value={localSettings.log_retention_days || 90} onChange={(e) => handleChange('log_retention_days', parseInt(e.target.value))} />
                        <small>{__('How long security logs are kept before automatic cleanup. Older entries are deleted daily.', 'forge12-security')}</small>
                    </div>
                </div>
            </Card>

            <Card title={__('Reset Scanner Data', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {__('Clear all scan results from all scanners (file integrity, malware, vulnerability, and database findings). This does not delete any files or change settings — it only clears stored scan results so the next scan starts fresh.', 'forge12-security')}
                </p>
                <button className="f12-btn f12-btn--danger" onClick={() => setConfirmReset(true)} disabled={resetLoading}>
                    {resetLoading && <span className="f12-spinner" />}
                    {__('Reset All Scans', 'forge12-security')}
                </button>
                <Modal isOpen={confirmReset} onClose={() => setConfirmReset(false)} title={__('Confirm Reset', 'forge12-security')} actions={
                    <>
                        <button className="f12-btn" onClick={() => setConfirmReset(false)}>{__('Cancel', 'forge12-security')}</button>
                        <button className="f12-btn f12-btn--danger" onClick={async () => {
                            setResetLoading(true);
                            try {
                                await post('/scanner/reset-all');
                                showToast(__('All scan results cleared.', 'forge12-security'), 'success');
                            } catch { showToast(__('Failed to reset scans.', 'forge12-security'), 'error'); }
                            finally { setResetLoading(false); setConfirmReset(false); }
                        }} disabled={resetLoading}>
                            {resetLoading && <span className="f12-spinner" />}
                            {__('Reset All Scans', 'forge12-security')}
                        </button>
                    </>
                }>
                    <p>{__('This will permanently delete all stored scan results from all scanners. You can run a fresh scan afterwards. Are you sure?', 'forge12-security')}</p>
                </Modal>
            </Card>

            <Card title={__('Scan Steps', 'forge12-security')}>
                <Toggle
                    checked={localSettings.scanner_step_server_state !== false && localSettings.scanner_step_server_state !== 0}
                    onChange={(v) => handleChange('scanner_step_server_state', v)}
                    label={__('Server State', 'forge12-security')}
                    description={__('Check PHP version, WordPress version, HTTPS, debug mode, file permissions, and security configuration.', 'forge12-security')}
                />
                <Toggle
                    checked={localSettings.scanner_step_core_integrity !== false && localSettings.scanner_step_core_integrity !== 0}
                    onChange={(v) => handleChange('scanner_step_core_integrity', v)}
                    label={__('File Changes', 'forge12-security')}
                    description={__('Compare core, plugin, and theme files against official checksums and detect unknown files.', 'forge12-security')}
                />
                <Toggle
                    checked={localSettings.scanner_step_malware !== false && localSettings.scanner_step_malware !== 0}
                    onChange={(v) => handleChange('scanner_step_malware', v)}
                    label={__('Malware Scan', 'forge12-security')}
                    description={__('Scan PHP files against known malware signatures and heuristic patterns.', 'forge12-security')}
                />
                <Toggle
                    checked={localSettings.scanner_step_content_safety !== false && localSettings.scanner_step_content_safety !== 0}
                    onChange={(v) => handleChange('scanner_step_content_safety', v)}
                    label={__('Content Safety', 'forge12-security')}
                    description={__('Check posts, comments, and options for injected malware, suspicious URLs, and malicious content.', 'forge12-security')}
                />
                <Toggle
                    checked={localSettings.scanner_step_public_files !== false && localSettings.scanner_step_public_files !== 0}
                    onChange={(v) => handleChange('scanner_step_public_files', v)}
                    label={__('Public Files', 'forge12-security')}
                    description={__('Check if sensitive files (.env, wp-config backups, debug logs, etc.) are publicly accessible.', 'forge12-security')}
                />
                <Toggle
                    checked={localSettings.scanner_step_password_strength !== false && localSettings.scanner_step_password_strength !== 0}
                    onChange={(v) => handleChange('scanner_step_password_strength', v)}
                    label={__('Password Strength', 'forge12-security')}
                    description={__('Audit administrator accounts for weak or outdated passwords.', 'forge12-security')}
                />
                <Toggle
                    checked={localSettings.scanner_step_vulnerability !== false && localSettings.scanner_step_vulnerability !== 0}
                    onChange={(v) => handleChange('scanner_step_vulnerability', v)}
                    label={__('Vulnerability Scan', 'forge12-security')}
                    description={__('Check plugins and themes for known CVE vulnerabilities and outdated versions. Leaves this server: the slug and version of each installed plugin and theme are sent to wpvulnerability.net.', 'forge12-security')}
                />
                <Toggle
                    checked={localSettings.scanner_step_user_audit !== false && localSettings.scanner_step_user_audit !== 0}
                    onChange={(v) => handleChange('scanner_step_user_audit', v)}
                    label={__('User & Option Audit', 'forge12-security')}
                    description={__('Detect suspicious admin accounts, recently created admins, and non-admin users with elevated capabilities.', 'forge12-security')}
                />
                <Toggle
                    checked={localSettings.scanner_step_persistence !== false && localSettings.scanner_step_persistence !== 0}
                    onChange={(v) => handleChange('scanner_step_persistence', v)}
                    label={__('Persistence', 'forge12-security')}
                    description={__('Check whether a removed file has returned, whether anything unexpected is scheduled, and what is installed ahead of the plugins (drop-ins, must-use plugins).', 'forge12-security')}
                />
                <Toggle
                    checked={localSettings.scanner_step_known_hashes !== false && localSettings.scanner_step_known_hashes !== 0}
                    onChange={(v) => handleChange('scanner_step_known_hashes', v)}
                    label={__('Unpublished Files', 'forge12-security')}
                    description={__('Compare files nobody publishes an original for - premium plugins, your own themes, and this plugin itself - against the hash recorded when they were installed. This plugin checks itself against a list built into its release.', 'forge12-security')}
                />
            </Card>

            <Card title={__('Advanced Scanner', 'forge12-security')}>
                <Toggle
                    checked={!!localSettings.scanner_vuln_check}
                    onChange={(v) => handleChange('scanner_vuln_check', v)}
                    label={__('Daily Vulnerability Check', 'forge12-security')}
                    description={__('The same lookup once a day, independent of a full scan. Leaves this server: the slug and version of each installed plugin and theme are sent to wpvulnerability.net. Switching this off also removes the scheduled job.', 'forge12-security')}
                />
                <Toggle
                    checked={!!localSettings.scanner_abandon_check}
                    onChange={(v) => handleChange('scanner_abandon_check', v)}
                    label={__('Abandoned Plugin Detection', 'forge12-security')}
                    description={__('Detect plugins that have been removed from WordPress.org or not updated for an extended period.', 'forge12-security')}
                />
                <div className="f12-form-group" style={{ marginLeft: 24 }}>
                    <label>{__('Abandonment Threshold (days)', 'forge12-security')}</label>
                    <input type="number" value={localSettings.scanner_abandon_threshold_days || 730} onChange={(e) => handleChange('scanner_abandon_threshold_days', parseInt(e.target.value))} />
                    <small>{__('Plugins not updated for longer than this are considered abandoned. Default: 730 (2 years).', 'forge12-security')}</small>
                </div>
                <div className="f12-form-group">
                    <label>{__('Scan Sensitivity', 'forge12-security')}</label>
                    <select
                        value={localSettings.scanner_sensitivity || 'standard'}
                        onChange={(e) => handleChange('scanner_sensitivity', e.target.value)}
                    >
                        <option value="minimal">{__('Minimal — critical signatures only', 'forge12-security')}</option>
                        <option value="standard">{__('Standard — critical and high signatures', 'forge12-security')}</option>
                        <option value="thorough">{__('Thorough — all signatures plus heuristics', 'forge12-security')}</option>
                    </select>
                    <small>{__('Files that still match the checksum their author published on WordPress.org are never flagged, at any level. Minimal exists for large or heavily shared installations where scan time is the constraint.', 'forge12-security')}</small>
                </div>
                <Toggle
                    checked={!!localSettings.scanner_heuristic_enabled}
                    onChange={(v) => handleChange('scanner_heuristic_enabled', v)}
                    label={__('Always run heuristics', 'forge12-security')}
                    description={__('Entropy and structure analysis beyond signature matching. Included in the Thorough level; this switch turns it on at any level.', 'forge12-security')}
                />
                {/* The threshold drives Pro's score-based analyzer. The free
                    heuristic is a pass/fail entropy check, so on a free site
                    this control would do nothing at all. */}
                {proPresent && (
                    <div className="f12-form-group" style={{ marginLeft: 24 }}>
                        <label>{__('Heuristic Threshold Score', 'forge12-security')}</label>
                        <input type="number" value={localSettings.scanner_heuristic_threshold || 50} onChange={(e) => handleChange('scanner_heuristic_threshold', parseInt(e.target.value))} />
                        <small>{__('Files scoring above this threshold are flagged as suspicious. Lower values catch more but may cause false positives. Default: 50.', 'forge12-security')}</small>
                    </div>
                )}
                <div className="f12-form-group">
                    <label>{__('Excluded Paths', 'forge12-security')}</label>
                    <textarea
                        rows={4}
                        value={localSettings.scanner_exclude_paths || ''}
                        onChange={(e) => handleChange('scanner_exclude_paths', e.target.value)}
                        placeholder={'plugins/my-trusted-plugin\nwp-content/uploads/known-good'}
                    />
                    <small>
                        {__('One path per line, relative to the site root (e.g. plugins/my-plugin). Matching files are still walked, but no file check judges them — not the malware scanner, not the location rule that reports executable files in data directories, and not the comparison against published packages. The plugin\'s own directories are always excluded.', 'forge12-security')}
                        {' '}
                        <Link to={ROUTES.EXCLUSIONS}>{__('The Excluded Paths page does the same thing with the places your scans keep reporting in front of you.', 'forge12-security')}</Link>
                    </small>
                </div>
            </Card>

            <Card title={__('File Guard', 'forge12-security')}>
                <p className="f12-text-secondary" style={{ marginTop: 0 }}>
                    {__('A scheduled scan finds a dropped backdoor on its next run. File Guard closes that window from the other side: it notices an unexpected PHP file the moment someone calls it.', 'forge12-security')}
                </p>
                <Toggle
                    checked={!!localSettings.file_guard_enabled}
                    onChange={(v) => handleChange('file_guard_enabled', v)}
                    label={__('Watch for unexpected PHP files', 'forge12-security')}
                    description={__('Reports a PHP file that runs from the uploads directory, or that appeared after the last update and is not something its author published.', 'forge12-security')}
                />
                <Toggle
                    checked={!!localSettings.file_guard_block}
                    onChange={(v) => handleChange('file_guard_block', v)}
                    label={__('Block instead of only reporting', 'forge12-security')}
                    description={__('Answers such a request with 403 rather than logging it.', 'forge12-security')}
                    hint={__('Some plugins expose their own PHP endpoints. Turning this on without knowing whether yours do can take a working feature offline. Leave it off until the log has been quiet for a while.', 'forge12-security')}
                />
                <Toggle
                    checked={localSettings.file_block_enabled !== false}
                    onChange={(v) => handleChange('file_block_enabled', v)}
                    label={__('Block files the scan found to be foreign code', 'forge12-security')}
                    description={__('A file that is a critical finding and not part of this installation is refused when it is called, and listed under Firewall, WAF Rules, where the block can be lifted. Also runs an hourly check of the installation root and the uploads folder.', 'forge12-security')}
                    hint={__('Only such files are ever listed, never the endpoint of a plugin, so this is safe to leave on. It reaches requests that load WordPress.', 'forge12-security')}
                />
                <p className="f12-help-text" style={{ marginTop: 12, marginBottom: 0 }}>
                    {__('How far this reaches depends on Extended Protection, under Firewall. Without it, File Guard only sees files that load WordPress — which most dropped shells do, because they want the database. A shell that brings its own code and needs nothing from WordPress runs without this ever getting a turn. With Extended Protection installed, PHP runs the check before WordPress starts, and a file executing from your uploads directory or from wp-includes is caught whether it loads WordPress or not.', 'forge12-security')}
                </p>
            </Card>

            {!proPresent ? (
                <ProLockedCard title={__('Automatic Response', 'forge12-security')}>
                    {__('Restore an infected file to the original its author published, and move files that belong to nothing installed out of reach — without waiting for someone to read the alert.', 'forge12-security')}
                </ProLockedCard>
            ) : (
            <Card title={__('Automatic Response', 'forge12-security')}>
                <Toggle
                    checked={!!localSettings.auto_repair_enabled}
                    onChange={(v) => handleChange('auto_repair_enabled', v)}
                    label={__('Repair from the published original', 'forge12-security')}
                    description={__('When an infected file has a known original on WordPress.org, put that original back immediately.', 'forge12-security')}
                    hint={__('This cannot break the site: the result is byte-for-byte what the author shipped. It does overwrite deliberate edits to plugin or core files — which is why editing them directly is a bad idea in the first place.', 'forge12-security')}
                />
                <Toggle
                    checked={!!localSettings.auto_quarantine_behaviour}
                    onChange={(v) => handleChange('auto_quarantine_behaviour', v)}
                    label={__('Quarantine files identified by what they do', 'forge12-security')}
                    description={__('Move a file out of the document root when its code performs something a rule describes — creating an administrator account and hiding it from the user list, for instance — and nothing installed claims the file.', 'forge12-security')}
                    hint={__('On by default, unlike the setting below it. A signature describes how a file is written, and ordinary code is often written the same way. A behaviour rule requires several things to be true of a file at once, and the rules shipped here matched nothing outside the malware across 28,362 files from live installations. The file is moved, never deleted.', 'forge12-security')}
                />
                <Toggle
                    checked={!!localSettings.auto_quarantine_signature}
                    onChange={(v) => handleChange('auto_quarantine_signature', v)}
                    label={__('Quarantine files identified by how they are written', 'forge12-security')}
                    description={__('Move a file out of the document root when it matches a critical signature, has no published original, and sits outside every installed plugin and theme.', 'forge12-security')}
                    hint={__('Off by default, and the reason is measured: nine of ten signature findings on the installation this was tested against were false. A signature describes how a file is written, and ordinary code — a file manager, a hosting tool, a caching plugin — is often written the same way. Both switches require the file to belong to nothing installed; what separates them is the kind of evidence, which is why this one is named for it.', 'forge12-security')}
                />
                <Toggle
                    checked={!!localSettings.auto_quarantine_foreign}
                    onChange={(v) => handleChange('auto_quarantine_foreign', v)}
                    label={__('Quarantine files the scan found to be foreign code', 'forge12-security')}
                    description={__('Move a file out of the document root as soon as it is put on the block list: a script in the installation root that WordPress never shipped, or executable code where only data belongs.', 'forge12-security')}
                    hint={__('Off by default. Some plugins include files from the uploads folder, and moving one takes its feature offline until the file is restored from the quarantine. The block list already refuses requests to the file; this removes it as well.', 'forge12-security')}
                />
                <p className="f12-text-secondary" style={{ marginBottom: 0, marginTop: 12 }}>
                    {__('Nothing is ever deleted automatically, and a heuristic finding alone never triggers a response — it is a hint, not a verdict.', 'forge12-security')}
                </p>
            </Card>
            )}

            <Card title={__('Live Traffic', 'forge12-security')}>
                <Toggle
                    checked={!!localSettings.live_traffic_enabled}
                    onChange={(v) => handleChange('live_traffic_enabled', v)}
                    label={__('Enable Live Traffic', 'forge12-security')}
                    description={__('Record security-relevant requests in real time: responses with an error status (4xx/5xx) and sign-in requests.', 'forge12-security')}
                    hint={__('Creates a database entry for each recorded request. Data is automatically cleaned up based on the retention setting.', 'forge12-security')}
                />
                {/* The retention is read and enforced by this plugin, so the
                    field is here for everyone. Recording every request and the
                    city lookup are decided by Pro through its filters. */}
                <div className="f12-form-group">
                    <label htmlFor="f12-live-traffic-retention">{__('Retention Period (hours)', 'forge12-security')}</label>
                    <input
                        id="f12-live-traffic-retention"
                        type="number"
                        value={localSettings.live_traffic_retention || 24}
                        onChange={(e) => handleChange('live_traffic_retention', parseInt(e.target.value))}
                        min="1"
                        max="168"
                    />
                    <small>{__('How long traffic data is kept before automatic cleanup. Default: 24 hours.', 'forge12-security')}</small>
                </div>
                {proPresent ? (
                    <>
                        <div className="f12-form-group">
                            <label htmlFor="f12-live-traffic-mode">{__('Traffic Mode', 'forge12-security')}</label>
                            <select
                                id="f12-live-traffic-mode"
                                value={localSettings.live_traffic_mode || 'security'}
                                onChange={(e) => handleChange('live_traffic_mode', e.target.value)}
                            >
                                <option value="all">{__('All Requests', 'forge12-security')}</option>
                                <option value="security">{__('Security Events Only', 'forge12-security')}</option>
                            </select>
                            <small>{__('Security mode only logs 4xx/5xx responses and login-related requests.', 'forge12-security')}</small>
                        </div>
                        {/* Pro records every request only with an active
                            licence; without one the server keeps recording
                            security events, whatever is selected here. */}
                        {localSettings.live_traffic_mode === 'all' && !window.f12Security?.isLicensed && (
                            <div className="f12-notice f12-notice--warning" role="status" style={{ marginBottom: 16 }}>
                                {__('Without an active Forge12 Security Pro license, only security events are recorded (errors, blocks and login attempts), even with All Requests selected.', 'forge12-security')}
                            </div>
                        )}
                        <Toggle
                            checked={!!localSettings.live_traffic_city_lookup}
                            onChange={(v) => handleChange('live_traffic_city_lookup', v)}
                            label={__('City-Level Geolocation', 'forge12-security')}
                            description={__('Show city names alongside country codes in traffic entries. Requires the GeoLite2-City database.', 'forge12-security')}
                            hint={__('Downloads an additional ~70MB database. City data is resolved during request logging and stored with each entry.', 'forge12-security')}
                        />
                    </>
                ) : null}
            </Card>

            {(() => {
                // The loader that runs before WordPress is part of Forge12
                // Security Pro: it writes PHP code and a directive into the site
                // root. Nothing renders without the add-on.
                const ExtendedProtection = getSection('settings', 'extended_protection');
                return typeof ExtendedProtection === 'function' ? <ExtendedProtection /> : null;
            })()}

            <Card title={__('Security Audit Log', 'forge12-security')}>
                <Toggle
                    checked={!!localSettings.audit_log_enabled}
                    onChange={(v) => handleChange('audit_log_enabled', v)}
                    label={__('Enable Audit Log', 'forge12-security')}
                    description={__('Log all security-relevant actions with a tamper-proof hash chain. Tracks logins, role changes, plugin updates, settings changes, and more.', 'forge12-security')}
                    hint={__('The audit log uses SHA-256 hash chaining — each entry contains the hash of the previous entry, so an entry cannot be changed or removed from the middle without the break showing. Entries older than the retention period are removed from the oldest end, which the chain records rather than hides.', 'forge12-security')}
                />
                {!!localSettings.audit_log_enabled && (
                    <div className="f12-form-group" style={{ marginTop: 16 }}>
                        <label>{__('Audit Log Retention (days)', 'forge12-security')}</label>
                        <input
                            type="number"
                            min="0"
                            max="3650"
                            value={localSettings.audit_log_retention_days ?? 365}
                            onChange={(e) => handleChange('audit_log_retention_days', parseInt(e.target.value))}
                        />
                        <small>
                            {__('How long entries are kept before they are removed daily, oldest first. The record notes how many were removed and up to when, so the remaining chain still verifies. Set to 0 to keep everything — do that only if you are required to. Needs Forge12 Security Pro 3.6.8 or later to take effect; with an older Pro nothing is deleted and the privacy page says so.', 'forge12-security')}
                        </small>
                    </div>
                )}
            </Card>

            {!proPresent ? (
                <ProLockedCard title={__('GeoIP Database', 'forge12-security')}>
                    {__('Country-based blocking and country flags in Live Traffic, using the MaxMind GeoLite2 database.', 'forge12-security')}
                </ProLockedCard>
            ) : (
            <Card title={__('GeoIP Database', 'forge12-security')}>
                <p className="f12-text-secondary">
                    {__('Required for country flags in Live Traffic and GeoIP blocking. Uses the free MaxMind GeoLite2 database.', 'forge12-security')}
                </p>
                <div style={{ background: 'var(--f12-muted)', borderRadius: 8, padding: '16px 20px', margin: '12px 0', fontSize: 13, lineHeight: 1.6, border: '1px solid var(--f12-border)' }}>
                    <strong>{__('Setup Guide:', 'forge12-security')}</strong>
                    <ol style={{ margin: '8px 0 0', paddingLeft: 20 }}>
                        <li>{__('Create a free account at', 'forge12-security')} <a href="https://www.maxmind.com/en/geolite2/signup" target="_blank" rel="noopener noreferrer" style={{ color: 'var(--f12-primary)' }}>maxmind.com/en/geolite2/signup</a></li>
                        <li>{__('Log in to your MaxMind account and go to "Manage License Keys"', 'forge12-security')}</li>
                        <li>{__('Click "Generate New License Key" and copy the key', 'forge12-security')}</li>
                        <li>{__('Paste the key below and click "Download DB"', 'forge12-security')}</li>
                        <li>{__('Enable the "GeoIP Blocking" module on the Dashboard page', 'forge12-security')}</li>
                    </ol>
                </div>
                <div className="f12-form-group" style={{ marginTop: 12 }}>
                    <label>{__('MaxMind License Key', 'forge12-security')}</label>
                    <div className="f12-inline-form">
                        <input
                            type="text"
                            id="f12-maxmind-key"
                            placeholder={__('Enter your MaxMind License Key', 'forge12-security')}
                        />
                        <button
                            className="f12-btn f12-btn--primary"
                            onClick={async () => {
                                const key = document.getElementById('f12-maxmind-key').value.trim();
                                if (!key) { showToast(__('Please enter a license key.', 'forge12-security'), 'error'); return; }
                                try {
                                    const res = await post('/geoip/download', { license_key: key });
                                    // Newer Pro versions report whether the reader library is
                                    // present; a file without it cannot answer any lookup.
                                    if (res && res.library_available === false) {
                                        showToast(__('GeoIP database downloaded, but the reader library is missing. Reinstall or update Pro.', 'forge12-security'), 'error');
                                    } else {
                                        showToast(__('GeoIP database downloaded successfully!', 'forge12-security'));
                                    }
                                    checkGeoIP();
                                } catch (err) {
                                    showToast(err?.message || __('Download failed.', 'forge12-security'), 'error');
                                }
                            }}
                        >
                            {__('Download DB', 'forge12-security')}
                        </button>
                    </div>
                </div>
                <div style={{ marginTop: 12 }}>
                    <button className="f12-btn f12-btn--small" onClick={checkGeoIP}>{__('Check Status', 'forge12-security')}</button>
                    {geoipStatus && (
                        <div style={{ marginTop: 8 }}>
                            <p>{__('Installed:', 'forge12-security')} <strong>{geoipStatus.installed ? __('Yes', 'forge12-security') : __('No', 'forge12-security')}</strong></p>
                            {!geoipStatus.installed && geoipStatus.file_present === false && (
                                <p>{__('Database file is missing.', 'forge12-security')}</p>
                            )}
                            {!geoipStatus.installed && geoipStatus.library_available === false && (
                                <p>{__('Reader library is missing. Reinstall or update Pro.', 'forge12-security')}</p>
                            )}
                            {geoipStatus.last_update && <p>{__('Last Update:', 'forge12-security')} {geoipStatus.last_update}</p>}
                        </div>
                    )}
                </div>
            </Card>
            )}

            {(() => {
                // Monitoring settings are provided by the Pro plugin via the
                // section registry; nothing renders on the free tier.
                const MonitoringSection = getSection('settings', 'monitoring');
                return MonitoringSection
                    ? <MonitoringSection settings={localSettings} onChange={handleChange} />
                    : null;
            })()}

            {(() => {
                // The letterhead for the weekly and incident reports. Pro-only,
                // and invisible on the free tier for the same reason: without the
                // add-on there is nothing to brand.
                const WhitelabelSection = getSection('settings', 'whitelabel');
                return WhitelabelSection
                    ? <Card title={__('Reports under your own name', 'forge12-security')}>
                        <WhitelabelSection settings={localSettings} onChange={handleChange} />
                      </Card>
                    : null;
            })()}

            <Card title={__('Import / Export', 'forge12-security')}>
                <div className="f12-btn-group">
                    <button className="f12-btn" onClick={exportSettings}>{__('Export Settings', 'forge12-security')}</button>
                    <label className="f12-btn">
                        {__('Import Settings', 'forge12-security')}
                        <input type="file" accept=".json" onChange={importSettings} style={{ display: 'none' }} />
                    </label>
                </div>
            </Card>

            <div className="f12-actions-bar">
                <button className="f12-btn f12-btn--primary f12-btn--large" onClick={handleSave} disabled={saving}>
                    {saving ? __('Saving...', 'forge12-security') : __('Save All Settings', 'forge12-security')}
                </button>
            </div>
        </div>
    );
};

export default Settings;

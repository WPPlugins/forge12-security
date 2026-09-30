import { useState, useEffect, useRef, useCallback, useMemo } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import { Link } from 'react-router-dom';
import { Shield, Check, AlertTriangle, ExternalLink, Eye } from 'lucide-react';
import Card from '../components/Card';
import Toggle from '../components/Toggle';
import SecurityAudit from '../components/SecurityAudit';
import useSettings from '../hooks/useSettings';
import useApi from '../hooks/useApi';
import { showToast } from '../components/Toast';
import { getSection } from '../utils/extensions';
import { ROUTES } from '../utils/constants';

const DEBOUNCE_MS = 800;

const useDebouncedSave = (saveSettings) => {
    const timers = useRef({});

    return useCallback((key, value) => {
        if (timers.current[key]) {
            clearTimeout(timers.current[key]);
        }
        timers.current[key] = setTimeout(async () => {
            delete timers.current[key];
            const result = await saveSettings({ [key]: value });
            if (result) {
                showToast(__('Setting updated.', 'forge12-security'));
            }
        }, DEBOUNCE_MS);
    }, [saveSettings]);
};

const StatusIcon = ({ enabled }) => (
    <div className={`f12-hardening-icon ${enabled ? 'f12-hardening-icon--active' : ''}`}>
        {enabled ? <Check size={12} /> : <AlertTriangle size={12} />}
    </div>
);

const HardeningRow = ({ enabled, label, description, disabled, children, onToggle }) => (
    <div className="f12-hardening-row">
        <div className="f12-hardening-row__left">
            <StatusIcon enabled={enabled} />
            <div>
                <div className="f12-hardening-row__label">
                    <span>{label}</span>
                </div>
                {description && <p className="f12-hardening-row__desc">{description}</p>}
            </div>
        </div>
        <Toggle checked={enabled} onChange={onToggle} disabled={disabled} />
        {children}
    </div>
);

/**
 * The REST restriction, which has three positions rather than two.
 *
 * Off and On are the obvious ones. The third is the one that makes the switch
 * usable: it records which routes anonymous callers ask for and refuses
 * nothing, so an operator can see what switching it on would cost before they
 * pay it. That is not a new setting — it is what the two settings behind this
 * control already mean in combination, shown as one choice so the two cannot
 * drift apart in somebody's head.
 *
 * Watching is deliberately not painted as protection: amber, not green, and it
 * does not count towards the measures in force above, because nothing is being
 * enforced. A page that showed a reassuring tick over a rule that refuses
 * nothing would be the exact fault this plugin has been fixing all week.
 */
const RestApiRow = ({ settings, onChange }) => {
    const restricting = !!settings.hardening_restrict_rest_api;
    const recording = !!settings.hardening_rest_routes_log;
    const state = restricting ? 'on' : (recording ? 'learning' : 'off');

    const choices = [
        {
            value: 'off',
            label: __('Off', 'forge12-security'),
            settings: { hardening_restrict_rest_api: false, hardening_rest_routes_log: false },
        },
        {
            value: 'learning',
            label: __('Watch only', 'forge12-security'),
            settings: { hardening_restrict_rest_api: false, hardening_rest_routes_log: true },
        },
        {
            value: 'on',
            label: __('On', 'forge12-security'),
            settings: { hardening_restrict_rest_api: true, hardening_rest_routes_log: true },
        },
    ];

    const explanation = {
        off: __('Anonymous requests are answered, and nothing is written down.', 'forge12-security'),
        learning: __('Nothing is refused. Every route an anonymous caller asks for is written down, so you can see what switching this on would break before it breaks.', 'forge12-security'),
        on: __('Anonymous requests are refused, except for the routes you have opened.', 'forge12-security'),
    }[state];

    return (
        <div className="f12-hardening-row">
            <div className="f12-hardening-row__left">
                <div className={`f12-hardening-icon ${restricting ? 'f12-hardening-icon--active' : ''}`}>
                    {restricting ? <Check size={12} /> : (recording ? <Eye size={12} /> : <AlertTriangle size={12} />)}
                </div>
                <div>
                    <div className="f12-hardening-row__label">
                        <span>{__('Restrict REST API', 'forge12-security')}</span>
                        {'learning' === state && (
                            <span className="f12-badge f12-badge--warning" style={{ marginLeft: 8 }}>
                                {__('watching, not blocking', 'forge12-security')}
                            </span>
                        )}
                    </div>
                    <p className="f12-hardening-row__desc">
                        {explanation}
                        {' '}
                        <Link to={ROUTES.REST_ROUTES}>
                            {__('See which routes are asked for, and open the ones you need.', 'forge12-security')}
                        </Link>
                    </p>
                </div>
            </div>
            <div className="f12-btn-group" role="group" style={{ display: 'flex', gap: 4, flexWrap: 'nowrap' }}>
                {choices.map((choice) => (
                    <button
                        key={choice.value}
                        type="button"
                        className={`f12-btn f12-btn--small ${state === choice.value ? 'f12-btn--primary' : ''}`}
                        style={{ whiteSpace: 'nowrap' }}
                        onClick={() => onChange(choice.settings)}
                    >
                        {choice.label}
                    </button>
                ))}
            </div>
        </div>
    );
};

const Hardening = () => {
    const { settings, saveSettings, toggleModule } = useSettings();
    const { post } = useApi();
    const debouncedSave = useDebouncedSave(saveSettings);

    const moduleOn = !!settings.module_hardening;

    // What the login slug gets appended to. The site root is the admin URL
    // without its wp-admin/ tail; both are localised, and either way it ends
    // in exactly one slash.
    const siteBase = (
        window.f12Security?.homeUrl
        || (window.f12Security?.adminUrl || '').replace(/wp-admin\/?$/, '')
        || '/'
    ).replace(/\/*$/, '/');

    const [localValues, setLocalValues] = useState({});
    const [testing, setTesting] = useState(false);
    const [testResult, setTestResult] = useState(null);

    // Checks the key as it stands in the field rather than as stored, so it can
    // be checked before the debounced save has caught up. A field still showing
    // the mask that stands in for a saved secret is sent as empty, because the
    // mask is not the key — the server then checks the stored one.
    const SECRET_MASK = '••••••••';

    const testKey = async () => {
        setTesting(true);
        setTestResult(null);
        try {
            const typed = localValues.hardening_silentshield_api_key ?? '';
            setTestResult(await post('/hardening/silentshield/test', {
                key: typed === SECRET_MASK ? '' : typed,
            }));
        } catch (e) {
            setTestResult({ ok: false, message: __('The check could not be run.', 'forge12-security') });
        } finally {
            setTesting(false);
        }
    };

    useEffect(() => {
        setLocalValues((prev) => ({
            hardening_revisions_count: prev.hardening_revisions_count ?? settings.hardening_revisions_count ?? 5,
            hardening_session_hours: prev.hardening_session_hours ?? settings.hardening_session_hours ?? 12,
            hardening_csp_header: prev.hardening_csp_header ?? settings.hardening_csp_header ?? '',
            hardening_custom_login_slug: prev.hardening_custom_login_slug ?? settings.hardening_custom_login_slug ?? '',
            hardening_password_min_length: prev.hardening_password_min_length ?? settings.hardening_password_min_length ?? 12,
            hardening_silentshield_api_key: prev.hardening_silentshield_api_key ?? settings.hardening_silentshield_api_key ?? '',
        }));
    }, [
        settings.hardening_revisions_count, settings.hardening_session_hours,
        settings.hardening_csp_header, settings.hardening_custom_login_slug,
        settings.hardening_password_min_length,
        settings.hardening_silentshield_api_key,
    ]);

    const handleToggle = async (key, value) => {
        const result = await saveSettings({ [key]: value });
        if (result) {
            showToast(__('Setting updated.', 'forge12-security'));
        }
    };

    const handleInput = (key, value) => {
        setLocalValues((prev) => ({ ...prev, [key]: value }));
        debouncedSave(key, value);
    };

    // Rules in the site root's .htaccess are part of Forge12 Security Pro;
    // they only count where the add-on provides them.
    const RootHtaccess = getSection('hardening', 'root_htaccess');
    const rootToggles = typeof RootHtaccess === 'function'
        ? ['hardening_disable_directory_listing', 'hardening_block_sensitive_files']
        : [];

    const hardeningToggles = [
        'hardening_disable_xmlrpc', 'hardening_disable_file_edit', 'hardening_force_ssl_admin',
        'hardening_auto_update_core', 'hardening_prevent_user_enum', 'hardening_restrict_rest_api',
        'hardening_disable_app_passwords', 'hardening_login_honeypot', 'hardening_silentshield_enabled',
        'hardening_strong_passwords', 'hardening_block_php_uploads', ...rootToggles,
        'hardening_disable_pingbacks', 'hardening_disable_emojis',
        'hardening_limit_revisions', 'hardening_short_sessions', 'hardening_limit_sessions',
        'hardening_comment_honeypot', 'hardening_security_headers',
    ];

    const enabledCount = useMemo(() => {
        return hardeningToggles.filter((key) => !!settings[key]).length;
    }, [settings]);

    const progressPercent = Math.round((enabledCount / hardeningToggles.length) * 100);

    return (
        <div className="f12-hardening f12-animate-fade-in">
            <h2>{__('Hardening', 'forge12-security')}</h2>

            {/* Every extension on this page leaves its on_init() while the
                module is off. The switches below then keep their green ticks
                and change nothing — a site was found reporting "55% secured"
                with its user list open to the world. */}
            {!moduleOn && (
                <div className="f12-notice f12-notice--danger" style={{ marginBottom: 16 }}>
                    <span style={{ flex: '1 1 320px' }}>
                        <strong>{__('None of this is in force.', 'forge12-security')}</strong>{' '}
                        {__('The Hardening module is switched off, so every measure below is a setting that is remembered and not applied — whatever its switch shows.', 'forge12-security')}
                    </span>
                    <button
                        className="f12-btn f12-btn--small f12-btn--primary"
                        style={{ marginLeft: 'auto' }}
                        onClick={() => toggleModule('hardening', true).then(() => showToast(__('Hardening is on. The measures below now apply.', 'forge12-security')))}
                    >
                        {__('Switch the module on', 'forge12-security')}
                    </button>
                </div>
            )}

            <div className="f12-status-header">
                <div className="f12-status-header__icon">
                    <Shield size={20} />
                </div>
                <div className="f12-status-header__content">
                    <span className="f12-status-header__title">{__('Hardening Status', 'forge12-security')}</span>
                    <span className="f12-status-header__subtitle">
                        {moduleOn
                            ? `${enabledCount} ${__('of', 'forge12-security')} ${hardeningToggles.length} ${__('measures active', 'forge12-security')}`
                            : sprintf(
                                /* translators: %d: number of measures switched on but not applied */
                                __('%d measures set, none applied', 'forge12-security'),
                                enabledCount
                            )}
                    </span>
                </div>
                <span className={`f12-badge f12-badge--${!moduleOn ? 'danger' : progressPercent >= 80 ? 'success' : progressPercent >= 50 ? 'warning' : 'danger'}`}>
                    {moduleOn
                        ? `${progressPercent}% ${__('secured', 'forge12-security')}`
                        : __('Module off', 'forge12-security')}
                </span>
            </div>

            {/* WordPress Core */}
            <Card title={__('WordPress Core', 'forge12-security')}>
                <div className="f12-hardening-list">
                    <HardeningRow
                        enabled={!!settings.hardening_disable_xmlrpc}
                        onToggle={(v) => handleToggle('hardening_disable_xmlrpc', v)}
                        label={__('Disable XML-RPC', 'forge12-security')}
                        description={__('Disables the XML-RPC interface', 'forge12-security')}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_disable_file_edit}
                        onToggle={(v) => handleToggle('hardening_disable_file_edit', v)}
                        label={__('Disable File Editor', 'forge12-security')}
                        description={__('Disables the Theme/Plugin Editor', 'forge12-security')}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_force_ssl_admin}
                        onToggle={(v) => handleToggle('hardening_force_ssl_admin', v)}
                        label={__('Force SSL Admin', 'forge12-security')}
                        description={__('Forces HTTPS in the admin area', 'forge12-security')}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_auto_update_core}
                        onToggle={(v) => handleToggle('hardening_auto_update_core', v)}
                        label={__('Core Auto-Updates', 'forge12-security')}
                        description={__('Automatic WordPress updates', 'forge12-security')}
                    />
                    {/* Shows whether a slug is set; the field below is what sets
                        it. Clickable, it looked like a switch that did nothing. */}
                    <HardeningRow
                        enabled={!!localValues.hardening_custom_login_slug}
                        onToggle={() => {}}
                        disabled
                        label={__('Custom Login URL', 'forge12-security')}
                        description={__('Changes the login URL', 'forge12-security')}
                    />
                </div>
                    <div className="f12-hardening-expand">
                        <div className="f12-form-group">
                            <label htmlFor="f12-login-slug">{__('Custom Login URL', 'forge12-security')}</label>
                            <div className="f12-input-prefix">
                                {/* The site's own address rather than a bare slash: what is
                                    being built here is a URL, and half of it is already
                                    decided. Without the scheme, which is the one part of it
                                    nobody needs to read and the part that costs the most
                                    room. */}
                                <span className="f12-input-prefix__label" title={siteBase}>
                                    {siteBase.replace(/^https?:\/\//, '')}
                                </span>
                                <input
                                    id="f12-login-slug"
                                    type="text"
                                    value={localValues.hardening_custom_login_slug ?? ''}
                                    onChange={(e) => handleInput('hardening_custom_login_slug', e.target.value.replace(/[^a-z0-9_-]/gi, '').toLowerCase())}
                                    placeholder="my-login"
                                    spellCheck="false"
                                    autoComplete="off"
                                />
                            </div>
                            <small>
                                {localValues.hardening_custom_login_slug
                                    ? __('Write this address down. Once it is saved, wp-login.php answers with 404 and this is the only way in.', 'forge12-security')
                                    : __('Leave empty to use the standard wp-login.php.', 'forge12-security')}
                            </small>
                        </div>
                    </div>
            </Card>

            {/* User & API Protection */}
            <Card title={__('User & API Protection', 'forge12-security')}>
                <div className="f12-hardening-list">
                    <HardeningRow
                        enabled={!!settings.hardening_prevent_user_enum}
                        onToggle={(v) => handleToggle('hardening_prevent_user_enum', v)}
                        label={__('Prevent User Enumeration', 'forge12-security')}
                        description={__('Blocks ?author=N queries', 'forge12-security')}
                    />
                    <RestApiRow
                        settings={settings}
                        onChange={async (next) => {
                            const result = await saveSettings(next);
                            if (result) {
                                showToast(__('Setting updated.', 'forge12-security'));
                            }
                        }}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_disable_app_passwords}
                        onToggle={(v) => handleToggle('hardening_disable_app_passwords', v)}
                        label={__('Disable Application Passwords', 'forge12-security')}
                        description={__('Removes the App Password feature', 'forge12-security')}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_login_honeypot}
                        onToggle={(v) => handleToggle('hardening_login_honeypot', v)}
                        label={__('Login Honeypot', 'forge12-security')}
                        description={__('Hidden field against bots', 'forge12-security')}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_silentshield_enabled}
                        onToggle={(v) => handleToggle('hardening_silentshield_enabled', v)}
                        label={__('SilentShield behaviour check', 'forge12-security')}
                        description={__('Tells a person filling in the login form from a script doing it', 'forge12-security')}
                    />
                </div>
                {!!settings.hardening_silentshield_enabled && (
                    <div className="f12-hardening-expand">
                        <div className="f12-form-group">
                            <label>{__('API Key', 'forge12-security')}</label>
                            <input
                                type="password"
                                value={localValues.hardening_silentshield_api_key ?? ''}
                                onChange={(e) => handleInput('hardening_silentshield_api_key', e.target.value)}
                                placeholder="ss_..."
                            />
                            <small>
                                {__('Without a key nothing is checked and every login proceeds as before. The check runs on the login, registration and password reset forms only, never on the pages your visitors read.', 'forge12-security')}
                                {' '}
                                <a href="https://silentshield.io" target="_blank" rel="noopener noreferrer">
                                    {__('Get a key at silentshield.io', 'forge12-security')} <ExternalLink size={11} />
                                </a>
                            </small>
                        </div>

                        {/* A wrong key produces no error anywhere — the check fails
                            open, so logins simply carry on unprotected. Silence is
                            the worst report a security feature can give, so there
                            has to be a way to ask. */}
                        <div className="f12-btn-group" style={{ marginTop: 10 }}>
                            {/* Not disabled on an empty field. The stored key is
                                masked before it reaches the browser, so an empty
                                input does not mean there is no key — and gating
                                on it would leave anybody who already saved one
                                unable to check it without typing it again. The
                                endpoint falls back to the stored key and says so
                                when there is none. */}
                            <button
                                className="f12-btn f12-btn--small"
                                disabled={testing}
                                onClick={testKey}
                            >
                                {testing ? __('Checking…', 'forge12-security') : __('Check key', 'forge12-security')}
                            </button>
                        </div>

                        {testResult && (
                            <div
                                className={`f12-notice${testResult.ok ? '' : ' f12-notice--warning'}`}
                                style={{ marginTop: 10 }}
                            >
                                {testResult.message}
                            </div>
                        )}

                        <p className="f12-text-secondary" style={{ fontSize: 12, marginTop: 10 }}>
                            {__('If the service cannot be reached, the login is allowed through rather than refused. Being locked out of your own site is the worse of the two failures, so that is the side this errs on.', 'forge12-security')}
                        </p>
                    </div>
                )}
            </Card>

            {/* Password Policy */}
            <Card title={__('Password Policy', 'forge12-security')}>
                <div className="f12-hardening-list">
                    <HardeningRow
                        enabled={!!settings.hardening_strong_passwords}
                        onToggle={(v) => handleToggle('hardening_strong_passwords', v)}
                        label={__('Enforce Strong Passwords', 'forge12-security')}
                        description={__('Minimum requirements for passwords', 'forge12-security')}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_hibp_check}
                        onToggle={(v) => handleToggle('hardening_hibp_check', v)}
                        label={__('HIBP Password Check', 'forge12-security')}
                        description={__('Checks against compromised passwords', 'forge12-security')}
                    />
                </div>
                {!!settings.hardening_strong_passwords && (
                    <div className="f12-hardening-expand">
                        <div className="f12-form-group">
                            <label>{__('Minimum Length', 'forge12-security')}</label>
                            <input
                                type="number"
                                min="6"
                                max="128"
                                value={localValues.hardening_password_min_length ?? 12}
                                onChange={(e) => handleInput('hardening_password_min_length', parseInt(e.target.value, 10) || 6)}
                                style={{ width: 80 }}
                            />
                        </div>
                        <div style={{ marginTop: 8 }}>
                            <Toggle
                                checked={!!settings.hardening_password_require_uppercase}
                                onChange={(v) => handleToggle('hardening_password_require_uppercase', v)}
                                label={__('Require Uppercase Letter', 'forge12-security')}
                            />
                        </div>
                        <div style={{ marginTop: 8 }}>
                            <Toggle
                                checked={!!settings.hardening_password_require_numbers}
                                onChange={(v) => handleToggle('hardening_password_require_numbers', v)}
                                label={__('Require Number', 'forge12-security')}
                            />
                        </div>
                        <div style={{ marginTop: 8 }}>
                            <Toggle
                                checked={!!settings.hardening_password_require_special}
                                onChange={(v) => handleToggle('hardening_password_require_special', v)}
                                label={__('Require Special Character', 'forge12-security')}
                            />
                        </div>
                    </div>
                )}
            </Card>

            {/* File System Protection */}
            <Card title={__('File System Protection', 'forge12-security')}>
                <div className="f12-hardening-list">
                    <HardeningRow
                        enabled={!!settings.hardening_block_php_uploads}
                        onToggle={(v) => handleToggle('hardening_block_php_uploads', v)}
                        label={__('Block PHP in Uploads', 'forge12-security')}
                        description={__('Prevents PHP execution in /uploads/', 'forge12-security')}
                    />
                    {typeof RootHtaccess === 'function' && (
                        <RootHtaccess settings={settings} onToggle={handleToggle} Row={HardeningRow} />
                    )}
                </div>
            </Card>

            {/* Content & Performance */}
            <Card title={__('Content & Performance', 'forge12-security')}>
                <div className="f12-hardening-list">
                    <HardeningRow
                        enabled={!!settings.hardening_disable_pingbacks}
                        onToggle={(v) => handleToggle('hardening_disable_pingbacks', v)}
                        label={__('Disable Pingbacks', 'forge12-security')}
                        description={__('Removes pingback and trackback support', 'forge12-security')}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_disable_emojis}
                        onToggle={(v) => handleToggle('hardening_disable_emojis', v)}
                        label={__('Disable Emojis', 'forge12-security')}
                        description={__('Removes emoji scripts for better performance', 'forge12-security')}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_limit_revisions}
                        onToggle={(v) => handleToggle('hardening_limit_revisions', v)}
                        label={__('Limit Post Revisions', 'forge12-security')}
                        description={__('Limits stored post revisions', 'forge12-security')}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_short_sessions}
                        onToggle={(v) => handleToggle('hardening_short_sessions', v)}
                        label={__('Shorter Session Lifetime', 'forge12-security')}
                        description={__('Reduces authentication cookie lifetime', 'forge12-security')}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_limit_sessions}
                        onToggle={(v) => handleToggle('hardening_limit_sessions', v)}
                        label={__('Limit Concurrent Sessions', 'forge12-security')}
                        description={__('Destroys other sessions on login', 'forge12-security')}
                    />
                    <HardeningRow
                        enabled={!!settings.hardening_comment_honeypot}
                        onToggle={(v) => handleToggle('hardening_comment_honeypot', v)}
                        label={__('Comment Spam Protection', 'forge12-security')}
                        description={__('Hidden field in comment forms against bots', 'forge12-security')}
                    />
                </div>
                {(!!settings.hardening_limit_revisions || !!settings.hardening_short_sessions) && (
                    <div className="f12-hardening-expand">
                        {!!settings.hardening_limit_revisions && (
                            <div className="f12-form-group">
                                <label>{__('Max Revisions', 'forge12-security')}</label>
                                <input
                                    type="number"
                                    min="1"
                                    max="100"
                                    value={localValues.hardening_revisions_count ?? 5}
                                    onChange={(e) => handleInput('hardening_revisions_count', parseInt(e.target.value, 10) || 1)}
                                    style={{ width: 80 }}
                                />
                            </div>
                        )}
                        {!!settings.hardening_short_sessions && (
                            <div className="f12-form-group" style={{ marginTop: !!settings.hardening_limit_revisions ? 8 : 0 }}>
                                <label>{__('Session Hours', 'forge12-security')}</label>
                                <input
                                    type="number"
                                    min="1"
                                    max="720"
                                    value={localValues.hardening_session_hours ?? 12}
                                    onChange={(e) => handleInput('hardening_session_hours', parseInt(e.target.value, 10) || 1)}
                                    style={{ width: 80 }}
                                />
                            </div>
                        )}
                    </div>
                )}
            </Card>

            {/* Security Headers */}
            <Card title={__('Security Headers', 'forge12-security')}>
                <div className="f12-hardening-list">
                    <HardeningRow
                        enabled={!!settings.hardening_security_headers}
                        onToggle={(v) => handleToggle('hardening_security_headers', v)}
                        label={__('HSTS & X-Frame-Options', 'forge12-security')}
                        description={__('Automatic Security Headers', 'forge12-security')}
                    />
                </div>
                <div className="f12-hardening-expand">
                    <div className="f12-form-group">
                        <label>{__('Content-Security-Policy', 'forge12-security')}</label>
                        <textarea
                            rows="3"
                            value={localValues.hardening_csp_header ?? ''}
                            onChange={(e) => handleInput('hardening_csp_header', e.target.value)}
                            placeholder="default-src 'self'; script-src 'self' 'unsafe-inline';"
                        />
                        <small>{__('Leave empty to disable. Applied to frontend pages only.', 'forge12-security')}</small>
                    </div>
                </div>
            </Card>

            {/* Security Audit */}
            <Card title={__('Security Audit', 'forge12-security')}>
                <SecurityAudit />
            </Card>
        </div>
    );
};

export default Hardening;

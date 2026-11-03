import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import Card from './Card';
import Toggle from './Toggle';
import { showToast } from './Toast';
import useApi from '../hooks/useApi';
import { Shield, Zap, Lock } from 'lucide-react';

const TOTAL_STEPS = 5;

const SECURITY_LEVELS = [
    {
        key: 'basic',
        label: __('Basic', 'forge12-security'),
        recommended: true,
        icon: Shield,
        description: __('Essential security for most sites. Enables core protections without affecting performance.', 'forge12-security'),
        modules: {
            module_firewall: true,
            module_hardening: true,
            module_logging: true,
            module_rate_limit: false,
            module_2fa: false,
            module_file_scanner: true,
            module_db_scanner: false,
        },
    },
    {
        key: 'standard',
        label: __('Standard', 'forge12-security'),
        recommended: false,
        icon: Zap,
        description: __('Enhanced security with rate limiting and two-factor authentication for stronger protection.', 'forge12-security'),
        modules: {
            module_firewall: true,
            module_hardening: true,
            module_logging: true,
            module_rate_limit: true,
            module_2fa: true,
            module_file_scanner: true,
            module_db_scanner: false,
        },
    },
    {
        key: 'maximum',
        label: __('Maximum', 'forge12-security'),
        recommended: false,
        icon: Lock,
        description: __('Full protection with all security modules enabled including file scanning and monitoring.', 'forge12-security'),
        modules: {
            module_firewall: true,
            module_hardening: true,
            module_logging: true,
            module_rate_limit: true,
            module_2fa: true,
            module_file_scanner: true,
            module_db_scanner: true,
        },
    },
];

const OnboardingWizard = ({ onComplete }) => {
    const { post } = useApi();

    // Wizard state
    const [currentStep, setCurrentStep] = useState(1);
    const [completedSteps, setCompletedSteps] = useState(new Set());

    // Step 2: Security level
    const [securityLevel, setSecurityLevel] = useState('basic');

    // Step 3: Login protection
    const [loginSettings, setLoginSettings] = useState({
        honeypot_enabled: true,
        silentshield_enabled: false,
    });

    // Step 4: Notifications — prefilled with the site admin email so alerts
    // are never silently disabled after onboarding.
    const [notificationEmail, setNotificationEmail] = useState(window.f12Security?.adminEmail || '');

    // Step 4: the one lookup that leaves this server. Unchecked, and it stays
    // unchecked unless somebody says otherwise — nothing may contact a third
    // party because a plugin was installed.
    const [vulnerabilityLookup, setVulnerabilityLookup] = useState(false);
    const [signatureFeed, setSignatureFeed] = useState(false);

    // Loading
    const [applying, setApplying] = useState(false);

    const goNext = () => {
        setCompletedSteps((prev) => new Set(prev).add(currentStep));
        if (currentStep < TOTAL_STEPS) {
            setCurrentStep(currentStep + 1);
        }
    };

    const goBack = () => {
        if (currentStep > 1) {
            setCurrentStep(currentStep - 1);
        }
    };

    const handleSkip = () => {
        goNext();
    };

    const handleApply = async () => {
        setApplying(true);
        try {
            // Send the chosen level (the server holds the canonical per-level
            // preset) plus the individual login-protection overrides mapped to
            // their real setting keys. Brute-force protection is always active,
            // so it has no toggle to forward.
            const payload = {
                level: securityLevel,
                hardening_login_honeypot: loginSettings.honeypot_enabled,
                hardening_silentshield_enabled: loginSettings.silentshield_enabled,
                notification_email: notificationEmail,
                // Two settings, one question. The step inside a full scan and
                // the daily standalone check reach the same third party, so
                // they follow the same answer.
                scanner_step_vulnerability: vulnerabilityLookup,
                scanner_vuln_check: vulnerabilityLookup,
                signature_feed_enabled: signatureFeed,
            };

            await post('/onboarding/apply', payload);
            await post('/onboarding/complete');
            showToast(__('Security settings applied successfully!', 'forge12-security'));

            if (onComplete) {
                onComplete();
            }
        } catch (err) {
            showToast(__('Failed to apply settings. Please try again.', 'forge12-security'), 'error');
        } finally {
            setApplying(false);
        }
    };

    const getSelectedLevel = () => SECURITY_LEVELS.find((l) => l.key === securityLevel);

    const renderStepIndicator = () => (
        <div style={{ display: 'flex', justifyContent: 'center', gap: 8, marginBottom: 32 }}>
            {Array.from({ length: TOTAL_STEPS }).map((_, i) => {
                const step = i + 1;
                const isActive = step === currentStep;
                const isCompleted = completedSteps.has(step);

                return (
                    <div key={step} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <div
                            style={{
                                width: 36,
                                height: 36,
                                borderRadius: '50%',
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'center',
                                fontWeight: 600,
                                fontSize: 14,
                                background: isActive
                                    ? 'var(--f12-primary, hsl(217, 91%, 60%))'
                                    : isCompleted
                                        ? 'var(--f12-success, hsl(142, 71%, 45%))'
                                        : 'var(--f12-muted)',
                                color: isActive || isCompleted ? '#fff' : 'var(--f12-text-secondary)',
                                transition: 'all 0.2s',
                            }}
                        >
                            {isCompleted && !isActive ? '✓' : step}
                        </div>
                        {step < TOTAL_STEPS && (
                            <div
                                style={{
                                    width: 40,
                                    height: 2,
                                    background: isCompleted ? 'var(--f12-success, hsl(142, 71%, 45%))' : 'var(--f12-muted)',
                                    transition: 'background 0.2s',
                                }}
                            />
                        )}
                    </div>
                );
            })}
        </div>
    );

    const renderNavigation = () => (
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 24, paddingTop: 16, borderTop: '1px solid var(--f12-border)' }}>
            <div>
                {currentStep > 1 && (
                    <button className="f12-btn" onClick={goBack}>
                        {__('Back', 'forge12-security')}
                    </button>
                )}
            </div>
            <div className="f12-btn-group">
                <button className="f12-btn" onClick={handleSkip}>
                    {__('Skip', 'forge12-security')}
                </button>
                {currentStep < TOTAL_STEPS ? (
                    <button className="f12-btn f12-btn--primary" onClick={goNext}>
                        {__('Next', 'forge12-security')}
                    </button>
                ) : (
                    <button className="f12-btn f12-btn--primary" onClick={handleApply} disabled={applying}>
                        {applying && <span className="f12-spinner" />}
                        {__('Activate', 'forge12-security')}
                    </button>
                )}
            </div>
        </div>
    );

    const renderStep1 = () => (
        <div style={{ textAlign: 'center', padding: '20px 0' }}>
            <div style={{ marginBottom: 20 }}>
                <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="var(--f12-primary, hsl(217, 91%, 60%))" strokeWidth="1.5">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                </svg>
            </div>
            <h3 style={{ marginBottom: 12 }}>{__('Welcome to Forge12 Security', 'forge12-security')}</h3>
            <p className="f12-text-secondary" style={{ maxWidth: 500, margin: '0 auto' }}>
                {__('This wizard will help you configure the essential security settings for your WordPress site. It only takes a few minutes to set up comprehensive protection.', 'forge12-security')}
            </p>
            <button className="f12-btn f12-btn--primary" onClick={goNext} style={{ marginTop: 24 }}>
                {__('Get Started', 'forge12-security')}
            </button>
        </div>
    );

    const renderStep2 = () => (
        <div>
            <h3 style={{ marginBottom: 8 }}>{__('Choose Your Security Level', 'forge12-security')}</h3>
            <p className="f12-text-secondary" style={{ marginBottom: 20 }}>
                {__('Select a preset that matches your needs. You can always adjust individual settings later.', 'forge12-security')}
            </p>
            <div className="f12-grid f12-grid--3">
                {SECURITY_LEVELS.map((level) => {
                    const IconComponent = level.icon;
                    const isSelected = securityLevel === level.key;
                    return (
                        <div
                            key={level.key}
                            onClick={() => setSecurityLevel(level.key)}
                            style={{
                                padding: 20,
                                borderRadius: 8,
                                border: `2px solid ${isSelected ? 'var(--f12-primary, hsl(217, 91%, 60%))' : 'var(--f12-border)'}`,
                                background: isSelected ? 'var(--f12-primary-light, rgba(59, 130, 246, 0.05))' : 'transparent',
                                cursor: 'pointer',
                                transition: 'all 0.2s',
                                textAlign: 'center',
                            }}
                        >
                            <IconComponent size={32} style={{ color: isSelected ? 'var(--f12-primary)' : 'var(--f12-text-secondary)', marginBottom: 8 }} />
                            <h4 style={{ margin: '0 0 4px' }}>
                                {level.label}
                                {level.recommended && (
                                    <span style={{ fontSize: 11, color: 'var(--f12-success)', marginLeft: 6 }}>
                                        {__('Recommended', 'forge12-security')}
                                    </span>
                                )}
                            </h4>
                            <p className="f12-text-secondary" style={{ fontSize: 13, marginBottom: 12 }}>{level.description}</p>
                            <div style={{ textAlign: 'left', fontSize: 13 }}>
                                {Object.entries(level.modules).map(([key, enabled]) => (
                                    <div key={key} style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 4 }}>
                                        <span style={{ color: enabled ? 'var(--f12-success)' : 'var(--f12-text-secondary)' }}>
                                            {enabled ? '✓' : '✗'}
                                        </span>
                                        <span>{key.replace('module_', '').replace(/_/g, ' ')}</span>
                                    </div>
                                ))}
                            </div>
                        </div>
                    );
                })}
            </div>
        </div>
    );

    const renderStep3 = () => (
        <div>
            <h3 style={{ marginBottom: 8 }}>{__('Login Protection', 'forge12-security')}</h3>
            <p className="f12-text-secondary" style={{ marginBottom: 20 }}>
                {__('Configure how your login page is protected against automated attacks.', 'forge12-security')}
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                <Toggle
                    checked={loginSettings.honeypot_enabled}
                    onChange={(v) => setLoginSettings({ ...loginSettings, honeypot_enabled: v })}
                    label={__('Honeypot Protection', 'forge12-security')}
                    description={__('Adds invisible fields to catch bots trying to submit login forms.', 'forge12-security')}
                />
                {/* Always on, and never sent: a switch here let people turn
                    off something that stayed on, and the summary then said so. */}
                <Toggle
                    checked
                    disabled
                    onChange={() => {}}
                    label={__('Brute Force Protection', 'forge12-security')}
                    description={__('Limits login attempts and locks out IPs after too many failures.', 'forge12-security')}
                />
                <Toggle
                    checked={loginSettings.silentshield_enabled}
                    onChange={(v) => setLoginSettings({ ...loginSettings, silentshield_enabled: v })}
                    label={__('SilentShield', 'forge12-security')}
                    description={__('Tells a person filling in the login form from a script doing it. Needs an API key on the SilentShield page.', 'forge12-security')}
                />
            </div>
        </div>
    );

    const renderStep4 = () => (
        <div>
            <h3 style={{ marginBottom: 8 }}>{__('Notifications', 'forge12-security')}</h3>
            <p className="f12-text-secondary" style={{ marginBottom: 20 }}>
                {__('Enter an email address to receive security notifications and alerts.', 'forge12-security')}
            </p>
            <div className="f12-form-group">
                <label>{__('Notification Email', 'forge12-security')}</label>
                <input
                    type="email"
                    value={notificationEmail}
                    onChange={(e) => setNotificationEmail(e.target.value)}
                    placeholder="admin@example.com"
                />
                <small>{__('Security alerts and scan results will be sent to this email address.', 'forge12-security')}</small>
            </div>

            <h3 style={{ margin: '28px 0 8px' }}>{__('Vulnerability lookups', 'forge12-security')}</h3>
            <p className="f12-text-secondary" style={{ marginBottom: 12 }}>
                {__('Everything else this plugin does happens on your own server. This is the exception, so it is off until you say otherwise.', 'forge12-security')}
            </p>
            <div className="f12-form-group">
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
                    <input
                        type="checkbox"
                        checked={vulnerabilityLookup}
                        onChange={(e) => setVulnerabilityLookup(e.target.checked)}
                        style={{ marginTop: 3 }}
                    />
                    <span>
                        {__('Check my plugins and themes against the public vulnerability database', 'forge12-security')}
                    </span>
                </label>
                <small>
                    {__('Sends the slug and version number of each installed plugin and theme to wpvulnerability.net, once a day. No address, no content, nothing about your visitors. Without it, known vulnerabilities in other plugins go unreported here.', 'forge12-security')}
                </small>
            </div>

            <div className="f12-form-group">
                <label style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
                    <input
                        type="checkbox"
                        checked={signatureFeed}
                        onChange={(e) => setSignatureFeed(e.target.checked)}
                        style={{ marginTop: 3 }}
                    />
                    <span>
                        {__('Keep the malware and firewall signatures up to date', 'forge12-security')}
                    </span>
                </label>
                <small>
                    {__('Fetches the current signed rule set from api.forge12.com twice a day and applies it after checking its signature. Sends this plugin\'s version and the number of the rule set already held — no address, no content, nothing about your visitors. Without it the plugin keeps using the signatures it was shipped with, which age.', 'forge12-security')}
                </small>
            </div>
        </div>
    );

    const renderStep5 = () => {
        const selectedLevel = getSelectedLevel();
        return (
            <div>
                <h3 style={{ marginBottom: 8 }}>{__('Summary', 'forge12-security')}</h3>
                <p className="f12-text-secondary" style={{ marginBottom: 20 }}>
                    {__('Review your settings before activating security protection.', 'forge12-security')}
                </p>

                <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                    <div style={{ padding: 16, background: 'var(--f12-muted)', borderRadius: 8 }}>
                        <h4 style={{ margin: '0 0 8px' }}>{__('Security Level', 'forge12-security')}</h4>
                        <p>{selectedLevel.label} - {selectedLevel.description}</p>
                    </div>

                    <div style={{ padding: 16, background: 'var(--f12-muted)', borderRadius: 8 }}>
                        <h4 style={{ margin: '0 0 8px' }}>{__('Login Protection', 'forge12-security')}</h4>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 13 }}>
                            <span>
                                {loginSettings.honeypot_enabled ? '✓' : '✗'} {__('Honeypot Protection', 'forge12-security')}
                            </span>
                            <span>
                                ✓ {__('Brute Force Protection', 'forge12-security')}
                            </span>
                            <span>
                                {loginSettings.silentshield_enabled ? '✓' : '✗'} {__('SilentShield', 'forge12-security')}
                            </span>
                        </div>
                    </div>

                    {notificationEmail && (
                        <div style={{ padding: 16, background: 'var(--f12-muted)', borderRadius: 8 }}>
                            <h4 style={{ margin: '0 0 8px' }}>{__('Notifications', 'forge12-security')}</h4>
                            <p>{notificationEmail}</p>
                        </div>
                    )}

                    <div style={{ padding: 16, background: 'var(--f12-muted)', borderRadius: 8 }}>
                        <h4 style={{ margin: '0 0 8px' }}>{__('Outbound requests', 'forge12-security')}</h4>
                        {!vulnerabilityLookup && !signatureFeed && securityLevel !== 'maximum' && (
                            <p style={{ fontSize: 13 }}>
                                {__('None. Nothing about this site is sent to a third party.', 'forge12-security')}
                            </p>
                        )}
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 13 }}>
                            {vulnerabilityLookup && (
                                <span>{__('wpvulnerability.net — plugin and theme versions, once a day', 'forge12-security')}</span>
                            )}
                            {signatureFeed && (
                                <span>{__('api.forge12.com — this plugin\'s version and the number of the rule set already held, twice a day', 'forge12-security')}</span>
                            )}
                            {securityLevel === 'maximum' && (
                                <span>
                                    {__('api.pwnedpasswords.com — the first five characters of a password hash when somebody sets a password. The password itself never leaves this server.', 'forge12-security')}
                                </span>
                            )}
                        </div>
                    </div>

                    <div style={{ padding: 16, background: 'var(--f12-muted)', borderRadius: 8 }}>
                        <h4 style={{ margin: '0 0 8px' }}>{__('Modules to Enable', 'forge12-security')}</h4>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 13 }}>
                            {Object.entries(selectedLevel.modules).map(([key, enabled]) => (
                                <span key={key} style={{ color: enabled ? 'var(--f12-success)' : 'var(--f12-text-secondary)' }}>
                                    {enabled ? '✓' : '✗'} {key.replace('module_', '').replace(/_/g, ' ')}
                                </span>
                            ))}
                        </div>
                    </div>
                </div>
            </div>
        );
    };

    return (
        <Card className="f12-onboarding-wizard">
            {renderStepIndicator()}

            {currentStep === 1 && renderStep1()}
            {currentStep === 2 && renderStep2()}
            {currentStep === 3 && renderStep3()}
            {currentStep === 4 && renderStep4()}
            {currentStep === 5 && renderStep5()}

            {currentStep > 1 && renderNavigation()}
        </Card>
    );
};

export default OnboardingWizard;

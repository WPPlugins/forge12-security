import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Card from '../components/Card';
import DataTable from '../components/DataTable';
import StatusBadge from '../components/StatusBadge';
import Modal from '../components/Modal';
import Skeleton from '../components/Skeleton';
import Toggle from '../components/Toggle';
import { showToast } from '../components/Toast';
import useApi from '../hooks/useApi';
import qrcode from 'qrcode-generator';

/**
 * Draw the enrolment QR code here, in this browser, and nowhere else.
 *
 * Until now the image came from api.qrserver.com with the otpauth:// URI in the
 * query string — so the shared secret of the second factor was handed to a
 * third party on every enrolment and sat in their access log. Whoever holds
 * that secret can generate valid codes for the account forever. For a security
 * plugin that is not a privacy blemish; it is a hole in the very thing being
 * set up.
 *
 * qrcode-generator is MIT, has no dependencies of its own, and runs here. The
 * secret never leaves the page.
 *
 * @param {string} uri The otpauth:// URI.
 * @return {string} A data URI ready for <img src>, or an empty string.
 */
const renderQrCode = ( uri ) => {
	if ( ! uri ) {
		return '';
	}

	try {
		// Type 0 picks the smallest version the data fits into; 'M' is the
		// correction level authenticator apps expect.
		const qr = qrcode( 0, 'M' );
		qr.addData( uri );
		qr.make();

		// 6 px per module, 8 px quiet zone — about 200 px square, which is what
		// the external service was asked for.
		return qr.createDataURL( 6, 8 );
	} catch ( e ) {
		return '';
	}
};

/**
 * Which roles must carry a second factor, and how long they have to arrange it.
 *
 * The setting behind this has existed since 3.1.0 and the login side has always
 * acted on it — but nothing in either plugin could write it from a screen, so
 * the only way to switch it on was a hand-written REST call. The readme has
 * been advertising it the whole time.
 *
 * Roles come from the site, not from a list written here: a shop manager, a
 * membership role, anything a plugin registers is offered like the five
 * WordPress ships with.
 */
const RoleEnforcement = () => {
    const { get, post } = useApi();

    const [available, setAvailable] = useState({});
    const [roles, setRoles] = useState([]);
    const [graceDays, setGraceDays] = useState(0);
    const [loading, setLoading] = useState(true);
    const [failed, setFailed] = useState(false);
    const [saving, setSaving] = useState(false);

    // Enforcement rides on the two-factor module. With that off there is no
    // login check to enforce, so switches here would promise something the site
    // does not do.
    const moduleOn = window.f12Security?.settings?.module_2fa !== false;

    useEffect(() => {
        get('/2fa/enforce')
            .then((data) => {
                setRoles(data?.roles || []);
                setAvailable(data?.available || {});
                setGraceDays(Math.max(0, parseInt(data?.grace_period_days, 10) || 0));
            })
            .catch(() => setFailed(true))
            .finally(() => setLoading(false));
    }, []);

    const toggleRole = (role) => {
        setRoles((prev) => (prev.includes(role) ? prev.filter((r) => r !== role) : [...prev, role]));
    };

    const handleSave = async () => {
        setSaving(true);
        try {
            const result = await post('/2fa/enforce', { roles, grace_period_days: graceDays });
            setRoles(result?.roles || roles);
            showToast(__('Saved. The requirement applies from the next sign-in.', 'forge12-security'));
        } catch (err) {
            showToast(__('Failed to save the two-factor requirement.', 'forge12-security'), 'error');
        } finally {
            setSaving(false);
        }
    };

    const slugs = Object.keys(available);
    // A role that was required and has since been deleted stays in the option.
    // Hiding it would mean the next Save quietly drops a requirement nobody
    // decided to lift.
    const orphaned = roles.filter((r) => !slugs.includes(r));

    return (
        <Card title={__('Require two-factor authentication', 'forge12-security')}>
            <p className="f12-text-secondary" style={{ margin: '0 0 12px' }}>
                {__('Anyone holding one of these roles is sent to the setup screen after signing in, and stays there until a second factor is in place. Nobody is locked out by it: the sign-in itself still succeeds, and the grace period says how many days they may carry on working first.', 'forge12-security')}
            </p>

            {!moduleOn && (
                <p className="f12-notice f12-notice--warning" style={{ margin: '0 0 12px' }}>
                    {__('Two-factor authentication is switched off on this site. Roles chosen here are stored, but nothing is required of anybody until an administrator switches it on under Forge12 Security > Dashboard > Security Modules.', 'forge12-security')}
                </p>
            )}

            {failed ? (
                <p className="f12-notice f12-notice--danger">
                    {__('The current requirement could not be read. Nothing has been changed.', 'forge12-security')}
                </p>
            ) : loading ? (
                <div>
                    <Skeleton width={220} height={16} />
                    <Skeleton width={180} height={16} className="f12-skeleton--mt" />
                </div>
            ) : (
                <>
                    <div className="f12-role-toggle-list">
                        {slugs.map((role) => (
                            <div key={role} className="f12-role-toggle-item">
                                <span>{available[role]}</span>
                                <Toggle checked={roles.includes(role)} onChange={() => toggleRole(role)} />
                            </div>
                        ))}
                        {orphaned.map((role) => (
                            <div key={role} className="f12-role-toggle-item">
                                <span>
                                    {sprintf(
                                        /* translators: %s: the name of a role that no longer exists on this site */
                                        __('%s (this role no longer exists)', 'forge12-security'),
                                        role
                                    )}
                                </span>
                                <Toggle checked={true} onChange={() => toggleRole(role)} />
                            </div>
                        ))}
                    </div>

                    <div className="f12-role-enforcement-footer">
                        <div className="f12-form-inline">
                            <label htmlFor="f12-2fa-grace">{__('Grace period (days)', 'forge12-security')}</label>
                            <input
                                id="f12-2fa-grace"
                                type="number"
                                min="0"
                                max="90"
                                value={graceDays}
                                onChange={(e) => setGraceDays(Math.max(0, Math.min(90, parseInt(e.target.value, 10) || 0)))}
                                style={{ width: 80 }}
                            />
                            <small className="f12-text-secondary">
                                {__('0 means the setup screen appears at the next sign-in.', 'forge12-security')}
                            </small>
                        </div>
                        <button className="f12-btn f12-btn--primary" onClick={handleSave} disabled={saving}>
                            {saving && <span className="f12-spinner" />}
                            {__('Save', 'forge12-security')}
                        </button>
                    </div>
                </>
            )}
        </Card>
    );
};

const TwoFactor = () => {
    const { get, post, del } = useApi();

    // Anyone signed in may manage their own second factor; only an
    // administrator sees and resets other people's.
    const canManageUsers = window.f12Security?.canManageUsers !== false;

    // Current user 2FA state
    const [userStatus, setUserStatus] = useState(null);
    const [setupData, setSetupData] = useState(null);
    const [verificationCode, setVerificationCode] = useState('');
    const [currentCode, setCurrentCode] = useState('');
    const [resetPassword, setResetPassword] = useState('');
    const [recoveryCodes, setRecoveryCodes] = useState(null);

    // Admin: all users
    const [users, setUsers] = useState([]);

    // Loading states
    const [loading, setLoading] = useState(true);
    const [settingUp, setSettingUp] = useState(false);
    const [verifying, setVerifying] = useState(false);
    const [disabling, setDisabling] = useState(false);
    const [regenerating, setRegenerating] = useState(false);
    const [resettingUser, setResettingUser] = useState(null);

    // Confirm dialog
    const [confirmAction, setConfirmAction] = useState(null);
    const [confirmLoading, setConfirmLoading] = useState(false);

    // Reset 2FA modal
    const [resetUserId, setResetUserId] = useState(null);

    useEffect(() => {
        loadData().finally(() => setLoading(false));
    }, []);

    const loadUserStatus = useCallback(async () => {
        try {
            const data = await get('/2fa/status');
            setUserStatus(data);
        } catch (err) {
            console.error(err);
        }
    }, []);

    const loadUsers = useCallback(async () => {
        // Only an administrator may list other accounts; asking as anybody
        // else earns a 403 and a console error on a screen that is working
        // exactly as intended.
        if (!canManageUsers) {
            return;
        }

        try {
            const data = await get('/2fa/users');
            setUsers(data?.items || data || []);
        } catch (err) {
            console.error(err);
        }
    }, [canManageUsers]);

    const loadData = async () => {
        await Promise.all([loadUserStatus(), loadUsers()]);
    };

    const handleSetup = async (force = false) => {
        setSettingUp(true);
        try {
            const data = await post('/2fa/setup', force ? { force: true, current_code: currentCode } : {});
            setSetupData(data);
            setRecoveryCodes(null);
        } catch (err) {
            showToast(err.message || __('Failed to initiate 2FA setup.', 'forge12-security'), 'error');
        } finally {
            setSettingUp(false);
            setCurrentCode('');
        }
    };

    const handleVerify = async () => {
        if (!verificationCode) return;
        setVerifying(true);
        try {
            await post('/2fa/verify', { code: verificationCode });
            // The codes come with the secret, from /2fa/setup — this used to
            // read them off the verify response, which has never carried them,
            // so nobody was ever shown a recovery code and the only way back
            // into a locked-out account did not exist in practice.
            setRecoveryCodes(setupData?.recovery_codes || null);
            setSetupData(null);
            setVerificationCode('');
            showToast(__('Two-factor authentication enabled successfully.', 'forge12-security'));
            await loadData();
        } catch (err) {
            showToast(__('Invalid verification code. Please try again.', 'forge12-security'), 'error');
        } finally {
            setVerifying(false);
        }
    };

    const handleDisable = async () => {
        setDisabling(true);
        try {
            await post('/2fa/disable', { current_code: currentCode });
            showToast(__('Two-factor authentication disabled.', 'forge12-security'));
            setRecoveryCodes(null);
            await loadUserStatus();
        } catch (err) {
            showToast(err.message || __('Failed to disable 2FA.', 'forge12-security'), 'error');
        } finally {
            setDisabling(false);
            setCurrentCode('');
        }
    };

    const handleRegenerateCodes = async () => {
        setRegenerating(true);
        try {
            const data = await post('/2fa/recovery-codes/regenerate', { current_code: currentCode });
            setRecoveryCodes(data.recovery_codes || []);
            showToast(__('Recovery codes regenerated.', 'forge12-security'));
        } catch (err) {
            showToast(err.message || __('Failed to regenerate recovery codes.', 'forge12-security'), 'error');
        } finally {
            setRegenerating(false);
            setCurrentCode('');
        }
    };

    const handleResetUser = async (userId) => {
        setResettingUser(userId);
        try {
            await del(`/2fa/users/${userId}`, { password: resetPassword, current_code: currentCode });
            showToast(__('User 2FA reset successfully.', 'forge12-security'));
            await loadUsers();
        } catch (err) {
            showToast(err.message || __('Failed to reset user 2FA.', 'forge12-security'), 'error');
        } finally {
            setResettingUser(null);
            setResetPassword('');
        }
    };

    const userColumns = [
        { key: 'username', label: __('Username', 'forge12-security') },
        { key: 'email', label: __('Email', 'forge12-security') },
        {
            key: '2fa_enabled', label: __('2FA Enabled', 'forge12-security'), width: '120px',
            // The server says per row whether the login actually asks this
            // account for a code; with the module off an enrolment is kept
            // but protects nothing, and "Enabled" would claim otherwise.
            render: (v, row) => {
                if (v && row?.protected === false) {
                    return <StatusBadge status="warning" label={__('Set up – not active (module off)', 'forge12-security')} />;
                }
                return <StatusBadge status={v ? 'enabled' : 'disabled'} label={v ? __('Enabled', 'forge12-security') : __('Disabled', 'forge12-security')} />;
            },
        },
        { key: 'last_used', label: __('Last Used', 'forge12-security'), render: (v) => v || '-' },
        {
            key: 'actions', label: '', width: '120px',
            render: (_, row) => row['2fa_enabled'] ? (
                <button
                    className="f12-btn f12-btn--small f12-btn--danger"
                    disabled={resettingUser === row.id}
                    onClick={() => setResetUserId(row.id)}
                >
                    {resettingUser === row.id && <span className="f12-spinner" />}
                    {__('Reset', 'forge12-security')}
                </button>
            ) : null,
        },
    ];

    const displayedRecoveryCodes = recoveryCodes || setupData?.recovery_codes || [];

    // The server is the authority on whether the login asks for a code. With
    // the module off, offering "Set Up" or showing "Enabled" would promise a
    // protection the sign-in does not give — the screen used to do exactly
    // that on every fresh install. Read from /2fa/status rather than from the
    // page settings, which an editor's payload does not carry.
    const moduleOff = userStatus?.module_enabled === false;

    return (
        <div className="f12-two-factor f12-animate-fade-in">
            <h2>{__('Two-Factor Authentication', 'forge12-security')}</h2>

            {/* Current User Section */}
            <Card title={__('Your 2FA Status', 'forge12-security')}>
                {loading ? (
                    <div>
                        <Skeleton width={200} height={16} />
                        <Skeleton width={150} height={14} className="f12-skeleton--mt" />
                    </div>
                ) : moduleOff ? (
                    <div className="f12-notice f12-notice--warning" role="alert">
                        <p style={{ margin: 0 }}>
                            <strong>{__('Two-factor protection is switched off.', 'forge12-security')}</strong>{' '}
                            {__('Signing in does not ask for a code on this site at the moment. An administrator has to switch it on under Forge12 Security > Dashboard > Security Modules.', 'forge12-security')}
                        </p>
                        {userStatus?.is_enabled && (
                            <p style={{ margin: '8px 0 0' }}>
                                {__('Your authenticator app stays linked to this account. As soon as the module is switched on, signing in asks for its code again.', 'forge12-security')}
                            </p>
                        )}
                    </div>
                ) : !userStatus?.is_enabled && !setupData ? (
                    /* Not enabled - show setup button */
                    <div>
                        <p className="f12-text-secondary">
                            {__('Two-factor authentication adds an extra layer of security to your account by requiring a verification code from your authenticator app.', 'forge12-security')}
                        </p>
                        <button
                            className="f12-btn f12-btn--primary"
                            onClick={() => handleSetup(false)}
                            disabled={settingUp}
                            style={{ marginTop: 12 }}
                        >
                            {settingUp && <span className="f12-spinner" />}
                            {__('Set Up 2FA', 'forge12-security')}
                        </button>
                    </div>
                ) : setupData ? (
                    /* Setup wizard - QR code + verification */
                    <div>
                        <p>{__('Scan the QR code below with your authenticator app (Google Authenticator, Authy, etc.):', 'forge12-security')}</p>
                        <div style={{ margin: '16px 0', textAlign: 'center' }}>
                            <img
                                src={renderQrCode(setupData.otpauth_uri)}
                                alt={__('QR Code', 'forge12-security')}
                                width={200}
                                height={200}
                                // The image is 310-382 px square depending on how long the
                                // account e-mail is, so without a fixed size the box would jump
                                // from one user to the next. Scaling a QR code smoothly is how it
                                // stops being readable, hence pixelated.
                                style={{ border: '1px solid var(--f12-border)', borderRadius: 8, padding: 8, background: '#fff', imageRendering: 'pixelated' }}
                            />
                        </div>
                        <div className="f12-form-group">
                            <label>{__('Manual Entry Key', 'forge12-security')}</label>
                            <code style={{ display: 'block', padding: '8px 12px', background: 'var(--f12-muted)', borderRadius: 4, wordBreak: 'break-all' }}>
                                {setupData.secret}
                            </code>
                        </div>
                        <div className="f12-form-group">
                            <label>{__('Verification Code', 'forge12-security')}</label>
                            <input
                                type="text"
                                value={verificationCode}
                                onChange={(e) => setVerificationCode(e.target.value)}
                                placeholder="000000"
                                maxLength={6}
                                style={{ maxWidth: 200 }}
                            />
                            <small>{__('Enter the 6-digit code from your authenticator app to verify setup.', 'forge12-security')}</small>
                        </div>
                        <div className="f12-btn-group">
                            <button
                                className="f12-btn f12-btn--primary"
                                onClick={handleVerify}
                                disabled={verifying || !verificationCode}
                            >
                                {verifying && <span className="f12-spinner" />}
                                {__('Verify & Enable', 'forge12-security')}
                            </button>
                            <button
                                className="f12-btn"
                                onClick={() => { setSetupData(null); setVerificationCode(''); }}
                                disabled={verifying}
                            >
                                {__('Cancel', 'forge12-security')}
                            </button>
                        </div>
                    </div>
                ) : (
                    /* Enabled - show status and management */
                    <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 12 }}>
                            <StatusBadge status="enabled" label={__('Enabled', 'forge12-security')} />
                            {userStatus.last_used && (
                                <span className="f12-text-secondary">
                                    {__('Last used:', 'forge12-security')} {userStatus.last_used}
                                </span>
                            )}
                        </div>
                        <div className="f12-btn-group">
                            <button
                                className="f12-btn f12-btn--danger"
                                onClick={() => setConfirmAction({
                                    message: __('Are you sure you want to disable two-factor authentication?', 'forge12-security'),
                                    action: handleDisable,
                                })}
                                disabled={disabling}
                            >
                                {disabling && <span className="f12-spinner" />}
                                {__('Disable 2FA', 'forge12-security')}
                            </button>
                            <button
                                className="f12-btn"
                                onClick={handleRegenerateCodes}
                                disabled={regenerating}
                            >
                                {regenerating && <span className="f12-spinner" />}
                                {__('Regenerate Recovery Codes', 'forge12-security')}
                            </button>
                            <button
                                className="f12-btn"
                                onClick={() => setConfirmAction({
                                    message: __('Setting up a new device replaces your current secret. Two-factor authentication stays switched off until you confirm a code from the new device.', 'forge12-security'),
                                    action: () => handleSetup(true),
                                })}
                                disabled={settingUp}
                            >
                                {settingUp && <span className="f12-spinner" />}
                                {__('Set Up a New Device', 'forge12-security')}
                            </button>
                        </div>
                    </div>
                )}

                {userStatus?.is_enabled && !moduleOff && (
                    <div className="f12-form-group" style={{ marginTop: 16 }}>
                        <label htmlFor="f12-current-code">{__('Current authentication or recovery code', 'forge12-security')}</label>
                        <input id="f12-current-code" type="text" autoComplete="one-time-code" value={currentCode}
                            onChange={(event) => setCurrentCode(event.target.value)} />
                        <small>{__('Required to disable protection, replace a device or regenerate recovery codes. Each code can be used once.', 'forge12-security')}</small>
                    </div>
                )}

                {/* Recovery Codes Display.
                    Shown from the moment enrolment starts, because that is the
                    only moment they exist in readable form — they are stored
                    hashed and cannot be produced again afterwards. */}
                {displayedRecoveryCodes.length > 0 && (
                    <div style={{ marginTop: 20, padding: 16, background: 'var(--f12-muted)', borderRadius: 8 }}>
                        <h4 style={{ margin: '0 0 8px' }}>{__('Recovery Codes', 'forge12-security')}</h4>
                        <p className="f12-text-secondary" style={{ marginBottom: 12 }}>
                            {__('Save these recovery codes now, in a safe place. Each code can be used once, and they are the only way back into your account if you lose your authenticator. They cannot be shown again.', 'forge12-security')}
                        </p>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 8 }}>
                            {displayedRecoveryCodes.map((code, i) => (
                                <code key={i} style={{ display: 'block', padding: '6px 10px', background: 'var(--f12-card-bg, #fff)', borderRadius: 4, textAlign: 'center' }}>
                                    {code}
                                </code>
                            ))}
                        </div>
                    </div>
                )}
            </Card>

            {/* Who has to carry a second factor at all. Administrators only:
                on the setup screen an editor is sent to, a panel of role
                switches is a control they cannot operate. */}
            {canManageUsers && <RoleEnforcement />}

            {/* Admin: All Users Table */}
            {canManageUsers && (
                <Card title={__('User Management', 'forge12-security')}>
                    <DataTable
                        columns={userColumns}
                        data={users}
                        total={users.length}
                        loading={loading}
                        emptyMessage={__('No users found.', 'forge12-security')}
                    />
                </Card>
            )}

            {/* Reset 2FA Confirm Dialog */}
            {resetUserId && (
                <Modal
                    isOpen={true}
                    title={__('Reset 2FA', 'forge12-security')}
                    onClose={() => setResetUserId(null)}
                    actions={
                        <>
                            <button className="f12-btn f12-btn--secondary" onClick={() => setResetUserId(null)}>
                                {__('Cancel', 'forge12-security')}
                            </button>
                            <button className="f12-btn f12-btn--danger" onClick={() => { const uid = resetUserId; setResetUserId(null); handleResetUser(uid); }}>
                                {__('Confirm Reset', 'forge12-security')}
                            </button>
                        </>
                    }
                >
                    <p>{__('This will disable two-factor authentication for this user. They will need to set it up again.', 'forge12-security')}</p>
                    <label htmlFor="f12-reset-password">{__('Your current password', 'forge12-security')}</label>
                    <input id="f12-reset-password" type="password" autoComplete="current-password"
                        value={resetPassword} onChange={(event) => setResetPassword(event.target.value)} />
                </Modal>
            )}

            {/* Confirm Dialog */}
            <Modal isOpen={!!confirmAction} onClose={() => !confirmLoading && setConfirmAction(null)} title={__('Confirm', 'forge12-security')} actions={
                <>
                    <button className="f12-btn" onClick={() => setConfirmAction(null)} disabled={confirmLoading}>{__('Cancel', 'forge12-security')}</button>
                    <button className="f12-btn f12-btn--danger" onClick={async () => {
                        if (confirmAction?.action) {
                            setConfirmLoading(true);
                            try { await confirmAction.action(); } finally { setConfirmLoading(false); }
                        }
                        setConfirmAction(null);
                    }} disabled={confirmLoading}>
                        {confirmLoading && <span className="f12-spinner" />}
                        {__('Confirm', 'forge12-security')}
                    </button>
                </>
            }>
                {confirmAction && <p>{confirmAction.message}</p>}
            </Modal>
        </div>
    );
};

export default TwoFactor;

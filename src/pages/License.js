import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import apiFetch from '@wordpress/api-fetch';
import { API_NAMESPACE } from '../utils/constants';
import { showToast } from '../components/Toast';
import Modal from '../components/Modal';
import { Shield, ShieldCheck, ShieldX, Key, Calendar, Users, Tag, ExternalLink, Loader2 } from 'lucide-react';

const License = () => {
    const [key, setKey] = useState('');
    const [licenseData, setLicenseData] = useState(null);
    const [loading, setLoading] = useState(true);
    const [activating, setActivating] = useState(false);
    const [deactivating, setDeactivating] = useState(false);
    const [showDeactivateModal, setShowDeactivateModal] = useState(false);

    const fetchStatus = useCallback(async () => {
        setLoading(true);
        try {
            const res = await apiFetch({ path: `/${API_NAMESPACE}/license` });
            setLicenseData(res.data || res);
        } catch {
            setLicenseData(null);
        }
        setLoading(false);
    }, []);

    useEffect(() => {
        fetchStatus();
    }, [fetchStatus]);

    const handleActivate = async (e) => {
        e.preventDefault();
        if (!key.trim()) {
            showToast(__('Please enter a license key.', 'forge12-security'), 'error');
            return;
        }
        setActivating(true);
        try {
            const res = await apiFetch({
                path: `/${API_NAMESPACE}/license/activate`,
                method: 'POST',
                data: { key: key.trim() },
            });
            if (res.success) {
                showToast(__('License activated successfully! Reloading...', 'forge12-security'), 'success');
                setTimeout(() => window.location.reload(), 1500);
            } else {
                showToast(res.message || __('License activation failed.', 'forge12-security'), 'error');
            }
        } catch (err) {
            showToast(err.message || __('License activation failed.', 'forge12-security'), 'error');
        }
        setActivating(false);
    };

    const handleDeactivate = async () => {
        setShowDeactivateModal(false);
        setDeactivating(true);
        try {
            await apiFetch({
                path: `/${API_NAMESPACE}/license/deactivate`,
                method: 'POST',
            });
            showToast(__('License deactivated. Reloading...', 'forge12-security'), 'success');
            setTimeout(() => window.location.reload(), 1500);
        } catch {
            showToast(__('Failed to deactivate license.', 'forge12-security'), 'error');
        }
        setDeactivating(false);
    };

    const isActive = licenseData?.isActive;
    const state = licenseData?.state || '';

    // What the licence server last said, in words. Only the cases that need
    // explaining get a line: an expired licence that keeps its features, one
    // running on its grace period, a paused one, and a server not heard from.
    const stateNotice = (() => {
        if (state === 'expired_legacy') {
            return { warning: false, text: sprintf(
                /* translators: %s: expiry date of the licence */
                __('Your license expired on %s. The Pro features of this version stay available permanently; updates and support have ended.', 'forge12-security'),
                licenseData.expiresAt
            ) };
        }
        if (state === 'grace') {
            return { warning: true, text: sprintf(
                /* translators: 1: expiry date of the licence, 2: date until which the Pro features stay on */
                __('Your license expired on %1$s and the license server cannot be reached to confirm a renewal. The Pro features stay active until %2$s.', 'forge12-security'),
                licenseData.expiresAt,
                licenseData.graceUntil
            ) };
        }
        if (state === 'paused') {
            return { warning: true, text: sprintf(
                /* translators: %s: expiry date of the licence */
                __('This license expired on %s. The Pro features are paused until a new license is entered; all settings and data are kept.', 'forge12-security'),
                licenseData.expiresAt
            ) };
        }
        if (state === 'legacy_version_exceeded') {
            return { warning: true, text: sprintf(
                /* translators: 1: last Pro version covered by the old licence term, 2: installed Pro version */
                __('Your license has expired. Its earlier term keeps the Pro features for Forge12 Security Pro up to version %1$s for good; version %2$s is installed. Install version %1$s again or renew the license. All settings and data are kept.', 'forge12-security'),
                licenseData.legacyMaxVersion,
                licenseData.installedVersion
            ) };
        }
        if (state === 'blocked') {
            return { warning: true, text: __('This license has been suspended or revoked. The Pro features are off; all settings and data are kept. Please contact forge12 support.', 'forge12-security') };
        }
        if (licenseData?.noContactNotice) {
            return { warning: false, text: sprintf(
                /* translators: %s: date of the last successful licence check */
                __('The license server has not been reachable since %s. The Pro features stay active. Please check that this server may connect to api.forge12.com.', 'forge12-security'),
                licenseData.lastContact
            ) };
        }
        return null;
    })();

    const notice = stateNotice && (
        <p className={`f12-notice${stateNotice.warning ? ' f12-notice--warning' : ''}`}>{stateNotice.text}</p>
    );

    if (loading) {
        return (
            <div className="f12-license">
                <div className="f12-license__loading">
                    <Loader2 size={32} className="f12-spin" />
                    <p>{__('Checking license status...', 'forge12-security')}</p>
                </div>
            </div>
        );
    }

    return (
        <div className="f12-license">
            <div className="f12-page-header">
                <h2>{__('License', 'forge12-security')}</h2>
            </div>

            {isActive ? (
                <div className="f12-license__active f12-animate-fade-in">
                    <div className="f12-license__hero f12-license__hero--active">
                        <div className="f12-license__hero-icon">
                            <ShieldCheck size={40} />
                        </div>
                        <h3>{state === 'expired_legacy' ? __('Pro Features Active', 'forge12-security') : __('License Active', 'forge12-security')}</h3>
                        <p>{__('All security features are enabled and protecting your site.', 'forge12-security')}</p>
                    </div>

                    {notice}

                    <div className="f12-license__details">
                        <div className="f12-license__detail-row">
                            <div className="f12-license__detail-icon"><Key size={16} /></div>
                            <div className="f12-license__detail-label">{__('License Key', 'forge12-security')}</div>
                            <div className="f12-license__detail-value">
                                <code>{licenseData.key || '****-****-****-****'}</code>
                            </div>
                        </div>
                        <div className="f12-license__detail-row">
                            <div className="f12-license__detail-icon"><Tag size={16} /></div>
                            <div className="f12-license__detail-label">{__('License Type', 'forge12-security')}</div>
                            <div className="f12-license__detail-value">
                                <span className="f12-license__type-badge">{licenseData.licenseType || '-'}</span>
                            </div>
                        </div>
                        <div className="f12-license__detail-row">
                            <div className="f12-license__detail-icon"><Calendar size={16} /></div>
                            <div className="f12-license__detail-label">{state === 'expired_legacy' ? __('Expired On', 'forge12-security') : __('Valid Until', 'forge12-security')}</div>
                            <div className="f12-license__detail-value">{licenseData.expiresAt || __('Lifetime', 'forge12-security')}</div>
                        </div>
                        {licenseData.registeredSites !== undefined && (
                            <div className="f12-license__detail-row">
                                <div className="f12-license__detail-icon"><Users size={16} /></div>
                                <div className="f12-license__detail-label">{__('Registered Sites', 'forge12-security')}</div>
                                <div className="f12-license__detail-value">{licenseData.registeredSites} / {licenseData.maxSites || '∞'}</div>
                            </div>
                        )}
                    </div>

                    <div className="f12-license__actions">
                        <button
                            className="f12-btn f12-btn--outline-danger"
                            onClick={() => setShowDeactivateModal(true)}
                            disabled={deactivating}
                        >
                            {deactivating ? __('Deactivating...', 'forge12-security') : __('Deactivate License', 'forge12-security')}
                        </button>
                    </div>
                </div>
            ) : (
                <div className="f12-license__inactive f12-animate-fade-in">
                    <div className="f12-license__hero f12-license__hero--inactive">
                        <div className="f12-license__hero-icon">
                            <ShieldX size={48} />
                        </div>
                        <h3>{__('Activate Your License', 'forge12-security')}</h3>
                        <p>{__('Enter your license key to unlock all security features and protect your WordPress site.', 'forge12-security')}</p>
                    </div>

                    {notice}

                    <form onSubmit={handleActivate} className="f12-license__form">
                        <div className="f12-license__input-group">
                            <Key size={18} className="f12-license__input-icon" />
                            <input
                                id="f12-license-key"
                                type="text"
                                value={key}
                                onChange={(e) => setKey(e.target.value)}
                                placeholder="XXXXX-XXXXX-XXXXX-XXXXX"
                                autoComplete="off"
                                spellCheck="false"
                            />
                        </div>
                        <button
                            type="submit"
                            className="f12-btn f12-btn--primary f12-btn--lg"
                            disabled={activating || !key.trim()}
                        >
                            {activating ? (
                                <><Loader2 size={16} className="f12-spin" /> {__('Activating...', 'forge12-security')}</>
                            ) : (
                                <><Shield size={16} /> {__('Activate License', 'forge12-security')}</>
                            )}
                        </button>
                    </form>

                    <div className="f12-license__footer">
                        <p>
                            {__("Don't have a license key?", 'forge12-security')}{' '}
                            <a href="https://www.forge12.com" target="_blank" rel="noopener noreferrer">
                                {__('Purchase at forge12.com', 'forge12-security')} <ExternalLink size={12} />
                            </a>
                        </p>
                    </div>
                </div>
            )}

            {showDeactivateModal && (
                <Modal
                    isOpen={true}
                    title={__('Deactivate License', 'forge12-security')}
                    onClose={() => setShowDeactivateModal(false)}
                    actions={
                        <>
                            <button className="f12-btn f12-btn--secondary" onClick={() => setShowDeactivateModal(false)}>
                                {__('Cancel', 'forge12-security')}
                            </button>
                            <button className="f12-btn f12-btn--danger" onClick={handleDeactivate} disabled={deactivating}>
                                {deactivating ? __('Deactivating...', 'forge12-security') : __('Yes, Deactivate', 'forge12-security')}
                            </button>
                        </>
                    }
                >
                    <p>{__('Are you sure you want to deactivate your license? All security features will be disabled immediately.', 'forge12-security')}</p>
                </Modal>
            )}
        </div>
    );
};

export default License;

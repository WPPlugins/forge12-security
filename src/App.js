import { HashRouter, Routes, Route, Navigate } from 'react-router-dom';
import { useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import Sidebar from './components/Sidebar';
import PageHeader from './components/PageHeader';
import Toast from './components/Toast';
import OnboardingWizard from './components/OnboardingWizard';
import api from './utils/api';
import Dashboard from './pages/Dashboard';
import Firewall from './pages/Firewall';
import Hardening from './pages/Hardening';
import SilentShield from './pages/SilentShield';
import RestRoutes from './pages/RestRoutes';
import Exclusions from './pages/Exclusions';
import Logs from './pages/Logs';
import Settings from './pages/Settings';
import DDoS from './pages/DDoS';
import TwoFactor from './pages/TwoFactor';
import Scanner from './pages/Scanner';
import License from './pages/License';
import LiveTraffic from './pages/LiveTraffic';
import AIBots from './pages/AIBots';
import Privacy from './pages/Privacy';
import { ROUTES } from './utils/constants';
import { getAddedRoutes } from './utils/extensions';

const App = () => {
    const isLicensed = window.f12Security?.isLicensed ?? false;
    const extensionRoutes = getAddedRoutes(Object.values(ROUTES));

    // The enrolment screen every role can reach. It carries one page, no
    // sidebar and no onboarding: the person who opened it came to set up their
    // own second factor, and most of them cannot see the rest of the plugin at
    // all.
    const standalone = window.f12Security?.standalone;

    // Show the onboarding wizard on first run (free and pro), until the user
    // completes or dismisses it.
    const [showOnboarding, setShowOnboarding] = useState(
        !standalone && !window.f12Security?.settings?.onboarding_complete
    );

    if (standalone === '2fa') {
        return (
            <div className="f12-app f12-app--standalone">
                <main className="f12-main">
                    <TwoFactor />
                </main>
                <Toast />
            </div>
        );
    }

    const dismissOnboarding = () => {
        // Persist completion so the wizard does not reappear on next load.
        api.post('/onboarding/complete').catch(() => {});
        setShowOnboarding(false);
    };

    if (showOnboarding) {
        return (
            <div className="f12-app">
                <main className="f12-main f12-main--onboarding">
                    <div style={{ maxWidth: 900, margin: '0 auto', padding: '32px 16px' }}>
                        <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: 12 }}>
                            <button className="f12-btn" onClick={dismissOnboarding}>
                                {__('Skip for now', 'forge12-security')}
                            </button>
                        </div>
                        <OnboardingWizard onComplete={() => setShowOnboarding(false)} />
                    </div>
                </main>
                <Toast />
            </div>
        );
    }

    return (
        <HashRouter>
            <div className="f12-app">
                <Sidebar isLicensed={isLicensed} />
                <main className="f12-main">
                    <PageHeader />
                    <Routes>
                        <Route path={ROUTES.DASHBOARD} element={<Dashboard />} />
                        <Route path={ROUTES.FIREWALL} element={<Firewall />} />
                        <Route path={ROUTES.DDOS} element={<DDoS />} />
                        <Route path={ROUTES.TWO_FACTOR} element={<TwoFactor />} />
                        <Route path={ROUTES.HARDENING} element={<Hardening />} />
                        <Route path={ROUTES.SILENTSHIELD} element={<SilentShield />} />
                        <Route path={ROUTES.REST_ROUTES} element={<RestRoutes />} />
                        <Route path={ROUTES.SCANNER} element={<Scanner />} />
                        <Route path={ROUTES.EXCLUSIONS} element={<Exclusions />} />
                        <Route path={ROUTES.FILE_INTEGRITY} element={<Navigate to={ROUTES.SCANNER} replace />} />
                        <Route path={ROUTES.DATABASE} element={<Navigate to={ROUTES.SCANNER} replace />} />
                        <Route path={ROUTES.VULNERABILITY} element={<Navigate to={ROUTES.SCANNER} replace />} />
                        <Route path={ROUTES.LIVE_TRAFFIC} element={<LiveTraffic />} />
                        <Route path={ROUTES.AI_BOTS} element={<AIBots />} />
                        <Route path={ROUTES.PRIVACY} element={<Privacy />} />
                        <Route path={ROUTES.AUDIT_LOG} element={<Navigate to={ROUTES.LOGS} replace />} />
                        <Route path={ROUTES.LOGS} element={<Logs />} />
                        <Route path={ROUTES.SETTINGS} element={<Settings />} />
                        <Route path={ROUTES.LICENSE} element={<License />} />

                        {extensionRoutes.map((route) => (
                            <Route
                                key={route.path}
                                path={route.path}
                                element={<route.component />}
                            />
                        ))}
                    </Routes>
                </main>
                <Toast />
            </div>
        </HashRouter>
    );
};

export default App;

import { NavLink } from 'react-router-dom';
import { __ } from '@wordpress/i18n';
import { ROUTES } from '../utils/constants';
import { getRegisteredRoutes } from '../utils/extensions';
import { ProBadge } from './ProBadge';
import {
    LayoutDashboard, Shield, Zap, KeyRound, Lock,
    ScanSearch, Activity, ScrollText, Bot, FolderMinus,
    Settings, Key, FileText, Fingerprint,
} from 'lucide-react';

const ICON_SIZE = 18;

const iconMap = {
    [ROUTES.DASHBOARD]: LayoutDashboard,
    [ROUTES.FIREWALL]: Shield,
    [ROUTES.DDOS]: Zap,
    [ROUTES.TWO_FACTOR]: KeyRound,
    [ROUTES.HARDENING]: Lock,
    [ROUTES.SILENTSHIELD]: Fingerprint,
    [ROUTES.SCANNER]: ScanSearch,
    [ROUTES.EXCLUSIONS]: FolderMinus,
    [ROUTES.LIVE_TRAFFIC]: Activity,
    [ROUTES.AI_BOTS]: Bot,
    [ROUTES.LOGS]: ScrollText,
    [ROUTES.PRIVACY]: FileText,
    [ROUTES.SETTINGS]: Settings,
    [ROUTES.LICENSE]: Key,
};

const Sidebar = () => {
    const isLicensed = window.f12Security?.isLicensed ?? false;
    const extensionRoutes = getRegisteredRoutes();

    const menuItems = [
        { path: ROUTES.DASHBOARD, label: __('Dashboard', 'forge12-security') },
        { path: ROUTES.FIREWALL, label: __('Firewall', 'forge12-security') },
        { path: ROUTES.DDOS, label: __('DDoS Protection', 'forge12-security') },
        { path: ROUTES.TWO_FACTOR, label: __('Two-Factor Auth', 'forge12-security') },
        { path: ROUTES.HARDENING, label: __('Hardening', 'forge12-security') },
        { path: ROUTES.SILENTSHIELD, label: __('SilentShield', 'forge12-security') },
        { path: ROUTES.SCANNER, label: __('Scanner', 'forge12-security') },
        { path: ROUTES.EXCLUSIONS, label: __('Excluded Paths', 'forge12-security') },
        { path: ROUTES.LIVE_TRAFFIC, label: __('Live Traffic', 'forge12-security') },
        { path: ROUTES.AI_BOTS, label: __('AI Crawlers', 'forge12-security') },
        ...extensionRoutes.map((r) => ({ path: r.path, label: r.label })),
        { path: ROUTES.LOGS, label: __('Logs', 'forge12-security') },
        { path: ROUTES.PRIVACY, label: __('Data Protection', 'forge12-security') },
        { path: ROUTES.SETTINGS, label: __('Settings', 'forge12-security') },
        { path: ROUTES.LICENSE, label: isLicensed ? __('License', 'forge12-security') : __('Upgrade to Pro', 'forge12-security') },
    ];

    return (
        <nav className="f12-sidebar">
            <div className="f12-sidebar__header">
                <div className="f12-sidebar__logo">
                    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                    </svg>
                    <span>Forge12 Security</span>
                </div>
            </div>
            <ul className="f12-sidebar__menu">
                {menuItems.map((item) => {
                    const IconComponent = iconMap[item.path];
                    return (
                        <li key={item.path}>
                            <NavLink
                                to={item.path}
                                className={({ isActive }) =>
                                    `f12-sidebar__link ${isActive ? 'f12-sidebar__link--active' : ''}`
                                }
                                end={item.path === '/'}
                            >
                                <span className="f12-sidebar__icon">
                                    {IconComponent ? <IconComponent size={ICON_SIZE} /> : null}
                                </span>
                                <span className="f12-sidebar__text">{item.label}</span>
                                {item.pro && !isLicensed && (
                                    <ProBadge style={{ marginLeft: 'auto' }} />
                                )}
                            </NavLink>
                        </li>
                    );
                })}
            </ul>
            <div className="f12-sidebar__footer">
                <span>v{window.f12Security?.version || '3.0.0'}</span>
            </div>
        </nav>
    );
};

export default Sidebar;

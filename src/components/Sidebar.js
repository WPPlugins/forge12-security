import { NavLink } from 'react-router-dom';
import { __, sprintf } from '@wordpress/i18n';
import { ROUTES, DOCS_URL, SUPPORT_URL, REVIEW_URL } from '../utils/constants';
import { getAddedRoutes } from '../utils/extensions';
import { ProBadge } from './ProBadge';
import {
    LayoutDashboard, Shield, Zap, KeyRound, Lock,
    ScanSearch, Activity, ScrollText, Bot, FolderMinus,
    Settings, Key, IdCard, Fingerprint, BookOpen, MessageCircle, Heart, ExternalLink,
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
    [ROUTES.PRIVACY]: IdCard,
    [ROUTES.SETTINGS]: Settings,
    [ROUTES.LICENSE]: Key,
};

/**
 * An entry that names a parent is moved right below it and marked as a child. One whose parent is not in the
 * list stays where it was, so nothing disappears when the parent is missing.
 */
const nestUnderParents = (items) => {
    const paths = new Set(items.map((item) => item.path));
    const top = items.filter((item) => !item.parent || !paths.has(item.parent));
    const result = [];

    top.forEach((item) => {
        result.push(item);
        items.filter((child) => child.parent === item.path).forEach((child) => result.push({ ...child, child: true }));
    });

    return result;
};

const Sidebar = () => {
    // Links that leave WordPress, in a group of their own: they open a new tab, the entries above do not.
    const resources = [
        { label: __('Documentation', 'forge12-security'), href: DOCS_URL, Icon: BookOpen },
        { label: __('Feedback & Support', 'forge12-security'), href: SUPPORT_URL, Icon: MessageCircle },
        { label: __('Support us', 'forge12-security'), href: REVIEW_URL, Icon: Heart },
    ].filter((item) => item.href);

    const isLicensed = window.f12Security?.isLicensed ?? false;
    const extensionRoutes = getAddedRoutes(Object.values(ROUTES));

    const menuItems = nestUnderParents([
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
        ...extensionRoutes.map((r) => ({ path: r.path, label: r.label, parent: r.parent })),
        { path: ROUTES.LOGS, label: __('Logs', 'forge12-security') },
        { path: ROUTES.PRIVACY, label: __('Data Protection', 'forge12-security') },
        { path: ROUTES.SETTINGS, label: __('Settings', 'forge12-security') },
        { path: ROUTES.LICENSE, label: isLicensed ? __('License', 'forge12-security') : __('Upgrade to Pro', 'forge12-security') },
    ]);

    return (
        <nav className="f12-sidebar">
            <div className="f12-sidebar__header">
                <div className="f12-sidebar__logo">
                    <span className="f12-sidebar__logo-tile">
                        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                            <path d="M12 3l7 3v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6z" />
                            <path d="M9 12l2 2 4-4" />
                        </svg>
                    </span>
                    <span className="f12-sidebar__logo-text">
                        <strong>Forge12 Security</strong>
                        <small>{sprintf(
                            /* translators: %s: plugin version */
                            __('v%s – Firewall & Malware Scanner', 'forge12-security'), window.f12Security?.version || '3.0.0')}</small>
                    </span>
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
                                    `f12-sidebar__link ${item.child ? 'f12-sidebar__link--child' : ''} ${isActive ? 'f12-sidebar__link--active' : ''}`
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
            {resources.length > 0 && (
                <div className="f12-sidebar__group">
                    <div className="f12-sidebar__group-label">{__('Resources', 'forge12-security')}</div>
                    <ul className="f12-sidebar__menu f12-sidebar__menu--resources">
                        {resources.map(({ label, href, Icon }) => (
                            <li key={label}>
                                <a className="f12-sidebar__link" href={href} target="_blank" rel="noopener noreferrer">
                                    <span className="f12-sidebar__icon"><Icon size={ICON_SIZE} /></span>
                                    <span className="f12-sidebar__text">{label}</span>
                                    <ExternalLink size={12} aria-hidden="true" className="f12-sidebar__external" />
                                </a>
                            </li>
                        ))}
                    </ul>
                </div>
            )}
        </nav>
    );
};

export default Sidebar;

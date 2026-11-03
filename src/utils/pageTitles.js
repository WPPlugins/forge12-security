import { __ } from '@wordpress/i18n';
import { ROUTES } from './constants';
import { getRegisteredRoutes } from './extensions';

/**
 * The name of a page, for the strip above it. The same words as the sidebar. A page that an add-on
 * registered brings its own label, and a path nobody knows has no name rather than a wrong one.
 *
 * @param {string} pathname Path of the current route.
 * @return {string}
 */
export const getPageTitle = (pathname) => {
    const titles = {
        [ROUTES.DASHBOARD]: __('Dashboard', 'forge12-security'),
        [ROUTES.FIREWALL]: __('Firewall', 'forge12-security'),
        [ROUTES.DDOS]: __('DDoS Protection', 'forge12-security'),
        [ROUTES.TWO_FACTOR]: __('Two-Factor Auth', 'forge12-security'),
        [ROUTES.HARDENING]: __('Hardening', 'forge12-security'),
        [ROUTES.SILENTSHIELD]: __('SilentShield', 'forge12-security'),
        [ROUTES.REST_ROUTES]: __('REST Routes', 'forge12-security'),
        [ROUTES.SCANNER]: __('Scanner', 'forge12-security'),
        [ROUTES.EXCLUSIONS]: __('Excluded Paths', 'forge12-security'),
        [ROUTES.LIVE_TRAFFIC]: __('Live Traffic', 'forge12-security'),
        [ROUTES.AI_BOTS]: __('AI Crawlers', 'forge12-security'),
        [ROUTES.LOGS]: __('Logs', 'forge12-security'),
        [ROUTES.PRIVACY]: __('Data Protection', 'forge12-security'),
        [ROUTES.SETTINGS]: __('Settings', 'forge12-security'),
        [ROUTES.LICENSE]: __('License', 'forge12-security'),
    };

    if (titles[pathname]) {
        return titles[pathname];
    }

    const registered = getRegisteredRoutes().find((route) => route.path === pathname);

    return registered ? registered.label : '';
};

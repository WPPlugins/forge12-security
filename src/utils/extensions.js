/**
 * Extension Registry for Forge12 Security Pro plugin integration.
 *
 * Allows the Pro plugin to register routes and page sections
 * that get dynamically loaded into the Free plugin's UI.
 *
 * @since 1.7.0
 */

const routes = [];
const sections = {};

/**
 * Register a new route (page) from a Pro plugin.
 *
 * @param {string} path    - Route path (e.g. '/ddos')
 * @param {string} label   - Sidebar label
 * @param {string} icon    - Sidebar icon
 * @param {Function} component - React component to render
 * @param {Object} [options] - Additional options
 * @param {boolean} [options.pro=true] - Whether this is a Pro route
 * @param {string} [options.parent] - Path of the entry this one hangs under; it is listed right below it, indented
 */
export function registerRoute(path, label, icon, component, options = {}) {
    routes.push({ path, label, icon, component, pro: options.pro !== false, parent: options.parent || '' });
}

/**
 * Register a section component for a mixed (Free+Pro) page.
 *
 * @param {string} page    - Page identifier (e.g. 'firewall', 'settings')
 * @param {string} section - Section identifier (e.g. 'waf', 'learning')
 * @param {Function} component - React component to render in that slot
 */
export function registerSection(page, section, component) {
    if (!sections[page]) {
        sections[page] = {};
    }
    sections[page][section] = component;
}

/**
 * Get all registered Pro routes.
 *
 * @return {Array} Array of route objects
 */
export function getRegisteredRoutes() {
    return routes;
}

/**
 * Registered routes whose path this plugin does not already own.
 *
 * Pages that moved here from Pro (DDoS protection, and the file, database and
 * vulnerability checks now on the Scanner page) are still registered by Pro
 * versions that predate the move. Their route is never rendered — this
 * plugin's own route comes first — so listing them only put a second entry of
 * the same name into the sidebar, or one that led somewhere else.
 *
 * @param {string[]} ownPaths - Paths this plugin routes itself, redirects included
 * @return {Array} Array of route objects
 */
export function getAddedRoutes(ownPaths) {
    return routes.filter((route) => !ownPaths.includes(route.path));
}

/**
 * Get a registered section component.
 *
 * @param {string} page    - Page identifier
 * @param {string} section - Section identifier
 * @returns {Function|null} The React component or null
 */
export function getSection(page, section) {
    return sections[page]?.[section] || null;
}

/**
 * Get all registered sections for a page.
 *
 * @param {string} page - Page identifier
 * @returns {Object} Map of section name to component
 */
export function getSections(page) {
    return sections[page] || {};
}

/**
 * Whether Forge12 Security Pro is part of this page.
 *
 * Pro's script registers its routes and sections before this app renders,
 * whatever the state of the licence. A control whose code lives in Pro is
 * shown when Pro is here; asking the licence instead would put a payment
 * check in front of the screen, which is not this plugin's decision.
 *
 * @return {boolean} True when Pro has registered anything.
 */
export function isProPresent() {
    return routes.length > 0 || Object.keys(sections).length > 0;
}

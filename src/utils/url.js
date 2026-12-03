/**
 * Link helpers for values that come from the server or a feed.
 *
 * React does not stop a `javascript:` URL in `href`, so any link whose
 * target is not written in the source goes through `safeHref()` first.
 */

/**
 * Return the URL when it is an absolute http(s) address, otherwise null.
 *
 * @param {*} value Candidate URL.
 * @return {string|null} The trimmed URL or null.
 */
export function safeHref(value) {
    if (typeof value !== 'string') {
        return null;
    }
    const url = value.trim();
    if (!/^https?:\/\//i.test(url)) {
        return null;
    }
    try {
        const parsed = new URL(url);
        return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? url : null;
    } catch (e) {
        return null;
    }
}

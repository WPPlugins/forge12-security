/**
 * Reading the timestamps this plugin stores.
 *
 * Firewall and logging tables store UTC, in MySQL's "YYYY-MM-DD HH:MM:SS" shape
 * and without a zone marker. Handed to `new Date()` as-is, a browser reads that
 * string as *its own* local time — which is silently correct for an
 * administrator sitting in the same zone as the server and silently wrong for
 * everyone else, including the same administrator on holiday.
 *
 * Until 3.4.7 the tables held local time instead, so the mistake and the data
 * cancelled out for most people and the error was invisible. They no longer
 * cancel out. Everything reading one of those columns goes through here.
 */

/**
 * Turn a stored UTC timestamp into a Date.
 *
 * @param {string|number|null|undefined} value A stored "Y-m-d H:i:s" string, an
 *   ISO string, or a Unix timestamp in seconds.
 * @return {Date|null} The moment, or null if the value cannot be read.
 */
export const parseStoredDate = (value) => {
    if (value === null || value === undefined || value === '') {
        return null;
    }

    if (typeof value === 'number') {
        return new Date(value * 1000);
    }

    const text = String(value).trim();

    if (/^\d+$/.test(text)) {
        return new Date(parseInt(text, 10) * 1000);
    }

    // Already carries a zone — leave it alone.
    const isoish = /[zZ]$|[+-]\d{2}:?\d{2}$/.test(text)
        ? text.replace(' ', 'T')
        : text.replace(' ', 'T') + 'Z';

    const date = new Date(isoish);

    return Number.isNaN(date.getTime()) ? null : date;
};

/**
 * Format a stored UTC timestamp in the reader's own local time.
 *
 * @param {string|number|null|undefined} value The stored value.
 * @param {string} fallback What to show when there is nothing to show.
 * @return {string} A human-readable local date and time.
 */
export const formatStoredDate = (value, fallback = '—') => {
    const date = parseStoredDate(value);

    return date === null ? fallback : date.toLocaleString();
};

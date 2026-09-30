/**
 * Simple line-based diff (Myers-like LCS approach).
 * Returns an array of { type: 'equal'|'added'|'removed', line: string }
 */
export function computeDiff(oldText, newText) {
    const oldLines = (oldText || '').split('\n');
    const newLines = (newText || '').split('\n');

    const lcs = buildLCS(oldLines, newLines);
    const result = [];

    let oi = 0;
    let ni = 0;
    let li = 0;

    while (oi < oldLines.length || ni < newLines.length) {
        if (li < lcs.length && oi < oldLines.length && ni < newLines.length && oldLines[oi] === lcs[li] && newLines[ni] === lcs[li]) {
            result.push({ type: 'equal', line: oldLines[oi] });
            oi++;
            ni++;
            li++;
        } else if (oi < oldLines.length && (li >= lcs.length || oldLines[oi] !== lcs[li])) {
            result.push({ type: 'removed', line: oldLines[oi] });
            oi++;
        } else if (ni < newLines.length && (li >= lcs.length || newLines[ni] !== lcs[li])) {
            result.push({ type: 'added', line: newLines[ni] });
            ni++;
        }
    }

    return result;
}

function buildLCS(a, b) {
    const m = a.length;
    const n = b.length;

    // For very large files, skip LCS and show full content
    if (m * n > 2000000) {
        return [];
    }

    const dp = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));

    for (let i = 1; i <= m; i++) {
        for (let j = 1; j <= n; j++) {
            if (a[i - 1] === b[j - 1]) {
                dp[i][j] = dp[i - 1][j - 1] + 1;
            } else {
                dp[i][j] = Math.max(dp[i - 1][j], dp[i][j - 1]);
            }
        }
    }

    const lcs = [];
    let i = m, j = n;
    while (i > 0 && j > 0) {
        if (a[i - 1] === b[j - 1]) {
            lcs.unshift(a[i - 1]);
            i--;
            j--;
        } else if (dp[i - 1][j] > dp[i][j - 1]) {
            i--;
        } else {
            j--;
        }
    }

    return lcs;
}

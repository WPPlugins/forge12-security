import { useMemo, useState } from '@wordpress/element';
import { __ } from '@wordpress/i18n';

const SUSPICIOUS_PATTERNS = [
    /\beval\s*\(/i,
    /\bbase64_decode\s*\(/i,
    /\bgzinflate\s*\(/i,
    /\bgzuncompress\s*\(/i,
    /\bgzdecode\s*\(/i,
    /\bstr_rot13\s*\(/i,
    /\bpreg_replace\s*\(\s*['"]\/[^'"]*e['"]\s*,/i,
    /\bassert\s*\(/i,
    /\bpassthru\s*\(/i,
    /\bshell_exec\s*\(/i,
    /\bsystem\s*\(/i,
    /\bexec\s*\(/i,
    /\bpopen\s*\(/i,
    /\bproc_open\s*\(/i,
    /\bpcntl_exec\s*\(/i,
    /\b\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/i,
    /\\x[0-9a-f]{2}/i,
    /\bchr\s*\(\s*\d+\s*\)/i,
    /\bfile_put_contents\s*\(.+\$_(GET|POST|REQUEST)/i,
    /\bmove_uploaded_file\s*\(/i,
];

const isSuspiciousLine = (line) => SUSPICIOUS_PATTERNS.some((p) => p.test(line));

const highlightPhp = (line) => {
    const tokens = [];
    let remaining = line;
    let key = 0;

    const rules = [
        { type: 'comment-line', regex: /^(\/\/.*)/ },
        { type: 'comment-hash', regex: /^(#.*)/ },
        { type: 'comment-block', regex: /^(\/\*[\s\S]*?\*\/)/ },
        { type: 'string-double', regex: /^("(?:[^"\\]|\\.)*")/ },
        { type: 'string-single', regex: /^('(?:[^'\\]|\\.)*')/ },
        { type: 'php-tag', regex: /^(<\?php\b|<\?=|\?>)/ },
        { type: 'variable', regex: /^(\$[a-zA-Z_]\w*(?:->\w+)*)/ },
        { type: 'keyword', regex: /^(\b(?:function|class|interface|trait|enum|extends|implements|new|return|if|else|elseif|while|for|foreach|do|switch|case|break|continue|default|try|catch|finally|throw|use|namespace|public|private|protected|static|abstract|final|const|var|array|null|true|false|echo|print|require|require_once|include|include_once|isset|unset|empty|die|exit|global|as|match)\b)/ },
        { type: 'number', regex: /^(\b\d+(?:\.\d+)?\b)/ },
        { type: 'function', regex: /^(\b[a-zA-Z_]\w*)\s*(?=\()/ },
        { type: 'operator', regex: /^(=>|->|::|===|!==|==|!=|<=|>=|&&|\|\||[+\-*\/%&|^~<>=!.])/ },
        { type: 'bracket', regex: /^([(){}\[\];,])/ },
    ];

    while (remaining.length > 0) {
        let matched = false;
        for (const rule of rules) {
            const m = remaining.match(rule.regex);
            if (m) {
                tokens.push({ type: rule.type, text: m[1], key: key++ });
                remaining = remaining.slice(m[1].length);
                matched = true;
                break;
            }
        }
        if (!matched) {
            const nextSpecial = remaining.slice(1).search(/["'$<\/\\#\d()\[\]{};,+\-*%&|^~!=.>]|\b(?:function|class|return|if|else)\b/);
            const chunk = nextSpecial === -1 ? remaining : remaining.slice(0, nextSpecial + 1);
            tokens.push({ type: 'text', text: chunk, key: key++ });
            remaining = remaining.slice(chunk.length);
        }
    }

    return tokens.map((t) => {
        const cls = t.type === 'text' ? '' : `f12-code--${t.type.split('-')[0]}`;
        return cls
            ? <span key={t.key} className={cls}>{t.text}</span>
            : <span key={t.key}>{t.text}</span>;
    });
};

const MatchWarnings = ({ matches, count, fileLevelMatches }) => {
    const [expanded, setExpanded] = useState({});

    const grouped = useMemo(() => {
        const all = [...matches, ...fileLevelMatches];
        const map = {};
        all.forEach((m) => {
            const key = m.description || m.category || m.name;
            if (!map[key]) {
                map[key] = { name: m.name, category: m.category || '', description: m.description || '', items: [] };
            }
            map[key].items.push(m);
        });
        return Object.values(map);
    }, [matches, fileLevelMatches]);

    if (count === 0 && grouped.length === 0) return null;

    return (
        <div className="f12-code-viewer__warning">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" style={{ flexShrink: 0, marginTop: 2 }}><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" /><line x1="12" y1="9" x2="12" y2="13" /><line x1="12" y1="17" x2="12.01" y2="17" /></svg>
            <div style={{ flex: 1 }}>
                <div>{count === 1 ? __('1 suspicious pattern detected', 'forge12-security') : count + __(' suspicious patterns detected', 'forge12-security')}</div>
                {grouped.map((group, gi) => (
                    <div key={gi} className="f12-code-viewer__match-group">
                        <button
                            className="f12-code-viewer__match-toggle"
                            onClick={() => setExpanded((prev) => ({ ...prev, [gi]: !prev[gi] }))}
                        >
                            <span className="f12-code-viewer__match-arrow" style={{ transform: expanded[gi] ? 'rotate(90deg)' : 'none' }}>&#9654;</span>
                            <strong>{group.items[0]?.name || group.category}</strong>
                            {group.items.length > 1 && <span style={{ opacity: 0.6 }}> ({group.items.length}x)</span>}
                            {group.items[0]?.line >= 0 && <span style={{ opacity: 0.5, marginLeft: 6 }}>Line {group.items[0].line + 1}</span>}
                        </button>
                        {expanded[gi] && group.description && (
                            <div className="f12-code-viewer__match-desc">{group.description}</div>
                        )}
                    </div>
                ))}
            </div>
        </div>
    );
};

const CodeViewer = ({ content, filePath, showSuspicious = true, signatureMatches = [] }) => {
    const lines = useMemo(() => {
        if (!content) return [];
        return content.split('\n');
    }, [content]);

    const signatureLineMap = useMemo(() => {
        const map = {};
        if (signatureMatches.length > 0) {
            signatureMatches.forEach((m) => { map[m.line] = m; });
        }
        return map;
    }, [signatureMatches]);

    const fileLevelMatches = useMemo(() => {
        return signatureMatches.filter((m) => m.line === -1);
    }, [signatureMatches]);

    const suspiciousLines = useMemo(() => {
        if (signatureMatches.length > 0) {
            return new Set(signatureMatches.filter((m) => m.line >= 0).map((m) => m.line));
        }
        if (!showSuspicious) return new Set();
        const set = new Set();
        lines.forEach((line, i) => {
            if (isSuspiciousLine(line)) set.add(i);
        });
        return set;
    }, [lines, showSuspicious, signatureMatches]);

    const suspiciousCount = suspiciousLines.size + fileLevelMatches.length;
    const gutterWidth = String(lines.length).length;

    if (!content) {
        return (
            <div className="f12-code-viewer">
                <p className="f12-code-viewer__empty">{__('No content available.', 'forge12-security')}</p>
            </div>
        );
    }

    return (
        <div className="f12-code-viewer">
            {suspiciousCount > 0 && <MatchWarnings matches={signatureMatches.length > 0 ? signatureMatches : []} count={suspiciousCount} fileLevelMatches={fileLevelMatches} />}
            <div className="f12-code-viewer__header">
                <span className="f12-code-viewer__path">{filePath || ''}</span>
                <span className="f12-code-viewer__info">{lines.length} {__('lines', 'forge12-security')}</span>
            </div>
            <div className="f12-code-viewer__body">
                <table className="f12-code-viewer__table">
                    <tbody>
                        {lines.map((line, i) => {
                            const isSusp = suspiciousLines.has(i);
                            return (
                                <tr key={i} className={`f12-code-viewer__row${isSusp ? ' f12-code-viewer__row--suspicious' : ''}`}>
                                    <td className="f12-code-viewer__gutter" style={{ minWidth: gutterWidth * 9 + 16 }}>
                                        {isSusp && <span className="f12-code-viewer__flag" title={signatureLineMap[i]?.name || __('Suspicious', 'forge12-security')}>!</span>}
                                        <span className="f12-code-viewer__line-num">{i + 1}</span>
                                    </td>
                                    <td className="f12-code-viewer__line">
                                        <code>{highlightPhp(line)}</code>
                                    </td>
                                </tr>
                            );
                        })}
                    </tbody>
                </table>
            </div>
        </div>
    );
};

export default CodeViewer;

import { useState, useEffect, useRef } from '@wordpress/element';
import { __ } from '@wordpress/i18n';

const ScanProgress = ({ active, completed, label, progress, detail, logs, stats }) => {
    const [fakeProgress, setFakeProgress] = useState(0);
    const [logOpen, setLogOpen] = useState(true);
    const [elapsed, setElapsed] = useState(0);
    const intervalRef = useRef(null);
    const timerRef = useRef(null);
    const logEndRef = useRef(null);

    useEffect(() => {
        if (!active) {
            setFakeProgress(0);
            if (intervalRef.current) clearInterval(intervalRef.current);
            if (timerRef.current) clearInterval(timerRef.current);
            return;
        }

        if (typeof progress === 'number') return;

        setFakeProgress(5);
        intervalRef.current = setInterval(() => {
            setFakeProgress((prev) => {
                if (prev >= 90) return 90;
                const increment = prev < 30 ? 3 : prev < 60 ? 2 : 0.5;
                return Math.min(prev + increment, 90);
            });
        }, 500);

        return () => {
            if (intervalRef.current) clearInterval(intervalRef.current);
        };
    }, [active, progress]);

    useEffect(() => {
        if (!active) {
            if (timerRef.current) clearInterval(timerRef.current);
            return;
        }

        setElapsed(0);
        const startTime = Date.now();
        timerRef.current = setInterval(() => {
            setElapsed(Math.floor((Date.now() - startTime) / 1000));
        }, 1000);

        return () => {
            if (timerRef.current) clearInterval(timerRef.current);
        };
    }, [active]);

    useEffect(() => {
        if (logOpen && logEndRef.current) {
            const container = logEndRef.current.parentElement;
            if (container) {
                container.scrollTop = container.scrollHeight;
            }
        }
    }, [logs, logOpen]);

    const hasLogs = Array.isArray(logs) && logs.length > 0;

    if (!active && !completed && !hasLogs) return null;

    const displayProgress = active
        ? (typeof progress === 'number' ? progress : fakeProgress)
        : 100;

    const formatTime = (s) => {
        const m = Math.floor(s / 60);
        const sec = s % 60;
        return m > 0 ? `${m}m ${sec}s` : `${sec}s`;
    };

    return (
        <div className="f12-scan-progress">
            {/* Header: spinner when active, done message when completed */}
            {active ? (
                <div className="f12-scan-progress__header">
                    <span className="f12-scan-progress__spinner" />
                    <span className="f12-scan-progress__label">{label || __('Scanning...', 'forge12-security')}</span>
                </div>
            ) : completed ? (
                <div className="f12-scan-progress__header" style={{ color: '#0fa573' }}>
                    <span style={{ fontSize: 16 }}>✓</span>
                    <span>{__('Scan completed', 'forge12-security')}</span>
                </div>
            ) : null}

            {/* Progress bar — only during scan or completed */}
            {(active || completed) && (
                <div className="f12-scan-progress__bar-container">
                    <div className="f12-scan-progress__bar">
                        <div
                            className="f12-scan-progress__bar-fill"
                            style={{
                                width: `${Math.min(displayProgress, 100)}%`,
                                animation: active ? undefined : 'none',
                            }}
                        />
                    </div>
                    <span className="f12-scan-progress__percent">{Math.round(displayProgress)}%</span>
                </div>
            )}

            {active && detail && (
                <div className="f12-scan-progress__detail">{detail}</div>
            )}

            {/* Stats bar */}
            {stats && (active || completed) && (
                <div className="f12-scan-progress__stats">
                    <div className="f12-scan-progress__stat">
                        {__('Files:', 'forge12-security')} <strong>{(stats.files_scanned || 0).toLocaleString()}</strong>
                    </div>
                    <div className={`f12-scan-progress__stat${stats.issues_found > 0 ? ' f12-scan-progress__stat--issues' : ''}`}>
                        {__('Issues:', 'forge12-security')} <strong>{stats.issues_found || 0}</strong>
                    </div>
                    {(active || completed) && (
                        <div className="f12-scan-progress__stat">
                            {/* Working time reported by the scan itself when it has one.
                                The local timer restarts every time the scan pauses and
                                resumes, so on a scan that takes several requests it
                                measures the last stretch rather than the scan. */}
                            {__('Working time:', 'forge12-security')} <strong>{formatTime(Math.round(stats.active_seconds ?? elapsed))}</strong>
                        </div>
                    )}
                    {active && stats.rate > 0 && (
                        <div className="f12-scan-progress__stat">
                            {__('Speed:', 'forge12-security')} <strong>{stats.rate.toLocaleString(undefined, { maximumFractionDigits: 0 })} {__('files/s', 'forge12-security')}</strong>
                        </div>
                    )}
                    {active && stats.current_directory && (
                        <div className="f12-scan-progress__stat">
                            {__('Directory:', 'forge12-security')} <strong>{stats.current_directory}/</strong>
                        </div>
                    )}
                </div>
            )}

            {/* Log viewer — always shown when logs exist */}
            {hasLogs && (
                <div className="f12-scan-log">
                    <button
                        className="f12-scan-log__toggle"
                        onClick={() => setLogOpen(!logOpen)}
                    >
                        <span className={`f12-scan-log__arrow ${logOpen ? 'f12-scan-log__arrow--open' : ''}`}>&#9654;</span>
                        {__('Scan Log', 'forge12-security')} ({logs.length})
                    </button>
                    {logOpen && (
                        <div className="f12-scan-log__content">
                            {logs.map((entry, i) => (
                                <div key={i} className={`f12-scan-log__entry f12-scan-log__entry--${entry.type || 'info'}`}>
                                    <span className="f12-scan-log__time">[{entry.time || ''}]</span>
                                    <span className="f12-scan-log__msg">{entry.message}</span>
                                </div>
                            ))}
                            <div ref={logEndRef} />
                        </div>
                    )}
                </div>
            )}
        </div>
    );
};

export default ScanProgress;

import { useState, useEffect, useRef } from '@wordpress/element';
import { __ } from '@wordpress/i18n';

const ProgressBar = ({ progress = 0, label, showPercentage = true, status, scanned, total, phase, startedAt }) => {
    const clampedProgress = Math.min(100, Math.max(0, progress));
    const [elapsed, setElapsed] = useState(() => {
        // Calculate initial elapsed immediately if startedAt is available
        if (startedAt) {
            return Math.max(0, Math.floor((Date.now() / 1000) - startedAt));
        }
        return 0;
    });
    const startTimeRef = useRef(startedAt ? startedAt * 1000 : null);

    // Update start time when startedAt prop arrives or changes
    useEffect(() => {
        if (startedAt) {
            startTimeRef.current = startedAt * 1000;
            setElapsed(Math.max(0, Math.floor((Date.now() - startTimeRef.current) / 1000)));
        }
    }, [startedAt]);

    // Tick the timer every second
    useEffect(() => {
        if (clampedProgress >= 100) return;

        const timer = setInterval(() => {
            if (startTimeRef.current) {
                setElapsed(Math.max(0, Math.floor((Date.now() - startTimeRef.current) / 1000)));
            }
        }, 1000);

        return () => clearInterval(timer);
    }, [clampedProgress]);

    const formatTime = (seconds) => {
        if (seconds <= 0) return '0s';
        const h = Math.floor(seconds / 3600);
        const m = Math.floor((seconds % 3600) / 60);
        const s = seconds % 60;
        if (h > 0) return `${h}h ${m}m ${s}s`;
        if (m > 0) return `${m}m ${s}s`;
        return `${s}s`;
    };

    const isComplete = clampedProgress >= 100;
    const isIndeterminate = !total && !isComplete;

    return (
        <div className={`f12-progress-card ${isComplete ? 'f12-progress-card--complete' : ''}`}>
            <div className="f12-progress-card__header">
                <div className="f12-progress-card__status">
                    <span className={`f12-progress-card__dot ${isComplete ? 'f12-progress-card__dot--complete' : 'f12-progress-card__dot--running'}`} />
                    <span className="f12-progress-card__status-text">
                        {isComplete
                            ? __('Completed', 'forge12-security')
                            : status || __('Scanning...', 'forge12-security')
                        }
                    </span>
                </div>
                {showPercentage && (
                    <span className="f12-progress-card__percentage">{Math.round(clampedProgress)}%</span>
                )}
            </div>

            {label && <div className="f12-progress-card__label">{label}</div>}

            {phase && (
                <div className="f12-progress-card__phase">{phase}</div>
            )}

            <div className={`f12-progress-card__bar ${isIndeterminate ? 'f12-progress-card__bar--indeterminate' : ''}`}>
                <div
                    className={`f12-progress-card__fill ${isComplete ? 'f12-progress-card__fill--complete' : 'f12-progress-card__fill--active'}`}
                    style={{ width: isIndeterminate ? '100%' : `${clampedProgress}%` }}
                />
            </div>

            <div className="f12-progress-card__footer">
                {(scanned !== undefined && total !== undefined) && (
                    <span className="f12-progress-card__count">
                        {scanned.toLocaleString()} / {total.toLocaleString()}
                    </span>
                )}
                {!isComplete && elapsed > 0 && (
                    <span className="f12-progress-card__time">
                        {formatTime(elapsed)}
                    </span>
                )}
            </div>
        </div>
    );
};

export default ProgressBar;

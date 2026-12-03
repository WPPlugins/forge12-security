import { __ } from '@wordpress/i18n';

const SecurityScore = ({ score = 0, maxScore = 100 }) => {
    const percentage = Math.round((score / maxScore) * 100);
    const circumference = 2 * Math.PI * 54;
    const strokeDashoffset = circumference - (percentage / 100) * circumference;

    // Dynamic color based on score
    let color = 'hsl(0 72% 51%)'; // danger
    let colorClass = 'danger';
    if (percentage >= 80) {
        color = 'hsl(142 66% 40%)'; // success/green
        colorClass = 'success';
    } else if (percentage >= 60) {
        color = 'hsl(38 92% 50%)'; // warning
        colorClass = 'warning';
    } else if (percentage >= 40) {
        color = 'hsl(25 95% 53%)'; // high severity
        colorClass = 'warning';
    }

    return (
        <div className="f12-score">
            <svg width="112" height="112" viewBox="0 0 120 120">
                <defs>
                    <filter id="f12-score-glow">
                        <feDropShadow dx="0" dy="0" stdDeviation="3" floodColor={color} floodOpacity="0.4" />
                    </filter>
                </defs>
                {/* Background circle */}
                <circle
                    cx="60"
                    cy="60"
                    r="54"
                    fill="none"
                    stroke="hsl(220 16% 90%)"
                    strokeWidth="8"
                />
                {/* Foreground circle with animation */}
                <circle
                    cx="60"
                    cy="60"
                    r="54"
                    fill="none"
                    stroke={color}
                    strokeWidth="8"
                    strokeLinecap="round"
                    strokeDasharray={circumference}
                    strokeDashoffset={strokeDashoffset}
                    transform="rotate(-90 60 60)"
                    filter="url(#f12-score-glow)"
                    style={{
                        transition: 'stroke-dashoffset 1.5s ease-out',
                    }}
                />
                {/* Score value */}
                <text
                    x="60"
                    y="55"
                    textAnchor="middle"
                    fontSize="28"
                    fontWeight="700"
                    fill={color}
                    style={{ fontFamily: "'JetBrains Mono', monospace" }}
                >
                    {score}
                </text>
                {/* Max score */}
                <text
                    x="60"
                    y="72"
                    textAnchor="middle"
                    fontSize="11"
                    fill="hsl(215 20% 55%)"
                >
                    / {maxScore}
                </text>
            </svg>
            <div className="f12-score__label">{__('Security Score', 'forge12-security')}</div>
        </div>
    );
};

export default SecurityScore;

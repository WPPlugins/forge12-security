import { useState } from '@wordpress/element';

/**
 * Small SVG charts for the SilentShield page.
 *
 * Drawn by hand, no library, nothing loaded from outside: smooth curves with a
 * soft fill, dashed grid lines, a tooltip that follows the pointer. They take
 * plain arrays and know nothing about where the numbers come from.
 */

const GRID = '#e8ecf2';
const AXIS = '#8a94a6';

/**
 * A smooth path through the points (Catmull-Rom turned into cubic Béziers).
 * The curve never dips below `base`, so a run of zeros does not wobble under the axis.
 */
export const smoothPath = (points, base) => {
    if (points.length === 0) {
        return '';
    }
    let d = `M${points[0][0]} ${points[0][1]}`;
    for (let i = 0; i < points.length - 1; i++) {
        const p0 = points[i - 1] || points[i];
        const p1 = points[i];
        const p2 = points[i + 1];
        const p3 = points[i + 2] || p2;
        const c1x = p1[0] + (p2[0] - p0[0]) / 6;
        const c1y = Math.min(base, p1[1] + (p2[1] - p0[1]) / 6);
        const c2x = p2[0] - (p3[0] - p1[0]) / 6;
        const c2y = Math.min(base, p2[1] - (p3[1] - p1[1]) / 6);
        d += ` C${c1x.toFixed(1)} ${c1y.toFixed(1)},${c2x.toFixed(1)} ${c2y.toFixed(1)},${p2[0]} ${p2[1]}`;
    }
    return d;
};

/** A round upper bound for the axis: 12, 20, 50, 100 ... */
const niceMax = (value) => {
    if (value <= 4) {
        return 4;
    }
    const magnitude = Math.pow(10, Math.floor(Math.log10(value)));
    const steps = [1, 1.2, 1.6, 2, 2.4, 3, 4, 5, 6, 8, 10];
    for (const s of steps) {
        if (value <= s * magnitude) {
            return s * magnitude;
        }
    }
    return 10 * magnitude;
};

const shortDate = (day) => {
    const [y, m, d] = day.split('-').map(Number);
    return new Date(y, m - 1, d).toLocaleDateString(undefined, { day: '2-digit', month: '2-digit' });
};

const longDate = (day) => {
    const [y, m, d] = day.split('-').map(Number);
    return new Date(y, m - 1, d).toLocaleDateString(undefined, { day: '2-digit', month: '2-digit', year: 'numeric' });
};

/**
 * A tiny trend line for a figure tile.
 */
export const Sparkline = ({ values, color, id }) => {
    const max = Math.max(...values, 1);
    const n = Math.max(values.length - 1, 1);
    const points = values.map((v, i) => [+(2 + (i * 196) / n).toFixed(1), +(40 - (v / max) * 32).toFixed(1)]);
    const line = smoothPath(points, 44);
    const last = points[points.length - 1] || [2, 44];
    const area = `${line} L${last[0]} 44 L${points[0] ? points[0][0] : 2} 44 Z`;

    return (
        <svg viewBox="0 0 200 46" width="100%" height="46" preserveAspectRatio="none" aria-hidden="true" className="f12-ss-spark">
            <defs>
                <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={color} stopOpacity="0.28" />
                    <stop offset="100%" stopColor={color} stopOpacity="0" />
                </linearGradient>
            </defs>
            <path d={area} fill={`url(#${id})`} />
            <path d={line} fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
        </svg>
    );
};

/**
 * The day-by-day chart: one filled main series and thinner lines for the rest.
 *
 * @param {Array}  days   [{ day: 'YYYY-MM-DD', <key>: number, ... }]
 * @param {Array}  series [{ key, label, color }]; the first is the filled one
 * @param {string} id     unique prefix for the gradient
 */
export const AreaChart = ({ days, series, id, label }) => {
    const [active, setActive] = useState(null);

    const X0 = 44;
    const XW = 588;
    const Y0 = 200;
    const YH = 168;
    const peak = Math.max(1, ...days.flatMap((d) => series.map((s) => d[s.key] || 0)));
    const yMax = niceMax(peak);
    const px = (i) => +(X0 + (i * XW) / Math.max(days.length - 1, 1)).toFixed(1);
    const py = (v) => +(Y0 - (v * YH) / yMax).toFixed(1);
    const pointsOf = (key) => days.map((d, i) => [px(i), py(d[key] || 0)]);

    const main = pointsOf(series[0].key);
    const mainLine = smoothPath(main, Y0);
    const mainArea = `${mainLine} L${px(days.length - 1)} ${Y0} L${px(0)} ${Y0} Z`;
    const ticks = [0, 1, 2, 3, 4].map((k) => (yMax * k) / 4);
    const labelAt = days.length > 1 ? [0, Math.round((days.length - 1) / 4), Math.round((days.length - 1) / 2), Math.round(((days.length - 1) * 3) / 4), days.length - 1] : [0];

    const onMove = (event) => {
        const box = event.currentTarget.getBoundingClientRect();
        const x = ((event.clientX - box.left) / box.width) * 640;
        const i = Math.round(((x - X0) / XW) * (days.length - 1));
        setActive(Math.max(0, Math.min(days.length - 1, i)));
    };

    let tip = null;
    if (active !== null && days[active]) {
        const day = days[active];
        const width = 150;
        const height = 26 + series.length * 15;
        const x = Math.min(Math.max(px(active) - width / 2, X0), 632 - width);
        tip = { day, x, width, height };
    }

    return (
        <svg viewBox="0 0 640 236" width="100%" role="img" aria-label={label} className="f12-ss-chart" onMouseLeave={() => setActive(null)}>
            <defs>
                <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={series[0].color} stopOpacity="0.3" />
                    <stop offset="100%" stopColor={series[0].color} stopOpacity="0" />
                </linearGradient>
            </defs>
            {ticks.map((t) => (
                <g key={t}>
                    <line x1={X0} x2="632" y1={py(t)} y2={py(t)} stroke={GRID} strokeWidth="1" strokeDasharray="3 4" />
                    <text x="36" y={py(t) + 4} fontSize="11" fill={AXIS} textAnchor="end">{Math.round(t * 10) / 10}</text>
                </g>
            ))}
            <path d={mainArea} fill={`url(#${id})`} />
            <path d={mainLine} fill="none" stroke={series[0].color} strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />
            {series.slice(1).map((s) => (
                <path key={s.key} d={smoothPath(pointsOf(s.key), Y0)} fill="none" stroke={s.color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
            ))}
            {labelAt.map((i) => (
                <text key={i} x={px(i)} y="226" fontSize="11" fill={AXIS} textAnchor={i === days.length - 1 && days.length > 1 ? 'end' : 'middle'}>{shortDate(days[i].day)}</text>
            ))}
            {tip && (
                <g pointerEvents="none">
                    <line x1={px(active)} x2={px(active)} y1="22" y2={Y0} stroke="#c6cedb" strokeWidth="1" strokeDasharray="3 3" />
                    {series.map((s) => (
                        <circle key={s.key} cx={px(active)} cy={py(tip.day[s.key] || 0)} r="4" fill="#ffffff" stroke={s.color} strokeWidth="2.5" />
                    ))}
                    <rect x={tip.x} y="10" width={tip.width} height={tip.height} rx="8" fill="#ffffff" stroke="#dbe1ea" />
                    <text x={tip.x + 12} y="28" fontSize="11" fontWeight="700" fill="#1b2330">{longDate(tip.day.day)}</text>
                    {series.map((s, k) => (
                        <g key={s.key}>
                            <circle cx={tip.x + 15} cy={40 + k * 15} r="3" fill={s.color} />
                            <text x={tip.x + 24} y={44 + k * 15} fontSize="11" fill="#46505f">{s.label}: <tspan fontWeight="700" fill="#1b2330">{tip.day[s.key] || 0}</tspan></text>
                        </g>
                    ))}
                </g>
            )}
            <rect x={X0} y="10" width={XW} height={Y0 - 10} fill="transparent" onMouseMove={onMove} />
        </svg>
    );
};

/**
 * A ring split into parts, with a figure in the middle.
 *
 * @param {Array}  segments [{ value, color }]
 * @param {number} total
 */
export const Donut = ({ segments, total, caption, label }) => {
    const C = 339.29;
    const GAP = 3;
    const sum = segments.reduce((a, s) => a + s.value, 0);
    let offset = 0;

    return (
        <svg viewBox="0 0 140 140" width="168" height="168" role="img" aria-label={label}>
            <circle cx="70" cy="70" r="54" fill="none" stroke="#eef1f6" strokeWidth="12" />
            {sum > 0 && segments.map((s, i) => {
                const length = (C * s.value) / sum;
                const drawn = Math.max(0, length - (segments.filter((x) => x.value > 0).length > 1 ? GAP : 0));
                const node = s.value > 0 ? (
                    <circle
                        key={i}
                        cx="70"
                        cy="70"
                        r="54"
                        fill="none"
                        stroke={s.color}
                        strokeWidth="12"
                        strokeDasharray={`${drawn.toFixed(2)} ${(C - drawn).toFixed(2)}`}
                        strokeDashoffset={(-offset).toFixed(2)}
                        transform="rotate(-90 70 70)"
                    />
                ) : null;
                offset += length;
                return node;
            })}
            <text x="70" y="69" textAnchor="middle" fontSize="26" fontWeight="700" fill="#1b2330" letterSpacing="-1">{total}</text>
            <text x="70" y="86" textAnchor="middle" fontSize="10" fill="#7a8497">{caption}</text>
        </svg>
    );
};

/**
 * A single ring that fills to a fraction, for "how much of its life is left".
 */
export const RingGauge = ({ fraction, center, caption, color, label }) => {
    const C = 263.9;
    const filled = Math.max(0, Math.min(1, fraction)) * C;

    return (
        <svg viewBox="0 0 100 100" width="92" height="92" role="img" aria-label={label}>
            <circle cx="50" cy="50" r="42" fill="none" stroke="#eef1f6" strokeWidth="8" />
            <circle cx="50" cy="50" r="42" fill="none" stroke={color} strokeWidth="8" strokeLinecap="round" strokeDasharray={`${filled.toFixed(1)} ${C}`} transform="rotate(-90 50 50)" />
            <text x="50" y="52" textAnchor="middle" fontSize="22" fontWeight="700" fill="#1b2330" letterSpacing="-1">{center}</text>
            <text x="50" y="65" textAnchor="middle" fontSize="8" fill="#7a8497">{caption}</text>
        </svg>
    );
};

/**
 * Columns along a baseline; the newest one is the strong one.
 */
export const ColumnBars = ({ values, color }) => {
    const max = Math.max(...values, 1);

    return (
        <div className="f12-ss-columns" aria-hidden="true">
            {values.map((v, i) => (
                <div
                    key={i}
                    className="f12-ss-columns__bar"
                    style={{ height: `${Math.max(3, (v / max) * 88)}px`, background: color, opacity: i === values.length - 1 ? 1 : 0.5 }}
                />
            ))}
        </div>
    );
};

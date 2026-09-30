import { __ } from '@wordpress/i18n';
import {
    AreaChart, Area, BarChart, Bar,
    XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend,
} from 'recharts';

const COLORS = [
    'hsl(142, 66%, 40%)',  // green (go)
    'hsl(35, 92%, 48%)',   // orange
    'hsl(0, 72%, 52%)',    // red
    'hsl(215, 16%, 55%)',  // slate
    'hsl(255, 45%, 60%)',  // violet
];

const GRID_COLOR = 'hsl(220, 16%, 90%)';
const AXIS_COLOR = 'hsl(215, 15%, 45%)';

const tooltipStyle = {
    background: 'hsl(0, 0%, 100%)',
    border: '1px solid hsl(220, 16%, 86%)',
    borderRadius: '8px',
    fontSize: '13px',
    color: 'hsl(222, 22%, 22%)',
    boxShadow: '0 2px 8px hsl(220, 30%, 25%, 0.12)',
};

const Chart = ({ data = [], title, dataKey = 'value', color = COLORS[0], type = 'area', series, height = 240, emptyLabel }) => {
    const isSeries = Array.isArray(series) && series.length > 0;

    if (!Array.isArray(data) || data.length === 0) {
        return (
            <div className="f12-chart">
                {title && <h4 className="f12-chart__title">{title}</h4>}
                <div className="f12-chart__empty" style={{ height }}>
                    <span>{emptyLabel || __('No data recorded yet.', 'forge12-security')}</span>
                </div>
            </div>
        );
    }

    return (
        <div className="f12-chart">
            {title && <h4 className="f12-chart__title">{title}</h4>}
            <ResponsiveContainer width="100%" height={height}>
                {type === 'bar' ? (
                    <BarChart data={data} margin={{ top: 5, right: 20, left: 0, bottom: 5 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke={GRID_COLOR} />
                        <XAxis dataKey="name" fontSize={12} stroke={AXIS_COLOR} tick={{ fill: AXIS_COLOR }} />
                        <YAxis fontSize={12} stroke={AXIS_COLOR} tick={{ fill: AXIS_COLOR }} allowDecimals={false} />
                        <Tooltip
                            contentStyle={tooltipStyle}
                            cursor={{ fill: 'hsl(222, 30%, 12%)' }}
                        />
                        {isSeries ? (
                            <>
                                {series.length > 1 && <Legend wrapperStyle={{ color: AXIS_COLOR }} />}
                                {series.map((s, i) => (
                                    <Bar
                                        key={s.dataKey}
                                        dataKey={s.dataKey}
                                        name={s.name || s.dataKey}
                                        fill={s.color || COLORS[i % COLORS.length]}
                                        radius={[2, 2, 0, 0]}
                                        stackId={s.stacked ? 'stack' : undefined}
                                    />
                                ))}
                            </>
                        ) : (
                            <Bar dataKey={dataKey} fill={color} radius={[2, 2, 0, 0]} />
                        )}
                    </BarChart>
                ) : (
                    <AreaChart data={data} margin={{ top: 5, right: 20, left: 0, bottom: 5 }}>
                        <defs>
                            {isSeries ? series.map((s, i) => (
                                <linearGradient key={s.dataKey} id={`gradient-${s.dataKey}`} x1="0" y1="0" x2="0" y2="1">
                                    <stop offset="5%" stopColor={s.color || COLORS[i % COLORS.length]} stopOpacity={0.2} />
                                    <stop offset="95%" stopColor={s.color || COLORS[i % COLORS.length]} stopOpacity={0} />
                                </linearGradient>
                            )) : (
                                <linearGradient id={`gradient-${dataKey}`} x1="0" y1="0" x2="0" y2="1">
                                    <stop offset="5%" stopColor={color} stopOpacity={0.2} />
                                    <stop offset="95%" stopColor={color} stopOpacity={0} />
                                </linearGradient>
                            )}
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke={GRID_COLOR} />
                        <XAxis dataKey="name" fontSize={12} stroke={AXIS_COLOR} tick={{ fill: AXIS_COLOR }} />
                        <YAxis fontSize={12} stroke={AXIS_COLOR} tick={{ fill: AXIS_COLOR }} allowDecimals={false} />
                        <Tooltip
                            contentStyle={tooltipStyle}
                            cursor={{ stroke: 'hsl(222, 30%, 20%)' }}
                        />
                        {isSeries ? (
                            <>
                                {series.length > 1 && <Legend wrapperStyle={{ color: AXIS_COLOR }} />}
                                {series.map((s, i) => {
                                    const c = s.color || COLORS[i % COLORS.length];
                                    return (
                                        <Area
                                            key={s.dataKey}
                                            type="monotone"
                                            dataKey={s.dataKey}
                                            name={s.name || s.dataKey}
                                            stroke={c}
                                            strokeWidth={2}
                                            fill={`url(#gradient-${s.dataKey})`}
                                        />
                                    );
                                })}
                            </>
                        ) : (
                            <Area
                                type="monotone"
                                dataKey={dataKey}
                                stroke={color}
                                strokeWidth={2}
                                fill={`url(#gradient-${dataKey})`}
                            />
                        )}
                    </AreaChart>
                )}
            </ResponsiveContainer>
        </div>
    );
};

export default Chart;

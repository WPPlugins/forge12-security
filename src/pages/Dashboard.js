import { useState, useEffect } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import { Activity, Ban, BarChart3, Boxes } from 'lucide-react';
import Card from '../components/Card';
import SecurityScore from '../components/SecurityScore';
import Chart from '../components/Chart';
import Toggle from '../components/Toggle';
import Skeleton from '../components/Skeleton';
import useApi from '../hooks/useApi';
import useSettings from '../hooks/useSettings';
import { showToast } from '../components/Toast';
import { ProBadge } from '../components/ProBadge';
import { isProPresent } from '../utils/extensions';


const Dashboard = () => {
    const { get } = useApi();
    const { settings, toggleModule } = useSettings();
    const proPresent = isProPresent();
    const [stats, setStats] = useState(null);
    const [score, setScore] = useState(null);
    const [chartData, setChartData] = useState(null);
    const [proStats, setProStats] = useState(null);
    const [scanStatus, setScanStatus] = useState(null);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        loadData();
    }, []);

    const loadData = async () => {
        // Each request is guarded independently: an unavailable Pro endpoint
        // (e.g. /dashboard/stats-extended) must not blank out the core widgets.
        const [statsRes, scoreRes, chartRes, proRes, scanRes] = await Promise.all([
            get('/dashboard/stats').catch(() => null),
            get('/dashboard/score').catch(() => null),
            get('/dashboard/chart-data').catch(() => null),
            // Pro-only. Asked for on every dashboard load, it answered 404 on
            // every free site — swallowed here, but noisy in the console.
            proPresent ? get('/dashboard/stats-extended').catch(() => null) : Promise.resolve(null),
            get('/scanner/file-integrity/status').catch(() => null),
        ]);

        setStats(statsRes);
        setScore(scoreRes);
        setChartData(chartRes);
        if (proRes) {
            setProStats(proRes);
        }
        if (scanRes) {
            setScanStatus(scanRes);
        }
        setLoading(false);
    };

    const handleModuleToggle = (module, enabled) => {
        showToast(
            enabled
                ? __('Module enabled.', 'forge12-security')
                : __('Module disabled.', 'forge12-security')
        );
        toggleModule(module, enabled).then((result) => {
            if (result) {
                loadData();
            }
        });
    };

    // Hard-coded English abbreviations left the only chart on the dashboard
    // labelled Sun–Sat on a German site. The browser already knows the short
    // weekday in the reader's own language, and it knows it for every language
    // the plugin will ever be translated into.
    const dayNames = [
        __('Sun', 'forge12-security'), __('Mon', 'forge12-security'), __('Tue', 'forge12-security'),
        __('Wed', 'forge12-security'), __('Thu', 'forge12-security'), __('Fri', 'forge12-security'),
        __('Sat', 'forge12-security'),
    ];
    const eventsChartData = (chartData?.events_by_day || []).map((d) => ({
        name: dayNames[new Date(d.date + 'T00:00:00').getDay()],
        value: d.count,
    }));

    // Pro chart data
    const firewallChartData = (proStats?.firewall_by_day || []).map((d) => ({
        name: dayNames[new Date(d.date + 'T00:00:00').getDay()],
        blocked: d.blocked,
        rate_limited: d.rate_limited,
        waf_blocked: d.waf_blocked,
    }));

    const trafficChartData = (proStats?.traffic_by_hour || []).map((d) => ({
        name: d.hour,
        total: d.total,
        bots: d.bots,
        blocks: d.blocks,
    }));

    const modules = [
        {
            key: 'firewall',
            label: __('Firewall', 'forge12-security'),
            description: __('Blocks malicious requests and banned IPs automatically.', 'forge12-security'),
            hint: __('Enables the Web Application Firewall (WAF) that filters incoming requests against known attack patterns and manages IP blocklists. Disable this only if another firewall is active.', 'forge12-security'),
        },
        {
            key: 'rate_limit',
            label: __('Rate Limiting', 'forge12-security'),
            description: __('Limits request frequency to prevent brute-force and DDoS attacks.', 'forge12-security'),
            hint: __('Tracks how many requests each IP makes within a time window. An address over the limit is asked to pass a check, or has the request refused until its count drops; it is not put on the block list. Configure thresholds under DDoS Protection.', 'forge12-security'),
        },
        {
            key: 'geoip',
            label: __('GeoIP Blocking', 'forge12-security'),
            description: __('Blocks or allows traffic based on visitor country.', 'forge12-security'),
            hint: __('Uses the MaxMind GeoIP database to determine visitor location. Requires a GeoIP database to be installed (see Settings). Useful if your site only serves specific regions.', 'forge12-security'),
            // The lookup, the database and the country settings are all Pro.
            // The switch was here for everyone, and switching it on without a
            // licence turned on nothing at all. Shown when Pro is installed, not
            // when a licence is: the code is Pro's, the licence is Pro's business.
            pro: true,
        },
        {
            key: 'ai_bots',
            label: __('AI Crawler Detection', 'forge12-security'),
            description: __('Recognises AI crawlers and records what they fetch.', 'forge12-security'),
            hint: __('Identifies crawlers operated by AI companies and sorts them by purpose: model training, assistant fetches on behalf of a user, and AI search indexing. You decide for each purpose or each crawler whether it is allowed, watched or blocked.', 'forge12-security'),
        },
        {
            key: '2fa',
            label: __('Two-Factor Auth', 'forge12-security'),
            description: __('Adds a second login step via authenticator app (TOTP).', 'forge12-security'),
            hint: __('Users can set up two-factor authentication with apps like Google Authenticator or Authy. Once enabled, users see the setup option in their profile. Admins can enforce it for specific roles.', 'forge12-security'),
        },
        {
            key: 'hardening',
            label: __('Hardening', 'forge12-security'),
            description: __('Applies security best practices to WordPress configuration.', 'forge12-security'),
            hint: __('Controls all hardening measures (XML-RPC, file editor, security headers, etc.). When disabled, none of the individual hardening settings on the Hardening page will be active.', 'forge12-security'),
        },
        {
            key: 'file_scanner',
            label: __('File Scanner', 'forge12-security'),
            description: __('Automatically scans files for unauthorized changes on a schedule.', 'forge12-security'),
            hint: __('When enabled, file integrity scans run automatically at the configured interval (see Settings). When disabled, automatic scans stop but you can still run manual scans from the File Integrity page.', 'forge12-security'),
        },
        {
            key: 'db_scanner',
            label: __('DB Scanner', 'forge12-security'),
            description: __('Automatically monitors database tables for unexpected modifications.', 'forge12-security'),
            hint: __('When enabled, database integrity checks run automatically at the configured interval. When disabled, automatic scans stop but manual scans remain available from the Database Integrity page.', 'forge12-security'),
        },
        {
            key: 'logging',
            label: __('Logging', 'forge12-security'),
            description: __('Records security events like blocked attacks, logins, and scan results.', 'forge12-security'),
            hint: __('Logs all security-relevant events for review in the Logs page. Disable this if you handle logging through another plugin or system. Log retention period can be configured in Settings.', 'forge12-security'),
        },
    ];

    const fi = proStats?.file_integrity;
    const db = proStats?.db_integrity;
    const threats = proStats?.threats_blocked;

    const statTiles = [
        {
            key: 'events_today',
            label: __('Events Today', 'forge12-security'),
            value: stats?.events_today || 0,
            tone: 'info',
            icon: <Activity size={20} />,
        },
        {
            key: 'blocked_ips',
            label: __('Blocked IPs', 'forge12-security'),
            value: stats?.blocked_ips || 0,
            tone: 'warning',
            icon: <Ban size={20} />,
        },
        {
            key: 'total_events',
            label: __('Total Events', 'forge12-security'),
            value: stats?.total_events || 0,
            tone: 'muted',
            icon: <BarChart3 size={20} />,
        },
        {
            key: 'modules_enabled',
            label: __('Active Modules', 'forge12-security'),
            value: stats?.modules_enabled || 0,
            tone: 'success',
            icon: <Boxes size={20} />,
        },
    ];

    return (
        <div className="f12-dashboard f12-animate-fade-in">
            <h2>{__('Dashboard', 'forge12-security')}</h2>

            <div className="f12-grid f12-grid--5 f12-dashboard__top">
                <Card className="f12-tile f12-tile--score">
                    {loading ? (
                        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
                            <Skeleton variant="circle" width={110} />
                            <Skeleton width={80} height={16} className="f12-skeleton--mt" />
                        </div>
                    ) : (
                        <SecurityScore
                            score={score?.score || 0}
                            maxScore={score?.max_score || 100}
                        />
                    )}
                </Card>

                {loading ? (
                    [0, 1, 2, 3].map((i) => (
                        <Card key={i} className="f12-tile">
                            <div className="f12-stat">
                                <Skeleton variant="rect" width={44} height={44} />
                                <div className="f12-stat__body">
                                    <Skeleton width={50} height={26} />
                                    <Skeleton width={70} height={12} className="f12-skeleton--mt" />
                                </div>
                            </div>
                        </Card>
                    ))
                ) : (
                    statTiles.map((tile) => (
                        <Card key={tile.key} className="f12-tile">
                            <div className="f12-stat">
                                <div className={`f12-stat__icon f12-stat__icon--${tile.tone}`}>{tile.icon}</div>
                                <div className="f12-stat__body">
                                    <span className="f12-stat__value">{tile.value}</span>
                                    <span className="f12-stat__label">{tile.label}</span>
                                </div>
                            </div>
                        </Card>
                    ))
                )}
            </div>

            {/* Last Scanned Indicator */}
            {!loading && scanStatus && scanStatus.last_scan && (
                <div style={{ marginBottom: 16 }}>
                    <Card>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" style={{ flexShrink: 0 }}>
                                <circle cx="11" cy="11" r="8"/>
                                <line x1="21" y1="21" x2="16.65" y2="16.65"/>
                            </svg>
                            <div>
                                <span className="f12-text-secondary">{__('Last File Integrity Scan:', 'forge12-security')}</span>{' '}
                                <strong>{scanStatus.last_scan}</strong>
                                {scanStatus.status === 'running' && (
                                    <span style={{ marginLeft: 12, color: 'var(--f12-warning)' }}>{__('Scan in progress...', 'forge12-security')}</span>
                                )}
                            </div>
                        </div>
                    </Card>
                </div>
            )}

            <div className={proStats ? 'f12-grid f12-grid--2' : ''}>
                <Card title={__('Events This Week', 'forge12-security')}>
                    {loading ? (
                        <Skeleton variant="rect" height={220} />
                    ) : (
                        <Chart data={eventsChartData} dataKey="value" height={220} />
                    )}
                </Card>

                {!loading && proStats && (
                    <Card title={__('Firewall & DDoS Protection', 'forge12-security')}>
                        <Chart
                            data={firewallChartData}
                            type="bar"
                            series={[
                                { dataKey: 'blocked', name: __('IP/Country Blocked', 'forge12-security'), color: 'hsl(0, 72%, 51%)', stacked: true },
                                { dataKey: 'rate_limited', name: __('Rate Limited', 'forge12-security'), color: 'hsl(38, 92%, 50%)', stacked: true },
                                { dataKey: 'waf_blocked', name: __('WAF Blocked', 'forge12-security'), color: 'hsl(280, 65%, 60%)', stacked: true },
                            ]}
                            height={200}
                        />
                    </Card>
                )}
            </div>

            {!loading && proStats && (
                <>
                    <div className="f12-grid f12-grid--2">
                        <Card title={__('Live Traffic (24h)', 'forge12-security')}>
                            <Chart
                                data={trafficChartData}
                                type="area"
                                series={[
                                    { dataKey: 'total', name: __('Total', 'forge12-security'), color: 'hsl(217, 91%, 60%)' },
                                    { dataKey: 'bots', name: __('Bots', 'forge12-security'), color: 'hsl(38, 92%, 50%)' },
                                    { dataKey: 'blocks', name: __('Blocked', 'forge12-security'), color: 'hsl(0, 72%, 51%)' },
                                ]}
                                height={200}
                            />
                        </Card>
                    </div>

                    <div className="f12-grid f12-grid--3">
                        <Card title={__('File Integrity', 'forge12-security')}>
                            <div className="f12-integrity-grid">
                                <div className="f12-integrity-item f12-integrity-item--success">
                                    <span className="f12-integrity-item__value">{fi?.clean || 0}</span>
                                    <span className="f12-integrity-item__label">{__('Clean', 'forge12-security')}</span>
                                </div>
                                <div className="f12-integrity-item f12-integrity-item--warning">
                                    <span className="f12-integrity-item__value">{fi?.modified || 0}</span>
                                    <span className="f12-integrity-item__label">{__('Modified', 'forge12-security')}</span>
                                </div>
                                <div className="f12-integrity-item f12-integrity-item--danger">
                                    <span className="f12-integrity-item__value">{(fi?.suspicious || 0) + (fi?.malware || 0)}</span>
                                    <span className="f12-integrity-item__label">{__('Threats', 'forge12-security')}</span>
                                </div>
                                <div className="f12-integrity-item f12-integrity-item--info">
                                    <span className="f12-integrity-item__value">{fi?.added || 0}</span>
                                    <span className="f12-integrity-item__label">{__('Added', 'forge12-security')}</span>
                                </div>
                            </div>
                        </Card>

                        <Card title={__('Database Integrity', 'forge12-security')}>
                            <div className="f12-integrity-grid">
                                <div className="f12-integrity-item f12-integrity-item--success">
                                    <span className="f12-integrity-item__value">{db?.clean || 0}</span>
                                    <span className="f12-integrity-item__label">{__('Clean', 'forge12-security')}</span>
                                </div>
                                <div className="f12-integrity-item f12-integrity-item--warning">
                                    <span className="f12-integrity-item__value">{db?.modified || 0}</span>
                                    <span className="f12-integrity-item__label">{__('Modified', 'forge12-security')}</span>
                                </div>
                                <div className="f12-integrity-item f12-integrity-item--info">
                                    <span className="f12-integrity-item__value">{db?.total || 0}</span>
                                    <span className="f12-integrity-item__label">{__('Total', 'forge12-security')}</span>
                                </div>
                            </div>
                        </Card>

                        <Card title={__('Threats Blocked (7d)', 'forge12-security')}>
                            <div className="f12-integrity-grid">
                                <div className="f12-integrity-item f12-integrity-item--danger">
                                    <span className="f12-integrity-item__value">{threats?.total_7d || 0}</span>
                                    <span className="f12-integrity-item__label">{__('Total', 'forge12-security')}</span>
                                </div>
                                <div className="f12-integrity-item f12-integrity-item--warning">
                                    <span className="f12-integrity-item__value">{threats?.rate_limited_7d || 0}</span>
                                    <span className="f12-integrity-item__label">{__('Rate Limited', 'forge12-security')}</span>
                                </div>
                                <div className="f12-integrity-item f12-integrity-item--info">
                                    <span className="f12-integrity-item__value">{threats?.waf_blocked_7d || 0}</span>
                                    <span className="f12-integrity-item__label">{__('WAF', 'forge12-security')}</span>
                                </div>
                                <div className="f12-integrity-item">
                                    <span className="f12-integrity-item__value">{threats?.ip_blocked_7d || 0}</span>
                                    <span className="f12-integrity-item__label">{__('IP Blocked', 'forge12-security')}</span>
                                </div>
                            </div>
                        </Card>
                    </div>
                </>
            )}

            <Card title={__('Security Modules', 'forge12-security')}>
                <div className="f12-modules-grid">
                    {modules.map((mod) => {
                        const locked = mod.pro && !proPresent;

                        return (
                            <div key={mod.key} className={`f12-module-card${locked ? ' f12-module-card--locked' : ''}`}>
                                <Toggle
                                    checked={!locked && !!settings['module_' + mod.key]}
                                    onChange={(enabled) => !locked && handleModuleToggle(mod.key, enabled)}
                                    disabled={locked}
                                    label={locked ? <>{mod.label} <ProBadge /></> : mod.label}
                                    description={mod.description}
                                    hint={mod.hint}
                                />
                                {locked && (
                                    <a className="f12-module-card__upgrade" href="#/license">
                                        {__('Part of Pro — see what it adds', 'forge12-security')}
                                    </a>
                                )}
                            </div>
                        );
                    })}
                </div>
            </Card>
        </div>
    );
};

export default Dashboard;

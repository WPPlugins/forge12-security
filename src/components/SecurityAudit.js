import { useState, useEffect } from '@wordpress/element';
import { __ } from '@wordpress/i18n';
import api from '../utils/api';
import StatusBadge from './StatusBadge';
import Skeleton from './Skeleton';

const categoryLabels = {
    php: __('PHP Configuration', 'forge12-security'),
    files: __('File Permissions', 'forge12-security'),
    wordpress: __('WordPress Configuration', 'forge12-security'),
    database: __('Database', 'forge12-security'),
};

const SecurityAudit = () => {
    const [checks, setChecks] = useState([]);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        const fetchAudit = async () => {
            try {
                const data = await api.get('/security-audit');
                setChecks(data.checks || []);
            } catch (err) {
                console.error('Failed to load security audit:', err);
            }
            setLoading(false);
        };
        fetchAudit();
    }, []);

    if (loading) {
        return (
            <div className="f12-audit-checks">
                <Skeleton count={6} height={20} gap={12} />
            </div>
        );
    }

    const grouped = {};
    checks.forEach((check) => {
        if (!grouped[check.category]) {
            grouped[check.category] = [];
        }
        grouped[check.category].push(check);
    });

    const passCount = checks.filter((c) => c.status === 'pass').length;

    return (
        <div className="f12-audit-checks">
            <p className="f12-text-secondary">
                {passCount} / {checks.length} {__('checks passed', 'forge12-security')}
            </p>
            {Object.entries(grouped).map(([category, items]) => (
                <div key={category} className="f12-audit-category">
                    <h4 className="f12-audit-category__title">
                        {categoryLabels[category] || category}
                    </h4>
                    {items.map((check, idx) => (
                        <div key={idx} className="f12-audit-check">
                            <div className="f12-audit-check__info">
                                <span className="f12-audit-check__label">{check.label}</span>
                                <span className="f12-audit-check__detail">{check.detail}</span>
                            </div>
                            <div className="f12-audit-check__status">
                                <StatusBadge
                                    status={check.status === 'pass' ? 'clean' : 'warning'}
                                    label={check.status === 'pass' ? __('Pass', 'forge12-security') : __('Fail', 'forge12-security')}
                                />
                            </div>
                        </div>
                    ))}
                </div>
            ))}
        </div>
    );
};

export default SecurityAudit;

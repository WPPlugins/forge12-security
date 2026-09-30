const StatusBadge = ({ status, label }) => {
    const statusMap = {
        clean: { color: 'success', text: label || 'Clean' },
        modified: { color: 'warning', text: label || 'Modified' },
        added: { color: 'info', text: label || 'New' },
        suspicious: { color: 'danger', text: label || 'Suspicious' },
        restored: { color: 'success', text: label || 'Restored' },
        blocked: { color: 'danger', text: label || 'Blocked' },
        active: { color: 'success', text: label || 'Active' },
        inactive: { color: 'secondary', text: label || 'Inactive' },
        enabled: { color: 'success', text: label || 'Enabled' },
        disabled: { color: 'secondary', text: label || 'Disabled' },
        running: { color: 'info', text: label || 'Running' },
        completed: { color: 'success', text: label || 'Completed' },
        idle: { color: 'secondary', text: label || 'Idle' },
        info: { color: 'info', text: label || 'Info' },
        warning: { color: 'warning', text: label || 'Warning' },
        high: { color: 'danger', text: label || 'High' },
        critical: { color: 'danger', text: label || 'Critical' },
        // Absent until 3.4.2, so a medium finding was drawn in the same grey as
        // "inactive" — the colour that says nothing here.
        medium: { color: 'warning', text: label || 'Medium' },
        low: { color: 'info', text: label || 'Low' },
        verified: { color: 'success', text: label || 'Verified' },
        repo_modified: { color: 'warning', text: label || 'Repo Modified' },
        no_repo: { color: 'secondary', text: label || 'Custom' },
        unknown: { color: 'secondary', text: label || 'Unknown' },
        default: { color: 'secondary', text: label || 'Default' },
        // Callers pass the colour name itself as often as they pass a state —
        // and every one of those fell through to the grey fallback, so a badge
        // meant to read "active, all good" came out looking switched off.
        success: { color: 'success', text: label || 'OK' },
        danger: { color: 'danger', text: label || 'Problem' },
        secondary: { color: 'secondary', text: label || '' },
        pass: { color: 'success', text: label || 'Pass' },
        vulnerable: { color: 'danger', text: label || 'Vulnerable' },
    };

    const config = statusMap[status] || { color: 'secondary', text: label || status };

    return (
        <span className={`f12-badge f12-badge--${config.color}`}>
            {config.text}
        </span>
    );
};

export default StatusBadge;

import { __ } from '@wordpress/i18n';

const StatusBadge = ({ status, label }) => {
    const statusMap = {
        clean: { color: 'success', text: label || __('Clean', 'forge12-security') },
        modified: { color: 'warning', text: label || __('Modified', 'forge12-security') },
        added: { color: 'info', text: label || __('New', 'forge12-security') },
        suspicious: { color: 'danger', text: label || __('Suspicious', 'forge12-security') },
        restored: { color: 'success', text: label || __('Restored', 'forge12-security') },
        blocked: { color: 'danger', text: label || __('Blocked', 'forge12-security') },
        active: { color: 'success', text: label || __('Active', 'forge12-security') },
        inactive: { color: 'secondary', text: label || __('Inactive', 'forge12-security') },
        enabled: { color: 'success', text: label || __('Enabled', 'forge12-security') },
        disabled: { color: 'secondary', text: label || __('Disabled', 'forge12-security') },
        running: { color: 'info', text: label || __('Running', 'forge12-security') },
        completed: { color: 'success', text: label || __('Completed', 'forge12-security') },
        idle: { color: 'secondary', text: label || __('Idle', 'forge12-security') },
        info: { color: 'info', text: label || __('Info', 'forge12-security') },
        warning: { color: 'warning', text: label || __('Warning', 'forge12-security') },
        high: { color: 'danger', text: label || __('High', 'forge12-security') },
        critical: { color: 'danger', text: label || __('Critical', 'forge12-security') },
        // Absent until 3.4.2, so a medium finding was drawn in the same grey as
        // "inactive" — the colour that says nothing here.
        medium: { color: 'warning', text: label || __('Medium', 'forge12-security') },
        low: { color: 'info', text: label || __('Low', 'forge12-security') },
        verified: { color: 'success', text: label || __('Verified', 'forge12-security') },
        repo_modified: { color: 'warning', text: label || __('Repo Modified', 'forge12-security') },
        no_repo: { color: 'secondary', text: label || __('Custom', 'forge12-security') },
        unknown: { color: 'secondary', text: label || __('Unknown', 'forge12-security') },
        default: { color: 'secondary', text: label || __('Default', 'forge12-security') },
        // Callers pass the colour name itself as often as they pass a state —
        // and every one of those fell through to the grey fallback, so a badge
        // meant to read "active, all good" came out looking switched off.
        success: { color: 'success', text: label || __('OK', 'forge12-security') },
        danger: { color: 'danger', text: label || __('Problem', 'forge12-security') },
        secondary: { color: 'secondary', text: label || '' },
        pass: { color: 'success', text: label || __('Pass', 'forge12-security') },
        vulnerable: { color: 'danger', text: label || __('Vulnerable', 'forge12-security') },
    };

    const config = statusMap[status] || { color: 'secondary', text: label || status };

    return (
        <span className={`f12-badge f12-badge--${config.color}`}>
            {config.text}
        </span>
    );
};

export default StatusBadge;

const Toggle = ({ checked, onChange, label, description, hint, disabled = false }) => {
    return (
        <div className={`f12-toggle-wrap ${disabled ? 'f12-toggle-wrap--disabled' : ''}`}>
            <label className="f12-toggle">
                <input
                    type="checkbox"
                    checked={checked}
                    onChange={(e) => onChange(e.target.checked)}
                    disabled={disabled}
                />
                <span className="f12-toggle__slider"></span>
            </label>
            {(label || description || hint) && (
                <div className="f12-toggle__label">
                    {label && (
                        <span className="f12-toggle__text">
                            {label}
                            {hint && (
                                <span className="f12-hint">
                                    <span className="f12-hint__icon" tabIndex="0" role="button" aria-label="Info">?</span>
                                    <span className="f12-hint__tooltip">{hint}</span>
                                </span>
                            )}
                        </span>
                    )}
                    {description && <span className="f12-toggle__description">{description}</span>}
                </div>
            )}
        </div>
    );
};

export default Toggle;

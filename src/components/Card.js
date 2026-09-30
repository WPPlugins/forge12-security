const Card = ({ title, children, className = '', actions, icon }) => {
    return (
        <div className={`f12-card ${className}`}>
            {(title || actions) && (
                <div className="f12-card__header">
                    <div className="f12-card__title">
                        {icon && <span className="f12-card__icon">{icon}</span>}
                        {title && <h3>{title}</h3>}
                    </div>
                    {actions && <div className="f12-card__actions">{actions}</div>}
                </div>
            )}
            <div className="f12-card__body">{children}</div>
        </div>
    );
};

export default Card;

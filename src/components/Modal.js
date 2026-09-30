import { useEffect, createPortal } from '@wordpress/element';

const Modal = ({ isOpen, onClose, title, children, actions, className }) => {
    useEffect(() => {
        const handleEsc = (e) => {
            if (e.key === 'Escape') onClose();
        };

        if (isOpen) {
            document.addEventListener('keydown', handleEsc);
            document.body.style.overflow = 'hidden';
        }

        return () => {
            document.removeEventListener('keydown', handleEsc);
            document.body.style.overflow = '';
        };
    }, [isOpen, onClose]);

    if (!isOpen) return null;

    return createPortal(
        <div className="f12-security-wrap f12-modal-overlay" onClick={onClose}>
            <div className={`f12-modal${className ? ' ' + className : ''}`} onClick={(e) => e.stopPropagation()}>
                <div className="f12-modal__header">
                    <h3>{title}</h3>
                    <button className="f12-modal__close" onClick={onClose}>&times;</button>
                </div>
                <div className="f12-modal__body">{children}</div>
                {actions && <div className="f12-modal__footer">{actions}</div>}
            </div>
        </div>,
        document.body
    );
};

export default Modal;

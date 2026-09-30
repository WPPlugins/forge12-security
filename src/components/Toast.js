/**
 * Toast notification system using plain DOM to survive React re-renders.
 * Uses inline styles to guarantee visibility regardless of WP-Admin theme.
 */

let containerId = 'f12-toast-root';

const STYLES = {
    container: {
        position: 'fixed',
        top: '48px',
        right: '20px',
        zIndex: '100001',
        display: 'flex',
        flexDirection: 'column',
        gap: '8px',
    },
    toast: {
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: '12px',
        padding: '14px 20px',
        borderRadius: '8px',
        background: '#101728',
        border: '1px solid #242d42',
        boxShadow: '0 8px 32px rgba(0,0,0,0.5)',
        fontSize: '14px',
        color: '#e6edf4',
        minWidth: '320px',
        maxWidth: '480px',
        fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, sans-serif",
        animation: 'f12-slide-in 0.3s ease forwards',
    },
    close: {
        background: 'none',
        border: 'none',
        fontSize: '18px',
        cursor: 'pointer',
        color: 'var(--f12-muted-fg)',
        padding: '0',
        lineHeight: '1',
    },
};

const BORDER_COLORS = {
    success: '#0fa573',
    error: '#dc2626',
    warning: '#e89b0e',
    info: '#3b82f6',
};

function getContainer() {
    let el = document.getElementById(containerId);
    if (!el) {
        el = document.createElement('div');
        el.id = containerId;
        Object.assign(el.style, STYLES.container);
        document.body.appendChild(el);
    }
    return el;
}

export function showToast(message, type = 'success') {
    const container = getContainer();

    const toast = document.createElement('div');
    Object.assign(toast.style, STYLES.toast);
    toast.style.borderLeft = `4px solid ${BORDER_COLORS[type] || BORDER_COLORS.info}`;

    const span = document.createElement('span');
    span.textContent = message;
    span.style.color = '#e6edf4';

    const btn = document.createElement('button');
    Object.assign(btn.style, STYLES.close);
    btn.innerHTML = '&times;';
    btn.onmouseenter = () => { btn.style.color = '#e6edf4'; };
    btn.onmouseleave = () => { btn.style.color = 'var(--f12-muted-fg)'; };
    btn.onclick = () => {
        toast.style.opacity = '0';
        toast.style.transition = 'opacity 0.3s ease';
        setTimeout(() => toast.remove(), 300);
    };

    toast.appendChild(span);
    toast.appendChild(btn);
    container.appendChild(toast);

    setTimeout(() => {
        if (toast.parentNode) {
            toast.style.transition = 'opacity 0.3s ease';
            toast.style.opacity = '0';
            setTimeout(() => toast.remove(), 300);
        }
    }, 8000);
}

// Dummy component so existing imports don't break
const Toast = () => null;

export default Toast;

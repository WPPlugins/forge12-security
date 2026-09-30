const Skeleton = ({ width, height = 14, radius, variant = 'text', count = 1, gap = 10, className = '' }) => {
    const style = {};

    if (variant === 'text') {
        style.width = width || '70%';
        style.height = height;
        style.borderRadius = radius || 4;
    } else if (variant === 'circle') {
        style.width = width || 60;
        style.height = width || 60;
        style.borderRadius = '50%';
    } else if (variant === 'rect') {
        style.width = width || '100%';
        style.height = height;
        style.borderRadius = radius || 8;
    }

    if (count === 1) {
        return <span className={`f12-skeleton ${className}`} style={style} />;
    }

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap }}>
            {Array.from({ length: count }).map((_, i) => (
                <span key={i} className={`f12-skeleton ${className}`} style={style} />
            ))}
        </div>
    );
};

export default Skeleton;

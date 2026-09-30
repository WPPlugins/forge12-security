import { ProUpgrade } from './ProBadge';

const isLicensed = () => window.f12Security?.isLicensed ?? false;

/**
 * Renders children only for licensed (Pro) sites. On the free tier it shows an
 * upgrade prompt, or a custom `fallback` if provided.
 */
const ProGate = ({ children, feature, fallback }) => {
    if (isLicensed()) {
        return children || null;
    }
    if (fallback !== undefined) {
        return fallback;
    }
    return <ProUpgrade feature={feature} />;
};

export default ProGate;

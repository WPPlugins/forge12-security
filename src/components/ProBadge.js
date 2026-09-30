import { ArrowRight } from 'lucide-react';
import { __, sprintf } from '@wordpress/i18n';

const badgeStyle = {
    display: 'inline-block',
    fontSize: 10,
    fontWeight: 700,
    letterSpacing: '0.5px',
    lineHeight: 1,
    padding: '3px 6px',
    borderRadius: 4,
    background: 'var(--f12-warning, hsl(35 92% 48%))',
    // White on this amber measures 2.1:1 — the least readable label in the
    // plugin, on the one word meant to catch the eye. Dark on the same amber
    // is 5.6:1 and keeps the badge just as loud.
    color: 'hsl(30 80% 16%)',
    verticalAlign: 'middle',
    textTransform: 'uppercase',
};

/**
 * Small "PRO" pill used to mark license-gated features in the free tier.
 */
const ProBadge = ({ style = {} }) => (
    <span style={{ ...badgeStyle, ...style }}>{__('Pro', 'forge12-security')}</span>
);

/**
 * Inline upgrade banner shown beside a feature the free tier only half has.
 *
 * There were four hand-built copies of this, each a flex row with the button
 * pushed right by margin-left:auto and no wrapping rule, so a narrow admin
 * column left the button stranded on its own line. One component, one style.
 *
 * @param {Object}      props
 * @param {ReactNode}   props.children What the free tier does and where Pro goes further.
 * @param {string}      [props.cta]    Button label; defaults to "Upgrade to Pro".
 */
const ProUpsell = ({ children, cta, title }) => (
    <div className="f12-upsell">
        <div className="f12-upsell__body">
            <div className="f12-upsell__head">
                <ProBadge />
                <strong className="f12-upsell__title">
                    {title || __('Forge12 Security Pro', 'forge12-security')}
                </strong>
            </div>
            <span className="f12-upsell__text">{children}</span>
        </div>
        {/* Deliberately not a .f12-btn: the wrap-level `a { color: inherit }`
            reset outranks the button modifiers, which is how this ended up as
            dark grey text on a green fill everywhere it appeared. */}
        <a className="f12-upsell__cta" href="#/license">
            {cta || __('Upgrade to Pro', 'forge12-security')}
            <ArrowRight size={16} aria-hidden="true" />
        </a>
    </div>
);

/**
 * Full-page upsell shown in place of a Pro feature on the free tier.
 */
const ProUpgrade = ({ feature }) => (
    <div style={{ textAlign: 'center', padding: '56px 24px', maxWidth: 520, margin: '0 auto' }}>
        <div style={{ marginBottom: 12 }}><ProBadge /></div>
        <h3 style={{ margin: '0 0 8px' }}>
            {feature
                /* translators: %s: feature name */
                ? sprintf(__('%s is a Pro feature', 'forge12-security'), feature)
                : __('This is a Pro feature', 'forge12-security')}
        </h3>
        <p className="f12-text-secondary" style={{ marginBottom: 20 }}>
            {__('Upgrade to Forge12 Security Pro to unlock this feature.', 'forge12-security')}
        </p>
        <a className="f12-btn f12-btn--primary" href="#/license">
            {__('Upgrade to Pro', 'forge12-security')}
        </a>
    </div>
);

export { ProBadge, ProUpsell, ProUpgrade };
export default ProBadge;

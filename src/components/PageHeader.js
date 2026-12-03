import { useEffect, useState } from '@wordpress/element';
import { Link, useLocation } from 'react-router-dom';
import { __, _n, sprintf } from '@wordpress/i18n';
import { ChevronRight, IdCard, ShieldAlert } from 'lucide-react';
import api from '../utils/api';
import { ROUTES } from '../utils/constants';
import { getPageTitle } from '../utils/pageTitles';

/** Seconds between two questions whether an attack is going on. */
const ATTACK_POLL_MS = 60000;

/**
 * The thin strip above every page: where you are, a badge while an attack is going on, and a way to the
 * data protection page.
 *
 * It decides nothing and saves nothing. Each page keeps its own title, its own buttons and its
 * own saving.
 */
const PageHeader = () => {
    const { pathname } = useLocation();
    const title = getPageTitle(pathname);
    const [attack, setAttack] = useState(null);

    // Asked once a minute while the interface is open; nothing is asked of a page nobody looks at.
    useEffect(() => {
        let alive = true;
        let timer = null;

        const ask = async () => {
            try {
                const answer = await api.get('/dashboard/attack');

                if (alive) {
                    setAttack(answer);
                }
            } catch (e) {
                // No answer is no badge; the page does not complain about a header that could not ask.
            }

            if (alive) {
                timer = setTimeout(ask, ATTACK_POLL_MS);
            }
        };

        ask();

        return () => {
            alive = false;
            clearTimeout(timer);
        };
    }, []);

    return (
        <header className="f12-pagebar" role="banner" aria-label={__('Page header', 'forge12-security')}>
            <nav className="f12-pagebar__crumbs" aria-label={__('Breadcrumb', 'forge12-security')}>
                <span>Forge12 Security</span>
                {title && (
                    <>
                        <ChevronRight size={14} aria-hidden="true" />
                        <strong aria-current="page">{title}</strong>
                    </>
                )}
            </nav>
            {attack?.active && (
                <Link className="f12-pagebar__attack" to={ROUTES.LOGS} role="status">
                    <ShieldAlert size={14} aria-hidden="true" />
                    <span>
                        {sprintf(
                            /* translators: 1: "5 requests turned away", 2: "10 minutes" */
                            __('Attack in progress: %1$s in %2$s', 'forge12-security'),
                            sprintf(
                                /* translators: %d: number of refused requests */
                                _n('%d request turned away', '%d requests turned away', attack.count, 'forge12-security'),
                                attack.count
                            ),
                            sprintf(
                                /* translators: %d: length of the time window in minutes */
                                _n('%d minute', '%d minutes', attack.window, 'forge12-security'),
                                attack.window
                            )
                        )}
                    </span>
                </Link>
            )}
            {pathname !== ROUTES.PRIVACY && (
                <Link className="f12-btn f12-btn--small f12-pagebar__link" to={ROUTES.PRIVACY}>
                    <IdCard size={14} aria-hidden="true" />
                    {__('Data Protection', 'forge12-security')}
                </Link>
            )}
        </header>
    );
};

export default PageHeader;

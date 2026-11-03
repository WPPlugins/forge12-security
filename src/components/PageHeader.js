import { Link, useLocation } from 'react-router-dom';
import { __ } from '@wordpress/i18n';
import { ChevronRight, IdCard } from 'lucide-react';
import { ROUTES } from '../utils/constants';
import { getPageTitle } from '../utils/pageTitles';

/**
 * The thin strip above every page: where you are, and a way to the data protection page.
 *
 * It decides nothing and saves nothing. Each page keeps its own title, its own buttons and its
 * own saving.
 */
const PageHeader = () => {
    const { pathname } = useLocation();
    const title = getPageTitle(pathname);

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

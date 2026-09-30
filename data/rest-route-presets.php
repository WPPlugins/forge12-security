<?php
/**
 * Routes that commonly have to stay open when the REST API is restricted.
 *
 * Offered, never applied. Each entry names a plugin an operator may recognise
 * and the namespace it answers on; ticking one adds an allow decision for that
 * namespace, exactly as if the route had been ticked in the observed list.
 *
 * The list exists because of what the switch actually does. "Restrict REST API"
 * refuses every anonymous request, and a good deal of ordinary front-end
 * behaviour is anonymous: a cookie banner recording consent, a contact form
 * submitting, a page builder loading a widget. The operator finds out which by
 * waiting for a complaint. Naming the usual suspects in advance turns that into
 * a decision they can make before switching anything on.
 *
 * Entries are namespaces rather than single routes, deliberately. A namespace
 * belongs to one plugin, an operator can tell whether they use that plugin, and
 * they cannot reasonably be asked to enumerate the endpoints of software they
 * did not write. Anyone who wants it narrower can close a single route again on
 * the same page — the longest matching entry wins.
 *
 * A preset is a starting point and not an endorsement: opening a namespace
 * means every route in it answers anonymously, which is what it did before the
 * restriction was switched on.
 *
 * @package Forge12Security
 * @since   3.7.0
 *
 * @return array<int, array{id: string, label: string, route: string, detail: string}>
 */

if (!defined('ABSPATH')) {
    exit;
}

return [
    [
        'id'     => 'borlabs-cookie',
        'label'  => 'Borlabs Cookie',
        'route'  => '/borlabs-cookie/v1',
        'detail' => __('Records consent and its statistics from the visitor\'s browser. With this closed, consent is asked for and never stored.', 'forge12-security'),
    ],
    [
        'id'     => 'complianz',
        'label'  => 'Complianz',
        'route'  => '/complianz/v1',
        'detail' => __('Consent management, called from the visitor\'s browser for the same reason.', 'forge12-security'),
    ],
    [
        'id'     => 'contact-form-7',
        'label'  => 'Contact Form 7',
        'route'  => '/contact-form-7/v1',
        'detail' => __('Submits every form. Closed, forms fail silently for anybody not logged in — which is everybody who uses them.', 'forge12-security'),
    ],
    [
        'id'     => 'wpforms',
        'label'  => 'WPForms',
        'route'  => '/wpforms/v1',
        'detail' => __('Form submissions, as above.', 'forge12-security'),
    ],
    [
        'id'     => 'woocommerce-store',
        'label'  => 'WooCommerce (Store API)',
        'route'  => '/wc/store',
        'detail' => __('Cart and checkout in the block-based storefront. Closed, a shop using those blocks stops working for customers.', 'forge12-security'),
    ],
    [
        'id'     => 'elementor',
        'label'  => 'Elementor',
        'route'  => '/elementor/v1',
        'detail' => __('Some widgets fetch their content over REST while a visitor reads the page.', 'forge12-security'),
    ],
    [
        'id'     => 'wordpress-search',
        'label'  => __('WordPress search results', 'forge12-security'),
        'route'  => '/wp/v2/search',
        'detail' => __('Used by search blocks and by themes that suggest results as you type. Returns titles and links only, no user data.', 'forge12-security'),
    ],
    [
        'id'     => 'wp-block-renderer',
        'label'  => __('WordPress block renderer', 'forge12-security'),
        'route'  => '/wp-block-editor/v1',
        'detail' => __('Only needed if something renders blocks for visitors rather than for editors. Leave closed unless something breaks.', 'forge12-security'),
    ],
    [
        'id'     => 'jetpack',
        'label'  => 'Jetpack',
        'route'  => '/jetpack/v4',
        'detail' => __('Jetpack calls its own routes from outside the site. Only relevant where Jetpack is connected.', 'forge12-security'),
    ],
    [
        'id'     => 'yoast',
        'label'  => 'Yoast SEO',
        'route'  => '/yoast/v1',
        'detail' => __('Mostly editor-side. Open it only if something on the front end stops working.', 'forge12-security'),
    ],
];

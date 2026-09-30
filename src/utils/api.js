import apiFetch from '@wordpress/api-fetch';

const API_BASE = window.f12Security?.restUrl || '/wp-json/forge12-security/v1';
const NONCE = window.f12Security?.nonce || '';

if (NONCE) {
    apiFetch.use(apiFetch.createNonceMiddleware(NONCE));
}

apiFetch.use(apiFetch.createRootURLMiddleware(API_BASE.replace('/forge12-security/v1', '')));

export const api = {
    get: (endpoint, params = {}) => {
        const url = new URL(API_BASE + endpoint, window.location.origin);
        Object.keys(params).forEach(key => url.searchParams.append(key, params[key]));

        return apiFetch({
            url: url.toString(),
            method: 'GET',
        });
    },

    post: (endpoint, data = {}) => {
        return apiFetch({
            url: API_BASE + endpoint,
            method: 'POST',
            data,
        });
    },

    patch: (endpoint, data = {}) => {
        return apiFetch({
            url: API_BASE + endpoint,
            method: 'PATCH',
            data,
        });
    },

    del: (endpoint, data = {}) => {
        return apiFetch({
            url: API_BASE + endpoint,
            method: 'DELETE',
            data,
        });
    },
};

export default api;

import { useState, useCallback } from '@wordpress/element';
import api from '../utils/api';

export function useApi() {
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState(null);

    const request = useCallback(async (method, endpoint, data = {}) => {
        setLoading(true);
        setError(null);

        try {
            let result;
            switch (method) {
                case 'GET':
                    result = await api.get(endpoint, data);
                    break;
                case 'POST':
                    result = await api.post(endpoint, data);
                    break;
                case 'PATCH':
                    result = await api.patch(endpoint, data);
                    break;
                case 'DELETE':
                    result = await api.del(endpoint, data);
                    break;
                default:
                    result = await api.get(endpoint, data);
            }
            setLoading(false);
            return result;
        } catch (err) {
            setError(err.message || 'An error occurred');
            setLoading(false);
            throw err;
        }
    }, []);

    const get = useCallback((endpoint, params) => request('GET', endpoint, params), [request]);
    const post = useCallback((endpoint, data) => request('POST', endpoint, data), [request]);
    const patch = useCallback((endpoint, data) => request('PATCH', endpoint, data), [request]);
    const del = useCallback((endpoint, data) => request('DELETE', endpoint, data), [request]);

    return { get, post, patch, del, loading, error };
}

export default useApi;

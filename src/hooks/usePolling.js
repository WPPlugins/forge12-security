import { useState, useEffect, useRef, useCallback } from '@wordpress/element';
import api from '../utils/api';

export function usePolling(endpoint, interval = 3000, enabled = false) {
    const [data, setData] = useState(null);
    const [loading, setLoading] = useState(false);
    const intervalRef = useRef(null);

    const fetchData = useCallback(async () => {
        try {
            const result = await api.get(endpoint);
            setData(result);
            setLoading(false);
            return result;
        } catch (err) {
            console.error('Polling error:', err);
            setLoading(false);
            return null;
        }
    }, [endpoint]);

    useEffect(() => {
        if (enabled) {
            setLoading(true);
            fetchData();

            intervalRef.current = setInterval(fetchData, interval);
        }

        return () => {
            if (intervalRef.current) {
                clearInterval(intervalRef.current);
            }
        };
    }, [enabled, interval, fetchData]);

    const stop = useCallback(() => {
        if (intervalRef.current) {
            clearInterval(intervalRef.current);
            intervalRef.current = null;
        }
    }, []);

    return { data, setData, loading, stop, refetch: fetchData };
}

export default usePolling;

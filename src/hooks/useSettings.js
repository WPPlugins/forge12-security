import { useState, useEffect, useCallback, useRef } from '@wordpress/element';
import api from '../utils/api';

/**
 * Keep the settings every page starts from in step with the server.
 *
 * Each page holds its own copy, taken from window.f12Security.settings when it
 * mounts. That object is printed once with the admin page, so without this a
 * page opened later in the same visit started from what was true at page load
 * — and a save sent those old values back.
 */
function remember(settings) {
    if (window.f12Security && settings && typeof settings === 'object') {
        window.f12Security.settings = settings;
    }
}

/**
 * The part of `next` that differs from what this page started from.
 *
 * Pages hand over their whole settings object ({ ...settings, key: value }, or
 * the settings screen's local copy). Sending all of it wrote back every key
 * the page had not touched, with the value it had when it was opened: switch
 * something on under Hardening, press "Save all Settings" under Settings, and
 * the hardening switch was off again. Only what the page changed is its to
 * send.
 */
function changedKeys(next, base) {
    const changed = {};
    Object.keys(next || {}).forEach((key) => {
        if (JSON.stringify(next[key]) !== JSON.stringify(base?.[key])) {
            changed[key] = next[key];
        }
    });
    return changed;
}

export function useSettings() {
    const [settings, setSettings] = useState(window.f12Security?.settings || {});
    const [loading, setLoading] = useState(false);
    const [saving, setSaving] = useState(false);
    const settingsRef = useRef(settings);

    // Keep ref in sync for rollback
    settingsRef.current = settings;

    const loadSettings = useCallback(async () => {
        setLoading(true);
        try {
            const data = await api.get('/settings');
            setSettings(data);
            remember(data);
        } catch (err) {
            console.error('Failed to load settings:', err);
        }
        setLoading(false);
    }, []);

    /*
     * `options.onError` receives what the server answered when it refused the
     * save: a 400 names the reason in `message`, and for the address lists the
     * rejected lines in `invalid`. Without it a refusal only rolls back.
     */
    const saveSettings = useCallback(async (newSettings, options = {}) => {
        const prev = settingsRef.current;
        const changes = changedKeys(newSettings, prev);

        // Nothing differs from what the server last said: nothing to send.
        // The endpoint answers an empty body with 400, which would read as a
        // failed save.
        if (Object.keys(changes).length === 0) {
            return true;
        }

        setSaving(true);

        // Optimistic update
        setSettings(current => ({ ...current, ...changes }));

        try {
            const data = await api.post('/settings', changes);
            if (data.settings) {
                setSettings(data.settings);
                remember(data.settings);
            }
            setSaving(false);
            return true;
        } catch (err) {
            console.error('Failed to save settings:', err);
            setSettings(prev);
            setSaving(false);
            if (typeof options.onError === 'function') {
                options.onError(err);
            }
            return false;
        }
    }, []);

    const toggleModule = useCallback(async (module, enabled) => {
        const key = 'module_' + module;
        const prev = settingsRef.current;

        // Optimistic update
        setSettings(current => ({ ...current, [key]: enabled }));

        try {
            await api.patch('/settings/modules', { module, enabled });
            remember({ ...(window.f12Security?.settings || {}), [key]: enabled });
            return true;
        } catch (err) {
            console.error('Failed to toggle module:', err);
            setSettings(prev);
            return false;
        }
    }, []);

    useEffect(() => {
        if (!window.f12Security?.settings) {
            loadSettings();
        }
    }, [loadSettings]);

    return { settings, loading, saving, loadSettings, saveSettings, toggleModule };
}

export default useSettings;

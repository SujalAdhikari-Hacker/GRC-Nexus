(function () {
    'use strict';

    const STORAGE_KEY = 'grcnexus-theme';

    function getPreferred() {
        const stored = localStorage.getItem(STORAGE_KEY);
        if (stored === 'light' || stored === 'dark') return stored;
        return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    }

    function _getCookie(name) {
        const prefix = name + '=';
        const parts = (document.cookie || '').split(';');
        for (let i = 0; i < parts.length; i++) {
            const c = parts[i].trim();
            if (c.indexOf(prefix) === 0) return decodeURIComponent(c.slice(prefix.length));
        }
        return '';
    }

    function _getCsrfToken() {
        try {
            const hx = document.body && document.body.getAttribute('hx-headers');
            if (hx) {
                const parsed = JSON.parse(hx);
                if (parsed && parsed['X-CSRFToken']) return parsed['X-CSRFToken'];
            }
        } catch (e) {}
        return _getCookie('csrftoken');
    }

    function syncIcons(theme) {
        document.querySelectorAll('[data-theme-toggle]').forEach(el => {
            const icon = el.querySelector('i');
            if (icon) icon.className = theme === 'dark' ? 'bi bi-sun' : 'bi bi-moon-stars';
            el.setAttribute('title', theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode');
        });
    }

    function apply(theme, persist) {
        document.documentElement.setAttribute('data-bs-theme', theme);
        if (persist) {
            localStorage.setItem(STORAGE_KEY, theme);
            const csrf = _getCsrfToken();
            if (csrf && window.fetch) {
                fetch('/settings/theme/', {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: {
                        'X-CSRFToken': csrf,
                        'Content-Type': 'application/x-www-form-urlencoded',
                    },
                    body: 'theme=' + encodeURIComponent(theme),
                }).catch(function () {});
            }
        }
        syncIcons(theme);
    }

    window.GRCNexusTheme = {
        toggle: function () {
            const current = document.documentElement.getAttribute('data-bs-theme') || 'light';
            apply(current === 'dark' ? 'light' : 'dark', true);
        },
        init: function () {
            apply(getPreferred(), false);
            document.querySelectorAll('[data-theme-toggle]').forEach(el => {
                el.addEventListener('click', function (e) {
                    e.preventDefault();
                    window.GRCNexusTheme.toggle();
                });
            });
        }
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', window.GRCNexusTheme.init);
    } else {
        window.GRCNexusTheme.init();
    }
})();

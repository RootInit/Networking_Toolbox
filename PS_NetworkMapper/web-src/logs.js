// The Settings page's "Logs" list (Logs & privacy section): lists the logs the mapper wrote (GET /api/logs, WebServer.ps1),
// opens one in the log viewer (View, log-viewer.js: as written, or anonymized with its Anonymize button) and
// downloads an anonymized copy of one (GET /api/logs/anonymized?name=...), made on the server by the
// same engine as the console's `anonymize` command. Shown only when the page is served by the local
// server and the server answers /api/logs - not on a page opened from disk. Self-contained: it starts itself, and hooks the Settings tab button to
// refresh the list, so app.js needs no change.
(function () {
    'use strict';

    var KIND_LABELS = {
        'mapper-debug': 'Mapper debug log',
        'scan-debug': 'Scan (crawl) debug log',
        'quick-debug': 'Quick check log',
        'raw-dump': 'Raw switch output (-Log)',
        'change-log': 'Change audit log',
        'diag-dump': 'Diagnostics dump',
        'change-report': 'Change report',
        'field-check': 'Field check report',
    };

    var NOTE = 'View opens a log as written; its Anonymize button shows a copy that swaps IPs, MACs, host names, users, '
        + 'serials, descriptions and locations for consistent stand-ins and removes secrets. Anonymized copy downloads the '
        + 'whole log that way; the key that reverses it stays in AnonymizedLogs - never share it.';

    function formatSize(bytes) {
        var n = Number(bytes);
        if (!isFinite(n) || n < 0) return '';
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10 * 1024 ? 1 : 0) + ' KB';
        return (n / (1024 * 1024)).toFixed(1) + ' MB';
    }

    function kindLabel(kind) {
        return Object.prototype.hasOwnProperty.call(KIND_LABELS, kind) ? KIND_LABELS[kind] : 'Log';
    }

    function formatModified(iso) {
        var ms = typeof window.parseTimestampMs === 'function' ? window.parseTimestampMs(iso) : Date.parse(iso);
        if (ms === null || isNaN(ms)) return '';
        try { return new Date(ms).toLocaleString(); } catch (e) { return String(iso); }
    }

    // The file name from Content-Disposition (filename="x"), else one built from the log's name.
    function downloadName(disposition, logName) {
        var m = /filename="([^"]+)"/i.exec(String(disposition || ''));
        if (m && /^[A-Za-z0-9._-]+$/.test(m[1])) return m[1];
        var leaf = String(logName || 'log').split('/').pop();
        var dot = leaf.lastIndexOf('.');
        var base = dot > 0 ? leaf.slice(0, dot) : leaf;
        var ext = dot > 0 ? leaf.slice(dot) : '.txt';
        return base.replace(/[^A-Za-z0-9._-]/g, '_') + '_anonymized' + ext.replace(/[^A-Za-z0-9.]/g, '');
    }

    function anonymizedUrl(name) {
        return '/api/logs/anonymized?name=' + encodeURIComponent(name);
    }

    function el(tag, attrs, text) {
        var node = document.createElement(tag);
        if (attrs) Object.keys(attrs).forEach(function (k) {
            if (k === 'className') node.className = attrs[k];
            else node.setAttribute(k, attrs[k]);
        });
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function setStatus(panel, text, color) {
        var status = panel.querySelector('#logs-status');
        if (!status) return;
        status.textContent = text || '';
        status.style.color = color === 'red' ? 'var(--danger-text, #b42318)' : (color === 'green' ? 'var(--success-text, #146c2e)' : '');
    }

    // Builds the panel body for a list of {name,size,modified,kind,tooLarge}.
    function render(panel, logs) {
        var list = panel.querySelector('#logs-list');
        if (!list) return;
        list.textContent = '';
        if (!logs || logs.length === 0) {
            list.appendChild(el('p', { className: 'logs-empty' }, 'No logs yet. They appear here once the mapper has scanned or logged something.'));
            return;
        }
        logs.forEach(function (log) {
            var row = el('div', { className: 'logs-row' });
            var info = el('div', { className: 'logs-info' });
            info.appendChild(el('div', { className: 'logs-name', title: log.name }, log.name));
            var meta = [kindLabel(log.kind), formatSize(log.size), formatModified(log.modified)].filter(Boolean).join(' - ');
            info.appendChild(el('div', { className: 'logs-meta' }, meta));
            row.appendChild(info);
            var view = el('button', { type: 'button', className: 'logs-view-btn' }, 'View');
            view.title = 'Open ' + log.name + ' in the log viewer (the newest lines; Anonymize there for a copy safe to share)';
            view.addEventListener('click', function () {
                if (window.PsnmLogViewer) window.PsnmLogViewer.open(log.name, { kind: log.kind });
            });
            row.appendChild(view);
            var btn = el('button', { type: 'button', className: 'logs-anon-btn' }, 'Anonymized copy');
            if (log.tooLarge) {
                btn.disabled = true;
                btn.title = 'Too large to convert here - type "anonymize ' + log.name + '" in the PowerShell window instead.';
            } else {
                btn.title = 'Download an anonymized copy of ' + log.name;
                btn.addEventListener('click', function () { downloadAnonymized(panel, log.name, btn); });
            }
            row.appendChild(btn);
            list.appendChild(row);
        });
    }

    async function downloadAnonymized(panel, name, btn) {
        var original = btn.textContent;
        btn.disabled = true;
        btn.textContent = 'Working...';
        setStatus(panel, 'Anonymizing ' + name + ' - large logs take a while; the viewer waits until it is done.');
        try {
            var resp = await fetch(anonymizedUrl(name), { cache: 'no-store' });
            if (!resp.ok) {
                setStatus(panel, await window.readApiError(resp), 'red');
                return;
            }
            var blob = await resp.blob();
            var file = downloadName(resp.headers.get('Content-Disposition'), name);
            var url = URL.createObjectURL(blob);
            var a = el('a', { href: url, download: file });
            a.style.display = 'none';
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
            var map = resp.headers.get('X-PSNM-Anon-Map');
            setStatus(panel, 'Saved ' + file + '.' + (map ? ' Its key (' + map + ') stays on this computer - do not share it.' : ''), 'green');
        } catch (e) {
            setStatus(panel, 'Could not get an anonymized copy of ' + name + '. ' + window.requestFailureText(e), 'red');
        } finally {
            btn.disabled = false;
            btn.textContent = original;
        }
    }

    // Returns true when the server listed the logs (and the panel is now shown).
    async function refresh(panel) {
        try {
            var resp = await fetch('/api/logs', { cache: 'no-store' });
            if (!resp.ok) {
                // A session that ended raises the banner through utils.js's fetch watch.
                if (panel.style.display !== 'none') setStatus(panel, await window.readApiError(resp), 'red');
                return false;
            }
            var data = await resp.json();
            panel.style.display = '';
            render(panel, Array.isArray(data.logs) ? data.logs : []);
            return true;
        } catch (e) {
            if (panel.style.display !== 'none') setStatus(panel, 'Could not list the logs. ' + window.requestFailureText(e), 'red');
            return false;
        }
    }

    function build(panel) {
        panel.textContent = '';
        panel.appendChild(el('div', { className: 'logs-title' }, 'Logs'));
        panel.appendChild(el('p', { className: 'logs-note' }, NOTE + ' This list acts at once; it is not part of Save.'));
        var bar = el('div', { className: 'logs-bar' });
        var reload = el('button', { type: 'button', id: 'logs-refresh-btn' }, 'Refresh list');
        reload.addEventListener('click', function () { setStatus(panel, ''); refresh(panel); });
        bar.appendChild(reload);
        panel.appendChild(bar);
        panel.appendChild(el('div', { id: 'logs-list' }));
        panel.appendChild(el('p', { id: 'logs-status', role: 'status', 'aria-live': 'polite' }));
    }

    function init() {
        if (window.isFileOrigin) return null;
        var panel = document.getElementById('logs-panel');
        if (!panel || panel.dataset.ready === '1') return null;
        panel.dataset.ready = '1';
        panel.style.display = 'none';
        build(panel);
        var tab = document.getElementById('btn-sidebar-tab-settings');
        if (tab) tab.addEventListener('click', function () { refresh(panel); });
        return refresh(panel);
    }

    window.PsnmLogs = {
        init: init, refresh: refresh, render: render, formatSize: formatSize, kindLabel: kindLabel,
        downloadName: downloadName, anonymizedUrl: anonymizedUrl, NOTE: NOTE,
    };

    if (typeof document !== 'undefined' && document && typeof document.addEventListener === 'function') {
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
        else init();
    }
})();

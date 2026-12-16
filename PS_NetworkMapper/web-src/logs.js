// Settings > Logs & privacy: the logs the mapper wrote (GET /api/logs). View opens one in the log
// viewer (log-viewer.js); Anonymized copy downloads it anonymized (GET /api/logs/anonymized?name=...),
// made on the server by the same engine as the console's `anonymize` command. Shown only when the
// page is served by the running mapper, not on a page opened from disk.
// The server makes the copy in the background and answers 202 { preparing, message, retryAfter } until
// it is done; the download waits through those (fetchWhenReady, ready-fetch.js) with the message in the
// status line, and only a finished text reply is ever saved as the file.
(function () {
    'use strict';

    var KIND_LABELS = {
        'mapper-debug': 'Mapper debug log',
        'audit': 'Audit log (sign-ins and changes)',
        'scan-debug': 'Scan (crawl) debug log',
        'quick-debug': 'Quick check log',
        'raw-dump': 'Raw switch output (-Log)',
        'change-log': 'Change audit log',
        'terminal-audit': 'Terminal session audit (who opened which switch)',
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
        if (typeof window.formatClockTime === 'function') return window.formatClockTime(ms, Date.now());
        return new Date(ms).toLocaleString();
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

    var ANON_LABEL = 'Anonymized copy';
    // The download in progress, if any: the server runs one anonymize job at a time, so a second
    // download would only wait behind (and could push out) the first.
    var active = null;

    // True for a reply that is a status or error body, not the log: never saved as the file.
    function isJsonReply(resp) {
        var type = resp && resp.headers && typeof resp.headers.get === 'function' ? String(resp.headers.get('Content-Type') || '') : '';
        return /\bjson\b/i.test(type);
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
        status.style.color = color === 'red' ? 'var(--danger-text)' : (color === 'green' ? 'var(--success-text)' : '');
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
            var btn = el('button', { type: 'button', className: 'logs-anon-btn' }, ANON_LABEL);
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
        if (active) {
            setStatus(panel, 'Wait for the anonymized copy of ' + active.name + ' to finish first - the server makes one at a time.', 'red');
            return;
        }
        var job = { name: name };
        active = job;
        var label = ANON_LABEL;
        btn.disabled = true;
        btn.textContent = 'Working...';
        setStatus(panel, 'Anonymizing ' + name + ' - large logs take a while; the viewer waits until it is done.');
        try {
            var resp = await window.fetchWhenReady(anonymizedUrl(name), {
                onWait: function (msg) { setStatus(panel, msg); },
            });
            if (!resp.ok) {
                // 409: the leak check found values that may be real; 500: it failed. Either way, no file.
                setStatus(panel, await window.readApiError(resp), 'red');
                label = 'Retry';
                return;
            }
            if (isJsonReply(resp)) {
                setStatus(panel, 'The server did not send the anonymized log (it answered with a status reply, status ' + resp.status + '); nothing was saved. Retry asks again.', 'red');
                label = 'Retry';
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
            setStatus(panel, 'Could not get an anonymized copy of ' + name + '. ' + (e && e.timedOut ? e.message + ' Retry asks again.' : window.requestFailureText(e)), 'red');
            label = 'Retry';
        } finally {
            if (active === job) active = null;
            btn.disabled = false;
            btn.textContent = label;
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
        reload.addEventListener('click', function () {
            setStatus(panel, 'Refreshing the list...');
            refresh(panel).then(function (ok) { if (ok) setStatus(panel, ''); });
        });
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
        formatModified: formatModified, downloadName: downloadName, anonymizedUrl: anonymizedUrl, NOTE: NOTE,
        isJsonReply: isJsonReply, ANON_LABEL: ANON_LABEL,
    };

    if (typeof document !== 'undefined' && document && typeof document.addEventListener === 'function') {
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
        else init();
    }
})();

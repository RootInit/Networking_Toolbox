// The Analysis dashboard's Change history: the change reports the crawls and the quick checks write
// (Network_Maps\ChangeReport_<time>[_quick].json), as a timeline grouped by day, kept live by polling
// GET /api/changes/latest-stamp every 15 s (lib\WebChanges.ps1). Also the device drawer's "Recent
// changes" section and the port flap summary, both read from the same loaded reports.
//
// Every string from a report (host names, ports, alarm text) reaches the page through textContent.
// Pure functions first (they run under Node in the test suite), the DOM and the network after them.

(function () {
    'use strict';

    var isNode = typeof module !== 'undefined' && module.exports;
    var FindingText = isNode ? require('./finding-text.js') : (typeof window !== 'undefined' ? window.FindingText : null);

    var POLL_MS = 15000;
    var LIST_LIMIT = 200;
    var DRAWER_LIMIT = 8;
    var FLAP_MIN_TRANSITIONS = 2;
    var FLAP_TOP = 10;
    var SEEN_KEY = 'psnmChangesSeenTime';
    var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    var DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    var SEVERITY_RANK = { error: 3, warning: 2, info: 1, change: 0 };
    var DOWN_CODES = { 'port-down': true, 'uplink-down': true };

    // ---- Time ----------------------------------------------------------------------------------

    function timeMs(iso) {
        var ms = Date.parse(String(iso || ''));
        return isNaN(ms) ? null : ms;
    }
    function pad2(n) { return (n < 10 ? '0' : '') + n; }
    function dayKey(ms) {
        var d = new Date(ms);
        return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate());
    }
    function startOfDay(ms) { var d = new Date(ms); d.setHours(0, 0, 0, 0); return d.getTime(); }
    function clockText(ms) { var d = new Date(ms); return pad2(d.getHours()) + ':' + pad2(d.getMinutes()); }
    // "Today", "Yesterday", else "Mon 14 Dec 2026".
    function dayLabel(ms, nowMs) {
        var days = Math.round((startOfDay(nowMs) - startOfDay(ms)) / 86400000);
        if (days === 0) return 'Today';
        if (days === 1) return 'Yesterday';
        var d = new Date(ms);
        return DAYS[d.getDay()] + ' ' + d.getDate() + ' ' + MONTHS[d.getMonth()] + ' ' + d.getFullYear();
    }
    // "14:05" today, "14 Dec 14:05" on another day.
    function whenText(ms, nowMs) {
        if (dayKey(ms) === dayKey(nowMs)) return clockText(ms);
        var d = new Date(ms);
        return d.getDate() + ' ' + MONTHS[d.getMonth()] + ' ' + clockText(ms);
    }

    // ---- Rows and grouping ---------------------------------------------------------------------

    // Newest first, by time, then name (a crawl and a quick check in the same second stay in order).
    function sortRows(rows) {
        return rows.slice().sort(function (a, b) {
            var d = (timeMs(b.time) || 0) - (timeMs(a.time) || 0);
            if (d) return d;
            return a.name < b.name ? 1 : (a.name > b.name ? -1 : 0);
        });
    }

    // New rows merged into the known ones by name, newest first.
    function mergeRows(known, incoming) {
        var byName = {};
        known.concat(incoming).forEach(function (r) { if (r && r.name) byName[r.name] = r; });
        return sortRows(Object.keys(byName).map(function (k) { return byName[k]; }));
    }

    // [{ key, label, rows }] newest day first, rows newest first within the day.
    function groupByDay(rows, nowMs) {
        var groups = [];
        var byKey = {};
        sortRows(rows).forEach(function (r) {
            var ms = timeMs(r.time);
            if (ms === null) return;
            var k = dayKey(ms);
            if (!byKey[k]) { byKey[k] = { key: k, label: dayLabel(ms, nowMs), rows: [] }; groups.push(byKey[k]); }
            byKey[k].rows.push(r);
        });
        return groups;
    }

    // ---- Items: what a report says, in plain words ----------------------------------------------

    function list(v) { return Array.isArray(v) ? v.filter(function (x) { return x !== null && x !== undefined; }) : (v === null || v === undefined ? [] : [v]); }
    function str(v) { return v === null || v === undefined ? '' : String(v); }

    // What to check next, per problem code; the report's own message says what happened.
    var HINTS = {
        'uplink-down': 'Check the cable or optic, and the switch at the other end.',
        'port-down': 'Usually an endpoint switched off or unplugged. If it keeps happening, check the cable and the device.',
        'port-disabled': 'Someone shut the port in the configuration; the commit record on the Config tab says who.',
        'err-disabled': 'The switch shut the port to protect the network. Find the cause before clearing it.',
        'vc-member-missing': 'Check the member\'s power and its virtual-chassis cables.',
        'quick-check-failed': 'Check that the switch still answers SSH. The next crawl reads it in full.',
        'device-not-scanned': 'Check that the switch is up and answers SSH from this computer.',
        'alarm-new': 'The Alarms tab lists the switch\'s active alarms.',
    };

    function itemFromProblem(p) {
        var code = str(p.code);
        var port = str(p.port);
        var text = str(p.message);
        if (code === 'port-up') text = (/^Uplink/.test(text) ? 'Uplink ' : 'Port ') + port + ' came back up.';
        else if (code === 'uplink-down') text = 'Uplink ' + port + ' went down.';
        else if (code === 'port-down') text = 'Port ' + port + ' went down.';
        return {
            severity: SEVERITY_RANK.hasOwnProperty(p.severity) ? p.severity : 'info', code: code,
            device: str(p.device), ip: str(p.ip), port: port, text: text, hint: HINTS[code] || '',
        };
    }

    // Every item of one report: its problems (with their severity), then the other changes it lists
    // that no problem already covers (severity 'change').
    function itemsOf(report) {
        if (!report || typeof report !== 'object') return [];
        var items = list(report.problems).map(itemFromProblem);
        var problemIps = {};
        items.forEach(function (i) { if (i.ip) problemIps[i.code + '|' + i.ip] = true; });
        function add(o) { o.severity = 'change'; o.hint = o.hint || ''; o.port = o.port || ''; items.push(o); }
        list(report.devicesAdded).forEach(function (d) {
            if (problemIps['new-device-not-scanned|' + str(d.ip)]) return;
            add({ code: 'device-added', device: str(d.name), ip: str(d.ip), text: 'New device found (scan ' + str(d.scanStatus || 'Ok') + ').' });
        });
        list(report.devicesRemoved).forEach(function (d) {
            if (problemIps['device-missing|' + str(d.ip)]) return;
            add({ code: 'device-removed', device: str(d.name), ip: str(d.ip), text: 'No longer in the scan (it was ' + str(d.lastStatus) + ').' });
        });
        list(report.scanStatusChanges).forEach(function (d) {
            if (str(d.before) === 'Ok') return; // a problem (device-not-scanned) already says so
            add({ code: 'scan-status', device: str(d.name), ip: str(d.ip),
                text: str(d.now) === 'Ok' ? 'Scanned Ok again (it was ' + str(d.before) + ').' : 'Scan status changed from ' + str(d.before) + ' to ' + str(d.now) + '.' });
        });
        var links = report.links || {};
        list(links.added).forEach(function (l) {
            add({ code: 'link-added', device: str(l.a), ip: '', port: str(l.aPort), text: 'New LLDP link ' + str(l.aPort) + ' to ' + str(l.b) + ' ' + str(l.bPort) + '.' });
        });
        list(report.configChanges).forEach(function (c) {
            var secs = list(c.sections).map(function (s) { return str(s.section); }).filter(Boolean);
            add({ code: 'config-changed', device: str(c.device), ip: str(c.ip),
                text: 'Configuration changed: ' + (Number(c.linesAdded) || 0) + ' line(s) added, ' + (Number(c.linesRemoved) || 0) + ' removed'
                    + (secs.length ? ' (' + secs.slice(0, 4).join(', ') + (secs.length > 4 ? ' and ' + (secs.length - 4) + ' more' : '') + ')' : '') + '.',
                hint: 'The Config tab compares this configuration with an earlier snapshot.' });
        });
        list(report.versionChanges).forEach(function (v) {
            add({ code: 'version-changed', device: str(v.device), ip: str(v.ip), text: 'Junos changed from ' + str(v.before) + ' to ' + str(v.now) + '.' });
        });
        return items;
    }

    function severityAllowed(severity, filter) {
        if (filter === 'error') return severity === 'error';
        if (filter === 'warning') return severity === 'error' || severity === 'warning';
        return true;
    }

    function itemMatchesDevice(item, query) {
        if (!query) return true;
        var q = query.toLowerCase();
        return [item.device, item.ip, item.port].some(function (v) { return v && v.toLowerCase().indexOf(q) !== -1; });
    }

    // filters: { severity: 'all'|'warning'|'error', mode: 'all'|'crawl'|'quick', device: '' }. Returns
    // the items of the entry to show, or null when the entry is filtered out. A report not loaded yet
    // is judged on its summary alone (and filtered out by a device search, which needs its items).
    function filterEntry(row, report, filters) {
        var f = filters || {};
        if (f.mode && f.mode !== 'all' && row.mode !== f.mode) return null;
        var c = row.counts || {};
        if (f.severity === 'error' && !(c.error > 0)) return null;
        if (f.severity === 'warning' && !(c.error > 0 || c.warning > 0)) return null;
        var query = str(f.device).trim();
        if (!report) return query ? null : [];
        var items = itemsOf(report).filter(function (i) { return severityAllowed(i.severity, f.severity) && itemMatchesDevice(i, query); });
        if (query && items.length === 0) return null;
        return items;
    }

    // ---- Port transitions: flaps and the drawer ---------------------------------------------------

    // Up/down transitions of each port, oldest first: [{ ip, device, port, dir, ms, uplink }].
    // entries: [{ row, report }].
    function portEvents(entries) {
        var events = [];
        entries.forEach(function (e) {
            var ms = timeMs(e.row && e.row.time);
            if (ms === null || !e.report) return;
            list(e.report.problems).forEach(function (p) {
                var code = str(p.code);
                var dir = DOWN_CODES[code] ? 'down' : (code === 'port-up' ? 'up' : null);
                if (!dir || !p.port) return;
                events.push({ ip: str(p.ip), device: str(p.device), port: str(p.port), dir: dir, ms: ms,
                    uplink: code === 'uplink-down' || /^Uplink/.test(str(p.message)) });
            });
        });
        return events.sort(function (a, b) { return a.ms - b.ms; });
    }

    // The ports that went down and came back most often across the loaded reports, most first:
    // [{ ip, device, port, downs, ups, transitions, firstMs, lastMs, uplink }].
    function countFlaps(entries, opts) {
        var min = (opts && opts.min) || FLAP_MIN_TRANSITIONS;
        var top = (opts && opts.top) || FLAP_TOP;
        var byPort = {};
        portEvents(entries).forEach(function (ev) {
            var k = ev.ip + '|' + ev.port;
            var f = byPort[k] || (byPort[k] = { ip: ev.ip, device: ev.device, port: ev.port, downs: 0, ups: 0, transitions: 0, firstMs: ev.ms, lastMs: ev.ms, uplink: false });
            if (ev.dir === 'down') f.downs++; else f.ups++;
            f.transitions++;
            f.lastMs = ev.ms;
            if (ev.uplink) f.uplink = true;
            if (ev.device) f.device = ev.device;
        });
        return Object.keys(byPort).map(function (k) { return byPort[k]; })
            .filter(function (f) { return f.transitions >= min; })
            .sort(function (a, b) { return b.transitions - a.transitions || b.lastMs - a.lastMs || (a.device + a.port < b.device + b.port ? -1 : 1); })
            .slice(0, top);
    }

    function times(n) { return n === 1 ? 'once' : (n === 2 ? 'twice' : n + ' times'); }

    function flapText(f, nowMs) {
        var what = (f.uplink ? 'Uplink ' : 'Port ') + f.port + ' went down ' + times(f.downs) + ' and came back ' + times(f.ups);
        var span = f.firstMs === f.lastMs ? ' at ' + whenText(f.firstMs, nowMs) : ' between ' + whenText(f.firstMs, nowMs) + ' and ' + whenText(f.lastMs, nowMs);
        return what + span + '.';
    }
    function flapHint(f) {
        return f.uplink
            ? 'Check the cabling and the optics, and the switch at the other end.'
            : 'Check the cabling, or the device on the other end (it may be rebooting, power-cycling or failing to negotiate the link).';
    }

    // The drawer's "Recent changes" for one device, newest first: a port that went down and came back
    // is one line ("Port ge-0/0/12 went down 14:05, came back 14:20"). [{ ms, severity, port, text }].
    function deviceRecentChanges(entries, ip, nowMs, limit) {
        var want = str(ip);
        var lines = [];
        var pending = {};
        var all = [];
        entries.forEach(function (e) {
            var ms = timeMs(e.row && e.row.time);
            if (ms === null || !e.report) return;
            itemsOf(e.report).forEach(function (i) { if (i.ip === want) all.push({ ms: ms, item: i }); });
        });
        all.sort(function (a, b) { return a.ms - b.ms; });
        all.forEach(function (x) {
            var i = x.item;
            var label = /^Uplink/.test(i.text) || i.code === 'uplink-down' ? 'Uplink ' : 'Port ';
            if (DOWN_CODES[i.code] && i.port) {
                var line = { ms: x.ms, severity: i.severity, port: i.port, code: i.code, text: label + i.port + ' went down ' + whenText(x.ms, nowMs) + '.' };
                pending[i.port] = line;
                lines.push(line);
                return;
            }
            if (i.code === 'port-up' && i.port) {
                var down = pending[i.port];
                if (down) {
                    delete pending[i.port];
                    down.text = down.text.replace(/\.$/, ', came back ' + whenText(x.ms, nowMs) + '.');
                    down.ms = x.ms;
                    down.code = 'port-flap';
                    return;
                }
                lines.push({ ms: x.ms, severity: i.severity, port: i.port, code: i.code, text: label + i.port + ' came back up ' + whenText(x.ms, nowMs) + '.' });
                return;
            }
            lines.push({ ms: x.ms, severity: i.severity, port: i.port, code: i.code, text: whenText(x.ms, nowMs) + ' - ' + i.text });
        });
        return lines.sort(function (a, b) { return b.ms - a.ms; }).slice(0, limit || DRAWER_LIMIT);
    }

    // ---- Unread -------------------------------------------------------------------------------

    // Rows newer than the last time the Change history was looked at: { count, hasError }.
    function unreadState(rows, seenIso) {
        var seen = timeMs(seenIso);
        var out = { count: 0, hasError: false };
        if (seen === null) return out;
        rows.forEach(function (r) {
            var ms = timeMs(r.time);
            if (ms !== null && ms > seen) {
                out.count++;
                if (r.counts && r.counts.error > 0) out.hasError = true;
            }
        });
        return out;
    }
    function newestTime(rows) {
        var best = null;
        rows.forEach(function (r) { var ms = timeMs(r.time); if (ms !== null && (best === null || ms > timeMs(best))) best = r.time; });
        return best;
    }

    var Pure = {
        timeMs: timeMs, dayKey: dayKey, dayLabel: dayLabel, whenText: whenText, sortRows: sortRows, mergeRows: mergeRows,
        groupByDay: groupByDay, itemsOf: itemsOf, filterEntry: filterEntry, portEvents: portEvents, countFlaps: countFlaps,
        flapText: flapText, flapHint: flapHint, deviceRecentChanges: deviceRecentChanges, unreadState: unreadState, newestTime: newestTime,
        POLL_MS: POLL_MS, SEEN_KEY: SEEN_KEY,
    };

    if (isNode && typeof document === 'undefined') { module.exports = Pure; return; }

    // ---- State --------------------------------------------------------------------------------

    var state = {
        available: false, rows: [], reports: {}, latestName: null, timer: null, fetching: false,
        filters: { severity: 'all', mode: 'all', device: '' }, open: {}, fresh: {}, lastChecked: null, error: '',
    };

    function storageGet(k) { try { return window.localStorage ? window.localStorage.getItem(k) : null; } catch (e) { return null; } }
    function storageSet(k, v) { try { if (window.localStorage) window.localStorage.setItem(k, v); } catch (e) {} }

    function entries() {
        return state.rows.map(function (r) { return { row: r, report: state.reports[r.name] || null }; });
    }

    function nowMs() { return Date.now(); }

    // ---- DOM helpers --------------------------------------------------------------------------

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }
    function byId(id) { return document.getElementById(id); }

    // A device (and port) link that opens the drawer there, the way the Diagnostics tab's links do.
    function deviceLink(item) {
        var ip = item.ip || ipForName(item.device);
        var label = item.device && item.device !== 'Unknown' ? item.device : (ip || 'the network');
        if (!ip) return el('span', 'chg-dev', label);
        var a = el('a', 'diag-link chg-dev', label);
        a.setAttribute('href', '#');
        a.setAttribute('title', 'Open ' + label + ' (' + ip + ') in the device panel');
        a.addEventListener('click', function (ev) {
            if (ev && ev.preventDefault) ev.preventDefault();
            openAt(ip, null);
        });
        return a;
    }
    function portLink(item) {
        var ip = item.ip || ipForName(item.device);
        var code = el('code', null, item.port);
        if (!ip) return code;
        var a = el('a', 'diag-link chg-port');
        a.setAttribute('href', '#');
        a.setAttribute('title', 'Open ' + item.port + ' in the Interfaces tab');
        a.appendChild(code);
        a.addEventListener('click', function (ev) {
            if (ev && ev.preventDefault) ev.preventDefault();
            openAt(ip, item.port);
        });
        return a;
    }
    function openAt(ip, port) {
        if (typeof window.goToSearchResult !== 'function') return;
        var idx = typeof activeSnapshotIndex === 'number' ? activeSnapshotIndex : undefined;
        if (port) window.goToSearchResult(String(ip), 'tab-interfaces', idx, { port: String(port) });
        else window.goToSearchResult(String(ip), null, idx);
    }
    // A link names its ends by host name only; the loaded snapshot knows their addresses.
    function ipForName(name) {
        if (!name || typeof deviceByIp === 'undefined' || !deviceByIp || typeof deviceByIp.forEach !== 'function') return '';
        var found = '';
        deviceByIp.forEach(function (d, ip) { if (!found && d && String(d.Hostname) === String(name)) found = String(ip); });
        return found;
    }

    function sevChip(kind, n) {
        var chip = el('span', 'chg-chip chg-' + kind, n + ' ' + (kind === 'error' ? (n === 1 ? 'error' : 'errors') : kind === 'warning' ? (n === 1 ? 'warning' : 'warnings') : 'info'));
        return chip;
    }

    // ---- Unread badge -------------------------------------------------------------------------

    function updateBadges() {
        var u = unreadState(state.rows, storageGet(SEEN_KEY));
        ['btn-analysis-tab-changes', 'btn-center-view-analysis'].forEach(function (id) {
            var btn = byId(id);
            if (!btn) return;
            var badge = null;
            Array.prototype.forEach.call(btn.children || [], function (c) { if (c.className && String(c.className).indexOf('chg-unread') !== -1) badge = c; });
            if (!badge) { badge = el('span', 'chg-unread'); btn.appendChild(badge); }
            badge.textContent = u.count > 99 ? '99+' : String(u.count);
            badge.className = 'chg-unread' + (u.hasError ? ' has-error' : '');
            badge.style.display = u.count > 0 ? '' : 'none';
            badge.setAttribute('title', u.count + ' new change report' + (u.count === 1 ? '' : 's') + (u.hasError ? ', with errors' : ''));
        });
        return u;
    }

    function isShowing() {
        var view = byId('analysisview');
        var tab = byId('analysis-tab-changes');
        if (!view || !tab) return false;
        if (view.style.display === 'none') return false;
        if (!tab.classList || !tab.classList.contains('active')) return false;
        return !(typeof document.hidden === 'boolean' && document.hidden);
    }

    // Everything loaded counts as read once it has been on screen.
    function markRead() {
        var newest = newestTime(state.rows);
        if (newest) storageSet(SEEN_KEY, newest);
        updateBadges();
    }

    // ---- Timeline -----------------------------------------------------------------------------

    function renderItems(host, items) {
        var ul = el('ul', 'chg-items');
        if (!items.length) {
            ul.appendChild(el('li', 'chg-item chg-dim', 'Nothing in this report matches the filters.'));
        }
        items.slice().sort(function (a, b) { return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]; }).forEach(function (i) {
            var li = el('li', 'chg-item chg-sev-' + i.severity);
            li.appendChild(el('span', 'chg-dot', i.severity === 'change' ? 'Change' : (FindingText && FindingText.SEVERITY_LABEL[i.severity]) || i.severity));
            var body = el('span', 'chg-item-body');
            if (i.device || i.ip) { body.appendChild(deviceLink(i)); body.appendChild(document.createTextNode(' ')); }
            if (i.port && i.code !== 'link-added') { body.appendChild(portLink(i)); body.appendChild(document.createTextNode(' ')); }
            body.appendChild(el('span', 'chg-text', i.text));
            if (i.hint) body.appendChild(el('span', 'chg-hint', ' ' + i.hint));
            li.appendChild(body);
            ul.appendChild(li);
        });
        host.appendChild(ul);
    }

    function renderEntry(host, row, items, unreadSeen) {
        var c = row.counts || {};
        var box = el('div', 'chg-entry' + (c.error > 0 ? ' chg-has-error' : '') + (state.fresh[row.name] ? ' chg-fresh' : ''));
        var head = el('div', 'chg-head');
        head.setAttribute('tabindex', '0');
        head.setAttribute('role', 'button');
        head.setAttribute('aria-expanded', String(!!state.open[row.name]));
        var ms = timeMs(row.time);
        head.appendChild(el('span', 'chg-time', ms === null ? '' : clockText(ms)));
        head.appendChild(el('span', 'chg-mode chg-mode-' + (row.mode === 'quick' ? 'quick' : 'crawl'), row.mode === 'quick' ? 'Quick check' : 'Crawl'));
        var chips = el('span', 'chg-chips');
        if (c.error > 0) chips.appendChild(sevChip('error', c.error));
        if (c.warning > 0) chips.appendChild(sevChip('warning', c.warning));
        if (c.info > 0) chips.appendChild(sevChip('info', c.info));
        head.appendChild(chips);
        head.appendChild(el('span', 'chg-headline', row.headline || ''));
        if (unreadSeen !== null && ms !== null && ms > unreadSeen) head.appendChild(el('span', 'chg-new', 'New'));
        function toggle() {
            state.open[row.name] = !state.open[row.name];
            render();
        }
        head.addEventListener('click', toggle);
        head.addEventListener('keydown', function (ev) { if (ev && (ev.key === 'Enter' || ev.key === ' ')) { if (ev.preventDefault) ev.preventDefault(); toggle(); } });
        box.appendChild(head);
        if (state.open[row.name]) {
            if (!state.reports[row.name]) box.appendChild(el('div', 'chg-dim chg-items', row.readable === false ? 'This report could not be read.' : 'Loading...'));
            else renderItems(box, items || []);
        }
        host.appendChild(box);
    }

    function renderFlaps(host) {
        var flaps = countFlaps(entries());
        host.appendChild(el('h4', 'diag-subhead', 'Ports going up and down'));
        host.appendChild(el('p', 'diag-note', 'Counted from the loaded change reports: each crawl and quick check sees a port at that moment only, '
            + 'so a port that drops and recovers between two checks is not counted.'));
        if (!flaps.length) {
            host.appendChild(el('p', 'chg-dim chg-flap-none', 'No port went down and came back more than once in the loaded reports.'));
            return;
        }
        var ul = el('ul', 'chg-flaps');
        var now = nowMs();
        flaps.forEach(function (f) {
            var li = el('li', 'chg-flap');
            li.appendChild(el('span', 'chg-flap-count', String(f.transitions)));
            var body = el('span', 'chg-item-body');
            body.appendChild(deviceLink(f));
            body.appendChild(document.createTextNode(' '));
            body.appendChild(portLink(f));
            body.appendChild(document.createTextNode(' '));
            body.appendChild(el('span', 'chg-text', flapText(f, now)));
            body.appendChild(el('span', 'chg-hint', ' ' + flapHint(f)));
            li.appendChild(body);
            ul.appendChild(li);
        });
        host.appendChild(ul);
    }

    function buildControls(host) {
        var bar = el('div', 'analysis-trend-controls chg-controls');
        function select(id, label, options, key) {
            var lab = el('label', null, label + ' ');
            var sel = el('select');
            sel.setAttribute('id', id);
            options.forEach(function (o) {
                var opt = el('option', null, o[1]);
                opt.value = o[0];
                opt.setAttribute('value', o[0]);
                if (state.filters[key] === o[0]) opt.selected = true;
                sel.appendChild(opt);
            });
            sel.value = state.filters[key];
            sel.addEventListener('change', function () { state.filters[key] = sel.value; render(); });
            lab.appendChild(sel);
            bar.appendChild(lab);
        }
        select('chg-filter-severity', 'Severity:', [['all', 'Everything'], ['warning', 'Warnings and errors'], ['error', 'Errors only']], 'severity');
        select('chg-filter-mode', 'From:', [['all', 'Crawls and quick checks'], ['crawl', 'Crawls only'], ['quick', 'Quick checks only']], 'mode');
        var lab = el('label', null, 'Device: ');
        var input = el('input');
        input.setAttribute('id', 'chg-filter-device');
        input.setAttribute('type', 'search');
        input.setAttribute('spellcheck', 'false');
        input.setAttribute('placeholder', 'Name, IP or port');
        input.value = state.filters.device;
        input.addEventListener('input', function () { state.filters.device = input.value; renderTimelineOnly(); });
        lab.appendChild(input);
        bar.appendChild(lab);
        var status = el('span', 'chg-live' + (state.error ? ' chg-live-error' : ''), state.error
            ? state.error
            : 'Live: checks for new reports every 15 s' + (state.lastChecked ? ' (last ' + clockText(state.lastChecked) + ')' : '') + '.');
        status.setAttribute('id', 'chg-live');
        bar.appendChild(status);
        host.appendChild(bar);
    }

    function renderTimeline(host) {
        var seen = timeMs(storageGet(SEEN_KEY));
        var shown = 0;
        var now = nowMs();
        groupByDay(state.rows, now).forEach(function (g) {
            var dayRows = [];
            g.rows.forEach(function (r) {
                var items = filterEntry(r, state.reports[r.name] || null, state.filters);
                if (items) dayRows.push({ row: r, items: items });
            });
            if (!dayRows.length) return;
            host.appendChild(el('h4', 'diag-subhead chg-day', g.label));
            dayRows.forEach(function (d) { renderEntry(host, d.row, d.items, seen); shown++; });
        });
        if (!shown) {
            host.appendChild(el('p', 'chg-dim', state.rows.length
                ? 'No change report matches the filters.'
                : 'No change reports yet. A crawl writes one when something changed since the scan before it, and so does a quick check.'));
        }
    }

    function renderTimelineOnly() {
        var host = byId('chg-timeline');
        if (!host) { render(); return; }
        host.textContent = '';
        renderTimeline(host);
    }

    function render() {
        var root = byId('changes-content');
        if (!root) return;
        root.textContent = '';
        root.appendChild(el('p', 'diag-note', 'What changed on the network, newest first: one entry per crawl or quick check that found something. '
            + 'Click an entry to see what changed; click a switch or a port to open it in the device panel.'));
        buildControls(root);
        var flaps = el('div', 'chg-flap-box');
        flaps.setAttribute('id', 'chg-flaps');
        renderFlaps(flaps);
        root.appendChild(flaps);
        root.appendChild(el('h4', 'diag-subhead', 'Timeline'));
        var tl = el('div', 'chg-timeline');
        tl.setAttribute('id', 'chg-timeline');
        renderTimeline(tl);
        root.appendChild(tl);
    }

    // ---- Drawer -------------------------------------------------------------------------------

    function renderDrawerSection(ip) {
        var host = byId('drawer-recent-changes');
        if (!host) return;
        host.textContent = '';
        if (!state.available || !ip) { host.style.display = 'none'; return; }
        host.style.display = '';
        host.appendChild(el('h4', 'diag-subhead', 'Recent changes'));
        var lines = deviceRecentChanges(entries(), ip, nowMs(), DRAWER_LIMIT);
        if (!lines.length) {
            host.appendChild(el('p', 'chg-dim', 'Nothing changed on this switch in the ' + state.rows.length + ' loaded change report' + (state.rows.length === 1 ? '' : 's') + '.'));
            return;
        }
        var ul = el('ul', 'chg-items chg-drawer-list');
        lines.forEach(function (l) {
            var li = el('li', 'chg-item chg-sev-' + l.severity);
            if (l.port) {
                li.appendChild(portLink({ ip: ip, port: l.port, device: '' }));
                li.appendChild(document.createTextNode(' '));
            }
            li.appendChild(el('span', 'chg-text', l.text));
            ul.appendChild(li);
        });
        host.appendChild(ul);
        var more = el('a', 'diag-link chg-more', 'All changes');
        more.setAttribute('href', '#');
        more.addEventListener('click', function (ev) {
            if (ev && ev.preventDefault) ev.preventDefault();
            var name = (typeof currentSelectedNodeData !== 'undefined' && currentSelectedNodeData && currentSelectedNodeData.Hostname) || ip;
            state.filters.device = String(name);
            show();
        });
        host.appendChild(more);
    }

    function refreshDrawer() {
        if (typeof currentSelectedNodeData !== 'undefined' && currentSelectedNodeData && currentSelectedNodeData.DeviceIP) {
            renderDrawerSection(String(currentSelectedNodeData.DeviceIP));
        }
    }

    // ---- Network ------------------------------------------------------------------------------

    async function fetchJson(url) {
        var resp = await fetch(url, { cache: 'no-store' });
        if (!resp.ok) {
            var err = new Error(typeof window.readApiError === 'function' ? await window.readApiError(resp) : 'HTTP ' + resp.status);
            err.status = resp.status;
            throw err;
        }
        return resp.json();
    }

    // Reports are never rewritten, so each is fetched once. One at a time: the server is single-threaded.
    async function loadDetails(rows) {
        for (var i = 0; i < rows.length; i++) {
            var r = rows[i];
            if (state.reports[r.name] || r.readable === false) continue;
            try {
                state.reports[r.name] = await fetchJson('/api/changes/' + encodeURIComponent(r.name));
            } catch (e) {
                // Pruned since it was listed (quick-check reports are kept to the newest 100).
                if (e && e.status === 404) state.rows = state.rows.filter(function (x) { return x.name !== r.name; });
            }
        }
    }

    function afterChange() {
        if (isShowing()) { render(); markRead(); } else updateBadges();
        refreshDrawer();
    }

    async function loadAll() {
        var data = await fetchJson('/api/changes?limit=' + LIST_LIMIT);
        state.available = true;
        state.rows = sortRows(Array.isArray(data.reports) ? data.reports : []);
        state.latestName = data.latest ? data.latest.name : null;
        // A first visit starts with nothing unread: only what arrives from now on is new.
        if (!storageGet(SEEN_KEY)) storageSet(SEEN_KEY, newestTime(state.rows) || new Date(0).toISOString());
        showTab(true);
        afterChange();
        await loadDetails(state.rows);
        afterChange();
    }

    async function poll() {
        if (state.fetching || !state.available) return;
        if (typeof document.hidden === 'boolean' && document.hidden) return;
        state.fetching = true;
        try {
            var stamp = await fetchJson('/api/changes/latest-stamp');
            state.lastChecked = nowMs();
            state.error = '';
            if (stamp && stamp.name && stamp.name !== state.latestName) {
                var since = newestTime(state.rows);
                var data = await fetchJson('/api/changes?limit=' + LIST_LIMIT + (since ? '&since=' + encodeURIComponent(since) : ''));
                var incoming = Array.isArray(data.reports) ? data.reports : [];
                incoming.forEach(function (r) { state.fresh[r.name] = true; });
                state.rows = mergeRows(state.rows, incoming).slice(0, LIST_LIMIT);
                state.latestName = stamp.name;
                await loadDetails(incoming);
                afterChange();
            } else {
                var live = byId('chg-live');
                if (live) live.textContent = 'Live: checks for new reports every 15 s (last ' + clockText(state.lastChecked) + ').';
            }
        } catch (e) {
            state.error = 'Could not check for new change reports: ' + (e && e.message ? e.message : String(e));
            if (isShowing()) render();
        } finally {
            state.fetching = false;
        }
    }

    function showTab(on) {
        var btn = byId('btn-analysis-tab-changes');
        if (btn) btn.style.display = on ? '' : 'none';
    }

    // The tab was opened (dashboard.js), or the dashboard was refreshed while it is open.
    function onShown() {
        render();
        if (isShowing()) markRead();
    }

    function show() {
        if (typeof window.switchCenterView === 'function') window.switchCenterView('analysis');
        if (typeof window.switchAnalysisTab === 'function') window.switchAnalysisTab('analysis-tab-changes');
        else onShown();
    }

    function init() {
        if (window.isFileOrigin) { showTab(false); return null; }
        var p = loadAll().catch(function () { showTab(false); });
        if (!window.PSNM_CHANGES_NO_AUTOSTART && !state.timer) state.timer = setInterval(poll, POLL_MS);
        return p;
    }

    window.PsnmChanges = Object.assign({}, Pure, {
        init: init, poll: poll, render: render, onShown: onShown, show: show, renderDrawerSection: renderDrawerSection,
        updateBadges: updateBadges, markRead: markRead, state: state,
    });

    if (!window.PSNM_CHANGES_NO_AUTOSTART && typeof document.addEventListener === 'function') {
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
        else init();
    }
})();

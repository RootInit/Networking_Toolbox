// NOC wall mode: the map full screen, a strip of large status tiles (with a trend arrow against the
// previous snapshot), a ticker of the newest change-history events, an optional tour of the buildings,
// and an unmissable "DATA STALE" when the data stops arriving. Entered with the Wall mode button or
// ?wall=1 (?cycle=<seconds> starts the tour); left with Esc or the hidden button in the top-right corner.
//
// It adds no polling of its own for data: schedule.js and scan-network.js already load every new crawl
// and quick check, and changes.js keeps the change history. Its one request is a background
// GET /api/schedule every 15 s, to tell "no new data" from "server unreachable" (or signed out).
// A long-running wall screen should be paired as a wall display (Settings > Users > Wall displays,
// lib/WebAuth.ps1): a read-only session with no idle timeout, revocable by an admin.
//
// Pure functions first (Node runs them in test/wall-mode.test.mjs), the DOM after them. Every string
// from a snapshot or a change report reaches the page through textContent.

(function () {
    'use strict';

    var isNode = typeof module !== 'undefined' && module.exports;
    var L2 = isNode ? require('./l2-graph.js') : (typeof window !== 'undefined' ? window.L2Graph : null);
    var BR = isNode ? require('./blast-radius.js') : (typeof window !== 'undefined' ? window.BlastRadius : null);
    function envLib() { return isNode ? require('./environment.js') : (typeof window !== 'undefined' ? window.PsnmEnvironment : null); }

    var HEARTBEAT_MS = 15000;
    var CYCLE_CHOICES = [0, 20, 30, 60, 120, 300];
    var CYCLE_MIN = 10, CYCLE_MAX = 3600;
    var CURSOR_IDLE_MS = 3000;
    var UP_STATUSES = { '': true, ok: true, partial: true, authfailed: true };

    function asList(v) { return Array.isArray(v) ? v.filter(function (x) { return x !== null && x !== undefined; }) : (v === null || v === undefined ? [] : [v]); }
    function lower(v) { return String(v === null || v === undefined ? '' : v).toLowerCase(); }
    function timeMs(v) {
        if (v === null || v === undefined || v === '') return null;
        if (typeof v === 'number') return isFinite(v) ? v : null;
        var ms = Date.parse(String(v));
        return isNaN(ms) ? null : ms;
    }

    // ---- KPIs -----------------------------------------------------------------------------------

    function errorField(v) { return v !== null && v !== undefined && v !== '' && String(v) !== 'None'; }
    // As topology-style.js's rowErrDisabled: a protection error on the port, or the switch's own word.
    function rowErrDisabled(row) {
        return !!row && (errorField(row.EthernetSwitchingError) || errorField(row.BpduError) || errorField(row.LoopDetectPduError)
            || /err[- ]?disabled/i.test(String(row.Link || '')));
    }
    function endDown(end) {
        if (!end) return false;
        if (end.members && end.members.length) return end.members.every(function (m) { return lower(m.link) === 'down' || lower(m.admin) === 'down'; });
        return lower(end.link) === 'down';
    }
    function switchUp(device) { return !!UP_STATUSES[lower(device.ScanStatus)]; }

    // The tiles' numbers for one snapshot. changesHour comes from changesInLastHour (it is not in a snapshot).
    function computeKpis(topology, opts) {
        var o = opts || {};
        var devices = asList(topology).filter(function (d) { return d && d.DeviceIP; });
        var k = { switchesTotal: devices.length, switchesUp: 0, alarms: 0, errDisabled: 0, linksDown: 0, clients: 0, poeWatts: 0 };
        devices.forEach(function (d) {
            if (switchUp(d)) k.switchesUp++;
            k.alarms += asList(d.Alarms).length;
            k.clients += asList(d.TrueClients || d.Clients).length;
            asList(d.Interfaces).forEach(function (row) { if (rowErrDisabled(row)) k.errDisabled++; });
        });
        if (L2 && devices.length) {
            try {
                var g = L2.buildPortGraph(devices, { allowedScopes: o.allowedScopes || null });
                g.edges.forEach(function (e) { if (endDown(e.a) || endDown(e.b)) k.linksDown++; });
            } catch (err) { k.linksDown = null; }
        }
        k.poeWatts = BR ? Math.round(BR.poeWattsInUse(devices)) : null;
        environmentKpis(k, devices, o);
        return k;
    }

    // The environment tile, read through environment.js so it agrees with the rules, the drawer and the
    // map layer: failed fans, failed (or removed) power supplies, sensors at warning or critical, and the
    // hottest sensor. o.settings: the loaded settings (thresholds); o.previous: the snapshot before (a
    // supply counts as removed only if it was there before). envProblems is null when no switch reported.
    function environmentKpis(k, devices, o) {
        var E = envLib();
        k.envProblems = null; k.envFans = 0; k.envPsus = 0; k.envHot = 0; k.envCritical = 0; k.envHottest = null; k.envWithData = 0;
        if (!E) return;
        var thresholds = E.thresholdsFrom(o.settings || null);
        var prevByIp = {};
        asList(o.previous).forEach(function (d) { if (d && d.DeviceIP) prevByIp[d.DeviceIP] = d; });
        devices.forEach(function (d) {
            var s = E.summarize(d, thresholds);
            if (!s.rows) return;
            k.envWithData++;
            k.envFans += s.failedFans.length;
            k.envPsus += E.psuFindings(d, prevByIp[d.DeviceIP] || null).length;
            s.hotSensors.forEach(function (t) { k.envHot++; if (t.level === 'critical') k.envCritical++; });
            if (s.hottest && (k.envHottest === null || s.hottest.c > k.envHottest.c)) {
                k.envHottest = { c: s.hottest.c, item: s.hottest.item, level: s.hottest.level, device: d.Hostname && d.Hostname !== 'Unknown' ? String(d.Hostname) : String(d.DeviceIP) };
            }
        });
        if (k.envWithData) k.envProblems = k.envFans + k.envPsus + k.envHot;
    }

    // The environment tile's second line: what the problems are, or the hottest sensor when there are none.
    // Short on purpose (a tile is narrow); the hottest sensor's switch and name go in the tooltip.
    function environmentDetail(k) {
        if (!k || k.envProblems === null || k.envProblems === undefined) return 'not reported yet';
        var parts = [];
        if (k.envFans) parts.push(k.envFans + (k.envFans === 1 ? ' fan' : ' fans'));
        if (k.envPsus) parts.push(k.envPsus + ' PSU');
        if (k.envHot) parts.push(k.envHot + ' hot');
        if (parts.length) return parts.join(' \u00B7 ');
        return k.envHottest && isFinite(k.envHottest.c) ? 'all OK \u00B7 max ' + Math.round(k.envHottest.c) + ' \u00B0C' : 'all OK';
    }
    function environmentTooltip(k) {
        if (!k || k.envProblems === null || k.envProblems === undefined) return 'No switch has reported "show chassis environment" yet.';
        var lines = [k.envFans + ' failed fan(s), ' + k.envPsus + ' failed or removed power supply(ies), ' + k.envHot + ' sensor(s) over the warning threshold'
            + (k.envCritical ? ' (' + k.envCritical + ' critical)' : '') + ', across ' + k.envWithData + ' switch(es) reporting.'];
        if (k.envHottest && isFinite(k.envHottest.c)) lines.push('Hottest: ' + Math.round(k.envHottest.c) + ' \u00B0C, ' + k.envHottest.item + ' on ' + k.envHottest.device + '.');
        return lines.join('\n');
    }

    // What changed, from changes.js's state: every item of every report in the last hour.
    function changesInLastHour(rows, reports, itemsOf, nowMs) {
        var from = nowMs - 3600000;
        var n = 0;
        asList(rows).forEach(function (r) {
            var t = timeMs(r && r.time);
            if (t === null || t < from || t > nowMs + 60000) return;
            var rep = reports && r.name ? reports[r.name] : null;
            n += rep && typeof itemsOf === 'function' ? itemsOf(rep).length : 0;
        });
        return n;
    }

    // The ticker: the newest items first, at most `limit`.
    function tickerItems(rows, reports, itemsOf, limit) {
        var out = [];
        var sorted = asList(rows).slice().sort(function (a, b) { return (timeMs(b.time) || 0) - (timeMs(a.time) || 0); });
        for (var i = 0; i < sorted.length && out.length < (limit || 20); i++) {
            var r = sorted[i];
            var rep = reports && r.name ? reports[r.name] : null;
            if (!rep || typeof itemsOf !== 'function') continue;
            var items = itemsOf(rep).slice();
            var rank = { error: 0, warning: 1, info: 2, change: 3 };
            items.sort(function (a, b) { return (rank[a.severity] === undefined ? 4 : rank[a.severity]) - (rank[b.severity] === undefined ? 4 : rank[b.severity]); });
            items.forEach(function (it) {
                if (out.length >= (limit || 20)) return;
                out.push({ time: timeMs(r.time), severity: it.severity || 'info', device: it.device || it.ip || '', text: it.text || '' });
            });
        }
        return out;
    }

    // The tiles. better: which way is good ('up', 'down') or null for neutral numbers.
    var TILES = [
        { id: 'switches', label: 'Switches up', better: 'up', value: function (k) { return k.switchesUp; }, alarm: function (k) { return k.switchesTotal > 0 && k.switchesUp < k.switchesTotal; } },
        { id: 'alarms', label: 'Open alarms', better: 'down', value: function (k) { return k.alarms; }, alarm: function (k) { return k.alarms > 0; } },
        { id: 'errdisabled', label: 'Err-disabled', better: 'down', value: function (k) { return k.errDisabled; }, alarm: function (k) { return k.errDisabled > 0; } },
        { id: 'linksdown', label: 'Links down', better: 'down', value: function (k) { return k.linksDown; }, alarm: function (k) { return k.linksDown > 0; } },
        { id: 'clients', label: 'Wired clients', better: null, value: function (k) { return k.clients; } },
        { id: 'poe', label: 'PoE in use', better: null, value: function (k) { return k.poeWatts; } },
        { id: 'environment', label: 'Environment', better: 'down', value: function (k) { return k.envProblems; }, alarm: function (k) { return k.envProblems > 0; } },
        { id: 'changes', label: 'Changes (1 h)', better: 'down', value: function (k) { return k.changesHour; } },
    ];

    // { dir: 'up'|'down'|'flat'|null, delta, tone: 'good'|'bad'|'neutral', text }
    function trend(cur, prev, better) {
        if (cur === null || cur === undefined || prev === null || prev === undefined || !isFinite(cur) || !isFinite(prev)) return { dir: null, delta: null, tone: 'neutral', text: '' };
        var d = cur - prev;
        if (d === 0) return { dir: 'flat', delta: 0, tone: 'neutral', text: 'no change' };
        var dir = d > 0 ? 'up' : 'down';
        var tone = better ? (dir === better ? 'good' : 'bad') : 'neutral';
        return { dir: dir, delta: d, tone: tone, text: (d > 0 ? '+' : '−') + formatNumber(Math.abs(d)) };
    }
    var ARROW = { up: '▲', down: '▼', flat: '▬' };

    function formatNumber(n) {
        if (n === null || n === undefined || !isFinite(n)) return '-';
        var s = String(Math.round(Math.abs(n)));
        var out = s.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
        return (n < 0 ? '-' : '') + out;
    }
    function formatWatts(w) {
        if (w === null || w === undefined || !isFinite(w)) return '-';
        if (w >= 10000) return (w / 1000).toFixed(1) + ' kW';
        return formatNumber(w) + ' W';
    }

    // "12 s ago", "4 min ago", "3 h ago", "2 d ago".
    function ageText(ms) {
        if (ms === null || ms === undefined || !isFinite(ms)) return 'never';
        var s = Math.max(0, Math.round(ms / 1000));
        if (s < 60) return s + ' s ago';
        var m = Math.floor(s / 60);
        if (m < 60) return m + ' min ago';
        var h = Math.floor(m / 60);
        if (h < 48) return h + ' h ago';
        return Math.floor(h / 24) + ' d ago';
    }
    function intervalText(ms) {
        var m = Math.round(ms / 60000);
        if (m < 60) return m + ' min';
        var h = Math.round(m / 6) / 10;
        return h + ' h';
    }

    // ---- staleness ------------------------------------------------------------------------------

    // How often new data is expected, from GET /api/schedule: the quick check when it is on, else the
    // scheduled crawl; null when nothing is scheduled (then only "server unreachable" can be stale).
    function expectedIntervalMs(status) {
        var s = status && status.schedule;
        if (!s) return null;
        var q = Number(s.quickEveryMinutes);
        if (s.quickCheck && isFinite(q) && q > 0) return q * 60000;
        if (!s.enabled) return null;
        if (s.mode === 'daily') return 86400000;
        var every = Number(s.every);
        if (!isFinite(every) || every <= 0) return null;
        return every * (s.unit === 'minutes' ? 60000 : 3600000);
    }

    // The newest moment fresh data arrived, and from what: a quick check, a crawl, a snapshot file.
    function lastUpdate(status, snapshotMs) {
        var best = { ms: null, source: null };
        function take(ms, source) { if (ms !== null && (best.ms === null || ms > best.ms)) best = { ms: ms, source: source }; }
        var good = function (run) { return run && run.finishedAt && ['failed', 'not-started', 'running'].indexOf(String(run.result)) === -1; };
        if (status) {
            if (good(status.quickLastRun)) take(timeMs(status.quickLastRun.finishedAt), 'quick check');
            if (good(status.lastRun)) take(timeMs(status.lastRun.finishedAt), 'crawl');
            if (status.newestSnapshot && status.newestSnapshot.modified) take(timeMs(status.newestSnapshot.modified), 'snapshot');
        }
        take(snapshotMs === undefined ? null : snapshotMs, 'snapshot');
        return best;
    }

    // { stale, reason: 'unreachable'|'signed-out'|'old'|null, text }
    // s: { nowMs, lastUpdateMs, intervalMs, lastContactMs, failures, signedOut, heartbeatMs, startedMs }
    function staleState(s) {
        var now = s.nowMs;
        var hb = s.heartbeatMs || HEARTBEAT_MS;
        if (s.signedOut) return { stale: true, reason: 'signed-out', text: 'This screen is signed out. Pair it again as a wall display (Settings > Users > Wall displays).' };
        var since = s.lastContactMs !== null && s.lastContactMs !== undefined ? s.lastContactMs : s.startedMs;
        if ((s.failures || 0) >= 2 || (since !== null && since !== undefined && now - since > Math.max(3 * hb, 45000))) {
            return { stale: true, reason: 'unreachable', text: 'The mapper server is not answering' + (s.lastContactMs ? ' (last reply ' + ageText(now - s.lastContactMs) + ')' : '') + '.' };
        }
        if (s.intervalMs && s.lastUpdateMs !== null && s.lastUpdateMs !== undefined && now - s.lastUpdateMs > 2 * s.intervalMs) {
            return { stale: true, reason: 'old', text: 'No new data for ' + ageText(now - s.lastUpdateMs).replace(' ago', '') + ' - expected every ' + intervalText(s.intervalMs) + '.' };
        }
        return { stale: false, reason: null, text: '' };
    }

    // ---- the building tour ----------------------------------------------------------------------

    // points: [{ building, lat, lng }]. Stops: every site first, then each building, by name; none when
    // there are fewer than two buildings (nothing to tour).
    function buildCycleStops(points) {
        var all = null;
        var byName = new Map();
        asList(points).forEach(function (p) {
            if (!p || !isFinite(p.lat) || !isFinite(p.lng)) return;
            all = extend(all, p);
            var b = p.building ? String(p.building).trim() : '';
            if (!b) return;
            byName.set(b, extend(byName.get(b) || null, p));
        });
        if (byName.size < 2) return [];
        var stops = [{ label: 'All sites', bounds: all }];
        Array.from(byName.keys()).sort(function (a, b) { return a.localeCompare(b, undefined, { numeric: true }); })
            .forEach(function (name) { stops.push({ label: name, bounds: byName.get(name) }); });
        return stops;
    }
    function extend(b, p) {
        if (!b) return { south: p.lat, north: p.lat, west: p.lng, east: p.lng, count: 1 };
        return { south: Math.min(b.south, p.lat), north: Math.max(b.north, p.lat), west: Math.min(b.west, p.lng), east: Math.max(b.east, p.lng), count: b.count + 1 };
    }
    function nextStopIndex(i, n) { return n > 0 ? ((i + 1) % n + n) % n : -1; }
    function clampCycleSeconds(v) {
        var n = Number(v);
        if (!isFinite(n) || n <= 0) return 0;
        return Math.max(CYCLE_MIN, Math.min(CYCLE_MAX, Math.round(n)));
    }
    // The stop on screen and the seconds to the next, `elapsedMs` after the tour started.
    function cyclePosition(elapsedMs, seconds, n) {
        if (!seconds || n < 2) return { index: 0, remaining: null };
        var per = seconds * 1000;
        var step = Math.floor(Math.max(0, elapsedMs) / per);
        return { index: step % n, remaining: Math.ceil((per - (Math.max(0, elapsedMs) % per)) / 1000) };
    }

    // ?wall=1 (also true/on/yes) and ?cycle=<seconds>.
    function parseWallParams(search) {
        var out = { wall: false, cycle: null };
        String(search || '').replace(/^\?/, '').split('&').forEach(function (pair) {
            var kv = pair.split('=');
            var key, val;
            try {
                key = decodeURIComponent(kv[0] || '').toLowerCase();
                val = decodeURIComponent((kv[1] || '').replace(/\+/g, ' ')).toLowerCase();
            } catch (e) { return; } // a malformed %-escape elsewhere in the URL must not stop wall mode
            if (key === 'wall') out.wall = ['1', 'true', 'on', 'yes', ''].indexOf(val) !== -1;
            if (key === 'cycle') out.cycle = clampCycleSeconds(val);
        });
        return out;
    }

    var Pure = {
        computeKpis: computeKpis, environmentDetail: environmentDetail, environmentTooltip: environmentTooltip, changesInLastHour: changesInLastHour, tickerItems: tickerItems, trend: trend, TILES: TILES,
        formatNumber: formatNumber, formatWatts: formatWatts, ageText: ageText, intervalText: intervalText,
        expectedIntervalMs: expectedIntervalMs, lastUpdate: lastUpdate, staleState: staleState,
        buildCycleStops: buildCycleStops, nextStopIndex: nextStopIndex, clampCycleSeconds: clampCycleSeconds, cyclePosition: cyclePosition,
        parseWallParams: parseWallParams, rowErrDisabled: rowErrDisabled, HEARTBEAT_MS: HEARTBEAT_MS, CYCLE_CHOICES: CYCLE_CHOICES,
    };
    if (isNode && typeof document === 'undefined') { module.exports = Pure; return; }

    // ---- the screen -----------------------------------------------------------------------------

    var CYCLE_KEY = 'psnmWallCycleSeconds';
    var state = {
        on: false, root: null, tiles: {}, kpis: null, prevKpis: null, kpiSnapshot: null,
        status: null, lastContactMs: null, failures: 0, signedOut: false, startedMs: 0,
        timers: [], heartbeatBusy: false, wakeLock: null, wakeNote: '', cursorTimer: null,
        cycleSeconds: 0, stops: [], cycleStart: 0, cycleIndex: -1, enteredFullscreen: false,
        tickerKey: '', lastFocus: null,
    };

    function el(tag, cls, text) {
        var n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text !== undefined && text !== null) n.textContent = String(text);
        return n;
    }
    function reducedMotion() { return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches; }
    function storageGet(k) { try { return window.localStorage ? window.localStorage.getItem(k) : null; } catch (e) { return null; } }
    function storageSet(k, v) { try { if (window.localStorage) window.localStorage.setItem(k, v); } catch (e) { /* private mode */ } }

    function ensureStyles() {
        if (document.getElementById('wall-styles')) return;
        var css = [
            // The button in the view switcher.
            '#center-view-toggle .wall-mode-btn{margin:0 6px 0 auto;width:auto;align-self:center;padding:4px 12px;font-size:.8rem;background:transparent;color:var(--accent-text,#6aa5f2);border:1px solid var(--accent,#2B7CE9);border-radius:5px}',
            '#center-view-toggle .wall-mode-btn:hover,#center-view-toggle .wall-mode-btn:focus-visible{background:var(--accent,#2B7CE9);color:#fff}',
            // The layout: the map between the tile strip and the ticker; everything else of the viewer hidden.
            'body.psnm-wall{--u:min(1vh,0.5625vw);--wall-top:calc(var(--u)*17);--wall-bottom:calc(var(--u)*6.2);background:#07090c}',
            'body.psnm-wall #side-panel,body.psnm-wall #side-panel-handle,body.psnm-wall #center-view-toggle,body.psnm-wall #layers-map,body.psnm-wall #export-map,',
            'body.psnm-wall #mapUnplacedPanel,body.psnm-wall #mapSaveConfigBtn,body.psnm-wall .leaflet-control-container,body.psnm-wall #br-card,body.psnm-wall #first-run,',
            'body.psnm-wall .map-overlay-panel,body.psnm-wall #loadingBar{display:none!important}',
            'body.psnm-wall #center-panel{position:fixed;inset:0;z-index:1}',
            'body.psnm-wall #mapview{display:block!important;top:var(--wall-top)!important;bottom:var(--wall-bottom)!important;left:0!important;right:0!important}',
            'body.psnm-wall.psnm-wall-idle,body.psnm-wall.psnm-wall-idle *{cursor:none!important}',
            '.wall-root{position:fixed;inset:0;z-index:5000;pointer-events:none;font-family:"Segoe UI",system-ui,-apple-system,sans-serif;color:#f3f6fa}',
            '.wall-root > *{pointer-events:auto}',
            '.wall-strip{position:absolute;left:0;right:0;top:0;height:var(--wall-top);box-sizing:border-box;display:grid;grid-template-columns:repeat(9,minmax(0,1fr));gap:calc(var(--u)*0.9);padding:calc(var(--u)*1.1);background:#07090c;border-bottom:calc(var(--u)*0.25) solid #1d2430}',
            '.wall-tile{position:relative;display:flex;flex-direction:column;justify-content:space-between;min-width:0;padding:calc(var(--u)*1.1) calc(var(--u)*1.4);background:#121821;border:1px solid #263040;border-top:calc(var(--u)*0.6) solid #3a4658;border-radius:calc(var(--u)*0.9);overflow:hidden}',
            '.wall-tile .wall-label{font-size:calc(var(--u)*1.6);font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#b4c0cf;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}',
            '.wall-tile .wall-value{font-size:calc(var(--u)*5.6);font-weight:800;line-height:1;color:#fff;font-variant-numeric:tabular-nums;white-space:nowrap;overflow:hidden;letter-spacing:-.01em}',
            '.wall-tile .wall-value small{font-size:.45em;font-weight:700;color:#b4c0cf;margin-left:.2em}',
            '.wall-tile .wall-trend{font-size:calc(var(--u)*1.6);font-weight:700;color:#b4c0cf;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-variant-numeric:tabular-nums;min-height:1.2em}',
            '.wall-trend.good{color:#5fe0a0}.wall-trend.bad{color:#ff7b6b}',
            '.wall-tile.alarm{border-top-color:#ff4d3d;background:#2a1214;border-color:#5c2326}',
            '.wall-tile.ok{border-top-color:#36c07e}',
            '.wall-tile.fresh{border-top-color:#36c07e}',
            '.wall-tile.stale{border-top-color:#ff4d3d;background:#3a0f12;border-color:#8a1e22}',
            '.wall-tile.stale .wall-value{color:#ff8a7a}',
            '.wall-ticker{position:absolute;left:0;right:0;bottom:0;height:var(--wall-bottom);box-sizing:border-box;display:flex;align-items:center;gap:calc(var(--u)*1.4);padding:0 calc(var(--u)*1.4);background:#07090c;border-top:calc(var(--u)*0.25) solid #1d2430;overflow:hidden}',
            '.wall-ticker-label{flex:none;font-size:calc(var(--u)*1.6);font-weight:800;letter-spacing:.08em;text-transform:uppercase;color:#07090c;background:#f0a35e;padding:calc(var(--u)*0.4) calc(var(--u)*0.9);border-radius:calc(var(--u)*0.5)}',
            '.wall-ticker-view{flex:1;min-width:0;overflow:hidden;white-space:nowrap;mask-image:linear-gradient(90deg,transparent 0,#000 2%,#000 96%,transparent 100%)}',
            '.wall-ticker-track{display:inline-flex;gap:calc(var(--u)*3.5);font-size:calc(var(--u)*2.4);font-weight:600;color:#e7edf5;will-change:transform}',
            '.wall-ticker-track.scroll{animation:wallTicker var(--wall-ticker-s,60s) linear infinite}',
            '@keyframes wallTicker{from{transform:translateX(0)}to{transform:translateX(-50%)}}',
            '.wall-item{display:inline-flex;align-items:center;gap:calc(var(--u)*0.8)}',
            '.wall-item time{color:#9fb0c6;font-variant-numeric:tabular-nums}',
            '.wall-item b{color:#fff}',
            '.wall-sev{width:calc(var(--u)*1.3);height:calc(var(--u)*1.3);border-radius:50%;background:#6f7f95;flex:none}',
            '.wall-sev.error{background:#ff4d3d}.wall-sev.warning{background:#f0a35e}.wall-sev.info{background:#4ea3ff}.wall-sev.change{background:#8d9bb0}',
            '.wall-ticker-empty{font-size:calc(var(--u)*2.2);color:#9fb0c6}',
            '.wall-stale{position:absolute;left:50%;top:calc(var(--wall-top) + var(--u)*2);transform:translateX(-50%);display:none;flex-direction:column;align-items:center;gap:calc(var(--u)*0.5);',
            'padding:calc(var(--u)*1.4) calc(var(--u)*4);background:#c8102e;color:#fff;border:calc(var(--u)*0.4) solid #ffb3b3;border-radius:calc(var(--u)*1.2);box-shadow:0 0 calc(var(--u)*4) rgba(255,40,40,.65);text-align:center;max-width:80vw}',
            '.wall-stale b{font-size:calc(var(--u)*6.5);font-weight:900;letter-spacing:.06em;line-height:1}',
            '.wall-stale span{font-size:calc(var(--u)*2.3);font-weight:600}',
            '.wall-root.is-stale .wall-stale{display:flex}',
            '.wall-root.is-stale::after{content:"";position:absolute;inset:0;pointer-events:none;box-shadow:inset 0 0 0 calc(var(--u)*0.8) #e0162b}',
            '@media (prefers-reduced-motion: no-preference){.wall-root.is-stale .wall-stale{animation:wallStale 2s ease-in-out infinite}}',
            '@keyframes wallStale{50%{box-shadow:0 0 calc(var(--u)*7) rgba(255,40,40,.95)}}',
            '.wall-stop{position:absolute;left:calc(var(--u)*1.4);bottom:calc(var(--wall-bottom) + var(--u)*1.4);display:none;align-items:baseline;gap:calc(var(--u)*1);padding:calc(var(--u)*0.7) calc(var(--u)*1.4);',
            'background:rgba(7,9,12,.85);border:1px solid #2a3442;border-radius:calc(var(--u)*0.8)}',
            '.wall-stop.on{display:flex}',
            '.wall-stop b{font-size:calc(var(--u)*3);font-weight:800}',
            '.wall-stop span{font-size:calc(var(--u)*1.7);color:#b4c0cf;font-variant-numeric:tabular-nums}',
            // The hidden corner: a hover or keyboard focus shows the controls.
            '.wall-corner{position:absolute;top:0;right:0;width:calc(var(--u)*7);height:calc(var(--u)*7);opacity:0;display:flex;align-items:flex-start;justify-content:flex-end}',
            '.wall-corner:hover,.wall-corner:focus-within,.wall-corner.open{opacity:1;width:auto;height:auto}',
            '.wall-panel{margin:calc(var(--u)*1);padding:calc(var(--u)*1.2);display:flex;flex-direction:column;gap:calc(var(--u)*0.8);background:rgba(18,24,33,.97);border:1px solid #3a4658;border-radius:calc(var(--u)*1);box-shadow:0 10px 30px rgba(0,0,0,.6);font-size:calc(var(--u)*1.7);min-width:calc(var(--u)*28)}',
            '.wall-panel button,.wall-panel select{width:100%;margin:0;padding:calc(var(--u)*0.7) calc(var(--u)*1);font-size:calc(var(--u)*1.7);background:#1f2733;color:#f3f6fa;border:1px solid #3a4658;border-radius:calc(var(--u)*0.6);cursor:pointer}',
            '.wall-panel button:hover,.wall-panel button:focus-visible{background:#2B7CE9;border-color:#2B7CE9}',
            '.wall-panel .wall-exit{background:#7a1d24;border-color:#a3323a}',
            '.wall-panel label{display:flex;flex-direction:column;gap:4px;color:#b4c0cf}',
            '.wall-panel p{margin:0;color:#9fb0c6;font-size:calc(var(--u)*1.45)}',
            '@media (max-aspect-ratio: 4/3){body.psnm-wall{--wall-top:calc(var(--u)*30)}.wall-strip{grid-template-columns:repeat(5,minmax(0,1fr))}}',
        ].join('\n');
        var style = document.createElement('style');
        style.id = 'wall-styles';
        style.textContent = css;
        document.head.appendChild(style);
    }

    // ---- building the overlay ----
    function buildRoot() {
        var root = el('div', 'wall-root');
        root.id = 'wall-root';
        root.setAttribute('role', 'region');
        root.setAttribute('aria-label', 'Wall display');
        var strip = el('div', 'wall-strip');
        strip.setAttribute('role', 'list');
        TILES.concat([{ id: 'updated', label: 'Last update' }]).forEach(function (t) {
            var tile = el('div', 'wall-tile');
            tile.setAttribute('role', 'listitem');
            var label = el('div', 'wall-label', t.label);
            var value = el('div', 'wall-value', '-');
            var tr = el('div', 'wall-trend', '');
            tile.appendChild(label); tile.appendChild(value); tile.appendChild(tr);
            strip.appendChild(tile);
            state.tiles[t.id] = { tile: tile, value: value, trend: tr };
        });
        root.appendChild(strip);

        var stale = el('div', 'wall-stale');
        stale.setAttribute('role', 'alert');
        stale.appendChild(el('b', null, 'DATA STALE'));
        stale.appendChild(el('span', null, ''));
        root.appendChild(stale);
        state.staleBox = stale;

        var stop = el('div', 'wall-stop');
        stop.appendChild(el('b', null, ''));
        stop.appendChild(el('span', null, ''));
        root.appendChild(stop);
        state.stopBox = stop;

        var ticker = el('div', 'wall-ticker');
        ticker.appendChild(el('div', 'wall-ticker-label', 'Latest changes'));
        var view = el('div', 'wall-ticker-view');
        view.setAttribute('aria-live', 'off');
        var track = el('div', 'wall-ticker-track');
        view.appendChild(track);
        ticker.appendChild(view);
        root.appendChild(ticker);
        state.tickerView = view; state.tickerTrack = track;

        root.appendChild(buildCorner());
        return root;
    }

    function buildCorner() {
        var corner = el('div', 'wall-corner');
        var panel = el('div', 'wall-panel');
        panel.setAttribute('role', 'group');
        panel.setAttribute('aria-label', 'Wall mode controls');
        var exit = el('button', 'wall-exit', 'Exit wall mode (Esc)');
        exit.type = 'button';
        exit.addEventListener('click', function () { leave(); });
        var fs = el('button', null, 'Full screen');
        fs.type = 'button';
        fs.addEventListener('click', function () { toggleFullscreen(); });
        state.fsButton = fs;
        var lab = el('label', null, 'Tour the buildings');
        var sel = document.createElement('select');
        CYCLE_CHOICES.forEach(function (s) {
            var o = document.createElement('option');
            o.value = String(s);
            o.textContent = s ? 'every ' + (s < 60 ? s + ' s' : (s / 60) + ' min') : 'off';
            sel.appendChild(o);
        });
        sel.addEventListener('change', function () { setCycle(Number(sel.value), true); });
        lab.appendChild(sel);
        state.cycleSelect = sel;
        var note = el('p', null, '');
        state.cornerNote = note;
        panel.appendChild(exit); panel.appendChild(fs); panel.appendChild(lab); panel.appendChild(note);
        corner.appendChild(panel);
        return corner;
    }

    // ---- painting ----
    function activeSnapshotMs() {
        try {
            var s = loadedSnapshots[activeSnapshotIndex];
            return s ? window.parseTimestampMs(s.scanTimestamp) : null;
        } catch (e) { return null; }
    }
    function previousSnapshot() {
        try {
            var cur = loadedSnapshots[activeSnapshotIndex];
            if (!cur) return null;
            var curMs = window.parseTimestampMs(cur.scanTimestamp);
            var best = null, bestMs = -Infinity;
            loadedSnapshots.forEach(function (s, i) {
                if (i === activeSnapshotIndex) return;
                var ms = window.parseTimestampMs(s.scanTimestamp);
                if (ms !== null && curMs !== null && ms < curMs && ms > bestMs) { best = s; bestMs = ms; }
            });
            return best;
        } catch (e) { return null; }
    }
    function allowedScopes() {
        try { return (window.loadSettings() || {}).allowedScopes || null; } catch (e) { return null; }
    }
    function changesState() {
        var C = window.PsnmChanges;
        return C && C.state ? { rows: C.state.rows, reports: C.state.reports, itemsOf: C.itemsOf } : { rows: [], reports: {}, itemsOf: null };
    }

    function recomputeKpis() {
        var topo = [];
        try { topo = globalTopologyData || []; } catch (e) { topo = []; }
        var scopes = allowedScopes();
        var snapKey = topo;
        if (state.kpiSnapshot !== snapKey) {
            var prevSnap = previousSnapshot();
            var settings = typeof window.loadSettings === 'function' ? window.loadSettings() : null;
            if (prevSnap) state.prevKpis = computeKpis(prevSnap.topology, { allowedScopes: scopes, settings: settings });
            else if (state.kpis && state.kpiSnapshot) state.prevKpis = state.kpis;
            state.kpis = computeKpis(topo, { allowedScopes: scopes, settings: settings, previous: prevSnap ? prevSnap.topology : null });
            state.kpiSnapshot = snapKey;
        }
        var c = changesState();
        var now = Date.now();
        state.kpis.changesHour = changesInLastHour(c.rows, c.reports, c.itemsOf, now);
        // The hour before, for the changes tile's arrow.
        if (state.prevKpis) state.prevKpis.changesHour = changesInLastHour(c.rows, c.reports, c.itemsOf, now - 3600000);
        paintTiles();
    }

    // Shrinks a tile's number until it fits its tile (a 4-digit wattage on a narrow screen).
    function fitText(node) {
        node.style.fontSize = '';
        if (!node.clientWidth || node.scrollWidth <= node.clientWidth + 1) return;
        var fs = parseFloat(window.getComputedStyle(node).fontSize) || 0;
        if (fs) node.style.fontSize = Math.max(10, Math.floor(fs * node.clientWidth / node.scrollWidth * 0.97)) + 'px';
    }

    function paintTiles() {
        var k = state.kpis;
        if (!k) return;
        TILES.forEach(function (t) {
            var slot = state.tiles[t.id];
            var v = t.value(k);
            slot.value.textContent = '';
            if (t.id === 'switches') {
                slot.value.appendChild(document.createTextNode(formatNumber(v)));
                slot.value.appendChild(el('small', null, '/ ' + formatNumber(k.switchesTotal)));
            } else if (t.id === 'poe') {
                slot.value.textContent = formatWatts(v);
            } else {
                slot.value.textContent = formatNumber(v);
            }
            fitText(slot.value);
            var tr = trend(v, state.prevKpis ? t.value(state.prevKpis) : null, t.better);
            slot.trend.className = 'wall-trend ' + tr.tone;
            if (t.id === 'environment') {
                // Its second line says what the problems are; the trend arrow goes in the tooltip.
                slot.trend.className = 'wall-trend ' + (k.envProblems > 0 ? 'bad' : 'neutral');
                slot.trend.textContent = environmentDetail(k);
                fitText(slot.trend);
                slot.tile.title = environmentTooltip(k) + (tr.dir ? '\n' + (tr.dir === 'flat' ? 'No change' : ARROW[tr.dir] + ' ' + tr.text) + ' since the previous snapshot.' : '');
                slot.trend.removeAttribute('aria-label');
                slot.tile.classList.toggle('alarm', k.envProblems > 0);
                slot.tile.classList.toggle('ok', k.envProblems === 0);
                return;
            }
            slot.trend.textContent = tr.dir ? ARROW[tr.dir] + ' ' + tr.text + (tr.dir === 'flat' ? '' : (t.id === 'changes' ? ' vs prior hour' : ' vs last')) : '';
            slot.trend.setAttribute('aria-label', tr.dir ? (tr.dir === 'flat' ? 'no change' : (tr.dir === 'up' ? 'up ' : 'down ') + Math.abs(tr.delta)) + ' since the previous snapshot' : '');
            var alarm = t.alarm ? t.alarm(k) : false;
            slot.tile.classList.toggle('alarm', !!alarm);
            slot.tile.classList.toggle('ok', !!t.alarm && !alarm);
        });
    }

    function paintTicker() {
        var c = changesState();
        var items = tickerItems(c.rows, c.reports, c.itemsOf, 24);
        var key = items.map(function (i) { return i.time + '|' + i.device + '|' + i.text; }).join('\n') + '|' + reducedMotion();
        if (key === state.tickerKey) return;
        state.tickerKey = key;
        var track = state.tickerTrack;
        track.textContent = '';
        track.classList.remove('scroll');
        if (!items.length) {
            track.appendChild(el('span', 'wall-ticker-empty', c.itemsOf ? 'No changes reported yet.' : 'Change history is not available here.'));
            return;
        }
        var make = function () {
            var frag = document.createDocumentFragment();
            items.forEach(function (it) {
                var span = el('span', 'wall-item');
                span.appendChild(el('span', 'wall-sev ' + it.severity));
                if (it.time) span.appendChild(el('time', null, clock(it.time)));
                if (it.device) span.appendChild(el('b', null, it.device));
                span.appendChild(el('span', null, it.text));
                frag.appendChild(span);
            });
            return frag;
        };
        track.appendChild(make());
        // Scrolls (two copies, for a seamless loop) when it does not fit, unless motion is reduced.
        if (!reducedMotion() && track.scrollWidth > state.tickerView.clientWidth) {
            track.appendChild(make());
            var px = track.scrollWidth / 2;
            track.style.setProperty('--wall-ticker-s', Math.max(20, Math.round(px / 90)) + 's');
            track.classList.add('scroll');
        }
    }
    function clock(ms) {
        var d = new Date(ms);
        var p = function (n) { return (n < 10 ? '0' : '') + n; };
        return p(d.getHours()) + ':' + p(d.getMinutes());
    }

    function paintFreshness() {
        var now = Date.now();
        var up = lastUpdate(state.status, activeSnapshotMs());
        var interval = expectedIntervalMs(state.status);
        var st = staleState({
            nowMs: now, lastUpdateMs: up.ms, intervalMs: interval, lastContactMs: state.lastContactMs, failures: state.failures,
            signedOut: state.signedOut, heartbeatMs: HEARTBEAT_MS, startedMs: window.isFileOrigin ? null : state.startedMs,
        });
        if (window.isFileOrigin) st = { stale: false, reason: null, text: '' };
        var slot = state.tiles.updated;
        var age = up.ms === null ? '-' : ageText(now - up.ms);
        if (slot.value.textContent !== age) { slot.value.textContent = age; fitText(slot.value); }
        slot.trend.className = 'wall-trend';
        slot.trend.textContent = up.ms === null ? 'no data yet' : clock(up.ms) + (interval ? ' - every ' + intervalText(interval) : '');
        slot.tile.classList.toggle('stale', st.stale);
        slot.tile.classList.toggle('fresh', !st.stale && up.ms !== null);
        state.root.classList.toggle('is-stale', st.stale);
        var detail = state.staleBox.querySelector('span');
        if (detail.textContent !== st.text) detail.textContent = st.text;
        if (state.cornerNote) state.cornerNote.textContent = state.wakeNote;
    }

    // ---- the server heartbeat ----
    async function heartbeat() {
        if (!state.on || state.heartbeatBusy || window.isFileOrigin) return;
        state.heartbeatBusy = true;
        try {
            var init = { cache: 'no-store' };
            if (typeof window.backgroundFetchInit === 'function') init = window.backgroundFetchInit(init);
            var resp = await fetch('/api/schedule', init);
            if (resp.status === 401) { state.signedOut = true; state.failures = 0; state.lastContactMs = Date.now(); return; }
            if (!resp.ok) { state.failures++; return; }
            state.status = await resp.json();
            state.signedOut = false;
            state.failures = 0;
            state.lastContactMs = Date.now();
        } catch (e) {
            state.failures++;
        } finally {
            state.heartbeatBusy = false;
            if (state.on) paintFreshness();
        }
    }

    // ---- the building tour ----
    function collectPoints() {
        var pts = [];
        var topo = [];
        try { topo = globalTopologyData || []; } catch (e) { topo = []; }
        var entries = [];
        try { entries = typeof mapConfigEntries !== 'undefined' ? mapConfigEntries : []; } catch (e) { entries = []; }
        topo.forEach(function (d) {
            if (window.MapHidden && window.MapHidden.isHidden(d)) return;   // not on the map, so no tour stop
            var loc = null;
            try { loc = window.ConfigResolve.resolveDeviceLocation(d, entries); } catch (e) { loc = null; }
            if (loc && isFinite(loc.lat) && isFinite(loc.lng)) pts.push({ building: loc.building, lat: loc.lat, lng: loc.lng });
        });
        return pts;
    }
    function setCycle(seconds, remember) {
        state.cycleSeconds = clampCycleSeconds(seconds);
        if (remember) storageSet(CYCLE_KEY, String(state.cycleSeconds));
        if (state.cycleSelect) {
            var v = String(state.cycleSeconds);
            if (!Array.prototype.some.call(state.cycleSelect.options, function (o) { return o.value === v; })) {
                var o = document.createElement('option'); o.value = v; o.textContent = 'every ' + v + ' s'; state.cycleSelect.appendChild(o);
            }
            state.cycleSelect.value = v;
        }
        state.stops = buildCycleStops(collectPoints());
        state.cycleStart = Date.now();
        state.cycleIndex = -1;
        tickCycle();
    }
    function tickCycle() {
        var box = state.stopBox;
        if (!state.cycleSeconds || state.stops.length < 2) {
            box.classList.remove('on');
            if (state.cycleIndex !== -1) { state.cycleIndex = -1; fitAll(); }
            return;
        }
        var pos = cyclePosition(Date.now() - state.cycleStart, state.cycleSeconds, state.stops.length);
        if (pos.index !== state.cycleIndex) {
            state.cycleIndex = pos.index;
            var stop = state.stops[pos.index];
            fitBounds(stop.bounds);
            box.querySelector('b').textContent = stop.label;
        }
        box.classList.add('on');
        box.querySelector('span').textContent = (pos.index + 1) + ' of ' + state.stops.length + ' - next in ' + pos.remaining + ' s';
    }
    function fitBounds(b) {
        var map = typeof leafletMap !== 'undefined' ? leafletMap : null;
        if (!map || !b || typeof L === 'undefined') return;
        var pad = Math.round(Math.min(window.innerWidth, window.innerHeight) * 0.06);
        var bounds = L.latLngBounds([b.south, b.west], [b.north, b.east]);
        var opts = { padding: [pad, pad], animate: !reducedMotion(), duration: 1.2, maxZoom: 19 };
        // Fractional zoom while on the wall, so the campus fills the screen rather than the next whole level down.
        if (state.savedZoomSnap === undefined) { state.savedZoomSnap = map.options.zoomSnap; map.options.zoomSnap = 0.25; }
        try { if (reducedMotion()) map.fitBounds(bounds, opts); else map.flyToBounds(bounds, opts); } catch (e) { /* not drawn yet */ }
    }
    function fitAll() {
        var mb = markerBounds();
        if (mb) state.fittedMarkers = true;
        var all = mb || buildCycleStopsAll();
        if (all) fitBounds(all);
    }
    // The racks and bubbles the map drew, so the whole campus fills the screen.
    function markerBounds() {
        var b = null;
        try {
            if (typeof mapMarkersByIp === 'undefined' || !mapMarkersByIp) return null;
            mapMarkersByIp.forEach(function (m) {
                var ll = m && m.getLatLng ? m.getLatLng() : null;
                if (ll && isFinite(ll.lat) && isFinite(ll.lng)) b = extend(b, { lat: ll.lat, lng: ll.lng });
            });
        } catch (e) { return null; }
        return b;
    }
    function buildCycleStopsAll() {
        var b = null;
        collectPoints().forEach(function (p) { b = extend(b, p); });
        return b;
    }

    // ---- wake lock, cursor, full screen ----
    async function requestWakeLock() {
        if (!navigator.wakeLock || typeof navigator.wakeLock.request !== 'function') {
            state.wakeNote = 'This browser cannot keep the screen awake: turn off its sleep timer in the display settings.';
            return;
        }
        try {
            var lock = await navigator.wakeLock.request('screen');
            // leave() may have run while the request was pending: do not keep the screen awake outside wall mode.
            if (!state.on) { try { lock.release(); } catch (e) { /* gone */ } return; }
            state.wakeLock = lock;
            state.wakeNote = 'The screen is kept awake.';
            state.wakeLock.addEventListener('release', function () { state.wakeLock = null; });
        } catch (e) {
            state.wakeNote = 'The screen could not be kept awake (' + (e && e.name ? e.name : 'refused') + '); it may sleep on its own timer.';
        }
    }
    function onVisibility() {
        if (state.on && document.visibilityState === 'visible' && !state.wakeLock) requestWakeLock();
        if (state.on && document.visibilityState === 'visible') heartbeat();
    }
    function onActivity() {
        document.body.classList.remove('psnm-wall-idle');
        clearTimeout(state.cursorTimer);
        state.cursorTimer = setTimeout(function () { if (state.on) document.body.classList.add('psnm-wall-idle'); }, CURSOR_IDLE_MS);
    }
    function toggleFullscreen() {
        try {
            if (document.fullscreenElement) document.exitFullscreen();
            else if (document.documentElement.requestFullscreen) {
                document.documentElement.requestFullscreen().then(function () { state.enteredFullscreen = true; }, function () { /* refused without a gesture */ });
            }
        } catch (e) { /* not supported */ }
    }
    function onFullscreenChange() {
        if (state.fsButton) state.fsButton.textContent = document.fullscreenElement ? 'Leave full screen' : 'Full screen';
        // Esc in full screen is the browser's: it leaves full screen, and that leaves wall mode too.
        if (!document.fullscreenElement && state.enteredFullscreen && state.on) { state.enteredFullscreen = false; leave(); }
    }
    function onKey(e) {
        if (!state.on) return;
        if (e.key === 'Escape') { e.preventDefault(); leave(); }
    }
    function onSnapshot() {
        if (!state.on) return;
        recomputeKpis(); paintFreshness();
        if (state.cycleSeconds) state.stops = buildCycleStops(collectPoints());
        // The map redraws after a snapshot loads; refit once it has (unless the tour is on a building).
        setTimeout(function () { if (state.on && state.cycleIndex <= 0) { resizeMap(); fitAll(); } }, 700);
    }
    function resizeMap() {
        try { if (typeof leafletMap !== 'undefined' && leafletMap) leafletMap.invalidateSize(); } catch (e) { /* no map yet */ }
    }

    // ---- entering and leaving ----
    function enter(opts) {
        if (state.on) return;
        var o = opts || {};
        ensureStyles();
        state.on = true;
        state.startedMs = Date.now();
        state.lastFocus = document.activeElement;
        state.signedOut = false; state.failures = 0;
        if (typeof window.closeDrawer === 'function') { try { window.closeDrawer(); } catch (e) { /* none open */ } }
        if (window.BlastRadiusView) window.BlastRadiusView.clear();
        if (typeof window.switchCenterView === 'function') window.switchCenterView('map');
        document.body.classList.add('psnm-wall');
        state.root = buildRoot();
        document.body.appendChild(state.root);
        if (o.fullscreen) toggleFullscreen();
        recomputeKpis();
        paintTicker();
        paintFreshness();
        heartbeat();
        requestWakeLock();
        onActivity();
        var stored = storageGet(CYCLE_KEY);
        setTimeout(function () {
            if (!state.on) return; // left within the delay
            resizeMap();
            fitAll();
            setCycle(o.cycle !== null && o.cycle !== undefined ? o.cycle : (stored ? Number(stored) : 0), false);
        }, 120);
        state.timers.push(setInterval(function () {
            paintFreshness(); tickCycle();
            // Opened with ?wall=1 before the map had drawn: fit the campus once it has.
            if (!state.fittedMarkers && state.cycleIndex <= 0 && markerBounds()) { resizeMap(); fitAll(); }
        }, 1000));
        state.timers.push(setInterval(function () { recomputeKpis(); paintTicker(); }, 5000));
        state.timers.push(setInterval(heartbeat, HEARTBEAT_MS));
        document.addEventListener('keydown', onKey, true);
        document.addEventListener('mousemove', onActivity, true);
        document.addEventListener('pointerdown', onActivity, true);
        document.addEventListener('visibilitychange', onVisibility);
        document.addEventListener('fullscreenchange', onFullscreenChange);
        window.addEventListener('psnm:snapshot-activated', onSnapshot);
        window.addEventListener('resize', resizeMap);
        if (typeof window.setStatus === 'function') window.setStatus('Wall mode: Esc, or the top-right corner, leaves it.', 'green');
    }

    function leave() {
        if (!state.on) return;
        state.on = false;
        state.timers.forEach(function (t) { clearInterval(t); });
        state.timers = [];
        clearTimeout(state.cursorTimer);
        document.removeEventListener('keydown', onKey, true);
        document.removeEventListener('mousemove', onActivity, true);
        document.removeEventListener('pointerdown', onActivity, true);
        document.removeEventListener('visibilitychange', onVisibility);
        document.removeEventListener('fullscreenchange', onFullscreenChange);
        window.removeEventListener('psnm:snapshot-activated', onSnapshot);
        window.removeEventListener('resize', resizeMap);
        if (state.wakeLock) { try { state.wakeLock.release(); } catch (e) { /* gone */ } state.wakeLock = null; }
        if (document.fullscreenElement && state.enteredFullscreen) { state.enteredFullscreen = false; try { document.exitFullscreen(); } catch (e) { /* not ours */ } }
        if (state.root) state.root.remove();
        state.root = null; state.tiles = {}; state.tickerKey = ''; state.kpiSnapshot = null; state.cycleIndex = -1;
        document.body.classList.remove('psnm-wall', 'psnm-wall-idle');
        // Drops ?wall=1 so a reload is the normal viewer.
        try {
            var url = new URL(window.location.href);
            if (url.searchParams.has('wall') || url.searchParams.has('cycle')) {
                url.searchParams.delete('wall'); url.searchParams.delete('cycle');
                window.history.replaceState(null, '', url.pathname + (url.search ? url.search : '') + url.hash);
            }
        } catch (e) { /* file:// or old browser */ }
        var lmap = typeof leafletMap !== 'undefined' ? leafletMap : null;
        if (lmap && state.savedZoomSnap !== undefined) { lmap.options.zoomSnap = state.savedZoomSnap; }
        state.savedZoomSnap = undefined;
        state.fittedMarkers = false;
        setTimeout(resizeMap, 60);
        var btn = document.getElementById('wallModeBtn');
        if (btn) btn.focus();
    }

    window.WallMode = Object.assign({}, Pure, { enter: enter, leave: leave, isOn: function () { return state.on; }, heartbeat: heartbeat, _state: state });

    function autostart() {
        ensureStyles();   // the Wall mode button's own style lives here too
        var p = parseWallParams(window.location ? window.location.search : '');
        if (p.wall) enter({ cycle: p.cycle });
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', autostart);
    else setTimeout(autostart, 0);
})();

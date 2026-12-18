// The Map's live-status reading, pure: which glow a rack or a group bubble gets, when it pulses, when
// it shows "recovered", what the heatmap layers count, and when anything may move. No DOM, no map engine
// - map-effects.js draws it, node:test checks it.
//
// Nothing here is a new rule. A halo is the device's health as the markers already show it
// (DeviceMarker.healthLevel over the Diagnostics findings), plus what the snapshot says about how
// current that status is (a quick check the switch did not answer, a status older than the snapshot).
// The pulse is reserved for the findings that mean something just broke: a new chassis alarm, an
// uplink down, an err-disabled port, a missing virtual-chassis member.

(function () {
    var isNode = typeof module !== 'undefined' && module.exports;
    var TS = isNode ? require('./topology-style.js') : window.TopologyStyle;

    function asList(v) {
        if (Array.isArray(v)) return v.filter(function (x) { return x !== null && x !== undefined; });
        if (v === null || v === undefined) return [];
        return [v];
    }
    function timeMs(v) { if (!v) return null; var t = Date.parse(v); return isFinite(t) ? t : null; }
    function stripUnit(p) { return String(p === null || p === undefined ? '' : p).replace(/\.\d+$/, ''); }

    // ---- halos ----

    // Most severe first. `none`: no halo (a neighbour that was never scanned has no status to glow).
    var HALO = {
        error:       { color: '#e5534b', rank: 5, label: 'Errors' },
        unreachable: { color: '#b46ce0', rank: 4, label: 'Unreachable' },
        warning:     { color: '#e0a43a', rank: 3, label: 'Warnings' },
        stale:       { color: '#8a94a3', rank: 2, label: 'Status not current' },
        ok:          { color: '#3fb37f', rank: 1, label: 'OK' },
        none:        { color: null,      rank: 0, label: '' },
    };
    var RECOVERED_COLOR = '#5ee89a';

    // Quick-check answers that mean the switch could not be reached (lib/QuickCheck.ps1 uses the crawl's
    // ScanStatus words). Any other non-Ok answer (AuthFailed, ParseError, Error) reached it and still
    // left its status as the crawl's: stale, not unreachable.
    var UNREACHABLE_RE = /^(?:Timeout|NoRoute|DnsFailed|Unreachable|ConnectionRefused|ConnectFailed|HostDown)$/i;

    // args: { health (DeviceMarker.healthLevel), quickStatus (QuickCheckStatus), statusAgeMin (how far
    // the device's own status lags the snapshot), staleMin }. Returns a HALO key.
    function deviceHalo(args) {
        var a = args || {};
        var levels = [];
        switch (a.health) {
            case 'error': levels.push('error'); break;
            case 'failed': case 'unreachable': levels.push('unreachable'); break;
            case 'warn': case 'partial': levels.push('warning'); break;
            case 'ok': levels.push('ok'); break;
            default: return 'none';
        }
        var q = a.quickStatus;
        if (q && q !== 'Ok' && q !== 'NotChecked') levels.push(UNREACHABLE_RE.test(String(q)) ? 'unreachable' : 'stale');
        if (typeof a.statusAgeMin === 'number' && typeof a.staleMin === 'number' && a.staleMin > 0 && a.statusAgeMin > a.staleMin) levels.push('stale');
        return worstHalo(levels);
    }

    // During a history replay the halo shows the state at the replay time (replay.js
    // MapReplayView.deviceHealth: error, warning, ok, or unknown when the reports cannot tell), not the
    // live one. null (replay knows nothing of the device) draws no glow.
    var REPLAY_HALO = { error: 'error', warning: 'warning', ok: 'ok', unknown: 'stale' };
    function replayHalo(health) { return REPLAY_HALO[health] || 'none'; }

    // A group bubble, or a rack of several devices: its worst member.
    function worstHalo(levels) {
        var best = 'none';
        asList(levels).forEach(function (l) { if (HALO[l] && HALO[l].rank > HALO[best].rank) best = l; });
        return best;
    }

    // When the device's status was last read: an answered quick check, else the crawl's capture.
    function statusTimeMs(device) {
        if (!device) return null;
        if (device.QuickCheckStatus === 'Ok' && timeMs(device.QuickCheckedAt) !== null) return timeMs(device.QuickCheckedAt);
        return timeMs(device.CaptureTimestamp);
    }
    function statusAgeMin(device, snapshotMs) {
        var t = statusTimeMs(device);
        if (t === null || typeof snapshotMs !== 'number' || !isFinite(snapshotMs)) return null;
        return Math.max(0, (snapshotMs - t) / 60000);
    }

    // The findings that pulse, by Diagnostics rule id (rules.js).
    var PULSE_RULES = {
        'chassis-alarm-active': 'alarm',
        'stack-member-not-present': 'member-missing',
        'bpdu-error': 'err-disabled', 'loop-detect-pdu-error': 'err-disabled', 'ethernet-switching-error': 'err-disabled',
        'link-layer-down': 'uplink-down', 'lag-member-down': 'uplink-down',
    };
    // args: { halo, ruleIds (the device's error findings), newAlarms (count of alarms not in the
    // previous snapshot), uplinkDown (a link to another switch is down) }. An alarm pulses only while
    // it is new; a standing one glows without moving. Returns the reasons (empty: no pulse).
    function pulseReasons(args) {
        var a = args || {};
        if (a.halo !== 'error') return [];
        var out = [];
        asList(a.ruleIds).forEach(function (id) {
            var why = PULSE_RULES[id];
            if (!why || (why === 'alarm' && !(a.newAlarms > 0))) return;
            if (out.indexOf(why) === -1) out.push(why);
        });
        if (a.uplinkDown && out.indexOf('uplink-down') === -1) out.push('uplink-down');
        return out;
    }

    function alarmKey(a) { return a && typeof a === 'object' ? String(a.Class || '') + '|' + String(a.Description || '') : String(a); }
    // Alarms on `cur` that `prev` did not have (by class and text). No previous record: none are new.
    function newAlarmCount(prev, cur) {
        if (!prev || !cur) return 0;
        var had = new Set(asList(prev.Alarms).map(alarmKey));
        return asList(cur.Alarms).filter(function (a) { return !had.has(alarmKey(a)); }).length;
    }

    // The concrete problems the snapshot itself records, without evaluating Diagnostics: what
    // "recovered" is measured against. linkDown: whether a link of this device is down.
    function problemSignature(device, linkDown) {
        var d = device || {};
        var sig = { unreachable: false, errDisabled: 0, missingMembers: 0, alarms: 0, linkDown: !!linkDown };
        var status = d.ScanStatus;
        if (status && status !== 'Ok' && status !== 'Partial') sig.unreachable = true;
        if (d.QuickCheckStatus && UNREACHABLE_RE.test(String(d.QuickCheckStatus))) sig.unreachable = true;
        asList(d.Interfaces).forEach(function (r) {
            if (TS.rowErrDisabled ? TS.rowErrDisabled(r) : false) sig.errDisabled++;
        });
        asList(d.StackMembers).forEach(function (m) { if (m && m.Status && String(m.Status).toLowerCase() !== 'prsnt') sig.missingMembers++; });
        sig.alarms = asList(d.Alarms).length;
        return sig;
    }
    function hasProblem(sig) { return !!sig && (sig.unreachable || sig.errDisabled > 0 || sig.missingMembers > 0 || sig.linkDown); }
    // Recovered: the previous snapshot recorded a problem on this device, this one records none of
    // those, and its halo now is no worse than a warning.
    function recovered(prevSig, curSig, halo) {
        if (!hasProblem(prevSig) || hasProblem(curSig)) return false;
        return halo === 'ok' || halo === 'warning' || halo === 'stale';
    }

    // ---- heatmap layers ----

    // A port is an access port when it faces no other switch (not transit: LLDP's switch neighbours and
    // their bundles, as l2-graph.js decides for endpoint resolution), carries no trunk, and is a fixed
    // front-panel port (PIC 0 - not an uplink-module cage, a bundle, a VC port or a management port).
    var PHYS_RE = /^(?:ge|mge|xe|et)-\d+\/0\/\d+$/;
    var INTERCONNECT_RE = /^(?:vcp|bme|reth|me|vme|em|fxp)/;
    function isTrunk(row) { return TS.rowMode ? TS.rowMode(row) === 'trunk' : asList(row && row.Vlans).some(function (v) { return v && v.Mode === 'trunk'; }); }
    function accessRows(device, transit) {
        var t = transit || new Set();
        return asList(device && device.Interfaces).filter(function (r) {
            if (!r || !r.Port) return false;
            var p = String(r.Port);
            if (!PHYS_RE.test(p) || INTERCONNECT_RE.test(p)) return false;
            if (t.has(p) || r.Bundle) return false;   // a bundle member is never an access port
            return !isTrunk(r);
        });
    }

    // Wired clients: distinct MACs learned on access ports, from the MAC table; the Clients list (which
    // the crawl already filters to access ports) when the MAC table was not captured.
    function clientCount(device, transit) {
        if (!device) return 0;
        var mt = asList(device.MacTable);
        if (mt.length) {
            var access = new Set(accessRows(device, transit).map(function (r) { return String(r.Port); }));
            var macs = new Set();
            mt.forEach(function (row) {
                var port = row.PhysicalPort ? String(row.PhysicalPort) : stripUnit(row.Interface);
                if (access.has(port) && row.MacAddress) macs.add(String(row.MacAddress).toLowerCase());
            });
            return macs.size;
        }
        return asList(device.Clients).length;
    }

    function watts(text) {
        if (text === null || text === undefined) return null;
        var m = /^\s*([\d.]+)\s*(m?W)?\s*$/i.exec(String(text));
        if (!m) return null;
        var v = parseFloat(m[1]);
        if (!isFinite(v)) return null;
        return m[2] && m[2].toLowerCase() === 'mw' ? v / 1000 : v;
    }
    // PoE: watts drawn (PoePowerConsumption) against the port limits (PoeMaxPower of the enabled ports),
    // from "show poe interface". The switch's own PSE budget ("show poe controller") is not collected,
    // so the gauge's full scale is what the enabled ports may draw, and it says so.
    function poe(device) {
        var used = 0, limit = 0, ports = 0, drawing = 0;
        asList(device && device.Interfaces).forEach(function (r) {
            if (!r) return;
            var u = watts(r.PoePowerConsumption), m = watts(r.PoeMaxPower);
            if (u === null && m === null) return;
            ports++;
            if (u) { used += u; drawing++; }
            if (m && String(r.PoeAdminStatus || 'Enabled').toLowerCase() !== 'disabled') limit += m;
        });
        return { usedW: Math.round(used * 10) / 10, limitW: Math.round(limit * 10) / 10, ports: ports, drawing: drawing };
    }

    // Free ports: access ports with no link (down, or disabled), out of all access ports.
    function freePorts(device, transit) {
        var rows = accessRows(device, transit);
        var free = rows.filter(function (r) { return String(r.Link || '').toLowerCase() !== 'up'; }).length;
        return { free: free, total: rows.length };
    }

    // Sums per-device readings into a rack's or a bubble's.
    function sumHeat(list) {
        var out = { clients: 0, usedW: 0, limitW: 0, poePorts: 0, free: 0, total: 0, devices: 0 };
        asList(list).forEach(function (h) {
            out.devices++;
            out.clients += h.clients || 0;
            out.usedW += h.usedW || 0; out.limitW += h.limitW || 0; out.poePorts += h.poePorts || 0;
            out.free += h.free || 0; out.total += h.total || 0;
        });
        out.usedW = Math.round(out.usedW * 10) / 10;
        out.limitW = Math.round(out.limitW * 10) / 10;
        return out;
    }
    function wattsText(w) {
        if (!(w > 0)) return '0 W';
        if (w >= 1000) return (w / 1000).toFixed(w >= 10000 ? 0 : 1).replace(/\.0$/, '') + ' kW';
        return Math.round(w) + ' W';
    }
    // The gauge's colour by how much of the limit is drawn.
    function poeColor(frac) { return frac >= 0.85 ? '#e5534b' : frac >= 0.6 ? '#e0a43a' : '#3fb37f'; }
    // A closet's free ports: red under 10 %, amber under 25 %.
    function freeColor(free, total) {
        if (!total) return '#5b6573';
        var f = free / total;
        return f < 0.1 ? '#e5534b' : f < 0.25 ? '#e0a43a' : '#3fb37f';
    }

    // Heat palette for the client density, transparent to warm, over the dark tiles.
    var HEAT_STOPS = [[0, [20, 40, 90, 0]], [0.15, [30, 80, 170, 110]], [0.4, [40, 170, 200, 170]], [0.65, [120, 210, 110, 200]], [0.85, [245, 200, 60, 225]], [1, [255, 110, 70, 240]]];
    // 256 RGBA entries, indexed by the blob canvas's alpha.
    function heatLut() {
        var lut = new Uint8ClampedArray(256 * 4);
        for (var i = 0; i < 256; i++) {
            var t = i / 255;
            for (var s = 1; s < HEAT_STOPS.length; s++) {
                if (t <= HEAT_STOPS[s][0]) {
                    var a = HEAT_STOPS[s - 1], b = HEAT_STOPS[s], f = (t - a[0]) / (b[0] - a[0]);
                    for (var k = 0; k < 4; k++) lut[i * 4 + k] = Math.round(a[1][k] + (b[1][k] - a[1][k]) * f);
                    break;
                }
            }
        }
        return lut;
    }
    // A blob's radius in screen px for `count` clients (area grows with the count).
    function heatRadius(count, k) { return Math.min(140, (16 + 7 * Math.sqrt(Math.max(0, count))) * (k || 1)); }

    // ---- flaps (from changes.js countFlaps / portEvents over the loaded change reports) ----

    // ip -> [{ port, transitions, downs, ups, lastMs, uplink }], most transitions first.
    function flapsByIp(flaps) {
        var out = new Map();
        asList(flaps).forEach(function (f) {
            if (!f || !f.ip) return;
            var ip = String(f.ip);
            if (!out.has(ip)) out.set(ip, []);
            out.get(ip).push({ port: f.port, transitions: f.transitions, downs: f.downs, ups: f.ups, lastMs: f.lastMs, uplink: !!f.uplink });
        });
        out.forEach(function (list) { list.sort(function (a, b) { return b.transitions - a.transitions || (a.port < b.port ? -1 : 1); }); });
        return out;
    }
    function eventKey(ev) { return ev.ip + '|' + ev.port + '|' + ev.dir + '|' + ev.ms; }
    // The port events not seen before, on ports that flap (in `flapping`, an ip -> list Map). `seen` is
    // updated. The first call (an empty `seen`) only records: what was already there when the page
    // loaded is not news, so it does not ripple.
    function newFlapEvents(events, seen, flapping) {
        var first = seen.size === 0;
        var out = [];
        asList(events).forEach(function (ev) {
            var k = eventKey(ev);
            if (seen.has(k)) return;
            seen.add(k);
            if (first) return;
            var list = flapping && flapping.get(String(ev.ip));
            if (list && list.some(function (f) { return f.port === ev.port; })) out.push(ev);
        });
        return out;
    }
    // "ge-0/0/12 flapped 6 times (down 3, up 3)"
    function flapText(f) {
        return (f.uplink ? 'Uplink ' : '') + f.port + ' flapped ' + f.transitions + ' times (down ' + f.downs + ', up ' + f.ups + ')';
    }
    // A ripple at time t ms after it fired: radius factor and alpha for each of its two rings, or null.
    function ripple(t, duration) {
        var d = duration || 1800;
        if (t < 0 || t > d) return null;
        return [0, 0.28].map(function (lag) {
            var p = (t / d - lag) / (1 - lag);
            if (p < 0 || p > 1) return { r: 0, a: 0 };
            return { r: 1 + 1.6 * p, a: 0.75 * (1 - p) * (1 - p) };
        });
    }

    // ---- error heatmap ----
    var ERROR_COLOR = '#ff5a4f';
    // Blob strength for an error count: logarithmic, so ten thousand errors does not drown a hundred.
    function errorIntensity(count) { return count > 0 ? Math.min(1, 0.25 + Math.log10(1 + count) / 5) : 0; }
    function topErrorPorts(perDevice, n) {
        var all = [];
        asList(perDevice).forEach(function (d) {
            asList(d && d.ports).forEach(function (p) { all.push(Object.assign({ device: d.device }, p)); });
        });
        all.sort(function (a, b) { return b.total - a.total; });
        return all.slice(0, n || 5);
    }

    // ---- sparklines ----
    // values: numbers or null (a snapshot without the data). Returns { segments: [[{x,y}...]...],
    // gaps: [x...], min, max, last } in a w x h box; a lone point between gaps is a segment of one.
    function sparkline(values, w, h, pad) {
        var p = pad === undefined ? 2 : pad;
        var vals = Array.isArray(values) ? values : [];
        var known = vals.filter(function (v) { return typeof v === 'number' && isFinite(v); });
        var out = { segments: [], gaps: [], min: null, max: null, last: null, count: vals.length };
        if (!vals.length) return out;
        var min = known.length ? Math.min.apply(null, known) : 0, max = known.length ? Math.max.apply(null, known) : 0;
        if (min > 0 && min / (max || 1) > 0.5) min = min * 0.9;   // keep small changes visible but honest
        if (max === min) { max = min + 1; }
        out.min = known.length ? Math.min.apply(null, known) : null;
        out.max = known.length ? Math.max.apply(null, known) : null;
        var step = vals.length > 1 ? (w - 2 * p) / (vals.length - 1) : 0;
        var seg = null;
        vals.forEach(function (v, i) {
            var x = vals.length > 1 ? p + i * step : w / 2;
            if (typeof v !== 'number' || !isFinite(v)) { out.gaps.push(x); seg = null; return; }
            var y = h - p - (v - min) / (max - min) * (h - 2 * p);
            if (!seg) { seg = []; out.segments.push(seg); }
            seg.push({ x: x, y: y });
            out.last = v;
        });
        return out;
    }

    // ---- motion ----

    // Whether anything may move. Reduced motion, the Animations toggle, a hidden tab and a map that is
    // not on screen each stop it; `staticStyle` then asks for the still rendering (a stronger halo
    // in place of a pulse, a solid ring in place of the recovered fade, links without flowing dashes).
    function motionPolicy(args) {
        var a = args || {};
        var allowed = a.animations !== false && !a.reducedMotion;
        return {
            animate: allowed && !a.hidden && a.mapVisible !== false,
            staticStyle: !allowed,
            reason: a.reducedMotion ? 'reduced-motion' : a.animations === false ? 'off' : a.hidden ? 'hidden' : a.mapVisible === false ? 'not-visible' : null,
        };
    }

    // How strong a halo is at time t (ms), 0..1, and how far it reaches (scale), for one status.
    function haloPulse(t, pulsing, staticStyle) {
        if (!pulsing) return { alpha: 1, scale: 1 };
        if (staticStyle) return { alpha: 1.25, scale: 1.08 };
        var ph = (Math.sin(t / 2400 * Math.PI * 2) + 1) / 2;   // 2.4 s, gentle
        return { alpha: 0.8 + 0.55 * ph, scale: 1 + 0.16 * ph };
    }

    var MapFxModel = {
        HALO: HALO, RECOVERED_COLOR: RECOVERED_COLOR, PULSE_RULES: PULSE_RULES, HEAT_STOPS: HEAT_STOPS,
        deviceHalo: deviceHalo, replayHalo: replayHalo, worstHalo: worstHalo, statusTimeMs: statusTimeMs, statusAgeMin: statusAgeMin,
        pulseReasons: pulseReasons, newAlarmCount: newAlarmCount, problemSignature: problemSignature, hasProblem: hasProblem, recovered: recovered,
        accessRows: accessRows, clientCount: clientCount, watts: watts, poe: poe, freePorts: freePorts, sumHeat: sumHeat,
        wattsText: wattsText, poeColor: poeColor, freeColor: freeColor, heatLut: heatLut, heatRadius: heatRadius,
        flapsByIp: flapsByIp, newFlapEvents: newFlapEvents, flapText: flapText, ripple: ripple,
        ERROR_COLOR: ERROR_COLOR, errorIntensity: errorIntensity, topErrorPorts: topErrorPorts, sparkline: sparkline,
        motionPolicy: motionPolicy, haloPulse: haloPulse,
    };
    if (isNode) module.exports = MapFxModel;
    else if (typeof window !== 'undefined') window.MapFxModel = MapFxModel;
})();

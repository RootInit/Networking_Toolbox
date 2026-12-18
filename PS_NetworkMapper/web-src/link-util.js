// Link utilization for the Map, from interface byte counters - an AVERAGE between two crawls, never a
// live reading. Pure: no DOM, no map engine, so node:test runs all of it.
//
// What a snapshot holds (lib/JunosParsers.ps1, ConvertFrom-JunosInterfaceExtensive, merged per port in
// ConvertFrom-JunosNodeData): each physical port's cumulative InputBytes / OutputBytes from
// "show interfaces extensive" (64-bit on Junos), its StatisticsLastCleared ("Never" or a time), its
// speeds; per device the CaptureTimestamp the counters were read at and FpcUptimes (per virtual-chassis
// member: a member that reboots on its own restarts its own ports' counters while the master's uptime
// does not move). Quick checks carry the crawl's counters over unchanged, so they are never used here.
//
// The method, per link end and per port:
//   1. The two newest crawls (at or before the snapshot being viewed) that both have counters for the
//      port - for a LAG bundle, for its members, summed.
//   2. delta bytes / (capture time difference) = average rate; / port speed = utilization.
//   3. A counter that went DOWN is a reset when the port's member rebooted in between (its uptime fell,
//      or is shorter than the interval) or the statistics were cleared - that pair is skipped. With the
//      reboot ruled out it is a wrap (32-bit if both readings fit in 32 bits, else 64-bit), kept only if
//      the rate it gives fits the port's speed. With no uptime to rule the reboot out, it is skipped.
//   4. No counters, no capture times, two captures under 30 s apart, a link down, or no speed: no
//      utilization (the map draws the link neutral and still), with the reason kept for the tooltip.

(function () {
    var TS = (typeof module !== 'undefined' && module.exports) ? require('./topology-style.js') : window.TopologyStyle;

    var TWO32 = 4294967296;
    var TWO64 = 18446744073709551616;
    var MIN_SECONDS = 30;
    // A rate this far over the port's speed is a misread wrap or a counter from elsewhere, not traffic.
    var PLAUSIBLE = 1.02;

    function asList(v) {
        if (Array.isArray(v)) return v.filter(function (x) { return x !== null && x !== undefined; });
        if (v === null || v === undefined) return [];
        return [v];
    }
    function num(v) { return typeof v === 'number' && isFinite(v) && v >= 0 ? v : null; }
    function timeMs(v) { if (!v) return null; var t = Date.parse(v); return isFinite(t) ? t : null; }
    function isQuick(snap) { return !!(snap && snap.crawlInfo && snap.crawlInfo.Mode === 'quick'); }
    function snapTime(snap) { return timeMs(snap && snap.scanTimestamp); }
    function fpcOfPort(port) { var m = /^[a-z]+-(\d+)\//.exec(String(port || '')); return m ? m[1] : null; }

    // The bytes that passed between two readings of one counter, or { skip: reason }.
    // opts: { reset: true when the port's member rebooted or its statistics were cleared in between,
    // resetKnown: false when there was no uptime to tell, capacityBps, seconds (for the wrap check) }.
    function counterDelta(prev, cur, opts) {
        var o = opts || {};
        var p = num(prev), c = num(cur);
        if (p === null || c === null) return { skip: 'no-counters' };
        if (o.reset) return { skip: 'reset' };
        if (c >= p) return { bytes: c - p, wrapped: false };
        if (o.resetKnown === false) return { skip: 'reset-or-wrap' };
        var modulus = (p < TWO32 && c < TWO32) ? TWO32 : TWO64;
        var bytes = c + (modulus - p);
        if (o.capacityBps && o.seconds > 0 && bytes * 8 / o.seconds > o.capacityBps * PLAUSIBLE) return { skip: 'implausible' };
        return { bytes: bytes, wrapped: true };
    }

    // The member's uptime for this port (its own FPC's row, else the device's), in seconds, or null.
    function uptimeFor(device, port) {
        var fpc = fpcOfPort(port);
        var rows = asList(device && device.FpcUptimes);
        for (var i = 0; i < rows.length; i++) {
            if (String(rows[i].FPC) === fpc && num(rows[i].UptimeSeconds) !== null) return rows[i].UptimeSeconds;
        }
        return num(device && device.UptimeSeconds);
    }

    // Whether the counters of `port` restarted between the two captures. null = cannot tell.
    function counterReset(prevDev, curDev, port, seconds, prevRow, curRow) {
        var pc = prevRow && prevRow.StatisticsLastCleared, cc = curRow && curRow.StatisticsLastCleared;
        if (pc !== undefined && cc !== undefined && pc !== null && cc !== null && String(pc) !== String(cc)) return true;
        var pu = uptimeFor(prevDev, port), cu = uptimeFor(curDev, port);
        if (pu === null || cu === null) return null;
        // "Uptime decreased", and the case it misses: a reboot inside the interval of a member whose
        // uptime was shorter still at the earlier crawl.
        return cu < pu || cu + 60 < seconds;
    }

    function speedBps(row) {
        if (!row) return null;
        var mbps = TS.parseSpeedMbps(row.SpeedNegotiated || row.SpeedResolved || row.SpeedConfigured);
        return mbps ? mbps * 1e6 : null;
    }
    function isUp(row) { return !!row && String(row.Link || '').toLowerCase() === 'up' && String(row.Admin || 'up').toLowerCase() !== 'down'; }

    function rowsOf(device) {
        var m = new Map();
        asList(device && device.Interfaces).forEach(function (r) { if (r && r.Port) m.set(String(r.Port), r); });
        return m;
    }
    // The physical ports whose counters make up `port`: its bundle members, or itself.
    function memberPorts(rows, port) {
        var row = rows.get(port);
        var members = asList(row && row.BundleMembers).map(String);
        if (!members.length) rows.forEach(function (r, p) { if (r.Bundle && String(r.Bundle) === port) members.push(p); });
        return members.length ? members : [port];
    }
    function hasCounters(rows, port) {
        return memberPorts(rows, port).some(function (p) { var r = rows.get(p); return r && num(r.InputBytes) !== null && num(r.OutputBytes) !== null; });
    }

    // One port (or bundle) of one device between two captures. prev/cur: { device, rows, ms }.
    // Returns { ok, inBps, outBps, capacityBps, inPct, outPct, seconds, members, wrapped } or
    // { ok: false, reason }.
    function portRate(prev, cur, port) {
        var seconds = (prev.ms !== null && cur.ms !== null) ? (cur.ms - prev.ms) / 1000 : null;
        if (seconds === null) return { ok: false, reason: 'no-time' };
        if (seconds < MIN_SECONDS) return { ok: false, reason: 'same-capture' };
        var curRow = cur.rows.get(port);
        if (curRow && !isUp(curRow)) return { ok: false, reason: 'down' };
        var members = memberPorts(cur.rows, port);
        var inBytes = 0, outBytes = 0, capacity = 0, capacityKnown = true, used = 0, wrapped = false, why = null;
        members.forEach(function (mp) {
            var pr = prev.rows.get(mp), cr = cur.rows.get(mp);
            if (!cr || !isUp(cr)) return;   // a down member carries nothing and adds no capacity
            var cap = speedBps(cr);
            var reset = counterReset(prev.device, cur.device, mp, seconds, pr, cr);
            var opts = { reset: reset === true, resetKnown: reset !== null, capacityBps: cap, seconds: seconds };
            var di = counterDelta(pr && pr.InputBytes, cr.InputBytes, opts);
            var dout = counterDelta(pr && pr.OutputBytes, cr.OutputBytes, opts);
            if (di.skip || dout.skip) { why = why || di.skip || dout.skip; return; }
            inBytes += di.bytes; outBytes += dout.bytes; used++;
            wrapped = wrapped || di.wrapped || dout.wrapped;
            if (cap) capacity += cap; else capacityKnown = false;
        });
        if (!used) return { ok: false, reason: why || 'no-counters' };
        if (!capacityKnown || !capacity) {
            var own = speedBps(curRow);
            if (own && members.length > 1 && used === members.length) { capacity = own; capacityKnown = true; }
        }
        var inBps = inBytes * 8 / seconds, outBps = outBytes * 8 / seconds;
        var res = { ok: true, inBps: inBps, outBps: outBps, seconds: seconds, members: used, wrapped: wrapped,
            partial: used < members.length, capacityBps: capacityKnown && capacity ? capacity : null };
        if (!res.capacityBps) return { ok: false, reason: 'no-speed', inBps: inBps, outBps: outBps, seconds: seconds };
        res.inPct = Math.min(100, inBps / res.capacityBps * 100);
        res.outPct = Math.min(100, outBps / res.capacityBps * 100);
        return res;
    }

    // ---- across loaded snapshots ----

    // The crawl snapshots (not quick checks) captured at or before `active`, newest first.
    function crawlsUpTo(snapshots, active) {
        var limit = snapTime(active);
        return asList(snapshots).filter(function (s) {
            if (!s || isQuick(s) || !Array.isArray(s.topology)) return false;
            var t = snapTime(s);
            return limit === null || t === null || t <= limit;
        }).sort(function (a, b) { return (snapTime(b) || 0) - (snapTime(a) || 0); });
    }

    // Per snapshot, ip -> { device, rows, ms }; built once per snapshot object.
    var indexCache = typeof WeakMap === 'function' ? new WeakMap() : null;
    function deviceIndex(snap) {
        var hit = indexCache && indexCache.get(snap);
        if (hit) return hit;
        var byIp = new Map();
        var fallbackMs = snapTime(snap);
        asList(snap.topology).forEach(function (d) {
            if (!d || !d.DeviceIP) return;
            var entry = null;
            byIp.set(String(d.DeviceIP), function () {
                if (!entry) entry = { device: d, rows: rowsOf(d), ms: timeMs(d.CaptureTimestamp) !== null ? timeMs(d.CaptureTimestamp) : fallbackMs };
                return entry;
            });
        });
        var idx = { get: function (ip) { var f = byIp.get(String(ip)); return f ? f() : null; } };
        if (indexCache) indexCache.set(snap, idx);
        return idx;
    }

    // The newest two of `crawls` (newest first) whose device `ip` has counters for `port`.
    function samplePair(crawls, ip, port) {
        var found = [];
        for (var i = 0; i < crawls.length && found.length < 2; i++) {
            var e = deviceIndex(crawls[i]).get(ip);
            if (e && hasCounters(e.rows, port)) found.push({ e: e, snap: crawls[i] });
        }
        return found.length === 2 ? { cur: found[0], prev: found[1] } : null;
    }

    // One end of a link: every port it has on it (parallel links add up).
    function endUtilization(crawls, ip, ports) {
        if (!ports || !ports.length) return { ok: false, reason: 'no-ports' };
        var acc = null, reason = null;
        ports.forEach(function (port) {
            var pair = samplePair(crawls, ip, port);
            if (!pair) { reason = reason || (crawls.length < 2 ? 'one-crawl' : 'no-counters'); return; }
            var r = portRate(pair.prev.e, pair.cur.e, port);
            if (!r.ok) { reason = reason || r.reason; return; }
            if (!acc) acc = { inBps: 0, outBps: 0, capacityBps: 0, seconds: r.seconds, fromMs: pair.prev.e.ms, toMs: pair.cur.e.ms, ports: [], members: 0, wrapped: false, partial: false };
            acc.inBps += r.inBps; acc.outBps += r.outBps; acc.capacityBps += r.capacityBps;
            acc.ports.push(port); acc.members += r.members; acc.wrapped = acc.wrapped || r.wrapped; acc.partial = acc.partial || r.partial;
        });
        if (!acc) return { ok: false, reason: reason || 'no-counters' };
        acc.ok = true;
        acc.end = String(ip);
        acc.inPct = Math.min(100, acc.inBps / acc.capacityBps * 100);
        acc.outPct = Math.min(100, acc.outBps / acc.capacityBps * 100);
        acc.minutes = Math.round(acc.seconds / 60);
        return acc;
    }

    // info: TopologyStyle.computeLinkDetails entry ({ a, b, aPorts, bPorts, state }). In and out are as
    // seen at `end` (the "a" end where it has data, else "b"). A down link has none.
    function linkUtilization(info, crawls) {
        if (!info) return { ok: false, reason: 'no-link' };
        if (info.state === 'down') return { ok: false, reason: 'down' };
        var a = endUtilization(crawls, info.a, info.aPorts);
        if (a.ok) return a;
        var b = endUtilization(crawls, info.b, info.bPorts);
        if (b.ok) return b;
        return { ok: false, reason: a.reason || b.reason };
    }

    // Several device-to-device links drawn as one line (a bundle between two group bubbles): the sum
    // of those with data, in the direction of `fromIps` (the devices at the line's first end).
    function combine(utils, fromIps) {
        var from = new Set(asList(fromIps).map(String));
        var acc = null, reasons = [];
        asList(utils).forEach(function (u) {
            if (!u || !u.ok) { if (u && u.reason) reasons.push(u.reason); return; }
            if (!acc) acc = { ok: true, inBps: 0, outBps: 0, capacityBps: 0, seconds: u.seconds, minutes: u.minutes, fromMs: u.fromMs, toMs: u.toMs, links: 0, end: null };
            var forward = from.size === 0 || from.has(u.end);
            acc.inBps += forward ? u.inBps : u.outBps;
            acc.outBps += forward ? u.outBps : u.inBps;
            acc.capacityBps += u.capacityBps;
            acc.links++;
            acc.seconds = Math.max(acc.seconds, u.seconds); acc.minutes = Math.round(acc.seconds / 60);
        });
        if (!acc) return { ok: false, reason: reasons[0] || 'no-counters' };
        acc.inPct = Math.min(100, acc.inBps / acc.capacityBps * 100);
        acc.outPct = Math.min(100, acc.outBps / acc.capacityBps * 100);
        return acc;
    }

    // ---- error-counter growth (the Map's error heatmap and the hover cards) ----

    // The three receive-error counters a bad cable or optic drives up, per port: CRC/Align errors (MAC
    // statistics), input Errors, and Framing errors (Junos's name for FCS errors). null = not read.
    var ERROR_FIELDS = [
        { key: 'crc', label: 'CRC', read: function (r) { var m = r && r.MacStatistics && r.MacStatistics['CRC/Align errors']; return m ? num(m.Receive) : null; } },
        { key: 'input', label: 'input errors', read: function (r) { return r && r.InputErrors ? num(r.InputErrors.Errors) : null; } },
        { key: 'fcs', label: 'FCS', read: function (r) { return r && r.InputErrors ? num(r.InputErrors['Framing errors']) : null; } },
    ];
    var ERR_PORT_RE = /^(?:ge|mge|xe|et)-\d+\/\d+\/\d+$/;
    function hasErrorCounters(rows) {
        var any = false;
        rows.forEach(function (r, p) { if (!any && ERR_PORT_RE.test(p) && ERROR_FIELDS.some(function (f) { return f.read(r) !== null; })) any = true; });
        return any;
    }
    // Error growth of one device between two captures (prev/cur: deviceIndex entries), with the same
    // reset handling as the byte counters. { ok, total, ports: [{ port, crc, input, fcs, total }] (worst
    // first, only ports that grew), skipped (ports restarted in between), seconds }.
    function errorDelta(prev, cur) {
        var seconds = (prev.ms !== null && cur.ms !== null) ? (cur.ms - prev.ms) / 1000 : null;
        if (seconds === null || seconds < MIN_SECONDS) return { ok: false, reason: seconds === null ? 'no-time' : 'same-capture' };
        var ports = [], total = 0, skipped = 0, read = 0;
        cur.rows.forEach(function (cr, port) {
            if (!ERR_PORT_RE.test(port)) return;
            var pr = prev.rows.get(port);
            if (!pr) return;
            var reset = counterReset(prev.device, cur.device, port, seconds, pr, cr);
            var row = { port: port, total: 0 }, any = false, skip = false;
            ERROR_FIELDS.forEach(function (f) {
                var d = counterDelta(f.read(pr), f.read(cr), { reset: reset === true, resetKnown: reset !== null });
                if (d.skip === 'no-counters') return;
                any = true;
                if (d.skip) { skip = true; return; }
                row[f.key] = d.bytes;
                row.total += d.bytes;
            });
            if (!any) return;
            read++;
            if (skip) { skipped++; return; }
            if (row.total > 0) { ports.push(row); total += row.total; }
        });
        if (!read) return { ok: false, reason: 'no-counters' };
        ports.sort(function (a, b) { return b.total - a.total || (a.port < b.port ? -1 : 1); });
        return { ok: true, total: total, ports: ports, skipped: skipped, seconds: seconds, minutes: Math.round(seconds / 60), fromMs: prev.ms, toMs: cur.ms };
    }
    // The two newest crawls with error counters for device `ip`, and the growth between them.
    function errorGrowth(crawls, ip) {
        var found = [];
        for (var i = 0; i < crawls.length && found.length < 2; i++) {
            var e = deviceIndex(crawls[i]).get(ip);
            if (e && hasErrorCounters(e.rows)) found.push(e);
        }
        if (found.length < 2) return { ok: false, reason: crawls.length < 2 ? 'one-crawl' : 'no-counters' };
        return errorDelta(found[1], found[0]);
    }

    // The busiest uplink of a device between two captures, in % of its speed: its transit ports (from
    // `transit`, a Set of port names - bundles counted once, not member by member). null = no data.
    function uplinkPeak(prev, cur, transit) {
        var best = null;
        (transit || new Set()).forEach(function (port) {
            var row = cur.rows.get(port);
            if (!row || (row.Bundle && transit.has(String(row.Bundle)))) return;
            var r = portRate(prev, cur, port);
            if (r.ok) best = Math.max(best === null ? 0 : best, r.inPct, r.outPct);
        });
        return best;
    }

    // ---- encodings ----

    // Cool to hot. Red and amber stay the problem colours of the link styles, so the hot end runs
    // through orange to a magenta-red rather than matching "down".
    var UTIL_STOPS = [[0, [91, 127, 166]], [5, [63, 167, 201]], [25, [63, 179, 127]], [50, [181, 201, 52]], [70, [240, 180, 41]], [85, [255, 122, 61]], [100, [255, 61, 127]]];
    function utilColor(pct) {
        var p = Math.max(0, Math.min(100, +pct || 0));
        for (var i = 1; i < UTIL_STOPS.length; i++) {
            if (p <= UTIL_STOPS[i][0]) {
                var a = UTIL_STOPS[i - 1], b = UTIL_STOPS[i], t = (p - a[0]) / (b[0] - a[0]);
                var c = [0, 1, 2].map(function (k) { return Math.round(a[1][k] + (b[1][k] - a[1][k]) * t); });
                return '#' + c.map(function (v) { return (v < 16 ? '0' : '') + v.toString(16); }).join('');
            }
        }
        return '#ff3d7f';
    }
    // Dash travel in screen px per second: unhurried when idle, brisk when full.
    function flowSpeed(pct) { var p = Math.max(0, Math.min(100, +pct || 0)); return 10 + 70 * Math.pow(p / 100, 0.7); }

    function pctText(p) { return p < 1 && p > 0 ? '<1%' : Math.round(p) + '%'; }
    function minutesText(m) {
        if (m < 90) return m + ' min';
        var h = m / 60;
        return (h < 10 ? h.toFixed(1).replace(/\.0$/, '') : Math.round(h)) + ' h';
    }
    // "avg 34% in / 12% out over the last 31 min"
    function utilText(u) {
        if (!u || !u.ok) return '';
        return 'avg ' + pctText(u.inPct) + ' in / ' + pctText(u.outPct) + ' out over the last ' + minutesText(u.minutes);
    }
    var REASON_TEXT = {
        'down': 'Link is down',
        'one-crawl': 'Needs two crawls with interface counters',
        'no-counters': 'No interface counters in two crawls for this port',
        'reset': 'Counters restarted between the crawls (reboot or cleared)',
        'reset-or-wrap': 'Counters went down and the uptime is unknown',
        'implausible': 'Counter change does not fit the port speed',
        'no-time': 'No capture time on the crawls',
        'same-capture': 'The two crawls read the counters at the same time',
        'no-speed': 'Port speed not known',
        'no-ports': 'Port names not known for this link',
        'no-link': 'No link details',
    };
    function reasonText(reason) { return REASON_TEXT[reason] || 'No utilization'; }

    var LinkUtil = {
        TWO32: TWO32, TWO64: TWO64, UTIL_STOPS: UTIL_STOPS,
        counterDelta: counterDelta, uptimeFor: uptimeFor, counterReset: counterReset, portRate: portRate,
        rowsOf: rowsOf, memberPorts: memberPorts, crawlsUpTo: crawlsUpTo, deviceIndex: deviceIndex, samplePair: samplePair,
        ERROR_FIELDS: ERROR_FIELDS, errorDelta: errorDelta, errorGrowth: errorGrowth, uplinkPeak: uplinkPeak,
        endUtilization: endUtilization, linkUtilization: linkUtilization, combine: combine,
        utilColor: utilColor, flowSpeed: flowSpeed, utilText: utilText, minutesText: minutesText, reasonText: reasonText, isQuick: isQuick,
    };
    if (typeof module !== 'undefined' && module.exports) module.exports = LinkUtil;
    else if (typeof window !== 'undefined') window.LinkUtil = LinkUtil;
})();

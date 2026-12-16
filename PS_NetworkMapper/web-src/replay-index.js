// History replay, the pure half: the change reports (Network_Maps\ChangeReport_<time>[_quick].json, as
// changes.js loads them) and the loaded snapshots turned into a sorted event index, and the network's
// state at any past moment T rebuilt from it. No DOM, no network: it runs under Node in the test suite.
//
// How a past state is rebuilt
// ---------------------------
// Snapshots are not kept for every moment, so the state at T is "what was observed, plus or minus the
// events in between", per entity:
//   L ip|port      link state of a port           up / down       (both directions are reported)
//   E ip|port      error-disabled                 on / off        (only the onset is reported)
//   B ip|port      STP blocking                   on / off        (only the onset is reported)
//   A ip|cls|text  a chassis alarm                on / off        (only the onset is reported)
//   V ip|fpc       a virtual-chassis member gone  on / off        (only the onset is reported)
//   D ip           the device answers             ok / fail       (crawl: both; quick check: onset)
// Each entity gets a sorted list of observations:
//   - every report transition gives "before" just before the report's time and "after" at it, plus
//     "before" at the report's previous snapshot time (the report compares two snapshots, so the
//     change happened somewhere between them; it is shown at the report's time);
//   - every loaded snapshot (the newest one is the live state; older ones are anchors) gives the
//     entity's value at its scan time, for the devices it read (a device that did not answer gives
//     only D = fail: its ports in that snapshot are carried over, not observed).
// The value at T comes from the observations on either side of T:
//   - both sides agree -> that value;
//   - they disagree with no transition between them (a clear that reports never record, such as an
//     alarm going away, or a report that is missing) -> unknown;
//   - before the first observation -> the first observation's value only inside the "complete
//     coverage" window (from the oldest report on, where any change would have been reported), else
//     unknown;
//   - after the last observation -> the last value.
// A port, alarm or member of a device that did not answer at T is unknown at T (nothing read it).
//
// Complete coverage starts at the oldest loaded report's previous snapshot; later than that where
// reports are known to be missing: quick-check reports are kept to the newest 100, so with 100 loaded
// the older quick checks may have been pruned (coverage starts at the oldest kept one), and a report
// that could not be read starts it after itself.
//
// Every string reaches the page through textContent (replay.js); nothing here builds HTML.

(function () {
    'use strict';

    var QUICK_KEEP = 100;           // lib\QuickCheck.ps1 $script:MapperQuickReportKeep
    var UNKNOWN = '?';
    var SEV_RANK = { error: 3, warning: 2, info: 1, recovery: 1, change: 0 };

    function str(v) { return v === null || v === undefined ? '' : String(v); }
    function list(v) { return Array.isArray(v) ? v.filter(function (x) { return x !== null && x !== undefined; }) : (v === null || v === undefined ? [] : [v]); }
    function timeMs(v) {
        if (v === null || v === undefined || v === '') return null;
        if (typeof v === 'number') return isFinite(v) ? v : null;
        var ms = Date.parse(String(v));
        return isNaN(ms) ? null : ms;
    }
    function stripUnit(port) { return str(port).replace(/\.\d+$/, ''); }
    function known(v) {
        var s = str(v).trim();
        return s === '' || s === 'Unknown' || s === 'Unparsed' || s === 'None' ? '' : s;
    }
    function pairKey(a, b) { a = String(a); b = String(b); return a < b ? a + '|' + b : b + '|' + a; }
    function shortName(h) { var s = known(h); return s ? s.split('.')[0].toLowerCase() : ''; }

    // ---- Events ---------------------------------------------------------------------------------

    // links.changed / port state words -> the entities they set.
    function linkWord(s) {
        if (s === 'up' || s === 'stp-blocking') return 'up';
        if (s === 'down' || s === 'admin-down' || s === 'err-disabled') return 'down';
        return null;
    }

    function parseAlarm(message) {
        var m = /New chassis alarm \[([^\]]*)\]\s*(.*?)\.?$/.exec(str(message));
        return m ? { cls: m[1], text: m[2] } : { cls: '', text: str(message) };
    }
    function alarmKey(ip, cls, text) { return 'A ' + ip + '|' + str(cls).toLowerCase() + '|' + str(text).toLowerCase(); }

    // One display event: { ms, prevMs, report, mode, ip, device, port, code, severity, kind, text,
    // transitions: [{ key, before, after }] }. kind: 'down' (a problem starts), 'up' (a recovery),
    // 'warn', 'info'. text has no time in it; the feed puts the clock in front.
    function displayText(code, dev, port, p) {
        var on = port ? port + ' on ' + dev : dev;
        switch (code) {
            case 'port-down': return port + ' on ' + dev + ' went down';
            case 'uplink-down': return 'Uplink ' + port + ' on ' + dev + ' went down';
            case 'port-disabled': return port + ' on ' + dev + ' was disabled';
            case 'port-up': return (/^Uplink/.test(str(p && p.message)) ? 'Uplink ' : '') + port + ' on ' + dev + ' came back up';
            case 'err-disabled': return port + ' on ' + dev + ' was error-disabled';
            case 'stp-blocking': return 'STP started blocking ' + on;
            case 'vc-member-missing': { var f = /FPC (\S+)/.exec(str(p && p.message)); return dev + ': virtual-chassis member ' + (f ? 'FPC ' + f[1] + ' ' : '') + 'missing'; }
            case 'alarm-new': { var a = parseAlarm(p && p.message); return dev + ': new ' + (a.cls ? a.cls + ' ' : '') + 'alarm, ' + a.text; }
            case 'device-not-scanned': return dev + ' stopped answering the crawl';
            case 'quick-check-failed': return dev + ' did not answer the quick check';
            case 'device-missing': return dev + ' was not found by the crawl';
            case 'scan-ok': return dev + ' answers again';
            default: return (dev ? dev + ': ' : '') + str(p && p.message).replace(/\.$/, '');
        }
    }

    // The events of one report. ctx.ipOfName(name): a device's management IP from its host name (a link
    // change names its reporter by name only).
    function eventsOfReport(row, report, ctx) {
        var ms = timeMs(row && row.time);
        if (ms === null || !report || typeof report !== 'object') return [];
        var prev = report.previous && typeof report.previous === 'object' ? timeMs(report.previous.scanTimestamp) : null;
        if (prev !== null && prev >= ms) prev = null;
        var name = str(row.name), mode = row.mode === 'quick' || report.mode === 'quick' ? 'quick' : 'crawl';
        var prevQuick = /_quick\.json$/i.test(str(report.previous && report.previous.file));
        var out = [];
        var covered = {};   // ip|port already described by a problem
        function ev(code, severity, kind, ip, device, port, p, transitions) {
            var e = { ms: ms, prevMs: prev, report: name, mode: mode, ip: str(ip), device: str(device) || str(ip), port: str(port),
                code: code, severity: severity, kind: kind, text: '', transitions: transitions || [] };
            e.text = displayText(code, e.device || 'the network', e.port, p);
            out.push(e);
            return e;
        }
        list(report.problems).forEach(function (p) {
            var code = str(p.code), ip = str(p.ip), port = stripUnit(p.port), dev = str(p.device);
            var sev = SEV_RANK.hasOwnProperty(p.severity) ? str(p.severity) : 'info';
            var pk = ip + '|' + port, t = [];
            var kind = sev === 'error' ? 'down' : sev === 'warning' ? 'warn' : 'info';
            switch (code) {
                case 'port-down': case 'uplink-down': case 'port-disabled':
                    if (ip && port) t.push({ key: 'L ' + pk, before: 'up', after: 'down' });
                    kind = code === 'port-down' || code === 'port-disabled' ? (sev === 'error' ? 'down' : 'info') : 'down';
                    break;
                case 'port-up':
                    if (ip && port) {
                        t.push({ key: 'L ' + pk, before: 'down', after: 'up' });
                        // A port that is up is not error-disabled (and an err-disabled port is down).
                        t.push({ key: 'E ' + pk, before: null, after: 'off' });
                    }
                    sev = 'recovery'; kind = 'up';
                    break;
                case 'err-disabled':
                    if (ip && port) t.push({ key: 'E ' + pk, before: 'off', after: 'on' });
                    kind = 'down';
                    break;
                case 'stp-blocking':
                    if (ip && port) t.push({ key: 'B ' + pk, before: 'off', after: 'on' });
                    kind = 'warn';
                    break;
                case 'vc-member-missing': {
                    var f = /FPC (\S+)/.exec(str(p.message));
                    if (ip && f) t.push({ key: 'V ' + ip + '|' + f[1], before: 'off', after: 'on' });
                    kind = 'down';
                    break;
                }
                case 'alarm-new': {
                    var a = parseAlarm(p.message);
                    if (ip) t.push({ key: alarmKey(ip, a.cls, a.text), before: 'off', after: 'on' });
                    break;
                }
                case 'quick-check-failed':
                    if (ip) t.push({ key: 'D ' + ip, before: 'ok', after: 'fail' });
                    kind = 'down';
                    break;
                case 'device-not-scanned': case 'device-missing':
                    // A crawl's "it was Ok" is the previous snapshot's ScanStatus. A quick check carries
                    // that over unchanged, so after a quick check it is only a guess ("soft"): buildEvents
                    // drops it when a quick check had already found the switch not answering.
                    if (ip) t.push({ key: 'D ' + ip, before: 'ok', after: 'fail', soft: prevQuick });
                    kind = 'down';
                    break;
                default: break;
            }
            if (ip && port) covered[pk] = true;
            ev(code, sev, kind, ip, dev, port, p, t);
        });
        list(report.scanStatusChanges).forEach(function (s) {
            if (str(s.now) !== 'Ok' || str(s.before) === 'Ok' || !s.ip) return;
            ev('scan-ok', 'recovery', 'up', str(s.ip), str(s.name), '', s, [{ key: 'D ' + str(s.ip), before: 'fail', after: 'ok' }]);
        });
        // A link's state change seen by one end: the port's link, err-disabled and STP state before and
        // now. Usually a problem already says the same about the port; then only its entities are added.
        list(report.links && report.links.changed).forEach(function (l) {
            var ip = ctx && typeof ctx.ipOfName === 'function' ? str(ctx.ipOfName(str(l.seenBy))) : '';
            var port = stripUnit(l.port);
            if (!ip || !port) return;
            var b = str(l.before), n = str(l.now), pk = ip + '|' + port, t = [];
            var lb = linkWord(b), ln = linkWord(n);
            if (lb && ln && lb !== ln) t.push({ key: 'L ' + pk, before: lb, after: ln });
            if ((b === 'err-disabled') !== (n === 'err-disabled')) t.push({ key: 'E ' + pk, before: b === 'err-disabled' ? 'on' : 'off', after: n === 'err-disabled' ? 'on' : 'off' });
            if ((b === 'stp-blocking') !== (n === 'stp-blocking')) t.push({ key: 'B ' + pk, before: b === 'stp-blocking' ? 'on' : 'off', after: n === 'stp-blocking' ? 'on' : 'off' });
            if (!t.length) return;
            if (covered[pk]) {
                // Folded into the problem's event for the same port.
                var host = null;
                for (var i = 0; i < out.length; i++) if (out[i].ip === ip && out[i].port === port) { host = out[i]; break; }
                if (host) {
                    t.forEach(function (x) { if (!host.transitions.some(function (y) { return y.key === x.key; })) host.transitions.push(x); });
                    return;
                }
            }
            covered[pk] = true;
            var down = ln === 'down' || n === 'err-disabled', up = ln === 'up' && lb === 'down';
            var e = ev('link-changed', down ? 'warning' : up ? 'recovery' : 'warning', down ? 'down' : up ? 'up' : 'warn', ip, str(l.seenBy), port, null, t);
            e.text = port + ' on ' + e.device + ' (link to ' + str(l.b === l.seenBy ? l.a : l.b) + ') ' + (up ? 'came back up' : n === 'err-disabled' ? 'was error-disabled' : n === 'stp-blocking' ? 'is STP blocking' : down ? 'went down' : 'is ' + n);
        });
        return out;
    }

    // Every loaded report's events, oldest first, duplicates removed. A quick check and a crawl can
    // report the same change when their comparisons overlap (a crawl compared with an older snapshot
    // than the quick check that already reported it): the same transition of the same entity, twice in a
    // row, where the later report's previous snapshot is older than the earlier report, is one change,
    // kept at the earlier time. An event whose every transition was such a duplicate is dropped.
    // entries: [{ row, report }].
    function buildEvents(entries, ctx) {
        var all = [];
        (entries || []).forEach(function (e) { if (e && e.report) eventsOfReport(e.row, e.report, ctx).forEach(function (x) { all.push(x); }); });
        all.sort(eventOrder);
        var lastByKey = {};
        var kept = [];
        all.forEach(function (e) {
            if (!e.transitions.length) { kept.push(e); return; }
            var fresh = [];
            e.transitions.forEach(function (t) {
                var last = lastByKey[t.key];
                if (t.soft) { if (last && last.after !== t.before) t.before = null; delete t.soft; }
                var dup = last && last.after === t.after && (last.before === t.before || t.before === null || last.before === null)
                    && last.report !== e.report && (e.prevMs === null || e.prevMs < last.ms);
                if (dup) return;
                lastByKey[t.key] = { ms: e.ms, before: t.before, after: t.after, report: e.report };
                fresh.push(t);
            });
            if (!fresh.length) return;
            e.transitions = fresh;
            kept.push(e);
        });
        return kept;
    }

    // Time, then crawl before quick at the same second, then severity, device, port: a stable order.
    function eventOrder(a, b) {
        return a.ms - b.ms || (a.report < b.report ? -1 : a.report > b.report ? 1 : 0)
            || (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0)
            || (a.device < b.device ? -1 : a.device > b.device ? 1 : 0) || (a.port < b.port ? -1 : a.port > b.port ? 1 : 0)
            || (a.code < b.code ? -1 : a.code > b.code ? 1 : 0);
    }

    // ---- Snapshots ------------------------------------------------------------------------------

    function nodeOk(node, quick) {
        if (!node) return null;
        if (quick) {
            var q = str(node.QuickCheckStatus);
            if (q === 'Ok') return true;
            if (!q || q === 'NotChecked') return null;   // not read by this check: nothing observed
            return false;
        }
        return str(node.ScanStatus) === 'Ok';
    }

    function ifaceMap(node) {
        var m = {};
        list(node && node.Interfaces).forEach(function (i) { var p = str(i && i.Port); if (p && !m.hasOwnProperty(p)) m[p] = i; });
        return m;
    }
    function errDisabled(i) {
        return ['BpduError', 'LoopDetectPduError', 'EthernetSwitchingError'].some(function (f) { return !!known(i && i[f]); });
    }

    // The value of one entity (its kind and the part after the IP) as a device node shows it, or null.
    function observe(kind, rest, node, ifaces) {
        if (kind === 'L' || kind === 'E' || kind === 'B') {
            var i = ifaces[rest] || ifaces[rest + '.0'];
            if (!i) return null;
            if (kind === 'E') return errDisabled(i) ? 'on' : 'off';
            var link = str(i.Link), admin = str(i.Admin);
            if (kind === 'B') return str(i.STP) === 'BLK' && link === 'up' ? 'on' : (link ? 'off' : null);
            if (admin === 'down' || link === 'down') return 'down';
            return link === 'up' ? 'up' : null;
        }
        if (kind === 'V') {
            var members = list(node.StackMembers);
            if (!members.length) return null;
            var m = members.filter(function (x) { return str(x && x.FPC) === rest; })[0];
            return m && str(m.Status) === 'Prsnt' ? 'off' : 'on';
        }
        if (kind === 'A') {
            var bar = rest.indexOf('|');
            var cls = rest.slice(0, bar), text = rest.slice(bar + 1);
            return list(node.Alarms).some(function (a) { return str(a && a.Class).toLowerCase() === cls && str(a && a.Description).toLowerCase() === text; }) ? 'on' : 'off';
        }
        return null;
    }

    function splitKey(key) {
        var kind = key.charAt(0), body = key.slice(2), bar = body.indexOf('|');
        return { kind: kind, ip: bar === -1 ? body : body.slice(0, bar), rest: bar === -1 ? '' : body.slice(bar + 1) };
    }

    // Every link of a topology to the ports at its ends: pairKey(ipA, ipB) -> [{ ip, port }], with an
    // aggregated bundle's members and a member's bundle, so a bundle that went down takes its links down.
    function linkPorts(topology) {
        var devices = list(topology).filter(function (d) { return d && d.DeviceIP; });
        var byIp = {};
        devices.forEach(function (d) { byIp[String(d.DeviceIP)] = d; });
        var bundle = {};   // ip -> { port -> [related ports] }
        function related(ip, port) {
            if (!bundle[ip]) {
                var m = {};
                list(byIp[ip] && byIp[ip].Interfaces).forEach(function (i) {
                    var p = str(i && i.Port); if (!p) return;
                    var b = known(i.Bundle);
                    if (b) { (m[p] = m[p] || []).push(b); }
                    list(i.BundleMembers).forEach(function (mem) { (m[p] = m[p] || []).push(str(mem)); });
                });
                bundle[ip] = m;
            }
            return bundle[ip][port] || [];
        }
        var out = new Map();
        function add(key, ip, port) {
            port = stripUnit(port);
            if (!ip || !known(port)) return;
            var arr = out.get(key);
            if (!arr) { arr = []; out.set(key, arr); }
            [port].concat(related(ip, port)).forEach(function (p) {
                if (!arr.some(function (x) { return x.ip === ip && x.port === p; })) arr.push({ ip: ip, port: p });
            });
        }
        devices.forEach(function (d) {
            var ip = String(d.DeviceIP);
            list(d.Neighbors).forEach(function (n) {
                var peer = known(n && n.ManagementIP);
                if (!peer || peer === '0.0.0.0') return;
                var key = pairKey(ip, peer);
                add(key, ip, n.LocalPort);
                if (byIp[peer]) add(key, peer, n.RemotePort);
            });
        });
        return out;
    }

    // ---- The index ------------------------------------------------------------------------------

    function lowerBound(arr, ms) {   // first index with arr[i].ms > ms
        var lo = 0, hi = arr.length;
        while (lo < hi) { var mid = (lo + hi) >> 1; if (arr[mid].ms <= ms) lo = mid + 1; else hi = mid; }
        return lo;
    }
    function upperIndex(times, ms) {   // first index with times[i] > ms
        var lo = 0, hi = times.length;
        while (lo < hi) { var mid = (lo + hi) >> 1; if (times[mid] <= ms) lo = mid + 1; else hi = mid; }
        return lo;
    }

    // opts: {
    //   entries: [{ row, report }]      the change reports (changes.js state), any order
    //   snapshots: [{ scanTimestamp, crawlInfo, topology }]   the loaded snapshots; the newest is live
    //   topology: the topology drawn (the active snapshot's), for its links and devices
    //   quickKeep: QUICK_KEEP by default
    // }
    function buildIndex(opts) {
        var o = opts || {};
        var t0 = Date.now();
        var topology = list(o.topology);
        var snapshots = list(o.snapshots).map(function (s) { return { ms: timeMs(s.scanTimestamp), quick: !!(s.crawlInfo && s.crawlInfo.Mode === 'quick'), topology: list(s.topology) }; })
            .filter(function (s) { return s.ms !== null; }).sort(function (a, b) { return a.ms - b.ms; });

        // Names to IPs: the drawn topology first, then every snapshot and every report problem.
        var nameIp = {};
        function learn(name, ip) { var k = shortName(name); if (k && ip && !nameIp.hasOwnProperty(k)) nameIp[k] = String(ip); }
        topology.forEach(function (d) { learn(d.Hostname, d.DeviceIP); });
        snapshots.forEach(function (s) { s.topology.forEach(function (d) { learn(d && d.Hostname, d && d.DeviceIP); }); });
        (o.entries || []).forEach(function (e) { if (e && e.report) list(e.report.problems).forEach(function (p) { learn(p.device, p.ip); }); });
        var ctx = { ipOfName: function (n) { return nameIp[shortName(n)] || ''; } };

        var events = buildEvents(o.entries, ctx);
        var times = events.map(function (e) { return e.ms; });

        // Coverage: see the header.
        var reports = (o.entries || []).filter(function (e) { return e && e.row; }).map(function (e) {
            var ms = timeMs(e.row.time);
            var prev = e.report && e.report.previous ? timeMs(e.report.previous.scanTimestamp) : null;
            return { ms: ms, prev: prev !== null && ms !== null && prev < ms ? prev : null, mode: e.row.mode === 'quick' ? 'quick' : 'crawl', ok: !!e.report, firstRun: !!(e.report && e.report.firstRun) };
        }).filter(function (r) { return r.ms !== null; }).sort(function (a, b) { return a.ms - b.ms; });
        var coverageStart = Infinity;
        if (reports.length) {
            var oldest = reports[0];
            coverageStart = oldest.firstRun || oldest.prev === null ? oldest.ms : oldest.prev;
            var quick = reports.filter(function (r) { return r.mode === 'quick'; });
            if (quick.length >= (o.quickKeep || QUICK_KEEP)) coverageStart = Math.max(coverageStart, quick[0].prev === null ? quick[0].ms : quick[0].prev);
            reports.forEach(function (r) { if (!r.ok) coverageStart = Math.max(coverageStart, r.ms); });
        }

        // Entities: everything a report touched, the ports of every drawn link, every drawn device.
        var obs = new Map();   // key -> [{ ms, v }]
        function ent(key) { var a = obs.get(key); if (!a) { a = []; obs.set(key, a); } return a; }
        var uplinkPorts = new Set();
        var links = linkPorts(topology);
        links.forEach(function (ports) { ports.forEach(function (p) { ent('L ' + p.ip + '|' + p.port); ent('E ' + p.ip + '|' + p.port); uplinkPorts.add(p.ip + '|' + p.port); }); });
        topology.forEach(function (d) { if (d && d.DeviceIP) ent('D ' + d.DeviceIP); });
        events.forEach(function (e) {
            if (e.code === 'uplink-down' || /^Uplink /.test(e.text)) uplinkPorts.add(e.ip + '|' + e.port);
            e.transitions.forEach(function (t) {
                var a = ent(t.key);
                if (t.before !== null) {
                    if (e.prevMs !== null) a.push({ ms: e.prevMs, v: t.before });
                    a.push({ ms: e.ms - 0.5, v: t.before });
                }
                a.push({ ms: e.ms, v: t.after });
                var parts = splitKey(t.key);
                if (parts.kind !== 'D') ent('D ' + parts.ip);
            });
        });

        // Snapshot observations, for the entities above only.
        var byDevice = {};   // ip -> [{ kind, rest, key }]
        obs.forEach(function (_, key) {
            var p = splitKey(key);
            (byDevice[p.ip] = byDevice[p.ip] || []).push({ kind: p.kind, rest: p.rest, key: key });
        });
        snapshots.forEach(function (s) {
            s.topology.forEach(function (node) {
                if (!node || !node.DeviceIP) return;
                var ip = String(node.DeviceIP), wanted = byDevice[ip];
                if (!wanted) return;
                var ok = nodeOk(node, s.quick);
                if (ok === null) return;
                var dKey = 'D ' + ip;
                if (obs.has(dKey)) obs.get(dKey).push({ ms: s.ms, v: ok ? 'ok' : 'fail' });
                if (!ok) return;
                var ifaces = null;
                wanted.forEach(function (w) {
                    if (w.kind === 'D') return;
                    if (!ifaces && (w.kind === 'L' || w.kind === 'E' || w.kind === 'B')) ifaces = ifaceMap(node);
                    var v = observe(w.kind, w.rest, node, ifaces || {});
                    if (v !== null) obs.get(w.key).push({ ms: s.ms, v: v });
                });
            });
        });

        var boundarySet = new Set();
        obs.forEach(function (a) {
            a.sort(function (x, y) { return x.ms - y.ms; });
            a.forEach(function (x) { boundarySet.add(x.ms); });
        });
        var boundaries = Array.from(boundarySet).sort(function (a, b) { return a - b; });

        var meta = new Map();      // key -> its parts, parsed once
        obs.forEach(function (_, key) { meta.set(key, splitKey(key)); });
        var devices = new Map();   // ip -> { name, keys: [entity keys of that device] }
        topology.forEach(function (d) { if (d && d.DeviceIP) devices.set(String(d.DeviceIP), { name: known(d.Hostname) || String(d.DeviceIP), keys: [] }); });
        obs.forEach(function (_, key) {
            var p = meta.get(key);
            var d = devices.get(p.ip);
            if (!d) { d = { name: p.ip, keys: [] }; devices.set(p.ip, d); }
            if (p.kind !== 'D') d.keys.push(key);
        });

        return {
            events: events, times: times, obs: obs, meta: meta, links: links, devices: devices, uplinkPorts: uplinkPorts,
            coverageStart: coverageStart, boundaries: boundaries,
            liveMs: snapshots.length ? snapshots[snapshots.length - 1].ms : null,
            firstMs: events.length ? events[0].ms : null, lastMs: events.length ? events[events.length - 1].ms : null,
            buildMs: Date.now() - t0,
        };
    }

    // ---- State at T ---------------------------------------------------------------------------

    function valueAt(index, key, T) {
        var a = index.obs.get(key);
        if (!a || !a.length) return UNKNOWN;
        var i = lowerBound(a, T) - 1;
        var prev = i >= 0 ? a[i] : null, next = i + 1 < a.length ? a[i + 1] : null;
        if (prev && next) return prev.v === next.v || prev.ms === T ? prev.v : UNKNOWN;
        if (prev) return prev.v;
        return T >= index.coverageStart ? next.v : UNKNOWN;
    }

    // The value with its device's reachability applied: nothing read a port of a device that did not answer.
    function entityAt(index, key, T) {
        var p = splitKey(key);
        if (p.kind === 'D') return valueAt(index, key, T);
        var d = valueAt(index, 'D ' + p.ip, T);
        if (d !== 'ok') return UNKNOWN;
        return valueAt(index, key, T);
    }

    // The segment of T between two observation times: the state is the same anywhere inside one, so a
    // scrub only recomputes when it crosses a boundary (or the coverage start).
    function segmentOf(index, T) {
        return upperIndex(index.boundaries, T) * 2 + (T >= index.coverageStart ? 1 : 0);
    }

    // The frame for time T: { T, seg, devices: Map ip -> { health: 'ok'|'error'|'warning'|'unknown',
    // why: [text] }, ports: Map 'ip|port' -> { link, err, blk } }. linkState(frame, pairKey) reads links.
    function frameAt(index, T) {
        var devices = new Map();
        var cache = new Map();
        // entityAt, with each device's reachability looked up once per frame.
        function at(key) {
            var v = cache.get(key);
            if (v !== undefined) return v;
            var p = index.meta.get(key) || splitKey(key);
            if (p.kind === 'D') v = valueAt(index, key, T);
            else v = at('D ' + p.ip) === 'ok' ? valueAt(index, key, T) : UNKNOWN;
            cache.set(key, v);
            return v;
        }
        index.devices.forEach(function (d, ip) {
            var dv = at('D ' + ip);
            var health = 'ok', why = [];
            if (dv === 'fail') { health = 'error'; why.push('not answering'); }
            else if (dv === UNKNOWN) { health = 'unknown'; }
            else {
                d.keys.forEach(function (key) {
                    var v = at(key);
                    if (v === UNKNOWN) return;
                    var p = index.meta.get(key);
                    if (p.kind === 'E' && v === 'on') { health = 'error'; why.push(p.rest + ' error-disabled'); }
                    else if (p.kind === 'L' && v === 'down' && index.uplinkPorts.has(ip + '|' + p.rest)) { health = 'error'; why.push('uplink ' + p.rest + ' down'); }
                    else if (p.kind === 'V' && v === 'on') { health = 'error'; why.push('member FPC ' + p.rest + ' missing'); }
                    else if (p.kind === 'A' && v === 'on') {
                        var major = p.rest.indexOf('major|') === 0;
                        if (major) health = 'error'; else if (health === 'ok') health = 'warning';
                        why.push((major ? 'major' : 'minor') + ' alarm');
                    } else if (p.kind === 'B' && v === 'on') { if (health === 'ok') health = 'warning'; why.push(p.rest + ' STP blocking'); }
                });
            }
            devices.set(ip, { health: health, why: why });
        });
        return { T: T, seg: segmentOf(index, T), devices: devices, at: at, index: index };
    }

    // 'down' | 'degraded' | 'blocked' | 'up' | 'unknown' for one link (pairKey of its two IPs), or null
    // when the drawn topology has no such link. A member of an aggregated bundle that is down while its
    // bundle is up is a degraded link, not a down one.
    var BUNDLE_RE = /^ae\d+$/;
    function linkState(frame, key) {
        var ports = frame.index.links.get(key);
        if (!ports) return null;
        var bundleUp = {};
        ports.forEach(function (p) { if (BUNDLE_RE.test(p.port) && frame.at('L ' + p.ip + '|' + p.port) === 'up') bundleUp[p.ip] = true; });
        var down = false, degraded = false, blk = false, up = false;
        ports.forEach(function (p) {
            var pk = p.ip + '|' + p.port;
            var l = frame.at('L ' + pk), e = frame.at('E ' + pk);
            if (l === 'down' || e === 'on') { if (bundleUp[p.ip] && !BUNDLE_RE.test(p.port)) degraded = true; else down = true; }
            else if (l === 'up') { up = true; if (frame.index.obs.has('B ' + pk) && frame.at('B ' + pk) === 'on') blk = true; }
        });
        return down ? 'down' : blk ? 'blocked' : degraded ? 'degraded' : up ? 'up' : 'unknown';
    }

    // The worst state of several links drawn as one line (a bundle between two groups of racks).
    function worstLinkState(frame, keys) {
        var seen = { down: false, blocked: false, degraded: false, up: false };
        var any = false;
        (keys || []).forEach(function (k) { var s = linkState(frame, k); if (s) { any = true; if (s !== 'unknown') seen[s] = true; } });
        if (!any) return null;
        return seen.down ? 'down' : seen.blocked ? 'blocked' : seen.degraded ? 'degraded' : seen.up ? 'up' : 'unknown';
    }

    // ---- Event lookups --------------------------------------------------------------------------

    // Events in (fromMs, toMs], oldest first.
    function eventsBetween(index, fromMs, toMs) {
        if (!(toMs > fromMs)) return [];
        return index.events.slice(upperIndex(index.times, fromMs), upperIndex(index.times, toMs));
    }
    // The newest `n` events at or before T, newest first.
    function recentEvents(index, T, n) {
        var end = upperIndex(index.times, T);
        return index.events.slice(Math.max(0, end - (n || 6)), end).reverse();
    }
    // The first event after T, or the last one before it (the newest at or before T - 1 ms).
    function nextEventMs(index, T) { var i = upperIndex(index.times, T); return i < index.times.length ? index.times[i] : null; }
    function prevEventMs(index, T) {
        var lo = 0, hi = index.times.length;   // first index with times[i] >= T
        while (lo < hi) { var mid = (lo + hi) >> 1; if (index.times[mid] < T) lo = mid + 1; else hi = mid; }
        return lo > 0 ? index.times[lo - 1] : null;
    }

    var api = {
        QUICK_KEEP: QUICK_KEEP, UNKNOWN: UNKNOWN,
        timeMs: timeMs, pairKey: pairKey, eventsOfReport: eventsOfReport, buildEvents: buildEvents, linkPorts: linkPorts,
        buildIndex: buildIndex, valueAt: valueAt, entityAt: entityAt, segmentOf: segmentOf, frameAt: frameAt,
        linkState: linkState, worstLinkState: worstLinkState,
        eventsBetween: eventsBetween, recentEvents: recentEvents, nextEventMs: nextEventMs, prevEventMs: prevEventMs,
    };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    else if (typeof window !== 'undefined') window.ReplayIndex = api;
})();

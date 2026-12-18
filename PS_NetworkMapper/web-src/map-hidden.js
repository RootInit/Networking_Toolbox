// Devices hidden from the physical map: settings.hiddenDevices in Configuration.json, one list shared by
// every user (the map is a shared NOC view). Hidden devices are still crawled, quick-checked, diagnosed,
// searched and shown in the Diagram and the tables; only the Map leaves them out, unless an entry also
// says "Also hide in Diagram".
//
// An entry hides one device or is a rule:
//   { kind: 'serial', value: 'JN1234AB', name: 'uw-lab-sw1', note, by, at, diagram }   one device
//   { kind: 'ip',     value: '10.4.1.7', name: 'uw-lab-sw1', ... }                   one device without a serial
//   { kind: 'hostname', value: 'lab-*' }        hostname glob (* and ?), any case
//   { kind: 'model',    value: 'EX2300-*' }     model glob, against every member of a stack
//   { kind: 'range',    value: '10.4.9.0/24' }  CIDR, or a range '10.4.9.10-10.4.9.40'
// A device is keyed by its chassis serial (the master's, as the saved map locations are), so it stays
// hidden through a re-address and a rename; it matches any member's serial, so a master switchover in
// a virtual chassis does not bring it back. Only a device with no serial is keyed by its IP. A stack is
// always one device: hiding it hides every member, and no member can be hidden alone. `by` and `at`
// are stamped by the server, which also writes one audit line per hide, unhide and edit.
//
// For every map module (racks, clusters, labels, replay, heatmaps, halos, blast radius, wall mode,
// overlays): ask window.MapHidden.isHidden(deviceOrIp) or window.MapHidden.filterDevices(list) - never
// read the setting yourself. Both take a snapshot device record, a {ip} marker entry or an IP string.
//
// The pure part (matching, validation, the change/undo algebra, the 409 merge-retry) has no DOM and is
// what node:test exercises; the DOM part below it is idle without a document.
(function () {
    'use strict';

    var KINDS = ['serial', 'ip', 'hostname', 'model', 'range'];
    var KIND_LABELS = { serial: 'Serial', ip: 'IP address', hostname: 'Hostname glob', model: 'Model glob', range: 'IP range / CIDR' };
    var MAX_ENTRIES = 500;
    var MAX_NOTE = 200;
    var MAX_NAME = 128;

    function asArray(val) {
        if (Array.isArray(val)) return val.filter(function (item) { return item !== null && item !== undefined; });
        if (val === null || val === undefined) return [];
        return [val];
    }

    // ---- IPv4 ----
    function ipToInt(text) {
        var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(text === undefined || text === null ? '' : text).trim());
        if (!m) return null;
        var n = 0;
        for (var i = 1; i <= 4; i++) {
            var o = parseInt(m[i], 10);
            if (o > 255) return null;
            n = n * 256 + o;
        }
        return n;
    }
    function intToIp(n) {
        return [Math.floor(n / 16777216) % 256, Math.floor(n / 65536) % 256, Math.floor(n / 256) % 256, n % 256].join('.');
    }
    // '10.4.9.0/24' or '10.4.9.10-10.4.9.40' -> { lo, hi } (inclusive), or null.
    function parseRange(text) {
        var s = String(text === undefined || text === null ? '' : text).trim();
        var cidr = /^([0-9.]+)\/(\d{1,2})$/.exec(s);
        if (cidr) {
            var base = ipToInt(cidr[1]), bits = parseInt(cidr[2], 10);
            if (base === null || bits > 32) return null;
            var size = Math.pow(2, 32 - bits);
            var lo = Math.floor(base / size) * size;
            return { lo: lo, hi: lo + size - 1, bits: bits };
        }
        var dash = /^([0-9.]+)\s*-\s*([0-9.]+)$/.exec(s);
        if (dash) {
            var a = ipToInt(dash[1]), b = ipToInt(dash[2]);
            if (a === null || b === null || a > b) return null;
            return { lo: a, hi: b, bits: null };
        }
        return null;
    }

    // '*' any run, '?' one character; everything else literal; whole string, any case.
    function globToRegExp(glob) {
        var src = String(glob).replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
        return new RegExp('^' + src + '$', 'i');
    }

    // { ok, value (normalized), error } for a rule or device key typed by hand. The server checks the same.
    function validateRule(kind, value) {
        var v = String(value === undefined || value === null ? '' : value).trim();
        if (KINDS.indexOf(kind) === -1) return { ok: false, error: 'Choose what the rule matches: serial, IP address, hostname, model or IP range.' };
        if (!v) return { ok: false, error: 'Type what to match.' };
        if (kind === 'serial') {
            if (!/^[A-Za-z0-9][A-Za-z0-9._\/-]{0,63}$/.test(v)) return { ok: false, error: 'A serial number has letters, digits, ".", "_", "/" or "-" (at most 64 characters).' };
            return { ok: true, value: v };
        }
        if (kind === 'ip') {
            if (ipToInt(v) === null) return { ok: false, error: "'" + v + "' is not an IPv4 address (four numbers from 0 to 255, such as 10.4.1.7)." };
            return { ok: true, value: intToIp(ipToInt(v)) };
        }
        if (kind === 'hostname' || kind === 'model') {
            var re = kind === 'hostname' ? /^[A-Za-z0-9._*?-]{1,128}$/ : /^[A-Za-z0-9._*?+\/-]{1,64}$/;
            if (!re.test(v)) {
                return { ok: false, error: kind === 'hostname'
                    ? 'A hostname glob has letters, digits, ".", "_", "-" and the wildcards * and ? (at most 128 characters).'
                    : 'A model glob has letters, digits, ".", "_", "+", "/", "-" and the wildcards * and ? (at most 64 characters).' };
            }
            if (/^[*?.]*$/.test(v)) return { ok: false, error: "'" + v + "' would hide every device. Add some letters or digits, such as lab-*." };
            return { ok: true, value: v };
        }
        // range
        var r = parseRange(v);
        if (!r) return { ok: false, error: "'" + v + "' is not an IPv4 range. Write a CIDR such as 10.4.9.0/24, or two addresses such as 10.4.9.10-10.4.9.40." };
        if (r.bits !== null && r.bits < 8) return { ok: false, error: 'A CIDR wider than /8 would hide most of the network. Use /8 or longer.' };
        return { ok: true, value: r.bits !== null ? intToIp(r.lo) + '/' + r.bits : intToIp(r.lo) + '-' + intToIp(r.hi) };
    }

    // The identifiers a rule can match, read from a snapshot device record.
    function deviceKeys(device) {
        var d = device || {};
        var members = asArray(d.StackMembers);
        var serials = [], models = [], master = null;
        members.forEach(function (m) {
            if (!m) return;
            if (m.Serial) {
                serials.push(String(m.Serial));
                if (master === null && (m.Role === 'Standalone' || m.Role === 'Master')) master = String(m.Serial);
            }
            if (m.Model) models.push(String(m.Model));
        });
        if (d.Model) models.push(String(d.Model));
        var hostname = d.Hostname && d.Hostname !== 'Unknown' ? String(d.Hostname) : null;
        var ip = d.DeviceIP !== undefined && d.DeviceIP !== null ? String(d.DeviceIP) : (d.ip !== undefined && d.ip !== null ? String(d.ip) : null);
        return { ip: ip, serials: serials, master: master, hostname: hostname, models: models, name: hostname || ip || '' };
    }

    function entryKey(entry) { return entry ? String(entry.kind) + ':' + String(entry.value).toLowerCase() : ''; }
    function isDeviceEntry(entry) { return !!entry && (entry.kind === 'serial' || entry.kind === 'ip'); }

    // The entry that hides this one device: by its master serial, or by IP when it has none.
    function entryForDevice(device, opts) {
        var o = opts || {};
        var k = deviceKeys(device);
        var serial = k.master || k.serials[0] || null;
        return {
            kind: serial ? 'serial' : 'ip', value: serial || k.ip, name: (k.name || '').slice(0, MAX_NAME),
            note: String(o.note || '').slice(0, MAX_NOTE), by: o.by || '', at: o.at || '', diagram: !!o.diagram,
        };
    }

    // A matcher for a list of entries: { match(keys) -> entry | null }.
    function compile(entries) {
        var serials = new Map(), ips = new Map(), globs = [], ranges = [];
        asArray(entries).forEach(function (e) {
            if (!e || typeof e !== 'object') return;
            var v = String(e.value === undefined || e.value === null ? '' : e.value);
            if (e.kind === 'serial') { if (!serials.has(v.toLowerCase())) serials.set(v.toLowerCase(), e); }
            else if (e.kind === 'ip') { if (!ips.has(v)) ips.set(v, e); }
            else if (e.kind === 'hostname' || e.kind === 'model') { if (v) globs.push({ kind: e.kind, re: globToRegExp(v), entry: e }); }
            else if (e.kind === 'range') { var r = parseRange(v); if (r) ranges.push({ lo: r.lo, hi: r.hi, entry: e }); }
        });
        return {
            size: serials.size + ips.size + globs.length + ranges.length,
            match: function (k) {
                var i;
                for (i = 0; i < k.serials.length; i++) { var s = serials.get(k.serials[i].toLowerCase()); if (s) return s; }
                if (k.ip && ips.has(k.ip)) return ips.get(k.ip);
                for (i = 0; i < globs.length; i++) {
                    var g = globs[i];
                    if (g.kind === 'hostname' && k.hostname && g.re.test(k.hostname)) return g.entry;
                    if (g.kind === 'model' && k.models.some(function (m) { return g.re.test(m); })) return g.entry;
                }
                if (ranges.length && k.ip) {
                    var n = ipToInt(k.ip);
                    if (n !== null) for (i = 0; i < ranges.length; i++) if (n >= ranges[i].lo && n <= ranges[i].hi) return ranges[i].entry;
                }
                return null;
            },
        };
    }
    function entryMatches(entry, device) { return !!compile([entry]).match(deviceKeys(device)); }
    function matchingDevices(entry, devices) {
        var m = compile([entry]);
        return asArray(devices).filter(function (d) { return d && d.DeviceIP && m.match(deviceKeys(d)); });
    }

    // ---- changes: what one click does to the list, and its undo ----
    // { op: 'add', entries } | { op: 'remove', keys } | { op: 'edit', key, patch: { note?, diagram? } }
    // apply() returns { entries, applied } where applied is the change as it took effect on THIS list
    // (an add of something already hidden adds nothing) - what the undo inverts, and what a 409 retry
    // re-applies onto the list someone else just saved.
    function applyChange(list, change) {
        var entries = asArray(list).slice();
        var keys = new Set(entries.map(entryKey));
        if (change.op === 'add') {
            var added = [];
            asArray(change.entries).forEach(function (e) {
                var k = entryKey(e);
                if (keys.has(k)) return;
                keys.add(k);
                entries.push(e);
                added.push(e);
            });
            return { entries: entries, applied: { op: 'add', entries: added } };
        }
        if (change.op === 'remove') {
            var drop = new Set(asArray(change.keys).map(function (k) { return String(k).toLowerCase(); }));
            var removed = entries.filter(function (e) { return drop.has(entryKey(e)); });
            return { entries: entries.filter(function (e) { return !drop.has(entryKey(e)); }), applied: { op: 'remove', keys: removed.map(entryKey), removed: removed } };
        }
        if (change.op === 'edit') {
            var key = String(change.key).toLowerCase();
            var before = null;
            entries = entries.map(function (e) {
                if (entryKey(e) !== key) return e;
                before = e;
                return Object.assign({}, e, change.patch);
            });
            if (!before) return { entries: entries, applied: null, missing: true };
            var prior = {};
            Object.keys(change.patch || {}).forEach(function (f) { prior[f] = before[f]; });
            return { entries: entries, applied: { op: 'edit', key: key, patch: change.patch, prior: prior } };
        }
        return { entries: entries, applied: null };
    }
    function invertChange(applied) {
        if (!applied) return null;
        if (applied.op === 'add') return { op: 'remove', keys: applied.entries.map(entryKey) };
        if (applied.op === 'remove') return { op: 'add', entries: applied.removed || [] };
        if (applied.op === 'edit') return { op: 'edit', key: applied.key, patch: applied.prior };
        return null;
    }
    function changeIsEmpty(applied) {
        if (!applied) return true;
        if (applied.op === 'add') return applied.entries.length === 0;
        if (applied.op === 'remove') return applied.keys.length === 0;
        return false;
    }

    // ---- saving: the normal save path (POST /api/save-config with If-Match), merged on 409 ----
    // deps: {
    //   fetch(url, init),
    //   current() -> { devices, credentials, settings, version }   the SAVED configuration this tab holds
    //   reload() -> Promise                                         fetch Configuration.json again (after a 409)
    //   commit(entries, version)                                    take the saved list and its new version
    // }
    // The change is applied to the saved list and sent. A 409 means someone saved in between: reload,
    // apply the same change to THEIR list, and send that once more. Anything else (or a second 409) is
    // reported. Resolves { ok, entries, applied, retried, status, error }.
    async function persistChange(deps, change) {
        var retried = false;
        for (var attempt = 0; attempt < 2; attempt++) {
            var cur = deps.current();
            var settings = Object.assign({}, cur.settings || {});
            var res = applyChange(settings.hiddenDevices, change);
            if (res.missing) return { ok: false, retried: retried, error: 'That entry is no longer in the hidden list (someone else removed it).' };
            if (res.entries.length > MAX_ENTRIES) return { ok: false, retried: retried, error: 'The hidden list holds at most ' + MAX_ENTRIES + ' entries. Use a rule (hostname, model or IP range) instead.' };
            settings.hiddenDevices = res.entries;
            var resp;
            try {
                resp = await deps.fetch('/api/save-config', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'If-Match': cur.version || '"empty"' },
                    body: JSON.stringify({ devices: cur.devices || [], credentials: cur.credentials || null, settings: settings }),
                });
            } catch (e) {
                return { ok: false, retried: retried, error: 'Could not reach the server to save (' + (e && e.message ? e.message : e) + ').' };
            }
            if (resp.status === 409 && attempt === 0) {
                retried = true;
                await deps.reload();
                continue;
            }
            var body = null;
            try { body = await resp.json(); } catch (e) { body = null; }
            if (!resp.ok) {
                var why = body && body.error ? String(body.error) : 'HTTP ' + resp.status;
                if (resp.status === 409) why = 'Someone else changed the settings twice while this was saving. ' + why;
                return { ok: false, retried: retried, status: resp.status, error: why };
            }
            var saved = body && Array.isArray(body.hiddenDevices) ? body.hiddenDevices : res.entries;
            var version = (resp.headers && typeof resp.headers.get === 'function' ? resp.headers.get('ETag') : null) || (body && body.version) || null;
            deps.commit(saved, version);
            return { ok: true, entries: saved, applied: res.applied, retried: retried, status: resp.status };
        }
        return { ok: false, retried: retried, error: 'The save did not go through.' };
    }

    function describeEntry(entry) {
        if (!entry) return '';
        if (entry.kind === 'serial') return 'serial ' + entry.value;
        if (entry.kind === 'ip') return 'IP ' + entry.value;
        if (entry.kind === 'hostname') return 'hostname ' + entry.value;
        if (entry.kind === 'model') return 'model ' + entry.value;
        return 'IP range ' + entry.value;
    }

    // ---- the live list: entries from the loaded settings, compiled once per list ----
    var resolveDevice = function () { return null; };   // ip -> snapshot device record (set below in the browser)
    var listSource = function () { return []; };        // -> settings.hiddenDevices as loaded
    var compiled = { list: null, matcher: compile([]), cache: new WeakMap() };
    function matcher() {
        var list = listSource();
        if (list !== compiled.list) compiled = { list: list, matcher: compile(list), cache: new WeakMap() };
        return compiled;
    }
    function toDevice(x) {
        if (x === null || x === undefined) return null;
        if (typeof x === 'string' || typeof x === 'number') return resolveDevice(String(x)) || { DeviceIP: String(x) };
        if (x.DeviceIP !== undefined) return x;
        if (x.ip !== undefined) return resolveDevice(String(x.ip)) || { DeviceIP: String(x.ip), Hostname: x.hostname };
        return null;
    }
    // The entry hiding this device, or null.
    function hiddenBy(x) {
        var c = matcher();
        if (!c.matcher.size) return null;
        var d = toDevice(x);
        if (!d) return null;
        if (c.cache.has(d)) return c.cache.get(d);
        var e = c.matcher.match(deviceKeys(d));
        c.cache.set(d, e);
        return e;
    }
    function isHidden(x) { return !!hiddenBy(x); }
    function isHiddenInDiagram(x) { var e = hiddenBy(x); return !!(e && e.diagram); }
    function filterDevices(list) { return asArray(list).filter(function (x) { return !isHidden(x); }); }
    function hiddenIps(devices) {
        var out = new Set();
        asArray(devices).forEach(function (d) { if (d && d.DeviceIP && isHidden(d)) out.add(String(d.DeviceIP)); });
        return out;
    }
    function diagramHiddenIps(devices) {
        var out = new Set();
        asArray(devices).forEach(function (d) { if (d && d.DeviceIP && isHiddenInDiagram(d)) out.add(String(d.DeviceIP)); });
        return out;
    }

    // One row per entry for the Settings list: what it is, which loaded devices it matches.
    function settingsRows(entries, devices) {
        return asArray(entries).map(function (e) {
            var matched = matchingDevices(e, devices);
            var first = matched[0] || null;
            var fk = first ? deviceKeys(first) : null;
            return {
                key: entryKey(e), entry: e, device: isDeviceEntry(e),
                name: isDeviceEntry(e) ? (fk && fk.name) || e.name || e.value : 'Rule',
                ip: isDeviceEntry(e) ? (e.kind === 'ip' ? e.value : (fk ? fk.ip : '')) : '',
                rule: describeEntry(e), note: e.note || '', by: e.by || '', at: e.at || '', diagram: !!e.diagram,
                count: matched.length, names: matched.slice(0, 5).map(function (d) { return deviceKeys(d).name; }),
            };
        });
    }
    // The Add rule form's live preview: { ok, count, names, error }.
    function previewRule(kind, value, devices) {
        var v = validateRule(kind, value);
        if (!v.ok) return { ok: false, count: 0, names: [], error: v.error };
        var matched = matchingDevices({ kind: kind, value: v.value }, devices);
        return { ok: true, value: v.value, count: matched.length, names: matched.slice(0, 5).map(function (d) { return deviceKeys(d).name; }) };
    }

    var api = {
        KINDS: KINDS, KIND_LABELS: KIND_LABELS, MAX_ENTRIES: MAX_ENTRIES, MAX_NOTE: MAX_NOTE,
        ipToInt: ipToInt, parseRange: parseRange, globToRegExp: globToRegExp, validateRule: validateRule,
        deviceKeys: deviceKeys, entryKey: entryKey, entryForDevice: entryForDevice, compile: compile,
        entryMatches: entryMatches, matchingDevices: matchingDevices, describeEntry: describeEntry,
        applyChange: applyChange, invertChange: invertChange, persistChange: persistChange,
        settingsRows: settingsRows, previewRule: previewRule,
        // The one filter every map consumer uses.
        isHidden: isHidden, hiddenBy: hiddenBy, isHiddenInDiagram: isHiddenInDiagram, filterDevices: filterDevices,
        hiddenIps: hiddenIps, diagramHiddenIps: diagramHiddenIps,
        // For tests (and nothing else): where the list and the device records come from.
        _bind: function (opts) {
            if (opts.list) listSource = opts.list;
            if (opts.resolve) resolveDevice = opts.resolve;
            compiled = { list: null, matcher: compile([]), cache: new WeakMap() };
        },
    };

    var isNode = typeof module !== 'undefined' && module.exports;
    if (isNode && typeof document === 'undefined') { module.exports = api; return; }
    if (typeof window === 'undefined') return;
    window.MapHidden = api;

    // ============================================================================================
    // Browser: the list from Configuration.json, the map chip and ghosts, multi-select, the toast,
    // the drawer / popup / search / Settings controls.
    // ============================================================================================

    listSource = function () {
        var s = typeof window.getLoadedSettings === 'function' ? window.getLoadedSettings() : null;
        return s && Array.isArray(s.hiddenDevices) ? s.hiddenDevices : [];
    };
    resolveDevice = function (ip) {
        return (typeof deviceByIp !== 'undefined' && deviceByIp && typeof deviceByIp.get === 'function') ? (deviceByIp.get(String(ip)) || null) : null;
    };

    var state = { showHidden: false, picks: new Map(), ghostLayer: null, toastTimer: null, queue: Promise.resolve() };
    api.state = state;
    api.showHidden = function () { return state.showHidden; };

    function el(tag, className, text) {
        var n = document.createElement(tag);
        if (className) n.className = className;
        if (text !== undefined && text !== null) n.textContent = String(text);
        return n;
    }
    function button(text, className, onClick, title) {
        var b = el('button', className, text);
        b.type = 'button';
        if (title) b.title = title;
        b.addEventListener('click', function (ev) { if (ev && ev.stopPropagation) ev.stopPropagation(); onClick(ev); });
        return b;
    }
    function topology() { return typeof globalTopologyData !== 'undefined' && Array.isArray(globalTopologyData) ? globalTopologyData : []; }
    function deviceName(x) { var d = toDevice(x); return d ? deviceKeys(d).name : String(x); }
    function nowIso() { return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'); }
    function whoAmI() { return window.currentUserName || ''; }

    function ensureStyles() {
        if (document.getElementById('mh-styles')) return;
        var st = el('style');
        st.id = 'mh-styles';
        st.textContent = [
            '#mh-chip{position:absolute;bottom:26px;left:126px;z-index:1001;display:none;align-items:center;gap:6px;height:30px;box-sizing:border-box;width:auto;margin:0;padding:0 12px;border-radius:7px;',
            'background:rgba(22,27,34,0.94);color:var(--map-ui-fg);border:1px solid var(--map-ui-border);font:600 12px "Segoe UI",Tahoma,sans-serif;cursor:pointer;box-shadow:0 2px 8px rgba(0,0,0,.45)}',
            '#center-panel.view-map #mh-chip.mh-has{display:flex}',
            '#center-panel.replay-active #mh-chip{left:10px;bottom:150px}',
            '#mh-chip:hover{background:var(--map-ui-hover)}',
            '#mh-chip[aria-pressed="true"]{border-color:var(--accent-text);color:#fff}',
            '#mh-chip .mh-eye{width:8px;height:8px;border-radius:50%;border:1.5px dashed currentColor}',
            '.mh-ghost-icon .dm-wrap{opacity:.38;filter:grayscale(.85)}',
            '.mh-ghost-icon .dm{outline:1.5px dashed #9fb0c6;outline-offset:3px}',
            '.mh-ghost-icon:hover .dm-wrap{opacity:.7}',
            '.mh-pick .dm{outline:2px solid #f0b43c;outline-offset:3px;box-shadow:0 0 0 5px rgba(240,180,60,.25)}',
            '#mh-selbar{position:absolute;top:96px;left:50%;transform:translateX(-50%);z-index:1001;display:none;align-items:center;gap:10px;padding:6px 8px 6px 14px;',
            'border-radius:8px;background:rgba(22,27,34,0.96);color:var(--map-ui-fg);border:1px solid #f0b43c;font-size:12.5px;box-shadow:0 4px 14px rgba(0,0,0,.5)}',
            '#center-panel.view-map #mh-selbar.mh-on{display:flex}',
            '#mh-selbar button,#mh-toast button,.mh-pop button{width:auto;margin:0;padding:4px 10px;font-size:12px}',
            '#mh-selbar .mh-clear,#mh-toast .mh-x{background:transparent;border:1px solid var(--map-ui-border);color:var(--map-ui-fg)}',
            '#mh-toast{position:fixed;left:50%;bottom:28px;transform:translateX(-50%);z-index:3000;display:none;align-items:center;gap:12px;padding:8px 10px 8px 16px;',
            'border-radius:8px;background:#232833;color:#e4e6ea;border:1px solid #3a3f4a;box-shadow:0 6px 20px rgba(0,0,0,.55);font-size:13px;max-width:70vw}',
            '#mh-toast.mh-on{display:flex}',
            '#mh-toast.mh-error{border-color:var(--danger-border);color:var(--danger-text)}',
            '.mh-tag{display:inline-flex;align-items:center;gap:6px;padding:1px 8px;border-radius:10px;border:1px dashed #9fb0c6;color:#c9d2de;font-size:11px;font-weight:600;white-space:nowrap}',
            '.mh-tag button{width:auto;margin:0;padding:0 6px;font-size:11px;background:transparent;border:0;color:var(--accent-text);text-decoration:underline;cursor:pointer}',
            '.mh-hide-link{background:transparent;border:0;padding:0;margin:0;width:auto;color:var(--map-link);cursor:pointer;font-size:inherit;text-decoration:underline}',
            '.sr-maphide{display:block;margin-top:3px}',
            '.sr-maphide .mh-hide-link{font-size:11px}',
            '.mh-pop .mh-pop-title{font-weight:700;margin-bottom:4px}',
            '.mh-pop .mh-pop-note{color:#9fb0c6;font-size:11.5px;margin-bottom:6px}',
            '.mh-pop .mh-pop-row{display:flex;gap:6px;align-items:center;margin-top:4px}',
            '.mh-table{width:100%;border-collapse:collapse;font-size:.82rem}',
            '.mh-table th{text-align:left;color:var(--text-muted);font-weight:600;padding:6px 8px;border-bottom:1px solid var(--border);white-space:nowrap}',
            '.mh-table td{padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}',
            '.mh-table td.mh-mono{font-family:Consolas,monospace;font-size:.78rem;white-space:nowrap}',
            '.mh-table .mh-dim{color:var(--text-dim)}',
            '.mh-table button{width:auto;margin:0 4px 0 0;padding:3px 9px;font-size:.76rem}',
            '.mh-table input[type=text]{margin:0;padding:3px 6px;font-size:.8rem;width:100%;box-sizing:border-box}',
            '.mh-empty{color:var(--text-dim);font-style:italic;padding:6px 0;font-size:.84rem}',
            '.mh-add{display:grid;grid-template-columns:170px 1fr 1fr auto;gap:8px;align-items:end;margin-top:12px}',
            '.mh-add label{display:block;font-size:.76rem;color:var(--text-muted);margin-bottom:3px}',
            '.mh-add input,.mh-add select{margin:0;padding:5px 8px;font-size:.84rem;width:100%;box-sizing:border-box}',
            '.mh-add button{width:auto;margin:0;padding:6px 14px}',
            '.mh-preview{margin-top:6px;font-size:.8rem;color:var(--text-muted);min-height:1.2em}',
            '.mh-preview.mh-bad{color:var(--danger-text)}',
            '.mh-msg{margin-top:6px;font-size:.8rem;min-height:1.1em}',
        ].join('\n');
        document.head.appendChild(st);
    }

    // ---- changing the list ----
    // Every change goes through here, one at a time: saved, then the map, drawer, search and Settings
    // repainted from the saved list. opts.toast: the toast text on success (with Undo unless opts.noUndo).
    function runChange(change, opts) {
        var o = opts || {};
        var job = state.queue.then(function () { return doRunChange(change, o); });
        state.queue = job.catch(function () {});
        return job;
    }
    async function doRunChange(change, o) {
        if (window.isFileOrigin) { toast('Hiding needs the mapper server: this page was opened as a file.', { error: true }); return { ok: false }; }
        var loaded = typeof window.ensureConfigLoaded === 'function' ? await window.ensureConfigLoaded() : true;
        if (!loaded) { toast('Not saved: the saved settings have not loaded yet. Try again in a moment.', { error: true }); return { ok: false }; }
        var res = await persistChange({
            fetch: function (u, init) { return fetch(u, init); },
            current: function () {
                return {
                    devices: typeof mapConfigEntries !== 'undefined' ? mapConfigEntries : [],
                    credentials: typeof window.getLoadedCredentials === 'function' ? window.getLoadedCredentials() : null,
                    settings: typeof window.getLoadedSettings === 'function' ? window.getLoadedSettings() : {},
                    version: typeof window.getConfigVersion === 'function' ? window.getConfigVersion() : null,
                };
            },
            reload: async function () { if (typeof window.loadMapConfiguration === 'function') await window.loadMapConfiguration({ silent: true }); },
            commit: function (entries, version) {
                var s = Object.assign({}, typeof window.getLoadedSettings === 'function' ? window.getLoadedSettings() : {}, { hiddenDevices: entries });
                if (typeof window.setLoadedSettings === 'function') window.setLoadedSettings(s);
                if (version && typeof window.setConfigVersion === 'function') window.setConfigVersion(version);
            },
        }, change);
        if (!res.ok) {
            toast('Not saved: ' + res.error + (res.retried ? ' (tried again after a conflicting save)' : ''), { error: true });
            refreshAll();
            return res;
        }
        refreshAll();
        if (o.toast && !changeIsEmpty(res.applied)) {
            var undo = o.noUndo ? null : invertChange(res.applied);
            toast(o.toast + (res.retried ? ' (merged with a save made by someone else)' : ''), undo ? { undo: function () { return runChange(undo, { toast: o.undoToast || 'Undone.', noUndo: true }); } } : {});
        } else if (o.toast && changeIsEmpty(res.applied)) {
            toast(o.emptyToast || 'Nothing changed: already so.', {});
        }
        return res;
    }

    // Hides these devices (records, {ip} entries or IPs): one entry each, a stack as one device.
    api.hide = function (targets, opts) {
        var o = opts || {};
        var seen = new Set(), entries = [], names = [];
        asArray(targets).forEach(function (t) {
            var d = toDevice(t);
            if (!d || !d.DeviceIP || seen.has(String(d.DeviceIP))) return;
            seen.add(String(d.DeviceIP));
            if (isHidden(d)) return;
            var e = entryForDevice(d, { note: o.note, by: whoAmI(), at: nowIso() });
            if (!e.value) return;
            entries.push(e);
            names.push(e.name || e.value);
        });
        if (!entries.length) { toast('Already hidden from the map.', {}); return Promise.resolve({ ok: true }); }
        var text = names.length === 1 ? 'Hid ' + names[0] + ' from the map.' : 'Hid ' + names.length + ' devices from the map.';
        return runChange({ op: 'add', entries: entries }, { toast: text, undoToast: names.length === 1 ? names[0] + ' is back on the map.' : 'They are back on the map.' });
    };
    // Unhides: device entries go; a device hidden by a rule cannot be unhidden alone (the rule is named).
    api.unhide = function (targets) {
        var keys = [], names = [], ruled = [];
        asArray(targets).forEach(function (t) {
            var e = hiddenBy(t);
            if (!e) return;
            if (!isDeviceEntry(e)) { ruled.push(describeEntry(e)); return; }
            if (keys.indexOf(entryKey(e)) === -1) { keys.push(entryKey(e)); names.push(e.name || deviceName(t)); }
        });
        if (!keys.length && ruled.length) {
            toast('Hidden by the rule ' + ruled[0] + '. Remove or change the rule in Settings > Diagram & map display.', { error: true, settings: true });
            return Promise.resolve({ ok: false });
        }
        if (!keys.length) return Promise.resolve({ ok: true });
        return runChange({ op: 'remove', keys: keys }, { toast: names.length === 1 ? names[0] + ' is back on the map.' : names.length + ' devices are back on the map.', undoToast: 'Hidden again.' });
    };
    api.removeEntry = function (key) {
        var e = asArray(listSource()).find(function (x) { return entryKey(x) === key; });
        var label = e ? (isDeviceEntry(e) ? (e.name || e.value) : describeEntry(e)) : key;
        return runChange({ op: 'remove', keys: [key] }, { toast: isDeviceEntry(e) ? label + ' is back on the map.' : 'Removed the rule ' + label + '.', undoToast: 'Hidden again.' });
    };
    api.editEntry = function (key, patch) {
        var p = patch || {};
        var text = p.diagram === undefined ? 'Saved.' : (p.diagram ? 'Also hidden in the Diagram.' : 'Shown in the Diagram again.');
        return runChange({ op: 'edit', key: key, patch: p }, { toast: text, undoToast: 'Undone.' });
    };
    api.addRule = function (kind, value, note) {
        var v = validateRule(kind, value);
        if (!v.ok) return Promise.resolve({ ok: false, error: v.error });
        var e = { kind: kind, value: v.value, note: String(note || '').slice(0, MAX_NOTE), by: whoAmI(), at: nowIso(), diagram: false };
        if (isDeviceEntry(e)) {
            var m = matchingDevices(e, topology())[0];
            e.name = m ? deviceKeys(m).name : '';
        }
        return runChange({ op: 'add', entries: [e] }, { toast: 'Added ' + describeEntry(e) + '.', emptyToast: 'That rule is already in the list.', undoToast: 'Removed the rule again.' });
    };
    api.setShowHidden = function (on) {
        state.showHidden = !!on;
        paintChip();
        drawGhosts();
    };

    // ---- repainting ----
    var lastDiagramSig = null;
    function refreshAll() {
        if (typeof window.renderMapMarkers === 'function') window.renderMapMarkers();
        if (typeof currentSelectedNodeData !== 'undefined' && currentSelectedNodeData && currentSelectedNodeData.DeviceIP) api.renderDrawer(String(currentSelectedNodeData.DeviceIP));
        if (typeof window.performGlobalSearch === 'function') {
            var q = document.getElementById('globalSearch');
            if (q && q.value) window.performGlobalSearch();
        }
        renderSettings();
        // The Diagram re-lays out only when what it hides changed.
        var sig = Array.from(diagramHiddenIps(topology())).sort().join(',');
        if (lastDiagramSig !== null && sig !== lastDiagramSig && typeof window.buildSwitchMap === 'function' && topology().length) window.buildSwitchMap();
        lastDiagramSig = sig;
    }
    api.refresh = refreshAll;
    api.noteDiagramBuilt = function () { lastDiagramSig = Array.from(diagramHiddenIps(topology())).sort().join(','); };

    // ---- toast with Undo ----
    function toast(text, opts) {
        var o = opts || {};
        ensureStyles();
        var t = document.getElementById('mh-toast');
        if (!t) {
            t = el('div');
            t.id = 'mh-toast';
            t.setAttribute('role', 'status');
            t.setAttribute('aria-live', 'polite');
            document.body.appendChild(t);
        }
        t.textContent = '';
        t.appendChild(el('span', 'mh-toast-text', text));
        if (o.undo) t.appendChild(button('Undo', 'mh-undo', function () { hideToast(); o.undo(); }));
        t.appendChild(button('×', 'mh-x', hideToast, 'Dismiss'));
        t.classList.toggle('mh-error', !!o.error);
        t.classList.add('mh-on');
        if (state.toastTimer) clearTimeout(state.toastTimer);
        state.toastTimer = setTimeout(hideToast, o.undo ? 10000 : 7000);
    }
    function hideToast() {
        var t = document.getElementById('mh-toast');
        if (t) t.classList.remove('mh-on');
        if (state.toastTimer) { clearTimeout(state.toastTimer); state.toastTimer = null; }
    }
    api.toast = toast;

    // ---- the map: chip, ghosts, multi-select ----
    function mapApi() { return window.mapHiddenApi || null; }
    function geoMapOf() { var a = mapApi(); return a ? a.map() : null; }

    function paintChip() {
        ensureStyles();
        var cp = document.getElementById('center-panel');
        if (!cp) return;
        var chip = document.getElementById('mh-chip');
        if (!chip) {
            chip = el('button');
            chip.id = 'mh-chip';
            chip.type = 'button';
            chip.addEventListener('click', function () { api.setShowHidden(!state.showHidden); });
            cp.appendChild(chip);
        }
        var n = hiddenIps(topology()).size;
        var a = mapApi();
        var placed = a ? a.hiddenPlaced().length : 0;
        chip.textContent = '';
        chip.appendChild(el('span', 'mh-eye'));
        chip.appendChild(el('span', null, n + ' hidden' + (state.showHidden ? ' - showing' : '')));
        chip.classList.toggle('mh-has', n > 0);
        chip.setAttribute('aria-pressed', String(state.showHidden));
        chip.title = (state.showHidden ? 'Hide them again' : 'Show hidden devices, ghosted, so they can be unhidden')
            + ' (' + n + ' hidden from the map, ' + placed + ' of them with a location)';
    }

    function ghostPopup(rack) {
        var box = el('div', 'mh-pop');
        rack.devices.forEach(function (d) {
            var e = hiddenBy(d.ip);
            box.appendChild(el('div', 'mh-pop-title', deviceName(d.ip)));
            var why = 'Hidden from map' + (e ? ' (' + describeEntry(e) + (e.by ? ', by ' + e.by : '') + ')' : '');
            box.appendChild(el('div', 'mh-pop-note', why + (e && e.note ? ' - ' + e.note : '')));
            var row = el('div', 'mh-pop-row');
            row.appendChild(button('Unhide', 'mh-unhide', function () { var m = geoMapOf(); if (m) m.closePopup(); api.unhide([d.ip]); }));
            row.appendChild(button('Details', 'mh-details', function () { if (typeof window.openRightDrawer === 'function') window.openRightDrawer(d.ip); }));
            box.appendChild(row);
        });
        return box;
    }

    // Hidden devices that have a location, drawn dim with a dashed outline while Show hidden is on.
    // They are their own layer: never grouped, labelled, linked or counted with the drawn racks.
    function drawGhosts() {
        var map = geoMapOf(), a = mapApi();
        if (state.ghostLayer && map) { map.removeLayer(state.ghostLayer); }
        state.ghostLayer = null;
        if (!map || !a || !state.showHidden || typeof GeoMap === 'undefined') return;
        var placed = a.hiddenPlaced();
        if (!placed.length) return;
        var racks = window.MapRacks.groupRacks(placed);
        state.ghostLayer = GeoMap.layerGroup([]).addTo(map);
        racks.forEach(function (rack) {
            var html = window.MapRacks.rackHtml(rack, { selectedIps: new Set(), dimmedIps: new Set(), health: false });
            var mk = GeoMap.marker([rack.lat, rack.lng], {
                icon: GeoMap.divIcon({ className: 'dm-icon mh-ghost-icon', html: '<div class="dm-wrap">' + html + '</div>', iconSize: null }),
                zIndexOffset: -300, keyboard: true,
                title: 'Hidden from map: ' + rack.devices.map(function (d) { return deviceName(d.ip); }).join(', '),
            });
            mk._mhRack = rack;
            mk.on('click', function () { map.openPopup(ghostPopup(rack), mk.getLatLng(), { offset: [0, -6] }); });
            state.ghostLayer.addLayer(mk);
        });
    }
    api.ghostCount = function () { return state.ghostLayer ? state.ghostLayer.getLayers().length : 0; };

    // map.js, end of renderMapMarkers: the racks were rebuilt.
    api.afterMapRender = function () {
        // Picked racks are rebuilt objects now; keep the picks whose devices are still drawn.
        var keep = new Map();
        var a = mapApi();
        state.picks.forEach(function (ips) {
            var m = a ? a.rackOfIp(ips[0]) : null;
            if (m && m._rackState) keep.set(m._rackState.rack.key, m._rackState.rack.devices.map(function (d) { return d.ip; }));
        });
        state.picks = keep;
        paintChip();
        drawGhosts();
        paintPicks();
    };
    // map.js, end of applyClusters: markers were (re)added.
    api.afterMapDraw = function () { paintPicks(); };

    // Shift+click on a rack picks it (again: unpicks); a plain click drops the picks and goes on as usual.
    api.onRackClick = function (evt, rack) {
        var oe = evt && evt.originalEvent;
        if (oe && oe.shiftKey) {
            if (state.picks.has(rack.key)) state.picks.delete(rack.key);
            else state.picks.set(rack.key, rack.devices.map(function (d) { return d.ip; }));
            paintPicks();
            return true;
        }
        if (state.picks.size) { state.picks.clear(); paintPicks(); }
        return false;
    };
    api.pickedIps = function () {
        var out = [];
        state.picks.forEach(function (ips) { ips.forEach(function (ip) { if (out.indexOf(ip) === -1) out.push(ip); }); });
        return out;
    };
    function paintPicks() {
        var a = mapApi();
        if (a) {
            a.forEachRack(function (marker) {
                var e = marker.getElement && marker.getElement();
                if (e) e.classList.toggle('mh-pick', state.picks.has(marker._rackState.rack.key));
            });
        }
        var cp = document.getElementById('center-panel');
        if (!cp) return;
        ensureStyles();
        var bar = document.getElementById('mh-selbar');
        if (!bar) {
            bar = el('div');
            bar.id = 'mh-selbar';
            bar.setAttribute('role', 'region');
            bar.setAttribute('aria-label', 'Selected racks');
            cp.appendChild(bar);
        }
        var ips = api.pickedIps();
        bar.textContent = '';
        bar.classList.toggle('mh-on', state.picks.size > 0);
        if (!state.picks.size) return;
        bar.appendChild(el('span', 'mh-selcount', state.picks.size + ' rack' + (state.picks.size === 1 ? '' : 's') + ' selected (' + ips.length + ' device' + (ips.length === 1 ? '' : 's') + ')'));
        bar.appendChild(button('Hide selected', 'mh-hide-selected', function () {
            var targets = api.pickedIps();
            state.picks.clear();
            paintPicks();
            api.hide(targets);
        }, 'Hide every device in the selected racks from the map'));
        bar.appendChild(button('Clear', 'mh-clear', function () { state.picks.clear(); paintPicks(); }));
    }

    // ---- the controls elsewhere: map popup, drawer, search results ----
    // A "Hide from map" link for the rack popup (map.js buildMarkerPopup).
    api.decoratePopup = function (popupEl, ip) {
        if (!popupEl || isHidden(ip)) return;
        var b = button('Hide from map', 'mh-hide-link', function () {
            var m = geoMapOf();
            if (m) m.closePopup();
            api.hide([ip]);
        }, 'Hide ' + deviceName(ip) + ' from the map (a stack is hidden whole). It is still crawled and shown everywhere else.');
        b.style.marginLeft = '10px';
        popupEl.appendChild(b);
    };

    // A "Hidden from map" tag with Unhide, or a "Hide from map" button, into `host`.
    function hideControls(host, ip, compact) {
        host.textContent = '';
        var e = hiddenBy(ip);
        if (e) {
            var tag = el('span', 'mh-tag', 'Hidden from map');
            tag.title = 'Hidden by ' + describeEntry(e) + (e.by ? ' - ' + e.by : '') + (e.at ? ' at ' + e.at : '') + (e.note ? ' - ' + e.note : '');
            if (isDeviceEntry(e)) tag.appendChild(button('Unhide', 'mh-unhide', function () { api.unhide([ip]); }));
            else tag.appendChild(el('span', 'mh-dim', '(rule ' + e.value + ')'));
            host.appendChild(tag);
        } else {
            host.appendChild(button('Hide from map', compact ? 'mh-hide-link' : 'mh-hide-btn', function () { api.hide([ip]); },
                'Hide this device from the map (a stack is hidden whole). It is still crawled and shown in the Diagram, search and tables.'));
        }
    }
    api.renderDrawer = function (ip) {
        var host = document.getElementById('drawer-map-hidden');
        if (!host) return;
        ensureStyles();
        if (!ip || !resolveDevice(ip)) { host.textContent = ''; return; }
        hideControls(host, ip, false);
    };
    // renderResultsList (search.js): a tag or a link under a device result.
    api.decorateSearchResult = function (rowEl, ip) {
        if (!rowEl || !ip || !resolveDevice(ip)) return;
        ensureStyles();
        var host = el('span', 'sr-maphide');
        host.addEventListener('click', function (ev) { ev.stopPropagation(); });
        hideControls(host, ip, true);
        rowEl.appendChild(host);
    };

    // ---- Settings > Diagram & map display: the Hidden devices list ----
    function fmtWhen(iso) {
        var ms = Date.parse(iso || '');
        if (!Number.isFinite(ms)) return '';
        return typeof window.formatDateTime === 'function' ? window.formatDateTime(ms) : new Date(ms).toISOString().slice(0, 16).replace('T', ' ');
    }
    var editing = null;   // key of the row whose note is being edited
    function renderSettings() {
        var host = document.getElementById('hidden-devices-panel');
        if (!host) return;
        ensureStyles();
        var devices = topology();
        var rows = settingsRows(listSource(), devices);
        var listEl = document.getElementById('hidden-devices-list');
        if (!listEl) {
            host.textContent = '';
            listEl = el('div');
            listEl.id = 'hidden-devices-list';
            host.appendChild(listEl);
            host.appendChild(buildAddForm());
        }
        listEl.textContent = '';
        if (!rows.length) {
            listEl.appendChild(el('div', 'mh-empty', 'Nothing is hidden. Hide a device from its panel, its map popup or a search result, or add a rule below.'));
            updatePreview();
            return;
        }
        var table = el('table', 'mh-table');
        table.id = 'hidden-devices-table';
        var head = el('tr');
        ['Name', 'IP', 'Rule', 'Note', 'Hidden by', 'When', 'Also hide in Diagram', ''].forEach(function (h) { head.appendChild(el('th', null, h)); });
        var thead = el('thead'); thead.appendChild(head); table.appendChild(thead);
        var tbody = el('tbody');
        rows.forEach(function (r) {
            var tr = el('tr');
            tr.setAttribute('data-key', r.key);
            var nameTd = el('td', null, r.name);
            if (!r.device) nameTd.appendChild(el('div', 'mh-dim', 'matches ' + r.count + ' device' + (r.count === 1 ? '' : 's') + (r.names.length ? ': ' + r.names.join(', ') + (r.count > r.names.length ? ', ...' : '') : '')));
            else if (!r.count) nameTd.appendChild(el('div', 'mh-dim', 'not in the loaded snapshot'));
            tr.appendChild(nameTd);
            tr.appendChild(el('td', 'mh-mono', r.ip));
            tr.appendChild(el('td', 'mh-mono', r.rule));
            var noteTd = el('td');
            if (editing === r.key) {
                var inp = el('input');
                inp.type = 'text';
                inp.maxLength = MAX_NOTE;
                inp.value = r.note;
                inp.setAttribute('aria-label', 'Note for ' + r.name);
                inp.addEventListener('keydown', function (ev) {
                    if (ev.key === 'Enter') { ev.preventDefault(); saveNote(r.key, inp.value); }
                    if (ev.key === 'Escape') { ev.preventDefault(); ev.stopPropagation(); editing = null; renderSettings(); }
                });
                noteTd.appendChild(inp);
                setTimeout(function () { try { inp.focus(); } catch (e) { /* not attached */ } }, 0);
            } else {
                noteTd.textContent = r.note;
            }
            tr.appendChild(noteTd);
            tr.appendChild(el('td', null, r.by));
            tr.appendChild(el('td', 'mh-dim', fmtWhen(r.at)));
            var dTd = el('td');
            var cb = el('input');
            cb.type = 'checkbox';
            cb.checked = r.diagram;
            cb.className = 'mh-diagram';
            cb.setAttribute('aria-label', 'Also hide ' + r.name + ' in the Diagram');
            cb.addEventListener('change', function () { api.editEntry(r.key, { diagram: cb.checked }); });
            dTd.appendChild(cb);
            tr.appendChild(dTd);
            var act = el('td');
            act.style.whiteSpace = 'nowrap';
            if (editing === r.key) {
                act.appendChild(button('Save', 'mh-note-save', function () { saveNote(r.key, noteTd.querySelector('input').value); }));
                act.appendChild(button('Cancel', 'mh-note-cancel', function () { editing = null; renderSettings(); }));
            } else {
                act.appendChild(button('Edit note', 'mh-note-edit', function () { editing = r.key; renderSettings(); }));
                act.appendChild(button(r.device ? 'Unhide' : 'Remove rule', 'mh-remove', function () { api.removeEntry(r.key); }));
            }
            tr.appendChild(act);
            tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        listEl.appendChild(table);
        updatePreview();
    }
    function saveNote(key, text) {
        editing = null;
        return runChange({ op: 'edit', key: key, patch: { note: String(text || '').slice(0, MAX_NOTE) } }, { toast: 'Note saved.', undoToast: 'Note put back.' });
    }
    api.renderSettings = renderSettings;
    api._setEditing = function (key) { editing = key; };

    function buildAddForm() {
        var wrap = el('div');
        var form = el('div', 'mh-add');
        var f1 = el('div'), f2 = el('div'), f3 = el('div'), f4 = el('div');
        var kl = el('label', null, 'Rule matches'); kl.htmlFor = 'hidden-rule-kind';
        var kind = el('select'); kind.id = 'hidden-rule-kind';
        ['hostname', 'model', 'range', 'ip', 'serial'].forEach(function (k) { var o = el('option', null, KIND_LABELS[k]); o.value = k; kind.appendChild(o); });
        f1.appendChild(kl); f1.appendChild(kind);
        var vl = el('label', null, 'Value'); vl.htmlFor = 'hidden-rule-value';
        var value = el('input'); value.id = 'hidden-rule-value'; value.type = 'text'; value.placeholder = 'lab-*'; value.spellcheck = false; value.autocomplete = 'off';
        f2.appendChild(vl); f2.appendChild(value);
        var nl = el('label', null, 'Note (optional)'); nl.htmlFor = 'hidden-rule-note';
        var note = el('input'); note.id = 'hidden-rule-note'; note.type = 'text'; note.maxLength = MAX_NOTE; note.placeholder = 'lab gear';
        f3.appendChild(nl); f3.appendChild(note);
        var add = button('Add rule', 'mh-add-btn', function () {
            api.addRule(kind.value, value.value, note.value).then(function (r) {
                if (r && r.ok) { value.value = ''; note.value = ''; updatePreview(); }
                else if (r && r.error) setPreview(r.error, true);
            });
        });
        add.id = 'hidden-rule-add';
        f4.appendChild(add);
        [f1, f2, f3, f4].forEach(function (f) { form.appendChild(f); });
        wrap.appendChild(form);
        var prev = el('div', 'mh-preview');
        prev.id = 'hidden-rule-preview';
        prev.setAttribute('aria-live', 'polite');
        wrap.appendChild(prev);
        var placeholders = { hostname: 'lab-*', model: 'EX2300-*', range: '10.4.9.0/24 or 10.4.9.10-10.4.9.40', ip: '10.4.1.7', serial: 'JN1234AB5CDE' };
        kind.addEventListener('change', function () { value.placeholder = placeholders[kind.value]; updatePreview(); });
        value.addEventListener('input', updatePreview);
        value.addEventListener('keydown', function (ev) { if (ev.key === 'Enter') { ev.preventDefault(); add.click(); } });
        return wrap;
    }
    function setPreview(text, bad) {
        var p = document.getElementById('hidden-rule-preview');
        if (!p) return;
        p.textContent = text;
        p.classList.toggle('mh-bad', !!bad);
    }
    function updatePreview() {
        var kind = document.getElementById('hidden-rule-kind'), value = document.getElementById('hidden-rule-value'), add = document.getElementById('hidden-rule-add');
        if (!kind || !value) return;
        if (!value.value.trim()) { setPreview('Type a value to see which devices it would hide.', false); if (add) add.disabled = true; return; }
        var p = previewRule(kind.value, value.value, topology());
        if (add) add.disabled = !p.ok;
        if (!p.ok) { setPreview(p.error, true); return; }
        setPreview('Matches ' + p.count + ' device' + (p.count === 1 ? '' : 's') + ' in the loaded snapshot' + (p.names.length ? ': ' + p.names.join(', ') + (p.count > p.names.length ? ', ...' : '') : '') + '.', false);
    }
    api.updatePreview = updatePreview;

    function boot() {
        ensureStyles();
        renderSettings();
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
    else boot();
})();

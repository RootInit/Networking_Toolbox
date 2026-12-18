// Regression tests for the viewer findings of the bug hunt (V1, V2, V5-V8). V3 is covered in
// port-last-used.test.mjs and V4 in diagnostics.test.mjs, beside the code they exercise.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import JunosTime from '../junos-time.js';

const read = (file) => fs.readFileSync(new URL('../' + file, import.meta.url), 'utf8');

// Pulls named top-level functions out of a classic browser script and evaluates them against stubs.
function lift(file, patterns, names, params, args) {
    const src = read(file);
    const body = patterns.map((re) => {
        const m = src.match(re);
        assert.ok(m, `${file} no longer contains ${re}`);
        return m[0];
    }).join('\n') + `\nreturn { ${names.join(', ')} };`;
    return new Function(...params, body)(...args);
}

const asArray = (v) => Array.isArray(v) ? v.filter((x) => x !== null && x !== undefined) : (v === null || v === undefined ? [] : [v]);
const parseTimestampMs = (ts) => { if (!ts) return null; const ms = new Date(ts).getTime(); return isNaN(ms) ? null : ms; };

// ---------------------------------------------------------------------------------------------
// persistence.js: the device and alarm histories (V1, V5, V8 "null")
// ---------------------------------------------------------------------------------------------

// localStorage with an optional quota in characters, counted over keys and values like Chromium's.
function makeStorage(quotaChars = Infinity) {
    const store = new Map();
    const used = () => [...store].reduce((n, [k, v]) => n + k.length + v.length, 0);
    return {
        store,
        getItem: (k) => (store.has(k) ? store.get(k) : null),
        setItem(k, v) {
            const prev = store.get(k);
            const next = used() - (prev === undefined ? 0 : k.length + prev.length) + k.length + String(v).length;
            if (next > quotaChars) {
                const e = new Error('The quota has been exceeded.');
                e.name = 'QuotaExceededError';
                e.code = 22;
                throw e;
            }
            store.set(k, String(v));
        },
        removeItem: (k) => { store.delete(k); },
    };
}

function loadPersistence(localStorage, snapshots) {
    const src = read('persistence.js');
    const window = {
        parseTimestampMs, asArray,
        resolveDeviceIdentity: (d) => (d.Hostname && d.Hostname !== 'Unknown' ? 'hostname:' + d.Hostname : 'ip:' + d.DeviceIP),
    };
    const document = { getElementById: () => null, addEventListener() {}, documentElement: { setAttribute() {}, getAttribute() {} } };
    const holder = { snapshots };
    // loadedSnapshots is a free global in the page; a getter lets a test swap the loaded set.
    const fn = new Function('window', 'document', 'localStorage', 'holder', 'console',
        'var activeSnapshotIndex = 0, network = null;\n'
        + src.replace(/\bloadedSnapshots\b/g, 'holder.snapshots')
        + '\nreturn { trimDeviceHistory, decodeAlarmHistory };');
    const quiet = { warn() {}, log() {}, error() {} };
    const api = fn(window, document, localStorage, holder, quiet);
    return { window, holder, ...api };
}

const mac = (i) => 'aa:bb:' + [(i >> 24) & 255, (i >> 16) & 255, (i >> 8) & 255, i & 255]
    .map((n) => n.toString(16).padStart(2, '0')).join(':');

function clientSnapshot(ts, macs) {
    return {
        scanTimestamp: ts,
        topology: [{ DeviceIP: '10.0.0.1', TrueClients: macs.map((m) => ({ MAC: m, Port: 'ge-0/0/1', IP: '10.1.1.1', VLAN_Tag: 10 })) }],
    };
}

test('V1: new MACs are counted and kept when the fleet already has more clients than the cap', () => {
    const storage = makeStorage();
    const fleet = Array.from({ length: 30000 }, (_, i) => mac(i));
    const p = loadPersistence(storage, [clientSnapshot('2026-09-01T10:00:00Z', fleet)]);
    let h = p.window.updateDeviceHistory();
    assert.equal(Object.keys(h).length, 30000, 'every MAC of a loaded snapshot is kept, cap or not');
    assert.equal(h.newBySnapshot['2026-09-01T10:00:00Z'], 30000);

    p.holder.snapshots = [clientSnapshot('2026-09-02T10:00:00Z', fleet)];
    h = p.window.updateDeviceHistory();
    assert.equal(h.newBySnapshot['2026-09-02T10:00:00Z'] || 0, 0, 'the same fleet the next day is nothing new');

    const newcomers = Array.from({ length: 50 }, (_, i) => 'cc:dd:ee:00:00:' + i.toString(16).padStart(2, '0'));
    p.holder.snapshots = [clientSnapshot('2026-09-03T10:00:00Z', fleet.concat(newcomers))];
    h = p.window.updateDeviceHistory();
    assert.equal(h.newBySnapshot['2026-09-03T10:00:00Z'], 50, 'the 50 genuinely new MACs are counted');
    assert.ok(h['cc:dd:ee:00:00:01'], 'and kept');
    // And it survives a reload from storage.
    const again = loadPersistence(storage, p.holder.snapshots).window.updateDeviceHistory();
    assert.equal(again['cc:dd:ee:00:00:01'].firstSeen, '2026-09-03T10:00:00Z');
    assert.equal(Object.keys(again).filter((k) => again[k].firstSeen === '2026-09-03T10:00:00Z').length, 50);
});

test('V1: the cap evicts only remembered MACs, oldest lastSeen first and oldest firstSeen on a tie', () => {
    const { trimDeviceHistory } = loadPersistence(makeStorage(), []);
    const h = {
        a: { firstSeen: '2026-01-01T00:00:00Z', lastSeen: '2026-02-01T00:00:00Z' },
        b: { firstSeen: '2026-01-05T00:00:00Z', lastSeen: '2026-02-01T00:00:00Z' },
        c: { firstSeen: '2026-01-01T00:00:00Z', lastSeen: '2026-03-01T00:00:00Z' },
        pinned1: { firstSeen: '2020-01-01T00:00:00Z', lastSeen: '2020-01-01T00:00:00Z' },
        pinned2: { firstSeen: '2020-01-01T00:00:00Z', lastSeen: '2020-01-01T00:00:00Z' },
    };
    trimDeviceHistory(h, new Set(['pinned1', 'pinned2']), 4);
    assert.deepEqual(Object.keys(h).sort(), ['b', 'c', 'pinned1', 'pinned2']);
    trimDeviceHistory(h, new Set(['pinned1', 'pinned2']), 1);
    assert.deepEqual(Object.keys(h).sort(), ['pinned1', 'pinned2'], 'pinned MACs outlive even a cap below their count');
});

test('V1: a full quota sheds remembered MACs first, keeping the loaded ones', () => {
    const storage = makeStorage();
    const old = Array.from({ length: 2000 }, (_, i) => mac(i));
    loadPersistence(storage, [clientSnapshot('2026-01-01T00:00:00Z', old)]).window.updateDeviceHistory();
    const stored = storage.getItem('ps_networkmapper_device_history_v2');
    const p = loadPersistence(storage, [clientSnapshot('2026-09-01T10:00:00Z', [mac(5000), mac(5001)])]);
    const h = p.window.updateDeviceHistory();
    assert.equal(Object.keys(h).length, 2002);
    assert.equal(h[mac(7)].firstSeen, '2026-01-01T00:00:00Z');
    assert.deepEqual(p.window.getHistoryStorageProblems(), []);

    // A quota that holds about a third of it: the loaded MACs stay, older ones go, no notice.
    const tight = makeStorage(Math.floor(stored.length / 3));
    tight.store.set('ps_networkmapper_device_history_v2', stored); // already over quota, as a real one can be
    const q = loadPersistence(tight, [clientSnapshot('2026-09-01T10:00:00Z', [mac(5000), mac(5001)])]);
    const kept = q.window.updateDeviceHistory();
    assert.ok(kept[mac(5000)] && kept[mac(5001)]);
    assert.ok(tight.getItem('ps_networkmapper_device_history_v2').length < stored.length, 'a smaller history was saved');
    assert.deepEqual(q.window.getHistoryStorageProblems(), []);
});

test('V1: a quota too small even for the loaded MACs shows a notice instead of only a console warning', () => {
    const p = loadPersistence(makeStorage(100), [clientSnapshot('2026-09-01T10:00:00Z', Array.from({ length: 50 }, (_, i) => mac(i)))]);
    const h = p.window.updateDeviceHistory();
    assert.equal(h.newBySnapshot['2026-09-01T10:00:00Z'], 50, 'the answer for what is loaded is still right');
    assert.equal(p.window.getHistoryStorageProblems().length, 1);
    assert.match(p.window.historyStorageNoticeHtml(), /history-storage-notice[\s\S]*browser storage is full/);
});

test('V8: a corrupt stored value ("null", an array, a bad entry) is an empty history, not a throw', () => {
    for (const bad of ['null', '[]', '42', '"x"', '{not json', JSON.stringify({ 'aa:bb:cc:dd:ee:ff': null })]) {
        const storage = makeStorage();
        storage.setItem('ps_networkmapper_device_history_v2', bad);
        storage.setItem('ps_networkmapper_alarm_history_v3', bad);
        const p = loadPersistence(storage, [clientSnapshot('2026-09-01T10:00:00Z', ['aa:bb:cc:dd:ee:ff'])]);
        const h = p.window.updateDeviceHistory();
        assert.equal(h['aa:bb:cc:dd:ee:ff'].firstSeen, '2026-09-01T10:00:00Z', `stored ${bad}`);
        assert.ok(p.window.updateAlarmHistory(), `stored ${bad}`);
    }
});

function fleetDay(date, devices, alarmsFor = () => 0, uptimeFor = () => 'boot-1') {
    return {
        scanTimestamp: date + 'T10:00:00Z',
        topology: devices.map((n) => ({ DeviceIP: '10.0.0.' + n, Hostname: 'sw' + n, Alarms: Array.from({ length: alarmsFor(n, date) }, () => ({})), Uptime: uptimeFor(n, date) })),
    };
}
const dayAfter = (date, n) => new Date(Date.parse(date + 'T00:00:00Z') + n * 86400000).toISOString().slice(0, 10);

test('V5: quiet days are not stored, yet read back as quiet; a missing day stays "not crawled"', () => {
    const storage = makeStorage();
    const days = [0, 1, 2, 3].map((n) => dayAfter('2026-09-01', n));
    const snaps = days.map((d) => fleetDay(d, d === days[2] ? [1] : [1, 2], (n, date) => (n === 1 && date === days[1] ? 2 : 0),
        (n, date) => (n === 2 && date === days[3] ? 'boot-2' : 'boot-1')));
    const p = loadPersistence(storage, snaps);
    const live = p.window.updateAlarmHistory();
    const raw = storage.getItem('ps_networkmapper_alarm_history_v3');
    assert.ok(!/alarmCount/.test(raw) && !/\[0\]/.test(raw), 'no quiet day is written');
    const stored = JSON.parse(raw);
    assert.deepEqual(stored.devices['hostname:sw1'].days, { [days[1]]: [2] });
    assert.deepEqual(stored.devices['hostname:sw2'].days, { [days[3]]: [0, 1] });
    assert.deepEqual(stored.devices['hostname:sw2'].miss, [days[2]]);

    // Reloaded with nothing loaded: the same days, quiet ones included, as the heatmap read them.
    const reread = loadPersistence(storage, []).window.updateAlarmHistory();
    for (const id of ['hostname:sw1', 'hostname:sw2']) assert.deepEqual(reread[id].days, live[id].days, id);
    assert.deepEqual(reread['hostname:sw1'].days[days[0]], { alarmCount: 0, rebooted: false });
    assert.equal(reread['hostname:sw2'].days[days[2]], undefined, 'sw2 was not crawled that day');
    assert.equal(reread['hostname:sw2'].days[days[3]].rebooted, true);
});

test('V5: devices not seen for 180 days are retired, and the stored size is bounded', () => {
    const storage = makeStorage();
    const p = loadPersistence(storage, [fleetDay('2026-01-01', [1, 2, 3], () => 1)]);
    p.window.updateAlarmHistory();
    p.holder.snapshots = [fleetDay('2026-09-01', [1], () => 1)];
    const h = p.window.updateAlarmHistory();
    assert.deepEqual(Object.keys(h), ['hostname:sw1'], 'sw2 and sw3 were last seen 243 days before the newest crawl');

    // 350 devices with a standing alarm every day for 550 days: 9M characters if quiet days were stored.
    const big = makeStorage();
    const ids = Array.from({ length: 350 }, (_, i) => i + 1);
    const q = loadPersistence(big, []);
    for (let start = 0; start < 550; start += 50) {
        q.holder.snapshots = Array.from({ length: 50 }, (_, i) => fleetDay(dayAfter('2025-01-01', start + i), ids, () => 3));
        q.window.updateAlarmHistory();
    }
    const text = big.getItem('ps_networkmapper_alarm_history_v3');
    assert.ok(text.length <= 1500000, `stored ${text.length} characters`);
    const kept = JSON.parse(text).crawled;
    assert.equal(kept[kept.length - 1], dayAfter('2025-01-01', 549), 'the newest days are the ones kept');
    assert.deepEqual(q.window.getHistoryStorageProblems(), []);
});

test('V5: a failed alarm-history save is reported on screen', () => {
    const p = loadPersistence(makeStorage(50), [fleetDay('2026-09-01', [1, 2], () => 1)]);
    const h = p.window.updateAlarmHistory();
    assert.equal(h['hostname:sw1'].days['2026-09-01'].alarmCount, 1, 'the loaded days still render');
    assert.match(p.window.historyStorageNoticeHtml(), /alarm\/reboot history could not be saved/);
});

// ---------------------------------------------------------------------------------------------
// junos-time.js and dashboard.js "Recently Rebooted" (V2)
// ---------------------------------------------------------------------------------------------

test('V2: Junos boot stamps parse in non-US zones, and an ambiguous or unknown zone is null', () => {
    const p = JunosTime.parseJunosTimestampMs;
    assert.equal(p('2026-03-12 15:32:07 CET'), Date.parse('2026-03-12T14:32:07Z'));
    assert.equal(p('2026-09-08 16:22:07 CEST'), Date.parse('2026-09-08T14:22:07Z'));
    assert.equal(p('2026-09-08 23:22:07 AEST'), Date.parse('2026-09-08T13:22:07Z'));
    assert.equal(p('2026-09-08 10:22:07 EDT'), Date.parse('2026-09-08T14:22:07Z'));
    assert.equal(p('2026-09-08 14:22:07 UTC (2w0d 01:03 ago)'), Date.parse('2026-09-08T14:22:07Z'));
    assert.equal(p('2026-09-08 16:22:07 +0200'), Date.parse('2026-09-08T14:22:07Z'));
    assert.equal(p('2026-09-08T14:22:07.000Z'), Date.parse('2026-09-08T14:22:07Z'));
    assert.equal(p('2026-09-08 14:22:07 IST'), null);
    assert.equal(p('2026-09-08 14:22:07 XYZ'), null);
    assert.equal(p('2026-09-08 14:22:07'), null);
    assert.equal(p('Unknown'), null);
    // Other zone-less formats are null too, not read as the browser's local time by Date.parse.
    assert.equal(p('Thu Mar 12 15:32:07 2026'), null);
    assert.equal(p('2026/03/12 15:32:07'), null);
    assert.equal(p('Thu, 12 Mar 2026 15:32:07 GMT'), Date.parse('2026-03-12T15:32:07Z'));
    assert.equal(p('Thu, 12 Mar 2026 15:32:07 +0100'), Date.parse('2026-03-12T14:32:07Z'));
});

function loadBootAge() {
    const window = { asArray, parseTimestampMs, parseJunosTimestampMs: JunosTime.parseJunosTimestampMs };
    return lift('dashboard.js', [/function deviceBootAgeMinutes\(d, snapTimeMs\)[\s\S]*?\n\}/],
        ['deviceBootAgeMinutes'], ['window'], [window]).deviceBootAgeMinutes;
}

test('V2: Recently Rebooted reads UptimeSeconds, then FpcUptimes, and the CET string only as a fallback', () => {
    const age = loadBootAge();
    const snap = Date.parse('2026-09-08T14:32:07Z');
    // A CET switch with the numeric uptime: the string is never consulted.
    assert.equal(age({ UptimeSeconds: 600, Uptime: '2026-09-08 16:22:07 CEST' }, snap), 10);
    assert.equal(age({ UptimeSeconds: 600, Uptime: 'garbage' }, snap), 10);
    assert.equal(age({ UptimeSeconds: null, FpcUptimes: [{ FPC: '0', UptimeSeconds: 90000 }, { FPC: '1', UptimeSeconds: 1200 }] }, snap), 20);
    // Neither: the boot stamp, zone and all, against the device's own capture time.
    assert.equal(age({ Uptime: '2026-09-08 16:22:07 CEST' }, snap), 10);
    assert.equal(age({ Uptime: '2026-09-08 16:22:07 CEST', CaptureTimestamp: '2026-09-08T14:42:07Z' }, snap), 20);
    assert.equal(age({ Uptime: 'Unknown' }, snap), null);
    assert.equal(age({ Uptime: '2026-09-08 16:22:07 IST' }, snap), null);
    assert.equal(age({ Uptime: '2026-09-08 16:22:07 CEST' }, null), null);
});

test('V2: rules.js reads a CET boot stamp when UptimeSeconds is missing', async () => {
    const src = read('rules.js');
    assert.match(src, /var booted = junosTimeMs\(device \? device\.Uptime : null\)/);
    assert.match(src, /function alarmTimeMs\(text\) \{\s*var ms = junosTimeMs\(text\)/);
    // And no other web-src script still feeds a Junos stamp to new Date() / parseTimestampMs.
    for (const file of fs.readdirSync(new URL('..', import.meta.url)).filter((f) => f.endsWith('.js'))) {
        const text = read(file);
        assert.doesNotMatch(text, /(parseTimestampMs|new Date|Date\.parse)\([^)]*\.(Uptime|LastConfigured)\b/, file);
    }
});

// ---------------------------------------------------------------------------------------------
// dashboard.js minor items (V8)
// ---------------------------------------------------------------------------------------------

function loadConfigChanges(snapshots, active) {
    const window = { asArray, parseTimestampMs, resolveDeviceIdentity: (d) => 'ip:' + d.DeviceIP };
    return lift('dashboard.js', [/function computeConfigChanges\(snapshotIndex\)[\s\S]*?\n\}/],
        ['computeConfigChanges'], ['window', 'loadedSnapshots', 'activeSnapshotIndex'], [window, snapshots, active]).computeConfigChanges;
}

test('V8: Config Changed compares the snapshot on screen with the capture before it', () => {
    const snap = (ts, cfg) => ({ scanTimestamp: ts, topology: [{ DeviceIP: '10.0.0.1', Hostname: 'sw1', Configuration: cfg }] });
    // Loaded out of order on purpose: "before" is by capture time, not load order.
    const snapshots = [snap('2026-09-03T00:00:00Z', 'C'), snap('2026-09-01T00:00:00Z', 'A'), snap('2026-09-02T00:00:00Z', 'B'), snap('2026-09-04T00:00:00Z', 'C')];
    assert.deepEqual(loadConfigChanges(snapshots, 0)(), [{ deviceIp: '10.0.0.1', hostname: 'sw1', newIdx: 0, oldIdx: 2 }]);
    assert.deepEqual(loadConfigChanges(snapshots, 3)(), [], 'the newest equals the one before it, whatever changed earlier');
    assert.deepEqual(loadConfigChanges(snapshots, 1)(), [], 'nothing before the oldest');
    assert.deepEqual(loadConfigChanges(snapshots, 3)(2), [{ deviceIp: '10.0.0.1', hostname: 'sw1', newIdx: 2, oldIdx: 1 }]);
    assert.equal(loadConfigChanges([snap(null, 'A'), snap('2026-09-01T00:00:00Z', 'B')], 0)(), null);
});

test('V8: an irb with secondary addresses counts clients in every one of its subnets', () => {
    const src = read('dashboard.js');
    const pick = (re) => src.match(re)[0];
    const fn = new Function('console', [
        pick(/function extractSubnetsFromConfigs\(devices\)[\s\S]*?\n\}/),
        pick(/function subnetSetKey\(subnets\)[\s\S]*?\n\}/),
        'return extractSubnetsFromConfigs;',
    ].join('\n'))({ warn() {} });
    const config = [
        'set interfaces irb unit 10 family inet address 10.1.0.1/24',
        'set interfaces irb unit 10 family inet address 10.1.1.1/24',
        'set interfaces irb unit 10 family inet address 10.1.1.1/24',
        'set vlans users l3-interface irb.10',
    ].join('\n');
    const subnets = fn([{ DeviceIP: '10.0.0.1', Configuration: config }]).get('users');
    assert.deepEqual(subnets, [{ ip: '10.1.0.1', prefix: 24 }, { ip: '10.1.1.1', prefix: 24 }]);
    // The same set in another order on a second device is not a conflict.
    const reordered = config.split('\n').reverse().join('\n');
    const warnings = [];
    new Function('console', [
        pick(/function extractSubnetsFromConfigs\(devices\)[\s\S]*?\n\}/),
        pick(/function subnetSetKey\(subnets\)[\s\S]*?\n\}/),
        'return extractSubnetsFromConfigs;',
    ].join('\n'))({ warn: (...a) => warnings.push(a) })([{ Configuration: config }, { Configuration: reordered }]);
    assert.deepEqual(warnings, []);
    assert.match(src, /measurable\.some\(x => networkBase\(n, x\.prefix\) === networkBase\(ipToInt\(x\.ip\), x\.prefix\)\)/);
});

test('V8: the client sort is a consistent order for null, IPv6 and Unknown addresses', async () => {
    global.window = global.window || {};
    global.window.addEventListener = global.window.addEventListener || (() => {});
    global.window.location = global.window.location || { href: 'http://localhost/' };
    await import('../utils.js');
    const cmp = global.window.compareClientIps;
    const ips = ['Unknown', '10.0.0.10', null, 'fe80::1', '10.0.0.9', '', '2001:db8::1', '192.168.1.1', undefined, '10.0.0.10'];
    const expected = ['10.0.0.9', '10.0.0.10', '10.0.0.10', '192.168.1.1', '2001:db8::1', 'fe80::1', 'Unknown', null, '', undefined];
    for (let r = 0; r < 20; r++) {
        const shuffled = ips.slice().sort(() => Math.random() - 0.5);
        const sorted = shuffled.sort(cmp);
        assert.deepEqual(sorted.slice(0, 6), expected.slice(0, 6));
        assert.equal(sorted.slice(6).every((x) => x === 'Unknown' || x === null || x === '' || x === undefined), true);
    }
    for (const a of ips) for (const b of ips) assert.ok(!Number.isNaN(cmp(a, b)), `${a} vs ${b}`);
    assert.doesNotMatch(read('drawer.js'), /Number\(String\(a\.IP\)/);
});

// ---------------------------------------------------------------------------------------------
// app.js (V6, V7) and scan-network.js (V7)
// ---------------------------------------------------------------------------------------------

test('V6: a single-device Topology written as an object loads as a one-element array', async () => {
    const window = { asArray };
    const { parse } = lift('app.js', [/window\.parseSnapshotText = async function[\s\S]*?\n\};/], ['parse: window.parseSnapshotText'], ['window'], [window]);
    const one = await parse('one.json', JSON.stringify({ ScanTimestamp: '2026-09-01T00:00:00Z', Topology: { DeviceIP: '10.0.0.1', Clients: { MAC: 'aa' } } }));
    assert.ok(Array.isArray(one.topology));
    assert.equal(one.topology.length, 1);
    assert.deepEqual(one.topology[0].TrueClients, [{ MAC: 'aa' }]);
    await assert.rejects(parse('none.json', '{}'), /missing 'Topology'/);
});

function loadProcessSelectedFiles(existing, holder = {}) {
    const el = () => ({ disabled: false, style: {}, innerHTML: '', value: '' });
    const elements = {};
    const document = { getElementById: (id) => (elements[id] = elements[id] || el()) };
    const calls = { status: [], active: null };
    const window = {
        asArray, parseTimestampMs,
        closeDrawer() { calls.closed = (calls.closed || 0) + 1; }, closeLocationEditor() {},
        openRightDrawer: (ip) => { calls.reopened = ip; }, setStatus: (m) => calls.status.push(m), showProgress() {}, hideProgress() {},
        buildSearchIndex() {}, renderSnapshotSwitcher() {}, updateDeviceHistory() {},
        setActiveSnapshot: async (i) => { calls.active = i; },
        parseSnapshotText: async (name, text) => ({ sourceFile: name, scanTimestamp: JSON.parse(text).ScanTimestamp, crawlInfo: JSON.parse(text).CrawlInfo || null, topology: JSON.parse(text).Topology }),
    };
    // The real quick-check helpers from utils.js (processSelectedFiles trims quick snapshots with them).
    const utilsSrc = read('utils.js');
    for (const re of [/window\.isQuickCheckInfo = function[\s\S]*?\n\};/, /window\.trimQuickSnapshots = function[\s\S]*?\n\};/]) {
        const m = utilsSrc.match(re); assert.ok(m, String(re));
        new Function('window', m[0])(window);
    }
    const src = read('app.js');
    const pick = (re) => { const m = src.match(re); assert.ok(m, String(re)); return m[0]; };
    const body = [
        'var loadFilesGeneration = 0, searchHighlightQuery = "", globalTopologyData = [{}];',
        'var currentSelectedNodeData = holder.open || null, deviceByIp = holder.deviceByIp || new Map();',
        'var loadedSnapshots = existing;',
        'function nextPaint() { return Promise.resolve(); }',
        'function setTimeout(fn) { fn(); }',
        pick(/function readSnapshotSource\(source\)[\s\S]*?\n\}/),
        pick(/var MAX_LOADED_CRAWLS = \d+;\nwindow\.capLoadedCrawls = function[\s\S]*?\n\};/),
        pick(/window\.processSelectedFiles = async function[\s\S]*?\n\};/),
        'return { get loaded() { return loadedSnapshots; } };',
    ].join('\n');
    const api = new Function('window', 'document', 'existing', 'holder', body)(window, document, existing, holder);
    return { window, calls, api };
}

const source = (name, ts) => ({ name, fetchText: async () => JSON.stringify({ ScanTimestamp: ts, Topology: [{ DeviceIP: '10.0.0.1' }] }) });

test('V7: a finished Network Scan is added beside the loaded snapshots and shown', async () => {
    const older = [
        { sourceFile: 'NetworkMap_a.json', scanTimestamp: '2026-09-01T00:00:00Z', topology: [] },
        { sourceFile: 'NetworkMap_b.json', scanTimestamp: '2026-09-02T00:00:00Z', topology: [] },
    ];
    const { window, calls, api } = loadProcessSelectedFiles(older.slice());
    await window.processSelectedFiles([source('NetworkMap_c.json', '2026-09-03T00:00:00Z')], { addToLoaded: true });
    assert.deepEqual(api.loaded.map((s) => s.sourceFile), ['NetworkMap_a.json', 'NetworkMap_b.json', 'NetworkMap_c.json']);
    assert.equal(calls.active, 2);
    assert.match(calls.status.at(-1), /added to the 2 snapshots already loaded \(3 in all\)/);

    // Same file name again replaces that one entry only; a manual load still replaces everything.
    await window.processSelectedFiles([source('NetworkMap_c.json', '2026-09-03T00:00:00Z')], { addToLoaded: true });
    assert.equal(api.loaded.length, 3);
    await window.processSelectedFiles([source('NetworkMap_d.json', '2026-09-04T00:00:00Z')]);
    assert.deepEqual(api.loaded.map((s) => s.sourceFile), ['NetworkMap_d.json']);
});

test('quick check: its snapshot joins the loaded ones, says it is a quick check, and quick snapshots never pile up', async () => {
    const quick = (name, ts) => ({ name, fetchText: async () => JSON.stringify({ ScanTimestamp: ts, CrawlInfo: { Mode: 'quick', DetailsFrom: '2026-09-01T00:00:00Z' }, Topology: [{ DeviceIP: '10.0.0.1' }] }) });
    const { window, calls, api } = loadProcessSelectedFiles([{ sourceFile: 'NetworkMap_a.json', scanTimestamp: '2026-09-01T00:00:00Z', crawlInfo: { Mode: 'warm' }, topology: [] }]);
    for (let i = 1; i <= 5; i++) {
        await window.processSelectedFiles([quick('NetworkMap_q' + i + '_quick.json', '2026-09-01T00:0' + i + ':00Z')], { addToLoaded: true });
    }
    assert.deepEqual(api.loaded.map((s) => s.sourceFile), ['NetworkMap_a.json', 'NetworkMap_q3_quick.json', 'NetworkMap_q4_quick.json', 'NetworkMap_q5_quick.json']);
    assert.equal(calls.active, 3);
    assert.match(calls.status.at(-1), /^Loaded the quick check: status of 1 devices updated; other details are from the last crawl \(4 snapshots loaded\)\.$/);
});

test('V7: scan completion hands processSelectedFiles a lazy source with addToLoaded, and says so up front', () => {
    const src = read('scan-network.js');
    assert.match(src, /processSelectedFiles\(\[source\], \{ addToLoaded: true \}\)/);
    assert.doesNotMatch(src, /new File\(/, 'no File round trip of the whole snapshot');
    assert.match(src, /added alongside the snapshots already loaded/);
    assert.doesNotMatch(src, /will replace the currently-loaded data/);
});

// Scheduled crawls every few minutes into a page that stays open: each used to stay loaded for good.
test('a page left open keeps the 20 newest crawls as scheduled crawls keep arriving', async () => {
    const { window, api } = loadProcessSelectedFiles([]);
    await window.processSelectedFiles([source('NetworkMap_000.json', '2026-09-01T00:00:00Z')]);
    for (let i = 1; i < 30; i++) {
        const ts = new Date(Date.UTC(2026, 8, 1, 0, i * 10)).toISOString();
        await window.processSelectedFiles([source('NetworkMap_' + String(i).padStart(3, '0') + '.json', ts)], { addToLoaded: true });
    }
    assert.equal(api.loaded.length, 20);
    assert.equal(api.loaded[0].sourceFile, 'NetworkMap_010.json', 'the oldest went first');
    assert.equal(api.loaded[19].sourceFile, 'NetworkMap_029.json');
});

// The drawer used to close on every scheduled crawl or quick check, every few minutes, under the reader.
test('a snapshot that arrives while a device is open reopens the drawer on that device', async () => {
    const holder = { open: { DeviceIP: '10.0.0.1' }, deviceByIp: new Map([['10.0.0.1', {}]]) };
    const existing = [{ sourceFile: 'NetworkMap_a.json', scanTimestamp: '2026-09-01T00:00:00Z', crawlInfo: null, topology: [] }];
    const { window, calls } = loadProcessSelectedFiles(existing, holder);
    await window.processSelectedFiles([source('NetworkMap_b.json', '2026-09-02T00:00:00Z')], { addToLoaded: true });
    assert.equal(calls.reopened, '10.0.0.1');

    const gone = loadProcessSelectedFiles(existing, { open: { DeviceIP: '10.9.9.9' }, deviceByIp: new Map() });
    await gone.window.processSelectedFiles([source('NetworkMap_b.json', '2026-09-02T00:00:00Z')], { addToLoaded: true });
    assert.equal(gone.calls.reopened, undefined, 'a device not in the new snapshot stays closed');

    const manual = loadProcessSelectedFiles(existing, holder);
    await manual.window.processSelectedFiles([source('NetworkMap_c.json', '2026-09-03T00:00:00Z')]);
    assert.equal(manual.calls.reopened, undefined, 'a file the user loaded replaces the view');
});

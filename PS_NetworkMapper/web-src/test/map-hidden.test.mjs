import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

// map-hidden.js: devices hidden from the physical map (settings.hiddenDevices). The pure part - rule
// matching, the one filter helper, the change/undo algebra and the 409 merge-retry - is loaded through
// require; the browser part (ghosts, chip, multi-select, toast with Undo, the Settings list) is run
// against a small fake DOM and a fake GeoMap (geo-map.js).
const require = createRequire(import.meta.url);
const H = require('../map-hidden.js');
const src = fs.readFileSync(new URL('../map-hidden.js', import.meta.url), 'utf8');
const mapSrc = fs.readFileSync(new URL('../map.js', import.meta.url), 'utf8');
const graphSrc = fs.readFileSync(new URL('../graph.js', import.meta.url), 'utf8');
const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');

const member = (FPC, Role, Serial, Model = 'EX4300-48P') => ({ FPC: String(FPC), Role, Serial, Model, Status: 'Prsnt' });
const VC = { DeviceIP: '10.4.1.5', Hostname: 'uw-core-vc1', StackMembers: [member(1, 'Backup', 'BK0001'), member(0, 'Master', 'MS0000'), member(2, 'Linecard', 'LC0002', 'EX4300-24T')] };
const LAB = { DeviceIP: '10.4.9.20', Hostname: 'lab-sw1', StackMembers: [member(0, 'Standalone', 'LAB0001', 'EX2300-24P')] };
const LAB2 = { DeviceIP: '10.4.9.21', Hostname: 'LAB-sw2', StackMembers: member(0, 'Standalone', 'LAB0002', 'EX2300-48P') };
const ACC = { DeviceIP: '10.4.2.7', Hostname: 'uw-acc-07', StackMembers: [member(0, 'Standalone', 'ACC0007', 'EX3400-48P')] };
const NOSERIAL = { DeviceIP: '10.4.3.3', Hostname: 'Unknown', StackMembers: [] };
const FLEET = [VC, LAB, LAB2, ACC, NOSERIAL];

// ---- rules ----

test('IPv4 parsing and ranges: CIDR is normalized to its network, a dash range is inclusive, junk is refused', () => {
    assert.equal(H.ipToInt('10.4.1.5'), 10 * 16777216 + 4 * 65536 + 256 + 5);
    assert.equal(H.ipToInt('10.4.1.256'), null);
    assert.equal(H.ipToInt('10.4.1'), null);
    const r = H.parseRange('10.4.9.77/24');
    assert.equal(r.lo, H.ipToInt('10.4.9.0'));
    assert.equal(r.hi, H.ipToInt('10.4.9.255'));
    assert.deepEqual(H.parseRange('10.4.9.10 - 10.4.9.40'), { lo: H.ipToInt('10.4.9.10'), hi: H.ipToInt('10.4.9.40'), bits: null });
    assert.equal(H.parseRange('10.4.9.40-10.4.9.10'), null, 'reversed');
    assert.equal(H.parseRange('10.4.9.0/33'), null);
    assert.equal(H.parseRange('10.4.9.0'), null, 'a bare address is the ip kind, not a range');
});

test('validateRule: each kind normalizes what it can and refuses with a sentence that says how to fix it', () => {
    assert.deepEqual(H.validateRule('ip', ' 10.4.1.7 '), { ok: true, value: '10.4.1.7' });
    assert.deepEqual(H.validateRule('range', '10.4.9.77/24'), { ok: true, value: '10.4.9.0/24' });
    assert.deepEqual(H.validateRule('range', '10.4.9.10-10.4.9.40'), { ok: true, value: '10.4.9.10-10.4.9.40' });
    assert.deepEqual(H.validateRule('hostname', 'lab-*'), { ok: true, value: 'lab-*' });
    assert.deepEqual(H.validateRule('model', 'EX2300-*'), { ok: true, value: 'EX2300-*' });
    assert.deepEqual(H.validateRule('serial', 'JN11AA22BB33'), { ok: true, value: 'JN11AA22BB33' });
    assert.match(H.validateRule('hostname', '*').error, /would hide every device/);
    assert.match(H.validateRule('hostname', '*.*').error, /would hide every device/);
    assert.match(H.validateRule('hostname', 'lab sw').error, /hostname glob has letters/);
    assert.match(H.validateRule('model', 'EX<2300>').error, /model glob/);
    assert.match(H.validateRule('range', '10.0.0.0/4').error, /wider than \/8/);
    assert.match(H.validateRule('range', '10.4.9').error, /not an IPv4 range/);
    assert.match(H.validateRule('ip', '10.4.1.300').error, /not an IPv4 address/);
    assert.match(H.validateRule('mac', 'aa').error, /Choose what the rule matches/);
    assert.match(H.validateRule('serial', '').error, /Type what to match/);
});

test('globs: * and ? only, the rest literal, the whole name, any case', () => {
    const re = H.globToRegExp('lab-?w*');
    assert.ok(re.test('LAB-sw1'));
    assert.ok(!re.test('xlab-sw1'));
    assert.ok(!H.globToRegExp('a.b').test('axb'), 'a dot is a dot');
    assert.ok(H.globToRegExp('EX2300-*').test('ex2300-24p'));
});

test('matching by IP, by serial (any case), by hostname and model globs, and by CIDR / range', () => {
    assert.ok(H.entryMatches({ kind: 'ip', value: '10.4.2.7' }, ACC));
    assert.ok(!H.entryMatches({ kind: 'ip', value: '10.4.2.70' }, ACC), 'an IP never matches by prefix');
    assert.ok(H.entryMatches({ kind: 'serial', value: 'acc0007' }, ACC));
    assert.ok(H.entryMatches({ kind: 'hostname', value: 'lab-*' }, LAB2), 'LAB-sw2: any case');
    assert.ok(!H.entryMatches({ kind: 'hostname', value: 'lab-*' }, NOSERIAL), "an 'Unknown' hostname matches nothing");
    assert.ok(H.entryMatches({ kind: 'model', value: 'EX2300-*' }, LAB));
    assert.ok(H.entryMatches({ kind: 'model', value: 'EX4300-24T' }, VC), 'a model glob looks at every member of a stack');
    assert.ok(H.entryMatches({ kind: 'range', value: '10.4.9.0/24' }, LAB2));
    assert.ok(!H.entryMatches({ kind: 'range', value: '10.4.9.0/24' }, ACC));
    assert.ok(H.entryMatches({ kind: 'range', value: '10.4.2.1-10.4.2.7' }, ACC), 'the top of a range is included');
    assert.deepEqual(H.matchingDevices({ kind: 'hostname', value: 'lab-*' }, FLEET).map(d => d.DeviceIP), ['10.4.9.20', '10.4.9.21']);
});

// ---- stacks ----

test('a stack is one device: it is keyed by its master serial and any member serial still hides all of it', () => {
    const e = H.entryForDevice(VC, { note: 'core', by: 'alice', at: '2026-12-16T10:00:00Z' });
    assert.deepEqual(e, { kind: 'serial', value: 'MS0000', name: 'uw-core-vc1', note: 'core', by: 'alice', at: '2026-12-16T10:00:00Z', diagram: false });
    // After a master switchover the old master's serial is a backup's: still the same stack, still hidden.
    const switched = { ...VC, StackMembers: [member(0, 'Backup', 'MS0000'), member(1, 'Master', 'BK0001')] };
    assert.ok(H.entryMatches(e, switched));
    // An entry for a member's serial (written by hand in Settings) hides the whole stack, never one member.
    assert.ok(H.entryMatches({ kind: 'serial', value: 'LC0002' }, VC));
    const ks = H.deviceKeys(VC);
    assert.deepEqual(ks.serials.sort(), ['BK0001', 'LC0002', 'MS0000']);
    assert.equal(ks.master, 'MS0000');
});

test('a device without a serial is keyed by its IP; a one-member stack that PowerShell unrolled still has its serial', () => {
    assert.deepEqual(H.entryForDevice(NOSERIAL), { kind: 'ip', value: '10.4.3.3', name: '10.4.3.3', note: '', by: '', at: '', diagram: false });
    assert.equal(H.entryForDevice(LAB2).value, 'LAB0002');
});

// ---- the one filter helper ----

function bindList(list, devices = FLEET) {
    const byIp = new Map(devices.map(d => [d.DeviceIP, d]));
    let current = list;
    H._bind({ list: () => current, resolve: ip => byIp.get(ip) || null });
    return { set: l => { current = l; } };
}

test('isHidden / filterDevices take a device record, a {ip} marker entry or an IP string, and agree', () => {
    bindList([{ kind: 'serial', value: 'MS0000' }, { kind: 'hostname', value: 'lab-*', diagram: true }]);
    assert.ok(H.isHidden(VC));
    assert.ok(H.isHidden('10.4.1.5'));
    assert.ok(H.isHidden({ ip: '10.4.9.21', hostname: 'LAB-sw2' }));
    assert.ok(!H.isHidden(ACC));
    assert.ok(!H.isHidden('10.99.0.1'), 'an IP not in the snapshot is matched only by IP rules');
    assert.deepEqual(H.filterDevices(FLEET).map(d => d.DeviceIP), ['10.4.2.7', '10.4.3.3']);
    assert.deepEqual(H.filterDevices(['10.4.1.5', '10.4.2.7']), ['10.4.2.7']);
    assert.deepEqual([...H.hiddenIps(FLEET)].sort(), ['10.4.1.5', '10.4.9.20', '10.4.9.21']);
    assert.deepEqual([...H.diagramHiddenIps(FLEET)].sort(), ['10.4.9.20', '10.4.9.21'], 'only entries that say "Also hide in Diagram"');
    assert.equal(H.hiddenBy(LAB).value, 'lab-*');
});

test('the helper follows the loaded list: a new list (a save, a reload) is compiled afresh, the old answers are not cached', () => {
    const b = bindList([]);
    assert.ok(!H.isHidden(ACC));
    b.set([{ kind: 'ip', value: '10.4.2.7' }]);
    assert.ok(H.isHidden(ACC));
    b.set([]);
    assert.ok(!H.isHidden(ACC));
});

// ---- changes and undo ----

test('add / remove / edit, each with an undo that puts the list back exactly', () => {
    const a = { kind: 'serial', value: 'ACC0007', name: 'uw-acc-07', note: '', by: 'alice', at: 't', diagram: false };
    const r = { kind: 'range', value: '10.4.9.0/24', name: '', note: 'lab', by: 'bob', at: 't', diagram: false };
    const start = [r];
    const add = H.applyChange(start, { op: 'add', entries: [a] });
    assert.equal(add.entries.length, 2);
    assert.deepEqual(H.applyChange(add.entries, H.invertChange(add.applied)).entries, start);
    const rm = H.applyChange(add.entries, { op: 'remove', keys: ['range:10.4.9.0/24'] });
    assert.deepEqual(rm.entries, [a]);
    assert.deepEqual(H.applyChange(rm.entries, H.invertChange(rm.applied)).entries.map(H.entryKey).sort(), add.entries.map(H.entryKey).sort());
    const ed = H.applyChange(add.entries, { op: 'edit', key: 'serial:acc0007', patch: { note: 'decommissioned', diagram: true } });
    assert.equal(ed.entries[1].note, 'decommissioned');
    assert.deepEqual(H.applyChange(ed.entries, H.invertChange(ed.applied)).entries, add.entries);
    // Hiding something already hidden adds nothing, so its undo removes nothing.
    const again = H.applyChange(add.entries, { op: 'add', entries: [{ ...a, by: 'carol' }] });
    assert.equal(again.entries.length, 2);
    assert.deepEqual(again.applied.entries, []);
    assert.ok(H.applyChange(start, { op: 'edit', key: 'serial:nope', patch: { note: 'x' } }).missing);
});

// ---- saving: If-Match, and the 409 merge-retry ----

function fakeServer(initial) {
    const srv = { config: { devices: [{ key: 'S1', keyType: 'serial', lat: 1, lng: 2 }], credentials: { username: 'u', password: 'p' }, settings: { cpuWarnPct: 70, hiddenDevices: initial || [] } }, version: 1, posts: [], conflictNext: 0 };
    srv.fetch = async (url, init) => {
        const body = JSON.parse(init.body);
        srv.posts.push({ url, ifMatch: init.headers['If-Match'], body });
        if (srv.conflictNext > 0) { srv.conflictNext--; srv.version++; return new Response(JSON.stringify({ error: 'Settings were changed by bob at 10:00 - reload.', reason: 'conflict' }), { status: 409 }); }
        if (init.headers['If-Match'] !== '"v' + srv.version + '"') return new Response(JSON.stringify({ error: 'stale' }), { status: 409 });
        srv.config = body;
        srv.version++;
        const stamped = (body.settings.hiddenDevices || []).map(e => ({ ...e, by: e.by || 'server' }));
        return new Response(JSON.stringify({ status: 'saved', version: '"v' + srv.version + '"', hiddenDevices: stamped }), { status: 200, headers: { ETag: '"v' + srv.version + '"' } });
    };
    // The tab's copy of the saved configuration.
    srv.tab = { devices: srv.config.devices, credentials: srv.config.credentials, settings: srv.config.settings, version: '"v1"' };
    srv.deps = {
        fetch: srv.fetch,
        current: () => srv.tab,
        reload: async () => { srv.reloads = (srv.reloads || 0) + 1; srv.tab = JSON.parse(JSON.stringify({ ...srv.config, version: '"v' + srv.version + '"' })); },
        commit: (entries, version) => { srv.tab = { ...srv.tab, settings: { ...srv.tab.settings, hiddenDevices: entries }, version }; },
    };
    return srv;
}

test('a hide is the normal save: POST /api/save-config with If-Match and the saved devices, login and settings; the server list and ETag are taken', async () => {
    const srv = fakeServer([]);
    const e = H.entryForDevice(ACC, { by: '', at: 'now' });
    const res = await H.persistChange(srv.deps, { op: 'add', entries: [e] });
    assert.ok(res.ok);
    assert.equal(res.retried, false);
    assert.equal(srv.posts.length, 1);
    assert.equal(srv.posts[0].url, '/api/save-config');
    assert.equal(srv.posts[0].ifMatch, '"v1"');
    assert.deepEqual(srv.posts[0].body.devices, [{ key: 'S1', keyType: 'serial', lat: 1, lng: 2 }], 'saved map locations go back untouched');
    assert.equal(srv.posts[0].body.credentials.username, 'u');
    assert.equal(srv.posts[0].body.settings.cpuWarnPct, 70, 'other settings are carried over');
    assert.equal(srv.tab.version, '"v2"');
    assert.equal(srv.tab.settings.hiddenDevices[0].by, 'server', 'the stamped list from the reply is what the tab keeps');
});

test('409: the tab re-fetches, re-applies the same hide onto the list someone else saved, retries once - both changes survive', async () => {
    const theirs = { kind: 'hostname', value: 'lab-*', name: '', note: 'bob', by: 'bob', at: 't', diagram: false };
    const srv = fakeServer([]);
    // bob saved in between: the server holds his rule, this tab still holds the older version.
    srv.config = { ...srv.config, settings: { ...srv.config.settings, hiddenDevices: [theirs] } };
    srv.version = 2;
    const res = await H.persistChange(srv.deps, { op: 'add', entries: [H.entryForDevice(ACC)] });
    assert.ok(res.ok, res.error);
    assert.equal(res.retried, true);
    assert.equal(srv.reloads, 1);
    assert.equal(srv.posts.length, 2);
    assert.equal(srv.posts[1].ifMatch, '"v2"');
    assert.deepEqual(srv.config.settings.hiddenDevices.map(H.entryKey), ['hostname:lab-*', 'serial:acc0007']);
});

test('409 on an unhide merges too: only the entry this tab removed goes, the one added meanwhile stays', async () => {
    const mine = H.entryForDevice(ACC);
    const srv = fakeServer([mine]);
    srv.config = { ...srv.config, settings: { ...srv.config.settings, hiddenDevices: [mine, { kind: 'ip', value: '10.9.9.9', name: 'x', note: '', by: 'bob', at: 't', diagram: false }] } };
    srv.version = 2;
    const res = await H.persistChange(srv.deps, { op: 'remove', keys: [H.entryKey(mine)] });
    assert.ok(res.ok);
    assert.deepEqual(srv.config.settings.hiddenDevices.map(H.entryKey), ['ip:10.9.9.9']);
});

test('a second 409 is not retried again: it is reported, and nothing is committed', async () => {
    const srv = fakeServer([]);
    srv.conflictNext = 2;
    const res = await H.persistChange(srv.deps, { op: 'add', entries: [H.entryForDevice(ACC)] });
    assert.equal(res.ok, false);
    assert.equal(res.retried, true);
    assert.equal(srv.posts.length, 2, 'one retry, not more');
    assert.match(res.error, /twice/);
    assert.deepEqual(srv.tab.settings.hiddenDevices, srv.config.settings.hiddenDevices);
});

test('refusals and an unreachable server are reported with the reason; an edit of an entry someone removed says so', async () => {
    const srv = fakeServer([]);
    srv.deps.fetch = async () => new Response(JSON.stringify({ error: 'Hidden devices: entry 1 has kind \'mac\'. Nothing was saved.' }), { status: 400 });
    let res = await H.persistChange(srv.deps, { op: 'add', entries: [{ kind: 'mac', value: 'x' }] });
    assert.equal(res.ok, false);
    assert.match(res.error, /^Hidden devices: entry 1/);
    srv.deps.fetch = async () => { throw new Error('Failed to fetch'); };
    res = await H.persistChange(srv.deps, { op: 'add', entries: [H.entryForDevice(ACC)] });
    assert.match(res.error, /Could not reach the server.*Failed to fetch/);
    res = await H.persistChange(fakeServer([]).deps, { op: 'edit', key: 'serial:gone', patch: { note: 'x' } });
    assert.match(res.error, /no longer in the hidden list/);
});

// ---- the Settings list and its preview ----

test('Settings rows: a device entry shows its current name and IP (found by serial after a re-address); a rule shows how many it matches', () => {
    const readdressed = { ...ACC, DeviceIP: '10.4.2.99', Hostname: 'uw-acc-07b' };
    const rows = H.settingsRows([
        { kind: 'serial', value: 'ACC0007', name: 'uw-acc-07', note: 'spare', by: 'alice', at: '2026-12-16T10:00:00Z', diagram: false },
        { kind: 'hostname', value: 'lab-*', name: '', note: '', by: 'bob', at: '2026-12-16T11:00:00Z', diagram: true },
        { kind: 'ip', value: '10.200.0.1', name: 'gone-sw', note: '', by: 'bob', at: '', diagram: false },
    ], [VC, LAB, LAB2, readdressed]);
    assert.deepEqual(rows.map(r => [r.name, r.ip, r.rule, r.count]), [
        ['uw-acc-07b', '10.4.2.99', 'serial ACC0007', 1],
        ['Rule', '', 'hostname lab-*', 2],
        ['gone-sw', '10.200.0.1', 'IP 10.200.0.1', 0],
    ]);
    assert.deepEqual(rows[1].names, ['lab-sw1', 'LAB-sw2']);
    assert.equal(rows[0].by, 'alice');
    assert.equal(rows[1].diagram, true);
});

test('the Add rule preview counts the devices a valid rule would hide and gives the refusal for an invalid one', () => {
    assert.deepEqual(H.previewRule('model', 'EX2300-*', FLEET), { ok: true, value: 'EX2300-*', count: 2, names: ['lab-sw1', 'LAB-sw2'] });
    assert.equal(H.previewRule('range', '10.4.0.0/16', FLEET).count, 5);
    const bad = H.previewRule('range', '10.4', FLEET);
    assert.equal(bad.ok, false);
    assert.match(bad.error, /not an IPv4 range/);
});

// ---- the map: the filter hook, and the other consumers ----

test('map.js: one filter hook, before a hidden device is grouped, linked, labelled or exported; the rest is in map-hidden.js', () => {
    const loop = mapSrc.slice(mapSrc.indexOf('classification.forEach(function (meta, ip) {'), mapSrc.indexOf('// What the GeoJSON export writes'));
    const hook = loop.indexOf('window.MapHidden.isHidden(device)');
    assert.ok(hook > 0, 'the hook is in the placement loop');
    assert.ok(hook < loop.indexOf('placedByIp.set(ip'), 'before the device gets a position links are drawn to');
    assert.ok(hook < loop.indexOf('placements.push('), 'before it becomes a rack (so clusters and labels never see it)');
    assert.match(mapSrc, /if \(placedByIp\.has\(ip\)\) return;\s*if \(window\.MapHidden && window\.MapHidden\.isHidden\(ip\)\) return;/, 'not listed as unplaced either');
    assert.match(mapSrc, /if \(window\.MapHidden && window\.MapHidden\.onRackClick\(evt, rack\)\) return;/);
    assert.match(mapSrc, /window\.MapHidden\.decoratePopup\(popupEl, ip\)/);
    assert.match(mapSrc, /window\.setConfigVersion = function/);
    assert.ok(html.indexOf('<script src="map-hidden.js"></script>') < html.indexOf('<script src="map.js"></script>'));
    assert.ok(html.indexOf('<script src="map-hidden.js"></script>') > html.indexOf('<script src="map-racks.js"></script>'));
});

test('the Diagram leaves out only entries with "Also hide in Diagram", with their links; replay feed, drawer and search use the same helper', () => {
    assert.match(graphSrc, /window\.MapHidden\.diagramHiddenIps\(globalTopologyData\)/);
    const replay = fs.readFileSync(new URL('../replay.js', import.meta.url), 'utf8');
    assert.match(replay, /window\.MapHidden\.isHidden\(i\.ip\)/);
    assert.match(fs.readFileSync(new URL('../drawer.js', import.meta.url), 'utf8'), /window\.MapHidden\.renderDrawer\(String\(ip\)\)/);
    assert.match(fs.readFileSync(new URL('../search.js', import.meta.url), 'utf8'), /window\.MapHidden\.decorateSearchResult\(el, rows\[idx\]\.mapHide\)/);
    assert.match(fs.readFileSync(new URL('../persistence.js', import.meta.url), 'utf8'), /settings\.hiddenDevices = priorForSchedule\.hiddenDevices/);
    assert.match(html, /<span id="drawer-map-hidden"><\/span>/);
});

test('live effects and the environment overlay draw per drawn rack, and drop hidden devices from ripples and shimmer', () => {
    const fx = fs.readFileSync(new URL('../map-effects.js', import.meta.url), 'utf8');
    assert.match(fx, /fresh = fresh\.filter\(function \(ev\) \{ return !window\.MapHidden\.isHidden\(String\(ev\.ip\)\); \}\)/);
    assert.match(fx, /updated = updated\.filter\(function \(ip\) \{ return !window\.MapHidden\.isHidden\(ip\); \}\)/);
    assert.match(mapSrc, /shown: function \(\) \{ return mapShown; \}/, 'halos and heatmaps read the drawn markers, which never hold a hidden device');
    assert.match(mapSrc, /function mapEnvShownRacks\(\) \{\s*var out = \[\];\s*mapShown\.forEach/, 'the environment overlay too');
});

test('blast radius and wall mode: the Map right-click menu offers Hide from map, the wall tour skips hidden devices', () => {
    const br = fs.readFileSync(new URL('../blast-radius-view.js', import.meta.url), 'utf8');
    assert.match(br, /label: 'Hide from map', action: function \(\) \{ window\.MapHidden\.hide\(ip\); \}/);
    assert.equal((br.match(/mapHideItems\((ip|x)\)\)/g) || []).length, 2, 'a unit under the pointer, and a device picked from a shared rack');
    assert.match(br, /function markerFromElement[\s\S]*?shownMarkers\(\)/, 'the menu opens only on drawn markers, so never on a hidden device');
    const wall = fs.readFileSync(new URL('../wall-mode.js', import.meta.url), 'utf8');
    assert.match(wall, /if \(window\.MapHidden && window\.MapHidden\.isHidden\(d\)\) return;/);
});

test('viewer text is set with textContent: no innerHTML in map-hidden.js, and the ghost HTML comes from the escaping rack renderer', () => {
    assert.doesNotMatch(src, /innerHTML/);
    assert.match(src, /window\.MapRacks\.rackHtml\(rack,/);
});

// ---- the browser part, on a fake DOM and a fake GeoMap ----

function makeDom() {
    const all = new Set();
    function makeEl(tag) {
        const e = {
            tagName: String(tag).toUpperCase(), children: [], parentNode: null, attrs: {}, style: {}, listeners: {}, _text: '',
            id: '', className: '', type: '', value: '', checked: false, disabled: false, hidden: false, title: '', placeholder: '',
            classList: {
                _set: () => new Set(String(e.className).split(/\s+/).filter(Boolean)),
                add(c) { const s = this._set(); s.add(c); e.className = [...s].join(' '); },
                remove(c) { const s = this._set(); s.delete(c); e.className = [...s].join(' '); },
                contains(c) { return this._set().has(c); },
                toggle(c, on) { const has = this.contains(c); const want = on === undefined ? !has : !!on; if (want) this.add(c); else this.remove(c); return want; },
            },
            appendChild(c) { c.parentNode = e; e.children.push(c); all.add(c); return c; },
            setAttribute(k, v) { e.attrs[k] = String(v); if (k === 'id') e.id = String(v); },
            getAttribute(k) { return k in e.attrs ? e.attrs[k] : null; },
            addEventListener(ev, fn) { (e.listeners[ev] = e.listeners[ev] || []).push(fn); },
            dispatch(ev, extra) { (e.listeners[ev] || []).forEach(fn => fn(Object.assign({ stopPropagation() {}, preventDefault() {} }, extra))); },
            click() { if (!e.disabled) e.dispatch('click'); },
            focus() {},
            querySelector(sel) { return findAll(e, sel)[0] || null; },
            querySelectorAll(sel) { return findAll(e, sel); },
            get textContent() { return e._text + e.children.map(c => c.textContent).join(''); },
            set textContent(v) { e.children.forEach(c => { c.parentNode = null; }); e.children = []; e._text = String(v); },
        };
        return e;
    }
    function matches(n, sel) {
        if (sel.startsWith('.')) return n.classList.contains(sel.slice(1));
        if (sel.startsWith('#')) return n.id === sel.slice(1);
        return n.tagName === sel.toUpperCase();
    }
    function findAll(root, sel) {
        const out = [];
        (function walk(n) { n.children.forEach(c => { if (matches(c, sel)) out.push(c); walk(c); }); })(root);
        return out;
    }
    const body = makeEl('body'), head = makeEl('head');
    const document = {
        readyState: 'complete', body, head,
        createElement: makeEl,
        addEventListener() {},
        getElementById(id) { return [body, head].map(r => r.id === id ? r : findAll(r, '#' + id)[0]).find(Boolean) || null; },
    };
    return { document, makeEl, findAll };
}

function makeLeaflet() {
    const map = { layers: new Set(), popups: [], removeLayer(l) { this.layers.delete(l); }, openPopup(content) { this.popups.push(content); }, closePopup() {} };
    const L = {
        layerGroup() { const g = { items: [], addTo(m) { m.layers.add(g); return g; }, addLayer(x) { g.items.push(x); }, getLayers() { return g.items; } }; return g; },
        divIcon(o) { return o; },
        marker(ll, opts) { const m = { ll, opts, handlers: {}, on(ev, fn) { m.handlers[ev] = fn; return m; }, getLatLng() { return { lat: ll[0], lng: ll[1] }; } }; return m; },
    };
    return { L, map };
}

async function loadBrowser({ hidden = [], placed = [], posts = [], respond } = {}) {
    const dom = makeDom();
    const lf = makeLeaflet();
    const cp = dom.makeEl('div'); cp.setAttribute('id', 'center-panel'); dom.document.body.appendChild(cp);
    const panel = dom.makeEl('div'); panel.setAttribute('id', 'hidden-devices-panel'); dom.document.body.appendChild(panel);
    const drawer = dom.makeEl('span'); drawer.setAttribute('id', 'drawer-map-hidden'); dom.document.body.appendChild(drawer);
    let settings = { cpuWarnPct: 70, hiddenDevices: hidden };
    let version = '"v1"';
    const renders = [];
    const window = {
        currentUserName: 'alice',
        getLoadedSettings: () => settings, setLoadedSettings: s => { settings = s; },
        getLoadedCredentials: () => ({ username: 'u', password: 'p' }),
        getConfigVersion: () => version, setConfigVersion: v => { version = v; },
        ensureConfigLoaded: async () => true, loadMapConfiguration: async () => {},
        renderMapMarkers: () => { renders.push(1); window.MapHidden.afterMapRender(); },
        MapRacks: require('../map-racks.js'),
        mapHiddenApi: { map: () => lf.map, rackOfIp: () => null, forEachRack() {}, hiddenPlaced: () => placed },
        formatDateTime: ms => new Date(ms).toISOString(),
    };
    const ctx = {
        window, document: dom.document, GeoMap: lf.L,
        globalTopologyData: FLEET, deviceByIp: new Map(FLEET.map(d => [d.DeviceIP, d])), mapConfigEntries: [],
        currentSelectedNodeData: null,
        fetch: async (url, init) => {
            const body = JSON.parse(init.body);
            posts.push({ url, ifMatch: init.headers['If-Match'], body });
            if (respond) return respond(body, posts.length);
            const n = Number(version.replace(/\D/g, '')) + 1;
            return new Response(JSON.stringify({ status: 'saved', version: '"v' + n + '"', hiddenDevices: body.settings.hiddenDevices }), { status: 200, headers: { ETag: '"v' + n + '"' } });
        },
        setTimeout: (fn) => 0, clearTimeout() {},
    };
    new Function(...Object.keys(ctx), src)(...Object.values(ctx));
    return { M: window.MapHidden, window, dom, lf, panel, drawer, renders, posts, get settings() { return settings; }, get version() { return version; } };
}
const settle = () => new Promise(r => setTimeout(r, 0));

test('show hidden: the chip counts hidden devices and toggles ghosts - dim, dashed, in a layer of their own, with Unhide in their popup', async () => {
    const b = await loadBrowser({ hidden: [{ kind: 'hostname', value: 'lab-*' }], placed: [{ ip: '10.4.9.20', lat: 1, lng: 2, device: LAB }, { ip: '10.4.9.21', lat: 1, lng: 2, device: LAB2 }] });
    b.M.afterMapRender();
    const chip = b.dom.document.getElementById('mh-chip');
    assert.match(chip.textContent, /^2 hidden$/);
    assert.ok(chip.classList.contains('mh-has'));
    assert.equal(chip.getAttribute('aria-pressed'), 'false');
    assert.equal(b.lf.map.layers.size, 0, 'no ghosts until asked');
    chip.click();
    assert.equal(b.M.showHidden(), true);
    assert.match(chip.textContent, /2 hidden - showing/);
    assert.equal(b.lf.map.layers.size, 1);
    const layer = [...b.lf.map.layers][0];
    assert.equal(layer.items.length, 1, 'two devices pinned to one closet are one ghost rack');
    const ghost = layer.items[0];
    assert.match(ghost.opts.icon.className, /\bmh-ghost-icon\b/);
    assert.match(ghost.opts.icon.html, /lab-sw1|LAB-sw2/);
    assert.ok(ghost.opts.zIndexOffset < 0, 'under the real racks');
    ghost.handlers.click();
    const pop = b.lf.map.popups[0];
    assert.equal(b.dom.findAll(pop, '.mh-unhide').length, 2);
    assert.match(pop.textContent, /Hidden from map \(hostname lab-\*\)/);
    chip.click();
    assert.equal(b.lf.map.layers.size, 0, 'off again: the ghosts are gone');
});

test('hide from the drawer, then Undo from the toast: two saves through If-Match, the second puts the device back', async () => {
    const b = await loadBrowser();
    b.M.renderDrawer('10.4.2.7');
    const btn = b.drawer.querySelector('.mh-hide-btn');
    assert.equal(btn.textContent, 'Hide from map');
    btn.click();
    await settle(); await settle();
    assert.equal(b.posts.length, 1);
    assert.equal(b.posts[0].ifMatch, '"v1"');
    assert.deepEqual(b.posts[0].body.settings.hiddenDevices.map(e => [e.kind, e.value, e.name]), [['serial', 'ACC0007', 'uw-acc-07']]);
    assert.equal(b.version, '"v2"');
    assert.ok(b.M.isHidden('10.4.2.7'));
    assert.ok(b.renders.length >= 1, 'the map is redrawn without it');
    const toast = b.dom.document.getElementById('mh-toast');
    assert.match(toast.textContent, /Hid uw-acc-07 from the map\./);
    b.M.renderDrawer('10.4.2.7');
    assert.match(b.drawer.textContent, /Hidden from map/);
    assert.ok(b.drawer.querySelector('.mh-unhide'), 'the drawer offers Unhide');
    toast.querySelector('.mh-undo').click();
    await settle(); await settle();
    assert.equal(b.posts.length, 2);
    assert.deepEqual(b.posts[1].body.settings.hiddenDevices, []);
    assert.ok(!b.M.isHidden('10.4.2.7'));
    assert.match(toast.textContent, /uw-acc-07 is back on the map/);
});

test('shift+click picks racks; "Hide selected" hides every device in them (a stack as one entry) in one save', async () => {
    const b = await loadBrowser();
    const rackA = { key: 'a', devices: [{ ip: '10.4.1.5' }] };
    const rackB = { key: 'b', devices: [{ ip: '10.4.2.7' }, { ip: '10.4.3.3' }] };
    assert.equal(b.M.onRackClick({ originalEvent: { shiftKey: true } }, rackA), true, 'a shift+click is taken, the drawer does not open');
    assert.equal(b.M.onRackClick({ originalEvent: { shiftKey: true } }, rackB), true);
    const bar = b.dom.document.getElementById('mh-selbar');
    assert.match(bar.textContent, /2 racks selected \(3 devices\)/);
    bar.querySelector('.mh-hide-selected').click();
    await settle(); await settle();
    assert.equal(b.posts.length, 1);
    assert.deepEqual(b.posts[0].body.settings.hiddenDevices.map(e => e.kind + ' ' + e.value), ['serial MS0000', 'serial ACC0007', 'ip 10.4.3.3']);
    assert.match(b.dom.document.getElementById('mh-toast').textContent, /Hid 3 devices from the map/);
    assert.ok(!bar.classList.contains('mh-on'), 'the selection is cleared');
    // A plain click drops any picks and goes on as a normal click.
    b.M.onRackClick({ originalEvent: { shiftKey: true } }, rackA);
    assert.equal(b.M.onRackClick({ originalEvent: {} }, rackA), false);
    assert.deepEqual(b.M.pickedIps(), []);
});

test('a device hidden by a rule cannot be unhidden alone: the message names the rule to change', async () => {
    const b = await loadBrowser({ hidden: [{ kind: 'model', value: 'EX2300-*', name: '', note: '', by: 'bob', at: '', diagram: false }] });
    await b.M.unhide(['10.4.9.20']);
    assert.equal(b.posts.length, 0);
    assert.match(b.dom.document.getElementById('mh-toast').textContent, /Hidden by the rule model EX2300-\*/);
});

test('a failed save tells the user why and changes nothing', async () => {
    const b = await loadBrowser({ respond: () => new Response(JSON.stringify({ error: 'Hidden devices: entry 1 is bad. Nothing was saved.' }), { status: 400 }) });
    await b.M.hide(['10.4.2.7']);
    assert.ok(!b.M.isHidden('10.4.2.7'));
    const toast = b.dom.document.getElementById('mh-toast');
    assert.match(toast.textContent, /Not saved: Hidden devices: entry 1 is bad/);
    assert.ok(toast.classList.contains('mh-error'));
});

test('a 409 during a hide is merged in the browser too: re-fetched, re-applied, saved, and the toast says so', async () => {
    let reloaded = 0;
    const b = await loadBrowser({ respond: (body, n) => n === 1
        ? new Response(JSON.stringify({ error: 'Settings were changed by bob at 10:00 - reload.', reason: 'conflict' }), { status: 409 })
        : new Response(JSON.stringify({ status: 'saved', hiddenDevices: body.settings.hiddenDevices }), { status: 200, headers: { ETag: '"v9"' } }) });
    b.window.loadMapConfiguration = async () => { reloaded++; b.window.setLoadedSettings({ cpuWarnPct: 70, hiddenDevices: [{ kind: 'ip', value: '10.9.9.9', name: 'bobs', note: '', by: 'bob', at: '', diagram: false }] }); b.window.setConfigVersion('"v8"'); };
    await b.M.hide(['10.4.2.7']);
    assert.equal(reloaded, 1);
    assert.equal(b.posts.length, 2);
    assert.equal(b.posts[1].ifMatch, '"v8"');
    assert.deepEqual(b.settings.hiddenDevices.map(e => e.value), ['10.9.9.9', 'ACC0007']);
    assert.equal(b.version, '"v9"');
    assert.match(b.dom.document.getElementById('mh-toast').textContent, /merged with a save made by someone else/);
});

test('Settings list: name, IP, rule, note, who and when per entry; Edit note, Unhide, Also hide in Diagram; Add rule with a live preview and validation', async () => {
    const b = await loadBrowser({ hidden: [
        { kind: 'serial', value: 'ACC0007', name: 'uw-acc-07', note: 'spare', by: 'alice', at: '2026-12-16T10:00:00Z', diagram: false },
        { kind: 'hostname', value: 'lab-*', name: '', note: 'lab gear', by: 'bob', at: '2026-12-16T11:00:00Z', diagram: false },
    ] });
    b.M.renderSettings();
    const rows = b.panel.querySelectorAll('tr').slice(1);
    assert.equal(rows.length, 2);
    const cells = rows[0].querySelectorAll('td').map(td => td.textContent);
    assert.deepEqual(cells.slice(0, 6), ['uw-acc-07', '10.4.2.7', 'serial ACC0007', 'spare', 'alice', '2026-12-16T10:00:00.000Z']);
    assert.match(rows[1].querySelectorAll('td')[0].textContent, /^Rulematches 2 devices: lab-sw1, LAB-sw2$/);
    // Live preview + validation.
    const kind = b.dom.document.getElementById('hidden-rule-kind');
    const value = b.dom.document.getElementById('hidden-rule-value');
    const add = b.dom.document.getElementById('hidden-rule-add');
    kind.value = 'range'; value.value = '10.4.9'; value.dispatch('input');
    assert.match(b.dom.document.getElementById('hidden-rule-preview').textContent, /not an IPv4 range/);
    assert.equal(add.disabled, true);
    value.value = '10.4.1.0/24'; value.dispatch('input');
    assert.equal(b.dom.document.getElementById('hidden-rule-preview').textContent, 'Matches 1 device in the loaded snapshot: uw-core-vc1.');
    assert.equal(add.disabled, false);
    add.click();
    await settle(); await settle();
    assert.deepEqual(b.posts[0].body.settings.hiddenDevices.map(e => e.kind + ' ' + e.value), ['serial ACC0007', 'hostname lab-*', 'range 10.4.1.0/24']);
    // Edit note.
    let row = b.panel.querySelectorAll('tr')[1];
    row.querySelector('.mh-note-edit').click();
    row = b.panel.querySelectorAll('tr')[1];
    row.querySelector('input').value = 'decommissioned';
    row.querySelector('.mh-note-save').click();
    await settle(); await settle();
    assert.equal(b.posts[1].body.settings.hiddenDevices[0].note, 'decommissioned');
    // Also hide in Diagram.
    row = b.panel.querySelectorAll('tr')[2];
    const cb = row.querySelector('.mh-diagram');
    cb.checked = true; cb.dispatch('change');
    await settle(); await settle();
    assert.equal(b.posts[2].body.settings.hiddenDevices[1].diagram, true);
    // Unhide from the list.
    b.panel.querySelectorAll('tr')[1].querySelector('.mh-remove').click();
    await settle(); await settle();
    assert.deepEqual(b.posts[3].body.settings.hiddenDevices.map(e => e.value), ['lab-*', '10.4.1.0/24']);
    assert.ok(b.posts.every(p => p.url === '/api/save-config'));
});

test('search results get a "Hidden from map" tag with Unhide, or a "Hide from map" link; clicks on them do not open the result', async () => {
    const b = await loadBrowser({ hidden: [{ kind: 'serial', value: 'ACC0007', name: 'uw-acc-07', note: '', by: 'a', at: '', diagram: false }] });
    const row1 = b.dom.makeEl('div'), row2 = b.dom.makeEl('div');
    b.M.decorateSearchResult(row1, '10.4.2.7');
    b.M.decorateSearchResult(row2, '10.4.9.20');
    assert.match(row1.textContent, /Hidden from mapUnhide/);
    assert.equal(row2.querySelector('.mh-hide-link').textContent, 'Hide from map');
    const unknown = b.dom.makeEl('div');
    b.M.decorateSearchResult(unknown, '10.99.9.9');
    assert.equal(unknown.children.length, 0, 'nothing for a result that is not a loaded device');
});

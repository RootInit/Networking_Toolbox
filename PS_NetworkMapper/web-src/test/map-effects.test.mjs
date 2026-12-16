import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { createRequire } from 'node:module';

// map-fx-model.js (the Map's live-status reading: halos, pulses, recovered, heat, flaps, sparklines,
// motion policy) and map-effects.js (the canvas that draws it), plus their Layers and Settings wiring.
const require = createRequire(import.meta.url);
const M = require('../map-fx-model.js');
const LU = require('../link-util.js');
const TL = require('../topology-layers.js');
const C = require('../changes.js');
const L2 = require('../l2-graph.js');
const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const fxSource = fs.readFileSync(new URL('../map-effects.js', import.meta.url), 'utf8');

// ---- halos ----

test('halo: the device health maps to a status, a failed quick check makes it unreachable or stale', () => {
  assert.equal(M.deviceHalo({ health: 'error' }), 'error');
  assert.equal(M.deviceHalo({ health: 'warn' }), 'warning');
  assert.equal(M.deviceHalo({ health: 'partial' }), 'warning');
  assert.equal(M.deviceHalo({ health: 'ok' }), 'ok');
  assert.equal(M.deviceHalo({ health: 'unreachable' }), 'unreachable');
  assert.equal(M.deviceHalo({ health: 'unknown' }), 'none', 'a device without a reading gets no glow');
  assert.equal(M.deviceHalo({ health: 'ok', quickStatus: 'Timeout' }), 'unreachable');
  assert.equal(M.deviceHalo({ health: 'ok', quickStatus: 'AuthFailed' }), 'stale', 'reached but not read: the status is the crawl\'s');
  assert.equal(M.deviceHalo({ health: 'ok', quickStatus: 'Ok' }), 'ok');
  assert.equal(M.deviceHalo({ health: 'ok', quickStatus: 'NotChecked' }), 'ok');
  assert.equal(M.deviceHalo({ health: 'error', quickStatus: 'Timeout' }), 'error', 'the worst wins');
  assert.equal(M.deviceHalo({ health: 'ok', statusAgeMin: 200, staleMin: 120 }), 'stale');
  assert.equal(M.deviceHalo({ health: 'ok', statusAgeMin: 60, staleMin: 120 }), 'ok');
});

test('halo: a rack or a group bubble takes its worst member', () => {
  assert.equal(M.worstHalo(['ok', 'warning', 'ok']), 'warning');
  assert.equal(M.worstHalo(['stale', 'unreachable', 'warning']), 'unreachable');
  assert.equal(M.worstHalo(['ok', 'error', 'unreachable']), 'error');
  assert.equal(M.worstHalo([]), 'none');
  assert.equal(M.worstHalo(['none', 'ok']), 'ok');
});

test('status time: an answered quick check is newer than the crawl; its age against the snapshot', () => {
  const d = { CaptureTimestamp: '2026-12-16T11:00:00Z', QuickCheckedAt: '2026-12-16T12:00:00Z', QuickCheckStatus: 'Ok' };
  assert.equal(M.statusTimeMs(d), Date.parse('2026-12-16T12:00:00Z'));
  assert.equal(M.statusTimeMs(Object.assign({}, d, { QuickCheckStatus: 'Timeout' })), Date.parse('2026-12-16T11:00:00Z'));
  assert.equal(M.statusAgeMin(d, Date.parse('2026-12-16T12:30:00Z')), 30);
  assert.equal(M.statusAgeMin({}, Date.now()), null);
});

test('pulse: fresh errors pulse (new alarm, uplink down, err-disabled, missing member); standing alarms glow still', () => {
  assert.deepEqual(M.pulseReasons({ halo: 'error', ruleIds: ['chassis-alarm-active'], newAlarms: 1 }), ['alarm']);
  assert.deepEqual(M.pulseReasons({ halo: 'error', ruleIds: ['chassis-alarm-active'], newAlarms: 0 }), []);
  assert.deepEqual(M.pulseReasons({ halo: 'error', ruleIds: ['bpdu-error', 'ethernet-switching-error'] }), ['err-disabled']);
  assert.deepEqual(M.pulseReasons({ halo: 'error', ruleIds: ['stack-member-not-present'] }), ['member-missing']);
  assert.deepEqual(M.pulseReasons({ halo: 'error', ruleIds: [], uplinkDown: true }), ['uplink-down']);
  assert.deepEqual(M.pulseReasons({ halo: 'warning', ruleIds: ['bpdu-error'] }), [], 'only an error halo pulses');
  assert.deepEqual(M.pulseReasons({ halo: 'error', ruleIds: ['some-other-rule'] }), []);
  const prev = { Alarms: [{ Class: 'Major', Description: 'PSU 1 failed' }] };
  const cur = { Alarms: [{ Class: 'Major', Description: 'PSU 1 failed' }, { Class: 'Minor', Description: 'Fan tray' }] };
  assert.equal(M.newAlarmCount(prev, cur), 1);
  assert.equal(M.newAlarmCount(null, cur), 0, 'nothing to compare with: not new');
});

test('recovered: a problem the previous snapshot recorded is gone, and the halo is no worse than a warning', () => {
  const errDis = { Port: 'ge-0/0/5', Link: 'Down', EthernetSwitchingError: 'MAC limit exceeded' };
  const bad = M.problemSignature({ Interfaces: [errDis], StackMembers: [{ Status: 'Prsnt' }, { Status: 'NotPrsnt' }] });
  assert.equal(bad.errDisabled, 1);
  assert.equal(bad.missingMembers, 1);
  assert.equal(M.hasProblem(bad), true);
  const good = M.problemSignature({ Interfaces: [{ Port: 'ge-0/0/5', Link: 'Up', EthernetSwitchingError: 'None' }], StackMembers: [{ Status: 'Prsnt' }, { Status: 'Prsnt' }] });
  assert.equal(M.hasProblem(good), false);
  assert.equal(M.recovered(bad, good, 'ok'), true);
  assert.equal(M.recovered(bad, good, 'error'), false, 'still red for another reason: not recovered');
  assert.equal(M.recovered(good, good, 'ok'), false);
  assert.equal(M.recovered(bad, bad, 'ok'), false);
  assert.equal(M.hasProblem(M.problemSignature({ QuickCheckStatus: 'Timeout' })), true);
  assert.equal(M.hasProblem(M.problemSignature({}, true)), true, 'a link down counts');
});

// ---- heat ----

const heatDevice = {
  DeviceIP: '10.0.0.1',
  Interfaces: [
    { Port: 'ge-0/0/0', Link: 'Up', Vlans: [{ Mode: 'access' }], PoePowerConsumption: '8.8W', PoeMaxPower: '30.0W', PoeAdminStatus: 'Enabled' },
    { Port: 'ge-0/0/1', Link: 'Up', Vlans: [{ Mode: 'access' }], PoePowerConsumption: '0.0W', PoeMaxPower: '30.0W', PoeAdminStatus: 'Enabled' },
    { Port: 'ge-0/0/2', Link: 'Down', Vlans: [{ Mode: 'access' }], PoeMaxPower: '15.4W', PoeAdminStatus: 'Disabled' },
    { Port: 'ge-0/0/3', Link: 'Down' },
    { Port: 'ge-0/0/46', Link: 'Up', Vlans: [{ Mode: 'trunk' }] },                    // a trunk to an AP or a server
    { Port: 'xe-0/2/0', Link: 'Up', Bundle: 'ae0' },                                   // uplink member (PIC 2)
    { Port: 'ge-0/0/47', Link: 'Up', Bundle: 'ae1' },                                  // bundle member on the front panel
    { Port: 'ae0', Link: 'Up' }, { Port: 'vme', Link: 'Up' }, { Port: 'ge-0/0/0.0', Link: 'Up' },
  ],
  MacTable: [
    { MacAddress: 'aa:aa:aa:aa:aa:01', PhysicalPort: 'ge-0/0/0' },
    { MacAddress: 'AA:AA:AA:AA:AA:01', Interface: 'ge-0/0/0.0' },                      // same MAC, other spelling
    { MacAddress: 'aa:aa:aa:aa:aa:02', Interface: 'ge-0/0/1.0' },
    { MacAddress: 'bb:bb:bb:bb:bb:01', PhysicalPort: 'ge-0/0/46' },                    // behind a trunk
    { MacAddress: 'bb:bb:bb:bb:bb:02', PhysicalPort: 'xe-0/2/0' },                     // learned on the uplink
    { MacAddress: 'bb:bb:bb:bb:bb:03', PhysicalPort: 'ge-0/0/5' },                     // transit (an LLDP switch neighbour)
  ],
};

test('heat: wired clients are distinct MACs on access ports only - no uplinks, trunks or transit ports', () => {
  const transit = new Set(['ge-0/0/5']);
  assert.deepEqual(M.accessRows(heatDevice, transit).map(r => r.Port), ['ge-0/0/0', 'ge-0/0/1', 'ge-0/0/2', 'ge-0/0/3']);
  assert.equal(M.clientCount(heatDevice, transit), 2);
  assert.equal(M.clientCount({ Clients: [{}, {}, {}] }), 3, 'no MAC table: the crawl\'s client list');
  assert.equal(M.clientCount(null), 0);
  // The transit ports come from l2-graph.js, the same reading the endpoint search uses.
  assert.equal(typeof L2.transitPortsOf, 'function');
  assert.ok(L2.transitPortsOf({ Interfaces: [], LldpNeighbors: [] }) instanceof Set);
});

test('heat: PoE drawn against the enabled ports\' limits; free access ports; sums for a rack or a bubble', () => {
  assert.equal(M.watts('8.8W'), 8.8);
  assert.equal(M.watts('500mW'), 0.5);
  assert.equal(M.watts('n/a'), null);
  const p = M.poe(heatDevice);
  assert.equal(p.usedW, 8.8);
  assert.equal(p.limitW, 60, 'the disabled port\'s limit is not counted');
  assert.equal(p.ports, 3);
  assert.equal(p.drawing, 1);
  assert.deepEqual(M.freePorts(heatDevice, new Set()), { free: 2, total: 4 });
  const sum = M.sumHeat([{ clients: 2, usedW: 8.8, limitW: 60, free: 2, total: 4 }, { clients: 5, usedW: 100.05, limitW: 370, free: 1, total: 48 }]);
  assert.deepEqual([sum.clients, sum.usedW, sum.limitW, sum.free, sum.total, sum.devices], [7, 108.9, 430, 3, 52, 2]);
  assert.equal(M.wattsText(1530), '1.5 kW');
  assert.equal(M.wattsText(238.4), '238 W');
  assert.equal(M.wattsText(0), '0 W');
  assert.equal(M.poeColor(0.9), M.HALO.error.color);
  assert.equal(M.freeColor(2, 48), M.HALO.error.color, 'under 10 % free');
  assert.equal(M.freeColor(10, 48), M.HALO.warning.color);
  assert.equal(M.freeColor(30, 48), M.HALO.ok.color);
  const lut = M.heatLut();
  assert.equal(lut.length, 1024);
  assert.equal(lut[3], 0, 'no heat is transparent');
  assert.ok(lut[255 * 4 + 3] > 200);
  assert.ok(M.heatRadius(100, 1) > M.heatRadius(4, 1));
  assert.ok(M.heatRadius(1e9, 1) <= 140);
});

test('error heat: log intensity, and the worst ports across a closet\'s switches', () => {
  assert.equal(M.errorIntensity(0), 0);
  assert.ok(M.errorIntensity(10000) > M.errorIntensity(100));
  assert.ok(M.errorIntensity(1e12) <= 1);
  const top = M.topErrorPorts([{ device: 'a', ports: [{ port: 'ge-0/0/1', total: 5 }, { port: 'ge-0/0/2', total: 50 }] }, { device: 'b', ports: [{ port: 'xe-0/1/0', total: 20 }] }], 2);
  assert.deepEqual(top.map(p => p.device + ' ' + p.port), ['a ge-0/0/2', 'b xe-0/1/0']);
});

// ---- flaps ----

const at = (m) => new Date(Date.parse('2026-12-16T11:00:00Z') + m * 60000).toISOString();
const P = (code, port) => ({ severity: 'info', code, device: 'acc-1', ip: '10.0.0.1', port, message: 'x' });
const flapEntry = (m, code, port) => ({ row: { name: 'r' + m, time: at(m) }, report: { problems: [P(code, port)] } });

test('flaps: counted by changes.js, grouped per switch; only events after the first look ripple', () => {
  const entries = [flapEntry(0, 'port-down', 'ge-0/0/1'), flapEntry(5, 'port-up', 'ge-0/0/1'), flapEntry(10, 'port-down', 'ge-0/0/1'), flapEntry(15, 'port-up', 'ge-0/0/1'), flapEntry(15, 'port-down', 'ge-0/0/9')];
  const byIp = M.flapsByIp(C.countFlaps(entries, { top: 100000 }));
  assert.deepEqual(byIp.get('10.0.0.1').map(f => [f.port, f.transitions]), [['ge-0/0/1', 4]], 'one down is not a flap');
  assert.equal(M.flapText(byIp.get('10.0.0.1')[0]), 'ge-0/0/1 flapped 4 times (down 2, up 2)');
  const seen = new Set();
  assert.deepEqual(M.newFlapEvents(C.portEvents(entries), seen, byIp), [], 'what was there at load is not news');
  const more = entries.concat([flapEntry(20, 'port-down', 'ge-0/0/1'), flapEntry(21, 'port-down', 'ge-0/0/9')]);
  const fresh = M.newFlapEvents(C.portEvents(more), seen, M.flapsByIp(C.countFlaps(more, { top: 100000 })));
  assert.deepEqual(fresh.map(e => e.port), ['ge-0/0/1'], 'a new event on a flapping port ripples; a port that is just down does not');
  assert.deepEqual(M.newFlapEvents(C.portEvents(more), seen, byIp), [], 'each event ripples once');
  const r = M.ripple(500, 1800);
  assert.equal(r.length, 2);
  assert.ok(r[0].r > 1 && r[0].a > 0);
  assert.equal(M.ripple(2000, 1800), null);
  assert.equal(M.ripple(-1, 1800), null);
});

// ---- sparklines ----

test('sparkline: gaps where a snapshot has no data split the line and are marked', () => {
  const s = M.sparkline([1, 2, null, 4, 5], 100, 20, 2);
  assert.equal(s.segments.length, 2);
  assert.equal(s.gaps.length, 1);
  assert.equal(s.gaps[0], 50);
  assert.equal(s.min, 1);
  assert.equal(s.max, 5);
  assert.equal(s.last, 5);
  assert.ok(s.segments[1][1].y < s.segments[0][0].y, 'higher values are drawn higher');
  const flat = M.sparkline([3, 3, 3], 100, 20);
  assert.ok(flat.segments[0].every(p => isFinite(p.y)));
  assert.deepEqual(M.sparkline([], 100, 20).segments, []);
  assert.equal(M.sparkline([null, null], 100, 20).gaps.length, 2);
});

// ---- motion ----

test('motion policy: reduced motion and the Animations toggle draw still; a hidden tab or map pauses', () => {
  assert.deepEqual(M.motionPolicy({ animations: true }), { animate: true, staticStyle: false, reason: null });
  assert.deepEqual(M.motionPolicy({ animations: true, reducedMotion: true }), { animate: false, staticStyle: true, reason: 'reduced-motion' });
  assert.deepEqual(M.motionPolicy({ animations: false }), { animate: false, staticStyle: true, reason: 'off' });
  assert.deepEqual(M.motionPolicy({ animations: true, hidden: true }), { animate: false, staticStyle: false, reason: 'hidden' });
  assert.deepEqual(M.motionPolicy({ animations: true, mapVisible: false }), { animate: false, staticStyle: false, reason: 'not-visible' });
  // Still: a pulsing halo is drawn stronger instead of moving; steady halos are unchanged.
  assert.deepEqual(M.haloPulse(1234, true, true), M.haloPulse(98765, true, true));
  assert.ok(M.haloPulse(0, true, true).alpha > 1);
  assert.deepEqual(M.haloPulse(500, false, false), { alpha: 1, scale: 1 });
  const a = M.haloPulse(600, true, false), b = M.haloPulse(1800, true, false);
  assert.notDeepEqual(a, b, 'animated: it moves');
});

// ---- map-effects.js in a stub browser ----

function loadEffects() {
  const window = { MapFxModel: M, LinkUtil: LU, TopologyStyle: require('../topology-style.js') };
  const ctx = { window, requestAnimationFrame: () => 1, cancelAnimationFrame() {}, performance: { now: () => 0 }, setTimeout, clearTimeout, console };
  vm.runInNewContext(fxSource, ctx, { filename: 'map-effects.js' });
  return window.MapFx;
}

test('map-effects: the extension point registers, replaces and removes a per-rack metric layer', () => {
  const fx = loadEffects();
  assert.equal(typeof fx.registerMetricLayer, 'function');
  assert.throws(() => fx.registerMetricLayer({ id: 'x' }), /value/);
  const spec = { id: 'metric.temp', label: 'Temperature', unit: '°C', aggregate: 'max', value: d => d.Temp, text: v => v + ' °C', color: () => '#f80', series: true };
  const off = fx.registerMetricLayer(spec);
  assert.deepEqual(Array.from(fx._state.metrics, m => m.id), ['metric.temp']);
  fx.registerMetricLayer(Object.assign({}, spec, { label: 'Temp 2' }));
  assert.deepEqual(Array.from(fx._state.metrics, m => m.label), ['Temp 2'], 're-registering an id replaces it');
  off();   // the first registration is gone already; removing it again changes nothing
  assert.equal(fx._state.metrics.length, 1);
  const off2 = fx.registerMetricLayer(spec);
  off2();
  assert.equal(fx._state.metrics.length, 0);
});

test('map-effects: a long line is clipped to the canvas, keeping the dash phase', () => {
  const fx = loadEffects();
  const s = fx._clipSegment({ x: -1000, y: 50 }, { x: 2000, y: 50 }, 800, 600, 0);
  assert.deepEqual([s.a.x, s.b.x, s.skip], [0, 800, 1000]);   // numbers: no cross-realm objects compared
  assert.equal(fx._clipSegment({ x: -100, y: -100 }, { x: -50, y: -10 }, 800, 600, 0), null);
  const inside = fx._clipSegment({ x: 10, y: 10 }, { x: 20, y: 20 }, 800, 600, 0);
  assert.equal(inside.skip, 0);
});

test('map-effects: text goes in with textContent or on the canvas, never as markup', () => {
  assert.doesNotMatch(fxSource, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
  assert.match(fxSource, /textContent/);
  // Everything that animates checks the motion policy and stops with the tab or the map out of view.
  assert.match(fxSource, /visibilitychange/);
  assert.match(fxSource, /IntersectionObserver/);
  assert.match(fxSource, /prefers-reduced-motion: reduce/);
  assert.match(fxSource, /requestAnimationFrame/);
});

// ---- Layers and Settings ----

test('layers: the live-status layers are on by default, the heatmaps off, and each has a row', () => {
  const st = TL.defaultState(TL.MAP_LAYERS).layers;
  ['fx.halos', 'fx.util', 'fx.flaps', 'fx.anim'].forEach(id => assert.equal(st[id], true, id));
  ['heat.clients', 'heat.poe', 'heat.free', 'heat.errors'].forEach(id => assert.equal(st[id], false, id));
  for (const id of ['fx.halos', 'fx.util', 'fx.flaps', 'fx.anim', 'heat.clients', 'heat.poe', 'heat.free', 'heat.errors']) {
    assert.match(html, new RegExp('data-layer="' + id.replace('.', '\\.') + '"'), id);
  }
  assert.match(html, /id="fx-util-key"/);
  assert.match(html, /Average between the two newest\s+crawls, not live/);
  assert.match(html, /id="fx-heat-key"/);
});

test('settings: the Animations switch is in Diagram & map display, applied immediately', () => {
  assert.match(html, /id="setting-mapAnimations"/);
  assert.match(html, /Diagram &amp; map display|Diagram & map display/);
  // The effects scripts load before map.js, which calls into them.
  const i = (s) => html.indexOf('<script src="' + s + '"></script>');
  assert.ok(i('link-util.js') > 0 && i('link-util.js') < i('map-fx-model.js') && i('map-fx-model.js') < i('map-effects.js') && i('map-effects.js') < i('map.js'));
});

// ---- history replay (replay.js) ----

const RP = require('../replay.js');

// A stub replay and a stub map host with one group bubble of three switches.
function replayRig() {
  const fx = loadEffectsWith((w) => {
    w.MapCluster = { bubbleBox: () => ({ w: 40, h: 30 }) };
    w.MapReplayView = { active: false, health: new Map(), deviceHealth(ip) { return this.active ? (this.health.get(ip) || null) : null; } };
  });
  const w = fx.__window;
  const bubble = { _bubble: { id: 'cl:1', ips: ['10.0.0.1', '10.0.0.2', '10.0.0.3'], model: { devices: [{ ip: '10.0.0.1', health: 'error' }, { ip: '10.0.0.2', health: 'ok' }, { ip: '10.0.0.3', health: 'ok' }] } }, getLatLng: () => ({ lat: 0, lng: 0 }) };
  fx._state.host = () => ({ shown: () => [bubble], markerScale: () => ({ k: 1 }), edges: () => [], edgeLayer: () => null, layerOn: () => true, layersPanel: () => null, markerOfIp: () => null, markerById: () => bubble });
  return { fx, w, R: w.MapReplayView };
}
function loadEffectsWith(setup) {
  const window = { MapFxModel: M, LinkUtil: LU, TopologyStyle: require('../topology-style.js') };
  setup(window);
  const ctx = { window, requestAnimationFrame: () => 1, cancelAnimationFrame() {}, performance: { now: () => 0 }, setTimeout, clearTimeout, console };
  vm.runInNewContext(fxSource, ctx, { filename: 'map-effects.js' });
  window.MapFx.__window = window;
  return window.MapFx;
}

test('replay: replay health maps to the halo states (unknown reads as not known, no data no glow)', () => {
  assert.equal(M.replayHalo('error'), 'error');
  assert.equal(M.replayHalo('warning'), 'warning');
  assert.equal(M.replayHalo('ok'), 'ok');
  assert.equal(M.replayHalo('unknown'), 'stale');
  assert.equal(M.replayHalo(null), 'none');
});

test('replay: halos show the state at the replay time, without pulse or recovered, and leaving restores live', () => {
  const { fx, R } = replayRig();
  fx._rebuild();
  assert.equal(fx.items()[0].halo, 'error', 'live: the bubble takes its worst member');
  R.active = true;
  R.health = new Map([['10.0.0.1', 'ok'], ['10.0.0.2', 'warning'], ['10.0.0.3', 'unknown']]);
  fx._rebuild();
  const it = fx.items()[0];
  assert.equal(it.halo, 'warning', 'the replay state, not the live error');
  assert.equal(it.pulse, false);
  assert.equal(it.recovered, false);
  assert.equal(it.shimmer, false);
  R.health = new Map([['10.0.0.3', 'error']]);
  fx._rebuild();
  assert.equal(fx.items()[0].halo, 'error');
  R.active = false;
  fx._rebuild();
  assert.equal(fx.items()[0].halo, 'error');
  assert.equal(fx._state.replaySig, null);
  assert.deepEqual(JSON.parse(JSON.stringify(fx.items())), [{ id: 'cl:1', halo: 'error', pulse: false, recovered: false, shimmer: false }]);
});

test('replay: links keep the replay line styles with no utilization colour or flow; live again on leaving', () => {
  const { fx, R } = replayRig();
  const rec = { kind: 'trunk', pairs: ['p1'], ka: 'cl:1', kb: 'cl:2', _fxKey: 'null|p1', _fxUtil: { ok: true, inPct: 80, outPct: 10, inBps: 8e8, outBps: 1e8, capacityBps: 1e9 } };
  const base = () => ({ color: '#7f9bbd', weight: 3, opacity: 1, dashArray: null });
  assert.notEqual(fx.lineStyle(rec, base()).color, '#7f9bbd', 'live: coloured by utilization');
  R.active = true;
  // During replay map.js has already put replay's line base in (down at T: red, dashed); it stays.
  const replayed = { color: '#e5534b', weight: 3, opacity: 1, dashArray: '3 5' };
  assert.deepEqual(fx.lineStyle(rec, Object.assign({}, replayed)), replayed);
  assert.equal(fx.lineStyle(rec, base()).color, '#7f9bbd', 'an up line at T is not given a utilization it cannot show');
  R.active = false;
  assert.equal(fx.lineStyle(rec, base()).color, LU.utilColor(80));
});

test('replay: flap ripples stay quiet during a replay (replay plays its own) and do not fire late on leaving', () => {
  const { fx, w, R } = replayRig();
  let entries = [flapEntry(0, 'port-down', 'ge-0/0/1'), flapEntry(5, 'port-up', 'ge-0/0/1'), flapEntry(10, 'port-down', 'ge-0/0/1')];
  w.PsnmChanges = { entries: () => entries, countFlaps: C.countFlaps, portEvents: C.portEvents };
  fx.reloadFlaps();
  assert.equal(fx._state.ripples.size, 0, 'the first look only records');
  R.active = true;
  entries = entries.concat([flapEntry(15, 'port-up', 'ge-0/0/1')]);
  fx.reloadFlaps();
  assert.equal(fx._state.ripples.size, 0, 'no flap ripple while replaying');
  R.active = false;
  fx.reloadFlaps();
  assert.equal(fx._state.ripples.size, 0, 'what arrived during the replay is not replayed on leaving');
  entries = entries.concat([flapEntry(20, 'port-down', 'ge-0/0/1')]);
  fx.reloadFlaps();
  assert.equal(fx._state.ripples.size, 1, 'live again: a new flap ripples');
});

test('replay: with the halos drawing its states, replay adds no glow of its own (one visual system)', () => {
  const devices = new Map([['10.0.0.1', { health: 'error' }], ['10.0.0.2', { health: 'warning' }], ['10.0.0.3', { health: 'unknown' }]]);
  const own = RP.healthCss({ devices }, false);
  assert.match(own.css, /box-shadow/);
  const quiet = RP.healthCss({ devices }, false, { glow: false });
  assert.doesNotMatch(quiet.css, /box-shadow|replay-pulse/);
  assert.match(quiet.css, /10\.0\.0\.3[^{]*\{opacity:\.42/, 'unknown racks are still greyed');
  assert.deepEqual(quiet.counts, own.counts);
  // The halo layer says when it draws the replay's states; replay.js asks before each frame.
  const { fx } = replayRig();
  assert.equal(fx.drawsReplayHealth(), false, 'not attached to a map: replay keeps its own glow');
  const src = fs.readFileSync(new URL('../replay.js', import.meta.url), 'utf8');
  assert.match(src, /drawsReplayHealth\(\)/);
  assert.match(src, /replayChanged\(\)/);
  assert.match(src, /refresh: function/);
});

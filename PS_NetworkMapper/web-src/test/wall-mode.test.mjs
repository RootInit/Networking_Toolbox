// NOC wall mode's arithmetic: the tiles' numbers and trend arrows, staleness, and the building tour.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { blastByName, byName } from '../tools/micro-topologies.mjs';

const require = createRequire(import.meta.url);
const W = require('../wall-mode.js');
const Changes = require('../changes.js');

const clone = (x) => structuredClone(x);

// ---- KPIs

test('KPIs: switches up/total, alarms, error-disabled ports, links down, wired clients and PoE watts', () => {
  const topo = clone(blastByName('blast-single-uplink').snapshot.Topology);
  let k = W.computeKpis(topo);
  const pick = (o, keys) => Object.fromEntries(keys.map(x => [x, o[x]]));
  assert.deepEqual(pick(k, ['switchesTotal', 'switchesUp', 'alarms', 'errDisabled', 'linksDown', 'clients', 'poeWatts']), { switchesTotal: 4, switchesUp: 4, alarms: 0, errDisabled: 0, linksDown: 0, clients: 7, poeWatts: Math.round(6.1 + 14.2 + 4.9) });
  topo[3].ScanStatus = 'Unreachable';
  topo[1].Alarms = [{ Class: 'Major', Description: 'PEM 1 Not OK' }, { Class: 'Minor', Description: 'Rescue configuration is not set' }];
  topo[2].Interfaces.find(r => r.Port === 'ge-0/0/1').BpduError = 'Detected';
  topo[2].Interfaces.find(r => r.Port === 'ge-0/0/2').Link = 'Err-disabled';
  topo[0].Interfaces.find(r => r.Port === 'xe-0/0/1').Link = 'down';
  k = W.computeKpis(topo);
  assert.equal(k.switchesUp, 3, 'Unreachable is down; Ok, Partial and AuthFailed are up');
  assert.equal(k.alarms, 2);
  assert.equal(k.errDisabled, 2);
  assert.equal(k.linksDown, 1, 'core xe-0/0/1 to acc2 is down on one end');
});

test('KPIs: a LAG is down only when every member is down', () => {
  const up = W.computeKpis(clone(byName('lag-two-members-up').snapshot.Topology));
  const half = W.computeKpis(clone(byName('lag-two-members-one-down').snapshot.Topology));
  assert.equal(up.linksDown, 0);
  assert.equal(half.linksDown, 0, 'one live member keeps the link up');
  const both = clone(byName('lag-two-members-one-down').snapshot.Topology);
  both.forEach(d => d.Interfaces.forEach(r => { if (r.Bundle) r.Link = 'down'; }));
  assert.equal(W.computeKpis(both).linksDown, 1);
});

test('KPIs: an empty or missing topology is all zeros, not a throw', () => {
  for (const t of [[], null, undefined]) {
    const k = W.computeKpis(t);
    assert.equal(k.switchesTotal, 0);
    assert.equal(k.clients, 0);
  }
});

test('trend: arrows against the previous snapshot; good and bad follow the direction that is better', () => {
  assert.deepEqual(W.trend(5, 3, 'down'), { dir: 'up', delta: 2, tone: 'bad', text: '+2' });
  assert.deepEqual(W.trend(348, 350, 'up'), { dir: 'down', delta: -2, tone: 'bad', text: '−2' });
  assert.equal(W.trend(0, 4, 'down').tone, 'good');
  assert.equal(W.trend(1200, 1100, null).tone, 'neutral');
  assert.equal(W.trend(7, 7, 'down').dir, 'flat');
  assert.equal(W.trend(7, null, 'down').dir, null, 'no previous snapshot, no arrow');
  assert.equal(W.trend(null, 3, 'down').dir, null);
});

test('number formats: thousands separators, watts and kilowatts, ages', () => {
  assert.equal(W.formatNumber(41230), '41,230');
  assert.equal(W.formatNumber(null), '-');
  assert.equal(W.formatWatts(812), '812 W');
  assert.equal(W.formatWatts(18460), '18.5 kW');
  assert.equal(W.ageText(12000), '12 s ago');
  assert.equal(W.ageText(4 * 60000 + 5000), '4 min ago');
  assert.equal(W.ageText(3 * 3600000), '3 h ago');
  assert.equal(W.ageText(3 * 86400000), '3 d ago');
});

// ---- the change history

const ROWS = [
  { name: 'ChangeReport_20261216_1405_quick.json', time: '2026-12-16T14:05:00Z' },
  { name: 'ChangeReport_20261216_1300_quick.json', time: '2026-12-16T13:00:00Z' },
  { name: 'ChangeReport_20261216_1150.json', time: '2026-12-16T11:50:00Z' },
];
const REPORTS = {
  'ChangeReport_20261216_1405_quick.json': { problems: [
    { code: 'uplink-down', severity: 'error', device: 'sw-idf-3', ip: '10.1.3.1', port: 'xe-0/1/0', message: 'x' },
    { code: 'port-down', severity: 'warning', device: 'sw-idf-3', ip: '10.1.3.1', port: 'ge-0/0/7', message: 'y' },
  ] },
  'ChangeReport_20261216_1300_quick.json': { problems: [{ code: 'alarm-new', severity: 'warning', device: 'sw-core-1', ip: '10.1.0.1', message: 'PEM 1 Not OK' }] },
  'ChangeReport_20261216_1150.json': { problems: [{ code: 'port-down', severity: 'warning', device: 'sw-idf-1', ip: '10.1.1.1', port: 'ge-0/0/2', message: 'z' }] },
};

test('changes in the last hour count every item of every report in the hour', () => {
  const now = Date.parse('2026-12-16T14:30:00Z');
  assert.equal(W.changesInLastHour(ROWS, REPORTS, Changes.itemsOf, now), 2, 'only the 14:05 report (two items)');
  assert.equal(W.changesInLastHour(ROWS, REPORTS, Changes.itemsOf, Date.parse('2026-12-16T13:59:00Z')), 1);
  assert.equal(W.changesInLastHour(ROWS, {}, Changes.itemsOf, now), 0, 'reports not loaded yet count nothing');
});

test('ticker: newest report first, its errors before its warnings, capped', () => {
  const items = W.tickerItems(ROWS, REPORTS, Changes.itemsOf, 3);
  assert.equal(items.length, 3);
  assert.equal(items[0].severity, 'error');
  assert.match(items[0].text, /Uplink xe-0\/1\/0 went down/);
  assert.equal(items[0].device, 'sw-idf-3');
  assert.equal(items[2].device, 'sw-core-1');
  assert.deepEqual(W.tickerItems([], {}, Changes.itemsOf, 5), []);
});

// ---- staleness

test('expected interval: the quick check when it is on, else the scheduled crawl, else none', () => {
  assert.equal(W.expectedIntervalMs({ schedule: { quickCheck: true, quickEveryMinutes: 5, enabled: true, every: 6, unit: 'hours' } }), 300000);
  assert.equal(W.expectedIntervalMs({ schedule: { quickCheck: false, enabled: true, mode: 'interval', every: 30, unit: 'minutes' } }), 1800000);
  assert.equal(W.expectedIntervalMs({ schedule: { quickCheck: false, enabled: true, mode: 'interval', every: 6, unit: 'hours' } }), 21600000);
  assert.equal(W.expectedIntervalMs({ schedule: { quickCheck: false, enabled: true, mode: 'daily' } }), 86400000);
  assert.equal(W.expectedIntervalMs({ schedule: { quickCheck: false, enabled: false } }), null);
  assert.equal(W.expectedIntervalMs(null), null);
});

test('last update: the newest of a good quick check, a crawl and the newest snapshot; failed runs do not count', () => {
  const status = {
    quickLastRun: { finishedAt: '2026-12-16T14:05:12Z', result: 'ok' },
    lastRun: { finishedAt: '2026-12-16T12:00:00Z', result: 'ok' },
    newestSnapshot: { modified: '2026-12-16T14:05:10Z' },
  };
  assert.deepEqual(W.lastUpdate(status, null), { ms: Date.parse('2026-12-16T14:05:12Z'), source: 'quick check' });
  const failed = { ...status, quickLastRun: { finishedAt: '2026-12-16T14:10:00Z', result: 'failed' } };
  assert.equal(W.lastUpdate(failed, null).source, 'snapshot');
  assert.equal(W.lastUpdate({ quickLastRun: { finishedAt: '2026-12-16T14:20:00Z', result: 'problems' } }, null).source, 'quick check', 'problems found is still fresh data');
  assert.deepEqual(W.lastUpdate(null, 1000), { ms: 1000, source: 'snapshot' });
  assert.deepEqual(W.lastUpdate(null, null), { ms: null, source: null });
});

test('stale: no update within twice the expected interval reads DATA STALE; within it does not', () => {
  const now = Date.parse('2026-12-16T14:30:00Z');
  const base = { nowMs: now, intervalMs: 300000, lastContactMs: now - 5000, failures: 0, startedMs: now - 3600000 };
  assert.equal(W.staleState({ ...base, lastUpdateMs: now - 9 * 60000 }).stale, false, '9 min < 2 x 5 min');
  const s = W.staleState({ ...base, lastUpdateMs: now - 11 * 60000 });
  assert.equal(s.stale, true);
  assert.equal(s.reason, 'old');
  assert.match(s.text, /No new data for 11 min - expected every 5 min/);
  assert.equal(W.staleState({ ...base, intervalMs: null, lastUpdateMs: now - 86400000 }).stale, false, 'nothing scheduled: age alone is not stale');
});

test('stale: the server not answering (two failed heartbeats, or silence) and a signed-out screen read DATA STALE', () => {
  const now = Date.parse('2026-12-16T14:30:00Z');
  const base = { nowMs: now, intervalMs: 300000, lastUpdateMs: now - 60000, startedMs: now - 600000 };
  assert.equal(W.staleState({ ...base, lastContactMs: now - 10000, failures: 1 }).stale, false, 'one failed request is a blip');
  const two = W.staleState({ ...base, lastContactMs: now - 30000, failures: 2 });
  assert.equal(two.reason, 'unreachable');
  assert.match(two.text, /not answering \(last reply 30 s ago\)/);
  assert.equal(W.staleState({ ...base, lastContactMs: now - 120000, failures: 0 }).reason, 'unreachable', 'a heartbeat that hangs');
  assert.equal(W.staleState({ ...base, lastContactMs: null, failures: 0, startedMs: now - 5000 }).stale, false, 'just started, first reply not in yet');
  assert.equal(W.staleState({ ...base, lastContactMs: now, signedOut: true }).reason, 'signed-out');
});

// ---- the building tour

const POINTS = [
  { building: 'HQ', lat: 51.5, lng: -0.12 }, { building: 'HQ', lat: 51.501, lng: -0.121 },
  { building: 'Annex', lat: 51.51, lng: -0.1 }, { building: 'Building 10', lat: 51.52, lng: -0.09 },
  { building: 'Building 9', lat: 51.53, lng: -0.08 }, { building: '', lat: 51.49, lng: -0.13 },
  { building: 'HQ', lat: NaN, lng: 0 },
];

test('cycle stops: every site first, then each building by name (numbers in order); unnamed pins only in "All sites"', () => {
  const stops = W.buildCycleStops(POINTS);
  assert.deepEqual(stops.map(s => s.label), ['All sites', 'Annex', 'Building 9', 'Building 10', 'HQ']);
  assert.deepEqual(stops[0].bounds, { south: 51.49, north: 51.53, west: -0.13, east: -0.08, count: 6 });
  assert.equal(stops[4].bounds.count, 2);
  assert.deepEqual(W.buildCycleStops([{ building: 'HQ', lat: 1, lng: 1 }]), [], 'one building: nothing to tour');
});

test('cycle position: the stop on screen and the seconds left, wrapping round', () => {
  assert.deepEqual(W.cyclePosition(0, 30, 5), { index: 0, remaining: 30 });
  assert.deepEqual(W.cyclePosition(29500, 30, 5), { index: 0, remaining: 1 });
  assert.deepEqual(W.cyclePosition(30000, 30, 5), { index: 1, remaining: 30 });
  assert.deepEqual(W.cyclePosition(151000, 30, 5), { index: 0, remaining: 29 }, 'five stops of 30 s: back to the first');
  assert.deepEqual(W.cyclePosition(5000, 0, 5), { index: 0, remaining: null }, 'off');
  assert.equal(W.nextStopIndex(4, 5), 0);
  assert.equal(W.nextStopIndex(0, 0), -1);
});

test('URL: ?wall=1 enters wall mode; ?cycle= is clamped to 10 s .. 1 h; 0 or junk is off', () => {
  assert.deepEqual(W.parseWallParams('?wall=1'), { wall: true, cycle: null });
  assert.deepEqual(W.parseWallParams('?foo=2&wall=true&cycle=45'), { wall: true, cycle: 45 });
  assert.equal(W.parseWallParams('?wall=0').wall, false);
  assert.equal(W.parseWallParams('?wall').wall, true);
  assert.equal(W.parseWallParams('?wall=1&cycle=3').cycle, 10);
  // A malformed %-escape in an unrelated pair must not throw and stop wall mode.
  assert.deepEqual(W.parseWallParams('?note=50%&wall=1'), { wall: true, cycle: null });
  assert.equal(W.parseWallParams('?wall=1&cycle=99999').cycle, 3600);
  assert.equal(W.parseWallParams('?wall=1&cycle=abc').cycle, 0);
  assert.equal(W.parseWallParams('').wall, false);
  assert.equal(W.clampCycleSeconds(0), 0);
});

test('the tiles: eight numbered tiles, the bad ones flagged when non-zero', () => {
  assert.deepEqual(W.TILES.map(t => t.id), ['switches', 'alarms', 'errdisabled', 'linksdown', 'clients', 'poe', 'environment', 'changes']);
  const k = { switchesTotal: 10, switchesUp: 9, alarms: 0, errDisabled: 3, linksDown: 0, clients: 1, poeWatts: 1, envProblems: 0, changesHour: 2 };
  const flagged = W.TILES.filter(t => t.alarm && t.alarm(k)).map(t => t.id);
  assert.deepEqual(flagged, ['switches', 'errdisabled']);
});

// ---- Environment tile

const envRow = (Class, Item, Status, extra) => Object.assign({ Class, Item, Status, Member: '0' }, extra || {});
const envSwitch = (ip, rows) => ({ DeviceIP: ip, Hostname: 'sw-' + ip, ScanStatus: 'OK', StackMembers: [{ FPC: 0, Model: 'ex4300-48p', Status: 'Prsnt' }], Environment: rows });

test('environment tile: failed fans, failed or removed supplies and hot sensors, with the hottest sensor', () => {
  const prev = [envSwitch('10.0.0.2', [envRow('Power', 'FPC 0 Power Supply 1', 'OK')])];
  const topo = [
    envSwitch('10.0.0.1', [
      envRow('Temp', 'FPC 0 CPU', 'OK', { TemperatureC: 88 }),
      envRow('Temp', 'FPC 0 Intake Air Sensor', 'OK', { TemperatureC: 31 }),
      envRow('Fans', 'FPC 0 Fan Tray 0 Fan 0', 'Failed'),
    ]),
    envSwitch('10.0.0.2', [envRow('Power', 'FPC 0 Power Supply 1', 'Absent'), envRow('Temp', 'FPC 0 CPU', 'OK', { TemperatureC: 50 })]),
    { DeviceIP: '10.0.0.3', ScanStatus: 'OK' },
  ];
  const k = W.computeKpis(topo, { previous: prev });
  assert.equal(k.envWithData, 2);
  assert.equal(k.envFans, 1);
  assert.equal(k.envPsus, 1, 'a supply present before and absent now counts as removed');
  assert.equal(k.envHot, 1);
  assert.equal(k.envCritical, 1);
  assert.equal(k.envProblems, 3);
  assert.deepEqual([k.envHottest.c, k.envHottest.device], [88, 'sw-10.0.0.1']);
  assert.equal(W.environmentDetail(k), '1 fan \u00B7 1 PSU \u00B7 1 hot');
  assert.ok(W.TILES.find(t => t.id === 'environment').alarm(k));
  assert.match(W.environmentTooltip(k), /Hottest: 88 \u00B0C, FPC 0 CPU on sw-10\.0\.0\.1/);

  // Without the previous snapshot an absent supply is not reported; thresholds come from settings.
  const k2 = W.computeKpis(topo, { settings: { envChipWarnC: 90, envChipCriticalC: 95 } });
  assert.equal(k2.envPsus, 0);
  assert.equal(k2.envHot, 0);
  assert.equal(k2.envProblems, 1);
});

test('environment tile: all OK shows the hottest sensor; no data at all is "not reported yet", not zero', () => {
  const ok = W.computeKpis([envSwitch('10.0.0.1', [envRow('Temp', 'FPC 0 CPU', 'OK', { TemperatureC: 47.4 })])]);
  assert.equal(ok.envProblems, 0);
  assert.equal(W.environmentDetail(ok), 'all OK \u00B7 max 47 \u00B0C');
  const none = W.computeKpis([{ DeviceIP: '10.0.0.9', ScanStatus: 'OK' }]);
  assert.equal(none.envProblems, null);
  assert.equal(W.environmentDetail(none), 'not reported yet');
  assert.equal(W.TILES.find(t => t.id === 'environment').alarm(none), false);
});

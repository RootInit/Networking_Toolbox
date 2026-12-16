import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

// replay-timeline.js (the scrubber mapping, the speed, the controller: playback, stepping, live append,
// leaving replay) and replay.js's pure half (how a line and a rack look at the replay time).

const require = createRequire(import.meta.url);
const RT = require('../replay-timeline.js');
const RI = require('../replay-index.js');
const RP = require('../replay.js');
const TS = require('../topology-style.js');

const H = 3600000, MIN = 60000;
const NOW = Date.UTC(2026, 11, 16, 12, 0, 0);
const at = (hAgo) => NOW - hAgo * H;
const iso = (hAgo) => new Date(at(hAgo)).toISOString();

test('range presets end now; a custom range is taken in either order', () => {
  assert.deepEqual(RT.domainFor('6h', NOW), { start: NOW - 6 * H, end: NOW });
  assert.deepEqual(RT.domainFor('24h', NOW), { start: NOW - 24 * H, end: NOW });
  assert.deepEqual(RT.domainFor('7d', NOW), { start: NOW - 7 * 24 * H, end: NOW });
  assert.deepEqual(RT.domainFor('custom', NOW, { from: at(2), to: at(5) }), { start: at(5), end: at(2) });
  assert.deepEqual(RT.domainFor('custom', NOW, { from: at(2), to: at(2) }), { start: NOW - 24 * H, end: NOW }, 'an empty custom range falls back');
});

test('scrubber mapping: time to pixel and back, clamped at both ends', () => {
  const dom = { start: at(24), end: NOW };
  assert.equal(RT.timeToX(at(24), dom, 1200), 0);
  assert.equal(RT.timeToX(NOW, dom, 1200), 1200);
  assert.equal(RT.timeToX(at(12), dom, 1200), 600);
  assert.equal(RT.timeToX(at(48), dom, 1200), 0);
  assert.equal(RT.timeToX(NOW + H, dom, 1200), 1200);
  assert.equal(RT.xToTime(600, dom, 1200), at(12));
  assert.equal(RT.xToTime(-50, dom, 1200), at(24));
  assert.equal(RT.xToTime(5000, dom, 1200), NOW);
  for (const x of [0, 1, 137.5, 999, 1200]) assert.ok(Math.abs(RT.timeToX(RT.xToTime(x, dom, 1200), dom, 1200) - x) < 1e-6);
});

test('speed: 1x plays a minute per second, the fastest an hour per second', () => {
  assert.equal(RT.advance(0, 1000, 1), MIN);
  assert.equal(RT.advance(0, 1000, 60), H);
  assert.equal(RT.advance(0, 16, 15), 16 / 1000 * 15 * MIN);
  assert.equal(RT.advance(5, -100, 5), 5, 'time never runs backwards');
  assert.equal(RT.SPEEDS[0], 1);
  assert.equal(RT.SPEEDS[RT.SPEEDS.length - 1], 60);
  assert.equal(RT.nextSpeed(60, 1), 60);
  assert.equal(RT.nextSpeed(1, -1), 1);
  assert.equal(RT.nextSpeed(5, 1), 15);
  assert.equal(RT.playSeconds({ start: 0, end: 24 * H }, 60), 24);
  assert.match(RT.speedLabel(60), /1 h per second/);
});

test('density sparkline and severity-coloured ticks', () => {
  const dom = { start: 0, end: 100 };
  assert.deepEqual(RT.densityBins([0, 10, 11, 55, 99, 100, 150], dom, 4), [3, 0, 1, 2]);
  const ticks = RT.ticks([{ ms: 10, severity: 'info' }, { ms: 10.2, severity: 'error' }, { ms: 60, severity: 'recovery' }, { ms: 200, severity: 'error' }], dom, 100);
  assert.deepEqual(ticks.map(t => [t.x, t.severity, t.count]), [[10, 'error', 2], [60, 'recovery', 1]]);
});

test('the replay time reads as today, yesterday or a date', () => {
  const now = new Date(2026, 11, 16, 15, 0).getTime();
  assert.equal(RT.replayTimeText(new Date(2026, 11, 16, 14, 5).getTime(), now), '14:05 today');
  assert.equal(RT.replayTimeText(new Date(2026, 11, 15, 14, 5).getTime(), now), '14:05 yesterday');
  assert.equal(RT.replayTimeText(new Date(2026, 11, 14, 9, 30).getTime(), now), 'Mon 14 Dec 09:30');
  const labels = RT.axisLabels({ start: now - 24 * H, end: now }, 6);
  assert.ok(labels.length >= 4 && labels.length <= 13, String(labels.length));
});

// ---- the controller, with a fake view ----

function topo(upLink) {
  return [
    { DeviceIP: '10.0.0.1', Hostname: 'sw-a', ScanStatus: 'Ok', Neighbors: [{ LocalPort: 'ge-0/0/1', RemotePort: 'ge-0/0/2', ManagementIP: '10.0.0.2' }],
      Interfaces: [{ Port: 'ge-0/0/1', Admin: 'up', Link: upLink || 'up' }], Alarms: [], StackMembers: [] },
    { DeviceIP: '10.0.0.2', Hostname: 'sw-b', ScanStatus: 'Ok', Neighbors: [{ LocalPort: 'ge-0/0/2', RemotePort: 'ge-0/0/1', ManagementIP: '10.0.0.1' }],
      Interfaces: [{ Port: 'ge-0/0/2', Admin: 'up', Link: 'up' }], Alarms: [], StackMembers: [] },
  ];
}
const prob = (code, sev) => ({ severity: sev, code, device: 'sw-a', ip: '10.0.0.1', port: 'ge-0/0/1', message: code === 'port-up' ? 'Uplink was down and is up again.' : 'x' });
let seq = 0;
function rep(hAgo, code, sev) {
  return { row: { name: 'ChangeReport_' + (seq++) + '_quick.json', time: iso(hAgo), mode: 'quick' }, report: { previous: { scanTimestamp: iso(hAgo + 0.1) }, problems: [prob(code, sev)] } };
}

function harness(opts) {
  const o = opts || {};
  const data = { entries: o.entries || [rep(10, 'uplink-down', 'error'), rep(8, 'port-up', 'info'), rep(3, 'uplink-down', 'error'), rep(2, 'port-up', 'info')],
    snapshots: [{ scanTimestamp: iso(0.5), crawlInfo: {}, topology: topo() }] };
  const log = { apply: 0, ripples: [], clear: 0, update: 0 };
  let clock = NOW;
  const view = {
    apply: () => { log.apply++; },
    ripple: (e) => { log.ripples.push(e); },
    update: () => { log.update++; },
    clear: () => { log.clear++; },
  };
  const ctl = RT.createController({
    view, now: () => clock, reducedMotion: () => !!o.reduced,
    build: () => RI.buildIndex({ entries: data.entries, snapshots: data.snapshots, topology: topo() }),
  });
  return { ctl, log, data, setNow: (ms) => { clock = ms; } };
}

test('entering starts at the range start; playing advances by the speed and stops at the end', () => {
  const { ctl, log } = harness();
  ctl.enter('24h');
  assert.equal(ctl.active, true);
  assert.equal(ctl.T, at(24));
  assert.equal(log.apply, 1);
  ctl.setSpeed(60);
  ctl.play();
  ctl.tick(1000);
  assert.equal(ctl.T, at(23));
  // 13 more seconds at 1 h/s crosses the uplink going down at 10 h ago: it ripples.
  ctl.tick(13000);
  assert.equal(ctl.T, at(10));
  assert.deepEqual(log.ripples.map(e => e.code), ['uplink-down']);
  assert.equal(RI.linkState(ctl.frame, RI.pairKey('10.0.0.1', '10.0.0.2')), 'down');
  for (let i = 0; i < 20; i++) ctl.tick(1000);
  assert.equal(ctl.T, NOW);
  assert.equal(ctl.playing, false, 'stops at the end of the range');
  assert.equal(log.ripples.length, 4);
  // Play again from the end starts over.
  ctl.play();
  assert.equal(ctl.T, at(24));
});

test('a frame is only rebuilt when the state can have changed; ripples are capped and off under reduced motion', () => {
  const { ctl, log } = harness();
  ctl.enter('24h');
  const applied = log.apply;
  ctl.setTime(at(23.5)); ctl.setTime(at(23)); ctl.setTime(at(22));
  assert.equal(log.apply, applied, 'scrubbing inside one segment draws nothing new');
  ctl.setTime(at(9));
  assert.equal(log.apply, applied + 1);

  const many = [];
  for (let i = 0; i < 40; i++) many.push(rep(5 - i * 0.001, i % 2 ? 'port-up' : 'uplink-down', i % 2 ? 'info' : 'error'));
  const h = harness({ entries: many });
  h.ctl.enter('24h'); h.ctl.setSpeed(60); h.ctl.play(); h.ctl.tick(24000);
  assert.equal(h.log.ripples.length, RT.MAX_RIPPLES_PER_STEP);
  const r = harness({ reduced: true });
  r.ctl.enter('24h'); r.ctl.setSpeed(60); r.ctl.play(); r.ctl.tick(24000);
  assert.equal(r.log.ripples.length, 0);
  assert.ok(r.log.apply > 1, 'the state still changes');
});

test('stepping lands on the previous and next event and ripples it', () => {
  const { ctl, log } = harness();
  ctl.enter('24h');
  assert.equal(ctl.step(1), at(10));
  assert.equal(log.ripples.at(-1).code, 'uplink-down');
  assert.equal(ctl.step(1), at(8));
  assert.equal(log.ripples.at(-1).code, 'port-up');
  assert.equal(ctl.step(-1), at(10));
  assert.equal(ctl.step(-1), null, 'nothing before the first event');
  assert.equal(ctl.T, at(10));
  ctl.setTime(at(1));
  assert.equal(ctl.step(1), null);
});

test('reports that arrive while replaying join the timeline without moving the replay time', () => {
  const h = harness();
  h.ctl.enter('6h');
  h.ctl.setTime(at(3.5));
  h.ctl.setSpeed(5);
  h.ctl.play();
  const before = { T: h.ctl.T, start: h.ctl.domain.start, events: h.ctl.index.events.length };
  // Ten minutes later a quick check reports the uplink down again.
  h.setNow(NOW + 10 * MIN);
  h.data.entries = h.data.entries.concat([rep(-1 / 6, 'uplink-down', 'error')]);
  h.ctl.refresh();
  assert.equal(h.ctl.T, before.T, 'the replay time stays');
  assert.equal(h.ctl.playing, true, 'playback goes on');
  assert.equal(h.ctl.domain.start, before.start, 'the range start stays');
  assert.equal(h.ctl.domain.end, NOW + 10 * MIN, 'the range reaches the new report');
  assert.equal(h.ctl.index.events.length, before.events + 1);
  assert.equal(h.ctl.index.lastMs, NOW + 10 * MIN);
  // A custom range is not stretched.
  h.ctl.setRange('custom', { from: at(9), to: at(4) });
  h.data.entries = h.data.entries.concat([rep(-0.5, 'port-up', 'info')]);
  h.ctl.refresh();
  assert.deepEqual(h.ctl.domain, { start: at(9), end: at(4) });
});

test('leaving replay clears everything it drew: the live view comes back exactly as it was', () => {
  const { ctl, log } = harness();
  // A fake map: each line's style is the replay override when there is one, else its live style.
  const lines = [
    { pairs: [RI.pairKey('10.0.0.1', '10.0.0.2')], info: { state: 'up', mode: 'trunk', speedMbps: 10000 } },
    { pairs: ['10.9.9.9|10.9.9.8'], info: { state: 'down' } },
  ];
  lines.forEach(l => { l.base = TS.edgeStyle(l.info); });
  const draw = () => lines.map(l => JSON.stringify(TS.linkStyle((ctl.active && RP.lineOverride(ctl.frame, l, TS)) || l.base, { surface: 'map', k: 1 })));
  const live = draw();
  ctl.enter('24h');
  ctl.setTime(at(9));
  const replayed = draw();
  assert.notDeepEqual(replayed, live, 'the uplink is drawn down at 9 h ago');
  assert.match(replayed[0], /e5534b/i);
  assert.equal(replayed[1], live[1], 'a line the replay knows nothing about stays as it is');
  ctl.play();
  ctl.exit();
  assert.equal(ctl.active, false);
  assert.equal(ctl.playing, false);
  assert.equal(ctl.frame, null);
  assert.equal(ctl.index, null);
  assert.equal(log.clear, 1);
  assert.deepEqual(draw(), live);
  // Leaving twice is harmless; nothing moves after leaving.
  ctl.exit();
  assert.equal(log.clear, 1);
  ctl.setTime(at(3)); ctl.tick(1000);
  assert.equal(ctl.frame, null);
});

test('lineOverride: down, back up, unknown, and leaving matching lines alone', () => {
  const entries = [rep(10, 'uplink-down', 'error'), rep(8, 'port-up', 'info')];
  const idx = RI.buildIndex({ entries, snapshots: [{ scanTimestamp: iso(0.5), crawlInfo: {}, topology: topo() }], topology: topo() });
  const line = { pairs: [RI.pairKey('10.0.0.1', '10.0.0.2')], info: { state: 'up', mode: 'trunk' } };
  line.base = TS.edgeStyle(line.info);
  assert.equal(RP.lineOverride(RI.frameAt(idx, at(9)), line, TS).kind, 'down');
  assert.equal(RP.lineOverride(RI.frameAt(idx, at(5)), line, TS), null, 'up then, up now: unchanged');
  const unk = RP.lineOverride(RI.frameAt(idx, at(20)), line, TS);
  assert.equal(unk.kind, 'unscanned');
  assert.deepEqual(unk.dashes, [2, 5]);
  // Down now (live), up at T: drawn as a plain trunk.
  const downLine = { pairs: line.pairs, info: { state: 'down', mode: 'trunk' } };
  downLine.base = TS.edgeStyle(downLine.info);
  assert.equal(RP.lineOverride(RI.frameAt(idx, at(5)), downLine, TS).kind, 'trunk');
  assert.equal(RP.lineOverride(null, line, TS), null);
});

test('healthCss: one rule per state, only IP-like values in selectors; feedItems newest first', () => {
  const devices = new Map([['10.0.0.1', { health: 'error' }], ['10.0.0.2', { health: 'warning' }], ['10.0.0.3', { health: 'unknown' }], ['10.0.0.4', { health: 'ok' }], ['"]{x}', { health: 'error' }]]);
  const h = RP.healthCss({ devices }, false);
  assert.deepEqual(h.counts, { error: 1, warning: 1, unknown: 1 });
  assert.match(h.css, /\.dm-dev\[data-ip="10\.0\.0\.1"\]\{box-shadow:[^}]*e5534b[^}]*animation:replay-pulse/);
  assert.ok(!h.css.includes('{x}'));
  assert.ok(!RP.healthCss({ devices }, true).css.includes('animation'), 'no pulse under reduced motion');
  assert.equal(RP.healthCss(null).css, '');
  const idx = RI.buildIndex({ entries: [rep(10, 'uplink-down', 'error'), rep(8, 'port-up', 'info')], snapshots: [{ scanTimestamp: iso(0.5), crawlInfo: {}, topology: topo() }], topology: topo() });
  const feed = RP.feedItems(idx, at(7), 6);
  assert.deepEqual(feed.map(f => f.text), ['Uplink ge-0/0/1 on sw-a came back up', 'Uplink ge-0/0/1 on sw-a went down']);
  assert.equal(feed[0].ip, '10.0.0.1');
  assert.equal(feed[0].severity, 'recovery');
  assert.match(feed[1].time, /^\d\d:\d\d$/);
});

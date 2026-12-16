import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

// replay-index.js: the history replay's event index and the state rebuilt at a past moment from the
// change reports and the loaded snapshots (forward and backward, unknown states, anchor snapshots).

const require = createRequire(import.meta.url);
const RI = require('../replay-index.js');

const H = 3600000;
const T0 = Date.UTC(2026, 11, 15, 0, 0, 0);
const at = (h) => T0 + h * H;
const iso = (h) => new Date(at(h)).toISOString();

// Two switches, A uplinked to B (A ge-0/0/1 <-> B ge-0/0/2), A with an access port ge-0/0/5 and a
// two-member virtual chassis.
function iface(port, link, extra) { return Object.assign({ Port: port, Admin: 'up', Link: link || 'up', STP: 'FWD', BpduError: 'None' }, extra || {}); }
function topo(opts) {
  const o = opts || {};
  const a = {
    DeviceIP: '10.0.0.1', Hostname: 'sw-a.example', ScanStatus: o.aStatus || 'Ok',
    Neighbors: [{ LocalPort: 'ge-0/0/1', RemotePort: 'ge-0/0/2', ManagementIP: '10.0.0.2', Hostname: 'sw-b.example' }],
    Interfaces: [iface('ge-0/0/1', o.aUp || 'up', o.aUpExtra), iface('ge-0/0/5', o.aAccess || 'up', o.aAccessExtra)],
    Alarms: o.aAlarms || [], StackMembers: [{ FPC: '0', Status: 'Prsnt' }, { FPC: '1', Status: o.fpc1 || 'Prsnt' }],
  };
  if (o.aQuick) a.QuickCheckStatus = o.aQuick;
  const b = {
    DeviceIP: '10.0.0.2', Hostname: 'sw-b.example', ScanStatus: 'Ok',
    Neighbors: [{ LocalPort: 'ge-0/0/2', RemotePort: 'ge-0/0/1', ManagementIP: '10.0.0.1', Hostname: 'sw-a.example' }],
    Interfaces: [iface('ge-0/0/2', o.bUp || 'up')], Alarms: [], StackMembers: [{ FPC: '0', Status: 'Prsnt' }],
  };
  if (o.aQuick) b.QuickCheckStatus = 'Ok';
  return [a, b];
}
function snap(h, opts, quick) { return { scanTimestamp: iso(h), crawlInfo: quick ? { Mode: 'quick' } : { TotalSeconds: 10 }, topology: topo(opts) }; }
const P = (severity, code, device, ip, port, message) => ({ severity, code, device, ip, port, message });
let n = 0;
function entry(h, mode, problems, extra, prevH) {
  const d = new Date(at(h));
  const pad = (x) => String(x).padStart(2, '0');
  const name = `ChangeReport_${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}_${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(n++ % 60)}${mode === 'quick' ? '_quick' : ''}.json`;
  const report = Object.assign({ mode, previous: { scanTimestamp: prevH === undefined ? null : iso(prevH) }, problems: problems || [], links: { changed: [] }, scanStatusChanges: [] }, extra || {});
  return { row: { name, time: iso(h), mode, readable: true }, report };
}
const down = (h, prevH, port = 'ge-0/0/1', mode = 'quick') => entry(h, mode, [P('error', 'uplink-down', 'sw-a.example', '10.0.0.1', port, 'Uplink was up and is now down.')], null, prevH);
const up = (h, prevH, port = 'ge-0/0/1', mode = 'quick') => entry(h, mode, [P('info', 'port-up', 'sw-a.example', '10.0.0.1', port, 'Uplink was down and is up again.')], null, prevH);

test('a report becomes display events: problems, recoveries, link changes folded into the port problem', () => {
  const e = entry(5, 'quick', [
    P('error', 'uplink-down', 'sw-a.example', '10.0.0.1', 'ge-0/0/1', 'Uplink was up and is now down.'),
    P('error', 'alarm-new', 'sw-b.example', '10.0.0.2', null, 'New chassis alarm [Major] PSM 1 Not OK.'),
    P('error', 'vc-member-missing', 'sw-a.example', '10.0.0.1', null, "Virtual-chassis member FPC 1 (was present) is now 'NotPrsnt'."),
  ], { links: { changed: [{ a: 'sw-a.example', aPort: 'ge-0/0/1', b: 'sw-b.example', bPort: 'ge-0/0/2', seenBy: 'sw-a.example', port: 'ge-0/0/1', before: 'up', now: 'err-disabled' }] },
    scanStatusChanges: [{ ip: '10.0.0.9', name: 'sw-z', before: 'Timeout', now: 'Ok' }] }, 4);
  const ev = RI.eventsOfReport(e.row, e.report, { ipOfName: (n) => ({ 'sw-a.example': '10.0.0.1' })[n] });
  assert.deepEqual(ev.map(x => x.code), ['uplink-down', 'alarm-new', 'vc-member-missing', 'scan-ok']);
  assert.equal(ev[0].text, 'Uplink ge-0/0/1 on sw-a.example went down');
  assert.equal(ev[0].kind, 'down');
  // The link change's err-disabled was folded into the uplink's event, not a second event.
  assert.deepEqual(ev[0].transitions.map(t => t.key + ' ' + t.before + '>' + t.after), ['L 10.0.0.1|ge-0/0/1 up>down', 'E 10.0.0.1|ge-0/0/1 off>on']);
  assert.equal(ev[1].text, 'sw-b.example: new Major alarm, PSM 1 Not OK');
  assert.equal(ev[1].transitions[0].key, 'A 10.0.0.2|major|psm 1 not ok');
  assert.equal(ev[2].transitions[0].key, 'V 10.0.0.1|1');
  assert.equal(ev[3].severity, 'recovery');
  assert.equal(ev[3].kind, 'up');
  assert.equal(ev[0].prevMs, at(4));
});

test('the event index is sorted by time, and a quick check and a crawl reporting one change keep it once', () => {
  // The quick check at 10:00 reported the uplink down; the crawl at 10:30 compared with the 9:00 crawl
  // (its comparison overlaps the quick check's) and reported it again.
  const entries = [
    down(10.5, 9, 'ge-0/0/1', 'crawl'),
    down(10, 9.9),
    up(3, 2.9),
    entry(10.5, 'crawl', [P('info', 'port-down', 'sw-a.example', '10.0.0.1', 'ge-0/0/5', 'Port was up and is now down.')], null, 9),
  ];
  const ev = RI.buildEvents(entries, {});
  assert.deepEqual(ev.map(e => [e.ms, e.code, e.port]), [
    [at(3), 'port-up', 'ge-0/0/1'], [at(10), 'uplink-down', 'ge-0/0/1'], [at(10.5), 'port-down', 'ge-0/0/5'],
  ]);
  // Not a duplicate: the later report compared with a snapshot taken after the first report, so the port
  // came back unreported in between and went down again.
  const ev2 = RI.buildEvents([down(10, 9.9), down(12, 11)], {});
  assert.equal(ev2.length, 2);
  // The same transition twice in one report is one event.
  const one = entry(4, 'quick', [P('error', 'uplink-down', 'sw-a.example', '10.0.0.1', 'ge-0/0/1', 'x'), P('error', 'uplink-down', 'sw-a.example', '10.0.0.1', 'ge-0/0/1', 'x')], null, 3);
  assert.equal(RI.buildEvents([one], {}).filter(e => e.transitions.length).length, 2, 'two problems in one report are both shown (the report said so)');
});

test('backward from the live snapshot: a port that went down and came back', () => {
  const idx = RI.buildIndex({
    entries: [down(10, 9.5), up(12, 11.5)],
    snapshots: [snap(20, {})],     // live: up
    topology: topo(),
  });
  const key = 'L 10.0.0.1|ge-0/0/1';
  assert.equal(idx.coverageStart, at(9.5));
  assert.equal(RI.entityAt(idx, key, at(9.7)), 'up');
  assert.equal(RI.entityAt(idx, key, at(11)), 'down');
  assert.equal(RI.entityAt(idx, key, at(13)), 'up');
  assert.equal(RI.entityAt(idx, key, at(25)), 'up');
  // Before the oldest report's previous snapshot nothing vouches for it.
  assert.equal(RI.entityAt(idx, key, at(5)), RI.UNKNOWN);
  const f = RI.frameAt(idx, at(11));
  assert.equal(RI.linkState(f, RI.pairKey('10.0.0.1', '10.0.0.2')), 'down');
  assert.equal(f.devices.get('10.0.0.1').health, 'error');
  assert.deepEqual(f.devices.get('10.0.0.1').why, ['uplink ge-0/0/1 down']);
  assert.equal(RI.linkState(RI.frameAt(idx, at(13)), RI.pairKey('10.0.0.1', '10.0.0.2')), 'up');
});

test('forward from an older anchor snapshot: down in the anchor, back up by a report', () => {
  const idx = RI.buildIndex({
    entries: [up(12, 11.5)],
    snapshots: [snap(2, { aUp: 'down' }), snap(20, {})],
    topology: topo(),
  });
  const key = 'L 10.0.0.1|ge-0/0/1';
  // Before the coverage start, but the anchor at 2:00 and the report's "before" agree.
  assert.ok(idx.coverageStart > at(2));
  assert.equal(RI.entityAt(idx, key, at(5)), 'down');
  assert.equal(RI.entityAt(idx, key, at(1)), RI.UNKNOWN, 'before the oldest anchor and outside coverage');
  assert.equal(RI.entityAt(idx, key, at(2)), 'down', 'at the anchor itself');
  assert.equal(RI.entityAt(idx, key, at(15)), 'up');
});

test('what the reports cannot tell is unknown: a cleared alarm, disagreeing anchors', () => {
  // A minor alarm raised at 6:00; the live snapshot at 20:00 has none. Reports never say when an alarm
  // clears, so between the two it is unknown, not guessed.
  const alarm = entry(6, 'quick', [P('warning', 'alarm-new', 'sw-a.example', '10.0.0.1', null, 'New chassis alarm [Minor] Fan tray.')], null, 5.9);
  const idx = RI.buildIndex({ entries: [alarm], snapshots: [snap(20, {})], topology: topo() });
  const key = 'A 10.0.0.1|minor|fan tray';
  assert.equal(RI.entityAt(idx, key, at(5.95)), 'off');
  assert.equal(RI.entityAt(idx, key, at(6)), 'on');
  assert.equal(RI.entityAt(idx, key, at(10)), RI.UNKNOWN);
  // An alarm that may or may not still be there is not drawn as one.
  assert.equal(RI.frameAt(idx, at(6.5)).devices.get('10.0.0.1').health, 'ok');
  assert.equal(RI.frameAt(idx, at(6)).devices.get('10.0.0.1').health, 'warning');
  // An anchor at 9:00 that still has it pins 6:00-9:00; after it, unknown again until the live one.
  const idx2 = RI.buildIndex({ entries: [alarm], snapshots: [snap(9, { aAlarms: [{ Class: 'Minor', Description: 'Fan tray' }] }), snap(20, {})], topology: topo() });
  assert.equal(RI.entityAt(idx2, key, at(8)), 'on');
  assert.equal(RI.frameAt(idx2, at(8)).devices.get('10.0.0.1').health, 'warning');
  assert.equal(RI.entityAt(idx2, key, at(12)), RI.UNKNOWN);
  // A virtual-chassis member reported missing, present again in the next anchor: unknown in between.
  const vc = entry(6, 'quick', [P('error', 'vc-member-missing', 'sw-a.example', '10.0.0.1', null, "Virtual-chassis member FPC 1 (was present) is now 'NotPrsnt'.")], null, 5.9);
  const idx3 = RI.buildIndex({ entries: [vc], snapshots: [snap(9, {}), snap(20, {})], topology: topo() });
  assert.equal(RI.entityAt(idx3, 'V 10.0.0.1|1', at(6.2)), RI.UNKNOWN);
  assert.equal(RI.entityAt(idx3, 'V 10.0.0.1|1', at(6)), 'on');
  assert.equal(RI.entityAt(idx3, 'V 10.0.0.1|1', at(10)), 'off');
});

test('a device that did not answer: its ports are unknown, and it shows as an error', () => {
  const fail = entry(8, 'quick', [P('warning', 'quick-check-failed', 'sw-a.example', '10.0.0.1', null, 'Did not answer.')], null, 7.9);
  const idx = RI.buildIndex({ entries: [fail], snapshots: [snap(0, {}), snap(12, {}, false)], topology: topo() });
  const f = RI.frameAt(idx, at(9));
  // Quick-check failures are only reported starting: after 8:00 it is "fail" until something says
  // otherwise - here the crawl at 12:00 read it Ok, so between the two it is unknown.
  assert.equal(RI.entityAt(idx, 'D 10.0.0.1', at(8.5)), RI.UNKNOWN);
  assert.equal(RI.entityAt(idx, 'D 10.0.0.1', at(8)), 'fail');
  assert.equal(RI.entityAt(idx, 'L 10.0.0.1|ge-0/0/1', at(9)), RI.UNKNOWN);
  assert.equal(f.devices.get('10.0.0.1').health, 'unknown');
  // The other end still says the link is up.
  assert.equal(RI.linkState(f, RI.pairKey('10.0.0.1', '10.0.0.2')), 'up');
  assert.equal(RI.frameAt(idx, at(8)).devices.get('10.0.0.1').health, 'error');
  // A crawl that could not scan it, and a later crawl that could: known both ways.
  const crawl = [entry(8, 'crawl', [P('error', 'device-not-scanned', 'sw-a.example', '10.0.0.1', null, 'x')], null, 7),
    entry(10, 'crawl', [], { scanStatusChanges: [{ ip: '10.0.0.1', name: 'sw-a.example', before: 'Timeout', now: 'Ok' }] }, 8)];
  const idx2 = RI.buildIndex({ entries: crawl, snapshots: [snap(12, {})], topology: topo() });
  assert.equal(RI.entityAt(idx2, 'D 10.0.0.1', at(9)), 'fail');
  assert.equal(RI.entityAt(idx2, 'D 10.0.0.1', at(11)), 'ok');
  assert.equal(RI.entityAt(idx2, 'D 10.0.0.1', at(7.5)), 'ok');
  // A quick check found it not answering at 8:00; the crawl at 9:00 compared with that quick snapshot,
  // whose ScanStatus still read Ok (carried over), and reported it "no longer scanned". That "was Ok"
  // must not make it answer between the two.
  const qc = entry(8, 'quick', [P('warning', 'quick-check-failed', 'sw-a.example', '10.0.0.1', null, 'x')], null, 7.9);
  const cr = entry(9, 'crawl', [P('error', 'device-not-scanned', 'sw-a.example', '10.0.0.1', null, 'x')], null, 8);
  cr.report.previous.file = 'NetworkMap_x_quick.json';
  const idx4 = RI.buildIndex({ entries: [qc, cr], snapshots: [snap(12, { aStatus: 'Timeout' })], topology: topo() });
  assert.equal(RI.entityAt(idx4, 'D 10.0.0.1', at(8.5)), 'fail');
  assert.equal(RI.entityAt(idx4, 'D 10.0.0.1', at(7.95)), 'ok');
  // In a quick snapshot, a device that did not answer gives no port observation (its data is old).
  const idx3 = RI.buildIndex({ entries: [], snapshots: [snap(4, { aQuick: 'Timeout', aUp: 'down' }, true), snap(12, {})], topology: topo() });
  assert.equal(RI.valueAt(idx3, 'D 10.0.0.1', at(4)), 'fail');
  assert.ok(!idx3.obs.get('L 10.0.0.1|ge-0/0/1').some(o => o.ms === at(4)));
});

test('coverage starts later where reports are missing: pruned quick checks, an unreadable report', () => {
  const quick = [];
  for (let i = 0; i < RI.QUICK_KEEP; i++) quick.push(entry(10 + i * 0.05, 'quick', [], null, 9.99 + i * 0.05));
  const crawls = [entry(2, 'crawl', [], null, 1)];
  const idx = RI.buildIndex({ entries: crawls.concat(quick), snapshots: [snap(20, {})], topology: topo() });
  assert.equal(idx.coverageStart, at(9.99));
  const idx2 = RI.buildIndex({ entries: crawls.concat(quick.slice(0, 5)), snapshots: [snap(20, {})], topology: topo() });
  assert.equal(idx2.coverageStart, at(1), 'fewer than the kept number: nothing was pruned');
  const unreadable = { row: { name: 'ChangeReport_x.json', time: iso(5), mode: 'crawl', readable: false }, report: null };
  const idx3 = RI.buildIndex({ entries: crawls.concat([unreadable]), snapshots: [snap(20, {})], topology: topo() });
  assert.equal(idx3.coverageStart, at(5));
  const none = RI.buildIndex({ entries: [], snapshots: [snap(20, {})], topology: topo() });
  assert.equal(none.coverageStart, Infinity);
  assert.equal(RI.entityAt(none, 'L 10.0.0.1|ge-0/0/1', at(30)), 'up');
  assert.equal(RI.entityAt(none, 'L 10.0.0.1|ge-0/0/1', at(10)), RI.UNKNOWN);
});

test('link states: degraded bundle member, STP blocking, error-disabled', () => {
  const t = topo();
  t[0].Neighbors = [{ LocalPort: 'ge-0/0/1', RemotePort: 'ge-0/0/2', ManagementIP: '10.0.0.2' }, { LocalPort: 'ge-0/0/3', RemotePort: 'ge-0/0/4', ManagementIP: '10.0.0.2' }];
  t[0].Interfaces = [iface('ge-0/0/1', 'up', { Bundle: 'ae0' }), iface('ge-0/0/3', 'up', { Bundle: 'ae0' }), iface('ae0', 'up', { BundleMembers: ['ge-0/0/1', 'ge-0/0/3'] })];
  const ports = RI.linkPorts(t).get(RI.pairKey('10.0.0.1', '10.0.0.2'));
  assert.deepEqual(ports.map(p => p.ip + ' ' + p.port), ['10.0.0.1 ge-0/0/1', '10.0.0.1 ae0', '10.0.0.2 ge-0/0/2', '10.0.0.1 ge-0/0/3', '10.0.0.2 ge-0/0/4']);
  // Live: the member is still down (no recovery was reported, so the live state must agree).
  const t2 = JSON.parse(JSON.stringify(t));
  t2[0].Interfaces[1].Link = 'down';
  const live = { scanTimestamp: iso(20), crawlInfo: {}, topology: t2 };
  const idx = RI.buildIndex({ entries: [down(10, 9.9, 'ge-0/0/3')], snapshots: [live], topology: t2 });
  assert.equal(RI.linkState(RI.frameAt(idx, at(11)), RI.pairKey('10.0.0.1', '10.0.0.2')), 'degraded');
  assert.equal(RI.linkState(RI.frameAt(idx, at(9.95)), RI.pairKey('10.0.0.1', '10.0.0.2')), 'up');
  // With the live snapshot saying it is up again but no report of it coming back: unknown, not guessed.
  const idxGap = RI.buildIndex({ entries: [down(10, 9.9, 'ge-0/0/3')], snapshots: [{ scanTimestamp: iso(20), crawlInfo: {}, topology: t }], topology: t });
  assert.equal(RI.entityAt(idxGap, 'L 10.0.0.1|ge-0/0/3', at(11)), RI.UNKNOWN);
  const blk = entry(10, 'quick', [P('warning', 'stp-blocking', 'sw-a.example', '10.0.0.1', 'ge-0/0/1', 'STP now blocks this link.')], null, 9.9);
  const idx2 = RI.buildIndex({ entries: [blk], snapshots: [snap(20, { aUpExtra: { STP: 'BLK' } })], topology: topo() });
  assert.equal(RI.linkState(RI.frameAt(idx2, at(11)), RI.pairKey('10.0.0.1', '10.0.0.2')), 'blocked');
  assert.equal(RI.linkState(RI.frameAt(idx2, at(9.95)), RI.pairKey('10.0.0.1', '10.0.0.2')), 'up');
  assert.equal(RI.frameAt(idx2, at(11)).devices.get('10.0.0.1').health, 'warning');
  const err = entry(10, 'quick', [P('error', 'err-disabled', 'sw-a.example', '10.0.0.1', 'ge-0/0/5', 'Port is now error-disabled (BpduError=Detected).')], null, 9.9);
  const back = up(12, 11.9, 'ge-0/0/5');
  const idx3 = RI.buildIndex({ entries: [err, back], snapshots: [snap(20, {})], topology: topo() });
  assert.equal(RI.frameAt(idx3, at(11)).devices.get('10.0.0.1').health, 'error');
  assert.equal(RI.frameAt(idx3, at(13)).devices.get('10.0.0.1').health, 'ok', 'a port that came back up is no longer error-disabled');
  assert.equal(RI.worstLinkState(RI.frameAt(idx3, at(11)), ['nope|x']), null);
});

test('event lookups: between, recent, next and previous', () => {
  const idx = RI.buildIndex({ entries: [down(10, 9.9), up(12, 11.9), down(14, 13.9)], snapshots: [snap(20, { aUp: 'down' })], topology: topo() });
  assert.deepEqual(RI.eventsBetween(idx, at(10), at(14)).map(e => e.ms), [at(12), at(14)]);
  assert.deepEqual(RI.recentEvents(idx, at(13), 5).map(e => e.ms), [at(12), at(10)]);
  assert.equal(RI.nextEventMs(idx, at(10)), at(12));
  assert.equal(RI.prevEventMs(idx, at(12)), at(10));
  assert.equal(RI.prevEventMs(idx, at(10)), null);
  assert.equal(RI.nextEventMs(idx, at(14)), null);
});

test('performance: 200 reports, thousands of events, a 300-switch fleet - built once, scrubbed smoothly', () => {
  const devices = [];
  for (let i = 0; i < 300; i++) {
    const ip = '10.1.' + (i >> 8) + '.' + (i & 255);
    const peer = i === 0 ? null : '10.1.' + ((i >> 1) >> 8) + '.' + ((i >> 1) & 255);
    const ifs = [];
    for (let p = 0; p < 48; p++) ifs.push(iface('ge-0/0/' + p));
    devices.push({ DeviceIP: ip, Hostname: 'sw' + i, ScanStatus: 'Ok', Interfaces: ifs, Alarms: [], StackMembers: [{ FPC: '0', Status: 'Prsnt' }],
      Neighbors: peer ? [{ LocalPort: 'ge-0/0/47', RemotePort: 'ge-0/0/' + (i % 46), ManagementIP: peer }] : [] });
  }
  const entries = [];
  for (let r = 0; r < 200; r++) {
    const problems = [];
    for (let k = 0; k < 25; k++) {
      const d = devices[(r * 7 + k * 13) % 300];
      const port = 'ge-0/0/' + ((r + k) % 46);
      problems.push(P(k % 2 ? 'info' : 'error', (r % 2) ? 'port-up' : 'port-down', d.Hostname, d.DeviceIP, port, 'x'));
    }
    entries.push(entry(r * 0.12, r % 3 ? 'quick' : 'crawl', problems, null, r * 0.12 - 0.05));
  }
  const snaps = [0, 6, 12, 18, 24].map(h => ({ scanTimestamp: iso(h), crawlInfo: {}, topology: devices }));
  const t0 = performance.now();
  const idx = RI.buildIndex({ entries, snapshots: snaps, topology: devices });
  const buildMs = performance.now() - t0;
  assert.ok(idx.events.length >= 4000, 'thousands of events: ' + idx.events.length);
  for (let i = 1; i < idx.times.length; i++) assert.ok(idx.times[i] >= idx.times[i - 1]);
  // A scrub across the whole range: 2000 positions, each a full frame only when the state changed.
  let frames = 0, seg = null, frame = null;
  const t1 = performance.now();
  for (let i = 0; i < 2000; i++) {
    const T = at(-1) + (i / 2000) * 26 * H;
    const s = RI.segmentOf(idx, T);
    if (s !== seg) { seg = s; frame = RI.frameAt(idx, T); frames++; }
    RI.linkState(frame, RI.pairKey(devices[5].DeviceIP, devices[2].DeviceIP));
  }
  const scrubMs = performance.now() - t1;
  console.log(`replay perf: ${idx.events.length} events from 200 reports, ${idx.obs.size} entities: index ${buildMs.toFixed(0)} ms; 2000 scrub positions ${scrubMs.toFixed(0)} ms (${frames} full frames, ${(scrubMs / frames).toFixed(2)} ms each)`);
  assert.ok(buildMs < 3000, 'index build ' + buildMs);
  assert.ok(scrubMs / Math.max(1, frames) < 16, 'a frame fits in 16 ms: ' + (scrubMs / frames));
});

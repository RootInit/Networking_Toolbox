import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

// link-util.js: link utilization from the byte counters of two crawls (an average between them, not a
// live reading), and error-counter growth with the same wrap and reset rules.
const require = createRequire(import.meta.url);
const LU = require('../link-util.js');

const T0 = Date.parse('2026-12-16T11:00:00Z');
const GB = 1e9;
// One device at one crawl: rows { port: { in, out, link, speed, bundle, members, cleared, crc, input, fcs } }.
function dev(ip, minutes, uptime, rows, extra) {
  const Interfaces = Object.entries(rows).map(([Port, r]) => {
    const row = { Port, Link: r.link || 'Up', Admin: r.admin || 'Up', SpeedNegotiated: r.speed || '1000mbps' };
    if (r.in !== undefined) row.InputBytes = r.in;
    if (r.out !== undefined) row.OutputBytes = r.out;
    if (r.bundle) row.Bundle = r.bundle;
    if (r.members) row.BundleMembers = r.members;
    if (r.cleared) row.StatisticsLastCleared = r.cleared;
    if (r.crc !== undefined) row.MacStatistics = { 'CRC/Align errors': { Receive: r.crc } };
    if (r.input !== undefined) row.InputErrors = { Errors: r.input, 'Framing errors': r.fcs || 0 };
    return row;
  });
  return Object.assign({ DeviceIP: ip, CaptureTimestamp: new Date(T0 + minutes * 60000).toISOString(), UptimeSeconds: uptime, Interfaces }, extra || {});
}
const snap = (minutes, devices, quick) => ({ sourceFile: 's' + minutes, scanTimestamp: new Date(T0 + minutes * 60000).toISOString(), crawlInfo: quick ? { Mode: 'quick' } : null, topology: devices });
const entry = (d) => LU.deviceIndex(snap(0, [d])).get(d.DeviceIP);

test('counterDelta: plain growth, 32-bit and 64-bit wrap, reset, unknown reset, implausible and missing', () => {
  assert.deepEqual(LU.counterDelta(100, 600), { bytes: 500, wrapped: false });
  // A 32-bit counter that wrapped: both readings fit in 32 bits.
  assert.deepEqual(LU.counterDelta(LU.TWO32 - 100, 50, { resetKnown: true }), { bytes: 150, wrapped: true });
  // A 64-bit one: the earlier reading is past 2^32.
  const big = LU.TWO64 - 1000;
  assert.equal(LU.counterDelta(big, 24, { resetKnown: true }).wrapped, true);
  assert.equal(LU.counterDelta(10, 5, { reset: true }).skip, 'reset');
  assert.equal(LU.counterDelta(10, 500, { reset: true }).skip, 'reset', 'a reset skips the pair even when the counter grew');
  assert.equal(LU.counterDelta(500, 10, { resetKnown: false }).skip, 'reset-or-wrap');
  // A "wrap" that would mean more than the port can carry is a reset in disguise.
  assert.equal(LU.counterDelta(LU.TWO32 - 10, 4e9, { resetKnown: true, capacityBps: GB, seconds: 10 }).skip, 'implausible');
  assert.equal(LU.counterDelta(undefined, 10).skip, 'no-counters');
  assert.equal(LU.counterDelta(10, null).skip, 'no-counters');
  assert.equal(LU.counterDelta(-1, 10).skip, 'no-counters');
});

test('counterReset: uptime went down, a reboot inside the interval, a cleared counter, or unknown', () => {
  const a = dev('1', 0, 5000, {}), b = dev('1', 30, 6800, {});
  assert.equal(LU.counterReset(a, b, 'ge-0/0/1', 1800), false);
  assert.equal(LU.counterReset(a, dev('1', 30, 100, {}), 'ge-0/0/1', 1800), true, 'uptime decreased');
  // Shorter uptime than the interval: rebooted in between even though the earlier uptime was smaller.
  assert.equal(LU.counterReset(dev('1', 0, 50, {}), dev('1', 30, 900, {}), 'ge-0/0/1', 1800), true);
  assert.equal(LU.counterReset({}, {}, 'ge-0/0/1', 1800), null);
  assert.equal(LU.counterReset(a, b, 'ge-0/0/1', 1800, { StatisticsLastCleared: 'Never' }, { StatisticsLastCleared: '2026-12-16 11:10' }), true);
  // Per member of a virtual chassis: FPC 1's own uptime decides for ge-1/0/x.
  const vc0 = dev('1', 0, 5000, {}, { FpcUptimes: [{ FPC: 0, UptimeSeconds: 5000 }, { FPC: 1, UptimeSeconds: 5000 }] });
  const vc1 = dev('1', 30, 6800, {}, { FpcUptimes: [{ FPC: 0, UptimeSeconds: 6800 }, { FPC: 1, UptimeSeconds: 300 }] });
  assert.equal(LU.counterReset(vc0, vc1, 'ge-0/0/1', 1800), false);
  assert.equal(LU.counterReset(vc0, vc1, 'ge-1/0/1', 1800), true);
});

test('portRate: average over the interval, a LAG is the sum of its up members, down and too-close captures', () => {
  // 30 min, 1G: 22.5 GB in = 100 Mbit/s = 10 %.
  const s = 1800, inB = 0.1 * GB / 8 * s;
  const p = entry(dev('1', 0, 9000, { 'ge-0/0/1': { in: 1000, out: 2000 } }));
  const c = LU.deviceIndex(snap(30, [dev('1', 30, 10800, { 'ge-0/0/1': { in: 1000 + inB, out: 2000 + inB / 2 } })])).get('1');
  const r = LU.portRate(p, c, 'ge-0/0/1');
  assert.equal(r.ok, true);
  assert.equal(Math.round(r.inPct), 10);
  assert.equal(Math.round(r.outPct), 5);
  assert.equal(r.seconds, 1800);
  // LAG: ae0 = two 10G members, one of them down: only the up member counts, capacity 10G.
  const lagRows = (m, x) => ({ ae0: { members: ['xe-0/1/0', 'xe-0/1/1'], speed: '20Gbps' }, 'xe-0/1/0': { in: x, out: x, bundle: 'ae0', speed: '10Gbps' }, 'xe-0/1/1': { in: x * 2, out: x * 2, bundle: 'ae0', speed: '10Gbps', link: m } });
  const lp = entry(dev('2', 0, 9000, lagRows('Up', 0)));
  const step = 10 * GB / 8 * s * 0.2;   // 20 % of one member
  const lc = LU.deviceIndex(snap(30, [dev('2', 30, 10800, lagRows('Up', step))])).get('2');
  const both = LU.portRate(lp, lc, 'ae0');
  assert.equal(both.members, 2);
  assert.equal(both.capacityBps, 20 * GB);
  assert.equal(Math.round(both.inPct), 30, 'member sum: 20 % + 40 % of 10G over 20G');
  const lcDown = LU.deviceIndex(snap(30, [dev('2', 30, 10800, lagRows('Down', step))])).get('2');
  const one = LU.portRate(lp, lcDown, 'ae0');
  assert.equal(one.members, 1);
  assert.equal(one.capacityBps, 10 * GB);
  assert.equal(Math.round(one.inPct), 20);
  // A down port, and two captures closer than 30 s, give no figure.
  const down = LU.deviceIndex(snap(30, [dev('1', 30, 10800, { 'ge-0/0/1': { in: 5, out: 5, link: 'Down' } })])).get('1');
  assert.equal(LU.portRate(p, down, 'ge-0/0/1').reason, 'down');
  const close = LU.deviceIndex(snap(0.2, [dev('1', 0.2, 9012, { 'ge-0/0/1': { in: 5000, out: 5000 } })])).get('1');
  assert.equal(LU.portRate(p, close, 'ge-0/0/1').reason, 'same-capture');
  // Rebooted in between: skipped, never a negative or huge number.
  const rebooted = LU.deviceIndex(snap(30, [dev('1', 30, 200, { 'ge-0/0/1': { in: 10, out: 10 } })])).get('1');
  assert.equal(LU.portRate(p, rebooted, 'ge-0/0/1').reason, 'reset');
  // Counter wrapped (32-bit) with a known, steady uptime: counted.
  const pw = entry(dev('1', 0, 9000, { 'ge-0/0/1': { in: LU.TWO32 - 1000, out: 0 } }));
  const cw = LU.deviceIndex(snap(30, [dev('1', 30, 10800, { 'ge-0/0/1': { in: 1e9, out: 0 } })])).get('1');
  const w = LU.portRate(pw, cw, 'ge-0/0/1');
  assert.equal(w.ok, true);
  assert.equal(w.wrapped, true);
});

test('linkUtilization: the two newest crawls with counters, quick checks left out, missing data says why', () => {
  const rows = (x) => ({ 'ge-0/0/1': { in: x, out: x } });
  const crawls = [snap(0, [dev('1', 0, 9000, rows(0))]), snap(31, [dev('1', 31, 10860, rows(0.05 * GB / 8 * 1860))])];
  const quick = snap(40, [dev('1', 40, 11400, {})], true);
  const list = LU.crawlsUpTo(crawls.concat([quick]), quick);
  assert.deepEqual(list.map(s => s.sourceFile), ['s31', 's0'], 'newest first, no quick check');
  const info = { a: '1', aPorts: ['ge-0/0/1'], b: '9', bPorts: ['ge-0/0/9'], state: 'up' };
  const u = LU.linkUtilization(info, list);
  assert.equal(u.ok, true);
  assert.equal(u.end, '1');
  assert.equal(u.minutes, 31);
  assert.equal(LU.utilText(u), 'avg 5% in / 5% out over the last 31 min');
  // A crawl in between without counters for that port is skipped: the pair is the two that have them.
  const gap = snap(20, [dev('1', 20, 10200, { 'ge-0/0/1': {} })]);
  const u2 = LU.linkUtilization(info, LU.crawlsUpTo(crawls.concat([gap]), crawls[1]));
  assert.equal(u2.ok, true);
  assert.equal(u2.minutes, 31);
  // Only one crawl, a down link, and no counters at all.
  assert.equal(LU.linkUtilization(info, [crawls[1]]).reason, 'one-crawl');
  assert.equal(LU.linkUtilization(Object.assign({}, info, { state: 'down' }), list).reason, 'down');
  const bare = [snap(0, [dev('1', 0, 9000, { 'ge-0/0/1': {} })]), snap(31, [dev('1', 31, 10860, { 'ge-0/0/1': {} })])];
  assert.equal(LU.linkUtilization(info, LU.crawlsUpTo(bare, bare[1])).reason, 'no-counters');
  assert.equal(LU.reasonText('no-counters'), 'No interface counters in two crawls for this port');
  // Crawls after the snapshot on screen are not used.
  assert.deepEqual(LU.crawlsUpTo(crawls, crawls[0]).map(s => s.sourceFile), ['s0']);
});

test('combine: links drawn as one line add up, turned to the direction of the first end', () => {
  const u1 = { ok: true, end: 'a', inBps: 100, outBps: 50, capacityBps: 1000, seconds: 1800, minutes: 30 };
  const u2 = { ok: true, end: 'b', inBps: 20, outBps: 80, capacityBps: 1000, seconds: 1860, minutes: 31 };
  const c = LU.combine([u1, u2, { ok: false, reason: 'no-counters' }], ['a']);
  assert.equal(c.links, 2);
  assert.equal(c.inBps, 180);   // 100 + u2's out (seen from a)
  assert.equal(c.outBps, 70);
  assert.equal(c.inPct, 9);
  assert.equal(c.minutes, 31);
  assert.equal(LU.combine([{ ok: false, reason: 'down' }], ['a']).reason, 'down');
});

test('error growth: CRC, input and FCS deltas per port, worst first, restarted ports skipped', () => {
  const rows = (crc, input, fcs, extra) => Object.assign({ 'ge-0/0/1': { in: 0, out: 0, crc, input, fcs }, 'ge-0/0/2': { in: 0, out: 0, crc: 5, input: 5, fcs: 1 } }, extra || {});
  const crawls = [snap(0, [dev('1', 0, 9000, rows(100, 100, 80))]), snap(30, [dev('1', 30, 10800, rows(400, 380, 300))])];
  const g = LU.errorGrowth(LU.crawlsUpTo(crawls, crawls[1]), '1');
  assert.equal(g.ok, true);
  assert.equal(g.total, 300 + 280 + 220);
  assert.deepEqual(g.ports.map(p => [p.port, p.crc, p.input, p.fcs]), [['ge-0/0/1', 300, 280, 220]], 'a port that did not grow is left out');
  // A reboot in between: no growth claimed.
  const reb = [crawls[0], snap(30, [dev('1', 30, 100, rows(4, 4, 1))])];
  const r = LU.errorGrowth(LU.crawlsUpTo(reb, reb[1]), '1');
  assert.equal(r.total, 0);
  assert.equal(r.skipped, 2);
  assert.equal(LU.errorGrowth([crawls[1]], '1').reason, 'one-crawl');
});

test('encodings: colour ramp ends, flow speed grows with load, durations read naturally', () => {
  assert.notEqual(LU.utilColor(0), LU.utilColor(100));
  assert.match(LU.utilColor(50), /^#[0-9a-f]{6}$|^rgb/);
  assert.ok(LU.flowSpeed(90) > LU.flowSpeed(10));
  assert.equal(LU.flowSpeed(-5), LU.flowSpeed(0));
  assert.equal(LU.minutesText(31), '31 min');
  assert.equal(LU.minutesText(1440), '24 h');
  assert.equal(LU.utilText({ ok: true, inPct: 0.4, outPct: 12.4, minutes: 31 }), 'avg <1% in / 12% out over the last 31 min');
  assert.equal(LU.utilText({ ok: false }), '');
});

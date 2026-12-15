import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

// device-marker.js is the one device marker both views draw: the Diagram through drawMarker (canvas),
// the Map through markerHtml (DOM). One model and one layout feed both painters.
const require = createRequire(import.meta.url);
const DM = require('../device-marker.js');

const member = (FPC, Role, extra) => Object.assign({ FPC: String(FPC), Role, Status: 'Prsnt', Model: 'EX4300-48P' }, extra);
const single = () => DM.deviceEntry({ ip: '10.0.0.1', meta: { scanned: true, isStack: false, hostname: 'acc-sw1.corp.example', scanStatus: 'Ok' },
  device: { StackMembers: [member(0, 'Master')] } });
const vc = () => DM.deviceEntry({ ip: '10.0.0.2', meta: { scanned: true, isStack: true, hostname: 'core-vc', scanStatus: 'Ok' },
  // Out of order on purpose: the marker stacks members by FPC, top to bottom.
  device: { StackMembers: [member(2, 'Linecard'), member(0, 'Master'), member(3, 'Linecard', { Status: 'NotPrsnt' }), member(1, 'Backup')] } });
const unscanned = () => DM.deviceEntry({ ip: '10.0.0.3', meta: { scanned: false, hostname: 'ap-17', description: 'Juniper Mist AP' } });
const other = () => DM.deviceEntry({ ip: '10.0.0.4', meta: { scanned: false, hostname: 'fw1', description: 'Fortinet FortiGate 100F' } });
const build = (...entries) => { const model = DM.markerModel(entries); return { model, lay: DM.layout(model) }; };

test('a single switch is one unit with no role tag; its name is the short hostname and its sub-line the IP', () => {
  const e = single();
  assert.equal(e.kind, 'switch');
  assert.equal(e.name, 'acc-sw1');
  assert.equal(e.sub, '10.0.0.1');
  assert.equal(e.units.length, 1);
  assert.equal(e.units[0].member, 0);
  assert.equal(e.units[0].role, '', 'a lone switch is not tagged M');
  assert.equal(e.health, 'ok');
});

test('a virtual chassis stacks one unit per member in FPC order, tagging only master and backup', () => {
  const e = vc();
  assert.equal(e.kind, 'stack');
  assert.deepEqual(e.units.map(u => u.member), [0, 1, 2, 3]);
  assert.deepEqual(e.units.map(u => u.role), ['M', 'B', '', '']);
  assert.deepEqual(e.units.map(u => u.state), ['present', 'present', 'present', 'absent']);
  assert.equal(DM.ledColor(e.units[3]), DM.COLORS.ledAbsent);
  assert.equal(DM.ledColor(e.units[0]), DM.COLORS.ledOn);
});

test('unscanned and other-vendor neighbours are one ghost unit; the vendor joins the sub-line', () => {
  const u = unscanned(), o = other();
  assert.equal(u.kind, 'unscanned');
  assert.equal(o.kind, 'other');
  assert.equal(o.sub, 'Fortinet · 10.0.0.4');
  assert.equal(u.sub, 'Juniper · 10.0.0.3');
  for (const e of [u, o]) { assert.equal(e.units.length, 1); assert.equal(e.units[0].member, null); }
  const { model } = build(u, o);
  assert.equal(model.ghost, true, 'a rack of ghosts is drawn dashed');
  assert.equal(build(u, single()).model.ghost, false);
  assert.match(DM.markerHtml(build(o).model, build(o).lay), /class="dm dm-dashed dm-ghost"/);
  assert.match(DM.markerHtml(build(o).model, build(o).lay), /dm-ring-glyph/);
  assert.match(DM.markerHtml(build(u).model, build(u).lay), /<span class="dm-glyph">\?<\/span>/);
});

test('a collapsed group is the same cabinet in amber with a "+N" unit', () => {
  const g = DM.clusterEntry('cluster-1', 14);
  const { model, lay } = build(g);
  assert.equal(model.cluster, true);
  assert.equal(model.kind, 'cluster');
  assert.equal(g.units[0].glyph, '+14');
  assert.equal(lay.w, DM.GEOM.W);
  assert.match(DM.markerHtml(model, lay), /class="dm dm-dashed dm-cluster"[\s\S]*<span class="dm-glyph">\+14<\/span>/);
  assert.equal(DM.blockColor(model, true), DM.COLORS.cluster);
});

test('health ranks errors over failed, partial, warnings and ok; a shared rack shows its worst', () => {
  const meta = (scanStatus) => ({ scanned: true, hostname: 'x', scanStatus });
  const lvl = (m, d) => DM.healthLevel(m, d);
  assert.equal(lvl(meta('Ok'), { errors: ['e'], warnings: 3 }), 'error');
  assert.equal(lvl(meta('Failed'), { errors: [], warnings: 3 }), 'failed');
  assert.equal(lvl(meta('Partial'), { errors: [], warnings: 3 }), 'partial');
  assert.equal(lvl(meta('Ok'), { errors: [], warnings: 1 }), 'warn');
  assert.equal(lvl(meta('Ok'), { errors: [], warnings: 0 }), 'ok');
  assert.equal(lvl({ scanned: false, reachable: false }, null), 'unreachable');
  assert.equal(lvl(null, null), 'unknown');
  const sev = ['error', 'failed', 'partial', 'warn', 'ok'].map(h => DM.HEALTH[h].severity);
  assert.deepEqual([...sev].sort((a, b) => b - a), sev, 'severity is strictly ordered');
  const bad = DM.deviceEntry({ ip: '10.0.0.9', meta: meta('Ok'), device: { StackMembers: [member(0)] }, diag: { errors: ['A', 'B'], warnings: 0 } });
  assert.equal(bad.errorCount, 2);
  assert.equal(build(single(), bad).model.health, 'error');
});

test('layout: units grow the marker; co-located devices share one cabinet with a divider', () => {
  const G = DM.GEOM;
  const one = build(single()).lay;
  assert.equal(one.w, 92);
  assert.equal(one.h, 2 * G.CAP + DM.unitHeight(1));
  const four = build(vc()).lay;
  assert.equal(four.h, 2 * G.CAP + 4 * DM.unitHeight(4) + 3 * G.GAP);
  assert.ok(DM.unitHeight(5) < DM.unitHeight(4) && DM.unitHeight(8) < DM.unitHeight(6), 'big stacks get thinner units');
  const rack = build(vc(), single()).lay;
  assert.equal(rack.devices.length, 2);
  assert.equal(rack.dividers.length, 1);
  assert.equal(rack.h, four.h + G.DIVIDER + DM.unitHeight(1));
  assert.ok(rack.dividers[0] > rack.devices[0].y + rack.devices[0].h && rack.dividers[0] < rack.devices[1].y);
  // The lone device's ring goes round the cabinet; a rack member's round its own block only.
  assert.equal(one.devices[0].ring.h, one.h + 2 * G.RING);
  assert.ok(rack.devices[1].ring.h < rack.h);
  // A huge stack is capped so the marker stays a marker.
  const big = DM.deviceEntry({ ip: '1', meta: { scanned: true, isStack: true }, device: { StackMembers: Array.from({ length: 14 }, (_, i) => member(i)) } });
  assert.equal(build(big).lay.devices[0].units.length, G.MAX_UNITS);
});

test('the markers are bigger than the old ones', () => {
  // The old diagram card was 38 px tall with a 13 px stack glyph; the old map rack unit 11 px tall.
  assert.ok(DM.GEOM.W >= 90);
  assert.ok(DM.unitHeight(1) >= 15 && DM.unitHeight(4) >= 15);
  assert.ok(DM.markerScale('diagram', 1).k > 1, 'the diagram draws it above 1:1 at 100%');
});

test('markerScale: icons scale with zoom inside clamps and are never hidden', () => {
  const S = DM.SCALE;
  let lastK = 0;
  for (const s of [0.02, 0.05, 0.1, 0.2, 0.4, 0.8, 1.2, 3, 10]) {
    const sc = DM.markerScale('diagram', s);
    assert.ok(sc.k * DM.GEOM.W >= S.diagram.blockMinPx - 1e-9, `visible at ${s}`);
    assert.ok(sc.k <= S.diagram.max);
    assert.ok(sc.k >= lastK - 1e-9, 'monotone in zoom');
    lastK = sc.k;
  }
  assert.equal(DM.markerScale('diagram', 0.05).lod, 'block', 'the diagram overview may use block mode');
  assert.equal(DM.markerScale('diagram', 0.5).lod, 'compact');
  assert.equal(DM.markerScale('diagram', 1).lod, 'full');
  // The map never blocks: its compact mode is the same marker at a smaller clamp.
  for (let z = 3; z <= 21; z++) {
    const sc = DM.markerScale('map', z);
    assert.notEqual(sc.lod, 'block');
    assert.ok(sc.k >= S.map.min && sc.k <= S.map.max);
  }
  assert.equal(DM.markerScale('map', 20).lod, 'full');
  assert.equal(DM.markerScale('map', 14).lod, 'compact');
  assert.equal(DM.markerScale('map', 14, { detail: 'full' }).lod, 'full');
  assert.equal(DM.markerScale('map', 20, { detail: 'compact' }).lod, 'compact');
});

// Both painters place the same rectangles: the canvas units are drawn at the layout's rects, the DOM
// units are positioned at them (relative to their device block).
test('canvas and DOM painters agree on every unit position', () => {
  const { model, lay } = build(vc(), single());
  const html = DM.markerHtml(model, lay, {});
  const domUnits = [...html.matchAll(/class="dm-unit[^"]*" data-ip="([^"]+)"[^>]*style="left:([\d.]+)px;top:([\d.-]+)px;width:([\d.]+)px;height:([\d.]+)px/g)]
    .map(m => ({ ip: m[1], x: +m[2], y: +m[3], w: +m[4], h: +m[5] }));
  const blocks = [...html.matchAll(/class="dm-dev[^"]*" data-ip="([^"]+)" style="top:([\d.-]+)px/g)].map(m => ({ ip: m[1], top: +m[2] }));
  const calls = [];
  const ctx = new Proxy({}, { get: (t, k) => (k in t ? t[k] : (...a) => calls.push({ fn: k, a, fill: t.fillStyle })), set: (t, k, v) => { t[k] = v; return true; } });
  DM.drawMarker(ctx, 0, 0, model, lay, { k: 1, lod: 'full', scale: 1 });
  const unitRects = calls.filter(c => c.fn === 'fillRect' && (c.fill === DM.COLORS.unit || c.fill === DM.COLORS.absentUnit)).map(c => c.a);
  const expected = lay.devices.flatMap(d => d.units.map(r => ({ ip: d.entry.ip, ...r })));
  assert.equal(domUnits.length, expected.length);
  assert.equal(unitRects.length, expected.length);
  expected.forEach((r, i) => {
    const top = blocks.find(b => b.ip === r.ip).top;
    assert.ok(Math.abs(domUnits[i].x - r.x) < 0.01 && Math.abs(domUnits[i].y + top - r.y) < 0.01, `DOM unit ${i}`);
    assert.ok(Math.abs(domUnits[i].w - r.w) < 0.01 && Math.abs(domUnits[i].h - r.h) < 0.01);
    assert.deepEqual(unitRects[i], [r.x, r.y, r.w, r.h], `canvas unit ${i}`);
  });
  // The DOM painter's look comes from the same constants.
  const css = DM.css();
  assert.ok(css.includes(DM.COLORS.chassis) && css.includes(DM.COLORS.unit) && css.includes(DM.COLORS.selected));
});

test('the DOM marker shows M/B tags, LEDs, health stripe and the error count; health off hides them', () => {
  const bad = DM.deviceEntry({ ip: '10.0.0.2', meta: { scanned: true, isStack: true, hostname: 'core-vc', scanStatus: 'Ok' },
    device: { StackMembers: [member(0, 'Master'), member(1, 'Backup')] }, diag: { errors: ['A', 'B', 'C'], warnings: 0 } });
  const { model, lay } = build(bad);
  const on = DM.markerHtml(model, lay, { selectedIps: new Set(['10.0.0.2']) });
  assert.match(on, /<span class="dm-role">M<\/span>/);
  assert.match(on, /<span class="dm-role">B<\/span>/);
  assert.equal((on.match(/class="dm-led"/g) || []).length, 2);
  assert.match(on, /class="dm-dev selected dm-err"/);
  assert.match(on, /class="dm-ring"/);
  assert.match(on, /class="dm-stripe"[^>]*background:#/);
  assert.match(on, /class="dm-dot[^"]*"[^>]*>3<\/span>/);
  const off = DM.markerHtml(model, lay, { health: false });
  assert.doesNotMatch(off, /dm-stripe|dm-dot|dm-err/);
});

test('every device-supplied string in the DOM marker is escaped', () => {
  const XSS = '<img src=x onerror=alert(1)>';
  const e = DM.deviceEntry({ ip: '10.0.0.66', meta: { scanned: true, hostname: XSS, scanStatus: 'Ok' },
    device: { StackMembers: [member(0, '"><script>', { Model: XSS })] } });
  const { model, lay } = build(e);
  const html = DM.markerHtml(model, lay);
  assert.doesNotMatch(html, /<img|<script/);
  assert.match(html, /title="&lt;img src=x onerror=alert\(1\)&gt; \(10\.0\.0\.66\)/);
  assert.equal(DM.esc('<>&"\''), '&lt;&gt;&amp;&quot;&#39;');
});

test('label variants go name + IP, then name, then a short name; a rack lists its devices', () => {
  const v = DM.labelVariants(build(single()).model);
  assert.deepEqual(v.map(l => l.map(x => x.text)), [['acc-sw1', '10.0.0.1'], ['acc-sw1']], 'a short name needs no shorter form');
  assert.equal(v[0][1].kind, 'sub');
  const long = DM.deviceEntry({ ip: '10.0.0.8', meta: { scanned: true, hostname: 'bldg4-flr2-idf-access-07' }, device: { StackMembers: [member(0)] } });
  assert.deepEqual(DM.labelVariants(build(long).model).map(l => l.map(x => x.text)),
    [['bldg4-flr2-idf-…ess-07', '10.0.0.8'], ['bldg4-flr2-idf-…ess-07'], ['bld…ss-07']], 'every form keeps the unit number');
  assert.equal(DM.truncateName('a-very-long-switch-name'), 'a-v…-name');
  assert.equal(DM.truncateName('short'), 'short');
  const r = DM.labelVariants(build(vc(), single(), unscanned(), other()).model);
  assert.deepEqual(r[0].map(l => l.text), ['core-vc', 'acc-sw1', '+2 more'], 'at most three lines');
  assert.equal(r[1][0].text, 'core-vc +3');
  assert.ok(r[2][0].text.endsWith(' +3'));
  assert.equal(DM.labelVariants(build(unscanned()).model)[0][0].kind, 'ghost');
  assert.equal(DM.labelVariants(build(DM.clusterEntry('c', 5)).model)[0][0].kind, 'cluster');
});

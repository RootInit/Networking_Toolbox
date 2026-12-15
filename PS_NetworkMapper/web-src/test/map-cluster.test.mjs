import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

// map-cluster.js: grouping nearby racks on the Map into one bubble per zoom, the fan-out at the last
// zoom, what a bubble says (health, name prefix, label), and the link bundles between bubbles.
const require = createRequire(import.meta.url);
const C = require('../map-cluster.js');
const DM = require('../device-marker.js');
const LD = require('../label-declutter.js');
const TL = require('../topology-layers.js');
const TS = require('../topology-style.js');

// A seeded PRNG, so the "random" fleets are the same on every run.
function rng(seed) {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
}
function fleet(n, seed, spread = 1500) {
  const r = rng(seed);
  return Array.from({ length: n }, (_, i) => ({
    id: 'r' + i, name: 'sw' + String(i).padStart(3, '0'),
    x: r() * spread, y: r() * spread * 0.6, w: 92 * 0.6, h: (20 + r() * 50) * 0.6,
    priority: Math.floor(r() * 4) * 1e5 + Math.floor(r() * 100) * 100,
  }));
}
const shuffle = (arr, seed) => { const r = rng(seed); const a = arr.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
const strip = res => res.groups.map(g => ({ id: g.id, members: g.members, x: +g.x.toFixed(6), y: +g.y.toFixed(6) }));

// ---- clustering ----

test('clustering is deterministic: the same racks in any order give the same groups', () => {
  const items = fleet(200, 7);
  const a = strip(C.cluster(items, { k: 0.6 }));
  for (const seed of [1, 2, 3]) assert.deepEqual(strip(C.cluster(shuffle(items, seed), { k: 0.6 })), a);
  assert.deepEqual(strip(C.cluster(items, { k: 0.6 })), a, 'and again on a second call');
  // The input objects come back untouched.
  assert.ok(items.every(it => !('_r' in it)));
});

test('no two output boxes overlap or come within the gap', () => {
  for (const [n, seed, spread] of [[50, 1, 400], [200, 2, 1500], [350, 3, 2500], [350, 4, 600]]) {
    const res = C.cluster(fleet(n, seed, spread), { k: 0.6 });
    const g = res.groups;
    for (let i = 0; i < g.length; i++) for (let j = i + 1; j < g.length; j++) {
      assert.ok(!C.touch(g[i], g[j], C.GAP), `${g[i].id} and ${g[j].id} touch (n=${n}, seed=${seed})`);
    }
    // Every rack is in exactly one group.
    const all = g.flatMap(x => x.members).sort();
    assert.deepEqual(all, fleet(n, seed, spread).map(it => it.id).sort());
    assert.equal(res.groupOf.size, n);
  }
});

test('racks far enough apart stay on their own; touching racks share a bubble at their centroid', () => {
  const box = { w: 50, h: 20 };
  const res = C.cluster([
    { id: 'a', x: 0, y: 0, ...box, priority: 2 },
    { id: 'b', x: 40, y: 5, ...box, priority: 1 },          // overlaps a
    { id: 'c', x: 1000, y: 1000, ...box, priority: 0 },     // alone
    { id: 'd', x: 1000 + 50 + C.GAP + 1, y: 1000, ...box }, // just beyond the gap from c
  ], { k: 1 });
  const byId = new Map(res.groups.map(g => [g.id, g]));
  assert.deepEqual(byId.get('cl:a').members, ['a', 'b']);
  assert.equal(byId.get('cl:a').x, 20);
  assert.equal(byId.get('cl:a').y, 2.5);
  assert.deepEqual(C.bubbleBox(1), { w: byId.get('cl:a').w, h: byId.get('cl:a').h }, 'a bubble has the bubble marker\'s box');
  assert.deepEqual(byId.get('c').members, ['c']);
  assert.deepEqual(byId.get('d').members, ['d']);
  assert.equal(res.groupOf.get('b'), 'cl:a');
});

test('the most important rack seeds its group, in the label placer\'s order', () => {
  // Priority comes from LabelDeclutter.labelPriority: a selected access switch outranks a core
  // switch with errors, which outranks a warning, which outranks a healthy one.
  const P = (info) => LD.labelPriority({ maxDegree: 4, ...info });
  const items = [
    { id: 'ok', name: 'a-ok', x: 0, y: 0, w: 40, h: 20, priority: P({ health: 'ok', role: 2 }) },
    { id: 'warn', name: 'b-warn', x: 10, y: 0, w: 40, h: 20, priority: P({ health: 'warn', role: 2 }) },
    { id: 'err', name: 'c-err', x: 20, y: 0, w: 40, h: 20, priority: P({ health: 'error', role: 0 }) },
    { id: 'sel', name: 'd-sel', x: 30, y: 0, w: 40, h: 20, priority: P({ selected: true, health: 'ok', role: 2 }) },
  ];
  const res = C.cluster(items, { k: 1 });
  assert.equal(res.groups.length, 1);
  assert.equal(res.groups[0].seed, 'sel');
  assert.equal(res.groups[0].id, 'cl:sel');
  assert.deepEqual(res.groups[0].members, ['sel', 'err', 'warn', 'ok'], 'members in rank order');
  // Ties break by name, then id - never by input order.
  const tie = [{ id: 'z', name: 'b', x: 0, y: 0, w: 40, h: 20 }, { id: 'y', name: 'a', x: 5, y: 0, w: 40, h: 20 }];
  assert.equal(C.cluster(tie).groups[0].seed, 'y');
  assert.equal(C.cluster(tie.slice().reverse()).groups[0].seed, 'y');
});

test('groups whose bubbles would touch are merged into the more important one', () => {
  // a+b and c+d are two pairs whose own boxes do not touch each other, but whose bubbles would.
  const box = { w: 30, h: 10 };
  const res = C.cluster([
    { id: 'a', x: 0, y: 0, ...box, priority: 1 }, { id: 'b', x: 25, y: 0, ...box },
    { id: 'c', x: 0, y: 60, ...box, priority: 5 }, { id: 'd', x: 25, y: 60, ...box },
  ], { k: 1 });
  assert.equal(res.groups.length, 1);
  assert.equal(res.groups[0].seed, 'c');
  assert.deepEqual(res.groups[0].members, ['c', 'a', 'b', 'd']);
});

test('a pinned rack (being dragged) is never grouped', () => {
  const box = { w: 50, h: 20 };
  const res = C.cluster([
    { id: 'a', x: 0, y: 0, ...box, priority: 1 }, { id: 'b', x: 10, y: 0, ...box, pinned: true }, { id: 'c', x: 20, y: 0, ...box },
  ], { k: 1 });
  assert.deepEqual(res.groups.map(g => g.members).sort(), [['a', 'c'], ['b']]);
});

test('clustering 350 racks takes well under the 10 ms budget', () => {
  const items = fleet(350, 9, 1200);
  C.cluster(items, { k: 0.6 });
  const t0 = performance.now();
  for (let i = 0; i < 10; i++) C.cluster(items, { k: 0.6 });
  const ms = (performance.now() - t0) / 10;
  assert.ok(ms < 10, `${ms.toFixed(2)} ms`);
});

// ---- the fan-out at the last zoom ----

test('spiderfy fans members out on one circle round the centre, without any two touching', () => {
  for (const n of [2, 3, 5, 8, 13]) {
    const members = Array.from({ length: n }, (_, i) => ({ id: 'm' + i, x: Math.cos(i) * 3, y: Math.sin(i) * 3, w: 115, h: 20 + (i % 4) * 15 }));
    const c = { x: 0, y: 0 };
    const pos = C.spiderfy(members, c);
    assert.equal(pos.size, n);
    const pts = members.map(m => ({ ...m, ...pos.get(m.id) }));
    const radii = pts.map(p => Math.hypot(p.x - c.x, p.y - c.y));
    for (const r of radii) assert.ok(Math.abs(r - radii[0]) < 1e-6, 'one circle');
    for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) assert.ok(!C.touch(pts[i], pts[j], C.GAP), `n=${n}: ${pts[i].id}/${pts[j].id}`);
  }
});

test('spiderfy keeps the members\' compass order and is deterministic', () => {
  const members = [
    { id: 'east', x: 2, y: 0, w: 90, h: 30 }, { id: 'south', x: 0, y: 2, w: 90, h: 30 },
    { id: 'west', x: -2, y: 0, w: 90, h: 30 }, { id: 'north', x: 0, y: -2, w: 90, h: 30 },
  ];
  const pos = C.spiderfy(members, { x: 0, y: 0 });
  // Each member is fanned out in the direction it really lies.
  assert.ok(pos.get('east').x > 0 && Math.abs(pos.get('east').y) < 1e-6);
  assert.ok(pos.get('west').x < 0);
  assert.ok(pos.get('south').y > 0);
  assert.ok(pos.get('north').y < 0);
  assert.deepEqual([...C.spiderfy(members.slice().reverse(), { x: 0, y: 0 })], [...pos]);
  // One member, or racks at the exact same spot, still get a layout.
  assert.deepEqual(C.spiderfy([{ id: 'a', x: 5, y: 6, w: 9, h: 9 }], { x: 0, y: 0 }).get('a'), { x: 5, y: 6 });
  const same = C.spiderfy([{ id: 'a', x: 0, y: 0, w: 90, h: 30 }, { id: 'b', x: 0, y: 0, w: 90, h: 30 }], { x: 0, y: 0 });
  assert.ok(!C.touch({ ...same.get('a'), w: 90, h: 30 }, { ...same.get('b'), w: 90, h: 30 }, C.GAP));
});

test('the last-zoom layout: overlapping racks fan out, and no two drawn racks touch, fans included', () => {
  // Dense closets: groups of racks a pixel or two apart, some groups close enough that their fans meet.
  const r = rng(5);
  const items = [];
  for (let g = 0; g < 12; g++) {
    const cx = (g % 4) * 260 + r() * 40, cy = Math.floor(g / 4) * 260 + r() * 40;
    const n = 1 + Math.floor(r() * 6);
    for (let i = 0; i < n; i++) items.push({ id: `g${g}r${i}`, name: `g${g}r${i}`, x: cx + r() * 4, y: cy + r() * 4, w: 115, h: 20 + Math.floor(r() * 4) * 15, priority: Math.floor(r() * 9) });
  }
  const lay = C.fanLayout(items, { k: 1.25 });
  assert.equal(lay.pos.size, items.length);
  const drawn = items.map(it => ({ ...it, ...lay.pos.get(it.id) }));
  for (let i = 0; i < drawn.length; i++) for (let j = i + 1; j < drawn.length; j++) {
    assert.ok(!C.touch(drawn[i], drawn[j], C.GAP), `${drawn[i].id} touches ${drawn[j].id}`);
  }
  // A rack fanned out records the centre its leader line goes back towards; a lone one stays put.
  for (const it of items) {
    const f = lay.fanned.get(it.id);
    if (f) assert.ok(Math.hypot(f.x - f.cx, f.y - f.cy) > 0);
    else assert.deepEqual(lay.pos.get(it.id), { x: it.x, y: it.y });
  }
  assert.ok(lay.fanned.size > 0);
  assert.deepEqual([...C.fanLayout(shuffle(items, 3), { k: 1.25 }).pos].sort(), [...lay.pos].sort(), 'deterministic');
});

// ---- what a bubble says ----

const entry = (ip, hostname, health) => ({ ip, hostname, name: DM.shortName(hostname, ip), health, kind: 'switch', units: [{}] });

test('health summary: the worst level, and a breakdown most severe first', () => {
  const s = C.healthSummary([
    entry('1', 'a', 'ok'), entry('2', 'b', 'warn'), entry('3', 'c', 'error'), entry('4', 'd', 'ok'),
    entry('5', 'e', 'error'), entry('6', 'f', 'warn'), entry('7', 'g', 'warn'), entry('8', 'h', 'ok'),
  ]);
  assert.equal(s.worst, 'error');
  assert.deepEqual(s.counts, { ok: 3, warn: 3, error: 2 });
  assert.equal(s.text, '2 errors, 3 warnings, 3 OK');
  assert.equal(C.healthSummary([entry('1', 'a', 'ok')]).text, '1 OK');
  assert.equal(C.healthSummary([entry('1', 'a', 'partial'), entry('2', 'b', 'warn')]).worst, 'partial');
  assert.equal(C.healthSummary([entry('1', 'a', 'failed'), entry('2', 'b', 'error')]).text, '1 error, 1 scan failed');
  assert.equal(C.healthSummary([entry('1', 'a', 'bogus')]).worst, 'unknown');
});

test('label prefix: the common site prefix of the hostnames, cut at a separator', () => {
  assert.equal(C.commonPrefix(['uw-den-acc01.washington.edu', 'uw-den-acc02.washington.edu', 'UW-DEN-dist01']), 'uw-den-*');
  assert.equal(C.commonPrefix(['uw-den-acc01', 'uw-denny-acc02']), 'uw-*', 'never cut inside a word');
  assert.equal(C.commonPrefix(['uw-den-acc01', 'uw-denny-acc02'], { fleetPrefix: 'uw-' }), '', 'the organisation prefix names no site');
  assert.equal(C.commonPrefix(['uw-den-acc01', 'uw-den-acc02'], { fleetPrefix: 'uw-' }), 'uw-den-*');
  assert.equal(C.commonPrefix(['core1', 'core2']), '', 'no separator, no prefix');
  assert.equal(C.commonPrefix(['a-1', 'a-2']), '', 'too short to name anything');
  assert.equal(C.commonPrefix(['uw-den-acc01', '10.0.0.1']), '', 'an unnamed member means no common name');
  assert.equal(C.commonPrefix(['uw-den-acc01', 'Unknown']), '');
  assert.equal(C.rawPrefix(['uw-a-1.x.edu', 'uw-b-2.x.edu']), 'uw-');
  // The fleet's own prefix: what 90% of named devices share, so one odd name does not hide it.
  const names = Array.from({ length: 19 }, (_, i) => `uw-b${i}-acc01.x.edu`).concat(['<img src=x>', '10.0.0.9']);
  assert.equal(C.fleetPrefix(names), 'uw-');
  assert.equal(C.fleetPrefix(['uw-a-1', 'ab-b-2']), '');
  assert.equal(C.fleetPrefix([]), '');
});

test('label variants: prefix and count, then shorter; "N switches" with no prefix', () => {
  assert.deepEqual(C.labelVariants('uw-den-*', 12), [
    [{ text: 'uw-den-*', kind: 'cluster' }, { text: '12 switches', kind: 'sub' }],
    [{ text: 'uw-den-* (12)', kind: 'cluster' }],
    [{ text: '12 switches', kind: 'cluster' }],
  ]);
  assert.deepEqual(C.labelVariants('', 3)[0], [{ text: '3 switches', kind: 'cluster' }]);
  const m = C.bubbleModel([entry('1', 'uw-den-a1', 'ok'), entry('2', 'uw-den-a2', 'warn')]);
  assert.equal(m.prefix, 'uw-den-*');
  assert.equal(m.count, 2);
  assert.equal(m.summary.worst, 'warn');
  assert.equal(m.variants[0][0].text, 'uw-den-*');
});

test('the bubble is cabinets with a count, health-striped, ringed when it holds the selection', () => {
  const m = C.bubbleModel([entry('10.0.0.1', 'uw-den-a1', 'ok'), entry('10.0.0.2', 'uw-den-a2', 'error'), entry('10.0.0.3', 'uw-den-a3', 'ok')]);
  const html = C.bubbleHtml(m, {});
  assert.match(html, /^<div class="dm dmc" style="width:102px;height:58px">/);
  assert.equal((html.match(/class="dmc-cab/g) || []).length, 3, 'two cabinets behind the front one');
  assert.equal((html.match(/class="dm-unit"/g) || []).length, 3, 'the front cabinet has rack units');
  assert.match(html, /class="dm-stripe"[^>]*background:#e5534b/, 'the worst health is the stripe');
  assert.match(html, /class="dm-dot"[^>]*border-color:#e5534b/);
  assert.match(html, /<span class="dmc-count">3<\/span>/);
  assert.doesNotMatch(html, /dm-ring/);
  assert.match(C.bubbleHtml(m, { selectedIps: new Set(['10.0.0.2']) }), /class="dm dmc selected"[\s\S]*class="dm-ring"/, 'a selected member rings the bubble');
  assert.doesNotMatch(C.bubbleHtml(m, { health: false }), /dm-stripe|dm-dot/, 'health marks follow the layer');
  assert.doesNotMatch(C.bubbleHtml(m, { dimmedIps: new Set(['10.0.0.1', '10.0.0.2']) }), /vlan-dimmed/, 'one member undimmed: not dimmed');
  assert.match(C.bubbleHtml(m, { dimmedIps: new Set(['10.0.0.1', '10.0.0.2', '10.0.0.3']) }), /class="dm dmc vlan-dimmed"/);
  assert.equal(C.BUBBLE.w * 0.5, C.bubbleBox(0.5).w);
});

test('bubble text is escaped: tooltip, aria label (set as text) and markup', () => {
  const evil = '<img src=x onerror=alert(1)>';
  const m = C.bubbleModel([entry('10.0.0.1', evil + '-a', 'error'), entry('10.0.0.2', evil + '-b', 'ok')]);
  assert.equal(m.prefix, evil + '-*');
  const tip = C.tooltipHtml(m);
  assert.doesNotMatch(tip, /<img/);
  assert.match(tip, /&lt;img src=x onerror=alert\(1\)&gt;-a/);
  assert.doesNotMatch(C.bubbleHtml(m, {}), /<img/);
  assert.match(C.ariaLabel(m), /^Group of 2 switches /);
});

test('the tooltip lists up to ten members, worst first, then "+N more"', () => {
  const devs = Array.from({ length: 13 }, (_, i) => entry('10.0.0.' + i, 'sw-x-' + String(i).padStart(2, '0'), i === 7 ? 'error' : 'ok'));
  const tip = C.tooltipHtml(C.bubbleModel(devs));
  const names = [...tip.matchAll(/<\/span>([^<]+)<\/li>/g)].map(m => m[1]);
  assert.equal(names.length, 10);
  assert.equal(names[0], 'sw-x-07', 'the member with errors leads');
  assert.match(tip, /<li class="dmc-tip-more">\+3 more<\/li>/);
  assert.match(tip, /1 error, 12 OK/);
  assert.match(tip, /13 switches/);
});

// ---- link bundles ----

const link = (from, to, ka, kb, kind, width = 2.2, extra = {}) => ({ from, to, ka, kb, base: { kind, width, color: TS.EDGE_COLORS[kind], dashes: kind === 'down' ? [3, 5] : false }, info: { members: 1, links: 1 }, vlan: null, ...extra });

test('links between two bubbles are one line: the worst state, the widest width, a count badge', () => {
  const displayOf = k => ({ r1: 'A', r2: 'A', r3: 'B', r4: 'B', r5: 'C' })[k];
  const out = C.aggregateLinks([
    link('1', '3', 'r1', 'r3', 'trunk', 4.2),
    link('2', '4', 'r2', 'r4', 'degraded', 2.2),
    link('1', '4', 'r1', 'r4', 'access', 2),
    link('1', '2', 'r1', 'r2', 'down'),          // inside bubble A: not drawn
    link('3', '5', 'r3', 'r5', 'trunk', 3.2),
  ], displayOf);
  assert.equal(out.length, 2);
  const ab = out.find(l => l.ka === 'A' && l.kb === 'B');
  assert.equal(ab.kind, 'degraded', 'degraded is worse than trunk');
  assert.equal(ab.base.color, TS.EDGE_COLORS.degraded);
  assert.equal(ab.base.width, 4.2, 'width: the widest link in the bundle');
  assert.equal(ab.count, 3);
  assert.equal(ab.badge, '3 links');
  assert.deepEqual(ab.pairs.sort(), [TS.pairKey('1', '3'), TS.pairKey('2', '4'), TS.pairKey('1', '4')].sort());
  const bc = out.find(l => l.ka === 'B' && l.kb === 'C');
  assert.equal(bc.count, 1);
  assert.equal(bc.badge, '', 'a single plain link has no badge');
  assert.equal(bc.info.members, 1, 'a lone link keeps its details');
});

test('bundle state order: down > blocked > degraded > trunk > unknown > access', () => {
  const order = ['access', 'unknown', 'trunk', 'degraded', 'blocked', 'down'];
  for (let i = 1; i < order.length; i++) {
    const out = C.aggregateLinks(order.slice(0, i + 1).map((k, j) => link('a' + j, 'b' + j, 'x', 'y', k)), k => k);
    assert.equal(out[0].kind, order[i]);
  }
  assert.ok(C.STATE_RANK.down > C.STATE_RANK.blocked && C.STATE_RANK.blocked > C.STATE_RANK.degraded && C.STATE_RANK.degraded > C.STATE_RANK.trunk);
});

test('hidden link kinds stay hidden inside a bundle', () => {
  const links = [link('1', '3', 'r1', 'r3', 'down'), link('2', '4', 'r2', 'r4', 'trunk', 5)];
  const displayOf = k => (k === 'r1' || k === 'r2') ? 'A' : 'B';
  const noDown = C.aggregateLinks(links, displayOf, kind => kind !== 'down');
  assert.equal(noDown.length, 1);
  assert.equal(noDown[0].kind, 'trunk');
  assert.equal(noDown[0].count, 1);
  assert.equal(C.aggregateLinks(links, displayOf, () => false).length, 0);
});

test('a bundle carries the VLAN if any of its links does, and draws problems over plain links', () => {
  const displayOf = k => k;
  const out = C.aggregateLinks([
    link('1', '2', 'a', 'b', 'down'), link('3', '4', 'c', 'd', 'trunk', 2, { vlan: true }), link('5', '6', 'e', 'f', 'access', 2, { vlan: false }),
    link('7', '8', 'e', 'f', 'access', 2, { vlan: true }),
  ], displayOf);
  // VLAN carriers draw last; among the rest, problems over plain links.
  assert.deepEqual(out.map(l => l.ka), ['a', 'e', 'c']);
  assert.equal(out[0].vlan, null, 'a down link not carrying the VLAN draws under the carriers');
  assert.equal(out.find(l => l.ka === 'e').vlan, true);
  assert.equal(out[out.length - 1].vlan, true);
});

// ---- the Layers toggle ----

test('"Group nearby racks" is a Map layer, on by default, and on for a state saved before it existed', () => {
  assert.ok(TL.MAP_LAYERS.some(l => l.id === 'map.group' && l.section === 'display'));
  assert.equal(TL.defaultState(TL.MAP_LAYERS).layers['map.group'], true);
  const mem = (raw) => ({ getItem: () => raw, setItem() {}, removeItem() {} });
  const old = JSON.stringify({ layers: { 'map.badges': false, 'link.trunk': true }, open: true, labelMode: 'all', rackDetail: 'full' });
  const st = TL.readState(mem(old), TL.MAP_KEY, TL.MAP_LAYERS);
  assert.equal(st.layers['map.group'], true, 'migrates to on');
  assert.equal(st.layers['map.badges'], false, 'and the rest of the saved state is kept');
  assert.equal(TL.readState(mem(JSON.stringify({ layers: { 'map.group': false } })), TL.MAP_KEY, TL.MAP_LAYERS).layers['map.group'], false, 'off is remembered');
  assert.equal(TL.readState(mem(JSON.stringify({ layers: { 'map.group': 'no' } })), TL.MAP_KEY, TL.MAP_LAYERS).layers['map.group'], true, 'a bad value falls back to on');
  assert.equal(TL.MAP_KEY, 'psnm.layers.map.v1');
});

// ---- map.js wiring ----

const mapSrc = fs.readFileSync(new URL('../map.js', import.meta.url), 'utf8');
const indexSrc = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');

test('the map regroups on zoomend, a re-render and grouping toggles - never on a pan', () => {
  assert.match(mapSrc, /leafletMap\.on\('zoomend', function \(\) \{[^}]*applyClusters\(\);/);
  for (const m of mapSrc.matchAll(/leafletMap\.on\('([^']+)'[^\n]*/g)) {
    if (/\b(move|moveend|movestart|drag|zoom)\b/.test(m[1].replace('zoomend', ''))) assert.doesNotMatch(m[0], /applyClusters/, m[0]);
  }
  const render = mapSrc.match(/window\.renderMapMarkers = function[\s\S]*?\n\};/)[0];
  assert.match(render, /applyClusters\(\);/);
  const layers = mapSrc.match(/window\.applyMapLayers = function[\s\S]*?\n\};/)[0];
  assert.match(layers, /id === 'map\.group' \|\| id === 'rackDetail' \|\| id\.indexOf\('link\.'\) === 0/);
  assert.match(mapSrc, /if \(!mapLayerOn\('map\.group'\)\)/);
  assert.match(mapSrc, /if \(z >= MAX_MAP_ZOOM\) \{[\s\S]*?MapCluster\.fanLayout\(items/, 'the last zoom fans out instead of grouping');
});

test('search reveal, the drawer and Edit position bring a rack out of its bubble first', () => {
  const reveal = mapSrc.match(/window\.revealDeviceOnMap = function[\s\S]*?\n\};/)[0];
  assert.match(reveal, /ungroupZoom\(rack\.key, Math\.max\(leafletMap\.getZoom\(\), REVEAL_MIN_ZOOM\)\)/);
  const sel = mapSrc.match(/window\.updateMapSelection = function[\s\S]*?\n\};/)[0];
  assert.match(sel, /revealIfGrouped\(next\);/);
  const arm = mapSrc.match(/function armMarkerForDrag\(ip\)[\s\S]*?\n\}/)[0];
  assert.ok(arm.indexOf('ungroupZoom(') !== -1 && arm.indexOf('ungroupZoom(') < arm.indexOf('detachIp: ip'), 'ungrouped before the detach');
  assert.match(mapSrc, /pinned: !!marker\._detached \|\| rack\.key === armedKey/, 'the dragged rack is never regrouped');
});

test('a bubble opens on click and on Enter, and its tooltip is the escaped member list', () => {
  assert.match(mapSrc, /bm\.on\('click', function \(\) \{ activateBubble\(bm\); \}\);/);
  assert.match(mapSrc, /ev\.key !== 'Enter'[\s\S]*?activateBubble\(bm\)/);
  assert.match(mapSrc, /bindTooltip\(function \(\) \{ return window\.MapCluster\.tooltipHtml\(/);
  assert.match(mapSrc, /getBoundsZoom\(bounds, false, L\.point\(/, 'zooms to fit its members');
});

test('the Map Layers panel has the grouping toggle, and the script loads before map.js', () => {
  assert.match(indexSrc, /<input type="checkbox" data-layer="map\.group">/);
  const at = f => indexSrc.indexOf(`<script src="${f}"></script>`);
  assert.ok(at('map-racks.js') > 0 && at('map-racks.js') < at('map-cluster.js') && at('map-cluster.js') < at('map.js'));
  assert.ok(at('topology-style.js') < at('map-cluster.js') && at('device-marker.js') < at('map-cluster.js'));
});

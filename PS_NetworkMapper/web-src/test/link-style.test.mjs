import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

// topology-style.js linkStyle is the one link style: diagram edges (vis-network, world units) and map
// polylines (Leaflet, screen pixels) both come from it.
const require = createRequire(import.meta.url);
const TS = require('../topology-style.js');
const TL = require('../topology-layers.js');

const info = (extra) => Object.assign({ aPorts: ['ge-0/0/1'], bPorts: ['ge-0/0/2'], links: 1, members: 1, speedMbps: 1000, mode: 'trunk', state: 'up', unscanned: false }, extra);
const LINKS = {
  trunk: info(), access: info({ mode: 'access' }), unknown: info({ mode: null }), blocked: info({ state: 'blocked' }),
  degraded: info({ state: 'degraded', members: 2, speedMbps: 20000 }), down: info({ state: 'down' }), unscanned: info({ unscanned: true }),
  lag10g: info({ members: 4, speedMbps: 40000 }),
};

test('each link kind has the same colour, dash and opacity on both surfaces, at every zoom', () => {
  for (const [name, i] of Object.entries(LINKS)) {
    const base = TS.edgeStyle(i);
    for (const k of [0.4, 0.8, 1, 1.25]) {
      for (const opts of [{}, { path: true }, { vlan: true }, { vlan: false }, { focus: true }, { focus: false }]) {
        const scale = 0.37;
        const d = TS.linkStyle(base, { surface: 'diagram', k, scale, ...opts });
        const m = TS.linkStyle(base, { surface: 'map', k, ...opts });
        assert.equal(d.color, m.color, `${name} colour`);
        assert.equal(d.opacity, m.opacity, `${name} opacity`);
        assert.equal(d.kind, m.kind);
        // Diagram widths and dashes are in world units: times the zoom they are the map's pixels.
        assert.ok(Math.abs(d.width * scale - m.width) < 0.01, `${name} width ${d.width * scale} vs ${m.width}`);
        assert.equal(!!d.dashes, !!m.dashes, `${name} dashed on both or neither`);
        if (d.dashes) d.dashes.forEach((x, j) => assert.ok(Math.abs(x * scale - m.dashes[j]) < 0.01, `${name} dash ${j}`));
        assert.equal(d.px, m.px);
      }
    }
  }
});

test('width grows with speed on both surfaces, and the traced path and VLAN stand out', () => {
  const st = (i, opts) => TS.linkStyle(TS.edgeStyle(i), { surface: 'map', k: 1, ...opts });
  assert.ok(st(LINKS.lag10g).width > st(LINKS.trunk).width);
  assert.equal(st(LINKS.trunk, { path: true }).color, TS.EDGE_COLORS.path);
  assert.ok(st(LINKS.trunk, { path: true }).width >= 4.5);
  assert.equal(st(LINKS.trunk, { vlan: true }).color, TS.EDGE_COLORS.vlan);
  assert.ok(st(LINKS.trunk, { vlan: false }).opacity < 0.2, 'off-VLAN links fade');
  assert.ok(st(LINKS.trunk, { focus: false }).opacity < 0.2, 'non-neighbour links fade on hover');
  assert.equal(st(LINKS.trunk, { focus: false, path: true }).opacity, 1, 'the path never fades');
  assert.ok(st(LINKS.unscanned).opacity < st(LINKS.trunk).opacity);
  // "Width by speed" off: one width for every scanned link, thinner for access.
  assert.equal(st(LINKS.lag10g, { widthBySpeed: false }).width, st(LINKS.trunk, { widthBySpeed: false }).width);
  // Lines thicken a little with the markers, within bounds.
  assert.ok(st(LINKS.trunk, { k: 1.25 }).width > st(LINKS.trunk, { k: 0.4 }).width);
  assert.equal(TS.lineScale(0), TS.lineScale(1));
  assert.ok(TS.lineScale(0.01) >= 0.7 && TS.lineScale(100) <= 1.2);
});

test('both views draw their links through linkStyle, and the map shows LAG badges', () => {
  const graph = fs.readFileSync(new URL('../graph.js', import.meta.url), 'utf8');
  const map = fs.readFileSync(new URL('../map.js', import.meta.url), 'utf8');
  // The resting style is the live one unless the history replay (replay.js) draws the line as it was.
  assert.match(graph, /TS\.linkStyle\(base, \{\s*surface: 'diagram'/);
  assert.match(graph, /var base = \(window\.MapReplayView[^\n]*\) \|\| e\.base;/);
  assert.match(map, /TopologyStyle\.linkStyle\(base, \{ surface: 'map'/);
  assert.match(map, /var base = \(window\.MapReplayView[^\n]*\) \|\| l\.base;/);
  assert.doesNotMatch(map, /MAP_EDGE_COLORS|mapEdgeStyle/, 'the map has no colours of its own');
  assert.match(map, /TS\.edgeBadge\(/);
  assert.match(map, /map-lag-badge/);
});

test('both Layers panels filter by the same link kinds', () => {
  const kinds = (spec) => spec.filter(l => l.section === 'links').map(l => l.id);
  const diagram = kinds(TL.DIAGRAM_LAYERS), map = kinds(TL.MAP_LAYERS);
  // Every map line joins two placed - so scanned - devices: "to an unscanned neighbour" cannot occur.
  assert.deepEqual(map, diagram.filter(id => id !== 'link.unscanned'));
  for (const id of diagram) assert.ok(TS.EDGE_COLORS[id.slice(5)], `${id} has a colour`);
  const mapSrc = fs.readFileSync(new URL('../map.js', import.meta.url), 'utf8');
  assert.match(mapSrc, /if \(base\.kind === 'unscanned'\) base = /);
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

// topology-layers.js: the Layers panels' model. Pure, so classification, presets, visibility, counts
// and persistence are checked directly; the markup tests read index.html.
const require = createRequire(import.meta.url);
const TL = require('../topology-layers.js');
const TS = require('../topology-style.js');
const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');

const allOn = () => TL.defaultState(TL.DIAGRAM_LAYERS).layers;
const node = (id, kind, health) => ({ id, visual: { kind, health } });
const edge = (id, from, to, kind, forced) => ({ id, from, to, kind, forced: !!forced });

// ---- classification ----

test('every device kind and every health level the card draws falls in a layer row', () => {
  const ids = new Set(TL.DIAGRAM_LAYERS.map(l => l.id));
  for (const kind of ['switch', 'stack', 'unscanned', 'other', 'cluster']) {
    const l = TL.nodeLayers({ kind, health: 'ok' });
    assert.ok(ids.has(l.kind), kind);
  }
  for (const level of Object.keys(TS.HEALTH)) assert.ok(ids.has(TL.healthLayer(level)), level);
  assert.equal(TL.healthLayer('unreachable'), 'health.failed', 'failed and unreachable share a row, as the legend draws them');
  assert.equal(TL.healthLayer('nonsense'), 'health.unknown');
  assert.equal(TL.nodeLayers({ kind: 'cluster' }).health, null, 'a collapsed group has no status');
  assert.equal(TL.nodeLayers(null).kind, 'dev.unscanned');
});

test('every link kind edgeStyle returns falls in a link row', () => {
  const ids = new Set(TL.DIAGRAM_LAYERS.map(l => l.id));
  const base = { aPorts: [], bPorts: [], links: 1, members: 1, speedMbps: 1000, mode: 'trunk', state: 'up', unscanned: false };
  const infos = [null, base, { ...base, mode: 'access' }, { ...base, mode: null }, { ...base, unscanned: true },
    { ...base, state: 'blocked' }, { ...base, state: 'degraded' }, { ...base, state: 'down' }];
  const kinds = new Set(infos.map(i => TS.edgeStyle(i).kind));
  assert.equal(kinds.size, 7);
  for (const k of kinds) assert.ok(ids.has(TL.edgeLayer(k)), k);
  assert.equal(TL.edgeLayer(undefined), 'link.unknown');
  assert.equal(TL.edgeLayer('weird'), 'link.unknown');
});

// ---- visibility ----

const fleet = {
  nodes: [
    node('core', 'switch', 'ok'), node('dist', 'stack', 'ok'), node('acc1', 'switch', 'warn'),
    node('acc2', 'switch', 'ok'), node('acc3', 'switch', 'ok'), node('nbr', 'unscanned', 'unknown'),
    node('ap', 'other', 'unreachable'), node('cluster:dist', 'cluster', 'unknown'),
  ],
  edges: [
    edge('e1', 'core', 'dist', 'trunk'), edge('e2', 'dist', 'acc1', 'trunk'), edge('e3', 'dist', 'acc2', 'down'),
    edge('e4', 'dist', 'acc3', 'access'), edge('e5', 'acc1', 'nbr', 'unscanned'), edge('e6', 'acc2', 'ap', 'unknown'),
    edge('e7', 'core', 'cluster:dist', 'unknown'), edge('e8', 'core', 'acc3', 'blocked'),
  ],
};
const visibleNodes = (v, nodes) => nodes.map(n => n.id).filter(id => !v.hiddenNodes.has(id)).sort();
const visibleEdges = (v, edges) => edges.map(e => e.id).filter(id => !v.hiddenEdges.has(id)).sort();

test('everything on hides nothing; a missing layer state shows everything', () => {
  for (const layers of [allOn(), null]) {
    const v = TL.computeVisibility(fleet.nodes, fleet.edges, layers, []);
    assert.equal(v.hiddenNodes.size, 0);
    assert.equal(v.hiddenEdges.size, 0);
  }
});

test('hiding a device layer hides its devices and every link that touches them', () => {
  const layers = { ...allOn(), 'dev.unscanned': false, 'dev.other': false };
  const v = TL.computeVisibility(fleet.nodes, fleet.edges, layers, []);
  assert.deepEqual([...v.hiddenNodes].sort(), ['ap', 'nbr']);
  assert.deepEqual([...v.hiddenEdges].sort(), ['e5', 'e6']);
});

test('hiding a link layer hides only those links, never a device', () => {
  const v = TL.computeVisibility(fleet.nodes, fleet.edges, { ...allOn(), 'link.trunk': false }, []);
  assert.equal(v.hiddenNodes.size, 0);
  assert.deepEqual([...v.hiddenEdges].sort(), ['e1', 'e2']);
});

test('"Problems only" keeps problem devices, problem links and the healthy devices at their ends', () => {
  const layers = TL.PRESETS.problems.apply(allOn());
  const v = TL.computeVisibility(fleet.nodes, fleet.edges, layers, []);
  // acc1 warns, ap is unreachable; dist/acc2 end the down link e3, core/acc3 end the blocked link e8.
  assert.deepEqual(visibleNodes(v, fleet.nodes), ['acc1', 'acc2', 'acc3', 'ap', 'core', 'dist']);
  assert.deepEqual(visibleEdges(v, fleet.edges), ['e3', 'e8']);
  assert.deepEqual([...v.kept].sort(), ['acc2', 'acc3', 'core', 'dist'], 'shown only as the end of a problem link');
  assert.ok(v.hiddenNodes.has('acc3') === false && v.hiddenNodes.has('nbr') && v.hiddenNodes.has('cluster:dist'));
  // The preset leaves the overlays alone.
  const custom = { ...allOn(), 'ov.labels': false };
  assert.equal(TL.PRESETS.problems.apply(custom)['ov.labels'], false);
});

test('a problem link does not bring back an end whose DEVICE layer is off', () => {
  const nodes = [node('a', 'switch', 'ok'), node('n', 'unscanned', 'unknown')];
  const edges = [edge('x', 'a', 'n', 'down')];
  const layers = { ...TL.PRESETS.problems.apply(allOn()), 'dev.unscanned': false };
  const v = TL.computeVisibility(nodes, edges, layers, []);
  assert.ok(v.hiddenNodes.has('n'));
  assert.ok(v.hiddenEdges.has('x'));
  // With the device layer on (the preset's default), the unscanned end of a down link is kept.
  const v2 = TL.computeVisibility(nodes, edges, TL.PRESETS.problems.apply(allOn()), []);
  assert.deepEqual(visibleNodes(v2, nodes), ['a', 'n']);
});

test('"Physical backbone" is switches and trunk links only', () => {
  const v = TL.computeVisibility(fleet.nodes, fleet.edges, TL.PRESETS.backbone.apply(allOn()), []);
  assert.deepEqual(visibleNodes(v, fleet.nodes), ['acc1', 'acc2', 'acc3', 'core', 'dist']);
  assert.deepEqual(visibleEdges(v, fleet.edges), ['e1', 'e2', 'e8'], 'trunks, and a trunk in a blocked state');
});

test('presets are recognised again from the layer state, and "All" undoes them', () => {
  assert.equal(TL.matchingPreset(allOn()), 'all');
  const problems = TL.PRESETS.problems.apply(allOn());
  assert.equal(TL.matchingPreset(problems), 'problems');
  assert.equal(TL.matchingPreset(TL.PRESETS.backbone.apply(problems)), 'backbone');
  assert.equal(TL.matchingPreset({ ...allOn(), 'link.access': false }), null);
  assert.deepEqual(TL.PRESETS.all.apply(problems), allOn());
});

test('a selected, searched-for or path device shows although its layer is off, and is reported', () => {
  const layers = { ...allOn(), 'dev.unscanned': false, 'link.trunk': false };
  const v = TL.computeVisibility(fleet.nodes, fleet.edges, layers, ['nbr', 'not-drawn']);
  assert.ok(!v.hiddenNodes.has('nbr'));
  assert.deepEqual([...v.revealed], ['nbr'], 'only nodes that WERE hidden are reported, and an undrawn id is ignored');
  assert.ok(!v.hiddenEdges.has('e5'), 'its own link shows once both ends do');
  // A traced path's links are forced: shown though their layer is off, with both ends.
  const path = fleet.edges.map(e => (e.id === 'e1' ? { ...e, forced: true } : e));
  const v2 = TL.computeVisibility(fleet.nodes, path, { ...layers, 'dev.stack': false }, []);
  assert.ok(!v2.hiddenEdges.has('e1'));
  assert.ok(!v2.hiddenNodes.has('dist'));
  assert.deepEqual([...v2.revealed], ['dist']);
  assert.ok(v2.hiddenEdges.has('e2'), 'other trunks stay hidden');
});

// ---- counts ----

test('counts: one per device row and status row, one per link row, zero where nothing falls', () => {
  const c = TL.countLayers(fleet.nodes, fleet.edges);
  assert.equal(c['dev.switch'], 4);
  assert.equal(c['dev.stack'], 1);
  assert.equal(c['dev.cluster'], 1);
  assert.equal(c['health.ok'], 4);
  assert.equal(c['health.warn'], 1);
  assert.equal(c['health.failed'], 1);
  assert.equal(c['health.unknown'], 1, 'the collapsed group has no status');
  assert.equal(c['link.trunk'], 2);
  assert.equal(c['link.down'], 1);
  assert.equal(c['link.degraded'], 0);
  assert.equal(c['ov.labels'], undefined, 'overlays have no count');
  assert.equal(TL.problemCount(c), 1 + 1 + 1 + 1, 'warn + failed + down + blocked');
  assert.deepEqual(TL.countLayers([], []), Object.fromEntries(TL.DIAGRAM_LAYERS.filter(l => l.section !== 'overlays').map(l => [l.id, 0])));
});

// ---- persistence ----

function memStorage(initial) {
  const m = new Map(Object.entries(initial || {}));
  return { getItem: k => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), m };
}

test('state round-trips through storage', () => {
  const st = memStorage();
  const s = TL.defaultState(TL.DIAGRAM_LAYERS);
  s.layers['dev.unscanned'] = false; s.open = false;
  assert.equal(TL.writeState(st, TL.DIAGRAM_KEY, s), true);
  const back = TL.readState(st, TL.DIAGRAM_KEY, TL.DIAGRAM_LAYERS);
  assert.equal(back.layers['dev.unscanned'], false);
  assert.equal(back.layers['dev.switch'], true);
  assert.equal(back.open, false);
  TL.clearState(st, TL.DIAGRAM_KEY);
  assert.deepEqual(TL.readState(st, TL.DIAGRAM_KEY, TL.DIAGRAM_LAYERS), TL.defaultState(TL.DIAGRAM_LAYERS));
});

test('bad stored state falls back to the defaults, part by part', () => {
  const def = TL.defaultState(TL.DIAGRAM_LAYERS);
  for (const raw of ['{not json', '[]', 'null', '42', '"x"', JSON.stringify({ layers: [] }), JSON.stringify({ layers: 'x' })]) {
    assert.deepEqual(TL.readState(memStorage({ [TL.DIAGRAM_KEY]: raw }), TL.DIAGRAM_KEY, TL.DIAGRAM_LAYERS), def, raw);
  }
  const mixed = TL.readState(memStorage({ [TL.DIAGRAM_KEY]: JSON.stringify({
    layers: { 'dev.switch': false, 'dev.stack': 'no', 'bogus.layer': false, '__proto__': false }, open: 'yes' }) }), TL.DIAGRAM_KEY, TL.DIAGRAM_LAYERS);
  assert.equal(mixed.layers['dev.switch'], false, 'a valid entry is kept');
  assert.equal(mixed.layers['dev.stack'], true, 'a non-boolean is ignored');
  assert.ok(!('bogus.layer' in mixed.layers), 'an unknown layer is dropped');
  assert.equal(mixed.open, null);
  // Storage that throws (private mode, blocked) reads as defaults and writes report failure.
  const throwing = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('quota'); }, removeItem() { throw new Error('x'); } };
  assert.deepEqual(TL.readState(throwing, TL.DIAGRAM_KEY, TL.DIAGRAM_LAYERS), def);
  assert.equal(TL.writeState(throwing, TL.DIAGRAM_KEY, def), false);
  assert.doesNotThrow(() => TL.clearState(throwing, TL.DIAGRAM_KEY));
  assert.deepEqual(TL.readState(null, TL.DIAGRAM_KEY, TL.DIAGRAM_LAYERS), def);
});

test('the Map state validates its rack-detail choice', () => {
  const read = raw => TL.readState(memStorage({ [TL.MAP_KEY]: raw }), TL.MAP_KEY, TL.MAP_LAYERS);
  assert.equal(TL.defaultState(TL.MAP_LAYERS).rackDetail, 'auto');
  assert.equal(read(JSON.stringify({ rackDetail: 'compact' })).rackDetail, 'compact');
  assert.equal(read(JSON.stringify({ rackDetail: '<script>' })).rackDetail, 'auto');
  assert.equal(read(JSON.stringify({ layers: { 'map.badges': false } })).layers['map.badges'], false);
  assert.equal(read(JSON.stringify({ layers: { 'map.nope': false } })).layers['map.nope'], undefined, 'unknown layers are dropped');
});

// "Device labels" was a checkbox; it is now Auto / All / Off. A stored boolean carries over.
test('the label mode defaults to auto, is validated, and migrates the old labels checkbox', () => {
  for (const [key, spec, legacy] of [[TL.DIAGRAM_KEY, TL.DIAGRAM_LAYERS, 'ov.labels'], [TL.MAP_KEY, TL.MAP_LAYERS, 'map.labels']]) {
    const read = raw => TL.readState(memStorage({ [key]: raw }), key, spec);
    assert.equal(TL.defaultState(spec).labelMode, 'auto');
    assert.equal(read(null).labelMode, 'auto');
    for (const m of ['auto', 'all', 'off']) assert.equal(read(JSON.stringify({ labelMode: m })).labelMode, m);
    assert.equal(read(JSON.stringify({ labelMode: '<b>' })).labelMode, 'auto');
    assert.equal(read(JSON.stringify({ layers: { [legacy]: true } })).labelMode, 'auto', 'labels on -> auto');
    assert.equal(read(JSON.stringify({ layers: { [legacy]: false } })).labelMode, 'off', 'labels off -> off');
    assert.equal(read(JSON.stringify({ labelMode: 'all', layers: { [legacy]: false } })).labelMode, 'all', 'an explicit mode wins');
    assert.equal(read(JSON.stringify({ layers: { [legacy]: false } })).layers[legacy], undefined, 'the old layer is gone');
  }
  assert.equal(TL.migrateLabelMode(true), 'auto');
  assert.equal(TL.migrateLabelMode(false), 'off');
  assert.equal(TL.migrateLabelMode(undefined), 'auto');
});

// ---- the panels in index.html: the legend IS the switcher ----

function panel(id) {
  return html.match(new RegExp(`<section id="${id}"[\\s\\S]*?</section>`))[0];
}
function rows(section) {
  return [...section.matchAll(/<label class="layer-row[^"]*">([\s\S]*?)<\/label>/g)].map(m => m[1]);
}

for (const [id, spec] of [['layers-diagram', TL.DIAGRAM_LAYERS], ['layers-map', TL.MAP_LAYERS]]) {
  test(`#${id}: every legend row is a labelled checkbox for a known layer, and every layer has a row`, () => {
    const section = panel(id);
    const boxRows = rows(section).filter(r => /type="checkbox"/.test(r));
    const seen = boxRows.map(r => {
      const boxes = [...r.matchAll(/<input type="checkbox" data-layer="([^"]+)">/g)];
      assert.equal(boxes.length, 1, 'one checkbox per row, inside its <label>');
      assert.match(r, /<span class="layer-name"[^>]*>[^<]+<\/span>/, 'a visible name labels the checkbox');
      return boxes[0][1];
    });
    assert.deepEqual([...seen].sort(), spec.map(l => l.id).sort());
    // Every row in the panel that isn't a checkbox row is a radio group: the label mode (both panels)
    // or the Map's marker detail.
    const other = rows(section).filter(r => !/type="checkbox"/.test(r));
    const prefix = id === 'layers-map' ? 'map' : 'diagram';
    const modes = [];
    for (const r of other) {
      const m = r.match(new RegExp(`type="radio" name="${prefix}LabelMode" data-setting="labelMode" value="(auto|all|off)"`));
      if (m) { modes.push(m[1]); continue; }
      assert.equal(id, 'layers-map', 'only the Map has a marker-detail choice');
      assert.match(r, /type="radio" name="mapRackDetail" data-setting="rackDetail" value="(auto|full|compact)"/);
    }
    assert.deepEqual(modes, ['auto', 'all', 'off'], 'the label mode offers Auto, All and Off');
    // Counted rows: every device, status and link row says how many.
    for (const l of spec.filter(l => ['devices', 'status', 'links'].includes(l.section))) {
      assert.ok(section.includes(`data-count="${l.id}"`), `${l.id} shows a count`);
    }
    assert.match(section, /class="layers-pill" aria-expanded="false" aria-controls="[^"]+"/, 'the collapsed pill is a real button');
    assert.match(section, /class="layers-note" role="status" aria-live="polite"/);
  });
}

test('the Diagram panel offers the three presets, and the scripts load in order', () => {
  const section = panel('layers-diagram');
  for (const name of Object.keys(TL.PRESETS)) assert.ok(section.includes(`data-preset="${name}"`), name);
  const at = f => html.indexOf(`<script src="${f}"></script>`);
  assert.ok(at('topology-layers.js') > 0 && at('topology-layers.js') < at('layers-panel.js'));
  assert.ok(at('layers-panel.js') < at('graph.js') && at('layers-panel.js') < at('map.js'));
});

test('the panel code writes text, never markup', () => {
  const src = fs.readFileSync(new URL('../layers-panel.js', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /innerHTML|insertAdjacentHTML|outerHTML/);
});

test('graph.js hides by DataSet flag, not by re-layout', () => {
  const src = fs.readFileSync(new URL('../graph.js', import.meta.url), 'utf8');
  const apply = src.match(/window\.applyDiagramLayers = function[\s\S]*?\n\};/)[0];
  assert.doesNotMatch(apply, /renderVisibleGraph|computeLayout|Dataset\.add\(|Dataset\.clear\(/);
  assert.match(apply, /hidden: /);
  // On a render the flags are set on the rows before their single add.
  const render = src.match(/async function doRenderVisibleGraph\(\)[\s\S]*?\n\}/)[0];
  assert.ok(render.indexOf('applyLayerFlags(nodeRows, edgeRows)') < render.indexOf('nodesDataset.add(nodeRows)'));
});

// ---- the overlays as the card renderer draws them ----

function stubCtx() {
  const calls = [];
  const ctx = new Proxy({ globalAlpha: 1 }, {
    get(target, prop) {
      if (prop in target) return target[prop];
      if (prop === 'measureText') return (t) => ({ width: String(t).length * 6 });
      return (...args) => { calls.push({ fn: prop, args, strokeStyle: target.strokeStyle, fillStyle: target.fillStyle }); };
    },
    set(target, prop, value) { target[prop] = value; return true; },
  });
  return { ctx, calls };
}

const DM = require('../device-marker.js');
function marker(entryArgs) {
  const model = DM.markerModel([DM.deviceEntry(entryArgs)]);
  return { model, lay: DM.layout(model) };
}
const errDiag = { errors: ['A VLAN is missing', 'Duplex mismatch'], warnings: 0 };

test('overlay toggles: health off draws no stripe, dot or red border; the marker never carries its label', () => {
  const { model, lay } = marker({ ip: '10.0.0.1', meta: { scanned: true, hostname: 'sw1' }, device: { StackMembers: [{ FPC: '0' }] }, diag: errDiag });
  for (const scale of [1, 0.3, 0.05]) {
    const sc = DM.markerScale('diagram', scale);
    const on = stubCtx();
    DM.drawMarker(on.ctx, 0, 0, model, lay, { k: sc.k, lod: sc.lod, scale });
    assert.ok(on.calls.some(c => c.fillStyle === TS.HEALTH.error.color || c.strokeStyle === TS.HEALTH.error.color), `red at ${scale}`);
    const off = stubCtx();
    DM.drawMarker(off.ctx, 0, 0, model, lay, { k: sc.k, lod: sc.lod, scale, health: false });
    assert.ok(!off.calls.some(c => c.fillStyle === TS.HEALTH.error.color || c.strokeStyle === TS.HEALTH.error.color), `no red at ${scale}`);
    // The name and IP are the label pass's (label-declutter.js), so labels Off is a label-pass setting.
    assert.ok(!on.calls.some(c => c.fn === 'fillText' && /sw1|10\.0\.0\.1/.test(c.args[0])), `no name inside the marker at ${scale}`);
  }
  const ld = require('../label-declutter.js');
  const variants = DM.labelVariants(model);
  const items = [{ id: 'a', x: 100, y: 100, iw: 40, ih: 20, variants, priority: 1, name: 'sw1' }];
  assert.equal(ld.declutter(items, { measure: t => t.length * 6, width: 400, height: 400, mode: 'off' }).placed.size, 0);
  assert.equal(ld.declutter(items, { measure: t => t.length * 6, width: 400, height: 400, mode: 'auto' }).placed.size, 1);
});

test('a revealed marker carries the dashed amber outline, at every level of detail', () => {
  const { model, lay } = marker({ ip: '10.0.0.9', meta: { scanned: false, hostname: 'n' } });
  for (const scale of [1, 0.3, 0.05]) {
    const sc = DM.markerScale('diagram', scale);
    const r = stubCtx();
    DM.drawMarker(r.ctx, 0, 0, model, lay, { k: sc.k, lod: sc.lod, scale, revealed: true });
    assert.ok(r.calls.some(c => /stroke/.test(c.fn) && c.strokeStyle === '#e8c27e'), `outlined at ${scale}`);
    const plain = stubCtx();
    DM.drawMarker(plain.ctx, 0, 0, model, lay, { k: sc.k, lod: sc.lod, scale });
    assert.ok(!plain.calls.some(c => c.strokeStyle === '#e8c27e'));
  }
  assert.equal(DM.COLORS.revealed, '#e8c27e');
});


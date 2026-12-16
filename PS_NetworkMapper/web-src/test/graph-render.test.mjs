import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const TopologyStyle = require('../topology-style.js');
const DeviceMarker = require('../device-marker.js');
const LabelDeclutter = require('../label-declutter.js');

// vis-network redraws the whole canvas synchronously on every DataSet change, so the cost is set by
// how many times the datasets are written. doRenderVisibleGraph is run against stubs to count them.
const src = fs.readFileSync(new URL('../graph.js', import.meta.url), 'utf8');

function makeDataset() {
  const ds = { rows: [], addCalls: 0, clearCalls: 0 };
  ds.add = (rowOrRows) => { ds.addCalls++; ds.rows.push(...(Array.isArray(rowOrRows) ? rowOrRows : [rowOrRows])); };
  ds.clear = () => { ds.clearCalls++; ds.rows.length = 0; };
  return ds;
}

// A star, plus one secondary (non-tree) link between two leaves to exercise that branch.
function fixture(leaves) {
  const ids = ['root', ...Array.from({ length: leaves }, (_, i) => `n${i}`)];
  const visibleEdges = ids.slice(1).map(id => ({ from: 'root', to: id }));
  return {
    visible: {
      visibleNodeIds: ids,
      visibleEdges,
      clusters: new Map(),
      hiddenNodeToCluster: new Map(),
    },
    allNodeMeta: new Map(ids.map(id => [id, { label: id, shape: 'custom', isStack: false, scanned: true, vlanCache: [], ip: id, hostname: id, memberCount: 1, scanStatus: 'Ok' }])),
    secondaryEdges: leaves >= 2 ? [{ from: 'n0', to: 'n1' }] : [],
  };
}

// doRenderVisibleGraph reads its collaborators as free variables, supplied here as parameters.
// `fitOnNextRender` is a module-level var it writes back to, seeded through a getter/setter.
const BODY = src.match(/var fitOnNextRender = false;/)[0] + '\n' +
  'fitOnNextRender = state.fit;\n' +
  // The diagnostic marking the node rows go through. The stub window has no diagnosticsFindingsFor,
  // so the set stays empty and every node keeps its unmarked styling.
  src.match(/var diagnosticErrorIps = new Map\(\);/)[0] + '\n' +
  src.match(/var DIAG_TOOLTIP_TITLES = \d+;/)[0] + '\n' +
  src.match(/function errorRuleTitles\(findings\)[\s\S]*?\n\}/)[0] + '\n' +
  src.match(/function diagnosticMarkTitle\(titles\)[\s\S]*?\n\}/)[0] + '\n' +
  src.match(/function baseNodeColor\(meta\)[\s\S]*?\n\}/)[0] + '\n' +
  src.match(/function computeDiagnosticErrorIps\(\)[\s\S]*?\n\}/)[0] + '\n' +
  src.match(/var DIAG_ERROR_BORDER = '[^']*';/)[0] + '\n' +
  src.match(/var DIAG_ERROR_BORDER_WIDTH = \d+;/)[0] + '\n' +
  src.match(/function applyDiagnosticMark\(row\)[\s\S]*?\n\}/)[0] + '\n' +
  // The marker/label/edge-style block the rows are built through, and the path-highlight state it reads.
  src.match(/\/\/ ---- Markers, labels, edge encodings[\s\S]*?(?=\/\/ Read live from the DOM)/)[0] + '\n' +
  src.match(/var highlightedPathEdgeIds = \[\];/)[0] + '\n' +
  src.match(/async function doRenderVisibleGraph\(\)[\s\S]*?\n\}/)[0] +
  '\nif (state.keep !== undefined) { keepLayoutOnNextRender = state.keep; lastLayoutKey = state.lastKey; }' +
  '\nreturn doRenderVisibleGraph().then(() => { state.fit = fitOnNextRender; state.lastKey = lastLayoutKey; });';

async function render(leaves, opts) {
  const o = opts || {};
  const fx = fixture(leaves);
  const nodesDataset = makeDataset();
  const edgesDataset = makeDataset();
  const network = { fitCalls: 0, fit() { this.fitCalls++; } };
  if (o.drawn) network.getPositions = () => o.drawn;
  const state = { fit: o.fitOnNextRender !== false, keep: o.keep, lastKey: o.lastKey };
  const layoutCalls = [];
  await new Function(
    'renderGeneration', 'window', 'nextPaint', 'graphRoot', 'primaryTree', 'expandedNodes',
    'getClusterThreshold', 'getLayoutSettings', 'nodesDataset', 'edgesDataset', 'allNodeMeta',
    'document', 'network', 'diagramSizedWhileHidden', 'state', BODY,
  )(
    0,
    {
      showProgress: () => {}, hideProgress: () => {}, applyVlanFilter: () => {}, TopologyStyle, DeviceMarker, LabelDeclutter,
      GraphLayout: { computeVisibleTree: () => fx.visible },
      RadialLayout: { computeLayout: async (ids) => { layoutCalls.push(ids.length); return new Map(ids.map(id => [id, { x: 0, y: 0 }])); } },
    },
    async () => {},
    'root',
    { childrenOf: new Map(), extraRoots: [], secondaryEdges: fx.secondaryEdges },
    new Set(),
    () => 999, () => ({}),
    nodesDataset, edgesDataset, fx.allNodeMeta,
    { getElementById: () => null },
    network,
    !!o.sizedWhileHidden,
    state,
  );
  return { nodesDataset, edgesDataset, network, fitStillPending: state.fit, layoutKey: state.lastKey, layoutCalls };
}

test('the node and edge datasets are each written once, however many items there are', async () => {
  const small = await render(3);
  const large = await render(400);
  assert.equal(small.nodesDataset.addCalls, 1);
  assert.equal(small.edgesDataset.addCalls, 1);
  assert.equal(large.nodesDataset.addCalls, 1, 'a per-item add would cost one full canvas redraw per node');
  assert.equal(large.edgesDataset.addCalls, 1, 'a per-item add would cost one full canvas redraw per edge');
});

test('batching does not change what ends up in the datasets', async () => {
  const { nodesDataset, edgesDataset } = await render(4);
  assert.deepEqual(nodesDataset.rows.map(r => r.id), ['root', 'n0', 'n1', 'n2', 'n3']);
  assert.deepEqual(
    edgesDataset.rows.map(r => r.id),
    ['primary-0', 'primary-1', 'primary-2', 'primary-3', 'secondary-0'],
  );
  assert.equal(nodesDataset.clearCalls, 1);
  assert.equal(edgesDataset.clearCalls, 1);
});

test('the first render of a new network instance fits the camera, later ones do not', async () => {
  const first = await render(50);
  assert.equal(first.network.fitCalls, 1, 'a fresh instance opens at 1:1 on the origin');
  assert.equal(first.fitStillPending, false, 'the fit is consumed, not repeated');

  const rerender = await render(50, { fitOnNextRender: false });
  assert.equal(rerender.network.fitCalls, 0, 'a cluster expand must not discard the user pan/zoom');
});

test('a diagram rendered while hidden defers its fit to resizeDiagram', async () => {
  // fit() against a display:none container measures 0 and produces a degenerate transform.
  const hidden = await render(50, { sizedWhileHidden: true });
  assert.equal(hidden.network.fitCalls, 0);
});

// The red border's tooltip names the error rules that fired, so the operator sees WHICH rule without
// opening the drawer: distinct titles, warnings and info left out, capped with a "+N more" line.
test('the error border tooltip lists the distinct error rule titles, capped at five', () => {
  const MARK = src.match(/var diagnosticErrorIps = new Map\(\);/)[0] + '\n' +
    src.match(/var DIAG_TOOLTIP_TITLES = \d+;/)[0] + '\n' +
    src.match(/var DIAG_ERROR_BORDER = '[^']*';/)[0] + '\n' +
    src.match(/var DIAG_ERROR_BORDER_WIDTH = \d+;/)[0] + '\n' +
    src.match(/function errorRuleTitles\(findings\)[\s\S]*?\n\}/)[0] + '\n' +
    src.match(/function diagnosticMarkTitle\(titles\)[\s\S]*?\n\}/)[0] + '\n' +
    src.match(/function computeDiagnosticErrorIps\(\)[\s\S]*?\n\}/)[0] + '\n' +
    src.match(/function applyDiagnosticMark\(row\)[\s\S]*?\n\}/)[0] + '\n' +
    'diagnosticErrorIps = computeDiagnosticErrorIps();\n' +
    'return { marks: diagnosticErrorIps, rows: ids.map(id => applyDiagnosticMark({ id: id, color: {} })) };';
  const finding = (severity, title) => ({ severity, title, ruleId: title.toLowerCase().replace(/\W+/g, '-') });
  const findingsByIp = {
    '10.0.0.1': [finding('error', 'A VLAN is missing'), finding('error', 'A VLAN is missing'),
      finding('warning', 'Just a warning'), finding('error', 'Duplex mismatch')],
    '10.0.0.2': ['One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven'].map(t => finding('error', t)),
    '10.0.0.3': [finding('info', 'Pruned VLANs'), finding('warning', 'Drift')],
  };
  const ids = Object.keys(findingsByIp);
  const { marks, rows } = new Function('window', 'globalTopologyData', 'expandedNodes', 'markDeferrals', 'ids', MARK)(
    { deviceFindings: (device) => findingsByIp[device.DeviceIP] },
    ids.map(ip => ({ DeviceIP: ip })), new Set(['10.0.0.1']), new WeakMap(), ids,
  );
  assert.deepEqual([...marks.keys()], ['10.0.0.1', '10.0.0.2']);
  assert.equal(rows[0].title,
    'Double-click to collapse\nErrors found on this device:\n- A VLAN is missing\n- Duplex mismatch');
  assert.equal(rows[0].color.border, '#c0392b');
  assert.equal(rows[1].title, 'Errors found on this device:\n- One\n- Two\n- Three\n- Four\n- Five\n+2 more - see the Diagnostics tab');
  // Warnings and info never mark a device.
  assert.equal(rows[2].title, null);
  assert.equal(rows[2].borderWidth, 1);
});

// Every device and group is drawn by the card renderer, and every edge row carries a full colour
// object (with its opacity, so focus/VLAN dimming is a restyle) and a tooltip.
test('rendered rows are custom-drawn shared markers and fully styled edges', async () => {
  const { nodesDataset, edgesDataset } = await render(3);
  for (const row of nodesDataset.rows) {
    assert.equal(row.shape, 'custom');
    assert.equal(typeof row.ctxRenderer, 'function');
    assert.ok(row.title, 'each marker has a tooltip');
    // The renderer is device-marker.js's: it sizes the node by the shared layout and paints through
    // DeviceMarker.drawMarker, with a label pass of its own (label-declutter.js), not a text inside the node.
    const calls = [];
    const ctx = new Proxy({}, { get: (t, k) => (k in t ? t[k] : (...a) => { calls.push(k); return { width: 10 }; }), set: (t, k, v) => { t[k] = v; return true; } });
    const r = row.ctxRenderer({ ctx, id: row.id, x: 0, y: 0, state: { selected: false, hover: false }, style: {}, label: '' });
    assert.ok(r.nodeDimensions.width > 0 && r.nodeDimensions.height > 0);
    r.drawNode();
    assert.ok(calls.includes('fill'), 'the marker body is painted');
    assert.ok(!calls.includes('fillText') || DeviceMarker.markerScale('diagram', 1).lod === 'full');
  }
  for (const row of edgesDataset.rows) {
    assert.equal(typeof row.color, 'object');
    assert.ok(row.color.color && typeof row.color.opacity === 'number');
    assert.ok(row.width > 0);
    assert.ok(row.title);
  }
  // No link data for these synthetic edges: the neutral "mode not known" style, never a state colour.
  assert.equal(edgesDataset.rows[0].color.color, TopologyStyle.EDGE_COLORS.unknown);
});

// A scheduled crawl or quick check loads a new snapshot every few minutes; each one used to recreate the
// vis.Network, re-run the layout and re-fit, so the user's pan, zoom, drags and rotation were lost.
test('a new snapshot drawing the same tree keeps every card where it was, and the camera', async () => {
  const first = await render(5);
  assert.equal(first.layoutCalls.length, 1);
  const drawn = Object.fromEntries(first.nodesDataset.rows.map((r, i) => [r.id, { x: 100 + i, y: -50 * i }]));
  const next = await render(5, { keep: true, lastKey: first.layoutKey, drawn, fitOnNextRender: false });
  assert.deepEqual(next.layoutCalls, [], 'the layout is not recomputed');
  assert.deepEqual(next.nodesDataset.rows.map(r => [r.id, r.x, r.y]), first.nodesDataset.rows.map((r, i) => [r.id, 100 + i, -50 * i]));
  assert.equal(next.network.fitCalls, 0);
});

test('a changed tree is laid out again; the camera stays unless most devices are new', async () => {
  const first = await render(5);
  const drawn = Object.fromEntries(first.nodesDataset.rows.map(r => [r.id, { x: 1, y: 1 }]));
  const grown = await render(6, { keep: true, lastKey: first.layoutKey, drawn, fitOnNextRender: false });
  assert.deepEqual(grown.layoutCalls, [7]);
  assert.equal(grown.network.fitCalls, 0, 'one new switch keeps the view');
  const other = await render(20, { keep: true, lastKey: first.layoutKey, drawn, fitOnNextRender: false });
  assert.equal(other.network.fitCalls, 1, 'another fleet is framed afresh');
  const settingsChanged = await render(5, { keep: false, lastKey: first.layoutKey, drawn, fitOnNextRender: false });
  assert.deepEqual(settingsChanged.layoutCalls, [6], 'an explicit re-render (a setting, an expand) lays out again');
});

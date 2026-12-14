import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

// map.js is Leaflet-bound, so the colour decision, the rack icon and the selection updater are lifted
// out and run against a stub L/marker with the real map-racks.js: which colour a device's LEDs get,
// and that only the racks involved repaint.
const src = fs.readFileSync(new URL('../map.js', import.meta.url), 'utf8');
const require = createRequire(import.meta.url);
const MapRacks = require('../map-racks.js');

function load() {
  const L = { divIcon: (opts) => opts };
  const markers = new Map();
  // One rack marker per call; every IP passed shares it, as devices in one closet do.
  const mkRack = (devices, dimmed = []) => {
    const placements = devices.map(([ip, meta]) => ({ ip, lat: 1, lng: 2, hostname: meta.hostname || ip, device: { StackMembers: [{ FPC: '0', Role: 'Standalone' }] } }));
    const rack = MapRacks.groupRacks(placements)[0];
    const m = { _rackState: { rack, metaByIp: new Map(devices), dimmedIps: new Set(dimmed) }, icon: null, setIconCalls: 0, z: 0 };
    m.setIcon = (icon) => { m.icon = icon; m.setIconCalls++; };
    m.setZIndexOffset = (z) => { m.z = z; };
    devices.forEach(([ip]) => markers.set(ip, m));
    return m;
  };
  const mkMarker = (ip, meta, dimmedByVlan) => mkRack([[ip, meta]], dimmedByVlan ? [ip] : []);
  const pick = (re) => src.match(re)[0];
  const body = [
    pick(/var MARKER_COLORS = \{[\s\S]*?\n\};/),
    pick(/var selectedMapIp = null;/),
    pick(/function colorsForClassification\(meta, dimmedByVlan, selected\)[\s\S]*?\n\}/),
    pick(/var SELECTED_RACK_Z = \d+;/),
    pick(/function rackHoldsSelection\(state\)[\s\S]*?\n\}/),
    pick(/function rackIcon\(state\)[\s\S]*?\n\}/),
    pick(/window\.updateMapSelection = function[\s\S]*?\n\};/),
    'return { colorsForClassification, rackIcon, updateMapSelection: window.updateMapSelection, MARKER_COLORS, SELECTED_RACK_Z };',
  ].join('\n');
  const api = new Function('L', 'mapMarkersByIp', 'window', body)(L, markers, { MapRacks });
  return { ...api, markers, mkMarker, mkRack };
}

// The LED colour of the given device's first unit in a rack icon's HTML.
const ledOf = (icon, ip) => {
  const re = new RegExp('data-ip="' + ip.replace(/\./g, '\\.') + '" title="[^"]*"><span class="map-rack-num">[^<]*</span><span class="map-rack-ports"></span><span class="map-rack-role">[^<]*</span><span class="map-rack-led" style="background:([^;]+);');
  return icon.html.match(re)[1];
};
const bgOf = (colors) => colors.background;
const SCANNED = { scanned: true, isStack: false, hostname: 'sw1' };

test('a selected device is green', () => {
  const { colorsForClassification, MARKER_COLORS } = load();
  assert.equal(bgOf(colorsForClassification(SCANNED, false, true)), MARKER_COLORS.selected.background);
  assert.notEqual(bgOf(colorsForClassification(SCANNED, false, false)), MARKER_COLORS.selected.background);
});

test('selection outranks the VLAN dim, the stack colour and the unscanned grey', () => {
  const { colorsForClassification, MARKER_COLORS } = load();
  const green = MARKER_COLORS.selected.background;
  assert.equal(bgOf(colorsForClassification(SCANNED, true, true)), green, 'dimmed but selected');
  assert.equal(bgOf(colorsForClassification({ scanned: true, isStack: true }, false, true)), green, 'stack but selected');
  assert.equal(bgOf(colorsForClassification({ scanned: false, isStack: false }, false, true)), green, 'unscanned but selected');
});

test('unselected devices keep their existing classification colours', () => {
  const { colorsForClassification, MARKER_COLORS } = load();
  assert.equal(bgOf(colorsForClassification(SCANNED, false, false)), MARKER_COLORS.scanned.background);
  assert.equal(bgOf(colorsForClassification(SCANNED, true, false)), MARKER_COLORS.vlanDimmed.background);
  assert.equal(bgOf(colorsForClassification({ scanned: true, isStack: true }, false, false)), MARKER_COLORS.scannedStack.background);
  assert.equal(bgOf(colorsForClassification({ scanned: false }, false, false)), MARKER_COLORS.unscanned.background);
  assert.equal(bgOf(colorsForClassification(undefined, false, false)), MARKER_COLORS.unscanned.background, 'no meta reads as unscanned');
});

test('the rack icon paints each device from its own classification', () => {
  const { rackIcon, mkRack, MARKER_COLORS } = load();
  const m = mkRack([['10.0.0.1', SCANNED], ['10.0.0.2', { scanned: true, isStack: true, hostname: 'vc' }]], ['10.0.0.1']);
  const icon = rackIcon(m._rackState);
  assert.equal(icon.iconSize, null, 'CSS sizes the rack, so it can shrink at far zoom');
  assert.equal(ledOf(icon, '10.0.0.1'), MARKER_COLORS.vlanDimmed.background);
  assert.equal(ledOf(icon, '10.0.0.2'), MARKER_COLORS.scannedStack.background);
});

test('changing selection repaints only the racks involved', () => {
  const { updateMapSelection, mkMarker, markers, MARKER_COLORS, SELECTED_RACK_Z } = load();
  const a = mkMarker('10.0.0.1', SCANNED, false);
  const b = mkMarker('10.0.0.2', SCANNED, false);
  const untouched = mkMarker('10.0.0.3', SCANNED, false);

  updateMapSelection('10.0.0.1');
  assert.equal(ledOf(a.icon, '10.0.0.1'), MARKER_COLORS.selected.background);
  assert.match(a.icon.html, /map-rack-dev selected" data-ip="10\.0\.0\.1"/);
  assert.equal(a.z, SELECTED_RACK_Z, 'the selected rack is lifted above its neighbours');

  updateMapSelection('10.0.0.2');
  assert.equal(ledOf(b.icon, '10.0.0.2'), MARKER_COLORS.selected.background);
  assert.equal(ledOf(a.icon, '10.0.0.1'), MARKER_COLORS.scanned.background, 'the previous selection reverts');
  assert.equal(a.z, 0);
  assert.equal(untouched.setIconCalls, 0, 'every other marker is left alone');
  assert.equal(markers.size, 3);
});

test('moving the selection between two devices in one rack repaints it once', () => {
  const { updateMapSelection, mkRack, MARKER_COLORS } = load();
  const rack = mkRack([['10.0.0.1', SCANNED], ['10.0.0.2', SCANNED]]);
  updateMapSelection('10.0.0.1');
  const calls = rack.setIconCalls;
  updateMapSelection('10.0.0.2');
  assert.equal(rack.setIconCalls, calls + 1);
  assert.equal(ledOf(rack.icon, '10.0.0.2'), MARKER_COLORS.selected.background);
  assert.equal(ledOf(rack.icon, '10.0.0.1'), MARKER_COLORS.scanned.background);
});

test('closing the drawer clears the highlight, and re-selecting the same device is a no-op', () => {
  const { updateMapSelection, mkMarker, MARKER_COLORS } = load();
  const a = mkMarker('10.0.0.1', SCANNED, false);

  updateMapSelection('10.0.0.1');
  const calls = a.setIconCalls;
  updateMapSelection('10.0.0.1');
  assert.equal(a.setIconCalls, calls, 'no repaint when nothing changed');

  updateMapSelection(null);
  assert.equal(ledOf(a.icon, '10.0.0.1'), MARKER_COLORS.scanned.background);
});

test('selecting a device whose marker is not on the map is still remembered', () => {
  // The Map view may never have been opened; the first renderMapMarkers must paint it green.
  const { updateMapSelection, mkMarker, MARKER_COLORS } = load();
  updateMapSelection('10.9.9.9');
  const late = mkMarker('10.9.9.9', SCANNED, false);
  updateMapSelection('10.9.9.9'); // no-op, already selected
  assert.equal(late.setIconCalls, 0);
  const render = src.match(/window\.renderMapMarkers = function[\s\S]*?\n\};/)[0];
  assert.match(render, /icon: rackIcon\(state\)/, 'renderMapMarkers must build each rack against the tracked selection');
  assert.match(src, /selectedIp: selectedMapIp,/);
  assert.ok(MARKER_COLORS.selected);
});

// ---- the diagram and the Map must agree on which device is open ----

const graphSrc = fs.readFileSync(new URL('../graph.js', import.meta.url), 'utf8');
const drawerSrc = fs.readFileSync(new URL('../drawer.js', import.meta.url), 'utf8');
const indexSrc = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');

// The diagram marks selection with a ring around the card (topology-style.js drawNodeCard), in the
// Map marker's selected green, rather than refilling the node.
const TopologyStyle = createRequire(import.meta.url)('../topology-style.js');

test('the diagram rings the selected node in the same green as the map marker', () => {
  const { MARKER_COLORS } = load();
  assert.equal(TopologyStyle.COLORS.selected.toLowerCase(), MARKER_COLORS.selected.background.toLowerCase());
  const styleSrc = fs.readFileSync(new URL('../topology-style.js', import.meta.url), 'utf8');
  const draw = styleSrc.match(/function drawNodeCard\([\s\S]*?\n    \}/)[0];
  assert.match(draw, /if \(state\.selected\) \{[\s\S]*?strokeStyle = COLORS\.selected/, 'selection strokes a ring');
});

test('selection is drawn from vis-network state, so no colour rewrite can drop it', () => {
  // Every node is a custom card whose renderer reads args.state.selected each frame; nodes do not
  // carry their own highlight colour that a VLAN or diagnostics repaint could overwrite.
  assert.match(graphSrc, /nodes: \{ shape: 'custom', ctxRenderer: deviceCtxRenderer/);
  assert.match(graphSrc, /selected: args\.state\.selected/);
  assert.doesNotMatch(graphSrc, /background: '#4CAF50'/, 'no green fill on selection');
});

test('a cluster placeholder keeps its own colour when selected', () => {
  const cluster = graphSrc.match(/color: \{ background: '#2a2617'[^\n]*/)[0];
  assert.match(cluster, /highlight: \{ background: '#2a2617', border: '#d9b34e' \}/);
});

test('opening the drawer from anywhere selects the diagram node too', () => {
  const fn = drawerSrc.match(/window\.openRightDrawer = function[\s\S]*?\n\};/)[0];
  assert.match(fn, /network\.selectNodes\(\[String\(ip\)\]\)/);
  assert.match(fn, /nodesDataset\.get\(String\(ip\)\)/, 'guarded: a node inside a collapsed cluster does not exist');
});

test('a focused port does not draw the UA focus ring over the panel art', () => {
  // Every port carries tabindex; the default ring is a ~3px band around a ~12px jack.
  assert.match(indexSrc, /svg\.chassis-svg \.port-el:focus \{ outline: none; \}/);
  assert.match(indexSrc, /\.port-el:focus-visible \.port-body[^\n]*stroke-width: \.7;/);
});

/* ---- marker labels ----
   Hostname labels hang under each rack and bury a campus-sized fleet at the initial fit's
   zoom. They are gated by a class on the map container, the only checkable part without a browser. */

test('marker labels are hidden below a zoom threshold', () => {
  assert.match(src, /var LABEL_MIN_ZOOM = \d+;/);
  const fn = src.match(/function applyLabelVisibility\(\)[\s\S]*?\n\}/)[0];
  assert.match(fn, /getZoom\(\) < LABEL_MIN_ZOOM/);
  assert.match(fn, /classList\.toggle\('hide-marker-labels'/);
  // Without the CSS rule the class is inert, and the JS alone would look correct.
  assert.match(indexSrc, /\.hide-marker-labels \.map-marker-label \{ display: none; \}/);
});

test('label visibility is re-evaluated on zoom and after a re-render', () => {
  assert.match(src, /leafletMap\.on\('zoomend', applyLabelVisibility\)/);
  // Both the zoom and the marker count decide it, and fitBounds runs inside renderMapMarkers.
  const render = src.match(/window\.renderMapMarkers = function[\s\S]*?\n\};/)[0];
  assert.match(render, /applyLabelVisibility\(\)/);
});

test('a handful of markers keep their labels at every zoom', () => {
  // The problem is density, not zoom: a few markers never overlap.
  assert.match(src, /var LABEL_ALWAYS_BELOW = \d+;/);
  assert.match(src, /mapMarkersByIp\.size >= LABEL_ALWAYS_BELOW/);
});

const num = (re) => Number(src.match(re)[1]);

test('the map zooms past the last real OSM tile', () => {
  // Leaflet upscales beyond maxNativeZoom; without it every tile past 19 would 404.
  const maxZoom = num(/var MAX_MAP_ZOOM = (\d+);/);
  const native = num(/maxNativeZoom: (\d+),/);
  assert.equal(native, 19, "OSM's last served zoom level");
  assert.ok(maxZoom > native, `maxZoom ${maxZoom} must exceed maxNativeZoom ${native}`);
  assert.match(src, /maxZoom: MAX_MAP_ZOOM,/);
});

test('labels become reachable before the map runs out of zoom', () => {
  const maxZoom = num(/var MAX_MAP_ZOOM = (\d+);/);
  const labelZoom = num(/var LABEL_MIN_ZOOM = (\d+);/);
  assert.ok(labelZoom <= maxZoom, `labels at ${labelZoom} are unreachable below maxZoom ${maxZoom}`);
});

test('revealing a device zooms in far enough to show its name', () => {
  // Revealing a marker with its label suppressed would look like a jump to an unnamed dot.
  const fn = src.match(/window\.revealDeviceOnMap = function[\s\S]*?\n\};/)[0];
  assert.match(fn, /Math\.max\(leafletMap\.getZoom\(\), LABEL_MIN_ZOOM\)/);
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

// map.js is bound to the map engine (geo-map.js), so the colour decision, the rack icon and the selection updater are lifted
// out and run against a stub GeoMap/marker with the real map-racks.js: which colour a device's LEDs get,
// and that only the racks involved repaint.
const src = fs.readFileSync(new URL('../map.js', import.meta.url), 'utf8');
const require = createRequire(import.meta.url);
const MapRacks = require('../map-racks.js');
const MapCluster = require('../map-cluster.js');

function load() {
  const L = { divIcon: (opts) => opts };
  const markers = new Map();
  // One rack marker per call; every IP passed shares it, as devices in one closet do.
  const mkRack = (devices, dimmed = []) => {
    const placements = devices.map(([ip, meta]) => ({ ip, lat: 1, lng: 2, hostname: meta.hostname || ip, device: { StackMembers: [{ FPC: '0', Role: 'Standalone' }] } }));
    const rack = MapRacks.groupRacks(placements)[0];
    const m = { _rackState: { rack, dimmedIps: new Set(dimmed) }, icon: null, setIconCalls: 0, z: 0 };
    m.setIcon = (icon) => { m.icon = icon; m.setIconCalls++; };
    m.setZIndexOffset = (z) => { m.z = z; };
    devices.forEach(([ip]) => markers.set(ip, m));
    return m;
  };
  const mkMarker = (ip, meta, dimmedByVlan) => mkRack([[ip, meta]], dimmedByVlan ? [ip] : []);
  const pick = (re) => src.match(re)[0];
  const body = [
    pick(/var selectedMapIp = null;/),
    pick(/var mapPathIps = \[\];/),
    pick(/var SELECTED_RACK_Z = \d+;/),
    pick(/function rackHoldsSelection\(state\)[\s\S]*?\n\}/),
    pick(/function bubbleHoldsSelection\(state\)[\s\S]*?\n\}/),
    pick(/var mapDimmedIps = new Set\(\);/),
    pick(/function bubbleIcon\(state\)[\s\S]*?\n\}/),
    pick(/function mapSelectedIps\(\)[\s\S]*?\n\}/),
    pick(/function rackIcon\(state\)[\s\S]*?\n\}/),
    pick(/window\.updateMapSelection = function[\s\S]*?\n\};/),
    pick(/function repaintRacksOf\(ips\)[\s\S]*?\n\}/),
    'var mapFocusKey = "";',
    'function mapLayerOn() { return true; } function applyMapFocus() { calls.focus++; } function scheduleMapLabels() { calls.labels++; }',
    'function revealIfGrouped(ip) { calls.reveal.push(ip); }',
    'return { rackIcon, bubbleIcon, updateMapSelection: window.updateMapSelection, SELECTED_RACK_Z, get selectedMapIp() { return selectedMapIp; }, setDimmed(s) { mapDimmedIps = s; } };',
  ].join('\n');
  const calls = { focus: 0, labels: 0, reveal: [] };
  const clusters = new Map();
  // A group bubble over these racks, as applyClusters makes one.
  const mkBubble = (id, rackMarkers) => {
    const racks = rackMarkers.map(m => m._rackState.rack);
    const entries = racks.flatMap(r => r.devices);
    const b = { id, racks, ips: entries.map(e => e.ip), model: MapCluster.bubbleModel(entries) };
    const m = { _bubble: b, icon: null, setIconCalls: 0, z: 0 };
    m.setIcon = (icon) => { m.icon = icon; m.setIconCalls++; };
    m.setZIndexOffset = (z) => { m.z = z; };
    clusters.set(id, m);
    return m;
  };
  const api = new Function('GeoMap', 'mapMarkersByIp', 'mapClusterMarkers', 'window', 'calls', body)(L, markers, clusters, { MapRacks, MapCluster }, calls);
  return { ...api, markers, mkMarker, mkRack, mkBubble, calls };
}

// Whether the given device's block in a rack icon carries the selection ring.
const ringed = (icon, ip) => new RegExp('class="dm-dev selected[^"]*" data-ip="' + ip.replace(/\./g, '\\.') + '"').test(icon.html)
  && /class="dm-ring"/.test(icon.html);
const SCANNED = { scanned: true, isStack: false, hostname: 'sw1' };

test('a selected device is ringed in the selection green, whatever else is true of it', () => {
  const { rackIcon, mkRack } = load();
  const DM = createRequire(import.meta.url)('../device-marker.js');
  const m = mkRack([['10.0.0.1', SCANNED]], ['10.0.0.1']);
  const plain = rackIcon(m._rackState);
  assert.ok(!ringed(plain, '10.0.0.1'));
  m._rackState.rack._model = null;
  const sel = load();
  const m2 = sel.mkRack([['10.0.0.1', SCANNED]], ['10.0.0.1']);
  sel.updateMapSelection('10.0.0.1');
  assert.ok(ringed(m2.icon, '10.0.0.1'), 'selected and VLAN-dimmed: still ringed');
  assert.match(DM.css(), new RegExp('\\.dm-ring\\{border:2\\.5px solid ' + DM.COLORS.selected));
});

test('the rack icon is the shared marker with an empty label slot, sized by CSS', () => {
  const { rackIcon, mkRack } = load();
  const m = mkRack([['10.0.0.1', SCANNED], ['10.0.0.2', { scanned: true, isStack: true, hostname: 'vc' }]], ['10.0.0.1']);
  const icon = rackIcon(m._rackState);
  assert.equal(icon.iconSize, null, 'CSS sizes and scales the marker');
  assert.equal(icon.className, 'dm-icon');
  assert.match(icon.html, /^<div class="dm-wrap"><div class="dm"/);
  assert.match(icon.html, /<div class="dm-label" hidden><\/div><\/div>$/, 'the label is filled in by the placement pass, as text');
  assert.match(icon.html, /class="dm-dev vlan-dimmed" data-ip="10\.0\.0\.1"/);
  assert.doesNotMatch(icon.html, /class="dm-dev[^"]*vlan-dimmed[^"]*" data-ip="10\.0\.0\.2"/);
  const all = mkRack([['10.0.0.3', SCANNED]], ['10.0.0.3']);
  assert.match(rackIcon(all._rackState).html, /class="dm-label vlan-dimmed"/, 'a fully dimmed marker dims its label too');
});

test('changing selection repaints only the racks involved', () => {
  const { updateMapSelection, mkMarker, markers, SELECTED_RACK_Z, calls } = load();
  const a = mkMarker('10.0.0.1', SCANNED, false);
  const b = mkMarker('10.0.0.2', SCANNED, false);
  const untouched = mkMarker('10.0.0.3', SCANNED, false);

  updateMapSelection('10.0.0.1');
  assert.ok(ringed(a.icon, '10.0.0.1'));
  assert.equal(a.z, SELECTED_RACK_Z, 'the selected rack is lifted above its neighbours');
  assert.ok(calls.labels > 0 && calls.focus > 0, 'the labels and the focus follow the selection');

  updateMapSelection('10.0.0.2');
  assert.ok(ringed(b.icon, '10.0.0.2'));
  assert.ok(!ringed(a.icon, '10.0.0.1'), 'the previous selection reverts');
  assert.equal(a.z, 0);
  assert.equal(untouched.setIconCalls, 0, 'every other marker is left alone');
  assert.equal(markers.size, 3);
});

test('moving the selection between two devices in one rack repaints it once', () => {
  const { updateMapSelection, mkRack } = load();
  const rack = mkRack([['10.0.0.1', SCANNED], ['10.0.0.2', SCANNED]]);
  updateMapSelection('10.0.0.1');
  const calls = rack.setIconCalls;
  updateMapSelection('10.0.0.2');
  assert.equal(rack.setIconCalls, calls + 1);
  assert.ok(ringed(rack.icon, '10.0.0.2'));
  assert.doesNotMatch(rack.icon.html, /class="dm-dev selected[^"]*" data-ip="10\.0\.0\.1"/);
});

test('closing the drawer clears the highlight, and re-selecting the same device is a no-op', () => {
  const { updateMapSelection, mkMarker } = load();
  const a = mkMarker('10.0.0.1', SCANNED, false);

  updateMapSelection('10.0.0.1');
  const calls = a.setIconCalls;
  updateMapSelection('10.0.0.1');
  assert.equal(a.setIconCalls, calls, 'no repaint when nothing changed');

  updateMapSelection(null);
  assert.ok(!ringed(a.icon, '10.0.0.1'));
});

test('a selected device inside a group bubble gives the bubble the selection ring, and asks to reveal it', () => {
  const api = load();
  const a = api.mkMarker('10.0.0.1', SCANNED, false);
  const b = api.mkMarker('10.0.0.2', { scanned: true, isStack: false, hostname: 'sw2' }, false);
  const other = api.mkMarker('10.0.0.9', SCANNED, false);
  const bubble = api.mkBubble('cl:a', [a, b]);
  const lone = api.mkBubble('cl:z', [other]);
  assert.doesNotMatch(api.bubbleIcon(bubble._bubble).html, /class="dm-ring"/);
  api.updateMapSelection('10.0.0.2');
  assert.match(bubble.icon.html, /class="dm dmc selected/);
  assert.match(bubble.icon.html, /class="dm-ring"/);
  assert.equal(bubble.z, api.SELECTED_RACK_Z, 'lifted like a selected rack');
  assert.equal(lone.setIconCalls, 0, 'a bubble without the selection is left alone');
  assert.deepEqual(api.calls.reveal, ['10.0.0.2'], 'the selection asks the map to bring its rack out of the bubble');
  api.updateMapSelection(null);
  assert.doesNotMatch(bubble.icon.html, /class="dm-ring"/);
  assert.equal(bubble.z, 0);
});

test('a bubble is VLAN-dimmed only when every member is', () => {
  const api = load();
  const a = api.mkMarker('10.0.0.1', SCANNED, false);
  const b = api.mkMarker('10.0.0.2', SCANNED, false);
  const bubble = api.mkBubble('cl:a', [a, b]);
  api.setDimmed(new Set(['10.0.0.1']));
  assert.doesNotMatch(api.bubbleIcon(bubble._bubble).html, /vlan-dimmed/);
  api.setDimmed(new Set(['10.0.0.1', '10.0.0.2']));
  const html = api.bubbleIcon(bubble._bubble).html;
  assert.match(html, /class="dm dmc vlan-dimmed"/);
  assert.match(html, /class="dm-label vlan-dimmed"/);
});

test('selecting a device whose marker is not on the map is still remembered', () => {
  // The Map view may never have been opened; the first renderMapMarkers must paint it selected.
  const api = load();
  api.updateMapSelection('10.9.9.9');
  const late = api.mkMarker('10.9.9.9', SCANNED, false);
  api.updateMapSelection('10.9.9.9'); // no-op, already selected
  assert.equal(late.setIconCalls, 0);
  assert.ok(ringed(api.rackIcon(late._rackState), '10.9.9.9'));
  const render = src.match(/window\.renderMapMarkers = function[\s\S]*?\n\};/)[0];
  assert.match(render, /icon: rackIcon\(state\)/, 'renderMapMarkers must build each rack against the tracked selection');
  assert.match(src, /selectedIps: mapSelectedIps\(\),/);
});

// ---- the diagram and the Map must agree on which device is open ----

const graphSrc = fs.readFileSync(new URL('../graph.js', import.meta.url), 'utf8');
const drawerSrc = fs.readFileSync(new URL('../drawer.js', import.meta.url), 'utf8');
const indexSrc = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');

// Both views draw the one marker of device-marker.js, so the ring is the same green by construction:
// the canvas painter strokes COLORS.selected, the DOM painter's stylesheet borders .dm-ring with it.
const DeviceMarker = createRequire(import.meta.url)('../device-marker.js');

test('the diagram rings the selected node in the same green as the map marker', () => {
  const dmSrc = fs.readFileSync(new URL('../device-marker.js', import.meta.url), 'utf8');
  const draw = dmSrc.match(/function drawMarker\([\s\S]*?\n    \}/)[0];
  assert.match(draw, /isSel\(dev\.entry\.ip\)[\s\S]*?strokeStyle = COLORS\.selected/, 'selection strokes a ring');
  assert.ok(DeviceMarker.css().includes('solid ' + DeviceMarker.COLORS.selected));
  assert.match(graphSrc, /DM\.drawMarker\(/);
  assert.match(src, /window\.MapRacks\.rackHtml\(/);
});

test('selection is drawn from vis-network state, so no colour rewrite can drop it', () => {
  // Every node is a custom card whose renderer reads args.state.selected each frame; nodes do not
  // carry their own highlight colour that a VLAN or diagnostics repaint could overwrite.
  assert.match(graphSrc, /nodes: \{ shape: 'custom', ctxRenderer: deviceCtxRenderer/);
  assert.match(graphSrc, /selected: !!args\.state\.selected/);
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
   Every marker is labelled by label-declutter.js; the map re-places the labels after a move, and
   during a zoom at most once a frame. */

test('map labels are placed by the shared declutter, on zoom, pan and after a re-render', () => {
  assert.match(src, /geoMap\.on\('zoom', scheduleMapLabels\)/);
  assert.match(src, /geoMap\.on\('moveend resize', scheduleMapLabels\)/);
  assert.match(src, /LD\.declutter\(items, \{ measure: mapMeasureText/);
  const sched = src.match(/function scheduleMapLabels\(\)[\s\S]*?\n\}/)[0];
  assert.match(sched, /mapLabelState\.frame !== null\) return;/, 'one pass a frame');
  assert.match(sched, /requestAnimationFrame/);
  const apply = src.match(/window\.applyMapLayers = function[\s\S]*?\n\};/)[0];
  assert.match(apply, /scheduleMapLabels\(\)/);
});

test('map label text is written as text, never markup', () => {
  const paint = src.match(/function paintMapLabel\(marker, p\)[\s\S]*?\n\}/)[0];
  assert.match(paint, /textContent = l\.text/);
  assert.doesNotMatch(paint, /innerHTML/);
});

const num = (re) => Number(src.match(re)[1]);

test('the map zooms past the last real tile of either basemap', () => {
  // The online OSM source stops at 19 and the offline extract at 15: past them MapLibre enlarges the
  // last tiles rather than leaving the closets without a map.
  const maxZoom = num(/var MAX_MAP_ZOOM = (\d+);/);
  const geoSrc = fs.readFileSync(new URL('../geo-map.js', import.meta.url), 'utf8');
  assert.match(geoSrc, /tileSize: 256, maxzoom: 19,/, "OSM's last served zoom level");
  assert.ok(maxZoom > 19);
  assert.match(src, /maxZoom: MAX_MAP_ZOOM \}\);/);
});

test('revealing a device zooms in to full marker detail, within the map\'s zoom range', () => {
  const maxZoom = num(/var MAX_MAP_ZOOM = (\d+);/);
  const revealZoom = num(/var REVEAL_MIN_ZOOM = (\d+);/);
  assert.ok(revealZoom <= maxZoom);
  assert.equal(DeviceMarker.markerScale('map', revealZoom).lod, 'full');
  const fn = src.match(/window\.revealDeviceOnMap = function[\s\S]*?\n\};/)[0];
  assert.match(fn, /Math\.max\(geoMap\.getZoom\(\), REVEAL_MIN_ZOOM\)/);
});

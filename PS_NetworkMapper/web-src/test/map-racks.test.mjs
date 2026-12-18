import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

// map-racks.js: which placed devices share one rack marker on the Map, the 1U units each draws, and
// the marker HTML (assigned through Leaflet's innerHTML, so every device-supplied string is escaped).
const require = createRequire(import.meta.url);
const R = require('../map-racks.js');

const member = (FPC, Role, extra = {}) => ({ FPC: String(FPC), Role, Serial: 'S' + FPC, Model: 'EX4300-48P', Status: 'Prsnt', ...extra });
const VC = {
  DeviceIP: '10.0.0.5', Hostname: 'vc1',
  // Out of order on purpose: PowerShell hands members over in whatever order the CLI printed them.
  StackMembers: [member(2, 'Linecard'), member(0, 'Master'), member(10, 'Linecard'), member(1, 'Backup')],
};
const STANDALONE = { DeviceIP: '10.0.0.7', Hostname: 'sw7', StackMembers: [member(0, 'Standalone')] };
const at = (device, lat, lng, extra = {}) => ({ ip: device.DeviceIP, lat, lng, device, hostname: device.Hostname, ...extra });

// ---- units ----

test('a virtual chassis gives one unit per member, top to bottom in member-id order', () => {
  const units = R.buildRackUnits(VC);
  assert.deepEqual(units.map(u => u.member), [0, 1, 2, 10], 'numeric order, so 10 sorts after 2');
});

test('master and backup are tagged M and B; linecards carry no tag', () => {
  const units = R.buildRackUnits(VC);
  assert.deepEqual(units.map(u => u.role), ['M', 'B', '', '']);
  assert.equal(R.roleTag('Master*'), 'M');
  assert.equal(R.roleTag('backup'), 'B');
  assert.equal(R.roleTag(null), '');
});

test('a standalone switch is a single unit with no role tag', () => {
  const units = R.buildRackUnits(STANDALONE);
  assert.equal(units.length, 1);
  assert.equal(units[0].member, 0);
  assert.equal(units[0].role, '');
  // A one-member chassis that still calls itself Master has no peer to be master of.
  assert.equal(R.buildRackUnits({ StackMembers: [member(0, 'Master')] })[0].role, '');
});

test('a device with no usable member record still gets one clickable unit', () => {
  for (const device of [{}, { StackMembers: null }, { StackMembers: [] }, { StackMembers: [{ FPC: 'x' }] }]) {
    const units = R.buildRackUnits(device);
    assert.equal(units.length, 1);
    assert.equal(units[0].member, null);
  }
  // ConvertTo-Json hands a one-element array over as a bare object.
  assert.equal(R.buildRackUnits({ StackMembers: member(3, 'Standalone') })[0].member, 3);
});

test('member state: Prsnt is present, any other Status is absent, no Status is unknown', () => {
  assert.equal(R.memberState('Prsnt'), 'present');
  assert.equal(R.memberState('prsnt'), 'present');
  assert.equal(R.memberState('NotPrsnt'), 'absent');
  assert.equal(R.memberState(undefined), 'unknown', 'a snapshot from before Status was captured is unmeasured');
  const units = R.buildRackUnits({ StackMembers: [member(0, 'Master'), member(1, 'Backup', { Status: 'NotPrsnt' })] });
  assert.deepEqual(units.map(u => u.state), ['present', 'absent']);
});

// ---- grouping ----

test('devices at exactly the same coordinates share one rack; others get their own', () => {
  const b = { ...STANDALONE, DeviceIP: '10.0.0.8', Hostname: 'sw8' };
  const c = { ...STANDALONE, DeviceIP: '10.0.0.9', Hostname: 'sw9' };
  const racks = R.groupRacks([at(VC, 47.1, -122.1), at(b, 47.1, -122.1), at(c, 47.1, -122.10001)]);
  assert.equal(racks.length, 2);
  assert.deepEqual(racks[0].devices.map(d => d.ip), ['10.0.0.8', '10.0.0.5'], 'sw8 sorts before vc1');
  assert.deepEqual(racks[1].devices.map(d => d.ip), ['10.0.0.9'], 'a near miss is a different closet');
});

test('a virtual chassis on its own is one rack, not one per member', () => {
  const racks = R.groupRacks([at(VC, 1, 2)]);
  assert.equal(racks.length, 1);
  assert.equal(racks[0].devices.length, 1);
  assert.equal(racks[0].devices[0].units.length, 4);
});

test('devices inside a rack are ordered by name, then IP, whatever the snapshot order', () => {
  const mk = (ip, name) => ({ DeviceIP: ip, Hostname: name, StackMembers: [member(0, 'Standalone')] });
  const order = (list) => R.groupRacks(list)[0].devices.map(d => d.ip);
  const list = [at(mk('10.0.0.3', 'Bravo'), 1, 1), at(mk('10.0.0.1', 'alpha'), 1, 1), at(mk('10.0.0.2', 'Unknown'), 1, 1)];
  // An Unknown hostname sorts by its IP, which is what the label shows for it.
  assert.deepEqual(order(list), ['10.0.0.2', '10.0.0.1', '10.0.0.3']);
  assert.deepEqual(order(list.slice().reverse()), ['10.0.0.2', '10.0.0.1', '10.0.0.3']);
});

test('a separated device gets a rack of its own even at a shared spot (Edit position)', () => {
  const b = { ...STANDALONE, DeviceIP: '10.0.0.8', Hostname: 'sw8' };
  const racks = R.groupRacks([at(VC, 1, 2), at(b, 1, 2)], { separate: new Set(['10.0.0.8']) });
  assert.equal(racks.length, 2);
  assert.ok(racks.some(r => r.key === 'solo:10.0.0.8' && r.devices.length === 1));
  assert.deepEqual([racks[0].lat, racks[0].lng], [1, 2], 'it keeps its coordinates');
});

test('a shared closet is labelled with every device, capped; then the first name with a count', () => {
  const DM = require('../device-marker.js');
  const mk = (n) => ({ ...STANDALONE, DeviceIP: '10.0.0.' + n, Hostname: 'h' + n });
  const variants = (n) => DM.labelVariants(R.rackModel(R.groupRacks(Array.from({ length: n }, (_, i) => at(mk(i + 1), 1, 1)))[0]).model)
    .map(v => v.map(l => l.text));
  assert.deepEqual(variants(1)[0], ['h1', '10.0.0.1'], 'a lone device: name and IP');
  assert.deepEqual(variants(3)[0], ['h1', 'h2', 'h3']);
  assert.deepEqual(variants(5)[0], ['h1', 'h2', '+3 more']);
  assert.deepEqual(variants(5)[1], ['h1 +4'], 'the first fallback: one line');
  const unknown = DM.labelVariants(R.rackModel(R.groupRacks([at({ ...STANDALONE, DeviceIP: '10.0.0.9', Hostname: 'Unknown' }, 1, 1)])[0]).model);
  assert.equal(unknown[0][0].text, '10.0.0.9', 'no hostname: the IP names it');
});

// ---- HTML ----

const ipsInOrder = (html) => [...html.matchAll(/class="dm-unit[^"]*" data-ip="([^"]+)"/g)].map(m => m[1]);

test('each device\'s units stay contiguous, with one divider between devices', () => {
  const b = { DeviceIP: '10.0.0.9', Hostname: 'zz', StackMembers: [member(0, 'Master'), member(1, 'Backup')] };
  const [rack] = R.groupRacks([at(b, 1, 1), at(VC, 1, 1)]);
  const html = R.rackHtml(rack, {});
  assert.deepEqual(ipsInOrder(html), ['10.0.0.5', '10.0.0.5', '10.0.0.5', '10.0.0.5', '10.0.0.9', '10.0.0.9']);
  assert.equal((html.match(/class="dm-divider"/g) || []).length, 1);
  assert.deepEqual([...html.matchAll(/dm-num">([^<]*)</g)].map(m => m[1]), ['0', '1', '2', '10', '0', '1']);
  assert.deepEqual([...html.matchAll(/dm-role">([^<]*)</g)].map(m => m[1]), ['M', 'B', '', '', 'M', 'B']);
});

test('each unit\'s hover text names its device, IP, member and role', () => {
  const [rack] = R.groupRacks([at(VC, 1, 1)]);
  const titles = [...R.rackHtml(rack, { health: false }).matchAll(/title="([^"]*)"/g)].map(m => m[1]);
  assert.equal(titles[0], 'vc1 (10.0.0.5) - member 0 Master - EX4300-48P');
  assert.equal(titles[1], 'vc1 (10.0.0.5) - member 1 Backup - EX4300-48P');
});

test('LEDs show presence: lit for a present member, the absent colour for a missing one', () => {
  const DM = require('../device-marker.js');
  const dev = { DeviceIP: '10.0.0.5', Hostname: 'vc1', StackMembers: [member(0, 'Master'), member(1, 'Backup', { Status: 'NotPrsnt' })] };
  const [rack] = R.groupRacks([at(dev, 1, 1)]);
  const html = R.rackHtml(rack, {});
  const leds = [...html.matchAll(/dm-led" style="background:([^;]+);/g)].map(m => m[1]);
  assert.deepEqual(leds, [DM.COLORS.ledOn, R.ABSENT_LED]);
  assert.match(html, /dm-unit absent"/);
  assert.match(html, /NOT PRESENT/);
});

test('selection and VLAN dimming mark the device block, not the whole rack', () => {
  const b = { ...STANDALONE, DeviceIP: '10.0.0.8', Hostname: 'sw8' };
  const [rack] = R.groupRacks([at(VC, 1, 1), at(b, 1, 1)]);
  const html = R.rackHtml(rack, { selectedIps: new Set(['10.0.0.8']), dimmedIps: new Set(['10.0.0.5']), health: false });
  assert.match(html, /class="dm-dev selected" data-ip="10\.0\.0\.8"/);
  assert.match(html, /class="dm-dev vlan-dimmed" data-ip="10\.0\.0\.5"/);
  assert.equal((html.match(/class="dm-ring"/g) || []).length, 1, 'one selection ring, round the selected device only');
  assert.match(html, /^<div class="dm" /, 'the cabinet itself dims only when every device in it is dimmed');
  assert.match(R.rackHtml(rack, { dimmedIps: new Set(['10.0.0.5', '10.0.0.8']) }), /^<div class="dm vlan-dimmed" /);
});

test('device-supplied text is escaped everywhere it reaches the HTML', () => {
  const evil = {
    DeviceIP: '10.0.0.1"><img src=x onerror=alert(1)>', Hostname: '<script>alert(1)</script>',
    StackMembers: [member(0, 'Master', { Model: '"><b>', Role: 'Master<i>' }), member(1, '<svg onload=x>', { FPC: '1' })],
  };
  const [rack] = R.groupRacks([at(evil, 1, 1)]);
  const html = R.rackHtml(rack, { selectedIps: new Set([evil.DeviceIP]) });
  assert.doesNotMatch(html, /<script|<img|<svg|<b>|<i>/);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/, 'the hover text shows the hostname literally');
  assert.match(html, /data-ip="10\.0\.0\.1&quot;&gt;&lt;img/);
  // Every attribute value stays one attribute: no raw quote survives inside a value.
  for (const m of html.matchAll(/(\w[\w-]*)="([^"]*)"/g)) assert.doesNotMatch(m[2], /[<>]/, m[0]);
  assert.equal(R.esc(`<>&"'`), '&lt;&gt;&amp;&quot;&#39;');
  assert.equal(R.esc(null), '');
});

// ---- wiring the browser build depends on ----

const mapSrc = fs.readFileSync(new URL('../map.js', import.meta.url), 'utf8');
const indexSrc = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');

test('index.html loads map-racks.js before map.js', () => {
  const racks = indexSrc.indexOf('<script src="map-racks.js"></script>');
  assert.ok(racks > 0);
  assert.ok(racks < indexSrc.indexOf('<script src="map.js"></script>'));
});

test('the basemap is dark by its own style: no CSS filter on the map, OSM attribution kept', () => {
  const geoSrc = fs.readFileSync(new URL('../geo-map.js', import.meta.url), 'utf8');
  // A filter on the canvas or the markers would recolour the status LEDs and the links.
  assert.doesNotMatch(indexSrc, /#mapview(\.gm-map)?( \.(maplibregl-canvas|maplibregl-canvas-container|gm-marker|gm-pane)[^{]*)?\s*\{[^}]*filter/);
  assert.doesNotMatch(indexSrc, /\.maplibregl-ctrl-attrib[^{]*\{[^}]*display:\s*none/, 'OSM attribution stays visible');
  // The online fallback is inverted by raster paint, and is the only outside tile host.
  assert.match(geoSrc, /'raster-brightness-min': 0\.9, 'raster-brightness-max': 0\.08/);
  const hosts = [...(geoSrc + mapSrc).matchAll(/https:\/\/([^/'"]+)\/\{z\}/g)].map(m => m[1]);
  assert.deepEqual([...new Set(hosts)], ['tile.openstreetmap.org']);
  // The chain: the offline extract first, then online, then the chart.
  assert.match(mapSrc, /geoMap\.basemapChain\(function \(\) \{\s*return fetch\('\/api\/basemap\/status'\)/);
});

test('edges are drawn as GL lines, one line per pair of drawn markers', () => {
  assert.match(mapSrc, /GeoMap\.map\('mapview', \{/);
  const render = mapSrc.match(/window\.renderMapMarkers = function[\s\S]*?\n\};/)[0];
  assert.match(render, /if \(ka === kb\) return;/, 'a link inside one rack has no length');
  // Bundled per pair of drawn ends (racks or group bubbles), and never hit-tested.
  const rebuild = mapSrc.match(/function rebuildMapEdges\(\)[\s\S]*?\n\}/)[0];
  assert.match(rebuild, /MapCluster\.aggregateLinks\(mapRawLinks,/);
  assert.match(rebuild, /GeoMap\.polyline\(\[from, to\], Object\.assign\(\{ interactive: false \}/);
});

test('every IP in a rack maps to the rack marker, so selection and reveal find it', () => {
  const render = mapSrc.match(/window\.renderMapMarkers = function[\s\S]*?\n\};/)[0];
  assert.match(render, /rack\.devices\.forEach\(function \(d\) \{\s*mapMarkersByIp\.set\(d\.ip, marker\);/);
  assert.match(render, /window\.openRightDrawer\(ip\);/);
});

test('the location editor lets clicks through the racks while it waits for a pin', () => {
  assert.match(mapSrc, /classList\.add\('map-placing'\)/);
  assert.match(mapSrc, /classList\.remove\('map-placing'\)/);
  assert.match(indexSrc, /\.map-placing \.dm-icon[^{]*\{ pointer-events: none; \}/);
});

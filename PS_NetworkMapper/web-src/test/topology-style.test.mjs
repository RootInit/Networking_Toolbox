import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

// topology-style.js: the diagram's visual encodings. Pure, so each mapping is checked directly; the
// canvas drawing runs against a recording stub context.
const require = createRequire(import.meta.url);
const TS = require('../topology-style.js');
const { shortLabel, buildSwitchMapNodeMeta } = require('../topology-graph.js');
const { computeGraphRoot, roleRank } = require('../graph-layout.js');

// ---- labels ----

test('shortLabel drops the domain suffix and keeps the full name out of the card', () => {
  assert.equal(shortLabel('uw-cmu-dist01.washington.edu', '10.0.0.1'), 'uw-cmu-dist01');
  assert.equal(shortLabel('sw1', '10.0.0.1'), 'sw1');
  assert.equal(shortLabel('Unknown', '10.0.0.9'), '10.0.0.9', 'no name: the IP');
  assert.equal(shortLabel('', '10.0.0.9'), '10.0.0.9');
  assert.equal(shortLabel(null, '10.0.0.9'), '10.0.0.9');
  assert.equal(shortLabel('10.1.2.3', 'x'), '10.1.2.3', 'an IP-shaped hostname is not cut at its first dot');
  assert.equal(shortLabel('fe80::1', 'x'), 'fe80::1');
  const long = shortLabel('a-really-long-hostname-for-a-closet-switch', 'x');
  assert.equal(long.length, 22);
  assert.equal(long, 'a-really-long-h…switch', 'cut in the middle, keeping the end that numbers the unit');
});

test('node metadata carries what the card and its tooltip show', () => {
  const topo = [
    { DeviceIP: '10.0.0.1', Hostname: 'core1.example.net', ScanStatus: 'Partial',
      StackMembers: [{ FPC: '0', Model: 'EX4650-48Y' }, { FPC: '1', Model: 'EX4650-48Y' }],
      Neighbors: [
        { ManagementIP: '10.0.0.50', Hostname: 'ap1', Description: 'Aruba AP-515', Reachable: false },
        { ManagementIP: '10.0.0.60', Hostname: 'mystery' },
      ] },
  ];
  const meta = buildSwitchMapNodeMeta(topo);
  const core = meta.get('10.0.0.1');
  assert.equal(core.label, 'core1');
  assert.equal(core.hostname, 'core1.example.net');
  assert.equal(core.memberCount, 2);
  assert.equal(core.model, 'EX4650-48Y');
  assert.equal(core.scanStatus, 'Partial');
  assert.equal(meta.get('10.0.0.50').description, 'Aruba AP-515');
  assert.equal(meta.get('10.0.0.50').reachable, false);
  assert.equal(meta.get('10.0.0.60').reachable, null, 'not reported either way');
});

// ---- device kind and health ----

test('nodeKind tells a switch, a virtual chassis, an unscanned neighbour and another vendor apart', () => {
  assert.equal(TS.nodeKind({ scanned: true, isStack: false }), 'switch');
  assert.equal(TS.nodeKind({ scanned: true, isStack: true }), 'stack');
  assert.equal(TS.nodeKind({ scanned: false, description: 'Juniper Networks, Inc. ex4300' }), 'unscanned');
  assert.equal(TS.nodeKind({ scanned: false, description: null }), 'unscanned');
  assert.equal(TS.nodeKind({ scanned: false, description: 'Cisco IOS XE Software' }), 'other');
  assert.equal(TS.vendorOf('Arista Networks EOS'), 'Arista');
  assert.equal(TS.vendorOf('something else'), null);
});

test('healthLevel ranks errors over a failed or partial scan over warnings', () => {
  const ok = { scanned: true, scanStatus: 'Ok' };
  assert.equal(TS.healthLevel(ok, { errors: [], warnings: 0 }), 'ok');
  assert.equal(TS.healthLevel(ok, { errors: [], warnings: 2 }), 'warn');
  assert.equal(TS.healthLevel(ok, { errors: ['x'], warnings: 2 }), 'error');
  assert.equal(TS.healthLevel({ scanned: true, scanStatus: 'Partial' }, { errors: [], warnings: 3 }), 'partial');
  assert.equal(TS.healthLevel({ scanned: true, scanStatus: 'ParseError' }, { errors: [] }), 'failed');
  assert.equal(TS.healthLevel({ scanned: true, scanStatus: 'Unreachable' }, { errors: ['x'] }), 'error');
  assert.equal(TS.healthLevel({ scanned: true, scanStatus: null }, null), 'ok', 'an old snapshot with no status');
  assert.equal(TS.healthLevel({ scanned: false, reachable: false }, null), 'unreachable');
  assert.equal(TS.healthLevel({ scanned: false }, null), 'unknown');
  for (const level of ['error', 'failed', 'unreachable', 'partial', 'warn', 'ok', 'unknown']) {
    assert.match(TS.healthStyle(level).color, /^#[0-9a-f]{6}$/i);
  }
  assert.equal(TS.healthStyle('error').color, TS.healthStyle('failed').color, 'both red');
  assert.notEqual(TS.healthStyle('error').dot, TS.healthStyle('failed').dot, 'solid vs ring tells them apart');
});

// ---- link details ----

function row(port, extra) {
  return Object.assign({ Port: port, Admin: 'up', Link: 'up', STP: 'FWD', SpeedNegotiated: null, Bundle: null, BundleMembers: null, Vlans: [] }, extra);
}
function trunkVlans(unit) {
  return [{ Name: 'A', Tag: 10, Unit: unit, Tagged: true, Mode: 'trunk' }, { Name: 'B', Tag: 20, Unit: unit, Tagged: true, Mode: 'trunk' }];
}

const FLEET = [
  { DeviceIP: '10.0.0.1', Hostname: 'core', Interfaces: [
      row('ae0', { BundleMembers: ['et-0/0/0', 'et-0/0/1'], SpeedNegotiated: '20Gbps', Vlans: trunkVlans('ae0.0') }),
      row('et-0/0/0', { Bundle: 'ae0', SpeedNegotiated: '10 Gbps' }),
      row('et-0/0/1', { Bundle: 'ae0', SpeedNegotiated: '10 Gbps' }),
      row('ge-0/0/5', { SpeedNegotiated: '1000 Mbps', Vlans: [{ Name: 'A', Tag: 10, Mode: 'access', Tagged: false }] }),
      row('ge-0/0/6', { Link: 'down' }),
      row('ge-0/0/7'),
      row('vcp-255/1/0'),
    ],
    Neighbors: [
      { LocalPort: 'et-0/0/0.0', RemotePort: 'et-0/0/10', ManagementIP: '10.0.0.2' },
      { LocalPort: 'et-0/0/1.0', RemotePort: 'et-0/0/11', ManagementIP: '10.0.0.2' },
      { LocalPort: 'ge-0/0/5', RemotePort: 'ge-0/0/1', ManagementIP: '10.0.0.3' },
      { LocalPort: 'ge-0/0/6', RemotePort: 'ge-0/0/2', ManagementIP: '10.0.0.4' },
      { LocalPort: 'ge-0/0/7', RemotePort: 'Gi0/1', ManagementIP: '10.9.9.9', Hostname: 'rtr' },
      { LocalPort: 'vcp-255/1/0', ManagementIP: 'Unknown' },
    ] },
  { DeviceIP: '10.0.0.2', Hostname: 'dist', Interfaces: [
      row('ae3', { BundleMembers: ['et-0/0/10', 'et-0/0/11'], STP: 'BLK', Vlans: trunkVlans('ae3.0') }),
      row('et-0/0/10', { Bundle: 'ae3' }), row('et-0/0/11', { Bundle: 'ae3' }),
    ],
    Neighbors: [
      { LocalPort: 'et-0/0/10', RemotePort: 'et-0/0/0', ManagementIP: '10.0.0.1' },
      { LocalPort: 'et-0/0/11', RemotePort: 'et-0/0/1', ManagementIP: '10.0.0.1' },
    ] },
  { DeviceIP: '10.0.0.3', Hostname: 'acc', Interfaces: [
      row('ge-0/0/1', { Vlans: [{ Name: 'A', Tag: 10, Mode: 'access', Tagged: false }] }),
    ], Neighbors: [] },
  { DeviceIP: '10.0.0.4', Hostname: 'acc2', Interfaces: [
      row('ae1', { BundleMembers: ['ge-0/0/2', 'ge-0/0/3'] }), row('ge-0/0/2', { Bundle: 'ae1' }), row('ge-0/0/3', { Bundle: 'ae1', Link: 'down' }),
    ], Neighbors: [] },
];

test('computeLinkDetails collapses a LAG onto its bundle, with member count and aggregate speed', () => {
  const links = TS.computeLinkDetails(FLEET);
  const lag = links.get('10.0.0.1|10.0.0.2');
  assert.deepEqual(lag.aPorts, ['ae0']);
  assert.deepEqual(lag.bPorts, ['ae3']);
  assert.equal(lag.members, 2);
  assert.equal(lag.links, 1);
  assert.equal(lag.speedMbps, 20000);
  assert.equal(lag.mode, 'trunk');
  assert.equal(lag.state, 'blocked', 'the far end is STP-blocking');
});

test('computeLinkDetails reads access mode, a down port, an unscanned far end, and ignores fabric ports', () => {
  const links = TS.computeLinkDetails(FLEET);
  const access = links.get('10.0.0.1|10.0.0.3');
  assert.equal(access.mode, 'access');
  assert.equal(access.speedMbps, 1000, 'either end reporting a speed is enough');
  assert.equal(links.get('10.0.0.1|10.0.0.4').state, 'down');
  const ext = links.get('10.0.0.1|10.9.9.9');
  assert.equal(ext.unscanned, true);
  assert.deepEqual(ext.bPorts, ['Gi0/1'], 'the unscanned end is named from what this side heard');
  assert.equal(links.has('10.0.0.1|Unknown'), false);
});

test('computeLinkDetails marks a bundle with a member down as degraded', () => {
  const topo = [
    { DeviceIP: '10.1.0.1', Interfaces: [row('ae1', { BundleMembers: ['ge-0/0/2', 'ge-0/0/3'] }), row('ge-0/0/2', { Bundle: 'ae1' }), row('ge-0/0/3', { Bundle: 'ae1', Link: 'down' })],
      Neighbors: [{ LocalPort: 'ge-0/0/2', RemotePort: 'ge-1/0/0', ManagementIP: '10.1.0.2' }] },
    { DeviceIP: '10.1.0.2', Interfaces: [], Neighbors: [] },
  ];
  const link = TS.computeLinkDetails(topo).get('10.1.0.1|10.1.0.2');
  assert.equal(link.state, 'degraded');
  assert.equal(link.members, 2, 'the down member still counts: the bundle is narrower than configured');
});

test('an error-disabled port reads as down', () => {
  const topo = [
    { DeviceIP: '10.2.0.1', Interfaces: [row('ge-0/0/1', { BpduError: 'Detected' })],
      Neighbors: [{ LocalPort: 'ge-0/0/1', ManagementIP: '10.2.0.2' }] },
    { DeviceIP: '10.2.0.2', Interfaces: [], Neighbors: [] },
  ];
  const link = TS.computeLinkDetails(topo).get('10.2.0.1|10.2.0.2');
  assert.equal(link.state, 'down');
  assert.equal(link.errDisabled, true);
});

test('parseSpeedMbps reads the forms Junos prints', () => {
  assert.equal(TS.parseSpeedMbps('20Gbps'), 20000);
  assert.equal(TS.parseSpeedMbps('10 Gbps'), 10000);
  assert.equal(TS.parseSpeedMbps('1000 Mbps'), 1000);
  assert.equal(TS.parseSpeedMbps('1G'), 1000);
  assert.equal(TS.parseSpeedMbps('100mbps'), 100);
  assert.equal(TS.parseSpeedMbps('Auto'), null);
  assert.equal(TS.parseSpeedMbps(null), null);
  assert.equal(TS.formatSpeed(20000), '20G');
  assert.equal(TS.formatSpeed(2500), '2.5G');
});

// ---- edge styles ----

const base = { aPorts: ['x'], bPorts: ['y'], links: 1, members: 1, speedMbps: 1000, mode: 'trunk', state: 'up', unscanned: false };

test('edgeStyle maps each link state to its own colour and dash pattern', () => {
  const s = (over) => TS.edgeStyle(Object.assign({}, base, over));
  assert.equal(s({}).kind, 'trunk');
  assert.equal(s({}).dashes, false);
  assert.equal(s({ mode: 'access' }).kind, 'access');
  assert.equal(s({ mode: null }).kind, 'unknown');
  assert.equal(s({ state: 'blocked' }).kind, 'blocked');
  assert.ok(Array.isArray(s({ state: 'blocked' }).dashes));
  assert.equal(s({ state: 'degraded' }).kind, 'degraded');
  assert.equal(s({ state: 'down' }).kind, 'down');
  assert.equal(s({ state: 'down', unscanned: true }).kind, 'down', 'a dead link is reported even to an unscanned peer');
  assert.equal(s({ unscanned: true }).kind, 'unscanned');
  assert.equal(TS.edgeStyle(null).kind, 'unknown', 'an edge into a collapsed group has no link data');
  const colors = new Set(['trunk', 'access', 'blocked', 'degraded', 'down', 'unscanned'].map(k => s(k === 'trunk' ? {} : k === 'access' ? { mode: 'access' } : k === 'unscanned' ? { unscanned: true } : { state: k }).color));
  assert.equal(colors.size, 6, 'six distinguishable colours');
});

test('edge width grows with speed, and with LAG members when speed is unknown', () => {
  const w = (over) => TS.edgeWidth(Object.assign({}, base, over));
  assert.ok(w({ speedMbps: 1000 }) < w({ speedMbps: 10000 }));
  assert.ok(w({ speedMbps: 10000 }) < w({ speedMbps: 40000 }));
  assert.ok(w({ speedMbps: 40000 }) < w({ speedMbps: 100000 }));
  assert.ok(w({ speedMbps: null, members: 1 }) < w({ speedMbps: null, members: 4 }));
  assert.ok(w({ speedMbps: null, members: 50 }) <= 6, 'capped');
  assert.equal(TS.edgeBadge(Object.assign({}, base, { members: 4 })), '4×');
  assert.equal(TS.edgeBadge(base), '');
  assert.equal(TS.edgeBadge(Object.assign({}, base, { links: 2, members: 2 })), '2 links');
});

// ---- tooltips: everything device-supplied is escaped ----

const XSS = '<img src=x onerror=alert(1)>';

test('the node tooltip escapes hostnames, descriptions, models and rule titles', () => {
  const html = TS.nodeTooltipHtml(
    { ip: '10.0.0.1', hostname: XSS, scanned: false, description: XSS + '"\'', model: XSS, isStack: true, memberCount: XSS },
    'error', { errors: [XSS, 'b'], warnings: 1 }, XSS);
  assert.doesNotMatch(html, /<img/);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(html, /&quot;&#39;/);
});

test('the node tooltip caps the error list at five with a "+N more" line', () => {
  const html = TS.nodeTooltipHtml({ ip: '1.1.1.1', hostname: 'h', scanned: true }, 'error',
    { errors: ['1', '2', '3', '4', '5', '6', '7'], warnings: 0 });
  assert.equal((html.match(/<li>/g) || []).length, 6);
  assert.match(html, /\+2 more - see the Diagnostics tab/);
});

test('the edge tooltip escapes port names and hostnames', () => {
  const info = Object.assign({}, base, { a: '10.0.0.1', b: '10.0.0.2', aPorts: [XSS], bPorts: ['ge-0/0/1'], members: 2, speedMbps: 2000 });
  const html = TS.edgeTooltipHtml(info, () => XSS);
  assert.doesNotMatch(html, /<img/);
  assert.match(html, /&lt;img/);
  assert.match(html, /2G/);
  assert.match(TS.edgeTooltipHtml(null), /collapsed group/);
});

test('esc covers the five HTML metacharacters', () => {
  assert.equal(TS.esc(`<>&"'`), '&lt;&gt;&amp;&quot;&#39;');
  assert.equal(TS.esc(null), '');
});

// ---- canvas drawing ----

function stubCtx() {
  const calls = [];
  const ctx = new Proxy({ globalAlpha: 1 }, {
    get(target, prop) {
      if (prop in target) return target[prop];
      if (prop === 'measureText') return (t) => ({ width: String(t).length * 6 });
      return (...args) => { calls.push({ fn: prop, args, strokeStyle: target.strokeStyle }); };
    },
    set(target, prop, value) { target[prop] = value; return true; },
  });
  return { ctx, calls };
}

const DM = require('../device-marker.js');
const vcMarker = () => {
  const model = DM.markerModel([DM.deviceEntry({ ip: '10.0.0.1', meta: { scanned: true, isStack: true, hostname: 'sw1' },
    device: { StackMembers: [{ FPC: '0', Role: 'Master' }, { FPC: '1', Role: 'Backup' }, { FPC: '2', Role: 'Linecard' }] } })]);
  return { model, lay: DM.layout(model) };
};

test('a selected marker is ringed in the selection green; an unselected one is not', () => {
  const { model, lay } = vcMarker();
  for (const scale of [1, 0.05]) {
    const sc = DM.markerScale('diagram', scale);
    const sel = stubCtx();
    DM.drawMarker(sel.ctx, 0, 0, model, lay, { k: sc.k, lod: sc.lod, scale, selected: true });
    assert.ok(sel.calls.some(c => /stroke/.test(c.fn) && c.strokeStyle === TS.COLORS.selected), `ring at ${scale}`);
    const plain = stubCtx();
    DM.drawMarker(plain.ctx, 0, 0, model, lay, { k: sc.k, lod: sc.lod, scale, selected: false });
    assert.ok(!plain.calls.some(c => /stroke/.test(c.fn) && c.strokeStyle === TS.COLORS.selected));
  }
  // A Set selects by IP, as a shared map rack does.
  const set = stubCtx();
  DM.drawMarker(set.ctx, 0, 0, model, lay, { k: 1, lod: 'full', scale: 1, selected: new Set(['10.0.0.1']) });
  assert.ok(set.calls.some(c => c.fn === 'stroke' && c.strokeStyle === TS.COLORS.selected));
  assert.equal(TS.COLORS.selected, DM.COLORS.selected);
});

test('close zoom draws member numbers and M/B tags; far zoom is a text-free block; the size follows the scale', () => {
  const { model, lay } = vcMarker();
  const near = stubCtx();
  const nsc = DM.markerScale('diagram', 1);
  assert.equal(nsc.lod, 'full');
  DM.drawMarker(near.ctx, 0, 0, model, lay, { k: nsc.k, lod: nsc.lod, scale: 1 });
  const texts = near.calls.filter(c => c.fn === 'fillText').map(c => c.args[0]);
  for (const t of ['0', '1', '2', 'M', 'B']) assert.ok(texts.includes(t), `draws ${t}`);
  const far = stubCtx();
  const fsc = DM.markerScale('diagram', 0.05);
  assert.equal(fsc.lod, 'block');
  const size = DM.drawMarker(far.ctx, 0, 0, model, lay, { k: fsc.k, lod: fsc.lod, scale: 0.05 });
  assert.ok(!far.calls.some(c => c.fn === 'fillText'));
  // The returned size is in world units: k screen px per layout px, divided by the zoom.
  const box = DM.iconBox(lay, fsc);
  assert.ok(Math.abs(size.width - box.w / 0.05) < 1e-6 && Math.abs(size.height - box.h / 0.05) < 1e-6);
  assert.ok(box.w >= 18, 'the far block is never smaller than 18 px across');
});

// ---- legend: every colour the diagram draws has an entry ----

test('the legend shows every edge colour and every health colour the diagram uses', () => {
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  // The legend is the Diagram's Layers panel: one section holds every row and the highlight key.
  const legend = html.match(/<section id="layers-diagram"[\s\S]*?<\/section>/)[0].toLowerCase();
  const edgeKinds = ['trunk', 'access', 'unknown', 'blocked', 'degraded', 'down', 'unscanned', 'vlan', 'path'];
  for (const k of edgeKinds) assert.ok(legend.includes(TS.EDGE_COLORS[k].toLowerCase()), `edge colour ${k} is in the legend`);
  for (const level of Object.keys(TS.HEALTH)) {
    assert.ok(legend.includes(TS.HEALTH[level].color.toLowerCase()), `health colour ${level} is in the legend`);
  }
  assert.ok(legend.includes(TS.COLORS.selected.toLowerCase()), 'selection ring');
  assert.ok(legend.includes(TS.COLORS.cluster.toLowerCase()), 'collapsed group');
  assert.ok(legend.includes(TS.COLORS.overviewOk.toLowerCase()), 'the zoomed-out healthy block');
  // graph.js draws the traced path in the same cyan the legend shows.
  const graph = fs.readFileSync(new URL('../graph.js', import.meta.url), 'utf8');
  assert.equal(graph.match(/var PATH_EDGE_COLOR = '([^']*)';/)[1], TS.EDGE_COLORS.path);
});

// ---- layout root ----

test('computeGraphRoot prefers a core-named device that is nearly as central', () => {
  // A line: core - dist - acc1 - acc2. dist is the most central; core is one hop worse.
  const ids = ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4'];
  const edges = [{ from: '10.0.0.1', to: '10.0.0.2' }, { from: '10.0.0.2', to: '10.0.0.3' }, { from: '10.0.0.3', to: '10.0.0.4' }];
  const names = { '10.0.0.1': 'site-core01', '10.0.0.2': 'site-dist01', '10.0.0.3': 'a1', '10.0.0.4': 'a2' };
  assert.equal(computeGraphRoot(ids, edges), '10.0.0.2', 'without roles: pure centrality, unchanged');
  assert.equal(computeGraphRoot(ids, edges, id => roleRank(names[id])), '10.0.0.1');
  // Too far out to be worth it: a core at the end of a long tail does not root the diagram.
  const tail = ['10.0.0.5', '10.0.0.6'];
  const longEdges = edges.concat([{ from: '10.0.0.4', to: '10.0.0.5' }, { from: '10.0.0.5', to: '10.0.0.6' }]);
  const longNames = Object.assign({}, names, { '10.0.0.1': 'x', '10.0.0.6': 'core9' });
  assert.notEqual(computeGraphRoot(ids.concat(tail), longEdges, id => roleRank(longNames[id])), '10.0.0.6');
});

test('roleRank reads core, distribution and access from hostnames without false hits', () => {
  assert.equal(roleRank('uw-cmu-core01.washington.edu'), 0);
  assert.equal(roleRank('SPINE-2'), 0);
  assert.equal(roleRank('bldg-dist01'), 1);
  assert.equal(roleRank('agg3.site'), 1);
  assert.equal(roleRank('uw-acc01'), 2);
  assert.equal(roleRank('scoreboard-sw'), 2, '"core" inside another word is not a role');
  assert.equal(roleRank(null), 2);
});

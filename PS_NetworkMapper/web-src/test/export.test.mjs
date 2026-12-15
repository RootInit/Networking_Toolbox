import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

// The Export menus' pure builders: export-svg.js (vector diagram), export-drawio.js (diagrams.net
// file), export-data.js (escaping, CSV, GeoJSON, file names, the tile filter).
const require = createRequire(import.meta.url);
const DM = require('../device-marker.js');
const TS = require('../topology-style.js');
const TL = require('../topology-layers.js');
const ED = require('../export-data.js');
const SVG = require('../export-svg.js');
const DIO = require('../export-drawio.js');

const HOSTILE = '<img src=x onerror=alert(1)>';

// ---- a strict, minimal XML parser: throws on anything not well-formed ----
function parseXml(src) {
    let i = 0;
    const s = src.replace(/^﻿/, '');
    const fail = (m) => { throw new Error(m + ' at ' + i + ': ' + JSON.stringify(s.slice(i, i + 40))); };
    const checkText = (t) => {
        if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/.test(t)) fail('control character');
        const bad = t.match(/&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)/);
        if (bad) fail('bare ampersand');
        if (t.includes('<')) fail('raw < in text/attribute');
    };
    const decode = (t) => t.replace(/&(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/g, (m, e) =>
        ({ amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" })[e] ?? String.fromCodePoint(e[1] === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)));
    const skipWs = () => { while (/\s/.test(s[i] || '')) i++; };
    if (s.startsWith('<?xml')) { i = s.indexOf('?>') + 2; skipWs(); }
    const parseEl = () => {
        if (s[i] !== '<') fail('expected <');
        i++;
        const name = /^[A-Za-z_][\w.:-]*/.exec(s.slice(i));
        if (!name) fail('bad tag name');
        i += name[0].length;
        const el = { name: name[0], attrs: {}, children: [], text: '' };
        for (;;) {
            skipWs();
            if (s.startsWith('/>', i)) { i += 2; return el; }
            if (s[i] === '>') { i++; break; }
            const an = /^[A-Za-z_][\w.:-]*/.exec(s.slice(i));
            if (!an) fail('bad attribute name');
            i += an[0].length; skipWs();
            if (s[i] !== '=') fail('expected =');
            i++; skipWs();
            const q = s[i];
            if (q !== '"' && q !== "'") fail('unquoted attribute');
            const end = s.indexOf(q, i + 1);
            const raw = s.slice(i + 1, end);
            checkText(raw);
            if (an[0] in el.attrs) fail('duplicate attribute ' + an[0]);
            el.attrs[an[0]] = decode(raw);
            i = end + 1;
        }
        for (;;) {
            const lt = s.indexOf('<', i);
            if (lt === -1) fail('unclosed ' + el.name);
            const t = s.slice(i, lt);
            checkText(t);
            el.text += decode(t);
            i = lt;
            if (s.startsWith('</', i)) {
                const close = new RegExp('^</' + el.name.replace(/[.:-]/g, '\\$&') + '\\s*>').exec(s.slice(i));
                if (!close) fail('mismatched close for ' + el.name);
                i += close[0].length;
                return el;
            }
            el.children.push(parseEl());
        }
    };
    const root = parseEl();
    skipWs();
    if (i !== s.length) fail('content after root');
    return root;
}
const all = (el, name, out = []) => { if (el.name === name) out.push(el); el.children.forEach(c => all(c, name, out)); return out; };

test('the test parser rejects what it should', () => {
    assert.throws(() => parseXml('<a><b></a>'));
    assert.throws(() => parseXml('<a x="<">'));
    assert.throws(() => parseXml('<a>&nope;</a>'));
    assert.equal(parseXml('<a x="&lt;1&gt;">t&amp;</a>').attrs.x, '<1>');
});

// ---- a small scene: a core, a hostile-named virtual chassis, an access switch, an unscanned neighbour ----
function device(ip, hostname, members) {
    return { DeviceIP: ip, Hostname: hostname, StackMembers: (members || [{ FPC: 0, Role: 'Master', Status: 'Prsnt', Model: 'EX4300-48P' }]) };
}
function scene(layers) {
    const devs = [
        { ip: '10.0.0.1', meta: { scanned: true, hostname: 'core-01', label: 'core-01', ip: '10.0.0.1' }, device: device('10.0.0.1', 'core-01'), x: 0, y: 0 },
        { ip: '10.0.0.2', meta: { scanned: true, isStack: true, memberCount: 3, hostname: HOSTILE, label: HOSTILE, ip: '10.0.0.2' },
            device: device('10.0.0.2', HOSTILE, [0, 1, 2].map(n => ({ FPC: n, Role: n === 0 ? 'Master' : n === 1 ? 'Backup' : 'Linecard', Status: n === 2 ? 'NotPrsnt' : 'Prsnt', Model: 'EX4300' }))),
            diag: { errors: ['Duplex mismatch'], warnings: 0 }, x: 400, y: 0 },
        { ip: '10.0.0.3', meta: { scanned: true, hostname: 'acc-03', label: 'acc-03', ip: '10.0.0.3' }, device: device('10.0.0.3', 'acc-03'), x: 0, y: 400 },
        { ip: '10.0.0.9', meta: { scanned: false, hostname: 'Unknown', ip: '10.0.0.9', description: 'Cisco IOS' }, x: 400, y: 400 },
    ];
    const nodes = devs.map(d => {
        const entry = DM.deviceEntry({ ip: d.ip, meta: d.meta, device: d.device, diag: d.diag });
        const model = DM.markerModel([entry]);
        return { id: d.ip, x: d.x, y: d.y, model, layout: DM.layout(model), variants: DM.labelVariants(model), visual: Object.assign({}, entry, { model }) };
    });
    const info = (a, b, extra) => Object.assign({ a, b, aPorts: ['xe-0/0/1'], bPorts: ['xe-' + HOSTILE], links: 1, members: 1, speedMbps: 10000, mode: 'trunk', state: 'up', unscanned: false, errDisabled: false }, extra);
    const infos = [
        info('10.0.0.1', '10.0.0.2', { members: 2, speedMbps: 20000 }),
        info('10.0.0.1', '10.0.0.3', { mode: 'access', speedMbps: 1000 }),
        info('10.0.0.2', '10.0.0.3', { state: 'blocked' }),
        info('10.0.0.3', '10.0.0.9', { unscanned: true, mode: null }),
    ];
    const edges = infos.map((inf, i) => ({ id: 'e' + i, from: inf.a, to: inf.b, info: inf, base: TS.edgeStyle(inf), badge: TS.edgeBadge(inf) }));
    // Visibility exactly as graph.js applies it.
    const vis = TL.computeVisibility(nodes.map(n => ({ id: n.id, visual: n.visual })), edges.map(e => ({ id: e.id, from: e.from, to: e.to, kind: e.base.kind })), layers || null, []);
    const shownNodes = nodes.filter(n => !vis.hiddenNodes.has(n.id));
    const shown = new Set(shownNodes.map(n => n.id));
    const shownEdges = edges.filter(e => !vis.hiddenEdges.has(e.id) && shown.has(e.from) && shown.has(e.to));
    return { nodes: shownNodes, edges: shownEdges, options: { labelMode: 'all' }, title: { left: 'Network topology — ' + HOSTILE, right: '4 devices' } };
}

// ---- SVG ----
test('SVG: well-formed, every device and link drawn, text as real <text>', () => {
    const sc = scene();
    const res = SVG.buildSvg(sc);
    const root = parseXml(res.svg);
    assert.equal(root.name, 'svg');
    assert.equal(root.attrs.xmlns, 'http://www.w3.org/2000/svg');
    const devices = all(root, 'g').filter(g => g.attrs['data-id'] !== undefined);
    assert.equal(devices.length, 4);
    assert.equal(all(root, 'path').filter(p => p.attrs['data-from']).length, 4);
    assert.equal(res.nodes, 4); assert.equal(res.edges, 4);
    const texts = all(root, 'text').map(t => t.text);
    assert.ok(texts.includes(HOSTILE), 'the hostile hostname is a label, as text');
    assert.ok(texts.includes('M') && texts.includes('B'), 'VC role tags');
    assert.ok(texts.includes('2×'), 'the LAG badge');
    assert.equal(all(root, 'img').length, 0);
    assert.ok(!res.svg.includes(HOSTILE), 'never raw');
    assert.ok(!/<script|onerror=/.test(res.svg.replace(/&lt;img src=x onerror=alert\(1\)&gt;/g, '')));
});

test('SVG: link colours and dashes follow linkStyle', () => {
    const root = parseXml(SVG.buildSvg(scene()).svg);
    const paths = all(root, 'path').filter(p => p.attrs['data-from']);
    const blocked = paths.find(p => p.attrs['data-from'] === '10.0.0.2' && p.attrs['data-to'] === '10.0.0.3');
    assert.equal(blocked.attrs.stroke, TS.EDGE_COLORS.blocked);
    assert.ok(blocked.attrs['stroke-dasharray']);
    const access = paths.find(p => p.attrs['data-to'] === '10.0.0.3' && p.attrs['data-from'] === '10.0.0.1');
    assert.equal(access.attrs.stroke, TS.EDGE_COLORS.access);
    assert.equal(access.attrs['stroke-dasharray'], undefined);
});

test('SVG: node and edge counts match the visible layers', () => {
    const state = TL.defaultState(TL.DIAGRAM_LAYERS).layers;
    const problems = TL.PRESETS.problems.apply(state);
    const sc = scene(problems);
    const res = SVG.buildSvg(sc);
    const root = parseXml(res.svg);
    assert.equal(all(root, 'g').filter(g => g.attrs['data-id'] !== undefined).length, sc.nodes.length);
    assert.equal(all(root, 'path').filter(p => p.attrs['data-from']).length, sc.edges.length);
    assert.ok(sc.edges.length < 4 && sc.edges.every(e => TL.isProblemLink ? TL.isProblemLink(e.base.kind) : true));
    // Hiding access links only drops that one line.
    const noAccess = Object.assign({}, state, { 'link.access': false });
    const sc2 = scene(noAccess);
    assert.equal(SVG.buildSvg(sc2).edges, 3);
    assert.equal(SVG.buildSvg(sc2).nodes, 4);
});

test('SVG: labels off draws none; the curve bends like vis-network curvedCW', () => {
    const sc = scene(); sc.options.labelMode = 'off';
    assert.equal(SVG.buildSvg(sc).labels, 0);
    const via = SVG.viaPoint({ x: 0, y: 0 }, { x: 100, y: 0 });
    // vis-network: f = 0.5 * 0.08 + 0.5; angle = atan2(0, 100) + f * PI; via = from + f * len * (sin, cos).
    assert.ok(Math.abs(via.x - 54 * Math.sin(0.54 * Math.PI)) < 1e-9 && Math.abs(via.y - 54 * Math.cos(0.54 * Math.PI)) < 1e-9);
    assert.ok(via.y < -1, 'bends off the straight line');
});

// ---- draw.io ----
test('drawio: mxfile > diagram > mxGraphModel > root, unique ids, edges reference vertices', () => {
    const sc = scene();
    const res = DIO.buildDrawio(sc, { modified: '2026-01-01T00:00:00Z', nameOf: ip => (ip === '10.0.0.2' ? HOSTILE : ip) });
    const root = parseXml(res.xml);
    assert.equal(root.name, 'mxfile');
    const diagram = root.children[0]; assert.equal(diagram.name, 'diagram');
    const model = diagram.children[0]; assert.equal(model.name, 'mxGraphModel');
    const r = model.children[0]; assert.equal(r.name, 'root');
    assert.equal(r.children[0].attrs.id, '0');
    assert.equal(r.children[1].attrs.id, '1'); assert.equal(r.children[1].attrs.parent, '0');
    const cells = r.children.map(c => (c.name === 'UserObject' ? { id: c.attrs.id, obj: c, cell: c.children[0] } : { id: c.attrs.id, obj: c, cell: c }));
    cells.forEach(c => assert.equal(c.cell.name, 'mxCell'));
    const ids = cells.map(c => c.id);
    assert.equal(new Set(ids).size, ids.length, 'unique ids');
    const vertices = cells.filter(c => c.cell.attrs.vertex === '1' && c.cell.attrs.parent === '1');
    const edges = cells.filter(c => c.cell.attrs.edge === '1');
    assert.equal(vertices.length, 4); assert.equal(res.vertices, 4);
    assert.equal(edges.length, 4); assert.equal(res.edges, 4);
    const vIds = new Set(vertices.map(v => v.id));
    edges.forEach(e => { assert.ok(vIds.has(e.cell.attrs.source)); assert.ok(vIds.has(e.cell.attrs.target)); assert.equal(all(e.cell, 'mxGeometry')[0].attrs.relative, '1'); });
    cells.slice(2).forEach(c => assert.ok(ids.includes(c.cell.attrs.parent), 'parent exists: ' + c.id));
    vertices.forEach(v => assert.equal(all(v.cell, 'mxGeometry')[0].attrs.as, 'geometry'));
    // Escaping: the hostile name is a plain-text label, round-tripped exactly.
    const vc = vertices.find(v => v.obj.attrs.ip === '10.0.0.2');
    assert.equal(vc.obj.attrs.hostname, HOSTILE);
    assert.ok(vc.obj.attrs.label.startsWith(HOSTILE + '\n10.0.0.2'));
    assert.match(vc.obj.attrs.label, /VC 3/);
    assert.match(vc.cell.attrs.style, /^swimlane;/);
    assert.match(vc.cell.attrs.style, /html=0/);
    // The stack is a container with one row per member; the absent one says so.
    const members = cells.filter(c => c.cell.attrs.parent === vc.id && c.cell.attrs.vertex === '1');
    assert.equal(members.length, 3);
    assert.match(members[2].cell.attrs.value, /NOT PRESENT/);
    assert.ok(!res.xml.includes(HOSTILE));
    // Ports at the ends as edge labels; the edge tooltip names both ends.
    const e0 = edges.find(e => e.cell.attrs.source === vertices.find(v => v.obj.attrs.ip === '10.0.0.1').id && e.cell.attrs.target === vc.id);
    assert.match(e0.obj.attrs.tooltip, /xe-0\/0\/1/);
    assert.match(e0.obj.attrs.tooltip, /2 LAG members/);
    const endLabels = cells.filter(c => c.cell.attrs.parent === e0.id);
    assert.deepEqual(endLabels.map(c => c.cell.attrs.value).sort(), ['xe-' + HOSTILE, 'xe-0/0/1'].sort());
    // Health colours: the errored stack red-bordered, unscanned dashed.
    assert.match(vc.cell.attrs.style, new RegExp('strokeColor=' + DIO.HEALTH_STYLE.error.stroke));
    const ghost = vertices.find(v => v.obj.attrs.ip === '10.0.0.9');
    assert.match(ghost.cell.attrs.style, /dashed=1/);
    const blocked = edges.find(e => e.obj.attrs.kind === 'blocked');
    assert.match(blocked.cell.attrs.style, /dashed=1/);
    assert.match(blocked.cell.attrs.style, new RegExp('strokeColor=' + TS.EDGE_COLORS.blocked));
});

test('drawio: a control character in device text cannot break the file', () => {
    const sc = scene();
    sc.nodes[0].model.devices[0].hostname = 'bad\u0001name\u001b';
    const res = DIO.buildDrawio(sc);
    assert.doesNotThrow(() => parseXml(res.xml));
    assert.match(res.xml, /badname/);
});

// ---- CSV ----
test('CSV: formula guard and quoting', () => {
    assert.equal(ED.csvField('=1+1'), "'=1+1");
    assert.equal(ED.csvField('+cmd'), "'+cmd");
    assert.equal(ED.csvField('-2'), "'-2");
    assert.equal(ED.csvField('@SUM(A1)'), "'@SUM(A1)");
    assert.equal(ED.csvField('-'), '-');
    assert.equal(ED.csvField('a,b'), '"a,b"');
    assert.equal(ED.csvField('=HYPERLINK("x")'), '"\'=HYPERLINK(""x"")"');
    assert.equal(ED.csvField(null), '');
    const rows = ED.linksCsvRows([{ info: { a: '10.0.0.1', b: '10.0.0.2', aPorts: ['ge-0/0/1', 'ge-0/0/2'], bPorts: ['=EVIL()'], members: 2, speedMbps: 2000, state: 'up' }, kind: 'trunk' }],
        ip => (ip === '10.0.0.2' ? '@host' : 'core'), TS.formatSpeed);
    assert.deepEqual(rows[0], ['Device A', 'IP A', 'Port A', 'Device B', 'IP B', 'Port B', 'Kind', 'Speed', 'State', 'LAG members']);
    const csv = ED.toCsv(rows);
    assert.match(csv, /^Device A,IP A,/);
    assert.ok(csv.includes("core,10.0.0.1,ge-0/0/1; ge-0/0/2,'@host,10.0.0.2,'=EVIL(),trunk,2G,up,2\r\n"));
});

// ---- GeoJSON ----
test('GeoJSON: Points and LineStrings, positions as [lng, lat]', () => {
    const doc = ED.geoJson([
        { ip: '10.0.0.1', lat: 47.65, lng: -122.30, hostname: 'core', model: 'QFX', health: 'ok', memberCount: 1 },
        { ip: '10.0.0.2', lat: 47.66, lng: -122.31, hostname: HOSTILE, health: 'error', memberCount: 3 },
        { ip: '10.0.0.3', lat: 47.66, lng: -122.31, hostname: 'same-closet' },
        { ip: '10.0.0.4', lat: NaN, lng: 0 },
    ], [
        { from: '10.0.0.1', to: '10.0.0.2', kind: 'trunk', state: 'up' },
        { from: '10.0.0.2', to: '10.0.0.3', kind: 'trunk', state: 'up' },   // same spot: no length
        { from: '10.0.0.1', to: '10.0.0.4', kind: 'access' },               // unplaced end
    ], { capturedAt: 'x' });
    assert.equal(doc.type, 'FeatureCollection');
    const pts = doc.features.filter(f => f.geometry.type === 'Point');
    const lines = doc.features.filter(f => f.geometry.type === 'LineString');
    assert.equal(pts.length, 3); assert.equal(lines.length, 1);
    doc.features.forEach(f => { assert.equal(f.type, 'Feature'); assert.equal(typeof f.properties, 'object'); });
    assert.deepEqual(pts[0].geometry.coordinates, [-122.3, 47.65]);
    assert.deepEqual(lines[0].geometry.coordinates, [[-122.3, 47.65], [-122.31, 47.66]]);
    lines[0].geometry.coordinates.concat(pts.map(p => p.geometry.coordinates)).forEach(([lng, lat]) => {
        assert.ok(lng >= -180 && lng <= 180 && lat >= -90 && lat <= 90);
    });
    assert.equal(pts[1].properties.hostname, HOSTILE);   // JSON carries text as text
    assert.equal(pts[1].properties.memberCount, 3);
    assert.equal(lines[0].properties.kind, 'trunk');
    assert.doesNotThrow(() => JSON.parse(JSON.stringify(doc)));
});

// ---- names, escaping, the tile filter ----
test('file names and the capture stamp', () => {
    assert.equal(ED.captureStamp({ sourceFile: 'NetworkMap_2026-09-08_143207.json' }), '2026-09-08_143207');
    assert.equal(ED.fileName('2026-09-08_143207', 'diagram.png'), 'NetworkMap_2026-09-08_143207_diagram.png');
    assert.equal(ED.fileName('../../x', 'links.csv'), 'NetworkMap_..-..-x_links.csv');
    assert.ok(!/[\/\\]/.test(ED.fileName('a/b\\c', 'x.svg')));
    const st = ED.captureStamp({ scanTimestamp: '2026-01-02T03:04:05' }, (t) => new Date(t).getTime());
    assert.match(st, /^2026-01-02_030405$/);
    assert.equal(ED.stampText('2026-09-08_143207'), '2026-09-08 14:32:07');
    assert.equal(ED.filterText({ presetLabel: 'Problems only', labelMode: 'auto', vlan: '100' }), 'Preset: Problems only · Labels: auto · VLAN 100');
});

test('xml escaping', () => {
    assert.equal(ED.xmlText(HOSTILE), '&lt;img src=x onerror=alert(1)&gt;');
    assert.equal(ED.xmlAttr('a"b\'c&\n'), 'a&quot;b&apos;c&amp;&#10;');
    assert.equal(ED.xmlClean('ok\u0000\u0007\uD800!'), 'ok!');
    assert.equal(ED.xmlClean('😀'), '😀');
});

test('the dark tile filter matrix inverts light tiles to dark', () => {
    const f = 'invert(1) hue-rotate(180deg) brightness(0.9) contrast(0.88) saturate(0.4)';
    assert.equal(ED.parseCssFilter(f).length, 5);
    const ms = ED.parseCssFilter(f).map(ED.stepMatrix);
    const land = ED.filterPixel([242, 239, 233], ms);
    assert.ok(land.every(c => c < 60), 'light land becomes dark: ' + land);
    const data = { data: new Uint8ClampedArray([242, 239, 233, 255, 0, 0, 0, 255]) };
    ED.applyCssFilter(data, f);
    assert.ok(data.data[0] < 60 && data.data[4] > 150 && data.data[3] === 255);
});

// The Diagram as a standalone SVG: the same cabinets (device-marker.js's model and layout), the same
// link style (topology-style.js linkStyle) and the same label placement (label-declutter.js) as the
// canvas, written out as vector shapes and real <text>. Pure: graph.js hands over a "scene" of the
// shown devices and links with their positions, and this returns the document as a string - node:test
// runs it without a DOM. Every device-supplied string goes through ExportData.xmlText/xmlAttr.
//
// scene: {
//   nodes: [{ id, x, y, model, layout, variants, priority? }]  - x/y in diagram world units
//   edges: [{ id, from, to, base (TopologyStyle.edgeStyle), path?, vlan?, badge? }]
//   options: { health (default true), widthBySpeed (default true), badges (default true),
//              labelMode: 'auto' | 'all' | 'off', k (marker scale, default 1.35) }
//   title: { left, right } - the strip across the top (optional)
// }

(function () {
    var isNode = typeof module !== 'undefined' && module.exports;
    var DM = isNode ? require('./device-marker.js') : window.DeviceMarker;
    var TS = isNode ? require('./topology-style.js') : window.TopologyStyle;
    var LD = isNode ? require('./label-declutter.js') : window.LabelDeclutter;
    var ED = isNode ? require('./export-data.js') : window.ExportData;

    var C = DM.COLORS, G = DM.GEOM;
    var FONT = 'Segoe UI, Tahoma, Arial, sans-serif';
    var ROUNDNESS = 0.08;          // graph.js: smooth { type: 'curvedCW', roundness: 0.08 }
    var STRIP_H = 30;
    var BG = '#11151b';

    function n(v) { return String(Math.round(v * 100) / 100); }
    var attr = ED.xmlAttr, text = ED.xmlText;

    // vis-network's curvedCW control point, so a link bends exactly as it does on the canvas.
    function viaPoint(from, to, roundness) {
        var r = roundness === undefined ? ROUNDNESS : roundness;
        var dx = to.x - from.x, dy = from.y - to.y;
        var len = Math.sqrt(dx * dx + dy * dy);
        var f = 0.5 * r + 0.5;
        var a = (Math.atan2(dy, dx) + f * Math.PI) % (2 * Math.PI);
        return { x: from.x + f * len * Math.sin(a), y: from.y + f * len * Math.cos(a) };
    }
    // The curve's midpoint (t = 0.5 of the quadratic), where the LAG badge sits.
    function curveMid(from, via, to) {
        return { x: 0.25 * from.x + 0.5 * via.x + 0.25 * to.x, y: 0.25 * from.y + 0.5 * via.y + 0.25 * to.y };
    }

    // ---- the marker, in marker pixels (origin top-left), as device-marker.js drawMarker paints it ----

    function chassisColors(model) {
        if (model.cluster) return { fill: C.clusterChassis, edge: C.cluster, dashed: true };
        if (model.ghost) return { fill: C.ghost, edge: C.ghostEdge, dashed: true };
        return { fill: C.chassis, edge: C.chassisEdge, dashed: false };
    }
    function unitColors(entry, unit) {
        if (entry.kind === 'cluster') return { fill: C.clusterUnit, edge: C.cluster, text: C.clusterText, dashed: false };
        if (entry.kind === 'unscanned' || entry.kind === 'other') return { fill: C.ghostUnit, edge: C.ghostUnitEdge, text: C.ghostGlyph, dashed: true };
        if (unit.state === 'absent') return { fill: C.absentUnit, edge: C.unitEdge, text: C.absentText, dashed: false };
        return { fill: C.unit, edge: C.unitEdge, text: C.unitText, dashed: false };
    }

    function markerSvg(model, lay, showHealth) {
        var out = [];
        var W = lay.w, H = lay.h;
        var cc = chassisColors(model);
        out.push('<rect x="0" y="0" width="' + n(W) + '" height="' + n(H) + '" rx="' + G.RADIUS + '" fill="' + cc.fill + '" stroke="' + cc.edge
            + '" stroke-width="1.2"' + (cc.dashed ? ' stroke-dasharray="5 3"' : '') + '/>');
        lay.dividers.forEach(function (dy) { out.push('<rect x="1" y="' + n(dy - 0.5) + '" width="' + n(W - 2) + '" height="1" fill="' + C.divider + '"/>'); });
        lay.devices.forEach(function (dev) {
            var e = dev.entry;
            var hs = DM.healthStyle(showHealth ? e.health : (e.health === 'unknown' ? 'unknown' : 'ok'));
            out.push('<g>');
            if (showHealth && e.kind !== 'cluster') {
                out.push('<rect x="' + n(dev.stripe.x) + '" y="' + n(dev.stripe.y) + '" width="' + n(dev.stripe.w) + '" height="' + n(dev.stripe.h) + '" fill="' + hs.color + '"/>');
            }
            dev.units.forEach(function (r) {
                var uc = unitColors(e, r.unit);
                var cy = r.y + r.h / 2;
                out.push('<rect x="' + n(r.x) + '" y="' + n(r.y) + '" width="' + n(r.w) + '" height="' + n(r.h) + '" fill="' + uc.fill + '"/>');
                out.push('<rect x="' + n(r.x + 0.5) + '" y="' + n(r.y + 0.5) + '" width="' + n(r.w - 1) + '" height="' + n(r.h - 1) + '" fill="none" stroke="' + uc.edge
                    + '" stroke-width="1"' + (uc.dashed ? ' stroke-dasharray="2 2"' : '') + '/>');
                if (e.kind === 'cluster' || e.kind === 'unscanned' || e.kind === 'other') {
                    var gx = r.x + r.w / 2;
                    if (e.kind === 'other') {
                        out.push('<circle cx="' + n(gx) + '" cy="' + n(cy) + '" r="' + n(Math.min(5, r.h / 2 - 2)) + '" fill="none" stroke="' + uc.text + '" stroke-width="1.4"/>');
                        out.push('<circle cx="' + n(gx) + '" cy="' + n(cy) + '" r="1.8" fill="' + uc.text + '"/>');
                    } else {
                        var glyph = e.kind === 'cluster' ? (r.unit.glyph || '+') : '?';
                        out.push('<text x="' + n(gx) + '" y="' + n(cy) + '" dy="0.35em" text-anchor="middle" font-weight="700" font-size="' + n(Math.max(8, r.h * 0.7))
                            + '" fill="' + uc.text + '">' + text(glyph) + '</text>');
                    }
                    return;
                }
                // The port strip, one path per unit.
                var px0 = r.x + G.PORTS_X, px1 = r.x + r.w - G.PORTS_RIGHT, d = '';
                for (var px = px0; px + G.PORT_W <= px1 + 0.01; px += G.PORT_PITCH) {
                    d += 'M' + n(px) + ' ' + n(cy - G.PORT_H / 2) + 'h' + G.PORT_W + 'v' + G.PORT_H + 'h-' + G.PORT_W + 'z';
                }
                if (d) out.push('<path d="' + d + '" fill="' + C.ports + '"/>');
                out.push('<circle cx="' + n(r.x + r.w - G.LED_FROM_RIGHT) + '" cy="' + n(cy) + '" r="' + G.LED_R + '" fill="' + DM.ledColor(r.unit) + '"/>');
                var fs = Math.max(6, r.h * 0.6);
                if (r.unit.member !== null && r.unit.member !== undefined) {
                    out.push('<text x="' + n(r.x + G.NUM_RIGHT) + '" y="' + n(cy) + '" dy="0.35em" text-anchor="end" font-weight="700" font-size="' + n(fs)
                        + '" fill="' + uc.text + '">' + text(r.unit.member) + '</text>');
                }
                if (r.unit.role) {
                    out.push('<text x="' + n(r.x + r.w - G.ROLE_FROM_RIGHT) + '" y="' + n(cy) + '" dy="0.35em" text-anchor="middle" font-weight="700" font-size="' + n(fs)
                        + '" fill="' + C.role + '">' + text(r.unit.role) + '</text>');
                }
            });
            if (showHealth && e.health === 'error') {
                var solo = lay.devices.length === 1;
                out.push('<rect x="0.8" y="' + n(dev.y - (solo ? G.CAP - 0.8 : 1.5)) + '" width="' + n(W - 1.6) + '" height="' + n(dev.h + (solo ? 2 * G.CAP - 1.6 : 3))
                    + '" rx="' + G.RADIUS + '" fill="none" stroke="' + hs.color + '" stroke-width="1.6"/>');
            }
            if (showHealth && hs.dot && e.kind !== 'cluster') {
                out.push('<circle cx="' + n(dev.dot.x) + '" cy="' + n(dev.dot.y) + '" r="' + n(dev.dot.r) + '" fill="' + (hs.dot === 'solid' ? hs.color : C.canvas)
                    + '" stroke="' + hs.color + '" stroke-width="2"/>');
                if (e.errorCount) {
                    out.push('<text x="' + n(dev.dot.x) + '" y="' + n(dev.dot.y) + '" dy="0.35em" text-anchor="middle" font-weight="700" font-size="8" fill="#ffffff">'
                        + text(e.errorCount > 9 ? '9+' : e.errorCount) + '</text>');
                }
            }
            out.push('</g>');
        });
        return out.join('');
    }

    // A rough text width when there is no canvas to measure with (node:test): Segoe UI averages a
    // little over half an em per character.
    function approxMeasure(str, font) {
        var m = /([\d.]+)px/.exec(font || '');
        var size = m ? parseFloat(m[1]) : 12;
        return String(str).length * size * (/^\s*(?:600|700|bold)/.test(font || '') ? 0.6 : 0.55);
    }

    function nodeTitle(model) {
        return model.devices.map(function (d) {
            var name = d.hostname && d.hostname !== 'Unknown' ? d.hostname : d.name;
            return d.kind === 'cluster' ? d.name : name + (d.ip && d.ip !== name ? ' (' + d.ip + ')' : '');
        }).join(', ');
    }

    // The factor (<= 1) that brings the median nearest-neighbour distance down to `spacing` screen
    // px. O(n^2), fine for the few thousand nodes a diagram has.
    var SPACING = 175;
    function layoutSpread(nodes, spacing, k) {
        if (nodes.length < 2) return 1;
        var nn = nodes.map(function (a) {
            var best = Infinity;
            nodes.forEach(function (b) { if (a !== b) { var dx = a.x - b.x, dy = a.y - b.y, d = dx * dx + dy * dy; if (d < best) best = d; } });
            return Math.sqrt(best);
        }).filter(function (d) { return d > 0 && isFinite(d); }).sort(function (x, y) { return x - y; });
        if (!nn.length) return 1;
        var median = nn[Math.floor(nn.length / 2)];
        return Math.min(1, Math.max(spacing * (k / 1.35), 1) / median);
    }

    // Returns { svg, width, height, nodes, edges } - the counts are what was drawn.
    function buildSvg(scene, opts) {
        var s = scene || {};
        var o = s.options || {};
        var measure = (opts && opts.measure) || approxMeasure;
        var showHealth = o.health !== false;
        var k = o.k || 1.35;
        var raw = (s.nodes || []).filter(function (nd) { return nd && isFinite(nd.x) && isFinite(nd.y) && nd.model && nd.layout; });
        // The layout's world units are far apart (the canvas shows a whole campus zoomed out, its
        // cabinets as blocks). A vector file is drawn at full cabinet detail instead, so the positions
        // are drawn together until neighbours sit about a cabinet and its label apart.
        var spread = layoutSpread(raw, o.spacing || SPACING, k);
        var nodes = raw.map(function (nd) { return Object.assign({}, nd, { x: nd.x * spread, y: nd.y * spread }); });
        var byId = new Map(nodes.map(function (nd) { return [String(nd.id), nd]; }));
        var edges = (s.edges || []).filter(function (e) { return byId.has(String(e.from)) && byId.has(String(e.to)) && String(e.from) !== String(e.to); });

        // Bounds: every icon (labels are added below once placed).
        var minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
        function grow(x0, y0, x1, y1) { minX = Math.min(minX, x0); minY = Math.min(minY, y0); maxX = Math.max(maxX, x1); maxY = Math.max(maxY, y1); }
        nodes.forEach(function (nd) { var hw = nd.layout.w * k / 2, hh = nd.layout.h * k / 2; grow(nd.x - hw, nd.y - hh, nd.x + hw, nd.y + hh); });
        if (!isFinite(minX)) { minX = 0; minY = 0; maxX = 200; maxY = 100; }

        // Labels: the same placer the canvas uses, in the same units (1 SVG unit = 1 screen px at zoom 1).
        var placed = new Map();
        var mode = o.labelMode || 'auto';
        if (mode !== 'off' && nodes.length) {
            var M = 200;
            var items = nodes.map(function (nd) {
                return {
                    id: String(nd.id), x: nd.x - minX + M, y: nd.y - minY + M, iw: nd.layout.w * k, ih: nd.layout.h * k,
                    variants: nd.variants || DM.labelVariants(nd.model), name: (nd.model.devices[0] || {}).name || String(nd.id),
                    force: mode === 'all', priority: nd.priority !== undefined ? nd.priority : LD.labelPriority({ health: showHealth ? nd.model.health : 'ok', stack: nd.model.units }),
                };
            });
            var res = LD.declutter(items, { measure: measure, width: maxX - minX + 2 * M, height: maxY - minY + 2 * M, mode: mode, obstacles: [] });
            placed = res.placed;
            placed.forEach(function (p, id) { var nd = byId.get(id); grow(nd.x + p.x, nd.y + p.y, nd.x + p.x + p.w, nd.y + p.y + p.h); });
        }
        // Edge curves bulge past their ends.
        var curves = edges.map(function (e) {
            var a = byId.get(String(e.from)), b = byId.get(String(e.to));
            var via = viaPoint(a, b);
            var mid = curveMid(a, via, b);
            grow(mid.x, mid.y, mid.x, mid.y);
            return { e: e, a: a, b: b, via: via, mid: mid };
        });

        var PAD = 32;
        var title = s.title || null;
        var top = title ? STRIP_H : 0;
        var W = Math.ceil(maxX - minX + 2 * PAD), H = Math.ceil(maxY - minY + 2 * PAD + top);
        var ox = PAD - minX, oy = PAD + top - minY;   // world -> svg

        var out = [];
        out.push('<?xml version="1.0" encoding="UTF-8"?>');
        out.push('<svg xmlns="http://www.w3.org/2000/svg" width="' + W + '" height="' + H + '" viewBox="0 0 ' + W + ' ' + H + '" font-family="' + FONT + '">');
        out.push('<title>' + text(title && title.left ? title.left : 'Network topology') + '</title>');
        out.push('<rect x="0" y="0" width="' + W + '" height="' + H + '" fill="' + BG + '"/>');
        if (title) {
            out.push('<g class="title-strip"><rect x="0" y="0" width="' + W + '" height="' + STRIP_H + '" fill="#0b0e13"/>'
                + '<rect x="0" y="' + (STRIP_H - 1) + '" width="' + W + '" height="1" fill="#2a313c"/>'
                + '<text x="12" y="' + (STRIP_H / 2) + '" dy="0.35em" font-size="13" font-weight="600" fill="#e6ebf2">' + text(title.left || '') + '</text>'
                + '<text x="' + (W - 12) + '" y="' + (STRIP_H / 2) + '" dy="0.35em" text-anchor="end" font-size="12" fill="#9fb0c6">' + text(title.right || '') + '</text></g>');
        }

        // Links: one path each, in the order the canvas draws them (problems over plain links).
        var Z = { access: 0, unknown: 0, unscanned: 0, trunk: 1, degraded: 2, blocked: 3, down: 4 };
        curves.sort(function (x, y) { return (!!x.e.path - !!y.e.path) || ((Z[x.e.base && x.e.base.kind] || 0) - (Z[y.e.base && y.e.base.kind] || 0)); });
        out.push('<g class="links" fill="none">');
        curves.forEach(function (c) {
            var st = TS.linkStyle(c.e.base, { surface: 'diagram', scale: 1, k: k, widthBySpeed: o.widthBySpeed !== false, path: !!c.e.path, vlan: c.e.vlan === undefined ? null : c.e.vlan });
            out.push('<path data-from="' + attr(c.e.from) + '" data-to="' + attr(c.e.to) + '" d="M' + n(c.a.x + ox) + ' ' + n(c.a.y + oy) + 'Q' + n(c.via.x + ox) + ' ' + n(c.via.y + oy)
                + ' ' + n(c.b.x + ox) + ' ' + n(c.b.y + oy) + '" stroke="' + st.color + '" stroke-width="' + n(st.width) + '"'
                + (st.opacity < 1 ? ' stroke-opacity="' + n(st.opacity) + '"' : '')
                + (st.dashes ? ' stroke-dasharray="' + st.dashes.map(n).join(' ') + '"' : '') + '>'
                + (c.e.title ? '<title>' + text(c.e.title) + '</title>' : '') + '</path>');
        });
        out.push('</g>');
        if (o.badges !== false) {
            out.push('<g class="badges" font-size="10" text-anchor="middle" fill="#9fb0c6" stroke="#11151b" stroke-width="4" paint-order="stroke" stroke-linejoin="round">');
            curves.forEach(function (c) {
                if (!c.e.badge) return;
                out.push('<text x="' + n(c.mid.x + ox) + '" y="' + n(c.mid.y + oy) + '" dy="0.35em">' + text(c.e.badge) + '</text>');
            });
            out.push('</g>');
        }

        out.push('<g class="devices">');
        nodes.forEach(function (nd) {
            var tx = nd.x + ox - nd.layout.w * k / 2, ty = nd.y + oy - nd.layout.h * k / 2;
            out.push('<g data-id="' + attr(nd.id) + '" transform="translate(' + n(tx) + ' ' + n(ty) + ') scale(' + n(k) + ')"><title>' + text(nodeTitle(nd.model)) + '</title>'
                + markerSvg(nd.model, nd.layout, showHealth) + '</g>');
        });
        out.push('</g>');

        if (placed.size) {
            var L = LD.LABEL;
            out.push('<g class="labels" text-anchor="middle">');
            placed.forEach(function (p, id) {
                var nd = byId.get(id);
                var x = nd.x + ox + p.x, y = nd.y + oy + p.y;
                var parts = ['<g><rect x="' + n(x) + '" y="' + n(y) + '" width="' + n(p.w) + '" height="' + n(p.h) + '" rx="' + L.radius + '" fill="#0c0f14" fill-opacity="0.82"/>'];
                var ly = y + L.padY;
                p.lines.forEach(function (line) {
                    var lh = L.lineH[line.kind] || L.lineH.name;
                    var font = L.fonts[line.kind] || L.fonts.name;
                    var size = (/([\d.]+)px/.exec(font) || [0, 12])[1];
                    var weight = /^\s*(\d{3})/.exec(font);
                    parts.push('<text x="' + n(x + p.w / 2) + '" y="' + n(ly + lh / 2) + '" dy="0.35em" font-size="' + size + '"' + (weight ? ' font-weight="' + weight[1] + '"' : '')
                        + ' fill="' + (L.colors[line.kind] || L.colors.name) + '">' + text(line.text) + '</text>');
                    ly += lh;
                });
                out.push(parts.join('') + '</g>');
            });
            out.push('</g>');
        }
        out.push('</svg>');
        return { svg: out.join('\n'), width: W, height: H, nodes: nodes.length, edges: curves.length, labels: placed.size };
    }

    var ExportSvg = { buildSvg: buildSvg, layoutSpread: layoutSpread, markerSvg: markerSvg, viaPoint: viaPoint, curveMid: curveMid, approxMeasure: approxMeasure, ROUNDNESS: ROUNDNESS };
    if (isNode) module.exports = ExportSvg;
    else if (typeof window !== 'undefined') window.ExportSvg = ExportSvg;
})();

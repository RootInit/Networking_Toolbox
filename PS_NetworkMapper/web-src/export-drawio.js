// The Diagram as an editable draw.io / diagrams.net file (.drawio): an uncompressed mxfile, one
// vertex per shown device (a virtual chassis is a container holding one row per member), one edge per
// shown link with its port names at each end, positions taken from the current layout. Visio users
// can open it through diagrams.net and export .vsdx from there.
//
// Format (what diagrams.net itself writes for an uncompressed file):
//   <mxfile host=... type="device">
//     <diagram id=... name=...>
//       <mxGraphModel ...><root>
//         <mxCell id="0"/>                     the root cell
//         <mxCell id="1" parent="0"/>          the default layer
//         <UserObject id label tooltip ...><mxCell vertex="1" parent="1" style><mxGeometry as="geometry"/></mxCell></UserObject>
//         <UserObject id label tooltip><mxCell edge="1" parent="1" source target style><mxGeometry relative="1" as="geometry"/></mxCell></UserObject>
//       </root></mxGraphModel>
//     </diagram>
//   </mxfile>
// A UserObject carries the cell's id, its label and custom data (shown by Edit > Edit Data); the
// wrapped mxCell has none of its own. Labels are plain text (html=0), so no device-supplied string is
// ever rendered as markup; everything is XML-escaped by ExportData.xmlAttr.
//
// Takes the same scene as export-svg.js (graph.js diagramExportScene). Pure: node:test runs it.

(function () {
    var isNode = typeof module !== 'undefined' && module.exports;
    var DM = isNode ? require('./device-marker.js') : window.DeviceMarker;
    var TS = isNode ? require('./topology-style.js') : window.TopologyStyle;
    var ED = isNode ? require('./export-data.js') : window.ExportData;
    var attr = ED.xmlAttr;

    // Light fills for a white documentation page, the health colour as the border.
    var HEALTH_STYLE = {
        ok:          { fill: '#e3f4ea', stroke: '#2e9e6b' },
        warn:        { fill: '#fdf1dc', stroke: '#d08c1f' },
        partial:     { fill: '#fdf1dc', stroke: '#d08c1f' },
        error:       { fill: '#fbe4e2', stroke: '#d64541' },
        failed:      { fill: '#fbe4e2', stroke: '#d64541' },
        unreachable: { fill: '#fbe4e2', stroke: '#d64541' },
        unknown:     { fill: '#f1f3f6', stroke: '#8d97a4' },
    };
    var CLUSTER_STYLE = { fill: '#fbf3dc', stroke: '#c9a23c' };
    var FONT_COLOR = '#1d232b';
    var W = 150, H = 46, HEAD = 38, ROW = 18, ROW_GAP = 2, INSET = 6;
    var POS_SCALE = 1.25;   // a little more room than the canvas: the cards here are wider than the cabinets

    function styleString(obj) {
        // An empty value is a bare token: a named style from the stylesheet (swimlane, edgeLabel).
        return Object.keys(obj).map(function (k) { return obj[k] === '' ? k : k + '=' + obj[k]; }).join(';') + ';';
    }
    // A style value can't carry ';' or '=' (they delimit the style string); ours are colours and numbers.
    function num(v) { return String(Math.round(v * 100) / 100); }

    function entryName(e) { return e.hostname && e.hostname !== 'Unknown' ? e.hostname : e.ip; }

    function memberText(u) {
        var parts = [];
        parts.push(u.member !== null && u.member !== undefined ? 'FPC ' + u.member : 'Unit');
        if (u.roleName) parts.push(u.roleName);
        if (u.model) parts.push(u.model);
        if (u.state === 'absent') parts.push('NOT PRESENT');
        return parts.join(' · ');
    }

    function vertexStyle(entry, container) {
        var isCluster = entry.kind === 'cluster';
        var ghost = entry.kind === 'unscanned' || entry.kind === 'other';
        var hs = isCluster ? CLUSTER_STYLE : (HEALTH_STYLE[entry.health] || HEALTH_STYLE.unknown);
        var s = container
            ? { swimlane: '', horizontal: 1, startSize: HEAD, container: 1, collapsible: 0, rounded: 1, arcSize: 6 }
            : { rounded: 1, arcSize: 12 };
        Object.assign(s, {
            whiteSpace: 'wrap', html: 0, fillColor: hs.fill, strokeColor: hs.stroke, strokeWidth: entry.health === 'error' ? 2 : 1.2,
            fontColor: FONT_COLOR, fontSize: 11, align: 'center', verticalAlign: container ? 'top' : 'middle',
        });
        if (container) s.swimlaneFillColor = '#ffffff';
        if (ghost || isCluster) { s.dashed = 1; s.dashPattern = '5 3'; }
        return styleString(s);
    }

    function deviceLabel(entry) {
        if (entry.kind === 'cluster') return entry.name + '\n(collapsed group)';
        var name = entryName(entry);
        var lines = [name];
        if (entry.ip && entry.ip !== name) lines.push(entry.ip);
        if (entry.units && entry.units.length > 1) lines[lines.length - 1] += '  ·  VC ' + entry.units.length;
        return lines.join('\n');
    }

    function deviceTooltip(entry) {
        if (entry.kind === 'cluster') return entry.name + ' collapsed in the diagram';
        var lines = [entryName(entry) + ' (' + entry.ip + ')'];
        lines.push('Status: ' + DM.healthStyle(entry.health).label);
        if (entry.units && entry.units.length > 1) lines.push('Stack (virtual chassis), ' + entry.units.length + ' members');
        var model = (entry.units || []).map(function (u) { return u.model; }).filter(Boolean)[0];
        if (model) lines.push('Model: ' + model);
        if (entry.kind === 'unscanned' || entry.kind === 'other') lines.push('Not scanned (seen as a neighbour)');
        return lines.join('\n');
    }

    var KIND_WORD = { trunk: 'trunk', access: 'access', unknown: 'mode not known', unscanned: 'to an unscanned neighbour',
        blocked: 'STP blocking', degraded: 'LAG degraded', down: 'down / error-disabled' };

    // scene: see export-svg.js. opts: { name (diagram page name), modified (ISO time), nameOf(ip) }.
    // Returns { xml, vertices, edges }.
    function buildDrawio(scene, opts) {
        var s = scene || {};
        var o = opts || {};
        var nodes = (s.nodes || []).filter(function (nd) { return nd && isFinite(nd.x) && isFinite(nd.y) && nd.model; });
        var idOf = new Map();
        var nameOf = o.nameOf || function (ip) { return ip; };
        var cells = [];
        var vertices = 0, edgeCount = 0;

        nodes.forEach(function (nd, i) {
            var entries = nd.model.devices || [];
            if (!entries.length) return;
            // A Diagram node is one device (or one collapsed group); a shared cabinet only happens on the Map.
            var e = entries[0];
            var id = 'd' + (i + 1);
            idOf.set(String(nd.id), id);
            var units = (e.kind === 'switch' || e.kind === 'stack') ? (e.units || []) : [];
            var stack = units.length > 1;
            var h = stack ? HEAD + units.length * (ROW + ROW_GAP) + INSET - ROW_GAP : H;
            var x = nd.x * POS_SCALE - W / 2, y = nd.y * POS_SCALE - h / 2;
            var model = units.map(function (u) { return u.model; }).filter(Boolean)[0] || '';
            cells.push('<UserObject id="' + id + '" label="' + attr(deviceLabel(e)) + '" tooltip="' + attr(deviceTooltip(e)) + '"'
                + ' hostname="' + attr(e.kind === 'cluster' ? '' : entryName(e)) + '" ip="' + attr(e.kind === 'cluster' ? '' : e.ip) + '"'
                + ' model="' + attr(model) + '" health="' + attr(e.health) + '" members="' + attr(e.kind === 'cluster' ? e.count : (units.length || 1)) + '">'
                + '<mxCell style="' + attr(vertexStyle(e, stack)) + '" vertex="1" parent="1">'
                + '<mxGeometry x="' + num(x) + '" y="' + num(y) + '" width="' + W + '" height="' + num(h) + '" as="geometry"/></mxCell></UserObject>');
            vertices++;
            if (stack) {
                units.forEach(function (u, j) {
                    var absent = u.state === 'absent';
                    var st = styleString({ rounded: 0, whiteSpace: 'wrap', html: 0, fontSize: 9, fontColor: absent ? '#b3261e' : FONT_COLOR,
                        fillColor: absent ? '#fbe4e2' : '#ffffff', strokeColor: absent ? '#d64541' : '#9aa5b4', align: 'left', spacingLeft: 4,
                        movable: 0, resizable: 0, deletable: 1, connectable: 0 });
                    cells.push('<mxCell id="' + id + '-m' + (j + 1) + '" value="' + attr(memberText(u)) + '" style="' + attr(st) + '" vertex="1" connectable="0" parent="' + id + '">'
                        + '<mxGeometry x="' + INSET + '" y="' + (HEAD + j * (ROW + ROW_GAP)) + '" width="' + (W - 2 * INSET) + '" height="' + ROW + '" as="geometry"/></mxCell>');
                });
            }
        });

        (s.edges || []).forEach(function (ed, i) {
            var src = idOf.get(String(ed.from)), tgt = idOf.get(String(ed.to));
            if (!src || !tgt || src === tgt) return;
            var base = ed.base || TS.edgeStyle(ed.info || null);
            var st = TS.linkStyle(base, { surface: 'map', k: 1, widthBySpeed: true, path: !!ed.path });
            var style = { endArrow: 'none', startArrow: 'none', html: 0, rounded: 0, edgeStyle: 'none', strokeColor: st.color, strokeWidth: num(Math.max(1, st.px)), fontSize: 9, fontColor: '#4a5261' };
            if (st.dashes) { style.dashed = 1; style.dashPattern = st.dashes.map(function (d) { return num(d); }).join(' '); }
            var info = ed.info || null;
            var fromPorts = [], toPorts = [];
            if (info) {
                var fromIsA = String(info.a) === String(ed.from);
                fromPorts = fromIsA ? info.aPorts : info.bPorts;
                toPorts = fromIsA ? info.bPorts : info.aPorts;
            }
            var tip = nameOf(ed.from) + ' ' + (fromPorts.join(', ') || '?') + '  ↔  ' + nameOf(ed.to) + ' ' + (toPorts.join(', ') || '?');
            var facts = [KIND_WORD[base.kind] || base.kind];
            if (info && info.speedMbps) facts.push(TS.formatSpeed(info.speedMbps));
            if (info && info.members > 1) facts.push(info.members + ' LAG members');
            if (info) facts.push(info.errDisabled ? 'error-disabled' : info.state);
            if (!info) tip = 'Link into a collapsed group';
            var id = 'e' + (i + 1);
            cells.push('<UserObject id="' + id + '" label="' + attr(ed.badge || '') + '" tooltip="' + attr(tip + '\n' + facts.join(' · ')) + '"'
                + ' kind="' + attr(base.kind) + '" state="' + attr(info ? (info.errDisabled ? 'error-disabled' : info.state) : '') + '"'
                + ' speed="' + attr(info && info.speedMbps ? TS.formatSpeed(info.speedMbps) : '') + '"'
                + ' sourcePorts="' + attr(fromPorts.join(', ')) + '" targetPorts="' + attr(toPorts.join(', ')) + '">'
                + '<mxCell style="' + attr(styleString(style)) + '" edge="1" parent="1" source="' + src + '" target="' + tgt + '">'
                + '<mxGeometry relative="1" as="geometry"/></mxCell></UserObject>');
            edgeCount++;
            // The port names at each end, as diagrams.net's own edge labels (children of the edge,
            // x = -1..1 along it).
            [[fromPorts, -0.72, 's'], [toPorts, 0.72, 't']].forEach(function (p) {
                if (!p[0] || !p[0].length) return;
                var label = TS.portSummary(p[0]);
                cells.push('<mxCell id="' + id + '-' + p[2] + '" value="' + attr(label) + '" style="' + attr(styleString({ edgeLabel: '', html: 0, align: 'center', verticalAlign: 'middle',
                    resizable: 0, points: '[]', fontSize: 8, fontColor: '#4a5261', labelBackgroundColor: '#ffffff' })) + '" vertex="1" connectable="0" parent="' + id + '">'
                    + '<mxGeometry x="' + p[1] + '" relative="1" as="geometry"><mxPoint as="offset"/></mxGeometry></mxCell>');
            });
        });

        var name = o.name || 'Topology';
        var xml = '<?xml version="1.0" encoding="UTF-8"?>\n'
            + '<mxfile host="PS_NetworkMapper" modified="' + attr(o.modified || new Date().toISOString()) + '" agent="PS_NetworkMapper Network Visualizer" version="24.7.17" type="device">\n'
            + '  <diagram id="topology" name="' + attr(name) + '">\n'
            + '    <mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="0" pageScale="1" pageWidth="1169" pageHeight="827" math="0" shadow="0">\n'
            + '      <root>\n'
            + '        <mxCell id="0"/>\n'
            + '        <mxCell id="1" parent="0"/>\n'
            + cells.map(function (c) { return '        ' + c; }).join('\n') + (cells.length ? '\n' : '')
            + '      </root>\n'
            + '    </mxGraphModel>\n'
            + '  </diagram>\n'
            + '</mxfile>\n';
        return { xml: xml, vertices: vertices, edges: edgeCount };
    }

    var ExportDrawio = { buildDrawio: buildDrawio, HEALTH_STYLE: HEALTH_STYLE, deviceLabel: deviceLabel, memberText: memberText };
    if (isNode) module.exports = ExportDrawio;
    else if (typeof window !== 'undefined') window.ExportDrawio = ExportDrawio;
})();

// Pure visual encodings shared by the Diagram and the Map: per-link details pulled from the snapshot,
// THE link style (linkStyle - one mapping from a link's kind and state to colour, width, dash and
// opacity, used by the diagram's edges and the map's polylines alike), and escaped tooltip markup.
// Device kind and health are device-marker.js's, re-exported here for existing callers; the marker
// itself is drawn by device-marker.js. No vis-network, no map engine, no DOM: node:test runs it all.

(function () {
    var ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
    function esc(val) {
        if (val === null || val === undefined) return '';
        return String(val).replace(/[&<>"']/g, function (c) { return ESCAPES[c]; });
    }

    function asList(val) {
        if (Array.isArray(val)) return val.filter(function (item) { return item !== null && item !== undefined; });
        if (val === null || val === undefined) return [];
        return [val];
    }

    var DM = (typeof module !== 'undefined' && module.exports) ? require('./device-marker.js') : window.DeviceMarker;
    var COLORS = DM.COLORS;
    var HEALTH = DM.HEALTH;

    var EDGE_COLORS = {
        trunk: '#7f9bbd', access: '#626e7e', unknown: '#6b7787',
        blocked: '#e0a43a', degraded: '#ef8a3c', down: '#e5534b', unscanned: '#4f5866',
        vlan: '#4f9dff', path: '#22d3ee',
    };

    var vendorOf = DM.vendorOf, nodeKind = DM.nodeKind, healthLevel = DM.healthLevel, healthStyle = DM.healthStyle;

    // ---- per-link details from the snapshot ----

    function stripUnit(port) {
        return String(port === null || port === undefined ? '' : port).replace(/\.\d+$/, '');
    }
    var INTERCONNECT_RE = /^(?:vcp|bme|reth|me|vme)/;

    // '20Gbps', '10 Gbps', '1000 Mbps', '1G', 'Auto' -> megabits per second, or null.
    function parseSpeedMbps(text) {
        if (text === null || text === undefined) return null;
        var m = /^\s*([\d.]+)\s*([kmgt])?(?:b(?:ps|it)?(?:\/s)?)?\s*$/i.exec(String(text));
        if (!m) return null;
        var n = parseFloat(m[1]);
        if (!isFinite(n) || n <= 0) return null;
        var unit = (m[2] || 'm').toLowerCase();
        var mult = { k: 0.001, m: 1, g: 1000, t: 1000000 }[unit];
        return n * mult;
    }

    function formatSpeed(mbps) {
        if (!mbps) return null;
        if (mbps >= 1000) { var g = mbps / 1000; return (g % 1 === 0 ? g : g.toFixed(1)) + 'G'; }
        return Math.round(mbps) + 'M';
    }

    function pairKey(a, b) { a = String(a); b = String(b); return a < b ? a + '|' + b : b + '|' + a; }

    var BLOCKED_RE = /^(?:BLK|DIS|DSC|BLOCKING|DISCARDING|BLOCKED|DISABLED)$/i;
    function rowBlocked(row) {
        if (!row) return false;
        if (row.STP && BLOCKED_RE.test(String(row.STP))) return true;
        var detail = row.StpDetail;
        if (detail && typeof detail === 'object') {
            return Object.keys(detail).some(function (k) { return detail[k] && BLOCKED_RE.test(String(detail[k].State || '')); });
        }
        return false;
    }
    function errorField(v) { return v !== null && v !== undefined && v !== '' && String(v) !== 'None'; }
    function rowErrDisabled(row) {
        return !!row && (errorField(row.EthernetSwitchingError) || errorField(row.BpduError) || errorField(row.LoopDetectPduError)
            || /err[- ]?disabled/i.test(String(row.Link || '')));
    }
    function rowDown(row) {
        return !!row && (String(row.Link || '').toLowerCase() === 'down' || String(row.Admin || '').toLowerCase() === 'down');
    }
    function rowMode(row) {
        var vlans = asList(row && row.Vlans);
        if (!vlans.length) return null;
        var tagged = 0, trunk = false, access = false;
        vlans.forEach(function (v) {
            if (!v || typeof v !== 'object') return;
            if (v.Mode === 'trunk') trunk = true;
            else if (v.Mode === 'access') access = true;
            if (v.Tagged) tagged++;
        });
        if (trunk || tagged > 1) return 'trunk';
        if (access) return 'access';
        return vlans.length > 1 ? 'trunk' : 'access';
    }

    // Per device pair (the same pairs computeNeighborEdges draws): the ports at each end, LAG member
    // count, aggregate speed, trunk/access, and whether a port on it is STP-blocked, down or degraded.
    // One pass over each device's neighbours and interface rows - no MAC-table walk, so it stays cheap
    // at fleet scale (buildPortGraph does far more and is not needed to draw a line).
    function computeLinkDetails(topology) {
        var devices = asList(topology).filter(function (d) { return d && d.DeviceIP; });
        var byIp = new Map();
        var index = new Map();
        devices.forEach(function (d) {
            var ip = String(d.DeviceIP);
            byIp.set(ip, d);
            var rows = new Map(), bundleOf = new Map();
            asList(d.Interfaces).forEach(function (r) {
                if (!r || !r.Port) return;
                rows.set(String(r.Port), r);
                if (r.Bundle) bundleOf.set(String(r.Port), String(r.Bundle));
            });
            index.set(ip, { rows: rows, bundleOf: bundleOf });
        });

        var links = new Map();
        function endFor(rec, ip) {
            if (!rec.ends[ip]) rec.ends[ip] = new Map();   // edgePort -> Set(member ports)
            return rec.ends[ip];
        }
        function note(rec, ip, port) {
            var idx = index.get(ip);
            var bare = stripUnit(port);
            if (!bare || INTERCONNECT_RE.test(bare)) return;
            var edgePort = (idx && idx.bundleOf.get(bare)) || bare;
            var end = endFor(rec, ip);
            if (!end.has(edgePort)) end.set(edgePort, new Set());
            if (edgePort !== bare) end.get(edgePort).add(bare);
        }

        devices.forEach(function (d) {
            var ip = String(d.DeviceIP);
            asList(d.Neighbors).forEach(function (n) {
                var peer = String(n.ManagementIP);
                if (!peer || peer === 'Unknown' || peer === '0.0.0.0' || peer === 'undefined') return;
                var key = pairKey(ip, peer);
                var rec = links.get(key);
                if (!rec) {
                    var parts = key.split('|');
                    rec = { a: parts[0], b: parts[1], ends: {}, unscanned: false };
                    links.set(key, rec);
                }
                if (!byIp.has(peer)) rec.unscanned = true;
                note(rec, ip, n.LocalPort);
                // The far end's port as this device heard it - the only record of an unscanned peer's port.
                if (n.RemotePort) note(rec, peer, n.RemotePort);
            });
        });

        var out = new Map();
        links.forEach(function (rec, key) {
            out.set(key, summarizeLink(rec, index));
        });
        return out;
    }

    function summarizeLink(rec, index) {
        var sides = [rec.a, rec.b].map(function (ip) {
            var end = rec.ends[ip] || new Map();
            var idx = index.get(ip);
            var ports = Array.from(end.keys()).sort();
            var members = 0, speed = 0, speedKnown = true, rows = [];
            ports.forEach(function (p) {
                var row = idx ? idx.rows.get(p) : null;
                var memberSet = end.get(p);
                var bundleMembers = asList(row && row.BundleMembers).length;
                var m = Math.max(memberSet.size, bundleMembers, 1);
                members += m;
                var s = parseSpeedMbps(row && (row.SpeedNegotiated || row.SpeedResolved || row.SpeedConfigured));
                if (!s && row) {
                    // A bundle often reports no speed of its own; its members do.
                    var memberRow = idx.rows.get(Array.from(memberSet)[0] || asList(row.BundleMembers)[0]);
                    var ms = parseSpeedMbps(memberRow && (memberRow.SpeedNegotiated || memberRow.SpeedResolved || memberRow.SpeedConfigured));
                    if (ms) s = ms * m;
                }
                if (s) speed += s; else speedKnown = false;
                if (row) rows.push(row);
            });
            return { ip: ip, ports: ports, members: members, speed: speedKnown && ports.length ? speed : null, rows: rows, idx: idx, end: end };
        });

        var A = sides[0], B = sides[1];
        var linkCount = Math.max(A.ports.length, B.ports.length, 1);
        var members = Math.max(A.members, B.members, 1);
        var speedMbps = A.speed || B.speed || null;

        var mode = null, blocked = false, down = false, errDisabled = false, degraded = false;
        sides.forEach(function (s) {
            s.rows.forEach(function (row) {
                var m = rowMode(row);
                if (m === 'trunk') mode = 'trunk'; else if (m === 'access' && !mode) mode = 'access';
                if (rowBlocked(row)) blocked = true;
                if (rowErrDisabled(row)) errDisabled = true;
                if (rowDown(row)) down = true;
                // A bundle that is up with a member down has lost capacity.
                if (!rowDown(row) && s.idx) {
                    var mem = asList(row.BundleMembers);
                    if (mem.length > 1 && mem.some(function (mp) { return rowDown(s.idx.rows.get(String(mp))); })) degraded = true;
                }
            });
        });

        var state = (down || errDisabled) ? 'down' : blocked ? 'blocked' : degraded ? 'degraded' : 'up';
        return {
            a: A.ip, b: B.ip,
            aPorts: A.ports, bPorts: B.ports,
            links: linkCount, members: members, speedMbps: speedMbps,
            mode: mode, state: state, errDisabled: errDisabled,
            unscanned: !!rec.unscanned,
        };
    }

    // ---- edge styles ----

    // Width from aggregate speed where known, else from LAG member count.
    function edgeWidth(info) {
        if (!info) return 2;
        var s = info.speedMbps;
        if (s) {
            if (s >= 100000) return 6;
            if (s >= 40000) return 5;
            if (s >= 20000) return 4.2;
            if (s >= 10000) return 3.2;
            if (s >= 1000) return 2.2;
            return 1.6;
        }
        return Math.min(2 + (Math.max(1, info.members || 1) - 1) * 1.1, 5.5);
    }

    // info: computeLinkDetails' entry, or null (an edge into a collapsed group, or no data).
    // Returns the resting style: { color, width, dashes, kind } where kind names the legend entry.
    function edgeStyle(info) {
        if (!info) return { color: EDGE_COLORS.unknown, width: 2, dashes: false, kind: 'unknown' };
        var width = edgeWidth(info);
        if (info.state === 'down') return { color: EDGE_COLORS.down, width: Math.max(width, 2), dashes: [3, 5], kind: 'down' };
        if (info.unscanned) return { color: EDGE_COLORS.unscanned, width: 1.5, dashes: [4, 5], kind: 'unscanned' };
        if (info.state === 'blocked') return { color: EDGE_COLORS.blocked, width: width, dashes: [9, 6], kind: 'blocked' };
        if (info.state === 'degraded') return { color: EDGE_COLORS.degraded, width: width, dashes: false, kind: 'degraded' };
        if (info.mode === 'trunk') return { color: EDGE_COLORS.trunk, width: width, dashes: false, kind: 'trunk' };
        if (info.mode === 'access') return { color: EDGE_COLORS.access, width: Math.min(width, 2), dashes: false, kind: 'access' };
        return { color: EDGE_COLORS.unknown, width: width, dashes: false, kind: 'unknown' };
    }

    // THE link style, for both surfaces. base: edgeStyle(info) (its kind and resting screen width).
    // opts: { surface: 'diagram' | 'map', k: the marker scale (DeviceMarker.markerScale) so lines grow
    // and shrink gently with the icons, scale: vis-network's zoom (diagram only: its widths and dashes
    // are in world units), widthBySpeed (default true), path, vlan (null | carries | not), focus (null |
    // in the focused neighbourhood | not) }. Returns { kind, color, width, dashes (array | false),
    // opacity, px } where width/dashes are in the surface's units and px is the on-screen width.
    var LINK_OPACITY = { unscanned: 0.42 };
    var LINK_DIM = { vlan: 0.15, focus: 0.12 };
    function lineScale(k) { return Math.max(0.7, Math.min(1.2, 0.55 + 0.45 * (k || 1))); }
    function linkStyle(base, opts) {
        var o = opts || {};
        var b = base || edgeStyle(null);
        var color = b.color, w = b.width, opacity = LINK_OPACITY[b.kind] || 0.95;
        if (o.widthBySpeed === false) w = b.kind === 'access' || b.kind === 'unscanned' ? Math.min(w, 1.6) : 2;
        if (o.path) {
            color = EDGE_COLORS.path; w = Math.max(b.width + 2, 4.5); opacity = 1;
        } else if (o.vlan === true) {
            color = EDGE_COLORS.vlan; w = w + 1; opacity = 1;
        } else if (o.vlan === false) {
            opacity = LINK_DIM.vlan;
        }
        if (o.focus === true) { opacity = 1; w = w + 0.8; }
        else if (o.focus === false && !o.path) opacity = Math.min(opacity, LINK_DIM.focus);
        var ls = lineScale(o.k);
        var px = w * ls;
        var per = o.surface === 'diagram' ? 1 / (o.scale || 1) : 1;
        var dashes = b.dashes ? b.dashes.map(function (d) { return +(d * ls * per).toFixed(3); }) : false;
        return { kind: b.kind, color: color, width: +(px * per).toFixed(3), dashes: dashes, opacity: opacity, px: px };
    }

    // A short mid-edge badge only where it adds something: an aggregate or several parallel links.
    function edgeBadge(info) {
        if (!info) return '';
        var parts = [];
        if (info.members > 1) parts.push(info.members + '×');
        if (info.links > 1 && info.members <= info.links) parts = [info.links + ' links'];
        return parts.join(' ');
    }

    function portSummary(ports) {
        if (!ports || !ports.length) return '';
        return ports.length === 1 ? ports[0] : ports[0] + ' +' + (ports.length - 1);
    }

    var STATE_TEXT = { up: 'Up', down: 'Down', blocked: 'STP blocking / discarding', degraded: 'LAG degraded (member down)' };

    // nameOf(ip) -> display hostname. Every device-supplied value is escaped.
    function edgeTooltipHtml(info, nameOf) {
        if (!info) return '<div class="topo-tip"><div class="topo-tip-title">Link into a collapsed group</div></div>';
        var name = function (ip) { return esc(nameOf ? nameOf(ip) : ip); };
        var rows = [];
        rows.push(['Ports', esc(info.aPorts.join(', ') || '?') + ' &harr; ' + esc(info.bPorts.join(', ') || '?')]);
        if (info.members > 1) rows.push(['Members', String(info.members)]);
        if (info.speedMbps) rows.push(['Speed', esc(formatSpeed(info.speedMbps))]);
        if (info.mode) rows.push(['Mode', info.mode === 'trunk' ? 'Trunk' : 'Access']);
        rows.push(['State', esc(info.errDisabled ? 'Error-disabled' : STATE_TEXT[info.state] || info.state)]);
        if (info.unscanned) rows.push(['Note', 'Far end was not scanned']);
        return '<div class="topo-tip"><div class="topo-tip-title">' + name(info.a) + ' &ndash; ' + name(info.b) + '</div>'
            + rows.map(function (r) { return '<div class="topo-tip-row"><span>' + r[0] + '</span><b>' + r[1] + '</b></div>'; }).join('')
            + '</div>';
    }

    // meta: node meta; level: healthLevel; diag: { errors: [titles], warnings: n }; hint: optional text.
    function nodeTooltipHtml(meta, level, diag, hint) {
        var m = meta || {};
        var h = healthStyle(level);
        var html = '<div class="topo-tip"><div class="topo-tip-title">' + esc(m.hostname && m.hostname !== 'Unknown' ? m.hostname : m.ip) + '</div>';
        html += '<div class="topo-tip-row"><span>IP</span><b>' + esc(m.ip) + '</b></div>';
        if (m.isStack) html += '<div class="topo-tip-row"><span>Stack</span><b>' + esc(m.memberCount) + ' members</b></div>';
        if (m.model) html += '<div class="topo-tip-row"><span>Model</span><b>' + esc(m.model) + '</b></div>';
        if (!m.scanned && m.description) html += '<div class="topo-tip-row"><span>Reported as</span><b>' + esc(m.description) + '</b></div>';
        html += '<div class="topo-tip-row"><span>Status</span><b style="color:' + h.color + '">' + esc(h.label) + '</b></div>';
        var errors = diag && diag.errors ? diag.errors : [];
        if (errors.length) {
            var shown = errors.slice(0, 5);
            html += '<ul class="topo-tip-list">' + shown.map(function (t) { return '<li>' + esc(t) + '</li>'; }).join('')
                + (errors.length > shown.length ? '<li>+' + (errors.length - shown.length) + ' more - see the Diagnostics tab</li>' : '') + '</ul>';
        }
        if (diag && diag.warnings) html += '<div class="topo-tip-row"><span>Warnings</span><b>' + esc(diag.warnings) + '</b></div>';
        if (hint) html += '<div class="topo-tip-hint">' + esc(hint) + '</div>';
        return html + '</div>';
    }

    var TopologyStyle = {
        COLORS: COLORS, HEALTH: HEALTH, EDGE_COLORS: EDGE_COLORS,
        esc: esc, vendorOf: vendorOf, nodeKind: nodeKind,
        healthLevel: healthLevel, healthStyle: healthStyle,
        parseSpeedMbps: parseSpeedMbps, formatSpeed: formatSpeed, pairKey: pairKey,
        rowMode: rowMode, rowErrDisabled: rowErrDisabled, rowDown: rowDown,
        computeLinkDetails: computeLinkDetails, edgeWidth: edgeWidth, edgeStyle: edgeStyle, edgeBadge: edgeBadge,
        linkStyle: linkStyle, lineScale: lineScale, LINK_DIM: LINK_DIM,
        portSummary: portSummary, edgeTooltipHtml: edgeTooltipHtml, nodeTooltipHtml: nodeTooltipHtml,
    };

    // Dual-mode export: node:test (CJS/ESM interop) vs. browser <script> (no `module`).
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = TopologyStyle;
    } else if (typeof window !== 'undefined') {
        window.TopologyStyle = TopologyStyle;
    }
})();

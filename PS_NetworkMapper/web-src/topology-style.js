// Pure visual encodings for the topology diagram: short labels, node health, per-link details pulled
// from the snapshot, edge styles, escaped tooltip markup, and the canvas drawing of one device card.
// No vis-network and no DOM beyond the canvas context handed to drawNodeCard, so node:test runs every
// mapping directly. graph.js owns WHEN these are applied; this file owns WHAT they look like.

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

    // ---- palette (dark canvas; matches the Map view's rack markers and index.html's dark theme) ----
    var COLORS = {
        canvas: '#11151b',
        card: '#1f252e', cardEdge: '#3a4351', cardHover: '#7ab8ff',
        cardUnscanned: '#171b21', cardUnscannedEdge: '#4a5261',
        text: '#e6ebf2', textMuted: '#8d97a4', textUnscanned: '#a3adb9',
        glyph: '#9fb0c6', glyphPorts: '#0b0e12',
        selected: '#4CAF50', selectedGlow: 'rgba(76,175,80,0.65)',
        overviewOk: '#8fa6c4',
        cluster: '#d9b34e', clusterCard: '#2a2617', clusterText: '#e8cf8a',
    };

    // Health, most severe first. Errors and a failed scan are red; warnings and a partial scan amber.
    var HEALTH = {
        error:       { color: '#e5534b', dot: 'solid',  label: 'Errors found (see Diagnostics)' },
        failed:      { color: '#e5534b', dot: 'ring',   label: 'Scan failed' },
        unreachable: { color: '#e5534b', dot: 'ring',   label: 'Neighbour reported unreachable' },
        partial:     { color: '#e0a43a', dot: 'ring',   label: 'Partial scan' },
        warn:        { color: '#e0a43a', dot: 'solid',  label: 'Warnings found' },
        ok:          { color: '#3fb37f', dot: null,     label: 'Scanned, no errors or warnings' },
        unknown:     { color: '#5b6573', dot: null,     label: 'Not scanned' },
    };

    var EDGE_COLORS = {
        trunk: '#7f9bbd', access: '#626e7e', unknown: '#6b7787',
        blocked: '#e0a43a', degraded: '#ef8a3c', down: '#e5534b', unscanned: '#4f5866',
        vlan: '#4f9dff', path: '#22d3ee',
    };

    // ---- labels ----

    // Short labels (hostname without the domain) come from topology-graph.js shortLabel.

    // A short vendor word from an LLDP system description, for an unscanned neighbour's second line.
    var VENDORS = [
        [/juniper/i, 'Juniper'], [/cisco/i, 'Cisco'], [/aruba|hewlett|hpe|procurve/i, 'HPE/Aruba'],
        [/arista/i, 'Arista'], [/extreme/i, 'Extreme'], [/fortinet|fortigate/i, 'Fortinet'],
        [/palo ?alto/i, 'Palo Alto'], [/dell/i, 'Dell'], [/ubiquiti|unifi/i, 'Ubiquiti'],
        [/mikrotik/i, 'MikroTik'], [/huawei/i, 'Huawei'], [/linux/i, 'Linux'], [/windows/i, 'Windows'],
    ];
    function vendorOf(description) {
        if (!description) return null;
        for (var i = 0; i < VENDORS.length; i++) if (VENDORS[i][0].test(description)) return VENDORS[i][1];
        return null;
    }

    // switch | stack | unscanned | other (an unscanned neighbour that is plainly not a Juniper switch).
    function nodeKind(meta) {
        if (!meta) return 'unscanned';
        if (meta.scanned) return meta.isStack ? 'stack' : 'switch';
        var v = vendorOf(meta.description);
        return v && v !== 'Juniper' ? 'other' : 'unscanned';
    }

    // ---- health ----

    // meta: buildSwitchMapNodeMeta's row. diag: { errors: [titles], warnings: n }.
    function healthLevel(meta, diag) {
        if (!meta) return 'unknown';
        var errors = diag && diag.errors ? diag.errors.length : 0;
        var warnings = diag && diag.warnings ? diag.warnings : 0;
        if (!meta.scanned) return meta.reachable === false ? 'unreachable' : 'unknown';
        if (errors > 0) return 'error';
        var status = meta.scanStatus;
        if (status && status !== 'Ok' && status !== 'Partial') return 'failed';
        if (status === 'Partial') return 'partial';
        if (warnings > 0) return 'warn';
        return 'ok';
    }

    function healthStyle(level) { return HEALTH[level] || HEALTH.unknown; }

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
        if (m.isStack) html += '<div class="topo-tip-row"><span>Virtual chassis</span><b>' + esc(m.memberCount) + ' members</b></div>';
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

    // ---- node card drawing ----

    var CARD_H = 38, CARD_MIN_W = 118, CARD_MAX_W = 210, ICON_W = 30, PAD_R = 12;
    var FONT_MAIN = '600 12px "Segoe UI", Tahoma, Arial, sans-serif';
    var FONT_SUB = '10px "Segoe UI", Tahoma, Arial, sans-serif';

    // Width from the label text, measured once per visual and cached on it.
    function cardSize(ctx, visual) {
        if (!visual._w) {
            var w = ICON_W + PAD_R + 8;
            if (ctx && ctx.measureText) {
                ctx.font = FONT_MAIN; var a = ctx.measureText(visual.name || '').width;
                ctx.font = FONT_SUB; var b = ctx.measureText(visual.sub || '').width;
                w += Math.max(a, b);
            } else {
                w += Math.max(String(visual.name || '').length * 7, String(visual.sub || '').length * 6);
            }
            visual._w = Math.max(CARD_MIN_W, Math.min(CARD_MAX_W, Math.ceil(w)));
        }
        return { width: visual._w, height: CARD_H };
    }

    function roundRect(ctx, x, y, w, h, r) {
        ctx.beginPath();
        ctx.moveTo(x + r, y);
        ctx.lineTo(x + w - r, y); ctx.quadraticCurveTo(x + w, y, x + w, y + r);
        ctx.lineTo(x + w, y + h - r); ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
        ctx.lineTo(x + r, y + h); ctx.quadraticCurveTo(x, y + h, x, y + h - r);
        ctx.lineTo(x, y + r); ctx.quadraticCurveTo(x, y, x + r, y);
        ctx.closePath();
    }

    function drawGlyph(ctx, kind, cx, cy, count) {
        ctx.lineWidth = 1;
        if (kind === 'stack') {
            // One slab per member, like the Map's rack units; at most four drawn, the badge says how many.
            var n = Math.max(2, Math.min(4, count || 2));
            var slabH = 4, gap = 1.5, total = n * slabH + (n - 1) * gap, top = cy - total / 2;
            for (var i = 0; i < n; i++) {
                ctx.fillStyle = COLORS.glyph;
                ctx.fillRect(cx - 9, top + i * (slabH + gap), 18, slabH);
                ctx.fillStyle = COLORS.glyphPorts;
                ctx.fillRect(cx - 6, top + i * (slabH + gap) + 1.5, 10, 1);
            }
            // Member-count badge.
            ctx.fillStyle = '#d9b860';
            ctx.beginPath(); ctx.arc(cx + 9, cy + total / 2 + 1, 5.5, 0, Math.PI * 2); ctx.fill();
            ctx.fillStyle = '#1b1606'; ctx.font = '700 8px "Segoe UI", Tahoma, Arial, sans-serif';
            ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
            ctx.fillText(String(count > 9 ? '9+' : count), cx + 9, cy + total / 2 + 1.5);
            return;
        }
        if (kind === 'switch') {
            ctx.fillStyle = COLORS.glyph;
            ctx.fillRect(cx - 10, cy - 4, 20, 8);
            ctx.fillStyle = COLORS.glyphPorts;
            for (var p = 0; p < 6; p++) ctx.fillRect(cx - 8 + p * 3, cy - 1, 2, 2);
            return;
        }
        if (kind === 'other') {
            // A generic third-party device: a hollow ring with a dot.
            ctx.strokeStyle = COLORS.textMuted; ctx.lineWidth = 1.4;
            ctx.beginPath(); ctx.arc(cx, cy, 7, 0, Math.PI * 2); ctx.stroke();
            ctx.fillStyle = COLORS.textMuted; ctx.beginPath(); ctx.arc(cx, cy, 2.2, 0, Math.PI * 2); ctx.fill();
            return;
        }
        if (kind === 'cluster') {
            ctx.strokeStyle = COLORS.cluster; ctx.lineWidth = 1.6;
            ctx.beginPath(); ctx.moveTo(cx - 6, cy); ctx.lineTo(cx + 6, cy); ctx.moveTo(cx, cy - 6); ctx.lineTo(cx, cy + 6); ctx.stroke();
            return;
        }
        // Unscanned: a dashed outline slab with a question mark.
        ctx.strokeStyle = COLORS.textMuted;
        if (ctx.setLineDash) ctx.setLineDash([2, 2]);
        ctx.strokeRect(cx - 10, cy - 5, 20, 10);
        if (ctx.setLineDash) ctx.setLineDash([]);
        ctx.fillStyle = COLORS.textMuted; ctx.font = '700 8px "Segoe UI", Tahoma, Arial, sans-serif';
        ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        ctx.fillText('?', cx, cy + 0.5);
    }

    // A device shown although its layer is off (selected, searched for, on a traced path): a dashed
    // amber outline, the same note the Layers panel gives in words.
    var REVEALED_COLOR = '#e8c27e';

    // visual: { kind, name, sub, count, health, errorCount }. state: { selected, hover, dimmed, scale,
    // labels (default true), health (default true), revealed }.
    function drawNodeCard(ctx, x, y, visual, state) {
        var size = cardSize(ctx, visual);
        var w = size.width, h = size.height, left = x - w / 2, top = y - h / 2;
        var showLabels = state.labels !== false, showHealth = state.health !== false;
        var health = healthStyle(showHealth ? visual.health : (visual.health === 'unknown' ? 'unknown' : 'ok'));
        var isCluster = visual.kind === 'cluster';
        var unscanned = visual.kind === 'unscanned' || visual.kind === 'other';
        var scale = state.scale || 1;

        ctx.save();
        if (state.dimmed) ctx.globalAlpha = state.dimmed;

        // Overview: a solid block, at least a few screen pixels tall, coloured by what matters at that
        // distance - red/amber where something is wrong, steel for a healthy switch, grey if unscanned.
        if (scale < 0.14) {
            var bh = Math.max(h, 7 / scale), bw = Math.max(w, 14 / scale);
            var lvl = showHealth ? visual.health : (visual.health === 'unknown' ? 'unknown' : 'ok');
            ctx.fillStyle = isCluster ? COLORS.cluster
                : (lvl === 'ok') ? COLORS.overviewOk
                : (lvl === 'unknown') ? '#5b6573'
                : health.color;
            ctx.fillRect(x - bw / 2, y - bh / 2, bw, bh);
            if (state.revealed) {
                ctx.strokeStyle = REVEALED_COLOR; ctx.lineWidth = 2 / scale;
                if (ctx.setLineDash) ctx.setLineDash([4 / scale, 3 / scale]);
                ctx.strokeRect(x - bw / 2 - 6 / scale, y - bh / 2 - 6 / scale, bw + 12 / scale, bh + 12 / scale);
                if (ctx.setLineDash) ctx.setLineDash([]);
            }
            if (state.selected) {
                ctx.strokeStyle = COLORS.selected; ctx.lineWidth = 3 / scale;
                ctx.strokeRect(x - bw / 2 - 3 / scale, y - bh / 2 - 3 / scale, bw + 6 / scale, bh + 6 / scale);
            }
            ctx.restore();
            return size;
        }

        // Middle distance (a whole campus fitted to the screen): the card is drawn a little larger
        // than its layout size, so it still reads as a card with a glyph rather than a sliver.
        var k = midZoomInflation(scale);
        if (k > 1) {
            ctx.save();
            ctx.translate(x, y); ctx.scale(k, k); ctx.translate(-x, -y);
        }

        if (state.revealed) {
            ctx.save();
            ctx.strokeStyle = REVEALED_COLOR; ctx.lineWidth = 1.5;
            if (ctx.setLineDash) ctx.setLineDash([4, 3]);
            roundRect(ctx, left - 8, top - 8, w + 16, h + 16, 11);
            ctx.stroke();
            ctx.restore();
        }

        if (state.selected) {
            ctx.save();
            ctx.shadowColor = COLORS.selectedGlow; ctx.shadowBlur = 14;
            ctx.strokeStyle = COLORS.selected; ctx.lineWidth = 2.5;
            roundRect(ctx, left - 4, top - 4, w + 8, h + 8, 9);
            ctx.stroke();
            ctx.restore();
        }

        roundRect(ctx, left, top, w, h, 6);
        ctx.fillStyle = isCluster ? COLORS.clusterCard : unscanned ? COLORS.cardUnscanned : COLORS.card;
        ctx.fill();
        if (isCluster || unscanned) { if (ctx.setLineDash) ctx.setLineDash([5, 3]); }
        var errorEdge = showHealth && visual.health === 'error';
        ctx.lineWidth = errorEdge ? 1.6 : 1;
        ctx.strokeStyle = state.hover ? COLORS.cardHover
            : isCluster ? COLORS.cluster
            : errorEdge ? health.color
            : unscanned ? COLORS.cardUnscannedEdge : COLORS.cardEdge;
        ctx.stroke();
        if (ctx.setLineDash) ctx.setLineDash([]);

        // Health accent along the left edge.
        if (!isCluster && showHealth) {
            ctx.save();
            roundRect(ctx, left, top, w, h, 6); ctx.clip();
            ctx.fillStyle = health.color;
            ctx.fillRect(left, top, 3.5, h);
            ctx.restore();
        }

        // Level of detail. Close: glyph, name and IP. Middle distance: the name alone, drawn at a
        // constant ~10px on screen so an overview stays labelled. Far: the card and its accents only.
        var detailed = scale >= 0.55;
        if (detailed) drawGlyph(ctx, visual.kind, left + 4 + ICON_W / 2, y, visual.count);
        if (detailed && showLabels) {
            ctx.textAlign = 'left'; ctx.textBaseline = 'alphabetic';
            ctx.font = FONT_MAIN;
            ctx.fillStyle = isCluster ? COLORS.clusterText : unscanned ? COLORS.textUnscanned : COLORS.text;
            var textX = left + ICON_W + 6, maxW = w - ICON_W - PAD_R;
            ctx.fillText(visual.name || '', textX, y - 1.5, maxW);
            if (visual.sub) {
                ctx.font = FONT_SUB; ctx.fillStyle = COLORS.textMuted;
                ctx.fillText(visual.sub, textX, y + 11, maxW);
            }
        }
        if (!detailed && scale >= 0.2) drawGlyph(ctx, visual.kind, x, y, visual.count);
        // Status dot, top-right: solid for findings, a ring for an incomplete or failed scan.
        if (health.dot && !isCluster && showHealth) {
            var dx = left + w - 2, dy = top + 2, r = visual.errorCount ? 7 : 5;
            ctx.beginPath(); ctx.arc(dx, dy, r, 0, Math.PI * 2);
            ctx.fillStyle = health.dot === 'solid' ? health.color : COLORS.canvas;
            ctx.fill();
            ctx.lineWidth = 2; ctx.strokeStyle = health.color; ctx.stroke();
            if (visual.errorCount && detailed) {
                ctx.fillStyle = '#ffffff'; ctx.font = '700 8px "Segoe UI", Tahoma, Arial, sans-serif';
                ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
                ctx.fillText(visual.errorCount > 9 ? '9+' : String(visual.errorCount), dx, dy + 0.5);
            }
        }
        if (k > 1) ctx.restore();
        if (!detailed && scale >= 0.14 && showLabels) {
            var px = Math.min(34, 11 / scale);
            ctx.font = '600 ' + px.toFixed(1) + 'px "Segoe UI", Tahoma, Arial, sans-serif';
            // Hung under the card, as the Map hangs a hostname under its rack, so the card's health
            // accents stay visible.
            var ly = y + h * k / 2 + px * 0.75;
            ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
            ctx.lineJoin = 'round';
            ctx.lineWidth = 3 / scale; ctx.strokeStyle = 'rgba(17,21,27,0.9)';
            ctx.strokeText(visual.name || '', x, ly);
            ctx.fillStyle = isCluster ? COLORS.clusterText : unscanned ? COLORS.textUnscanned : '#c9d3df';
            ctx.fillText(visual.name || '', x, ly);
        }

        ctx.restore();
        return size;
    }

    // How much larger than its layout size a card is drawn at middle zoom (1 = not at all). Capped so a
    // card never grows into its neighbours at the layout's leaf spacing; graph.js hit-tests the same.
    function midZoomInflation(scale) {
        if (!(scale >= 0.14 && scale < 0.55)) return 1;
        return Math.min(1.3, Math.max(1, 0.42 / scale));
    }

    var TopologyStyle = {
        COLORS: COLORS, HEALTH: HEALTH, EDGE_COLORS: EDGE_COLORS,
        esc: esc, vendorOf: vendorOf, nodeKind: nodeKind,
        healthLevel: healthLevel, healthStyle: healthStyle,
        parseSpeedMbps: parseSpeedMbps, formatSpeed: formatSpeed, pairKey: pairKey,
        computeLinkDetails: computeLinkDetails, edgeWidth: edgeWidth, edgeStyle: edgeStyle, edgeBadge: edgeBadge,
        portSummary: portSummary, edgeTooltipHtml: edgeTooltipHtml, nodeTooltipHtml: nodeTooltipHtml,
        cardSize: cardSize, drawNodeCard: drawNodeCard, midZoomInflation: midZoomInflation,
    };

    // Dual-mode export: node:test (CJS/ESM interop) vs. browser <script> (no `module`).
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = TopologyStyle;
    } else if (typeof window !== 'undefined') {
        window.TopologyStyle = TopologyStyle;
    }
})();

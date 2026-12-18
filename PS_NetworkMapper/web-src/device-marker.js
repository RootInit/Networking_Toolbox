// The one device marker both views draw: the Diagram (vis-network, canvas) and the Map (geo-map.js, DOM).
//
// A marker is a small cabinet. Each device in it is a block of 1U units, one per virtual-chassis
// member (a standalone switch is one unit), each unit with its member number, a port strip, an M/B
// role tag and a presence LED. Every device block carries a health stripe down its left edge and a
// status dot on its top-right corner (solid for findings, a ring for an incomplete or failed scan).
// Unscanned and other-vendor neighbours are a dashed cabinet with a "?" or a ring glyph; a collapsed
// group is an amber dashed cabinet with a "+N". Several devices pinned to one spot on the Map share
// one cabinet, divided by a rule. The name and IP are NOT inside the marker: they are its label,
// placed beside it by label-declutter.js so labels never collide.
//
// Implemented once: entries/model/layout below are pure (node:test runs them without a DOM), and the
// two painters - drawMarker (canvas) and markerHtml (DOM, positioned from the same layout and styled
// by css(), which is generated from the same constants) - only paint what layout() decided.

(function () {
    var ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
    function esc(val) {
        if (val === null || val === undefined) return '';
        return String(val).replace(/[&<>"']/g, function (c) { return ESCAPES[c]; });
    }
    function asArray(val) {
        if (Array.isArray(val)) return val.filter(function (item) { return item !== null && item !== undefined; });
        if (val === null || val === undefined) return [];
        return [val];
    }
    function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }

    // ---- palette (dark only) ----
    var COLORS = {
        chassis: '#1d232b', chassisEdge: '#56606e',
        unit: '#343b47', unitEdge: '#10141a', unitText: '#cbd5e1', ports: '#0b0e12', role: '#d9b860',
        absentUnit: '#3d2b2e', absentText: '#e8a29c',
        ghost: '#171b21', ghostEdge: '#4a5261', ghostUnit: '#1d2229', ghostUnitEdge: '#5b6573', ghostGlyph: '#8d97a4',
        cluster: '#d9b34e', clusterChassis: '#2a2617', clusterUnit: '#3a341f', clusterText: '#e8cf8a',
        hover: '#7ab8ff', selected: '#4CAF50', selectedGlow: 'rgba(76,175,80,0.65)', revealed: '#e8c27e',
        divider: '#8a95a5', canvas: '#11151b', overviewOk: '#8fa6c4', overviewUnknown: '#5b6573',
        ledOn: '#97C2FC', ledAbsent: '#e5534b',
    };

    // Health, most severe first (the same reading the Diagnostics tab gives).
    var HEALTH = {
        error:       { color: '#e5534b', dot: 'solid',  label: 'Errors found (see Diagnostics)', severity: 5 },
        failed:      { color: '#e5534b', dot: 'ring',   label: 'Scan failed', severity: 4 },
        unreachable: { color: '#e5534b', dot: 'ring',   label: 'Neighbour reported unreachable', severity: 4 },
        partial:     { color: '#e0a43a', dot: 'ring',   label: 'Partial scan', severity: 3 },
        warn:        { color: '#e0a43a', dot: 'solid',  label: 'Warnings found', severity: 2 },
        ok:          { color: '#3fb37f', dot: null,     label: 'Scanned, no errors or warnings', severity: 0 },
        unknown:     { color: '#5b6573', dot: null,     label: 'Not scanned', severity: 0 },
    };
    function healthStyle(level) { return HEALTH[level] || HEALTH.unknown; }

    // ---- geometry, in marker pixels at scale k = 1 ----
    var GEOM = {
        W: 92,            // cabinet width
        CAP: 4,           // cabinet frame above the first and below the last unit
        PAD_L: 8,         // room for the health stripe
        PAD_R: 4,
        STRIPE_X: 2, STRIPE_W: 4,
        GAP: 2,           // between two units of one device
        DIVIDER: 7,       // between two devices sharing a cabinet
        RADIUS: 4,
        DOT_R: 5.5, DOT_R_COUNT: 7,
        // Inside a unit, from its left edge (unit width W - PAD_L - PAD_R):
        NUM_RIGHT: 13, PORTS_X: 17, PORTS_RIGHT: 23, PORT_W: 2.5, PORT_PITCH: 3.5, PORT_H: 3.5,
        ROLE_FROM_RIGHT: 15, LED_FROM_RIGHT: 6, LED_R: 2.8,
        RING: 3.5,        // selection ring outset
        REVEAL: 7,        // "shown although its layer is off" outline outset
        MAX_UNITS: 10,
    };
    GEOM.UW = GEOM.W - GEOM.PAD_L - GEOM.PAD_R;
    // Unit height by member count: a five-member chassis still fits beside its neighbours.
    function unitHeight(n) { return n <= 4 ? 15 : n <= 6 ? 12 : 9; }
    var FONT_FACE = '"Segoe UI", Tahoma, Arial, sans-serif';

    // ---- per-device entries ----

    function roleTag(role) {
        var r = String(role || '');
        if (/master/i.test(r)) return 'M';
        if (/backup/i.test(r)) return 'B';
        return '';
    }
    function memberState(status) {
        if (status === null || status === undefined || status === '') return 'unknown';
        return String(status).toLowerCase() === 'prsnt' ? 'present' : 'absent';
    }
    // One unit per member, top to bottom in member-id (FPC) order; no usable member record still gives
    // one unit, so every device has something to click.
    function buildUnits(device) {
        var members = asArray(device && device.StackMembers).map(function (m) {
            return { fpc: parseInt(m.FPC, 10), role: m.Role, status: m.Status, model: m.Model, serial: m.Serial };
        }).filter(function (m) { return !isNaN(m.fpc); });
        members.sort(function (a, b) { return a.fpc - b.fpc; });
        if (members.length === 0) return [{ member: null, role: '', roleName: '', state: 'unknown', model: '' }];
        var multi = members.length > 1;
        return members.map(function (m) {
            return {
                member: m.fpc, role: multi ? roleTag(m.role) : '', roleName: m.role ? String(m.role) : '',
                state: memberState(m.status), model: m.model && m.model !== 'Unknown' ? String(m.model) : '',
            };
        });
    }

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
    // meta: topology-graph.js buildSwitchMapNodeMeta row. diag: { errors: [titles], warnings: n }.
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

    function shortName(hostname, ip) {
        var h = hostname === null || hostname === undefined ? '' : String(hostname).trim();
        if (!h || h === 'Unknown') return String(ip);
        if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) && h.indexOf(':') === -1 && h.indexOf('.') > 0) h = h.slice(0, h.indexOf('.'));
        // Cut in the middle, as topology-graph.js shortLabel does: the unit number is at the end.
        return h.length > 22 ? h.slice(0, 15) + '…' + h.slice(h.length - 6) : h;
    }

    // What one device contributes to a marker. args: { ip, meta, device, diag }.
    function deviceEntry(args) {
        var a = args || {};
        var ip = String(a.ip);
        var meta = a.meta || null;
        var kind = nodeKind(meta);
        var diag = a.diag || { errors: [], warnings: 0 };
        var sub = ip;
        if (kind === 'other' || (kind === 'unscanned' && meta && meta.description)) {
            var vendor = vendorOf(meta.description);
            if (vendor) sub = vendor + ' · ' + ip;
        }
        var units = (meta && meta.scanned) ? buildUnits(a.device) : [{ member: null, role: '', roleName: '', state: 'unknown', model: '' }];
        var hostname = meta && meta.hostname ? String(meta.hostname) : 'Unknown';
        return {
            ip: ip, kind: kind, hostname: hostname,
            name: meta && meta.label ? String(meta.label) : shortName(hostname, ip),
            sub: sub, health: healthLevel(meta, diag), errorCount: (diag.errors || []).length,
            count: meta && meta.memberCount ? meta.memberCount : units.length,
            units: units, diag: diag,
        };
    }

    // A collapsed group on the Diagram: an amber cabinet with one "+N" unit.
    function clusterEntry(id, memberCount) {
        return {
            ip: String(id), kind: 'cluster', hostname: '', name: '+' + memberCount + ' devices', sub: 'Click to expand',
            health: 'unknown', errorCount: 0, count: memberCount,
            units: [{ member: null, role: '', roleName: '', state: 'unknown', model: '', glyph: '+' + memberCount }],
            diag: { errors: [], warnings: 0 },
        };
    }

    // ---- the marker model ----

    // entries: deviceEntry/clusterEntry rows, already in display order. kind is the marker's: a lone
    // device's own kind, or 'rack' for a shared cabinet.
    function markerModel(entries) {
        var devices = asArray(entries);
        var kind = devices.length === 1 ? devices[0].kind : 'rack';
        var ghost = devices.length > 0 && devices.every(function (d) { return d.kind === 'unscanned' || d.kind === 'other'; });
        var worst = 'ok', sev = -1;
        devices.forEach(function (d) { var s = healthStyle(d.health).severity; if (s > sev) { sev = s; worst = d.health; } });
        return {
            kind: kind, devices: devices, ghost: ghost, cluster: kind === 'cluster',
            health: worst, units: devices.reduce(function (n, d) { return n + Math.min(d.units.length, GEOM.MAX_UNITS); }, 0),
        };
    }

    // ---- layout: every rectangle both painters draw, in marker pixels, origin at the top-left ----

    function layout(model) {
        var G = GEOM;
        var y = G.CAP;
        var devices = [], dividers = [];
        model.devices.forEach(function (d, i) {
            if (i > 0) { dividers.push(y + G.DIVIDER / 2); y += G.DIVIDER; }
            var units = d.units.slice(0, G.MAX_UNITS);
            var uh = unitHeight(units.length);
            var top = y;
            var rows = units.map(function (u, j) {
                var r = { x: G.PAD_L, y: top + j * (uh + G.GAP), w: G.UW, h: uh, unit: u };
                return r;
            });
            var h = units.length * uh + (units.length - 1) * G.GAP;
            y = top + h;
            devices.push({
                entry: d, y: top, h: h, units: rows, uh: uh,
                stripe: { x: G.STRIPE_X, y: top, w: G.STRIPE_W, h: h },
                dot: { x: G.W - 2, y: top + 1, r: d.errorCount ? G.DOT_R_COUNT : G.DOT_R },
                // A lone device's ring goes round the whole cabinet; in a shared one, round its block.
                ring: model.devices.length === 1
                    ? { x: -G.RING, y: -G.RING, w: G.W + 2 * G.RING, h: 0 }
                    : { x: -G.RING, y: top - G.RING + 1, w: G.W + 2 * G.RING, h: h + 2 * G.RING - 2 },
            });
        });
        var H = y + G.CAP;
        devices.forEach(function (dev) { if (dev.ring.h === 0) dev.ring.h = H + 2 * G.RING; });
        return { w: G.W, h: H, devices: devices, dividers: dividers };
    }

    // ---- scale and level of detail ----

    // How big a marker is on screen (k: 1 = the GEOM sizes in CSS pixels) and how much it draws.
    //   full    - unit numbers, role tags, error counts
    //   compact - units, ports, LEDs, stripe, dot; no text (the Map's far zoom, the Diagram's middle)
    //   block   - the Diagram's overview: the cabinet filled with its health colour
    // surface 'diagram': s is vis-network's scale (world -> screen). The marker never grows wider
    // than the layout's leaf spacing allows, so neighbours never overlap their icons.
    // surface 'map': s is the map's zoom (Leaflet's 256 px scale, as geo-map.js keeps it). opts.detail: 'auto' | 'full' | 'compact'.
    var SCALE = {
        diagram: { gain: 1.6, min: 0.62, max: 1.35, worldCap: 215, blockBelowPx: 34, blockMinPx: 18 },
        map: { refZoom: 18, min: 0.38, max: 1.25 },
        fullFrom: 0.85,
    };
    function markerScale(surface, s, opts) {
        var o = opts || {};
        var k, lod;
        if (surface === 'map') {
            k = clamp(Math.pow(2, (s - SCALE.map.refZoom) / 2), SCALE.map.min, SCALE.map.max);
            if (o.detail === 'full') k = Math.max(k, SCALE.fullFrom);
            if (o.detail === 'compact') k = Math.min(k, 0.6);
            return { k: k, lod: k >= SCALE.fullFrom ? 'full' : 'compact' };
        }
        var D = SCALE.diagram;
        var scale = s > 0 ? s : 1;
        k = Math.min(clamp(scale * D.gain, D.min, D.max), D.worldCap * scale / GEOM.W);
        if (k * GEOM.W < D.blockBelowPx) return { k: Math.max(k, D.blockMinPx / GEOM.W), lod: 'block' };
        return { k: k, lod: k >= SCALE.fullFrom ? 'full' : 'compact' };
    }

    // The icon box on screen for a model at scale k, for the label placer.
    function iconBox(lay, sc) {
        if (sc.lod === 'block') {
            var bw = lay.w * sc.k;
            return { w: bw, h: Math.max(lay.h * sc.k, blockMinHeight(lay)) };
        }
        return { w: lay.w * sc.k, h: lay.h * sc.k };
    }
    function blockMinHeight(lay) {
        var n = lay.devices.reduce(function (s, d) { return s + d.units.length; }, 0);
        return 7 + 2.5 * (Math.max(1, n) - 1);
    }

    // ---- canvas painter ----

    function roundRect(ctx, x, y, w, h, r) {
        ctx.beginPath();
        ctx.moveTo(x + r, y);
        ctx.lineTo(x + w - r, y); ctx.quadraticCurveTo(x + w, y, x + w, y + r);
        ctx.lineTo(x + w, y + h - r); ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
        ctx.lineTo(x + r, y + h); ctx.quadraticCurveTo(x, y + h, x, y + h - r);
        ctx.lineTo(x, y + r); ctx.quadraticCurveTo(x, y, x + r, y);
        ctx.closePath();
    }
    function dash(ctx, pattern) { if (ctx.setLineDash) ctx.setLineDash(pattern); }

    function chassisColors(model) {
        if (model.cluster) return { fill: COLORS.clusterChassis, edge: COLORS.cluster, dashed: true };
        if (model.ghost) return { fill: COLORS.ghost, edge: COLORS.ghostEdge, dashed: true };
        return { fill: COLORS.chassis, edge: COLORS.chassisEdge, dashed: false };
    }
    function unitColors(entry, unit) {
        if (entry.kind === 'cluster') return { fill: COLORS.clusterUnit, edge: COLORS.cluster, text: COLORS.clusterText, dashed: false };
        if (entry.kind === 'unscanned' || entry.kind === 'other') return { fill: COLORS.ghostUnit, edge: COLORS.ghostUnitEdge, text: COLORS.ghostGlyph, dashed: true };
        if (unit.state === 'absent') return { fill: COLORS.absentUnit, edge: COLORS.unitEdge, text: COLORS.absentText, dashed: false };
        return { fill: COLORS.unit, edge: COLORS.unitEdge, text: COLORS.unitText, dashed: false };
    }
    function ledColor(unit) { return unit.state === 'absent' ? COLORS.ledAbsent : COLORS.ledOn; }
    function blockColor(model, showHealth) {
        if (model.cluster) return COLORS.cluster;
        var lvl = showHealth ? model.health : (model.health === 'unknown' ? 'unknown' : 'ok');
        if (model.ghost && (lvl === 'unknown')) return COLORS.overviewUnknown;
        if (lvl === 'ok') return COLORS.overviewOk;
        if (lvl === 'unknown') return COLORS.overviewUnknown;
        return healthStyle(lvl).color;
    }

    // ctx: a 2D context in whatever transform the caller draws in; (cx, cy) is the marker centre in
    // that space and st.scale is how many screen pixels one unit of it is (vis-network's zoom; 1 on a
    // plain canvas). st: { k, lod, scale, alpha, selected (bool or Set of ips), hover, revealed,
    // health (default true) }. Returns the drawn size in the caller's units.
    function drawMarker(ctx, cx, cy, model, lay, st) {
        var s = st || {};
        var k = s.k || 1, scale = s.scale || 1, f = k / scale;
        var lod = s.lod || 'full';
        var showHealth = s.health !== false;
        var isSel = function (ip) { return s.selected === true || (s.selected && s.selected.has && s.selected.has(ip)); };
        ctx.save();
        if (s.alpha !== undefined && s.alpha < 1) ctx.globalAlpha = s.alpha;
        ctx.translate(cx, cy);
        ctx.scale(f, f);
        var W = lay.w, H = lay.h;
        if (lod === 'block') {
            var bh = Math.max(H, blockMinHeight(lay) / k);
            ctx.translate(-W / 2, -bh / 2);
            ctx.fillStyle = blockColor(model, showHealth);
            ctx.fillRect(0, 0, W, bh);
            // Thin dark rules between members, so a chassis still reads as a stack from far off.
            var n = lay.devices.reduce(function (t, d) { return t + d.units.length; }, 0);
            if (n > 1) {
                ctx.fillStyle = COLORS.canvas;
                for (var b = 1; b < n; b++) ctx.fillRect(0, (bh * b) / n - 0.6 / k, W, 1.2 / k);
            }
            if (s.revealed) {
                ctx.strokeStyle = COLORS.revealed; ctx.lineWidth = 2 / k; dash(ctx, [4 / k, 3 / k]);
                ctx.strokeRect(-6 / k, -6 / k, W + 12 / k, bh + 12 / k); dash(ctx, []);
            }
            if (lay.devices.some(function (d) { return isSel(d.entry.ip); })) {
                ctx.strokeStyle = COLORS.selected; ctx.lineWidth = 3 / k;
                ctx.strokeRect(-3 / k, -3 / k, W + 6 / k, bh + 6 / k);
            } else if (s.hover) {
                ctx.strokeStyle = COLORS.hover; ctx.lineWidth = 2 / k;
                ctx.strokeRect(-2 / k, -2 / k, W + 4 / k, bh + 4 / k);
            }
            ctx.restore();
            return { width: W * f, height: bh * f };
        }
        ctx.translate(-W / 2, -H / 2);
        var G = GEOM;
        var cc = chassisColors(model);
        if (s.revealed) {
            ctx.save();
            ctx.strokeStyle = COLORS.revealed; ctx.lineWidth = 1.5; dash(ctx, [4, 3]);
            roundRect(ctx, -G.REVEAL, -G.REVEAL, W + 2 * G.REVEAL, H + 2 * G.REVEAL, G.RADIUS + 5);
            ctx.stroke();
            ctx.restore();
        }
        lay.devices.forEach(function (dev) {
            if (!isSel(dev.entry.ip)) return;
            ctx.save();
            ctx.shadowColor = COLORS.selectedGlow; ctx.shadowBlur = 12 * k;
            ctx.strokeStyle = COLORS.selected; ctx.lineWidth = 2.5;
            roundRect(ctx, dev.ring.x, dev.ring.y, dev.ring.w, dev.ring.h, G.RADIUS + 2);
            ctx.stroke();
            ctx.restore();
        });
        // Cabinet.
        roundRect(ctx, 0, 0, W, H, G.RADIUS);
        ctx.fillStyle = cc.fill; ctx.fill();
        ctx.lineWidth = 1.2;
        ctx.strokeStyle = s.hover ? COLORS.hover : cc.edge;
        if (cc.dashed) dash(ctx, [5, 3]);
        ctx.stroke();
        dash(ctx, []);
        // Divider rules between devices sharing the cabinet.
        ctx.fillStyle = COLORS.divider;
        lay.dividers.forEach(function (dy) { ctx.fillRect(1, dy - 0.5, W - 2, 1); });

        lay.devices.forEach(function (dev) {
            var e = dev.entry;
            var hs = healthStyle(showHealth ? e.health : (e.health === 'unknown' ? 'unknown' : 'ok'));
            var dimDev = s.dimmedIps && s.dimmedIps.has && s.dimmedIps.has(e.ip);
            ctx.save();
            if (dimDev) ctx.globalAlpha = (ctx.globalAlpha || 1) * 0.3;
            if (showHealth && e.kind !== 'cluster') {
                ctx.fillStyle = hs.color;
                ctx.fillRect(dev.stripe.x, dev.stripe.y, dev.stripe.w, dev.stripe.h);
            }
            dev.units.forEach(function (r) {
                var uc = unitColors(e, r.unit);
                ctx.fillStyle = uc.fill;
                ctx.fillRect(r.x, r.y, r.w, r.h);
                ctx.lineWidth = 1; ctx.strokeStyle = uc.edge;
                if (uc.dashed) dash(ctx, [2, 2]);
                ctx.strokeRect(r.x + 0.5, r.y + 0.5, r.w - 1, r.h - 1);
                dash(ctx, []);
                var cy0 = r.y + r.h / 2;
                if (e.kind === 'cluster' || e.kind === 'unscanned' || e.kind === 'other') {
                    drawGhostGlyph(ctx, e.kind, r, uc, lod);
                    return;
                }
                // Port strip.
                ctx.fillStyle = COLORS.ports;
                var px0 = r.x + G.PORTS_X, px1 = r.x + r.w - G.PORTS_RIGHT;
                for (var px = px0; px + G.PORT_W <= px1 + 0.01; px += G.PORT_PITCH) ctx.fillRect(px, cy0 - G.PORT_H / 2, G.PORT_W, G.PORT_H);
                // LED.
                var led = ledColor(r.unit);
                ctx.save();
                ctx.shadowColor = led; ctx.shadowBlur = 3 * k;
                ctx.fillStyle = led;
                ctx.beginPath(); ctx.arc(r.x + r.w - G.LED_FROM_RIGHT, cy0, G.LED_R, 0, Math.PI * 2); ctx.fill();
                ctx.restore();
                if (lod === 'full') {
                    var fs = Math.max(6, r.h * 0.6);
                    ctx.font = '700 ' + fs.toFixed(1) + 'px ' + FONT_FACE;
                    ctx.textBaseline = 'middle';
                    if (r.unit.member !== null) {
                        ctx.fillStyle = uc.text; ctx.textAlign = 'right';
                        ctx.fillText(String(r.unit.member), r.x + G.NUM_RIGHT, cy0 + 0.5);
                    }
                    if (r.unit.role) {
                        ctx.fillStyle = COLORS.role; ctx.textAlign = 'center';
                        ctx.fillText(r.unit.role, r.x + r.w - G.ROLE_FROM_RIGHT, cy0 + 0.5);
                    }
                }
            });
            // An errored device's block is outlined in red.
            if (showHealth && e.health === 'error') {
                ctx.lineWidth = 1.6; ctx.strokeStyle = hs.color;
                roundRect(ctx, 0.8, dev.y - (lay.devices.length === 1 ? G.CAP - 0.8 : 1.5), W - 1.6,
                    dev.h + (lay.devices.length === 1 ? 2 * G.CAP - 1.6 : 3), G.RADIUS);
                ctx.stroke();
            }
            if (showHealth && hs.dot && e.kind !== 'cluster') {
                ctx.beginPath(); ctx.arc(dev.dot.x, dev.dot.y, dev.dot.r, 0, Math.PI * 2);
                ctx.fillStyle = hs.dot === 'solid' ? hs.color : COLORS.canvas; ctx.fill();
                ctx.lineWidth = 2; ctx.strokeStyle = hs.color; ctx.stroke();
                if (e.errorCount && lod === 'full') {
                    ctx.fillStyle = '#ffffff'; ctx.font = '700 8px ' + FONT_FACE;
                    ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
                    ctx.fillText(e.errorCount > 9 ? '9+' : String(e.errorCount), dev.dot.x, dev.dot.y + 0.5);
                }
            }
            ctx.restore();
        });
        ctx.restore();
        return { width: W * f, height: H * f };
    }

    function drawGhostGlyph(ctx, kind, r, uc, lod) {
        var cx = r.x + r.w / 2, cy = r.y + r.h / 2;
        if (kind === 'other') {
            ctx.strokeStyle = uc.text; ctx.lineWidth = 1.4;
            ctx.beginPath(); ctx.arc(cx, cy, Math.min(5, r.h / 2 - 2), 0, Math.PI * 2); ctx.stroke();
            ctx.fillStyle = uc.text; ctx.beginPath(); ctx.arc(cx, cy, 1.8, 0, Math.PI * 2); ctx.fill();
            return;
        }
        var text = kind === 'cluster' ? (lod === 'full' ? r.unit.glyph || '+' : '+') : '?';
        ctx.fillStyle = uc.text; ctx.font = '700 ' + Math.max(8, r.h * 0.7).toFixed(1) + 'px ' + FONT_FACE;
        ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        ctx.fillText(text, cx, cy + 0.5);
    }

    // ---- DOM painter ----

    function unitTitle(entry, unit) {
        var parts = [(entry.hostname && entry.hostname !== 'Unknown' ? entry.hostname : entry.ip) + ' (' + entry.ip + ')'];
        if (unit.member !== null) parts.push('member ' + unit.member + (unit.roleName ? ' ' + unit.roleName : ''));
        if (unit.model) parts.push(unit.model);
        if (unit.state === 'absent') parts.push('NOT PRESENT');
        if (entry.health && entry.health !== 'ok' && entry.health !== 'unknown') parts.push(healthStyle(entry.health).label);
        return parts.join(' - ');
    }

    function px(n) { return (Math.round(n * 100) / 100) + 'px'; }
    function box(r) { return 'left:' + px(r.x) + ';top:' + px(r.y) + ';width:' + px(r.w) + ';height:' + px(r.h); }

    // view: { selectedIps: Set, dimmedIps: Set, revealed: bool, health: bool (default true) }.
    // Everything device-supplied goes through esc(): geo-map.js assigns a divIcon's html with innerHTML.
    // Positions come from layout(); the look comes from css(), built from the same constants.
    function markerHtml(model, lay, view) {
        var v = view || {};
        var sel = v.selectedIps || new Set();
        var dim = v.dimmedIps || new Set();
        var showHealth = v.health !== false;
        var cc = chassisColors(model);
        var allDim = model.devices.length > 0 && model.devices.every(function (d) { return dim.has(d.ip); });
        var cls = 'dm' + (cc.dashed ? ' dm-dashed' : '') + (model.cluster ? ' dm-cluster' : model.ghost ? ' dm-ghost' : '') + (allDim ? ' vlan-dimmed' : '');
        var out = ['<div class="' + cls + '" style="width:' + px(lay.w) + ';height:' + px(lay.h) + '">'];
        if (v.revealed) out.push('<span class="dm-reveal"></span>');
        lay.dividers.forEach(function (dy) { out.push('<span class="dm-divider" style="top:' + px(dy - 0.5) + '"></span>'); });
        lay.devices.forEach(function (dev) {
            var e = dev.entry;
            var hs = healthStyle(showHealth ? e.health : (e.health === 'unknown' ? 'unknown' : 'ok'));
            var dcls = 'dm-dev' + (sel.has(e.ip) ? ' selected' : '') + (dim.has(e.ip) && !allDim ? ' vlan-dimmed' : '')
                + (showHealth && e.health === 'error' ? ' dm-err' : '');
            var solo = lay.devices.length === 1;
            var top = solo ? 0 : dev.y - 1.5, height = solo ? lay.h : dev.h + 3;
            out.push('<div class="' + dcls + '" data-ip="' + esc(e.ip) + '" style="top:' + px(top) + ';height:' + px(height) + '">');
            if (sel.has(e.ip)) {
                // A CSS border sits inside its box where a canvas stroke straddles the path: grown by half.
                out.push('<span class="dm-ring" style="' + box({ x: dev.ring.x - 1.25, y: dev.ring.y - top - 1.25, w: dev.ring.w + 2.5, h: dev.ring.h + 2.5 }) + '"></span>');
            }
            if (showHealth && e.kind !== 'cluster') {
                out.push('<span class="dm-stripe" style="' + box({ x: dev.stripe.x, y: dev.stripe.y - top, w: dev.stripe.w, h: dev.stripe.h }) + ';background:' + hs.color + '"></span>');
            }
            dev.units.forEach(function (r) {
                var u = r.unit;
                var ghost = e.kind === 'cluster' || e.kind === 'unscanned' || e.kind === 'other';
                var ucls = 'dm-unit' + (u.state === 'absent' ? ' absent' : '') + (ghost ? ' dm-unit-' + e.kind : '');
                out.push('<div class="' + ucls + '" data-ip="' + esc(e.ip) + '" title="' + esc(unitTitle(e, u)) + '" style="'
                    + box({ x: r.x, y: r.y - top, w: r.w, h: r.h }) + ';font-size:' + px(Math.max(6, r.h * 0.6)) + '">');
                if (ghost) {
                    var g = e.kind === 'other' ? '<span class="dm-ring-glyph"></span>' : esc(e.kind === 'cluster' ? (u.glyph || '+') : '?');
                    out.push('<span class="dm-glyph">' + g + '</span>');
                } else {
                    var led = ledColor(u);
                    out.push('<span class="dm-num">' + esc(u.member === null ? '' : u.member) + '</span>'
                        + '<span class="dm-ports"></span>'
                        + '<span class="dm-role">' + esc(u.role) + '</span>'
                        + '<span class="dm-led" style="background:' + led + ';color:' + led + '"></span>');
                }
                out.push('</div>');
            });
            if (showHealth && hs.dot && e.kind !== 'cluster') {
                var r0 = dev.dot.r;
                out.push('<span class="dm-dot' + (hs.dot === 'ring' ? ' ring' : '') + '" style="left:' + px(dev.dot.x - r0) + ';top:' + px(dev.dot.y - top - r0)
                    + ';width:' + px(2 * r0) + ';height:' + px(2 * r0) + ';border-color:' + hs.color + ';background:' + (hs.dot === 'solid' ? hs.color : COLORS.canvas) + '">'
                    + (e.errorCount ? esc(e.errorCount > 9 ? '9+' : e.errorCount) : '') + '</span>');
            }
            out.push('</div>');
        });
        out.push('</div>');
        return out.join('');
    }

    // The one rule that scales every DOM marker. A rule on .dm rather than an inherited custom property
    // on the container: a zoom then restyles the ~350 cabinets, not every one of their ~5000 children.
    function scaleCss(k) {
        return '.dm-wrap>.dm{transform:translate(-50%,-50%) scale(' + (+(+k || 1).toFixed(4)) + ')}';
    }

    // The DOM painter's stylesheet, from the same constants the canvas painter draws with. map.js
    // injects it once, and sets the marker scale k with scaleCss(k) in a style element of its own.
    function css() {
        var G = GEOM, C = COLORS;
        var unitW = G.UW;
        return [
            '.dm-icon{background:none;border:none}',
            '.dm-wrap{position:absolute;left:0;top:0}',
            '.dm{position:absolute;left:0;top:0;box-sizing:border-box;transform:translate(-50%,-50%);'
                + 'background:' + C.chassis + ';border:1.2px solid ' + C.chassisEdge + ';border-radius:' + G.RADIUS + 'px;cursor:pointer;'
                + 'box-shadow:0 2px 7px rgba(0,0,0,0.75)}',
            '.dm:hover{border-color:' + C.hover + '}',
            '.dm.dm-dashed{border-style:dashed}',
            '.dm.dm-ghost{background:' + C.ghost + ';border-color:' + C.ghostEdge + '}',
            '.dm.dm-cluster{background:' + C.clusterChassis + ';border-color:' + C.cluster + '}',
            '.dm.dm-ghost:hover,.dm.dm-cluster:hover{border-color:' + C.hover + '}',
            // Children are placed in the cabinet's own pixel space; the 1.2px border is outside it.
            '.dm>*{position:absolute}',
            '.dm-dev{left:-1.2px;right:-1.2px;margin-top:-1.2px;border-radius:' + G.RADIUS + 'px}',
            '.dm-dev>*{position:absolute;box-sizing:border-box}',
            '.dm-dev.dm-err{box-shadow:inset 0 0 0 1.6px ' + HEALTH.error.color + '}',
            '.dm-ring{border:2.5px solid ' + C.selected + ';border-radius:' + (G.RADIUS + 2) + 'px;box-shadow:0 0 10px ' + C.selectedGlow + ';pointer-events:none}',
            '.dm-reveal{left:' + (-G.REVEAL - 1.2) + 'px;top:' + (-G.REVEAL - 1.2) + 'px;right:' + (-G.REVEAL - 1.2) + 'px;bottom:' + (-G.REVEAL - 1.2) + 'px;border:1.5px dashed ' + C.revealed + ';border-radius:' + (G.RADIUS + 5) + 'px;pointer-events:none}',
            '.dm-divider{left:-0.2px;right:-0.2px;margin-top:-1.2px;height:1px;background:' + C.divider + '}',
            '.dm-unit{background:' + C.unit + ';border:1px solid ' + C.unitEdge + ';font-weight:700;line-height:1;color:' + C.unitText + ';font-family:' + FONT_FACE.replace(/"/g, "'") + '}',
            '.dm-unit:hover{background:#414a58}',
            '.dm-unit.absent{background:' + C.absentUnit + ';color:' + C.absentText + '}',
            '.dm-unit-unscanned,.dm-unit-other{background:' + C.ghostUnit + ';border:1px dashed ' + C.ghostUnitEdge + ';color:' + C.ghostGlyph + '}',
            '.dm-unit-cluster{background:' + C.clusterUnit + ';border-color:' + C.cluster + ';color:' + C.clusterText + '}',
            '.dm-unit>span{position:absolute;top:50%;transform:translateY(-50%)}',
            '.dm-num{right:' + (unitW - G.NUM_RIGHT - 1) + 'px;text-align:right}',
            '.dm-ports{left:' + (G.PORTS_X - 1) + 'px;right:' + (G.PORTS_RIGHT - 1) + 'px;height:' + G.PORT_H + 'px;'
                + 'background:repeating-linear-gradient(90deg,' + C.ports + ' 0 ' + G.PORT_W + 'px,transparent ' + G.PORT_W + 'px ' + G.PORT_PITCH + 'px)}',
            '.dm-role{left:' + (unitW - G.ROLE_FROM_RIGHT - 1) + 'px;transform:translate(-50%,-50%)!important;color:' + C.role + '}',
            '.dm-led{left:' + (unitW - G.LED_FROM_RIGHT - G.LED_R - 1) + 'px;width:' + (2 * G.LED_R) + 'px;height:' + (2 * G.LED_R) + 'px;border-radius:50%;box-shadow:0 0 3px currentColor}',
            '.dm-glyph{left:50%;transform:translate(-50%,-50%)!important;font-size:1.15em}',
            '.dm-ring-glyph{display:block;width:8px;height:8px;border:1.4px solid ' + C.ghostGlyph + ';border-radius:50%;box-sizing:border-box;'
                + 'background:radial-gradient(' + C.ghostGlyph + ' 0 1.8px,transparent 2px)}',
            '.dm-stripe{border-radius:1px}',
            '.dm-dot{border:2px solid;border-radius:50%;color:#fff;font:700 8px/1 ' + FONT_FACE.replace(/"/g, "'") + ';display:flex;align-items:center;justify-content:center;box-sizing:border-box}',
            '.dm.vlan-dimmed,.dm-dev.vlan-dimmed{opacity:0.3}',
            // Compact: the same marker with its text dropped.
            // Hidden without a reflow (visibility / colour, not font-size), so crossing the threshold is cheap.
            '.dm-lod-compact .dm-num,.dm-lod-compact .dm-role{visibility:hidden}',
            '.dm-lod-compact .dm-dot{color:transparent!important}',
            '.dm-lod-compact .dm-unit-cluster .dm-glyph{font-size:0!important}',
            '.dm-lod-compact .dm-unit-cluster .dm-glyph::after{content:"+";font-size:9px}',
        ].join('\n');
    }

    // ---- label text ----

    // Label variants for a marker, most informative first: the label placer tries them in order, so
    // the IP line goes before the name is shortened. Each variant is an array of { text, kind } lines.
    var SHORT_MAX = 9;
    function truncateName(name) {
        var s = String(name || '');
        if (s.length <= SHORT_MAX) return s;
        // Keep both ends: the site prefix and the unit number are what tell two switches apart.
        var tail = 5, head = SHORT_MAX - tail - 1;
        return s.slice(0, head) + '…' + s.slice(s.length - tail);
    }
    var LABEL_MAX_NAMES = 3;
    function labelVariants(model) {
        var devs = model.devices;
        if (!devs.length) return [];
        var kindOf = function (d) { return d.kind === 'cluster' ? 'cluster' : (d.kind === 'unscanned' || d.kind === 'other') ? 'ghost' : 'name'; };
        if (devs.length === 1) {
            var d = devs[0];
            var out = [];
            if (d.sub) out.push([{ text: d.name, kind: kindOf(d) }, { text: d.sub, kind: 'sub' }]);
            out.push([{ text: d.name, kind: kindOf(d) }]);
            var t = truncateName(d.name);
            if (t !== d.name) out.push([{ text: t, kind: kindOf(d) }]);
            return out;
        }
        var names = devs.map(function (x) { return x.name; });
        var full = names.length <= LABEL_MAX_NAMES ? names
            : names.slice(0, LABEL_MAX_NAMES - 1).concat(['+' + (names.length - LABEL_MAX_NAMES + 1) + ' more']);
        var more = ' +' + (names.length - 1);
        return [
            full.map(function (n, i) { return { text: n, kind: i === 0 ? 'name' : 'sub' }; }),
            [{ text: names[0] + more, kind: 'name' }],
            [{ text: truncateName(names[0]) + more, kind: 'name' }],
        ];
    }

    var DeviceMarker = {
        COLORS: COLORS, HEALTH: HEALTH, GEOM: GEOM, SCALE: SCALE, FONT_FACE: FONT_FACE,
        esc: esc, healthStyle: healthStyle, healthLevel: healthLevel, nodeKind: nodeKind, vendorOf: vendorOf,
        roleTag: roleTag, memberState: memberState, buildUnits: buildUnits, unitHeight: unitHeight, shortName: shortName,
        deviceEntry: deviceEntry, clusterEntry: clusterEntry, markerModel: markerModel, layout: layout,
        markerScale: markerScale, iconBox: iconBox, ledColor: ledColor, blockColor: blockColor,
        drawMarker: drawMarker, scaleCss: scaleCss, markerHtml: markerHtml, unitTitle: unitTitle, css: css,
        truncateName: truncateName, labelVariants: labelVariants,
    };
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = DeviceMarker;
    } else if (typeof window !== 'undefined') {
        window.DeviceMarker = DeviceMarker;
    }
})();

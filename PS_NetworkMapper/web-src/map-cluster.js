// Proximity clustering for the Map: racks whose markers would overlap on screen at the current zoom
// are drawn as one numbered bubble that splits apart as you zoom in; at the last zoom level, racks that
// still overlap fan out round their centre with leader lines instead. No map engine and no DOM, so
// node:test runs all of it; map.js hands over screen boxes and applies the result.
//
// Algorithm (cluster), per zoom level, in world pixels at that zoom:
//   1. rank the racks most important first - the label placer's order (labelPriority: selected /
//      search / path, then severity, then role and degree, then stack size), the name and id as
//      stable tie-breaks - so the result does not depend on the input order;
//   2. greedily, in that order, an unclaimed rack seeds a group and claims every unclaimed rack whose
//      marker box comes within `gap` pixels of its own (a uniform grid keeps each probe local);
//   3. a group of two or more is drawn as one bubble at the members' centroid. Bubbles and lone racks
//      that would now touch are merged - the less important into the more important - until no two
//      output boxes come within `gap` of each other.
// Pinned racks (the one being dragged) are never grouped.
//
// spiderfy: the fan-out at the last zoom. Members keep their compass order round the centroid, on one
// circle just large enough that no two boxes touch.

(function () {
    var isNode = typeof module !== 'undefined' && module.exports;
    var DM = isNode ? require('./device-marker.js') : window.DeviceMarker;
    var TS = isNode ? require('./topology-style.js') : window.TopologyStyle;

    var GAP = 6;   // px between two markers' boxes below which they are grouped

    // ---- clustering ----

    function compareRank(a, b) {
        var pa = a.priority || 0, pb = b.priority || 0;
        if (pa !== pb) return pb - pa;
        var an = String(a.name || ''), bn = String(b.name || '');
        if (an !== bn) return an < bn ? -1 : 1;
        var ai = String(a.id), bi = String(b.id);
        return ai < bi ? -1 : ai > bi ? 1 : 0;
    }

    // Whether two centred boxes come within `gap` of each other.
    function touch(a, b, gap) {
        return Math.abs(a.x - b.x) * 2 < a.w + b.w + 2 * gap && Math.abs(a.y - b.y) * 2 < a.h + b.h + 2 * gap;
    }

    // A uniform grid over centred boxes, for "which boxes might touch this one".
    function Grid(cell) { this.cell = cell; this.cells = new Map(); }
    Grid.prototype._range = function (b, gap, fn) {
        var c = this.cell;
        var x0 = Math.floor((b.x - b.w / 2 - gap) / c), x1 = Math.floor((b.x + b.w / 2 + gap) / c);
        var y0 = Math.floor((b.y - b.h / 2 - gap) / c), y1 = Math.floor((b.y + b.h / 2 + gap) / c);
        for (var cx = x0; cx <= x1; cx++) for (var cy = y0; cy <= y1; cy++) fn(cx + ',' + cy);
    };
    Grid.prototype.add = function (b, val) {
        var cells = this.cells;
        this._range(b, 0, function (k) { var l = cells.get(k); if (!l) cells.set(k, l = []); l.push(val); });
    };
    Grid.prototype.near = function (b, gap) {
        var cells = this.cells, seen = new Set(), out = [];
        this._range(b, gap, function (k) {
            var l = cells.get(k);
            if (l) for (var i = 0; i < l.length; i++) if (!seen.has(l[i])) { seen.add(l[i]); out.push(l[i]); }
        });
        return out;
    };

    // The bubble's box at scale k (see clusterHtml): the front cabinet plus two offset ones behind it.
    var BUBBLE = { offset: 5, units: 3, unitH: 12 };
    BUBBLE.cabH = DM.GEOM.CAP * 2 + BUBBLE.units * BUBBLE.unitH + (BUBBLE.units - 1) * DM.GEOM.GAP;
    BUBBLE.w = DM.GEOM.W + 2 * BUBBLE.offset;
    BUBBLE.h = BUBBLE.cabH + 2 * BUBBLE.offset;
    function bubbleBox(k) { return { w: BUBBLE.w * (k || 1), h: BUBBLE.h * (k || 1) }; }

    // items: [{ id, x, y (marker centre, world px at this zoom), w, h (marker box), priority, name,
    //           pinned }]. opts: { gap, k (marker scale, sizes the bubble), bubble(members) -> {w,h} }.
    // Returns { groups: [{ id, seed, members: [ids, rank order], x, y, w, h }] in rank order of their
    // seeds, groupOf: Map item id -> group id, ms }.
    function cluster(items, opts) {
        var o = opts || {};
        var t0 = now();
        var gap = typeof o.gap === 'number' ? o.gap : GAP;
        var bubble = o.bubble || function () { return bubbleBox(o.k); };
        var list = (items || []).slice().sort(compareRank);
        var maxDim = 1;
        list.forEach(function (it, i) { it._r = i; maxDim = Math.max(maxDim, it.w, it.h); });
        // Phase 1: seed and claim.
        var grid = new Grid(maxDim + 2 * gap);
        list.forEach(function (it) { grid.add(it, it); });
        var claimed = new Map(), groups = [];
        list.forEach(function (it) {
            if (claimed.has(it.id)) return;
            var g = { seed: it, members: [it], r: it._r };
            claimed.set(it.id, g);
            groups.push(g);
            if (it.pinned) return;
            grid.near(it, gap).forEach(function (n) {
                if (n === it || n.pinned || claimed.has(n.id) || !touch(it, n, gap)) return;
                claimed.set(n.id, g);
                g.members.push(n);
            });
        });
        // Phase 2: shape each group, then merge touching output boxes until none touch.
        groups.forEach(shape);
        function shape(g) {
            if (g.members.length === 1) { var m = g.members[0]; g.x = m.x; g.y = m.y; g.w = m.w; g.h = m.h; return; }
            var sx = 0, sy = 0;
            g.members.forEach(function (m) { sx += m.x; sy += m.y; });
            g.x = sx / g.members.length; g.y = sy / g.members.length;
            var b = bubble(g.members);
            g.w = b.w; g.h = b.h;
        }
        for (var pass = 0; pass < list.length; pass++) {
            var cell = gap * 2;
            groups.forEach(function (g) { cell = Math.max(cell, g.w, g.h); });
            var gg = new Grid(cell + 2 * gap);
            groups.forEach(function (g) { gg.add(g, g); });
            var merged = false;
            groups.forEach(function (g) {
                if (g.dead || g.seed.pinned) return;
                gg.near(g, gap).sort(function (a, b) { return a.r - b.r; }).forEach(function (n) {
                    if (n === g || n.dead || n.seed.pinned || !touch(g, n, gap)) return;
                    // The more important group survives, whichever of the two is being visited.
                    var keep = n.r < g.r ? n : g, drop = keep === g ? n : g;
                    if (keep.dead || drop.dead) return;
                    keep.members = keep.members.concat(drop.members);
                    drop.dead = true;
                    merged = true;
                });
            });
            if (!merged) break;
            groups = groups.filter(function (g) { return !g.dead; });
            groups.forEach(function (g) { g.members.sort(function (a, b) { return a._r - b._r; }); shape(g); });
        }
        groups = groups.filter(function (g) { return !g.dead; }).sort(function (a, b) { return a.r - b.r; });
        var groupOf = new Map();
        var out = groups.map(function (g) {
            var id = g.members.length === 1 ? String(g.seed.id) : 'cl:' + g.seed.id;
            g.members.forEach(function (m) { groupOf.set(m.id, id); });
            return { id: id, seed: g.seed.id, members: g.members.map(function (m) { return m.id; }), x: g.x, y: g.y, w: g.w, h: g.h };
        });
        list.forEach(function (it) { delete it._r; });
        return { groups: out, groupOf: groupOf, ms: now() - t0 };
    }

    // ---- the fan-out at the last zoom ----

    // members: [{ id, x, y, w, h }]; center: { x, y }. Returns Map id -> { x, y } (world px): every
    // member on one circle, in its compass order round the centre, spaced so no two boxes come within
    // `gap`. One member stays where it is.
    function spiderfy(members, center, opts) {
        var gap = opts && typeof opts.gap === 'number' ? opts.gap : GAP;
        var out = new Map();
        var list = (members || []).slice();
        if (list.length < 2) { list.forEach(function (m) { out.set(m.id, { x: m.x, y: m.y }); }); return out; }
        var c = center || { x: 0, y: 0 };
        var angleOf = function (m) {
            var dx = m.x - c.x, dy = m.y - c.y;
            return (Math.abs(dx) < 1e-9 && Math.abs(dy) < 1e-9) ? -Math.PI / 2 : Math.atan2(dy, dx);
        };
        list.forEach(function (m) { m._a = angleOf(m); });
        list.sort(function (a, b) { return a._a - b._a || (String(a.id) < String(b.id) ? -1 : String(a.id) > String(b.id) ? 1 : 0); });
        var n = list.length, step = 2 * Math.PI / n, start = list[0]._a;
        var diag = 0;
        list.forEach(function (m) { diag = Math.max(diag, Math.sqrt(m.w * m.w + m.h * m.h)); });
        // Circles of the largest box's diagonal, one per member, never touch at this radius...
        var r = (diag + gap) / (2 * Math.sin(Math.PI / n));
        var place = function (rad) {
            return list.map(function (m, i) { var a = start + i * step; return { m: m, x: c.x + rad * Math.cos(a), y: c.y + rad * Math.sin(a) }; });
        };
        var clear = function (ps) {
            for (var i = 0; i < ps.length; i++) for (var j = i + 1; j < ps.length; j++) {
                if (touch({ x: ps[i].x, y: ps[i].y, w: ps[i].m.w, h: ps[i].m.h }, { x: ps[j].x, y: ps[j].y, w: ps[j].m.w, h: ps[j].m.h }, gap)) return false;
            }
            return true;
        };
        // ...then drawn in while the boxes themselves still keep apart (boxes are wider than tall).
        var best = place(r);
        for (var s = 0; s < 12; s++) {
            var tryR = r * Math.pow(0.93, s + 1);
            var ps = place(tryR);
            if (!clear(ps)) break;
            best = ps;
        }
        best.forEach(function (p) { out.set(p.m.id, { x: p.x, y: p.y }); delete p.m._a; });
        return out;
    }

    // The whole layout at the last zoom: every group of two or more fanned out round its centroid. Two
    // fans (or a fan and a lone rack) that would then touch are fanned out together, round their joint
    // centroid, until nothing touches. items: as cluster(). Returns { groups: [{ id, members }], pos:
    // Map id -> { x, y } (where each rack is drawn), fanned: Map id -> { x, y, cx, cy } (only racks
    // moved off their own spot, with the fan's centre), ms }.
    function fanLayout(items, opts) {
        var t0 = now();
        var gap = opts && typeof opts.gap === 'number' ? opts.gap : GAP;
        var byId = new Map((items || []).map(function (it) { return [it.id, it]; }));
        var groups = cluster(items, opts).groups.map(function (g) { return { id: g.id, members: g.members.slice() }; });
        var pos, centre;
        // Each pass that does not settle joins at least two groups, so this ends within that many.
        for (var pass = 0, passes = groups.length; pass <= passes; pass++) {
            pos = new Map(); centre = new Map();
            groups.forEach(function (g) {
                var ms = g.members.map(function (id) { return byId.get(id); });
                if (ms.length === 1) { pos.set(ms[0].id, { x: ms[0].x, y: ms[0].y }); return; }
                var c = { x: 0, y: 0 };
                ms.forEach(function (m) { c.x += m.x / ms.length; c.y += m.y / ms.length; });
                spiderfy(ms, c, { gap: gap }).forEach(function (p, id) { pos.set(id, p); centre.set(id, c); });
            });
            // Which groups now touch another group's boxes.
            var owner = new Map();
            groups.forEach(function (g, gi) { g.members.forEach(function (id) { owner.set(id, gi); }); });
            var boxes = [], maxDim = 1;
            pos.forEach(function (p, id) { var it = byId.get(id); boxes.push({ id: id, x: p.x, y: p.y, w: it.w, h: it.h, pinned: it.pinned }); maxDim = Math.max(maxDim, it.w, it.h); });
            var grid = new Grid(maxDim + 2 * gap);
            boxes.forEach(function (b) { grid.add(b, b); });
            var parent = groups.map(function (_, i) { return i; });
            var find = function (i) { while (parent[i] !== i) i = parent[i] = parent[parent[i]]; return i; };
            var joined = false;
            boxes.forEach(function (b) {
                if (b.pinned) return;
                grid.near(b, gap).forEach(function (o) {
                    if (o === b || o.pinned) return;
                    var ga = find(owner.get(b.id)), gb = find(owner.get(o.id));
                    if (ga === gb || !touch(b, o, gap)) return;
                    // The more important group (earlier in rank order) takes the other in.
                    if (ga < gb) parent[gb] = ga; else parent[ga] = gb;
                    joined = true;
                });
            });
            if (!joined) break;
            var merged = new Map();
            groups.forEach(function (g, gi) {
                var r = find(gi);
                if (!merged.has(r)) merged.set(r, { id: groups[r].members.length > 1 || r !== gi ? 'cl:' + groups[r].members[0] : groups[r].id, members: [] });
                merged.get(r).members = merged.get(r).members.concat(g.members);
            });
            groups = Array.from(merged.keys()).sort(function (a, b) { return a - b; }).map(function (k) { return merged.get(k); });
        }
        var fanned = new Map();
        pos.forEach(function (p, id) {
            if (!centre.has(id)) return;
            var c = centre.get(id);
            fanned.set(id, { x: p.x, y: p.y, cx: c.x, cy: c.y });
        });
        return { groups: groups, pos: pos, fanned: fanned, ms: now() - t0 };
    }

    // ---- what a bubble says ----

    var HEALTH_WORDS = {
        error: ['error', 'errors'], failed: ['scan failed', 'scans failed'], unreachable: ['unreachable', 'unreachable'],
        partial: ['partial scan', 'partial scans'], warn: ['warning', 'warnings'], ok: ['OK', 'OK'],
        unknown: ['not scanned', 'not scanned'],
    };
    var HEALTH_ORDER = ['error', 'failed', 'unreachable', 'partial', 'warn', 'ok', 'unknown'];

    // entries: DeviceMarker.deviceEntry rows. Returns { worst, counts: {level: n}, text: "2 errors,
    // 3 warnings, 7 OK" (most severe first) }.
    function healthSummary(entries) {
        var counts = {}, worst = 'ok', sev = -1;
        (entries || []).forEach(function (e) {
            var lvl = HEALTH_WORDS[e.health] ? e.health : 'unknown';
            counts[lvl] = (counts[lvl] || 0) + 1;
            var s = DM.healthStyle(lvl).severity;
            if (s > sev || (s === sev && HEALTH_ORDER.indexOf(lvl) < HEALTH_ORDER.indexOf(worst))) { sev = s; worst = lvl; }
        });
        var text = HEALTH_ORDER.filter(function (l) { return counts[l]; })
            .map(function (l) { return counts[l] + ' ' + HEALTH_WORDS[l][counts[l] === 1 ? 0 : 1]; }).join(', ');
        return { worst: worst, counts: counts, text: text };
    }

    var IP_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
    function shortHost(h) {
        var s = h === null || h === undefined ? '' : String(h).trim();
        if (!s || s === 'Unknown' || IP_RE.test(s) || s.indexOf(':') !== -1) return '';
        return s.indexOf('.') > 0 ? s.slice(0, s.indexOf('.')) : s;
    }
    // The longest common prefix of the names, cut back to its last separator ("uw-den-acc01",
    // "uw-den-dist01" -> "uw-den-"), case-insensitively.
    function rawPrefix(hostnames) {
        var names = (hostnames || []).map(shortHost);
        if (!names.length || names.some(function (n) { return !n; })) return '';
        var p = names[0];
        names.forEach(function (n) {
            var i = 0;
            while (i < p.length && i < n.length && p[i].toLowerCase() === n[i].toLowerCase()) i++;
            p = p.slice(0, i);
        });
        var cut = Math.max(p.lastIndexOf('-'), p.lastIndexOf('_'), p.lastIndexOf('.'));
        return cut === -1 ? '' : p.slice(0, cut + 1);
    }
    // What (nearly) the whole fleet's names start with - an organisation prefix such as "uw-", which
    // names no site. The first separator-ended segment that at least 90% of the named devices share,
    // so one oddly named switch does not hide it; '' if there is none.
    function fleetPrefix(hostnames) {
        var counts = new Map(), n = 0;
        (hostnames || []).forEach(function (h) {
            var s = shortHost(h);
            if (!s) return;
            n++;
            var m = s.match(/^[^-_.]+[-_.]/);
            if (m) { var k = m[0].toLowerCase(); counts.set(k, (counts.get(k) || 0) + 1); }
        });
        var best = '', top = 0;
        counts.forEach(function (c, k) { if (c > top) { top = c; best = k; } });
        return n > 0 && top >= 0.9 * n ? best : '';
    }
    // The site/building prefix of a bubble's hostnames, as "uw-den-*", or '' if there is none worth
    // showing. opts.fleetPrefix: what every placed device shares (an organisation prefix such as "uw-"
    // names no site), so only a longer prefix counts.
    function commonPrefix(hostnames, opts) {
        var p = rawPrefix(hostnames);
        var fleet = (opts && opts.fleetPrefix) || '';
        if (p.length < 3 || p.length <= fleet.length) return '';
        return p + '*';
    }

    function countText(n) { return n + (n === 1 ? ' switch' : ' switches'); }

    // Label variants for the label placer, most informative first.
    function labelVariants(prefix, n) {
        var count = countText(n);
        if (!prefix) return [[{ text: count, kind: 'cluster' }], [{ text: String(n), kind: 'cluster' }]];
        return [
            [{ text: prefix, kind: 'cluster' }, { text: count, kind: 'sub' }],
            [{ text: prefix + ' (' + n + ')', kind: 'cluster' }],
            [{ text: count, kind: 'cluster' }],
        ];
    }

    // The bubble model: entries (deviceEntry rows of every device in it) -> what the painters need.
    function bubbleModel(entries, opts) {
        var devices = (entries || []).slice();
        var summary = healthSummary(devices);
        var prefix = commonPrefix(devices.map(function (d) { return d.hostname; }), opts);
        return { devices: devices, count: devices.length, summary: summary, prefix: prefix, variants: labelVariants(prefix, devices.length) };
    }

    // ---- painters ----

    var esc = DM.esc;
    function px(n) { return (Math.round(n * 100) / 100) + 'px'; }

    // view: { selectedIps: Set, dimmedIps: Set, health (default true) }. All text is escaped.
    function bubbleHtml(model, view) {
        var v = view || {};
        var G = DM.GEOM, B = BUBBLE;
        var sel = v.selectedIps || new Set(), dim = v.dimmedIps || new Set();
        var showHealth = v.health !== false;
        var isSel = model.devices.some(function (d) { return sel.has(d.ip); });
        var allDim = model.devices.length > 0 && model.devices.every(function (d) { return dim.has(d.ip); });
        var hs = DM.healthStyle(showHealth ? model.summary.worst : 'ok');
        var out = ['<div class="dm dmc' + (isSel ? ' selected' : '') + (allDim ? ' vlan-dimmed' : '') + '" style="width:'
            + px(B.w) + ';height:' + px(B.h) + '">'];
        // Two cabinets behind, the front one in the same language as a rack: units, ports, LEDs.
        out.push('<span class="dmc-cab dmc-back" style="left:' + px(2 * B.offset) + ';top:0"></span>');
        out.push('<span class="dmc-cab dmc-back" style="left:' + px(B.offset) + ';top:' + px(B.offset) + '"></span>');
        var fy = 2 * B.offset;
        if (isSel) {
            out.push('<span class="dm-ring" style="left:' + px(-G.RING - 1.25) + ';top:' + px(fy - G.RING - 1.25) + ';width:' + px(G.W + 2 * G.RING + 2.5)
                + ';height:' + px(B.cabH + 2 * G.RING + 2.5) + '"></span>');
        }
        out.push('<div class="dmc-cab dmc-front" style="left:0;top:' + px(fy) + '">');
        if (showHealth) {
            out.push('<span class="dm-stripe" style="left:' + px(G.STRIPE_X) + ';top:' + px(G.CAP) + ';width:' + px(G.STRIPE_W) + ';height:'
                + px(B.cabH - 2 * G.CAP) + ';background:' + hs.color + '"></span>');
        }
        for (var j = 0; j < B.units; j++) {
            out.push('<div class="dm-unit" style="left:' + px(G.PAD_L) + ';top:' + px(G.CAP + j * (B.unitH + G.GAP)) + ';width:' + px(G.UW) + ';height:' + px(B.unitH)
                + '"><span class="dm-ports"></span><span class="dm-led" style="background:' + DM.COLORS.ledOn + ';color:' + DM.COLORS.ledOn + '"></span></div>');
        }
        if (showHealth && hs.dot) {
            var r0 = G.DOT_R;
            out.push('<span class="dm-dot' + (hs.dot === 'ring' ? ' ring' : '') + '" style="left:' + px(G.W - 2 - r0) + ';top:' + px(1 - r0) + ';width:' + px(2 * r0)
                + ';height:' + px(2 * r0) + ';border-color:' + hs.color + ';background:' + (hs.dot === 'solid' ? hs.color : DM.COLORS.canvas) + '"></span>');
        }
        out.push('</div>');
        out.push('<span class="dmc-count">' + esc(model.count > 999 ? '999+' : model.count) + '</span>');
        out.push('</div>');
        return out.join('');
    }

    // What a screen reader hears for the focused bubble (set as text, so not escaped here).
    function ariaLabel(model, opts) {
        var showHealth = !opts || opts.health !== false;
        return 'Group of ' + countText(model.count) + (model.prefix ? ' ' + model.prefix : '')
            + (showHealth && model.summary.text ? ': ' + model.summary.text : '') + '. Press Enter to zoom in.';
    }

    // The tooltip: count, prefix, health breakdown and up to `max` member names, worst first.
    function tooltipHtml(model, opts) {
        var max = (opts && opts.max) || 10;
        var showHealth = !opts || opts.health !== false;
        var sevOf = function (d) { return DM.healthStyle(d.health).severity; };
        var list = model.devices.slice().sort(function (a, b) {
            var s = sevOf(b) - sevOf(a);
            if (s) return s;
            var an = String(a.hostname || a.ip).toLowerCase(), bn = String(b.hostname || b.ip).toLowerCase();
            return an < bn ? -1 : an > bn ? 1 : 0;
        });
        var html = '<div class="topo-tip-title">' + esc(countText(model.count)) + (model.prefix ? ' <span class="dmc-tip-prefix">' + esc(model.prefix) + '</span>' : '') + '</div>';
        if (showHealth && model.summary.text) html += '<div class="dmc-tip-health">' + esc(model.summary.text) + '</div>';
        html += '<ul class="dmc-tip-list">' + list.slice(0, max).map(function (d) {
            var name = d.hostname && d.hostname !== 'Unknown' ? d.hostname : d.ip;
            var color = showHealth ? DM.healthStyle(d.health).color : DM.COLORS.overviewOk;
            return '<li><span class="dmc-tip-dot" style="background:' + color + '"></span>' + esc(name) + '</li>';
        }).join('') + (list.length > max ? '<li class="dmc-tip-more">+' + (list.length - max) + ' more</li>' : '') + '</ul>';
        html += '<div class="topo-tip-hint">Click to zoom in</div>';
        return html;
    }

    function css() {
        var G = DM.GEOM, C = DM.COLORS, B = BUBBLE;
        return [
            '.dm.dmc{background:none;border:none;box-shadow:none}',
            '.dmc-cab{position:absolute;box-sizing:border-box;width:' + G.W + 'px;height:' + B.cabH + 'px;background:' + C.chassis + ';border:1.2px solid ' + C.chassisEdge
                + ';border-radius:' + G.RADIUS + 'px;box-shadow:0 2px 7px rgba(0,0,0,0.75)}',
            '.dmc-back{background:#181d24}',
            '.dmc-cab>*{position:absolute;box-sizing:border-box}',
            '.dmc:hover .dmc-front,.dmc:focus-visible .dmc-front{border-color:' + C.hover + '}',
            '.dmc .dm-unit{margin:-1.2px 0 0 -1.2px}',
            '.dmc-count{right:-7px;bottom:-7px;min-width:20px;height:17px;padding:0 5px;box-sizing:border-box;border-radius:9px;background:' + C.clusterChassis
                + ';border:1.5px solid ' + C.cluster + ';color:' + C.clusterText + ';font:700 10.5px/14px ' + DM.FONT_FACE.replace(/"/g, "'")
                + ';text-align:center;box-shadow:0 1px 4px rgba(0,0,0,0.7)}',
            '.dm-icon:focus{outline:none}',
            '.dm-icon:focus-visible .dmc-front{outline:2px solid ' + C.hover + ';outline-offset:2px}',
            '.map-cluster-tip{background:#1b2028;color:#e6ebf2;border:1px solid #343c49;border-radius:6px;box-shadow:0 6px 18px rgba(0,0,0,0.6);'
                + 'font:12px ' + DM.FONT_FACE.replace(/"/g, "'") + ';padding:8px 10px;white-space:nowrap}',
            '.map-cluster-tip::before{display:none}',
            '.dmc-tip-prefix{color:' + C.clusterText + ';font-weight:600}',
            '.dmc-tip-health{color:#9fb0c6;margin-bottom:4px}',
            '.dmc-tip-list{margin:2px 0 0;padding:0;list-style:none;line-height:1.5}',
            '.dmc-tip-dot{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:6px;vertical-align:1px}',
            '.dmc-tip-more{color:#8d97a4}',
            '.map-leg{pointer-events:none}',
        ].join('\n');
    }

    // ---- links between bubbles ----

    // Worst first: a bundle shows its worst state.
    var STATE_RANK = { down: 6, blocked: 5, degraded: 4, trunk: 3, unknown: 2, access: 1, unscanned: 0 };

    // links: one per device-to-device link with both ends placed: { from, to (ips), ka, kb (rack keys),
    // base (TopologyStyle.edgeStyle), info, vlan (null | true | false) }. displayOf(rackKey) -> the id
    // drawn for that rack (its bubble's, or its own). visible(kind) -> whether that kind's layer is on:
    // hidden kinds take no part, so they stay hidden inside a bundle.
    // Returns one line per pair of drawn ends: { ka, kb, kind, base, count, info, vlan, pairs, badge },
    // in draw order (problems over plain links, VLAN carriers on top). A bundle takes its worst link's
    // colour and dashes and the widest link's width - the max rather than the sum, so a bubble with
    // forty access uplinks is not drawn as a pipe wider than its marker; the count goes on a badge.
    function aggregateLinks(links, displayOf, visible) {
        var byPair = new Map();
        (links || []).forEach(function (l) {
            if (visible && !visible(l.base.kind)) return;
            var a = displayOf(l.ka), b = displayOf(l.kb);
            if (a === undefined || b === undefined || a === b) return;
            var lo = a < b ? a : b, hi = a < b ? b : a;
            var key = lo + '|' + hi;
            var agg = byPair.get(key);
            if (!agg) { agg = { ka: lo, kb: hi, links: [] }; byPair.set(key, agg); }
            agg.links.push(l);
        });
        var out = [];
        byPair.forEach(function (agg) {
            var worst = null, width = 0, vt = false, vf = false;
            agg.links.forEach(function (l) {
                if (!worst || (STATE_RANK[l.base.kind] || 0) > (STATE_RANK[worst.base.kind] || 0)) worst = l;
                width = Math.max(width, l.base.width);
                if (l.vlan === true) vt = true; else if (l.vlan === false) vf = true;
            });
            var n = agg.links.length;
            var base = Object.assign({}, worst.base, { width: n === 1 ? worst.base.width : width });
            var info = n === 1 ? worst.info : null;
            out.push({
                ka: agg.ka, kb: agg.kb, kind: base.kind, base: base, count: n, info: info,
                vlan: vt ? true : (vf ? false : null),
                pairs: agg.links.map(function (l) { return TS.pairKey(l.from, l.to); }),
                badge: n > 1 ? n + ' links' : TS.edgeBadge(info),
            });
        });
        var Z = { access: 0, unknown: 0, unscanned: 0, trunk: 1, degraded: 2, blocked: 3, down: 4 };
        out.sort(function (x, y) {
            return (x.vlan === true) - (y.vlan === true) || (Z[x.kind] || 0) - (Z[y.kind] || 0)
                || (x.ka < y.ka ? -1 : x.ka > y.ka ? 1 : x.kb < y.kb ? -1 : x.kb > y.kb ? 1 : 0);
        });
        return out;
    }

    function now() { return (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now(); }

    var MapCluster = {
        GAP: GAP, BUBBLE: BUBBLE, STATE_RANK: STATE_RANK, bubbleBox: bubbleBox, compareRank: compareRank, touch: touch,
        cluster: cluster, spiderfy: spiderfy, fanLayout: fanLayout, healthSummary: healthSummary, commonPrefix: commonPrefix, rawPrefix: rawPrefix, fleetPrefix: fleetPrefix,
        labelVariants: labelVariants, bubbleModel: bubbleModel, bubbleHtml: bubbleHtml, ariaLabel: ariaLabel, countText: countText, tooltipHtml: tooltipHtml, css: css,
        aggregateLinks: aggregateLinks,
    };
    if (isNode) module.exports = MapCluster;
    else if (typeof window !== 'undefined') window.MapCluster = MapCluster;
})();

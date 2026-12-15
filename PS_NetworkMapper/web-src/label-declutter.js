// Device labels for both views, placed so they never collide: every marker gets a label (short
// hostname, the IP as a second line) unless that would clutter the view, in which case the less
// important labels lose their IP line, then shorten, then hide - in that order, least important first.
//
// Pure and surface-agnostic: graph.js (vis-network) and map.js (Leaflet) hand over screen-space icon
// boxes and label variants; this returns where each label goes. node:test runs it directly.
//
// Algorithm, per evaluation:
//   1. drop items whose icon is off-screen; every on-screen icon becomes an obstacle in a uniform grid;
//   2. rank items by labelPriority (selected/hovered/searched/on a path; then problems by severity;
//      then role from the hostname blended with graph degree; then stack size), plus a small bonus
//      for a label shown at the previous evaluation (hysteresis), with the name as a stable tie-break;
//   3. greedily, in that order: for each variant (name+IP, name, short name) try the anchors (the
//      previous anchor first, then below, right, left, above); the first box that stays on screen and
//      hits no placed label and no other icon wins and joins the grid. No fit at all: hidden.
//      Forced items (the selection etc., or every item in "All" mode) always get a label.
// The grid makes each probe O(boxes in a few cells), so a pass is O(n) for a bounded density.

(function () {
    var FACE = '"Segoe UI", Tahoma, Arial, sans-serif';
    var LABEL = {
        fonts: { name: '600 12px ' + FACE, ghost: '600 12px ' + FACE, cluster: '600 12px ' + FACE, sub: '10.5px ' + FACE },
        lineH: { name: 14, ghost: 14, cluster: 14, sub: 12.5 },
        colors: { name: '#e6ebf2', ghost: '#a3adb9', cluster: '#e8cf8a', sub: '#8d97a4' },
        padX: 4, padY: 2, gap: 3, radius: 3,
        bg: 'rgba(12,15,20,0.82)',
    };
    var ANCHORS = ['below', 'right', 'left', 'above'];
    var MODES = ['auto', 'all', 'off'];

    // ---- priority ----

    var SEVERITY = { error: 5, failed: 4, unreachable: 4, partial: 3, warn: 2 };
    var TIER_FOCUS = 1e7, TIER_SEVERITY = 1e5;
    // Hysteresis: worth 15 points of the 100-point role/degree blend, so it settles near-ties without
    // ever lifting a label over one with a more severe problem or a focus.
    var HYSTERESIS_BONUS = 1500;

    // info: { selected, hovered, searchHit, onPath, health, role (0 core/spine, 1 dist/agg, 2 access),
    //         degree, maxDegree, stack }. Higher is more important.
    function labelPriority(info) {
        var i = info || {};
        var p = 0;
        if (i.selected || i.hovered || i.searchHit || i.onPath) p += TIER_FOCUS;
        p += (SEVERITY[i.health] || 0) * TIER_SEVERITY;
        var role = i.role === 0 ? 1 : i.role === 1 ? 0.5 : 0;
        var maxDeg = Math.max(1, i.maxDegree || 1);
        var deg = Math.min(1, Math.log(1 + Math.max(0, i.degree || 0)) / Math.log(1 + maxDeg));
        p += Math.round((0.65 * role + 0.35 * deg) * 100) * 100;
        p += Math.min(99, Math.max(0, i.stack || 0));
        return p;
    }

    // ---- label boxes ----

    var measureCache = new Map();
    function measured(measure, text, font) {
        var key = font + '|' + text;
        var w = measureCache.get(key);
        if (w === undefined) {
            if (measureCache.size > 8000) measureCache.clear();
            w = measure(text, font);
            measureCache.set(key, w);
        }
        return w;
    }

    // lines: [{ text, kind }] -> { w, h }.
    function labelSize(lines, measure) {
        var w = 0, h = 0;
        lines.forEach(function (l) {
            w = Math.max(w, measured(measure, l.text, LABEL.fonts[l.kind] || LABEL.fonts.name));
            h += LABEL.lineH[l.kind] || LABEL.lineH.name;
        });
        return { w: Math.ceil(w + 2 * LABEL.padX), h: Math.ceil(h + 2 * LABEL.padY) };
    }

    // Top-left of a w x h label for an icon of iw x ih centred on the origin.
    function anchorOffset(anchor, iw, ih, w, h) {
        var g = LABEL.gap;
        switch (anchor) {
            case 'right': return { x: iw / 2 + g, y: -h / 2 };
            case 'left': return { x: -iw / 2 - g - w, y: -h / 2 };
            case 'above': return { x: -w / 2, y: -ih / 2 - g - h };
            default: return { x: -w / 2, y: ih / 2 + g };
        }
    }

    function overlaps(a, b) {
        return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
    }

    // ---- uniform grid ----

    function Grid(cell) {
        this.cell = cell;
        this.cells = new Map();
        this.boxes = [];
    }
    Grid.prototype._key = function (cx, cy) { return (cx + 32768) * 65536 + (cy + 32768); };
    Grid.prototype.add = function (b) {
        var idx = this.boxes.length;
        this.boxes.push(b);
        var c = this.cell;
        var x0 = Math.floor(b.x / c), x1 = Math.floor((b.x + b.w) / c), y0 = Math.floor(b.y / c), y1 = Math.floor((b.y + b.h) / c);
        for (var cx = x0; cx <= x1; cx++) for (var cy = y0; cy <= y1; cy++) {
            var k = this._key(cx, cy);
            var list = this.cells.get(k);
            if (!list) { list = []; this.cells.set(k, list); }
            list.push(idx);
        }
    };
    // Whether b hits any stored box other than those owned by `owner` (an item's own icon).
    Grid.prototype.hits = function (b, owner) {
        var c = this.cell;
        var x0 = Math.floor(b.x / c), x1 = Math.floor((b.x + b.w) / c), y0 = Math.floor(b.y / c), y1 = Math.floor((b.y + b.h) / c);
        for (var cx = x0; cx <= x1; cx++) for (var cy = y0; cy <= y1; cy++) {
            var list = this.cells.get(this._key(cx, cy));
            if (!list) continue;
            for (var i = 0; i < list.length; i++) {
                var o = this.boxes[list[i]];
                if (o.owner === owner && o.icon) continue;
                if (overlaps(b, o)) return true;
            }
        }
        return false;
    };

    // ---- placement ----

    function compareItems(a, b) {
        if (a._p !== b._p) return b._p - a._p;
        var an = String(a.name || ''), bn = String(b.name || '');
        if (an !== bn) return an < bn ? -1 : 1;
        var ai = String(a.id), bi = String(b.id);
        return ai < bi ? -1 : ai > bi ? 1 : 0;
    }

    // items: [{ id, x, y (icon centre, screen px), iw, ih (icon box), variants: [[{text, kind}]],
    //           priority, force, name }]
    // opts: { measure(text, font) -> px, width, height (viewport; omit for unbounded), mode
    //         ('auto' | 'all' | 'off'), prev (the previous result's `placed`), cell, bonus,
    //         obstacles: [{ x, y, w, h }] - screen areas no label may cover (floating panels) }
    // Returns { placed: Map id -> { variant, lines, anchor, x, y, w, h, forced } (x/y: top-left,
    // relative to the icon centre), hidden: [ids], order: [ids by rank], stats }.
    function declutter(items, opts) {
        var o = opts || {};
        var t0 = now();
        var mode = MODES.indexOf(o.mode) === -1 ? 'auto' : o.mode;
        var measure = o.measure || function (t) { return String(t).length * 6.5; };
        var W = o.width, H = o.height;
        var bounded = typeof W === 'number' && typeof H === 'number';
        var prev = o.prev || null;
        var bonus = typeof o.bonus === 'number' ? o.bonus : HYSTERESIS_BONUS;
        var placed = new Map(), hidden = [];
        var stats = { items: 0, onScreen: 0, full: 0, reduced: 0, hidden: 0, ms: 0 };
        var list = [];
        (items || []).forEach(function (it) {
            stats.items++;
            if (bounded && (it.x + it.iw / 2 < 0 || it.y + it.ih / 2 < 0 || it.x - it.iw / 2 > W || it.y - it.ih / 2 > H)) return;
            list.push(it);
        });
        stats.onScreen = list.length;
        if (mode === 'off') {
            list.forEach(function (it) { hidden.push(it.id); });
            stats.hidden = hidden.length; stats.ms = now() - t0;
            return { placed: placed, hidden: hidden, order: [], stats: stats };
        }
        var grid = new Grid(o.cell || 96);
        (o.obstacles || []).forEach(function (b) {
            if (b && b.w > 0 && b.h > 0) grid.add({ x: b.x, y: b.y, w: b.w, h: b.h, owner: null, icon: false });
        });
        list.forEach(function (it) {
            grid.add({ x: it.x - it.iw / 2, y: it.y - it.ih / 2, w: it.iw, h: it.ih, owner: it.id, icon: true });
            var shownBefore = prev && prev.has(it.id);
            it._p = (it.priority || 0) + (shownBefore ? bonus : 0);
        });
        list.sort(compareItems);
        var order = list.map(function (it) { return it.id; });

        list.forEach(function (it) {
            var forced = mode === 'all' || !!it.force;
            var variants = it.variants || [];
            if (!variants.length) { hidden.push(it.id); return; }
            var before = prev && prev.get(it.id);
            var anchors = before && before.anchor && before.anchor !== 'below'
                ? [before.anchor].concat(ANCHORS.filter(function (a) { return a !== before.anchor; })) : ANCHORS;
            var found = null;
            for (var v = 0; v < variants.length && !found; v++) {
                var size = labelSize(variants[v], measure);
                for (var a = 0; a < anchors.length; a++) {
                    var off = anchorOffset(anchors[a], it.iw, it.ih, size.w, size.h);
                    var b = { x: it.x + off.x, y: it.y + off.y, w: size.w, h: size.h, owner: it.id };
                    if (bounded && (b.x < 0 || b.y < 0 || b.x + b.w > W || b.y + b.h > H)) continue;
                    if (grid.hits(b, it.id)) continue;
                    found = { variant: v, lines: variants[v], anchor: anchors[a], box: b, off: off, size: size };
                    break;
                }
            }
            if (!found && forced) {
                var s0 = labelSize(variants[0], measure);
                var o0 = anchorOffset('below', it.iw, it.ih, s0.w, s0.h);
                found = { variant: 0, lines: variants[0], anchor: 'below', box: { x: it.x + o0.x, y: it.y + o0.y, w: s0.w, h: s0.h, owner: it.id }, off: o0, size: s0 };
            }
            if (!found) { hidden.push(it.id); return; }
            grid.add(found.box);
            placed.set(it.id, { variant: found.variant, lines: found.lines, anchor: found.anchor,
                x: found.off.x, y: found.off.y, w: found.size.w, h: found.size.h, forced: forced });
            if (found.variant === 0) stats.full++; else stats.reduced++;
        });
        stats.hidden = hidden.length;
        stats.ms = now() - t0;
        return { placed: placed, hidden: hidden, order: order, stats: stats };
    }

    function now() {
        return (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now();
    }

    // ---- the "Device labels" setting ----

    // A stored boolean from before the three-way setting: on meant "show them", now Auto.
    function migrateLabelMode(value) {
        if (MODES.indexOf(value) !== -1) return value;
        if (value === true) return 'auto';
        if (value === false) return 'off';
        return 'auto';
    }

    // ---- painters (one per surface, both from LABEL) ----

    // Canvas: ctx in a transform where one unit is `scale` screen pixels; (cx, cy) the icon centre.
    function drawLabel(ctx, cx, cy, p, scale, alpha) {
        var s = scale || 1;
        ctx.save();
        if (alpha !== undefined && alpha < 1) ctx.globalAlpha = alpha;
        ctx.translate(cx, cy);
        ctx.scale(1 / s, 1 / s);
        ctx.fillStyle = LABEL.bg;
        ctx.beginPath();
        if (ctx.roundRect) ctx.roundRect(p.x, p.y, p.w, p.h, LABEL.radius); else ctx.rect(p.x, p.y, p.w, p.h);
        ctx.fill();
        ctx.textBaseline = 'middle';
        ctx.textAlign = 'center';
        var y = p.y + LABEL.padY;
        p.lines.forEach(function (l) {
            var lh = LABEL.lineH[l.kind] || LABEL.lineH.name;
            ctx.font = LABEL.fonts[l.kind] || LABEL.fonts.name;
            ctx.fillStyle = LABEL.colors[l.kind] || LABEL.colors.name;
            ctx.fillText(l.text, p.x + p.w / 2, y + lh / 2 + 0.5);
            y += lh;
        });
        ctx.restore();
    }

    // DOM: the label element's stylesheet (map.js injects it with DeviceMarker.css()).
    function css() {
        var out = ['.dm-label{position:absolute;left:0;top:0;box-sizing:border-box;white-space:nowrap;pointer-events:none;text-align:center;'
            + 'background:' + LABEL.bg + ';border-radius:' + LABEL.radius + 'px;padding:' + LABEL.padY + 'px 0}',
            '.dm-label[hidden]{display:none}',
            '.dm-label>div{display:block}'];
        Object.keys(LABEL.fonts).forEach(function (k) {
            out.push('.dm-label .dm-l-' + k + '{font:' + LABEL.fonts[k].replace(/"/g, "'") + ';line-height:' + LABEL.lineH[k] + 'px;height:' + LABEL.lineH[k] + 'px;color:' + LABEL.colors[k] + '}');
        });
        return out.join('\n');
    }

    // The parts of `container` covered by these overlay elements, in its own pixel space - the
    // obstacles a view hands to declutter(). Hidden or detached elements give nothing.
    function overlayRects(container, elements) {
        if (!container || !container.getBoundingClientRect) return [];
        var c = container.getBoundingClientRect();
        var out = [];
        (elements || []).forEach(function (el) {
            if (!el || !el.getBoundingClientRect) return;
            var r = el.getBoundingClientRect();
            if (!r.width || !r.height) return;
            out.push({ x: r.left - c.left, y: r.top - c.top, w: r.width, h: r.height });
        });
        return out;
    }

    var LabelDeclutter = {
        LABEL: LABEL, ANCHORS: ANCHORS, MODES: MODES, HYSTERESIS_BONUS: HYSTERESIS_BONUS,
        labelPriority: labelPriority, labelSize: labelSize, anchorOffset: anchorOffset, overlaps: overlaps,
        declutter: declutter, overlayRects: overlayRects, migrateLabelMode: migrateLabelMode, drawLabel: drawLabel, css: css, Grid: Grid,
    };
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = LabelDeclutter;
    } else if (typeof window !== 'undefined') {
        window.LabelDeclutter = LabelDeclutter;
    }
})();

// The Map's live-status effects, on one canvas overlay (a still and a moving layer) in its own map
// pane (geo-map.js createPane) over the GL links and under the DOM markers: health halos (pulsing for fresh errors, a shimmer when a check updates a rack, a green glow
// for what recovered), flowing dashes on links coloured by utilization (an average between crawls -
// link-util.js), and the heatmap layers (wired clients, PoE, free ports). The reading is
// map-fx-model.js's; this file only draws it.
//
// map.js calls window.MapFx.notify(event, map, host) at a few points (render, regroup, focus, layers)
// and MapFx.lineStyle(line, style) for each link's colour; `host()` hands over read-only accessors to
// map.js's state, so nothing here reaches into its variables.
//
// Cost: the still parts (heat, steady halos, gauges, chips) are drawn into their own canvas only when
// the view or the data changes; the moving parts go on a second canvas over it, redrawn at most 25
// times a second (lines clipped to the view), and only while something moves. Nothing runs while the tab is hidden, the map is
// off screen, the Animations layer is off, or the system asks for reduced motion (then the same states
// are drawn still). All text is drawn on the canvas or set with textContent.

(function () {
    if (typeof window === 'undefined') return;
    var M = window.MapFxModel, LU = window.LinkUtil;
    var FRAME_MS = 1000 / 25;   // flowing dashes read as motion at 25 fps; less paint per second than 60
    var SHIMMER_MS = 950, SHIMMER_STAGGER = 18, RECOVERED_MS = 7000, PAD = 0.12, RIPPLE_MS = 1800, FLAP_COLOR = '#d9b860';
    var UP_KINDS = { trunk: 1, access: 1, unknown: 1 };
    var HALO_ALPHA = { ok: 0.2, stale: 0.34, warning: 0.42, unreachable: 0.5, error: 0.56 };

    var S = {
        map: null, host: null, canvas: null, ctx: null, base: null, baseCtx: null, dpr: 1,
        origin: null, w: 0, h: 0, items: [], lines: [], dirty: true, raf: null, last: 0, timer: null,
        visible: true, reduced: false, snapKey: null, renderAt: 0, shimmerUntil: 0, recoveredUntil: 0,
        lastStamp: new Map(), shimmerIps: new Map(), dev: new Map(), devSnap: null, heatLutCache: null,
        sprites: {}, tip: null, hoverFrame: null, hoverPt: null, zooming: false,
        flaps: new Map(), seenEvents: new Set(), ripples: new Map(), rippleUntil: 0, metrics: [],
        card: null, cardFor: null, cardTimer: null,
        stats: { frames: 0, drawMs: 0, staticDraws: 0, staticMs: 0, lastDrawMs: 0, lastStaticMs: 0 },
    };

    // ---- what the rest of the page knows ----
    function host() { return S.host ? S.host() : null; }
    // A history replay (replay.js) is on: halos show its state at the replay time, links keep its line
    // styles with no utilization (there is no truthful figure for a past moment), and its own ripples
    // are the only ones. Leaving it rebuilds the live picture from the same caches.
    function replay() { var R = window.MapReplayView; return R && R.active ? R : null; }
    function layerOn(id) { var h = host(); return !h || h.layerOn(id); }
    function activeSnapshot() {
        return (typeof loadedSnapshots !== 'undefined' && typeof activeSnapshotIndex !== 'undefined') ? loadedSnapshots[activeSnapshotIndex] || null : null;
    }
    function snapMs(s) { var t = s && Date.parse(s.scanTimestamp); return isFinite(t) ? t : null; }
    function previousSnapshot(active) {
        if (!active || typeof loadedSnapshots === 'undefined') return null;
        var t = snapMs(active), best = null, bt = -Infinity;
        loadedSnapshots.forEach(function (s) {
            var st = snapMs(s);
            if (s !== active && st !== null && t !== null && st < t && st > bt) { best = s; bt = st; }
        });
        return best;
    }
    function staleMinutes() {
        try { var v = window.loadSettings ? Number(window.loadSettings().crawlAgeFreshMin) : 60; return v > 0 ? v : 60; } catch (e) { return 60; }
    }

    // ---- per-snapshot caches ----
    var detailCache = typeof WeakMap === 'function' ? new WeakMap() : null;
    function linkDetails(topology) {
        if (!topology) return new Map();
        var hit = detailCache && detailCache.get(topology);
        if (hit) return hit;
        var d = window.TopologyStyle.computeLinkDetails(topology);
        if (detailCache) detailCache.set(topology, d);
        return d;
    }
    var downCache = typeof WeakMap === 'function' ? new WeakMap() : null;
    function ipsWithDownLink(topology) {
        if (!topology) return new Set();
        var hit = downCache && downCache.get(topology);
        if (hit) return hit;
        var out = new Set();
        linkDetails(topology).forEach(function (info) { if (info.state === 'down' && !info.unscanned) { out.add(info.a); out.add(info.b); } });
        if (downCache) downCache.set(topology, out);
        return out;
    }
    function byIpOf(snap) { return snap ? window.LinkUtil.deviceIndex(snap) : null; }

    // One device's reading in the active snapshot: halo, pulse reasons, recovered, status time.
    function devInfo(entry) {
        var snap = activeSnapshot();
        if (S.devSnap !== snap) { S.dev = new Map(); S.devSnap = snap; }
        var ip = String(entry.ip);
        var hit = S.dev.get(ip);
        if (hit && hit.health === entry.health) return hit;
        var device = (typeof deviceByIp !== 'undefined' && deviceByIp.get(ip)) || null;
        var sMs = snapMs(snap);
        var halo = M.deviceHalo({ health: entry.health, quickStatus: device && device.QuickCheckStatus,
            statusAgeMin: M.statusAgeMin(device, sMs), staleMin: staleMinutes() });
        var prev = previousSnapshot(snap);
        var prevIdx = byIpOf(prev);
        var prevDev = prevIdx ? (prevIdx.get(ip) || {}).device || null : null;
        var downNow = ipsWithDownLink(snap && snap.topology).has(ip);
        var pulse = [];
        if (halo === 'error' && device) {
            var ids = [];
            try {
                if (typeof window.deviceFindings === 'function') {
                    window.deviceFindings(device).forEach(function (f) { if (f && f.severity === 'error' && f.ruleId) ids.push(f.ruleId); });
                }
            } catch (e) { /* findings not ready: no pulse yet */ }
            pulse = M.pulseReasons({ halo: halo, ruleIds: ids, newAlarms: M.newAlarmCount(prevDev, device), uplinkDown: downNow });
        }
        var rec = false;
        if (prevDev && device) {
            rec = M.recovered(M.problemSignature(prevDev, ipsWithDownLink(prev && prev.topology).has(ip)), M.problemSignature(device, downNow), halo);
        }
        var info = { health: entry.health, halo: halo, pulse: pulse, recovered: rec, device: device, heat: null };
        S.dev.set(ip, info);
        return info;
    }
    function devHeat(info) {
        if (info.heat) return info.heat;
        var d = info.device;
        if (!d) return (info.heat = { clients: 0, usedW: 0, limitW: 0, poePorts: 0, free: 0, total: 0 });
        var transit = window.L2Graph && window.L2Graph.transitPortsOf ? window.L2Graph.transitPortsOf(d) : new Set();
        var p = M.poe(d), f = M.freePorts(d, transit);
        info.heat = { clients: M.clientCount(d, transit), usedW: p.usedW, limitW: p.limitW, poePorts: p.ports, free: f.free, total: f.total };
        return info.heat;
    }

    // Utilization of one drawn line (a link, or a bundle of links between two bubbles).
    var utilSnap = null, utilCrawls = [], utilCache = new Map();
    function crawls() {
        var snap = activeSnapshot();
        if (snap !== utilSnap) {
            utilSnap = snap;
            utilCrawls = snap && typeof loadedSnapshots !== 'undefined' ? LU.crawlsUpTo(loadedSnapshots, snap) : [];
            utilCache = new Map();
        }
        return utilCrawls;
    }
    function pairUtil(pair) {
        var c = crawls();
        if (utilCache.has(pair)) return utilCache.get(pair);
        var snap = activeSnapshot();
        var u = LU.linkUtilization(linkDetails(snap && snap.topology).get(pair) || null, c);
        utilCache.set(pair, u);
        return u;
    }
    function itemIps(id) {
        var h = host();
        var m = h && h.markerById(id);
        if (!m) return [];
        return m._bubble ? m._bubble.ips : m._rackState.rack.devices.map(function (d) { return d.ip; });
    }
    function lineUtil(rec) {
        crawls();
        var key = (utilSnap && utilSnap.sourceFile) + '|' + rec.pairs.join(',');
        if (rec._fxKey === key) return rec._fxUtil;
        var u = rec.pairs.length === 1 && UP_KINDS[rec.kind] ? pairUtil(rec.pairs[0]) : null;
        if (u && u.ok) u = LU.combine([u], itemIps(rec.ka));
        else if (rec.pairs.length > 1) u = LU.combine(rec.pairs.map(pairUtil), itemIps(rec.ka));
        rec._fxKey = key;
        rec._fxUtil = u || { ok: false, reason: rec.kind === 'down' ? 'down' : 'no-link' };
        return rec._fxUtil;
    }

    // Error-counter growth of one device between the two newest crawls that read it.
    var errSnap = null, errCache = new Map();
    function devErrors(ip) {
        var c = crawls();
        if (errSnap !== utilSnap) { errSnap = utilSnap; errCache = new Map(); }
        if (!errCache.has(ip)) errCache.set(ip, LU.errorGrowth(c, String(ip)));
        return errCache.get(ip);
    }
    function itemErrors(it) {
        var total = 0, per = [], any = false;
        it.ips.forEach(function (ip) {
            var g = devErrors(ip);
            if (!g || !g.ok) return;
            any = true;
            total += g.total;
            if (g.ports.length) per.push({ device: endName(ip), ports: g.ports, minutes: g.minutes, fromMs: g.fromMs, toMs: g.toMs });
        });
        return { any: any, total: total, per: per };
    }

    // ---- flaps (changes.js: the same count the Change history tab shows) ----
    function loadFlaps() {
        var C = window.PsnmChanges;
        if (!C || typeof C.entries !== 'function' || typeof C.countFlaps !== 'function') return;
        var entries = C.entries();
        S.flaps = M.flapsByIp(C.countFlaps(entries, { top: 100000 }));
        var fresh = M.newFlapEvents(C.portEvents(entries), S.seenEvents, S.flaps);
        if (replay()) fresh = [];   // replay plays its own ripple per event at its time
        // Devices hidden from the map (map-hidden.js) get no ripple: they have no rack to ripple on.
        if (window.MapHidden) fresh = fresh.filter(function (ev) { return !window.MapHidden.isHidden(String(ev.ip)); });
        var t = now();
        fresh.forEach(function (ev, i) { S.ripples.set(String(ev.ip), t + Math.min(i, 20) * 120); });
        if (fresh.length) S.rippleUntil = t + Math.min(fresh.length, 20) * 120 + RIPPLE_MS;
        if (S.map) rebuild();
    }

    // ---- extra per-rack metric layers (an extension point; see registerMetricLayer) ----
    function metricOn(spec) {
        var h = host();
        var panel = h && h.layersPanel();
        return !!(panel && panel.state && panel.state.layers && panel.state.layers[spec.id] === true);
    }
    function metricValue(spec, ips, snap) {
        var idx = snap ? byIpOf(snap) : null;
        var vals = [];
        ips.forEach(function (ip) {
            var e = idx ? idx.get(ip) : null;
            var v = null;
            try { v = e ? spec.value(e.device, snap) : null; } catch (err) { v = null; }
            if (typeof v === 'number' && isFinite(v)) vals.push(v);
        });
        if (!vals.length) return null;
        if (spec.aggregate === 'sum') return vals.reduce(function (a, b) { return a + b; }, 0);
        if (spec.aggregate === 'avg') return vals.reduce(function (a, b) { return a + b; }, 0) / vals.length;
        return Math.max.apply(null, vals);
    }

    // ---- the line colour hook (map.js mapLineStyle) ----
    function lineStyle(rec, style) {
        if (!rec || !style || !layerOn('fx.util') || !UP_KINDS[rec.kind] || replay()) return style;
        var EC = window.TopologyStyle.EDGE_COLORS;
        // The traced path and a selected VLAN keep their own colour; dimming is kept as it is.
        if (style.color === EC.path || style.color === EC.vlan) return style;
        var u = lineUtil(rec);
        if (!u || !u.ok) return style;
        style.color = LU.utilColor(Math.max(u.inPct, u.outPct));
        return style;
    }

    // ---- drawn items (racks and bubbles on the map now) ----
    function rebuild() {
        var h = host();
        if (!h) return;
        var sc = h.markerScale();
        var items = [];
        var snap = activeSnapshot();
        var R = replay();
        var changedSnap = snap && snap.sourceFile !== S.snapKey;
        if (changedSnap) noteNewSnapshot(snap);
        h.shown().forEach(function (marker, i) {
            var entries, id, box;
            if (marker._bubble) {
                id = marker._bubble.id;
                entries = marker._bubble.model.devices;
                box = window.MapCluster.bubbleBox(sc.k);
            } else {
                var rack = marker._rackState.rack;
                id = rack.key;
                entries = rack.devices;
                box = window.DeviceMarker.iconBox(window.MapRacks.rackModel(rack).layout, sc);
            }
            var infos = entries.map(devInfo);
            var ips = entries.map(function (e) { return String(e.ip); });
            var flaps = [], rippleAt = null, shimmerAt = null, halo, pulse, recovered;
            if (R) {
                // The state at the replay time; nothing "just happened" or "recovered" in live terms.
                halo = M.worstHalo(ips.map(function (ip) { return M.replayHalo(R.deviceHealth(ip)); }));
                pulse = false; recovered = false;
                items.push({ marker: marker, id: id, ips: ips, infos: infos, box: box, bubble: !!marker._bubble, replay: true,
                    halo: halo, pulse: pulse, recovered: recovered, shimmerAt: null, k: sc.k, flaps: flaps, rippleAt: null, entries: entries });
                return;
            }
            halo = M.worstHalo(infos.map(function (x) { return x.halo; }));
            pulse = halo === 'error' && infos.some(function (x) { return x.halo === 'error' && x.pulse.length; });
            recovered = halo !== 'error' && halo !== 'unreachable' && infos.some(function (x) { return x.recovered; });
            entries.forEach(function (e) { var t = S.shimmerIps.get(String(e.ip)); if (t !== undefined && (shimmerAt === null || t < shimmerAt)) shimmerAt = t; });
            ips.forEach(function (ip) {
                (S.flaps.get(ip) || []).forEach(function (f) { flaps.push(Object.assign({ ip: ip }, f)); });
                var r = S.ripples.get(ip);
                if (r !== undefined && (rippleAt === null || r > rippleAt)) rippleAt = r;
            });
            flaps.sort(function (a, b) { return b.transitions - a.transitions; });
            items.push({ marker: marker, id: id, ips: ips, infos: infos, box: box, bubble: !!marker._bubble,
                halo: halo, pulse: pulse, recovered: recovered, shimmerAt: shimmerAt, k: sc.k, flaps: flaps, rippleAt: rippleAt, entries: entries });
        });
        S.items = items;
        S.replaySig = R ? replaySignature(R) : null;
        S.lines = h.edges();
        S.dirty = true;
        kick();
    }

    // A new snapshot is on screen: which racks a check just updated (shimmer, staggered west to east
    // so a fleet-wide check reads as a sweep), and the window in which "recovered" shows.
    function noteNewSnapshot(snap) {
        var first = S.snapKey === null;
        S.snapKey = snap.sourceFile;
        S.renderAt = now();
        S.shimmerIps = new Map();
        var updated = [];
        (snap.topology || []).forEach(function (d) {
            if (!d || !d.DeviceIP) return;
            var ip = String(d.DeviceIP), t = M.statusTimeMs(d);
            var before = S.lastStamp.get(ip);
            if (!first && t !== null && before !== undefined && before !== null && t > before) updated.push(ip);
            S.lastStamp.set(ip, t);
        });
        var h = host();
        var lngOf = function (ip) { var m = h && h.markerOfIp(ip); return m ? m.getLatLng().lng : 0; };
        if (window.MapHidden) updated = updated.filter(function (ip) { return !window.MapHidden.isHidden(ip); });   // not drawn, so no shimmer
        updated.sort(function (a, b) { return lngOf(a) - lngOf(b); });
        var span = Math.min(1600, updated.length * SHIMMER_STAGGER);
        updated.forEach(function (ip, i) { S.shimmerIps.set(ip, S.renderAt + (updated.length > 1 ? span * i / (updated.length - 1) : 0)); });
        S.shimmerUntil = updated.length ? S.renderAt + span + SHIMMER_MS : 0;
        S.recoveredUntil = S.renderAt + RECOVERED_MS;
        clearTimeout(S.timer);
        // Still rendering: nothing animates, so the recovered ring is taken down by a timer.
        S.timer = setTimeout(function () { S.dirty = true; kick(); }, RECOVERED_MS + 50);
    }

    function now() { return (typeof performance !== 'undefined' && performance.now) ? performance.now() : Date.now(); }

    // ---- the canvas ----
    function ensureCanvas() {
        if (S.canvas || !S.map) return;
        var pane = S.map.getPane('psnmFx') || S.map.createPane('psnmFx');
        pane.style.zIndex = 450;   // over the link canvas (overlayPane 400), under the markers (600)
        pane.style.pointerEvents = 'none';
        // Two stacked canvases: the still picture (redrawn only when something changes) and, over it,
        // the moving parts (cleared and redrawn each frame), so a frame never copies the still layer.
        var mk = function () {
            var c = document.createElement('canvas');
            c.className = 'psnm-fx-canvas';
            c.setAttribute('aria-hidden', 'true');
            c.style.position = 'absolute';
            pane.appendChild(c);
            return c;
        };
        S.base = mk();
        S.baseCtx = S.base.getContext('2d');
        S.canvas = mk();
        S.ctx = S.canvas.getContext('2d');
    }
    // Covers the view plus a margin, positioned in layer coordinates: a pan moves the pane and the
    // drawing with it, so nothing is redrawn until the pan ends.
    function reposition() {
        if (!S.map || !S.canvas) return;
        var size = S.map.getSize();
        var px = Math.round(size.x * PAD), py = Math.round(size.y * PAD);
        S.dpr = Math.min(2, window.devicePixelRatio || 1);
        S.w = size.x + 2 * px; S.h = size.y + 2 * py;
        S.origin = S.map.containerPointToLayerPoint([-px, -py]).round();
        var W = Math.round(S.w * S.dpr), H = Math.round(S.h * S.dpr);
        [S.canvas, S.base].forEach(function (c) {
            window.GeoMap.DomUtil.setPosition(c, S.origin);
            if (c.width !== W || c.height !== H) { c.width = W; c.height = H; }
            c.style.width = S.w + 'px'; c.style.height = S.h + 'px';
        });
        S.dirty = true;
    }
    function pt(latlng) { var p = S.map.latLngToLayerPoint(latlng); return { x: p.x - S.origin.x, y: p.y - S.origin.y }; }

    function sprite(color) {
        if (S.sprites[color]) return S.sprites[color];
        var c = document.createElement('canvas');
        c.width = c.height = 128;
        var g = c.getContext('2d');
        var grad = g.createRadialGradient(64, 64, 0, 64, 64, 64);
        grad.addColorStop(0, hexA(color, 1));
        grad.addColorStop(0.5, hexA(color, 0.72));
        grad.addColorStop(0.78, hexA(color, 0.22));
        grad.addColorStop(1, hexA(color, 0));
        g.fillStyle = grad;
        g.fillRect(0, 0, 128, 128);
        S.sprites[color] = c;
        return c;
    }
    function hexA(hex, a) {
        var n = parseInt(hex.slice(1), 16);
        return 'rgba(' + (n >> 16 & 255) + ',' + (n >> 8 & 255) + ',' + (n & 255) + ',' + a + ')';
    }
    function lighten(hex, f) {
        var n = parseInt(hex.slice(1), 16);
        var c = [n >> 16 & 255, n >> 8 & 255, n & 255].map(function (v) { return Math.round(v + (255 - v) * f); });
        return 'rgb(' + c.join(',') + ')';
    }

    // How much an item shows: VLAN dimming and the hover/selection focus, as its marker shows them.
    function dimOf(item) {
        var h = host();
        var dimmed = h.dimmedIps();
        if (item.ips.length && item.ips.every(function (ip) { return dimmed.has(ip); })) return 0.3;
        var container = S.map.getContainer();
        if (container.classList.contains('map-focus')) {
            var el = item.marker.getElement && item.marker.getElement();
            if (!el || !el.classList.contains('dm-focus')) return 0.24;
        }
        return 1;
    }

    function drawHalo(ctx, p, item, color, alpha, scale) {
        var bw = item.box.w, bh = item.box.h;
        var rw = (bw / 2 / 0.5 + 16 * item.k) * scale, rh = (bh / 2 / 0.5 + 16 * item.k) * scale;
        ctx.globalAlpha = Math.max(0, Math.min(1, alpha));
        ctx.drawImage(sprite(color), p.x - rw, p.y - rh, 2 * rw, 2 * rh);
        ctx.globalAlpha = 1;
    }

    // The still layer: client heat, steady halos, PoE gauges, free-port chips.
    function drawStatic(policy) {
        var t0 = now();
        var ctx = S.baseCtx;
        ctx.setTransform(1, 0, 0, 1, 0, 0);
        ctx.clearRect(0, 0, S.base.width, S.base.height);
        ctx.setTransform(S.dpr, 0, 0, S.dpr, 0, 0);
        var items = S.items.map(function (it) { return { it: it, p: pt(it.marker.getLatLng()), dim: dimOf(it) }; })
            .filter(function (x) { return x.p.x > -200 && x.p.y > -200 && x.p.x < S.w + 200 && x.p.y < S.h + 200; });
        S.drawn = items;
        if (layerOn('heat.clients')) drawClientHeat(ctx, items);
        if (layerOn('heat.errors')) drawErrorHeat(ctx, items);
        if (layerOn('fx.halos')) {
            items.forEach(function (x) {
                var it = x.it;
                if (it.halo === 'none' || (it.pulse && !policy.staticStyle)) return;   // a pulsing halo is drawn per frame
                var pu = M.haloPulse(0, it.pulse, policy.staticStyle);
                drawHalo(ctx, x.p, it, M.HALO[it.halo].color, HALO_ALPHA[it.halo] * pu.alpha * x.dim, pu.scale);
                if (policy.staticStyle && it.recovered && now() < S.recoveredUntil) drawRecoveredRing(ctx, x.p, it, 0.85 * x.dim);
            });
        }
        if (layerOn('fx.flaps')) items.forEach(function (x) { if (x.it.flaps.length) drawFlapRing(ctx, x, policy); });
        if (layerOn('heat.free')) items.forEach(function (x) { drawFreeChip(ctx, x); });
        var snap = activeSnapshot();
        S.metrics.forEach(function (spec) {
            if (!metricOn(spec)) return;
            items.forEach(function (x) { drawMetricChip(ctx, x, spec, metricValue(spec, x.it.ips, snap)); });
        });
        if (layerOn('heat.poe')) items.forEach(function (x) { drawPoeGauge(ctx, x); });
        S.stats.staticDraws++;
        S.stats.lastStaticMs = now() - t0;
        S.stats.staticMs += S.stats.lastStaticMs;
    }

    function drawClientHeat(ctx, items) {
        var scale = 0.25;
        var sums = items.map(function (x) { return M.sumHeat(x.it.infos.map(devHeat)).clients; });
        var max = Math.max.apply(null, [1].concat(sums));
        var lw = Math.max(1, Math.round(S.w * scale)), lh = Math.max(1, Math.round(S.h * scale));
        if (!S.heat) { S.heat = document.createElement('canvas'); S.heatCtx = S.heat.getContext('2d', { willReadFrequently: true }); }
        if (S.heat.width !== lw || S.heat.height !== lh) { S.heat.width = lw; S.heat.height = lh; }
        var hc = S.heatCtx;
        hc.clearRect(0, 0, lw, lh);
        items.forEach(function (x, i) {
            var c = sums[i];
            if (!c) return;
            var r = M.heatRadius(c, x.it.k) * scale;
            var cx = x.p.x * scale, cy = x.p.y * scale;
            var g = hc.createRadialGradient(cx, cy, 0, cx, cy, r);
            var a = (0.3 + 0.7 * Math.sqrt(c / max)) * (x.dim < 1 ? 0.5 : 1);
            g.addColorStop(0, 'rgba(0,0,0,' + a + ')');
            g.addColorStop(1, 'rgba(0,0,0,0)');
            hc.fillStyle = g;
            hc.fillRect(cx - r, cy - r, 2 * r, 2 * r);
        });
        var img = hc.getImageData(0, 0, lw, lh), d = img.data;
        var lut = S.heatLutCache || (S.heatLutCache = M.heatLut());
        for (var i = 3; i < d.length; i += 4) {
            var a = d[i];
            if (!a) continue;
            var o = a * 4;
            d[i - 3] = lut[o]; d[i - 2] = lut[o + 1]; d[i - 1] = lut[o + 2]; d[i] = lut[o + 3];
        }
        hc.putImageData(img, 0, 0);
        ctx.save();
        ctx.imageSmoothingEnabled = true;
        ctx.globalAlpha = 0.9;
        ctx.drawImage(S.heat, 0, 0, S.w, S.h);
        ctx.restore();
    }

    function drawErrorHeat(ctx, items) {
        items.forEach(function (x) {
            var e = itemErrors(x.it);
            if (!e.total) return;
            var a = M.errorIntensity(e.total) * (x.dim < 1 ? 0.45 : 1);
            var r = (26 + 30 * M.errorIntensity(e.total)) * Math.max(0.8, x.it.k) + Math.max(x.it.box.w, x.it.box.h) / 2;
            var g = ctx.createRadialGradient(x.p.x, x.p.y, 0, x.p.x, x.p.y, r);
            g.addColorStop(0, hexA(M.ERROR_COLOR, 0.85 * a));
            g.addColorStop(0.55, hexA(M.ERROR_COLOR, 0.4 * a));
            g.addColorStop(1, hexA(M.ERROR_COLOR, 0));
            ctx.fillStyle = g;
            ctx.fillRect(x.p.x - r, x.p.y - r, 2 * r, 2 * r);
            var k = Math.max(0.85, x.it.k);
            label(ctx, '+' + compact(e.total) + ' err', x.p.x, x.p.y + x.it.box.h / 2 + 10 * k, '#ffb3ad', Math.round(9.5 * k));
        });
    }
    function compact(n) {
        if (n >= 1e6) return (n / 1e6).toFixed(1).replace(/\.0$/, '') + 'M';
        if (n >= 1e4) return Math.round(n / 1e3) + 'k';
        if (n >= 1e3) return (n / 1e3).toFixed(1).replace(/\.0$/, '') + 'k';
        return String(Math.round(n));
    }
    function flapRadius(it) { return Math.max(it.box.w, it.box.h) / 2 + 7 * it.k; }
    function drawFlapRing(ctx, x, policy) {
        var r = flapRadius(x.it);
        ctx.globalAlpha = 0.6 * x.dim;
        ctx.lineWidth = 1.3;
        ctx.strokeStyle = FLAP_COLOR;
        ctx.beginPath(); ctx.arc(x.p.x, x.p.y, r, 0, Math.PI * 2); ctx.stroke();
        if (policy.staticStyle) {   // the still form of a ripple: a second, fainter ring
            ctx.globalAlpha = 0.3 * x.dim;
            ctx.beginPath(); ctx.arc(x.p.x, x.p.y, r + 6 * x.it.k, 0, Math.PI * 2); ctx.stroke();
        }
        ctx.globalAlpha = 1;
    }
    function drawRipple(ctx, x, t) {
        if (x.it.rippleAt === null) return;
        var rings = M.ripple(t - x.it.rippleAt, RIPPLE_MS);
        if (!rings) return;
        var r0 = flapRadius(x.it);
        ctx.lineWidth = 2;
        ctx.strokeStyle = FLAP_COLOR;
        rings.forEach(function (ring) {
            if (!ring.a) return;
            ctx.globalAlpha = ring.a * x.dim;
            ctx.beginPath(); ctx.arc(x.p.x, x.p.y, r0 * ring.r, 0, Math.PI * 2); ctx.stroke();
        });
        ctx.globalAlpha = 1;
    }
    function drawMetricChip(ctx, x, spec, v) {
        if (v === null) return;
        var k = Math.max(0.85, x.it.k);
        var text = spec.text ? String(spec.text(v)) : String(Math.round(v)) + (spec.unit ? ' ' + spec.unit : '');
        ctx.font = '700 ' + Math.round(10 * k) + "px 'Segoe UI', Tahoma, Arial, sans-serif";
        var w = ctx.measureText(text).width + 12 * k, hh = 15 * k;
        var cx = x.p.x - x.it.box.w / 2 + w / 2 - 6 * k, cy = x.p.y + x.it.box.h / 2 + hh / 2 + 3 * k;
        var col = (spec.color && spec.color(v)) || '#9fb0c6';
        ctx.globalAlpha = x.dim;
        ctx.beginPath(); roundRect(ctx, cx - w / 2, cy - hh / 2, w, hh, hh / 2);
        ctx.fillStyle = 'rgba(17,21,27,0.9)'; ctx.fill();
        ctx.lineWidth = 1.2; ctx.strokeStyle = col; ctx.stroke();
        ctx.textAlign = 'center'; ctx.textBaseline = 'middle'; ctx.fillStyle = '#e6ebf2';
        ctx.fillText(text, cx, cy + 0.5);
        ctx.globalAlpha = 1;
    }

    function label(ctx, text, x, y, color, size) {
        ctx.font = '700 ' + size + "px 'Segoe UI', Tahoma, Arial, sans-serif";
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.lineWidth = 3;
        ctx.strokeStyle = 'rgba(17,21,27,0.9)';
        ctx.strokeText(text, x, y);
        ctx.fillStyle = color;
        ctx.fillText(text, x, y);
    }

    function drawPoeGauge(ctx, x) {
        var heat = M.sumHeat(x.it.infos.map(devHeat));
        if (!(heat.limitW > 0) && !(heat.usedW > 0)) return;
        var k = x.it.k, r = (x.it.bubble ? 13 : 10) * Math.max(0.8, k);
        var cx = x.p.x - x.it.box.w / 2 - r - 7 * k, cy = x.p.y - (x.it.bubble ? 0 : 0);
        var frac = heat.limitW > 0 ? Math.min(1, heat.usedW / heat.limitW) : 1;
        ctx.globalAlpha = x.dim;
        ctx.beginPath(); ctx.arc(cx, cy, r + 3, 0, Math.PI * 2); ctx.fillStyle = 'rgba(17,21,27,0.78)'; ctx.fill();
        ctx.lineWidth = 3.2 * Math.max(0.8, k);
        ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.strokeStyle = '#2a313b'; ctx.stroke();
        ctx.beginPath(); ctx.arc(cx, cy, r, -Math.PI / 2, -Math.PI / 2 + frac * Math.PI * 2);
        ctx.strokeStyle = M.poeColor(frac); ctx.lineCap = 'round'; ctx.stroke(); ctx.lineCap = 'butt';
        label(ctx, Math.round(frac * 100) + '%', cx, cy, '#dfe5ee', Math.round(7.5 * Math.max(0.85, k)));
        label(ctx, M.wattsText(heat.usedW), cx, cy + r + 9 * Math.max(0.85, k), '#c9d2de', Math.round(9.5 * Math.max(0.85, k)));
        ctx.globalAlpha = 1;
    }

    function drawFreeChip(ctx, x) {
        var heat = M.sumHeat(x.it.infos.map(devHeat));
        if (!heat.total) return;
        var k = Math.max(0.85, x.it.k);
        var text = heat.free + ' free';
        ctx.font = '700 ' + Math.round(10 * k) + "px 'Segoe UI', Tahoma, Arial, sans-serif";
        var tw = ctx.measureText(text).width;
        var w = tw + 12 * k, hh = 15 * k;
        var cx = x.p.x + x.it.box.w / 2 - w / 2 + 6 * k, cy = x.p.y - x.it.box.h / 2 - hh / 2 - 3 * k;
        var col = M.freeColor(heat.free, heat.total);
        ctx.globalAlpha = x.dim;
        ctx.beginPath();
        roundRect(ctx, cx - w / 2, cy - hh / 2, w, hh, hh / 2);
        ctx.fillStyle = 'rgba(17,21,27,0.9)'; ctx.fill();
        ctx.fillStyle = hexA(col, 0.22); ctx.fill();
        ctx.lineWidth = 1.2; ctx.strokeStyle = col; ctx.stroke();
        ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        ctx.fillStyle = '#e6ebf2';
        ctx.fillText(text, cx, cy + 0.5);
        ctx.globalAlpha = 1;
    }
    function roundRect(ctx, x, y, w, h, r) {
        ctx.moveTo(x + r, y);
        ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
        ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
    }

    function drawRecoveredRing(ctx, p, item, alpha) {
        var bw = item.box.w, bh = item.box.h, pad = 5 * item.k;
        ctx.globalAlpha = alpha;
        ctx.lineWidth = 2;
        ctx.strokeStyle = M.RECOVERED_COLOR;
        ctx.beginPath();
        roundRect(ctx, p.x - bw / 2 - pad, p.y - bh / 2 - pad, bw + 2 * pad, bh + 2 * pad, 5 * item.k);
        ctx.stroke();
        ctx.globalAlpha = 1;
    }

    // ---- frames ----
    function policyNow() {
        return M.motionPolicy({ animations: layerOn('fx.anim'), reducedMotion: S.reduced,
            hidden: typeof document !== 'undefined' && document.hidden, mapVisible: S.visible });
    }
    function flowingLines() {
        if (!layerOn('fx.util') || replay()) return [];
        var h = host();
        var layer = h && h.edgeLayer();
        return S.lines.filter(function (rec) {
            if (!UP_KINDS[rec.kind] || !layer || !layer.hasLayer(rec.line)) return false;
            var u = lineUtil(rec);
            return u && u.ok;
        });
    }
    function animating(policy, t) {
        if (!policy.animate || S.zooming) return false;
        if (t < S.shimmerUntil || t < S.recoveredUntil) return true;
        if (layerOn('fx.flaps') && t < S.rippleUntil) return true;
        if (layerOn('fx.halos') && S.items.some(function (it) { return it.pulse; })) return true;
        return flowingLines().length > 0;
    }

    function drawFrame(t) {
        if (!S.map || !S.canvas || !S.origin) return;
        var t0 = now();
        var policy = policyNow();
        if (S.dirty) { drawStatic(policy); S.dirty = false; S.flow = flowingLines(); }
        var ctx = S.ctx;
        ctx.setTransform(1, 0, 0, 1, 0, 0);
        if (S.moving || policy.animate) ctx.clearRect(0, 0, S.canvas.width, S.canvas.height);
        S.moving = !!policy.animate;
        ctx.setTransform(S.dpr, 0, 0, S.dpr, 0, 0);
        if (policy.animate) {
            var drawn = S.drawn || [];
            if (layerOn('fx.halos')) {
                drawn.forEach(function (x) {
                    var it = x.it;
                    if (it.pulse) {
                        var pu = M.haloPulse(t, true, false);
                        drawHalo(ctx, x.p, it, M.HALO.error.color, HALO_ALPHA.error * pu.alpha * x.dim, pu.scale);
                    }
                    if (it.recovered && t < S.recoveredUntil) {
                        var f = 1 - (t - S.renderAt) / RECOVERED_MS;
                        if (f > 0) drawHalo(ctx, x.p, it, M.RECOVERED_COLOR, 0.75 * f * x.dim, 1 + 0.25 * (1 - f));
                    }
                });
            }
            drawFlow(ctx, t);
            if (layerOn('fx.flaps') && t < S.rippleUntil) drawn.forEach(function (x) { drawRipple(ctx, x, t); });
            if (t < S.shimmerUntil) drawn.forEach(function (x) { drawShimmer(ctx, x, t); });
        }
        S.stats.frames++;
        S.stats.lastDrawMs = now() - t0;
        S.stats.drawMs += S.stats.lastDrawMs;
    }

    function drawFlow(ctx, t) {
        (S.flow || []).forEach(function (rec) {
            var u = rec._fxUtil;
            var ll = rec.line.getLatLngs();
            if (!ll || ll.length < 2) return;
            var seg = clipSegment(pt(ll[0]), pt(ll[ll.length - 1]), S.w, S.h, 12);
            if (!seg) return;
            var a = seg.a, b = seg.b;
            var forward = u.outBps >= u.inBps;
            var pct = Math.max(u.inPct, u.outPct);
            var w = rec.line.options.weight || 2, op = rec.line.options.opacity === undefined ? 1 : rec.line.options.opacity;
            var dash = Math.max(2.5, w * 1.1), gap = 10 + w * 2.2, period = dash + gap;
            var offset = (t / 1000 * LU.flowSpeed(pct)) % period;
            ctx.save();
            ctx.globalAlpha = Math.min(1, op) * 0.9;
            ctx.strokeStyle = lighten(rec.line.options.color || '#9fb0c6', 0.55);
            ctx.lineWidth = Math.max(1.1, w * 0.5);
            ctx.lineCap = 'round';
            ctx.setLineDash([dash, gap]);
            ctx.lineDashOffset = (forward ? -offset : offset) - seg.skip;
            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
            ctx.restore();
        });
    }

    // The part of a-b inside the canvas (plus a margin), so a long line seen up close strokes only its
    // visible dashes; skip is how far the visible part starts from a, to keep the dash phase steady.
    function clipSegment(a, b, w, h, m) {
        var dx = b.x - a.x, dy = b.y - a.y, t0 = 0, t1 = 1;
        var p = [-dx, dx, -dy, dy], q = [a.x + m, w + m - a.x, a.y + m, h + m - a.y];
        for (var i = 0; i < 4; i++) {
            if (p[i] === 0) { if (q[i] < 0) return null; continue; }
            var r = q[i] / p[i];
            if (p[i] < 0) { if (r > t1) return null; if (r > t0) t0 = r; } else { if (r < t0) return null; if (r < t1) t1 = r; }
        }
        var len = Math.sqrt(dx * dx + dy * dy);
        return { a: { x: a.x + t0 * dx, y: a.y + t0 * dy }, b: { x: a.x + t1 * dx, y: a.y + t1 * dy }, skip: t0 * len };
    }

    function drawShimmer(ctx, x, t) {
        var it = x.it;
        if (it.shimmerAt === null || t < it.shimmerAt || t > it.shimmerAt + SHIMMER_MS) return;
        var p = (t - it.shimmerAt) / SHIMMER_MS;
        var bw = it.box.w, bh = it.box.h, left = x.p.x - bw / 2, top = x.p.y - bh / 2;
        var band = Math.max(18, bw * 0.35);
        var bx = left - band + (bw + 2 * band) * p;
        ctx.save();
        ctx.beginPath(); roundRect(ctx, left - 1, top - 1, bw + 2, bh + 2, 3 * it.k); ctx.clip();
        var g = ctx.createLinearGradient(bx - band, top, bx + band, top + bh * 0.4);
        var a = 0.32 * (1 - p * 0.4) * x.dim;
        g.addColorStop(0, 'rgba(180,220,255,0)'); g.addColorStop(0.5, 'rgba(200,230,255,' + a + ')'); g.addColorStop(1, 'rgba(180,220,255,0)');
        ctx.fillStyle = g;
        ctx.fillRect(left - 1, top - 1, bw + 2, bh + 2);
        ctx.restore();
    }

    function tick(ts) {
        S.raf = null;
        var t = now();
        var policy = policyNow();
        if (!animating(policy, t)) { drawFrame(t); return; }
        if (t - S.last >= FRAME_MS - 2 || S.dirty) { S.last = t; drawFrame(t); }
        S.raf = requestAnimationFrame(tick);
    }
    // Starts the loop if something moves; otherwise draws the still picture once.
    function kick() {
        if (!S.map || !S.canvas) return;
        if (S.raf !== null) return;
        var t = now();
        if (animating(policyNow(), t)) S.raf = requestAnimationFrame(tick);
        else drawFrame(t);
    }

    // ---- hover: a link's utilization ----
    function ensureTip() {
        if (S.tip || !S.map) return S.tip;
        S.tip = document.createElement('div');
        S.tip.className = 'fx-tip';
        S.tip.setAttribute('role', 'tooltip');
        S.tip.hidden = true;
        S.map.getContainer().appendChild(S.tip);
        return S.tip;
    }
    function segDist(p, a, b) {
        var dx = b.x - a.x, dy = b.y - a.y, l2 = dx * dx + dy * dy;
        var tt = l2 ? Math.max(0, Math.min(1, ((p.x - a.x) * dx + (p.y - a.y) * dy) / l2)) : 0;
        var x = a.x + tt * dx - p.x, y = a.y + tt * dy - p.y;
        return Math.sqrt(x * x + y * y);
    }
    function nameOfItem(id) {
        var h = host();
        var m = h && h.markerById(id);
        if (!m) return '';
        if (m._bubble) return (m._bubble.model.prefix || '') + (m._bubble.model.prefix ? ' ' : '') + '(' + m._bubble.model.count + ' switches)';
        var d = m._rackState.rack.devices;
        return d.length === 1 ? (d[0].hostname && d[0].hostname !== 'Unknown' ? d[0].hostname : d[0].ip) : d.length + ' switches at ' + (d[0].hostname || d[0].ip);
    }
    function hover() {
        S.hoverFrame = null;
        var tip = ensureTip();
        var e = S.hoverPt;
        if (!tip || !e || !layerOn('fx.util') || S.zooming || replay()) { if (tip) tip.hidden = true; return; }
        var h = host();
        var layer = h && h.edgeLayer();
        var best = null, bestD = Infinity;
        S.lines.forEach(function (rec) {
            if (!layer || !layer.hasLayer(rec.line)) return;
            var ll = rec.line.getLatLngs();
            var a = S.map.latLngToContainerPoint(ll[0]), b = S.map.latLngToContainerPoint(ll[ll.length - 1]);
            var d = segDist(e.point, a, b);
            var tol = Math.max(5, (rec.line.options.weight || 2) / 2 + 4);
            if (d <= tol && d < bestD) { best = rec; bestD = d; }
        });
        if (!best || e.overMarker) { tip.hidden = true; return; }
        hideCard();
        var u = lineUtil(best);
        while (tip.firstChild) tip.removeChild(tip.firstChild);
        var add = function (cls, text, swatch) {
            var el = document.createElement('div');
            el.className = cls;
            if (swatch) { var sw = document.createElement('span'); sw.className = 'fx-swatch'; sw.style.background = swatch; el.appendChild(sw); }
            el.appendChild(document.createTextNode(text));
            tip.appendChild(el);
        };
        add('fx-tip-title', nameOfItem(best.ka) + ' – ' + nameOfItem(best.kb));
        if (u && u.ok) {
            add('fx-tip-main', LU.utilText(u), LU.utilColor(Math.max(u.inPct, u.outPct)));
            var at = best.pairs.length === 1 && u.end ? ('measured at ' + endName(u.end) + ' ' + (u.ports || []).join(', ')) : (u.links + ' of ' + best.pairs.length + ' links with counters, summed');
            add('fx-tip-sub', at + (u.capacityBps ? ' · ' + (window.TopologyStyle.formatSpeed(u.capacityBps / 1e6) || '') + ' capacity' : ''));
            add('fx-tip-note', 'Average between the crawls at ' + clock(u.fromMs) + ' and ' + clock(u.toMs) + ' - not a live reading. In and out as seen at the first end.');
        } else {
            add('fx-tip-main', LU.reasonText(u && u.reason));
            add('fx-tip-note', 'Utilization is an average between two crawls that both read this port\'s byte counters.');
        }
        tip.style.left = e.point.x + 'px';
        tip.style.top = e.point.y + 'px';
        tip.hidden = false;
    }
    function endName(ip) {
        var d = (typeof deviceByIp !== 'undefined' && deviceByIp.get(String(ip))) || null;
        return d && d.Hostname && d.Hostname !== 'Unknown' ? String(d.Hostname).split('.')[0] : String(ip);
    }
    function clock(ms) {
        if (!isFinite(ms)) return '?';
        var d = new Date(ms);
        return (d.getHours() < 10 ? '0' : '') + d.getHours() + ':' + (d.getMinutes() < 10 ? '0' : '') + d.getMinutes();
    }

    // ---- hover cards: a rack's or a group's history over the loaded crawls ----
    // Rendered only on hover, from per-snapshot and per-pair caches, so moving the pointer over the
    // same racks again costs nothing. Quick checks carry clients, PoE and counters over from their
    // crawl, so the series run over crawls only.
    var perSnap = typeof WeakMap === 'function' ? new WeakMap() : null;
    var perPair = typeof WeakMap === 'function' ? new WeakMap() : null;
    function snapCache(map, snap) {
        if (!map) return new Map();
        var c = map.get(snap);
        if (!c) { c = new Map(); map.set(snap, c); }
        return c;
    }
    function scanned(e) { return e && e.device && (e.device.ScanStatus === 'Ok' || e.device.ScanStatus === 'Partial'); }
    function transitOf(device) { return window.L2Graph && window.L2Graph.transitPortsOf ? window.L2Graph.transitPortsOf(device) : new Set(); }
    function snapValues(snap, ip) {
        var c = snapCache(perSnap, snap);
        if (c.has(ip)) return c.get(ip);
        var e = byIpOf(snap).get(ip), v = null;
        if (scanned(e)) {
            var p = M.poe(e.device);
            v = { clients: M.clientCount(e.device, transitOf(e.device)), poeW: p.ports ? p.usedW : null };
        }
        c.set(ip, v);
        return v;
    }
    function pairValues(prev, cur, ip) {
        var c = snapCache(perPair, cur);
        var key = prev.sourceFile + '|' + ip;
        if (c.has(key)) return c.get(key);
        var a = byIpOf(prev).get(ip), b = byIpOf(cur).get(ip), v = null;
        if (scanned(a) && scanned(b)) {
            var err = LU.errorDelta(a, b);
            v = { errors: err.ok ? err.total : null, util: LU.uplinkPeak(a, b, transitOf(b.device)) };
        }
        c.set(key, v);
        return v;
    }
    function itemSeries(it) {
        var list = crawls().slice(0, 20).reverse();   // oldest first
        var rows = { clients: [], errors: [], poe: [], util: [] }, extra = S.metrics.filter(function (m) { return m.series; }).map(function () { return []; });
        list.forEach(function (snap, i) {
            var sv = it.ips.map(function (ip) { return snapValues(snap, ip); });
            var pv = i ? it.ips.map(function (ip) { return pairValues(list[i - 1], snap, ip); }) : [];
            var sum = function (arr, k) { var any = false, t = 0; arr.forEach(function (v) { if (v && typeof v[k] === 'number') { any = true; t += v[k]; } }); return any ? t : null; };
            var max = function (arr, k) { var b = null; arr.forEach(function (v) { if (v && typeof v[k] === 'number') b = b === null ? v[k] : Math.max(b, v[k]); }); return b; };
            rows.clients.push(sum(sv, 'clients'));
            rows.poe.push(sum(sv, 'poeW'));
            rows.errors.push(i ? sum(pv, 'errors') : undefined);
            rows.util.push(i ? max(pv, 'util') : undefined);
            S.metrics.filter(function (m) { return m.series; }).forEach(function (m, j) { extra[j].push(metricValue(m, it.ips, snap)); });
        });
        // The first crawl has no "growth" or "average" of its own: drop it from the per-pair series.
        rows.errors.shift(); rows.util.shift();
        return { crawls: list, rows: rows, extra: extra };
    }
    function hideCard() {
        clearTimeout(S.cardTimer);
        S.cardFor = null;
        if (S.card) S.card.hidden = true;
    }
    function cardHover(icon, point) {
        if (!icon) { if (S.cardFor) hideCard(); return; }
        var it = null;
        for (var i = 0; i < S.items.length; i++) { var el = S.items[i].marker.getElement && S.items[i].marker.getElement(); if (el === icon) { it = S.items[i]; break; } }
        if (!it) { hideCard(); return; }
        if (S.cardFor === it.id) { placeCard(point); return; }
        clearTimeout(S.cardTimer);
        S.cardFor = it.id;
        S.cardTimer = setTimeout(function () { if (S.cardFor === it.id) showCard(it, point); }, 320);
    }
    function placeCard(point) {
        if (!S.card || S.card.hidden) return;
        var size = S.map.getSize();
        var x = Math.min(point.x, size.x - 250), y = Math.min(point.y, size.y - S.card.offsetHeight - 30);
        S.card.style.left = Math.max(0, x) + 'px';
        S.card.style.top = Math.max(0, y) + 'px';
    }
    function sparkRow(card, labelText, values, fmt, color) {
        var known = values.filter(function (v) { return typeof v === 'number'; });
        if (!known.length) return 0;
        var lab = document.createElement('span'); lab.textContent = labelText;
        var cv = document.createElement('canvas');
        var dpr = Math.min(2, window.devicePixelRatio || 1);
        cv.width = 110 * dpr; cv.height = 22 * dpr;
        var g = cv.getContext('2d');
        g.scale(dpr, dpr);
        var sp = M.sparkline(values.map(function (v) { return typeof v === 'number' ? v : null; }), 110, 22, 3);
        g.strokeStyle = color; g.fillStyle = color; g.lineWidth = 1.5; g.lineJoin = 'round';
        sp.segments.forEach(function (seg) {
            if (seg.length === 1) { g.beginPath(); g.arc(seg[0].x, seg[0].y, 1.8, 0, Math.PI * 2); g.fill(); return; }
            g.beginPath(); seg.forEach(function (q, i) { if (i) g.lineTo(q.x, q.y); else g.moveTo(q.x, q.y); }); g.stroke();
        });
        g.fillStyle = 'rgba(229,83,75,0.9)';
        sp.gaps.forEach(function (gx) { g.fillRect(gx - 1, 17, 2, 4); });   // a red tick under each crawl without the data
        var val = document.createElement('b');
        val.textContent = sp.last === null ? '-' : fmt(sp.last);
        card.appendChild(lab); card.appendChild(cv); card.appendChild(val);
        return sp.gaps.length;
    }
    function showCard(it, point) {
        if (!S.card) {
            S.card = document.createElement('div');
            S.card.className = 'fx-tip fx-card';
            S.card.setAttribute('role', 'tooltip');
            S.map.getContainer().appendChild(S.card);
        }
        var card = S.card;
        while (card.firstChild) card.removeChild(card.firstChild);
        var add = function (cls, text, swatch) {
            var el = document.createElement('div');
            el.className = cls;
            if (swatch) { var sw = document.createElement('span'); sw.className = 'fx-swatch'; sw.style.background = swatch; el.appendChild(sw); }
            el.appendChild(document.createTextNode(text));
            card.appendChild(el);
            return el;
        };
        add('fx-tip-title', nameOfItem(it.id));
        if (it.halo !== 'none') add('fx-tip-sub', (it.replay ? 'At the replay time: ' + (it.halo === 'stale' ? 'not known from the reports' : M.HALO[it.halo].label) : M.HALO[it.halo].label) + (it.ips.length > 1 ? ' (worst of ' + it.ips.length + ' switches)' : '') + (it.pulse ? ' - just happened' : '') + (it.recovered ? ' - recovered since the previous snapshot' : ''), M.HALO[it.halo].color);
        if (it.flaps.length) {
            add('fx-tip-main', 'Flapping', FLAP_COLOR);
            var ul = document.createElement('ul');
            it.flaps.slice(0, 4).forEach(function (f) { var li = document.createElement('li'); li.textContent = (it.ips.length > 1 ? endName(f.ip) + ' ' : '') + M.flapText(f); ul.appendChild(li); });
            if (it.flaps.length > 4) { var more = document.createElement('li'); more.textContent = '+' + (it.flaps.length - 4) + ' more - see Change history'; ul.appendChild(more); }
            card.appendChild(ul);
        }
        var errs = itemErrors(it);
        if (errs.total > 0) {
            add('fx-tip-main', '+' + errs.total.toLocaleString() + ' receive errors since the previous crawl', M.ERROR_COLOR);
            var eul = document.createElement('ul');
            M.topErrorPorts(errs.per, 3).forEach(function (p) {
                var li = document.createElement('li');
                var parts = LU.ERROR_FIELDS.filter(function (f) { return p[f.key]; }).map(function (f) { return f.label + ' ' + p[f.key].toLocaleString(); });
                li.textContent = (it.ips.length > 1 ? p.device + ' ' : '') + p.port + ': +' + p.total.toLocaleString() + ' (' + parts.join(', ') + ')';
                eul.appendChild(li);
            });
            card.appendChild(eul);
        }
        var ser = itemSeries(it);
        if (ser.crawls.length) {
            var grid = document.createElement('div');
            grid.className = 'fx-spark';
            card.appendChild(grid);
            var gaps = 0;
            gaps += sparkRow(grid, 'Wired clients', ser.rows.clients, function (v) { return Math.round(v).toLocaleString(); }, '#4fb3d9');
            gaps += sparkRow(grid, 'Error growth', ser.rows.errors, function (v) { return '+' + compact(v); }, M.ERROR_COLOR);
            gaps += sparkRow(grid, 'PoE drawn', ser.rows.poe, function (v) { return M.wattsText(v); }, '#3fb37f');
            gaps += sparkRow(grid, 'Busiest uplink', ser.rows.util, function (v) { return Math.round(v) + '%'; }, LU.utilColor(60));
            S.metrics.filter(function (m) { return m.series; }).forEach(function (m, j) {
                gaps += sparkRow(grid, m.label, ser.extra[j], function (v) { return m.text ? String(m.text(v)) : String(Math.round(v)); }, (m.color && m.color(ser.extra[j].filter(function (v) { return typeof v === 'number'; }).slice(-1)[0])) || '#9fb0c6');
            });
            if (!grid.firstChild) card.removeChild(grid);
            var first = ser.crawls[0], last = ser.crawls[ser.crawls.length - 1];
            add('fx-tip-note', ser.crawls.length + ' crawl' + (ser.crawls.length === 1 ? '' : 's') + ' from ' + clock(snapMs(first)) + ' to ' + clock(snapMs(last))
                + '; errors and uplink are per interval between crawls (averages, not live)' + (gaps ? '; red ticks: a crawl without that data' : '') + '.');
        } else {
            add('fx-tip-note', 'No crawl history loaded.');
        }
        card.hidden = false;
        placeCard(point);
    }

    // ---- Layers panel and Settings ----
    function syncControls() {
        var heatKey = document.getElementById('fx-heat-key');
        if (heatKey) heatKey.hidden = !(layerOn('heat.clients') || layerOn('heat.poe') || layerOn('heat.free') || layerOn('heat.errors'));
        ['fx-err-bar', 'fx-err-ends'].forEach(function (id) { var el = document.getElementById(id); if (el) el.hidden = !layerOn('heat.errors'); });
        var note = document.getElementById('fx-heat-note');
        if (note) {
            var parts = [];
            if (layerOn('heat.poe')) parts.push('PoE ring: watts drawn of what the enabled ports may draw (the switch\'s PoE budget is not collected); a group shows its total.');
            if (layerOn('heat.errors')) parts.push('Errors: CRC, input-error and FCS growth between the two newest crawls that read them; hover a closet for its worst ports.');
            if (layerOn('heat.free')) parts.push('Free: access ports with no link. Red under 10 %, amber under 25 %.');
            note.textContent = parts.join(' ');
        }
        var bar = document.querySelector('#fx-heat-key .fx-key-bar');
        var ends = document.querySelector('#fx-heat-key .fx-key-ends');
        if (bar) bar.hidden = !layerOn('heat.clients');
        if (ends) ends.hidden = !layerOn('heat.clients');
        var utilKey = document.getElementById('fx-util-key');
        if (utilKey) utilKey.hidden = !layerOn('fx.util');
        var box = document.getElementById('setting-mapAnimations');
        if (box) {
            box.checked = layerOn('fx.anim');
            box.title = S.reduced ? 'Your system asks for reduced motion, so the map stays still whatever this says.' : '';
        }
    }
    function wireSettings() {
        var box = document.getElementById('setting-mapAnimations');
        if (!box || box._fxWired) return;
        box._fxWired = true;
        box.addEventListener('change', function () {
            var h = host();
            var panel = h && h.layersPanel();
            if (panel && panel.set) panel.set('fx.anim', box.checked);
        });
    }

    // ---- wiring ----
    function attach(map) {
        S.map = map;
        ensureCanvas();
        reposition();
        map.on('zoomstart', function () { S.zooming = true; var pn = map.getPane('psnmFx'); if (pn) pn.style.visibility = 'hidden'; if (S.tip) S.tip.hidden = true; });
        map.on('zoomend', function () { S.zooming = false; reposition(); var pn = map.getPane('psnmFx'); if (pn) pn.style.visibility = ''; kick(); });
        map.on('moveend resize viewreset', function () { reposition(); kick(); });
        map.on('mousemove', function (ev) {
            var target = ev.originalEvent && ev.originalEvent.target;
            var icon = target && target.closest ? target.closest('.dm-icon') : null;
            S.hoverPt = { point: ev.containerPoint, overMarker: !!(target && target.closest && target.closest('.dm-icon, .maplibregl-ctrl, .gm-basemap-note, .layers-panel')) };
            cardHover(icon, ev.containerPoint);
            if (S.hoverFrame === null) S.hoverFrame = requestAnimationFrame(hover);
        });
        var leave = function () { S.hoverPt = null; if (S.tip) S.tip.hidden = true; hideCard(); };
        map.on('mouseout', leave);
        map.getContainer().addEventListener('mouseleave', leave);
        map.on('zoomstart movestart', hideCard);
        window.addEventListener('psnm:change-reports', loadFlaps);
        if (typeof document !== 'undefined') document.addEventListener('visibilitychange', function () { if (!document.hidden) { S.dirty = true; } kick(); });
        if (window.matchMedia) {
            var mq = window.matchMedia('(prefers-reduced-motion: reduce)');
            S.reduced = !!mq.matches;
            var onMq = function () { S.reduced = !!mq.matches; S.dirty = true; syncControls(); kick(); };
            if (mq.addEventListener) mq.addEventListener('change', onMq); else if (mq.addListener) mq.addListener(onMq);
        }
        if (typeof IntersectionObserver === 'function') {
            new IntersectionObserver(function (entries) {
                entries.forEach(function (en) { S.visible = en.isIntersecting; });
                if (S.visible) S.dirty = true;
                kick();
            }).observe(map.getContainer());
        }
        wireSettings();
        syncControls();
        loadFlaps();
    }

    // event: 'render' (markers rebuilt), 'clusters' (regrouped), 'focus' (hover/selection focus or VLAN
    // dimming changed), 'layers' (a Layers toggle; ids = what changed).
    function notify(event, map, hostFn, ids) {
        if (!map) return;
        S.host = hostFn;
        if (S.map !== map) attach(map);
        if (event === 'layers') {
            var changed = ids || [];
            syncControls();
            if (changed.indexOf('fx.util') !== -1 || changed.length === 0) { var h = host(); if (h && h.restyleEdges) h.restyleEdges(); }
            if ((changed.indexOf('fx.halos') !== -1 || changed.length === 0) && replay() && typeof window.MapReplayView.refresh === 'function') window.MapReplayView.refresh();
            S.dirty = true;
            kick();
            return;
        }
        if (event === 'focus') { S.dirty = true; kick(); return; }
        rebuild();
    }

    // Extension point for one more per-rack metric (a temperature overlay, say). spec: { id: a Map
    // layer id the caller has added to TopologyLayers.MAP_LAYERS and the Layers markup (drawn only
    // while that layer is on), label, unit, aggregate: 'max' (default) | 'sum' | 'avg' over a rack's or
    // group's devices, value(device, snapshot) -> number | null, text(value) -> string, color(value) ->
    // CSS colour, series: true to add a sparkline to the hover cards }. Drawn as a chip under the
    // marker, on the effects canvas; nothing else to wire. Re-registering an id replaces it.
    function registerMetricLayer(spec) {
        if (!spec || !spec.id || typeof spec.value !== 'function') throw new Error('registerMetricLayer needs { id, value(device, snapshot) }');
        S.metrics = S.metrics.filter(function (m) { return m.id !== spec.id; }).concat([spec]);
        S.dirty = true;
        kick();
        return function () { S.metrics = S.metrics.filter(function (m) { return m !== spec; }); S.dirty = true; kick(); };
    }

    // The replay's halo state, cheaply: one letter per shown device.
    function replaySignature(R) {
        var out = '';
        S.items.forEach(function (it) { it.ips.forEach(function (ip) { var hh = R.deviceHealth(ip); out += hh ? hh.charAt(0) : '-'; }); });
        return out;
    }
    // replay.js calls this when the replay time moves, and on entering and leaving the replay.
    var replayFrame = null;
    function replayChanged() {
        if (!S.map || replayFrame !== null) return;
        replayFrame = requestAnimationFrame(function () {
            replayFrame = null;
            var R = replay();
            var was = S.replaySig !== null && S.replaySig !== undefined;
            if (R && was && replaySignature(R) === S.replaySig) return;   // same states at the new time
            rebuild();
            var h = host();
            if (h && h.restyleEdges && (!R || !was)) h.restyleEdges();   // entering or leaving: utilization colours off/on
        });
    }
    // Whether the halos draw the replay's device states (replay.js then adds no glow of its own).
    function drawsReplayHealth() { return !!S.map && layerOn('fx.halos'); }

    window.MapFx = {
        notify: notify, replayChanged: replayChanged, drawsReplayHealth: drawsReplayHealth, lineStyle: lineStyle, registerMetricLayer: registerMetricLayer, reloadFlaps: loadFlaps,
        // For tests and the performance check: frame counters and the current reading.
        stats: function () { return Object.assign({ items: S.items.length, flowing: (S.flow || []).length, looping: S.raf !== null, reduced: S.reduced, visible: S.visible }, S.stats); },
        resetStats: function () { S.stats = { frames: 0, drawMs: 0, staticDraws: 0, staticMs: 0, lastDrawMs: 0, lastStaticMs: 0 }; },
        items: function () { return S.items.map(function (it) { return { id: it.id, halo: it.halo, pulse: it.pulse, recovered: it.recovered, shimmer: it.shimmerAt !== null }; }); },
        _state: S,
        _clipSegment: clipSegment,
        _rebuild: rebuild,
    };
})();

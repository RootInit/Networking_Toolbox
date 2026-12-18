// History replay on the Map (and the Diagram's links): a bottom timeline bar that plays the change
// reports back. The network as it was at the replay time T is rebuilt by replay-index.js and the
// timeline is replay-timeline.js; this file draws it.
//
// It draws only through overlays, so leaving replay puts back exactly what was there:
//   - links: map.js and graph.js ask MapReplayView.lineBase(line) for each line's resting style while
//     replay is on (null = leave the line as it is) and restyle their existing polylines and edges;
//     nothing is re-created per frame;
//   - racks: the map's health halos (map-effects.js) read MapReplayView.deviceHealth(ip) and glow in
//     the state at T; only when that layer is off does one generated stylesheet glow the racks here
//     (.dm-dev[data-ip=...]; group bubbles get a class). The live health marks, which describe now,
//     not T, are dimmed either way;
//   - ripples: short-lived markers in a layer of their own, never under prefers-reduced-motion;
//   - the bar, the LIVE / REPLAY badge and the event feed are elements of their own in #center-panel.
// The reports come from changes.js's loader (PsnmChanges.state), never fetched again here.
//
// Every string from a report reaches the page through textContent.

(function () {
    'use strict';

    var isNode = typeof module !== 'undefined' && module.exports;
    var RI = isNode ? require('./replay-index.js') : window.ReplayIndex;
    var RT = isNode ? require('./replay-timeline.js') : window.ReplayTimeline;

    var FEED_SIZE = 6;
    var RIPPLE_MS = 1400;
    var SEV_COLOR = { error: '#e5534b', warning: '#e0a43a', recovery: '#3fb37f', info: '#6b8fb5', change: '#6b7787' };
    var UNKNOWN_LINE = { color: '#6b7787', dashes: [2, 5], kind: 'unscanned' };

    // ---- Pure: what a line and a rack look like at T --------------------------------------------

    // The resting style a drawn line takes at T, or null to leave it as live draws it. line: { pairs:
    // [pairKey], base: its live edgeStyle, info }. TS: topology-style.js.
    function lineOverride(frame, line, TS) {
        if (!frame || !line || !line.pairs || !TS) return null;
        var s = RI.worstLinkState(frame, line.pairs);
        if (!s) return null;
        var live = line.base ? line.base.kind : 'unknown';
        var info = Object.assign({}, line.info || {}, { unscanned: false });
        if (s === 'unknown') return { color: UNKNOWN_LINE.color, width: Math.max(1.2, ((line.base && line.base.width) || 2) * 0.8), dashes: UNKNOWN_LINE.dashes.slice(), kind: UNKNOWN_LINE.kind };
        if (s === live) return null;
        if (s === 'up') {
            if (live !== 'down' && live !== 'blocked' && live !== 'degraded') return null;
            return TS.edgeStyle(Object.assign(info, { state: 'up', errDisabled: false }));
        }
        return TS.edgeStyle(Object.assign(info, { state: s }));
    }

    // Only an IP-like value goes into a selector.
    function safeIp(ip) { return /^[0-9A-Fa-f.:]{3,45}$/.test(String(ip)) ? String(ip) : null; }

    // The stylesheet for the racks at T: errors glow red, warnings amber, an unknown state is greyed.
    // { css, counts: { error, warning, unknown } }. reduced: no pulse. opts.glow === false leaves the
    // red and amber glow out: the map's health halos (map-effects.js) draw the states at T instead, so
    // there is one glow on the map, not two.
    function healthCss(frame, reduced, opts) {
        var glow = !(opts && opts.glow === false);
        var sel = { error: [], warning: [], unknown: [] };
        if (frame) frame.devices.forEach(function (d, ip) {
            var s = safeIp(ip);
            if (s && sel[d.health]) sel[d.health].push('#mapview.replay-on .dm-dev[data-ip="' + s + '"]');
        });
        var css = [];
        var anim = reduced ? '' : 'animation:replay-pulse 1.8s ease-in-out infinite;';
        if (glow && sel.error.length) css.push(sel.error.join(',') + '{box-shadow:0 0 0 2px #e5534b,0 0 14px 5px rgba(229,83,75,.8);' + anim + '}');
        if (glow && sel.warning.length) css.push(sel.warning.join(',') + '{box-shadow:0 0 0 2px #e0a43a,0 0 12px 4px rgba(224,164,58,.65)}');
        if (sel.unknown.length) css.push(sel.unknown.join(',') + '{opacity:.42;filter:grayscale(1);outline:1.5px dashed #8d97a4;outline-offset:1px}');
        return { css: css.join('\n'), counts: { error: sel.error.length, warning: sel.warning.length, unknown: sel.unknown.length } };
    }

    // The feed: the newest events at or before T, newest first: [{ key, time, text, severity, ip, device }].
    function feedItems(index, T, n) {
        if (!index) return [];
        return RI.recentEvents(index, T, n || FEED_SIZE).map(function (e) {
            return { key: e.report + '|' + e.code + '|' + e.ip + '|' + e.port, ms: e.ms, time: RT.clock(e.ms), text: e.text, severity: e.severity, kind: e.kind, ip: e.ip, device: e.device };
        });
    }

    var Pure = { lineOverride: lineOverride, healthCss: healthCss, feedItems: feedItems, safeIp: safeIp, SEV_COLOR: SEV_COLOR };
    if (isNode && typeof document === 'undefined') { module.exports = Pure; return; }

    // ---- DOM ----------------------------------------------------------------------------------

    function el(tag, className, text) {
        var n = document.createElement(tag);
        if (className) n.className = className;
        if (text !== undefined && text !== null) n.textContent = String(text);
        return n;
    }
    function byId(id) { return document.getElementById(id); }
    function reducedMotion() {
        return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    }
    function changesReady() {
        var C = window.PsnmChanges;
        return !!(C && C.state && C.state.available);
    }

    // The loaded snapshots and the drawn topology (app.js globals), and the reports (changes.js).
    function buildIndex() {
        var C = window.PsnmChanges;
        var st = C && C.state ? C.state : { rows: [], reports: {} };
        var entries = (st.rows || []).map(function (r) { return { row: r, report: st.reports[r.name] || null }; });
        var snaps = typeof loadedSnapshots !== 'undefined' && Array.isArray(loadedSnapshots) ? loadedSnapshots : [];
        var topo = typeof globalTopologyData !== 'undefined' && Array.isArray(globalTopologyData) ? globalTopologyData : [];
        return RI.buildIndex({
            entries: entries,
            snapshots: snaps.map(function (s) { return { scanTimestamp: s.scanTimestamp, crawlInfo: s.crawlInfo, topology: s.topology }; }),
            topology: topo,
        });
    }
    function snapshotSig() {
        var snaps = typeof loadedSnapshots !== 'undefined' && Array.isArray(loadedSnapshots) ? loadedSnapshots : [];
        return snaps.length + '|' + (snaps.length ? snaps.map(function (s) { return s.scanTimestamp; }).join(',') : '') + '|'
            + (typeof activeSnapshotIndex !== 'undefined' ? activeSnapshotIndex : '') + '|' + (typeof globalTopologyData !== 'undefined' && globalTopologyData ? globalTopologyData.length : 0);
    }

    var ui = null;
    var rippleLayer = null;
    var styleEl = null;
    var lastCss = null;
    var feedSig = '';
    var bg = { key: '', canvas: null };
    var raf = null, lastFrameAt = 0;
    var refreshTimer = null, sigTimer = null, lastSnapSig = '';

    // ---- Map and Diagram adapters --------------------------------------------------------------

    function centerPanel() { return byId('center-panel'); }
    function mapEl() { return byId('mapview'); }

    function restyleLines() {
        if (window.mapReplayApi && typeof window.mapReplayApi.restyle === 'function') window.mapReplayApi.restyle();
        if (typeof window.diagramRestyleEdges === 'function') window.diagramRestyleEdges();
    }

    // The halo layer draws the replay's states when it is on; this file's glow is the fallback.
    function halosDrawHealth() { return !!(window.MapFx && typeof window.MapFx.drawsReplayHealth === 'function' && window.MapFx.drawsReplayHealth()); }
    function fxReplayChanged() { if (window.MapFx && typeof window.MapFx.replayChanged === 'function') window.MapFx.replayChanged(); }

    function applyBubbles(frame) {
        var glow = !halosDrawHealth();
        var api = window.mapReplayApi;
        if (!api || typeof api.forEachBubble !== 'function') return;
        api.forEachBubble(function (bm, ips) {
            var e = bm.getElement && bm.getElement();
            if (!e) return;
            var worst = null, unknown = 0;
            if (frame) ips.forEach(function (ip) {
                var d = frame.devices.get(String(ip));
                if (!d) return;
                if (d.health === 'unknown') unknown++;
                if (d.health === 'error') worst = 'error';
                else if (d.health === 'warning' && worst !== 'error') worst = 'warning';
            });
            e.classList.toggle('replay-bubble-error', glow && worst === 'error');
            e.classList.toggle('replay-bubble-warning', glow && worst === 'warning');
            e.classList.toggle('replay-bubble-unknown', !!frame && ips.length > 0 && unknown === ips.length);
        });
    }

    var view = {
        apply: function (frame) {
            var m = mapEl();
            if (m) m.classList.add('replay-on');
            var cp = centerPanel();
            if (cp) cp.classList.add('replay-active');
            var h = healthCss(frame, reducedMotion(), { glow: !halosDrawHealth() });
            if (h.css !== lastCss) {
                if (!styleEl) { styleEl = el('style'); styleEl.id = 'replay-health'; document.head.appendChild(styleEl); }
                styleEl.textContent = h.css;
                lastCss = h.css;
            }
            applyBubbles(frame);
            restyleLines();
            fxReplayChanged();
        },
        ripple: function (e) {
            if (typeof activeCenterView !== 'undefined' && activeCenterView !== 'map') return;
            var api = window.mapReplayApi;
            if (!api || !e.ip || typeof GeoMap === 'undefined') return;
            var ll = api.latLngOfIp(e.ip);
            var map = api.map();
            if (!ll || !map) return;
            if (!rippleLayer) rippleLayer = GeoMap.layerGroup([]).addTo(map);
            var cls = e.kind === 'up' ? 'rp-up' : e.kind === 'down' ? 'rp-down' : e.kind === 'warn' ? 'rp-warn' : 'rp-info';
            var mk = GeoMap.marker(ll, { icon: GeoMap.divIcon({ className: 'replay-ripple ' + cls, html: '<span></span><span></span>', iconSize: [0, 0] }), interactive: false, keyboard: false, zIndexOffset: -500 });
            rippleLayer.addLayer(mk);
            setTimeout(function () { if (rippleLayer) rippleLayer.removeLayer(mk); }, RIPPLE_MS);
        },
        update: function (c) { paint(c); },
        clear: function () {
            var m = mapEl();
            if (m) m.classList.remove('replay-on');
            var cp = centerPanel();
            if (cp) cp.classList.remove('replay-active');
            if (styleEl && styleEl.parentNode) styleEl.parentNode.removeChild(styleEl);
            styleEl = null; lastCss = null; feedSig = '';
            if (rippleLayer) { rippleLayer.clearLayers(); if (rippleLayer.remove) rippleLayer.remove(); rippleLayer = null; }
            applyBubbles(null);
            restyleLines();
            fxReplayChanged();
        },
    };

    var ctl = RT.createController({ view: view, build: buildIndex, reducedMotion: reducedMotion });

    // What map.js / graph.js ask while drawing a line, and what a halo layer can ask about a device.
    window.MapReplayView = {
        get active() { return ctl.active; },
        lineBase: function (line) { return ctl.active ? lineOverride(ctl.frame, line, window.TopologyStyle) : null; },
        deviceHealth: function (ip) { var d = ctl.active && ctl.frame ? ctl.frame.devices.get(String(ip)) : null; return d ? d.health : null; },
        // map.js calls this after it regroups the racks (group bubbles are re-created on a zoom).
        afterMapDraw: function () { if (ctl.active) applyBubbles(ctl.frame); },
        // Re-applies the state at T (map-effects.js calls it when the halo layer is switched, so this
        // file's fallback glow comes and goes with it).
        refresh: function () { if (ctl.active) view.apply(ctl.frame); },
    };

    // ---- Playback loop -------------------------------------------------------------------------

    // One loop at a time: raf stays set while a frame runs, so a repaint inside tick() cannot start another.
    function loop(ts) {
        if (!ctl.active || !ctl.playing) { raf = null; return; }
        var dt = lastFrameAt ? Math.max(0, Math.min(250, ts - lastFrameAt)) : 16;
        lastFrameAt = ts;
        ctl.tick(dt);
        raf = ctl.playing ? requestAnimationFrame(loop) : null;
    }
    function ensureLoop() {
        if (ctl.playing && !raf) { lastFrameAt = 0; raf = requestAnimationFrame(loop); }
    }

    // ---- The bar -------------------------------------------------------------------------------

    function button(cls, text, title, onClick) {
        var b = el('button', cls, text);
        b.type = 'button';
        if (title) { b.title = title; b.setAttribute('aria-label', title); }
        b.addEventListener('click', onClick);
        return b;
    }

    function toLocalInput(ms) {
        var d = new Date(ms);
        var p = function (n) { return (n < 10 ? '0' : '') + n; };
        return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + 'T' + p(d.getHours()) + ':' + p(d.getMinutes());
    }

    function build() {
        var cp = centerPanel();
        if (!cp || ui) return;
        ui = {};

        ui.pill = button('replay-pill map-overlay', '', 'Replay the change history on the map', function () { enter('24h'); });
        ui.pill.id = 'replay-pill';
        ui.pill.innerHTML = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2.5a5.5 5.5 0 1 1-5.2 3.7" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><path d="M2.4 2.6v3.6H6" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M8 5v3.2l2.2 1.4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>';
        ui.pill.appendChild(el('span', null, 'Replay'));
        cp.appendChild(ui.pill);

        ui.badge = el('div', 'replay-badge');
        ui.badge.id = 'replay-badge';
        ui.badge.setAttribute('role', 'status');
        ui.badgeText = el('span', 'replay-badge-text', 'LIVE');
        ui.badge.appendChild(el('span', 'replay-badge-dot'));
        ui.badge.appendChild(ui.badgeText);
        ui.badgeExit = button('replay-badge-exit', 'Back to live', 'Leave the replay and show the network as it is now', function () { exit(); });
        ui.badge.appendChild(ui.badgeExit);
        cp.appendChild(ui.badge);

        ui.feed = el('ol', 'replay-feed');
        ui.feed.id = 'replay-feed';
        ui.feed.setAttribute('aria-label', 'Events up to the replay time, newest first');
        cp.appendChild(ui.feed);

        var bar = ui.bar = el('section', 'replay-bar');
        bar.id = 'replay-bar';
        bar.setAttribute('aria-label', 'History replay');
        var row = el('div', 'replay-row');

        var presets = el('div', 'replay-presets');
        presets.setAttribute('role', 'group');
        presets.setAttribute('aria-label', 'Range');
        ui.presetBtns = {};
        [['6h', 'Last 6 h'], ['24h', 'Last 24 h'], ['7d', 'Last 7 d'], ['custom', 'Custom']].forEach(function (p) {
            var b = button('replay-preset', p[1], 'Replay ' + (p[0] === 'custom' ? 'a range you choose' : 'the ' + p[1].toLowerCase()), function () {
                if (p[0] === 'custom') { ui.custom.hidden = !ui.custom.hidden; if (!ui.custom.hidden) { ui.from.value = toLocalInput(ctl.domain.start); ui.to.value = toLocalInput(ctl.domain.end); ui.from.focus(); } return; }
                ui.custom.hidden = true;
                ctl.setRange(p[0]);
            });
            b.setAttribute('data-preset', p[0]);
            ui.presetBtns[p[0]] = b;
            presets.appendChild(b);
        });
        row.appendChild(presets);

        ui.custom = el('div', 'replay-custom');
        ui.custom.hidden = true;
        ui.from = el('input'); ui.from.type = 'datetime-local'; ui.from.setAttribute('aria-label', 'From');
        ui.to = el('input'); ui.to.type = 'datetime-local'; ui.to.setAttribute('aria-label', 'To');
        ui.custom.appendChild(ui.from);
        ui.custom.appendChild(el('span', 'replay-dim', 'to'));
        ui.custom.appendChild(ui.to);
        ui.custom.appendChild(button('replay-apply', 'Apply', 'Replay this range', function () {
            var f = Date.parse(ui.from.value), t = Date.parse(ui.to.value);
            if (!isFinite(f) || !isFinite(t) || f === t) return;
            ctl.setRange('custom', { from: f, to: t });
            ui.custom.hidden = true;
        }));
        row.appendChild(ui.custom);

        var transport = el('div', 'replay-transport');
        ui.prev = button('replay-btn', '\u23EE', 'Previous event (Left arrow)', function () { ctl.step(-1); });
        ui.play = button('replay-btn replay-play', '\u25B6', 'Play (Space)', function () { ctl.toggle(); ensureLoop(); });
        ui.next = button('replay-btn', '\u23ED', 'Next event (Right arrow)', function () { ctl.step(1); });
        transport.appendChild(ui.prev); transport.appendChild(ui.play); transport.appendChild(ui.next);
        var sl = el('label', 'replay-speed');
        sl.appendChild(el('span', 'replay-dim', 'Speed'));
        ui.speed = el('select');
        RT.SPEEDS.forEach(function (s) {
            var o = el('option', null, s + 'x');
            o.value = String(s);
            o.title = RT.speedLabel(s);
            ui.speed.appendChild(o);
        });
        ui.speed.title = 'Replay minutes per second: 1x plays one minute a second, 60x one hour';
        ui.speed.addEventListener('change', function () { ctl.setSpeed(Number(ui.speed.value)); });
        sl.appendChild(ui.speed);
        transport.appendChild(sl);
        row.appendChild(transport);

        var clock = el('div', 'replay-clock');
        ui.clockTime = el('span', 'replay-clock-time', '--:--');
        ui.clockDate = el('span', 'replay-clock-date', '');
        clock.appendChild(ui.clockTime); clock.appendChild(ui.clockDate);
        row.appendChild(clock);

        ui.summary = el('div', 'replay-summary');
        row.appendChild(ui.summary);
        row.appendChild(button('replay-exit', 'Back to live', 'Leave the replay (Esc)', function () { exit(); }));
        bar.appendChild(row);

        var scrub = ui.scrub = el('div', 'replay-scrub');
        scrub.setAttribute('role', 'slider');
        scrub.setAttribute('tabindex', '0');
        scrub.setAttribute('aria-label', 'Replay time');
        ui.canvas = el('canvas', 'replay-canvas');
        scrub.appendChild(ui.canvas);
        bar.appendChild(scrub);
        ui.legend = el('div', 'replay-legend');
        bar.appendChild(ui.legend);
        cp.appendChild(bar);

        var dragging = false;
        function timeAt(ev) {
            var r = ui.canvas.getBoundingClientRect();
            return RT.xToTime(ev.clientX - r.left, ctl.domain, r.width);
        }
        scrub.addEventListener('pointerdown', function (ev) {
            if (ev.button !== undefined && ev.button !== 0) return;
            dragging = true;
            ctl.pause();
            if (scrub.setPointerCapture) scrub.setPointerCapture(ev.pointerId);
            ctl.setTime(timeAt(ev));
            ev.preventDefault();
        });
        scrub.addEventListener('pointermove', function (ev) { if (dragging) ctl.setTime(timeAt(ev)); });
        function stop() { dragging = false; }
        scrub.addEventListener('pointerup', stop);
        scrub.addEventListener('pointercancel', stop);
        scrub.addEventListener('keydown', function (ev) {
            var span = ctl.domain.end - ctl.domain.start;
            var d = { ArrowLeft: -span / 200, ArrowRight: span / 200, PageDown: -span / 20, PageUp: span / 20 }[ev.key];
            if (d) { ctl.pause(); ctl.setTime(ctl.T + d); ev.preventDefault(); ev.stopPropagation(); return; }
            if (ev.key === 'Home') { ctl.setTime(ctl.domain.start); ev.preventDefault(); }
            if (ev.key === 'End') { ctl.setTime(ctl.domain.end); ev.preventDefault(); }
        });
        bar.addEventListener('keydown', function (ev) {
            var tag = ev.target && ev.target.tagName;
            if (tag === 'INPUT' || tag === 'SELECT') return;
            if (ev.key === ' ' && tag !== 'BUTTON') { ctl.toggle(); ensureLoop(); ev.preventDefault(); }
            else if (ev.key === 'ArrowLeft') { ctl.step(-1); ev.preventDefault(); }
            else if (ev.key === 'ArrowRight') { ctl.step(1); ev.preventDefault(); }
            else if (ev.key === 'Escape') { exit(); ev.preventDefault(); }
        });
        if (typeof ResizeObserver === 'function') new ResizeObserver(function () { bg.key = ''; if (ctl.active) drawScrubber(); }).observe(scrub);
        paint(ctl);
    }

    // ---- Painting ------------------------------------------------------------------------------

    function nowMs() { return Date.now(); }

    function drawBackground(w, h, dpr) {
        var key = [ctl.domain.start, ctl.domain.end, w, h, dpr, ctl.index ? ctl.index.events.length : 0, ctl.index ? ctl.index.coverageStart : 0, ctl.index && ctl.index.lastMs].join('|');
        if (bg.key === key && bg.canvas) return bg.canvas;
        var c = bg.canvas || document.createElement('canvas');
        c.width = Math.max(1, Math.round(w * dpr)); c.height = Math.max(1, Math.round(h * dpr));
        var g = c.getContext('2d');
        g.setTransform(dpr, 0, 0, dpr, 0, 0);
        g.clearRect(0, 0, w, h);
        var dom = ctl.domain, idx = ctl.index;
        var axisH = 14, top = 2, base = h - axisH;
        g.fillStyle = '#141a22';
        g.fillRect(0, top, w, base - top);
        // Before complete coverage: hatched, "partial history".
        if (idx && idx.coverageStart > dom.start) {
            var cx = RT.timeToX(Math.min(idx.coverageStart, dom.end), dom, w);
            g.save();
            g.beginPath(); g.rect(0, top, cx, base - top); g.clip();
            g.fillStyle = '#1b2029'; g.fillRect(0, top, cx, base - top);
            g.strokeStyle = 'rgba(141,151,164,0.22)'; g.lineWidth = 1;
            for (var hx = -base; hx < cx + base; hx += 7) { g.beginPath(); g.moveTo(hx, base); g.lineTo(hx + base, top); g.stroke(); }
            g.restore();
        }
        if (idx) {
            // The density sparkline.
            var bins = RT.densityBins(idx.times, dom, Math.max(10, Math.floor(w / 4)));
            var max = Math.max.apply(null, [1].concat(bins));
            var bw = w / bins.length, ph = (base - top) * 0.62;
            g.beginPath(); g.moveTo(0, base);
            bins.forEach(function (n, i) { g.lineTo(i * bw + bw / 2, base - (Math.sqrt(n / max)) * ph); });
            g.lineTo(w, base); g.closePath();
            g.fillStyle = 'rgba(122,184,255,0.16)'; g.fill();
            g.strokeStyle = 'rgba(122,184,255,0.55)'; g.lineWidth = 1; g.stroke();
            // Event ticks, worst per pixel column, along the top.
            RT.ticks(idx.events, dom, w).forEach(function (t) {
                g.fillStyle = SEV_COLOR[t.severity] || SEV_COLOR.info;
                var th = t.severity === 'error' ? 12 : t.severity === 'warning' || t.severity === 'recovery' ? 9 : 6;
                g.fillRect(Math.min(w - 2, Math.max(0, t.x - 1)), top, 2, th);
            });
        }
        // Axis.
        g.fillStyle = '#8d97a4'; g.font = '10px system-ui, sans-serif'; g.textBaseline = 'top';
        RT.axisLabels(dom, Math.max(2, Math.floor(w / 110))).forEach(function (a) {
            var x = RT.timeToX(a.ms, dom, w);
            g.fillRect(x, base, 1, 3);
            var tw = g.measureText(a.text).width;
            g.fillText(a.text, Math.max(0, Math.min(w - tw, x - tw / 2)), base + 3);
        });
        bg.key = key; bg.canvas = c;
        return c;
    }

    function drawScrubber() {
        if (!ui || !ui.canvas) return;
        var w = ui.scrub.clientWidth, h = ui.scrub.clientHeight;
        if (!(w > 0 && h > 0)) return;
        var dpr = window.devicePixelRatio || 1;
        var c = ui.canvas;
        if (c.width !== Math.round(w * dpr) || c.height !== Math.round(h * dpr)) { c.width = Math.round(w * dpr); c.height = Math.round(h * dpr); c.style.width = w + 'px'; c.style.height = h + 'px'; }
        var g = c.getContext('2d');
        g.setTransform(1, 0, 0, 1, 0, 0);
        g.clearRect(0, 0, c.width, c.height);
        g.drawImage(drawBackground(w, h, dpr), 0, 0);
        g.setTransform(dpr, 0, 0, dpr, 0, 0);
        var x = RT.timeToX(ctl.T, ctl.domain, w), base = h - 14;
        g.fillStyle = 'rgba(240,180,60,0.10)';
        g.fillRect(0, 2, x, base - 2);
        g.fillStyle = '#f0b43c';
        g.fillRect(Math.round(x) - 1, 0, 2, base + 2);
        g.beginPath(); g.arc(x, base / 2 + 1, 6, 0, Math.PI * 2); g.fill();
        g.strokeStyle = '#11151b'; g.lineWidth = 2; g.stroke();
        ui.scrub.setAttribute('aria-valuemin', String(ctl.domain.start));
        ui.scrub.setAttribute('aria-valuemax', String(ctl.domain.end));
        ui.scrub.setAttribute('aria-valuenow', String(Math.round(ctl.T)));
        ui.scrub.setAttribute('aria-valuetext', RT.replayTimeText(ctl.T, nowMs()));
    }

    function paintFeed() {
        // Devices hidden from the map (map-hidden.js) are left out of the feed as they are of the map.
        var items = feedItems(ctl.index, ctl.T, FEED_SIZE * 2).filter(function (i) { return !(window.MapHidden && i.ip && window.MapHidden.isHidden(i.ip)); }).slice(0, FEED_SIZE);
        var sig = items.map(function (i) { return i.key; }).join('\n');
        if (sig === feedSig) return;
        feedSig = sig;
        ui.feed.textContent = '';
        items.forEach(function (i, n) {
            var li = el('li', 'replay-feed-item rf-' + i.severity + (n === 0 && ctl.T - i.ms < 20 * RT.MIN ? ' rf-new' : ''));
            var a = el('button', 'replay-feed-btn');
            a.type = 'button';
            a.appendChild(el('span', 'rf-time', i.time));
            a.appendChild(el('span', 'rf-text', i.text));
            a.title = 'Pause and open ' + (i.device || i.ip) + ' in the device panel';
            a.addEventListener('click', function () { openEventDevice(i); });
            li.appendChild(a);
            ui.feed.appendChild(li);
        });
    }

    function openEventDevice(item) {
        ctl.pause();
        if (!item.ip) return;
        if (typeof deviceByIp !== 'undefined' && deviceByIp && typeof deviceByIp.has === 'function' && !deviceByIp.has(String(item.ip))) {
            if (typeof window.showMapStatus === 'function') window.showMapStatus(item.device + ' (' + item.ip + ') is not in the loaded snapshot.');
            return;
        }
        if (typeof window.openRightDrawer === 'function') window.openRightDrawer(String(item.ip));
    }

    function paint(c) {
        if (!ui) return;
        var on = c.active;
        ui.bar.hidden = !on;
        ui.feed.hidden = !on;
        ui.pill.hidden = on;
        ui.pill.disabled = !changesReady();
        ui.pill.title = changesReady() ? 'Replay the change history on the map' : 'Replay needs the change reports, which come from Start-NetworkMapper.ps1 (not available when the viewer is opened from disk).';
        ui.badge.classList.toggle('is-replay', on);
        ui.badgeExit.hidden = !on;
        if (!on) { ui.badgeText.textContent = 'LIVE'; return; }
        var now = nowMs();
        ui.badgeText.textContent = 'REPLAY \u00b7 ' + RT.replayTimeText(c.T, now);
        var d = new Date(c.T);
        ui.clockTime.textContent = RT.clock(c.T) + ':' + (d.getSeconds() < 10 ? '0' : '') + d.getSeconds();
        ui.clockDate.textContent = RT.replayTimeText(c.T, now).replace(/^\d\d:\d\d ?/, '') || '';
        ui.play.textContent = c.playing ? '\u23F8' : '\u25B6';
        ui.play.title = c.playing ? 'Pause (Space)' : 'Play (Space)';
        ui.play.setAttribute('aria-label', ui.play.title);
        ui.play.setAttribute('aria-pressed', String(c.playing));
        if (ui.speed.value !== String(c.speed)) ui.speed.value = String(c.speed);
        Object.keys(ui.presetBtns).forEach(function (k) { ui.presetBtns[k].classList.toggle('active', k === c.preset); ui.presetBtns[k].setAttribute('aria-pressed', String(k === c.preset)); });
        var f = c.frame;
        if (f) {
            var n = { error: 0, warning: 0, unknown: 0 };
            f.devices.forEach(function (x) { if (n.hasOwnProperty(x.health)) n[x.health]++; });
            var parts = [];
            parts.push(n.error + ' with errors');
            if (n.warning) parts.push(n.warning + ' with warnings');
            if (n.unknown) parts.push(n.unknown + ' unknown');
            ui.summary.textContent = parts.join(', ');
            ui.summary.title = 'Devices at the replay time: red glow = errors (not answering, an uplink down, a port error-disabled, a member missing, a major alarm), amber = warnings, grey = state not known from the reports.';
        }
        var idx = c.index;
        var partial = idx && idx.coverageStart > c.T;
        ui.legend.textContent = (idx ? idx.events.length + ' events in ' + ((window.PsnmChanges && window.PsnmChanges.state.rows.length) || 0) + ' change reports. ' : '')
            + (partial ? 'Before ' + RT.replayTimeText(idx.coverageStart, now) + ' the history is partial (older reports were pruned or are not loaded): what the reports cannot tell is shown grey, as unknown. ' : '')
            + 'Health marks on the racks show the live state and are dimmed while replaying.';
        ui.legend.classList.toggle('is-partial', !!partial);
        ui.legend.title = ui.legend.textContent;
        drawScrubber();
        paintFeed();
        ensureLoop();
    }

    // ---- Entering and leaving -----------------------------------------------------------------

    function enter(preset) {
        if (!changesReady()) return;
        build();
        ctl.enter(preset || '24h');
        lastSnapSig = snapshotSig();
        if (!sigTimer) sigTimer = setInterval(function () {
            if (!ctl.active) return;
            var s = snapshotSig();
            if (s !== lastSnapSig) { lastSnapSig = s; scheduleRefresh(); }
        }, 2000);
        if (ui && ui.play) ui.play.focus();
    }
    function exit() {
        ctl.exit();
        if (raf) { cancelAnimationFrame(raf); raf = null; }
        if (sigTimer) { clearInterval(sigTimer); sigTimer = null; }
        if (ui && ui.pill && !ui.pill.hidden) ui.pill.focus();
    }
    function scheduleRefresh() {
        if (!ctl.active || refreshTimer) return;
        refreshTimer = setTimeout(function () { refreshTimer = null; ctl.refresh(); }, 400);
    }

    function init() {
        build();
        if (window.PsnmChanges && typeof window.PsnmChanges.onUpdate === 'function') {
            window.PsnmChanges.onUpdate(function () { if (ctl.active) scheduleRefresh(); else paint(ctl); });
        }
        // The badge and the pill follow the change reports becoming available.
        setTimeout(function () { paint(ctl); }, 1500);
    }

    window.PsnmReplay = Object.assign({}, Pure, { controller: ctl, enter: enter, exit: exit, refresh: scheduleRefresh, buildIndex: buildIndex });

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})();

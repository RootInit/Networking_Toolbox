// History replay, the timeline: the range presets, the scrubber's time <-> pixel mapping, the playback
// speed, the event ticks and the density sparkline, and the controller that moves the replay time and
// tells a view what to draw. Pure (the view is injected), so it runs under Node in the test suite;
// replay.js is the DOM half.

(function () {
    'use strict';

    var isNode = typeof module !== 'undefined' && module.exports;
    var RI = isNode ? require('./replay-index.js') : (typeof window !== 'undefined' ? window.ReplayIndex : null);

    var MIN = 60000, HOUR = 60 * MIN, DAY = 24 * HOUR;
    // Replay minutes per real second: 1x is one minute a second, the fastest one hour a second.
    var SPEEDS = [1, 2, 5, 15, 30, 60];
    var PRESETS = { '6h': 6 * HOUR, '24h': DAY, '7d': 7 * DAY };
    var MAX_RIPPLES_PER_STEP = 12;
    var SEV_RANK = { error: 4, warning: 3, recovery: 2, info: 1, change: 0 };
    var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    var DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

    function clamp(v, lo, hi) { return v < lo ? lo : v > hi ? hi : v; }
    function pad2(n) { return (n < 10 ? '0' : '') + n; }

    // { start, end } for a preset ending now, or a custom range (from/to in ms, either order).
    function domainFor(preset, nowMs, custom) {
        if (preset === 'custom' && custom && isFinite(custom.from) && isFinite(custom.to) && custom.from !== custom.to) {
            return { start: Math.min(custom.from, custom.to), end: Math.max(custom.from, custom.to) };
        }
        var span = PRESETS[preset] || PRESETS['24h'];
        return { start: nowMs - span, end: nowMs };
    }

    // The scrubber: the domain over [0, width] pixels, clamped at both ends.
    function timeToX(ms, dom, width) {
        var span = dom.end - dom.start;
        if (!(span > 0) || !(width > 0)) return 0;
        return clamp((ms - dom.start) / span, 0, 1) * width;
    }
    function xToTime(x, dom, width) {
        if (!(width > 0)) return dom.start;
        return dom.start + clamp(x / width, 0, 1) * (dom.end - dom.start);
    }

    // The replay time after dtMs of real time at `speed` replay minutes per second.
    function advance(T, dtMs, speed) { return T + (Math.max(0, dtMs) / 1000) * (speed || 1) * MIN; }
    // The real seconds a domain takes to play at a speed (for the bar's hint).
    function playSeconds(dom, speed) { return (dom.end - dom.start) / ((speed || 1) * MIN); }
    function nextSpeed(speed, dir) {
        var i = SPEEDS.indexOf(speed);
        if (i === -1) i = 0;
        return SPEEDS[clamp(i + (dir < 0 ? -1 : 1), 0, SPEEDS.length - 1)];
    }
    function speedLabel(speed) { return speed + 'x (' + (speed === 60 ? '1 h' : speed + ' min') + ' per second)'; }

    // Event counts per bin across the domain (the sparkline). times: sorted ms.
    function densityBins(times, dom, bins) {
        var n = Math.max(1, bins | 0);
        var out = new Array(n);
        for (var i = 0; i < n; i++) out[i] = 0;
        var span = dom.end - dom.start;
        if (!(span > 0)) return out;
        for (var j = 0; j < times.length; j++) {
            var t = times[j];
            if (t < dom.start || t > dom.end) continue;
            out[Math.min(n - 1, Math.floor((t - dom.start) / span * n))]++;
        }
        return out;
    }

    // One tick per pixel column at most, coloured by the worst event in it: [{ x, severity, count, ms }].
    function ticks(events, dom, width) {
        var cols = new Map();
        for (var i = 0; i < events.length; i++) {
            var e = events[i];
            if (e.ms < dom.start || e.ms > dom.end) continue;
            var x = Math.round(timeToX(e.ms, dom, width));
            var c = cols.get(x);
            if (!c) cols.set(x, { x: x, severity: e.severity, count: 1, ms: e.ms });
            else { c.count++; if ((SEV_RANK[e.severity] || 0) > (SEV_RANK[c.severity] || 0)) { c.severity = e.severity; c.ms = e.ms; } }
        }
        return Array.from(cols.values()).sort(function (a, b) { return a.x - b.x; });
    }

    function startOfDay(ms) { var d = new Date(ms); d.setHours(0, 0, 0, 0); return d.getTime(); }
    function clock(ms) { var d = new Date(ms); return pad2(d.getHours()) + ':' + pad2(d.getMinutes()); }
    // "14:05 today", "14:05 yesterday", "Mon 14 Dec 14:05".
    function replayTimeText(ms, nowMs) {
        var days = Math.round((startOfDay(nowMs) - startOfDay(ms)) / DAY);
        if (days === 0) return clock(ms) + ' today';
        if (days === 1) return clock(ms) + ' yesterday';
        var d = new Date(ms);
        return DAYS[d.getDay()] + ' ' + d.getDate() + ' ' + MONTHS[d.getMonth()] + ' ' + clock(ms);
    }
    // The scrubber's axis labels: about `count` round times across the domain.
    function axisLabels(dom, count) {
        var span = dom.end - dom.start;
        if (!(span > 0)) return [];
        var steps = [15 * MIN, 30 * MIN, HOUR, 2 * HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY, 2 * DAY];
        var want = span / Math.max(1, count || 6);
        var step = steps.filter(function (s) { return s >= want; })[0] || 2 * DAY;
        var first = Math.ceil(dom.start / step) * step;
        if (step >= DAY) first = startOfDay(dom.start + DAY);
        var out = [];
        for (var t = first; t <= dom.end && out.length < 50; t += step) {
            var d = new Date(t);
            out.push({ ms: t, text: step >= DAY || (d.getHours() === 0 && d.getMinutes() === 0) ? DAYS[d.getDay()] + ' ' + d.getDate() : clock(t) });
        }
        return out;
    }

    // ---- The controller -------------------------------------------------------------------------
    //
    // view: {
    //   apply(frame, ctl)      draw the network as at frame.T (only called when the state changed)
    //   ripple(event)          one brief ripple at the event's device (never under reduced motion)
    //   update(ctl)            repaint the bar, the badge and the feed (every time change)
    //   clear()                remove everything replay drew: the live view comes back as it was
    // }
    // opts: { view, now: () => ms, reducedMotion: () => bool, build: () => index }
    function createController(opts) {
        var o = opts || {};
        var view = o.view || {};
        var now = o.now || function () { return Date.now(); };
        var ctl = {
            active: false, playing: false, T: 0, speed: 1, preset: '24h', custom: null,
            domain: { start: 0, end: 0 }, index: null, frame: null, seg: null, follow: false,
        };

        function reduced() { return !!(o.reducedMotion && o.reducedMotion()); }

        function render(force) {
            if (!ctl.index) return;
            var seg = RI.segmentOf(ctl.index, ctl.T);
            if (force || seg !== ctl.seg || !ctl.frame) {
                ctl.seg = seg;
                ctl.frame = RI.frameAt(ctl.index, ctl.T);
                if (view.apply) view.apply(ctl.frame, ctl);
            } else {
                ctl.frame.T = ctl.T;
            }
        }
        function rippleEvents(list) {
            if (reduced() || !view.ripple) return;
            // At a high speed one step can cross many events: the newest few ripple, the rest only change state.
            list.slice(-MAX_RIPPLES_PER_STEP).forEach(function (e) { view.ripple(e); });
        }

        ctl.enter = function (preset, custom) {
            ctl.index = o.build ? o.build() : ctl.index;
            ctl.active = true;
            ctl.playing = false;
            ctl.setRange(preset || ctl.preset, custom, { start: true });
            return ctl;
        };
        // A new range keeps the replay time when it falls inside it; otherwise it starts at the range start.
        ctl.setRange = function (preset, custom, opt) {
            ctl.preset = preset;
            ctl.custom = custom || null;
            ctl.domain = domainFor(preset, now(), custom);
            var keep = !(opt && opt.start) && ctl.T >= ctl.domain.start && ctl.T <= ctl.domain.end;
            ctl.T = keep ? ctl.T : ctl.domain.start;
            ctl.follow = false;
            render(true);
            if (view.update) view.update(ctl);
        };
        ctl.setTime = function (T, opt) {
            if (!ctl.active) return;
            var from = ctl.T;
            ctl.T = clamp(T, ctl.domain.start, ctl.domain.end);
            ctl.follow = ctl.T >= ctl.domain.end;
            render(false);
            if (opt && opt.ripples && ctl.index) rippleEvents(RI.eventsBetween(ctl.index, from, ctl.T));
            if (view.update) view.update(ctl);
        };
        ctl.play = function () {
            if (!ctl.active) return;
            if (ctl.T >= ctl.domain.end) ctl.setTime(ctl.domain.start);
            ctl.playing = true;
            if (view.update) view.update(ctl);
        };
        ctl.pause = function () { ctl.playing = false; if (view.update) view.update(ctl); };
        ctl.toggle = function () { if (ctl.playing) ctl.pause(); else ctl.play(); };
        ctl.setSpeed = function (s) { if (SPEEDS.indexOf(s) !== -1) ctl.speed = s; if (view.update) view.update(ctl); };
        // dtMs of real time has passed (an animation frame).
        ctl.tick = function (dtMs) {
            if (!ctl.active || !ctl.playing) return;
            var T = advance(ctl.T, dtMs, ctl.speed);
            if (T >= ctl.domain.end) { T = ctl.domain.end; ctl.playing = false; }
            ctl.setTime(T, { ripples: true });
        };
        // To the next (dir > 0) or previous event; it ripples where it lands.
        ctl.step = function (dir) {
            if (!ctl.active || !ctl.index) return null;
            ctl.playing = false;
            var ms = dir < 0 ? RI.prevEventMs(ctl.index, ctl.T) : RI.nextEventMs(ctl.index, ctl.T);
            if (ms === null || ms < ctl.domain.start || ms > ctl.domain.end) { if (view.update) view.update(ctl); return null; }
            ctl.setTime(ms);
            rippleEvents(RI.eventsBetween(ctl.index, ms - 1, ms));
            return ms;
        };
        // New reports or a new snapshot arrived: the index is rebuilt and the timeline grows, but the
        // replay time, the playback and the range start stay where they are (nothing jumps). A range
        // that ends now is stretched to the new now.
        ctl.refresh = function () {
            if (!ctl.active) return;
            ctl.index = o.build ? o.build() : ctl.index;
            if (ctl.preset !== 'custom') {
                var end = Math.max(ctl.domain.end, now(), ctl.index && ctl.index.lastMs !== null ? ctl.index.lastMs : 0);
                ctl.domain = { start: ctl.domain.start, end: end };
            }
            render(true);
            if (view.update) view.update(ctl);
        };
        ctl.exit = function () {
            if (!ctl.active) return;
            ctl.active = false;
            ctl.playing = false;
            ctl.frame = null;
            ctl.seg = null;
            ctl.index = null;
            if (view.clear) view.clear();
            if (view.update) view.update(ctl);
        };
        return ctl;
    }

    var api = {
        SPEEDS: SPEEDS, PRESETS: PRESETS, MAX_RIPPLES_PER_STEP: MAX_RIPPLES_PER_STEP, MIN: MIN, HOUR: HOUR, DAY: DAY,
        domainFor: domainFor, timeToX: timeToX, xToTime: xToTime, advance: advance, playSeconds: playSeconds,
        nextSpeed: nextSpeed, speedLabel: speedLabel, densityBins: densityBins, ticks: ticks,
        replayTimeText: replayTimeText, clock: clock, axisLabels: axisLabels, createController: createController,
    };
    if (isNode) module.exports = api;
    else if (typeof window !== 'undefined') window.ReplayTimeline = api;
})();

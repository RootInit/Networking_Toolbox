// Blast radius on screen: the "What if this fails?" menus (device drawer, the Diagram's link popup,
// right-click on the Diagram and the Map, search results), the summary card, the highlight on both
// views, the Analysis tab's single-points-of-failure report and the Map's redundancy badges.
// The arithmetic is blast-radius.js; this file only reads globals the viewer already has and draws.
//
// Hooks it relies on, each one line in its host file: graph.js calls attachDiagram(network) when the
// network is made, diagramNodeAlpha(id) for node dimming and diagramEdgeFocus(from, to) for edges;
// map.js calls attachMap(map) once the map (geo-map.js) exists; app.js fires 'psnm:snapshot-activated'.
// Everything else (marker classes, the overlay pane, context menus) is applied from here.
//
// Every device-supplied string reaches the page through textContent.

(function () {
    if (typeof window === 'undefined' || typeof document === 'undefined') return;
    var BR = window.BlastRadius;

    var state = {
        model: null, modelKey: null,
        active: null,            // the result on screen
        activeSpec: null,
        sets: null,              // { failed: Set, cut: Set, affected: Set, rerouted: Set, failedPairs: Set, takeoverPairs: Set }
        report: null, reportModel: null, reportRunning: null, reportProgress: 0,
        menu: null, menuReturnFocus: null,
        map: null, mapPane: null, mapOverlay: null, mapObserver: null, mapDecorateFrame: null,
        network: null,
    };

    function reducedMotion() {
        return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    }
    function el(tag, cls, text) {
        var n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text !== undefined && text !== null) n.textContent = String(text);
        return n;
    }
    function pairKey(a, b) { a = String(a); b = String(b); return a < b ? a + '|' + b : b + '|' + a; }
    function topology() { try { return globalTopologyData || []; } catch (e) { return []; } }

    // ---- styles (injected, so index.html stays the other modules' to edit) ----
    function ensureStyles() {
        if (document.getElementById('blast-styles')) return;
        var css = [
            '.br-card{position:absolute;z-index:1100;top:50px;left:14px;width:min(420px,calc(100% - 28px));max-height:min(72%, calc(100% - 70px));display:flex;flex-direction:column;',
            'background:#161b22;color:#dfe5ee;border:1px solid #343c49;border-left:4px solid #e5533d;border-radius:10px;box-shadow:0 10px 30px rgba(0,0,0,.6);font-size:13px;line-height:1.45}',
            '.br-card.br-ok{border-left-color:#3fb37f}',
            '.br-card:focus{outline:none}.br-card:focus-visible{outline:2px solid #2B7CE9;outline-offset:2px}',
            '.br-card header{display:flex;align-items:flex-start;gap:8px;padding:12px 12px 6px 14px}',
            '.br-card h2{flex:1;margin:0;font-size:14px;color:#fff;letter-spacing:.01em}',
            '.br-card h2 .br-kicker{display:block;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;color:#f0a35e;margin-bottom:2px}',
            '.br-card.br-ok h2 .br-kicker{color:#6fcf97}',
            '.br-card button{width:auto;margin:0;font-size:12px}',
            '.br-close{background:none!important;border:none!important;color:#9aa6b6!important;font-size:18px!important;line-height:18px;padding:2px 6px!important;border-radius:6px}',
            '.br-close:hover,.br-close:focus-visible{background:#262d38!important;color:#fff!important}',
            '.br-summary{margin:0 14px 8px;color:#e9edf3}',
            '.br-chips{display:flex;flex-wrap:wrap;gap:6px;padding:0 14px 8px}',
            '.br-chip{display:flex;flex-direction:column;min-width:64px;padding:5px 9px;border-radius:8px;background:#151a21;border:1px solid #2a313c}',
            '.br-chip b{font-size:18px;line-height:1.1;color:#fff;font-variant-numeric:tabular-nums}',
            '.br-chip span{font-size:10px;text-transform:uppercase;letter-spacing:.06em;color:#9aa6b6}',
            '.br-chip.br-hot b{color:#ff8a73}',
            '.br-note{margin:0 14px 8px;font-size:11.5px;color:#9aa6b6}',
            '.br-scroll{overflow-y:auto;min-height:0;padding:0 8px 10px;scrollbar-width:thin;scrollbar-color:#3a4351 transparent}',
            '.br-sec{margin:6px 6px 0}',
            '.br-sec h3{margin:6px 0 4px;font-size:10.5px;text-transform:uppercase;letter-spacing:.07em;color:#7f8b9b}',
            '.br-list{list-style:none;margin:0;padding:0}',
            '.br-list li{margin:0}',
            '.br-list button{display:flex;width:100%!important;align-items:center;gap:8px;text-align:left;padding:5px 8px!important;background:transparent!important;color:#dfe5ee!important;border:1px solid transparent!important;border-radius:6px;font-weight:500}',
            '.br-list button:hover,.br-list button:focus-visible{background:#232a35!important;border-color:#3a4351!important}',
            '.br-dot{width:9px;height:9px;border-radius:50%;flex:none;background:#f0a35e}',
            '.br-dot.br-failed{background:#e5533d;box-shadow:0 0 0 2px rgba(229,83,61,.35)}',
            '.br-dot.br-cut{background:#ff6b4a}',
            '.br-dot.br-vlan,.br-dot.br-member{background:#f0a35e}',
            '.br-dot.br-rerouted{background:#4ea3ff}',
            '.br-list .br-name{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
            '.br-list .br-meta{font-size:11px;color:#9aa6b6;font-variant-numeric:tabular-nums;white-space:nowrap}',
            '.br-plain{padding:3px 8px;color:#c9d2de;font-size:12px}',
            '.br-actions{display:flex;gap:6px;padding:8px 14px 12px;border-top:1px solid #2a313c}',
            '.br-actions button{background:#1f2630!important;color:#dfe5ee!important;border:1px solid #343c49!important;padding:5px 10px!important;border-radius:6px}',
            '.br-actions button:hover,.br-actions button:focus-visible{background:#2a3340!important}',
            // context menu
            '.br-menu{position:fixed;z-index:20000;min-width:230px;max-width:340px;padding:6px;background:rgba(22,27,34,.98);border:1px solid #343c49;border-radius:9px;box-shadow:0 10px 28px rgba(0,0,0,.6);color:#dfe5ee;font-size:13px}',
            '.br-menu .br-menu-title{padding:4px 8px 6px;font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:#f0a35e;border-bottom:1px solid #2a313c;margin-bottom:4px}',
            '.br-menu .br-menu-sub{padding:0 8px 6px;font-size:11.5px;color:#9aa6b6}',
            '.br-menu button{display:block;width:100%;margin:0;text-align:left;padding:6px 9px;background:transparent;color:#dfe5ee;border:0;border-radius:6px;font-size:13px;font-weight:500;cursor:pointer}',
            '.br-menu button:hover,.br-menu button:focus{background:#2B7CE9;color:#fff;outline:none}',
            // the map
            '.gm-map.br-active .gm-marker:not(.br-hit){opacity:.22;filter:saturate(.3);transition:opacity .2s}',
            '.gm-marker.br-hit .dm{filter:drop-shadow(0 0 6px rgba(240,163,94,.95)) drop-shadow(0 0 2px rgba(240,163,94,1))}',
            '.gm-marker.br-red .dm{filter:drop-shadow(0 0 7px rgba(255,90,60,1)) drop-shadow(0 0 2px rgba(255,90,60,1))}',
            '.gm-marker.br-blue .dm{filter:drop-shadow(0 0 5px rgba(78,163,255,.9))}',
            '@media (prefers-reduced-motion: no-preference){.gm-marker.br-red .dm{animation:brPulse 1.6s ease-in-out infinite}}',
            '@keyframes brPulse{50%{filter:drop-shadow(0 0 12px rgba(255,90,60,1)) drop-shadow(0 0 3px rgba(255,90,60,1))}}',
            '.br-x{pointer-events:none}',
            '.br-badge{position:absolute;top:-9px;right:-8px;z-index:3;padding:1px 5px;border-radius:8px;font:700 9.5px/1.3 "Segoe UI",Tahoma,sans-serif;letter-spacing:.02em;white-space:nowrap;',
            'border:1px solid rgba(0,0,0,.5);box-shadow:0 1px 3px rgba(0,0,0,.5);pointer-events:auto}',
            '.br-badge.br-single{background:#e5533d;color:#fff}',
            '.br-badge.br-link{background:#f0a35e;color:#1b1206}',
            '.br-badge.br-dual{background:#3fb37f;color:#04140c}',
            // the report
            '.br-report{padding:4px 2px}',
            '.br-report-head{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-bottom:10px}',
            '.br-report-head p{margin:0;flex:1;min-width:240px;color:var(--text-muted);font-size:.85rem}',
            '.br-progress{height:6px;border-radius:3px;background:var(--subtle-bg);overflow:hidden;margin:6px 0 12px}',
            '.br-progress > div{height:100%;background:#f0a35e;width:0}',
            '.br-table{width:100%;border-collapse:collapse;font-size:.82rem}',
            '.br-table th{text-align:left;font-size:.72rem;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);padding:6px 8px;border-bottom:1px solid var(--border)}',
            '.br-table td{padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}',
            '.br-table th,.br-table td.num,.br-table td:last-child{white-space:nowrap}',
            '.br-weak{font-size:.74rem;color:var(--text-muted);overflow-wrap:anywhere}',
            '.br-table td.num{text-align:right;font-variant-numeric:tabular-nums}',
            '.br-table tr:hover td{background:var(--hover-accent-bg)}',
            '.br-table button{width:auto;margin:0;padding:3px 9px;font-size:.75rem}',
            '.br-pill{display:inline-block;padding:1px 7px;border-radius:9px;font-size:.72rem;font-weight:700}',
            '.br-pill.br-single{background:#e5533d;color:#fff}.br-pill.br-link{background:#f0a35e;color:#1b1206}.br-pill.br-dual{background:#3fb37f;color:#04140c}',
            '.br-kind{font-size:.7rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:.05em}',
            '.br-grid2{display:grid;grid-template-columns:minmax(0,3fr) minmax(0,2fr);gap:18px}',
            '@media (max-width:1100px){.br-grid2{grid-template-columns:minmax(0,1fr)}}',
            '.br-report h3{margin:4px 0 8px;font-size:.95rem;color:var(--heading)}',
        ].join('\n');
        var style = document.createElement('style');
        style.id = 'blast-styles';
        style.textContent = css;
        document.head.appendChild(style);
    }

    // ---- the model ----
    function modelOptions() {
        var settings = {};
        try { settings = typeof window.loadSettings === 'function' ? window.loadSettings() : {}; } catch (e) { settings = {}; }
        var raw = {};
        try { raw = typeof window.getLoadedSettings === 'function' ? (window.getLoadedSettings() || {}) : {}; } catch (e) { raw = {}; }
        var entries = [];
        try { entries = typeof mapConfigEntries !== 'undefined' ? mapConfigEntries : []; } catch (e) { entries = []; }
        var central = null;
        try {
            var topo = topology();
            var ids = topo.map(function (d) { return String(d.DeviceIP); });
            central = window.GraphLayout.computeGraphRoot(ids, window.TopologyGraph.computeNeighborEdges(topo));
        } catch (e) { central = null; }
        return {
            allowedScopes: settings.allowedScopes || null,
            seedIp: raw.schedule && raw.schedule.startIp ? String(raw.schedule.startIp) : null,
            centralIp: central,
            vendorOf: typeof window.lookupVendor === 'function' ? window.lookupVendor : null,
            locationOf: function (device) {
                var loc = null;
                try { loc = window.ConfigResolve.resolveDeviceLocation(device, entries); } catch (e) { loc = null; }
                if (!loc) return null;
                var b = loc.building ? String(loc.building).trim() : '';
                var r = loc.room ? String(loc.room).trim() : '';
                var closet = r ? (b + '/' + r) : (Number.isFinite(loc.lat) && Number.isFinite(loc.lng) ? 'pin:' + loc.lat + ',' + loc.lng : null);
                var label = r ? (b ? b + ' ' + r : r) : (b ? b + ' (pinned closet)' : 'Pinned closet');
                return { building: b || null, closet: closet, closetLabel: label };
            },
        };
    }
    function getModel() {
        var topo = topology();
        if (!topo.length || !BR) return null;
        var cfgVersion = '';
        try { cfgVersion = String(window.getConfigVersion ? window.getConfigVersion() : '') + '|' + (typeof mapConfigEntries !== 'undefined' ? mapConfigEntries.length : 0); } catch (e) { cfgVersion = ''; }
        if (state.model && state.modelTopo === topo && state.modelKey === cfgVersion) return state.model;
        state.model = BR.buildModel(topo, modelOptions());
        state.modelTopo = topo;
        state.modelKey = cfgVersion;
        return state.model;
    }

    // ---- running one ----
    function run(spec) {
        var model = getModel();
        if (!model) return null;
        var result = BR.analyze(model, spec);
        if (result.error) { if (window.setStatus) window.setStatus(result.error, 'red'); return null; }
        state.active = result;
        state.activeSpec = spec;
        var h = result.highlight;
        var pairs = function (list) { var s = new Set(); list.forEach(function (p) { s.add(pairKey(p[0], p[1])); }); return s; };
        state.sets = {
            failed: new Set(h.failedIps), cut: new Set(h.cutIps), affected: new Set(h.affectedIps),
            rerouted: new Set(h.reroutedIps), failedPairs: pairs(h.failedPairs), takeoverPairs: pairs(h.takeoverPairs),
            failedWhole: result.failure.kind === 'device' || (result.failure.kind === 'member' && !result.failure.partial),
        };
        renderCard(result);
        refreshViews();
        return result;
    }

    function clear() {
        state.active = null; state.activeSpec = null; state.sets = null;
        var card = document.getElementById('br-card');
        if (card) card.remove();
        refreshViews();
    }

    function refreshViews() {
        // Diagram: nodes dim through diagramNodeAlpha, edges through diagramEdgeFocus.
        try {
            if (typeof window.applyDiagramLayers === 'function') window.applyDiagramLayers({ changed: ['ov.focus'] });
            if (state.network) state.network.redraw();
        } catch (e) { /* the diagram may not exist yet */ }
        drawMapOverlay();
        decorateMap();
    }

    // ---- the summary card ----
    function chip(value, label, hot) {
        var c = el('div', 'br-chip' + (hot ? ' br-hot' : ''));
        c.appendChild(el('b', null, value));
        c.appendChild(el('span', null, label));
        return c;
    }
    var REASON_TEXT = { failed: 'fails', 'cut-off': 'cut off', vlan: 'VLANs isolated', member: 'member ports lost' };

    function renderCard(r) {
        ensureStyles();
        var host = document.getElementById('center-panel');
        if (!host) return;
        var old = document.getElementById('br-card');
        var hadFocus = old && old.contains(document.activeElement);
        if (old) old.remove();
        var card = el('section', 'br-card' + (r.outage ? '' : ' br-ok'));
        card.id = 'br-card';
        card.setAttribute('role', 'region');
        card.setAttribute('aria-label', 'Blast radius');
        card.tabIndex = -1;
        var head = el('header');
        var h2 = el('h2');
        h2.appendChild(el('span', 'br-kicker', r.outage ? 'Blast radius - what if this fails?' : 'Blast radius - redundant'));
        h2.appendChild(document.createTextNode(r.failure.label));
        head.appendChild(h2);
        var close = el('button', 'br-close', '×');
        close.type = 'button';
        close.setAttribute('aria-label', 'Close the blast radius');
        close.title = 'Close (Esc)';
        close.addEventListener('click', clear);
        head.appendChild(close);
        card.appendChild(head);

        var summary = el('p', 'br-summary', r.summary);
        summary.setAttribute('role', 'status');
        card.appendChild(summary);

        if (r.outage) {
            var chips = el('div', 'br-chips');
            chips.appendChild(chip(r.closets.length, r.closets.length === 1 ? 'closet' : 'closets'));
            chips.appendChild(chip(r.switchCount, r.switchCount === 1 ? 'switch' : 'switches', r.switchCount > 1));
            chips.appendChild(chip(r.clients, 'clients', r.clients > 0));
            chips.appendChild(chip(r.poe.total, 'PoE devices'));
            if (r.vlans.length) chips.appendChild(chip(r.vlans.map(function (v) { return v.tag; }).join(', '), r.vlans.some(function (v) { return v.whole; }) ? 'VLANs isolated' : 'VLANs cut'));
            card.appendChild(chips);
        }
        if (r.core) {
            var how = 'Core: ' + r.core.name + ' - ' + r.core.detail + '.';
            if (r.coreFailed && r.backupCore) how += ' It is the element failing here, so ' + r.backupCore.name + ' is treated as the surviving core.';
            card.appendChild(el('p', 'br-note', how));
        }

        var scroll = el('div', 'br-scroll');
        if (r.switches.length) {
            var sec = el('div', 'br-sec');
            sec.appendChild(el('h3', null, 'Affected switches (' + r.switches.length + ')'));
            var ul = el('ul', 'br-list');
            r.switches.forEach(function (s) {
                var li = el('li');
                var b = el('button');
                b.type = 'button';
                b.appendChild(el('span', 'br-dot br-' + (s.reason === 'cut-off' ? 'cut' : s.reason)));
                b.appendChild(el('span', 'br-name', s.name));
                var meta = REASON_TEXT[s.reason] + ' - ' + s.clients + ' client' + (s.clients === 1 ? '' : 's') + (s.poe ? ', ' + s.poe + ' PoE' : '');
                b.appendChild(el('span', 'br-meta', meta));
                b.title = 'Show ' + s.name + (s.closetLabel ? ' (' + s.closetLabel + ')' : '');
                b.addEventListener('click', function () { focusDevice(s.ip); });
                li.appendChild(b);
                ul.appendChild(li);
            });
            sec.appendChild(ul);
            scroll.appendChild(sec);
        }
        var plainSection = function (title, items) {
            if (!items.length) return;
            var s = el('div', 'br-sec');
            s.appendChild(el('h3', null, title));
            items.forEach(function (t) { s.appendChild(el('div', 'br-plain', t)); });
            scroll.appendChild(s);
        };
        plainSection('Closets', r.closets.map(function (c) { return c.label + ' - ' + c.switches + ' switch' + (c.switches === 1 ? '' : 'es'); }));
        plainSection('Buildings', r.buildings.map(function (c) { return c.label + ' - ' + c.switches + ' switch' + (c.switches === 1 ? '' : 'es'); }));
        if (r.poe.total) {
            plainSection('PoE devices', [BR.poeText(r.poe) + ' lose connectivity' + (r.poeUnpowered.total ? '; ' + BR.poeText(r.poeUnpowered) + ' lose power' : '') + '.']);
        }
        plainSection('VLANs', r.vlans.map(function (v) {
            return 'VLAN ' + v.tag + (v.name ? ' (' + v.name + ')' : '') + ': ' + (v.whole ? 'isolated' : 'cut off on ' + v.lost + ' of ' + v.holders + ' switches')
                + (v.vlanOnlyClients ? ' - ' + v.vlanOnlyClients + ' clients on switches that stay up' : '');
        }));
        plainSection('Standby links that take over', r.takeover.map(function (t) { return t.label + ' (STP unblocks it)'; }));
        plainSection('Links that lose capacity', r.degraded.map(function (d) { return d.label + ': ' + d.before + ' -> ' + d.after + ' live members'; }));
        if (r.rerouted.length) {
            var rs = el('div', 'br-sec');
            rs.appendChild(el('h3', null, 'Rerouted, still connected (' + r.rerouted.length + ')'));
            var rl = el('ul', 'br-list');
            r.rerouted.slice(0, 50).forEach(function (s) {
                var li = el('li');
                var b = el('button');
                b.type = 'button';
                b.appendChild(el('span', 'br-dot br-rerouted'));
                b.appendChild(el('span', 'br-name', s.name));
                b.addEventListener('click', function () { focusDevice(s.ip); });
                li.appendChild(b);
                rl.appendChild(li);
            });
            rs.appendChild(rl);
            scroll.appendChild(rs);
        }
        card.appendChild(scroll);

        var actions = el('div', 'br-actions');
        var copy = el('button', null, 'Copy summary');
        copy.type = 'button';
        copy.addEventListener('click', function () {
            var text = r.summary + (r.switches.length ? '\nAffected switches: ' + r.switches.map(function (s) { return s.name; }).join(', ') : '');
            try { navigator.clipboard.writeText(text); copy.textContent = 'Copied'; } catch (e) { copy.textContent = 'Copy failed'; }
            setTimeout(function () { copy.textContent = 'Copy summary'; }, 1500);
        });
        actions.appendChild(copy);
        var zoom = el('button', null, 'Zoom to affected');
        zoom.type = 'button';
        zoom.addEventListener('click', zoomToAffected);
        actions.appendChild(zoom);
        var other = el('button', null, (activeView() === 'map' ? 'Show on Diagram' : 'Show on Map'));
        other.type = 'button';
        other.addEventListener('click', function () {
            if (typeof window.switchCenterView === 'function') window.switchCenterView(activeView() === 'map' ? 'diagram' : 'map');
            other.textContent = activeView() === 'map' ? 'Show on Diagram' : 'Show on Map';
            setTimeout(function () { refreshViews(); zoomToAffected(); }, 80);
        });
        actions.appendChild(other);
        card.appendChild(actions);
        host.appendChild(card);
        if (hadFocus || !old) card.focus({ preventScroll: true });
    }

    // Frames the failed and affected switches, clear of the card on the left.
    function zoomToAffected() {
        if (!state.sets) return;
        var ips = [];
        [state.sets.failed, state.sets.cut, state.sets.affected].forEach(function (set) { set.forEach(function (ip) { ips.push(ip); }); });
        var card = document.getElementById('br-card');
        var cardW = card ? card.getBoundingClientRect().width + 40 : 40;
        var animate = !reducedMotion();
        if (activeView() === 'map' && state.map && typeof GeoMap !== 'undefined') {
            var pts = ips.map(rackLatLng).filter(Boolean);
            if (!pts.length) return;
            try { state.map.fitBounds(GeoMap.latLngBounds(pts), { paddingTopLeft: [cardW, 60], paddingBottomRight: [60, 60], maxZoom: 18, animate: animate }); } catch (e) { /* not drawn */ }
        } else if (activeView() === 'diagram' && state.network) {
            var ids = ips.filter(function (ip) { return nodesDataset && nodesDataset.get(ip); });
            if (!ids.length) return;
            try {
                // Fit the affected nodes into the part of the canvas the card leaves free.
                var posMap = state.network.getPositions(ids);
                var minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
                Object.keys(posMap).forEach(function (k) {
                    var q = posMap[k];
                    if (q.x < minX) minX = q.x; if (q.x > maxX) maxX = q.x;
                    if (q.y < minY) minY = q.y; if (q.y > maxY) maxY = q.y;
                });
                if (!isFinite(minX)) return;
                var canvas = state.network.body && state.network.body.container;
                var rect = canvas ? canvas.getBoundingClientRect() : { width: 1200, height: 800 };
                var freeW = Math.max(200, rect.width - cardW - 60), freeH = Math.max(200, rect.height - 120);
                var spanX = Math.max(1, maxX - minX + 160), spanY = Math.max(1, maxY - minY + 120);
                var scale = Math.min(1.5, freeW / spanX, freeH / spanY);
                // The free area's centre sits cardW/2 right of the canvas centre.
                var cx = (minX + maxX) / 2 - (cardW / 2) / scale;
                state.network.moveTo({ position: { x: cx, y: (minY + maxY) / 2 }, scale: scale, animation: animate ? { duration: 400 } : false });
            } catch (e) { /* not drawn */ }
        }
    }

    function activeView() { try { return activeCenterView; } catch (e) { return 'diagram'; } }

    function focusDevice(ip) {
        if (activeView() === 'analysis' && typeof window.switchCenterView === 'function') window.switchCenterView('map');
        try { if (typeof window.revealDeviceInActiveView === 'function') window.revealDeviceInActiveView(ip); } catch (e) { /* not drawn */ }
        try { if (typeof window.openRightDrawer === 'function') window.openRightDrawer(ip); } catch (e) { /* not loaded */ }
    }

    // ---- the menu ----
    function closeMenu(restore) {
        if (!state.menu) return;
        state.menu.remove();
        state.menu = null;
        document.removeEventListener('mousedown', onDocDown, true);
        if (restore !== false && state.menuReturnFocus && state.menuReturnFocus.focus) { try { state.menuReturnFocus.focus(); } catch (e) { /* gone */ } }
        state.menuReturnFocus = null;
    }
    function onDocDown(e) { if (state.menu && !state.menu.contains(e.target)) closeMenu(false); }

    // items: [{ label, spec }]; at: { x, y } in client pixels.
    function openMenu(title, sub, items, at, returnFocus) {
        ensureStyles();
        closeMenu(false);
        if (!items.length) return;
        var menu = el('div', 'br-menu');
        menu.setAttribute('role', 'menu');
        menu.setAttribute('aria-label', title);
        menu.appendChild(el('div', 'br-menu-title', title));
        if (sub) menu.appendChild(el('div', 'br-menu-sub', sub));
        var buttons = [];
        items.forEach(function (item) {
            var b = el('button', null, item.label);
            b.type = 'button';
            b.setAttribute('role', 'menuitem');
            b.tabIndex = -1;
            b.addEventListener('click', function () {
                closeMenu(false);
                if (item.action) item.action(); else run(item.spec);
            });
            buttons.push(b);
            menu.appendChild(b);
        });
        menu.addEventListener('keydown', function (e) {
            var i = buttons.indexOf(document.activeElement);
            if (e.key === 'ArrowDown') { e.preventDefault(); buttons[(i + 1) % buttons.length].focus(); }
            else if (e.key === 'ArrowUp') { e.preventDefault(); buttons[(i - 1 + buttons.length) % buttons.length].focus(); }
            else if (e.key === 'Home') { e.preventDefault(); buttons[0].focus(); }
            else if (e.key === 'End') { e.preventDefault(); buttons[buttons.length - 1].focus(); }
            else if (e.key === 'Escape' || e.key === 'Tab') { e.preventDefault(); closeMenu(true); }
        });
        document.body.appendChild(menu);
        var w = menu.offsetWidth, h = menu.offsetHeight;
        menu.style.left = Math.max(6, Math.min(at.x, window.innerWidth - w - 6)) + 'px';
        menu.style.top = Math.max(6, Math.min(at.y, window.innerHeight - h - 6)) + 'px';
        state.menu = menu;
        state.menuReturnFocus = returnFocus || document.activeElement;
        setTimeout(function () { document.addEventListener('mousedown', onDocDown, true); }, 0);
        buttons[0].focus();
    }

    function deviceName(ip) {
        var d = null;
        try { d = deviceByIp.get(String(ip)); } catch (e) { d = null; }
        return d && d.Hostname && d.Hostname !== 'Unknown' ? d.Hostname : String(ip);
    }

    // extra: more items after the failure options (the Map's right-click adds "Hide from map").
    function openDeviceMenu(ip, anchor, at, extra) {
        var model = getModel();
        if (!model) return;
        var items = BR.failureOptionsForDevice(model, ip);
        if (items.length && extra) items = items.concat(extra);
        if (!items.length) { if (window.setStatus) window.setStatus(deviceName(ip) + ' is not a switch in the loaded snapshot.', 'orange'); return; }
        var pos = at;
        if (!pos && anchor && anchor.getBoundingClientRect) { var r = anchor.getBoundingClientRect(); pos = { x: r.left, y: r.bottom + 4 }; }
        openMenu('What if this fails?', deviceName(ip), items, pos || { x: 80, y: 80 }, anchor);
    }

    function openLinkMenu(ipA, ipB, at, extraTitle) {
        var model = getModel();
        if (!model) return;
        var items = BR.failureOptionsForLink(model, ipA, ipB);
        if (!items.length) return;
        var e = model.edges.filter(function (x) {
            var a = model.nodes[x.a].ip, b = model.nodes[x.b].ip;
            return (a === String(ipA) && b === String(ipB)) || (a === String(ipB) && b === String(ipA));
        })[0];
        var sub = deviceName(ipA) + ' - ' + deviceName(ipB);
        if (e) {
            var live = e.membersA.filter(function (m) { return m.live; }).length;
            sub += e.lag ? ' (' + e.aPort + ', ' + live + ' of ' + e.membersA.length + ' members up' : ' (' + e.aPort + ' - ' + e.bPort;
            sub += e.blocked ? ', STP standby)' : ')';
        }
        openMenu(extraTitle || 'What if this link fails?', sub, items, at);
    }

    // ---- the Diagram ----
    function diagramNodeAlpha(id) {
        if (!state.sets) return null;
        var s = String(id);
        if (state.sets.failed.has(s) || state.sets.cut.has(s) || state.sets.affected.has(s) || state.sets.rerouted.has(s)) return null;
        return 0.18;
    }
    function diagramEdgeFocus(from, to) {
        if (!state.sets) return null;
        var k = pairKey(from, to);
        if (state.sets.failedPairs.has(k) || state.sets.takeoverPairs.has(k)) return true;
        var lit = function (ip) { return state.sets.failed.has(ip) || state.sets.cut.has(ip) || state.sets.affected.has(ip); };
        return lit(String(from)) && lit(String(to)) ? true : false;
    }

    function drawGlow(ctx, net) {
        if (!state.sets) return;
        var groups = [
            { ips: state.sets.rerouted, color: 'rgba(78,163,255,', r: 34 },
            { ips: state.sets.affected, color: 'rgba(240,163,94,', r: 40 },
            { ips: state.sets.cut, color: 'rgba(255,90,60,', r: 44 },
            { ips: state.sets.failed, color: 'rgba(229,60,40,', r: 50 },
        ];
        var scale = net.getScale ? net.getScale() : 1;
        groups.forEach(function (g) {
            var ids = [];
            g.ips.forEach(function (ip) { if (nodesDataset && nodesDataset.get(ip)) ids.push(ip); });
            if (!ids.length) return;
            var pos = net.getPositions(ids);
            ids.forEach(function (id) {
                var p = pos[id];
                if (!p) return;
                var rad = g.r / Math.max(scale, 0.25);
                var grad = ctx.createRadialGradient(p.x, p.y, rad * 0.15, p.x, p.y, rad);
                grad.addColorStop(0, g.color + '0.55)');
                grad.addColorStop(0.6, g.color + '0.22)');
                grad.addColorStop(1, g.color + '0)');
                ctx.fillStyle = grad;
                ctx.beginPath();
                ctx.arc(p.x, p.y, rad, 0, Math.PI * 2);
                ctx.fill();
            });
        });
    }
    function drawX(ctx, x, y, size, scale) {
        var s = size / Math.max(scale, 0.25);
        ctx.save();
        ctx.lineCap = 'round';
        ctx.strokeStyle = 'rgba(10,12,16,0.85)';
        ctx.lineWidth = s * 0.42;
        ctx.beginPath(); ctx.moveTo(x - s, y - s); ctx.lineTo(x + s, y + s); ctx.moveTo(x + s, y - s); ctx.lineTo(x - s, y + s); ctx.stroke();
        ctx.strokeStyle = '#ff4b3a';
        ctx.lineWidth = s * 0.26;
        ctx.beginPath(); ctx.moveTo(x - s, y - s); ctx.lineTo(x + s, y + s); ctx.moveTo(x + s, y - s); ctx.lineTo(x - s, y + s); ctx.stroke();
        ctx.restore();
    }
    function drawDiagramMarks(ctx, net) {
        if (!state.sets) return;
        var scale = net.getScale ? net.getScale() : 1;
        var present = function (ip) { return nodesDataset && nodesDataset.get(ip); };
        // Failed and takeover links drawn over the dimmed ones, then the X.
        var segs = [];
        var allPairs = [];
        state.active.highlight.failedPairs.forEach(function (p) { allPairs.push({ p: p, kind: 'failed' }); });
        state.active.highlight.takeoverPairs.forEach(function (p) { allPairs.push({ p: p, kind: 'takeover' }); });
        allPairs.forEach(function (item) {
            if (!present(item.p[0]) || !present(item.p[1])) return;
            var pos = net.getPositions([item.p[0], item.p[1]]);
            var a = pos[item.p[0]], b = pos[item.p[1]];
            if (!a || !b) return;
            segs.push({ a: a, b: b, kind: item.kind });
        });
        ctx.save();
        segs.forEach(function (s) {
            ctx.strokeStyle = s.kind === 'failed' ? '#ff4b3a' : '#f0a35e';
            ctx.lineWidth = (s.kind === 'failed' ? 5 : 4) / Math.max(scale, 0.25);
            ctx.setLineDash(s.kind === 'failed' ? [] : [10 / scale, 7 / scale]);
            ctx.beginPath(); ctx.moveTo(s.a.x, s.a.y); ctx.lineTo(s.b.x, s.b.y); ctx.stroke();
        });
        ctx.restore();
        segs.forEach(function (s) { if (s.kind === 'failed') drawX(ctx, (s.a.x + s.b.x) / 2, (s.a.y + s.b.y) / 2, 11, scale); });
        if (state.active.failure.kind !== 'link' && state.active.failure.kind !== 'lag-member') {
            state.sets.failed.forEach(function (ip) {
                if (!present(ip)) return;
                var p = net.getPositions([ip])[ip];
                if (p) drawX(ctx, p.x, p.y, state.sets.failedWhole ? 16 : 10, scale);
            });
        }
    }

    function attachDiagram(net) {
        if (!net || net.__psnmBlast) return;
        net.__psnmBlast = true;
        state.network = net;
        net.on('beforeDrawing', function (ctx) { try { drawGlow(ctx, net); } catch (e) { /* never break a frame */ } });
        net.on('afterDrawing', function (ctx) { try { drawDiagramMarks(ctx, net); } catch (e) { /* never break a frame */ } });
        net.on('oncontext', function (params) {
            var ev = params.event && (params.event.srcEvent || params.event);
            if (ev && ev.preventDefault) ev.preventDefault();
            var at = ev && ev.clientX !== undefined ? { x: ev.clientX, y: ev.clientY } : { x: 100, y: 100 };
            var node = net.getNodeAt(params.pointer.DOM);
            if (node !== undefined && node !== null && !String(node).startsWith('cluster:')) { openDeviceMenu(String(node), null, at); return; }
            var edge = net.getEdgeAt(params.pointer.DOM);
            if (edge !== undefined && edge !== null && edgesDataset) {
                var row = edgesDataset.get(edge);
                if (row) openLinkMenu(String(row.from), String(row.to), at);
            }
        });
        // The link popup: a click on a link (not on a device) offers its failures.
        net.on('click', function (params) {
            if (!params || params.nodes.length || !params.edges.length || !edgesDataset) return;
            var row = edgesDataset.get(params.edges[0]);
            var ev = params.event && (params.event.srcEvent || params.event);
            if (!row || !ev || ev.clientX === undefined) return;
            openLinkMenu(String(row.from), String(row.to), { x: ev.clientX + 6, y: ev.clientY + 6 }, 'Link - what if it fails?');
        });
    }

    // ---- the Map ----
    function mapHideItems(ip) {
        return window.MapHidden ? [{ label: 'Hide from map', action: function () { window.MapHidden.hide(ip); } }] : [];
    }
    function markerIps(marker) {
        if (marker._bubble) return marker._bubble.ips || [];
        if (marker._rackState && marker._rackState.rack) return marker._rackState.rack.devices.map(function (d) { return String(d.ip); });
        return [];
    }
    function shownMarkers() {
        try { return typeof mapShown !== 'undefined' && mapShown ? mapShown : []; } catch (e) { return []; }
    }
    function rackLatLng(ip) {
        try {
            var m = mapMarkersByIp.get(String(ip));
            if (!m) return null;
            if (m._rackState && m._rackState.rack) return GeoMap.latLng(m._rackState.rack.lat, m._rackState.rack.lng);
            return m.getLatLng();
        } catch (e) { return null; }
    }
    function redundancyLayerOn() {
        var input = document.querySelector('#layers-map input[data-layer="map.redundancy"]');
        return !!(input && input.checked);
    }
    var BADGE = {
        'single-homed': { cls: 'br-single', text: '1 path', title: 'Single-homed: one link failing cuts this closet off' },
        'link-redundant': { cls: 'br-link', text: '1 switch', title: 'Link-redundant: several links, all to one upstream switch - that switch failing cuts this closet off' },
        'dual-homed': { cls: 'br-dual', text: '2 paths', title: 'Dual-homed: no single link or switch failure outside the closet cuts it off' },
    };

    function decorateMap() {
        state.mapDecorateFrame = null;
        if (!state.map) return;
        var container = state.map.getContainer();
        container.classList.toggle('br-active', !!state.sets);
        // The links, legs and halos fade behind the failure (GL layers: a paint change, not CSS).
        if (state.map.setOverlayDim) state.map.setOverlayDim(state.sets ? 0.18 : 1);
        var redundancy = null;
        if (redundancyLayerOn()) {
            var model = getModel();
            if (model && state.report && state.reportModel === model) {
                redundancy = new Map();
                state.report.closets.forEach(function (c) { c.ips.forEach(function (ip) { redundancy.set(ip, c.redundancy); }); });
            } else if (model && !state.reportRunning) {
                runReport();   // decorates again when it finishes
            }
        }
        var order = { 'single-homed': 0, 'link-redundant': 1, 'dual-homed': 2 };
        shownMarkers().forEach(function (marker) {
            var node = marker.getElement && marker.getElement();
            if (!node) return;
            var ips = markerIps(marker);
            var sets = state.sets;
            var red = false, hit = false, blue = false;
            if (sets) {
                ips.forEach(function (ip) {
                    if (sets.failed.has(ip) || sets.cut.has(ip)) red = true;
                    else if (sets.affected.has(ip)) hit = true;
                    else if (sets.rerouted.has(ip)) blue = true;
                });
            }
            setClass(node, 'br-hit', red || hit || blue);
            setClass(node, 'br-red', red);
            setClass(node, 'br-blue', blue && !red && !hit);
            var badge = node.querySelector(':scope > .br-badge');
            var worst = null;
            if (redundancy) {
                ips.forEach(function (ip) { var r = redundancy.get(ip); if (r && (worst === null || order[r] < order[worst])) worst = r; });
            }
            if (!worst) { if (badge) badge.remove(); return; }
            var spec = BADGE[worst];
            if (!badge) { badge = el('span'); node.appendChild(badge); }
            if (badge.className !== 'br-badge ' + spec.cls) badge.className = 'br-badge ' + spec.cls;
            if (badge.textContent !== spec.text) badge.textContent = spec.text;
            if (badge.title !== spec.title) badge.title = spec.title;
        });
    }
    function setClass(node, cls, on) { if (node.classList.contains(cls) !== on) node.classList.toggle(cls, on); }
    function scheduleDecorate() {
        if (state.mapDecorateFrame) return;
        state.mapDecorateFrame = (window.requestAnimationFrame || setTimeout)(decorateMap);
    }

    function xIcon(size) {
        var svg = '<svg xmlns="http://www.w3.org/2000/svg" width="' + size + '" height="' + size + '" viewBox="0 0 24 24" aria-hidden="true">'
            + '<path d="M5 5L19 19M19 5L5 19" stroke="#0a0c10" stroke-width="6" stroke-linecap="round"/>'
            + '<path d="M5 5L19 19M19 5L5 19" stroke="#ff4b3a" stroke-width="3.4" stroke-linecap="round"/></svg>';
        return GeoMap.divIcon({ className: 'br-x', html: svg, iconSize: [size, size], iconAnchor: [size / 2, size / 2] });
    }
    function drawMapOverlay() {
        if (!state.map || typeof GeoMap === 'undefined') return;
        if (state.mapOverlay) { state.mapOverlay.clearLayers(); }
        else state.mapOverlay = GeoMap.layerGroup([], { pane: 'psnmBlast' }).addTo(state.map);
        if (!state.sets) return;
        var h = state.active.highlight;
        var line = function (pair, style) {
            var a = rackLatLng(pair[0]), b = rackLatLng(pair[1]);
            if (!a || !b || a.equals(b)) return null;
            state.mapOverlay.addLayer(GeoMap.polyline([a, b], Object.assign({ pane: 'psnmBlast', interactive: false }, style)));
            return GeoMap.latLng((a.lat + b.lat) / 2, (a.lng + b.lng) / 2);
        };
        h.takeoverPairs.forEach(function (p) { line(p, { color: '#f0a35e', weight: 4, opacity: 0.95, dashArray: '8 6' }); });
        h.failedPairs.forEach(function (p) {
            var mid = line(p, { color: '#ff4b3a', weight: 5, opacity: 1 });
            var at = mid || rackLatLng(p[0]);
            if (at) state.mapOverlay.addLayer(GeoMap.marker(at, { pane: 'psnmBlast', icon: xIcon(26), interactive: false, keyboard: false }));
        });
        if (state.active.failure.kind !== 'link' && state.active.failure.kind !== 'lag-member') {
            h.failedIps.forEach(function (ip) {
                var at = rackLatLng(ip);
                if (at) state.mapOverlay.addLayer(GeoMap.marker(at, { pane: 'psnmBlast', icon: xIcon(state.sets.failedWhole ? 34 : 24), interactive: false, keyboard: false }));
            });
        }
    }

    function markerFromElement(target) {
        var icon = target && target.closest ? target.closest('.gm-marker') : null;
        if (!icon) return null;
        var found = null;
        shownMarkers().forEach(function (m) { if (!found && m.getElement && m.getElement() === icon) found = m; });
        return found;
    }

    function attachMap(map) {
        if (!map || state.map === map) return;
        ensureStyles();
        state.map = map;
        if (!map.getPane('psnmBlast')) {
            var pane = map.createPane('psnmBlast');
            pane.style.zIndex = 640;
            pane.style.pointerEvents = 'none';
        }
        var markerPane = map.getPane('markerPane');
        if (markerPane && typeof MutationObserver === 'function') {
            state.mapObserver = new MutationObserver(function (records) {
                // Only the map's own changes: a badge or class this file set is not a reason to redo it.
                var foreign = records.some(function (r) {
                    if (r.type !== 'childList') return false;
                    var nodes = Array.prototype.slice.call(r.addedNodes).concat(Array.prototype.slice.call(r.removedNodes));
                    return nodes.some(function (n) { return !(n.classList && n.classList.contains('br-badge')); });
                });
                if (foreign) scheduleDecorate();
            });
            state.mapObserver.observe(markerPane, { childList: true, subtree: true });
        }
        map.getContainer().addEventListener('contextmenu', function (e) {
            var marker = markerFromElement(e.target);
            if (!marker) return;
            e.preventDefault();
            var ips = markerIps(marker);
            var ip = null;
            if (marker._rackState && typeof window.rackUnitIpFromEvent === 'function') {
                try { ip = window.rackUnitIpFromEvent({ originalEvent: e }, marker._rackState.rack); } catch (err) { ip = null; }
            }
            if (!ip && ips.length === 1) ip = ips[0];
            if (ip) { openDeviceMenu(ip, null, { x: e.clientX, y: e.clientY }, mapHideItems(ip)); return; }
            // A bubble or a shared rack with no unit under the pointer: pick the device first.
            openMenu('What if this fails?', ips.length + ' devices here - choose one', ips.slice(0, 20).map(function (x) {
                return { label: deviceName(x), action: function () { openDeviceMenu(x, null, { x: e.clientX, y: e.clientY }, mapHideItems(x)); } };
            }), { x: e.clientX, y: e.clientY });
        });
        map.on('zoomend', scheduleDecorate);
        document.addEventListener('change', function (e) {
            if (e.target && e.target.matches && e.target.matches('#layers-map input[data-layer="map.redundancy"]')) scheduleDecorate();
        });
        drawMapOverlay();
        scheduleDecorate();
    }

    // ---- the single-points-of-failure report (Analysis > Single points of failure) ----
    function runReport() {
        var model = getModel();
        if (!model) return Promise.resolve(null);
        if (state.report && state.reportModel === model) return Promise.resolve(state.report);
        if (state.reportRunning && state.reportRunning.model === model) return state.reportRunning.promise;
        var token = { model: model, cancelled: false };
        if (state.reportRunning) state.reportRunning.cancelled = true;
        token.promise = BR.rankSpof(model, {
            isCancelled: function () { return token.cancelled || state.model !== model; },
            onProgress: function (done, total) { state.reportProgress = total ? done / total : 1; paintProgress(); },
        }).then(function (report) {
            if (state.reportRunning === token) state.reportRunning = null;
            if (!report) return null;
            state.report = report;
            state.reportModel = model;
            renderReport();
            scheduleDecorate();
            return report;
        });
        state.reportRunning = token;
        return token.promise;
    }
    function paintProgress() {
        var bar = document.querySelector('#br-report-progress > div');
        if (bar) bar.style.width = Math.round(state.reportProgress * 100) + '%';
        var label = document.getElementById('br-report-status');
        if (label && state.reportRunning) label.textContent = 'Working out every failure... ' + Math.round(state.reportProgress * 100) + '%';
    }

    function renderReport() {
        ensureStyles();
        var host = document.getElementById('spof-content');
        if (!host) return;
        var model = getModel();
        host.textContent = '';
        var wrap = el('div', 'br-report');
        var head = el('div', 'br-report-head');
        if (!model) { wrap.appendChild(el('p', null, 'Load a snapshot to see its single points of failure.')); host.appendChild(wrap); return; }
        var ready = state.report && state.reportModel === model;
        var intro = el('p', null, ready
            ? 'Blast radius for every switch, virtual-chassis member and switch-to-switch link (' + state.report.analysed + ' failures, worked out in '
              + (state.report.ms < 1000 ? state.report.ms + ' ms' : (state.report.ms / 1000).toFixed(1) + ' s') + '). Ranked by wired clients lost, then switches cut off, then PoE devices. '
              + 'A switch that only takes its own ports down is not listed. Core: ' + (model.core ? model.core.name + ' (' + model.core.detail + ')' : 'unknown') + '.'
            : 'Working out the blast radius of every switch, member and link...');
        intro.id = 'br-report-status';
        intro.setAttribute('role', 'status');
        head.appendChild(intro);
        wrap.appendChild(head);
        if (!ready) {
            var prog = el('div', 'br-progress');
            prog.id = 'br-report-progress';
            prog.appendChild(el('div'));
            wrap.appendChild(prog);
            host.appendChild(wrap);
            paintProgress();
            runReport();
            return;
        }
        var grid = el('div', 'br-grid2');
        var left = el('div');
        left.appendChild(el('h3', null, 'Single points of failure (' + state.report.ranked.length + ')'));
        if (!state.report.ranked.length) {
            left.appendChild(el('p', null, 'None: no single switch, member or link failure cuts another switch off.'));
        } else {
            var table = el('table', 'br-table');
            var thead = el('thead');
            var hr = el('tr');
            ['#', 'If this fails', 'Clients', 'Switches', 'PoE', 'VLANs isolated', ''].forEach(function (t, i) { var th = el('th', null, t); if (i >= 2 && i <= 4) th.style.textAlign = 'right'; hr.appendChild(th); });
            thead.appendChild(hr);
            table.appendChild(thead);
            var tbody = el('tbody');
            state.report.ranked.slice(0, 200).forEach(function (r, i) {
                var tr = el('tr');
                tr.appendChild(el('td', 'num', i + 1));
                var name = el('td');
                name.appendChild(el('div', null, r.failure.label));
                name.appendChild(el('div', 'br-kind', { device: 'switch', member: 'VC member', link: 'link', 'lag-member': 'LAG member' }[r.failure.kind] + (r.closets.length ? ' - ' + r.closets.length + ' closet' + (r.closets.length === 1 ? '' : 's') : '')));
                tr.appendChild(name);
                tr.appendChild(el('td', 'num', r.clients));
                tr.appendChild(el('td', 'num', r.switchCount));
                tr.appendChild(el('td', 'num', r.poe.total));
                tr.appendChild(el('td', null, r.vlans.filter(function (v) { return v.whole; }).map(function (v) { return v.tag; }).join(', ') || '-'));
                var act = el('td');
                var b = el('button', null, 'Show');
                b.type = 'button';
                b.title = 'Show this failure on the map';
                b.addEventListener('click', function () { showOnView(r); });
                act.appendChild(b);
                tr.appendChild(act);
                tbody.appendChild(tr);
            });
            table.appendChild(tbody);
            left.appendChild(table);
        }
        grid.appendChild(left);
        var right = el('div');
        right.appendChild(el('h3', null, 'Closet redundancy'));
        var closets = state.report.closets;
        if (!closets.length) {
            right.appendChild(el('p', null, 'No device has a closet yet: set a building and room (or a map pin) in the Map tab\'s location editor.'));
        } else {
            var counts = { 'single-homed': 0, 'link-redundant': 0, 'dual-homed': 0 };
            closets.forEach(function (c) { counts[c.redundancy]++; });
            right.appendChild(el('p', null, counts['dual-homed'] + ' dual-homed, ' + counts['link-redundant'] + ' link-redundant (one upstream switch), ' + counts['single-homed'] + ' single-homed.'));
            var t2 = el('table', 'br-table');
            var h2r = el('tr');
            ['Closet', 'Switches', 'Uplinks'].forEach(function (t, i) { var th = el('th', null, t); if (i === 1) th.style.textAlign = 'right'; h2r.appendChild(th); });
            var th2 = el('thead'); th2.appendChild(h2r); t2.appendChild(th2);
            var tb2 = el('tbody');
            closets.forEach(function (c) {
                var tr = el('tr');
                var n = el('td');
                n.appendChild(el('div', null, c.label));
                var weak = c.weakLinks.length ? 'Cut off by: ' + c.weakLinks[0] : (c.weakDevices.length ? 'Cut off by: ' + c.weakDevices[0] : '');
                if (weak) n.appendChild(el('div', 'br-weak', weak));
                tr.appendChild(n);
                tr.appendChild(el('td', 'num', c.switches));
                var cell = el('td');
                cell.appendChild(el('span', 'br-pill ' + BADGE[c.redundancy].cls, c.redundancy));
                tr.appendChild(cell);
                tb2.appendChild(tr);
            });
            t2.appendChild(tb2);
            right.appendChild(t2);
        }
        grid.appendChild(right);
        wrap.appendChild(grid);
        host.appendChild(wrap);
    }

    function showOnView(r) {
        var specs = BR.failureCandidates(getModel());
        var spec = null;
        specs.forEach(function (s) {
            if (spec) return;
            var key = s.kind === 'device' ? 'device:' + s.ip : s.kind === 'member' ? 'member:' + s.ip + ':' + s.fpc : 'link:' + s.key;
            if (key === r.failure.key) spec = s;
        });
        if (!spec) return;
        if (typeof window.switchCenterView === 'function') window.switchCenterView('map');
        setTimeout(function () { run(spec); }, 60);
    }

    // ---- wiring ----
    document.addEventListener('keydown', function (e) {
        if (e.key !== 'Escape' || state.menu) return;
        if (!state.active) return;
        var t = e.target;
        if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT')) return;
        clear();
    });
    // A new snapshot (a quick check, a crawl, the switcher): the same question again on the new data.
    window.addEventListener('psnm:snapshot-activated', function () {
        state.model = null;
        state.report = null; state.reportModel = null;
        if (state.reportRunning) { state.reportRunning.cancelled = true; state.reportRunning = null; }
        if (state.activeSpec) {
            var spec = state.activeSpec;
            var model = getModel();
            var f = model ? BR.normalizeFailure(model, spec) : { error: true };
            if (f.error) clear(); else run(spec);
        }
        var tab = document.getElementById('analysis-tab-spof');
        if (tab && tab.classList.contains('active')) renderReport();
    });

    window.BlastRadiusView = {
        run: run, clear: clear, zoomToAffected: zoomToAffected, openDeviceMenu: openDeviceMenu, openLinkMenu: openLinkMenu,
        attachDiagram: attachDiagram, attachMap: attachMap,
        diagramNodeAlpha: diagramNodeAlpha, diagramEdgeFocus: diagramEdgeFocus,
        renderReport: renderReport, runReport: runReport, getModel: getModel,
        active: function () { return state.active; },
        _state: state,
    };
})();

// Layer switching for the Diagram and the Map: which layers exist, what each preset turns on, how a
// node or link is classified into them, which items a given state hides, the per-layer counts, and the
// localStorage round trip. Pure - no DOM, no vis-network, no map engine - so node:test runs all of it.
// layers-panel.js wires the panels' checkboxes to these; graph.js and map.js apply the result.

(function () {
    // ---- the layers ----

    // section: devices | status | links | overlays (Diagram); links | display | live | heat (Map).
    // Every row of a Layers panel in index.html carries data-layer="<id>" for exactly one of these.
    var DIAGRAM_LAYERS = [
        { id: 'dev.switch',    section: 'devices',  label: 'Switch' },
        { id: 'dev.stack',     section: 'devices',  label: 'Stack' },
        { id: 'dev.unscanned', section: 'devices',  label: 'Unscanned neighbour' },
        { id: 'dev.other',     section: 'devices',  label: 'Other-vendor neighbour' },
        { id: 'dev.cluster',   section: 'devices',  label: 'Collapsed group' },

        { id: 'health.ok',      section: 'status', label: 'Scanned, no findings' },
        { id: 'health.warn',    section: 'status', label: 'Warnings' },
        { id: 'health.partial', section: 'status', label: 'Partial scan' },
        { id: 'health.error',   section: 'status', label: 'Errors' },
        { id: 'health.failed',  section: 'status', label: 'Scan failed / unreachable' },
        { id: 'health.unknown', section: 'status', label: 'Not scanned' },

        { id: 'link.trunk',     section: 'links', label: 'Trunk' },
        { id: 'link.access',    section: 'links', label: 'Access' },
        { id: 'link.unknown',   section: 'links', label: 'Mode not known' },
        { id: 'link.unscanned', section: 'links', label: 'To an unscanned neighbour' },
        { id: 'link.blocked',   section: 'links', label: 'STP blocking' },
        { id: 'link.degraded',  section: 'links', label: 'LAG degraded' },
        { id: 'link.down',      section: 'links', label: 'Down / error-disabled' },

        { id: 'ov.ports',  section: 'overlays', label: 'Port labels at link ends' },
        { id: 'ov.badges', section: 'overlays', label: 'LAG member badges' },
        { id: 'ov.width',  section: 'overlays', label: 'Width by speed' },
        { id: 'ov.health', section: 'overlays', label: 'Health stripe and dot' },
        { id: 'ov.focus',  section: 'overlays', label: 'Dim non-neighbours on hover' },
    ];

    var MAP_LAYERS = [
        { id: 'link.trunk',    section: 'links',   label: 'Trunk' },
        { id: 'link.access',   section: 'links',   label: 'Access' },
        { id: 'link.unknown',  section: 'links',   label: 'Mode not known' },
        { id: 'link.blocked',  section: 'links',   label: 'STP blocking' },
        { id: 'link.degraded', section: 'links',   label: 'LAG degraded' },
        { id: 'link.down',     section: 'links',   label: 'Down / error-disabled' },
        { id: 'map.group',     section: 'display', label: 'Group nearby racks' },
        { id: 'map.badges',    section: 'display', label: 'LAG member badges' },
        { id: 'map.health',    section: 'display', label: 'Health stripe and dot' },
        { id: 'map.focus',     section: 'display', label: 'Dim non-neighbours on hover' },
        { id: 'map.unplaced',  section: 'display', label: 'Unplaced-devices panel' },
        // Off until asked for: a temperature halo per rack from its hottest sensor, and fan/PSU alert
        // icons (map-environment.js). defaultOn: false keeps it off on a first visit and after Reset.
        { id: 'map.environment', section: 'display', label: 'Temperature and fan/PSU alerts', defaultOn: false },
        // Live status (map-effects.js). The heatmaps start off (defaultOn: false) - they answer a question
        // someone asks, rather than describing the map.
        { id: 'fx.halos',      section: 'live',    label: 'Health halos' },
        { id: 'fx.util',       section: 'live',    label: 'Link utilization (average between crawls)' },
        { id: 'fx.flaps',      section: 'live',    label: 'Flap ripples' },
        { id: 'fx.anim',       section: 'live',    label: 'Animations' },
        { id: 'heat.clients',  section: 'heat',    label: 'Wired clients', defaultOn: false },
        { id: 'heat.poe',      section: 'heat',    label: 'PoE power', defaultOn: false },
        { id: 'heat.free',     section: 'heat',    label: 'Free ports', defaultOn: false },
        { id: 'heat.errors',   section: 'heat',    label: 'Error growth', defaultOn: false },
        // blast-radius-view.js: each rack's closet redundancy (dual-homed, one upstream switch, single-homed).
        { id: 'map.redundancy', section: 'display', label: 'Redundancy badges', defaultOn: false },
    ];
    // Not a checkbox: auto (by zoom, the default) | full | compact.
    var RACK_DETAIL_VALUES = ['auto', 'full', 'compact'];
    // "Device labels", on both panels, not a checkbox either: auto (label-declutter.js decides, the
    // default) | all (every label, overlaps and all) | off.
    var LABEL_MODE_VALUES = ['auto', 'all', 'off'];

    var PROBLEM_LINK_KINDS = ['down', 'blocked', 'degraded'];
    var PROBLEM_HEALTH = ['health.warn', 'health.partial', 'health.error', 'health.failed'];

    function ids(spec) { return spec.map(function (l) { return l.id; }); }
    // Every layer at its default: on, unless the spec marks it defaultOn: false.
    function allOn(spec) {
        var out = {};
        spec.forEach(function (l) { out[l.id] = l.defaultOn !== false; });
        return out;
    }

    // Presets set the device, status and link layers; the overlays are a matter of taste and are left
    // as they are. Each returns a full layer map from the current one.
    function onlyThese(current, sections, keep) {
        var out = Object.assign({}, current);
        DIAGRAM_LAYERS.forEach(function (l) {
            if (sections.indexOf(l.section) !== -1) out[l.id] = keep.indexOf(l.id) !== -1;
        });
        return out;
    }
    var PRESETS = {
        all: {
            label: 'All',
            apply: function (current) { return onlyThese(current, ['devices', 'status', 'links'], ids(DIAGRAM_LAYERS)); },
        },
        // Devices with findings or an incomplete scan, and links that are down, blocked or degraded.
        // A healthy device at the end of a shown problem link stays too - see computeVisibility.
        problems: {
            label: 'Problems only',
            apply: function (current) {
                return onlyThese(current, ['devices', 'status', 'links'],
                    ['dev.switch', 'dev.stack', 'dev.unscanned', 'dev.other']
                        .concat(PROBLEM_HEALTH)
                        .concat(PROBLEM_LINK_KINDS.map(function (k) { return 'link.' + k; })));
            },
        },
        // Switches and the trunks between them (a blocked or degraded link is a trunk in a bad state).
        backbone: {
            label: 'Physical backbone',
            apply: function (current) {
                return onlyThese(current, ['devices', 'status', 'links'],
                    ['dev.switch', 'dev.stack', 'link.trunk', 'link.blocked', 'link.degraded']
                        .concat(DIAGRAM_LAYERS.filter(function (l) { return l.section === 'status'; }).map(function (l) { return l.id; })));
            },
        },
    };

    // Which preset the layer map currently equals, or null - so the panel can mark it pressed.
    function matchingPreset(layers) {
        var names = Object.keys(PRESETS);
        for (var i = 0; i < names.length; i++) {
            var want = PRESETS[names[i]].apply(layers);
            var same = DIAGRAM_LAYERS.every(function (l) { return !!want[l.id] === (layers[l.id] !== false); });
            if (same) return names[i];
        }
        return null;
    }

    // ---- classification ----

    // healthLevel (topology-style.js) -> its status row. Failed and unreachable share one row, as the
    // legend has always drawn them alike.
    function healthLayer(level) {
        switch (level) {
            case 'ok': return 'health.ok';
            case 'warn': return 'health.warn';
            case 'partial': return 'health.partial';
            case 'error': return 'health.error';
            case 'failed': case 'unreachable': return 'health.failed';
            default: return 'health.unknown';
        }
    }

    // visual: graph.js's nodeVisuals entry { kind, health }.
    function nodeLayers(visual) {
        var v = visual || {};
        var kind = v.kind || 'unscanned';
        if (kind === 'cluster') return { kind: 'dev.cluster', health: null };
        if (['switch', 'stack', 'unscanned', 'other'].indexOf(kind) === -1) kind = 'unscanned';
        return { kind: 'dev.' + kind, health: healthLayer(v.health) };
    }

    // kind: TopologyStyle.edgeStyle(info).kind.
    function edgeLayer(kind) {
        var k = kind || 'unknown';
        return ['trunk', 'access', 'unknown', 'unscanned', 'blocked', 'degraded', 'down'].indexOf(k) === -1 ? 'link.unknown' : 'link.' + k;
    }

    function isProblemLink(kind) { return PROBLEM_LINK_KINDS.indexOf(kind) !== -1; }

    // ---- visibility ----

    function on(layers, id) { return !layers || layers[id] !== false; }

    // nodes: [{ id, visual }]. edges: [{ id, from, to, kind, forced }] - forced is a traced-path link.
    // reveal: ids shown whatever their layers say (the selection, a search hit, a traced path's hops).
    // Returns { hiddenNodes, hiddenEdges: Sets of ids; revealed: nodes shown only because they were
    // asked for; kept: nodes shown only as the end of a shown problem link }.
    //
    // A node shows when its device row and its status row are both on. A link shows when its row is on
    // and both ends show - except a problem link (down, blocked, degraded), which also brings back an
    // end hidden only by its STATUS, so "Problems only" still names both switches of a down uplink.
    function computeVisibility(nodes, edges, layers, reveal) {
        var revealSet = new Set((reveal || []).map(String));
        var kindOn = new Map(), shown = new Set();
        (nodes || []).forEach(function (n) {
            var id = String(n.id);
            var l = nodeLayers(n.visual);
            var k = on(layers, l.kind);
            kindOn.set(id, k);
            if (k && (l.health === null || on(layers, l.health))) shown.add(id);
        });
        var kept = new Set(), revealed = new Set();
        // Forced (path) links bring their ends with them.
        (edges || []).forEach(function (e) {
            if (!e.forced) return;
            revealSet.add(String(e.from)); revealSet.add(String(e.to));
        });
        (edges || []).forEach(function (e) {
            if (e.forced || !on(layers, edgeLayer(e.kind)) || !isProblemLink(e.kind)) return;
            var a = String(e.from), b = String(e.to);
            if (!kindOn.get(a) || !kindOn.get(b)) return;
            if (!shown.has(a)) kept.add(a);
            if (!shown.has(b)) kept.add(b);
        });
        kept.forEach(function (id) { shown.add(id); });
        revealSet.forEach(function (id) {
            if (!kindOn.has(id)) return;   // not drawn at all (inside a collapsed group)
            if (!shown.has(id)) { revealed.add(id); shown.add(id); }
        });
        var hiddenNodes = new Set();
        kindOn.forEach(function (_, id) { if (!shown.has(id)) hiddenNodes.add(id); });
        var hiddenEdges = new Set();
        (edges || []).forEach(function (e) {
            var visible = shown.has(String(e.from)) && shown.has(String(e.to)) && (e.forced || on(layers, edgeLayer(e.kind)));
            if (!visible) hiddenEdges.add(String(e.id));
        });
        return { hiddenNodes: hiddenNodes, hiddenEdges: hiddenEdges, revealed: revealed, kept: kept };
    }

    // layer id -> how many drawn items fall in it. Devices count once per device row and once per
    // status row; a collapsed group has no status.
    function countLayers(nodes, edges) {
        var counts = {};
        // Every device, status and link row gets a number, zero included; overlays have none.
        DIAGRAM_LAYERS.forEach(function (l) { if (l.section !== 'overlays') counts[l.id] = 0; });
        var bump = function (id) { counts[id] = (counts[id] || 0) + 1; };
        (nodes || []).forEach(function (n) {
            var l = nodeLayers(n.visual);
            bump(l.kind);
            if (l.health) bump(l.health);
        });
        (edges || []).forEach(function (e) { bump(edgeLayer(e.kind)); });
        return counts;
    }

    // ---- persistence ----

    var DIAGRAM_KEY = 'psnm.layers.diagram.v1';
    var MAP_KEY = 'psnm.layers.map.v1';

    // { layers: {id: bool}, open: bool|null (null = not chosen yet), labelMode, rackDetail? }.
    function defaultState(spec) {
        var s = { layers: allOn(spec), open: null, labelMode: 'auto' };
        if (spec === MAP_LAYERS) s.rackDetail = 'auto';
        return s;
    }

    // Anything unreadable - no storage, a quota/security error, bad JSON, the wrong shape, an unknown
    // layer, a non-boolean - falls back to the default for that part rather than failing the page.
    function readState(storage, key, spec) {
        var state = defaultState(spec);
        var raw = null;
        try { raw = storage ? storage.getItem(key) : null; } catch (err) { return state; }
        if (!raw) return state;
        var parsed;
        try { parsed = JSON.parse(raw); } catch (err) { return state; }
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return state;
        if (parsed.layers && typeof parsed.layers === 'object' && !Array.isArray(parsed.layers)) {
            spec.forEach(function (l) {
                if (typeof parsed.layers[l.id] === 'boolean') state.layers[l.id] = parsed.layers[l.id];
            });
        }
        if (typeof parsed.open === 'boolean') state.open = parsed.open;
        if (LABEL_MODE_VALUES.indexOf(parsed.labelMode) !== -1) state.labelMode = parsed.labelMode;
        if (spec === MAP_LAYERS && RACK_DETAIL_VALUES.indexOf(parsed.rackDetail) !== -1) state.rackDetail = parsed.rackDetail;
        return state;
    }

    function writeState(storage, key, state) {
        try {
            if (!storage) return false;
            storage.setItem(key, JSON.stringify(state));
            return true;
        } catch (err) {
            return false;   // private mode, quota: the toggles still work for this page
        }
    }

    function clearState(storage, key) {
        try { if (storage) storage.removeItem(key); } catch (err) { /* nothing to do */ }
    }

    var TopologyLayers = {
        DIAGRAM_LAYERS: DIAGRAM_LAYERS, MAP_LAYERS: MAP_LAYERS, RACK_DETAIL_VALUES: RACK_DETAIL_VALUES,
        LABEL_MODE_VALUES: LABEL_MODE_VALUES,
        PRESETS: PRESETS, PROBLEM_LINK_KINDS: PROBLEM_LINK_KINDS, DIAGRAM_KEY: DIAGRAM_KEY, MAP_KEY: MAP_KEY,
        matchingPreset: matchingPreset, healthLayer: healthLayer, nodeLayers: nodeLayers, edgeLayer: edgeLayer,
        isProblemLink: isProblemLink, computeVisibility: computeVisibility, countLayers: countLayers,
        defaultState: defaultState, readState: readState, writeState: writeState,
        clearState: clearState,
    };

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = TopologyLayers;
    } else if (typeof window !== 'undefined') {
        window.TopologyLayers = TopologyLayers;
    }
})();

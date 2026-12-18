// Topology data -> node/edge metadata -> vis-network rendering. Owns the vis.Network lifecycle.

var allNodeMeta = new Map();   // id -> {label, shape, isStack, vlanCache, scanned}
var allEdges = [];             // {from, to}[]
var graphRoot = null;
var primaryTree = { parentOf: new Map(), childrenOf: new Map(), secondaryEdges: [] };
var expandedNodes = new Set();
// Set when the vis.Network instance was constructed while #mynetwork was display:none, leaving a
// degenerate camera transform. Cleared only by resizeDiagram's fit(), never fighting the user.
var diagramSizedWhileHidden = false;
// A fresh vis.Network opens at 1:1 on the origin, showing a handful of nodes, so only the FIRST
// render of an instance fits - a cluster expand or setting change must keep the user's pan/zoom.
var fitOnNextRender = false;

// Devices carrying an error-severity rule finding, marked with a border and never with a fill: the
// legend's fills already mean scanned / virtual chassis / unscanned / collapsed, and a second colour
// scheme over them would make a node's state unreadable. Rebuilt per render rather than watched,
// because the evaluation behind it is memoised per snapshot inside diagnostics.js.
var DIAG_ERROR_BORDER = '#c0392b';
var DIAG_ERROR_BORDER_WIDTH = 4;
// Marked device IP -> the distinct titles of the error rules that fired on it, so the tooltip can say
// WHICH rule without the drawer being opened. A Map rather than a Set, so has/size/delete read the same.
var diagnosticErrorIps = new Map();
var DIAG_TOOLTIP_TITLES = 5;

// The distinct error-rule titles in a device's findings, in first-seen order; [] when none is an error.
function errorRuleTitles(findings) {
    var titles = [];
    (findings || []).forEach(function (f) {
        if (!f || f.severity !== 'error') return;
        var title = String(f.title || f.ruleId || 'Rule error');
        if (titles.indexOf(title) === -1) titles.push(title);
    });
    return titles;
}

function diagnosticMarkTitle(titles) {
    if (!titles || !titles.length) return 'Errors found on this device - open it for details';
    var shown = titles.slice(0, DIAG_TOOLTIP_TITLES);
    var lines = ['Errors found on this device:'].concat(shown.map(function (t) { return '- ' + t; }));
    if (titles.length > shown.length) lines.push('+' + (titles.length - shown.length) + ' more - see the Diagnostics tab');
    return lines.join('\n');
}

// vis-network still receives a colour per node (its hit-testing and defaults read it), but the card
// itself is painted by deviceCtxRenderer from nodeVisuals, so these only need to be dark-theme sane.
function baseNodeColor(meta) {
    if (!meta || !meta.scanned) return { background: '#171b21', border: '#4a5261' };
    return { background: '#1f252e', border: '#3a4351' };
}

// The deferred callback repaints, which lands back here, so a snapshot whose evaluation never caches
// would schedule an idle pass per repaint forever. One pass may be in flight at a time, and a
// snapshot gets a bounded number of them - a rescan invalidates the cache and legitimately needs
// another, an evaluation that never caches must not spin.
var MARK_DEFER_ATTEMPTS = 3;
var markDeferrals = new WeakMap();   // snapshot -> {pending: bool, attempts: n}

// Through the drawer's adapter, which owns the "no engine, no snapshot" fallbacks and the merge of
// the findings index's device- and port-scoped answers.
function computeDiagnosticErrorIps() {
    var found = new Map();
    if (typeof window.deviceFindings !== 'function') return found;
    // The diagram is the default view, so this runs at page load, where a cold fleet-scale evaluation
    // is a second of dead page with nowhere to put a spinner. Draw unmarked and repaint from the idle
    // pass instead; a warm snapshot answers here and now.
    var snapshot = (typeof loadedSnapshots !== 'undefined' && loadedSnapshots[activeSnapshotIndex]) || null;
    if (snapshot && window.diagnosticsReady && !window.diagnosticsReady(snapshot)) {
        var state = markDeferrals.get(snapshot) || { pending: false, attempts: 0 };
        if (!state.pending && state.attempts < MARK_DEFER_ATTEMPTS && window.whenDiagnosticsReady) {
            state.pending = true;
            state.attempts += 1;
            markDeferrals.set(snapshot, state);
            window.whenDiagnosticsReady(snapshot, function () {
                state.pending = false;
                window.refreshDiagnosticMarks();
            });
        }
        return found;
    }
    if (snapshot) markDeferrals.delete(snapshot);   // evaluated: a later rescan starts fresh
    // Warning counts ride along as a property, so the error map keeps its shape for every caller that
    // reads only errors; the card's amber status dot reads this one.
    var warningCounts = new Map();
    found.warningCounts = warningCounts;
    (globalTopologyData || []).forEach(function (device) {
        if (!device || !device.DeviceIP) return;
        var findings = window.deviceFindings(device);
        var titles = errorRuleTitles(findings);
        if (titles.length) found.set(String(device.DeviceIP), titles);
        var warnings = (findings || []).filter(function (f) { return f && f.severity === 'warning'; }).length;
        if (warnings) warningCounts.set(String(device.DeviceIP), warnings);
    });
    return found;
}

// Applied wherever a device node's colour is written - the initial render, the VLAN filter's
// wholesale rewrite, a post-rescan refresh - so no repaint can quietly drop the mark.
function applyDiagnosticMark(row) {
    var marked = diagnosticErrorIps.has(String(row.id));
    row.borderWidth = marked ? DIAG_ERROR_BORDER_WIDTH : 1;
    // Both the tooltip and the border are rewritten rather than appended to, so a node that stops
    // carrying an error loses the mark and keeps the expand hint on the next repaint.
    var hint = expandedNodes.has(String(row.id)) ? 'Double-click to collapse' : null;
    row.title = marked ? ((hint ? hint + '\n' : '') + diagnosticMarkTitle(diagnosticErrorIps.get(String(row.id)))) : hint;
    if (marked) row.color = Object.assign({}, row.color, { border: DIAG_ERROR_BORDER });
    return row;
}

// Re-reads the findings and repaints the borders without rebuilding the graph, so the user's pan,
// zoom and expansion survive it.
window.refreshDiagnosticMarks = function() {
    diagnosticErrorIps = computeDiagnosticErrorIps();
    if (!nodesDataset) return diagnosticErrorIps.size;
    var updates = [];
    nodesDataset.get().forEach(function (node) {
        if (node.isCluster) return;
        updates.push(decorateDeviceRow(applyDiagnosticMark({ id: node.id, color: baseNodeColor(allNodeMeta.get(node.id)) })));
    });
    nodesDataset.update(updates);
    // A device's status may have changed, and with it which status layer it is in.
    window.applyDiagramLayers();
    // The Map draws the same health marks.
    if (typeof window.refreshMapMarkers === 'function') window.refreshMapMarkers();
    return diagnosticErrorIps.size;
};

// ---- Markers, labels, edge encodings and neighbourhood focus ----
// The marker is device-marker.js's (the Map draws the same one), its label is placed by
// label-declutter.js, and every link is styled by topology-style.js linkStyle (the Map's too).

// id -> a DeviceMarker entry plus its { model, layout, variants }: what deviceCtxRenderer paints.
// Kept outside the DataSet so dimming and focus are a repaint, not a dataset rewrite.
var nodeVisuals = new Map();
// The snapshot's devices by IP, for the member units a marker draws.
var graphDeviceByIp = new Map();
// IP -> how many links it has: one input to which labels win when space is short.
var nodeDegree = new Map();
var maxNodeDegree = 1;
// The marker's screen scale and level of detail at the current zoom (DeviceMarker.markerScale).
var markerSc = { k: 1, lod: 'full' };
// Sorted-IP-pair -> TopologyStyle.computeLinkDetails entry. Rebuilt with the graph and after a rescan.
var linkDetails = new Map();
// edge id -> { from, to, info, base: edgeStyle(), secondary }
var edgeBase = new Map();
var lastEdgeSig = new Map();
var vlanDimmedNodes = new Set();
var vlanEdgeTrunks = null;            // null = no VLAN filter; else edge id -> carries the VLAN
var hoverNodeId = null;
var focusKey = '';
var focusNodes = null;                // null = nothing focused; else the Set of emphasised node ids
var focusEdges = null;
var focusSingle = null;               // the one focused device, for its port labels
var currentScale = 1;
// Edges are drawn in world units, so their screen widths are re-derived as the zoom changes - in
// steps of ~15%, so a continuous zoom restyles the edges a handful of times rather than every frame.
var edgeScaleStep = 1;
function edgeScaleStepFor(scale) { return Math.pow(1.15, Math.round(Math.log(Math.max(scale, 1e-4)) / Math.log(1.15))); }
var FOCUS_DIM = 0.24;
var VLAN_DIM = 0.3;

// ---- Layers: topology-layers.js decides what a layer state hides; layers-panel.js owns the checkboxes ----
// Hiding is a `hidden` flag on the DataSet rows, never a re-layout, so every position stays put.
var layersPanel = null;               // null until the DOM is ready (and in node:test): everything shows
function layerOn(id) { return !layersPanel || layersPanel.on(id); }
var pathNodeIds = [];                 // a traced path's hops: shown whatever their layers say
var layerHidden = { nodes: new Set(), edges: new Set() };   // what the DataSets currently say
var layerRevealed = new Set();        // shown only because selected / on the path, though its layer is off
var layerKept = new Set();            // shown only as the end of a shown problem link
var lastRevealKey = '';
var layerFade = new Map();            // node id -> { from, to, start } while a toggle fades it
var layerFadeFrame = null;
var LAYER_FADE_MS = 160;
var lastLayerApplyMs = null;          // the last toggle's cost, for the perf check (__debug)

function layerFadeAlpha(id) {
    var f = layerFade.get(id);
    if (!f) return 1;
    var t = Math.min(1, (Date.now() - f.start) / LAYER_FADE_MS);
    t = 1 - (1 - t) * (1 - t);   // ease-out
    return f.from + (f.to - f.from) * t;
}

// One rAF loop for every fading node; a node that finished fading out is hidden in one batch.
function stepLayerFade() {
    layerFadeFrame = null;
    var now = Date.now(), hides = [];
    layerFade.forEach(function (f, id) {
        if (now - f.start < LAYER_FADE_MS) return;
        layerFade.delete(id);
        if (f.to === 0 && layerHidden.nodes.has(id)) hides.push({ id: id, hidden: true });
    });
    if (hides.length && nodesDataset) nodesDataset.update(hides);
    else if (network) network.redraw();
    if (layerFade.size) layerFadeFrame = requestAnimationFrame(stepLayerFade);
}

function startLayerFade(id, to) {
    layerFade.set(id, { from: layerFadeAlpha(id) === 1 && to === 1 ? 0 : layerFadeAlpha(id), to: to, start: Date.now() });
    if (!layerFadeFrame) layerFadeFrame = requestAnimationFrame(stepLayerFade);
}

function prefersReducedMotion() {
    return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

// The drawn items, classified the way topology-layers.js wants them.
function layerItems() {
    var nodes = [], edges = [];
    nodeVisuals.forEach(function (visual, id) { nodes.push({ id: id, visual: visual }); });
    edgeBase.forEach(function (e, id) {
        edges.push({ id: id, from: e.from, to: e.to, kind: e.base.kind, forced: highlightedPathEdgeIds.indexOf(id) !== -1 });
    });
    return { nodes: nodes, edges: edges };
}

function layerRevealIds() {
    var ids = [];
    try { if (network && network.getSelectedNodes) ids = network.getSelectedNodes().map(String); } catch (err) { ids = []; }
    return ids.concat(pathNodeIds.map(String));
}

function layerNote() {
    if (!layersPanel) return;
    var parts = [];
    if (layerRevealed.size) parts.push(layerRevealed.size + (layerRevealed.size === 1 ? ' device is' : ' devices are') + ' shown although its layer is off (selected, searched for or on the traced path).');
    if (layerKept.size) parts.push(layerKept.size + (layerKept.size === 1 ? ' device is' : ' devices are') + ' shown as the end of a problem link.');
    layersPanel.setNote(parts.join(' '));
}

// Sets `hidden` on freshly built rows before their one DataSet add, so a render stays one write each.
function applyLayerFlags(nodeRows, edgeRows) {
    var TL = window.TopologyLayers;
    layerHidden = { nodes: new Set(), edges: new Set() };
    layerRevealed = new Set(); layerKept = new Set();
    layerFade.clear();
    if (!TL) return;
    var items = layerItems();
    if (layersPanel) layersPanel.setCounts(TL.countLayers(items.nodes, items.edges));
    var vis = TL.computeVisibility(items.nodes, items.edges, layersPanel ? layersPanel.state.layers : null, layerRevealIds());
    nodeRows.forEach(function (row) { row.hidden = vis.hiddenNodes.has(String(row.id)); });
    edgeRows.forEach(function (row) { row.hidden = vis.hiddenEdges.has(String(row.id)); });
    layerHidden = { nodes: vis.hiddenNodes, edges: vis.hiddenEdges };
    layerRevealed = vis.revealed; layerKept = vis.kept;
    layerNote();
}

// A layer toggle, a preset, a selection or path change: rewrites only the rows whose `hidden` (or
// badge, width, dimming) changed, in one update per DataSet, and fades the nodes that come and go.
// opts: { animate, changed: [layer ids] }. Returns the milliseconds the DataSet work took.
window.applyDiagramLayers = function (opts) {
    var TL = window.TopologyLayers;
    if (!TL || !nodesDataset || !edgesDataset) return null;
    var t0 = (typeof performance !== 'undefined') ? performance.now() : Date.now();
    var changed = (opts && opts.changed) || [];
    var animate = !!(opts && opts.animate) && !!network && !prefersReducedMotion();
    var items = layerItems();
    var vis = TL.computeVisibility(items.nodes, items.edges, layersPanel ? layersPanel.state.layers : null, layerRevealIds());
    lastRevealKey = layerRevealIds().join(',');
    // Statuses arrive late (the diagnostics pass is deferred) and change on a rescan.
    if (layersPanel) layersPanel.setCounts(TL.countLayers(items.nodes, items.edges));

    var nodeUpdates = [];
    nodeVisuals.forEach(function (_, id) {
        var was = layerHidden.nodes.has(id), now = vis.hiddenNodes.has(id);
        if (was === now) return;
        if (now) {
            if (animate) startLayerFade(id, 0); else nodeUpdates.push({ id: id, hidden: true });
        } else {
            nodeUpdates.push({ id: id, hidden: false });
            if (animate) startLayerFade(id, 1);
        }
    });
    var badgesChanged = changed.indexOf('ov.badges') !== -1;
    var styleChanged = badgesChanged || changed.indexOf('ov.width') !== -1 || changed.indexOf('ov.focus') !== -1;
    if (styleChanged) lastEdgeSig.clear();
    var edgeUpdates = [];
    var TS = window.TopologyStyle;
    edgeBase.forEach(function (e, id) {
        var was = layerHidden.edges.has(id), now = vis.hiddenEdges.has(id);
        var row = null;
        if (was !== now) row = { id: id, hidden: now };
        if (badgesChanged) { row = row || { id: id }; row.label = layerOn('ov.badges') ? (TS.edgeBadge(e.info) || '') : ''; }
        if (row) edgeUpdates.push(row);
    });
    layerHidden = { nodes: vis.hiddenNodes, edges: vis.hiddenEdges };
    layerRevealed = vis.revealed; layerKept = vis.kept;
    if (nodeUpdates.length) nodesDataset.update(nodeUpdates);
    if (edgeUpdates.length) edgesDataset.update(edgeUpdates);
    if (styleChanged) restyleEdges();
    if (!nodeUpdates.length && !edgeUpdates.length && network && opts) network.redraw();
    layerNote();
    labelState.dirty = true;
    lastLayerApplyMs = ((typeof performance !== 'undefined') ? performance.now() : Date.now()) - t0;
    return lastLayerApplyMs;
};

function tooltipElement(html) {
    // vis-network shows a string title as plain text and an Element as-is. Every device-supplied value
    // in `html` is already escaped by TopologyStyle.
    if (typeof document === 'undefined' || !document.createElement) return html;
    var el = document.createElement('div');
    el.innerHTML = html;
    return el;
}

// A marker entry with its model, layout and label variants, computed once per visual.
function markerVisual(entry) {
    var DM = window.DeviceMarker;
    var model = DM.markerModel([entry]);
    return Object.assign({}, entry, { model: model, layout: DM.layout(model), variants: DM.labelVariants(model) });
}

// What a device's findings say, in the shape DeviceMarker.deviceEntry and the tooltip read.
function deviceDiag(ip) {
    var errors = diagnosticErrorIps.get(String(ip)) || [];
    var warnings = (diagnosticErrorIps.warningCounts && diagnosticErrorIps.warningCounts.get(String(ip))) || 0;
    return { errors: errors, warnings: warnings };
}
window.deviceDiag = deviceDiag;

function deviceVisual(meta, ip) {
    return markerVisual(window.DeviceMarker.deviceEntry({ ip: ip, meta: meta, device: graphDeviceByIp.get(String(ip)), diag: deviceDiag(ip) }));
}

// Turns a device row (already through applyDiagnosticMark) into a drawn card with a rich tooltip.
function decorateDeviceRow(row) {
    var id = String(row.id);
    var meta = allNodeMeta.get(id);
    var visual = deviceVisual(meta, id);
    nodeVisuals.set(id, visual);
    row.shape = 'custom';
    row.ctxRenderer = deviceCtxRenderer;
    var hint = expandedNodes.has(id) ? 'Double-click to collapse' : 'Click for details';
    row.title = tooltipElement(window.TopologyStyle.nodeTooltipHtml(meta || { ip: id }, visual.health, visual.diag, hint));
    return row;
}

function nodeDimFactor(id) {
    var f = 1;
    if (vlanDimmedNodes.has(id)) f = VLAN_DIM;
    if (focusNodes && !focusNodes.has(id) && layerOn('ov.focus')) f = Math.min(f, FOCUS_DIM);
    var blast = window.BlastRadiusView ? window.BlastRadiusView.diagramNodeAlpha(id) : null;   // blast-radius.js
    if (blast !== null) f = Math.min(f, blast);
    return f < 1 ? f : 0;
}

function deviceCtxRenderer(args) {
    var id = String(args.id);
    var visual = nodeVisuals.get(id);
    if (!visual) { visual = markerVisual(window.DeviceMarker.deviceEntry({ ip: id, meta: null })); nodeVisuals.set(id, visual); }
    var DM = window.DeviceMarker;
    var sc = markerSc, scale = currentScale || 1;
    var box = DM.iconBox(visual.layout, sc);
    return {
        drawNode: function () {
            var fade = layerFadeAlpha(id);
            if (fade <= 0.02) return;
            var alpha = (nodeDimFactor(id) || 1) * fade;
            DM.drawMarker(args.ctx, args.x, args.y, visual.model, visual.layout, {
                k: sc.k, lod: sc.lod, scale: scale, alpha: alpha,
                selected: !!args.state.selected, hover: !!args.state.hover || hoverNodeId === id,
                health: layerOn('ov.health'), revealed: layerRevealed.has(id),
            });
        },
        // The icon only: the label is placed (and hit-tested) apart from it.
        nodeDimensions: { width: box.w / scale, height: box.h / scale },
    };
}

function edgeRowFor(id) {
    var e = edgeBase.get(id);
    if (!e) return null;
    var TS = window.TopologyStyle;
    // The one link style both views use; the edge's screen width follows the marker scale.
    // History replay (replay.js): the link as it was at the replay time, or null to draw it as it is.
    var base = (window.MapReplayView && window.MapReplayView.active && window.MapReplayView.lineBase({ pairs: [TS.pairKey(e.from, e.to)], base: e.base, info: e.info })) || e.base;
    var st = TS.linkStyle(base, {
        surface: 'diagram', scale: edgeScaleStep,
        k: window.DeviceMarker.markerScale('diagram', edgeScaleStep).k,
        widthBySpeed: layerOn('ov.width'),
        path: highlightedPathEdgeIds.indexOf(id) !== -1,
        vlan: vlanEdgeTrunks ? !!vlanEdgeTrunks.get(id) : null,
        focus: (focusEdges && layerOn('ov.focus')) ? focusEdges.has(id) : null,
    });
    var blastFocus = window.BlastRadiusView ? window.BlastRadiusView.diagramEdgeFocus(e.from, e.to) : null;
    if (blastFocus !== null) st = TS.linkStyle(e.base, { surface: 'diagram', scale: edgeScaleStep, k: window.DeviceMarker.markerScale('diagram', edgeScaleStep).k, widthBySpeed: layerOn('ov.width'), focus: blastFocus });
    var labelColor = st.opacity < 0.5 ? 'rgba(159,176,198,0.15)' : '#9fb0c6';
    return {
        id: id, width: st.width, dashes: st.dashes,
        color: { color: st.color, highlight: st.color, hover: st.color, opacity: st.opacity },
        font: { color: labelColor },
    };
}

// Rewrites only the edges whose combined style changed, in one DataSet call.
function restyleEdges() {
    if (!edgesDataset) return;
    var updates = [];
    edgeBase.forEach(function (_, id) {
        var row = edgeRowFor(id);
        var sig = row.color.color + '|' + row.color.opacity + '|' + row.width + '|' + row.font.color + '|' + row.dashes;
        if (lastEdgeSig.get(id) === sig) return;
        lastEdgeSig.set(id, sig);
        updates.push(row);
    });
    if (updates.length) edgesDataset.update(updates);
}
window.diagramRestyleEdges = restyleEdges;

function nameOfIp(ip) {
    var meta = allNodeMeta.get(String(ip));
    return meta && meta.hostname && meta.hostname !== 'Unknown' ? meta.hostname : String(ip);
}

// A new edge row with its data-driven resting style, tooltip and LAG badge.
function buildEdgeRow(id, from, to, secondary) {
    var TS = window.TopologyStyle;
    var info = linkDetails.get(TS.pairKey(from, to)) || null;
    var base = TS.edgeStyle(info);
    edgeBase.set(id, { from: String(from), to: String(to), info: info, base: base, secondary: !!secondary });
    var row = edgeRowFor(id);
    lastEdgeSig.set(id, row.color.color + '|' + row.color.opacity + '|' + row.width + '|' + row.font.color + '|' + row.dashes);
    row.from = from; row.to = to;
    row.label = layerOn('ov.badges') ? (TS.edgeBadge(info) || undefined) : undefined;
    row.title = tooltipElement(TS.edgeTooltipHtml(info, nameOfIp));
    return row;
}

// The emphasised neighbourhood: the hovered node, else the selection. One selected device brings its
// neighbours; several (a drawn path) stand on their own.
function computeFocus() {
    if (!network) return;
    if (hoverNodeId && !nodeVisuals.has(hoverNodeId)) hoverNodeId = null;
    var ids = hoverNodeId ? [hoverNodeId] : network.getSelectedNodes().map(String);
    var key = ids.join(',');
    if (key === focusKey) return false;
    focusKey = key;
    if (!ids.length) { focusNodes = null; focusEdges = null; focusSingle = null; return true; }
    focusNodes = new Set(ids);
    focusEdges = new Set();
    focusSingle = ids.length === 1 ? ids[0] : null;
    if (focusSingle) {
        network.getConnectedNodes(focusSingle).forEach(function (n) { focusNodes.add(String(n)); });
        network.getConnectedEdges(focusSingle).forEach(function (e) { focusEdges.add(String(e)); });
    } else {
        edgeBase.forEach(function (e, id) { if (focusNodes.has(e.from) && focusNodes.has(e.to)) focusEdges.add(id); });
    }
    return true;
}

var focusRestylePending = false;
function onBeforeDrawing() {
    currentScale = network.getScale();
    markerSc = window.DeviceMarker.markerScale('diagram', currentScale);
    var step = edgeScaleStepFor(currentScale);
    var bandChanged = step !== edgeScaleStep;
    edgeScaleStep = step;
    // Selection also changes programmatically (search, the drawer, the path tool) without an event, so
    // it is read here; nodes repaint this frame, edges on the next.
    var focusChanged = computeFocus();
    if (focusChanged) labelState.dirty = true;
    if ((focusChanged || bandChanged) && !focusRestylePending) {
        focusRestylePending = true;
        setTimeout(function () { focusRestylePending = false; restyleEdges(); }, 0);
    }
    // A selection made while its layer is off (search, the drawer, a neighbour link) shows that device.
    if (layersPanel && layerRevealIds().join(',') !== lastRevealKey) {
        lastRevealKey = layerRevealIds().join(',');
        setTimeout(function () { window.applyDiagramLayers(); }, 0);
    }
    // At most once per frame, and only when the view or what ranks the labels changed.
    updateDiagramLabels();
}

// ---- device labels (label-declutter.js) ----
// Re-placed whenever the view moves (every frame of a continuous zoom or pan, inside the frame's own
// beforeDrawing, so never more than once a frame) or something that ranks them changes (hover,
// selection, a layer, a path, diagnostics). The last result feeds the next as its hysteresis.
var labelState = { key: '', dirty: true, placed: new Map(), stats: null, ms: 0, runs: 0 };
var labelMeasureCtx = null;
function labelMode() { return layersPanel && layersPanel.labelMode ? layersPanel.labelMode() : 'auto'; }
function measureLabelText(text, font) {
    if (!labelMeasureCtx) {
        var c = typeof document !== 'undefined' && document.createElement ? document.createElement('canvas') : null;
        labelMeasureCtx = c && c.getContext ? c.getContext('2d') : null;
    }
    if (!labelMeasureCtx) return String(text).length * 6.5;
    labelMeasureCtx.font = font;
    return labelMeasureCtx.measureText(text).width;
}
function updateDiagramLabels(force) {
    if (!network || typeof network.canvasToDOM !== 'function') return;
    var container = document.getElementById('mynetwork');
    var W = container ? container.clientWidth : 0, H = container ? container.clientHeight : 0;
    if (!W || !H) return;
    var origin = network.canvasToDOM({ x: 0, y: 0 });
    var s = currentScale;
    var key = s.toFixed(6) + ',' + origin.x.toFixed(1) + ',' + origin.y.toFixed(1) + ',' + W + 'x' + H + ',' + labelMode();
    if (!force && !labelState.dirty && key === labelState.key) return;
    var t0 = performance.now();
    labelState.key = key;
    labelState.dirty = false;
    var DM = window.DeviceMarker, LD = window.LabelDeclutter;
    var selected = new Set();
    try { network.getSelectedNodes().forEach(function (n) { selected.add(String(n)); }); } catch (err) { /* none */ }
    var onPath = new Set(pathNodeIds.map(String));
    var positions = network.getPositions();
    var items = [];
    nodeVisuals.forEach(function (v, id) {
        if (layerHidden.nodes.has(id) || layerFadeAlpha(id) <= 0.02) return;
        var p = positions[id];
        if (!p) return;
        var box = DM.iconBox(v.layout, markerSc);
        var isSel = selected.has(id), isHover = hoverNodeId === id, isPath = onPath.has(id);
        var meta = allNodeMeta.get(id);
        items.push({
            id: id, x: p.x * s + origin.x, y: p.y * s + origin.y, iw: box.w, ih: box.h,
            variants: v.variants, name: v.name, force: isSel || isHover || isPath,
            priority: LD.labelPriority({
                selected: isSel, hovered: isHover, onPath: isPath,
                health: layerOn('ov.health') ? v.health : 'ok',
                role: meta && meta.scanned ? window.GraphLayout.roleRank(meta.hostname) : 3,
                degree: nodeDegree.get(id) || 0, maxDegree: maxNodeDegree,
                stack: v.kind === 'cluster' ? 0 : v.units.length,
            }),
        });
    });
    // Nothing is labelled under the floating navigation ring or the open Layers panel.
    // An export render (renderDiagramToCanvas) has no overlays over it.
    var obstacles = exportRendering ? [] : LD.overlayRects(container, [document.getElementById('diagram-nav'),
        document.querySelector('#layers-diagram.open .layers-body'), document.querySelector('#layers-diagram:not(.open) .layers-pill'),
        document.getElementById('export-diagram')]);
    var res = LD.declutter(items, { measure: measureLabelText, width: W, height: H, mode: labelMode(), prev: labelState.placed, obstacles: obstacles });
    labelState.placed = res.placed;
    labelState.stats = res.stats;
    labelState.ms = performance.now() - t0;
    labelState.runs++;
}

function drawDiagramLabels(ctx) {
    if (!labelState.placed.size) return;
    var LD = window.LabelDeclutter;
    var ids = Array.from(labelState.placed.keys());
    var pos = network.getPositions(ids);
    ids.forEach(function (id) {
        var p = pos[id];
        if (!p || layerHidden.nodes.has(id)) return;
        var alpha = (nodeDimFactor(id) || 1) * layerFadeAlpha(id);
        if (alpha <= 0.02) return;
        LD.drawLabel(ctx, p.x, p.y, labelState.placed.get(id), currentScale, alpha);
    });
}

// Device labels, then the port names at both ends of the focused device's links (only while it is
// focused and legible).
function onAfterDrawing(ctx) {
    drawDiagramLabels(ctx);
    if (!focusSingle || currentScale < 0.45 || !focusEdges || !focusEdges.size || !layerOn('ov.ports')) return;
    var TS = window.TopologyStyle;
    var ids = [];
    focusEdges.forEach(function (id) { var e = edgeBase.get(id); if (e && e.info && !layerHidden.edges.has(id)) ids.push(id); });
    if (!ids.length) return;
    var nodeIds = new Set();
    ids.forEach(function (id) { var e = edgeBase.get(id); nodeIds.add(e.from); nodeIds.add(e.to); });
    // A hub's own ends crowd together, so a label that would overlap one already placed is skipped
    // (the edge tooltip still names both ports); the far ends are spread out and nearly always fit.
    var placed = [];
    var fits = function (x, y, w) {
        for (var i = 0; i < placed.length; i++) {
            var r = placed[i];
            if (Math.abs(r.x - x) < (r.w + w) / 2 + 2 && Math.abs(r.y - y) < (r.h + 16) / 2 + 2) return false;
        }
        placed.push({ x: x, y: y, w: w, h: 16 });
        return true;
    };
    var pos = network.getPositions(Array.from(nodeIds));
    // The markers and their labels are obstacles too: a pill must never cover a device's name.
    var iconWorld = function (n) {
        var v = nodeVisuals.get(n);
        var b = v ? window.DeviceMarker.iconBox(v.layout, markerSc) : { w: 60, h: 20 };
        return { w: b.w / currentScale, h: b.h / currentScale };
    };
    nodeIds.forEach(function (n) {
        if (!pos[n]) return;
        var b = iconWorld(n);
        placed.push({ x: pos[n].x, y: pos[n].y, w: b.w, h: b.h });
        var l = labelState.placed.get(n);
        if (l) placed.push({ x: pos[n].x + (l.x + l.w / 2) / currentScale, y: pos[n].y + (l.y + l.h / 2) / currentScale, w: l.w / currentScale, h: l.h / currentScale });
    });
    ctx.save();
    ctx.font = '600 10px "Segoe UI", Tahoma, Arial, sans-serif';
    ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    // Far ends first - one per neighbour, the more useful half when space runs out - then the
    // focused device's own ends. pair = [end the label sits at, the other end].
    var ends = [];
    ids.forEach(function (id) {
        var e = edgeBase.get(id);
        var self = e.from === focusSingle ? e.from : e.to, other = self === e.from ? e.to : e.from;
        ends.push({ e: e, pair: [other, self] });
    });
    ids.forEach(function (id) {
        var e = edgeBase.get(id);
        var self = e.from === focusSingle ? e.from : e.to, other = self === e.from ? e.to : e.from;
        ends.push({ e: e, pair: [self, other] });
    });
    ends.forEach(function (item) {
        var e = item.e, pair = item.pair;
        (function () {
            var p = pos[pair[0]], q = pos[pair[1]];
            if (!p || !q) return;
            var ports = pair[0] === e.info.a ? e.info.aPorts : e.info.bPorts;
            var text = TS.portSummary(ports);
            if (!text) return;
            var ib = iconWorld(pair[0]);
            var hw = ib.w / 2, hh = ib.h / 2;
            var dx = q.x - p.x, dy = q.y - p.y, len = Math.sqrt(dx * dx + dy * dy) || 1;
            var ux = dx / len, uy = dy / len;
            var exit = Math.min(Math.abs(ux) > 1e-6 ? hw / Math.abs(ux) : 1e9, Math.abs(uy) > 1e-6 ? hh / Math.abs(uy) : 1e9);
            var w = ctx.measureText(text).width + 10;
            // Just clear of the card, whichever way the link leaves it.
            var d = Math.min(exit + 6 + Math.abs(ux) * w / 2 + Math.abs(uy) * 8, len / 2 - 4);
            var x = p.x + ux * d, y = p.y + uy * d;
            if (!fits(x, y, w)) return;
            ctx.fillStyle = 'rgba(17,21,27,0.92)';
            ctx.strokeStyle = e.base.color;
            ctx.lineWidth = 1;
            ctx.beginPath();
            if (ctx.roundRect) ctx.roundRect(x - w / 2, y - 8, w, 16, 8); else ctx.rect(x - w / 2, y - 8, w, 16);
            ctx.fill(); ctx.stroke();
            ctx.fillStyle = '#dfe5ee';
            ctx.fillText(text, x, y + 0.5);
        })();
    });
    ctx.restore();
}

// A new snapshot every few minutes must not throw away the user's view. buildSwitchMap sets this, and
// the render after it keeps the cards where they are (drags and rotation included) when the visible
// tree is the one already drawn, and keeps the camera unless most of the devices are new.
var keepLayoutOnNextRender = false;
var lastLayoutKey = '';
function visibleLayoutKey(visible, settings) {
    return JSON.stringify(settings) + '#' + visible.visibleNodeIds.slice().sort().join(',') + '#'
        + visible.visibleEdges.map(function (e) { return e.from + '>' + e.to; }).sort().join(',');
}

// Read live from the DOM: the first render after page load can precede the input's change event.
function getClusterThreshold() {
    var el = document.getElementById('clusterThreshold');
    var n = el ? parseInt(el.value, 10) : NaN;
    return (Number.isFinite(n) && n >= 2) ? n : 50;
}

// undefined defers to graph-layout.js's own defaults when a field is missing or invalid.
function readPositiveIntSetting(id, min) {
    var el = document.getElementById(id);
    var n = el ? parseInt(el.value, 10) : NaN;
    return (Number.isFinite(n) && n >= min) ? n : undefined;
}
function getLayoutSettings() {
    return {
        nodeSpacing: readPositiveIntSetting('nodeSpacing', 20),
        leafSpacing: readPositiveIntSetting('leafSpacing', 20),
        minRadius: readPositiveIntSetting('minRadius', 20),
    };
}

// CDP/headless-browser verification needs to inspect internal state.
window.__debug = {
    get nodesDataset() { return nodesDataset; },
    get edgesDataset() { return edgesDataset; },
    get network() { return network; },
    get expandedNodes() { return expandedNodes; },
    get graphRoot() { return graphRoot; },
    get primaryTree() { return primaryTree; },
    get clusterThreshold() { return getClusterThreshold(); },
    get diagnosticErrorIps() { return diagnosticErrorIps; },
    get layersPanel() { return layersPanel; },
    get layerHidden() { return layerHidden; },
    get layerRevealed() { return layerRevealed; },
    get lastLayerApplyMs() { return lastLayerApplyMs; },
    get labelState() { return labelState; },
    get markerScale() { return markerSc; },
    get vlanDimmedNodes() { return vlanDimmedNodes; },
    updateLabels: function () { updateDiagramLabels(true); return labelState; },
};

// A failed vis.js load surfaces here rather than as a cryptic ReferenceError at first use.
document.addEventListener("DOMContentLoaded", function() {
    try {
        if (typeof vis !== 'undefined') {
            nodesDataset = new vis.DataSet();
            edgesDataset = new vis.DataSet();
        } else {
            throw new Error("Vis.js library failed to load. Check your internet connection or CDN.");
        }
    } catch (e) {
        window.onerror(e.message, "app.js", 0, 0, e);
    }
    var layersRoot = document.getElementById('layers-diagram');
    if (layersRoot && window.LayersPanel && window.TopologyLayers) {
        layersPanel = window.LayersPanel.create({
            root: layersRoot, spec: window.TopologyLayers.DIAGRAM_LAYERS, storageKey: window.TopologyLayers.DIAGRAM_KEY,
            // Open where the canvas has room beside it; a narrow window starts with the pill.
            defaultOpen: function () {
                var centre = document.getElementById('center-panel');
                return (centre && centre.clientWidth ? centre.clientWidth : window.innerWidth) >= 900;
            },
            onChange: function (state, changed) { window.applyDiagramLayers({ animate: true, changed: changed }); },
        });
    }
});

window.extractVlans = function() {
    allVlans.clear();
    globalTopologyData.forEach(device => {
        if (device.TrueClients) {
            window.asArray(device.TrueClients).forEach(c => {
                if (c.VLAN_Tag) {
                    allVlans.set(String(c.VLAN_Tag), c.VLAN_Name || "Unknown");
                }
            });
        }
    });

    var vlanSelect = document.getElementById('vlanFilter');
    // A single-device rescan rebuilds this list while the diagram keeps its dimming, so the selection
    // is carried across the rewrite rather than dropped back to ALL.
    var previous = vlanSelect.value;
    vlanSelect.innerHTML = '<option value="ALL">Show All VLANs</option>';

    if (allVlans.size > 0) {
        var sortedTags = Array.from(allVlans.keys()).sort((a,b) => Number(a) - Number(b));
        sortedTags.forEach(tag => {
            vlanSelect.innerHTML += `<option value="${esc(tag)}">VLAN ${esc(tag)} - ${esc(allVlans.get(tag))}</option>`;
        });
    }
    if (previous && Array.from(vlanSelect.options).some(o => o.value === previous)) vlanSelect.value = previous;
};

// Bumped by buildSwitchMap before it replaces the graph state. doRenderVisibleGraph re-checks after
// its await and bails rather than mixing an old visible set with new metadata.
var renderGeneration = 0;

// Node/edge metadata for the active snapshot; positions are computed by renderVisibleGraph.
window.buildSwitchMap = async function() {
    renderGeneration++;
    allNodeMeta.clear();
    allEdges = window.TopologyGraph.computeNeighborEdges(globalTopologyData);
    graphDeviceByIp = new Map(globalTopologyData.filter(function (d) { return d && d.DeviceIP; }).map(function (d) { return [String(d.DeviceIP), d]; }));
    nodeDegree = new Map();
    allEdges.forEach(function (e) {
        nodeDegree.set(String(e.from), (nodeDegree.get(String(e.from)) || 0) + 1);
        nodeDegree.set(String(e.to), (nodeDegree.get(String(e.to)) || 0) + 1);
    });
    maxNodeDegree = Math.max.apply(null, [1].concat(Array.from(nodeDegree.values())));

    // Copied in place rather than reassigned: other code holds a reference to this same Map.
    window.TopologyGraph.buildSwitchMapNodeMeta(globalTopologyData).forEach(function (meta, ip) {
        allNodeMeta.set(ip, meta);
    });

    // Entries that say "Also hide in Diagram" (map-hidden.js): the device, its links, and a neighbour
    // that was only there because of it, are left out of the Diagram as they are of the Map.
    if (window.MapHidden) {
        var diagramHidden = window.MapHidden.diagramHiddenIps(globalTopologyData);
        if (diagramHidden.size) {
            allEdges = allEdges.filter(function (e) { return !diagramHidden.has(String(e.from)) && !diagramHidden.has(String(e.to)); });
            var linked = new Set();
            allEdges.forEach(function (e) { linked.add(String(e.from)); linked.add(String(e.to)); });
            nodeDegree = new Map();
            allEdges.forEach(function (e) {
                nodeDegree.set(String(e.from), (nodeDegree.get(String(e.from)) || 0) + 1);
                nodeDegree.set(String(e.to), (nodeDegree.get(String(e.to)) || 0) + 1);
            });
            maxNodeDegree = Math.max.apply(null, [1].concat(Array.from(nodeDegree.values())));
            Array.from(allNodeMeta.keys()).forEach(function (ip) {
                var meta = allNodeMeta.get(ip);
                if (diagramHidden.has(ip) || (!meta.scanned && !linked.has(ip))) allNodeMeta.delete(ip);
            });
        }
        window.MapHidden.noteDiagramBuilt();
    }

    linkDetails = window.TopologyStyle.computeLinkDetails(globalTopologyData);
    hoverNodeId = null; focusKey = ''; focusNodes = null; focusEdges = null; focusSingle = null;

    var nodeIds = Array.from(allNodeMeta.keys());
    // Rooted on the core where the hostnames say which that is, so the radial layout reads
    // core -> distribution -> access outward. Unscanned neighbours never root the diagram.
    graphRoot = window.GraphLayout.computeGraphRoot(nodeIds, allEdges, function (id) {
        var meta = allNodeMeta.get(id);
        return meta && meta.scanned ? window.GraphLayout.roleRank(meta.hostname) : 3;
    });
    primaryTree = window.GraphLayout.buildPrimaryTree(nodeIds, allEdges, graphRoot);
    // Clusters the user opened stay open while their device is still in the fleet.
    var wasExpanded = expandedNodes;
    expandedNodes = new Set();
    wasExpanded.forEach(function (id) { if (allNodeMeta.has(id)) expandedNodes.add(id); });

    // One vis.Network for the page's life: a snapshot change rewrites its datasets, and the render
    // keeps the layout and camera (keepLayoutOnNextRender).
    keepLayoutOnNextRender = network !== null;
    if (network === null) createNetwork();
    await window.renderVisibleGraph();
};

function createNetwork() {
    var container = document.getElementById('mynetwork');
    // While display:none, clientWidth/Height read 0 and vis fits against that. The canvas size
    // self-corrects once visible; the pan/zoom transform does not - resizeDiagram fixes it.
    diagramSizedWhileHidden = (container.clientWidth === 0 || container.clientHeight === 0);
    network = new vis.Network(container, { nodes: nodesDataset, edges: edgesDataset }, {
        layout: { hierarchical: false },
        physics: { enabled: false },
        // A gentle, consistent bend: enough to separate a link from a spoke it crosses, never a loop.
        edges: {
            smooth: { enabled: true, type: 'curvedCW', roundness: 0.08 },
            chosen: false, selectionWidth: 0, hoverWidth: 0,
            font: { size: 10, face: 'Segoe UI, Tahoma, Arial, sans-serif', strokeWidth: 4, strokeColor: '#11151b', align: 'horizontal' },
        },
        // Every device and group is a custom-drawn card (deviceCtxRenderer); selection is the card's
        // own green ring, the Map marker's selected green, rather than a fill change.
        nodes: { shape: 'custom', ctxRenderer: deviceCtxRenderer, chosen: false },
        // bindToWindow: false - vis binds keyboard shortcuts to window, eating "-" in text fields.
        // navigationButtons: false - replaced by #diagram-nav, which adds rotation and doesn't clip.
        // selectConnectedEdges/hoverConnectedEdges: false - the focus logic below owns edge emphasis.
        interaction: { navigationButtons: false, keyboard: { bindToWindow: false }, hover: true, dragNodes: true,
            selectConnectedEdges: false, hoverConnectedEdges: false, tooltipDelay: 250 },
    });
    network.on('beforeDrawing', onBeforeDrawing);
    network.on('afterDrawing', onAfterDrawing);
    if (window.BlastRadiusView) window.BlastRadiusView.attachDiagram(network);   // "What if this fails?"
    network.on('hoverNode', function (params) { hoverNodeId = String(params.node); labelState.dirty = true; network.redraw(); });
    network.on('blurNode', function () { hoverNodeId = null; labelState.dirty = true; network.redraw(); });
    // A dragged node moves without the view moving.
    network.on('dragging', function (params) { if (params.nodes && params.nodes.length) labelState.dirty = true; });
    // vis sends no blurNode when the pointer leaves the canvas straight off a node.
    container.addEventListener('mouseleave', function () {
        if (hoverNodeId !== null && network) { hoverNodeId = null; labelState.dirty = true; network.redraw(); }
    });
    fitOnNextRender = true;
    window.buildDiagramNav();
    // "selectNode" doesn't fire for a blank click, but "click" does, so close the drawer here.
    network.on("click", function (params) {
        if (params.nodes.length === 0 && params.edges.length === 0) window.closeDrawer();
    });
    network.on("selectNode", function (params) {
        if (params.nodes.length === 0) return;
        var id = params.nodes[0];
        var meta = allNodeMeta.get(id);
        if (meta) { window.openRightDrawer(id); return; }
        // No metadata means this is a cluster placeholder, not a device.
        var clusterParentId = id.startsWith('cluster:') ? id.slice('cluster:'.length) : null;
        if (clusterParentId) {
            expandedNodes.add(clusterParentId);
            window.renderVisibleGraph();
        }
    });
    network.on("doubleClick", function (params) {
        if (params.nodes.length === 0) return;
        var id = params.nodes[0];
        // Only way to undo a manual expand short of reloading the file.
        if (expandedNodes.has(id)) {
            expandedNodes.delete(id);
            window.renderVisibleGraph();
        }
    });
}

// Recomputes the visible subgraph and lays it out. Owns the progress bar so every caller is covered.
var renderChain = Promise.resolve();
window.renderVisibleGraph = function() {
    // A prior rejection is swallowed before chaining, so one failed render can't wedge the rest.
    var thisRender = renderChain.catch(() => {}).then(doRenderVisibleGraph);
    renderChain = thisRender;
    thisRender.catch(err => { console.error('renderVisibleGraph failed:', err); });
    return thisRender;
};

async function doRenderVisibleGraph() {
    var myGeneration = renderGeneration;
    window.showProgress("Computing layout...", 100, true);
    await nextPaint();
    // try/finally so a throw can't leave the overlay stuck at "Computing layout...".
    try {
        var visible = window.GraphLayout.computeVisibleTree(graphRoot, primaryTree.childrenOf, expandedNodes, getClusterThreshold(), primaryTree.extraRoots);
        var layoutSettings = getLayoutSettings();
        var layoutKey = visibleLayoutKey(visible, layoutSettings);
        var keepLayout = keepLayoutOnNextRender;
        keepLayoutOnNextRender = false;
        var drawn = keepLayout && network && typeof network.getPositions === 'function' ? network.getPositions() : null;
        var positions;
        if (drawn && layoutKey === lastLayoutKey && visible.visibleNodeIds.every(function (id) { return drawn[id]; })) {
            positions = new Map(visible.visibleNodeIds.map(function (id) { return [id, drawn[id]]; }));
        } else {
            positions = await window.RadialLayout.computeLayout(visible.visibleNodeIds, visible.visibleEdges, layoutSettings);
            if (drawn) {
                var kept = visible.visibleNodeIds.filter(function (id) { return drawn[id]; }).length;
                if (kept * 2 < visible.visibleNodeIds.length) fitOnNextRender = true;
            }
        }
        // buildSwitchMap ran during the await, so the graph state no longer matches `visible`.
        if (myGeneration !== renderGeneration) return;
        lastLayoutKey = layoutKey;

        diagnosticErrorIps = computeDiagnosticErrorIps();
        nodesDataset.clear(); edgesDataset.clear();
        nodeVisuals.clear(); edgeBase.clear(); lastEdgeSig.clear();
        // The hovered node may not survive the re-render (a cluster expand or collapse), and vis sends
        // no blurNode for a node it removed.
        hoverNodeId = null;
        focusKey = ''; focusNodes = null; focusEdges = null; focusSingle = null;
        // Edge ids are reissued per render, so a drawn path's ids would now name other links.
        highlightedPathEdgeIds = [];
        pathNodeIds = [];

        // Added in one call each: vis redraws synchronously per dataset change and queues a repeat
        // via rAF, so n individual adds cost ~2n full repaints.
        var nodeRows = [], edgeRows = [];

        visible.visibleNodeIds.forEach(id => {
            var pos = positions.get(id) || { x: 0, y: 0 };
            var meta = allNodeMeta.get(id);
            if (meta) {
                nodeRows.push(decorateDeviceRow(applyDiagnosticMark({
                    id: id, label: meta.label, shape: 'custom', isStack: meta.isStack,
                    color: baseNodeColor(meta),
                    vlanCache: meta.vlanCache, x: pos.x, y: pos.y, physics: false,
                    title: expandedNodes.has(id) ? 'Double-click to collapse' : undefined,
                })));
            } else {
                var cluster = visible.clusters.get(id);
                nodeVisuals.set(id, markerVisual(window.DeviceMarker.clusterEntry(id, cluster.memberIds.length)));
                nodeRows.push({
                    id: id, label: `+${cluster.memberIds.length} devices`, shape: 'custom', ctxRenderer: deviceCtxRenderer, isCluster: true,
                    // Drawn amber by the card renderer; selected, it keeps its amber with the selection ring.
                    color: { background: '#2a2617', border: '#d9b34e', highlight: { background: '#2a2617', border: '#d9b34e' } },
                    title: tooltipElement('<div class="topo-tip"><div class="topo-tip-title">' + cluster.memberIds.length + ' devices collapsed here</div><div class="topo-tip-hint">Click to expand</div></div>'),
                    vlanCache: [], x: pos.x, y: pos.y, physics: false,
                });
            }
        });

        // Order-independent endpoint pairs, so a rerouted secondary edge can be spotted as a duplicate.
        var primaryPairs = new Set();
        visible.visibleEdges.forEach((e, i) => {
            edgeRows.push(buildEdgeRow(`primary-${i}`, e.from, e.to, false));
            var pKey = e.from < e.to ? e.from + '|' + e.to : e.to + '|' + e.from;
            primaryPairs.add(pKey);
        });

        var visibleSet = new Set(visible.visibleNodeIds);
        var seenSecondary = new Set();
        primaryTree.secondaryEdges.forEach((e, i) => {
            // A hidden endpoint reroutes to its cluster placeholder rather than being dropped.
            var from = visibleSet.has(e.from) ? e.from : visible.hiddenNodeToCluster.get(e.from);
            var to = visibleSet.has(e.to) ? e.to : visible.hiddenNodeToCluster.get(e.to);
            if (!from || !to || from === to) return;
            // Several hidden nodes can reroute to the same placeholder, so dedupe on the resolved
            // pair and skip pairs a primary edge already drew.
            var key = from < to ? from + '|' + to : to + '|' + from;
            if (seenSecondary.has(key) || primaryPairs.has(key)) return;
            seenSecondary.add(key);
            edgeRows.push(buildEdgeRow(`secondary-${i}`, from, to, true));
        });

        // Layers set `hidden` on the rows themselves, so hiding costs no extra DataSet write.
        applyLayerFlags(nodeRows, edgeRows);
        nodesDataset.add(nodeRows);
        edgesDataset.add(edgeRows);
        labelState.dirty = true;

        if (fitOnNextRender) {
            fitOnNextRender = false;
            // A display:none container measures 0; resizeDiagram owns that case.
            if (!diagramSizedWhileHidden) { network.fit(); if (typeof fitDiagram === 'function') fitDiagram(); }
        }

        var vlanFilterEl = document.getElementById('vlanFilter');
        if (vlanFilterEl && vlanFilterEl.value !== 'ALL') { window.applyVlanFilter(); }
    } finally {
        window.hideProgress();
    }
}

// Per-node "which VLANs are reachable through here": local client VLANs unioned with every VLAN
// under its primary-tree children - the only trunk signal available, since the crawler records
// per-client MAC-table tags, not trunk config. Walks the full childrenOf, not the visible subset.
function computeSubtreeVlanSets() {
    var result = new Map();
    function visit(id) {
        if (result.has(id)) return result.get(id);
        var meta = allNodeMeta.get(id);
        var set = new Set(meta ? meta.vlanCache : []);
        result.set(id, set); // set before recursing so a cyclic childrenOf can't loop forever
        (primaryTree.childrenOf.get(id) || []).forEach(childId => {
            visit(childId).forEach(v => set.add(v));
        });
        return set;
    }
    if (graphRoot) visit(graphRoot);
    // Disconnected islands are separate trees graphRoot's recursion never reaches.
    (primaryTree.extraRoots || []).forEach(r => visit(r));
    // Safety net: anything still unreached gets its local VLANs rather than an undefined lookup.
    allNodeMeta.forEach((meta, id) => { if (!result.has(id)) result.set(id, new Set(meta.vlanCache || [])); });
    return result;
}

// subtreeVlanSets is keyed by real device ids, so a `cluster:X` placeholder maps back to X. Without
// this, an edge with two synthetic endpoints always misses.
function vlanSetKeyFor(id) {
    var s = String(id);
    return s.indexOf('cluster:') === 0 ? s.slice('cluster:'.length) : s;
}

function edgeTrunksVlan(subtreeVlanSets, fromId, toId, vlanTag) {
    var fromSet = subtreeVlanSets.get(vlanSetKeyFor(fromId));
    var toSet = subtreeVlanSets.get(vlanSetKeyFor(toId));
    return !!((fromSet && fromSet.has(vlanTag)) || (toSet && toSet.has(vlanTag)));
}

window.applyVlanFilter = function() {
    // Map first: if the diagram work below throws, a user on Map view still sees the filter.
    if (typeof window.renderMapMarkers === 'function') window.renderMapMarkers();

    var selectedVlan = document.getElementById('vlanFilter').value;
    // Dimming is a repaint of the cards (nodeDimFactor) plus an edge restyle - the node rows keep
    // their data, so the selection ring and health accents survive the filter.
    vlanDimmedNodes = new Set();
    vlanEdgeTrunks = null;
    if (selectedVlan !== "ALL") {
        var tag = selectedVlan.toString();
        nodesDataset.get().forEach(node => {
            // Collapsed groups have no VLAN data of their own, so keep their styling.
            if (node.isCluster) return;
            if (!(node.vlanCache && node.vlanCache.includes(tag))) vlanDimmedNodes.add(String(node.id));
        });
        var subtreeVlanSets = computeSubtreeVlanSets();
        vlanEdgeTrunks = new Map();
        edgeBase.forEach((e, id) => { vlanEdgeTrunks.set(id, edgeTrunksVlan(subtreeVlanSets, e.from, e.to, tag)); });
    }
    restyleEdges();
    if (network) network.redraw();

    if (currentSelectedNodeData) window.openRightDrawer(currentSelectedNodeData.DeviceIP);
};

// Refreshes one node after a rescan, without rebuilding the whole graph. .update() no-ops for a node
// in a collapsed cluster, which is correct.
window.refreshNodeVisual = function(ip) {
    var device = globalTopologyData.find(d => d && String(d.DeviceIP) === String(ip));
    if (!device) return;

    var switchIp = String(device.DeviceIP);
    graphDeviceByIp.set(switchIp, device);
    // The same construction buildSwitchMap uses, from this device alone - always scanned:true, so a
    // rescan also promotes a gray unscanned placeholder.
    var meta = window.TopologyGraph.buildSwitchMapNodeMeta([device]).get(switchIp);
    if (!meta) return;
    allNodeMeta.set(switchIp, meta);
    // Its ports, speeds and STP states may have changed, and with them its links' styles.
    linkDetails = window.TopologyStyle.computeLinkDetails(globalTopologyData);
    edgeBase.forEach(function (e) {
        e.info = linkDetails.get(window.TopologyStyle.pairKey(e.from, e.to)) || null;
        e.base = window.TopologyStyle.edgeStyle(e.info);
    });

    // A rescan replaces this device's data and invalidates the evaluation, so the mark set predates the
    // findings it stands for - the rescanned device is the one node whose mark can now be wrong. Its own
    // membership is re-read here when the new evaluation is already warm; when it is not, the deferred
    // repaint that computeDiagnosticErrorIps schedules covers the whole fleet anyway.
    var rescannedSnapshot = (typeof loadedSnapshots !== 'undefined' && loadedSnapshots[activeSnapshotIndex]) || null;
    if (typeof window.deviceFindings === 'function'
        && (!rescannedSnapshot || !window.diagnosticsReady || window.diagnosticsReady(rescannedSnapshot))) {
        var stillErrored = errorRuleTitles(window.deviceFindings(device));
        if (stillErrored.length) diagnosticErrorIps.set(switchIp, stillErrored);
        else diagnosticErrorIps.delete(switchIp);
    }

    if (nodesDataset && nodesDataset.get(switchIp)) {
        // Always scanned:true, so this also promotes a gray unscanned placeholder.
        nodesDataset.update(decorateDeviceRow(applyDiagnosticMark({
            id: switchIp, label: meta.label, shape: meta.shape, isStack: meta.isStack,
            color: baseNodeColor(meta),
            vlanCache: meta.vlanCache,
        })));
    }
    lastEdgeSig.clear();
    restyleEdges();
    window.applyDiagramLayers();
};

// Section 6.2's answer drawn on the diagram: the consecutive device pairs of one path. Styling only -
// no dataset rebuild, so the user's pan, zoom and expansion survive it. A hop whose devices are inside
// a collapsed cluster has no edge to colour and is silently not drawn, which is why the hop TABLE, not
// the diagram, is the authoritative report.
var highlightedPathEdgeIds = [];

function edgePairKey(from, to) {
    return from < to ? from + '|' + to : to + '|' + from;
}

window.clearPathHighlight = function() {
    if (typeof window.clearMapPath === 'function') window.clearMapPath();
    if (!highlightedPathEdgeIds.length && !pathNodeIds.length) return;
    highlightedPathEdgeIds = [];
    pathNodeIds = [];
    // edgeRowFor folds the VLAN filter's styling back in, so nothing has to be handed back to it.
    restyleEdges();
    window.applyDiagramLayers();
};

window.highlightPathOnDiagram = function(deviceIps) {
    window.clearPathHighlight();
    // The Map draws the same path (its links cyan, its devices ringed).
    if (typeof window.highlightPathOnMap === 'function' && deviceIps && deviceIps.length >= 2) window.highlightPathOnMap(deviceIps);
    if (!edgesDataset || !nodesDataset || !deviceIps || deviceIps.length < 2) return 0;
    var wanted = new Set();
    for (var i = 1; i < deviceIps.length; i++) wanted.add(edgePairKey(String(deviceIps[i - 1]), String(deviceIps[i])));
    edgeBase.forEach(function (e, id) {
        if (wanted.has(edgePairKey(e.from, e.to))) highlightedPathEdgeIds.push(id);
    });
    restyleEdges();
    var present = deviceIps.filter(function (ip) { return nodesDataset.get(String(ip)); }).map(String);
    // The path's hops and links show even where their layers are off.
    pathNodeIds = present;
    window.applyDiagramLayers();
    if (network && present.length) network.selectNodes(present, false);
    return highlightedPathEdgeIds.length;
};

window.setClusterThreshold = function(value) {
    var n = parseInt(value, 10);
    if (!Number.isFinite(n) || n < 2) return;
    window.renderVisibleGraph();
};

// No argument needed: getLayoutSettings re-reads the value live at render time.
window.setLayoutSetting = function() {
    window.renderVisibleGraph();
};

// Corrects a diagram built while #mynetwork was hidden. fit() is gated on diagramSizedWhileHidden
// because running it unconditionally would reset the user's pan/zoom on every view switch.
window.resizeDiagram = function() {
    if (!network) return;
    network.setSize('100%', '100%');
    network.redraw();
    if (diagramSizedWhileHidden) {
        network.fit();
        fitDiagram();
        diagramSizedWhileHidden = false;
    }
};

// vis's own fit() frames every node, hidden ones included, against the whole canvas - part of which
// the open Layers panel covers. This frames the SHOWN cards in the uncovered part, tighter than vis's
// margin, so the default view is as large as it can be. A no-op where the network has no camera API
// (node:test's stub) or nothing is shown.
var FIT_PAD_PX = 28;
var FIT_MAX_SCALE = 1.1;
function fitDiagram(animation) {
    if (!network || typeof network.moveTo !== 'function' || typeof network.getPositions !== 'function') return false;
    var container = document.getElementById('mynetwork');
    var cw = container ? container.clientWidth : 0, ch = container ? container.clientHeight : 0;
    if (!cw || !ch) return false;
    var positions = network.getPositions();
    var minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    Object.keys(positions).forEach(function (id) {
        if (layerHidden.nodes.has(String(id))) return;
        var p = positions[id], v = nodeVisuals.get(String(id));
        var hw = (v && v.layout ? v.layout.w : 130) / 2 + 20;
        minX = Math.min(minX, p.x - hw); maxX = Math.max(maxX, p.x + hw);
        // The name hangs under the card at middle zoom.
        minY = Math.min(minY, p.y - 26); maxY = Math.max(maxY, p.y + 64);
    });
    if (!isFinite(minX)) return false;
    // Room the open Layers panel takes on the right, when it actually overlaps the canvas.
    var reserve = 0;
    var panelBody = document.querySelector('#layers-diagram.open .layers-body');
    if (panelBody && container && document.getElementById('center-panel').classList.contains('view-diagram')) {
        var pr = panelBody.getBoundingClientRect(), cr = container.getBoundingClientRect();
        if (pr.width && pr.left < cr.right && pr.left > cr.left + cw / 2) reserve = cr.right - pr.left + 8;
    }
    // #mynetwork is 100% of the centre column but sits under the view tabs, so its bottom strip is
    // off-screen: frame against the part that shows.
    var visH = ch, centre = document.getElementById('center-panel');
    if (container && centre) {
        var crect = container.getBoundingClientRect(), prect = centre.getBoundingClientRect();
        if (prect.bottom > crect.top) visH = Math.min(ch, prect.bottom - crect.top);
    }
    var availW = Math.max(cw - reserve - 2 * FIT_PAD_PX, cw * 0.4), availH = visH - 2 * FIT_PAD_PX;
    var scale = Math.min(availW / Math.max(1, maxX - minX), availH / Math.max(1, maxY - minY), FIT_MAX_SCALE);
    var cx = (minX + maxX) / 2 + (reserve / 2) / scale, cy = (minY + maxY) / 2 + ((ch - visH) / 2) / scale;
    network.moveTo({ position: { x: cx, y: cy }, scale: scale, animation: animation || false });
    return true;
}
window.fitDiagram = fitDiagram;

// ---- Diagram navigation widget (#diagram-nav) ----
// A ring of eight segments (pan, zoom, rotate) around a "fit to view" centre. Lives in
// #center-panel, so it survives graph rebuilds.
var DIAGRAM_NAV_STEP_PX = 120;      // pan distance per tick, in screen pixels
var DIAGRAM_NAV_ZOOM = 1.18;
var DIAGRAM_NAV_ROTATE_DEG = 15;

window.buildDiagramNav = function() {
    var host = document.getElementById('diagram-nav');
    if (!host || host.dataset.built) return;
    host.dataset.built = '1';
    var C = 75, R = 72, r = 32;   // centre, outer radius, inner (button) radius
    // Clockwise from the top.
    var segs = [
        { a: 'up',      glyph: 'M-6,3 L0,-3 L6,3' },
        { a: 'rotcw',   glyph: 'M-5,4 A7,7 0 1 1 5,-2 M5,-2 L5,-7 M5,-2 L0,-2' },
        { a: 'right',   glyph: 'M-3,-6 L3,0 L-3,6' },
        { a: 'zoomin',  glyph: 'M0,-6 V6 M-6,0 H6 M0,0 m-9,0 a9,9 0 1 0 18,0 a9,9 0 1 0 -18,0' },
        { a: 'down',    glyph: 'M-6,-3 L0,3 L6,-3' },
        { a: 'zoomout', glyph: 'M-6,0 H6 M0,0 m-9,0 a9,9 0 1 0 18,0 a9,9 0 1 0 -18,0' },
        { a: 'left',    glyph: 'M3,-6 L-3,0 L3,6' },
        { a: 'rotccw',  glyph: 'M5,4 A7,7 0 1 0 -5,-2 M-5,-2 L-5,-7 M-5,-2 L0,-2' },
    ];
    var titles = { up: 'Pan up', down: 'Pan down', left: 'Pan left', right: 'Pan right', zoomin: 'Zoom in', zoomout: 'Zoom out', rotcw: 'Rotate clockwise', rotccw: 'Rotate counter-clockwise' };
    var polar = function (rad, deg) { var t = (deg - 90) * Math.PI / 180; return [C + rad * Math.cos(t), C + rad * Math.sin(t)]; };
    var f = function (v) { return v.toFixed(2); };
    var html = '<svg viewBox="0 0 150 150" xmlns="http://www.w3.org/2000/svg">';
    segs.forEach(function (s, i) {
        var a0 = i * 45 - 22.5, a1 = a0 + 45, mid = a0 + 22.5;
        var o0 = polar(R, a0), o1 = polar(R, a1), i0 = polar(r + 2, a0), i1 = polar(r + 2, a1);
        var d = 'M' + f(o0[0]) + ',' + f(o0[1]) + ' A' + R + ',' + R + ' 0 0 1 ' + f(o1[0]) + ',' + f(o1[1]) +
                ' L' + f(i1[0]) + ',' + f(i1[1]) + ' A' + (r + 2) + ',' + (r + 2) + ' 0 0 0 ' + f(i0[0]) + ',' + f(i0[1]) + ' Z';
        var g = polar((R + r + 2) / 2, mid);
        html += '<path class="nav-seg" data-action="' + s.a + '" d="' + d + '"><title>' + titles[s.a] + '</title></path>' +
                '<path class="nav-glyph" transform="translate(' + f(g[0]) + ',' + f(g[1]) + ')" d="' + s.glyph + '"></path>';
    });
    html += '<circle class="nav-center" data-action="fit" cx="' + C + '" cy="' + C + '" r="' + r + '"><title>Fit whole diagram</title></circle>' +
            '<path class="nav-glyph" transform="translate(' + C + ',' + C + ')" d="M-9,-3 V-9 H-3 M3,-9 H9 V-3 M9,3 V9 H3 M-3,9 H-9 V3"></path>' +
            '<circle class="nav-ring" cx="' + C + '" cy="' + C + '" r="' + R + '"></circle></svg>';
    host.innerHTML = html;

    var holdTimer = null, heldEl = null;
    var stop = function () { if (holdTimer) { clearInterval(holdTimer); holdTimer = null; } if (heldEl) { heldEl.classList.remove('held'); heldEl = null; } };
    host.addEventListener('mousedown', function (ev) {
        var el = ev.target.closest('[data-action]');
        if (!el || !network) return;
        ev.preventDefault();
        stop();
        var action = el.dataset.action;
        window.diagramNavAction(action);
        if (action === 'fit' || action === 'rotcw' || action === 'rotccw') return;
        heldEl = el; el.classList.add('held');
        holdTimer = setInterval(function () { window.diagramNavAction(action); }, 140);
    });
    document.addEventListener('mouseup', stop);
    window.addEventListener('blur', stop);
    host.addEventListener('mouseleave', stop);
};

window.diagramNavAction = function(action) {
    if (!network) return;
    var scale = network.getScale();
    var view = network.getViewPosition();
    var anim = { duration: 120, easingFunction: 'linear' };
    switch (action) {
        case 'up':    network.moveTo({ position: { x: view.x, y: view.y - DIAGRAM_NAV_STEP_PX / scale }, animation: anim }); break;
        case 'down':  network.moveTo({ position: { x: view.x, y: view.y + DIAGRAM_NAV_STEP_PX / scale }, animation: anim }); break;
        case 'left':  network.moveTo({ position: { x: view.x - DIAGRAM_NAV_STEP_PX / scale, y: view.y }, animation: anim }); break;
        case 'right': network.moveTo({ position: { x: view.x + DIAGRAM_NAV_STEP_PX / scale, y: view.y }, animation: anim }); break;
        case 'zoomin':  network.moveTo({ scale: scale * DIAGRAM_NAV_ZOOM, animation: anim }); break;
        case 'zoomout': network.moveTo({ scale: scale / DIAGRAM_NAV_ZOOM, animation: anim }); break;
        case 'fit': if (!fitDiagram({ duration: 400, easingFunction: 'easeInOutQuad' })) network.fit({ animation: { duration: 400, easingFunction: 'easeInOutQuad' } }); break;
        case 'rotcw':  rotateDiagram(DIAGRAM_NAV_ROTATE_DEG); break;
        case 'rotccw': rotateDiagram(-DIAGRAM_NAV_ROTATE_DEG); break;
    }
};

// vis-network has no camera rotation, so the layout itself is rotated around the view centre.
// Physics is off, so the new coordinates stick; any re-layout resets the angle.
function rotateDiagram(deg) {
    var rad = deg * Math.PI / 180, cos = Math.cos(rad), sin = Math.sin(rad);
    var centre = network.getViewPosition();
    var positions = network.getPositions();
    Object.keys(positions).forEach(function (id) {
        var p = positions[id], dx = p.x - centre.x, dy = p.y - centre.y;
        network.moveNode(id, centre.x + dx * cos - dy * sin, centre.y + dx * sin + dy * cos);
    });
}

// ---- Export (export.js): the shown diagram as data, and the canvas re-rendered off-screen ----

// The shown devices and links with their current positions, what export-svg.js and export-drawio.js
// build from. Hidden layers stay out; a link is in only if both its ends are.
window.diagramExportScene = function () {
    if (!network || typeof network.getPositions !== 'function') return null;
    var positions = network.getPositions();
    var TS = window.TopologyStyle, LD = window.LabelDeclutter;
    var nodes = [], shown = new Set();
    nodeVisuals.forEach(function (v, id) {
        var p = positions[id];
        if (!p || layerHidden.nodes.has(id)) return;
        shown.add(id);
        var meta = allNodeMeta.get(id);
        nodes.push({
            id: id, x: p.x, y: p.y, model: v.model, layout: v.layout, variants: v.variants, meta: meta || null,
            priority: LD.labelPriority({ health: layerOn('ov.health') ? v.health : 'ok',
                role: meta && meta.scanned ? window.GraphLayout.roleRank(meta.hostname) : 3,
                degree: nodeDegree.get(id) || 0, maxDegree: maxNodeDegree, stack: v.kind === 'cluster' ? 0 : v.units.length }),
        });
    });
    var edges = [];
    edgeBase.forEach(function (e, id) {
        if (layerHidden.edges.has(id) || !shown.has(e.from) || !shown.has(e.to)) return;
        edges.push({
            id: id, from: e.from, to: e.to, base: e.base, info: e.info,
            path: highlightedPathEdgeIds.indexOf(id) !== -1,
            vlan: vlanEdgeTrunks ? !!vlanEdgeTrunks.get(id) : null,
            badge: layerOn('ov.badges') ? (TS.edgeBadge(e.info) || '') : '',
        });
    });
    var layers = layersPanel ? layersPanel.state.layers : null;
    return {
        nodes: nodes, edges: edges,
        options: { health: layerOn('ov.health'), widthBySpeed: layerOn('ov.width'), badges: layerOn('ov.badges'), labelMode: labelMode(),
            k: window.DeviceMarker.markerScale('diagram', 1).k },
        layers: layers, nameOf: nameOfIp,
    };
};

// Re-renders the network into a fresh canvas at `ratio` device pixels per CSS pixel, through vis's
// own renderer, so the image is exactly what the canvas draws - layers, labels mode, selection, path,
// VLAN and focus dimming included - at any resolution. opts.fit: frame every shown device instead of
// the current view (the output is then sized to the diagram, within EXPORT_MAX_CSS_*).
// vis reads its canvas's size from clientWidth/Height and its context from canvas.getContext(), so
// for one synchronous redraw those are pointed at the off-screen canvas; everything is put back in
// `finally`, and the live canvas repaints from its own state.
var EXPORT_MAX_CSS_PX = 4096;
var EXPORT_MAX_CSS_AREA = 9e6;
var exportRendering = false;
window.renderDiagramToCanvas = function (opts) {
    var o = opts || {};
    var ratio = o.ratio || 2;
    if (!network || !network.canvas || !network.renderer || !network.body || typeof network.renderer._redraw !== 'function') return null;
    var cv = network.canvas, frame = cv.frame, el = frame && frame.canvas;
    var container = document.getElementById('mynetwork');
    if (!el || !container) return null;
    var view = network.body.view;
    var saved = { scale: view.scale, x: view.translation.x, y: view.translation.y };
    var W = container.clientWidth, H = container.clientHeight;
    if (o.fit) {
        var positions = network.getPositions();
        var minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
        Object.keys(positions).forEach(function (id) {
            if (layerHidden.nodes.has(String(id))) return;
            var p = positions[id];
            minX = Math.min(minX, p.x); maxX = Math.max(maxX, p.x); minY = Math.min(minY, p.y); maxY = Math.max(maxY, p.y);
        });
        if (!isFinite(minX)) return null;
        // The natural scale (1), shrunk until the image fits the caps. Markers and labels keep a
        // minimum screen size, so the margin round the centres is in screen pixels.
        var PADX = 110, PADTOP = 60, PADBOT = 90;
        var s = 1;
        for (var i = 0; i < 40; i++) {
            W = Math.ceil((maxX - minX) * s + 2 * PADX); H = Math.ceil((maxY - minY) * s + PADTOP + PADBOT);
            if (W <= EXPORT_MAX_CSS_PX && H <= EXPORT_MAX_CSS_PX && W * H <= EXPORT_MAX_CSS_AREA) break;
            s *= 0.85;
        }
        view.scale = s;
        view.translation = { x: PADX - minX * s, y: PADTOP - minY * s };
    }
    var out = document.createElement('canvas');
    out.width = Math.round(W * ratio); out.height = Math.round(H * ratio);
    var outCtx = out.getContext('2d');
    var usedScale = view.scale;
    var shadowed = [el, frame, container];
    var shadow = function (target) {
        Object.defineProperty(target, 'clientWidth', { configurable: true, get: function () { return W; } });
        Object.defineProperty(target, 'clientHeight', { configurable: true, get: function () { return H; } });
    };
    var hadOwnGetContext = Object.prototype.hasOwnProperty.call(cv, 'getContext');
    var ownGetContext = cv.getContext, savedRatio = cv.pixelRatio;
    var savedLabels = labelState.placed;
    exportRendering = true;
    try {
        shadowed.forEach(shadow);
        cv.getContext = function () { return outCtx; };
        cv.pixelRatio = ratio;
        labelState.dirty = true;
        labelState.placed = new Map();   // no hysteresis from the live view's placement
        // Edge widths and dashes are in world units for a zoom band: restyle for the export's zoom
        // now, since the frame's own restyle is deferred to after it.
        if (edgeScaleStepFor(view.scale) !== edgeScaleStep) { edgeScaleStep = edgeScaleStepFor(view.scale); restyleEdges(); }
        network.renderer._redraw();
    } finally {
        shadowed.forEach(function (t) { delete t.clientWidth; delete t.clientHeight; });
        if (hadOwnGetContext) cv.getContext = ownGetContext; else delete cv.getContext;
        cv.pixelRatio = savedRatio;
        view.scale = saved.scale;
        view.translation = { x: saved.x, y: saved.y };
        exportRendering = false;
        labelState.placed = savedLabels;
        labelState.dirty = true;
        if (edgeScaleStepFor(view.scale) !== edgeScaleStep) { edgeScaleStep = edgeScaleStepFor(view.scale); restyleEdges(); }
        network.redraw();
    }
    return { canvas: out, width: W, height: H, ratio: ratio, scale: usedScale };
};

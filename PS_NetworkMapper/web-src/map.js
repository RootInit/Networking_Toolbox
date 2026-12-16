// Geographic map view, Leaflet-native: init, marker/edge rendering, Unplaced Devices, location editor.

var leafletMap = null;
var mapMarkersByIp = new Map();
var mapConfigEntries = [];      // Configuration.json's devices[], or [] if none loaded yet
var loadedCredentials = null;   // Configuration.json's credentials ({username, password}), or null
var loadedSettings = {};        // Configuration.json's settings (partial or empty) - merge over defaults at read time
var mapConfigLoaded = false;    // true once a GET /api/config attempt (success OR "no file yet") has completed
// The Configuration.json version (the server's ETag) the loaded copy came from. A save sends it back as
// If-Match: the server refuses the save (409) when someone else saved in between, so neither save is lost.
var configVersion = null;
function readConfigVersion(resp) {
    try { return (resp && resp.headers && typeof resp.headers.get === 'function') ? resp.headers.get('ETag') : null; } catch (e) { return null; }
}
// In-flight promise, so simultaneous callers share one fetch.
var configLoadPromise = null;
var silentLoadInFlight = false; // true while the in-flight load is the silent startup preload
// Only the first marker appearance auto-frames; otherwise every rescan resets the user's pan/zoom.
var hasFitBoundsOnce = false;

// Centre column views: 'diagram' (vis-network), 'map' (Leaflet), 'analysis' (dashboard.js).
window.switchCenterView = function(view) {
    activeCenterView = view;
    // A sibling of #mapview, not a child, so the display-toggling below misses it.
    window.showMapStatus('');
    document.getElementById('mynetwork').style.display = (view === 'diagram') ? 'block' : 'none';
    document.getElementById('mapview').style.display = (view === 'map') ? 'block' : 'none';
    document.getElementById('mapUnplacedPanel').style.display = (view === 'map' && mapLayerOn('map.unplaced')) ? 'block' : 'none';
    // Cleared rather than set to 'block': the stylesheet makes it the flex column its tabs scroll in.
    document.getElementById('analysisview').style.display = (view === 'analysis') ? '' : 'none';
    // Gates the diagram-only overlays (#layers-diagram, #diagram-nav) and the Map's (#layers-map) via CSS.
    document.getElementById('center-panel').classList.toggle('view-diagram', view === 'diagram');
    document.getElementById('center-panel').classList.toggle('view-map', view === 'map');
    ['diagram', 'map', 'analysis'].forEach(function (v) {
        var btn = document.getElementById('btn-center-view-' + v);
        btn.classList.toggle('active', view === v);
        btn.setAttribute('aria-pressed', String(view === v));
    });
    // Also a sibling of #mapview. Hidden rather than removed, to keep its pending-edit count.
    var saveBtn = document.getElementById('mapSaveConfigBtn');
    if (saveBtn) saveBtn.style.display = (view === 'map') ? '' : 'none';

    if (view === 'analysis') {
        // Refreshed on activation because the other refresh points skip it while hidden.
        window.refreshAnalysisDashboard();
        return;
    }
    if (view !== 'map') {
        // The network may have been built while #mynetwork was hidden, sizing its canvas against 0x0.
        if (typeof window.resizeDiagram === 'function') window.resizeDiagram();
        return;
    }

    if (leafletMap !== null) {
        // Leaflet reads 0x0 from a hidden container. invalidateSize() re-measures without moving it.
        leafletMap.invalidateSize();
    }

    if (leafletMap === null) {
        window.initMapView().catch(function (err) {
            window.showMapStatus('Failed to load map: ' + err.message);
        });
    } else if (!mapConfigLoaded) {
        // Via ensureConfigLoaded so it shares the in-flight guard instead of fetching again.
        window.ensureConfigLoaded().then(function () {
            window.renderMapMarkers();
        }).catch(function (err) {
            window.showMapStatus('Failed to load map: ' + err.message);
        });
    } else {
        // Markers that appeared while hidden deferred their fit; retry now the size is right.
        maybeFitBoundsToMarkers();
        scheduleMapLabels();
    }
};

window.initMapView = async function() {
    // preferCanvas: the edge polylines go to one <canvas> rather than hundreds of SVG paths. The racks
    // stay DOM markers: measured smooth with a 350-device campus, so there is no WebGL layer.
    leafletMap = L.map('mapview', { zoomControl: true, preferCanvas: true }).setView([0, 0], 2);
    if (window.BlastRadiusView) window.BlastRadiusView.attachMap(leafletMap);   // blast-radius-view.js
    // The marker scale and the grouping of nearby racks follow the zoom (never a pan); the labels are
    // re-placed after any move and, throttled to one pass a frame, while a zoom is in progress.
    leafletMap.on('zoomend', function () { applyMarkerScale(); applyClusters(); restyleMapEdges(); scheduleMapLabels(); });
    leafletMap.on('zoom', scheduleMapLabels);
    leafletMap.on('moveend resize', scheduleMapLabels);
    // Keyless standard OSM tiles; no {r} retina placeholder, since OSM doesn't serve @2x.
    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
        // OSM has no tiles past z19, so Leaflet upscales rather than 404ing - closets need the room.
        maxNativeZoom: 19,
        maxZoom: MAX_MAP_ZOOM,
        attribution: '&copy; OpenStreetMap contributors'
    }).addTo(leafletMap);

    // ensureConfigLoaded returns early if Settings already loaded it, so still render explicitly.
    await window.ensureConfigLoaded();
    window.renderMapMarkers();
};

// A 404 is a normal empty state; any other failure leaves mapConfigLoaded false. Must never throw.
// `opts.silent` is the startup preload: its failures are not the user's doing, so they stay off the
// status note - a standalone file:// open has no server and would otherwise boot showing "Click Map
// again to retry".
window.loadMapConfiguration = async function(opts) {
    var silent = !!(opts && opts.silent);
    var note = silent ? function () {} : window.showMapStatus;
    var resp;
    try {
        resp = await fetch('/api/config');
    } catch (fetchErr) {
        note('Could not reach the server to load saved locations (' + fetchErr.message + '). Click Map again to retry.');
        mapConfigEntries = [];
        mapConfigLoaded = false;
        return;
    }
    if (resp.status === 404) {
        mapConfigEntries = [];
        loadedCredentials = null;
        loadedSettings = {};
        configVersion = readConfigVersion(resp);
        mapConfigLoaded = true;
        note('');
        return;
    }
    if (!resp.ok) {
        note('Failed to load Configuration.json: ' + await window.readApiError(resp) + '. Click Map again to retry.');
        mapConfigEntries = [];
        loadedCredentials = null;
        loadedSettings = {};
        mapConfigLoaded = false;
        return;
    }

    var parsedConfig;
    try {
        parsedConfig = await resp.json();
    } catch (parseErr) {
        note('Configuration.json is not valid JSON (' + parseErr.message + '). Click Map again to retry.');
        mapConfigEntries = [];
        loadedCredentials = null;
        loadedSettings = {};
        mapConfigLoaded = false;
        return;
    }

    mapConfigEntries = parsedConfig.devices || [];
    loadedCredentials = parsedConfig.credentials || null;
    loadedSettings = parsedConfig.settings || {};
    configVersion = readConfigVersion(resp);
    mapConfigLoaded = true;
    note('');
};

window.getConfigVersion = function() { return configVersion; };
// A save made outside saveConfiguration (map-hidden.js) hands back the version it produced.
window.setConfigVersion = function(v) { if (v) configVersion = v; };
window.hasPendingConfigEdits = function() { return pendingConfigEdits.size > 0; };

// "bob at 14:05" from a 409 body or the schedule poll; just the name, or '' when unknown.
window.describeConfigChange = function(changedBy, changedAt) {
    if (!changedBy) return '';
    var ms = Date.parse(changedAt || '');
    if (!Number.isFinite(ms)) return String(changedBy);
    var d = new Date(ms);
    return String(changedBy) + ' at ' + (d.getHours() < 10 ? '0' : '') + d.getHours() + ':' + (d.getMinutes() < 10 ? '0' : '') + d.getMinutes();
};

// The banner for a save refused because the settings changed underneath it (409), or for a change
// another user saved while this tab has unsaved edits. Reload takes the saved settings; the edits made
// here are then gone, which the banner says. Text only (textContent): names come from the server.
window.showConfigConflict = function(info) {
    if (typeof document === 'undefined' || !document || typeof document.createElement !== 'function') return null;
    var who = window.describeConfigChange(info && info.changedBy, info && info.changedAt);
    var text = info && info.message ? String(info.message)
        : (who ? 'Settings were changed by ' + who + ' - reload.' : 'Settings were changed since you loaded them - reload.');
    if (info && info.live) text = who ? 'Settings were changed by ' + who + ' while you have unsaved changes here.' : 'Settings were changed elsewhere while you have unsaved changes here.';
    var el = document.getElementById('config-conflict-banner');
    if (!el) {
        el = document.createElement('div');
        el.setAttribute('id', 'config-conflict-banner');
        el.setAttribute('role', 'alert');
        var msg = document.createElement('span');
        msg.className = 'config-conflict-text';
        el.appendChild(msg);
        var hint = document.createElement('span');
        hint.className = 'config-conflict-hint';
        el.appendChild(hint);
        var reload = document.createElement('button');
        reload.setAttribute('type', 'button');
        reload.setAttribute('id', 'config-conflict-reload');
        reload.textContent = 'Reload settings';
        reload.addEventListener('click', function () { return window.reloadConfigurationFromServer({}); });
        el.appendChild(reload);
        var dismiss = document.createElement('button');
        dismiss.setAttribute('type', 'button');
        dismiss.className = 'config-conflict-dismiss';
        dismiss.textContent = 'Keep my changes for now';
        dismiss.addEventListener('click', function () { window.hideConfigConflict(); });
        el.appendChild(dismiss);
        (document.body || document.documentElement).appendChild(el);
    }
    el.querySelector('.config-conflict-text').textContent = text;
    el.querySelector('.config-conflict-hint').textContent = ' Reload shows their settings; what you changed here and did not save is discarded (unsaved map locations are kept).';
    el.style.display = '';
    return el;
};

window.hideConfigConflict = function() {
    var el = typeof document !== 'undefined' && document && document.getElementById ? document.getElementById('config-conflict-banner') : null;
    if (el) el.style.display = 'none';
};

// Loads Configuration.json again and refills every form from it. `opts.quiet`: another user's save
// arriving while nothing is edited here - no banner, one line in the Settings bar.
window.reloadConfigurationFromServer = async function(opts) {
    var o = opts || {};
    mapConfigLoaded = false;
    await window.loadMapConfiguration({ silent: !!o.quiet });
    if (!mapConfigLoaded) return false;
    if (typeof window.populateSettingsInputs === 'function') window.populateSettingsInputs();
    if (window.PsnmSettings && typeof window.PsnmSettings.markClean === 'function') window.PsnmSettings.markClean();
    window.hideConfigConflict();
    if (typeof window.renderMapMarkers === 'function') window.renderMapMarkers();
    var statusEl = document.getElementById('settings-status');
    if (statusEl) {
        var who = window.describeConfigChange(o.changedBy, o.changedAt);
        statusEl.textContent = o.quiet ? (who ? 'Settings were updated by ' + who + ' and are shown here.' : 'Settings were updated elsewhere and are shown here.')
            : 'The saved settings are loaded again.';
        statusEl.style.color = '';
    }
    return true;
};

window.getLoadedCredentials = function() {
    return loadedCredentials || { username: '', password: '' };
};

window.setLoadedCredentials = function(creds) {
    loadedCredentials = creds;
};

window.getLoadedSettings = function() {
    return loadedSettings || {};
};

window.setLoadedSettings = function(settings) {
    loadedSettings = settings;
};

// Session-wide gate: one fetch per session, whoever asks first. A caller about to WRITE must check
// the result: on failure the state is empty. `opts.silent` is the startup preload - see
// loadMapConfiguration - and leaves the gate closed on failure.
window.ensureConfigLoaded = async function(opts) {
    var silent = !!(opts && opts.silent);
    // An interactive caller must not inherit a silent load's failure (it would never say why), so it
    // waits that one out and then starts its own; the retry is not silent, so this cannot loop.
    if (configLoadPromise && silentLoadInFlight && !silent) await configLoadPromise;
    if (mapConfigLoaded) return true;
    if (!configLoadPromise) {
        silentLoadInFlight = silent;
        configLoadPromise = window.loadMapConfiguration({ silent: silent }).finally(function () { configLoadPromise = null; });
    }
    await configLoadPromise;
    if (mapConfigLoaded) {
        window.renderMapMarkers(); // no-op if Map view was never opened
        // Anything rendered from the pre-config defaults now answers a different question. Only the
        // visible view needs it: switchCenterView re-renders the dashboard on every activation.
        if (activeCenterView === 'analysis' && typeof window.refreshAnalysisDashboard === 'function') {
            window.refreshAnalysisDashboard();
        }
    }
    return mapConfigLoaded;
};

// Repaints only the changed racks; a full rebuild would drop in-progress "Edit position" arming.
// Several IPs can share one rack marker, so each marker is repainted at most once.
window.updateMapSelection = function(ip) {
    var next = (ip === null || ip === undefined) ? null : String(ip);
    if (next === selectedMapIp) return;
    var previous = selectedMapIp;
    selectedMapIp = next;
    repaintRacksOf([previous, next]);
    // The selection leads the label ranking and the hover-or-selection focus.
    applyMapFocus();
    scheduleMapLabels();
    // Selected from search, the drawer or the path tool while its rack is inside a group bubble: zoom
    // in until the rack stands on its own (or fans out at the last zoom), so the selection is visible.
    revealIfGrouped(next);
};

// Rebuilds the icons of the racks holding these IPs, once each, and lifts the selected one.
function repaintRacksOf(ips) {
    var repainted = new Set();
    var wanted = new Set();
    ips.forEach(function (target) {
        if (!target) return;
        wanted.add(String(target));
        var marker = mapMarkersByIp.get(String(target));
        if (!marker || !marker._rackState || repainted.has(marker)) return;
        repainted.add(marker);
        marker.setIcon(rackIcon(marker._rackState));
        marker.setZIndexOffset(rackHoldsSelection(marker._rackState) ? SELECTED_RACK_Z : 0);
        // A new icon element has an empty label and no focus class until the next passes fill them.
        marker._labelSig = null;
        mapFocusKey = '?';
    });
    // A group bubble holding one of them shows the selected / path ring for its members.
    mapClusterMarkers.forEach(function (bm) {
        if (!bm._bubble.ips.some(function (ip) { return wanted.has(ip); })) return;
        repainted.add(bm);
        bm.setIcon(bubbleIcon(bm._bubble));
        bm.setZIndexOffset(bubbleHoldsSelection(bm._bubble) ? SELECTED_RACK_Z : 0);
        bm._labelSig = null;
        mapFocusKey = '?';
    });
    return repainted.size;
}

window.showMapStatus = function(message) {
    var el = document.getElementById('mapStatusNote');
    el.textContent = message;
    el.style.display = message ? 'block' : 'none';
};

// Tracked here, not read from currentSelectedNodeData, so a pre-Map-view selection still paints.
var selectedMapIp = null;
// A traced path's devices (diagnostics.js through graph.js highlightPathOnDiagram): ringed like the
// selection, their links drawn in the path colour - as the Diagram draws them.
var mapPathIps = [];

// Lifted above its neighbours so the selected device's units are never hidden under another rack.
var SELECTED_RACK_Z = 1000;

function rackHoldsSelection(state) {
    return state.rack.devices.some(function (d) { return d.ip === selectedMapIp || mapPathIps.indexOf(d.ip) !== -1; });
}
function bubbleHoldsSelection(state) {
    return state.ips.some(function (ip) { return ip === selectedMapIp || mapPathIps.indexOf(ip) !== -1; });
}

function mapSelectedIps() {
    var s = new Set(mapPathIps);
    if (selectedMapIp) s.add(selectedMapIp);
    return s;
}

// state: { rack (MapRacks.groupRacks), dimmedIps }. The marker is device-marker.js's - the one the
// Diagram draws - and its label element is filled in by the label pass (applyMapLabels). iconSize
// null: .dm centres itself on the point, so edges meet its middle. The HTML escapes every
// device-supplied string (divIcon html is innerHTML).
function rackIcon(state) {
    var html = window.MapRacks.rackHtml(state.rack, {
        selectedIps: mapSelectedIps(),
        dimmedIps: state.dimmedIps,
        health: mapLayerOn('map.health'),
    });
    var allDim = state.rack.devices.length > 0 && state.rack.devices.every(function (d) { return state.dimmedIps.has(d.ip); });
    return L.divIcon({ className: 'dm-icon', html: '<div class="dm-wrap">' + html + '<div class="dm-label' + (allDim ? ' vlan-dimmed' : '') + '" hidden></div></div>', iconSize: null });
}

// A group bubble (map-cluster.js): the same cabinet language, two more offset behind it and a count.
// state: { id, racks, ips, model (MapCluster.bubbleModel) }. Every string in it is escaped.
var mapDimmedIps = new Set();
function bubbleIcon(state) {
    var html = window.MapCluster.bubbleHtml(state.model, {
        selectedIps: mapSelectedIps(),
        dimmedIps: mapDimmedIps,
        health: mapLayerOn('map.health'),
    });
    // Dimmed only when every member is.
    var allDim = state.ips.length > 0 && state.ips.every(function (ip) { return mapDimmedIps.has(ip); });
    return L.divIcon({ className: 'dm-icon', html: '<div class="dm-wrap">' + html + '<div class="dm-label' + (allDim ? ' vlan-dimmed' : '') + '" hidden></div></div>', iconSize: null });
}

// Two levels past OSM's last real tile - 4x the z19 separation between closets in one building.
var MAX_MAP_ZOOM = 21;
// Revealing a device zooms at least this far: the marker shows its full detail and its label.
var REVEAL_MIN_ZOOM = 18;

// ---- marker scale (DeviceMarker.markerScale) ----
// One CSS variable and one class on the map container, not a per-marker restyle: hundreds of
// markers cannot be rebound during a pinch. Auto scales with zoom; the Layers control can pin the
// full detail or the compact form.
var mapMarkerSc = { k: 1, lod: 'full' };
function applyMarkerScale() {
    if (!leafletMap) return;
    var detail = mapLayersPanel ? mapLayersPanel.state.rackDetail : 'auto';
    mapMarkerSc = window.DeviceMarker.markerScale('map', leafletMap.getZoom(), { detail: detail });
    var el = leafletMap.getContainer();
    var rule = window.DeviceMarker.scaleCss(mapMarkerSc.k);
    var st = document.getElementById('dm-scale');
    if (!st) { st = document.createElement('style'); st.id = 'dm-scale'; document.head.appendChild(st); }
    if (st.textContent !== rule) st.textContent = rule;
    var compact = mapMarkerSc.lod !== 'full';
    if (el.classList.contains('dm-lod-compact') !== compact) el.classList.toggle('dm-lod-compact', compact);
}

// The generated marker and label stylesheet, once per page.
function ensureMarkerStyles() {
    if (typeof document === 'undefined' || document.getElementById('dm-styles')) return;
    var st = document.createElement('style');
    st.id = 'dm-styles';
    st.textContent = window.DeviceMarker.css() + '\n' + window.LabelDeclutter.css() + '\n' + window.MapCluster.css()
        + '\n.dm-label.vlan-dimmed{opacity:0.3}'
        + '\n.map-focus .dm-icon:not(.dm-focus) .dm-wrap{opacity:' + MAP_FOCUS_DIM + '}'
        + '\n.map-lag-badge{background:none;border:none}'
        + '\n.map-lag-badge span{position:absolute;transform:translate(-50%,-50%);white-space:nowrap;pointer-events:none;'
        + 'font:700 10px \'Segoe UI\',Tahoma,Arial,sans-serif;color:#9fb0c6;text-shadow:0 0 2px #11151b,0 0 3px #11151b,0 0 4px #11151b}';
    document.head.appendChild(st);
}

// ---- device labels (label-declutter.js, the same placer the Diagram uses) ----
var mapLabelState = { placed: new Map(), stats: null, ms: 0, runs: 0, frame: null };
var mapLabelMeasureCtx = null;
function mapMeasureText(text, font) {
    if (!mapLabelMeasureCtx) mapLabelMeasureCtx = document.createElement('canvas').getContext('2d');
    mapLabelMeasureCtx.font = font;
    return mapLabelMeasureCtx.measureText(text).width;
}
function mapLabelMode() { return mapLayersPanel && mapLayersPanel.labelMode ? mapLayersPanel.labelMode() : 'auto'; }
// At most once per animation frame, however many events ask.
function scheduleMapLabels() {
    if (!leafletMap || mapLabelState.frame !== null) return;
    mapLabelState.frame = requestAnimationFrame(function () { mapLabelState.frame = null; applyMapLabels(); });
}
var hoveredRackKey = null;
var mapRoleCache = new Map();
function applyMapLabels() {
    if (!leafletMap) return null;
    var t0 = performance.now();
    var DM = window.DeviceMarker, LD = window.LabelDeclutter;
    var size = leafletMap.getSize();
    var items = [], byKey = new Map();
    var selected = mapSelectedIps();
    // Only what is drawn: lone racks and group bubbles. A bubble ranks by the worst health inside it.
    mapShownMarkers().forEach(function (marker) {
        var p = leafletMap.latLngToContainerPoint(marker.getLatLng());
        var isHover, isSel, item;
        if (marker._bubble) {
            var b = marker._bubble;
            var bb = window.MapCluster.bubbleBox(mapMarkerSc.k);
            isSel = b.ips.some(function (ip) { return selected.has(ip); });
            isHover = hoveredRackKey === b.id;
            var br = devicesRoleDegree(b.model.devices);
            item = { id: b.id, x: p.x, y: p.y, iw: bb.w, ih: bb.h, variants: b.model.variants, name: b.model.prefix || b.model.devices[0].name,
                force: isSel || isHover,
                priority: LD.labelPriority({ selected: isSel, hovered: isHover, health: mapLayerOn('map.health') ? b.model.summary.worst : 'ok',
                    role: br.role, degree: br.degree, maxDegree: mapMaxDegree, stack: b.model.count }) };
            byKey.set(b.id, marker);
            items.push(item);
            return;
        }
        var st = marker._rackState;
        var rack = st.rack, m = window.MapRacks.rackModel(rack);
        if (!rack._variants) rack._variants = DM.labelVariants(m.model);
        var box = DM.iconBox(m.layout, mapMarkerSc);
        isSel = rack.devices.some(function (d) { return selected.has(d.ip); });
        isHover = hoveredRackKey === rack.key;
        var rd = devicesRoleDegree(rack.devices);
        byKey.set(rack.key, marker);
        items.push({
            id: rack.key, x: p.x, y: p.y, iw: box.w, ih: box.h, variants: rack._variants, name: rack.devices[0].name,
            force: isSel || isHover,
            priority: LD.labelPriority({ selected: isSel, hovered: isHover, health: mapLayerOn('map.health') ? m.model.health : 'ok',
                role: rd.role, degree: rd.degree, maxDegree: mapMaxDegree, stack: m.model.units }),
        });
    });
    // Nothing is labelled under the floating panels and controls, nor over a link's LAG badge.
    var container = leafletMap.getContainer();
    var panel = document.getElementById('mapUnplacedPanel');
    var obstacles = LD.overlayRects(container, [
        panel && panel.style.display !== 'none' ? panel : null,
        document.querySelector('#layers-map.open .layers-body'), document.querySelector('#layers-map:not(.open) .layers-pill'),
        document.getElementById('mapSaveConfigBtn'), container.querySelector('.leaflet-control-zoom'),
        container.querySelector('.leaflet-control-attribution'), document.getElementById('export-map'),
    ]);
    if (mapBadgeLayer && mapLayerOn('map.badges')) {
        mapBadgeLayer.eachLayer(function (b) {
            var bp = leafletMap.latLngToContainerPoint(b.getLatLng());
            obstacles.push({ x: bp.x - 12, y: bp.y - 7, w: 24, h: 14 });
        });
    }
    var res = LD.declutter(items, { measure: mapMeasureText, width: size.x, height: size.y, mode: mapLabelMode(), prev: mapLabelState.placed, obstacles: obstacles });
    byKey.forEach(function (marker, key) { paintMapLabel(marker, res.placed.get(key) || null); });
    mapLabelState.placed = res.placed;
    mapLabelState.stats = res.stats;
    mapLabelState.ms = performance.now() - t0;
    mapLabelState.runs++;
    return res;
}

// The most senior role (0 core .. 3 unknown) and the highest link count among these devices.
function devicesRoleDegree(devices) {
    var role = 3, degree = 0;
    devices.forEach(function (d) {
        if (!mapRoleCache.has(d.hostname)) mapRoleCache.set(d.hostname, window.GraphLayout.roleRank(d.hostname));
        role = Math.min(role, mapRoleCache.get(d.hostname));
        degree = Math.max(degree, mapDegree.get(d.ip) || 0);
    });
    return { role: role, degree: degree };
}

// Writes one marker's label element only when its placement changed. Text goes in with textContent.
function paintMapLabel(marker, p) {
    var el = marker.getElement && marker.getElement();
    var label = el ? el.querySelector('.dm-label') : null;
    if (!label) return;
    var sig = p ? p.variant + '|' + p.x + '|' + p.y + '|' + p.lines.map(function (l) { return l.text; }).join('\n') : 'hidden';
    if (marker._labelSig === sig) return;
    marker._labelSig = sig;
    if (!p) { label.hidden = true; return; }
    while (label.firstChild) label.removeChild(label.firstChild);
    p.lines.forEach(function (l) {
        var line = document.createElement('div');
        line.className = 'dm-l-' + l.kind;
        line.textContent = l.text;
        label.appendChild(line);
    });
    label.style.width = p.w + 'px';
    label.style.transform = 'translate(' + p.x + 'px,' + p.y + 'px)';
    label.hidden = false;
}

// ---- hover / selection focus: the Diagram's "dim non-neighbours", on the map ----
var MAP_FOCUS_DIM = 0.24;
var mapFocusKey = '';
function applyMapFocus() {
    if (!leafletMap) return;
    var on = !mapLayersPanel || mapLayersPanel.on('map.focus');
    var source = [];
    if (on && hoveredRackKey) {
        var hb = mapClusterMarkers.get(hoveredRackKey);
        if (hb) source = hb._bubble.ips.slice();
        else mapMarkersByIp.forEach(function (marker) { if (marker._rackState && marker._rackState.rack.key === hoveredRackKey && !source.length) source = marker._rackState.rack.devices.map(function (d) { return d.ip; }); });
    } else if (on && selectedMapIp && mapMarkersByIp.has(selectedMapIp)) source = [selectedMapIp];
    var key = source.join(',');
    if (key === mapFocusKey) return;
    mapFocusKey = key;
    var container = leafletMap.getContainer();
    var focusRacks = null;
    // In drawn ids: a rack inside a bubble is focused (or not) as its bubble.
    if (source.length) {
        focusRacks = new Set();
        source.forEach(function (ip) {
            var id = displayIdOfIp(ip);
            if (id) focusRacks.add(id);
            (mapNeighbours.get(ip) || []).forEach(function (n) { var nid = displayIdOfIp(n); if (nid) focusRacks.add(nid); });
        });
    }
    container.classList.toggle('map-focus', !!focusRacks);
    mapShownMarkers().forEach(function (marker) {
        var el = marker.getElement && marker.getElement();
        if (el) el.classList.toggle('dm-focus', !!focusRacks && focusRacks.has(marker._bubble ? marker._bubble.id : marker._rackState.rack.key));
    });
    mapFocusRackKeys = focusRacks ? new Set(source.map(displayIdOfIp)) : null;
    restyleMapEdges();
    mapFx('focus');
}
var mapFocusRackKeys = null;   // the focused racks (or bubbles) themselves (their links stay lit); null = no focus

// ---- Map layers (the Layers control, #layers-map; topology-layers.js MAP_LAYERS) ----
var mapLayersPanel = null;
function mapLayerOn(id) { return !mapLayersPanel || mapLayersPanel.on(id); }
var mapEdgeLines = [];    // [{ line, kind, base, info, ka, kb, pairs, count, badge }] - every drawn line (MapCluster.aggregateLinks)
var mapRawLinks = [];     // one per device-to-device link between two different racks, before grouping
var mapLinkCounts = {};   // layer id -> rack-to-rack lines of that kind, for the Layers panel's counts
var mapBadgeLayer = null;
var mapUnplacedCount = 0;
var mapNeighbours = new Map();   // ip -> [neighbour ips], for the focus
var mapDegree = new Map();
var mapMaxDegree = 1;

// The one link style (topology-style.js linkStyle), in screen pixels at the current marker scale.
function mapLineStyle(l) {
    var onPath = !!mapPathPairs && l.pairs.some(function (p) { return mapPathPairs.has(p); });
    var focus = mapFocusRackKeys ? (mapFocusRackKeys.has(l.ka) || mapFocusRackKeys.has(l.kb)) : null;
    // History replay (replay.js): the line as it was at the replay time, or null to draw it as it is.
    var base = (window.MapReplayView && window.MapReplayView.active && window.MapReplayView.lineBase(l)) || l.base;
    var st = window.TopologyStyle.linkStyle(base, { surface: 'map', k: mapMarkerSc.k, path: onPath, vlan: l.vlan, focus: focus });
    var out = { color: st.color, weight: st.width, opacity: st.opacity, dashArray: st.dashes ? st.dashes.join(' ') : null };
    return window.MapFx ? window.MapFx.lineStyle(l, out) : out;   // utilization colour (map-effects.js)
}
var mapPathPairs = null;   // Set of TopologyStyle.pairKey(ipA, ipB) for each hop of the traced path
function restyleMapEdges() {
    mapEdgeLines.forEach(function (l) {
        var st = mapLineStyle(l);
        var sig = st.color + '|' + st.weight + '|' + st.opacity + '|' + st.dashArray;
        if (l.sig === sig) return;
        l.sig = sig;
        l.line.setStyle(st);
    });
}

// ---- Hidden devices (map-hidden.js): the map side of window.MapHidden ----
// A hidden device is left out of renderMapMarkers before anything is built from it, so racks, group
// bubbles, links, labels, the focus, the replay and the exports never see it. Those with a location
// are kept here for the ghosts that "Show hidden" draws.
var mapHiddenPlaced = [];
window.mapHiddenApi = {
    map: function () { return leafletMap; },
    rackOfIp: function (ip) { return mapMarkersByIp.get(String(ip)) || null; },
    forEachRack: function (fn) { mapRackMarkers.forEach(fn); },
    hiddenPlaced: function () { return mapHiddenPlaced; },
};

// ---- History replay hooks (replay.js): restyle the existing lines, find where a device is drawn ----
window.mapReplayApi = {
    map: function () { return leafletMap; },
    restyle: restyleMapEdges,
    // The marker a device is drawn in now: its rack, or the group bubble holding the rack.
    latLngOfIp: function (ip) {
        var id = displayIdOfIp(ip);
        var m = id ? (mapRackByKey.get(id) || mapClusterMarkers.get(id)) : null;
        return m && leafletMap && leafletMap.hasLayer(m) ? m.getLatLng() : null;
    },
    forEachBubble: function (fn) { mapClusterMarkers.forEach(function (bm) { fn(bm, bm._bubble ? bm._bubble.ips : []); }); },
};

// A toggle re-files the existing polylines and badges and re-places the labels: no marker is
// rebuilt, so an "Edit position" arming and the user's pan/zoom survive it.
// Grouping and link bundles depend on the link kinds shown, the grouping toggle and the marker size,
// so those toggles regroup; the rest only re-file what is there.
window.applyMapLayers = function (changed) {
    var ids = changed || [];
    if (ids.indexOf('rackDetail') !== -1) applyMarkerScale();
    var regroup = ids.some(function (id) { return id === 'map.group' || id === 'rackDetail' || id.indexOf('link.') === 0; });
    if (regroup) applyClusters(); else fileMapEdges();
    if (ids.indexOf('rackDetail') !== -1) restyleMapEdges();
    var panel = document.getElementById('mapUnplacedPanel');
    if (panel && activeCenterView === 'map') panel.style.display = mapLayerOn('map.unplaced') ? 'block' : 'none';
    if (ids.indexOf('map.health') !== -1) window.renderMapMarkers();
    if (ids.indexOf('map.focus') !== -1) { mapFocusKey = '?'; applyMapFocus(); }
    applyMapEnvironment();
    mapFx('layers', ids);
    scheduleMapLabels();
    if (mapLayersPanel) {
        var counts = Object.assign({ 'map.unplaced': mapUnplacedCount, 'map.environment': mapEnvAlertCount || '' }, mapLinkCounts);
        ['link.trunk', 'link.access', 'link.unknown', 'link.blocked', 'link.degraded', 'link.down'].forEach(function (id) { counts[id] = counts[id] || 0; });
        mapLayersPanel.setCounts(counts);
    }
};

// The environment overlay (Layers > "Temperature & fan/PSU alerts", off by default): a halo per rack
// in its hottest sensor's colour and a mark for a failed fan or power supply (map-environment.js).
var mapEnvLayer = null;
var mapEnvDeviceByIp = new Map();
var mapEnvAlertCount = 0;
// One overlay entry per marker drawn: a lone rack, or a group bubble standing for several racks (its
// hottest sensor and every failure inside it), at the marker's own position.
function mapEnvShownRacks() {
    var out = [];
    mapShown.forEach(function (marker) {
        var racks = marker._bubble ? marker._bubble.racks : (marker._rackState ? [marker._rackState.rack] : []);
        if (!racks.length) return;
        var at = marker.getLatLng();
        var devices = [];
        racks.forEach(function (r) { r.devices.forEach(function (d) { var rec = mapEnvDeviceByIp.get(String(d.ip)); if (rec) devices.push(rec); }); });
        out.push({ key: marker._bubble ? marker._bubble.id : racks[0].key, lat: at.lat, lng: at.lng, devices: devices });
    });
    return out;
}
function applyMapEnvironment() {
    if (!leafletMap || !window.PsnmMapEnvironment || typeof L === 'undefined') return;
    if (!mapEnvLayer) mapEnvLayer = L.layerGroup([]).addTo(leafletMap);
    mapEnvLayer.clearLayers();
    var settings = typeof window.loadSettings === 'function' ? window.loadSettings() : null;
    // A power supply counts as removed only against the same switch in the crawl before this one.
    var prevByIp = null;
    try {
        var snap = (typeof loadedSnapshots !== 'undefined' && loadedSnapshots) ? loadedSnapshots[activeSnapshotIndex] : null;
        var prev = snap && typeof previousSnapshotOf === 'function' ? previousSnapshotOf(snap) : null;
        if (prev) prevByIp = new Map(window.asArray(prev.topology).filter(function (d) { return d && d.DeviceIP; }).map(function (d) { return [String(d.DeviceIP), d]; }));
    } catch (err) { prevByIp = null; }
    var entries = window.PsnmMapEnvironment.aggregate(mapEnvShownRacks(), settings,
        function (device) { return prevByIp ? (prevByIp.get(String(device.DeviceIP)) || null) : null; });
    mapEnvAlertCount = window.PsnmMapEnvironment.alertCount(entries);
    if (!(mapLayersPanel && mapLayersPanel.on('map.environment'))) return;
    window.PsnmMapEnvironment.draw(L, mapEnvLayer, entries, document);
}

// Puts the drawn lines and their badges in their layers. Problems draw on top of plain links, the
// path on top of all. A bundle is built from shown kinds only, so a hidden kind never comes back
// inside one; the check here is for a line drawn before a toggle regrouped.
function fileMapEdges() {
    if (!window.mapEdgeLayer) return;
    window.mapEdgeLayer.clearLayers();
    if (mapBadgeLayer) mapBadgeLayer.clearLayers();
    mapEdgeLines.forEach(function (l) {
        if (!mapLayerOn(window.TopologyLayers.edgeLayer(l.kind))) return;
        window.mapEdgeLayer.addLayer(l.line);
        if (l.badge && mapBadgeLayer && mapLayerOn('map.badges')) mapBadgeLayer.addLayer(l.badge);
    });
}

(function initMapLayersPanel() {
    var root = typeof document !== 'undefined' ? document.getElementById('layers-map') : null;
    if (!root || !window.LayersPanel || !window.TopologyLayers) return;
    mapLayersPanel = window.LayersPanel.create({
        root: root, spec: window.TopologyLayers.MAP_LAYERS, storageKey: window.TopologyLayers.MAP_KEY,
        defaultOpen: function () { return false; },   // the map keeps its corners clear until asked
        onChange: function (state, changed) { window.applyMapLayers(changed); },
    });
})();

// Repaints the markers after the findings behind their health marks change (graph.js calls it).
window.refreshMapMarkers = function () {
    if (!leafletMap || currentlyArmedMarker) return;
    window.renderMapMarkers();
};

// The traced path, on the map: its devices ringed, its links in the path colour.
window.highlightPathOnMap = function (deviceIps) {
    var before = mapPathIps.slice();
    mapPathIps = (deviceIps || []).map(String);
    mapPathPairs = null;
    // By device pair, so a hop drawn inside a link bundle between two bubbles still lights it.
    if (mapPathIps.length > 1) {
        mapPathPairs = new Set();
        for (var i = 1; i < mapPathIps.length; i++) mapPathPairs.add(window.TopologyStyle.pairKey(mapPathIps[i - 1], mapPathIps[i]));
    }
    if (!leafletMap) return;
    repaintRacksOf(before.concat(mapPathIps));
    restyleMapEdges();
    applyMapFocus();
    scheduleMapLabels();
};
window.clearMapPath = function () { if (mapPathIps.length) window.highlightPathOnMap([]); };

// Defers rather than fitting against the 0x0 a hidden container reports; retried on return to Map.
function maybeFitBoundsToMarkers() {
    if (hasFitBoundsOnce || mapMarkersByIp.size === 0) return;
    var container = document.getElementById('mapview');
    if (!container || container.style.display !== 'block') return; // hidden - retry later
    leafletMap.invalidateSize();
    leafletMap.fitBounds(L.featureGroup(Array.from(mapMarkersByIp.values())).getBounds(), { padding: [40, 40] });
    hasFitBoundsOnce = true;
}

// Mirrors graph.js's computeSubtreeVlanSets; duplicated because that one walks vis-network state.
function computeMapVlanTrunkSets(nodeIds, edges, vlanCacheByIp) {
    var root = window.GraphLayout.computeGraphRoot(nodeIds, edges);
    var tree = window.GraphLayout.buildPrimaryTree(nodeIds, edges, root);
    var result = new Map();
    function visit(id) {
        if (result.has(id)) return result.get(id);
        var set = new Set(vlanCacheByIp.get(id) || []);
        result.set(id, set); // set before recursing so a cyclic childrenOf can't loop forever
        (tree.childrenOf.get(id) || []).forEach(function (childId) {
            visit(childId).forEach(function (v) { set.add(v); });
        });
        return set;
    }
    if (root) visit(root);
    // Disconnected devices buildPrimaryTree didn't reach still get their own local VLANs.
    nodeIds.forEach(function (id) { if (!result.has(id)) result.set(id, new Set(vlanCacheByIp.get(id) || [])); });
    return result;
}

function mapEdgeTrunksVlan(subtreeVlanSets, fromId, toId, vlanTag) {
    var fromSet = subtreeVlanSets.get(String(fromId));
    var toSet = subtreeVlanSets.get(String(toId));
    return !!((fromSet && fromSet.has(vlanTag)) || (toSet && toSet.has(vlanTag)));
}

// opts.detachIp: give that one device a rack of its own for this render, even if it shares a closet,
// so "Edit position" drags it alone. Any later render without it puts the device back in its closet.
window.renderMapMarkers = function(opts) {
    if (leafletMap === null) return;
    var detachIp = (opts && opts.detachIp) ? String(opts.detachIp) : null;
    ensureMarkerStyles();
    applyMarkerScale();

    new Set(mapMarkersByIp.values()).forEach(function (marker) { leafletMap.removeLayer(marker); });
    mapMarkersByIp.clear();
    mapClusterMarkers.forEach(function (bm) { leafletMap.removeLayer(bm); });
    mapClusterMarkers.clear();
    mapRackMarkers = []; mapRackByKey = new Map(); mapDisplayOf = new Map(); mapShown = [];
    if (window.mapEdgeLayer) { leafletMap.removeLayer(window.mapEdgeLayer); window.mapEdgeLayer = null; }
    if (mapBadgeLayer) { leafletMap.removeLayer(mapBadgeLayer); mapBadgeLayer = null; }
    if (mapLegLayer) { leafletMap.removeLayer(mapLegLayer); mapLegLayer = null; }
    if (mapEnvLayer) mapEnvLayer.clearLayers();
    mapEnvDeviceByIp = new Map();
    mapFocusKey = ''; mapFocusRackKeys = null;
    leafletMap.getContainer().classList.remove('map-focus');
    // Every marker is rebuilt below, so a prior arming points at an object no longer on the map.
    if (currentlyArmedMarker && currentlyArmedMarker._disarmOnMapClick) {
        leafletMap.off('click', currentlyArmedMarker._disarmOnMapClick);
    }
    currentlyArmedMarker = null;

    var classification = window.TopologyGraph.computeDeviceClassification(globalTopologyData);
    // The same per-device reading the Diagram's markers are built from (kind, health, member units).
    var metaByIp = window.TopologyGraph.buildSwitchMapNodeMeta(globalTopologyData);
    var deviceByIpLocal = new Map(globalTopologyData.filter(d => d && d.DeviceIP).map(d => [String(d.DeviceIP), d]));
    var placedByIp = new Map(); // ip -> {lat, lng}, used below for edges and the Unplaced panel
    var entryByIp = new Map();  // ip -> the location entry the marker was placed from (drag snap-back)
    var placements = [];

    var vlanFilterEl = document.getElementById('vlanFilter');
    var selectedVlan = vlanFilterEl ? vlanFilterEl.value : 'ALL';
    var vlanCacheByIp = window.TopologyGraph.computeVlanCache(globalTopologyData);
    var dimmedIps = new Set();
    mapHiddenPlaced = [];

    classification.forEach(function (meta, ip) {
        var device = deviceByIpLocal.get(ip);
        if (!device) return; // an unscanned neighbor has no chassis data to resolve a location from
        var entry = window.ConfigResolve.resolveDeviceLocation(device, mapConfigEntries);
        // pendingConfigEdits is the current state; without it a re-render reverts to the saved position.
        var pendingKeyInfo = window.ConfigResolve.bestKeyForSave(device);
        var pendingEdit = pendingConfigEdits.get(pendingKeyInfo.keyType + ':' + pendingKeyInfo.key);
        if (pendingEdit) entry = pendingEdit.entry;
        if (!entry) return;
        // A hand-crafted POST can write a non-numeric lat/lng, and L.marker throws on that.
        if (!Number.isFinite(entry.lat) || !Number.isFinite(entry.lng)) {
            console.warn('Skipping map location entry with invalid lat/lng for device ' + ip, entry);
            return;
        }
        if (window.MapHidden && window.MapHidden.isHidden(device)) { mapHiddenPlaced.push({ ip: ip, lat: entry.lat, lng: entry.lng, device: device }); return; }
        placedByIp.set(ip, { lat: entry.lat, lng: entry.lng });
        entryByIp.set(ip, entry);
        if (selectedVlan !== 'ALL' && !(vlanCacheByIp.get(ip) || []).includes(selectedVlan.toString())) dimmedIps.add(ip);
        placements.push({
            ip: ip, lat: entry.lat, lng: entry.lng,
            entry: window.DeviceMarker.deviceEntry({ ip: ip, meta: metaByIp.get(ip), device: device,
                diag: typeof window.deviceDiag === 'function' ? window.deviceDiag(ip) : undefined }),
        });
    });

    // What the GeoJSON export writes (export.js): every placed device with its location fields.
    mapPlacedForExport = placements.map(function (p) {
        var loc = entryByIp.get(p.ip) || {};
        var meta = metaByIp.get(p.ip) || {};
        return { ip: p.ip, lat: p.lat, lng: p.lng, entry: p.entry, model: meta.model || null, building: loc.building || '', room: loc.room || '' };
    });

    // One marker per rack: a virtual chassis is one device with a unit per member, and devices pinned
    // to the same coordinates share the rack. Every IP in it maps to that one marker.
    var racks = window.MapRacks.groupRacks(placements, { separate: detachIp ? new Set([detachIp]) : null });
    var rackKeyByIp = new Map();
    mapDimmedIps = dimmedIps;
    // A group bubble's "uw-den-*" must say more than what every placed device shares.
    mapFleetPrefix = window.MapCluster.fleetPrefix(placements.map(function (p) { return p.entry.hostname; }));
    racks.forEach(function (rack) {
        var state = { rack: rack, dimmedIps: dimmedIps };
        // Not added here: applyClusters puts each rack on the map, or inside a group bubble.
        var marker = L.marker([rack.lat, rack.lng], {
            icon: rackIcon(state),
            zIndexOffset: rackHoldsSelection(state) ? SELECTED_RACK_Z : 0,
        });
        // Kept so updateMapSelection can regenerate this rack's icon without a full rebuild.
        marker._rackState = state;
        // Its position in world pixels at zoom 0 (x 2^z at zoom z), for the grouping.
        state.p0 = leafletMap.project([rack.lat, rack.lng], 0);
        marker._detached = rack.key === 'solo:' + detachIp;
        mapRackMarkers.push(marker);
        mapRackByKey.set(rack.key, marker);
        rack.devices.forEach(function (d) {
            mapMarkersByIp.set(d.ip, marker);
            rackKeyByIp.set(d.ip, rack.key);
        });
        marker.on('mouseover', function () { hoveredRackKey = rack.key; applyMapFocus(); scheduleMapLabels(); });
        marker.on('mouseout', function () { if (hoveredRackKey === rack.key) { hoveredRackKey = null; applyMapFocus(); scheduleMapLabels(); } });
        marker.on('click', function (evt) {
            // Shift+click picks racks for "Hide selected" (map-hidden.js) instead of opening one.
            if (window.MapHidden && window.MapHidden.onRackClick(evt, rack)) return;
            var ip = rackUnitIpFromEvent(evt, rack);
            // A click rather than a drag after arming means the user changed their mind.
            var wasArmed = currentlyArmedMarker === marker;
            if (marker.dragging.enabled()) marker.dragging.disable();
            if (wasArmed) {
                currentlyArmedMarker = null;
                if (marker._disarmOnMapClick) {
                    leafletMap.off('click', marker._disarmOnMapClick);
                    marker._disarmOnMapClick = null;
                }
            }
            var anchor = marker.getLatLng();
            var rackEl = evt.originalEvent && evt.originalEvent.target && evt.originalEvent.target.closest
                ? evt.originalEvent.target.closest('.dm') : null;
            var halfHeight = rackEl ? Math.round(rackEl.getBoundingClientRect().height / 2) : 11;
            // A device dragged out of its closet and then left where it was goes back into the rack.
            if (wasArmed && marker._detached) window.renderMapMarkers();
            window.openRightDrawer(ip);
            leafletMap.openPopup(buildMarkerPopup(ip), anchor, { offset: [0, -halfHeight + 7] });
        });
        // Bound once at creation: it never fires until dragging is enabled. Only the armed device's
        // entry is staged; a rack shared with other devices was detached for the drag (see
        // armMarkerForDrag), so they are not moved with it.
        marker.on('dragend', function () {
            marker.dragging.disable();
            var ip = marker._armedIp;
            marker._armedIp = null;
            if (currentlyArmedMarker === marker) currentlyArmedMarker = null;
            if (marker._disarmOnMapClick) {
                leafletMap.off('click', marker._disarmOnMapClick);
                marker._disarmOnMapClick = null;
            }
            if (!ip) return;
            var newLatLng = marker.getLatLng();
            var entry = entryByIp.get(ip);
            var currentDevice = deviceByIp.get(String(ip));
            // A reload mid-drag leaves the closed-over `device` stale, so re-resolve from deviceByIp.
            if (!currentDevice) {
                marker.setLatLng([entry.lat, entry.lng]); // snap back - nothing to stage
                window.showMapStatus('That device is no longer in the currently loaded data (the topology was reloaded or rescanned while dragging) - the position was not saved.');
                return;
            }
            var keyInfo = window.ConfigResolve.bestKeyForSave(currentDevice);
            var deviceKeysAtCommit = window.ConfigResolve.extractDeviceKeys(currentDevice);
            // A drag only changes lat/lng; the text fields come from a pending edit, not stale `entry`.
            var alreadyPending = pendingConfigEdits.get(keyInfo.keyType + ':' + keyInfo.key);
            var preserveFrom = alreadyPending ? alreadyPending.entry : entry;
            var newEntry = {
                key: keyInfo.key, keyType: keyInfo.keyType,
                lat: newLatLng.lat, lng: newLatLng.lng,
                building: preserveFrom.building || '', room: preserveFrom.room || '', notes: preserveFrom.notes || '',
            };
            pendingConfigEdits.set(keyInfo.keyType + ':' + keyInfo.key, {
                entry: newEntry, deviceIp: ip, deviceKeysAtCommit: deviceKeysAtCommit,
            });
            window.showMapStatus(pendingConfigEdits.size + ' unsaved change(s) - click Save Configuration to write them.');
            window.renderSaveConfigButton();
            // Regrouped from the staged position: dropped onto another closet's exact spot, it joins it.
            window.renderMapMarkers();
        });
    });

    var edges = window.TopologyGraph.computeNeighborEdges(globalTopologyData);
    mapNeighbours = new Map(); mapDegree = new Map();
    edges.forEach(function (e) {
        [[e.from, e.to], [e.to, e.from]].forEach(function (p) {
            var a = String(p[0]);
            if (!mapNeighbours.has(a)) mapNeighbours.set(a, []);
            mapNeighbours.get(a).push(String(p[1]));
            mapDegree.set(a, (mapDegree.get(a) || 0) + 1);
        });
    });
    mapMaxDegree = Math.max.apply(null, [1].concat(Array.from(mapDegree.values())));
    // The same per-link reading the diagram uses (trunk/access, blocked, degraded, down), so the Layers
    // control can switch the same kinds and both views draw a link alike.
    var TS = window.TopologyStyle;
    var linkDetails = TS.computeLinkDetails(globalTopologyData);
    // Links trunking the selected VLAN are emphasized, others fade - matching the diagram.
    var subtreeVlanSets = selectedVlan !== 'ALL'
        ? computeMapVlanTrunkSets(Array.from(classification.keys()), edges, vlanCacheByIp)
        : null;
    // One record per device-to-device link between two different racks; applyClusters bundles them
    // into one line per pair of drawn markers (MapCluster.aggregateLinks). A link inside one rack has
    // no length. The Layers panel counts rack-to-rack lines per kind, as before grouping.
    mapRawLinks = [];
    mapLinkCounts = {};
    var countedPairs = new Set();
    edges.forEach(function (edge) {
        var a = placedByIp.get(edge.from), b = placedByIp.get(edge.to);
        if (!a || !b) return; // one or both ends have no resolved location - no line to draw
        var ka = rackKeyByIp.get(edge.from), kb = rackKeyByIp.get(edge.to);
        if (ka === kb) return;
        var info = linkDetails.get(TS.pairKey(edge.from, edge.to)) || null;
        var base = TS.edgeStyle(info);
        // Both ends are placed, so both were scanned: never the "to an unscanned neighbour" kind.
        if (base.kind === 'unscanned') base = TS.edgeStyle(Object.assign({}, info, { unscanned: false }));
        var vlan = subtreeVlanSets ? mapEdgeTrunksVlan(subtreeVlanSets, edge.from, edge.to, selectedVlan.toString()) : null;
        mapRawLinks.push({ from: String(edge.from), to: String(edge.to), ka: ka, kb: kb, base: base, info: info, vlan: vlan });
        var pairKey = (ka < kb ? ka + '|' + kb : kb + '|' + ka) + '|' + base.kind;
        if (countedPairs.has(pairKey)) return;
        countedPairs.add(pairKey);
        var layerId = window.TopologyLayers.edgeLayer(base.kind);
        mapLinkCounts[layerId] = (mapLinkCounts[layerId] || 0) + 1;
    });
    mapEdgeLines = [];
    // Leader lines under the links, links under the badges.
    mapLegLayer = L.layerGroup([]).addTo(leafletMap);
    window.mapEdgeLayer = L.layerGroup([]).addTo(leafletMap);
    mapBadgeLayer = L.layerGroup([]).addTo(leafletMap);
    // The environment overlay reads each placed device's own record (map-environment.js).
    mapEnvDeviceByIp = deviceByIpLocal;

    maybeFitBoundsToMarkers();
    // Groups the racks for this zoom, draws them and their links.
    applyClusters();
    window.renderUnplacedDevicesList(classification, deviceByIpLocal, placedByIp);
    // Files the lines into the edge layer by the Layers control's state, sets its counts and places
    // the labels; then the hover-or-selection focus.
    window.applyMapLayers();
    applyMapFocus();
    mapFx('render');
    if (window.MapHidden) window.MapHidden.afterMapRender();
};

// ---- grouping nearby racks (map-cluster.js) ----
// At each zoom, racks whose markers would overlap become one numbered bubble at their centroid; at the
// last zoom, racks that still overlap fan out round it with leader lines. Recomputed on zoomend, on a
// re-render (the placed devices changed) and when a layer that changes it is toggled - never on a pan.
var mapRackMarkers = [];           // every rack's marker, on the map or inside a bubble
var mapRackByKey = new Map();      // rack key -> its marker
var mapClusterMarkers = new Map(); // bubble id -> its marker (marker._bubble: { id, racks, ips, model })
var mapDisplayOf = new Map();      // rack key -> the id drawn for it: its own key, or its bubble's
var mapShown = [];                 // the markers on the map: lone racks and bubbles
var mapLegLayer = null;            // the fan-out's leader lines
var mapFleetPrefix = '';
var mapClusterStats = { ms: 0, runs: 0, zoom: null, bubbles: 0, fanned: 0 };

function mapShownMarkers() { return mapShown; }
function displayIdOfIp(ip) {
    var m = mapMarkersByIp.get(String(ip));
    if (!m || !m._rackState) return null;
    var key = m._rackState.rack.key;
    return mapDisplayOf.get(key) || key;
}

// The racks as clustering items at zoom z: marker boxes in world pixels, ranked as the labels are.
function rackItemsAt(z) {
    var DM = window.DeviceMarker, LD = window.LabelDeclutter;
    var detail = mapLayersPanel ? mapLayersPanel.state.rackDetail : 'auto';
    var sc = DM.markerScale('map', z, { detail: detail });
    var f = Math.pow(2, z);
    var selected = mapSelectedIps();
    var armedKey = currentlyArmedMarker && currentlyArmedMarker._rackState ? currentlyArmedMarker._rackState.rack.key : null;
    var health = mapLayerOn('map.health');
    return { sc: sc, items: mapRackMarkers.map(function (marker) {
        var st = marker._rackState, rack = st.rack, m = window.MapRacks.rackModel(rack);
        var box = DM.iconBox(m.layout, sc);
        var rd = devicesRoleDegree(rack.devices);
        return {
            id: rack.key, x: st.p0.x * f, y: st.p0.y * f, w: box.w, h: box.h, name: rack.devices[0].name,
            priority: LD.labelPriority({ selected: rack.devices.some(function (d) { return selected.has(d.ip); }),
                health: health ? m.model.health : 'ok', role: rd.role, degree: rd.degree, maxDegree: mapMaxDegree, stack: m.model.units }),
            // The rack being dragged (or detached for a drag) is never grouped.
            pinned: !!marker._detached || rack.key === armedKey,
        };
    }) };
}

// The grouping at zoom z: { groups: [{ id, members: [rack keys], x, y }], fanned: Map rack key ->
// { x, y, cx, cy } (world px at z), ms }. With "Group nearby racks" off every rack stands alone.
function computeMapGroups(z) {
    var t0 = performance.now();
    var at = rackItemsAt(z);
    var items = at.items;
    if (!mapLayerOn('map.group')) {
        return { groups: items.map(function (it) { return { id: it.id, members: [it.id], x: it.x, y: it.y }; }), fanned: new Map(), ms: performance.now() - t0 };
    }
    if (z >= MAX_MAP_ZOOM) {
        // Nowhere further to zoom: what still overlaps fans out round its centre instead of becoming
        // a bubble (MapCluster.spiderfy, via fanLayout so that no two fans overlap either).
        var lay = window.MapCluster.fanLayout(items, { k: at.sc.k });
        var groups = [];
        lay.pos.forEach(function (p, id) { groups.push({ id: id, members: [id], x: p.x, y: p.y }); });
        return { groups: groups, fanned: lay.fanned, ms: performance.now() - t0 };
    }
    var res = window.MapCluster.cluster(items, { k: at.sc.k });
    return { groups: res.groups, fanned: new Map(), ms: performance.now() - t0 };
}

// The zoom, from `from` up, at which this rack is drawn on its own (fanned out counts); the last zoom
// if nothing earlier does it.
function ungroupZoom(rackKey, from) {
    for (var z = Math.max(0, Math.round(from)); z < MAX_MAP_ZOOM; z++) {
        var res = computeMapGroups(z);
        if (res.groups.some(function (g) { return g.members.length === 1 && g.members[0] === rackKey; })) return z;
    }
    return MAX_MAP_ZOOM;
}

// Regroups for the current zoom and redraws what changed: lone racks on, grouped racks off, bubbles
// reused when their members are the same, then the leader lines and the link bundles.
function applyClusters() {
    if (!leafletMap) return;
    var t0 = performance.now();
    var z = leafletMap.getZoom();
    var res = computeMapGroups(z);
    var displayOf = new Map(), keep = new Set(), shown = [];
    res.groups.forEach(function (g) {
        if (g.members.length === 1) {
            var key = g.members[0], marker = mapRackByKey.get(key);
            if (!marker) return;
            displayOf.set(key, key);
            var rack = marker._rackState.rack;
            var fan = res.fanned.get(key);
            // A marker being dragged keeps the position the drag gave it.
            if (marker !== currentlyArmedMarker) {
                var ll = fan ? leafletMap.unproject([fan.x, fan.y], z) : L.latLng(rack.lat, rack.lng);
                if (!marker.getLatLng().equals(ll)) marker.setLatLng(ll);
            }
            marker._fanned = !!fan;
            if (!leafletMap.hasLayer(marker)) { marker.addTo(leafletMap); marker._labelSig = null; }
            shown.push(marker);
            return;
        }
        var sig = g.members.join(',');
        var bm = mapClusterMarkers.get(g.id);
        var at = leafletMap.unproject([g.x, g.y], z);
        if (bm && bm._sig !== sig) { leafletMap.removeLayer(bm); mapClusterMarkers.delete(g.id); bm = null; }
        if (!bm) bm = makeBubbleMarker(g.id, g.members, at, sig);
        else if (!bm.getLatLng().equals(at)) bm.setLatLng(at);
        keep.add(g.id);
        g.members.forEach(function (k) { displayOf.set(k, g.id); });
        shown.push(bm);
    });
    mapRackMarkers.forEach(function (marker) {
        var key = marker._rackState.rack.key;
        if (displayOf.get(key) !== key && leafletMap.hasLayer(marker)) leafletMap.removeLayer(marker);
    });
    mapClusterMarkers.forEach(function (bm, id) {
        if (!keep.has(id)) { leafletMap.removeLayer(bm); mapClusterMarkers.delete(id); }
    });
    if (hoveredRackKey && !keep.has(hoveredRackKey) && !mapRackByKey.has(hoveredRackKey)) hoveredRackKey = null;
    mapDisplayOf = displayOf;
    mapShown = shown;
    applyMapEnvironment();
    drawMapLegs(res.fanned, z);
    rebuildMapEdges();
    fileMapEdges();
    mapFocusKey = '?';
    applyMapFocus();
    restyleMapEdges();
    scheduleMapLabels();
    mapClusterStats = { ms: performance.now() - t0, groupMs: res.ms, runs: mapClusterStats.runs + 1, zoom: z,
        bubbles: keep.size, fanned: res.fanned.size };
    if (window.MapReplayView) window.MapReplayView.afterMapDraw();
    mapFx('clusters');
    if (window.MapHidden) window.MapHidden.afterMapDraw();
}

function makeBubbleMarker(id, rackKeys, at, sig) {
    var racks = rackKeys.map(function (k) { return mapRackByKey.get(k)._rackState.rack; });
    var entries = [];
    racks.forEach(function (r) { r.devices.forEach(function (d) { entries.push(d); }); });
    var state = { id: id, racks: racks, ips: entries.map(function (e) { return e.ip; }),
        model: window.MapCluster.bubbleModel(entries, { fleetPrefix: mapFleetPrefix }) };
    var bm = L.marker(at, { icon: bubbleIcon(state), keyboard: true, zIndexOffset: bubbleHoldsSelection(state) ? SELECTED_RACK_Z : 0 }).addTo(leafletMap);
    bm._bubble = state;
    bm._sig = sig;
    mapClusterMarkers.set(id, bm);
    // The member list, built (escaped) when it opens; Leaflet also opens it on keyboard focus.
    bm.bindTooltip(function () { return window.MapCluster.tooltipHtml(state.model, { health: mapLayerOn('map.health') }); },
        { className: 'map-cluster-tip', direction: 'top', offset: [0, -Math.round(window.MapCluster.BUBBLE.h * mapMarkerSc.k / 2)], opacity: 1 });
    bm.on('click', function () { activateBubble(bm); });
    bm.on('mouseover', function () { hoveredRackKey = id; applyMapFocus(); scheduleMapLabels(); });
    bm.on('mouseout', function () { if (hoveredRackKey === id) { hoveredRackKey = null; applyMapFocus(); scheduleMapLabels(); } });
    var el = bm.getElement();
    if (el) {
        el.setAttribute('role', 'button');
        el.setAttribute('aria-label', window.MapCluster.ariaLabel(state.model, { health: mapLayerOn('map.health') }));
        // Leaflet's Enter only opens a bound popup; here Enter (or Space) does what a click does.
        el.addEventListener('keydown', function (ev) {
            if (ev.key !== 'Enter' && ev.key !== ' ') return;
            ev.preventDefault();
            activateBubble(bm);
        });
    }
    return bm;
}

// A click (or Enter) on a bubble: fit its members, at least one zoom step in, so it splits. At the
// last zoom there are no bubbles - overlapping racks are already fanned out.
function activateBubble(bm) {
    var racks = bm._bubble.racks;
    var bounds = L.latLngBounds(racks.map(function (r) { return [r.lat, r.lng]; }));
    bm.closeTooltip();
    var cur = leafletMap.getZoom();
    var fit = leafletMap.getBoundsZoom(bounds, false, L.point(160, 160));
    var z = Math.min(MAX_MAP_ZOOM, Math.max(fit, cur + 1));
    leafletMap.setView(bounds.getCenter(), z, { animate: true });
}

// A thin dashed line from each fanned rack back to where it really is, and a dot on that spot.
function drawMapLegs(fanned, z) {
    if (!mapLegLayer) return;
    mapLegLayer.clearLayers();
    fanned.forEach(function (p, key) {
        var marker = mapRackByKey.get(key);
        if (!marker) return;
        var rack = marker._rackState.rack;
        var home = L.latLng(rack.lat, rack.lng);
        mapLegLayer.addLayer(L.polyline([home, marker.getLatLng()], { color: '#9fb0c6', weight: 1.2, opacity: 0.75, dashArray: '3 3', interactive: false, className: 'map-leg' }));
        mapLegLayer.addLayer(L.circleMarker(home, { radius: 2.5, color: '#11151b', weight: 1, fillColor: '#c9d2de', fillOpacity: 1, interactive: false }));
    });
}

// One line per pair of drawn markers (rack or bubble), worst state on top - see aggregateLinks.
function rebuildMapEdges() {
    var TS = window.TopologyStyle;
    var shownById = new Map();
    mapShown.forEach(function (m) { shownById.set(m._bubble ? m._bubble.id : m._rackState.rack.key, m); });
    var lines = window.MapCluster.aggregateLinks(mapRawLinks,
        function (key) { return mapDisplayOf.get(key); },
        function (kind) { return mapLayerOn(window.TopologyLayers.edgeLayer(kind)); });
    mapEdgeLines = lines.map(function (l) {
        var a = shownById.get(l.ka), b = shownById.get(l.kb);
        var from = a.getLatLng(), to = b.getLatLng();
        var rec = { kind: l.base.kind, base: l.base, info: l.info, ka: l.ka, kb: l.kb, vlan: l.vlan, pairs: l.pairs, count: l.count, sig: null, badge: null };
        // interactive:false - the canvas renderer would otherwise hit-test every line on mouse move.
        rec.line = L.polyline([from, to], Object.assign({ interactive: false }, mapLineStyle(rec)));
        // The LAG badge the Diagram puts mid-edge; on a bundle of several links, how many.
        var text = l.count > 1 ? l.count + ' links' : TS.edgeBadge(l.info);
        if (text) {
            rec.badge = L.marker([(from.lat + to.lat) / 2, (from.lng + to.lng) / 2], {
                icon: L.divIcon({ className: 'map-lag-badge', html: '<span>' + window.esc(text) + '</span>', iconSize: null }),
                interactive: false, keyboard: false,
            });
        }
        return rec;
    });
}

// Selected from search, the drawer or the path tool while its rack is inside a bubble: zoom in on it
// until it stands alone. A rack already on the map is left where it is.
function revealIfGrouped(ip) {
    if (!leafletMap || !ip || typeof activeCenterView === 'undefined' || activeCenterView !== 'map') return;
    var marker = mapMarkersByIp.get(String(ip));
    if (!marker || leafletMap.hasLayer(marker)) return;
    var rack = marker._rackState.rack;
    leafletMap.setView([rack.lat, rack.lng], ungroupZoom(rack.key, leafletMap.getZoom()), { animate: true });
}
// The unit (or device block) under the pointer names the device; the cabinet frame falls back to
// the rack's first device. data-ip is a dataset read, never parsed back into HTML.
function rackUnitIpFromEvent(evt, rack) {
    var target = evt && evt.originalEvent && evt.originalEvent.target;
    var unitEl = target && target.closest ? target.closest('[data-ip]') : null;
    var ip = unitEl ? unitEl.getAttribute('data-ip') : null;
    if (ip && rack.devices.some(function (d) { return d.ip === ip; })) return ip;
    return rack.devices[0].ip;
}

// Built with DOM methods, so no escaping. A rack can hold several devices, so the popup names the one
// it is for; its two links are the entry points into openLocationEditor and the drag-to-reposition.
function buildMarkerPopup(ip) {
    var device = deviceByIp.get(String(ip));
    var name = device && device.Hostname && device.Hostname !== 'Unknown' ? device.Hostname : ip;
    var popupEl = document.createElement('div');
    var title = document.createElement('div');
    title.className = 'map-popup-title';
    title.textContent = name;
    popupEl.appendChild(title);
    var editLink = document.createElement('a');
    editLink.href = '#';
    editLink.textContent = 'Edit location';
    editLink.style.cssText = 'color:var(--map-link); cursor:pointer;';
    editLink.addEventListener('click', function (evt) {
        evt.preventDefault();
        leafletMap.closePopup(); // otherwise it blocks the editor's click-to-place-pin
        window.openLocationEditor(ip);
    });
    popupEl.appendChild(editLink);
    // Drag-to-reposition, offered only here: an unplaced device has no marker to drag.
    var repositionLink = document.createElement('a');
    repositionLink.href = '#';
    repositionLink.textContent = 'Edit position';
    repositionLink.style.cssText = 'color:var(--map-link); cursor:pointer; margin-left:10px;';
    repositionLink.addEventListener('click', function (evt) {
        evt.preventDefault();
        leafletMap.closePopup();
        armMarkerForDrag(ip);
    });
    popupEl.appendChild(repositionLink);
    if (window.MapHidden) window.MapHidden.decoratePopup(popupEl, ip);
    return popupEl;
}

function armMarkerForDrag(ip) {
    var marker = mapMarkersByIp.get(String(ip));
    if (!marker) return;
    // A popup click never bubbles to leafletMap, so the armed marker's disarm would not fire.
    if (currentlyArmedMarker && currentlyArmedMarker !== marker && currentlyArmedMarker.dragging.enabled()) {
        currentlyArmedMarker.dragging.disable();
    }
    // Inside a group bubble: zoom in until its rack stands alone (or fans out), so it can be dragged.
    if (!leafletMap.hasLayer(marker)) {
        var rack = marker._rackState.rack;
        leafletMap.setView([rack.lat, rack.lng], ungroupZoom(rack.key, leafletMap.getZoom()), { animate: false });
        applyClusters();
    }
    // Sharing a closet: re-rendered with this device in a rack of its own, so the drag moves it alone.
    if (marker._rackState.rack.devices.length > 1) {
        window.renderMapMarkers({ detachIp: ip });
        marker = mapMarkersByIp.get(String(ip));
        if (!marker) return;
    }
    marker.dragging.enable();
    marker._armedIp = String(ip);
    currentlyArmedMarker = marker;
    var device = deviceByIp.get(String(ip));
    var name = device && device.Hostname && device.Hostname !== 'Unknown' ? device.Hostname : ip;
    window.showMapStatus('Drag "' + name + '" to reposition it - release to stage the change.');
    // Stored on the marker so dragend can `off` it: a completed drag emits no map 'click'.
    marker._disarmOnMapClick = function () {
        marker.dragging.disable();
        marker._armedIp = null;
        if (currentlyArmedMarker === marker) currentlyArmedMarker = null;
        marker._disarmOnMapClick = null;
        if (marker._detached) window.renderMapMarkers();
    };
    leafletMap.once('click', marker._disarmOnMapClick);
}

// Returns whether the device had a marker, so the caller can report "no location set" instead.
window.revealDeviceOnMap = function(ip) {
    var marker = mapMarkersByIp.get(String(ip));
    if (!marker) return false;
    // Far enough in that the marker shows its full detail, and that its rack is out of any group
    // bubble (or fanned out at the last zoom); the selection's label is always placed.
    var rack = marker._rackState.rack;
    var z = ungroupZoom(rack.key, Math.max(leafletMap.getZoom(), REVEAL_MIN_ZOOM));
    leafletMap.setView([rack.lat, rack.lng], z, { animate: true });
    return true;
};

// Leaflet markers don't bubble clicks, so B's arming code must disarm A to keep at most one.
var currentlyArmedMarker = null;

var editorTargetIp = null;
// keyType+':'+key -> { entry, deviceIp, deviceKeysAtCommit }, accumulated until Save. The keys are
// snapshotted at commit time; re-resolving at save time deleted the wrong device's location.
var pendingConfigEdits = new Map();

// Staged edits live only in memory until Save, so a reload would discard them silently.
window.addEventListener('beforeunload', function (e) {
    if (pendingConfigEdits.size === 0) return;
    e.preventDefault();
    e.returnValue = '';
});

// Named so closeLocationEditor can `off` it; anonymous listeners stack up across open/cancel cycles.
function onEditorMapClick(e) {
    document.getElementById('editorLat').value = e.latlng.lat.toFixed(6);
    document.getElementById('editorLng').value = e.latlng.lng.toFixed(6);
    window.showMapStatus('Pin placed at ' + e.latlng.lat.toFixed(5) + ', ' + e.latlng.lng.toFixed(5) + ' - fill in the form and click Set Pin.');
}

window.openLocationEditor = function(ip) {
    editorTargetIp = ip;
    var device = deviceByIp.get(String(ip));
    document.getElementById('editorDeviceLabel').textContent = 'Set Location: ' + (device && device.Hostname !== 'Unknown' ? device.Hostname : ip);
    // Prefilled so re-saving an untouched field doesn't wipe it; an unsaved drag beats the saved entry.
    var deviceKeyInfo = device ? window.ConfigResolve.bestKeyForSave(device) : null;
    var pending = deviceKeyInfo ? pendingConfigEdits.get(deviceKeyInfo.keyType + ':' + deviceKeyInfo.key) : null;
    var existing = pending ? pending.entry : (device ? window.ConfigResolve.resolveDeviceLocation(device, mapConfigEntries) : null);
    document.getElementById('editorBuilding').value = existing ? (existing.building || '') : '';
    document.getElementById('editorRoom').value = existing ? (existing.room || '') : '';
    document.getElementById('editorNotes').value = existing ? (existing.notes || '') : '';
    // Number.isFinite, not `existing.lat || ''`, which would blank a legitimate 0.
    document.getElementById('editorLat').value = (existing && Number.isFinite(existing.lat)) ? existing.lat : '';
    document.getElementById('editorLng').value = (existing && Number.isFinite(existing.lng)) ? existing.lng : '';
    document.getElementById('location-editor-modal').style.display = 'flex';

    // Reopening for a different device without closing first would stack up extra once-listeners.
    leafletMap.off('click', onEditorMapClick);
    leafletMap.once('click', onEditorMapClick);
    // Leaflet markers swallow clicks and a rack covers a lot of map: while placing, the racks let
    // clicks through to the map (CSS keys on this class).
    leafletMap.getContainer().classList.add('map-placing');
};

window.closeLocationEditor = function() {
    document.getElementById('location-editor-modal').style.display = 'none';
    // leafletMap is null until Map view has been opened, and app.js calls this on every load.
    if (leafletMap) {
        leafletMap.off('click', onEditorMapClick);
        leafletMap.getContainer().classList.remove('map-placing');
    }
    editorTargetIp = null;
};

window.commitLocationEdit = function() {
    var lat = parseFloat(document.getElementById('editorLat').value);
    var lng = parseFloat(document.getElementById('editorLng').value);
    if (!Number.isFinite(lat) || !Number.isFinite(lng)) {
        window.showMapStatus('Enter valid latitude/longitude - click a spot on the map, or type coordinates directly.');
        return;
    }
    var device = deviceByIp.get(String(editorTargetIp));
    // The backdrop is pointer-events:none, so a load can replace deviceByIp while the editor is open.
    if (!device) {
        window.closeLocationEditor();
        window.showMapStatus('That device is no longer in the currently loaded data (the topology was reloaded or rescanned while this editor was open) - the location was not saved. Reopen the editor from the device on the current map.');
        return;
    }
    var keyInfo = window.ConfigResolve.bestKeyForSave(device);
    var deviceKeysAtCommit = window.ConfigResolve.extractDeviceKeys(device);
    var entry = {
        key: keyInfo.key, keyType: keyInfo.keyType,
        lat: lat, lng: lng,
        building: document.getElementById('editorBuilding').value,
        room: document.getElementById('editorRoom').value,
        notes: document.getElementById('editorNotes').value,
    };
    pendingConfigEdits.set(keyInfo.keyType + ':' + keyInfo.key, {
        entry: entry, deviceIp: String(editorTargetIp), deviceKeysAtCommit: deviceKeysAtCommit,
    });
    window.closeLocationEditor();
    window.showMapStatus(pendingConfigEdits.size + ' unsaved change(s) - click Save Configuration to write them.');
    window.renderSaveConfigButton();
};

window.renderSaveConfigButton = function() {
    var existing = document.getElementById('mapSaveConfigBtn');
    if (pendingConfigEdits.size === 0) {
        if (existing) existing.remove();
        return;
    }
    if (existing) { existing.textContent = 'Save Configuration (' + pendingConfigEdits.size + ')'; return; }
    var btn = document.createElement('button');
    btn.id = 'mapSaveConfigBtn';
    btn.type = 'button';
    btn.textContent = 'Save Configuration (' + pendingConfigEdits.size + ')';
    btn.style.cssText = 'position:absolute; top:50px; right:10px; z-index:900; width:auto; padding:8px 14px;';
    btn.onclick = window.saveConfiguration;
    document.getElementById('mapview').parentElement.appendChild(btn);
};

// A key clears only if the entry still under it is by reference the one actually sent.
function computeSaveKeysToClear(includedKeys, includedEditsSnapshot, pendingConfigEditsNow) {
    return includedKeys.filter(function (key) {
        return pendingConfigEditsNow.get(key) === includedEditsSnapshot.get(key);
    });
}

window.saveConfiguration = async function() {
    // On a failed load the in-memory state is EMPTY, so saving would overwrite everything stored.
    var loaded = await window.ensureConfigLoaded();
    if (!loaded) {
        window.showMapStatus('Cannot save - the existing configuration has not loaded (the server could not be reached). Click Save Configuration again once it loads.');
        return false;
    }

    // Snapshotted before the request: an entry added mid-save must survive rather than be cleared.
    var includedKeys = Array.from(pendingConfigEdits.keys());
    var includedEditsSnapshot = new Map(includedKeys.map(function (k) { return [k, pendingConfigEdits.get(k)]; }));

    // Every candidate key the device had at commit time is deleted first, so an old key can't linger.
    var merged = new Map(mapConfigEntries.map(function (e) { return [e.keyType + ':' + e.key, e]; }));
    includedEditsSnapshot.forEach(function (pending) {
        var keys = pending.deviceKeysAtCommit;
        ['serial', 'hostname', 'ip'].forEach(function (keyType) {
            var value = keys[keyType];
            if (value !== null && value !== undefined) merged.delete(keyType + ':' + value);
        });
        merged.set(pending.entry.keyType + ':' + pending.entry.key, pending.entry);
    });
    var devices = Array.from(merged.values());

    var resp;
    try {
        resp = await fetch('/api/save-config', {
            method: 'POST',
            // The version this tab loaded: the server applies the save only if nobody saved since.
            headers: { 'Content-Type': 'application/json', 'If-Match': configVersion || '"empty"' },
            body: JSON.stringify({ devices: devices, credentials: loadedCredentials, settings: loadedSettings }),
        });
    } catch (fetchErr) {
        window.showMapStatus('Could not reach the server to save (' + fetchErr.message + '). Click Save Configuration to retry.');
        return false;
    }
    if (resp.status === 409 || resp.status === 428) {
        // Someone else saved first (or this tab never knew the version): nothing was written.
        var conflict = await resp.json().catch(function () { return {}; });
        var text = window.apiErrorText(resp, conflict);
        window.showConfigConflict({ changedBy: conflict.changedBy, changedAt: conflict.changedAt, message: text });
        window.showMapStatus(text);
        return false;
    }
    if (!resp.ok) {
        // The server returns a JSON {error} body naming the actual validation failure.
        window.showMapStatus('Save failed: ' + await window.readApiError(resp));
        return false;
    }
    var saved = readConfigVersion(resp);
    if (saved) configVersion = saved;
    window.hideConfigConflict();
    mapConfigEntries = devices;
    computeSaveKeysToClear(includedKeys, includedEditsSnapshot, pendingConfigEdits).forEach(function (key) {
        pendingConfigEdits.delete(key);
    });
    window.renderSaveConfigButton();
    window.showMapStatus(pendingConfigEdits.size > 0
        ? 'Configuration saved. ' + pendingConfigEdits.size + ' more unsaved change(s) made during the save - click Save Configuration to write them.'
        : 'Configuration saved.');
    window.renderMapMarkers();
    return true;
};

window.toggleUnplacedPanel = function() {
    var list = document.getElementById('mapUnplacedList');
    var icon = document.getElementById('mapUnplacedToggleIcon');
    var collapsed = list.style.display === 'none';
    list.style.display = collapsed ? 'block' : 'none';
    icon.innerHTML = collapsed ? '&#9660;' : '&#9650;';
};

// Snapshotted by the render below so the CSV export matches the panel without re-filtering.
var unplacedDevicesForExport = [];

window.renderUnplacedDevicesList = function(classification, deviceByIpLocal, placedByIp) {
    var listEl = document.getElementById('mapUnplacedList');
    var countEl = document.getElementById('mapUnplacedCount');
    var exportBtn = document.getElementById('mapUnplacedExportBtn');
    listEl.innerHTML = '';

    var unplaced = [];
    classification.forEach(function (meta, ip) {
        if (!meta.scanned) return;          // an unscanned neighbor has no chassis data to key by
        if (placedByIp.has(ip)) return;
        if (window.MapHidden && window.MapHidden.isHidden(ip)) return;   // hidden from the map, so not "to place" either
        unplaced.push({ ip: ip, meta: meta, device: deviceByIpLocal.get(ip) });
    });

    countEl.textContent = unplaced.length + ' device' + (unplaced.length === 1 ? '' : 's') + ' with no location set';
    mapUnplacedCount = unplaced.length;
    unplacedDevicesForExport = unplaced;
    if (exportBtn) exportBtn.style.display = unplaced.length > 0 ? '' : 'none';

    unplaced.forEach(function (row) {
        var rowEl = document.createElement('div');
        rowEl.style.cssText = 'padding:6px 12px; font-size:0.8rem; border-bottom:1px solid var(--map-ui-rule); display:flex; justify-content:space-between; align-items:center; gap:8px;';
        // Device-supplied (LLDP/DNS) and assigned via innerHTML below, so esc is required.
        var label = row.meta.hostname !== 'Unknown' ? window.esc(row.meta.hostname) : window.esc(row.ip);
        rowEl.innerHTML =
            '<span style="cursor:pointer; color:var(--map-link);">' + label + '</span>' +
            '<button type="button" style="width:auto; margin:0; padding:4px 8px; font-size:0.72rem;">Set location</button>';
        rowEl.querySelector('span').addEventListener('click', function () { window.openRightDrawer(row.ip); });
        rowEl.querySelector('button').addEventListener('click', function () { window.openLocationEditor(row.ip); });
        listEl.appendChild(rowEl);
    });
};

// A worklist for whoever walks the building placing pins. Serial comes from extractDeviceKeys.
window.exportUnplacedDevicesCsv = function() {
    if (unplacedDevicesForExport.length === 0) return;
    var rows = [['Hostname', 'IP', 'Serial', 'Model', 'Junos Version', 'Uptime']];
    unplacedDevicesForExport.forEach(function (row) {
        var device = row.device;
        var keys = device ? window.ConfigResolve.extractDeviceKeys(device) : null;
        var stackMember0 = device ? window.asArray(device.StackMembers)[0] : null;
        var model = stackMember0 ? stackMember0.Model : '';
        rows.push([
            row.meta.hostname !== 'Unknown' ? row.meta.hostname : '',
            row.ip,
            (keys && keys.serial) ? keys.serial : '',
            model || '',
            device ? device.JunosVersion : '',
            device ? device.Uptime : '',
        ]);
    });
    downloadCsv('unplaced_devices.csv', rows);
};

// ---- Export (export.js) ----
var mapPlacedForExport = [];   // set by renderMapMarkers

// The map as drawn right now, in container pixels: the tiles Leaflet shows, every filed link line and
// fan-out leg, the LAG badges, the racks and group bubbles (with their models, dimming and the
// selection) and the placed labels. export.js paints this onto a canvas.
window.mapExportScene = function () {
    if (!leafletMap) return null;
    var container = leafletMap.getContainer();
    var size = leafletMap.getSize();
    var crect = container.getBoundingClientRect();
    var tiles = [];
    container.querySelectorAll('.leaflet-tile-pane img.leaflet-tile').forEach(function (img) {
        if (!img.complete || !img.naturalWidth || img.style.visibility === 'hidden') return;
        var r = img.getBoundingClientRect();
        if (r.right < crect.left || r.bottom < crect.top || r.left > crect.right || r.top > crect.bottom) return;
        var op = parseFloat(getComputedStyle(img.parentNode).opacity);
        tiles.push({ src: img.src, x: r.left - crect.left, y: r.top - crect.top, w: r.width, h: r.height, opacity: isFinite(op) ? op : 1 });
    });
    var pane = container.querySelector('.leaflet-tile-pane');
    var lineOf = function (line) {
        var o = line.options || {};
        return {
            points: line.getLatLngs().map(function (ll) { var p = leafletMap.latLngToContainerPoint(ll); return [p.x, p.y]; }),
            color: o.color, weight: o.weight, opacity: o.opacity === undefined ? 1 : o.opacity,
            dash: o.dashArray ? String(o.dashArray).split(/[ ,]+/).map(Number).filter(isFinite) : null,
        };
    };
    var lines = [], legs = [], dots = [], badges = [];
    if (window.mapEdgeLayer) window.mapEdgeLayer.eachLayer(function (l) { if (l.getLatLngs) lines.push(lineOf(l)); });
    if (mapLegLayer) mapLegLayer.eachLayer(function (l) {
        if (l.getRadius) { var p = leafletMap.latLngToContainerPoint(l.getLatLng()); dots.push({ x: p.x, y: p.y, r: l.getRadius(), fill: l.options.fillColor, stroke: l.options.color }); }
        else if (l.getLatLngs) legs.push(lineOf(l));
    });
    if (mapBadgeLayer && mapLayerOn('map.badges')) mapBadgeLayer.eachLayer(function (b) {
        var p = leafletMap.latLngToContainerPoint(b.getLatLng());
        var el = b.getElement && b.getElement();
        badges.push({ x: p.x, y: p.y, text: el ? el.textContent : '' });
    });
    var focusOn = container.classList.contains('map-focus');
    var selected = mapSelectedIps();
    var markers = mapShownMarkers().map(function (marker) {
        var p = leafletMap.latLngToContainerPoint(marker.getLatLng());
        var el = marker.getElement && marker.getElement();
        var dim = focusOn && !(el && el.classList.contains('dm-focus'));
        if (marker._bubble) {
            var b = marker._bubble;
            return { kind: 'bubble', id: b.id, x: p.x, y: p.y, model: b.model, dim: dim,
                allDim: b.ips.length > 0 && b.ips.every(function (ip) { return mapDimmedIps.has(ip); }),
                selected: b.ips.some(function (ip) { return selected.has(ip); }) };
        }
        var rack = marker._rackState.rack, m = window.MapRacks.rackModel(rack);
        return { kind: 'rack', id: rack.key, x: p.x, y: p.y, model: m.model, layout: m.layout, dim: dim };
    });
    var labels = [];
    mapLabelState.placed.forEach(function (pl, id) {
        var mk = markers.find(function (m) { return m.id === id; });
        if (mk) labels.push({ x: mk.x, y: mk.y, placed: pl, dim: mk.dim });
    });
    return {
        width: size.x, height: size.y, tiles: tiles, tileFilter: pane ? getComputedStyle(pane).filter : 'none',
        background: getComputedStyle(container).backgroundColor,
        lines: lines, legs: legs, legDots: dots, badges: badges, markers: markers, labels: labels,
        k: mapMarkerSc.k, lod: mapMarkerSc.lod, health: mapLayerOn('map.health'), selectedIps: selected, dimmedIps: mapDimmedIps,
        layers: mapLayersPanel ? mapLayersPanel.state : null,
    };
};

// What the GeoJSON export writes: every placed device and every link between two placed devices.
window.mapExportGeo = function () {
    var TS = window.TopologyStyle;
    var details = TS.computeLinkDetails(globalTopologyData);
    var placed = new Map(mapPlacedForExport.map(function (p) { return [String(p.ip), p]; }));
    var devices = mapPlacedForExport.map(function (p) {
        var e = p.entry || {};
        return { ip: p.ip, lat: p.lat, lng: p.lng, hostname: e.hostname && e.hostname !== 'Unknown' ? e.hostname : null,
            model: p.model || ((e.units || []).map(function (u) { return u.model; }).filter(Boolean)[0] || null),
            health: e.health || null, memberCount: (e.units || []).length || 1, kind: e.kind || null, building: p.building, room: p.room };
    });
    var links = [];
    window.TopologyGraph.computeNeighborEdges(globalTopologyData).forEach(function (edge) {
        var a = String(edge.from), b = String(edge.to);
        if (!placed.has(a) || !placed.has(b)) return;
        var info = details.get(TS.pairKey(a, b)) || null;
        var base = TS.edgeStyle(info ? Object.assign({}, info, { unscanned: false }) : null);
        var aIsA = info && String(info.a) === a;
        links.push({ from: a, to: b, kind: base.kind, state: info ? (info.errDisabled ? 'error-disabled' : info.state) : null,
            speedMbps: info ? info.speedMbps : null, members: info ? info.members : 1,
            aPorts: info ? (aIsA ? info.aPorts : info.bPorts) : [], bPorts: info ? (aIsA ? info.bPorts : info.aPorts) : [] });
    });
    return { devices: devices, links: links };
};

// ---- live status effects (map-effects.js: halos, animated links, heatmaps, hover cards) ----
// Hooks only: map-effects.js reads this state through these accessors and never writes it.
function mapFxHost() {
    return {
        shown: function () { return mapShown; },
        edges: function () { return mapEdgeLines; },
        edgeLayer: function () { return window.mapEdgeLayer; },
        dimmedIps: function () { return mapDimmedIps; },
        markerScale: function () { return mapMarkerSc; },
        layerOn: mapLayerOn,
        layersPanel: function () { return mapLayersPanel; },
        restyleEdges: restyleMapEdges,
        markerById: function (id) { return mapClusterMarkers.get(id) || mapRackByKey.get(id) || null; },
        markerOfIp: function (ip) { return mapMarkersByIp.get(String(ip)) || null; },
    };
}
function mapFx(event, ids) {
    if (window.MapFx && leafletMap) window.MapFx.notify(event, leafletMap, mapFxHost, ids);
}

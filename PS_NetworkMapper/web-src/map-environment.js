// The Map's environment overlay (Layers > "Temperature & fan/PSU alerts", off by default): each rack
// or closet ringed in the colour of its hottest sensor, measured against Settings > Health thresholds,
// with a red mark where a fan or power supply has failed. environment.js does the reading; this file
// turns racks into overlay entries (pure, tested under node) and draws them with geo-map.js (map.js calls
// draw from its applyMapEnvironment hook). Every piece of text goes in with textContent.
(function () {
    'use strict';

    function envLib() {
        if (typeof window !== 'undefined' && window.PsnmEnvironment) return window.PsnmEnvironment;
        if (typeof require === 'function') return require('./environment.js');
        return null;
    }

    function str(v) { return v === null || v === undefined ? '' : String(v); }

    // racks: [{ key, lat, lng, name?, devices: [device records] }]. settings: the loaded settings.
    // previousOf(device): the same device in the snapshot before, or null (a power supply counts as
    // removed only if it was there before). Returns one entry per rack that has any readings:
    // { key, lat, lng, name, level, hottest, failedFans, failedPsus, alerts, label, title }.
    function aggregate(racks, settings, previousOf) {
        var E = envLib();
        if (!E) return [];
        var thresholds = E.thresholdsFrom(settings);
        var out = [];
        (racks || []).forEach(function (rack) {
            if (!rack || !Number.isFinite(rack.lat) || !Number.isFinite(rack.lng)) return;
            var s = E.rackSummary(rack.devices || [], thresholds, previousOf);
            if (!s.withData) return;
            var alerts = s.failedFans.length + s.failedPsus.length;
            var parts = [];
            if (s.hottest) parts.push('Hottest ' + (Math.round(s.hottest.c * 10) / 10) + ' C: ' + s.hottest.item + ' on ' + s.hottest.device + ' (' + s.level + ')');
            s.failedFans.forEach(function (f) { parts.push('Fan ' + f.item + ' on ' + f.device + ': ' + f.status); });
            s.failedPsus.forEach(function (p) { parts.push('Power supply ' + p.item + ' on ' + p.device + ': ' + p.status); });
            out.push({
                key: str(rack.key), lat: rack.lat, lng: rack.lng, name: str(rack.name),
                level: s.level, hottest: s.hottest, failedFans: s.failedFans, failedPsus: s.failedPsus, alerts: alerts,
                label: s.hottest ? (Math.round(s.hottest.c) + ' C') : '',
                title: parts.join('\n'),
            });
        });
        return out;
    }

    // How many racks the Layers row counts: those with a temperature over a threshold or a failure.
    function alertCount(entries) {
        return (entries || []).filter(function (e) { return e.alerts > 0 || e.level === 'warning' || e.level === 'critical'; }).length;
    }

    function alertElement(doc, entry) {
        var box = doc.createElement('div');
        box.className = 'map-env-alert' + (entry.failedFans.some(function (f) { return f.status === 'Failed'; }) ||
            entry.failedPsus.some(function (p) { return p.status === 'Failed'; }) ? '' : ' env-warn');
        var bits = [];
        if (entry.failedFans.length) bits.push(entry.failedFans.length + ' fan');
        if (entry.failedPsus.length) bits.push(entry.failedPsus.length + ' PSU');
        box.textContent = '! ' + bits.join(' ');
        box.setAttribute('title', entry.title);
        box.setAttribute('role', 'img');
        box.setAttribute('aria-label', 'Environment alert: ' + entry.title.replace(/\n/g, '; '));
        return box;
    }

    function tempElement(doc, entry) {
        var box = doc.createElement('div');
        box.className = 'map-env-temp env-lvl-text-' + entry.level;
        box.textContent = entry.label;
        box.setAttribute('title', entry.title);
        return box;
    }

    // L: window.GeoMap (geo-map.js). layer: a GeoMap.layerGroup to fill (cleared first). Halos sit in the overlay pane, under the rack
    // markers; the labels are non-interactive markers so they never steal a click from the rack.
    function draw(L, layer, entries, doc) {
        if (!L || !layer) return;
        layer.clearLayers();
        var E = envLib();
        var colors = (E && E.LEVEL_COLOR) || {};
        (entries || []).forEach(function (e) {
            var color = colors[e.level] || colors.unknown || '#6b7787';
            layer.addLayer(GeoMap.circleMarker([e.lat, e.lng], {
                radius: e.level === 'critical' ? 30 : 26, color: color, weight: e.level === 'ok' ? 2 : 3,
                opacity: 0.9, fillColor: color, fillOpacity: e.level === 'ok' ? 0.10 : 0.22, interactive: false,
                className: 'map-env-halo map-env-' + e.level,
            }));
            // The reading only where it matters: a healthy rack's halo is colour enough on a busy map.
            if (e.label && (e.level === 'warning' || e.level === 'critical')) {
                layer.addLayer(GeoMap.marker([e.lat, e.lng], {
                    icon: GeoMap.divIcon({ className: 'map-env-icon', html: tempElement(doc, e), iconSize: null, iconAnchor: [14, -26] }),
                    interactive: false, keyboard: false, zIndexOffset: 500,
                }));
            }
            if (e.alerts > 0) {
                layer.addLayer(GeoMap.marker([e.lat, e.lng], {
                    icon: GeoMap.divIcon({ className: 'map-env-icon', html: alertElement(doc, e), iconSize: null, iconAnchor: [-14, 40] }),
                    interactive: false, keyboard: false, zIndexOffset: 1000,
                }));
            }
        });
    }

    var MapEnvironment = { aggregate: aggregate, alertCount: alertCount, alertElement: alertElement, tempElement: tempElement, draw: draw };
    if (typeof module !== 'undefined' && module.exports) module.exports = MapEnvironment;
    else if (typeof window !== 'undefined') window.PsnmMapEnvironment = MapEnvironment;
})();

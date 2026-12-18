// The Map's engine: MapLibre GL (WebGL) behind a small, Leaflet-shaped API, so map.js and the files
// that draw on the Map (map-effects, blast-radius-view, map-environment, map-hidden, replay, wall-mode)
// keep one vocabulary: markers with HTML icons, polylines, circle markers, layer groups, popups and a
// tooltip. What is new:
//   - the basemap is vector tiles drawn by the GPU: the offline PMTiles extract the mapper serves
//     (Update-Basemap.ps1), else the online OpenStreetMap tiles, else a dark chart with a graticule and
//     a "basemap offline" note (GeoMap.basemapChain);
//   - links, leader lines and halos are GL layers (one GeoJSON source), markers are DOM elements;
//   - map.gl is the MapLibre map itself, for what this API does not cover.
//
// Zoom numbers are Leaflet's (256 px tiles): MapLibre's zoom + 1, so the constants and the grouping
// in map.js (MAX_MAP_ZOOM, REVEAL_MIN_ZOOM, project/unproject at zoom z) mean what they always did.
// The map stays north-up and flat: the custom panes (map-effects' canvas) rely on it.
//
// MapLibre itself is the lazy bundle #psnm-maplibre-bundle (map-vendor.mjs) and its worker
// #psnm-maplibre-worker, both evaluated by GeoMap.load() the first time the Map opens.

(function () {
    'use strict';

    var ZOFF = 1;                    // Leaflet zoom = MapLibre zoom + 1
    // Markers stack from here (plus their zIndexOffset), inside the canvas container's own stacking
    // context: over the GL canvas and the panes (map-effects' canvas is 450), as Leaflet's marker pane
    // (600) sat over its overlay panes; a negative offset (a replay ripple, -500) stays over them too.
    var MARKER_Z = 1000;
    var PANE_Z = { psnmBlast: 5000 };
    var TILE = 256;
    var MAX_LAT = 85.0511287798;
    var ml = null;                   // the maplibregl namespace once loaded
    var loading = null;

    // ---- geometry ------------------------------------------------------------------------------
    function LatLng(lat, lng) { this.lat = +lat; this.lng = +lng; }
    LatLng.prototype.equals = function (o) {
        o = toLatLng(o);
        return !!o && Math.abs(this.lat - o.lat) < 1e-9 && Math.abs(this.lng - o.lng) < 1e-9;
    };
    LatLng.prototype.toString = function () { return 'LatLng(' + this.lat + ', ' + this.lng + ')'; };
    function toLatLng(a, b) {
        if (a instanceof LatLng) return a;
        if (Array.isArray(a)) return new LatLng(a[0], a[1]);
        if (a && typeof a === 'object' && 'lat' in a) return new LatLng(a.lat, 'lng' in a ? a.lng : a.lon);
        if (typeof a === 'number' && typeof b === 'number') return new LatLng(a, b);
        return null;
    }

    function Point(x, y) { this.x = +x; this.y = +y; }
    Point.prototype.round = function () { return new Point(Math.round(this.x), Math.round(this.y)); };
    Point.prototype.add = function (p) { p = toPoint(p); return new Point(this.x + p.x, this.y + p.y); };
    Point.prototype.subtract = function (p) { p = toPoint(p); return new Point(this.x - p.x, this.y - p.y); };
    Point.prototype.distanceTo = function (p) { p = toPoint(p); return Math.hypot(this.x - p.x, this.y - p.y); };
    function toPoint(a, b) {
        if (a instanceof Point) return a;
        if (Array.isArray(a)) return new Point(a[0], a[1]);
        if (a && typeof a === 'object' && 'x' in a) return new Point(a.x, a.y);
        return new Point(a, b);
    }

    function Bounds(a, b) {
        this._sw = null; this._ne = null;
        if (Array.isArray(a) && b === undefined) a.forEach(this.extend, this);
        else { if (a) this.extend(a); if (b) this.extend(b); }
    }
    Bounds.prototype.extend = function (o) {
        if (o instanceof Bounds) { if (o.isValid()) { this.extend(o._sw); this.extend(o._ne); } return this; }
        var ll = toLatLng(o);
        if (!ll || !isFinite(ll.lat) || !isFinite(ll.lng)) return this;
        if (!this._sw) { this._sw = new LatLng(ll.lat, ll.lng); this._ne = new LatLng(ll.lat, ll.lng); return this; }
        this._sw.lat = Math.min(this._sw.lat, ll.lat); this._sw.lng = Math.min(this._sw.lng, ll.lng);
        this._ne.lat = Math.max(this._ne.lat, ll.lat); this._ne.lng = Math.max(this._ne.lng, ll.lng);
        return this;
    };
    Bounds.prototype.isValid = function () { return !!this._sw; };
    Bounds.prototype.getSouthWest = function () { return this._sw; };
    Bounds.prototype.getNorthEast = function () { return this._ne; };
    Bounds.prototype.getSouth = function () { return this._sw.lat; };
    Bounds.prototype.getNorth = function () { return this._ne.lat; };
    Bounds.prototype.getWest = function () { return this._sw.lng; };
    Bounds.prototype.getEast = function () { return this._ne.lng; };
    Bounds.prototype.getCenter = function () { return new LatLng((this._sw.lat + this._ne.lat) / 2, (this._sw.lng + this._ne.lng) / 2); };
    Bounds.prototype.contains = function (o) {
        var ll = toLatLng(o);
        return !!ll && this.isValid() && ll.lat >= this._sw.lat && ll.lat <= this._ne.lat && ll.lng >= this._sw.lng && ll.lng <= this._ne.lng;
    };
    function toBounds(a, b) { return a instanceof Bounds ? a : new Bounds(a, b); }

    // Web Mercator world pixels at Leaflet zoom z (256 px tiles), as Leaflet's EPSG:3857 projects.
    function project(ll, z) {
        ll = toLatLng(ll);
        var s = TILE * Math.pow(2, z);
        var lat = Math.max(-MAX_LAT, Math.min(MAX_LAT, ll.lat)) * Math.PI / 180;
        return new Point((ll.lng + 180) / 360 * s, (1 - Math.log(Math.tan(lat) + 1 / Math.cos(lat)) / Math.PI) / 2 * s);
    }
    function unproject(p, z) {
        p = toPoint(p);
        var s = TILE * Math.pow(2, z);
        var lng = p.x / s * 360 - 180;
        var n = Math.PI - 2 * Math.PI * p.y / s;
        return new LatLng(180 / Math.PI * Math.atan(0.5 * (Math.exp(n) - Math.exp(-n))), lng);
    }

    // [top, right, bottom, left] padding from Leaflet's padding / paddingTopLeft / paddingBottomRight.
    function fitPadding(o) {
        o = o || {};
        var p = o.padding ? toPoint(o.padding) : new Point(0, 0);
        var tl = o.paddingTopLeft ? toPoint(o.paddingTopLeft) : p, br = o.paddingBottomRight ? toPoint(o.paddingBottomRight) : p;
        return { top: tl.y, left: tl.x, bottom: br.y, right: br.x };
    }

    // ---- loading MapLibre ------------------------------------------------------------------------
    function evalLazy(id) {
        var src = document.getElementById(id);
        if (!src || !src.textContent.trim()) return false;
        var s = document.createElement('script');
        s.textContent = src.textContent;
        document.head.appendChild(s);
        s.remove();
        return true;
    }
    function load() {
        if (ml) return Promise.resolve(ml);
        if (loading) return loading;
        loading = new Promise(function (resolve, reject) {
            if (!window.PsnmMapLibre && !evalLazy('psnm-maplibre-bundle')) {
                reject(new Error('The map library is not in this page. Rebuild it with npm run build.'));
                return;
            }
            var V = window.PsnmMapLibre;
            if (!V || !V.maplibregl) { reject(new Error('The map library did not load.')); return; }
            ml = V.maplibregl;
            var w = document.getElementById('psnm-maplibre-worker');
            if (w && w.textContent.trim()) {
                var url = URL.createObjectURL(new Blob([w.textContent], { type: 'text/javascript' }));
                ml.setWorkerUrl(url);
            }
            if (V.Protocol) {
                var protocol = new V.Protocol();
                ml.addProtocol('pmtiles', protocol.tile);
            }
            resolve(ml);
        });
        loading.catch(function () { loading = null; });
        return loading;
    }

    // ---- events ----------------------------------------------------------------------------------
    // Leaflet event names map to MapLibre's of the same name; the event gets Leaflet's fields.
    var FACADE_ONLY = { viewreset: true, basemapchange: true };
    function wrapEvent(gm, type, e) {
        var out = { type: type, target: gm, originalEvent: e && e.originalEvent };
        if (e && e.lngLat) out.latlng = new LatLng(e.lngLat.lat, e.lngLat.lng);
        if (e && e.point) out.containerPoint = new Point(e.point.x, e.point.y);
        return out;
    }
    function splitTypes(types) { return String(types).split(/\s+/).filter(Boolean); }

    // ---- the map ---------------------------------------------------------------------------------
    function GMap(container, opts) {
        opts = opts || {};
        this.options = { zoomSnap: 1 };
        this._container = typeof container === 'string' ? document.getElementById(container) : container;
        this._container.classList.add('gm-map');
        this._listeners = [];            // [type, fn, wrapper]
        this._own = {};                  // facade-only events
        this._panes = {};
        this._layers = new Set();        // on-map markers, paths and groups
        this._paths = new Map();         // path -> feature props, for the GL source
        this._seq = 0;
        this._overlayDim = 1;
        this._dirty = false;
        this._popup = null;
        this._basemap = { mode: 'none', detail: '' };
        var self = this;
        var center = toLatLng(opts.center || [0, 0]);
        this.gl = new ml.Map({
            container: this._container,
            style: emptyStyle(),
            center: [center.lng, center.lat],
            zoom: Math.max(0, (opts.zoom || 2) - ZOFF),
            maxZoom: (opts.maxZoom || 21) - ZOFF,
            minZoom: 0,
            dragRotate: false, pitchWithRotate: false, touchPitch: false, maxPitch: 0,
            attributionControl: { compact: false },
            fadeDuration: 150,
            canvasContextAttributes: { preserveDrawingBuffer: false, antialias: true },
            renderWorldCopies: true,
        });
        if (this.gl.touchZoomRotate && this.gl.touchZoomRotate.disableRotation) this.gl.touchZoomRotate.disableRotation();
        if (this.gl.keyboard && this.gl.keyboard.disableRotation) this.gl.keyboard.disableRotation();
        if (opts.zoomControl !== false) this.gl.addControl(new ml.NavigationControl({ showCompass: false }), 'top-left');
        this._ready = new Promise(function (resolve) { self.gl.once('load', resolve); });
        this._ready.then(function () { self._ensureVectorLayers(); self._flush(); });
        // The pixel origin of "layer points" (Leaflet's coordinates for things drawn in a pane that pans
        // with the map); reset when a zoom ends, as Leaflet resets it on viewreset.
        this._resetOrigin();
        this.gl.on('move', function () { self._movePanes(); });
        this.gl.on('zoomend', function () { self._resetOrigin(); self._fire('viewreset', {}); });
        this.gl.on('resize', function () { self._movePanes(); });
    }
    GMap.prototype.whenReady = function (fn) { var self = this; this._ready.then(function () { fn.call(self); }); return this; };
    GMap.prototype.getContainer = function () { return this._container; };
    GMap.prototype.getSize = function () {
        var c = this.gl.getCanvasContainer().parentNode || this._container;
        return new Point(this._container.clientWidth || c.clientWidth, this._container.clientHeight || c.clientHeight);
    };
    GMap.prototype.invalidateSize = function () { this.gl.resize(); this._movePanes(); return this; };
    GMap.prototype.getZoom = function () { return this.gl.getZoom() + ZOFF; };
    GMap.prototype.getMaxZoom = function () { return this.gl.getMaxZoom() + ZOFF; };
    GMap.prototype.getCenter = function () { var c = this.gl.getCenter(); return new LatLng(c.lat, c.lng); };
    GMap.prototype.getBounds = function () { var b = this.gl.getBounds(); return new Bounds([b.getSouth(), b.getWest()], [b.getNorth(), b.getEast()]); };
    GMap.prototype.setView = function (center, zoom, o) {
        var ll = toLatLng(center);
        var cam = { center: [ll.lng, ll.lat], zoom: (zoom === undefined ? this.getZoom() : zoom) - ZOFF };
        if (o && o.animate) this.gl.easeTo(Object.assign(cam, { duration: 450 })); else this.gl.jumpTo(cam);
        return this;
    };
    GMap.prototype.setZoom = function (z, o) { return this.setView(this.getCenter(), z, o); };
    GMap.prototype._camera = function (bounds, o) {
        var b = toBounds(bounds);
        if (!b.isValid()) return null;
        var sw = b.getSouthWest(), ne = b.getNorthEast();
        var opts = { padding: fitPadding(o) };
        if (o && o.maxZoom !== undefined) opts.maxZoom = o.maxZoom - ZOFF;
        // A single point (one rack): no area to fit; centre it at the most the caller allows.
        if (sw.equals(ne)) return { center: [sw.lng, sw.lat], zoom: Math.min(this.gl.getMaxZoom(), opts.maxZoom !== undefined ? opts.maxZoom : 18 - ZOFF) };
        var cam = this.gl.cameraForBounds([[sw.lng, sw.lat], [ne.lng, ne.lat]], opts);
        return cam ? { center: cam.center, zoom: cam.zoom } : null;
    };
    GMap.prototype.fitBounds = function (bounds, o) {
        var cam = this._camera(bounds, o);
        if (!cam) return this;
        if (o && o.animate) this.gl.easeTo(Object.assign(cam, { duration: Math.round((o.duration || 0.45) * 1000) }));
        else this.gl.jumpTo(cam);
        return this;
    };
    GMap.prototype.flyToBounds = function (bounds, o) {
        var cam = this._camera(bounds, o);
        if (!cam) return this;
        this.gl.flyTo(Object.assign(cam, { duration: Math.round(((o && o.duration) || 1.2) * 1000) }));
        return this;
    };
    // The zoom at which the bounds fit, as Leaflet's getBoundsZoom(bounds, inside=false, padding).
    GMap.prototype.getBoundsZoom = function (bounds, inside, padding) {
        var b = toBounds(bounds);
        var size = this.getSize();
        var pad = padding ? toPoint(padding) : new Point(0, 0);
        var a = project(b.getNorthEast(), 0), c = project(b.getSouthWest(), 0);
        var w = Math.abs(a.x - c.x), h = Math.abs(a.y - c.y);
        var availW = Math.max(1, size.x - pad.x), availH = Math.max(1, size.y - pad.y);
        var z = (w || h) ? Math.log2(Math.min(w ? availW / w : Infinity, h ? availH / h : Infinity)) : this.getMaxZoom();
        return Math.max(0, Math.min(this.getMaxZoom(), Math.floor(z)));
    };
    GMap.prototype.project = function (ll, z) { return project(ll, z === undefined ? this.getZoom() : z); };
    GMap.prototype.unproject = function (p, z) { return unproject(p, z === undefined ? this.getZoom() : z); };
    GMap.prototype.latLngToContainerPoint = function (ll) {
        ll = toLatLng(ll);
        var p = this.gl.project([ll.lng, ll.lat]);
        return new Point(p.x, p.y);
    };
    GMap.prototype.containerPointToLatLng = function (p) {
        p = toPoint(p);
        var ll = this.gl.unproject([p.x, p.y]);
        return new LatLng(ll.lat, ll.lng);
    };
    // Layer points: world pixels at the zoom of the last reset, minus that reset's top-left.
    GMap.prototype._topLeftWorld = function (z) { return project(this.containerPointToLatLng([0, 0]), z); };
    GMap.prototype._resetOrigin = function () {
        this._originZoom = this.getZoom();
        this._origin = this._topLeftWorld(this._originZoom).round();
        this._movePanes();
    };
    GMap.prototype.latLngToLayerPoint = function (ll) { return project(ll, this._originZoom).subtract(this._origin); };
    GMap.prototype.containerPointToLayerPoint = function (p) {
        return toPoint(p).add(this._topLeftWorld(this._originZoom).subtract(this._origin));
    };
    GMap.prototype.layerPointToContainerPoint = function (p) {
        return toPoint(p).subtract(this._topLeftWorld(this._originZoom).subtract(this._origin));
    };

    // ---- panes: DOM layers over the canvas that pan with the map (Leaflet's createPane) ----------
    GMap.prototype.getPane = function (name) {
        if (name === 'markerPane') return this.gl.getCanvasContainer();
        return this._panes[name] || null;
    };
    GMap.prototype.createPane = function (name) {
        if (this._panes[name]) return this._panes[name];
        var el = document.createElement('div');
        el.className = 'gm-pane gm-pane-' + name;
        el.style.cssText = 'position:absolute;left:0;top:0;width:0;height:0;';
        this.gl.getCanvasContainer().appendChild(el);
        this._panes[name] = el;
        this._movePanes();
        return el;
    };
    GMap.prototype._movePanes = function () {
        if (!this._origin) return;
        // Mid-zoom the layer points of the last reset do not hold; the panes keep their place until it ends.
        if (Math.abs(this.getZoom() - this._originZoom) > 1e-6) return;
        var off = this._origin.subtract(this._topLeftWorld(this._originZoom));
        var t = 'translate3d(' + Math.round(off.x) + 'px,' + Math.round(off.y) + 'px,0)';
        for (var k in this._panes) { if (this._panes[k].style.transform !== t) this._panes[k].style.transform = t; }
    };

    // ---- events -----------------------------------------------------------------------------------
    // One record per listener: [type, fn, wrapper]. off(type, fn) finds it by the caller's function.
    GMap.prototype._listen = function (type, fn, ctx, once) {
        var self = this;
        var rec = [type, fn, null];
        rec[2] = function (e) {
            if (once) self._drop(rec);
            fn.call(ctx || self, wrapEvent(self, type, e));
        };
        this._listeners.push(rec);
        if (FACADE_ONLY[type]) (this._own[type] = this._own[type] || []).push(rec[2]);
        else this.gl.on(type, rec[2]);
    };
    GMap.prototype._drop = function (rec) {
        this._listeners = this._listeners.filter(function (l) { return l !== rec; });
        if (FACADE_ONLY[rec[0]]) this._own[rec[0]] = (this._own[rec[0]] || []).filter(function (w) { return w !== rec[2]; });
        else this.gl.off(rec[0], rec[2]);
    };
    GMap.prototype.on = function (types, fn, ctx) {
        var self = this;
        splitTypes(types).forEach(function (type) { self._listen(type, fn, ctx, false); });
        return this;
    };
    GMap.prototype.once = function (types, fn, ctx) {
        var self = this;
        splitTypes(types).forEach(function (type) { self._listen(type, fn, ctx, true); });
        return this;
    };
    GMap.prototype.off = function (types, fn) {
        var self = this;
        splitTypes(types).forEach(function (type) {
            self._listeners.filter(function (l) { return l[0] === type && (!fn || l[1] === fn); }).forEach(function (l) { self._drop(l); });
        });
        return this;
    };
    GMap.prototype._fire = function (type, e) {
        (this._own[type] || []).slice().forEach(function (w) { w(e); });
    };

    // ---- layers ----------------------------------------------------------------------------------
    GMap.prototype.addLayer = function (layer) { if (layer && !this._layers.has(layer)) { this._layers.add(layer); layer._addTo(this); } return this; };
    GMap.prototype.removeLayer = function (layer) { if (layer && this._layers.has(layer)) { this._layers.delete(layer); layer._removeFrom(this); } return this; };
    GMap.prototype.hasLayer = function (layer) {
        if (!layer) return false;
        if (this._layers.has(layer)) return true;
        return !!layer._group && layer._group._map === this && this.hasLayer(layer._group);
    };

    // ---- popups and the tooltip -------------------------------------------------------------------
    GMap.prototype.openPopup = function (content, latlng, o) {
        this.closePopup();
        var ll = toLatLng(latlng);
        var off = o && o.offset ? toPoint(o.offset) : new Point(0, 0);
        var self = this;
        this._popup = new ml.Popup({ offset: [off.x, off.y - 7], closeButton: true, closeOnClick: true, maxWidth: '320px', className: 'gm-popup', anchor: 'bottom' })
            .setLngLat([ll.lng, ll.lat]);
        if (typeof content === 'string') this._popup.setHTML(content); else this._popup.setDOMContent(content);
        var p = this._popup;
        p.on('close', function () { if (self._popup === p) self._popup = null; });
        p.addTo(this.gl);
        return this;
    };
    GMap.prototype.closePopup = function () { if (this._popup) { var p = this._popup; this._popup = null; p.remove(); } return this; };

    // ---- GL paths: polylines and circle markers in one GeoJSON source -----------------------------
    var PATH_DEFAULTS = { color: '#3388ff', weight: 3, opacity: 1, fillOpacity: 0.2, radius: 10, stroke: true, fill: true };
    var PANES = ['overlay', 'top'];
    GMap.prototype._ensureVectorLayers = function () {
        var gl = this.gl;
        if (!gl.getSource('gm-paths')) gl.addSource('gm-paths', { type: 'geojson', data: { type: 'FeatureCollection', features: [] } });
        var dim = this._overlayDim;
        PANES.forEach(function (pane) {
            var opacity = pane === 'overlay' ? ['*', ['get', 'o'], dim] : ['get', 'o'];
            var fillOpacity = pane === 'overlay' ? ['*', ['get', 'fo'], dim] : ['get', 'fo'];
            var base = function (id, type, filter) { return { id: id, type: type, source: 'gm-paths', filter: ['all', ['==', ['get', 'pane'], pane]].concat(filter) }; };
            if (!gl.getLayer('gm-circle-fill-' + pane)) gl.addLayer(Object.assign(base('gm-circle-fill-' + pane, 'circle', [['==', ['get', 'k'], 'circle'], ['==', ['get', 'f'], 1]]), {
                paint: { 'circle-radius': ['get', 'r'], 'circle-color': ['get', 'fc'], 'circle-opacity': fillOpacity, 'circle-pitch-alignment': 'map' },
            }));
            if (!gl.getLayer('gm-line-' + pane)) gl.addLayer(Object.assign(base('gm-line-' + pane, 'line', [['==', ['get', 'k'], 'line'], ['==', ['get', 'dashed'], 0]]), {
                layout: { 'line-cap': 'round', 'line-join': 'round', 'line-sort-key': ['get', 's'] },
                paint: { 'line-color': ['get', 'c'], 'line-width': ['get', 'w'], 'line-opacity': opacity },
            }));
            if (!gl.getLayer('gm-dash-' + pane)) gl.addLayer(Object.assign(base('gm-dash-' + pane, 'line', [['==', ['get', 'k'], 'line'], ['==', ['get', 'dashed'], 1]]), {
                layout: { 'line-cap': 'butt', 'line-join': 'round', 'line-sort-key': ['get', 's'] },
                paint: { 'line-color': ['get', 'c'], 'line-width': ['get', 'w'], 'line-opacity': opacity, 'line-dasharray': ['get', 'd'] },
            }));
            if (!gl.getLayer('gm-circle-' + pane)) gl.addLayer(Object.assign(base('gm-circle-' + pane, 'circle', [['==', ['get', 'k'], 'circle']]), {
                paint: { 'circle-radius': ['get', 'r'], 'circle-opacity': 0, 'circle-stroke-color': ['get', 'c'],
                    'circle-stroke-width': ['get', 'sw'], 'circle-stroke-opacity': opacity, 'circle-pitch-alignment': 'map' },
            }));
        });
    };
    // The basemap goes under these; anything added later (war-room layers) goes over them via map.gl.
    GMap.prototype._firstOverlayLayer = function () { return this.gl.getLayer('gm-circle-fill-overlay') ? 'gm-circle-fill-overlay' : undefined; };
    // Dims every link, leg and halo (not the 'top' pane): the blast-radius view's backdrop.
    GMap.prototype.setOverlayDim = function (f) {
        f = +f;
        if (this._overlayDim === f) return;
        this._overlayDim = f;
        if (!this.gl.getLayer('gm-line-overlay')) return;
        this.gl.setPaintProperty('gm-line-overlay', 'line-opacity', ['*', ['get', 'o'], f]);
        this.gl.setPaintProperty('gm-dash-overlay', 'line-opacity', ['*', ['get', 'o'], f]);
        this.gl.setPaintProperty('gm-circle-overlay', 'circle-stroke-opacity', ['*', ['get', 'o'], f]);
        this.gl.setPaintProperty('gm-circle-fill-overlay', 'circle-opacity', ['*', ['get', 'fo'], f]);
    };
    GMap.prototype._pathChanged = function (path) {
        if (path._onMap !== this) return;
        this._paths.set(path, path._feature(++this._seq));
        this._schedule();
    };
    GMap.prototype._pathRemoved = function (path) { if (this._paths.delete(path)) this._schedule(); };
    GMap.prototype._schedule = function () {
        if (this._dirty) return;
        this._dirty = true;
        var self = this;
        (window.requestAnimationFrame || setTimeout)(function () { self._flush(); });
    };
    GMap.prototype._flush = function () {
        this._dirty = false;
        var src = this.gl.getSource && this.gl.getSource('gm-paths');
        if (!src) return;
        var feats = [];
        this._paths.forEach(function (f) { if (f) feats.push(f); });
        feats.sort(function (a, b) { return a.properties.s - b.properties.s; });
        src.setData({ type: 'FeatureCollection', features: feats });
    };
    GMap.prototype.vectorFeatureCount = function () { var n = 0; this._paths.forEach(function (f) { if (f) n++; }); return n; };

    // ---- export ----------------------------------------------------------------------------------
    // The basemap alone as a PNG data URL (the links and markers are painted by export.js itself):
    // the overlay layers are hidden for one synchronous frame, read, and shown again.
    GMap.prototype.basemapSnapshot = function () {
        var gl = this.gl;
        if (this._basemap.mode === 'none' || this._basemap.mode === 'chart') return null;
        var ids = (gl.getStyle().layers || []).map(function (l) { return l.id; }).filter(function (id) { return id.indexOf('gm-') === 0 && id.indexOf('gm-grat') !== 0; });
        var vis = ids.map(function (id) { return gl.getLayoutProperty(id, 'visibility') || 'visible'; });
        ids.forEach(function (id) { gl.setLayoutProperty(id, 'visibility', 'none'); });
        var url = null;
        try { gl.redraw(); url = gl.getCanvas().toDataURL('image/png'); } catch (e) { url = null; }
        ids.forEach(function (id, i) { gl.setLayoutProperty(id, 'visibility', vis[i]); });
        try { gl.redraw(); } catch (e) { /* drawn at the next frame */ }
        return url;
    };

    // ---- the basemap: local PMTiles, then online OSM, then the chart -------------------------------
    function emptyStyle() {
        return { version: 8, sources: {}, layers: [{ id: 'gm-background', type: 'background', paint: { 'background-color': '#0d1014' } }] };
    }
    function abs(path) { return (window.location && /^https?:/.test(window.location.protocol)) ? window.location.origin + path : null; }

    GMap.prototype.basemap = function () { return Object.assign({}, this._basemap); };
    GMap.prototype._setBasemap = function (mode, detail) {
        this._basemap = { mode: mode, detail: detail || '' };
        this._container.setAttribute('data-basemap', mode);
        var note = this._container.querySelector('.gm-basemap-note');
        if (!note) {
            note = document.createElement('div');
            note.className = 'gm-basemap-note';
            note.setAttribute('role', 'status');
            this._container.appendChild(note);
        }
        note.textContent = mode === 'chart' ? 'BASEMAP OFFLINE' : '';
        note.title = detail || '';
        note.hidden = mode !== 'chart';
        this._fire('basemapchange', this.basemap());
        try { this._container.dispatchEvent(new CustomEvent('gm:basemap', { detail: this.basemap() })); } catch (e) { /* old browser */ }
    };
    // Removes whatever basemap is drawn (its sources and layers), leaving the background and gm-* layers.
    GMap.prototype._clearBasemap = function () {
        var gl = this.gl, st = gl.getStyle();
        (st.layers || []).forEach(function (l) { if (l.id.indexOf('gm-') !== 0) gl.removeLayer(l.id); });
        ['gm-grat'].forEach(function (id) { if (gl.getLayer(id)) gl.removeLayer(id); });
        Object.keys(st.sources || {}).forEach(function (id) { if (id !== 'gm-paths' && !gl.getLayer(id)) { try { gl.removeSource(id); } catch (e) { /* still used */ } } });
        if (this._graticuleOff) { this._graticuleOff(); this._graticuleOff = null; }
    };
    GMap.prototype._addBasemapLayers = function (layers) {
        var before = this._firstOverlayLayer();
        var gl = this.gl;
        layers.forEach(function (l) { if (!gl.getLayer(l.id)) gl.addLayer(l, before); });
    };

    // The local extract: vector tiles from /api/basemap, labels and icons from /api/basemap/glyphs and
    // /api/basemap/sprite when Update-Basemap.ps1 fetched them (without glyphs, no labels are drawn).
    GMap.prototype._useLocal = function (status) {
        var V = window.PsnmMapLibre, gl = this.gl;
        var url = abs('/api/basemap');
        if (!url || !V || !V.basemapLayers) return false;
        var flavor = V.namedFlavor('dark');
        var layers = V.basemapLayers('protomaps', flavor, { lang: 'en' });
        if (!status.glyphs) layers = layers.filter(function (l) { return l.type !== 'symbol'; });
        else gl.setGlyphs(abs('/api/basemap/glyphs/{fontstack}/{range}.pbf'));
        if (status.sprite) gl.setSprite(abs('/api/basemap/sprite'));
        else layers = layers.filter(function (l) { return !(l.layout && l.layout['icon-image']); });
        // Under the night-time instrument panel: no full-strength land colours.
        layers.forEach(function (l) { if (l.id === 'background') l.paint = Object.assign({}, l.paint, { 'background-color': '#0d1014' }); });
        gl.addSource('protomaps', { type: 'vector', url: 'pmtiles://' + url, attribution: '<a href="https://protomaps.com">Protomaps</a> &copy; <a href="https://openstreetmap.org/copyright">OpenStreetMap</a>' });
        this._addBasemapLayers(layers);
        this._setBasemap('local', 'Offline basemap' + (status.source ? ' (' + status.source + ')' : '') + (status.modified ? ', made ' + String(status.modified).slice(0, 10) : ''));
        return true;
    };
    // The online fallback: standard OSM tiles, inverted and desaturated into the dark theme.
    GMap.prototype._useOnline = function () {
        var gl = this.gl;
        gl.addSource('osm', { type: 'raster', tiles: ['https://tile.openstreetmap.org/{z}/{x}/{y}.png'], tileSize: 256, maxzoom: 19,
            attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors' });
        this._addBasemapLayers([{ id: 'osm', type: 'raster', source: 'osm', paint: {
            'raster-brightness-min': 0.9, 'raster-brightness-max': 0.08, 'raster-saturation': -0.6, 'raster-contrast': 0.1, 'raster-hue-rotate': 180, 'raster-fade-duration': 150,
        } }]);
        this._setBasemap('online', 'OpenStreetMap tiles (online)');
        // No tile ever arriving means no internet: the chart instead, with the note.
        var self = this, ok = 0, bad = 0;
        var onData = function (e) { if (e.sourceId === 'osm' && e.tile && e.dataType === 'source') ok++; };
        var onErr = function (e) {
            if (!e || !(e.sourceId === 'osm' || (e.source && e.source.id === 'osm'))) return;
            bad++;
            if (ok === 0 && bad >= 4 && self._basemap.mode === 'online') {
                gl.off('sourcedata', onData); gl.off('error', onErr);
                self._clearBasemap();
                self._useChart('No offline basemap, and the online map tiles could not be reached. Run .\\Update-Basemap.ps1 while the internet is reachable.');
            }
        };
        gl.on('sourcedata', onData);
        gl.on('error', onErr);
        return true;
    };
    // No basemap: the dark chart, with a graticule whose spacing follows the zoom.
    GMap.prototype._useChart = function (why) {
        var gl = this.gl, self = this;
        if (!gl.getSource('gm-grat')) gl.addSource('gm-grat', { type: 'geojson', data: { type: 'FeatureCollection', features: [] } });
        if (!gl.getLayer('gm-grat')) gl.addLayer({ id: 'gm-grat', type: 'line', source: 'gm-grat',
            paint: { 'line-color': '#26282b', 'line-width': ['match', ['get', 'major'], 1, 1.1, 0.6] } }, this._firstOverlayLayer());
        var draw = function () {
            var src = gl.getSource('gm-grat');
            if (src) src.setData(graticule(self.getBounds(), self.getZoom()));
        };
        gl.on('moveend', draw);
        this._graticuleOff = function () { gl.off('moveend', draw); };
        draw();
        this._setBasemap('chart', why || 'No basemap');
        return true;
    };
    // Starts the chain once the style is up. fetchStatus: resolves to /api/basemap/status (or rejects).
    GMap.prototype.basemapChain = function (fetchStatus) {
        var self = this;
        return this._ready.then(function () {
            return Promise.resolve().then(fetchStatus).catch(function () { return null; });
        }).then(function (status) {
            self._clearBasemap();
            if (status && status.available && (status.tileType === 'mvt' || !status.tileType) && self._useLocal(status)) return self.basemap();
            if (navigator && navigator.onLine === false) { self._useChart('No offline basemap, and this computer is offline. Run .\\Update-Basemap.ps1 while the internet is reachable.'); return self.basemap(); }
            self._useOnline();
            return self.basemap();
        });
    };

    // Lines every `step` degrees across the view (major every fifth), as GeoJSON.
    function graticule(bounds, zoom) {
        var steps = [30, 10, 5, 2, 1, 0.5, 0.2, 0.1, 0.05, 0.02, 0.01, 0.005, 0.002, 0.001, 0.0005, 0.0002];
        var span = Math.max(1e-6, bounds.getEast() - bounds.getWest());
        var step = steps[steps.length - 1];
        for (var i = 0; i < steps.length; i++) { if (span / steps[i] >= 6) { step = steps[i]; break; } }
        var feats = [];
        var s = Math.max(-MAX_LAT, bounds.getSouth()), n = Math.min(MAX_LAT, bounds.getNorth());
        var w = Math.max(-180, bounds.getWest()), e = Math.min(180, bounds.getEast());
        var major = function (v) { return Math.abs(Math.round(v / step) % 5) === 0 ? 1 : 0; };
        for (var x = Math.ceil(w / step) * step; x <= e && feats.length < 400; x += step) {
            feats.push({ type: 'Feature', properties: { major: major(x) }, geometry: { type: 'LineString', coordinates: [[x, s], [x, n]] } });
        }
        for (var y = Math.ceil(s / step) * step; y <= n && feats.length < 800; y += step) {
            feats.push({ type: 'Feature', properties: { major: major(y) }, geometry: { type: 'LineString', coordinates: [[w, y], [e, y]] } });
        }
        return { type: 'FeatureCollection', features: feats };
    }

    // ---- layer base ------------------------------------------------------------------------------
    function Layer() {}
    Layer.prototype.addTo = function (target) { target.addLayer(this); return this; };
    Layer.prototype.remove = function () {
        if (this._group) this._group.removeLayer(this);
        if (this._map) this._map.removeLayer(this);
        return this;
    };

    // ---- markers ---------------------------------------------------------------------------------
    function DivIcon(o) { this.options = Object.assign({ className: '', html: '', iconSize: [12, 12] }, o || {}); }
    // Leaflet's placement of an icon element: top-left at the point minus the anchor (default: the
    // middle of iconSize; none with iconSize null, where the icon's CSS centres itself).
    DivIcon.prototype._apply = function (el) {
        var o = this.options;
        el.className = 'gm-marker ' + (o.className || '');
        if (o.html instanceof Element) { el.textContent = ''; el.appendChild(o.html); } else el.innerHTML = o.html || '';
        var size = o.iconSize === null ? null : toPoint(o.iconSize || [12, 12]);
        if (size) { el.style.width = size.x + 'px'; el.style.height = size.y + 'px'; } else { el.style.width = ''; el.style.height = ''; }
        var anchor = o.iconAnchor ? toPoint(o.iconAnchor) : (size ? new Point(size.x / 2, size.y / 2) : new Point(0, 0));
        return anchor;
    };

    function Marker(latlng, o) {
        this._latlng = toLatLng(latlng);
        this.options = Object.assign({ interactive: true, keyboard: true, zIndexOffset: 0, draggable: false }, o || {});
        this._handlers = {};
        this._el = null;
        this._gl = null;
        this._map = null;
        var self = this;
        this.dragging = {
            enable: function () { self.options.draggable = true; if (self._gl) self._gl.setDraggable(true); if (self._el) self._el.classList.add('gm-draggable'); },
            disable: function () { self.options.draggable = false; if (self._gl) self._gl.setDraggable(false); if (self._el) self._el.classList.remove('gm-draggable'); },
            enabled: function () { return !!self.options.draggable; },
        };
    }
    Marker.prototype = Object.create(Layer.prototype);
    Marker.prototype.on = function (types, fn) { var self = this; splitTypes(types).forEach(function (t) { (self._handlers[t] = self._handlers[t] || []).push(fn); }); return this; };
    Marker.prototype.off = function (types, fn) {
        var self = this;
        splitTypes(types).forEach(function (t) { self._handlers[t] = (self._handlers[t] || []).filter(function (h) { return fn && h !== fn; }); });
        return this;
    };
    Marker.prototype.fire = function (t, e) {
        var self = this;
        e = Object.assign({ type: t, target: this, latlng: this._latlng }, e || {});
        (this._handlers[t] || []).slice().forEach(function (h) { h.call(self, e); });
        return this;
    };
    Marker.prototype.getLatLng = function () { return this._latlng; };
    Marker.prototype.setLatLng = function (ll) {
        this._latlng = toLatLng(ll);
        if (this._gl) this._gl.setLngLat([this._latlng.lng, this._latlng.lat]);
        if (this._tip && this._tipOpen) this._placeTip();
        return this;
    };
    Marker.prototype.getElement = function () { return this._el || undefined; };
    Marker.prototype.setIcon = function (icon) {
        this.options.icon = icon;
        if (this._el) this._applyIcon();
        return this;
    };
    Marker.prototype._z = function () { return MARKER_Z + (PANE_Z[this.options.pane] || 0) + (+this.options.zIndexOffset || 0); };
    Marker.prototype.setZIndexOffset = function (z) { this.options.zIndexOffset = z; if (this._el) this._el.style.zIndex = String(this._z()); return this; };
    Marker.prototype._applyIcon = function () {
        var el = this._el;
        var icon = this.options.icon || new DivIcon({ className: 'gm-default-icon' });
        var anchor = icon._apply(el);
        el.classList.add('maplibregl-marker');
        if (this.options.draggable) el.classList.add('gm-draggable');
        if (this.options.interactive === false) el.style.pointerEvents = 'none';
        if (this.options.keyboard !== false && this.options.interactive !== false) el.tabIndex = 0; else el.removeAttribute('tabindex');
        if (this.options.title) el.title = this.options.title;
        el.style.zIndex = String(this._z());
        if (this._gl) this._gl.setOffset([-anchor.x, -anchor.y]);
        return anchor;
    };
    Marker.prototype._addTo = function (map) {
        this._map = map;
        var self = this;
        var el = this._el = document.createElement('div');
        var anchor = this._applyIcon();
        this._gl = new ml.Marker({ element: el, anchor: 'top-left', offset: [-anchor.x, -anchor.y], draggable: !!this.options.draggable, subpixelPositioning: true })
            .setLngLat([this._latlng.lng, this._latlng.lat]);
        this._gl.addTo(map.gl);
        if (this.options.interactive !== false) {
            // A click on a marker is the marker's, never the map's (Leaflet's markers do not bubble).
            el.addEventListener('click', function (ev) {
                ev.stopPropagation();
                if (self._justDragged) return;
                self.fire('click', { originalEvent: ev });
            });
            el.addEventListener('dblclick', function (ev) { ev.stopPropagation(); });
            el.addEventListener('contextmenu', function (ev) { self.fire('contextmenu', { originalEvent: ev }); });
            el.addEventListener('mouseenter', function (ev) { self.fire('mouseover', { originalEvent: ev }); if (self._tip) self.openTooltip(); });
            el.addEventListener('mouseleave', function (ev) { self.fire('mouseout', { originalEvent: ev }); if (self._tip) self.closeTooltip(); });
            el.addEventListener('focus', function () { if (self._tip) self.openTooltip(); });
            el.addEventListener('blur', function () { if (self._tip) self.closeTooltip(); });
        }
        this._gl.on('dragstart', function () { self.fire('dragstart'); });
        this._gl.on('drag', function () { var p = self._gl.getLngLat(); self._latlng = new LatLng(p.lat, p.lng); self.fire('drag'); });
        this._gl.on('dragend', function () {
            var p = self._gl.getLngLat();
            self._latlng = new LatLng(p.lat, p.lng);
            self._justDragged = true;
            setTimeout(function () { self._justDragged = false; }, 0);
            self.fire('dragend');
        });
    };
    Marker.prototype._removeFrom = function () {
        this.closeTooltip();
        if (this._gl) this._gl.remove();
        this._gl = null; this._el = null; this._map = null;
    };
    Marker.prototype.bindTooltip = function (content, o) { this._tip = { content: content, options: o || {} }; return this; };
    Marker.prototype.unbindTooltip = function () { this.closeTooltip(); this._tip = null; return this; };
    Marker.prototype.openTooltip = function () {
        var map = this._map || (this._group && this._group._map);
        if (!this._tip || !map) return this;
        if (!this._tipEl) {
            var el = this._tipEl = document.createElement('div');
            var o = this._tip.options;
            el.className = 'gm-tooltip gm-tooltip-' + (o.direction || 'top') + ' ' + (o.className || '');
            el.setAttribute('role', 'tooltip');
            map.getContainer().appendChild(el);
            var self = this;
            this._tipMove = function () { self._placeTip(); };
            map.gl.on('move', this._tipMove);
        }
        var c = this._tip.content;
        var html = typeof c === 'function' ? c(this) : c;
        if (html instanceof Element) { this._tipEl.textContent = ''; this._tipEl.appendChild(html); } else this._tipEl.innerHTML = html || '';
        this._tipEl.style.opacity = this._tip.options.opacity === undefined ? '0.9' : String(this._tip.options.opacity);
        this._tipOpen = true;
        this._placeTip();
        return this;
    };
    Marker.prototype._placeTip = function () {
        var map = this._map || (this._group && this._group._map);
        if (!map || !this._tipEl) return;
        var p = map.latLngToContainerPoint(this._latlng);
        var off = this._tip.options.offset ? toPoint(this._tip.options.offset) : new Point(0, 0);
        this._tipEl.style.left = Math.round(p.x + off.x) + 'px';
        this._tipEl.style.top = Math.round(p.y + off.y) + 'px';
    };
    Marker.prototype.closeTooltip = function () {
        if (this._tipEl) {
            var map = this._map || (this._group && this._group._map);
            if (map && this._tipMove) map.gl.off('move', this._tipMove);
            this._tipEl.remove();
        }
        this._tipEl = null; this._tipMove = null; this._tipOpen = false;
        return this;
    };
    Marker.prototype.isTooltipOpen = function () { return !!this._tipOpen; };

    // ---- paths -----------------------------------------------------------------------------------
    function Path(kind, latlngs, o) {
        this._kind = kind;
        this.options = Object.assign({}, PATH_DEFAULTS, o || {});
        if (kind === 'circle' && this.options.fillColor === undefined) this.options.fillColor = this.options.color;
        if (kind === 'line') this._latlngs = (latlngs || []).map(function (l) { return toLatLng(l); });
        else this._latlng = toLatLng(latlngs);
        this._onMap = null;
    }
    Path.prototype = Object.create(Layer.prototype);
    Path.prototype.getLatLngs = function () { return this._latlngs.slice(); };
    Path.prototype.setLatLngs = function (lls) { this._latlngs = lls.map(function (l) { return toLatLng(l); }); this._changed(); return this; };
    Path.prototype.getLatLng = function () { return this._latlng; };
    Path.prototype.setLatLng = function (ll) { this._latlng = toLatLng(ll); this._changed(); return this; };
    Path.prototype.getRadius = function () { return this.options.radius; };
    Path.prototype.setRadius = function (r) { this.options.radius = r; this._changed(); return this; };
    Path.prototype.setStyle = function (st) { Object.assign(this.options, st || {}); if (this._kind === 'circle' && st && st.color && st.fillColor === undefined && !this._fillSet) this.options.fillColor = st.color; this._changed(); return this; };
    Path.prototype.getBounds = function () { return new Bounds(this._kind === 'line' ? this._latlngs : [this._latlng]); };
    Path.prototype.on = function () { return this; };
    Path.prototype.off = function () { return this; };
    Path.prototype.getElement = function () { return undefined; };
    Path.prototype._changed = function () { if (this._onMap) this._onMap._pathChanged(this); };
    Path.prototype._addTo = function (map) { this._onMap = map; map._pathChanged(this); };
    Path.prototype._removeFrom = function (map) { (map || this._onMap)._pathRemoved(this); this._onMap = null; };
    Path.prototype._feature = function (seq) {
        var o = this.options;
        var pane = o.pane === 'psnmBlast' ? 'top' : 'overlay';
        if (this._kind === 'line') {
            if (this._latlngs.length < 2) return null;
            var w = Math.max(0.1, +o.weight || 0);
            var dash = o.dashArray ? String(o.dashArray).split(/[ ,]+/).map(Number).filter(function (n) { return isFinite(n) && n >= 0; }) : [];
            var props = { k: 'line', pane: pane, c: o.color, w: o.stroke === false ? 0 : w, o: o.opacity === undefined ? 1 : +o.opacity, s: seq, dashed: dash.length >= 2 ? 1 : 0 };
            // Leaflet's dashes are in pixels, MapLibre's in line widths.
            if (props.dashed) props.d = dash.map(function (n) { return n / w; });
            return { type: 'Feature', properties: props, geometry: { type: 'LineString', coordinates: this._latlngs.map(function (l) { return [l.lng, l.lat]; }) } };
        }
        return { type: 'Feature', properties: { k: 'circle', pane: pane, r: +o.radius, c: o.color, sw: o.stroke === false ? 0 : +o.weight, o: o.opacity === undefined ? 1 : +o.opacity,
            f: o.fill === false ? 0 : 1, fc: o.fillColor || o.color, fo: o.fillOpacity === undefined ? 0.2 : +o.fillOpacity, s: seq },
            geometry: { type: 'Point', coordinates: [this._latlng.lng, this._latlng.lat] } };
    };

    // ---- groups ----------------------------------------------------------------------------------
    function Group(layers, o) {
        this.options = o || {};
        this._items = new Set();
        this._map = null;
        var self = this;
        (layers || []).forEach(function (l) { self.addLayer(l); });
    }
    Group.prototype = Object.create(Layer.prototype);
    Group.prototype.addLayer = function (l) {
        if (!l || this._items.has(l)) return this;
        if (l._group && l._group !== this) l._group.removeLayer(l);
        this._items.add(l);
        l._group = this;
        if (this._map) l._addTo(this._map);
        return this;
    };
    Group.prototype.removeLayer = function (l) {
        if (!l || !this._items.has(l)) return this;
        this._items.delete(l);
        if (this._map) l._removeFrom(this._map);
        l._group = null;
        return this;
    };
    Group.prototype.clearLayers = function () { var self = this; Array.from(this._items).forEach(function (l) { self.removeLayer(l); }); return this; };
    Group.prototype.eachLayer = function (fn, ctx) { Array.from(this._items).forEach(function (l) { fn.call(ctx, l); }); return this; };
    Group.prototype.getLayers = function () { return Array.from(this._items); };
    Group.prototype.hasLayer = function (l) { return this._items.has(l); };
    Group.prototype.getBounds = function () {
        var b = new Bounds();
        this._items.forEach(function (l) { if (l.getBounds) b.extend(l.getBounds()); else if (l.getLatLng) b.extend(l.getLatLng()); });
        return b;
    };
    Group.prototype._addTo = function (map) { this._map = map; this._items.forEach(function (l) { l._addTo(map); }); };
    Group.prototype._removeFrom = function (map) { this._items.forEach(function (l) { l._removeFrom(map); }); this._map = null; };
    Group.prototype.setStyle = function (st) { this._items.forEach(function (l) { if (l.setStyle) l.setStyle(st); }); return this; };

    var GeoMap = {
        load: load,
        loaded: function () { return !!ml; },
        map: function (container, o) { if (!ml) throw new Error('GeoMap.load() first.'); return new GMap(container, o); },
        marker: function (ll, o) { return new Marker(ll, o); },
        divIcon: function (o) { return new DivIcon(o); },
        polyline: function (lls, o) { return new Path('line', lls, o); },
        circleMarker: function (ll, o) { return new Path('circle', ll, o); },
        layerGroup: function (layers, o) { return new Group(layers, o); },
        featureGroup: function (layers, o) { return new Group(layers, o); },
        latLng: toLatLng,
        latLngBounds: function (a, b) { return new Bounds(a, b); },
        point: toPoint,
        DomUtil: {
            setPosition: function (el, p) { p = toPoint(p); el.style.transform = 'translate3d(' + p.x + 'px,' + p.y + 'px,0)'; },
        },
        // Pure helpers, for the tests.
        _project: project, _unproject: unproject, _graticule: graticule, _fitPadding: fitPadding,
        LatLng: LatLng, Point: Point, Bounds: Bounds, ZOOM_OFFSET: ZOFF,
    };
    if (typeof module !== 'undefined' && module.exports) module.exports = GeoMap;
    if (typeof window !== 'undefined') window.GeoMap = GeoMap;
})();

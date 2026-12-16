// The Export menus on the Diagram and the Map (index.html #export-diagram, #export-map): what each
// format is built from, and the download. Every file is made in the browser and saved through a Blob
// and an <a download>, so this works the same from file:// and from the local server.
//
//   Diagram  PNG (current view / whole diagram) - vis-network's own renderer at 2x (graph.js
//              renderDiagramToCanvas), so layers, labels mode and highlighting are exactly as drawn,
//              under a title strip (capture time, device count, preset or hidden layers).
//            SVG - export-svg.js, built from the positions and the marker model, vector throughout.
//            draw.io - export-drawio.js, an editable mxfile.
//            Links CSV - every link in the snapshot (export-data.js linksCsvRows).
//   Map      PNG (current view) - painted here from map.js mapExportScene: the OSM tiles re-fetched
//              with CORS (OSM sends Access-Control-Allow-Origin) through the same dark filter, then
//              links, racks, bubbles and labels drawn by the same painters as the Diagram. If a tile
//              cannot be fetched that way (a proxy strips the header, offline), it exports without
//              tiles and says so on the image rather than failing or tainting the canvas.
//            GeoJSON - placed devices as Points and links as LineStrings (export-data.js geoJson).

(function () {
    var STRIP = 30;          // title strip height, CSS px
    var RATIO = 2;           // PNG device pixels per CSS pixel
    var TILE_TIMEOUT_MS = 8000;

    function ED() { return window.ExportData; }
    function activeSnapshot() {
        try { return (typeof loadedSnapshots !== 'undefined' && loadedSnapshots[activeSnapshotIndex]) || null; } catch (err) { return null; }
    }
    function stamp() { return ED().captureStamp(activeSnapshot(), window.parseTimestampMs); }
    function topology() { try { return (typeof globalTopologyData !== 'undefined' && globalTopologyData) || []; } catch (err) { return []; } }
    function deviceCount() { return topology().filter(function (d) { return d && d.DeviceIP; }).length; }
    function vlanValue() { var el = document.getElementById('vlanFilter'); return el ? el.value : 'ALL'; }
    function plural(n, word) { return n + ' ' + word + (n === 1 ? '' : 's'); }

    // ---- download ----

    function download(name, content, mime) {
        var blob = content instanceof Blob ? content : new Blob([content], { type: mime });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url; a.download = name; a.rel = 'noopener'; a.style.display = 'none';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        // Revoked a little later: some browsers start reading the blob after click() returns.
        setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
        return name;
    }
    function canvasToBlob(canvas) {
        return new Promise(function (resolve, reject) {
            try {
                canvas.toBlob(function (b) { if (b) resolve(b); else reject(new Error('The image is too large for this browser to encode.')); }, 'image/png');
            } catch (err) { reject(err); }
        });
    }

    // ---- shared painting ----

    function drawStrip(ctx, width, left, right) {
        ctx.save();
        ctx.fillStyle = '#0b0e13'; ctx.fillRect(0, 0, width, STRIP);
        ctx.fillStyle = '#2a313c'; ctx.fillRect(0, STRIP - 1, width, 1);
        ctx.textBaseline = 'middle';
        ctx.font = '600 13px "Segoe UI", Tahoma, Arial, sans-serif';
        ctx.fillStyle = '#e6ebf2'; ctx.textAlign = 'left';
        var lw = Math.min(ctx.measureText(left).width, width * 0.55);
        fitText(ctx, left, 12, STRIP / 2, width * 0.55);
        ctx.font = '12px "Segoe UI", Tahoma, Arial, sans-serif';
        ctx.fillStyle = '#9fb0c6'; ctx.textAlign = 'right';
        fitText(ctx, right, width - 12, STRIP / 2, Math.max(40, width - lw - 48));
        ctx.restore();
    }
    // Draws text, cut with an ellipsis to maxW.
    function fitText(ctx, str, x, y, maxW) {
        var s = String(str || '');
        if (ctx.measureText(s).width > maxW) {
            while (s.length > 1 && ctx.measureText(s + '…').width > maxW) s = s.slice(0, -1);
            s += '…';
        }
        ctx.fillText(s, x, y);
    }
    // The Diagram canvas's CSS background: radial-gradient(ellipse at 50% 40%, #182029 0%, #11151b 70%).
    function diagramBackground(ctx, w, h) {
        ctx.save();
        ctx.beginPath(); ctx.rect(0, 0, w, h); ctx.clip();
        ctx.fillStyle = '#11151b'; ctx.fillRect(0, 0, w, h);
        var cx = w / 2, cy = h * 0.4, rx = Math.SQRT2 * w / 2, ry = Math.SQRT2 * h * 0.6;
        ctx.translate(cx, cy); ctx.scale(1, ry / rx);
        var g = ctx.createRadialGradient(0, 0, 0, 0, 0, rx);
        g.addColorStop(0, '#182029'); g.addColorStop(0.7, '#11151b'); g.addColorStop(1, '#11151b');
        ctx.fillStyle = g; ctx.fillRect(-rx, -rx, 2 * rx, 2 * rx);
        ctx.restore();
    }

    // ---- what the Diagram shows, in words ----

    function diagramFilterText() {
        var TL = window.TopologyLayers;
        var scene = window.__debug && window.__debug.layersPanel ? window.__debug.layersPanel : null;
        var state = scene ? scene.state : null;
        var f = { labelMode: state ? (state.labelMode || 'auto') : 'auto', vlan: vlanValue() };
        if (state && TL) {
            var preset = TL.matchingPreset(state.layers);
            if (preset && preset !== 'all') f.presetLabel = TL.PRESETS[preset].label;
            else if (!preset) f.hiddenLayers = TL.DIAGRAM_LAYERS.filter(function (l) { return l.section !== 'overlays' && state.layers[l.id] === false; }).map(function (l) { return l.label; });
        }
        return ED().filterText(f);
    }
    function diagramTitle(scene) {
        var shown = 0, groups = 0;
        (scene ? scene.nodes : []).forEach(function (n) { if (n.model.kind === 'cluster') groups++; else shown++; });
        var total = deviceCount();
        var right = plural(total, 'device') + ' · ' + shown + ' shown' + (groups ? ' (+' + plural(groups, 'collapsed group') + ')' : '') + ' · ' + diagramFilterText();
        return { left: 'Network topology — captured ' + ED().stampText(stamp()), right: right };
    }

    // ---- Diagram exports ----

    function exportDiagramPng(fit) {
        if (typeof window.renderDiagramToCanvas !== 'function') throw new Error('The diagram is not ready.');
        var scene = window.diagramExportScene();
        var r = window.renderDiagramToCanvas({ fit: fit, ratio: RATIO });
        if (!r) throw new Error('Load a topology first.');
        var out = document.createElement('canvas');
        out.width = Math.round(r.width * RATIO); out.height = Math.round((r.height + STRIP) * RATIO);
        var ctx = out.getContext('2d');
        ctx.scale(RATIO, RATIO);
        var t = diagramTitle(scene);
        drawStrip(ctx, r.width, t.left, t.right);
        ctx.translate(0, STRIP);
        diagramBackground(ctx, r.width, r.height);
        ctx.drawImage(r.canvas, 0, 0, r.width, r.height);
        return canvasToBlob(out).then(function (blob) {
            return download(ED().fileName(stamp(), fit ? 'diagram.png' : 'diagram_view.png'), blob);
        });
    }

    function measureFn() {
        var c = document.createElement('canvas').getContext('2d');
        return function (text, font) { c.font = font; return c.measureText(text).width; };
    }

    function exportDiagramSvg() {
        var scene = window.diagramExportScene();
        if (!scene || !scene.nodes.length) throw new Error('Load a topology first.');
        scene.title = diagramTitle(scene);
        var res = window.ExportSvg.buildSvg(scene, { measure: measureFn() });
        return download(ED().fileName(stamp(), 'diagram.svg'), res.svg, 'image/svg+xml;charset=utf-8');
    }

    function exportDiagramDrawio() {
        var scene = window.diagramExportScene();
        if (!scene || !scene.nodes.length) throw new Error('Load a topology first.');
        var res = window.ExportDrawio.buildDrawio(scene, { name: 'Topology ' + ED().stampText(stamp()), nameOf: scene.nameOf });
        return download(ED().fileName(stamp(), 'diagram.drawio'), res.xml, 'application/vnd.jgraph.mxfile;charset=utf-8');
    }

    function exportLinksCsv() {
        var TS = window.TopologyStyle;
        var topo = topology();
        if (!topo.length) throw new Error('Load a topology first.');
        var meta = window.TopologyGraph.buildSwitchMapNodeMeta(topo);
        var nameOf = function (ip) { var m = meta.get(String(ip)); return m && m.hostname && m.hostname !== 'Unknown' ? m.hostname : String(ip); };
        var links = [];
        TS.computeLinkDetails(topo).forEach(function (info) { links.push({ info: info, kind: TS.edgeStyle(info).kind }); });
        links.sort(function (x, y) {
            var a = nameOf(x.info.a) + '|' + nameOf(x.info.b), b = nameOf(y.info.a) + '|' + nameOf(y.info.b);
            return a < b ? -1 : a > b ? 1 : 0;
        });
        var rows = ED().linksCsvRows(links, nameOf, TS.formatSpeed);
        // A BOM so Excel reads the UTF-8 as UTF-8.
        return download(ED().fileName(stamp(), 'links.csv'), '﻿' + ED().toCsv(rows), 'text/csv;charset=utf-8');
    }

    // ---- Map exports ----

    function loadCorsImage(src) {
        return new Promise(function (resolve, reject) {
            var img = new Image();
            var timer = setTimeout(function () { img.src = ''; reject(new Error('timeout')); }, TILE_TIMEOUT_MS);
            img.crossOrigin = 'anonymous';
            img.onload = function () { clearTimeout(timer); resolve(img); };
            img.onerror = function () { clearTimeout(timer); reject(new Error('tile not available with CORS')); };
            img.src = src;
        });
    }

    function canvasFilterSupported(ctx) {
        try { ctx.filter = 'invert(1)'; var ok = ctx.filter === 'invert(1)'; ctx.filter = 'none'; return ok; } catch (err) { return false; }
    }

    // Tiles into their own canvas, through the map's CSS filter. Throws if the canvas got tainted.
    function paintTiles(scene, images) {
        var c = document.createElement('canvas');
        c.width = Math.round(scene.width * RATIO); c.height = Math.round(scene.height * RATIO);
        var ctx = c.getContext('2d');
        var useFilter = scene.tileFilter && scene.tileFilter !== 'none' && canvasFilterSupported(ctx);
        if (useFilter) ctx.filter = scene.tileFilter;
        ctx.scale(RATIO, RATIO);
        scene.tiles.forEach(function (t, i) {
            // Rounded out by a hair so neighbouring tiles leave no seam.
            ctx.drawImage(images[i], Math.floor(t.x), Math.floor(t.y), Math.ceil(t.w + (t.x - Math.floor(t.x))) + 0.5, Math.ceil(t.h + (t.y - Math.floor(t.y))) + 0.5);
        });
        ctx.filter = 'none';
        // getImageData throws a SecurityError on a tainted canvas: the check that tiles are usable.
        var data = ctx.getImageData(0, 0, c.width, c.height);
        if (!useFilter && scene.tileFilter && scene.tileFilter !== 'none') {
            ED().applyCssFilter(data, scene.tileFilter);
            ctx.putImageData(data, 0, 0);
        }
        return c;
    }

    function drawPolyline(ctx, l) {
        if (!l.points || l.points.length < 2) return;
        ctx.save();
        ctx.globalAlpha *= l.opacity === undefined ? 1 : l.opacity;
        ctx.strokeStyle = l.color || '#9fb0c6';
        ctx.lineWidth = l.weight || 2;
        ctx.lineCap = 'round'; ctx.lineJoin = 'round';
        if (l.dash && l.dash.length && ctx.setLineDash) ctx.setLineDash(l.dash);
        ctx.beginPath();
        ctx.moveTo(l.points[0][0], l.points[0][1]);
        for (var i = 1; i < l.points.length; i++) ctx.lineTo(l.points[i][0], l.points[i][1]);
        ctx.stroke();
        ctx.restore();
    }

    function roundRect(ctx, x, y, w, h, r) {
        ctx.beginPath();
        ctx.moveTo(x + r, y); ctx.lineTo(x + w - r, y); ctx.quadraticCurveTo(x + w, y, x + w, y + r);
        ctx.lineTo(x + w, y + h - r); ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
        ctx.lineTo(x + r, y + h); ctx.quadraticCurveTo(x, y + h, x, y + h - r);
        ctx.lineTo(x, y + r); ctx.quadraticCurveTo(x, y, x + r, y);
        ctx.closePath();
    }

    // A group bubble as map-cluster.js bubbleHtml lays it out: two cabinets behind, a front cabinet
    // of three units, the health stripe and dot, and the count badge. (cx, cy) its centre.
    function drawBubble(ctx, cx, cy, m, k, showHealth) {
        var DM = window.DeviceMarker, MC = window.MapCluster;
        var G = DM.GEOM, C = DM.COLORS, B = MC.BUBBLE;
        var hs = DM.healthStyle(showHealth ? m.model.summary.worst : 'ok');
        ctx.save();
        ctx.globalAlpha *= (m.dim ? 0.24 : 1) * (m.allDim ? 0.3 : 1);
        ctx.translate(cx, cy); ctx.scale(k, k); ctx.translate(-B.w / 2, -B.h / 2);
        var cab = function (x, y, fill) {
            roundRect(ctx, x, y, G.W, B.cabH, G.RADIUS);
            ctx.fillStyle = fill; ctx.fill();
            ctx.lineWidth = 1.2; ctx.strokeStyle = C.chassisEdge; ctx.stroke();
        };
        cab(2 * B.offset, 0, '#181d24');
        cab(B.offset, B.offset, '#181d24');
        var fy = 2 * B.offset;
        if (m.selected) {
            ctx.save(); ctx.shadowColor = C.selectedGlow; ctx.shadowBlur = 10;
            ctx.strokeStyle = C.selected; ctx.lineWidth = 2.5;
            roundRect(ctx, -G.RING, fy - G.RING, G.W + 2 * G.RING, B.cabH + 2 * G.RING, G.RADIUS + 2); ctx.stroke();
            ctx.restore();
        }
        cab(0, fy, C.chassis);
        if (showHealth) { ctx.fillStyle = hs.color; ctx.fillRect(G.STRIPE_X, fy + G.CAP, G.STRIPE_W, B.cabH - 2 * G.CAP); }
        for (var j = 0; j < B.units; j++) {
            var ux = G.PAD_L, uy = fy + G.CAP + j * (B.unitH + G.GAP), cyu = uy + B.unitH / 2;
            ctx.fillStyle = C.unit; ctx.fillRect(ux, uy, G.UW, B.unitH);
            ctx.lineWidth = 1; ctx.strokeStyle = C.unitEdge; ctx.strokeRect(ux + 0.5, uy + 0.5, G.UW - 1, B.unitH - 1);
            ctx.fillStyle = C.ports;
            for (var px = ux + G.PORTS_X; px + G.PORT_W <= ux + G.UW - G.PORTS_RIGHT + 0.01; px += G.PORT_PITCH) ctx.fillRect(px, cyu - G.PORT_H / 2, G.PORT_W, G.PORT_H);
            ctx.fillStyle = C.ledOn; ctx.beginPath(); ctx.arc(ux + G.UW - G.LED_FROM_RIGHT, cyu, G.LED_R, 0, Math.PI * 2); ctx.fill();
        }
        if (showHealth && hs.dot) {
            ctx.beginPath(); ctx.arc(G.W - 2, fy + 1, G.DOT_R, 0, Math.PI * 2);
            ctx.fillStyle = hs.dot === 'solid' ? hs.color : C.canvas; ctx.fill();
            ctx.lineWidth = 2; ctx.strokeStyle = hs.color; ctx.stroke();
        }
        // The count badge, overhanging the bottom-right corner.
        var label = m.model.count > 999 ? '999+' : String(m.model.count);
        ctx.font = '700 10.5px ' + DM.FONT_FACE;
        var bw = Math.max(20, ctx.measureText(label).width + 10), bh = 17;
        var bx = B.w + 7 - bw, by = B.h + 7 - bh;
        roundRect(ctx, bx, by, bw, bh, 8.5);
        ctx.fillStyle = C.clusterChassis; ctx.fill();
        ctx.lineWidth = 1.5; ctx.strokeStyle = C.cluster; ctx.stroke();
        ctx.fillStyle = C.clusterText; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        ctx.fillText(label, bx + bw / 2, by + bh / 2 + 0.5);
        ctx.restore();
    }

    function paintMap(ctx, scene, tileCanvas) {
        var DM = window.DeviceMarker, LD = window.LabelDeclutter;
        ctx.fillStyle = scene.background || '#11151b';
        ctx.fillRect(0, 0, scene.width, scene.height);
        if (tileCanvas) ctx.drawImage(tileCanvas, 0, 0, scene.width, scene.height);
        scene.legs.forEach(function (l) { drawPolyline(ctx, l); });
        scene.legDots.forEach(function (d) {
            ctx.beginPath(); ctx.arc(d.x, d.y, d.r, 0, Math.PI * 2);
            ctx.fillStyle = d.fill || '#c9d2de'; ctx.fill(); ctx.lineWidth = 1; ctx.strokeStyle = d.stroke || '#11151b'; ctx.stroke();
        });
        scene.lines.forEach(function (l) { drawPolyline(ctx, l); });
        ctx.save();
        ctx.font = '700 10px "Segoe UI", Tahoma, Arial, sans-serif'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        ctx.lineJoin = 'round'; ctx.lineWidth = 4; ctx.strokeStyle = '#11151b'; ctx.fillStyle = '#9fb0c6';
        scene.badges.forEach(function (b) { ctx.strokeText(b.text, b.x, b.y); ctx.fillText(b.text, b.x, b.y); });
        ctx.restore();
        scene.markers.forEach(function (m) {
            if (m.kind === 'bubble') { drawBubble(ctx, m.x, m.y, m, scene.k, scene.health); return; }
            ctx.save();
            // The DOM marker's drop shadow.
            ctx.shadowColor = 'rgba(0,0,0,0.75)'; ctx.shadowBlur = 7 * scene.k; ctx.shadowOffsetY = 2 * scene.k;
            ctx.fillStyle = 'rgba(0,0,0,0.01)';
            ctx.fillRect(m.x - m.layout.w * scene.k / 2 + 2, m.y - m.layout.h * scene.k / 2 + 2, m.layout.w * scene.k - 4, m.layout.h * scene.k - 4);
            ctx.restore();
            DM.drawMarker(ctx, m.x, m.y, m.model, m.layout, { k: scene.k, lod: scene.lod, scale: 1, alpha: m.dim ? 0.24 : 1,
                selected: scene.selectedIps, dimmedIps: scene.dimmedIps, health: scene.health });
        });
        scene.labels.forEach(function (l) { LD.drawLabel(ctx, l.x, l.y, l.placed, 1, l.dim ? 0.24 : 1); });
    }

    function drawNote(ctx, width, height, textLines, corner) {
        ctx.save();
        ctx.font = '11px "Segoe UI", Tahoma, Arial, sans-serif';
        var w = Math.max.apply(null, textLines.map(function (t) { return ctx.measureText(t).width; })) + 14;
        var h = textLines.length * 15 + 8;
        var x = corner === 'left' ? 8 : width - w - 8, y = height - h - 8;
        ctx.fillStyle = 'rgba(15,19,24,0.85)'; roundRect(ctx, x, y, w, h, 4); ctx.fill();
        ctx.fillStyle = corner === 'left' ? '#e8c27e' : '#9fb0c6'; ctx.textBaseline = 'middle';
        textLines.forEach(function (t, i) { ctx.fillText(t, x + 7, y + 4 + 7.5 + i * 15); });
        ctx.restore();
    }

    function mapTitle(scene) {
        var geo = window.mapExportGeo ? window.mapExportGeo() : { devices: [] };
        var st = scene.layers || {};
        var hidden = (window.TopologyLayers ? window.TopologyLayers.MAP_LAYERS : []).filter(function (l) { return l.section === 'links' && st.layers && st.layers[l.id] === false; }).map(function (l) { return l.label + ' links'; });
        var right = plural(deviceCount(), 'device') + ' · ' + geo.devices.length + ' placed · '
            + ED().filterText({ hiddenLayers: hidden, labelMode: st.labelMode || 'auto', rackDetail: st.rackDetail || 'auto', vlan: vlanValue() });
        return { left: 'Network map — captured ' + ED().stampText(stamp()), right: right };
    }

    // Resolves to { name, tiles: bool }.
    function exportMapPng() {
        if (typeof window.mapExportScene !== 'function') return Promise.reject(new Error('The map is not ready.'));
        var scene = window.mapExportScene();
        if (!scene) return Promise.reject(new Error('Open the Map first.'));
        return Promise.all(scene.tiles.map(function (t) { return loadCorsImage(t.src); })).then(function (images) {
            try { return paintTiles(scene, images); } catch (err) { return null; }
        }, function () { return null; }).then(function (tileCanvas) {
            var tilesOk = !!tileCanvas || !scene.tiles.length;
            var out = document.createElement('canvas');
            out.width = Math.round(scene.width * RATIO); out.height = Math.round((scene.height + STRIP) * RATIO);
            var ctx = out.getContext('2d');
            ctx.scale(RATIO, RATIO);
            var t = mapTitle(scene);
            drawStrip(ctx, scene.width, t.left, t.right);
            ctx.translate(0, STRIP);
            paintMap(ctx, scene, tileCanvas);
            if (tileCanvas) drawNote(ctx, scene.width, scene.height, ['© OpenStreetMap contributors'], 'right');
            else if (scene.tiles.length) drawNote(ctx, scene.width, scene.height, ['Map tiles left out: the tile server did not allow them to be copied', 'into an image (offline, or a proxy removed its CORS header).'], 'left');
            return canvasToBlob(out).then(function (blob) {
                return { name: download(ED().fileName(stamp(), 'map.png'), blob), tiles: tilesOk };
            });
        });
    }

    function exportMapGeoJson() {
        var geo = window.mapExportGeo ? window.mapExportGeo() : null;
        if (!geo || !geo.devices.length) throw new Error('No device has a map location yet.');
        var doc = ED().geoJson(geo.devices, geo.links, { capturedAt: ED().stampText(stamp()), source: 'PS_NetworkMapper' });
        return download(ED().fileName(stamp(), 'map.geojson'), JSON.stringify(doc, null, 1), 'application/geo+json');
    }

    // ---- the menus ----

    var ACTIONS = {
        'diagram-png-view': function () { return exportDiagramPng(false); },
        'diagram-png-fit': function () { return exportDiagramPng(true); },
        'diagram-svg': exportDiagramSvg,
        'diagram-drawio': exportDiagramDrawio,
        'links-csv': exportLinksCsv,
        'map-png': exportMapPng,
        'map-geojson': exportMapGeoJson,
    };

    function wire(root) {
        if (!root || root.dataset.wired) return;
        root.dataset.wired = '1';
        var pill = root.querySelector('.export-pill');
        var menu = root.querySelector('.export-menu');
        var note = root.querySelector('.export-note');
        var noteTimer = null;
        function setOpen(open) {
            menu.hidden = !open;
            pill.setAttribute('aria-expanded', String(open));
            if (open) { var first = menu.querySelector('[data-export]'); if (first) first.focus({ preventScroll: true }); }
        }
        function say(msg, warn) {
            if (!note) return;
            note.textContent = msg;
            note.classList.toggle('warn', !!warn);
            note.hidden = false;
            clearTimeout(noteTimer);
            noteTimer = setTimeout(function () { note.hidden = true; }, warn ? 9000 : 4500);
        }
        pill.addEventListener('click', function () { setOpen(menu.hidden); });
        document.addEventListener('mousedown', function (ev) { if (!menu.hidden && !root.contains(ev.target)) setOpen(false); });
        root.addEventListener('keydown', function (ev) {
            if (ev.key === 'Escape' && !menu.hidden) { setOpen(false); pill.focus({ preventScroll: true }); return; }
            if (menu.hidden) return;
            var items = Array.prototype.slice.call(menu.querySelectorAll('[data-export]'));
            var i = items.indexOf(document.activeElement);
            var next = ev.key === 'ArrowDown' ? (i + 1) % items.length : ev.key === 'ArrowUp' ? (i + items.length - 1) % items.length
                : ev.key === 'Home' ? 0 : ev.key === 'End' ? items.length - 1 : -1;
            if (next === -1) return;
            items[next].focus();
            ev.preventDefault();
        });
        // Tabbing out of an open menu closes it, as a click elsewhere does.
        root.addEventListener('focusout', function (ev) {
            if (!menu.hidden && ev.relatedTarget && !root.contains(ev.relatedTarget)) setOpen(false);
        });
        menu.addEventListener('click', function (ev) {
            var item = ev.target.closest('[data-export]');
            if (!item) return;
            var run = ACTIONS[item.dataset.export];
            setOpen(false);
            if (!run) return;
            root.classList.add('busy');
            pill.disabled = true;
            // A frame first, so the busy state paints before a large render blocks.
            requestAnimationFrame(function () {
                setTimeout(function () {
                    Promise.resolve().then(run).then(function (res) {
                        var name = res && res.name ? res.name : res;
                        if (res && res.tiles === false) say('Saved ' + name + ' without map tiles: the tile server did not allow them to be copied.', true);
                        else say('Saved ' + name);
                    }, function (err) {
                        say('Export failed: ' + (err && err.message ? err.message : err), true);
                        if (window.reportClientError) window.reportClientError('Export failed: ' + (err && err.message), { source: 'export' });
                    }).then(function () { root.classList.remove('busy'); pill.disabled = false; });
                }, 0);
            });
        });
    }

    function init() {
        wire(document.getElementById('export-diagram'));
        wire(document.getElementById('export-map'));
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();

    window.NetworkExport = {
        exportDiagramPng: exportDiagramPng, exportDiagramSvg: exportDiagramSvg, exportDiagramDrawio: exportDiagramDrawio,
        exportLinksCsv: exportLinksCsv, exportMapPng: exportMapPng, exportMapGeoJson: exportMapGeoJson,
    };
})();

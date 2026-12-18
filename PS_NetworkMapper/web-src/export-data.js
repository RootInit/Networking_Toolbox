// Pure helpers behind the Export menus (export.js): escaping for XML/SVG and CSV, the export file
// names, the title-strip wording, the links CSV, the GeoJSON of placed devices and links, and the
// colour matrix that reproduces the Map's dark tile filter on a canvas. No DOM, no vis-network, no
// map engine: node:test runs all of it. export-svg.js and export-drawio.js build on the XML escaping here.

(function () {
    // ---- escaping ----

    // XML 1.0 forbids most C0 control characters outright (even as &#n; references), so a hostname or
    // description carrying one would make the whole file unparseable. They are dropped; tab, LF and CR
    // are kept (in attributes as character references, so a parser does not normalise them to spaces).
    var XML_CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F￾￿]/g;
    var SURROGATES = /[\uD800-\uDBFF][\uDC00-\uDFFF]|[\uD800-\uDFFF]/g;   // a pair, or a lone half
    function xmlClean(val) {
        if (val === null || val === undefined) return '';
        return String(val).replace(XML_CONTROL, '').replace(SURROGATES, function (m) { return m.length === 2 ? m : ''; });
    }
    var XML_ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' };
    // Text content.
    function xmlText(val) {
        return xmlClean(val).replace(/[&<>]/g, function (c) { return XML_ESC[c]; });
    }
    // An attribute value (always written in double quotes).
    function xmlAttr(val) {
        return xmlClean(val).replace(/[&<>"']/g, function (c) { return XML_ESC[c]; })
            .replace(/\t/g, '&#9;').replace(/\n/g, '&#10;').replace(/\r/g, '&#13;');
    }

    // One CSV field. A cell a spreadsheet would read as a formula (= + - @, or a leading tab / CR) is
    // prefixed with an apostrophe - quoting alone does not help, the sheet strips the quotes and then
    // evaluates. A lone "-" is a placeholder, not a formula. Fields with a delimiter are quoted.
    function csvField(val) {
        var s = (val === null || val === undefined) ? '' : String(val);
        if (/^[=+@\t\r]|^-(?!$)/.test(s)) s = "'" + s;
        if (/[",\r\n]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
        return s;
    }
    function toCsv(rows) {
        return rows.map(function (r) { return r.map(csvField).join(','); }).join('\r\n') + '\r\n';
    }

    // ---- file names and the title strip ----

    function pad(n, w) { var s = String(n); while (s.length < (w || 2)) s = '0' + s; return s; }
    // "2026-09-08_143207", the stamp the snapshot files themselves carry. snapshot: { sourceFile,
    // scanTimestamp }; the file name's own stamp wins (it is exact), then the scan timestamp in local
    // time, then `now`.
    function captureStamp(snapshot, parseMs, now) {
        var s = snapshot || {};
        var m = /NetworkMap_(\d{4}-\d{2}-\d{2}_\d{6})/.exec(String(s.sourceFile || ''));
        if (m) return m[1];
        var ms = s.scanTimestamp && parseMs ? parseMs(s.scanTimestamp) : null;
        var d = new Date(ms !== null && ms !== undefined && isFinite(ms) ? ms : (now || Date.now()));
        return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + '_' + pad(d.getHours()) + pad(d.getMinutes()) + pad(d.getSeconds());
    }
    // "NetworkMap_2026-09-08_143207_diagram.png". Only [A-Za-z0-9_.-] survive, so a stamp built from
    // a file name can never carry a path separator into the download.
    function fileName(stamp, suffix) {
        var safe = function (t) { return String(t || '').replace(/[^A-Za-z0-9_.-]+/g, '-'); };
        return 'NetworkMap_' + safe(stamp) + '_' + safe(suffix);
    }
    // "2026-09-08 14:32:07" from a stamp.
    function stampText(stamp) {
        var m = /^(\d{4}-\d{2}-\d{2})_(\d{2})(\d{2})(\d{2})$/.exec(String(stamp || ''));
        return m ? m[1] + ' ' + m[2] + ':' + m[3] + ':' + m[4] : String(stamp || '');
    }

    // What the export shows, in words, for the title strip. f: { presetLabel, hiddenLayers: [labels],
    // labelMode, vlan, rackDetail }. Returns e.g. "Preset: Problems only · Labels: auto · VLAN 100".
    function filterText(f) {
        var o = f || {};
        var parts = [];
        if (o.presetLabel) parts.push('Preset: ' + o.presetLabel);
        else if (o.hiddenLayers && o.hiddenLayers.length) {
            var shown = o.hiddenLayers.slice(0, 4);
            parts.push('Hidden: ' + shown.join(', ') + (o.hiddenLayers.length > shown.length ? ' +' + (o.hiddenLayers.length - shown.length) : ''));
        } else parts.push('All layers');
        if (o.labelMode) parts.push('Labels: ' + o.labelMode);
        if (o.rackDetail) parts.push('Rack detail: ' + o.rackDetail);
        if (o.vlan && o.vlan !== 'ALL') parts.push('VLAN ' + o.vlan);
        return parts.join(' · ');
    }

    // ---- links CSV ----

    var STATE_WORD = { up: 'up', down: 'down', blocked: 'STP blocking', degraded: 'LAG degraded' };
    var KIND_WORD = { trunk: 'trunk', access: 'access', unknown: 'mode not known', unscanned: 'to unscanned neighbour',
        blocked: 'trunk (STP blocking)', degraded: 'trunk (LAG degraded)', down: 'down / error-disabled' };

    // links: [{ info (TopologyStyle.computeLinkDetails entry), kind (edgeStyle kind) }]. nameOf(ip) ->
    // hostname. formatSpeed(mbps) -> "10G". One row per device pair, ports joined with "; ".
    function linksCsvRows(links, nameOf, formatSpeed) {
        var rows = [['Device A', 'IP A', 'Port A', 'Device B', 'IP B', 'Port B', 'Kind', 'Speed', 'State', 'LAG members']];
        (links || []).forEach(function (l) {
            var i = l.info;
            if (!i) return;
            rows.push([
                nameOf ? nameOf(i.a) : i.a, i.a, (i.aPorts || []).join('; '),
                nameOf ? nameOf(i.b) : i.b, i.b, (i.bPorts || []).join('; '),
                KIND_WORD[l.kind] || l.kind || '',
                i.speedMbps && formatSpeed ? formatSpeed(i.speedMbps) : '',
                i.errDisabled ? 'error-disabled' : (STATE_WORD[i.state] || i.state || ''),
                i.members > 1 ? i.members : '',
            ]);
        });
        return rows;
    }

    // ---- GeoJSON (RFC 7946) ----

    function round7(n) { return Math.round(n * 1e7) / 1e7; }
    function validLatLng(lat, lng) {
        return typeof lat === 'number' && typeof lng === 'number' && isFinite(lat) && isFinite(lng)
            && lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180;
    }
    // devices: [{ ip, lat, lng, hostname, model, health, memberCount, building, room, kind }].
    // links: [{ from, to, kind, state, speedMbps, aPorts, bPorts, members }] between device ips.
    // Positions are [longitude, latitude] - GeoJSON's order, not [lat, lng]. A link whose two ends sit
    // on the same spot (one closet) has no length and is left out; so is one with an unplaced end.
    function geoJson(devices, links, meta) {
        var at = new Map();
        var features = [];
        (devices || []).forEach(function (d) {
            if (!validLatLng(d.lat, d.lng)) return;
            var pos = [round7(d.lng), round7(d.lat)];
            at.set(String(d.ip), { pos: pos, name: d.hostname });
            features.push({
                type: 'Feature', id: 'device:' + d.ip,
                geometry: { type: 'Point', coordinates: pos },
                properties: {
                    featureType: 'device', hostname: d.hostname || null, ip: String(d.ip), model: d.model || null,
                    health: d.health || null, memberCount: d.memberCount || 1, kind: d.kind || null,
                    building: d.building || null, room: d.room || null,
                },
            });
        });
        (links || []).forEach(function (l, i) {
            var a = at.get(String(l.from)), b = at.get(String(l.to));
            if (!a || !b) return;
            if (a.pos[0] === b.pos[0] && a.pos[1] === b.pos[1]) return;
            features.push({
                type: 'Feature', id: 'link:' + i,
                geometry: { type: 'LineString', coordinates: [a.pos.slice(), b.pos.slice()] },
                properties: {
                    featureType: 'link', from: String(l.from), to: String(l.to), fromHostname: a.name || null, toHostname: b.name || null,
                    kind: l.kind || null, state: l.state || null, speedMbps: l.speedMbps || null,
                    fromPorts: l.aPorts || [], toPorts: l.bPorts || [], members: l.members || 1,
                },
            });
        });
        var out = { type: 'FeatureCollection', features: features };
        if (meta) out.metadata = meta;   // a foreign member, which RFC 7946 allows
        return out;
    }

    // ---- the Map's dark tile filter, on a canvas ----

    // "invert(1) hue-rotate(180deg) brightness(0.9)" -> [{ fn, v }] with v as a plain number (degrees
    // for hue-rotate, a fraction otherwise). Unknown functions are dropped.
    function parseCssFilter(text) {
        var out = [];
        var re = /([a-z-]+)\(\s*([-\d.]+)\s*(deg|turn|rad|%)?\s*\)/gi, m;
        while ((m = re.exec(String(text || ''))) !== null) {
            var fn = m[1].toLowerCase(), v = parseFloat(m[2]), unit = (m[3] || '').toLowerCase();
            if (!isFinite(v)) continue;
            if (unit === '%') v = v / 100;
            if (fn === 'hue-rotate') v = unit === 'turn' ? v * 360 : unit === 'rad' ? v * 180 / Math.PI : v;
            if (['invert', 'hue-rotate', 'brightness', 'contrast', 'saturate', 'grayscale', 'sepia'].indexOf(fn) !== -1) out.push({ fn: fn, v: v });
        }
        return out;
    }

    // Each CSS filter function as a 3x4 affine colour matrix on 0..1 channels (Filter Effects 1, §13).
    function stepMatrix(step) {
        var v = step.v;
        switch (step.fn) {
            case 'invert': return [[1 - 2 * v, 0, 0, v], [0, 1 - 2 * v, 0, v], [0, 0, 1 - 2 * v, v]];
            case 'brightness': return [[v, 0, 0, 0], [0, v, 0, 0], [0, 0, v, 0]];
            case 'contrast': return [[v, 0, 0, 0.5 - 0.5 * v], [0, v, 0, 0.5 - 0.5 * v], [0, 0, v, 0.5 - 0.5 * v]];
            case 'saturate': return [
                [0.213 + 0.787 * v, 0.715 - 0.715 * v, 0.072 - 0.072 * v, 0],
                [0.213 - 0.213 * v, 0.715 + 0.285 * v, 0.072 - 0.072 * v, 0],
                [0.213 - 0.213 * v, 0.715 - 0.715 * v, 0.072 + 0.928 * v, 0]];
            case 'grayscale': var g = 1 - Math.min(1, v); return stepMatrix({ fn: 'saturate', v: g });
            case 'sepia': var s = 1 - Math.min(1, v); return [
                [0.393 + 0.607 * s, 0.769 - 0.769 * s, 0.189 - 0.189 * s, 0],
                [0.349 - 0.349 * s, 0.686 + 0.314 * s, 0.168 - 0.168 * s, 0],
                [0.272 - 0.272 * s, 0.534 - 0.534 * s, 0.131 + 0.869 * s, 0]];
            case 'hue-rotate':
                var a = v * Math.PI / 180, c = Math.cos(a), n = Math.sin(a);
                return [
                    [0.213 + c * 0.787 - n * 0.213, 0.715 - c * 0.715 - n * 0.715, 0.072 - c * 0.072 + n * 0.928, 0],
                    [0.213 - c * 0.213 + n * 0.143, 0.715 + c * 0.285 + n * 0.140, 0.072 - c * 0.072 - n * 0.283, 0],
                    [0.213 - c * 0.213 - n * 0.787, 0.715 - c * 0.715 + n * 0.715, 0.072 + c * 0.928 + n * 0.072, 0]];
        }
        return [[1, 0, 0, 0], [0, 1, 0, 0], [0, 0, 1, 0]];
    }

    // One RGB triple (0..255) through the steps, clamped after each, as a browser's filter chain does.
    function filterPixel(rgb, matrices) {
        var r = rgb[0] / 255, g = rgb[1] / 255, b = rgb[2] / 255;
        for (var i = 0; i < matrices.length; i++) {
            var M = matrices[i];
            var nr = M[0][0] * r + M[0][1] * g + M[0][2] * b + M[0][3];
            var ng = M[1][0] * r + M[1][1] * g + M[1][2] * b + M[1][3];
            var nb = M[2][0] * r + M[2][1] * g + M[2][2] * b + M[2][3];
            r = Math.min(1, Math.max(0, nr)); g = Math.min(1, Math.max(0, ng)); b = Math.min(1, Math.max(0, nb));
        }
        return [Math.round(r * 255), Math.round(g * 255), Math.round(b * 255)];
    }

    // In place, on an ImageData-like { data: Uint8ClampedArray }: for a canvas with no ctx.filter.
    // A 3D lookup over 32 levels per channel keeps a 6-megapixel export well under a second.
    function applyCssFilter(imageData, filterTextValue) {
        var matrices = parseCssFilter(filterTextValue).map(stepMatrix);
        if (!matrices.length) return imageData;
        var L = 32, lut = new Uint8Array(L * L * L * 3), step = 255 / (L - 1);
        for (var ri = 0; ri < L; ri++) for (var gi = 0; gi < L; gi++) for (var bi = 0; bi < L; bi++) {
            var p = filterPixel([ri * step, gi * step, bi * step], matrices), o = ((ri * L + gi) * L + bi) * 3;
            lut[o] = p[0]; lut[o + 1] = p[1]; lut[o + 2] = p[2];
        }
        var d = imageData.data, q = (L - 1) / 255;
        for (var i = 0; i < d.length; i += 4) {
            var o2 = ((Math.round(d[i] * q) * L + Math.round(d[i + 1] * q)) * L + Math.round(d[i + 2] * q)) * 3;
            d[i] = lut[o2]; d[i + 1] = lut[o2 + 1]; d[i + 2] = lut[o2 + 2];
        }
        return imageData;
    }

    var ExportData = {
        xmlClean: xmlClean, xmlText: xmlText, xmlAttr: xmlAttr, csvField: csvField, toCsv: toCsv,
        captureStamp: captureStamp, fileName: fileName, stampText: stampText, filterText: filterText,
        linksCsvRows: linksCsvRows, geoJson: geoJson,
        parseCssFilter: parseCssFilter, stepMatrix: stepMatrix, filterPixel: filterPixel, applyCssFilter: applyCssFilter,
    };
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = ExportData;
    } else if (typeof window !== 'undefined') {
        window.ExportData = ExportData;
    }
})();

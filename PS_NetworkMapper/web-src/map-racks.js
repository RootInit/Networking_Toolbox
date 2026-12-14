// Pure rack-marker model for map.js: which placed devices share one map marker, the 1U units each
// device contributes, and the marker's HTML. No Leaflet and no DOM, so node:test runs it directly.
//
// A virtual chassis is one device with several StackMembers, drawn as one unit per member. Separate
// devices pinned at exactly the same coordinates (one closet) share a rack too, each device's units
// kept together and divided from the next device's by a thin rule.

(function () {
    // Wrapped so these helpers stay out of the shared classic-script global scope.
    var ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
    function esc(val) {
        if (val === null || val === undefined) return '';
        return String(val).replace(/[&<>"']/g, function (c) { return ESCAPES[c]; });
    }

    function asArray(val) {
        if (Array.isArray(val)) return val.filter(function (item) { return item !== null && item !== undefined; });
        if (val === null || val === undefined) return [];
        return [val];
    }

    // LED for a member the chassis lists but reports as not present (rules.js R11's reading of Status).
    var ABSENT_LED = '#e5534b';

    // Only a multi-member chassis has roles worth marking; a standalone's "Master" says nothing.
    function roleTag(role) {
        var r = String(role || '');
        if (/master/i.test(r)) return 'M';
        if (/backup/i.test(r)) return 'B';
        return '';
    }

    // A snapshot from before Status was captured carries none: unknown, not absent.
    function memberState(status) {
        if (status === null || status === undefined || status === '') return 'unknown';
        return String(status).toLowerCase() === 'prsnt' ? 'present' : 'absent';
    }

    // One unit per member, top to bottom in member-id (FPC) order. A device with no usable member
    // record still gets one unit, so every placed device has something to click.
    function buildRackUnits(device) {
        var members = asArray(device && device.StackMembers).map(function (m) {
            return { fpc: parseInt(m.FPC, 10), role: m.Role, status: m.Status, model: m.Model, serial: m.Serial };
        }).filter(function (m) { return !isNaN(m.fpc); });
        members.sort(function (a, b) { return a.fpc - b.fpc; });
        if (members.length === 0) return [{ member: null, role: '', roleName: '', state: 'unknown', model: '' }];
        var multi = members.length > 1;
        return members.map(function (m) {
            return {
                member: m.fpc,
                role: multi ? roleTag(m.role) : '',
                roleName: m.role ? String(m.role) : '',
                state: memberState(m.status),
                model: m.model && m.model !== 'Unknown' ? String(m.model) : '',
            };
        });
    }

    function displayName(hostname, ip) {
        return hostname && hostname !== 'Unknown' ? String(hostname) : String(ip);
    }

    // The exact coordinates, not a rounded cell: only devices someone pinned to the same spot share.
    function coordKey(lat, lng) { return lat + ',' + lng; }

    // placements: [{ ip, lat, lng, device, hostname }]. opts.separate: a Set of IPs that get a rack of
    // their own whatever their coordinates (the device being dragged out of a shared closet).
    // Racks come back in first-seen order; devices inside one sort by name, then IP, so a rack's
    // layout does not depend on the snapshot's device order.
    function groupRacks(placements, opts) {
        var separate = (opts && opts.separate) || null;
        var byKey = new Map();
        asArray(placements).forEach(function (p) {
            var ip = String(p.ip);
            var key = (separate && separate.has(ip)) ? 'solo:' + ip : coordKey(p.lat, p.lng);
            if (!byKey.has(key)) byKey.set(key, { key: key, lat: p.lat, lng: p.lng, devices: [] });
            byKey.get(key).devices.push({
                ip: ip,
                hostname: p.hostname || (p.device && p.device.Hostname) || 'Unknown',
                units: buildRackUnits(p.device),
            });
        });
        var racks = Array.from(byKey.values());
        racks.forEach(function (rack) {
            rack.devices.sort(function (a, b) {
                var an = displayName(a.hostname, a.ip).toLowerCase(), bn = displayName(b.hostname, b.ip).toLowerCase();
                if (an !== bn) return an < bn ? -1 : 1;
                return a.ip < b.ip ? -1 : (a.ip > b.ip ? 1 : 0);
            });
        });
        return racks;
    }

    // Label lines under the rack: every device's name, capped so a crowded closet stays legible.
    var LABEL_MAX_LINES = 3;
    function rackLabelLines(rack) {
        var names = rack.devices.map(function (d) { return displayName(d.hostname, d.ip); });
        if (names.length <= LABEL_MAX_LINES) return names;
        return names.slice(0, LABEL_MAX_LINES - 1).concat(['+' + (names.length - LABEL_MAX_LINES + 1) + ' more']);
    }

    function unitTitle(dev, unit) {
        var parts = [displayName(dev.hostname, dev.ip) + ' (' + dev.ip + ')'];
        if (unit.member !== null) parts.push('member ' + unit.member + (unit.roleName ? ' ' + unit.roleName : ''));
        if (unit.model) parts.push(unit.model);
        if (unit.state === 'absent') parts.push('NOT PRESENT');
        return parts.join(' - ');
    }

    // view: { selectedIp, isDimmed(ip) -> bool, ledColor(ip) -> css colour }. Everything device-
    // supplied goes through esc(): Leaflet assigns a divIcon's html with innerHTML.
    function rackHtml(rack, view) {
        var v = view || {};
        var isDimmed = v.isDimmed || function () { return false; };
        var ledColor = v.ledColor || function () { return '#97C2FC'; };
        var allDimmed = rack.devices.length > 0 && rack.devices.every(function (d) { return isDimmed(d.ip); });
        var out = ['<div class="map-rack' + (allDimmed ? ' vlan-dimmed' : '') + '">', '<div class="map-rack-cap"></div>'];
        rack.devices.forEach(function (dev, i) {
            if (i > 0) out.push('<div class="map-rack-divider"></div>');
            var cls = 'map-rack-dev' + (dev.ip === v.selectedIp ? ' selected' : '') + (isDimmed(dev.ip) ? ' vlan-dimmed' : '');
            out.push('<div class="' + cls + '" data-ip="' + esc(dev.ip) + '">');
            var led = ledColor(dev.ip);
            dev.units.forEach(function (unit) {
                var color = unit.state === 'absent' ? ABSENT_LED : led;
                out.push(
                    '<div class="map-rack-unit' + (unit.state === 'absent' ? ' absent' : '') + '" data-ip="' + esc(dev.ip) + '" title="' + esc(unitTitle(dev, unit)) + '">' +
                    '<span class="map-rack-num">' + esc(unit.member === null ? '' : unit.member) + '</span>' +
                    '<span class="map-rack-ports"></span>' +
                    '<span class="map-rack-role">' + esc(unit.role) + '</span>' +
                    '<span class="map-rack-led" style="background:' + esc(color) + ';color:' + esc(color) + '"></span>' +
                    '</div>');
            });
            out.push('</div>');
        });
        out.push('<div class="map-rack-cap"></div>');
        var lines = rackLabelLines(rack);
        if (lines.length) {
            out.push('<div class="map-marker-label' + (allDimmed ? ' vlan-dimmed' : '') + '">' + lines.map(esc).join('<br>') + '</div>');
        }
        out.push('</div>');
        return out.join('');
    }

    var api = {
        ABSENT_LED: ABSENT_LED, esc: esc, roleTag: roleTag, memberState: memberState, buildRackUnits: buildRackUnits,
        coordKey: coordKey, groupRacks: groupRacks, rackLabelLines: rackLabelLines, unitTitle: unitTitle, rackHtml: rackHtml,
    };
    // Dual-mode export: node:test (CJS/ESM interop) vs. browser <script> (no `module`).
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
    } else if (typeof window !== 'undefined') {
        window.MapRacks = api;
    }
})();

// Which placed devices share one marker on the Map. No map engine and no DOM, so node:test runs it.
//
// A virtual chassis is one device with several StackMembers, drawn as one unit per member. Separate
// devices pinned at exactly the same coordinates (one closet) share a cabinet too, each device's units
// kept together and divided from the next device's by a rule. What a marker looks like is
// device-marker.js's - the same marker the Diagram draws.

(function () {
    var DM = (typeof module !== 'undefined' && module.exports) ? require('./device-marker.js') : window.DeviceMarker;

    function asArray(val) {
        if (Array.isArray(val)) return val.filter(function (item) { return item !== null && item !== undefined; });
        if (val === null || val === undefined) return [];
        return [val];
    }

    function displayName(hostname, ip) {
        return hostname && hostname !== 'Unknown' ? String(hostname) : String(ip);
    }

    // The exact coordinates, not a rounded cell: only devices someone pinned to the same spot share.
    function coordKey(lat, lng) { return lat + ',' + lng; }

    // A placement's marker entry: the one it brings (map.js passes DeviceMarker.deviceEntry rows, with
    // health), or one built from its device record.
    function entryOf(p) {
        if (p.entry) return p.entry;
        var hostname = p.hostname || (p.device && p.device.Hostname) || 'Unknown';
        var members = asArray(p.device && p.device.StackMembers);
        return DM.deviceEntry({
            ip: p.ip, device: p.device,
            meta: { scanned: true, isStack: members.length > 1, hostname: hostname, label: DM.shortName(hostname, p.ip), memberCount: Math.max(1, members.length) },
        });
    }

    // placements: [{ ip, lat, lng, entry? , device?, hostname? }]. opts.separate: a Set of IPs that get
    // a rack of their own whatever their coordinates (the device being dragged out of a shared closet).
    // Racks come back in first-seen order; devices inside one sort by name, then IP, so a rack's
    // layout does not depend on the snapshot's device order.
    function groupRacks(placements, opts) {
        var separate = (opts && opts.separate) || null;
        var byKey = new Map();
        asArray(placements).forEach(function (p) {
            var ip = String(p.ip);
            var key = (separate && separate.has(ip)) ? 'solo:' + ip : coordKey(p.lat, p.lng);
            if (!byKey.has(key)) byKey.set(key, { key: key, lat: p.lat, lng: p.lng, devices: [] });
            byKey.get(key).devices.push(entryOf(Object.assign({}, p, { ip: ip })));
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

    // The marker model and layout for a rack, cached on it (a rack is rebuilt on every render).
    function rackModel(rack) {
        if (!rack._model) {
            rack._model = DM.markerModel(rack.devices);
            rack._layout = DM.layout(rack._model);
        }
        return { model: rack._model, layout: rack._layout };
    }

    // view: { selectedIps: Set, dimmedIps: Set, revealed, health } - see DeviceMarker.markerHtml.
    function rackHtml(rack, view) {
        var m = rackModel(rack);
        return DM.markerHtml(m.model, m.layout, view);
    }

    var api = {
        ABSENT_LED: DM.COLORS.ledAbsent, esc: DM.esc, roleTag: DM.roleTag, memberState: DM.memberState,
        buildRackUnits: DM.buildUnits, unitTitle: DM.unitTitle,
        coordKey: coordKey, groupRacks: groupRacks, rackModel: rackModel, rackHtml: rackHtml,
    };
    // Dual-mode export: node:test (CJS/ESM interop) vs. browser <script> (no `module`).
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
    } else if (typeof window !== 'undefined') {
        window.MapRacks = api;
    }
})();

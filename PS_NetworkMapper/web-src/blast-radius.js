// Blast radius: "what if this fails?" for a switch, a virtual-chassis member, a link or one member of a
// LAG, worked out on the Layer 2 topology (l2-graph.js) and the spanning-tree state each port reports.
//
// The question it answers is which devices lose their path to the CORE. The core is, in order:
//   1. the spanning-tree root bridge, read from StpBridge (RootCost 0, or BridgeId equal to RootId);
//   2. failing that, the bridge inferred from port roles: a switch with no ROOT-role port in a scope is
//      that scope's root, and the one that is root in the most scopes wins;
//   3. the seed switch (the configured crawl start address), when it is in the snapshot;
//   4. the default-gateway switch: the one holding the address most devices use as their gateway;
//   5. the diagram's own root (the most central switch), as a last resort.
// result.core.how says which rule picked it, so the answer never pretends to more than the data has.
//
// Assumptions, stated plainly:
// - A link that is up but STP-blocked in every scope is a standby: when the forwarding path fails the
//   spanning tree unblocks it, so it counts as a path, and the report names it ("takes over").
// - A link that is down (every member down, or the port down) is no path at all.
// - A LAG is one link. Losing one member of a bundle that still has another member up is no outage,
//   only lost capacity; losing the last live member is the whole link failing.
// - A virtual-chassis member failing takes down the ports on that FPC only: a LAG with members on
//   another FPC survives, and the clients and PoE devices on that FPC are lost. The chassis itself is
//   assumed to keep running on its other members.
// - If the core itself fails, the largest surviving part of the network is assumed to hold the backup
//   core (the other half of a core pair) and everything cut off from it is affected.
// - A VLAN is followed only over links whose two ends both carry it. A port whose VLAN list is unknown
//   (the section was not captured, or the list is empty) is assumed to carry every VLAN.
// - Devices already cut off from the core before the failure are not counted: they are not affected
//   by it, they were never connected.
// - PoE devices on the failed switch or member lose power; those on switches downstream that are cut
//   off keep power and lose connectivity. Both are counted and told apart.
//
// No DOM, no window: node:test runs all of it. blast-radius-view.js draws the results.

(function () {
    var L2 = (typeof module !== 'undefined' && module.exports) ? require('./l2-graph.js') : window.L2Graph;

    function asList(value) {
        if (Array.isArray(value)) return value.filter(function (item) { return item !== null && item !== undefined; });
        if (value === null || value === undefined) return [];
        return [value];
    }
    function stripUnit(port) { return String(port === null || port === undefined ? '' : port).replace(/\.\d+$/, ''); }
    function lower(v) { return String(v === null || v === undefined ? '' : v).toLowerCase(); }
    function isDown(v) { return lower(v) === 'down'; }
    function nameOf(device, ip) {
        var h = device && device.Hostname;
        return h && h !== 'Unknown' ? String(h) : String(ip);
    }
    // ge-1/0/12 -> 1. A port with no FPC (ae0, irb, vme) belongs to no member.
    function fpcOf(port) {
        var m = /^[a-z]+-(\d+)\/\d+\/\d+/i.exec(stripUnit(port));
        return m ? Number(m[1]) : null;
    }
    function ipCompare(a, b) {
        var pa = String(a).split('.').map(Number), pb = String(b).split('.').map(Number);
        for (var i = 0; i < 4; i++) { if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0); }
        return String(a) < String(b) ? -1 : String(a) > String(b) ? 1 : 0;
    }

    // ---- what is on a port: PoE devices ----

    // The same System Description test utils.js's isAccessPointDescription uses (an AP saying what it
    // is), repeated here because that one is browser-only.
    var AP_DESCRIPTION_KEYWORDS = ['access point', 'arubaos (model:', 'aironet', 'unifi', 'meraki mr', 'mist ap', 'air-ap', 'air-cap'];
    // Camera vendors by OUI owner name. Best-effort, like utils.js's VENDOR_CATEGORY_RULES: a vendor match
    // narrows the port down, it does not certify what is on it.
    var CAMERA_VENDOR_KEYWORDS = ['axis communications', 'hikvision', 'dahua', 'hanwha', 'samsung techwin', 'avigilon',
        'vivotek', 'mobotix', 'bosch security', 'pelco', 'uniview', 'verkada', 'milesight', 'geovision', 'arecont', 'flir'];

    function medKind(med) {
        var desc = lower(med && med.Description);
        var caps = asList(med && med.Capabilities).map(lower);
        if (caps.indexOf('wlan access point') !== -1 || AP_DESCRIPTION_KEYWORDS.some(function (k) { return desc.indexOf(k) !== -1; })) return 'ap';
        if (caps.indexOf('telephone') !== -1 || /phone/.test(desc)) return 'phone';
        if (/camera/.test(desc)) return 'camera';
        return null;
    }
    function vendorKind(info) {
        if (!info) return null;
        if (info.category === 'Phone') return 'phone';
        var vendor = lower(info.vendor);
        if (vendor && CAMERA_VENDOR_KEYWORDS.some(function (k) { return vendor.indexOf(k) !== -1; })) return 'camera';
        return null;
    }
    // 'on' | 'off' | null (not known): the display string "ON (6.2W)" and the PoE table's own field.
    function poeState(row) {
        var oper = lower(row && row.PoeOperStatus);
        var text = lower(row && row.PoE);
        if (oper === 'on' || /^on\b/.test(text)) return 'on';
        if (oper === 'off' || oper === 'fault' || /^(off|fault|disabled|searching)\b/.test(text)) return 'off';
        return null;
    }
    // Watts drawn on a port, from PoePowerConsumption ("6.2W") or the display string; 0 when unknown.
    function poeWatts(row) {
        var raw = row && row.PoePowerConsumption ? String(row.PoePowerConsumption) : '';
        var m = /([\d.]+)\s*W/i.exec(raw) || /\(([\d.]+)\s*W\)/i.exec(String(row && row.PoE || ''));
        var w = m ? parseFloat(m[1]) : 0;
        return isFinite(w) && poeState(row) === 'on' ? w : 0;
    }

    // [{ port, fpc, kind: phone|ap|camera|other }] - one PoE device per powered port. A phone or AP that
    // LLDP-MED identifies on a port whose PoE state was not captured is counted too: they are PoE
    // devices in practice, and dropping them would undercount exactly the case the report is for.
    function poeDevicesOf(device, vendorOf) {
        var medByPort = new Map();
        asList(device.MedNeighbors).forEach(function (m) { medByPort.set(stripUnit(m.LocalPort), m); });
        var clientsByPort = new Map();
        asList(device.Clients).forEach(function (c) {
            var p = stripUnit(c.Port);
            if (!clientsByPort.has(p)) clientsByPort.set(p, []);
            clientsByPort.get(p).push(c);
        });
        var out = [];
        asList(device.Interfaces).forEach(function (row) {
            var port = stripUnit(row.Port);
            if (row.Bundle || /^(ae|irb|vme|me|vcp|bme|lo)/.test(port)) return;
            var state = poeState(row);
            var med = medByPort.get(port);
            var kind = med ? medKind(med) : null;
            if (!kind && typeof vendorOf === 'function') {
                var clients = clientsByPort.get(port) || [];
                for (var i = 0; i < clients.length && !kind; i++) kind = vendorKind(vendorOf(clients[i].MAC));
            }
            if (state === 'on' || (state === null && (kind === 'phone' || kind === 'ap'))) {
                out.push({ port: port, fpc: fpcOf(port), kind: kind || 'other' });
            }
        });
        return out;
    }

    function emptyPoe() { return { total: 0, phone: 0, ap: 0, camera: 0, other: 0 }; }
    function addPoe(sum, list) {
        list.forEach(function (p) { sum.total++; sum[p.kind] = (sum[p.kind] || 0) + 1; });
        return sum;
    }

    // ---- STP readings on an edge end ----

    var BLOCKING_STATES = { BLK: true, DIS: true, LST: true };
    // 'blocked' when every scope the end reports blocks it, 'partial' when some do, 'forwarding' when
    // none do, null when the end reports no state at all.
    function stpReading(end) {
        var scopes = end && end.stp && end.stp.scopes ? end.stp.scopes : {};
        var keys = Object.keys(scopes);
        if (!keys.length) {
            var c = end && end.stp ? String(end.stp.collapsed || '').toUpperCase() : '';
            if (BLOCKING_STATES[c]) return 'blocked';
            return c === 'FWD' ? 'forwarding' : null;
        }
        var blocked = keys.filter(function (k) { return BLOCKING_STATES[String(scopes[k].State || '').toUpperCase()]; }).length;
        if (blocked === keys.length) return 'blocked';
        return blocked ? 'partial' : 'forwarding';
    }

    // A set of VLAN tags an end carries, or null for "not known, assume every VLAN".
    function vlanSetOf(end) {
        var members = end && end.vlans ? asList(end.vlans.members) : [];
        if (!end || !end.vlans || !end.vlans.captured || !members.length) return null;
        var set = new Set();
        members.forEach(function (m) { if (m.Tag !== null && m.Tag !== undefined && m.Tag !== '') set.add(String(m.Tag)); });
        return set.size ? set : null;
    }
    function intersect(a, b) {
        if (a === null) return b;
        if (b === null) return a;
        var out = new Set();
        a.forEach(function (t) { if (b.has(t)) out.add(t); });
        return out;
    }

    // ---- the core ----

    function stpRootFromBridges(devices) {
        var score = new Map();
        devices.forEach(function (d) {
            asList(d.StpBridge).forEach(function (s) {
                var isRoot = s && (s.RootCost === 0 || (s.BridgeId && s.RootId && String(s.BridgeId) === String(s.RootId)));
                if (!isRoot) return;
                var w = /^(instance 0|CIST)$/i.test(String(s.Scope)) ? 1000 : 1;
                score.set(String(d.DeviceIP), (score.get(String(d.DeviceIP)) || 0) + w);
            });
        });
        return bestOf(score);
    }
    function bestOf(score) {
        var best = null, bestScore = 0;
        Array.from(score.keys()).sort(ipCompare).forEach(function (ip) {
            if (score.get(ip) > bestScore) { best = ip; bestScore = score.get(ip); }
        });
        return best;
    }
    // A bridge with no ROOT-role port in a scope, and a DESG port on a switch-to-switch link in it, is
    // that scope's root.
    function stpRootFromRoles(edges) {
        var perDevice = new Map();   // ip -> Map(scope -> {root: bool, desg: bool})
        edges.forEach(function (edge) {
            [edge.a, edge.b].forEach(function (end) {
                var scopes = end.stp && end.stp.scopes ? end.stp.scopes : {};
                Object.keys(scopes).forEach(function (scope) {
                    if (!perDevice.has(end.ip)) perDevice.set(end.ip, new Map());
                    var m = perDevice.get(end.ip);
                    if (!m.has(scope)) m.set(scope, { root: false, desg: false });
                    var role = String(scopes[scope].Role || '').toUpperCase();
                    if (role === 'ROOT') m.get(scope).root = true;
                    if (role === 'DESG') m.get(scope).desg = true;
                });
            });
        });
        var score = new Map();
        perDevice.forEach(function (scopes, ip) {
            scopes.forEach(function (s, scope) {
                if (s.root || !s.desg) return;
                score.set(ip, (score.get(ip) || 0) + (/^(instance 0|CIST)$/i.test(scope) ? 1000 : 1));
            });
        });
        return bestOf(score);
    }
    function gatewaySwitch(devices) {
        var counts = new Map();
        devices.forEach(function (d) {
            var g = d.Gateway ? String(d.Gateway) : '';
            if (!g || g === 'Unknown') return;
            counts.set(g, (counts.get(g) || 0) + 1);
        });
        var gw = bestOf(counts);
        if (!gw) return null;
        for (var i = 0; i < devices.length; i++) {
            var d = devices[i];
            if (String(d.DeviceIP) === gw) return gw;
            var holds = asList(d.LogicalUnits).some(function (u) { return u && u.LocalAddress && String(u.LocalAddress).split('/')[0] === gw; })
                || asList(d.Interfaces).some(function (r) {
                    return asList(r.LogicalUnits).some(function (u) { return u && u.LocalAddress && String(u.LocalAddress).split('/')[0] === gw; });
                });
            if (holds) return String(d.DeviceIP);
        }
        return null;
    }

    // ---- the model: everything a failure needs, built once per snapshot ----

    // options: { allowedScopes, seedIp, locationOf(device) -> {building, closet, closetLabel} | null,
    //            vendorOf(mac) -> {vendor, category}, centralIp }
    function buildModel(topology, options) {
        var opts = options || {};
        var devices = asList(topology).filter(function (d) { return d && d.DeviceIP; });
        var graph = L2.buildPortGraph(devices, { allowedScopes: opts.allowedScopes || null });
        var ips = devices.map(function (d) { return String(d.DeviceIP); });
        var index = new Map();
        ips.forEach(function (ip, i) { index.set(ip, i); });
        var n = ips.length;

        var nodes = devices.map(function (d, i) {
            var ip = ips[i];
            var macs = new Set();
            var byVlan = new Map();
            var byFpc = new Map();
            var vlanNames = new Map();
            asList(d.Clients).forEach(function (c) {
                var mac = lower(c.MAC);
                if (!mac || macs.has(mac)) return;
                macs.add(mac);
                var tag = c.VLAN_Tag === null || c.VLAN_Tag === undefined ? '' : String(c.VLAN_Tag);
                if (tag && tag !== 'Unknown') {
                    byVlan.set(tag, (byVlan.get(tag) || 0) + 1);
                    if (c.VLAN_Name && c.VLAN_Name !== 'Unknown') vlanNames.set(tag, String(c.VLAN_Name));
                }
                var f = fpcOf(c.Port);
                if (f !== null) byFpc.set(f, (byFpc.get(f) || 0) + 1);
            });
            asList(d.Vlans).forEach(function (v) { if (v && v.Tag !== null && v.Tag !== undefined) vlanNames.set(String(v.Tag), String(v.Name || '')); });
            var loc = typeof opts.locationOf === 'function' ? opts.locationOf(d) : null;
            var members = asList(d.StackMembers);
            var poe = poeDevicesOf(d, opts.vendorOf);
            return {
                i: i, ip: ip, name: nameOf(d, ip), device: d,
                clients: macs.size, clientsByVlan: byVlan, clientsByFpc: byFpc, vlanNames: vlanNames,
                poe: poe,
                members: members.map(function (m) { return Number(m.FPC); }).filter(function (f) { return isFinite(f); }),
                building: loc && loc.building ? String(loc.building) : null,
                closet: loc && loc.closet ? String(loc.closet) : null,
                closetLabel: loc && (loc.closetLabel || loc.closet) ? String(loc.closetLabel || loc.closet) : null,
                scanned: asList(d.SectionsCaptured).length > 0 || d.ScanStatus === 'Ok',
                edges: [],
            };
        });

        var edges = graph.edges.map(function (edge, k) {
            var a = index.get(edge.a.ip), b = index.get(edge.b.ip);
            var liveA = edge.a.members.filter(function (m) { return !isDown(m.link) && !isDown(m.admin); });
            var liveB = edge.b.members.filter(function (m) { return !isDown(m.link) && !isDown(m.admin); });
            var countA = edge.a.members.length ? liveA.length : (isDown(edge.a.link) ? 0 : 1);
            var countB = edge.b.members.length ? liveB.length : (isDown(edge.b.link) ? 0 : 1);
            var sa = stpReading(edge.a), sb = stpReading(edge.b);
            var isLag = /^ae\d/.test(edge.a.port) || /^ae\d/.test(edge.b.port) || edge.a.members.length > 1 || edge.b.members.length > 1;
            var rec = {
                k: k, key: edge.key, a: a, b: b, edge: edge,
                aPort: edge.a.port, bPort: edge.b.port, lag: isLag,
                membersA: edge.a.members.map(function (m) { return { port: m.port, live: liveA.indexOf(m) !== -1, fpc: fpcOf(m.port) }; }),
                membersB: edge.b.members.map(function (m) { return { port: m.port, live: liveB.indexOf(m) !== -1, fpc: fpcOf(m.port) }; }),
                live: Math.min(countA, countB),
                blocked: sa === 'blocked' || sb === 'blocked',
                vlans: intersect(vlanSetOf(edge.a), vlanSetOf(edge.b)),
            };
            rec.up = rec.live > 0;
            return rec;
        });
        edges.forEach(function (e) {
            if (e.a === undefined || e.b === undefined) return;
            nodes[e.a].edges.push(e.k);
            nodes[e.b].edges.push(e.k);
        });

        // VLANs present on a device: its clients' VLANs, and the VLANs of its access (non-transit) ports.
        var vlanUniverse = new Map();   // tag -> name
        nodes.forEach(function (node) {
            node.vlans = new Set(node.clientsByVlan.keys());
            var transit = graph.transitPorts.get(node.ip) || new Set();
            asList(node.device.Interfaces).forEach(function (row) {
                if (transit.has(row.Port) || row.Bundle || isDown(row.Link)) return;
                asList(row.Vlans).forEach(function (v) { if (v && v.Tag !== null && v.Tag !== undefined && v.Tag !== '') node.vlans.add(String(v.Tag)); });
            });
            node.vlans.forEach(function (tag) {
                var name = node.vlanNames.get(tag) || vlanUniverse.get(tag) || '';
                vlanUniverse.set(tag, name);
            });
        });

        var core = chooseCore(devices, graph, ips, opts);
        var model = {
            nodes: nodes, edges: edges, index: index, graph: graph, n: n,
            core: core, coreIdx: core ? index.get(core.ip) : -1,
            vlanTags: Array.from(vlanUniverse.keys()).sort(function (x, y) { return Number(x) - Number(y) || (x < y ? -1 : 1); }),
            vlanNames: vlanUniverse,
            cache: new Map(), baseline: null, vlanBaseline: new Map(),
        };
        model.baseline = reach(model, null, null, model.coreIdx);
        return model;
    }

    function chooseCore(devices, graph, ips, opts) {
        var present = function (ip) { return ip && ips.indexOf(String(ip)) !== -1; };
        var pick = function (ip, how, detail) {
            var d = devices[ips.indexOf(String(ip))];
            return { ip: String(ip), name: nameOf(d, ip), how: how, detail: detail };
        };
        var r = stpRootFromBridges(devices);
        if (present(r)) return pick(r, 'stp-root', 'the spanning-tree root bridge');
        r = stpRootFromRoles(graph.edges);
        if (present(r)) return pick(r, 'stp-roles', 'the spanning-tree root, inferred from port roles (no root port)');
        if (present(opts.seedIp)) return pick(opts.seedIp, 'seed', 'the crawl seed switch (spanning-tree root unknown)');
        r = gatewaySwitch(devices);
        if (present(r)) return pick(r, 'gateway', 'the default-gateway switch (spanning-tree root unknown)');
        if (present(opts.centralIp)) return pick(opts.centralIp, 'central', 'the most central switch (no spanning-tree root, seed or gateway known)');
        // Highest degree, lowest address: the same spirit as the diagram root, without its layout code.
        var best = null, bestDeg = -1;
        ips.slice().sort(ipCompare).forEach(function (ip) {
            var deg = graph.edges.filter(function (e) { return e.a.ip === ip || e.b.ip === ip; }).length;
            if (deg > bestDeg) { best = ip; bestDeg = deg; }
        });
        return best ? pick(best, 'central', 'the most connected switch (no spanning-tree root, seed or gateway known)') : null;
    }

    // ---- reachability ----

    // 0-1 BFS from `root`: forwarding links cost 0, standby (blocked) links 1, so a device is reached
    // over the forwarding tree where it can be and over a standby link only where it must. `failure` is
    // a normalized failure (or null); `vlan` a tag to follow (or null for the physical graph).
    function reach(model, failure, vlan, root) {
        var n = model.n;
        var seen = new Uint8Array(n);
        var dist = new Int32Array(n).fill(-1);
        var pred = new Int32Array(n).fill(-1);
        if (root === undefined || root === null || root < 0 || root >= n) return { seen: seen, pred: pred, root: -1 };
        if (failure && failure.node === root) return { seen: seen, pred: pred, root: root };
        // Every relaxation pushes once (at most two per edge, plus the root), from either end.
        var room = 2 * model.edges.length + 2;
        var deque = new Int32Array(2 * room + 2);
        var head = room + 1, tail = room + 1;
        deque[tail++] = root;
        dist[root] = 0;
        while (head < tail) {
            var u = deque[head++];
            if (seen[u]) continue;
            seen[u] = 1;
            var list = model.nodes[u].edges;
            for (var j = 0; j < list.length; j++) {
                var e = model.edges[list[j]];
                if (!usable(e, failure, vlan)) continue;
                var v = e.a === u ? e.b : e.a;
                if (failure && failure.node === v) continue;
                var w = e.blocked ? 1 : 0;
                if (dist[v] === -1 || dist[u] + w < dist[v]) {
                    dist[v] = dist[u] + w;
                    pred[v] = e.k;
                    if (w === 0) deque[--head] = v; else deque[tail++] = v;
                }
            }
        }
        return { seen: seen, pred: pred, root: root };
    }

    function usable(e, failure, vlan) {
        var live = e.live;
        if (failure && failure.edgeLive && failure.edgeLive.has(e.k)) live = failure.edgeLive.get(e.k);
        if (live <= 0) return false;
        if (vlan !== null && vlan !== undefined && e.vlans !== null && !e.vlans.has(vlan)) return false;
        return true;
    }

    function vlanBaseline(model, tag) {
        if (!model.vlanBaseline.has(tag)) model.vlanBaseline.set(tag, reach(model, null, tag, model.coreIdx));
        return model.vlanBaseline.get(tag);
    }

    // Does removing this failure touch the tree `r` reached over? If not, nothing reachable changes.
    function touchesTree(model, r, failure) {
        if (failure.node >= 0 && r.seen[failure.node]) return true;
        var hit = false;
        if (failure.edgeLive) {
            failure.edgeLive.forEach(function (live, k) {
                if (hit || live > 0) return;
                var e = model.edges[k];
                if (r.pred[e.a] === k || r.pred[e.b] === k) hit = true;
            });
        }
        return hit;
    }

    // ---- failures ----

    function edgeLabel(model, e) {
        var A = model.nodes[e.a], B = model.nodes[e.b];
        return (e.lag ? 'LAG ' : 'link ') + A.name + ' ' + e.aPort + ' - ' + B.name + ' ' + e.bPort;
    }

    // spec: { kind: 'device', ip } | { kind: 'member', ip, fpc } | { kind: 'link', key } |
    //       { kind: 'lag-member', key, ip, port }. Returns the normalized failure, or { error }.
    function normalizeFailure(model, spec) {
        var s = spec || {};
        var f = { kind: s.kind, node: -1, edgeLive: null, partial: null, key: '', label: '', ips: [], edgeKeys: [] };
        if (s.kind === 'device') {
            if (!model.index.has(String(s.ip))) return { error: 'There is no device ' + s.ip + ' in this snapshot.' };
            f.node = model.index.get(String(s.ip));
            f.key = 'device:' + s.ip;
            f.label = model.nodes[f.node].name;
            f.ips = [String(s.ip)];
            return f;
        }
        if (s.kind === 'member') {
            if (!model.index.has(String(s.ip))) return { error: 'There is no device ' + s.ip + ' in this snapshot.' };
            var ni = model.index.get(String(s.ip));
            var node = model.nodes[ni];
            var fpc = Number(s.fpc);
            if (node.members.length <= 1) {
                // A standalone switch has one member: that member failing is the switch failing.
                var whole = normalizeFailure(model, { kind: 'device', ip: s.ip });
                whole.kind = 'member'; whole.key = 'member:' + s.ip + ':' + fpc; whole.label = node.name + ' member ' + fpc;
                whole.memberOfStandalone = true;
                return whole;
            }
            if (node.members.indexOf(fpc) === -1) return { error: node.name + ' has no virtual-chassis member ' + s.fpc + '.' };
            f.key = 'member:' + s.ip + ':' + fpc;
            f.label = node.name + ' member ' + fpc;
            f.ips = [node.ip];
            f.partial = { node: ni, fpc: fpc };
            f.edgeLive = new Map();
            node.edges.forEach(function (k) {
                var e = model.edges[k];
                var mine = e.a === ni ? e.membersA : e.membersB;
                var theirs = e.a === ni ? e.membersB : e.membersA;
                if (!mine.length) return;
                var lost = mine.filter(function (m) { return m.live && m.fpc === fpc; }).length;
                if (!lost) return;
                var mineLive = mine.filter(function (m) { return m.live; }).length - lost;
                var theirsLive = theirs.length ? theirs.filter(function (m) { return m.live; }).length : 1;
                f.edgeLive.set(k, Math.max(0, Math.min(mineLive, theirsLive)));
            });
            return f;
        }
        if (s.kind === 'link' || s.kind === 'lag-member') {
            var e = model.edges.filter(function (x) { return x.key === s.key; })[0];
            if (!e) return { error: 'That link is not in this snapshot.' };
            f.edgeLive = new Map();
            f.edgeKeys = [e.key];
            f.ips = [model.nodes[e.a].ip, model.nodes[e.b].ip];
            if (s.kind === 'link') {
                f.edgeLive.set(e.k, 0);
                f.key = 'link:' + e.key;
                f.label = edgeLabel(model, e);
                return f;
            }
            var side = String(s.ip) === model.nodes[e.a].ip ? 'A' : (String(s.ip) === model.nodes[e.b].ip ? 'B' : null);
            var list = side === 'B' ? e.membersB : e.membersA;
            var member = list.filter(function (m) { return m.port === stripUnit(s.port); })[0];
            if (!member) return { error: 'Port ' + s.port + ' is not a member of that link.' };
            var mine2 = list.filter(function (m) { return m.live; }).length - (member.live ? 1 : 0);
            var other = side === 'B' ? e.membersA : e.membersB;
            var theirs2 = other.length ? other.filter(function (m) { return m.live; }).length : 1;
            f.edgeLive.set(e.k, Math.max(0, Math.min(mine2, theirs2)));
            f.key = 'lag-member:' + e.key + ':' + member.port;
            f.label = (side === 'B' ? model.nodes[e.b].name : model.nodes[e.a].name) + ' ' + member.port + ' (member of ' + (side === 'B' ? e.bPort : e.aPort) + ')';
            f.lagBefore = e.live;
            f.lagAfter = f.edgeLive.get(e.k);
            f.memberWasLive = member.live;
            return f;
        }
        return { error: 'Unknown failure kind: ' + s.kind };
    }

    // When the core is the thing failing: the largest surviving component, its best-connected switch.
    function backupCore(model, failure) {
        var n = model.n, comp = new Int32Array(n).fill(-1), best = -1, bestSize = 0, bestRoot = -1;
        for (var s = 0; s < n; s++) {
            if (comp[s] !== -1 || s === failure.node || !model.baseline.seen[s]) continue;
            var stack = [s], size = 0, top = s, topDeg = -1;
            comp[s] = s;
            while (stack.length) {
                var u = stack.pop();
                size++;
                var deg = model.nodes[u].edges.length;
                if (deg > topDeg || (deg === topDeg && ipCompare(model.nodes[u].ip, model.nodes[top].ip) < 0)) { top = u; topDeg = deg; }
                model.nodes[u].edges.forEach(function (k) {
                    var e = model.edges[k];
                    if (!usable(e, failure, null)) return;
                    var v = e.a === u ? e.b : e.a;
                    if (v === failure.node || comp[v] !== -1) return;
                    comp[v] = s;
                    stack.push(v);
                });
            }
            if (size > bestSize) { bestSize = size; best = s; bestRoot = top; }
        }
        return best === -1 ? -1 : bestRoot;
    }

    // ---- one failure, worked out ----

    function analyze(model, spec, options) {
        var f = normalizeFailure(model, spec);
        if (f.error) return { error: f.error };
        if (model.cache.has(f.key)) return model.cache.get(f.key);
        var opts = options || {};
        var base = model.baseline;
        var root = model.coreIdx;
        var coreFailed = f.node >= 0 && f.node === root;
        if (coreFailed) root = backupCore(model, f);
        var physicalChanged = coreFailed || touchesTree(model, base, f);
        var after = physicalChanged ? reach(model, f, null, root) : base;

        var affected = [];   // { node, reason }
        var lostIdx = new Set();
        for (var i = 0; i < model.n; i++) {
            if (!base.seen[i] && i !== f.node) continue;
            if (i === f.node) { affected.push({ i: i, reason: 'failed' }); lostIdx.add(i); continue; }
            if (!after.seen[i]) { affected.push({ i: i, reason: 'cut-off' }); lostIdx.add(i); }
        }

        // Rerouted: downstream of the failure on today's tree, still reached afterwards.
        var rerouted = [];
        var takeover = new Map();
        if (physicalChanged) {
            for (var r2 = 0; r2 < model.n; r2++) {
                if (!base.seen[r2] || lostIdx.has(r2) || r2 === root) continue;
                if (pathUsesFailure(model, base, r2, f)) rerouted.push(r2);
            }
            // The standby links the new tree takes: blocked today, on a path afterwards.
            for (var t = 0; t < model.n; t++) {
                if (!after.seen[t]) continue;
                var k2 = after.pred[t];
                if (k2 >= 0 && model.edges[k2].blocked && !takeover.has(k2)) takeover.set(k2, model.edges[k2]);
            }
        }

        // VLANs: per tag, who loses the VLAN's path to the core though the device itself survives.
        var vlanReport = [];
        var vlanOnlyClients = 0;
        var vlanOnlyDevices = new Set();
        model.vlanTags.forEach(function (tag) {
            var vb = vlanBaseline(model, tag);
            if (vb.root < 0) return;
            var changed = coreFailed || touchesTree(model, vb, f);
            var va = changed ? reach(model, f, tag, root) : vb;
            var holders = 0, lost = 0, lostClients = 0, lostDevices = [];
            for (var d = 0; d < model.n; d++) {
                var node = model.nodes[d];
                if (!node.vlans.has(tag) || !vb.seen[d] || d === f.node) continue;
                holders++;
                if (!va.seen[d]) {
                    lost++;
                    lostDevices.push(d);
                    if (!lostIdx.has(d)) {
                        var c = node.clientsByVlan.get(tag) || 0;
                        lostClients += c;
                        vlanOnlyClients += c;
                        vlanOnlyDevices.add(d);
                    }
                }
            }
            if (lost) {
                vlanReport.push({
                    tag: tag, name: model.vlanNames.get(tag) || '', devices: lostDevices.map(function (x) { return model.nodes[x].ip; }),
                    whole: lost >= holders, holders: holders, lost: lost, vlanOnlyClients: lostClients,
                });
            }
        });

        // Counts: devices lost whole, plus the failed member's FPC, plus VLAN-only isolation.
        var clients = 0, poeLost = emptyPoe(), poeUnpowered = emptyPoe(), poeWattsLost = 0;
        var switches = [];
        affected.forEach(function (a) {
            var node = model.nodes[a.i];
            clients += node.clients;
            addPoe(poeLost, node.poe);
            if (a.reason === 'failed') addPoe(poeUnpowered, node.poe);
            switches.push(switchEntry(node, a.reason, node.clients, node.poe.length));
        });
        if (f.partial) {
            var pn = model.nodes[f.partial.node];
            var onFpc = pn.poe.filter(function (p) { return p.fpc === f.partial.fpc; });
            var fpcClients = pn.clientsByFpc.get(f.partial.fpc) || 0;
            if (!lostIdx.has(pn.i)) {
                clients += fpcClients;
                addPoe(poeLost, onFpc);
                addPoe(poeUnpowered, onFpc);
                switches.unshift(switchEntry(pn, 'member', fpcClients, onFpc.length));
            }
        }
        vlanOnlyDevices.forEach(function (d) {
            var node = model.nodes[d];
            var c = 0;
            vlanReport.forEach(function (v) { if (v.devices.indexOf(node.ip) !== -1) c += node.clientsByVlan.get(v.tag) || 0; });
            switches.push(switchEntry(node, 'vlan', c, 0));
        });
        clients += vlanOnlyClients;

        var closets = groupBy(switches, 'closet', 'closetLabel');
        var buildings = groupBy(switches, 'building', 'building');
        var degraded = [];
        if (f.edgeLive) {
            f.edgeLive.forEach(function (live, k) {
                var e = model.edges[k];
                if (live > 0 && live < e.live) degraded.push({ key: e.key, label: edgeLabel(model, e), before: e.live, after: live });
            });
        }
        // The failed switch alone, with nothing on it and nothing cut off behind it, is no outage.
        var outage = clients > 0 || poeLost.total > 0 || switches.some(function (s) { return s.reason !== 'failed'; });
        var result = {
            failure: { kind: f.kind, key: f.key, label: f.label, ips: f.ips, edgeKeys: f.edgeKeys, partial: f.partial ? { ip: model.nodes[f.partial.node].ip, fpc: f.partial.fpc } : null },
            core: model.core ? { ip: model.core.ip, name: model.core.name, how: model.core.how, detail: model.core.detail } : null,
            coreFailed: coreFailed,
            backupCore: coreFailed && root >= 0 ? { ip: model.nodes[root].ip, name: model.nodes[root].name } : null,
            outage: outage,
            switches: switches,
            switchCount: switches.filter(function (s) { return s.reason === 'failed' || s.reason === 'cut-off'; }).length,
            closets: closets, buildings: buildings,
            clients: clients,
            poe: poeLost, poeUnpowered: poeUnpowered,
            vlans: vlanReport,
            rerouted: rerouted.map(function (x) { return { ip: model.nodes[x].ip, name: model.nodes[x].name }; }),
            takeover: Array.from(takeover.values()).map(function (e) { return { key: e.key, label: edgeLabel(model, e), a: model.nodes[e.a].ip, b: model.nodes[e.b].ip }; }),
            degraded: degraded,
            lagMember: f.kind === 'lag-member' ? { before: f.lagBefore, after: f.lagAfter, wasLive: f.memberWasLive } : null,
            highlight: {
                failedIps: f.node >= 0 ? [model.nodes[f.node].ip] : (f.partial ? [model.nodes[f.partial.node].ip] : []),
                failedEdges: f.edgeKeys.slice(),
                failedPairs: f.kind === 'link' || f.kind === 'lag-member' ? [f.ips.slice()] : [],
                affectedIps: switches.filter(function (s) { return s.reason !== 'failed'; }).map(function (s) { return s.ip; }),
                cutIps: switches.filter(function (s) { return s.reason === 'cut-off'; }).map(function (s) { return s.ip; }),
                reroutedIps: rerouted.map(function (x) { return model.nodes[x].ip; }),
                takeoverPairs: Array.from(takeover.values()).map(function (e) { return [model.nodes[e.a].ip, model.nodes[e.b].ip]; }),
            },
        };
        result.summary = summaryText(result);
        if (!opts.noCache) model.cache.set(f.key, result);
        return result;
    }

    function switchEntry(node, reason, clients, poe) {
        return { ip: node.ip, name: node.name, reason: reason, clients: clients, poe: poe, closet: node.closet, closetLabel: node.closetLabel, building: node.building };
    }

    function groupBy(switches, key, labelKey) {
        var map = new Map();
        switches.forEach(function (s) {
            if (!s[key]) return;
            if (!map.has(s[key])) map.set(s[key], { key: s[key], label: s[labelKey] || s[key], building: s.building, switches: 0 });
            map.get(s[key]).switches++;
        });
        return Array.from(map.values()).sort(function (a, b) { return b.switches - a.switches || (a.label < b.label ? -1 : 1); });
    }

    function pathUsesFailure(model, base, i, f) {
        var guard = 0, u = i;
        while (u !== base.root && u >= 0 && guard++ < model.n) {
            if (u === f.node) return true;
            var k = base.pred[u];
            if (k < 0) return false;
            if (f.edgeLive && f.edgeLive.has(k) && f.edgeLive.get(k) <= 0) return true;
            var e = model.edges[k];
            u = e.a === u ? e.b : e.a;
        }
        return u === f.node;
    }

    function plural(n, one, many) { return n + ' ' + (n === 1 ? one : (many || one + 's')); }

    function poeText(p) {
        if (!p.total) return '';
        var parts = [];
        if (p.phone) parts.push(plural(p.phone, 'phone'));
        if (p.ap) parts.push(plural(p.ap, 'AP'));
        if (p.camera) parts.push(plural(p.camera, 'camera'));
        if (p.other) parts.push(p.other + ' other');
        return plural(p.total, 'PoE device') + (parts.length ? ' (' + parts.join(', ') + ')' : '');
    }

    function summaryText(r) {
        var head = 'If ' + r.failure.label + ' fails: ';
        if (!r.outage) {
            var why = [];
            if (r.lagMember) why.push(r.lagMember.wasLive ? 'the bundle keeps ' + r.lagMember.after + ' of ' + r.lagMember.before + ' live members' : 'that member is already down');
            if (r.degraded.length && !r.lagMember) why.push(plural(r.degraded.length, 'link') + ' lose capacity');
            if (r.rerouted.length) why.push(plural(r.rerouted.length, 'switch', 'switches') + (r.rerouted.length === 1 ? ' reroutes' : ' reroute') + (r.takeover.length ? ' over ' + plural(r.takeover.length, 'standby link') + ' that STP unblocks' : ' over redundant links'));
            if (r.coreFailed && r.backupCore) why.push(r.backupCore.name + ' is assumed to take over as the core');
            var none = r.failure.kind === 'device' ? 'nothing else loses connectivity' : 'no outage';
            return head + none + (why.length ? ' - ' + why.join('; ') : '') + '.';
        }
        var parts = [];
        if (r.closets.length) parts.push(plural(r.closets.length, 'closet'));
        if (r.switchCount) parts.push(plural(r.switchCount, 'switch', 'switches'));
        parts.push(plural(r.clients, 'client'));
        var poe = poeText(r.poe);
        if (poe) parts.push(poe);
        var single = parts.length === 1 && r.clients === 1;
        var text = head + parts.join(', ') + (single ? ' loses' : ' lose') + ' connectivity.';
        if (r.poeUnpowered.total) text += ' ' + plural(r.poeUnpowered.total, 'PoE device') + (r.poeUnpowered.total === 1 ? ' also loses' : ' also lose') + ' power.';
        var whole = r.vlans.filter(function (v) { return v.whole; }).map(function (v) { return v.tag; });
        var part = r.vlans.filter(function (v) { return !v.whole; }).map(function (v) { return v.tag; });
        if (whole.length) text += ' ' + (whole.length === 1 ? 'VLAN ' : 'VLANs ') + whole.join(', ') + ' isolated.';
        // A big failure cuts a little of nearly every VLAN: past three that is a count, the card lists them.
        if (part.length > 3) text += ' ' + part.length + (whole.length ? ' other' : '') + ' VLANs partly cut off.';
        else if (part.length) text += ' ' + (part.length === 1 ? 'VLAN ' : 'VLANs ') + part.join(', ') + ' partly cut off.';
        if (r.coreFailed && r.backupCore) text += ' (The core fails; ' + r.backupCore.name + ' is assumed to take over.)';
        return text;
    }

    // ---- every failure: the single-points-of-failure report ----

    // The elements the report runs: every switch, every virtual-chassis member of a stack, every
    // switch-to-switch link (a LAG once, as a whole).
    function failureCandidates(model) {
        var out = [];
        model.nodes.forEach(function (node) {
            out.push({ kind: 'device', ip: node.ip });
            if (node.members.length > 1) node.members.forEach(function (fpc) { out.push({ kind: 'member', ip: node.ip, fpc: fpc }); });
        });
        model.edges.forEach(function (e) { if (e.up) out.push({ kind: 'link', key: e.key }); });
        return out;
    }

    // Ranked by wired clients lost, then switches cut off, then PoE devices.
    function rankCompare(x, y) {
        return (y.clients - x.clients) || (y.switchCount - x.switchCount) || (y.poe.total - x.poe.total) || (x.failure.label < y.failure.label ? -1 : 1);
    }

    function finishReport(model, results, ms) {
        // A switch (or member) failing takes its own ports with it: that is not a single point of failure
        // in the network, so an element counts only when it cuts something else off.
        var spof = results.filter(function (r) { return r.switches.some(function (s) { return s.reason === 'cut-off' || s.reason === 'vlan'; }); });
        spof.sort(rankCompare);
        return { analysed: results.length, ranked: spof, closets: closetRedundancy(model, results), ms: ms, core: model.core };
    }

    function rankSpofSync(model) {
        var t0 = Date.now();
        var results = failureCandidates(model).map(function (spec) { return analyze(model, spec); }).filter(function (r) { return !r.error; });
        return finishReport(model, results, Date.now() - t0);
    }

    // The same, in slices of about `sliceMs`, yielding between them so the page stays responsive.
    // opts: { sliceMs, onProgress(done, total), isCancelled() }. Resolves null when cancelled.
    function rankSpof(model, opts) {
        var o = opts || {};
        var slice = o.sliceMs === undefined || o.sliceMs === null ? 14 : o.sliceMs;
        var specs = failureCandidates(model);
        var results = [];
        var i = 0;
        var t0 = Date.now();
        var later = o.schedule || function (fn) { setTimeout(fn, 0); };
        return new Promise(function (resolve) {
            function step() {
                if (o.isCancelled && o.isCancelled()) { resolve(null); return; }
                if (!specs.length) { resolve(finishReport(model, results, Date.now() - t0)); return; }
                var start = Date.now();
                // At least one failure a slice, so a zero slice still makes progress.
                do {
                    var r = analyze(model, specs[i++]);
                    if (!r.error) results.push(r);
                } while (i < specs.length && Date.now() - start < slice);
                if (o.onProgress) o.onProgress(i, specs.length);
                if (i < specs.length) later(step);
                else resolve(finishReport(model, results, Date.now() - t0));
            }
            step();
        });
    }

    // Per closet: 'dual-homed' when no single failure outside it (switch, member or link) cuts any of
    // its switches off; 'link-redundant' when only a whole upstream switch can (its uplinks are several
    // links or a LAG, all to one switch); 'single-homed' when one link failing cuts it off.
    function closetRedundancy(model, results) {
        var closets = new Map();
        model.nodes.forEach(function (node) {
            if (!node.closet || !model.baseline.seen[node.i]) return;
            if (!closets.has(node.closet)) closets.set(node.closet, { key: node.closet, label: node.closetLabel || node.closet, building: node.building, ips: [], byLink: [], byDevice: [] });
            closets.get(node.closet).ips.push(node.ip);
        });
        var closetOf = new Map();
        model.nodes.forEach(function (node) { if (node.closet) closetOf.set(node.ip, node.closet); });
        results.forEach(function (r) {
            var inside = r.failure.ips.length && r.failure.ips.every(function (ip) { return closetOf.get(ip) && closetOf.get(ip) === closetOf.get(r.failure.ips[0]); }) ? closetOf.get(r.failure.ips[0]) : null;
            var hit = new Set();
            r.switches.forEach(function (s) { if ((s.reason === 'cut-off' || s.reason === 'vlan') && s.closet) hit.add(s.closet); });
            hit.forEach(function (key) {
                if (key === inside) return;   // its own switch or an internal link is not about its uplinks
                var c = closets.get(key);
                if (!c) return;
                if (r.failure.kind === 'link') c.byLink.push(r.failure.label); else c.byDevice.push(r.failure.label);
            });
        });
        return Array.from(closets.values()).map(function (c) {
            var level = c.byLink.length ? 'single-homed' : (c.byDevice.length ? 'link-redundant' : 'dual-homed');
            return { key: c.key, label: c.label, building: c.building, switches: c.ips.length, ips: c.ips, redundancy: level,
                weakLinks: c.byLink.slice(0, 5), weakDevices: c.byDevice.slice(0, 5) };
        }).sort(function (a, b) {
            var order = { 'single-homed': 0, 'link-redundant': 1, 'dual-homed': 2 };
            return order[a.redundancy] - order[b.redundancy] || (a.label < b.label ? -1 : 1);
        });
    }

    // ---- what the menus offer for a device or a link ----

    function failureOptionsForDevice(model, ip) {
        var i = model.index.get(String(ip));
        if (i === undefined) return [];
        var node = model.nodes[i];
        var out = [{ spec: { kind: 'device', ip: node.ip }, label: 'The whole switch (' + node.name + ')' }];
        if (node.members.length > 1) node.members.forEach(function (fpc) { out.push({ spec: { kind: 'member', ip: node.ip, fpc: fpc }, label: 'Virtual-chassis member ' + fpc }); });
        node.edges.forEach(function (k) {
            var e = model.edges[k];
            if (!e.up) return;
            var mine = e.a === i ? e.aPort : e.bPort;
            var far = model.nodes[e.a === i ? e.b : e.a];
            out.push({ spec: { kind: 'link', key: e.key }, label: (e.lag ? 'LAG ' : 'Link ') + mine + ' to ' + far.name + (e.blocked ? ' (STP standby)' : '') });
        });
        return out;
    }

    function failureOptionsForLink(model, ipA, ipB) {
        var a = model.index.get(String(ipA)), b = model.index.get(String(ipB));
        var out = [];
        model.edges.forEach(function (e) {
            if (!((e.a === a && e.b === b) || (e.a === b && e.b === a))) return;
            out.push({ spec: { kind: 'link', key: e.key }, label: 'The whole ' + (e.lag ? 'LAG' : 'link') + ' (' + e.aPort + ' - ' + e.bPort + ')' });
            if (e.lag) {
                e.membersA.forEach(function (m) {
                    out.push({ spec: { kind: 'lag-member', key: e.key, ip: model.nodes[e.a].ip, port: m.port }, label: 'Member ' + m.port + ' on ' + model.nodes[e.a].name + (m.live ? '' : ' (already down)') });
                });
            }
        });
        return out;
    }

    // Wall mode's "PoE watts in use", shared so both read the port the same way.
    function poeWattsInUse(topology) {
        var total = 0;
        asList(topology).forEach(function (d) { asList(d && d.Interfaces).forEach(function (row) { total += poeWatts(row); }); });
        return Math.round(total);
    }

    var BlastRadius = {
        buildModel: buildModel, analyze: analyze, normalizeFailure: normalizeFailure,
        rankSpof: rankSpof, rankSpofSync: rankSpofSync, failureCandidates: failureCandidates,
        failureOptionsForDevice: failureOptionsForDevice, failureOptionsForLink: failureOptionsForLink,
        poeDevicesOf: poeDevicesOf, poeState: poeState, poeWatts: poeWatts, poeWattsInUse: poeWattsInUse,
        stpReading: stpReading, fpcOf: fpcOf, summaryText: summaryText, poeText: poeText,
        CAMERA_VENDOR_KEYWORDS: CAMERA_VENDOR_KEYWORDS,
    };

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = BlastRadius;
    } else if (typeof window !== 'undefined') {
        window.BlastRadius = BlastRadius;
    }
})();

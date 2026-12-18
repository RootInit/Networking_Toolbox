// Section 6.2. Path computation over the port-level graph l2-graph.js builds.
//
// Two filters, in this order: a hop survives only if both ends carry the VLAN, and then only if neither
// end is blocking in that VLAN's own spanning-tree scope. What is left is enumerated - every simple path,
// up to a limit - and the COUNT is part of the answer. One path is an answer; two paths are a fault
// (F10) and reported as one; none is a diagnosis naming the hop that stopped it.
//
// Three things this deliberately does not do:
//
//   - It does not run a shortest-path search. Breadth-first returns one path and never notices a second,
//     which throws away the whole safety story: a pruned VLAN topology is not always a tree (a VLAN with
//     no instance at all is unpruned, MSTP without the VLAN-to-MSTI map degrades every device, and a
//     shared segment behind an unmanaged bridge is not point-to-point).
//   - It does not use Dijkstra on STP cost. The snapshot is a converged election's RESULT; re-electing it
//     on cost would produce a single confident answer where the evidence has two.
//   - It does not read the collapsed STP field for anything. That field is worst-case-among-blocked, so a
//     leg forwarding in VLAN 20 and blocked in VLAN 10 reads BLK on both (F5).
//
// No DOM, no window: this file also runs under Node in the test suite.

// One function scope, so this file's top-level helpers (asList, stripUnit, ...) stay private
// instead of becoming browser globals that same-named helpers in other scripts overwrite.
(function () {
var L2 = (typeof module !== 'undefined' && module.exports)
    ? require('./l2-graph.js')
    : (typeof window !== 'undefined' ? window.L2Graph : null);

// One MAC normalizer for the whole app: the resolver already owns it, and a second reading of "is this
// the same address" is how a verifier comes to disagree with the resolver that gave it the address.
var Resolution = (typeof module !== 'undefined' && module.exports)
    ? require('./endpoint-resolution.js')
    : (typeof window !== 'undefined' ? window.EndpointResolution : null);

// Section 2.3's ladder, worst last. A path is as good as its worst hop.
var CONFIDENCE_ORDER = ['VERIFIED', 'VLAN_ONLY', 'NO_STP_INSTANCE', 'PHYSICAL_ONLY', 'INFERRED', 'UNVERIFIED'];

// A port in any of these states is not forwarding in that scope, and one end is enough: RSTP blocks
// one-endedly, leaving the other end Designated and forwarding.
var NOT_FORWARDING = ['BLK', 'DIS', 'LRN', 'LST'];

// The default MAC aging interval. F2's threshold reads on the MAC-table evidence, not on hop state - see
// the note on captureSpread below.
var DEFAULT_MAC_AGING_SECONDS = 300;

var DEFAULT_PATH_LIMIT = 8;
// The unpruned graph has cycles, so the path limit alone does not bound the search: a fleet-sized graph
// with no STP data can hold enormous numbers of simple paths. This bounds the walk itself.
var DEFAULT_STEP_BUDGET = 200000;

function asList(value) {
    if (Array.isArray(value)) return value.filter(function (item) { return item !== null && item !== undefined; });
    if (value === null || value === undefined) return [];
    return [value];
}

function worst(a, b) {
    return CONFIDENCE_ORDER.indexOf(a) >= CONFIDENCE_ORDER.indexOf(b) ? a : b;
}

// F12, stated once. A device can run VSTP for some VLANs and RSTP for the rest at the same time, so the
// scope that governs one VLAN on one port is a per-port lookup and never a per-device protocol guess.
function scopeFor(end, tag) {
    if (!end.stp || !end.stp.captured) return { kind: 'NOT_CAPTURED', key: null, state: null, role: null };
    var scopes = end.stp.scopes || {};
    var perVlan = 'VLAN ' + tag;
    if (Object.prototype.hasOwnProperty.call(scopes, perVlan)) return detail('PER_VLAN', perVlan, scopes[perVlan]);
    // RSTP's single instance covers every VLAN that has no VSTP instance of its own, so it answers for
    // this VLAN - but not per-VLAN, which is what caps the hop at VLAN_ONLY.
    if (Object.prototype.hasOwnProperty.call(scopes, 'instance 0')) return detail('RSTP', 'instance 0', scopes['instance 0']);
    var msti = Object.keys(scopes).filter(function (key) { return /^MSTI /.test(key); }).sort()[0];
    // Which MSTI carries this VLAN lives in the configuration, which section 4.4 decided not to parse.
    // The instance is real and unattributable, so every MSTP hop is VLAN_ONLY rather than verified.
    if (msti) return detail('MSTI', msti, scopes[msti]);
    return { kind: 'NO_INSTANCE', key: null, state: null, role: null };
}

function detail(kind, key, scope) {
    return { kind: kind, key: key, state: scope ? scope.State : null, role: scope ? scope.Role : null };
}

// Absent is not empty. A port with no members because the VLANS section never arrived is unknown, and a
// hop must not be pruned on a datum nobody read (section 3.2's NOT_EVALUATED, applied to the filter).
function carriesVlan(end, tag) {
    if (!end.vlans || !end.vlans.captured) return 'UNKNOWN';
    var members = end.vlans.members || [];
    for (var i = 0; i < members.length; i++) {
        // A null Tag is unmeasured, and Number(null) is 0: without this it "matches" VLAN 0.
        if (members[i].Tag === null || members[i].Tag === undefined) continue;
        if (Number(members[i].Tag) === Number(tag)) return 'YES';
    }
    return 'NO';
}

function endLabel(end) {
    return end.ip + ' ' + end.port;
}

// One hop's worth of judgement about one edge, computed once and reused by the filter, the enumeration
// and the report - so a hop cannot be pruned for one reason and then reported with another.
// Section 6.3. Both ends Designated, or both Root, in one scope is not a hop to trust: within a
// converged instance exactly one end is designated. The role column prints the Junos abbreviations
// (DESG, ROOT, ALT, DIS), not the words - see section 8.2's fifth vocabulary correction.
var SEGMENT_ROLES = ['DESG', 'ROOT'];

function bothEndsClaimSegment(scopeA, scopeB) {
    var role = scopeA.role ? String(scopeA.role).toUpperCase() : null;
    if (!role || SEGMENT_ROLES.indexOf(role) === -1) return false;
    return scopeB.role && role === String(scopeB.role).toUpperCase();
}

function assessEdge(edge, tag) {
    var vlanA = carriesVlan(edge.a, tag);
    var vlanB = carriesVlan(edge.b, tag);
    var scopeA = scopeFor(edge.a, tag);
    var scopeB = scopeFor(edge.b, tag);
    var notes = [];

    var pruned = null;
    if (vlanA === 'NO' || vlanB === 'NO') {
        // F11. Not a path failure to be swallowed: the absence is the diagnosis, and it names an end.
        var missing = [];
        if (vlanA === 'NO') missing.push(edge.a);
        if (vlanB === 'NO') missing.push(edge.b);
        pruned = {
            reason: 'vlan-absent',
            failureMode: 'F11',
            detail: 'VLAN ' + tag + ' is not on ' + missing.map(endLabel).join(' or '),
            ends: missing.map(function (end) { return { ip: end.ip, port: end.port }; }),
        };
    } else {
        var blocking = [];
        [[edge.a, scopeA], [edge.b, scopeB]].forEach(function (pair) {
            if (pair[1].state && NOT_FORWARDING.indexOf(pair[1].state) !== -1) blocking.push({ end: pair[0], scope: pair[1] });
        });
        if (blocking.length) {
            var learning = blocking.filter(function (b) { return b.scope.state === 'LRN' || b.scope.state === 'LST'; });
            pruned = {
                reason: learning.length ? 'stp-not-converged' : 'stp-blocking',
                // F9 is a port mid-transition, which is neither forwarding nor a settled block. It stops
                // a path the same way and has to be said differently.
                failureMode: learning.length ? 'F9' : null,
                detail: blocking.map(function (b) {
                    return b.scope.state + ' on ' + endLabel(b.end) + ' in ' + b.scope.key;
                }).join(', '),
                ends: blocking.map(function (b) { return { ip: b.end.ip, port: b.end.port, state: b.scope.state }; }),
            };
        }
    }

    var confidence = 'VERIFIED';
    if (vlanA === 'UNKNOWN' || vlanB === 'UNKNOWN') {
        confidence = 'PHYSICAL_ONLY';
        notes.push('vlan-membership-not-captured');
    }
    if (scopeA.kind === 'NOT_CAPTURED' || scopeB.kind === 'NOT_CAPTURED') {
        confidence = worst(confidence, 'PHYSICAL_ONLY');
        notes.push('stp-section-not-captured');
    }
    if (scopeA.kind === 'NO_INSTANCE' || scopeB.kind === 'NO_INSTANCE') {
        // F13. The filter above was vacuous here, and saying so is the whole point of the level: the hop
        // is UNPRUNED, which is a weaker statement than unverified.
        confidence = worst(confidence, 'NO_STP_INSTANCE');
        notes.push('no-stp-instance-for-vlan');
    }
    if (scopeA.kind === 'RSTP' || scopeB.kind === 'RSTP' || scopeA.kind === 'MSTI' || scopeB.kind === 'MSTI') {
        confidence = worst(confidence, 'VLAN_ONLY');
        notes.push(scopeA.kind === 'MSTI' || scopeB.kind === 'MSTI' ? 'mstp-vlan-to-instance-map-not-parsed' : 'stp-scope-not-per-vlan');
    }
    if (confidence === 'VERIFIED' && !(scopeA.state === 'FWD' && scopeB.state === 'FWD')) {
        // Reached when a scope exists and reports something other than forwarding or blocking, which is
        // a state this engine has no reading for rather than a state it may assume is fine.
        confidence = 'UNVERIFIED';
        notes.push('stp-state-unreadable');
    }
    if (!edge.reciprocal) {
        notes.push('one-sided-lldp:' + edge.confirmation);
        confidence = worst(confidence, 'PHYSICAL_ONLY');
    }
    // Section 6.3. Both ends Designated, or both Root, in one scope is not a hop to trust: within a
    // converged instance exactly one end is Designated.
    if (bothEndsClaimSegment(scopeA, scopeB)) {
        notes.push('both-ends-' + String(scopeA.role).toLowerCase());
        confidence = worst(confidence, 'UNVERIFIED');
    }

    return {
        edge: edge, vlan: { a: vlanA, b: vlanB }, scope: { a: scopeA, b: scopeB },
        confidence: confidence, notes: notes, pruned: pruned,
    };
}

// Section 6.2's endpoints, which until item 14 were device addresses only. A resolver answer is a
// (device, port) pair, and the port at each end of a path is subject to the same two filters as every
// hop: it either carries the VLAN or the path stops there (F11), and it either forwards in that VLAN's
// scope or it does not (F9). Assessed separately from assessEdge because an endpoint has one end, not
// two - there is no far side to disagree with.
function assessEndpoint(end, tag, role) {
    var member = carriesVlan(end, tag);
    var scope = scopeFor(end, tag);
    var notes = [];
    var confidence = 'VERIFIED';
    var pruned = null;

    if (member === 'NO') {
        pruned = {
            reason: 'endpoint-vlan-absent', failureMode: 'F11',
            detail: 'VLAN ' + tag + ' is not on the ' + role + ' port ' + endLabel(end),
            ends: [{ ip: end.ip, port: end.port }],
        };
    } else if (scope.state && NOT_FORWARDING.indexOf(scope.state) !== -1) {
        var transitioning = scope.state === 'LRN' || scope.state === 'LST';
        pruned = {
            reason: transitioning ? 'endpoint-stp-not-converged' : 'endpoint-stp-blocking',
            failureMode: transitioning ? 'F9' : null,
            detail: scope.state + ' on the ' + role + ' port ' + endLabel(end) + ' in ' + scope.key,
            ends: [{ ip: end.ip, port: end.port, state: scope.state }],
        };
    }

    if (member === 'UNKNOWN') {
        confidence = 'PHYSICAL_ONLY';
        notes.push('endpoint-vlan-membership-not-captured:' + endLabel(end));
    }
    if (scope.kind === 'NOT_CAPTURED') {
        confidence = worst(confidence, 'PHYSICAL_ONLY');
        notes.push('endpoint-stp-section-not-captured:' + endLabel(end));
    } else if (scope.kind === 'NO_INSTANCE') {
        confidence = worst(confidence, 'NO_STP_INSTANCE');
        notes.push('endpoint-no-stp-instance-for-vlan:' + endLabel(end));
    } else if (scope.kind === 'RSTP' || scope.kind === 'MSTI') {
        confidence = worst(confidence, 'VLAN_ONLY');
        notes.push('endpoint-stp-scope-not-per-vlan:' + endLabel(end));
    } else if (confidence === 'VERIFIED' && scope.state !== 'FWD' && !pruned) {
        confidence = 'UNVERIFIED';
        notes.push('endpoint-stp-state-unreadable:' + endLabel(end));
    }

    return {
        role: role, ip: end.ip, port: end.port, desc: end.desc, link: end.link,
        vlan: member, scope: scope, confidence: confidence, notes: notes, pruned: pruned,
    };
}

function captureInstant(device) {
    if (!device || !device.CaptureTimestamp) return null;
    var value = Date.parse(device.CaptureTimestamp);
    return isNaN(value) ? null : value;
}

// R12/F2. The instants two ends of a hop were actually read at. A fleet crawl spans minutes, so this is
// reported on every path rather than folded into the confidence: hop state comes from a spanning tree
// that changes on the order of minutes at most, while the MAC-table evidence F2 is about ages out in
// 300 seconds. The caller gets the spread and the flag and decides.
function spreadOf(instants) {
    var known = instants.filter(function (value) { return value !== null; });
    if (known.length < 2) return null;
    return Math.round((Math.max.apply(null, known) - Math.min.apply(null, known)) / 1000);
}

// ---------------------------------------------------------------------------------------------------
// G1. Per-hop forwarding-plane evidence.
//
// The computation above answers "may a frame cross this hop": both ends carry the VLAN and neither is
// blocking. That is a statement about CONFIGURATION. The MAC table is a statement about TRAFFIC - a
// switch learns a MAC on the port it arrived on - so "the destination is learned on the port facing the
// next hop" is direct evidence that frames really go that way, which is what section 6 computed a path
// and never checked.
//
// Two readings here are easy to undo by accident, and both are deliberate:
//
//   - ABSENT IS NOT A FAULT. A switch learns from traffic it has SEEN (section 6.3), so a host that has
//     not spoken through this switch recently, or whose entry aged out, is simply not in the table. Only
//     CONTRADICTED - learned, in this VLAN, on a DIFFERENT port - says the forwarding plane disagrees.
//   - IT DOES NOT MOVE THE CONFIDENCE LADDER. VERIFIED means the spanning tree was read for this VLAN at
//     both ends (section 2.3); MAC evidence is a different question and demoting on it would make one
//     word mean two things. Section 6.5: report, do not adjudicate.
var MAC_EVIDENCE = { CONFIRMED: 'CONFIRMED', CONTRADICTED: 'CONTRADICTED', ABSENT: 'ABSENT', UNMEASURED: 'UNMEASURED' };

var macIndexCache = typeof WeakMap === 'function' ? new WeakMap() : null;

function normalizeMac(value) {
    return Resolution ? Resolution.normalizeMac(value) : String(value).replace(/-/g, ':').toUpperCase();
}

// "<VLAN name>|<MAC>" -> the ports it is learned on. Keyed by NAME because that is what the MAC table
// prints; the tag is resolved per device below, since a tag can wear different names on two switches.
function macIndexFor(device) {
    if (macIndexCache && macIndexCache.has(device)) return macIndexCache.get(device);
    var index = new Map();
    asList(device && device.MacTable).forEach(function (row) {
        var port = row.PhysicalPort ? String(row.PhysicalPort) : String(row.Interface || '').replace(/\.\d+$/, '');
        if (!port) return;
        var key = String(row.VlanName) + '|' + normalizeMac(row.MacAddress);
        if (!index.has(key)) index.set(key, new Set());
        index.get(key).add(port);
    });
    if (macIndexCache) macIndexCache.set(device, index);
    return index;
}

function vlanNameFor(device, tag) {
    var found = null;
    asList(device && device.Vlans).forEach(function (vlan) {
        if (found === null && vlan && vlan.Tag !== null && vlan.Tag !== undefined && Number(vlan.Tag) === Number(tag)) found = vlan.Name;
    });
    return found;
}

// `port` is the port the frame should leave by; `members` is the bundle's member list, because a MAC
// learned on an aggregate prints against the member it arrived on and the hop is named for the bundle.
function macEvidenceAt(device, port, members, tag, mac) {
    var blank = { state: MAC_EVIDENCE.UNMEASURED, mac: mac || null, learnedOn: [], reason: null };
    if (!mac) { blank.reason = 'no-mac-given'; return blank; }
    if (!device) { blank.reason = 'device-not-in-snapshot'; return blank; }
    if (asList(device.SectionsCaptured).indexOf('MAC_TABLE') === -1) { blank.reason = 'section:MAC_TABLE'; return blank; }
    var name = vlanNameFor(device, tag);
    // The hop survived the VLAN filter, so this only happens on a device whose VLAN list and whose port
    // membership disagree - unmeasurable rather than absent, because the table is keyed by a name we do
    // not have.
    if (name === null) { blank.reason = 'vlan-tag-has-no-name-here'; return blank; }

    var learned = macIndexFor(device).get(name + '|' + normalizeMac(mac));
    var ports = learned ? Array.from(learned).sort() : [];
    if (!ports.length) {
        return { state: MAC_EVIDENCE.ABSENT, mac: mac, learnedOn: [], reason: null };
    }
    var accepted = [String(port)].concat(asList(members).map(function (member) { return String(member.port); }));
    var hit = ports.some(function (learnedPort) { return accepted.indexOf(learnedPort) !== -1; });
    // One MAC on two ports of one switch in one VLAN is R3's ambiguity, reported at `learnedOn`; if the
    // hop's own port is among them the frame does leave this way, so the evidence confirms.
    return {
        state: hit ? MAC_EVIDENCE.CONFIRMED : MAC_EVIDENCE.CONTRADICTED,
        mac: mac, learnedOn: ports, reason: null,
    };
}

// Both directions over one hop. The target should be learned on the near end's port (frames toward B
// leave that way) and the source on the far end's port (frames back toward A leave that way). Either
// direction contradicting is a contradiction: they are two independent observations of one wire.
function macEvidenceForHop(hop, deviceByIp, tag, macs) {
    return {
        target: macEvidenceAt(deviceByIp.get(hop.from.ip), hop.from.port, hop.from.members, tag, macs.target),
        source: macEvidenceAt(deviceByIp.get(hop.to.ip), hop.to.port, hop.to.members, tag, macs.source),
    };
}

function macEvidenceSummary(hops) {
    var counts = { confirmed: 0, contradicted: 0, absent: 0, unmeasured: 0 };
    hops.forEach(function (hop) {
        ['target', 'source'].forEach(function (direction) {
            var state = hop.macEvidence[direction].state;
            if (state === MAC_EVIDENCE.CONFIRMED) counts.confirmed += 1;
            else if (state === MAC_EVIDENCE.CONTRADICTED) counts.contradicted += 1;
            else if (state === MAC_EVIDENCE.ABSENT) counts.absent += 1;
            else counts.unmeasured += 1;
        });
    });
    return counts;
}

function hopFor(assessment, fromIp, deviceByIp) {
    var edge = assessment.edge;
    var near = edge.a.ip === fromIp ? edge.a : edge.b;
    var far = near === edge.a ? edge.b : edge.a;
    var nearScope = near === edge.a ? assessment.scope.a : assessment.scope.b;
    var farScope = far === edge.a ? assessment.scope.a : assessment.scope.b;
    return {
        edgeKey: edge.key,
        from: { ip: near.ip, hostname: near.hostname, port: near.port, desc: near.desc, members: near.members, scanStatus: near.scanStatus },
        to: { ip: far.ip, hostname: far.hostname, port: far.port, desc: far.desc, members: far.members, scanStatus: far.scanStatus },
        confidence: assessment.confidence,
        scope: { from: nearScope, to: farScope },
        reciprocal: edge.reciprocal,
        confirmation: edge.confirmation,
        notes: assessment.notes.slice(),
        captureSpreadSeconds: spreadOf([captureInstant(deviceByIp.get(near.ip)), captureInstant(deviceByIp.get(far.ip))]),
    };
}

function adjacencyOf(assessments) {
    var adjacency = new Map();
    var push = function (ip, entry) {
        if (!adjacency.has(ip)) adjacency.set(ip, []);
        adjacency.get(ip).push(entry);
    };
    assessments.forEach(function (assessment) {
        var edge = assessment.edge;
        push(edge.a.ip, { to: edge.b.ip, assessment: assessment });
        push(edge.b.ip, { to: edge.a.ip, assessment: assessment });
    });
    // Sorted so enumeration order is a property of the snapshot and not of object iteration order.
    adjacency.forEach(function (entries) {
        entries.sort(function (x, y) {
            return x.to < y.to ? -1 : x.to > y.to ? 1 : (x.assessment.edge.key < y.assessment.edge.key ? -1 : 1);
        });
    });
    return adjacency;
}

// Every simple path, bounded twice: by how many paths are reported and by how much walking is done. The
// count is the answer, so the limit has to be visible when it bites - a truncated enumeration cannot be
// reported as "exactly two paths". Callers ask for one more than they intend to report, so that finding
// exactly `limit` paths is a fact and not an unknown; see computePath.
function enumerateSimplePaths(adjacency, fromIp, toIp, limit, stepBudget) {
    var paths = [];
    var onPath = new Set([fromIp]);
    var trail = [];
    var steps = 0;
    var truncated = false;

    var walk = function (ip) {
        if (paths.length >= limit) { truncated = true; return; }
        if (ip === toIp) { paths.push(trail.slice()); return; }
        var entries = adjacency.get(ip) || [];
        for (var i = 0; i < entries.length; i++) {
            if (++steps > stepBudget) { truncated = true; return; }
            var entry = entries[i];
            if (onPath.has(entry.to)) continue;
            onPath.add(entry.to);
            trail.push(entry);
            walk(entry.to);
            trail.pop();
            onPath.delete(entry.to);
            if (paths.length >= limit || steps > stepBudget) { truncated = true; return; }
        }
    };
    walk(fromIp);
    return { paths: paths, truncated: truncated };
}

function reachableFrom(adjacency, fromIp) {
    var seen = new Set([fromIp]);
    var queue = [fromIp];
    var parent = new Map();
    for (var head = 0; head < queue.length; head++) {
        var entries = adjacency.get(queue[head]) || [];
        for (var i = 0; i < entries.length; i++) {
            if (seen.has(entries[i].to)) continue;
            seen.add(entries[i].to);
            parent.set(entries[i].to, { from: queue[head], assessment: entries[i].assessment });
            queue.push(entries[i].to);
        }
    }
    return { seen: seen, parent: parent };
}

// Hop distance over the UNPRUNED graph, so "how far from the target did we get" can be answered even
// though no pruned path reaches it.
function hopDistances(graph, toIp) {
    var adjacency = new Map();
    graph.edges.forEach(function (edge) {
        if (!adjacency.has(edge.a.ip)) adjacency.set(edge.a.ip, []);
        if (!adjacency.has(edge.b.ip)) adjacency.set(edge.b.ip, []);
        adjacency.get(edge.a.ip).push(edge.b.ip);
        adjacency.get(edge.b.ip).push(edge.a.ip);
    });
    var distance = new Map([[toIp, 0]]);
    var queue = [toIp];
    for (var head = 0; head < queue.length; head++) {
        var next = adjacency.get(queue[head]) || [];
        for (var i = 0; i < next.length; i++) {
            if (distance.has(next[i])) continue;
            distance.set(next[i], distance.get(queue[head]) + 1);
            queue.push(next[i]);
        }
    }
    return distance;
}

function pathFrom(parent, fromIp, ip, deviceByIp) {
    var hops = [];
    var cursor = ip;
    while (cursor !== fromIp) {
        var step = parent.get(cursor);
        if (!step) return [];
        hops.unshift(hopFor(step.assessment, step.from, deviceByIp));
        cursor = step.from;
    }
    return hops;
}

// The specific reason section 6.2 asks for: the pruned edges on the frontier of what IS reachable, plus
// the terminals there - a port facing an address-less bridge or an inferred segment is where the
// topology ends, and chaining across it would invent the hop the path is missing (F14).
function reasonsAtFrontier(reachable, pruned, terminals, segments) {
    var reasons = [];
    pruned.forEach(function (assessment) {
        var edge = assessment.edge;
        var aIn = reachable.has(edge.a.ip);
        var bIn = reachable.has(edge.b.ip);
        // Strictly the frontier. A pruned edge with BOTH ends already reachable adds no device if it is
        // unpruned, so it cannot be why the target was not reached - and listing every blocked Alternate
        // leg inside the reachable component buries the one reason that matters.
        if (aIn === bIn) return;
        reasons.push({
            kind: assessment.pruned.reason,
            failureMode: assessment.pruned.failureMode,
            detail: assessment.pruned.detail,
            edgeKey: edge.key,
            ends: assessment.pruned.ends,
        });
    });
    terminals.forEach(function (terminal) {
        if (!reachable.has(terminal.ip)) return;
        var segment = segments.find(function (candidate) {
            return candidate.ends.some(function (end) { return end.ip === terminal.ip && end.port === terminal.port; });
        });
        // A shared segment whose other side is reachable anyway joins two devices we already have, so it
        // is inside the component rather than on its edge - the same frontier rule as above.
        if (segment && segment.ends.every(function (end) { return reachable.has(end.ip); })) return;
        reasons.push({
            kind: 'terminal',
            failureMode: terminal.kind === 'addressless-bridge' || terminal.kind === 'inferred-segment' ? 'F14' : 'F8',
            detail: 'the topology ends at ' + terminal.ip + ' ' + terminal.port + ' (' + terminal.kind + ')'
                + (segment ? ', a shared segment with ' + segment.ends.map(endLabel).join(' and ') : ''),
            terminal: terminal.kind,
            ends: [{ ip: terminal.ip, port: terminal.port }],
        });
    });
    return reasons;
}

function graphFor(input, options) {
    if (input && input.edges && input.deviceByIp) return input;
    return L2.buildPortGraph(input, { allowedScopes: options.allowedScopes || null });
}

// l2Path(a, b, T) of section 6.2. `from` and `to` are device management addresses; the VLAN is a tag.
function computePath(input, options) {
    var opts = options || {};
    var graph = graphFor(input, opts);
    var fromIp = String(opts.from);
    var toIp = String(opts.to);
    // Number(null) and Number('') are both 0, which would slip past the no-vlan-given check below as
    // a real tag. VLAN 0 is not one either: it is the priority-tag value, never a membership.
    var tag = (opts.vlanTag === null || opts.vlanTag === undefined || opts.vlanTag === '') ? NaN : Number(opts.vlanTag);
    if (tag < 1) tag = NaN;
    var limit = opts.limit === undefined ? DEFAULT_PATH_LIMIT : opts.limit;
    var stepBudget = opts.stepBudget === undefined ? DEFAULT_STEP_BUDGET : opts.stepBudget;
    var agingSeconds = opts.macAgingSeconds === undefined ? DEFAULT_MAC_AGING_SECONDS : opts.macAgingSeconds;
    // G1's inputs, both optional: the endpoints' own MAC addresses, which the resolver already knows and
    // the path computer has no way to derive from a (device, port) pair.
    var macs = { source: opts.sourceMac || null, target: opts.targetMac || null };

    var result = {
        from: fromIp, to: toIp, vlanTag: tag,
        status: 'NO_PATH', paths: [], truncated: false, reasons: [], lastReachedHop: null,
        endpoints: [], notes: [], macs: macs,
    };
    // Without this, a missing tag is NaN, no port matches it, and every hop is pruned with a plausible
    // "VLAN NaN is not on ..." - a wrong answer that reads like a real diagnosis.
    if (!isFinite(tag)) {
        result.notes.push('no-vlan-given');
        result.reasons.push({ kind: 'no-vlan-given', failureMode: null, detail: 'a path is per VLAN; none was given', ends: [] });
        return result;
    }
    if (!graph.deviceByIp.has(fromIp)) result.notes.push('unknown-device:' + fromIp);
    if (!graph.deviceByIp.has(toIp)) result.notes.push('unknown-device:' + toIp);
    if (result.notes.length) {
        result.reasons.push({ kind: 'endpoint-not-in-snapshot', failureMode: 'F7', detail: result.notes.join(', '), ends: [] });
        return result;
    }
    [fromIp, toIp].forEach(function (ip) {
        var device = graph.deviceByIp.get(ip);
        if (device.ScanStatus === 'Ok') return;
        // Section 6.1's rule, on the path side: such a device can be a waypoint, and its own end of
        // every hop is unreadable, so the answer can never be better than PHYSICAL_ONLY.
        result.notes.push((device.ScanStatus === 'Partial' ? 'endpoint-scan-partial:' : 'endpoint-scan-failed:') + ip);
    });

    // The resolver's own (device, port) pairs, when the caller passes them (section 6.1 -> 6.2). Absent,
    // the answer is device-to-device and says so by leaving `endpoints` empty rather than by inventing a
    // port; present, an endpoint's own membership and spanning-tree state gate the path like any hop.
    [{ ip: fromIp, port: opts.fromPort, role: 'source' }, { ip: toIp, port: opts.toPort, role: 'target' }]
        .forEach(function (request) {
            if (request.port === null || request.port === undefined || request.port === '') return;
            var end = L2.portEndFor(graph.deviceByIp.get(request.ip), request.port);
            if (!end) {
                result.notes.push('unknown-port:' + request.ip + ' ' + request.port);
                return;
            }
            result.endpoints.push(assessEndpoint(end, tag, request.role));
        });
    var endpointConfidence = result.endpoints.reduce(function (carried, endpoint) {
        endpoint.notes.forEach(function (note) { if (result.notes.indexOf(note) === -1) result.notes.push(note); });
        return worst(carried, endpoint.confidence);
    }, 'VERIFIED');
    var blockedEndpoints = result.endpoints.filter(function (endpoint) { return endpoint.pruned; });
    if (blockedEndpoints.length) {
        // Not a NO_PATH to diagnose at the frontier: the path stops at an end of it, and the endpoint
        // itself is the whole reason. Enumerating hops from a port the VLAN is not on would report a
        // clean path up to the last switch, which is exactly what item 14 had to close.
        result.reasons = blockedEndpoints.map(function (endpoint) {
            return {
                kind: endpoint.pruned.reason, failureMode: endpoint.pruned.failureMode,
                detail: endpoint.pruned.detail, ends: endpoint.pruned.ends,
            };
        });
        return result;
    }

    var assessments = graph.edges.map(function (edge) { return assessEdge(edge, tag); });
    var surviving = assessments.filter(function (assessment) { return !assessment.pruned; });
    var pruned = assessments.filter(function (assessment) { return assessment.pruned; });
    var adjacency = adjacencyOf(surviving);

    if (fromIp === toIp) {
        result.status = 'PATH';
        result.paths.push({
            hops: [], confidence: endpointConfidence, notes: ['same-device'],
            captureSpreadSeconds: 0, macCoherent: true,
            macEvidence: macEvidenceSummary([]),
        });
        return result;
    }

    // One past the limit, so finding exactly `limit` paths is a fact rather than an unknown - and so a
    // limit of 1 on a topology with two paths still reports AMBIGUOUS, which is the answer that matters.
    var found = enumerateSimplePaths(adjacency, fromIp, toIp, limit + 1, stepBudget);
    var overLimit = found.paths.length > limit;
    result.truncated = overLimit || (found.truncated && found.paths.length <= limit);
    var enumerated = found.paths.length;
    result.paths = found.paths.slice(0, limit).map(function (trail) {
        var hops = [];
        var cursor = fromIp;
        // A path is as good as its worst hop AND as good as its worst end: an endpoint port whose scope
        // is RSTP's single instance is no more per-VLAN than a hop's would be.
        var confidence = endpointConfidence;
        var notes = [];
        var instants = [captureInstant(graph.deviceByIp.get(fromIp))];
        trail.forEach(function (entry) {
            var hop = hopFor(entry.assessment, cursor, graph.deviceByIp);
            hop.macEvidence = macEvidenceForHop(hop, graph.deviceByIp, tag, macs);
            hops.push(hop);
            confidence = worst(confidence, hop.confidence);
            hop.notes.forEach(function (note) { if (notes.indexOf(note) === -1) notes.push(note); });
            instants.push(captureInstant(graph.deviceByIp.get(hop.to.ip)));
            cursor = entry.to;
        });
        var spread = spreadOf(instants);
        // F2's threshold, reported rather than applied to the hop states: see spreadOf.
        var coherent = spread === null ? null : spread <= agingSeconds;
        if (coherent === false) notes.push('capture-spread-exceeds-mac-aging');
        var evidence = macEvidenceSummary(hops);
        // G1, reported and not applied: a contradiction is a note beside the path, never a demotion of it
        // (see MAC_EVIDENCE). When the capture spans more than one aging interval the table rows on two
        // hops were not read at comparable times, which weakens the contradiction without excusing it.
        if (evidence.contradicted > 0) {
            notes.push('mac-evidence-contradicts-path');
            if (coherent === false) notes.push('mac-evidence-stale');
        }
        return {
            hops: hops, confidence: confidence, notes: notes,
            captureSpreadSeconds: spread, macCoherent: coherent, macEvidence: evidence,
        };
    });

    // Status comes from how many paths were FOUND, not from how many are reported: knowing a second path
    // exists is the finding, and reporting one of two as an answer is the mistake this guards against.
    if (enumerated === 1) {
        result.status = 'PATH';
        return result;
    }
    if (enumerated > 1) {
        // F10. Two surviving paths is the fault, not an invitation to choose one.
        result.status = 'AMBIGUOUS';
        return result;
    }

    var reachable = reachableFrom(adjacency, fromIp);
    result.reasons = reasonsAtFrontier(reachable.seen, pruned, graph.terminals, L2.groupSharedSegments(graph));
    var distance = hopDistances(graph, toIp);
    var best = null;
    reachable.seen.forEach(function (ip) {
        var d = distance.has(ip) ? distance.get(ip) : Infinity;
        if (best === null || d < best.distance || (d === best.distance && ip < best.ip)) best = { ip: ip, distance: d };
    });
    if (best) {
        var device = graph.deviceByIp.get(best.ip);
        result.lastReachedHop = {
            ip: best.ip,
            hostname: device ? device.Hostname : null,
            hopsFromTarget: best.distance === Infinity ? null : best.distance,
            hops: pathFrom(reachable.parent, fromIp, best.ip, graph.deviceByIp),
        };
    }
    if (!result.reasons.length) {
        // Nothing pruned on the frontier and still no path: the two ends are in different components of
        // the physical graph to begin with (F8).
        result.reasons.push({
            kind: 'disconnected', failureMode: 'F8',
            detail: toIp + ' is not reachable from ' + fromIp + ' over any LLDP adjacency in this snapshot',
            ends: [],
        });
    }
    return result;
}

// Section 6.4, as corrected: a candidate gateway is a device holding a logical unit whose CONFIGURED
// address and prefix contain the endpoint's address. Not an ARP entry - a device ARPs anything it
// originates traffic to, and revision 1's rule declared a switch the gateway for its own gateway.
// More than one candidate is AMBIGUOUS, never a pick.
//
// The VRRP half of G3 is reported beside the candidates rather than folded into them: a VIP MAC in the
// MAC table proves a virtual router exists and gives its VRID, and gives nothing at all about which
// candidate is master. "The gateway is one of N routers" is the honest answer and it beats a pick.
function gatewayCandidates(input, ip, options) {
    var opts = options || {};
    var devices = opts.devices || (input && input.deviceByIp ? Array.from(input.deviceByIp.values()) : asList(input));
    var address = String(ip === null || ip === undefined ? '' : ip).trim();
    var result = { ip: address, status: 'NOT_FOUND', candidates: [], vrrp: [], notes: [] };
    if (L2.ipToLong(address) === null) {
        result.notes.push('not-an-ipv4-address');
        return result;
    }
    var tag = opts.vlanTag === undefined || opts.vlanTag === null ? null : Number(opts.vlanTag);

    devices.forEach(function (device) {
        asList(device.LogicalUnits).forEach(function (unit) {
            if (String(unit.Family) !== 'inet') return;
            if (L2.cidrContains(unit.LocalAddress, address) !== true) return;
            result.candidates.push({
                deviceIp: String(device.DeviceIP), hostname: device.Hostname,
                unit: (unit.Parent === null || unit.Parent === undefined ? '?' : unit.Parent) + '.' + unit.Unit,
                address: unit.LocalAddress, admin: unit.Admin, link: unit.Link,
                scanStatus: device.ScanStatus,
            });
        });
        // Every VIP in the snapshot, whoever learned it: a backup router's VIP is learned on the master's
        // side of the fleet, so restricting the search to the candidates would usually find nothing.
        asList(device.MacTable).forEach(function (row) {
            var vrid = L2.vridOf(row.MacAddress);
            if (vrid === null) return;
            if (tag !== null && row.VlanTag !== undefined && row.VlanTag !== null && Number(row.VlanTag) !== tag) return;
            var mac = String(row.MacAddress).toUpperCase();
            var seen = result.vrrp.find(function (entry) { return entry.mac === mac; });
            if (!seen) {
                seen = { mac: mac, vrid: vrid, vlanName: row.VlanName === undefined ? null : row.VlanName, seenOn: [] };
                result.vrrp.push(seen);
            }
            var port = row.PhysicalPort ? String(row.PhysicalPort) : L2.stripUnit(row.Interface);
            if (!seen.seenOn.some(function (place) { return place.ip === String(device.DeviceIP) && place.port === port; })) {
                seen.seenOn.push({ ip: String(device.DeviceIP), port: port });
            }
        });
    });

    result.candidates.sort(function (x, y) {
        return x.deviceIp < y.deviceIp ? -1 : x.deviceIp > y.deviceIp ? 1 : (x.unit < y.unit ? -1 : 1);
    });
    result.vrrp.sort(function (x, y) { return x.mac < y.mac ? -1 : 1; });

    var devicesNamed = new Set(result.candidates.map(function (candidate) { return candidate.deviceIp; }));
    if (!result.candidates.length) {
        // The common case on an access-only crawl, and not a failure: no crawled device holds an L3
        // interface in the endpoint's subnet, so the gateway is simply not in the snapshot.
        result.notes.push('no-crawled-device-holds-a-prefix-containing-this-address');
    } else if (devicesNamed.size > 1) {
        result.status = 'AMBIGUOUS';
        result.notes.push('prefix-held-by-' + devicesNamed.size + '-devices');
    } else {
        result.status = 'FOUND';
    }
    if (result.vrrp.length) result.notes.push('vrrp-virtual-mac-present:' + result.vrrp.map(function (e) { return e.vrid; }).join(','));
    return result;
}

var L2Path = {
    computePath: computePath,
    gatewayCandidates: gatewayCandidates,
    assessEndpoint: assessEndpoint,
    macEvidenceAt: macEvidenceAt,
    MAC_EVIDENCE: MAC_EVIDENCE,
    bothEndsClaimSegment: bothEndsClaimSegment,
    assessEdge: assessEdge,
    scopeFor: scopeFor,
    carriesVlan: carriesVlan,
    enumerateSimplePaths: enumerateSimplePaths,
    CONFIDENCE_ORDER: CONFIDENCE_ORDER,
    NOT_FORWARDING: NOT_FORWARDING,
};

// Dual-mode export: node:test (CJS/ESM interop) vs. browser <script> (no `module`).
if (typeof module !== 'undefined' && module.exports) {
    module.exports = L2Path;
} else if (typeof window !== 'undefined') {
    window.L2Path = L2Path;
}
})();

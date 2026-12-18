// Section 3. The rule framework, and the L1 (link-layer) rules that are the best-supported layer.
//
// Four outcomes per subject, not two. A rule that cannot see its input reports NOT_EVALUATED and says
// which datum was missing; a rule whose condition held but whose suppressors excuse it reports
// SUPPRESSED and says which one. Both are recorded per subject and counted per rule, because "no
// findings" has to be separable from "no data", and the per-rule `missing` histogram is how a truncated
// fleet explains its own silence (section 2.4).
//
// Three shapes this file commits to, each because the alternative was tried in review and cannot work:
//
//   - Data dependencies are a guard FUNCTION, never a path string (section 3.2). Five interface fields
//     default to empty collections, so `InputErrors` exists and is `{}` on a device whose extensive
//     section never arrived - a path check passes with zero data, which is the false clean the guard
//     exists to prevent. A guard can also express a data-dependent KEY, which is what the counter and
//     statistics rules actually need.
//   - Every guard reads SectionsCaptured through FIELD_SECTION before it reads the field, so
//     "the section never arrived" and "the platform does not report this field" stay distinct strings.
//     A field list hard-coded per rule rots on every command added to the batch (section 2.4).
//   - One comparator layer, and a non-number reaching a numeric comparator is NOT_EVALUATED rather than
//     false. `5e9 > null` is true in JavaScript and $null means unmeasured (section 2.5), so the type
//     guard has to live in the comparator where no rule can forget it.
//
// No DOM, no window: this file also runs under Node in the test suite.

// One function scope, so this file's top-level helpers (asList, stripUnit, ...) stay private
// instead of becoming browser globals that same-named helpers in other scripts overwrite.
(function () {
var L2 = (typeof module !== 'undefined' && module.exports)
    ? require('./l2-graph.js')
    : (typeof window !== 'undefined' ? window.L2Graph : null);

// The L2 rules must agree with the path computer about what a converged link looks like, so the
// definition is imported rather than restated (section 6.3).
var L2Path = (typeof module !== 'undefined' && module.exports)
    ? require('./l2-path.js')
    : (typeof window !== 'undefined' ? window.L2Path : null);

// G-BASELINE's reset test and observation shape (diagnostics-spec 2.4). The counter rules compare two
// snapshots, and a delta taken across a reboot or a statistics clear is not a delta, so they read the
// one implementation port-last-used.js already has rather than a second one. In the browser this file
// loads before port-last-used.js, so the reference is resolved when an evaluation runs, not here.
var PortLastUsedModule = (typeof module !== 'undefined' && module.exports) ? require('./port-last-used.js') : null;
function portLastUsedLib() {
    if (PortLastUsedModule) return PortLastUsedModule;
    return (typeof window !== 'undefined' && window.PortLastUsed) ? window.PortLastUsed : null;
}

// Zone-aware reading of Junos wall-clock stamps ("2026-03-12 15:32:07 CET"); see junos-time.js.
var JunosTime = (typeof module !== 'undefined' && module.exports) ? require('./junos-time.js') : window.JunosTime;
function junosTimeMs(text) {
    return JunosTime.parseJunosTimestampMs(text);
}

var OUTCOME = { FIRED: 'FIRED', PASSED: 'PASSED', SUPPRESSED: 'SUPPRESSED', NOT_EVALUATED: 'NOT_EVALUATED' };

// G-NOSCAN (section 2.4). The device contributed nothing, so no rule may read its blank fields as
// health - and no two-ended rule may read the absence as "the far end is fine".
var NO_CONTRIBUTION = ['AuthFailed', 'Refused', 'NoRoute', 'DnsFailed', 'Timeout', 'Error', 'Aborted'];

// Which capture section supplies each field a rule reads. The worker's $DataDict keys, so a rule names
// the section a human would look for in the transcript. Parity with the fixture's own section-blanking
// table is asserted by the test suite: a field listed here that a dropped section does not actually take
// with it would make this guard decorative.
//
// R15's semantics, which this depends on: a section key lands in SectionsCaptured when its command
// produced any output at all (`Get-JunosCapturedSections`, keyed on non-whitespace content). A feature
// the chassis does not have therefore still records its section - the command's error text is output -
// and the fields stay null, which each rule's `only` reads as "no subject here". A command that prints
// NOTHING is the one case indistinguishable from truncation. Unverified against a non-PoE chassis; if
// one turns out to print nothing, the fix is worker-side (record the key on the command marker rather
// than on its content), not here.
var FIELD_SECTION = {
    // "show interfaces extensive", issued last and so lost first.
    Mtu: 'INTERFACES_EXT', SpeedConfigured: 'INTERFACES_EXT', SpeedNegotiated: 'INTERFACES_EXT',
    Duplex: 'INTERFACES_EXT', DuplexNegotiated: 'INTERFACES_EXT', AutoNegotiation: 'INTERFACES_EXT',
    NegotiationStatus: 'INTERFACES_EXT', MediaType: 'INTERFACES_EXT', MacAddress: 'INTERFACES_EXT',
    LinkLevelType: 'INTERFACES_EXT', CarrierTransitions: 'INTERFACES_EXT',
    InputBytes: 'INTERFACES_EXT', OutputBytes: 'INTERFACES_EXT',
    InputBps: 'INTERFACES_EXT', OutputBps: 'INTERFACES_EXT',
    InputErrors: 'INTERFACES_EXT', OutputErrors: 'INTERFACES_EXT',
    ActiveAlarms: 'INTERFACES_EXT', ActiveDefects: 'INTERFACES_EXT',
    StatisticsLastCleared: 'INTERFACES_EXT', InputPackets: 'INTERFACES_EXT', OutputPackets: 'INTERFACES_EXT',
    RemoteFault: 'INTERFACES_EXT', InterfaceFlags: 'INTERFACES_EXT', DeviceFlags: 'INTERFACES_EXT',
    // The detected remote-fault values ("Link partner: ... Remote fault: OK" and "Local resolution: ...
    // Remote fault: Link OK") and the resolved speed ("Local resolution: ... Local link Speed"), from
    // the autonegotiation stanzas of the same extensive block. Null on optics, aggregates and down ports.
    RemoteFaultPartner: 'INTERFACES_EXT', RemoteFaultLocal: 'INTERFACES_EXT', SpeedResolved: 'INTERFACES_EXT',
    BpduError: 'INTERFACES_EXT', LoopDetectPduError: 'INTERFACES_EXT',
    EthernetSwitchingError: 'INTERFACES_EXT', MacRewriteError: 'INTERFACES_EXT',
    MacStatistics: 'INTERFACES_EXT', PcsStatistics: 'INTERFACES_EXT', FecStatistics: 'INTERFACES_EXT',
    // C5. Parsed from the same extensive block as the fields above, not from the terse listing.
    LastFlappedSeconds: 'INTERFACES_EXT', LastFlappedState: 'INTERFACES_EXT',
    PoE: 'POE', PoeAdminStatus: 'POE', PoeOperStatus: 'POE', PoePairMode: 'POE',
    PoeMaxPower: 'POE', PoePriority: 'POE', PoePowerConsumption: 'POE', PoeClass: 'POE',
    Dot1x: 'DOT1X',
    Vlans: 'VLANS', StpDetail: 'STP', STP: 'STP', StpBridge: 'STP_BRIDGE',
    Bundle: 'INTERFACES_TERSE', BundleMembers: 'INTERFACES_TERSE',
    Admin: 'INTERFACES_TERSE', Link: 'INTERFACES_TERSE', Desc: 'INTERFACES_DESC',
    // Device-level.
    Neighbors: 'LLDP', MedNeighbors: 'LLDP', MacTable: 'MAC_TABLE', ArpEntries: 'ARP_TABLE',
    Uptime: 'UPTIME', Alarms: 'ALARMS', Configuration: 'CONFIG',
    // "show chassis environment": temperatures, fans and power supplies, one row each.
    Environment: 'ENVIRONMENT',
    // P1. The relative uptime, master and per member: what the boot age is read from, because the
    // absolute Uptime stamp carries a zone abbreviation Date.parse rejects outside a few US zones.
    UptimeSeconds: 'UPTIME', FpcUptimes: 'UPTIME',
    // R11. Status is only ever MEASURED by "show virtual-chassis": the worker's chassis-hardware fallback
    // writes "Prsnt" on a box it could not ask, which is an assumption and must not pass as a reading.
    StackMembers: 'VIRTUAL_CHASSIS',
    // Clients is the de-duplicated view of the MAC table, joined to ARP and dot1x: no table, no clients.
    Clients: 'MAC_TABLE', DefaultRoute: 'ROUTE', Gateway: 'ROUTE',
    // R1's units are parsed out of the terse listing, not the extensive block.
    LogicalUnits: 'INTERFACES_TERSE',
};

// Null entries are dropped, as the three sibling files' own asList does. All four are classic scripts
// sharing one global scope in the browser and this one loads last, so its definition is the one the
// others actually run with there - a difference no Node test can see, since each gets its own module.
function asList(value) {
    if (Array.isArray(value)) return value.filter(function (item) { return item !== null && item !== undefined; });
    if (value === null || value === undefined) return [];
    return [value];
}

function stripUnit(port) {
    return L2 ? L2.stripUnit(port) : String(port === null || port === undefined ? '' : port).replace(/\.\d+$/, '');
}

function lower(value) {
    return value === null || value === undefined ? '' : String(value).toLowerCase();
}

// ---------------------------------------------------------------------------------------------------
// Guard primitives (section 3.2)

function missingOn(sections, holder, prefix, field, sectionPrefix) {
    var section = FIELD_SECTION[field];
    if (section && sections.indexOf(section) === -1) return (sectionPrefix || '') + 'section:' + section;
    var value = holder ? holder[field] : undefined;
    if (value === null || value === undefined) return prefix + field;
    return null;
}

function needPort(ctx, field) { return missingOn(ctx.facts.sections, ctx.row, 'Interfaces[].', field); }
function needDevice(ctx, field) { return missingOn(ctx.facts.sections, ctx.device, 'Device.', field); }
// The far end of an edge, named as the far end: "far.section:VLANS" and "section:VLANS" send an operator
// to two different switches.
function needFarPort(ctx, field) {
    return missingOn(ctx.farFacts.sections, ctx.farRow, 'far.Interfaces[].', field, 'far.');
}
function needFarDevice(ctx, field) {
    return missingOn(ctx.farFacts.sections, ctx.farDevice, 'far.Device.', field, 'far.');
}

// A container that exists and is empty is the case a path string cannot express: `InputErrors` is `{}`
// both when the port reports no counters and when the section never arrived, and `StpDetail` is keyed by
// a scope string the switch chose. So the guard names the KEY it needs.
function needPortKey(ctx, field, key) {
    var gap = needPort(ctx, field);
    if (gap) return gap;
    if (!Object.prototype.hasOwnProperty.call(ctx.row[field], key)) return 'Interfaces[].' + field + '[' + key + ']';
    return null;
}

function hasSection(ctx, name) { return ctx.facts.sections.indexOf(name) !== -1; }

// Whether this port is a SUBJECT of a rule reading `field`. A field the section delivered and the port
// does not report is hardware absence - an optical port has no duplex, a non-PoE port no PoE row - and
// that is not a subject. While the section is missing the port stays a subject, so the guard reports the
// truncation rather than a subject filter hiding it: the difference is the section 3.2 guarantee.
function reports(ctx, field) {
    var section = FIELD_SECTION[field];
    if (section && !hasSection(ctx, section)) return true;
    var value = ctx.row ? ctx.row[field] : undefined;
    return value !== null && value !== undefined;
}

function firstGap() {
    for (var i = 0; i < arguments.length; i++) { if (arguments[i]) return arguments[i]; }
    return null;
}

// ---------------------------------------------------------------------------------------------------
// The one comparator layer

function numeric(fn) {
    return function (a, b) {
        if (typeof a !== 'number' || !isFinite(a)) return null;   // NOT_EVALUATED, never a pass
        return fn(a, b);
    };
}

var COMPARATORS = {
    gt: numeric(function (a, b) { return a > b; }),
    gte: numeric(function (a, b) { return a >= b; }),
    lt: numeric(function (a, b) { return a < b; }),
    lte: numeric(function (a, b) { return a <= b; }),
    eq: function (a, b) { return a === b; },
    ne: function (a, b) { return a !== b; },
    eqi: function (a, b) { return lower(a) === lower(b); },
    nei: function (a, b) { return lower(a) !== lower(b); },
    'in': function (a, b) { return asList(b).indexOf(a) !== -1; },
    notIn: function (a, b) { return asList(b).indexOf(a) === -1; },
    contains: function (a, b) { return lower(a).indexOf(lower(b)) !== -1; },
};

// ---------------------------------------------------------------------------------------------------
// LLDP 802.3 TLVs (R2). The far end's own view of the wire, without scanning it.

function orgInfo(neighbor, subtypePrefix) {
    var found = null;
    asList(neighbor && neighbor.OrgInfo).forEach(function (entry) {
        if (found !== null || !entry) return;
        if (String(entry.Subtype || '').indexOf(subtypePrefix) === 0) found = entry.Info;
    });
    return found === null || found === undefined ? null : String(found);
}

// Junos prints two facts in this TLV, not one: whether the far end SUPPORTS the field and whether it is
// ENABLED - "Autonegotiation [supported, enabled (0x3)]" or "[not supported, disabled (0x0)]".
//
// `not supported` is unmeasured, not off (section 2.5). Twenty-seven of the measured capture's 43 LLDP
// blocks advertise it, every one of them a switch on an optical port, where there is no autonegotiation
// to report - so reading it as "autonegotiation is disabled" would fire a mismatch on every fibre uplink
// in the estate. Only `supported, disabled` is evidence that somebody turned it off.
function advertisedAutoneg(info) {
    if (info === null) return null;
    var match = /\[\s*(not supported|supported)\s*,\s*(enabled|disabled)/i.exec(info);
    if (!match || /not supported/i.test(match[1])) return null;
    return /enabled/i.test(match[2]) ? 'Enabled' : 'Disabled';
}

// "Info: MTU Size (1514)". In the measured capture the local `MTU: 1514` and this TLV carry the same
// number on the same wire, which is what makes a bare equality comparison the right one (G5).
function advertisedFrameSize(info) {
    var match = info === null ? null : /(\d+)/.exec(info);
    return match ? parseInt(match[1], 10) : null;
}

// ---------------------------------------------------------------------------------------------------
// Per-device derived facts, computed once for every rule that needs them

// ---- Which VLANs and spanning-tree scopes a device USES, port by port (the two trunk-comparison rules).
//
// A distribution trunk routinely carries far more VLANs than the closet below it needs - `vlan members
// all`, or a long list - and under VSTP one instance per VLAN. Comparing the two ends' sets alone reads
// every pruned uplink in the estate as F11 (measured on a production fleet: nearly every access switch
// red). What separates the fault from the pruning is whether the end that lacks the VLAN has any use for
// it at all, so each device's use is indexed by port once here and the rules ask "anywhere but this
// link?".
//
// The default VLAN (tag 1) is different: on non-ELS platforms every unconfigured port is a member of
// it, so membership is not evidence of use. Only learned traffic in it counts.
var DEFAULT_VLAN_TAG = 1;

function addUse(map, key, port) {
    if (key === null || key === undefined || !port) return;
    if (!map.has(key)) map.set(key, new Set());
    map.get(key).add(port);
}

function vlanTagIndex(device) {
    var byName = new Map();
    asList(device.Vlans).forEach(function (vlan) {
        if (!vlan || vlan.Tag === null || vlan.Tag === undefined || vlan.Name === null || vlan.Name === undefined) return;
        byName.set(lower(vlan.Name), Number(vlan.Tag));
    });
    return byName;
}

function tagOfEntry(entry, byName) {
    if (entry && typeof entry === 'object') {
        if (entry.Tag !== null && entry.Tag !== undefined && isFinite(Number(entry.Tag))) return Number(entry.Tag);
        entry = entry.Name;
    }
    if (entry === null || entry === undefined) return null;
    return byName.has(lower(entry)) ? byName.get(lower(entry)) : null;
}

// Spanning-tree scope -> protocol. The interface view names the scope and not the protocol: VSTP prints
// "VLAN 110", MSTP "MSTI 1" (or "instance N" above zero), and the single RSTP instance "instance 0" -
// which under MSTP is the CIST, so the port's other keys and the bridge view decide what it is.
var MSTP_SCOPE_RE = /^(?:MSTI\s|CIST$|instance\s+[1-9])/i;

function bridgeProtocolFor(device, key) {
    var found = null;
    asList(device && device.StpBridge).forEach(function (stanza) {
        if (found || !stanza || !stanza.EnabledProtocol) return;
        var scope = String(stanza.Scope);
        if (scope === key || (key === 'instance 0' && /^CIST$/i.test(scope))) found = String(stanza.EnabledProtocol).toUpperCase();
    });
    return found;
}

// One key, read in the context of the other keys on the same port.
function protocolOfKey(key, keys, device) {
    if (/^VLAN\b/i.test(key)) return 'VSTP';
    if (MSTP_SCOPE_RE.test(key) || keys.some(function (k) { return MSTP_SCOPE_RE.test(k); })) return 'MSTP';
    return bridgeProtocolFor(device, key) || 'RSTP';
}

function scopeProtocols(keys, device) {
    var out = [];
    keys.forEach(function (key) {
        var protocol = protocolOfKey(key, keys, device);
        if (out.indexOf(protocol) === -1) out.push(protocol);
    });
    return out.sort();
}

// `macs` is macTableIndex's: the MAC table's traffic is indexed there, in the one pass over the table.
function vlanAndScopeUse(device, byName, macs) {
    var vlanMembers = new Map();   // tag -> ports configured in it
    var vlanTraffic = macs.vlanTraffic;   // tag -> ports something was learned on in it
    var scopePorts = new Map();    // scope key -> ports running it
    var protocols = [];
    asList(device.Interfaces).forEach(function (row) {
        if (!row || !row.Port) return;
        var port = String(row.Port);
        asList(row.Vlans).forEach(function (entry) { addUse(vlanMembers, tagOfEntry(entry, byName), port); });
        var keys = Object.keys(row.StpDetail || {});
        keys.forEach(function (key) { addUse(scopePorts, key, port); });
        scopeProtocols(keys, device).forEach(function (p) { if (protocols.indexOf(p) === -1) protocols.push(p); });
    });
    asList(device.Vlans).forEach(function (vlan) {
        if (!vlan || vlan.Tag === null || vlan.Tag === undefined) return;
        asList(vlan.Interfaces).forEach(function (member) {
            addUse(vlanMembers, Number(vlan.Tag), member && member.Port ? stripUnit(member.Port) : null);
        });
    });
    asList(device.Clients).forEach(function (client) {
        var tag = client.VLAN_Tag !== null && client.VLAN_Tag !== undefined && isFinite(Number(client.VLAN_Tag))
            ? Number(client.VLAN_Tag) : tagOfEntry(client.VLAN_Name, byName);
        addUse(vlanTraffic, tag, client.Port ? stripUnit(client.Port) : null);
    });
    return { vlanMembers: vlanMembers, vlanTraffic: vlanTraffic, scopePorts: scopePorts, stpProtocols: protocols.sort() };
}

function usedOutside(map, key, exclude) {
    var ports = map.get(key);
    if (!ports) return false;
    var hit = false;
    ports.forEach(function (port) { if (!exclude.has(port)) hit = true; });
    return hit;
}

// A MAC-table row that was LEARNED, not configured. ELS prints "D" in any combination ("DL", "DLR"),
// pre-ELS the word "Learned"; static, persistent and bypass entries say nothing about traffic. A row
// whose flags were not printed is kept: unmeasured is not the same as static.
function learnedEntry(row) {
    var flags = row ? row.Flags : null;
    if (flags === null || flags === undefined || flags === '') return true;
    return /D/.test(String(flags)) || /^learned$/i.test(String(flags)) || /^dynamic$/i.test(String(flags));
}

// Every per-row reading of the MAC table the rules make, in one pass: at fleet scale the table is most
// of the snapshot (750,000 rows at 350 devices), and each rule family walking it again was most of an
// evaluation. Ports are physical ("ge-0/0/1", not ".0"); MACs are upper-cased.
function macRowPort(row) {
    return row.PhysicalPort ? String(row.PhysicalPort) : stripUnit(row.Interface);
}

function macTableIndex(device, byName) {
    var macsByPort = new Map();        // port -> every MAC behind it
    var learnedByPort = new Map();     // port -> the MACs learned, not configured, there
    var vlanNamesByPort = new Map();   // port -> the VLAN names it learned in, first-seen order
    var vlanTraffic = new Map();       // tag -> the ports something was learned on in it
    var tagOfMac = new Map();          // MAC -> its VLAN tag, the last row's
    var tagOfName = new Map();
    asList(device.MacTable).forEach(function (row) {
        var port = macRowPort(row);
        var mac = String(row.MacAddress).toUpperCase();
        var tag;
        if (row.VlanTag !== null && row.VlanTag !== undefined && isFinite(Number(row.VlanTag))) {
            tag = Number(row.VlanTag);
        } else {
            if (!tagOfName.has(row.VlanName)) tagOfName.set(row.VlanName, tagOfEntry(row.VlanName, byName));
            tag = tagOfName.get(row.VlanName);
        }
        if (tag !== null) tagOfMac.set(mac, tag);
        if (!port) return;
        addUse(vlanTraffic, tag, port);
        var names = vlanNamesByPort.get(port);
        if (!names) { names = []; vlanNamesByPort.set(port, names); }
        var name = String(row.VlanName);
        if (names.indexOf(name) === -1) names.push(name);
        if (!macsByPort.has(port)) macsByPort.set(port, new Set());
        macsByPort.get(port).add(mac);
        if (!learnedEntry(row)) return;
        if (!learnedByPort.has(port)) learnedByPort.set(port, new Set());
        learnedByPort.get(port).add(mac);
    });
    return {
        macsByPort: macsByPort, learnedByPort: learnedByPort, vlanNamesByPort: vlanNamesByPort,
        vlanTraffic: vlanTraffic, tagOfMac: tagOfMac,
    };
}

// Seconds since boot, read from the relative uptime the worker records (P1). The absolute "System
// booted" stamp is only a fallback: it carries a zone abbreviation, which Date.parse cannot read for
// CET, CEST, AEST, BST, JST and most others, so it goes through junos-time.js's zone table.
function bootAgeOf(device, referenceMs) {
    var seconds = device ? device.UptimeSeconds : null;
    if (typeof seconds === 'number' && isFinite(seconds)) return seconds;
    var booted = junosTimeMs(device ? device.Uptime : null);
    if (booted === null) booted = NaN;
    var reference = Date.parse(device ? device.CaptureTimestamp : null);
    if (!isFinite(reference)) reference = referenceMs;
    return (isFinite(booted) && isFinite(reference)) ? (reference - booted) / 1000 : null;
}

function deviceFacts(device, referenceMs) {
    var sections = asList(device.SectionsCaptured).map(String);
    var rowsByPort = new Map();
    asList(device.Interfaces).forEach(function (row) { if (row && row.Port) rowsByPort.set(String(row.Port), row); });
    var medPorts = new Set(asList(device.MedNeighbors).map(function (entry) { return stripUnit(entry.LocalPort); }));
    var neighborsByPort = new Map();
    asList(device.Neighbors).forEach(function (neighbor) {
        var port = stripUnit(neighbor.LocalPort);
        if (!neighborsByPort.has(port)) neighborsByPort.set(port, []);
        neighborsByPort.get(port).push(neighbor);
    });
    var byName = vlanTagIndex(device);
    var macs = macTableIndex(device, byName);
    // Fifth-from-last in the batch, so a Partial node can lose it - G-BASELINE reports NOT_EVALUATED
    // rather than assuming a long uptime.
    var bootAgeSeconds = bootAgeOf(device, referenceMs);
    var captured = Date.parse(device.CaptureTimestamp);
    var use = vlanAndScopeUse(device, byName, macs);
    return {
        device: device, sections: sections, rowsByPort: rowsByPort, medPorts: medPorts,
        neighborsByPort: neighborsByPort, macsByPort: macs.macsByPort, learnedByPort: macs.learnedByPort,
        vlanNamesByPort: macs.vlanNamesByPort, tagOfMac: macs.tagOfMac,
        bootAgeSeconds: bootAgeSeconds,
        capturedMs: isFinite(captured) ? captured : referenceMs,
        // Filled by evaluate() when a previous snapshot is supplied and holds this device.
        history: null,
        memo: new Map(),
        vlanMembers: use.vlanMembers, vlanTraffic: use.vlanTraffic,
        scopePorts: use.scopePorts, stpProtocols: use.stpProtocols,
        contributes: NO_CONTRIBUTION.indexOf(String(device.ScanStatus)) === -1,
    };
}

// ---------------------------------------------------------------------------------------------------
// Fleet-level derived facts (section 3, the L2 and L3 rules)
//
// An L1 rule reads one port. Every rule below compares one device's datum against the rest of the
// snapshot - a MAC seen twice, an address claimed twice, a neighbour nobody scanned - so the join is
// built once per evaluation rather than per subject.

// Address containment and the VRRP virtual-MAC prefix live in l2-graph.js: section 6.4's gateway report
// tests the same prefixes against the same addresses, and one copy is the only way the rule and the
// report cannot drift apart.
var cidrContains = L2.cidrContains;
var vridOf = L2.vridOf;
var VRRP_MAC_PREFIX = L2.VRRP_MAC_PREFIX;

// MACs that are shared BY DESIGN and so are learned wherever the active member of a group is: VRRPv2
// (vridOf, from l2-graph.js), HSRPv1 and v2, VRRPv3 for IPv6, and Microsoft NLB in unicast and
// multicast mode. Two locations for one of these is a failover, not a duplicate.
var SHARED_MAC_PREFIXES = ['00:00:0C:07:AC', '00:00:0C:9F:F', '00:00:5E:00:02', '03:BF', '02:BF'];
function sharedByDesign(mac) {
    if (vridOf(mac) !== null) return true;
    return SHARED_MAC_PREFIXES.some(function (prefix) { return mac.indexOf(prefix) === 0; });
}

// A port with more MACs than this behind it is a bridge of some kind (an AP, a hypervisor, a desk
// switch): a client roaming off it, or a VM moving, is ordinary, so it is not a duplicate LOCATION.
var DUPLICATE_MAC_MAX_PORT_MACS = 8;

// Addresses no conflict between two hosts can be about. Junos numbers its internal interfaces (em, bme,
// jsrv) out of 128.0.0.0/2, but the /2 itself also covers 172.16.0.0/12 and a quarter of the public
// space, so the address test is the /16 the internal hosts actually sit in plus the interface name; a
// unit configured with the /2 itself (routed-unit-down) is matched on its prefix.
var INTERNAL_INTERFACE_RE = /^(?:bme|em\d|em$|jsrv|vcp|vme-internal|pfe|pfh|cbp|lsi|tap|dsc|gre|ipip|mtun|pime|pimd|lo0\.16)/i;
function internalOrLinkLocal(address, iface) {
    var text = String(address);
    if (/^169\.254\./.test(text) || /^128\.0\./.test(text)) return true;
    return iface !== null && iface !== undefined && INTERNAL_INTERFACE_RE.test(String(iface));
}

function normaliseScope(scope) {
    return /^CIST$/i.test(String(scope)) ? 'instance 0' : String(scope);
}

// The bridge MAC out of "32768.00:19:e2:50:9e:80". On Junos it is the chassis base MAC, which is also the
// LLDP chassis ID the device advertises - the one identity a neighbour entry and a device share.
function bridgeMacOf(device) {
    var found = null;
    asList(device && device.StpBridge).forEach(function (stanza) {
        if (found || !stanza || !stanza.BridgeId) return;
        var match = /((?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})/i.exec(String(stanza.BridgeId));
        if (match) found = match[1].replace(/-/g, ':').toUpperCase();
    });
    return found;
}

function shortHostname(name) {
    if (name === null || name === undefined || name === 'Unknown' || name === '') return null;
    return String(name).toLowerCase().split('.')[0];
}

// VLAN tag -> the IRB prefixes routing it, fleet-wide (client-outside-vlan-subnet, routed-unit-down).
// The VLAN -> l3-interface binding is Vlans[].L3Interface, which the worker reads from "show vlans
// extensive" ("Layer 3 interface: irb.N") or, where that did not print it, from the configuration's
// "set vlans X l3-interface irb.N". It is used when present, and is otherwise (a
// VLANS/CONFIG pair that did not carry it) inferred from the gateway's own tables: an ARP entry learned on irb.N names a MAC, and the
// same device's MAC table says which VLAN that MAC is in. The majority VLAN per unit wins.
function irbVlanMap(devices, factsByIp) {
    var unitTag = new Map();       // ip|irb.N -> tag
    var vlanPrefixes = new Map();  // tag -> [cidr]
    devices.forEach(function (device) {
        var ip = String(device.DeviceIP);
        var facts = factsByIp.get(ip);
        if (!facts || !facts.contributes) return;
        asList(device.Vlans).forEach(function (vlan) {
            var l3 = vlan && (vlan.L3Interface || vlan.Layer3Interface);
            if (l3 && vlan.Tag !== null && vlan.Tag !== undefined) unitTag.set(ip + '|' + String(l3), Number(vlan.Tag));
        });
        var tagOfMac = facts.tagOfMac;
        var votes = new Map();
        asList(device.ArpEntries).forEach(function (entry) {
            var iface = entry && entry.Interface ? String(entry.Interface) : '';
            if (!/^(?:irb|vlan)\.\d+$/i.test(iface)) return;
            var tag = tagOfMac.get(String(entry.MAC).toUpperCase());
            if (tag === undefined) return;
            var key = ip + '|' + iface.toLowerCase();
            if (!votes.has(key)) votes.set(key, new Map());
            votes.get(key).set(tag, (votes.get(key).get(tag) || 0) + 1);
        });
        votes.forEach(function (tally, key) {
            if (unitTag.has(key)) return;
            var best = null;
            tally.forEach(function (count, tag) { if (best === null || count > tally.get(best)) best = tag; });
            unitTag.set(key, best);
        });
        asList(device.LogicalUnits).forEach(function (unit) {
            if (!unit || lower(unit.Family) !== 'inet' || !unit.LocalAddress) return;
            if (!/^(?:irb|vlan)$/i.test(String(unit.Parent))) return;
            var tag = unitTag.get(ip + '|' + lower(unit.Parent) + '.' + unit.Unit);
            if (tag === undefined || tag === null) return;
            if (!vlanPrefixes.has(tag)) vlanPrefixes.set(tag, []);
            if (vlanPrefixes.get(tag).indexOf(String(unit.LocalAddress)) === -1) vlanPrefixes.get(tag).push(String(unit.LocalAddress));
        });
    });
    return { unitTag: unitTag, vlanPrefixes: vlanPrefixes };
}

// Spanning-tree domains (stp-multiple-roots). Per scope, the bridges that report a root for it, joined
// wherever both ends of a link run an instance of that scope - a link with spanning tree off on either
// port is a domain boundary, and two roots either side of it are two trees, not a fault. Within one
// domain every bridge has to name the same root; each root id beyond the majority's is one finding,
// anchored on the lowest address that names it.
function stpRootAnomalies(devices, factsByIp, graph) {
    var byAnchor = new Map();
    if (!graph) return byAnchor;
    var rootsByScope = new Map();  // scope -> Map ip -> rootId
    devices.forEach(function (device) {
        var ip = String(device.DeviceIP);
        var facts = factsByIp.get(ip);
        if (!facts || !facts.contributes || facts.sections.indexOf('STP_BRIDGE') === -1) return;
        asList(device.StpBridge).forEach(function (stanza) {
            if (!stanza || !stanza.RootId) return;
            var scope = normaliseScope(stanza.Scope);
            if (!rootsByScope.has(scope)) rootsByScope.set(scope, new Map());
            rootsByScope.get(scope).set(ip, String(stanza.RootId));
        });
    });
    rootsByScope.forEach(function (roots, scope) {
        var parent = new Map();
        var find = function (x) { while (parent.get(x) !== x) { parent.set(x, parent.get(parent.get(x))); x = parent.get(x); } return x; };
        roots.forEach(function (_, ip) { parent.set(ip, ip); });
        asList(graph.edges).forEach(function (edge) {
            var a = edge.a;
            var b = edge.b;
            if (!roots.has(a.ip) || !roots.has(b.ip)) return;
            var runs = function (end) {
                var row = factsByIp.get(end.ip).rowsByPort.get(String(end.port));
                var keys = Object.keys((row && row.StpDetail) || {}).map(normaliseScope);
                return keys.indexOf(scope) !== -1;
            };
            if (!runs(a) || !runs(b)) return;
            var x = find(a.ip);
            var y = find(b.ip);
            if (x !== y) parent.set(x, y);
        });
        var components = new Map();
        roots.forEach(function (_, ip) {
            var c = find(ip);
            if (!components.has(c)) components.set(c, []);
            components.get(c).push(ip);
        });
        components.forEach(function (members) {
            if (members.length < 2) return;
            var byRoot = new Map();
            members.sort().forEach(function (ip) {
                var root = roots.get(ip);
                if (!byRoot.has(root)) byRoot.set(root, []);
                byRoot.get(root).push(ip);
            });
            if (byRoot.size < 2) return;
            var ranked = Array.from(byRoot.keys()).sort(function (x, y) {
                return byRoot.get(y).length - byRoot.get(x).length || (x < y ? -1 : 1);
            });
            var summary = ranked.map(function (root) { return { rootId: root, bridges: byRoot.get(root).length }; });
            ranked.slice(1).forEach(function (root) {
                var named = byRoot.get(root);
                var anchor = named[0];
                if (!byAnchor.has(anchor)) byAnchor.set(anchor, []);
                byAnchor.get(anchor).push({
                    scope: scope, rootId: root, majorityRootId: ranked[0], bridges: named.slice(0, 20),
                    bridgeCount: named.length, domainSize: members.length, roots: summary,
                });
            });
        });
    });
    return byAnchor;
}

function fleetFacts(devices, factsByIp, graph, allowedScopes) {
    // MAC -> the places it was learned that are LOCATIONS rather than sightings in passing. A MAC on an
    // uplink is the same frame seen a second time (R3, F4), so counting those would report every client
    // in the fleet as duplicated.
    var macLocations = new Map();
    var macsByLocation = new Map();
    // IP -> the MACs claiming it, across every ARP table in the snapshot (C2's order-independence made
    // visible: two claims are an ambiguity to report, never a winner to pick).
    var ipClaims = new Map();
    var deviceIps = new Set();
    var hostnames = new Map();
    var bridgeMacs = new Map();
    devices.forEach(function (device) {
        var ip = String(device.DeviceIP);
        deviceIps.add(ip);
        var facts = factsByIp.get(ip);
        if (!facts.contributes) return;
        var name = shortHostname(device.Hostname);
        if (name) hostnames.set(name, ip);
        var bridgeMac = bridgeMacOf(device);
        if (bridgeMac) bridgeMacs.set(bridgeMac, ip);
        var transit = graph && graph.transitPorts ? (graph.transitPorts.get(ip) || new Set()) : new Set();
        asList(device.MacTable).forEach(function (row) {
            var port = row.PhysicalPort ? String(row.PhysicalPort) : stripUnit(row.Interface);
            if (!port || (L2 && L2.isInterconnect(port)) || transit.has(port)) return;
            var mac = String(row.MacAddress).toUpperCase();
            if (vridOf(mac) !== null) return;   // a VIP is learned wherever the master is, by design
            if (!macLocations.has(mac)) macLocations.set(mac, []);
            macLocations.get(mac).push({
                ip: ip, port: port, vlan: row.VlanName,
                tag: row.VlanTag === undefined ? null : row.VlanTag, learned: learnedEntry(row),
            });
            // The same join read the other way round. Without it every port subject would walk the whole
            // fleet's MAC map, which the measured switch alone fills with a thousand entries.
            var key = ip + '|' + port;
            if (!macsByLocation.has(key)) macsByLocation.set(key, []);
            macsByLocation.get(key).push(mac);
        });
        asList(device.ArpEntries).forEach(function (entry) {
            var address = String(entry.IP);
            if (!address || address === 'Unknown') return;
            if (internalOrLinkLocal(address, entry.Interface)) return;
            if (!ipClaims.has(address)) ipClaims.set(address, []);
            ipClaims.get(address).push({ ip: ip, mac: String(entry.MAC).toUpperCase(), iface: entry.Interface || null });
        });
    });
    // Terminals and shared segments, keyed the way a port-scope rule asks for them.
    var terminalsByPort = new Map();
    var segmentEnds = new Set();
    if (graph) {
        asList(graph.terminals).forEach(function (terminal) {
            var key = terminal.ip + '|' + terminal.port;
            if (!terminalsByPort.has(key)) terminalsByPort.set(key, []);
            terminalsByPort.get(key).push(terminal);
        });
        (L2 ? L2.groupSharedSegments(graph) : []).forEach(function (segment) {
            segment.ends.forEach(function (end) { segmentEnds.add(end.ip + '|' + end.port); });
        });
    }
    return {
        macLocations: macLocations, macsByLocation: macsByLocation, ipClaims: ipClaims,
        terminalsByPort: terminalsByPort, segmentEnds: segmentEnds,
        allowedScopes: asList(allowedScopes).map(String),
        deviceIps: deviceIps, hostnames: hostnames, bridgeMacs: bridgeMacs,
        transitPorts: graph && graph.transitPorts ? graph.transitPorts : new Map(),
        irb: irbVlanMap(devices, factsByIp),
        stpRoots: stpRootAnomalies(devices, factsByIp, graph),
        // Filled by evaluate() once the subjects exist.
        edgeEndsByIp: new Map(),
        hasHistory: false,
        options: {},
    };
}

function terminalsAt(ctx, kind) {
    var list = ctx.fleet.terminalsByPort.get(ctx.ip + '|' + ctx.port) || [];
    return list.filter(function (terminal) { return terminal.kind === kind; });
}

// Every scope key both ends of this edge report, so a comparison never reads one end's instance against
// nothing (section 6.3: an end with no instance is NO_STP_INSTANCE, not disagreement).
function sharedScopes(ctx) {
    var mine = (ctx.near.stp && ctx.near.stp.scopes) || {};
    var theirs = (ctx.far.stp && ctx.far.stp.scopes) || {};
    return Object.keys(mine).filter(function (key) {
        return Object.prototype.hasOwnProperty.call(theirs, key);
    }).sort();
}

function vlanTagsOf(end) {
    var tags = [];
    asList(end && end.vlans && end.vlans.members).forEach(function (member) {
        if (member.Tag === null || member.Tag === undefined) return;
        if (tags.indexOf(Number(member.Tag)) === -1) tags.push(Number(member.Tag));
    });
    return tags.sort(function (x, y) { return x - y; });
}

// ---------------------------------------------------------------------------------------------------
// Suppressors (section 3.3)
//
// A suppressor can itself be unevaluable, and a finding records that rather than silently standing or
// silently vanishing: "not suppressed" and "could not tell whether it is suppressed" are different
// facts, and the second one is what a Partial node produces.

var RECENT_BOOT_SECONDS = 3600;

var SUPPRESSORS = {
    'faces-med-endpoint': {
        why: 'the port faces an LLDP-MED endpoint, which negotiates on its own terms',
        guard: function (ctx) { return needDevice(ctx, 'MedNeighbors'); },
        test: function (ctx) { return ctx.facts.medPorts.has(ctx.port); },
    },
    'link-not-up': {
        why: 'the port is not in service, so the value is history rather than a symptom',
        guard: function (ctx) { return needPort(ctx, 'Link'); },
        test: function (ctx) { return lower(ctx.row.Link) !== 'up'; },
    },
    // Flap times and traffic-silence only. NOT on the error counters: right after a reboot a non-zero
    // counter is the freshest evidence there is, and the delta rules already end the epoch at a boot.
    'recently-rebooted': {
        why: 'the device (or this port\'s virtual-chassis member) booted within the hour, so flap times start from there',
        guard: function (ctx) {
            if (!hasSection(ctx, 'UPTIME')) return 'section:UPTIME';
            return portBootAgeSeconds(ctx) === null ? 'Device.UptimeSeconds' : null;
        },
        test: function (ctx) { return portBootAgeSeconds(ctx) < RECENT_BOOT_SECONDS; },
    },
    // A duplicate MAC seen in one crawl and not the one before is most often a host that moved while the
    // crawl was running (the captures are minutes apart and MAC aging is five). Only evaluable when a
    // previous snapshot was supplied; without one the finding stands and says so.
    'not-persistent': {
        why: 'the same MAC was not learned at both places in the previous snapshot, so a host that moved during the crawl is the likelier story',
        guard: function (ctx) { return ctx.fleet.hasHistory ? null : 'option:previous'; },
        test: function (ctx) { return !duplicatedMacs(ctx).some(function (entry) { return entry.persisted; }); },
    },
};

// Per port where the port names its virtual-chassis member: a non-master member reboots its own ports
// without moving the master's uptime (P1), which the device-level figure cannot see.
function portBootAgeSeconds(ctx) {
    var lib = portLastUsedLib();
    if (lib && ctx.port && hasSection(ctx, 'UPTIME')) {
        var seconds = lib.uptimeForPort(ctx.device, ctx.port);
        if (seconds !== null) return seconds;
    }
    return ctx.facts.bootAgeSeconds;
}

function applySuppressors(rule, ctx) {
    var by = [];
    var evaluated = [];
    var unevaluated = [];
    asList(rule.suppressors).forEach(function (name) {
        var suppressor = SUPPRESSORS[name];
        if (!suppressor) throw new Error('unknown suppressor ' + name + ' on rule ' + rule.id);
        if (suppressor.guard(ctx)) { unevaluated.push(name); return; }
        evaluated.push(name);
        if (suppressor.test(ctx)) by.push(name);
    });
    return { by: by, evaluated: evaluated, unevaluated: unevaluated };
}

// ---------------------------------------------------------------------------------------------------
// The L1 rule table
//
// Derived from section 4.1's *Unlocks* column (the fields Phase 1 retained specifically so these could
// exist), section 3.4's three traps, and G5. There was no rule catalogue in the repo to copy from - the
// six-way audit behind Appendix A's counts is not in the tree - so this table IS the catalogue, and
// Appendix A's "14 supported today" is superseded by the count here.
//
// Excluded deliberately: every rule needing a counter DELTA between two snapshots (Appendix A's "+6"),
// which section 3.1 holds back until G-BASELINE's reset detection exists.
//
// Two traps encoded rather than described (section 3.4):
//   - No rule reads output `Drops`. It is the RED mechanism, and the healthiest access port in the
//     measured capture carries 14,635 of them against zero errors in both directions.
//   - Every duplex rule is gated on `Link = up` by `only`, not by a suppressor: all 25 link-down ports
//     in the capture print Half-duplex, so a down port is not a subject of the rule at all.

var live = function (ctx) { return lower(ctx.row.Link) === 'up'; };
// A port with no PoE hardware reports null for every PoE field once the POE section HAS arrived, and
// that is not a subject of a PoE rule. While the section is missing it stays a subject, so the guard -
// not this predicate - is what reports the truncation.
var poeCapable = function (ctx) { return reports(ctx, 'PoeOperStatus'); };
// The same shape for the dot1x rules: no supplicant row means nothing to judge, but only once the section
// has arrived. An empty Dot1x[] on a node that lost DOT1X is truncation.
var dot1xConfigured = function (ctx) { return !hasSection(ctx, 'DOT1X') || asList(ctx.row.Dot1x).length > 0; };
var neighborsHere = function (ctx) { return asList(ctx.facts.neighborsByPort.get(ctx.port)); };

// The capabilities an LLDP neighbour has ENABLED ("Enabled : Bridge Router"), stored by the worker as
// Neighbors[].Capabilities (an array of names). Null on a neighbour that printed no Enabled line, and
// then the fallback below applies.
function neighborCapabilities(neighbor) {
    var caps = neighbor ? neighbor.Capabilities : null;
    if (caps === null || caps === undefined) return null;
    var list = [];
    asList(caps).forEach(function (entry) {
        String(entry).split(/[,\s]+/).forEach(function (token) { if (token) list.push(token); });
    });
    return list;
}

// A neighbour that is a switch or a router, rather than any LLDP speaker with a management address:
// servers, printers, BMS controllers and UPS cards all advertise one, and treating their ports as
// switch links is what made the negotiation and MTU rules fire on every closet's odd device. With the
// capability list stored, Bridge or Router decides. Without it the fallback is conservative: the far end
// is a device this snapshot scanned, or describes itself as Junos.
function isSwitchNeighbor(ctx, neighbor) {
    var caps = neighborCapabilities(neighbor);
    if (caps !== null) return caps.some(function (cap) { return /^(?:bridge|router)$/i.test(cap); });
    if (ctx.fleet && ctx.fleet.deviceIps && ctx.fleet.deviceIps.has(String(neighbor.ManagementIP))) return true;
    return /\bjunos\b|juniper networks/i.test(String(neighbor.Description || ''));
}

var switchNeighbor = function (ctx) {
    var found = null;
    neighborsHere(ctx).forEach(function (neighbor) {
        if (found) return;
        if (neighbor.Reachable === false) return;              // R5: a bridge nobody can scan
        if (ctx.facts.medPorts.has(ctx.port)) return;           // an endpoint, not a wire between switches
        if (!isSwitchNeighbor(ctx, neighbor)) return;
        found = neighbor;
    });
    return found;
};

// A port that carries the network rather than one user's device: a switch neighbour on it, an
// aggregate or a member of one, or a port the graph already knows is transit. A laptop undocking is
// a flap on a host port and is ordinary; the same flap on one of these moves every user behind it.
function infrastructurePort(ctx) {
    if (!ctx.row) return false;
    if (asList(ctx.row.BundleMembers).length > 0 || ctx.row.Bundle) return true;
    if (switchNeighbor(ctx)) return true;
    var transit = ctx.fleet && ctx.fleet.transitPorts ? ctx.fleet.transitPorts.get(ctx.ip) : null;
    return !!(transit && transit.has(ctx.port));
}

// The far end of the wire a port-scope LLDP rule reads, when that far end is a device in this
// snapshot: what lets a link-property rule report once per link rather than once per end.
function farEndOf(ctx, neighbor) {
    if (!neighbor || !ctx.fleet || !ctx.fleet.deviceIps.has(String(neighbor.ManagementIP))) return null;
    var farFacts = ctx.fleet.factsByIp ? ctx.fleet.factsByIp.get(String(neighbor.ManagementIP)) : null;
    if (!farFacts) return null;
    var port = stripUnit(neighbor.RemotePort);
    var row = farFacts.rowsByPort.get(port) || null;
    return row ? { ip: String(neighbor.ManagementIP), port: port, row: row, facts: farFacts } : null;
}

function linkAnchor(ctx) {
    var far = farEndOf(ctx, switchNeighbor(ctx));
    if (!far) return { ip: ctx.ip, port: ctx.port };
    var here = ctx.ip + '|' + ctx.port;
    var there = far.ip + '|' + far.port;
    return here <= there ? { ip: ctx.ip, port: ctx.port } : { ip: far.ip, port: far.port };
}

// Ethernet MTUs that describe the same 1500-byte payload: Junos counts the 14-byte header (1514), other
// vendors advertise the frame with FCS (1518) or with a tag as well (1522), and some the payload alone.
var STANDARD_MTUS = [1500, 1514, 1518, 1522];
function mtuClass(value) {
    if (typeof value !== 'number' || !isFinite(value)) return null;
    return STANDARD_MTUS.indexOf(value) !== -1 ? 1500 : value;
}

function adminUp(ctx) {
    if (!hasSection(ctx, 'INTERFACES_TERSE')) return true;
    var admin = ctx.row ? ctx.row.Admin : null;
    return admin === null || admin === undefined || lower(admin) === 'up';
}

// Per device and port, shared by every rule and scope that asks the same question of the same port.
function memoOf(ctx, key, compute) {
    var slot = ctx.facts.memo.get(ctx.port);
    if (!slot) { slot = new Map(); ctx.facts.memo.set(ctx.port, slot); }
    if (!slot.has(key)) slot.set(key, compute());
    return slot.get(key);
}

// ---- Counter deltas (G-BASELINE). A cumulative counter is history since the last boot or clear: a
// cable reseated a year ago stays non-zero for good, so the value alone is info. What makes it an error
// is GROWTH since the previous snapshot inside one counter epoch - no reboot (per FPC), no statistics
// clear, no counter that went backwards between the two readings.
function priorFor(ctx) {
    return memoOf(ctx, 'prior', function () {
        var history = ctx.facts.history;
        var lib = portLastUsedLib();
        if (!history || !lib) return { status: 'no-previous', reason: null, row: null };
        var prevRow = history.rowsByPort.get(ctx.port);
        if (!prevRow) return { status: 'port-absent-before', reason: null, row: null };
        if (!(history.capturedMs < ctx.facts.capturedMs)) return { status: 'no-previous', reason: null, row: null };
        var before = lib.observationFor(history.device, prevRow, history.capturedMs, history.sections);
        var after = lib.observationFor(ctx.device, ctx.row, ctx.facts.capturedMs, ctx.facts.sections);
        var split = lib.splitOnResets([before, after]);
        if (split.boundaries.length) return { status: 'reset', reason: split.boundaries[0].reason, row: prevRow };
        return { status: 'comparable', reason: null, row: prevRow };
    });
}

function counterReading(ctx, key, counters) {
    return memoOf(ctx, 'counter:' + key, function () {
        var prior = priorFor(ctx);
        var current = {};
        var previous = null;
        var delta = null;
        var increased = [];
        counters.forEach(function (counter) {
            var value = counter.read(ctx.row);
            current[counter.name] = typeof value === 'number' && isFinite(value) ? value : null;
        });
        if (prior.row) {
            previous = {};
            delta = {};
            counters.forEach(function (counter) {
                var value = counter.read(prior.row);
                previous[counter.name] = typeof value === 'number' && isFinite(value) ? value : null;
                var now = current[counter.name];
                var then = previous[counter.name];
                delta[counter.name] = now !== null && then !== null ? now - then : null;
                if (prior.status === 'comparable' && delta[counter.name] !== null && delta[counter.name] > 0) increased.push(counter.name);
            });
        }
        var basis;
        if (increased.length) basis = 'increased';
        else if (prior.status === 'comparable') {
            basis = Object.keys(delta).some(function (name) { return delta[name] !== null; }) ? 'unchanged' : 'previous-unmeasured';
        } else if (prior.status === 'reset') basis = 'reset:' + prior.reason;
        else basis = prior.status;
        return {
            current: current, previous: previous, delta: prior.status === 'comparable' ? delta : null,
            increased: increased, basis: basis,
        };
    });
}

function cell(table, label, column) {
    var entry = table && Object.prototype.hasOwnProperty.call(table, label) ? table[label] : null;
    return entry && typeof entry === 'object' ? entry[column] : null;
}

// One error-counter rule: fires on a non-zero cumulative value, and its severity says whether that value
// GREW since the previous snapshot (error) or is only known to be non-zero (info).
function counterRule(spec) {
    var counters = spec.counters;
    var primary = counters[0];
    var rule = {
        id: spec.id, layer: 'L1', severity: 'error', scope: 'port', title: spec.title, hint: spec.hint,
        only: spec.only, guard: spec.guard, datum: spec.datum,
        when: function (ctx) {
            var reading = counterReading(ctx, spec.id, counters);
            if (reading.current[primary.name] === null) return null;
            return counters.some(function (counter) {
                var value = reading.current[counter.name];
                return value !== null && value > 0;
            });
        },
        severityOf: function (ctx) { return counterReading(ctx, spec.id, counters).basis === 'increased' ? 'error' : 'info'; },
        evidence: function (ctx) {
            var reading = counterReading(ctx, spec.id, counters);
            var evidence = {
                value: reading.current[primary.name], counters: reading.current,
                previous: reading.previous, delta: reading.delta, increased: reading.increased,
                basis: reading.basis, statisticsLastCleared: ctx.row.StatisticsLastCleared === undefined ? null : ctx.row.StatisticsLastCleared,
            };
            if (spec.extraEvidence) spec.extraEvidence(ctx, evidence);
            return evidence;
        },
        suppressors: ['link-not-up'],
    };
    return rule;
}

var INPUT_ERROR_COUNTERS = [
    { name: 'errors', read: function (row) { return (row.InputErrors || {}).Errors; } },
    // Junos EX counts one bad frame in all three places, so the three are read by one rule.
    { name: 'framing', read: function (row) { return (row.InputErrors || {})['Framing errors']; } },
    { name: 'crcAlign', read: function (row) { return cell(row.MacStatistics, 'CRC/Align errors', 'Receive'); } },
];
var OUTPUT_ERROR_COUNTERS = [
    { name: 'errors', read: function (row) { return (row.OutputErrors || {}).Errors; } },
];
var FEC_COUNTERS = [
    { name: 'uncorrected', read: function (row) { return cell(row.FecStatistics, 'FEC Uncorrected Errors', 'Errors'); } },
];
function pcsCounters(row) {
    var labels = Object.keys((row && row.PcsStatistics) || {}).sort();
    return labels.map(function (label) {
        return { name: label, read: function (r) { return cell(r.PcsStatistics, label, 'Seconds'); } };
    });
}

// ---------------------------------------------------------------------------------------------------
// Readers for the L2 and L3 rules. Each one answers a question the rule states, so the rule table stays
// a table (section 3.1) and the joins stay in one place.

var NOT_CONVERGED_STATES = ['LRN', 'LST'];

function stpScopes(row) { return (row && row.StpDetail) || {}; }

function hasStpRow(ctx) {
    return !hasSection(ctx, 'STP') || Object.keys(stpScopes(ctx.row)).length > 0;
}

function unconvergedScopes(ctx) {
    var scopes = stpScopes(ctx.row);
    return Object.keys(scopes).filter(function (key) {
        return NOT_CONVERGED_STATES.indexOf(String(scopes[key].State).toUpperCase()) !== -1;
    }).map(function (key) { return { scope: key, state: scopes[key].State }; });
}

function learnedHere(ctx) {
    return ctx.fleet.macsByLocation.get(ctx.ip + '|' + ctx.port) || [];
}

// A place a MAC can be said to LIVE: not an LLDP-MED endpoint's port (an AP's clients roam between APs on
// different switches all day) and not a port with a crowd behind it.
function hostLocation(fleet, ip, port) {
    var facts = fleet.factsByIp ? fleet.factsByIp.get(ip) : null;
    if (facts && facts.medPorts.has(port)) return false;
    return (fleet.macsByLocation.get(ip + '|' + port) || []).length <= DUPLICATE_MAC_MAX_PORT_MACS;
}

function sameVlan(a, b) {
    var x = a.tag === null || a.tag === undefined ? null : Number(a.tag);
    var y = b.tag === null || b.tag === undefined ? null : Number(b.tag);
    if (x !== null && y !== null && isFinite(x) && isFinite(y)) return x === y;
    return lower(a.vlan) === lower(b.vlan);
}

// The earlier MAC table is indexed only for a device that has a duplicate to ask about: most have none.
function learnedBefore(facts, mac, port) {
    var history = facts && facts.history;
    if (!history) return false;
    if (!history.learnedByPort) history.learnedByPort = macTableIndex(history.device, vlanTagIndex(history.device)).learnedByPort;
    var learned = history.learnedByPort.get(port);
    return !!(learned && learned.has(mac));
}

function duplicatedMacs(ctx) {
    return memoOf(ctx, 'dupmac', function () {
        var out = [];
        learnedHere(ctx).forEach(function (mac) {
            if (sharedByDesign(mac)) return;
            if (out.some(function (entry) { return entry.mac === mac; })) return;
            var places = ctx.fleet.macLocations.get(mac) || [];
            var mine = places.filter(function (place) { return place.ip === ctx.ip && place.port === ctx.port && place.learned; });
            if (!mine.length) return;
            var elsewhere = places.filter(function (place) {
                return place.ip !== ctx.ip && place.learned && hostLocation(ctx.fleet, place.ip, place.port)
                    && mine.some(function (here) { return sameVlan(here, place); });
            });
            if (!elsewhere.length) return;
            var persisted = learnedBefore(ctx.facts, mac, ctx.port) && elsewhere.some(function (place) {
                return learnedBefore(ctx.fleet.factsByIp.get(place.ip), mac, place.port);
            });
            out.push({ mac: mac, elsewhere: elsewhere, persisted: persisted });
        });
        return out.sort(function (x, y) { return x.mac < y.mac ? -1 : 1; });
    });
}

// One finding per duplicated MAC pair, not one per end: anchored on the lowest of the locations.
function duplicateMacAnchor(ctx) {
    var first = duplicatedMacs(ctx)[0];
    var best = { ip: ctx.ip, port: ctx.port };
    if (!first) return best;
    first.elsewhere.forEach(function (place) {
        if ((place.ip + '|' + place.port) < (best.ip + '|' + best.port)) best = { ip: place.ip, port: place.port };
    });
    return best;
}

function portVlanNames(ctx) {
    return asList(ctx.row && ctx.row.Vlans).map(function (entry) {
        return entry && typeof entry === 'object' ? String(entry.Name) : String(entry);
    });
}

function strayVlans(ctx) {
    var carried = portVlanNames(ctx);
    return (ctx.facts.vlanNamesByPort.get(ctx.port) || []).filter(function (name) {
        return name && name !== 'undefined' && carried.indexOf(name) === -1;
    });
}

// The mirror of stpComparable, and for the same reason: an end carrying NO tag while its peer carries
// several is the worst shape F11 takes, not a reason to stop looking.
function vlansComparable(ctx) {
    if (!(ctx.near.vlans && ctx.near.vlans.captured) || !(ctx.far.vlans && ctx.far.vlans.captured)) return true;
    return vlanTagsOf(ctx.far).length > 0;
}

function vlansOnlyFar(ctx) {
    var here = vlanTagsOf(ctx.near);
    return vlanTagsOf(ctx.far).filter(function (tag) { return here.indexOf(tag) === -1; });
}

// The ports that ARE this link at one end: the edge port and, on an aggregate, its members - a member's
// own rows and MACs are the link, not "somewhere else on the device".
function linkPorts(end) {
    var ports = new Set([String(end.port)]);
    asList(end.members).forEach(function (member) { if (member && member.port) ports.add(String(member.port)); });
    return ports;
}

// Whether a device has a use for a VLAN anywhere but this link: a member port, or traffic learned in
// it. The default VLAN's membership is every unconfigured port on some platforms, so for it only
// traffic counts.
function vlanUsedElsewhere(facts, end, tag) {
    var exclude = linkPorts(end);
    if (usedOutside(facts.vlanTraffic, tag, exclude)) return true;
    return tag !== DEFAULT_VLAN_TAG && usedOutside(facts.vlanMembers, tag, exclude);
}

// The far-only VLANs, split three ways. Only a VLAN BOTH devices use away from this link is F11: frames
// in it exist on both sides and cannot cross. One the near device has no use for is pruning, and one
// the far device trunks here and uses nowhere else is over-trunking - neither strands anything.
function vlanSplit(ctx) {
    var split = { missingHere: [], unusedHere: [], unusedFar: [] };
    vlansOnlyFar(ctx).forEach(function (tag) {
        if (!vlanUsedElsewhere(ctx.facts, ctx.near, tag)) split.unusedHere.push(tag);
        else if (!vlanUsedElsewhere(ctx.farFacts, ctx.far, tag)) split.unusedFar.push(tag);
        else split.missingHere.push(tag);
    });
    return split;
}

function vlanEvidence(ctx) {
    var split = vlanSplit(ctx);
    return {
        missingHere: split.missingHere, unusedHere: split.unusedHere, unusedFar: split.unusedFar,
        here: vlanTagsOf(ctx.near), far: vlanTagsOf(ctx.far), farIp: ctx.far.ip, farPort: ctx.far.port,
    };
}

// A trunk comparison is about a link that carries frames. A port the terse listing reports down has no
// forwarding membership to compare - a dark trunk prints no members at all on some releases, which read
// as "every VLAN missing" - and the link-state rules already report it. Unknown Link stays a subject.
function bothEndsUp(ctx) {
    var down = function (facts, row) {
        if (!row || facts.sections.indexOf('INTERFACES_TERSE') === -1) return false;
        var link = row.Link;
        return link !== null && link !== undefined && lower(link) !== 'up';
    };
    return !down(ctx.facts, ctx.nearRow) && !down(ctx.farFacts, ctx.farRow);
}

// ---- Native VLAN (G5). "show vlans extensive" annotates each member tagged/untagged with its port
// mode, and the one thing that combination states is the native VLAN: the untagged member of a trunk.

function vlanMembersOf(end) { return ((end && end.vlans) || {}).members || []; }

// Not "is a trunk" but "is not KNOWN to be an access port": a capture that ran the brief form reports
// Mode as null on every member, and that end has to stay a subject so the guard can report the gap
// rather than a subject filter turning an unmeasured fleet into a silent one (section 2.5).
function trunkish(end) {
    var members = vlanMembersOf(end);
    return members.length > 0 && !members.every(function (m) { return lower(m.Mode) === 'access'; });
}

function nativeVlanComparable(ctx) { return trunkish(ctx.near) && trunkish(ctx.far); }

// The gap the brief form leaves. Named per end, like the section guards, because the two ends are two
// switches and only one of them may have run the upgraded command.
function taggingGap(end, prefix) {
    var members = vlanMembersOf(end);
    var measured = members.some(function (m) { return m.Tagged === true || m.Tagged === false; });
    return measured ? null : (prefix || '') + 'Interfaces[].Vlans[].Tagged';
}

// The untagged tag on a trunk. Two untagged members are not a native VLAN, they are a second question,
// so the ambiguity returns null and the guard above has already proved the field was measured.
function nativeVlanOf(end) {
    var untagged = vlanMembersOf(end).filter(function (m) { return m.Tagged === false; });
    return untagged.length === 1 ? untagged[0].Tag : null;
}

function untaggedCount(end) {
    return vlanMembersOf(end).filter(function (m) { return m.Tagged === false; }).length;
}

// Two shapes: the ends name different native VLANs (error - untagged frames cross into another
// broadcast domain), or one end has a native VLAN and the other none (warning - untagged frames from
// that end are dropped at the other, or land in whatever it does with untagged traffic).
function nativeVlanMismatch(ctx) {
    var here = nativeVlanOf(ctx.near);
    var there = nativeVlanOf(ctx.far);
    if (here !== null && there !== null) return here === there ? null : { here: here, far: there, oneEnded: false };
    if (here !== null && untaggedCount(ctx.far) === 0) return { here: here, far: null, oneEnded: true };
    if (there !== null && untaggedCount(ctx.near) === 0) return { here: null, far: there, oneEnded: true };
    return null;
}

// ---- Topology-change churn (G4). "show spanning-tree bridge" carries a change count and a time since
// the last one, per scope. The COUNT is deliberately not read: with no previous snapshot to subtract it
// from, a large count is an old switch, not a fault - that comparison belongs behind G-BASELINE.
var RECENT_TOPOLOGY_CHANGE_SECONDS = 600;

function bridgeStanzas(ctx) { return asList(ctx.device && ctx.device.StpBridge); }

function recentTopologyChanges(ctx) {
    return bridgeStanzas(ctx).filter(function (stanza) {
        var seconds = stanza.TimeSinceLastChangeSeconds;
        return typeof seconds === 'number' && isFinite(seconds) && seconds < RECENT_TOPOLOGY_CHANGE_SECONDS;
    }).map(function (stanza) {
        return {
            scope: stanza.Scope, seconds: stanza.TimeSinceLastChangeSeconds,
            changes: stanza.TopologyChangeCount, ports: portsInScope(ctx, stanza.Scope),
        };
    });
}

// With a previous snapshot the COUNT becomes usable: changes per hour between the two readings, inside
// one boot. A change in the last ten minutes is ordinary on a campus where every user plug-in on a
// non-edge port sends one; a sustained rate is churn worth a warning.
var TOPOLOGY_CHANGE_RATE_WARN_PER_HOUR = 20;

function topologyChangeRates(ctx) {
    return memoOf(ctx, 'tcrate', function () {
        var history = ctx.facts.history;
        if (!history) return [];
        var hours = (ctx.facts.capturedMs - history.capturedMs) / 3600000;
        var now = ctx.device.UptimeSeconds;
        var then = history.device.UptimeSeconds;
        if (!(hours > 0) || typeof now !== 'number' || typeof then !== 'number' || now + 120 < then) return [];
        var before = new Map();
        asList(history.device.StpBridge).forEach(function (stanza) {
            if (stanza && typeof stanza.TopologyChangeCount === 'number') before.set(normaliseScope(stanza.Scope), stanza.TopologyChangeCount);
        });
        var out = [];
        bridgeStanzas(ctx).forEach(function (stanza) {
            var count = stanza.TopologyChangeCount;
            var prior = before.get(normaliseScope(stanza.Scope));
            if (typeof count !== 'number' || prior === undefined || count < prior) return;
            out.push({ scope: stanza.Scope, changes: count - prior, hours: Math.round(hours * 10) / 10, perHour: Math.round((count - prior) / hours * 10) / 10 });
        });
        return out;
    });
}

function churningScopes(ctx) {
    return topologyChangeRates(ctx).filter(function (rate) { return rate.perHour > TOPOLOGY_CHANGE_RATE_WARN_PER_HOUR; });
}

// The bridge view names the scope and nothing else; the per-port view names the ports. Joined on the
// scope string the parser normalises, so a finding says which ports reconverged rather than only which
// VLAN did.
function portsInScope(ctx, scope) {
    var ports = [];
    asList(ctx.device.Interfaces).forEach(function (row) {
        var scopes = stpScopes(row);
        if (Object.prototype.hasOwnProperty.call(scopes, scope)) ports.push(row.Port);
    });
    return ports.sort();
}

// ---- dot1x fallback VLAN (section 4.3). A supplicant that authenticated INTO the guest VLAN is on the
// network, so nothing else in the snapshot looks wrong - and it is not on the network it was meant to be.
function dot1xRows(ctx) { return asList(ctx.row && ctx.row.Dot1x); }

function authenticatedRows(ctx) {
    return dot1xRows(ctx).filter(function (entry) { return lower(entry.State) === 'authenticated'; });
}

function fallbackVlanClients(ctx) {
    return authenticatedRows(ctx).filter(function (entry) {
        return entry.GuestVlan && entry.AuthenticatedVlan
            && lower(entry.GuestVlan) === lower(entry.AuthenticatedVlan);
    }).map(function (entry) {
        return { mac: entry.MacAddress, user: entry.User, vlan: entry.AuthenticatedVlan };
    });
}

// A subject whenever the FAR end runs an instance: an end with none is the drift, not a reason to stop
// looking. Sections missing at either end leave it a subject too, so the guard is what answers.
function stpComparable(ctx) {
    if (!(ctx.near.stp && ctx.near.stp.captured) || !(ctx.far.stp && ctx.far.stp.captured)) return true;
    return Object.keys((ctx.far.stp || {}).scopes || {}).length > 0;
}

function scopesOnlyFar(ctx) {
    var here = Object.keys((ctx.near.stp || {}).scopes || {});
    return Object.keys((ctx.far.stp || {}).scopes || {}).filter(function (key) { return here.indexOf(key) === -1; });
}

function scopeKeysOf(end) { return Object.keys((end.stp || {}).scopes || {}).sort(); }

// The protocols one END of a link runs, read off its own scope keys. A port with no instance on a device
// that runs none anywhere is "none" - a switch with spanning tree off, which is a protocol difference -
// while a port with no instance on a device that runs one elsewhere is [] (STP is off on that port only,
// which is the drift rule's case).
function endProtocols(end, facts, device) {
    var keys = scopeKeysOf(end);
    if (keys.length) return scopeProtocols(keys, device);
    if (!(end.stp && end.stp.captured)) return [];
    var bridges = asList(device && device.StpBridge).length;
    return facts.stpProtocols.length || bridges ? [] : ['none'];
}

function protocolDifference(ctx) {
    var here = endProtocols(ctx.near, ctx.facts, ctx.device);
    var there = endProtocols(ctx.far, ctx.farFacts, ctx.farDevice);
    if (!here.length || !there.length || here.join(',') === there.join(',')) return null;
    return { here: here, far: there };
}

function bridgeProtocolsOf(device) {
    var out = [];
    asList(device && device.StpBridge).forEach(function (stanza) {
        var p = stanza && stanza.EnabledProtocol ? String(stanza.EnabledProtocol) : null;
        if (p && out.indexOf(p) === -1) out.push(p);
    });
    return out.sort();
}

// A subject when both ends report spanning tree (or either cannot say, so the guard answers).
function stpBothReport(ctx) {
    if (!(ctx.near.stp && ctx.near.stp.captured) || !(ctx.far.stp && ctx.far.stp.captured)) return true;
    return endProtocols(ctx.near, ctx.facts, ctx.device).length > 0
        && endProtocols(ctx.far, ctx.farFacts, ctx.farDevice).length > 0;
}

// Whether a device uses a scope anywhere but this link: another port runs it, or - for a VSTP "VLAN N"
// scope - the device uses VLAN N, so the instance belongs here even if no other port carries it yet.
function scopeUsedElsewhere(facts, end, key) {
    if (usedOutside(facts.scopePorts, key, linkPorts(end))) return true;
    var vlan = /^VLAN\s+(\d+)$/i.exec(key);
    return !!vlan && vlanUsedElsewhere(facts, end, Number(vlan[1]));
}

// The far-only scopes, split the way the VLANs are. A scope of a protocol the near device does not run
// at all is the protocol rule's finding, not a list of "missing" instances; one the near device has no
// use for is pruning; one the far device runs only here is over-provisioning. What is left is drift.
function scopeSplit(ctx) {
    var split = { missingHere: [], unusedHere: [], unusedFar: [], otherProtocol: [] };
    var nearRuns = ctx.facts.stpProtocols;
    var farKeys = scopeKeysOf(ctx.far);
    scopesOnlyFar(ctx).sort().forEach(function (key) {
        var protocol = protocolOfKey(key, farKeys, ctx.farDevice);
        if (nearRuns.indexOf(protocol) === -1) split.otherProtocol.push(key);
        else if (!scopeUsedElsewhere(ctx.facts, ctx.near, key)) split.unusedHere.push(key);
        else if (!scopeUsedElsewhere(ctx.farFacts, ctx.far, key)) split.unusedFar.push(key);
        else split.missingHere.push(key);
    });
    return split;
}

function conflictingScopes(ctx) {
    var mine = (ctx.near.stp || {}).scopes || {};
    var theirs = (ctx.far.stp || {}).scopes || {};
    return sharedScopes(ctx).filter(function (key) {
        return L2Path && L2Path.bothEndsClaimSegment(
            { role: mine[key].Role }, { role: theirs[key].Role });
    }).map(function (key) { return { scope: key, role: mine[key].Role }; });
}

// One finding per edge, and the same one whichever end the engine reached first.
function lowestEnd(ctx) {
    var here = ctx.near.ip + '|' + ctx.near.port;
    var there = ctx.far.ip + '|' + ctx.far.port;
    return here <= there ? { ip: ctx.near.ip, port: ctx.near.port } : { ip: ctx.far.ip, port: ctx.far.port };
}

// Each contested address is reported ONCE, on the lowest-addressed device that holds a claim to it,
// rather than on every device whose ARP table carries one. Two claims in ONE table are a conflict that
// device saw itself; two claims on two devices were captured minutes apart, and a DHCP re-lease or a
// reused private range in another VRF reads the same, so that is a warning.
function contestedAddresses(ctx) {
    return memoOf(ctx, 'dupip', function () {
        var contested = [];
        asList(ctx.device.ArpEntries).forEach(function (entry) {
            var address = String(entry.IP);
            var claims = ctx.fleet.ipClaims.get(address) || [];
            var macs = [];
            claims.forEach(function (claim) { if (macs.indexOf(claim.mac) === -1) macs.push(claim.mac); });
            if (macs.length < 2) return;
            if (contested.some(function (row) { return row.ip === address; })) return;
            var claimers = [];
            claims.forEach(function (claim) { if (claimers.indexOf(claim.ip) === -1) claimers.push(claim.ip); });
            claimers.sort();
            if (claimers[0] !== ctx.ip) return;
            var sameDevice = claimers.some(function (ip) {
                var mine = [];
                claims.forEach(function (claim) { if (claim.ip === ip && mine.indexOf(claim.mac) === -1) mine.push(claim.mac); });
                return mine.length > 1;
            });
            contested.push({ ip: address, macs: macs.sort(), claimedBy: claimers, sameDevice: sameDevice });
        });
        return contested;
    });
}

function nextHopOf(ctx) {
    var hop = (ctx.device.DefaultRoute || {}).NextHop;
    return hop === null || hop === undefined || hop === 'Unknown' ? null : String(hop);
}

function inetUnits(ctx) {
    return asList(ctx.device.LogicalUnits).filter(function (unit) {
        return unit && lower(unit.Family) === 'inet' && unit.LocalAddress;
    });
}

function inetPrefixes(ctx) {
    return inetUnits(ctx).map(function (unit) { return String(unit.LocalAddress); });
}

// Management and chassis-internal units: an unplugged me0/em0/vme is the common case, and bme/jsrv and
// the 128.0.0.0/2 internal addressing are the chassis talking to itself.
var NON_SERVICE_PARENT_RE = /^(?:me|em|vme|fxp|bme|jsrv|pfe|pfh|lsi|dsc|cbp)\d*$/i;
function serviceUnit(unit) {
    if (NON_SERVICE_PARENT_RE.test(String(unit.Parent))) return false;
    var address = String(unit.LocalAddress || '');
    if (/^128\.\d+\.\d+\.\d+\/2$/.test(address) || /^128\.0\./.test(address)) return false;
    return true;
}

// The VLAN an irb/vlan unit routes, and how many of that VLAN's member ports on this device are up. An
// irb goes down exactly when its VLAN has no live member here, which is design (a VLAN routed on a
// switch that serves nobody in it), so only an irb whose VLAN DOES have live members is an error.
function irbVlanTag(ctx, unit) {
    var key = ctx.ip + '|' + lower(unit.Parent) + '.' + unit.Unit;
    if (ctx.fleet.irb.unitTag.has(key)) return ctx.fleet.irb.unitTag.get(key);
    var number = Number(unit.Unit);
    // The near-universal convention, irb.N routing VLAN tag N, and only where the device has that tag.
    return asList(ctx.device.Vlans).some(function (vlan) { return vlan && Number(vlan.Tag) === number; }) ? number : null;
}

function downUnits(ctx) {
    return memoOf(ctx, 'downunits', function () {
        return inetUnits(ctx).filter(function (unit) {
            return serviceUnit(unit) && lower(unit.Admin) === 'up' && lower(unit.Link) === 'down';
        }).map(function (unit) {
            var out = { parent: unit.Parent, unit: unit.Unit, address: unit.LocalAddress, vlanTag: null, liveMembers: null, severity: 'error' };
            if (/^(?:irb|vlan)$/i.test(String(unit.Parent))) {
                var tag = irbVlanTag(ctx, unit);
                out.vlanTag = tag;
                if (tag !== null) {
                    var ports = ctx.facts.vlanMembers.get(tag) || new Set();
                    var live = 0;
                    ports.forEach(function (port) {
                        var row = ctx.facts.rowsByPort.get(port);
                        if (row && lower(row.Link) === 'up') live += 1;
                    });
                    out.liveMembers = live;
                }
                out.severity = out.liveMembers ? 'error' : 'info';
            }
            return out;
        });
    });
}

function clientsHere(ctx) {
    return asList(ctx.device.Clients).filter(function (client) {
        return stripUnit(client.Port) === ctx.port;
    });
}

function addressedClientsHere(ctx) {
    return clientsHere(ctx).filter(function (client) {
        var address = String(client.IP);
        return address && address !== 'Unknown' && !internalOrLinkLocal(address, null);
    });
}

function clientVlanTag(ctx, client) {
    if (client.VLAN_Tag !== null && client.VLAN_Tag !== undefined && isFinite(Number(client.VLAN_Tag))) return Number(client.VLAN_Tag);
    return tagOfEntry(client.VLAN_Name, vlanTagIndex(ctx.device));
}

// A client whose address is in none of the prefixes routing its VLAN: a static address from another
// subnet, or a VLAN leak that put the host in a broadcast domain it was not addressed for. Only VLANs
// some IRB in the snapshot is known to route are judged.
function offSubnetClients(ctx) {
    return memoOf(ctx, 'offsubnet', function () {
        var judged = 0;
        var off = [];
        addressedClientsHere(ctx).forEach(function (client) {
            var tag = clientVlanTag(ctx, client);
            var prefixes = tag === null ? null : ctx.fleet.irb.vlanPrefixes.get(tag);
            if (!prefixes || !prefixes.length) return;
            judged += 1;
            if (prefixes.some(function (cidr) { return cidrContains(cidr, String(client.IP)) === true; })) return;
            off.push({ ip: client.IP, mac: client.MAC, vlanTag: tag, vlanPrefixes: prefixes.slice().sort() });
        });
        return { judged: judged, off: off };
    });
}

// ---- LLDP identity. A switch that advertises a management address other than the one it was crawled
// on (me0, an out-of-band network, another irb) lands on the far side as an unscanned neighbour and its
// link as one-sided. Its hostname or chassis MAC still matches, and that match is the whole diagnosis.
function identityMatches(entry, device) {
    if (!entry || !device) return false;
    var name = shortHostname(device.Hostname);
    var mac = bridgeMacOf(device);
    if (mac && entry.MacAddress && String(entry.MacAddress).toUpperCase() === mac) return true;
    return !!(name && shortHostname(entry.Hostname) === name);
}

function entriesOnEnd(facts, end) {
    var out = [];
    linkPorts(end).forEach(function (port) { out = out.concat(asList(facts.neighborsByPort.get(port))); });
    return out;
}

// Either end holding an LLDP entry for the other under an address the other was not crawled on.
function seenUnderOtherAddress(ctx) {
    var check = function (facts, end, other) {
        return entriesOnEnd(facts, end).filter(function (entry) {
            return String(entry.ManagementIP) !== String(other.DeviceIP) && identityMatches(entry, other);
        }).map(function (entry) { return { seenOn: end.ip + '|' + end.port, advertised: entry.ManagementIP, hostname: entry.Hostname }; });
    };
    return check(ctx.facts, ctx.near, ctx.farDevice).concat(check(ctx.farFacts, ctx.far, ctx.device));
}

// The scanned device an unscanned neighbour actually is, by hostname or chassis MAC, if any.
function scannedAs(ctx, terminal) {
    var byMac = terminal.mac ? ctx.fleet.bridgeMacs.get(String(terminal.mac).toUpperCase()) : null;
    if (byMac) return byMac;
    var name = shortHostname(terminal.farHostname);
    return name && ctx.fleet.hostnames.has(name) ? ctx.fleet.hostnames.get(name) : null;
}

function terminalNeighbor(ctx, terminal) {
    var found = null;
    asList(ctx.facts.neighborsByPort.get(stripUnit(terminal.memberPort || terminal.port))).forEach(function (entry) {
        if (!found && String(entry.ManagementIP) === String(terminal.farIp)) found = entry;
    });
    return found;
}

function unscannedNeighbours(ctx) {
    return memoOf(ctx, 'unscanned', function () {
        return terminalsAt(ctx, 'unscanned').filter(function (terminal) {
            var caps = neighborCapabilities(terminalNeighbor(ctx, terminal));
            return caps === null || caps.some(function (cap) { return /^(?:bridge|router)$/i.test(cap); });
        });
    });
}

// ---- dot1x. Held is the quiet period after ANY failed attempt (a wrong password, an unknown BYOD
// device), so one port in it is ordinary. Most of a switch's active ports failing at once is the
// pattern a RADIUS server that cannot be reached produces, and that is the fault.
var DOT1X_FAILING_STATES = ['held', 'connecting', 'failed', 'authenticating', 'aborting'];
var DOT1X_IDLE_STATES = ['initialize', 'disconnected', 'auto'];
var DOT1X_OUTAGE_MIN_PORTS = 5;
var DOT1X_OUTAGE_RATIO = 0.5;

function dot1xPortStates(ctx) {
    return memoOf(ctx, 'dot1xstates', function () {
        var active = [];
        var failing = [];
        asList(ctx.device.Interfaces).forEach(function (row) {
            var entries = asList(row && row.Dot1x);
            if (!entries.length) return;
            var live = entries.filter(function (e) { return e.MacAddress || DOT1X_IDLE_STATES.indexOf(lower(e.State)) === -1; });
            if (!live.length) return;
            active.push(row.Port);
            var authenticated = live.some(function (e) { return lower(e.State) === 'authenticated'; });
            if (!authenticated && live.some(function (e) { return DOT1X_FAILING_STATES.indexOf(lower(e.State)) !== -1; })) failing.push(row.Port);
        });
        return { active: active, failing: failing };
    });
}

function dot1xOutage(ctx) {
    var states = dot1xPortStates(ctx);
    var min = ctx.fleet.options.dot1xOutageMinPorts || DOT1X_OUTAGE_MIN_PORTS;
    return states.failing.length >= min && states.failing.length > DOT1X_OUTAGE_RATIO * states.active.length;
}

// MACs LEARNED on a dot1x port that is a host port: not an uplink or trunk (with "authenticator
// interface all" a trunk can carry an Initialize row and hundreds of transit MACs), not an LLDP-MED
// phone or AP, and not static or persistent entries, which a bypass list or a sticky MAC puts there.
function unauthenticatedHostPort(ctx) {
    if (ctx.facts.medPorts.has(ctx.port)) return false;
    if (neighborsHere(ctx).length > 0) return false;
    if (asList(ctx.row.BundleMembers).length > 0 || ctx.row.Bundle) return false;
    var transit = ctx.fleet.transitPorts ? ctx.fleet.transitPorts.get(ctx.ip) : null;
    return !(transit && transit.has(ctx.port));
}

// ---- The edge-level VLAN comparison, collapsed per device: with "vlan members all" nearly every
// distribution-to-access trunk carries VLANs the closet never uses, so one finding per link was a list
// as long as the closet count. The device lacking the VLANs is the one named, as the per-link rule did.
function unusedVlanLinks(ctx) {
    return memoOf(ctx, 'unusedvlans', function () {
        return asList(ctx.fleet.edgeEndsByIp.get(ctx.ip)).filter(function (end) {
            if (!end.farFacts.contributes) return false;
            if (end.facts.sections.indexOf('VLANS') === -1 || end.farFacts.sections.indexOf('VLANS') === -1) return false;
            return vlansComparable(end) && bothEndsUp(end);
        }).map(function (end) {
            var evidence = vlanEvidence(end);
            evidence.port = end.near.port;
            return evidence;
        }).filter(function (link) { return link.unusedHere.length + link.unusedFar.length > 0; })
            .sort(function (x, y) { return x.port < y.port ? -1 : 1; });
    });
}

// ---- The fields R7 and R10 retained that the rules above do not read (Appendix A).

// A statistics table the section delivered and the port does not print is hardware absence: PCS and FEC
// exist on optics only. While the section is missing the port stays a subject, as `reports` has it.
function reportsTable(ctx, field) {
    if (!hasSection(ctx, FIELD_SECTION[field])) return true;
    return Object.keys((ctx.row && ctx.row[field]) || {}).length > 0;
}

// "1000 Mbps", "1000mbps", "10Gbps", "10 Gbps". "Auto" and "Unspecified" are not rates, and neither is
// a bare number: null, so the numeric comparator reports NOT_EVALUATED rather than guessing a unit.
function speedMbps(text) {
    var match = /^\s*(\d+(?:\.\d+)?)\s*([kmg])(?:b(?:ps|it\/s)?)?\s*$/i.exec(text === null || text === undefined ? '' : String(text));
    if (!match) return null;
    var scale = { k: 0.001, m: 1, g: 1000 }[match[2].toLowerCase()];
    return parseFloat(match[1]) * scale;
}

// "15.4W", "3.2 W", and the bare "15.4" some releases print: the parser's own pattern is [\d.]+W?, so a
// value with no unit is a value, not an unmeasured field.
function watts(text) {
    if (typeof text === 'number') return isFinite(text) ? text : null;
    var value = text === null || text === undefined ? '' : String(text);
    var match = /(\d+(?:\.\d+)?)\s*W\b/i.exec(value) || /^\s*(\d+(?:\.\d+)?)\s*$/.exec(value);
    return match ? parseFloat(match[1]) : null;
}

function flagTokens(text) {
    return String(text === null || text === undefined ? '' : text).split(/[\s,]+/)
        .filter(function (token) { return token && lower(token) !== 'none'; });
}

// A defect is the raw condition and an alarm is the defect once it has been held and reported, so the
// two lines normally agree. What this returns is the remainder: defects the alarm line does not carry.
function unalarmedDefects(ctx) {
    var alarms = flagTokens(ctx.row.ActiveAlarms).map(lower);
    return flagTokens(ctx.row.ActiveDefects).filter(function (token) { return alarms.indexOf(lower(token)) === -1; });
}

// Juniper documents two device flags for a looped port: Loop-Detected (the port heard its own frames)
// and Loopback (a loopback is configured on it). Either one means frames are not reaching a far end.
var LOOP_FLAGS = ['loop-detected', 'loopback'];
function loopFlags(ctx) {
    return flagTokens(ctx.row.DeviceFlags).filter(function (token) { return LOOP_FLAGS.indexOf(lower(token)) !== -1; });
}

// The largest value in a one-column statistics table, or null when no row carries a number.
function worstStatistic(table, column) {
    var worst = null;
    Object.keys(table || {}).forEach(function (label) {
        var value = (table[label] || {})[column];
        if (typeof value === 'number' && isFinite(value) && (worst === null || value > worst)) worst = value;
    });
    return worst;
}

function poeOn(ctx) {
    return !hasSection(ctx, 'POE') || lower(ctx.row.PoeOperStatus) === 'on';
}

// Both ends of an edge report the field, or one of them cannot say - in which case it stays a subject
// and the guard names which end is blind.
function bothEndsReport(ctx, field) {
    if (!ctx.facts.contributes || !ctx.farFacts.contributes) return true;
    var section = FIELD_SECTION[field];
    var blind = section && (ctx.facts.sections.indexOf(section) === -1 || ctx.farFacts.sections.indexOf(section) === -1);
    if (blind) return true;
    var here = ctx.nearRow ? ctx.nearRow[field] : null;
    var there = ctx.farRow ? ctx.farRow[field] : null;
    return here !== null && here !== undefined && there !== null && there !== undefined;
}

function needBothEnds(ctx, field) {
    return firstGap(
        missingOn(ctx.facts.sections, ctx.nearRow, 'Interfaces[].', field),
        missingOn(ctx.farFacts.sections, ctx.farRow, 'far.Interfaces[].', field, 'far.'));
}

function endsEvidence(ctx, field, name) {
    var near = { ip: ctx.near.ip, port: ctx.near.port };
    var far = { ip: ctx.far.ip, port: ctx.far.port };
    near[name] = ctx.nearRow[field];
    far[name] = ctx.farRow[field];
    return { near: near, far: far, confirmation: ctx.edge.confirmation };
}

// ---- Chassis alarms. Severity is the alarm's own Class, not one value for both. A short ignore list
// covers standing alarms a healthy EX/QFX fleet carries by design: an uncabled management port, an empty
// power-supply slot on a single-feed design, licence and "not supported" notices. A Major alarm that has
// stood for over a week is a known condition rather than news, and is reported one step lower.
var BENIGN_ALARMS = [
    /management ethernet.*(?:link )?down/i,
    /\bPEM \d+ (?:removed|not present|absent)/i,
    /power supply \d+ (?:removed|not present|absent)/i,
    /licen[cs]e/i,
    /not supported/i,
];
var STANDING_ALARM_DAYS = 7;

function alarmTimeMs(text) {
    var ms = junosTimeMs(text);
    if (ms !== null) return ms;
    // A zone the table does not know (or IST, which is ambiguous): read the wall clock as UTC, which is
    // close enough for "older than a week".
    var m = /(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/.exec(String(text || ''));
    return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) : null;
}

function classifiedAlarms(ctx) {
    return memoOf(ctx, 'alarms', function () {
        return asList(ctx.device.Alarms).map(function (alarm) {
            var description = alarm && typeof alarm === 'object' ? alarm.Description : alarm;
            var cls = alarm && typeof alarm === 'object' ? lower(alarm.Class) : '';
            var benign = BENIGN_ALARMS.some(function (re) { return re.test(String(description || '')); });
            var severity = cls === 'major' ? 'error' : cls === 'minor' ? 'warning' : 'warning';
            var at = alarm && typeof alarm === 'object' ? alarmTimeMs(alarm.Time) : null;
            var ageDays = at === null || !isFinite(ctx.facts.capturedMs) ? null : (ctx.facts.capturedMs - at) / 86400000;
            var standing = ageDays !== null && ageDays > STANDING_ALARM_DAYS;
            if (standing) severity = severity === 'error' ? 'warning' : 'info';
            return {
                time: alarm && alarm.Time !== undefined ? alarm.Time : null, 'class': alarm && alarm.Class !== undefined ? alarm.Class : null,
                description: description === undefined ? null : description, benign: benign,
                ageDays: ageDays === null ? null : Math.round(ageDays * 10) / 10, severity: severity,
            };
        });
    });
}

var SEVERITY_RANK = { info: 0, warning: 1, error: 2 };
function worstSeverity(list, fallback) {
    var worst = null;
    list.forEach(function (sev) { if (worst === null || SEVERITY_RANK[sev] > SEVERITY_RANK[worst]) worst = sev; });
    return worst || fallback;
}

// ---- Chassis scope (R11). A stack member the switch lists and does not have.
function stackMembers(ctx) { return asList(ctx.device.StackMembers); }

function absentMembers(ctx) {
    return stackMembers(ctx).filter(function (member) { return lower(member.Status) !== 'prsnt'; })
        .map(function (member) { return { fpc: member.FPC, status: member.Status, role: member.Role, serial: member.Serial }; });
}

// ---- Chassis environment ("show chassis environment", Device.Environment). What a row means - the
// sensor kinds, the approximate thresholds, the power-supply slots per model - is environment.js's, so
// the rules, the drawer table and the map overlay read it one way.
var EnvironmentModule = (typeof module !== 'undefined' && module.exports) ? require('./environment.js') : null;
function environmentLib() {
    return EnvironmentModule || (typeof window !== 'undefined' ? window.PsnmEnvironment : null);
}
function envThresholds(ctx) {
    return (ctx.fleet.options && ctx.fleet.options.environment) || environmentLib().DEFAULT_THRESHOLDS;
}
function envRows(ctx) { return asList(ctx.device.Environment); }
function envOfClass(ctx, cls) { return envRows(ctx).filter(function (row) { return row && row.Class === cls; }); }
// A rule reading the environment has no subject when the switch reports nothing of that class (a
// fanless EX2300-C has no fans) - but only once the section arrived, or truncation would hide itself.
function envSubject(ctx, cls) {
    return !hasSection(ctx, 'ENVIRONMENT') || envRows(ctx).length === 0 || envOfClass(ctx, cls).length > 0;
}
// The section arrived, was not refused, and held rows: otherwise NOT_EVALUATED, with which of the three.
function envGap(ctx) {
    var gap = needDevice(ctx, 'Environment');
    if (gap) return gap;
    var errors = ctx.device.SectionErrors;
    if (errors && typeof errors === 'object' && errors.ENVIRONMENT) return 'Device.Environment.Refused';
    if (!envRows(ctx).length) return 'Device.Environment[]';
    return null;
}
function envSummary(ctx) {
    return memoOf(ctx, 'environment', function () { return environmentLib().summarize(ctx.device, envThresholds(ctx)); });
}
function badFans(ctx) {
    return envSummary(ctx).failedFans.map(function (f) { return { item: f.item, member: f.member, status: f.status, measurement: f.measurement }; });
}
function badPsus(ctx) {
    return memoOf(ctx, 'environment-psu', function () {
        var history = ctx.facts.history;
        return environmentLib().psuFindings(ctx.device, history ? history.device : null);
    });
}
function hotSensors(ctx) {
    return envSummary(ctx).hotSensors.map(function (t) {
        return { item: t.item, member: t.member, temperatureC: t.c, status: t.status, level: t.level, kind: t.kind, warnAt: t.warn, criticalAt: t.critical };
    });
}

// ---- Readers for the reworked L1 rules.

var UNMANAGED_SEGMENT_MIN_MACS = 5;

// The duplex damage an autonegotiation mismatch causes, visible on this port alone.
function duplexDamage(ctx) {
    if (lower(ctx.row.Duplex) === 'half-duplex') return true;
    var partner = ctx.row.DuplexNegotiated;
    return partner !== null && partner !== undefined && ctx.row.Duplex !== null && ctx.row.Duplex !== undefined
        && lower(partner) !== lower(ctx.row.Duplex);
}

// The far end's MTU: its own configured value when it was scanned, the frame size it advertises when not.
function farMtu(ctx) {
    var neighbor = switchNeighbor(ctx);
    var far = farEndOf(ctx, neighbor);
    if (far && far.facts.contributes && far.facts.sections.indexOf('INTERFACES_EXT') !== -1
        && typeof far.row.Mtu === 'number' && isFinite(far.row.Mtu)) {
        return { value: far.row.Mtu, source: 'far-port' };
    }
    var advertised = advertisedFrameSize(orgInfo(neighbor, 'Maximum Frame Size'));
    return { value: advertised, source: advertised === null ? null : 'lldp' };
}

// "OK" from the partner and "Link OK" from the local resolution are the healthy values; anything else
// either of them reports is a detected fault. Unmeasured halves are skipped, not read as healthy.
function remoteFaults(ctx) {
    var out = [];
    var partner = ctx.row.RemoteFaultPartner;
    var local = ctx.row.RemoteFaultLocal;
    if (partner !== null && partner !== undefined && !/^ok$/i.test(String(partner).trim())) out.push({ side: 'link-partner', value: partner });
    if (local !== null && local !== undefined && !/^(?:link )?ok$/i.test(String(local).trim())) out.push({ side: 'local-resolution', value: local });
    return out;
}

function lagMembers(ctx) {
    return asList(ctx.row.BundleMembers).map(function (port) {
        var member = ctx.facts.rowsByPort.get(String(port)) || {};
        var admin = member.Admin === undefined ? null : member.Admin;
        return { port: port, link: member.Link === undefined ? null : member.Link, admin: admin, enabled: lower(admin) !== 'down' };
    });
}

// The speed a live port is actually running at, and where that came from (switch-link-below-gigabit).
// In order of authority: the local resolution (SpeedResolved; not printed on every release), a fixed configured
// rate, then the link partner's advertised speed. The partner's figure is what it offers rather than what
// the wire resolved to, so a partner offering less than a gigabit caps the link there, and one offering
// a gigabit or more is read as the link's speed - a gigabit switch port cannot resolve faster.
function linkSpeed(ctx) {
    var resolved = speedMbps(ctx.row.SpeedResolved);
    if (resolved !== null) return { mbps: resolved, source: 'resolved' };
    var configured = speedMbps(ctx.row.SpeedConfigured);
    if (configured !== null) return { mbps: configured, source: 'configured' };
    var partner = speedMbps(ctx.row.SpeedNegotiated);
    if (partner !== null) return { mbps: partner, source: 'link-partner' };
    return { mbps: null, source: null };
}

var RULES = [
    // --- Negotiation and duplex -------------------------------------------------------------------
    {
        id: 'duplex-half-on-up-link', layer: 'L1', severity: 'warning', scope: 'port',
        title: 'Port is up and running half-duplex',
        hint: 'Check the speed/duplex settings on both ends; set both to auto, or force both to the same full-duplex mode, and check the cable.',
        // An optic prints no Link-mode at all: hardware absence, not a datum the capture lost.
        only: function (ctx) { return live(ctx) && reports(ctx, 'Duplex'); },
        guard: function (ctx) { return needPort(ctx, 'Duplex'); },
        field: 'Duplex', cmp: 'eqi', value: 'Half-duplex',
    },
    {
        // Gated on live AND on autonegotiation being enabled: the status is only meaningful where
        // negotiation was attempted, and all 25 of the capture's down ports print Incomplete because the
        // link is down. Without the second gate this would restate every autoneg-disabled finding.
        id: 'negotiation-incomplete', layer: 'L1', severity: 'warning', scope: 'port',
        title: 'Port is up but autonegotiation never completed',
        hint: 'Check that the connected device has autonegotiation on, and try a known-good cable.',
        only: function (ctx) {
            if (!live(ctx)) return false;
            // Not `=== 'enabled'` alone: on a truncated node the field is blank, and skipping there would
            // report silence as "no subject" instead of as the missing section it is.
            return !hasSection(ctx, 'INTERFACES_EXT') || lower(ctx.row.AutoNegotiation) === 'enabled';
        },
        guard: function (ctx) { return firstGap(needPort(ctx, 'AutoNegotiation'), needPort(ctx, 'NegotiationStatus')); },
        field: 'NegotiationStatus', cmp: 'eqi', value: 'Incomplete',
        suppressors: ['faces-med-endpoint'],
    },
    {
        id: 'autoneg-disabled', layer: 'L1', severity: 'info', scope: 'port',
        title: 'Autonegotiation is turned off on a live port',
        hint: 'Confirm the forced speed/duplex is intended and matches the device on the other end.',
        only: function (ctx) { return live(ctx) && reports(ctx, 'AutoNegotiation'); },
        guard: function (ctx) { return needPort(ctx, 'AutoNegotiation'); },
        field: 'AutoNegotiation', cmp: 'eqi', value: 'Disabled',
        suppressors: ['faces-med-endpoint'],
    },
    {
        // R2's own purpose: the far end's autoneg state without scanning the far end.
        // A warning on its own: a link that is up and full duplex with autonegotiation forced at one end
        // works. It is an error when this port also shows the duplex damage the mismatch causes.
        id: 'autoneg-mismatch', layer: 'L1', severity: 'error', scope: 'port',
        title: 'Autonegotiation is on at one end of a link and off at the other',
        hint: 'Set autonegotiation the same way on both ends of the link (both on, or both forced to the same speed and duplex).',
        only: function (ctx) { return live(ctx) && !!switchNeighbor(ctx) && reports(ctx, 'AutoNegotiation'); },
        guard: function (ctx) {
            var gap = firstGap(needDevice(ctx, 'Neighbors'), needPort(ctx, 'AutoNegotiation'));
            if (gap) return gap;
            if (advertisedAutoneg(orgInfo(switchNeighbor(ctx), 'MAC/PHY')) === null) {
                return 'Neighbors[].OrgInfo[MAC/PHY Configuration/Status]';
            }
            return null;
        },
        when: function (ctx) {
            var far = advertisedAutoneg(orgInfo(switchNeighbor(ctx), 'MAC/PHY'));
            return lower(ctx.row.AutoNegotiation) !== lower(far);
        },
        severityOf: function (ctx) { return duplexDamage(ctx) ? 'error' : 'warning'; },
        anchor: linkAnchor,
        evidence: function (ctx) {
            var neighbor = switchNeighbor(ctx);
            return {
                local: ctx.row.AutoNegotiation,
                advertised: advertisedAutoneg(orgInfo(neighbor, 'MAC/PHY')),
                farIp: neighbor.ManagementIP, farPort: neighbor.RemotePort,
                localDevice: ctx.ip, localPort: ctx.port, duplex: ctx.row.Duplex === undefined ? null : ctx.row.Duplex,
                duplexDamage: duplexDamage(ctx),
            };
        },
    },
    {
        // G5, which the spec listed as described nowhere. Warning, not error: a 9216 core trunk against a
        // 1514 access end is a common design that campus traffic never notices. 1500/1514/1518/1522 are
        // one payload size counted four ways. When the far end was scanned its configured MTU is read
        // directly; otherwise R2's Maximum Frame Size TLV is. Reported once per link.
        id: 'mtu-mismatch', layer: 'L1', severity: 'warning', scope: 'port',
        title: 'The two ends of a switch link use different MTUs',
        hint: 'Set the same MTU on both ends of the link, unless the difference is intended (for example jumbo frames only on the core side).',
        only: function (ctx) { return live(ctx) && !!switchNeighbor(ctx); },
        guard: function (ctx) {
            var gap = firstGap(needDevice(ctx, 'Neighbors'), needPort(ctx, 'Mtu'));
            if (gap) return gap;
            if (farMtu(ctx).value === null) return 'Neighbors[].OrgInfo[Maximum Frame Size]';
            return null;
        },
        when: function (ctx) {
            var here = mtuClass(Number(ctx.row.Mtu));
            var there = mtuClass(farMtu(ctx).value);
            if (here === null || there === null) return null;
            return here !== there;
        },
        anchor: linkAnchor,
        evidence: function (ctx) {
            var neighbor = switchNeighbor(ctx);
            var far = farMtu(ctx);
            return {
                local: ctx.row.Mtu, far: far.value, farSource: far.source,
                advertised: advertisedFrameSize(orgInfo(neighbor, 'Maximum Frame Size')),
                localDevice: ctx.ip, localPort: ctx.port,
                farIp: neighbor.ManagementIP, farPort: neighbor.RemotePort,
            };
        },
    },
    {
        // The only rule here that needs both ends scanned, and so the only user of the two-ended gate.
        // Half-duplex against Full-duplex is a real mismatch; Half against Half is a configuration
        // choice, and neither end can tell which of the two it is alone.
        id: 'duplex-mismatch', layer: 'L1', severity: 'error', scope: 'edge',
        title: 'The two ends of one link report different duplex',
        hint: 'Set both ends to the same duplex (preferably both on autonegotiation) and recheck the link.',
        only: function (ctx) {
            // An end that contributed nothing stays a subject so G-NOSCAN is the thing that answers for
            // it; skipping here would let a blank far end read as "no mismatch".
            if (!ctx.facts.contributes || !ctx.farFacts.contributes) return true;
            if (lower(ctx.nearRow && ctx.nearRow.Link) !== 'up' || lower(ctx.farRow && ctx.farRow.Link) !== 'up') return false;
            // Optics print no Link-mode: both ends must report one to be compared at all.
            return bothEndsReport(ctx, 'Duplex');
        },
        guard: function (ctx) {
            return firstGap(
                missingOn(ctx.facts.sections, ctx.nearRow, 'Interfaces[].', 'Duplex'),
                missingOn(ctx.farFacts.sections, ctx.farRow, 'far.Interfaces[].', 'Duplex'));
        },
        when: function (ctx) {
            // A release that prints "Link-mode: Auto" has resolved nothing yet: unmeasured, not a mode.
            if (lower(ctx.nearRow.Duplex) === 'auto' || lower(ctx.farRow.Duplex) === 'auto') return null;
            return lower(ctx.nearRow.Duplex) !== lower(ctx.farRow.Duplex);
        },
        // The half-duplex end is the one an operator has to go and look at.
        anchor: function (ctx) {
            return lower(ctx.nearRow.Duplex) === 'half-duplex' ? ctx.near : ctx.far;
        },
        evidence: function (ctx) {
            return {
                near: { ip: ctx.near.ip, port: ctx.near.port, duplex: ctx.nearRow.Duplex },
                far: { ip: ctx.far.ip, port: ctx.far.port, duplex: ctx.farRow.Duplex },
                confirmation: ctx.edge.confirmation,
            };
        },
    },

    // --- Error counters and link-level error flags -------------------------------------------------
    // Cumulative since boot or clear, so the value alone is history: info. GROWTH since the previous
    // snapshot inside one counter epoch (no reboot, no clear, no counter going backwards - G-BASELINE)
    // is the error. The finding's severity says which one it is, and `basis` in the evidence says why.
    counterRule({
        // R4's own purpose: the one non-zero CRC value in the measured capture sits in a fixed-width
        // table the error-counter parser structurally could not reach. Junos EX counts one bad frame as
        // an input error, a framing error and a CRC/Align error, so the three are ONE finding.
        id: 'input-errors-present',
        title: 'Receive errors (CRC/alignment, framing) on the port',
        hint: 'If the count is rising, replace the patch cable or optic and check the far end\'s port. If it is flat, clear the counters and watch it.',
        guard: function (ctx) { return needPortKey(ctx, 'InputErrors', 'Errors'); },
        datum: 'Interfaces[].InputErrors[Errors]',
        counters: INPUT_ERROR_COUNTERS,
    }),
    counterRule({
        // Errors, never Drops: see the note above the table.
        id: 'output-errors-present',
        title: 'Transmit errors on the port',
        hint: 'If the count is rising, check the cable and the far end\'s duplex setting. If it is flat, clear the counters and watch it.',
        guard: function (ctx) { return needPortKey(ctx, 'OutputErrors', 'Errors'); },
        datum: 'Interfaces[].OutputErrors[Errors]',
        counters: OUTPUT_ERROR_COUNTERS,
    }),
    {
        // The DETECTED remote fault, from the autonegotiation exchange: "Link partner: ... Remote fault:
        // OK" and "Local resolution: ... Remote fault: Link OK". The Link-level line's "Remote fault:
        // Online" is the CONFIGURED option, not a detection. A copper port whose partner stanza printed
        // neither value reports NOT_EVALUATED here rather than a clean bill it never measured.
        id: 'remote-fault', layer: 'L1', severity: 'error', scope: 'port',
        title: 'Remote fault reported on the link',
        hint: 'Check the far end\'s port and the fibre or cable between them; a remote fault means the other side cannot hear this one.',
        only: function (ctx) { return live(ctx) && reports(ctx, 'DuplexNegotiated'); },
        guard: function (ctx) {
            if (!hasSection(ctx, 'INTERFACES_EXT')) return 'section:INTERFACES_EXT';
            var partner = ctx.row.RemoteFaultPartner;
            var local = ctx.row.RemoteFaultLocal;
            var none = (partner === null || partner === undefined) && (local === null || local === undefined);
            return none ? 'Interfaces[].RemoteFaultPartner' : null;
        },
        when: function (ctx) { return remoteFaults(ctx).length > 0; },
        datum: 'Interfaces[].RemoteFaultPartner',
        evidence: function (ctx) {
            return { partner: ctx.row.RemoteFaultPartner === undefined ? null : ctx.row.RemoteFaultPartner,
                local: ctx.row.RemoteFaultLocal === undefined ? null : ctx.row.RemoteFaultLocal, faults: remoteFaults(ctx) };
        },
    },
    {
        // Section 3.4's third trap, the one revision 1 got backwards: LINK on a port reporting up is a
        // real alarm, and it is only noise on a port that is down.
        id: 'link-alarm-on-up-port', layer: 'L1', severity: 'error', scope: 'port',
        title: 'Port is up but raising a LINK alarm',
        hint: 'Check the optic levels and cable on this port (show interfaces diagnostics optics), and the far end.',
        only: live,
        guard: function (ctx) { return needPort(ctx, 'ActiveAlarms'); },
        field: 'ActiveAlarms', cmp: 'contains', value: 'LINK',
    },
    {
        id: 'bpdu-error', layer: 'L1', severity: 'error', scope: 'port',
        title: 'Port blocked by BPDU protection (BPDU error)',
        hint: 'Find what is plugged into this port (often a small switch). Remove it, then clear the BPDU error on the port to bring it back.',
        // Gated on Admin, not on Link: an error-disabled port is usually reported with its link
        // DOWN, and that port is exactly what this rule exists to find.
        only: adminUp,
        guard: function (ctx) { return needPort(ctx, 'BpduError'); },
        field: 'BpduError', cmp: 'nei', value: 'None',
    },
    {
        id: 'loop-detect-pdu-error', layer: 'L1', severity: 'error', scope: 'port',
        title: 'Port blocked by loop detection',
        hint: 'Look for a cable looped back into the network behind this port, remove the loop, then re-enable the port.',
        // Gated on Admin, not on Link: an error-disabled port is usually reported with its link
        // DOWN, and that port is exactly what this rule exists to find.
        only: adminUp,
        guard: function (ctx) { return needPort(ctx, 'LoopDetectPduError'); },
        field: 'LoopDetectPduError', cmp: 'nei', value: 'None',
    },
    {
        id: 'ethernet-switching-error', layer: 'L1', severity: 'error', scope: 'port',
        title: 'Port reports an Ethernet-switching error',
        hint: 'Run \'show ethernet-switching interface <port>\' to see why it is blocked (MAC limit, storm control), fix the cause, then recover the port.',
        // Gated on Admin, not on Link: an error-disabled port is usually reported with its link
        // DOWN, and that port is exactly what this rule exists to find.
        only: adminUp,
        guard: function (ctx) { return needPort(ctx, 'EthernetSwitchingError'); },
        field: 'EthernetSwitchingError', cmp: 'nei', value: 'None',
    },
    {
        id: 'mac-rewrite-error', layer: 'L1', severity: 'warning', scope: 'port',
        title: 'Port reports a MAC-rewrite error',
        hint: 'Check the Layer 2 protocol tunneling configuration on this port.',
        // Gated on Admin, not on Link: an error-disabled port is usually reported with its link
        // DOWN, and that port is exactly what this rule exists to find.
        only: adminUp,
        guard: function (ctx) { return needPort(ctx, 'MacRewriteError'); },
        field: 'MacRewriteError', cmp: 'nei', value: 'None',
    },

    // --- Stability ---------------------------------------------------------------------------------
    {
        // C5's reason for keeping the state separate: "Never" is the healthy case and an undecodable
        // duration is a parser gap, and the two must not read as the same null.
        // Switch-to-switch ports only. On a host port a docking laptop, a sleeping PC renegotiating for
        // wake-on-LAN or a rebooting phone is "flapped within the hour" all day long; on a link between
        // switches the same flap moved every user behind it.
        id: 'port-flapped-recently', layer: 'L1', severity: 'warning', scope: 'port', usesGraph: true,
        title: 'A link to another switch went down or up within the hour',
        hint: 'Check the logs on both switches for why the link bounced (optic, cable, power, or a reboot of the neighbour).',
        only: function (ctx) { return live(ctx) && infrastructurePort(ctx); },
        guard: function (ctx) {
            return firstGap(needPort(ctx, 'LastFlappedState'),
                lower(ctx.row.LastFlappedState) === 'never' ? null : needPort(ctx, 'LastFlappedSeconds'));
        },
        when: function (ctx) {
            if (lower(ctx.row.LastFlappedState) === 'never') return false;
            return COMPARATORS.lt(ctx.row.LastFlappedSeconds, RECENT_BOOT_SECONDS);
        },
        datum: 'Interfaces[].LastFlappedSeconds',
        evidence: function (ctx) { return { seconds: ctx.row.LastFlappedSeconds, state: ctx.row.LastFlappedState }; },
        suppressors: ['recently-rebooted'],
    },
    {
        // Section 5.3: an aggregate reporting fewer members than it has is exactly the capacity loss
        // worth noticing, and the bundle keeps the whole member list whether or not a member advertises.
        // A member that is administratively disabled is a spare, not a loss. While the bundle is up the
        // loss is capacity (warning); a bundle down, or with no member up, is an outage (error).
        id: 'lag-member-down', layer: 'L1', severity: 'error', scope: 'port',
        title: 'Link bundle (LAG) member is down',
        hint: 'Check the down member\'s cable/optic and the matching port on the other switch.',
        only: function (ctx) { return asList(ctx.row.BundleMembers).length > 0; },
        guard: function (ctx) {
            var gap = needPort(ctx, 'BundleMembers');
            if (gap) return gap;
            var unseen = null;
            asList(ctx.row.BundleMembers).forEach(function (port) {
                var member = ctx.facts.rowsByPort.get(String(port));
                if (!unseen && (!member || member.Link === null || member.Link === undefined)) {
                    unseen = 'Interfaces[' + port + '].Link';
                }
            });
            return unseen;
        },
        when: function (ctx) { return lagMembers(ctx).some(function (m) { return m.enabled && lower(m.link) !== 'up'; }); },
        severityOf: function (ctx) {
            var anyUp = lagMembers(ctx).some(function (m) { return lower(m.link) === 'up'; });
            var bundleDown = ctx.row.Link !== null && ctx.row.Link !== undefined && lower(ctx.row.Link) !== 'up';
            return anyUp && !bundleDown ? 'warning' : 'error';
        },
        evidence: function (ctx) { return { bundleLink: ctx.row.Link === undefined ? null : ctx.row.Link, members: lagMembers(ctx) }; },
    },

    // --- Power and access control ------------------------------------------------------------------
    {
        // R7's reason for keeping AdminStatus: without it, "administratively disabled" and "nothing is
        // drawing power" both read OFF, and only the first one is a fault.
        id: 'poe-admin-disabled-with-endpoint', layer: 'L1', severity: 'warning', scope: 'port',
        title: 'PoE is turned off on a port with a powered device',
        hint: 'If the device needs PoE, remove \'poe interface <port> disable\' from the configuration.',
        only: function (ctx) { return ctx.facts.medPorts.has(ctx.port) && poeCapable(ctx); },
        guard: function (ctx) { return firstGap(needDevice(ctx, 'MedNeighbors'), needPort(ctx, 'PoeAdminStatus')); },
        field: 'PoeAdminStatus', cmp: 'eqi', value: 'Disabled',
    },
    {
        // PROVISIONAL vocabulary (section 3.5). The measured capture's PoE table prints only ON and OFF in
        // the Oper-status column, and OFF with Admin Enabled is the ordinary "nothing plugged in" state,
        // so no fault string here has been observed. Juniper documents the column as ON / OFF / FAULT /
        // Disabled; the fault REASON is a separate "Operational status detail" field the brief table does
        // not carry.
        id: 'poe-denied', layer: 'L1', severity: 'error', scope: 'port',
        title: 'PoE fault on the port',
        hint: 'Run \'show poe interface <port>\' for the fault reason; check the device\'s power class and the switch\'s PoE budget.',
        only: poeCapable,
        guard: function (ctx) { return needPort(ctx, 'PoeOperStatus'); },
        // Case-insensitive substring: the one thing the capture proves is that this column's case is not
        // stable across releases.
        field: 'PoeOperStatus', cmp: 'contains', value: 'fault',
    },
    {
        // R6 exists because the MAC-keyed parse could not represent a port with nothing authenticated.
        // Info: Held is the quiet period after ANY failed attempt - a wrong password, an unknown BYOD
        // device - so one port in it is routine. dot1x-authentication-outage is the fault form.
        id: 'dot1x-held', layer: 'L1', severity: 'info', scope: 'port',
        title: '802.1X client is held after a failed login',
        hint: 'Usually a wrong password or an unknown device. Check the RADIUS logs for this user or MAC.',
        only: dot1xConfigured,
        guard: function (ctx) { return needPort(ctx, 'Dot1x'); },
        when: function (ctx) {
            return asList(ctx.row.Dot1x).some(function (entry) { return lower(entry.State) === 'held'; });
        },
        datum: 'Interfaces[].Dot1x[].State',
        evidence: function (ctx) { return { supplicants: asList(ctx.row.Dot1x) }; },
    },
    {
        // The parser's state vocabulary has no Force-Unauthorized (that is a port-control MODE, not a
        // supplicant state), so the branch that matched it only ever fired on the fixture and is gone.
        id: 'dot1x-auth-failed', layer: 'L1', severity: 'info', scope: 'port',
        title: '802.1X client failed authentication',
        hint: 'Check the RADIUS logs for this user or MAC address.',
        only: dot1xConfigured,
        guard: function (ctx) { return needPort(ctx, 'Dot1x'); },
        when: function (ctx) {
            return asList(ctx.row.Dot1x).some(function (entry) { return lower(entry.State) === 'failed'; });
        },
        datum: 'Interfaces[].Dot1x[].State',
        evidence: function (ctx) { return { supplicants: asList(ctx.row.Dot1x) }; },
    },
    {
        // Most of a switch's active dot1x ports failing or held at once: the authentication server is
        // unreachable (or rejecting everything), which no single port's Held state says on its own.
        id: 'dot1x-authentication-outage', layer: 'L1', severity: 'error', scope: 'device',
        title: 'Most 802.1X ports on the switch are failing authentication',
        hint: 'Check that this switch can reach the RADIUS server and that the shared secret is correct.',
        only: function (ctx) { return !hasSection(ctx, 'DOT1X') || dot1xPortStates(ctx).active.length > 0; },
        guard: function (ctx) { return hasSection(ctx, 'DOT1X') ? null : 'section:DOT1X'; },
        when: function (ctx) { return dot1xOutage(ctx); },
        datum: 'Interfaces[].Dot1x[].State',
        evidence: function (ctx) {
            var states = dot1xPortStates(ctx);
            return {
                failingPorts: states.failing.length, activePorts: states.active.length,
                ports: states.failing.slice(0, 48), threshold: { minPorts: ctx.fleet.options.dot1xOutageMinPorts || DOT1X_OUTAGE_MIN_PORTS, ratio: DOT1X_OUTAGE_RATIO },
            };
        },
    },
    {
        // Traffic is being LEARNED on a host port where dot1x is configured and nobody authenticated.
        // An Initialize row with no MAC-table entry behind it is a quiet port, not this; an uplink, a
        // phone or AP port, and static or persistent entries are not subjects (see the reader).
        id: 'dot1x-unauthenticated-traffic', layer: 'L1', severity: 'warning', scope: 'port', usesGraph: true,
        title: 'Traffic on an 802.1X port with no authenticated client',
        hint: 'Check what is connected to the port and why it has not authenticated (or whether the port should use MAC authentication).',
        only: function (ctx) { return live(ctx) && dot1xConfigured(ctx) && unauthenticatedHostPort(ctx); },
        guard: function (ctx) { return firstGap(needPort(ctx, 'Dot1x'), needDevice(ctx, 'MacTable')); },
        when: function (ctx) {
            var authenticated = asList(ctx.row.Dot1x).some(function (entry) { return lower(entry.State) === 'authenticated'; });
            var learned = ctx.facts.learnedByPort.get(ctx.port);
            return !authenticated && !!learned && learned.size > 0;
        },
        datum: 'Interfaces[].Dot1x[].State',
        evidence: function (ctx) {
            return {
                states: asList(ctx.row.Dot1x).map(function (entry) { return entry.State; }),
                learned: (ctx.facts.learnedByPort.get(ctx.port) || new Set()).size,
            };
        },
    },

    {
        // Section 4.3's dot1x upgrade. The supplicant authenticated and landed in the port's GUEST VLAN
        // rather than the one it was meant to have - it is on the network, so no other rule sees a
        // problem. Informational: a guest VLAN exists to be landed in. UNVERIFIED on hardware (4.3.1):
        // the stanza's field LABELS are documented, its layout is this project's inference.
        id: 'dot1x-fallback-vlan', layer: 'L1', severity: 'info', scope: 'port',
        title: '802.1X client landed in the guest VLAN',
        hint: 'Check why the client did not get its normal VLAN (RADIUS attributes, user group).',
        only: function (ctx) { return dot1xConfigured(ctx); },
        guard: function (ctx) {
            var gap = needPort(ctx, 'Dot1x');
            if (gap) return gap;
            var rows = authenticatedRows(ctx);
            if (!rows.length) return null;   // nothing authenticated here is a pass, not a gap
            var measured = rows.some(function (entry) { return entry.AuthenticatedVlan; });
            // The brief form of the command names no VLAN at all, so an authenticated port with no
            // VLAN on any of its rows is unmeasured rather than correctly placed.
            return measured ? null : 'Interfaces[].Dot1x[].AuthenticatedVlan';
        },
        when: function (ctx) { return fallbackVlanClients(ctx).length > 0; },
        datum: 'Interfaces[].Dot1x[].AuthenticatedVlan',
        evidence: function (ctx) { return { clients: fallbackVlanClients(ctx) }; },
    },

    // --- The retained-and-unread fields (Appendix A) ------------------------------------------------
    {
        // A defect that never became an alarm: held down by a hold-time, or masked by configuration.
        // The alarm rule above cannot see it, and a defect both lines carry is that rule's finding, not
        // a second one here.
        id: 'defect-without-alarm', layer: 'L1', severity: 'warning', scope: 'port',
        title: 'Port is up with a defect that raised no alarm',
        hint: 'Check the optic and cable on this port; the defect may be masked by a hold-time setting.',
        only: live,
        guard: function (ctx) { return firstGap(needPort(ctx, 'ActiveDefects'), needPort(ctx, 'ActiveAlarms')); },
        when: function (ctx) { return unalarmedDefects(ctx).length > 0; },
        datum: 'Interfaces[].ActiveDefects',
        evidence: function (ctx) { return { defects: ctx.row.ActiveDefects, alarms: ctx.row.ActiveAlarms }; },
    },
    {
        id: 'loop-on-port', layer: 'L1', severity: 'error', scope: 'port',
        title: 'Loop or loopback detected on the port',
        hint: 'Look for a loop or a loopback plug behind this port and remove it.',
        guard: function (ctx) { return needPort(ctx, 'DeviceFlags'); },
        when: function (ctx) { return loopFlags(ctx).length > 0; },
        datum: 'Interfaces[].DeviceFlags',
        evidence: function (ctx) { return { flags: loopFlags(ctx), deviceFlags: ctx.row.DeviceFlags }; },
    },
    {
        // Physical link up, link layer down: the wire is fine and nothing crosses it. Hardware-Down is
        // the ordinary down port and is a different token.
        id: 'link-layer-down', layer: 'L1', severity: 'error', scope: 'port',
        title: 'Physical link is up but the link layer is down',
        hint: 'Check that both ends agree on encapsulation and that the far end\'s port is enabled and configured.',
        only: live,
        guard: function (ctx) { return needPort(ctx, 'InterfaceFlags'); },
        field: 'InterfaceFlags', cmp: 'contains', value: 'Link-Layer-Down',
    },
    {
        // The duplex mismatch one end can see on its own: this port's resolved mode against the mode
        // its link partner signalled. `duplex-mismatch` needs both ends scanned; this needs neither the
        // far end nor LLDP. Only where a partner stanza exists - optics and forced ports print none.
        id: 'duplex-disagrees-with-link-partner', layer: 'L1', severity: 'error', scope: 'port',
        title: 'Duplex differs from what the link partner signalled',
        hint: 'Set both ends to autonegotiation, or force both to the same duplex.',
        only: function (ctx) { return live(ctx) && reports(ctx, 'Duplex') && reports(ctx, 'DuplexNegotiated'); },
        guard: function (ctx) { return firstGap(needPort(ctx, 'Duplex'), needPort(ctx, 'DuplexNegotiated')); },
        when: function (ctx) { return lower(ctx.row.Duplex) !== lower(ctx.row.DuplexNegotiated); },
        datum: 'Interfaces[].DuplexNegotiated',
        evidence: function (ctx) { return { local: ctx.row.Duplex, linkPartner: ctx.row.DuplexNegotiated }; },
    },
    {
        // A wire between two switches running at 10 or 100 Mbps: on an access port that is a printer;
        // between switches it is two working pairs out of four. What is compared is the RESOLVED speed:
        // "Local resolution ... Local link Speed" (SpeedResolved), or the configured
        // rate when the port is forced. "Link partner Speed" is only what the partner advertised, so it
        // can prove a slow link (resolution never exceeds it) but cannot prove a fast one - a 4-pair to
        // 2-pair downshift advertises 1000 and resolves 100 - and a fast advertisement with nothing else
        // known is NOT_EVALUATED rather than a pass.
        id: 'switch-link-below-gigabit', layer: 'L1', severity: 'warning', scope: 'port',
        title: 'A link between switches is running below 1 Gbps',
        hint: 'Check the cable (a damaged pair drops gigabit to 100 Mbps) and the speed settings on both ends.',
        only: function (ctx) {
            // An aggregate's speed is its members' sum; the members are the wires, and each is a subject.
            if (!live(ctx) || !switchNeighbor(ctx) || asList(ctx.row.BundleMembers).length > 0) return false;
            return reports(ctx, 'SpeedResolved') || reports(ctx, 'SpeedNegotiated') || speedMbps(ctx.row.SpeedConfigured) !== null;
        },
        guard: function (ctx) {
            return firstGap(needDevice(ctx, 'Neighbors'), hasSection(ctx, 'INTERFACES_EXT') ? null : 'section:INTERFACES_EXT');
        },
        read: function (ctx) { return linkSpeed(ctx).mbps; },
        datum: 'Interfaces[].SpeedResolved',
        cmp: 'lt', value: 1000,
        anchor: linkAnchor,
        evidence: function (ctx) {
            var neighbor = switchNeighbor(ctx);
            var speed = linkSpeed(ctx);
            return {
                mbps: speed.mbps, source: speed.source,
                resolved: ctx.row.SpeedResolved === undefined ? null : ctx.row.SpeedResolved,
                linkPartner: ctx.row.SpeedNegotiated, configured: ctx.row.SpeedConfigured,
                farIp: neighbor.ManagementIP, farPort: neighbor.RemotePort,
            };
        },
    },
    {
        // Up, transmitting, and nothing has ever come back. The switch floods out of every port in the
        // VLAN whether or not anyone listens, so output alone proves nothing - which is exactly why its
        // presence beside a zero input counter is the one-way-link signature. Informational: a powered
        // NIC on a sleeping host looks the same. Counters since the last clear, not a delta (3.1).
        id: 'transmits-but-never-received', layer: 'L1', severity: 'info', scope: 'port',
        title: 'Port is up, sending, and has received nothing',
        hint: 'If something should be talking on this port, check for a one-way fibre or a faulty cable; a sleeping device also looks like this.',
        only: live,
        guard: function (ctx) { return firstGap(needPort(ctx, 'InputPackets'), needPort(ctx, 'OutputPackets')); },
        when: function (ctx) {
            var silent = COMPARATORS.lte(ctx.row.InputPackets, 0);
            var sending = COMPARATORS.gt(ctx.row.OutputPackets, 0);
            if (silent === null || sending === null) return null;
            return silent && sending;
        },
        datum: 'Interfaces[].OutputPackets',
        evidence: function (ctx) {
            return {
                inputPackets: ctx.row.InputPackets, outputPackets: ctx.row.OutputPackets,
                outputBps: ctx.row.OutputBps, statisticsLastCleared: ctx.row.StatisticsLastCleared,
            };
        },
        suppressors: ['recently-rebooted'],
    },
    {
        // R4's other two tables. Seconds in which the PCS saw bit errors or errored blocks: the optic or
        // the fibre, before any frame is formed. Every link bring-up and every far-end reboot adds some,
        // so on a long-lived fleet most uplinks are non-zero: cumulative is info, growth is the error.
        id: 'pcs-errors-present', layer: 'L1', severity: 'error', scope: 'port',
        title: 'Physical-layer (PCS) errored seconds on the port',
        hint: 'If the count is rising, clean or replace the optic and fibre and check light levels. A flat count is history from past link bring-ups.',
        only: function (ctx) { return reportsTable(ctx, 'PcsStatistics'); },
        guard: function (ctx) { return needPort(ctx, 'PcsStatistics'); },
        when: function (ctx) {
            var worst = worstStatistic(ctx.row.PcsStatistics, 'Seconds');
            return COMPARATORS.gt(worst, 0);
        },
        severityOf: function (ctx) { return counterReading(ctx, 'pcs', pcsCounters(ctx.row)).basis === 'increased' ? 'error' : 'info'; },
        datum: 'Interfaces[].PcsStatistics[].Seconds',
        evidence: function (ctx) {
            var reading = counterReading(ctx, 'pcs', pcsCounters(ctx.row));
            return {
                pcs: ctx.row.PcsStatistics, media: ctx.row.MediaType, previous: reading.previous,
                delta: reading.delta, increased: reading.increased, basis: reading.basis,
            };
        },
        suppressors: ['link-not-up'],
    },
    counterRule({
        // UNCORRECTED only. Corrected errors are forward error correction doing its job, and a rule
        // reading them would flag every healthy 25G and 100G link in the estate - the Drops trap again.
        id: 'fec-uncorrected-errors',
        title: 'Uncorrectable FEC errors on the port',
        hint: 'If the count is rising, check the optic, fibre and light levels on both ends.',
        only: function (ctx) { return reportsTable(ctx, 'FecStatistics'); },
        guard: function (ctx) { return needPortKey(ctx, 'FecStatistics', 'FEC Uncorrected Errors'); },
        datum: 'Interfaces[].FecStatistics[FEC Uncorrected Errors].Errors',
        counters: FEC_COUNTERS,
    }),
    {
        // R7's detail columns. A device drawing all the port will give it is the one a brown-out or a
        // budget cut drops first. Class, priority and pair mode ride along as evidence: none of them
        // is a condition on its own without the chassis power budget, which the crawl does not collect.
        // Info: with LLDP power negotiation the maximum IS the device's own request, and an AP drawing
        // right at it is normal. Kept visible because it is the port a budget cut drops first.
        id: 'poe-draw-at-limit', layer: 'L1', severity: 'info', scope: 'port',
        title: 'A powered device is drawing its full PoE allocation',
        hint: 'Usually normal for access points. Check the switch\'s total PoE budget if devices lose power.',
        only: function (ctx) { return poeCapable(ctx) && poeOn(ctx); },
        guard: function (ctx) { return firstGap(needPort(ctx, 'PoePowerConsumption'), needPort(ctx, 'PoeMaxPower')); },
        when: function (ctx) {
            var limit = watts(ctx.row.PoeMaxPower);
            var positive = COMPARATORS.gt(limit, 0);
            var reached = COMPARATORS.gte(watts(ctx.row.PoePowerConsumption), typeof limit === 'number' ? limit - 0.1 : limit);
            if (positive === null || reached === null) return null;
            return positive && reached;
        },
        datum: 'Interfaces[].PoePowerConsumption',
        evidence: function (ctx) {
            return {
                consumption: ctx.row.PoePowerConsumption, maxPower: ctx.row.PoeMaxPower,
                'class': ctx.row.PoeClass, priority: ctx.row.PoePriority, pairMode: ctx.row.PoePairMode,
            };
        },
    },
    {
        // Copper at one end and fibre at the other is a media converter in the middle, and a converter
        // does not propagate link loss: either side can fail with the other still reporting up.
        // Informational - it is a design choice - and worth knowing before trusting "both ends up".
        id: 'media-type-mismatch', layer: 'L1', severity: 'info', scope: 'edge',
        title: 'The two ends of a link use different media',
        hint: 'Expected when a media converter is in the path. Note that a converter can hide a link failure on the other side.',
        only: function (ctx) { return bothEndsReport(ctx, 'MediaType'); },
        guard: function (ctx) { return needBothEnds(ctx, 'MediaType'); },
        when: function (ctx) { return lower(ctx.nearRow.MediaType) !== lower(ctx.farRow.MediaType); },
        anchor: lowestEnd,
        evidence: function (ctx) { return endsEvidence(ctx, 'MediaType', 'media'); },
    },
    {
        id: 'link-level-type-mismatch', layer: 'L1', severity: 'info', scope: 'edge',
        title: 'The two ends of a link use different encapsulation',
        hint: 'Check the encapsulation/flexible-ethernet-services settings on both ports.',
        only: function (ctx) { return bothEndsReport(ctx, 'LinkLevelType'); },
        guard: function (ctx) { return needBothEnds(ctx, 'LinkLevelType'); },
        when: function (ctx) { return lower(ctx.nearRow.LinkLevelType) !== lower(ctx.farRow.LinkLevelType); },
        anchor: lowestEnd,
        evidence: function (ctx) { return endsEvidence(ctx, 'LinkLevelType', 'linkLevelType'); },
    },

    // --- Chassis scope: the two device-level L1 rules Appendix A named as unblocked and unwritten ---
    {
        // Three views already display these; nothing evaluated them. The section guard is the point:
        // an empty list is a healthy chassis only once "show chassis alarms" has answered.
        // Severity is the alarm's Class (Major error, Minor warning), a week-old standing alarm one step
        // lower, and the known-benign ones (BENIGN_ALARMS) do not count at all.
        id: 'chassis-alarm-active', layer: 'L1', severity: 'error', scope: 'device',
        title: 'The chassis has an active alarm',
        hint: 'Run \'show chassis alarms\' on the switch and deal with the hardware or software issue it names.',
        guard: function (ctx) { return needDevice(ctx, 'Alarms'); },
        when: function (ctx) { return classifiedAlarms(ctx).some(function (alarm) { return !alarm.benign; }); },
        severityOf: function (ctx) {
            return worstSeverity(classifiedAlarms(ctx).filter(function (a) { return !a.benign; }).map(function (a) { return a.severity; }), 'warning');
        },
        datum: 'Device.Alarms',
        evidence: function (ctx) {
            var all = classifiedAlarms(ctx);
            return {
                alarms: all.filter(function (a) { return !a.benign; }),
                ignored: all.filter(function (a) { return a.benign; }),
            };
        },
    },
    {
        // R11. A member the virtual chassis lists and does not have: a stack running on fewer boxes
        // than it was built with, and every port on the absent member gone with it.
        id: 'stack-member-not-present', layer: 'L1', severity: 'error', scope: 'device',
        title: 'Virtual-chassis member missing',
        hint: 'Check power and the virtual-chassis cables to the missing member, then \'show virtual-chassis\'.',
        only: function (ctx) { return !hasSection(ctx, 'VIRTUAL_CHASSIS') || stackMembers(ctx).length > 0; },
        guard: function (ctx) {
            return needDevice(ctx, 'StackMembers');
        },
        when: function (ctx) { return absentMembers(ctx).length > 0; },
        datum: 'Device.StackMembers[].Status',
        evidence: function (ctx) { return { members: absentMembers(ctx) }; },
    },

    // -----------------------------------------------------------------------------------------------
    // Chassis environment ("show chassis environment"). Read every crawl and every quick check, so a
    // fan that stops is on screen within minutes.
    {
        id: 'env-fan-failed', layer: 'L1', severity: 'error', scope: 'device',
        title: 'A fan has failed',
        hint: 'Run \'show chassis environment\' and \'show chassis alarms\' on the switch, check the fan tray is seated, and replace the fan or tray before the switch overheats.',
        only: function (ctx) { return envSubject(ctx, 'Fans'); },
        guard: envGap,
        when: function (ctx) { return badFans(ctx).length > 0; },
        // Failed is an outage in the making; Check and Absent (a tray pulled) are a warning.
        severityOf: function (ctx) { return badFans(ctx).some(function (f) { return f.status === 'Failed'; }) ? 'error' : 'warning'; },
        datum: 'Device.Environment[].Status',
        evidence: function (ctx) { return { fans: badFans(ctx) }; },
    },
    {
        id: 'env-psu-failed', layer: 'L1', severity: 'error', scope: 'device',
        title: 'A power supply has failed or was removed',
        hint: 'Run \'show chassis environment\' on the switch, check the power cord and the feed it is on, and reseat or replace the power supply.',
        only: function (ctx) { return envSubject(ctx, 'Power'); },
        guard: envGap,
        when: function (ctx) { return badPsus(ctx).length > 0; },
        severityOf: function (ctx) { return badPsus(ctx).some(function (p) { return p.status === 'Failed'; }) ? 'error' : 'warning'; },
        datum: 'Device.Environment[].Status',
        evidence: function (ctx) { return { psus: badPsus(ctx) }; },
    },
    {
        id: 'env-temperature-high', layer: 'L1', severity: 'error', scope: 'device',
        title: 'A temperature is above its threshold',
        hint: 'Check the closet\'s cooling and airflow (blocked vents, a failed fan, the room temperature), then \'show chassis environment\'. The thresholds are approximate; adjust them in Settings > Health thresholds.',
        only: function (ctx) { return envSubject(ctx, 'Temp'); },
        guard: envGap,
        when: function (ctx) { return hotSensors(ctx).length > 0; },
        severityOf: function (ctx) { return hotSensors(ctx).some(function (t) { return t.level === 'critical'; }) ? 'error' : 'warning'; },
        datum: 'Device.Environment[].TemperatureC',
        evidence: function (ctx) { return { sensors: hotSensors(ctx) }; },
    },
    {
        id: 'env-stack-member-missing', layer: 'L1', severity: 'warning', scope: 'device',
        title: 'A stack member reports no temperatures, fans or power supplies',
        hint: 'Run \'show chassis environment\' on the stack: a member missing from it may have lost its connection to the master, or its sensors may have failed.',
        only: function (ctx) {
            return asList(ctx.device.StackMembers).filter(function (m) { return lower(m.Status) === 'prsnt'; }).length > 1;
        },
        guard: function (ctx) { return firstGap(needDevice(ctx, 'StackMembers'), envGap(ctx)); },
        when: function (ctx) { return environmentLib().missingMembers(ctx.device).length > 0; },
        datum: 'Device.Environment[].Member',
        evidence: function (ctx) {
            return { members: environmentLib().missingMembers(ctx.device), membersWithReadings: envSummary(ctx).members };
        },
    },

    // -----------------------------------------------------------------------------------------------
    // L2 switching (section 3, item 13).
    {
        // F9. A port mid-transition is neither forwarding nor blocking, and a path computer reading only
        // FWD and BLK has no answer for it. Reported per port, naming the scope it is unconverged in.
        // A host port someone just plugged into spends about 30 s in LRN when it is not an edge port, so
        // a port that came up under a minute ago is not a subject, and a host port is info.
        id: 'stp-port-not-converged', layer: 'L2', severity: 'warning', scope: 'port', usesGraph: true,
        title: 'Spanning-tree port is still learning or listening',
        hint: 'Rescan in a minute. If it stays this way, check the port\'s spanning-tree settings and the neighbour.',
        only: function (ctx) {
            if (!hasStpRow(ctx)) return false;
            var since = ctx.row.LastFlappedSeconds;
            return !(typeof since === 'number' && since < 60);
        },
        guard: function (ctx) { return needPort(ctx, 'StpDetail'); },
        when: function (ctx) { return unconvergedScopes(ctx).length > 0; },
        severityOf: function (ctx) { return infrastructurePort(ctx) ? 'warning' : 'info'; },
        datum: 'Interfaces[].StpDetail[].State',
        evidence: function (ctx) { return { scopes: unconvergedScopes(ctx) }; },
    },
    {
        // F1/F4. One MAC learned as a LOCATION on two devices: a loop, a spoof, or a host that moved
        // between two captures. Sightings on transit ports are excluded upstream - every client in the
        // fleet is visible on its uplink, and counting those would report the whole estate as duplicated.
        //
        // A warning: the crawl is not atomic, and a host roaming during it reads the same. Only learned
        // (not static) entries in the same VLAN, on host ports at both places (no LLDP-MED endpoint, no
        // crowd of MACs), and not a MAC that is shared by design (VRRP, HSRP, NLB). With a previous
        // snapshot supplied it must have been duplicated there too, or it is suppressed as transient.
        // One finding per pair, on the lower of the two locations.
        id: 'duplicate-mac-across-devices', layer: 'L2', severity: 'warning', scope: 'port',
        title: 'Same MAC address on access ports of two switches',
        hint: 'Find the device with this MAC. Check for a loop between the two ports, a cloned or spoofed MAC, or a device that moved.',
        only: function (ctx) { return learnedHere(ctx).length > 0 && hostLocation(ctx.fleet, ctx.ip, ctx.port); },
        guard: function (ctx) { return needDevice(ctx, 'MacTable'); },
        when: function (ctx) { return duplicatedMacs(ctx).length > 0; },
        anchor: duplicateMacAnchor,
        datum: 'Device.MacTable[].MacAddress',
        evidence: function (ctx) {
            return {
                macs: duplicatedMacs(ctx).map(function (entry) {
                    return { mac: entry.mac, alsoOn: entry.elsewhere, persisted: entry.persisted };
                }),
                seenFrom: { ip: ctx.ip, port: ctx.port },
            };
        },
        suppressors: ['not-persistent'],
    },
    {
        // A MAC learned in a VLAN the port is not a member of. The switch answers both questions and
        // they disagree, which is a membership change that did not reach the forwarding table.
        id: 'mac-in-vlan-not-on-port', layer: 'L2', severity: 'warning', scope: 'port',
        title: 'MAC learned in a VLAN the port does not carry',
        hint: 'Check the port\'s VLAN membership; a recent change may not have reached the forwarding table. Clearing the MAC table entry may help.',
        only: function (ctx) { return learnedHere(ctx).length > 0; },
        guard: function (ctx) { return firstGap(needDevice(ctx, 'MacTable'), needPort(ctx, 'Vlans')); },
        when: function (ctx) { return strayVlans(ctx).length > 0; },
        datum: 'Device.MacTable[].VlanName',
        evidence: function (ctx) {
            return { learnedIn: strayVlans(ctx), portCarries: portVlanNames(ctx) };
        },
    },
    {
        // F14. Two ports facing one address-less bridge are a shared segment, and chaining them would
        // invent a link across a device that is not in the snapshot. Reported, never traversed.
        // Info: a dual-homed server (bonded NICs, an lldpd advertising Bridge) looks exactly like this.
        id: 'shared-segment-not-a-link', layer: 'L2', severity: 'info', scope: 'port', usesGraph: true,
        title: 'Port connects through an unmanaged bridge shared with another port',
        hint: 'Find the unmanaged switch or bridge and check that the two connections to it are intended.',
        only: function (ctx) { return ctx.fleet.segmentEnds.has(ctx.ip + '|' + ctx.port); },
        guard: function (ctx) { return needDevice(ctx, 'Neighbors'); },
        when: function () { return true; },
        datum: 'Neighbors[].ManagementIP',
        evidence: function (ctx) {
            var here = terminalsAt(ctx, 'addressless-bridge')[0] || null;
            return { bridgeMac: here ? here.mac : null, description: here ? here.description : null };
        },
    },
    {
        // R5/F6. A bridge that advertises Bridge or Router capability and no management address is a
        // switch nothing can scan. One end only - two ends of the same bridge are the segment above.
        // Info: a coverage gap, not user impact - and the parser reads IPv4 management addresses only, so
        // an IPv6-only switch lands here too.
        id: 'bridge-without-management-address', layer: 'L2', severity: 'info', scope: 'port', usesGraph: true,
        title: 'Neighbour is a switch with no management address',
        hint: 'Give the neighbour a management address, or replace it with a managed switch, so it can be scanned.',
        only: function (ctx) {
            return terminalsAt(ctx, 'addressless-bridge').length > 0
                && !ctx.fleet.segmentEnds.has(ctx.ip + '|' + ctx.port);
        },
        guard: function (ctx) { return needDevice(ctx, 'Neighbors'); },
        when: function () { return true; },
        datum: 'Neighbors[].ManagementIP',
        evidence: function (ctx) {
            var here = terminalsAt(ctx, 'addressless-bridge')[0];
            return { bridgeMac: here.mac, remotePort: here.remotePort, description: here.description };
        },
    },
    {
        // Section 5.3's fourth fleet edge: several client MACs behind a port with no LLDP neighbour and
        // no MED endpoint. Something is bridging there that nobody has recorded.
        // Info, and five MACs rather than the graph's three: a PC with a couple of VMs, or a dock's NIC
        // beside the laptop's, reaches three on its own.
        id: 'unmanaged-segment-inferred', layer: 'L2', severity: 'info', scope: 'port', usesGraph: true,
        title: 'Several devices behind a port with no LLDP neighbour',
        hint: 'Look for an unmanaged switch or hub on this port.',
        only: function (ctx) {
            var min = ctx.fleet.options.unmanagedSegmentMinMacs || UNMANAGED_SEGMENT_MIN_MACS;
            return terminalsAt(ctx, 'inferred-segment').some(function (t) { return t.macCount >= min; });
        },
        guard: function (ctx) { return firstGap(needDevice(ctx, 'MacTable'), needDevice(ctx, 'Neighbors')); },
        when: function () { return true; },
        datum: 'Device.MacTable[].MacAddress',
        evidence: function (ctx) {
            var here = terminalsAt(ctx, 'inferred-segment')[0];
            return { macCount: here.macCount, macs: here.macs };
        },
    },
    {
        // A neighbour that named a management address no device in the snapshot carries. Not a device
        // fault - a coverage gap, and the reason a path stops at F8 rather than crossing.
        // A neighbour whose hostname or chassis MAC matches a device that WAS scanned (under another
        // address) is not a coverage gap, so it passes. With capabilities stored, only a Bridge or
        // Router neighbour is a subject at all.
        id: 'neighbour-never-scanned', layer: 'L2', severity: 'info', scope: 'port', usesGraph: true,
        title: 'Neighbour switch was not scanned',
        hint: 'Check that the neighbour\'s address is in Allowed Scopes and that the scan can log in to it.',
        only: function (ctx) { return unscannedNeighbours(ctx).length > 0; },
        guard: function (ctx) { return needDevice(ctx, 'Neighbors'); },
        when: function (ctx) {
            return unscannedNeighbours(ctx).some(function (terminal) { return scannedAs(ctx, terminal) === null; });
        },
        datum: 'Neighbors[].ManagementIP',
        evidence: function (ctx) {
            var here = unscannedNeighbours(ctx).filter(function (t) { return scannedAs(ctx, t) === null; })[0];
            return { farIp: here.farIp, farHostname: here.farHostname, scopesKnown: here.scopesKnown };
        },
    },
    {
        // F11. One VLAN on one end of a trunk. Both ends forward, nothing about either port looks wrong,
        // and frames in that VLAN cannot cross. Anchored on the end that is MISSING the VLAN.
        //
        // Only a VLAN both devices use away from this link counts (vlanSplit): the end lacking it has
        // ports or traffic in it, and so does the end carrying it. A distribution trunk that carries
        // VLANs the closet below never uses is pruning, reported by the info rule after this one.
        id: 'vlan-absent-on-one-trunk-end', layer: 'L2', severity: 'error', scope: 'edge',
        title: 'A VLAN is missing from one end of a trunk',
        hint: 'Add the VLAN to this end of the trunk (or remove it from the other end if it is not needed).',
        only: function (ctx) { return vlansComparable(ctx) && bothEndsUp(ctx); },
        guard: function (ctx) { return firstGap(needPort(ctx, 'Vlans'), needFarPort(ctx, 'Vlans')); },
        when: function (ctx) { return vlanSplit(ctx).missingHere.length > 0; },
        anchor: function (ctx) { return { ip: ctx.near.ip, port: ctx.near.port }; },
        datum: 'Interfaces[].Vlans',
        evidence: vlanEvidence,
    },
    {
        // The other half of the split: VLANs on one end of a trunk that this end has no use for, or that
        // the far end trunks here and uses nowhere else. Nothing is stranded - this is what pruning and
        // `vlan members all` look like - so it is info, and ONE finding per device listing its links:
        // per link it was as long as the closet count on every distribution switch.
        id: 'trunk-carries-unused-vlans', layer: 'L2', severity: 'info', scope: 'device', usesGraph: true,
        title: 'Trunks carry VLANs that are not used on both sides',
        hint: 'Optional clean-up: prune unused VLANs from these trunks. Nothing is broken.',
        only: function (ctx) { return asList(ctx.fleet.edgeEndsByIp.get(ctx.ip)).length > 0; },
        guard: function (ctx) { return hasSection(ctx, 'VLANS') ? null : 'section:VLANS'; },
        when: function (ctx) { return unusedVlanLinks(ctx).length > 0; },
        datum: 'Interfaces[].Vlans',
        evidence: function (ctx) { var links = unusedVlanLinks(ctx); return { linkCount: links.length, links: links.slice(0, 64) }; },
    },
    {
        // Section 6.3. Within a converged instance exactly one end of a link is designated; two ends
        // claiming the same role over one wire is a tree that has not converged or is not one tree.
        id: 'stp-both-ends-claim-segment', layer: 'L2', severity: 'error', scope: 'edge',
        title: 'Both ends of a link hold the same spanning-tree role',
        hint: 'Rescan to see whether it settles. If not, check for BPDU filtering or a one-way link between the two ports.',
        only: function (ctx) { return sharedScopes(ctx).length > 0; },
        guard: function (ctx) { return firstGap(needPort(ctx, 'StpDetail'), needFarPort(ctx, 'StpDetail')); },
        when: function (ctx) { return conflictingScopes(ctx).length > 0; },
        anchor: function (ctx) { return lowestEnd(ctx); },
        datum: 'Interfaces[].StpDetail[].Role',
        evidence: function (ctx) { return { scopes: conflictingScopes(ctx) }; },
    },
    {
        // G2. One end runs an instance for a scope the other does not, so the pruning that decides
        // whether a frame may cross is happening on one side of the wire only.
        //
        // Split the way the VLAN rule is (scopeSplit): a per-VLAN instance the near device has no use
        // for is pruning, and a scope of a protocol the near device does not run is the protocol rule's
        // finding. A port with no instance at all on a switch that runs one elsewhere - spanning tree off
        // on this port only - is drift, and says so in `noInstanceHere`.
        id: 'stp-scope-drift', layer: 'L2', severity: 'warning', scope: 'edge',
        title: 'The two ends of a link run different spanning-tree instances',
        hint: 'Make the spanning-tree configuration match on both ends of the link.',
        only: function (ctx) { return stpComparable(ctx) && bothEndsUp(ctx); },
        guard: function (ctx) { return firstGap(needPort(ctx, 'StpDetail'), needFarPort(ctx, 'StpDetail')); },
        when: function (ctx) { return scopeSplit(ctx).missingHere.length > 0; },
        anchor: function (ctx) { return { ip: ctx.near.ip, port: ctx.near.port }; },
        datum: 'Interfaces[].StpDetail',
        evidence: function (ctx) {
            var split = scopeSplit(ctx);
            return {
                missingHere: split.missingHere, unusedHere: split.unusedHere, unusedFar: split.unusedFar,
                otherProtocol: split.otherProtocol, noInstanceHere: scopeKeysOf(ctx.near).length === 0,
                here: scopeKeysOf(ctx.near), farIp: ctx.far.ip, farPort: ctx.far.port,
            };
        },
    },
    {
        // The two ends of one wire run different spanning-tree protocols (RSTP, VSTP, MSTP, or none):
        // their scope keys cannot match, and listing every per-VLAN instance as "missing" would describe
        // a design difference as dozens of drifts. Interoperation between them is defined but lossy -
        // VSTP and MSTP fall back to the common instance at the boundary - so it is worth a look.
        //
        // Info: VSTP or MSTP at the core with RSTP at the access is a supported Junos interop design.
        // A warning only when one end runs no spanning tree at all.
        id: 'stp-protocol-differs', layer: 'L2', severity: 'warning', scope: 'edge',
        title: 'The two ends of a link run different spanning-tree protocols',
        hint: 'Check that this mix of protocols is intended; if one end runs none, enable spanning tree there.',
        only: function (ctx) { return stpBothReport(ctx) && bothEndsUp(ctx); },
        guard: function (ctx) { return firstGap(needPort(ctx, 'StpDetail'), needFarPort(ctx, 'StpDetail')); },
        when: function (ctx) { return protocolDifference(ctx) !== null; },
        severityOf: function (ctx) {
            var differ = protocolDifference(ctx) || { here: [], far: [] };
            return differ.here.indexOf('none') !== -1 || differ.far.indexOf('none') !== -1 ? 'warning' : 'info';
        },
        anchor: function (ctx) { return lowestEnd(ctx); },
        datum: 'Interfaces[].StpDetail',
        evidence: function (ctx) {
            var differ = protocolDifference(ctx) || {};
            // Named from the end that holds the anchor, whichever end the engine reached first.
            var nearIsAnchor = lowestEnd(ctx).ip === ctx.near.ip && lowestEnd(ctx).port === ctx.near.port;
            var mine = {
                ip: ctx.near.ip, port: ctx.near.port, protocols: differ.here, scopes: scopeKeysOf(ctx.near),
                enabledProtocol: bridgeProtocolsOf(ctx.device),
            };
            var theirs = {
                ip: ctx.far.ip, port: ctx.far.port, protocols: differ.far, scopes: scopeKeysOf(ctx.far),
                enabledProtocol: bridgeProtocolsOf(ctx.farDevice),
            };
            return nearIsAnchor ? { here: mine, far: theirs } : { here: theirs, far: mine };
        },
    },
    {
        // G5. Two trunk ends with different untagged VLANs: untagged frames leaving one end arrive in a
        // different broadcast domain at the other, which is a VLAN leak in the direction nothing else in
        // the snapshot reports. Reads the section 4.3 fields, which are UNVERIFIED on hardware (4.3.1).
        id: 'native-vlan-mismatch', layer: 'L2', severity: 'error', scope: 'edge',
        title: 'The two ends of a trunk use different native VLANs',
        hint: 'Set the same native VLAN on both ends of the trunk.',
        only: nativeVlanComparable,
        guard: function (ctx) {
            return firstGap(needPort(ctx, 'Vlans'), needFarPort(ctx, 'Vlans'),
                taggingGap(ctx.near, ''), taggingGap(ctx.far, 'far.'));
        },
        when: function (ctx) { return nativeVlanMismatch(ctx) !== null; },
        severityOf: function (ctx) { return (nativeVlanMismatch(ctx) || {}).oneEnded ? 'warning' : 'error'; },
        anchor: function (ctx) { return lowestEnd(ctx); },
        datum: 'Interfaces[].Vlans[].Tagged',
        evidence: function (ctx) {
            var mismatch = nativeVlanMismatch(ctx) || {};
            // Named from the anchor's side, whichever end the engine reached first.
            var nearIsAnchor = lowestEnd(ctx).ip === ctx.near.ip && lowestEnd(ctx).port === ctx.near.port;
            return {
                here: nearIsAnchor ? mismatch.here : mismatch.far, far: nearIsAnchor ? mismatch.far : mismatch.here,
                oneEnded: !!mismatch.oneEnded,
                farPort: nearIsAnchor ? ctx.far.port : ctx.near.port, farIp: nearIsAnchor ? ctx.far.ip : ctx.near.ip,
            };
        },
    },
    {
        // Both devices answered and only one of them sees the other. LLDP off on one end, a one-way
        // fibre pair, or a neighbour entry that has not aged out - all of them worth a look, and all of
        // them a reason section 6.2 will not call the hop VERIFIED.
        id: 'lldp-one-sided', layer: 'L2', severity: 'warning', scope: 'edge',
        title: 'Only one end of a link sees the other over LLDP',
        hint: 'Check that LLDP is enabled on both ports, and look for a one-way fibre.',
        // No subject filter: a Partial node still ran LLDP (tenth in the batch, well ahead of the tail),
        // so a truncated switch whose peer stopped seeing it is a real one-sided link. G-NOSCAN answers
        // for an end that contributed nothing and the guards answer for a missing section; a filter on
        // ScanStatus would only turn those answers back into silence.
        // Before concluding, the far port's own entries are matched by hostname and chassis MAC: a
        // switch advertising a management address other than the one it was crawled on is one-sided
        // only in address, and that is info naming the address it does advertise.
        guard: function (ctx) { return firstGap(needDevice(ctx, 'Neighbors'), needFarDevice(ctx, 'Neighbors')); },
        when: function (ctx) { return ctx.edge.reciprocal === false; },
        severityOf: function (ctx) { return seenUnderOtherAddress(ctx).length ? 'info' : 'warning'; },
        anchor: function (ctx) { return lowestEnd(ctx); },
        datum: 'Neighbors[].ManagementIP',
        evidence: function (ctx) {
            var other = seenUnderOtherAddress(ctx);
            return { confirmation: ctx.edge.confirmation, managementAddressDiffers: other.length > 0, seenAs: other };
        },
    },

    {
        // G4. A scope that reconverged in the last few minutes explains "why is this broken NOW" better
        // than which bridge is root. Info: a topology change floods the whole tree, and with non-edge
        // access ports every user plug-in sends one, so whole domains match at once. With a previous
        // snapshot the change COUNT gives a rate, and a sustained rate is the warning.
        id: 'stp-topology-change-recent', layer: 'L2', severity: 'warning', scope: 'device',
        title: 'Spanning tree changed topology recently or keeps changing',
        hint: 'Find the port sending topology changes (\'show spanning-tree bridge\' / logs) and make host ports edge ports.',
        only: function (ctx) { return !hasSection(ctx, 'STP_BRIDGE') || bridgeStanzas(ctx).length > 0; },
        guard: function (ctx) {
            var gap = needDevice(ctx, 'StpBridge');
            if (gap) return gap;
            var measured = bridgeStanzas(ctx).some(function (stanza) {
                return typeof stanza.TimeSinceLastChangeSeconds === 'number';
            });
            // A scope that prints fewer fields leaves the age null, and null is unmeasured, never "long
            // ago" (section 2.5) - so a bridge view with no age at all is NOT_EVALUATED, not clean.
            return measured ? null : 'Device.StpBridge[].TimeSinceLastChangeSeconds';
        },
        when: function (ctx) { return recentTopologyChanges(ctx).length > 0 || churningScopes(ctx).length > 0; },
        severityOf: function (ctx) { return churningScopes(ctx).length ? 'warning' : 'info'; },
        datum: 'Device.StpBridge[].TimeSinceLastChangeSeconds',
        evidence: function (ctx) {
            return {
                withinSeconds: RECENT_TOPOLOGY_CHANGE_SECONDS, scopes: recentTopologyChanges(ctx),
                rates: topologyChangeRates(ctx), warnPerHour: TOPOLOGY_CHANGE_RATE_WARN_PER_HOUR,
            };
        },
    },
    {
        // One spanning-tree domain, more than one root: the bridges joined by links that run the same
        // instance do not agree which bridge is root, so the tree is split (a BPDU filter, a
        // unidirectional link, a mis-set priority) or still converging. One finding per extra root,
        // on the lowest-addressed bridge that names it.
        id: 'stp-multiple-roots', layer: 'L2', severity: 'error', scope: 'device', usesGraph: true,
        title: 'Switches in one spanning-tree domain disagree on the root',
        hint: 'Check bridge priorities and look for BPDU filtering or a one-way link that splits the tree.',
        only: function (ctx) { return !hasSection(ctx, 'STP_BRIDGE') || bridgeStanzas(ctx).length > 0; },
        guard: function (ctx) { return needDevice(ctx, 'StpBridge'); },
        when: function (ctx) { return asList(ctx.fleet.stpRoots.get(ctx.ip)).length > 0; },
        datum: 'Device.StpBridge[].RootId',
        evidence: function (ctx) { return { domains: asList(ctx.fleet.stpRoots.get(ctx.ip)) }; },
    },

    // -----------------------------------------------------------------------------------------------
    // L3 and policy. Section 4.4 stands: none of these reads the configuration.
    {
        // C2. Two MACs claiming one address, anywhere in the fleet. The crawler's ARP map picks one to
        // resolve a client with; the ambiguity is the finding, and picking is what it must not do.
        // Error only when one ARP table holds both claims; across two devices, captured minutes apart,
        // a warning. Each address once, on the lowest-addressed claimant (contestedAddresses).
        id: 'duplicate-ip-two-macs', layer: 'L3', severity: 'error', scope: 'device',
        title: 'One IP address claimed by two MAC addresses',
        hint: 'Find both devices (search for the MAC addresses) and fix the address conflict.',
        only: function (ctx) { return asList(ctx.device.ArpEntries).length > 0; },
        guard: function (ctx) { return needDevice(ctx, 'ArpEntries'); },
        when: function (ctx) { return contestedAddresses(ctx).length > 0; },
        severityOf: function (ctx) {
            return contestedAddresses(ctx).some(function (row) { return row.sameDevice; }) ? 'error' : 'warning';
        },
        datum: 'Device.ArpEntries[].MAC',
        evidence: function (ctx) { return { addresses: contestedAddresses(ctx) }; },
    },
    {
        // R9's sentinel, surfaced. The switch answered the route query and the parser read nothing out
        // of it: either this device has no default route, or the output has a shape the regex misses.
        // Both are worth a human; conflating them with "Unknown" is what R9 fixed.
        id: 'default-route-unreadable', layer: 'L3', severity: 'warning', scope: 'device',
        title: 'Default route could not be read',
        hint: 'Run \'show route 0/0 exact\' on the switch to see whether it has a default route.',
        only: function (ctx) { return ctx.device.DefaultRoute !== null && ctx.device.DefaultRoute !== undefined; },
        guard: function (ctx) { return needDevice(ctx, 'DefaultRoute'); },
        when: function (ctx) { return String((ctx.device.DefaultRoute || {}).State) === 'Unparsed'; },
        datum: 'Device.DefaultRoute.State',
        evidence: function (ctx) { return { route: ctx.device.DefaultRoute }; },
    },
    {
        // The next hop has to be on a subnet this device holds an address on, or it cannot ARP for it.
        // Read off R1's units, which is the only place the snapshot carries a configured prefix.
        id: 'gateway-not-on-a-local-subnet', layer: 'L3', severity: 'error', scope: 'device',
        title: 'Default gateway is not on a local subnet',
        hint: 'Fix the default route\'s next hop, or the management interface\'s address and mask.',
        only: function (ctx) { return nextHopOf(ctx) !== null && inetPrefixes(ctx).length > 0; },
        guard: function (ctx) { return firstGap(needDevice(ctx, 'DefaultRoute'), needDevice(ctx, 'LogicalUnits')); },
        when: function (ctx) {
            var hop = nextHopOf(ctx);
            return !inetPrefixes(ctx).some(function (cidr) { return cidrContains(cidr, hop) === true; });
        },
        datum: 'Device.LogicalUnits[].LocalAddress',
        evidence: function (ctx) { return { nextHop: nextHopOf(ctx), prefixes: inetPrefixes(ctx) }; },
    },
    {
        // A routed interface administratively up with no link: the device's own L3 presence in that
        // VLAN is down, which no physical port's state says on its own.
        // Management and chassis-internal units are not subjects; an irb whose VLAN has no live member
        // on this switch is down by design and info (see downUnits).
        id: 'routed-unit-down', layer: 'L3', severity: 'error', scope: 'device',
        title: 'A routed interface is enabled but down',
        hint: 'Check that the VLAN behind the interface has at least one active port on this switch.',
        // A lost INTERFACES_TERSE leaves no units to filter on, so the device stays a subject and the
        // guard names the section rather than the filter turning a truncation into silence.
        only: function (ctx) { return !hasSection(ctx, 'INTERFACES_TERSE') || inetUnits(ctx).some(serviceUnit); },
        guard: function (ctx) { return needDevice(ctx, 'LogicalUnits'); },
        when: function (ctx) { return downUnits(ctx).length > 0; },
        severityOf: function (ctx) { return worstSeverity(downUnits(ctx).map(function (u) { return u.severity; }), 'info'); },
        datum: 'Device.LogicalUnits[].Link',
        evidence: function (ctx) { return { units: downUnits(ctx) }; },
    },
    {
        // A client whose address is in none of the prefixes routing its VLAN (offSubnetClients). This
        // replaced client-outside-scope, which compared clients with the CRAWL scopes - switch
        // management prefixes - and so fired on nearly every client port of a real campus. Only VLANs
        // the snapshot's IRBs are known to route are judged; a snapshot holding no routed VLAN at all
        // has no subject for it.
        id: 'client-outside-vlan-subnet', layer: 'L3', severity: 'warning', scope: 'port',
        title: 'Client address is outside its VLAN\'s subnet',
        hint: 'Check the client\'s IP settings (static address or a wrong DHCP scope) and the port\'s VLAN.',
        // A subject only where a client's VLAN is one the snapshot's IRBs are known to route: a VLAN whose
        // gateway was not scanned has no subnet to be outside of, and reporting every such port as
        // unevaluated would bury the histogram on any fleet whose routing lives off the switches.
        // A lost MAC_TABLE leaves no clients to judge, so there the port stays a subject for the guard.
        only: function (ctx) {
            if (ctx.fleet.irb.vlanPrefixes.size === 0) return false;
            if (!hasSection(ctx, 'MAC_TABLE')) return live(ctx);
            return offSubnetClients(ctx).judged > 0;
        },
        guard: function (ctx) { return needDevice(ctx, 'Clients'); },
        when: function (ctx) { return offSubnetClients(ctx).off.length > 0; },
        datum: 'Device.Clients[].IP',
        evidence: function (ctx) { return { clients: offSubnetClients(ctx).off }; },
    },
];

// ---------------------------------------------------------------------------------------------------
// Compliance: firmware targets and the configuration baseline (compliance.js, junos-version.js).
//
// Both read the operator's policy, not the network's state, so their settings arrive through
// evaluate()'s `compliance` option ({firmwareTargets, configBaseline}, as stored in Configuration.json)
// and are normalised once per evaluation into fleet.options.compliance. A device with no firmware
// target, or a baseline check that is switched off, is not a subject (skipped): "no policy" is not a
// pass. A configuration that was never captured IS a subject, NOT_EVALUATED with the CONFIG section
// named, so a truncated capture cannot read as a compliant switch.
var ComplianceModule = (typeof module !== 'undefined' && module.exports) ? require('./compliance.js') : null;
function complianceLib() {
    return ComplianceModule || (typeof window !== 'undefined' ? window.Compliance : null);
}
function complianceOptions(ctx) {
    return ctx.fleet.options.compliance || { firmwareTargets: [], configBaseline: { checks: {} } };
}
function complianceActive(ctx) { return !!ctx.fleet.options.compliance; }
function firmwareOf(ctx) {
    return memoOf(ctx, 'firmware', function () {
        return complianceLib().firmwareStatusOf(ctx.device, complianceOptions(ctx).firmwareTargets);
    });
}
function versionGap(ctx) {
    if (!hasSection(ctx, 'VERSION')) return 'section:VERSION';
    var v = ctx.device.JunosVersion;
    return (v === null || v === undefined || String(v).trim() === '' || v === 'Unknown') ? 'Device.JunosVersion' : null;
}
function firmwareEvidence(ctx) {
    var fw = firmwareOf(ctx);
    var evidence = { model: fw.model, version: fw.version, target: fw.target, targetPattern: fw.pattern };
    if (fw.minimum) evidence.minimum = fw.minimum;
    evidence.status = complianceLib().statusLabel(fw.status, fw);
    return evidence;
}
function configGap(ctx) {
    if (!hasSection(ctx, 'CONFIG')) return 'section:CONFIG';
    return complianceLib().hasConfig(ctx.device) ? null : 'Device.Configuration';
}
function baselineResult(ctx, checkId) {
    return memoOf(ctx, 'baseline', function () {
        return complianceLib().runBaseline(ctx.device, complianceOptions(ctx).configBaseline);
    })[checkId];
}

var COMPLIANCE_RULES = [
    {
        // Below the operator's own floor for this model. Warning, not error: the floor is usually a
        // security or support baseline (a fixed vulnerability, an end-of-support release), which is
        // real risk but does not stop traffic - and Diagnostics reserves error for broken or breaking.
        id: 'firmware-below-minimum', layer: 'Firmware', category: 'firmware', severity: 'warning', scope: 'device',
        title: 'Junos version is below the minimum set for this model',
        hint: 'Upgrade this switch to the target release set in Settings, Firmware targets. Releases below the minimum are usually ones with known security fixes missing.',
        only: function (ctx) { if (!complianceActive(ctx)) return false; var fw = firmwareOf(ctx); return !!(fw.target && fw.minimum); },
        guard: versionGap,
        when: function (ctx) { return firmwareOf(ctx).status === 'below-minimum'; },
        datum: 'Device.JunosVersion',
        evidence: firmwareEvidence,
    },
    {
        // Older or newer than the target (but not below the minimum, which is its own finding), or on a
        // release train the target cannot be ordered against.
        id: 'firmware-not-target', layer: 'Firmware', category: 'firmware', severity: 'info', scope: 'device',
        title: 'Junos version differs from the target for this model',
        hint: 'Plan an upgrade (or downgrade) to the target release in Settings, Firmware targets, or update the target if this release is the new standard.',
        only: function (ctx) { return complianceActive(ctx) && !!firmwareOf(ctx).target; },
        guard: versionGap,
        when: function (ctx) { return ['older', 'newer', 'not-comparable'].indexOf(firmwareOf(ctx).status) !== -1; },
        datum: 'Device.JunosVersion',
        evidence: firmwareEvidence,
    },
    {
        // A virtual chassis runs one Junos image; a member on another version is held out of the VC (or
        // is mid-upgrade). The crawler records one version per device today, so this needs a per-member
        // JunosVersion: without one every multi-member VC is NOT_EVALUATED, never a pass.
        id: 'vc-mixed-firmware', layer: 'Firmware', category: 'firmware', severity: 'warning', scope: 'device',
        title: 'Virtual-chassis members run different Junos versions',
        hint: 'Run \'show version\' on the stack and upgrade the odd member to the same release (\'request system software add ... member N\').',
        only: function (ctx) {
            if (!complianceActive(ctx)) return false;
            return !hasSection(ctx, 'VIRTUAL_CHASSIS') || complianceLib().memberVersions(ctx.device).applies;
        },
        guard: function (ctx) {
            var gap = needDevice(ctx, 'StackMembers');
            if (gap) return gap;
            return complianceLib().memberVersions(ctx.device).known ? null : 'Device.StackMembers[].JunosVersion';
        },
        when: function (ctx) { return complianceLib().memberVersions(ctx.device).mixed; },
        datum: 'Device.StackMembers[].JunosVersion',
        evidence: function (ctx) {
            var vc = complianceLib().memberVersions(ctx.device);
            return {
                versions: vc.versions,
                members: vc.members.map(function (m) { return 'FPC ' + m.fpc + (m.model ? ' (' + m.model + ')' : '') + ': ' + (m.version || 'not reported'); }),
            };
        },
    },
];

// One rule per baseline check, generated from compliance.js's list so the two cannot drift.
(complianceLib() ? complianceLib().CHECKS : []).forEach(function (check) {
    COMPLIANCE_RULES.push({
        id: 'baseline-' + check.id, layer: 'Config', category: 'config baseline', severity: check.severity, scope: 'device',
        title: 'Config baseline: ' + check.failTitle,
        hint: check.hint,
        baselineCheck: check.id,
        only: function (ctx) {
            var entry = complianceOptions(ctx).configBaseline.checks[check.id];
            return !!(entry && entry.enabled);
        },
        guard: function (ctx) {
            if (check.needsInterfaces) {
                var gap = needDevice(ctx, 'Interfaces');
                if (gap) return gap;
            }
            var cfg = configGap(ctx);
            if (cfg) return cfg;
            var r = baselineResult(ctx, check.id);
            if (r.status === 'unknown') return 'Device.Configuration.Unreadable';
            return null;
        },
        // Not applicable is no subject; reported as a pass so the per-rule counts still see the switch.
        when: function (ctx) { return baselineResult(ctx, check.id).status === 'fail'; },
        datum: 'Device.Configuration',
        evidence: function (ctx) {
            var r = baselineResult(ctx, check.id);
            var e = { check: check.title };
            if (r.problem) e.problem = r.problem;
            if (r.ports) e.ports = r.ports;
            if (r.found) e.found = r.found;
            if (r.expected) e.expected = r.expected;
            if (r.note) e.note = r.note;
            return e;
        },
    });
});
RULES.push.apply(RULES, COMPLIANCE_RULES);

var RULES_BY_ID = new Map(RULES.map(function (rule) { return [rule.id, rule]; }));

// ---------------------------------------------------------------------------------------------------
// The engine

function emptyStats() {
    return { evaluated: 0, fired: 0, suppressed: 0, passed: 0, notEvaluated: 0, skipped: 0, missing: {} };
}

function conditionOf(rule, ctx) {
    if (rule.when) return rule.when(ctx);
    var read = rule.read ? rule.read(ctx) : ctx.row ? ctx.row[rule.field] : ctx.device[rule.field];
    return COMPARATORS[rule.cmp](read, rule.value);
}

function datumOf(rule) {
    return rule.datum || (rule.field ? 'Interfaces[].' + rule.field : rule.id + ':condition');
}

function buildSubjects(devices, factsByIp, graph, fleet) {
    var ports = [];
    var deviceSubjects = [];
    devices.forEach(function (device) {
        var ip = String(device.DeviceIP);
        var facts = factsByIp.get(ip);
        deviceSubjects.push({ scope: 'device', device: device, ip: ip, port: null, facts: facts, fleet: fleet });
        asList(device.Interfaces).forEach(function (row) {
            if (!row || !row.Port) return;
            ports.push({ scope: 'port', device: device, ip: ip, port: String(row.Port), row: row, facts: facts, fleet: fleet });
        });
    });
    var edges = [];
    asList(graph && graph.edges).forEach(function (edge) {
        // One subject per END, so a rule sees "my side and theirs" the way an operator does. The finding
        // is anchored once per edge by the rule's own `anchor`, so a mismatch is not reported twice.
        [[edge.a, edge.b], [edge.b, edge.a]].forEach(function (pair) {
            var near = pair[0];
            var far = pair[1];
            var nearDevice = graph.deviceByIp.get(near.ip);
            var farDevice = graph.deviceByIp.get(far.ip);
            if (!nearDevice || !farDevice) return;
            var facts = factsByIp.get(near.ip);
            var farFacts = factsByIp.get(far.ip);
            edges.push({
                scope: 'edge', edge: edge, device: nearDevice, ip: near.ip, port: near.port,
                near: near, far: far, farDevice: farDevice,
                row: facts.rowsByPort.get(near.port) || null,
                nearRow: facts.rowsByPort.get(near.port) || null,
                farRow: farFacts.rowsByPort.get(far.port) || null,
                facts: facts, farFacts: farFacts, fleet: fleet,
            });
        });
    });
    return { device: deviceSubjects, port: ports, edge: edges };
}

// The gate G-NOSCAN is, stated once: a device that contributed nothing cannot pass or fail a rule, and
// for a two-ended rule neither can a link whose far end contributed nothing.
function noScanGate(ctx) {
    if (!ctx.facts.contributes) return 'scan:' + ctx.device.ScanStatus;
    if (ctx.scope === 'edge' && !ctx.farFacts.contributes) return 'far.scan:' + ctx.farDevice.ScanStatus;
    return null;
}

// G-BASELINE's input: the snapshot before this one, `{ Topology, ScanTimestamp }` or a bare device list.
// Each current device is matched to its earlier self by the same identity keys port-last-used.js merges
// histories on - serial, then hostname, then address - so a re-addressed switch keeps its history. A
// device that contributed nothing then is no history at all. Returns whether any device matched.
function attachHistory(devices, factsByIp, previous) {
    var lib = portLastUsedLib();
    if (!previous || !lib) return false;
    var prevSnapshot = previous.Topology ? previous : null;
    var prevDevices = asList(prevSnapshot ? prevSnapshot.Topology : previous);
    var prevScanMs = Date.parse(prevSnapshot ? prevSnapshot.ScanTimestamp : null);
    var byKey = new Map();
    prevDevices.forEach(function (device) {
        if (!device || NO_CONTRIBUTION.indexOf(String(device.ScanStatus)) !== -1) return;
        lib.deviceKeysOf(device).forEach(function (key) { if (!byKey.has(key)) byKey.set(key, device); });
    });
    var matched = false;
    devices.forEach(function (device) {
        var facts = factsByIp.get(String(device.DeviceIP));
        if (!facts || !facts.contributes) return;
        var earlier = null;
        lib.deviceKeysOf(device).some(function (key) { earlier = byKey.get(key) || null; return !!earlier; });
        if (!earlier) return;
        var captured = Date.parse(earlier.CaptureTimestamp);
        if (!isFinite(captured)) captured = prevScanMs;
        if (!isFinite(captured)) return;
        var rowsByPort = new Map();
        asList(earlier.Interfaces).forEach(function (row) { if (row && row.Port) rowsByPort.set(String(row.Port), row); });
        facts.history = {
            device: earlier, capturedMs: captured, sections: asList(earlier.SectionsCaptured).map(String),
            rowsByPort: rowsByPort, learnedByPort: null,
        };
        matched = true;
    });
    return matched;
}

function evaluate(input, options) {
    var opts = options || {};
    var snapshot = (input && input.Topology) ? input : null;
    var devices = asList(snapshot ? snapshot.Topology : input);
    var rules = opts.rules ? asList(opts.rules).map(function (id) {
        var rule = RULES_BY_ID.get(id);
        if (!rule) throw new Error('unknown rule ' + id);
        return rule;
    }) : RULES;
    var keepRecords = opts.records !== false;

    var referenceMs = Date.parse(opts.now || (snapshot && snapshot.ScanTimestamp));
    if (!isFinite(referenceMs)) referenceMs = Date.now();
    var factsByIp = new Map();
    devices.forEach(function (device) { factsByIp.set(String(device.DeviceIP), deviceFacts(device, referenceMs)); });

    var needsGraph = rules.some(function (rule) { return rule.scope === 'edge' || rule.usesGraph; });
    var graph = opts.graph || (needsGraph && L2 ? L2.buildPortGraph(devices, {
        allowedScopes: opts.allowedScopes,
        macsByPortOf: function (device) {
            var facts = factsByIp.get(String(device.DeviceIP));
            return facts && facts.device === device ? facts.macsByPort : null;
        },
    }) : null);
    var fleet = fleetFacts(devices, factsByIp, graph, opts.allowedScopes);
    fleet.factsByIp = factsByIp;
    fleet.options = {
        dot1xOutageMinPorts: opts.dot1xOutageMinPorts, unmanagedSegmentMinMacs: opts.unmanagedSegmentMinMacs,
        // Opt-in: without a `compliance` option no compliance rule has a subject, so a caller that asks
        // only about the network (the test oracles, the agent export) is not handed policy findings.
        compliance: opts.compliance && complianceLib() ? complianceLib().normalizeSettings(opts.compliance) : null,
        // Temperature thresholds for the environment rules (environment.js thresholdsFrom): Settings >
        // Health thresholds, or the approximate defaults.
        environment: environmentLib() ? environmentLib().thresholdsFrom(opts.environment || null) : null,
    };
    fleet.hasHistory = attachHistory(devices, factsByIp, opts.previous);
    var subjects = buildSubjects(devices, factsByIp, graph, fleet);
    subjects.edge.forEach(function (ctx) {
        if (!fleet.edgeEndsByIp.has(ctx.ip)) fleet.edgeEndsByIp.set(ctx.ip, []);
        fleet.edgeEndsByIp.get(ctx.ip).push(ctx);
    });

    var findings = [];
    var records = [];
    var stats = {};
    var anchored = new Set();

    rules.forEach(function (rule) {
        var counts = emptyStats();
        stats[rule.id] = counts;
        var note = function (datum) { counts.missing[datum] = (counts.missing[datum] || 0) + 1; };

        subjects[rule.scope].forEach(function (ctx) {
            var record = { ruleId: rule.id, deviceIp: ctx.ip, port: ctx.port, outcome: null, missing: null, by: [] };
            if (ctx.scope === 'edge') { record.farIp = ctx.far.ip; record.farPort = ctx.far.port; }

            // Skipped is not an outcome: the rule has no subject here (no aggregate on this row, no
            // neighbour on this port, the port is dark for a duplex rule). Counting those as passes
            // would drown the histogram the four real outcomes exist to produce.
            if (rule.only && !rule.only(ctx)) { counts.skipped += 1; return; }

            var gap = firstGap(noScanGate(ctx), rule.guard ? rule.guard(ctx) : null);
            if (gap) {
                counts.notEvaluated += 1;
                note(gap);
                record.outcome = OUTCOME.NOT_EVALUATED;
                record.missing = gap;
                if (keepRecords) records.push(record);
                return;
            }

            var held = conditionOf(rule, ctx);
            if (held === null || held === undefined) {
                // The comparator refused: a non-number reached a numeric comparison, which is a parser
                // change or an unmeasured field, never a pass.
                var datum = datumOf(rule);
                counts.notEvaluated += 1;
                note(datum);
                record.outcome = OUTCOME.NOT_EVALUATED;
                record.missing = datum;
                if (keepRecords) records.push(record);
                return;
            }

            counts.evaluated += 1;
            if (!held) {
                counts.passed += 1;
                record.outcome = OUTCOME.PASSED;
                if (keepRecords) records.push(record);
                return;
            }

            var suppression = applySuppressors(rule, ctx);
            record.by = suppression.by;
            record.suppressors = suppression;
            if (suppression.by.length) {
                counts.suppressed += 1;
                record.outcome = OUTCOME.SUPPRESSED;
                if (keepRecords) records.push(record);
                return;
            }

            var anchor = rule.anchor ? rule.anchor(ctx) : { ip: ctx.ip, port: ctx.port };
            // A rule's declared severity is its ceiling; severityOf says what THIS subject earned (a
            // counter that grew versus one only known to be non-zero, a Major alarm versus a Minor).
            var severity = rule.severityOf ? rule.severityOf(ctx) : rule.severity;
            var key = rule.id + '|' + anchor.ip + '|' + (anchor.port === null ? '' : anchor.port);
            record.outcome = OUTCOME.FIRED;
            record.anchor = key;
            if (keepRecords) records.push(record);
            // Finding identity is (ruleId, deviceIp, port): an edge seen from both ends, or one rule
            // reaching one port twice, is one finding.
            if (anchored.has(key)) return;
            anchored.add(key);
            counts.fired += 1;
            findings.push({
                key: key, ruleId: rule.id, layer: rule.layer, severity: severity, title: rule.title,
                category: rule.category || null,
                scope: rule.scope, deviceIp: anchor.ip,
                hostname: (graph && graph.deviceByIp.get(anchor.ip) || ctx.device).Hostname,
                port: anchor.port === undefined ? null : anchor.port,
                evidence: rule.evidence ? rule.evidence(ctx) : defaultEvidence(rule, ctx),
                suppressed: false, suppressors: suppression,
            });
        });
        // Suppressed and fired subjects both had their condition computed, and a fired subject that lost
        // the anchor race is still one of them - so `evaluated` is not the sum of the other three.
    });

    findings.sort(function (x, y) { return x.key < y.key ? -1 : x.key > y.key ? 1 : 0; });
    return {
        findings: findings, records: records, stats: stats,
        rules: rules.map(function (rule) { return rule.id; }),
        subjectCounts: { device: subjects.device.length, port: subjects.port.length, edge: subjects.edge.length },
        graph: graph,
    };
}

function defaultEvidence(rule, ctx) {
    var evidence = {};
    if (rule.field) evidence[rule.field] = ctx.row ? ctx.row[rule.field] : ctx.device[rule.field];
    else if (rule.read) evidence.value = rule.read(ctx);
    return evidence;
}

var Rules = {
    evaluate: evaluate,
    RULES: RULES,
    OUTCOME: OUTCOME,
    FIELD_SECTION: FIELD_SECTION,
    SUPPRESSORS: SUPPRESSORS,
    COMPARATORS: COMPARATORS,
    NO_CONTRIBUTION: NO_CONTRIBUTION,
    RECENT_BOOT_SECONDS: RECENT_BOOT_SECONDS,
    STANDARD_MTUS: STANDARD_MTUS,
    BENIGN_ALARMS: BENIGN_ALARMS,
    advertisedAutoneg: advertisedAutoneg,
    cidrContains: cidrContains,
    vridOf: vridOf,
    VRRP_MAC_PREFIX: VRRP_MAC_PREFIX,
    advertisedFrameSize: advertisedFrameSize,
    speedMbps: speedMbps,
    watts: watts,
    orgInfo: orgInfo,
};

// Dual-mode export: node:test (CJS/ESM interop) vs. browser <script> (no `module`).
if (typeof module !== 'undefined' && module.exports) {
    module.exports = Rules;
} else if (typeof window !== 'undefined') {
    window.Rules = Rules;
}
})();

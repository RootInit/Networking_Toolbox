// The Diagnostics analysis sub-tab: the rule engine (section 3), endpoint resolution (6.1), path
// computation (6.2) and the gateway report (6.4) on screen.
//
// Two things here are deliberate and easy to undo by accident:
//
//   - The `missing` histogram is rendered beside the findings, not behind a toggle. A rule that never
//     evaluated because a section never arrived produces no findings, and a screen that shows only
//     findings reports that silence as health (section 2.4). "Nothing fired" and "nothing was read" are
//     different answers and both are shown.
//   - A path query runs through the resolver first and passes the resolved PORTS into computePath. A
//     device-to-device answer is clean up to the last switch even when the endpoint's own access port is
//     not in the VLAN, which is the gap item 14 exists to close.
//
// Rendering is pure-function-first (groupFindings, missingHistogram, pathPanelModel, reclaimRollup,
// findingDelta, humaniseNote) so the summaries can be tested without a DOM; only the paint below
// touches the document.

var DIAG_SEVERITY_ORDER = ['error', 'warning', 'info'];
var DIAG_SEVERITY_LABEL = { error: 'Error', warning: 'Warning', info: 'Info' };

// Self-contained so the pure functions below lift cleanly into a DOM-free test; window.asArray is the
// same normalisation and stays the one the DOM paths use.
function diagList(value) {
    if (Array.isArray(value)) return value.filter(function (item) { return item !== null && item !== undefined; });
    if (value === null || value === undefined) return [];
    return [value];
}

// Findings by severity, then by rule, each rule keeping its own findings. Order is fixed rather than
// insertion-dependent so two renders of one snapshot cannot differ.
function groupFindings(result) {
    // Keyed on severity as well as rule: a rule's findings can differ in severity (a counter that rose
    // since the last snapshot is an error, the same counter standing still is information), and each
    // belongs in its own band rather than in whichever band the first finding happened to pick.
    var byRule = new Map();
    (result.findings || []).forEach(function (finding) {
        var key = finding.severity + '|' + finding.ruleId;
        if (!byRule.has(key)) {
            byRule.set(key, {
                ruleId: finding.ruleId, title: finding.title, layer: finding.layer,
                severity: finding.severity, findings: [],
            });
        }
        byRule.get(key).findings.push(finding);
    });
    return DIAG_SEVERITY_ORDER.map(function (severity) {
        var rules = Array.from(byRule.values())
            .filter(function (entry) { return entry.severity === severity; })
            .sort(function (x, y) { return y.findings.length - x.findings.length || (x.ruleId < y.ruleId ? -1 : 1); });
        return {
            severity: severity, rules: rules,
            count: rules.reduce(function (sum, entry) { return sum + entry.findings.length; }, 0),
        };
    }).filter(function (band) { return band.rules.length > 0; });
}

// Section 3.5's third state, on screen. A REFUSED command is not a truncated capture - a non-PoE chassis
// answers "show poe interface" with an error, which IS output, so the section lands in SectionsCaptured
// and every PoE rule correctly skips those ports as non-subjects. Correct, and silent: the histogram has
// no row to show, because there is no unevaluated subject. This is the line that explains the silence.
//
// Presentation only. `hasSection` still reads SectionsCaptured alone; making a refused section missing
// would turn a switch that is simply built differently into a fleet of findings.
function sectionRefusals(devices) {
    var bySection = new Map();
    (devices || []).forEach(function (device) {
        var errors = device && device.SectionErrors;
        if (!errors) return;
        Object.keys(errors).forEach(function (section) {
            if (!bySection.has(section)) bySection.set(section, { section: section, devices: 0, message: null });
            var entry = bySection.get(section);
            entry.devices += 1;
            if (!entry.message) entry.message = String(errors[section]);
        });
    });
    return Array.from(bySection.values())
        .sort(function (x, y) { return y.devices - x.devices || (x.section < y.section ? -1 : 1); });
}

// Section 2.4's deliverable: per rule, how many subjects it could not evaluate and which datum was
// missing each time. Rules that evaluated everything are dropped - the point of the table is the gaps.
function missingHistogram(result) {
    var rows = [];
    Object.keys(result.stats || {}).forEach(function (ruleId) {
        var counts = result.stats[ruleId];
        var data = Object.keys(counts.missing || {}).map(function (datum) {
            return { datum: datum, count: counts.missing[datum] };
        }).sort(function (x, y) { return y.count - x.count || (x.datum < y.datum ? -1 : 1); });
        if (!data.length) return;
        rows.push({
            ruleId: ruleId, evaluated: counts.evaluated, notEvaluated: counts.notEvaluated,
            fired: counts.fired, skipped: counts.skipped, missing: data,
        });
    });
    return rows.sort(function (x, y) { return y.notEvaluated - x.notEvaluated || (x.ruleId < y.ruleId ? -1 : 1); });
}

// ---------------------------------------------------------------------------------------------
// Machine tokens into sentences
// ---------------------------------------------------------------------------------------------

// The engine's notes, reasons and resolution statuses are kebab-case identifiers: stable, greppable and
// meaningless to a reader. Ordered patterns rather than a flat lookup, because most of them carry a
// payload (`one-sided-lldp:ldp-only`, `prefix-held-by-3-devices`, `endpoint-<hop note>:<ip> <port>`).
// An unmapped token falls through to itself - a token that is new must never be swallowed.
// Juniper prints the STP role abbreviated, and the token carries whatever was printed.
var DIAG_ROLE_WORD = {
    designated: 'designated', desg: 'designated', root: 'root',
    alternate: 'alternate', alt: 'alternate', backup: 'backup', bkup: 'backup',
};

var DIAG_NOTE_PATTERNS = [
    [/^vlan-membership-not-captured$/, function () {
        return 'VLAN membership was not captured on this link, so the hop was not filtered by VLAN.'; }],
    [/^stp-section-not-captured$/, function () {
        return 'The spanning-tree section was not captured on this link, so the hop was not filtered by STP state.'; }],
    [/^no-stp-instance-for-vlan$/, function () {
        return 'No spanning-tree instance covers this VLAN, so nothing pruned this hop.'; }],
    [/^stp-scope-not-per-vlan$/, function () {
        return 'Spanning tree runs one instance across all VLANs here (RSTP), so its state is not per-VLAN evidence.'; }],
    [/^mstp-vlan-to-instance-map-not-parsed$/, function () {
        return 'MSTP is in use and the VLAN-to-instance map is not parsed, so the instance cannot be attributed to this VLAN.'; }],
    [/^stp-state-unreadable$/, function () {
        return 'The spanning-tree state is neither forwarding nor blocking, so it could not be read.'; }],
    [/^one-sided-lldp:(.+)$/, function (m) {
        return 'Only one end of this link reported the neighbour (' + m[1] + ').'; }],
    [/^both-ends-(.+)$/, function (m) {
        return 'Both ends claim the ' + (DIAG_ROLE_WORD[m[1]] || m[1]) + ' role in this instance, which a converged instance cannot have.'; }],
    [/^capture-spread-exceeds-mac-aging$/, function () {
        return 'The devices on this path were captured further apart than the MAC aging time, so their tables were not read at comparable moments.'; }],
    [/^mac-evidence-contradicts-path$/, function () {
        return 'The forwarding plane disagrees with this path: an endpoint MAC is not learned on the port the path says it should be.'; }],
    [/^mac-evidence-stale$/, function () {
        return 'That contradiction may be a capture-time artefact - the two tables were read more than one aging interval apart.'; }],
    [/^no-vlan-given$/, function () {
        return 'No VLAN tag was given, and the places these ends were seen did not point to a single VLAN.'; }],
    [/^unknown-device:(.+)$/, function (m) {
        return m[1] + ' is not a device in this snapshot.'; }],
    [/^unknown-port:(.+)$/, function (m) {
        return 'No such port in this snapshot: ' + m[1] + '.'; }],
    [/^endpoint-scan-partial:(.+)$/, function (m) {
        return m[1] + ' was only partially scanned, so its own end of every hop is unreadable.'; }],
    [/^endpoint-scan-failed:(.+)$/, function (m) {
        return m[1] + ' could not be scanned, so its own end of every hop is unreadable.'; }],
    [/^device-scan-partial:(.+)$/, function (m) {
        return m[1] + ' was only partially scanned.'; }],
    [/^device-scan-failed:(.+)$/, function (m) {
        return m[1] + ' could not be scanned.'; }],
    [/^endpoint-not-in-snapshot$/, function () {
        return 'One of the ends is not a device in this scan.'; }],
    [/^terminal$/, function () { return 'The known topology ends before the far end is reached.'; }],
    [/^disconnected$/, function () {
        return 'The two ends are not connected in this VLAN once ports that do not carry it, or that spanning tree blocks, are taken out.'; }],
    [/^mac-on-two-ports-of-(.+)$/, function (m) {
        return 'This MAC is learned on more than one access port of ' + m[1] + '.'; }],
    [/^ip-claimed-by-(\d+)-macs$/, function (m) {
        return 'This address is claimed by ' + m[1] + ' MAC addresses.'; }],
    [/^identifier-matches-(\d+)-devices$/, function (m) {
        return 'This identifier matches ' + m[1] + ' devices.'; }],
    [/^not-an-ipv4-address$/, function () { return 'That is not an IPv4 address, so no prefix could be searched.'; }],
    [/^no-crawled-device-holds-a-prefix-containing-this-address$/, function () {
        return 'No crawled device holds a configured prefix containing this address.'; }],
    [/^prefix-held-by-(\d+)-devices$/, function (m) {
        return m[1] + ' devices hold a configured prefix containing this address.'; }],
    [/^vrrp-virtual-mac-present:(.+)$/, function (m) {
        return 'A VRRP virtual MAC is in the tables (VRID ' + m[1] + '), so the L3 hop is one of several routers.'; }],
    // pathPanelModel's own refusals, carrying the resolver status that produced them.
    [/^(from|to)-endpoint-(.+)$/, function (m) {
        var phrase = {
            ambiguous: 'matches more than one place; type the switch and port instead (for example "sw01 ge-0/0/1")',
            'not-found': 'was not found in this scan; check the spelling, or try its IP or MAC address instead',
            'transit-only': 'was only seen passing through trunks, never on an access port, so it cannot be placed; type the switch and port it connects to instead',
        }[m[2]];
        return phrase ? 'The "' + (m[1] === 'from' ? 'From' : 'To') + '" end ' + phrase + '.' : null;
    }],
    // Last, because it is the general shape: a hop-level note re-emitted about one end of the path,
    // with the switch and port it is about after the colon. Unmapped inside means unmapped outside.
    [/^endpoint-(.+?):(.+)$/, function (m) {
        var inner = humaniseNote(m[1]);
        return inner === null ? null : 'At ' + m[2].replace('|', ' ') + ': ' + inner;
    }],
];

// The sentence for a token, or null when nothing maps it.
function humaniseNote(token) {
    var text = String(token === null || token === undefined ? '' : token);
    for (var i = 0; i < DIAG_NOTE_PATTERNS.length; i++) {
        var match = DIAG_NOTE_PATTERNS[i][0].exec(text);
        if (!match) continue;
        var sentence = DIAG_NOTE_PATTERNS[i][1](match);
        if (sentence !== null && sentence !== undefined) return sentence;
    }
    return null;
}

// Both facts on screen: the sentence for the reader and the token beside it, because the token is what
// an operator greps for in the spec and in a bug report.
function noteHtml(token) {
    var sentence = humaniseNote(token);
    if (sentence === null) return '<code class="diag-token">' + esc(token) + '</code>';
    // The token stays on hover, for a bug report; the sentence is what is read.
    return '<span title="' + esc(token) + '">' + esc(sentence) + '</span>';
}

function notesHtml(tokens) {
    return diagList(tokens).map(noteHtml).join(' &middot; ');
}

// computePath's path-level notes are the union of every hop's own notes plus a few that belong to the
// path as a whole, so rendering them verbatim under the table restates each hop row's Confidence cell.
// Only the path-level remainder is worth a paragraph; a hop-level note with no hop on screen still is.
function pathOnlyNotes(notes, hops) {
    var onHops = new Set();
    (hops || []).forEach(function (hop) { diagList(hop.notes).forEach(function (note) { onHops.add(note); }); });
    return diagList(notes).filter(function (note) { return !onHops.has(note); });
}

// Memoised per snapshot object: a fleet-scale evaluation builds the port graph and every fleet-level
// join, and the tab re-renders on every activation.
var diagnosticsCache = new WeakMap();

// Called where a snapshot's topology changes in place (a live rescan merge). Everything below that was
// derived from snapshots goes, not only the rule evaluation of the one that changed: every later
// snapshot's last-used window and "previous" comparison includes it, the drawer reads "Last used" from
// lastUsedCache, and Reclaim from both lastUsedCache and hostnameCache. A rebuild is lazy and per
// snapshot on screen, so dropping them all costs one recomputation of what is actually looked at.
window.invalidateDiagnosticsCache = function(snapshot) {
    diagnosticsCache = new WeakMap();
    lastUsedCache = new WeakMap();
    hostnameCache = new WeakMap();
    reclaimModelCache = null;
};

function activeSnapshot() {
    return loadedSnapshots[activeSnapshotIndex] || null;
}

// ---------------------------------------------------------------------------------------------
// port-last-used-spec.md: when each port last carried traffic
// ---------------------------------------------------------------------------------------------

// Every loaded snapshot up to and including the active one. The loaded window IS the resolution window
// (section 8.1), which is why this needs no storage of its own - and a snapshot taken AFTER the one on
// screen is not evidence about the state on screen, so the window stops there.
function lastUsedWindow(snapshot) {
    var until = Date.parse(snapshot.scanTimestamp);
    return loadedSnapshots
        .filter(function (s) { return !isFinite(until) || Date.parse(s.scanTimestamp) <= until; })
        .map(function (s) { return { ScanTimestamp: s.scanTimestamp, Topology: s.topology }; });
}

var lastUsedCache = new WeakMap();

// Section 10.4 of the last-used spec: the rate floor is a default calibrated on one fleet, so it comes
// from Settings and is shown wherever it decides something. Absent or unreadable values fall through to
// the module's own defaults, because computeLastUsed ignores any override that is not a number.
function lastUsedOptions() {
    var settings = window.loadSettings ? window.loadSettings() : {};
    return { floorMeanFrameBytes: settings.lastUsedFloorFrameBytes, floorPps: settings.lastUsedFloorPps };
}

function lastUsedFloorText() {
    var defaults = (window.PortLastUsed && window.PortLastUsed.DEFAULTS) || {};
    var opts = lastUsedOptions();
    var pick = function (value, fallback) { return typeof value === 'number' && isFinite(value) ? value : fallback; };
    return 'average frame size of ' + pick(opts.floorMeanFrameBytes, defaults.floorMeanFrameBytes) + ' bytes or '
        + pick(opts.floorPps, defaults.floorPps) + ' packets per second';
}

// Keyed by `<deviceKey>|<port>`, the same key buildHistories produces, plus an address index so the
// drawer can ask by the IP it already has.
function lastUsedFor(snapshot) {
    if (!snapshot || !window.PortLastUsed) return null;
    var cached = lastUsedCache.get(snapshot);
    var options = lastUsedOptions();
    // The floor is part of the answer, so a saved setting has to invalidate what was computed under the
    // old one - otherwise the screen shows the new floor beside states decided by the previous.
    var floorKey = options.floorMeanFrameBytes + '|' + options.floorPps;
    // Keyed on WHICH snapshots are in the window, not how many: replacing or swapping one loaded
    // snapshot for another keeps the count and would otherwise reuse a stale answer.
    var windowed = lastUsedWindow(snapshot);
    var members = windowed.map(function (s) { return s.Topology; });
    var sameWindow = cached && cached.members.length === members.length
        && cached.members.every(function (t, i) { return t === members[i]; });
    if (sameWindow && cached.floorKey === floorKey) return cached.index;

    var index = new Map();
    window.PortLastUsed.buildHistories(windowed).forEach(function (history) {
        index.set(history.deviceKey + '|' + history.port, window.PortLastUsed.computeLastUsed(history, options));
    });
    var byIp = new Map();
    (snapshot.topology || []).forEach(function (device) {
        var keys = window.PortLastUsed.deviceKeysOf(device);
        var key = window.PortLastUsed.preferredKey(keys);
        if (key) byIp.set(String(device.DeviceIP), key);
    });
    var built = { index: index, byIp: byIp };
    lastUsedCache.set(snapshot, { members: members, floorKey: floorKey, index: built });
    return built;
}

// What the drawer asks, one port at a time.
window.portLastUsed = function (deviceIp, port) {
    var snapshot = activeSnapshot();
    var built = snapshot ? lastUsedFor(snapshot) : null;
    if (!built) return null;
    var key = built.byIp.get(String(deviceIp));
    return key ? (built.index.get(key + '|' + String(port)) || null) : null;
};

var RECLAIM_STATES = ['NEVER_USED_THIS_EPOCH', 'IDLE_SINCE', 'TRANSMITTER_PRESENT'];

// Section 5.3: DISABLED is excluded, because a port an operator already turned off is not a port to go
// and reclaim. UNKNOWN is excluded from the list and counted beside it - "we could not tell" is not a
// recommendation, and hiding it entirely would report a truncated capture as a tidy fleet.
function reclaimModel(snapshot) {
    var built = lastUsedFor(snapshot);
    if (!built) return null;
    var counts = {};
    var rows = [];
    var byKey = new Map();
    built.byIp.forEach(function (key, ip) { byKey.set(key, ip); });
    var hostnames = hostnameIndex(snapshot);
    var devices = new Map();
    built.index.forEach(function (result, key) {
        counts[result.state] = (counts[result.state] || 0) + 1;
        var deviceKey = key.slice(0, key.lastIndexOf('|'));
        var ip = byKey.get(deviceKey);
        if (!ip) return;      // a device in an earlier snapshot that is not in this one
        if (!devices.has(ip)) {
            devices.set(ip, {
                deviceIp: ip, hostname: hostnames.get(ip) || null,
                totalPorts: 0, candidateCount: 0, stateCounts: {}, candidates: [],
            });
        }
        var device = devices.get(ip);
        // Every port the device has in this window, not only the candidates: "44 of 48" is the sentence
        // that tells a nearly-dark switch from a busy one with a few spare jacks.
        device.totalPorts += 1;
        device.stateCounts[result.state] = (device.stateCounts[result.state] || 0) + 1;
        if (RECLAIM_STATES.indexOf(result.state) === -1) return;
        var row = {
            deviceIp: ip, hostname: device.hostname, port: result.port, state: result.state,
            notAfter: result.lastActive.notAfter, resolution: result.resolution,
            confidence: result.confidence,
            evidence: result.evidence.map(function (e) { return e.source + ': ' + e.detail; }),
            caveats: result.caveats,
        };
        rows.push(row);
        device.candidates.push(row);
        device.candidateCount += 1;
    });
    // Never-used first, then the oldest bound - which is the order an operator works down the list in.
    rows.sort(function (x, y) {
        var rank = RECLAIM_STATES.indexOf(x.state) - RECLAIM_STATES.indexOf(y.state);
        if (rank !== 0) return rank;
        return (x.notAfter === null ? -1 : x.notAfter) - (y.notAfter === null ? -1 : y.notAfter);
    });
    devices.forEach(function (device) { device.candidates.sort(reclaimPortOrder); });
    return { counts: counts, rows: rows, devices: Array.from(devices.values()) };
}

function reclaimPortOrder(x, y) {
    var rank = RECLAIM_STATES.indexOf(x.state) - RECLAIM_STATES.indexOf(y.state);
    if (rank !== 0) return rank;
    return x.port < y.port ? -1 : x.port > y.port ? 1 : 0;
}

var RECLAIM_SORTS = {
    candidates: function (x, y) { return y.candidateCount - x.candidateCount || (x.deviceIp < y.deviceIp ? -1 : 1); },
    fraction: function (x, y) {
        return (y.candidateCount / y.totalPorts) - (x.candidateCount / x.totalPorts)
            || y.candidateCount - x.candidateCount || (x.deviceIp < y.deviceIp ? -1 : 1);
    },
    oldest: function (x, y) { return reclaimOldestBound(x) - reclaimOldestBound(y) || (x.deviceIp < y.deviceIp ? -1 : 1); },
    device: function (x, y) { return reclaimDeviceName(x) < reclaimDeviceName(y) ? -1 : 1; },
};

// An unbounded "never used" sorts before any dated bound: it is the oldest claim the evidence supports.
function reclaimOldestBound(device) {
    var oldest = Infinity;
    device.candidates.forEach(function (row) {
        var value = row.notAfter === null ? -Infinity : row.notAfter;
        if (value < oldest) oldest = value;
    });
    return oldest;
}

function reclaimDeviceName(device) {
    return String(device.hostname && device.hostname !== 'Unknown' ? device.hostname : device.deviceIp).toLowerCase();
}

// The list an operator actually works down: one row per device, filtered to one state when asked, and
// ordered by whichever question is being answered. Devices with nothing left after the filter are gone
// rather than shown as a zero - a filter that leaves 300 empty rows is not a filter.
function reclaimRollup(model, filter, sort) {
    var wanted = RECLAIM_STATES.indexOf(filter) === -1 ? null : filter;
    var devices = (model.devices || []).map(function (device) {
        var candidates = wanted === null ? device.candidates
            : device.candidates.filter(function (row) { return row.state === wanted; });
        return {
            deviceIp: device.deviceIp, hostname: device.hostname, totalPorts: device.totalPorts,
            stateCounts: device.stateCounts, candidates: candidates, candidateCount: candidates.length,
        };
    }).filter(function (device) { return device.candidateCount > 0; });
    devices.sort(RECLAIM_SORTS[sort] || RECLAIM_SORTS.candidates);
    return devices;
}

var RECLAIM_CSV_HEADER = ['Device IP', 'Hostname', 'Port', 'State', 'Bound (ISO)', 'Resolution (s)',
    'Confidence', 'Evidence', 'Caveats'];

// Every candidate, never the capped or filtered page: a work list that silently stops at the screen's
// edge is the failure this export exists to fix.
function reclaimCsvRows(model) {
    return [RECLAIM_CSV_HEADER].concat((model.rows || []).map(function (row) {
        return [
            row.deviceIp,
            row.hostname && row.hostname !== 'Unknown' ? row.hostname : '-',
            row.port,
            row.state,
            row.notAfter === null ? 'unbounded' : new Date(row.notAfter).toISOString(),
            row.resolution === null || row.resolution === undefined ? 'unbounded' : String(row.resolution),
            row.confidence,
            row.evidence.join(' | '),
            row.caveats.join(' | '),
        ];
    }));
}

// ---------------------------------------------------------------------------------------------
// The evaluation, its identity, and what is new since the previous crawl
// ---------------------------------------------------------------------------------------------

function allowedScopesNow() {
    var settings = window.loadSettings ? window.loadSettings() : {};
    return window.asArray(settings.allowedScopes);
}

// The firmware targets and config baseline saved in Settings (compliance.js), as the rule engine's
// `compliance` option, and their signature for the cache key: a saved target changes the answer.
function complianceNow() {
    var settings = window.loadSettings ? window.loadSettings() : {};
    return { firmwareTargets: settings.firmwareTargets, configBaseline: settings.configBaseline };
}
function complianceSignatureNow() {
    return window.Compliance ? window.Compliance.signature(complianceNow()) : '';
}

// A previous snapshot that has since been collected matches nothing, so the evaluation is redone as it
// would have been had the reference been strong.
var COLLECTED = {};
function cachedPrevious(bundle) {
    return bundle.previousRef ? (bundle.previousRef.deref() || COLLECTED) : null;
}

function diagnosticsCached(snapshot) {
    if (!snapshot) return false;
    var cached = diagnosticsCache.get(snapshot);
    return !!(cached && cached.allowedScopes.join(',') === allowedScopesNow().join(',')
        && cachedPrevious(cached) === previousSnapshotOf(snapshot) && cached.compliance === complianceSignatureNow()
        && cached.environment === environmentSignatureNow());
}

// The temperature thresholds (Settings > Health thresholds) the environment rules read.
function environmentSettingsNow() {
    return typeof window.loadSettings === 'function' ? window.loadSettings() : null;
}
function environmentSignatureNow() {
    return window.PsnmEnvironment ? window.PsnmEnvironment.signature(environmentSettingsNow()) : '';
}

function diagnosticsFor(snapshot) {
    if (!snapshot) return null;
    var scopes = allowedScopesNow();
    var previous = previousSnapshotOf(snapshot);
    var cached = diagnosticsCache.get(snapshot);
    // Keyed on the scopes too: editing the allowed scopes in Settings changes which neighbours are in
    // the fleet at all, so a cached evaluation from before the edit is an answer to a different question.
    // And on the snapshot before it: loading an earlier capture turns a cumulative error counter from
    // "nonzero since the last clear" into "rising since then", which is a different severity.
    var complianceSig = complianceSignatureNow();
    var environmentSig = environmentSignatureNow();
    if (cached && cached.allowedScopes.join(',') === scopes.join(',') && cachedPrevious(cached) === previous
        && cached.compliance === complianceSig && cached.environment === environmentSig) return cached;
    var result = window.Rules.evaluate(
        { Topology: snapshot.topology, ScanTimestamp: snapshot.scanTimestamp },
        {
            records: false, allowedScopes: scopes.length ? scopes : null,
            compliance: window.Compliance ? complianceNow() : null,
            previous: previous ? { Topology: previous.topology, ScanTimestamp: previous.scanTimestamp } : null,
            environment: environmentSettingsNow(),
        });
    var bundle = {
        result: result, graph: result.graph, allowedScopes: scopes, compliance: complianceSig, environment: environmentSig,
        // Weakly: a strong reference made each crawl's cached evaluation hold the crawl before it, so
        // every crawl a long-open page ever loaded stayed in memory after it was dropped from the list.
        previousRef: previous ? new WeakRef(previous) : null,
        byDevice: null, counts: null,
    };
    diagnosticsCache.set(snapshot, bundle);
    return bundle;
}

// The snapshot immediately before the one on screen, by capture time rather than by load order: the
// list is ordered by whichever files the operator picked, and "previous" is a fact about the crawl.
function previousSnapshotOf(snapshot) {
    if (!snapshot) return null;
    var until = Date.parse(snapshot.scanTimestamp);
    if (!isFinite(until)) return null;
    var best = null;
    var bestTime = -Infinity;
    loadedSnapshots.forEach(function (candidate) {
        if (candidate === snapshot) return;
        var time = Date.parse(candidate.scanTimestamp);
        if (!isFinite(time) || time >= until) return;
        if (time > bestTime) { bestTime = time; best = candidate; }
    });
    return best;
}

// Why a finding's absence from the other snapshot proves nothing. A rule that never evaluated a subject
// there produces no finding, exactly as a rule that evaluated it and passed does (section 2.4) - and
// reporting the first as a fixed fault is how a truncated capture becomes a clean bill of health.
function comparabilityGap(other, devicesByIp, finding) {
    var device = devicesByIp.get(String(finding.deviceIp));
    if (!device) return 'device-absent';
    if (String(device.ScanStatus) !== 'Ok') return 'scan-' + String(device.ScanStatus || 'unknown').toLowerCase();
    var stats = (other.stats || {})[finding.ruleId];
    if (!stats) return 'rule-not-run';
    var sections = diagList(device.SectionsCaptured).map(String);
    var missing = Object.keys(stats.missing || {});
    for (var i = 0; i < missing.length; i++) {
        // `far.section:` is the same datum read from the other end of an edge; this device's own capture
        // is the only thing checkable here, so an edge rule's gap is reported coarsely rather than not.
        var match = /^(?:far\.)?section:(.+)$/.exec(missing[i]);
        if (match && sections.indexOf(match[1]) === -1) return 'section-not-captured:' + match[1];
    }
    return null;
}

// What is new since the previous crawl, and what stopped being reported. Identity is rules.js's own
// finding key - ruleId, device and port - so an edge seen from both ends stays one finding.
//
// `current` and `previous` are each { result, devices }. Anything whose absence is explained by a gap
// in the other capture lands in notComparable rather than in appeared or resolved.
function findingDelta(current, previous) {
    var index = function (devices) {
        var byIp = new Map();
        diagList(devices).forEach(function (device) { byIp.set(String(device.DeviceIP), device); });
        return byIp;
    };
    var currentDevices = index(current.devices);
    var previousDevices = index(previous.devices);
    var currentFindings = diagList(current.result.findings);
    var previousFindings = diagList(previous.result.findings);
    var currentKeys = new Set(currentFindings.map(function (f) { return f.key; }));
    var previousKeys = new Set(previousFindings.map(function (f) { return f.key; }));

    var delta = { appeared: [], resolved: [], notComparable: [] };
    currentFindings.forEach(function (finding) {
        if (previousKeys.has(finding.key)) return;
        var gap = comparabilityGap(previous.result, previousDevices, finding);
        if (gap) delta.notComparable.push({ finding: finding, direction: 'appeared', reason: gap });
        else delta.appeared.push(finding);
    });
    previousFindings.forEach(function (finding) {
        if (currentKeys.has(finding.key)) return;
        var gap = comparabilityGap(current.result, currentDevices, finding);
        if (gap) delta.notComparable.push({ finding: finding, direction: 'resolved', reason: gap });
        else delta.resolved.push(finding);
    });
    var order = function (x, y) { return x.key < y.key ? -1 : x.key > y.key ? 1 : 0; };
    delta.appeared.sort(order);
    delta.resolved.sort(order);
    delta.notComparable.sort(function (x, y) { return order(x.finding, y.finding); });
    return delta;
}

// ---------------------------------------------------------------------------------------------
// Identity: one presentation of a device, everywhere on this screen
// ---------------------------------------------------------------------------------------------

var hostnameCache = new WeakMap();
// Set at the top of every paint so the renderers below can name a device the resolver handed them as a
// bare address. One screen, one identity: a hop table that says `uw-cdh-acc01` beside an endpoint table
// that says `10.20.1.10` makes the reader prove they are the same box.
var currentHostnames = new Map();

function hostnameIndex(snapshot) {
    if (!snapshot) return new Map();
    var cached = hostnameCache.get(snapshot);
    if (cached) return cached;
    var byIp = new Map();
    (snapshot.topology || []).forEach(function (device) {
        byIp.set(String(device.DeviceIP), device.Hostname === undefined ? null : device.Hostname);
    });
    hostnameCache.set(snapshot, byIp);
    return byIp;
}

function hostnameFor(ip) {
    var name = currentHostnames.get(String(ip));
    return name === undefined ? null : name;
}

// "Unknown" is the crawler's placeholder for a hostname it never read, so it is an absent name and not
// a name - printing it would replace a usable address with a word.
function identityHtml(ip, hostname) {
    var name = hostname === undefined ? hostnameFor(ip) : hostname;
    if (!name || name === 'Unknown') return esc(String(ip));
    return esc(String(name)) + ' <span class="diag-dim">(' + esc(String(ip)) + ')</span>';
}

function portLink(ip, port, innerHtml) {
    var focus = port ? ', {port: ' + JSON.stringify(String(port)) + '}' : '';
    var tab = port ? "'tab-interfaces'" : 'null';
    // The handler is JavaScript inside a double-quoted attribute, so it is escaped like any other value:
    // JSON.stringify emits double quotes, which would otherwise end the attribute mid-call and leave a
    // handler that only fails when someone clicks it.
    var handler = 'event.preventDefault(); window.goToSearchResult(' + JSON.stringify(String(ip))
        + ', ' + tab + ', activeSnapshotIndex' + focus + ');';
    return '<a href="#" class="diag-link" onclick="' + esc(handler) + '">' + innerHtml + '</a>';
}

function deviceLink(ip, hostname) {
    return portLink(ip, null, identityHtml(ip, hostname));
}

function devicePortLink(ip, port, hostname) {
    return portLink(ip, port, identityHtml(ip, hostname) + ' <code>' + esc(String(port)) + '</code>');
}

function portOnlyLink(ip, port) {
    return portLink(ip, port, '<code>' + esc(String(port)) + '</code>');
}

// One evidence value as text. Nested, because evidence is: a rule may report a list of supplicants, a
// pair of link ends or a table of counters, and String() on any of those is "[object Object]" - which is
// what a dozen rules' evidence cells said. Objects read as "key value" pairs, lists are separated by ";".
function evidenceValueText(value) {
    if (value === null || value === undefined) return 'null';
    if (Array.isArray(value)) return value.length ? value.map(evidenceValueText).join('; ') : '[]';
    if (typeof value === 'object') {
        var keys = Object.keys(value);
        if (!keys.length) return '{}';
        return keys.map(function (key) {
            var inner = value[key];
            var text = evidenceValueText(inner);
            return key + ' ' + (inner !== null && typeof inner === 'object' && !Array.isArray(inner) ? '(' + text + ')' : text);
        }).join(', ');
    }
    return String(value);
}

function evidenceText(evidence) {
    if (evidence === null || evidence === undefined) return '';
    return Object.keys(evidence).map(function (key) {
        return key + ': ' + evidenceValueText(evidence[key]);
    }).join('  ·  ');
}

// ---------------------------------------------------------------------------------------------
// What another panel can ask of this one
// ---------------------------------------------------------------------------------------------

// Findings for one device. Three readings, because "the device's findings" is two different questions:
//
//   port omitted -> every finding anchored on the device, port-scoped and device-scoped alike
//   port null    -> the DEVICE-scoped ones only (rules.js's `scope: 'device'`, anchored with a null port)
//   port named   -> the findings on that port
window.diagnosticsFindingsFor = function (snapshot, deviceIp, port) {
    if (!snapshot || !snapshot.topology || !window.Rules) return [];
    var bundle = diagnosticsFor(snapshot);
    if (!bundle) return [];
    if (!bundle.byDevice) {
        bundle.byDevice = new Map();
        diagList(bundle.result.findings).forEach(function (finding) {
            var key = String(finding.deviceIp);
            if (!bundle.byDevice.has(key)) bundle.byDevice.set(key, []);
            bundle.byDevice.get(key).push(finding);
        });
    }
    var list = bundle.byDevice.get(String(deviceIp)) || [];
    // A copy, so a caller sorting or splicing what it was handed cannot edit the memoised index.
    if (arguments.length < 3 || port === undefined) return list.slice();
    if (port === null) {
        return list.filter(function (finding) { return finding.port === null || finding.port === undefined; });
    }
    return list.filter(function (finding) { return String(finding.port) === String(port); });
};

// Whether the helpers above can answer without running a fleet-scale evaluation first.
window.diagnosticsReady = function (snapshot) {
    return !!(snapshot && snapshot.topology && window.Rules && diagnosticsCached(snapshot));
};

// For a caller on the critical path - the diagram renders at page load, and a cold evaluation there is
// a second of dead page with nowhere to put a spinner. Ask this first, draw without the findings when
// it says no, and redraw in the callback once the evaluation has happened off the critical path.
var diagnosticsWaiting = new WeakMap();

window.whenDiagnosticsReady = function (snapshot, callback) {
    if (!snapshot || !snapshot.topology || !window.Rules) return false;
    if (diagnosticsCached(snapshot)) {
        if (callback) callback(snapshot);
        return true;
    }
    var waiting = diagnosticsWaiting.get(snapshot);
    if (waiting) {
        if (callback) waiting.push(callback);
        return false;
    }
    waiting = callback ? [callback] : [];
    diagnosticsWaiting.set(snapshot, waiting);
    var idle = window.requestIdleCallback ? window.requestIdleCallback.bind(window)
        : function (fn) { return setTimeout(fn, 1); };
    idle(function () {
        diagnosticsWaiting.delete(snapshot);
        diagnosticsFor(snapshot);
        waiting.forEach(function (fn) { fn(snapshot); });
    });
    return false;
};

window.diagnosticsCounts = function (snapshot) {
    if (!snapshot || !snapshot.topology || !window.Rules) return null;
    var bundle = diagnosticsFor(snapshot);
    if (!bundle) return null;
    if (!bundle.counts) {
        var counts = { error: 0, warning: 0, info: 0 };
        diagList(bundle.result.findings).forEach(function (finding) {
            if (counts[finding.severity] === undefined) counts[finding.severity] = 0;
            counts[finding.severity] += 1;
        });
        bundle.counts = counts;
    }
    // A copy, so a caller cannot edit the memoised evaluation by editing what it was handed.
    return { error: bundle.counts.error, warning: bundle.counts.warning, info: bundle.counts.info };
};

// ---------------------------------------------------------------------------------------------
// Paint
// ---------------------------------------------------------------------------------------------

// A cold fleet-scale evaluation is ~1 s at 350 devices, synchronous, and the tab re-renders on every
// activation. The sequence number is what a deferred paint checks before it writes: a second activation
// or a snapshot switch while the engine was running makes the first paint an answer to the old question.
var diagRenderSeq = 0;
// The rendered bands, so a <details> can fill its own rows on first open instead of 852 rows going into
// the DOM eagerly inside boxes nobody opened.
var diagRuleFindings = new Map();

window.renderDiagnostics = function() {
    var host = document.getElementById('diagnostics-findings');
    var gaps = document.getElementById('diagnostics-gaps');
    var summary = document.getElementById('diagnostics-summary');
    if (!host || !gaps || !summary) return;

    var seq = ++diagRenderSeq;
    var snapshot = activeSnapshot();
    if (!snapshot) {
        summary.innerHTML = '';
        host.innerHTML = '<p class="diag-empty">No scan is loaded yet. Load a NetworkMap file or run Scan Network (left panel, Load File tab) to check it for problems.</p>';
        gaps.innerHTML = '';
        setHtml('diagnostics-delta', '');
        setHtml('diagnostics-reclaim', '');
        return;
    }

    var previous = previousSnapshotOf(snapshot);
    if (diagnosticsCached(snapshot) && (!previous || diagnosticsCached(previous))) {
        paintDiagnostics(snapshot, previous);
        return;
    }

    var pending = (previous ? snapshot.topology.length + previous.topology.length : snapshot.topology.length);
    summary.innerHTML = '<p class="diag-note diag-working">Checking ' + pending + ' switch record'
        + (pending === 1 ? '' : 's') + ' for problems&hellip;</p>';
    host.innerHTML = '';
    gaps.innerHTML = '';
    setHtml('diagnostics-delta', '');
    setHtml('diagnostics-reclaim', '');
    // rAF then a task: the frame gets the indicator onto the glass, the task runs after it is painted.
    // A bare setTimeout(0) can be serviced before the browser has painted, which shows nothing at all.
    requestAnimationFrame(function () {
        setTimeout(function () {
            if (seq !== diagRenderSeq || activeSnapshot() !== snapshot) return;
            paintDiagnostics(snapshot, previous);
        }, 0);
    });
};

function setHtml(id, html) {
    var el = document.getElementById(id);
    if (el) el.innerHTML = html;
}

function paintDiagnostics(snapshot, previous) {
    var host = document.getElementById('diagnostics-findings');
    var gaps = document.getElementById('diagnostics-gaps');
    var summary = document.getElementById('diagnostics-summary');
    if (!host || !gaps || !summary) return;

    currentHostnames = hostnameIndex(snapshot);
    var bundle = diagnosticsFor(snapshot);
    var result = bundle.result;
    var bands = groupFindings(result);
    var counted = {};
    DIAG_SEVERITY_ORDER.forEach(function (severity) {
        var band = bands.find(function (entry) { return entry.severity === severity; });
        counted[severity] = band ? band.count : 0;
    });
    var histogram = missingHistogram(result);
    var refusals = sectionRefusals(snapshot.topology);
    var unevaluated = histogram.reduce(function (sum, row) { return sum + row.notEvaluated; }, 0);

    var scanned = result.subjectCounts;
    summary.innerHTML = ''
        + '<div class="fleet-stats-grid" style="grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); margin-bottom: 14px;">'
        + DIAG_SEVERITY_ORDER.map(function (severity) {
            // The stat card's own vocabulary is `critical`/`warn`, not the `--tier` one below it.
            var card = { error: 'critical', warning: 'warn', info: '' }[severity];
            return '<div class="fleet-stat-card ' + (counted[severity] ? card : '') + '" title="' + esc(DIAG_SEVERITY_HELP[severity]) + '">'
                + '<div class="stat-value">' + counted[severity] + '</div>'
                + '<div class="stat-label">' + DIAG_SEVERITY_PLURAL[severity] + '</div></div>';
        }).join('')
        + '<div class="fleet-stat-card" title="How many different checks were run against this scan."><div class="stat-value">' + result.rules.length + '</div><div class="stat-label">Checks run</div></div>'
        + '<div class="fleet-stat-card" title="Ports, switches and links a check could not look at because data was missing. See &quot;Checks that couldn&#39;t run everywhere&quot; below.">'
        + '<div class="stat-value">' + unevaluated.toLocaleString('en-US') + '</div><div class="stat-label">Couldn&#39;t check</div></div>'
        + '</div>'
        + '<p class="diag-note">Checked ' + scanned.port.toLocaleString('en-US') + ' ports, ' + scanned.device + ' switches and '
        + scanned.edge + ' link ends with ' + result.rules.length + ' checks. A check with no problems listed either passed'
        + ' or couldn&#39;t run; the table further down shows which.</p>'
        + (bundle.allowedScopes.length ? '' : '<p class="diag-callout">Allowed Scopes is empty in Settings, so checks that need to'
            + ' know which neighbours belong to your network couldn&#39;t run. Add your management address prefixes under'
            + ' Settings &rarr; Allowed Scopes to turn them on.</p>');

    diagRuleFindings = new Map();
    diagDeviceFindings = new Map();
    diagCurrentBands = bands;
    host.innerHTML = diagFindingsControls(result.findings.length) + diagFindingsHtml(bands, result.findings);

    var refusalHtml = !refusals.length ? '' : '<p class="diag-note">Some switches refused a command, so the checks that'
        + ' read it had nothing to look at there (this is normal for features a model does not have): '
        + refusals.map(function (entry) {
            var command = window.FindingText ? window.FindingText.SECTION_COMMANDS[entry.section] : null;
            return '<span title="' + esc(entry.message) + '">&quot;' + esc(command || entry.section) + '&quot; on '
                + entry.devices + ' switch' + (entry.devices === 1 ? '' : 'es') + '</span>';
        }).join('; ')
        + '.</p>';

    gaps.innerHTML = refusalHtml + (!histogram.length
        ? '<p class="diag-empty">Every check could look at everything it needed.</p>'
        : '<table class="diag-table"><thead><tr><th>Check</th><th title="Problems this check found">Problems found</th>'
            + '<th title="Ports, switches or links the check could look at">Checked</th>'
            + '<th title="Ports, switches or links the check could not look at">Couldn&#39;t check</th><th>Why</th></tr></thead><tbody>'
            + histogram.map(function (row) {
                return '<tr><td><span title="' + esc(row.ruleId) + '">' + esc(ruleTitle(row.ruleId)) + '</span></td><td>' + row.fired
                    + '</td><td>' + row.evaluated.toLocaleString('en-US') + '</td><td>' + row.notEvaluated.toLocaleString('en-US')
                    + '</td><td class="diag-evidence">'
                    + row.missing.map(function (entry) {
                        return '<span title="' + esc(entry.datum) + '">' + esc(missingReasonText(entry.datum)) + '</span> '
                            + '<span class="diag-dim">(' + entry.count.toLocaleString('en-US') + (entry.count === 1 ? ' case' : ' cases') + ')</span>';
                    }).join('<br>')
                    + '</td></tr>';
            }).join('')
            + '</tbody></table>');

    renderDelta(snapshot, previous);
    renderReclaim(snapshot);
}

// ---- Findings list: by switch (default) or by problem type ----

var DIAG_SEVERITY_PLURAL = { error: 'Errors', warning: 'Warnings', info: 'Info' };
var DIAG_SEVERITY_HELP = {
    error: 'Errors: something is broken or about to break. Fix these first.',
    warning: 'Warnings: something is wrong or risky, but traffic is probably still flowing.',
    info: 'Info: worth knowing; often normal or historical.',
};
var DIAG_SEVERITY_RANK = { error: 0, warning: 1, info: 2 };

// Kept across re-renders, like the reclaim filter: a choice that resets itself on the way back from
// the drawer is a choice nobody makes twice.
var diagGroupBy = 'device';
var diagSeverityFilter = 'all';
var diagDeviceFindings = new Map();
var diagCurrentBands = [];
var diagOpenDevices = new Set();

window.diagSetGroupBy = function (value) {
    diagGroupBy = value === 'rule' ? 'rule' : 'device';
    var snapshot = activeSnapshot();
    if (snapshot && diagnosticsCached(snapshot)) window.renderDiagnostics();
};

window.diagSetSeverityFilter = function (value) {
    diagSeverityFilter = ['all', 'warning', 'error'].indexOf(value) === -1 ? 'all' : value;
    var snapshot = activeSnapshot();
    if (snapshot && diagnosticsCached(snapshot)) window.renderDiagnostics();
};

function severityShown(severity) {
    if (diagSeverityFilter === 'error') return severity === 'error';
    if (diagSeverityFilter === 'warning') return severity === 'error' || severity === 'warning';
    return true;
}

function ruleTitle(ruleId) {
    return window.FindingText ? window.FindingText.title(ruleId) : String(ruleId);
}

function missingReasonText(datum) {
    return window.FindingText ? window.FindingText.missingReason(datum) : String(datum);
}

// What FindingText needs to name things: a switch by hostname, a VLAN by tag and name.
window.findingTextContext = function () {
    return {
        name: function (ip) { var n = hostnameFor(ip); return n && n !== 'Unknown' ? n : null; },
        vlan: function (tag) {
            if (typeof allVlans === 'undefined' || !allVlans || !allVlans.get) return null;
            var n = allVlans.get(String(tag));
            return n && n !== 'Unknown' ? n : null;
        },
    };
};

function findingSummaryText(finding) {
    return window.FindingText ? window.FindingText.summary(finding, window.findingTextContext())
        : (finding.title || finding.ruleId);
}

function severityPill(severity) {
    return '<span class="sev-pill sev-' + esc(severity) + '">' + esc(DIAG_SEVERITY_LABEL[severity] || severity) + '</span>';
}

function diagFindingsControls(total) {
    var option = function (value, label, selected) {
        return '<option value="' + value + '"' + (selected === value ? ' selected' : '') + '>' + label + '</option>';
    };
    return '<div class="diag-controls">'
        + '<label>Group by: <select onchange="window.diagSetGroupBy(this.value)">'
        + option('device', 'Switch', diagGroupBy) + option('rule', 'Problem type', diagGroupBy) + '</select></label>'
        + '<label>Show: <select onchange="window.diagSetSeverityFilter(this.value)">'
        + option('all', 'Everything', diagSeverityFilter) + option('warning', 'Errors and warnings', diagSeverityFilter)
        + option('error', 'Errors only', diagSeverityFilter) + '</select></label>'
        + '</div>';
}

// Switches ordered by how bad their worst problems are: errors, then warnings, then info, then name.
function groupFindingsByDevice(findings) {
    var byIp = new Map();
    diagList(findings).forEach(function (finding) {
        var ip = String(finding.deviceIp);
        if (!byIp.has(ip)) byIp.set(ip, { deviceIp: ip, hostname: finding.hostname, counts: { error: 0, warning: 0, info: 0 }, findings: [] });
        var entry = byIp.get(ip);
        entry.counts[finding.severity] = (entry.counts[finding.severity] || 0) + 1;
        entry.findings.push(finding);
    });
    var devices = Array.from(byIp.values());
    devices.forEach(function (device) {
        device.findings.sort(function (x, y) {
            return (DIAG_SEVERITY_RANK[x.severity] - DIAG_SEVERITY_RANK[y.severity])
                || String(x.port || '').localeCompare(String(y.port || ''), 'en', { numeric: true })
                || (x.ruleId < y.ruleId ? -1 : x.ruleId > y.ruleId ? 1 : 0);
        });
    });
    var name = function (d) { return String(d.hostname && d.hostname !== 'Unknown' ? d.hostname : d.deviceIp).toLowerCase(); };
    devices.sort(function (x, y) {
        return (y.counts.error - x.counts.error) || (y.counts.warning - x.counts.warning)
            || (y.counts.info - x.counts.info) || (name(x) < name(y) ? -1 : name(x) > name(y) ? 1 : 0);
    });
    return devices;
}

function countWords(counts) {
    return DIAG_SEVERITY_ORDER.filter(function (s) { return counts[s] && severityShown(s); }).map(function (s) {
        return '<span class="sev-count sev-' + s + '">' + counts[s] + ' ' + (counts[s] === 1 ? DIAG_SEVERITY_LABEL[s].toLowerCase()
            : { error: 'errors', warning: 'warnings', info: 'info' }[s]) + '</span>';
    }).join(' ');
}

function diagFindingsHtml(bands, findings) {
    if (!diagList(findings).length) return '<p class="diag-empty">No problems found in this scan. Checks that couldn&#39;t run are listed further down.</p>';
    if (diagGroupBy === 'rule') return diagFindingsByRuleHtml(bands);
    var devices = groupFindingsByDevice(findings).filter(function (device) {
        return device.findings.some(function (f) { return severityShown(f.severity); });
    });
    if (!devices.length) return '<p class="diag-empty">Nothing at this level. Choose &quot;Everything&quot; to see the info items.</p>';
    return '<p class="diag-note">' + devices.length + ' switch' + (devices.length === 1 ? '' : 'es')
        + ', worst first. Switches with errors start open; click a switch to see its problems.</p>'
        + devices.map(function (device) {
            var shown = device.findings.filter(function (f) { return severityShown(f.severity); });
            diagDeviceFindings.set(device.deviceIp, shown);
            var worst = shown[0].severity;
            var open = diagOpenDevices.has(device.deviceIp) || (!diagOpenDevices.size && device.counts.error > 0);
            return '<details class="diag-dev sev-edge-' + worst + '" data-device="' + esc(device.deviceIp) + '"'
                + (open ? ' open' : '') + ' ontoggle="window.diagFillDevice(this)"><summary>'
                + '<span class="diag-dev-name">' + identityHtml(device.deviceIp, device.hostname) + '</span> '
                + countWords(device.counts) + '</summary>'
                + '<div class="diag-items">' + (open ? shown.map(findingItemHtml).join('') : '') + '</div></details>';
        }).join('');
}

function diagFindingsByRuleHtml(bands) {
    var shownBands = bands.filter(function (band) { return severityShown(band.severity); });
    if (!shownBands.length) return '<p class="diag-empty">Nothing at this level. Choose &quot;Everything&quot; to see the info items.</p>';
    return shownBands.map(function (band) {
        return '<div class="diag-band">'
            + '<h4 class="diag-band-title">' + severityPill(band.severity) + ' ' + band.count + ' '
            + (band.count === 1 ? 'problem' : 'problems') + '</h4>'
            + band.rules.map(function (entry) {
                diagRuleFindings.set(entry.ruleId + '|' + band.severity, entry.findings);
                // The rows are written by diagFillRule on first open: a fleet evaluation produces
                // hundreds of them and they all live inside boxes that start closed.
                var hint = window.FindingText ? window.FindingText.hint(entry.ruleId) : '';
                return '<details class="diag-rule" data-rule="' + esc(entry.ruleId) + '" data-severity="' + esc(band.severity) + '"'
                    + ' ontoggle="window.diagFillRule(this)"><summary><span class="diag-badge">'
                    + entry.findings.length + '</span> ' + esc(ruleTitle(entry.ruleId))
                    + ' <span class="diag-layer" title="Network layer this check looks at">' + esc(DIAG_LAYER_LABEL[entry.layer] || entry.layer) + '</span></summary>'
                    + (hint ? '<p class="diag-hint"><b>What to check:</b> ' + esc(hint) + '</p>' : '')
                    + '<table class="diag-table"><thead><tr><th>Switch</th><th>Port</th><th>What was found</th></tr></thead>'
                    + '<tbody></tbody></table></details>';
            }).join('')
            + '</div>';
    }).join('');
}

// The tag beside a rule: the network layer it reads, or for the compliance rules the policy it judges.
var DIAG_LAYER_LABEL = { L1: 'Layer 1', L2: 'Layer 2', L3: 'Layer 3', Firmware: 'Firmware', Config: 'Config baseline' };

// One finding: the sentence, what to check, and the measured values behind it on request.
function findingItemHtml(finding) {
    var ft = window.FindingText;
    var hint = ft ? ft.hint(finding.ruleId) : '';
    var details = ft ? ft.details(finding) : [];
    return '<div class="diag-item">'
        + '<div class="diag-item-head">' + severityPill(finding.severity)
        + (finding.port ? ' ' + portOnlyLink(finding.deviceIp, finding.port) : ' <span class="diag-dim">whole switch</span>')
        + ' <span class="diag-item-text">' + esc(findingSummaryText(finding)) + '</span>'
        + (finding.category ? ' <span class="diag-layer" title="Compliance check: judged against the policy in Settings">' + esc(DIAG_LAYER_LABEL[finding.layer] || finding.category) + '</span>' : '')
        + '</div>'
        + (hint ? '<div class="diag-hint"><b>What to check:</b> ' + esc(hint) + '</div>' : '')
        + '<details class="diag-more"><summary>Details</summary><dl class="diag-dl">'
        + details.map(function (row) { return '<dt>' + esc(row.label) + '</dt><dd>' + esc(row.value) + '</dd>'; }).join('')
        + '<dt>Check</dt><dd>' + esc(ruleTitle(finding.ruleId)) + ' <code class="diag-token">' + esc(finding.ruleId) + '</code></dd>'
        + '</dl></details></div>';
}

window.diagFillDevice = function (details) {
    if (!details) return;
    var ip = details.getAttribute('data-device');
    if (details.open) diagOpenDevices.add(ip); else diagOpenDevices.delete(ip);
    if (!details.open) return;
    var body = details.querySelector('.diag-items');
    if (!body || body.childElementCount) return;
    body.innerHTML = (diagDeviceFindings.get(ip) || []).map(findingItemHtml).join('');
};

function findingRowsHtml(findings) {
    return findings.map(function (finding) {
        var details = window.FindingText ? window.FindingText.details(finding) : [];
        return '<tr><td>' + deviceLink(finding.deviceIp, finding.hostname) + '</td>'
            + '<td>' + (finding.port ? portOnlyLink(finding.deviceIp, finding.port) : '<span class="diag-dim">whole switch</span>') + '</td>'
            + '<td>' + esc(findingSummaryText(finding))
            + (details.length ? '<details class="diag-more"><summary>Details</summary><dl class="diag-dl">'
                + details.map(function (row) { return '<dt>' + esc(row.label) + '</dt><dd>' + esc(row.value) + '</dd>'; }).join('')
                + '</dl></details>' : '')
            + '</td></tr>';
    }).join('');
}

window.diagFillRule = function (details) {
    if (!details || !details.open) return;      // ontoggle fires on close too
    var body = details.querySelector('tbody');
    if (!body || body.childElementCount) return;
    body.innerHTML = findingRowsHtml(diagRuleFindings.get(details.getAttribute('data-rule') + '|' + details.getAttribute('data-severity')) || []);
};

// ---- Finding delta between crawls ----

var DELTA_REASON_TEXT = {
    'device-absent': 'the switch is not in the other scan',
    'rule-not-run': 'this check did not run on the other scan',
};

function deltaReasonText(reason) {
    if (DELTA_REASON_TEXT[reason]) return DELTA_REASON_TEXT[reason];
    var section = /^section-not-captured:(.+)$/.exec(reason);
    if (section) {
        var command = window.FindingText ? window.FindingText.SECTION_COMMANDS[section[1]] : null;
        return 'the "' + (command || section[1]) + '" output was missing from that switch in the other scan, so the check had nothing to read';
    }
    var scan = /^scan-(.+)$/.exec(reason);
    if (scan) return 'the other scan did not fully scan this switch (status: ' + scan[1] + ')';
    return reason;
}

function deltaRowsHtml(findings) {
    return findings.map(function (finding) {
        return '<tr><td>' + severityPill(finding.severity) + '</td>'
            + '<td>' + deviceLink(finding.deviceIp, finding.hostname) + '</td>'
            + '<td>' + (finding.port ? portOnlyLink(finding.deviceIp, finding.port) : '<span class="diag-dim">whole switch</span>') + '</td>'
            + '<td>' + esc(findingSummaryText(finding)) + '</td></tr>';
    }).join('');
}

function deltaTable(title, tier, findings) {
    return '<h5 class="diag-delta-head tier-' + tier + '">' + esc(title) + ' &middot; ' + findings.length + '</h5>'
        + (!findings.length ? '<p class="diag-empty">None.</p>'
            : '<table class="diag-table"><thead><tr><th>Severity</th><th>Switch</th><th>Port</th><th>What</th></tr></thead><tbody>'
                + deltaRowsHtml(findings) + '</tbody></table>');
}

function renderDelta(snapshot, previous) {
    var host = document.getElementById('diagnostics-delta');
    if (!host) return;
    if (!previous) {
        host.innerHTML = '<p class="diag-empty">'
            + (loadedSnapshots.length > 1
                ? 'No scan older than this one is loaded, so there is nothing to compare it with.'
                : 'Only one scan is loaded, so there is nothing to compare it with.')
            + ' Load an earlier NetworkMap file as well (Load Folder of Snapshots) to see what changed.</p>';
        return;
    }
    var delta = findingDelta(
        { result: diagnosticsFor(snapshot).result, devices: snapshot.topology },
        { result: diagnosticsFor(previous).result, devices: previous.topology });

    var when = function (s) {
        var ms = Date.parse(s.scanTimestamp);
        return isFinite(ms) ? window.formatDateTime(ms) : s.sourceFile;
    };
    host.innerHTML = '<p class="diag-note">Compared with the scan of ' + esc(when(previous)) + ', problem by problem on each switch and port.</p>'
        + deltaTable('New since the previous scan', 'crit', delta.appeared)
        + deltaTable('Gone since the previous scan', 'ok', delta.resolved)
        + '<h5 class="diag-delta-head">Can&#39;t compare &middot; ' + delta.notComparable.length + '</h5>'
        + (!delta.notComparable.length
            ? '<p class="diag-empty">Every difference above is a real change in the network, not a gap in what was collected.</p>'
            : '<p class="diag-note">These problems appear in only one of the two scans, but the other scan was missing the data'
                + ' to check them, so they are neither new nor fixed.</p>'
              + '<table class="diag-table"><thead><tr><th>Seen in</th><th>Problem</th><th>Switch</th><th>Port</th><th>Why it can&#39;t be compared</th></tr></thead><tbody>'
              + delta.notComparable.map(function (entry) {
                  return '<tr><td>' + (entry.direction === 'appeared' ? 'this scan only' : 'the previous scan only') + '</td>'
                      + '<td>' + esc(ruleTitle(entry.finding.ruleId)) + '</td>'
                      + '<td>' + deviceLink(entry.finding.deviceIp, entry.finding.hostname) + '</td>'
                      + '<td>' + (entry.finding.port ? portOnlyLink(entry.finding.deviceIp, entry.finding.port) : '<span class="diag-dim">whole switch</span>') + '</td>'
                      + '<td class="diag-evidence">' + esc(deltaReasonText(entry.reason)) + '</td></tr>';
              }).join('')
              + '</tbody></table>');
}

// ---- Ports to reclaim ----

var LAST_USED_LABEL = {
    NEVER_USED_THIS_EPOCH: 'Never used',
    IDLE_SINCE: 'Idle',
    TRANSMITTER_PRESENT: 'Device attached, no real traffic',
    ACTIVE_NOW: 'In use',
    DISABLED: 'Disabled',
    UNKNOWN: 'Couldn\'t tell',
};

var LAST_USED_HELP = {
    NEVER_USED_THIS_EPOCH: 'No traffic at all since the counters started (boot or last clear).',
    IDLE_SINCE: 'Carried traffic once, but nothing since the date shown.',
    TRANSMITTER_PRESENT: 'Something is plugged in and powered, but it sends almost nothing.',
    ACTIVE_NOW: 'Carrying traffic.',
    DISABLED: 'Turned off in the configuration; not listed below.',
    UNKNOWN: 'Counter data was missing, so usage could not be worked out.',
};

// The interval in words. notAfter is an UPPER bound - "not used since at least here" - so it is
// rendered as an age rather than as a date, which is the only reading that does not invite being
// mistaken for a timestamp.
window.lastUsedText = function (result) {
    if (!result) return '-';
    var label = LAST_USED_LABEL[result.state] || result.state;
    if (result.state === 'UNKNOWN') return label;
    if (result.state === 'ACTIVE_NOW' || result.state === 'DISABLED') return label;
    if (result.lastActive.notAfter === null) return label;
    // formatAge already ends in "ago".
    var age = window.formatAge ? window.formatAge(Date.now() - result.lastActive.notAfter) : null;
    if (!age) return label;
    // For NEVER_USED the upper bound IS the epoch start, so the sentence is about the epoch and not
    // about a last sighting there never was.
    if (result.state === 'NEVER_USED_THIS_EPOCH') return label + ' &middot; no traffic since counting began ' + age;
    // TRANSMITTER_PRESENT saw something; IDLE_SINCE saw nothing. Same bound, opposite sentence, and
    // reading the second onto the first is how a powered device becomes a port nobody dares unplug.
    return label + (result.state === 'TRANSMITTER_PRESENT'
        ? ' &middot; last seen ' + age
        : ' &middot; no traffic since ' + age);
};

function resolutionText(seconds) {
    if (seconds === null || seconds === undefined) return 'open-ended';
    if (seconds < 120) return Math.round(seconds) + ' s';
    if (seconds < 7200) return Math.round(seconds / 60) + ' min';
    if (seconds < 172800) return Math.round(seconds / 3600) + ' h';
    return Math.round(seconds / 86400) + ' d';
}

// Controls outlive the paint: renderDiagnostics runs again on every tab activation and a filter that
// resets itself on the way back from the drawer is a filter nobody uses twice.
var reclaimFilter = 'ALL';
var reclaimSort = 'candidates';
var reclaimOpen = new Set();
var reclaimModelCache = null;

window.diagReclaimFilter = function (value) {
    reclaimFilter = value;
    var snapshot = activeSnapshot();
    if (snapshot) renderReclaim(snapshot);
};

window.diagReclaimSort = function (value) {
    reclaimSort = value;
    var snapshot = activeSnapshot();
    if (snapshot) renderReclaim(snapshot);
};

// Rows on first open, for the same reason the findings do it: 1,419 candidates is 1,419 table rows
// going into the DOM inside boxes that start closed.
var reclaimRowsByDevice = new Map();

window.diagReclaimToggle = function (details) {
    var ip = details.getAttribute('data-device');
    if (details.open) reclaimOpen.add(ip);
    else reclaimOpen.delete(ip);
    if (!details.open) return;
    var body = details.querySelector('tbody');
    if (!body || body.childElementCount) return;
    body.innerHTML = (reclaimRowsByDevice.get(ip) || []).map(reclaimRowHtml).join('');
};

function reclaimRowHtml(row) {
    return '<tr><td>' + portOnlyLink(row.deviceIp, row.port) + '</td>'
        + '<td>' + window.lastUsedText({ state: row.state, lastActive: { notAfter: row.notAfter } }) + '</td>'
        + '<td>' + esc(resolutionText(row.resolution)) + '</td>'
        + '<td>' + esc(row.confidence) + '</td>'
        + '<td class="diag-evidence">' + row.evidence.map(esc).join('<br>')
        + (row.caveats.length ? '<br><span class="diag-dim">' + row.caveats.map(esc).join('; ') + '</span>' : '')
        + '</td></tr>';
}

window.exportReclaimCsv = function () {
    if (!reclaimModelCache) return;
    if (typeof downloadCsv !== 'function') return;
    // Every candidate, not the filtered or expanded page - see reclaimCsvRows.
    downloadCsv('ports_to_reclaim.csv', reclaimCsvRows(reclaimModelCache));
};

function reclaimDeviceSummary(device) {
    var parts = RECLAIM_STATES
        .filter(function (state) { return device.stateCounts[state]; })
        .map(function (state) {
            return device.stateCounts[state] + ' ' + LAST_USED_LABEL[state].toLowerCase();
        });
    return parts.join(', ');
}

function renderReclaim(snapshot) {
    var host = document.getElementById('diagnostics-reclaim');
    if (!host) return;
    currentHostnames = hostnameIndex(snapshot);
    var model = reclaimModel(snapshot);
    reclaimModelCache = model;
    if (!model) { host.innerHTML = '<p class="diag-empty">Port usage history isn&#39;t available for this scan.</p>'; return; }

    var counts = model.counts;
    var summary = Object.keys(LAST_USED_LABEL).map(function (state) {
        return '<div class="fleet-stat-card' + (state === 'NEVER_USED_THIS_EPOCH' && counts[state] ? ' warn' : '') + '" title="' + esc(LAST_USED_HELP[state] || '') + '">'
            + '<div class="stat-value">' + (counts[state] || 0) + '</div>'
            + '<div class="stat-label">' + LAST_USED_LABEL[state] + '</div></div>';
    }).join('');

    var option = function (value, label, selected) {
        return '<option value="' + value + '"' + (selected === value ? ' selected' : '') + '>' + label + '</option>';
    };
    var controls = '<div class="diag-controls">'
        + '<label>State: <select onchange="window.diagReclaimFilter(this.value)">'
        + option('ALL', 'All candidates', reclaimFilter)
        + RECLAIM_STATES.map(function (state) { return option(state, esc(LAST_USED_LABEL[state]), reclaimFilter); }).join('')
        + '</select></label>'
        + '<label>Sort by: <select onchange="window.diagReclaimSort(this.value)">'
        + option('candidates', 'Most unused ports', reclaimSort)
        + option('fraction', 'Largest share of the switch', reclaimSort)
        + option('oldest', 'Unused the longest', reclaimSort)
        + option('device', 'Switch name', reclaimSort)
        + '</select></label>'
        + '<button type="button" style="width:auto; margin:0; padding:5px 10px;"'
        + ' onclick="window.exportReclaimCsv()" title="Download every unused port as a spreadsheet, whatever the filter">Export unused ports (CSV)</button>'
        + '</div>';

    var devices = reclaimRollup(model, reclaimFilter, reclaimSort);
    var listed = devices.reduce(function (sum, device) { return sum + device.candidateCount; }, 0);

    host.innerHTML = ''
        + '<div class="fleet-stats-grid" style="grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); margin-bottom: 14px;">'
        + summary + '</div>'
        + '<p class="diag-note">A port counts as <em>In use</em> when its traffic between two scans is above a '
        + esc(lastUsedFloorText()) + '. Below that, a port with something attached shows as <em>Device attached, no real traffic</em>.'
        + ' You can change these limits in Settings.</p>'
        + controls
        + (!model.rows.length
            ? '<p class="diag-empty">Every port in the loaded scans is either carrying traffic or disabled.</p>'
            : !devices.length
                ? '<p class="diag-empty">No switch has a port in that state.</p>'
                : '<p class="diag-note">' + listed + ' unused port' + (listed === 1 ? '' : 's') + ' on ' + devices.length + ' switch'
                    + (devices.length === 1 ? '' : 'es')
                    + (reclaimFilter === 'ALL' ? '' : ', showing only &quot;' + esc(LAST_USED_LABEL[reclaimFilter]) + '&quot;')
                    + '. The CSV export includes all ' + model.rows.length + ' regardless of the filter.</p>'
                  + devices.map(function (device) {
                      reclaimRowsByDevice.set(device.deviceIp, device.candidates);
                      var open = reclaimOpen.has(device.deviceIp);
                      return '<details class="diag-rollup" data-device="' + esc(device.deviceIp) + '"'
                          + ' ontoggle="window.diagReclaimToggle(this)"' + (open ? ' open' : '') + '>'
                          + '<summary><span class="diag-badge tier-warn">' + device.candidateCount + '</span> '
                          + identityHtml(device.deviceIp, device.hostname)
                          // The count is what the filter left; the breakdown is always the device's own
                          // full picture, so the lead-in has to say which is which.
                          + ' <span class="diag-dim">&mdash; ' + device.candidateCount + ' of ' + device.totalPorts
                          + (reclaimFilter === 'ALL' ? ' ports: ' : ' ports match; the device has ')
                          + esc(reclaimDeviceSummary(device)) + '</span></summary>'
                          + '<table class="diag-table"><thead><tr><th>Port</th><th>State</th>'
                          + '<th title="How precise the date is. Usually the gap between the loaded scans.">Accurate to</th>'
                          + '<th>Confidence</th><th>Based on</th></tr></thead><tbody>'
                          // A device the reader had already opened keeps its rows across the re-render.
                          + (open ? device.candidates.map(reclaimRowHtml).join('') : '')
                          + '</tbody></table></details>';
                  }).join(''));
}

// ---- Path query (sections 6.1, 6.2, 6.4) ----

// The path engine's and resolver's status words, as a reader would say them.
var RESOLUTION_STATUS_TEXT = {
    FOUND: 'found at', NOT_FOUND: 'not found in this scan', AMBIGUOUS: 'found in more than one place:',
    TRANSIT_ONLY: 'only seen passing through switch links, so its own port is unknown',
};
var PATH_STATUS_TEXT = { PATH: 'Path found', AMBIGUOUS: 'More than one possible path', NO_PATH: 'No path' };
var HOP_CONFIDENCE_TEXT = {
    VERIFIED: ['Confirmed', 'The link carries this VLAN and spanning tree is forwarding on both ends for it.'],
    VLAN_ONLY: ['VLAN confirmed', 'The link carries this VLAN; spanning tree runs one instance for all VLANs, so it cannot confirm this VLAN specifically.'],
    NO_STP_INSTANCE: ['VLAN confirmed, no spanning tree', 'The link carries this VLAN and no spanning-tree instance covers it.'],
    PHYSICAL_ONLY: ['Cable only', 'The two switches are connected, but VLAN or spanning-tree data was missing, so the VLAN could not be confirmed on this link.'],
    INFERRED: ['Inferred', 'Worked out from MAC tables rather than read from the switches.'],
    UNVERIFIED: ['Not confirmed', 'The spanning-tree state on this link could not be read as forwarding.'],
};
function confidenceHtml(value) {
    var entry = HOP_CONFIDENCE_TEXT[value];
    return entry ? '<span title="' + esc(entry[1]) + '">' + esc(entry[0]) + '</span>' : esc(value);
}
var STP_STATE_TEXT = { FWD: 'forwarding', BLK: 'blocking', DIS: 'disabled', LRN: 'learning', LST: 'listening' };
var STP_ROLE_TEXT = { ROOT: 'root port', DESG: 'designated', ALT: 'alternate', BKUP: 'backup', DIS: 'disabled' };
var STP_KIND_TEXT = { NOT_CAPTURED: 'not collected', NO_INSTANCE: 'no spanning tree' };

function stpScopeHtml(detail, withRole) {
    if (!detail.key) return '<span class="diag-dim">' + esc(STP_KIND_TEXT[detail.kind] || detail.kind) + '</span>';
    var state = detail.state ? (STP_STATE_TEXT[String(detail.state).toUpperCase()] || detail.state) : 'state unknown';
    var role = withRole && detail.role ? ', ' + (STP_ROLE_TEXT[String(detail.role).toUpperCase()] || detail.role) : '';
    return '<span title="' + esc(detail.key + ' ' + (detail.state || '?') + (withRole ? '/' + (detail.role || '?') : '')) + '">'
        + esc(detail.key + ': ' + state + role) + '</span>';
}

function resolutionSummary(resolution, label) {
    // Through the same renderer as every other device on this screen: a resolver answer printed as a
    // bare address one line above a hop table full of hostnames is the identity flip this screen had.
    var where = resolution.locations.map(function (place) {
        var parts = place.split('|');
        return parts[1] ? devicePortLink(parts[0], parts[1]) : deviceLink(parts[0]);
    });
    var interpretations = resolution.interpretations.length
        ? ' title="Matched as: ' + esc(resolution.interpretations.join(', ')) + '"' : '';
    return '<div class="diag-resolution"><strong>' + esc(label) + ':</strong> <span' + interpretations + '>' + esc(resolution.query) + '</span>'
        + ' &mdash; <span class="diag-status">' + esc(RESOLUTION_STATUS_TEXT[resolution.status] || resolution.status) + '</span>'
        + (where.length ? ' ' + where.join(', ') : '')
        + (resolution.notes.length ? '<div class="diag-notes">' + notesHtml(resolution.notes) + '</div>' : '')
        + '</div>';
}

// The VLAN the operator did not type. A tag is required (a path is per VLAN and `NaN` would fabricate
// an absence), so it is taken from the resolved client's own sighting when there is exactly one - and
// left null, to be refused, when the evidence does not agree.
function inferVlanTag(resolution) {
    var tags = new Set();
    (resolution.matches || []).forEach(function (match) {
        if (match.transit) return;
        if (match.vlanTag === null || match.vlanTag === undefined) return;
        var tag = Number(match.vlanTag);
        if (isFinite(tag)) tags.add(tag);
    });
    return tags.size === 1 ? Array.from(tags)[0] : null;
}

// The one place the resolver's answer becomes path arguments, kept out of the paint so it can be
// tested: which (device, port) each end resolved to, or why neither can be used.
//
// `vlanSource` records where the tag came from. An inferred tag is a fact about one endpoint's own
// sighting, not about the question the operator asked, and the status line has to say so.
function pathPanelModel(fromResolution, toResolution, requestedTag) {
    var model = { ready: false, from: null, to: null, vlanTag: null, notes: [], vlanSource: null };
    [[fromResolution, 'from'], [toResolution, 'to']].forEach(function (pair) {
        var resolution = pair[0];
        if (resolution.status === 'FOUND') {
            var parts = resolution.locations[0].split('|');
            // G1 needs the endpoint's own MAC, which only the resolver knows. Taken from the match at
            // this location and only when the location has exactly one: two MACs behind one port is an
            // endpoint question, and verifying a path against a guess between them is worse than not
            // verifying it.
            var here = (resolution.matches || []).filter(function (match) {
                return match.mac && (match.deviceIp + '|' + match.port) === resolution.locations[0];
            });
            var macs = here.map(function (match) { return match.mac; })
                .filter(function (mac, index, all) { return all.indexOf(mac) === index; });
            model[pair[1]] = { ip: parts[0], port: parts[1] || null, mac: macs.length === 1 ? macs[0] : null };
            return;
        }
        model.notes.push(pair[1] + '-endpoint-' + resolution.status.toLowerCase().replace(/_/g, '-'));
    });
    var typed = !(requestedTag === null || requestedTag === undefined || requestedTag === '');
    var fromTag = inferVlanTag(fromResolution);
    var inferredEnd = fromTag === null ? 'to' : 'from';
    var inferred = fromTag === null ? inferVlanTag(toResolution) : fromTag;
    var tag = typed ? Number(requestedTag) : inferred;
    // VLAN 0 is the priority-tag value, never a membership: a typed 0 is no VLAN given, and saying so
    // here keeps the panel from heading its refusal "in VLAN 0".
    if (tag === null || !isFinite(tag) || tag < 1) model.notes.push('no-vlan-given');
    else {
        model.vlanTag = tag;
        model.vlanSource = typed
            ? { inferred: false, endpoint: null, query: null }
            : {
                inferred: true, endpoint: inferredEnd,
                query: (inferredEnd === 'from' ? fromResolution : toResolution).query,
            };
    }
    model.ready = !!(model.from && model.to && model.vlanTag !== null);
    return model;
}

// G1 on screen. Every mark is labelled with the direction it belongs to, and CONTRADICTED is spelled
// out rather than symbolised: it means the forwarding plane disagrees with the path above it, which is
// the one answer on this table nobody may skim past.
var MAC_EVIDENCE_TEXT = {
    CONFIRMED: 'confirmed &#10003;',
    CONTRADICTED: 'CONTRADICTED &#10007;',
    ABSENT: 'not learned',
    UNMEASURED: 'not checked',
};
var MAC_DIRECTION_TEXT = { target: 'towards', source: 'back' };

function macEvidenceCell(hop) {
    return ['target', 'source'].map(function (direction) {
        var evidence = hop.macEvidence ? hop.macEvidence[direction] : null;
        var state = evidence ? evidence.state : 'UNMEASURED';
        var detail = !evidence ? 'No MAC table was read for this direction'
            : (direction === 'target' ? 'Far end' : 'Near end') + ' MAC ' + (evidence.mac || '(unknown)') + ': ' + evidence.state.toLowerCase()
                + (evidence.learnedOn.length ? ' on ' + evidence.learnedOn.join(', ') : '')
                + (evidence.reason ? ' (' + evidence.reason + ')' : '');
        var tier = state === 'CONTRADICTED' ? 'tier-crit' : state === 'CONFIRMED' ? 'tier-ok' : 'diag-dim';
        return '<div class="diag-mac-mark ' + tier + '" title="' + esc(detail) + '">'
            + '<span class="diag-mac-dir">' + MAC_DIRECTION_TEXT[direction] + '</span> ' + (MAC_EVIDENCE_TEXT[state] || esc(state)) + '</div>';
    }).join('');
}

var MAC_LEGEND = '<p class="diag-note">The MAC table column checks the path against each switch&#39;s MAC table:'
    + ' <b>towards</b> is whether the far end&#39;s MAC is learned on the port facing the next switch, <b>back</b>'
    + ' whether the near end&#39;s MAC is learned on the port facing back. <span class="tier-crit"'
    + ' style="color: var(--tier); font-weight: bold;">CONTRADICTED</span> means the switch&#39;s own MAC table'
    + ' disagrees with this path; <i>not learned</i> means the MAC was not in the table, and <i>not checked</i> that'
    + ' no MAC table was read there (for example, no MAC address is known for that end).</p>';

function hopRow(hop) {
    var notes = hop.notes.length ? '<div class="diag-notes">' + notesHtml(hop.notes) + '</div>' : '';
    var scope = function (side) { return stpScopeHtml(hop.scope[side], true); };
    return '<tr><td>' + devicePortLink(hop.from.ip, hop.from.port, hop.from.hostname) + '</td>'
        + '<td>' + devicePortLink(hop.to.ip, hop.to.port, hop.to.hostname) + '</td>'
        + '<td>' + confidenceHtml(hop.confidence) + notes + '</td>'
        + '<td>' + scope('from') + ' &rarr; ' + scope('to') + '</td>'
        + '<td>' + (hop.captureSpreadSeconds === null ? '<span class="diag-dim">unknown</span>'
            : esc(window.FindingText ? window.FindingText.duration(hop.captureSpreadSeconds) : hop.captureSpreadSeconds + ' s')) + '</td>'
        + '<td>' + macEvidenceCell(hop) + '</td></tr>';
}

function endpointRow(endpoint) {
    var vlan = { YES: 'yes', NO: 'NO - port is not in this VLAN', UNKNOWN: 'unknown (VLAN data missing)' }[endpoint.vlan] || endpoint.vlan;
    return '<tr><td>' + esc({ source: 'Start', target: 'End' }[endpoint.role] || endpoint.role) + '</td>'
        + '<td>' + devicePortLink(endpoint.ip, endpoint.port) + '</td>'
        + '<td>' + esc(vlan) + '</td>'
        + '<td>' + stpScopeHtml(endpoint.scope, false) + '</td>'
        + '<td>' + confidenceHtml(endpoint.confidence) + '</td></tr>';
}

// The English line below already states what `no-crawled-device-holds-a-prefix-containing-this-address`
// says, and `prefix-held-by-N-devices` restates the AMBIGUOUS status beside it. A token printed next to
// the same fact in words teaches the reader that the tokens are noise.
var GATEWAY_NOTES_SAID_ELSEWHERE = /^(no-crawled-device-holds-a-prefix-containing-this-address|prefix-held-by-\d+-devices|vrrp-virtual-mac-present:)/;

function gatewayHtml(report) {
    if (!report) return '';
    var rows = report.candidates.map(function (candidate) {
        return '<tr><td>' + deviceLink(candidate.deviceIp, candidate.hostname) + '</td>'
            + '<td>' + esc(candidate.unit) + '</td><td>' + esc(candidate.address) + '</td>'
            + '<td>' + esc(String(candidate.admin) + '/' + String(candidate.link)) + '</td></tr>';
    }).join('');
    var notes = report.notes.filter(function (note) { return !GATEWAY_NOTES_SAID_ELSEWHERE.test(note); });
    var gatewayStatus = { FOUND: 'found', NOT_FOUND: 'not found', AMBIGUOUS: 'more than one candidate' }[report.status] || report.status;
    return '<h4 class="diag-subhead">Default gateway for ' + esc(report.ip) + ' &middot; ' + esc(gatewayStatus) + '</h4>'
        + (rows
            ? '<table class="diag-table"><thead><tr><th>Switch</th><th>Interface</th><th>Address</th><th>Admin/Link</th></tr></thead><tbody>' + rows + '</tbody></table>'
            : '<p class="diag-empty">No scanned switch has an interface on a subnet containing this address, so its gateway is not in this scan.</p>')
        + (report.vrrp.length
            ? '<p class="diag-note">VRRP virtual MAC present: ' + report.vrrp.map(function (entry) {
                return esc(entry.mac) + ' (VRID ' + entry.vrid + (entry.vlanName ? ', ' + esc(entry.vlanName) : '') + ')';
            }).join(', ') + '. The gateway is shared by several routers (VRRP), and which one is active is not in the scan.</p>'
            : '')
        + (notes.length ? '<p class="diag-note">' + notesHtml(notes) + '</p>' : '');
}

// One "why the path stops" line, naming the switch and port it is about. Unknown kinds keep the
// engine's own sentence, so a new reason is never hidden.
var TERMINAL_KIND_TEXT = {
    'addressless-bridge': 'a switch or bridge with no management address',
    'inferred-segment': 'an unmanaged switch or hub',
    'unscanned': 'a neighbour that was not scanned',
    'out-of-scope': 'a neighbour outside Allowed Scopes (Settings), so it was not scanned',
};
function reasonHtml(reason, tag) {
    var ends = diagList(reason.ends).map(function (end) {
        return devicePortLink(end.ip, end.port) + (end.state ? ' (' + esc(STP_STATE_TEXT[end.state] || end.state) + ')' : '');
    }).join(' and ');
    switch (reason.kind) {
        case 'vlan-absent':
            return 'VLAN ' + esc(tag) + ' is not allowed on ' + ends + '.';
        case 'endpoint-vlan-absent':
            return 'The end port ' + ends + ' is not in VLAN ' + esc(tag) + '.';
        case 'stp-blocking':
            return 'Spanning tree is blocking this VLAN on ' + ends + '.';
        case 'stp-not-converged':
            return 'Spanning tree is still settling (learning or listening) on ' + ends + '.';
        case 'terminal':
            return 'The scanned network ends at ' + ends
                + (reason.terminal ? ', which connects to ' + esc(TERMINAL_KIND_TEXT[reason.terminal] || reason.terminal) : '') + '.';
        default:
            return noteHtml(reason.kind) + (reason.detail ? ' <span class="diag-dim">(' + esc(reason.detail) + ')</span>' : '');
    }
}

// The route the last successful trace drew, so the button below can redraw it after the view switch.
var lastDrawnRoute = null;

window.diagShowPathOnDiagram = function () {
    if (!lastDrawnRoute || !window.switchCenterView) return;
    window.switchCenterView('diagram');
    // Redrawn rather than assumed: the diagram may have been rebuilt (a cluster expanded, a snapshot
    // switched) since the trace ran, and re-applying a highlight that is still there costs nothing.
    if (window.highlightPathOnDiagram) window.highlightPathOnDiagram(lastDrawnRoute);
};

window.runPathQuery = function() {
    var out = document.getElementById('diag-path-result');
    if (!out) return;
    var snapshot = activeSnapshot();
    if (!snapshot) { out.innerHTML = '<p class="diag-empty">Load a scan first (left panel, Load File tab), then trace a path.</p>'; return; }
    currentHostnames = hostnameIndex(snapshot);
    lastDrawnRoute = null;

    var fromText = (document.getElementById('diagPathFrom').value || '').trim();
    var toText = (document.getElementById('diagPathTo').value || '').trim();
    var tagText = (document.getElementById('diagPathVlan').value || '').trim();
    if (window.clearPathHighlight) window.clearPathHighlight();
    if (!fromText || !toText) { out.innerHTML = '<p class="diag-empty">Fill in both From and To: an IP address, MAC address, hostname, 802.1X user name, or a switch and port such as &quot;sw01 ge-0/0/1&quot;.</p>'; return; }

    var bundle = diagnosticsFor(snapshot);
    var resolver = window.EndpointResolution.createResolver(snapshot.topology, {
        graph: bundle.graph, allowedScopes: bundle.allowedScopes.length ? bundle.allowedScopes : null,
    });
    var fromResolution = resolver.resolve(fromText);
    var toResolution = resolver.resolve(toText);
    var model = pathPanelModel(fromResolution, toResolution, tagText);

    var html = resolutionSummary(fromResolution, 'From') + resolutionSummary(toResolution, 'To');
    if (!model.ready) {
        var ambiguous = model.notes.some(function (note) { return /-endpoint-ambiguous$/.test(note); });
        out.innerHTML = html + '<p class="diag-empty">No path traced. ' + notesHtml(model.notes)
            + (model.notes.indexOf('no-vlan-given') !== -1 ? ' Type the VLAN tag in the VLAN box and trace again.' : '')
            + (ambiguous ? ' Type the switch and port instead (for example &quot;sw01 ge-0/0/1&quot;) to pick one.' : '')
            + '</p>';
        return;
    }

    var result = window.L2Path.computePath(bundle.graph, {
        from: model.from.ip, to: model.to.ip,
        fromPort: model.from.port, toPort: model.to.port,
        vlanTag: model.vlanTag,
        sourceMac: model.from.mac, targetMac: model.to.mac,
        allowedScopes: bundle.allowedScopes.length ? bundle.allowedScopes : null,
    });

    var vlanNote = model.vlanSource && model.vlanSource.inferred
        ? ' <span class="diag-inferred">(VLAN taken from where ' + esc(model.vlanSource.query) + ' was seen; type a VLAN to override)</span>'
        : '';
    html += '<div class="diag-path-status tier-' + (result.status === 'PATH' ? 'ok' : result.status === 'AMBIGUOUS' ? 'warn' : 'crit') + '">'
        + esc(PATH_STATUS_TEXT[result.status] || result.status) + ' in VLAN ' + model.vlanTag + vlanNote
        + (result.status === 'AMBIGUOUS' ? ': ' + result.paths.length + ' paths are possible because spanning-tree data could not rule them out.'
            + ' Each is shown below.' : '')
        + (result.truncated ? ' (only the first paths are shown)' : '') + '</div>';

    if (result.endpoints.length) {
        html += '<table class="diag-table"><thead><tr><th>End</th><th>Port</th><th>Port in VLAN?</th><th>Spanning tree</th><th>Confidence</th></tr></thead><tbody>'
            + result.endpoints.map(endpointRow).join('') + '</tbody></table>';
    }

    result.paths.forEach(function (candidate, index) {
        var ownNotes = pathOnlyNotes(candidate.notes, candidate.hops);
        html += '<h4 class="diag-subhead">Path ' + (index + 1) + ' &middot; ' + confidenceHtml(candidate.confidence)
            + (candidate.macCoherent === false ? ' &middot; <span title="The switches on this path were scanned further apart than the MAC aging time, so their MAC tables may not agree.">scanned too far apart to compare MAC tables</span>' : '')
            + (candidate.macEvidence ? ' &middot; MAC tables: ' + candidate.macEvidence.confirmed + ' agree, '
                + candidate.macEvidence.contradicted + ' disagree' : '') + '</h4>'
            + (candidate.hops.length
                ? '<table class="diag-table"><thead><tr><th>From</th><th>To</th><th>Confidence</th><th>Spanning tree</th>'
                    + '<th title="Time between the two switches being scanned">Scanned apart</th>'
                    + '<th>MAC table</th></tr></thead><tbody>'
                    + candidate.hops.map(hopRow).join('') + '</tbody></table>' + MAC_LEGEND
                : '<p class="diag-note">Both ends are on the same switch, so there are no switch-to-switch hops.</p>')
            + (ownNotes.length ? '<p class="diag-note">' + notesHtml(ownNotes) + '</p>' : '');
    });

    if (result.reasons.length) {
        html += '<h4 class="diag-subhead">Why the path stops</h4><ul class="diag-reasons">'
            + result.reasons.map(function (reason) {
                return '<li>' + reasonHtml(reason, model.vlanTag) + '</li>';
            }).join('') + '</ul>';
    }
    if (result.lastReachedHop) {
        html += '<p class="diag-note">Got as far as ' + deviceLink(result.lastReachedHop.ip, result.lastReachedHop.hostname)
            + (result.lastReachedHop.hopsFromTarget === null ? '' : ', ' + result.lastReachedHop.hopsFromTarget + ' switch hop'
                + (result.lastReachedHop.hopsFromTarget === 1 ? '' : 's') + ' short of the destination') + '.</p>';
    }
    if (result.notes.length) html += '<p class="diag-note">' + notesHtml(result.notes) + '</p>';

    // Section 6.4, reported beside the L2 answer rather than folded into it: the endpoint's gateway is
    // an L3 question and the path above is an L2 one.
    var targetIp = toResolution.matches.map(function (match) { return match.ip; }).find(Boolean);
    if (targetIp) html += gatewayHtml(window.L2Path.gatewayCandidates(snapshot.topology, targetIp, { vlanTag: model.vlanTag }));

    out.innerHTML = html;

    // One unambiguous path is the only case where drawing on the diagram cannot mislead.
    if (result.status === 'PATH' && result.paths[0] && result.paths[0].hops.length && window.highlightPathOnDiagram) {
        var route = [result.paths[0].hops[0].from.ip].concat(result.paths[0].hops.map(function (hop) { return hop.to.ip; }));
        var drawn = window.highlightPathOnDiagram(route);
        lastDrawnRoute = route;
        out.innerHTML += '<p class="diag-note">' + (drawn === route.length - 1
            ? 'The path is drawn on the diagram.'
            : drawn + ' of ' + (route.length - 1) + ' hops are drawn on the diagram; the rest are inside collapsed clusters.')
            + ' <button type="button" class="diag-goto" onclick="window.diagShowPathOnDiagram()">Show on diagram</button></p>';
    }
};

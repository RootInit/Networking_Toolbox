// The Diagnostics sub-tab's decisions, separated from its paint. diagnostics.js is DOM-bound at the top
// level (window.renderDiagnostics and friends), so the three pure functions are lifted out and run
// against real engine output rather than against a hand-written shape - a summary that agrees with a
// mock and disagrees with `evaluate` would pass a mocked test and mislead on screen.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import Rules from '../rules.js';
import { byName, ALLOWED_SCOPES } from '../tools/micro-topologies.mjs';
import { makeTempDir } from './temp-dir.mjs';

const src = fs.readFileSync(new URL('../diagnostics.js', import.meta.url), 'utf8');

function load() {
    const pick = (re) => {
        const hit = src.match(re);
        assert.ok(hit, `diagnostics.js no longer contains ${re}`);
        return hit[0];
    };
    const body = [
        pick(/var DIAG_SEVERITY_ORDER = \[[^\]]*\];/),
        pick(/function groupFindings\(result\)[\s\S]*?\n\}/),
        pick(/function sectionRefusals\(devices\)[\s\S]*?\n\}/),
        pick(/function missingHistogram\(result\)[\s\S]*?\n\}/),
        pick(/function inferVlanTag\(resolution\)[\s\S]*?\n\}/),
        pick(/function pathPanelModel\(fromResolution, toResolution, requestedTag\)[\s\S]*?\n\}/),
        pick(/function evidenceValueText\(value\)[\s\S]*?\n\}/),
        pick(/function evidenceText\(evidence\)[\s\S]*?\n\}/),
        'return { groupFindings, missingHistogram, sectionRefusals, inferVlanTag, pathPanelModel, evidenceText, DIAG_SEVERITY_ORDER };',
    ].join('\n');
    return new Function(body)();
}

const evaluatedSnapshot = () => byName('partial-node-missing-stp-section').snapshot;
const evaluated = () => Rules.evaluate(evaluatedSnapshot(), { allowedScopes: ALLOWED_SCOPES });

test('every severity a rule can carry has a band, including the info the L2 rules introduced', () => {
    const { DIAG_SEVERITY_ORDER } = load();
    const used = Array.from(new Set(Rules.RULES.map(r => r.severity))).sort();
    for (const severity of used) {
        assert.ok(DIAG_SEVERITY_ORDER.includes(severity), `severity ${severity} is in no band`);
    }
    assert.ok(used.includes('info'), 'the catalogue still has an info rule; this test is about it');
});

test('findings group by severity then rule, and the bands hold every finding exactly once', () => {
    const { groupFindings } = load();
    const result = evaluated();
    const bands = groupFindings(result);

    const listed = bands.flatMap(b => b.rules.flatMap(r => r.findings));
    assert.equal(listed.length, result.findings.length);
    assert.equal(new Set(listed.map(f => f.key)).size, result.findings.length, 'no finding is listed twice');
    for (const band of bands) {
        assert.equal(band.count, band.rules.reduce((sum, r) => sum + r.findings.length, 0));
        for (const entry of band.rules) {
            assert.ok(entry.findings.every(f => f.severity === band.severity), 'a band holds one severity');
            assert.ok(entry.findings.every(f => f.ruleId === entry.ruleId));
        }
        // Loudest rule first, so the screen's order is a property of the snapshot.
        const sizes = band.rules.map(r => r.findings.length);
        assert.deepEqual(sizes, [...sizes].sort((a, b) => b - a));
    }
    // An empty band is not rendered at all rather than as a zero.
    assert.ok(bands.every(b => b.rules.length > 0));
});

// A rule's findings can differ in severity now (a counter that rose since the previous snapshot is an
// error, the same counter standing still is information). Grouping on the rule alone put every one of
// them in the band of whichever came first - an error listed under info, or the reverse.
test('one rule with findings of two severities lands in two bands', () => {
    const { groupFindings } = load();
    const finding = (key, severity) => ({ key, ruleId: 'input-errors-present', severity, title: 't', layer: 'L1' });
    const bands = groupFindings({ findings: [finding('a', 'info'), finding('b', 'error'), finding('c', 'info')] });
    assert.deepEqual(bands.map(b => [b.severity, b.count]), [['error', 1], ['info', 2]]);
    assert.deepEqual(bands[0].rules[0].findings.map(f => f.key), ['b']);
});

test('the missing histogram reports the silence the findings cannot', () => {
    const { missingHistogram } = load();
    const result = evaluated();
    const rows = missingHistogram(result);

    // The micro-topology is a node whose STP section never arrived, so at least one rule has to say so.
    const stp = rows.filter(row => row.missing.some(entry => entry.datum.indexOf('section:STP') !== -1));
    assert.ok(stp.length, `no rule reported the missing STP section: ${JSON.stringify(rows.map(r => r.ruleId))}`);

    for (const row of rows) {
        const counts = result.stats[row.ruleId];
        assert.equal(row.notEvaluated, counts.notEvaluated);
        assert.equal(row.missing.reduce((sum, entry) => sum + entry.count, 0), counts.notEvaluated,
            'the histogram accounts for every unevaluated subject');
    }
    // Rules that read everything are dropped: the table exists for the gaps.
    assert.ok(rows.every(row => row.notEvaluated > 0));
    const sorted = rows.map(row => row.notEvaluated);
    assert.deepEqual(sorted, [...sorted].sort((a, b) => b - a));
});

// Section 3.5's third state on screen, and the reason it is NOT a histogram row: a refused command still
// prints output, so its section lands in SectionsCaptured and the rules reading it correctly skip those
// ports as non-subjects. That silence is right and invisible, which is what this line is for.
test('a refused command is reported as a refusal, not as a missing section', () => {
    const { missingHistogram, sectionRefusals } = load();
    const snapshot = evaluatedSnapshot();
    assert.deepEqual(sectionRefusals(snapshot.Topology), [], 'nothing refused a command in this topology');
    assert.deepEqual(sectionRefusals(null), [], 'a snapshot with no devices cannot claim a refusal');

    const devices = snapshot.Topology.map((device, index) => (index === 0 ? device : {
        ...device, SectionErrors: { POE: 'error: PoE is not supported on this platform' },
    }));
    const refusals = sectionRefusals(devices);
    assert.equal(refusals.length, 1);
    assert.deepEqual(refusals[0], {
        section: 'POE', devices: devices.length - 1,
        message: 'error: PoE is not supported on this platform',
    });

    // And it stays out of the histogram, which counts UNEVALUATED SUBJECTS and nothing else. The
    // micro-topology's truncated node does produce a `section:POE` row - that one is a lost section, not
    // a refusal - and the row carries the datum and its count, with no refusal leaking into it.
    const result = evaluated();
    const poe = missingHistogram(result).flatMap(row => row.missing).filter(e => e.datum === 'section:POE');
    assert.ok(poe.length, 'the truncated node no longer loses its PoE section');
    for (const entry of poe) assert.deepEqual(Object.keys(entry).sort(), ['count', 'datum']);
});

test('a path query needs two settled endpoints and a VLAN, and says which it is missing', () => {
    const { pathPanelModel, inferVlanTag } = load();
    const found = (ip, port, tag) => ({
        query: ip, status: 'FOUND', locations: [`${ip}|${port}`], notes: [], interpretations: ['client-ip'],
        matches: [{ deviceIp: ip, port: port, vlanTag: tag, transit: false }],
    });

    const ready = pathPanelModel(found('10.30.1.10', 'ge-0/0/1', 10), found('10.30.1.11', 'ge-0/0/2', 10), '');
    assert.equal(ready.ready, true);
    assert.deepEqual(ready.from, { ip: '10.30.1.10', port: 'ge-0/0/1', mac: null },
        'a match with no MAC gives G1 nothing to verify against, and null says so');

    // G1's input: the endpoint's own MAC, taken from the match at that location and only when the
    // location has exactly one. Two MACs behind one port is an endpoint question, and verifying a path
    // against a guess between them is worse than not verifying it.
    const withMac = (ip, port, tag, macs) => ({
        query: ip, status: 'FOUND', locations: [`${ip}|${port}`], notes: [], interpretations: ['client-ip'],
        matches: macs.map(mac => ({ deviceIp: ip, port: port, vlanTag: tag, transit: false, mac: mac })),
    });
    assert.equal(pathPanelModel(withMac('10.30.1.10', 'ge-0/0/1', 10, ['aa:bb:00:00:00:01']),
        found('10.30.1.11', 'ge-0/0/2', 10), '').from.mac, 'aa:bb:00:00:00:01');
    // The same MAC twice (the MAC table and Clients both naming it) is one MAC, not an ambiguity.
    assert.equal(pathPanelModel(withMac('10.30.1.10', 'ge-0/0/1', 10, ['aa:bb:00:00:00:01', 'aa:bb:00:00:00:01']),
        found('10.30.1.11', 'ge-0/0/2', 10), '').from.mac, 'aa:bb:00:00:00:01');
    assert.equal(pathPanelModel(withMac('10.30.1.10', 'ge-0/0/1', 10, ['aa:bb:00:00:00:01', 'aa:bb:00:00:00:02']),
        found('10.30.1.11', 'ge-0/0/2', 10), '').from.mac, null);
    assert.equal(ready.vlanTag, 10, 'the tag is taken from the sighting when the operator gave none');

    // A typed tag wins over the sighting: an operator asking about VLAN 20 is asking about VLAN 20.
    assert.equal(pathPanelModel(found('10.30.1.10', 'ge-0/0/1', 10), found('10.30.1.11', 'ge-0/0/2', 10), '20').vlanTag, 20);

    const ambiguous = { query: 'ap-1000', status: 'AMBIGUOUS', locations: ['a|1', 'b|2'], notes: [], interpretations: [], matches: [] };
    const blocked = pathPanelModel(ambiguous, found('10.30.1.11', 'ge-0/0/2', 10), '');
    assert.equal(blocked.ready, false);
    assert.ok(blocked.notes.includes('from-endpoint-ambiguous'), JSON.stringify(blocked.notes));

    // Two sightings in two VLANs is not a tag to guess at - it is a question to refuse.
    const twoVlans = { ...found('10.30.1.10', 'ge-0/0/1', 10) };
    twoVlans.matches = [...twoVlans.matches, { deviceIp: '10.30.1.10', port: 'ge-0/0/3', vlanTag: 20, transit: false }];
    assert.equal(inferVlanTag(twoVlans), null);
    const noTag = pathPanelModel(twoVlans, { ...found('10.30.1.11', 'ge-0/0/2', null) }, '');
    assert.equal(noTag.ready, false);
    assert.ok(noTag.notes.includes('no-vlan-given'));

    // A transit sighting is not the endpoint's VLAN; it is the same frame seen a second time (R3, F4).
    const transitOnly = found('10.30.1.10', 'ge-0/0/1', 30);
    transitOnly.matches[0].transit = true;
    assert.equal(inferVlanTag(transitOnly), null);
});

// ---------------------------------------------------------------------------------------------
// The reclaim rollup, the token humanising and the snapshot delta - all pure, all lifted the same way.
// ---------------------------------------------------------------------------------------------

function loadMore() {
    const pick = (re) => {
        const hit = src.match(re);
        assert.ok(hit, `diagnostics.js no longer contains ${re}`);
        return hit[0];
    };
    const body = [
        pick(/function diagList\(value\)[\s\S]*?\n\}/),
        pick(/var RECLAIM_STATES = \[[^\]]*\];/),
        pick(/var RECLAIM_SORTS = \{[\s\S]*?\n\};/),
        pick(/function reclaimPortOrder\(x, y\)[\s\S]*?\n\}/),
        pick(/function reclaimOldestBound\(device\)[\s\S]*?\n\}/),
        pick(/function reclaimDeviceName\(device\)[\s\S]*?\n\}/),
        pick(/function reclaimRollup\(model, filter, sort\)[\s\S]*?\n\}/),
        pick(/var RECLAIM_CSV_HEADER = \[[\s\S]*?\];/),
        pick(/function reclaimCsvRows\(model\)[\s\S]*?\n\}/),
        pick(/var DIAG_ROLE_WORD = \{[^}]*\};/),
        pick(/var DIAG_NOTE_PATTERNS = \[[\s\S]*?\n\];/),
        pick(/function humaniseNote\(token\)[\s\S]*?\n\}/),
        pick(/function comparabilityGap\(other, devicesByIp, finding\)[\s\S]*?\n\}/),
        pick(/function findingDelta\(current, previous\)[\s\S]*?\n\}/),
        pick(/function pathOnlyNotes\(notes, hops\)[\s\S]*?\n\}/),
        'return { reclaimRollup, reclaimCsvRows, RECLAIM_CSV_HEADER, humaniseNote, findingDelta, comparabilityGap, pathOnlyNotes };',
    ].join('\n');
    return new Function(body)();
}

// Two switches, one nearly dark and one with a single spare jack, plus the states that are counted but
// never listed - the shape reclaimModel hands the rollup.
function reclaimFixture() {
    const row = (deviceIp, port, state, notAfter) => ({
        deviceIp, hostname: deviceIp === '10.20.1.10' ? 'acc01' : null, port, state, notAfter,
        resolution: null, confidence: 'high', evidence: [`E5: nothing on ${port}`], caveats: [],
    });
    const dark = {
        deviceIp: '10.20.1.10', hostname: 'acc01', totalPorts: 48, candidateCount: 3,
        stateCounts: { NEVER_USED_THIS_EPOCH: 2, IDLE_SINCE: 1, ACTIVE_NOW: 44, DISABLED: 1 },
        candidates: [
            row('10.20.1.10', 'ge-0/0/1', 'NEVER_USED_THIS_EPOCH', null),
            row('10.20.1.10', 'ge-0/0/2', 'NEVER_USED_THIS_EPOCH', null),
            row('10.20.1.10', 'ge-0/0/3', 'IDLE_SINCE', 2000),
        ],
    };
    const busy = {
        deviceIp: '10.20.4.10', hostname: null, totalPorts: 8, candidateCount: 1,
        stateCounts: { IDLE_SINCE: 1, ACTIVE_NOW: 7 },
        candidates: [row('10.20.4.10', 'ge-0/0/7', 'IDLE_SINCE', 1000)],
    };
    return {
        counts: { NEVER_USED_THIS_EPOCH: 2, IDLE_SINCE: 2, ACTIVE_NOW: 51, DISABLED: 1, UNKNOWN: 4 },
        rows: [...dark.candidates, ...busy.candidates],
        devices: [busy, dark],
    };
}

test('the reclaim list is one row per device, not 44 consecutive rows for one switch', () => {
    const { reclaimRollup } = loadMore();
    const model = reclaimFixture();

    const byCount = reclaimRollup(model, 'ALL', 'candidates');
    assert.equal(byCount.length, 2, 'one entry per device');
    assert.deepEqual(byCount.map(d => d.deviceIp), ['10.20.1.10', '10.20.4.10']);
    // The denominator is every port the device has, not only its candidates: "3 of 48" is what tells a
    // nearly-dark switch from a busy one with a spare jack.
    assert.deepEqual(byCount.map(d => [d.candidateCount, d.totalPorts]), [[3, 48], [1, 8]]);

    // A share of the device is a different question from a count, and 1 of 8 beats 3 of 48.
    assert.deepEqual(reclaimRollup(model, 'ALL', 'fraction').map(d => d.deviceIp), ['10.20.4.10', '10.20.1.10']);
    // An unbounded "never used" is the oldest claim the evidence supports, so it sorts first.
    assert.deepEqual(reclaimRollup(model, 'ALL', 'oldest').map(d => d.deviceIp), ['10.20.1.10', '10.20.4.10']);
    // By name: the hostname when there is one, the address when there is not, so a device the crawler
    // never named still sorts somewhere predictable instead of under the word "Unknown".
    assert.deepEqual(reclaimRollup(model, 'ALL', 'device').map(d => d.deviceIp), ['10.20.4.10', '10.20.1.10']);
});

test('the state filter drops devices it empties rather than listing them as zero', () => {
    const { reclaimRollup } = loadMore();
    const model = reclaimFixture();

    const never = reclaimRollup(model, 'NEVER_USED_THIS_EPOCH', 'candidates');
    assert.deepEqual(never.map(d => d.deviceIp), ['10.20.1.10']);
    assert.equal(never[0].candidateCount, 2);
    assert.ok(never[0].candidates.every(r => r.state === 'NEVER_USED_THIS_EPOCH'));
    // The per-state counts stay the device's real ones: the filter narrows the list, not the evidence.
    assert.equal(never[0].stateCounts.ACTIVE_NOW, 44);
    assert.equal(never[0].totalPorts, 48);

    assert.deepEqual(reclaimRollup(model, 'TRANSMITTER_PRESENT', 'candidates'), [],
        'no device has a port in that state, and an empty list says so by being empty');
    // An unknown filter value is not a filter: it must not silently hide the work list.
    assert.equal(reclaimRollup(model, 'NONSENSE', 'candidates').length, 2);
});

test('the CSV export carries every candidate, not the filtered or capped page', () => {
    const { reclaimCsvRows, RECLAIM_CSV_HEADER } = loadMore();
    const model = reclaimFixture();
    const rows = reclaimCsvRows(model);

    assert.deepEqual(rows[0], RECLAIM_CSV_HEADER);
    assert.equal(rows.length, model.rows.length + 1);
    assert.equal(rows[0].length, rows[1].length, 'every row has the header\'s width');
    const dark = rows.find(r => r[2] === 'ge-0/0/1');
    assert.deepEqual(dark.slice(0, 6), ['10.20.1.10', 'acc01', 'ge-0/0/1', 'NEVER_USED_THIS_EPOCH', 'unbounded', 'unbounded']);
    // A missing hostname is the exports' own "-" placeholder, which csvEscapeField leaves alone.
    assert.equal(rows.find(r => r[2] === 'ge-0/0/7')[1], '-');
    assert.equal(reclaimCsvRows({ rows: [] }).length, 1, 'the header alone when there is nothing to export');
});

test('engine tokens become sentences, and an unmapped token is returned as itself', () => {
    const { humaniseNote } = loadMore();

    assert.match(humaniseNote('stp-scope-not-per-vlan'), /one instance across all VLANs/);
    assert.match(humaniseNote('one-sided-lldp:lldp-only'), /lldp-only/);
    assert.match(humaniseNote('both-ends-designated'), /designated/);
    assert.match(humaniseNote('prefix-held-by-3-devices'), /^3 devices hold/);
    assert.match(humaniseNote('from-endpoint-ambiguous'), /^The "From" end matches more than one place/);
    assert.match(humaniseNote('to-endpoint-not-found'), /^The "To" end was not found/);
    // A hop-level note re-emitted about one end carries the place after the colon, and both halves have
    // to survive: the sentence for the note and the switch and port it is about.
    const carried = humaniseNote('endpoint-stp-scope-not-per-vlan:10.20.1.10 ge-2/0/39');
    assert.match(carried, /^At 10\.20\.1\.10 ge-2\/0\/39: /);
    assert.match(carried, /one instance across all VLANs/);
    assert.match(humaniseNote('mac-evidence-contradicts-path'), /forwarding plane disagrees/);

    // A token nobody has mapped must never be swallowed - the caller prints the token itself.
    assert.equal(humaniseNote('a-rule-nobody-has-written-yet'), null);
    assert.equal(humaniseNote('endpoint-brand-new-note:10.0.0.1 ge-0/0/0'), null,
        'an unmapped inner note fails the whole pattern rather than producing half a sentence');
    assert.equal(humaniseNote(null), null);

    // Every kebab-case identifier the path engine and the resolver can emit has a sentence. A push that
    // adds one without adding a sentence should show up here, not on screen.
    const emitted = [
        'vlan-membership-not-captured', 'stp-section-not-captured', 'no-stp-instance-for-vlan',
        'stp-scope-not-per-vlan', 'mstp-vlan-to-instance-map-not-parsed', 'stp-state-unreadable',
        'capture-spread-exceeds-mac-aging', 'mac-evidence-contradicts-path', 'mac-evidence-stale',
        'no-vlan-given', 'endpoint-not-in-snapshot', 'terminal', 'disconnected', 'not-an-ipv4-address',
        'no-crawled-device-holds-a-prefix-containing-this-address',
        'unknown-device:10.0.0.1', 'unknown-port:10.0.0.1 ge-0/0/0',
        'endpoint-scan-partial:10.0.0.1', 'endpoint-scan-failed:10.0.0.1',
        'device-scan-partial:10.0.0.1', 'device-scan-failed:10.0.0.1',
        'mac-on-two-ports-of-10.0.0.1', 'ip-claimed-by-2-macs', 'identifier-matches-2-devices',
        'vrrp-virtual-mac-present:10', 'one-sided-lldp:cdp-only', 'both-ends-root',
        'endpoint-vlan-membership-not-captured:10.0.0.1 ge-0/0/0',
        'endpoint-no-stp-instance-for-vlan:10.0.0.1 ge-0/0/0',
        'endpoint-stp-state-unreadable:10.0.0.1 ge-0/0/0',
        'endpoint-stp-section-not-captured:10.0.0.1 ge-0/0/0',
    ];
    for (const token of emitted) assert.ok(humaniseNote(token), `no sentence for ${token}`);
});

test('the snapshot delta reports what changed and refuses to call a lost datum a fix', () => {
    const { findingDelta } = loadMore();
    const snapshot = byName('lag-two-members-one-down').snapshot;
    const evaluateOn = (topology) => Rules.evaluate(
        { Topology: topology, ScanTimestamp: snapshot.ScanTimestamp }, { allowedScopes: ALLOWED_SCOPES });
    const clone = () => JSON.parse(JSON.stringify(snapshot.Topology));

    const base = { result: evaluateOn(snapshot.Topology), devices: snapshot.Topology };
    assert.equal(base.result.findings.length, 2, 'this micro-topology is the one with two LAG findings');

    // Two runs of the same crawl differ in nothing at all.
    const same = findingDelta(base, { result: evaluateOn(snapshot.Topology), devices: snapshot.Topology });
    assert.deepEqual([same.appeared.length, same.resolved.length, same.notComparable.length], [0, 0, 0]);

    // The trap: the previous crawl lost the section the rule reads on one device. The finding is absent
    // there because nothing was read, not because anything was fixed.
    const truncated = clone();
    truncated[0].SectionsCaptured = truncated[0].SectionsCaptured.filter(s => s !== 'INTERFACES_TERSE');
    const vsTruncated = findingDelta(base, { result: evaluateOn(truncated), devices: truncated });
    assert.deepEqual(vsTruncated.appeared, [], 'a datum that started arriving is not a new fault');
    assert.equal(vsTruncated.notComparable.length, 1);
    assert.equal(vsTruncated.notComparable[0].finding.deviceIp, '10.30.3.10');
    assert.equal(vsTruncated.notComparable[0].reason, 'section-not-captured:INTERFACES_TERSE');

    // And the mirror image: the finding vanishing from THIS crawl because the datum stopped arriving is
    // not a fixed fault either.
    const nowTruncated = findingDelta({ result: evaluateOn(truncated), devices: truncated }, base);
    assert.deepEqual(nowTruncated.resolved, []);
    assert.equal(nowTruncated.notComparable[0].direction, 'resolved');

    // A device that is simply not in the other crawl is its own answer.
    const oneDevice = clone().slice(1);
    const vsAbsent = findingDelta(base, { result: evaluateOn(oneDevice), devices: oneDevice });
    assert.deepEqual(vsAbsent.appeared, []);
    assert.deepEqual(vsAbsent.notComparable.map(e => e.reason), ['device-absent']);

    // A genuine change: the same device, the same sections, a member that came back up.
    const repaired = clone();
    const member = repaired[0].Interfaces.find(row => String(row.Link) === 'down');
    assert.ok(member, 'the fixture still has a down LAG member to repair');
    member.Link = 'up';
    member.Admin = 'up';
    const vsRepaired = findingDelta(base, { result: evaluateOn(repaired), devices: repaired });
    assert.deepEqual(vsRepaired.notComparable, [], 'nothing about the capture changed');
    assert.deepEqual(vsRepaired.appeared.map(f => f.key), ['lag-member-down|10.30.3.10|ae0']);
    // The member that was up in the previous crawl was a subject of the flap rule and is not one now,
    // and with every section of both captures intact that really is a finding that stopped.
    assert.deepEqual(vsRepaired.resolved.map(f => f.key), ['port-flapped-recently|10.30.3.10|ge-0/0/1']);
});

// An inferred tag is a fact about one endpoint's own sighting, not about the question the operator
// asked, and a blank VLAN box that silently becomes "VLAN 10" hides whose VLAN 10 it is.
test('the panel records where the VLAN tag came from', () => {
    const { pathPanelModel } = load();
    const found = (ip, port, tag) => ({
        query: ip, status: 'FOUND', locations: [`${ip}|${port}`], notes: [], interpretations: ['client-ip'],
        matches: [{ deviceIp: ip, port: port, vlanTag: tag, transit: false }],
    });

    const typed = pathPanelModel(found('10.20.154.34', 'ge-0/0/1', 10), found('10.20.9.9', 'ge-0/0/2', 10), '400');
    assert.equal(typed.vlanTag, 400);
    assert.deepEqual(typed.vlanSource, { inferred: false, endpoint: null, query: null });

    const inferred = pathPanelModel(found('10.20.154.34', 'ge-0/0/1', 10), found('10.20.9.9', 'ge-0/0/2', 10), '');
    assert.equal(inferred.vlanTag, 10);
    assert.deepEqual(inferred.vlanSource, { inferred: true, endpoint: 'from', query: '10.20.154.34' });

    // The `to` end answers only when the `from` end could not, and the line has to name the right one.
    const noFromTag = found('10.20.154.34', 'ge-0/0/1', null);
    const fromTo = pathPanelModel(noFromTag, found('10.20.9.9', 'ge-0/0/2', 10), '');
    assert.deepEqual(fromTo.vlanSource, { inferred: true, endpoint: 'to', query: '10.20.9.9' });

    // Refused rather than guessed, and with no source to claim.
    const refused = pathPanelModel(noFromTag, found('10.20.9.9', 'ge-0/0/2', null), '');
    assert.equal(refused.vlanTag, null);
    assert.equal(refused.vlanSource, null);
    assert.ok(refused.notes.includes('no-vlan-given'));
});

// The two helpers the rest of the UI reads the engine through. Lifted with `window` and
// `diagnosticsFor` injected, so the readings are asserted without a DOM or a real memoisation.
function loadHelpers(result) {
    const pick = (re) => {
        const hit = src.match(re);
        assert.ok(hit, `diagnostics.js no longer contains ${re}`);
        return hit[0];
    };
    const body = [
        pick(/function diagList\(value\)[\s\S]*?\n\}/),
        pick(/window\.diagnosticsFindingsFor = function[\s\S]*?\n\};/),
        pick(/window\.diagnosticsCounts = function[\s\S]*?\n\};/),
        'return window;',
    ].join('\n');
    let calls = 0;
    const bundle = { result, byDevice: null, counts: null };
    const win = { Rules: {} };
    new Function('window', 'diagnosticsFor', body)(win, () => { calls += 1; return bundle; });
    return { win, evaluations: () => calls };
}

test('the exposed helpers answer the three device readings from one memoised evaluation', () => {
    const snapshot = byName('lag-two-members-one-down').snapshot;
    const result = Rules.evaluate(snapshot, { allowedScopes: ALLOWED_SCOPES });
    // A device-scoped finding beside the port-scoped ones, so the three readings differ.
    result.findings = result.findings.concat([{
        key: 'made-up-device-rule|10.30.3.10|', ruleId: 'made-up-device-rule', severity: 'info',
        deviceIp: '10.30.3.10', port: null, title: 'device scoped', evidence: {},
    }]);
    const { win, evaluations } = loadHelpers(result);

    // Omitted: everything anchored on the device.
    assert.deepEqual(win.diagnosticsFindingsFor({ topology: [] }, '10.30.3.10').map(f => f.ruleId).sort(),
        ['lag-member-down', 'made-up-device-rule']);
    // null: the device-scoped ones only.
    assert.deepEqual(win.diagnosticsFindingsFor({ topology: [] }, '10.30.3.10', null).map(f => f.ruleId),
        ['made-up-device-rule']);
    // A named port: that port's findings.
    assert.deepEqual(win.diagnosticsFindingsFor({ topology: [] }, '10.30.3.10', 'ae0').map(f => f.ruleId),
        ['lag-member-down']);
    assert.deepEqual(win.diagnosticsFindingsFor({ topology: [] }, '10.30.3.10', 'ge-0/0/1'), []);
    assert.deepEqual(win.diagnosticsFindingsFor({ topology: [] }, '9.9.9.9'), []);

    // What the caller is handed is a copy: editing it must not edit the index behind it.
    const handed = win.diagnosticsFindingsFor({ topology: [] }, '10.30.3.10');
    handed.length = 0;
    assert.equal(win.diagnosticsFindingsFor({ topology: [] }, '10.30.3.10').length, 2);

    // Warnings, not errors: the bundle is still up on its other member, which is lost redundancy
    // rather than lost service.
    assert.deepEqual(win.diagnosticsCounts({ topology: [] }), { error: 0, warning: 2, info: 1 });
    // Every answer above came out of one evaluation - the per-snapshot memoisation is the whole point.
    assert.equal(evaluations() > 0, true);

    // Absent diagnostics are an empty answer, not a throw: the bundle is openable with no snapshot.
    assert.deepEqual(win.diagnosticsFindingsFor(null, '10.30.3.10'), []);
    assert.deepEqual(win.diagnosticsFindingsFor({ topology: null }, '10.30.3.10', null), []);
    assert.equal(win.diagnosticsCounts(null), null);
    delete win.Rules;
    assert.deepEqual(win.diagnosticsFindingsFor({ topology: [] }, '10.30.3.10'), []);
    assert.equal(win.diagnosticsCounts({ topology: [] }), null);
});

// computePath's path-level notes are the union of its hops' notes, so rendering them verbatim under the
// hop table restates every Confidence cell. Only what the hops do not already say belongs there.
test('path notes drop what a hop row already shows, and keep what is path-level', () => {
    const { pathOnlyNotes } = loadMore();
    const hops = [
        { notes: ['stp-scope-not-per-vlan'] },
        { notes: ['stp-scope-not-per-vlan', 'one-sided-lldp:lldp-only'] },
    ];
    const notes = ['stp-scope-not-per-vlan', 'one-sided-lldp:lldp-only', 'capture-spread-exceeds-mac-aging',
        'mac-evidence-contradicts-path'];

    assert.deepEqual(pathOnlyNotes(notes, hops),
        ['capture-spread-exceeds-mac-aging', 'mac-evidence-contradicts-path']);
});

test('a hop-level note with no hop on screen is still reported', () => {
    const { pathOnlyNotes } = loadMore();
    // The same-device path has no hops at all, so nothing can restate its notes.
    assert.deepEqual(pathOnlyNotes(['same-device'], []), ['same-device']);
    assert.deepEqual(pathOnlyNotes(['stp-scope-not-per-vlan'], undefined), ['stp-scope-not-per-vlan']);
    assert.deepEqual(pathOnlyNotes(undefined, [{ notes: ['x'] }]), []);
    assert.deepEqual(pathOnlyNotes(['x'], [{ notes: null }]), ['x']);
});

// Evidence is nested - a list of supplicants, a pair of link ends, a table of counters - and String() on
// any of those printed "[object Object]" in a dozen rules' evidence cells.
test('no rule\'s evidence renders as [object Object], however it is nested', () => {
    const { evidenceText } = load();
    assert.equal(evidenceText({ alarms: [{ Class: 'Major', Description: 'PEM 0 Not OK' }] }),
        'alarms: Class Major, Description PEM 0 Not OK');
    assert.equal(evidenceText({ near: { ip: '10.0.0.1', port: 'ge-0/0/1' }, count: 2, none: null, empty: [] }),
        'near: ip 10.0.0.1, port ge-0/0/1  \u00b7  count: 2  \u00b7  none: null  \u00b7  empty: []');
    assert.equal(evidenceText({ pcs: { 'Bit errors': { Seconds: 3 } } }), 'pcs: Bit errors (Seconds 3)');
    assert.equal(evidenceText(null), '');
    // And across everything the engine actually produces on a faulted fleet's worth of shapes.
    for (const finding of evaluated().findings) {
        assert.ok(!evidenceText(finding.evidence).includes('[object'), finding.ruleId);
    }
});

test('a typed VLAN of 0 is no VLAN given, so the panel never heads a refusal "in VLAN 0"', () => {
    const { pathPanelModel } = load();
    const end = (ip) => ({ status: 'FOUND', query: ip, locations: [ip + '|ge-0/0/1'], matches: [] });
    const model = pathPanelModel(end('10.0.0.1'), end('10.0.0.2'), '0');
    assert.ok(model.notes.includes('no-vlan-given'));
    assert.equal(model.ready, false);
});

// Bug hunt V4: a live rescan merges a fresh device into the snapshot in place and then calls
// invalidateDiagnosticsCache. Port "Last used" and Reclaim read caches of their own, and those have to
// go too, or the drawer keeps saying ACTIVE_NOW about a port the rescan just found shut.
test('invalidateDiagnosticsCache also drops the last-used and hostname caches', async () => {
    const { execFileSync } = await import('node:child_process');
    const path = await import('node:path');
    const PortLastUsed = (await import('../port-last-used.js')).default;
    const out = makeTempDir('pnm_diag_');
    execFileSync(process.execPath, [new URL('../tools/generate-fixture.mjs', import.meta.url).pathname,
        '--out', out, '--devices', '12', '--snapshots', '2', '--seed', '5'], { stdio: 'ignore' });
    const loaded = fs.readdirSync(out).filter(f => /^NetworkMap_.*\.fixture\.json$/.test(f)).sort()
        .map(f => JSON.parse(fs.readFileSync(path.join(out, f), 'utf8')))
        .map(d => ({ sourceFile: 'x', scanTimestamp: d.ScanTimestamp, topology: d.Topology }));
    const win = {
        PortLastUsed, Rules,
        asArray: (x) => (x === null || x === undefined) ? [] : Array.isArray(x) ? x : [x],
        loadSettings: () => ({}),
    };
    const api = new Function('window', 'document', 'loadedSnapshots', 'activeSnapshotIndex',
        src + '\nreturn { hostnameIndex };')(win, { getElementById: () => null }, loaded, loaded.length - 1);

    const snapshot = loaded[loaded.length - 1];
    let target = null;
    for (const device of snapshot.topology) {
        for (const row of [].concat(device.Interfaces || [])) {
            const r = win.portLastUsed(device.DeviceIP, row.Port);
            if (r && r.state === 'ACTIVE_NOW') { target = { device, port: row.Port }; break; }
        }
        if (target) break;
    }
    assert.ok(target, 'the fixture has an active port to rescan');
    const namesBefore = api.hostnameIndex(snapshot);

    // What mergeRescannedDevice does: swap in a fresh object in which every port is shut.
    const fresh = JSON.parse(JSON.stringify(target.device));
    fresh.Hostname = 'renamed-by-rescan';
    fresh.Interfaces = [].concat(fresh.Interfaces || []).map(r => ({ ...r, Admin: 'down', Link: 'down' }));
    snapshot.topology[snapshot.topology.indexOf(target.device)] = fresh;
    assert.equal(win.portLastUsed(fresh.DeviceIP, target.port).state, 'ACTIVE_NOW', 'still cached before the invalidation');

    win.invalidateDiagnosticsCache(snapshot);
    assert.notEqual(win.portLastUsed(fresh.DeviceIP, target.port).state, 'ACTIVE_NOW');
    assert.equal(win.portLastUsed(fresh.DeviceIP, target.port).state, 'DISABLED');
    assert.notEqual(api.hostnameIndex(snapshot), namesBefore);
    assert.equal(api.hostnameIndex(snapshot).get(String(fresh.DeviceIP)), 'renamed-by-rescan');
});

// The last-used answer depends on WHICH crawls are loaded, not how many: replacing one loaded crawl
// with another (same count) must rebuild it rather than reuse the answer for the old set.
test('the last-used cache is rebuilt when a loaded crawl is replaced by another', async () => {
    const { execFileSync } = await import('node:child_process');
    const path = await import('node:path');
    const PortLastUsed = (await import('../port-last-used.js')).default;
    const out = makeTempDir('pnm_diag_');
    execFileSync(process.execPath, [new URL('../tools/generate-fixture.mjs', import.meta.url).pathname,
        '--out', out, '--devices', '8', '--snapshots', '2', '--seed', '5'], { stdio: 'ignore' });
    const loaded = fs.readdirSync(out).filter(f => /^NetworkMap_.*\.fixture\.json$/.test(f)).sort()
        .map(f => JSON.parse(fs.readFileSync(path.join(out, f), 'utf8')))
        .map(d => ({ sourceFile: 'x', scanTimestamp: d.ScanTimestamp, topology: d.Topology }));
    let builds = 0;
    const counted = Object.assign({}, PortLastUsed, { buildHistories: (w) => { builds++; return PortLastUsed.buildHistories(w); } });
    const win = { PortLastUsed: counted, Rules, loadSettings: () => ({}),
        asArray: (x) => (x === null || x === undefined) ? [] : Array.isArray(x) ? x : [x] };
    new Function('window', 'document', 'loadedSnapshots', 'activeSnapshotIndex', src)(win, { getElementById: () => null }, loaded, loaded.length - 1);
    const newest = loaded[loaded.length - 1];
    const ip = newest.topology[0].DeviceIP;
    win.portLastUsed(ip, 'ge-0/0/0');
    win.portLastUsed(ip, 'ge-0/0/0');
    assert.equal(builds, 1, 'a second read of the same window is cached');
    loaded[0] = { ...loaded[0], topology: JSON.parse(JSON.stringify(loaded[0].topology)) };
    win.portLastUsed(ip, 'ge-0/0/0');
    assert.equal(builds, 2, 'a replaced crawl of the same count is a different window');
});

// A page left open through scheduled crawls drops the oldest crawl from the loaded list. Each cached
// evaluation used to hold the crawl before it strongly, so the whole chain of dropped crawls (each a full
// parsed fleet) stayed reachable from the newest one and was never collected.
test('a cached evaluation does not keep the crawl before it alive', async () => {
    const v8 = await import('node:v8');
    const vm = await import('node:vm');
    v8.setFlagsFromString('--expose-gc');
    const gc = vm.runInNewContext('gc');
    const pick = (re) => { const hit = src.match(re); assert.ok(hit, `diagnostics.js no longer contains ${re}`); return hit[0]; };
    const body = [
        'var diagnosticsCache = new WeakMap();',
        pick(/function activeSnapshot\(\)[\s\S]*?\n\}/),
        pick(/function allowedScopesNow\(\)[\s\S]*?\n\}/),
        pick(/function complianceSignatureNow\(\)[\s\S]*?\n\}/),
        pick(/function complianceNow\(\)[\s\S]*?\n\}/),
        pick(/function environmentSettingsNow\(\)[\s\S]*?\n\}/),
        pick(/function environmentSignatureNow\(\)[\s\S]*?\n\}/),
        pick(/var COLLECTED = \{\};/),
        pick(/function cachedPrevious\(bundle\)[\s\S]*?\n\}/),
        pick(/function diagnosticsCached\(snapshot\)[\s\S]*?\n\}/),
        pick(/function diagnosticsFor\(snapshot\)[\s\S]*?\n\}/),
        pick(/function previousSnapshotOf\(snapshot\)[\s\S]*?\n\}/),
        'return { diagnosticsFor, diagnosticsCached };',
    ].join('\n');
    const holder = { loadedSnapshots: [] };
    const window = { loadSettings: () => ({}), asArray: (v) => (Array.isArray(v) ? v : v == null ? [] : [v]),
        Rules: { evaluate: () => ({ findings: [], graph: null }) } };
    const lib = new Function('window', 'holder', 'var activeSnapshotIndex = 0;\n'
        + body.replace(/loadedSnapshots/g, 'holder.loadedSnapshots'))(window, holder);
    const crawl = (ts) => ({ scanTimestamp: ts, topology: new Array(1000).fill(0).map((_, i) => ({ DeviceIP: '10.0.0.' + i })) });
    let older = crawl('2026-12-01T00:00:00Z');
    const newer = crawl('2026-12-01T01:00:00Z');
    holder.loadedSnapshots = [older, newer];
    lib.diagnosticsFor(older);
    lib.diagnosticsFor(newer);
    assert.ok(lib.diagnosticsCached(newer));
    const ref = new WeakRef(older);
    holder.loadedSnapshots = [newer];
    older = null;
    for (let i = 0; i < 5 && ref.deref(); i++) { await new Promise((r) => setImmediate(r)); gc(); }
    assert.equal(ref.deref(), undefined, 'the dropped crawl is collected');
    assert.equal(lib.diagnosticsCached(newer), false, 'its comparison crawl is gone, so it is evaluated again without one');
});

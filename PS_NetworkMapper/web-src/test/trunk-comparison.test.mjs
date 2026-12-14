// The two trunk comparisons - VLAN membership (F11) and spanning-tree scopes (G2) - against the shapes a
// real campus prints. A distribution trunk routinely carries every VLAN (`vlan members all`) and, under
// VSTP, an instance per VLAN, while the closet below it carries only its own. Comparing the two ends'
// sets alone reported that pruning as F11 on nearly every uplink of a production fleet, so each test
// here pairs the pruned shape (no error) with the real fault it must still find.
import test from 'node:test';
import assert from 'node:assert';
import Rules from '../rules.js';
import { microNode, microRow, link, vlan, setVlans, setStp, addClient, SCAN_TIMESTAMP } from '../tools/micro-topologies.mjs';

const { evaluate, OUTCOME } = Rules;
const snapshot = (devices) => ({ Topology: devices, ScanTimestamp: SCAN_TIMESTAMP });
const TRUNK_RULES = ['vlan-absent-on-one-trunk-end', 'trunk-carries-unused-vlans', 'stp-scope-drift', 'stp-protocol-differs'];
const run = (devices, rules = TRUNK_RULES) => evaluate(snapshot(devices), { rules });
const only = (list) => { assert.equal(list.length, 1, `expected exactly one, got ${list.length}`); return list[0]; };
const located = (f) => `${f.ruleId} ${f.severity} ${f.deviceIp} ${f.port}`;
const named = (result, id) => result.findings.filter(f => f.ruleId === id);
// The pruning rule is one finding per switch since the rules audit, its links listed in the evidence;
// each link carries what a per-link finding used to.
const prunedLinks = (result) => named(result, 'trunk-carries-unused-vlans').flatMap(f => f.evidence.links);

const DIST = '10.30.0.10';
const ACC = '10.30.0.20';

// A frame and a closet joined on xe-0/1/0 <-> xe-0/2/0. The frame trunks `distTrunk`; the closet trunks
// `accTrunk` up and has one access port per tag in `accAccess`. The frame also has a second downlink
// carrying `distElsewhere`, so a VLAN can be "in use on the frame" without being on this link.
function frameAndCloset({ distTrunk, accTrunk, accAccess = [], distElsewhere = [], defaultMembers = [] }) {
    const dist = microNode(DIST, 'micro-dist.example.net', { ports: ['xe-0/1/0', 'xe-0/1/1'] });
    const acc = microNode(ACC, 'micro-acc.example.net', {
        ports: ['xe-0/2/0', ...accAccess.map((_, i) => `ge-0/0/${i}`), ...defaultMembers.map((_, i) => `ge-0/0/${20 + i}`)],
    });
    link(dist, 'xe-0/1/0', acc, 'xe-0/2/0');
    const tags = [...new Set([...distTrunk, ...accTrunk, ...accAccess, ...distElsewhere, 1])].sort((a, b) => a - b);
    const nameOf = (tag) => (tag === 1 ? 'default' : `V${tag}`);
    setVlans(dist, tags.map(tag => vlan(nameOf(tag), tag, [
        ...(distTrunk.includes(tag) ? ['xe-0/1/0.0'] : []),
        ...(distElsewhere.includes(tag) ? ['xe-0/1/1.0'] : []),
    ])));
    setVlans(acc, tags.map(tag => vlan(nameOf(tag), tag, [
        ...(accTrunk.includes(tag) ? ['xe-0/2/0.0'] : []),
        ...accAccess.map((t, i) => (t === tag ? `ge-0/0/${i}.0` : null)).filter(Boolean),
        ...(tag === 1 ? defaultMembers.map((_, i) => `ge-0/0/${20 + i}.0`) : []),
    ])));
    return { dist, acc };
}

const fwd = { State: 'FWD', Role: 'DESG' };
const root = { State: 'FWD', Role: 'ROOT' };
const scopes = (keys, detail) => Object.fromEntries(keys.map(k => [k, detail]));

// ---------------------------------------------------------------------------------------------------
// VLAN membership

test('an over-trunked uplink is pruning: info on the closet end, never the F11 error', () => {
    const { dist, acc } = frameAndCloset({
        distTrunk: [10, 20, 30, 40, 50], accTrunk: [10, 20], accAccess: [10, 20], distElsewhere: [30, 40, 50],
    });
    const result = run([dist, acc]);
    assert.deepEqual(result.findings.map(located), [`trunk-carries-unused-vlans info ${ACC} null`]);
    const info = only(prunedLinks(result));
    assert.equal(info.port, 'xe-0/2/0');
    assert.deepEqual(info.missingHere, []);
    assert.deepEqual(info.unusedHere, [30, 40, 50]);
    assert.deepEqual(info.far, [10, 20, 30, 40, 50]);
    assert.equal(info.farIp, DIST);
    // The error rule evaluated the edge and passed it - not skipped, not unevaluated.
    const records = result.records.filter(r => r.ruleId === 'vlan-absent-on-one-trunk-end' && r.deviceIp === ACC);
    assert.deepEqual(records.map(r => r.outcome), [OUTCOME.PASSED]);
});

test('a VLAN the closet uses on its access ports and its uplink does not carry is the F11 error', () => {
    // VLAN 30 is on a closet access port and on the frame's other downlink, and missing from this uplink.
    const { dist, acc } = frameAndCloset({
        distTrunk: [10, 20, 30, 40], accTrunk: [10, 20], accAccess: [10, 20, 30], distElsewhere: [30, 40],
    });
    const result = run([dist, acc]);
    const error = named(result, 'vlan-absent-on-one-trunk-end');
    assert.deepEqual(error.map(located), [`vlan-absent-on-one-trunk-end error ${ACC} xe-0/2/0`]);
    assert.deepEqual(error[0].evidence.missingHere, [30]);
    assert.deepEqual(error[0].evidence.unusedHere, [40]);
    // The pruned VLAN is still visible, on the info rule, without being part of the error.
    assert.deepEqual(prunedLinks(result)[0].unusedHere, [40]);
});

test('a client learned in the VLAN counts as use even with no configured member elsewhere', () => {
    const { dist, acc } = frameAndCloset({ distTrunk: [10, 30], accTrunk: [10], accAccess: [10], distElsewhere: [30] });
    addClient(acc, 'ge-0/0/0', { mac: 'aa:bb:00:00:00:30', tag: 30, vlanName: 'V30' });
    const error = named(run([dist, acc]), 'vlan-absent-on-one-trunk-end');
    assert.deepEqual(error.map(f => f.evidence.missingHere), [[30]]);
});

test('a VLAN the far end trunks here and uses nowhere else is over-trunking, not F11', () => {
    // The closet uses 30; the frame trunks 30 down this link only and the closet's uplink lacks it -
    // nothing in VLAN 30 exists above the closet to be stranded.
    const { dist, acc } = frameAndCloset({ distTrunk: [10, 30], accTrunk: [10], accAccess: [10, 30] });
    const result = run([dist, acc]);
    assert.deepEqual(named(result, 'vlan-absent-on-one-trunk-end'), []);
    const info = named(result, 'trunk-carries-unused-vlans');
    assert.deepEqual(info.map(f => [f.deviceIp, f.evidence.links.map(l => [l.port, l.unusedHere, l.unusedFar])]),
        [[ACC, [['xe-0/2/0', [], [30]]]]]);
});

test('default-VLAN membership alone is not use: on some platforms every unconfigured port is in it', () => {
    const { dist, acc } = frameAndCloset({
        distTrunk: [1, 10], accTrunk: [10], accAccess: [10], distElsewhere: [1], defaultMembers: [1, 1, 1],
    });
    assert.deepEqual(named(run([dist, acc]), 'vlan-absent-on-one-trunk-end'), []);
    // Traffic in it is use, though: a host learned in VLAN 1 on the closet is stranded behind the uplink.
    addClient(acc, 'ge-0/0/20', { mac: 'aa:bb:00:00:00:01', tag: 1, vlanName: 'default' });
    dist.MacTable.push({ RoutingInstance: 'default-switch', VlanName: 'default', MacAddress: 'aa:bb:00:00:01:01',
        Flags: 'D', Age: null, Interface: 'xe-0/1/1.0', PhysicalPort: 'xe-0/1/1' });
    assert.deepEqual(named(run([dist, acc]), 'vlan-absent-on-one-trunk-end').map(f => f.evidence.missingHere), [[1]]);
});

test('a trunk end that is down is not a subject: a dark trunk prints no members at all', () => {
    const { dist, acc } = frameAndCloset({
        distTrunk: [10, 20, 30], accTrunk: [10, 20], accAccess: [10, 20, 30], distElsewhere: [30],
    });
    acc.Interfaces.find(r => r.Port === 'xe-0/2/0').Link = 'down';
    const result = run([dist, acc], ['vlan-absent-on-one-trunk-end']);
    assert.deepEqual(result.findings, []);
    assert.equal(result.stats['vlan-absent-on-one-trunk-end'].evaluated, 0);
});

// The edge is keyed on the aggregate (section 5.3), so the comparison reads ae0's membership and never a
// member's empty Vlans[]; a MAC learned on a member is the link itself, not use elsewhere.
test('a LAG is compared on its bundle, and its members are part of the link', () => {
    const build = (accUsesThirty) => {
        const dist = microNode(DIST, 'micro-dist.example.net', { ports: [
            microRow('ae0', { BundleMembers: ['xe-0/1/0', 'xe-0/1/1'] }),
            microRow('xe-0/1/0', { Bundle: 'ae0' }), microRow('xe-0/1/1', { Bundle: 'ae0' }), 'xe-0/1/2'] });
        const acc = microNode(ACC, 'micro-acc.example.net', { ports: [
            microRow('ae0', { BundleMembers: ['xe-0/2/0', 'xe-0/2/1'] }),
            microRow('xe-0/2/0', { Bundle: 'ae0' }), microRow('xe-0/2/1', { Bundle: 'ae0' }), 'ge-0/0/0', 'ge-0/0/1'] });
        link(dist, 'xe-0/1/0', acc, 'xe-0/2/0');
        link(dist, 'xe-0/1/1', acc, 'xe-0/2/1');
        setVlans(dist, [vlan('V10', 10, ['ae0.0', 'xe-0/1/2.0']), vlan('V30', 30, ['ae0.0', 'xe-0/1/2.0'])]);
        setVlans(acc, [vlan('V10', 10, ['ae0.0', 'ge-0/0/0.0']),
            vlan('V30', 30, accUsesThirty ? ['ge-0/0/1.0'] : [])]);
        // Frames in VLAN 30 crossing the bundle are learned on a member, which must not read as use.
        acc.MacTable.push({ RoutingInstance: 'default-switch', VlanName: 'V30', MacAddress: 'aa:bb:00:00:03:00',
            Flags: 'D', Age: null, Interface: 'ae0.0', PhysicalPort: 'xe-0/2/1' });
        return [dist, acc];
    };
    const pruned = run(build(false));
    assert.deepEqual(pruned.findings.map(located), [`trunk-carries-unused-vlans info ${ACC} null`]);
    assert.deepEqual(prunedLinks(pruned).map(l => l.port), ['ae0']);
    const fault = run(build(true));
    const error = named(fault, 'vlan-absent-on-one-trunk-end');
    assert.deepEqual(error.map(located), [`vlan-absent-on-one-trunk-end error ${ACC} ae0`]);
    assert.deepEqual(error[0].evidence.missingHere, [30]);
    // No member port is ever a subject: the members carry no membership of their own. (The pruning rule
    // is device-scoped, so its records carry no port at all.)
    assert.ok(fault.records.every(r => r.port === 'ae0' || (r.ruleId === 'trunk-carries-unused-vlans' && r.port === null)),
        JSON.stringify(fault.records.map(r => r.port)));
    assert.ok(prunedLinks(fault).every(l => l.port === 'ae0'));
});

// ---------------------------------------------------------------------------------------------------
// Spanning-tree scopes

test('VSTP instances for VLANs the closet does not use are not drift', () => {
    const { dist, acc } = frameAndCloset({
        distTrunk: [10, 20, 30, 40], accTrunk: [10, 20], accAccess: [10, 20], distElsewhere: [30, 40],
    });
    setStp(dist, 'xe-0/1/0', scopes(['instance 0', 'VLAN 10', 'VLAN 20', 'VLAN 30', 'VLAN 40'], fwd));
    setStp(dist, 'xe-0/1/1', scopes(['instance 0', 'VLAN 30', 'VLAN 40'], fwd));
    setStp(acc, 'xe-0/2/0', scopes(['instance 0', 'VLAN 10', 'VLAN 20'], root));
    setStp(acc, 'ge-0/0/0', scopes(['instance 0', 'VLAN 10'], fwd));
    setStp(acc, 'ge-0/0/1', scopes(['instance 0', 'VLAN 20'], fwd));
    const result = run([dist, acc], ['stp-scope-drift', 'stp-protocol-differs']);
    assert.deepEqual(result.findings, []);
    assert.ok(result.stats['stp-scope-drift'].passed >= 2);
});

test('a VSTP instance the closet runs on its access ports and not on its uplink is drift', () => {
    const { dist, acc } = frameAndCloset({
        distTrunk: [10, 20, 30], accTrunk: [10, 20], accAccess: [10, 20, 30], distElsewhere: [30],
    });
    setStp(dist, 'xe-0/1/0', scopes(['instance 0', 'VLAN 10', 'VLAN 20', 'VLAN 30'], fwd));
    setStp(dist, 'xe-0/1/1', scopes(['instance 0', 'VLAN 30'], fwd));
    setStp(acc, 'xe-0/2/0', scopes(['instance 0', 'VLAN 10', 'VLAN 20'], root));
    setStp(acc, 'ge-0/0/2', scopes(['instance 0', 'VLAN 30'], fwd));
    const drift = named(run([dist, acc], ['stp-scope-drift', 'stp-protocol-differs']), 'stp-scope-drift');
    assert.deepEqual(drift.map(located), [`stp-scope-drift warning ${ACC} xe-0/2/0`]);
    assert.deepEqual(drift[0].evidence.missingHere, ['VLAN 30']);
    assert.equal(drift[0].evidence.noInstanceHere, false);
});

test('two ends running different protocols are one protocol finding, not a list of missing instances', () => {
    // The frame runs VSTP; the closet runs plain RSTP everywhere.
    const { dist, acc } = frameAndCloset({
        distTrunk: [10, 20, 30], accTrunk: [10, 20, 30], accAccess: [10, 20, 30], distElsewhere: [10, 20, 30],
    });
    setStp(dist, 'xe-0/1/0', scopes(['VLAN 10', 'VLAN 20', 'VLAN 30'], fwd));
    setStp(dist, 'xe-0/1/1', scopes(['VLAN 10', 'VLAN 20', 'VLAN 30'], fwd));
    for (const port of ['xe-0/2/0', 'ge-0/0/0', 'ge-0/0/1', 'ge-0/0/2']) setStp(acc, port, scopes(['instance 0'], fwd));
    dist.StpBridge = ['VLAN 10', 'VLAN 20', 'VLAN 30'].map(Scope => ({ Scope, EnabledProtocol: 'VSTP' }));
    acc.StpBridge = [{ Scope: 'instance 0', EnabledProtocol: 'RSTP' }];
    const result = run([dist, acc], ['stp-scope-drift', 'stp-protocol-differs']);
    // Info since the rules audit: two protocols interoperate through the CST, so the difference is a
    // design fact to know about; only spanning tree OFF at one end stays a warning.
    assert.deepEqual(result.findings.map(located), [`stp-protocol-differs info ${DIST} xe-0/1/0`]);
    const { here, far } = result.findings[0].evidence;
    assert.deepEqual([here.ip, here.protocols, here.enabledProtocol], [DIST, ['VSTP'], ['VSTP']]);
    assert.deepEqual([far.ip, far.protocols, far.enabledProtocol], [ACC, ['RSTP'], ['RSTP']]);
});

test('MSTP and RSTP both print instance 0, and the bridge view is what tells them apart', () => {
    const { dist, acc } = frameAndCloset({ distTrunk: [10], accTrunk: [10], accAccess: [10], distElsewhere: [10] });
    setStp(dist, 'xe-0/1/0', scopes(['instance 0'], fwd));
    setStp(acc, 'xe-0/2/0', scopes(['instance 0'], root));
    dist.StpBridge = [{ Scope: 'instance 0', EnabledProtocol: 'RSTP' }];
    acc.StpBridge = [{ Scope: 'CIST', EnabledProtocol: 'MSTP' }];
    const result = run([dist, acc], ['stp-scope-drift', 'stp-protocol-differs']);
    assert.deepEqual(result.findings.map(located), [`stp-protocol-differs info ${DIST} xe-0/1/0`]);
    assert.deepEqual(result.findings[0].evidence.far.protocols, ['MSTP']);
});

test('spanning tree off on one port of a switch that runs it elsewhere is drift, and says so', () => {
    const { dist, acc } = frameAndCloset({ distTrunk: [10], accTrunk: [10], accAccess: [10], distElsewhere: [10] });
    setStp(dist, 'xe-0/1/0', scopes(['instance 0'], fwd));
    setStp(dist, 'xe-0/1/1', scopes(['instance 0'], fwd));
    setStp(acc, 'ge-0/0/0', scopes(['instance 0'], fwd));    // the uplink itself has no instance
    const result = run([dist, acc], ['stp-scope-drift', 'stp-protocol-differs']);
    assert.deepEqual(result.findings.map(located), [`stp-scope-drift warning ${ACC} xe-0/2/0`]);
    assert.equal(result.findings[0].evidence.noInstanceHere, true);
    assert.deepEqual(result.findings[0].evidence.missingHere, ['instance 0']);
});

test('a switch running no spanning tree at all is a protocol difference named "none"', () => {
    const { dist, acc } = frameAndCloset({ distTrunk: [10], accTrunk: [10], accAccess: [10], distElsewhere: [10] });
    setStp(dist, 'xe-0/1/0', scopes(['instance 0'], fwd));
    setStp(dist, 'xe-0/1/1', scopes(['instance 0'], fwd));
    const result = run([dist, acc], ['stp-scope-drift', 'stp-protocol-differs']);
    assert.deepEqual(result.findings.map(located), [`stp-protocol-differs warning ${DIST} xe-0/1/0`]);
    assert.deepEqual(result.findings[0].evidence.far.protocols, ['none']);
    // Without the STP section the closet cannot say, and the guard names the gap instead.
    acc.SectionsCaptured = acc.SectionsCaptured.filter(s => s !== 'STP');
    const blind = run([dist, acc], ['stp-protocol-differs']);
    assert.deepEqual(blind.findings, []);
    assert.ok(blind.stats['stp-protocol-differs'].missing['section:STP']
        || blind.stats['stp-protocol-differs'].missing['far.section:STP']);
});

// Section 3. The rule framework's guarantees, which are mostly about the two outcomes that are not
// "fired": a rule that could not see its input has to say so, and a rule whose condition held for a
// reason an operator already knows about has to say which one.
//
// The load-bearing test in this file is the Partial pair and its mutation. A rule reading an empty
// container on a truncated node looks exactly like a rule reading a healthy one, so the assertion is not
// only "NOT_EVALUATED on the Partial node" but "still NOT_EVALUATED after the missing field is filled in
// behind SectionsCaptured's back" - which is the state a field-list guard passes and a section guard does
// not.
import test from 'node:test';
import assert from 'node:assert';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Rules from '../rules.js';
import L2Graph from '../l2-graph.js';
import { byName, microNode, microRow, link, CAPTURE_SECTIONS, SCAN_TIMESTAMP } from '../tools/micro-topologies.mjs';
import { makeTempDir } from './temp-dir.mjs';

const { evaluate, RULES, OUTCOME, FIELD_SECTION, COMPARATORS, cidrContains, vridOf } = Rules;
const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, '..', '..');
const GENERATOR = path.join(ROOT, 'web-src', 'tools', 'generate-fixture.mjs');

const clone = (value) => structuredClone(value);
const snapshot = (devices) => ({ Topology: devices, ScanTimestamp: SCAN_TIMESTAMP });
const recordsFor = (result, ruleId, deviceIp) => result.records.filter(
    r => r.ruleId === ruleId && (deviceIp === undefined || r.deviceIp === deviceIp));
const only = (list) => { assert.equal(list.length, 1, `expected exactly one, got ${list.length}`); return list[0]; };

// A single switch with one fully-populated extensive row, so a rule's condition is the only variable.
// Every field FIELD_SECTION knows about is present: an absent field is a different test.
function detailRow(port, extra = {}) {
    return microRow(port, {
        Link: 'up', Admin: 'up',
        Mtu: 1514, SpeedConfigured: 'Auto', SpeedNegotiated: '1000 Mbps',
        Duplex: 'Full-duplex', DuplexNegotiated: 'Full-duplex',
        AutoNegotiation: 'Enabled', NegotiationStatus: 'Complete',
        MediaType: 'Copper', MacAddress: '02:ab:00:00:00:01', LinkLevelType: 'Ethernet',
        CarrierTransitions: 2, InputBytes: 700000, OutputBytes: 560000, InputBps: 1000, OutputBps: 800,
        InputErrors: { Errors: 0, Drops: 0, 'Framing errors': 0 },
        OutputErrors: { Errors: 0, Drops: 0, 'Carrier transitions': 2 },
        ActiveAlarms: 'None', ActiveDefects: 'None', StatisticsLastCleared: 'Never',
        InputPackets: 1000, OutputPackets: 800, RemoteFault: 'Online',
        InterfaceFlags: 'SNMP-Traps Internal: 0x4000', DeviceFlags: 'Present Running',
        BpduError: 'None', LoopDetectPduError: 'None', EthernetSwitchingError: 'None', MacRewriteError: 'None',
        MacStatistics: { 'CRC/Align errors': { Receive: 0, Transmit: 0 } },
        PcsStatistics: {}, FecStatistics: {},
        LastFlappedSeconds: 86400, LastFlappedState: 'Parsed',
        PoE: 'Unknown', PoeAdminStatus: null, PoeOperStatus: null, PoePairMode: null,
        PoeMaxPower: null, PoePriority: null, PoePowerConsumption: null, PoeClass: null,
        Dot1x: [],
        ...extra,
    });
}

// Uptime as the worker records it: a boot timestamp, not a duration.
function oneSwitch(rows, extra = {}) {
    const node = microNode('10.30.9.10', 'micro-rules.example.net', { ports: rows });
    node.CaptureTimestamp = SCAN_TIMESTAMP;
    node.Uptime = '2026-06-01 03:14:00 UTC';
    Object.assign(node, extra);
    return snapshot([node]);
}

const ruleOn = (rows, ruleId, extra) => {
    const result = evaluate(oneSwitch(rows, extra), { rules: [ruleId] });
    return { result, record: result.records[0] || null, finding: result.findings[0] || null };
};

// ---------------------------------------------------------------------------------------------------
// The guard framework

test('a field is declared against the section that supplies it, and the fixture drops both together', () => {
    const source = fs.readFileSync(GENERATOR, 'utf8');
    const block = /const SECTION_SUPPLIES = \{\n([\s\S]*?)\n\};\n/.exec(source);
    assert.ok(block, 'SECTION_SUPPLIES is no longer a single object literal in the generator');
    // Split on the top-level "NAME: (node) =>" headers; each body is what dropping that section costs.
    const bodies = new Map();
    let current = null;
    for (const raw of block[1].split('\n')) {
        // Comments out first: prose explaining a blanker is full of "word:" shapes that read as fields.
        const line = raw.replace(/\/\/.*$/, '');
        const header = /^    ([A-Z_0-9]+): \(node\) =>(.*)$/.exec(line);
        // The remainder of the header line counts: a one-field section is written on a single line.
        if (header) { current = header[1]; bodies.set(current, [header[2]]); continue; }
        if (current) bodies.get(current).push(line);
    }
    // Fields a section supplies that no rule reads yet. The list is the mechanism: when a rule starts
    // reading one, it moves out of here and into FIELD_SECTION.
    const UNREAD_BY_RULES = [
        'MasterCpuUtilization', 'MasterMemoryUtilization', 'LastConfigured', 'LastConfiguredBy',
        'Dot1x_State', 'Dot1x_User',
    ];
    for (const [section, lines] of bodies) {
        const text = lines.join('\n');
        const assigned = new Set([...text.matchAll(/(?:^|[\s{,.])([A-Za-z][A-Za-z0-9_]*)\s*[:=](?!=)/g)]
            .map(m => m[1]).filter(name => !['node', 'row', 'client', 'Receive', 'Transmit'].includes(name)));
        for (const field of assigned) {
            if (UNREAD_BY_RULES.includes(field)) continue;
            assert.equal(FIELD_SECTION[field], section,
                `the fixture drops ${field} with ${section}, so FIELD_SECTION has to name that section `
                + `for it (or the field belongs in UNREAD_BY_RULES in this test)`);
        }
        const declared = Object.keys(FIELD_SECTION).filter(f => FIELD_SECTION[f] === section);
        for (const field of declared) {
            assert.ok(assigned.has(field),
                `FIELD_SECTION says ${section} supplies ${field}, but the fixture's blanker for that `
                + `section leaves it behind - which is the false clean the guard exists to prevent`);
        }
    }
});

test('a truncated section and an unreported field are different missing datums', () => {
    const micro = byName('partial-node-missing-stp-section');
    const result = evaluate(micro.snapshot, { rules: ['duplex-half-on-up-link'] });
    // The Partial node lost the tail from STP onwards, extensive included.
    for (const record of recordsFor(result, 'duplex-half-on-up-link', micro.partialIp)) {
        assert.equal(record.outcome, OUTCOME.NOT_EVALUATED);
        assert.equal(record.missing, 'section:INTERFACES_EXT');
    }
    assert.ok(recordsFor(result, 'duplex-half-on-up-link', micro.partialIp).length, 'the truncated node is still a subject');
    // The healthy node captured every section; its micro rows simply carry no extensive values. A field
    // the delivered section does not report is hardware absence (an optic has no duplex), so those
    // rows are not subjects at all - counting them as unevaluated is what buried the histogram under
    // every optical port in the fleet.
    const healthy = recordsFor(result, 'duplex-half-on-up-link').filter(r => r.deviceIp !== micro.partialIp);
    assert.deepEqual(healthy, []);
    assert.ok(result.stats['duplex-half-on-up-link'].skipped > 0);
    assert.deepEqual(result.findings, []);
    assert.equal(result.stats['duplex-half-on-up-link'].evaluated, 0);
    assert.equal(result.stats['duplex-half-on-up-link'].notEvaluated, result.records.length);
});

test('filling a field the section never delivered does not make the rule evaluable', () => {
    const micro = byName('partial-node-missing-stp-section');
    const mutated = clone(micro.snapshot);
    const partial = mutated.Topology.find(d => String(d.DeviceIP) === micro.partialIp);
    // Exactly the state a needs: ['Interfaces[].Duplex'] guard would pass: the value is there, the
    // section is not, and half-duplex on an up port is the rule's own firing condition.
    partial.Interfaces[0].Duplex = 'Half-duplex';
    partial.Interfaces[0].Link = 'up';
    assert.equal(partial.SectionsCaptured.includes('INTERFACES_EXT'), false);
    const result = evaluate(mutated, { rules: ['duplex-half-on-up-link'] });
    const record = only(recordsFor(result, 'duplex-half-on-up-link', micro.partialIp).filter(r => r.port === 'xe-0/0/0'));
    assert.equal(record.outcome, OUTCOME.NOT_EVALUATED);
    assert.equal(record.missing, 'section:INTERFACES_EXT');
    assert.deepEqual(result.findings, []);
});

test('an empty counter container is NOT_EVALUATED, not a pass', () => {
    // Section 3.2's own example: InputErrors defaults to {} and serializes as {}, so a path check on the
    // container passes with zero data.
    const empty = ruleOn([detailRow('ge-0/0/0', { InputErrors: {} })], 'input-errors-present');
    assert.equal(empty.record.outcome, OUTCOME.NOT_EVALUATED);
    assert.equal(empty.record.missing, 'Interfaces[].InputErrors[Errors]');

    const zero = ruleOn([detailRow('ge-0/0/0')], 'input-errors-present');
    assert.equal(zero.record.outcome, OUTCOME.PASSED);

    const errors = ruleOn([detailRow('ge-0/0/0', { InputErrors: { Errors: 41 } })], 'input-errors-present');
    assert.equal(errors.record.outcome, OUTCOME.FIRED);
    assert.equal(errors.finding.evidence.value, 41);
});

test('a non-number reaching a numeric comparator is NOT_EVALUATED', () => {
    // 5e9 > null is true, which is why the type guard lives in the comparator and not in each rule.
    assert.equal(COMPARATORS.gt(null, 0), null);
    assert.equal(COMPARATORS.gt(undefined, 0), null);
    assert.equal(COMPARATORS.gt('41', 0), null);
    assert.equal(COMPARATORS.gt(41, 0), true);
    assert.equal(COMPARATORS.gt(0, 0), false);

    const stringly = ruleOn([detailRow('ge-0/0/0', { InputErrors: { Errors: '41' } })], 'input-errors-present');
    assert.equal(stringly.record.outcome, OUTCOME.NOT_EVALUATED);
    assert.equal(stringly.record.missing, 'Interfaces[].InputErrors[Errors]');
});

test('G-NOSCAN stops every rule on a device that contributed nothing', () => {
    const result = evaluate(oneSwitch([detailRow('ge-0/0/0', { Duplex: 'Half-duplex' })], {
        ScanStatus: 'Timeout', ScanError: 'ssh: connect to host 10.30.9.10 port 22: Connection timed out',
    }));
    assert.deepEqual(result.findings, []);
    const evaluated = result.records.filter(r => r.outcome !== OUTCOME.NOT_EVALUATED);
    assert.deepEqual(evaluated, []);
    for (const record of result.records) assert.equal(record.missing, 'scan:Timeout');
});

test('a two-ended rule reads a blank far end as unknown, never as agreement', () => {
    const a = microNode('10.30.9.10', 'micro-edge-a.example.net', { ports: [detailRow('xe-0/0/0', { Duplex: 'Half-duplex' })] });
    const b = microNode('10.30.9.11', 'micro-edge-b.example.net', { ports: [detailRow('xe-0/0/0')] });
    link(a, 'xe-0/0/0', b, 'xe-0/0/0');
    const both = evaluate(snapshot([clone(a), clone(b)]), { rules: ['duplex-mismatch'] });
    const finding = only(both.findings);
    // Anchored at the half-duplex end, once, though both ends are subjects.
    assert.equal(finding.deviceIp, '10.30.9.10');
    assert.equal(finding.port, 'xe-0/0/0');
    assert.equal(finding.evidence.far.duplex, 'Full-duplex');
    assert.equal(both.records.length, 2);

    const timedOut = clone(b);
    timedOut.ScanStatus = 'Timeout';
    timedOut.Interfaces = [];
    timedOut.Neighbors = [];
    timedOut.SectionsCaptured = [];
    const half = evaluate(snapshot([clone(a), timedOut]), { rules: ['duplex-mismatch'] });
    assert.deepEqual(half.findings, []);
    const missing = half.records.map(r => r.missing).sort();
    assert.deepEqual(missing, ['far.scan:Timeout', 'scan:Timeout']);
});

// ---------------------------------------------------------------------------------------------------
// Section 3.4's three traps

test('a down port is not a subject of a duplex rule, and an up one is', () => {
    // All 25 link-down ports in the measured capture print Half-duplex.
    const dark = ruleOn([detailRow('ge-0/0/0', { Link: 'down', Admin: 'up', Duplex: 'Half-duplex' })], 'duplex-half-on-up-link');
    assert.deepEqual(dark.result.records, []);
    assert.equal(dark.result.stats['duplex-half-on-up-link'].skipped, 1);

    const live = ruleOn([detailRow('ge-0/0/0', { Duplex: 'Half-duplex' })], 'duplex-half-on-up-link');
    assert.equal(live.record.outcome, OUTCOME.FIRED);
    assert.equal(live.finding.severity, 'warning');
});

test('output drops are not an error to any rule', () => {
    // The healthiest access port in the capture carries 14,635 drops against zero errors both ways.
    const result = evaluate(oneSwitch([detailRow('ge-0/0/0', {
        OutputErrors: { Errors: 0, Drops: 14635, 'Carrier transitions': 2 },
        InputErrors: { Errors: 0, Drops: 9000, 'Framing errors': 0 },
    })]));
    assert.deepEqual(result.findings, []);
});

test('a LINK alarm is a fault on an up port and noise on a down one', () => {
    const up = ruleOn([detailRow('ge-0/0/0', { ActiveAlarms: 'LINK' })], 'link-alarm-on-up-port');
    assert.equal(up.record.outcome, OUTCOME.FIRED);
    const down = ruleOn([detailRow('ge-0/0/0', { Link: 'down', ActiveAlarms: 'LINK', Duplex: 'Half-duplex' })], 'link-alarm-on-up-port');
    assert.deepEqual(down.result.records, []);
});

// ---------------------------------------------------------------------------------------------------
// Suppression (section 3.3)

test('a suppressor names itself on the record, and an unevaluable one leaves the finding standing', () => {
    const med = {
        MedNeighbors: [{
            LocalPort: 'ge-0/0/0.0', Manufacturer: 'Contoso Telecom', ModelName: 'CT-4100',
            SerialNumber: 'CTX000000001', HardwareRevision: 'CT4100-A1', SoftwareRevision: '6.8.5',
        }],
    };
    const rows = [detailRow('ge-0/0/0', { AutoNegotiation: 'Disabled' }), detailRow('ge-0/0/1', { AutoNegotiation: 'Disabled' })];

    const result = evaluate(oneSwitch(clone(rows), med), { rules: ['autoneg-disabled'] });
    const suppressed = only(recordsFor(result, 'autoneg-disabled').filter(r => r.port === 'ge-0/0/0'));
    assert.equal(suppressed.outcome, OUTCOME.SUPPRESSED);
    assert.deepEqual(suppressed.by, ['faces-med-endpoint']);
    const fired = only(result.findings);
    assert.equal(fired.port, 'ge-0/0/1');
    assert.deepEqual(fired.suppressors.evaluated, ['faces-med-endpoint']);
    assert.deepEqual(fired.suppressors.unevaluated, []);
    assert.equal(result.stats['autoneg-disabled'].suppressed, 1);
    assert.equal(result.stats['autoneg-disabled'].fired, 1);
    assert.equal(result.stats['autoneg-disabled'].evaluated, 2);

    // The LLDP section never arrived, so whether the port faces an endpoint is unknown - which is not
    // the same as knowing it does not.
    const blind = clone(oneSwitch(clone(rows), med));
    blind.Topology[0].SectionsCaptured = CAPTURE_SECTIONS.filter(s => s !== 'LLDP');
    blind.Topology[0].MedNeighbors = [];
    const unknown = evaluate(blind, { rules: ['autoneg-disabled'] });
    assert.equal(unknown.findings.length, 2);
    for (const finding of unknown.findings) {
        assert.deepEqual(finding.suppressors.unevaluated, ['faces-med-endpoint']);
        assert.deepEqual(finding.suppressors.evaluated, []);
    }
});

// Two scanned switches joined on ge-0/0/0, so a port rule restricted to switch links has its subject.
// `extra` lands on the first switch, whose records the flap tests read.
function flapPair(row, extra = {}, farRow = detailRow('ge-0/0/0')) {
    const a = microNode('10.30.9.10', 'micro-flap-a.example.net', { ports: [row] });
    const b = microNode('10.30.9.11', 'micro-flap-b.example.net', { ports: [farRow] });
    for (const node of [a, b]) {
        node.CaptureTimestamp = SCAN_TIMESTAMP;
        node.Uptime = '2026-06-01 03:14:00 UTC';
    }
    Object.assign(a, extra);
    link(a, 'ge-0/0/0', b, 'ge-0/0/0');
    return snapshot([a, b]);
}
const flapRecordOf = (result) => only(recordsFor(result, 'port-flapped-recently', '10.30.9.10'));

test('a device that booted within the hour suppresses its own flap findings', () => {
    const flapped = () => detailRow('ge-0/0/0', { LastFlappedSeconds: 600, LastFlappedState: 'Parsed' });
    const settled = evaluate(flapPair(flapped()), { rules: ['port-flapped-recently'] });
    assert.equal(flapRecordOf(settled).outcome, OUTCOME.FIRED);

    const justBooted = evaluate(flapPair(flapped(), { Uptime: '2026-09-08 14:22:07 UTC' }), { rules: ['port-flapped-recently'] });
    const record = flapRecordOf(justBooted);
    assert.equal(record.outcome, OUTCOME.SUPPRESSED);
    assert.deepEqual(record.by, ['recently-rebooted']);

    // Uptime is fifth-from-last in the batch, so its absence is a real state and G-BASELINE's answer to
    // it is "cannot tell", not "assume a long uptime".
    const noUptime = evaluate(flapPair(flapped(), { Uptime: 'Unknown' }), { rules: ['port-flapped-recently'] });
    assert.deepEqual(only(noUptime.findings.filter(f => f.deviceIp === '10.30.9.10')).suppressors.unevaluated, ['recently-rebooted']);

    // The parsed boot age wins over the timestamp: a switch the worker read as up for 300 seconds booted
    // within the hour whatever its Uptime string says.
    const bySeconds = evaluate(flapPair(flapped(), { UptimeSeconds: 300, SectionsCaptured: [...CAPTURE_SECTIONS] }),
        { rules: ['port-flapped-recently'] });
    assert.equal(flapRecordOf(bySeconds).outcome, OUTCOME.SUPPRESSED);

    // "Never" is the healthy state C5 kept a separate field for, and it is not a missing duration.
    const never = evaluate(flapPair(detailRow('ge-0/0/0', { LastFlappedSeconds: null, LastFlappedState: 'Never' })),
        { rules: ['port-flapped-recently'] });
    assert.equal(flapRecordOf(never).outcome, OUTCOME.PASSED);
});

// Host ports flap all day (docks, sleeping PCs, phones rebooting), so a flap is only news on a link
// between switches.
test('a flap on a host port is not a subject; on a switch link it is', () => {
    const row = detailRow('ge-0/0/0', { LastFlappedSeconds: 600, LastFlappedState: 'Parsed' });
    const host = evaluate(oneSwitch([clone(row)]), { rules: ['port-flapped-recently'] });
    assert.deepEqual(host.records, []);
    assert.equal(host.stats['port-flapped-recently'].skipped, 1);
    const uplink = evaluate(flapPair(clone(row)), { rules: ['port-flapped-recently'] });
    assert.equal(flapRecordOf(uplink).outcome, OUTCOME.FIRED);
});

// ---------------------------------------------------------------------------------------------------
// The LLDP-only rules (R2) and the aggregate rule (section 5.3)

test('the neighbour advertisement is compared against the local row, in the real TLV wording', () => {
    assert.equal(Rules.advertisedAutoneg('Autonegotiation [supported, enabled (0x3)], PMD Autonegotiation Capability (0xc036), MAU Type (0x0)'), 'Enabled');
    assert.equal(Rules.advertisedAutoneg('Autonegotiation [supported, disabled (0x1)], PMD Autonegotiation Capability (0xc036), MAU Type (0x0)'), 'Disabled');
    // The form 27 of the capture's 43 blocks advertise, every one of them a switch on an optical port:
    // the field is unavailable, which is no evidence either way rather than evidence of "off".
    assert.equal(Rules.advertisedAutoneg('Autonegotiation [not supported, disabled (0x0)], PMD Autonegotiation Capability (0x0), MAU Type (0x0)'), null);
    assert.equal(Rules.advertisedFrameSize('MTU Size (1514)'), 1514);

    const a = microNode('10.30.9.10', 'micro-tlv-a.example.net', { ports: [detailRow('xe-0/0/0', { AutoNegotiation: 'Disabled' })] });
    const b = microNode('10.30.9.11', 'micro-tlv-b.example.net', { ports: [detailRow('xe-0/0/0')] });
    link(a, 'xe-0/0/0', b, 'xe-0/0/0');
    const result = evaluate(snapshot([a, b]), { rules: ['autoneg-mismatch', 'mtu-mismatch'] });
    // A's local row says disabled while B advertises enabled; B's row and A's advertisement agree.
    const mismatch = only(result.findings.filter(f => f.ruleId === 'autoneg-mismatch'));
    assert.equal(mismatch.deviceIp, '10.30.9.10');
    assert.deepEqual([mismatch.evidence.local, mismatch.evidence.advertised], ['Disabled', 'Enabled']);
    // The micro TLV advertises 9216, but both ends were scanned and both rows say 1514: the far end's
    // own interface row is the measurement, and the TLV is only the fallback for an unscanned peer.
    assert.equal(result.findings.filter(f => f.ruleId === 'mtu-mismatch').length, 0);

    // No neighbour on the port is not a missing datum: the rule has no subject there.
    const alone = evaluate(oneSwitch([detailRow('ge-0/0/9')]), { rules: ['autoneg-mismatch'] });
    assert.deepEqual(alone.records, []);
    assert.equal(alone.stats['autoneg-mismatch'].skipped, 1);
});

// G5, as the audit left it: one warning per link, compared row to row, with the four spellings of a
// standard Ethernet MTU treated as one value.
test('an MTU mismatch is one warning per link, and 1500/1514/1518/1522 are the same MTU', () => {
    const pair = (mtuA, mtuB) => {
        const a = microNode('10.30.9.10', 'micro-mtu-a.example.net', { ports: [detailRow('xe-0/0/0', { Mtu: mtuA })] });
        const b = microNode('10.30.9.11', 'micro-mtu-b.example.net', { ports: [detailRow('xe-0/0/0', { Mtu: mtuB })] });
        link(a, 'xe-0/0/0', b, 'xe-0/0/0');
        return evaluate(snapshot([a, b]), { rules: ['mtu-mismatch'] });
    };
    const jumbo = pair(1514, 9216);
    const finding = only(jumbo.findings);
    assert.equal(finding.severity, 'warning');
    // Anchored on the lower ip|port of the two ends, so either end's scan names the same finding.
    assert.equal(finding.deviceIp, '10.30.9.10');
    for (const [x, y] of [[1514, 1518], [1500, 1522], [1518, 1514]]) {
        assert.deepEqual(pair(x, y).findings, [], `${x} and ${y} are the same payload`);
    }
    assert.ok(Rules.STANDARD_MTUS.includes(1522));
});

test('an aggregate with a down member is one finding on the bundle', () => {
    const down = evaluate(byName('lag-two-members-one-down').snapshot, { rules: ['lag-member-down'] });
    assert.equal(down.findings.length, 2);   // both ends of the micro topology have the same member down
    for (const finding of down.findings) {
        assert.equal(finding.port, 'ae0');
        assert.deepEqual(finding.evidence.members.map(m => m.link), ['up', 'down']);
    }
    const up = evaluate(byName('lag-two-members-up').snapshot, { rules: ['lag-member-down'] });
    assert.deepEqual(up.findings, []);
    // The members themselves are not subjects: only a row that owns a bundle is.
    assert.equal(up.stats['lag-member-down'].skipped, up.subjectCounts.port - 2);
});

test('a rule may not be selected by a name no rule has', () => {
    assert.throws(() => evaluate(oneSwitch([detailRow('ge-0/0/0')]), { rules: ['no-such-rule'] }), /unknown rule/);
    // Every rule declares only suppressors the engine knows, checked by running all of them.
    assert.doesNotThrow(() => evaluate(oneSwitch([detailRow('ge-0/0/0', {
        AutoNegotiation: 'Disabled', NegotiationStatus: 'Incomplete', RemoteFault: 'Local',
        ActiveAlarms: 'LINK', BpduError: 'Detected', LoopDetectPduError: 'Detected',
        EthernetSwitchingError: 'Detected', MacRewriteError: 'Detected',
        InputErrors: { Errors: 1, 'Framing errors': 1 }, OutputErrors: { Errors: 1 },
        MacStatistics: { 'CRC/Align errors': { Receive: 1 } },
        LastFlappedSeconds: 10, LastFlappedState: 'Parsed',
        PoE: 'Enabled (0.0W)', PoeAdminStatus: 'Disabled', PoeOperStatus: 'Denied',
        Dot1x: [{ Interface: 'ge-0/0/0.0', Role: 'Authenticator', State: 'Held', MacAddress: '02:ab:00:00:00:09', User: null }],
    })])));
});

// ---------------------------------------------------------------------------------------------------
// Fixture scale

function generate(args) {
    const out = makeTempDir('pnm_rules_');
    execFileSync(process.execPath, [GENERATOR, '--out', out, ...args], { stdio: ['ignore', 'ignore', 'ignore'] });
    const names = fs.readdirSync(out).filter(f => /^NetworkMap_.*\.fixture\.json$/.test(f)).sort();
    const manifests = fs.readdirSync(out).filter(f => /^FaultManifest_.*\.fixture\.json$/.test(f)).sort();
    return {
        dir: out, names,
        snapshots: names.map(n => JSON.parse(fs.readFileSync(path.join(out, n), 'utf8'))),
        faults: manifests.map(n => JSON.parse(fs.readFileSync(path.join(out, n), 'utf8'))),
    };
}

const ARGS = ['--devices', '60', '--seed', '5', '--snapshots', '2'];
// The fleet addresses out of 10.0.0.0/8, and the scopes are the caller's: without them
// client-outside-scope has no question to answer and says so rather than guessing.
const FLEET = { allowedScopes: ['10.'] };
const clean = generate(ARGS);
// One fault per injector plus a wrap, so every injector places at least once in every snapshot.
const faulted = generate([...ARGS, '--faults', '72']);

test('the clean fleet holds no disagreement between two ends of one wire', () => {
    for (const snap of clean.snapshots) {
        const result = evaluate(snap, { rules: ['duplex-mismatch', 'autoneg-mismatch', 'mtu-mismatch',
            'vlan-absent-on-one-trunk-end', 'stp-both-ends-claim-segment', 'stp-scope-drift', 'lldp-one-sided',
            'native-vlan-mismatch', 'stp-protocol-differs'] });
        assert.deepEqual(result.findings.map(f => `${f.ruleId} ${f.deviceIp} ${f.port}`), [],
            'a wire property drawn per end rather than per wire shows up here as the fault the '
            + 'injector is supposed to be the only source of');
        // Not vacuous: the rules ran on real subjects. The two that need a duplex or an autonegotiation
        // state at both ends only have subjects on the fleet's copper trunks - on optics neither field
        // exists - so their floor is much lower than the MTU rule's, which optics do report.
        assert.ok(result.stats['mtu-mismatch'].evaluated > 50, `mtu ${result.stats['mtu-mismatch'].evaluated}`);
        for (const id of ['autoneg-mismatch', 'duplex-mismatch']) {
            assert.ok(result.stats[id].evaluated > 10, `${id} evaluated ${result.stats[id].evaluated}`);
        }
        // The L2 pair comparisons have a subject on every edge, both ends: a VLAN set, a spanning-tree
        // instance and an LLDP reciprocity are all properties of the wire rather than of the transceiver.
        for (const id of ['vlan-absent-on-one-trunk-end', 'stp-both-ends-claim-segment', 'stp-scope-drift',
            'lldp-one-sided', 'native-vlan-mismatch']) {
            assert.ok(result.stats[id].evaluated > 100, `${id} evaluated ${result.stats[id].evaluated}`);
        }
    }
});

test('every rule reaches the fleet, and the counts add up per subject', () => {
    const result = evaluate(clean.snapshots[0], FLEET);
    // Compliance rules are opt-in (no `compliance` option here, so no subjects); compliance.test.mjs.
    const idle = RULES.filter(rule => !rule.category).filter(rule => {
        const stats = result.stats[rule.id];
        return stats.evaluated === 0 && stats.notEvaluated === 0;
    }).map(rule => rule.id);
    // Subject shapes this fleet does not contain: an unmanaged bridge between two switches, a neighbour
    // nobody scanned, and several MACs behind a port with no neighbour of any kind. Each is a defect
    // rather than a shape - each is injected, and each is covered by the delta oracle below. Any OTHER
    // rule appearing here means a subject shape that does not exist anywhere.
    //
    // `lag-member-down` left this list when the base topology grew aggregates: it now has a subject on
    // every frame, and only the down member is injected. `unmanaged-segment-inferred` joined it going
    // the other way - seed 5's fleet used to grow one by chance and now does not (seed 7 still does),
    // which also means the clean fleet no longer reports two warnings with no fault behind them.
    //
    // client-outside-vlan-subnet joined it with the rules audit: the clean fleet routes nothing on its
    // switches (its only inet units are vme management addresses), so there is no IRB prefix for a
    // client to be outside of. The injector adds the IRB together with the client.
    assert.deepEqual(idle,
        ['shared-segment-not-a-link', 'unmanaged-segment-inferred', 'neighbour-never-scanned',
            'client-outside-vlan-subnet']);

    for (const rule of RULES) {
        const stats = result.stats[rule.id];
        const records = recordsFor(result, rule.id);
        const byOutcome = (outcome) => records.filter(r => r.outcome === outcome).length;
        assert.equal(byOutcome(OUTCOME.NOT_EVALUATED), stats.notEvaluated, `${rule.id} notEvaluated`);
        assert.equal(byOutcome(OUTCOME.PASSED), stats.passed, `${rule.id} passed`);
        assert.equal(byOutcome(OUTCOME.SUPPRESSED), stats.suppressed, `${rule.id} suppressed`);
        // Fired records can exceed fired findings: an edge is a subject from both ends and one finding.
        assert.ok(byOutcome(OUTCOME.FIRED) >= stats.fired, `${rule.id} fired`);
        assert.equal(stats.evaluated, byOutcome(OUTCOME.PASSED) + byOutcome(OUTCOME.SUPPRESSED) + byOutcome(OUTCOME.FIRED));
        for (const datum of Object.keys(stats.missing)) {
            assert.ok(datum.startsWith('section:') || datum.startsWith('scan:') || datum.startsWith('far.')
                || datum.startsWith('Interfaces[') || datum.startsWith('Device.') || datum.startsWith('Neighbors[')
                || datum.startsWith('option:'),
                `${rule.id} reports an unrecognisable missing datum: ${datum}`);
        }
    }
});

test('a truncated node in the fleet explains its silence by section, not by field', () => {
    const snap = clean.snapshots[0];
    const truncated = snap.Topology.filter(d => d.ScanStatus === 'Ok' && !d.SectionsCaptured.includes('INTERFACES_EXT'));
    assert.ok(truncated.length, 'the fixture stopped producing truncated captures; this test is now vacuous');
    const result = evaluate(snap, { rules: ['duplex-half-on-up-link'] });
    for (const device of truncated) {
        const records = recordsFor(result, 'duplex-half-on-up-link', String(device.DeviceIP));
        assert.ok(records.length);
        for (const record of records) assert.equal(record.missing, 'section:INTERFACES_EXT');
    }
    assert.equal(result.stats['duplex-half-on-up-link'].missing['section:INTERFACES_EXT'] > 0, true);
});

// A subject filter that reads a field its own section supplies would skip a truncated port instead of
// letting the guard speak, turning "the capture stopped early" into "not a subject" - silence with no
// datum named. Stated for INTERFACES_EXT, the one section the fixture's truncation actually drops: every
// rule that reads a field from it must show that section among its missing data.
const EXT_DEPENDENT = RULES.filter(rule => rule.layer === 'L1').map(rule => rule.id)
    .filter(id => ['poe-admin-disabled-with-endpoint', 'poe-denied', 'lag-member-down',
        'dot1x-held', 'dot1x-auth-failed', 'dot1x-unauthenticated-traffic',
        'dot1x-fallback-vlan', 'poe-draw-at-limit', 'dot1x-authentication-outage',
        // Chassis scope: neither reads a port at all.
        'chassis-alarm-active', 'stack-member-not-present',
        // Chassis environment: temperatures, fans and power supplies, no port either.
        'env-fan-failed', 'env-psu-failed', 'env-temperature-high', 'env-stack-member-missing'].indexOf(id) === -1);
const NO_EXT_DEPENDENCE = RULES.map(rule => rule.id).filter(id => EXT_DEPENDENT.indexOf(id) === -1);

test('no rule lets a truncated extensive section pass as "not a subject"', () => {
    const result = evaluate(clean.snapshots[0], FLEET);
    for (const id of EXT_DEPENDENT) {
        assert.ok((result.stats[id].missing['section:INTERFACES_EXT'] || 0) > 0,
            `${id} never reports section:INTERFACES_EXT - a subject filter is reading a blanked field`);
    }
    for (const id of NO_EXT_DEPENDENCE) {
        assert.equal(result.stats[id].missing['section:INTERFACES_EXT'] || 0, 0,
            `${id} now depends on INTERFACES_EXT; move it out of the exception list`);
    }
});

// The DOT1X counterpart, which the fixture cannot produce: truncation loses the tail of the batch, so a
// lost DOT1X section only exists here. An empty supplicant list means "no supplicant" once the section has
// arrived, and "the capture stopped" before it - the distinction the dot1x subject filter now makes.
test('a lost DOT1X section is NOT_EVALUATED, not a port without supplicants', () => {
    const rules = ['dot1x-held', 'dot1x-auth-failed', 'dot1x-unauthenticated-traffic'];
    const rows = [detailRow('ge-0/0/4', { Dot1x: [], PoeAdminStatus: 'Enabled', PoeOperStatus: 'OFF' })];
    const blind = oneSwitch(rows, { SectionsCaptured: CAPTURE_SECTIONS.filter(s => s !== 'DOT1X') });
    const result = evaluate(blind, { rules });
    assert.equal(result.records.length, rules.length);
    for (const record of result.records) {
        assert.equal(record.outcome, OUTCOME.NOT_EVALUATED, record.ruleId);
        assert.equal(record.missing, 'section:DOT1X', record.ruleId);
    }
    // And with the section present the same empty list is no subject at all: no record, not a pass.
    assert.deepEqual(evaluate(oneSwitch(rows), { rules }).records, []);
});

// The same shape for every mid-batch section an L2 or L3 rule reads. Truncation only ever loses the tail,
// so none of these states exists at fixture scale: a rule that quietly skipped when its section was gone
// would look identical to one that has nothing to say, and only this catches the difference.
const SECTION_SUBJECTS = [
    ['STP', ['stp-port-not-converged']],
    ['MAC_TABLE', ['duplicate-mac-across-devices', 'mac-in-vlan-not-on-port']],
    ['ARP_TABLE', ['duplicate-ip-two-macs']],
    ['ROUTE', ['default-route-unreadable', 'gateway-not-on-a-local-subnet']],
    ['INTERFACES_TERSE', ['routed-unit-down']],
];
// client-outside-vlan-subnet only has subjects where some IRB in the snapshot routes a client's VLAN,
// which the one-switch shape above does not have; its MAC_TABLE case is in its own test below.

test('a lost section is NOT_EVALUATED for every rule that reads it', () => {
    for (const [section, rules] of SECTION_SUBJECTS) {
        const row = detailRow('ge-0/0/4', {
            Vlans: [{ Name: 'VLAN_STAFF', Tag: 20, Unit: 'ge-0/0/4.0', Active: true }],
            StpDetail: { 'instance 0': { State: 'FWD', Role: 'DESG', Cost: 20000 } },
        });
        const node = oneSwitch([row], {
            SectionsCaptured: CAPTURE_SECTIONS.filter(s => s !== section),
            MacTable: [{ RoutingInstance: 'default-switch', VlanName: 'VLAN_STAFF', MacAddress: 'AA:BB:00:00:00:01',
                Flags: 'D', Age: null, Interface: 'ge-0/0/4.0', PhysicalPort: 'ge-0/0/4' }],
            ArpEntries: [{ MAC: 'AA:BB:00:00:00:01', IP: '10.30.9.50' }],
        });
        const result = evaluate(node, { rules, allowedScopes: ['10.'] });
        assert.ok(result.records.length >= rules.length, `${section}: ${result.records.length} records`);
        for (const record of result.records) {
            assert.equal(record.outcome, OUTCOME.NOT_EVALUATED, `${section} ${record.ruleId}`);
            assert.equal(record.missing, `section:${section}`, `${section} ${record.ruleId}`);
        }
    }
});

// client-outside-scope compared clients with the CRAWL scopes - the switches' management prefixes - and
// so fired on nearly every client port of a real campus. Its replacement compares a client with the
// prefixes routed for its own VLAN, which the IRB's ARP entries tie to a tag.
function irbSwitch(clientIp, extra = {}) {
    const row = detailRow('ge-0/0/4', { Vlans: [{ Name: 'VLAN_STAFF', Tag: 20, Unit: 'ge-0/0/4.0', Active: true }] });
    return oneSwitch([row], {
        Vlans: [{ RoutingInstance: 'default-switch', Name: 'VLAN_STAFF', Tag: 20,
            Interfaces: [{ Port: 'ge-0/0/4', Unit: 'ge-0/0/4.0', Active: true }] }],
        LogicalUnits: [{ Parent: 'irb', Unit: 20, Family: 'inet', LocalAddress: '10.20.0.1/24', Remote: null, Admin: 'up', Link: 'up' }],
        MacTable: [
            { RoutingInstance: 'default-switch', VlanName: 'VLAN_STAFF', MacAddress: 'AA:BB:00:00:00:01', Flags: 'D', Age: null, Interface: 'ge-0/0/4.0', PhysicalPort: 'ge-0/0/4' },
            { RoutingInstance: 'default-switch', VlanName: 'VLAN_STAFF', MacAddress: 'AA:BB:00:00:00:09', Flags: 'D', Age: null, Interface: 'ge-0/0/4.0', PhysicalPort: 'ge-0/0/4' },
        ],
        ArpEntries: [{ MAC: 'AA:BB:00:00:00:01', IP: '10.20.0.50', Interface: 'irb.20' }],
        Clients: [{ IP: clientIp, MAC: 'AA:BB:00:00:00:09', Port: 'ge-0/0/4.0', PortDesc: 'Unknown',
            VLAN_Name: 'VLAN_STAFF', VLAN_Tag: 20, Type: 'Dynamic', Dot1x_User: 'Unknown', Dot1x_State: 'Unknown' }],
        ...extra,
    });
}

test('a client is judged against the subnets routed for its VLAN, not against the crawl scopes', () => {
    const rules = ['client-outside-vlan-subnet'];
    const outside = evaluate(irbSwitch('192.0.2.7'), { rules });
    const finding = only(outside.findings);
    assert.equal(finding.severity, 'warning');
    assert.deepEqual(finding.evidence.clients.map(c => [c.ip, c.vlanTag]), [['192.0.2.7', 20]]);
    assert.deepEqual(finding.evidence.clients[0].vlanPrefixes, ['10.20.0.1/24']);
    // Inside the IRB's prefix: evaluated and clean, whatever the crawl scopes say.
    const inside = evaluate(irbSwitch('10.20.0.77'), { rules, allowedScopes: ['172.16.'] });
    assert.equal(only(inside.records).outcome, OUTCOME.PASSED);
    // Link-local and Junos-internal addresses are not client addresses at all.
    assert.deepEqual(evaluate(irbSwitch('169.254.3.4'), { rules }).records, []);
    // No IRB anywhere in the snapshot: no subject, rather than every client port unevaluated.
    const unrouted = evaluate(irbSwitch('192.0.2.7', { LogicalUnits: [] }), { rules });
    assert.deepEqual(unrouted.records, []);
    // A lost MAC table is a section gap, not an empty client list.
    const blind = evaluate(irbSwitch('192.0.2.7', { SectionsCaptured: CAPTURE_SECTIONS.filter(x => x !== 'MAC_TABLE') }), { rules });
    assert.equal(only(blind.records).missing, 'section:MAC_TABLE');
});

// Vlans[].L3Interface, from "Layer 3 interface: irb.N" or the config's l3-interface: the binding stated
// rather than inferred, so a VLAN whose irb has learned no ARP entry is still a routed VLAN.
test('client-outside-vlan-subnet reads the VLAN-to-irb binding from Vlans[].L3Interface', () => {
    const rules = ['client-outside-vlan-subnet'];
    // No ARP entry on the irb: nothing to infer the binding from.
    const bound = (clientIp, l3) => irbSwitch(clientIp, {
        ArpEntries: [],
        Vlans: [{ RoutingInstance: 'default-switch', Name: 'VLAN_STAFF', Tag: 20, L3Interface: l3,
            Interfaces: [{ Port: 'ge-0/0/4', Unit: 'ge-0/0/4.0', Active: true }] }],
    });
    const finding = only(evaluate(bound('192.0.2.7', 'irb.20'), { rules }).findings);
    assert.deepEqual(finding.evidence.clients[0].vlanPrefixes, ['10.20.0.1/24']);
    assert.equal(only(evaluate(bound('10.20.0.77', 'irb.20'), { rules }).records).outcome, OUTCOME.PASSED);
    // Without the binding, and without ARP to infer it from, no VLAN is known to be routed: no subject.
    assert.deepEqual(evaluate(bound('192.0.2.7', null), { rules }).records, []);
    // The stated binding wins over a contrary ARP inference: irb.20 is bound to VLAN 20 even when the
    // MAC its ARP entry names sits in another VLAN.
    const contrary = irbSwitch('192.0.2.7', {
        Vlans: [
            { RoutingInstance: 'default-switch', Name: 'VLAN_STAFF', Tag: 20, L3Interface: 'irb.20',
                Interfaces: [{ Port: 'ge-0/0/4', Unit: 'ge-0/0/4.0', Active: true }] },
            { RoutingInstance: 'default-switch', Name: 'VLAN_GUEST', Tag: 30, L3Interface: null, Interfaces: [] },
        ],
        MacTable: [
            { RoutingInstance: 'default-switch', VlanName: 'VLAN_GUEST', MacAddress: 'AA:BB:00:00:00:01', Flags: 'D', Age: null, Interface: 'ge-0/0/4.0', PhysicalPort: 'ge-0/0/4' },
            { RoutingInstance: 'default-switch', VlanName: 'VLAN_STAFF', MacAddress: 'AA:BB:00:00:00:09', Flags: 'D', Age: null, Interface: 'ge-0/0/4.0', PhysicalPort: 'ge-0/0/4' },
        ],
    });
    assert.deepEqual(only(evaluate(contrary, { rules }).findings).evidence.clients.map(c => c.vlanTag), [20]);
});

test('one-sided LLDP is a finding between two live switches and a missing section on a truncated one', () => {
    // The rule has no subject filter on ScanStatus, deliberately: the guards and G-NOSCAN are what
    // answer for an end that could not speak, and a filter would turn those answers back into silence.
    const a = microNode('10.30.7.10', 'micro-one-sided-a.example.net', { ports: ['xe-0/0/0'] });
    const b = microNode('10.30.7.11', 'micro-one-sided-b.example.net', { ports: ['xe-0/0/0'] });
    link(a, 'xe-0/0/0', b, 'xe-0/0/0');
    b.Neighbors = [];   // B never reports A: LLDP off at that end, or a one-way pair
    const live = evaluate(snapshot([a, b]), { rules: ['lldp-one-sided'] });
    assert.equal(live.findings.length, 1, JSON.stringify(live.records));
    assert.equal(live.findings[0].deviceIp, '10.30.7.10');

    // The same silence from a node whose capture stopped before LLDP is not evidence of anything, and
    // the record says which section rather than reporting the link as fine or skipping it outright.
    const micro = byName('partial-node-missing-stp-section');
    const truncated = evaluate(micro.snapshot, { rules: ['lldp-one-sided'] });
    assert.deepEqual(truncated.findings, []);
    assert.ok(truncated.records.length);
    for (const record of truncated.records) {
        assert.equal(record.outcome, OUTCOME.NOT_EVALUATED);
        assert.ok(['section:LLDP', 'far.section:LLDP'].includes(record.missing), record.missing);
    }
});

test('a VRRP virtual MAC is not a duplicated host', () => {
    // 00:00:5e:00:01:<VRID>, which every router in the group answers for by design. Section 6.4 reports
    // the VIP beside its gateway pick; a rule reading it as one host on two switches would fire on every
    // redundant gateway in the estate.
    assert.equal(vridOf('00:00:5e:00:01:0a'), 0x0a);
    assert.equal(vridOf('aa:bb:00:00:00:01'), null);
    const vip = (ip, port) => oneSwitch([detailRow(port)], {
        DeviceIP: ip, Hostname: `micro-${ip}.example.net`,
        MacTable: [{ RoutingInstance: 'default-switch', VlanName: 'VLAN_STAFF', MacAddress: '00:00:5e:00:01:0a',
            Flags: 'D', Age: null, Interface: `${port}.0`, PhysicalPort: port }],
    }).Topology[0];
    const both = { Topology: [vip('10.30.9.10', 'ge-0/0/4'), vip('10.30.9.11', 'ge-0/0/5')], ScanTimestamp: SCAN_TIMESTAMP };
    assert.deepEqual(evaluate(both, { rules: ['duplicate-mac-across-devices'] }).findings, []);
});

test('poe-denied matches the documented FAULT vocabulary, in any case, and nothing else', () => {
    // Section 3.5's first open question, narrowed by documentation: the column is ON / OFF / FAULT /
    // Disabled. OFF with Admin Enabled is the ordinary "nothing is plugged in" state and must stay a
    // pass, or the rule fires on every empty jack in the estate.
    const port = (status) => ({
        Port: 'ge-0/0/1', Link: 'up', Admin: 'up', PoeAdminStatus: 'Enabled', PoeOperStatus: status,
        Vlans: [], Dot1x: [], StpDetail: {},
    });
    const fire = (status) => {
        const device = {
            DeviceIP: '10.30.1.1', Hostname: 'poe', ScanStatus: 'Ok', SectionsCaptured: ['POE'],
            Interfaces: [port(status)], Clients: [], MacTable: [], Neighbors: [], ArpEntries: [],
        };
        const out = evaluate([device], { rules: ['poe-denied'] });
        return out.findings.length;
    };
    assert.equal(fire('FAULT'), 1);
    assert.equal(fire('Fault'), 1, 'the column\'s case is not stable across releases');
    assert.equal(fire('OFF'), 0, 'nothing plugged in is not a fault');
    assert.equal(fire('ON'), 0);
    assert.equal(fire('Disabled'), 0);
});

test('a prefix contains the addresses inside it and nothing else', () => {
    assert.equal(cidrContains('10.30.9.10/24', '10.30.9.1'), true);
    assert.equal(cidrContains('10.30.9.10/24', '10.30.10.1'), false);
    // Above 127: the operands go through ToInt32 on both sides of the mask, which is only correct
    // because both sides do.
    assert.equal(cidrContains('192.0.2.10/24', '192.0.2.254'), true);
    assert.equal(cidrContains('172.16.0.5/12', '172.31.255.254'), true);
    assert.equal(cidrContains('172.16.0.5/12', '172.32.0.1'), false);
    // Unreadable input is unmeasured, never containment: the rule treats null as "cannot tell".
    assert.equal(cidrContains('10.30.9.10', '10.30.9.1'), null);
    assert.equal(cidrContains('10.30.9.10/24', 'Unknown'), null);
});

test('the reboot suppressor is evaluable on a real fixture device', () => {
    // Uptime is a boot timestamp string, so this is really an assertion that the format parses at all:
    // an unparseable one would silently turn every reboot suppressor into "cannot tell".
    // Every port flapped ten minutes ago, so the rule fires on every switch link and the suppressor is
    // asked everywhere: a clean fleet's switch links do not flap, and suppressors are only consulted on
    // a firing subject.
    const snap = clone(clean.snapshots[0]);
    for (const device of snap.Topology) {
        for (const row of device.Interfaces || []) {
            if (row.LastFlappedState !== undefined && row.LastFlappedState !== null) {
                row.LastFlappedSeconds = 600; row.LastFlappedState = 'Parsed';
            }
        }
    }
    const result = evaluate(snap, { rules: ['port-flapped-recently'] });
    const decided = result.records.filter(r => r.suppressors && r.suppressors.evaluated.includes('recently-rebooted'));
    assert.ok(decided.length > 0, 'no device in the fleet had an Uptime this engine could read');
});

// ---------------------------------------------------------------------------------------------------
// The rules the section 4.3 commands unblocked (item 15). Every field they read is UNVERIFIED on
// hardware (spec 4.3.1), which is the reason each of these asserts the unmeasured case as loudly as the
// firing one: if a release prints these stanzas differently, the parser returns nothing and the right
// answer is a NOT_EVALUATED row in the histogram, never a clean fleet.

// G5. The brief form of "show vlans" annotates nothing, so Tagged is null on every member - and null is
// unmeasured (section 2.5). A fleet captured that way must report the gap, not pass.
test('a capture with no tagged/untagged annotation is NOT_EVALUATED for the native VLAN, not clean', () => {
    const snap = clone(clean.snapshots[0]);
    for (const device of snap.Topology) {
        for (const row of device.Interfaces || []) {
            for (const member of row.Vlans || []) { member.Tagged = null; member.Mode = null; }
        }
        for (const vlan of device.Vlans || []) {
            for (const member of vlan.Interfaces || []) { member.Tagged = null; member.Mode = null; }
        }
    }
    const result = evaluate(snap, { rules: ['native-vlan-mismatch'] });
    const stats = result.stats['native-vlan-mismatch'];
    assert.deepEqual(result.findings, [], 'an unannotated capture cannot state a native VLAN either way');
    assert.equal(stats.evaluated, 0, 'nothing was evaluable, so nothing may be counted as evaluated');
    assert.ok(stats.notEvaluated > 100, `only ${stats.notEvaluated} ends reported the gap`);
    assert.ok(stats.missing['Interfaces[].Vlans[].Tagged'] > 0
        || stats.missing['far.Interfaces[].Vlans[].Tagged'] > 0,
        `the gap was named ${JSON.stringify(stats.missing)} rather than by the annotation it needs`);
});

test('a trunk end whose untagged VLAN differs from its peer is one finding on the wire', () => {
    const snap = clone(clean.snapshots[0]);
    const before = evaluate(snap, { rules: ['native-vlan-mismatch'] });
    assert.deepEqual(before.findings, [], 'the clean fleet agrees on every trunk by construction');
    // Move one end's native VLAN to another tag the SAME trunk already carries, so nothing but the
    // annotation changes - no VLAN appears or disappears, and both ends still forward.
    const device = snap.Topology.find(d => (d.Interfaces || []).some(row => {
        const trunk = (row.Vlans || []).filter(v => v.Mode === 'trunk');
        return trunk.filter(v => v.Tagged === false).length === 1 && trunk.length > 1;
    }));
    assert.ok(device, 'the fixture no longer has a trunk carrying more than one VLAN');
    const row = device.Interfaces.find(r => {
        const trunk = (r.Vlans || []).filter(v => v.Mode === 'trunk');
        return trunk.filter(v => v.Tagged === false).length === 1 && trunk.length > 1;
    });
    const trunk = row.Vlans.filter(v => v.Mode === 'trunk');
    // Both members are picked before either is changed: flipping one and then searching for "the tagged
    // one" would find the member just flipped and put it straight back.
    const was = trunk.find(v => v.Tagged === false);
    const now = trunk.find(v => v.Tagged === true);
    was.Tagged = true;
    now.Tagged = false;
    const after = evaluate(snap, { rules: ['native-vlan-mismatch'] });
    // One finding, not two: the rule anchors on the lower end of the wire, whichever end the engine
    // reached first.
    assert.equal(after.findings.length, 1, JSON.stringify(after.findings.map(f => `${f.deviceIp} ${f.port}`)));
    // The evidence is told from the anchor's side, so the device edited is one of the two ends it names.
    const ends = [String(after.findings[0].deviceIp), String(after.findings[0].evidence.farIp)];
    assert.ok(ends.includes(String(device.DeviceIP)));
    assert.equal(after.findings[0].evidence.oneEnded, false);
    assert.notEqual(after.findings[0].evidence.here, after.findings[0].evidence.far);
});

// G4. The bridge view carries a change COUNT and an AGE, and only the age is read: with no previous
// snapshot to subtract it from, a large count is an old switch rather than a fault.
test('a recent topology change is a finding; a large change count on its own is not', () => {
    const snap = clone(clean.snapshots[0]);
    for (const device of snap.Topology) {
        for (const stanza of device.StpBridge || []) stanza.TopologyChangeCount = 900000;
    }
    assert.deepEqual(evaluate(snap, { rules: ['stp-topology-change-recent'] }).findings, [],
        'the count alone fired, which is the comparison that needs a baseline (G-BASELINE)');

    const device = snap.Topology.find(d => (d.StpBridge || []).length);
    assert.ok(device, 'the fixture no longer carries a bridge view');
    device.StpBridge[0].TimeSinceLastChangeSeconds = 42;
    const result = evaluate(snap, { rules: ['stp-topology-change-recent'] });
    const finding = only(result.findings);
    assert.equal(String(finding.deviceIp), String(device.DeviceIP));
    assert.equal(finding.port, null, 'the bridge view is per bridge, not per port');
    const scope = only(finding.evidence.scopes);
    assert.equal(scope.scope, device.StpBridge[0].Scope);
    assert.equal(scope.seconds, 42);
    // Joined to the per-port view on the scope string, so the finding names ports rather than only a VLAN.
    assert.ok(scope.ports.length > 0, 'no port was joined to the scope that reconverged');
});

test('a bridge view that prints no age at all is NOT_EVALUATED, not a quiet tree', () => {
    const snap = clone(clean.snapshots[0]);
    for (const device of snap.Topology) {
        for (const stanza of device.StpBridge || []) stanza.TimeSinceLastChangeSeconds = null;
    }
    const result = evaluate(snap, { rules: ['stp-topology-change-recent'] });
    const stats = result.stats['stp-topology-change-recent'];
    assert.deepEqual(result.findings, []);
    assert.equal(stats.evaluated, 0);
    assert.ok(stats.missing['Device.StpBridge[].TimeSinceLastChangeSeconds'] > 0,
        `named ${JSON.stringify(stats.missing)} instead`);
});

// The dot1x detail stanza. Fires on the landing, not on the configuration: a guest VLAN that exists and
// nobody is in is the normal case.
test('a supplicant authenticated into the guest VLAN is reported, and one in its own VLAN is not', () => {
    const dot1x = (state, authVlan, guestVlan) => [{
        Interface: 'ge-0/0/3.0', Role: 'Authenticator', State: state,
        MacAddress: '02:ab:00:00:00:09', User: 'host/desk-14',
        AuthenticatedVlan: authVlan, GuestVlan: guestVlan,
    }];
    const on = (rows) => ruleOn([detailRow('ge-0/0/3', { Dot1x: rows })], 'dot1x-fallback-vlan');

    const placed = on(dot1x('Authenticated', 'STAFF', 'GUEST'));
    assert.equal(placed.record.outcome, OUTCOME.PASSED);

    const fallback = on(dot1x('Authenticated', 'GUEST', 'GUEST'));
    assert.equal(fallback.record.outcome, OUTCOME.FIRED);
    assert.equal(only(fallback.finding.evidence.clients).vlan, 'GUEST');

    // Not authenticated at all is another rule's finding, not this one's.
    assert.equal(on(dot1x('Held', null, 'GUEST')).record.outcome, OUTCOME.PASSED);
    // No guest VLAN configured on the port: nothing to fall back INTO.
    assert.equal(on(dot1x('Authenticated', 'STAFF', null)).record.outcome, OUTCOME.PASSED);
    // The brief form names no VLAN, and an authenticated port with none is unmeasured rather than placed.
    const brief = on(dot1x('Authenticated', null, 'GUEST'));
    assert.equal(brief.record.outcome, OUTCOME.NOT_EVALUATED);
    assert.equal(brief.record.missing, 'Interfaces[].Dot1x[].AuthenticatedVlan');
});

// ---------------------------------------------------------------------------------------------------
// The delta oracle (section 8.3)
//
// The fleet is byte-identical between --faults 0 and --faults 30 apart from the faults, so the findings
// the faults are responsible for are exactly the set difference. Two directions, and both matter: every
// finding the manifest promised has to appear, and every finding that appeared has to be attributable to
// a fault the manifest names. The second is what catches a rule that fires on collateral - a defect
// planted on one port that the engine reports on an unrelated one.

const RULE_IDS = RULES.map(r => r.id);
// ---------------------------------------------------------------------------------------------------
// The fields R7 and R10 retained and nothing read (Appendix A).

test('a defect the alarm line already carries is the alarm rule\'s finding, not a second one', () => {
    const held = ruleOn([detailRow('ge-0/0/0', { ActiveDefects: 'LINK', ActiveAlarms: 'None' })], 'defect-without-alarm');
    assert.equal(held.record.outcome, OUTCOME.FIRED);
    const both = ruleOn([detailRow('ge-0/0/0', { ActiveDefects: 'LINK', ActiveAlarms: 'LINK' })], 'defect-without-alarm');
    assert.equal(both.record.outcome, OUTCOME.PASSED);
    // The down port prints LINK on both lines and is not a subject at all.
    const down = ruleOn([detailRow('ge-0/0/0', { Link: 'down', ActiveDefects: 'LINK', ActiveAlarms: 'LINK' })], 'defect-without-alarm');
    assert.equal(down.record, null);
});

test('the flag rules match a whole token, so Hardware-Down is not Link-Layer-Down and Running is not a loop', () => {
    const flags = (extra, id) => ruleOn([detailRow('ge-0/0/0', extra)], id).record.outcome;
    assert.equal(flags({ DeviceFlags: 'Present Running' }, 'loop-on-port'), OUTCOME.PASSED);
    assert.equal(flags({ DeviceFlags: 'Present Running Loop-Detected' }, 'loop-on-port'), OUTCOME.FIRED);
    assert.equal(flags({ DeviceFlags: 'Present Running Loopback' }, 'loop-on-port'), OUTCOME.FIRED);
    assert.equal(flags({ InterfaceFlags: 'Hardware-Down SNMP-Traps Internal: 0x4000' }, 'link-layer-down'), OUTCOME.PASSED);
    assert.equal(flags({ InterfaceFlags: 'Link-Layer-Down SNMP-Traps Internal: 0x4000' }, 'link-layer-down'), OUTCOME.FIRED);
    assert.equal(flags({ DeviceFlags: null }, 'loop-on-port'), OUTCOME.NOT_EVALUATED);
});

test('a port with no link-partner stanza is not a subject of the partner duplex rule', () => {
    const id = 'duplex-disagrees-with-link-partner';
    assert.equal(ruleOn([detailRow('ge-0/0/0', { DuplexNegotiated: 'Half-duplex' })], id).record.outcome, OUTCOME.FIRED);
    assert.equal(ruleOn([detailRow('ge-0/0/0')], id).record.outcome, OUTCOME.PASSED);
    // An optical port prints neither field once the section has arrived...
    assert.equal(ruleOn([detailRow('xe-0/1/0', { Duplex: null, DuplexNegotiated: null })], id).record, null);
    // ...and before it has, the same nulls are truncation and the guard says so.
    const blind = ruleOn([detailRow('xe-0/1/0', { Duplex: null, DuplexNegotiated: null })], id,
        { SectionsCaptured: CAPTURE_SECTIONS.filter(s => s !== 'INTERFACES_EXT') });
    assert.equal(blind.record.missing, 'section:INTERFACES_EXT');
});

test('a speed the parser cannot read is NOT_EVALUATED, and only a switch link is a subject', () => {
    assert.equal(Rules.speedMbps('100 Mbps'), 100);
    assert.equal(Rules.speedMbps('1000mbps'), 1000);
    assert.equal(Rules.speedMbps('10Gbps'), 10000);
    for (const text of ['Auto', 'Unspecified', '1000', '', null]) assert.equal(Rules.speedMbps(text), null, String(text));

    const id = 'switch-link-below-gigabit';
    // The far end was not scanned, so what makes it a switch is its own system description (the
    // fallback for a neighbour that printed no LLDP capability list).
    const neighbor = { LocalPort: 'ge-0/0/0', ManagementIP: '10.30.9.11', RemotePort: 'ge-0/0/1', Reachable: true,
        Description: 'Juniper Networks, Inc. ex2300-24p Ethernet Switch, kernel JUNOS 21.4R3' };
    const on = (speed, extra = {}) => ruleOn([detailRow('ge-0/0/0', { SpeedNegotiated: speed })], id, { Neighbors: [neighbor], ...extra });
    assert.equal(on('100 Mbps').record.outcome, OUTCOME.FIRED);
    assert.equal(on('100 Mbps').finding.evidence.source, 'link-partner');
    assert.equal(on('1000 Mbps').record.outcome, OUTCOME.PASSED);
    assert.equal(on('fast').record.outcome, OUTCOME.NOT_EVALUATED);
    // The same 100 Mbps on a port with no switch behind it is a printer.
    assert.equal(on('100 Mbps', { Neighbors: [] }).record, null);
    // An LLDP speaker with a management address is not a switch by that alone: a server, a UPS card.
    const server = { ...neighbor, Description: 'HPE ProLiant DL380 Gen10 iLO 5' };
    assert.equal(on('100 Mbps', { Neighbors: [server] }).record, null);
    // A stored capability list decides over the description, either way.
    assert.equal(on('100 Mbps', { Neighbors: [{ ...server, Capabilities: 'Bridge Router' }] }).record.outcome, OUTCOME.FIRED);
    assert.equal(on('100 Mbps', { Neighbors: [{ ...neighbor, Capabilities: ['Station'] }] }).record, null);
    // A configured 100 Mbps is the measurement when the partner prints nothing.
    const configured = ruleOn([detailRow('ge-0/0/0', { SpeedNegotiated: null, SpeedConfigured: '100m' })], id, { Neighbors: [neighbor] });
    assert.equal(configured.record.outcome, OUTCOME.FIRED);
});

// The parser now stores "Local resolution: ... Local link Speed" as SpeedResolved. It outranks the
// partner's advertisement, which is the only way a 4-pair to 2-pair downshift is visible at all: the
// partner still advertises 1000 Mbps and the wire resolved to 100.
test('the resolved link speed decides switch-link-below-gigabit over the partner advertisement', () => {
    const id = 'switch-link-below-gigabit';
    // Not scanned and not describing itself as Junos: the stored capability list is what makes it a switch.
    const neighbor = { LocalPort: 'ge-0/0/0', ManagementIP: '10.30.9.11', RemotePort: 'ge-0/0/1', Reachable: true,
        Description: 'Campus distribution', Capabilities: ['Bridge', 'Router'] };
    const on = (row) => ruleOn([detailRow('ge-0/0/0', row)], id, { Neighbors: [neighbor] });
    const downshift = on({ SpeedNegotiated: '1000 Mbps', SpeedResolved: '100 Mbps' });
    assert.equal(downshift.record.outcome, OUTCOME.FIRED);
    assert.equal(downshift.finding.evidence.source, 'resolved');
    assert.equal(downshift.finding.evidence.resolved, '100 Mbps');
    assert.equal(downshift.finding.evidence.mbps, 100);
    assert.equal(on({ SpeedNegotiated: '1000 Mbps', SpeedResolved: '1000 Mbps' }).record.outcome, OUTCOME.PASSED);
    // A release that prints no resolved speed falls back to the partner's figure, as before.
    const fallback = on({ SpeedNegotiated: '100 Mbps', SpeedResolved: null });
    assert.equal(fallback.finding.evidence.source, 'link-partner');
    // The same downshift behind an LLDP speaker that enables neither Bridge nor Router is not a switch
    // link, whatever its description or address say.
    const host = { ...neighbor, Description: 'Juniper Networks, Inc. ex2300-24p', Capabilities: ['Station Only'] };
    assert.equal(ruleOn([detailRow('ge-0/0/0', { SpeedResolved: '100 Mbps' })], id, { Neighbors: [host] }).record, null);
    // An empty Enabled list is a measurement too: nothing enabled, so not a switch.
    assert.equal(ruleOn([detailRow('ge-0/0/0', { SpeedResolved: '100 Mbps' })], id,
        { Neighbors: [{ ...neighbor, Capabilities: [] }] }).record, null);
});

// remote-fault reads what the autonegotiation exchange DETECTED, now that the parser stores it.
test('remote-fault evaluates the detected pair: a partner or local fault fires, OK and Link OK pass', () => {
    const id = 'remote-fault';
    const on = (extra) => ruleOn([detailRow('ge-0/0/0', extra)], id).record;
    assert.equal(on({ RemoteFaultPartner: 'OK', RemoteFaultLocal: 'Link OK' }).outcome, OUTCOME.PASSED);
    assert.equal(on({ RemoteFaultPartner: 'Link failure', RemoteFaultLocal: 'Link OK' }).outcome, OUTCOME.FIRED);
    assert.equal(on({ RemoteFaultPartner: 'OK', RemoteFaultLocal: 'Offline' }).outcome, OUTCOME.FIRED);
    // One half printed is enough to judge that half; neither printed is unmeasured, never a pass.
    assert.equal(on({ RemoteFaultPartner: 'OK', RemoteFaultLocal: null }).outcome, OUTCOME.PASSED);
    const unmeasured = on({ RemoteFaultPartner: null, RemoteFaultLocal: null });
    assert.equal(unmeasured.outcome, OUTCOME.NOT_EVALUATED);
    assert.equal(unmeasured.missing, 'Interfaces[].RemoteFaultPartner');
    // The configured "Remote fault: Online" on the Link-level line is not read at all.
    assert.equal(on({ RemoteFault: 'Offline', RemoteFaultPartner: 'OK', RemoteFaultLocal: 'Link OK' }).outcome, OUTCOME.PASSED);
});

test('the clean fleet carries the parser follow-ups, so remote-fault is evaluated rather than NOT_EVALUATED', () => {
    const snap = clean.snapshots[0];
    const result = evaluate(snap, { rules: ['remote-fault', 'switch-link-below-gigabit'], ...FLEET });
    const stats = result.stats['remote-fault'];
    assert.ok(stats.passed > 100, `remote-fault passed ${stats.passed}`);
    assert.equal(stats.fired, 0);
    // What is left unevaluated is truncation, not a field the parser does not store.
    assert.deepEqual(Object.keys(stats.missing).filter(k => k !== 'section:INTERFACES_EXT'), []);
    assert.ok(result.stats['switch-link-below-gigabit'].evaluated > 50);
    // The resolved speed is printed on most negotiating ports; a slice of devices (their release)
    // prints none, so the partner fallback stays exercised.
    const stanzas = snap.Topology.flatMap(d => d.Interfaces || []).filter(r => r.DuplexNegotiated !== null);
    const resolved = stanzas.filter(r => r.SpeedResolved !== null).length;
    assert.ok(resolved > stanzas.length / 2 && resolved < stanzas.length, `${resolved} of ${stanzas.length}`);
    for (const d of snap.Topology) {
        for (const n of [...(d.Neighbors || []), ...(d.MedNeighbors || [])]) {
            assert.ok(Array.isArray(n.Capabilities) && n.Capabilities.length > 0, `${d.DeviceIP} ${n.LocalPort}`);
        }
        for (const v of d.Vlans || []) assert.ok('L3Interface' in v, `${d.DeviceIP} VLAN ${v.Name}`);
        for (const r of d.Interfaces || []) {
            for (const f of ['RemoteFaultPartner', 'RemoteFaultLocal', 'SpeedResolved']) assert.ok(f in r, `${d.DeviceIP} ${r.Port} ${f}`);
            // Printed exactly where the partner stanza is.
            assert.equal(r.RemoteFaultPartner === null, r.DuplexNegotiated === null, `${d.DeviceIP} ${r.Port}`);
        }
    }
});

test('output with no input is reported; an unmeasured counter is neither a finding nor a pass', () => {
    const id = 'transmits-but-never-received';
    const on = (extra) => ruleOn([detailRow('ge-0/0/0', extra)], id).record.outcome;
    assert.equal(on({ InputPackets: 0, OutputPackets: 8000 }), OUTCOME.FIRED);
    assert.equal(on({ InputPackets: 3, OutputPackets: 8000 }), OUTCOME.PASSED);
    assert.equal(on({ InputPackets: 0, OutputPackets: 0 }), OUTCOME.PASSED);
    assert.equal(on({ InputPackets: null, OutputPackets: 8000 }), OUTCOME.NOT_EVALUATED);
    assert.equal(on({ InputPackets: 0, OutputPackets: null }), OUTCOME.NOT_EVALUATED);
});

test('corrected FEC errors are not a finding, and a copper port is not a subject of either optical table', () => {
    const optical = (fec, pcs) => detailRow('xe-0/1/0', { FecStatistics: fec, PcsStatistics: pcs });
    const clean = { 'FEC Corrected Errors': { Errors: 918273 }, 'FEC Uncorrected Errors': { Errors: 0 } };
    const quiet = { 'Bit errors': { Seconds: 0 }, 'Errored blocks': { Seconds: 0 } };
    assert.equal(ruleOn([optical(clean, quiet)], 'fec-uncorrected-errors').record.outcome, OUTCOME.PASSED);
    assert.equal(ruleOn([optical({ ...clean, 'FEC Uncorrected Errors': { Errors: 4 } }, quiet)],
        'fec-uncorrected-errors').record.outcome, OUTCOME.FIRED);
    // The table arrived without the row the rule reads: named, not passed.
    assert.equal(ruleOn([optical({ 'FEC Corrected Errors': { Errors: 1 } }, quiet)], 'fec-uncorrected-errors').record.missing,
        'Interfaces[].FecStatistics[FEC Uncorrected Errors]');
    assert.equal(ruleOn([optical(clean, { ...quiet, 'Errored blocks': { Seconds: 12 } })],
        'pcs-errors-present').record.outcome, OUTCOME.FIRED);
    assert.equal(ruleOn([optical(clean, quiet)], 'pcs-errors-present').record.outcome, OUTCOME.PASSED);
    for (const id of ['fec-uncorrected-errors', 'pcs-errors-present']) {
        assert.equal(ruleOn([detailRow('ge-0/0/0')], id).record, null, id);
        const blind = ruleOn([detailRow('ge-0/0/0')], id, { SectionsCaptured: CAPTURE_SECTIONS.filter(s => s !== 'INTERFACES_EXT') });
        assert.equal(blind.record.missing, 'section:INTERFACES_EXT', id);
    }
});

test('a device at its PoE allocation is reported, with the detail columns as evidence', () => {
    const id = 'poe-draw-at-limit';
    const poe = (extra) => detailRow('ge-0/0/0', {
        PoE: 'ON (6.1W)', PoeAdminStatus: 'Enabled', PoeOperStatus: 'ON', PoePairMode: '2P/AT',
        PoeMaxPower: '7.0W', PoePriority: 'Low', PoePowerConsumption: '6.1W', PoeClass: '2', ...extra,
    });
    assert.equal(ruleOn([poe()], id).record.outcome, OUTCOME.PASSED);
    const full = ruleOn([poe({ PoePowerConsumption: '7.0W' })], id);
    assert.equal(full.record.outcome, OUTCOME.FIRED);
    assert.deepEqual(full.finding.evidence,
        { consumption: '7.0W', maxPower: '7.0W', 'class': '2', priority: 'Low', pairMode: '2P/AT' });
    assert.equal(ruleOn([poe({ PoeMaxPower: 'n/a' })], id).record.outcome, OUTCOME.NOT_EVALUATED);
    // Nothing drawing power is not a subject, and neither is a port with no PoE hardware.
    assert.equal(ruleOn([poe({ PoeOperStatus: 'OFF', PoePowerConsumption: '0.0W' })], id).record, null);
    assert.equal(ruleOn([detailRow('ge-0/0/0')], id).record, null);
});

test('two ends reporting different media or encapsulation are one finding on the wire', () => {
    const rowA = detailRow('ge-0/0/1');
    const rowB = detailRow('ge-0/0/2');
    const a = microNode('10.30.9.10', 'micro-a.example.net', { ports: [rowA] });
    const b = microNode('10.30.9.11', 'micro-b.example.net', { ports: [rowB] });
    link(a, 'ge-0/0/1', b, 'ge-0/0/2');
    const run = (id) => evaluate(snapshot([a, b]), { rules: [id] });
    for (const [id, field, value] of [['media-type-mismatch', 'MediaType', 'Fiber'],
        ['link-level-type-mismatch', 'LinkLevelType', 'Flexible-Ethernet']]) {
        assert.deepEqual(run(id).findings, [], id);
        const before = rowB[field];
        rowB[field] = value;
        const finding = only(run(id).findings);
        assert.equal(`${finding.deviceIp} ${finding.port}`, '10.30.9.10 ge-0/0/1', id);
        // An end that does not print the field at all is not a subject, rather than a disagreement.
        rowB[field] = null;
        assert.deepEqual(run(id).records, [], id);
        rowB[field] = before;
    }
});

test('a chassis alarm is a finding only once the alarm command has answered', () => {
    const id = 'chassis-alarm-active';
    const alarm = { Time: '2026-06-01 03:14:07 UTC', Class: 'Major', Description: 'PEM 0 Not OK' };
    assert.equal(ruleOn([detailRow('ge-0/0/0')], id, { Alarms: [] }).record.outcome, OUTCOME.PASSED);
    const fired = ruleOn([detailRow('ge-0/0/0')], id, { Alarms: [alarm] });
    assert.equal(fired.record.outcome, OUTCOME.FIRED);
    assert.equal(fired.finding.port, null);
    const blind = ruleOn([detailRow('ge-0/0/0')], id,
        { Alarms: [], SectionsCaptured: CAPTURE_SECTIONS.filter(s => s !== 'ALARMS') });
    assert.equal(blind.record.missing, 'section:ALARMS');
});

test('a listed stack member that is not present is a finding', () => {
    const id = 'stack-member-not-present';
    const member = (fpc, status) => ({ FPC: fpc, Model: 'ex4300-48p', Serial: 'PE' + fpc, Role: fpc === '0' ? 'Master' : 'Linecard',
        Status: status, MasterPriority: 129, IsMaster: fpc === '0', NeighborList: [] });
    const on = (members, extra = {}) => ruleOn([detailRow('ge-0/0/0')], id, { StackMembers: members, ...extra });
    assert.equal(on([member('0', 'Prsnt'), member('1', 'Prsnt')]).record.outcome, OUTCOME.PASSED);
    const absent = on([member('0', 'Prsnt'), member('1', 'NotPrsnt')]);
    assert.equal(absent.record.outcome, OUTCOME.FIRED);
    assert.deepEqual(absent.finding.evidence.members.map(m => m.fpc), ['1']);
    assert.equal(on([member('0', 'Prsnt')], { SectionsCaptured: CAPTURE_SECTIONS.filter(s => s !== 'VIRTUAL_CHASSIS') }).record.missing,
        'section:VIRTUAL_CHASSIS');
});

const located = (finding) => `${finding.ruleId} ${finding.deviceIp} ${finding.port}`;

// `lag-member-down` was the last fault-backed rule to get one, when the fixture's base topology grew a
// real aggregate for the fault to land on. `trunk-carries-unused-vlans` has none because it is not a
// fault: it is what every frame-to-closet uplink in the clean fleet looks like, and the test after this
// one holds it to that.
// (`remote-fault` had none while the parser did not store the detected values; it has one again.)
// The compliance rules (rules.js COMPLIANCE_RULES) judge the operator's policy, not a fault, and run
// only when evaluate() is given a `compliance` option; test/compliance.test.mjs covers them.
// The environment rules' faults come from the generator's own --env-faults option (environment.test.mjs),
// not from the --faults manifest this oracle reads.
const NO_INJECTOR = ['trunk-carries-unused-vlans'].concat(RULES.filter(rule => rule.category).map(rule => rule.id),
    RULES.filter(rule => /^env-/.test(rule.id)).map(rule => rule.id));

test('one injector per rule, and the manifest says which rule each fault is for', () => {
    const promised = new Set(faulted.faults.flatMap(m => m.Faults)
        .map(f => f.expected && f.expected.finding).filter(id => RULE_IDS.includes(id)));
    assert.deepEqual([...promised].sort(), RULE_IDS.filter(id => NO_INJECTOR.indexOf(id) === -1).sort());
});

test('the clean fleet\'s pruned closet uplinks are info, never the F11 error', () => {
    for (const snap of clean.snapshots) {
        const result = evaluate(snap, { records: false, rules: ['vlan-absent-on-one-trunk-end', 'trunk-carries-unused-vlans'] });
        // One finding per switch since the rules audit, listing its pruned links: per link, it was the
        // single largest block of info on a healthy fleet.
        const info = result.findings.filter(f => f.ruleId === 'trunk-carries-unused-vlans');
        const links = info.flatMap(f => f.evidence.links);
        assert.ok(info.length > 3 && links.length > 10, `only ${info.length} switches, ${links.length} pruned uplinks reported`);
        assert.deepEqual(result.findings.filter(f => f.severity === 'error').map(located), []);
        for (const finding of info) {
            assert.equal(finding.severity, 'info');
            assert.equal(finding.port, null);
            assert.equal(finding.evidence.linkCount, finding.evidence.links.length);
            for (const link of finding.evidence.links) {
                assert.deepEqual(link.missingHere, []);
                assert.ok(link.unusedHere.length + link.unusedFar.length > 0);
            }
        }
    }
});

test('the findings a faulted fleet grows are exactly the faults the manifest names', () => {
    for (const [index, snap] of faulted.snapshots.entries()) {
        const before = new Set(evaluate(clean.snapshots[index], { records: false, ...FLEET }).findings.map(located));
        const after = evaluate(snap, { records: false, ...FLEET }).findings;
        const delta = after.filter(f => !before.has(located(f)));
        const afterKeys = new Set(after.map(located));
        const manifest = faulted.faults[index].Faults;
        assert.equal(faulted.faults[index].Map, faulted.names[index]);
        // Every location a fault touched: the device and port it names, plus the far end where the fault
        // is a property of a wire and both ends can see it.
        const touched = new Set();
        for (const fault of manifest) {
            // Device-scope faults carry a null port, and so do the findings they produce: "10.0.0.1 null"
            // matches a device-wide finding on that device and nothing else.
            touched.add(`${fault.deviceIp} ${fault.port === undefined ? null : fault.port}`);
            const params = fault.params || {};
            if (params.peerIp && params.peerPort) touched.add(`${params.peerIp} ${params.peerPort}`);
            // A MAC planted on one switch is a duplicate at BOTH places it is now learned, and the
            // manifest names the other one - the fault is the pair, not the copy.
            if (params.alsoOn && params.alsoOnPort) touched.add(`${params.alsoOn} ${params.alsoOnPort}`);
            if (params.silentIp && params.silentPort) touched.add(`${params.silentIp} ${params.silentPort}`);
            // A shared segment is two ports facing one bridge: both of them are the fault.
            if (params.otherIp && params.otherPort) touched.add(`${params.otherIp} ${params.otherPort}`);
            // An aggregate's fault is reported on the bundle and applied to a member, at both ends.
            if (params.memberPort) touched.add(`${fault.deviceIp} ${params.memberPort}`);
            if (params.peerIp && params.peerMemberPort) touched.add(`${params.peerIp} ${params.peerMemberPort}`);
            // An authentication outage is every failing port on the switch, each of which still reports
            // its own (info) dot1x state beside the one device-wide error.
            for (const port of params.ports || []) touched.add(`${fault.deviceIp} ${port}`);
        }
        for (const fault of manifest) {
            if (!fault.expected || !RULE_IDS.includes(fault.expected.finding)) continue;
            const wanted = `${fault.expected.finding} ${fault.expected.deviceIp} ${fault.expected.port}`;
            assert.ok(delta.some(f => located(f) === wanted),
                `the manifest promised ${wanted} in snapshot ${index} and the engine did not report it`);
        }
        for (const finding of delta) {
            assert.ok(touched.has(`${finding.deviceIp} ${finding.port}`),
                `snapshot ${index} grew ${located(finding)}, which no manifest entry accounts for`);
        }
        // A reboot rewrites the whole chassis, and a rule that reads the chassis is entitled to go quiet
        // because of it: the boot stamp moves, so every flap that predates the new boot IS the boot and
        // is correctly suppressed. Only that kind gets the licence, and only on the device it names.
        const wholeDevice = new Set(manifest.filter(f => f.kind === 'rebooted-device').map(f => f.deviceIp));
        const vanished = [...before].filter(key => !afterKeys.has(key))
            .filter(key => !wholeDevice.has(key.split(' ')[1]))
            // A location the manifest names is the fault's own: taking a member down is entitled to
            // silence what that member used to report. Anywhere else is collateral.
            .filter(key => !touched.has(key.split(' ').slice(1).join(' ')));
        assert.deepEqual(vanished, [], 'an injected fault took an unrelated finding away with it');
        assert.ok(delta.length >= 16, `only ${delta.length} findings changed; the oracle is going soft`);
    }
});

test.after(() => {
    for (const run of [clean, faulted]) fs.rmSync(run.dir, { recursive: true, force: true });
});

test('G-NOSCAN: every connect-failure status counts as "contributed nothing"', () => {
    for (const status of ['AuthFailed', 'Refused', 'NoRoute', 'DnsFailed', 'Timeout', 'Error', 'Aborted']) {
        assert.ok(Rules.NO_CONTRIBUTION.includes(status), `${status} missing from NO_CONTRIBUTION`);
    }
    assert.ok(!Rules.NO_CONTRIBUTION.includes('Partial'), 'Partial devices did contribute some sections');
});

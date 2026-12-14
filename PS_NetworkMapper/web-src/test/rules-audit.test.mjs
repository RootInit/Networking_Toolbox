// The rules audit (2026-12). A real fleet showed which rules were noise: cumulative counters read as live
// faults, host-port flaps, dot1x states that are a user's laptop, one finding per pruned trunk. Each test
// here pins one of the changes - the severity a shape now gets, and the shape that still fires - so a
// later edit that quietly undoes one fails by name.
import test from 'node:test';
import assert from 'node:assert';
import Rules from '../rules.js';
import { microNode, microRow, link, setStp, CAPTURE_SECTIONS, SCAN_TIMESTAMP } from '../tools/micro-topologies.mjs';

const { evaluate, OUTCOME } = Rules;
const snapshot = (devices, at = SCAN_TIMESTAMP) => ({ Topology: devices, ScanTimestamp: at });
const clone = (value) => structuredClone(value);
const only = (list) => { assert.equal(list.length, 1, `expected exactly one, got ${list.length}`); return list[0]; };
const DAY = 86400;
const EARLIER = new Date(Date.parse(SCAN_TIMESTAMP) - DAY * 1000).toISOString();

// An extensive row with every counter the delta rules read, all zero unless `extra` says otherwise.
function errorRow(port, { input = 0, output = 0, extra = {} } = {}) {
    return microRow(port, {
        Mtu: 1514, SpeedConfigured: 'Auto', SpeedNegotiated: '1000 Mbps',
        Duplex: 'Full-duplex', DuplexNegotiated: 'Full-duplex', AutoNegotiation: 'Enabled', NegotiationStatus: 'Complete',
        MediaType: 'Copper', MacAddress: '02:ab:00:00:00:01', LinkLevelType: 'Ethernet',
        CarrierTransitions: 2, InputBytes: 700000, OutputBytes: 560000, InputBps: 1000, OutputBps: 800,
        InputPackets: 1000, OutputPackets: 800, StatisticsLastCleared: 'Never',
        InputErrors: { Errors: input, Drops: 0, 'Framing errors': input },
        OutputErrors: { Errors: output, Drops: 0, 'Carrier transitions': 2 },
        MacStatistics: { 'CRC/Align errors': { Receive: input, Transmit: 0 } },
        PcsStatistics: {}, FecStatistics: {}, ActiveAlarms: 'None', ActiveDefects: 'None', RemoteFault: 'Online',
        InterfaceFlags: 'SNMP-Traps', DeviceFlags: 'Present Running',
        BpduError: 'None', LoopDetectPduError: 'None', EthernetSwitchingError: 'None', MacRewriteError: 'None',
        PoE: 'Unknown', PoeAdminStatus: null, PoeOperStatus: null, PoePairMode: null,
        PoeMaxPower: null, PoePriority: null, PoePowerConsumption: null, PoeClass: null, Dot1x: [],
        ...extra,
    });
}

function switchWith(rows, extra = {}) {
    const node = microNode('10.30.9.10', 'micro-audit.example.net', { ports: rows });
    node.UptimeSeconds = 90 * DAY;
    node.FpcUptimes = [];
    Object.assign(node, extra);
    return node;
}

// The same switch a day earlier: the same boot (uptime one day lower), with `rows` as its counters then.
function dayBefore(node, rows, extra = {}) {
    const earlier = clone(node);
    earlier.CaptureTimestamp = EARLIER;
    earlier.UptimeSeconds = node.UptimeSeconds - DAY;
    earlier.Interfaces = rows;
    Object.assign(earlier, extra);
    return snapshot([earlier], EARLIER);
}

// ---------------------------------------------------------------------------------------------------
// Cumulative counters (audit change 1)

test('a cumulative input-error counter is info alone, an error only when it grew since the last snapshot', () => {
    const id = 'input-errors-present';
    const now = switchWith([errorRow('ge-0/0/1', { input: 500 })]);
    // No previous snapshot: non-zero since the last clear, which on a long-lived switch is history.
    const alone = only(evaluate(snapshot([now]), { rules: [id] }).findings);
    assert.equal(alone.severity, 'info');
    assert.equal(alone.evidence.basis, 'no-previous');
    // CRC/align, framing and the input-error total are one bad frame counted three times: one finding.
    assert.deepEqual(alone.evidence.counters, { errors: 500, framing: 500, crcAlign: 500 });

    const grew = only(evaluate(snapshot([now]), { rules: [id], previous: dayBefore(now, [errorRow('ge-0/0/1', { input: 120 })]) }).findings);
    assert.equal(grew.severity, 'error');
    assert.equal(grew.evidence.basis, 'increased');
    assert.equal(grew.evidence.delta.errors, 380);

    const flat = only(evaluate(snapshot([now]), { rules: [id], previous: dayBefore(now, [errorRow('ge-0/0/1', { input: 500 })]) }).findings);
    assert.equal(flat.severity, 'info');
    assert.equal(flat.evidence.basis, 'unchanged');

    // A reboot in between: the counters restarted, so "grew" cannot be told from "was cleared and
    // re-counted". Uptime went backwards, which is the reset G-BASELINE reads.
    const rebooted = dayBefore(now, [errorRow('ge-0/0/1', { input: 120 })], { UptimeSeconds: 200 * DAY });
    const reset = only(evaluate(snapshot([now]), { rules: [id], previous: rebooted }).findings);
    assert.equal(reset.severity, 'info');
    assert.equal(reset.evidence.basis, 'reset:reboot');

    // A port the earlier capture did not have is no baseline either.
    const absent = only(evaluate(snapshot([now]), { rules: [id], previous: dayBefore(now, [errorRow('ge-0/0/9')]) }).findings);
    assert.equal(absent.evidence.basis, 'port-absent-before');
    assert.equal(absent.severity, 'info');

    // A clean port is still a pass, with or without history.
    const clean = switchWith([errorRow('ge-0/0/1')]);
    assert.equal(only(evaluate(snapshot([clean]), { rules: [id] }).records).outcome, OUTCOME.PASSED);
});

test('the merged input rule replaced the two it absorbed, and output errors take the same delta', () => {
    const ids = Rules.RULES.map(r => r.id);
    assert.ok(!ids.includes('crc-align-errors') && !ids.includes('framing-errors-present'));
    const now = switchWith([errorRow('ge-0/0/1', { output: 30 })]);
    const prev = dayBefore(now, [errorRow('ge-0/0/1', { output: 10 })]);
    assert.equal(only(evaluate(snapshot([now]), { rules: ['output-errors-present'], previous: prev }).findings).severity, 'error');
    assert.equal(only(evaluate(snapshot([now]), { rules: ['output-errors-present'] }).findings).severity, 'info');
});

// ---------------------------------------------------------------------------------------------------
// dot1x (audit change 3)

const supplicant = (port, state, mac) => ({ Interface: `${port}.0`, Role: 'Authenticator', State: state, MacAddress: mac, User: null });

test('a held or failed supplicant is one user\'s problem: info, not a warning', () => {
    for (const [id, state] of [['dot1x-held', 'Held'], ['dot1x-auth-failed', 'Failed']]) {
        const node = switchWith([errorRow('ge-0/0/4', { extra: { Dot1x: [supplicant('ge-0/0/4', state, '02:aa:00:00:00:04')] } })]);
        assert.equal(only(evaluate(snapshot([node]), { rules: [id] }).findings).severity, 'info', id);
    }
});

test('most dot1x ports failing at once is the RADIUS outage, one error on the switch', () => {
    const id = 'dot1x-authentication-outage';
    const ports = (failing, healthy) => [
        ...Array.from({ length: failing }, (_, i) => errorRow(`ge-0/0/${i}`, { extra: { Dot1x: [supplicant(`ge-0/0/${i}`, 'Connecting', `02:aa:00:00:01:${String(i).padStart(2, '0')}`)] } })),
        ...Array.from({ length: healthy }, (_, i) => errorRow(`ge-0/0/${20 + i}`, { extra: { Dot1x: [supplicant(`ge-0/0/${20 + i}`, 'Authenticated', `02:aa:00:00:02:${String(i).padStart(2, '0')}`)] } })),
    ];
    const outage = only(evaluate(snapshot([switchWith(ports(8, 2))]), { rules: [id] }).findings);
    assert.equal(outage.severity, 'error');
    assert.equal(outage.port, null);
    assert.deepEqual([outage.evidence.failingPorts, outage.evidence.activePorts], [8, 10]);
    // A minority failing is users, not the server.
    assert.deepEqual(evaluate(snapshot([switchWith(ports(5, 6))]), { rules: [id] }).findings, []);
    // And a handful is below the minimum however lopsided the ratio.
    assert.deepEqual(evaluate(snapshot([switchWith(ports(3, 0))]), { rules: [id] }).findings, []);
    // The minimum is the caller's to set.
    assert.equal(evaluate(snapshot([switchWith(ports(3, 0))]), { rules: [id], dot1xOutageMinPorts: 3 }).findings.length, 1);
});

test('unauthenticated traffic is a host-port question: not a trunk, a phone, or a static entry', () => {
    const id = 'dot1x-unauthenticated-traffic';
    const build = ({ flags = 'D', med = false, neighbour = false } = {}) => {
        const node = switchWith([errorRow('ge-0/0/4', { extra: { Dot1x: [supplicant('ge-0/0/4', 'Connecting', '02:aa:00:00:00:04')] } }), 'xe-0/0/0']);
        node.MacTable.push({ RoutingInstance: 'default-switch', VlanName: 'V20', MacAddress: '02:AA:00:00:00:04',
            Flags: flags, Age: null, Interface: 'ge-0/0/4.0', PhysicalPort: 'ge-0/0/4' });
        if (med) node.MedNeighbors.push({ LocalPort: 'ge-0/0/4', Hostname: 'phone', ManagementIP: 'Unknown' });
        if (neighbour) {
            const far = microNode('10.30.9.11', 'micro-far.example.net', { ports: ['xe-0/0/0'] });
            node.Interfaces.find(r => r.Port === 'ge-0/0/4');
            link(node, 'ge-0/0/4', far, 'xe-0/0/0');
            return snapshot([node, far]);
        }
        return snapshot([node]);
    };
    assert.equal(only(evaluate(build(), { rules: [id] }).findings).severity, 'warning');
    assert.deepEqual(evaluate(build({ flags: 'S' }), { rules: [id] }).findings, [], 'a static entry is configuration');
    assert.deepEqual(evaluate(build({ med: true }), { rules: [id] }).findings, [], 'an LLDP-MED phone is not a host port');
    assert.deepEqual(evaluate(build({ neighbour: true }), { rules: [id] }).findings, [], 'a switch link is not a host port');
});

// ---------------------------------------------------------------------------------------------------
// Link-level errors and aggregates (bugs list, change 11)

test('the err-disable lines are read on an administratively enabled port, whatever the link says', () => {
    // A BPDU error typically takes the link DOWN; gating on link-up hid exactly the ports it disabled.
    const down = switchWith([errorRow('ge-0/0/3', { extra: { Link: 'down', BpduError: 'Detected' } })]);
    assert.equal(only(evaluate(snapshot([down]), { rules: ['bpdu-error'] }).findings).port, 'ge-0/0/3');
    const disabled = switchWith([errorRow('ge-0/0/3', { extra: { Admin: 'down', Link: 'down', BpduError: 'Detected' } })]);
    assert.deepEqual(evaluate(snapshot([disabled]), { rules: ['bpdu-error'] }).records, []);
});

test('a LAG losing one member while it stays up is a warning; an admin-disabled member is no finding', () => {
    const id = 'lag-member-down';
    const lag = (memberB) => switchWith([
        microRow('ae0', { BundleMembers: ['xe-0/0/0', 'xe-0/0/1'] }),
        microRow('xe-0/0/0', { Bundle: 'ae0' }),
        microRow('xe-0/0/1', { Bundle: 'ae0', ...memberB }),
    ]);
    assert.equal(only(evaluate(snapshot([lag({ Link: 'down' })]), { rules: [id] }).findings).severity, 'warning');
    assert.deepEqual(evaluate(snapshot([lag({ Admin: 'down', Link: 'down' })]), { rules: [id] }).findings, []);
    const dead = lag({ Link: 'down' });
    dead.Interfaces.forEach(r => { r.Link = 'down'; });
    assert.equal(only(evaluate(snapshot([dead]), { rules: [id] }).findings).severity, 'error');
});

test('a PoE draw printed as a bare number is a measurement, and the limit rule is info', () => {
    const id = 'poe-draw-at-limit';
    const node = switchWith([errorRow('ge-0/0/5', { extra: {
        PoE: 'ON (30.0)', PoeAdminStatus: 'Enabled', PoeOperStatus: 'ON', PoeMaxPower: '30.0', PoePowerConsumption: '29.95', PoeClass: '4',
    } })]);
    const finding = only(evaluate(snapshot([node]), { rules: [id] }).findings);
    assert.equal(finding.severity, 'info');
});

test('remote fault waits for the detected values: until the parser stores them it is NOT_EVALUATED', () => {
    const node = switchWith([errorRow('ge-0/0/1')]);
    const record = only(evaluate(snapshot([node]), { rules: ['remote-fault'] }).records);
    assert.equal(record.outcome, OUTCOME.NOT_EVALUATED);
    assert.equal(record.missing, 'Interfaces[].RemoteFaultPartner');
    const parsed = switchWith([errorRow('ge-0/0/1', { extra: { RemoteFaultPartner: 'Remote fault', RemoteFaultLocal: 'Link OK' } })]);
    assert.equal(only(evaluate(snapshot([parsed]), { rules: ['remote-fault'] }).records).outcome, OUTCOME.FIRED);
});

// ---------------------------------------------------------------------------------------------------
// Chassis alarms (change 7)

test('an alarm takes its severity from its class and its age, and a known-benign one is ignored', () => {
    const id = 'chassis-alarm-active';
    const at = (alarms) => only(evaluate(snapshot([switchWith([errorRow('ge-0/0/0')], { Alarms: alarms })]), { rules: [id] }).records);
    const recent = '2026-09-08 13:00:00 UTC';
    const old = '2026-07-01 09:00:00 UTC';
    const finding = (alarms) => only(evaluate(snapshot([switchWith([errorRow('ge-0/0/0')], { Alarms: alarms })]), { rules: [id] }).findings);
    assert.equal(finding([{ Time: recent, Class: 'Major', Description: 'FPC 0 Major Errors' }]).severity, 'error');
    assert.equal(finding([{ Time: recent, Class: 'Minor', Description: 'Fan Tray 1 Fan 0 Failed' }]).severity, 'warning');
    // Standing for weeks: one step lower, because an operator has seen it every day since.
    assert.equal(finding([{ Time: old, Class: 'Major', Description: 'FPC 0 Major Errors' }]).severity, 'warning');
    assert.equal(finding([{ Time: old, Class: 'Minor', Description: 'Fan Tray 1 Fan 0 Failed' }]).severity, 'info');
    // The management port with no cable and an empty PSU bay are how many switches are built.
    const benign = at([{ Time: recent, Class: 'Major', Description: 'Management Ethernet 1 Link Down' },
        { Time: recent, Class: 'Minor', Description: 'PEM 1 Not Present' }]);
    assert.equal(benign.outcome, OUTCOME.PASSED);
});

// ---------------------------------------------------------------------------------------------------
// Spanning tree (changes 8, the new rule)

test('two roots in one spanning-tree domain are an error on the minority root\'s bridge', () => {
    const a = microNode('10.30.9.10', 'micro-root-a.example.net', { ports: ['xe-0/0/0', 'xe-0/0/1'] });
    const b = microNode('10.30.9.11', 'micro-root-b.example.net', { ports: ['xe-0/0/0', 'xe-0/0/1'] });
    const c = microNode('10.30.9.12', 'micro-root-c.example.net', { ports: ['xe-0/0/0'] });
    link(a, 'xe-0/0/0', b, 'xe-0/0/0');
    link(b, 'xe-0/0/1', c, 'xe-0/0/0');
    for (const [node, ports] of [[a, ['xe-0/0/0']], [b, ['xe-0/0/0', 'xe-0/0/1']], [c, ['xe-0/0/0']]]) {
        for (const port of ports) setStp(node, port, { 'instance 0': { State: 'FWD', Role: 'DESG' } });
    }
    const bridge = (node, root) => [{ Scope: 'instance 0', EnabledProtocol: 'RSTP', RootId: root, BridgeId: `32768.${node.DeviceIP}` }];
    a.StpBridge = bridge(a, '4096.02:ab:00:00:00:10');
    b.StpBridge = bridge(b, '4096.02:ab:00:00:00:10');
    c.StpBridge = bridge(c, '32768.02:ab:00:00:00:12');
    const result = evaluate(snapshot([a, b, c]), { rules: ['stp-multiple-roots'] });
    const finding = only(result.findings);
    assert.equal(finding.deviceIp, '10.30.9.12');
    assert.equal(finding.severity, 'error');
    const domain = only(finding.evidence.domains);
    assert.equal(domain.rootId, '32768.02:ab:00:00:00:12');
    assert.equal(domain.majorityRootId, '4096.02:ab:00:00:00:10');
    // Spanning tree off on the link between them is a domain boundary: two trees, not a fault.
    c.Interfaces[0].StpDetail = {};
    b.Interfaces.find(r => r.Port === 'xe-0/0/1').StpDetail = {};
    assert.deepEqual(evaluate(snapshot([a, b, c]), { rules: ['stp-multiple-roots'] }).findings, []);
});

test('a single recent topology change is info; a sustained rate between snapshots is the warning', () => {
    const id = 'stp-topology-change-recent';
    const node = switchWith([errorRow('ge-0/0/0')], {
        StpBridge: [{ Scope: 'instance 0', EnabledProtocol: 'RSTP', TimeSinceLastChangeSeconds: 42, TopologyChangeCount: 1000 }],
    });
    assert.equal(only(evaluate(snapshot([node]), { rules: [id] }).findings).severity, 'info');
    // 960 changes in a day: forty an hour, every hour.
    const prev = dayBefore(node, node.Interfaces, {
        StpBridge: [{ Scope: 'instance 0', EnabledProtocol: 'RSTP', TimeSinceLastChangeSeconds: 30, TopologyChangeCount: 40 }],
    });
    assert.equal(only(evaluate(snapshot([node]), { rules: [id], previous: prev }).findings).severity, 'warning');
});

// ---------------------------------------------------------------------------------------------------
// MAC and IP duplication (changes 6, 10)

function twoAccessSwitches({ macA = '02:AA:00:00:00:77', macB = '02:AA:00:00:00:77', extraA = {}, extraB = {} } = {}) {
    const a = switchWith([errorRow('ge-0/0/5')], extraA);
    const b = microNode('10.30.9.11', 'micro-audit-b.example.net', { ports: [errorRow('ge-0/0/6')] });
    b.UptimeSeconds = 90 * DAY;
    Object.assign(b, extraB);
    a.MacTable.push({ RoutingInstance: 'default-switch', VlanName: 'V20', MacAddress: macA, Flags: 'D', Age: null, Interface: 'ge-0/0/5.0', PhysicalPort: 'ge-0/0/5' });
    b.MacTable.push({ RoutingInstance: 'default-switch', VlanName: 'V20', MacAddress: macB, Flags: 'D', Age: null, Interface: 'ge-0/0/6.0', PhysicalPort: 'ge-0/0/6' });
    return [a, b];
}

test('a MAC on two access ports is one warning, and with history it has to have persisted', () => {
    const id = 'duplicate-mac-across-devices';
    const [a, b] = twoAccessSwitches();
    const finding = only(evaluate(snapshot([a, b]), { rules: [id] }).findings);
    assert.equal(finding.severity, 'warning');
    assert.equal(`${finding.deviceIp} ${finding.port}`, '10.30.9.10 ge-0/0/5');
    assert.deepEqual(finding.suppressors.unevaluated, ['not-persistent']);

    // The previous crawl saw it at one place only: a laptop that moved while the crawl ran.
    const [pa, pb] = twoAccessSwitches({ macB: '02:AA:00:00:00:99' });
    for (const n of [pa, pb]) { n.CaptureTimestamp = EARLIER; n.UptimeSeconds -= DAY; }
    const moved = evaluate(snapshot([a, b]), { rules: [id], previous: snapshot([pa, pb], EARLIER) });
    // Both ends are subjects (the anchor folds them into one finding), so both records say why.
    const suppressed = moved.records.filter(r => r.outcome === OUTCOME.SUPPRESSED);
    assert.equal(suppressed.length, 2);
    assert.ok(suppressed.every(r => r.by[0] === 'not-persistent'));
    assert.deepEqual(moved.findings, []);

    // Seen at both places in both crawls: a real duplicate.
    const [qa, qb] = twoAccessSwitches();
    for (const n of [qa, qb]) { n.CaptureTimestamp = EARLIER; n.UptimeSeconds -= DAY; }
    const stuck = only(evaluate(snapshot([a, b]), { rules: [id], previous: snapshot([qa, qb], EARLIER) }).findings);
    assert.equal(stuck.evidence.macs[0].persisted, true);
});

test('shared-by-design MACs (VRRP, HSRP) are never a duplicate', () => {
    const [a, b] = twoAccessSwitches({ macA: '00:00:5E:00:01:0A', macB: '00:00:5E:00:01:0A' });
    assert.deepEqual(evaluate(snapshot([a, b]), { rules: ['duplicate-mac-across-devices'] }).findings, []);
});

test('a contested address is one finding per IP: an error on one device, a warning across two', () => {
    const id = 'duplicate-ip-two-macs';
    const arp = (mac, ip) => ({ MAC: mac, IP: ip, Interface: 'irb.20' });
    const sameDevice = switchWith([errorRow('ge-0/0/0')], { ArpEntries: [arp('02:aa:00:00:00:01', '10.20.0.5'), arp('02:aa:00:00:00:02', '10.20.0.5')] });
    const one = only(evaluate(snapshot([sameDevice]), { rules: [id] }).findings);
    assert.equal(one.severity, 'error');
    assert.deepEqual(only(one.evidence.addresses).macs, ['02:AA:00:00:00:01', '02:AA:00:00:00:02']);

    // Two gateways each holding one stale entry for a host that moved: usually ARP aging, a warning,
    // and reported once on the lower address rather than once per device.
    const a = switchWith([errorRow('ge-0/0/0')], { ArpEntries: [arp('02:aa:00:00:00:01', '10.20.0.5')] });
    const b = microNode('10.30.9.11', 'micro-audit-b.example.net', { ports: [errorRow('ge-0/0/0')] });
    b.ArpEntries = [arp('02:aa:00:00:00:02', '10.20.0.5')];
    const across = only(evaluate(snapshot([a, b]), { rules: [id] }).findings);
    assert.equal(across.severity, 'warning');
    assert.equal(across.deviceIp, '10.30.9.10');

    // Link-local and the Junos-internal 128.0/16 are never a client address.
    const internal = switchWith([errorRow('ge-0/0/0')], { ArpEntries: [arp('02:aa:00:00:00:01', '169.254.0.2'), arp('02:aa:00:00:00:02', '169.254.0.2'),
        arp('02:aa:00:00:00:03', '128.0.0.16'), arp('02:aa:00:00:00:04', '128.0.0.16')] });
    assert.deepEqual(evaluate(snapshot([internal]), { rules: [id] }).findings, []);
});

// ---------------------------------------------------------------------------------------------------
// Routed units (change 5)

test('management and internal units are not routed service; an irb with no live member is info', () => {
    const id = 'routed-unit-down';
    const unit = (Parent, Unit, LocalAddress, Link = 'down') => ({ Parent, Unit, Family: 'inet', LocalAddress, Remote: null, Admin: 'up', Link });
    const node = (units, vlanUp) => {
        const n = switchWith([errorRow('ge-0/0/1', { extra: { Link: vlanUp ? 'up' : 'down', Vlans: [{ Name: 'V20', Tag: 20, Unit: 'ge-0/0/1.0', Active: true }] } })]);
        n.Vlans = [{ RoutingInstance: 'default-switch', Name: 'V20', Tag: 20, Interfaces: [{ Port: 'ge-0/0/1', Unit: 'ge-0/0/1.0', Active: true }] }];
        n.LogicalUnits = units;
        return snapshot([n]);
    };
    assert.deepEqual(evaluate(node([unit('me0', 0, '192.168.1.2/24'), unit('em1', 0, '128.0.0.16/2')], true), { rules: [id] }).findings, []);
    const empty = only(evaluate(node([unit('irb', 20, '10.20.0.1/24')], false), { rules: [id] }).findings);
    assert.equal(empty.severity, 'info');
    const served = only(evaluate(node([unit('irb', 20, '10.20.0.1/24')], true), { rules: [id] }).findings);
    assert.equal(served.severity, 'error');
});

// ---------------------------------------------------------------------------------------------------
// LLDP identity and the native VLAN (bugs list)

test('a neighbour advertising another address is matched by hostname and chassis MAC first', () => {
    const a = microNode('10.30.9.10', 'micro-id-a.example.net', { ports: ['xe-0/0/0'] });
    const b = microNode('10.30.9.11', 'micro-id-b.example.net', { ports: ['xe-0/0/0'] });
    link(a, 'xe-0/0/0', b, 'xe-0/0/0');
    // A hears B on its out-of-band address, not the one it was crawled on.
    a.Neighbors[0].ManagementIP = '192.168.50.11';
    const result = evaluate(snapshot([a, b]), { rules: ['neighbour-never-scanned', 'lldp-one-sided'] });
    assert.deepEqual(result.findings.filter(f => f.ruleId === 'neighbour-never-scanned'), [],
        'a device that WAS scanned, under another address, is not an unscanned neighbour');
    for (const finding of result.findings.filter(f => f.ruleId === 'lldp-one-sided')) assert.equal(finding.severity, 'info');
});

test('a native VLAN on one end only is a warning, not the two-native error', () => {
    const a = microNode('10.30.9.10', 'micro-nv-a.example.net', { ports: ['xe-0/0/0'] });
    const b = microNode('10.30.9.11', 'micro-nv-b.example.net', { ports: ['xe-0/0/0'] });
    link(a, 'xe-0/0/0', b, 'xe-0/0/0');
    const members = (nativeTag) => [10, 20].map(tag => ({ Name: `V${tag}`, Tag: tag, Unit: 'xe-0/0/0.0', Active: true, Mode: 'trunk', Tagged: tag !== nativeTag }));
    a.Interfaces[0].Vlans = members(10);
    b.Interfaces[0].Vlans = members(null);
    const finding = only(evaluate(snapshot([a, b]), { rules: ['native-vlan-mismatch'] }).findings);
    assert.equal(finding.severity, 'warning');
    assert.equal(finding.evidence.oneEnded, true);
    b.Interfaces[0].Vlans = members(20);
    assert.equal(only(evaluate(snapshot([a, b]), { rules: ['native-vlan-mismatch'] }).findings).severity, 'error');
});

// ---------------------------------------------------------------------------------------------------
// The quiet ones (change 12)

test('the advisory topology rules are info, and an unmanaged segment needs five MACs', () => {
    const severities = Object.fromEntries(Rules.RULES.map(r => [r.id, r.severity]));
    for (const id of ['shared-segment-not-a-link', 'bridge-without-management-address', 'unmanaged-segment-inferred',
        'dot1x-held', 'dot1x-auth-failed', 'poe-draw-at-limit', 'trunk-carries-unused-vlans']) {
        assert.equal(severities[id], 'info', id);
    }
    const node = (macs) => {
        const n = switchWith([errorRow('ge-0/0/7')]);
        for (let i = 0; i < macs; i++) {
            n.MacTable.push({ RoutingInstance: 'default-switch', VlanName: 'V20', MacAddress: `02:AA:00:00:07:${String(i).padStart(2, '0')}`,
                Flags: 'D', Age: null, Interface: 'ge-0/0/7.0', PhysicalPort: 'ge-0/0/7' });
        }
        return snapshot([n]);
    };
    assert.deepEqual(evaluate(node(4), { rules: ['unmanaged-segment-inferred'] }).findings, []);
    assert.equal(evaluate(node(5), { rules: ['unmanaged-segment-inferred'] }).findings.length, 1);
});

test('an optic without duplex is not a subject of the duplex rules, so it never reads as unevaluated', () => {
    const optic = switchWith([errorRow('xe-0/1/0', { extra: { MediaType: 'Fiber', Duplex: null, DuplexNegotiated: null, AutoNegotiation: null } })]);
    const result = evaluate(snapshot([optic]), { rules: ['duplex-half-on-up-link', 'autoneg-disabled'] });
    assert.deepEqual(result.records, []);
    // A truncated capture still is one, and says which section it lost.
    const blind = switchWith([errorRow('xe-0/1/0', { extra: { Duplex: null } })], { SectionsCaptured: CAPTURE_SECTIONS.filter(s => s !== 'INTERFACES_EXT') });
    assert.equal(only(evaluate(snapshot([blind]), { rules: ['duplex-half-on-up-link'] }).records).missing, 'section:INTERFACES_EXT');
});

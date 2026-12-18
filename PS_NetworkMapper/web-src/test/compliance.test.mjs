// Fleet compliance: the Junos version comparator, model patterns, every config baseline check (ELS and
// non-ELS where the syntax differs), redaction of the evidence, the settings' validation and normalisation,
// the compliance rules' outcomes in the engine, and their plain-language wording.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import JV from '../junos-version.js';
import C from '../compliance.js';
import Rules from '../rules.js';
import FindingText from '../finding-text.js';
import { microNode, CAPTURE_SECTIONS, SCAN_TIMESTAMP } from '../tools/micro-topologies.mjs';

const { evaluate, OUTCOME } = Rules;

// ---------------------------------------------------------------------------------------------------
// Version comparator

test('versions parse into their parts, including service releases, builds, X trains and EVO', () => {
    assert.deepEqual(JV.parse('21.4R3-S5.4'), { raw: '21.4R3-S5.4', major: 21, minor: 4, type: 'R', release: 3, service: 5, serviceType: 'S', build: 4, evo: false });
    assert.deepEqual(JV.parse('22.4R3.25'), { raw: '22.4R3.25', major: 22, minor: 4, type: 'R', release: 3, service: 0, serviceType: null, build: 25, evo: false });
    assert.equal(JV.parse('23.4R2-S3').build, null);
    const x = JV.parse('15.1X53-D59.4');
    assert.deepEqual([x.type, x.release, x.service, x.serviceType, x.build], ['X', 53, 59, 'D', 4]);
    assert.equal(JV.parse('21.4R3-S5.4-EVO').evo, true);
    assert.equal(JV.parse('18.1B1.3').type, 'B');
    assert.equal(JV.parse(' [20.4R3-S9.2] ').raw, '20.4R3-S9.2', 'brackets from the package lines are tolerated');
    assert.equal(JV.parse('21.4r3-s5.4').type, 'R', 'case-insensitive');
});

test('malformed version strings are rejected, never guessed at', () => {
    for (const bad of [null, undefined, '', 'Unknown', '21', '21.4', '21.4R', '21.4R3-S', '21.4R3S5', '21.4R3-S5.', 'R3', '21.4-R3',
        '21.4R3-S5.4.1', 'abc', '21.4X53', '15.1X53-D', '21.4R3 -S5', '123.4R1', '21.4R3-S5.4junk', {}, 42]) {
        assert.equal(JV.parse(bad), null, `${JSON.stringify(bad)} parsed`);
        assert.equal(JV.isValid(bad), false);
        assert.equal(JV.compare(bad, '21.4R3'), null);
        assert.equal(JV.compare('21.4R3', bad), null);
    }
});

test('ordering: major, minor, release, service release, build', () => {
    const ordered = ['18.4R3-S9.2', '20.4R3-S9.2', '21.2R3-S4.8', '21.4R1.12', '21.4R3.15', '21.4R3-S1.5', '21.4R3-S5.4', '21.4R3-S5.10',
        '21.4R3-S10.1', '22.2R3-S3.8', '22.4R3.25', '23.2R2-S1.5', '23.4R2-S3.9', '24.2R1.17'];
    for (let i = 0; i < ordered.length; i++) {
        for (let j = 0; j < ordered.length; j++) {
            assert.equal(JV.compare(ordered[i], ordered[j]), Math.sign(i - j), `${ordered[i]} vs ${ordered[j]}`);
        }
    }
    // Numeric, not lexical: S10 > S9, build 10 > build 4, R12 > R3.
    assert.equal(JV.compare('21.4R3-S10', '21.4R3-S9'), 1);
    assert.equal(JV.compare('12.3R12', '12.3R3'), 1);
    const shuffled = ordered.slice().reverse();
    assert.deepEqual(JV.sortVersions(shuffled), ordered);
});

test('a build left out compares equal (target precision); compareStrict gives a total order', () => {
    assert.equal(JV.compare('23.4R2-S3.5', '23.4R2-S3'), 0);
    assert.equal(JV.compare('23.4R2-S3', '23.4R2-S3.9'), 0);
    assert.equal(JV.compare('23.4R2-S4', '23.4R2-S3.9'), 1, 'a higher service release beats any build');
    assert.equal(JV.compare('23.4R2', '23.4R2-S1'), -1, 'no service release is S0');
    assert.equal(JV.compareStrict('23.4R2-S3', '23.4R2-S3.5'), -1);
    assert.equal(JV.compareStrict('23.4R2-S3.5', '23.4R2-S3'), 1);
    assert.equal(JV.compareStrict('23.4R2-S3', '23.4R2-S3'), 0);
});

test('release types: B before R, X trains and others only against themselves', () => {
    assert.equal(JV.compare('18.1B1', '18.1R1'), -1);
    assert.equal(JV.compare('18.1R1', '18.1B3'), 1);
    assert.equal(JV.compare('15.1X53-D59.4', '15.1R7.9'), null, 'X train is a separate branch');
    assert.equal(JV.compare('15.1X53-D59.4', '15.1X53-D60.4'), -1);
    assert.equal(JV.compare('14.1X53-D52', '15.1X53-D59'), -1, 'a different major still orders');
    assert.equal(JV.compare('15.1X53-D59', '21.4R3'), -1, 'and so does any other major.minor');
    assert.equal(JV.compare('21.4I20210101', '21.4R1'), null);
    assert.equal(JV.compare('21.4R3-S5.4-EVO', '21.4R3-S5.4'), 0, 'EVO compares on its numbers');
    // Unparseable strings sort after real ones.
    assert.deepEqual(JV.sortVersions(['garbage', '22.4R3.25', 'Unknown', '21.4R3']), ['21.4R3', '22.4R3.25', 'Unknown', 'garbage']);
});

// ---------------------------------------------------------------------------------------------------
// Model patterns

test('model patterns are case-insensitive globs and the most specific match wins', () => {
    assert.ok(JV.matchesPattern('ex2300-*', 'ex2300-48p'));
    assert.ok(JV.matchesPattern('EX2300-*', 'ex2300-c-12p'));
    assert.ok(JV.matchesPattern('ex2300-*', 'EX2300-24T'));
    assert.ok(!JV.matchesPattern('ex2300-*', 'ex2300'));
    assert.ok(JV.matchesPattern('ex3400-??p', 'ex3400-48p'));
    assert.ok(!JV.matchesPattern('ex3400-??p', 'ex3400-48t'));
    assert.ok(JV.matchesPattern('ex4300-48p', 'ex4300-48p'));
    assert.ok(!JV.matchesPattern('ex4300-48p', 'ex4300-48mp'));
    assert.ok(!JV.matchesPattern('ex4.00', 'ex4300'), 'a dot is literal, not a regex wildcard');
    assert.ok(!JV.matchesPattern('ex2300-*', null));
    const targets = [{ pattern: 'ex*', target: '21.4R3' }, { pattern: 'ex4300-*', target: '22.4R3' }, { pattern: 'ex4300-48p', target: '23.4R2' }];
    assert.equal(JV.targetFor(targets, 'ex4300-48p').target, '23.4R2');
    assert.equal(JV.targetFor(targets, 'ex4300-24t').target, '22.4R3');
    assert.equal(JV.targetFor(targets, 'ex2300-24t').target, '21.4R3');
    assert.equal(JV.targetFor(targets, 'qfx5120-48y'), null);
});

test('pattern validation names what is wrong', () => {
    assert.equal(JV.validatePattern('ex2300-*'), null);
    assert.match(JV.validatePattern(''), /empty/);
    assert.match(JV.validatePattern('ex 2300'), /may only contain/);
    assert.match(JV.validatePattern('ex2300/*'), /may only contain/);
    assert.match(JV.validatePattern('ex(2300)'), /may only contain/);
    assert.match(JV.validatePattern('x'.repeat(65)), /64/);
});

// ---------------------------------------------------------------------------------------------------
// Baseline checks

const dev = (lines, extra = {}) => ({ DeviceIP: '10.9.9.9', Hostname: 'sw-test', SectionsCaptured: CAPTURE_SECTIONS.slice(),
    Configuration: Array.isArray(lines) ? lines.join('\n') : lines, Interfaces: [], ...extra });
const run = (id, lines, params, extra) => {
    const check = C.CHECKS_BY_ID.get(id);
    const p = Object.assign({}, C.defaultBaseline().checks[id], params || {});
    return C.runCheck(check, dev(lines, extra), p);
};

test('root authentication: a hash or key passes, its absence fails, and the hash is never shown', () => {
    const pass = run('root-authentication', ['set system root-authentication encrypted-password "$6$salt$hashhashhash"']);
    assert.equal(pass.status, 'pass');
    assert.deepEqual(pass.found, ['set system root-authentication encrypted-password "<REDACTED>"']);
    assert.equal(run('root-authentication', ['set system root-authentication ssh-ed25519 "ssh-ed25519 AAAAC3 admin@host"']).status, 'pass');
    const fail = run('root-authentication', ['set system host-name sw1']);
    assert.equal(fail.status, 'fail');
    assert.match(fail.problem, /root authentication/);
    assert.equal(fail.found, undefined, 'no line is invented as evidence');
});

test('insecure services: telnet, ftp and plain HTTP fail; ssh, https and a deactivated telnet pass', () => {
    const fail = run('insecure-services', ['set system services ssh protocol-version v2', 'set system services telnet', 'set system services web-management http interface vme.0']);
    assert.equal(fail.status, 'fail');
    assert.match(fail.problem, /Telnet/);
    assert.match(fail.problem, /HTTP/);
    assert.deepEqual(fail.found, ['set system services telnet', 'set system services web-management http interface vme.0']);
    assert.equal(run('insecure-services', ['set system services ssh', 'set system services web-management https system-generated-certificate', 'set system services netconf ssh']).status, 'pass');
    assert.equal(run('insecure-services', ['set system services ssh', 'set system services telnet', 'deactivate system services telnet']).status, 'pass');
    assert.equal(run('insecure-services', ['set system services ftp']).status, 'fail');
    assert.equal(run('insecure-services', ['set system services ftp'], { services: ['telnet'] }).status, 'pass', 'the forbidden list is a setting');
});

test('SNMP community: "public" fails, a private name passes, redacted names cannot be judged, and none shows', () => {
    const fail = run('snmp-community', ['set snmp community public authorization read-only', 'set snmp community public clients 10.0.0.0/8']);
    assert.equal(fail.status, 'fail');
    assert.match(fail.problem, /public/);
    for (const line of fail.found) assert.doesNotMatch(line, /community public/, 'the community value is redacted in evidence');
    assert.equal(run('snmp-community', ['set snmp community "PUBLIC" authorization read-only']).status, 'fail', 'case-insensitive, quoted');
    assert.equal(run('snmp-community', ['set snmp community n0c-r3ad authorization read-only']).status, 'pass');
    assert.equal(run('snmp-community', ['set snmp location "lab"']).status, 'pass', 'no community at all is not a default community');
    assert.equal(run('snmp-community', ['set snmp community "$9$REDACTED" authorization read-only']).status, 'unknown');
    assert.equal(run('snmp-community', ['set snmp community "<REDACTED>" authorization read-only', 'set snmp community public']).status, 'fail',
        'a visible default name still fails beside a redacted one');
});

test('NTP: any server passes; expected servers must all be there; ntp pool is accepted', () => {
    assert.equal(run('ntp-servers', ['set system ntp server 10.1.0.30']).status, 'pass');
    assert.equal(run('ntp-servers', ['set system ntp server 10.1.0.30 prefer', 'set system ntp server 10.1.0.31 version 4']).status, 'pass');
    assert.equal(run('ntp-servers', ['set system ntp pool pool.example.net']).status, 'pass');
    const none = run('ntp-servers', ['set system host-name sw1']);
    assert.equal(none.status, 'fail');
    assert.match(none.problem, /no NTP server/);
    const missing = run('ntp-servers', ['set system ntp server 10.1.0.30'], { servers: ['10.1.0.30', '10.1.0.31'] });
    assert.equal(missing.status, 'fail');
    assert.match(missing.problem, /10\.1\.0\.31/);
    assert.deepEqual(missing.found, ['set system ntp server 10.1.0.30']);
    assert.equal(run('ntp-servers', ['set system ntp server NTP1.example.net'], { servers: ['ntp1.example.net'] }).status, 'pass');
    assert.equal(run('ntp-servers', ['set system ntp server 10.1.0.30', 'deactivate system ntp']).status, 'fail', 'a deactivated stanza is off');
    // An NTP key is a secret.
    const keyed = run('ntp-servers', ['set system ntp authentication-key 1 type md5 value "$9$abcdef"', 'set system ntp server 10.1.0.30 key 1']);
    assert.equal(keyed.status, 'pass');
});

test('syslog: a remote host passes, a local file alone fails, expected hosts are checked', () => {
    assert.equal(run('syslog-host', ['set system syslog host 10.1.0.5 any notice']).status, 'pass');
    assert.equal(run('syslog-host', ['set system syslog file messages any notice']).status, 'fail');
    const miss = run('syslog-host', ['set system syslog host 10.1.0.5 any notice'], { hosts: ['10.1.0.6'] });
    assert.equal(miss.status, 'fail');
    assert.match(miss.problem, /10\.1\.0\.6/);
});

test('LLDP: interface all passes, global disable fails, absence fails', () => {
    assert.equal(run('lldp', ['set protocols lldp interface all']).status, 'pass');
    assert.equal(run('lldp', ['set protocols lldp interface all', 'set protocols lldp disable']).status, 'fail');
    assert.equal(run('lldp', ['set protocols rstp']).status, 'fail');
    assert.equal(run('lldp', ['set protocols lldp interface ge-0/0/0 disable']).status, 'fail', 'only a disabled port is not LLDP enabled');
});

const ELS_PORTS = [
    'set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access',
    'set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members STAFF',
    'set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members STAFF',
    'set interfaces xe-0/1/0 unit 0 family ethernet-switching interface-mode trunk',
    'set interfaces xe-0/1/0 unit 0 family ethernet-switching vlan members all',
    'set vlans STAFF vlan-id 20',
];
const NON_ELS_PORTS = [
    'set interfaces ge-0/0/1 unit 0 family ethernet-switching port-mode access',
    'set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members STAFF',
    'set interfaces ge-0/0/2 unit 0 family ethernet-switching',
    'set interfaces xe-0/1/0 unit 0 family ethernet-switching port-mode trunk',
    'set vlans STAFF vlan-id 20',
    'set vlans STAFF interface ge-0/0/2.0',
];

test('access ports are found in ELS and non-ELS syntax, with trunks and disabled ports left out', () => {
    const names = (lines) => C.accessObjects(C.parseConfig(lines.join('\n'))).map(o => o.name).sort();
    assert.deepEqual(names(ELS_PORTS), ['ge-0/0/1', 'ge-0/0/2']);
    assert.deepEqual(names(NON_ELS_PORTS), ['ge-0/0/1', 'ge-0/0/2']);
    assert.deepEqual(names([...ELS_PORTS, 'set interfaces ge-0/0/2 disable']), ['ge-0/0/1']);
    const range = C.accessObjects(C.parseConfig([
        'set interfaces interface-range USERS member-range ge-0/0/0 to ge-0/0/23',
        'set interfaces interface-range USERS unit 0 family ethernet-switching interface-mode access',
    ].join('\n')));
    assert.deepEqual(range.map(o => [o.name, o.range]), [['USERS', true]]);
});

test('BPDU protection: ELS layer2-control, non-ELS ethernet-switching-options, bpdu-block-on-edge, ranges', () => {
    assert.equal(run('bpdu-protection', [...ELS_PORTS, 'set protocols layer2-control bpdu-block interface ge-0/0/1',
        'set protocols layer2-control bpdu-block interface ge-0/0/2']).status, 'pass');
    const partial = run('bpdu-protection', [...ELS_PORTS, 'set protocols layer2-control bpdu-block interface ge-0/0/1']);
    assert.equal(partial.status, 'fail');
    assert.deepEqual(partial.ports, ['ge-0/0/2']);
    assert.match(partial.problem, /1 of 2 access ports/);
    assert.equal(run('bpdu-protection', [...NON_ELS_PORTS, 'set ethernet-switching-options bpdu-block interface all']).status, 'pass');
    assert.equal(run('bpdu-protection', [...NON_ELS_PORTS, 'set ethernet-switching-options bpdu-block interface ge-0/0/1.0',
        'set ethernet-switching-options bpdu-block interface ge-0/0/2.0']).status, 'pass', 'a unit suffix is tolerated');
    assert.equal(run('bpdu-protection', [...NON_ELS_PORTS, 'set ethernet-switching-options bpdu-block interface ge-0/0/1',
        'set ethernet-switching-options bpdu-block interface ge-0/0/2 disable']).status, 'fail', 'a disabled block is no block');
    assert.equal(run('bpdu-protection', [...ELS_PORTS, 'set protocols rstp interface ge-0/0/1 edge', 'set protocols rstp bpdu-block-on-edge']).status, 'pass');
    assert.equal(run('bpdu-protection', [...ELS_PORTS, 'set protocols layer2-control bpdu-block interface ge-0/0/1']).status, 'fail');
    assert.equal(run('bpdu-protection', [...ELS_PORTS]).status, 'fail');
    // A range is protected by naming the range.
    const ranged = ['set interfaces interface-range USERS member ge-0/0/1', 'set interfaces interface-range USERS member ge-0/0/2',
        'set interfaces interface-range USERS unit 0 family ethernet-switching interface-mode access',
        'set interfaces ge-0/0/1 unit 0 family ethernet-switching'];
    assert.equal(run('bpdu-protection', [...ranged, 'set protocols layer2-control bpdu-block interface USERS']).status, 'pass',
        'an explicit member is covered through its range');
    // Only trunks: nothing to protect.
    assert.equal(run('bpdu-protection', ['set interfaces xe-0/1/0 unit 0 family ethernet-switching interface-mode trunk']).status, 'na');
});

test('BPDU protection: a setting inherited through an applied group counts; an unapplied group does not', () => {
    const grouped = [...ELS_PORTS, 'set groups ACCESS protocols layer2-control bpdu-block interface all', 'set apply-groups ACCESS'];
    const r = run('bpdu-protection', grouped);
    assert.equal(r.status, 'pass');
    assert.deepEqual(r.found, ['set groups ACCESS protocols layer2-control bpdu-block interface all'], 'the group line itself is quoted');
    assert.equal(run('bpdu-protection', [...ELS_PORTS, 'set groups ACCESS protocols layer2-control bpdu-block interface all']).status, 'fail');
    assert.equal(run('bpdu-protection', [...ELS_PORTS, 'set groups A protocols layer2-control bpdu-block interface all', 'set apply-groups [ B A ]']).status, 'pass');
});

test('storm control: ELS profile bound per port or per range, non-ELS interface all', () => {
    const profile = 'set forwarding-options storm-control-profiles default all';
    assert.equal(run('storm-control', [...ELS_PORTS, profile,
        'set interfaces ge-0/0/1 unit 0 family ethernet-switching storm-control default',
        'set interfaces ge-0/0/2 unit 0 family ethernet-switching storm-control default']).status, 'pass');
    const one = run('storm-control', [...ELS_PORTS, profile, 'set interfaces ge-0/0/1 unit 0 family ethernet-switching storm-control default']);
    assert.equal(one.status, 'fail');
    assert.deepEqual(one.ports, ['ge-0/0/2']);
    assert.ok(one.found.includes(profile));
    assert.equal(run('storm-control', [...ELS_PORTS]).status, 'fail');
    assert.equal(run('storm-control', [...NON_ELS_PORTS, 'set ethernet-switching-options storm-control interface all']).status, 'pass');
    assert.equal(run('storm-control', [...NON_ELS_PORTS, 'set ethernet-switching-options storm-control interface ge-0/0/1 level 50']).status, 'fail');
    const ranged = ['set interfaces interface-range USERS member ge-0/0/1', 'set interfaces interface-range USERS unit 0 family ethernet-switching storm-control default',
        'set interfaces ge-0/0/1 unit 0 family ethernet-switching', profile];
    assert.equal(run('storm-control', ranged).status, 'pass');
    assert.equal(run('storm-control', ['set system host-name sw1']).status, 'na');
});

test('DHCP security: hint-gated by default, ELS and non-ELS, ARP inspection when the switch uses it', () => {
    // No snooping anywhere and no VLANs named: nothing expected.
    assert.equal(run('dhcp-security', [...ELS_PORTS]).status, 'na');
    // Snooping on one user VLAN but not the other.
    const els = [...ELS_PORTS, 'set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members 30', 'set vlans GUEST vlan-id 30',
        'set vlans STAFF forwarding-options dhcp-security'];
    const r = run('dhcp-security', els);
    assert.equal(r.status, 'fail');
    assert.match(r.problem, /GUEST/);
    assert.doesNotMatch(r.problem, /STAFF/);
    assert.equal(run('dhcp-security', [...els, 'set vlans GUEST forwarding-options dhcp-security group TRUST overrides trusted']).status, 'pass');
    // ARP inspection becomes required once the switch uses it on any VLAN.
    const arp = run('dhcp-security', [...els, 'set vlans GUEST forwarding-options dhcp-security arp-inspection']);
    assert.equal(arp.status, 'fail');
    assert.match(arp.problem, /ARP inspection on VLAN STAFF/);
    // Non-ELS secure-access-port.
    assert.equal(run('dhcp-security', [...NON_ELS_PORTS, 'set ethernet-switching-options secure-access-port vlan STAFF examine-dhcp']).status, 'pass');
    assert.equal(run('dhcp-security', [...NON_ELS_PORTS, 'set ethernet-switching-options secure-access-port vlan all examine-dhcp']).status, 'pass');
    // Named user VLANs make the check apply without a hint, by name or ID glob.
    assert.equal(run('dhcp-security', [...ELS_PORTS], { userVlans: ['STAFF'] }).status, 'fail');
    assert.equal(run('dhcp-security', [...ELS_PORTS], { userVlans: ['2?'] }).status, 'fail');
    assert.equal(run('dhcp-security', [...ELS_PORTS], { userVlans: ['NOPE*'] }).status, 'na');
});

test('unused ports: off by default, reads link state, a disabled or bundled port is fine', () => {
    assert.equal(C.defaultBaseline().checks['unused-ports-disabled'].enabled, false);
    const rows = [
        { Port: 'ge-0/0/1', Admin: 'up', Link: 'up' }, { Port: 'ge-0/0/2', Admin: 'up', Link: 'down' },
        { Port: 'ge-0/0/3', Admin: 'down', Link: 'down' }, { Port: 'ge-0/0/4', Admin: 'up', Link: 'down' },
        { Port: 'xe-0/1/0', Admin: 'up', Link: 'down', Bundle: 'ae0' }, { Port: 'ge-0/0/1.0', Admin: 'up', Link: 'down' },
    ];
    const r = run('unused-ports-disabled', ['set interfaces ge-0/0/4 disable'], {}, { Interfaces: rows });
    assert.equal(r.status, 'fail');
    assert.deepEqual(r.ports, ['ge-0/0/2']);
    assert.equal(run('unused-ports-disabled', ['set system host-name x'], {}, { Interfaces: rows.slice(0, 1) }).status, 'pass');
    assert.equal(run('unused-ports-disabled', ['x'], {}, { Interfaces: rows, SectionsCaptured: ['CONFIG'] }).status, 'unknown');
});

test('no configuration captured is its own state, and no check ever quotes a secret', () => {
    for (const check of C.CHECKS) {
        assert.equal(C.runCheck(check, dev('Unknown'), C.defaultBaseline().checks[check.id]).status, 'noconfig');
        assert.equal(C.runCheck(check, dev(''), C.defaultBaseline().checks[check.id]).status, 'noconfig');
    }
    const secrets = ['set system root-authentication encrypted-password "$6$abc$SECRETHASH"', 'set system radius-server 10.1.0.20 secret "$9$SECRETNINE"',
        'set snmp community s3cretcomm authorization read-only', 'set system login user a authentication encrypted-password "$1$x$SECRETMD5"',
        'set system tacplus-server 10.1.0.21 secret plainsecret', 'set system ntp authentication-key 2 type sha1 value plainkey',
        'set system services telnet', 'set protocols lldp interface all', 'set system syslog host 10.1.0.5 any any', 'set system ntp server 10.1.0.30'];
    const results = C.runBaseline(dev(secrets), C.defaultBaseline());
    const text = JSON.stringify(results);
    for (const secret of ['SECRETHASH', 'SECRETNINE', 's3cretcomm', 'SECRETMD5', 'plainsecret', 'plainkey']) assert.ok(!text.includes(secret), secret);
});

test('redactLine mirrors the PowerShell redactor', () => {
    assert.equal(C.redactLine('set snmp community public authorization read-only'), 'set snmp community "<REDACTED>" authorization read-only');
    assert.equal(C.redactLine('set protocols ospf area 0 interface ge-0/0/0 authentication md5 1 key "$9$abc"'),
        'set protocols ospf area 0 interface ge-0/0/0 authentication md5 1 key "<REDACTED>"');
    assert.equal(C.redactLine('set security ike policy P pre-shared-key ascii-text "$9$x"'), 'set security ike policy P pre-shared-key ascii-text "<REDACTED>"');
    assert.equal(C.redactLine('set system ntp authentication-key 1 type md5 value secretvalue'), 'set system ntp authentication-key 1 type md5 value "<REDACTED>"');
    assert.equal(C.redactLine('set system host-name sw1'), 'set system host-name sw1');
    assert.equal(C.redactLine('set foo bar $9$abcd'), 'set foo bar <REDACTED>');
});

// ---------------------------------------------------------------------------------------------------
// Settings: normalisation and validation

test('a config without compliance settings loads as no targets and the default, quiet baseline', () => {
    const s = C.normalizeSettings({ cpuWarnPct: 70, allowedScopes: ['10.'] });
    assert.deepEqual(s.firmwareTargets, []);
    assert.deepEqual(s.configBaseline, C.defaultBaseline());
    const enabled = C.enabledChecks(s.configBaseline).map(c => c.id);
    assert.ok(!enabled.includes('unused-ports-disabled'));
    assert.ok(enabled.includes('ntp-servers') && enabled.includes('root-authentication'));
    // Every check is info except the three security ones.
    for (const c of C.CHECKS) assert.ok(['info', 'warning'].includes(c.severity), c.id);
});

test('stored settings are read leniently: bad rows dropped, unknown checks ignored, missing params defaulted', () => {
    const s = C.normalizeSettings({
        firmwareTargets: [{ pattern: 'EX2300-*', target: '23.4R2-S3', minimum: '22.4R3' }, { pattern: 'bad pattern', target: '23.4R2' },
            { pattern: 'ex3400-*', target: 'nope' }, null, 'x', { pattern: 'ex4300-*', target: '22.4R3.25', minimum: 'junk' }],
        configBaseline: { checks: { 'ntp-servers': { enabled: false, servers: '10.1.0.30\n10.1.0.31' }, 'made-up': { enabled: true },
            'insecure-services': { services: ['TELNET', 'gopher'] }, lldp: { enabled: 'yes' } } },
    });
    assert.deepEqual(s.firmwareTargets, [{ pattern: 'ex2300-*', target: '23.4R2-S3', minimum: '22.4R3' }, { pattern: 'ex4300-*', target: '22.4R3.25', minimum: null }]);
    assert.equal(s.configBaseline.checks['ntp-servers'].enabled, false);
    assert.deepEqual(s.configBaseline.checks['ntp-servers'].servers, ['10.1.0.30', '10.1.0.31']);
    assert.ok(!('made-up' in s.configBaseline.checks));
    assert.deepEqual(s.configBaseline.checks['insecure-services'].services, ['telnet']);
    assert.equal(s.configBaseline.checks.lldp.enabled, true, 'a non-boolean keeps the default');
    assert.equal(C.normalizeSettings({ firmwareTargets: 'oops', configBaseline: [] }).firmwareTargets.length, 0);
});

test('saving validates every row and names the row and field', () => {
    const ok = C.validateFirmwareTargets([{ pattern: 'EX2300-*', target: '23.4R2-S3', minimum: '' }, { pattern: '', target: '', minimum: '' },
        { pattern: 'ex4300-48p', target: '22.4R3.25', minimum: '21.4R3-S5.4' }]);
    assert.deepEqual(ok.errors, []);
    assert.deepEqual(ok.value, [{ pattern: 'ex2300-*', target: '23.4R2-S3', minimum: null }, { pattern: 'ex4300-48p', target: '22.4R3.25', minimum: '21.4R3-S5.4' }]);
    const bad = C.validateFirmwareTargets([
        { pattern: 'ex 2300', target: '23.4R2' }, { pattern: 'ex3400-*', target: '23.4' }, { pattern: 'ex4300-*', target: '22.4R3', minimum: '23.4R1' },
        { pattern: 'ex4600-*', target: '' }, { pattern: 'ex2300-*', target: '23.4R2' }, { pattern: 'ex2300-*', target: '23.4R2' },
        { pattern: 'qfx*', target: '15.1X53-D59', minimum: '15.1R7' }, { pattern: 'ex9*', target: '21.4R3', minimum: 'x' },
    ]);
    assert.equal(bad.value, null);
    const text = bad.errors.join('\n');
    assert.match(text, /row 1: model pattern "ex 2300"/);
    assert.match(text, /row 2: target version "23\.4" is not a Junos version/);
    assert.match(text, /row 3: minimum 23\.4R1 is newer than the target 22\.4R3/);
    assert.match(text, /row 4: target version is empty/);
    assert.match(text, /row 6: model pattern "ex2300-\*" repeats row 5/);
    assert.match(text, /row 7: .*different release trains/);
    assert.match(text, /row 8: minimum version "x"/);
});

test('baseline parameters are validated: hosts, services, VLAN patterns', () => {
    const ok = C.validateBaseline({ checks: { 'ntp-servers': { enabled: true, servers: '10.1.0.30\nntp.example.net\n2001:db8::1' },
        'syslog-host': { enabled: false, hosts: '' }, 'insecure-services': { enabled: true, services: 'telnet\nHTTP' } } });
    assert.deepEqual(ok.errors, []);
    assert.deepEqual(ok.value.checks['ntp-servers'].servers, ['10.1.0.30', 'ntp.example.net', '2001:db8::1']);
    assert.deepEqual(ok.value.checks['insecure-services'].services, ['telnet', 'http']);
    assert.equal(ok.value.checks['syslog-host'].enabled, false);
    assert.equal(ok.value.checks.lldp.enabled, true, 'an absent check keeps its default');
    const bad = C.validateBaseline({ checks: { 'ntp-servers': { servers: '10.1.0.300\n10.1.1' }, 'syslog-host': { hosts: 'bad host' },
        'insecure-services': { services: 'gopher' }, 'dhcp-security': { userVlans: 'STAFF VLAN' }, 'snmp-community': { forbidden: 'a b' } } });
    const text = bad.errors.join('\n');
    assert.equal(bad.value, null);
    assert.match(text, /NTP servers configured - Expected NTP servers: "10\.1\.0\.300"/);
    assert.match(text, /"10\.1\.1" is not an IP address/);
    assert.match(text, /"bad host"/);
    assert.match(text, /"gopher" is not one of/);
    assert.match(text, /"STAFF VLAN" is not a VLAN/);
    assert.match(text, /"a b" contains a space/);
});

// ---------------------------------------------------------------------------------------------------
// Firmware status and table

const vcNode = (ip, host, model, version, members = 1, extra = {}) => {
    const node = microNode(ip, host, { members, model });
    node.JunosVersion = version;
    Object.assign(node, extra);
    return node;
};
const TARGETS = [{ pattern: 'ex2300-*', target: '23.4R2-S3', minimum: '22.4R3' }, { pattern: 'ex4300-48p', target: '22.4R3-S2', minimum: null }];

test('every firmware status, from the device model and version', () => {
    const status = (model, version, targets = TARGETS) => C.firmwareStatusOf(vcNode('10.0.0.1', 'a', model, version), targets).status;
    assert.equal(status('EX2300-48P', '23.4R2-S3.5'), 'on-target');
    assert.equal(status('ex2300-48p', '24.2R1.17'), 'newer');
    assert.equal(status('ex2300-48p', '23.2R2-S1.5'), 'older');
    assert.equal(status('ex2300-48p', '22.4R3'), 'older', 'the minimum itself is not below it');
    assert.equal(status('ex2300-48p', '21.4R3-S5.4'), 'below-minimum');
    assert.equal(status('ex4300-48p', '21.4R3-S5.4'), 'older', 'no minimum, never below it');
    assert.equal(status('ex4300-48p', '15.1X53-D59.4'), 'older', 'a different major.minor still orders');
    assert.equal(status('ex4600-40f', '15.1X53-D59.4', [{ pattern: 'ex4600-*', target: '15.1R7.9', minimum: null }]), 'not-comparable');
    assert.equal(status('ex2300-48p', 'Unknown'), 'unknown-version');
    assert.equal(status('ex3400-48p', '21.4R3'), 'no-target');
    assert.equal(status('ex2300-48p', '21.4R3', []), 'no-target');
    assert.equal(C.statusLabel('older', { minimum: '22.4R3' }), 'Older (above minimum)');
    assert.equal(C.statusLabel('older', { minimum: null }), 'Older than target');
});

test('a VC is mixed only when members report different versions; today they report none', () => {
    const vc = vcNode('10.0.0.2', 'vc', 'ex4300-48p', '22.4R3.25', 3);
    assert.deepEqual([C.memberVersions(vc).applies, C.memberVersions(vc).known, C.memberVersions(vc).mixed], [true, false, false]);
    vc.StackMembers[0].JunosVersion = '22.4R3.25';
    vc.StackMembers[1].JunosVersion = '22.4R3.25';
    vc.StackMembers[2].JunosVersion = '21.4R3-S5.4';
    const m = C.memberVersions(vc);
    assert.equal(m.mixed, true);
    assert.deepEqual(m.versions, ['22.4R3.25', '21.4R3-S5.4']);
    vc.StackMembers[2].Status = 'NotPrsnt';
    assert.equal(C.memberVersions(vc).mixed, false, 'an absent member is not running anything');
    assert.equal(C.memberVersions(vcNode('10.0.0.3', 's', 'ex2300-24t', '23.4R2-S3')).applies, false);
});

test('the firmware table groups by model, counts versions and sorts by any column', () => {
    const fleet = [
        vcNode('10.0.0.1', 'a1', 'ex2300-48p', '23.4R2-S3.5'), vcNode('10.0.0.2', 'a2', 'ex2300-48p', '21.4R3-S5.4'),
        vcNode('10.0.0.3', 'a3', 'ex2300-24t', '23.4R2-S3.5'), vcNode('10.0.0.4', 'b1', 'ex4300-48p', '22.4R3-S2.11'),
        vcNode('10.0.0.5', 'c1', 'ex3400-48p', '21.4R3'), vcNode('10.0.0.6', 'dead', 'ex3400-48p', '21.4R3', 1, { ScanStatus: 'Timeout' }),
    ];
    const model = C.firmwareModel(fleet, TARGETS);
    assert.equal(model.devices.length, 5, 'an unreachable switch is left out');
    const p48 = model.rows.find(r => r.model === 'ex2300-48p');
    assert.deepEqual(p48.versions, [{ version: '21.4R3-S5.4', count: 1 }, { version: '23.4R2-S3.5', count: 1 }]);
    assert.deepEqual(p48.statusCounts, { 'on-target': 1, 'below-minimum': 1 });
    assert.equal(p48.worstStatus, 'below-minimum');
    assert.equal(p48.devices[0].hostname, 'a2', 'worst switch first');
    assert.deepEqual(C.sortFirmwareRows(model.rows, 'model').map(r => r.model), ['ex2300-24t', 'ex2300-48p', 'ex3400-48p', 'ex4300-48p']);
    assert.deepEqual(C.sortFirmwareRows(model.rows, 'model', true).map(r => r.model), ['ex4300-48p', 'ex3400-48p', 'ex2300-48p', 'ex2300-24t']);
    assert.equal(C.sortFirmwareRows(model.rows, 'status')[0].model, 'ex2300-48p');
    assert.equal(C.sortFirmwareRows(model.rows, 'devices')[0].model, 'ex2300-48p');
    assert.equal(C.sortFirmwareRows(model.rows, 'target').at(-1).model, 'ex3400-48p', 'no target sorts last');
    // CSV: one row per switch, statuses in words, formula characters neutralised.
    const csv = C.firmwareCsvRows(model);
    assert.equal(csv.length, 6);
    assert.deepEqual(csv[0].slice(0, 4), ['Device IP', 'Hostname', 'Model', 'Junos version']);
    assert.ok(csv.some(r => r[7] === 'Below minimum'));
    assert.equal(C.csvField('=cmd()'), "'=cmd()");
    assert.equal(C.csvField('a,b'), '"a,b"');
});

test('the baseline matrix counts per check and its CSV holds every switch', () => {
    const fleet = [
        dev(['set system ntp server 10.1.0.30', 'set system syslog host 10.1.0.5 any any', 'set protocols lldp interface all',
            'set system root-authentication encrypted-password "$6$x"'], { DeviceIP: '10.0.0.1', Hostname: 'good' }),
        dev(['set system host-name bad', 'set system services telnet'], { DeviceIP: '10.0.0.2', Hostname: 'bad' }),
        dev('Unknown', { DeviceIP: '10.0.0.3', Hostname: 'blind' }),
    ];
    const m = C.baselineModel(fleet, C.defaultBaseline());
    assert.equal(m.rows[0].hostname, 'bad', 'most failures first');
    assert.equal(m.totals['ntp-servers'].pass, 1);
    assert.equal(m.totals['ntp-servers'].fail, 1);
    assert.equal(m.totals['ntp-servers'].noconfig, 1);
    assert.equal(m.rows.find(r => r.hostname === 'good').failCount, 0);
    const csv = C.baselineCsvRows(m);
    assert.equal(csv.length, 4);
    assert.ok(csv[0].includes('NTP servers configured'));
    assert.ok(csv.find(r => r[1] === 'bad').some(c => /^Fail: has clear-text management enabled: Telnet$/.test(c)));
    assert.ok(csv.find(r => r[1] === 'blind').includes('No config captured'));
    const off = C.normalizeBaseline({ checks: { lldp: { enabled: false } } });
    assert.ok(!C.baselineModel(fleet, off).checks.some(c => c.id === 'lldp'), 'a switched-off check leaves the matrix');
});

// ---------------------------------------------------------------------------------------------------
// The rules in the engine

const snap = (devices) => ({ Topology: devices, ScanTimestamp: SCAN_TIMESTAMP });
const COMPLIANCE_IDS = Rules.RULES.filter(r => r.category).map(r => r.id);
const recordOf = (result, id, ip) => result.records.find(r => r.ruleId === id && (!ip || r.deviceIp === ip));

test('the compliance rules are opt-in: without a compliance option they have no subject anywhere', () => {
    const node = vcNode('10.30.9.10', 'sw.example.net', 'ex2300-48p', '21.4R3-S5.4');
    const result = evaluate(snap([node]), { rules: COMPLIANCE_IDS });
    assert.deepEqual(result.records, []);
    assert.deepEqual(result.findings, []);
    assert.ok(COMPLIANCE_IDS.includes('firmware-below-minimum') && COMPLIANCE_IDS.includes('firmware-not-target')
        && COMPLIANCE_IDS.includes('vc-mixed-firmware'));
    assert.equal(COMPLIANCE_IDS.filter(id => id.startsWith('baseline-')).length, C.CHECKS.length);
});

test('firmware rules: below minimum is a warning, not-target is info, no target is no subject', () => {
    const fleet = [
        vcNode('10.30.9.10', 'low.example.net', 'ex2300-48p', '21.4R3-S5.4'),
        vcNode('10.30.9.11', 'old.example.net', 'ex2300-48p', '23.2R2-S1.5'),
        vcNode('10.30.9.12', 'ok.example.net', 'ex2300-48p', '23.4R2-S3.5'),
        vcNode('10.30.9.13', 'other.example.net', 'ex3400-48p', '21.4R3-S5.4'),
    ];
    const compliance = { firmwareTargets: TARGETS, configBaseline: { checks: {} } };
    const result = evaluate(snap(fleet), { rules: ['firmware-below-minimum', 'firmware-not-target'], compliance });
    const below = result.findings.filter(f => f.ruleId === 'firmware-below-minimum');
    assert.deepEqual(below.map(f => [f.deviceIp, f.severity, f.category, f.layer]), [['10.30.9.10', 'warning', 'firmware', 'Firmware']]);
    assert.equal(below[0].evidence.minimum, '22.4R3');
    const not = result.findings.filter(f => f.ruleId === 'firmware-not-target');
    assert.deepEqual(not.map(f => [f.deviceIp, f.severity]), [['10.30.9.11', 'info']], 'below-minimum is not reported twice');
    assert.equal(recordOf(result, 'firmware-not-target', '10.30.9.12').outcome, OUTCOME.PASSED);
    assert.equal(recordOf(result, 'firmware-not-target', '10.30.9.13'), undefined, 'no target, no subject');
    assert.equal(result.stats['firmware-not-target'].skipped, 1);
});

test('firmware rules: a version that was not captured is NOT_EVALUATED, by section or by field', () => {
    const compliance = { firmwareTargets: TARGETS };
    const unknown = vcNode('10.30.9.10', 'u.example.net', 'ex2300-48p', 'Unknown');
    assert.equal(recordOf(evaluate(snap([unknown]), { rules: ['firmware-not-target'], compliance }), 'firmware-not-target').missing, 'Device.JunosVersion');
    const cut = vcNode('10.30.9.10', 'u.example.net', 'ex2300-48p', '21.4R3', 1, { SectionsCaptured: CAPTURE_SECTIONS.filter(s => s !== 'VERSION') });
    const rec = recordOf(evaluate(snap([cut]), { rules: ['firmware-below-minimum'], compliance }), 'firmware-below-minimum');
    assert.equal(rec.outcome, OUTCOME.NOT_EVALUATED);
    assert.equal(rec.missing, 'section:VERSION');
});

test('vc-mixed-firmware: NOT_EVALUATED without member versions, FIRED when they differ, skipped standalone', () => {
    const compliance = {};
    const vc = vcNode('10.30.9.20', 'vc.example.net', 'ex4300-48p', '22.4R3.25', 2);
    const solo = vcNode('10.30.9.21', 'solo.example.net', 'ex4300-48p', '22.4R3.25');
    let result = evaluate(snap([vc, solo]), { rules: ['vc-mixed-firmware'], compliance });
    assert.equal(result.records.length, 1);
    assert.equal(result.records[0].outcome, OUTCOME.NOT_EVALUATED);
    assert.equal(result.records[0].missing, 'Device.StackMembers[].JunosVersion');
    assert.match(FindingText.missingReason('Device.StackMembers[].JunosVersion'), /members' own Junos versions/);
    vc.StackMembers[0].JunosVersion = '22.4R3.25';
    vc.StackMembers[1].JunosVersion = '21.4R3-S5.4';
    result = evaluate(snap([vc, solo]), { rules: ['vc-mixed-firmware'], compliance });
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].severity, 'warning');
    assert.deepEqual(result.findings[0].evidence.versions, ['22.4R3.25', '21.4R3-S5.4']);
    vc.StackMembers[1].JunosVersion = '22.4R3.25';
    assert.equal(evaluate(snap([vc]), { rules: ['vc-mixed-firmware'], compliance }).records[0].outcome, OUTCOME.PASSED);
    const blind = vcNode('10.30.9.22', 'b.example.net', 'ex4300-48p', '22.4R3.25', 2, { SectionsCaptured: CAPTURE_SECTIONS.filter(s => s !== 'VIRTUAL_CHASSIS') });
    assert.equal(evaluate(snap([blind]), { rules: ['vc-mixed-firmware'], compliance }).records[0].missing, 'section:VIRTUAL_CHASSIS');
});

test('baseline rules: FIRED with evidence, PASSED, NOT_EVALUATED when the CONFIG section or text is missing', () => {
    const compliance = { configBaseline: C.defaultBaseline() };
    const node = vcNode('10.30.9.30', 'cfg.example.net', 'ex2300-48p', '23.4R2-S3');
    node.Configuration = 'set system host-name cfg\nset system ntp server 10.1.0.30\nset system services telnet';
    const result = evaluate(snap([node]), { rules: ['baseline-ntp-servers', 'baseline-insecure-services', 'baseline-bpdu-protection'], compliance });
    assert.equal(recordOf(result, 'baseline-ntp-servers').outcome, OUTCOME.PASSED);
    const telnet = result.findings.find(f => f.ruleId === 'baseline-insecure-services');
    assert.equal(telnet.severity, 'warning');
    assert.equal(telnet.category, 'config baseline');
    assert.equal(telnet.port, null);
    assert.deepEqual(telnet.evidence.found, ['set system services telnet']);
    assert.equal(recordOf(result, 'baseline-bpdu-protection').outcome, OUTCOME.PASSED, 'not applicable is not a failure');

    const cut = vcNode('10.30.9.31', 'cut.example.net', 'ex2300-48p', '23.4R2-S3', 1, { SectionsCaptured: CAPTURE_SECTIONS.filter(s => s !== 'CONFIG'), Configuration: 'Unknown' });
    const blank = vcNode('10.30.9.32', 'blank.example.net', 'ex2300-48p', '23.4R2-S3', 1, { Configuration: 'Unknown' });
    const r2 = evaluate(snap([cut, blank]), { rules: ['baseline-ntp-servers'], compliance });
    assert.equal(recordOf(r2, 'baseline-ntp-servers', '10.30.9.31').missing, 'section:CONFIG');
    assert.equal(recordOf(r2, 'baseline-ntp-servers', '10.30.9.32').missing, 'Device.Configuration');
    assert.equal(r2.stats['baseline-ntp-servers'].notEvaluated, 2);

    // A redacted value the check needs: NOT_EVALUATED with a reason in words.
    node.Configuration = 'set snmp community "$9$REDACTED" authorization read-only';
    const r3 = evaluate(snap([node]), { rules: ['baseline-snmp-community'], compliance });
    assert.equal(recordOf(r3, 'baseline-snmp-community').missing, 'Device.Configuration.Unreadable');
    assert.match(FindingText.missingReason('Device.Configuration.Unreadable'), /redacted/);
    assert.match(FindingText.missingReason('section:CONFIG'), /"show configuration"/);

    // A switched-off check has no subject.
    const off = { configBaseline: { checks: { 'ntp-servers': { enabled: false } } } };
    assert.deepEqual(evaluate(snap([node]), { rules: ['baseline-ntp-servers'], compliance: off }).records, []);
});

test('compliance findings read as sentences naming the switch and the missing setting', () => {
    const INTERNAL = /NOT_EVALUATED|SUPPRESSED|\bdatum\b|\bsubject\b|section:|\[object Object\]|undefined|NaN|null/;
    const nodes = [
        vcNode('10.30.9.40', 'low.example.net', 'ex2300-48p', '21.4R3-S5.4'),
        vcNode('10.30.9.41', 'new.example.net', 'ex2300-48p', '24.2R1.17'),
        vcNode('10.30.9.42', 'vc.example.net', 'ex4300-48p', '15.1X53-D59.4', 2),
    ];
    nodes[2].StackMembers[0].JunosVersion = '15.1X53-D59.4';
    nodes[2].StackMembers[1].JunosVersion = '15.1X53-D60.4';
    nodes.forEach(n => { n.Configuration = 'set system services telnet\nset snmp community public'; });
    const result = evaluate(snap(nodes), { rules: COMPLIANCE_IDS, compliance: { firmwareTargets: TARGETS, configBaseline: C.defaultBaseline() } });
    const ids = new Set(result.findings.map(f => f.ruleId));
    for (const id of ['firmware-below-minimum', 'firmware-not-target', 'vc-mixed-firmware', 'baseline-ntp-servers', 'baseline-snmp-community',
        'baseline-insecure-services', 'baseline-root-authentication', 'baseline-lldp', 'baseline-syslog-host']) assert.ok(ids.has(id), id);
    const names = new Map(nodes.map(n => [n.DeviceIP, n.Hostname]));
    const ctx = { name: ip => names.get(ip) };
    for (const f of result.findings) {
        const text = FindingText.summary(f, ctx);
        assert.doesNotMatch(text, INTERNAL, `${f.ruleId}: ${text}`);
        assert.ok(text.includes(names.get(f.deviceIp)), `${f.ruleId} names the switch: ${text}`);
        for (const { label, value } of FindingText.details(f)) {
            assert.doesNotMatch(label, /^[a-z]+[A-Z]/, `${f.ruleId}: raw key ${label}`);
            assert.doesNotMatch(String(value), /\[object Object\]|undefined/);
        }
    }
    const low = result.findings.find(f => f.ruleId === 'firmware-below-minimum');
    assert.equal(FindingText.summary(low, ctx), 'low.example.net (ex2300-48p) runs Junos 21.4R3-S5.4, below the minimum 22.4R3 set for ex2300-*; the target is 23.4R2-S3.');
    const newer = result.findings.find(f => f.ruleId === 'firmware-not-target');
    assert.match(FindingText.summary(newer, ctx), /newer than the target 23\.4R2-S3/);
    const ntp = result.findings.find(f => f.ruleId === 'baseline-ntp-servers');
    assert.match(FindingText.summary(ntp, ctx), /^low\.example\.net has no NTP server configured \(config baseline: NTP servers configured\)\.$/);
    // Every compliance rule has a summary and a hint.
    for (const id of COMPLIANCE_IDS) {
        assert.ok(FindingText.hasSummary(id), id);
        assert.ok(FindingText.hint(id).length > 15, id);
    }
});

// ---------------------------------------------------------------------------------------------------
// Settings panel (persistence.js) with the editor present and absent

const persistenceSrc = fs.readFileSync(new URL('../persistence.js', import.meta.url), 'utf8');
function settingsEnv({ loadedSettings = {}, editorForm = null } = {}) {
    const ids = ['setting-cpuWarnPct', 'setting-cpuCriticalPct', 'setting-memWarnPct', 'setting-memCriticalPct', 'setting-crawlAgeFreshMin',
        'setting-crawlAgeStaleMin', 'setting-recentRebootMin', 'clusterThreshold', 'nodeSpacing', 'leafSpacing', 'minRadius',
        'setting-lastUsedFloorFrameBytes', 'setting-lastUsedFloorPps', 'setting-envChipWarnC', 'setting-envChipCriticalC',
        'setting-envInletWarnC', 'setting-envInletCriticalC', 'setting-envOtherWarnC', 'setting-envOtherCriticalC'];
    const elements = { 'setting-junosUsername': { value: '' }, 'setting-junosPassword': { value: '' }, 'settings-status': { textContent: '', style: {} } };
    for (const id of ids) elements[id] = { value: '50' };
    const document = { documentElement: { setAttribute() {}, getAttribute() {} }, getElementById: id => elements[id] || null, addEventListener() {} };
    const saved = { settings: null, populated: null, saves: 0 };
    const window = {
        getLoadedSettings: () => loadedSettings, setLoadedSettings: s => { saved.settings = s; },
        getLoadedCredentials: () => ({ username: '', password: '' }), setLoadedCredentials() {},
        ensureConfigLoaded: async () => true, saveConfiguration: async () => { saved.saves++; return true; },
        setStatus() {}, renderCrawlAge() {},
    };
    if (editorForm) {
        window.Compliance = C;
        window.ComplianceEditor = { mounted: () => true, read: () => editorForm, populate: s => { saved.populated = s; }, reset() { saved.reset = true; } };
    }
    new Function('window', 'document', 'localStorage', 'loadedSnapshots', 'activeSnapshotIndex', 'network', persistenceSrc)(
        window, document, { getItem: () => null, setItem() {} }, [], 0, null);
    return { window, elements, saved };
}

test('Settings save writes firmwareTargets and configBaseline from the editor', async () => {
    const env = settingsEnv({ editorForm: { firmwareTargets: [{ pattern: 'EX2300-*', target: '23.4R2-S3', minimum: '' }],
        configBaseline: { checks: { 'ntp-servers': { enabled: true, servers: '10.1.0.30' } } } } });
    await env.window.saveSettingsPanel();
    assert.equal(env.saved.saves, 1);
    assert.deepEqual(env.saved.settings.firmwareTargets, [{ pattern: 'ex2300-*', target: '23.4R2-S3', minimum: null }]);
    assert.deepEqual(env.saved.settings.configBaseline.checks['ntp-servers'], { enabled: true, servers: ['10.1.0.30'] });
    assert.equal(env.saved.settings.cpuWarnPct, 50, 'the numeric settings are saved alongside');
    env.window.populateSettingsInputs();
    assert.ok(env.saved.populated, 'populate hands the editor the loaded settings');
    env.window.resetSettingsPanel();
    assert.ok(env.saved.reset);
});

test('Settings save refuses a bad target and names the row and field', async () => {
    const env = settingsEnv({ editorForm: { firmwareTargets: [{ pattern: 'ex2300-*', target: '23.4R2-S3' }, { pattern: 'ex3400-*', target: '23.4' }],
        configBaseline: { checks: {} } } });
    await env.window.saveSettingsPanel();
    assert.equal(env.saved.saves, 0);
    assert.match(env.elements['settings-status'].textContent, /Settings not saved\. Firmware target row 2: target version "23\.4" is not a Junos version/);
});

test('without the editor the stored compliance settings are carried over untouched', async () => {
    const stored = { firmwareTargets: [{ pattern: 'ex2300-*', target: '23.4R2-S3', minimum: null }], configBaseline: { checks: { lldp: { enabled: false } } } };
    const env = settingsEnv({ loadedSettings: stored });
    await env.window.saveSettingsPanel();
    assert.equal(env.saved.saves, 1);
    assert.deepEqual(env.saved.settings.firmwareTargets, stored.firmwareTargets);
    assert.deepEqual(env.saved.settings.configBaseline, stored.configBaseline);
    const fresh = settingsEnv({ loadedSettings: {} });
    await fresh.window.saveSettingsPanel();
    assert.ok(!('firmwareTargets' in fresh.saved.settings), 'nothing is invented for a config that never had them');
});

test('the page loads compliance.js before rules.js and marks its own blocks', () => {
    const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const at = (s) => html.indexOf(s);
    assert.ok(at('<script src="junos-version.js">') !== -1 && at('<script src="junos-version.js">') < at('<script src="compliance.js">'));
    assert.ok(at('<script src="compliance.js">') < at('<script src="rules.js">'));
    assert.ok(at('<script src="compliance-view.js">') > at('<script src="diagnostics.js">'));
    for (const id of ['analysis-tab-compliance', 'btn-analysis-tab-compliance', 'compliance-content', 'cmp-fw-editor', 'cmp-baseline-editor']) {
        assert.ok(html.includes(`id="${id}"`), id);
    }
});

test('a refused Settings save rolls the in-memory settings and credentials back', async () => {
    const stored = { cpuWarnPct: 70 };
    const env = settingsEnv({ loadedSettings: stored });
    let live = stored, creds = { username: 'old', password: 'old-pw' };
    env.window.getLoadedSettings = () => live;
    env.window.setLoadedSettings = s => { live = s; };
    env.window.getLoadedCredentials = () => creds;
    env.window.setLoadedCredentials = c => { creds = c; };
    env.window.saveConfiguration = async () => false;
    await env.window.saveSettingsPanel();
    assert.equal(live, stored, 'the refused settings are not left live');
    assert.deepEqual(creds, { username: 'old', password: 'old-pw' });
});

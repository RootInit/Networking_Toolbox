// Blast radius ("what if this fails?") and the single-points-of-failure report, on micro-topologies
// small enough to work out by hand (tools/micro-topologies.mjs, BLAST_TOPOLOGIES and the path engine's own).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { BLAST_TOPOLOGIES, blastByName, byName, microNode, microRow, link, setStp } from '../tools/micro-topologies.mjs';

const require = createRequire(import.meta.url);
const BR = require('../blast-radius.js');

// The camera in blast-single-uplink is known only by its OUI.
const vendorOf = (mac) => (String(mac).toLowerCase().startsWith('ac:cc:8e') ? { vendor: 'Axis Communications AB', category: 'Other' } : { vendor: null, category: 'Unknown' });
function modelOf(t, extra) {
  const locationOf = (d) => {
    const c = t.closets && t.closets[d.DeviceIP];
    return c ? { building: c[0], closet: c.join('/'), closetLabel: c.join(' ') } : null;
  };
  return BR.buildModel(t.snapshot.Topology, Object.assign({ vendorOf, locationOf }, extra || {}));
}
const ipsOf = (r, reason) => r.switches.filter(s => !reason || s.reason === reason).map(s => s.ip).sort();
const linkKey = (m, a, b) => m.edges.find(e => {
  const x = m.nodes[e.a].ip, y = m.nodes[e.b].ip;
  return (x === a && y === b) || (x === b && y === a);
}).key;

// ---- core detection

test('the core is the STP root bridge when a switch says it is the root', () => {
  const m = modelOf(blastByName('blast-single-uplink'));
  assert.equal(m.core.ip, '10.30.20.1');
  assert.equal(m.core.how, 'stp-root');
});

test('without StpBridge the core is inferred from port roles (the switch with designated ports and no root port)', () => {
  const m = modelOf(blastByName('blast-vc-cross-member-lag'));
  assert.equal(m.core.ip, '10.30.22.11');
  assert.equal(m.core.how, 'stp-roles');
});

test('with no STP at all the crawl seed is the core, then the default-gateway switch', () => {
  const t = blastByName('blast-single-uplink');
  const strip = (topo) => topo.map(d => {
    const c = structuredClone(d);
    delete c.StpBridge;
    (c.Interfaces || []).forEach(r => { delete r.StpDetail; delete r.STP; });
    return c;
  });
  const bare = { snapshot: { Topology: strip(t.snapshot.Topology) }, closets: t.closets };
  const seeded = modelOf(bare, { seedIp: '10.30.20.2' });
  assert.equal(seeded.core.ip, '10.30.20.2');
  assert.equal(seeded.core.how, 'seed');
  const unseeded = modelOf(bare);
  assert.ok(['gateway', 'central'].includes(unseeded.core.how), unseeded.core.how);
});

// ---- single uplink

test('single uplink: the distribution switch failing cuts its access switch off, with its clients, PoE devices and VLAN 20', () => {
  const m = modelOf(blastByName('blast-single-uplink'));
  const r = BR.analyze(m, { kind: 'device', ip: '10.30.20.2' });
  assert.equal(r.outage, true);
  assert.deepEqual(ipsOf(r, 'failed'), ['10.30.20.2']);
  assert.deepEqual(ipsOf(r, 'cut-off'), ['10.30.20.3']);
  assert.equal(r.switchCount, 2);
  assert.equal(r.clients, 5);
  assert.deepEqual(r.poe, { total: 3, phone: 1, ap: 1, camera: 1, other: 0 });
  assert.equal(r.poeUnpowered.total, 0, 'the PoE devices are on acc1, which keeps power');
  assert.deepEqual(r.closets.map(c => c.label).sort(), ['HQ IDF-1', 'HQ IDF-2']);
  assert.deepEqual(r.buildings.map(b => b.label), ['HQ']);
  const v20 = r.vlans.find(v => v.tag === '20');
  assert.ok(v20 && v20.whole, 'VLAN 20 lives only behind dist');
  const v10 = r.vlans.find(v => v.tag === '10');
  assert.ok(v10 && !v10.whole, 'VLAN 10 is only partly cut (acc2 keeps it)');
  assert.match(r.summary, /^If blast-dist\.example\.net fails: 2 closets, 2 switches, 5 clients, 3 PoE devices \(1 phone, 1 AP, 1 camera\) lose connectivity\. VLAN 20 isolated\./);
});

test('single uplink: the access switch failing also takes the power of the PoE devices on it', () => {
  const m = modelOf(blastByName('blast-single-uplink'));
  const r = BR.analyze(m, { kind: 'device', ip: '10.30.20.3' });
  assert.deepEqual(r.poeUnpowered, { total: 3, phone: 1, ap: 1, camera: 1, other: 0 });
  assert.match(r.summary, /3 PoE devices also lose power/);
});

test('PoE counting: an OFF port and a port with no PoE are not counted; phone and AP by LLDP-MED, the camera by OUI', () => {
  const t = blastByName('blast-single-uplink');
  const acc1 = t.snapshot.Topology.find(d => d.DeviceIP === '10.30.20.3');
  const list = BR.poeDevicesOf(acc1, vendorOf);
  assert.deepEqual(list.map(p => p.kind).sort(), ['ap', 'camera', 'phone']);
  assert.ok(!list.some(p => p.port === 'ge-0/0/6'), 'ge-0/0/6 is PoE OFF');
  assert.equal(BR.poeWatts({ PoE: 'ON (14.2W)' }), 14.2);
  assert.equal(BR.poeWattsInUse(t.snapshot.Topology), Math.round(6.1 + 14.2 + 4.9));
});

test('the link failure is the same as its switch when the link is the only way up', () => {
  const m = modelOf(blastByName('blast-single-uplink'));
  const r = BR.analyze(m, { kind: 'link', key: linkKey(m, '10.30.20.2', '10.30.20.3') });
  assert.deepEqual(ipsOf(r, 'cut-off'), ['10.30.20.3']);
  assert.equal(r.clients, 5);
  assert.deepEqual(r.highlight.failedPairs.map(p => p.slice().sort()), [['10.30.20.2', '10.30.20.3']]);
});

// ---- dual uplink, STP-blocked backup

test('dual uplink: the primary uplink failing is no outage - the STP-blocked standby uplink takes over', () => {
  const t = blastByName('blast-dual-uplink');
  const m = modelOf(t);
  const r = BR.analyze(m, { kind: 'link', key: linkKey(m, t.primaryUplink.a, t.primaryUplink.b) });
  assert.equal(r.outage, false);
  assert.equal(r.clients, 0);
  assert.deepEqual(r.takeover.map(x => [x.a, x.b].sort()), [[t.standbyUplink.a, t.standbyUplink.b].sort()]);
  assert.deepEqual(r.rerouted.map(x => x.ip), ['10.30.21.3']);
  assert.match(r.summary, /no outage - 1 switch reroutes over 1 standby link that STP unblocks/);
});

test('dual uplink: the standby (blocked) uplink failing changes nothing', () => {
  const t = blastByName('blast-dual-uplink');
  const m = modelOf(t);
  const r = BR.analyze(m, { kind: 'link', key: linkKey(m, t.standbyUplink.a, t.standbyUplink.b) });
  assert.equal(r.outage, false);
  assert.equal(r.takeover.length, 0);
  assert.equal(r.rerouted.length, 0);
});

test('dual uplink: the core (root) failing is no outage; the other core is named the surviving core', () => {
  const m = modelOf(blastByName('blast-dual-uplink'));
  const r = BR.analyze(m, { kind: 'device', ip: '10.30.21.1' });
  assert.equal(r.coreFailed, true);
  assert.equal(r.backupCore.ip, '10.30.21.2');
  assert.equal(r.outage, false);
  assert.match(r.summary, /nothing else loses connectivity/);
});

// ---- isolated VLANs

test('isolated VLAN: with VLAN 30 pruned from the standby uplink, the primary failing keeps the switch but isolates VLAN 30', () => {
  const t = blastByName('blast-dual-uplink-pruned-vlan');
  const m = modelOf(t);
  const r = BR.analyze(m, { kind: 'link', key: linkKey(m, t.primaryUplink.a, t.primaryUplink.b) });
  assert.equal(r.outage, true);
  assert.equal(r.switchCount, 0, 'the switch itself stays reachable');
  assert.deepEqual(ipsOf(r, 'vlan'), ['10.30.21.3']);
  assert.equal(r.clients, 2, 'its two VLAN 30 clients');
  const v30 = r.vlans.find(v => v.tag === '30');
  assert.ok(v30 && v30.whole);
  assert.equal(v30.vlanOnlyClients, 2);
  assert.ok(!r.vlans.some(v => v.tag === '10'), 'VLAN 10 crosses the standby uplink');
  assert.match(r.summary, /VLAN 30 isolated/);
});

// ---- LAGs

test('LAG: one member of a healthy two-member bundle failing is no outage, only lost capacity', () => {
  const m = BR.buildModel(byName('lag-two-members-up').snapshot.Topology, {});
  const opts = BR.failureOptionsForLink(m, '10.30.3.10', '10.30.3.11');
  assert.equal(opts.length, 3, 'the whole LAG and each of its two members');
  const member = BR.analyze(m, opts[1].spec);
  assert.equal(member.outage, false);
  assert.equal(member.lagMember.after, 1);
  assert.match(member.summary, /the bundle keeps 1 of 2 live members/);
  const whole = BR.analyze(m, opts[0].spec);
  assert.equal(whole.outage, true);
  assert.equal(whole.switchCount, 1);
});

test('LAG: the last live member of a degraded bundle failing is an outage; the already-down member is none', () => {
  const m = BR.buildModel(byName('lag-two-members-one-down').snapshot.Topology, {});
  const results = BR.failureOptionsForLink(m, '10.30.3.10', '10.30.3.11').slice(1).map(o => BR.analyze(m, o.spec));
  assert.equal(results.filter(r => r.outage).length, 1);
  assert.ok(results.some(r => /already down/.test(r.summary)));
});

// ---- stack (virtual-chassis) members

test('stack member: a member failing takes only its own ports when the uplink LAG has a member on each FPC', () => {
  const m = modelOf(blastByName('blast-vc-cross-member-lag'));
  const r0 = BR.analyze(m, { kind: 'member', ip: '10.30.22.10', fpc: 0 });
  assert.equal(r0.clients, 1, 'the one client on FPC 0');
  assert.equal(ipsOf(r0, 'cut-off').length, 0);
  const r1 = BR.analyze(m, { kind: 'member', ip: '10.30.22.10', fpc: 1 });
  assert.equal(r1.clients, 2);
  assert.deepEqual(r1.poeUnpowered, { total: 1, phone: 1, ap: 0, camera: 0, other: 0 }, 'the phone is powered by FPC 1');
  assert.deepEqual(r1.highlight.failedIps, ['10.30.22.10']);
});

test('stack member: the member holding the only uplink failing cuts the whole chassis off', () => {
  const m = BR.buildModel(byName('virtual-chassis-across-fpcs').snapshot.Topology, {});
  const opts = BR.failureOptionsForDevice(m, '10.30.4.10');
  assert.ok(opts.some(o => o.spec.kind === 'member' && o.spec.fpc === 0) && opts.some(o => o.spec.kind === 'member' && o.spec.fpc === 1));
  const r = BR.analyze(m, { kind: 'member', ip: '10.30.4.10', fpc: 0 });
  assert.equal(r.clients, 2, 'both members\' clients: the uplink is on FPC 0');
  const r1 = BR.analyze(m, { kind: 'member', ip: '10.30.4.10', fpc: 1 });
  assert.equal(r1.clients, 1);
});

// ---- the report

test('single points of failure: ranked by clients lost, then switches cut off; a leaf switch alone is not listed', () => {
  const m = modelOf(blastByName('blast-single-uplink'));
  const rep = BR.rankSpofSync(m);
  const labels = rep.ranked.map(r => r.failure.label);
  assert.equal(rep.analysed, BR.failureCandidates(m).length);
  assert.equal(labels[0], 'blast-dist.example.net', 'dist: 5 clients and 2 switches');
  assert.ok(!labels.includes('blast-acc1.example.net'), 'a switch taking only its own ports is not a SPOF');
  for (let i = 1; i < rep.ranked.length; i++) assert.ok(rep.ranked[i - 1].clients >= rep.ranked[i].clients);
});

test('single points of failure: none in the dual-homed topology; every closet dual-homed', () => {
  const rep = BR.rankSpofSync(modelOf(blastByName('blast-dual-uplink')));
  assert.equal(rep.ranked.length, 0);
  assert.ok(rep.closets.every(c => c.redundancy === 'dual-homed'));
});

test('closet redundancy: single-homed closets name the link that cuts them off; the pruned VLAN makes IDF-3 single-homed', () => {
  const single = BR.rankSpofSync(modelOf(blastByName('blast-single-uplink')));
  const idf2 = single.closets.find(c => c.label === 'HQ IDF-2');
  assert.equal(idf2.redundancy, 'single-homed');
  assert.ok(idf2.weakLinks.length >= 1);
  assert.equal(single.closets[0].redundancy, 'single-homed', 'worst first');
  const pruned = BR.rankSpofSync(modelOf(blastByName('blast-dual-uplink-pruned-vlan')));
  assert.equal(pruned.closets.find(c => c.label === 'HQ IDF-3').redundancy, 'single-homed');
});

test('the chunked report gives the same ranking, yields between slices, and stops when cancelled', async () => {
  const m = modelOf(blastByName('blast-single-uplink'));
  let slices = 0;
  const progress = [];
  const rep = await BR.rankSpof(m, { sliceMs: 0, schedule: (fn) => { slices++; setImmediate(fn); }, onProgress: (d, n) => progress.push([d, n]) });
  assert.deepEqual(rep.ranked.map(r => r.failure.key), BR.rankSpofSync(m).ranked.map(r => r.failure.key));
  assert.ok(slices >= 1 && progress.at(-1)[0] === progress.at(-1)[1]);
  let calls = 0;
  const cancelled = await BR.rankSpof(modelOf(blastByName('blast-single-uplink')), { sliceMs: 0, schedule: (fn) => setImmediate(fn), isCancelled: () => ++calls > 2 });
  assert.equal(cancelled, null);
});

test('results are cached per failure; an unknown device or member is an error, not a throw', () => {
  const m = modelOf(blastByName('blast-single-uplink'));
  const a = BR.analyze(m, { kind: 'device', ip: '10.30.20.2' });
  assert.equal(BR.analyze(m, { kind: 'device', ip: '10.30.20.2' }), a);
  assert.ok(BR.analyze(m, { kind: 'device', ip: '10.9.9.9' }).error);
  assert.ok(BR.analyze(m, { kind: 'member', ip: '10.30.22.99', fpc: 3 }).error);
});

test('every BLAST topology analyses every candidate failure without throwing, and each summary starts "If ... fails"', () => {
  for (const t of BLAST_TOPOLOGIES) {
    const m = modelOf(t);
    for (const spec of BR.failureCandidates(m)) {
      const r = BR.analyze(m, spec);
      assert.ok(!r.error, t.name + ' ' + JSON.stringify(spec));
      assert.match(r.summary, /^If .+ fails: /);
    }
  }
});

test('performance: a 350-switch fleet - the model and the whole SPOF report in well under the budget', async () => {
  // A generated fleet: a core pair, 14 distribution pairs, and access switches dual-homed to each pair
  // (the uplink to the second distribution switch blocked), 350 switches in all, 20 clients on each access.
  const devices = [];
  let n = 0;
  const add = (ip, name) => { const d = microNode(ip, name, { ports: [] }); devices.push(d); return d; };
  const connect = (a, b, blocked) => {
    const pa = `xe-0/0/${n}`, pb = `xe-0/1/${n++}`;
    a.Interfaces.push(microRow(pa)); b.Interfaces.push(microRow(pb));
    link(a, pa, b, pb);
    setStp(a, pa, { 'instance 0': { State: 'FWD', Role: 'DESG' } });
    setStp(b, pb, { 'instance 0': blocked ? { State: 'BLK', Role: 'ALT' } : { State: 'FWD', Role: 'ROOT' } });
  };
  const c1 = add('10.99.0.1', 'core1'), c2 = add('10.99.0.2', 'core2');
  c1.StpBridge = [{ Scope: 'instance 0', RootId: '4096.c1', BridgeId: '4096.c1', RootCost: 0 }];
  connect(c1, c2, false);
  for (let d = 0; d < 14; d++) {
    const d1 = add(`10.99.${d + 1}.1`, `dist${d}a`), d2 = add(`10.99.${d + 1}.2`, `dist${d}b`);
    connect(c1, d1, false); connect(c2, d2, false); connect(d1, d2, true);
    for (let a = 0; a < 23 && devices.length < 350; a++) {
      const acc = add(`10.99.${d + 1}.${10 + a}`, `acc${d}-${a}`);
      for (let c = 0; c < 20; c++) acc.Clients.push({ MAC: `02:00:${d.toString(16).padStart(2, '0')}:${a.toString(16).padStart(2, '0')}:00:${c.toString(16).padStart(2, '0')}`, VLAN_Tag: 10, Port: `ge-0/0/${c}.0` });
      connect(d1, acc, false); connect(d2, acc, true);
    }
  }
  assert.equal(devices.length, 350);
  const t0 = Date.now();
  const m = BR.buildModel(devices, {});
  const tModel = Date.now() - t0;
  const rep = await BR.rankSpof(m, { sliceMs: 14, schedule: (fn) => setImmediate(fn) });
  const tAll = Date.now() - t0;
  assert.equal(m.core.ip, '10.99.0.1');
  assert.ok(rep.analysed > 1000, String(rep.analysed));
  // Every access switch is dual-homed and every distribution pair cross-linked: nothing but the leaves
  // themselves is down to one path, so there is no single point of failure in the network.
  assert.equal(rep.ranked.length, 0, rep.ranked.slice(0, 3).map(r => r.summary).join(' | '));
  assert.ok(tModel < 3000 && tAll < 15000, `model ${tModel} ms, all ${tAll} ms`);
});

test('the Map layer "Redundancy badges" exists and is off by default (every other layer stays on)', () => {
  const TL = require('../topology-layers.js');
  const layer = TL.MAP_LAYERS.find(l => l.id === 'map.redundancy');
  assert.ok(layer && layer.section === 'display' && layer.defaultOn === false);
  const def = TL.defaultState(TL.MAP_LAYERS).layers;
  assert.equal(def['map.redundancy'], false);
  assert.ok(TL.MAP_LAYERS.filter(l => l.defaultOn !== false).every(l => def[l.id] === true));
});

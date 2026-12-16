// Chassis environment (show chassis environment): the shared reading in environment.js, the four rules
// built on it, the drawer's Environment table, the map overlay's per-rack aggregation, the Layers row
// that starts off, and the generator's --env-faults option.
import test from 'node:test';
import assert from 'node:assert';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import Rules from '../rules.js';
import { microNode, CAPTURE_SECTIONS, SCAN_TIMESTAMP } from '../tools/micro-topologies.mjs';
import { makeTempDir } from './temp-dir.mjs';

const require = createRequire(import.meta.url);
const Env = require('../environment.js');
const MapEnv = require('../map-environment.js');
const TL = require('../topology-layers.js');
const FindingText = require('../finding-text.js');

const { evaluate, OUTCOME } = Rules;
const HERE = path.dirname(fileURLToPath(import.meta.url));
const GENERATOR = path.join(HERE, '..', 'tools', 'generate-fixture.mjs');
const snap = (devices, ts = SCAN_TIMESTAMP) => ({ Topology: devices, ScanTimestamp: ts });

const row = (Class, Item, Status = 'OK', extra = {}) => {
    const m = /^FPC (\d+)/.exec(Item);
    return { Class, Item, Member: m ? Number(m[1]) : null, Status, TemperatureC: null, Rpm: null, Watts: null, Measurement: null, ...extra };
};
const temp = (Item, c, Status = 'OK') => row('Temp', Item, Status, { TemperatureC: c, Measurement: `${c} degrees C` });

// An EX4300 pair (two-slot power supplies) with healthy readings on both members.
function ex4300Vc(ip = '10.70.0.1', env = null) {
    const node = microNode(ip, 'env-vc1', { members: 2, model: 'ex4300-48p' });
    node.Environment = env || [
        row('Power', 'FPC 0 Power Supply 0'), row('Power', 'FPC 0 Power Supply 1'),
        row('Power', 'FPC 1 Power Supply 0'), row('Power', 'FPC 1 Power Supply 1', 'Absent'),
        temp('FPC 0 CPU', 50), temp('FPC 0 Intake Air Sensor', 28), temp('FPC 1 CPU', 52), temp('FPC 1 Intake Air Sensor', 29),
        row('Fans', 'FPC 0 Fan Tray 0 Fan 0'), row('Fans', 'FPC 1 Fan Tray 0 Fan 0'),
    ];
    return node;
}
const ENV_RULES = ['env-fan-failed', 'env-psu-failed', 'env-temperature-high', 'env-stack-member-missing'];
const findingsOf = (result, id) => result.findings.filter(f => f.ruleId === id);

// ---- Thresholds and levels -------------------------------------------------------------------------

test('thresholds: the approximate defaults, overridden per key from Settings; junk falls back', () => {
    assert.deepEqual(Env.thresholdsFrom(null), { envChipWarnC: 75, envChipCriticalC: 85, envInletWarnC: 40, envInletCriticalC: 50, envOtherWarnC: 65, envOtherCriticalC: 75 });
    const t = Env.thresholdsFrom({ envChipWarnC: '80', envInletCriticalC: 'abc' });
    assert.equal(t.envChipWarnC, 80);
    assert.equal(t.envInletCriticalC, 50);
    assert.equal(Env.signature({ envChipWarnC: 80 }), '80,85,40,50,65,75');
});

test('sensor kind: CPU/ASIC/PHY are chips, intake/ambient the inlet, the rest other', () => {
    assert.equal(Env.sensorKind('FPC 0 CPU'), 'chip');
    assert.equal(Env.sensorKind('FPC 0 Switch ASIC Junction'), 'chip');
    assert.equal(Env.sensorKind('FPC 0 GEPHY Front Left'), 'chip');
    assert.equal(Env.sensorKind('FPC 0 Intake Air Sensor'), 'inlet');
    assert.equal(Env.sensorKind('FPC 0 Sensor TopRight I'), 'other');
});

test('temperature level: thresholds per kind, inclusive; the switch\'s own Check or Failed wins', () => {
    const t = Env.thresholdsFrom(null);
    assert.equal(Env.tempLevel(temp('FPC 0 CPU', 74), t), 'ok');
    assert.equal(Env.tempLevel(temp('FPC 0 CPU', 75), t), 'warning');
    assert.equal(Env.tempLevel(temp('FPC 0 CPU', 85), t), 'critical');
    assert.equal(Env.tempLevel(temp('FPC 0 Intake Air Sensor', 41), t), 'warning');
    assert.equal(Env.tempLevel(temp('FPC 0 Intake Air Sensor', 51), t), 'critical');
    assert.equal(Env.tempLevel(temp('FPC 0 CPU', 50, 'Check'), t), 'warning', 'Check below every threshold is still a warning');
    assert.equal(Env.tempLevel(temp('FPC 0 CPU', 90, 'Check'), t), 'critical', 'Check never lowers a critical reading');
    assert.equal(Env.tempLevel(temp('FPC 0 CPU', 30, 'Failed'), t), 'critical');
    assert.equal(Env.tempLevel(row('Temp', 'FPC 0 CPU', 'OK'), t), 'ok', 'OK with no reading is OK');
    assert.equal(Env.tempLevel(row('Temp', 'FPC 0 CPU', 'Testing'), t), 'unknown');
    assert.equal(Env.tempLevel(temp('FPC 0 CPU', 78), Env.thresholdsFrom({ envChipWarnC: 80 })), 'ok');
});

// ---- Rules --------------------------------------------------------------------------------------

test('a healthy virtual chassis (one supply slot never filled) has no environment finding', () => {
    const result = evaluate(snap([ex4300Vc()]), { rules: ENV_RULES });
    assert.deepEqual(result.findings, []);
    assert.ok(result.records.every(r => r.outcome === OUTCOME.PASSED), JSON.stringify(result.records.map(r => [r.ruleId, r.outcome])));
});

test('a failed fan is an error; a fan in Check only a warning; the finding names the fan in plain words', () => {
    const node = ex4300Vc();
    node.Environment.find(r => r.Item === 'FPC 1 Fan Tray 0 Fan 0').Status = 'Failed';
    const f = findingsOf(evaluate(snap([node]), { rules: ENV_RULES }), 'env-fan-failed');
    assert.equal(f.length, 1);
    assert.equal(f[0].severity, 'error');
    assert.deepEqual(f[0].evidence.fans.map(x => [x.item, x.status]), [['FPC 1 Fan Tray 0 Fan 0', 'Failed']]);
    const text = FindingText.summary(f[0], {});
    assert.match(text, /FPC 1 Fan Tray 0 Fan 0/);
    assert.doesNotMatch(text, /undefined|null|\[object/);
    node.Environment.find(r => r.Item === 'FPC 1 Fan Tray 0 Fan 0').Status = 'Check';
    assert.equal(findingsOf(evaluate(snap([node]), { rules: ENV_RULES }), 'env-fan-failed')[0].severity, 'warning');
});

test('power supplies: a failed one always fires; an absent one only on a two-slot model that had it before', () => {
    // Failed: fires with no history needed.
    const failed = ex4300Vc();
    failed.Environment.find(r => r.Item === 'FPC 0 Power Supply 1').Status = 'Failed';
    const f = findingsOf(evaluate(snap([failed]), { rules: ENV_RULES }), 'env-psu-failed');
    assert.equal(f.length, 1);
    assert.equal(f[0].severity, 'error');

    // Removed: present in the crawl before, Absent now - a warning naming what it was.
    const before = ex4300Vc();
    const now = ex4300Vc();
    now.Environment.find(r => r.Item === 'FPC 0 Power Supply 1').Status = 'Absent';
    const removed = findingsOf(evaluate(snap([now]), { rules: ENV_RULES, previous: snap([before], '2026-09-08T13:32:07Z') }), 'env-psu-failed');
    assert.equal(removed.length, 1);
    assert.equal(removed[0].severity, 'warning');
    assert.deepEqual(removed[0].evidence.psus.map(p => [p.item, p.reason, p.previously]), [['FPC 0 Power Supply 1', 'removed', 'OK']]);

    // Never there (FPC 1's second slot is Absent in both crawls), and with no crawl before: silent.
    assert.deepEqual(findingsOf(evaluate(snap([ex4300Vc()]), { rules: ENV_RULES, previous: snap([ex4300Vc()], '2026-09-08T13:32:07Z') }), 'env-psu-failed'), []);
    assert.deepEqual(findingsOf(evaluate(snap([now]), { rules: ENV_RULES }), 'env-psu-failed'), []);
});

test('power supplies: a single-supply model (EX2300) never fires on an Absent slot, even one present before', () => {
    const mk = (status) => {
        const n = microNode('10.70.0.9', 'env-2300', { model: 'ex2300-24p' });
        n.Environment = [row('Power', 'FPC 0 Power Supply 0'), row('Power', 'FPC 0 Power Supply 1', status), temp('FPC 0 CPU', 50), row('Fans', 'FPC 0 Fan 1')];
        return n;
    };
    assert.equal(Env.psuSlotsFor('ex2300-24p'), 1);
    assert.equal(Env.psuSlotsFor('ex4300-48p'), 2);
    assert.equal(Env.psuSlotsFor('qfx5120-48y'), 2);
    assert.equal(Env.psuSlotsFor('mystery-9000'), null);
    const r = evaluate(snap([mk('Absent')]), { rules: ENV_RULES, previous: snap([mk('OK')], '2026-09-08T13:32:07Z') });
    assert.deepEqual(findingsOf(r, 'env-psu-failed'), []);
});

test('temperature: warning and critical against the thresholds passed in; Check fires below them', () => {
    const node = ex4300Vc();
    node.Environment.find(r => r.Item === 'FPC 0 CPU').TemperatureC = 87;
    node.Environment.find(r => r.Item === 'FPC 1 Intake Air Sensor').TemperatureC = 42;
    let f = findingsOf(evaluate(snap([node]), { rules: ENV_RULES }), 'env-temperature-high');
    assert.equal(f.length, 1);
    assert.equal(f[0].severity, 'error');
    assert.deepEqual(f[0].evidence.sensors.map(s => [s.item, s.level, s.kind]), [['FPC 0 CPU', 'critical', 'chip'], ['FPC 1 Intake Air Sensor', 'warning', 'inlet']]);
    assert.match(FindingText.summary(f[0], {}), /87/);
    // Raised thresholds from Settings: nothing over them.
    f = findingsOf(evaluate(snap([node]), { rules: ENV_RULES, environment: { envChipWarnC: 90, envChipCriticalC: 95, envInletWarnC: 45, envInletCriticalC: 55 } }), 'env-temperature-high');
    assert.deepEqual(f, []);
    // The switch's own Check at a modest reading.
    const chk = ex4300Vc();
    chk.Environment.find(r => r.Item === 'FPC 1 CPU').Status = 'Check';
    f = findingsOf(evaluate(snap([chk]), { rules: ENV_RULES }), 'env-temperature-high');
    assert.equal(f.length, 1);
    assert.equal(f[0].severity, 'warning');
});

test('stack member missing: a present member with no readings while the other has some', () => {
    const node = ex4300Vc();
    node.Environment = node.Environment.filter(r => r.Member !== 1);
    const f = findingsOf(evaluate(snap([node]), { rules: ENV_RULES }), 'env-stack-member-missing');
    assert.equal(f.length, 1);
    assert.deepEqual(f[0].evidence.members, ['1']);
    // A standalone switch is not a subject.
    const solo = microNode('10.70.0.5', 'solo');
    assert.deepEqual(evaluate(snap([solo]), { rules: ['env-stack-member-missing'] }).records, []);
});

test('no readings: refused, not captured, or empty are NOT_EVALUATED, each naming why; never a silent pass', () => {
    const refused = ex4300Vc('10.70.0.2', []);
    refused.SectionErrors = { ENVIRONMENT: 'error: command is not valid' };
    const lost = ex4300Vc('10.70.0.3');
    lost.SectionsCaptured = CAPTURE_SECTIONS.filter(s => s !== 'ENVIRONMENT');
    const empty = ex4300Vc('10.70.0.4', []);
    const result = evaluate(snap([refused, lost, empty]), { rules: ENV_RULES });
    const why = (ip) => [...new Set(result.records.filter(r => r.deviceIp === ip).map(r => r.outcome + ':' + r.missing))];
    assert.deepEqual(why('10.70.0.2'), ['NOT_EVALUATED:Device.Environment.Refused']);
    assert.deepEqual(why('10.70.0.3'), ['NOT_EVALUATED:section:ENVIRONMENT']);
    assert.deepEqual(why('10.70.0.4'), ['NOT_EVALUATED:Device.Environment[]']);
    assert.deepEqual(result.findings, []);
    assert.match(FindingText.missingReason('Device.Environment.Refused'), /refused/i);
});

test('every environment rule has a plain-language summary and a hint', () => {
    for (const id of ENV_RULES) {
        assert.ok(FindingText.hasSummary(id), id);
        assert.ok(FindingText.hint(id).length > 15, id);
    }
});

// ---- The drawer's Environment table -----------------------------------------------------------------

function makeElement(tag) {
    return {
        tagName: String(tag).toUpperCase(), children: [], attributes: {}, style: {}, className: '', _text: '',
        set textContent(v) { this._text = String(v); this.children = []; },
        get textContent() { return this._text + this.children.map(c => c.textContent).join(''); },
        set innerHTML(v) { throw new Error('innerHTML must not be used'); },
        get firstChild() { return this.children[0] || null; },
        setAttribute(n, v) { this.attributes[n] = String(v); },
        appendChild(c) { this.children.push(c); return c; },
        removeChild(c) { this.children = this.children.filter(x => x !== c); return c; },
        all() { return [this].concat(...this.children.map(c => c.all())); },
    };
}
const doc = { createElement: makeElement };
const byClass = (root, cls) => root.all().filter(e => String(e.className).split(/\s+/).includes(cls));

test('drawer table: temperatures with bars and ticks, fans and power supplies with pills, built without innerHTML', () => {
    const node = ex4300Vc();
    node.Environment.find(r => r.Item === 'FPC 0 CPU').TemperatureC = 80;
    node.Environment.find(r => r.Item === 'FPC 1 Fan Tray 0 Fan 0').Status = 'Failed';
    node.CaptureTimestamp = '2026-09-08T14:30:00Z';
    const box = makeElement('div');
    Env.renderTable(box, node, {}, doc);
    const titles = byClass(box, 'env-title').map(e => e.textContent);
    assert.deepEqual(titles, ['Temperatures (4)', 'Fans (2)', 'Power supplies (4)']);
    assert.equal(byClass(box, 'env-bar').length, 4);
    assert.equal(byClass(box, 'env-bar-crit').length, 4);
    const fill = byClass(box, 'env-lvl-warning')[0];
    assert.ok(fill && /^\d+%$/.test(fill.style.width), 'the 80 C CPU bar is amber');
    const pills = byClass(box, 'env-pill').map(p => [p.textContent, p.className]);
    assert.ok(pills.some(([t, c]) => t === 'Failed' && /env-bad/.test(c)));
    assert.ok(pills.some(([t, c]) => t === 'Absent' && /env-warn/.test(c)));
    assert.equal(pills.filter(([t]) => t === 'OK').length, 8);
    const text = box.textContent;
    assert.match(text, /Hottest sensor: 80 C \(FPC 0 CPU\)/);
    assert.match(text, /1 fan problem \(FPC 1 Fan Tray 0 Fan 0 Failed\), 1 sensor over a threshold \(FPC 0 CPU 80 C\)\./);
    assert.match(text, /approximate/);
    assert.match(text, /Read at 2026-09-08 14:30:00 UTC/);
    assert.equal(byClass(box, 'env-row-alert').length, 2);
});

test('drawer table: text from the switch is text, never markup; the empty states say why', () => {
    const node = ex4300Vc('10.70.0.8', [row('Fans', 'FPC 0 <img src=x onerror=alert(1)>', 'OK')]);
    const box = makeElement('div');
    Env.renderTable(box, node, {}, doc);
    assert.match(box.textContent, /<img src=x onerror=alert\(1\)>/);
    const refused = ex4300Vc('10.70.0.2', []);
    refused.SectionErrors = { ENVIRONMENT: 'error: command is not valid' };
    Env.renderTable(box, refused, {}, doc);
    assert.match(box.textContent, /refused "show chassis environment"/);
    const lost = ex4300Vc('10.70.0.3', []);
    lost.SectionsCaptured = CAPTURE_SECTIONS.filter(s => s !== 'ENVIRONMENT');
    Env.renderTable(box, lost, {}, doc);
    assert.match(box.textContent, /was not captured/);
    Env.renderTable(box, ex4300Vc('10.70.0.4', []), {}, doc);
    assert.match(box.textContent, /answered .* but no temperature/);
    // A supply removed since the crawl before is named as a problem and its row flagged; a never-filled slot is not.
    const now = ex4300Vc();
    now.Environment.find(r => r.Item === 'FPC 0 Power Supply 1').Status = 'Absent';
    Env.renderTable(box, now, {}, doc, ex4300Vc());
    assert.match(box.textContent, /1 power supply problem \(FPC 0 Power Supply 1 removed \(was OK\)\)/);
    assert.equal(byClass(box, 'env-row-alert').length, 1);
    Env.renderTable(box, now, {}, doc);
    assert.match(box.textContent, /Everything the switch reports is OK/);
});

// ---- Map overlay aggregation and the Layers row --------------------------------------------------

test('overlay: one entry per rack with readings - its hottest sensor\'s level, failed fans and removed supplies', () => {
    const hot = ex4300Vc('10.70.1.1');
    hot.Hostname = 'closet-a1';
    hot.Environment.find(r => r.Item === 'FPC 1 CPU').TemperatureC = 88;
    const fan = ex4300Vc('10.70.1.2');
    fan.Hostname = 'closet-a2';
    fan.Environment.find(r => r.Item === 'FPC 0 Fan Tray 0 Fan 0').Status = 'Failed';
    const cool = ex4300Vc('10.70.2.1');
    const blind = ex4300Vc('10.70.3.1', []);
    const prevPsu = ex4300Vc('10.70.2.1');
    const coolNow = ex4300Vc('10.70.2.1');
    coolNow.Environment.find(r => r.Item === 'FPC 0 Power Supply 1').Status = 'Absent';
    const racks = [
        { key: 'a', lat: 1, lng: 1, devices: [hot, fan] },
        { key: 'b', lat: 2, lng: 2, devices: [cool] },
        { key: 'c', lat: 3, lng: 3, devices: [blind] },
        { key: 'd', lat: 4, lng: 4, devices: [coolNow] },
    ];
    const entries = MapEnv.aggregate(racks, {}, d => (d === coolNow ? prevPsu : null));
    assert.deepEqual(entries.map(e => e.key), ['a', 'b', 'd'], 'a rack with no readings draws nothing');
    const a = entries[0];
    assert.equal(a.level, 'critical');
    assert.equal(a.hottest.c, 88);
    assert.equal(a.hottest.device, 'closet-a1');
    assert.equal(a.label, '88 C');
    assert.equal(a.failedFans.length, 1);
    assert.match(a.title, /Fan FPC 0 Fan Tray 0 Fan 0 on closet-a2: Failed/);
    assert.equal(entries[1].level, 'ok');
    assert.equal(entries[1].alerts, 0);
    assert.equal(entries[2].failedPsus.length, 1);
    assert.equal(MapEnv.alertCount(entries), 2);
    // The alert mark is text only.
    const mark = MapEnv.alertElement(doc, a);
    assert.equal(mark.textContent, '! 1 fan');
    assert.match(mark.className, /map-env-alert/);
    // The wall tile's reading: the hottest rack, how many fans and supplies failed.
    const fleet = Env.fleetSummary(racks.map(r => ({ name: r.key, summary: Env.rackSummary(r.devices, Env.thresholdsFrom(null), d => (d === coolNow ? prevPsu : null)) })));
    assert.equal(fleet.hottest.name, 'a');
    assert.equal(fleet.failedFans, 1);
    assert.equal(fleet.failedPsus, 1);
});

test('the map\'s environment layer starts off (first visit and Reset), and a stored choice is kept', () => {
    const fresh = TL.defaultState(TL.MAP_LAYERS);
    assert.equal(fresh.layers['map.environment'], false);
    // Layers marked defaultOn: false (environment, heatmaps, redundancy badges) start off; every other layer starts on.
    assert.ok(TL.MAP_LAYERS.filter(l => l.defaultOn !== false).every(l => fresh.layers[l.id] === true), 'every layer not marked defaultOn: false still starts on');
    const store = { getItem: () => JSON.stringify({ layers: { 'map.environment': true } }) };
    assert.equal(TL.readState(store, TL.MAP_KEY, TL.MAP_LAYERS).layers['map.environment'], true);
    const html = fs.readFileSync(path.join(HERE, '..', 'index.html'), 'utf8');
    assert.ok(html.includes('data-layer="map.environment"'));
    assert.ok(html.indexOf('src="environment.js"') < html.indexOf('src="rules.js"'), 'environment.js loads before rules.js');
    assert.ok(html.indexOf('src="map-environment.js"') < html.indexOf('src="map.js"'));
    for (const key of Object.keys(Env.DEFAULT_THRESHOLDS)) assert.equal(html.split(`id="setting-${key}"`).length, 2, key);
});

// ---- The generator ----------------------------------------------------------------------------------

function generate(args) {
    const out = makeTempDir('pnm_env_');
    execFileSync(process.execPath, [GENERATOR, '--out', out, ...args], { stdio: ['ignore', 'ignore', 'ignore'] });
    const names = fs.readdirSync(out).filter(f => /^NetworkMap_.*\.fixture\.json$/.test(f)).sort();
    const manifests = fs.readdirSync(out).filter(f => /^FaultManifest_.*\.fixture\.json$/.test(f)).sort();
    return {
        snapshots: names.map(n => JSON.parse(fs.readFileSync(path.join(out, n), 'utf8'))),
        manifests: manifests.map(n => JSON.parse(fs.readFileSync(path.join(out, n), 'utf8'))),
    };
}

test('generator: healthy readings by default (every present member, no finding); --env-faults places each kind in the newest crawl only', () => {
    const ARGS = ['--devices', '40', '--seed', '9', '--snapshots', '2'];
    const clean = generate(ARGS);
    const faulted = generate([...ARGS, '--env-faults', '5']);
    for (const s of clean.snapshots) {
        for (const d of s.Topology.filter(x => x.ScanStatus === 'Ok')) {
            assert.ok(d.Environment.length > 0, d.Hostname);
            for (const m of d.StackMembers.filter(x => x.Status === 'Prsnt')) assert.ok(d.Environment.some(r => String(r.Member) === String(m.FPC)), `${d.Hostname} fpc${m.FPC}`);
        }
        for (const d of s.Topology.filter(x => x.ScanStatus !== 'Ok')) assert.deepEqual(d.Environment, []);
    }
    const cleanResult = evaluate(clean.snapshots[1], { rules: ENV_RULES, previous: clean.snapshots[0] });
    assert.deepEqual(cleanResult.findings, []);
    assert.ok(!('EnvironmentFaults' in clean.manifests[1]), 'the default manifest is unchanged');
    // The option changes the newest crawl's environment and nothing else.
    assert.deepEqual(faulted.snapshots[0], clean.snapshots[0]);
    const strip = (s) => JSON.stringify(s.Topology.map(d => ({ ...d, Environment: null })));
    assert.equal(strip(faulted.snapshots[1]), strip(clean.snapshots[1]));
    const placed = faulted.manifests[1].EnvironmentFaults;
    assert.deepEqual(placed.map(f => f.kind), ['fan-failed', 'psu-removed', 'temp-critical', 'temp-check', 'inlet-warning']);
    const result = evaluate(faulted.snapshots[1], { rules: ENV_RULES, previous: faulted.snapshots[0] });
    const fired = (id) => result.findings.filter(f => f.ruleId === id).map(f => f.deviceIp).sort();
    const ipsOf = (...kinds) => placed.filter(f => kinds.includes(f.kind)).map(f => f.deviceIp).sort();
    assert.deepEqual(fired('env-fan-failed'), ipsOf('fan-failed'));
    assert.deepEqual(fired('env-psu-failed'), ipsOf('psu-removed'));
    assert.deepEqual(fired('env-temperature-high'), ipsOf('temp-critical', 'temp-check', 'inlet-warning'));
    assert.deepEqual(fired('env-stack-member-missing'), []);
});

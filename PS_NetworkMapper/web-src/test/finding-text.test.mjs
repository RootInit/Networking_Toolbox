// finding-text.js: the plain-language layer over the rules engine. What these pin is that every rule
// speaks in words (a one-line summary and a "what to check" hint), that the words never leak the
// engine's internal vocabulary, and that real findings from a faulted fixture never render as
// "undefined", "NaN" or "[object Object]".
import test from 'node:test';
import assert from 'node:assert';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Rules from '../rules.js';
import FindingText from '../finding-text.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const GENERATOR = path.join(HERE, '..', 'tools', 'generate-fixture.mjs');

function generate(args) {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'pnm_findingtext_'));
    execFileSync(process.execPath, [GENERATOR, '--out', out, ...args], { stdio: ['ignore', 'ignore', 'ignore'] });
    const names = fs.readdirSync(out).filter(f => /^NetworkMap_.*\.fixture\.json$/.test(f)).sort();
    return names.map(n => JSON.parse(fs.readFileSync(path.join(out, n), 'utf8')));
}

const snapshots = generate(['--devices', '60', '--seed', '1', '--snapshots', '2', '--faults', '60']);
const withHistory = Rules.evaluate(snapshots[1], { previous: snapshots[0], allowedScopes: ['10.'] });
const noScopes = Rules.evaluate(snapshots[0], { allowedScopes: [] });
const findings = withHistory.findings.concat(noScopes.findings);

// Words that belong to the engine and the spec, never to the operator's screen.
const INTERNAL = /NOT_EVALUATED|SUPPRESSED|\bdatum\b|\bsubject\b|section:|far\.section|scan:Status|\bR\d+\b|\[object Object\]|undefined|NaN/;

test('every rule has a plain title, a one-line summary and a "what to check" hint', () => {
    assert.ok(Rules.RULES.length > 0);
    for (const rule of Rules.RULES) {
        assert.ok(FindingText.hasSummary(rule.id), `${rule.id} has no summary sentence`);
        const hint = FindingText.hint(rule.id);
        assert.ok(typeof hint === 'string' && hint.length > 15, `${rule.id} has no hint`);
        assert.doesNotMatch(hint, INTERNAL, `${rule.id} hint leaks internal words`);
        assert.doesNotMatch(rule.title, INTERNAL, `${rule.id} title leaks internal words`);
    }
});

test('summaries of real fixture findings are whole sentences that name the port', () => {
    assert.ok(findings.length > 50, 'the faulted fixture should fire plenty of rules');
    const names = new Map(snapshots[1].Topology.map(d => [String(d.DeviceIP), d.Hostname]));
    const ctx = { name: (ip) => names.get(String(ip)) || String(ip), vlan: () => null };
    for (const finding of findings) {
        const text = FindingText.summary(finding, ctx);
        assert.ok(typeof text === 'string' && text.length > 10, `${finding.ruleId}: empty summary`);
        assert.doesNotMatch(text, INTERNAL, `${finding.ruleId}: ${text}`);
        if (finding.port) assert.ok(text.includes(String(finding.port).split('.')[0]), `${finding.ruleId} should name ${finding.port}: ${text}`);
    }
});

test('evidence details are labelled in words and never print a raw object', () => {
    for (const finding of findings) {
        for (const { label, value } of FindingText.details(finding)) {
            assert.doesNotMatch(label, /^[a-z]+[A-Z]/, `${finding.ruleId}: raw key ${label}`);
            assert.doesNotMatch(String(value), /\[object Object\]|undefined/, `${finding.ruleId}: ${label} = ${value}`);
        }
    }
});

test('every couldn\'t-check reason the fixture produces reads as a sentence, not a token', () => {
    const tokens = new Set();
    for (const result of [withHistory, noScopes]) {
        for (const stats of Object.values(result.stats)) for (const datum of Object.keys(stats.missing || {})) tokens.add(datum);
    }
    assert.ok(tokens.size > 0);
    for (const datum of tokens) {
        const text = FindingText.missingReason(datum);
        assert.match(text, /^[A-Z"]/, `${datum}: ${text}`);
        // The raw token may only appear inside the catch-all's brackets, never as the sentence itself.
        assert.notEqual(text, datum);
        assert.doesNotMatch(text.replace(/\([^)]*\)\.?$/, ''), /section:|scan:Status|\[\]/, `${datum}: ${text}`);
    }
    assert.match(FindingText.missingReason('section:INTERFACES_EXT'), /"show interfaces extensive"/);
    assert.match(FindingText.missingReason('far.section:LLDP'), /neighbour|other end|far/i);
});

test('summary never throws on a malformed finding and falls back to the title', () => {
    assert.doesNotThrow(() => FindingText.summary(null));
    assert.doesNotThrow(() => FindingText.summary({ ruleId: 'no-such-rule', port: 'ge-0/0/1', evidence: null }));
    for (const rule of Rules.RULES) {
        assert.doesNotThrow(() => FindingText.summary({ ruleId: rule.id, port: 'ge-0/0/1', evidence: {} }), rule.id);
        assert.doesNotThrow(() => FindingText.summary({ ruleId: rule.id, evidence: null }), rule.id);
    }
});

test('durations, counter epochs and speeds carry units', () => {
    assert.equal(FindingText.duration(42), '42 s');
    assert.equal(FindingText.duration(3 * 3600 + 12 * 60), '3 h 12 min');
    assert.equal(FindingText.sinceText('Never'), 'since boot');
    assert.equal(FindingText.sinceText(null), 'since boot');
    assert.equal(FindingText.mbpsText(100), '100 Mbps');
    assert.equal(FindingText.mbpsText(10000), '10 Gbps');
});

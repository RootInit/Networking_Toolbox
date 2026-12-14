// The rule engine's findings reaching the rest of the UI: the drawer's per-port index and badge, the
// Fleet Health cards, and the diagram's marked-device set. All three read diagnostics.js's helpers,
// which are absent whenever the visualizer is opened as a standalone file with no snapshot loaded -
// so the fallbacks are asserted here rather than left to a browser to discover.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

function lift(file, patterns, exports, params = [], args = []) {
    const src = fs.readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
    const body = patterns.map((re) => {
        const hit = src.match(re);
        assert.ok(hit, `${file} no longer contains ${re}`);
        return hit[0];
    }).concat(`return { ${exports.join(', ')} };`).join('\n');
    return new Function(...params, body)(...args);
}

function loadDrawer(win) {
    const window = Object.assign({
        asArray: (v) => (Array.isArray(v) ? v.filter(x => x !== null && x !== undefined) : (v === null || v === undefined ? [] : [v])),
        normalizePort: (p) => String(p || '').split('.')[0],
        formatAge: (ms) => {
            const day = Math.floor(ms / 86400000);
            if (day >= 1) return `${day} day${day === 1 ? '' : 's'} ago`;
            const min = Math.floor(ms / 60000);
            return min < 1 ? 'just now' : `${min} minute${min === 1 ? '' : 's'} ago`;
        },
    }, win || {});
    return lift('drawer.js', [
        /window\.durationWords = function[\s\S]*?\n\};/,
        /window\.inactiveForText = function[\s\S]*?\n\};/,
        /var FINDING_TIER = \{[^}]*\};/,
        /var FINDING_TIER_RANK = \{[^}]*\};/,
        /window\.deviceFindings = function[\s\S]*?\n\};/,
        /function groupFindingsByPort\(findings\)[\s\S]*?\n\}/,
        /function worstFindingTier\(findings\)[\s\S]*?\n\}/,
        /function findingEvidenceText\(evidence\)[\s\S]*?\n\}/,
        /function portFindingBadge\(findings\)[\s\S]*?\n\}/,
    ], [
        'deviceFindings: window.deviceFindings', 'groupFindingsByPort', 'worstFindingTier', 'findingEvidenceText',
        'portFindingBadge', 'durationWords: window.durationWords', 'inactiveForText: window.inactiveForText',
    ], ['window', 'esc', 'loadedSnapshots', 'activeSnapshotIndex'],
        [window, (x) => String(x), win && win.__snapshots, win && win.__index || 0]);
}

const FINDINGS = [
    { ruleId: 'dot1x-held', title: 'dot1x held', layer: 'L1', severity: 'error', port: 'ge-0/0/1', evidence: { supplicants: ['aa:bb'] } },
    { ruleId: 'autoneg-disabled', title: 'autoneg off', layer: 'L1', severity: 'info', port: 'ge-0/0/1.0', evidence: null },
    { ruleId: 'port-flapped-recently', title: 'flapped', layer: 'L1', severity: 'warning', port: 'ge-0/0/2', evidence: { seconds: 30 } },
    { ruleId: 'stp-topology-change-recent', title: 'topology change', layer: 'L2', severity: 'warning', port: null, evidence: {} },
];

test('groupFindingsByPort keys on the bare port and drops device-scoped findings', () => {
    const d = loadDrawer();
    const byPort = d.groupFindingsByPort(FINDINGS);
    assert.equal(byPort.size, 2);
    assert.deepEqual(byPort.get('ge-0/0/1').map(f => f.ruleId), ['dot1x-held', 'autoneg-disabled']);
    assert.deepEqual(byPort.get('ge-0/0/2').map(f => f.ruleId), ['port-flapped-recently']);
    assert.equal(d.groupFindingsByPort(null).size, 0);
});

test('worstFindingTier speaks for the worst severity on the port', () => {
    const d = loadDrawer();
    assert.equal(d.worstFindingTier(FINDINGS.slice(0, 2)), 'crit');
    assert.equal(d.worstFindingTier([FINDINGS[1], FINDINGS[2]]), 'warn');
    assert.equal(d.worstFindingTier([FINDINGS[1]]), 'neutral');
    assert.equal(d.worstFindingTier([]), null);
    assert.equal(d.worstFindingTier([{ severity: 'nonsense' }]), null);
});

test('portFindingBadge renders the count in the worst tier, or nothing at all', () => {
    const d = loadDrawer();
    const html = d.portFindingBadge(FINDINGS.slice(0, 2));
    assert.match(html, /diag-badge-port tier-crit/);
    assert.match(html, />2</);
    assert.equal(d.portFindingBadge([]), '');
});

const DEVICE = {
    DeviceIP: '10.20.1.10',
    Interfaces: [{ Port: 'ge-0/0/1' }, { Port: 'ge-0/0/1.0' }, { Port: 'ge-0/0/2' }, { Port: 'ge-0/0/3' }, null],
};

// The landed helper indexes by port: a null port answers with the device-scoped findings only.
function portIndexed(findings) {
    return (snapshot, ip, port) => (port === null || port === undefined)
        ? findings.filter(f => f.port === null || f.port === undefined)
        : findings.filter(f => String(f.port) === String(port));
}

test('deviceFindings degrades silently when the helper or the snapshot is absent', () => {
    assert.deepEqual(loadDrawer().deviceFindings(DEVICE), []);

    const noSnapshot = loadDrawer({ diagnosticsFindingsFor: portIndexed(FINDINGS), __snapshots: [] });
    assert.deepEqual(noSnapshot.deviceFindings(DEVICE), []);

    const throws = loadDrawer({
        diagnosticsFindingsFor: () => { throw new Error('half-initialised'); },
        __snapshots: [{ topology: [] }],
    });
    assert.deepEqual(throws.deviceFindings(DEVICE), []);

    const empty = loadDrawer({ diagnosticsFindingsFor: () => null, __snapshots: [{ topology: [] }] });
    assert.deepEqual(empty.deviceFindings(DEVICE), []);
    assert.deepEqual(empty.deviceFindings(null), []);
});

test('deviceFindings merges the device-scoped and per-port answers of the active snapshot', () => {
    const calls = [];
    const snapshots = [{ id: 'older' }, { id: 'active' }];
    const index = portIndexed(FINDINGS);
    const d = loadDrawer({
        diagnosticsFindingsFor: (...args) => { calls.push(args); return index(...args); },
        __snapshots: snapshots, __index: 1,
    });
    assert.deepEqual(d.deviceFindings(DEVICE).map(f => f.ruleId).sort(),
        ['autoneg-disabled', 'dot1x-held', 'port-flapped-recently', 'stp-topology-change-recent']);
    assert.deepEqual(calls.map(c => c[2]), [null, 'ge-0/0/1', 'ge-0/0/1.0', 'ge-0/0/2', 'ge-0/0/3']);
    assert.ok(calls.every(c => c[0] === snapshots[1] && c[1] === '10.20.1.10'));
});

test('deviceFindings returns one copy of a finding two queries both reach', () => {
    // A helper that answers a null port with everything - the other reading of the same contract -
    // must not make every port finding appear twice.
    const d = loadDrawer({
        diagnosticsFindingsFor: (snapshot, ip, port) => (port === null || port === undefined)
            ? FINDINGS
            : FINDINGS.filter(f => String(f.port) === String(port)),
        __snapshots: [{ topology: [] }],
    });
    assert.deepEqual(d.deviceFindings(DEVICE).map(f => f.ruleId),
        ['dot1x-held', 'autoneg-disabled', 'port-flapped-recently', 'stp-topology-change-recent']);
});

test('findingEvidenceText renders nulls, arrays and objects rather than [object Object]', () => {
    const d = loadDrawer();
    assert.equal(d.findingEvidenceText(null), '');
    assert.equal(d.findingEvidenceText({ a: null, b: [], c: [1, 2], d: { x: 1 }, e: 5 }),
        'a: null  ·  b: []  ·  c: 1, 2  ·  d: {"x":1}  ·  e: 5');
    // dot1x supplicants and MAC-table rows arrive as arrays of records.
    assert.equal(d.findingEvidenceText({ supplicants: [{ mac: 'aa', state: 'Held' }] }),
        'supplicants: {"mac":"aa","state":"Held"}');
});

test('Inactive for renders an interval, not an age', () => {
    const d = loadDrawer();
    assert.equal(d.inactiveForText({ Link: 'up' }), '-');
    assert.equal(d.inactiveForText({ Link: 'down' }), 'Unknown');
    assert.equal(d.inactiveForText({ Link: 'down', LastFlappedSeconds: 784 * 86400 }), '784 days');
    assert.equal(d.inactiveForText({ Link: 'down', LastFlappedSeconds: 3600 }), '60 minutes');
    // "just now" has no interval reading at all, so it is not merely de-suffixed.
    assert.equal(d.inactiveForText({ Link: 'down', LastFlappedSeconds: 5 }), 'less than a minute');
    assert.equal(d.durationWords(86400000), '1 day');
});

function loadDashboard() {
    return lift('dashboard.js', [
        /function findingCards\(counts\)[\s\S]*?\n\}/,
        /function diagnosticsCountsSafe\(snapshot\)[\s\S]*?\n\}/,
    ], ['findingCards', 'diagnosticsCountsSafe'], ['window'], [{}]);
}

test('findingCards renders nothing when the counts are unavailable', () => {
    const { findingCards } = loadDashboard();
    assert.deepEqual(findingCards(null), []);
    assert.deepEqual(findingCards(undefined), []);
});

test('findingCards tiers errors as critical and warnings as warn, and a zero as neither', () => {
    const { findingCards } = loadDashboard();
    assert.deepEqual(findingCards({ error: 3, warning: 7, info: 2 }), [
        { value: 3, label: 'Problems: Errors', tier: 'critical' },
        { value: 7, label: 'Problems: Warnings', tier: 'warn' },
    ]);
    assert.deepEqual(findingCards({ error: 0, warning: 0, info: 9 }), [
        { value: 0, label: 'Problems: Errors', tier: '' },
        { value: 0, label: 'Problems: Warnings', tier: '' },
    ]);
});

test('diagnosticsCountsSafe is null without a helper, a snapshot, or a usable answer', () => {
    const { diagnosticsCountsSafe } = loadDashboard();
    assert.equal(diagnosticsCountsSafe({ topology: [] }), null);
    assert.equal(diagnosticsCountsSafe(null), null);

    const withHelper = (fn) => lift('dashboard.js', [/function diagnosticsCountsSafe\(snapshot\)[\s\S]*?\n\}/],
        ['diagnosticsCountsSafe'], ['window'], [{ diagnosticsCounts: fn }]).diagnosticsCountsSafe;
    assert.equal(withHelper(() => null)({ topology: [] }), null);
    assert.equal(withHelper(() => { throw new Error('boom'); })({ topology: [] }), null);
    assert.deepEqual(withHelper(() => ({ error: 1, warning: 0, info: 0 }))({ topology: [] }),
        { error: 1, warning: 0, info: 0 });
});

function loadGraph(window, topology) {
    return lift('graph.js', [/function errorRuleTitles\(findings\)[\s\S]*?\n\}/,
        /function computeDiagnosticErrorIps\(\)[\s\S]*?\n\}/],
        ['computeDiagnosticErrorIps'], ['window', 'globalTopologyData'], [window, topology]);
}

const TOPOLOGY = [
    { DeviceIP: '10.20.1.10' }, { DeviceIP: '10.20.1.11' }, { DeviceIP: '10.20.1.12' }, null, {},
];

test('computeDiagnosticErrorIps marks only devices with an error-severity finding', () => {
    const byIp = {
        '10.20.1.10': FINDINGS,
        '10.20.1.11': [FINDINGS[2], FINDINGS[1]],
        '10.20.1.12': [],
    };
    const { computeDiagnosticErrorIps } = loadGraph(
        { deviceFindings: (device) => byIp[String(device.DeviceIP)] }, TOPOLOGY);
    const marked = computeDiagnosticErrorIps();
    assert.deepEqual(Array.from(marked.keys()), ['10.20.1.10']);
    // Each marked device keeps the titles of the error rules that marked it, for the border's tooltip.
    assert.deepEqual(marked.get('10.20.1.10'), ['dot1x held']);
});

test('computeDiagnosticErrorIps is empty when the drawer adapter is not loaded', () => {
    assert.equal(loadGraph({}, TOPOLOGY).computeDiagnosticErrorIps().size, 0);
    assert.equal(loadGraph({ deviceFindings: () => [] }, TOPOLOGY).computeDiagnosticErrorIps().size, 0);
    assert.equal(loadGraph({ deviceFindings: () => null }, TOPOLOGY).computeDiagnosticErrorIps().size, 0);
    assert.equal(loadGraph({ deviceFindings: () => FINDINGS }, null).computeDiagnosticErrorIps().size, 0);
});

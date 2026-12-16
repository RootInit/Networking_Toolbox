import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

// changes.js, the pure half: grouping the change reports by day, the plain-language items, the port
// flap count, the drawer's "Recent changes" lines and the unread count. Loaded without a document, so
// it exports only these functions.

const require = createRequire(import.meta.url);
const C = require('../changes.js');

const base = new Date(2026, 11, 15, 0, 0, 0, 0); // local midnight, 15 Dec 2026
const at = (dayOffset, h, m) => new Date(2026, 11, 15 + dayOffset, h, m, 0, 0).toISOString();
const NOW = new Date(2026, 11, 15, 16, 0, 0, 0).getTime();

function row(name, time, mode, counts, headline) {
  return { name, time, mode, counts: Object.assign({ error: 0, warning: 0, info: 0 }, counts || {}), highestSeverity: 'info', headline: headline || name, readable: true };
}
const P = (severity, code, device, ip, port, message) => ({ severity, code, device, ip, port, message });

test('rows are grouped by local day, newest day first and newest first within a day', () => {
  const rows = [
    row('ChangeReport_2026-12-13_101500.json', at(-2, 10, 15), 'crawl'),
    row('ChangeReport_2026-12-15_090500_quick.json', at(0, 9, 5), 'quick'),
    row('ChangeReport_2026-12-15_142000_quick.json', at(0, 14, 20), 'quick'),
    row('ChangeReport_2026-12-14_233000.json', at(-1, 23, 30), 'crawl'),
    row('ChangeReport_2026-12-14_000500_quick.json', at(-1, 0, 5), 'quick'),
  ];
  const g = C.groupByDay(rows, NOW);
  assert.deepEqual(g.map(x => x.label), ['Today', 'Yesterday', 'Sun 13 Dec 2026']);
  assert.deepEqual(g[0].rows.map(r => r.name), ['ChangeReport_2026-12-15_142000_quick.json', 'ChangeReport_2026-12-15_090500_quick.json']);
  assert.deepEqual(g[1].rows.map(r => r.name), ['ChangeReport_2026-12-14_233000.json', 'ChangeReport_2026-12-14_000500_quick.json']);
  assert.equal(g[2].rows.length, 1);
  // A row with no readable time is left out rather than filed under a made-up day.
  assert.equal(C.groupByDay([row('x', 'not a time', 'quick')], NOW).length, 0);
  assert.equal(C.whenText(Date.parse(at(0, 14, 5)), NOW), '14:05');
  assert.equal(C.whenText(Date.parse(at(-1, 9, 7)), NOW), '14 Dec 09:07');
  assert.ok(base.getTime() < NOW);
});

test('merging new rows keeps one row per name, newest first', () => {
  const a = [row('A', at(0, 9, 0), 'quick'), row('B', at(0, 8, 0), 'crawl')];
  const merged = C.mergeRows(a, [row('C', at(0, 10, 0), 'quick'), row('A', at(0, 9, 0), 'quick', { error: 1 })]);
  assert.deepEqual(merged.map(r => r.name), ['C', 'A', 'B']);
  assert.equal(merged[1].counts.error, 1, 'the newer copy of a row wins');
  assert.equal(C.newestTime(merged), at(0, 10, 0));
});

test('a report reads as plain-language items: problems with their severity, then the other changes no problem covers', () => {
  const report = {
    problems: [
      P('error', 'uplink-down', 'acc-1', '10.1.1.2', 'xe-0/1/0', 'Uplink was up and is now down.'),
      P('info', 'port-down', 'acc-1', '10.1.1.2', 'ge-0/0/12', 'Port was up and is now down (an endpoint switched off or unplugged).'),
      P('info', 'port-up', 'acc-1', '10.1.1.2', 'ge-0/0/3', 'Port was down and is up again.'),
      P('warning', 'new-device-not-scanned', 'acc-9', '10.1.1.9', null, 'New device found but not scanned: Timeout.'),
      P('error', 'alarm-new', 'core-1', '10.1.1.1', null, 'New chassis alarm [Major] FPC 1 PEM 0 Not Powered.'),
    ],
    devicesAdded: [{ ip: '10.1.1.9', name: 'acc-9', scanStatus: 'Timeout' }, { ip: '10.1.1.8', name: 'acc-8', scanStatus: 'Ok' }],
    scanStatusChanges: [{ ip: '10.1.1.7', name: 'acc-7', before: 'Timeout', now: 'Ok' }],
    configChanges: [{ device: 'core-1', ip: '10.1.1.1', linesAdded: 3, linesRemoved: 1, sections: [{ section: 'vlans' }, { section: 'interfaces' }] }],
    versionChanges: [{ device: 'acc-1', ip: '10.1.1.2', before: '21.4R3', now: '22.4R3' }],
    links: { added: [{ a: 'core-1', aPort: 'xe-0/2/0', b: 'acc-8', bPort: 'xe-0/1/0' }] },
  };
  const items = C.itemsOf(report);
  const by = code => items.filter(i => i.code === code);
  assert.equal(by('uplink-down')[0].text, 'Uplink xe-0/1/0 went down.');
  assert.match(by('uplink-down')[0].hint, /switch at the other end/);
  assert.equal(by('port-down')[0].text, 'Port ge-0/0/12 went down.');
  assert.equal(by('port-up')[0].text, 'Port ge-0/0/3 came back up.');
  assert.equal(by('alarm-new')[0].severity, 'error');
  assert.equal(by('device-added').length, 1, 'acc-9 is already a problem; only acc-8 is a plain change');
  assert.equal(by('device-added')[0].device, 'acc-8');
  assert.equal(by('scan-status')[0].text, 'Scanned Ok again (it was Timeout).');
  assert.equal(by('config-changed')[0].text, 'Configuration changed: 3 line(s) added, 1 removed (vlans, interfaces).');
  assert.equal(by('version-changed')[0].text, 'Junos changed from 21.4R3 to 22.4R3.');
  assert.equal(by('link-added')[0].text, 'New LLDP link xe-0/2/0 to acc-8 xe-0/1/0.');
  assert.ok(items.filter(i => ['device-added', 'config-changed', 'link-added'].includes(i.code)).every(i => i.severity === 'change'));
  assert.deepEqual(C.itemsOf(null), []);
});

test('filters: severity, crawl or quick, and a device search over the items', () => {
  const r = row('R', at(0, 14, 5), 'quick', { error: 1, info: 1 });
  const report = { problems: [P('error', 'uplink-down', 'acc-1', '10.1.1.2', 'xe-0/1/0', 'm'), P('info', 'port-down', 'acc-2', '10.1.1.3', 'ge-0/0/1', 'm')] };
  assert.equal(C.filterEntry(r, report, { severity: 'all', mode: 'all', device: '' }).length, 2);
  assert.equal(C.filterEntry(r, report, { severity: 'error', mode: 'all', device: '' }).length, 1);
  assert.equal(C.filterEntry(r, report, { severity: 'all', mode: 'crawl', device: '' }), null);
  assert.equal(C.filterEntry(row('W', at(0, 1, 0), 'crawl', { info: 2 }), { problems: [] }, { severity: 'warning', mode: 'all' }), null);
  assert.deepEqual(C.filterEntry(r, report, { device: 'ACC-2' }).map(i => i.device), ['acc-2']);
  assert.deepEqual(C.filterEntry(r, report, { device: '10.1.1.2' }).map(i => i.port), ['xe-0/1/0']);
  assert.deepEqual(C.filterEntry(r, report, { device: 'ge-0/0/1' }).map(i => i.device), ['acc-2']);
  assert.equal(C.filterEntry(r, report, { device: 'nope' }), null);
  // Not loaded yet: judged on the summary, and left out of a device search that needs the items.
  assert.deepEqual(C.filterEntry(r, null, { severity: 'error' }), []);
  assert.equal(C.filterEntry(r, null, { device: 'acc' }), null);
});

// ge-0/0/12 on acc-1 bounces twice, its uplink once, a port on acc-2 goes down once and stays down.
const flapEntries = [
  { row: row('1', at(0, 14, 5), 'quick'), report: { problems: [P('info', 'port-down', 'acc-1', '10.1.1.2', 'ge-0/0/12', 'Port was up and is now down.'), P('info', 'port-down', 'acc-2', '10.1.1.3', 'ge-0/0/4', 'x')] } },
  { row: row('2', at(0, 14, 20), 'quick'), report: { problems: [P('info', 'port-up', 'acc-1', '10.1.1.2', 'ge-0/0/12', 'Port was down and is up again.'), P('error', 'uplink-down', 'acc-1', '10.1.1.2', 'xe-0/1/0', 'Uplink was up and is now down.')] } },
  { row: row('3', at(0, 14, 35), 'quick'), report: { problems: [P('info', 'port-down', 'acc-1', '10.1.1.2', 'ge-0/0/12', 'x'), P('info', 'port-up', 'acc-1', '10.1.1.2', 'xe-0/1/0', 'Uplink was down and is up again.')] } },
  { row: row('4', at(0, 14, 50), 'crawl'), report: { problems: [P('info', 'port-up', 'acc-1', '10.1.1.2', 'ge-0/0/12', 'Port was down and is up again.'), P('info', 'port-disabled', 'acc-1', '10.1.1.2', 'ge-0/0/30', 'x')] } },
];

test('flaps: up/down transitions are counted per port across the reports, most first, with what to check', () => {
  const flaps = C.countFlaps(flapEntries.slice().reverse());
  assert.deepEqual(flaps.map(f => f.port), ['ge-0/0/12', 'xe-0/1/0'], 'a single down and an admin disable are not flaps');
  assert.deepEqual([flaps[0].downs, flaps[0].ups, flaps[0].transitions], [2, 2, 4]);
  assert.equal(C.flapText(flaps[0], NOW), 'Port ge-0/0/12 went down twice and came back twice between 14:05 and 14:50.');
  assert.match(C.flapHint(flaps[0]), /cabling, or the device on the other end/);
  assert.equal(flaps[1].uplink, true);
  assert.equal(C.flapText(flaps[1], NOW), 'Uplink xe-0/1/0 went down once and came back once between 14:20 and 14:35.');
  assert.match(C.flapHint(flaps[1]), /switch at the other end/);
  assert.equal(C.countFlaps(flapEntries, { min: 4 }).length, 1);
  assert.equal(C.countFlaps(flapEntries, { top: 1 }).length, 1);
  assert.deepEqual(C.countFlaps([]), []);
  assert.equal(C.flapSummary(flaps[0], NOW), 'went down twice and came back twice between 14:05 and 14:50.');
  // Reported down in report after report, never back up: not a flap.
  const stuck = [1, 2, 3].map(i => ({ row: row(String(i), at(0, 14, i), 'quick'), report: { problems: [P('info', 'port-down', 'acc-3', '10.1.1.4', 'ge-0/0/9', 'x')] } }));
  assert.deepEqual(C.countFlaps(stuck), []);
});

test('the drawer lines pair a down with the next up: "went down 14:05, came back 14:20", newest first', () => {
  const lines = C.deviceRecentChanges(flapEntries, '10.1.1.2', NOW, 8);
  assert.deepEqual(lines.map(l => l.text), [
    'Port ge-0/0/12 went down 14:35, came back 14:50.',
    '14:50 - x',
    'Uplink xe-0/1/0 went down 14:20, came back 14:35.',
    'Port ge-0/0/12 went down 14:05, came back 14:20.',
  ]);
  assert.equal(C.deviceRecentChanges(flapEntries, '10.1.1.3', NOW, 8)[0].text, 'Port ge-0/0/4 went down 14:05.');
  assert.equal(C.deviceRecentChanges(flapEntries, '10.1.1.2', NOW, 2).length, 2);
  assert.deepEqual(C.deviceRecentChanges(flapEntries, '10.9.9.9', NOW, 8), []);
  // An up with no down before it in the loaded reports stands alone.
  assert.equal(C.deviceRecentChanges(flapEntries.slice(1, 2), '10.1.1.2', NOW, 8).find(l => l.port === 'ge-0/0/12').text, 'Port ge-0/0/12 came back up 14:20.');
});

test('unread: rows newer than the last look, and whether any of them has an error', () => {
  const rows = [row('a', at(0, 9, 0), 'quick', { info: 1 }), row('b', at(0, 10, 0), 'quick', { error: 2 }), row('c', at(0, 11, 0), 'crawl', { warning: 1 })];
  assert.deepEqual(C.unreadState(rows, at(0, 9, 30)), { count: 2, hasError: true });
  assert.deepEqual(C.unreadState(rows, at(0, 10, 0)), { count: 1, hasError: false });
  assert.deepEqual(C.unreadState(rows, at(0, 11, 0)), { count: 0, hasError: false });
  assert.deepEqual(C.unreadState(rows, null), { count: 0, hasError: false }, 'never looked: nothing counts as unread');
});

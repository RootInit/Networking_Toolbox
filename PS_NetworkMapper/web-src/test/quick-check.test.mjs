import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// The quick check in the viewer: the crawl-age badge wording (utils.js), keeping quick-check
// snapshots from piling up in memory (utils.js), and the Settings > Scheduled crawls panel rows and
// form fields (schedule.js). utils.js and schedule.js are classic scripts, so a minimal window and DOM
// are shimmed before they load.

function makeElement(tag) {
  const el = {
    tagName: String(tag).toUpperCase(), children: [], attributes: {}, style: {}, listeners: {},
    className: '', parent: null, _text: '', value: '', checked: false,
    get id() { return this.attributes.id || ''; },
    set textContent(v) { this._text = String(v); this.children = []; },
    get textContent() { return this._text + this.children.map(c => c.textContent).join(''); },
    set innerHTML(v) { throw new Error('innerHTML must not be used'); },
    setAttribute(name, value) { this.attributes[name] = String(value); },
    getAttribute(name) { return this.attributes[name]; },
    appendChild(child) { child.parent = this; this.children.push(child); return child; },
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
    all() { return [this].concat(...this.children.map(c => c.all())); },
  };
  return el;
}

const elements = {};
global.document = {
  readyState: 'complete', createElement: makeElement, addEventListener: () => {},
  getElementById: (id) => elements[id] || null,
};
global.window = global.window || {};
Object.assign(global.window, {
  addEventListener: () => {}, location: { href: 'http://localhost/' },
  PSNM_SCHEDULE_NO_AUTOSTART: true, isFileOrigin: false, setStatus: () => {},
  loadSettings: () => ({ crawlAgeFreshMin: 60, crawlAgeStaleMin: 1440 }),
});
await import('../utils.js');
await import('../schedule.js');
const W = global.window;
const S = W.PsnmSchedule;

const local = (h, m, d = 15) => new Date(2026, 11, d, h, m, 0).getTime();

test('badge: a quick-check snapshot says when the status was updated and how old the full details are', () => {
  const now = local(12, 8);
  const info = { Mode: 'quick', DetailsFrom: new Date(local(11, 30)).toISOString(), BaseSnapshot: 'NetworkMap_2026-12-15_113000.json' };
  assert.equal(W.quickCheckAgeText(local(12, 5), now, info), 'Status updated 12:05 (quick check, 3 minutes ago) - full details from 11:30');
  // Details from another day carry the date.
  const older = { Mode: 'quick', DetailsFrom: new Date(local(23, 45, 14)).toISOString() };
  assert.equal(W.quickCheckAgeText(local(12, 5), now, older), 'Status updated 12:05 (quick check, 3 minutes ago) - full details from 14 Dec 23:45');
  // No usable DetailsFrom: the second half is left out rather than guessed.
  assert.equal(W.quickCheckAgeText(local(12, 8), now, { Mode: 'quick' }), 'Status updated 12:08 (quick check, just now)');
});

test('badge: renderCrawlAge uses the quick wording only for a quick snapshot; a crawl reads "Crawled ..." in the same time format', () => {
  const badge = makeElement('div');
  elements['crawl-age-badge'] = badge;
  const realSetInterval = global.setInterval;
  const realNow = Date.now;
  global.setInterval = () => 0;
  try {
    // A fixed clock just after midnight: the check ran 2 minutes ago, yesterday, so both times carry
    // their date. (Read from the wall clock, this test failed every night between 00:00 and 00:02.)
    const now = local(0, 1, 16);
    Date.now = () => now;
    const ts = new Date(now - 2 * 60000).toISOString();
    W.renderCrawlAge(ts, { Mode: 'quick', DetailsFrom: new Date(now - 50 * 60000).toISOString() });
    assert.equal(badge.textContent, 'Status updated 15 Dec 23:59 (quick check, 2 minutes ago) - full details from 15 Dec 23:11');
    assert.equal(badge.className, 'crawl-age fresh');
    // Same day: times only.
    Date.now = () => local(12, 8, 16);
    W.renderCrawlAge(new Date(local(12, 6, 16)).toISOString(), { Mode: 'quick', DetailsFrom: new Date(local(11, 18, 16)).toISOString() });
    assert.equal(badge.textContent, 'Status updated 12:06 (quick check, 2 minutes ago) - full details from 11:18');
    Date.now = () => now;
    W.renderCrawlAge(ts, { Mode: 'warm', TotalSeconds: 100 });
    assert.equal(badge.textContent, 'Crawled 15 Dec 23:59 (2 minutes ago)');
    assert.match(badge.title, /^Recent: green while under 60 min old, amber until 1440 min, then red/);
    W.renderCrawlAge(ts);
    assert.match(badge.textContent, /^Crawled /);
    // Text only: a hostile value in CrawlInfo cannot become markup (the badge is set through textContent).
    W.renderCrawlAge(ts, { Mode: 'quick', DetailsFrom: '<img src=x onerror=alert(1)>' });
    assert.doesNotMatch(badge.textContent, /<img/);
  } finally {
    global.setInterval = realSetInterval;
    Date.now = realNow;
    delete elements['crawl-age-badge'];
  }
});

test('loaded snapshots: quick checks older than the newest crawl are dropped, then all but the newest 3', () => {
  const snap = (name, h, m, mode) => ({ sourceFile: name, scanTimestamp: new Date(local(h, m)).toISOString(), crawlInfo: mode ? { Mode: mode } : null });
  const list = [
    snap('crawl-0900', 9, 0, 'warm'), snap('quick-0905', 9, 5, 'quick'), snap('crawl-1000', 10, 0, 'full'),
    snap('quick-1005', 10, 5, 'quick'), snap('quick-1010', 10, 10, 'quick'), snap('quick-1015', 10, 15, 'quick'), snap('quick-1020', 10, 20, 'quick'),
    snap('old-file', 8, 0, null),
  ];
  const kept = W.trimQuickSnapshots(list, 3).map(s => s.sourceFile);
  assert.deepEqual(kept, ['crawl-0900', 'crawl-1000', 'quick-1010', 'quick-1015', 'quick-1020', 'old-file']);
  assert.deepEqual(W.trimQuickSnapshots([snap('a', 9, 0, 'warm')], 3).map(s => s.sourceFile), ['a']);
  assert.equal(W.isQuickCheckInfo({ Mode: 'quick' }), true);
  assert.equal(W.isQuickCheckInfo({ Mode: 'warm' }), false);
  assert.equal(W.isQuickCheckInfo(null), false);
});

test('schedule: quick check is validated like the server (off by default, 2-60 minutes, no start switch needed)', () => {
  const d = S.defaultSchedule();
  assert.equal(d.quickCheck, false);
  assert.equal(d.quickEveryMinutes, 5);
  assert.deepEqual(S.validateSchedule({ quickCheck: true, quickEveryMinutes: 2 }).value.quickEveryMinutes, 2);
  assert.equal(S.validateSchedule({ quickCheck: true, quickEveryMinutes: 60 }).value.quickCheck, true);
  for (const bad of [{ quickEveryMinutes: 1 }, { quickEveryMinutes: 61 }, { quickEveryMinutes: 2.5 }, { quickEveryMinutes: '5' }, { quickCheck: 'yes' }]) {
    assert.ok(S.validateSchedule(bad).error, JSON.stringify(bad));
  }
  assert.match(S.validateSchedule({ quickEveryMinutes: 90 }).error, /2 to 60/);
});

test('schedule: the quick-check fields read from and fill the form', () => {
  const ids = ['schedule-enabled', 'schedule-mode', 'schedule-every', 'schedule-unit', 'schedule-dailyAt', 'schedule-crawlType', 'schedule-startIp', 'schedule-quickCheck', 'schedule-quickEveryMinutes'];
  const els = {};
  for (const id of ids) { els[id] = makeElement('input'); els[id].setAttribute('id', id); }
  const get = (id) => els[id] || null;
  S.populateScheduleForm({ quickCheck: true, quickEveryMinutes: 7 }, get, '');
  assert.equal(els['schedule-quickCheck'].checked, true);
  assert.equal(els['schedule-quickEveryMinutes'].value, '7');
  els['schedule-every'].value = '6'; els['schedule-mode'].value = 'interval'; els['schedule-unit'].value = 'hours';
  els['schedule-crawlType'].value = 'normal'; els['schedule-dailyAt'].value = '02:30';
  const r = S.readScheduleForm(get);
  assert.equal(r.value.quickCheck, true);
  assert.equal(r.value.quickEveryMinutes, 7);
  els['schedule-quickEveryMinutes'].value = 'often';
  assert.match(S.readScheduleForm(get).error, /^Scheduled crawls: Quick check every/);
  els['schedule-quickEveryMinutes'].value = '1';
  assert.match(S.readScheduleForm(get).error, /2 to 60/);
});

test('panel: last quick check shows time, result, duration and how many switches answered', () => {
  const now = local(12, 10);
  const at = (h, m) => new Date(local(h, m)).toISOString();
  assert.equal(S.describeLastQuick(null, now), 'None yet since the mapper started');
  assert.equal(S.describeLastQuick({ result: 'running', startedAt: at(12, 9) }, now), 'Running now (started today at 12:09)');
  assert.equal(S.describeLastQuick({ result: 'ok', finishedAt: at(12, 5), durationSeconds: 18.4, checkedCount: 40, failedCount: 0 }, now),
    'Finished OK today at 12:05 - took 18 s, 40 switches');
  assert.equal(S.describeLastQuick({ result: 'problems', finishedAt: at(12, 5), durationSeconds: 61, checkedCount: 40, failedCount: 2, hasProblems: true, changes: '1 problem(s) (1 error, 0 warning).' }, now),
    'Finished with problems today at 12:05 - took 1 min 1 s, 40 switches checked, 2 did not answer. Changes: 1 problem(s) (1 error, 0 warning).');
  assert.equal(S.describeLastQuick({ result: 'failed', finishedAt: at(12, 5), reason: 'there is no snapshot yet - run a crawl first' }, now),
    'Failed today at 12:05. there is no snapshot yet - run a crawl first');
  assert.equal(S.describeNextQuick({ schedule: { quickCheck: false } }, now), 'Off');
  assert.equal(S.describeNextQuick({ schedule: { quickCheck: true }, quickNextRunAt: at(12, 15) }, now), 'today at 12:15 (in 5 min)');
});

test('panel: the status box adds the quick-check rows only when quick checks are on or have run, as text', () => {
  const box = makeElement('div');
  const now = local(12, 8);
  S.renderStatus(box, { schedule: { enabled: false, quickCheck: false }, lastRun: null }, now);
  assert.doesNotMatch(box.textContent, /quick check/i);
  S.renderStatus(box, {
    schedule: { enabled: false, quickCheck: true }, quickNextRunAt: null,
    quickLastRun: { result: 'ok', finishedAt: new Date(local(12, 5)).toISOString(), durationSeconds: 20, checkedCount: 3, failedCount: 0 },
    quickLastSkip: { at: null, reason: '<b>A network scan</b> is running, so this quick check was skipped.' },
  }, now);
  assert.match(box.textContent, /Next quick checkNot planned/);
  assert.match(box.textContent, /Last quick checkFinished OK today at 12:05 - took 20 s, 3 switches/);
  assert.match(box.textContent, /Last quick check skipped<b>A network scan<\/b> is running/);
  assert.ok(box.all().every(e => e.tagName !== 'B'), 'server text stays text');
});

test('pick-up: the newest finished run wins, crawl or quick check, and a running quick check is followed', () => {
  const st = {
    lastRun: { finishedAt: '2026-12-15T10:00:00Z', outputFile: 'NetworkMap_2026-12-15_100000.json' },
    quickLastRun: { finishedAt: '2026-12-15T10:05:00Z', outputFile: 'NetworkMap_2026-12-15_100500_quick.json' },
  };
  assert.equal(S.newestOutput(st), 'NetworkMap_2026-12-15_100500_quick.json');
  const a = S.pickUpAction('NetworkMap_2026-12-15_100000.json', st, ['NetworkMap_2026-12-15_100000.json'], false);
  assert.deepEqual(a, { follow: true, seen: 'NetworkMap_2026-12-15_100500_quick.json' });
  assert.equal(S.pickUpAction(a.seen, { scanRunningScheduled: true, quickRunning: true }, [], false).follow, true);
});

test('viewer source: the quick-check form fields exist, the badge gets CrawlInfo, scan-network names quick checks', () => {
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  for (const id of ['schedule-quickCheck', 'schedule-quickEveryMinutes']) assert.ok(html.includes('id="' + id + '"'), id);
  assert.match(html, /one login per switch/);
  const app = fs.readFileSync(new URL('../app.js', import.meta.url), 'utf8');
  assert.match(app, /window\.renderCrawlAge\(snapshot\.scanTimestamp, snapshot\.crawlInfo\)/);
  assert.match(app, /crawlInfo: crawlInfo, topology: data\.Topology/);
  assert.match(app, /window\.trimQuickSnapshots\(kept\.concat\(newSnapshots\), 3\)/);
  const scan = fs.readFileSync(new URL('../scan-network.js', import.meta.url), 'utf8');
  assert.match(scan, /status\.quick \? 'Quick check running\.\.\.'/);
  assert.match(scan, /Quick check done - /);
});

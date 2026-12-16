import { test } from 'node:test';
import assert from 'node:assert/strict';

// changes.js on a page: the Change history tab, its unread badge, the 15 s poll of
// /api/changes/latest-stamp, the links into the device drawer and the drawer's "Recent changes".
// A classic script that writes onto `window`, so a minimal window and DOM are shimmed before it loads;
// innerHTML throws, so every string has to go through textContent.

function makeElement(tag) {
  const el = {
    tagName: String(tag).toUpperCase(), children: [], attributes: {}, style: {}, dataset: {}, listeners: {},
    className: '', parent: null, _text: '', value: '', selected: false,
    get id() { return this.attributes.id || ''; },
    set textContent(v) { this._text = String(v); this.children = []; },
    get textContent() { return this._text + this.children.map(c => c.textContent).join(''); },
    set innerHTML(v) { throw new Error('innerHTML must not be used'); },
    setAttribute(name, value) { this.attributes[name] = String(value); },
    getAttribute(name) { return this.attributes[name]; },
    appendChild(child) { child.parent = this; this.children.push(child); return child; },
    removeChild(child) { this.children = this.children.filter(c => c !== child); child.parent = null; return child; },
    get parentNode() { return this.parent; },
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
    fire(type, ev) { (this.listeners[type] || []).forEach(fn => fn(ev || { preventDefault() {} })); },
    get classList() {
      const self = this;
      return {
        contains: c => String(self.className).split(/\s+/).includes(c),
        add: c => { if (!this.contains(c)) self.className = (self.className + ' ' + c).trim(); },
      };
    },
    all() { return [this].concat(...this.children.map(c => (c.all ? c.all() : [c]))); },
    find(pred) { return this.all().filter(pred); },
  };
  return el;
}
const textNode = (t) => ({ textContent: String(t), all() { return [this]; } });

const elements = {};
function add(id, tag = 'div') { const e = makeElement(tag); e.setAttribute('id', id); elements[id] = e; return e; }
const tabBtn = add('btn-analysis-tab-changes');
const centerBtn = add('btn-center-view-analysis');
const analysisView = add('analysisview');
const tabPane = add('analysis-tab-changes');
const content = add('changes-content');
const drawer = add('drawer-recent-changes');
analysisView.style.display = 'none';

const store = {};
global.document = {
  readyState: 'complete', hidden: false,
  createElement: makeElement, createTextNode: textNode, addEventListener: () => {},
  // Elements built by changes.js (chg-live, ...) are found in the content tree, as in a page.
  getElementById: (id) => elements[id] || content.find(e => e.id === id)[0] || null,
};
const goCalls = [];
global.window = {
  PSNM_CHANGES_NO_AUTOSTART: true, isFileOrigin: false,
  localStorage: { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } },
  readApiError: async (resp) => 'HTTP ' + resp.status,
  goToSearchResult: (...args) => goCalls.push(args),
};
global.activeSnapshotIndex = 0;
global.deviceByIp = new Map([['10.1.1.1', { Hostname: 'core-1' }], ['10.1.1.8', { Hostname: 'acc-8' }]]);
global.currentSelectedNodeData = null;

// A fixed clock: the reports are from "today" at 00:05-00:40, and the view words a time from today
// without its date. Read from the wall clock, a run that crossed midnight would see them as yesterday.
const today = (h, m) => new Date(2026, 11, 15, h, m, 0).toISOString();
const fixedNow = new Date(2026, 11, 15, 1, 0, 0).getTime();
Date.now = () => fixedNow;
const P = (severity, code, device, ip, port, message) => ({ severity, code, device, ip, port, message });
const reports = {
  'ChangeReport_A_quick.json': { row: { name: 'ChangeReport_A_quick.json', time: today(0, 5), mode: 'quick', counts: { error: 0, warning: 0, info: 1 }, headline: '1 port(s) newly down.' },
    body: { mode: 'quick', problems: [P('info', 'port-down', 'acc-1 <img src=x onerror=alert(1)>', '10.1.1.2', 'ge-0/0/12', 'Port was up and is now down.')] } },
  'ChangeReport_B_quick.json': { row: { name: 'ChangeReport_B_quick.json', time: today(0, 20), mode: 'quick', counts: { error: 0, warning: 0, info: 1 }, headline: '1 port(s) back up.' },
    body: { mode: 'quick', problems: [P('info', 'port-up', 'acc-1 <img src=x onerror=alert(1)>', '10.1.1.2', 'ge-0/0/12', 'Port was down and is up again.')] } },
};
let listed = ['ChangeReport_A_quick.json', 'ChangeReport_B_quick.json'];
const calls = [];
// The fake /api/changes/batch, like lib/WebChanges.ps1: names that are gone are "missing", a body of
// null is "unreadable", and past fake.maxPerReply reports the rest are "remaining" (the size cap).
const fake = { maxPerReply: Infinity, unreadable: new Set(), missing: new Set() };
const batchNames = (url) => (new URL('http://x' + url).searchParams.get('names') || '').split(',').filter(Boolean);
global.fetch = (url) => {
  calls.push(url);
  const json = (o, status = 200) => Promise.resolve(new Response(JSON.stringify(o), { status }));
  if (url.startsWith('/api/changes/latest-stamp')) {
    const newest = listed.map(n => reports[n].row).sort((a, b) => Date.parse(b.time) - Date.parse(a.time))[0];
    return json({ name: newest.name, time: newest.time, count: listed.length });
  }
  if (url.startsWith('/api/changes?')) {
    const since = new URL('http://x' + url).searchParams.get('since');
    const rows = listed.map(n => reports[n].row).filter(r => !since || Date.parse(r.time) > Date.parse(since));
    return json({ reports: rows, total: rows.length, latest: null });
  }
  if (url.startsWith('/api/changes/batch?')) {
    const names = [...new Set(batchNames(url))];
    if (!names.length || names.length > 50) return json({ error: 'bad names' }, 400);
    const out = { reports: {}, missing: [], unreadable: [], remaining: [] };
    let sent = 0;
    for (const n of names) {
      if (out.remaining.length) { out.remaining.push(n); continue; }
      if (!reports[n] || fake.missing.has(n)) { out.missing.push(n); continue; }
      if (reports[n].body === null || fake.unreadable.has(n)) { out.unreadable.push(n); continue; }
      if (sent >= fake.maxPerReply) { out.remaining.push(n); continue; }
      out.reports[n] = reports[n].body;
      sent++;
    }
    return json(out);
  }
  return json({ error: 'no such route: ' + url }, 404);
};

await import('../changes.js');
const C = global.window.PsnmChanges;

function badge(btn) { return btn.children.find(c => String(c.className).includes('chg-unread')); }

test('start-up: lists the reports, loads each one, shows the tab; a first visit has nothing unread', async () => {
  await C.init();
  assert.equal(calls[0], '/api/changes?limit=200');
  assert.deepEqual(calls.slice(1), ['/api/changes/batch?names=ChangeReport_B_quick.json,ChangeReport_A_quick.json']);
  assert.equal(tabBtn.style.display, '');
  assert.equal(C.state.rows.length, 2);
  assert.equal(badge(tabBtn).style.display, 'none');
  assert.equal(store[C.SEEN_KEY], reports['ChangeReport_B_quick.json'].row.time);
});

test('the drawer: one line per bounce, in words, through textContent', () => {
  C.renderDrawerSection('10.1.1.2');
  assert.equal(drawer.style.display, '');
  assert.match(drawer.textContent, /Recent changes/);
  assert.match(drawer.textContent, /Port ge-0\/0\/12 went down 00:05, came back 00:20\./);
  C.renderDrawerSection('10.1.1.99');
  assert.match(drawer.textContent, /Nothing changed on this switch in the 2 loaded change reports\./);
});

test('a new report found by the poll: fetched with since, counted unread on both buttons, red when it has an error', async () => {
  reports['ChangeReport_C.json'] = { row: { name: 'ChangeReport_C.json', time: today(0, 30), mode: 'crawl', counts: { error: 1, warning: 0, info: 0 }, headline: '1 problem(s) (1 error, 0 warning).' },
    body: { mode: 'crawl', problems: [P('error', 'uplink-down', 'core-1', '10.1.1.1', 'xe-0/1/0', 'Uplink was up and is now down.')],
      links: { added: [{ a: 'core-1', aPort: 'xe-0/2/0', b: 'acc-8', bPort: 'xe-0/1/0' }] } } };
  listed.push('ChangeReport_C.json');
  calls.length = 0;
  await C.poll();
  assert.equal(calls[0], '/api/changes/latest-stamp');
  assert.equal(calls[1], '/api/changes?limit=200&since=' + encodeURIComponent(reports['ChangeReport_B_quick.json'].row.time));
  // Only the new report is asked for; the two already loaded are not fetched again.
  assert.deepEqual(calls.slice(2), ['/api/changes/batch?names=ChangeReport_C.json']);
  for (const btn of [tabBtn, centerBtn]) {
    assert.equal(badge(btn).textContent, '1');
    assert.equal(badge(btn).style.display, '');
    assert.match(badge(btn).className, /has-error/);
  }
  // Nothing new: one cheap request and no list fetch.
  calls.length = 0;
  await C.poll();
  assert.deepEqual(calls, ['/api/changes/latest-stamp']);
});

test('opening the tab paints the timeline and marks everything read', () => {
  analysisView.style.display = '';
  tabPane.className = 'analysis-tab-content active';
  C.onShown();
  assert.equal(badge(tabBtn).style.display, 'none');
  assert.equal(badge(centerBtn).style.display, 'none');
  const text = content.textContent;
  assert.match(text, /Today/);
  assert.match(text, /Crawl/);
  assert.match(text, /Quick check/);
  assert.match(text, /1 error/);
  assert.match(text, /Ports going up and down/);
  assert.match(text, /port ge-0\/0\/12 went down once and came back once between 00:05 and 00:20\./);
  assert.match(text, /What to check: For a port, check the cabling/);
  const entries = content.find(e => String(e.className).startsWith('chg-entry'));
  assert.equal(entries.length, 3);
  assert.match(entries[0].className, /chg-has-error/, 'the newest entry has an error and is highlighted');
});

test('expanding an entry lists its items; a port link opens the drawer at the port, a device link at the switch', () => {
  const head = content.find(e => e.className === 'chg-head')[0];
  head.fire('click');
  const items = content.find(e => String(e.className).startsWith('chg-item '));
  assert.ok(items.length >= 2);
  assert.match(content.textContent, /Uplink xe-0\/1\/0 went down\./);
  assert.match(content.textContent, /switch at the other end/);
  assert.match(content.textContent, /New LLDP link xe-0\/2\/0 to acc-8 xe-0\/1\/0\./);
  const timeline = content.find(e => e.id === 'chg-timeline')[0];
  const portA = timeline.find(e => String(e.className).includes('chg-port'))[0];
  portA.fire('click');
  assert.deepEqual(goCalls.pop(), ['10.1.1.1', 'tab-interfaces', 0, { port: 'xe-0/1/0' }]);
  const devA = timeline.find(e => String(e.className).includes('chg-dev') && e.tagName === 'A')[0];
  devA.fire('click');
  assert.deepEqual(goCalls.pop(), ['10.1.1.1', null, 0]);
});

test('opening an entry repaints that entry only: the filters and the other entries are the same elements, so focus stays put', () => {
  const device = content.find(e => e.id === 'chg-filter-device')[0];
  const heads = content.find(e => e.className === 'chg-head');
  heads[1].fire('keydown', { key: 'Enter', preventDefault() {} });
  assert.equal(heads[1].getAttribute('aria-expanded'), 'true');
  assert.equal(content.find(e => e.id === 'chg-filter-device')[0], device);
  assert.deepEqual(content.find(e => e.className === 'chg-head'), heads);
  heads[1].fire('keydown', { key: ' ', preventDefault() {} });
  assert.equal(heads[1].getAttribute('aria-expanded'), 'false');
  // A new report arriving repaints the timeline, not the controls.
  device.value = 'acc'; device.fire('input');
  C.render();
  assert.equal(content.find(e => e.id === 'chg-filter-device')[0], device);
  device.value = ''; device.fire('input');
});

test('filters: errors only, quick checks only, and a device search', () => {
  const sev = content.find(e => e.id === 'chg-filter-severity')[0];
  sev.value = 'error'; sev.fire('change');
  assert.equal(content.find(e => String(e.className).startsWith('chg-entry')).length, 1);
  const sev2 = content.find(e => e.id === 'chg-filter-severity')[0];
  sev2.value = 'all'; sev2.fire('change');
  const mode = content.find(e => e.id === 'chg-filter-mode')[0];
  mode.value = 'quick'; mode.fire('change');
  assert.equal(content.find(e => String(e.className).startsWith('chg-entry')).length, 2);
  const mode2 = content.find(e => e.id === 'chg-filter-mode')[0];
  mode2.value = 'all'; mode2.fire('change');
  const dev = content.find(e => e.id === 'chg-filter-device')[0];
  dev.value = 'core-1'; dev.fire('input');
  assert.equal(content.find(e => String(e.className).startsWith('chg-entry')).length, 1);
  dev.value = 'nothing-here'; dev.fire('input');
  assert.match(content.textContent, /No change report matches the filters\./);
});

test('host names with markup stay text: no element is built from report content', () => {
  C.state.filters.device = '';
  C.render();
  const head = content.find(e => e.className === 'chg-head').find(h => /back up/.test(h.textContent));
  head.fire('click');
  assert.match(content.textContent, /acc-1 <img src=x onerror=alert\(1\)>/);
  assert.equal(content.find(e => e.tagName === 'IMG').length, 0);
});

test('a report pruned before it was fetched is dropped from the list', async () => {
  reports['ChangeReport_D_quick.json'] = { row: { name: 'ChangeReport_D_quick.json', time: today(0, 40), mode: 'quick', counts: { error: 0, warning: 1, info: 0 }, headline: 'x' }, body: null };
  listed.push('ChangeReport_D_quick.json');
  fake.missing.add('ChangeReport_D_quick.json');
  await C.poll();
  fake.missing.delete('ChangeReport_D_quick.json');
  assert.equal(C.state.rows.some(r => r.name === 'ChangeReport_D_quick.json'), false);
});

test('a report cut short is shown as unreadable, like a listed unreadable one, and not asked for again', async () => {
  reports['ChangeReport_E_quick.json'] = { row: { name: 'ChangeReport_E_quick.json', time: today(0, 45), mode: 'quick', counts: { error: 0, warning: 0, info: 1 }, headline: 'cut short' }, body: null };
  listed.push('ChangeReport_E_quick.json');
  calls.length = 0;
  await C.poll();
  const row = C.state.rows.find(r => r.name === 'ChangeReport_E_quick.json');
  assert.ok(row);
  assert.equal(row.readable, false);
  assert.equal(calls.filter(u => u.startsWith('/api/changes/batch')).length, 1);
  C.render();
  const head = content.find(e => e.className === 'chg-head').find(h => /cut short/.test(h.textContent));
  head.fire('click');
  assert.match(content.textContent, /This report could not be read\./);
  // Not loading: nothing pending, and opening it asked for nothing.
  assert.equal(calls.filter(u => u.startsWith('/api/changes/batch')).length, 1);
});

test('many reports load 50 per request, ask again for "remaining", and keep the "Loading change reports" line', async () => {
  // 120 reports listed from scratch; the fake server sends at most 20 per reply (its size cap).
  const names = [];
  for (let i = 0; i < 120; i++) {
    const name = 'ChangeReport_M' + String(i).padStart(3, '0') + '_quick.json';
    names.push(name);
    reports[name] = { row: { name, time: new Date(2026, 11, 14, 0, 0, i).toISOString(), mode: 'quick', counts: { error: 0, warning: 0, info: 0 }, headline: 'bulk ' + i }, body: { mode: 'quick', problems: [] } };
  }
  fake.missing.add(names[7]);
  fake.unreadable.add(names[8]);
  listed = names.slice();
  fake.maxPerReply = 20;
  for (const k of Object.keys(C.state.reports)) delete C.state.reports[k];
  for (const k of Object.keys(C.state.open)) delete C.state.open[k];
  calls.length = 0;
  const progress = [];
  const realFetch = global.fetch;
  global.fetch = (url) => {
    if (url.startsWith('/api/changes/batch?names=ChangeReport_M')) {
      const live = content.find(e => e.id === 'chg-live')[0];
      progress.push((live.textContent.match(/Loading change reports: \d+ of \d+\.\.\./) || [''])[0]);
    }
    return realFetch(url);
  };
  C.show();
  await C.init();
  global.fetch = realFetch;
  fake.maxPerReply = Infinity;
  fake.missing.clear();
  fake.unreadable.clear();
  const batches = calls.filter(u => u.startsWith('/api/changes/batch')).map(batchNames).filter(b => b[0].startsWith('ChangeReport_M'));
  for (const b of batches) assert.ok(b.length <= 50, 'at most 50 names per request');
  // Every name asked for once except the ones carried over in "remaining"; 118 loaded in 6+ requests.
  const asked = batches.flat();
  assert.equal(new Set(asked).size, 120);
  assert.ok(batches.length >= 6 && batches.length <= 9, 'batches: ' + batches.length);
  assert.equal(batches[0].length, 50);
  assert.deepEqual(batches[1], batches[0].slice(20));
  assert.equal(Object.keys(C.state.reports).filter(n => n.startsWith('ChangeReport_M')).length, 118);
  assert.equal(C.state.rows.some(r => r.name === names[7]), false);
  assert.equal(C.state.rows.find(r => r.name === names[8]).readable, false);
  // The line counts up as replies come in, the "remaining" follow-ups included.
  const counts = progress.map(p => Number((/: (\d+) of/.exec(p) || [])[1]));
  assert.equal(counts.length, batches.length);
  assert.equal(counts[0], 0);
  for (let i = 1; i < counts.length; i++) assert.ok(counts[i] > counts[i - 1], progress.join(' | '));
  assert.equal(C.state.loading, false);
});

test('batchUrl joins validated names with plain commas', () => {
  assert.equal(C.batchUrl(['ChangeReport_A.json', 'ChangeReport_B_quick.json']), '/api/changes/batch?names=ChangeReport_A.json,ChangeReport_B_quick.json');
});

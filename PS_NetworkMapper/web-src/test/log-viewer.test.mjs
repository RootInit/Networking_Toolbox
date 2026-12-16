import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// log-viewer.js - the Logs list's viewer (GET /api/logs/view, GET /api/logs/anonymized with tail /
// before / after). A classic script that writes onto `window`; a minimal DOM is shimmed before it loads.

const created = [];
function makeElement(tag) {
  const el = {
    tagName: String(tag).toUpperCase(), children: [], attributes: {}, style: {}, listeners: {}, parent: null, _text: '',
    className: '', disabled: false, checked: false, value: '', scrollTop: 0, scrollHeight: 0, clientHeight: 0,
    get id() { return this.attributes.id || ''; },
    set textContent(v) { this._text = String(v); this.children = []; },
    get textContent() { return this._text + this.children.map(c => c.textContent).join(''); },
    set innerHTML(v) { throw new Error('innerHTML must never be used for log text'); },
    classList: null,
    setAttribute(name, value) { this.attributes[name] = String(value); },
    getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null; },
    appendChild(child) { child.parent = this; this.children.push(child); return child; },
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
    fire(type, ev) { (this.listeners[type] || []).forEach(fn => fn(ev || {})); },
    remove() { if (this.parent) this.parent.children = this.parent.children.filter(c => c !== this); },
    click() { this.fire('click'); },
    focus() {},
    all() { return [this].concat(...this.children.map(c => c.all())); },
  };
  const classes = new Set();
  el.classList = {
    toggle(name, on) { if (on === undefined ? !classes.has(name) : on) classes.add(name); else classes.delete(name); },
    contains(name) { return classes.has(name) || String(el.className).split(/\s+/).includes(name); },
  };
  created.push(el);
  return el;
}

const body = makeElement('body');
global.document = { readyState: 'complete', body, createElement: makeElement, addEventListener: () => {}, getElementById: () => null };
global.window = {
  readApiError: async (resp) => { const t = await resp.text(); try { return JSON.parse(t).error; } catch (e) { return 'HTTP ' + resp.status; } },
};
const clipboard = { text: null };
Object.defineProperty(globalThis, 'navigator', { value: { clipboard: { writeText: async (t) => { clipboard.text = t; } } }, configurable: true });

const calls = [];
let respond = () => ({ status: 404, body: { error: 'no route' } });
global.fetch = (url) => {
  calls.push(url);
  const r = respond(url);
  return Promise.resolve(new Response(JSON.stringify(r.body), { status: r.status || 200 }));
};

await import('../ready-fetch.js');
await import('../log-viewer.js');
const V = global.window.PsnmLogViewer;
const settle = async () => { for (let i = 0; i < 6; i++) await new Promise(resolve => setTimeout(resolve, 0)); };
const lineTexts = (ui) => ui.list.children.map(row => row.children[row.children.length - 1].textContent);
const q = (url, key) => new URL('http://x' + url).searchParams.get(key);

// A 12-line log the fake server pages like lib/WebLogs.ps1 does (offsets = line index here).
function fakeLog(lines, { anonymize = s => s, gen = 1 } = {}) {
  return (url) => {
    const anon = url.startsWith('/api/logs/anonymized');
    const src = anon ? lines.map(anonymize) : lines;
    const tail = Number(q(url, 'tail') || 2000);
    const extra = anon ? { gen, leaks: 0, clipped: false, seeded: true } : {};
    if (q(url, 'after') !== null) {
      const from = Number(q(url, 'after'));
      return { body: { lines: src.slice(from), start: from, end: src.length, partial: false, hasEarlier: from > 0, fileSize: 999, ...extra } };
    }
    const end = q(url, 'before') !== null ? Number(q(url, 'before')) : src.length;
    const start = Math.max(0, end - tail);
    return { body: { lines: src.slice(start, end), start, end, partial: false, hasEarlier: start > 0, firstLine: q(url, 'before') === null ? start + 1 : null, fileSize: 999, ...extra } };
  };
}

// ---------------------------------------------------------------------------------------------------
// Pure helpers

test('sanitizeLine removes escape sequences and shows every other control character as a harmless symbol', () => {
  assert.equal(V.sanitizeLine('\u001b[31mred\u001b[0m text'), 'red text');
  assert.equal(V.sanitizeLine('title \u001b]0;pwned\u0007after'), 'title after');
  assert.equal(V.sanitizeLine('nul\u0000 bell\u0007 bs\u0008 cr\r ff\f'), 'nul␀ bell␇ bs␈ cr␍ ff␌');
  assert.equal(V.sanitizeLine('del\u007f c1\u0085 csi\u009b2J'), 'del␡ c1� csi');
  assert.equal(V.sanitizeLine('abc‮dcba ⁦x⁩'), 'abc�dcba �x�', 'bidi overrides cannot reorder the line');
  assert.equal(V.sanitizeLine('tab\tkept <b>& "html"</b>'), 'tab\tkept <b>& "html"</b>', 'markup stays text');
  assert.equal(V.sanitizeLine(null), '');
});

test('matchRanges finds every case-insensitive occurrence, without overlaps', () => {
  assert.deepEqual(V.matchRanges('Error: error ERROR', 'error'), [[0, 5], [7, 12], [13, 18]]);
  assert.deepEqual(V.matchRanges('aaaa', 'aa'), [[0, 2], [2, 4]]);
  assert.deepEqual(V.matchRanges('abc', ''), []);
});

test('pageUrl asks the real or the anonymized route, with tail, before, after and (anonymized only) gen', () => {
  assert.equal(V.pageUrl('RawDumps/Raw_10.1.2.3.txt', false, {}), '/api/logs/view?name=RawDumps%2FRaw_10.1.2.3.txt&tail=2000');
  assert.equal(V.pageUrl('Mapper_Debug.log', false, { tail: 50, before: 1234, gen: 3 }), '/api/logs/view?name=Mapper_Debug.log&tail=50&before=1234');
  assert.equal(V.pageUrl('Mapper_Debug.log', true, { after: 99, gen: 3 }), '/api/logs/anonymized?name=Mapper_Debug.log&after=99&gen=3');
  assert.equal(V.pageUrl('a&b=c.log', true, {}), '/api/logs/anonymized?name=a%26b%3Dc.log&tail=2000');
});

test('paging: the tail, then earlier pages in front and followed lines at the end, numbered throughout', () => {
  const s = V.newState('x.log', false);
  V.applyTail(s, { lines: ['l3', 'l4'], start: 20, end: 40, firstLine: 3, hasEarlier: true });
  V.applyEarlier(s, { lines: ['l1', 'l2'], start: 0, end: 20, hasEarlier: false });
  assert.deepEqual(s.lines.map(l => [l.n, l.text]), [[1, 'l1'], [2, 'l2'], [3, 'l3'], [4, 'l4']]);
  assert.equal(s.start, 0);
  assert.equal(s.hasEarlier, false);
  V.applyFollow(s, { lines: ['l5', 'l6 (half'], start: 40, end: 50, partial: true });
  assert.deepEqual(s.lines.map(l => l.n), [1, 2, 3, 4, 5, 6]);
  assert.equal(s.end, 50, 'the next poll starts at the half-written line');
  // The half-written line comes again, whole: it is replaced, not doubled.
  V.applyFollow(s, { lines: ['l6 (half written, now whole)', 'l7'], start: 50, end: 80, partial: false });
  assert.deepEqual(s.lines.map(l => [l.n, l.text]).slice(-2), [[6, 'l6 (half written, now whole)'], [7, 'l7']]);
  assert.equal(s.partial, false);
});

test('follow keeps at most MAX_LINES, cut at a page start so "Load earlier" goes on from the right offset', () => {
  const s = V.newState('big.log', false);
  const page = (n, from) => Array.from({ length: n }, (_, i) => 'line ' + (from + i));
  V.applyTail(s, { lines: page(30000, 1), start: 1000, end: 2000, firstLine: 1, hasEarlier: true });
  V.applyFollow(s, { lines: page(15000, 30001), start: 2000, end: 3000 });
  assert.equal(s.lines.length, 45000);
  V.applyFollow(s, { lines: page(15000, 45001), start: 3000, end: 4000 });
  assert.ok(s.lines.length <= V.MAX_LINES, String(s.lines.length));
  assert.equal(s.lines[0].text, 'line 30001');
  assert.equal(s.lines[0].n, 30001);
  assert.equal(s.start, 2000, 'earlier pages now end where the kept page began');
  assert.equal(s.hasEarlier, true);
});

test('the filter narrows (or only highlights) the lines, and export holds exactly the lines shown', () => {
  const s = V.newState('x.log', true);
  V.applyTail(s, { lines: ['alpha one', 'beta', 'ALPHA two\u001b[0m'], start: 0, end: 3, firstLine: 1 });
  assert.deepEqual(V.visibleLines(s, 'alpha', true).map(l => l.text), ['alpha one', 'ALPHA two']);
  assert.equal(V.visibleLines(s, 'alpha', false).length, 3);
  assert.equal(V.exportText(s, 'alpha', true), 'alpha one\nALPHA two\n');
  assert.equal(V.exportText(s, '', true), 'alpha one\nbeta\nALPHA two\n');
  assert.equal(V.exportText(s, 'nothing', true), '');
  assert.equal(V.exportName('RawDumps/Raw_10.1.2.3.txt', true), 'Raw_anonymized_view.txt', 'no real address in an anonymized file name');
  assert.equal(V.exportName('Network_Maps/FieldCheck_core-1_2026.md', true), 'FieldCheck_anonymized_view.txt');
  assert.equal(V.exportName('Network_Maps/ScanNetwork_Debug.log', false), 'ScanNetwork_Debug_view.txt');
});

test('the banner says which copy is shown; a flagged leak turns it red', () => {
  const s = V.newState('x.log', true);
  assert.equal(V.bannerText(s).tone, 'anon');
  assert.match(V.bannerText(s).text, /^Showing anonymized copy - safe to share/);
  s.clipped = true;
  assert.match(V.bannerText(s).text, /Only the newest part/);
  s.leaks = 2;
  assert.equal(V.bannerText(s).tone, 'leak');
  assert.match(V.bannerText(s).text, /flagged 2 value/);
  assert.equal(V.bannerText(V.newState('x.log', false)).tone, 'real');
});

// ---------------------------------------------------------------------------------------------------
// The pane, against a fake server

const LOG = [
  '[10:00:00] crawl 10.1.1.1 core-1 ok',
  '<img src=x onerror="alert(1)"> <script>alert(2)</script>',
  '\u001b[31m[10:00:02] ERROR\u001b[0m on core-1 \u001b]0;title\u0007',
  '[10:00:03] user jsmith logged in',
];
const anonymize = (s) => s.replace(/10\.1\.1\.1/g, '198.18.0.10').replace(/core-1/g, 'sw-0001').replace(/jsmith/g, 'USER-0001');

test('View opens the tail of the real log; hostile lines are rendered as plain text, never markup', async () => {
  respond = fakeLog(LOG, { anonymize });
  calls.length = 0;
  await V.open('Mapper_Debug.log');
  const ui = V._ui();
  assert.equal(calls[0], '/api/logs/view?name=Mapper_Debug.log&tail=2000');
  assert.equal(ui.root.style.display, '');
  assert.equal(ui.root.getAttribute('data-mode'), 'real');
  assert.equal(ui.anon.getAttribute('aria-pressed'), 'false');
  assert.equal(ui.banner.getAttribute('data-tone'), 'real');
  assert.equal(ui.banner.textContent, V.REAL_BANNER);
  const texts = lineTexts(ui);
  assert.equal(texts[1], '<img src=x onerror="alert(1)"> <script>alert(2)</script>', 'the markup is the line\'s text');
  assert.equal(texts[2], '[10:00:02] ERROR on core-1 ', 'escape sequences are gone');
  assert.ok(!created.some(e => e.tagName === 'IMG' || e.tagName === 'SCRIPT'), 'no element is made from log text');
  assert.deepEqual(ui.list.children.map(r => r.children[0].textContent), ['1', '2', '3', '4'], 'line numbers');
  const src = fs.readFileSync(new URL('../log-viewer.js', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /innerHTML|insertAdjacentHTML|outerHTML|document\.write/);
});

test('Anonymize switches to the anonymized copy with a clear banner, and back to the real log', async () => {
  const ui = V._ui();
  calls.length = 0;
  ui.anon.click();
  await settle();
  assert.equal(calls[0], '/api/logs/anonymized?name=Mapper_Debug.log&tail=2000');
  assert.equal(ui.anon.getAttribute('aria-pressed'), 'true');
  assert.equal(ui.anon.textContent, 'Anonymize: on');
  assert.equal(ui.root.getAttribute('data-mode'), 'anonymized');
  assert.match(ui.banner.textContent, /^Showing anonymized copy - safe to share/);
  assert.equal(ui.banner.getAttribute('data-tone'), 'anon');
  assert.ok(lineTexts(ui).join('\n').includes('sw-0001') && !lineTexts(ui).join('\n').includes('core-1'));
  assert.equal(V._state().gen, 1);
  ui.copy.click();
  await settle();
  assert.equal(clipboard.text, LOG.map(anonymize).map(V.sanitizeLine).join('\n') + '\n', 'Copy exports exactly the anonymized lines shown');
  calls.length = 0;
  ui.anon.click();
  await settle();
  assert.equal(calls[0], '/api/logs/view?name=Mapper_Debug.log&tail=2000');
  assert.equal(ui.anon.getAttribute('aria-pressed'), 'false');
  assert.equal(ui.banner.textContent, V.REAL_BANNER);
  assert.ok(lineTexts(ui).join('\n').includes('core-1'));
});

test('a filter highlights matches (only text nodes) and Copy takes only the matching lines', async () => {
  const ui = V._ui();
  ui.filter.value = 'core-1';
  ui.filter.fire('input');
  assert.equal(ui.list.children.length, 2);
  const marks = ui.list.all().filter(e => e.tagName === 'MARK');
  assert.equal(marks.length, 2);
  assert.ok(marks.every(m => m.textContent === 'core-1'));
  assert.match(ui.status.textContent, /2 match\(es\) for "core-1"/);
  ui.only.checked = false;
  ui.only.fire('change');
  assert.equal(ui.list.children.length, 4, 'all lines, matches still highlighted');
  ui.only.checked = true;
  ui.only.fire('change');
  ui.copy.click();
  await settle();
  assert.equal(clipboard.text, '[10:00:00] crawl 10.1.1.1 core-1 ok\n[10:00:02] ERROR on core-1 \n');
  ui.filter.value = '';
  ui.filter.fire('input');
});

test('Wrap and Line numbers toggle, with their pressed state shown', () => {
  const ui = V._ui();
  ui.wrap.click();
  assert.equal(ui.wrap.getAttribute('aria-pressed'), 'true');
  assert.ok(ui.list.classList.contains('lv-wrap'));
  ui.wrap.click();
  assert.ok(!ui.list.classList.contains('lv-wrap'));
  ui.nums.click();
  assert.equal(ui.nums.getAttribute('aria-pressed'), 'false');
  assert.equal(ui.list.children[0].children.length, 1, 'no number gutter');
  ui.nums.click();
  assert.equal(ui.list.children[0].children.length, 2);
});

test('Load earlier asks for the page before the first loaded line and puts it in front', async () => {
  const many = Array.from({ length: 2500 }, (_, i) => 'line ' + (i + 1));
  respond = fakeLog(many);
  await V.open('Network_Maps/ScanNetwork_Debug.log');
  const ui = V._ui();
  assert.equal(V._state().lines.length, 2000);
  assert.equal(ui.earlier.style.display, '');
  calls.length = 0;
  ui.earlier.click();
  await settle();
  assert.equal(calls[0], '/api/logs/view?name=Network_Maps%2FScanNetwork_Debug.log&tail=2000&before=500');
  assert.equal(V._state().lines.length, 2500);
  assert.equal(V._state().lines[0].n, 1);
  assert.equal(V._state().lines[0].text, 'line 1');
  assert.equal(ui.earlier.style.display, 'none');
});

test('Follow polls for appended lines every few seconds and stops when turned off or closed', async () => {
  const lines = ['a', 'b'];
  respond = fakeLog(lines);
  const realSet = global.setInterval, realClear = global.clearInterval;
  const timers = [];
  global.setInterval = (fn, ms) => { timers.push({ fn, ms, live: true }); return timers.length; };
  global.clearInterval = (id) => { if (timers[id - 1]) timers[id - 1].live = false; };
  try {
    await V.open('Mapper_Debug.log');
    const ui = V._ui();
    calls.length = 0;
    ui.follow.click();
    await settle();
    assert.equal(ui.follow.getAttribute('aria-pressed'), 'true');
    assert.equal(timers.at(-1).ms, V.FOLLOW_MS);
    assert.ok(V.FOLLOW_MS >= 2000 && V.FOLLOW_MS <= 5000);
    assert.equal(calls[0], '/api/logs/view?name=Mapper_Debug.log&after=2');
    lines.push('c', 'd');
    await timers.at(-1).fn();
    await settle();
    assert.deepEqual(V._state().lines.map(l => [l.n, l.text]), [[1, 'a'], [2, 'b'], [3, 'c'], [4, 'd']]);
    assert.equal(calls.at(-1), '/api/logs/view?name=Mapper_Debug.log&after=2');
    ui.follow.click();
    assert.equal(timers.at(-1).live, false, 'off: the poll is cleared');
    ui.follow.click();
    V.close();
    assert.equal(timers.at(-1).live, false, 'closed: the poll is cleared');
    assert.equal(ui.root.style.display, 'none');
  } finally {
    global.setInterval = realSet;
    global.clearInterval = realClear;
  }
});

test('an anonymized follow whose generation changed (or a log that was cut) starts again from the tail', async () => {
  let gen = 1;
  const lines = ['x 10.1.1.1'];
  respond = (url) => {
    if (q(url, 'after') !== null) return { body: q(url, 'gen') === String(gen) ? { lines: [], start: 1, end: 1, gen } : { reset: true, lines: [], gen } };
    return fakeLog(lines, { anonymize, gen })(url);
  };
  await V.open('Mapper_Debug.log', { anonymized: true });
  assert.equal(V._state().gen, 1);
  calls.length = 0;
  gen = 2;
  await V.pollOnce();
  await settle();
  assert.equal(calls[0], '/api/logs/anonymized?name=Mapper_Debug.log&after=1&gen=1');
  assert.equal(calls[1], '/api/logs/anonymized?name=Mapper_Debug.log&tail=2000');
  assert.equal(V._state().gen, 2);
  V.close();
});

test('a leak flagged by the server keeps Copy and Download off; an error is shown, not thrown', async () => {
  respond = (url) => ({ body: { lines: ['x'], start: 0, end: 2, firstLine: 1, gen: 4, leaks: 3, seeded: true } });
  await V.open('Mapper_Debug.log', { anonymized: true });
  const ui = V._ui();
  assert.equal(ui.banner.getAttribute('data-tone'), 'leak');
  assert.equal(ui.copy.disabled, true);
  assert.equal(ui.dl.disabled, true);
  respond = () => ({ status: 404, body: { error: "There is no log named 'gone.log' in the list." } });
  await V.open('gone.log');
  assert.match(ui.status.textContent, /Could not read gone\.log: There is no log named/);
  assert.equal(ui.status.getAttribute('data-tone'), 'error');
  V.close();
});

test('a long log draws only the rows in view, padded to its full height; a filter repaints that window', async () => {
  const many = Array.from({ length: 50000 }, (_, i) => 'line ' + (i + 1) + (i % 1000 === 0 ? ' needle' : ''));
  respond = fakeLog(many);
  await V.open('big.log');
  const st = V._state();
  V.applyTail(st, { lines: many, firstLine: 1, start: 0, end: 1, fileSize: 1 });
  const ui = V._ui();
  ui.nums.click(); ui.nums.click();
  assert.ok(ui.list.children.length <= 400, 'rows drawn: ' + ui.list.children.length);
  const pad = parseInt(ui.list.style.paddingTop, 10) + parseInt(ui.list.style.paddingBottom, 10);
  assert.equal(pad + ui.list.children.length * 18, 50000 * 18);
  const t = Date.now();
  ui.filter.value = 'needle'; ui.filter.fire('input');
  assert.ok(Date.now() - t < 500);
  assert.equal(ui.list.children.length, 50);
  assert.equal(ui.list.style.paddingTop, '0px');
  ui.filter.value = ''; ui.filter.fire('input');
  ui.wrap.click();
  assert.equal(ui.list.children.length, 50000, 'wrapped lines have no fixed height: all drawn');
  assert.equal(ui.list.style.paddingTop, '');
  ui.wrap.click();
  V.close();
});

test('while the anonymized copy is made the banner says so (not "safe to share") and Copy is off; Close returns focus', async () => {
  let release;
  const gate = new Promise(r => { release = r; });
  const opener = makeElement('button');
  let focused = null;
  opener.focus = () => { focused = opener; };
  global.document.activeElement = opener;
  const realFetch = global.fetch;
  global.fetch = async (url) => { await gate; return realFetch(url); };
  respond = fakeLog(['x 10.1.1.1'], { anonymize: t => t.replace('10.1.1.1', '198.18.0.1') });
  const p = V.open('Mapper_Debug.log', { anonymized: true });
  const ui = V._ui();
  assert.equal(ui.banner.getAttribute('data-tone'), 'busy');
  assert.doesNotMatch(ui.banner.textContent, /safe to share/);
  assert.equal(ui.copy.disabled, true);
  release();
  await p;
  global.fetch = realFetch;
  assert.equal(ui.banner.getAttribute('data-tone'), 'anon');
  assert.equal(ui.copy.disabled, false);
  V.close();
  assert.equal(focused, opener);
  global.document.activeElement = null;
});

test('log-viewer.js is in the page (before logs.js) and logs.js gives every log a View button', () => {
  const index = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.ok(index.indexOf('<script src="log-viewer.js"></script>') > 0);
  assert.ok(index.indexOf('<script src="log-viewer.js"></script>') < index.indexOf('<script src="logs.js"></script>'));
  const logs = fs.readFileSync(new URL('../logs.js', import.meta.url), 'utf8');
  assert.match(logs, /'View'/);
  assert.match(logs, /window\.PsnmLogViewer\.open\(log\.name/);
});

// ---------------------------------------------------------------------------------------------------
// The anonymized route answers 202 { preparing, message, retryAfter } while the server works on it.

const RF = global.window.PsnmReadyFetch;
const until = async (cond, ms = 2000) => { const end = Date.now() + ms; while (!cond() && Date.now() < end) await new Promise(r => setTimeout(r, 2)); };
const prep = (msg) => ({ status: 202, body: { preparing: true, message: msg, retryAfter: 2 } });
const anonLog = ['x 10.1.1.1 core-1', 'y 10.1.1.2'];
const anonFn = t => t.replace(/10\.1\.1\.(\d)/g, '198.18.0.$1').replace('core-1', 'sw-0001');

test('202: the viewer shows the server message in the busy banner, asks the same URL again, and only then shows lines', async () => {
  RF.config.retryScale = 0.005;
  try {
    let n = 0;
    const real = fakeLog(anonLog, { anonymize: anonFn });
    respond = (url) => (url.startsWith('/api/logs/anonymized') && ++n <= 3) ? prep('Anonymizing Mapper_Debug.log (' + (n * 2) + ' s so far; the first time on a large log or fleet takes a while) ...') : real(url);
    calls.length = 0;
    const p = V.open('Mapper_Debug.log', { anonymized: true });
    const ui = V._ui();
    await until(() => n >= 2);
    assert.equal(ui.banner.getAttribute('data-tone'), 'busy');
    assert.match(ui.banner.textContent, /Anonymizing Mapper_Debug\.log \(\d s so far/);
    assert.doesNotMatch(ui.banner.textContent, /safe to share/);
    assert.equal(ui.copy.disabled, true, 'Copy is off until the content is ready');
    assert.equal(ui.dl.disabled, true, 'Download is off until the content is ready');
    assert.equal(V._state().lines.length, 0, 'a 202 body is never shown as a page');
    await p;
    assert.deepEqual(calls, Array(4).fill('/api/logs/anonymized?name=Mapper_Debug.log&tail=2000'));
    assert.equal(ui.banner.getAttribute('data-tone'), 'anon');
    assert.deepEqual(lineTexts(ui), anonLog.map(anonFn));
    assert.equal(ui.copy.disabled, false);
    assert.equal(ui.dl.disabled, false);
    assert.equal(ui.retry.style.display, 'none');
    V.close();
  } finally { RF.config.retryScale = 1; }
});

test('202: closing the viewer, or turning Anonymize off, stops the polling', async () => {
  RF.config.retryScale = 0.005;
  try {
    const real = fakeLog(anonLog, { anonymize: anonFn });
    respond = (url) => url.startsWith('/api/logs/anonymized') ? prep('Anonymizing ...') : real(url);
    calls.length = 0;
    const p = V.open('Mapper_Debug.log', { anonymized: true });
    await until(() => calls.length >= 2);
    V.close();
    assert.equal(await p, false);
    const after = calls.length;
    await new Promise(r => setTimeout(r, 80));
    assert.equal(calls.length, after, 'no request after Close');

    calls.length = 0;
    V.open('Mapper_Debug.log', { anonymized: true });
    await until(() => calls.length >= 2);
    await V.setAnonymized(false);
    const anonCalls = calls.filter(u => u.startsWith('/api/logs/anonymized')).length;
    await new Promise(r => setTimeout(r, 80));
    assert.equal(calls.filter(u => u.startsWith('/api/logs/anonymized')).length, anonCalls, 'no anonymized request after Anonymize is off');
    assert.equal(calls.at(-1), '/api/logs/view?name=Mapper_Debug.log&tail=2000');
    assert.deepEqual(lineTexts(V._ui()), anonLog);
    V.close();
  } finally { RF.config.retryScale = 1; }
});

test('202 past the wait cap: a clear error, Copy/Download stay off, and Retry asks again', async () => {
  RF.config.retryScale = 0.005;
  RF.config.maxWaitMs = 80;
  try {
    const real = fakeLog(anonLog, { anonymize: anonFn });
    let ready = false;
    respond = (url) => (!ready && url.startsWith('/api/logs/anonymized')) ? prep('Making the anonymized download of other.log (30 s so far) ...') : real(url);
    const ok = await V.open('Mapper_Debug.log', { anonymized: true });
    const ui = V._ui();
    assert.equal(ok, false);
    assert.equal(ui.status.getAttribute('data-tone'), 'error');
    assert.match(ui.status.textContent, /Could not anonymize Mapper_Debug\.log: The server was still preparing it after .*stopped waiting\. Retry asks again\./);
    assert.equal(ui.retry.style.display, '');
    assert.equal(ui.copy.disabled, true);
    assert.equal(ui.dl.disabled, true);
    ready = true;
    ui.retry.click();
    await until(() => V._state().ready);
    assert.deepEqual(lineTexts(ui), anonLog.map(anonFn));
    assert.equal(ui.retry.style.display, 'none');
    assert.equal(ui.copy.disabled, false);
    V.close();
  } finally { RF.config.retryScale = 1; RF.config.maxWaitMs = 5 * 60 * 1000; }
});

test('202 during Follow: one poll waits, the interval does not stack more, and Follow off stops it', async () => {
  RF.config.retryScale = 0.005;
  const realSet = global.setInterval, realClear = global.clearInterval;
  const timers = [];
  global.setInterval = (fn, ms) => { timers.push({ fn, ms, live: true }); return timers.length; };
  global.clearInterval = (id) => { if (timers[id - 1]) timers[id - 1].live = false; };
  try {
    const real = fakeLog(anonLog, { anonymize: anonFn });
    let preparing = false;
    respond = (url) => (preparing && q(url, 'after') !== null) ? prep('Anonymizing Mapper_Debug.log (4 s so far) ...') : real(url);
    await V.open('Mapper_Debug.log', { anonymized: true });
    const ui = V._ui();
    preparing = true;
    calls.length = 0;
    ui.follow.click();
    await until(() => calls.length >= 3);
    // Many interval ticks while the first poll still waits: none of them sends a request of its own.
    const before = calls.length;
    for (let i = 0; i < 5; i++) timers.at(-1).fn();
    assert.equal(calls.length, before, 'a tick while a poll waits sends nothing');
    await until(() => calls.length >= 6);
    const polls = calls.filter(u => q(u, 'after') !== null);
    assert.equal(polls.length, calls.length, 'only follow polls');
    assert.match(ui.status.textContent, /Follow: Anonymizing Mapper_Debug\.log/);
    assert.deepEqual(lineTexts(ui), anonLog.map(anonFn), 'the lines shown stay');
    assert.equal(ui.copy.disabled, false, 'what is shown stays copyable');
    ui.follow.click();
    const after = calls.length;
    await new Promise(r => setTimeout(r, 80));
    assert.equal(calls.length, after, 'Follow off: the waiting poll stops');
    // Turned on again, the next poll goes out (the stopped one does not hold it up).
    preparing = false;
    calls.length = 0;
    ui.follow.click();
    await until(() => calls.length >= 1);
    assert.equal(calls.length, 1);
    V.close();
  } finally {
    global.setInterval = realSet;
    global.clearInterval = realClear;
    RF.config.retryScale = 1;
  }
});

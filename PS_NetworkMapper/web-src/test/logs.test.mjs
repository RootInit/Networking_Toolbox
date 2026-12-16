import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// logs.js - the Settings tab's Logs panel (GET /api/logs, GET /api/logs/anonymized). A classic script
// that writes onto `window`, so a minimal window and DOM are shimmed before it loads.

function makeElement(tag) {
  const el = {
    tagName: String(tag).toUpperCase(), children: [], attributes: {}, style: {}, dataset: {}, listeners: {},
    className: '', disabled: false, title: '', parent: null, _text: '',
    get id() { return this.attributes.id || ''; },
    set textContent(v) { this._text = String(v); this.children = []; },
    get textContent() { return this._text + this.children.map(c => c.textContent).join(''); },
    setAttribute(name, value) { this.attributes[name] = String(value); },
    appendChild(child) { child.parent = this; this.children.push(child); return child; },
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
    remove() { if (this.parent) this.parent.children = this.parent.children.filter(c => c !== this); },
    click() { (this.listeners.click || []).forEach(fn => fn()); },
    querySelector(sel) {
      const id = sel.replace(/^#/, '');
      for (const c of this.children) {
        if (c.id === id) return c;
        const hit = c.querySelector(sel);
        if (hit) return hit;
      }
      return null;
    },
    all() { return [this].concat(...this.children.map(c => c.all())); },
  };
  return el;
}

const panel = makeElement('div');
panel.setAttribute('id', 'logs-panel');
const settingsTab = makeElement('div');
const body = makeElement('body');
global.document = {
  readyState: 'complete',
  body,
  createElement: makeElement,
  addEventListener: () => {},
  getElementById: (id) => (id === 'logs-panel' ? panel : id === 'btn-sidebar-tab-settings' ? settingsTab : null),
};

const calls = [];
let nextResponse = () => new Response(JSON.stringify({ logs: [] }), { status: 200 });
global.window = {
  isFileOrigin: false,
  esc: (s) => String(s),
  readApiError: async (resp) => { const t = await resp.text(); try { return JSON.parse(t).error; } catch (e) { return 'HTTP ' + resp.status; } },
  requestFailureText: (e) => String(e && e.message),
};
global.fetch = (url, init) => { calls.push(url); return Promise.resolve(nextResponse(url)); };

await import('../logs.js');
const L = global.window.PsnmLogs;
const settle = () => new Promise(resolve => setTimeout(resolve, 0));

test('sizes, kinds and the download name read the way the panel shows them', () => {
  assert.equal(L.formatSize(512), '512 B');
  assert.equal(L.formatSize(2048), '2.0 KB');
  assert.equal(L.formatSize(3 * 1024 * 1024), '3.0 MB');
  assert.equal(L.kindLabel('scan-debug'), 'Scan (crawl) debug log');
  assert.equal(L.kindLabel('raw-dump'), 'Raw switch output (-Log)');
  assert.equal(L.kindLabel('__proto__'), 'Log');
  assert.equal(L.downloadName('attachment; filename="Raw_198.18.0.3_anonymized.txt"', 'RawDumps/Raw_10.1.2.3.txt'), 'Raw_198.18.0.3_anonymized.txt');
  // A header name with anything odd in it is not trusted; one is built from the log's own name.
  assert.equal(L.downloadName('attachment; filename="../../evil.bat"', 'Mapper_Debug.log'), 'Mapper_Debug_anonymized.log');
  assert.equal(L.downloadName(null, 'Network_Maps/ScanNetwork_Debug.log'), 'ScanNetwork_Debug_anonymized.log');
  assert.equal(L.anonymizedUrl('RawDumps/Raw_10.1.2.3.txt'), '/api/logs/anonymized?name=RawDumps%2FRaw_10.1.2.3.txt');
});

test('the panel asks the server for the list at start-up and shows itself only when it answers', async () => {
  await settle();
  assert.equal(calls[0], '/api/logs');
  assert.equal(panel.style.display, '', 'shown: the server listed its logs');
  assert.match(panel.textContent, /Logs/);
  assert.match(panel.textContent, /never share/);
  assert.match(panel.textContent, /No logs yet/);
});

test('each log gets a row with an "Anonymized copy" button; an oversized one is disabled with the console hint', async () => {
  nextResponse = () => new Response(JSON.stringify({ logs: [
    { name: 'Mapper_Debug.log', size: 2048, modified: '2026-12-01T10:00:00Z', kind: 'mapper-debug', tooLarge: false },
    { name: 'Network_Maps/ScanNetwork_Debug.log', size: 900 * 1024 * 1024, modified: '2026-12-01T10:00:00Z', kind: 'scan-debug', tooLarge: true },
  ] }), { status: 200 });
  assert.equal(await L.refresh(panel), true);
  const buttons = panel.all().filter(e => e.tagName === 'BUTTON' && /Anonymized copy/.test(e.textContent));
  assert.equal(buttons.length, 2);
  assert.equal(buttons[0].disabled, false);
  assert.equal(buttons[1].disabled, true);
  assert.match(buttons[1].title, /anonymize Network_Maps\/ScanNetwork_Debug\.log/);
  assert.match(panel.textContent, /Mapper_Debug\.log/);
});

test('each log also gets a View button that opens it in the log viewer by its listed name', async () => {
  const opened = [];
  global.window.PsnmLogViewer = { open: (name, o) => { opened.push([name, o && o.kind]); } };
  nextResponse = () => new Response(JSON.stringify({ logs: [
    { name: 'Network_Maps/ChangeReport_2026-12-01_100000.md', size: 900 * 1024 * 1024, modified: '', kind: 'change-report', tooLarge: true },
  ] }), { status: 200 });
  await L.refresh(panel);
  const view = panel.all().find(e => e.tagName === 'BUTTON' && e.textContent === 'View');
  assert.ok(view, 'a View button');
  assert.equal(view.disabled, false, 'a log too large to convert whole can still be viewed page by page');
  view.click();
  assert.deepEqual(opened, [['Network_Maps/ChangeReport_2026-12-01_100000.md', 'change-report']]);
  assert.equal(L.kindLabel('change-report'), 'Change report');
  assert.equal(L.kindLabel('field-check'), 'Field check report');
  delete global.window.PsnmLogViewer;
});

test('a server without the route (404) leaves the panel hidden', async () => {
  const hidden = makeElement('div');
  hidden.style.display = 'none';
  nextResponse = () => new Response('Not found', { status: 404 });
  assert.equal(await L.refresh(hidden), false);
  assert.equal(hidden.style.display, 'none');
});

test('the download button fetches the anonymized copy by its listed name and reports the server error', async () => {
  calls.length = 0;
  nextResponse = (url) => url === '/api/logs'
    ? new Response(JSON.stringify({ logs: [{ name: 'RawDumps/Raw_10.1.2.3.txt', size: 10, modified: '', kind: 'raw-dump' }] }), { status: 200 })
    : new Response(JSON.stringify({ error: 'Leak check found 1 possible leak(s)' }), { status: 409 });
  await L.refresh(panel);
  const btn = panel.all().find(e => e.tagName === 'BUTTON' && /Anonymized copy/.test(e.textContent));
  btn.click();
  await settle(); await settle(); await settle();
  assert.ok(calls.includes('/api/logs/anonymized?name=RawDumps%2FRaw_10.1.2.3.txt'), calls.join(','));
  assert.match(panel.querySelector('#logs-status').textContent, /Leak check found/);
  assert.equal(btn.disabled, false, 'the button comes back after a failure');
});

test('logs.js is part of the page and of the single-file build, and is never in a page opened from disk', () => {
  const index = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.match(index, /<script src="logs\.js"><\/script>/);
  assert.match(index, /<div id="logs-panel" style="display:none;"><\/div>/);
  const src = fs.readFileSync(new URL('../logs.js', import.meta.url), 'utf8');
  assert.match(src, /if \(window\.isFileOrigin\) return null;/);
});

test('modified times use the same short format as the rest of the viewer', () => {
  const realFormat = global.window.formatClockTime;
  global.window.formatClockTime = (ms) => 'clock:' + ms;
  try {
    assert.equal(L.formatModified('2026-12-14T11:30:00Z'), 'clock:' + Date.parse('2026-12-14T11:30:00Z'));
    assert.equal(L.formatModified('not a date'), '');
  } finally {
    global.window.formatClockTime = realFormat;
  }
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// The viewer's handling of a refused API call (utils.js). The server answers every refusal with a JSON
// {error} body; the one an operator meets in practice is the per-launch token going stale after a
// restart, which used to surface as a bare "HTTP 403" in whichever status line happened to be visible.
//
// utils.js is a classic script that writes onto `window`, so a minimal window and document are shimmed
// before it loads - including a fetch, because utils.js wraps the one it finds at load time.

const byId = new Map();
function makeElement(tag) {
  return {
    tagName: String(tag).toUpperCase(), id: '', innerHTML: '', attributes: {},
    setAttribute(name, value) { this.attributes[name] = String(value); },
  };
}
const body = {
  children: [],
  appendChild(el) { this.children.push(el); if (el.id) byId.set(el.id, el); return el; },
};
global.document = {
  body,
  createElement: makeElement,
  getElementById: (id) => byId.get(id) || null,
};

const nativeCalls = [];
let nextResponse = null;
global.window = {
  addEventListener: () => {},
  location: { href: 'http://localhost:8080/', protocol: 'http:', origin: 'http://localhost:8080' },
  fetch: function (input, init) {
    nativeCalls.push({ input, init, self: this });
    return Promise.resolve(nextResponse());
  },
};

await import('../utils.js');
const w = global.window;

const TOKEN_ERROR = 'Session token missing or stale. The token changes every time the mapper starts: sign in again at /login, or reopen the viewer from the link printed in the PowerShell window.';
const json = (status, obj) => new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json' } });
const settle = () => new Promise(resolve => setTimeout(resolve, 0));
const reset = () => { byId.clear(); body.children.length = 0; nativeCalls.length = 0; };

test('a refused call reports the server\'s own error text, and the status code only when it said nothing', () => {
  reset();
  assert.equal(w.apiErrorText({ status: 400 }, { error: 'Invalid IP address' }), 'Invalid IP address');
  // The job-status endpoints answer with `reason`.
  assert.equal(w.apiErrorText({ status: 500 }, { reason: 'ssh exited 255' }), 'ssh exited 255');
  // A body handed over as text is parsed; one that is not JSON is used as-is when it is short.
  assert.equal(w.apiErrorText({ status: 413 }, '{"error":"Request body too large"}'), 'Request body too large');
  assert.equal(w.apiErrorText({ status: 502 }, ''), 'HTTP 502');
  assert.equal(w.apiErrorText({ status: 502 }, null), 'HTTP 502');
  assert.equal(w.apiErrorText({ status: 502 }, 'x'.repeat(400)), 'HTTP 502');
  assert.equal(byId.size, 0, 'no banner for an ordinary failure');
});

test('a 403 for the launch token raises the session-ended banner and returns its sentence', () => {
  reset();
  const text = w.apiErrorText({ status: 403 }, { error: TOKEN_ERROR, reason: TOKEN_ERROR });
  assert.equal(text, "You are signed out - this tab's session ended (signed out, timed out, or ended by an admin). Sign in again to keep working.");
  const banner = byId.get('session-ended-banner');
  assert.ok(banner, 'the banner is in the page');
  assert.equal(banner.attributes.role, 'alert');
  assert.match(banner.innerHTML, /You are signed out - this tab&#39;s session ended \(signed out, timed out, or ended by an admin\)\. Sign in again to keep working\./);
  // The banner points at the sign-in page the server serves to a tab without a session.
  assert.match(banner.innerHTML, /<a class="session-ended-signin" href="\/login">Sign in again<\/a>/);
  // The server's sentence is kept underneath for whoever wants the detail.
  assert.match(banner.innerHTML, /Session token missing or stale/);
  // A second refusal reuses the same banner rather than stacking another.
  w.apiErrorText({ status: 403 }, { error: TOKEN_ERROR });
  assert.equal(body.children.length, 1);
});

test('the server text is escaped when it goes into the banner', () => {
  reset();
  w.apiErrorText({ status: 403 }, { error: 'stale token <img src=x onerror="alert(1)"> & more' });
  const html = byId.get('session-ended-banner').innerHTML;
  assert.ok(!html.includes('<img'), html);
  assert.match(html, /&lt;img src=x onerror=&quot;alert\(1\)&quot;&gt; &amp; more/);
});

test('a 403 for another reason keeps its own message and raises no banner', () => {
  reset();
  const loopback = 'Refused: this server only answers requests from this computer (loopback).';
  assert.equal(w.apiErrorText({ status: 403 }, { error: loopback }), loopback);
  assert.equal(w.apiErrorText({ status: 403 }, { error: 'Cross-origin request refused' }), 'Cross-origin request refused');
  // A token-shaped message on another status is not the session ending.
  assert.equal(w.apiErrorText({ status: 400 }, { error: 'bad token in body' }), 'bad token in body');
  assert.equal(byId.size, 0);
});

test('every /api/ call is watched, so a poll that drops a 403 unread still raises the banner', async () => {
  reset();
  nextResponse = () => json(403, { error: TOKEN_ERROR, reason: TOKEN_ERROR });
  const resp = await w.fetch('/api/snapshots');
  // The native fetch is called with window as `this` (a detached call throws "Illegal invocation").
  assert.equal(nativeCalls[0].self, w);
  // The caller's own read of the body is untouched by the watcher's clone.
  assert.equal((await resp.json()).error, TOKEN_ERROR);
  await settle();
  assert.ok(byId.get('session-ended-banner'), 'the watcher raised the banner');
});

test('the watcher ignores non-API URLs and API calls that succeed', async () => {
  reset();
  nextResponse = () => json(403, { error: TOKEN_ERROR });
  await w.fetch('/vendor/oui-data.js');
  nextResponse = () => json(200, { snapshots: [] });
  await w.fetch('/api/snapshots');
  await settle();
  assert.equal(byId.size, 0);
});

test('readApiError reads a body the caller had not, and survives one that cannot be read', async () => {
  reset();
  assert.equal(await w.readApiError(json(500, { error: 'Configuration.json could not be read' })),
    'Configuration.json could not be read');
  assert.equal(await w.readApiError({ status: 503, text: async () => { throw new Error('aborted'); } }), 'HTTP 503');
});

// The call sites: each failed-response message goes through the helper rather than printing the code.
test('the viewer\'s API call sites report the server text instead of a bare HTTP status', () => {
  const read = (file) => fs.readFileSync(new URL('../' + file, import.meta.url), 'utf8');
  for (const file of ['app.js', 'drawer.js', 'map.js', 'scan-network.js']) {
    const src = read(file);
    assert.doesNotMatch(src, /'HTTP ' \+ (?:resp|statusResp|snapshotResp|fileResp)\.status/, file);
    assert.doesNotMatch(src, /\(HTTP " \+ snapshotResp\.status/, file);
    assert.match(src, /window\.(?:apiErrorText|readApiError)\(/, file);
  }
  // The banner has a style in the page, not only an id.
  assert.match(read('index.html'), /#session-ended-banner \{/);
});

test('a 401 from a session that was signed out or timed out raises the same banner', () => {
  reset();
  assert.equal(w.apiErrorText({ status: 401 }, { error: 'You are signed out. Sign in again.', reason: 'signed-out' }), w.SESSION_ENDED_MESSAGE);
  assert.ok(byId.get('session-ended-banner'));
  reset();
  assert.equal(w.apiErrorText({ status: 401 }, { error: 'Your session ended (idle for 30 minutes). Sign in again.', reason: 'expired' }), w.SESSION_ENDED_MESSAGE);
  assert.match(byId.get('session-ended-banner').innerHTML, /idle for 30 minutes/);
});

const withHeaders = (status, obj, headers) => new Response(JSON.stringify(obj), { status, headers: Object.assign({ 'Content-Type': 'application/json' }, headers) });

test('a 429 the server marked as retryable is sent again, then the answer goes to the caller', async () => {
  reset();
  let n = 0;
  nextResponse = () => (++n < 3 ? withHeaders(429, { error: 'busy' }, { 'Retry-After': '0.01', 'X-PSNM-Retry': '1' }) : json(200, { ok: true }));
  const resp = await w.fetch('/api/config', { method: 'POST', body: '{"a":1}' });
  assert.equal(resp.status, 200);
  assert.equal(nativeCalls.length, 3);
  assert.equal(nativeCalls[2].init.body, '{"a":1}');
});

test('a 429 without the retry mark, or after three tries, is the caller\'s to report', async () => {
  reset();
  nextResponse = () => withHeaders(429, { error: 'Too many sign-ins' }, { 'Retry-After': '0.01' });
  assert.equal((await w.fetch('/api/login', { method: 'POST', body: '{}' })).status, 429);
  assert.equal(nativeCalls.length, 1);
  reset();
  nextResponse = () => withHeaders(429, { error: 'busy' }, { 'Retry-After': '0.01', 'X-PSNM-Retry': '1' });
  assert.equal((await w.fetch('/api/snapshots')).status, 429);
  assert.equal(nativeCalls.length, 1 + w.API_RETRY_LIMIT);
});

test('background polls carry the header that keeps them from counting as activity', () => {
  const init = w.backgroundFetchInit({ cache: 'no-store', headers: { Accept: 'application/json' } });
  assert.equal(init.cache, 'no-store');
  assert.equal(init.headers['X-PSNM-Background'], '1');
  assert.equal(init.headers.Accept, 'application/json');
  assert.equal(w.backgroundFetchInit().headers['X-PSNM-Background'], '1');
});

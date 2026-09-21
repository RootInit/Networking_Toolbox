import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// The configuration gate in map.js. Every consumer of window.loadSettings() reads it synchronously,
// so what matters here is that one session-wide fetch happens EARLY and that the startup preload
// stays silent: no password dialog, no status note, no throw when there is no server at all.
const src = fs.readFileSync(new URL('../map.js', import.meta.url), 'utf8');
const appSrc = fs.readFileSync(new URL('../app.js', import.meta.url), 'utf8');

const SCOPES = ['10.20.', '10.30.', '10.40.', '10.50.', '10.60.'];
const PLAIN_CONFIG = { devices: [], credentials: null, settings: { allowedScopes: SCOPES, cpuWarnPct: 55 } };

function load({ responses = [], sessionPassword = null, decrypt = null, view = 'diagram' } = {}) {
  const calls = { fetches: [], prompts: 0, notes: [], markerRenders: 0, dashboardRefreshes: 0 };
  let queue = responses.slice();

  const fetchStub = (url) => {
    calls.fetches.push(url);
    const next = queue.length > 1 ? queue.shift() : queue[0];
    if (typeof next === 'function') return next();
    if (next instanceof Error) return Promise.reject(next);
    return Promise.resolve(next);
  };

  const window = {
    showMapStatus: (msg) => { calls.notes.push(msg); },
    getSessionEncryptionPassword: async () => sessionPassword,
    promptForPassword: async () => { calls.prompts++; return 'typed-password'; },
    TopologyCrypto: { decryptEnvelope: decrypt || (async () => { throw new Error('no decryptor'); }) },
    renderMapMarkers: () => { calls.markerRenders++; },
    refreshAnalysisDashboard: () => { calls.dashboardRefreshes++; },
  };

  const pick = (re) => {
    const m = src.match(re);
    assert.ok(m, `map.js no longer contains ${re}`);
    return m[0];
  };
  const body = [
    pick(/var mapConfigEntries = \[\];[\s\S]*?var silentLoadInFlight = false;[^\n]*/),
    pick(/window\.loadMapConfiguration = async function[\s\S]*?\n\};/),
    pick(/window\.getLoadedSettings = function[\s\S]*?\n\};/),
    pick(/window\.ensureConfigLoaded = async function[\s\S]*?\n\};/),
    'return { loaded: function () { return mapConfigLoaded; } };',
  ].join('\n');
  const api = new Function('window', 'fetch', 'activeCenterView', body)(window, fetchStub, view);
  return { window, calls, ...api };
}

const ok = (obj) => ({ status: 200, ok: true, json: async () => obj });
const notFound = { status: 404, ok: false, json: async () => ({}) };

test('a served plain config reaches getLoadedSettings', async () => {
  const { window } = load({ responses: [ok(PLAIN_CONFIG)] });
  assert.equal(await window.ensureConfigLoaded({ noPrompt: true }), true);
  assert.deepEqual(window.getLoadedSettings().allowedScopes, SCOPES);
});

test('"no config file yet" is a normal empty state, not a failure', async () => {
  const { window, calls } = load({ responses: [notFound] });
  assert.equal(await window.ensureConfigLoaded({ noPrompt: true }), true);
  assert.deepEqual(calls.notes, [], 'the startup preload writes no status note');
});

test('the gate is idempotent: one fetch per session however many callers ask', async () => {
  const { window, calls } = load({ responses: [ok(PLAIN_CONFIG)] });
  await window.ensureConfigLoaded({ noPrompt: true });
  await window.ensureConfigLoaded();
  await window.ensureConfigLoaded();
  assert.equal(calls.fetches.length, 1);
});

test('concurrent callers share the one in-flight fetch', async () => {
  const { window, calls } = load({ responses: [ok(PLAIN_CONFIG)] });
  await Promise.all([window.ensureConfigLoaded({ noPrompt: true }), window.ensureConfigLoaded(), window.ensureConfigLoaded()]);
  assert.equal(calls.fetches.length, 1);
});

test('no server at all is survivable: no throw, no status note, gate left closed', async () => {
  const { window, calls, loaded } = load({ responses: [new TypeError('Failed to fetch')] });
  assert.equal(await window.ensureConfigLoaded({ noPrompt: true }), false);
  assert.equal(loaded(), false, 'a later interactive caller must still be able to retry');
  assert.deepEqual(calls.notes, []);
});

test('the startup preload never raises a password prompt', async () => {
  const envelope = { format: 'PSNetworkMapper-EncryptedConfig' };
  const { window, calls } = load({
    responses: [ok(envelope)],
    decrypt: async () => JSON.stringify(PLAIN_CONFIG),
  });
  assert.equal(await window.ensureConfigLoaded({ noPrompt: true }), false);
  assert.equal(calls.prompts, 0);
  assert.deepEqual(calls.notes, []);
});

test('the session password is still used silently, so an encrypted config usually loads at startup', async () => {
  const envelope = { format: 'PSNetworkMapper-EncryptedConfig' };
  const { window, calls } = load({
    responses: [ok(envelope)],
    sessionPassword: 'session-password',
    decrypt: async () => JSON.stringify(PLAIN_CONFIG),
  });
  assert.equal(await window.ensureConfigLoaded({ noPrompt: true }), true);
  assert.equal(calls.prompts, 0);
  assert.deepEqual(window.getLoadedSettings().allowedScopes, SCOPES);
});

test('a prompting caller does not inherit the silent preload\'s give-up', async () => {
  const envelope = { format: 'PSNetworkMapper-EncryptedConfig' };
  const { window, calls } = load({
    responses: [ok(envelope)],
    decrypt: async () => JSON.stringify(PLAIN_CONFIG),
  });
  const preload = window.ensureConfigLoaded({ noPrompt: true });
  const settingsTab = window.ensureConfigLoaded();
  assert.equal(await preload, false);
  assert.equal(await settingsTab, true, 'the Settings tab gets its prompt and the real config');
  assert.equal(calls.prompts, 1);
});

test('a config arriving while the Analysis view is open re-renders it', async () => {
  const { window, calls } = load({ responses: [ok(PLAIN_CONFIG)], view: 'analysis' });
  await window.ensureConfigLoaded({ noPrompt: true });
  assert.equal(calls.dashboardRefreshes, 1);
});

test('nothing is rendered before the config is awaited at startup', () => {
  // The dashboard reads thresholds and allowed scopes through the synchronous loadSettings(), so
  // the preload has to be the first thing DOMContentLoaded does.
  const handler = appSrc.match(/document\.addEventListener\('DOMContentLoaded', async function\(\) \{[\s\S]*?\n\}\);/)[0];
  const preloadAt = handler.indexOf('ensureConfigLoaded({ noPrompt: true })');
  assert.ok(preloadAt > -1, 'startup must preload the configuration');
  assert.match(handler, /await window\.ensureConfigLoaded\(\{ noPrompt: true \}\)/, 'and await it');
  assert.ok(preloadAt < handler.indexOf('resumeScanIfInProgress'), 'the preload must precede the scan resume');
  assert.ok(preloadAt < handler.indexOf('autoloadLastScan'), 'the preload must precede the snapshot autoload');
});

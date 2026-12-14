import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// persistence.js is browser-only, so it is evaluated against a minimal stub. The viewer is dark mode
// only; these tests pin that an old saved light preference cannot bring the light theme back.
const src = fs.readFileSync(new URL('../persistence.js', import.meta.url), 'utf8');

function makeEnv({ loadedSettings = {}, theme = 'dark' } = {}) {
  const store = {};
  const elements = {
    'setting-junosUsername': { value: '' },
    'setting-junosPassword': { value: '' },
  };
  // Every numeric setting input, so populateSettingsInputs' loop finds a target.
  for (const key of Object.keys(NUMERIC_IDS)) elements[key] = { value: '' };

  const root = {
    attrs: { 'data-theme': theme },
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return this.attrs[k]; },
  };
  const document = {
    documentElement: root,
    getElementById: (id) => elements[id] || null,
    addEventListener() {},
  };
  const localStorage = {
    getItem: (k) => (k in store ? store[k] : null),
    setItem: (k, v) => { store[k] = String(v); },
  };
  const saved = { settings: null, configSaves: 0 };
  const window = {
    getLoadedSettings: () => loadedSettings,
    setLoadedSettings: (s) => { saved.settings = s; },
    getLoadedCredentials: () => ({ username: '', password: '' }),
    setLoadedCredentials: () => {},
    ensureConfigLoaded: async () => true,
    saveConfiguration: async () => { saved.configSaves++; return true; },
    setStatus: () => {},
    renderCrawlAge: () => {},
    renderTrendChart: () => { saved.trendRendered = true; },
  };

  // The free globals persistence.js shares with the other page scripts.
  const fn = new Function('window', 'document', 'localStorage', 'loadedSnapshots',
    'activeSnapshotIndex', 'network', src);
  fn(window, document, localStorage, [], 0, null);

  return { window, document, localStorage, elements, root, store, saved };
}

const NUMERIC_IDS = {
  'setting-cpuWarnPct': 1, 'setting-cpuCriticalPct': 1, 'setting-memWarnPct': 1,
  'setting-memCriticalPct': 1, 'setting-crawlAgeFreshMin': 1, 'setting-crawlAgeStaleMin': 1,
  'setting-recentRebootMin': 1, clusterThreshold: 1, nodeSpacing: 1, leafSpacing: 1, minRadius: 1,
  'setting-lastUsedFloorFrameBytes': 1, 'setting-lastUsedFloorPps': 1,
};

test('dark mode only: a config holding darkMode:false from an older build does not switch to light', () => {
  const env = makeEnv({ theme: 'dark', loadedSettings: { darkMode: false } });
  env.window.populateSettingsInputs();

  assert.equal(env.root.getAttribute('data-theme'), 'dark');
  assert.equal(env.localStorage.getItem('darkMode'), null, 'no theme preference is cached any more');
});

test('dark mode only: saving the settings panel writes no darkMode key', async () => {
  const env = makeEnv({ theme: 'dark', loadedSettings: { darkMode: false } });
  for (const id of Object.keys(NUMERIC_IDS)) env.elements[id].value = '50';

  await env.window.saveSettingsPanel();

  assert.equal(env.saved.configSaves, 1);
  assert.equal('darkMode' in env.saved.settings, false);
  assert.equal(env.root.getAttribute('data-theme'), 'dark');
});

test('dark mode only: the page stamps data-theme="dark" unconditionally and offers no toggle', () => {
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.match(html, /document\.documentElement\.setAttribute\('data-theme', 'dark'\)/);
  assert.doesNotMatch(html, /setting-darkMode/);
  assert.doesNotMatch(html, /prefers-color-scheme/);
  assert.doesNotMatch(src, /setting-darkMode|initDarkModeToggle|applyDarkMode/);
});

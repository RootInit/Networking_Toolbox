import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const src = fs.readFileSync(new URL('../scan-network.js', import.meta.url), 'utf8');

// Runs scan-network.js against a server whose /api/scan-network/status answers with `answer`.
function scanEnv(answer) {
  const elements = { scanNetworkBtn: { disabled: false, textContent: 'Scan Network' }, loadBtn: { disabled: false }, loadFolderBtn: { disabled: false } };
  const status = [];
  const window = {
    setStatus: (msg, color) => status.push({ msg, color }),
    apiErrorText: () => 'error', processSelectedFiles: async () => {},
  };
  const document = { getElementById: id => elements[id] || null };
  const fetch = async () => ({ status: answer.status, ok: answer.status >= 200 && answer.status < 300, json: async () => answer.body });
  new Function('window', 'document', 'fetch', 'loadedSnapshots', 'globalTopologyData', src)(window, document, fetch, [], []);
  return { window, elements, status };
}

const settle = () => new Promise(r => setTimeout(r, 0));

for (const [name, answer] of [['404', { status: 404, body: { error: 'No network scan has been started since the server started.' } }],
                              ['200 idle', { status: 200, body: { status: 'idle' } }]]) {
  test(`with no scan job on the server (${name}), page load does not reattach and a follow says the scan is gone`, async () => {
    const env = scanEnv(answer);
    assert.equal(await env.window.resumeScanIfInProgress(), false);
    assert.equal(env.window.followRunningScan(), true);
    await settle(); await settle();
    assert.equal(env.window.isScanPollActive(), false);
    assert.match(env.status.at(-1).msg, /^The server no longer has a scan running/);
    assert.equal(env.elements.scanNetworkBtn.disabled, false);
    assert.equal(env.elements.loadBtn.disabled, false);
  });
}

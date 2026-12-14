import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// search.js and drawer.js are browser-only, so the pieces under test are lifted out and run against
// stubs, the same way interface-view.test.mjs treats drawer.js.
const searchSrc = fs.readFileSync(new URL('../search.js', import.meta.url), 'utf8');
const drawerSrc = fs.readFileSync(new URL('../drawer.js', import.meta.url), 'utf8');
const pick = (src, re) => { const m = src.match(re); assert.ok(m, `pattern not found: ${re}`); return m[0]; };
const MAC_BLOCK = pick(searchSrc, /\/\/ --- MAC matching[\s\S]*?\/\/ --- end MAC matching ---/);

const asArray = (v) => (Array.isArray(v) ? v.filter(x => x !== null && x !== undefined) : (v === null || v === undefined ? [] : [v]));
const normalizePort = (p) => String(p || '').split('.')[0];
const esc = (v) => String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));

const mac = new Function(MAC_BLOCK + '\nreturn { macHex, macQueryHex, macHexContains, clientMatchesQuery };')();

// --- MAC normalisation and matching ---------------------------------------------------------------

const STORED = 'aa:bb:cc:dd:ee:ff';

test('every common spelling of a full MAC finds it', () => {
  const stored = mac.macHex(STORED);
  assert.equal(stored, 'aabbccddeeff');
  for (const q of ['aa:bb:cc:dd:ee:ff', 'aa-bb-cc-dd-ee-ff', 'aa bb cc dd ee ff', 'aabbccddeeff',
    'aabb.ccdd.eeff', 'AA:BB:CC:DD:EE:FF', 'Aa-bB-cC-Dd-eE-Ff', 'AABB.CCDD.EEFF', '  aabbccddeeff  ']) {
    assert.ok(mac.macHexContains(stored, mac.macQueryHex(q)), `query ${JSON.stringify(q)}`);
  }
});

test('stored MACs in any spelling normalise to the same bare hex', () => {
  for (const s of ['AA:BB:CC:DD:EE:FF', 'aa-bb-cc-dd-ee-ff', 'aabb.ccdd.eeff', 'AABBCCDDEEFF']) {
    assert.equal(mac.macHex(s), 'aabbccddeeff');
  }
  assert.equal(mac.macHex('Unknown'), null);
  assert.equal(mac.macHex(null), null);
});

test('partial MACs find MACs containing those octets, in any spelling', () => {
  const stored = mac.macHex(STORED);
  for (const q of ['ddeeff', 'dd-ee', 'dd:ee:ff', 'DD EE', 'ccdd.eeff', 'aabb', 'ee-ff']) {
    assert.ok(mac.macHexContains(stored, mac.macQueryHex(q)), `query ${JSON.stringify(q)}`);
  }
  assert.ok(!mac.macHexContains(stored, mac.macQueryHex('ddeefa')));
  assert.ok(!mac.macHexContains(stored, mac.macQueryHex('11:22:33')));
});

test('a fragment straddling two octets is not a match', () => {
  // "bccd" is in "aabbccddeeff" only at an odd offset: half of bb, cc, half of dd.
  assert.ok(!mac.macHexContains('aabbccddeeff', mac.macQueryHex('bccd')));
  // ...but an aligned occurrence later in the MAC still counts.
  assert.ok(mac.macHexContains('0abcabcabcab', 'bcab'));
});

test('short, non-hex and IP-shaped queries are not read as MACs', () => {
  for (const q of ['', 'ab', 'a:b', 'abc', 'aa:b', '10.20', '10.20.0.12', '192.168', 'switch01', 'lab\\user', 'acc-01x', 'g', '1.2.3.4']) {
    assert.equal(mac.macQueryHex(q), null, `query ${JSON.stringify(q)}`);
  }
  // Longer than a MAC can be.
  assert.equal(mac.macQueryHex('aabbccddeeff00'), null);
});

test('Cisco dotted groups are MACs even when all digits; dotted digits otherwise are not', () => {
  assert.equal(mac.macQueryHex('0011.2233.4455'), '001122334455');
  assert.equal(mac.macQueryHex('2233.4455'), '22334455');
  assert.equal(mac.macQueryHex('10.200'), null);
  assert.equal(mac.macQueryHex('ccdd.ee'), 'ccddee');   // has hex letters, so not an IP fragment
});

test('clientMatchesQuery: IP and user by substring, MAC by any spelling', () => {
  const c = { IP: '10.20.1.5', MAC: 'AA:BB:CC:DD:EE:FF', Dot1x_User: 'lab\\alice' };
  assert.ok(mac.clientMatchesQuery(c, '10.20.1'));
  assert.ok(mac.clientMatchesQuery(c, 'alice'));
  assert.ok(mac.clientMatchesQuery(c, 'aabbccddeeff'));
  assert.ok(mac.clientMatchesQuery(c, 'dd-ee-ff'));
  assert.ok(!mac.clientMatchesQuery(c, 'bob'));
  assert.ok(!mac.clientMatchesQuery(c, ''));
  assert.ok(!mac.clientMatchesQuery(null, 'aabb'));
});

// --- the global search over an index -----------------------------------------------------------

const TOPOLOGY = [
  { DeviceIP: '10.0.0.1', Hostname: 'core01', StackMembers: [], TrueClients: [] },
  {
    DeviceIP: '10.0.0.2', Hostname: 'acc01', StackMembers: [],
    TrueClients: [
      { IP: '10.0.9.10', MAC: 'aa:bb:cc:dd:ee:ff', Port: 'ge-0/0/5.0', Dot1x_User: 'lab\\alice', VLAN_Tag: 30 },
      { IP: '10.0.9.11', MAC: '00:11:22:33:44:55', Port: 'ge-0/0/6.0', Dot1x_User: 'Unknown', VLAN_Tag: 30 },
      { IP: '10.0.9.12', MAC: '00:11:22:33:44:66', Port: 'ge-0/0/6.0', Dot1x_User: 'Unknown', VLAN_Tag: 100 },
    ],
    MedNeighbors: [{ LocalPort: 'ge-0/0/6', Hostname: 'PHONE-42', MacAddress: '00:11:22:33:44:66' }],
  },
];

function loadSearch() {
  const els = {
    globalSearch: { value: '' },
    searchResults: { innerHTML: '' },
    searchFieldIp: { checked: true }, searchFieldHostname: { checked: true }, searchFieldMac: { checked: true },
    searchFieldUser: { checked: true }, searchFieldSerial: { checked: true },
  };
  const document = { getElementById: (id) => els[id] || null };
  const out = { rows: null, goTo: [] };
  const window = {
    asArray, normalizePort,
    GraphLayout: { compareIpIds: (a, b) => a.localeCompare(b) },
    parseTimestampMs: () => null,
    renderResultsList: (rows) => { out.rows = rows; },
    goToSearchResult: (...args) => out.goTo.push(args),
  };
  const body = [
    pick(searchSrc, /var SEARCH_FIELD_LABELS = [^\n]*/),
    pick(searchSrc, /var SEARCH_FIELD_TABS = [^\n]*/),
    pick(searchSrc, /var SEARCH_FIELD_CHECKBOX = [^\n]*/),
    MAC_BLOCK,
    pick(searchSrc, /window\.buildSearchIndex = function[\s\S]*?\n\};/),
    pick(searchSrc, /window\.performGlobalSearch = function[\s\S]*?\n\};/),
    pick(searchSrc, /function searchResultFocus\(m\)[\s\S]*?\n\}/),
    'window.buildSearchIndex();',
    'return { search: (q) => { document.getElementById("globalSearch").value = q; window.performGlobalSearch(); return out.rows || []; } };',
  ].join('\n');
  const snapshots = [{ topology: TOPOLOGY, sourceFile: 'a.json' }];
  const api = new Function('window', 'document', 'esc', 'loadedSnapshots', 'activeSnapshotIndex', 'out',
    'let searchIndex = [], deviceByIp, searchHighlightQuery = "", currentSelectedNodeData = null;\n' + body)(window, document, esc, snapshots, 0, out);
  return { ...api, out };
}

test('search finds a client MAC typed bare, dashed, spaced, Cisco-dotted or partial', () => {
  const s = loadSearch();
  for (const q of ['aabbccddeeff', 'AA-BB-CC-DD-EE-FF', 'aa bb cc dd ee ff', 'aabb.ccdd.eeff', 'ddeeff', 'dd-ee']) {
    const rows = s.search(q).filter(r => /MAC Address/.test(r.line2Html));
    assert.equal(rows.length, 1, `query ${JSON.stringify(q)}`);
    assert.match(rows[0].line2Html, /aa:bb:cc:dd:ee:ff/);
    assert.match(rows[0].line2Html, /on ge-0\/0\/5</);
  }
});

test('a partial MAC shared by two clients returns both', () => {
  const s = loadSearch();
  assert.equal(s.search('0011.2233').filter(r => /MAC Address/.test(r.line2Html)).length, 2);
});

test('an IP fragment or a hostname does not drag in MAC rows', () => {
  const s = loadSearch();
  assert.equal(s.search('10.0').filter(r => /MAC Address/.test(r.line2Html)).length, 0);
  assert.equal(s.search('acc01').filter(r => /MAC Address/.test(r.line2Html)).length, 0);
});

test('picking a client hit opens the interfaces tab focused on that client and port', () => {
  const s = loadSearch();
  const rows = s.search('aabbccddeeff');
  rows[0].onClick();
  const [ip, tab, snap, focus] = s.out.goTo.at(-1);
  assert.equal(ip, '10.0.0.2');
  assert.equal(tab, 'tab-interfaces');
  assert.equal(snap, 0);
  assert.deepEqual(focus, { port: 'ge-0/0/5.0', client: 'aa:bb:cc:dd:ee:ff' });
});

test('a client IP or 802.1X user hit focuses the client by its MAC; a switch hit focuses nothing', () => {
  const s = loadSearch();
  s.search('lab\\alice').find(r => /Username/.test(r.line2Html)).onClick();
  assert.deepEqual(s.out.goTo.at(-1)[3], { port: 'ge-0/0/5.0', client: 'aa:bb:cc:dd:ee:ff' });
  s.search('10.0.9.11').find(r => /Client IP/.test(r.line2Html)).onClick();
  assert.deepEqual(s.out.goTo.at(-1)[3], { port: 'ge-0/0/6.0', client: '00:11:22:33:44:55' });
  s.search('core01')[0].onClick();
  assert.equal(s.out.goTo.at(-1)[3], null);
});

test('an LLDP-MED endpoint name is searchable and opens its port with that device lit', () => {
  const s = loadSearch();
  const row = s.search('phone-42').find(r => /Endpoint Name/.test(r.line2Html));
  assert.ok(row);
  row.onClick();
  assert.equal(s.out.goTo.at(-1)[1], 'tab-interfaces');
  assert.deepEqual(s.out.goTo.at(-1)[3], { port: 'ge-0/0/6', client: '00:11:22:33:44:66' });
});

test('result text is escaped', () => {
  const topo = [{ DeviceIP: '10.0.0.3', Hostname: '<b>x</b>', StackMembers: [], TrueClients: [{ IP: '10.9.9.9', MAC: 'aa:aa:aa:aa:aa:aa', Port: '<i>p</i>', Dot1x_User: '<script>' }] }];
  TOPOLOGY.push(...topo);
  try {
    const s = loadSearch();
    const html = s.search('script').map(r => r.line1Html + r.line2Html).join('');
    assert.ok(!/<script>|<i>|<b>x/.test(html), html);
  } finally {
    TOPOLOGY.splice(-1, 1);
  }
});

// --- search -> drawer selection --------------------------------------------------------------------

// Runs the real goToSearchResult -> focusClientFor -> selectInterfacePort chain against a stub drawer
// whose renderInterfaces records which port is open and which clients isFocusedClient lights.
function loadNavigation(device) {
  const log = [];
  const hideDown = { checked: true };
  const state = { currentSelectedNodeData: null, renders: [] };
  const document = {
    getElementById: (id) => (id === 'hideDownPorts' ? hideDown : null),
    querySelector: (sel) => {
      const last = state.renders.at(-1);
      if (sel.includes('client-focus')) return last && last.focused.length ? { scrollIntoView: () => log.push('scroll:client') } : null;
      if (sel.includes('intf-row.selected')) return last && last.port ? { scrollIntoView: () => log.push('scroll:row') } : null;
      return null;
    },
  };
  const window = {
    asArray, normalizePort,
    setActiveSnapshot: async () => {},
    openRightDrawer: (ip) => { log.push('open:' + ip); state.currentSelectedNodeData = device; },
    switchTab: (tab) => log.push('tab:' + tab),
    GraphLayout: { expandAncestors: () => {} },
    renderVisibleGraph: async () => {},
    revealDeviceInActiveView: (ip) => log.push('reveal:' + ip),
    setStatus: (m) => log.push('status:' + m),
  };
  const body = [
    MAC_BLOCK,
    'window.macHex = macHex; window.clientMatchesQuery = clientMatchesQuery;',
    pick(drawerSrc, /var selectedInterfacePort = null;/),
    pick(drawerSrc, /var focusedClient = null;/),
    pick(drawerSrc, /function isFocusedClient\(c\)[\s\S]*?\n\}/),
    pick(drawerSrc, /window\.selectInterfacePort = function[\s\S]*?\n\};/),
    pick(drawerSrc, /window\.focusClientFor = function[\s\S]*?\n\};/),
    pick(drawerSrc, /window\.focusPortFor = function[\s\S]*?\n\};/),
    pick(searchSrc, /var goToSearchResultGeneration = 0;/),
    pick(searchSrc, /window\.goToSearchResult = function[\s\S]*?\n\};/),
  ].join('\n').replace(/\bcurrentSelectedNodeData\b/g, 'state.currentSelectedNodeData') + `
    window.renderInterfaces = () => {
      const clients = window.asArray(state.currentSelectedNodeData && state.currentSelectedNodeData.TrueClients);
      state.renders.push({ port: selectedInterfacePort, focused: clients.filter(isFocusedClient).map(c => c.MAC) });
    };
    return { get selectedPort() { return selectedInterfacePort; } };`;
  const api = new Function('window', 'document', 'state',
    'var activeSnapshotIndex = 0, primaryTree = { parentOf: new Map(), childrenOf: new Map() }, expandedNodes = new Set();\n'
    + 'function getClusterThreshold() { return 50; }\n' + body)(window, document, state);
  return { api, window, log, state, hideDown };
}

const DEVICE = {
  DeviceIP: '10.0.0.2',
  Interfaces: [{ Port: 'ge-0/0/5', Admin: 'up', Link: 'down' }, { Port: 'ge-0/0/6', Admin: 'up', Link: 'up' }],
  TrueClients: [
    { IP: '10.0.9.10', MAC: 'aa:bb:cc:dd:ee:ff', Port: 'ge-0/0/5.0' },
    { IP: '10.0.9.11', MAC: '00:11:22:33:44:55', Port: 'ge-0/0/6.0' },
    { IP: '10.0.9.12', MAC: '00-11-22-33-44-66', Port: 'ge-0/0/6.0' },
  ],
};
const settle = () => new Promise(r => setTimeout(r, 0));

test('a client pick opens the drawer on Interfaces, expands its port, lights and scrolls to the client', async () => {
  const nav = loadNavigation(DEVICE);
  nav.window.goToSearchResult('10.0.0.2', 'tab-interfaces', 0, { port: 'ge-0/0/6.0', client: '00:11:22:33:44:66' });
  await settle();
  assert.deepEqual(nav.log.slice(0, 2), ['open:10.0.0.2', 'tab:tab-interfaces']);
  assert.equal(nav.api.selectedPort, 'ge-0/0/6');
  // Matched across spellings (stored with dashes, searched with colons), and only that one client.
  assert.deepEqual(nav.state.renders.at(-1), { port: 'ge-0/0/6', focused: ['00-11-22-33-44-66'] });
  assert.ok(nav.log.includes('scroll:client'));
  assert.ok(!nav.log.includes('scroll:row'));
  assert.ok(nav.log.includes('reveal:10.0.0.2'));
});

test('a client on a link-down port turns off "hide inactive ports" so its row exists', async () => {
  const nav = loadNavigation(DEVICE);
  nav.window.goToSearchResult('10.0.0.2', 'tab-interfaces', 0, { port: 'ge-0/0/5.0', client: 'aa:bb:cc:dd:ee:ff' });
  await settle();
  assert.equal(nav.hideDown.checked, false);
  assert.deepEqual(nav.state.renders.at(-1), { port: 'ge-0/0/5', focused: ['aa:bb:cc:dd:ee:ff'] });
});

test('without a port, the client is found by MAC in any spelling, or by IP', async () => {
  let nav = loadNavigation(DEVICE);
  nav.window.goToSearchResult('10.0.0.2', 'tab-interfaces', 0, { client: 'AABBCCDDEEFF' });
  await settle();
  assert.deepEqual(nav.state.renders.at(-1), { port: 'ge-0/0/5', focused: ['aa:bb:cc:dd:ee:ff'] });
  nav = loadNavigation(DEVICE);
  nav.window.goToSearchResult('10.0.0.2', 'tab-interfaces', 0, { client: '10.0.9.11' });
  await settle();
  assert.deepEqual(nav.state.renders.at(-1), { port: 'ge-0/0/6', focused: ['00:11:22:33:44:55'] });
});

test('clicking another port afterwards drops the search focus; a port-only drill-down lights nothing', async () => {
  const nav = loadNavigation(DEVICE);
  nav.window.goToSearchResult('10.0.0.2', 'tab-interfaces', 0, { port: 'ge-0/0/6', client: '00:11:22:33:44:55' });
  await settle();
  nav.window.selectInterfacePort('ge-0/0/5', { source: 'table' });
  assert.deepEqual(nav.state.renders.at(-1), { port: 'ge-0/0/5', focused: [] });
  nav.window.goToSearchResult('10.0.0.2', 'tab-interfaces', 0, { port: 'ge-0/0/6' });
  await settle();
  assert.deepEqual(nav.state.renders.at(-1), { port: 'ge-0/0/6', focused: [] });
  assert.ok(nav.log.includes('scroll:row'));
});

// --- the nested client row -----------------------------------------------------------------------

function loadSubRow(focusMac) {
  const window = {
    asArray, normalizePort,
    lookupVendor: () => ({ vendor: null, category: null }),
    formatVlanTag: (t) => String(t),
    renderDaisyChainBadge: () => '', renderEncryptorBadge: () => '', renderAccessPointBadge: () => '',
  };
  const body = [
    MAC_BLOCK,
    'window.macHex = macHex; window.clientMatchesQuery = clientMatchesQuery;',
    pick(drawerSrc, /var focusedClient = null;/),
    pick(drawerSrc, /function isFocusedClient\(c\)[\s\S]*?\n\}/),
    pick(drawerSrc, /function renderClientSubRow\([\s\S]*?\n\}/),
    `focusedClient = ${JSON.stringify(focusMac ? { port: 'ge-0/0/6', mac: focusMac, ip: null } : null)};`,
    'return renderClientSubRow;',
  ].join('\n');
  return new Function('window', 'esc', 'searchHighlightQuery', body)(window, esc, '');
}

test('client rows nest under their port: the last closes the rule, the picked one is ringed', () => {
  const render = loadSubRow('001122334466');
  const plain = render({ IP: '10.0.9.11', MAC: '00:11:22:33:44:55', Port: 'ge-0/0/6.0', VLAN_Tag: 30 }, new Map(), new Map(), false);
  const last = render({ IP: '10.0.9.12', MAC: '00:11:22:33:44:66', Port: 'ge-0/0/6.0', VLAN_Tag: 30 }, new Map(), new Map(), true);
  assert.match(plain, /class="client-subrow"/);
  assert.match(last, /class="client-subrow last csr-match client-focus"/);
  assert.match(last, /aria-current="true"/);
  assert.ok(!/client-focus|aria-current/.test(plain));
});

test('client row text is escaped', () => {
  const render = loadSubRow(null);
  const html = render({ IP: '<img src=x>', MAC: '00:11:22:33:44:55', Port: 'ge-0/0/6.0', VLAN_Tag: 30, Dot1x_User: '<b>u</b>', PortDesc: '"><script>' }, new Map(), new Map(), true);
  assert.ok(!/<img|<b>u|<script>/.test(html), html);
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// Accounts in the viewer: the sign-in page (lib\WebAuth.ps1), account.js (the signed-in bar, My
// account, Users & sign-in), the settings conflict flow in map.js (409 -> Reload), and following a
// crawl another user started (schedule.js, scan-network.js). account.js is a classic script that
// writes onto `window`, so a minimal window and DOM are shimmed before it loads. The shim refuses
// innerHTML: every name and message must go in as text.

const registry = new Map();
function makeElement(tag) {
  const el = {
    tagName: String(tag).toUpperCase(), children: [], attributes: {}, style: {}, listeners: {},
    className: '', disabled: false, hidden: false, checked: false, value: '', parent: null, _text: '', type: '',
    get id() { return this.attributes.id || ''; },
    set textContent(v) { this._text = String(v); this.children = []; },
    get textContent() { return this._text + this.children.map(c => c.textContent).join(''); },
    set innerHTML(v) { throw new Error('innerHTML must not be used'); },
    get firstChild() { return this.children[0] || null; },
    setAttribute(name, value) {
      this.attributes[name] = String(value);
      if (name === 'id') registry.set(String(value), this);
      if (name === 'value') this.value = String(value);
      if (name === 'type') this.type = String(value);
      if (name === 'hidden') this.hidden = true;
    },
    getAttribute(name) { return this.attributes[name]; },
    appendChild(child) { child.parent = this; this.children.push(child); return child; },
    removeChild(child) { this.children = this.children.filter(c => c !== child); child.parent = null; return child; },
    remove() { if (this.parent) this.parent.removeChild(this); if (this.id) registry.delete(this.id); },
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
    async fire(type) { for (const fn of this.listeners[type] || []) await fn({ preventDefault() {} }); },
    focus() {},
    querySelector(sel) {
      const cls = sel.replace(/^\./, '');
      for (const c of this.children) {
        if (String(c.className).split(' ').includes(cls)) return c;
        const hit = c.querySelector(sel);
        if (hit) return hit;
      }
      return null;
    },
    all() { return [this].concat(...this.children.map(c => c.all())); },
  };
  return el;
}
function inTree(el) { let e = el; while (e) { if (e === body) return true; e = e.parent; } return false; }
const body = makeElement('body');
function mount(id, tag = 'div') { const e = makeElement(tag); e.setAttribute('id', id); body.appendChild(e); return e; }
const accountBar = mount('account-bar');
const accountPanel = mount('account-panel');
const usersPanel = mount('users-panel');
const usersNav = mount('settings-nav-users', 'button');
const usersSection = mount('settings-section-users', 'section');
mount('settings-nav-account', 'button');
const settingsStatus = mount('settings-status', 'p');

global.document = {
  readyState: 'complete',
  body,
  createElement: makeElement,
  createTextNode: (t) => { const n = makeElement('#text'); n.textContent = t; return n; },
  addEventListener: () => {},
  getElementById: (id) => { const e = registry.get(id); return e && inTree(e) ? e : null; },
};

const calls = [];
let routes = {};
function reply(status, obj, headers) {
  return new Response(JSON.stringify(obj), { status, headers: Object.assign({ 'Content-Type': 'application/json' }, headers || {}) });
}
global.fetch = (url, init) => {
  calls.push({ url, init: init || {} });
  const key = ((init && init.method) || 'GET') + ' ' + url;
  const r = routes[key];
  if (!r) return Promise.resolve(reply(404, { error: 'no route ' + key }));
  return Promise.resolve(typeof r === 'function' ? r(url, init) : reply(200, r));
};
const confirmAnswers = [];
const promptAnswers = [];
global.window = {
  PSNM_ACCOUNT_NO_AUTOSTART: true,
  isFileOrigin: false,
  SIGN_IN_PATH: '/login',
  location: { href: 'http://localhost:8787/' },
  apiErrorText: (resp, body) => (body && body.error) || ('HTTP ' + resp.status),
  requestFailureText: (e) => String(e && e.message),
  confirm: () => (confirmAnswers.length ? confirmAnswers.shift() : true),
  prompt: () => (promptAnswers.length ? promptAnswers.shift() : null),
  setStatus: () => {},
};

await import('../account.js');
const A = global.window.PsnmAccount;
const settle = () => new Promise(resolve => setTimeout(resolve, 0));
const byId = (id) => document.getElementById(id);

const NOW = Date.parse('2026-05-04T12:00:00');
function sessionFor(user, extra) {
  return Object.assign({
    signedIn: true, user: Object.assign({ username: 'alice', displayName: 'alice', admin: true, hasIse: false, iseUsername: null, iseSetAt: null, lastSignIn: '2026-05-04T09:58:00Z' }, user || {}),
    mustChangePassword: false, canUnlockIse: true, sessionId: 's-alice', idleMinutes: 30, absoluteHours: 12,
    expiresAt: '2026-05-04T21:58:00Z', remote: false, passwordMinLength: 12,
  }, extra || {});
}

// ---------------------------------------------------------------------------------------------------
// The sign-in page

test('sign-in form: username + password posted to /api/login, browser autofill hints, no script at all', () => {
  const ps = fs.readFileSync(new URL('../../lib/WebAuth.ps1', import.meta.url), 'utf8');
  const fn = ps.slice(ps.indexOf('function Get-MapperLoginPageHtml'), ps.indexOf('function Send-MapperLoginPage'));
  assert.match(ps, /\$script:MapperLoginApiPath = '\/api\/login'/);
  assert.match(fn, /<form method="post" action="' \+ \$script:MapperLoginApiPath \+ '">/);
  assert.match(fn, /<label for="username">Username<\/label>/);
  assert.match(fn, /<input type="text" id="username" name="username" autocomplete="username"/);
  assert.match(fn, /<label for="password">Password<\/label>/);
  assert.match(fn, /<input type="password" id="password" name="password" autocomplete="current-password"/);
  assert.match(fn, /HtmlEncode\(\$Message\)/, 'the message is encoded');
  assert.match(fn, /HtmlEncode\(\$Username\)/, 'the typed username is encoded when the page comes back');
  assert.doesNotMatch(fn, /<script/i);
  // No shared-password field is left from before accounts.
  assert.doesNotMatch(ps, /name="token"|WebPassword/);
  const send = ps.slice(ps.indexOf('function Send-MapperLoginPage'), ps.indexOf('function Send-MapperLoginPage') + 900);
  assert.match(send, /default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'/);
});

// ---------------------------------------------------------------------------------------------------
// Pure helpers

test('a password change is checked before it is sent, with the same rules the server applies', () => {
  const P = A.passwordChangeProblem;
  assert.equal(P('', 'x', 'x', 12, 'alice'), 'Type your current password.');
  assert.equal(P('old-password-1', '', '', 12, 'alice'), 'Type a new password.');
  assert.match(P('old-password-1', 'short', 'short', 12, 'alice'), /at least 12 characters/);
  assert.match(P('old-password-1', 'AliceAliceAl', 'AliceAliceAl', 12, 'alicealiceal'), /cannot be the username/);
  assert.match(P('same-password-1', 'same-password-1', 'same-password-1', 12, 'alice'), /different/);
  assert.match(P('old-password-1', 'new-password-22', 'new-password-23', 12, 'alice'), /do not match/);
  assert.equal(P('old-password-1', 'new-password-22', 'new-password-22', 12, 'alice'), '');
});

test('the Users list says each account\'s role and every state that limits it; admins cannot act on themselves', () => {
  const u = { username: 'bob', admin: false, disabled: true, lockedSeconds: 60, failedSignIns: 6, mustChangePassword: true, hasIse: true, sessions: 2 };
  assert.equal(A.userStatusText(u), 'User - turned off - paused 60 s after 6 failed sign-ins - must change password - ISE login set - 2 sessions');
  assert.deepEqual(A.userActions(u, 'alice').map(a => a.action), ['reset', 'unlock', 'enable', 'make-admin', 'delete']);
  assert.deepEqual(A.userActions({ username: 'Alice', admin: true }, 'alice').map(a => a.action), ['reset']);
  assert.equal(A.userStatusText({ username: 'carol', admin: true, hasIse: false, sessions: 0 }), 'Admin - no ISE login');
});

test('session and ISE status read the way My account shows them', () => {
  const s = sessionFor({ hasIse: true, iseUsername: 'alice.ise', iseSetAt: new Date(NOW - 3600e3).toISOString() }, { expiresAt: new Date(NOW + 3 * 3600e3).toISOString() });
  assert.match(A.sessionExpiryText(s, NOW), /^This session signs out after 30 minutes without use, and today at \d\d:\d\d at the latest\.$/);
  assert.match(A.iseStatusText(s, NOW), /^Saved for alice\.ise \(today at \d\d:\d\d\)\. The terminal logs in to switches as this user\.$/);
  assert.match(A.iseStatusText(sessionFor(), NOW), /^Not set\./);
  assert.equal(A.isIPv4('10.1.1.5'), true);
  assert.equal(A.isIPv4('10.1.1.256'), false);
});

// ---------------------------------------------------------------------------------------------------
// My account

test('My account: the bar names who is signed in; the panel shows the session and the ISE login state', async () => {
  routes = { 'GET /api/session': sessionFor() };
  await A.loadSession();
  assert.equal(accountBar.style.display, '');
  assert.match(accountBar.textContent, /Signed in as alice\s*admin/);
  assert.ok(byId('account-signout-btn'));
  assert.equal(usersNav.hidden, false, 'an admin sees Users & sign-in');
  assert.match(accountPanel.textContent, /alice \(admin\)/);
  assert.match(accountPanel.textContent, /signs out after 30 minutes without use/);
  assert.match(byId('account-ise-status').textContent, /^Not set\./);
  assert.equal(byId('account-ise-save').disabled, false);
  assert.equal(byId('account-ise-clear').disabled, true, 'nothing to clear yet');
});

test('My account: a password change is refused here when the confirmation differs, then sent once and the inputs cleared', async () => {
  calls.length = 0;
  byId('account-pw-current').value = 'Alice-Old-Pass-1';
  byId('account-pw-new').value = 'Alice-New-Pass-22';
  byId('account-pw-confirm').value = 'Alice-New-Pass-23';
  await byId('account-password-form').fire('submit');
  assert.equal(calls.length, 0, 'nothing sent');
  assert.match(byId('account-pw-msg').textContent, /do not match/);
  routes['POST /api/account/password'] = { ok: true, otherSessionsClosed: 2, iseLost: false, session: sessionFor() };
  byId('account-pw-confirm').value = 'Alice-New-Pass-22';
  await byId('account-password-form').fire('submit');
  assert.equal(calls.length, 1);
  assert.deepEqual(JSON.parse(calls[0].init.body), { current: 'Alice-Old-Pass-1', new: 'Alice-New-Pass-22' });
  assert.equal(byId('account-pw-current').value, '');
  assert.equal(byId('account-pw-new').value, '');
  assert.match(byId('account-pw-msg').textContent, /^Password changed\. Your 2 other session\(s\) were signed out\./);
});

test('My account: the ISE login is saved, tested on a switch (read-only) and cleared through its own routes', async () => {
  calls.length = 0;
  const withIse = sessionFor({ hasIse: true, iseUsername: 'alice.ise', iseSetAt: '2026-05-04T10:00:00Z' });
  routes['POST /api/account/ise'] = { ok: true, session: withIse };
  byId('account-ise-user').value = 'alice.ise';
  byId('account-ise-pass').value = 'Ise-Secret-9';
  await byId('account-ise-form').fire('submit');
  assert.deepEqual(JSON.parse(calls[0].init.body), { username: 'alice.ise', password: 'Ise-Secret-9' });
  assert.match(byId('account-ise-status').textContent, /^Saved for alice\.ise/);
  assert.match(byId('account-ise-msg').textContent, /ISE login saved/);
  assert.equal(byId('account-ise-pass').value, '', 'the password input is cleared');

  routes['POST /api/account/ise/test'] = { ok: true, message: 'Logged in to sw-core-1 as alice.ise.' };
  byId('account-ise-test-ip').value = 'not-an-ip';
  await byId('account-ise-test').fire('click');
  assert.match(byId('account-ise-msg').textContent, /management IPv4 address/);
  byId('account-ise-test-ip').value = '10.1.1.5';
  await byId('account-ise-test').fire('click');
  assert.deepEqual(JSON.parse(calls.at(-1).init.body), { ip: '10.1.1.5' }, 'the saved login is tested when nothing is typed');
  assert.equal(byId('account-ise-msg').textContent, 'Login worked: Logged in to sw-core-1 as alice.ise.');

  routes['POST /api/account/ise/clear'] = { ok: true, session: sessionFor() };
  await byId('account-ise-clear').fire('click');
  assert.equal(calls.at(-1).url, '/api/account/ise/clear');
  assert.match(byId('account-ise-status').textContent, /^Not set\./);
});

test('My account: a console-link session cannot unlock the ISE login and says how to fix it', () => {
  A.setSession(sessionFor({ admin: false, username: 'bob', displayName: 'bob' }, { canUnlockIse: false }));
  assert.match(byId('account-ise-locked').textContent, /sign in with your password/);
  assert.equal(byId('account-ise-save').disabled, true);
  assert.equal(usersNav.hidden, true, 'Users & sign-in is hidden from a non-admin');
  assert.equal(usersSection.hidden, true);
});

test('terminal "Save as my ISE login": offered only to a session that can unlock it, posted to /api/account/ise only after the switch accepted the login', async () => {
  A.setSession(sessionFor({}, { canUnlockIse: false }));
  assert.equal(A.canSaveIseLogin(), false);
  A.setSession(sessionFor());
  assert.equal(A.canSaveIseLogin(), true);
  calls.length = 0;
  routes['POST /api/account/ise'] = { ok: true, session: sessionFor({ hasIse: true, iseUsername: 'jdoe' }) };
  const r = await A.saveIseLogin('jdoe', 'Sw1tch-Pass');
  assert.equal(r.ok, true);
  assert.equal(calls[0].url, '/api/account/ise');
  assert.deepEqual(JSON.parse(calls[0].init.body), { username: 'jdoe', password: 'Sw1tch-Pass' });
  assert.equal(window.currentSession.user.iseUsername, 'jdoe', 'the session info is refreshed');
  routes['POST /api/account/ise'] = () => reply(409, { error: 'This session cannot store an ISE login.' });
  const bad = await A.saveIseLogin('jdoe', 'x');
  assert.equal(bad.ok, false);
  assert.match(bad.error, /cannot store/);

  const src = fs.readFileSync(new URL('../terminal.js', import.meta.url), 'utf8');
  assert.match(src, /Save as my ISE login/);
  const connected = src.slice(src.indexOf("case 'connected':"), src.indexOf("case 'pong':"));
  assert.match(connected, /saveIseLogin\(cred\.username, cred\.password\)/, 'saved in the connected handler, after the switch accepted it');
  assert.doesNotMatch(src.slice(0, src.indexOf("case 'connected':")), /saveIseLogin\(/, 'never before the login worked');
  assert.match(src, /credentialMode === 'account' && !rt\.askLogin/, 'a refused saved login falls back to asking');
});

test('a forced password change (after an admin reset) covers the viewer until a new password is set', async () => {
  routes['POST /api/account/password'] = { ok: true, otherSessionsClosed: 0, session: sessionFor({ username: 'frank', displayName: 'frank', admin: false }) };
  A.setSession(sessionFor({ username: 'frank', displayName: 'frank', admin: false }, { mustChangePassword: true }));
  assert.ok(byId('account-must-change'));
  byId('account-must-current').value = 'Temp-Pass-1234';
  byId('account-must-new').value = 'Frank-Own-Pass-1';
  byId('account-must-confirm').value = 'Frank-Own-Pass-1';
  const form = byId('account-must-change').children[0];
  await form.fire('submit');
  assert.equal(byId('account-must-change'), null, 'gone once the password is changed');
});

// ---------------------------------------------------------------------------------------------------
// Users & sign-in (admin)

const USERS = {
  you: 'alice', passwordMinLength: 12,
  users: [
    { username: 'alice', displayName: 'alice', admin: true, disabled: false, hasIse: true, sessions: 1, lastSignIn: '2026-05-04T09:58:00Z', lastSignInIp: '127.0.0.1', lockedSeconds: 0, failedSignIns: 0 },
    { username: 'bob', displayName: 'bob', admin: false, disabled: false, hasIse: false, sessions: 1, lastSignIn: null, lockedSeconds: 30, failedSignIns: 5 },
  ],
};
const SESSIONS = { you: 's-alice', sessions: [
  { id: 's-alice', username: 'alice', clientIp: '127.0.0.1', via: 'password', signedIn: '2026-05-04T09:58:00Z', lastSeen: '2026-05-04T10:00:00Z', idleSeconds: 5 },
  { id: 's-bob', username: 'bob', clientIp: '10.20.1.7', via: 'password', signedIn: '2026-05-04T09:00:00Z', lastSeen: '2026-05-04T09:40:00Z', idleSeconds: 1200 },
] };
const SECURITY = { idleMinutes: 30, absoluteHours: 12, idleRange: [5, 480], absoluteRange: [1, 72], remote: true,
  lockout: { userMaxFailures: 5, ipMaxFailures: 10, baseSeconds: 30, maxSeconds: 900 } };

function rowFor(tableId, attr, value) {
  return byId(tableId).all().find(e => e.attributes[attr] === value);
}
function buttonIn(row, action) { return row.all().find(e => e.attributes['data-action'] === action); }

test('Users admin: accounts, sessions and the sign-in settings are listed; an admin is not offered actions on themselves', async () => {
  A.setSession(sessionFor());
  routes['GET /api/admin/users'] = USERS;
  routes['GET /api/admin/sessions'] = SESSIONS;
  routes['GET /api/admin/security'] = SECURITY;
  await A.refreshAdmin();
  const alice = rowFor('users-table', 'data-user', 'alice');
  const bob = rowFor('users-table', 'data-user', 'bob');
  assert.match(alice.textContent, /\(you\)/);
  assert.equal(buttonIn(alice, 'delete'), undefined);
  assert.equal(buttonIn(alice, 'disable'), undefined);
  assert.match(bob.textContent, /paused 30 s after 5 failed sign-ins/);
  assert.ok(buttonIn(bob, 'unlock'));
  assert.match(rowFor('sessions-table', 'data-session', 's-alice').textContent, /this tab/);
  assert.match(rowFor('sessions-table', 'data-session', 's-bob').textContent, /10\.20\.1\.7.*20 min ago/);
  assert.equal(byId('security-idle').value, '30');
  assert.match(usersPanel.textContent, /Remote access is on \(HTTPS\)/);
});

test('Users admin: adding a user shows its temporary password once; reset asks first; delete needs the name typed', async () => {
  calls.length = 0;
  routes['POST /api/admin/users'] = (url, init) => reply(201, { ok: true, user: { username: 'erin' }, temporaryPassword: 'Temp-Erin-Pass-7' });
  byId('users-add-name').value = 'erin';
  byId('users-add-admin').checked = true;
  await byId('users-add-form').fire('submit');
  assert.deepEqual(JSON.parse(calls.find(c => c.url === '/api/admin/users' && c.init.method === 'POST').init.body), { username: 'erin', admin: true });
  assert.equal(byId('users-temp-value').textContent, 'Temp-Erin-Pass-7');
  assert.match(byId('users-msg').textContent, /^Added erin\./);

  calls.length = 0;
  routes['POST /api/admin/users/action'] = (url, init) => reply(200, Object.assign({ ok: true }, JSON.parse(init.body).action === 'reset' ? { temporaryPassword: 'Temp-Bob-Pass-8' } : {}));
  confirmAnswers.push(false);
  await buttonIn(rowFor('users-table', 'data-user', 'bob'), 'reset').fire('click');
  assert.equal(calls.length, 0, 'a cancelled reset sends nothing');
  confirmAnswers.push(true);
  await buttonIn(rowFor('users-table', 'data-user', 'bob'), 'reset').fire('click');
  assert.deepEqual(JSON.parse(calls[0].init.body), { username: 'bob', action: 'reset' });
  assert.equal(byId('users-temp-value').textContent, 'Temp-Bob-Pass-8');

  calls.length = 0;
  promptAnswers.push(null);
  await buttonIn(rowFor('users-table', 'data-user', 'bob'), 'delete').fire('click');
  assert.equal(calls.length, 0, 'a cancelled delete sends nothing');
  promptAnswers.push(' bob ');
  await buttonIn(rowFor('users-table', 'data-user', 'bob'), 'delete').fire('click');
  assert.deepEqual(JSON.parse(calls[0].init.body), { username: 'bob', action: 'delete', confirm: 'bob' });
  assert.match(byId('users-msg').textContent, /^Deleted bob\./);
});

test('Users admin: another user\'s session is signed out from the list, and a refusal shows the server\'s words', async () => {
  calls.length = 0;
  routes['POST /api/admin/sessions/signout'] = { ok: true };
  await buttonIn(rowFor('sessions-table', 'data-session', 's-bob'), 'signout').fire('click');
  assert.deepEqual(JSON.parse(calls[0].init.body), { id: 's-bob' });
  assert.match(byId('users-msg').textContent, /^Signed out bob \(10\.20\.1\.7\)\./);
  routes['POST /api/admin/security'] = () => reply(400, { error: 'Idle timeout: a whole number of minutes from 5 to 480.' });
  byId('security-idle').value = '1';
  await byId('security-form').fire('submit');
  assert.equal(byId('users-msg').textContent, 'Idle timeout: a whole number of minutes from 5 to 480.');
});

// ---------------------------------------------------------------------------------------------------
// 409: settings saved by someone else in between

const mapSrc = fs.readFileSync(new URL('../map.js', import.meta.url), 'utf8');
function loadConfigFlow(fetchStub) {
  const pick = (re) => { const m = mapSrc.match(re); assert.ok(m, 'map.js no longer contains ' + re); return m[0]; };
  const fn = (name) => pick(new RegExp('window\\.' + name + ' = (?:async )?function[\\s\\S]*?\\n\\};'));
  const win = {
    notes: [], populated: 0, clean: 0,
    showMapStatus(m) { win.notes.push(m); },
    renderMapMarkers() {}, renderSaveConfigButton() {},
    apiErrorText: (resp, b) => (b && b.error) || 'HTTP ' + resp.status,
    readApiError: async (resp) => 'HTTP ' + resp.status,
    populateSettingsInputs() { win.populated++; },
    PsnmSettings: { markClean() { win.clean++; } },
  };
  const src = [
    pick(/var mapConfigEntries = \[\];[\s\S]*?var silentLoadInFlight = false;[^\n]*/),
    fn('loadMapConfiguration'), fn('getConfigVersion'), fn('describeConfigChange'), fn('showConfigConflict'),
    fn('hideConfigConflict'), fn('reloadConfigurationFromServer'), fn('ensureConfigLoaded'),
    'var pendingConfigEdits = new Map();',
    pick(/function computeSaveKeysToClear[\s\S]*?\n\}/), fn('saveConfiguration'),
    'return {};',
  ].join('\n');
  new Function('window', 'fetch', 'document', 'activeCenterView', src)(win, fetchStub, global.document, 'diagram');
  return win;
}

test('409 reload flow: a stale save names who saved, offers Reload, and the reloaded version is what the next save sends', async () => {
  const sent = [];
  let version = '"v1"';
  let config = { devices: [], credentials: null, settings: { cpuWarnPct: 50 } };
  const stub = (url, init) => {
    sent.push({ url, init: init || {} });
    if (url === '/api/config') return Promise.resolve(reply(200, config, { ETag: version }));
    const ifMatch = init.headers['If-Match'];
    if (ifMatch !== version) return Promise.resolve(reply(409, { error: 'Settings were changed by bob at 14:05 - reload.', reason: 'version-conflict', changedBy: 'bob', changedAt: '2026-05-04T14:05:00Z' }, { ETag: version }));
    version = '"v3"';
    return Promise.resolve(reply(200, { status: 'saved', version }, { ETag: version }));
  };
  const win = loadConfigFlow(stub);
  assert.equal(await win.ensureConfigLoaded(), true);
  assert.equal(win.getConfigVersion(), '"v1"');
  // bob saves from his browser in the meantime
  version = '"v2"'; config = { devices: [], credentials: null, settings: { cpuWarnPct: 70 } };
  assert.equal(await win.saveConfiguration(), false, 'nothing saved');
  assert.equal(sent.at(-1).init.headers['If-Match'], '"v1"');
  const banner = byId('config-conflict-banner');
  assert.ok(banner, 'the conflict banner is up: ' + JSON.stringify(win.notes));
  assert.equal(banner.attributes.role, 'alert');
  assert.equal(banner.querySelector('.config-conflict-text').textContent, 'Settings were changed by bob at 14:05 - reload.');
  assert.match(win.notes.at(-1), /changed by bob/);
  const reload = byId('config-conflict-reload');
  assert.equal(reload.textContent, 'Reload settings');
  await reload.fire('click');
  assert.equal(win.getConfigVersion(), '"v2"');
  assert.equal(win.populated, 1, 'the Settings form is refilled with bob\'s values');
  assert.equal(win.clean, 1);
  assert.equal(banner.style.display, 'none');
  assert.equal(await win.saveConfiguration(), true);
  assert.equal(sent.at(-1).init.headers['If-Match'], '"v2"');
  assert.equal(win.getConfigVersion(), '"v3"', 'the new version comes back with the save');
});

test('409 reload flow: no saved file yet is version "empty", and a 428 (no version) gets the same banner', async () => {
  const sent = [];
  const stub = (url, init) => {
    sent.push({ url, init: init || {} });
    if (url === '/api/config') return Promise.resolve(reply(200, {}, { ETag: '"empty"' }));
    return Promise.resolve(reply(428, { error: 'This save did not say which version of the settings it started from. Reload the viewer and try again. Nothing was saved.' }));
  };
  const win = loadConfigFlow(stub);
  await win.ensureConfigLoaded();
  assert.equal(win.getConfigVersion(), '"empty"');
  assert.equal(await win.saveConfiguration(), false);
  assert.equal(sent.at(-1).init.headers['If-Match'], '"empty"');
  assert.match(byId('config-conflict-banner').querySelector('.config-conflict-text').textContent, /did not say which version/);
});

// ---------------------------------------------------------------------------------------------------
// Following a crawl another user started

test('following another user\'s scan: the schedule poll follows any running crawl and says who started it', async () => {
  global.window.PSNM_SCHEDULE_NO_AUTOSTART = true;
  await import('../schedule.js');
  const S = global.window.PsnmSchedule;
  const running = { scanRunning: true, scanRunningScheduled: false, scanStartedBy: 'bob', scanStartedAt: new Date(NOW - 60e3).toISOString(), scanStartIp: '10.1.1.5' };
  assert.equal(S.pickUpAction('NetworkMap_A.json', running, [], false).follow, true);
  assert.equal(S.pickUpAction('NetworkMap_A.json', running, [], true).follow, false, 'not twice');
  assert.match(S.describeRunningScan(running, NOW), /^A crawl from 10\.1\.1\.5 started by bob \(today at \d\d:\d\d\)$/);
  assert.match(S.describeRunningScan({ scanRunning: true, quickRunning: true, scanRunningScheduled: true, scanStartedBy: 'the schedule' }, NOW), /^A quick check started by the schedule$/);
  // Settings saved elsewhere: taken at once when nothing is edited here, a notice when something is.
  assert.deepEqual(S.configChangeAction(undefined, { configVersion: '"v1"' }, false), { action: 'none', version: '"v1"' });
  assert.deepEqual(S.configChangeAction('"v1"', { configVersion: '"v2"' }, false), { action: 'reload', version: '"v2"' });
  assert.deepEqual(S.configChangeAction('"v1"', { configVersion: '"v2"' }, true), { action: 'notice', version: '"v2"' });
  assert.deepEqual(S.configChangeAction('"v1"', { configVersion: '"v2"' }, true, '"v2"'), { action: 'none', version: '"v2"' }, 'this tab\'s own save');
});

test('following another user\'s scan: Scan Network refused with 409 shows who is crawling and follows that job', async () => {
  const src = fs.readFileSync(new URL('../scan-network.js', import.meta.url), 'utf8');
  const ctl = () => ({ style: {}, value: '', textContent: '', listeners: {}, focus() {}, select() {},
    addEventListener(t, f) { this.listeners[t] = f; }, removeEventListener(t) { delete this.listeners[t]; } });
  const elements = { scanNetworkBtn: { disabled: false, textContent: 'Scan Network' }, loadBtn: { disabled: false }, loadFolderBtn: { disabled: false },
    'scan-start-ip-modal': ctl(), 'scan-start-ip-input': ctl(), 'scan-start-ip-error': ctl(), 'scan-start-ip-desc': ctl(),
    'scan-start-ip-confirm-btn': ctl(), 'scan-start-ip-cancel-btn': ctl() };
  const status = [];
  const polled = [];
  const busy = { error: 'A crawl from 10.1.1.5 started by bob from 10.20.1.7 at 14:05 is already running. Its progress shows here; wait for it to finish.', reason: 'scan-running', jobId: 'j-42', startedBy: 'bob' };
  const fetchStub = async (url, init) => {
    polled.push(url);
    if (url === '/api/scan-network' && init && init.method === 'POST') return { status: 409, ok: false, json: async () => busy };
    return { status: 200, ok: true, json: async () => ({ status: 'running', visited: 12, startedBy: 'bob', jobId: 'j-42' }) };
  };
  const win = {
    setStatus: (msg, color) => status.push({ msg, color }), apiErrorText: () => 'error', processSelectedFiles: async () => {},
    currentUserName: 'alice',
  };
  const doc = {
    getElementById: id => elements[id] || null,
  };
  new Function('window', 'document', 'fetch', 'loadedSnapshots', 'globalTopologyData', 'setTimeout',
    src)(win, doc, fetchStub, [], [], () => 0);
  const started = win.startNetworkScan();
  elements['scan-start-ip-input'].value = '10.9.9.9';
  elements['scan-start-ip-confirm-btn'].listeners.click();
  await started;
  await settle(); await settle();
  assert.equal(status[0].msg, busy.error);
  assert.equal(status[0].color, 'orange');
  assert.ok(polled.includes('/api/scan-network/status'), 'it follows the running job');
  assert.equal(elements.scanNetworkBtn.textContent, 'Scanning (12 found) - bob...');
  assert.equal(win.scanBusyText({ startedBy: 'carol', startedFrom: '10.0.0.9', quick: true }), 'A quick check started by carol from 10.0.0.9 is already running - showing its progress here.');
  assert.equal(win.scanBusyText({}), 'A scan is already running - showing its progress here.');
});

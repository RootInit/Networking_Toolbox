// Accounts in the viewer (lib\WebAuth.ps1 serves the routes): who is signed in, Sign out, a forced
// password change after an admin reset, Settings > My account (web password, the ISE login the
// in-browser terminal uses) and, for admins, Settings > Users & sign-in (accounts, active sessions,
// session timeouts).
//
// Every name, address and message here comes from the server or the user, so all of it is written
// with textContent - never innerHTML. Passwords typed here are sent once and the inputs are cleared;
// nothing is kept in memory or storage.
//
// The pure helpers at the top carry the wording and checks the node tests exercise; the DOM wiring
// below them gathers inputs and paints their answers.
(function () {
    'use strict';

    var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    function pad2(n) { return (n < 10 ? '0' : '') + n; }

    // "today at 14:05", "3 Feb at 09:10"; '' for nothing or a time that does not parse.
    function formatTime(iso, nowMs) {
        if (!iso) return '';
        var ms = Date.parse(iso);
        if (!Number.isFinite(ms)) return '';
        var d = new Date(ms);
        var n = new Date(nowMs === undefined ? Date.now() : nowMs);
        var hhmm = pad2(d.getHours()) + ':' + pad2(d.getMinutes());
        if (d.toDateString() === n.toDateString()) return 'today at ' + hhmm;
        return d.getDate() + ' ' + MONTHS[d.getMonth()] + (d.getFullYear() !== n.getFullYear() ? ' ' + d.getFullYear() : '') + ' at ' + hhmm;
    }

    // The reason a password change cannot be sent, or '' when it can. The server checks again.
    function passwordChangeProblem(current, next, confirm, minLength, username) {
        var min = minLength > 0 ? minLength : 12;
        if (!current) return 'Type your current password.';
        if (!next) return 'Type a new password.';
        if (next.length < min) return 'The new password needs at least ' + min + ' characters.';
        if (next.length > 256) return 'The new password is too long (256 characters at most).';
        if (username && next.toLowerCase() === String(username).toLowerCase()) return 'The password cannot be the username.';
        if (next === current) return 'Choose a password different from the current one.';
        if (next !== confirm) return 'The new password and its confirmation do not match.';
        return '';
    }

    function iseProblem(username, password) {
        if (!username) return 'Type your ISE (TACACS+/RADIUS) username.';
        if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(username)) return 'The ISE username starts with a letter or digit and has only letters, digits, ".", "_" or "-" (at most 32 characters).';
        if (!password) return 'Type your ISE password.';
        return '';
    }

    function isIPv4(text) {
        var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(text || '').trim());
        return !!m && m.slice(1).every(function (p) { return Number(p) <= 255; });
    }

    // One line for an account in the Users list: role and every state that blocks or limits it.
    function userStatusText(u) {
        if (!u) return '';
        var parts = [u.admin ? 'Admin' : 'User'];
        if (u.disabled) parts.push('turned off');
        if (u.lockedSeconds > 0) parts.push('paused ' + u.lockedSeconds + ' s after ' + u.failedSignIns + ' failed sign-ins');
        if (u.mustChangePassword) parts.push('must change password');
        parts.push(u.hasIse ? 'ISE login set' : 'no ISE login');
        if (u.sessions > 0) parts.push(u.sessions + (u.sessions === 1 ? ' session' : ' sessions'));
        return parts.join(' - ');
    }

    // The actions offered for an account, in order. `you` is the admin looking at the list: they
    // cannot turn off, demote or delete themselves (the server refuses it too).
    function userActions(u, you) {
        var self = !!u && !!you && String(u.username).toLowerCase() === String(you).toLowerCase();
        var out = [];
        if (!u) return out;
        out.push({ action: 'reset', label: 'Reset password' });
        if (u.lockedSeconds > 0 || u.failedSignIns > 0) out.push({ action: 'unlock', label: 'Unlock' });
        if (!self) {
            out.push(u.disabled ? { action: 'enable', label: 'Turn on' } : { action: 'disable', label: 'Turn off' });
            out.push(u.admin ? { action: 'remove-admin', label: 'Remove admin' } : { action: 'make-admin', label: 'Make admin' });
            out.push({ action: 'delete', label: 'Delete', danger: true });
        }
        return out;
    }

    function sessionExpiryText(session, nowMs) {
        if (!session || !session.signedIn) return '';
        var until = formatTime(session.expiresAt, nowMs);
        return 'This session signs out after ' + session.idleMinutes + ' minutes without use' + (until ? ', and ' + until + ' at the latest.' : '.');
    }

    function iseStatusText(session, nowMs) {
        var u = session && session.user;
        if (!u) return '';
        if (!u.hasIse) return 'Not set. The terminal asks for your switch login each time until you save one here.';
        var when = formatTime(u.iseSetAt, nowMs);
        return 'Saved for ' + u.iseUsername + (when ? ' (' + when + ')' : '') + '. The terminal logs in to switches as this user.';
    }

    var ACTION_DONE = {
        disable: 'Turned off', enable: 'Turned on', 'make-admin': 'Now an admin:', 'remove-admin': 'No longer an admin:',
        unlock: 'Unlocked', delete: 'Deleted', reset: 'Password reset for',
    };

    // ---- DOM helpers (browser only)
    function byId(id) { return typeof document !== 'undefined' && document && document.getElementById ? document.getElementById(id) : null; }
    function el(tag, attrs, text) {
        var e = document.createElement(tag);
        if (attrs) Object.keys(attrs).forEach(function (k) {
            if (k === 'className') e.className = attrs[k];
            else if (k === 'checked' || k === 'disabled') e[k] = !!attrs[k];
            else e.setAttribute(k, attrs[k]);
        });
        if (text !== undefined && text !== null) e.textContent = String(text);
        return e;
    }
    function clear(node) { while (node && node.firstChild) node.removeChild(node.firstChild); }
    function line(node, text, tone) {
        if (!node) return;
        node.textContent = text || '';
        node.className = 'account-msg' + (tone ? ' account-msg-' + tone : '');
    }
    function field(form, label, input, help) {
        var row = el('div', { className: 'account-field' });
        var id = input.id;
        row.appendChild(el('label', id ? { 'for': id } : null, label));
        row.appendChild(input);
        if (help) row.appendChild(el('p', { className: 'account-help' }, help));
        form.appendChild(row);
        return row;
    }

    async function api(method, url, body) {
        var init = { method: method, cache: 'no-store', headers: {} };
        if (body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
        var resp = await fetch(url, init);
        var data = await resp.json().catch(function () { return {}; });
        return { resp: resp, data: data, ok: resp.ok, error: resp.ok ? '' : window.apiErrorText(resp, data) };
    }

    // ---- state
    var state = { session: null, users: null, sessions: null, security: null, displays: null };

    function isAdmin() { return !!(state.session && state.session.user && state.session.user.admin); }

    async function loadSession() {
        if (window.isFileOrigin) return null;
        var r;
        try { r = await api('GET', '/api/session'); } catch (e) { return null; }
        if (!r.ok) return null;
        setSession(r.data && r.data.session ? r.data.session : r.data);
        return state.session;
    }

    function setSession(s) {
        state.session = s && s.signedIn ? s : null;
        window.currentSession = state.session;
        window.currentUserName = state.session ? state.session.user.username : null;
        renderBar();
        renderNav();
        renderAccount();
        if (state.session && state.session.mustChangePassword) showMustChange();
    }

    // ---- the bar above the side panel's tabs
    function renderBar() {
        var bar = byId('account-bar');
        if (!bar) return;
        clear(bar);
        if (!state.session) { bar.style.display = 'none'; return; }
        bar.style.display = '';
        var u = state.session.user;
        if (state.session.display) {
            // A wall display (lib/WebAuth.ps1): read-only, nothing to manage and no password to sign out of.
            var disp = el('span', { className: 'account-who', title: 'A read-only wall display, paired by a mapper admin' });
            disp.appendChild(el('span', { className: 'account-who-label' }, 'Wall display '));
            disp.appendChild(el('strong', { id: 'account-who-name' }, u.displayName || u.username));
            disp.appendChild(el('span', { className: 'account-badge' }, 'read-only'));
            bar.appendChild(disp);
            return;
        }
        var who = el('span', { className: 'account-who', title: 'Signed in to the mapper as ' + u.username });
        who.appendChild(el('span', { className: 'account-who-label' }, 'Signed in as '));
        who.appendChild(el('strong', { id: 'account-who-name' }, u.displayName || u.username));
        if (u.admin) who.appendChild(el('span', { className: 'account-badge' }, 'admin'));
        bar.appendChild(who);
        var mine = el('button', { type: 'button', id: 'account-open-btn', className: 'account-link-btn' }, 'My account');
        mine.addEventListener('click', function () { openSection('account'); });
        bar.appendChild(mine);
        var out = el('button', { type: 'button', id: 'account-signout-btn', className: 'account-link-btn' }, 'Sign out');
        out.addEventListener('click', signOut);
        bar.appendChild(out);
    }

    function renderNav() {
        var users = byId('settings-nav-users');
        var sec = byId('settings-section-users');
        var show = isAdmin();
        if (users) users.hidden = !show;
        if (sec) sec.hidden = !show;
        var acc = byId('settings-nav-account');
        if (acc) acc.hidden = !state.session;
    }

    function openSection(name) {
        if (typeof window.switchSidebarTab === 'function') window.switchSidebarTab('sidebar-tab-settings');
        if (window.PsnmSettings && typeof window.PsnmSettings.selectSection === 'function') window.PsnmSettings.selectSection(name);
        if (name === 'users') refreshAdmin();
    }

    async function signOut() {
        try { await fetch('/api/logout', { method: 'POST' }); } catch (e) { /* the sign-in page comes up either way */ }
        window.location.href = window.SIGN_IN_PATH || '/login';
    }

    // ---- My account
    function renderAccount() {
        var panel = byId('account-panel');
        if (!panel) return;
        clear(panel);
        var s = state.session;
        if (!s) {
            panel.appendChild(el('p', { className: 'account-help' }, window.isFileOrigin
                ? 'Accounts belong to the running mapper: open the viewer from its link to see yours.'
                : 'Not signed in.'));
            return;
        }
        var u = s.user;
        var head = el('div', { className: 'account-card' });
        head.appendChild(el('p', { className: 'account-title', id: 'account-title' }, (u.displayName || u.username) + (u.admin ? ' (admin)' : '')));
        head.appendChild(el('p', { className: 'account-help' }, sessionExpiryText(s, Date.now())));
        if (u.lastSignIn) head.appendChild(el('p', { className: 'account-help' }, 'Signed in ' + formatTime(u.lastSignIn, Date.now()) + (s.remote ? ' over HTTPS.' : '.')));
        panel.appendChild(head);

        // Web password
        var pw = el('form', { className: 'account-card', id: 'account-password-form', autocomplete: 'off' });
        pw.appendChild(el('p', { className: 'account-title' }, 'Web password'));
        pw.appendChild(el('p', { className: 'account-help' }, 'The password you sign in to this viewer with. Changing it signs out your other sessions and keeps your saved ISE login.'));
        var hiddenUser = el('input', { type: 'text', autocomplete: 'username', value: u.username, hidden: 'hidden', 'aria-hidden': 'true', tabindex: '-1' });
        pw.appendChild(hiddenUser);
        var cur = el('input', { type: 'password', id: 'account-pw-current', autocomplete: 'current-password', maxlength: '256' });
        var nw = el('input', { type: 'password', id: 'account-pw-new', autocomplete: 'new-password', maxlength: '256' });
        var cf = el('input', { type: 'password', id: 'account-pw-confirm', autocomplete: 'new-password', maxlength: '256' });
        field(pw, 'Current password', cur);
        field(pw, 'New password', nw, 'At least ' + (s.passwordMinLength || 12) + ' characters; a few words in a row are easy to remember.');
        field(pw, 'Confirm new password', cf);
        var pwBtn = el('button', { type: 'submit', id: 'account-pw-save' }, 'Change password');
        pw.appendChild(pwBtn);
        var pwMsg = el('p', { id: 'account-pw-msg', role: 'status', 'aria-live': 'polite', className: 'account-msg' });
        pw.appendChild(pwMsg);
        pw.addEventListener('submit', function (ev) { ev.preventDefault(); return changePassword(cur, nw, cf, pwBtn, pwMsg); });
        panel.appendChild(pw);

        // ISE login
        var ise = el('form', { className: 'account-card', id: 'account-ise-form', autocomplete: 'off' });
        ise.appendChild(el('p', { className: 'account-title' }, 'ISE login for the terminal'));
        ise.appendChild(el('p', { className: 'account-help' }, 'Your own TACACS+/RADIUS switch login. The in-browser terminal uses it to open SSH sessions as you, so ISE decides what you may do and logs it under your name. It is stored encrypted with a key made from your web password, and can only be read while you are signed in.'));
        ise.appendChild(el('p', { className: 'account-status', id: 'account-ise-status' }, iseStatusText(s, Date.now())));
        if (!s.canUnlockIse) {
            ise.appendChild(el('p', { className: 'account-msg account-msg-warn', id: 'account-ise-locked' },
                'This session was opened from the console link, so it cannot unlock or save your ISE login. Sign out and sign in with your password to use it.'));
        }
        var iu = el('input', { type: 'text', id: 'account-ise-user', autocomplete: 'off', spellcheck: 'false', maxlength: '32', value: u.iseUsername || '' });
        var ip = el('input', { type: 'password', id: 'account-ise-pass', autocomplete: 'new-password', maxlength: '512' });
        field(ise, 'ISE username', iu);
        field(ise, 'ISE password', ip, u.hasIse ? 'Type it again to replace the saved one.' : '');
        var row = el('div', { className: 'account-buttons' });
        var save = el('button', { type: 'submit', id: 'account-ise-save', disabled: !s.canUnlockIse }, u.hasIse ? 'Replace ISE login' : 'Save ISE login');
        var clr = el('button', { type: 'button', id: 'account-ise-clear', className: 'account-secondary', disabled: !u.hasIse }, 'Clear');
        row.appendChild(save);
        row.appendChild(clr);
        ise.appendChild(row);
        var testIp = el('input', { type: 'text', id: 'account-ise-test-ip', placeholder: '10.1.1.5', inputmode: 'decimal', spellcheck: 'false', autocomplete: 'off' });
        field(ise, 'Test on switch (IPv4)', testIp, 'Signs in once over the same SSH path as the terminal (nothing is run) to check the username and password. Uses what you typed above, or the saved login.');
        var test = el('button', { type: 'button', id: 'account-ise-test', className: 'account-secondary' }, 'Test login');
        ise.appendChild(test);
        var iseMsg = el('p', { id: 'account-ise-msg', role: 'status', 'aria-live': 'polite', className: 'account-msg' });
        ise.appendChild(iseMsg);
        ise.addEventListener('submit', function (ev) { ev.preventDefault(); return saveIse(iu, ip, save, iseMsg); });
        clr.addEventListener('click', function () { return clearIse(clr, iseMsg); });
        test.addEventListener('click', function () { return testIse(iu, ip, testIp, test, iseMsg); });
        panel.appendChild(ise);
    }

    async function changePassword(cur, nw, cf, btn, msg) {
        var s = state.session;
        var why = passwordChangeProblem(cur.value, nw.value, cf.value, s && s.passwordMinLength, s && s.user.username);
        if (why) { line(msg, why, 'error'); return false; }
        btn.disabled = true;
        try {
            var r = await api('POST', '/api/account/password', { current: cur.value, new: nw.value });
            cur.value = ''; nw.value = ''; cf.value = '';
            if (!r.ok) { line(msg, r.error, 'error'); return false; }
            if (r.data.session) setSession(r.data.session);
            var text = 'Password changed.';
            if (r.data.otherSessionsClosed > 0) text += ' Your ' + r.data.otherSessionsClosed + ' other session(s) were signed out.';
            if (r.data.iseLost) text += ' Your saved ISE login could not be kept - save it again.';
            line(byId('account-pw-msg') || msg, text, 'ok');
            return true;
        } catch (e) {
            line(msg, 'The password was not changed. ' + window.requestFailureText(e), 'error');
            return false;
        } finally { btn.disabled = false; }
    }

    async function saveIse(iu, ip, btn, msg) {
        var why = iseProblem(iu.value.trim(), ip.value);
        if (why) { line(msg, why, 'error'); return; }
        btn.disabled = true;
        try {
            var r = await api('POST', '/api/account/ise', { username: iu.value.trim(), password: ip.value });
            ip.value = '';
            if (!r.ok) { line(msg, r.error, 'error'); return; }
            if (r.data.session) setSession(r.data.session);
            line(byId('account-ise-msg'), 'ISE login saved. The terminal will use it.', 'ok');
        } catch (e) {
            line(msg, 'The ISE login was not saved. ' + window.requestFailureText(e), 'error');
        } finally { btn.disabled = false; }
    }

    async function clearIse(btn, msg) {
        if (typeof window.confirm === 'function' && !window.confirm('Clear your saved ISE login? The terminal will ask for it each time.')) return;
        btn.disabled = true;
        try {
            var r = await api('POST', '/api/account/ise/clear', {});
            if (!r.ok) { line(msg, r.error, 'error'); return; }
            if (r.data.session) setSession(r.data.session);
            line(byId('account-ise-msg'), 'ISE login cleared.', 'ok');
        } catch (e) {
            line(msg, 'Nothing was cleared. ' + window.requestFailureText(e), 'error');
        } finally { btn.disabled = false; }
    }

    async function testIse(iu, ip, testIp, btn, msg) {
        var target = testIp.value.trim();
        if (!isIPv4(target)) { line(msg, 'Type the management IPv4 address of a switch to test on.', 'error'); return; }
        var body = { ip: target };
        if (iu.value.trim() && ip.value) { body.username = iu.value.trim(); body.password = ip.value; }
        btn.disabled = true;
        line(msg, 'Logging in to ' + target + '...', '');
        try {
            var r = await api('POST', '/api/account/ise/test', body);
            if (!r.ok) { line(msg, r.error, 'error'); return; }
            line(msg, (r.data.ok ? 'Login worked: ' : 'Login failed: ') + (r.data.message || ''), r.data.ok ? 'ok' : 'error');
        } catch (e) {
            line(msg, 'The test did not run. ' + window.requestFailureText(e), 'error');
        } finally { btn.disabled = false; }
    }

    // ---- forced password change (an admin reset it, or the first sign-in with a temporary one)
    function showMustChange() {
        if (byId('account-must-change')) return;
        var s = state.session;
        var wrap = el('div', { id: 'account-must-change', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'account-must-title' });
        var card = el('form', { className: 'account-modal', autocomplete: 'off' });
        card.appendChild(el('h2', { id: 'account-must-title' }, 'Choose a new password'));
        card.appendChild(el('p', { className: 'account-help' }, 'Your password was set by an admin. Choose your own before using the viewer; nobody else will know it.'));
        card.appendChild(el('input', { type: 'text', autocomplete: 'username', value: s.user.username, hidden: 'hidden', 'aria-hidden': 'true', tabindex: '-1' }));
        var cur = el('input', { type: 'password', id: 'account-must-current', autocomplete: 'current-password' });
        var nw = el('input', { type: 'password', id: 'account-must-new', autocomplete: 'new-password' });
        var cf = el('input', { type: 'password', id: 'account-must-confirm', autocomplete: 'new-password' });
        field(card, 'Temporary password', cur);
        field(card, 'New password', nw, 'At least ' + (s.passwordMinLength || 12) + ' characters; a few words in a row are easy to remember.');
        field(card, 'Confirm new password', cf);
        var btn = el('button', { type: 'submit', id: 'account-must-save' }, 'Set password');
        card.appendChild(btn);
        var out = el('button', { type: 'button', className: 'account-secondary' }, 'Sign out');
        out.addEventListener('click', signOut);
        card.appendChild(out);
        var msg = el('p', { id: 'account-must-msg', role: 'alert', className: 'account-msg' });
        card.appendChild(msg);
        card.addEventListener('submit', async function (ev) {
            ev.preventDefault();
            if (await changePassword(cur, nw, cf, btn, msg)) {
                wrap.remove();
                if (typeof window.setStatus === 'function') window.setStatus('Password changed - welcome.', 'green');
            }
        });
        wrap.appendChild(card);
        document.body.appendChild(wrap);
        if (cur.focus) cur.focus();
    }

    // ---- Users & sign-in (admin)
    async function refreshAdmin() {
        if (!isAdmin()) return;
        var r1, r2, r3, r4;
        try {
            r1 = await api('GET', '/api/admin/users');
            r2 = await api('GET', '/api/admin/sessions');
            r3 = await api('GET', '/api/admin/security');
            r4 = await api('GET', '/api/admin/displays');
        } catch (e) {
            line(byId('users-msg'), 'Could not reach the mapper. ' + window.requestFailureText(e), 'error');
            return;
        }
        if (r1.ok) state.users = r1.data;
        if (r2.ok) state.sessions = r2.data;
        if (r3.ok) state.security = r3.data;
        state.displays = r4 && r4.ok ? r4.data : null;
        renderAdmin();
        if (!r1.ok) line(byId('users-msg'), r1.error, 'error');
    }

    function renderAdmin() {
        var panel = byId('users-panel');
        if (!panel) return;
        var keepMsg = byId('users-msg');
        var keep = keepMsg ? { text: keepMsg.textContent, cls: keepMsg.className } : null;
        clear(panel);
        if (!isAdmin()) { panel.appendChild(el('p', { className: 'account-help' }, 'Only a mapper admin can manage accounts.')); return; }
        var now = Date.now();
        var you = state.users ? state.users.you : (state.session && state.session.user.username);

        var msg = el('p', { id: 'users-msg', role: 'status', 'aria-live': 'polite', className: 'account-msg' });
        if (keep) { msg.textContent = keep.text; msg.className = keep.cls; }
        panel.appendChild(msg);
        var temp = el('div', { id: 'users-temp', className: 'account-temp', hidden: 'hidden' });
        panel.appendChild(temp);

        // Accounts
        var card = el('div', { className: 'account-card' });
        card.appendChild(el('p', { className: 'account-title' }, 'Accounts'));
        var table = el('table', { className: 'account-table', id: 'users-table' });
        var head = el('tr');
        ['User', 'Status', 'Last sign-in', ''].forEach(function (h) { head.appendChild(el('th', null, h)); });
        var thead = el('thead'); thead.appendChild(head); table.appendChild(thead);
        var tbody = el('tbody');
        (state.users ? state.users.users : []).forEach(function (u) {
            var tr = el('tr', { 'data-user': u.username });
            var name = el('td');
            name.appendChild(el('strong', null, u.username));
            if (u.displayName && u.displayName !== u.username) name.appendChild(el('span', { className: 'account-dim' }, ' ' + u.displayName));
            if (String(u.username).toLowerCase() === String(you).toLowerCase()) name.appendChild(el('span', { className: 'account-dim' }, ' (you)'));
            tr.appendChild(name);
            tr.appendChild(el('td', { className: u.disabled ? 'account-off' : '' }, userStatusText(u)));
            tr.appendChild(el('td', null, u.lastSignIn ? formatTime(u.lastSignIn, now) + (u.lastSignInIp ? ' from ' + u.lastSignInIp : '') : 'never'));
            var acts = el('td', { className: 'account-actions' });
            userActions(u, you).forEach(function (a) {
                var b = el('button', { type: 'button', className: 'account-small' + (a.danger ? ' account-danger' : ''), 'data-action': a.action }, a.label);
                b.addEventListener('click', function () { return userAction(u.username, a.action, b); });
                acts.appendChild(b);
            });
            tr.appendChild(acts);
            tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        card.appendChild(table);

        // Add
        var add = el('form', { className: 'account-add', id: 'users-add-form', autocomplete: 'off' });
        var nu = el('input', { type: 'text', id: 'users-add-name', placeholder: 'username', maxlength: '32', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'New username' });
        var adm = el('input', { type: 'checkbox', id: 'users-add-admin' });
        var admLabel = el('label', { 'for': 'users-add-admin', className: 'account-check' });
        admLabel.appendChild(adm);
        admLabel.appendChild(document.createTextNode(' admin'));
        var addBtn = el('button', { type: 'submit', id: 'users-add-btn' }, 'Add user');
        add.appendChild(nu); add.appendChild(admLabel); add.appendChild(addBtn);
        add.addEventListener('submit', function (ev) { ev.preventDefault(); return addUser(nu, adm, addBtn); });
        card.appendChild(add);
        card.appendChild(el('p', { className: 'account-help' }, 'A new account gets a temporary password, shown here once. Its owner chooses their own at first sign-in. Reset does the same and clears their saved ISE login.'));
        panel.appendChild(card);

        // Sessions
        var sc = el('div', { className: 'account-card' });
        sc.appendChild(el('p', { className: 'account-title' }, 'Signed-in sessions'));
        var st = el('table', { className: 'account-table', id: 'sessions-table' });
        var sh = el('tr');
        ['User', 'From', 'Signed in', 'Last active', ''].forEach(function (h) { sh.appendChild(el('th', null, h)); });
        var sthead = el('thead'); sthead.appendChild(sh); st.appendChild(sthead);
        var sb = el('tbody');
        var list = state.sessions ? state.sessions.sessions : [];
        list.slice().sort(function (a, b) { return String(a.username).localeCompare(String(b.username)); }).forEach(function (x) {
            var tr = el('tr', { 'data-session': x.id });
            tr.appendChild(el('td', null, x.username));
            tr.appendChild(el('td', null, x.clientIp + (x.via === 'launch-link' ? ' (console link)' : x.via === 'display' ? ' (wall display)' : '')));
            tr.appendChild(el('td', null, formatTime(x.signedIn, now)));
            tr.appendChild(el('td', null, x.idleSeconds < 60 ? 'just now' : Math.round(x.idleSeconds / 60) + ' min ago'));
            var td = el('td', { className: 'account-actions' });
            if (state.sessions && x.id === state.sessions.you) td.appendChild(el('span', { className: 'account-dim' }, 'this tab'));
            else {
                var b = el('button', { type: 'button', className: 'account-small', 'data-action': 'signout' }, 'Sign out');
                b.addEventListener('click', function () { return signOutSession(x, b); });
                td.appendChild(b);
            }
            tr.appendChild(td);
            sb.appendChild(tr);
        });
        st.appendChild(sb);
        sc.appendChild(st);
        if (!list.length) sc.appendChild(el('p', { className: 'account-help' }, 'Nobody is signed in.'));
        panel.appendChild(sc);

        renderDisplays(panel, now);

        // Session timeouts and the sign-in rules
        var sec = state.security;
        if (sec) {
            var f = el('form', { className: 'account-card', id: 'security-form', autocomplete: 'off' });
            f.appendChild(el('p', { className: 'account-title' }, 'Sign-in and sessions'));
            var idle = el('input', { type: 'number', id: 'security-idle', min: String(sec.idleRange[0]), max: String(sec.idleRange[1]), value: String(sec.idleMinutes) });
            var abs = el('input', { type: 'number', id: 'security-absolute', min: String(sec.absoluteRange[0]), max: String(sec.absoluteRange[1]), value: String(sec.absoluteHours) });
            field(f, 'Sign out after this many idle minutes', idle, sec.idleRange[0] + ' to ' + sec.idleRange[1] + '.');
            field(f, 'Longest session (hours)', abs, sec.absoluteRange[0] + ' to ' + sec.absoluteRange[1] + '. Everyone signs in again after this, however active.');
            var sbtn = el('button', { type: 'submit', id: 'security-save' }, 'Save sign-in settings');
            f.appendChild(sbtn);
            var lk = sec.lockout || {};
            f.appendChild(el('p', { className: 'account-help' }, 'Wrong passwords: an account pauses after ' + lk.userMaxFailures + ' failures in a row and an address after ' + lk.ipMaxFailures
                + ', for ' + lk.baseSeconds + ' s, doubling each time up to ' + Math.round(lk.maxSeconds / 60) + ' min. One account being paused never blocks the others.'));
            f.appendChild(el('p', { className: 'account-help' }, sec.remote
                ? 'Remote access is on (HTTPS). It is turned on and off when the mapper starts (-Remote), not here.'
                : 'Remote access is off: only this computer can open the viewer. Start the mapper with -Remote to allow other computers (see the README).'));
            f.addEventListener('submit', function (ev) { ev.preventDefault(); return saveSecurity(idle, abs, sbtn); });
            panel.appendChild(f);
        }
    }

    // ---- Wall displays: read-only NOC screens, paired once with a one-time link (lib/WebAuth.ps1)
    function displayStatusText(d, nowMs) {
        if (d.expired) return 'expired ' + formatTime(d.expires, nowMs);
        var parts = [];
        if (d.pairingPending) parts.push('waiting to be paired (link valid until ' + formatTime(d.pairingExpires, nowMs) + ')');
        else if (!d.paired) parts.push('not paired');
        else parts.push(d.connected ? 'connected' : 'paired');
        if (d.lastUsed) parts.push('last seen ' + formatTime(d.lastUsed, nowMs) + (d.lastIp ? ' from ' + d.lastIp : ''));
        parts.push('valid until ' + formatTime(d.expires, nowMs));
        return parts.join(', ');
    }

    function renderDisplays(panel, now) {
        var data = state.displays;
        if (!data) return;
        var card = el('div', { className: 'account-card', id: 'displays-card' });
        card.appendChild(el('p', { className: 'account-title' }, 'Wall displays'));
        card.appendChild(el('p', { className: 'account-help' }, 'A wall display is a NOC screen that shows the viewer in wall mode and stays signed in for weeks without anyone\'s password on it. It is read-only: it cannot crawl, ping, open a terminal, change settings or see the saved switch login. Add one, open its one-time link on the screen within '
            + data.pairMinutes + ' minutes, and remove it here to end it at once.'));
        var pairBox = el('div', { id: 'displays-pair', className: 'account-temp', hidden: 'hidden' });
        card.appendChild(pairBox);
        var list = Array.isArray(data.displays) ? data.displays : [];
        if (list.length) {
            var table = el('table', { className: 'account-table', id: 'displays-table' });
            var head = el('tr');
            ['Display', 'Status', 'Added', ''].forEach(function (h) { head.appendChild(el('th', null, h)); });
            var thead = el('thead'); thead.appendChild(head); table.appendChild(thead);
            var tbody = el('tbody');
            list.forEach(function (d) {
                var tr = el('tr', { 'data-display': d.id });
                tr.appendChild(el('td', null, d.name));
                tr.appendChild(el('td', { className: d.expired ? 'account-off' : '' }, displayStatusText(d, now)));
                tr.appendChild(el('td', null, formatTime(d.created, now) + (d.createdBy ? ' by ' + d.createdBy : '')));
                var acts = el('td', { className: 'account-actions' });
                var pair = el('button', { type: 'button', className: 'account-small', 'data-action': 'pair', title: 'Make a new one-time link (the screen paired now is signed out)' }, 'New link');
                pair.addEventListener('click', function () { return displayAction(d, 'pair', pair); });
                var rm = el('button', { type: 'button', className: 'account-small account-danger', 'data-action': 'remove', title: 'Revoke: the screen is signed out at once' }, 'Remove');
                rm.addEventListener('click', function () { return displayAction(d, 'remove', rm); });
                acts.appendChild(pair); acts.appendChild(rm);
                tr.appendChild(acts);
                tbody.appendChild(tr);
            });
            table.appendChild(tbody);
            card.appendChild(table);
        }
        var add = el('form', { className: 'account-add', id: 'displays-add-form', autocomplete: 'off' });
        var nm = el('input', { type: 'text', id: 'displays-add-name', placeholder: 'display name, e.g. NOC wall 1', maxlength: '40', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'New wall display name' });
        var days = el('input', { type: 'number', id: 'displays-add-days', min: '1', max: String(data.maxDays), value: String(data.defaultDays), 'aria-label': 'Valid for (days)', title: 'Valid for this many days (1 to ' + data.maxDays + ')' });
        var addBtn = el('button', { type: 'submit', id: 'displays-add-btn' }, 'Add display');
        add.appendChild(nm); add.appendChild(days); add.appendChild(el('span', { className: 'account-dim' }, ' days '));
        add.appendChild(addBtn);
        add.addEventListener('submit', function (ev) { ev.preventDefault(); return addDisplay(nm, days, addBtn); });
        card.appendChild(add);
        panel.appendChild(card);
    }

    function showPairing(name, path, minutes) {
        var box = byId('displays-pair');
        if (!box) return;
        clear(box);
        box.hidden = false;
        var link = (window.location && window.location.origin ? window.location.origin : '') + path;
        box.appendChild(el('p', null, 'One-time link for ' + name + ' - open it on the wall screen within ' + minutes + ' minutes. It works once and is shown only now:'));
        box.appendChild(el('code', { id: 'displays-pair-value' }, link));
        var copy = el('button', { type: 'button', className: 'account-small' }, 'Copy');
        copy.addEventListener('click', function () {
            if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(link).then(function () { copy.textContent = 'Copied'; }, function () {});
        });
        box.appendChild(copy);
        var hide = el('button', { type: 'button', className: 'account-small' }, 'Hide');
        hide.addEventListener('click', function () { clear(box); box.hidden = true; });
        box.appendChild(hide);
    }

    async function addDisplay(nameInput, daysInput, btn) {
        var name = nameInput.value.trim();
        if (!/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$/.test(name)) { line(byId('users-msg'), 'Name the display with 1 to 40 letters, digits, spaces, ".", "_" or "-".', 'error'); return; }
        btn.disabled = true;
        try {
            var r = await api('POST', '/api/admin/displays', { name: name, days: Number(daysInput.value) });
            if (!r.ok) { line(byId('users-msg'), r.error, 'error'); return; }
            await refreshAdmin();
            line(byId('users-msg'), 'Added the wall display ' + name + '.', 'ok');
            showPairing(name, r.data.pairingPath, r.data.pairMinutes);
        } catch (e) {
            line(byId('users-msg'), 'No display was added. ' + window.requestFailureText(e), 'error');
        } finally { btn.disabled = false; }
    }

    async function displayAction(d, action, btn) {
        var q = action === 'remove'
            ? 'Remove the wall display "' + d.name + '"? Its screen is signed out at once.'
            : 'Make a new link for "' + d.name + '"? The screen paired now is signed out until the new link is opened.';
        if (typeof window.confirm === 'function' && !window.confirm(q)) return;
        if (btn) btn.disabled = true;
        try {
            var r = await api('POST', '/api/admin/displays/action', { id: d.id, action: action });
            if (!r.ok) { line(byId('users-msg'), r.error, 'error'); return; }
            await refreshAdmin();
            line(byId('users-msg'), (action === 'remove' ? 'Removed the wall display ' : 'New link for ') + d.name + '.', 'ok');
            if (r.data.pairingPath) showPairing(d.name, r.data.pairingPath, r.data.pairMinutes);
        } catch (e) {
            line(byId('users-msg'), 'Nothing was changed. ' + window.requestFailureText(e), 'error');
        } finally { if (btn) btn.disabled = false; }
    }

    function showTemp(username, password) {
        var box = byId('users-temp');
        if (!box) return;
        clear(box);
        box.hidden = false;
        box.appendChild(el('p', null, 'Temporary password for ' + username + ' (shown only this once - give it to them; they choose their own at first sign-in):'));
        var code = el('code', { id: 'users-temp-value' }, password);
        box.appendChild(code);
        var copy = el('button', { type: 'button', className: 'account-small' }, 'Copy');
        copy.addEventListener('click', function () {
            if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(password).then(function () { copy.textContent = 'Copied'; }, function () {});
        });
        box.appendChild(copy);
        var hide = el('button', { type: 'button', className: 'account-small' }, 'Hide');
        hide.addEventListener('click', function () { clear(box); box.hidden = true; });
        box.appendChild(hide);
    }

    async function addUser(nameInput, adminInput, btn) {
        var name = nameInput.value.trim();
        if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(name)) { line(byId('users-msg'), 'A username starts with a letter or digit and has only letters, digits, ".", "_" or "-" (at most 32 characters).', 'error'); return; }
        btn.disabled = true;
        try {
            var r = await api('POST', '/api/admin/users', { username: name, admin: !!adminInput.checked });
            if (!r.ok) { line(byId('users-msg'), r.error, 'error'); return; }
            await refreshAdmin();
            line(byId('users-msg'), 'Added ' + name + '.', 'ok');
            showTemp(name, r.data.temporaryPassword);
        } catch (e) {
            line(byId('users-msg'), 'Nobody was added. ' + window.requestFailureText(e), 'error');
        } finally { btn.disabled = false; }
    }

    async function userAction(username, action, btn) {
        var body = { username: username, action: action };
        if (action === 'delete') {
            var typed = typeof window.prompt === 'function' ? window.prompt('Delete the account "' + username + '"? Its sessions end at once and this cannot be undone. Type the username to confirm:') : null;
            if (typed === null || typed === undefined) return;
            body.confirm = String(typed).trim();
        } else if (action === 'reset' || action === 'disable') {
            var q = action === 'reset'
                ? 'Reset the password of "' + username + '"? They are signed out, get a temporary password, and their saved ISE login is cleared.'
                : 'Turn off "' + username + '"? They are signed out at once and cannot sign in until it is turned on again.';
            if (typeof window.confirm === 'function' && !window.confirm(q)) return;
        }
        if (btn) btn.disabled = true;
        try {
            var r = await api('POST', '/api/admin/users/action', body);
            if (!r.ok) { line(byId('users-msg'), r.error, 'error'); return; }
            await refreshAdmin();
            line(byId('users-msg'), ACTION_DONE[action] + ' ' + username + '.', 'ok');
            if (r.data.temporaryPassword) showTemp(username, r.data.temporaryPassword);
        } catch (e) {
            line(byId('users-msg'), 'Nothing was changed. ' + window.requestFailureText(e), 'error');
        } finally { if (btn) btn.disabled = false; }
    }

    async function signOutSession(x, btn) {
        btn.disabled = true;
        try {
            var r = await api('POST', '/api/admin/sessions/signout', { id: x.id });
            await refreshAdmin();
            line(byId('users-msg'), r.ok ? 'Signed out ' + x.username + ' (' + x.clientIp + ').' : r.error, r.ok ? 'ok' : 'error');
        } catch (e) {
            line(byId('users-msg'), 'Nobody was signed out. ' + window.requestFailureText(e), 'error');
        } finally { btn.disabled = false; }
    }

    async function saveSecurity(idle, abs, btn) {
        btn.disabled = true;
        try {
            var r = await api('POST', '/api/admin/security', { idleMinutes: Number(idle.value), absoluteHours: Number(abs.value) });
            if (!r.ok) { line(byId('users-msg'), r.error, 'error'); return; }
            state.security = r.data;
            renderAdmin();
            line(byId('users-msg'), 'Sign-in settings saved: sign out after ' + r.data.idleMinutes + ' idle minutes, ' + r.data.absoluteHours + ' hours at most.', 'ok');
        } catch (e) {
            line(byId('users-msg'), 'Not saved. ' + window.requestFailureText(e), 'error');
        } finally { btn.disabled = false; }
    }

    function init() {
        if (window.isFileOrigin) { renderBar(); renderNav(); renderAccount(); return; }
        var usersNav = byId('settings-nav-users');
        if (usersNav) usersNav.addEventListener('click', refreshAdmin);
        var accNav = byId('settings-nav-account');
        if (accNav) accNav.addEventListener('click', function () { loadSession(); });
        loadSession();
    }

    // The terminal's "Save as my ISE login" (web-src/terminal.js), after a typed login worked.
    async function saveIseLogin(username, password) {
        var r = await api('POST', '/api/account/ise', { username: username, password: password });
        if (r.ok && r.data && r.data.session) setSession(r.data.session);
        return { ok: r.ok, error: r.error };
    }
    function canSaveIseLogin() { return !!(state.session && state.session.canUnlockIse); }

    window.PsnmAccount = {
        saveIseLogin: saveIseLogin, canSaveIseLogin: canSaveIseLogin,
        formatTime: formatTime, passwordChangeProblem: passwordChangeProblem, iseProblem: iseProblem, isIPv4: isIPv4,
        userStatusText: userStatusText, userActions: userActions, displayStatusText: displayStatusText, sessionExpiryText: sessionExpiryText, iseStatusText: iseStatusText,
        init: init, loadSession: loadSession, setSession: setSession, refreshAdmin: refreshAdmin, renderAdmin: renderAdmin,
        openSection: openSection, signOut: signOut, _state: state,
    };

    if (typeof document !== 'undefined' && document && typeof document.addEventListener === 'function' && !window.PSNM_ACCOUNT_NO_AUTOSTART) {
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
        else init();
    }
})();

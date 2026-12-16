// The in-browser SSH terminal's pure half: the tab and pane model, the read-only Junos command
// palette, the paste check, configuration-mode detection from the prompt, the reconnect rule, the
// asciicast v2 recording (output only) and the settings sanitizer. No DOM and no network: terminal.js
// drives the page and the WebSocket, and this file runs under Node in the test suite.

(function () {
    'use strict';

    var MAX_PANES = 4;
    var RECORDING_MAX_BYTES = 32 * 1024 * 1024;

    // ---- Tabs and panes ------------------------------------------------------------------------
    // A tab holds 1-4 panes laid out in one direction ('h' side by side, 'v' stacked); each pane is
    // one SSH session. The model holds ids and flags only; terminal.js keeps the xterm and socket.

    function createState() {
        return { tabs: [], activeTabId: null, nextId: 1 };
    }
    function newPane(state, device) {
        var id = 'p' + (state.nextId++);
        return { id: id, ip: device.ip, name: device.name || '', status: 'new', mode: null };
    }
    function findTab(state, tabId) {
        for (var i = 0; i < state.tabs.length; i++) { if (state.tabs[i].id === tabId) return state.tabs[i]; }
        return null;
    }
    function findPane(state, paneId) {
        for (var i = 0; i < state.tabs.length; i++) {
            var t = state.tabs[i];
            for (var j = 0; j < t.panes.length; j++) { if (t.panes[j].id === paneId) return { tab: t, pane: t.panes[j], index: j }; }
        }
        return null;
    }
    function addTab(state, device) {
        var tab = { id: 't' + (state.nextId++), panes: [], orientation: 'h', activePaneId: null, activity: false };
        var pane = newPane(state, device);
        tab.panes.push(pane);
        tab.activePaneId = pane.id;
        state.tabs.push(tab);
        state.activeTabId = tab.id;
        return { tab: tab, pane: pane };
    }
    // Splits the tab: a new pane to the same switch, laid out 'h' (side by side) or 'v' (stacked).
    // Null when the tab already has MAX_PANES.
    function splitPane(state, tabId, orientation) {
        var tab = findTab(state, tabId);
        if (!tab || tab.panes.length >= MAX_PANES) return null;
        var from = findPane(state, tab.activePaneId);
        var device = from ? from.pane : tab.panes[0];
        var pane = newPane(state, { ip: device.ip, name: device.name });
        tab.panes.splice(from ? from.index + 1 : tab.panes.length, 0, pane);
        tab.orientation = orientation === 'v' ? 'v' : 'h';
        tab.activePaneId = pane.id;
        return pane;
    }
    function activateTab(state, tabId) {
        var tab = findTab(state, tabId);
        if (!tab) return null;
        state.activeTabId = tab.id;
        tab.activity = false;
        return tab;
    }
    function focusPane(state, paneId) {
        var hit = findPane(state, paneId);
        if (!hit) return null;
        hit.tab.activePaneId = paneId;
        activateTab(state, hit.tab.id);
        return hit.pane;
    }
    // Removes one pane; the tab goes with its last pane. Returns the ids removed so the caller can
    // close their sessions: { paneIds, tabClosed }.
    function closePane(state, paneId) {
        var hit = findPane(state, paneId);
        if (!hit) return { paneIds: [], tabClosed: false };
        if (hit.tab.panes.length === 1) return closeTab(state, hit.tab.id);
        hit.tab.panes.splice(hit.index, 1);
        if (hit.tab.activePaneId === paneId) hit.tab.activePaneId = hit.tab.panes[Math.max(0, hit.index - 1)].id;
        return { paneIds: [paneId], tabClosed: false };
    }
    function closeTab(state, tabId) {
        var idx = -1;
        for (var i = 0; i < state.tabs.length; i++) { if (state.tabs[i].id === tabId) idx = i; }
        if (idx < 0) return { paneIds: [], tabClosed: false };
        var tab = state.tabs[idx];
        state.tabs.splice(idx, 1);
        if (state.activeTabId === tabId) {
            var next = state.tabs[Math.min(idx, state.tabs.length - 1)] || null;
            state.activeTabId = next ? next.id : null;
            if (next) next.activity = false;
        }
        return { paneIds: tab.panes.map(function (p) { return p.id; }), tabClosed: true };
    }
    // Output arrived for a pane: its tab is marked when it is not the one on screen.
    function markActivity(state, paneId) {
        var hit = findPane(state, paneId);
        if (!hit || hit.tab.id === state.activeTabId) return false;
        if (hit.tab.activity) return false;
        hit.tab.activity = true;
        return true;
    }
    // The tab's label: the first pane's switch, with the pane count when split.
    function tabLabel(tab) {
        var p = tab.panes[0];
        var base = p.name || p.ip;
        return tab.panes.length > 1 ? base + ' (' + tab.panes.length + ')' : base;
    }

    // ---- Pane status and reconnect --------------------------------------------------------------
    var LIVE_STATUSES = { connecting: true, connected: true, authenticating: true };
    // A closed, failed or blocked pane can be reconnected in one click; a live one cannot. A changed
    // host key is reconnectable only through the explicit accept, never by the plain button.
    function canReconnect(pane) {
        if (!pane || LIVE_STATUSES[pane.status]) return false;
        return pane.status !== 'new' && pane.status !== 'hostkey-changed';
    }
    function statusText(status) {
        switch (status) {
            case 'new': return 'Starting';
            case 'connecting': return 'Connecting';
            case 'authenticating': return 'Signing in';
            case 'connected': return 'Connected';
            case 'hostkey-changed': return 'Host key changed - blocked';
            case 'error': return 'Failed';
            default: return 'Closed';
        }
    }

    // ---- Configuration mode ---------------------------------------------------------------------
    // From the last lines on screen (bottom last). Junos: "user@host> " operational, "user@host# "
    // configuration (with "[edit ...]" on the line above), "% " / "user@host:~ % " the FreeBSD shell.
    var PROMPT_OP = /^[^\s@]+@[^\s>#%]+>\s?$/;
    var PROMPT_CONF = /^[^\s@]+@[^\s>#%]+#\s?$/;
    var PROMPT_SHELL = /(^|\s)%\s?$/;
    var EDIT_LINE = /^\[edit(\s[^\]]*)?\]\s*$/;
    function detectMode(lines) {
        if (!lines || !lines.length) return null;
        var i = lines.length - 1;
        while (i >= 0 && !String(lines[i]).trim()) i--;
        if (i < 0) return null;
        var last = String(lines[i]).replace(/\s+$/, ' ').replace(/^\s+/, '');
        var trimmed = last.replace(/\s+$/, '');
        // The prompt may already hold typed text: the mode is the prompt's last char before it.
        var prompt = trimmed.match(/^([^\s@]+@[^\s>#%]+)([>#%])/);
        if (prompt) {
            if (prompt[2] === '#') return 'config';
            if (prompt[2] === '>') return 'operational';
            return 'shell';
        }
        if (PROMPT_OP.test(trimmed)) return 'operational';
        if (PROMPT_CONF.test(trimmed)) return 'config';
        if (PROMPT_SHELL.test(trimmed)) return 'shell';
        if (EDIT_LINE.test(trimmed)) return 'config';
        // A prompt-less last line (output still scrolling): an [edit] marker just above still counts.
        for (var k = i - 1; k >= 0 && k >= i - 2; k--) { if (EDIT_LINE.test(String(lines[k]).trim())) return 'config'; }
        return null;
    }

    // ---- Command palette ------------------------------------------------------------------------
    // Read-only operational commands. Picking one types it at the prompt without Enter.
    var PALETTE = [
        { cmd: 'show interfaces terse', hint: 'Every interface, admin and link state' },
        { cmd: 'show interfaces descriptions', hint: 'Interfaces that have a description' },
        { cmd: 'show interfaces ge-0/0/0 extensive', hint: 'One port in full: errors, counters, optics' },
        { cmd: 'show lldp neighbors', hint: 'LLDP neighbors per port' },
        { cmd: 'show ethernet-switching table', hint: 'MAC table (ELS)' },
        { cmd: 'show ethernet-switching interface', hint: 'VLAN membership per port (ELS)' },
        { cmd: 'show vlans', hint: 'VLANs and their members' },
        { cmd: 'show log messages | last 50', hint: 'The last 50 syslog lines' },
        { cmd: 'show system alarms', hint: 'System alarms' },
        { cmd: 'show chassis alarms', hint: 'Chassis alarms' },
        { cmd: 'show chassis hardware', hint: 'Modules, serial numbers' },
        { cmd: 'show chassis environment', hint: 'Fans, power, temperature' },
        { cmd: 'show virtual-chassis', hint: 'Virtual chassis members and roles' },
        { cmd: 'show version', hint: 'Junos version and model' },
        { cmd: 'show system uptime', hint: 'Uptime and last configuration change' },
        { cmd: 'show system commit', hint: 'Recent commits' },
        { cmd: 'show configuration | display set | match ', hint: 'Search the configuration (type the pattern)' },
        { cmd: 'show spanning-tree interface', hint: 'STP state per port' },
        { cmd: 'show poe interface', hint: 'PoE per port' },
        { cmd: 'show arp no-resolve', hint: 'ARP table' },
        { cmd: 'show route summary', hint: 'Routing table summary' },
        { cmd: 'show dot1x interface', hint: '802.1X state per port' },
    ];
    function paletteFilter(query) {
        var words = String(query || '').toLowerCase().split(/\s+/).filter(Boolean);
        return PALETTE.filter(function (p) {
            var hay = (p.cmd + ' ' + p.hint).toLowerCase();
            return words.every(function (w) { return hay.indexOf(w) >= 0; });
        });
    }
    // The bytes to send for a palette pick: Ctrl+U first clears whatever was half-typed at the prompt;
    // never a line ending, so nothing runs until the user presses Enter.
    function paletteInsertText(cmd) {
        return '\u0015' + String(cmd).replace(/[\r\n]+/g, ' ');
    }

    // ---- Paste ----------------------------------------------------------------------------------
    // Line endings become CR (what Enter sends). A paste is "multi-line" when more than one line
    // would run: one trailing newline alone still counts, since it presses Enter.
    function preparePaste(text) {
        return String(text == null ? '' : text).replace(/\r\n?/g, '\n').replace(/\n/g, '\r');
    }
    function pasteCheck(text) {
        var t = preparePaste(text);
        var breaks = (t.match(/\r/g) || []).length;
        var lines = t.split('\r').filter(function (l) { return l.length; }).length;
        return { text: t, confirm: breaks > 0, lines: lines, breaks: breaks };
    }

    // ---- Recording (asciicast v2, output only) and transcript -----------------------------------
    function createRecording(cols, rows, startMs, title) {
        return { cols: cols, rows: rows, start: startMs, title: title || '', events: [], bytes: 0, truncated: false };
    }
    function recordOutput(rec, nowMs, text) {
        if (!rec || rec.truncated || !text) return;
        if (rec.bytes + text.length > RECORDING_MAX_BYTES) { rec.truncated = true; return; }
        rec.bytes += text.length;
        rec.events.push([Math.max(0, (nowMs - rec.start) / 1000), 'o', text]);
    }
    function recordResize(rec, nowMs, cols, rows) {
        if (!rec || rec.truncated) return;
        rec.events.push([Math.max(0, (nowMs - rec.start) / 1000), 'r', cols + 'x' + rows]);
    }
    function toAsciicast(rec) {
        var header = { version: 2, width: rec.cols, height: rec.rows, timestamp: Math.floor(rec.start / 1000), env: { TERM: 'xterm-256color' } };
        if (rec.title) header.title = rec.title;
        var out = [JSON.stringify(header)];
        for (var i = 0; i < rec.events.length; i++) {
            var e = rec.events[i];
            out.push(JSON.stringify([Math.round(e[0] * 1e6) / 1e6, e[1], e[2]]));
        }
        return out.join('\n') + '\n';
    }
    // Trailing blanks trimmed per line and at the end; CRLF for Notepad.
    function transcriptText(lines) {
        var out = (lines || []).map(function (l) { return String(l).replace(/\s+$/, ''); });
        while (out.length && !out[out.length - 1]) out.pop();
        return out.join('\r\n') + '\r\n';
    }
    // "sw1_10.20.0.11_2026-12-16_0915" - safe in a file name.
    function fileStem(pane, ms) {
        var d = new Date(ms);
        function p2(n) { return (n < 10 ? '0' : '') + n; }
        var stamp = d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + '_' + p2(d.getHours()) + p2(d.getMinutes());
        var base = (pane.name ? pane.name + '_' : '') + pane.ip;
        return base.replace(/[^A-Za-z0-9._-]+/g, '-') + '_' + stamp;
    }

    // ---- Formatting -----------------------------------------------------------------------------
    function formatDuration(sec) {
        sec = Math.max(0, Math.floor(sec));
        var h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
        function p2(n) { return (n < 10 ? '0' : '') + n; }
        return (h ? h + ':' + p2(m) : String(m)) + ':' + p2(s);
    }

    // ---- Settings -------------------------------------------------------------------------------
    var FONTS = ['Cascadia Mono', 'Consolas', 'DejaVu Sans Mono', 'Menlo', 'monospace'];
    var CURSORS = ['block', 'underline', 'bar'];
    var DEFAULT_SETTINGS = { fontSize: 14, fontFamily: 'Cascadia Mono', cursorStyle: 'block', cursorBlink: true, scrollback: 10000,
        copyOnSelect: true, screenReader: false, record: false, webgl: true };
    function clampInt(v, min, max, dflt) {
        var n = typeof v === 'number' ? v : parseInt(v, 10);
        if (!isFinite(n) || Math.floor(n) !== n) return dflt;
        return Math.min(max, Math.max(min, n));
    }
    function sanitizeSettings(raw) {
        var s = {};
        raw = raw && typeof raw === 'object' ? raw : {};
        s.fontSize = clampInt(raw.fontSize, 8, 32, DEFAULT_SETTINGS.fontSize);
        s.fontFamily = FONTS.indexOf(raw.fontFamily) >= 0 ? raw.fontFamily : DEFAULT_SETTINGS.fontFamily;
        s.cursorStyle = CURSORS.indexOf(raw.cursorStyle) >= 0 ? raw.cursorStyle : DEFAULT_SETTINGS.cursorStyle;
        s.scrollback = clampInt(raw.scrollback, 1000, 200000, DEFAULT_SETTINGS.scrollback);
        ['cursorBlink', 'copyOnSelect', 'screenReader', 'record', 'webgl'].forEach(function (k) {
            s[k] = typeof raw[k] === 'boolean' ? raw[k] : DEFAULT_SETTINGS[k];
        });
        return s;
    }
    // The CSS font stack for a choice: the pick first, then common fallbacks.
    function fontStack(family) {
        var f = FONTS.indexOf(family) >= 0 ? family : DEFAULT_SETTINGS.fontFamily;
        var stack = f === 'monospace' ? [] : ['"' + f + '"'];
        ['"Cascadia Mono"', 'Consolas', '"DejaVu Sans Mono"', 'Menlo'].forEach(function (x) { if (x.replace(/"/g, '') !== f) stack.push(x); });
        stack.push('monospace');
        return stack.join(', ');
    }

    // Close reasons the server sends, in words (the server's message wins when it has one).
    var REASONS = {
        'user-closed': 'Closed.', 'remote-closed': 'The switch closed the session.', 'idle-timeout': 'Closed after the idle timeout.',
        'max-duration': 'Closed at the maximum session length.', 'auth-failed': 'The switch refused the username or password.',
        'hostkey-changed': 'The switch host key changed; the connection was blocked.', 'unreachable': 'The switch could not be reached on its SSH port.',
        'timeout': 'The switch did not answer in time.', 'server-shutdown': 'The mapper is shutting down.', 'client-lost': 'The connection to the mapper was lost.',
        'client-stalled': 'The browser stopped reading; the session was closed.', 'protocol-error': 'The browser sent a frame the server refused.',
        'handshake-timeout': 'The session was not started in time.', 'no-credentials': 'No switch username and password were given.',
    };
    function reasonText(reason, message) {
        if (message) return String(message);
        return REASONS[reason] || ('Closed (' + String(reason || 'unknown') + ').');
    }

    var api = {
        MAX_PANES: MAX_PANES, RECORDING_MAX_BYTES: RECORDING_MAX_BYTES, PALETTE: PALETTE, FONTS: FONTS, CURSORS: CURSORS, DEFAULT_SETTINGS: DEFAULT_SETTINGS,
        createState: createState, addTab: addTab, splitPane: splitPane, activateTab: activateTab, focusPane: focusPane, closePane: closePane,
        closeTab: closeTab, markActivity: markActivity, findPane: findPane, findTab: findTab, tabLabel: tabLabel,
        canReconnect: canReconnect, statusText: statusText, detectMode: detectMode,
        paletteFilter: paletteFilter, paletteInsertText: paletteInsertText, preparePaste: preparePaste, pasteCheck: pasteCheck,
        createRecording: createRecording, recordOutput: recordOutput, recordResize: recordResize, toAsciicast: toAsciicast,
        transcriptText: transcriptText, fileStem: fileStem, formatDuration: formatDuration, sanitizeSettings: sanitizeSettings, fontStack: fontStack,
        reasonText: reasonText,
    };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    else window.TerminalState = api;
})();

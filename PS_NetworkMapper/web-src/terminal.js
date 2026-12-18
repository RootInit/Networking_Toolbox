// The in-browser SSH terminal: a dock at the bottom of the center panel with tabs, split panes,
// search, the read-only command palette, paste confirmation, a status bar that turns amber in
// configuration mode, transcript and recording downloads, reconnect, full screen and pop-out.
//
// Each pane is one WebSocket to /api/terminal/ws (lib\WebTerminal.ps1): binary frames carry the
// terminal bytes both ways, JSON text frames the control messages (hello/start/status/hostkey/
// connected/notice/error/closed, resize, ping/pong, close). xterm.js is the inert
// <script type="text/x-psnm-lazy" id="psnm-xterm-bundle"> that tools/build-inline.mjs bundles; it is
// evaluated the first time a terminal opens.
//
// The switch password is asked for in the pane, sent once in the start frame, and kept in this tab's
// memory only (for reconnect, split and pop-out); never in storage. The recording (asciicast v2) is
// the switch's OUTPUT only and stays in the browser until downloaded. Every string from the server or
// the switch outside the terminal itself reaches the page through textContent.

(function () {
    'use strict';

    var TS = window.TerminalState;
    var SETTINGS_KEY = 'psnmTerminalSettings';
    var DOCK_HEIGHT_KEY = 'psnmTerminalDockHeight';
    var PING_MS = 10000;
    var POPOUT_HASH = '#psnm-terminal=';

    var state = TS.createState();
    var runtimes = {};        // paneId -> { term, fit, search, ws, host, ... }
    var credCache = {};       // ip -> { username, password } for this tab only
    var settings = loadSettings();
    var ui = null;            // the dock's elements, built on first open
    var xtermReady = null;    // Promise of window.PsnmXterm
    var timerHandle = null;
    var isPopout = location.hash.indexOf(POPOUT_HASH) === 0;

    // ---- small DOM helpers ----------------------------------------------------------------------
    function el(tag, attrs, text) {
        var e = document.createElement(tag);
        if (attrs) Object.keys(attrs).forEach(function (k) {
            if (k === 'className') e.className = attrs[k];
            else if (k === 'onclick') e.onclick = attrs[k];
            else e.setAttribute(k, attrs[k]);
        });
        if (text != null) e.textContent = text;
        return e;
    }
    function button(label, title, onClick, extra) {
        // Symbol-only labels get the title as their accessible name; worded ones keep their words.
        var a = /[A-Za-z]{2}/.test(label) ? { type: 'button', title: title } : { type: 'button', title: title, 'aria-label': title };
        var b = el('button', Object.assign(a, extra || {}), label);
        b.onclick = onClick;
        return b;
    }
    function download(name, text, mime) {
        var url = URL.createObjectURL(new Blob([text], { type: mime }));
        var a = el('a', { href: url, download: name });
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
    }
    // Milliseconds since the page loaded: a whole number that fits the server's 32-bit ping echo.
    function nowMs() { return Math.round(performance.now()); }
    function announce(text) { if (ui) ui.live.textContent = text; }

    function loadSettings() {
        try { return TS.sanitizeSettings(JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}')); } catch (e) { return TS.sanitizeSettings({}); }
    }
    function saveSettings() { try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings)); } catch (e) { /* private mode */ } }

    // ---- xterm.js, evaluated on first use -------------------------------------------------------
    function loadXterm() {
        if (xtermReady) return xtermReady;
        xtermReady = new Promise(function (resolve, reject) {
            if (window.PsnmXterm) { resolve(window.PsnmXterm); return; }
            var src = document.getElementById('psnm-xterm-bundle');
            if (!src || !src.textContent.trim()) { reject(new Error('The terminal library is not in this page. Rebuild it with npm run build.')); return; }
            var s = document.createElement('script');
            s.textContent = src.textContent;
            document.head.appendChild(s);
            s.remove();
            if (window.PsnmXterm) resolve(window.PsnmXterm); else reject(new Error('The terminal library did not load.'));
        });
        return xtermReady;
    }

    // ---- the dock -------------------------------------------------------------------------------
    function buildDock() {
        if (ui) return ui;
        var dock = el('section', { id: 'terminal-dock', role: 'region', 'aria-label': 'SSH terminal' });
        var resize = el('div', { className: 'term-resize', role: 'separator', 'aria-orientation': 'horizontal', 'aria-label': 'Resize the terminal', tabindex: '0', title: 'Drag to resize' });
        var bar = el('div', { className: 'term-toolbar' });
        var tabs = el('div', { className: 'term-tabs', role: 'tablist', 'aria-label': 'Terminal sessions' });
        var tools = el('div', { className: 'term-tools' });
        tools.appendChild(button('↔', 'Split side by side', function () { split('h'); }));
        tools.appendChild(button('↕', 'Split stacked', function () { split('v'); }));
        tools.appendChild(button('Find', 'Search the scrollback (Ctrl+Shift+F)', function () { openSearch(); }));
        tools.appendChild(button('Commands', 'Read-only command palette (Ctrl+Shift+P)', function () { openPalette(); }));
        tools.appendChild(button('A-', 'Smaller font (Ctrl+-)', function () { zoom(-1); }));
        tools.appendChild(button('A+', 'Larger font (Ctrl+=)', function () { zoom(1); }));
        tools.appendChild(button('Transcript', 'Download the scrollback as text', function () { downloadTranscript(); }));
        tools.appendChild(button('Recording', 'Download the recording (asciicast, switch output only)', function () { downloadRecording(); }, { className: 'term-rec-btn' }));
        tools.appendChild(button('Settings', 'Terminal settings', function () { toggleSettings(); }));
        if (!isPopout) tools.appendChild(button('Pop out', 'Move the active session to its own window', function () { popOut(); }));
        tools.appendChild(button('⛶', 'Full screen', function () { toggleFullscreen(); }));
        if (!isPopout) tools.appendChild(button('▁', 'Minimize the terminal', function () { setMinimized(!dock.classList.contains('minimized')); }));
        tools.appendChild(button('×', 'Close every terminal session', function () { closeAll(); }));
        bar.appendChild(tabs);
        bar.appendChild(tools);

        var body = el('div', { className: 'term-body' });
        var search = buildSearch();
        var palette = buildPalette();
        var settingsPanel = buildSettings();
        var status = el('div', { className: 'term-status', role: 'status' });
        var st = {
            name: el('span', { className: 'term-st-name' }), ip: el('span', { className: 'term-st-ip' }), state: el('span', { className: 'term-st-state' }),
            mode: el('span', { className: 'term-st-mode' }), user: el('span', { className: 'term-st-user' }), latency: el('span', { className: 'term-st-latency' }),
            timer: el('span', { className: 'term-st-timer' }), rec: el('span', { className: 'term-st-rec' }),
        };
        Object.keys(st).forEach(function (k) { status.appendChild(st[k]); });
        var live = el('div', { className: 'term-sr-only', 'aria-live': 'polite' });

        dock.appendChild(resize);
        dock.appendChild(bar);
        dock.appendChild(search.root);
        dock.appendChild(body);
        dock.appendChild(status);
        dock.appendChild(palette.root);
        dock.appendChild(settingsPanel.root);
        dock.appendChild(live);

        var host = isPopout ? document.body : (document.getElementById('center-panel') || document.body);
        host.appendChild(dock);
        if (isPopout) document.body.classList.add('psnm-terminal-popout');
        var h = parseInt(localStorage.getItem(DOCK_HEIGHT_KEY) || '', 10);
        if (h >= 120 && !isPopout) dock.style.height = h + 'px';
        wireDockResize(resize, dock);
        dock.addEventListener('keydown', onDockKeydown, true);

        ui = { dock: dock, tabs: tabs, body: body, search: search, palette: palette, settings: settingsPanel, st: st, live: live };
        return ui;
    }

    function wireDockResize(handle, dock) {
        function setHeight(px) {
            var max = Math.max(160, (dock.parentElement ? dock.parentElement.clientHeight : window.innerHeight) - 40);
            var hgt = Math.min(max, Math.max(120, Math.round(px)));
            dock.style.height = hgt + 'px';
            try { localStorage.setItem(DOCK_HEIGHT_KEY, String(hgt)); } catch (e) { /* ignore */ }
            fitAll();
        }
        handle.addEventListener('pointerdown', function (ev) {
            ev.preventDefault();
            var startY = ev.clientY, startH = dock.getBoundingClientRect().height;
            handle.setPointerCapture(ev.pointerId);
            function move(e) { setHeight(startH + (startY - e.clientY)); }
            function up() { handle.removeEventListener('pointermove', move); handle.removeEventListener('pointerup', up); }
            handle.addEventListener('pointermove', move);
            handle.addEventListener('pointerup', up);
        });
        handle.addEventListener('keydown', function (ev) {
            var cur = dock.getBoundingClientRect().height;
            if (ev.key === 'ArrowUp') { setHeight(cur + 30); ev.preventDefault(); }
            if (ev.key === 'ArrowDown') { setHeight(cur - 30); ev.preventDefault(); }
        });
    }

    function setMinimized(min) {
        if (!ui) return;
        ui.dock.classList.toggle('minimized', !!min);
        if (!min) { fitAll(); focusActive(); }
    }

    // ---- tabs and panes -------------------------------------------------------------------------
    function renderTabs() {
        var u = ui;
        u.tabs.textContent = '';
        state.tabs.forEach(function (tab) {
            var active = tab.id === state.activeTabId;
            var t = el('div', { className: 'term-tab' + (active ? ' active' : '') + (tab.activity ? ' activity' : ''), role: 'tab', tabindex: active ? '0' : '-1',
                'aria-selected': active ? 'true' : 'false', title: tab.panes.map(function (p) { return (p.name ? p.name + ' ' : '') + p.ip; }).join(', ') });
            var dot = el('span', { className: 'term-tab-dot', 'aria-hidden': 'true' });
            var mode = tab.panes.some(function (p) { return p.mode === 'config'; });
            if (mode) t.classList.add('config');
            t.appendChild(dot);
            t.appendChild(el('span', { className: 'term-tab-label' }, TS.tabLabel(tab)));
            if (tab.activity) t.appendChild(el('span', { className: 'term-sr-only' }, ' (new output)'));
            var x = el('span', { className: 'term-tab-close', role: 'button', tabindex: '-1', 'aria-label': 'Close this tab', title: 'Close this tab' }, '×');
            x.onclick = function (ev) { ev.stopPropagation(); closeTabById(tab.id); };
            t.appendChild(x);
            t.onclick = function () { showTab(tab.id); };
            t.onkeydown = function (ev) {
                var i = state.tabs.indexOf(tab);
                if (ev.key === 'ArrowRight' || ev.key === 'ArrowLeft') {
                    var n = state.tabs[(i + (ev.key === 'ArrowRight' ? 1 : state.tabs.length - 1)) % state.tabs.length];
                    showTab(n.id);
                    var next = ui.tabs.querySelector('.term-tab.active');
                    if (next) next.focus();
                    ev.preventDefault();
                } else if (ev.key === 'Enter' || ev.key === ' ') { showTab(tab.id); focusActive(); ev.preventDefault(); }
                else if (ev.key === 'Delete') { closeTabById(tab.id); ev.preventDefault(); }
            };
            u.tabs.appendChild(t);
        });
    }

    function renderLayout() {
        state.tabs.forEach(function (tab) {
            var panel = ui.body.querySelector('[data-tab="' + tab.id + '"]');
            if (!panel) {
                panel = el('div', { className: 'term-tab-panel', 'data-tab': tab.id, role: 'tabpanel' });
                ui.body.appendChild(panel);
            }
            panel.classList.toggle('active', tab.id === state.activeTabId);
            panel.classList.toggle('vertical', tab.orientation === 'v');
            // Pane order follows the model; a pane already in place is not moved (re-attaching an xterm
            // element makes it repaint from scratch).
            var prev = null;
            tab.panes.forEach(function (p) {
                var rt = runtimes[p.id];
                if (!rt) return;
                var want = prev ? prev.nextSibling : panel.firstChild;
                if (want !== rt.root) panel.insertBefore(rt.root, want);
                rt.root.classList.toggle('focused', tab.activePaneId === p.id && tab.panes.length > 1);
                prev = rt.root;
            });
        });
        Array.prototype.forEach.call(ui.body.querySelectorAll('.term-tab-panel'), function (panel) {
            if (!TS.findTab(state, panel.getAttribute('data-tab'))) panel.remove();
        });
        renderTabs();
        renderStatus();
        fitAll();
    }

    function showTab(tabId) {
        TS.activateTab(state, tabId);
        renderLayout();
        focusActive();
    }
    function activeRuntime() {
        var tab = TS.findTab(state, state.activeTabId);
        return tab ? runtimes[tab.activePaneId] : null;
    }
    function focusActive() {
        var rt = activeRuntime();
        if (rt && rt.term && !rt.overlayOpen) rt.term.focus();
    }
    function fitAll() {
        if (!ui) return;
        requestAnimationFrame(function () {
            Object.keys(runtimes).forEach(function (id) { fitPane(runtimes[id]); });
        });
    }
    function fitPane(rt) {
        if (!rt || !rt.fit || !rt.root.offsetParent) return;
        try { rt.fit.fit(); rt.term.refresh(0, rt.term.rows - 1); } catch (e) { /* hidden */ }
    }

    // ---- opening a session ----------------------------------------------------------------------
    function open(ip, name) {
        ip = String(ip || '').trim();
        if (!ip) return;
        buildDock();
        setMinimized(false);
        var added = TS.addTab(state, { ip: ip, name: name || '' });
        createPane(added.pane);
        renderLayout();
    }

    function split(orientation) {
        var tab = TS.findTab(state, state.activeTabId);
        if (!tab) return;
        tab.panes.forEach(function (p) { if (runtimes[p.id]) disableWebgl(runtimes[p.id]); });
        var pane = TS.splitPane(state, tab.id, orientation);
        if (!pane) { announce('A tab holds at most ' + TS.MAX_PANES + ' panes.'); flashStatus('A tab holds at most ' + TS.MAX_PANES + ' panes.'); return; }
        createPane(pane);
        renderLayout();
    }

    function createPane(pane) {
        var root = el('div', { className: 'term-pane', 'data-pane': pane.id });
        var host = el('div', { className: 'term-host' });
        var overlay = el('div', { className: 'term-overlay', hidden: 'hidden' });
        root.appendChild(host);
        root.appendChild(overlay);
        var rt = { pane: pane, root: root, host: host, overlay: overlay, term: null, ws: null, overlayOpen: false, latency: null, connectedAt: null,
            user: '', canResize: false, rec: null, decoder: null, modeTimer: null, pingTimer: null, acceptKey: null, closedByUser: false };
        runtimes[pane.id] = rt;
        root.addEventListener('mousedown', function () { if (TS.findPane(state, pane.id)) { TS.focusPane(state, pane.id); renderTabs(); renderStatus(); markFocused(); } });
        loadXterm().then(function (X) {
            if (!runtimes[pane.id]) return;
            createTerminal(rt, X);
            connect(rt);
        }).catch(function (e) {
            showMessage(rt, 'The terminal could not start', e.message, null);
        });
        return rt;
    }

    function markFocused() {
        state.tabs.forEach(function (tab) {
            tab.panes.forEach(function (p) { var rt = runtimes[p.id]; if (rt) rt.root.classList.toggle('focused', tab.activePaneId === p.id && tab.panes.length > 1); });
        });
    }

    var THEME = {
        background: '#14161a', foreground: '#e4e6ea', cursor: '#7fa8d9', cursorAccent: '#14161a', selectionBackground: '#2B7CE966',
        black: '#1c1f26', red: '#e8796c', green: '#6fcf97', yellow: '#d9ae5c', blue: '#5b9bea', magenta: '#c792ea', cyan: '#5fc6d1', white: '#c9ced6',
        brightBlack: '#5c6370', brightRed: '#ff9b8f', brightGreen: '#8fe3b0', brightYellow: '#f0c674', brightBlue: '#8fb8ee', brightMagenta: '#dcb0f5', brightCyan: '#8ae0e8', brightWhite: '#ffffff',
    };

    function createTerminal(rt, X) {
        var term = new X.Terminal({
            allowProposedApi: true, fontSize: settings.fontSize, fontFamily: TS.fontStack(settings.fontFamily), cursorStyle: settings.cursorStyle,
            cursorBlink: settings.cursorBlink, scrollback: settings.scrollback, theme: THEME, screenReaderMode: settings.screenReader,
            convertEol: false, macOptionIsMeta: true, rightClickSelectsWord: false,
        });
        rt.fit = new X.FitAddon();
        rt.search = new X.SearchAddon();
        term.loadAddon(rt.fit);
        term.loadAddon(rt.search);
        term.loadAddon(new X.WebLinksAddon(function (ev, uri) {
            if (!/^https?:\/\//i.test(uri)) return;
            var w = window.open(uri, '_blank', 'noopener,noreferrer');
            if (w) w.opener = null;
        }));
        term.loadAddon(new X.Unicode11Addon());
        term.unicode.activeVersion = '11';
        term.open(rt.host);
        rt.term = term;
        rt.renderer = 'dom';
        var hit = TS.findPane(state, rt.pane.id);
        if (settings.webgl && hit && hit.tab.panes.length === 1) enableWebgl(rt, X);

        term.onData(function (d) { sendInput(rt, d); });
        term.onBinary(function (d) { sendInputBytes(rt, d); });
        term.onResize(function (size) {
            if (rt.rec) TS.recordResize(rt.rec, Date.now(), size.cols, size.rows);
            if (rt.ws && rt.ws.readyState === 1 && rt.pane.status === 'connected' && rt.canResize) {
                rt.ws.send(JSON.stringify({ type: 'resize', cols: size.cols, rows: size.rows }));
            }
        });
        term.onSelectionChange(function () {
            if (settings.copyOnSelect && term.hasSelection()) copyText(term.getSelection());
        });
        term.attachCustomKeyEventHandler(function (ev) { return keyHandler(rt, ev); });
        rt.search.onDidChangeResults(function (r) { if (ui) updateSearchCount(r); });
        // Paste goes through the multi-line check, whichever way it comes.
        rt.host.addEventListener('paste', function (ev) {
            var text = ev.clipboardData ? ev.clipboardData.getData('text/plain') : '';
            ev.preventDefault();
            ev.stopPropagation();
            pasteInto(rt, text);
        }, true);
        rt.host.addEventListener('contextmenu', function (ev) {
            ev.preventDefault();
            readClipboard().then(function (t) { pasteInto(rt, t); }, function () { flashStatus('The browser did not allow reading the clipboard; use Ctrl+Shift+V.'); });
        });
        if (window.ResizeObserver) {
            var ro = new ResizeObserver(function () { fitPane(rt); });
            ro.observe(rt.host);
            rt.resizeObserver = ro;
        }
        fitPane(rt);
    }

    // WebGL when the browser has it and the pane is alone in its tab; the DOM renderer otherwise, after
    // a lost context, and in split tabs (one GPU context per tab: several small WebGL terminals
    // side by side stopped painting after a resize in testing, and DOM is fast enough at that size).
    function enableWebgl(rt, X) {
        if (rt.gl || !rt.term) return;
        try {
            var gl = new X.WebglAddon();
            gl.onContextLoss(function () { disableWebgl(rt); });
            rt.term.loadAddon(gl);
            rt.gl = gl;
            rt.renderer = 'webgl';
        } catch (e) { rt.gl = null; rt.renderer = 'dom'; }
    }
    function disableWebgl(rt) {
        if (!rt.gl) return;
        try { rt.gl.dispose(); } catch (e) { /* already gone */ }
        rt.gl = null;
        rt.renderer = 'dom';
        if (rt.term) rt.term.refresh(0, rt.term.rows - 1);
    }

    // ---- keys -----------------------------------------------------------------------------------
    // Shortcuts the terminal must not swallow. False = xterm ignores the key.
    function keyHandler(rt, ev) {
        if (ev.type !== 'keydown') return true;
        var ctrl = ev.ctrlKey || ev.metaKey;
        var k = ev.key.length === 1 ? ev.key.toLowerCase() : ev.key;
        if (ctrl && ev.shiftKey) {
            if (k === 'c') { if (rt.term.hasSelection()) copyText(rt.term.getSelection()); ev.preventDefault(); return false; }
            if (k === 'v') { readClipboard().then(function (t) { pasteInto(rt, t); }, function () { flashStatus('The browser did not allow reading the clipboard.'); }); ev.preventDefault(); return false; }
            if (k === 'f') { openSearch(); ev.preventDefault(); return false; }
            if (k === 'p') { openPalette(); ev.preventDefault(); return false; }
        }
        if (ctrl && !ev.shiftKey && !ev.altKey) {
            if (k === '=' || k === '+') { zoom(1); ev.preventDefault(); return false; }
            if (k === '-') { zoom(-1); ev.preventDefault(); return false; }
            if (k === '0') { zoom(0); ev.preventDefault(); return false; }
        }
        return true;
    }
    function onDockKeydown(ev) {
        if (ev.key === 'Escape') {
            if (ui.palette.root.classList.contains('open')) { closePalette(); ev.preventDefault(); ev.stopPropagation(); return; }
            if (ui.settings.root.classList.contains('open')) { toggleSettings(false); ev.preventDefault(); ev.stopPropagation(); return; }
            if (ui.search.root.classList.contains('open') && ui.search.root.contains(document.activeElement)) { closeSearch(); ev.preventDefault(); ev.stopPropagation(); }
            return;
        }
        // The same shortcuts while focus is in the dock's own controls (search box, toolbar).
        var ctrl = ev.ctrlKey || ev.metaKey;
        if (ctrl && ev.shiftKey && !(ev.target && ev.target.classList && ev.target.classList.contains('xterm-helper-textarea'))) {
            var k = ev.key.toLowerCase();
            if (k === 'f') { openSearch(); ev.preventDefault(); }
            if (k === 'p') { openPalette(); ev.preventDefault(); }
        }
    }

    function zoom(dir) {
        settings.fontSize = dir === 0 ? TS.DEFAULT_SETTINGS.fontSize : Math.min(32, Math.max(8, settings.fontSize + dir));
        saveSettings();
        applySettings();
    }
    function applySettings() {
        Object.keys(runtimes).forEach(function (id) {
            var t = runtimes[id].term;
            if (!t) return;
            t.options.fontSize = settings.fontSize;
            t.options.fontFamily = TS.fontStack(settings.fontFamily);
            t.options.cursorStyle = settings.cursorStyle;
            t.options.cursorBlink = settings.cursorBlink;
            t.options.scrollback = settings.scrollback;
            t.options.screenReaderMode = settings.screenReader;
        });
        fitAll();
        if (ui) syncSettingsForm();
        renderStatus();
    }

    // ---- clipboard and paste --------------------------------------------------------------------
    function copyText(text) {
        if (!text) return;
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).catch(function () { /* not allowed: selection stays */ });
    }
    function readClipboard() {
        if (navigator.clipboard && navigator.clipboard.readText) return navigator.clipboard.readText();
        return Promise.reject(new Error('no clipboard'));
    }
    function pasteInto(rt, text) {
        if (!text || !rt.term) return;
        var check = TS.pasteCheck(text);
        if (!check.confirm) { rt.term.paste(text); return; }
        var lines = String(text).replace(/\r\n?/g, '\n').split('\n');
        var preview = lines.slice(0, 12).join('\n') + (lines.length > 12 ? '\n...' : '');
        var box = dialog(rt, 'Paste ' + check.lines + ' line' + (check.lines === 1 ? '' : 's') + '?',
            'Each line break presses Enter, so every line runs as a command as it arrives. Check the text first.');
        box.body.appendChild(el('pre', { className: 'term-paste-preview' }, preview));
        var actions = el('div', { className: 'term-dialog-actions' });
        var ok = button('Paste and run', 'Send the text to the switch', function () { closeOverlay(rt); rt.term.paste(text); });
        var single = button('Paste as one line', 'Join the lines with spaces, without pressing Enter', function () {
            closeOverlay(rt); rt.term.paste(String(text).replace(/[\r\n]+/g, ' ').replace(/\s+$/, ''));
        });
        var cancel = button('Cancel', 'Do not paste', function () { closeOverlay(rt); }, { className: 'secondary' });
        actions.appendChild(ok); actions.appendChild(single); actions.appendChild(cancel);
        box.body.appendChild(actions);
        cancel.focus();
    }

    // ---- overlays in a pane (credentials, host key, paste, closed) -------------------------------
    function dialog(rt, title, text, kind) {
        rt.overlay.textContent = '';
        rt.overlay.hidden = false;
        rt.overlayOpen = true;
        var box = el('div', { className: 'term-dialog' + (kind ? ' ' + kind : ''), role: 'dialog', 'aria-modal': 'false', 'aria-label': title });
        box.appendChild(el('h3', null, title));
        if (text) box.appendChild(el('p', null, text));
        var body = el('div');
        box.appendChild(body);
        rt.overlay.appendChild(box);
        box.addEventListener('keydown', function (ev) { if (ev.key === 'Escape' && kind !== 'danger-sticky') { closeOverlay(rt); ev.stopPropagation(); } });
        return { box: box, body: body };
    }
    function closeOverlay(rt) {
        rt.overlay.hidden = true;
        rt.overlay.textContent = '';
        rt.overlayOpen = false;
        if (rt.term) rt.term.focus();
    }
    function showMessage(rt, title, text, withReconnect) {
        var box = dialog(rt, title, text, 'info');
        var actions = el('div', { className: 'term-dialog-actions' });
        if (withReconnect) {
            var again = button('Reconnect', 'Open a new session to this switch', function () { closeOverlay(rt); connect(rt); });
            actions.appendChild(again);
            actions.appendChild(button('Close pane', 'Close this pane', function () { closePaneById(rt.pane.id); }, { className: 'secondary' }));
            box.body.appendChild(actions);
            again.focus();
        } else {
            actions.appendChild(button('Dismiss', 'Hide this message', function () { closeOverlay(rt); }, { className: 'secondary' }));
            box.body.appendChild(actions);
        }
    }

    // Asks for the switch login. Resolves { username, password } or null on cancel.
    function askCredentials(rt, check) {
        return new Promise(function (resolve) {
            var box = dialog(rt, 'Sign in to ' + (rt.pane.name || rt.pane.ip), null, 'login');
            box.body.appendChild(noticeBlock(check && check.notice));
            var form = el('form', { className: 'term-login', autocomplete: 'on' });
            var u = el('input', { type: 'text', name: 'username', autocomplete: 'username', spellcheck: 'false', 'aria-label': 'Switch username', placeholder: 'Switch username' });
            var p = el('input', { type: 'password', name: 'password', autocomplete: 'current-password', 'aria-label': 'Switch password', placeholder: 'Password' });
            u.value = (credCache[rt.pane.ip] && credCache[rt.pane.ip].username) || lastUsername() || (check && check.usernameHint) || '';
            var lu = el('label', null, 'Username'); lu.appendChild(u);
            var lp = el('label', null, 'Password'); lp.appendChild(p);
            form.appendChild(lu); form.appendChild(lp);
            // Signed-in accounts can keep this login (encrypted with their password) so the terminal
            // stops asking; it is saved only after the switch accepted it.
            var save = null;
            if (window.PsnmAccount && window.PsnmAccount.canSaveIseLogin && window.PsnmAccount.canSaveIseLogin()) {
                save = el('input', { type: 'checkbox', name: 'saveIse', id: 'term-save-ise-' + rt.pane.id });
                var ls = el('label', { className: 'term-check', for: 'term-save-ise-' + rt.pane.id });
                ls.appendChild(save);
                ls.appendChild(document.createTextNode(' Save as my ISE login (used for every switch; change it under My account)'));
                form.appendChild(ls);
            }
            var fp = check && check.knownHostKey ? 'Known host key: ' + check.knownHostKey : 'First connection: the switch host key will be stored (trust on first use).';
            form.appendChild(el('p', { className: 'term-fp' }, fp));
            var actions = el('div', { className: 'term-dialog-actions' });
            var go = el('button', { type: 'submit' }, 'Connect');
            var cancel = button('Cancel', 'Do not connect', function () { closeOverlay(rt); resolve(null); }, { className: 'secondary' });
            actions.appendChild(go); actions.appendChild(cancel);
            form.appendChild(actions);
            form.onsubmit = function (ev) {
                ev.preventDefault();
                if (!u.value.trim() || !p.value) { (u.value.trim() ? p : u).focus(); return; }
                var c = { username: u.value.trim(), password: p.value, saveAsAccount: !!(save && save.checked) };
                p.value = '';
                try { sessionStorage.setItem('psnmTerminalUser', c.username); } catch (e) { /* ignore */ }
                closeOverlay(rt);
                resolve(c);
            };
            box.body.appendChild(form);
            (u.value ? p : u).focus();
        });
    }
    function lastUsername() { try { return sessionStorage.getItem('psnmTerminalUser') || ''; } catch (e) { return ''; } }
    function noticeBlock(text) {
        var n = el('div', { className: 'term-notice', role: 'note' });
        n.appendChild(el('strong', null, 'Live switch session. '));
        n.appendChild(document.createTextNode(text || 'You sign in with your own switch account. The session is audited (who, when, which switch - never what you type), and commands you run can change the switch.'));
        return n;
    }

    function showHostKeyChanged(rt, msg) {
        rt.pane.status = 'hostkey-changed';
        var box = dialog(rt, 'Warning: the host key of ' + (rt.pane.name || rt.pane.ip) + ' has changed', null, 'danger danger-sticky');
        box.body.appendChild(el('p', null, 'The switch presented a different SSH host key than the one stored on first connection. ' +
            'This happens after a switch or routing-engine replacement or a key regeneration - or when something is intercepting the connection. The connection was blocked.'));
        var dl = el('dl', { className: 'term-fp-list' });
        dl.appendChild(el('dt', null, 'Stored key'));
        dl.appendChild(el('dd', null, (msg.knownAlgorithm ? msg.knownAlgorithm + ' ' : '') + (msg.knownFingerprint || '?')));
        dl.appendChild(el('dt', null, 'Presented key'));
        dl.appendChild(el('dd', null, (msg.algorithm ? msg.algorithm + ' ' : '') + (msg.fingerprint || '?')));
        box.body.appendChild(dl);
        box.body.appendChild(el('p', null, 'Accept the new key only after checking it on the switch console (show system ssh-host-keys | fingerprint) or with the person who replaced it.'));
        var confirmBox = el('input', { type: 'checkbox', id: 'term-accept-' + rt.pane.id });
        var lbl = el('label', { className: 'term-check', for: 'term-accept-' + rt.pane.id });
        lbl.appendChild(confirmBox);
        lbl.appendChild(document.createTextNode(' I checked that ' + (msg.fingerprint || '') + ' is the switch\'s real key'));
        box.body.appendChild(lbl);
        var actions = el('div', { className: 'term-dialog-actions' });
        var accept = button('Accept new key and connect', 'Replace the stored key with the presented one and connect', function () {
            if (!confirmBox.checked) { confirmBox.focus(); return; }
            rt.acceptKey = msg.fingerprint;
            closeOverlay(rt);
            connect(rt);
        }, { className: 'danger' });
        accept.disabled = true;
        confirmBox.onchange = function () { accept.disabled = !confirmBox.checked; };
        actions.appendChild(accept);
        actions.appendChild(button('Keep blocked', 'Do not connect', function () { closePaneById(rt.pane.id); }, { className: 'secondary' }));
        box.body.appendChild(actions);
        confirmBox.focus();
        renderStatus();
        announce('Host key changed for ' + rt.pane.ip + '. The connection was blocked.');
    }

    // ---- the session ----------------------------------------------------------------------------
    function setStatus(rt, status) {
        rt.pane.status = status;
        if (isActivePane(rt)) { renderStatus(); announce((rt.pane.name || rt.pane.ip) + ': ' + TS.statusText(status)); }
    }
    function isActivePane(rt) {
        var tab = TS.findTab(state, state.activeTabId);
        return !!tab && tab.activePaneId === rt.pane.id;
    }
    function writeInfo(rt, text) {
        if (rt.term) rt.term.write('\r\n\x1b[2m' + String(text).replace(/[\x00-\x1f\x7f]/g, ' ') + '\x1b[0m\r\n');
    }

    function connect(rt) {
        if (!rt.term) return;
        stopSession(rt, null);
        rt.closedByUser = false;
        setStatus(rt, 'connecting');
        var ip = rt.pane.ip;
        fetch('/api/terminal/check?device=' + encodeURIComponent(ip), { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
            .then(function (resp) {
                return resp.json().catch(function () { return {}; }).then(function (body) { return { resp: resp, body: body }; });
            })
            .then(function (r) {
                if (!runtimes[rt.pane.id]) return null;
                if (!r.resp.ok || !r.body.ok) {
                    var msg = (r.body && r.body.error) || (window.apiErrorText ? window.apiErrorText(r.resp, r.body) : 'HTTP ' + r.resp.status);
                    setStatus(rt, 'error');
                    showMessage(rt, 'Cannot open a terminal to ' + ip, msg, true);
                    return null;
                }
                if (r.body.device && r.body.device.name && !rt.pane.name) { rt.pane.name = r.body.device.name; renderTabs(); }
                // Account mode: the server uses the signed-in account's ISE login. After that login was
                // refused, ask instead (a typed login wins over the saved one).
                if (r.body.credentialMode === 'account' && !rt.askLogin) return { check: r.body, cred: { username: '', password: '' } };
                if (credCache[ip]) return { check: r.body, cred: credCache[ip] };
                return askCredentials(rt, r.body).then(function (c) { return c ? { check: r.body, cred: c } : null; });
            })
            .then(function (x) {
                if (!x) { if (rt.pane.status === 'connecting') setStatus(rt, 'closed'); return; }
                openSocket(rt, x.check, x.cred);
            })
            .catch(function (e) {
                setStatus(rt, 'error');
                showMessage(rt, 'Cannot open a terminal to ' + ip, window.requestFailureText ? window.requestFailureText(e) : e.message, true);
            });
    }

    function openSocket(rt, check, cred) {
        var url = (location.protocol === 'https:' ? 'wss:' : 'ws:') + '//' + location.host + '/api/terminal/ws?device=' + encodeURIComponent(rt.pane.ip);
        var ws = new WebSocket(url);
        ws.binaryType = 'arraybuffer';
        rt.ws = ws;
        rt.decoder = new TextDecoder('utf-8');
        rt.lastReason = null;
        rt.user = cred.username;
        var started = false;
        ws.onmessage = function (ev) {
            if (rt.ws !== ws) return;
            if (typeof ev.data !== 'string') { onOutput(rt, rt.decoder.decode(new Uint8Array(ev.data), { stream: true })); return; }
            var msg;
            try { msg = JSON.parse(ev.data); } catch (e) { return; }
            switch (msg.type) {
                case 'hello':
                    if (!started) {
                        started = true;
                        rt.hello = msg;
                        var start = { type: 'start', cols: rt.term.cols, rows: rt.term.rows };
                        if (cred.password) { start.username = cred.username; start.password = cred.password; }
                        if (rt.acceptKey) start.acceptHostKey = rt.acceptKey;
                        ws.send(JSON.stringify(start));
                        rt.acceptKey = null;
                        setStatus(rt, 'authenticating');
                    }
                    break;
                case 'status': setStatus(rt, 'connecting'); break;
                case 'hostkey':
                    if (msg.status === 'changed') { rt.lastReason = 'hostkey-changed'; showHostKeyChanged(rt, msg); }
                    else if (msg.status === 'new') writeInfo(rt, 'Host key stored on first connection: ' + msg.algorithm + ' ' + msg.fingerprint);
                    else if (msg.status === 'replaced') writeInfo(rt, 'Host key replaced as you accepted: ' + msg.algorithm + ' ' + msg.fingerprint);
                    break;
                case 'connected':
                    if (cred.password) credCache[rt.pane.ip] = { username: cred.username, password: cred.password };
                    rt.askLogin = false;
                    if (cred.saveAsAccount && window.PsnmAccount && window.PsnmAccount.saveIseLogin) {
                        cred.saveAsAccount = false;
                        window.PsnmAccount.saveIseLogin(cred.username, cred.password).then(function (res) {
                            flashStatus(res.ok ? 'Saved ' + cred.username + ' as your ISE login.' : 'Your ISE login was not saved: ' + res.error);
                        });
                    }
                    rt.canResize = !!msg.resize;
                    rt.fingerprint = msg.fingerprint;
                    rt.connectedAt = Date.now();
                    rt.rec = settings.record ? TS.createRecording(rt.term.cols, rt.term.rows, Date.now(), (rt.pane.name || '') + ' ' + rt.pane.ip) : null;
                    setStatus(rt, 'connected');
                    startPing(rt);
                    ensureTimer();
                    if (isActivePane(rt)) rt.term.focus();
                    break;
                case 'pong':
                    if (typeof msg.t === 'number') { rt.latency = Math.max(0, nowMs() - msg.t); if (isActivePane(rt)) renderStatus(); }
                    break;
                case 'notice':
                    if (msg.code === 'idle-warning') flashStatus((rt.pane.name || rt.pane.ip) + ': closing in ' + msg.seconds + ' s unless you type something.');
                    else if (msg.code === 'max-duration-warning') flashStatus((rt.pane.name || rt.pane.ip) + ': the session reaches its maximum length in ' + msg.seconds + ' s.');
                    break;
                case 'error':
                    rt.lastError = msg;
                    if (msg.code === 'auth-failed' || msg.code === 'no-credentials' || msg.code === 'bad-username') {
                        delete credCache[rt.pane.ip];
                        if (!cred.password) rt.askLogin = true;
                    }
                    break;
                case 'closed':
                    rt.lastReason = msg.reason;
                    rt.lastMessage = msg.message;
                    break;
            }
        };
        ws.onclose = function () {
            if (rt.ws !== ws) return;
            rt.ws = null;
            stopPing(rt);
            var reason = rt.lastReason || 'client-lost';
            if (reason === 'hostkey-changed') return;
            setStatus(rt, rt.connectedAt ? 'closed' : 'error');
            rt.connectedAt = null;
            if (rt.closedByUser) return;
            writeInfo(rt, '[' + TS.reasonText(reason, rt.lastMessage) + ']');
            showMessage(rt, TS.reasonText(reason, rt.lastMessage), 'Reconnect opens a new session to ' + (rt.pane.name ? rt.pane.name + ' ' : '') + rt.pane.ip + '.', true);
        };
        ws.onerror = function () { /* onclose follows */ };
    }

    function onOutput(rt, text) {
        if (!text) return;
        rt.term.write(text);
        if (rt.rec) TS.recordOutput(rt.rec, Date.now(), text);
        if (TS.markActivity(state, rt.pane.id)) renderTabs();
        if (!rt.modeTimer) rt.modeTimer = setTimeout(function () { rt.modeTimer = null; updateMode(rt); }, 120);
    }
    function updateMode(rt) {
        if (!rt.term) return;
        var buf = rt.term.buffer.active;
        var end = buf.baseY + buf.cursorY;
        var lines = [];
        for (var i = Math.max(0, end - 3); i <= end; i++) {
            var line = buf.getLine(i);
            lines.push(line ? line.translateToString(true) : '');
        }
        var mode = TS.detectMode(lines);
        if (mode && mode !== rt.pane.mode) {
            var was = rt.pane.mode;
            rt.pane.mode = mode;
            rt.root.classList.toggle('config-mode', mode === 'config');
            renderTabs();
            if (isActivePane(rt)) renderStatus();
            if (mode === 'config' || was === 'config') announce(mode === 'config' ? 'Configuration mode on ' + (rt.pane.name || rt.pane.ip) : 'Left configuration mode');
        }
    }

    function sendInput(rt, data) {
        if (!rt.ws || rt.ws.readyState !== 1 || rt.pane.status !== 'connected') return;
        rt.ws.send(new TextEncoder().encode(data));
    }
    function sendInputBytes(rt, data) {
        if (!rt.ws || rt.ws.readyState !== 1 || rt.pane.status !== 'connected') return;
        var b = new Uint8Array(data.length);
        for (var i = 0; i < data.length; i++) b[i] = data.charCodeAt(i) & 255;
        rt.ws.send(b);
    }
    function startPing(rt) {
        stopPing(rt);
        function ping() { if (rt.ws && rt.ws.readyState === 1) rt.ws.send(JSON.stringify({ type: 'ping', t: nowMs() })); }
        ping();
        rt.pingTimer = setInterval(ping, PING_MS);
    }
    function stopPing(rt) { if (rt.pingTimer) { clearInterval(rt.pingTimer); rt.pingTimer = null; } }

    // Ends the pane's socket (a close control first, so the server logs user-closed).
    function stopSession(rt, reasonForUser) {
        stopPing(rt);
        var ws = rt.ws;
        if (!ws) return;
        rt.closedByUser = true;
        try { if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'close' })); } catch (e) { /* closing */ }
        rt.ws = null;
        try { ws.close(1000, reasonForUser || 'user-closed'); } catch (e) { /* closed */ }
    }

    function disposePane(id) {
        var rt = runtimes[id];
        if (!rt) return;
        stopSession(rt, 'user-closed');
        if (rt.resizeObserver) rt.resizeObserver.disconnect();
        if (rt.term) rt.term.dispose();
        rt.root.remove();
        delete runtimes[id];
    }
    function closePaneById(id) {
        var res = TS.closePane(state, id);
        res.paneIds.forEach(disposePane);
        afterClose();
    }
    function closeTabById(id) {
        var res = TS.closeTab(state, id);
        res.paneIds.forEach(disposePane);
        afterClose();
    }
    function closeAll() {
        state.tabs.slice().forEach(function (t) { TS.closeTab(state, t.id).paneIds.forEach(disposePane); });
        afterClose();
    }
    function afterClose() {
        if (!ui) return;
        if (!state.tabs.length) {
            ui.dock.classList.add('empty');
            if (isPopout) { window.close(); return; }
            ui.dock.remove();
            ui = null;
            if (timerHandle) { clearInterval(timerHandle); timerHandle = null; }
            return;
        }
        renderLayout();
        focusActive();
    }

    // ---- status bar -----------------------------------------------------------------------------
    var flashUntil = 0;
    function flashStatus(text) {
        if (!ui) return;
        flashUntil = Date.now() + 6000;
        ui.st.state.textContent = text;
        ui.st.state.className = 'term-st-state flash';
        announce(text);
    }
    function renderStatus() {
        if (!ui) return;
        var rt = activeRuntime();
        var st = ui.st;
        ui.dock.classList.toggle('config', !!(rt && rt.pane.mode === 'config'));
        if (!rt) { Object.keys(st).forEach(function (k) { st[k].textContent = ''; }); return; }
        var p = rt.pane;
        st.name.textContent = p.name || '(unnamed)';
        st.ip.textContent = p.ip;
        if (Date.now() > flashUntil) {
            st.state.textContent = TS.statusText(p.status);
            st.state.className = 'term-st-state s-' + p.status;
        }
        st.mode.textContent = p.mode === 'config' ? 'Configuration mode' : (p.mode === 'shell' ? 'Shell' : (p.mode === 'operational' ? 'Operational' : ''));
        st.mode.className = 'term-st-mode' + (p.mode === 'config' ? ' config' : '');
        st.user.textContent = rt.user && p.status === 'connected' ? 'as ' + rt.user : '';
        st.latency.textContent = rt.latency != null && p.status === 'connected' ? rt.latency + ' ms' : '';
        st.timer.textContent = rt.connectedAt ? TS.formatDuration((Date.now() - rt.connectedAt) / 1000) : '';
        st.rec.textContent = rt.rec ? (rt.rec.truncated ? 'REC (full)' : 'REC') : '';
        st.rec.title = rt.rec ? 'Recording the switch output in this browser (never your input)' : '';
    }
    function ensureTimer() {
        if (timerHandle) return;
        timerHandle = setInterval(renderStatus, 1000);
    }

    // ---- search ---------------------------------------------------------------------------------
    function buildSearch() {
        var root = el('div', { className: 'term-search', role: 'search' });
        var input = el('input', { type: 'search', placeholder: 'Find in scrollback', 'aria-label': 'Find in the terminal scrollback' });
        var count = el('span', { className: 'term-search-count', 'aria-live': 'polite' });
        var caseBox = el('input', { type: 'checkbox', 'aria-label': 'Match case' });
        var reBox = el('input', { type: 'checkbox', 'aria-label': 'Regular expression' });
        var lc = el('label', { title: 'Match case' }); lc.appendChild(caseBox); lc.appendChild(document.createTextNode(' Aa'));
        var lr = el('label', { title: 'Regular expression' }); lr.appendChild(reBox); lr.appendChild(document.createTextNode(' .*'));
        root.appendChild(input);
        root.appendChild(lc); root.appendChild(lr);
        root.appendChild(button('↑', 'Previous match (Shift+Enter)', function () { find(false); }));
        root.appendChild(button('↓', 'Next match (Enter)', function () { find(true); }));
        root.appendChild(count);
        root.appendChild(button('×', 'Close search (Esc)', function () { closeSearch(); }));
        input.addEventListener('keydown', function (ev) {
            if (ev.key === 'Enter') { find(!ev.shiftKey); ev.preventDefault(); }
        });
        input.addEventListener('input', function () { find(true, true); });
        caseBox.onchange = reBox.onchange = function () { find(true, true); };
        return { root: root, input: input, count: count, caseBox: caseBox, reBox: reBox };
    }
    function searchOptions(incremental) {
        return {
            caseSensitive: ui.search.caseBox.checked, regex: ui.search.reBox.checked, incremental: !!incremental,
            decorations: { matchBackground: '#5c4a12', matchBorder: '#d9ae5c', matchOverviewRuler: '#d9ae5c', activeMatchBackground: '#2B7CE9', activeMatchBorder: '#ffffff', activeMatchColorOverviewRuler: '#2B7CE9' },
        };
    }
    function find(forward, incremental) {
        var rt = activeRuntime();
        if (!rt || !rt.search) return;
        var q = ui.search.input.value;
        if (!q) { rt.search.clearDecorations(); ui.search.count.textContent = ''; return; }
        var ok;
        try { ok = forward ? rt.search.findNext(q, searchOptions(incremental)) : rt.search.findPrevious(q, searchOptions(false)); } catch (e) { ok = false; }
        if (!ok) ui.search.count.textContent = 'No matches';
    }
    function updateSearchCount(r) {
        if (!ui.search.input.value) { ui.search.count.textContent = ''; return; }
        if (!r || r.resultCount === 0) ui.search.count.textContent = 'No matches';
        else ui.search.count.textContent = (r.resultIndex >= 0 ? (r.resultIndex + 1) + ' of ' : '') + r.resultCount + (r.resultCount >= 1000 ? '+' : '');
    }
    function openSearch() {
        if (!ui) return;
        ui.search.root.classList.add('open');
        var rt = activeRuntime();
        if (rt && rt.term && rt.term.hasSelection() && rt.term.getSelection().indexOf('\n') < 0) ui.search.input.value = rt.term.getSelection();
        ui.search.input.focus();
        ui.search.input.select();
        fitAll();
        if (ui.search.input.value) find(true, true);
    }
    function closeSearch() {
        ui.search.root.classList.remove('open');
        Object.keys(runtimes).forEach(function (id) { if (runtimes[id].search) runtimes[id].search.clearDecorations(); });
        fitAll();
        focusActive();
    }

    // ---- command palette ------------------------------------------------------------------------
    function buildPalette() {
        var root = el('div', { className: 'term-palette', role: 'dialog', 'aria-label': 'Read-only commands', 'aria-modal': 'true' });
        var input = el('input', { type: 'text', placeholder: 'Type to filter - Enter types the command at the prompt (not sent)', 'aria-label': 'Filter commands',
            role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'term-palette-list', 'aria-autocomplete': 'list' });
        var list = el('ul', { id: 'term-palette-list', role: 'listbox', 'aria-label': 'Commands' });
        var foot = el('div', { className: 'term-palette-foot' }, 'Read-only show commands. The command is typed at the prompt without Enter: edit it, then press Enter yourself.');
        root.appendChild(input); root.appendChild(list); root.appendChild(foot);
        var pal = { root: root, input: input, list: list, items: [], index: 0 };
        input.addEventListener('input', function () { renderPalette(); });
        input.addEventListener('keydown', function (ev) {
            if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
                if (pal.items.length) pal.index = (pal.index + (ev.key === 'ArrowDown' ? 1 : pal.items.length - 1)) % pal.items.length;
                markPalette(); ev.preventDefault();
            } else if (ev.key === 'Enter') {
                if (pal.items[pal.index]) pickCommand(pal.items[pal.index].cmd);
                ev.preventDefault();
            }
        });
        root.addEventListener('mousedown', function (ev) { if (ev.target === root) closePalette(); });
        return pal;
    }
    function renderPalette() {
        var pal = ui.palette;
        pal.items = TS.paletteFilter(pal.input.value);
        pal.index = 0;
        pal.list.textContent = '';
        pal.items.forEach(function (it, i) {
            var li = el('li', { role: 'option', id: 'term-pal-' + i });
            li.appendChild(el('code', null, it.cmd));
            li.appendChild(el('span', null, it.hint));
            li.onmousedown = function (ev) { ev.preventDefault(); pickCommand(it.cmd); };
            pal.list.appendChild(li);
        });
        if (!pal.items.length) pal.list.appendChild(el('li', { className: 'empty' }, 'No command matches.'));
        markPalette();
    }
    function markPalette() {
        var pal = ui.palette;
        Array.prototype.forEach.call(pal.list.querySelectorAll('li[role="option"]'), function (li, i) {
            var on = i === pal.index;
            li.classList.toggle('active', on);
            li.setAttribute('aria-selected', on ? 'true' : 'false');
            if (on) { pal.input.setAttribute('aria-activedescendant', li.id); li.scrollIntoView({ block: 'nearest' }); }
        });
    }
    function openPalette() {
        if (!ui) return;
        ui.palette.root.classList.add('open');
        ui.palette.input.value = '';
        renderPalette();
        ui.palette.input.focus();
    }
    function closePalette() {
        ui.palette.root.classList.remove('open');
        focusActive();
    }
    function pickCommand(cmd) {
        closePalette();
        var rt = activeRuntime();
        if (!rt || rt.pane.status !== 'connected') { flashStatus('Connect first: the command is typed into the active session.'); return; }
        sendInput(rt, TS.paletteInsertText(cmd));
        rt.term.focus();
    }

    // ---- settings -------------------------------------------------------------------------------
    function buildSettings() {
        var root = el('div', { className: 'term-settings', role: 'dialog', 'aria-label': 'Terminal settings' });
        root.appendChild(el('h3', null, 'Terminal settings'));
        var font = el('select', { 'aria-label': 'Font' });
        TS.FONTS.forEach(function (f) { font.appendChild(el('option', { value: f }, f)); });
        var cursor = el('select', { 'aria-label': 'Cursor style' });
        TS.CURSORS.forEach(function (c) { cursor.appendChild(el('option', { value: c }, c)); });
        var size = el('input', { type: 'number', min: '8', max: '32', 'aria-label': 'Font size' });
        var scroll = el('input', { type: 'number', min: '1000', max: '200000', step: '1000', 'aria-label': 'Scrollback lines' });
        var blink = el('input', { type: 'checkbox' });
        var copySel = el('input', { type: 'checkbox' });
        var sr = el('input', { type: 'checkbox' });
        var rec = el('input', { type: 'checkbox' });
        var webgl = el('input', { type: 'checkbox' });
        function row(label, ctl) { var l = el('label', { className: 'term-set-row' }); l.appendChild(el('span', null, label)); l.appendChild(ctl); root.appendChild(l); }
        row('Font', font); row('Font size', size); row('Cursor', cursor); row('Blinking cursor', blink); row('Scrollback lines', scroll);
        row('Copy on select', copySel); row('WebGL rendering (new panes)', webgl); row('Screen-reader mode', sr); row('Record new sessions (output only, kept in this browser)', rec);
        var close = button('Done', 'Close settings', function () { toggleSettings(false); });
        root.appendChild(close);
        function changed() {
            settings = TS.sanitizeSettings({ fontFamily: font.value, fontSize: parseInt(size.value, 10), cursorStyle: cursor.value, cursorBlink: blink.checked,
                scrollback: parseInt(scroll.value, 10), copyOnSelect: copySel.checked, screenReader: sr.checked, record: rec.checked, webgl: webgl.checked });
            saveSettings();
            applySettings();
        }
        [font, cursor, size, scroll, blink, copySel, sr, rec, webgl].forEach(function (c) { c.addEventListener('change', changed); });
        return { root: root, font: font, cursor: cursor, size: size, scroll: scroll, blink: blink, copySel: copySel, sr: sr, rec: rec, webgl: webgl };
    }
    function syncSettingsForm() {
        var s = ui.settings;
        s.font.value = settings.fontFamily; s.cursor.value = settings.cursorStyle; s.size.value = String(settings.fontSize);
        s.scroll.value = String(settings.scrollback); s.blink.checked = settings.cursorBlink; s.copySel.checked = settings.copyOnSelect;
        s.sr.checked = settings.screenReader; s.rec.checked = settings.record; s.webgl.checked = settings.webgl;
    }
    function toggleSettings(force) {
        if (!ui) return;
        var open = typeof force === 'boolean' ? force : !ui.settings.root.classList.contains('open');
        ui.settings.root.classList.toggle('open', open);
        if (open) { syncSettingsForm(); ui.settings.font.focus(); } else focusActive();
    }

    // ---- downloads, full screen, pop-out --------------------------------------------------------
    function downloadTranscript() {
        var rt = activeRuntime();
        if (!rt || !rt.term) return;
        var buf = rt.term.buffer.active, lines = [];
        for (var i = 0; i < buf.length; i++) { var l = buf.getLine(i); lines.push(l ? l.translateToString(true) : ''); }
        download(TS.fileStem(rt.pane, Date.now()) + '.txt', TS.transcriptText(lines), 'text/plain;charset=utf-8');
    }
    function downloadRecording() {
        var rt = activeRuntime();
        if (!rt || !rt.rec) { flashStatus('No recording: turn on "Record new sessions" in Settings, then reconnect.'); return; }
        download(TS.fileStem(rt.pane, rt.rec.start) + '.cast', TS.toAsciicast(rt.rec), 'application/x-asciicast');
    }
    function toggleFullscreen() {
        if (!ui) return;
        if (document.fullscreenElement) document.exitFullscreen().catch(function () {});
        else if (ui.dock.requestFullscreen) ui.dock.requestFullscreen().then(fitAll, function () { flashStatus('Full screen is not available here.'); });
    }
    document.addEventListener('fullscreenchange', function () { fitAll(); focusActive(); });

    // Opens the active pane's switch in a new window and closes it here. The new window asks this one
    // for the login it already has (same origin only), so it connects without asking again.
    var popoutWaiting = {};
    function popOut() {
        var rt = activeRuntime();
        if (!rt) return;
        var key = 'po' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
        popoutWaiting[key] = { ip: rt.pane.ip, cred: credCache[rt.pane.ip] || null };
        var url = location.pathname + POPOUT_HASH + encodeURIComponent(rt.pane.ip) + '&name=' + encodeURIComponent(rt.pane.name || '') + '&k=' + key;
        var w = window.open(url, '_blank', 'popup,width=1000,height=640');
        if (!w) { delete popoutWaiting[key]; flashStatus('The browser blocked the pop-out window.'); return; }
        closePaneById(rt.pane.id);
        setTimeout(function () { delete popoutWaiting[key]; }, 30000);
    }
    window.addEventListener('message', function (ev) {
        if (ev.origin !== location.origin || !ev.data || typeof ev.data !== 'object') return;
        if (ev.data.type === 'psnm-terminal-popout-ready' && popoutWaiting[ev.data.key] && ev.source) {
            var w = popoutWaiting[ev.data.key];
            delete popoutWaiting[ev.data.key];
            ev.source.postMessage({ type: 'psnm-terminal-handoff', key: ev.data.key, ip: w.ip, cred: w.cred }, location.origin);
        } else if (ev.data.type === 'psnm-terminal-handoff' && isPopout && ev.data.key === popoutKey && ev.data.cred && ev.data.ip === popoutIp) {
            credCache[ev.data.ip] = ev.data.cred;
            if (popoutResolve) popoutResolve();
        }
    });
    var popoutKey = null, popoutIp = null, popoutResolve = null;
    function startPopout() {
        var q = location.hash.slice(1).split('&').reduce(function (o, kv) { var i = kv.indexOf('='); if (i > 0) { try { o[kv.slice(0, i)] = decodeURIComponent(kv.slice(i + 1)); } catch (e) { /* malformed escape: skip */ } } return o; }, {});
        popoutIp = q['psnm-terminal'];
        popoutKey = q.k || null;
        if (!popoutIp) return;
        document.title = (q.name ? q.name + ' ' : '') + popoutIp + ' - terminal';
        var go = function () { popoutResolve = null; open(popoutIp, q.name || ''); };
        if (window.opener && popoutKey) {
            popoutResolve = go;
            try { window.opener.postMessage({ type: 'psnm-terminal-popout-ready', key: popoutKey }, location.origin); } catch (e) { go(); return; }
            setTimeout(function () { if (popoutResolve) go(); }, 1500);
        } else go();
    }

    // ---- entry points ---------------------------------------------------------------------------
    // screenText: the active pane's scrollback as plain lines (the renderer may be WebGL, so the text is
    // not in the DOM); used by the end-to-end test and handy from the browser console.
    function screenText(maxLines, paneId) {
        var rt = paneId ? runtimes[paneId] : activeRuntime();
        if (!rt || !rt.term) return '';
        var buf = rt.term.buffer.active, lines = [];
        for (var i = Math.max(0, buf.length - (maxLines || 200)); i < buf.length; i++) { var l = buf.getLine(i); lines.push(l ? l.translateToString(true) : ''); }
        return lines.join('\n');
    }
    window.PsnmTerminal = { open: open, closeAll: closeAll, screenText: screenText, state: function () { return state; },
        paneIds: function () { return Object.keys(runtimes); },
        renderer: function () { var rt = activeRuntime(); return rt ? rt.renderer : null; } };
    // The drawer's "Open terminal" button: the drawer title is the device IP.
    window.openDeviceTerminal = function () {
        var titleEl = document.getElementById('drawer-title');
        var ip = titleEl ? titleEl.textContent.trim() : '';
        if (!ip) return;
        var name = (typeof currentSelectedNodeData !== 'undefined' && currentSelectedNodeData && currentSelectedNodeData.Hostname) || '';
        open(ip, name);
    };
    if (isPopout) {
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', startPopout); else startPopout();
    }
})();

// The log viewer (Settings > Logs & privacy > View): one log from the Logs list, in a dark monospace
// pane over the page. Pages come from the local server (lib/WebLogs.ps1):
//   GET /api/logs/view?name=<n>&tail=N | &before=<offset>&tail=N | &after=<offset>
//   GET /api/logs/anonymized?name=<n>&...   the same pages of the server's anonymized copy
// It opens on the last 2000 lines; "Load earlier" pages back, Follow polls for what is appended. The
// Anonymize button switches to the anonymized copy (the server keeps one consistent mapping per log)
// and back. Copy and Download export exactly the lines shown (filter applied, anonymized or not).
// The anonymized route answers 202 { preparing, message, retryAfter } while the server works on it;
// pages are fetched through fetchWhenReady (ready-fetch.js), which asks again until the page is there,
// with the server's message in the banner. Closing the viewer or switching Anonymize stops the wait.
// Every log line is untrusted: it is shown with textContent only, never as HTML, after escape
// sequences and control characters are made harmless (sanitizeLine).
(function () {
    'use strict';

    var PAGE_LINES = 2000;
    var MAX_LINES = 50000;
    var FOLLOW_MS = 3000;
    var MAX_FOLLOW_CHAIN = 5;
    // Unwrapped lines are a fixed height (index.html .lv-line), so only the rows in view (and a margin
    // around them) are in the page: 50,000 lines scroll and filter as fast as 50.
    var ROW_PX = 18;
    var OVERSCAN = 60;
    var MIN_WINDOW_ROWS = 200;

    var ANON_BANNER = 'Showing anonymized copy - safe to share';
    var REAL_BANNER = 'Showing the log as written - it holds real host names, addresses and users. Turn on Anonymize before you share it.';

    // ANSI/VT escape sequences (CSI, OSC, other ESC-introduced ones), removed whole.
    var ANSI_RE = /\u001b\[[0-?]*[ -\/]*[@-~]|\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)?|\u001b[@-Z\\-_]|\u009b[0-?]*[ -\/]*[@-~]/g;
    // What is left: C0 controls (not tab), DEL, C1 controls, and the bidi overrides that reorder text.
    var CONTROL_RE = /[\u0000-\u0008\u000a-\u001f\u007f-\u009f‪-‮⁦-⁩]/g;

    // A line as the pane shows it: escape sequences removed; every other control character as its
    // visible symbol (U+2400 block), or U+FFFD for C1 and bidi controls, so nothing can move, recolour
    // or reorder the text around it.
    function sanitizeLine(text) {
        return String(text === undefined || text === null ? '' : text).replace(ANSI_RE, '').replace(CONTROL_RE, function (c) {
            var code = c.charCodeAt(0);
            if (code < 0x20) return String.fromCharCode(0x2400 + code);
            if (code === 0x7f) return '␡';
            return '�';
        });
    }

    // [start, end) of each case-insensitive occurrence of query in text.
    function matchRanges(text, query) {
        var out = [];
        var q = String(query || '').toLowerCase();
        if (!q) return out;
        var t = String(text).toLowerCase();
        var i = t.indexOf(q);
        while (i !== -1) {
            out.push([i, i + q.length]);
            i = t.indexOf(q, i + q.length);
        }
        return out;
    }

    function pageUrl(name, anonymized, opts) {
        var base = anonymized ? '/api/logs/anonymized' : '/api/logs/view';
        var q = '?name=' + encodeURIComponent(name);
        opts = opts || {};
        if (opts.after !== undefined && opts.after !== null) q += '&after=' + encodeURIComponent(String(opts.after));
        else {
            q += '&tail=' + encodeURIComponent(String(opts.tail || PAGE_LINES));
            if (opts.before !== undefined && opts.before !== null) q += '&before=' + encodeURIComponent(String(opts.before));
        }
        if (opts.gen !== undefined && opts.gen !== null && anonymized) q += '&gen=' + encodeURIComponent(String(opts.gen));
        return base + q;
    }

    function newState(name, anonymized) {
        return {
            name: name, anonymized: !!anonymized, lines: [], firstLine: null, start: 0, end: 0, gen: null,
            partial: false, hasEarlier: false, fileSize: 0, size: 0, clipped: false, clippedFrom: null,
            leaks: 0, seeded: true, lineClipped: false, bounds: [], trimmed: 0, ready: false,
        };
    }

    function toLines(page, first) {
        var src = Array.isArray(page.lines) ? page.lines : [];
        return src.map(function (t, i) { return { n: first === null || first === undefined ? null : first + i, text: sanitizeLine(t) }; });
    }

    function copyMeta(state, page) {
        state.fileSize = Number(page.fileSize) || 0;
        state.size = Number(page.size) || 0;
        state.clipped = !!page.clipped;
        state.clippedFrom = page.clippedFrom === undefined ? null : page.clippedFrom;
        state.leaks = Number(page.leaks) || 0;
        state.seeded = page.seeded !== false;
        if (page.gen !== undefined && page.gen !== null) state.gen = page.gen;
        if (page.lineClipped) state.lineClipped = true;
    }

    // The newest page replaces everything ("tail").
    function applyTail(state, page) {
        var first = typeof page.firstLine === 'number' ? page.firstLine : null;
        state.lines = toLines(page, first);
        state.firstLine = first;
        state.start = Number(page.start) || 0;
        state.end = Number(page.end) || 0;
        state.partial = !!page.partial;
        state.hasEarlier = !!page.hasEarlier;
        state.bounds = [{ idx: 0, offset: state.start }];
        state.trimmed = 0;
        state.lineClipped = !!page.lineClipped;
        state.ready = true;
        copyMeta(state, page);
        return state;
    }

    // An earlier page goes in front ("Load earlier").
    function applyEarlier(state, page) {
        var count = Array.isArray(page.lines) ? page.lines.length : 0;
        var first = state.firstLine === null ? null : state.firstLine - count;
        var add = toLines(page, first);
        state.lines = add.concat(state.lines);
        state.bounds = [{ idx: 0, offset: Number(page.start) || 0 }].concat(state.bounds.map(function (b) { return { idx: b.idx + count, offset: b.offset }; }));
        state.firstLine = first;
        state.start = Number(page.start) || 0;
        state.hasEarlier = !!page.hasEarlier;
        copyMeta(state, page);
        return state;
    }

    // What was appended goes at the end ("follow"). A line that was still being written comes again,
    // whole, so the partial one shown before is replaced. Past MAX_LINES the oldest pages are dropped
    // (at a page start, so "Load earlier" still knows where to go on).
    function applyFollow(state, page) {
        if (state.partial && state.lines.length) state.lines.pop();
        var last = state.lines.length ? state.lines[state.lines.length - 1].n : (state.firstLine === null ? null : state.firstLine - 1);
        var next = last === null ? null : last + 1;
        var idx = state.lines.length;
        var add = toLines(page, next);
        if (add.length) state.bounds.push({ idx: idx, offset: state.end });
        state.lines = state.lines.concat(add);
        state.end = Number(page.end) || state.end;
        state.partial = !!page.partial;
        if (state.firstLine === null && next !== null) state.firstLine = next;
        copyMeta(state, page);
        if (state.lines.length > MAX_LINES) {
            var cut = null;
            for (var i = 0; i < state.bounds.length; i++) {
                if (state.bounds[i].idx > 0 && state.lines.length - state.bounds[i].idx <= MAX_LINES) { cut = state.bounds[i]; break; }
            }
            if (cut) {
                state.lines = state.lines.slice(cut.idx);
                state.bounds = state.bounds.filter(function (b) { return b.idx >= cut.idx; }).map(function (b) { return { idx: b.idx - cut.idx, offset: b.offset }; });
                state.start = cut.offset;
                state.hasEarlier = true;
                state.trimmed += cut.idx;
                state.firstLine = state.lines.length ? state.lines[0].n : state.firstLine;
            }
        }
        return state;
    }

    // The lines the pane shows: all, or with a filter only those that contain it (case-insensitive).
    function visibleLines(state, filter, onlyMatching) {
        var q = String(filter || '');
        if (!q || !onlyMatching) return state.lines;
        var low = q.toLowerCase();
        return state.lines.filter(function (l) { return l.text.toLowerCase().indexOf(low) !== -1; });
    }

    // Exactly the lines shown, as text (no line-number gutter), for Copy and Download.
    function exportText(state, filter, onlyMatching) {
        var lines = visibleLines(state, filter, onlyMatching);
        if (!lines.length) return '';
        return lines.map(function (l) { return l.text; }).join('\n') + '\n';
    }

    function exportName(name, anonymized) {
        var leaf = String(name || 'log').split('/').pop();
        var dot = leaf.lastIndexOf('.');
        var base = (dot > 0 ? leaf.slice(0, dot) : leaf).replace(/[^A-Za-z0-9._-]/g, '_');
        if (anonymized) {
            // The real name can hold a switch's address or name (Raw_10.1.2.3.txt, FieldCheck_<switch>_...):
            // not in an anonymized file's name.
            base = /^(Raw|RawErr|FieldCheck)_/.test(base) ? base.replace(/_.*$/, '') : base;
            return base + '_anonymized_view.txt';
        }
        return base + '_view.txt';
    }

    function formatBytes(n) {
        n = Number(n) || 0;
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
        return (n / (1024 * 1024)).toFixed(1) + ' MB';
    }

    // The status line under the toolbar.
    function statusText(state, shownCount, filter) {
        var parts = [];
        var total = state.lines.length;
        if (!total) parts.push('The log is empty.');
        else if (state.lines[0].n !== null) {
            var lastN = state.lines[total - 1].n;
            parts.push('Lines ' + state.lines[0].n.toLocaleString() + '-' + lastN.toLocaleString() + (state.hasEarlier ? ' (earlier lines not loaded)' : ''));
        } else parts.push(total.toLocaleString() + ' line(s)');
        if (filter) parts.push(shownCount.toLocaleString() + ' match(es) for "' + filter + '"');
        parts.push(formatBytes(state.fileSize) + ' on disk');
        if (state.partial) parts.push('last line still being written');
        return parts.join(' - ');
    }

    // waiting: the server's message from its last 202 reply, while the first page is still coming.
    function bannerText(state, loading, waiting) {
        if (state.anonymized && loading) return { text: 'Making the anonymized copy - nothing is shown until it is ready.' + (waiting ? ' ' + waiting : ''), tone: 'busy' };
        if (!state.anonymized) return { text: REAL_BANNER, tone: 'real' };
        if (state.leaks > 0) {
            return { text: 'Anonymized copy - but its leak check flagged ' + state.leaks + ' value(s) that may be real. Review it before you share it; Copy and Download are off.', tone: 'leak' };
        }
        var t = ANON_BANNER + '.';
        if (state.clipped) t += ' Only the newest part of this large log is anonymized; its line numbers count from there.';
        if (!state.seeded) t += ' No snapshot was found to learn switch names from - skim it before you share it.';
        return { text: t, tone: 'anon' };
    }

    // ---------------------------------------------------------------------------------------------
    // The pane

    var ui = null;
    var state = null;
    var opts = { filter: '', onlyMatching: true, wrap: false, numbers: true, follow: false };
    var seq = 0;
    var timer = null;
    var busy = false;
    var loadingTail = false;
    var waiting = '';
    var failed = false;
    // Aborted when the viewer closes or the log/mode it was fetching for is replaced (Anonymize on/off).
    var ctrl = null;
    // Aborted when Follow is turned off, so a follow poll waiting on a 202 stops too.
    var followCtrl = null;
    var view = { shown: [], first: -1, last: -1 };
    var opener = null;

    function el(tag, attrs, text) {
        var node = document.createElement(tag);
        if (attrs) Object.keys(attrs).forEach(function (k) {
            if (k === 'className') node.className = attrs[k];
            else node.setAttribute(k, attrs[k]);
        });
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function setPressed(btn, on) {
        btn.setAttribute('aria-pressed', on ? 'true' : 'false');
        if (btn.classList) btn.classList.toggle('lv-on', !!on);
    }

    function build() {
        var root = el('div', { id: 'log-viewer', className: 'lv-root', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'lv-title' });
        var head = el('div', { className: 'lv-head' });
        var title = el('div', { id: 'lv-title', className: 'lv-title' });
        var close = el('button', { type: 'button', className: 'lv-close', 'aria-label': 'Close the log viewer', title: 'Close (Esc)' }, 'Close');
        head.appendChild(title);
        head.appendChild(close);
        var bar = el('div', { className: 'lv-bar' });
        var anon = el('button', { type: 'button', className: 'lv-anon', 'aria-pressed': 'false', title: 'Show the anonymized copy: stand-ins for every IP, MAC, host name, user and serial; secrets removed' }, 'Anonymize');
        var filter = el('input', { type: 'search', className: 'lv-filter', placeholder: 'Filter lines', 'aria-label': 'Filter lines', autocomplete: 'off', spellcheck: 'false' });
        var onlyLabel = el('label', { className: 'lv-check' });
        var only = el('input', { type: 'checkbox' });
        only.checked = true;
        onlyLabel.appendChild(only);
        onlyLabel.appendChild(el('span', null, 'Only matching'));
        var wrap = el('button', { type: 'button', className: 'lv-toggle', 'aria-pressed': 'false' }, 'Wrap');
        var nums = el('button', { type: 'button', className: 'lv-toggle', 'aria-pressed': 'true' }, 'Line numbers');
        var follow = el('button', { type: 'button', className: 'lv-toggle', 'aria-pressed': 'false', title: 'Check for new lines every ' + (FOLLOW_MS / 1000) + ' s' }, 'Follow');
        var copy = el('button', { type: 'button', className: 'lv-act', title: 'Copy the lines shown (with the filter applied)' }, 'Copy');
        var dl = el('button', { type: 'button', className: 'lv-act', title: 'Download the lines shown (with the filter applied) as a text file' }, 'Download what I\'m viewing');
        wrap.setAttribute('title', 'Wrap long lines instead of scrolling sideways');
        nums.setAttribute('title', 'Show or hide line numbers');
        [anon, filter, onlyLabel, wrap, nums, follow, copy, dl].forEach(function (n) { bar.appendChild(n); });
        var banner = el('div', { className: 'lv-banner', role: 'status', 'aria-live': 'polite' });
        var retry = el('button', { type: 'button', className: 'lv-retry', title: 'Ask the server for this log again' }, 'Retry');
        retry.style.display = 'none';
        var status = el('div', { className: 'lv-status', 'aria-live': 'polite' });
        var earlier = el('button', { type: 'button', className: 'lv-earlier' }, 'Load earlier');
        var pane = el('div', { className: 'lv-pane', tabindex: '0', 'aria-label': 'Log lines' });
        var list = el('div', { className: 'lv-lines' });
        pane.appendChild(earlier);
        pane.appendChild(list);
        [head, bar, banner, retry, status, pane].forEach(function (n) { root.appendChild(n); });

        close.addEventListener('click', function () { closeViewer(); });
        anon.addEventListener('click', function () { setAnonymized(!state.anonymized); });
        filter.addEventListener('input', function () { opts.filter = filter.value; render(); });
        only.addEventListener('change', function () { opts.onlyMatching = !!only.checked; render(); });
        wrap.addEventListener('click', function () { opts.wrap = !opts.wrap; render(); });
        nums.addEventListener('click', function () { opts.numbers = !opts.numbers; render(); });
        follow.addEventListener('click', function () { setFollow(!opts.follow); });
        copy.addEventListener('click', function () { copyShown(); });
        dl.addEventListener('click', function () { downloadShown(); });
        earlier.addEventListener('click', function () { loadEarlier(); });
        retry.addEventListener('click', function () { if (state) loadTail(); });
        pane.addEventListener('scroll', function () { paintWindow(false); });
        root.addEventListener('keydown', function (e) {
            if (!e) return;
            if (e.key === 'Escape') { if (e.stopPropagation) e.stopPropagation(); closeViewer(); return; }
            if (e.key === 'Tab') trapTab(e);
        });

        document.body.appendChild(root);
        return { root: root, title: title, anon: anon, filter: filter, only: only, wrap: wrap, nums: nums, follow: follow, copy: copy, dl: dl, banner: banner, retry: retry, status: status, earlier: earlier, pane: pane, list: list };
    }

    function lineNode(line, filter) {
        var row = el('div', { className: 'lv-line' });
        if (opts.numbers) row.appendChild(el('span', { className: 'lv-num' }, line.n === null ? '' : String(line.n)));
        var text = el('span', { className: 'lv-text' });
        var ranges = matchRanges(line.text, filter);
        if (!ranges.length) text.textContent = line.text;
        else {
            var at = 0;
            ranges.forEach(function (r) {
                if (r[0] > at) text.appendChild(el('span', null, line.text.slice(at, r[0])));
                text.appendChild(el('mark', { className: 'lv-hit' }, line.text.slice(r[0], r[1])));
                at = r[1];
            });
            if (at < line.text.length) text.appendChild(el('span', null, line.text.slice(at)));
        }
        row.appendChild(text);
        return row;
    }

    // aria-modal: Tab and Shift+Tab stay inside the viewer.
    function trapTab(e) {
        if (!ui || !ui.root.querySelectorAll) return;
        var f = Array.prototype.filter.call(ui.root.querySelectorAll('button, input, [tabindex]'), function (n) {
            return !n.disabled && n.tabIndex >= 0 && n.offsetParent !== null;
        });
        if (!f.length) return;
        var first = f[0], last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }

    // The rows in view, padded above and below to the height of the lines that are not drawn.
    // Wrapped lines have no fixed height, so then every line is drawn.
    function paintWindow(force) {
        if (!ui || !state) return;
        var shown = view.shown;
        var n = shown.length;
        var first = 0, last = n;
        if (!opts.wrap) {
            var top = Math.max(0, (ui.pane.scrollTop || 0) - (ui.list.offsetTop || 0));
            var height = ui.pane.clientHeight || MIN_WINDOW_ROWS * ROW_PX;
            first = Math.max(0, Math.floor(top / ROW_PX) - OVERSCAN);
            last = Math.min(n, Math.ceil((top + height) / ROW_PX) + OVERSCAN);
        }
        if (!force && first === view.first && last === view.last) return;
        view.first = first;
        view.last = last;
        ui.list.textContent = '';
        for (var i = first; i < last; i++) ui.list.appendChild(lineNode(shown[i], opts.filter));
        ui.list.style.paddingTop = opts.wrap ? '' : (first * ROW_PX) + 'px';
        ui.list.style.paddingBottom = opts.wrap ? '' : ((n - last) * ROW_PX) + 'px';
    }

    function longestLine(lines) {
        var max = 0;
        for (var i = 0; i < lines.length; i++) if (lines[i].text.length > max) max = lines[i].text.length;
        return max;
    }

    function render(keepBottom) {
        if (!ui || !state) return;
        var pane = ui.pane;
        var atBottom = keepBottom || (pane.scrollHeight - pane.scrollTop - pane.clientHeight < 40);
        ui.title.textContent = state.name;
        ui.root.setAttribute('data-mode', state.anonymized ? 'anonymized' : 'real');
        setPressed(ui.anon, state.anonymized);
        ui.anon.textContent = state.anonymized ? 'Anonymize: on' : 'Anonymize';
        setPressed(ui.wrap, opts.wrap);
        setPressed(ui.nums, opts.numbers);
        setPressed(ui.follow, opts.follow);
        if (ui.list.classList) ui.list.classList.toggle('lv-wrap', opts.wrap);
        var b = bannerText(state, loadingTail && !state.lines.length, waiting);
        ui.banner.textContent = b.text;
        ui.banner.setAttribute('data-tone', b.tone);
        ui.retry.style.display = failed && !loadingTail ? '' : 'none';
        // Nothing to copy until a page is in: not while the server prepares it, not after it failed.
        var blocked = (state.anonymized && state.leaks > 0) || !state.ready || (loadingTail && !state.lines.length);
        ui.copy.disabled = blocked;
        ui.dl.disabled = blocked;
        var shown = visibleLines(state, opts.filter, opts.onlyMatching);
        if (!(loadingTail && !state.lines.length)) {
            ui.status.textContent = statusText(state, opts.filter ? visibleLines(state, opts.filter, true).length : shown.length, opts.filter);
            ui.status.setAttribute('data-tone', '');
        }
        ui.earlier.style.display = state.hasEarlier ? '' : 'none';
        ui.list.style.minWidth = opts.wrap ? '' : 'calc(' + longestLine(shown) + 'ch + ' + (opts.numbers ? '8em' : '2em') + ')';
        view.shown = shown;
        paintWindow(true);
        if (atBottom) { pane.scrollTop = pane.scrollHeight; paintWindow(false); }
    }

    function note(text, isError) {
        if (!ui) return;
        ui.status.textContent = text;
        ui.status.setAttribute('data-tone', isError ? 'error' : '');
    }

    function isAbort(e) { return !!e && e.name === 'AbortError'; }

    function newCtrl() { return typeof AbortController === 'function' ? new AbortController() : null; }

    function stopFetches() {
        if (ctrl) ctrl.abort();
        ctrl = null;
        stopFollowFetch();
        waiting = '';
    }

    function stopFollowFetch() {
        if (followCtrl) followCtrl.abort();
        followCtrl = null;
    }

    // One page, waiting through the server's 202 replies (onWait gets its message). A 202 body is never
    // returned as a page.
    async function fetchPage(url, signal, onWait) {
        var resp = await window.fetchWhenReady(url, { signal: signal, onWait: onWait });
        if (!resp.ok) {
            var msg = typeof window.readApiError === 'function' ? await window.readApiError(resp) : ('HTTP ' + resp.status);
            throw new Error(msg);
        }
        return resp.json();
    }

    async function loadTail() {
        var my = ++seq;
        if (!ctrl) ctrl = newCtrl();
        var signal = ctrl ? ctrl.signal : null;
        stopFollowFetch();
        busy = true;
        loadingTail = true;
        failed = false;
        waiting = '';
        render(true);
        note(state.anonymized ? 'Anonymizing ' + state.name + ' - the first time can take a while on a large log or fleet ...' : 'Reading ' + state.name + ' ...');
        try {
            var page = await fetchPage(pageUrl(state.name, state.anonymized, { tail: PAGE_LINES }), signal, function (msg) {
                if (my !== seq || !state) return;
                waiting = msg;
                render(true);
            });
            if (my !== seq || !state) return false;
            loadingTail = false;
            waiting = '';
            applyTail(state, page);
            render(true);
            return true;
        } catch (e) {
            if (my === seq && state && !isAbort(e)) {
                loadingTail = false;
                waiting = '';
                failed = true;
                render(false);
                note('Could not ' + (state.anonymized ? 'anonymize ' : 'read ') + state.name + ': ' + (e && e.message ? e.message : e) + ' Retry asks again.', true);
            }
            return false;
        } finally {
            if (my === seq) { busy = false; loadingTail = false; waiting = ''; }
        }
    }

    async function loadEarlier() {
        if (!state || !state.hasEarlier || busy) return;
        var my = ++seq;
        busy = true;
        var pane = ui.pane;
        var before = pane.scrollHeight - pane.scrollTop;
        if (!ctrl) ctrl = newCtrl();
        try {
            var page = await fetchPage(pageUrl(state.name, state.anonymized, { tail: PAGE_LINES, before: state.start, gen: state.gen }), ctrl ? ctrl.signal : null, function (msg) {
                if (my === seq) note('Loading earlier lines: ' + msg);
            });
            if (my !== seq || !state) return;
            if (page.reset) { await loadTail(); return; }
            applyEarlier(state, page);
            render(false);
            pane.scrollTop = pane.scrollHeight - before;
            paintWindow(false);
        } catch (e) {
            if (my === seq && !isAbort(e)) note('Could not load earlier lines: ' + (e && e.message ? e.message : e), true);
        } finally {
            if (my === seq) busy = false;
        }
    }

    // One follow poll: what was appended since, in as many pages as it takes (up to a few per poll).
    // While it waits on the server's 202 replies busy stays set, so the interval's next ticks skip
    // instead of stacking more polls; turning Follow off stops the wait.
    async function pollOnce() {
        if (!state || busy || !state.ready) return;
        var my = ++seq;
        busy = true;
        if (!followCtrl) followCtrl = newCtrl();
        var signal = followCtrl ? followCtrl.signal : null;
        var onWait = function (msg) { if (my === seq) note('Follow: ' + msg); };
        try {
            for (var i = 0; i < MAX_FOLLOW_CHAIN; i++) {
                var page = await fetchPage(pageUrl(state.name, state.anonymized, { after: state.end, gen: state.gen }), signal, onWait);
                if (my !== seq || !state) return;
                if (page.reset) { busy = false; seq++; await loadTail(); return; }
                var had = state.lines.length;
                applyFollow(state, page);
                if (state.lines.length !== had || page.partial) render(false);
                else ui.status.textContent = statusText(state, visibleLines(state, opts.filter, true).length, opts.filter);
                if (!page.more) break;
            }
        } catch (e) {
            if (my === seq && !isAbort(e)) note('Follow: could not check for new lines: ' + (e && e.message ? e.message : e), true);
        } finally {
            if (my === seq) busy = false;
        }
    }

    function setFollow(on) {
        opts.follow = !!on;
        if (timer) { clearInterval(timer); timer = null; }
        if (!opts.follow) stopFollowFetch();
        if (opts.follow && state) {
            timer = setInterval(pollOnce, FOLLOW_MS);
            pollOnce();
        }
        render(opts.follow);
    }

    function setAnonymized(on) {
        if (!state) return;
        stopFetches();
        seq++;
        busy = false;
        failed = false;
        var name = state.name;
        state = newState(name, on);
        loadingTail = true;
        render(true);
        return loadTail();
    }

    function shownText() { return exportText(state, opts.filter, opts.onlyMatching); }

    async function copyShown() {
        if (!state || !state.ready || (state.anonymized && state.leaks > 0)) return;
        var text = shownText();
        var count = visibleLines(state, opts.filter, opts.onlyMatching).length;
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) await navigator.clipboard.writeText(text);
            else throw new Error('no clipboard');
            note('Copied ' + count + ' line(s)' + (state.anonymized ? ' of the anonymized copy.' : ' - the log as written, with real names in it.'));
        } catch (e) {
            note('The browser did not allow copying; use Download instead.', true);
        }
    }

    function downloadShown() {
        if (!state || !state.ready || (state.anonymized && state.leaks > 0)) return;
        var blob = new Blob([shownText()], { type: 'text/plain;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = el('a', { href: url, download: exportName(state.name, state.anonymized) });
        a.style.display = 'none';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
    }

    function open(name, options) {
        if (!name) return null;
        if (!ui) ui = build();
        if (!state) opener = (typeof document !== 'undefined' && document.activeElement) || null;
        if (timer) { clearInterval(timer); timer = null; }
        opts.follow = false;
        stopFetches();
        seq++;
        busy = false;
        failed = false;
        state = newState(name, options && options.anonymized);
        loadingTail = true;
        ui.root.style.display = '';
        render(true);
        if (ui.pane.focus) ui.pane.focus();
        return loadTail();
    }

    function closeViewer() {
        if (timer) { clearInterval(timer); timer = null; }
        opts.follow = false;
        stopFetches();
        failed = false;
        seq++;
        busy = false;
        state = null;
        loadingTail = false;
        view = { shown: [], first: -1, last: -1 };
        if (ui) { ui.root.style.display = 'none'; ui.list.textContent = ''; }
        var back = opener;
        opener = null;
        if (back && back.focus && back.isConnected !== false) back.focus();
    }

    window.PsnmLogViewer = {
        open: open, close: closeViewer, pollOnce: pollOnce, loadEarlier: loadEarlier, setAnonymized: setAnonymized, setFollow: setFollow,
        sanitizeLine: sanitizeLine, matchRanges: matchRanges, pageUrl: pageUrl, newState: newState,
        applyTail: applyTail, applyEarlier: applyEarlier, applyFollow: applyFollow, visibleLines: visibleLines,
        exportText: exportText, exportName: exportName, statusText: statusText, bannerText: bannerText,
        ANON_BANNER: ANON_BANNER, REAL_BANNER: REAL_BANNER, PAGE_LINES: PAGE_LINES, MAX_LINES: MAX_LINES, FOLLOW_MS: FOLLOW_MS,
        _state: function () { return state; }, _ui: function () { return ui; }, _opts: function () { return opts; },
    };
})();

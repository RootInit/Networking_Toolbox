// Settings > Scheduled crawls (lib/WebSchedule.ps1 on the server).
//   1. "While the mapper is running": the form in index.html (#schedule-*), saved with the rest of
//      Settings as settings.schedule (persistence.js calls readScheduleForm/populateScheduleForm).
//      GET /api/schedule shows the next run, the last run and the last skip. While the page is open it
//      polls that route; when a scheduled crawl runs it hands over to scan-network.js
//      (window.followRunningScan), which loads the new snapshot exactly as after a manual scan.
//      "Quick check every N minutes" (quickCheck, quickEveryMinutes) is part of the same schedule: a
//      light status refresh (lib/QuickCheck.ps1) whose snapshot is picked up the same way.
//   2. Windows scheduled tasks (#schedule-tasks-panel): GET /api/schedule/tasks lists the mapper's own
//      tasks; POST /api/schedule/tasks adds one; POST /api/schedule/tasks/action enables, disables,
//      runs or deletes one. Off Windows the server says so and the panel explains it.
// Every text from the server goes in through textContent or an attribute, never as markup.
(function () {
    'use strict';

    var LIMITS = { minutesMin: 5, minutesMax: 1440, hoursMin: 1, hoursMax: 24, taskHoursMax: 23, quickMin: 2, quickMax: 60 };
    var POLL_MS = 15000;
    var IPV4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
    var HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;
    var HOSTNAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*$/;

    function defaultSchedule() {
        return { enabled: false, mode: 'interval', every: 6, unit: 'hours', dailyAt: '02:30', crawlType: 'normal', startIp: '', quickCheck: false, quickEveryMinutes: 5 };
    }

    function isIPv4(s) {
        return IPV4.test(s) && s.split('.').every(function (o) { return Number(o) <= 255; });
    }

    // Mirrors ConvertTo-MapperInProcessSchedule (lib/MapperSchedule.ps1): {value} or {error}.
    function validateSchedule(raw) {
        var out = defaultSchedule();
        if (raw === undefined || raw === null) return { value: out };
        if (typeof raw !== 'object' || Array.isArray(raw)) return { error: 'The schedule must be an object.' };
        if (raw.enabled !== undefined) {
            if (typeof raw.enabled !== 'boolean') return { error: "The schedule's on/off switch must be on or off." };
            out.enabled = raw.enabled;
        }
        if (raw.mode !== undefined) {
            if (raw.mode !== 'interval' && raw.mode !== 'daily') return { error: 'Choose how often to recrawl.' };
            out.mode = raw.mode;
        }
        if (raw.unit !== undefined) {
            if (raw.unit !== 'minutes' && raw.unit !== 'hours') return { error: "The repeat unit must be minutes or hours." };
            out.unit = raw.unit;
        }
        if (raw.every !== undefined) {
            if (typeof raw.every !== 'number' || !Number.isInteger(raw.every)) return { error: 'Repeat every: enter a whole number.' };
            out.every = raw.every;
        }
        if (out.unit === 'minutes' && (out.every < LIMITS.minutesMin || out.every > LIMITS.minutesMax)) {
            return { error: 'Repeat every: minutes must be from ' + LIMITS.minutesMin + ' to ' + LIMITS.minutesMax + '.' };
        }
        if (out.unit === 'hours' && (out.every < LIMITS.hoursMin || out.every > LIMITS.hoursMax)) {
            return { error: 'Repeat every: hours must be from ' + LIMITS.hoursMin + ' to ' + LIMITS.hoursMax + '.' };
        }
        if (raw.dailyAt !== undefined) {
            if (typeof raw.dailyAt !== 'string' || !HHMM.test(raw.dailyAt)) return { error: 'Time of day: use 24-hour HH:mm, for example 02:30 or 18:45.' };
            out.dailyAt = raw.dailyAt;
        }
        if (raw.crawlType !== undefined) {
            if (raw.crawlType !== 'normal' && raw.crawlType !== 'full') return { error: 'The crawl type must be Normal or Full.' };
            out.crawlType = raw.crawlType;
        }
        if (raw.startIp !== undefined && raw.startIp !== null) {
            if (typeof raw.startIp !== 'string') return { error: 'Start from switch: enter an IPv4 address such as 10.1.1.5.' };
            out.startIp = raw.startIp.trim();
        }
        if (out.startIp !== '' && !isIPv4(out.startIp)) {
            return { error: "Start from switch: '" + out.startIp + "' is not an IPv4 address (four numbers from 0 to 255, such as 10.1.1.5)." };
        }
        if (out.enabled && out.startIp === '') {
            return { error: 'Start from switch: enter the IPv4 address of the switch each scheduled crawl starts from.' };
        }
        if (raw.quickCheck !== undefined) {
            if (typeof raw.quickCheck !== 'boolean') return { error: "The quick check's on/off switch must be on or off." };
            out.quickCheck = raw.quickCheck;
        }
        if (raw.quickEveryMinutes !== undefined) {
            var q = raw.quickEveryMinutes;
            if (typeof q !== 'number' || !Number.isInteger(q) || q < LIMITS.quickMin || q > LIMITS.quickMax) {
                return { error: 'Quick check every: a whole number of minutes from ' + LIMITS.quickMin + ' to ' + LIMITS.quickMax + '.' };
            }
            out.quickEveryMinutes = q;
        }
        return { value: out };
    }

    function byId(id) { return typeof document !== 'undefined' && document ? document.getElementById(id) : null; }

    // The form's raw values as a schedule object (strings turned into the right types).
    function readFormRaw(get) {
        get = get || byId;
        var v = function (id) { var el = get(id); return el ? el.value : undefined; };
        var enabledEl = get('schedule-enabled');
        var everyText = String(v('schedule-every') === undefined ? '' : v('schedule-every')).trim();
        var every = /^\d+$/.test(everyText) ? parseInt(everyText, 10) : NaN;
        var quickEl = get('schedule-quickCheck');
        var quickText = String(v('schedule-quickEveryMinutes') === undefined ? '' : v('schedule-quickEveryMinutes')).trim();
        var quickEvery = /^\d+$/.test(quickText) ? parseInt(quickText, 10) : NaN;
        return {
            enabled: !!(enabledEl && enabledEl.checked),
            mode: v('schedule-mode'),
            every: Number.isFinite(every) ? every : everyText,
            unit: v('schedule-unit'),
            dailyAt: String(v('schedule-dailyAt') || '').trim(),
            crawlType: v('schedule-crawlType'),
            startIp: String(v('schedule-startIp') || ''),
            quickCheck: !!(quickEl && quickEl.checked),
            quickEveryMinutes: Number.isFinite(quickEvery) ? quickEvery : quickText,
        };
    }

    // {value} or {error}, for persistence.js's Save. A form that is not on the page (a test stub)
    // keeps whatever is stored.
    function readScheduleForm(get, stored) {
        get = get || byId;
        if (!get('schedule-enabled')) return { value: stored === undefined ? undefined : stored };
        var raw = readFormRaw(get);
        if (typeof raw.every !== 'number') return { error: 'Scheduled crawls: Repeat every: enter a whole number.' };
        if (typeof raw.quickEveryMinutes !== 'number') return { error: 'Scheduled crawls: Quick check every: enter a whole number of minutes from ' + LIMITS.quickMin + ' to ' + LIMITS.quickMax + '.' };
        var r = validateSchedule(raw);
        if (r.error) return { error: 'Scheduled crawls: ' + r.error };
        return r;
    }

    function syncFormRows(get) {
        get = get || byId;
        var mode = get('schedule-mode');
        var daily = mode && mode.value === 'daily';
        var iRow = get('schedule-interval-row');
        var dRow = get('schedule-daily-row');
        if (iRow) iRow.style.display = daily ? 'none' : '';
        if (dRow) dRow.style.display = daily ? '' : 'none';
    }

    function populateScheduleForm(schedule, get, suggestedIp) {
        get = get || byId;
        var r = validateSchedule(schedule);
        var s = r.value || defaultSchedule();
        var set = function (id, val) { var el = get(id); if (el) el.value = val; };
        var en = get('schedule-enabled');
        if (en) en.checked = !!s.enabled;
        set('schedule-mode', s.mode);
        set('schedule-every', String(s.every));
        set('schedule-unit', s.unit);
        set('schedule-dailyAt', s.dailyAt);
        set('schedule-crawlType', s.crawlType);
        set('schedule-startIp', s.startIp || suggestedIp || '');
        var qc = get('schedule-quickCheck');
        if (qc) qc.checked = !!s.quickCheck;
        set('schedule-quickEveryMinutes', String(s.quickEveryMinutes));
        syncFormRows(get);
        return s;
    }

    // ---- time and result text
    var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    function pad2(n) { return (n < 10 ? '0' : '') + n; }
    function dayStart(ms) { var d = new Date(ms); d.setHours(0, 0, 0, 0); return d.getTime(); }

    function formatWhen(ms, nowMs) {
        var d = new Date(ms);
        var hhmm = pad2(d.getHours()) + ':' + pad2(d.getMinutes());
        var days = Math.round((dayStart(ms) - dayStart(nowMs)) / 86400000);
        if (days === 0) return 'today at ' + hhmm;
        if (days === 1) return 'tomorrow at ' + hhmm;
        if (days === -1) return 'yesterday at ' + hhmm;
        return d.getDate() + ' ' + MONTHS[d.getMonth()] + (d.getFullYear() !== new Date(nowMs).getFullYear() ? ' ' + d.getFullYear() : '') + ' at ' + hhmm;
    }

    function formatDuration(seconds) {
        var s = Number(seconds);
        if (seconds === null || seconds === undefined || !Number.isFinite(s) || s < 0) return '';
        s = Math.round(s);
        if (s < 60) return s + ' s';
        var m = Math.floor(s / 60);
        if (m < 60) return m + ' min ' + (s % 60) + ' s';
        return Math.floor(m / 60) + ' h ' + (m % 60) + ' min';
    }

    function relative(ms, nowMs) {
        var diff = Math.round((ms - nowMs) / 60000);
        if (diff === 0) return 'now';
        var n = Math.abs(diff);
        var text = n < 60 ? n + ' min' : (n < 2880 ? Math.round(n / 60) + ' h' : Math.round(n / 1440) + ' days');
        return diff > 0 ? 'in ' + text : text + ' ago';
    }

    function parseMs(iso) {
        if (!iso) return null;
        var ms = Date.parse(iso);
        return Number.isFinite(ms) ? ms : null;
    }

    function describeNextRun(status, nowMs) {
        if (!status || !status.schedule || !status.schedule.enabled) return 'Off';
        var ms = parseMs(status.nextRunAt);
        if (ms === null) return 'Not planned';
        return formatWhen(ms, nowMs) + ' (' + relative(ms, nowMs) + ')';
    }

    var MODE_TEXT = { warm: 'normal crawl', full: 'full crawl', cold: 'first full crawl' };
    function modeText(mode) { return Object.prototype.hasOwnProperty.call(MODE_TEXT, mode) ? MODE_TEXT[mode] : ''; }

    var RESULT_TEXT = {
        ok: 'Finished OK', problems: 'Finished with problems', failed: 'Failed',
        running: 'Running now', 'not-started': 'Could not start',
    };

    function describeLastRun(last, nowMs) {
        if (!last) return 'None yet since the mapper started';
        var started = parseMs(last.startedAt);
        var finished = parseMs(last.finishedAt);
        if (last.result === 'running') return 'Running now (started ' + (started === null ? 'just now' : formatWhen(started, nowMs)) + ')';
        var parts = [Object.prototype.hasOwnProperty.call(RESULT_TEXT, last.result) ? RESULT_TEXT[last.result] : 'Unknown result'];
        if (finished !== null) parts[0] += ' ' + formatWhen(finished, nowMs);
        var extra = [];
        var took = formatDuration(last.durationSeconds);
        if (took) extra.push('took ' + took);
        var mode = modeText(last.mode);
        if (mode) extra.push(mode);
        if (typeof last.visitedCount === 'number') extra.push(last.visitedCount + ' switch' + (last.visitedCount === 1 ? '' : 'es'));
        var text = parts[0] + (extra.length ? ' - ' + extra.join(', ') : '');
        if (last.reason && last.result !== 'ok') text += '. ' + last.reason;
        return text;
    }

    function describeNextQuick(status, nowMs) {
        if (!status || !status.schedule || !status.schedule.quickCheck) return 'Off';
        var ms = parseMs(status.quickNextRunAt);
        if (ms === null) return 'Not planned';
        return formatWhen(ms, nowMs) + ' (' + relative(ms, nowMs) + ')';
    }

    // "Finished OK today at 12:05 - took 18 s, 40 switches" / "... 40 switches checked, 1 did not answer".
    function describeLastQuick(last, nowMs) {
        if (!last) return 'None yet since the mapper started';
        var started = parseMs(last.startedAt);
        var finished = parseMs(last.finishedAt);
        if (last.result === 'running') return 'Running now (started ' + (started === null ? 'just now' : formatWhen(started, nowMs)) + ')';
        var head = Object.prototype.hasOwnProperty.call(RESULT_TEXT, last.result) ? RESULT_TEXT[last.result] : 'Unknown result';
        if (finished !== null) head += ' ' + formatWhen(finished, nowMs);
        var extra = [];
        var took = formatDuration(last.durationSeconds);
        if (took) extra.push('took ' + took);
        if (typeof last.checkedCount === 'number') {
            var n = last.checkedCount;
            var failed = typeof last.failedCount === 'number' ? last.failedCount : 0;
            extra.push(n + ' switch' + (n === 1 ? '' : 'es') + (failed > 0 ? ' checked, ' + failed + ' did not answer' : ''));
        }
        var text = head + (extra.length ? ' - ' + extra.join(', ') : '');
        if (last.reason && last.result !== 'ok') text += '. ' + last.reason;
        else if (last.hasProblems && last.changes) text += '. Changes: ' + last.changes;
        return text;
    }

    function describeSkip(skip, nowMs) {
        if (!skip) return '';
        var ms = parseMs(skip.at);
        return (ms === null ? '' : formatWhen(ms, nowMs) + ': ') + (skip.reason || 'skipped');
    }

    // The output file of whichever finished last: the last scheduled crawl or the last quick check.
    function newestOutput(status) {
        var best = null, bestMs = -Infinity;
        [status && status.lastRun, status && status.quickLastRun].forEach(function (r) {
            if (!r || !r.finishedAt || !r.outputFile) return;
            var ms = parseMs(r.finishedAt);
            if (ms === null) ms = -Infinity;
            if (ms >= bestMs) { bestMs = ms; best = String(r.outputFile); }
        });
        return best;
    }

    // ---- picking up a scheduled crawl's (or quick check's) snapshot
    // prevSeen: the last run's output file already seen (undefined before the first look).
    // Returns {follow, seen}: follow = hand over to scan-network.js's poll, which loads the snapshot.
    function pickUpAction(prevSeen, status, loadedNames, pollActive) {
        var key = newestOutput(status);
        // Any crawl or quick check the server is running - scheduled, or started by another user - is
        // followed, so every open viewer shows its progress and loads its result.
        if (status && (status.scanRunningScheduled || status.scanRunning)) return { follow: !pollActive, seen: prevSeen === undefined ? null : prevSeen };
        if (prevSeen === undefined) return { follow: false, seen: key };
        if (key && key !== prevSeen && !pollActive && (loadedNames || []).indexOf(key) === -1) return { follow: true, seen: key };
        return { follow: false, seen: key || prevSeen };
    }

    // Who is running the crawl the server reports, in words ("A crawl started by bob at 10:22"), or ''.
    function describeRunningScan(status, nowMs) {
        if (!status || !status.scanRunning) return '';
        var what = status.quickRunning ? 'A quick check' : (status.scanStartIp ? 'A crawl from ' + status.scanStartIp : 'A crawl');
        var who = status.scanStartedBy ? ' started by ' + status.scanStartedBy : (status.scanRunningScheduled ? ' started by the schedule' : '');
        var ms = parseMs(status.scanStartedAt);
        var when = ms === null ? '' : ' (' + formatWhen(ms, nowMs) + ')';
        return what + who + when;
    }

    // ---- settings saved by someone else
    // prevVersion: the Configuration.json version this tab last saw (undefined before the first look).
    // Returns {action, version}: 'none'; 'reload' (nothing edited here: take the new settings quietly);
    // 'notice' (unsaved edits here: say who changed what, and let the user choose).
    function configChangeAction(prevVersion, status, dirty, mine) {
        var v = status ? status.configVersion : undefined;
        if (v === undefined || v === null) return { action: 'none', version: prevVersion };
        if (prevVersion === undefined || v === prevVersion || v === mine) return { action: 'none', version: v };
        return { action: dirty ? 'notice' : 'reload', version: v };
    }

    // ---- Windows task form
    function validateTaskForm(form) {
        var seed = String(form.seed || '').trim();
        if (!seed) return { field: 'seed', error: 'Enter the switch to start from: an IPv4 address such as 10.1.1.5, or a host name.' };
        var ipShaped = /^\d{1,3}(\.\d{1,3}){3}$/.test(seed);
        if (seed.length > 253 || (ipShaped ? !isIPv4(seed) : !HOSTNAME.test(seed))) {
            return { field: 'seed', error: "'" + seed + "' is not an IPv4 address or a host name. Use something like 10.1.1.5 or core-sw1.example.net." };
        }
        if (form.kind !== 'daily' && form.kind !== 'hourly') return { field: 'kind', error: 'Choose once a day or every few hours.' };
        var at = String(form.at || '').trim();
        if (!HHMM.test(at)) return { field: 'at', error: 'Time: use 24-hour HH:mm, for example 02:30.' };
        var value = { seed: seed, kind: form.kind, at: at, crawlType: form.crawlType };
        if (form.kind === 'hourly') {
            var text = String(form.everyHours === undefined ? '' : form.everyHours).trim();
            var n = /^\d+$/.test(text) ? parseInt(text, 10) : NaN;
            if (!(n >= 1 && n <= LIMITS.taskHoursMax)) return { field: 'hours', error: 'Every how many hours: a whole number from 1 to ' + LIMITS.taskHoursMax + '. For once a day, choose once a day.' };
            value.everyHours = n;
        }
        if (form.crawlType !== 'normal' && form.crawlType !== 'full') return { field: 'type', error: 'Choose Normal or Full.' };
        return { value: value };
    }

    function taskMeta(task, nowMs) {
        var parts = [];
        var state = String(task.state || 'Unknown');
        parts.push(state === 'Ready' ? 'On' : (state === 'Disabled' ? 'Turned off' : state));
        var next = parseMs(task.nextRun);
        parts.push('Next: ' + (next === null ? 'not planned' : formatWhen(next, nowMs)));
        var last = parseMs(task.lastRun);
        parts.push('Last: ' + (last === null ? 'never' : formatWhen(last, nowMs) + ' - ' + (task.lastResultText || 'Unknown')));
        parts.push(task.onlyWhenLoggedOn ? 'Runs only while you are logged on' : 'Runs whether you are logged on or not');
        return parts;
    }

    // ---- DOM
    function el(tag, attrs, text) {
        var node = document.createElement(tag);
        if (attrs) Object.keys(attrs).forEach(function (k) {
            if (k === 'className') node.className = attrs[k];
            else node.setAttribute(k, attrs[k]);
        });
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function setLine(node, text, color) {
        if (!node) return;
        node.textContent = text || '';
        node.style.color = color === 'red' ? 'var(--danger-text)' : (color === 'green' ? 'var(--success-text)' : '');
    }

    function renderStatus(container, status, nowMs) {
        if (!container) return;
        container.textContent = '';
        var rows = [['Next scheduled crawl', describeNextRun(status, nowMs)], ['Last scheduled crawl', describeLastRun(status && status.lastRun, nowMs)]];
        var skip = describeSkip(status && status.lastSkip, nowMs);
        if (skip) rows.push(['Last skipped', skip]);
        var quickOn = !!(status && status.schedule && status.schedule.quickCheck);
        if (quickOn || (status && status.quickLastRun)) {
            rows.push(['Next quick check', describeNextQuick(status, nowMs)]);
            rows.push(['Last quick check', describeLastQuick(status && status.quickLastRun, nowMs)]);
            var qskip = describeSkip(status && status.quickLastSkip, nowMs);
            if (qskip) rows.push(['Last quick check skipped', qskip]);
        }
        rows.forEach(function (r) {
            var row = el('div', { className: 'schedule-status-row' });
            row.appendChild(el('span', { className: 'schedule-status-label' }, r[0]));
            row.appendChild(el('span', { className: 'schedule-status-value' }, r[1]));
            container.appendChild(row);
        });
    }

    function codeBox(text) {
        return el('code', { className: 'schedule-code' }, text);
    }

    // data: the GET /api/schedule/tasks body. handlers: {onAction(name, action), onCreate(form)}.
    function renderTasks(panel, data, handlers, nowMs) {
        if (!panel) return;
        panel.textContent = '';
        if (!data || !data.available) {
            panel.appendChild(el('p', { className: 'schedule-note' }, (data && data.reason) || 'Windows scheduled tasks are not available here.'));
            return;
        }
        if (!data.secretSaved) {
            var warn = el('div', { className: 'schedule-warning', role: 'note' });
            warn.appendChild(el('strong', null, 'No switch login is saved for scheduled tasks yet. '));
            warn.appendChild(el('span', null, 'Every task run stops straight away until you run this once in a PowerShell window in the mapper folder' + (data.account ? ', signed in as ' + data.account : '') + ':'));
            warn.appendChild(codeBox(data.saveSecretCommand || '.\\Start-NetworkMapper.ps1 -SaveUnattendedSecret'));
            panel.appendChild(warn);
        }
        var info = el('p', { className: 'schedule-note' });
        info.appendChild(el('span', null, 'Tasks added here run only while you are logged on to Windows' + (data.account ? ' as ' + data.account : '') + '. '));
        info.appendChild(el('strong', null, 'To run whether you are logged on or not, '));
        info.appendChild(el('span', null, 'run Register-MapperSchedule.ps1 in a PowerShell window instead. It asks for your Windows password there; this page never asks for it.'));
        panel.appendChild(info);
        panel.appendChild(codeBox(data.registerCommand || '.\\Register-MapperSchedule.ps1 -SwitchIP <switch address> -DailyAt 02:30'));

        var list = el('div', { id: 'schedule-task-list' });
        var tasks = Array.isArray(data.tasks) ? data.tasks : [];
        if (tasks.length === 0) list.appendChild(el('p', { className: 'schedule-empty' }, 'No mapper tasks yet.'));
        tasks.forEach(function (task) {
            var row = el('div', { className: 'schedule-task', 'data-task': task.name });
            var head = el('div', { className: 'schedule-task-head' });
            var meta = taskMeta(task, nowMs);
            var stateName = String(task.state || '');
            var tone = stateName === 'Ready' ? 'on' : (stateName === 'Running' ? 'running' : (stateName === 'Disabled' ? 'off' : 'other'));
            head.appendChild(el('span', { className: 'schedule-state schedule-state-' + tone }, meta[0]));
            head.appendChild(el('span', { className: 'schedule-task-name', title: task.description || task.name }, task.name));
            row.appendChild(head);
            row.appendChild(el('div', { className: 'schedule-task-meta' }, meta.slice(1).join(' · ')));
            var bar = el('div', { className: 'schedule-task-actions' });
            var disabled = stateName === 'Disabled';
            var running = stateName === 'Running';
            var defs = [[disabled ? 'enable' : 'disable', disabled ? 'Turn on' : 'Turn off'], ['run', 'Run now'], ['delete', 'Delete']];
            defs.forEach(function (d) {
                var b = el('button', { type: 'button', className: 'schedule-task-btn', 'data-action': d[0] }, d[1]);
                if (d[0] === 'run' && disabled) { b.disabled = true; b.title = 'Turn the task on first.'; }
                else if (d[0] === 'run' && running) { b.disabled = true; b.title = 'It is running now.'; }
                else if (d[0] === 'run') b.title = 'Start this task now, outside its schedule.';
                else if (d[0] === 'delete') b.title = 'Remove this task from Windows Task Scheduler (asks first).';
                b.addEventListener('click', function () { if (handlers && handlers.onAction) handlers.onAction(task.name, d[0], b); });
                bar.appendChild(b);
            });
            row.appendChild(bar);
            list.appendChild(row);
        });
        panel.appendChild(list);

        var form = el('div', { className: 'schedule-task-form' });
        form.appendChild(el('div', { className: 'schedule-form-title' }, 'Add a task'));
        function field(labelText, input, help) {
            var row = el('div', { className: 'settings-row' });
            var labelBox = el('div', { className: 'settings-label' });
            var lab = el('label', { 'for': input.getAttribute('id') }, labelText);
            labelBox.appendChild(lab);
            if (help) labelBox.appendChild(el('p', { className: 'settings-help' }, help));
            var control = el('div', { className: 'settings-control' });
            control.appendChild(input);
            row.appendChild(labelBox);
            row.appendChild(control);
            form.appendChild(row);
            row.labelEl = lab;
            return row;
        }
        var seed = el('input', { type: 'text', id: 'schedule-task-seed', placeholder: '10.1.1.5 or core-sw1', spellcheck: 'false', autocomplete: 'off' });
        if (handlers && handlers.suggestedIp) seed.value = handlers.suggestedIp;
        field('Start from switch', seed, 'An IPv4 address or a host name.');
        var kind = el('select', { id: 'schedule-task-kind' });
        kind.appendChild(el('option', { value: 'daily' }, 'Once a day'));
        kind.appendChild(el('option', { value: 'hourly' }, 'Every few hours'));
        field('How often', kind);
        var at = el('input', { type: 'text', id: 'schedule-task-at', value: '02:30', placeholder: 'HH:mm', inputmode: 'numeric', autocomplete: 'off' });
        at.value = '02:30';
        var atRow = field('At (24-hour time)', at);
        var hours = el('input', { type: 'number', id: 'schedule-task-hours', min: '1', max: String(LIMITS.taskHoursMax), value: '4' });
        hours.value = '4';
        var hoursRow = field('Every how many hours', hours, 'From 1 to ' + LIMITS.taskHoursMax + '.');
        hoursRow.style.display = 'none';
        kind.addEventListener('change', function () {
            hoursRow.style.display = kind.value === 'hourly' ? '' : 'none';
            atRow.labelEl.textContent = kind.value === 'hourly' ? 'Starting at (24-hour time)' : 'At (24-hour time)';
        });
        var type = el('select', { id: 'schedule-task-type' });
        type.appendChild(el('option', { value: 'normal' }, 'Normal (faster; full crawl daily)'));
        type.appendChild(el('option', { value: 'full' }, 'Full (collect everything every time)'));
        field('Type of crawl', type);
        var inputs = { seed: seed, kind: kind, at: at, hours: hours, type: type };
        var add = el('button', { type: 'button', id: 'schedule-task-add' }, 'Add task');
        add.addEventListener('click', function () {
            if (handlers && handlers.onCreate) handlers.onCreate({ seed: seed.value, kind: kind.value, at: at.value, everyHours: hours.value, crawlType: type.value }, add, inputs);
        });
        form.appendChild(add);
        panel.appendChild(form);
        panel.appendChild(el('p', { id: 'schedule-tasks-status', role: 'status', 'aria-live': 'polite' }));
    }

    // ---- wiring (browser only)
    var state = { seen: undefined, timer: null, lastStatus: null, lastTasks: null, configVersion: undefined };

    function loadedNames() {
        try { return (typeof loadedSnapshots !== 'undefined' ? loadedSnapshots : []).map(function (s) { return s.sourceFile; }); } catch (e) { return []; }
    }

    function suggestedIp() {
        try { return typeof bestStartIpFromActiveSnapshot === 'function' ? (bestStartIpFromActiveSnapshot() || '') : ''; } catch (e) { return ''; }
    }

    async function refreshStatus() {
        if (window.isFileOrigin) return null;
        var resp;
        var init = { cache: 'no-store' };
        if (typeof window.backgroundFetchInit === 'function') init = window.backgroundFetchInit(init);
        try { resp = await fetch('/api/schedule', init); } catch (e) { return null; }
        if (!resp.ok) return null;
        var status;
        try { status = await resp.json(); } catch (e) { return null; }
        state.lastStatus = status;
        renderStatus(byId('schedule-status'), status, Date.now());
        var pollActive = typeof window.isScanPollActive === 'function' ? window.isScanPollActive() : false;
        var act = pickUpAction(state.seen, status, loadedNames(), pollActive);
        state.seen = act.seen;
        if (act.follow && typeof window.followRunningScan === 'function') {
            var who = describeRunningScan(status, Date.now());
            if (status.quickRunning) window.setStatus((who || 'A quick check') + ' is running - the updated status will load here when it finishes.', 'orange');
            else if (status.scanRunning) window.setStatus((who || 'A crawl') + ' is running - its result will load here when it finishes.', 'orange');
            window.followRunningScan();
        }
        followConfigVersion(status);
        return status;
    }

    // Another user saved the settings: a tab with nothing edited takes them at once; one with unsaved
    // edits keeps them and shows the conflict banner (map.js), so nothing is lost either way.
    function followConfigVersion(status) {
        var dirty = !!(window.PsnmSettings && typeof window.PsnmSettings.isDirty === 'function' && window.PsnmSettings.isDirty());
        if (typeof window.hasPendingConfigEdits === 'function' && window.hasPendingConfigEdits()) dirty = true;
        var mine = typeof window.getConfigVersion === 'function' ? window.getConfigVersion() : undefined;
        var c = configChangeAction(state.configVersion, status, dirty, mine);
        state.configVersion = c.version;
        if (c.action === 'reload' && typeof window.reloadConfigurationFromServer === 'function') {
            window.reloadConfigurationFromServer({ quiet: true, changedBy: status.configChangedBy, changedAt: status.configChangedAt });
        } else if (c.action === 'notice' && typeof window.showConfigConflict === 'function') {
            window.showConfigConflict({ changedBy: status.configChangedBy, changedAt: status.configChangedAt, live: true });
        }
    }

    function tasksStatus(text, color) { setLine(byId('schedule-tasks-status'), text, color); }

    async function postJson(url, body) {
        var resp = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        var data = await resp.json().catch(function () { return {}; });
        return { resp: resp, data: data };
    }

    var ACTION_DONE = { enable: 'Turned on', disable: 'Turned off', run: 'Started', delete: 'Deleted' };

    // The list is drawn again after every action: the keyboard focus goes back to the same task's
    // buttons, or to the status line when the task is gone.
    function refocus(name) {
        var panel = byId('schedule-tasks-panel');
        if (!panel || !panel.querySelectorAll) return;
        var row = Array.prototype.filter.call(panel.querySelectorAll('.schedule-task'), function (r) { return r.getAttribute('data-task') === name; })[0];
        var target = row ? Array.prototype.filter.call(row.querySelectorAll('button'), function (b) { return !b.disabled; })[0] : null;
        if (!target) { target = byId('schedule-tasks-status'); if (target) target.setAttribute('tabindex', '-1'); }
        if (target && target.focus) target.focus();
    }

    async function onAction(name, action, btn) {
        if (action === 'delete' && typeof window.confirm === 'function'
            && !window.confirm('Delete the scheduled task "' + name + '"? Windows stops running it, and this cannot be undone.')) return;
        var hadFocus = btn && document.activeElement === btn;
        if (btn) btn.disabled = true;
        try {
            var r = await postJson('/api/schedule/tasks/action', { name: name, action: action });
            await refreshTasks();
            if (!r.resp.ok) tasksStatus(window.apiErrorText(r.resp, r.data), 'red');
            else tasksStatus(ACTION_DONE[action] + ': ' + name + '.', 'green');
            if (hadFocus) refocus(name);
        } catch (e) {
            tasksStatus('The task was not changed. ' + window.requestFailureText(e), 'red');
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function onCreate(form, btn, inputs) {
        var v = validateTaskForm(form);
        if (inputs) Object.keys(inputs).forEach(function (k) { inputs[k].removeAttribute('aria-invalid'); });
        if (v.error) {
            tasksStatus(v.error, 'red');
            var bad = inputs && inputs[v.field];
            if (bad) { bad.setAttribute('aria-invalid', 'true'); bad.setAttribute('aria-describedby', 'schedule-tasks-status'); if (bad.focus) bad.focus(); }
            return;
        }
        if (btn) btn.disabled = true;
        try {
            var r = await postJson('/api/schedule/tasks', v.value);
            if (!r.resp.ok) { tasksStatus(window.apiErrorText(r.resp, r.data), 'red'); return; }
            await refreshTasks();
            tasksStatus('Added "' + r.data.name + '".' + (r.data.secretSaved ? '' : ' It cannot log in to the switches until the switch login is saved (see above).'), 'green');
        } catch (e) {
            tasksStatus('The task was not added. ' + window.requestFailureText(e), 'red');
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async function refreshTasks() {
        var panel = byId('schedule-tasks-panel');
        if (!panel) return null;
        if (window.isFileOrigin) {
            renderTasks(panel, { available: false, reason: 'Open the viewer from the running mapper (the link in its PowerShell window) to manage scheduled tasks.' });
            return null;
        }
        var resp;
        try { resp = await fetch('/api/schedule/tasks', { cache: 'no-store' }); } catch (e) {
            renderTasks(panel, { available: false, reason: 'Could not reach the mapper. ' + window.requestFailureText(e) });
            return null;
        }
        if (!resp.ok) {
            renderTasks(panel, { available: false, reason: await window.readApiError(resp) });
            return null;
        }
        var data = await resp.json();
        state.lastTasks = data;
        renderTasks(panel, data, { onAction: onAction, onCreate: onCreate, suggestedIp: suggestedIp() }, Date.now());
        return data;
    }

    function init() {
        var mode = byId('schedule-mode');
        if (mode) mode.addEventListener('change', function () { syncFormRows(); });
        if (window.isFileOrigin) {
            var st = byId('schedule-status');
            if (st) st.textContent = 'Scheduled crawls run inside the mapper: open the viewer from the link in its PowerShell window to use them.';
            refreshTasks();
            return;
        }
        var tab = byId('btn-sidebar-tab-settings');
        if (tab) tab.addEventListener('click', function () { refreshStatus(); refreshTasks(); });
        refreshStatus();
        state.timer = setInterval(refreshStatus, POLL_MS);
    }

    window.PsnmSchedule = {
        LIMITS: LIMITS, defaultSchedule: defaultSchedule, validateSchedule: validateSchedule,
        readScheduleForm: readScheduleForm, populateScheduleForm: populateScheduleForm, syncFormRows: syncFormRows,
        formatWhen: formatWhen, formatDuration: formatDuration, describeNextRun: describeNextRun,
        describeLastRun: describeLastRun, describeSkip: describeSkip, modeText: modeText,
        describeNextQuick: describeNextQuick, describeLastQuick: describeLastQuick, newestOutput: newestOutput,
        pickUpAction: pickUpAction, describeRunningScan: describeRunningScan, configChangeAction: configChangeAction, validateTaskForm: validateTaskForm, taskMeta: taskMeta,
        renderStatus: renderStatus, renderTasks: renderTasks, refreshStatus: refreshStatus, refreshTasks: refreshTasks,
        suggestedIp: suggestedIp, init: init, _state: state,
    };

    if (typeof document !== 'undefined' && document && typeof document.addEventListener === 'function' && !window.PSNM_SCHEDULE_NO_AUTOSTART) {
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
        else init();
    }
})();

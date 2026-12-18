// The settings panel plus the cross-session device and alarm/reboot histories the dashboard builds
// on. The histories are derived caches: PowerShell never writes them, and a reload rebuilds them.

// --- Configurable Thresholds (#sidebar-tab-settings) --- persisted in Configuration.json.
// The layout values must mirror index.html's static defaults, the fallback until a config loads.
var DEFAULT_SETTINGS = {
    cpuWarnPct: 70, cpuCriticalPct: 90,
    memWarnPct: 75, memCriticalPct: 90,
    crawlAgeFreshMin: 60, crawlAgeStaleMin: 1440,
    recentRebootMin: 60,
    clusterThreshold: 50, nodeSpacing: 350, leafSpacing: 250, minRadius: 250,
    // port-last-used-spec.md section 10.4: the rate floor is calibrated on one fleet, so it is a setting
    // and not a constant. Mirrors port-last-used.js's DEFAULTS.
    lastUsedFloorFrameBytes: 128, lastUsedFloorPps: 0.5,
    // Chassis temperatures (degrees C), approximate: environment.js DEFAULT_THRESHOLDS and
    // ChangeReport.ps1's $script:MapperEnvDefaultThresholds carry the same numbers.
    envChipWarnC: 75, envChipCriticalC: 85,
    envInletWarnC: 40, envInletCriticalC: 50,
    envOtherWarnC: 65, envOtherCriticalC: 75,
};
// Layout inputs are named by the bare key; threshold inputs carry a `setting-` prefix.
var LAYOUT_SETTING_KEYS = ['clusterThreshold', 'nodeSpacing', 'leafSpacing', 'minRadius'];
function settingInputId(key) {
    return LAYOUT_SETTING_KEYS.indexOf(key) === -1 ? 'setting-' + key : key;
}

// What each numeric setting is called on screen, for a save refusal that names the field.
var SETTING_FIELD_LABELS = {
    cpuWarnPct: 'RE CPU warn (%)', cpuCriticalPct: 'RE CPU critical (%)',
    memWarnPct: 'RE Memory warn (%)', memCriticalPct: 'RE Memory critical (%)',
    crawlAgeFreshMin: 'Crawl-age fresh cutoff (minutes)', crawlAgeStaleMin: 'Crawl-age stale cutoff (minutes)',
    recentRebootMin: '"Recently rebooted" cutoff (minutes)',
    clusterThreshold: 'Max children before grouping', nodeSpacing: 'Branch spacing (px)',
    leafSpacing: 'Leaf spacing (px)', minRadius: 'Minimum branch radius (px)',
    lastUsedFloorFrameBytes: 'Port "in use" floor: mean frame (bytes)', lastUsedFloorPps: 'Port "in use" floor: packets per second',
    envChipWarnC: 'CPU / ASIC temperature warn (C)', envChipCriticalC: 'CPU / ASIC temperature critical (C)',
    envInletWarnC: 'Inlet temperature warn (C)', envInletCriticalC: 'Inlet temperature critical (C)',
    envOtherWarnC: 'Other sensor temperature warn (C)', envOtherCriticalC: 'Other sensor temperature critical (C)',
};

// The Settings tab's own message line, so a refusal shows where the Save button was clicked; the
// sidebar status line is on the Load File tab and hidden from here.
function settingsMessage(msg, color, opts) {
    var el = document.getElementById('settings-status');
    if (el) { el.textContent = msg; el.style.color = color === 'green' ? 'var(--ok-text, #1e7e34)' : (color === 'red' ? 'var(--danger-text, #b03a2e)' : ''); }
    window.setStatus(msg, color, { noMirror: !!el, report: !(opts && opts.report === false) });
}

// Deliberately outside DEFAULT_SETTINGS: that map is all-numeric (the save loop parseFloats every
// key) and has no safe default here - an empty fence refuses everything, which is the intended
// unconfigured state, and a guessed prefix would silently fence the wrong network.
function parseScopeList(text) {
    return String(text || '').split(/[\s,]+/).map(function (s) { return s.trim(); }).filter(Boolean);
}

// Firmware targets and the config baseline (compliance.js, edited by compliance-view.js's
// ComplianceEditor). Also outside DEFAULT_SETTINGS: they are a list and a nested object, not numbers.
// Stored as settings.firmwareTargets and settings.configBaseline; a config that has neither reads, through
// Compliance.normalizeSettings, as "no targets, default checks".
function complianceEditor() {
    return window.ComplianceEditor && window.Compliance && window.ComplianceEditor.mounted() ? window.ComplianceEditor : null;
}

// {firmwareTargets, configBaseline} from the form, or {error, errors} naming the row and field to fix.
// With no editor mounted (a test stub) the stored values are carried over untouched.
function readComplianceSettings() {
    var editor = complianceEditor();
    if (!editor) {
        var prior = window.getLoadedSettings ? window.getLoadedSettings() : {};
        var kept = {};
        if (prior && prior.firmwareTargets !== undefined) kept.firmwareTargets = prior.firmwareTargets;
        if (prior && prior.configBaseline !== undefined) kept.configBaseline = prior.configBaseline;
        return { value: kept };
    }
    var form = editor.read();
    var fw = window.Compliance.validateFirmwareTargets(form.firmwareTargets);
    var bl = window.Compliance.validateBaseline(form.configBaseline);
    var errors = fw.errors.concat(bl.errors);
    if (errors.length) return { error: errors.join('; '), errors: errors };
    return { value: { firmwareTargets: fw.value, configBaseline: bl.value } };
}

// Synchronous by design: called every render tick, long before the config fetch completes.
window.loadSettings = function() {
    var loaded = window.getLoadedSettings ? window.getLoadedSettings() : {};
    return Object.assign({}, DEFAULT_SETTINGS, loaded);
};

// Runs twice per tab-open: once with best-available values, once after ensureConfigLoaded.
window.populateSettingsInputs = function() {
    var settings = window.loadSettings();
    // Raw .value strings, so the comparison below isn't string-vs-number and always "changed".
    var layoutBefore = LAYOUT_SETTING_KEYS.map(function (key) {
        var el = document.getElementById(settingInputId(key));
        return el ? el.value : null;
    });

    Object.keys(DEFAULT_SETTINGS).forEach(key => {
        var el = document.getElementById(settingInputId(key));
        if (el) el.value = settings[key];
    });

    var creds = window.getLoadedCredentials ? window.getLoadedCredentials() : { username: '', password: '' };
    var userEl = document.getElementById('setting-junosUsername');
    var passEl = document.getElementById('setting-junosPassword');
    if (userEl) userEl.value = creds.username || '';
    if (passEl) passEl.value = creds.password || '';

    var scopesEl = document.getElementById('setting-allowedScopes');
    if (scopesEl) scopesEl.value = (settings.allowedScopes || []).join('\n');

    var editor = complianceEditor();
    if (editor) editor.populate(settings);

    // Settings > Scheduled crawls (schedule.js). A missing settings.schedule means off; an empty start
    // switch is filled in from the diagram's root.
    if (window.PsnmSchedule) window.PsnmSchedule.populateScheduleForm(settings.schedule, null, window.PsnmSchedule.suggestedIp());
    // Settings > Diagram & map display > Hidden devices (map-hidden.js) acts at once; it only repaints here.
    if (window.MapHidden && typeof window.MapHidden.renderSettings === 'function') window.MapHidden.renderSettings();

    // Programmatic el.value doesn't fire the layout inputs' onchange, so re-layout is triggered by
    // hand - only on a real change, since this runs twice per tab-open.
    var layoutChanged = LAYOUT_SETTING_KEYS.some(function (key, i) {
        var el = document.getElementById(settingInputId(key));
        return el ? el.value !== layoutBefore[i] : false;
    });
    if (layoutChanged && typeof window.renderVisibleGraph === 'function' && network) window.renderVisibleGraph();
    // What is on screen now is the saved state: the Save/Cancel bar starts clean from here.
    if (window.PsnmSettings) window.PsnmSettings.markClean();
};

// Field-level refusals for the Save bar: [{field, message}]. Pure apart from reading the inputs, so a
// test can drive it with stub elements; schedule and compliance messages are added by saveSettingsPanel.
window.validateSettingsValues = function(values) {
    var errors = [];
    Object.keys(DEFAULT_SETTINGS).forEach(function (key) {
        var n = parseFloat(values[key]);
        var min = LAYOUT_SETTING_KEYS.indexOf(key) === -1 ? 0 : (key === 'clusterThreshold' ? 2 : 20);
        if (!Number.isFinite(n) || n < min) errors.push({ field: settingInputId(key), message: (SETTING_FIELD_LABELS[key] || key) + ' must be a number of at least ' + min });
    });
    if (values.allowedScopes !== undefined) {
        var badScope = parseScopeList(values.allowedScopes).find(function (s) {
            if (!/^\d{1,3}(\.\d{1,3}){0,3}\.?$/.test(s)) return true;
            return s.replace(/\.$/, '').split('.').some(function (o) { return parseInt(o, 10) > 255; });
        });
        if (badScope) errors.push({ field: 'setting-allowedScopes', message: "Allowed Scopes line '" + badScope + "' is not an IPv4 prefix. Write the start of an address, one per line, with numbers from 0 to 255 - for example 192.0.2. or 10.4.1.7" });
    }
    return errors;
};

// Shows a refusal in the bar, and beside each field when the Settings page is wired (settings-panel.js).
function refuseSettings(errors) {
    settingsMessage("Settings not saved. " + errors.map(function (e) { return e.message; }).join('; ') + ".", "red", { report: false });
    if (window.PsnmSettings) window.PsnmSettings.showErrors(errors);
}

// The config must be loaded before the form is read: saveConfiguration's own ensureConfigLoaded
// would otherwise run after setLoadedSettings and overwrite the just-typed values.
window.saveSettingsPanel = async function() {
    var loaded = await window.ensureConfigLoaded();
    if (!loaded) {
        settingsMessage(window.isFileOrigin
            ? "Settings not saved. " + window.describeServerError()
            : "Settings not saved: the saved configuration has not finished loading. Wait a moment and click Save again.", "red");
        return;
    }

    // Every problem is collected before anything is refused, so the bar and the fields show them all.
    var values = {};
    Object.keys(DEFAULT_SETTINGS).forEach(function (key) {
        var el = document.getElementById(settingInputId(key));
        values[key] = el ? el.value : '';
    });
    var scopesEl = document.getElementById('setting-allowedScopes');
    if (scopesEl) values.allowedScopes = scopesEl.value;
    var problems = window.validateSettingsValues(values);

    var settings = {};
    Object.keys(DEFAULT_SETTINGS).forEach(function (key) { settings[key] = parseFloat(values[key]); });
    // Not DEFAULT_SETTINGS keys, but written here regardless: setLoadedSettings REPLACES the settings
    // object, so anything left out would be dropped on the next threshold save. The server re-validates
    // the scopes; the check above catches the typo before a round trip and names the bad entry.
    if (scopesEl) settings.allowedScopes = parseScopeList(scopesEl.value);

    var compliance = readComplianceSettings();
    if (compliance.error) {
        (compliance.errors || [compliance.error]).forEach(function (msg) {
            problems.push({ field: /^Firmware target/i.test(msg) ? 'cmp-fw-editor' : 'cmp-baseline-editor', message: msg });
        });
    } else {
        Object.assign(settings, compliance.value);
    }

    // settings.schedule: validated here (and again by the server, which applies it live). Without the
    // form on the page the stored schedule is carried over, since setLoadedSettings replaces the object.
    var priorForSchedule = window.getLoadedSettings ? (window.getLoadedSettings() || {}) : {};
    var schedule = window.PsnmSchedule ? window.PsnmSchedule.readScheduleForm(null, priorForSchedule.schedule) : { value: priorForSchedule.schedule };
    if (schedule.error) {
        problems.push({ field: window.PsnmSettings ? window.PsnmSettings.fieldForError(schedule.error) : 'schedule-enabled', message: String(schedule.error).replace(/\.$/, '') });
    }
    if (problems.length) {
        refuseSettings(problems);
        return;
    }
    if (schedule.value !== undefined) settings.schedule = schedule.value;
    // settings.hiddenDevices is saved on its own the moment a device is hidden (map-hidden.js), never
    // from this form: carry the saved list over, since setLoadedSettings replaces the object.
    if (Array.isArray(priorForSchedule.hiddenDevices)) settings.hiddenDevices = priorForSchedule.hiddenDevices;

    var userEl = document.getElementById('setting-junosUsername');
    var passEl = document.getElementById('setting-junosPassword');
    // Kept to roll back on a refused save: otherwise the refused values stay live in this tab, Cancel
    // refills the form with them, and the next hide-device or location save writes them to disk.
    var prevCreds = window.getLoadedCredentials ? window.getLoadedCredentials() : null;
    var prevSettings = window.getLoadedSettings ? window.getLoadedSettings() : null;
    var newCreds = {
        username: userEl ? userEl.value : '',
        password: passEl ? passEl.value : '',
    };
    window.setLoadedCredentials(newCreds);
    window.setLoadedSettings(settings);

    var ok = await window.saveConfiguration();
    if (!ok) {
        // Only if nothing else replaced them during the save (e.g. a config reload after a conflict).
        if (window.getLoadedSettings && window.getLoadedSettings() === settings) window.setLoadedSettings(prevSettings);
        if (window.getLoadedCredentials && window.getLoadedCredentials() === newCreds) window.setLoadedCredentials(prevCreds);
    }
    if (ok) {
        // Refresh threshold/layout-dependent UI in place; `network` is null pre-snapshot.
        if (loadedSnapshots[activeSnapshotIndex]) window.renderCrawlAge(loadedSnapshots[activeSnapshotIndex].scanTimestamp, loadedSnapshots[activeSnapshotIndex].crawlInfo);
        if (typeof window.renderVisibleGraph === 'function' && network) window.renderVisibleGraph();
        // The Compliance tab and Diagnostics both key their caches on these settings; repaint whichever shows.
        var complianceTab = document.getElementById('analysis-tab-compliance');
        if (complianceTab && complianceTab.classList.contains('active') && typeof window.renderCompliance === 'function') window.renderCompliance();
        if (window.PsnmSchedule) window.PsnmSchedule.refreshStatus();
        if (window.PsnmSettings) window.PsnmSettings.markClean();
        settingsMessage("Settings saved.", "green");
    } else {
        // saveConfiguration wrote the detailed reason to #mapStatusNote, which is on the Map view;
        // repeat it here, beside the Save button.
        var noteEl = document.getElementById('mapStatusNote');
        var reason = noteEl && noteEl.textContent ? ' ' + noteEl.textContent : ' The server could not be reached or refused the save.';
        settingsMessage("Settings not saved." + reason, "red");
    }
};

// Resets the form fields only; nothing reaches Configuration.json until Save is clicked (the bar then
// reads "Unsaved changes", and Cancel undoes the reset).
window.resetSettingsPanel = function() {
    Object.keys(DEFAULT_SETTINGS).forEach(key => {
        var el = document.getElementById(settingInputId(key));
        if (el) el.value = DEFAULT_SETTINGS[key];
    });
    var editor = complianceEditor();
    if (editor) editor.reset();
    if (typeof window.renderVisibleGraph === 'function' && network) window.renderVisibleGraph();
    if (window.PsnmSettings) window.PsnmSettings.update();
};

// --- Multi-Snapshot Analysis: New Devices + Trends (see #analysisview / dashboard.js) ---
//
// Both histories live in localStorage, whose per-origin quota is about 5M characters (Chromium) and is
// shared between them. Each is therefore stored compactly and bounded, and a save that still fails is
// reported on screen (historyStorageNoticeHtml) rather than only in the console: a history that has
// quietly stopped persisting looks exactly like a fleet in which nothing new ever appears.

var historyStorageProblems = {}; // label -> message, cleared by the next successful save

function isQuotaError(e) {
    return !!e && (e.name === 'QuotaExceededError' || e.name === 'NS_ERROR_DOM_QUOTA_REACHED' || e.code === 22 || e.code === 1014);
}

// One attempt at writing `text`; records (or clears) the on-screen notice for `label`. Returns
// 'ok', 'quota' or 'error' so the caller can shrink what it writes and try again on 'quota'.
// The dashboard asks for both histories several times per render; an unchanged history is not
// rewritten each time.
var lastPersisted = {};

function tryPersist(key, text) {
    if (lastPersisted[key] === text) return 'ok';
    try {
        localStorage.setItem(key, text);
        lastPersisted[key] = text;
        return 'ok';
    } catch (e) {
        delete lastPersisted[key];
        return isQuotaError(e) ? 'quota' : 'error';
    }
}

function setHistoryStorageProblem(label, message) {
    if (message) {
        historyStorageProblems[label] = message;
        console.warn(message);
    } else {
        delete historyStorageProblems[label];
    }
}

window.getHistoryStorageProblems = function() {
    return Object.keys(historyStorageProblems).map(function (k) { return historyStorageProblems[k]; });
};

// A visible notice for the panels built on the histories; '' when every save succeeded.
window.historyStorageNoticeHtml = function() {
    var problems = window.getHistoryStorageProblems();
    if (!problems.length) return '';
    var escape = typeof esc === 'function' ? esc : function (t) { return String(t); };
    return '<div class="history-storage-notice" role="status">' + problems.map(escape).join('<br>') + '</div>';
};

// A stored value that is not a plain object (a corrupt "null", an array, a number) is no history.
function plainObject(x) {
    return x !== null && typeof x === 'object' && !Array.isArray(x);
}

function readStoredJson(key) {
    try {
        var raw = localStorage.getItem(key);
        if (!raw) return null;
        var parsed = JSON.parse(raw);
        return plainObject(parsed) ? parsed : null;
    } catch (e) {
        return null; // private browsing / storage disabled / unparseable
    }
}

// --- Device (client MAC) history ---
// A compact form: each distinct timestamp string is stored once, and an entry is a short array of
// about 70 characters.
var DEVICE_HISTORY_STORAGE_KEY = 'ps_networkmapper_device_history_v2';
// MACs seen in a loaded snapshot are never evicted, whatever the count: they are what "new" is judged
// against. The cap bounds only the MACs remembered from snapshots no longer loaded, oldest lastSeen
// first; 25,000 entries is about 1.75M characters, leaving room for the alarm history beside it.
var MAX_DEVICE_HISTORY_ENTRIES = 25000;

function encodeDeviceHistory(history) {
    var tsIndex = new Map();
    var ts = [];
    function tsRef(value) {
        var k = value === null || value === undefined ? '' : String(value);
        if (!tsIndex.has(k)) { tsIndex.set(k, ts.length); ts.push(k); }
        return tsIndex.get(k);
    }
    var m = {};
    Object.keys(history).forEach(function (mac) {
        var e = history[mac];
        m[mac] = [tsRef(e.firstSeen), tsRef(e.lastSeen), e.lastDeviceIp === undefined ? null : e.lastDeviceIp,
            e.lastPort === undefined ? null : e.lastPort, e.lastIp === undefined ? null : e.lastIp,
            e.lastVlan === undefined ? null : e.lastVlan];
    });
    return JSON.stringify({ v: 2, ts: ts, m: m });
}

function decodeDeviceHistory(stored) {
    var history = {};
    if (!plainObject(stored) || stored.v !== 2 || !plainObject(stored.m) || !Array.isArray(stored.ts)) return history;
    Object.keys(stored.m).forEach(function (mac) {
        var a = stored.m[mac];
        if (!Array.isArray(a)) return;
        history[mac] = {
            firstSeen: stored.ts[a[0]] || null, lastSeen: stored.ts[a[1]] || null,
            lastDeviceIp: a[2], lastPort: a[3], lastIp: a[4], lastVlan: a[5],
        };
    });
    return history;
}

function loadDeviceHistory() {
    return decodeDeviceHistory(readStoredJson(DEVICE_HISTORY_STORAGE_KEY));
}

// Evicts the oldest remembered MACs beyond `cap`, never one in `pinned` (seen in a loaded snapshot).
// Ties on lastSeen go to the oldest firstSeen first.
function trimDeviceHistory(history, pinned, cap) {
    var limit = typeof cap === 'number' ? cap : MAX_DEVICE_HISTORY_ENTRIES;
    var keys = Object.keys(history);
    if (keys.length <= limit) return history;
    var evictable = keys.filter(function (k) { return !(pinned && pinned.has(k)); });
    var room = Math.max(0, limit - (keys.length - evictable.length));
    if (evictable.length <= room) return history;
    var msOf = function (v) { var ms = window.parseTimestampMs(v); return ms === null ? -Infinity : ms; };
    var last = new Map(), first = new Map();
    evictable.forEach(function (k) { last.set(k, msOf(history[k].lastSeen)); first.set(k, msOf(history[k].firstSeen)); });
    evictable.sort(function (a, b) {
        return (last.get(b) - last.get(a)) || (first.get(b) - first.get(a)) || (a < b ? -1 : a > b ? 1 : 0);
    });
    evictable.slice(room).forEach(function (k) { delete history[k]; });
    return history;
}

// Writes the history, shrinking the remembered (non-pinned) part until it fits the quota. Only if the
// MACs of the loaded snapshots alone do not fit is the save given up, with a notice on screen.
function saveDeviceHistory(history, pinned) {
    var cap = Object.keys(history).length;
    for (;;) {
        var outcome = tryPersist(DEVICE_HISTORY_STORAGE_KEY, encodeDeviceHistory(history));
        if (outcome === 'ok') {
            setHistoryStorageProblem('device', null);
            return true;
        }
        var pinnedCount = pinned ? pinned.size : 0;
        if (outcome === 'quota' && cap > pinnedCount) {
            cap = pinnedCount + Math.floor((cap - pinnedCount) / 2);
            trimDeviceHistory(history, pinned, cap);
            continue;
        }
        setHistoryStorageProblem('device', outcome === 'quota'
            ? 'The client history could not be saved: browser storage is full. "New This Snapshot" and the New Devices list are correct for the snapshots loaded now, but will not be remembered after this page closes.'
            : 'The client history could not be saved: browser storage is unavailable (private browsing, or storage disabled). New-device detection covers only the snapshots loaded now.');
        return false;
    }
}

// Merges every client MAC across loaded snapshots, so "new device" detection spans weeks. The returned
// map carries a non-enumerable `newBySnapshot` (scanTimestamp -> count of MACs first seen there),
// counted after the merge and before any trim.
window.updateDeviceHistory = function() {
    var history = loadDeviceHistory();
    var pinned = new Set();

    loadedSnapshots.forEach(snapshot => {
        var ts = snapshot.scanTimestamp;
        var tsMs = window.parseTimestampMs(ts);
        if (tsMs === null) return;
        window.asArray(snapshot.topology).forEach(device => {
            if (!device) return;
            window.asArray(device.TrueClients).forEach(c => {
                if (!c || !c.MAC) return;
                var mac = String(c.MAC).toLowerCase();
                pinned.add(mac);
                var entry = history[mac];
                if (!entry) {
                    history[mac] = { firstSeen: ts, lastSeen: ts, lastDeviceIp: device.DeviceIP, lastPort: c.Port, lastIp: c.IP, lastVlan: c.VLAN_Tag };
                } else {
                    // firstSeen/lastSeen can be missing (a damaged stored entry): a null parse means the
                    // comparison is meaningless - treat it as "replace".
                    var firstSeenMs = window.parseTimestampMs(entry.firstSeen);
                    if (firstSeenMs === null || tsMs < firstSeenMs) entry.firstSeen = ts;
                    var lastSeenMs = window.parseTimestampMs(entry.lastSeen);
                    if (lastSeenMs === null || tsMs >= lastSeenMs) {
                        entry.lastSeen = ts;
                        entry.lastDeviceIp = device.DeviceIP;
                        entry.lastPort = c.Port;
                        entry.lastIp = c.IP;
                        entry.lastVlan = c.VLAN_Tag;
                    }
                }
            });
        });
    });

    var newBySnapshot = {};
    Object.keys(history).forEach(function (mac) {
        var first = history[mac].firstSeen;
        if (first) newBySnapshot[first] = (newBySnapshot[first] || 0) + 1;
    });

    trimDeviceHistory(history, pinned);
    saveDeviceHistory(history, pinned);
    Object.defineProperty(history, 'newBySnapshot', { value: newBySnapshot, enumerable: false });
    return history;
};

// --- Reliability Heatmap history --- keyed by window.resolveDeviceIdentity.
//
// Only what is not quiet is stored. One list of crawled dates for the whole fleet, and per device the
// first and last crawled date it was seen on, the crawled dates in between it was missing from, and
// the days it had an alarm or a reboot. A quiet day is reconstructed on load as "crawled, seen, no
// entry": storing a {alarmCount:0, rebooted:false} per device per day would be 9M characters at 350
// devices x 550 days, past the quota.
var ALARM_HISTORY_STORAGE_KEY = 'ps_networkmapper_alarm_history_v3';
// The window, in calendar days back from the newest crawled date (not from "now", so opening an old
// archive does not wipe it).
var MAX_ALARM_HISTORY_DAYS = 550;
// A device missing from every crawl for this long is gone (replaced, renamed, decommissioned).
var ALARM_HISTORY_RETIRE_DAYS = 180;
// The size the serialised history is held to, leaving room in the quota for the client history.
var MAX_ALARM_HISTORY_CHARS = 1500000;

function dayNumber(date) {
    var ms = Date.parse(date + 'T00:00:00Z');
    return isFinite(ms) ? Math.floor(ms / 86400000) : null;
}

// Stored form -> the in-memory shape the heatmap reads: { crawled: [dates], devices: { id: {
// days: {date: {alarmCount, rebooted}}, firstSeen, lastSeen, lastHostname, lastIp } } }.
function decodeAlarmHistory(stored) {
    var crawled = new Set();
    var devices = {};
    if (plainObject(stored) && stored.v === 3 && plainObject(stored.devices)) {
        (Array.isArray(stored.crawled) ? stored.crawled : []).forEach(function (d) {
            if (typeof d === 'string' && dayNumber(d) !== null) crawled.add(d);
        });
        var dates = Array.from(crawled).sort();
        Object.keys(stored.devices).forEach(function (id) {
            var e = stored.devices[id];
            if (!plainObject(e) || typeof e.first !== 'string' || typeof e.last !== 'string') return;
            var missing = new Set(Array.isArray(e.miss) ? e.miss : []);
            var days = {};
            dates.forEach(function (d) {
                if (d >= e.first && d <= e.last && !missing.has(d)) days[d] = { alarmCount: 0, rebooted: false };
            });
            if (plainObject(e.days)) {
                Object.keys(e.days).forEach(function (d) {
                    var v = e.days[d];
                    if (!Array.isArray(v)) return;
                    days[d] = { alarmCount: Number(v[0]) || 0, rebooted: !!v[1] };
                });
            }
            devices[id] = { days: days, firstSeen: e.first, lastSeen: e.last, lastHostname: e.host, lastIp: e.ip };
        });
    }
    return { crawled: crawled, devices: devices };
}

function encodeAlarmHistory(model) {
    var dates = Array.from(model.crawled).sort();
    var devices = {};
    Object.keys(model.devices).forEach(function (id) {
        var e = model.devices[id];
        var out = { first: e.firstSeen, last: e.lastSeen };
        if (e.lastHostname) out.host = e.lastHostname;
        if (e.lastIp) out.ip = e.lastIp;
        var miss = [];
        var days = {};
        dates.forEach(function (d) {
            if (d < e.firstSeen || d > e.lastSeen) return;
            var day = e.days[d];
            if (!day) { miss.push(d); return; }
            if (day.alarmCount > 0 || day.rebooted) days[d] = day.rebooted ? [day.alarmCount, 1] : [day.alarmCount];
        });
        if (miss.length) out.miss = miss;
        if (Object.keys(days).length) out.days = days;
        devices[id] = out;
    });
    return JSON.stringify({ v: 3, crawled: dates, devices: devices });
}

// Drops crawled dates before `cutoff` (a yyyy-MM-dd), except those in `keepDates`, from the fleet list
// and every device, and devices left with no day at all.
function dropAlarmDatesBefore(model, cutoff, keepDates) {
    var dropped = new Set();
    model.crawled.forEach(function (d) { if (d < cutoff && !keepDates.has(d)) dropped.add(d); });
    if (!dropped.size) return 0;
    dropped.forEach(function (d) { model.crawled.delete(d); });
    Object.keys(model.devices).forEach(function (id) {
        var e = model.devices[id];
        dropped.forEach(function (d) { delete e.days[d]; });
        var remaining = Object.keys(e.days).sort();
        if (!remaining.length) { delete model.devices[id]; return; }
        e.firstSeen = remaining[0];
        if (e.lastSeen < e.firstSeen) e.lastSeen = remaining[remaining.length - 1];
    });
    return dropped.size;
}

// The three bounds: the calendar window, retirement of devices not seen for a while, and the size.
// Nothing seen in a currently loaded snapshot is pruned.
function pruneAlarmHistory(model, loadedDates, loadedIdentities, maxChars) {
    var dates = Array.from(model.crawled).sort();
    if (!dates.length) return encodeAlarmHistory(model);
    var newest = dayNumber(dates[dates.length - 1]);
    var dayString = function (n) { return new Date(n * 86400000).toISOString().slice(0, 10); };

    dropAlarmDatesBefore(model, dayString(newest - MAX_ALARM_HISTORY_DAYS + 1), loadedDates);

    var retireBefore = dayString(newest - ALARM_HISTORY_RETIRE_DAYS);
    Object.keys(model.devices).forEach(function (id) {
        if (model.devices[id].lastSeen < retireBefore && !loadedIdentities.has(id)) delete model.devices[id];
    });

    var text = encodeAlarmHistory(model);
    var limit = typeof maxChars === 'number' ? maxChars : MAX_ALARM_HISTORY_CHARS;
    // Oldest tenth of the crawled dates at a time, until it fits or only the loaded dates remain.
    while (text.length > limit) {
        var sorted = Array.from(model.crawled).sort().filter(function (d) { return !loadedDates.has(d); });
        if (!sorted.length) break;
        var cut = sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length / 10) - 1))];
        // dropAlarmDatesBefore is exclusive, so cut just after the chosen date.
        dropAlarmDatesBefore(model, cut + '~', loadedDates);
        text = encodeAlarmHistory(model);
    }
    return text;
}

function loadAlarmHistory() {
    return decodeAlarmHistory(readStoredJson(ALARM_HISTORY_STORAGE_KEY));
}

function saveAlarmHistory(model, loadedDates, loadedIdentities) {
    var limit = MAX_ALARM_HISTORY_CHARS;
    var text = pruneAlarmHistory(model, loadedDates, loadedIdentities, limit);
    for (;;) {
        var outcome = tryPersist(ALARM_HISTORY_STORAGE_KEY, text);
        if (outcome === 'ok') {
            setHistoryStorageProblem('alarm', null);
            return true;
        }
        // The quota is shared, so a fit under our own bound can still fail: halve and retry while that
        // still removes something.
        if (outcome === 'quota' && limit > 1000) {
            limit = Math.floor(Math.min(limit, text.length) / 2);
            var before = text.length;
            text = pruneAlarmHistory(model, loadedDates, loadedIdentities, limit);
            if (text.length < before) continue;
        }
        setHistoryStorageProblem('alarm', outcome === 'quota'
            ? 'The alarm/reboot history could not be saved: browser storage is full. The Reliability heatmap shows the snapshots loaded now, but older days will not be remembered after this page closes.'
            : 'The alarm/reboot history could not be saved: browser storage is unavailable (private browsing, or storage disabled). The Reliability heatmap covers only the snapshots loaded now.');
        return false;
    }
}

// lastUptimeSeen must stay local to this call: persisting it makes repeated runs non-idempotent -
// each refresh re-walks from the oldest snapshot against an already-advanced value and falsely
// flags a reboot, which sticks because `rebooted` is OR'd into storage.
//
// Returns { identity: { days, firstSeen, lastSeen, lastHostname, lastIp } }, quiet days included.
window.updateAlarmHistory = function() {
    var model = loadAlarmHistory();
    var history = model.devices;
    var lastUptimeSeen = {};
    var loadedDates = new Set();
    var loadedIdentities = new Set();

    loadedSnapshots
        .map(s => ({ s: s, ts: window.parseTimestampMs(s.scanTimestamp) }))
        .filter(x => x.ts !== null)
        .sort((a, b) => a.ts - b.ts)
        .forEach(x => {
            var snapshot = x.s;
            // Slicing the raw "yyyy-MM-dd..." keeps the original local wall-clock date rather than
            // reinterpreting it through UTC. Any other shape would slice garbage, hence the fallback.
            var date = /^\d{4}-\d{2}-\d{2}/.test(snapshot.scanTimestamp)
                ? snapshot.scanTimestamp.slice(0, 10)
                : new Date(x.ts).toISOString().slice(0, 10);
            model.crawled.add(date);
            loadedDates.add(date);
            window.asArray(snapshot.topology).forEach(device => {
                if (!device || !device.DeviceIP) return;
                var identity = window.resolveDeviceIdentity(device);
                loadedIdentities.add(identity);
                if (!history[identity]) history[identity] = { days: {}, firstSeen: date, lastSeen: date };
                var entry = history[identity];
                if (!entry.firstSeen || date < entry.firstSeen) entry.firstSeen = date;
                if (!entry.lastSeen || date > entry.lastSeen) entry.lastSeen = date;
                var alarmCount = window.asArray(device.Alarms).length;
                var prevUptime = lastUptimeSeen[identity] || null;
                var rebootedToday = !!(device.Uptime && device.Uptime !== "Unknown" && prevUptime && device.Uptime !== prevUptime);

                if (!entry.days[date]) entry.days[date] = { alarmCount: 0, rebooted: false };
                entry.days[date].alarmCount = Math.max(entry.days[date].alarmCount, alarmCount);
                entry.days[date].rebooted = entry.days[date].rebooted || rebootedToday;
                // Ascending date order means the last write really is the most recent.
                entry.lastHostname = (device.Hostname && device.Hostname !== "Unknown") ? device.Hostname : entry.lastHostname;
                entry.lastIp = String(device.DeviceIP);

                if (device.Uptime && device.Uptime !== "Unknown") lastUptimeSeen[identity] = device.Uptime;
            });
        });

    // A device that was crawled-and-missing on a loaded date it falls inside of stays "not crawled";
    // encodeAlarmHistory records that as a miss rather than a quiet day.
    saveAlarmHistory(model, loadedDates, loadedIdentities);
    return history;
};

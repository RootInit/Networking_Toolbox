import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// settings-panel.js (the Settings page: section nav, search, unsaved-changes bar, field errors) and the
// parts of persistence.js it leans on. The page's logic lives in pure helpers on window.PsnmSettings;
// they are loaded here with no DOM at all (the script's DOM wiring stays idle without a document).

const src = fs.readFileSync(new URL('../settings-panel.js', import.meta.url), 'utf8');
const persistenceSrc = fs.readFileSync(new URL('../persistence.js', import.meta.url), 'utf8');
const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');

function loadPanel() {
    const window = {};
    new Function('window', 'document', src)(window, undefined);
    return window.PsnmSettings;
}
const S = loadPanel();

// ---------------------------------------------------------------------------------------------------
// Markup: sections, nav, search, bar

const SECTIONS = ['account', 'users', 'access', 'health', 'compliance', 'schedule', 'privacy', 'display', 'about'];

test('every section has a nav tab, a labelled tabpanel and a heading, in the same order', () => {
    let last = -1;
    for (const name of SECTIONS) {
        const tab = html.indexOf(`id="settings-nav-${name}" data-section="${name}" aria-controls="settings-section-${name}"`);
        assert.ok(tab > last, name + ' tab in order');
        last = tab;
        assert.match(html, new RegExp(`<section id="settings-section-${name}" class="settings-section" role="tabpanel" aria-labelledby="settings-nav-${name}" data-section="${name}"( hidden)?>\\s*<h3 class="settings-section-title">`), name);
        assert.ok(S.SECTION_LABELS[name], name + ' has a label');
    }
    assert.match(html, /id="settings-nav" class="settings-nav" role="tablist" aria-orientation="vertical" aria-label="Settings sections"/);
    assert.match(html, /<label for="settings-search" class="settings-sr-only">Search settings<\/label>\s*<input type="search" id="settings-search"/);
    assert.match(html, /id="sidebar-tab-settings" class="sidebar-tab-content" role="dialog" aria-modal="true" aria-labelledby="settings-title"/);
    assert.ok(html.indexOf('<script src="settings-panel.js"></script>') > html.indexOf('<script src="logs.js"></script>'));
    assert.ok(html.indexOf('<script src="settings-panel.js"></script>') < html.indexOf('<script src="app.js"></script>'));
});

test('the bar holds the status line and the Reset, Cancel and Save buttons; ids the app relies on are kept', () => {
    const bar = html.slice(html.indexOf('<div id="settings-actions"'), html.indexOf('</div>', html.indexOf('<div id="settings-actions"')));
    for (const id of ['settings-status', 'settings-reset-btn', 'settings-cancel-btn', 'settings-save-btn']) assert.ok(bar.includes(`id="${id}"`), id);
    assert.ok(bar.indexOf('settings-cancel-btn') < bar.indexOf('settings-save-btn'), 'Save is the last button');
    const ids = ['setting-junosUsername', 'setting-junosPassword', 'setting-allowedScopes', 'setting-cpuWarnPct', 'setting-cpuCriticalPct',
        'setting-memWarnPct', 'setting-memCriticalPct', 'setting-crawlAgeFreshMin', 'setting-crawlAgeStaleMin', 'setting-recentRebootMin',
        'setting-lastUsedFloorFrameBytes', 'setting-lastUsedFloorPps', 'clusterThreshold', 'nodeSpacing', 'leafSpacing', 'minRadius',
        'cmp-fw-editor', 'cmp-baseline-editor', 'schedule-section', 'schedule-tasks-panel', 'logs-panel'];
    for (const id of ids) assert.equal(html.split(`id="${id}"`).length, 2, id + ' exactly once');
});

test('every setting row has a label tied to its control or an accessible name on each input', () => {
    const settingsHtml = html.slice(html.indexOf('<div id="sidebar-tab-settings"'), html.indexOf('<div id="settings-actions"'));
    const controls = [...settingsHtml.matchAll(/<(input|select|textarea)\b[^>]*>/g)].map(m => m[0]);
    assert.ok(controls.length > 25);
    for (const c of controls) {
        const id = (/id="([^"]+)"/.exec(c) || [])[1];
        assert.ok(id, 'control has an id: ' + c);
        const labelled = settingsHtml.includes(`<label for="${id}"`) || /aria-label="/.test(c);
        assert.ok(labelled, id + ' has a label');
    }
});

test('the act-at-once blocks (Windows tasks, Logs list, Map animations, hidden devices) are marked apart from Save and say so', () => {
    const blocks = [...html.matchAll(/<div class="settings-immediate" data-settings-immediate="1">/g)];
    assert.equal(blocks.length, 6);
    const anim = html.indexOf('id="setting-mapAnimations"');
    assert.ok(blocks.some(b => b.index < anim && anim - b.index < 1200), 'Map animations act at once (they live with the Layers panel, in this browser)');
    const hidden = html.indexOf('id="hidden-devices-panel"');
    assert.ok(blocks.some(b => b.index < hidden && hidden - b.index < 1500), 'hidden devices list inside an immediate block');
    assert.match(html, /Hidden devices \(map\) <span class="settings-badge">Applies immediately<\/span>/);
    assert.ok(blocks.some(b => b.index < html.indexOf('id="account-panel"') && html.indexOf('id="account-panel"') - b.index < 200), 'My account acts at once');
    assert.ok(blocks.some(b => b.index < html.indexOf('id="users-panel"') && html.indexOf('id="users-panel"') - b.index < 200), 'Users acts at once');
    const tasks = html.indexOf('id="schedule-tasks-panel"');
    const logs = html.indexOf('id="logs-panel"');
    assert.ok(blocks.some(b => b.index < tasks && tasks - b.index < 900), 'tasks list inside an immediate block');
    assert.ok(blocks.some(b => b.index < logs && logs - b.index < 300), 'logs list inside an immediate block');
    assert.match(html, /Windows scheduled tasks <span class="settings-badge">Applies immediately<\/span>/);
    assert.match(html, /takes effect right away - it is not part of Save or Cancel/);
});

test('Logs & privacy has no anonymize-at-write setting: logs are saved as written, the viewer anonymizes on demand', () => {
    assert.doesNotMatch(html, /setting-anonymizeLogs|LogPseudonyms/);
    const section = html.slice(html.indexOf('id="settings-section-privacy"'), html.indexOf('id="settings-section-display"'));
    assert.match(section, /saves its logs as they happen/);
    assert.match(section, /Anonymize button/);
    assert.match(section, /never changed/);
});

test('dark theme only, and no new colours outside the theme variables in the settings CSS', () => {
    const css = html.slice(html.indexOf('/* Settings (settings-panel.js)'), html.indexOf('@media (max-width: 760px)'));
    assert.doesNotMatch(css, /#[0-9a-fA-F]{3,6}\b/);
    assert.doesNotMatch(html, /setting-darkMode/);
});

// ---------------------------------------------------------------------------------------------------
// Search

test('search matches every word, in any order and case, against label, help and keywords', () => {
    assert.equal(S.matchQuery('Allowed scopes IPv4 prefixes the crawl may follow', 'SCOPE ipv4'), true);
    assert.equal(S.matchQuery('Allowed scopes IPv4 prefixes', 'scope  ipv6'), false);
    assert.equal(S.matchQuery('anything', '   '), true);
    assert.equal(S.matchQuery(null, 'x'), false);
});

test('filterUnits counts matches per section, and a query naming a section shows all of it', () => {
    const units = [
        { section: 'access', sectionText: 'Switch login & scope', text: 'Username Optional' },
        { section: 'access', sectionText: 'Switch login & scope', text: 'Password Stored in Configuration.json' },
        { section: 'health', sectionText: 'Health thresholds', text: 'RE CPU warn / critical cpu' },
        { section: 'privacy', sectionText: 'Logs & privacy', text: 'Logs view anonymize privacy' },
    ];
    const r = S.filterUnits(units, 'password');
    assert.deepEqual(r.visible, [false, true, false, false]);
    assert.deepEqual(r.sections, { access: 1, health: 0, privacy: 0 });
    assert.equal(r.total, 1);
    const bySection = S.filterUnits(units, 'login');
    assert.deepEqual(bySection.visible, [true, true, false, false]);
    assert.equal(S.filterUnits(units, 'nothing-like-this').total, 0);
    assert.equal(S.filterUnits(units, '').total, 4, 'an empty query shows everything');
});

// ---------------------------------------------------------------------------------------------------
// Nav keyboard

test('the section list moves with the arrow keys (wrapping), Home and End; other keys do nothing', () => {
    assert.equal(S.nextNavIndex(0, 'ArrowDown', 7), 1);
    assert.equal(S.nextNavIndex(6, 'ArrowDown', 7), 0);
    assert.equal(S.nextNavIndex(0, 'ArrowUp', 7), 6);
    assert.equal(S.nextNavIndex(3, 'ArrowRight', 7), 4, 'the narrow, horizontal strip uses left/right');
    assert.equal(S.nextNavIndex(3, 'ArrowLeft', 7), 2);
    assert.equal(S.nextNavIndex(3, 'Home', 7), 0);
    assert.equal(S.nextNavIndex(3, 'End', 7), 6);
    assert.equal(S.nextNavIndex(3, 'a', 7), -1);
    assert.equal(S.nextNavIndex(0, 'ArrowDown', 0), -1);
});

// ---------------------------------------------------------------------------------------------------
// Dirty state

test('the serialized form changes with any value or checkbox, and only then', () => {
    const form = [{ key: 'a', type: 'text', value: 'x' }, { key: 'b', type: 'checkbox', checked: false, value: 'on' }];
    const base = S.serializeControls(form);
    assert.equal(S.serializeControls(form.map(c => ({ ...c }))), base);
    assert.notEqual(S.serializeControls([{ ...form[0], value: 'y' }, form[1]]), base);
    assert.notEqual(S.serializeControls([form[0], { ...form[1], checked: true }]), base);
    assert.notEqual(S.serializeControls(form.concat([{ key: 'c', type: 'text', value: '' }])), base, 'an added row counts');
});

test('the bar reads clean, then names the edited sections, then lists every problem', () => {
    assert.deepEqual(S.describeState([], []), { state: 'clean', text: 'No unsaved changes.' });
    const dirty = S.describeState(['health', 'privacy'], []);
    assert.equal(dirty.state, 'dirty');
    assert.match(dirty.text, /Unsaved changes in Health thresholds, Logs & privacy\. Save to keep them, or Cancel\./);
    const err = S.describeState(['health'], [{ field: 'setting-cpuWarnPct', message: 'RE CPU warn (%) must be a number of at least 0' },
        { field: 'schedule-every', message: 'Scheduled crawls: Repeat every: enter a whole number' }]);
    assert.equal(err.state, 'error');
    assert.equal(err.text, 'Settings not saved. RE CPU warn (%) must be a number of at least 0; Scheduled crawls: Repeat every: enter a whole number.');
});

test('app.js opens Settings without repainting over unsaved edits, and tells the page where it came from', () => {
    const app = fs.readFileSync(new URL('../app.js', import.meta.url), 'utf8');
    assert.match(app, /var cameFrom = activeSidebarTab;/);
    assert.match(app, /if \(settingsPage\) settingsPage\.onOpen\(cameFrom\);/);
    assert.equal(app.split('if (!(settingsPage && settingsPage.isDirty())) window.populateSettingsInputs();').length, 3);
});

// ---------------------------------------------------------------------------------------------------
// Validation: which field a message belongs to, and the persistence.js save path

test('schedule and compliance refusals are placed beside the right field', () => {
    assert.equal(S.fieldForError('Scheduled crawls: Repeat every: minutes must be from 5 to 1440.'), 'schedule-every');
    assert.equal(S.fieldForError("Scheduled crawls: The repeat unit must be minutes or hours."), 'schedule-every');
    assert.equal(S.fieldForError('Scheduled crawls: Quick check every: a whole number of minutes from 2 to 60.'), 'schedule-quickEveryMinutes');
    assert.equal(S.fieldForError("Scheduled crawls: Start from switch: '10.1' is not an IPv4 address"), 'schedule-startIp');
    assert.equal(S.fieldForError('Scheduled crawls: Time of day: use 24-hour HH:mm'), 'schedule-dailyAt');
    assert.equal(S.fieldForError('Scheduled crawls: Choose how often to recrawl.'), 'schedule-mode');
    assert.equal(S.fieldForError('Scheduled crawls: The crawl type must be Normal or Full.'), 'schedule-crawlType');
    assert.equal(S.fieldForError("Scheduled crawls: The schedule's on/off switch must be on or off."), 'schedule-enabled');
    assert.equal(S.fieldForError('Firmware target row 2: target version "23.4" is not a Junos version'), 'cmp-fw-editor');
    assert.equal(S.fieldForError('NTP servers: "x" is not an address'), 'cmp-baseline-editor');
    for (const id of ['schedule-every', 'schedule-quickEveryMinutes', 'schedule-startIp', 'schedule-dailyAt', 'schedule-mode', 'schedule-crawlType', 'schedule-enabled', 'cmp-fw-editor', 'cmp-baseline-editor']) {
        assert.ok(html.includes(`id="${id}"`), id);
    }
});

test('beside its field a message drops the section name the bar needs', () => {
    assert.equal(S.fieldMessage("Scheduled crawls: Start from switch: '10.1' is not an IPv4 address."), "'10.1' is not an IPv4 address.");
    assert.equal(S.fieldMessage('Firmware target row 2: bad'), 'Firmware target row 2: bad');
});

test('the settings page names the real start-up options and no removed setting', () => {
    assert.match(html, /-MaxConcurrent 8/);
    assert.doesNotMatch(html, /-Concurrency\b/);
    assert.doesNotMatch(html, /privacy choice/);
});

function settingsEnv({ values = {}, loadedSettings = {}, schedule = null, withPanel = true } = {}) {
    const ids = ['setting-cpuWarnPct', 'setting-cpuCriticalPct', 'setting-memWarnPct', 'setting-memCriticalPct', 'setting-crawlAgeFreshMin',
        'setting-crawlAgeStaleMin', 'setting-recentRebootMin', 'clusterThreshold', 'nodeSpacing', 'leafSpacing', 'minRadius',
        'setting-lastUsedFloorFrameBytes', 'setting-lastUsedFloorPps', 'setting-envChipWarnC', 'setting-envChipCriticalC',
        'setting-envInletWarnC', 'setting-envInletCriticalC', 'setting-envOtherWarnC', 'setting-envOtherCriticalC'];
    const elements = { 'setting-junosUsername': { value: '' }, 'setting-junosPassword': { value: '' }, 'settings-status': { textContent: '', style: {} },
        'setting-allowedScopes': { value: '10.1.\n192.0.2.' } };
    for (const id of ids) elements[id] = { value: '50' };
    for (const [k, v] of Object.entries(values)) elements[k] = { value: v };
    const document = { documentElement: { setAttribute() {}, getAttribute() {} }, getElementById: id => elements[id] || null, addEventListener() {} };
    const saved = { settings: null, saves: 0, shown: null, clean: 0 };
    const window = {
        getLoadedSettings: () => loadedSettings, setLoadedSettings: s => { saved.settings = s; },
        getLoadedCredentials: () => ({ username: '', password: '' }), setLoadedCredentials() {},
        ensureConfigLoaded: async () => true, saveConfiguration: async () => { saved.saves++; return true; },
        setStatus(msg, color, opts) { saved.status = { msg, color, opts }; }, renderCrawlAge() {},
    };
    if (schedule) window.PsnmSchedule = { readScheduleForm: () => schedule, populateScheduleForm() {}, suggestedIp: () => '', refreshStatus() {} };
    if (withPanel) window.PsnmSettings = { fieldForError: S.fieldForError, showErrors: e => { saved.shown = e; }, markClean: () => { saved.clean++; }, update() {} };
    new Function('window', 'document', 'localStorage', 'loadedSnapshots', 'activeSnapshotIndex', 'network', persistenceSrc)(
        window, document, { getItem: () => null, setItem() {} }, [], 0, null);
    return { window, elements, saved };
}

test('Save collects every problem, shows each beside its field, and writes nothing', async () => {
    const env = settingsEnv({ values: { 'setting-cpuWarnPct': '', minRadius: '5', 'setting-allowedScopes': '10.1.\n300.1.' },
        schedule: { error: 'Scheduled crawls: Repeat every: enter a whole number.' } });
    await env.window.saveSettingsPanel();
    assert.equal(env.saved.saves, 0);
    assert.deepEqual(env.saved.shown.map(e => e.field), ['setting-cpuWarnPct', 'minRadius', 'setting-allowedScopes', 'schedule-every']);
    const text = env.elements['settings-status'].textContent;
    assert.match(text, /^Settings not saved\. RE CPU warn \(%\) must be a number of at least 0; Minimum branch radius \(px\) must be a number of at least 20; Allowed Scopes line '300\.1\.' is not an IPv4 prefix/);
    assert.match(text, /Scheduled crawls: Repeat every: enter a whole number\.$/);
    // A refused form is the user's input, not a page fault: shown red, not logged as a client error.
    assert.equal(env.saved.status.color, 'red');
    assert.equal(env.saved.status.opts.report, false);
});

test('validateSettingsValues is pure: good values pass, each bad one names its own field', () => {
    const env = settingsEnv();
    const good = { cpuWarnPct: '70', cpuCriticalPct: '90', memWarnPct: '75', memCriticalPct: '90', crawlAgeFreshMin: '60', crawlAgeStaleMin: '1440',
        recentRebootMin: '60', clusterThreshold: '50', nodeSpacing: '350', leafSpacing: '250', minRadius: '250', lastUsedFloorFrameBytes: '128', lastUsedFloorPps: '0.5',
        envChipWarnC: '75', envChipCriticalC: '85', envInletWarnC: '40', envInletCriticalC: '50', envOtherWarnC: '65', envOtherCriticalC: '75',
        allowedScopes: '10.\n192.168.1.' };
    assert.deepEqual(env.window.validateSettingsValues(good), []);
    const bad = env.window.validateSettingsValues({ ...good, clusterThreshold: '1', lastUsedFloorPps: 'abc', allowedScopes: 'ten.' });
    assert.deepEqual(bad.map(e => e.field), ['clusterThreshold', 'setting-lastUsedFloorPps', 'setting-allowedScopes']);
});

test('a stored settings.anonymizeLogs from an older build is an unknown key: not shown, not written back', async () => {
    const env = settingsEnv({ loadedSettings: { anonymizeLogs: true } });
    env.window.populateSettingsInputs();
    assert.ok(env.saved.clean >= 1, 'populate marks the page clean');
    await env.window.saveSettingsPanel();
    assert.equal(env.saved.saves, 1);
    assert.ok(env.saved.clean >= 2, 'a good save leaves the bar clean');
    assert.ok(!('anonymizeLogs' in env.saved.settings));
});

test('without the Settings page script, Save still works and reports in the status line', async () => {
    const env = settingsEnv({ withPanel: false, values: { 'setting-memWarnPct': '-1' } });
    await env.window.saveSettingsPanel();
    assert.equal(env.saved.saves, 0);
    assert.match(env.elements['settings-status'].textContent, /^Settings not saved\. RE Memory warn \(%\) must be a number of at least 0\.$/);
});

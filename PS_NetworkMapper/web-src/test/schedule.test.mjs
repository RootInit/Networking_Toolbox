import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// schedule.js - Settings > Scheduled crawls. A classic script that writes onto `window`, so a minimal
// window and DOM are shimmed before it loads; autostart is off so nothing polls during the tests.

function makeElement(tag) {
  const el = {
    tagName: String(tag).toUpperCase(), children: [], attributes: {}, style: {}, dataset: {}, listeners: {},
    className: '', disabled: false, title: '', parent: null, _text: '', value: '', checked: false,
    get id() { return this.attributes.id || ''; },
    set textContent(v) { this._text = String(v); this.children = []; },
    get textContent() { return this._text + this.children.map(c => c.textContent).join(''); },
    set innerHTML(v) { throw new Error('innerHTML must not be used'); },
    setAttribute(name, value) { this.attributes[name] = String(value); },
    getAttribute(name) { return this.attributes[name]; },
    appendChild(child) { child.parent = this; this.children.push(child); return child; },
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); },
    click() { (this.listeners.click || []).forEach(fn => fn()); },
    all() { return [this].concat(...this.children.map(c => c.all())); },
  };
  return el;
}

const elements = {};
global.document = {
  readyState: 'complete',
  createElement: makeElement,
  addEventListener: () => {},
  getElementById: (id) => elements[id] || null,
};
global.window = {
  PSNM_SCHEDULE_NO_AUTOSTART: true,
  isFileOrigin: false,
  apiErrorText: (resp, body) => (body && body.error) || ('HTTP ' + resp.status),
  readApiError: async (resp) => 'HTTP ' + resp.status,
  requestFailureText: (e) => String(e && e.message),
  setStatus: () => {},
};

await import('../schedule.js');
const S = global.window.PsnmSchedule;

function formElements(values) {
  const ids = ['schedule-enabled', 'schedule-mode', 'schedule-every', 'schedule-unit', 'schedule-dailyAt', 'schedule-crawlType', 'schedule-startIp', 'schedule-interval-row', 'schedule-daily-row',
    'schedule-quickCheck', 'schedule-quickEveryMinutes'];
  const els = {};
  for (const id of ids) { els[id] = makeElement(id.includes('row') ? 'div' : 'input'); els[id].setAttribute('id', id); }
  Object.assign(els['schedule-enabled'], { checked: !!values.enabled });
  Object.assign(els['schedule-quickCheck'], { checked: !!values.quickCheck });
  els['schedule-quickEveryMinutes'].value = '5';
  for (const [k, v] of Object.entries(values)) if (k !== 'enabled' && k !== 'quickCheck') els['schedule-' + k].value = v;
  return { els, get: (id) => els[id] || null };
}

test('validation mirrors the server: ranges, times, types and the start switch', () => {
  assert.deepEqual(S.validateSchedule(undefined).value, S.defaultSchedule());
  assert.equal(S.validateSchedule({ enabled: true, every: 30, unit: 'minutes', startIp: ' 10.1.1.5 ' }).value.startIp, '10.1.1.5');
  for (const bad of [
    { every: 4, unit: 'minutes' }, { every: 1441, unit: 'minutes' }, { every: 0, unit: 'hours' }, { every: 25, unit: 'hours' },
    { every: 1.5 }, { every: '6' }, { dailyAt: '2:30' }, { dailyAt: '24:00' }, { crawlType: 'cold' }, { mode: 'weekly' },
    { unit: 'days' }, { enabled: 'yes' }, { startIp: '10.1.1.256' }, { startIp: 'core-sw1' }, { enabled: true, startIp: '' },
  ]) assert.ok(S.validateSchedule(bad).error, JSON.stringify(bad));
  assert.match(S.validateSchedule({ every: 2, unit: 'minutes' }).error, /5 to 1440/);
  assert.ok(S.validateSchedule('on').error);
});

test('the form reads into settings.schedule, and an invalid form is refused with the field named', () => {
  const ok = formElements({ enabled: true, mode: 'interval', every: '45', unit: 'minutes', dailyAt: '02:30', crawlType: 'full', startIp: '10.2.2.2' });
  assert.deepEqual(S.readScheduleForm(ok.get).value, { enabled: true, mode: 'interval', every: 45, unit: 'minutes', dailyAt: '02:30', crawlType: 'full', startIp: '10.2.2.2', quickCheck: false, quickEveryMinutes: 5 });
  const bad = formElements({ enabled: true, mode: 'interval', every: 'abc', unit: 'hours', dailyAt: '02:30', crawlType: 'normal', startIp: '10.2.2.2' });
  assert.match(S.readScheduleForm(bad.get).error, /^Scheduled crawls: Repeat every/);
  const noIp = formElements({ enabled: true, mode: 'daily', every: '6', unit: 'hours', dailyAt: '03:00', crawlType: 'normal', startIp: '' });
  assert.match(S.readScheduleForm(noIp.get).error, /Start from switch/);
  // No form on the page: the stored value is carried over untouched.
  assert.deepEqual(S.readScheduleForm(() => null, { enabled: false }).value, { enabled: false });
});

test('populating the form shows the right rows; a missing schedule is off and the start switch is suggested', () => {
  const f = formElements({});
  S.populateScheduleForm({ enabled: true, mode: 'daily', dailyAt: '04:15', startIp: '10.3.3.3' }, f.get, '10.9.9.9');
  assert.equal(f.els['schedule-enabled'].checked, true);
  assert.equal(f.els['schedule-dailyAt'].value, '04:15');
  assert.equal(f.els['schedule-startIp'].value, '10.3.3.3');
  assert.equal(f.els['schedule-interval-row'].style.display, 'none');
  assert.equal(f.els['schedule-daily-row'].style.display, '');
  S.populateScheduleForm(undefined, f.get, '10.9.9.9');
  assert.equal(f.els['schedule-enabled'].checked, false);
  assert.equal(f.els['schedule-startIp'].value, '10.9.9.9');
  assert.equal(f.els['schedule-mode'].value, 'interval');
  assert.equal(f.els['schedule-daily-row'].style.display, 'none');
});

test('next run, last run and skips read in plain words', () => {
  const now = new Date(2026, 11, 15, 10, 0, 0).getTime();
  const at = (h, m, d = 15) => new Date(2026, 11, d, h, m, 0).toISOString();
  assert.equal(S.describeNextRun({ schedule: { enabled: false } }, now), 'Off');
  assert.equal(S.describeNextRun({ schedule: { enabled: true }, nextRunAt: at(10, 25) }, now), 'today at 10:25 (in 25 min)');
  assert.equal(S.describeNextRun({ schedule: { enabled: true }, nextRunAt: at(2, 30, 16) }, now), 'tomorrow at 02:30 (in 17 h)');
  assert.equal(S.describeLastRun(null, now), 'None yet since the mapper started');
  assert.equal(S.describeLastRun({ result: 'running', startedAt: at(9, 55) }, now), 'Running now (started today at 09:55)');
  assert.equal(S.describeLastRun({ result: 'ok', finishedAt: at(9, 3), durationSeconds: 192, mode: 'warm', visitedCount: 42 }, now),
    'Finished OK today at 09:03 - took 3 min 12 s, normal crawl, 42 switches');
  assert.equal(S.describeLastRun({ result: 'not-started', finishedAt: at(9, 0), reason: 'No switch login is saved yet.' }, now),
    'Could not start today at 09:00. No switch login is saved yet.');
  assert.equal(S.describeSkip({ at: at(9, 30), reason: 'A network scan is running, so this scheduled crawl was skipped.' }, now),
    'today at 09:30: A network scan is running, so this scheduled crawl was skipped.');
  assert.equal(S.formatDuration(5), '5 s');
  assert.equal(S.formatDuration(3725), '1 h 2 min');
  assert.equal(S.formatDuration(null), '');
});

test('a scheduled crawl hands over to the manual-scan poll once, and old runs are not reloaded at page load', () => {
  const done = { lastRun: { finishedAt: 'x', outputFile: 'NetworkMap_A.json' } };
  // First look: remember, do not load an old result.
  assert.deepEqual(S.pickUpAction(undefined, done, [], false), { follow: false, seen: 'NetworkMap_A.json' });
  // Running now: follow the live poll (which loads the snapshot when it finishes).
  assert.equal(S.pickUpAction('NetworkMap_A.json', { scanRunningScheduled: true, lastRun: done.lastRun }, [], false).follow, true);
  assert.equal(S.pickUpAction('NetworkMap_A.json', { scanRunningScheduled: true }, [], true).follow, false);
  // A run that started and finished between two polls: picked up once.
  const next = { lastRun: { finishedAt: 'y', outputFile: 'NetworkMap_B.json' } };
  const a = S.pickUpAction('NetworkMap_A.json', next, ['NetworkMap_A.json'], false);
  assert.deepEqual(a, { follow: true, seen: 'NetworkMap_B.json' });
  assert.equal(S.pickUpAction(a.seen, next, [], false).follow, false);
  // Already loaded (the live poll got it): nothing more to do.
  assert.equal(S.pickUpAction('NetworkMap_A.json', next, ['NetworkMap_B.json'], false).follow, false);
  // A run that could not start has no snapshot.
  assert.equal(S.pickUpAction('NetworkMap_A.json', { lastRun: { finishedAt: 'z', outputFile: null } }, [], false).follow, false);
});

test('the Windows task form only sends validated, known fields', () => {
  assert.deepEqual(S.validateTaskForm({ seed: ' 10.20.0.1 ', kind: 'hourly', at: '01:00', everyHours: '4', crawlType: 'full', extra: 'calc' }).value,
    { seed: '10.20.0.1', kind: 'hourly', at: '01:00', everyHours: 4, crawlType: 'full' });
  assert.deepEqual(S.validateTaskForm({ seed: 'core-sw1.example.net', kind: 'daily', at: '02:30', everyHours: '99', crawlType: 'normal' }).value,
    { seed: 'core-sw1.example.net', kind: 'daily', at: '02:30', crawlType: 'normal' });
  for (const bad of [
    { seed: '10.0.0.1 -Log; calc', kind: 'daily', at: '02:30', crawlType: 'normal' },
    { seed: '10.0.0.300', kind: 'daily', at: '02:30', crawlType: 'normal' },
    { seed: '', kind: 'daily', at: '02:30', crawlType: 'normal' },
    { seed: '10.0.0.1', kind: 'daily', at: '25:00', crawlType: 'normal' },
    { seed: '10.0.0.1', kind: 'hourly', at: '02:30', everyHours: '24', crawlType: 'normal' },
    { seed: '10.0.0.1', kind: 'hourly', at: '02:30', everyHours: '0', crawlType: 'normal' },
    { seed: '10.0.0.1', kind: 'weekly', at: '02:30', crawlType: 'normal' },
    { seed: '10.0.0.1', kind: 'daily', at: '02:30', crawlType: 'cold' },
  ]) assert.ok(S.validateTaskForm(bad).error, JSON.stringify(bad));
});

test('the task list escapes server text, warns about a missing switch login and explains the console-only mode', () => {
  const panel = makeElement('div');
  const actions = [];
  const created = [];
  S.renderTasks(panel, {
    available: true, account: 'CONTOSO\\op', secretSaved: false,
    saveSecretCommand: '.\\Start-NetworkMapper.ps1 -SaveUnattendedSecret',
    registerCommand: '.\\Register-MapperSchedule.ps1 -SwitchIP <switch address> -DailyAt 02:30',
    tasks: [
      { name: 'PS_NetworkMapper crawl 10.1.1.5 daily 0230', state: 'Ready', nextRun: null, lastRun: null, lastResultText: 'Has not run yet', onlyWhenLoggedOn: true, description: '<img src=x onerror=alert(1)>' },
      { name: 'PS_NetworkMapper unattended crawl', state: 'Disabled', nextRun: null, lastRun: null, onlyWhenLoggedOn: false },
    ],
  }, { onAction: (n, a) => actions.push(n + '|' + a), onCreate: (f) => created.push(f) }, Date.now());
  const text = panel.textContent;
  assert.match(text, /No switch login is saved for scheduled tasks yet/);
  assert.match(text, /-SaveUnattendedSecret/);
  assert.match(text, /To run whether you are logged on or not, run Register-MapperSchedule\.ps1 in a PowerShell window/);
  assert.match(text, /this page never asks for it/);
  assert.match(text, /Runs only while you are logged on/);
  assert.match(text, /Runs whether you are logged on or not/);
  const all = panel.all();
  const titled = all.find(e => e.attributes.title === '<img src=x onerror=alert(1)>');
  assert.ok(titled, 'the description is a plain title attribute');
  const buttons = all.filter(e => e.tagName === 'BUTTON' && e.attributes['data-action']);
  assert.deepEqual(buttons.map(b => b.textContent), ['Turn off', 'Run now', 'Delete', 'Turn on', 'Run now', 'Delete']);
  assert.equal(buttons[4].disabled, true, 'a turned-off task cannot be run until it is turned on');
  buttons[0].click(); buttons[3].click();
  assert.deepEqual(actions, ['PS_NetworkMapper crawl 10.1.1.5 daily 0230|disable', 'PS_NetworkMapper unattended crawl|enable']);
  all.find(e => e.id === 'schedule-task-add').click();
  assert.equal(created.length, 1);
  assert.deepEqual(Object.keys(created[0]).sort(), ['at', 'crawlType', 'everyHours', 'kind', 'seed']);
});

test('a running task cannot be started again, each task shows its state, and a bad field is named', () => {
  const panel = makeElement('div');
  S.renderTasks(panel, { available: true, secretSaved: true, tasks: [
    { name: 'PS_NetworkMapper quick', state: 'Running', nextRun: null, lastRun: null, onlyWhenLoggedOn: true },
  ] }, { onAction: () => {} }, Date.now());
  const all = panel.all();
  const run = all.find(e => e.attributes['data-action'] === 'run');
  assert.equal(run.disabled, true);
  assert.equal(run.title, 'It is running now.');
  const pill = all.find(e => String(e.className).includes('schedule-state '));
  assert.equal(pill.className, 'schedule-state schedule-state-running');
  assert.equal(pill.textContent, 'Running');
  assert.equal(S.validateTaskForm({ seed: '', kind: 'daily', at: '02:30', crawlType: 'normal' }).field, 'seed');
  assert.equal(S.validateTaskForm({ seed: '10.0.0.1', kind: 'daily', at: '2:3', crawlType: 'normal' }).field, 'at');
  assert.equal(S.validateTaskForm({ seed: '10.0.0.1', kind: 'hourly', at: '02:30', everyHours: '0', crawlType: 'normal' }).field, 'hours');
  const other = new Date(2026, 11, 15, 10, 0).getTime();
  assert.equal(S.formatWhen(new Date(2026, 11, 12, 9, 5).getTime(), other), '12 Dec at 09:05');
});

test('off Windows the panel just explains why, with no form; with a saved login there is no warning', () => {
  const panel = makeElement('div');
  S.renderTasks(panel, { available: false, reason: 'Windows scheduled tasks are only available when the mapper runs on Windows.' });
  assert.match(panel.textContent, /only available when the mapper runs on Windows/);
  assert.equal(panel.all().some(e => e.tagName === 'BUTTON'), false);
  const ok = makeElement('div');
  S.renderTasks(ok, { available: true, secretSaved: true, tasks: [] }, {}, Date.now());
  assert.doesNotMatch(ok.textContent, /No switch login is saved/);
  assert.match(ok.textContent, /No mapper tasks yet/);
});

test('the status box shows next, last and skipped rows', () => {
  const box = makeElement('div');
  S.renderStatus(box, { schedule: { enabled: true }, nextRunAt: null, lastRun: null, lastSkip: { at: null, reason: 'busy' } }, Date.now());
  assert.match(box.textContent, /Next scheduled crawlNot planned/);
  assert.match(box.textContent, /Last scheduled crawlNone yet/);
  assert.match(box.textContent, /Last skippedbusy/);
});

test('persistence.js saves the schedule with Settings and carries it over when the form is absent', () => {
  const src = fs.readFileSync(new URL('../persistence.js', import.meta.url), 'utf8');
  assert.match(src, /window\.PsnmSchedule\.readScheduleForm\(null, priorForSchedule\.schedule\)/);
  assert.match(src, /if \(schedule\.value !== undefined\) settings\.schedule = schedule\.value;/);
  assert.match(src, /window\.PsnmSchedule\.populateScheduleForm\(settings\.schedule/);
  const scan = fs.readFileSync(new URL('../scan-network.js', import.meta.url), 'utf8');
  assert.match(scan, /window\.followRunningScan = function\(\) \{\s*if \(scanNetworkPollActive\) return false;\s*pollRunningScan\(\);/);
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.ok(html.indexOf('<script src="schedule.js"></script>') > html.indexOf('<script src="scan-network.js"></script>'));
  for (const id of ['schedule-enabled', 'schedule-startIp', 'schedule-mode', 'schedule-every', 'schedule-unit', 'schedule-dailyAt', 'schedule-crawlType', 'schedule-status', 'schedule-tasks-panel']) {
    assert.ok(html.includes('id="' + id + '"'), id);
  }
  const schedSrc = fs.readFileSync(new URL('../schedule.js', import.meta.url), 'utf8');
  assert.doesNotMatch(schedSrc, /innerHTML|insertAdjacentHTML|type: 'password'|\.password/);
});

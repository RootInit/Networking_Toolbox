import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// terminal-state.js, the in-browser terminal's pure half: tabs and split panes, the read-only command
// palette, the multi-line paste check, configuration-mode detection, the reconnect rule, the
// output-only recording and the settings sanitizer. terminal.js (the DOM and the WebSocket) uses these.

const require = createRequire(import.meta.url);
const T = require('../terminal-state.js');
const webSrc = join(dirname(fileURLToPath(import.meta.url)), '..');

test('tabs: each open adds a tab with one pane and makes it active; ids never repeat', () => {
  const s = T.createState();
  const a = T.addTab(s, { ip: '10.20.0.11', name: 'sw1' });
  const b = T.addTab(s, { ip: '10.20.0.12', name: '' });
  assert.equal(s.tabs.length, 2);
  assert.equal(s.activeTabId, b.tab.id);
  assert.notEqual(a.pane.id, b.pane.id);
  assert.equal(a.tab.activePaneId, a.pane.id);
  assert.equal(T.tabLabel(a.tab), 'sw1');
  assert.equal(T.tabLabel(b.tab), '10.20.0.12');
});

test('panes: split side by side or stacked, to the same switch, at most four; focus follows the new pane', () => {
  const s = T.createState();
  const { tab, pane } = T.addTab(s, { ip: '10.20.0.11', name: 'sw1' });
  const p2 = T.splitPane(s, tab.id, 'h');
  assert.equal(tab.orientation, 'h');
  assert.equal(p2.ip, '10.20.0.11');
  assert.equal(p2.name, 'sw1');
  assert.equal(tab.activePaneId, p2.id);
  const p3 = T.splitPane(s, tab.id, 'v');
  assert.equal(tab.orientation, 'v');
  assert.ok(T.splitPane(s, tab.id, 'v'));
  assert.equal(T.splitPane(s, tab.id, 'h'), null, 'a fifth pane is refused');
  assert.equal(tab.panes.length, T.MAX_PANES);
  assert.equal(T.tabLabel(tab), 'sw1 (4)');
  // The new pane goes right after the focused one.
  T.focusPane(s, pane.id);
  T.closePane(s, p3.id);
  const p5 = T.splitPane(s, tab.id, 'h');
  assert.equal(tab.panes[1].id, p5.id);
});

test('panes: closing the focused pane moves focus; the last pane takes its tab; closing a tab activates a neighbour', () => {
  const s = T.createState();
  const one = T.addTab(s, { ip: '10.0.0.1' });
  const two = T.addTab(s, { ip: '10.0.0.2' });
  const p2 = T.splitPane(s, two.tab.id, 'h');
  let r = T.closePane(s, p2.id);
  assert.deepEqual(r, { paneIds: [p2.id], tabClosed: false });
  assert.equal(two.tab.activePaneId, two.pane.id);
  r = T.closePane(s, two.pane.id);
  assert.equal(r.tabClosed, true);
  assert.equal(s.tabs.length, 1);
  assert.equal(s.activeTabId, one.tab.id);
  r = T.closeTab(s, one.tab.id);
  assert.deepEqual(r.paneIds, [one.pane.id]);
  assert.equal(s.activeTabId, null);
  assert.deepEqual(T.closeTab(s, 'nope'), { paneIds: [], tabClosed: false });
});

test('activity: output in a background tab marks it once; showing the tab clears it; the visible tab is never marked', () => {
  const s = T.createState();
  const a = T.addTab(s, { ip: '10.0.0.1' });
  const b = T.addTab(s, { ip: '10.0.0.2' });
  assert.equal(T.markActivity(s, b.pane.id), false, 'visible tab');
  assert.equal(T.markActivity(s, a.pane.id), true);
  assert.equal(T.markActivity(s, a.pane.id), false, 'already marked: no re-render needed');
  assert.equal(a.tab.activity, true);
  T.activateTab(s, a.tab.id);
  assert.equal(a.tab.activity, false);
});

test('configuration mode: detected from the Junos prompt (# with [edit]), operational is >, the shell is %', () => {
  assert.equal(T.detectMode(['', 'user@sw1> ']), 'operational');
  assert.equal(T.detectMode(['user@sw1> configure', 'Entering configuration mode', '', '[edit]', 'user@sw1# ']), 'config');
  assert.equal(T.detectMode(['[edit interfaces ge-0/0/1]', 'jdoe@uw-uwt-dist01# set description x']), 'config', 'typed text after the prompt');
  assert.equal(T.detectMode(['[edit]', 'user@sw1# exit', 'Exiting configuration mode', '', 'user@sw1> ']), 'operational');
  assert.equal(T.detectMode(['root@sw1:RE:0% ']), 'shell');
  assert.equal(T.detectMode(['%']), 'shell');
  assert.equal(T.detectMode(['[edit]', 'commit check in progress']), 'config', '[edit] just above output still counts');
  assert.equal(T.detectMode(['some output', 'more output']), null);
  assert.equal(T.detectMode([]), null);
  assert.equal(T.detectMode(['   ', '']), null);
  assert.equal(T.detectMode(['interface #1 > threshold']), null, 'not a prompt');
});

test('palette: read-only show commands; filtering matches every word; the pick is typed without Enter', () => {
  assert.ok(T.PALETTE.length >= 10);
  for (const p of T.PALETTE) {
    assert.match(p.cmd, /^show /, `${p.cmd} is a show command`);
    assert.doesNotMatch(p.cmd, /^show\s+\S*\s*;|\b(request|clear|restart|delete|configure)\b/);
    for (const pipe of p.cmd.split('|').slice(1)) assert.match(pipe.trim(), /^(last|match|display set)\b/, `${p.cmd}: only read-only pipes`);
  }
  const cmds = T.PALETTE.map(p => p.cmd);
  for (const want of ['show interfaces terse', 'show lldp neighbors', 'show log messages | last 50']) assert.ok(cmds.includes(want), want);
  assert.deepEqual(T.paletteFilter('lldp').map(p => p.cmd), ['show lldp neighbors']);
  assert.ok(T.paletteFilter('log last').some(p => p.cmd === 'show log messages | last 50'));
  assert.equal(T.paletteFilter('').length, T.PALETTE.length);
  assert.equal(T.paletteFilter('zzzz').length, 0);
  const text = T.paletteInsertText('show interfaces terse');
  assert.equal(text, '\u0015show interfaces terse', 'Ctrl+U clears the half-typed line first');
  assert.doesNotMatch(text, /[\r\n]/);
  assert.doesNotMatch(T.paletteInsertText('show a\r\nshow b'), /[\r\n]/);
});

test('paste: one line goes straight through; any line break asks first; CRLF/LF become CR (Enter)', () => {
  assert.deepEqual(T.pasteCheck('show version'), { text: 'show version', confirm: false, lines: 1, breaks: 0 });
  const two = T.pasteCheck('show version\r\nshow chassis hardware\n');
  assert.equal(two.confirm, true);
  assert.equal(two.lines, 2);
  assert.equal(two.text, 'show version\rshow chassis hardware\r');
  assert.equal(T.pasteCheck('show version\n').confirm, true, 'a trailing newline presses Enter');
  assert.equal(T.pasteCheck('').confirm, false);
  assert.equal(T.preparePaste(null), '');
});

test('reconnect: one click for closed or failed panes, never for live ones or a changed host key', () => {
  for (const s of ['closed', 'error']) assert.equal(T.canReconnect({ status: s }), true, s);
  for (const s of ['new', 'connecting', 'authenticating', 'connected', 'hostkey-changed']) assert.equal(T.canReconnect({ status: s }), false, s);
  assert.equal(T.canReconnect(null), false);
  assert.equal(T.statusText('hostkey-changed'), 'Host key changed - blocked');
  assert.equal(T.reasonText('idle-timeout'), 'Closed after the idle timeout.');
  assert.equal(T.reasonText('auth-failed', 'Server says no'), 'Server says no');
  assert.equal(T.reasonText('weird'), 'Closed (weird).');
});

test('recording: asciicast v2 of output only, with resizes, capped in size', () => {
  const rec = T.createRecording(100, 30, 1_000_000, 'sw1 10.20.0.11');
  T.recordOutput(rec, 1_000_500, 'user@sw1> ');
  T.recordResize(rec, 1_001_000, 120, 40);
  T.recordOutput(rec, 1_002_250, 'show version\r\n');
  T.recordOutput(rec, 1_002_300, '');
  const lines = T.toAsciicast(rec).trimEnd().split('\n').map(l => JSON.parse(l));
  assert.deepEqual(lines[0], { version: 2, width: 100, height: 30, timestamp: 1000, env: { TERM: 'xterm-256color' }, title: 'sw1 10.20.0.11' });
  assert.deepEqual(lines.slice(1), [[0.5, 'o', 'user@sw1> '], [1, 'r', '120x40'], [2.25, 'o', 'show version\r\n']]);
  assert.ok(lines.slice(1).every(e => e[1] !== 'i'), 'never input events');
  const big = T.createRecording(80, 24, 0);
  T.recordOutput(big, 1, 'x'.repeat(T.RECORDING_MAX_BYTES - 5));
  T.recordOutput(big, 2, 'y'.repeat(10));
  assert.equal(big.truncated, true);
  assert.equal(big.events.length, 1);
});

test('transcript and file names: trailing blanks trimmed, CRLF; names safe for any file system', () => {
  assert.equal(T.transcriptText(['user@sw1> show version   ', 'Junos: 23.4', '', '  ', '']), 'user@sw1> show version\r\nJunos: 23.4\r\n');
  const stem = T.fileStem({ ip: '10.20.0.11', name: 'uw "dist"/01' }, new Date(2026, 11, 16, 9, 5).getTime());
  assert.equal(stem, 'uw-dist-01_10.20.0.11_2026-12-16_0905');
  assert.equal(T.formatDuration(5), '0:05');
  assert.equal(T.formatDuration(3725), '1:02:05');
});

test('settings: defaults, ranges clamp, unknown fonts and cursors fall back; the font stack ends in monospace', () => {
  assert.deepEqual(T.sanitizeSettings(null), T.DEFAULT_SETTINGS);
  const s = T.sanitizeSettings({ fontSize: 99, fontFamily: 'Comic Sans', cursorStyle: 'bar', scrollback: 5, copyOnSelect: false, screenReader: 'yes', record: true });
  assert.equal(s.fontSize, 32);
  assert.equal(s.fontFamily, T.DEFAULT_SETTINGS.fontFamily);
  assert.equal(s.cursorStyle, 'bar');
  assert.equal(s.scrollback, 1000);
  assert.equal(s.copyOnSelect, false);
  assert.equal(s.screenReader, false);
  assert.equal(s.record, true);
  assert.equal(T.sanitizeSettings({ fontSize: 12.5 }).fontSize, T.DEFAULT_SETTINGS.fontSize);
  assert.match(T.fontStack('Consolas'), /^"Consolas", .*monospace$/);
  assert.equal(T.fontStack('monospace').split(',').pop().trim(), 'monospace');
});

test('page wiring: the drawer button, the lazy xterm bundle, and textContent-only DOM text in terminal.js', () => {
  const html = readFileSync(join(webSrc, 'index.html'), 'utf8');
  assert.match(html, /id="terminalBtn" onclick="window\.openDeviceTerminal\(\)"/);
  assert.match(html, /<script type="text\/x-psnm-lazy" id="psnm-xterm-bundle" data-bundle="terminal-vendor\.mjs"><\/script>/);
  assert.ok(html.indexOf('terminal-state.js') < html.indexOf('terminal.js"'), 'the model loads first');
  const js = readFileSync(join(webSrc, 'terminal.js'), 'utf8');
  assert.doesNotMatch(js, /\.innerHTML\s*=|insertAdjacentHTML|outerHTML\s*=/, 'no HTML strings');
  assert.doesNotMatch(js, /localStorage\.setItem\([^)]*pass/i, 'the password is never stored');
  assert.doesNotMatch(js, /sessionStorage\.setItem\([^)]*pass/i);
  const pkg = JSON.parse(readFileSync(join(webSrc, 'package.json'), 'utf8'));
  for (const [name, ver] of Object.entries(pkg.devDependencies).filter(([n]) => n.startsWith('@xterm/'))) {
    assert.match(ver, /^\d+\.\d+\.\d+$/, `${name} is pinned exactly`);
  }
});

test('build: the built page carries xterm.js as an inert, escaped lazy bundle', () => {
  const built = readFileSync(join(webSrc, '..', 'lib', 'Network_Visualizer.html'), 'utf8');
  const m = built.match(/<script type="text\/x-psnm-lazy" id="psnm-xterm-bundle">([\s\S]*?)<\/script>/);
  assert.ok(m, 'the lazy bundle element is there');
  assert.ok(m[1].length > 100000, 'and holds the bundle');
  assert.match(m[1], /PsnmXterm/);
  assert.doesNotMatch(m[1], /<!--|<script/i);
});

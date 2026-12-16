// Browser end-to-end test of the in-browser terminal, through the real mapper web server and a real
// sshd (start-sshd.sh) running fake-junos.sh. Test-only; needs Playwright and Chromium:
//   node ui-e2e.mjs --base http://localhost:18787 --web-password <pw> --device 127.0.0.5 \
//        --user psnmtest --password <switch pw> --shots <dir> [--rotate "<command that rotates the host key>"]
// Exits non-zero on the first failed check. Screenshots (device scale factor 2) go to --shots.
import { createRequire } from 'node:module';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { execSync } from 'node:child_process';

const require = createRequire(import.meta.url);
const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, all) => (a.startsWith('--') ? acc.concat([[a.slice(2), all[i + 1]]]) : acc), []));
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const base = args.base;
const ip = args.device || '127.0.0.5';
const shots = args.shots;
mkdirSync(shots, { recursive: true });

let failures = 0;
function check(name, ok, detail) {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${ok || !detail ? '' : ' -- ' + detail}`);
  if (!ok) failures++;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH || undefined, args: ['--use-gl=swiftshader', '--enable-unsafe-swiftshader'] });
const context = await browser.newContext({ viewport: { width: 1500, height: 900 }, deviceScaleFactor: 2 });
await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: base });
const page = await context.newPage();
const consoleErrors = [];
page.on('pageerror', (e) => consoleErrors.push(String(e)));

async function shot(name) { await page.screenshot({ path: join(shots, name + '.png') }); console.log('  screenshot ' + join(shots, name + '.png')); }
async function screen() { return page.evaluate(() => window.PsnmTerminal.screenText(400)); }
async function waitScreen(re, ms = 10000) {
  const end = Date.now() + ms;
  let t = '';
  while (Date.now() < end) { t = await screen(); if (re.test(t)) return t; await sleep(150); }
  return null;
}
async function statusText() { return page.locator('#terminal-dock .term-status').innerText(); }
async function typeKeys(text) { await page.keyboard.type(text, { delay: 5 }); }
async function signIn() {
  const login = page.locator('.term-login').last();
  await login.waitFor({ timeout: 10000 });
  await login.locator('input[name="username"]').fill(args.user);
  await login.locator('input[name="password"]').fill(args.password);
  await login.locator('button[type="submit"]').click();
}

// ---- sign in to the viewer and open the switch's drawer
const r = await page.request.post(base + '/api/login', { data: { password: args['web-password'] }, headers: { Origin: base } });
check('viewer login', r.ok(), String(r.status()));
await page.goto(base + '/');
await page.waitForFunction(() => window.PsnmTerminal && typeof window.openRightDrawer === 'function', null, { timeout: 30000 });
await page.waitForFunction(() => typeof loadedSnapshots !== 'undefined' && loadedSnapshots.length > 0, null, { timeout: 60000 }).catch(() => {});
const btn = page.locator('#terminalBtn');
for (let i = 0; i < 40 && !(await btn.isVisible()); i++) {
  await page.evaluate((ip) => { try { window.openRightDrawer(ip); } catch (e) { /* data still loading */ } }, ip);
  await sleep(500);
}
check('the drawer has an "Open terminal" button', await btn.isVisible());
await btn.click();

// ---- first connection: the notice and the login prompt, then TOFU and the prompt
await page.locator('.term-login').waitFor({ timeout: 15000 });
const notice = await page.locator('.term-notice').innerText();
check('the connect notice says own account, audited, changes possible', /own switch account/i.test(notice) && /audited/i.test(notice) && /change/i.test(notice), notice);
await shot('01-login-notice');
await signIn();
let t = await waitScreen(/psnmtest@sw1> $/m, 20000);
check('connected: the Junos-like prompt arrives', !!t, await screen());
check('lazy xterm bundle evaluated', await page.evaluate(() => !!window.PsnmXterm));
console.log('  renderer: ' + await page.evaluate(() => window.PsnmTerminal.renderer()));
check('first connection stored the host key (TOFU notice)', /Host key stored on first connection: ssh-ed25519 SHA256:/.test(t || ''));
await sleep(1200);
const st1 = await statusText();
check('status bar: name, IP, Connected, latency, timer', /sw1/.test(st1) && st1.includes(ip) && /Connected/.test(st1) && /\d+ ms/.test(st1) && /\d+:\d\d/.test(st1), st1);

// ---- PTY size follows the pane, and a resize reaches the switch
await typeKeys('stty size\n');
t = await waitScreen(/^\d+ \d+\s*$/m);
const m1 = (t || '').match(/^(\d+) (\d+)\s*$/m);
check('stty size reports the PTY size the pane fits', !!m1 && +m1[1] > 5 && +m1[2] > 40, t);
await page.evaluate(() => { document.getElementById('terminal-dock').style.height = '700px'; window.dispatchEvent(new Event('resize')); });
await sleep(800);
await typeKeys('stty size\n');
const t2 = await waitScreen(new RegExp('stty size[\\s\\S]*stty size\\s*\\n(\\d+) (\\d+)'));
const m2 = (t2 || '').match(/stty size[\s\S]*stty size\s*\n(\d+) (\d+)/);
check('resizing the dock changes stty size (rows grow)', !!m2 && m1 && +m2[1] > +m1[1], (m1 || []).join(' ') + ' -> ' + (m2 || []).join(' '));
await page.evaluate(() => { document.getElementById('terminal-dock').style.height = '520px'; });
await sleep(400);

// ---- typing, output, search highlighting
await typeKeys('show interfaces terse\n');
check('typed command runs and its output arrives', !!(await waitScreen(/ge-0\/0\/47\s+up\s+up/)));
await page.keyboard.press('Control+Shift+F');
await page.locator('.term-search input[type="search"]').fill('ge-0/0/1');
await page.keyboard.press('Enter');
await sleep(400);
const count = await page.locator('.term-search-count').innerText();
check('Ctrl+Shift+F search finds and counts the matches', /of \d+|\d+/.test(count) && !/No matches/.test(count), count);
await shot('03-search');
await page.keyboard.press('Escape');

// ---- palette: typed, not sent
await page.locator('.xterm-helper-textarea').first().focus();
await page.keyboard.press('Control+Shift+P');
await page.locator('.term-palette input').fill('lldp');
await sleep(150);
await shot('04-palette');
await page.keyboard.press('Enter');
await sleep(600);
t = await screen();
check('palette pick is typed at the prompt and not run', /psnmtest@sw1> show lldp neighbors\s*$/.test(t) && !/Chassis Id/.test(t), t.slice(-200));
await page.keyboard.press('Control+U');
await sleep(200);

// ---- multi-line paste asks first
await page.evaluate(() => {
  const ta = document.querySelector('.xterm-helper-textarea');
  const dt = new DataTransfer();
  dt.setData('text/plain', 'show version\nshow lldp neighbors\n');
  ta.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
});
await page.locator('.term-paste-preview').waitFor({ timeout: 3000 });
check('a multi-line paste shows the confirmation with the text', /show lldp neighbors/.test(await page.locator('.term-paste-preview').innerText()));
await shot('05-paste-confirm');
await page.getByRole('button', { name: 'Paste and run' }).click();
check('confirmed paste runs both lines', !!(await waitScreen(/Junos: 23\.4R2\.13[\s\S]*Chassis Id/)));

// ---- configuration mode
await typeKeys('configure\n');
await page.waitForFunction(() => document.querySelector('#terminal-dock').classList.contains('config'), null, { timeout: 5000 }).catch(() => {});
const st2 = await statusText();
check('configure: the status bar turns amber and says Configuration mode', /Configuration mode/.test(st2) && await page.locator('#terminal-dock.config').count() === 1, st2);
await shot('06-configuration-mode');
await typeKeys('exit\n');
await page.waitForFunction(() => !document.querySelector('#terminal-dock').classList.contains('config'), null, { timeout: 5000 }).catch(() => {});
check('exit: back to operational', !(await page.locator('#terminal-dock.config').count()));

// ---- a second tab, activity indicator
await page.evaluate((ip) => window.PsnmTerminal.open(ip, 'sw1'), ip);
t = await waitScreen(/psnmtest@sw1> $/m, 20000);
check('a second tab connects without asking again (login kept in this tab only)', !!t && (await page.locator('.term-login').count()) === 0);
await page.locator('.term-tab').first().click();
await page.locator('.xterm-helper-textarea').first().focus();
await typeKeys('delay 2\n');
await page.locator('.term-tab').nth(1).click();
await page.waitForFunction(() => document.querySelectorAll('.term-tab.activity').length === 1, null, { timeout: 6000 }).catch(() => {});
check('output in the background tab lights its activity dot', (await page.locator('.term-tab.activity').count()) === 1);
await shot('02-tabs-activity');

// ---- split panes
await page.getByRole('button', { name: 'Split side by side' }).click();
await page.locator('.term-login').waitFor({ state: 'detached', timeout: 2000 }).catch(() => {});
await sleep(2500);
await page.getByRole('button', { name: 'Split stacked' }).click();
const panes = await page.locator('.term-tab-panel.active .term-pane').count();
check('split: the tab holds three panes', panes === 3, String(panes));
let prompts = 0;
for (let i = 0; i < 60 && prompts < 4; i++) {
  await sleep(250);
  prompts = await page.evaluate(() => window.PsnmTerminal.paneIds().filter((id) => /psnmtest@sw1> $/m.test(window.PsnmTerminal.screenText(50, id))).length);
}
check('split: every pane (two tabs, four sessions) reaches the prompt on its own session', prompts === 4, String(prompts));
await page.locator('.xterm-helper-textarea').last().focus();
await typeKeys('show version\n');
await sleep(800);
await shot('07-split-panes');

// ---- recording and transcript downloads
const [dl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Transcript' }).click()]);
check('transcript downloads as .txt', /\.txt$/.test(dl.suggestedFilename()), dl.suggestedFilename());

// ---- close one tab; then rotate the host key and reconnect: blocked with a warning
await page.evaluate(() => window.PsnmTerminal.closeAll());
check('closing everything removes the dock', (await page.locator('#terminal-dock').count()) === 0);
if (args.rotate) {
  execSync(args.rotate, { stdio: 'ignore' });
  await page.evaluate((ip) => window.PsnmTerminal.open(ip, 'sw1'), ip);
  await page.locator('.term-dialog.danger').waitFor({ timeout: 20000 });
  const warn = await page.locator('.term-dialog.danger').innerText();
  check('a changed host key blocks with both fingerprints', /has changed/.test(warn) && (warn.match(/SHA256:/g) || []).length >= 2, warn);
  const accept = page.getByRole('button', { name: 'Accept new key and connect' });
  check('accept stays disabled until the check box is ticked', await accept.isDisabled());
  await shot('08-hostkey-changed');
  await page.locator('.term-dialog.danger input[type="checkbox"]').check();
  await accept.click();
  t = await waitScreen(/Host key replaced as you accepted[\s\S]*psnmtest@sw1> $/m, 20000);
  check('accepting the presented key replaces it and connects', !!t, await screen());
  await typeKeys('exit\n');
  await page.getByRole('button', { name: 'Reconnect' }).waitFor({ timeout: 8000 });
  check('the switch closing the session offers one-click reconnect', true);
  await shot('09-closed-reconnect');
}
check('no page errors', consoleErrors.length === 0, consoleErrors.join(' | '));
await browser.close();
console.log(failures ? `${failures} check(s) failed` : 'all checks passed');
process.exit(failures ? 1 : 0);

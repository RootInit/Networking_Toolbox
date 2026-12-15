import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

// The viewer is dark mode only: no toggle, no light theme.
const src = fs.readFileSync(new URL('../persistence.js', import.meta.url), 'utf8');

test('dark mode only: the page stamps data-theme="dark" unconditionally and offers no toggle', () => {
  const html = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.match(html, /document\.documentElement\.setAttribute\('data-theme', 'dark'\)/);
  assert.doesNotMatch(html, /setting-darkMode/);
  assert.doesNotMatch(html, /prefers-color-scheme/);
  assert.doesNotMatch(src, /setting-darkMode|initDarkModeToggle|applyDarkMode/);
});

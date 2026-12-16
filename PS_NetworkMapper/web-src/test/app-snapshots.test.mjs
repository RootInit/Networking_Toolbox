// app.js: how many snapshots a page left open keeps as scheduled crawls and quick checks keep arriving.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const src = fs.readFileSync(new URL('../app.js', import.meta.url), 'utf8');

function load() {
    const block = src.match(/var MAX_LOADED_CRAWLS = \d+;\nwindow\.capLoadedCrawls = function[\s\S]*?\n\};/);
    assert.ok(block, 'app.js no longer defines capLoadedCrawls');
    const window = {
        parseTimestampMs: (ts) => { const ms = Date.parse(ts); return isNaN(ms) ? null : ms; },
        isQuickCheckInfo: (info) => !!(info && info.Mode === 'quick'),
    };
    return new Function('window', block[0] + '\nreturn { cap: window.capLoadedCrawls, MAX_LOADED_CRAWLS };')(window);
}

const at = (minute, quick) => ({
    sourceFile: 'm' + minute, scanTimestamp: new Date(Date.UTC(2026, 11, 1, 0, minute)).toISOString(),
    crawlInfo: quick ? { Mode: 'quick' } : null,
});

// The autoload offers the server's 20 newest; every crawl after that used to stay in memory for good.
test('the page keeps as many crawls as the autoload offers, dropping the oldest', () => {
    const { cap, MAX_LOADED_CRAWLS } = load();
    assert.equal(MAX_LOADED_CRAWLS, 20);
    const crawls = Array.from({ length: 25 }, (_, i) => at(i));
    const kept = cap(crawls.slice().reverse(), MAX_LOADED_CRAWLS);
    assert.equal(kept.length, 20);
    assert.deepEqual(kept.map(s => s.sourceFile), crawls.slice(5).reverse().map(s => s.sourceFile), 'order is kept');
});

test('quick checks and undated files are not counted as crawls; an undated crawl goes first', () => {
    const { cap } = load();
    const undated = { sourceFile: 'undated', scanTimestamp: null, crawlInfo: null };
    const list = [undated, at(1), at(2, true), at(3), at(4, true)];
    assert.deepEqual(cap(list, 2).map(s => s.sourceFile), ['m1', 'm2', 'm3', 'm4']);
    assert.equal(cap(list, 3), list, 'under the limit the list is returned as it was');
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

// label-declutter.js places both views' device labels: everything labelled where there is room, and
// where there is not, the least important labels lose their IP line, then shorten, then hide.
const require = createRequire(import.meta.url);
const LD = require('../label-declutter.js');

const measure = (text) => String(text).length * 7;
const variants = (name, ip) => [
  [{ text: name, kind: 'name' }, { text: ip, kind: 'sub' }],
  [{ text: name, kind: 'name' }],
  [{ text: name.slice(0, 3) + '…', kind: 'name' }],
];
const item = (id, x, y, priority, extra) => Object.assign({ id, x, y, iw: 40, ih: 24, variants: variants(id, '10.0.0.' + id.length), priority: priority || 0, name: id }, extra);
const absBox = (it, p) => ({ x: it.x + p.x, y: it.y + p.y, w: p.w, h: p.h });

// A seeded PRNG so the randomised tests are repeatable.
function rng(seed) { let s = seed >>> 0; return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; }; }
function crowd(n, seed, w, h) {
  const r = rng(seed);
  return Array.from({ length: n }, (_, i) => item('dev-' + String(i).padStart(3, '0') + '-sw', r() * w, r() * h, Math.floor(r() * 1000)));
}

test('labelPriority: focus, then severity, then role and degree, then stack size', () => {
  const p = LD.labelPriority;
  const access = { role: 2, degree: 1, maxDegree: 40 };
  assert.ok(p({ ...access, selected: true }) > p({ health: 'error', role: 0, degree: 40, maxDegree: 40, stack: 10 }), 'selection beats everything');
  for (const k of ['hovered', 'searchHit', 'onPath']) assert.ok(p({ ...access, [k]: true }) > p({ health: 'error', role: 0, degree: 40, maxDegree: 40 }), k);
  const sev = ['error', 'failed', 'partial', 'warn', 'ok'].map(h => p({ ...access, health: h }));
  assert.deepEqual([...sev].sort((a, b) => b - a), sev, 'error > failed > partial > warn > ok');
  assert.equal(p({ health: 'unreachable' }), p({ health: 'failed' }));
  assert.ok(p({ ...access, health: 'warn' }) > p({ role: 0, degree: 40, maxDegree: 40, stack: 10 }), 'any problem beats a healthy core');
  assert.ok(p({ role: 0, degree: 2, maxDegree: 40 }) > p({ role: 1, degree: 2, maxDegree: 40 }));
  assert.ok(p({ role: 1, degree: 2, maxDegree: 40 }) > p({ role: 2, degree: 2, maxDegree: 40 }));
  assert.ok(p({ role: 2, degree: 30, maxDegree: 40 }) > p({ role: 2, degree: 2, maxDegree: 40 }), 'degree blends in');
  assert.ok(p({ role: 0, degree: 1, maxDegree: 40 }) > p({ role: 2, degree: 40, maxDegree: 40 }), 'role weighs more than degree');
  assert.ok(p({ ...access, stack: 4 }) > p({ ...access, stack: 1 }), 'stack size breaks the remaining ties');
  assert.ok(LD.HYSTERESIS_BONUS < p({ health: 'warn' }) - p({}), 'hysteresis never lifts a label over a more severe one');
});

test('the most important label wins a contested spot; ties go by name', () => {
  const items = [item('low', 100, 100, 10), item('high', 104, 100, 500)];
  const res = LD.declutter(items, { measure, width: 1000, height: 1000 });
  assert.deepEqual(res.order, ['high', 'low']);
  assert.equal(res.placed.get('high').variant, 0);
  const tie = LD.declutter([item('bbb', 0, 0), item('aaa', 0, 0)], { measure });
  assert.deepEqual(tie.order, ['aaa', 'bbb']);
});

test('placed labels never overlap each other, any icon, or an obstacle', () => {
  for (const seed of [1, 2, 3, 4, 5]) {
    const items = crowd(250, seed, 1200, 800);
    const obstacles = [{ x: 0, y: 0, w: 200, h: 120 }];
    const res = LD.declutter(items, { measure, width: 1200, height: 800, obstacles });
    const boxes = [];
    for (const it of items) {
      const p = res.placed.get(it.id);
      if (!p) continue;
      const b = absBox(it, p);
      assert.ok(b.x >= 0 && b.y >= 0 && b.x + b.w <= 1200 && b.y + b.h <= 800, 'inside the viewport');
      assert.ok(!LD.overlaps(b, obstacles[0]), 'clear of the floating panel');
      for (const o of items) {
        if (o.id === it.id) continue;
        assert.ok(!LD.overlaps(b, { x: o.x - o.iw / 2, y: o.y - o.ih / 2, w: o.iw, h: o.ih }), `${it.id} label clear of ${o.id} icon`);
      }
      boxes.push(b);
    }
    for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) assert.ok(!LD.overlaps(boxes[i], boxes[j]), `seed ${seed}: ${i} vs ${j}`);
    assert.ok(res.placed.size > 20 && res.hidden.length > 0, 'a crowd shows many and hides some');
  }
});

test('under pressure the IP line goes first, then the name is shortened, then the label hides', () => {
  // A label below the icon, with walls of icons around: only a slot of a given height is free.
  const solo = (slotH) => {
    const it = item('switch-name-01', 200, 100, 0);
    // Block right, left and above with icons; leave a slot of slotH below.
    const walls = [item('wl', 120, 100, -1, { variants: [] }), item('wr', 280, 100, -1, { variants: [] }), item('wa', 200, 70, -1, { variants: [] }),
      item('wb', 200, 100 + 12 + 3 + slotH + 12, -1, { variants: [], iw: 400 })];
    return LD.declutter([it, ...walls], { measure, width: 600, height: 600 }).placed.get('switch-name-01');
  };
  assert.equal(solo(60).variant, 0, 'room for name and IP');
  assert.equal(solo(20).variant, 1, 'room for one line: the IP is dropped, the name kept');
  // A narrow gap that only a short name fits through.
  const narrow = LD.declutter([item('switch-name-01', 200, 100, 0),
    item('l', 200 - 60, 140, -1, { variants: [] }), item('r', 200 + 60, 140, -1, { variants: [] }),
    item('wa', 200, 70, -1, { variants: [] }), item('wl', 120, 100, -1, { variants: [] }), item('wr', 280, 100, -1, { variants: [] })],
  { measure, width: 600, height: 600 }).placed.get('switch-name-01');
  assert.equal(narrow.variant, 2, 'too narrow for the full name: the short form');
  const boxed = LD.declutter([item('switch-name-01', 200, 100, 0), item('cover', 200, 100, -1, { variants: [], iw: 400, ih: 300 })],
    { measure, width: 600, height: 600 });
  assert.deepEqual(boxed.hidden.includes('switch-name-01'), true, 'nowhere at all: hidden, the icon stays');
});

test('a label shown last time keeps its place over an equal rival (hysteresis)', () => {
  const a = item('aaa', 100, 100, 100), b = item('zzz', 104, 100, 100);
  const first = LD.declutter([a, b], { measure, width: 800, height: 800 });
  assert.ok(first.placed.has('aaa'));
  // Next pass zzz is a touch more important, but aaa was showing (and zzz was not): aaa stays first.
  const shown = new Map([['aaa', first.placed.get('aaa')]]);
  const second = LD.declutter([a, { ...b, priority: 300 }], { measure, width: 800, height: 800, prev: shown });
  assert.equal(second.order[0], 'aaa');
  assert.equal(second.placed.get('aaa').variant, first.placed.get('aaa').variant);
  // A real gap in importance still wins.
  const third = LD.declutter([a, { ...b, priority: 100 + LD.HYSTERESIS_BONUS + 1 }], { measure, width: 800, height: 800, prev: shown });
  assert.equal(third.order[0], 'zzz');
  // The previous anchor is tried first, so a label does not jump sides while panning.
  const moved = LD.declutter([item('aaa', 100, 100, 0)], { measure, width: 800, height: 800, prev: new Map([['aaa', { anchor: 'right' }]]) });
  assert.equal(moved.placed.get('aaa').anchor, 'right');
});

test('the selected, hovered, searched or path device is always labelled, in full', () => {
  const items = crowd(300, 9, 600, 400);
  const target = items[150];
  target.force = true;
  target.priority = LD.labelPriority({ selected: true });
  const res = LD.declutter(items, { measure, width: 600, height: 400 });
  assert.ok(res.placed.has(target.id));
  assert.equal(res.order[0], target.id);
  assert.equal(res.placed.get(target.id).variant, 0);
  // Even with no free space anywhere, a forced label is drawn.
  const buried = LD.declutter([item('sel', 100, 100, 0, { force: true }), item('cover', 100, 100, -1, { variants: [], iw: 600, ih: 600 })],
    { measure, width: 600, height: 600 });
  assert.equal(buried.placed.get('sel').forced, true);
});

test('modes: All labels everything, Off labels nothing, the icons stay either way', () => {
  const items = crowd(200, 3, 500, 300);
  const all = LD.declutter(items, { measure, width: 500, height: 300, mode: 'all' });
  assert.equal(all.placed.size, items.length);
  const off = LD.declutter(items, { measure, width: 500, height: 300, mode: 'off' });
  assert.equal(off.placed.size, 0);
  assert.equal(off.hidden.length, items.length);
  assert.equal(LD.declutter(items, { measure, width: 500, height: 300, mode: 'nonsense' }).placed.size,
    LD.declutter(items, { measure, width: 500, height: 300, mode: 'auto' }).placed.size, 'an unknown mode is auto');
  assert.deepEqual(LD.MODES, ['auto', 'all', 'off']);
});

test('off-screen items are skipped, not ranked', () => {
  const res = LD.declutter([item('in', 50, 50), item('out', -500, 50)], { measure, width: 300, height: 300 });
  assert.equal(res.stats.items, 2);
  assert.equal(res.stats.onScreen, 1);
  assert.deepEqual(res.order, ['in']);
});

test('the result is deterministic, whatever the input order', () => {
  const items = crowd(300, 11, 1000, 700);
  const a = LD.declutter(items, { measure, width: 1000, height: 700 });
  const shuffled = [...items].reverse().map(it => ({ ...it }));
  const b = LD.declutter(shuffled, { measure, width: 1000, height: 700 });
  assert.deepEqual(a.order, b.order);
  assert.deepEqual([...a.placed.keys()].sort(), [...b.placed.keys()].sort());
  for (const [id, p] of a.placed) assert.deepEqual({ ...b.placed.get(id) }, { ...p });
});

test('a pass grows linearly with the number of devices (uniform grid), and 350 take under 4 ms', () => {
  // Constant density: twice the devices on twice the area.
  const time = (n) => {
    const side = Math.sqrt(n) * 70;
    const items = crowd(n, 21, side, side);
    LD.declutter(items, { measure, width: side, height: side });       // warm caches and the JIT
    const runs = 5;
    const t0 = performance.now();
    for (let i = 0; i < runs; i++) LD.declutter(items, { measure, width: side, height: side });
    return (performance.now() - t0) / runs;
  };
  time(350);
  const t350 = time(350), t2800 = time(2800);
  assert.ok(t350 < 4, `350 devices took ${t350.toFixed(2)} ms`);
  // 8x the devices; quadratic would be ~64x. Allow generous noise.
  assert.ok(t2800 < t350 * 24 + 2, `2800 took ${t2800.toFixed(2)} ms vs ${t350.toFixed(2)} ms for 350`);
});

test('the grid finds overlaps across cell borders and ignores an item\'s own icon', () => {
  const g = new LD.Grid(50);
  g.add({ x: 45, y: 45, w: 10, h: 10, owner: 'a', icon: true });
  assert.equal(g.hits({ x: 52, y: 52, w: 5, h: 5 }, 'b'), true);
  assert.equal(g.hits({ x: 52, y: 52, w: 5, h: 5 }, 'a'), false, 'a label may touch its own icon box');
  assert.equal(g.hits({ x: 60, y: 60, w: 5, h: 5 }, 'b'), false);
  assert.equal(g.hits({ x: -100, y: -100, w: 300, h: 300 }, 'b'), true, 'negative coordinates too');
});

test('a stored labels checkbox migrates to a label mode', () => {
  assert.equal(LD.migrateLabelMode(true), 'auto');
  assert.equal(LD.migrateLabelMode(false), 'off');
  assert.equal(LD.migrateLabelMode('all'), 'all');
  assert.equal(LD.migrateLabelMode('junk'), 'auto');
});

test('the DOM label stylesheet and the canvas painter use the same fonts and colours', () => {
  const css = LD.css();
  for (const k of Object.keys(LD.LABEL.colors)) assert.ok(css.includes(LD.LABEL.colors[k]), k);
  assert.ok(css.includes(LD.LABEL.bg));
  const seen = [];
  const ctx = new Proxy({}, { get: (t, k) => (k in t ? t[k] : (...a) => seen.push({ fn: k, a, font: t.font, fill: t.fillStyle })), set: (t, k, v) => { t[k] = v; return true; } });
  const p = { lines: variants('sw1', '10.0.0.1')[0], x: -20, y: 14, w: 40, h: 32 };
  LD.drawLabel(ctx, 0, 0, p, 1, 1);
  const texts = seen.filter(c => c.fn === 'fillText');
  assert.deepEqual(texts.map(c => c.a[0]), ['sw1', '10.0.0.1']);
  assert.equal(texts[0].font, LD.LABEL.fonts.name);
  assert.equal(texts[1].fill, LD.LABEL.colors.sub);
});

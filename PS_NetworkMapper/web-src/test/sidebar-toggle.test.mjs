// app.js: hiding the side panel (toggle button, "[" key, remembered per browser).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const src = fs.readFileSync(new URL('../app.js', import.meta.url), 'utf8');

function load(stored) {
    const block = src.match(/function afterSidePanelToggle\(\) \{[\s\S]*?\n\}\)\(\);/);
    assert.ok(block, 'app.js no longer defines the side panel toggle');
    const classes = new Set();
    const attrs = {};
    const btn = { title: '', textContent: '', setAttribute: (k, v) => { attrs[k] = v; } };
    const store = { sidePanelCollapsed: stored };
    let keyHandler = null;
    let resized = 0;
    const document = {
        body: { classList: { contains: (c) => classes.has(c), toggle: (c, on) => { if (on) classes.add(c); else classes.delete(c); } } },
        getElementById: (id) => (id === 'side-panel-toggle' ? btn : null),
        addEventListener: (type, fn) => { if (type === 'keydown') keyHandler = fn; },
    };
    const localStorage = { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = v; } };
    const window = { resizeDiagram: () => { resized++; } };
    new Function('window', 'document', 'localStorage', 'activeCenterView', block[0])(window, document, localStorage, 'diagram');
    const key = (k, target, mods) => {
        let prevented = false;
        keyHandler(Object.assign({ key: k, target: target || { tagName: 'DIV' }, preventDefault: () => { prevented = true; } }, mods));
        return prevented;
    };
    return { window, classes, attrs, btn, store, key, resized: () => resized };
}

test('toggling hides and shows the panel, updates the button and remembers the choice', () => {
    const s = load(undefined);
    assert.equal(s.window.isSidePanelCollapsed(), false);
    s.window.toggleSidePanel();
    assert.ok(s.classes.has('side-collapsed'));
    assert.equal(s.attrs['aria-expanded'], 'false');
    assert.equal(s.attrs['aria-label'], 'Show side panel');
    assert.equal(s.btn.textContent, '›');
    assert.equal(s.store.sidePanelCollapsed, '1');
    assert.equal(s.resized(), 1, 'the diagram is resized to the new width');
    s.window.toggleSidePanel();
    assert.equal(s.window.isSidePanelCollapsed(), false);
    assert.equal(s.attrs['aria-expanded'], 'true');
    assert.equal(s.store.sidePanelCollapsed, '0');
});

test('a collapsed panel stays collapsed after reload', () => {
    assert.equal(load('1').window.isSidePanelCollapsed(), true);
    assert.equal(load('0').window.isSidePanelCollapsed(), false);
});

test('"[" toggles, but not while typing, in the terminal or with a modifier', () => {
    const s = load(undefined);
    assert.equal(s.key('['), true);
    assert.equal(s.window.isSidePanelCollapsed(), true);
    s.key('[', { tagName: 'INPUT' });
    s.key('[', { tagName: 'TEXTAREA' });
    s.key('[', { tagName: 'DIV', isContentEditable: true });
    s.key('[', { tagName: 'DIV', closest: (sel) => (sel === '.xterm' ? {} : null) });
    s.key('[', undefined, { ctrlKey: true });
    s.key(']');
    assert.equal(s.window.isSidePanelCollapsed(), true, 'none of those toggled');
});

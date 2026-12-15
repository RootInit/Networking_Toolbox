// The Layers panels' behaviour: open/closed, checkboxes, presets, Reset, counts and the note line.
// The markup is static in index.html (each row a real <label><input type="checkbox" data-layer>), so
// the legend and the switcher are one list; this file only wires it. What a layer state hides is
// topology-layers.js's job, and applying it is graph.js's (Diagram) and map.js's (Map).

(function () {
    function storage() {
        try { return window.localStorage; } catch (err) { return null; }
    }

    // opts: { root, spec, storageKey, presets: bool, onChange(state, changedIds), defaultOpen() }.
    function create(opts) {
        var TL = window.TopologyLayers;
        var root = opts.root;
        var state = TL.readState(storage(), opts.storageKey, opts.spec);
        var pill = root.querySelector('.layers-pill');
        var body = root.querySelector('.layers-body');
        var note = root.querySelector('.layers-note');
        var badge = root.querySelector('.layers-badge');
        var boxes = Array.prototype.slice.call(root.querySelectorAll('input[type="checkbox"][data-layer]'));
        var radios = Array.prototype.slice.call(root.querySelectorAll('input[type="radio"][data-setting]'));
        var presetBtns = Array.prototype.slice.call(root.querySelectorAll('[data-preset]'));

        function save() { TL.writeState(storage(), opts.storageKey, state); }

        function setOpen(open, remember) {
            root.classList.toggle('open', !!open);
            if (pill) pill.setAttribute('aria-expanded', String(!!open));
            if (body) body.setAttribute('aria-hidden', String(!open));
            if (remember) { state.open = !!open; save(); }
        }

        function syncControls() {
            boxes.forEach(function (box) {
                var id = box.dataset.layer;
                box.checked = state.layers[id] !== false;
                var row = box.closest('.layer-row');
                if (row) row.classList.toggle('off', !box.checked);
            });
            radios.forEach(function (r) { r.checked = state[r.dataset.setting] === r.value; });
            if (presetBtns.length) {
                var current = TL.matchingPreset(state.layers);
                presetBtns.forEach(function (b) { b.setAttribute('aria-pressed', String(b.dataset.preset === current)); });
            }
        }

        function changed(ids) {
            syncControls();
            save();
            if (opts.onChange) opts.onChange(state, ids);
        }

        boxes.forEach(function (box) {
            box.addEventListener('change', function () {
                state.layers[box.dataset.layer] = box.checked;
                changed([box.dataset.layer]);
            });
        });
        radios.forEach(function (r) {
            r.addEventListener('change', function () {
                if (!r.checked) return;
                state[r.dataset.setting] = r.value;
                changed([r.dataset.setting]);
            });
        });
        presetBtns.forEach(function (b) {
            b.addEventListener('click', function () {
                var preset = TL.PRESETS[b.dataset.preset];
                if (!preset) return;
                var before = Object.assign({}, state.layers);
                state.layers = preset.apply(state.layers);
                changed(Object.keys(state.layers).filter(function (k) { return before[k] !== state.layers[k]; }));
            });
        });
        var reset = root.querySelector('.layers-reset');
        if (reset) reset.addEventListener('click', function () {
            var fresh = TL.defaultState(opts.spec);
            var before = Object.assign({}, state.layers);
            state.layers = fresh.layers;
            if ('rackDetail' in fresh) state.rackDetail = fresh.rackDetail;
            state.labelMode = fresh.labelMode;
            changed(Object.keys(state.layers).filter(function (k) { return before[k] !== state.layers[k]; }).concat(['rackDetail', 'labelMode']));
        });
        if (pill) pill.addEventListener('click', function () {
            setOpen(!root.classList.contains('open'), true);
            if (root.classList.contains('open')) {
                var first = root.querySelector('.layers-body button, .layers-body input');
                if (first) first.focus({ preventScroll: true });
            }
        });
        var close = root.querySelector('.layers-close');
        if (close) close.addEventListener('click', function () { setOpen(false, true); if (pill) pill.focus({ preventScroll: true }); });
        root.addEventListener('keydown', function (ev) {
            if (ev.key === 'Escape' && root.classList.contains('open')) { setOpen(false, true); if (pill) pill.focus({ preventScroll: true }); }
        });

        setOpen(state.open === null ? (opts.defaultOpen ? opts.defaultOpen() : true) : state.open, false);
        syncControls();

        return {
            get state() { return state; },
            on: function (id) { return state.layers[id] !== false; },
            labelMode: function () { return state.labelMode || 'auto'; },
            setCounts: function (counts) {
                root.querySelectorAll('[data-count]').forEach(function (el) {
                    var n = counts ? counts[el.dataset.count] : undefined;
                    el.textContent = (typeof n === 'number') ? String(n) : '';
                    el.closest('.layer-row') && el.closest('.layer-row').classList.toggle('empty', n === 0);
                });
                if (badge) {
                    var p = TL.problemCount(counts);
                    badge.textContent = p ? String(p) : '';
                    badge.hidden = !p;
                    badge.title = p ? p + ' problem device(s) and link(s)' : '';
                }
            },
            setNote: function (text) {
                if (!note) return;
                note.textContent = text || '';
                note.hidden = !text;
            },
        };
    }

    window.LayersPanel = { create: create };
})();

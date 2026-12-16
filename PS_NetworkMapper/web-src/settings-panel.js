// The Settings page (#sidebar-tab-settings): section nav, search, unsaved-changes tracking, the single
// Save/Cancel bar, and field-level validation messages. persistence.js still owns what is read and
// written (populateSettingsInputs / saveSettingsPanel / resetSettingsPanel); this file only arranges the
// page around it and tells it apart from the blocks that act at once (data-settings-immediate: the
// Windows scheduled tasks list and the Logs list), which are never part of Save or Cancel.
//
// The pure helpers at the top (matchQuery, filterUnits, nextNavIndex, fieldForError, serializeControls,
// describeState) carry the logic and are what the node tests exercise; the DOM wiring below them only
// gathers inputs for them and paints their answers.
(function () {
    'use strict';

    var SECTION_LABELS = {
        account: 'My account', users: 'Users & sign-in', access: 'Switch login & scope', health: 'Health thresholds', compliance: 'Compliance',
        schedule: 'Scheduled crawls & quick checks', privacy: 'Logs & privacy', display: 'Diagram & map display', about: 'About',
    };

    function normalize(text) {
        return String(text === undefined || text === null ? '' : text).toLowerCase().replace(/\s+/g, ' ').trim();
    }

    // Every word of the query must appear somewhere in the text (any order, any case).
    function matchQuery(text, query) {
        var q = normalize(query);
        if (!q) return true;
        var t = normalize(text);
        return q.split(' ').every(function (word) { return t.indexOf(word) !== -1; });
    }

    // units: [{section, text, sectionText}] -> {visible: [bool per unit], sections: {name: matchCount}, total}.
    // A query that names the section itself ("compliance") shows every setting in it.
    function filterUnits(units, query) {
        var out = { visible: [], sections: {}, total: 0 };
        (units || []).forEach(function (u) {
            var hit = matchQuery(u.text, query) || (!!normalize(query) && matchQuery(u.sectionText, query));
            out.visible.push(hit);
            if (!(u.section in out.sections)) out.sections[u.section] = 0;
            if (hit) { out.sections[u.section]++; out.total++; }
        });
        return out;
    }

    // Roving focus in the section list: arrows wrap, Home/End jump; -1 for any other key.
    function nextNavIndex(current, key, count) {
        if (!(count > 0)) return -1;
        if (key === 'ArrowDown' || key === 'ArrowRight') return (current + 1) % count;
        if (key === 'ArrowUp' || key === 'ArrowLeft') return (current - 1 + count) % count;
        if (key === 'Home') return 0;
        if (key === 'End') return count - 1;
        return -1;
    }

    // The field a save refusal from schedule.js or compliance.js is about, from its wording.
    function fieldForError(message) {
        var m = String(message || '');
        var sched = /^Scheduled crawls: (.*)$/.exec(m);
        if (sched) {
            var rest = sched[1];
            if (/^Repeat every|repeat unit/i.test(rest)) return 'schedule-every';
            if (/^Quick check every|quick check's/i.test(rest)) return 'schedule-quickEveryMinutes';
            if (/^Start from switch/.test(rest)) return 'schedule-startIp';
            if (/^Time of day/.test(rest)) return 'schedule-dailyAt';
            if (/how often/i.test(rest)) return 'schedule-mode';
            if (/crawl type/i.test(rest)) return 'schedule-crawlType';
            return 'schedule-enabled';
        }
        if (/^Firmware target/i.test(m)) return 'cmp-fw-editor';
        if (/^Allowed Scopes/i.test(m)) return 'setting-allowedScopes';
        return 'cmp-baseline-editor';
    }

    // The message as shown beside its field, where the section it belongs to goes without saying.
    function fieldMessage(message) {
        var text = String(message || '');
        // "Scheduled crawls: Start from switch: ..." sits under the field already labelled "Start from switch".
        if (/^Scheduled crawls: /.test(text)) text = text.replace(/^Scheduled crawls: /, '').replace(/^[A-Z][A-Za-z ()-]*: /, '');
        return text.charAt(0).toUpperCase() + text.slice(1);
    }

    // controls: [{key, type, value, checked}] -> a stable string; equal strings mean "nothing changed".
    function serializeControls(controls) {
        return JSON.stringify((controls || []).map(function (c) {
            return [c.key, (c.type === 'checkbox' || c.type === 'radio') ? !!c.checked : String(c.value === undefined || c.value === null ? '' : c.value)];
        }));
    }

    // What the bar says: {state: 'clean'|'dirty'|'error', text}.
    function describeState(dirtySections, errors) {
        if (errors && errors.length) {
            return { state: 'error', text: 'Settings not saved. ' + errors.map(function (e) { return e.message; }).join('; ') + '.' };
        }
        if (dirtySections && dirtySections.length) {
            var names = dirtySections.map(function (s) { return SECTION_LABELS[s] || s; });
            return { state: 'dirty', text: 'Unsaved changes in ' + names.join(', ') + '. Save to keep them, or Cancel.' };
        }
        return { state: 'clean', text: 'No unsaved changes.' };
    }

    // ---------------------------------------------------------------------------------------------
    // DOM wiring
    // ---------------------------------------------------------------------------------------------

    var root = null;
    var active = 'access';
    var baseline = null;      // {section: serialized} at the last populate/save
    var errors = [];          // [{field, message}] from the last refused save, minus those since edited
    var lastState = 'clean';
    var previousTab = 'sidebar-tab-load';
    var searching = false;

    function byId(id) { return document.getElementById(id); }
    function toArray(list) { return Array.prototype.slice.call(list || []); }
    function isOpen() { return !!(root && root.classList.contains('active')); }
    function sections() { return root ? toArray(root.querySelectorAll('.settings-section')) : []; }
    // A hidden tab (Users & sign-in for someone who is not an admin) is skipped by the arrow keys.
    function navItems() { return root ? toArray(root.querySelectorAll('.settings-nav-item')).filter(function (i) { return !i.hidden; }) : []; }

    // The saved form controls of one section: not the search box, not an act-at-once block.
    function controlsOf(section) {
        return toArray(section.querySelectorAll('input, select, textarea')).filter(function (c) {
            return c.id !== 'settings-search' && !c.closest('[data-settings-immediate]');
        });
    }

    function snapshot() {
        var snap = {};
        sections().forEach(function (sec) {
            snap[sec.getAttribute('data-section')] = serializeControls(controlsOf(sec).map(function (c, i) {
                return { key: c.id || c.getAttribute('data-param') || c.className + '#' + i, type: c.type, value: c.value, checked: c.checked };
            }));
        });
        return snap;
    }

    function dirtySections() {
        if (!baseline) return [];
        var now = snapshot();
        return Object.keys(now).filter(function (k) { return now[k] !== baseline[k]; });
    }

    function isDirty() { return dirtySections().length > 0; }

    // Search units: each top-level row, plus any block marked data-search-unit (the Logs list).
    function units() {
        var list = [];
        sections().forEach(function (sec) {
            var title = sec.querySelector('.settings-section-title');
            var sectionText = (title ? title.textContent : '') + ' ' + (sec.getAttribute('data-keywords') || '');
            toArray(sec.querySelectorAll('.settings-row, [data-search-unit]')).forEach(function (el) {
                if (el.parentElement && el.parentElement.closest('.settings-row, [data-search-unit]')) return;
                list.push({ el: el, section: sec.getAttribute('data-section'), sectionText: sectionText,
                    text: el.textContent + ' ' + (el.getAttribute('data-keywords') || '') });
            });
        });
        return list;
    }

    function update() {
        if (!root) return;
        var dirty = dirtySections();
        var d = describeState(dirty, errors);
        var bar = byId('settings-actions');
        var status = byId('settings-status');
        if (bar) bar.setAttribute('data-state', d.state);
        // A clean bar keeps the last message ("Settings saved.") until something changes.
        if (status && (d.state !== 'clean' || lastState !== 'clean')) {
            status.textContent = d.text;
            status.style.color = d.state === 'error' ? 'var(--danger-text)' : (d.state === 'dirty' ? 'var(--warn-text)' : '');
        }
        lastState = d.state;
        var save = byId('settings-save-btn');
        var cancel = byId('settings-cancel-btn');
        if (save) save.disabled = d.state === 'clean';
        if (cancel) cancel.disabled = d.state === 'clean';
        var errorSections = {};
        errors.forEach(function (e) {
            var f = byId(e.field);
            var sec = f && f.closest('.settings-section');
            if (sec) errorSections[sec.getAttribute('data-section')] = true;
        });
        navItems().forEach(function (item) {
            var name = item.getAttribute('data-section');
            var dot = item.querySelector('.settings-nav-dot');
            var flag = errorSections[name] ? 'error' : (dirty.indexOf(name) !== -1 ? 'dirty' : '');
            if (!flag) { if (dot) dot.remove(); return; }
            if (!dot) { dot = document.createElement('span'); dot.className = 'settings-nav-dot'; item.appendChild(dot); }
            dot.className = 'settings-nav-dot' + (flag === 'error' ? ' settings-nav-dot-error' : '');
            dot.textContent = flag === 'error' ? 'Fix' : 'Edited';
        });
        var tab = byId('btn-sidebar-tab-settings');
        if (tab) {
            if (d.state === 'clean') { tab.removeAttribute('data-unsaved'); tab.removeAttribute('aria-label'); }
            else { tab.setAttribute('data-unsaved', '1'); tab.setAttribute('aria-label', 'Settings (unsaved changes)'); }
        }
    }

    function selectSection(name, focusTab) {
        if (!root || !SECTION_LABELS[name]) return;
        active = name;
        navItems().forEach(function (item) {
            var on = item.getAttribute('data-section') === name;
            item.setAttribute('aria-selected', on ? 'true' : 'false');
            item.tabIndex = on ? 0 : -1;
            if (on && focusTab) item.focus();
        });
        sections().forEach(function (sec) {
            sec.classList.toggle('settings-section-active', sec.getAttribute('data-section') === name);
        });
        if (searching) {
            var target = byId('settings-section-' + name);
            if (target && target.scrollIntoView) target.scrollIntoView({ block: 'start' });
        } else {
            var main = byId('settings-main');
            if (main) main.scrollTop = 0;
        }
    }

    function applySearch(query) {
        if (!root) return;
        var q = normalize(query);
        searching = !!q;
        root.classList.toggle('settings-searching', searching);
        var list = units();
        var result = filterUnits(list, q);
        list.forEach(function (u, i) { u.el.classList.toggle('settings-search-hidden', searching && !result.visible[i]); });
        toArray(root.querySelectorAll('.settings-immediate')).forEach(function (block) {
            var any = toArray(block.querySelectorAll('.settings-row, [data-search-unit]')).some(function (el) { return !el.classList.contains('settings-search-hidden'); });
            block.classList.toggle('settings-search-hidden', searching && !any);
        });
        sections().forEach(function (sec) {
            sec.classList.toggle('settings-section-match', searching && result.sections[sec.getAttribute('data-section')] > 0);
        });
        navItems().forEach(function (item) {
            item.classList.toggle('settings-nav-nomatch', searching && !(result.sections[item.getAttribute('data-section')] > 0));
        });
        var empty = byId('settings-search-empty');
        if (empty) {
            empty.hidden = !(searching && result.total === 0);
            empty.textContent = searching && result.total === 0 ? 'No settings match "' + String(query).trim() + '".' : '';
        }
        return result;
    }

    function errorElementFor(row) {
        var el = toArray(row.children).filter(function (c) { return c.classList.contains('settings-field-error'); })[0];
        if (!el) {
            el = document.createElement('p');
            el.className = 'settings-field-error';
            el.id = 'settings-error-' + (row.getAttribute('data-row-id') || Math.random().toString(36).slice(2));
            row.appendChild(el);
        }
        return el;
    }

    function topRow(el) {
        var row = el ? el.closest('.settings-row') : null;
        while (row && row.parentElement && row.parentElement.closest('.settings-row')) row = row.parentElement.closest('.settings-row');
        return row;
    }

    function paintErrors() {
        if (!root) return;
        toArray(root.querySelectorAll('.settings-field-error')).forEach(function (el) { el.textContent = ''; el.hidden = true; });
        toArray(root.querySelectorAll('.settings-row-error')).forEach(function (el) { el.classList.remove('settings-row-error'); });
        toArray(root.querySelectorAll('[aria-invalid="true"]')).forEach(function (el) { el.removeAttribute('aria-invalid'); });
        errors.forEach(function (e) {
            var field = byId(e.field);
            var row = topRow(field);
            if (!row) return;
            var msg = errorElementFor(row);
            msg.textContent = (msg.textContent ? msg.textContent + ' ' : '') + fieldMessage(e.message);
            msg.hidden = false;
            row.classList.add('settings-row-error');
            if (/^(INPUT|SELECT|TEXTAREA)$/.test(field.tagName)) {
                field.setAttribute('aria-invalid', 'true');
                var described = (field.getAttribute('aria-describedby') || '').split(' ').filter(Boolean);
                if (described.indexOf(msg.id) === -1) described.push(msg.id);
                field.setAttribute('aria-describedby', described.join(' '));
            }
        });
    }

    // errs: [{field, message}] from a refused save. Shows each beside its field and opens the first.
    function showErrors(errs) {
        errors = (errs || []).filter(function (e) { return e && e.message; });
        paintErrors();
        update();
        var first = errors.length ? byId(errors[0].field) : null;
        if (first && root) {
            var sec = first.closest('.settings-section');
            if (sec && !searching) selectSection(sec.getAttribute('data-section'));
            var row = topRow(first);
            if (row && row.scrollIntoView) row.scrollIntoView({ block: 'center' });
            var focusable = /^(INPUT|SELECT|TEXTAREA)$/.test(first.tagName) ? first : first.querySelector('[aria-invalid="true"], .cmp-invalid, input, textarea');
            if (focusable && focusable.focus) focusable.focus({ preventScroll: true });
        }
    }

    function clearErrors() { errors = []; paintErrors(); }

    // Called by persistence.js after the form is filled from the saved configuration, and after a save.
    function markClean() {
        if (!root) return;
        baseline = snapshot();
        clearErrors();
        update();
    }

    function cancel() {
        if (typeof window.populateSettingsInputs === 'function') window.populateSettingsInputs();
        markClean();
        var status = byId('settings-status');
        if (status) { status.textContent = 'Changes cancelled - the saved settings are back.'; status.style.color = ''; }
    }

    function close() {
        if (!isOpen()) return;
        var back = previousTab && previousTab !== 'sidebar-tab-settings' ? previousTab : 'sidebar-tab-load';
        if (typeof window.switchSidebarTab === 'function') window.switchSidebarTab(back);
        var tab = byId('btn-sidebar-tab-settings');
        if (tab && tab.focus) tab.focus();
    }

    // app.js's switchSidebarTab: the tab the user came from, so Close can return there.
    function onOpen(fromTab) {
        if (fromTab && fromTab !== 'sidebar-tab-settings') previousTab = fromTab;
        if (!root) return;
        selectSection(active);
        update();
        if (!isDirty() && !errors.length) {
            var status = byId('settings-status');
            if (status) { status.textContent = describeState([], []).text; status.style.color = ''; }
            lastState = 'clean';
        }
        var current = toArray(root.querySelectorAll('.settings-nav-item')).filter(function (i) { return i.getAttribute('aria-selected') === 'true'; })[0];
        if (current && current.focus) setTimeout(function () { if (isOpen()) current.focus(); }, 0);
    }

    function visibleFocusables() {
        return toArray(root.querySelectorAll('button, input, select, textarea, a[href], [tabindex]')).filter(function (el) {
            return !el.disabled && el.tabIndex >= 0 && el.offsetParent !== null;
        });
    }

    function onKeydown(ev) {
        if (!isOpen()) return;
        if ((ev.ctrlKey || ev.metaKey) && (ev.key === 's' || ev.key === 'S')) {
            ev.preventDefault();
            if (typeof window.saveSettingsPanel === 'function') window.saveSettingsPanel();
            return;
        }
        if (ev.key === 'Escape') {
            var search = byId('settings-search');
            if (ev.target === search && search.value) { search.value = ''; applySearch(''); ev.stopPropagation(); return; }
            ev.stopPropagation();
            close();
            return;
        }
        if (ev.key === 'Tab') {
            var f = visibleFocusables();
            if (!f.length) return;
            var first = f[0], last = f[f.length - 1];
            if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus(); }
            else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
        }
    }

    function onNavKeydown(ev) {
        var items = navItems();
        var idx = items.indexOf(ev.target);
        if (idx === -1) return;
        var next = nextNavIndex(idx, ev.key, items.length);
        if (next === -1) return;
        ev.preventDefault();
        selectSection(items[next].getAttribute('data-section'), true);
    }

    // Edited fields lose their error message as soon as they change; the bar is recomputed.
    function onEdit(ev) {
        var t = ev.target;
        if (!t || t.id === 'settings-search' || (t.closest && t.closest('[data-settings-immediate]'))) return;
        if (errors.length) {
            var row = topRow(t);
            var before = errors.length;
            errors = errors.filter(function (e) { return topRow(byId(e.field)) !== row; });
            if (errors.length !== before) paintErrors();
        }
        update();
    }

    function init() {
        root = byId('sidebar-tab-settings');
        if (!root || root.getAttribute('data-settings-ready') === '1') return;
        root.setAttribute('data-settings-ready', '1');
        // Out of the side panel, whose stacking context would otherwise put the map above the page.
        if (document.body && root.parentElement !== document.body) document.body.appendChild(root);
        var logsBlock = byId('logs-panel');
        if (logsBlock && logsBlock.parentElement) {
            logsBlock.parentElement.setAttribute('data-search-unit', '1');
            logsBlock.parentElement.setAttribute('data-keywords', 'logs debug log view viewer anonymize anonymized copy download share ai assistant tail follow');
        }
        // Help text is read with its control.
        toArray(root.querySelectorAll('.settings-row')).forEach(function (row, i) {
            row.setAttribute('data-row-id', String(i));
            var help = row.querySelector(':scope > .settings-label > .settings-help');
            if (!help) return;
            if (!help.id) help.id = 'settings-help-' + i;
            toArray(row.querySelectorAll(':scope > .settings-control input, :scope > .settings-control select, :scope > .settings-control textarea')).forEach(function (c) {
                if (c.closest('[data-settings-immediate]')) return;
                var described = (c.getAttribute('aria-describedby') || '').split(' ').filter(Boolean);
                if (described.indexOf(help.id) === -1) described.push(help.id);
                c.setAttribute('aria-describedby', described.join(' '));
            });
        });
        navItems().forEach(function (item) {
            item.addEventListener('click', function () { selectSection(item.getAttribute('data-section')); });
            item.addEventListener('keydown', onNavKeydown);
        });
        var search = byId('settings-search');
        if (search) {
            search.addEventListener('input', function () { applySearch(search.value); });
            search.addEventListener('keydown', function (ev) {
                if (ev.key !== 'Enter') return;
                ev.preventDefault();
                var target = toArray(root.querySelectorAll('.settings-section-match .settings-row:not(.settings-search-hidden) input, .settings-section-match .settings-row:not(.settings-search-hidden) select, .settings-section-match .settings-row:not(.settings-search-hidden) textarea'))[0];
                if (target) target.focus();
            });
        }
        var closeBtn = byId('settings-close-btn');
        if (closeBtn) closeBtn.addEventListener('click', close);
        var cancelBtn = byId('settings-cancel-btn');
        if (cancelBtn) cancelBtn.addEventListener('click', cancel);
        root.addEventListener('keydown', onKeydown);
        var main = byId('settings-main');
        if (main) {
            main.addEventListener('input', onEdit);
            main.addEventListener('change', onEdit);
            // Added or removed rows (firmware targets) change the form without an input event.
            main.addEventListener('click', function (ev) { if (ev.target && ev.target.tagName === 'BUTTON') setTimeout(function () { onEdit(ev); }, 0); });
        }
        selectSection(active);
        if (!baseline) markClean();
    }

    window.PsnmSettings = {
        SECTION_LABELS: SECTION_LABELS,
        matchQuery: matchQuery, filterUnits: filterUnits, nextNavIndex: nextNavIndex, fieldForError: fieldForError, fieldMessage: fieldMessage,
        serializeControls: serializeControls, describeState: describeState,
        init: init, markClean: markClean, isDirty: isDirty, dirtySections: dirtySections, update: update,
        showErrors: showErrors, clearErrors: clearErrors, selectSection: selectSection, applySearch: applySearch,
        onOpen: onOpen, close: close, cancel: cancel,
        activeSection: function () { return active; },
    };

    if (typeof document !== 'undefined' && document && typeof document.addEventListener === 'function') {
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
        else init();
    }
})();

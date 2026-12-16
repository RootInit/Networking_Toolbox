// The Compliance analysis tab and the two Settings editors behind it (Firmware targets, Config
// baseline). All judging happens in compliance.js; this file only paints it and reads the forms.
//
// Every device-supplied string (hostname, model, version, configuration line) goes through esc()
// before it reaches innerHTML, and configuration lines arrive here already redacted by compliance.js.

(function () {
    function esc(v) { return window.esc ? window.esc(v) : String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, function (c) { return '&#' + c.charCodeAt(0) + ';'; }); }
    function C() { return window.Compliance; }
    function JV() { return window.JunosVersion; }
    function snapshotNow() {
        return (typeof loadedSnapshots !== 'undefined' && loadedSnapshots && typeof activeSnapshotIndex !== 'undefined')
            ? loadedSnapshots[activeSnapshotIndex] || null : null;
    }
    function settingsNow() { return C().normalizeSettings(window.loadSettings ? window.loadSettings() : {}); }
    function name(row) { return row.hostname && row.hostname !== 'Unknown' ? row.hostname : row.deviceIp; }

    // goToSearchResult opens the drawer on the device, the way a Diagnostics finding does.
    function deviceLink(ip, hostname, tab) {
        var handler = 'event.preventDefault(); window.goToSearchResult(' + JSON.stringify(String(ip)) + ', '
            + (tab ? JSON.stringify(tab) : 'null') + ', activeSnapshotIndex);';
        var label = hostname && hostname !== 'Unknown'
            ? esc(hostname) + ' <span class="diag-dim">(' + esc(ip) + ')</span>' : esc(ip);
        return '<a href="#" class="diag-link" onclick="' + esc(handler) + '">' + label + '</a>';
    }

    var TIER_CLASS = { ok: 'cmp-st-ok', info: 'cmp-st-info', warn: 'cmp-st-warn', crit: 'cmp-st-crit', neutral: 'cmp-st-neutral' };
    function statusPill(status, row) {
        var meta = C().FIRMWARE_STATUS[status] || { tier: 'neutral' };
        return '<span class="cmp-pill ' + TIER_CLASS[meta.tier] + '">' + esc(C().statusLabel(status, row)) + '</span>';
    }

    // ---------------------------------------------------------------------------------------------
    // The tab
    // ---------------------------------------------------------------------------------------------

    var cache = { snapshot: null, sig: null, fw: null, bl: null };
    var fwSort = { key: 'status', desc: false };
    var openModels = new Set();
    var onlyFailing = false;

    function models() {
        var snapshot = snapshotNow();
        if (!snapshot) return null;
        var settings = settingsNow();
        var sig = JSON.stringify(settings);
        if (cache.snapshot !== snapshot || cache.sig !== sig) {
            cache = {
                snapshot: snapshot, sig: sig,
                fw: C().firmwareModel(snapshot.topology || [], settings.firmwareTargets),
                bl: C().baselineModel(snapshot.topology || [], settings.configBaseline),
            };
        }
        return cache;
    }

    window.renderCompliance = function () {
        var host = document.getElementById('compliance-content');
        if (!host || !C()) return;
        closePopover();
        var m = models();
        if (!m) {
            host.innerHTML = '<p class="diag-empty">No snapshot is loaded yet. Load one from the Load File tab, or run a crawl, and this tab checks every switch against the firmware targets and config baseline in Settings.</p>';
            return;
        }
        var fw = m.fw, bl = m.bl;
        var failingDevices = bl.rows.filter(function (r) { return r.failCount > 0; }).length;
        var card = function (value, label, tier, help) {
            return '<div class="fleet-stat-card ' + (value && tier ? tier : '') + '" title="' + esc(help) + '"><div class="stat-value">'
                + value + '</div><div class="stat-label">' + label + '</div></div>';
        };
        host.innerHTML = ''
            + '<div class="fleet-stats-grid cmp-cards">'
            + card(fw.devices.length, 'Switches checked', '', 'Switches in this scan that answered.')
            + card(fw.counts['on-target'] || 0, 'On target', '', 'Running exactly the target release set for their model.')
            + card(fw.counts['below-minimum'] || 0, 'Below minimum', 'critical', 'Running a release older than the minimum set for their model.')
            + card(fw.mixedVc, 'Stacks with mixed firmware', 'warn', 'Stacks (virtual chassis) whose members report different Junos versions.')
            + card(failingDevices, 'Failing a baseline check', 'warn', 'Switches with at least one failed config baseline check.')
            + '</div>'
            + firmwareSectionHtml(fw)
            + '<hr style="border: none; border-top: 1px solid var(--border); margin: 18px 0;">'
            + baselineSectionHtml(bl);
    };

    // ---- Firmware table ----

    var FW_COLUMNS = [
        { key: 'model', label: 'Model' }, { key: 'devices', label: 'Switches' }, { key: 'versions', label: 'Versions found' },
        { key: 'target', label: 'Target' }, { key: 'status', label: 'Status per switch' },
    ];

    function firmwareSectionHtml(fw) {
        var rows = C().sortFirmwareRows(fw.rows, fwSort.key, fwSort.desc);
        var head = FW_COLUMNS.map(function (col) {
            var active = fwSort.key === col.key;
            var aria = active ? (fwSort.desc ? 'descending' : 'ascending') : 'none';
            return '<th aria-sort="' + aria + '"><button type="button" class="cmp-sort" onclick="window.complianceSortFirmware(' + esc(JSON.stringify(col.key)) + ')">'
                + esc(col.label) + (active ? (fwSort.desc ? ' &#9660;' : ' &#9650;') : '') + '</button></th>';
        }).join('');
        var body = rows.map(function (row) {
            var open = openModels.has(row.model);
            var versions = row.versions.map(function (v) {
                return '<span class="cmp-chip" title="' + v.count + ' switch' + (v.count === 1 ? '' : 'es') + '">' + esc(v.version)
                    + ' <b>&times;' + v.count + '</b></span>';
            }).join(' ');
            var statuses = Object.keys(row.statusCounts).sort(function (a, b) {
                return C().FIRMWARE_STATUS[a].rank - C().FIRMWARE_STATUS[b].rank;
            }).map(function (s) {
                return statusPill(s, row.devices.find(function (d) { return d.status === s; })) + ' <b>' + row.statusCounts[s] + '</b>';
            }).join(' ');
            var mixed = row.mixedVc ? ' <span class="cmp-pill cmp-st-warn" title="Stacks (virtual chassis) with members on different versions">' + row.mixedVc + ' mixed stack' + (row.mixedVc === 1 ? '' : 's') + '</span>' : '';
            var main = '<tr class="cmp-fw-row">'
                + '<td><button type="button" class="cmp-expand" aria-expanded="' + open + '" onclick="window.complianceToggleModel(' + esc(JSON.stringify(row.model)) + ')">'
                + (open ? '&#9662;' : '&#9656;') + ' <code>' + esc(row.model) + '</code></button></td>'
                + '<td>' + row.deviceCount + '</td><td>' + versions + '</td>'
                + '<td>' + (row.targets.length ? row.targets.map(function (t) { return '<code>' + esc(t) + '</code>'; }).join('<br>') : '<span class="diag-dim cmp-nowrap">none set</span>') + '</td>'
                + '<td>' + statuses + mixed + '</td></tr>';
            if (!open) return main;
            return main + '<tr class="cmp-fw-detail"><td colspan="5"><table class="diag-table cmp-subtable"><thead><tr><th>Switch</th><th>Junos version</th><th>Status</th><th>Stack</th></tr></thead><tbody>'
                + row.devices.map(function (d) {
                    var vc = !d.vc.applies ? '<span class="diag-dim">standalone</span>'
                        : d.vc.mixed ? '<span class="cmp-pill cmp-st-warn">Mixed: ' + esc(d.vc.versions.join(', ')) + '</span>'
                        : d.vc.known ? d.vc.members.length + ' members, same version'
                        : '<span class="diag-dim" title="The scan records one Junos version per switch; member versions are not captured.">' + d.vc.members.length + ' members, member versions not captured</span>';
                    return '<tr><td>' + deviceLink(d.deviceIp, d.hostname) + '</td><td><code>' + esc(d.version || 'unknown') + '</code></td>'
                        + '<td>' + statusPill(d.status, d) + '</td><td>' + vc + '</td></tr>';
                }).join('') + '</tbody></table></td></tr>';
        }).join('');
        return '<div class="cmp-head"><h4 class="diag-subhead" style="margin:0;">Firmware</h4>'
            + '<button type="button" class="cmp-btn" onclick="window.exportComplianceFirmwareCsv()">Export CSV</button></div>'
            + (fw.targetCount ? '<p class="diag-note">Each switch&#39;s model is matched to the most specific firmware target in Settings. Click a model to list its switches; click a switch to open it.</p>'
                : '<div class="diag-callout cmp-callout"><span>No firmware targets are set yet, so every switch shows &quot;No target set&quot;. Add one per model (for example ex2300-* &rarr; 23.4R2-S3) in Settings &rarr; Compliance.</span>'
                    + '<button type="button" class="cmp-btn" onclick="window.complianceOpenSettings()">Set firmware targets</button></div>')
            + '<div class="cmp-scroll"><table class="diag-table cmp-table" id="compliance-firmware-table"><thead><tr>' + head + '</tr></thead><tbody>'
            + (body || '<tr><td colspan="5" class="diag-dim">No switches in this scan.</td></tr>') + '</tbody></table></div>';
    }

    window.complianceSortFirmware = function (key) {
        if (fwSort.key === key) fwSort.desc = !fwSort.desc; else { fwSort.key = key; fwSort.desc = false; }
        window.renderCompliance();
    };
    window.complianceToggleModel = function (model) {
        if (openModels.has(model)) openModels.delete(model); else openModels.add(model);
        window.renderCompliance();
    };

    // ---- Baseline matrix ----

    var CELL = {
        pass: { cls: 'cmp-pass', sym: '&#10003;' }, fail: { cls: 'cmp-fail', sym: '&#10007;' },
        na: { cls: 'cmp-na', sym: '&ndash;' }, unknown: { cls: 'cmp-unknown', sym: '?' }, noconfig: { cls: 'cmp-noconfig', sym: '&#8709;' },
    };

    function baselineSectionHtml(bl) {
        var head = '<div class="cmp-head"><h4 class="diag-subhead" style="margin:0;">Config baseline</h4>'
            + '<label class="cmp-filter"><input type="checkbox"' + (onlyFailing ? ' checked' : '') + ' onchange="window.complianceOnlyFailing(this.checked)"> Only switches with a failed check</label>'
            + '<button type="button" class="cmp-btn" onclick="window.exportComplianceBaselineCsv()">Export CSV</button></div>';
        if (!bl.checks.length) return head + '<div class="diag-callout cmp-callout"><span>Every baseline check is switched off in Settings &rarr; Compliance.</span>'
            + '<button type="button" class="cmp-btn" onclick="window.complianceOpenSettings()">Choose checks</button></div>';
        var legend = '<p class="diag-note">Each check reads the switch&#39;s captured configuration (&quot;show configuration | display set&quot;). Click a cell to see the lines behind it. '
            + Object.keys(CELL).map(function (k) {
                return '<span class="cmp-cell ' + CELL[k].cls + (k === 'fail' ? ' cmp-sev-warning' : '') + ' cmp-legend">' + CELL[k].sym + '</span> ' + esc(C().BASELINE_STATUS_LABEL[k])
                    + (k === 'fail' ? ' (amber for an Info check)' : '');
            }).join(' &nbsp; ')
            + '</p>';
        var rows = onlyFailing ? bl.rows.filter(function (r) { return r.failCount > 0; }) : bl.rows;
        var thead = '<thead><tr><th class="cmp-devcol">Switch</th>' + bl.checks.map(function (c) {
            return '<th class="cmp-checkcol" title="' + esc(c.description) + '">' + esc(c.title)
                + ' <span class="sev-pill sev-' + esc(c.severity) + '">' + esc({ error: 'Error', warning: 'Warning', info: 'Info' }[c.severity]) + '</span></th>';
        }).join('') + '</tr><tr class="cmp-counts"><th class="cmp-devcol">Counts</th>' + bl.checks.map(function (c) {
            var t = bl.totals[c.id];
            return '<th><span class="cmp-count-fail" title="Failed">' + t.fail + ' fail</span> &middot; <span title="Passed">' + t.pass + ' pass</span>'
                + (t.na ? ' &middot; <span class="diag-dim" title="Not applicable">' + t.na + ' n/a</span>' : '')
                + (t.unknown + t.noconfig ? ' &middot; <span class="diag-dim" title="Can\'t tell, or no configuration captured">' + (t.unknown + t.noconfig) + ' can&#39;t tell</span>' : '')
                + '</th>';
        }).join('') + '</tr></thead>';
        var tbody = rows.map(function (r) {
            return '<tr><td class="cmp-devcol">' + deviceLink(r.deviceIp, r.hostname) + '</td>' + bl.checks.map(function (c) {
                var res = r.results[c.id];
                var cell = CELL[res.status] || CELL.unknown;
                var label = C().BASELINE_STATUS_LABEL[res.status] + ': ' + c.title + ' on ' + name(r);
                return '<td class="cmp-cellwrap"><button type="button" class="cmp-cell ' + cell.cls + (res.status === 'fail' ? ' cmp-sev-' + esc(c.severity) : '') + '"'
                    + ' aria-label="' + esc(label) + '" title="' + esc(label) + '"'
                    + ' data-ip="' + esc(r.deviceIp) + '" data-check="' + esc(c.id) + '" onclick="window.complianceShowEvidence(this)">' + cell.sym + '</button></td>';
            }).join('') + '</tr>';
        }).join('');
        return head + legend + '<div class="cmp-scroll"><table class="diag-table cmp-matrix" id="compliance-baseline-matrix">' + thead + '<tbody>'
            + (tbody || '<tr><td colspan="' + (bl.checks.length + 1) + '" class="diag-dim">No switch fails a check.</td></tr>') + '</tbody></table></div>';
    }

    window.complianceOnlyFailing = function (value) { onlyFailing = !!value; window.renderCompliance(); };

    // ---- Evidence popover ----

    var popoverOpener = null;

    // Focus goes back to the cell that opened it, unless the click that closed it went elsewhere.
    function closePopover(restoreFocus) {
        var el = document.getElementById('cmp-popover');
        if (!el) return;
        var hadFocus = el.contains(document.activeElement);
        el.remove();
        var opener = popoverOpener;
        popoverOpener = null;
        if ((restoreFocus || hadFocus) && opener && opener.isConnected && opener.focus) opener.focus();
    }
    window.complianceClosePopover = function () { closePopover(true); };

    window.complianceOpenSettings = function () {
        if (typeof window.switchSidebarTab === 'function') window.switchSidebarTab('sidebar-tab-settings');
        if (window.PsnmSettings) window.PsnmSettings.selectSection('compliance', true);
    };

    window.complianceShowEvidence = function (button) {
        var m = models();
        if (!m || !button) return;
        var ip = button.getAttribute('data-ip');
        var checkId = button.getAttribute('data-check');
        var row = m.bl.rows.find(function (r) { return r.deviceIp === ip; });
        var check = C().CHECKS_BY_ID.get(checkId);
        if (!row || !check) return;
        var res = row.results[checkId];
        closePopover(false);
        popoverOpener = button;
        var pop = document.createElement('div');
        pop.id = 'cmp-popover';
        pop.setAttribute('role', 'dialog');
        pop.setAttribute('aria-label', check.title + ' on ' + name(row));
        var section = function (title, items, code) {
            if (!items || !items.length) return '';
            return '<div class="cmp-pop-sec"><div class="cmp-pop-label">' + esc(title) + '</div>'
                + (code ? '<pre class="cmp-pop-lines">' + items.map(esc).join('\n') + '</pre>'
                    : '<ul>' + items.map(function (x) { return '<li>' + esc(x) + '</li>'; }).join('') + '</ul>') + '</div>';
        };
        var cell = CELL[res.status] || CELL.unknown;
        pop.innerHTML = '<div class="cmp-pop-head"><span class="cmp-cell ' + cell.cls + (res.status === 'fail' ? ' cmp-sev-' + esc(check.severity) : '') + ' cmp-legend">' + cell.sym + '</span> <b>' + esc(check.title) + '</b>'
            + '<button type="button" class="cmp-pop-close" aria-label="Close" onclick="window.complianceClosePopover()">&times;</button></div>'
            + '<div class="cmp-pop-dev">' + deviceLink(row.deviceIp, row.hostname, 'tab-config') + ' &middot; ' + esc(C().BASELINE_STATUS_LABEL[res.status]) + '</div>'
            + (res.problem ? '<p class="cmp-pop-text">' + esc(name(row) + ' ' + res.problem + '.') + '</p>' : '')
            + (res.note ? '<p class="cmp-pop-text diag-dim">' + esc(res.note) + '</p>' : '')
            + (res.status === 'pass' && !res.found && !res.note ? '<p class="cmp-pop-text diag-dim">Met.</p>' : '')
            + section('Ports', res.ports, false)
            + section('Configuration lines found (secrets redacted)', res.found, true)
            + section('Expected', res.expected, false)
            + (res.status === 'fail' ? '<p class="cmp-pop-text diag-hint"><b>What to check:</b> ' + esc(check.hint) + '</p>' : '');
        document.body.appendChild(pop);
        var r = button.getBoundingClientRect();
        var w = pop.offsetWidth, h = pop.offsetHeight;
        var left = Math.min(Math.max(8, r.left + r.width / 2 - w / 2), window.innerWidth - w - 8);
        var top = r.bottom + 6;
        if (top + h > window.innerHeight - 8) top = Math.max(8, r.top - h - 6);
        pop.style.left = left + 'px';
        pop.style.top = top + 'px';
        var closeBtn = pop.querySelector('.cmp-pop-close');
        if (closeBtn) closeBtn.focus();
    };

    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && document.getElementById('cmp-popover')) closePopover(true); });
    document.addEventListener('mousedown', function (e) {
        var pop = document.getElementById('cmp-popover');
        if (pop && !pop.contains(e.target) && !(e.target.closest && e.target.closest('.cmp-cell'))) closePopover(false);
    });

    // ---- CSV ----

    function download(filename, rows) {
        if (typeof downloadCsv === 'function') { downloadCsv(filename, rows); return; }
        var blob = new Blob([C().toCsv(rows)], { type: 'text/csv;charset=utf-8;' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url; a.download = filename;
        document.body.appendChild(a); a.click(); document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }
    // Every switch, never the filtered or collapsed view.
    window.exportComplianceFirmwareCsv = function () { var m = models(); if (m) download('firmware_compliance.csv', C().firmwareCsvRows(m.fw)); };
    window.exportComplianceBaselineCsv = function () { var m = models(); if (m) download('config_baseline.csv', C().baselineCsvRows(m.bl)); };

    // ---------------------------------------------------------------------------------------------
    // Settings editors (persistence.js calls populate/read/reset)
    // ---------------------------------------------------------------------------------------------

    function fwRowHtml(row) {
        var r = row || {};
        return '<tr class="cmp-fw-edit-row">'
            + '<td><input type="text" class="cmp-in-pattern" spellcheck="false" placeholder="ex2300-*" aria-label="Model pattern" value="' + esc(r.pattern || '') + '" oninput="window.ComplianceEditor.check(this)"></td>'
            + '<td><input type="text" class="cmp-in-target" spellcheck="false" placeholder="23.4R2-S3" aria-label="Target Junos version" value="' + esc(r.target || '') + '" oninput="window.ComplianceEditor.check(this)"></td>'
            + '<td><input type="text" class="cmp-in-minimum" spellcheck="false" placeholder="optional" aria-label="Minimum Junos version" value="' + esc(r.minimum || '') + '" oninput="window.ComplianceEditor.check(this)"></td>'
            + '<td><button type="button" class="cmp-row-del" aria-label="Remove this target" title="Remove this target (Cancel brings it back until you save)" onclick="this.closest(\'tr\').remove()">&times;</button></td></tr>';
    }

    function paramValue(entry, param) { return (entry && entry[param.key] ? entry[param.key] : []).join('\n'); }

    var ComplianceEditor = {
        mounted: function () { return !!(document.getElementById('cmp-fw-editor') && document.getElementById('cmp-baseline-editor')); },
        populate: function (settings) {
            if (!this.mounted() || !C()) return;
            var s = C().normalizeSettings(settings || {});
            var fwHost = document.getElementById('cmp-fw-editor');
            fwHost.innerHTML = '<table class="cmp-fw-edit"><thead><tr><th>Model pattern</th><th>Target</th><th>Minimum</th><th></th></tr></thead><tbody>'
                + s.firmwareTargets.map(fwRowHtml).join('') + '</tbody></table>';
            var blHost = document.getElementById('cmp-baseline-editor');
            blHost.innerHTML = C().CHECKS.map(function (c) {
                var entry = s.configBaseline.checks[c.id];
                return '<div class="cmp-check-edit" data-check="' + esc(c.id) + '">'
                    + '<div class="settings-toggle-row" style="margin-bottom:2px;"><input type="checkbox" id="cmp-chk-' + esc(c.id) + '"' + (entry.enabled ? ' checked' : '') + '>'
                    + '<label for="cmp-chk-' + esc(c.id) + '">' + esc(c.title) + '</label> <span class="sev-pill sev-' + esc(c.severity) + '">'
                    + esc({ error: 'Error', warning: 'Warning', info: 'Info' }[c.severity]) + '</span></div>'
                    + '<div class="cmp-check-desc">' + esc(c.description) + '</div>'
                    + (c.params || []).map(function (p) {
                        return '<label class="cmp-param-label" for="cmp-p-' + esc(c.id) + '-' + esc(p.key) + '">' + esc(p.label) + '</label>'
                            + '<textarea id="cmp-p-' + esc(c.id) + '-' + esc(p.key) + '" data-param="' + esc(p.key) + '" rows="' + Math.min(8, Math.max(2, (entry[p.key] || []).length)) + '" spellcheck="false" placeholder="One per line">'
                            + esc(paramValue(entry, p)) + '</textarea>'
                            + (p.help ? '<div class="cmp-check-desc">' + esc(p.help) + '</div>' : '');
                    }).join('')
                    + '</div>';
            }).join('');
        },
        addRow: function () {
            var body = document.querySelector('#cmp-fw-editor tbody');
            if (!body) return;
            body.insertAdjacentHTML('beforeend', fwRowHtml(null));
            var inputs = body.querySelectorAll('.cmp-in-pattern');
            if (inputs.length) inputs[inputs.length - 1].focus();
        },
        // Live feedback on one field; Save is still the authority (and names the row).
        check: function (input) {
            if (!input || !JV()) return;
            var v = input.value.trim();
            var bad = false;
            if (input.classList.contains('cmp-in-pattern')) bad = !!v && !!JV().validatePattern(v);
            else if (input.classList.contains('cmp-in-target')) bad = !!v && !JV().isValid(v);
            else bad = !!v && !JV().isValid(v);
            input.classList.toggle('cmp-invalid', bad);
            input.title = bad ? (input.classList.contains('cmp-in-pattern') ? 'Letters, digits, - and the wildcards * and ?' : 'A Junos version such as 23.4R2-S3 or 21.4R3-S5.4') : '';
        },
        read: function () {
            var rows = Array.prototype.map.call(document.querySelectorAll('#cmp-fw-editor .cmp-fw-edit-row'), function (tr) {
                return {
                    pattern: tr.querySelector('.cmp-in-pattern').value, target: tr.querySelector('.cmp-in-target').value,
                    minimum: tr.querySelector('.cmp-in-minimum').value,
                };
            });
            var checks = {};
            Array.prototype.forEach.call(document.querySelectorAll('#cmp-baseline-editor .cmp-check-edit'), function (div) {
                var id = div.getAttribute('data-check');
                var entry = { enabled: !!div.querySelector('input[type=checkbox]').checked };
                Array.prototype.forEach.call(div.querySelectorAll('textarea[data-param]'), function (ta) { entry[ta.getAttribute('data-param')] = ta.value; });
                checks[id] = entry;
            });
            return { firmwareTargets: rows, configBaseline: { checks: checks } };
        },
        reset: function () { this.populate({}); },
    };
    window.ComplianceEditor = ComplianceEditor;
})();

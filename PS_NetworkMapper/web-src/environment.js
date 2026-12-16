// Chassis environment: the temperatures, fans and power supplies a switch reports in
// "show chassis environment" (Device.Environment, one row per item: Class Temp/Fans/Power, Item,
// Member, Status, TemperatureC, Rpm, Watts, Measurement - see ConvertFrom-JunosChassisEnvironment in
// lib/JunosParsers.ps1).
//
// One reading of that data for every consumer, so the rules (rules.js), the device drawer's
// Environment tab, the map's temperature overlay and the wall's KPI tile cannot disagree:
//   - thresholdsFrom(settings): the temperature thresholds, Settings > Health thresholds over the
//     approximate defaults below;
//   - tempLevel(row, thresholds): 'critical' | 'warning' | 'ok' | 'unknown' for a temperature row. The
//     switch's own Status wins when it says Failed or Check;
//   - summarize(device, thresholds): the rows grouped and judged, the hottest sensor, the failed fans
//     and power supplies;
//   - rackSummary(devices, thresholds): the same for every device in one rack or closet;
//   - renderTable(container, device, settings, doc): the drawer's table, built with textContent only.
//
// The defaults are approximate, chosen from Juniper's published operating ranges rather than measured
// on this fleet: chips (CPU, ASIC, PFE, PHY) run hot by design, inlet/ambient sensors read the room.
// lib/ChangeReport.ps1 holds the same defaults and the same sensor-kind patterns for the change report.
//
// No DOM at load: this file also runs under Node in the test suite.

(function () {
    var DEFAULT_THRESHOLDS = {
        envChipWarnC: 75, envChipCriticalC: 85,
        envInletWarnC: 40, envInletCriticalC: 50,
        envOtherWarnC: 65, envOtherCriticalC: 75,
    };
    var THRESHOLD_LABELS = {
        envChipWarnC: 'CPU / ASIC sensors warn (C)', envChipCriticalC: 'CPU / ASIC sensors critical (C)',
        envInletWarnC: 'Inlet / ambient sensors warn (C)', envInletCriticalC: 'Inlet / ambient sensors critical (C)',
        envOtherWarnC: 'Other sensors warn (C)', envOtherCriticalC: 'Other sensors critical (C)',
    };
    var KIND_PREFIX = { chip: 'envChip', inlet: 'envInlet', other: 'envOther' };
    var KIND_LABEL = { chip: 'CPU / ASIC', inlet: 'inlet / ambient', other: 'other' };
    var BAD_STATUSES = ['Failed', 'Check', 'Absent'];
    var LEVEL_RANK = { unknown: -1, ok: 0, warning: 1, critical: 2 };

    function asList(value) {
        if (Array.isArray(value)) return value.filter(function (v) { return v !== null && v !== undefined; });
        if (value === null || value === undefined) return [];
        return [value];
    }
    function isNum(v) { return typeof v === 'number' && isFinite(v); }
    function str(v) { return v === null || v === undefined ? '' : String(v); }

    function thresholdsFrom(settings) {
        var out = {};
        Object.keys(DEFAULT_THRESHOLDS).forEach(function (k) {
            var v = settings ? parseFloat(settings[k]) : NaN;
            out[k] = isFinite(v) ? v : DEFAULT_THRESHOLDS[k];
        });
        return out;
    }

    // 'chip', 'inlet' or 'other' from a sensor's item name (the same patterns as Get-MapperEnvSensorKind).
    function sensorKind(item) {
        var s = str(item);
        if (/cpu|asic|pfe|chip|phy|\bsoc\b|fpga|bcm|broadcom|tomahawk|trident|routing engine|\bre\s*\d|\bmac\b|forwarding|processor/i.test(s)) return 'chip';
        if (/inlet|intake|ambient|air\s*in|\bfront\b/i.test(s)) return 'inlet';
        return 'other';
    }

    function limitsFor(item, thresholds) {
        var t = thresholds || DEFAULT_THRESHOLDS;
        var kind = sensorKind(item);
        var p = KIND_PREFIX[kind];
        return { kind: kind, warn: t[p + 'WarnC'], critical: t[p + 'CriticalC'] };
    }

    function tempLevel(row, thresholds) {
        if (!row) return 'unknown';
        var status = str(row.Status);
        var level = 'unknown';
        if (isNum(row.TemperatureC)) {
            var lim = limitsFor(row.Item, thresholds);
            level = row.TemperatureC >= lim.critical ? 'critical' : row.TemperatureC >= lim.warn ? 'warning' : 'ok';
        } else if (status === 'OK') {
            level = 'ok';
        }
        if (status === 'Failed') return 'critical';
        if (status === 'Check' && level !== 'critical') return 'warning';
        return level;
    }

    function worstLevel(levels) {
        var worst = 'unknown';
        levels.forEach(function (l) { if (LEVEL_RANK[l] > LEVEL_RANK[worst]) worst = l; });
        return worst;
    }

    function isBad(status) { return BAD_STATUSES.indexOf(str(status)) !== -1; }

    // 'ok' | 'warn' | 'bad' | 'muted' for a status pill.
    function statusTone(status) {
        var s = str(status);
        if (s === 'OK' || s === 'Present') return 'ok';
        if (s === 'Failed') return 'bad';
        if (s === 'Check' || s === 'Absent' || s === 'Testing') return 'warn';
        return 'muted';
    }

    function rowsOf(device) { return asList(device && device.Environment); }

    function memberOf(row) {
        if (row && row.Member !== null && row.Member !== undefined && row.Member !== '') return String(row.Member);
        var m = /^(?:FPC|Member)\s*(\d+)\b/i.exec(str(row && row.Item));
        return m ? m[1] : null;
    }

    function summarize(device, thresholds) {
        var rows = rowsOf(device);
        var temps = [], fans = [], psus = [], other = [];
        rows.forEach(function (row) {
            var cls = str(row.Class);
            var base = { item: str(row.Item), member: memberOf(row), status: row.Status === undefined ? null : row.Status, measurement: row.Measurement || null };
            if (cls === 'Temp') {
                var lim = limitsFor(row.Item, thresholds);
                temps.push(Object.assign(base, {
                    c: isNum(row.TemperatureC) ? row.TemperatureC : null, kind: lim.kind,
                    warn: lim.warn, critical: lim.critical, level: tempLevel(row, thresholds),
                }));
            } else if (cls === 'Fans') {
                fans.push(Object.assign(base, { rpm: isNum(row.Rpm) ? row.Rpm : null }));
            } else if (cls === 'Power') {
                psus.push(Object.assign(base, { watts: isNum(row.Watts) ? row.Watts : null }));
            } else {
                other.push(Object.assign(base, { cls: cls }));
            }
        });
        var hottest = null;
        temps.forEach(function (t) { if (t.c !== null && (hottest === null || t.c > hottest.c)) hottest = t; });
        var members = {};
        rows.forEach(function (row) { var m = memberOf(row); if (m !== null) members[m] = true; });
        return {
            rows: rows.length, temps: temps, fans: fans, psus: psus, other: other,
            hottest: hottest,
            tempLevel: worstLevel(temps.map(function (t) { return t.level; })),
            hotSensors: temps.filter(function (t) { return t.level === 'warning' || t.level === 'critical'; }),
            failedFans: fans.filter(function (f) { return isBad(f.status); }),
            failedPsus: psus.filter(function (p) { return p.status === 'Failed' || p.status === 'Check'; }),
            absentPsus: psus.filter(function (p) { return p.status === 'Absent'; }),
            members: Object.keys(members).sort(function (a, b) { return Number(a) - Number(b); }),
        };
    }

    // Power-supply slots a model normally has: 2 for the hot-swappable dual-feed EX/QFX families, 1 for
    // the fixed-supply ones, null when this table does not know the model. EX3400 and EX4300 ship with
    // one supply and a second slot, which is why "Absent" alone is never a fault: see psuFindings.
    var DUAL_PSU_RE = /^(?:ex3400|ex4200|ex4300|ex4400|ex4500|ex4550|ex4600|ex4650|qfx3|qfx5|qfx10)/i;
    var SINGLE_PSU_RE = /^(?:ex2200|ex2300|ex3300|ex4100-f|ex2300-c)/i;
    function psuSlotsFor(model) {
        var m = str(model).trim();
        if (!m) return null;
        if (SINGLE_PSU_RE.test(m)) return 1;
        if (DUAL_PSU_RE.test(m)) return 2;
        if (/^ex4100(?!-f)/i.test(m)) return 2;
        return null;
    }

    function modelOfMember(device, member) {
        var members = asList(device && device.StackMembers);
        var hit = members.filter(function (m) { return String(m.FPC) === String(member); })[0];
        if (hit && hit.Model) return hit.Model;
        return members.length === 1 ? members[0].Model : null;
    }

    // The power supplies worth reporting: every Failed or Check one; an Absent one only on a model that
    // normally has two, and only when the previous scan saw that same supply present - a second slot
    // that was never filled ("only one was ever present") is how many switches are bought.
    function psuFindings(device, previousDevice) {
        var prev = {};
        rowsOf(previousDevice).forEach(function (row) { if (str(row.Class) === 'Power') prev[str(row.Item)] = str(row.Status); });
        var out = [];
        rowsOf(device).forEach(function (row) {
            if (str(row.Class) !== 'Power') return;
            var status = str(row.Status);
            var member = memberOf(row);
            var model = modelOfMember(device, member);
            if (status === 'Failed' || status === 'Check') {
                out.push({ item: str(row.Item), member: member, status: status, model: model || null, reason: status === 'Failed' ? 'failed' : 'check' });
                return;
            }
            if (status !== 'Absent') return;
            if (psuSlotsFor(model) !== 2) return;
            var was = prev[str(row.Item)];
            if (!was || was === 'Absent') return;
            out.push({ item: str(row.Item), member: member, status: status, model: model || null, reason: 'removed', previously: was });
        });
        return out;
    }

    // Present virtual-chassis members that report no environment row at all, while others do.
    function missingMembers(device) {
        var present = asList(device && device.StackMembers).filter(function (m) { return str(m.Status).toLowerCase() === 'prsnt'; });
        if (present.length < 2) return [];
        var withRows = {};
        rowsOf(device).forEach(function (row) { var m = memberOf(row); if (m !== null) withRows[m] = true; });
        if (!Object.keys(withRows).length) return [];
        return present.filter(function (m) { return !withRows[String(m.FPC)]; }).map(function (m) { return String(m.FPC); });
    }

    // One rack or closet: the hottest sensor across its devices and every failed fan / power supply.
    function rackSummary(devices, thresholds, previousOf) {
        var out = { devices: 0, withData: 0, hottest: null, level: 'unknown', failedFans: [], failedPsus: [] };
        asList(devices).forEach(function (device) {
            out.devices++;
            var s = summarize(device, thresholds);
            if (!s.rows) return;
            out.withData++;
            var name = device.Hostname && device.Hostname !== 'Unknown' ? String(device.Hostname) : str(device.DeviceIP);
            if (s.hottest && (out.hottest === null || s.hottest.c > out.hottest.c)) {
                out.hottest = Object.assign({ device: name, ip: str(device.DeviceIP) }, s.hottest);
            }
            if (LEVEL_RANK[s.tempLevel] > LEVEL_RANK[out.level]) out.level = s.tempLevel;
            s.failedFans.forEach(function (f) { out.failedFans.push(Object.assign({ device: name, ip: str(device.DeviceIP) }, f)); });
            var prev = typeof previousOf === 'function' ? previousOf(device) : null;
            psuFindings(device, prev).forEach(function (p) { out.failedPsus.push(Object.assign({ device: name, ip: str(device.DeviceIP) }, p)); });
        });
        return out;
    }

    // The fleet at a glance (the wall's KPI tile): the hottest rack, how many fans and supplies failed.
    function fleetSummary(racks) {
        var hottest = null, fans = 0, psus = 0, withData = 0;
        asList(racks).forEach(function (r) {
            var s = r.summary || r;
            withData += s.withData || 0;
            fans += asList(s.failedFans).length;
            psus += asList(s.failedPsus).length;
            if (s.hottest && (hottest === null || s.hottest.c > hottest.hottest.c)) hottest = { name: r.name || null, hottest: s.hottest, level: s.level };
        });
        return { hottest: hottest, failedFans: fans, failedPsus: psus, withData: withData };
    }

    // A colour per level, shared by the overlay and the drawer's bars.
    var LEVEL_COLOR = { ok: '#3fb37f', warning: '#e0a43a', critical: '#e5534b', unknown: '#6b7787' };

    // ---- The drawer table (textContent only) ---------------------------------------------------

    function el(doc, tag, cls, text) {
        var e = doc.createElement(tag);
        if (cls) e.className = cls;
        if (text !== undefined && text !== null) e.textContent = String(text);
        return e;
    }

    function pill(doc, status) {
        var s = status === null || status === undefined || status === '' ? 'Not reported' : String(status);
        return el(doc, 'span', 'env-pill env-' + statusTone(status), s);
    }

    function fmtC(c) { return isNum(c) ? (Math.round(c * 10) / 10) + ' C' : ''; }

    function tempBar(doc, t) {
        var wrap = el(doc, 'span', 'env-bar');
        var scale = isNum(t.critical) && t.critical > 0 ? t.critical * 1.15 : 100;
        var fill = el(doc, 'span', 'env-bar-fill env-lvl-' + t.level);
        var pct = isNum(t.c) ? Math.max(2, Math.min(100, Math.round(t.c / scale * 100))) : 0;
        fill.style.width = pct + '%';
        wrap.appendChild(fill);
        if (isNum(t.warn)) {
            var tick = el(doc, 'span', 'env-bar-tick');
            tick.style.left = Math.min(100, Math.round(t.warn / scale * 100)) + '%';
            tick.setAttribute('title', 'Warn at ' + t.warn + ' C');
            wrap.appendChild(tick);
        }
        if (isNum(t.critical)) {
            var crit = el(doc, 'span', 'env-bar-tick env-bar-crit');
            crit.style.left = Math.min(100, Math.round(t.critical / scale * 100)) + '%';
            crit.setAttribute('title', 'Critical at ' + t.critical + ' C');
            wrap.appendChild(crit);
        }
        return wrap;
    }

    function section(doc, title, head, rows, cells) {
        var box = el(doc, 'div', 'env-section');
        box.appendChild(el(doc, 'h3', 'env-title', title + ' (' + rows.length + ')'));
        var table = el(doc, 'table', 'env-table');
        var thead = el(doc, 'thead');
        var tr = el(doc, 'tr');
        head.forEach(function (h) { tr.appendChild(el(doc, 'th', null, h)); });
        thead.appendChild(tr);
        table.appendChild(thead);
        var tbody = el(doc, 'tbody');
        rows.forEach(function (row) {
            // An empty power-supply slot is how many switches are bought: its pill says Absent, the row stays plain.
            var emptySlot = row.status === 'Absent' && row.watts !== undefined && !row.removed;
            var alert = (isBad(row.status) && !emptySlot) || row.level === 'critical' || row.level === 'warning';
            var r = el(doc, 'tr', alert ? 'env-row-alert' : null);
            cells(row).forEach(function (c) {
                var td = el(doc, 'td');
                if (c && typeof c === 'object') td.appendChild(c); else td.textContent = c === null || c === undefined ? '' : String(c);
                r.appendChild(td);
            });
            tbody.appendChild(r);
        });
        table.appendChild(tbody);
        box.appendChild(table);
        return box;
    }

    // container: an element to fill. settings: the loaded settings (thresholds). The device's section
    // record decides the empty-state wording: never read, refused, or read with nothing in it.
    // previousDevice (optional): the same switch in the crawl before, so a power supply removed since
    // then reads as the problem the env-psu-failed finding reports, not as an empty slot.
    function renderTable(container, device, settings, doc, previousDevice) {
        doc = doc || (typeof document !== 'undefined' ? document : null);
        if (!container || !doc) return null;
        while (container.firstChild) container.removeChild(container.firstChild);
        container.textContent = '';
        var thresholds = thresholdsFrom(settings);
        var s = summarize(device, thresholds);
        var sections = asList(device && device.SectionsCaptured).map(String);
        var errors = (device && device.SectionErrors) || {};
        if (!s.rows) {
            var why;
            if (!device) why = 'No device selected.';
            else if (errors && errors.ENVIRONMENT) why = 'The switch refused "show chassis environment" (' + String(errors.ENVIRONMENT) + '), so its temperatures, fans and power supplies are not known. Check the login class.';
            else if (sections.indexOf('ENVIRONMENT') === -1) why = 'No environment readings: "show chassis environment" was not captured for this switch in this snapshot (the scan ended early, or the snapshot is older than this feature).';
            else why = 'The switch answered "show chassis environment" but no temperature, fan or power supply could be read from it.';
            container.appendChild(el(doc, 'p', 'env-empty', why));
            return s;
        }
        var head = el(doc, 'div', 'env-head');
        if (s.hottest) {
            var h = el(doc, 'div', 'env-hottest');
            h.appendChild(el(doc, 'span', 'env-hottest-label', 'Hottest sensor: '));
            h.appendChild(el(doc, 'b', 'env-lvl-text-' + s.hottest.level, fmtC(s.hottest.c)));
            h.appendChild(el(doc, 'span', null, ' (' + s.hottest.item + ')'));
            head.appendChild(h);
        }
        // Named when there are few, so a problem below the fold of a long stack's table is not missed.
        var named = function (list, what) {
            return list.length <= 3 ? ' (' + list.map(function (x) { return x.item + ' ' + (what === 'temp' ? fmtC(x.c) || x.status : x.status); }).join(', ') + ')' : '';
        };
        var counts = [];
        if (s.failedFans.length) counts.push(s.failedFans.length + ' fan problem' + (s.failedFans.length === 1 ? '' : 's') + named(s.failedFans));
        var psuProblems = psuFindings(device, previousDevice || null);
        var removed = {};
        psuProblems.forEach(function (p) { if (p.reason === 'removed') removed[p.item] = true; });
        s.psus.forEach(function (p) { if (removed[p.item]) p.removed = true; });
        if (psuProblems.length) counts.push(psuProblems.length + ' power supply problem' + (psuProblems.length === 1 ? '' : 's')
            + (psuProblems.length <= 3 ? ' (' + psuProblems.map(function (p) { return p.item + ' ' + (p.reason === 'removed' ? 'removed (was ' + p.previously + ')' : p.status); }).join(', ') + ')' : ''));
        if (s.hotSensors.length) counts.push(s.hotSensors.length + ' sensor' + (s.hotSensors.length === 1 ? '' : 's') + ' over a threshold' + named(s.hotSensors, 'temp'));
        head.appendChild(el(doc, 'div', counts.length ? 'env-summary env-summary-alert' : 'env-summary', counts.length ? counts.join(', ') + '.' : 'Everything the switch reports is OK.'));
        var when = device.QuickCheckedAt || device.CaptureTimestamp;
        if (when) head.appendChild(el(doc, 'div', 'env-when', 'Read ' + (device.QuickCheckedAt ? 'by the quick check ' : '') + 'at ' + String(when).replace('T', ' ').replace(/\.\d+Z$|Z$/, ' UTC')));
        head.appendChild(el(doc, 'div', 'env-note',
            'Temperature thresholds are approximate (Settings > Health thresholds): CPU / ASIC ' + thresholds.envChipWarnC + ' / ' + thresholds.envChipCriticalC
            + ' C, inlet / ambient ' + thresholds.envInletWarnC + ' / ' + thresholds.envInletCriticalC + ' C, other ' + thresholds.envOtherWarnC + ' / ' + thresholds.envOtherCriticalC
            + ' C. The switch\'s own Check or Failed status always counts.'));
        container.appendChild(head);
        if (s.temps.length) {
            container.appendChild(section(doc, 'Temperatures', ['Sensor', 'Member', 'Reading', '', 'Status'], s.temps, function (t) {
                return [t.item, t.member === null ? '' : t.member, fmtC(t.c) || (t.measurement || ''), tempBar(doc, t), pill(doc, t.status)];
            }));
        }
        if (s.fans.length) {
            container.appendChild(section(doc, 'Fans', ['Fan', 'Member', 'Reading', 'Status'], s.fans, function (f) {
                return [f.item, f.member === null ? '' : f.member, f.rpm !== null ? f.rpm + ' RPM' : (f.measurement || ''), pill(doc, f.status)];
            }));
        }
        if (s.psus.length) {
            container.appendChild(section(doc, 'Power supplies', ['Power supply', 'Member', 'Reading', 'Status'], s.psus, function (p) {
                return [p.item, p.member === null ? '' : p.member, p.watts !== null ? p.watts + ' W' : (p.measurement || ''), pill(doc, p.status)];
            }));
        }
        if (s.other.length) {
            container.appendChild(section(doc, 'Other', ['Item', 'Class', 'Reading', 'Status'], s.other, function (o) {
                return [o.item, o.cls, o.measurement || '', pill(doc, o.status)];
            }));
        }
        return s;
    }

    var Environment = {
        DEFAULT_THRESHOLDS: DEFAULT_THRESHOLDS, THRESHOLD_LABELS: THRESHOLD_LABELS, KIND_LABEL: KIND_LABEL,
        BAD_STATUSES: BAD_STATUSES, LEVEL_COLOR: LEVEL_COLOR, LEVEL_RANK: LEVEL_RANK,
        thresholdsFrom: thresholdsFrom, sensorKind: sensorKind, limitsFor: limitsFor, tempLevel: tempLevel,
        statusTone: statusTone, isBad: isBad, memberOf: memberOf, summarize: summarize,
        psuSlotsFor: psuSlotsFor, psuFindings: psuFindings, missingMembers: missingMembers,
        rackSummary: rackSummary, fleetSummary: fleetSummary, renderTable: renderTable,
        signature: function (settings) {
            var t = thresholdsFrom(settings);
            return Object.keys(DEFAULT_THRESHOLDS).map(function (k) { return t[k]; }).join(',');
        },
    };

    if (typeof module !== 'undefined' && module.exports) module.exports = Environment;
    else if (typeof window !== 'undefined') window.PsnmEnvironment = Environment;
})();

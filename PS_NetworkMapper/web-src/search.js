// Global search: prebuilt index, the search handler, the shared results-list renderer, and
// "jump to this result" navigation. Operates on app.js's globals.

// 'client_ip' stays distinct from 'ip' so a client match doesn't read as a hit on the switch's own IP.
// 'endpoint' is an LLDP-MED endpoint's own system name (a phone or AP), not the switch's hostname.
var SEARCH_FIELD_LABELS = { ip: 'IP Address', client_ip: 'Client IP', hostname: 'Hostname', endpoint: 'Endpoint Name', mac: 'MAC Address', user: 'Username', serial: 'Serial Number' };
// Which tab to jump to for a match in each field - null leaves the active tab as-is.
var SEARCH_FIELD_TABS = { ip: null, client_ip: 'tab-interfaces', hostname: null, endpoint: 'tab-interfaces', mac: 'tab-interfaces', user: 'tab-interfaces', serial: 'tab-stack' };
// One "IP Address" checkbox covers both the device's own IP and a client's.
var SEARCH_FIELD_CHECKBOX = { ip: 'ip', client_ip: 'ip', hostname: 'hostname', endpoint: 'hostname', mac: 'mac', user: 'user', serial: 'serial' };

// --- MAC matching (DOM-free; test/mac-search.test.mjs lifts this block out by its markers) ---
// A MAC is compared as bare lower-case hex, so aa:bb:cc:dd:ee:ff, AA-BB-CC-DD-EE-FF, "aa bb cc dd ee ff",
// aabbccddeeff and Cisco's aabb.ccdd.eeff are all the same address, and a fragment in any of those
// spellings finds every MAC that contains it.
var MAC_SEPARATORS_RE = /[\s:.\-]/g;

// Stored value -> bare hex, or null when it is not a MAC at all.
function macHex(value) {
    if (value === null || value === undefined) return null;
    var hex = String(value).replace(MAC_SEPARATORS_RE, '').toLowerCase();
    return /^[0-9a-f]+$/.test(hex) ? hex : null;
}

// Query -> bare hex to look for inside MACs, or null when the query should not be read as a MAC.
// Needs 4+ hex digits once separators are gone, so "10" or "ab" never sweeps up every MAC. A dotted
// query is a MAC only in Cisco's 4-digit grouping (or with a hex letter in it): "10.20" stripped is
// "1020", and an IP fragment must not turn into a MAC search.
function macQueryHex(query) {
    var text = String(query === null || query === undefined ? '' : query).trim().toLowerCase();
    if (!text || !/^[0-9a-f\s:.\-]+$/.test(text)) return null;
    var hex = text.replace(MAC_SEPARATORS_RE, '');
    if (hex.length < 4 || hex.length > 12) return null;
    if (text.indexOf('.') !== -1) {
        var groups = text.split('.');
        var cisco = groups.every(function (g) { return /^[0-9a-f]{4}$/.test(g); });
        if (!cisco && !/[a-f]/.test(text)) return null;
    }
    return hex;
}

// True when the MAC contains the fragment on an octet boundary: "ddeeff" and "dd-ee" find
// aa:bb:cc:dd:ee:ff, but "bcc" (straddling two octets) does not.
function macHexContains(storedHex, queryHex) {
    if (!storedHex || !queryHex) return false;
    var from = 0;
    for (;;) {
        var at = storedHex.indexOf(queryHex, from);
        if (at === -1) return false;
        if (at % 2 === 0) return true;
        from = at + 1;
    }
}

// One client against the search box: IP and 802.1X user by substring, MAC by either spelling.
function clientMatchesQuery(client, queryLower) {
    if (!client || !queryLower) return false;
    var q = String(queryLower).toLowerCase();
    if ([client.IP, client.MAC, client.Dot1x_User].some(function (v) { return v && String(v).toLowerCase().indexOf(q) !== -1; })) return true;
    return macHexContains(macHex(client.MAC), macQueryHex(q));
}
// --- end MAC matching ---

window.macHex = macHex;
window.macQueryHex = macQueryHex;
window.macHexContains = macHexContains;
window.clientMatchesQuery = clientMatchesQuery;

// Also refreshes each snapshot's deviceByIp, so setActiveSnapshot is a reassignment, not a rebuild.
window.buildSearchIndex = function() {
    searchIndex = [];

    loadedSnapshots.forEach((snapshot, snapshotIndex) => {
        snapshot.deviceByIp = new Map();

        snapshot.topology.forEach(device => {
            if (!device || !device.DeviceIP) return;
            var ip = String(device.DeviceIP);
            snapshot.deviceByIp.set(ip, device);

            searchIndex.push({ deviceIp: ip, snapshotIndex: snapshotIndex, field: 'ip', value: ip, valueLower: ip.toLowerCase() });
            if (device.Hostname) {
                searchIndex.push({ deviceIp: ip, snapshotIndex: snapshotIndex, field: 'hostname', value: String(device.Hostname), valueLower: String(device.Hostname).toLowerCase() });
            }

            window.asArray(device.StackMembers).forEach(sm => {
                if (sm && sm.Serial) {
                    searchIndex.push({ deviceIp: ip, snapshotIndex: snapshotIndex, field: 'serial', value: String(sm.Serial), valueLower: String(sm.Serial).toLowerCase() });
                }
            });

            // Client entries carry the client's port and MAC, so a pick opens that port with that client lit.
            window.asArray(device.TrueClients).forEach(c => {
                var port = c.Port ? String(c.Port) : null;
                var mac = c.MAC ? String(c.MAC) : null;
                var clientEntry = (field, value) => ({ deviceIp: ip, snapshotIndex: snapshotIndex, field: field, value: value, valueLower: value.toLowerCase(), port: port, clientMac: mac });
                if (c.IP && c.IP !== "Unknown") searchIndex.push(clientEntry('client_ip', String(c.IP)));
                if (mac) {
                    var macEntry = clientEntry('mac', mac);
                    macEntry.macHex = macHex(mac);
                    searchIndex.push(macEntry);
                }
                if (c.Dot1x_User && c.Dot1x_User !== "Unknown") searchIndex.push(clientEntry('user', String(c.Dot1x_User)));
            });

            // LLDP-MED endpoints (phones, APs) announce a system name, which is the closest thing an
            // end device has to a hostname in a capture.
            window.asArray(device.MedNeighbors).forEach(m => {
                if (!m || !m.Hostname || m.Hostname === "Unknown") return;
                var entry = { deviceIp: ip, snapshotIndex: snapshotIndex, field: 'endpoint', value: String(m.Hostname), valueLower: String(m.Hostname).toLowerCase(),
                    port: m.LocalPort ? String(m.LocalPort) : null, clientMac: m.MacAddress ? String(m.MacAddress) : null };
                searchIndex.push(entry);
            });
        });
    });

    deviceByIp = (activeSnapshotIndex >= 0 && loadedSnapshots[activeSnapshotIndex]) ? loadedSnapshots[activeSnapshotIndex].deviceByIp : new Map();
};

// Bound to Enter / the Search button rather than keystrokes.
window.performGlobalSearch = function() {
    var query = document.getElementById('globalSearch').value.trim();
    var queryLower = query.toLowerCase();
    searchHighlightQuery = queryLower;

    if (!query) {
        document.getElementById('searchResults').innerHTML = '';
        if (currentSelectedNodeData) window.openRightDrawer(currentSelectedNodeData.DeviceIP);
        return;
    }

    var fieldsEnabled = {
        ip: document.getElementById('searchFieldIp').checked,
        hostname: document.getElementById('searchFieldHostname').checked,
        mac: document.getElementById('searchFieldMac').checked,
        user: document.getElementById('searchFieldUser').checked,
        serial: document.getElementById('searchFieldSerial').checked,
    };

    // Null unless the query could be (part of) a MAC; see macQueryHex.
    var queryMacHex = macQueryHex(query);

    var matches = [];
    // snapshotIndex is part of the dedup key so the same value in two snapshots stays two rows.
    var seen = new Set();
    for (var i = 0; i < searchIndex.length; i++) {
        var entry = searchIndex[i];
        if (!fieldsEnabled[SEARCH_FIELD_CHECKBOX[entry.field]]) continue;
        var hit = entry.valueLower.indexOf(queryLower) !== -1
            || (entry.field === 'mac' && queryMacHex !== null && macHexContains(entry.macHex, queryMacHex));
        if (!hit) continue;
        var key = entry.snapshotIndex + '|' + entry.deviceIp + '|' + entry.field + '|' + entry.value;
        if (seen.has(key)) continue;
        seen.add(key);
        matches.push(entry);
    }
    matches.sort((a, b) => window.GraphLayout.compareIpIds(a.deviceIp, b.deviceIp) || (a.snapshotIndex - b.snapshotIndex) || a.field.localeCompare(b.field));

    var rows = matches.map(m => {
        var snapshot = loadedSnapshots[m.snapshotIndex];
        var device = snapshot ? snapshot.deviceByIp.get(m.deviceIp) : null;
        var hostname = device && device.Hostname ? ` (${esc(device.Hostname)})` : '';
        var snapshotTs = snapshot ? window.parseTimestampMs(snapshot.scanTimestamp) : null;
        var snapshotTag = (loadedSnapshots.length > 1 && snapshot)
            ? `<span class="sr-snapshot">${esc(snapshotTs !== null ? window.formatDateTime(snapshotTs) : snapshot.sourceFile)}</span>`
            : '';
        return {
            line1Html: `${esc(m.deviceIp)}${hostname}${snapshotTag}`,
            line2Html: `${esc(SEARCH_FIELD_LABELS[m.field])}: <b>${esc(m.value)}</b>${m.port ? ` <span class="sr-port">on ${esc(window.normalizePort(m.port))}</span>` : ''}`,
            onClick: () => window.goToSearchResult(m.deviceIp, SEARCH_FIELD_TABS[m.field], m.snapshotIndex, searchResultFocus(m)),
            terminal: { ip: m.deviceIp, name: device && device.Hostname ? device.Hostname : '' },
            // A switch-level hit (its IP, hostname, serial) in the snapshot on screen: blast-radius-view.js.
            whatIf: SEARCH_FIELD_TABS[m.field] !== 'tab-interfaces' && m.snapshotIndex === activeSnapshotIndex ? m.deviceIp : null,
            mapHide: m.deviceIp,
        };
    });

    window.renderResultsList(rows, { emptyText: `No matches for "${query}".` });
};

// What the drawer should open for a hit: a client (by MAC where known, so the row lit is that exact
// device) on its port. A switch-level hit (its own IP, hostname, serial) focuses nothing.
function searchResultFocus(m) {
    if (SEARCH_FIELD_TABS[m.field] !== 'tab-interfaces') return null;
    return { port: m.port || null, client: m.clientMac || m.value };
}

// Shared .search-result renderer for global search, dashboard drill-downs and drawer.js's compare
// search. Callers pass pre-escaped line1Html/line2Html, and optionally terminal: {ip, name} for an
// "SSH" button that opens the in-browser terminal (terminal.js). opts: targetId, headerText, emptyText.
window.renderResultsList = function(rows, opts) {
    opts = opts || {};
    var resultsEl = document.getElementById(opts.targetId || 'searchResults');
    if (!resultsEl) return;
    var headerHtml = opts.headerText
        ? `<div class="search-results-header"><span>${esc(opts.headerText)}</span><span class="search-results-clear" id="searchResultsClearBtn">Clear</span></div>`
        : '';

    if (rows.length === 0) {
        resultsEl.innerHTML = headerHtml + `<div class="search-no-results">${esc(opts.emptyText || 'No results.')}</div>`;
    } else {
        resultsEl.innerHTML = headerHtml + rows.map((r, idx) => `<div class="search-result" data-idx="${idx}">
            <div class="sr-device">${r.line1Html}</div>
            ${r.line2Html ? `<div class="sr-match">${r.line2Html}</div>` : ''}
        </div>`).join('');
        Array.from(resultsEl.querySelectorAll('.search-result')).forEach((el, idx) => {
            el.onclick = rows[idx].onClick;
            var t = rows[idx].terminal;
            if (t && window.PsnmTerminal) {
                var b = document.createElement('button');
                b.type = 'button';
                b.className = 'sr-terminal';
                b.textContent = 'SSH';
                b.title = 'Open a terminal to ' + t.ip;
                b.onclick = function(ev) { ev.stopPropagation(); window.PsnmTerminal.open(t.ip, t.name); };
                el.querySelector('.sr-device').prepend(b);
            }
            var w = rows[idx].whatIf;
            if (w && window.BlastRadiusView) {
                var wb = document.createElement('button');
                wb.type = 'button';
                wb.className = 'sr-terminal';
                wb.textContent = 'What if?';
                wb.title = 'What if this switch fails? (blast radius)';
                wb.setAttribute('aria-haspopup', 'menu');
                wb.onclick = function(ev) { ev.stopPropagation(); window.BlastRadiusView.openDeviceMenu(w, wb); };
                el.querySelector('.sr-device').prepend(wb);
            }
            // Global search only: "Hide from map", or "Hidden from map" with Unhide (map-hidden.js).
            if (rows[idx].mapHide && window.MapHidden) window.MapHidden.decorateSearchResult(el, rows[idx].mapHide);
        });
    }

    if (opts.headerText) {
        var clearBtn = document.getElementById('searchResultsClearBtn');
        if (clearBtn) clearBtn.onclick = function() {
            document.getElementById('globalSearch').value = '';
            window.performGlobalSearch();
        };
    }
};

// Generation claim: each call takes the next number and bails if superseded after an await, or a
// stale click finishes against a newer snapshot's tree.
var goToSearchResultGeneration = 0;

window.revealDeviceInActiveView = function(ip) {
    if (activeCenterView === 'map') {
        var revealed = window.revealDeviceOnMap(ip);
        if (!revealed) window.showMapStatus(window.MapHidden && window.MapHidden.isHidden(ip)
            ? 'This device is hidden from the map. The "hidden" chip on the map draws it ghosted, to unhide it.'
            : 'No location set for this device.');
        else window.showMapStatus('');
        return;
    }
    try {
        // An isolated device is never in the visible tree and vis-network throws when selecting it.
        // Swallowed so a failed camera animation can't block the caller's drawer.
        network.selectNodes([ip]);
        network.focus(ip, { scale: 1.0, animation: { duration: 500 } });
    } catch (e) {
        console.warn(`Could not select/focus "${ip}" on the graph (likely not part of the visible tree):`, e.message);
    }
};

// Optional `focus` - {port} or {client} - so the drawer expands that row and lights its jack.
window.goToSearchResult = function(targetIp, tab, snapshotIndex, focus) {
    var myGeneration = ++goToSearchResultGeneration;
    (async () => {
        if (typeof snapshotIndex === 'number' && snapshotIndex !== activeSnapshotIndex) {
            await window.setActiveSnapshot(snapshotIndex);
        }
        if (myGeneration !== goToSearchResultGeneration) return; // superseded by a newer click
        // Drawer first: the layout pass below can take seconds and the device info doesn't need it.
        window.openRightDrawer(targetIp);
        if (tab) window.switchTab(tab);
        // A client hit opens its port expanded with that client lit, in one go - no further clicks.
        if (focus && currentSelectedNodeData) {
            var client = window.focusClientFor(currentSelectedNodeData, focus);
            var port = client ? window.normalizePort(client.Port) : window.focusPortFor(currentSelectedNodeData, focus);
            if (port) window.selectInterfacePort(port, { source: 'search', client: client });
        }
        window.GraphLayout.expandAncestors(primaryTree.parentOf, primaryTree.childrenOf, targetIp, expandedNodes, getClusterThreshold());
        await window.renderVisibleGraph();
        if (myGeneration !== goToSearchResultGeneration) return;
        window.revealDeviceInActiveView(targetIp);
    })().catch(e => {
        console.error('goToSearchResult failed:', e);
        window.setStatus("Could not go to search result: " + e.message, "red");
    });
};

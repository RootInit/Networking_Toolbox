// Left-docked device detail drawer: the Summary/Hardware/Alarms/Neighbors/Interfaces/Config tabs,
// CSV and config export, the printable report, and drawer open/close/tab-switch. The side panel
// itself stays - it also hosts Load/Search/Settings; only the device section is shown or hidden.
window.closeDrawer = function() {
    document.getElementById('device-drawer').style.display = 'none';
    document.getElementById('device-empty').style.display = '';
    currentSelectedNodeData = null;
    if (network) network.unselectAll();
    if (window.updateMapSelection) window.updateMapSelection(null);
};

window.switchTab = function(tabId) {
    document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('#drawer-tabs .tab').forEach(el => { el.classList.remove('active'); el.setAttribute('aria-selected', 'false'); });
    document.getElementById(tabId).classList.add('active');
    document.getElementById('btn-' + tabId).classList.add('active');
    document.getElementById('btn-' + tabId).setAttribute('aria-selected', 'true');

    if (currentSelectedNodeData) {
        if (tabId === 'tab-neighbors') window.renderNeighbors();
        if (tabId === 'tab-interfaces') window.renderInterfaces();
        if (tabId === 'tab-environment') window.renderEnvironment();
    }
};

// The Environment tab: temperatures with bars against the Settings thresholds, fans and power supplies
// with status pills (environment.js builds it with textContent only).
window.renderEnvironment = function() {
    var box = document.getElementById('environment-content');
    if (!box || !window.PsnmEnvironment) return;
    var settings = typeof window.loadSettings === 'function' ? window.loadSettings() : null;
    // The same switch in the crawl before this one, as the rules read it (a removed power supply).
    var previous = null;
    try {
        var snap = (typeof loadedSnapshots !== 'undefined' && loadedSnapshots) ? loadedSnapshots[activeSnapshotIndex] : null;
        var prevSnap = snap && typeof previousSnapshotOf === 'function' ? previousSnapshotOf(snap) : null;
        if (prevSnap && currentSelectedNodeData) {
            var ip = String(currentSelectedNodeData.DeviceIP);
            previous = window.asArray(prevSnap.topology).filter(function (d) { return d && String(d.DeviceIP) === ip; })[0] || null;
        }
    } catch (err) { previous = null; }
    window.PsnmEnvironment.renderTable(box, currentSelectedNodeData || null, settings, document, previous);
};

// SSH quick-connect via Start-Process. Only viable because the server is localhost-only.
window.copyConnectCommand = async function() {
    var ip = document.getElementById('drawer-title').innerText;
    if (!ip) return;
    var btn = document.getElementById('copyConnectBtn');
    // A double-click must not fire a second SSH session and credential temp file.
    if (btn && btn.disabled) return;
    var original = btn ? btn.textContent : null;
    try {
        if (btn) { btn.disabled = true; btn.textContent = 'Launching...'; }
        var resp = await fetch('/api/connect', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip: ip })
        });
        var result = await resp.json();
        if (!resp.ok) throw new Error(window.apiErrorText(resp, result));
        window.setStatus(`SSH session launched for ${ip}`, "green");
    } catch (e) {
        window.setStatus("Could not open an SSH session to " + ip + ". " + window.requestFailureText(e), "red");
    } finally {
        if (btn) setTimeout(() => { btn.textContent = original; btn.disabled = false; }, 1500);
    }
};

// On-demand single-device rescan via /api/rescan. Also works for a pure LLDP-neighbor device.
var rescanPollTimer = null;
// The IP a poll is running for, set the moment the button is disabled (unlike rescanPollTimer).
var rescanPollTargetIp = null;

// Called when a new file set is loaded mid-poll, so a pending result can't land in a new snapshot.
window.cancelPendingRescan = function() {
    if (rescanPollTimer) { clearTimeout(rescanPollTimer); rescanPollTimer = null; }
    rescanPollTargetIp = null;
    // rescanDevice's finish() is never reached on an external cancel, so restore the button here.
    var btn = document.getElementById('rescanBtn');
    if (btn) { btn.disabled = false; btn.textContent = 'Re-scan'; }
};

window.rescanDevice = async function() {
    var ip = document.getElementById('drawer-title').innerText;
    if (!ip) return;

    // A rescan for another device shares this button and the server's single slot - refuse up front.
    if (rescanPollTargetIp && rescanPollTargetIp !== ip) {
        window.setStatus("A rescan of " + rescanPollTargetIp + " is still running - wait for it to finish.", "orange");
        return;
    }

    var btn = document.getElementById('rescanBtn');
    var original = btn ? btn.textContent : null;

    // Captured now, by reference: the result must land in the snapshot active when it STARTED.
    var targetSnapshot = (activeSnapshotIndex >= 0) ? loadedSnapshots[activeSnapshotIndex] : null;

    function finish(msg, color) {
        if (rescanPollTimer) { clearTimeout(rescanPollTimer); rescanPollTimer = null; }
        if (rescanPollTargetIp === ip) rescanPollTargetIp = null;
        if (btn) { btn.disabled = false; btn.textContent = original; }
        window.setStatus(msg, color);
    }

    var jobId;
    try {
        if (btn) { btn.disabled = true; btn.textContent = 'Scanning...'; }
        rescanPollTargetIp = ip;
        var resp = await fetch('/api/rescan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip: ip })
        });
        var result = await resp.json();
        if (resp.status === 409 && result.jobId) {
            // One slot server-side: only attach if the running job is for this device.
            if (result.ip !== ip) {
                finish("A rescan of " + result.ip + " is already running - try again once it finishes.", "red");
                return;
            }
            jobId = result.jobId;
        } else if (!resp.ok) {
            finish("Could not start a rescan of " + ip + ": " + window.apiErrorText(resp, result), "red");
            return;
        } else {
            jobId = result.jobId;
        }
    } catch (e) {
        finish("Could not start a rescan of " + ip + ". " + window.requestFailureText(e), "red");
        return;
    }

    var pollStart = Date.now();
    var poll = async function() {
        // Stays above the server's own ~90s hard timeout.
        if (Date.now() - pollStart > 100000) { finish("The rescan of " + ip + " got no answer within 100 seconds. The switch may be slow or unreachable over SSH - check it responds to Ping, then try again.", "red"); return; }

        var statusResp;
        try {
            statusResp = await fetch('/api/rescan/status?jobId=' + encodeURIComponent(jobId));
        } catch (e) {
            finish("Lost contact with the local server during the rescan of " + ip + ". Check the Start-NetworkMapper.ps1 window is still running, then try again.", "red");
            return;
        }

        if (statusResp.status === 404) {
            finish("The server no longer knows about this rescan of " + ip + " (it was restarted, or the result expired). Click Re-scan to try again.", "red");
            return;
        }

        var status;
        try {
            status = await statusResp.json();
        } catch (e) {
            finish("Lost contact with the local server during the rescan of " + ip + ". Check the Start-NetworkMapper.ps1 window is still running, then try again.", "red");
            return;
        }

        if (!statusResp.ok) {
            finish("Rescan of " + ip + " failed: " + window.apiErrorText(statusResp, status) + ". The data shown is unchanged.", "red");
            return;
        }
        if (status.status === 'timeout') {
            finish("Rescan of " + ip + " timed out - the switch did not finish answering. Check it is reachable over SSH, then try again. The data shown is unchanged.", "red");
            return;
        }
        if (status.status === 'running') {
            rescanPollTimer = setTimeout(() => { poll().catch(e => finish("Rescan of " + ip + " stopped unexpectedly: " + window.requestFailureText(e) + " Try again.", "red")); }, 2000);
            return;
        }
        if (!status.ok) {
            finish("Rescan of " + ip + " failed: " + (status.reason || "the server gave no reason") + ". The data shown is unchanged.", "red");
            return;
        }
        // A throw in the merge must still reach finish(), or #rescanBtn stays disabled at "Scanning...".
        try {
            var merged = window.mergeRescannedDevice(status.node, targetSnapshot);
            if (!merged) {
                finish("Rescan of " + ip + " completed, but the snapshot it was scanned against is no longer loaded (a new file set was loaded while it was running) - the result was discarded.", "orange");
            } else {
                finish("Rescanned " + ip + " at " + window.formatClockTime(Date.now(), Date.now()) + ".", "green");
            }
        } catch (e) {
            finish("Rescan of " + ip + " completed, but showing the result failed: " + e.message + ". Reload the files to see the updated data.", "red");
        }
    };
    poll().catch(e => finish("Rescan of " + ip + " stopped unexpectedly: " + window.requestFailureText(e) + " Try again.", "red"));
};

// Quick reachability check: /api/ping is a background job, polled like the rescan above.
var pingPollTimer = null;
// Mirrors rescanPollTargetIp above, for the shared #pingBtn.
var pingPollTargetIp = null;

// Mirrors cancelPendingRescan; the completion path is self-defending too (see isDrawerShowing).
window.cancelPendingPing = function() {
    if (pingPollTimer) { clearTimeout(pingPollTimer); pingPollTimer = null; }
    pingPollTargetIp = null;
    var btn = document.getElementById('pingBtn');
    if (btn) { btn.disabled = false; btn.textContent = 'Ping'; }
};

// #pingResult is persistent, so a late result for IP A must not paint under IP B's data.
function isDrawerShowing(ip) {
    var titleEl = document.getElementById('drawer-title');
    return !!titleEl && titleEl.innerText === ip;
}

window.pingDevice = async function() {
    var ip = document.getElementById('drawer-title').innerText;
    if (!ip) return;

    // Mirrors rescanDevice's guard above, for the same reason.
    if (pingPollTargetIp && pingPollTargetIp !== ip) {
        window.setStatus("A ping of " + pingPollTargetIp + " is still running - wait for it to finish.", "orange");
        return;
    }

    var btn = document.getElementById('pingBtn');
    var original = btn ? btn.textContent : null;
    // Written inline as well as to setStatus: the sidebar's #status-text is easy to miss from here.
    var resultEl = document.getElementById('pingResult');
    function showResult(msg, cls) {
        if (!resultEl) return;
        resultEl.textContent = msg;
        resultEl.className = cls || '';
    }

    function finish(msg, cls) {
        if (pingPollTimer) { clearTimeout(pingPollTimer); pingPollTimer = null; }
        if (pingPollTargetIp === ip) pingPollTargetIp = null;
        if (btn) { btn.disabled = false; btn.textContent = original; }
        // Only paint inline if the drawer still shows this ping's device; setStatus is safe either way.
        if (isDrawerShowing(ip)) showResult(msg, cls);
        window.setStatus(msg, cls);
    }

    var jobId;
    try {
        if (btn) { btn.disabled = true; btn.textContent = 'Pinging...'; }
        pingPollTargetIp = ip;
        showResult('Pinging...', '');
        var resp = await fetch('/api/ping', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip: ip })
        });
        var result = await resp.json();
        if (resp.status === 409 && result.jobId) {
                // One ping slot server-side; only attach if the running job is our own device.
            if (result.ip !== ip) {
                finish("A ping of " + result.ip + " is already running - try again once it finishes.", "red");
                return;
            }
            jobId = result.jobId;
        } else if (!resp.ok) {
            finish("Could not ping " + ip + ": " + window.apiErrorText(resp, result), "red");
            return;
        } else {
            jobId = result.jobId;
        }
    } catch (e) {
        finish("Could not ping " + ip + ". " + window.requestFailureText(e), "red");
        return;
    }

    var pollStart = Date.now();
    var poll = async function() {
        // Stays above the server's own 20s hard timeout.
        if (Date.now() - pollStart > 25000) { finish("The ping of " + ip + " got no answer from the local server within 25 seconds. Check the Start-NetworkMapper.ps1 window is still running, then try again.", "red"); return; }

        var statusResp;
        try {
            statusResp = await fetch('/api/ping/status?jobId=' + encodeURIComponent(jobId));
        } catch (e) {
            finish("Lost contact with the local server during the ping of " + ip + ". Check the Start-NetworkMapper.ps1 window is still running, then try again.", "red");
            return;
        }

        if (statusResp.status === 404) {
            finish("The server no longer knows about this ping of " + ip + " (it was restarted, or the result expired). Click Ping to try again.", "red");
            return;
        }

        var status;
        try {
            status = await statusResp.json();
        } catch (e) {
            finish("Lost contact with the local server during the ping of " + ip + ". Check the Start-NetworkMapper.ps1 window is still running, then try again.", "red");
            return;
        }

        if (!statusResp.ok) {
            finish("Could not ping " + ip + ": " + window.apiErrorText(statusResp, status), "red");
            return;
        }
        if (status.status === 'timeout') {
            finish("Ping of " + ip + " timed out - no replies came back.", "red");
            return;
        }
        if (status.status === 'running') {
            pingPollTimer = setTimeout(() => { poll().catch(e => finish("Ping of " + ip + " stopped unexpectedly: " + window.requestFailureText(e) + " Try again.", "red")); }, 2000);
            return;
        }
        if (!status.ok) {
            finish("Could not ping " + ip + ": " + (status.reason || "the server gave no reason"), "red");
            return;
        }
        if (pingPollTimer) { clearTimeout(pingPollTimer); pingPollTimer = null; }
        if (pingPollTargetIp === ip) pingPollTargetIp = null;
        if (btn) { btn.disabled = false; btn.textContent = original; }
        if (status.alive) {
            var okMsg = "Reachable - " + status.received + " of " + status.sent + " replies, " + status.avgLatencyMs + " ms average";
            if (isDrawerShowing(ip)) showResult(okMsg, 'green');
            window.setStatus(ip + " is reachable: " + status.received + " of " + status.sent + " replies, " + status.avgLatencyMs + " ms average.", "green");
        } else {
            var failMsg = "No response - " + status.received + " of " + status.sent + " replies";
            if (isDrawerShowing(ip)) showResult(failMsg, 'red');
            window.setStatus(ip + " did not answer ping (" + status.received + " of " + status.sent + " replies). It may be down, unreachable from this PC, or blocking ICMP.", "red");
        }
    };
    // Unguarded, a throw in poll() escapes as an unhandled rejection and #pingBtn stays disabled.
    poll().catch(e => finish("Ping of " + ip + " stopped unexpectedly: " + window.requestFailureText(e) + " Try again.", "red"));
};

// Client-side port of Update-ClientIpCorrelation: a rescan only has that switch's own ARP table.
function correlateClientIps(topology) {
    var globalArpMap = new Map();
    topology.forEach(device => {
        window.asArray(device.ArpEntries).forEach(arp => {
            if (arp && arp.MAC && arp.IP) globalArpMap.set(arp.MAC, arp.IP);
        });
    });
    topology.forEach(device => {
        window.asArray(device.Clients).forEach(client => {
            if (client && client.IP === "Unknown" && globalArpMap.has(client.MAC)) {
                client.IP = globalArpMap.get(client.MAC);
            }
        });
    });
}

// True when the targeted snapshot is gone, so a late result is discarded rather than misplaced.
function isRescanTargetSnapshotGone(snapshots, targetSnapshot) {
    return !targetSnapshot || snapshots.indexOf(targetSnapshot) === -1;
}

// True only during mergeRescannedDevice's re-render - a background poll, not a user action.
var isMergeRerender = false;

// Merges into the snapshot active when the rescan STARTED. Never written back to disk: the file's
// password isn't retained, and immutability is load-bearing for Topology Diff and config compare.
window.mergeRescannedDevice = function(freshDevice, targetSnapshot) {
    if (!freshDevice || !freshDevice.DeviceIP) return false;
    if (isRescanTargetSnapshotGone(loadedSnapshots, targetSnapshot)) return false;

    var ip = String(freshDevice.DeviceIP);
    var topology = targetSnapshot.topology;

    freshDevice.TrueClients = window.asArray(freshDevice.Clients);
    freshDevice.RescannedAt = new Date().toISOString();

    var index = topology.findIndex(d => d && String(d.DeviceIP) === ip);
    if (index === -1) {
        topology.push(freshDevice); // was an "Unscanned Node" placeholder until now
    } else {
        topology[index] = freshDevice;
    }

    // dashboard.js memoises fleet totals per snapshot and diagnostics.js the whole rule evaluation, so
    // invalidate both where the topology changes.
    if (window.invalidateFleetTotalsCache) window.invalidateFleetTotalsCache(targetSnapshot);
    if (window.invalidateDiagnosticsCache) window.invalidateDiagnosticsCache(targetSnapshot);

    correlateClientIps(topology);

    // buildSearchIndex replaces snapshot.deviceByIp with a new Map, so re-point the module-level one.
    window.buildSearchIndex();
    if (activeSnapshotIndex >= 0 && loadedSnapshots[activeSnapshotIndex]) {
        deviceByIp = loadedSnapshots[activeSnapshotIndex].deviceByIp;
    }

    // Visible rows were rendered from PRE-merge values, so re-run the search. The box-content check
    // matters: re-running a half-typed unsubmitted query would overwrite what the user is reading.
    var searchBox = document.getElementById('globalSearch');
    if (searchBox && searchBox.value.trim() && window.performGlobalSearch
        && searchBox.value.trim().toLowerCase() === searchHighlightQuery) {
        window.performGlobalSearch();
    }

    // Below here is on-screen state, which reflects the ACTIVE snapshot only.
    var isActiveSnapshot = (activeSnapshotIndex >= 0 && loadedSnapshots[activeSnapshotIndex] === targetSnapshot);
    if (!isActiveSnapshot) return true;

    window.extractVlans();

    // Gated on the displayed IP: currentSelectedNodeData is null for an "Unscanned Node".
    var drawerIp = document.getElementById('drawer-title').innerText;
    var drawerOpen = document.getElementById('device-drawer').style.display !== 'none';
    if (drawerOpen && drawerIp === ip) {
        isMergeRerender = true;
        try {
            window.openRightDrawer(ip); // deviceByIp now resolves to freshDevice
        } finally {
            isMergeRerender = false;
        }
    }

    // Not a full rebuild, which would reset pan/zoom. A changed neighbor won't move edges until reload.
    if (window.refreshNodeVisual) window.refreshNodeVisual(ip);

    // No-op if Map was never opened, and doesn't reset its pan/zoom if it was.
    if (window.renderMapMarkers) window.renderMapMarkers();

    // The dashboard renders this topology separately and is only refreshed while it is visible.
    if (activeCenterView === 'analysis') window.refreshAnalysisDashboard();

    return true;
};

window.openRightDrawer = function(ip) {
    var previous = currentSelectedNodeData;
    currentSelectedNodeData = deviceByIp.get(String(ip));
    if (window.updateMapSelection) window.updateMapSelection(ip);
    // Opened from search/Map/a neighbour link, the diagram has no selection; a clustered node has none.
    if (typeof network !== 'undefined' && network && nodesDataset && nodesDataset.get(String(ip))) {
        network.selectNodes([String(ip)]);
    }
    // A port selection belongs to one device; a same-device reopen keeps it across a rescan merge.
    if (!previous || String(previous.DeviceIP) !== String(ip)) { selectedInterfacePort = null; focusedClient = null; }
    var panel = document.getElementById('device-drawer');
    var emptyNote = document.getElementById('device-empty');
    document.getElementById('drawer-title').innerText = ip;
    // "Hide from map", or the "Hidden from map" tag with Unhide (map-hidden.js).
    if (window.MapHidden) window.MapHidden.renderDrawer(String(ip));
    // Clear any stale "Reachable"/"No response" left from the previously open device.
    var pingResultEl = document.getElementById('pingResult');
    if (pingResultEl) { pingResultEl.textContent = ''; pingResultEl.className = ''; }

    // #rescanBtn/#pingBtn are shared, so a poll for another device would read as "stuck" here.
    var openIp = String(ip);
    if (rescanPollTargetIp && rescanPollTargetIp !== openIp) {
        var rescanBtn = document.getElementById('rescanBtn');
        if (rescanBtn) { rescanBtn.disabled = false; rescanBtn.textContent = 'Re-scan'; }
    }
    if (pingPollTargetIp && pingPollTargetIp !== openIp) {
        var pingBtn = document.getElementById('pingBtn');
        if (pingBtn) { pingBtn.disabled = false; pingBtn.textContent = 'Ping'; }
    }

    if (!currentSelectedNodeData) {
        document.getElementById('summary-content').innerHTML = `<div style="color:red; padding:20px;">No diagnostic data found (Unscanned Node).</div>`;
        // Every other tab still holds the PREVIOUS device's content, now mislabeled as this one's.
        var alarmsTbody = document.getElementById('alarms-tbody');
        if (alarmsTbody) alarmsTbody.innerHTML = `<tr><td colspan="3" style="text-align:center;">No active alarms</td></tr>`;
        var stackTbody = document.getElementById('stack-tbody');
        if (stackTbody) stackTbody.innerHTML = `<tr><td colspan="4" style="text-align:center;">No hardware data</td></tr>`;
        var neighborsTbody = document.getElementById('neighbors-tbody');
        if (neighborsTbody) neighborsTbody.innerHTML = `<tr><td colspan="4" style="text-align:center;">No LLDP neighbours recorded for this device.</td></tr>`;
        var interfacesTbody = document.getElementById('interfaces-tbody');
        if (interfacesTbody) interfacesTbody.innerHTML = `<tr><td colspan="4" style="text-align:center;">No interfaces were recorded for this device (it was not scanned, or "show interfaces" returned nothing).</td></tr>`;
        if (typeof window.renderChassisView === 'function') window.renderChassisView(null, null);
        var envBox = document.getElementById('environment-content');
        if (envBox) envBox.textContent = 'No environment readings: this device was not scanned.';
        if (window.PsnmChanges) window.PsnmChanges.renderDrawerSection(String(ip));
        var configContent = document.getElementById('config-content');
        if (configContent) configContent.textContent = 'No configuration backup available for this device.';
        var compareContainer = document.getElementById('configCompareContainer');
        if (compareContainer) compareContainer.style.display = 'none';
        var configDiffContent = document.getElementById('config-diff-content');
        if (configDiffContent) configDiffContent.style.display = 'none';
        if (configContent) configContent.style.display = '';
        configCompareTarget = null;
        panel.style.display = 'flex';
        emptyNote.style.display = 'none';
        return;
    }

    window.renderSummary();
    window.renderStack();
    window.renderEnvironment();
    window.renderNeighbors();
    window.renderInterfaces();
    window.renderConfig();

    panel.style.display = 'flex';
    emptyNote.style.display = 'none';
};

window.renderSummary = function() {
    var d = currentSelectedNodeData;
    var alarms = window.asArray(d.Alarms);
    var alarmsHtml = alarms.length > 0
        ? `<span class="badge red">${alarms.length} ACTIVE</span>`
        : `<span class="badge green">None</span>`;

    var rescannedHtml = d.RescannedAt
        ? `<div style="grid-column:1/-1; background:var(--warn-bg); color:var(--warn-text); padding:6px 12px; border-radius:4px; font-size:0.8rem; margin-bottom:4px;">
             Live rescan at ${esc(window.formatClockTime(Date.parse(d.RescannedAt), Date.now()))} - not saved to the snapshot file, this session only.
           </div>`
        : '';

    // Surfaced prominently so the mostly-empty fields below can't pass as a fully-scanned device.
    var scanStatusHtml = (d.ScanStatus && d.ScanStatus !== "Ok")
        ? `<div style="grid-column:1/-1; background:var(--danger-bg); color:var(--danger-text); border:1px solid var(--danger-border); padding:8px 12px; border-radius:4px; font-size:0.85rem; margin-bottom:4px;">
             <b>Scan ${esc(d.ScanStatus)}</b>${window.scanStatusMeaning(d.ScanStatus) ? ` &mdash; ${esc(window.scanStatusMeaning(d.ScanStatus))}` : ''}${d.ScanError ? `<br><span style="font-family:monospace; font-size:0.78rem;">${esc(d.ScanError)}</span>` : ''}<br>The data below may be incomplete or stale.
           </div>`
        : '';

    var html = `
        ${scanStatusHtml}
        ${rescannedHtml}
        <div class="summary-item"><label>Hostname</label><div>${esc(d.Hostname) || 'N/A'}</div></div>
        <div class="summary-item"><label>IP Address</label><div>${esc(d.DeviceIP) || 'N/A'}</div></div>
        <div class="summary-item"><label>Junos OS</label><div>${esc(d.JunosVersion) || 'N/A'}</div></div>
        <div class="summary-item"><label>Gateway</label><div>${esc(d.Gateway) || 'N/A'}</div></div>
        <div class="summary-item"><label>Connected Neighbors</label><div>${window.asArray(d.Neighbors).length} Switches</div></div>
        <div class="summary-item"><label>Uptime</label><div>${esc(d.Uptime) || 'N/A'}</div></div>
        <div class="summary-item"><label>Last Configured</label><div>${esc(d.LastConfigured) || 'N/A'} by ${esc(d.LastConfiguredBy) || 'N/A'}</div></div>
        <div class="summary-item"><label>RE CPU / Memory</label><div>${esc(d.MasterCpuUtilization) || 'N/A'} / ${esc(d.MasterMemoryUtilization) || 'N/A'}</div></div>
        <div class="summary-item"><label>Chassis Alarms</label><div>${alarmsHtml}</div></div>
    `;
    document.getElementById('summary-content').innerHTML = html;
    if (window.PsnmChanges) window.PsnmChanges.renderDrawerSection(String(d.DeviceIP));

    var alarmsTbody = document.getElementById('alarms-tbody');
    if (alarmsTbody) {
        alarmsTbody.innerHTML = alarms.length > 0
            ? alarms.map(a => `<tr>
                <td><span class="badge ${String(a.Class).toLowerCase() === 'major' ? 'red' : 'accent'}">${esc(a.Class)}</span></td>
                <td>${esc(a.Time)}</td>
                <td>${esc(a.Description)}</td>
              </tr>`).join('')
            : `<tr><td colspan="3" style="text-align:center;">No active alarms</td></tr>`;
    }
};

window.renderStack = function() {
    var tbody = document.getElementById('stack-tbody');
    var html = "";
    var stackMembers = window.asArray(currentSelectedNodeData.StackMembers);
    if (stackMembers.length > 0) {
        stackMembers.forEach(sm => {
            var roleBadge = String(sm.Role).includes("Master") ? "green" : (String(sm.Role).includes("Backup") ? "accent" : "gray");
            html += `<tr>
                <td><b>${esc(sm.FPC) || "?"}</b></td>
                <td><span class="badge ${roleBadge}">${esc(sm.Role) || "?"}</span></td>
                <td>${esc(sm.Model) || "?"}</td>
                <td style="font-family:monospace;">${esc(sm.Serial) || "?"}</td>
            </tr>`;
        });
    }
    tbody.innerHTML = html || `<tr><td colspan="4" style="text-align:center;">No hardware data</td></tr>`;
};

window.renderNeighbors = function() {
    var tbody = document.getElementById('neighbors-tbody');
    var html = "";
    var neighborRows = window.asArray(currentSelectedNodeData.Neighbors);
    if (neighborRows.length > 0) {
        neighborRows.forEach(n => {
            html += `<tr>
                <td><b>${esc(n.LocalPort) || "?"}</b></td>
                <td>${esc(n.Hostname) || "Unknown"}<br><span style="font-family:monospace; color:var(--text-muted); font-size:0.75rem;">${n.Reachable === false ? "no management address" : (esc(n.ManagementIP) || "Unknown")}</span></td>
                <td>${esc(n.RemotePort) || "?"}</td>
                <td style="font-style:italic; color:var(--text-muted);">${esc(n.Description)}</td>
            </tr>`;
        });
    }
    tbody.innerHTML = html || `<tr><td colspan="4" style="text-align:center;">No LLDP neighbours recorded for this device.</td></tr>`;
};

// Not reset by openRightDrawer, so a chosen sort persists across devices.
var interfaceSortState = { column: null, dir: 1 };

// One comparator per data-sort-key, each ASCENDING; sortInterfacesBy applies the direction.
var INTERFACE_SORT_COMPARATORS = {
    port: (a, b) => String(a.Port || '').localeCompare(String(b.Port || ''), undefined, { numeric: true, sensitivity: 'base' }),
    // Third argument is renderInterfaces' classification map; ties fall back to port order.
    type: (a, b, typeOf) => ((typeOf && typeOf.get(a) ? typeOf.get(a).order : 9) - (typeOf && typeOf.get(b) ? typeOf.get(b).order : 9)) || INTERFACE_SORT_COMPARATORS.port(a, b),
    state: (a, b) => `${a.Admin}/${a.Link}`.localeCompare(`${b.Admin}/${b.Link}`, undefined, { sensitivity: 'base' }),
    description: (a, b) => String(a.Desc || '').localeCompare(String(b.Desc || ''), undefined, { sensitivity: 'base' }),
};

window.sortInterfacesBy = function(column) {
    if (interfaceSortState.column === column) {
        interfaceSortState.dir *= -1;
    } else {
        interfaceSortState.column = column;
        interfaceSortState.dir = 1;
    }
    window.renderInterfaces();
};

function updateInterfaceSortArrows() {
    Object.keys(INTERFACE_SORT_COMPARATORS).forEach(col => {
        var el = document.getElementById('sort-arrow-' + col);
        if (!el) return;
        el.textContent = (interfaceSortState.column !== col) ? '' : (interfaceSortState.dir === 1 ? '▲' : '▼');
    });
}

// Bare name of the port highlighted in both the front panel and the table, or null. One per device.
var selectedInterfacePort = null;

// The client a search pick landed on, lit inside its expanded port: { mac (bare hex), ip, port }, or
// null. Kept by identity rather than as the object, so a rescan merge's fresh client rows still match.
var focusedClient = null;

function isFocusedClient(c) {
    if (!focusedClient || !c) return false;
    if (window.normalizePort(c.Port) !== focusedClient.port) return false;
    if (focusedClient.mac) return window.macHex(c.MAC) === focusedClient.mac;
    return !!focusedClient.ip && String(c.IP) === focusedClient.ip;
}

// A chassis click on a down port turns off "Hide Inactive Ports" first and scrolls the row in.
// opts.client (search only): the client to light inside the expanded port.
window.selectInterfacePort = function(port, opts) {
    opts = opts || {};
    // A search/drill-down navigation sets the selection outright; clicks toggle it.
    var fromNav = opts.source === 'search';
    selectedInterfacePort = (!fromNav && selectedInterfacePort === port) ? null : port;
    // Any other selection means the user has moved on from the search hit.
    focusedClient = (fromNav && opts.client && selectedInterfacePort) ? {
        port: selectedInterfacePort,
        mac: window.macHex(opts.client.MAC),
        ip: opts.client.IP ? String(opts.client.IP) : null,
    } : null;
    if (selectedInterfacePort && (opts.source === 'chassis' || fromNav)) {
        var hideDownEl = document.getElementById('hideDownPorts');
        var intf = window.asArray(currentSelectedNodeData && currentSelectedNodeData.Interfaces)
            .find(i => i && String(i.Port) === selectedInterfacePort);
        if (hideDownEl && hideDownEl.checked && intf && String(intf.Link).toLowerCase() !== "up") hideDownEl.checked = false;
    }
    window.renderInterfaces();
    if (selectedInterfacePort && (opts.source === 'chassis' || fromNav)) {
        // The lit client when there is one - on a busy port the port row can be screens above it.
        var row = document.querySelector('#interfaces-tbody tr.client-focus')
            || document.querySelector('#interfaces-tbody tr.intf-row.selected');
        if (row) row.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
};

// Port modes from the captured config, bare port -> 'trunk'|'access', memoised: the config is large.
var portModeCache = new WeakMap();
function buildPortModes(device) {
    if (!device) return new Map();
    if (portModeCache.has(device)) return portModeCache.get(device);
    var modes = new Map();
    var re = /^set interfaces (\S+) unit \d+ family ethernet-switching (?:interface-mode|port-mode) (trunk|access)\b/gm;
    var m, cfg = String(device.Configuration || '');
    while ((m = re.exec(cfg)) !== null) modes.set(window.normalizePort(m[1]), m[2]);
    portModeCache.set(device, modes);
    return modes;
}

// Precedence: shutdown, then Trunk (LLDP switch or configured trunk), then Access. `order` sorts.
function classifyInterface(intf, ctx) {
    var port = window.normalizePort(intf.Port);
    var adminUp = String(intf.Admin).toLowerCase() === "up", linkUp = String(intf.Link).toLowerCase() === "up";
    var neighbor = ctx.neighborsByPort.get(port);
    var clients = ctx.clientsByPort.get(port) || [];
    if (!adminUp) return { kind: 'shutdown', label: 'Shutdown', badge: 'gray', detailHtml: '<span class="intf-type-detail">admin down</span>', order: 3 };
    if (neighbor || ctx.modeByPort.get(port) === 'trunk') {
        var who = neighbor ? esc(neighbor.Hostname && neighbor.Hostname !== 'Unknown' ? neighbor.Hostname : neighbor.ManagementIP) + (neighbor.RemotePort && neighbor.RemotePort !== 'Unknown' ? ' <span class="intf-remote">' + esc(neighbor.RemotePort) + '</span>' : '') : 'no LLDP neighbor';
        return { kind: 'trunk', label: neighbor ? 'Trunk' : 'Trunk (config)', badge: 'accent', detailHtml: '<span class="intf-type-detail">' + who + '</span>', order: 0 };
    }
    if (clients.length) {
        var macs = clients.map(c => String(c.MAC || '').toUpperCase()).filter(Boolean);
        var shown = macs.slice(0, 2).map(mac => `<span class="intf-mac">${esc(mac)}</span>`).join('');
        var more = macs.length > 2 ? `<span class="intf-more">+${macs.length - 2}</span>` : '';
        return { kind: 'access', label: 'Access', badge: 'green', detailHtml: shown + more, order: 1 };
    }
    return { kind: 'access-idle', label: 'Access', badge: linkUp ? 'green' : 'gray', detailHtml: `<span class="intf-type-detail">${linkUp ? 'no clients learned' : 'no link'}</span>`, order: 2 };
}

// Resolves a search target's `{client}` (a MAC, IP or 802.1X user, optionally with the `{port}` it was
// seen on) to that client row of the device, or null. A MAC compares in any spelling; the port, when
// given, wins over another row with the same value elsewhere on the device.
window.focusClientFor = function(device, focus) {
    if (!device || !focus || !focus.client) return null;
    var clients = window.asArray(device.TrueClients).filter(c => c);
    var wantPort = focus.port ? window.normalizePort(focus.port) : null;
    if (wantPort) {
        var onPort = clients.filter(c => window.normalizePort(c.Port) === wantPort);
        if (onPort.length) clients = onPort.concat(clients.filter(c => onPort.indexOf(c) === -1));
    }
    var q = String(focus.client).toLowerCase();
    var qMac = window.macHex(q);
    var hit = qMac && qMac.length === 12 ? clients.find(c => window.macHex(c.MAC) === qMac) : null;
    if (!hit) hit = clients.find(c => [c.IP, c.MAC, c.Dot1x_User].some(v => v && String(v).toLowerCase() === q));
    if (!hit) hit = clients.find(c => [c.IP, c.MAC, c.Dot1x_User].some(v => v && String(v).toLowerCase().includes(q)));
    return hit || null;
};

// Resolves a search target to its bare port: `{port}`, or `{client}` matched against clients.
window.focusPortFor = function(device, focus) {
    if (!device || !focus) return null;
    if (focus.port) return window.normalizePort(focus.port);
    var hit = window.focusClientFor(device, focus);
    return hit ? window.normalizePort(hit.Port) : null;
};

// The one place the interfaces table's filter and sort are decided - the table, the CSV export and
// the print report all read it, so they cannot disagree. Reads the live controls, so never cached.
// opts.keepClient(c): a client kept whatever the VLAN filter says (the search hit being shown).
window.buildInterfaceView = function(device, opts) {
    var hideDown = document.getElementById('hideDownPorts').checked;
    var vlanFilter = document.getElementById('vlanFilter').value;

    var clientsByPort = new Map();
    var clients = window.asArray(device.TrueClients).slice();
    if (vlanFilter !== "ALL") {
        var keepClient = opts && opts.keepClient;
        clients = clients.filter(c => String(c.VLAN_Tag) === vlanFilter.toString() || (keepClient && keepClient(c)));
    }
    clients.sort((a, b) => window.compareClientIps(a.IP, b.IP));
    clients.forEach(c => {
        var key = window.normalizePort(c.Port);
        if (!clientsByPort.has(key)) clientsByPort.set(key, []);
        clientsByPort.get(key).push(c);
    });
    var neighborsByPort = new Map();
    window.asArray(device.Neighbors).forEach(n => { if (n && n.LocalPort && n.LocalPort !== 'Unknown') neighborsByPort.set(window.normalizePort(n.LocalPort), n); });
    var ctx = { clientsByPort: clientsByPort, neighborsByPort: neighborsByPort, modeByPort: buildPortModes(device) };

    var rows = window.asArray(device.Interfaces).filter(intf => {
        if (!intf.Port || String(intf.Port).includes('.')) return false;
        if (hideDown && String(intf.Link).toLowerCase() !== "up") return false;
        return true;
    });
    var typeOf = new Map(rows.map(intf => [intf, classifyInterface(intf, ctx)]));

    if (interfaceSortState.column && INTERFACE_SORT_COMPARATORS[interfaceSortState.column]) {
        var cmp = INTERFACE_SORT_COMPARATORS[interfaceSortState.column];
        rows.sort((a, b) => interfaceSortState.dir * cmp(a, b, typeOf));
    } else {
        // Down ports first, longest-inactive first; up/up pairs return 0 and the sort is stable.
        rows.sort((a, b) => {
            var aDown = String(a.Link).toLowerCase() !== "up", bDown = String(b.Link).toLowerCase() !== "up";
            if (aDown !== bDown) return aDown ? -1 : 1;
            if (!aDown) return 0;
            var av = a.LastFlappedSeconds, bv = b.LastFlappedSeconds;
            if (av === null || av === undefined) return (bv === null || bv === undefined) ? 0 : 1;
            if (bv === null || bv === undefined) return -1;
            return bv - av;
        });
    }
    return { rows: rows, typeOf: typeOf, ctx: ctx, vlanFilter: vlanFilter, hideDown: hideDown };
};

// formatAge phrases an elapsed time as an age - "784 days ago" - and every reader of the value below
// labels it "Inactive for", where that reads "Inactive for 784 days ago". The column wants the bare
// interval, so the age's phrasing is stripped here rather than in formatAge, which other callers
// (the capture-age badge) want as an age.
window.durationWords = function(ms) {
    var age = window.formatAge(ms);
    return age === 'just now' ? 'less than a minute' : String(age).replace(/ ago$/, '');
};

// A down port with no LastFlappedSeconds ("Never", or not reported) is Unknown rather than 0.
window.inactiveForText = function(intf) {
    if (String(intf.Link).toLowerCase() === "up") return "-";
    var secs = intf.LastFlappedSeconds;
    return (secs === null || secs === undefined) ? "Unknown" : window.durationWords(secs * 1000);
};

// ---- Rule findings on a port (the engine lives in diagnostics.js, section 3) ----

// Info is neutral blue, not green: green reads as "all clear", and an Info finding is still a finding.
var FINDING_TIER = { error: 'crit', warning: 'warn', info: 'neutral' };
var FINDING_TIER_RANK = { crit: 3, warn: 2, neutral: 1 };

// Every finding on one device, the single place the rest of the UI asks. Nothing here evaluates
// rules: diagnosticsFindingsFor answers out of an evaluation memoised per snapshot, and its index is
// keyed by port - a device-scoped finding is only reachable with a null port and a port's findings
// only under that port's own name, so both are asked for and merged on the finding's own key. An
// absent helper, an unloaded snapshot, or a throw from a partly-initialised engine all degrade to
// "no findings": the interfaces table and the diagram must still draw.
window.deviceFindings = function(device) {
    if (!device || typeof window.diagnosticsFindingsFor !== 'function') return [];
    if (typeof loadedSnapshots === 'undefined' || !loadedSnapshots) return [];
    var snapshot = loadedSnapshots[activeSnapshotIndex];
    if (!snapshot) return [];
    var ip = String(device.DeviceIP);
    var out = [], seen = new Set();
    function ask(port) {
        var list;
        try { list = window.diagnosticsFindingsFor(snapshot, ip, port); } catch (e) { return; }
        (list || []).forEach(function (finding) {
            if (!finding) return;
            var key = finding.key || (finding.ruleId + '|' + finding.deviceIp + '|' + finding.port);
            if (seen.has(key)) return;
            seen.add(key);
            out.push(finding);
        });
    }
    ask(null);
    window.asArray(device.Interfaces).forEach(function (intf) { if (intf && intf.Port) ask(String(intf.Port)); });
    return out;
};

// Bare port -> findings. A rule anchor can carry a logical unit; the table's rows never do.
function groupFindingsByPort(findings) {
    var byPort = new Map();
    (findings || []).forEach(function (finding) {
        if (!finding || finding.port === null || finding.port === undefined) return;
        var key = window.normalizePort(finding.port);
        if (!byPort.has(key)) byPort.set(key, []);
        byPort.get(key).push(finding);
    });
    return byPort;
}

// The collapsed row has space for one badge, so it speaks for the worst finding on the port; the
// detail strip below lists every one of them.
function worstFindingTier(findings) {
    var worst = null;
    (findings || []).forEach(function (finding) {
        var tier = finding && FINDING_TIER[finding.severity];
        if (tier && (!worst || FINDING_TIER_RANK[tier] > FINDING_TIER_RANK[worst])) worst = tier;
    });
    return worst;
}

// Deliberately not diagnostics.js's own evidenceText: that one is private to the rules screen.
function findingEvidenceText(evidence) {
    if (evidence === null || evidence === undefined) return '';
    return Object.keys(evidence).map(function (key) {
        var value = evidence[key];
        if (value === null || value === undefined) return key + ': null';
        // An array of records - dot1x supplicants, MAC-table rows - stringifies to [object Object],
        // which is the one thing the evidence line must never say.
        if (Array.isArray(value)) {
            if (!value.length) return key + ': []';
            return key + ': ' + value.map(function (entry) {
                return entry && typeof entry === 'object' ? JSON.stringify(entry) : String(entry);
            }).join(', ');
        }
        if (typeof value === 'object') return key + ': ' + JSON.stringify(value);
        return key + ': ' + value;
    }).join('  ·  ');
}

function portFindingBadge(findings) {
    var tier = worstFindingTier(findings);
    if (!tier) return '';
    var text = window.FindingText;
    var ctx = window.findingTextContext ? window.findingTextContext() : undefined;
    var tip = findings.length + ' problem' + (findings.length === 1 ? '' : 's') + ' found on this port:\n'
        + findings.map(f => '- ' + (text ? text.summary(f, ctx) : f.title)).join('\n')
        + '\nOpen the port for details.';
    return `<span class="diag-badge diag-badge-port tier-${tier}" title="${esc(tip)}" aria-label="${esc(findings.length + ' problem' + (findings.length === 1 ? '' : 's') + ' found on this port')}">${findings.length}</span>`;
}

var FINDING_SEVERITY_WORD = { error: 'Error', warning: 'Warning', info: 'Info' };

// Junos "show spanning-tree interface" state codes, in words, with what each means for traffic.
var STP_STATE_WORD = { FWD: 'FWD - forwarding', BLK: 'BLK - blocking', LRN: 'LRN - learning', LRN_: 'LRN - learning', LST: 'LST - listening', DIS: 'DIS - disabled' };
var STP_STATE_HELP = {
    FWD: 'Forwarding: spanning tree lets traffic through this port.',
    BLK: 'Blocking: spanning tree is holding this port shut to prevent a loop, or the link is down. No traffic passes.',
    LRN: 'Learning: the port is coming up and learning MAC addresses; it will forward shortly.',
    LST: 'Listening: the port is coming up; it does not pass traffic yet.',
    DIS: 'Disabled: spanning tree is not running on this port, or the port is shut down.',
};

// "ON (8.2W)" / "OFF (0.0W)" / "Unknown" as the switch reports it, in words.
function poeText(value) {
    if (!value || value === 'Unknown') return 'not reported';
    var m = /^\s*(ON|OFF)\s*\(([\d.]+)\s*W\)\s*$/i.exec(String(value));
    if (!m) return String(value);
    return m[1].toUpperCase() === 'ON' ? 'On, drawing ' + m[2] + ' W' : 'Off';
}

function portFindingsDetail(findings) {
    if (!findings || !findings.length) return '';
    var text = window.FindingText;
    var ctx = window.findingTextContext ? window.findingTextContext() : undefined;
    return `<div class="intf-detail-wide"><label>Problems found</label><div class="diag-port-findings">`
        + findings.map(finding => {
            var tier = FINDING_TIER[finding.severity] || 'neutral';
            // stopPropagation: the row this sits under toggles the port on click.
            var handler = 'event.preventDefault(); event.stopPropagation(); window.showDiagnosticsRule('
                + JSON.stringify(String(finding.ruleId)) + ');';
            var summary = text ? text.summary(finding, ctx) : finding.title;
            var hint = text ? text.hint(finding.ruleId) : '';
            var details = text ? text.details(finding) : [];
            var detailText = details.length
                ? details.map(d => d.label + ': ' + d.value).join('  ·  ')
                : findingEvidenceText(finding.evidence);
            var word = FINDING_SEVERITY_WORD[finding.severity] || 'Info';
            return `<div class="diag-port-finding tier-${tier}">`
                + `<span class="sev-pill sev-${esc(finding.severity || 'info')}">${esc(word)}</span> `
                + `<span class="diag-port-summary">${esc(summary)}</span>`
                + (hint ? `<span class="diag-port-hint"><b>What to check:</b> ${esc(hint)}</span>` : '')
                + (detailText ? `<span class="diag-port-evidence">${esc(detailText)}</span>` : '')
                + `<a href="#" class="diag-port-rule" onclick="${esc(handler)}" title="Open the Diagnostics tab at this check (${esc(finding.ruleId)})">See every port with this problem</a>`
                + `</div>`;
        }).join('')
        + `</div></div>`;
}

// The selected row expands into a detail strip plus its client rows, one port at a time.
window.renderInterfaces = function() {
    var tbody = document.getElementById('interfaces-tbody');
    var daisyChains = window.detectDaisyChains(currentSelectedNodeData);
    var encryptorPorts = window.detectEncryptorPorts(currentSelectedNodeData);
    var accessPointPorts = window.detectAccessPointPorts(currentSelectedNodeData);
    var html = "";

    var view = window.buildInterfaceView(currentSelectedNodeData, { keepClient: isFocusedClient });
    var ctx = view.ctx, clientsByPort = ctx.clientsByPort, neighborsByPort = ctx.neighborsByPort;
    var vlanFilter = view.vlanFilter;
    var findingsByPort = groupFindingsByPort(window.deviceFindings(currentSelectedNodeData));

    if (currentSelectedNodeData.Interfaces) {
        var rows = view.rows, typeOf = view.typeOf;
        // A client learned on a port the interface list does not carry (not captured, or a logical
        // name) still gets a row to open under, so a search pick never lands on nothing.
        if (selectedInterfacePort && clientsByPort.has(selectedInterfacePort)
            && !rows.some(intf => String(intf.Port) === selectedInterfacePort)) {
            var stub = { Port: selectedInterfacePort, Admin: 'up', Link: 'unknown', Desc: 'not in the captured interface list' };
            rows = rows.concat([stub]);
            typeOf.set(stub, classifyInterface(stub, ctx));
        }

        rows.forEach(intf => {
            var portName = String(intf.Port);
            var selected = portName === selectedInterfacePort;
            var type = typeOf.get(intf);
            var linkBadge = String(intf.Link).toLowerCase() === "up" ? "green" : "red";
            var chain = daisyChains.get(window.normalizePort(intf.Port));
            var ine = encryptorPorts.get(window.normalizePort(intf.Port));
            var wap = accessPointPorts.get(window.normalizePort(intf.Port));
            var desc = (intf.Desc && intf.Desc !== 'Unknown') ? intf.Desc : '';
            var portFindings = findingsByPort.get(window.normalizePort(intf.Port)) || [];

            html += `<tr class="intf-row${selected ? ' selected' : ''}" data-port="${esc(portName)}" tabindex="0" role="button" aria-pressed="${selected}" onclick="window.selectInterfacePort(this.dataset.port, {source:'table'})" onkeydown="window.activateOnKey(event, () => window.selectInterfacePort(this.dataset.port, {source:'table'}))">
                <td><span class="intf-chev">&#9656;</span><b>${esc(intf.Port)}</b>${portFindingBadge(portFindings)}${desc ? `<span class="intf-desc-inline" title="${esc(desc)}">${esc(desc)}</span>` : ''}</td>
                <td class="intf-type"><span class="badge ${type.badge}">${type.label}</span>${type.detailHtml}${chain ? ' ' + window.renderDaisyChainBadge(chain) : ''}${ine ? ' ' + window.renderEncryptorBadge(ine) : ''}${wap ? ' ' + window.renderAccessPointBadge(wap) : ''}</td>
                <td><span class="badge ${linkBadge}">${esc(intf.Admin)}/${esc(intf.Link)}</span></td>
                <td class="intf-desc" title="${esc(desc)}">${esc(desc)}</td>
            </tr>`;

            if (!selected) return;

            var stpBadge = String(intf.STP) === "FWD" ? "green" : (String(intf.STP) === "BLK" ? "red" : "gray");
            var stpCode = String(intf.STP || '').toUpperCase();
            var stpTip = STP_STATE_HELP[stpCode] || 'Spanning-tree state as reported by "show spanning-tree interface".';
            var poeTxt = poeText(intf.PoE);
            var inactiveFor = window.inactiveForText(intf);
            // "Inactive for" above is the age of the LAST FLAPPED stamp, which is a link-transition
            // timestamp and answers a different question: at boot every connected port transitions once
            // and then never again. This is the counter-derived answer, with its own bound.
            var lastUsed = window.portLastUsed
                ? window.portLastUsed(currentSelectedNodeData.DeviceIP, intf.Port) : null;
            var lastUsedCell = lastUsed
                ? `<span title="${esc(lastUsed.evidence.map(e => e.source + ': ' + e.detail).concat(lastUsed.caveats).join('\n'))}">`
                  + window.lastUsedText(lastUsed) + `</span>`
                : '-';
            var neighbor = neighborsByPort.get(window.normalizePort(intf.Port));
            var portClients = clientsByPort.get(window.normalizePort(intf.Port)) || [];
            html += `<tr class="intf-detail"><td colspan="4"><div class="intf-detail-grid">
                <div><label>STP</label><span class="badge ${stpBadge}" title="${esc(stpTip)}">${esc(STP_STATE_WORD[stpCode] || intf.STP || 'not reported')}</span></div>
                <div><label title="Power over Ethernet">PoE</label>${esc(poeTxt)}</div>
                <div><label>Inactive for</label>${esc(inactiveFor)}</div>
                <div><label>Last used</label>${lastUsedCell}</div>
                <div><label>Port mode</label>${esc(ctx.modeByPort.get(window.normalizePort(intf.Port)) || (neighbor ? 'trunk (LLDP)' : 'unknown'))}</div>
                ${neighbor ? `<div><label>LLDP neighbour</label>${esc(neighbor.Hostname || 'Unknown')} <span class="intf-remote">${esc(neighbor.ManagementIP || '')} ${esc(neighbor.RemotePort || '')}</span></div>` : ''}
                <div class="intf-detail-wide"><label>Description</label>${desc ? esc(desc) : '<span class="intf-type-detail">none configured</span>'}</div>
                <div class="intf-detail-wide"><label>Clients</label>${portClients.length ? portClients.length + ' learned on this port' + (vlanFilter !== "ALL" ? ' (VLAN filter applied)' : '') : '<span class="intf-type-detail">none learned</span>'}</div>
                ${portFindingsDetail(portFindings)}
            </div></td></tr>`;
            portClients.forEach((c, i) => { html += renderClientSubRow(c, daisyChains, accessPointPorts, i === portClients.length - 1); });
        });
    }
    tbody.innerHTML = html || `<tr><td colspan="4" style="text-align:center;">No interfaces were recorded for this device (it was not scanned, or "show interfaces" returned nothing).</td></tr>`;
    updateInterfaceSortArrows();
    if (typeof window.renderChassisView === 'function') window.renderChassisView(currentSelectedNodeData, selectedInterfacePort);

    // Skipped on a merge re-render, so a background rescan can't yank the user's scroll position.
    if ((searchHighlightQuery || focusedClient) && !isMergeRerender) {
        var highlightedEl = tbody.querySelector('.client-focus') || tbody.querySelector('.csr-match');
        if (highlightedEl) highlightedEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
};

// One client, nested under its expanded port: indented on a tree rule so it reads as that port's.
// `isLast` closes the rule. A search match is lit; the client a search pick opened is lit and ringed.
function renderClientSubRow(c, daisyChains, accessPointPorts, isLast) {
    var isFocused = isFocusedClient(c);
    var isHighlighted = isFocused || window.clientMatchesQuery(c, searchHighlightQuery);
    var rowClass = 'client-subrow' + (isLast ? ' last' : '') + (isHighlighted ? ' csr-match' : '') + (isFocused ? ' client-focus' : '');

    var dotUserStr = (c.Dot1x_User && c.Dot1x_User !== "Unknown") ? esc(c.Dot1x_User) : "None";
    var dotStateColor = (c.Dot1x_State && String(c.Dot1x_State).includes('Auth')) ? 'var(--success-text)' : (c.Dot1x_State !== "Unknown" ? 'var(--danger-text)' : 'var(--text-muted)');
    var dotStateStr = c.Dot1x_State !== "Unknown" ? ` <span style="font-size:0.7rem; color:${dotStateColor};">(${esc(c.Dot1x_State)})</span>` : "";
    var descStr = (c.PortDesc && c.PortDesc !== "Unknown") ? `<span style="color:var(--text-dim);">${esc(c.PortDesc)}</span>` : "";
    var typeClass = String(c.Type).toLowerCase().startsWith('dynamic') ? 'dynamic' : 'static';
    var typeStr = (c.Type && c.Type !== "Unknown") ? `<span class="type-badge ${typeClass}">${esc(c.Type)}</span>` : "";

    var vendorInfo = window.lookupVendor(c.MAC);
    var vendorStr = vendorInfo.vendor
        ? `<span class="vendor-tag vendor-${vendorInfo.category.toLowerCase().replace('/', '-')}" title="Category: ${esc(vendorInfo.category)}">${esc(vendorInfo.vendor)}</span>`
        : "";

    var chain = daisyChains.get(window.normalizePort(c.Port));
    var daisyStr = chain ? window.renderDaisyChainBadge(chain) : "";

    // Per-client, not per-port: on a shared port the flag belongs to the MAC that earned it.
    var ineStr = vendorInfo.category === 'Crypto/INE' ? window.renderEncryptorBadge([c]) : "";

    // Only the AP's own chassis MAC, never the wireless clients bridged behind it. The chassis ID is
    // often a radio MAC offset from the wired one, so this silently misses; the port row still flags.
    var apNeighbors = (accessPointPorts && accessPointPorts.get(window.normalizePort(c.Port))) || null;
    var apMatch = apNeighbors ? apNeighbors.filter(n => String(n.MacAddress || '').toLowerCase() === String(c.MAC || '').toLowerCase()) : [];
    var wapStr = apMatch.length ? window.renderAccessPointBadge(apMatch) : "";

    return `<tr class="${rowClass}"${isFocused ? ' aria-current="true"' : ''}><td colspan="4"><div class="client-subrow-inner">
        <span class="csr-identity">${esc(c.IP)}</span>
        <span class="csr-mac">${esc(String(c.MAC).toUpperCase())}</span>
        ${vendorStr}
        <span class="badge" style="background:var(--primary);">VLAN ${esc(window.formatVlanTag(c.VLAN_Tag))}</span>
        ${typeStr}
        <span><b>${dotUserStr}</b>${dotStateStr}</span>
        ${descStr}
        ${daisyStr}
        ${ineStr}
        ${wapStr}
    </div></td></tr>`;
}

function csvEscapeField(val) {
    var s = (val === null || val === undefined) ? '' : String(val);
    // Device-supplied text reaching a spreadsheet as a formula: quoting doesn't help (the sheet
    // strips it, then evaluates), so prefix an apostrophe. A lone '-' is our own placeholder.
    if (/^[=+@\t\r]|^-(?!$)/.test(s)) { s = "'" + s; }
    if (/[",\r\n]/.test(s)) { s = '"' + s.replace(/"/g, '""') + '"'; }
    return s;
}

function downloadCsv(filename, rows) {
    var csv = rows.map(row => row.map(csvEscapeField).join(',')).join('\r\n');
    downloadBlob(filename, csv, 'text/csv;charset=utf-8;');
}

function downloadBlob(filename, content, mimeType) {
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// The config backup is stored verbatim; this tab displays and exports it as-is.
window.renderConfig = function() {
    var el = document.getElementById('config-content');
    if (!el) return;
    var config = currentSelectedNodeData && currentSelectedNodeData.Configuration;
    el.textContent = (config && config !== "Unknown") ? config : "No configuration backup available for this device.";
    window.populateConfigCompareSelect();
};

// Config diff against the SAME device in another snapshot (<select>) or a DIFFERENT one (search).
var configCompareTarget = null; // {idx, ip} being diffed against, or null

// snapshot index -> that snapshot's DeviceIP for the open device, which differs if renumbered.
var sameDeviceIpByIdx = {};

// (a) only. Bounded to one entry per other snapshot, so a plain select suffices here.
window.populateConfigCompareSelect = function() {
    var container = document.getElementById('configCompareContainer');
    var select = document.getElementById('configCompareSelect');
    var searchInput = document.getElementById('configCompareSearch');
    var searchResults = document.getElementById('configCompareSearchResults');
    if (!container || !select) return;

    // Survives a merge re-render; re-validated because the rescan may have renamed the other device.
    var preservedTarget = (isMergeRerender && configCompareTarget) ? configCompareTarget : null;

    configCompareTarget = null;
    sameDeviceIpByIdx = {};
    if (searchInput) searchInput.value = '';
    if (searchResults) searchResults.innerHTML = '';

    var d = currentSelectedNodeData;
    var hasOwnConfig = d && d.Configuration && d.Configuration !== "Unknown";

    if (!hasOwnConfig) {
        container.style.display = 'none';
        document.getElementById('config-diff-content').style.display = 'none';
        document.getElementById('config-content').style.display = '';
        return;
    }

    // Matched by identity, not literal IP, so a renumbered device still shows as "this same device".
    var identity = window.resolveDeviceIdentity(d);
    var sameDeviceOptions = [];
    loadedSnapshots.forEach((snap, idx) => {
        if (idx === activeSnapshotIndex) return;
        var other = (snap.topology || []).find(dev => dev && dev.DeviceIP && window.resolveDeviceIdentity(dev) === identity);
        if (other && other.Configuration && other.Configuration !== "Unknown") {
            sameDeviceIpByIdx[idx] = String(other.DeviceIP);
            var snapTs = window.parseTimestampMs(snap.scanTimestamp);
            sameDeviceOptions.push({
                idx: idx,
                ts: snapTs !== null ? snapTs : 0,
                label: snapTs !== null ? window.formatDateTime(snapTs) : snap.sourceFile,
            });
        }
    });
    sameDeviceOptions.sort((a, b) => b.ts - a.ts); // most recent other capture first

    select.innerHTML = '<option value="">-- Raw config only --</option>'
        + sameDeviceOptions.map(o => `<option value="${o.idx}">${esc(o.label)}</option>`).join('');
    select.value = '';
    container.style.display = 'flex';

    if (preservedTarget) {
        var otherSnap = loadedSnapshots[preservedTarget.idx];
        var other = otherSnap && (otherSnap.topology || []).find(dev => dev && String(dev.DeviceIP) === preservedTarget.ip);
        var stillValid = other && other.Configuration && other.Configuration !== "Unknown";
        if (stillValid) {
            configCompareTarget = preservedTarget;
            if (sameDeviceIpByIdx[preservedTarget.idx] === preservedTarget.ip) {
                // Still a "same device, other capture" pick - reselect it in the dropdown.
                select.value = String(preservedTarget.idx);
            } else if (searchInput) {
                // A cross-device pick from the search box - restore its label text.
                var label = (other.Hostname && other.Hostname !== "Unknown" ? other.Hostname : preservedTarget.ip) + ' (' + preservedTarget.ip + ')';
                searchInput.value = label;
            }
        }
    }

    window.renderConfigDiff();
};

// Clears the search box, since only one compare target can be active at a time.
window.selectConfigCompareSnapshot = function() {
    var select = document.getElementById('configCompareSelect');
    var searchInput = document.getElementById('configCompareSearch');
    var searchResults = document.getElementById('configCompareSearchResults');
    if (searchInput) searchInput.value = '';
    if (searchResults) searchResults.innerHTML = '';

    // From sameDeviceIpByIdx, not the drawer's IP: they differ if the device was renumbered.
    var idx = select.value ? parseInt(select.value, 10) : null;
    configCompareTarget = select.value
        ? { idx: idx, ip: sameDeviceIpByIdx[idx] || String(currentSelectedNodeData.DeviceIP) }
        : null;
    window.renderConfigDiff();
};

// Live-filters every other device, capped so a broad query doesn't dump hundreds of rows into the DOM.
var CONFIG_COMPARE_MAX_RESULTS = 25;
window.searchConfigCompareDevices = function() {
    var input = document.getElementById('configCompareSearch');
    var resultsEl = document.getElementById('configCompareSearchResults');
    if (!input || !resultsEl) return;
    var query = input.value.trim();

    // Typing invalidates whatever was previously selected (search or dropdown).
    configCompareTarget = null;
    var select = document.getElementById('configCompareSelect');
    if (select) select.value = '';
    window.renderConfigDiff();

    if (!query) { resultsEl.innerHTML = ''; return; }
    var queryLower = query.toLowerCase();

    var d = currentSelectedNodeData;
    var selfIp = d ? String(d.DeviceIP) : null;
    var matches = [];
    loadedSnapshots.forEach((snap, idx) => {
        (snap.topology || []).forEach(other => {
            if (!other || !other.DeviceIP || String(other.DeviceIP) === selfIp) return;
            if (!other.Configuration || other.Configuration === "Unknown") return;
            var hostname = (other.Hostname && other.Hostname !== "Unknown") ? other.Hostname : '';
            if (hostname.toLowerCase().indexOf(queryLower) === -1 && String(other.DeviceIP).toLowerCase().indexOf(queryLower) === -1) return;
            var snapTs = window.parseTimestampMs(snap.scanTimestamp);
            matches.push({
                idx: idx, ip: String(other.DeviceIP), hostname: hostname,
                ts: snapTs !== null ? snapTs : 0,
                snapLabel: snapTs !== null ? window.formatDateTime(snapTs) : snap.sourceFile,
            });
        });
    });
    matches.sort((a, b) => (a.hostname || a.ip).localeCompare(b.hostname || b.ip) || b.ts - a.ts);

    var truncated = matches.length > CONFIG_COMPARE_MAX_RESULTS;
    matches = matches.slice(0, CONFIG_COMPARE_MAX_RESULTS);

    var rows = matches.map(m => {
        var snapshotTag = loadedSnapshots.length > 1 ? `<span class="sr-snapshot">${esc(m.snapLabel)}</span>` : '';
        return {
            line1Html: `${esc(m.hostname || m.ip)}${m.hostname ? ` <span style="color:var(--text-dim); font-weight:normal;">(${esc(m.ip)})</span>` : ''}${snapshotTag}`,
            onClick: () => window.selectConfigCompareDevice(m.idx, m.ip),
        };
    });

    window.renderResultsList(rows, { targetId: 'configCompareSearchResults', emptyText: `No devices match "${query}".` });
    if (truncated) {
        resultsEl.insertAdjacentHTML('beforeend', `<div class="search-no-results">Showing first ${CONFIG_COMPARE_MAX_RESULTS} matches - keep typing to narrow it down.</div>`);
    }
};

// Resolves a clicked search result to a compare target and collapses the results list.
window.selectConfigCompareDevice = function(idx, ip) {
    configCompareTarget = { idx: idx, ip: ip };

    var otherSnap = loadedSnapshots[idx];
    var other = otherSnap && (otherSnap.topology || []).find(dev => dev && String(dev.DeviceIP) === ip);
    var label = (other && other.Hostname && other.Hostname !== "Unknown" ? other.Hostname : ip) + ' (' + ip + ')';

    var input = document.getElementById('configCompareSearch');
    if (input) input.value = label;
    var resultsEl = document.getElementById('configCompareSearchResults');
    if (resultsEl) resultsEl.innerHTML = '';

    window.renderConfigDiff();
};

window.renderConfigDiff = function() {
    var diffEl = document.getElementById('config-diff-content');
    var rawEl = document.getElementById('config-content');
    if (!diffEl || !rawEl) return;

    if (!configCompareTarget) {
        diffEl.style.display = 'none';
        rawEl.style.display = '';
        return;
    }

    var otherSnap = loadedSnapshots[configCompareTarget.idx];
    var otherIp = configCompareTarget.ip;
    var d = currentSelectedNodeData;
    var other = otherSnap && (otherSnap.topology || []).find(dev => dev && String(dev.DeviceIP) === otherIp);
    var otherConfig = other ? other.Configuration : '';
    // Identity-based: a "same device, other capture" pick can carry a different IP.
    var isCrossDevice = !other || window.resolveDeviceIdentity(other) !== window.resolveDeviceIdentity(d);
    var otherLabel = esc(other && other.Hostname && other.Hostname !== "Unknown" ? other.Hostname : otherIp);

    var header = isCrossDevice
        ? `<div class="config-diff-header">Comparing against <strong>${otherLabel}</strong> (${esc(otherIp)}) &mdash; these are two different switches, not a change history, so a large diff is expected. Left = ${otherLabel}, right = this device.</div>`
        : '<div class="config-diff-header">Left = previous snapshot, right = this device&apos;s current configuration.</div>';

    var lineRows = computeLineDiff(otherConfig, d.Configuration);
    var bodyHtml;
    if (lineRows === null) {
        // Too large for the positional diff - fall back to the order-independent set diff.
        var diff = configSetDiff(otherConfig, d.Configuration);
        bodyHtml = (diff.added.length === 0 && diff.removed.length === 0)
            ? '<div class="config-diff-empty">No differences - configuration is identical between these two.</div>'
            : '<div class="config-diff-header">These configs are too large to align line-by-line - showing an unordered set difference instead.</div>'
              + diff.removed.map(l => `<div class="config-diff-line removed">- ${esc(l)}</div>`).join('')
              + diff.added.map(l => `<div class="config-diff-line added">+ ${esc(l)}</div>`).join('');
    } else if (lineRows.every(r => r.type === 'equal')) {
        bodyHtml = '<div class="config-diff-empty">No differences - configuration is identical between these two.</div>';
    } else {
        bodyHtml = '<div class="config-diff-table">' + lineRows.map(r => {
            var oldNum = r.oldNum !== null ? r.oldNum : '';
            var newNum = r.newNum !== null ? r.newNum : '';
            var oldContent = r.oldLine !== null ? esc(r.oldLine) : '';
            var newContent = r.newLine !== null ? esc(r.newLine) : '';
            return `<div class="config-diff-row ${r.type}">`
                + `<div class="config-diff-linenum old-side">${oldNum}</div>`
                + `<div class="config-diff-cell old-side">${oldContent}</div>`
                + `<div class="config-diff-linenum new-side">${newNum}</div>`
                + `<div class="config-diff-cell new-side">${newContent}</div>`
                + `</div>`;
        }).join('') + '</div>';
    }

    diffEl.innerHTML = header + bodyHtml;
    diffEl.style.display = 'block';
    rawEl.style.display = 'none';
};

window.copyDeviceConfig = async function() {
    var config = currentSelectedNodeData && currentSelectedNodeData.Configuration;
    if (!config || config === "Unknown") { window.setStatus("No configuration backup available for this device.", "red"); return; }
    try {
        await navigator.clipboard.writeText(config);
        window.setStatus("Configuration copied to clipboard.", "green");
    } catch (e) {
        window.setStatus("Could not copy to clipboard: " + e.message, "red");
    }
};

window.downloadDeviceConfig = function() {
    var config = currentSelectedNodeData && currentSelectedNodeData.Configuration;
    if (!config || config === "Unknown") { window.setStatus("No configuration backup available for this device.", "red"); return; }
    var ip = currentSelectedNodeData.DeviceIP || 'device';
    downloadBlob(`${ip}_config.txt`, config, 'text/plain;charset=utf-8;');
};

// Printable device report. Deliberately excludes the config backup: it can hold SNMP communities and
// RADIUS/TACACS+ secrets. Opens with a visible Print button rather than auto-firing window.print().
window.printDeviceReport = function() {
    var d = currentSelectedNodeData;
    if (!d) { window.setStatus("No device selected.", "red", { report: false }); return; }

    var alarms = window.asArray(d.Alarms);
    var stack = window.asArray(d.StackMembers);
    var neighbors = window.asArray(d.Neighbors);
    // Same filter and sort as the on-screen table, through the shared view.
    var interfaces = window.buildInterfaceView(d).rows;
    var clients = window.asArray(d.TrueClients || d.Clients);

    function row(cells) { return `<tr>${cells.map(c => `<td>${c}</td>`).join('')}</tr>`; }
    function table(headers, rows, emptyText) {
        return `<table><thead><tr>${headers.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${
            rows.length ? rows.join('') : `<tr><td colspan="${headers.length}">${esc(emptyText)}</td></tr>`
        }</tbody></table>`;
    }

    var html = `<!doctype html><html><head><meta charset="utf-8"><title>Device Report - ${esc(d.Hostname || d.DeviceIP)}</title>
<style>
    body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; color: #222; margin: 0; padding: 30px; }
    h1 { margin: 0 0 4px; font-size: 1.5rem; }
    h2 { font-size: 1.05rem; margin: 28px 0 8px; border-bottom: 2px solid #2c3e50; padding-bottom: 4px; }
    .subtitle { color: #666; margin-bottom: 20px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.82rem; margin-bottom: 4px; }
    th, td { text-align: left; padding: 5px 8px; border-bottom: 1px solid #ddd; }
    th { background: #f0f0f0; }
    pre { white-space: pre-wrap; word-break: break-word; background: #f7f7f7; border: 1px solid #ddd; padding: 12px; font-size: 0.75rem; }
    #printBar { margin-bottom: 20px; }
    #printBar button { font-size: 0.9rem; padding: 8px 16px; cursor: pointer; }
    @media print { #printBar { display: none; } body { padding: 0; } }
</style>
</head><body>
<div id="printBar"><button onclick="window.print()">Print / Save as PDF</button></div>
<h1>${esc(d.Hostname || 'Unknown')}</h1>
<div class="subtitle">${esc(d.DeviceIP)} &mdash; Junos ${esc(d.JunosVersion)} &mdash; report generated ${esc(window.formatDateTime(Date.now()))}</div>

<h2>Identity</h2>
${table(['Field', 'Value'], [
    row([esc('Gateway'), esc(d.Gateway)]),
    row([esc('Uptime'), esc(d.Uptime)]),
    row([esc('Last Configured'), `${esc(d.LastConfigured)} by ${esc(d.LastConfiguredBy)}`]),
    row([esc('RE CPU / Memory'), `${esc(d.MasterCpuUtilization)} / ${esc(d.MasterMemoryUtilization)}`]),
], '')}

<h2>Hardware</h2>
${table(['FPC', 'Role', 'Model', 'Serial'], stack.map(sm => row([esc(sm.FPC), esc(sm.Role), esc(sm.Model), esc(sm.Serial)])), 'No hardware data')}

<h2>Alarms</h2>
${table(['Class', 'Time', 'Description'], alarms.map(a => row([esc(a.Class), esc(a.Time), esc(a.Description)])), 'No active alarms')}

<h2>Neighbors</h2>
${table(['Local Port', 'Neighbor', 'Remote Port', 'Description'], neighbors.map(n => row([esc(n.LocalPort), `${esc(n.Hostname)} (${esc(n.ManagementIP)})`, esc(n.RemotePort), esc(n.Description)])), 'No LLDP neighbors found')}

<h2>Interfaces</h2>
${table(['Port', 'Admin', 'Link', 'STP', 'PoE', 'Description', 'Inactive For'], interfaces.map(i => row([esc(i.Port), esc(i.Admin), esc(i.Link), esc(i.STP), esc(i.PoE), esc(i.Desc), esc(window.inactiveForText(i))])), 'No interface data')}

<h2>Clients</h2>
${table(['IP', 'MAC', 'Port', 'VLAN', 'Dot1x User', 'Dot1x State'], clients.map(c => row([esc(c.IP), esc(c.MAC), esc(c.Port), esc(window.formatVlanTag(c.VLAN_Tag)), esc(c.Dot1x_User), esc(c.Dot1x_State)])), 'No clients')}

</body></html>`;

    // A blob URL rather than document.write(), deliberately not revoked: the new tab needs it valid.
    var blob = new Blob([html], { type: 'text/html' });
    var url = URL.createObjectURL(blob);
    var reportWindow = window.open(url, '_blank');
    if (!reportWindow) {
        URL.revokeObjectURL(url);
        window.setStatus("Could not open report - check your browser's popup blocker.", "red");
    }
};

// Exactly the rows on screen, in screen order. "Inactive For" is as of the snapshot's capture.
window.exportInterfacesCsv = function() {
    if (!currentSelectedNodeData) { window.setStatus("Select a switch first.", "red", { report: false }); return; }
    var rows = [['Port', 'Admin', 'Link', 'STP', 'PoE', 'Description', 'Inactive For']];

    window.buildInterfaceView(currentSelectedNodeData).rows.forEach(intf => {
        var poeTxt = (!intf.PoE || intf.PoE === "Unknown") ? "-" : intf.PoE;
        rows.push([intf.Port, intf.Admin, intf.Link, intf.STP, poeTxt, intf.Desc, window.inactiveForText(intf)]);
    });

    downloadCsv(`${currentSelectedNodeData.DeviceIP}_interfaces.csv`, rows);
};

window.exportClientsCsv = function() {
    if (!currentSelectedNodeData) { window.setStatus("Select a switch first.", "red", { report: false }); return; }
    var vlanFilter = document.getElementById('vlanFilter').value;
    var clients = window.asArray(currentSelectedNodeData.TrueClients).slice();

    if (vlanFilter !== "ALL") { clients = clients.filter(c => String(c.VLAN_Tag) === vlanFilter.toString()); }
    clients.sort((a, b) => window.compareClientIps(a.IP, b.IP));

    var rows = [['IP', 'MAC', 'Vendor', 'Category', 'Port', 'VLAN_Tag', 'Type', 'PortDesc', 'Dot1x_User', 'Dot1x_State']];
    clients.forEach(c => {
        var vendorInfo = window.lookupVendor(c.MAC);
        rows.push([c.IP, c.MAC, vendorInfo.vendor || '', vendorInfo.category, c.Port, window.formatVlanTag(c.VLAN_Tag), c.Type, c.PortDesc, c.Dot1x_User, c.Dot1x_State]);
    });

    downloadCsv(`${currentSelectedNodeData.DeviceIP}_clients.csv`, rows);
};

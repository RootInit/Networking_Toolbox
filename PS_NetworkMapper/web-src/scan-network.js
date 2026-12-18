// "Scan Network" button: starts an async fleet crawl (/api/scan-network), then feeds the result
// through processSelectedFiles - the same pipeline as a manual file upload.

var scanNetworkPollTimer = null;
// Re-entrancy guard, set synchronously before any await: a second pollRunningScan() would spawn a
// competing chain fighting over the shared scanNetworkPollTimer id.
var scanNetworkPollActive = false;

// Promise-based starting-IP prompt; prefillIp/replacing reuse the modal as a confirm step.
function promptForStartIp(prefillIp, replacing) {
    return new Promise((resolve, reject) => {
        var modal = document.getElementById('scan-start-ip-modal');
        var input = document.getElementById('scan-start-ip-input');
        var errEl = document.getElementById('scan-start-ip-error');
        var descEl = document.getElementById('scan-start-ip-desc');
        var confirmBtn = document.getElementById('scan-start-ip-confirm-btn');
        var cancelBtn = document.getElementById('scan-start-ip-cancel-btn');

        errEl.style.display = 'none';
        input.value = prefillIp || '';
        if (descEl) {
            descEl.textContent = replacing
                ? 'This connects to the switch below over SSH, then to every neighbour it can reach, and saves a new NetworkMap file. '
                  + 'The new scan is added alongside the snapshots already loaded and shown when it finishes; nothing already loaded is removed. '
                  + 'The address below is the root of the current diagram - change it if you want to start somewhere else.'
                : "Enter the management IP address of one switch. The mapper connects to it over SSH, then to every neighbour it can reach, "
                  + "and saves the result as a new NetworkMap file.";
        }
        modal.style.display = 'flex';
        input.focus();
        if (prefillIp) input.select();

        function cleanup() {
            modal.style.display = 'none';
            confirmBtn.removeEventListener('click', onConfirm);
            cancelBtn.removeEventListener('click', onCancel);
            input.removeEventListener('keydown', onKeydown);
        }
        function onConfirm() {
            var value = input.value.trim();
            var octets = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value) ? value.split('.').map(Number) : null;
            if (!octets || octets.some(function (n) { return n > 255; })) {
                errEl.textContent = value
                    ? '"' + value + '" is not an IPv4 address. Type four numbers from 0 to 255 separated by dots, for example 10.55.2.2 - not a hostname.'
                    : 'Type the IP address of the switch to start from, for example 10.55.2.2.';
                errEl.style.display = 'block';
                return;
            }
            cleanup();
            resolve(value);
        }
        function onCancel() { cleanup(); reject(new Error('Cancelled')); }
        function onKeydown(e) {
            if (e.key === 'Enter') onConfirm();
            if (e.key === 'Escape') onCancel();
        }

        confirmBtn.addEventListener('click', onConfirm);
        cancelBtn.addEventListener('click', onCancel);
        input.addEventListener('keydown', onKeydown);
    });
}

// Reuses computeGraphRoot so the suggested start IP is the same node the diagram roots on.
function bestStartIpFromActiveSnapshot() {
    if (!globalTopologyData || globalTopologyData.length === 0) return null;
    var classification = window.TopologyGraph.computeDeviceClassification(globalTopologyData);
    var nodeIds = Array.from(classification.keys());
    var edges = window.TopologyGraph.computeNeighborEdges(globalTopologyData);
    return window.GraphLayout.computeGraphRoot(nodeIds, edges);
}

// Shared poll loop, used by a freshly-started scan and by a page-load reattach alike.
function pollRunningScan() {
    if (scanNetworkPollActive) return;
    scanNetworkPollActive = true;

    var btn = document.getElementById('scanNetworkBtn');
    var loadBtn = document.getElementById('loadBtn');
    var loadFolderBtn = document.getElementById('loadFolderBtn');

    // msg/color are optional: omitting them leaves the status line already on screen alone.
    function finish(msg, color) {
        scanNetworkPollActive = false;
        if (scanNetworkPollTimer) { clearTimeout(scanNetworkPollTimer); scanNetworkPollTimer = null; }
        if (btn) { btn.disabled = false; btn.textContent = 'Scan Network'; }
        if (loadBtn) loadBtn.disabled = false;
        if (loadFolderBtn) loadFolderBtn.disabled = false;
        if (msg) window.setStatus(msg, color);
    }

    if (btn) btn.disabled = true;
    if (loadBtn) loadBtn.disabled = true;
    if (loadFolderBtn) loadFolderBtn.disabled = true;

    // A dropped connection or a gateway hiccup is retried a few times before giving up on the scan:
    // the crawl keeps running on the server either way, and one blip used to strand the page.
    var MAX_POLL_RETRIES = 5;
    var pollFailures = 0;
    function retryOrFinish(msg) {
        pollFailures++;
        if (pollFailures > MAX_POLL_RETRIES) { finish(msg, "red"); return; }
        window.setStatus("Lost contact with the local server - retrying (" + pollFailures + " of " + MAX_POLL_RETRIES + ")...", "orange");
        scanNetworkPollTimer = setTimeout(runPoll, Math.min(2000 * Math.pow(2, pollFailures - 1), 16000));
    }

    var poll = async function() {
        var statusResp;
        try {
            statusResp = await fetch('/api/scan-network/status');
        } catch (e) {
            retryOrFinish("Lost contact with the local server. The scan may still be running there - check the Start-NetworkMapper.ps1 window, then reload this page to pick the scan up again.");
            return;
        }
        if (statusResp.status === 502 || statusResp.status === 503 || statusResp.status === 504) {
            retryOrFinish("Lost contact with the local server. The scan may still be running there - check the Start-NetworkMapper.ps1 window, then reload this page to pick the scan up again.");
            return;
        }

        // 404, or 200 with status 'idle': the server has no scan job (restarted, or collected long ago).
        var noScanText = "The server no longer has a scan running (it was restarted, or the scan finished long ago). Use Load Folder of Snapshots to open any scan it saved, or click Scan Network to start again.";
        if (statusResp.status === 404) { finish(noScanText, "red"); return; }

        var status;
        try {
            status = await statusResp.json();
        } catch (e) {
            retryOrFinish("Lost contact with the local server. The scan may still be running there - check the Start-NetworkMapper.ps1 window, then reload this page to pick the scan up again.");
            return;
        }
        pollFailures = 0;

        if (!statusResp.ok) {
            finish("The scan stopped: " + window.apiErrorText(statusResp, status) + ". Nothing already loaded was changed.", "red");
            return;
        }
        if (status.status === 'idle') { finish(noScanText, "red"); return; }
        if (status.status === 'running') {
            if (btn) btn.textContent = (status.quick ? 'Quick check running' : 'Scanning (' + status.visited + ' found)') + (status.startedBy && status.startedBy !== window.currentUserName ? ' - ' + status.startedBy : '') + '...';
            scanNetworkPollTimer = setTimeout(runPoll, 2000);
            return;
        }
        if (!status.ok) {
            finish((status.quick ? "The quick check stopped: " : "The scan stopped: ") + (status.reason || "the server gave no reason") + ". Nothing already loaded was changed.", "red");
            return;
        }

        // The crawl already wrote this snapshot to disk, so fetch the file rather than have the
        // status endpoint return it inline - that re-serialized the whole fleet on every poll.
        if (!status.outputFile) {
            finish("Scan finished but the server did not report an output file - use Load Folder to open the snapshot manually.", "red");
            return;
        }
        var snapshotResp;
        try {
            snapshotResp = await fetch('/api/snapshot?name=' + encodeURIComponent(status.outputFile));
        } catch (e) {
            finish("Scan finished but its snapshot could not be retrieved. " + window.describeServerError(e), "red");
            return;
        }
        if (!snapshotResp.ok) {
            finish("Scan finished but its snapshot could not be read back (" + await window.readApiError(snapshotResp) + "). It is saved in Network_Maps - use Load Folder to open it.", "red");
            return;
        }
        // Read through processSelectedFiles, the same pipeline a manual upload uses, as the lazy
        // {name, fetchText} source the autoload uses: wrapping the text in a File and reading it back
        // through FileReader held the fleet two or three times over. addToLoaded keeps the snapshots
        // already on screen - replacing them reset Trends, Topology Diff, Config Changed and the
        // last-used window to this one capture until the folder was loaded again.
        var outputName = status.outputFile;
        var source = { name: outputName, fetchText: function () { return snapshotResp.text(); } };
        if (status.quick) {
            var failed = typeof status.failedCount === 'number' ? status.failedCount : 0;
            finish("Quick check done - " + (typeof status.answeredCount === 'number' ? status.answeredCount : status.visitedCount) + " of " + status.checkedCount + " switch(es) answered"
                + (failed > 0 ? ", " + failed + " did not (they keep their last data)" : "") + ". Loading...", failed > 0 ? "orange" : "green");
        } else {
            finish("Scan complete - " + status.visitedCount + " device(s) found. Loading...", "green");
        }
        await window.processSelectedFiles([source], { addToLoaded: true });
    };
    // poll() is fire-and-forget; an unhandled rejection would leave scanNetworkPollActive stuck true.
    function runPoll() {
        poll().catch(function(e) {
            // Every failure before the trailing processSelectedFiles already called finish(), so the
            // only way here is that call throwing, having set a more specific status already.
            var msg = (e && e.message) ? e.message : String(e);
            console.error("Unexpected error while polling scan status:", msg);
            finish();
        });
    }
    runPoll();
}

// Settings > Scheduled crawls (schedule.js): when the server starts a scheduled crawl, or one finished
// while nothing was polling, hand over to the same poll a manual scan uses, which loads the new snapshot
// through processSelectedFiles. False when a poll is already running (it will load the result itself).
window.followRunningScan = function() {
    if (scanNetworkPollActive) return false;
    pollRunningScan();
    return true;
};
window.isScanPollActive = function() { return scanNetworkPollActive; };

// Page-load reattach: a refresh mid-crawl loses the in-memory poll state. Returns true when it
// reattached, in which case the caller must not run autoloadLastScan - that would overwrite the
// live poll's status and buttons with a stale archived snapshot.
window.resumeScanIfInProgress = async function() {
    if (loadedSnapshots.length > 0 || scanNetworkPollActive) return false;
    var statusResp;
    try {
        statusResp = await fetch('/api/scan-network/status');
    } catch (e) {
        return false;
    }
    if (statusResp.status === 404 || !statusResp.ok) return false;
    var status;
    try {
        status = await statusResp.json();
    } catch (e) {
        return false;
    }
    if (status.status !== 'running') return false;

    // Re-checked after the awaits: a manual Load or a user-started Scan may have completed while
    // the status request was in flight, and reattaching would skip the confirm-before-replace step.
    if (loadedSnapshots.length > 0 || scanNetworkPollActive) {
        console.warn("resumeScanIfInProgress: state changed while checking scan status - not reattaching, leaving the newer data/scan in place.");
        return false;
    }

    var btn = document.getElementById('scanNetworkBtn');
    if (btn) btn.textContent = 'Scanning (' + status.visited + ' found)...';
    window.setStatus(window.scanBusyText(status), "orange");
    pollRunningScan();
    return true;
};

// The status line for a crawl someone else already started: the server's own sentence from a 409
// ("A crawl from 10.1.1.5 started by bob from 10.20.1.7 at 14:05 is already running. ..."), or one
// built from a status body's startedBy / startedAt, or the plain wording when neither says who.
window.scanBusyText = function(body) {
    var b = body || {};
    if (typeof b.error === 'string' && /already running/i.test(b.error)) return b.error;
    if (b.startedBy) {
        var when = '';
        var ms = Date.parse(b.startedAt || '');
        if (Number.isFinite(ms)) { var d = new Date(ms); when = ' at ' + (d.getHours() < 10 ? '0' : '') + d.getHours() + ':' + (d.getMinutes() < 10 ? '0' : '') + d.getMinutes(); }
        var from = b.startedFrom && b.startedBy !== 'the schedule' ? ' from ' + b.startedFrom : '';
        return (b.quick ? 'A quick check' : 'A crawl') + ' started by ' + b.startedBy + from + when + ' is already running - showing its progress here.';
    }
    return "A scan is already running - showing its progress here.";
};

window.startNetworkScan = async function() {
    var btn = document.getElementById('scanNetworkBtn');
    var loadBtn = document.getElementById('loadBtn');
    var loadFolderBtn = document.getElementById('loadFolderBtn');
    var startIp;

    if (loadedSnapshots.length === 0) {
        try {
            startIp = await promptForStartIp();
        } catch (cancelErr) {
            return; // cancelled - nothing was started, so no status message
        }
    } else {
        // Scanning changes what's on screen (the new snapshot becomes the one shown), so confirm.
        var computedIp = bestStartIpFromActiveSnapshot();
        try {
            startIp = await promptForStartIp(computedIp, true);
        } catch (cancelErr) {
            return;
        }
    }

    // The Load buttons stay disabled for the whole scan, so a Load click can't start reading files
    // mid-crawl. processSelectedFiles guards the race anyway; this avoids a flip-flopping status.
    try {
        if (btn) { btn.disabled = true; btn.textContent = 'Starting scan...'; }
        if (loadBtn) loadBtn.disabled = true;
        if (loadFolderBtn) loadFolderBtn.disabled = true;
        var scanRequest = {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ startIp: startIp }),
        };
        // When fetch rejects outright, how long it took separates two causes and only one is worth
        // retrying:
        //   fast - refused, or a stale pooled socket (this POST idles while the user types). Safe to
        //     repeat: if the first attempt did start a crawl, the retry gets a 409 and reattaches.
        //   slow - the server accepted and never answered; retrying only waits out a second timeout.
        var SERVER_UNRESPONSIVE_MS = 5000;
        var resp;
        var attemptStartedAt = Date.now();
        try {
            resp = await fetch('/api/scan-network', scanRequest);
        } catch (firstErr) {
            if (Date.now() - attemptStartedAt >= SERVER_UNRESPONSIVE_MS) {
                firstErr.serverUnresponsive = true;
                throw firstErr;
            }
            resp = await fetch('/api/scan-network', scanRequest);
        }
        // A non-JSON error body must not throw to the outer catch, which would report a server that
        // demonstrably answered as unreachable. The !resp.ok branch falls back to the status code.
        var result = await resp.json().catch(() => ({}));
        if (!resp.ok) {
            if (btn) { btn.disabled = false; btn.textContent = 'Scan Network'; }
            if (loadBtn) loadBtn.disabled = false;
            if (loadFolderBtn) loadFolderBtn.disabled = false;
            if (resp.status === 409) {
                // One crawl at a time for everyone: the server names who started the one running
                // (another user, the schedule, or this tab's retry) - follow that job here.
                window.setStatus(window.scanBusyText(result), "orange");
                pollRunningScan();
            } else {
                window.setStatus("Could not start the scan from " + startIp + ": " + window.apiErrorText(resp, result), "red");
            }
            return;
        }
    } catch (e) {
        if (btn) { btn.disabled = false; btn.textContent = 'Scan Network'; }
        if (loadBtn) loadBtn.disabled = false;
        if (loadFolderBtn) loadFolderBtn.disabled = false;
        window.setStatus("Could not start the scan. " + window.describeServerError(e), "red");
        return;
    }

    pollRunningScan();
};

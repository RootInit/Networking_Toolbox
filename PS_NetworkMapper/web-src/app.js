// App entry point: global error handler, cross-cutting session state, file loading, snapshot
// switching, and app-shell chrome.

window.onerror = function(message, source, lineno, colno, error) {
    if (IGNORED_ERROR_MESSAGES.test(message)) return true;

    // textContent, not innerHTML: these can embed device- or file-supplied text.
    var errText = `Message: ${message}\nLine: ${lineno}:${colno}\nSource: ${source}\nStack: ${error ? error.stack : 'N/A'}`;
    var textEl = document.getElementById('fatal-error-text');
    var modalEl = document.getElementById('fatal-error-modal');
    if (textEl && modalEl) {
        textEl.textContent = errText;
        modalEl.style.display = 'block';
    }
    if (typeof window.hideProgress === 'function') window.hideProgress();
    return true;
};

var network = null;
var globalTopologyData = [];
var nodesDataset = null;
var edgesDataset = null;
var allVlans = new Map();
var currentSelectedNodeData = null;
var searchHighlightQuery = "";

// Only the rendered graph is single-snapshot; search spans every loaded snapshot.
var loadedSnapshots = [];   // {sourceFile, scanTimestamp, crawlInfo, topology, deviceByIp}[]
var activeSnapshotIndex = -1;

// Generation claim guarding window.processSelectedFiles: a manual Load and a Scan Network completion
// both funnel through it. Every call takes the next number and bails if superseded.
var loadFilesGeneration = 0;
var activeSidebarTab = 'sidebar-tab-load';
var activeCenterView = 'diagram';

// Built once per file load. deviceByIp is reassigned to whichever snapshot's map is active.
var searchIndex = [];   // {deviceIp, snapshotIndex, field, value, valueLower}[]
var deviceByIp = new Map();

window.setActiveSnapshot = async function(index) {
    if (!loadedSnapshots[index]) return;
    activeSnapshotIndex = index;
    var snapshot = loadedSnapshots[index];

    globalTopologyData = snapshot.topology;
    deviceByIp = snapshot.deviceByIp;

    window.closeDrawer();
    window.renderCrawlAge(snapshot.scanTimestamp, snapshot.crawlInfo);
    window.extractVlans();
    await window.buildSwitchMap();

    var switcher = document.getElementById('snapshotSwitcher');
    if (switcher) switcher.value = String(index);

    // Analysis is gated on being visible: its containers stay in the DOM, and activation refreshes it.
    window.renderMapMarkers();

    if (activeCenterView === 'analysis') window.refreshAnalysisDashboard();
    window.dispatchEvent(new CustomEvent('psnm:snapshot-activated', { detail: { index: index } }));   // blast radius, wall mode
};

window.renderSnapshotSwitcher = function() {
    var container = document.getElementById('snapshotSwitcherContainer');
    var select = document.getElementById('snapshotSwitcher');
    if (!container || !select) return;

    if (loadedSnapshots.length <= 1) {
        container.style.display = 'none';
        return;
    }

    select.innerHTML = loadedSnapshots.map((s, idx) => {
        var tsMs = window.parseTimestampMs(s.scanTimestamp);
        var label = tsMs !== null ? window.formatDateTime(tsMs) : `${s.sourceFile} (no timestamp)`;
        if (window.isQuickCheckInfo(s.crawlInfo)) label += ' (quick check)';
        return `<option value="${idx}">${esc(label)}</option>`;
    }).join('');
    container.style.display = 'block';
};

window.onSnapshotSwitcherChange = function() {
    var select = document.getElementById('snapshotSwitcher');
    var idx = parseInt(select.value, 10);
    if (Number.isFinite(idx)) window.setActiveSnapshot(idx);
};


// Shared by a live drag, a keyboard nudge and a restore-on-load, so min never exceeds max.
function clampSidePanelWidth(width) {
    var maxWidth = window.innerWidth * 0.9;
    var minWidth = Math.min(320, maxWidth);
    return Math.max(minWidth, Math.min(maxWidth, width));
}

window.startSidePanelResize = function(e) {
    if (document.body.classList.contains('side-collapsed')) return;
    if (e.isPrimary === false) return;
    e.preventDefault();
    var panel = document.getElementById('side-panel');
    var handle = document.getElementById('side-panel-handle');
    var startX = e.clientX;
    var startWidth = panel.getBoundingClientRect().width;
    document.body.classList.add('resizing-side-panel');
    handle.classList.add('dragging');

    function onMove(moveEvent) {
        var dx = moveEvent.clientX - startX;
        panel.style.width = clampSidePanelWidth(startWidth + dx) + 'px';

        if (activeCenterView === 'map' && window.leafletMap) window.leafletMap.invalidateSize();
    }

    function onUp() {
        document.removeEventListener('pointermove', onMove);
        document.removeEventListener('pointerup', onUp);
        document.removeEventListener('pointercancel', onUp);
        document.body.classList.remove('resizing-side-panel');
        handle.classList.remove('dragging');
        if (typeof window.resizeDiagram === 'function') window.resizeDiagram();
        if (activeCenterView === 'map' && window.leafletMap) window.leafletMap.invalidateSize();
        try { localStorage.setItem('sidePanelWidth', String(panel.getBoundingClientRect().width)); } catch (err) {}
    }

    document.addEventListener('pointermove', onMove);
    document.addEventListener('pointerup', onUp);
    document.addEventListener('pointercancel', onUp);
};

// Arrow-key alternative to dragging #side-panel-handle.
window.sidePanelHandleKeydown = function(e) {
    if (document.body.classList.contains('side-collapsed')) return;
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    e.preventDefault();
    var panel = document.getElementById('side-panel');
    var step = e.key === 'ArrowRight' ? 20 : -20;
    var newWidth = clampSidePanelWidth(panel.getBoundingClientRect().width + step);
    panel.style.width = newWidth + 'px';
    if (activeCenterView === 'map' && window.leafletMap) window.leafletMap.invalidateSize();
    if (typeof window.resizeDiagram === 'function') window.resizeDiagram();
    try { localStorage.setItem('sidePanelWidth', String(newWidth)); } catch (err) {}
};

// Until first dragged the tool pane sizes to its content; `sized` switches it to a fixed height.
window.startToolPanelResize = function(e) {
    if (e.isPrimary === false) return;
    e.preventDefault();
    var pane = document.getElementById('tool-panel');
    var divider = document.getElementById('tool-divider');
    var startY = e.clientY;
    var startHeight = pane.getBoundingClientRect().height;
    document.body.classList.add('resizing-tool-panel');
    divider.classList.add('dragging');

    function onMove(moveEvent) {
        var panelHeight = document.getElementById('side-panel').getBoundingClientRect().height;
        var newHeight = Math.max(0, Math.min(panelHeight - 160, startHeight + (moveEvent.clientY - startY)));
        pane.classList.add('sized');
        pane.style.height = newHeight + 'px';
    }
    function onUp() {
        document.removeEventListener('pointermove', onMove);
        document.removeEventListener('pointerup', onUp);
        document.removeEventListener('pointercancel', onUp);
        document.body.classList.remove('resizing-tool-panel');
        divider.classList.remove('dragging');
        try { localStorage.setItem('toolPanelHeight', String(pane.getBoundingClientRect().height)); } catch (err) {}
    }
    document.addEventListener('pointermove', onMove);
    document.addEventListener('pointerup', onUp);
    document.addEventListener('pointercancel', onUp);
};

// Arrow-key alternative to dragging #tool-divider.
window.toolDividerKeydown = function(e) {
    if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
    e.preventDefault();
    var pane = document.getElementById('tool-panel');
    var panelHeight = document.getElementById('side-panel').getBoundingClientRect().height;
    var step = e.key === 'ArrowDown' ? 20 : -20;
    var newHeight = Math.max(0, Math.min(panelHeight - 160, pane.getBoundingClientRect().height + step));
    pane.classList.add('sized');
    pane.style.height = newHeight + 'px';
    try { localStorage.setItem('toolPanelHeight', String(newHeight)); } catch (err) {}
};

(function restoreToolPanelHeight() {
    try {
        var saved = parseFloat(localStorage.getItem('toolPanelHeight'));
        if (Number.isFinite(saved) && saved >= 0) {
            var pane = document.getElementById('tool-panel');
            pane.classList.add('sized');
            pane.style.height = Math.min(saved, window.innerHeight - 160) + 'px';
        }
    } catch (err) {}
})();

// A display preference, deliberately in localStorage rather than Configuration.json.
(function restoreSidePanelWidth() {
    try {
        var saved = parseFloat(localStorage.getItem('sidePanelWidth'));
        if (Number.isFinite(saved) && saved >= 280) {
            document.getElementById('side-panel').style.width = clampSidePanelWidth(saved) + 'px';
        }
    } catch (err) {}
})();

// Collapsing the side panel gives the Diagram/Map the whole window. Remembered per browser; opening any
// sidebar tab (search, settings, a link from elsewhere) brings the panel back first.
function afterSidePanelToggle() {
    if (typeof window.resizeDiagram === 'function') window.resizeDiagram();
    if (activeCenterView === 'map' && window.leafletMap) window.leafletMap.invalidateSize();
}
window.isSidePanelCollapsed = function() {
    return document.body.classList.contains('side-collapsed');
};
window.setSidePanelCollapsed = function(collapsed) {
    collapsed = !!collapsed;
    document.body.classList.toggle('side-collapsed', collapsed);
    var btn = document.getElementById('side-panel-toggle');
    if (btn) {
        btn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
        btn.setAttribute('aria-label', collapsed ? 'Show side panel' : 'Hide side panel');
        btn.title = (collapsed ? 'Show side panel' : 'Hide side panel') + ' (press [ )';
        btn.textContent = collapsed ? '\u203A' : '\u2039';
    }
    try { localStorage.setItem('sidePanelCollapsed', collapsed ? '1' : '0'); } catch (err) {}
    afterSidePanelToggle();
};
window.toggleSidePanel = function() {
    window.setSidePanelCollapsed(!window.isSidePanelCollapsed());
};
// "[" toggles, as long as the user is not typing somewhere or inside the terminal.
document.addEventListener('keydown', function(e) {
    if (e.key !== '[' || e.ctrlKey || e.metaKey || e.altKey) return;
    var t = e.target;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || (t.closest && t.closest('.xterm')))) return;
    e.preventDefault();
    window.toggleSidePanel();
});
(function restoreSidePanelCollapsed() {
    var collapsed = false;
    try { collapsed = localStorage.getItem('sidePanelCollapsed') === '1'; } catch (err) {}
    if (collapsed) window.setSidePanelCollapsed(true);
})();

// Leaflet doesn't self-observe resizes, so every size change must call invalidateSize(). Debounced.
var windowResizeDebounce = null;
window.addEventListener('resize', function() {
    // Re-clamped undebounced, so a width saved on a wider viewport can't overflow a shrunk one.
    var panel = document.getElementById('side-panel');
    var currentWidth = panel.getBoundingClientRect().width;
    var clamped = clampSidePanelWidth(currentWidth);
    if (clamped !== currentWidth) panel.style.width = clamped + 'px';

    clearTimeout(windowResizeDebounce);
    windowResizeDebounce = setTimeout(function() {
        if (activeCenterView === 'map' && window.leafletMap) window.leafletMap.invalidateSize();
    }, 150);
});

// Hidden panes stay in the DOM, so getElementById reads elsewhere work whichever tab is active.
window.switchSidebarTab = async function(tabId) {
    var cameFrom = activeSidebarTab;
    if (window.isSidePanelCollapsed()) window.setSidePanelCollapsed(false);
    document.querySelectorAll('.sidebar-tab-content').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('#tool-tabs .tab').forEach(el => { el.classList.remove('active'); el.setAttribute('aria-selected', 'false'); });
    document.getElementById(tabId).classList.add('active');
    document.getElementById('btn-' + tabId).classList.add('active');
    document.getElementById('btn-' + tabId).setAttribute('aria-selected', 'true');
    activeSidebarTab = tabId;

    if (tabId === 'sidebar-tab-settings') {
        // Settings opens as a full-window page (settings-panel.js); Close returns to cameFrom. Paint what's
        // known, then repaint once the config resolves (the fetch happens once) - but never over edits the
        // user has not saved yet: closing Settings keeps them, and the bar still offers Save or Cancel.
        var settingsPage = window.PsnmSettings;
        if (settingsPage) settingsPage.onOpen(cameFrom);
        if (!(settingsPage && settingsPage.isDirty())) window.populateSettingsInputs();
        await window.ensureConfigLoaded();
        if (!(settingsPage && settingsPage.isDirty())) window.populateSettingsInputs();
    }
};

// Parses one snapshot already in memory as text. Split out of readSnapshotFile so the autoload
// path - which fetches text over HTTP - does not have to wrap it in a File and read it straight back
// out again; at fleet size that round-trip doubled the peak for no benefit.
window.parseSnapshotText = async function(name, text) {
    var data = JSON.parse(text);

    if (!data || !data.Topology) throw new Error(`"${name}": missing 'Topology' array.`);
    // A one-device topology written by a producer that unwraps single-element arrays arrives as an
    // object; everything downstream iterates it.
    data.Topology = window.asArray(data.Topology);

    // Clients arrive pre-correlated server-side.
    data.Topology.forEach(device => { device.TrueClients = window.asArray(device.Clients); });

    // CrawlInfo is small (mode, timings); kept so a quick check's snapshot can say so (renderCrawlAge).
    var crawlInfo = data.CrawlInfo && typeof data.CrawlInfo === 'object' && !Array.isArray(data.CrawlInfo) ? data.CrawlInfo : null;
    return { sourceFile: name, scanTimestamp: data.ScanTimestamp || null, crawlInfo: crawlInfo, topology: data.Topology };
};

// One snapshot from either source shape: a File the user picked, or a lazy {name, fetchText} the
// autoload supplies. Lazy is what keeps the autoload's peak flat - the text is fetched, parsed and
// dropped one snapshot at a time instead of every snapshot being held as text, then again as a
// File, then again as a FileReader result.
function readSnapshotSource(source) {
    if (source && typeof source.fetchText === 'function') {
        return (async () => {
            var text = await source.fetchText();
            var parsed = await window.parseSnapshotText(source.name, text);
            return parsed; // `text` goes out of scope here, before the next source is fetched
        })();
    }
    return readSnapshotFile(source);
}

// Reads one File, for the manual Load / Load Folder paths.
function readSnapshotFile(file) {
    return new Promise((resolve, reject) => {
        var reader = new FileReader();
        reader.onerror = () => reject(new Error(`The browser could not read "${file.name}" (it may have been moved, renamed or changed since it was picked). Choose the file again.`));
        reader.onload = async (e) => {
            try {
                resolve(await window.parseSnapshotText(file.name, e.target.result));
            } catch (err) {
                reject(err);
            }
        };
        // Explicit UTF-8 - platform default guess would mis-decode non-ASCII hostnames/notes.
        reader.readAsText(file, 'UTF-8');
    });
}

// Startup autoload of the archived snapshots, through the same path "Load Folder" uses. Every failure
// is silent.
window.autoloadLastScan = async function() {
    if (loadedSnapshots.length > 0) return;
    // Captured before any await: a competing load is only detectable as a bumped generation.
    var myGenerationAtStart = loadFilesGeneration;

    var listing;
    try {
        var resp = await fetch('/api/snapshots');
        if (!resp.ok) return;
        listing = (await resp.json()).snapshots;
    } catch (err) {
        return;
    }
    if (!Array.isArray(listing) || listing.length === 0) return;

    // Lazy sources, not pre-fetched bodies. Fetching all of them up front held every snapshot as
    // text, then again as a File, then again as a FileReader result: measured at 3.5 GB of renderer
    // RSS for 20 snapshots, against 725 MiB actually retained once loading finished. Bodies still
    // arrive one at a time - the server is single-threaded, and the gaps let it serve a scan started
    // meanwhile - but now each one is parsed and released before the next is requested.
    var sources = listing.map(function(entry) {
        return {
            name: entry.name,
            fetchText: async function() {
                // Only the scan check belongs here - scanNetworkPollActive moves when a scan STARTS,
                // not when it finishes. Supersession is already handled by processSelectedFiles,
                // which claims loadFilesGeneration for itself and re-checks after every read; testing
                // the pre-call generation here would compare against a number it has since bumped.
                if (scanNetworkPollActive) {
                    var stale = new Error('AutoloadSuperseded');
                    stale.abortBatch = true;
                    throw stale;
                }
                var fileResp = await fetch('/api/snapshot?name=' + encodeURIComponent(entry.name));
                if (!fileResp.ok) throw new Error('Snapshot "' + entry.name + '" could not be retrieved: ' + await window.readApiError(fileResp));
                var text = await fileResp.text();
                if (!text) throw new Error('Snapshot "' + entry.name + '" was empty.');
                return text;
            }
        };
    });

    if (loadFilesGeneration !== myGenerationAtStart || loadedSnapshots.length > 0 || scanNetworkPollActive) return;
    // Nothing here was user-initiated, so a corrupt snapshot must not surface the fatal error state.
    try {
        await window.processSelectedFiles(sources);
    } catch (err) {
        console.warn('Autoload of the last scan failed - leaving manual load available.', err);
    }
};

document.addEventListener('DOMContentLoaded', async function() {
    // Before anything renders: loadSettings() is synchronous and silently returns defaults until the
    // config has arrived, so a dashboard built first would answer with no allowed scopes and the
    // default thresholds. silent keeps the preload off the status note, and a failure leaves the gate
    // closed for the Settings/Map paths to retry.
    if (typeof window.ensureConfigLoaded === 'function') {
        await window.ensureConfigLoaded({ silent: true }).catch(function () {});
        // The settings inputs are the only copy of the layout and clustering values that getLayoutSettings
        // and getClusterThreshold read - so without this the first
        // diagram lays out on the HTML defaults.
        // No-op for the graph at this point: it re-lays out only when `network` already exists.
        if (typeof window.populateSettingsInputs === 'function') window.populateSettingsInputs();
    }
    // resumeScanIfInProgress must be awaited first: autoloadLastScan would otherwise race a running
    // scan and paint a stale snapshot plus a false "Success!" over the live poll.
    var resumed = false;
    if (typeof window.resumeScanIfInProgress === 'function') resumed = await window.resumeScanIfInProgress().catch(function() { return false; });
    if (!resumed) window.autoloadLastScan();
});

window.forceLoadFile = async function() {
    var input = document.getElementById('jsonUpload');
    if (!input.files || input.files.length === 0) {
        window.setStatus("No file chosen yet. Click Choose Files, pick one or more NetworkMap_*.json files, then click Render Topology.", "red", { report: false });
        return;
    }
    await window.processSelectedFiles(Array.from(input.files));
};

window.forceLoadFolder = async function() {
    var input = document.getElementById('jsonUploadFolder');
    if (!input.files || input.files.length === 0) {
        window.setStatus("No folder chosen yet. Pick the folder that holds your NetworkMap_*.json files.", "red", { report: false });
        return;
    }
    // A folder picker returns every file; the .tmp exclusion keeps a mid-crawl file out.
    var files = Array.from(input.files).filter(f =>
        /^NetworkMap_.*\.json$/i.test(f.name) && !/\.tmp\.json$/i.test(f.name)
    );
    if (files.length === 0) {
        window.setStatus("That folder has no NetworkMap_*.json files in it. Pick the folder the mapper saves its scans to (normally the Output folder next to Start-NetworkMapper.ps1).", "red");
        return;
    }
    await window.processSelectedFiles(files);
};

// As many crawl snapshots as the startup autoload offers (Invoke-GetSnapshotsAction's 20 newest). Each
// one is a parsed copy of the fleet, ~150 MB of heap at 350 devices, so a page left open through a day of
// scheduled crawls otherwise grows until the tab runs out of memory. The oldest crawls go first; quick
// checks have their own limit (trimQuickSnapshots).
var MAX_LOADED_CRAWLS = 20;
window.capLoadedCrawls = function(snapshots, max) {
    var time = function(s) { var t = window.parseTimestampMs(s.scanTimestamp); return t === null ? -Infinity : t; };
    var crawls = snapshots.filter(s => !window.isQuickCheckInfo(s.crawlInfo));
    if (crawls.length <= max) return snapshots;
    var dropped = new Set(crawls.slice().sort((a, b) => time(a) - time(b)).slice(0, crawls.length - max));
    return snapshots.filter(s => !dropped.has(s));
};

// Turns a list of File objects into loadedSnapshots plus the active graph/search state.
window.processSelectedFiles = async function(files, batchOptions) {
    var myGeneration = ++loadFilesGeneration;
    var btn = document.getElementById('loadBtn');
    var folderBtn = document.getElementById('loadFolderBtn');
    // Locked out here too, so a running scan's eventual call can't race this one.
    var scanBtn = document.getElementById('scanNetworkBtn');
    btn.disabled = true;
    if (folderBtn) folderBtn.disabled = true;
    if (scanBtn) scanBtn.disabled = true;
    // A scheduled crawl or quick check lands while someone may be reading a device: it reopens on the
    // same device in the new snapshot rather than vanishing every few minutes.
    var openDeviceIp = currentSelectedNodeData ? String(currentSelectedNodeData.DeviceIP) : null;
    window.closeDrawer();
    // These three hold references into the data replaced below.
    window.closeLocationEditor();
    if (window.cancelPendingRescan) window.cancelPendingRescan();
    if (window.cancelPendingPing) window.cancelPendingPing();

    // Plain words for why one file could not be used, naming the file and what to do instead.
    function loadFailureText(name, err) {
        var msg = (err && err.message) ? String(err.message) : String(err);
        if (err && err.name === 'SyntaxError') {
            return '"' + name + '" could not be read: it is not a complete NetworkMap file (the content is damaged or was cut short, '
                + 'for example by a scan that stopped part-way). Choose another NetworkMap_*.json file, or run the scan again.';
        }
        if (/missing 'Topology'/.test(msg)) {
            return '"' + name + '" is not a NetworkMap file: it has no device list in it. Choose a NetworkMap_*.json file saved by the mapper.';
        }
        return msg.indexOf(name) >= 0 ? msg : '"' + name + '": ' + msg;
    }
    function skippedText(list) {
        if (!list.length) return '';
        var names = list.slice(0, 3).map(s => s.name).join(', ') + (list.length > 3 ? ' and ' + (list.length - 3) + ' more' : '');
        return list.length + ' file' + (list.length === 1 ? ' was' : 's were') + ' skipped because they could not be read: ' + names
            + '. The first problem: ' + loadFailureText(list[0].name, list[0].err);
    }
    var currentName = null;

    var newSnapshots = [];
    var skipped = []; // {name, reason}[]
    var parseSucceeded = false;
    // A single file's failure aborts the load; in a folder batch one bad file must not discard the rest.
    var tolerateFailures = files.length > 1;

    try {
        for (var i = 0; i < files.length; i++) {
            window.setStatus(`Reading file ${i + 1} of ${files.length}: ${files[i].name}...`, "orange");
            window.showProgress(`Reading ${files[i].name}...`, Math.round((i / files.length) * 100));
            currentName = files[i].name;
            // Yield between snapshots so the previous one's text is collectable before the next
            // arrives; without it the loop can run several fetches deep on the microtask queue.
            await new Promise(r => setTimeout(r, 20)); // let the progress update paint

            if (tolerateFailures) {
                try {
                    newSnapshots.push(await readSnapshotSource(files[i]));
                } catch (fileErr) {
                    if (fileErr && fileErr.abortBatch) throw fileErr;
                    skipped.push({ name: files[i].name, reason: fileErr.message, err: fileErr });
                }
            } else {
                newSnapshots.push(await readSnapshotSource(files[i]));
            }
            if (myGeneration !== loadFilesGeneration) return; // superseded mid-read
        }

        if (newSnapshots.length === 0) {
            window.setStatus(`None of the ${skipped.length} files could be loaded. ${skippedText(skipped)}`, "red");
            skipped.forEach(s => console.warn(`Skipped "${s.name}": ${s.reason}`));
            return;
        }
        parseSucceeded = true;

        if (myGeneration !== loadFilesGeneration) return;
        // addToLoaded (a finished Network Scan): the new snapshots join the ones already loaded, a file
        // of the same name being replaced, and the newest of them is shown. Every other load replaces.
        var addToLoaded = !!(batchOptions && batchOptions.addToLoaded) && loadedSnapshots.length > 0;
        var keptCount = 0;
        if (addToLoaded) {
            var incomingNames = new Set(newSnapshots.map(s => s.sourceFile));
            var kept = loadedSnapshots.filter(s => !incomingNames.has(s.sourceFile));
            // Neither quick checks nor scheduled crawls may pile up in memory while the page stays open.
            loadedSnapshots = window.capLoadedCrawls(window.trimQuickSnapshots(kept.concat(newSnapshots), 3), MAX_LOADED_CRAWLS);
            keptCount = loadedSnapshots.length - newSnapshots.filter(s => loadedSnapshots.indexOf(s) !== -1).length;
        } else {
            loadedSnapshots = newSnapshots;
        }
        // Rendered rows close over the OLD deviceByIp, so clear the UI with the data it came from.
        var searchResultsEl = document.getElementById('searchResults');
        if (searchResultsEl) searchResultsEl.innerHTML = '';
        var globalSearchEl = document.getElementById('globalSearch');
        if (globalSearchEl) globalSearchEl.value = '';
        searchHighlightQuery = "";
        window.showProgress("Indexing search data...", 100, true);
        await nextPaint();
        if (myGeneration !== loadFilesGeneration) return;
        window.buildSearchIndex();

        // Most recently captured wins; files with no ScanTimestamp fall back to selection order.
        var bestIndex = 0, bestTime = -Infinity;
        loadedSnapshots.forEach((s, idx) => {
            var t = window.parseTimestampMs(s.scanTimestamp);
            var effectiveTime = t !== null ? t : idx;
            if (effectiveTime >= bestTime) { bestTime = effectiveTime; bestIndex = idx; }
        });
        // What was just scanned is what the user is waiting to see, whatever its stamp says.
        if (addToLoaded) bestIndex = loadedSnapshots.length - 1;

        window.renderSnapshotSwitcher();
        window.updateDeviceHistory();
        window.showProgress("Rendering Topology...", 100, true);
        await nextPaint();
        if (myGeneration !== loadFilesGeneration) return;
        await window.setActiveSnapshot(bestIndex);
        if (myGeneration !== loadFilesGeneration) return;
        if (addToLoaded && openDeviceIp && deviceByIp.has(openDeviceIp)) window.openRightDrawer(openDeviceIp);

        document.getElementById('layers-diagram').style.display = '';
        var firstRun = document.getElementById('first-run');
        if (firstRun) firstRun.style.display = 'none';
        var totalDevices = loadedSnapshots.reduce((sum, s) => sum + s.topology.length, 0);
        var skippedNote = skipped.length > 0 ? ` ${skippedText(skipped)}` : '';
        if (skipped.length > 0) skipped.forEach(s => console.warn(`Skipped "${s.name}": ${s.reason}`));
        var bestSnapTs = window.parseTimestampMs(loadedSnapshots[bestIndex].scanTimestamp);
        window.setStatus(
            addToLoaded && window.isQuickCheckInfo(loadedSnapshots[bestIndex].crawlInfo)
                ? `Loaded the quick check: status of ${globalTopologyData.length} devices updated; other details are from the last crawl (${loadedSnapshots.length} snapshot${loadedSnapshots.length === 1 ? '' : 's'} loaded).`
                : addToLoaded
                ? `Loaded the new scan: ${globalTopologyData.length} devices, added to the ${keptCount} snapshot${keptCount === 1 ? '' : 's'} already loaded (${loadedSnapshots.length} in all).`
                : loadedSnapshots.length > 1
                ? `Loaded ${loadedSnapshots.length} snapshots (${totalDevices} device records in all). Showing the newest, from ${bestSnapTs !== null ? window.formatDateTime(bestSnapTs) : loadedSnapshots[bestIndex].sourceFile}.${skippedNote}`
                : `Loaded ${globalTopologyData.length} devices.`,
            skipped.length > 0 ? "orange" : "green"
        );
    } catch (err) {
        if (myGeneration !== loadFilesGeneration) return; // a newer call owns the status line
        if (err && err.abortBatch) {
            // Autoload only: a scan started meanwhile. Stay quiet and leave manual load available.
            window.setStatus("Choose a NetworkMap file and click Render Topology, or click Scan Network to start a new scan.", "orange");
        } else {
            if (parseSucceeded) {
                window.setStatus("The file loaded, but drawing it failed (" + ((err && err.message) || err) + "). Reload the page and load the file again; "
                    + "if it happens again, press F12 and copy the error from the Console tab when reporting it.", "red");
                throw err;
            }
            // A file that cannot be read is the file's problem, not the page's: say which file and stop here.
            window.setStatus(loadFailureText(currentName || (files[0] && files[0].name) || 'The file', err), "red");
            console.warn('Load failed', err);
        }
    } finally {
        // Only the current call resets the busy UI; a newer one owns the progress bar by now.
        if (myGeneration === loadFilesGeneration) {
            window.hideProgress();
            btn.disabled = false;
            if (folderBtn) folderBtn.disabled = false;
            if (scanBtn) scanBtn.disabled = false;
        }
    }
};

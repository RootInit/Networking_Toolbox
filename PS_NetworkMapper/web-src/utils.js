// Generic helpers used by every other file. Classic script, not a module - see
// graph-layout.js's footer comment - so everything below is a plain global.

// Escapes device-supplied strings (hostnames, LLDP descriptions) before they reach innerHTML.
var HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
window.esc = function(val) {
    if (val === null || val === undefined) return "";
    return String(val).replace(/[&<>"']/g, c => HTML_ESCAPES[c]);
};

// PowerShell's ConvertTo-Json serializes a single-element array as a bare object, so normalize any
// JSON-sourced collection through this before .length/.forEach/.map.
window.asArray = function(val) {
    if (Array.isArray(val)) return val.filter(item => item !== null && item !== undefined);
    if (val === null || val === undefined) return [];
    return [val];
};

// Client list order: IPv4 numerically, then anything else that is an address (IPv6, garbage) by text,
// then no address at all ("Unknown", null, empty) last. The old comparator turned a null or an IPv6
// address into NaN, which a sort treats as "equal to everything", so the CSV came out in an order that
// depended on where those rows started.
function clientIpRank(ip) {
    if (ip === null || ip === undefined || ip === '' || ip === 'Unknown') return { tier: 2, n: 0, s: '' };
    var text = String(ip);
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
    if (m && [m[1], m[2], m[3], m[4]].every(o => +o <= 255)) {
        return { tier: 0, n: ((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4], s: text };
    }
    return { tier: 1, n: 0, s: text };
}
window.compareClientIps = function(a, b) {
    var x = clientIpRank(a), y = clientIpRank(b);
    if (x.tier !== y.tier) return x.tier - y.tier;
    if (x.n !== y.n) return x.n - y.n;
    return x.s < y.s ? -1 : x.s > y.s ? 1 : 0;
};

// Keyboard activation for non-native interactive elements; pairs with tabindex="0" in index.html.
window.activateOnKey = function(event, fn) {
    if (event.key === 'Enter' || event.key === ' ' || event.key === 'Spacebar') {
        event.preventDefault();
        fn();
    }
};

// The bundle is deliberately standalone-openable, but every fetch('/api/...') then resolves against
// file:// and rejects with the same TypeError a vanished server gives. This tells the two apart.
window.isFileOrigin = (window.location.protocol === 'file:');

// The browser's "Failed to fetch" reads identically for a stopped server, a wrong port and file://.
window.describeServerError = function(err) {
    if (window.isFileOrigin) {
        return "This page was opened directly from disk, so it has no server to talk to. " +
               "Scanning, rescans and saved settings need Start-NetworkMapper.ps1 running - " +
               "start it and use the http://localhost:<port>/ address it prints.";
    }
    // Set by callers that timed the attempt: a long wait then a failure means the connection was
    // accepted but never answered - a blocked server, so "is it running?" would misdirect.
    if (err && err.serverUnresponsive) {
        return "The local server accepted the connection but never answered. It is still " +
               "running, but blocked serving another request - check Mapper_Debug.log for a " +
               "SLOW REQUEST line naming what held it up, then try again.";
    }
    var detail = (err && err.message) ? err.message : String(err);
    return "Could not reach the local server at " + window.location.origin + " (" + detail + "). " +
           "Check that the Start-NetworkMapper.ps1 window is still running and that its " +
           "\"Web UI listening on\" address matches this tab's.";
};

// For a catch block around an /api/ call: a fetch that never connected (TypeError) or an answer that
// was not JSON (SyntaxError - an empty 404, a proxy page) both mean "the server is not the one this
// page expects", which describeServerError explains with a fix. Anything else keeps its own message.
window.requestFailureText = function(err) {
    if (err && (err.name === 'TypeError' || err.serverUnresponsive || window.isFileOrigin)) {
        return window.describeServerError(err);
    }
    if (err && err.name === 'SyntaxError') {
        return "The local server sent an answer this page could not read. Restart " +
               "Start-NetworkMapper.ps1 and open the viewer again from the link it prints.";
    }
    return (err && err.message) ? err.message : String(err);
};

// ---- API error text and the ended-session banner.
//
// The server (WebServer.ps1) answers every refused /api/ call with a JSON body carrying `error`, which
// is what a status line should show rather than the bare "HTTP 403". The one 403 an operator meets is the
// per-launch token: the mapper was restarted, the token changed, and this tab still holds the old
// cookie. Reloading the page shows the sign-in page (WebServer.ps1 /login), or the link the console
// prints opens a fresh session - so it gets a banner of its own, with a sign-in link, rather than a
// status line that the next poll overwrites.
window.SESSION_ENDED_MESSAGE = "You are signed out - this tab's session ended (signed out, timed out, or ended by an admin). Sign in again to keep working.";
window.SIGN_IN_PATH = '/login';

// True for the token refusal, read from the server's own words ("Session token missing or stale ...
// reopen the viewer from the link printed in the PowerShell window"), so a 403 for another reason
// (a non-loopback client, a bad Host header) keeps its own message.
window.isSessionEndedError = function(status, errorText) {
    var code = Number(status);
    return (code === 403 || code === 401) && /\btoken\b|launch link|reopen the viewer|sign in again/i.test(String(errorText || ''));
};

// The server's text for a failed API response, given the body the caller already parsed (an object,
// a JSON string, or nothing). `reason` is what the job-status endpoints use. Falls back to the status
// code only when the server said nothing readable. An ended session also raises the banner, and the
// caller gets the banner's sentence, so every surface says the same thing.
window.apiErrorText = function(resp, body) {
    var status = resp && typeof resp.status === 'number' ? resp.status : null;
    var parsed = body;
    if (typeof parsed === 'string') {
        try { parsed = JSON.parse(parsed); } catch (e) { parsed = { error: parsed.length <= 300 ? parsed : '' }; }
    }
    var text = '';
    if (parsed && typeof parsed === 'object') {
        if (typeof parsed.error === 'string' && parsed.error.trim()) text = parsed.error.trim();
        else if (typeof parsed.reason === 'string' && parsed.reason.trim()) text = parsed.reason.trim();
    }
    if (window.isSessionEndedError(status, text)) {
        window.showSessionEndedBanner(text);
        return window.SESSION_ENDED_MESSAGE;
    }
    if (text) return text;
    return status === null ? 'no response' : 'HTTP ' + status;
};

// Reads a failed response's body itself, for call sites that had not; never throws.
window.readApiError = async function(resp) {
    var body = null;
    try { body = await resp.text(); } catch (e) { body = null; }
    return window.apiErrorText(resp, body);
};

// One banner per tab, built once and kept: the session does not come back without a reload. The
// server's own sentence goes under ours, escaped, since it is text from outside this page.
window.showSessionEndedBanner = function(serverText) {
    if (typeof document === 'undefined' || !document || typeof document.createElement !== 'function') return null;
    var el = document.getElementById ? document.getElementById('session-ended-banner') : null;
    if (!el) {
        el = document.createElement('div');
        el.id = 'session-ended-banner';
        el.setAttribute('role', 'alert');
        var parent = document.body || document.documentElement;
        if (!parent) return null;
        parent.appendChild(el);
    }
    var detail = serverText && serverText !== window.SESSION_ENDED_MESSAGE
        ? '<span class="session-ended-detail">Server: ' + window.esc(serverText) + '</span>' : '';
    // Not on a page opened from disk: there is no server to sign in to.
    var signIn = window.isFileOrigin ? ''
        : ' <a class="session-ended-signin" href="' + window.SIGN_IN_PATH + '">Sign in again</a>';
    el.innerHTML = '<strong>' + window.esc(window.SESSION_ENDED_MESSAGE) + '</strong>' + signIn + detail;
    return el;
};

// How long to wait before sending a refused request again, or null to hand the response to the caller.
// Only a 429 the server marked as retryable (X-PSNM-Retry: the request was never started), at most
// three times, and only when the body can be sent again (a string or nothing, not a stream).
window.API_RETRY_LIMIT = 3;
window.apiRetryDelayMs = function(resp, attempt, init) {
    if (!resp || resp.status !== 429 || !resp.headers || typeof resp.headers.get !== 'function') return null;
    if (resp.headers.get('X-PSNM-Retry') !== '1') return null;
    if (attempt >= window.API_RETRY_LIMIT) return null;
    var body = init && init.body;
    if (body !== undefined && body !== null && typeof body !== 'string') return null;
    var secs = parseFloat(resp.headers.get('Retry-After'));
    if (!(secs > 0)) secs = 1;
    return Math.min(secs, 5) * 1000 + Math.floor(Math.random() * 250) * (attempt + 1);
};

// A poll the user did not ask for (status, schedule, change feed): marked so the server does not count
// it as activity, which would keep an idle session alive forever.
window.backgroundFetchInit = function(init) {
    var out = {};
    var src = init || {};
    Object.keys(src).forEach(function(k) { out[k] = src[k]; });
    var headers = {};
    var h = src.headers || {};
    Object.keys(h).forEach(function(k) { headers[k] = h[k]; });
    headers['X-PSNM-Background'] = '1';
    out.headers = headers;
    return out;
};

// Every /api/ call goes through here, including the polls and best-effort loads that drop a failed
// response without reading it (the snapshot autoload, the session password, a status poll's 403).
// A 403 is inspected on a clone, so the caller's own read of the body is untouched.
(function installApiFetchWatch() {
    var nativeFetch = window.fetch;
    if (typeof nativeFetch !== 'function' || nativeFetch.psnmWatched) return;
    var isApi = function(input) {
        var url = typeof input === 'string' ? input : (input && input.url) || '';
        return /^(?:https?:\/\/[^/]+)?\/api\//i.test(String(url));
    };
    var watched = function(input, init) {
        var attempt = 0;
        var once = function() {
            return nativeFetch.call(window, input, init).then(function(resp) {
                // The server's per-session request cap (several tabs, or a slow link) answers 429 with
                // X-PSNM-Retry before doing any work, so the same request is safe to send again shortly.
                var retryWait = window.apiRetryDelayMs(resp, attempt, init);
                if (retryWait !== null && isApi(input)) {
                    attempt++;
                    return new Promise(function(resolve) { setTimeout(resolve, retryWait); }).then(once);
                }
                if (resp && (resp.status === 403 || resp.status === 401) && isApi(input) && typeof resp.clone === 'function') {
                    try {
                        resp.clone().text().then(function(text) { window.apiErrorText(resp, text); }, function() {});
                    } catch (e) { /* a body that cannot be cloned is left to the caller */ }
                }
                return resp;
            });
        };
        return once();
    };
    watched.psnmWatched = true;
    window.fetch = watched;
})();

// Mirrors a client-side error into Mapper_Debug.log, since the console alone is easy to lose.
// Fire-and-forget: failed POSTs are swallowed so error reporting can't raise a second error.
var reportedClientErrors = new Set();
window.reportClientError = function(message, opts) {
    opts = opts || {};
    // Once per (source, message) per page load, so an error in a poll loop can't flood the log.
    var key = (opts.source || '') + '|' + message;
    if (reportedClientErrors.has(key)) return;
    reportedClientErrors.add(key);

    try {
        fetch('/api/client-error', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                message: String(message),
                source: opts.source || 'status',
                url: window.location.href,
                stack: opts.stack || (opts.error && opts.error.stack) || '',
            }),
        }).catch(() => {});
    } catch (e) { /* fetch itself unavailable/throwing - nothing else to do */ }
};

// "ResizeObserver loop completed with undelivered notifications" is a benign warning Chromium
// dispatches as a window `error` event (vis-network triggers it during panel transitions); it is
// neither shown (app.js window.onerror) nor logged.
var IGNORED_ERROR_MESSAGES = /ResizeObserver loop/;

// Catches errors that never reach a try/catch calling setStatus(..., "red").
window.addEventListener('error', function(e) {
    if (IGNORED_ERROR_MESSAGES.test(e.message || '')) return;
    window.reportClientError(e.message || 'Uncaught error', {
        source: 'window.onerror', stack: e.error && e.error.stack,
    });
});
window.addEventListener('unhandledrejection', function(e) {
    var reason = e.reason;
    window.reportClientError((reason && reason.message) || String(reason), {
        source: 'unhandledrejection', stack: reason && reason.stack,
    });
});

// #status-text is hidden unless the Load tab is active, yet many callers fire while it is hidden -
// so mirror to showMapStatus when it isn't visible, and skip when it is. opts.noMirror lets a
// caller that already wrote its own detailed showMapStatus suppress this generic echo.
// opts.report === false marks a red message that answers the user's own input (a refused form,
// nothing selected yet): shown as an error, but it is not a fault of the page to log.
window.setStatus = function(msg, color="blue", opts) {
    var el = document.getElementById('status-text');
    if(el) { el.innerText = msg; el.style.color = color; }
    if (!(opts && opts.noMirror) && (!el || el.offsetParent === null) && typeof window.showMapStatus === 'function') {
        window.showMapStatus(msg);
    }
    // "red" is this app's convention for an error, so every user-visible error gets logged.
    if (color === "red" && !(opts && opts.report === false)) { window.reportClientError(msg, { source: 'status' }); }
};

window.formatAge = function(ms) {
    var sec = Math.floor(ms / 1000);
    if (sec < 60) return 'just now';
    var min = Math.floor(sec / 60);
    if (min < 60) return `${min} minute${min === 1 ? '' : 's'} ago`;
    var hr = Math.floor(min / 60);
    if (hr < 24) return `${hr} hour${hr === 1 ? '' : 's'} ago`;
    var day = Math.floor(hr / 24);
    return `${day} day${day === 1 ? '' : 's'} ago`;
};

var crawlAgeInterval = null;

// Returns finite epoch ms, or null. Use everywhere a *Timestamp field is sorted, diffed or plotted:
// a truthy-but-unparseable string passes a `!x` guard and then yields NaN or "Invalid Date".
window.parseTimestampMs = function(ts) {
    if (!ts) return null;
    var ms = new Date(ts).getTime();
    return isNaN(ms) ? null : ms;
};

// A quick check (lib/QuickCheck.ps1) writes a snapshot whose CrawlInfo.Mode is 'quick': port, alarm,
// virtual-chassis, STP and neighbor status as of the check, everything else carried over from the
// crawl captured at CrawlInfo.DetailsFrom.
window.isQuickCheckInfo = function(crawlInfo) {
    return !!(crawlInfo && typeof crawlInfo === 'object' && crawlInfo.Mode === 'quick');
};

var MONTH_SHORT = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function pad2Time(n) { return (n < 10 ? '0' : '') + n; }

// "16 Dec 05:05" (local time), with the year when it is not this year's: a snapshot's time wherever
// it labels one (the snapshot dropdown, the status line, search results, the device history).
window.formatDateTime = function(ms, nowMs) {
    var d = new Date(ms);
    var year = d.getFullYear() !== new Date(nowMs === undefined ? Date.now() : nowMs).getFullYear() ? ' ' + d.getFullYear() : '';
    return d.getDate() + ' ' + MONTH_SHORT[d.getMonth()] + year + ' ' + pad2Time(d.getHours()) + ':' + pad2Time(d.getMinutes());
};
// "12:05" for a time today, "14 Dec 11:30" for another day (local time), as the Change history writes it.
window.formatClockTime = function(ms, nowMs) {
    var d = new Date(ms), now = new Date(nowMs);
    var hhmm = pad2Time(d.getHours()) + ':' + pad2Time(d.getMinutes());
    var sameDay = d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate();
    return sameDay ? hhmm : d.getDate() + ' ' + MONTH_SHORT[d.getMonth()] + ' ' + hhmm;
};

// The badge text for a quick-check snapshot: "Status updated 12:05 (quick check, 3 minutes ago) -
// full details from 11:30". Without a usable DetailsFrom the second half is left out.
window.quickCheckAgeText = function(scanMs, nowMs, crawlInfo) {
    var text = 'Status updated ' + window.formatClockTime(scanMs, nowMs) + ' (quick check, ' + window.formatAge(Math.max(0, nowMs - scanMs)) + ')';
    var detailsMs = window.parseTimestampMs(crawlInfo && crawlInfo.DetailsFrom);
    if (detailsMs !== null) text += ' - full details from ' + window.formatClockTime(detailsMs, nowMs);
    return text;
};

// "Crawled 05:05 (4 minutes ago)", or "Crawled 14 Dec 05:05 (2 days ago)".
window.crawlAgeText = function(scanMs, nowMs) {
    return 'Crawled ' + window.formatClockTime(scanMs, nowMs) + ' (' + window.formatAge(Math.max(0, nowMs - scanMs)) + ')';
};

// The badge's tooltip: what its colour means, since the colour alone says it.
window.crawlAgeTitle = function(freshness, settings) {
    var word = freshness === 'fresh' ? 'Recent' : (freshness === 'stale' ? 'Getting old' : 'Out of date');
    return word + ': green while under ' + settings.crawlAgeFreshMin + ' min old, amber until ' + settings.crawlAgeStaleMin
        + ' min, then red (Settings > Health thresholds).';
};

// The loaded snapshots after a new one joins them, without letting quick checks pile up: a page left
// open with a check every 5 minutes would otherwise hold another full copy of the fleet every time.
// Like the server's retention (Remove-MapperOldQuickSnapshots): quick-check snapshots older than the
// newest crawl snapshot are dropped, then all but the newest `keep`. Crawl snapshots are never dropped.
window.trimQuickSnapshots = function(snapshots, keep) {
    if (!Array.isArray(snapshots)) return [];
    if (typeof keep !== 'number' || keep < 1) keep = 3;
    var time = function(s) { var t = window.parseTimestampMs(s && s.scanTimestamp); return t === null ? -Infinity : t; };
    var newestCrawl = -Infinity;
    snapshots.forEach(function(s) { if (!window.isQuickCheckInfo(s && s.crawlInfo)) newestCrawl = Math.max(newestCrawl, time(s)); });
    var quick = snapshots.filter(function(s) { return window.isQuickCheckInfo(s && s.crawlInfo) && time(s) >= newestCrawl; })
        .sort(function(a, b) { return time(b) - time(a); })
        .slice(0, keep);
    return snapshots.filter(function(s) { return !window.isQuickCheckInfo(s && s.crawlInfo) || quick.indexOf(s) !== -1; });
};

// Re-rendered on an interval so it can't go stale. A file with no usable ScanTimestamp shows
// "unknown" rather than an error. crawlInfo: the snapshot's CrawlInfo, for the quick-check wording.
window.renderCrawlAge = function(scanTimestampIso, crawlInfo) {
    var badge = document.getElementById('crawl-age-badge');
    if (crawlAgeInterval) { clearInterval(crawlAgeInterval); crawlAgeInterval = null; }
    if (!badge) return;

    var scanMs = window.parseTimestampMs(scanTimestampIso);
    if (scanMs === null) {
        badge.className = 'crawl-age unknown';
        badge.textContent = 'Capture time unknown';
        badge.style.display = 'block';
        return;
    }
    var scanDate = new Date(scanMs);

    function update() {
        var settings = window.loadSettings();
        var ageMs = Math.max(0, Date.now() - scanDate.getTime());
        var ageMin = ageMs / 60000;
        var freshness = ageMin < settings.crawlAgeFreshMin ? 'fresh' : (ageMin < settings.crawlAgeStaleMin ? 'stale' : 'old');
        badge.className = 'crawl-age ' + freshness;
        badge.textContent = window.isQuickCheckInfo(crawlInfo)
            ? window.quickCheckAgeText(scanDate.getTime(), Date.now(), crawlInfo)
            : window.crawlAgeText(scanDate.getTime(), Date.now());
        badge.title = window.crawlAgeTitle(freshness, settings);
        badge.style.display = 'block';
    }
    update();
    crawlAgeInterval = setInterval(update, 30000);
};

// Best-effort string matching on vendor names, not a certified inventory.
var VENDOR_CATEGORY_RULES = [
    // A HAIPE encryptor (TACLANE and kin) terminates IP, so its ciphertext side learns on a switch
    // port like any host. The vendor is the only signal in a MAC table, and General Dynamics builds
    // more than encryptors - this marks a port worth confirming against the unit itself, not a
    // positive identification.
    { category: 'Crypto/INE', keywords: ['general dynamics', 'gd mission'] },
    // Ordered above Laptop-OEM: for vendors selling both, a hit in a client MAC table is the AP/switch.
    { category: 'Network-Infra', keywords: ['cisco', 'juniper', 'aruba', 'hewlett packard enterprise', 'hpe ', 'arista', 'ubiquiti', 'extreme networks', 'netgear', 'fortinet', 'palo alto'] },
    { category: 'Phone', keywords: ['poly', 'yealink', 'avaya', 'grandstream', 'mitel', 'snom', 'shoretel', 'aastra'] },
    { category: 'Laptop-OEM', keywords: ['dell', 'hewlett packard', 'hewlett-packard', 'lenovo', 'panasonic', 'getac', 'apple', 'microsoft'] },
    // These OUIs name the Ethernet chipset, not the outer brand - a dock or USB adapter.
    { category: 'Dock/Adapter-Chipset', keywords: ['realtek', 'asix electronics'] },
];

// vendor is null when the OUI is unregistered or randomized; 'Unknown' is reserved for that case
// and a registered-but-uncategorized vendor is 'Other' - the two differ when scanning for anomalies.
window.lookupVendor = function(mac) {
    if (!mac || typeof mac !== 'string') return { vendor: null, category: 'Unknown' };
    var prefix = mac.replace(/[:\-.]/g, '').toUpperCase().slice(0, 6);
    if (prefix.length !== 6 || typeof window.OUI_DATABASE === 'undefined') return { vendor: null, category: 'Unknown' };

    var vendor = window.OUI_DATABASE[prefix];
    if (!vendor) return { vendor: null, category: 'Unknown' };

    var vendorLower = vendor.toLowerCase();
    for (var i = 0; i < VENDOR_CATEGORY_RULES.length; i++) {
        var rule = VENDOR_CATEGORY_RULES[i];
        if (rule.keywords.some(kw => vendorLower.indexOf(kw) !== -1)) {
            return { vendor: vendor, category: rule.category };
        }
    }
    return { vendor: vendor, category: 'Other' };
};

// Client.Port and MedNeighbor.LocalPort can carry a logical-unit suffix while Interfaces Ports are
// bare. Matches Get-JunosNodeData.ps1's PortDesc normalization so all three share one key.
window.normalizePort = function(port) {
    return String(port || '').replace(/\.\d+$/, '');
};

// Finds a phone with a PC behind its built-in switch port by grouping clients per physical port.
//   confirmed - LLDP-MED identified a phone/AP on this port.
//   likely    - 2+ MACs spanning 2+ VLANs (voice tagged, data untagged), no MED block.
//   possible  - 2+ MACs on one VLAN, which also fits an unmanaged hub or a stale mac-table entry.
window.detectDaisyChains = function(device) {
    var medByPort = new Map();
    window.asArray(device.MedNeighbors).forEach(m => {
        medByPort.set(window.normalizePort(m.LocalPort), m);
    });

    var byPort = new Map();
    window.asArray(device.TrueClients).forEach(c => {
        var port = window.normalizePort(c.Port);
        if (!byPort.has(port)) byPort.set(port, []);
        byPort.get(port).push(c);
    });

    var result = new Map();
    byPort.forEach((clients, port) => {
        var distinctMacs = new Set(clients.map(c => String(c.MAC).toLowerCase()));
        if (distinctMacs.size < 2) return;
        var distinctVlans = new Set(clients.map(c => String(c.VLAN_Tag)));

        var med = medByPort.get(port);
        // An AP advertises over LLDP-MED the same as a phone, and every wireless client bridges
        // through it, so without this every AP port reads as a confirmed daisy-chained phone.
        if (med && isAccessPointDescription(med.Description)) return;
        var confidence = med ? 'confirmed' : (distinctVlans.size >= 2 ? 'likely' : 'possible');
        result.set(port, {
            confidence: confidence,
            medDescription: med ? med.Description : null,
            clients: clients,
        });
    });
    return result;
};

// Stable cross-snapshot identity as "keyType:key". DeviceIP alone breaks on renumbering, so this
// reuses ConfigResolve.bestKeyForSave's serial > hostname > IP priority, not a second notion.
window.resolveDeviceIdentity = function(device) {
    var k = window.ConfigResolve.bestKeyForSave(device);
    return k.keyType + ':' + k.key;
};

// Mirrors detectDaisyChains so a port row can flag without walking its clients twice. A HAIPE
// encryptor terminates IP, so its ciphertext interface learns on the port like any host and the OUI
// is the only signal a MAC table carries.
window.detectEncryptorPorts = function(device) {
    var result = new Map();
    window.asArray(device.TrueClients).forEach(c => {
        if (window.lookupVendor(c.MAC).category !== 'Crypto/INE') return;
        var port = window.normalizePort(c.Port);
        if (!result.has(port)) result.set(port, []);
        result.get(port).push(c);
    });
    return result;
};

// Deliberately worded as a prompt to confirm: the vendor also builds radios and vehicle equipment,
// so the OUI narrows the port down, it does not identify the box on it.
window.renderEncryptorBadge = function(clients) {
    var vendors = Array.from(new Set(clients.map(c => window.lookupVendor(c.MAC).vendor).filter(Boolean)));
    var who = vendors.length ? vendors.join(', ') : 'A General Dynamics';
    return `<span class="ine-badge" title="${esc(who)} OUI learned on this port - consistent with an inline network encryptor (HAIPE/TACLANE), which terminates IP and so appears in the MAC table like any host. The same vendor builds non-crypto equipment, so confirm against the unit itself.">Inline Network Encryptor</span>`;
};

// Get-JunosNodeData already routes "WLAN Access Point" and ArubaOS LLDP blocks into MedNeighbors
// alongside phones, so the System Description is what separates the two here. This is the AP saying
// what it is, not an inference from an OUI - a vendor match alone can't tell an AP from a switch.
// "arubaos (model:" rather than "arubaos": an Aruba CX switch advertises ArubaOS-CX and is routed
// here too, and a switch is not an access point.
var AP_DESCRIPTION_KEYWORDS = ['access point', 'arubaos (model:', 'aironet', 'unifi', 'meraki mr', 'mist ap', 'air-ap', 'air-cap'];
function isAccessPointDescription(description) {
    var desc = String(description || '').toLowerCase();
    return AP_DESCRIPTION_KEYWORDS.some(kw => desc.indexOf(kw) !== -1);
}

window.detectAccessPointPorts = function(device) {
    var result = new Map();
    window.asArray(device.MedNeighbors).forEach(m => {
        if (!isAccessPointDescription(m.Description)) return;
        var port = window.normalizePort(m.LocalPort);
        if (!result.has(port)) result.set(port, []);
        result.get(port).push(m);
    });
    return result;
};

window.renderAccessPointBadge = function(neighbors) {
    var descs = Array.from(new Set(neighbors.map(n => n.Description).filter(d => d && d !== 'Unknown')));
    var names = Array.from(new Set(neighbors.map(n => n.Hostname).filter(h => h && h !== 'Unknown')));
    var detail = [names.join(', '), descs.join(' | ')].filter(Boolean).join(' - ');
    return `<span class="wap-badge" title="LLDP-MED identified: ${esc(detail || 'a WLAN access point')}">Wireless Access Point</span>`;
};

// Shared so drawer.js's port rows and nested client sub-rows render an identical badge.
window.renderDaisyChainBadge = function(chain) {
    if (chain.confidence === 'confirmed') {
        return `<span class="daisy-badge confirmed" title="LLDP-MED identified: ${esc(chain.medDescription)}">Phone + PC (confirmed)</span>`;
    }
    if (chain.confidence === 'likely') {
        return `<span class="daisy-badge possible" title="${chain.clients.length} devices on different VLANs share this port - likely a daisy-chained phone, but could be an unmanaged hub. No LLDP-MED confirmation seen.">Multiple devices (likely daisy-chain)</span>`;
    }
    return `<span class="daisy-badge possible" title="${chain.clients.length} devices share this port, all on the same VLAN - likely an unmanaged hub/switch. Weaker signal than different-VLAN sharing: could also be a stale mac-table entry from a device that recently moved ports.">Multiple devices (possible daisy-chain)</span>`;
};

// `indeterminate` is for phases that run as one sync block. Its stripe animates only `transform`,
// which Chromium composites off the main thread, so it moves while a width update would be frozen.
window.showProgress = function(text, percent, indeterminate) {
    document.getElementById('loadingBar').style.display = 'flex';
    document.getElementById('progress-text').innerText = text;
    var fill = document.getElementById('progress-fill');
    fill.style.width = percent + '%';
    fill.classList.toggle('indeterminate', !!indeterminate);
};

// Yields a tick so a just-set showProgress() paints before the caller's long synchronous block.
function nextPaint() {
    return new Promise(r => setTimeout(r, 0));
}

window.hideProgress = function() {
    document.getElementById('loadingBar').style.display = 'none';
};

// C4. Clients[].VLAN_Tag is an int or null, matching Vlans[].Tag. Null means the switch reported no
// 802.1Q tag for that VLAN.
window.formatVlanTag = function(tag) {
    if (tag === null || tag === undefined) return 'Unknown';
    return String(tag);
};

// C6. AuthFailed is the one failure that is positive evidence ABOUT the device: TCP/22 completed and
// sshd answered to reject the credentials, so the host is up and reachable. Every other status leaves
// that unknown, and the four connect-failure classes each say something different about where the fault is.
var SCAN_STATUS_MEANING = {
    AuthFailed: 'the device is up and reachable - sshd answered and rejected the credentials',
    Refused:    'the device is reachable at the IP layer - something refused the connection on port 22',
    NoRoute:    "no route from the scan host to this address - a fault in the SCAN HOST's routing",
    DnsFailed:  'the name could not be resolved, so nothing was contacted',
    Timeout:    'no answer before the deadline - the device may be down, filtered, or just slow',
    Partial:    'the session was cut short, so the data below is whatever arrived first',
    Aborted:    'the crawl stopped before this device was read',
};
window.scanStatusMeaning = function(status) {
    return SCAN_STATUS_MEANING[status] || null;
};

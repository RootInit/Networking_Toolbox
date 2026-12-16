// For routes that answer 202 while work runs on the server (GET /api/logs/anonymized, lib/WebLogs.ps1):
// the reply is 202 with Retry-After and { preparing: true, message, retryAfter }, and the client asks the
// same URL again after retryAfter seconds until the status is something else. fetchWhenReady does that
// and returns the first non-202 Response; a 202 body is never handed to the caller.
//   options.signal   an AbortSignal: aborting stops the wait at once (the promise rejects, name AbortError)
//   options.onWait   called with (message, elapsedMs) on each 202, before the wait
//   options.maxWaitMs  give up after this long in total (default 5 min): rejects with timedOut = true
(function () {
    'use strict';

    var config = { maxWaitMs: 5 * 60 * 1000, defaultRetrySeconds: 2, minRetryMs: 250, maxRetryMs: 30000, retryScale: 1 };

    function abortError() {
        var e = new Error('Stopped waiting.');
        e.name = 'AbortError';
        return e;
    }

    function sleep(ms, signal) {
        return new Promise(function (resolve, reject) {
            if (signal && signal.aborted) { reject(abortError()); return; }
            var t = null;
            function onAbort() { clearTimeout(t); reject(abortError()); }
            t = setTimeout(function () {
                if (signal) signal.removeEventListener('abort', onAbort);
                resolve();
            }, ms);
            if (signal) signal.addEventListener('abort', onAbort);
        });
    }

    // Seconds to wait from the body's retryAfter, else the Retry-After header, else the default; kept
    // within [minRetryMs, maxRetryMs] so a bad value neither hammers the server nor stalls the wait.
    function retryDelayMs(resp, body) {
        var s = body && typeof body.retryAfter === 'number' ? body.retryAfter : NaN;
        if (!isFinite(s) && resp && resp.headers && typeof resp.headers.get === 'function') s = parseFloat(resp.headers.get('Retry-After'));
        if (!isFinite(s) || s < 0) s = config.defaultRetrySeconds;
        var ms = Math.min(config.maxRetryMs, Math.max(config.minRetryMs, s * 1000));
        return ms * config.retryScale;
    }

    function waitText(maxWaitMs) {
        var mins = Math.round(maxWaitMs / 60000);
        return 'The server was still preparing it after ' + (mins >= 1 ? mins + ' min' : Math.round(maxWaitMs / 1000) + ' s') + '; stopped waiting.';
    }

    async function fetchWhenReady(url, options) {
        options = options || {};
        var signal = options.signal || null;
        var maxWait = options.maxWaitMs || config.maxWaitMs;
        var started = Date.now();
        for (;;) {
            if (signal && signal.aborted) throw abortError();
            var init = { cache: 'no-store' };
            if (signal) init.signal = signal;
            var resp = await fetch(url, init);
            if (signal && signal.aborted) throw abortError();
            if (resp.status !== 202) return resp;
            var body = null;
            try { body = await resp.json(); } catch (e) { body = null; }
            var waitMs = retryDelayMs(resp, body);
            var elapsed = Date.now() - started;
            if (elapsed + waitMs > maxWait) {
                var err = new Error(waitText(maxWait));
                err.name = 'ReadyTimeoutError';
                err.timedOut = true;
                throw err;
            }
            var message = body && typeof body.message === 'string' && body.message ? body.message : 'Preparing ...';
            if (typeof options.onWait === 'function') options.onWait(message, elapsed);
            await sleep(waitMs, signal);
        }
    }

    function isAbort(e) { return !!e && e.name === 'AbortError'; }

    window.fetchWhenReady = fetchWhenReady;
    window.PsnmReadyFetch = { fetchWhenReady: fetchWhenReady, retryDelayMs: retryDelayMs, isAbort: isAbort, config: config };
})();

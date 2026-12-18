// Junos wall-clock stamps: "2026-03-12 15:32:07 CET", as "System booted:", "Last configured:" and the
// alarm list print them. new Date() / Date.parse read only UTC, GMT, Z and the US zone abbreviations, so
// for CET, CEST, BST, JST, AEST and most others they return NaN, and everything built on them silently
// stopped evaluating outside the US. Prefer a numeric field where the crawler records one (UptimeSeconds,
// LastFlappedSeconds); this is the fallback for when only the string exists.
(function () {
    'use strict';

    // Minutes east of UTC. CST is read as US Central, as Date.parse does; IST is left out on purpose -
    // India, Ireland and Israel all print it, and a guessed offset is worse than an honest null.
    var ZONES = {
        UTC: 0, UT: 0, GMT: 0, Z: 0, WET: 0, WEST: 60, BST: 60,
        CET: 60, CEST: 120, MET: 60, MEST: 120, EET: 120, EEST: 180, MSK: 180, SAST: 120,
        EST: -300, EDT: -240, CST: -360, CDT: -300, MST: -420, MDT: -360, PST: -480, PDT: -420,
        AKST: -540, AKDT: -480, HST: -600,
        JST: 540, KST: 540, HKT: 480, SGT: 480, AWST: 480, ACST: 570, ACDT: 630, AEST: 600, AEDT: 660,
        NZST: 720, NZDT: 780,
    };

    // A zone Date.parse itself understands: Z, UTC/UT/GMT, the US abbreviations, or a numeric offset.
    var EXPLICIT_ZONE = /\dZ\s*$|[+-]\d{2}:?\d{2}\s*$|\b(?:UTC|UT|GMT|[ECMP][SD]T)\b/i;

    var STAMP = /^\s*(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?\s*([A-Za-z]{1,5}|[+-]\d{2}:?\d{2})?\s*$/;

    // Epoch ms, or null when the stamp is unreadable or names a zone this table does not know.
    function parseJunosTimestampMs(text) {
        if (text === null || text === undefined) return null;
        var s = String(text).replace(/\s*\(.*\)\s*$/, '');   // "(2w0d 01:03 ago)" if it is still attached
        var m = STAMP.exec(s);
        if (!m) {
            // Date.parse reads a stamp with no zone as the BROWSER's local time; the main format above
            // returns null for that ("the switch's local time, unknown"), so every other format must too.
            if (!EXPLICIT_ZONE.test(s)) return null;
            var ms = Date.parse(s);
            return isFinite(ms) ? ms : null;
        }
        var wall = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
        var zone = m[7];
        if (!zone) return null;                                // no zone: the switch's local time, unknown
        var offset;
        if (/^[+-]/.test(zone)) {
            var digits = zone.replace(':', '');
            offset = (digits[0] === '-' ? -1 : 1) * (parseInt(digits.slice(1, 3), 10) * 60 + parseInt(digits.slice(3, 5), 10));
        } else {
            offset = ZONES[zone.toUpperCase()];
            if (offset === undefined) return null;
        }
        return wall - offset * 60000;
    }

    var API = { parseJunosTimestampMs: parseJunosTimestampMs, ZONES: ZONES };
    if (typeof module !== 'undefined' && module.exports) module.exports = API;
    else if (typeof window !== 'undefined') {
        window.JunosTime = API;
        window.parseJunosTimestampMs = parseJunosTimestampMs;
    }
}());

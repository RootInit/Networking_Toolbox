// Junos version strings: parsing, validation and ordering, plus the model-pattern matching that the
// firmware targets in Settings use. Pure and DOM-free: the Compliance tab, rules.js and the test suite
// all run the same code.
//
// The shapes Junos prints after "Junos:" in "show version":
//
//   21.4R3-S5.4     major 21, minor 4, release type R, release 3, service release S5, build 4
//   22.4R3.25       no service release: R3 build 25
//   23.4R2-S3       no build (what people write in a target)
//   15.1X53-D59.4   an X (special) train: train 53, D-release 59, build 4. EX4300/EX4600/QFX 14.1X53 and
//                   15.1X53 carried these. An X train is a separate code branch, so it is NOT ordered
//                   against R releases of the same major.minor (compare() answers null).
//   18.1B1.3        a beta (B) release; ordered before the R release with the same number.
//   21.4R3-S5.4-EVO a Junos OS Evolved string; the -EVO suffix is kept and compared like the plain form.
//
// Ordering (compare): major, then minor, then release type, then release number, then service release
// (absent = 0, so 22.4R3 < 22.4R3-S1), then build. A build that is absent on EITHER side compares equal:
// a target of "23.4R2-S3" is met by a device on 23.4R2-S3.5. That makes compare() a wildcard match at
// the precision the less specific string was written with, which is what a firmware target means; for
// a total order (sorting a list of found versions) use compareStrict(), where an absent build sorts
// before any build.
//
// I (internal) and F (feature, pre-2013) releases parse, but compare only against the same type.

(function () {
    var VERSION_RE = /^(\d{1,2})\.(\d{1,2})(?:([RBFI])(\d{1,3})(?:-S(\d{1,3}))?|X(\d{1,3})-D(\d{1,4}))(?:\.(\d{1,4}))?(-EVO)?$/i;

    function clean(text) {
        if (text === null || text === undefined) return '';
        // "show version" prints "[21.4R3-S5.4]" in the package lines; tolerate the brackets and spaces.
        return String(text).trim().replace(/^\[|\]$/g, '').trim();
    }

    // A parsed version, or null when the text is not a Junos version string.
    function parse(text) {
        var raw = clean(text);
        var m = VERSION_RE.exec(raw);
        if (!m) return null;
        var isX = m[6] !== undefined;
        var type = isX ? 'X' : m[3].toUpperCase();
        return {
            raw: raw,
            major: parseInt(m[1], 10),
            minor: parseInt(m[2], 10),
            type: type,
            // For R/B/F/I the release number; for X the train number (53 in 15.1X53).
            release: parseInt(isX ? m[6] : m[4], 10),
            // S for R releases, D for X trains; 0 when absent.
            service: isX ? parseInt(m[7], 10) : (m[5] !== undefined ? parseInt(m[5], 10) : 0),
            serviceType: isX ? 'D' : (m[5] !== undefined ? 'S' : null),
            build: m[8] !== undefined ? parseInt(m[8], 10) : null,
            evo: !!m[9],
        };
    }

    function isValid(text) { return parse(text) !== null; }

    // Release types that can be ordered against each other within one major.minor. B precedes R; X, F
    // and I are separate branches and only order against themselves.
    var TYPE_RANK = { B: 0, R: 1 };

    function cmpNum(a, b) { return a < b ? -1 : a > b ? 1 : 0; }

    function compareParsed(a, b, strict) {
        if (!a || !b) return null;
        var c = cmpNum(a.major, b.major) || cmpNum(a.minor, b.minor);
        if (c) return c;
        if (a.type !== b.type) {
            if (TYPE_RANK[a.type] === undefined || TYPE_RANK[b.type] === undefined) return null;
            return cmpNum(TYPE_RANK[a.type], TYPE_RANK[b.type]);
        }
        c = cmpNum(a.release, b.release) || cmpNum(a.service, b.service);
        if (c) return c;
        if (a.build === null || b.build === null) {
            if (!strict) return 0;
            if (a.build === null && b.build === null) return 0;
            return a.build === null ? -1 : 1;
        }
        return cmpNum(a.build, b.build);
    }

    // -1 / 0 / 1, or null when either side is malformed or the two are on unrelated trains.
    function compare(a, b) {
        return compareParsed(typeof a === 'object' && a ? a : parse(a), typeof b === 'object' && b ? b : parse(b), false);
    }

    function compareStrict(a, b) {
        return compareParsed(typeof a === 'object' && a ? a : parse(a), typeof b === 'object' && b ? b : parse(b), true);
    }

    // Sorts version strings oldest first; unparseable strings go last in text order.
    function sortVersions(list) {
        return (list || []).slice().sort(function (x, y) {
            var c = compareStrict(x, y);
            if (c !== null) return c;
            var px = parse(x), py = parse(y);
            if (px && !py) return -1;
            if (!px && py) return 1;
            return String(x) < String(y) ? -1 : String(x) > String(y) ? 1 : 0;
        });
    }

    // ---- Model patterns ---------------------------------------------------------------------------
    //
    // A firmware target names the models it covers with a case-insensitive glob: "ex2300-*",
    // "ex4300-48p", "ex3400-??p". Only * (any run) and ? (one character) are special. Juniper model
    // names are letters, digits and hyphens (ex2300-c-12p, ex4300-48mp, qfx5120-48y-8c), so the pattern
    // alphabet is that plus the two wildcards, plus '.', '_' and '+' which some chassis strings carry.
    var PATTERN_RE = /^[a-z0-9*?._+-]+$/i;

    function validatePattern(pattern) {
        var p = String(pattern === null || pattern === undefined ? '' : pattern).trim();
        if (!p) return 'is empty';
        if (p.length > 64) return 'is longer than 64 characters';
        if (!PATTERN_RE.test(p)) return 'may only contain letters, digits, "-", ".", "_", "+" and the wildcards * and ?';
        return null;
    }

    function patternRegex(pattern) {
        var body = String(pattern).trim().toLowerCase().replace(/[.+^${}()|[\]\\]/g, '\\$&')
            .replace(/\*/g, '.*').replace(/\?/g, '.');
        return new RegExp('^' + body + '$');
    }

    function matchesPattern(pattern, model) {
        if (model === null || model === undefined || validatePattern(pattern)) return false;
        return patternRegex(pattern).test(String(model).trim().toLowerCase());
    }

    // How specific a pattern is: an exact name beats any wildcard, then more literal characters win.
    function specificity(pattern) {
        var p = String(pattern).trim();
        var literal = p.replace(/[*?]/g, '').length;
        return (/[*?]/.test(p) ? 0 : 1000) + literal;
    }

    // The target that governs `model`: the most specific matching pattern, ties to the earlier row.
    function targetFor(targets, model) {
        var best = null, bestScore = -1;
        (targets || []).forEach(function (t, i) {
            if (!t || !matchesPattern(t.pattern, model)) return;
            var s = specificity(t.pattern);
            if (s > bestScore) { best = Object.assign({ index: i }, t); bestScore = s; }
        });
        return best;
    }

    var JunosVersion = {
        parse: parse, isValid: isValid, compare: compare, compareStrict: compareStrict, sortVersions: sortVersions,
        validatePattern: validatePattern, matchesPattern: matchesPattern, specificity: specificity, targetFor: targetFor,
    };

    if (typeof module !== 'undefined' && module.exports) module.exports = JunosVersion;
    else if (typeof window !== 'undefined') window.JunosVersion = JunosVersion;
})();

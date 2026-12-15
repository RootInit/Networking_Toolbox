// Fleet compliance: firmware targets and the configuration baseline. Pure and DOM-free - the Compliance
// tab (compliance-view.js), the rule engine (rules.js) and the test suite all run this one file.
//
// Two halves:
//
//   1. Firmware. Each device's model is matched against the firmware targets saved in Settings
//      (junos-version.js does the glob and the version ordering) and given one status: on target,
//      newer, older (above the minimum when one is set), below minimum, no target set, version unknown,
//      or a different release train. A virtual chassis whose members report different versions is
//      flagged - see memberVersions() for why that needs a per-member field the crawler does not yet
//      record.
//
//   2. Config baseline. A fixed, documented set of best-practice checks for Junos EX access switches,
//      each a pure function over the device's "show configuration | display set" lines. A check
//      answers pass / fail / na (nothing on this switch it applies to) / unknown (the value it needs
//      was redacted), with evidence: the lines that matched, and in words what was expected.
//
// SECURITY. The configuration holds secrets. Every line that leaves this file as evidence goes
// through redactLine() first, which mirrors AgentExport.ps1's Protect-AgentConfigText: the value after
// any secret-bearing keyword is replaced, and any crypt or Junos $9$ hash anywhere on the line is
// replaced. Only lines that are in the snapshot are quoted; what was expected is described separately
// and never presented as a quote.
//
// Configuration semantics this file applies (all documented at the function that applies them):
//   - "deactivate <path>" lines take every "set <path> ..." line beneath them out of effect.
//   - Groups named in a top-level "set apply-groups" are expanded: "set groups G <rest>" counts as
//     "set <rest>". Nested apply-groups (under interfaces, protocols, ...) and "<*>" wildcard group
//     paths are NOT expanded; a check that misses a setting inherited that way fails visibly, with the
//     group line beside it in the evidence, rather than passing silently.

(function () {
    var JV = (typeof module !== 'undefined' && module.exports)
        ? require('./junos-version.js')
        : (typeof window !== 'undefined' ? window.JunosVersion : null);

    function list(value) {
        if (Array.isArray(value)) return value.filter(function (v) { return v !== null && v !== undefined; });
        if (value === null || value === undefined) return [];
        return [value];
    }
    function lower(v) { return v === null || v === undefined ? '' : String(v).toLowerCase(); }
    function unquote(v) { return String(v === null || v === undefined ? '' : v).replace(/^"(.*)"$/, '$1'); }
    function uniq(items) {
        var seen = new Set();
        return items.filter(function (x) { var k = String(x); if (seen.has(k)) return false; seen.add(k); return true; });
    }

    // -------------------------------------------------------------------------------------------
    // Redaction (a port of AgentExport.ps1 Protect-AgentConfigText)
    // -------------------------------------------------------------------------------------------

    var SECRET_KEYWORDS = ['secret', 'chap-secret', 'shared-secret', 'encrypted-password', 'plain-text-password-value',
        'authentication-password', 'privacy-password', 'authentication-key', 'privacy-key', 'hmac-key', 'community',
        'pre-shared-key', 'simple-password', 'password', 'key-string', 'hello-authentication-key', 'passphrase',
        'ssh-rsa', 'ssh-ed25519', 'ssh-ecdsa', 'ssh-dss']
        .sort(function (a, b) { return b.length - a.length; })
        .map(function (k) { return k.replace(/[-]/g, '\\-'); });
    var SECRET_VALUE_RE = new RegExp('((?<![\\w-])(?:' + SECRET_KEYWORDS.join('|') + '|md5[ \\t]+\\d+[ \\t]+key)[ \\t]+'
        + '(?:(?:ascii-text|hexadecimal)[ \\t]+)?)(?!\\d+[ \\t]+type[ \\t]|\\])("(?:[^"\\\\\\r\\n]|\\\\.)*"|[^\\s;]+)', 'gi');
    var NTP_KEY_VALUE_RE = /((?<![\w-])authentication-key[ \t]+\S+[ \t]+type[ \t]+\S+[ \t]+value[ \t]+)("(?:[^"\\\r\n]|\\.)*"|[^\s;]+)/gi;
    var HASH_RE = /\$(?:1|5|6|8|9)\$[^\s";]*/g;

    function redactLine(text) {
        if (text === null || text === undefined) return '';
        return String(text)
            .replace(SECRET_VALUE_RE, '$1"<REDACTED>"')
            .replace(NTP_KEY_VALUE_RE, '$1"<REDACTED>"')
            .replace(HASH_RE, '<REDACTED>');
    }

    // A value the capture (or an earlier redaction) already hid: a Junos $9$/crypt hash, a <REDACTED>
    // style placeholder, or a run of asterisks.
    function isRedactedValue(value) {
        var v = unquote(value);
        return /^\$\d\$/.test(v) || /redacted/i.test(v) || /^<[^>]*>$/.test(v) || /^\*+$/.test(v);
    }

    // -------------------------------------------------------------------------------------------
    // Set-format configuration
    // -------------------------------------------------------------------------------------------

    function hasConfig(device) {
        var text = device ? device.Configuration : null;
        if (text === null || text === undefined) return false;
        var s = String(text).trim();
        return s !== '' && s !== 'Unknown';
    }

    // { entries: [{path, text, group}], inactive: [...], groups: [names applied] }. `path` is the
    // statement without its leading "set " (and without "groups G " for an expanded group line); `text`
    // is the original line, which is what evidence quotes.
    function parseConfig(text) {
        var raw = String(text || '').split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);
        var sets = [];
        var deactivated = [];
        var applied = [];
        raw.forEach(function (line) {
            var m = /^set\s+(.+)$/.exec(line);
            if (m) {
                sets.push({ path: m[1], text: line });
                var ag = /^apply-groups\s+(.+)$/.exec(m[1]);
                if (ag) {
                    ag[1].replace(/[[\]]/g, ' ').split(/\s+/).filter(Boolean).forEach(function (g) { applied.push(unquote(g)); });
                }
                return;
            }
            m = /^deactivate\s+(.+)$/.exec(line);
            if (m) deactivated.push(m[1]);
        });
        var expanded = [];
        sets.forEach(function (entry) {
            var g = /^groups\s+(\S+)\s+(.+)$/.exec(entry.path);
            if (g) {
                if (applied.indexOf(unquote(g[1])) !== -1) expanded.push({ path: g[2], text: entry.text, group: unquote(g[1]) });
                return;
            }
            expanded.push({ path: entry.path, text: entry.text, group: null });
        });
        var isInactive = function (entry) {
            return deactivated.some(function (d) { return entry.path === d || entry.path.indexOf(d + ' ') === 0; });
        };
        return {
            entries: expanded.filter(function (e) { return !isInactive(e); }),
            inactive: expanded.filter(isInactive),
            groups: applied,
            lineCount: raw.length,
        };
    }

    // Every active entry whose path matches `re`, as [{entry, match}].
    function grep(cfg, re) {
        var out = [];
        cfg.entries.forEach(function (entry) {
            var m = re.exec(entry.path);
            if (m) out.push({ entry: entry, match: m });
        });
        return out;
    }
    function grepInactive(cfg, re) {
        return cfg.inactive.filter(function (entry) { return re.test(entry.path); });
    }
    function linesOf(hits) {
        return uniq(hits.map(function (h) { return redactLine((h.entry || h).text); }));
    }

    function stripUnit(name) { return unquote(name).replace(/\.\d+$/, ''); }

    // ---- Ethernet-switching ports, ELS and non-ELS ----------------------------------------------
    //
    // ELS (EX2300/EX3400/EX4300 on 15.1+, EX4600, EX4650):
    //   set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access|trunk
    // Non-ELS (EX2200/EX3300/EX4200/EX4550, pre-ELS EX4300):
    //   set interfaces ge-0/0/1 unit 0 family ethernet-switching port-mode access|trunk|tagged-access
    // In both, a port with "family ethernet-switching" and no mode is an access port.
    // Interface ranges carry the same statements under "interfaces interface-range NAME unit 0 ...", with
    // members named by "member ge-0/0/1", "member ge-0/0/*" or "member-range ge-0/0/0 to ge-0/0/23".
    // A range is treated as ONE object here (its name is what protocol stanzas reference); wildcard
    // members are not expanded.
    function switchingObjects(cfg) {
        if (cfg._switching) return cfg._switching;
        var objects = new Map();
        var disabled = new Set();
        grep(cfg, /^interfaces\s+(\S+)\s+disable$/).forEach(function (h) { disabled.add(unquote(h.match[1])); });
        grep(cfg, /^interfaces\s+interface-range\s+(\S+)\s+disable$/).forEach(function (h) { disabled.add('range:' + unquote(h.match[1])); });
        var touch = function (key, name, isRange, entry) {
            if (!objects.has(key)) objects.set(key, { key: key, name: name, range: isRange, mode: null, storm: null, vlans: [], lines: [], members: [] });
            var o = objects.get(key);
            if (entry) o.lines.push(entry);
            return o;
        };
        grep(cfg, /^interfaces\s+(\S+)\s+unit\s+0\s+family\s+ethernet-switching(?:\s+(.*))?$/).forEach(function (h) {
            var name = unquote(h.match[1]);
            if (name === 'interface-range') return;
            apply(touch(name, name, false, h.entry), h.match[2]);
        });
        grep(cfg, /^interfaces\s+interface-range\s+(\S+)\s+unit\s+0\s+family\s+ethernet-switching(?:\s+(.*))?$/).forEach(function (h) {
            var name = unquote(h.match[1]);
            apply(touch('range:' + name, name, true, h.entry), h.match[2]);
        });
        var rangeMembers = new Map();
        grep(cfg, /^interfaces\s+interface-range\s+(\S+)\s+member(?:-range)?\s+(.+)$/).forEach(function (h) {
            var name = unquote(h.match[1]);
            if (!rangeMembers.has(name)) rangeMembers.set(name, []);
            rangeMembers.get(name).push(unquote(h.match[2]));
        });
        objects.forEach(function (o) {
            if (o.range) o.members = rangeMembers.get(o.name) || [];
            if (!o.mode) o.mode = 'access';
            o.disabled = disabled.has(o.key);
        });
        cfg._switching = { objects: Array.from(objects.values()), rangeMembers: rangeMembers };
        return cfg._switching;

        function apply(o, rest) {
            var r = rest || '';
            var mode = /^(?:interface-mode|port-mode)\s+(\S+)/.exec(r);
            if (mode) o.mode = mode[1] === 'tagged-access' ? 'access' : mode[1];
            var storm = /^storm-control\s+(\S+)/.exec(r);
            if (storm) o.storm = unquote(storm[1]);
            var vm = /^vlan\s+members\s+(.+)$/.exec(r);
            if (vm) vm[1].replace(/[[\]]/g, ' ').split(/\s+/).filter(Boolean).forEach(function (v) { o.vlans.push(unquote(v)); });
        }
    }

    function accessObjects(cfg) {
        return switchingObjects(cfg).objects.filter(function (o) { return o.mode === 'access' && !o.disabled; });
    }

    // The ranges that name `port` as an explicit (non-wildcard) member.
    function rangesHolding(cfg, port) {
        var out = [];
        switchingObjects(cfg).rangeMembers.forEach(function (members, name) {
            if (members.indexOf(port) !== -1) out.push(name);
        });
        return out;
    }

    function objectLabel(o) { return o.range ? 'interface-range ' + o.name : o.name; }

    // Whether an access object is covered by a set of interface names (direct, or via a range that
    // explicitly lists it).
    function covered(cfg, o, names) {
        if (names.has('all') || names.has(o.name)) return true;
        if (o.range) return false;
        return rangesHolding(cfg, o.name).some(function (r) { return names.has(r); });
    }

    var PORT_LIST_MAX = 24;
    function portList(objects) {
        var labels = objects.map(objectLabel);
        return labels.length > PORT_LIST_MAX ? labels.slice(0, PORT_LIST_MAX).concat(['and ' + (labels.length - PORT_LIST_MAX) + ' more']) : labels;
    }

    // -------------------------------------------------------------------------------------------
    // The baseline checks
    // -------------------------------------------------------------------------------------------
    //
    // Syntax sources (Juniper TechLibrary; read 2026-12, see the README "Compliance" section):
    //   [BPDU]  "Configuring BPDU Protection for Spanning-Tree Instance Interfaces" / "spanning-tree BPDU
    //           protection": ELS puts bpdu-block under [edit protocols layer2-control], the original
    //           (non-ELS) CLI under [edit ethernet-switching-options]; bpdu-block-on-edge sits under
    //           [edit protocols (rstp|mstp|vstp)] and acts on ports spanning tree treats as edge.
    //   [STORM] "Using Storm Control to Prevent Network Outages": ELS defines a profile under
    //           [edit forwarding-options storm-control-profiles NAME] and binds it with
    //           "set interfaces X unit 0 family ethernet-switching storm-control NAME"; the factory
    //           default on ELS EX ships "storm-control-profiles default all" bound to every port.
    //           Non-ELS uses [edit ethernet-switching-options storm-control interface (all | X)].
    //   [LLDP]  "lldp" statement: [edit protocols lldp interface (all | name)], "disable" at the top.
    //   [NTP]   [edit system ntp server address] (with optional key/prefer/version/routing-instance).
    //   [SYSLOG][edit system syslog host (hostname | address) facility level].
    //   [SNMP]  [edit snmp community community-name authorization ...].
    //   [ROOT]  [edit system root-authentication (encrypted-password | ssh-rsa | ssh-ecdsa |
    //           ssh-ed25519 | load-key-file)]. Junos refuses a commit without it, so its absence
    //           usually means the configuration capture is incomplete.
    //   [SVC]   [edit system services]: telnet, ftp, finger, rlogin, rsh, xnm-clear-text,
    //           web-management http (cleartext) vs ssh, netconf ssh, web-management https.
    //   [DHCP]  "Understanding and Using Dynamic ARP Inspection" / DHCP snooping (ELS):
    //           [edit vlans NAME forwarding-options dhcp-security] (snooping; any statement there
    //           enables it before 17.1) and "... dhcp-security arp-inspection". Non-ELS:
    //           [edit ethernet-switching-options secure-access-port vlan (NAME | all)
    //           (examine-dhcp | arp-inspection)].
    // Where a statement's exact effect is uncertain, the check is tolerant and says so beside it.

    var SERVICE_PATTERNS = {
        telnet: /^system\s+services\s+telnet\b/,
        ftp: /^system\s+services\s+ftp\b/,
        http: /^system\s+services\s+web-management\s+http\b/,
        'xnm-clear-text': /^system\s+services\s+xnm-clear-text\b/,
        finger: /^system\s+services\s+finger\b/,
        rsh: /^system\s+services\s+rsh\b/,
        rlogin: /^system\s+services\s+rlogin\b/,
        'tftp-server': /^system\s+services\s+tftp-server\b/,
    };
    var SERVICE_WORDS = {
        telnet: 'Telnet', ftp: 'FTP', http: 'HTTP web management (J-Web without TLS)', 'xnm-clear-text': 'clear-text Junos XML protocol',
        finger: 'finger', rsh: 'rsh', rlogin: 'rlogin', 'tftp-server': 'TFTP server',
    };

    var CHECKS = [
        {
            id: 'root-authentication', failTitle: 'Root authentication missing', title: 'Root authentication is set', severity: 'warning', defaultEnabled: true,
            description: 'The root account has a password hash or SSH key.',
            hint: 'Set a root password with \'set system root-authentication plain-text-password\' (Junos stores only the hash). If it is set, rescan: the captured configuration may be incomplete.',
            params: [],
            run: function (cfg) {
                var hits = grep(cfg, /^system\s+root-authentication\s+(encrypted-password|ssh-rsa|ssh-ecdsa|ssh-ed25519|ssh-dsa|load-key-file)\b/);
                if (hits.length) return { status: 'pass', found: linesOf(hits) };
                return { status: 'fail', problem: 'has no root authentication in its configuration',
                    expected: ['a "set system root-authentication encrypted-password ..." line (or an ssh key under root-authentication)'],
                    note: 'Junos will not commit without root authentication, so this usually means the configuration capture is incomplete.' };
            },
        },
        {
            id: 'insecure-services', failTitle: 'Clear-text management service enabled', title: 'Only secure management services', severity: 'warning', defaultEnabled: true,
            description: 'Telnet, FTP, HTTP web management and other clear-text services are off; SSH and HTTPS only.',
            hint: 'Delete the clear-text services (for example \'delete system services telnet\', \'delete system services web-management http\') and use SSH and HTTPS.',
            params: [{ key: 'services', label: 'Services that must be off', type: 'list', allowed: Object.keys(SERVICE_PATTERNS),
                help: 'Any of: ' + Object.keys(SERVICE_PATTERNS).join(', ') }],
            defaults: { services: ['telnet', 'ftp', 'http', 'xnm-clear-text', 'finger', 'rsh', 'rlogin'] },
            run: function (cfg, p) {
                var found = [];
                var names = [];
                list(p.services).forEach(function (svc) {
                    var re = SERVICE_PATTERNS[svc];
                    if (!re) return;
                    var hits = grep(cfg, re);
                    if (hits.length) { names.push(SERVICE_WORDS[svc] || svc); found = found.concat(linesOf(hits)); }
                });
                var ssh = linesOf(grep(cfg, /^system\s+services\s+ssh\b/)).slice(0, 2);
                if (!names.length) return { status: 'pass', found: ssh };
                return { status: 'fail', problem: 'has clear-text management enabled: ' + joinWords(names),
                    found: uniq(found), expected: ['no "set system services" line for ' + joinWords(names)] };
            },
        },
        {
            id: 'snmp-community', failTitle: 'Default SNMP community name in use', title: 'No default SNMP community', severity: 'warning', defaultEnabled: true,
            description: 'No SNMP community uses a well-known name such as "public".',
            hint: 'Replace the community with a non-default name (or move to SNMPv3) and update the monitoring system to match.',
            params: [{ key: 'forbidden', label: 'Community names not allowed', type: 'list', help: 'Case-insensitive, one per line.' }],
            defaults: { forbidden: ['public', 'private'] },
            run: function (cfg, p) {
                var hits = grep(cfg, /^snmp\s+community\s+("(?:[^"\\]|\\.)*"|\S+)/);
                // One community name per configured community, however many lines it has.
                var names = uniq(hits.map(function (h) { return unquote(h.match[1]); }));
                if (!names.length) return { status: 'pass', note: 'No SNMPv1/v2c community is configured.' };
                var forbidden = list(p.forbidden).map(lower);
                var bad = names.filter(function (n) { return !isRedactedValue(n) && forbidden.indexOf(lower(n)) !== -1; });
                if (bad.length) {
                    var badHits = hits.filter(function (h) { return bad.indexOf(unquote(h.match[1])) !== -1; });
                    return { status: 'fail', problem: 'has an SNMP community with a well-known default name (' + joinWords(uniq(bad.map(lower))) + ')',
                        found: linesOf(badHits).slice(0, 4), expected: ['no community named ' + forbidden.join(' or ')] };
                }
                if (names.some(isRedactedValue)) {
                    return { status: 'unknown', note: 'SNMP community names are redacted in the captured configuration, so they cannot be compared.' };
                }
                return { status: 'pass', note: names.length + ' SNMP communit' + (names.length === 1 ? 'y' : 'ies') + ', none with a default name.' };
            },
        },
        {
            id: 'ntp-servers', failTitle: 'NTP servers missing', title: 'NTP servers configured', severity: 'info', defaultEnabled: true,
            description: 'At least one NTP server (and every expected one, if listed) is configured.',
            hint: 'Add the site NTP servers with \'set system ntp server <address>\', so log and alarm times line up across the fleet.',
            params: [{ key: 'servers', label: 'Expected NTP servers', type: 'hosts', help: 'Optional. IP addresses or host names; each must be configured.' }],
            defaults: { servers: [] },
            run: function (cfg, p) {
                // "ntp pool" is accepted as well as "ntp server": newer releases document a pool statement,
                // and either is a configured time source. Tolerant by design.
                var hits = grep(cfg, /^system\s+ntp\s+(?:server|pool)\s+(\S+)/);
                var have = uniq(hits.map(function (h) { return lower(unquote(h.match[1])); }));
                if (!have.length) return { status: 'fail', problem: 'has no NTP server configured', expected: ['a "set system ntp server <address>" line'] };
                var missing = list(p.servers).filter(function (s) { return have.indexOf(lower(s)) === -1; });
                if (missing.length) return { status: 'fail', problem: 'is missing expected NTP server' + (missing.length === 1 ? ' ' : 's ') + joinWords(missing),
                    found: linesOf(hits), expected: missing.map(function (s) { return '"set system ntp server ' + s + '"'; }) };
                return { status: 'pass', found: linesOf(hits) };
            },
        },
        {
            id: 'syslog-host', failTitle: 'Remote syslog missing', title: 'Remote syslog configured', severity: 'info', defaultEnabled: true,
            description: 'Logs are sent to at least one syslog host (and every expected one, if listed).',
            hint: 'Add the log collector with \'set system syslog host <address> any notice\'.',
            params: [{ key: 'hosts', label: 'Expected syslog hosts', type: 'hosts', help: 'Optional. IP addresses or host names; each must be configured.' }],
            defaults: { hosts: [] },
            run: function (cfg, p) {
                var hits = grep(cfg, /^system\s+syslog\s+host\s+(\S+)/);
                var have = uniq(hits.map(function (h) { return lower(unquote(h.match[1])); }));
                if (!have.length) return { status: 'fail', problem: 'sends no logs to a remote syslog host', expected: ['a "set system syslog host <address> ..." line'] };
                var missing = list(p.hosts).filter(function (s) { return have.indexOf(lower(s)) === -1; });
                if (missing.length) return { status: 'fail', problem: 'is missing expected syslog host' + (missing.length === 1 ? ' ' : 's ') + joinWords(missing),
                    found: linesOf(hits).slice(0, 6), expected: missing.map(function (s) { return '"set system syslog host ' + s + ' ..."'; }) };
                return { status: 'pass', found: linesOf(hits).slice(0, 6) };
            },
        },
        {
            id: 'lldp', failTitle: 'LLDP not enabled', title: 'LLDP enabled', severity: 'info', defaultEnabled: true,
            description: 'LLDP runs on the switch\'s interfaces (the mapper builds its links from LLDP).',
            hint: 'Enable LLDP with \'set protocols lldp interface all\' - the map draws links from it.',
            params: [],
            run: function (cfg) {
                var off = grep(cfg, /^protocols\s+lldp\s+disable$/);
                if (off.length) return { status: 'fail', problem: 'has LLDP turned off', found: linesOf(off), expected: ['no "set protocols lldp disable" line'] };
                var on = grep(cfg, /^protocols\s+lldp\s+interface\s+(\S+)(?:\s+(disable))?/).filter(function (h) { return !h.match[2]; });
                if (on.length) return { status: 'pass', found: linesOf(on).slice(0, 4) };
                return { status: 'fail', problem: 'has no LLDP configuration', expected: ['"set protocols lldp interface all"'],
                    note: 'Judged from the configuration only: the factory default enables LLDP with this line.' };
            },
        },
        {
            id: 'bpdu-protection', failTitle: 'Access ports without BPDU protection', title: 'BPDU protection on access ports', severity: 'info', defaultEnabled: true,
            description: 'Access ports shut down if a switch is plugged into them (bpdu-block, or bpdu-block-on-edge).',
            hint: 'Protect access ports: \'set protocols layer2-control bpdu-block interface <port>\' (ELS), \'set ethernet-switching-options bpdu-block interface <port>\' (older EX), or \'set protocols rstp bpdu-block-on-edge\' with the ports set as edge.',
            params: [],
            run: function (cfg) {
                var access = accessObjects(cfg);
                if (!access.length) return { status: 'na', note: 'No access ports are configured for Ethernet switching.' };
                // bpdu-block-on-edge is accepted fleet-wide as protection. It acts only on ports spanning
                // tree treats as edge; whether each access port IS edge is not judged here (edge can be
                // set per port, per range or with "interface all edge"), so this is the tolerant reading.
                var edge = grep(cfg, /^protocols\s+(?:rstp|mstp|vstp)\s+(?:.*\s)?bpdu-block-on-edge\b/);
                var all = grep(cfg, /^(?:protocols\s+layer2-control|ethernet-switching-options)\s+bpdu-block\s+interface\s+all\b(?!.*\bdisable$)/);
                if (edge.length || all.length) return { status: 'pass', found: linesOf(edge.concat(all)).slice(0, 4),
                    note: edge.length && !all.length ? 'bpdu-block-on-edge protects the ports spanning tree treats as edge ports.' : undefined };
                var blockHits = grep(cfg, /^(?:protocols\s+layer2-control|ethernet-switching-options)\s+bpdu-block\s+interface\s+(\S+)(.*)$/)
                    .filter(function (h) { return !/\bdisable\s*$/.test(h.match[2]); });
                var names = new Set(blockHits.map(function (h) { return stripUnit(h.match[1]); }));
                var bare = access.filter(function (o) { return !covered(cfg, o, names); });
                if (!bare.length) return { status: 'pass', found: linesOf(blockHits).slice(0, 6) };
                return { status: 'fail', problem: 'has ' + bare.length + ' of ' + access.length + ' access port' + (access.length === 1 ? '' : 's')
                        + ' without BPDU protection',
                    ports: portList(bare), found: linesOf(blockHits).slice(0, 6),
                    expected: ['"set protocols layer2-control bpdu-block interface <port>" (ELS)',
                        '"set ethernet-switching-options bpdu-block interface <port>" (non-ELS)',
                        '"set protocols rstp bpdu-block-on-edge" with the access ports as edge ports'] };
            },
        },
        {
            id: 'storm-control', failTitle: 'Access ports without storm control', title: 'Storm control on access ports', severity: 'info', defaultEnabled: true,
            description: 'Access ports rate-limit broadcast and unknown-unicast storms.',
            hint: 'Bind a storm-control profile: \'set forwarding-options storm-control-profiles default all\' and \'... family ethernet-switching storm-control default\' on the ports (ELS), or \'set ethernet-switching-options storm-control interface all\' (older EX).',
            params: [],
            run: function (cfg) {
                var access = accessObjects(cfg);
                if (!access.length) return { status: 'na', note: 'No access ports are configured for Ethernet switching.' };
                var allHits = grep(cfg, /^ethernet-switching-options\s+storm-control\s+interface\s+all\b/);
                if (allHits.length) return { status: 'pass', found: linesOf(allHits).slice(0, 3) };
                var perPort = grep(cfg, /^ethernet-switching-options\s+storm-control\s+interface\s+(\S+)/);
                var names = new Set(perPort.map(function (h) { return stripUnit(h.match[1]); }));
                var profiles = grep(cfg, /^forwarding-options\s+storm-control-profiles\s+(\S+)/);
                // Judged from statements only. ELS factory configs bind the "default" profile explicitly;
                // a platform that applied storm control with no configuration at all would read as a
                // fail here, which is why the check is info.
                var bare = access.filter(function (o) {
                    if (o.storm) return false;
                    if (!o.range) {
                        var viaRange = switchingObjects(cfg).objects.some(function (r) { return r.range && r.storm && r.members.indexOf(o.name) !== -1; });
                        if (viaRange) return false;
                    }
                    return !covered(cfg, o, names);
                });
                var evidence = linesOf(profiles).slice(0, 3).concat(linesOf(perPort).slice(0, 3));
                if (!bare.length) return { status: 'pass', found: evidence };
                return { status: 'fail', problem: 'has ' + bare.length + ' of ' + access.length + ' access port' + (access.length === 1 ? '' : 's')
                        + ' without storm control',
                    ports: portList(bare), found: evidence,
                    expected: ['"set interfaces <port> unit 0 family ethernet-switching storm-control <profile>" with the profile under "forwarding-options storm-control-profiles" (ELS)',
                        '"set ethernet-switching-options storm-control interface all" (non-ELS)'] };
            },
        },
        {
            id: 'dhcp-security', failTitle: 'User VLANs without DHCP snooping', title: 'DHCP snooping on user VLANs', severity: 'info', defaultEnabled: true,
            description: 'User VLANs have DHCP snooping (and ARP inspection where the switch uses it). Only judged where the switch already uses DHCP snooping on some VLAN, or the user VLANs are named in Settings.',
            hint: 'Enable DHCP snooping on the VLAN: \'set vlans <name> forwarding-options dhcp-security\' (ELS, add \'arp-inspection\' for ARP inspection) or \'set ethernet-switching-options secure-access-port vlan <name> examine-dhcp\' (older EX).',
            params: [{ key: 'userVlans', label: 'User VLANs (names or IDs)', type: 'vlans',
                help: 'Optional. Names, IDs or globs (STAFF*, 100-199 as 1??). Empty: VLANs with access ports, on switches that use DHCP snooping somewhere.' }],
            defaults: { userVlans: [] },
            run: function (cfg, p) {
                var ids = new Map();   // name -> id
                grep(cfg, /^vlans\s+(\S+)\s+vlan-id\s+(\d+)/).forEach(function (h) { ids.set(unquote(h.match[1]), h.match[2]); });
                var nameOf = function (token) {
                    var t = unquote(token);
                    if (ids.has(t)) return t;
                    var found = null;
                    ids.forEach(function (id, name) { if (!found && id === t) found = name; });
                    return found || t;
                };
                var els = grep(cfg, /^vlans\s+(\S+)\s+forwarding-options\s+dhcp-security\b(.*)$/);
                var legacy = grep(cfg, /^ethernet-switching-options\s+secure-access-port\s+vlan\s+(\S+)\s+(examine-dhcp|arp-inspection)\b/);
                var snoop = new Set(), arp = new Set();
                els.forEach(function (h) { var n = unquote(h.match[1]); snoop.add(n); if (/\barp-inspection\b/.test(h.match[2])) arp.add(n); });
                legacy.forEach(function (h) { var n = nameOf(h.match[1]); if (h.match[2] === 'examine-dhcp') snoop.add(n); else arp.add(n); });
                var usesArp = arp.size > 0;
                var named = list(p.userVlans);
                var userVlans;
                if (named.length) {
                    var all = uniq(Array.from(ids.keys()));
                    userVlans = all.filter(function (name) {
                        return named.some(function (pat) { return JV.matchesPattern(pat, name) || JV.matchesPattern(pat, ids.get(name)); });
                    });
                } else {
                    if (!snoop.size && !arp.size) return { status: 'na', note: 'The switch uses no DHCP snooping anywhere and no user VLANs are named in Settings.' };
                    var members = [];
                    accessObjects(cfg).forEach(function (o) { o.vlans.forEach(function (v) { members.push(nameOf(v)); }); });
                    // Non-ELS also lists members under the VLAN: "set vlans V interface ge-0/0/1.0".
                    grep(cfg, /^vlans\s+(\S+)\s+interface\s+\S+/).forEach(function (h) { members.push(unquote(h.match[1])); });
                    userVlans = uniq(members).filter(function (v) { return v !== 'all' && !/^default$/i.test(v); });
                }
                if (!userVlans.length) return { status: 'na', note: 'No user VLANs found on this switch.' };
                var coveredBy = function (set, v) { return set.has(v) || set.has('all'); };
                var noSnoop = userVlans.filter(function (v) { return !coveredBy(snoop, v) && !coveredBy(arp, v); });
                var noArp = usesArp ? userVlans.filter(function (v) { return !coveredBy(arp, v); }) : [];
                var found = linesOf(els.concat(legacy)).slice(0, 6);
                if (!noSnoop.length && !noArp.length) return { status: 'pass', found: found };
                var parts = [];
                if (noSnoop.length) parts.push('no DHCP snooping on VLAN' + (noSnoop.length === 1 ? ' ' : 's ') + joinWords(noSnoop));
                if (noArp.length) parts.push('no ARP inspection on VLAN' + (noArp.length === 1 ? ' ' : 's ') + joinWords(noArp));
                return { status: 'fail', problem: 'has ' + parts.join(', and '), found: found,
                    expected: ['"set vlans <name> forwarding-options dhcp-security' + (usesArp ? ' arp-inspection' : '') + '" (ELS)',
                        '"set ethernet-switching-options secure-access-port vlan <name> examine-dhcp" (non-ELS)'] };
            },
        },
        {
            id: 'unused-ports-disabled', failTitle: 'Unused ports left enabled', title: 'Unused ports disabled', severity: 'info', defaultEnabled: false,
            description: 'Physical ports with no link are administratively disabled. Off by default: a desk port with nothing plugged in right now is not necessarily unused.',
            hint: 'Disable ports that are not in use with \'set interfaces <port> disable\' (or put them in a parking VLAN).',
            params: [],
            needsInterfaces: true,
            run: function (cfg, p, device) {
                var sections = list(device && device.SectionsCaptured).map(String);
                if (sections.indexOf('INTERFACES_TERSE') === -1) return { status: 'unknown', note: 'The interface list was not captured, so link state is unknown.' };
                var disabled = new Set(grep(cfg, /^interfaces\s+(\S+)\s+disable$/).map(function (h) { return unquote(h.match[1]); }));
                var rows = list(device.Interfaces).filter(function (r) {
                    return r && r.Port && /^(?:ge|xe|mge|et)-\d+\/\d+\/\d+$/.test(String(r.Port)) && !r.Bundle;
                });
                if (!rows.length) return { status: 'na', note: 'No physical switch ports were listed.' };
                var idle = rows.filter(function (r) {
                    return lower(r.Link) === 'down' && lower(r.Admin) !== 'down' && !disabled.has(String(r.Port));
                }).map(function (r) { return String(r.Port); });
                if (!idle.length) return { status: 'pass', note: 'Every physical port with no link is disabled.' };
                var shown = idle.length > PORT_LIST_MAX ? idle.slice(0, PORT_LIST_MAX).concat(['and ' + (idle.length - PORT_LIST_MAX) + ' more']) : idle;
                return { status: 'fail', problem: 'has ' + idle.length + ' port' + (idle.length === 1 ? '' : 's') + ' with no link that ' + (idle.length === 1 ? 'is' : 'are') + ' not disabled',
                    ports: shown, expected: ['"set interfaces <port> disable" on each unused port'] };
            },
        },
    ];

    var CHECKS_BY_ID = new Map(CHECKS.map(function (c) { return [c.id, c]; }));

    function joinWords(items) {
        var all = list(items).map(String);
        if (all.length <= 1) return all.join('');
        if (all.length > 5) return all.slice(0, 5).join(', ') + ' and ' + (all.length - 5) + ' more';
        return all.slice(0, -1).join(', ') + ' and ' + all[all.length - 1];
    }

    // -------------------------------------------------------------------------------------------
    // Settings: firmware targets and baseline, normalised (migration) and validated (save)
    // -------------------------------------------------------------------------------------------
    //
    // Stored in Configuration.json under settings.firmwareTargets (array of {pattern, target, minimum})
    // and settings.configBaseline ({checks: {id: {enabled, ...params}}}). Absent keys mean no targets
    // and the default baseline - a config saved before this feature loads unchanged.

    function defaultBaseline() {
        var checks = {};
        CHECKS.forEach(function (c) {
            var entry = { enabled: c.defaultEnabled };
            Object.keys(c.defaults || {}).forEach(function (k) { entry[k] = c.defaults[k].slice(); });
            checks[c.id] = entry;
        });
        return { checks: checks };
    }

    function cleanList(value) {
        var items = Array.isArray(value) ? value : (typeof value === 'string' ? value.split(/[\r\n,]+/) : []);
        return uniq(items.map(function (s) { return String(s === null || s === undefined ? '' : s).trim(); }).filter(Boolean));
    }

    // Lenient: whatever is stored is read as far as it is valid, the rest falls back to defaults. A bad
    // row is dropped rather than failing the whole load (the save path is the strict one).
    function normalizeFirmwareTargets(raw) {
        if (!Array.isArray(raw)) return [];
        var out = [];
        raw.forEach(function (row) {
            if (!row || typeof row !== 'object') return;
            var pattern = String(row.pattern || '').trim().toLowerCase();
            var target = String(row.target || '').trim();
            var minimum = row.minimum === null || row.minimum === undefined ? '' : String(row.minimum).trim();
            if (JV.validatePattern(pattern) || !JV.isValid(target)) return;
            if (minimum && !JV.isValid(minimum)) minimum = '';
            out.push({ pattern: pattern, target: target, minimum: minimum || null });
        });
        return out;
    }

    function normalizeBaseline(raw) {
        var base = defaultBaseline();
        var stored = raw && typeof raw === 'object' && raw.checks && typeof raw.checks === 'object' ? raw.checks : {};
        CHECKS.forEach(function (c) {
            var s = stored[c.id];
            if (!s || typeof s !== 'object') return;
            if (typeof s.enabled === 'boolean') base.checks[c.id].enabled = s.enabled;
            (c.params || []).forEach(function (param) {
                if (s[param.key] === undefined) return;
                var items = cleanList(s[param.key]);
                if (param.allowed) items = items.map(lower).filter(function (x) { return param.allowed.indexOf(x) !== -1; });
                base.checks[c.id][param.key] = items;
            });
        });
        return base;
    }

    function normalizeSettings(settings) {
        var s = settings || {};
        return { firmwareTargets: normalizeFirmwareTargets(s.firmwareTargets), configBaseline: normalizeBaseline(s.configBaseline) };
    }

    // A stable string for cache keys: two settings objects that judge alike give the same signature.
    function signature(settings) { return JSON.stringify(normalizeSettings(settings)); }

    var HOST_RE = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9-]{1,63})*\.?|[0-9A-Fa-f:.]+)$/;
    var IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
    function validHost(text) {
        if (!HOST_RE.test(text) || text.length > 253) return false;
        if (IPV4_RE.test(text)) return text.split('.').every(function (o) { return parseInt(o, 10) <= 255; });
        if (/^[\d.]+$/.test(text)) return false;   // "10.1.1" is neither an address nor a name
        return true;
    }

    // Strict, for Save. rows: [{pattern, target, minimum}] as typed. Returns {value, errors}; each error
    // names the row and the field so the Settings message can say what to fix.
    function validateFirmwareTargets(rows) {
        var errors = [];
        var value = [];
        var seen = new Map();
        list(rows).forEach(function (row, i) {
            var n = i + 1;
            var pattern = String(row.pattern || '').trim().toLowerCase();
            var target = String(row.target || '').trim();
            var minimum = String(row.minimum || '').trim();
            if (!pattern && !target && !minimum) return;   // a blank row is ignored, not an error
            var where = 'Firmware target row ' + n;
            var pErr = JV.validatePattern(pattern);
            if (pErr) errors.push(where + ': model pattern ' + (pattern ? '"' + pattern + '" ' : '') + pErr + ' (for example ex2300-* or ex4300-48p)');
            if (!target) errors.push(where + ': target version is empty');
            else if (!JV.isValid(target)) errors.push(where + ': target version "' + target + '" is not a Junos version (for example 23.4R2-S3 or 21.4R3-S5.4)');
            if (minimum && !JV.isValid(minimum)) errors.push(where + ': minimum version "' + minimum + '" is not a Junos version (for example 22.4R3)');
            if (minimum && JV.isValid(minimum) && JV.isValid(target)) {
                var c = JV.compare(minimum, target);
                if (c === null) errors.push(where + ': minimum ' + minimum + ' and target ' + target + ' are on different release trains');
                else if (c > 0) errors.push(where + ': minimum ' + minimum + ' is newer than the target ' + target);
            }
            if (!pErr && seen.has(pattern)) errors.push(where + ': model pattern "' + pattern + '" repeats row ' + seen.get(pattern));
            if (!pErr) seen.set(pattern, n);
            value.push({ pattern: pattern, target: target, minimum: minimum || null });
        });
        return { value: errors.length ? null : value, errors: errors };
    }

    // raw: {checks: {id: {enabled, param: [..] or text}}} as read from the form.
    function validateBaseline(raw) {
        var errors = [];
        var value = { checks: {} };
        var stored = raw && raw.checks ? raw.checks : {};
        CHECKS.forEach(function (c) {
            var s = stored[c.id] || {};
            var entry = { enabled: typeof s.enabled === 'boolean' ? s.enabled : c.defaultEnabled };
            (c.params || []).forEach(function (param) {
                var items = s[param.key] === undefined ? (c.defaults && c.defaults[param.key] ? c.defaults[param.key].slice() : []) : cleanList(s[param.key]);
                var where = c.title + ' - ' + param.label;
                items.forEach(function (item) {
                    if (param.type === 'hosts' && !validHost(item)) errors.push(where + ': "' + item + '" is not an IP address or host name');
                    if (param.allowed && param.allowed.indexOf(lower(item)) === -1) errors.push(where + ': "' + item + '" is not one of ' + param.allowed.join(', '));
                    if (param.type === 'vlans' && JV.validatePattern(item)) errors.push(where + ': "' + item + '" is not a VLAN name, ID or pattern');
                    if (param.type === 'list' && !param.allowed && /\s/.test(item)) errors.push(where + ': "' + item + '" contains a space');
                });
                entry[param.key] = param.allowed ? items.map(lower) : items;
            });
            value.checks[c.id] = entry;
        });
        return { value: errors.length ? null : value, errors: errors };
    }

    // -------------------------------------------------------------------------------------------
    // Firmware status
    // -------------------------------------------------------------------------------------------

    var FIRMWARE_STATUS = {
        'on-target': { label: 'On target', rank: 5, tier: 'ok' },
        newer: { label: 'Newer than target', rank: 4, tier: 'info' },
        older: { label: 'Older than target', rank: 2, tier: 'warn' },
        'below-minimum': { label: 'Below minimum', rank: 0, tier: 'crit' },
        'not-comparable': { label: 'Different release train', rank: 3, tier: 'warn' },
        'unknown-version': { label: 'Version unknown', rank: 1, tier: 'neutral' },
        'no-target': { label: 'No target set', rank: 6, tier: 'neutral' },
    };

    // The model a target is matched against: the virtual-chassis master's, else the first member that
    // names one, else the inventory's chassis line. Lower case; null when nothing names it.
    function deviceModel(device) {
        var members = list(device && device.StackMembers);
        var master = members.find(function (m) { return m && m.IsMaster && m.Model; });
        var any = master || members.find(function (m) { return m && m.Model && m.Model !== 'Unknown'; });
        if (any && any.Model && any.Model !== 'Unknown') return lower(any.Model).trim();
        var chassis = list(device && device.ChassisInventory).find(function (r) { return r && /^chassis$/i.test(String(r.Item)); });
        if (chassis && chassis.Description) return lower(chassis.Description).trim();
        return null;
    }

    function versionOf(device) {
        var v = device ? device.JunosVersion : null;
        if (v === null || v === undefined) return null;
        var s = String(v).trim();
        return s === '' || s === 'Unknown' ? null : s;
    }

    // Per-member versions. The crawler records ONE version per device (the master's "show version"
    // block), so members carry no version today; this reads a member's JunosVersion (or Version) when
    // a capture provides it. Returns {applies, known, members, mixed}: applies when the device is a
    // multi-member virtual chassis, known when at least two members report a version.
    function memberVersions(device) {
        var members = list(device && device.StackMembers).filter(function (m) { return m && !/^notprsnt$/i.test(String(m.Status || '')); });
        var rows = members.map(function (m) {
            var v = m.JunosVersion !== undefined ? m.JunosVersion : m.Version;
            v = v === null || v === undefined || String(v).trim() === '' || v === 'Unknown' ? null : String(v).trim();
            return { fpc: m.FPC === undefined ? null : String(m.FPC), model: m.Model || null, version: v };
        });
        var withVersion = rows.filter(function (r) { return r.version !== null; });
        var distinct = uniq(withVersion.map(function (r) { return r.version; }));
        return {
            applies: rows.length > 1,
            known: rows.length > 1 && withVersion.length >= 2,
            members: rows,
            versions: distinct,
            mixed: rows.length > 1 && distinct.length > 1,
        };
    }

    function firmwareStatusOf(device, targets) {
        var model = deviceModel(device);
        var version = versionOf(device);
        var target = model ? JV.targetFor(targets, model) : null;
        var status;
        if (!target) status = 'no-target';
        else if (!version || !JV.isValid(version)) status = 'unknown-version';
        else {
            var c = JV.compare(version, target.target);
            if (c === null) status = 'not-comparable';
            else if (c === 0) status = 'on-target';
            else if (c > 0) status = 'newer';
            else if (target.minimum && JV.compare(version, target.minimum) !== null && JV.compare(version, target.minimum) < 0) status = 'below-minimum';
            else status = 'older';
        }
        var vc = memberVersions(device);
        return {
            deviceIp: String(device.DeviceIP), hostname: device.Hostname, model: model, version: version,
            target: target ? target.target : null, minimum: target ? target.minimum : null, pattern: target ? target.pattern : null,
            status: status, vc: vc,
        };
    }

    function statusLabel(status, row) {
        if (status === 'older' && row && row.minimum) return 'Older (above minimum)';
        return (FIRMWARE_STATUS[status] || { label: status }).label;
    }

    // The firmware table: one row per model, its devices, the versions found with counts, the target,
    // and each device's status. Devices that contributed nothing to the scan are left out (they have no
    // version to report and are listed on the scan's own error view).
    var NO_CONTRIBUTION = ['AuthFailed', 'Unreachable', 'Error', 'Timeout', 'Aborted'];
    function firmwareModel(devices, targets) {
        var byModel = new Map();
        var all = [];
        list(devices).forEach(function (d) {
            if (!d || NO_CONTRIBUTION.indexOf(String(d.ScanStatus)) !== -1) return;
            var row = firmwareStatusOf(d, targets);
            all.push(row);
            var key = row.model || '(model unknown)';
            if (!byModel.has(key)) byModel.set(key, { model: key, devices: [], versions: new Map(), statusCounts: {}, targets: new Set(), mixedVc: 0 });
            var m = byModel.get(key);
            m.devices.push(row);
            var v = row.version || 'unknown';
            m.versions.set(v, (m.versions.get(v) || 0) + 1);
            m.statusCounts[row.status] = (m.statusCounts[row.status] || 0) + 1;
            if (row.target) m.targets.add(row.target + (row.minimum ? ' (min ' + row.minimum + ')' : ''));
            if (row.vc.mixed) m.mixedVc += 1;
        });
        var rows = Array.from(byModel.values()).map(function (m) {
            var versions = JV.sortVersions(Array.from(m.versions.keys())).map(function (v) { return { version: v, count: m.versions.get(v) }; });
            var worst = Object.keys(m.statusCounts).sort(function (a, b) { return FIRMWARE_STATUS[a].rank - FIRMWARE_STATUS[b].rank; })[0];
            m.devices.sort(function (a, b) {
                return FIRMWARE_STATUS[a.status].rank - FIRMWARE_STATUS[b.status].rank || deviceName(a).localeCompare(deviceName(b), 'en', { numeric: true });
            });
            return {
                model: m.model, devices: m.devices, deviceCount: m.devices.length, versions: versions,
                targets: Array.from(m.targets), statusCounts: m.statusCounts, worstStatus: worst, mixedVc: m.mixedVc,
            };
        });
        var counts = {};
        all.forEach(function (r) { counts[r.status] = (counts[r.status] || 0) + 1; });
        return { rows: rows, devices: all, counts: counts, mixedVc: all.filter(function (r) { return r.vc.mixed; }).length, targetCount: list(targets).length };
    }

    function deviceName(row) {
        var h = row.hostname;
        return String(h && h !== 'Unknown' ? h : row.deviceIp);
    }

    var FIRMWARE_SORTS = {
        model: function (a, b) { return a.model.localeCompare(b.model, 'en', { numeric: true }); },
        devices: function (a, b) { return b.deviceCount - a.deviceCount || a.model.localeCompare(b.model); },
        versions: function (a, b) { return b.versions.length - a.versions.length || a.model.localeCompare(b.model); },
        target: function (a, b) {
            var ta = a.targets[0] || '', tb = b.targets[0] || '';
            if (!ta !== !tb) return ta ? -1 : 1;
            return (JV.compareStrict(ta.split(' ')[0], tb.split(' ')[0]) || 0) || a.model.localeCompare(b.model);
        },
        status: function (a, b) { return FIRMWARE_STATUS[a.worstStatus].rank - FIRMWARE_STATUS[b.worstStatus].rank || a.model.localeCompare(b.model); },
    };

    function sortFirmwareRows(rows, key, descending) {
        var fn = FIRMWARE_SORTS[key] || FIRMWARE_SORTS.status;
        var out = rows.slice().sort(fn);
        return descending ? out.reverse() : out;
    }

    // -------------------------------------------------------------------------------------------
    // Baseline over a device and over the fleet
    // -------------------------------------------------------------------------------------------

    function enabledChecks(baseline) {
        var b = baseline && baseline.checks ? baseline : normalizeBaseline(baseline);
        return CHECKS.filter(function (c) { return b.checks[c.id] && b.checks[c.id].enabled; });
    }

    // One check on one device: the check's own result plus `status: 'noconfig'` when no configuration
    // was captured (the unused-ports check alone reads the interface list, not the configuration).
    function runCheck(check, device, params, cfgCache) {
        if (!hasConfig(device)) return { status: 'noconfig', note: 'No configuration was captured for this switch.' };
        var cfg = cfgCache || parseConfig(device.Configuration);
        var result;
        try { result = check.run(cfg, params || {}, device); } catch (e) { result = { status: 'unknown', note: 'The check could not read this configuration.' }; }
        var out = { status: result.status };
        ['problem', 'note'].forEach(function (k) { if (result[k]) out[k] = String(result[k]); });
        ['found', 'expected', 'ports'].forEach(function (k) { if (list(result[k]).length) out[k] = list(result[k]).map(String); });
        // Belt and braces: whatever a check put in `found`, it leaves redacted.
        if (out.found) out.found = out.found.map(redactLine);
        return out;
    }

    function runBaseline(device, baseline) {
        var b = baseline && baseline.checks ? baseline : normalizeBaseline(baseline);
        var cfg = hasConfig(device) ? parseConfig(device.Configuration) : null;
        var results = {};
        enabledChecks(b).forEach(function (c) { results[c.id] = runCheck(c, device, b.checks[c.id], cfg); });
        return results;
    }

    function baselineModel(devices, baseline) {
        var b = baseline && baseline.checks ? baseline : normalizeBaseline(baseline);
        var checks = enabledChecks(b);
        var rows = [];
        var totals = {};
        checks.forEach(function (c) { totals[c.id] = { pass: 0, fail: 0, na: 0, unknown: 0, noconfig: 0 }; });
        list(devices).forEach(function (d) {
            if (!d || NO_CONTRIBUTION.indexOf(String(d.ScanStatus)) !== -1) return;
            var results = runBaseline(d, b);
            var fails = 0;
            checks.forEach(function (c) {
                var s = results[c.id].status;
                totals[c.id][s] = (totals[c.id][s] || 0) + 1;
                if (s === 'fail') fails += 1;
            });
            rows.push({ deviceIp: String(d.DeviceIP), hostname: d.Hostname, model: deviceModel(d), results: results, failCount: fails, hasConfig: hasConfig(d) });
        });
        rows.sort(function (a, x) { return x.failCount - a.failCount || deviceName(a).localeCompare(deviceName(x), 'en', { numeric: true }); });
        return { checks: checks.map(function (c) { return { id: c.id, title: c.title, severity: c.severity, description: c.description }; }), rows: rows, totals: totals };
    }

    var BASELINE_STATUS_LABEL = { pass: 'Pass', fail: 'Fail', na: 'Not applicable', unknown: 'Can\'t tell', noconfig: 'No config captured' };

    // -------------------------------------------------------------------------------------------
    // CSV
    // -------------------------------------------------------------------------------------------

    function firmwareCsvRows(model) {
        var header = ['Device IP', 'Hostname', 'Model', 'Junos version', 'Target pattern', 'Target version', 'Minimum version',
            'Status', 'Virtual chassis', 'Member versions'];
        return [header].concat(list(model && model.devices).map(function (r) {
            return [
                r.deviceIp, r.hostname && r.hostname !== 'Unknown' ? r.hostname : '-', r.model || 'unknown', r.version || 'unknown',
                r.pattern || '-', r.target || '-', r.minimum || '-', statusLabel(r.status, r),
                !r.vc.applies ? 'no' : (r.vc.mixed ? 'mixed versions' : (r.vc.known ? 'same version' : 'member versions not captured')),
                r.vc.members.filter(function (m) { return m.version; }).map(function (m) { return 'FPC ' + m.fpc + ': ' + m.version; }).join(' | '),
            ];
        }));
    }

    function baselineCsvRows(model) {
        var checks = list(model && model.checks);
        var header = ['Device IP', 'Hostname', 'Model', 'Failed checks'].concat(checks.map(function (c) { return c.title; }));
        return [header].concat(list(model && model.rows).map(function (r) {
            return [r.deviceIp, r.hostname && r.hostname !== 'Unknown' ? r.hostname : '-', r.model || 'unknown', String(r.failCount)]
                .concat(checks.map(function (c) {
                    var res = r.results[c.id];
                    var label = BASELINE_STATUS_LABEL[res.status] || res.status;
                    return res.status === 'fail' && res.problem ? label + ': ' + res.problem : label;
                }));
        }));
    }

    // Same rules as the drawer's csvEscapeField: a leading formula character is neutralised.
    function csvField(val) {
        var s = (val === null || val === undefined) ? '' : String(val);
        if (/^[=+@\t\r]|^-(?!$)/.test(s)) s = "'" + s;
        if (/[",\r\n]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
        return s;
    }
    function toCsv(rows) { return rows.map(function (row) { return row.map(csvField).join(','); }).join('\r\n'); }

    var Compliance = {
        CHECKS: CHECKS, CHECKS_BY_ID: CHECKS_BY_ID, FIRMWARE_STATUS: FIRMWARE_STATUS, BASELINE_STATUS_LABEL: BASELINE_STATUS_LABEL,
        redactLine: redactLine, isRedactedValue: isRedactedValue, hasConfig: hasConfig, parseConfig: parseConfig,
        switchingObjects: switchingObjects, accessObjects: accessObjects,
        defaultBaseline: defaultBaseline, normalizeFirmwareTargets: normalizeFirmwareTargets, normalizeBaseline: normalizeBaseline,
        normalizeSettings: normalizeSettings, signature: signature, validateFirmwareTargets: validateFirmwareTargets,
        validateBaseline: validateBaseline, validHost: validHost,
        deviceModel: deviceModel, versionOf: versionOf, memberVersions: memberVersions, firmwareStatusOf: firmwareStatusOf,
        firmwareModel: firmwareModel, sortFirmwareRows: sortFirmwareRows, statusLabel: statusLabel,
        enabledChecks: enabledChecks, runCheck: runCheck, runBaseline: runBaseline, baselineModel: baselineModel,
        firmwareCsvRows: firmwareCsvRows, baselineCsvRows: baselineCsvRows, toCsv: toCsv, csvField: csvField,
        joinWords: joinWords,
    };

    if (typeof module !== 'undefined' && module.exports) module.exports = Compliance;
    else if (typeof window !== 'undefined') window.Compliance = Compliance;
})();

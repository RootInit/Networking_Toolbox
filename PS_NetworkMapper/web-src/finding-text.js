// Plain-language wording for rule findings, shared by the Diagnostics tab, the device drawer and the
// diagram tooltips. rules.js decides WHAT is wrong; this file only says it in words a network engineer
// reads at a glance: what happened (naming the switch, port and neighbour), and what to check next.
//
// Presentation only. Nothing here changes a rule's condition or severity, and every sentence is built
// from the finding's own evidence, so a sentence can never claim more than the rule measured. An
// evidence shape this file does not recognise falls back to the rule's title rather than guessing.
//
// No DOM, no window at load: this file also runs under Node in the test suite.

(function () {
    var RulesModule = (typeof module !== 'undefined' && module.exports) ? require('./rules.js') : null;
    function rulesLib() {
        if (RulesModule) return RulesModule;
        return (typeof window !== 'undefined' && window.Rules) ? window.Rules : null;
    }

    function list(value) {
        if (Array.isArray(value)) return value.filter(function (v) { return v !== null && v !== undefined; });
        if (value === null || value === undefined) return [];
        return [value];
    }
    function isNum(v) { return typeof v === 'number' && isFinite(v); }
    function num(v) { return isNum(v) ? v.toLocaleString('en-US') : String(v); }
    function plural(n, one, many) { return num(n) + ' ' + (n === 1 ? one : (many || one + 's')); }
    function lowerWord(v) { return v === null || v === undefined ? 'unknown' : String(v).toLowerCase(); }
    function joinWords(items, max) {
        var all = list(items).map(String);
        var limit = max || 4;
        if (all.length <= limit) {
            if (all.length <= 1) return all.join('');
            return all.slice(0, -1).join(', ') + ' and ' + all[all.length - 1];
        }
        return all.slice(0, limit).join(', ') + ' and ' + (all.length - limit) + ' more';
    }

    // ---- Units ---------------------------------------------------------------------------------

    // "3 h 12 min", "45 min", "40 s", "2 d 4 h". Seconds in, never raw seconds out.
    function duration(seconds) {
        if (!isNum(seconds)) return 'an unknown time';
        var s = Math.max(0, Math.round(seconds));
        if (s < 60) return s + ' s';
        var m = Math.floor(s / 60);
        if (m < 60) return m + ' min';
        var h = Math.floor(m / 60);
        if (h < 24) return h + ' h' + (m % 60 ? ' ' + (m % 60) + ' min' : '');
        var d = Math.floor(h / 24);
        return d + ' d' + (h % 24 ? ' ' + (h % 24) + ' h' : '');
    }

    // "since boot" or "since 2026-09-01 10:00:00 UTC": what a cumulative counter is counted from.
    function sinceText(cleared) {
        if (cleared === null || cleared === undefined || cleared === '' || /^never$/i.test(String(cleared).trim())) {
            return 'since boot';
        }
        return 'since ' + String(cleared);
    }

    function mbpsText(mbps) {
        if (!isNum(mbps)) return 'an unknown speed';
        return mbps >= 1000 ? (mbps / 1000) + ' Gbps' : mbps + ' Mbps';
    }

    // ---- Names ---------------------------------------------------------------------------------

    // ctx.name(ip) gives the hostname when one is known; ctx.vlan(tag) adds the VLAN's name.
    function namer(ctx) {
        var name = ctx && typeof ctx.name === 'function' ? ctx.name : null;
        return function (ip) {
            if (ip === null || ip === undefined || ip === '') return 'an unknown switch';
            var n = name ? name(String(ip)) : null;
            return n && n !== 'Unknown' ? n : String(ip);
        };
    }
    function vlanNamer(ctx) {
        var vlan = ctx && typeof ctx.vlan === 'function' ? ctx.vlan : null;
        return function (tag) {
            if (tag === null || tag === undefined || tag === '') return 'none';
            var n = vlan ? vlan(tag) : null;
            return n && String(n) !== String(tag) ? String(tag) + ' (' + n + ')' : String(tag);
        };
    }
    function portWord(finding) { return finding.port ? 'Port ' + finding.port : 'This switch'; }

    // ---- Per-rule summaries --------------------------------------------------------------------

    // Each returns one sentence (or null to fall back to the rule title). `f` is the finding, `e` its
    // evidence, `n(ip)` a switch name, `v(tag)` a VLAN label.

    function counterSentence(kind) {
        return function (f, e) {
            var total = e.value;
            if (!isNum(total)) return null;
            var since = sinceText(e.statisticsLastCleared);
            var grew = list(e.increased).length > 0;
            if (grew) {
                var delta = e.delta && isNum(e.delta[list(e.increased)[0]]) ? e.delta[list(e.increased)[0]] : null;
                return portWord(f) + ' logged ' + (delta === null ? 'new ' : num(delta) + ' new ') + kind
                    + ' since the previous scan; ' + num(total) + ' in total ' + since + '.';
            }
            if (e.basis === 'unchanged') {
                return portWord(f) + ' has ' + num(total) + ' ' + kind + ' on record ' + since
                    + ', but none new since the previous scan.';
            }
            return portWord(f) + ' has ' + num(total) + ' ' + kind + ' ' + since
                + '. There is no comparable earlier scan, so it is unknown whether they are still increasing.';
        };
    }

    // VLAN names read as themselves ("VLAN_STAFF"); bare tags get the word ("VLAN 20").
    function vlanWords(items) {
        return joinWords(list(items).map(function (x) { return /^\d+$/.test(String(x)) ? 'VLAN ' + x : String(x); }));
    }

    function linkEnd(n, ip, port) { return n(ip) + ' ' + (port || ''); }

    var SUMMARY = {
        'duplex-half-on-up-link': function (f) {
            return portWord(f) + ' is up and running half-duplex, so it will see collisions and slow transfers.';
        },
        'negotiation-incomplete': function (f) {
            return portWord(f) + ' is up, but autonegotiation with the connected device never completed.';
        },
        'autoneg-disabled': function (f) {
            return portWord(f) + ' is up with autonegotiation turned off (speed and duplex are forced).';
        },
        'autoneg-mismatch': function (f, e, n) {
            return 'Autonegotiation is ' + lowerWord(e.local) + ' on ' + linkEnd(n, e.localDevice, e.localPort)
                + ' but ' + lowerWord(e.advertised) + ' on ' + linkEnd(n, e.farIp, e.farPort)
                + (e.duplexDamage ? ', and the link already shows duplex problems.' : '.');
        },
        'mtu-mismatch': function (f, e, n) {
            if (!isNum(e.local) && !isNum(e.far)) return null;
            return linkEnd(n, e.localDevice, e.localPort) + ' uses MTU ' + String(e.local) + ' but '
                + linkEnd(n, e.farIp, e.farPort) + ' uses ' + String(e.far) + ', so large frames can be dropped.';
        },
        'duplex-mismatch': function (f, e, n) {
            if (!e.near || !e.far) return null;
            return linkEnd(n, e.near.ip, e.near.port) + ' runs ' + lowerWord(e.near.duplex) + ' but '
                + linkEnd(n, e.far.ip, e.far.port) + ' runs ' + lowerWord(e.far.duplex)
                + ', so the link drops and retransmits frames.';
        },
        'input-errors-present': counterSentence('receive errors (CRC/alignment or framing)'),
        'output-errors-present': counterSentence('transmit errors'),
        'fec-uncorrected-errors': counterSentence('uncorrectable FEC errors'),
        'remote-fault': function (f, e) {
            var faults = list(e.faults).map(function (x) {
                return (x.side === 'link-partner' ? 'link partner says ' : 'this end says ') + '"' + x.value + '"';
            });
            return portWord(f) + ' reports a remote fault' + (faults.length ? ' (' + faults.join('; ') + ')' : '') + '.';
        },
        'link-alarm-on-up-port': function (f) {
            return portWord(f) + ' shows as up but is raising a LINK alarm.';
        },
        'bpdu-error': function (f) {
            return portWord(f) + ' received a BPDU and was blocked by BPDU protection (err-disabled). '
                + 'Something that speaks spanning tree, usually a switch, is plugged into an edge port.';
        },
        'loop-detect-pdu-error': function (f) {
            return portWord(f) + ' saw its own loop-detect packet come back and was blocked. There is probably a loop behind this port.';
        },
        'ethernet-switching-error': function (f) {
            return portWord(f) + ' reports an Ethernet-switching error, so a switching feature (for example MAC limiting or storm control) may have blocked it.';
        },
        'mac-rewrite-error': function (f) {
            return portWord(f) + ' reports a MAC-rewrite error (Layer 2 protocol tunneling).';
        },
        'port-flapped-recently': function (f, e) {
            return portWord(f) + ', a link to another switch, last went down or up ' + duration(e.seconds)
                + ' before the scan. Traffic through it was interrupted when that happened.';
        },
        'lag-member-down': function (f, e) {
            var members = list(e.members);
            var down = members.filter(function (m) { return m.enabled && lowerWord(m.link) !== 'up'; })
                .map(function (m) { return m.port; });
            var up = members.filter(function (m) { return lowerWord(m.link) === 'up'; }).length;
            var head = 'Bundle ' + (f.port || '') + ': member' + (down.length === 1 ? ' ' : 's ') + joinWords(down)
                + (down.length === 1 ? ' is' : ' are') + ' enabled but down';
            if (f.severity === 'warning') return head + '. The bundle is still up on ' + plural(up, 'member') + ', with less capacity.';
            return head + (lowerWord(e.bundleLink) === 'up' ? ' and no member is up.' : ', and the bundle itself is down.');
        },
        'poe-admin-disabled-with-endpoint': function (f) {
            return portWord(f) + ' has PoE turned off in the configuration, but a powered device (phone or access point) is connected.';
        },
        'poe-denied': function (f, e) {
            return portWord(f) + ' reports a PoE fault' + (e.PoeOperStatus ? ' (status "' + e.PoeOperStatus + '")' : '')
                + ', so the connected device may not be getting power.';
        },
        'dot1x-held': function (f, e) {
            return portWord(f) + ': 802.1X client ' + supplicantNames(e.supplicants, 'held') + ' is in the Held state after a failed login attempt.';
        },
        'dot1x-auth-failed': function (f, e) {
            return portWord(f) + ': 802.1X client ' + supplicantNames(e.supplicants, 'failed') + ' failed authentication.';
        },
        'dot1x-authentication-outage': function (f, e) {
            if (!isNum(e.failingPorts)) return null;
            return num(e.failingPorts) + ' of ' + num(e.activePorts) + ' active 802.1X ports on this switch are failing authentication. '
                + 'The RADIUS server may be unreachable or rejecting everyone.';
        },
        'dot1x-unauthenticated-traffic': function (f, e) {
            var states = list(e.states);
            return portWord(f) + ' is learning ' + plural(e.learned, 'MAC address', 'MAC addresses')
                + ', but no 802.1X client has authenticated' + (states.length ? ' (state: ' + joinWords(states) + ')' : '') + '.';
        },
        'dot1x-fallback-vlan': function (f, e) {
            var c = list(e.clients)[0] || {};
            return portWord(f) + ': 802.1X client ' + (c.user || c.mac || 'on this port') + ' authenticated but was put in the guest VLAN'
                + (c.vlan ? ' (' + c.vlan + ')' : '') + ' instead of its normal VLAN.';
        },
        'defect-without-alarm': function (f, e) {
            return portWord(f) + ' is up with an active ' + (e.defects || 'link') + ' defect that did not raise an alarm.';
        },
        'loop-on-port': function (f, e) {
            return portWord(f) + ' reports ' + joinWords(e.flags) + ', so there may be a loop or loopback on this port.';
        },
        'link-layer-down': function (f) {
            return portWord(f) + ' has physical link, but its link layer is down, so no traffic can pass.';
        },
        'duplex-disagrees-with-link-partner': function (f, e) {
            return portWord(f) + ' runs ' + lowerWord(e.local) + ' but its link partner signalled ' + lowerWord(e.linkPartner) + '.';
        },
        'switch-link-below-gigabit': function (f, e, n) {
            return 'The switch link on ' + (f.port || 'this port') + ' to ' + linkEnd(n, e.farIp, e.farPort)
                + ' is running at ' + mbpsText(e.mbps) + '. Switch-to-switch links should run at 1 Gbps or more.';
        },
        'transmits-but-never-received': function (f, e) {
            return portWord(f) + ' is up and has sent ' + num(e.outputPackets) + ' packets but received none '
                + sinceText(e.statisticsLastCleared) + '. This can be a one-way link or a sleeping device.';
        },
        'pcs-errors-present': function (f, e) {
            var labels = Object.keys(e.pcs || {});
            var parts = labels.map(function (label) {
                var cell = e.pcs[label];
                var secs = cell && typeof cell === 'object' ? cell.Seconds : cell;
                return num(secs) + ' s of ' + label.toLowerCase();
            });
            var grew = list(e.increased).length > 0;
            return portWord(f) + (e.media ? ' (' + String(e.media).toLowerCase() + ')' : '') + ' has logged errored seconds at the physical layer: '
                + joinWords(parts) + '.' + (grew ? ' The count has increased since the previous scan.'
                    : e.basis === 'unchanged' ? ' None are new since the previous scan.' : '');
        },
        'poe-draw-at-limit': function (f, e) {
            return portWord(f) + ': the powered device draws ' + String(e.consumption) + ', its full PoE allocation of ' + String(e.maxPower)
                + (e['class'] !== null && e['class'] !== undefined ? ' (PoE class ' + e['class'] + ')' : '') + '.';
        },
        'media-type-mismatch': function (f, e, n) {
            if (!e.near || !e.far) return null;
            return linkEnd(n, e.near.ip, e.near.port) + ' is ' + lowerWord(e.near.media) + ' but '
                + linkEnd(n, e.far.ip, e.far.port) + ' is ' + lowerWord(e.far.media)
                + ', so there is a media converter in between.';
        },
        'link-level-type-mismatch': function (f, e, n) {
            if (!e.near || !e.far) return null;
            return linkEnd(n, e.near.ip, e.near.port) + ' uses ' + e.near.linkLevelType + ' encapsulation but '
                + linkEnd(n, e.far.ip, e.far.port) + ' uses ' + e.far.linkLevelType + '.';
        },
        'chassis-alarm-active': function (f, e) {
            var alarms = list(e.alarms);
            if (!alarms.length) return null;
            var first = alarms[0];
            var age = isNum(first.ageDays) ? (first.ageDays < 1 ? ', raised today' : ', standing for ' + plural(first.ageDays, 'day')) : '';
            return (first['class'] ? first['class'] + ' chassis alarm: ' : 'Chassis alarm: ') + first.description + age
                + (alarms.length > 1 ? ' (and ' + plural(alarms.length - 1, 'more alarm') + ').' : '.');
        },
        'stack-member-not-present': function (f, e) {
            var members = list(e.members).map(function (m) { return m.fpc; });
            return 'Virtual-chassis member' + (members.length === 1 ? ' ' : 's ') + joinWords(members)
                + (members.length === 1 ? ' is' : ' are') + ' configured but not present, so its ports are offline.';
        },
        'env-fan-failed': function (f, e) {
            var fans = list(e.fans);
            if (!fans.length) return null;
            var first = fans[0];
            var what = { Failed: 'has failed', Check: 'needs checking (the switch reports Check)', Absent: 'is missing (the switch reports it Absent)' }[first.status]
                || 'reports ' + lowerWord(first.status);
            return 'Fan ' + first.item + ' ' + what + (fans.length > 1 ? ', and ' + plural(fans.length - 1, 'more fan') + ' too' : '')
                + '. With a fan down the switch can overheat.';
        },
        'env-psu-failed': function (f, e) {
            var psus = list(e.psus);
            if (!psus.length) return null;
            var first = psus[0];
            var what = first.reason === 'removed'
                ? 'is no longer installed (it was ' + (first.previously === 'OK' ? 'OK' : lowerWord(first.previously)) + ' at the previous scan)'
                : first.status === 'Failed' ? 'has failed' : 'needs checking (the switch reports Check)';
            return 'Power supply ' + first.item + ' ' + what + (psus.length > 1 ? ', and ' + plural(psus.length - 1, 'more power supply', 'more power supplies') + ' too' : '')
                + ', so the switch has lost its power redundancy.';
        },
        'env-temperature-high': function (f, e) {
            var sensors = list(e.sensors);
            if (!sensors.length) return null;
            var worst = sensors.slice().sort(function (a, b) { return (b.level === 'critical') - (a.level === 'critical') || (b.temperatureC || 0) - (a.temperatureC || 0); })[0];
            var reading = isNum(worst.temperatureC) ? ' is at ' + num(worst.temperatureC) + ' C' : '';
            var limit = worst.level === 'critical' ? worst.criticalAt : worst.warnAt;
            var against = isNum(worst.temperatureC) && isNum(limit) && worst.temperatureC >= limit
                ? ', at or above the ' + (worst.level === 'critical' ? 'critical' : 'warning') + ' level of ' + num(limit) + ' C' : '';
            var own = worst.status === 'Check' || worst.status === 'Failed' ? ' and the switch itself reports it as ' + worst.status : '';
            if (!reading && !own) own = ' is reported as ' + lowerWord(worst.status);
            return 'Temperature sensor ' + worst.item + reading + against + own
                + (sensors.length > 1 ? ' (' + plural(sensors.length - 1, 'more sensor') + ' over a threshold)' : '') + '.';
        },
        'env-stack-member-missing': function (f, e) {
            var members = list(e.members);
            if (!members.length) return null;
            return 'Virtual-chassis member' + (members.length === 1 ? ' ' : 's ') + joinWords(members)
                + (members.length === 1 ? ' is' : ' are') + ' present but report' + (members.length === 1 ? 's' : '')
                + ' no temperatures, fans or power supplies, so ' + (members.length === 1 ? 'its' : 'their') + ' health cannot be seen.';
        },
        'stp-port-not-converged': function (f, e) {
            var s = list(e.scopes)[0] || {};
            var word = { LRN: 'learning', LST: 'listening' }[String(s.state).toUpperCase()] || lowerWord(s.state);
            return portWord(f) + ' is still in the spanning-tree ' + word + ' state' + (s.scope ? ' (' + s.scope + ')' : '')
                + ', so it is not forwarding yet.';
        },
        'duplicate-mac-across-devices': function (f, e, n) {
            var m = list(e.macs)[0];
            if (!m) return null;
            var where = list(m.alsoOn).map(function (p) { return linkEnd(n, p.ip, p.port); });
            return portWord(f) + ': MAC ' + m.mac + ' is also learned on ' + joinWords(where, 2)
                + '. This can be a loop, a spoofed MAC or a device that moved during the scan.';
        },
        'mac-in-vlan-not-on-port': function (f, e) {
            return portWord(f) + ' learned a MAC address in ' + vlanWords(e.learnedIn) + ', but the port only carries '
                + (list(e.portCarries).length ? vlanWords(e.portCarries) : 'no VLANs') + '.';
        },
        'shared-segment-not-a-link': function (f, e) {
            return portWord(f) + ' connects through an unmanaged bridge' + (e.description ? ' ("' + e.description + '")' : '')
                + ' that another port also connects to.';
        },
        'bridge-without-management-address': function (f, e) {
            return portWord(f) + ' connects to a switch or bridge' + (e.description ? ' ("' + e.description + '")' : '')
                + ' that has no management address, so it cannot be scanned.';
        },
        'unmanaged-segment-inferred': function (f, e) {
            return portWord(f) + ' has ' + plural(e.macCount, 'device') + ' behind it but no LLDP neighbour, '
                + 'so there is probably an unmanaged switch or hub there.';
        },
        'neighbour-never-scanned': function (f, e) {
            return portWord(f) + ' connects to ' + (e.farHostname && e.farHostname !== 'Unknown' ? e.farHostname + ' (' + e.farIp + ')' : e.farIp)
                + ', which is not in this scan.';
        },
        'vlan-absent-on-one-trunk-end': function (f, e, n, v) {
            var missing = list(e.missingHere).map(v);
            return 'VLAN ' + joinWords(missing) + (missing.length === 1 ? ' is' : ' are') + ' used on both switches but '
                + (missing.length === 1 ? 'is' : 'are') + ' not allowed on ' + (f.port || 'this end') + ' of the trunk to '
                + linkEnd(n, e.farIp, e.farPort) + '. Traffic in that VLAN cannot cross this link.';
        },
        'trunk-carries-unused-vlans': function (f, e, n, v) {
            var links = list(e.links);
            var first = links[0];
            if (!first) return null;
            var unused = list(first.unusedHere).concat(list(first.unusedFar)).map(v);
            return plural(e.linkCount, 'trunk') + ' on this switch carr' + (e.linkCount === 1 ? 'ies' : 'y')
                + ' VLANs that are not used on both sides, for example ' + first.port + ' to ' + linkEnd(n, first.farIp, first.farPort)
                + ' carries VLAN ' + joinWords(unused) + '.';
        },
        'stp-both-ends-claim-segment': function (f, e) {
            var s = list(e.scopes)[0] || {};
            var role = { DESG: 'designated', ROOT: 'root', ALT: 'alternate', BKUP: 'backup' }[String(s.role).toUpperCase()] || lowerWord(s.role);
            return 'Both ends of the link on ' + (f.port || 'this port') + ' claim the ' + role + ' spanning-tree role'
                + (s.scope ? ' in ' + s.scope : '') + ', so the tree has not converged.';
        },
        'stp-scope-drift': function (f, e, n) {
            var far = linkEnd(n, e.farIp, e.farPort);
            if (e.noInstanceHere) return portWord(f) + ' runs no spanning tree, but the other end (' + far + ') runs ' + joinWords(e.missingHere) + '.';
            return portWord(f) + ' does not run spanning-tree ' + joinWords(e.missingHere) + ', but the other end (' + far + ') does.';
        },
        'stp-protocol-differs': function (f, e, n) {
            if (!e.here || !e.far) return null;
            return linkEnd(n, e.here.ip, e.here.port) + ' runs ' + (joinWords(e.here.protocols) || 'no spanning tree') + ' but '
                + linkEnd(n, e.far.ip, e.far.port) + ' runs ' + (joinWords(e.far.protocols) || 'no spanning tree') + '.';
        },
        'native-vlan-mismatch': function (f, e, n, v) {
            return portWord(f) + ' uses native VLAN ' + v(e.here) + ' but the other end (' + linkEnd(n, e.farIp, e.farPort)
                + ') uses ' + v(e.far) + '. Untagged traffic leaks from one VLAN into the other.';
        },
        'lldp-one-sided': function (f, e) {
            if (e.managementAddressDiffers) {
                return 'Only one end of the link on ' + (f.port || 'this port') + ' lists the other by its scanned address; the neighbour advertises '
                    + joinWords(list(e.seenAs).map(function (s) { return s && typeof s === 'object' ? (s.address || s.ip || JSON.stringify(s)) : s; })) + ' instead.';
            }
            return 'Only one end of the link on ' + (f.port || 'this port') + ' sees the other over LLDP.';
        },
        'stp-topology-change-recent': function (f, e) {
            var churn = list(e.rates).filter(function (r) { return isNum(r.perHour) && r.perHour > (e.warnPerHour || Infinity); })[0];
            if (churn) {
                return 'Spanning tree ' + churn.scope + ' keeps reconverging: ' + num(churn.changes) + ' topology changes in '
                    + num(churn.hours) + ' h (' + num(churn.perHour) + ' per hour).';
            }
            var s = list(e.scopes)[0];
            if (!s) return null;
            return 'Spanning tree ' + s.scope + ' changed topology ' + duration(s.seconds) + ' before the scan'
                + (isNum(s.changes) ? ' (' + num(s.changes) + ' changes since boot)' : '') + '.';
        },
        'stp-multiple-roots': function (f, e) {
            var d = list(e.domains)[0];
            if (!d) return null;
            return 'Switches in one spanning-tree domain (' + d.scope + ') disagree on the root bridge: ' + plural(d.bridgeCount, 'switch', 'switches')
                + ' name ' + d.rootId + ' but most name ' + d.majorityRootId + '.';
        },
        'duplicate-ip-two-macs': function (f, e, n) {
            var a = list(e.addresses)[0];
            if (!a) return null;
            return a.ip + ' is claimed by ' + plural(list(a.macs).length, 'MAC address', 'MAC addresses') + ' (' + joinWords(a.macs) + ')'
                + (a.sameDevice ? ' in this switch\'s ARP table.' : ', seen on ' + joinWords(list(a.claimedBy).map(n)) + '.')
                + (list(e.addresses).length > 1 ? ' ' + plural(list(e.addresses).length - 1, 'more address', 'more addresses') + ' too.' : '');
        },
        'default-route-unreadable': function () {
            return 'The switch answered the route query, but no default route could be read from it. Either there is none, or the output format was not recognised.';
        },
        'gateway-not-on-a-local-subnet': function (f, e) {
            return 'The default gateway ' + e.nextHop + ' is not on any subnet this switch has an address on ('
                + (list(e.prefixes).length ? joinWords(e.prefixes) : 'none') + ').';
        },
        'routed-unit-down': function (f, e) {
            var units = list(e.units).map(function (u) {
                return u.parent + '.' + u.unit + (u.address ? ' (' + u.address + ')' : '');
            });
            return 'Routed interface' + (units.length === 1 ? ' ' : 's ') + joinWords(units) + (units.length === 1 ? ' is' : ' are') + ' enabled but down.';
        },
        'client-outside-vlan-subnet': function (f, e, n, v) {
            var c = list(e.clients)[0];
            if (!c) return null;
            return portWord(f) + ': client ' + c.ip + ' (' + c.mac + ') in VLAN ' + v(c.vlanTag) + ' has an address outside the VLAN\'s subnet '
                + joinWords(c.vlanPrefixes) + '.' + (list(e.clients).length > 1 ? ' ' + plural(list(e.clients).length - 1, 'more client') + ' too.' : '');
        },
    };

    // ---- Compliance (rules.js COMPLIANCE_RULES) --------------------------------------------------

    function modelWords(e) { return e.model ? ' (' + e.model + ')' : ''; }
    SUMMARY['firmware-below-minimum'] = function (f, e, n) {
        if (!e.version || !e.minimum) return null;
        return n(f.deviceIp) + modelWords(e) + ' runs Junos ' + e.version + ', below the minimum ' + e.minimum
            + ' set for ' + (e.targetPattern || 'this model') + (e.target ? '; the target is ' + e.target : '') + '.';
    };
    SUMMARY['firmware-not-target'] = function (f, e, n) {
        if (!e.version || !e.target) return null;
        var status = String(e.status || '');
        var how = /^newer/i.test(status) ? 'newer than' : /train/i.test(status) ? 'on a different release train from' : 'older than';
        return n(f.deviceIp) + modelWords(e) + ' runs Junos ' + e.version + ', ' + how + ' the target ' + e.target
            + ' set for ' + (e.targetPattern || 'this model') + '.';
    };
    SUMMARY['vc-mixed-firmware'] = function (f, e, n) {
        var versions = list(e.versions);
        if (versions.length < 2) return null;
        return n(f.deviceIp) + ' is a stack (virtual chassis) whose members run different Junos versions: ' + joinWords(versions) + '.';
    };
    // One per baseline check, from compliance.js's list (the same list rules.js generates its rules from).
    (function () {
        var C = (typeof module !== 'undefined' && module.exports) ? require('./compliance.js')
            : (typeof window !== 'undefined' ? window.Compliance : null);
        if (!C) return;
        C.CHECKS.forEach(function (check) {
            SUMMARY['baseline-' + check.id] = function (f, e, n) {
                if (!e.problem) return null;
                var t = /^[A-Z][a-z]/.test(check.title) ? check.title.charAt(0).toLowerCase() + check.title.slice(1) : check.title;
                return n(f.deviceIp) + ' ' + e.problem + ' (config baseline: ' + t + ').';
            };
        });
    })();

    function supplicantNames(supplicants, state) {
        var rows = list(supplicants).filter(function (s) { return lowerWord(s.State) === state; });
        if (!rows.length) rows = list(supplicants);
        var names = rows.map(function (s) { return s.User && s.User !== 'Unknown' ? s.User + ' (' + s.MacAddress + ')' : s.MacAddress; });
        return joinWords(names, 2) || 'on this port';
    }

    function ruleById(ruleId) {
        var lib = rulesLib();
        if (!lib) return null;
        for (var i = 0; i < lib.RULES.length; i++) if (lib.RULES[i].id === ruleId) return lib.RULES[i];
        return null;
    }

    // One plain sentence for a finding. Never throws and never returns an empty string.
    function summary(finding, ctx) {
        if (!finding) return '';
        var fn = SUMMARY[finding.ruleId];
        var text = null;
        if (fn) {
            try { text = fn(finding, finding.evidence || {}, namer(ctx), vlanNamer(ctx)); } catch (e) { text = null; }
        }
        if (!text) {
            var title = finding.title || (ruleById(finding.ruleId) || {}).title || finding.ruleId;
            text = finding.port ? 'Port ' + finding.port + ': ' + title : title;
        }
        return text.replace(/\s+/g, ' ').trim();
    }

    // What to check next, from the rule's own `hint`.
    function hint(ruleId) {
        var rule = ruleById(ruleId);
        return rule && rule.hint ? rule.hint : '';
    }

    function title(ruleId) {
        var rule = ruleById(ruleId);
        return rule ? rule.title : String(ruleId);
    }

    // ---- Evidence details, labelled ------------------------------------------------------------

    var KEY_LABELS = {
        value: 'Count', counters: 'Counters', previous: 'At the previous scan', delta: 'Change since the previous scan',
        increased: 'Counters that rose since the previous scan', basis: 'Trend', statisticsLastCleared: 'Counters cleared',
        local: 'This end', far: 'Other end', farIp: 'Neighbour', farPort: 'Neighbour port', farHostname: 'Neighbour name',
        advertised: 'Neighbour advertises', localDevice: 'Switch', localPort: 'Port', duplexDamage: 'Duplex problems seen',
        farSource: 'Other end read from', near: 'One end', confirmation: 'Link confirmed by', linkPartner: 'Link partner',
        mbps: 'Speed (Mbps)', source: 'Speed read from', resolved: 'Negotiated speed', configured: 'Configured speed',
        inputPackets: 'Packets received', outputPackets: 'Packets sent', outputBps: 'Sending now (bps)',
        pcs: 'Physical-layer error seconds', media: 'Media', consumption: 'Power drawn', maxPower: 'Power allocated',
        'class': 'PoE class', priority: 'PoE priority', pairMode: 'PoE pair mode', alarms: 'Alarms',
        ignored: 'Ignored (known harmless)', members: 'Members', bundleLink: 'Bundle link', scopes: 'Spanning-tree instances',
        macs: 'MAC addresses', seenFrom: 'Seen from', learnedIn: 'Learned in VLAN', portCarries: 'Port carries VLANs',
        bridgeMac: 'Bridge MAC', remotePort: 'Remote port', description: 'Description', macCount: 'Devices behind the port',
        scopesKnown: 'Allowed scopes configured', missingHere: 'Missing on this end', unusedHere: 'Not used on this end',
        unusedFar: 'Not used on the other end', here: 'This end', otherProtocol: 'Other protocol', noInstanceHere: 'No spanning tree on this end',
        linkCount: 'Trunks', links: 'Trunks', oneEnded: 'Only one end has a native VLAN', managementAddressDiffers: 'Advertises a different address',
        seenAs: 'Advertised as', withinSeconds: 'Counted as recent within (s)', rates: 'Change rates', warnPerHour: 'Warn above (per hour)',
        domains: 'Spanning-tree domains', addresses: 'Addresses', route: 'Route', nextHop: 'Next hop', prefixes: 'Subnets on this switch',
        units: 'Interfaces', clients: 'Clients', supplicants: '802.1X clients', states: '802.1X states', learned: 'MACs learned',
        failingPorts: 'Ports failing', activePorts: 'Active 802.1X ports', ports: 'Ports', threshold: 'Threshold', faults: 'Faults',
        partner: 'Link partner says', defects: 'Defects', flags: 'Flags', deviceFlags: 'Device flags', seconds: 'Seconds since last change',
        state: 'State', PoeOperStatus: 'PoE status', PoeAdminStatus: 'PoE admin setting', AutoNegotiation: 'Autonegotiation',
        BpduError: 'BPDU error', LoopDetectPduError: 'Loop-detect error', MacRewriteError: 'MAC-rewrite error',
        EthernetSwitchingError: 'Ethernet-switching error', InterfaceFlags: 'Interface flags', ActiveAlarms: 'Active alarms',
        Duplex: 'Duplex', NegotiationStatus: 'Autonegotiation status', duplex: 'Duplex',
        // Compliance.
        model: 'Model', version: 'Junos version', target: 'Target version', targetPattern: 'Target applies to',
        minimum: 'Minimum version', status: 'Firmware status', versions: 'Versions found', check: 'Baseline check',
        problem: 'Problem', found: 'Configuration lines found', expected: 'Expected', note: 'Note',
        // Chassis environment.
        fans: 'Fans', psus: 'Power supplies', sensors: 'Temperature sensors', membersWithReadings: 'Members with readings',
        item: 'Item', member: 'Member', temperatureC: 'Temperature (C)', level: 'Level', kind: 'Sensor kind',
        warnAt: 'Warn at (C)', criticalAt: 'Critical at (C)', reason: 'Reason', previously: 'At the previous scan',
    };
    var BASIS_WORDS = {
        increased: 'rising since the previous scan', unchanged: 'no change since the previous scan',
        'previous-unmeasured': 'not measured in the previous scan', 'no-history': 'no earlier scan of this switch loaded',
    };

    function keyLabel(key) {
        if (KEY_LABELS[key]) return KEY_LABELS[key];
        var words = String(key).replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ').toLowerCase();
        return words.charAt(0).toUpperCase() + words.slice(1);
    }

    function valueText(value) {
        if (value === null || value === undefined) return 'not reported';
        if (value === true) return 'yes';
        if (value === false) return 'no';
        if (isNum(value)) return num(value);
        if (Array.isArray(value)) return value.length ? value.map(valueText).join('; ') : 'none';
        if (typeof value === 'object') {
            var keys = Object.keys(value);
            if (!keys.length) return 'none';
            return keys.map(function (k) {
                var inner = value[k];
                var text = valueText(inner);
                return keyLabel(k).toLowerCase() + ' ' + (inner !== null && typeof inner === 'object' && !Array.isArray(inner) ? '(' + text + ')' : text);
            }).join(', ');
        }
        return String(value);
    }

    // [{label, value}] for the expandable details: every evidence field, labelled in words.
    function details(finding) {
        var e = (finding && finding.evidence) || {};
        return Object.keys(e).map(function (key) {
            var value = e[key];
            if (key === 'basis' && typeof value === 'string') {
                var reset = /^reset:(.+)$/.exec(value);
                value = BASIS_WORDS[value] || (reset ? 'counters were reset since the previous scan (' + reset[1] + ')' : value);
            }
            if (key === 'statisticsLastCleared') value = sinceText(value) === 'since boot' ? 'never (counting since boot)' : value;
            return { label: keyLabel(key), value: valueText(value) };
        });
    }

    // ---- "Couldn't check" reasons --------------------------------------------------------------

    var SECTION_COMMANDS = {
        VERSION: 'show version', VIRTUAL_CHASSIS: 'show virtual-chassis', CHASSIS_HARDWARE: 'show chassis hardware',
        ROUTE: 'show route 0/0 exact', INTERFACES_TERSE: 'show interfaces terse', INTERFACES_DESC: 'show interfaces descriptions',
        STP: 'show spanning-tree interface', STP_BRIDGE: 'show spanning-tree bridge', POE: 'show poe interface',
        DOT1X: 'show dot1x interface detail', LLDP: 'show lldp neighbors detail', VLANS: 'show vlans extensive',
        MAC_TABLE: 'show ethernet-switching table', ARP_TABLE: 'show arp', UPTIME: 'show system uptime',
        ALARMS: 'show chassis alarms', ROUTING_ENGINE: 'show chassis routing-engine', CONFIG: 'show configuration',
        INTERFACES_EXT: 'show interfaces extensive', ENVIRONMENT: 'show chassis environment',
    };
    var SCAN_WORDS = {
        AuthFailed: 'the switch could not be scanned (login failed)',
        Timeout: 'the scan of the switch timed out',
        Aborted: 'the scan of the switch was stopped before it finished',
        Error: 'the scan of the switch failed',
    };
    var FIELD_WORDS = {
        Duplex: 'duplex', DuplexNegotiated: 'link-partner duplex', AutoNegotiation: 'autonegotiation state',
        NegotiationStatus: 'autonegotiation status', Mtu: 'MTU', MediaType: 'media type', LinkLevelType: 'link-level type',
        RemoteFaultPartner: 'remote-fault status', LastFlappedSeconds: 'last-flapped time', LastFlappedState: 'last-flapped time',
        ActiveAlarms: 'port alarms', ActiveDefects: 'port defects', DeviceFlags: 'device flags', InterfaceFlags: 'interface flags',
        InputErrors: 'input error counters', OutputErrors: 'output error counters', PcsStatistics: 'PCS error counters',
        FecStatistics: 'FEC counters', InputPackets: 'packet counters', OutputPackets: 'packet counters',
        BpduError: 'BPDU error status', LoopDetectPduError: 'loop-detect status', EthernetSwitchingError: 'Ethernet-switching error status',
        MacRewriteError: 'MAC-rewrite error status', BundleMembers: 'bundle members', PoeAdminStatus: 'PoE admin status',
        PoeOperStatus: 'PoE status', PoePowerConsumption: 'PoE power draw', PoeMaxPower: 'PoE power limit', Dot1x: '802.1X state',
        Vlans: 'VLAN membership', StpDetail: 'spanning-tree state', SpeedResolved: 'link speed',
        Neighbors: 'LLDP neighbours', MedNeighbors: 'LLDP-MED neighbours', MacTable: 'MAC table', ArpEntries: 'ARP table',
        Alarms: 'chassis alarms', StackMembers: 'virtual-chassis members', StpBridge: 'spanning-tree bridge details',
        DefaultRoute: 'default route', LogicalUnits: 'logical interfaces', Clients: 'client list',
        TimeSinceLastChangeSeconds: 'time since the last topology change', RootId: 'root bridge', Status: 'member status',
        State: '802.1X state', AuthenticatedVlan: 'authenticated VLAN', Link: 'link state', MacAddress: 'MAC addresses',
        VlanName: 'VLAN names', LocalAddress: 'interface addresses', IP: 'client addresses', Tagged: 'VLAN tagging',
        ManagementIP: 'neighbour management address',
        Configuration: 'configuration', JunosVersion: 'Junos version',
        Environment: 'temperature, fan and power-supply readings',
    };

    function fieldWord(path) {
        var parts = String(path).match(/[A-Za-z]+/g) || [];
        for (var i = parts.length - 1; i >= 0; i--) if (FIELD_WORDS[parts[i]]) return FIELD_WORDS[parts[i]];
        return parts.length ? parts[parts.length - 1].replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase() : String(path);
    }

    // The plain reason behind a "couldn't check" datum token.
    function missingReason(datum) {
        var text = String(datum === null || datum === undefined ? '' : datum);
        var far = /^far\./.test(text);
        var bare = text.replace(/^far\./, '');
        var where = far ? ' on the switch at the other end of the link' : '';
        var m = /^section:(.+)$/.exec(bare);
        if (m) {
            var cmd = SECTION_COMMANDS[m[1]];
            return (cmd ? 'The "' + cmd + '" output' : 'The ' + m[1] + ' output') + ' was missing' + where
                + ' (the capture was cut short or the command failed).';
        }
        m = /^scan:(.+)$/.exec(bare);
        if (m) {
            var said = SCAN_WORDS[m[1]] || 'the switch was not fully scanned (' + m[1] + ')';
            if (far) said = said.replace('the switch', 'the switch at the other end of the link');
            return said.charAt(0).toUpperCase() + said.slice(1) + '.';
        }
        if (/^Neighbors\[\]\.OrgInfo\[(.+?)\]/.test(bare)) {
            return 'The neighbour did not advertise its ' + /^Neighbors\[\]\.OrgInfo\[(.+?)[\]\s]/.exec(bare + ' ')[1].replace(/ Configuration\/Status$/, '') + ' details over LLDP.';
        }
        if (bare === 'Device.Configuration.Unreadable') {
            return 'The setting this check reads is redacted in the captured configuration, so it could not be compared.';
        }
        if (bare === 'Device.Environment.Refused') {
            return 'The switch refused "show chassis environment" (check the login class), so its temperatures, fans and power supplies are not known.';
        }
        if (bare === 'Device.Environment[]') {
            return 'The switch answered "show chassis environment", but no temperature, fan or power supply could be read from it.';
        }
        if (/^Device\.StackMembers\[\]\.JunosVersion$/.test(bare)) {
            return 'The virtual-chassis members\' own Junos versions were not captured (the scan records one version per switch).';
        }
        if (/:condition$/.test(bare)) return 'A value the check needs was not a readable number.';
        if (/^Device\./.test(bare)) return 'The switch did not report its ' + fieldWord(bare) + where + '.';
        if (/^Interfaces\[/.test(bare)) return 'The port did not report its ' + fieldWord(bare) + where + '.';
        if (/^Neighbors\[/.test(bare)) return 'The LLDP data had no ' + fieldWord(bare) + where + '.';
        return 'Data the check needs was not reported (' + text + ').';
    }

    var FindingText = {
        summary: summary, hint: hint, title: title, details: details, missingReason: missingReason,
        duration: duration, sinceText: sinceText, mbpsText: mbpsText, SECTION_COMMANDS: SECTION_COMMANDS,
        SEVERITY_LABEL: { error: 'Error', warning: 'Warning', info: 'Info' },
        hasSummary: function (ruleId) { return Object.prototype.hasOwnProperty.call(SUMMARY, ruleId); },
    };

    if (typeof module !== 'undefined' && module.exports) module.exports = FindingText;
    else if (typeof window !== 'undefined') window.FindingText = FindingText;
})();

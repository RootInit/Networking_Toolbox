# Log anonymization for sharing PS_NetworkMapper logs outside the organization (an AI assistant, a
# forum, a vendor ticket). Dot-source it. Used by the server console's `anonymize` command
# (lib\AgentExport.ps1) and by the standalone lib\Export-AnonymizedLogs.ps1.
#
#   $Map = New-LogPseudonymMap
#   Register-LogAnonymizerSeed -Map $Map -Topology $Nodes -SnapshotJson $RawJson -Locations $Loc
#   $Safe = ConvertTo-AnonymizedText -Text $LogText -Map $Map -Options @{ KeepOui = $true }
#   $Leaks = Test-AnonymizedOutput -Map $Map -Texts @{ 'Mapper_Debug.log' = $Safe }
#
# Pseudonyms are CONSISTENT: one map object gives the same real value the same token in every call,
# so an export of several files can still be correlated ("host-0003 lost LLDP to sw-0001 ge-0/0/1").
# The map (pseudonym -> real) is the only way back, and is written separately from the export.
#
# Address scheme (documented in README.md "Sharing logs safely"):
#   IPv4  each real /24 gets its own fake /24 from 198.18.0.0/15 (RFC 2544 benchmarking range, never
#         routed), the host octet is kept: 10.20.30.1 and 10.20.30.77 become 198.18.4.1 and
#         198.18.4.77, so "same subnet" and ".1 is the gateway" survive. After 512 subnets the fake
#         /24s continue in 240.0.0.0/4 (reserved). Kept as-is: 0.x.x.x (incl. 0.0.0.0 and wildcard
#         masks), 127/8, 169.254/16, 224/3 (multicast, reserved, 255.255.255.255 and netmasks),
#         other netmasks, and the RFC 5737 documentation ranges. Prefix lengths (/24) are untouched.
#   IPv6  each real /64 gets 2001:db8:<n>::/64 (RFC 3849 documentation prefix), each address its own
#         interface id; link-local stays fe80::<n>. ::, ::1, ff00::/8 and 2001:db8::/32 are kept.
#   MAC   the OUI (vendor) is kept by default, the NIC half becomes a counter; -DropOui / KeepOui =
#         $false uses 02:00:00 (locally administered) instead. The original notation is kept
#         (aa:bb:.., AA-BB-.., aabb.ccdd.eeff, bare 12 hex after "mac"). Broadcast/multicast kept.
#   Text  sw-0001 (a switch in the snapshot), host-0001 (any other host name), dom1.example (domain
#         suffix), USER-0001, SERIAL-0001, DESC-0001 (port/LLDP/interface descriptions), LOC-0001
#         (SNMP location/contact, building/room/notes), VLANNAME-0001 (only with AnonymizeVlanNames).
#         lat/lng numbers become 0. Secrets become <REDACTED> (never mapped - there is no way back).
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&.

if (-not $script:AgentExportLibDir) { . (Join-Path $PSScriptRoot 'AgentExport.ps1') }

$script:LogAnonState = $null
$script:LogAnonCurrentCategory = $null

# ------------------------------------------------------------------------------------------------
# Patterns and word lists
# ------------------------------------------------------------------------------------------------

$script:LogAnonOct = '(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
$script:LogAnonIPv4Core = "$($script:LogAnonOct)(?:\.$($script:LogAnonOct)){3}"
# Not inside a longer dotted number (OIDs, 4-part versions): no digit or "digit." before, no digit or
# ".digit" after. A letter or "_" before is fine, so Raw_10.1.2.3.txt is caught.
# The patterns run over every byte of every exported file (twice), so the hot ones are Compiled.
$script:LogAnonIPv4Rx = [regex]::new("(?<![0-9])(?<![0-9]\.)$($script:LogAnonIPv4Core)(?![0-9])(?!\.[0-9])", 'CultureInvariant, Compiled')
# A run of 5+ dotted numbers: an address with a port (netstat/tcpdump "10.1.2.3.22") or an SNMP OID
# carrying an address (...4.20.1.1.10.1.2.3). The evaluator replaces only a 4-part window that is a
# KNOWN real address, or the first four of exactly five parts when that /24 is a real one - so
# versions and ordinary OIDs stay.
$script:LogAnonDottedRunRx = [regex]::new('(?<![0-9])(?<![0-9]\.)[0-9]{1,5}(?:\.[0-9]{1,5}){4,}(?![0-9])(?!\.[0-9])', 'CultureInvariant, Compiled')
# An address with dashes or underscores for dots (host10-30-0-10, ip_10_30_0_10); replaced when the
# address or its /24 is a real one.
$script:LogAnonDashedIpRx = [regex]::new("(?<![0-9])(?<a>$($script:LogAnonOct))(?<s>[-_])(?<b>$($script:LogAnonOct))\k<s>(?<c>$($script:LogAnonOct))\k<s>(?<d>$($script:LogAnonOct))(?![0-9])", 'CultureInvariant, Compiled')
$script:LogAnonIPv4ExactRx = [regex]::new("^$($script:LogAnonIPv4Core)$", 'CultureInvariant')
$script:LogAnonMacColonRx = [regex]::new('(?<![0-9A-Za-z:-])[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}(?![0-9A-Za-z]|[:-][0-9A-Fa-f])', 'CultureInvariant, Compiled')
# Cisco aabb.ccdd.eeff, H3C/Comware aabb-ccdd-eeff and HP ProCurve aabbcc-ddeeff.
$script:LogAnonMacDotRx = [regex]::new('(?<![0-9A-Za-z.])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![0-9A-Za-z]|\.[0-9A-Fa-f])|(?<![0-9A-Za-z.-])(?:[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}|[0-9A-Fa-f]{6}-[0-9A-Fa-f]{6})(?![0-9A-Za-z]|[.-][0-9A-Fa-f])', 'CultureInvariant, Compiled')
# A bare 12-hex string is a MAC right after a MAC-ish label - mac / mac address, also inside a longer
# key (ChassisMac, "BaseMac":), station / Calling-Station-Id / Called-Station-Id (RADIUS, 802.1X),
# bssid. Anywhere else it is replaced only when it is a MAC the map already knows (LogAnonMacKnownRx).
$script:LogAnonMacBareRx = [regex]::new('(?<p>(?:mac|station|bssid)(?:[ _-]?(?:address|addr|id))?["'']?\s*[:=]?\s*["'']?)(?<v>[0-9a-f]{12})(?![0-9a-z])', 'IgnoreCase, CultureInvariant, Compiled')
# Bare or 0x-prefixed 12 hex digits anywhere; the evaluator replaces only a known real MAC.
$script:LogAnonMacKnownRx = [regex]::new('(?<![0-9A-Za-z])(?<x>0[xX])?(?<v>[0-9A-Fa-f]{12})(?![0-9A-Za-z])', 'CultureInvariant, Compiled')
# Leak check: a MAC in any notation (also bare, 0x and space-separated) - flagged when it is a known real one.
$script:LogAnonMacAnyRx = [regex]::new('(?<![0-9A-Za-z])(?:0[xX])?(?:[0-9A-Fa-f]{2}(?:[:\- ]?[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})(?![0-9A-Za-z])', 'CultureInvariant, Compiled')
$script:LogAnonMacExactRx = [regex]::new('^(?:[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}|[0-9A-Fa-f]{4}([.-])[0-9A-Fa-f]{4}\2[0-9A-Fa-f]{4}|[0-9A-Fa-f]{6}-[0-9A-Fa-f]{6})\z', 'CultureInvariant')
# Candidates only; Get-LogAnonIPv6Token validates (8 groups or '::', at least two non-empty groups),
# so times (10:22:33), MACs and PowerShell's [Type]::Member are never taken for addresses.
$script:LogAnonIPv6Rx = [regex]::new('(?<![0-9A-Za-z:.])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{0,4}::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{0,4})(?![0-9A-Za-z:]|\.[0-9])', 'CultureInvariant, Compiled')
# Juniper chassis/FPC serials: two letters + 4 digits + 6 alphanumerics (PE3714100218, WS3718350048),
# and JN + 10 hex (MX chassis). Anything else is caught by context ("Serial", JSON Serial fields) or
# by seeding from the snapshot.
$script:LogAnonSerialRx = [regex]::new('(?<![A-Za-z0-9-])(?:[A-Z]{2}[0-9]{4}[A-Z0-9]{6}|JN[0-9A-F]{10})(?![A-Za-z0-9-])', 'CultureInvariant, Compiled')
$script:LogAnonInterfaceRx = [regex]::new('^(?:ge|xe|et|mge|fe|so|gr|ip|lt|vt|fxp|em|me|vme|lo|ae|irb|vlan|reth|st|vcp|bme|jsrv|pp|ppd|ppe|sp|pfe|pfh|cbp|esi|dsc|lsi|mtun|pimd|pime|tap|gre|ipip|vtep|fab|swfab)(?:-[0-9]+(?:/[0-9]+){0,2}(?::[0-9]+)?)?[0-9]*(?:\.[0-9]+)?\*?$', 'IgnoreCase, CultureInvariant')
# Hardware/OS descriptions (chassis inventory, LLDP system descriptions of Juniper gear) are kept:
# they name models and releases, which is what a debugger needs, not anything about the site.
$script:LogAnonTechnicalRx = [regex]::new('\b(?:ex|qfx|srx|mx|acx|ptx|nfx|ocx|vsrx|vmx)[0-9]{2,}[\w-]*|\b(?:juniper networks|junos|base-?[tx]|sfp\+?|sfp28|qsfp[0-9]*\+?|xcvr|routing engine|power supply|fan tray|virtual chassis|builtin|ethernet switch|[0-9]+x[0-9]+(?:/[0-9]+)*\s*(?:g|base|sfp)\w*|[0-9]+gbase\S*|1000base\S*)\b', 'IgnoreCase, CultureInvariant')

$script:LogAnonSafeWords = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'unknown', 'none', 'null', 'n/a', 'na', '-', '--', 'default', 'true', 'false', 'yes', 'no', 'up', 'down',
    'localhost', 'not available', 'builtin', 'empty', 'any', 'all', 'auto', 'enabled', 'disabled', 'www'
), [System.StringComparer]::OrdinalIgnoreCase)
# Generic account names: replacing them gains nothing and makes Junos output harder to read.
$script:LogAnonSafeUsers = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'root', 'admin', 'administrator', 'operator', 'nobody', 'system', 'super-user', 'read-only', 'unknown', 'none', 'n/a'
), [System.StringComparer]::OrdinalIgnoreCase)
# A word after "user:" / "for user" that is English, not an account ("Invalid Junos username: must ...").
$script:LogAnonUserStopWords = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'must', 'is', 'was', 'the', 'a', 'an', 'not', 'none', 'null', 'required', 'cannot', 'can', 'missing', 'empty',
    'invalid', 'from', 'to', 'and', 'or', 'in', 'on', 'of', 'for', 'with', 'name', 'names', 'password', 'account',
    'session', 'interface', 'class', 'authentication', 'has', 'had', 'will', 'should', 'unknown', 'given', 'set'
), [System.StringComparer]::OrdinalIgnoreCase)
# Words that must never become literal seeds, whatever field they came from.
$script:LogAnonKeywords = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'set', 'show', 'delete', 'interfaces', 'interface', 'vlans', 'vlan', 'protocols', 'system', 'snmp', 'lldp', 'rstp', 'mstp',
    'stp', 'dot1x', 'poe', 'unit', 'family', 'ethernet-switching', 'inet', 'inet6', 'trunk', 'access', 'uplink', 'downlink',
    'members', 'native-vlan-id', 'description', 'disable', 'master', 'backup', 'linecard', 'standalone', 'switch', 'router',
    'printer', 'phone', 'camera', 'server', 'client', 'guest', 'spare', 'unused', 'reserved', 'test', 'core', 'edge', 'dist',
    'distribution', 'management', 'mgmt', 'voice', 'data', 'wifi', 'wireless', 'staff', 'student', 'printers', 'error', 'warning',
    'info', 'debug', 'fatal', 'partial', 'success', 'failed', 'timeout', 'authenticated', 'dynamic', 'static', 'learn', 'local'
), [System.StringComparer]::OrdinalIgnoreCase)
# Public vendor/tool domains: anonymizing them hides nothing about the site.
$script:LogAnonSafeDomains = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'juniper.net', 'microsoft.com', 'github.com', 'githubusercontent.com', 'powershellgallery.com', 'openssh.com',
    'example.com', 'example.net', 'example.org', 'ietf.org', 'iana.org', 'ieee.org', 'anthropic.com', 'claude.ai'
), [System.StringComparer]::OrdinalIgnoreCase)
# Lowercase only: hostnames are lowercase in practice and .NET namespaces (System.Net) are not.
$script:LogAnonTlds = 'com|net|org|edu|gov|mil|int|local|lan|corp|internal|intranet|intra|home|arpa|io|biz|info|us|uk|de|fr|nl|ca|au|ch|se|no|dk|fi|eu|jp|cn|it|es|be|at|nz|ie'

# A quoted or bare config value, including a JSON-escaped \"...\" one (changes.jsonl command lines).
$script:LogAnonQv = '\\"(?:[^"\\]|\\[^"])*?\\"|"(?:[^"\\\r\n]|\\.)*"|[^\s;"''\\]+'

# Category -> pseudonym format.
$script:LogAnonTokenFormats = @{
    switch = 'sw-{0:D4}'; host = 'host-{0:D4}'; user = 'USER-{0:D4}'; serial = 'SERIAL-{0:D4}'; desc = 'DESC-{0:D4}'
    location = 'LOC-{0:D4}'; vlan = 'VLANNAME-{0:D4}'; domain = 'dom{0}.example'; ntdomain = 'NTDOM-{0:D2}'
    seed = 'SEED-{0:D4}'
}

# JSON keys whose string value is anonymized by category (case-insensitive).
$script:LogAnonJsonKeyCategory = @{
    desc = 'desc'; description = 'desc'; portdesc = 'desc'; portdescription = 'desc'; systemdescription = 'desc'; sysdescr = 'desc'
    hostname = 'host'; systemname = 'host'; sysname = 'host'
    serial = 'serial'; serialnumber = 'serial'; 'serial-number' = 'serial'
    dot1x_user = 'user'; lastconfiguredby = 'user'; operator = 'user'; user = 'user'; username = 'user'; login = 'user'
    building = 'location'; room = 'location'; notes = 'location'; location = 'location'; contact = 'location'
    snmplocation = 'location'; snmpcontact = 'location'
    vlan_name = 'vlan'; vlanname = 'vlan'
    domain = 'domain'; domainname = 'domain'
}

# ------------------------------------------------------------------------------------------------
# The pseudonym map
# ------------------------------------------------------------------------------------------------

function New-LogPseudonymMap {
    $Cmp = [System.StringComparer]::OrdinalIgnoreCase
    return [PSCustomObject]@{
        Format         = 'PSNetworkMapper-AnonymizationMap'
        # Kind-prefixed real value (ip4:/ip6:/mac:/txt:) -> pseudonym.
        Forward        = [System.Collections.Generic.Dictionary[string, string]]::new($Cmp)
        # Every pseudonym handed out: a value already in here is never anonymized twice.
        Issued         = [System.Collections.Generic.HashSet[string]]::new($Cmp)
        Entries        = [System.Collections.Generic.List[object]]::new()
        Counters       = @{}
        Counts         = @{}
        Subnets        = [System.Collections.Generic.Dictionary[string, string]]::new($Cmp)
        RealSubnets    = [System.Collections.Generic.HashSet[string]]::new($Cmp)
        SubnetCount    = 0
        V6Prefixes     = [System.Collections.Generic.Dictionary[string, int]]::new($Cmp)
        V6HostCount    = 0
        MacCount       = 0
        DomainList     = [System.Collections.Generic.List[string]]::new()
        DomainVersion  = 0
        FqdnRx         = $null
        FqdnRxVersion  = -1
        # Real text -> pseudonym, matched anywhere in free text (longest first, word-bounded).
        Literals       = [System.Collections.Generic.Dictionary[string, string]]::new($Cmp)
        # Literal -> its category, so a free-text replacement is counted as host/user/... too.
        LiteralCategories = [System.Collections.Generic.Dictionary[string, string]]::new($Cmp)
        LiteralVersion = 0
        LiteralRx      = $null
        LiteralRxVersion = -1
        # Literals added since LiteralRx was last built: a short list gets its own small regex
        # (LiteralDeltaRx) instead of a rebuild of the whole trie, so a map that keeps learning names
        # (the web viewer's anonymized view of a growing log, lib\WebServer.ps1) stays fast.
        LiteralRecent  = [System.Collections.Generic.List[string]]::new()
        LiteralDeltaRx = $null
        LiteralRxList  = @()
        VlanNames      = [System.Collections.Generic.HashSet[string]]::new($Cmp)
        # Evaluator caches (raw match -> output); case-sensitive, since the output keeps the case.
        FieldCache     = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        MacCache       = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        Ip4Cache       = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    }
}

function Get-LogAnonOptions {
    param([hashtable]$Options)
    $O = @{ KeepOui = $true; AnonymizeVlanNames = $false; SecretValues = @(); RegisterOnly = $false; FastRegister = $false; Json = $false }
    if ($Options) { foreach ($K in $Options.Keys) { $O[$K] = $Options[$K] } }
    if ($O.ContainsKey('DropOui') -and $O.DropOui) { $O.KeepOui = $false }
    return $O
}

function Add-LogAnonCount {
    param($Map, [string]$Category)
    if ($Map.Counts.ContainsKey($Category)) { $Map.Counts[$Category]++ } else { $Map.Counts[$Category] = 1 }
}

function Add-LogAnonEntry {
    param($Map, [string]$Category, [string]$Real, [string]$Pseudonym, [string]$Key)
    $Map.Forward[$Key] = $Pseudonym
    [void]$Map.Issued.Add($Pseudonym)
    $Map.Entries.Add([ordered]@{ category = $Category; pseudonym = $Pseudonym; real = $Real })
}

function Test-LogAnonSafeWord {
    param([string]$Value)
    return $script:LogAnonSafeWords.Contains($Value.Trim())
}

function Test-LogAnonInterfaceName {
    param([string]$Value)
    return $script:LogAnonInterfaceRx.IsMatch($Value.Trim())
}

function Test-LogAnonTechnicalText {
    param([string]$Value)
    return $script:LogAnonTechnicalRx.IsMatch($Value)
}

# Whether a registered text value is also replaced wherever it appears in free text. Short, generic
# or keyword-like values are not: replacing every "uplink" or "core" would wreck readability.
function Test-LogAnonLiteralOk {
    param($Map, [string]$Category, [string]$Value)
    $V = $Value.Trim()
    # An explicit seed (a company or person name the operator listed) is always replaced.
    if ($Category -eq 'seed') { return ($V.Length -ge 2) }
    if ($V.Length -lt 3 -or $Category -eq 'ntdomain') { return $false }
    if ($V -match '^[0-9.:/ -]+$') { return $false }
    if ($script:LogAnonSafeWords.Contains($V)) { return $false }
    # A VLAN named STAFF or VOICE is replaced everywhere once the operator asked for VLAN names to go.
    if ($Category -ne 'vlan' -and $script:LogAnonKeywords.Contains($V)) { return $false }
    if ($Category -eq 'user' -and $script:LogAnonSafeUsers.Contains($V)) { return $false }
    if (Test-LogAnonInterfaceName $V) { return $false }
    if ($Category -ne 'vlan' -and $Map.VlanNames.Contains($V)) { return $false }
    if ($V -match '^[0-9]+\.[0-9]+[A-Z][0-9]') { return $false }   # a Junos release (21.4R3-S5)
    # A single plain word in a description/location is too likely to be ordinary English.
    if (($Category -eq 'desc' -or $Category -eq 'location') -and $V -match '^[A-Za-z]+$' -and $V.Length -lt 8) { return $false }
    return $true
}

$script:LogAnonJsonEscapeNeededRx = [regex]::new('[\x00-\x1f"\\]', 'CultureInvariant')
function ConvertTo-LogAnonJsonEscaped {
    param([string]$Value)
    # Most values need no escaping: returned as they are, without the per-character loop.
    if (-not $script:LogAnonJsonEscapeNeededRx.IsMatch($Value)) { return $Value }
    $Sb = [System.Text.StringBuilder]::new()
    foreach ($C in $Value.ToCharArray()) {
        switch ($C) {
            '\' { [void]$Sb.Append('\\') }
            '"' { [void]$Sb.Append('\"') }
            "`n" { [void]$Sb.Append('\n') }
            "`r" { [void]$Sb.Append('\r') }
            "`t" { [void]$Sb.Append('\t') }
            default {
                if ([int]$C -lt 32) { [void]$Sb.Append(('\u{0:x4}' -f [int]$C)) } else { [void]$Sb.Append($C) }
            }
        }
    }
    return $Sb.ToString()
}

$script:LogAnonJsonUnescapeEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $E = $M.Value.Substring(1)
    switch -CaseSensitive ($E[0]) {
        'n' { return "`n" }
        'r' { return "`r" }
        't' { return "`t" }
        'b' { return [string][char]8 }
        'f' { return [string][char]12 }
        'u' { return [string][char][Convert]::ToInt32($E.Substring(1), 16) }
        default { return [string]$E[0] }
    }
}
$script:LogAnonJsonEscapeRx = [regex]::new('\\(?:u[0-9A-Fa-f]{4}|.)', 'CultureInvariant')

function ConvertFrom-LogAnonJsonString {
    param([string]$Value)
    if ($Value.IndexOf('\') -lt 0) { return $Value }
    return $script:LogAnonJsonEscapeRx.Replace($Value, $script:LogAnonJsonUnescapeEval)
}

function Add-LogAnonLiteral {
    param($Map, [string]$Category, [string]$Value, [string]$Token)
    if (-not (Test-LogAnonLiteralOk -Map $Map -Category $Category -Value $Value)) { return }
    $V = $Value.Trim()
    if (-not $Map.Literals.ContainsKey($V)) { $Map.Literals[$V] = $Token; $Map.LiteralCategories[$V] = $Category; $Map.LiteralRecent.Add($V); $Map.LiteralVersion++ }
    # Spelling variants of the same name: dashes as underscores (uw_cmu_core01), dots as dashes
    # (sw1-example-net), URL-encoded (uw%2Dcmu%2Dcore01). Each gets the matching variant of the token.
    $Variants = [System.Collections.Generic.List[object]]::new()
    if ($V.IndexOf('-') -ge 0) { $Variants.Add(@($V.Replace('-', '_'), $Token.Replace('-', '_'))) }
    if ($V.IndexOf('.') -ge 0) { $Variants.Add(@($V.Replace('.', '-'), $Token.Replace('.', '-'))); $Variants.Add(@($V.Replace('.', '_'), $Token.Replace('.', '_'))) }
    if ($V.IndexOf('-') -ge 0 -or $V.IndexOf('.') -ge 0) { $Variants.Add(@($V.Replace('-', '%2D').Replace('.', '%2E'), $Token.Replace('-', '%2D').Replace('.', '%2E'))) }
    foreach ($Va in $Variants) {
        if ($Va[0] -cne $V -and -not $Map.Literals.ContainsKey($Va[0])) {
            $Map.Literals[$Va[0]] = $Va[1]; $Map.LiteralCategories[$Va[0]] = $Category
            [void]$Map.Issued.Add($Va[1]); $Map.LiteralRecent.Add($Va[0]); $Map.LiteralVersion++
        }
    }
    # The same value inside a JSON file has its backslashes and quotes escaped (lab\\user581).
    $Esc = ConvertTo-LogAnonJsonEscaped $V
    if ($Esc -cne $V -and -not $Map.Literals.ContainsKey($Esc)) {
        $EscToken = ConvertTo-LogAnonJsonEscaped $Token
        $Map.Literals[$Esc] = $EscToken
        $Map.LiteralCategories[$Esc] = $Category
        [void]$Map.Issued.Add($EscToken)
        $Map.LiteralRecent.Add($Esc)
        $Map.LiteralVersion++
    }
}

# Text categories share one namespace, so "AP-1108" seen as an LLDP host name and later as a port
# description gets the same token.
function Get-LogAnonTextToken {
    param($Map, [string]$Category, [string]$Value)
    $V = $Value.Trim()
    if (-not $V) { return $Value }
    if ($Map.Issued.Contains($V)) { return $V }
    $Key = 'txt:' + $V
    $T = $null
    if ($Map.Forward.TryGetValue($Key, [ref]$T)) { Add-LogAnonCount $Map $Category; return $T }
    $N = 1
    if ($Map.Counters.ContainsKey($Category)) { $N = $Map.Counters[$Category] + 1 }
    $Map.Counters[$Category] = $N
    $Fmt = $script:LogAnonTokenFormats[$Category]
    if (-not $Fmt) { $Fmt = ($Category.ToUpperInvariant() + '-{0:D4}') }
    $T = $Fmt -f $N
    Add-LogAnonEntry -Map $Map -Category $Category -Real $V -Pseudonym $T -Key $Key
    Add-LogAnonLiteral -Map $Map -Category $Category -Value $V -Token $T
    Add-LogAnonCount $Map $Category
    return $T
}

function Get-LogAnonDomainToken {
    param($Map, [string]$Domain)
    $D = $Domain.Trim().TrimEnd('.')
    if (-not $D -or $Map.Issued.Contains($D)) { return $Domain }
    if ($script:LogAnonSafeDomains.Contains($D)) { return $Domain }
    $Known = $Map.Forward.ContainsKey('txt:' + $D)
    $T = Get-LogAnonTextToken -Map $Map -Category 'domain' -Value $D
    if (-not $Known) {
        $Lower = $D.ToLowerInvariant()
        if (-not $Map.DomainList.Contains($Lower)) {
            $Map.DomainList.Add($Lower)
            $Sorted = @($Map.DomainList | Sort-Object -Property Length -Descending)
            $Map.DomainList.Clear()
            foreach ($S in $Sorted) { $Map.DomainList.Add($S) }
            $Map.DomainVersion++
        }
    }
    return $T
}

# host.domain -> <host token>.<domain token>. The domain is the longest known suffix, else the last
# two labels (three for co.uk-style names).
function Get-LogAnonFqdnToken {
    param($Map, [string]$Fqdn, [string]$HostCategory = 'host')
    $F = $Fqdn.Trim().TrimEnd('.')
    if (-not $F -or $Map.Issued.Contains($F)) { return $Fqdn }
    $T = $null
    if ($Map.Forward.TryGetValue('txt:' + $F, [ref]$T)) { Add-LogAnonCount $Map $HostCategory; return $T }
    $Lower = $F.ToLowerInvariant()
    $Suffix = $null
    foreach ($D in $Map.DomainList) {
        if ($Lower -eq $D) { return (Get-LogAnonDomainToken -Map $Map -Domain $F) }
        if ($Lower.EndsWith('.' + $D)) { $Suffix = $D; break }
    }
    $Labels = $F.Split('.')
    if (-not $Suffix) {
        if ($Labels.Count -lt 2) { return (Get-LogAnonTextToken -Map $Map -Category $HostCategory -Value $F) }
        $Take = 2
        if ($Labels.Count -ge 3 -and $Labels[-1].Length -eq 2 -and $Labels[-2] -match '^(?i:co|com|ac|org|net|gov|edu)$') { $Take = 3 }
        $Suffix = ($Labels[($Labels.Count - $Take)..($Labels.Count - 1)] -join '.').ToLowerInvariant()
        if ($Labels.Count -le $Take) { return (Get-LogAnonDomainToken -Map $Map -Domain $F) }
    }
    if ($script:LogAnonSafeDomains.Contains($Suffix)) { return $Fqdn }
    $HostPart = $F.Substring(0, $F.Length - $Suffix.Length - 1)
    $RealSuffix = $F.Substring($F.Length - $Suffix.Length)
    $H = $HostPart
    if (-not $Map.Issued.Contains($HostPart) -and -not (Test-LogAnonSafeWord $HostPart)) {
        $H = Get-LogAnonTextToken -Map $Map -Category $HostCategory -Value $HostPart
    }
    $DTok = Get-LogAnonDomainToken -Map $Map -Domain $RealSuffix
    $T = "$H.$DTok"
    Add-LogAnonEntry -Map $Map -Category 'fqdn' -Real $F -Pseudonym $T -Key ('txt:' + $F)
    Add-LogAnonLiteral -Map $Map -Category 'host' -Value $F -Token $T
    return $T
}

function Test-LogAnonSafeIPv4 {
    param([string]$Ip)
    $O = $Ip.Split('.')
    $A = [int]$O[0]; $B = [int]$O[1]; $C = [int]$O[2]
    if ($A -eq 0 -or $A -eq 127 -or $A -ge 224) { return $true }
    if ($A -eq 169 -and $B -eq 254) { return $true }
    if (($A -eq 192 -and $B -eq 0 -and $C -eq 2) -or ($A -eq 198 -and $B -eq 51 -and $C -eq 100) -or ($A -eq 203 -and $B -eq 0 -and $C -eq 113)) { return $true }
    # A contiguous netmask (128.0.0.0, 192.0.0.0) not already covered above.
    $Bits = (([long]$A -shl 24) -bor ([long]$B -shl 16) -bor ([long]$C -shl 8) -bor [long]$O[3])
    $Inv = (-bnot $Bits) -band 0xFFFFFFFFL
    if ($A -ge 128 -and (($Inv + 1) -band $Inv) -eq 0) { return $true }
    return $false
}

function Get-LogAnonFakeSubnet {
    param($Map)
    while ($true) {
        $I = $Map.SubnetCount
        $Map.SubnetCount++
        if ($I -lt 512) { $Cand = '198.{0}.{1}' -f (18 + [math]::Floor($I / 256)), ($I % 256) }
        else { $J = $I - 512; $Cand = '{0}.{1}.{2}' -f (240 + [math]::Floor($J / 65536) % 16), ([math]::Floor($J / 256) % 256), ($J % 256) }
        if (-not $Map.RealSubnets.Contains($Cand)) { return $Cand }
    }
}

function Get-LogAnonIPv4Token {
    param($Map, [string]$Ip)
    if ($Map.Issued.Contains($Ip) -or (Test-LogAnonSafeIPv4 $Ip)) { return $Ip }
    $T = $null
    if ($Map.Forward.TryGetValue('ip4:' + $Ip, [ref]$T)) { Add-LogAnonCount $Map 'ip'; return $T }
    $Dot = $Ip.LastIndexOf('.')
    $Prefix = $Ip.Substring(0, $Dot)
    [void]$Map.RealSubnets.Add($Prefix)
    $Fake = $null
    if (-not $Map.Subnets.TryGetValue($Prefix, [ref]$Fake)) {
        $Fake = Get-LogAnonFakeSubnet $Map
        $Map.Subnets[$Prefix] = $Fake
    }
    $T = $Fake + $Ip.Substring($Dot)
    Add-LogAnonEntry -Map $Map -Category 'ip' -Real $Ip -Pseudonym $T -Key ('ip4:' + $Ip)
    Add-LogAnonCount $Map 'ip'
    return $T
}

function Get-LogAnonIPv6Token {
    param($Map, [string]$Text)
    if ($Map.Issued.Contains($Text)) { return $Text }
    $Groups = $Text.Split(':')
    $NonEmpty = @($Groups | Where-Object { $_ -ne '' }).Count
    if ($NonEmpty -lt 2) { return $Text }
    if ($Text.IndexOf('::') -lt 0 -and $Groups.Count -ne 8) { return $Text }
    $Addr = $null
    if (-not [System.Net.IPAddress]::TryParse($Text, [ref]$Addr)) { return $Text }
    if ($Addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return $Text }
    $Canon = $Addr.ToString().ToLowerInvariant()
    if ($Canon -eq '::' -or $Canon -eq '::1' -or $Canon.StartsWith('ff') -or $Canon.StartsWith('2001:db8:')) { return $Text }
    $T = $null
    if ($Map.Forward.TryGetValue('ip6:' + $Canon, [ref]$T)) { Add-LogAnonCount $Map 'ip6'; return $T }
    $Bytes = $Addr.GetAddressBytes()
    $Map.V6HostCount++
    if ($Bytes[0] -eq 0xfe -and ($Bytes[1] -band 0xc0) -eq 0x80) {
        $T = 'fe80::{0:x}' -f $Map.V6HostCount
    } else {
        $PrefixKey = (($Bytes[0..7] | ForEach-Object { '{0:x2}' -f $_ }) -join '')
        $Idx = 0
        if (-not $Map.V6Prefixes.TryGetValue($PrefixKey, [ref]$Idx)) { $Idx = $Map.V6Prefixes.Count + 1; $Map.V6Prefixes[$PrefixKey] = $Idx }
        $T = '2001:db8:{0:x}::{1:x}' -f $Idx, $Map.V6HostCount
    }
    Add-LogAnonEntry -Map $Map -Category 'ip6' -Real $Canon -Pseudonym $T -Key ('ip6:' + $Canon)
    Add-LogAnonCount $Map 'ip6'
    return $T
}

function Get-LogAnonMacToken {
    param($Map, [string]$Text, [bool]$KeepOui = $true)
    if ($Map.Issued.Contains($Text)) { return $Text }
    $Hex = ($Text -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
    if ($Hex.Length -ne 12) { return $Text }
    # A pseudonym in another notation (aabb.ccdd.eeff of a token issued as aa:bb:..): already anonymized.
    if ($Map.Issued.Contains($Hex)) { return $Text }
    if ($Hex -eq '000000000000' -or $Hex -eq 'ffffffffffff' -or $Hex.StartsWith('0180c2') -or $Hex.StartsWith('01005e') -or $Hex.StartsWith('3333')) { return $Text }
    $FakeHex = $null
    if (-not $Map.Forward.TryGetValue('mac:' + $Hex, [ref]$FakeHex)) {
        $Oui = '020000'
        if ($KeepOui) { $Oui = $Hex.Substring(0, 6) }
        do {
            $Map.MacCount++
            $FakeHex = $Oui + ('{0:x6}' -f ($Map.MacCount % 0x1000000))
        } while ($Map.Forward.ContainsKey('mac:' + $FakeHex))
        $Canon = ($FakeHex -replace '(..)(?!$)', '$1:')
        $Map.Forward['mac:' + $Hex] = $FakeHex
        [void]$Map.Issued.Add($FakeHex)
        $Map.Entries.Add([ordered]@{ category = 'mac'; pseudonym = $Canon; real = ($Hex -replace '(..)(?!$)', '$1:') })
    }
    # Same notation and case as the original.
    $Out = $null
    if ($Text -match '^[0-9A-Fa-f]{4}([.-])') { $Out = $FakeHex.Substring(0, 4) + $Matches[1] + $FakeHex.Substring(4, 4) + $Matches[1] + $FakeHex.Substring(8, 4) }
    elseif ($Text -match '^[0-9A-Fa-f]{6}-') { $Out = $FakeHex.Substring(0, 6) + '-' + $FakeHex.Substring(6) }
    elseif ($Text -match '^[0-9A-Fa-f]{2}([:-])') { $Out = ($FakeHex -replace '(..)(?!$)', ('$1' + $Matches[1])) }
    else { $Out = $FakeHex }
    if ($Text -cmatch '[A-F]' -and $Text -cnotmatch '[a-f]') { $Out = $Out.ToUpperInvariant() }
    [void]$Map.Issued.Add($Out)
    Add-LogAnonCount $Map 'mac'
    return $Out
}

# Anonymizes one field value by category; values that are an address are mapped as addresses.
function Get-LogAnonFieldToken {
    param([string]$Category, [string]$Value)
    $S = $script:LogAnonState
    $Map = $S.Map
    $V = $Value.Trim()
    if (-not $V) { return $Value }
    if ($Map.Issued.Contains($V) -or (Test-LogAnonSafeWord $V)) { return $Value }
    if ($script:LogAnonIPv4ExactRx.IsMatch($V)) { return (Get-LogAnonIPv4Token -Map $Map -Ip $V) }
    if ($script:LogAnonMacExactRx.IsMatch($V)) { return (Get-LogAnonMacToken -Map $Map -Text $V -KeepOui ([bool]$S.Opt.KeepOui)) }
    switch ($Category) {
        'desc' {
            if ((Test-LogAnonInterfaceName $V) -or (Test-LogAnonTechnicalText $V)) { return $Value }
            if ($Map.VlanNames.Contains($V) -and -not $S.Opt.AnonymizeVlanNames) { return $Value }
        }
        'host' {
            if (Test-LogAnonInterfaceName $V) { return $Value }
            if ($V -match '\.' -and $V -match '[A-Za-z]' -and $V -notmatch '\s') { return (Get-LogAnonFqdnToken -Map $Map -Fqdn $V) }
            if ($V -match '\s') { $Category = 'desc' }
        }
        'switch' {
            if ($V -match '\.' -and $V -match '[A-Za-z]') { return (Get-LogAnonFqdnToken -Map $Map -Fqdn $V -HostCategory 'switch') }
        }
        'user' {
            if ($script:LogAnonSafeUsers.Contains($V) -or $script:LogAnonUserStopWords.Contains($V)) { return $Value }
            # DOMAIN\user (the Windows operator, a dot1x identity): the user keeps the token it has
            # everywhere else; the NetBIOS domain gets its own (never matched as a bare word).
            if ($V -match '^([^\\\s]+)\\([^\\\s]+)$') {
                $Known = $null
                if ($Map.Forward.TryGetValue('txt:' + $V, [ref]$Known)) { Add-LogAnonCount $Map 'user'; return $Known }
                $D = Get-LogAnonTextToken -Map $Map -Category 'ntdomain' -Value $Matches[1]
                $U = $Matches[2]
                if (-not $script:LogAnonSafeUsers.Contains($U)) { $U = Get-LogAnonTextToken -Map $Map -Category 'user' -Value $U }
                $T = "$D\$U"
                Add-LogAnonEntry -Map $Map -Category 'user' -Real $V -Pseudonym $T -Key ('txt:' + $V)
                Add-LogAnonLiteral -Map $Map -Category 'user' -Value $V -Token $T
                return $T
            }
        }
        'serial' {
            if ($V -notmatch '[0-9]') { return $Value }
        }
        'vlan' {
            if (-not $S.Opt.AnonymizeVlanNames -or $V -match '^[0-9]+$') { return $Value }
        }
        'domain' {
            return (Get-LogAnonDomainToken -Map $Map -Domain $V)
        }
    }
    return (Get-LogAnonTextToken -Map $Map -Category $Category -Value $V)
}

# ------------------------------------------------------------------------------------------------
# Passes
# ------------------------------------------------------------------------------------------------

function Split-LogAnonQuoted {
    param([string]$Value)
    if ($Value.Length -ge 4 -and $Value.StartsWith('\"') -and $Value.EndsWith('\"')) { return @('\"', $Value.Substring(2, $Value.Length - 4)) }
    if ($Value.Length -ge 2 -and $Value.StartsWith('"') -and $Value.EndsWith('"')) { return @('"', $Value.Substring(1, $Value.Length - 2)) }
    return @('', $Value)
}

# Replaces group 'v' of each match with its token, keeping the quoting and everything around it.
$script:LogAnonContextEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $G = $M.Groups['v']
    $Parts = Split-LogAnonQuoted $G.Value
    $Inner = $Parts[1]
    if ($Parts[0] -eq '\"') { $Inner = ConvertFrom-LogAnonJsonString $Inner }
    $New = Get-LogAnonFieldToken -Category $script:LogAnonCurrentCategory -Value $Inner
    if ($New -ceq $Inner) { return $M.Value }
    $Rel = $G.Index - $M.Index
    return $M.Value.Substring(0, $Rel) + $Parts[0] + $New + $Parts[0] + $M.Value.Substring($Rel + $G.Length)
}

# "Key": "value" in JSON (snapshots, dumps, changes.jsonl).
# The key list is part of the pattern: on a snapshot-sized file, an evaluator call per JSON field
# would dominate the run time.
$script:LogAnonJsonFieldRx = [regex]::new('"(?<k>' + (@($script:LogAnonJsonKeyCategory.Keys | Sort-Object -Property Length -Descending | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')"\s*:\s*"(?<v>(?:[^"\\]|\\.)*)"', 'IgnoreCase, CultureInvariant')
$script:LogAnonJsonFieldEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $Cat = $script:LogAnonJsonKeyCategory[$M.Groups['k'].Value.ToLowerInvariant()]
    if (-not $Cat) { return $M.Value }
    $G = $M.Groups['v']
    if ($G.Length -eq 0) { return $M.Value }
    $Map = $script:LogAnonState.Map
    $CacheKey = $Cat + '|' + $G.Value
    $Esc = $null
    if ($Map.FieldCache.TryGetValue($CacheKey, [ref]$Esc)) {
        if ($Esc -ceq $G.Value) { return $M.Value }
        Add-LogAnonCount $Map $Cat
    } else {
        $Inner = ConvertFrom-LogAnonJsonString $G.Value
        $New = Get-LogAnonFieldToken -Category $Cat -Value $Inner
        $Esc = $G.Value
        if ($New -cne $Inner) { $Esc = ConvertTo-LogAnonJsonEscaped $New }
        $Map.FieldCache[$CacheKey] = $Esc
        if ($Esc -ceq $G.Value) { return $M.Value }
    }
    $Rel = $G.Index - $M.Index
    return $M.Value.Substring(0, $Rel) + $Esc + $M.Value.Substring($Rel + $G.Length)
}
$script:LogAnonLatLngRx = [regex]::new('(?<p>"(?:lat|lng|lon|latitude|longitude)"\s*:\s*)(?<v>"?-?[0-9]+(?:\.[0-9]+)?"?)', 'IgnoreCase, CultureInvariant')

$Qv = $script:LogAnonQv
# Free-text contexts: @(regex, category). Order matters only where two could see the same text.
$script:LogAnonContextRules = @(
    # Junos config, in set form (also inside a JSON string or a console 'change' line) and in braces.
    # (?<=..), not (?:^|..): a consumed lead character made the pattern start at every space.
    @([regex]::new("(?<p>(?<=^|[""'\s])(?:set|delete|deactivate|activate)\s[^\r\n""']*?\bdescription\s+)(?<v>$Qv)", 'IgnoreCase, Multiline, CultureInvariant'), 'desc'),
    @([regex]::new('(?<p>^\s*description\s+)(?<v>"(?:[^"\\\r\n]|\\.)*"|[^\s;]+)(?=\s*;)', 'IgnoreCase, Multiline, CultureInvariant'), 'desc'),
    @([regex]::new("(?<p>\bsnmp\s+(?:location|contact)\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'location'),
    @([regex]::new("(?<p>\bsystem\s+location\s+(?:building|floor|rack|country-code|postal-code|lata|npa-nxx|vendor-name|altitude|latitude|longitude|hcoord|vcoord)\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'location'),
    @([regex]::new('(?<p>^\s*(?:location|contact)\s+)(?<v>"(?:[^"\\\r\n]|\\.)*"|[^\s;]+)(?=\s*;)', 'IgnoreCase, Multiline, CultureInvariant'), 'location'),
    @([regex]::new("(?<p>\bhost-name\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'host'),
    @([regex]::new("(?<p>\bdomain-(?:name|search)\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'domain'),
    @([regex]::new("(?<p>\blogin\s+user\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'user'),
    @([regex]::new("(?<p>\busm\s+(?:local-engine|remote-engine\s+\S+)\s+user\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'user'),
    @([regex]::new("(?<p>\bsecurity-name\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'user'),
    # Brace form: 'user jdoe {' under system login and snmp v3 usm.
    @([regex]::new('(?<p>^[ \t]*user[ \t]+)(?<v>"(?:[^"\\\r\n]|\\.)*"|[A-Za-z0-9][\w.@-]*)(?=[ \t]*\{)', 'IgnoreCase, Multiline, CultureInvariant'), 'user'),
    # Junos operational output.
    @([regex]::new('(?<p>^[ \t]*Hostname:[ \t]*)(?<v>\S+)', 'IgnoreCase, Multiline, CultureInvariant'), 'host'),
    @([regex]::new('(?<p>^[ \t]*System name[ \t]*:[ \t]*)(?<v>\S[^\r\n]*?)(?=[ \t]*\r?$)', 'IgnoreCase, Multiline, CultureInvariant'), 'host'),
    @([regex]::new('(?<p>^[ \t]*System Description[ \t]*:[ \t]*)(?<v>\S[^\r\n]*?)(?=[ \t]*\r?$)', 'IgnoreCase, Multiline, CultureInvariant'), 'desc'),
    @([regex]::new('(?<p>^[ \t]*Port (?:ID )?description[ \t]*:[ \t]*)(?<v>\S[^\r\n]*?)(?=[ \t]*\r?$)', 'IgnoreCase, Multiline, CultureInvariant'), 'desc'),
    @([regex]::new('(?<p>^[ \t]*Description[ \t]*:[ \t]*)(?<v>\S[^\r\n]*?)(?=[ \t]*\r?$)', 'IgnoreCase, Multiline, CultureInvariant'), 'desc'),
    @([regex]::new('(?<p>\bserial(?:[ _-]?(?:number|no\.?|num|#))?[ \t]*[:=#]?[ \t]*)(?<v>(?=[A-Za-z-]*[0-9])[A-Za-z0-9][A-Za-z0-9-]{3,})(?![\w-])', 'IgnoreCase, CultureInvariant'), 'serial'),
    # Accounts.
    @([regex]::new('(?<p>\b(?:user[ _-]?name|user|login(?:[ _-]?name)?|supplicant|LastConfiguredBy|Last[ _]configured[ _]by|operator)[ \t]*[:=][ \t]*)(?<v>[A-Za-z0-9][\w.\\@-]{0,63})', 'IgnoreCase, CultureInvariant'), 'user'),
    @([regex]::new('(?<p>\b(?:commit(?:ted)?|configured|changed|modified|updated|edited)\b[^\r\n]{0,64}?\bby[ \t]+)(?<v>[A-Za-z0-9][\w.\\@-]{0,63})', 'IgnoreCase, CultureInvariant'), 'user'),
    @([regex]::new('(?<p>\b(?:invalid[ \t]+user|for[ \t]+(?:invalid[ \t]+)?user|authenticated[ \t]+user|(?:Failed|Accepted)[ \t]+(?:password|publickey|keyboard-interactive(?:/pam)?)[ \t]+for(?:[ \t]+invalid[ \t]+user)?)[ \t]+)(?<v>[A-Za-z0-9][\w.\\@-]{0,63})', 'IgnoreCase, CultureInvariant'), 'user'),
    # Junos syslog: UI_LOGIN_EVENT: User 'jdoe' login, UI_COMMIT: User 'jdoe' requested ...
    @([regex]::new("(?<p>\bUser[ \t]+')(?<v>[A-Za-z0-9][\w.\\@-]{0,63})(?=')", 'CultureInvariant'), 'user'),
    @([regex]::new('(?<p>\bssh(?:\.exe)?\b[^\r\n]{0,200}?\s-l[ \t]+)(?<v>[A-Za-z0-9][\w.-]{0,31})', 'IgnoreCase, CultureInvariant'), 'user')
)
$script:LogAnonVlanRules = @(
    @([regex]::new('(?<p>(?:^|["''\s])(?:set|delete)\s+vlans\s+)(?<v>[A-Za-z_][\w.-]*)', 'IgnoreCase, Multiline, CultureInvariant'), 'vlan'),
    @([regex]::new('(?<p>\bvlan\s+members\s+)(?<v>[A-Za-z_][\w.-]*)', 'IgnoreCase, CultureInvariant'), 'vlan')
)
Remove-Variable -Name Qv

# The value column of 'show interfaces descriptions' (only inside that command's output).
$script:LogAnonDescSectionRx = [regex]::new('(?<h>^[^\r\n]*>[ \t]*show interfaces descriptions[^\r\n]*\r?\n)(?<b>.*?)(?=^[^\s@]+@[^\s>#]+[>#]|\z)', 'IgnoreCase, Multiline, Singleline, CultureInvariant')
$script:LogAnonDescLineRx = [regex]::new('(?<p>^\S+[ \t]+(?:up|down)[ \t]+(?:up|down)[ \t]+)(?<v>\S[^\r\n]*?)(?=[ \t]*\r?$)', 'IgnoreCase, Multiline, CultureInvariant')
$script:LogAnonDescSectionEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $script:LogAnonCurrentCategory = 'desc'
    $Body = $script:LogAnonDescLineRx.Replace($M.Groups['b'].Value, $script:LogAnonContextEval)
    return $M.Groups['h'].Value + $Body
}

function Invoke-LogAnonContextPasses {
    param([string]$Text)
    $S = $script:LogAnonState
    $T = $script:LogAnonJsonFieldRx.Replace($Text, $script:LogAnonJsonFieldEval)
    $T = $script:LogAnonLatLngRx.Replace($T, [System.Text.RegularExpressions.MatchEvaluator]{
        param($M)
        Add-LogAnonCount $script:LogAnonState.Map 'location'
        $Q = ''
        if ($M.Groups['v'].Value.StartsWith('"')) { $Q = '"' }
        return $M.Groups['p'].Value + $Q + '0' + $Q
    })
    $T = $script:LogAnonDescSectionRx.Replace($T, $script:LogAnonDescSectionEval)
    $Rules = $script:LogAnonContextRules
    if ($S.Opt.AnonymizeVlanNames) { $Rules = @($Rules) + @($script:LogAnonVlanRules) }
    foreach ($R in $Rules) {
        $script:LogAnonCurrentCategory = $R[1]
        $T = $R[0].Replace($T, $script:LogAnonContextEval)
    }
    return $T
}

# Builds one regex from a set of literals as a trie: each position costs at most the length of the
# longest common prefix, not one comparison per literal (.NET Framework does not factor alternations).
# Greedy optional groups make the longest literal win; the boundary lookahead backtracks to a shorter
# one. Iterative, so a long literal cannot hit the call-depth limit.
function ConvertTo-LogAnonTriePattern {
    param([string[]]$Words)
    $Set = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($W in $Words) { if ($W) { [void]$Set.Add($W.ToLowerInvariant()) } }
    $W = [string[]]@($Set)
    if ($W.Count -eq 0) { return '' }
    # A node is a range of the sorted words that share their first D characters. A run of characters
    # with no branch and no word ending is one step, so there are about two nodes per word.
    $Nodes = [System.Collections.Generic.List[object]]::new()
    $Nodes.Add(@{ Lo = 0; Hi = $W.Count; D = 0; E = $false; Kids = $null; P = '' })
    $Stack = [System.Collections.Generic.Stack[int]]::new()
    $Stack.Push(0)
    while ($Stack.Count -gt 0) {
        $N = $Nodes[$Stack.Pop()]
        $D = $N.D
        $I = $N.Lo
        if ($W[$I].Length -eq $D) { $N.E = $true; $I++ }
        $Kids = [System.Collections.Generic.List[object]]::new()
        while ($I -lt $N.Hi) {
            $Ch = $W[$I][$D]
            $J = $I + 1
            while ($J -lt $N.Hi -and $W[$J][$D] -ceq $Ch) { $J++ }
            # Sorted, so the group's common prefix is that of its first and last word.
            $First = $W[$I]; $Last = $W[$J - 1]
            $L = $D + 1
            $Max = [math]::Min($First.Length, $Last.Length)
            while ($L -lt $Max -and $First[$L] -ceq $Last[$L]) { $L++ }
            $Index = $Nodes.Count
            $Nodes.Add(@{ Lo = $I; Hi = $J; D = $L; E = $false; Kids = $null; P = '' })
            $Kids.Add(@([regex]::Escape($First.Substring($D, $L - $D)), $Index))
            $Stack.Push($Index)
            $I = $J
        }
        $N.Kids = $Kids
    }
    # Children come after their parent in $Nodes, so backwards every child is done before its parent.
    for ($K = $Nodes.Count - 1; $K -ge 0; $K--) {
        $N = $Nodes[$K]
        if ($N.Kids.Count -eq 0) { continue }
        $Parts = [string[]]@(foreach ($Kid in $N.Kids) { $Kid[0] + $Nodes[$Kid[1]].P })
        $Inner = $Parts[0]
        if ($Parts.Count -gt 1) { $Inner = '(?:' + ($Parts -join '|') + ')' }
        if ($N.E) { $N.P = '(?:' + $Inner + ')?' } else { $N.P = $Inner }
    }
    return $Nodes[0].P
}

# Up to this many literals added since the last full build are matched by a second, small regex.
$script:LogAnonLiteralDeltaMax = 256

function New-LogAnonLiteralRegex {
    param([string[]]$Words)
    $P = ConvertTo-LogAnonTriePattern -Words $Words
    return [regex]::new("(?<![A-Za-z0-9-])(?:$P)(?![A-Za-z0-9-])", 'IgnoreCase, CultureInvariant')
}

# The regexes the free-text literal pass runs, in order: the trie of every literal known at the last
# full build, then (when there are any) one for the literals added since. Returns an array.
function Get-LogAnonLiteralRegex {
    param($Map)
    if ($Map.LiteralRxVersion -eq $Map.LiteralVersion) { return , @($Map.LiteralRxList) }
    $Recent = $Map.LiteralRecent
    if ($Map.LiteralRx -and $Recent.Count -gt 0 -and $Recent.Count -le $script:LogAnonLiteralDeltaMax) {
        $Map.LiteralDeltaRx = New-LogAnonLiteralRegex -Words @($Recent)
    } else {
        $Map.LiteralRx = $null
        $Map.LiteralDeltaRx = $null
        if ($Map.Literals.Count -gt 0) { $Map.LiteralRx = New-LogAnonLiteralRegex -Words @($Map.Literals.Keys) }
        $Recent.Clear()
    }
    $List = [System.Collections.Generic.List[object]]::new()
    if ($Map.LiteralRx) { $List.Add($Map.LiteralRx) }
    if ($Map.LiteralDeltaRx) { $List.Add($Map.LiteralDeltaRx) }
    $Map.LiteralRxList = $List.ToArray()
    $Map.LiteralRxVersion = $Map.LiteralVersion
    return , @($Map.LiteralRxList)
}

$script:LogAnonLiteralEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $Map = $script:LogAnonState.Map
    $T = $null
    if ($Map.Literals.TryGetValue($M.Value, [ref]$T)) {
        $C = $null
        if (-not $Map.LiteralCategories.TryGetValue($M.Value, [ref]$C)) { $C = 'literal' }
        Add-LogAnonCount $Map $C
        return $T
    }
    return $M.Value
}

function Get-LogAnonFqdnRegex {
    param($Map)
    if ($Map.FqdnRxVersion -eq $Map.DomainVersion) { return $Map.FqdnRx }
    $Known = ''
    if ($Map.DomainList.Count -gt 0) { $Known = '(?i:' + (@($Map.DomainList | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')|' }
    $Map.FqdnRx = [regex]::new("(?<![\w.@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:$Known(?:$($script:LogAnonTlds)))(?![\w-]|\.[A-Za-z0-9])", 'CultureInvariant')
    $Map.FqdnRxVersion = $Map.DomainVersion
    return $Map.FqdnRx
}

$script:LogAnonAtRx = [regex]::new('(?<![\w.+%-])(?<u>[A-Za-z0-9][\w.+%-]{0,63})@(?<h>[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*)', 'CultureInvariant')
$script:LogAnonAtEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $S = $script:LogAnonState
    $Map = $S.Map
    $U = $M.Groups['u'].Value
    $H = $M.Groups['h'].Value
    # A version (pwsh@7.4.6) is not a host.
    if ($H -match '^[0-9.]+$' -and -not $script:LogAnonIPv4ExactRx.IsMatch($H)) { return $M.Value }
    $NewU = $U
    if (-not $Map.Issued.Contains($U) -and -not $script:LogAnonSafeUsers.Contains($U)) { $NewU = Get-LogAnonTextToken -Map $Map -Category 'user' -Value $U }
    $NewH = $H
    if ($Map.Issued.Contains($H)) { $NewH = $H }
    elseif ($script:LogAnonIPv4ExactRx.IsMatch($H)) { $NewH = Get-LogAnonIPv4Token -Map $Map -Ip $H }
    elseif ($H -match '\.') { $NewH = Get-LogAnonFqdnToken -Map $Map -Fqdn $H }
    else { $NewH = Get-LogAnonFieldToken -Category 'host' -Value $H }
    return "$NewU@$NewH"
}

$script:LogAnonPathRules = @(
    @([regex]::new('(?<p>\b[A-Za-z]:(?:\\\\|\\|/)(?:Users|Documents and Settings)(?:\\\\|\\|/))(?<v>[^\\/\s"''<>|:*?]+)', 'IgnoreCase, CultureInvariant'), 'user'),
    @([regex]::new('(?<p>(?<![\w.])/(?:home|Users)/)(?<v>[^/\s"''<>|:*?]+)', 'CultureInvariant'), 'user'),
    @([regex]::new('(?<p>(?<![\w\\:])\\\\)(?<v>[A-Za-z0-9][\w.-]*)(?=\\)', 'CultureInvariant'), 'host')
)
$script:LogAnonPathEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $V = $M.Groups['v'].Value
    if ($V -match '^(?i:Public|Default|All Users|Default User|USER-[0-9]+)$') { return $M.Value }
    $Map = $script:LogAnonState.Map
    $New = $null
    if ($script:LogAnonCurrentCategory -eq 'host') { $New = Get-LogAnonFieldToken -Category 'host' -Value $V }
    elseif ($Map.Issued.Contains($V)) { $New = $V }
    else { $New = Get-LogAnonTextToken -Map $Map -Category 'user' -Value $V }
    return $M.Groups['p'].Value + $New
}

$script:LogAnonMacEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $Map = $script:LogAnonState.Map
    $Out = $null
    if ($Map.MacCache.TryGetValue($M.Value, [ref]$Out)) { if ($Out -cne $M.Value) { Add-LogAnonCount $Map 'mac' }; return $Out }
    $Out = Get-LogAnonMacToken -Map $Map -Text $M.Value -KeepOui ([bool]$script:LogAnonState.Opt.KeepOui)
    $Map.MacCache[$M.Value] = $Out
    return $Out
}
$script:LogAnonMacBareEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    return $M.Groups['p'].Value + (Get-LogAnonMacToken -Map $script:LogAnonState.Map -Text $M.Groups['v'].Value -KeepOui ([bool]$script:LogAnonState.Opt.KeepOui))
}
$script:LogAnonSerialEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    return (Get-LogAnonTextToken -Map $script:LogAnonState.Map -Category 'serial' -Value $M.Value)
}
$script:LogAnonIPv6Eval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    return (Get-LogAnonIPv6Token -Map $script:LogAnonState.Map -Text $M.Value)
}
$script:LogAnonIPv4Eval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    # Cached (raw -> output): a log repeats the same few addresses thousands of times, and a
    # dictionary hit is far cheaper than the function call.
    $Map = $script:LogAnonState.Map
    $Out = $null
    if ($Map.Ip4Cache.TryGetValue($M.Value, [ref]$Out)) {
        if ($Out -cne $M.Value) { if ($Map.Counts.ContainsKey('ip')) { $Map.Counts['ip']++ } else { $Map.Counts['ip'] = 1 } }
        return $Out
    }
    $Out = Get-LogAnonIPv4Token -Map $Map -Ip $M.Value
    $Map.Ip4Cache[$M.Value] = $Out
    return $Out
}
# Is a.b.c.d (as four strings) a valid dotted quad? No leading zeros, each 0-255.
function Test-LogAnonOctets {
    param([string[]]$Parts)
    foreach ($O in $Parts) {
        if ($O.Length -lt 1 -or $O.Length -gt 3 -or ($O.Length -gt 1 -and $O[0] -eq '0')) { return $false }
        if ([int]$O -gt 255) { return $false }
    }
    return $true
}
# Real addresses inside a dotted run (see LogAnonDottedRunRx): returns the run with them replaced,
# or -Check: the list of real addresses found (for the leak check).
function Convert-LogAnonDottedRun {
    param($Map, [string]$Run, [switch]$Check)
    $Parts = $Run.Split('.')
    $Found = [System.Collections.Generic.List[string]]::new()
    $I = 0
    while ($I -le $Parts.Count - 4) {
        $Win = $Parts[$I..($I + 3)]
        if (Test-LogAnonOctets $Win) {
            $Ip = $Win -join '.'
            $Known = $Map.Forward.ContainsKey('ip4:' + $Ip)
            $PortForm = ($Parts.Count -eq 5 -and $I -eq 0 -and $Parts[4].Length -le 5 -and [int]$Parts[4] -le 65535 -and $Map.RealSubnets.Contains(($Win[0..2] -join '.')))
            if (($Known -or $PortForm) -and -not $Map.Issued.Contains($Ip) -and -not (Test-LogAnonSafeIPv4 $Ip)) {
                if ($Check) { $Found.Add($Ip) }
                else {
                    $New = (Get-LogAnonIPv4Token -Map $Map -Ip $Ip).Split('.')
                    for ($J = 0; $J -lt 4; $J++) { $Parts[$I + $J] = $New[$J] }
                }
                $I += 4
                continue
            }
        }
        $I++
    }
    if ($Check) { return , $Found.ToArray() }
    return ($Parts -join '.')
}
$script:LogAnonDottedRunEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    return (Convert-LogAnonDottedRun -Map $script:LogAnonState.Map -Run $M.Value)
}
$script:LogAnonDashedIpEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $Map = $script:LogAnonState.Map
    $Ip = '{0}.{1}.{2}.{3}' -f $M.Groups['a'].Value, $M.Groups['b'].Value, $M.Groups['c'].Value, $M.Groups['d'].Value
    $Sub = '{0}.{1}.{2}' -f $M.Groups['a'].Value, $M.Groups['b'].Value, $M.Groups['c'].Value
    if ($Map.Issued.Contains($Ip) -or (Test-LogAnonSafeIPv4 $Ip)) { return $M.Value }
    if (-not $Map.Forward.ContainsKey('ip4:' + $Ip) -and -not $Map.RealSubnets.Contains($Sub)) { return $M.Value }
    return (Get-LogAnonIPv4Token -Map $Map -Ip $Ip).Replace('.', $M.Groups['s'].Value)
}
$script:LogAnonMacKnownEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $Map = $script:LogAnonState.Map
    $V = $M.Groups['v'].Value
    if (-not $Map.Forward.ContainsKey('mac:' + $V.ToLowerInvariant())) { return $M.Value }
    return $M.Groups['x'].Value + (Get-LogAnonMacToken -Map $Map -Text $V -KeepOui ([bool]$script:LogAnonState.Opt.KeepOui))
}
$script:LogAnonFqdnEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    return (Get-LogAnonFqdnToken -Map $script:LogAnonState.Map -Fqdn $M.Value)
}

# ------------------------------------------------------------------------------------------------
# Secrets: always removed, never mapped
# ------------------------------------------------------------------------------------------------

$script:LogAnonHashRx = [regex]::new('\$(?:1|5|6|8|9|2[aby])\$[^\s";\\<]*', 'CultureInvariant')
$script:LogAnonPrivateKeyRx = [regex]::new('-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----', 'Singleline, CultureInvariant')
$script:LogAnonJsonSecretRx = [regex]::new('(?<p>"(?:password|passwd|secret|community|passphrase|token|apiKey|api_key|privateKey|authKey|sharedSecret|preSharedKey|ciphertext|salt|iv|hmac|JunosPassword|Authorization)"\s*:\s*")(?<v>(?:[^"\\]|\\.)+)"', 'IgnoreCase, CultureInvariant')
$script:LogAnonJsonMacSecretRx = [regex]::new('(?<p>"mac"\s*:\s*")(?<v>[A-Za-z0-9+/]{16,}={0,2})"', 'CultureInvariant')
$script:LogAnonAuthRx = [regex]::new('(?<p>\b(?:Proxy-)?Authorization[ \t]*[:=][ \t]*(?:(?:Basic|Bearer|Digest|NTLM|Negotiate|Token)[ \t]+)?)(?<v>[^\s"'',;]+)', 'IgnoreCase, CultureInvariant')
$script:LogAnonAskPassRx = [regex]::new('(?<p>\bSSH_ASKPASS[ \t]*[=:][ \t]*)(?<v>"[^"\r\n]*"|\S+)', 'IgnoreCase, CultureInvariant')
$script:LogAnonAtTypeRx = [regex]::new('(?<p>@type[ \t]+)(?<v>"[^"\r\n]*"|\S+)', 'IgnoreCase, CultureInvariant')
# Starts only where a path-like token starts (the lookbehind): unanchored, the leading loop was
# retried at every character of a long token.
$script:LogAnonTempCredRx = [regex]::new('(?<![^\s"''<>|])[^\s"''<>|]*?(?:ssh_pass_|ssh_askpass_|junos_cred_)[\w-]+\.(?:txt|bat|json)', 'IgnoreCase, CultureInvariant')
$script:LogAnonKvSecretRx = [regex]::new('(?<p>\b(?:password|passwd|pwd|secret|community|passphrase|api[_-]?key|token)\b[ \t]*[:=][ \t]*)(?<v>"[^"\r\n]*"|''[^''\r\n]*''|[^\s,;"''}\]]+)', 'IgnoreCase, CultureInvariant')
$script:LogAnonCliSecretRx = [regex]::new('(?<p>(?<=^|\s)-(?:Password|JunosPassword|WebPassword)[ \t:]+)(?<v>"[^"\r\n]*"|''[^''\r\n]*''|\S+)', 'IgnoreCase, Multiline, CultureInvariant')
$script:LogAnonBase64Rx = [regex]::new('(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])', 'CultureInvariant')
# Lines that look like Junos configuration get the shared config redaction (Protect-AgentConfigText).
# A JSON line ({..} or "key": ..) is left to the JSON-string pass, which keeps the escaping valid.
$script:LogAnonConfigLineRx = [regex]::new('^(?![ \t]*[{"])(?![ \t]*\[[ \t]*[{"\]])[^\r\n]*(?:(?:^|["''\s])(?:set|delete|deactivate|activate)\s+[a-z][^\r\n]*|[;{][ \t]*(?:##[^\r\n]*)?)(?=\r?$)', 'Multiline, CultureInvariant')
# JSON strings that hold Junos configuration (a config field, a change-log command line).
$script:LogAnonJsonConfigStringRx = [regex]::new('"(?=(?:set|delete|deactivate|activate)\s|(?:[^"\\]|\\.)*?\\n\s*(?:set|delete|deactivate|activate)\s)(?<v>(?:[^"\\]|\\.)*)"', 'CultureInvariant')

$script:LogAnonRedactValueEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $V = $M.Groups['v'].Value
    if ($V -match '^\\?"?<REDACTED') { return $M.Value }
    Add-LogAnonCount $script:LogAnonState.Map 'secret'
    $Rel = $M.Groups['v'].Index - $M.Index
    $Q = ''
    if ($V.StartsWith('"')) { $Q = '"' } elseif ($V.StartsWith("'")) { $Q = "'" }
    return $M.Value.Substring(0, $Rel) + $Q + '<REDACTED>' + $Q + $M.Value.Substring($Rel + $M.Groups['v'].Length)
}

# Runs Protect-AgentConfigText on every configuration line. Only a line that one of its patterns
# matches can change, so the line test runs on those lines alone, not on every line of the file.
function Protect-LogAnonConfigLines {
    param([string]$Text)
    $Starts = [System.Collections.Generic.SortedSet[int]]::new()
    foreach ($Rx in @($script:AgentSecretValueRx, $script:AgentNtpKeyValueRx, $script:AgentHashRx)) {
        foreach ($M in $Rx.Matches($Text)) { [void]$Starts.Add($Text.LastIndexOf([char]10, $M.Index) + 1) }
    }
    if ($Starts.Count -eq 0) { return $Text }
    $Sb = [System.Text.StringBuilder]::new($Text.Length + 256)
    $Pos = 0
    foreach ($S in $Starts) {
        $E = $Text.IndexOf([char]10, $S)
        if ($E -lt 0) { $E = $Text.Length }
        if ($E -gt $S -and $Text[$E - 1] -eq [char]13) { $E-- }
        $Line = $Text.Substring($S, $E - $S)
        if (-not $script:LogAnonConfigLineRx.IsMatch($Line)) { continue }
        $R = Protect-AgentConfigText $Line
        if ($R -ceq $Line) { continue }
        Add-LogAnonCount $script:LogAnonState.Map 'secret'
        # Substring, not Append(string, int, int): PowerShell binds that call to the char[] overload
        # and copies the whole text each time.
        [void]$Sb.Append($Text.Substring($Pos, $S - $Pos)).Append($R)
        $Pos = $S + $Line.Length
    }
    [void]$Sb.Append($Text.Substring($Pos))
    return $Sb.ToString()
}

function Protect-LogAnonSecrets {
    param([string]$Text, [hashtable]$Opt)
    $T = $Text
    # Known secret values (the session's passwords) first, anywhere, also in their JSON-escaped form.
    $Secrets = @($Opt.SecretValues | Where-Object { $_ -and ([string]$_).Length -ge 4 } | ForEach-Object { [string]$_ } | Sort-Object -Property Length -Descending)
    foreach ($Sec in $Secrets) {
        foreach ($Form in @($Sec, (ConvertTo-LogAnonJsonEscaped $Sec)) | Select-Object -Unique) {
            if ($T.Contains($Form)) { Add-LogAnonCount $script:LogAnonState.Map 'secret'; $T = $T.Replace($Form, '<REDACTED>') }
        }
    }
    $T = $script:LogAnonPrivateKeyRx.Replace($T, '<REDACTED PRIVATE KEY>')
    $T = $script:LogAnonJsonConfigStringRx.Replace($T, [System.Text.RegularExpressions.MatchEvaluator]{
        param($M)
        $Plain = ConvertFrom-LogAnonJsonString $M.Groups['v'].Value
        $Safe = Protect-LogAnonConfigLines $Plain
        if ($Safe -ceq $Plain) { return $M.Value }
        return '"' + (ConvertTo-LogAnonJsonEscaped $Safe) + '"'
    })
    $T = Protect-LogAnonConfigLines $T
    $T = $script:LogAnonHashRx.Replace($T, [System.Text.RegularExpressions.MatchEvaluator]{
        param($M)
        Add-LogAnonCount $script:LogAnonState.Map 'secret'
        return '<REDACTED>'
    })
    foreach ($Rx in @($script:LogAnonJsonSecretRx, $script:LogAnonJsonMacSecretRx, $script:LogAnonAuthRx, $script:LogAnonAskPassRx, $script:LogAnonAtTypeRx, $script:LogAnonKvSecretRx, $script:LogAnonCliSecretRx)) {
        $T = $Rx.Replace($T, $script:LogAnonRedactValueEval)
    }
    # Prefiltered: the pattern has to start at every path-like run, which is slow on a big file.
    if ($T.IndexOf('ssh_pass_', [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or $T.IndexOf('ssh_askpass_', [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or $T.IndexOf('junos_cred_', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $T = $script:LogAnonTempCredRx.Replace($T, '<temp-credential-file>')
    }
    $T = $script:LogAnonBase64Rx.Replace($T, [System.Text.RegularExpressions.MatchEvaluator]{
        param($M)
        $V = $M.Value
        # Needs mixed case and digits: a long run of letters is a word or an identifier, not a blob.
        if ($V -cmatch '[a-z]' -and $V -cmatch '[A-Z]' -and $V -match '[0-9]') { Add-LogAnonCount $script:LogAnonState.Map 'secret'; return '<REDACTED-BASE64>' }
        return $V
    })
    return $T
}

# ------------------------------------------------------------------------------------------------
# Public: anonymize one text
# ------------------------------------------------------------------------------------------------

# -Options: KeepOui ($true; DropOui = $true is the same as KeepOui = $false), AnonymizeVlanNames
# ($false), SecretValues (strings removed wherever they appear), RegisterOnly (seeding: register
# what is found, skip the free-text literal pass; the return value is then not meant for output),
# FastRegister (with RegisterOnly: also skip the MAC/IP replacement passes, only noting real /24s).
# Use the same options for every file of one export.
function ConvertTo-AnonymizedText {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $true)]$Map,
        [hashtable]$Options = @{}
    )
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $Opt = Get-LogAnonOptions $Options
    $Prev = $script:LogAnonState
    $PrevCat = $script:LogAnonCurrentCategory
    $script:LogAnonState = @{ Map = $Map; Opt = $Opt }
    try {
        $T = Protect-LogAnonSecrets -Text $Text -Opt $Opt
        $T = Invoke-LogAnonContextPasses -Text $T
        if (-not $Opt.RegisterOnly) {
            foreach ($Rx in (Get-LogAnonLiteralRegex $Map)) { $T = $Rx.Replace($T, $script:LogAnonLiteralEval) }
        }
        $T = $script:LogAnonAtRx.Replace($T, $script:LogAnonAtEval)
        foreach ($R in $script:LogAnonPathRules) {
            $script:LogAnonCurrentCategory = $R[1]
            $T = $R[0].Replace($T, $script:LogAnonPathEval)
        }
        # FastRegister (the export's first pass over its files): addresses only need their /24
        # noted there - their tokens are made in the second pass, and they register no free-text
        # literal - so the costly MAC / IPv6 / IPv4 replacement passes are skipped.
        if ($Opt.FastRegister) {
            foreach ($M in $script:LogAnonIPv4Rx.Matches($T)) { $V = $M.Value; [void]$Map.RealSubnets.Add($V.Substring(0, $V.LastIndexOf('.'))) }
        } else {
            $T = $script:LogAnonMacColonRx.Replace($T, $script:LogAnonMacEval)
            $T = $script:LogAnonMacDotRx.Replace($T, $script:LogAnonMacEval)
            $T = $script:LogAnonMacBareRx.Replace($T, $script:LogAnonMacBareEval)
            $T = $script:LogAnonMacKnownRx.Replace($T, $script:LogAnonMacKnownEval)
        }
        $T = $script:LogAnonSerialRx.Replace($T, $script:LogAnonSerialEval)
        if (-not $Opt.FastRegister) {
            $T = $script:LogAnonIPv6Rx.Replace($T, $script:LogAnonIPv6Eval)
            $T = $script:LogAnonDottedRunRx.Replace($T, $script:LogAnonDottedRunEval)
            $T = $script:LogAnonIPv4Rx.Replace($T, $script:LogAnonIPv4Eval)
            $T = $script:LogAnonDashedIpRx.Replace($T, $script:LogAnonDashedIpEval)
        }
        $T = (Get-LogAnonFqdnRegex $Map).Replace($T, $script:LogAnonFqdnEval)
        return $T
    } finally {
        $script:LogAnonState = $Prev
        $script:LogAnonCurrentCategory = $PrevCat
    }
}

# ------------------------------------------------------------------------------------------------
# Seeding from the snapshot
# ------------------------------------------------------------------------------------------------

# Pre-registers every hostname, IP, MAC, serial, user and description the topology knows, so free-text
# mentions are replaced even where no pattern would recognize them (a bare "uw-mor-acc01" in an error
# message, a serial in a chassis table). -Topology: parsed nodes (any of the snapshot shapes).
# -SnapshotJson: the snapshot's plaintext JSON (optional; scanned with the JSON field rules, which
# reach every nested Desc/Hostname/Serial/... without walking objects in PowerShell). -Locations:
# Configuration.json "devices" entries. -Usernames / -Hostnames: extra values (the Junos login, the
# Windows user and computer name). -Literals: strings to replace wherever they appear as a word
# (a company or person name), whatever the pattern rules think of them; each becomes SEED-NNNN.
function Register-LogAnonymizerSeed {
    param(
        [Parameter(Mandatory = $true)]$Map,
        $Topology,
        [AllowNull()][AllowEmptyString()][string]$SnapshotJson,
        $Locations,
        [string[]]$Usernames,
        [string[]]$Hostnames,
        [string[]]$Literals,
        [hashtable]$Options = @{}
    )
    $Opt = Get-LogAnonOptions $Options
    $RegOpt = @{}
    foreach ($K in $Opt.Keys) { $RegOpt[$K] = $Opt[$K] }
    $RegOpt.RegisterOnly = $true
    $Nodes = @()
    if ($null -ne $Topology) { $Nodes = @(ConvertTo-AgentList $Topology) }

    # Real /24s first, so no fake /24 is ever one the site really uses.
    $AllText = [System.Text.StringBuilder]::new()
    if ($SnapshotJson) { [void]$AllText.Append($SnapshotJson) }
    foreach ($N in $Nodes) { [void]$AllText.Append(' ' + [string]$N.DeviceIP + ' ' + [string]$N.Gateway) }
    foreach ($M in $script:LogAnonIPv4Rx.Matches($AllText.ToString())) {
        $V = $M.Value
        [void]$Map.RealSubnets.Add($V.Substring(0, $V.LastIndexOf('.')))
    }
    $AllText = $null

    foreach ($N in $Nodes) {
        foreach ($V in @(ConvertTo-AgentList $N.Vlans)) { if ($V.Name) { [void]$Map.VlanNames.Add([string]$V.Name) } }
    }

    $script:LogAnonPrevStateSeed = $script:LogAnonState
    $script:LogAnonState = @{ Map = $Map; Opt = $RegOpt }
    try {
        # Switches first, so they get sw-0001.. in topology order.
        foreach ($N in $Nodes) {
            $H = [string]$N.Hostname
            if ($H -and -not (Test-LogAnonSafeWord $H)) { [void](Get-LogAnonFieldToken -Category 'switch' -Value $H) }
            if ($N.DeviceIP) { [void](Get-LogAnonIPv4Token -Map $Map -Ip ([string]$N.DeviceIP)) }
        }
        foreach ($N in $Nodes) {
            foreach ($M in @(ConvertTo-AgentList $N.StackMembers)) { if ($M.Serial) { [void](Get-LogAnonFieldToken -Category 'serial' -Value ([string]$M.Serial)) } }
            foreach ($C in @(ConvertTo-AgentList $N.ChassisInventory)) { if ($C.Serial) { [void](Get-LogAnonFieldToken -Category 'serial' -Value ([string]$C.Serial)) } }
            if ($Opt.AnonymizeVlanNames) {
                foreach ($V in @(ConvertTo-AgentList $N.Vlans)) { if ($V.Name) { [void](Get-LogAnonFieldToken -Category 'vlan' -Value ([string]$V.Name)) } }
            }
        }
        foreach ($L in @(ConvertTo-AgentList $Locations)) {
            foreach ($F in @('building', 'room', 'notes')) { if ($L.$F) { [void](Get-LogAnonFieldToken -Category 'location' -Value ([string]$L.$F)) } }
            if ($L.key) {
                $Kt = [string]$L.keyType
                $Cat = 'host'
                if ($Kt -eq 'serial') { $Cat = 'serial' }
                [void](Get-LogAnonFieldToken -Category $Cat -Value ([string]$L.key))
            }
        }
        foreach ($U in @($Usernames | Where-Object { $_ })) { [void](Get-LogAnonFieldToken -Category 'user' -Value ([string]$U)) }
        foreach ($H in @($Hostnames | Where-Object { $_ })) { [void](Get-LogAnonFieldToken -Category 'host' -Value ([string]$H)) }
        foreach ($L in @($Literals | Where-Object { $_ -and ([string]$_).Trim().Length -ge 2 })) {
            $V = ([string]$L).Trim()
            $T = Get-LogAnonTextToken -Map $Map -Category 'seed' -Value $V
            # Already known under another category (a host name, say): keep its token, but make sure
            # it is replaced in free text even where that category's literal rules would not.
            Add-LogAnonLiteral -Map $Map -Category 'seed' -Value $V -Token $T
        }
    } finally {
        $script:LogAnonState = $script:LogAnonPrevStateSeed
    }

    # Config text (descriptions, SNMP location, login users, domain-name) and the whole snapshot JSON.
    foreach ($N in $Nodes) {
        if ($N.Configuration) { [void](ConvertTo-AnonymizedText -Text ([string]$N.Configuration) -Map $Map -Options $RegOpt) }
    }
    if ($SnapshotJson) { [void](ConvertTo-AnonymizedText -Text $SnapshotJson -Map $Map -Options $RegOpt) }
    # A snapshot is noise in the replacement counts of the export itself.
    $Map.Counts.Clear()
}

# Seeding a map from a big snapshot (Register-LogAnonymizerSnapshotSeed: the console's `anonymize`, the
# web viewer's anonymized logs, Anonymize-Log.ps1 -Snapshot). Running every
# replacement pass over the whole snapshot JSON calls a PowerShell evaluator once per MAC, IP and
# field occurrence (about 45 s for 120 switches). Here each pattern is one native scan, every
# distinct value is kept once, and only those are registered (Register-LogAnonSnapshotValues).
# A switch's own fields (host name first, so switches get sw-NNNN in topology order, IP, serials,
# VLANs, configuration) come from a parse of the snapshot with its bulky per-port arrays cut out.
# Both compiled (several times faster on a snapshot), on first use: every runspace loads this file.
$script:LogAnonSnapshotRx = $null

# -Json: a snapshot's text. Returns @{ Topology (parsed nodes, bulky arrays empty); Pruned (the JSON
# without those arrays: each switch's own free text - scan errors, alarms - for every pass); Subnets (real /24s);
# Values (distinct @(kind, category, value): field values still JSON-escaped, then MACs, serials,
# IPv6 and IPv4 addresses - the order Register-LogAnonymizerSeed's passes handed tokens out in) }.
function Get-LogAnonSnapshotValues {
    param([Parameter(Mandatory = $true)][string]$Json)
    if (-not $script:LogAnonSnapshotRx) {
        $script:LogAnonSnapshotRx = @{
            Field = [regex]::new($script:LogAnonJsonFieldRx.ToString(), 'IgnoreCase, CultureInvariant, Compiled')
            Bulk  = [regex]::new('(?<k>"(?:MacTable|Interfaces|LogicalUnits|Neighbors|ArpEntries|Clients|MedNeighbors)"\s*:\s*)\[(?>[^\[\]"]+|"(?:[^"\\]|\\.)*"|(?<o>\[)|(?<-o>\]))*(?(o)(?!))\]', 'CultureInvariant, Compiled')
        }
    }
    $Rx = $script:LogAnonSnapshotRx
    $Pruned = $Rx.Bulk.Replace($Json, '${k}[]')
    $Parsed = $null
    try { $Parsed = ConvertFrom-AgentJsonText -Text $Pruned } catch { $Parsed = $null }
    if ($null -eq $Parsed) { $Parsed = ConvertFrom-AgentJsonText -Text $Json; $Pruned = $Json }
    $Out = @{
        Topology = @(ConvertTo-AgentList $Parsed.Topology)
        Pruned   = $Pruned
        Subnets  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        Values   = [System.Collections.Generic.List[string[]]]::new()
    }
    $Parsed = $null
    $Seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($F in (Get-LogAnonDistinctMatches $Rx.Field $Json)) {
        $M = $Rx.Field.Match($F)
        $V = $M.Groups['v'].Value
        $Cat = $script:LogAnonJsonKeyCategory[$M.Groups['k'].Value.ToLowerInvariant()]
        if ($Cat -and $V.Length -gt 0 -and $Seen.Add("field|$Cat|$V")) { $Out.Values.Add([string[]]@('field', $Cat, $V)) }
    }
    $Macs = [System.Collections.Generic.List[string]]::new()
    $Macs.AddRange((Get-LogAnonDistinctMatches $script:LogAnonMacColonRx $Json))
    $Macs.AddRange((Get-LogAnonDistinctMatches $script:LogAnonMacDotRx $Json))
    foreach ($M in $script:LogAnonMacBareRx.Matches($Json)) { $Macs.Add($M.Groups['v'].Value) }
    foreach ($V in $Macs) { if ($Seen.Add('mac|' + $V)) { $Out.Values.Add([string[]]@('mac', 'mac', $V)) } }
    foreach ($V in (Get-LogAnonDistinctMatches $script:LogAnonSerialRx $Json)) { $Out.Values.Add([string[]]@('serial', 'serial', $V)) }
    foreach ($V in (Get-LogAnonDistinctMatches $script:LogAnonIPv6Rx $Json)) { $Out.Values.Add([string[]]@('ip6', 'ip6', $V)) }
    foreach ($V in (Get-LogAnonDistinctMatches $script:LogAnonIPv4Rx $Json)) {
        [void]$Out.Subnets.Add($V.Substring(0, $V.LastIndexOf('.')))
        $Out.Values.Add([string[]]@('ip4', 'ip', $V))
    }
    return $Out
}

# The distinct values -Rx matches in -Text, in order of first appearance. Collected without a
# PowerShell loop over every occurrence (member enumeration and the HashSet constructor run in .NET).
function Get-LogAnonDistinctMatches {
    param([regex]$Rx, [string]$Text)
    $C = $Rx.Matches($Text)
    if ($C.Count -eq 0) { return , [string[]]@() }
    $Set = [System.Collections.Generic.HashSet[string]]::new([string[]]@($C.Value), [System.StringComparer]::Ordinal)
    $Arr = [string[]]::new($Set.Count)
    $Set.CopyTo($Arr)
    return , $Arr
}

# Registers Get-LogAnonSnapshotValues' values -Values[-Start ..< -Start + -Count] in -Map. -Known: the
# caller's set of values already handled (kept across snapshots); a value in it, or one the map
# already holds, costs a lookup and nothing else. A secret-looking field value is never registered.
function Register-LogAnonSnapshotValues {
    param(
        [Parameter(Mandatory = $true)]$Map,
        [Parameter(Mandatory = $true)]$Values,
        [int]$Start = 0,
        [int]$Count = -1,
        [System.Collections.Generic.HashSet[string]]$Known,
        [hashtable]$Options = @{}
    )
    $Opt = Get-LogAnonOptions $Options
    $Opt.RegisterOnly = $true
    $KeepOui = [bool]$Opt.KeepOui
    if ($null -eq $Known) { $Known = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal) }
    $End = $Values.Count
    if ($Count -ge 0) { $End = [Math]::Min($End, $Start + $Count) }
    $Prev = $script:LogAnonState
    $script:LogAnonState = @{ Map = $Map; Opt = $Opt }
    try {
        for ($I = $Start; $I -lt $End; $I++) {
            $E = $Values[$I]
            $Kind = $E[0]
            $V = $E[2]
            if (-not $Known.Add($Kind + '|' + $E[1] + '|' + $V)) { continue }
            if ($Kind -eq 'field') {
                $Inner = ConvertFrom-LogAnonJsonString $V
                if ($Map.Forward.ContainsKey('txt:' + $Inner.Trim()) -or $script:LogAnonHashRx.IsMatch($Inner)) { continue }
                [void](Get-LogAnonFieldToken -Category $E[1] -Value $Inner)
            } elseif ($Kind -eq 'mac') {
                if ($Map.Forward.ContainsKey('mac:' + ($V -replace '[^0-9A-Fa-f]', '').ToLowerInvariant())) { continue }
                [void](Get-LogAnonMacToken -Map $Map -Text $V -KeepOui $KeepOui)
            } elseif ($Kind -eq 'serial') {
                if ($Map.Forward.ContainsKey('txt:' + $V)) { continue }
                [void](Get-LogAnonTextToken -Map $Map -Category 'serial' -Value $V)
            } elseif ($Kind -eq 'ip6') {
                [void](Get-LogAnonIPv6Token -Map $Map -Text $V)
            } elseif ($Kind -eq 'ip4') {
                if ($Map.Forward.ContainsKey('ip4:' + $V)) { continue }
                [void](Get-LogAnonIPv4Token -Map $Map -Ip $V)
            }
        }
    } finally {
        $script:LogAnonState = $Prev
    }
    $Map.Counts.Clear()
}

# Seeds -Map from a snapshot's JSON text (-Json) the fast way: real /24s first, then the switches
# (sw-NNNN in topology order), saved locations, users, host names and -Literals, each configuration
# and the snapshot without its per-port arrays (Register-LogAnonymizerSeed), then every distinct field
# value, MAC, serial and address of those arrays (Register-LogAnonSnapshotValues). The same values are
# registered as Register-LogAnonymizerSeed -SnapshotJson would, in a fraction of the time.
function Register-LogAnonymizerSnapshotSeed {
    param(
        [Parameter(Mandatory = $true)]$Map,
        [Parameter(Mandatory = $true)][string]$Json,
        $Locations,
        [string[]]$Usernames,
        [string[]]$Hostnames,
        [string[]]$Literals,
        [hashtable]$Options = @{}
    )
    $Seed = Get-LogAnonSnapshotValues -Json $Json
    $Map.RealSubnets.UnionWith($Seed.Subnets)
    Register-LogAnonymizerSeed -Map $Map -Topology $Seed.Topology -SnapshotJson ([string]$Seed.Pruned) -Locations $Locations -Usernames $Usernames -Hostnames $Hostnames -Literals $Literals -Options $Options
    Register-LogAnonSnapshotValues -Map $Map -Values $Seed.Values -Options $Options
}

# ------------------------------------------------------------------------------------------------
# Leak check
# ------------------------------------------------------------------------------------------------

# Scans anonymized output for anything that should not be there: a real value the map knows (every
# value that was promised to be replaced in free text), an IPv4/IPv6/MAC-shaped string that is neither
# a pseudonym nor in the kept set, a known secret value, or a secret pattern. -Texts: name -> text.
# Returns @{ Total; ByCategory (hashtable); Findings (list of @{ File; Line; Category; Hint }) }.
# A finding's Hint is masked (first and last character) so the report itself leaks little.
function Test-AnonymizedOutput {
    param([Parameter(Mandatory = $true)]$Map, [Parameter(Mandatory = $true)][hashtable]$Texts, [string[]]$SecretValues, [int]$MaxFindings = 200)
    $Findings = [System.Collections.Generic.List[object]]::new()
    $ByCat = @{}
    $Long = @($Map.Literals.Keys | Where-Object { $_.Length -ge 6 })
    $Short = @($Map.Literals.Keys | Where-Object { $_.Length -lt 6 })
    $LongRx = $null; $ShortRx = $null
    if ($Long.Count -gt 0) { $LongRx = [regex]::new('(?<![A-Za-z0-9])(?:' + (ConvertTo-LogAnonTriePattern -Words $Long) + ')(?![A-Za-z0-9])', 'IgnoreCase, CultureInvariant') }
    if ($Short.Count -gt 0) { $ShortRx = [regex]::new('(?<![A-Za-z0-9-])(?:' + (ConvertTo-LogAnonTriePattern -Words $Short) + ')(?![A-Za-z0-9-])', 'IgnoreCase, CultureInvariant') }
    $SecretRx = @(
        @([regex]::new('\$(?:1|5|6|8|9|2[aby])\$[^\s"<]', 'CultureInvariant'), 'secret-hash'),
        @([regex]::new('-----BEGIN [A-Z0-9 ]*PRIVATE KEY', 'CultureInvariant'), 'secret-key'),
        @([regex]::new('"(?:password|passwd|secret|community|passphrase|ciphertext|JunosPassword)"\s*:\s*"(?!<REDACTED|")', 'IgnoreCase, CultureInvariant'), 'secret-json'),
        @([regex]::new('(?:^|(?<=["''\s]))set\s[^\r\n]*?\b(?:secret|chap-secret|shared-secret|encrypted-password|plain-text-password-value|authentication-password|privacy-password|authentication-key|privacy-key|hmac-key|community|pre-shared-key|simple-password|key-string|hello-authentication-key|passphrase|md5\s+\d+\s+key)\s+(?>(?:(?:ascii-text|hexadecimal)\s+)?)(?!\\?"<REDACTED|<REDACTED|\d+\s+type\s)\S', 'IgnoreCase, Multiline, CultureInvariant'), 'secret-config'),
        @([regex]::new('^[ \t]*community[ \t]+(?!\\?"?<REDACTED)[^\s{;]+[ \t]*\{', 'IgnoreCase, Multiline, CultureInvariant'), 'secret-config'),
        @([regex]::new('\bauthentication-key\s+\S+\s+type\s+\S+\s+value\s+(?!\\?"<REDACTED|<REDACTED)\S', 'IgnoreCase, CultureInvariant'), 'secret-config'),
        @([regex]::new('\bAuthorization[ \t]*[:=][ \t]*(?:Basic|Bearer)[ \t]+(?!<REDACTED)\S', 'IgnoreCase, CultureInvariant'), 'secret-header')
    )
    $SecretList = @($SecretValues | Where-Object { $_ -and ([string]$_).Length -ge 4 } | ForEach-Object { [string]$_ })

    $Add = {
        param($File, $Text, $Index, $Category, $Value)
        if ($ByCat.ContainsKey($Category)) { $ByCat[$Category]++ } else { $ByCat[$Category] = 1 }
        if ($Findings.Count -ge $MaxFindings) { return }
        $Line = [regex]::Matches($Text.Substring(0, $Index), "`n").Count + 1
        $Hint = '*'
        if ($Value.Length -ge 3) { $Hint = $Value.Substring(0, 1) + ('*' * [math]::Min(8, $Value.Length - 2)) + $Value.Substring($Value.Length - 1) }
        $Findings.Add([ordered]@{ File = $File; Line = $Line; Category = $Category; Hint = $Hint })
    }

    foreach ($Name in @($Texts.Keys)) {
        $Text = [string]$Texts[$Name]
        if (-not $Text) { continue }
        foreach ($Rx in @($LongRx, $ShortRx)) {
            if (-not $Rx) { continue }
            foreach ($M in $Rx.Matches($Text)) { if (-not $Map.Issued.Contains($M.Value)) { & $Add $Name $Text $M.Index 'known-value' $M.Value } }
        }
        foreach ($M in $script:LogAnonIPv4Rx.Matches($Text)) {
            if (-not $Map.Issued.Contains($M.Value) -and -not (Test-LogAnonSafeIPv4 $M.Value)) { & $Add $Name $Text $M.Index 'ipv4' $M.Value }
        }
        # Addresses with a port or inside an OID, and with dashes/underscores for dots.
        foreach ($M in $script:LogAnonDottedRunRx.Matches($Text)) {
            $Found = Convert-LogAnonDottedRun -Map $Map -Run $M.Value -Check
            foreach ($Ip in $Found) { & $Add $Name $Text $M.Index 'ipv4' $Ip }
        }
        foreach ($M in $script:LogAnonDashedIpRx.Matches($Text)) {
            $Ip = '{0}.{1}.{2}.{3}' -f $M.Groups['a'].Value, $M.Groups['b'].Value, $M.Groups['c'].Value, $M.Groups['d'].Value
            if ($Map.Issued.Contains($Ip) -or (Test-LogAnonSafeIPv4 $Ip)) { continue }
            if ($Map.Forward.ContainsKey('ip4:' + $Ip) -or $Map.RealSubnets.Contains(($Ip.Substring(0, $Ip.LastIndexOf('.'))))) { & $Add $Name $Text $M.Index 'ipv4' $M.Value }
        }
        # A known real MAC in any other notation (bare, 0x, space-separated, a JSON string).
        foreach ($M in $script:LogAnonMacAnyRx.Matches($Text)) {
            if ($Map.Issued.Contains($M.Value) -or $script:LogAnonMacExactRx.IsMatch($M.Value)) { continue }
            $Hex = ($M.Value -replace '^0[xX]', '' -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
            if ($Map.Forward.ContainsKey('mac:' + $Hex)) { & $Add $Name $Text $M.Index 'mac' $M.Value }
        }
        foreach ($Rx in @($script:LogAnonMacColonRx, $script:LogAnonMacDotRx)) {
            foreach ($M in $Rx.Matches($Text)) {
                if ($Map.Issued.Contains($M.Value)) { continue }
                $Hex = ($M.Value -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
                if ($Hex -eq '000000000000' -or $Hex -eq 'ffffffffffff' -or $Hex.StartsWith('0180c2') -or $Hex.StartsWith('01005e') -or $Hex.StartsWith('3333')) { continue }
                & $Add $Name $Text $M.Index 'mac' $M.Value
            }
        }
        foreach ($M in $script:LogAnonIPv6Rx.Matches($Text)) {
            if ($Map.Issued.Contains($M.Value)) { continue }
            $Probe = New-LogPseudonymMap
            if ((Get-LogAnonIPv6Token -Map $Probe -Text $M.Value) -cne $M.Value) { & $Add $Name $Text $M.Index 'ipv6' $M.Value }
        }
        foreach ($R in $SecretRx) {
            foreach ($M in $R[0].Matches($Text)) { & $Add $Name $Text $M.Index $R[1] $M.Value }
        }
        foreach ($Sec in $SecretList) {
            $I = $Text.IndexOf($Sec)
            while ($I -ge 0) { & $Add $Name $Text $I 'secret-value' $Sec; $I = $Text.IndexOf($Sec, $I + 1) }
        }
    }
    $Total = 0
    foreach ($K in $ByCat.Keys) { $Total += $ByCat[$K] }
    return @{ Total = $Total; ByCategory = $ByCat; Findings = $Findings }
}

# ------------------------------------------------------------------------------------------------
# The map file
# ------------------------------------------------------------------------------------------------

# Writes pseudonym -> real as JSON. Returns the path written.
function Save-LogPseudonymMap {
    param([Parameter(Mandatory = $true)]$Map, [Parameter(Mandatory = $true)][string]$Path, [hashtable]$Info = @{})
    $Doc = [ordered]@{
        format  = $Map.Format
        version = 1
        warning = 'DO NOT UPLOAD OR SHARE THIS FILE. It maps every pseudonym in the anonymized export back to the real hostname, IP, MAC, serial, user name and description.'
        created = (Get-Date).ToUniversalTime().ToString('o')
        info    = $Info
        entries = @($Map.Entries)
    }
    $Json = ConvertTo-AgentJson $Doc
    $Dir = Split-Path -Parent $Path
    if ($Dir -and -not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
    Set-FileContentAtomic -DestinationPath $Path -Content $Json -Encoding utf8
    return $Path
}

# Reads a map file written by Save-LogPseudonymMap. Returns @{ Entries; Info }.
function Read-LogPseudonymMapFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $Path), [System.Text.Encoding]::UTF8)
    $Doc = ConvertFrom-AgentJsonText -Text $Text
    if ($Doc.format -cne 'PSNetworkMapper-AnonymizationMap') { throw "$([System.IO.Path]::GetFileName($Path)) is not an anonymization map (format '$($Doc.format)')." }
    return @{ Entries = @(ConvertTo-AgentList $Doc.entries); Info = $Doc.info }
}

# The fake /24 index Get-LogAnonFakeSubnet handed out for a fake prefix ('198.18.4' -> 4).
function Get-LogAnonFakeSubnetIndex {
    param([string]$Prefix)
    $O = $Prefix.Split('.')
    if ($O.Count -ne 3) { return -1 }
    $A = [int]$O[0]; $B = [int]$O[1]; $C = [int]$O[2]
    if ($A -eq 198 -and ($B -eq 18 -or $B -eq 19)) { return (($B - 18) * 256 + $C) }
    if ($A -ge 240 -and $A -le 255) { return (512 + ($A - 240) * 65536 + $B * 256 + $C) }
    return -1
}

# Loads the entries of an earlier map into -Map, so a new run gives every known value the token it
# had and numbers new ones after the highest seen (separate runs stay consistent with each other).
function Import-LogPseudonymMap {
    param([Parameter(Mandatory = $true)]$Map, $Entries)
    $NumberRx = @{}
    foreach ($K in $script:LogAnonTokenFormats.Keys) {
        $P = [regex]::Escape($script:LogAnonTokenFormats[$K]) -replace '\\\{0(?::D[0-9])?}', '([0-9]+)'
        $NumberRx[$K] = [regex]::new('^' + $P + '$', 'IgnoreCase, CultureInvariant')
    }
    foreach ($E in @(ConvertTo-AgentList $Entries)) {
        $Cat = [string]$E.category
        $Real = [string]$E.real
        $Pseudo = [string]$E.pseudonym
        if (-not $Cat -or -not $Real -or -not $Pseudo) { continue }
        switch ($Cat) {
            'ip' {
                if ($Map.Forward.ContainsKey('ip4:' + $Real)) { continue }
                Add-LogAnonEntry -Map $Map -Category 'ip' -Real $Real -Pseudonym $Pseudo -Key ('ip4:' + $Real)
                $RealPrefix = $Real.Substring(0, $Real.LastIndexOf('.'))
                $FakePrefix = $Pseudo.Substring(0, $Pseudo.LastIndexOf('.'))
                [void]$Map.RealSubnets.Add($RealPrefix)
                $Map.Subnets[$RealPrefix] = $FakePrefix
                $Idx = Get-LogAnonFakeSubnetIndex $FakePrefix
                if ($Idx -ge $Map.SubnetCount) { $Map.SubnetCount = $Idx + 1 }
            }
            'ip6' {
                if ($Map.Forward.ContainsKey('ip6:' + $Real)) { continue }
                Add-LogAnonEntry -Map $Map -Category 'ip6' -Real $Real -Pseudonym $Pseudo -Key ('ip6:' + $Real)
                $M = [regex]::Match($Pseudo, '^(?:fe80::|2001:db8:(?<p>[0-9a-f]+)::)(?<h>[0-9a-f]+)$')
                if (-not $M.Success) { continue }
                $H = [Convert]::ToInt32($M.Groups['h'].Value, 16)
                if ($H -gt $Map.V6HostCount) { $Map.V6HostCount = $H }
                $Addr = $null
                if ($M.Groups['p'].Success -and [System.Net.IPAddress]::TryParse($Real, [ref]$Addr)) {
                    $Bytes = $Addr.GetAddressBytes()
                    $Map.V6Prefixes[(($Bytes[0..7] | ForEach-Object { '{0:x2}' -f $_ }) -join '')] = [Convert]::ToInt32($M.Groups['p'].Value, 16)
                }
            }
            'mac' {
                $RealHex = ($Real -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
                $FakeHex = ($Pseudo -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
                if ($RealHex.Length -ne 12 -or $FakeHex.Length -ne 12 -or $Map.Forward.ContainsKey('mac:' + $RealHex)) { continue }
                $Map.Forward['mac:' + $RealHex] = $FakeHex
                $Map.Entries.Add([ordered]@{ category = 'mac'; pseudonym = $Pseudo; real = $Real })
                [void]$Map.Issued.Add($Pseudo)
                [void]$Map.Issued.Add($FakeHex)
                $N = [Convert]::ToInt32($FakeHex.Substring(6), 16)
                if ($N -gt $Map.MacCount) { $Map.MacCount = $N }
            }
            default {
                if ($Map.Forward.ContainsKey('txt:' + $Real)) { continue }
                Add-LogAnonEntry -Map $Map -Category $Cat -Real $Real -Pseudonym $Pseudo -Key ('txt:' + $Real)
                $LitCat = $Cat
                if ($Cat -eq 'fqdn') { $LitCat = 'host' }
                Add-LogAnonLiteral -Map $Map -Category $LitCat -Value $Real -Token $Pseudo
                if ($NumberRx.ContainsKey($Cat)) {
                    $M = $NumberRx[$Cat].Match($Pseudo)
                    if ($M.Success) {
                        $N = [int]$M.Groups[1].Value
                        if (-not $Map.Counters.ContainsKey($Cat) -or $Map.Counters[$Cat] -lt $N) { $Map.Counters[$Cat] = $N }
                    }
                }
                if ($Cat -eq 'domain') {
                    $Lower = $Real.ToLowerInvariant()
                    if (-not $Map.DomainList.Contains($Lower)) {
                        $Map.DomainList.Add($Lower)
                        $Sorted = @($Map.DomainList | Sort-Object -Property Length -Descending)
                        $Map.DomainList.Clear()
                        foreach ($S in $Sorted) { $Map.DomainList.Add($S) }
                        $Map.DomainVersion++
                    }
                }
            }
        }
    }
}

# An independent copy of -Map: what is registered or handed out in the copy never reaches -Map. The
# web viewer seeds one map from the newest snapshot and gives each log it anonymizes its own copy, so
# each log keeps one consistent mapping without seeding again. The built regexes are shared (they are
# never changed, only replaced); the entries are shared too (never changed once added).
function Copy-LogPseudonymMap {
    param([Parameter(Mandatory = $true)]$Map)
    $C = [ordered]@{}
    foreach ($P in $Map.PSObject.Properties) {
        $V = $P.Value
        if ($V -is [System.Collections.Generic.Dictionary[string, string]]) { $V = [System.Collections.Generic.Dictionary[string, string]]::new($V, $V.Comparer) }
        elseif ($V -is [System.Collections.Generic.Dictionary[string, int]]) { $V = [System.Collections.Generic.Dictionary[string, int]]::new($V, $V.Comparer) }
        elseif ($V -is [System.Collections.Generic.HashSet[string]]) { $V = [System.Collections.Generic.HashSet[string]]::new($V, $V.Comparer) }
        elseif ($V -is [System.Collections.Generic.List[object]]) { $V = [System.Collections.Generic.List[object]]::new($V) }
        elseif ($V -is [System.Collections.Generic.List[string]]) { $V = [System.Collections.Generic.List[string]]::new($V) }
        elseif ($V -is [hashtable]) { $V = $V.Clone() }
        elseif ($V -is [array]) { $V = $V.Clone() }
        $C[$P.Name] = $V
    }
    return [PSCustomObject]$C
}

# ------------------------------------------------------------------------------------------------
# The export: collect logs, anonymize, leak-check, zip + README, map file
# ------------------------------------------------------------------------------------------------

$script:LogAnonTextExtensions = @('.log', '.txt', '.json', '.jsonl', '.md', '.csv', '.xml', '.cfg', '.conf')

# "24h", "7d", "90m", or a date/time ("2026-12-01", "2026-12-01 14:00").
function ConvertTo-LogAnonSince {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $T = $Text.Trim()
    if ($T -match '^([0-9]+)\s*([mhd])$') {
        $N = [int]$Matches[1]
        switch ($Matches[2]) { 'm' { return (Get-Date).AddMinutes(-$N) } 'h' { return (Get-Date).AddHours(-$N) } 'd' { return (Get-Date).AddDays(-$N) } }
    }
    $D = [datetime]::MinValue
    if ([datetime]::TryParse($T, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$D)) { return $D }
    if ([datetime]::TryParse($T, [ref]$D)) { return $D }
    throw "-Since '$Text' is not a date (2026-12-01, '2026-12-01 14:00') or an age (90m, 24h, 7d)."
}

# Shared read: the server may be appending to Mapper_Debug.log while it is copied.
function Read-LogAnonFile {
    param([string]$Path)
    $Fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $Sr = [System.IO.StreamReader]::new($Fs, [System.Text.Encoding]::UTF8, $true)
        try { return $Sr.ReadToEnd() } finally { $Sr.Dispose() }
    } finally { $Fs.Dispose() }
}

# Drops the lines of a timestamped log ("[yyyy-MM-dd HH:mm:ss] ...") older than -Since. A log with no
# full-date stamps is returned whole.
function Select-LogAnonLinesSince {
    param([string]$Text, [datetime]$Since)
    $Stamps = [regex]::Matches($Text, '(?m)^\[([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})\]')
    if ($Stamps.Count -eq 0) { return $Text }
    foreach ($M in $Stamps) {
        $D = [datetime]::MinValue
        if ([datetime]::TryParseExact($M.Groups[1].Value, 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$D) -and $D -ge $Since) {
            return $Text.Substring($M.Index)
        }
    }
    return ''
}

# An anonymization map or output: an export's map_*.json, Anonymize-Log.ps1's *.anon-map.json, anything
# in an AnonymizedLogs\ folder.
function Test-LogAnonMapFile {
    param([string]$Path)
    $Name = [System.IO.Path]::GetFileName($Path)
    if ($Name -match '^map_.*\.json$' -or $Name -match '\.anon-map\.json$') { return $true }
    return ($Path -match '[\\/]AnonymizedLogs[\\/]')
}

# Returns a list of @{ Path; Entry; Note } - Entry is the (not yet anonymized) path inside the export.
function Get-LogAnonInputFiles {
    param(
        [string[]]$Path, [int]$Last, $Since, [Parameter(Mandatory = $true)][string]$ProjectRoot,
        [string]$DebugLogPath, [string]$SnapshotDir, [string]$ChangeLogDir, [string]$DumpDir,
        [System.Collections.Generic.List[string]]$Notes
    )
    $Out = [System.Collections.Generic.List[object]]::new()
    $Sources = [System.Collections.Generic.List[object]]::new()
    $Root = (Resolve-AgentUserPath $ProjectRoot).TrimEnd('\', '/')
    if ($Path -and $Path.Count -gt 0) {
        foreach ($P in $Path) {
            # A relative path means the project folder (RawDumps, Mapper_Debug.log) when it exists
            # there, whatever folder the server was started from; else the current folder.
            $Full = Resolve-AgentUserPath $P
            if (-not [System.IO.Path]::IsPathRooted($P) -and (Test-Path -LiteralPath (Join-Path $Root $P))) { $Full = Join-Path $Root $P }
            if (-not (Test-Path -LiteralPath $Full) -and -not [System.IO.Path]::IsPathRooted($P)) {
                # A log name as the viewer's Logs panel lists it (ScanNetwork_Debug.log,
                # RawDumps/Raw_10.1.2.3.txt), looked up in the places the mapper writes logs.
                $Catalog = Get-MapperLogCatalog -ProjectRoot $Root -DebugLogPath $DebugLogPath -SnapshotDir $SnapshotDir -ChangeLogDir $ChangeLogDir -DumpDir $DumpDir
                $Hit = Find-MapperLogCatalogEntry -Catalog $Catalog -Name $P
                if ($Hit.Entry) { $Full = $Hit.Entry.FullPath }
                elseif ($Hit.Ambiguous) { $Notes.Add("'$P' matches more than one log ($(@($Hit.Ambiguous) -join ', ')); type the folder too, e.g. $(@($Hit.Ambiguous)[0])"); continue }
            }
            if (-not (Test-Path -LiteralPath $Full)) { $Notes.Add("Not found: $P"); continue }
            $Item = Get-Item -LiteralPath $Full
            if ($Item.PSIsContainer) { $Sources.Add(@{ Dir = $Item.FullName; Prefix = $Item.Name; Newest = $Last }) }
            else { $Sources.Add(@{ File = $Item.FullName; Entry = $Item.Name }) }
        }
    } else {
        if (-not $SnapshotDir) { $SnapshotDir = Join-Path $Root 'Network_Maps' }
        if (-not $DebugLogPath) { $DebugLogPath = Join-Path $Root 'Mapper_Debug.log' }
        if (-not $ChangeLogDir) { $ChangeLogDir = Join-Path $Root 'ChangeLog' }
        if (-not $DumpDir) { $DumpDir = Join-Path $Root 'AgentDumps' }
        $Sources.Add(@{ File = $DebugLogPath; Entry = 'Mapper_Debug.log'; Optional = $true })
        $Sources.Add(@{ File = (Join-Path $SnapshotDir 'ScanNetwork_Debug.log'); Entry = 'Network_Maps/ScanNetwork_Debug.log'; Optional = $true })
        $Sources.Add(@{ File = (Join-Path $SnapshotDir 'QuickCheck_Debug.log'); Entry = 'Network_Maps/QuickCheck_Debug.log'; Optional = $true })
        $Sources.Add(@{ Dir = (Join-Path $Root 'RawDumps'); Prefix = 'RawDumps'; Newest = $Last; Optional = $true })
        $Sources.Add(@{ Dir = (Join-Path $SnapshotDir 'RawDumps'); Prefix = 'Network_Maps/RawDumps'; Newest = $Last; Optional = $true })
        $Sources.Add(@{ Dir = $ChangeLogDir; Prefix = 'ChangeLog'; Newest = $Last; Optional = $true })
        # Only the newest dump: older ones are usually superseded, and each can be megabytes.
        $Sources.Add(@{ Dir = $DumpDir; Prefix = 'AgentDumps'; Newest = 1; Optional = $true })
    }
    foreach ($S in $Sources) {
        $Files = @()
        if ($S.File) {
            if (-not (Test-Path -LiteralPath $S.File -PathType Leaf)) { if (-not $S.Optional) { $Notes.Add("Not found: $($S.File)") }; continue }
            $Files = @(@{ Item = (Get-Item -LiteralPath $S.File); Entry = $S.Entry })
        } else {
            if (-not (Test-Path -LiteralPath $S.Dir -PathType Container)) { continue }
            $All = @(Get-ChildItem -LiteralPath $S.Dir -File -Recurse | Sort-Object -Property LastWriteTime -Descending)
            if ($S.Newest -gt 0) { $All = @($All | Select-Object -First $S.Newest) }
            $Base = (Get-Item -LiteralPath $S.Dir).FullName.TrimEnd('\', '/')
            $Files = foreach ($F in $All) { @{ Item = $F; Entry = ($S.Prefix + '/' + $F.FullName.Substring($Base.Length + 1).Replace('\', '/')) } }
        }
        foreach ($F in @($Files)) {
            $I = $F.Item
            $Ext = $I.Extension.ToLowerInvariant()
            # A pseudonym map turns every token back into the real value: never an input, whatever path was asked for.
            if (Test-LogAnonMapFile $I.FullName) { $Notes.Add("Skipped (an anonymization output): $($F.Entry)"); continue }
            if ($script:LogAnonTextExtensions -notcontains $Ext) { $Notes.Add("Skipped (not a text log): $($F.Entry)"); continue }
            if ($I.Length -gt 200MB) { $Notes.Add("Skipped (over 200 MB): $($F.Entry)"); continue }
            if ($null -ne $Since -and $I.LastWriteTime -lt $Since) { continue }
            $Out.Add(@{ Path = $I.FullName; Entry = $F.Entry })
        }
    }
    return , $Out
}

# The log files the mapper writes, for the web viewer's Logs panel (lib\WebServer.ps1 /api/logs) and
# for naming one log to the console's `anonymize` (anonymize ScanNetwork_Debug.log). Only these fixed
# places are looked in: Mapper_Debug.log, Audit.log, Network_Maps\ScanNetwork_Debug.log,
# Network_Maps\QuickCheck_Debug.log (lib\QuickCheck.ps1), RawDumps\ and
# Network_Maps\RawDumps\ (Raw_<ip>.txt with -Log), ChangeLog\ (the change audit log), TerminalLog\
# (the terminal's session audit, terminal-audit.jsonl), AgentDumps\
# (diag dumps), and the reports in Network_Maps: ChangeReport_<time>.md (lib\ChangeReport.ps1) and
# FieldCheck_<switch>_<time>.md (lib\FieldCheck.ps1; not its _anonymized copy). Anonymization outputs,
# links and non-text files are left out. Returns a list of
# @{ Name; FullPath; Size; Modified; Kind }, newest first within each place. Name is the
# project-relative name with '/' separators - the only handle the web API accepts for a file.
function Get-MapperLogCatalog {
    param(
        [Parameter(Mandatory = $true)][string]$ProjectRoot,
        [string]$DebugLogPath, [string]$SnapshotDir, [string]$ChangeLogDir, [string]$DumpDir,
        [int]$MaxPerFolder = 500
    )
    $Out = [System.Collections.Generic.List[object]]::new()
    $Root = (Resolve-AgentUserPath $ProjectRoot).TrimEnd('\', '/')
    if (-not $SnapshotDir) { $SnapshotDir = Join-Path $Root 'Network_Maps' }
    if (-not $DebugLogPath) { $DebugLogPath = Join-Path $Root 'Mapper_Debug.log' }
    if (-not $ChangeLogDir) { $ChangeLogDir = Join-Path $Root 'ChangeLog' }
    if (-not $DumpDir) { $DumpDir = Join-Path $Root 'AgentDumps' }
    $Sources = @(
        @{ File = (Resolve-AgentUserPath $DebugLogPath); Name = 'Mapper_Debug.log'; Kind = 'mapper-debug' }
        # Who signed in to the web viewer and what they changed (lib\WebAuth.ps1). Never holds a secret.
        @{ File = (Join-Path $Root 'Audit.log'); Name = 'Audit.log'; Kind = 'audit' }
        @{ File = (Join-Path (Resolve-AgentUserPath $SnapshotDir) 'ScanNetwork_Debug.log'); Name = 'Network_Maps/ScanNetwork_Debug.log'; Kind = 'scan-debug' }
        @{ File = (Join-Path (Resolve-AgentUserPath $SnapshotDir) 'QuickCheck_Debug.log'); Name = 'Network_Maps/QuickCheck_Debug.log'; Kind = 'quick-debug' }
        @{ Dir = (Join-Path $Root 'RawDumps'); Prefix = 'RawDumps'; Kind = 'raw-dump' }
        @{ Dir = (Join-Path (Resolve-AgentUserPath $SnapshotDir) 'RawDumps'); Prefix = 'Network_Maps/RawDumps'; Kind = 'raw-dump' }
        @{ Dir = (Resolve-AgentUserPath $ChangeLogDir); Prefix = 'ChangeLog'; Kind = 'change-log' }
        # The in-browser terminal's audit (lib\WebTerminal.ps1): one JSON line per session event, each
        # naming the signed-in account (webUser). Never what was typed or shown, never a password.
        @{ Dir = (Join-Path (Split-Path -Parent (Resolve-AgentUserPath $SnapshotDir)) 'TerminalLog'); Prefix = 'TerminalLog'; Kind = 'terminal-audit' }
        @{ Dir = (Resolve-AgentUserPath $DumpDir); Prefix = 'AgentDumps'; Kind = 'diag-dump' }
        @{ Dir = (Resolve-AgentUserPath $SnapshotDir); Prefix = 'Network_Maps'; Kind = 'change-report'; Filter = 'ChangeReport_*.md'; Flat = $true }
        @{ Dir = (Resolve-AgentUserPath $SnapshotDir); Prefix = 'Network_Maps'; Kind = 'field-check'; Filter = 'FieldCheck_*.md'; Flat = $true }
    )
    $SeenPath = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $SeenName = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($S in $Sources) {
        $Found = @()
        if ($S.File) {
            if (-not (Test-Path -LiteralPath $S.File -PathType Leaf)) { continue }
            $Found = @(@{ Item = (Get-Item -LiteralPath $S.File); Name = $S.Name })
        } else {
            if (-not (Test-Path -LiteralPath $S.Dir -PathType Container)) { continue }
            $DirItem = Get-Item -LiteralPath $S.Dir
            if ($DirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
            $Base = $DirItem.FullName.TrimEnd('\', '/')
            if ($S.Flat) { $All = @(Get-ChildItem -LiteralPath $Base -File -Filter $S.Filter -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '_anonymized\.md$' }) }
            else { $All = @(Get-ChildItem -LiteralPath $Base -File -Recurse -ErrorAction SilentlyContinue) }
            $All = @($All | Sort-Object -Property LastWriteTime -Descending | Select-Object -First $MaxPerFolder)
            $Found = foreach ($F in $All) {
                if (-not $F.FullName.StartsWith($Base + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
                @{ Item = $F; Name = ($S.Prefix + '/' + $F.FullName.Substring($Base.Length + 1).Replace('\', '/')) }
            }
        }
        foreach ($F in @($Found)) {
            $I = $F.Item
            if ($I.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
            if ((Test-LogAnonMapFile $I.FullName) -or $I.Name -match '\.anon\.[^.]+$') { continue }
            if ($script:LogAnonTextExtensions -notcontains $I.Extension.ToLowerInvariant()) { continue }
            if (-not $SeenPath.Add($I.FullName) -or -not $SeenName.Add($F.Name)) { continue }
            $Out.Add(@{ Name = $F.Name; FullPath = $I.FullName; Size = [long]$I.Length; Modified = $I.LastWriteTime; Kind = $S.Kind })
        }
    }
    return , $Out
}

# One catalog entry by name: the exact catalog name (any case, '\' or '/'), else a file name that only
# one entry has (ScanNetwork_Debug.log, Raw_10.1.2.3.txt). Returns @{ Entry; Ambiguous }.
function Find-MapperLogCatalogEntry {
    param($Catalog, [string]$Name)
    $Res = @{ Entry = $null; Ambiguous = $null }
    if ([string]::IsNullOrWhiteSpace($Name)) { return $Res }
    $Want = $Name.Trim().Replace('\', '/').TrimStart('.', '/')
    foreach ($E in @($Catalog)) { if ([string]::Equals($E.Name, $Want, [System.StringComparison]::OrdinalIgnoreCase)) { $Res.Entry = $E; return $Res } }
    $ByLeaf = @(@($Catalog) | Where-Object { [string]::Equals([System.IO.Path]::GetFileName($_.FullPath), $Want, [System.StringComparison]::OrdinalIgnoreCase) })
    if ($ByLeaf.Count -eq 1) { $Res.Entry = $ByLeaf[0] }
    elseif ($ByLeaf.Count -gt 1) { $Res.Ambiguous = @($ByLeaf | ForEach-Object { $_.Name }) }
    return $Res
}

# Reads the newest snapshot as @{ Name; Json } (Read-LogAnonSnapshotFileSeed).
function Read-LogAnonSnapshotSeed {
    param([Parameter(Mandatory = $true)][string]$SnapshotDir)
    $Files = @(Get-AgentSnapshotFiles -SnapshotDir $SnapshotDir)
    if ($Files.Count -eq 0) { return $null }
    return (Read-LogAnonSnapshotFileSeed -Path $Files[0].FullName)
}

# One snapshot file (NetworkMap_*.json) as @{ Name; Json }: its text, for Register-LogAnonymizerSnapshotSeed
# (which parses only what it needs - a whole 40 MB snapshot takes a while to parse).
function Read-LogAnonSnapshotFileSeed {
    param([Parameter(Mandatory = $true)][string]$Path)
    $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $Path), [System.Text.Encoding]::UTF8)
    return @{ Name = [System.IO.Path]::GetFileName($Path); Json = $Text }
}

# Configuration.json: locations, the Junos login name and password (the latter only to be removed
# from the logs and checked for afterwards).
function Read-LogAnonConfigSeed {
    param([Parameter(Mandatory = $true)][string]$Path)
    $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $Path), [System.Text.Encoding]::UTF8)
    $Parsed = ConvertFrom-AgentJsonText -Text $Text
    return @{ Locations = @(ConvertTo-AgentLocationList $Parsed.devices); Username = [string]$Parsed.credentials.username; Password = [string]$Parsed.credentials.password }
}

function Get-LogAnonReadme {
    param($Map, [hashtable]$Info, $Entries, $Leaks, [hashtable]$Counts)
    $Lines = [System.Collections.Generic.List[string]]::new()
    $Lines.Add('PS_NetworkMapper - anonymized log export')
    $Lines.Add('========================================')
    $Lines.Add("Created (UTC): $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture))")
    $Lines.Add("Files: $(@($Entries).Count)   Seeded from snapshot: $($Info.Seeded)   MAC vendor (OUI) kept: $($Info.KeepOui)   VLAN names anonymized: $($Info.AnonymizeVlanNames)")
    $Lines.Add('')
    $Lines.Add('Pseudonyms are consistent: the same real value is the same token in every file of this export,')
    $Lines.Add('so "sw-0003" in one file is the same switch as "sw-0003" in another.')
    $Lines.Add('')
    $Lines.Add('What was replaced:')
    $Lines.Add('  IPv4 addresses   -> 198.18.x.y (RFC 2544 range). Each real /24 has its own fake /24 and the last')
    $Lines.Add('                      octet is kept, so same-subnet and ".1 gateway" relationships survive.')
    $Lines.Add('                      Kept as-is: 0.0.0.0, 127.x, 169.254.x, multicast, 255.255.255.255, netmasks.')
    $Lines.Add('  IPv6 addresses   -> 2001:db8:<n>::<m> (one fake /64 per real /64); link-local -> fe80::<m>.')
    $Lines.Add('  MAC addresses    -> same notation; vendor prefix (OUI) kept unless -DropOui, rest is a counter.')
    $Lines.Add('  Host names       -> sw-NNNN (switches in the crawl snapshot), host-NNNN (anything else),')
    $Lines.Add('                      domain suffixes -> domN.example; e-mail addresses -> USER-NNNN@domN.example.')
    $Lines.Add('  User names       -> USER-NNNN (dot1x users, LastConfiguredBy, commit "by", login user, ssh')
    $Lines.Add('                      user@host and -l, Windows profile paths C:\Users\USER-NNNN). root/admin are kept.')
    $Lines.Add('  Serial numbers   -> SERIAL-NNNN.')
    $Lines.Add('  Descriptions     -> DESC-NNNN (port/interface/LLDP descriptions). Hardware/model descriptions are kept.')
    $Lines.Add('  Locations        -> LOC-NNNN (SNMP location/contact, building, room, notes); lat/lng -> 0.')
    $Lines.Add('  Secrets          -> <REDACTED>: $9$/$1$/$5$/$6$/$8$ hashes, secret/community/key/password values,')
    $Lines.Add('                      cipher/salt/IV/HMAC JSON fields, Authorization headers, askpass/credential temp files.')
    $Lines.Add('Kept on purpose: interface names (ge-0/0/1, ae0, irb.100), VLAN IDs, Junos versions, models, timestamps,')
    $Lines.Add('error messages and stack traces' + $(if ($Info.AnonymizeVlanNames) { '.' } else { ', VLAN names.' }))
    $Lines.Add('')
    $CountText = (@($Counts.Keys | Sort-Object | ForEach-Object { "$_=$($Counts[$_])" }) -join ', ')
    if (-not $CountText) { $CountText = '(nothing)' }
    $Lines.Add("Replacements made in this export: $CountText")
    $LeakText = 'no findings'
    if ($Leaks.Total -gt 0) { $LeakText = "$($Leaks.Total) finding(s) - EXPORTED ANYWAY WITH -Force: " + (@($Leaks.ByCategory.Keys | Sort-Object | ForEach-Object { "$_=$($Leaks.ByCategory[$_])" }) -join ', ') }
    $Lines.Add("Leak check (known real values, unmapped IP/MAC-shaped strings, secret patterns): $LeakText")
    $Lines.Add('')
    $Lines.Add('The pseudonym-to-real mapping is NOT in this archive; it stays with the person who made the export.')
    $Lines.Add('Anonymized does not mean public: the topology shape, device counts, models, versions, timings and')
    $Lines.Add('error text remain. Share it where you would share internal technical data, not more widely.')
    $Lines.Add('')
    $Lines.Add('Files:')
    foreach ($E in $Entries) { $Lines.Add("  $($E.Name)  ($([math]::Max(1, [math]::Round($E.Bytes / 1KB))) KB)") }
    return ($Lines -join "`r`n") + "`r`n"
}

function Write-LogAnonZip {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$Entries)
    Add-Type -AssemblyName System.IO.Compression
    $Tmp = $Path + '.tmp'
    $Fs = [System.IO.File]::Open($Tmp, [System.IO.FileMode]::Create)
    try {
        $Za = [System.IO.Compression.ZipArchive]::new($Fs, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($E in $Entries) {
                $Z = $Za.CreateEntry($E.Name, [System.IO.Compression.CompressionLevel]::Optimal)
                $W = [System.IO.StreamWriter]::new($Z.Open(), [System.Text.UTF8Encoding]::new($false))
                try { $W.Write($E.Text) } finally { $W.Dispose() }
            }
        } finally { $Za.Dispose() }
    } finally { $Fs.Dispose() }
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    Move-Item -LiteralPath $Tmp -Destination $Path
}

# The map an export (or the web viewer's anonymized view of a log) starts from: the newest snapshot's
# switches, addresses and names (Register-LogAnonymizerSnapshotSeed), the saved locations, the Junos
# login and this computer's user and host names. -ConfigFile (Configuration.json) adds its locations,
# login name and password; the password only joins -SecretValues, to be removed and checked for.
# Progress and warnings go to Write-Host / Write-Warning. Returns @{ Map; Secrets (List[string]);
# SnapshotName; Seeded }.
function New-LogAnonymizerSeededMap {
    param(
        [string]$SnapshotDir,
        [string]$ConfigFile,
        $Locations,
        [string[]]$Usernames,
        [string[]]$Hostnames,
        [string[]]$SecretValues,
        [hashtable]$Options = @{},
        [switch]$NoSeed
    )
    $Opt = $Options
    $Secrets = [System.Collections.Generic.List[string]]::new()
    foreach ($S in @($SecretValues)) { if ($S -and -not $Secrets.Contains([string]$S)) { $Secrets.Add([string]$S) } }
    $Out = @{ Map = (New-LogPseudonymMap); Secrets = $Secrets; SnapshotName = $null; Seeded = $false }
    $Map = $Out.Map
    $UserSeeds = [System.Collections.Generic.List[string]]::new()
    foreach ($U in @($Usernames) + @([Environment]::UserName)) { if ($U) { $UserSeeds.Add([string]$U) } }
    $HostSeeds = [System.Collections.Generic.List[string]]::new()
    foreach ($H in @($Hostnames) + @($env:COMPUTERNAME, $env:USERDOMAIN)) { if ($H) { $HostSeeds.Add([string]$H) } }
    $LocationList = @()
    if ($null -ne $Locations) { $LocationList = @(ConvertTo-AgentLocationList $Locations) }
    if (-not $NoSeed) {
        if ($ConfigFile) {
            try {
                $Cfg = Read-LogAnonConfigSeed -Path (Resolve-AgentUserPath $ConfigFile)
                if ($Cfg.Locations.Count -gt 0) { $LocationList = $Cfg.Locations }
                if ($Cfg.Username) { $UserSeeds.Add($Cfg.Username) }
                if ($Cfg.Password -and -not $Secrets.Contains($Cfg.Password)) { $Secrets.Add($Cfg.Password) }
            } catch { Write-Warning "Configuration not used for seeding ($ConfigFile): $_" }
        }
        try {
            Write-Host 'Reading the newest snapshot to seed known names ...' -ForegroundColor Cyan
            $Snap = Read-LogAnonSnapshotSeed -SnapshotDir $SnapshotDir
            if ($Snap) {
                Register-LogAnonymizerSnapshotSeed -Map $Map -Json $Snap.Json -Locations $LocationList -Usernames $UserSeeds -Hostnames $HostSeeds -Options $Opt
                $Out.SnapshotName = $Snap.Name
                $Out.Seeded = $true
                $Snap = $null
            } else {
                Write-Warning "No snapshot in $SnapshotDir - names that no pattern recognizes (a bare switch name in free text) may be missed. The leak check still runs."
                Register-LogAnonymizerSeed -Map $Map -Locations $LocationList -Usernames $UserSeeds -Hostnames $HostSeeds -Options $Opt
            }
        } catch {
            Write-Warning "Snapshot not used for seeding: $_. Names that no pattern recognizes may be missed; the leak check still runs."
            Register-LogAnonymizerSeed -Map $Map -Locations $LocationList -Usernames $UserSeeds -Hostnames $HostSeeds -Options $Opt
        }
    } else {
        Register-LogAnonymizerSeed -Map $Map -Locations $LocationList -Usernames $UserSeeds -Hostnames $HostSeeds -Options $Opt
    }
    return $Out
}

# Anonymizes logs into a zip (or a folder) plus README.txt, writes the map separately and refuses to
# write anything when the leak check finds something (unless -Force). Returns @{ Ok; Error; OutPath;
# MapPath; Files; Counts; Leaks; Seeded; Notes }. Progress goes to Write-Host; passwords are never
# printed. -SecretValues are removed wherever they appear (the session's passwords) and checked for
# afterwards.
function Invoke-LogAnonymizerExport {
    [CmdletBinding()]
    param(
        [string[]]$Path,
        [string]$Since,
        [int]$Last = 0,
        [string]$OutFile,
        [bool]$KeepOui = $true,
        [switch]$AnonymizeVlanNames,
        [switch]$NoSeed,
        [switch]$Force,
        [Parameter(Mandatory = $true)][string]$ProjectRoot,
        [string]$DebugLogPath,
        [string]$SnapshotDir,
        [string]$ChangeLogDir,
        [string]$DumpDir,
        [string]$ConfigFile,
        $Locations,
        [string[]]$Usernames,
        [string[]]$Hostnames,
        [string[]]$SecretValues,
        [string]$MapFile
    )
    $Res = @{ Ok = $false; Error = $null; OutPath = $null; MapPath = $null; Files = @(); Counts = @{}; Leaks = $null; Seeded = $false; Notes = @() }
    $Notes = [System.Collections.Generic.List[string]]::new()

    $ProjectRoot = Resolve-AgentUserPath $ProjectRoot
    if (-not $SnapshotDir) { $SnapshotDir = Join-Path $ProjectRoot 'Network_Maps' }
    $SnapshotDir = Resolve-AgentUserPath $SnapshotDir
    $SinceDate = ConvertTo-LogAnonSince $Since
    $Opt = @{ KeepOui = $KeepOui; AnonymizeVlanNames = [bool]$AnonymizeVlanNames; SecretValues = @() }
    $Secrets = [System.Collections.Generic.List[string]]::new()
    foreach ($S in @($SecretValues)) { if ($S -and -not $Secrets.Contains([string]$S)) { $Secrets.Add([string]$S) } }

    $Inputs = Get-LogAnonInputFiles -Path $Path -Last $Last -Since $SinceDate -ProjectRoot $ProjectRoot -DebugLogPath $DebugLogPath -SnapshotDir $SnapshotDir -ChangeLogDir $ChangeLogDir -DumpDir $DumpDir -Notes $Notes
    foreach ($N in $Notes) { Write-Host "  $N" -ForegroundColor DarkGray }
    if ($Inputs.Count -eq 0) { $Res.Error = 'Nothing to export: no log files found (Mapper_Debug.log, RawDumps, ChangeLog, AgentDumps). Pass -Path to choose files.'; $Res.Notes = @($Notes); return $Res }

    $Seeded = New-LogAnonymizerSeededMap -SnapshotDir $SnapshotDir -ConfigFile $ConfigFile -Locations $Locations -Usernames $Usernames -Hostnames $Hostnames -SecretValues @($Secrets) -Options $Opt -NoSeed:$NoSeed
    $Map = $Seeded.Map
    $Secrets = $Seeded.Secrets
    $SnapName = $Seeded.SnapshotName
    $Res.Seeded = $Seeded.Seeded
    $Opt.SecretValues = @($Secrets)

    # Pass 1 registers what each file reveals (a user named after "user:" in one file is then caught
    # bare in another); pass 2 writes. Without it the result would depend on the file order.
    Write-Host "Anonymizing $($Inputs.Count) file(s) ..." -ForegroundColor Cyan
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    $Progress = {
        param([string]$Phase, [int]$N, [int]$Of, [string]$Entry, [long]$Chars)
        $Mb = [math]::Round($Chars / 1MB, 1)
        Write-Host ("  {0} {1}/{2}  {3}  ({4} MB, {5:N0} s elapsed)" -f $Phase, $N, $Of, $Entry, $Mb, $Clock.Elapsed.TotalSeconds) -ForegroundColor DarkGray
    }
    $Texts = [System.Collections.Generic.List[object]]::new()
    foreach ($In in $Inputs) {
        $Raw = Read-LogAnonFile -Path $In.Path
        if ($null -ne $SinceDate -and $In.Entry -match '\.log$') { $Raw = Select-LogAnonLinesSince -Text $Raw -Since $SinceDate }
        if ([string]::IsNullOrEmpty($Raw)) { continue }
        $Texts.Add(@{ Entry = $In.Entry; Raw = $Raw })
    }
    if ($Texts.Count -eq 0) { $Res.Error = 'Nothing to export: every selected file is empty (or older than -Since).'; $Res.Notes = @($Notes); return $Res }
    $RegOpt = @{}; foreach ($K in $Opt.Keys) { $RegOpt[$K] = $Opt[$K] }; $RegOpt.RegisterOnly = $true; $RegOpt.FastRegister = $true
    $I = 0
    foreach ($X in $Texts) {
        $I++
        & $Progress 'pass 1/2 (collecting names)' $I $Texts.Count $X.Entry $X.Raw.Length
        [void](ConvertTo-AnonymizedText -Text $X.Raw -Map $Map -Options $RegOpt); [void](ConvertTo-AnonymizedText -Text $X.Entry -Map $Map -Options $RegOpt)
    }
    $Map.Counts.Clear()
    $Entries = [System.Collections.Generic.List[object]]::new()
    $Names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $CheckTexts = @{}
    $I = 0
    foreach ($X in $Texts) {
        $I++
        & $Progress 'pass 2/2 (anonymizing)' $I $Texts.Count $X.Entry $X.Raw.Length
        $Safe = ConvertTo-AnonymizedText -Text $X.Raw -Map $Map -Options $Opt
        $Name = (ConvertTo-AnonymizedText -Text $X.Entry -Map $Map -Options $Opt) -replace '[<>:"|?*]', '_'
        $Base = $Name; $N = 2
        while (-not $Names.Add($Name)) { $Name = $Base + "_$N"; $N++ }
        $Entries.Add(@{ Name = $Name; Text = $Safe; Bytes = [System.Text.Encoding]::UTF8.GetByteCount($Safe) })
        $CheckTexts[$Name] = $Safe
        $X.Raw = $null
    }
    $CheckTexts['(file names)'] = (@($Entries | ForEach-Object { $_.Name }) -join "`n")
    $Counts = @{}; foreach ($K in $Map.Counts.Keys) { $Counts[$K] = $Map.Counts[$K] }
    $Res.Counts = $Counts

    Write-Host 'Leak check ...' -ForegroundColor Cyan
    $Leaks = Test-AnonymizedOutput -Map $Map -Texts $CheckTexts -SecretValues @($Secrets)
    $Res.Leaks = $Leaks
    $Res.Files = @($Entries | ForEach-Object { $_.Name })
    $Res.Notes = @($Notes)
    if ($Leaks.Total -gt 0) {
        Write-Host "LEAK CHECK: $($Leaks.Total) possible leak(s) in the anonymized output:" -ForegroundColor Red
        foreach ($F in ($Leaks.Findings | Select-Object -First 25)) { Write-Host ("  {0} line {1}: {2} ({3})" -f $F.File, $F.Line, $F.Category, $F.Hint) -ForegroundColor Red }
        if (-not $Force) {
            $Res.Error = "Leak check found $($Leaks.Total) possible leak(s); nothing was written. Review the lines above (or run again with -Force to export anyway and review the output yourself before sharing)."
            return $Res
        }
        Write-Host 'Exporting anyway (-Force). REVIEW THE OUTPUT BEFORE SHARING IT.' -ForegroundColor Red
    }

    $Stamp = [DateTime]::Now.ToString('yyyyMMdd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
    $OutDir = Join-Path $ProjectRoot 'AnonymizedLogs'
    $AsZip = $true
    if ($OutFile) {
        $OutFile = Resolve-AgentUserPath $OutFile
        if (-not $OutFile.EndsWith('.zip', [System.StringComparison]::OrdinalIgnoreCase)) { $AsZip = $false }
    } else {
        $OutFile = Join-Path $OutDir "anon_$Stamp.zip"
    }
    if (-not $MapFile) {
        $MapDir = $OutDir
        if (-not $AsZip) {
            # Never inside the folder that is about to be shared.
            $Full = [System.IO.Path]::GetFullPath($OutFile).TrimEnd('\', '/')
            $MapFull = [System.IO.Path]::GetFullPath($MapDir).TrimEnd('\', '/')
            if ([string]::Equals($MapFull, $Full, [System.StringComparison]::OrdinalIgnoreCase) -or $MapFull.StartsWith($Full + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) { $MapDir = Split-Path -Parent $Full }
        }
        $MapFile = Join-Path $MapDir "map_$Stamp.json"
    } else {
        $MapFile = Resolve-AgentUserPath $MapFile
        if (-not $AsZip) {
            # An explicit map path inside the folder that is about to be shared is refused.
            $Full = [System.IO.Path]::GetFullPath($OutFile).TrimEnd('\', '/')
            $MapFull = [System.IO.Path]::GetFullPath($MapFile)
            if ($MapFull.StartsWith($Full + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
                $Res.Error = "-MapFile $MapFull is inside the output folder $Full, which is meant to be shared; the map turns every pseudonym back into the real value. Nothing was written. Put the map somewhere else."
                return $Res
            }
        }
    }

    $Info = @{ Seeded = [bool]$Res.Seeded; KeepOui = [bool]$KeepOui; AnonymizeVlanNames = [bool]$AnonymizeVlanNames }
    $Readme = Get-LogAnonReadme -Map $Map -Info $Info -Entries $Entries -Leaks $Leaks -Counts $Counts
    $All = @($Entries) + @(@{ Name = 'README.txt'; Text = $Readme; Bytes = $Readme.Length })
    if ($AsZip) {
        $Dir = Split-Path -Parent $OutFile
        if ($Dir -and -not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
        Write-LogAnonZip -Path $OutFile -Entries $All
    } else {
        foreach ($E in $All) {
            $Target = Join-Path $OutFile ($E.Name -replace '/', [System.IO.Path]::DirectorySeparatorChar)
            $TDir = Split-Path -Parent $Target
            if (-not (Test-Path -LiteralPath $TDir)) { New-Item -ItemType Directory -Path $TDir -Force | Out-Null }
            [System.IO.File]::WriteAllText($Target, $E.Text, [System.Text.UTF8Encoding]::new($false))
        }
    }
    $MapInfo = [ordered]@{ export = [System.IO.Path]::GetFileName($OutFile); snapshot = $SnapName; keepOui = [bool]$KeepOui; anonymizeVlanNames = [bool]$AnonymizeVlanNames }
    $MapFile = Save-LogPseudonymMap -Map $Map -Path $MapFile -Info $MapInfo
    $Res.OutPath = (Resolve-Path -LiteralPath $OutFile).ProviderPath
    $Res.MapPath = (Resolve-Path -LiteralPath $MapFile).ProviderPath
    $Res.Ok = $true

    $CountText = (@($Counts.Keys | Sort-Object | ForEach-Object { "$_=$($Counts[$_])" }) -join ', ')
    if (-not $CountText) { $CountText = '(nothing)' }
    Write-Host "Replaced: $CountText" -ForegroundColor White
    if ($Leaks.Total -eq 0) { Write-Host 'Leak check: no findings.' -ForegroundColor Green }
    Write-Host "Anonymized export ($($Entries.Count) file(s) + README.txt):" -ForegroundColor Green
    Write-Host $Res.OutPath
    $Bar = '!' * 78
    Write-Host $Bar -ForegroundColor Red
    Write-Host '!!! The pseudonym map holds every real host name, IP, MAC and user of the export. DO NOT UPLOAD OR' -ForegroundColor Red
    Write-Host '!!! SHARE IT, keep it out of the folder you share, and delete it when you no longer need to decode the answer:' -ForegroundColor Red
    Write-Host "!!! $($Res.MapPath)" -ForegroundColor Red
    Write-Host $Bar -ForegroundColor Red
    Write-Host 'Anonymized is not public: topology shape, models, versions and error text remain. Skim the export before you share it.' -ForegroundColor DarkGray
    return $Res
}

# The console's `anonymize` command. -Session as for Invoke-AgentConsoleCommand (ProjectRoot,
# DebugLogPath, SnapshotDir, DumpDir, ChangeLogDir, Locations, ConfigFile, JunosUsername,
# JunosPassword).
function Invoke-LogAnonymizerConsoleCommand {
    param([hashtable]$Parameters = @{}, [hashtable]$Session = @{})
    $P = $Parameters
    $Root = [string]$Session.ProjectRoot
    if (-not $Root -and $Session.SnapshotDir) { $Root = Split-Path -Parent (Resolve-AgentUserPath ([string]$Session.SnapshotDir)) }
    if (-not $Root -and $Session.DebugLogPath) { $Root = Split-Path -Parent ([string]$Session.DebugLogPath) }
    if (-not $Root) { $Root = (Get-Location).ProviderPath }
    $A = @{ ProjectRoot = $Root }
    foreach ($K in @('Path', 'Since', 'Last', 'OutFile', 'MapFile', 'SnapshotDir')) { if ($P.ContainsKey($K)) { $A[$K] = $P[$K] } }
    if (-not $A.ContainsKey('SnapshotDir') -and $Session.SnapshotDir) { $A.SnapshotDir = [string]$Session.SnapshotDir }
    $Keep = $true
    if ($P.ContainsKey('KeepOui')) { $Keep = [bool]$P.KeepOui }
    if ($P.ContainsKey('DropOui') -and $P.DropOui) { $Keep = $false }
    $A.KeepOui = $Keep
    foreach ($K in @('AnonymizeVlanNames', 'NoSeed', 'Force')) { if ($P.ContainsKey($K) -and $P[$K]) { $A[$K] = $true } }
    if ($Session.DebugLogPath) { $A.DebugLogPath = [string]$Session.DebugLogPath }
    if ($Session.ChangeLogDir) { $A.ChangeLogDir = [string]$Session.ChangeLogDir }
    if ($Session.DumpDir) { $A.DumpDir = [string]$Session.DumpDir }
    if ($null -ne $Session.Locations) { $A.Locations = @($Session.Locations) }
    if ($Session.ConfigFile) { $A.ConfigFile = [string]$Session.ConfigFile }
    if ($Session.JunosUsername) { $A.Usernames = @([string]$Session.JunosUsername) }
    $Sec = @()
    if ($Session.JunosPassword) { $Sec += [string]$Session.JunosPassword }
    $A.SecretValues = $Sec
    return (Invoke-LogAnonymizerExport @A)
}

# AI-assisted diagnostics export, shared by the console commands of the running server
# (Start-NetworkMapper.ps1 -> lib\WebServer.ps1 reads keys, Invoke-AgentConsoleCommand here runs them)
# and FleetCrawl.ps1 (which writes the agent context file after a crawl). Dot-source it.
#
# Two products:
#   - the CONTEXT file (markdown): a compact fleet summary plus command docs, so an AI agent can
#     answer "why are printers on <switch> not working" with one `diag ...` line for the operator
#     to type into the PS_NetworkMapper console;
#   - the DUMP file (JSON): everything that command selected, for the agent to diagnose from.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&, and no 7-only parameters
# without a version branch. Snapshot nodes arrive as Hashtable/OrderedHashtable (pwsh 7
# -AsHashtable), Dictionary[string,object] (5.1 JavaScriptSerializer), or PSCustomObject (live crawl
# objects); PowerShell's member access ($Node.Field) reads all three, so code here uses it throughout.
# $null in a snapshot means "not measured" and must stay null in every output - never coerce it to 0.

. (Join-Path $PSScriptRoot "FileHelpers.ps1")
# The console's switch-change verbs (change / plan / discard / apply / changes) and the SSH session
# layer they use. Off unless the server runs with -EnableChanges; see that file's header.
. (Join-Path $PSScriptRoot "JunosChange.ps1")
# The console's `compare` command (what changed between two snapshots); also used by unattended runs.
. (Join-Path $PSScriptRoot "ChangeReport.ps1")

$script:AgentExportLibDir = $PSScriptRoot
# The console's `anonymize` command (log anonymization for sharing). After AgentExportLibDir is set:
# LogAnonymizer.ps1 dot-sources this file when loaded on its own, and that guard stops the loop.
. (Join-Path $PSScriptRoot "LogAnonymizer.ps1")
# The console's `fieldcheck <ip>`: the parsers against one real switch, read-only. After LogAnonymizer.ps1.
. (Join-Path $PSScriptRoot "FieldCheck.ps1")
$script:AgentOuiCache = $null
$script:AgentExportSchemaVersion = 1

# ------------------------------------------------------------------------------------------------
# Generic helpers
# ------------------------------------------------------------------------------------------------

# Serialized snapshots store an empty array as null and a single item as a bare object. Callers wrap
# the call in @() - this function streams items, so a one-item result would otherwise unwrap.
function ConvertTo-AgentList {
    param($Value)
    if ($null -eq $Value) { return }
    if ($Value -is [string] -or $Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) {
        return $Value
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        foreach ($Item in $Value) { if ($null -ne $Item) { $Item } }
        return
    }
    return $Value
}

# First argument that is not null (and not the crawler's "Unknown" placeholder when -SkipUnknown).
function Get-AgentFirstValue {
    param([object[]]$Values, [switch]$SkipUnknown)
    foreach ($V in $Values) {
        if ($null -eq $V) { continue }
        if ($SkipUnknown -and ($V -is [string]) -and ($V -eq 'Unknown' -or $V -eq '')) { continue }
        return $V
    }
    return $null
}

# The crawler writes "Unknown" for strings it could not read. For output, that is the same as null.
function Get-AgentKnown {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -and ($Value -eq 'Unknown' -or $Value -eq '' -or $Value -eq 'Unparsed')) { return $null }
    return $Value
}

function Test-AgentIPv4 {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    if ($Text -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $false }
    foreach ($O in $Text.Split('.')) { if ([int]$O -gt 255) { return $false } }
    return $true
}

function ConvertTo-AgentIPv4Number {
    param([string]$Text)
    if (-not (Test-AgentIPv4 $Text)) { return $null }
    $P = $Text.Split('.')
    return ([long]$P[0] * 16777216) + ([long]$P[1] * 65536) + ([long]$P[2] * 256) + [long]$P[3]
}

# "10.1.2.3/24" contains "10.1.2.200"?
function Test-AgentIpInCidr {
    param([string]$IP, [string]$Cidr)
    if ([string]::IsNullOrEmpty($Cidr) -or $Cidr -notmatch '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$') { return $false }
    $Net = ConvertTo-AgentIPv4Number $Matches[1]
    $Bits = [int]$Matches[2]
    $Addr = ConvertTo-AgentIPv4Number $IP
    if ($null -eq $Net -or $null -eq $Addr -or $Bits -gt 32) { return $false }
    if ($Bits -eq 0) { return $true }
    $Block = [long][math]::Pow(2, 32 - $Bits)
    return ([math]::Floor($Net / $Block) -eq [math]::Floor($Addr / $Block))
}

# Lower-case hex digits only, or $null. Accepts aa:bb:cc:dd:ee:ff, AA-BB-.., aabb.ccdd.eeff,
# aabbccddeeff, and prefixes of any of those made of whole groups (for an OUI search).
function ConvertTo-AgentMacKey {
    param($Mac)
    if ($null -eq $Mac) { return $null }
    $S = ([string]$Mac).Trim()
    # One notation per value, every group complete: aa:bb:cc (2-hex groups, ':' or '-'),
    # aabb.ccdd.eeff (4-hex groups), or bare hex. '10.20.30' (an IP prefix) and 'a0:1:2b' (a
    # 1-digit group that would shift every later digit) are refused.
    if ($S -notmatch '^[0-9A-Fa-f]{2}(?:([:\-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2})*)?$' -and $S -notmatch '^[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){0,2}$' -and $S -notmatch '^[0-9A-Fa-f]{6,12}$') { return $null }
    $Hex = ($S -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
    if ($Hex.Length -lt 6 -or $Hex.Length -gt 12) { return $null }
    return $Hex
}

# aa:bb:cc:dd:ee:ff for a full MAC; the colon form of a prefix otherwise.
function ConvertTo-AgentMac {
    param($Mac)
    $Key = ConvertTo-AgentMacKey $Mac
    if ($null -eq $Key) { return $null }
    $Parts = New-Object System.Collections.Generic.List[string]
    for ($I = 0; $I -lt $Key.Length; $I += 2) { $Parts.Add($Key.Substring($I, [math]::Min(2, $Key.Length - $I))) }
    return ($Parts -join ':')
}

# Fast key for a MAC field already known to be a MAC (snapshot data): strip separators, lower-case.
function Get-AgentMacFieldKey {
    param($Mac)
    if ($null -eq $Mac) { return $null }
    $S = [string]$Mac
    if ($S -eq '' -or $S -eq 'Unknown') { return $null }
    $K = ($S -replace '[:\-\.]', '').ToLowerInvariant()
    if ($K -notmatch '^[0-9a-f]+$') { return $null }
    return $K
}

function Get-AgentPortBase {
    param([string]$Port)
    if ([string]::IsNullOrEmpty($Port)) { return $Port }
    return ($Port -replace '\.\d+$', '')
}

function Get-AgentShortName {
    param([string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return $Name }
    if (Test-AgentIPv4 $Name) { return $Name }
    return $Name.Split('.')[0]
}

# "15.4W" -> 15.4; anything unparseable -> $null (not 0).
function ConvertTo-AgentNumber {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal] -or $Value -is [single]) { return [double]$Value }
    $M = [regex]::Match([string]$Value, '-?\d+(?:\.\d+)?')
    if (-not $M.Success) { return $null }
    return [double]::Parse($M.Value, [System.Globalization.CultureInfo]::InvariantCulture)
}

# ------------------------------------------------------------------------------------------------
# JSON in / out
# ------------------------------------------------------------------------------------------------

# Windows PowerShell 5.1's ConvertFrom-Json is slow and size-limited on a fleet snapshot (tens of
# MB), so 5.1 uses JavaScriptSerializer directly; pwsh 7 uses -AsHashtable, which is faster than
# building PSCustomObjects. Either way the result is dictionaries and object[] arrays.
function ConvertFrom-AgentJsonText {
    param([Parameter(Mandatory = $true)][string]$Text)
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        try {
            return (ConvertFrom-Json -InputObject $Text -AsHashtable)
        } catch {
            # -AsHashtable rejects keys that differ only by case; PSCustomObject tolerates them.
            return (ConvertFrom-Json -InputObject $Text)
        }
    }
    Add-Type -AssemblyName System.Web.Extensions
    $Serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $Serializer.MaxJsonLength = [int]::MaxValue
    $Serializer.RecursionLimit = 1000
    return $Serializer.DeserializeObject($Text)
}

# pwsh 7's ConvertFrom-Json turns ISO-8601 strings into DateTime; 5.1's serializer leaves them as
# strings. Rendered back to the text the snapshot held, so both runtimes produce the same output.
function Format-AgentDate {
    param($Value)
    if ($Value -isnot [datetime]) { return $Value }
    $Ci = [System.Globalization.CultureInfo]::InvariantCulture
    if ($Value.Kind -eq [System.DateTimeKind]::Utc) { return $Value.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $Ci) }
    if ($Value.Kind -eq [System.DateTimeKind]::Local) { return $Value.ToString('o', $Ci) }
    return $Value.ToString('yyyy-MM-ddTHH:mm:ss.FFFFFFF', $Ci).TrimEnd('.')
}

function ConvertTo-AgentJsonString {
    param([string]$Text)
    $S = $Text.Replace('\', '\\').Replace('"', '\"').Replace("`r", '\r').Replace("`n", '\n').Replace("`t", '\t')
    if ($S -match '[\x00-\x1f]') {
        $S = [regex]::Replace($S, '[\x00-\x1f]', { param($M) '\u{0:x4}' -f [int][char]$M.Value })
    }
    return '"' + $S + '"'
}

function Test-AgentJsonScalar {
    param($Value)
    if ($null -eq $Value) { return $true }
    if ($Value -is [string] -or $Value -is [bool] -or $Value -is [char] -or $Value -is [datetime] -or $Value -is [enum]) { return $true }
    if ($Value -is [System.ValueType]) { return $true }
    return $false
}

function Get-AgentJsonEntries {
    param($Value)
    # Returns ordered (name, value) pairs for a dictionary or PSCustomObject; $null if neither.
    if ($Value -is [System.Collections.IDictionary]) {
        $Out = New-Object System.Collections.Generic.List[object]
        foreach ($K in $Value.Keys) { $Out.Add(@([string]$K, $Value[$K])) }
        return , $Out
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $Out = New-Object System.Collections.Generic.List[object]
        foreach ($P in $Value.PSObject.Properties) { $Out.Add(@([string]$P.Name, $P.Value)) }
        return , $Out
    }
    return $null
}

function Write-AgentJsonValue {
    param([System.Text.StringBuilder]$Sb, $Value, [int]$Level, [int]$MaxDepth)
    if ($null -eq $Value) { [void]$Sb.Append('null'); return }
    if ($Value -is [string]) { [void]$Sb.Append((ConvertTo-AgentJsonString $Value)); return }
    if ($Value -is [char]) { [void]$Sb.Append((ConvertTo-AgentJsonString ([string]$Value))); return }
    if ($Value -is [bool]) { if ($Value) { [void]$Sb.Append('true') } else { [void]$Sb.Append('false') }; return }
    if ($Value -is [datetime]) { [void]$Sb.Append((ConvertTo-AgentJsonString (Format-AgentDate $Value))); return }
    if ($Value -is [enum]) { [void]$Sb.Append((ConvertTo-AgentJsonString ([string]$Value))); return }
    if ($Value -is [double] -or $Value -is [single]) {
        if ([double]::IsNaN($Value) -or [double]::IsInfinity($Value)) { [void]$Sb.Append('null'); return }
        [void]$Sb.Append(([double]$Value).ToString('R', [System.Globalization.CultureInfo]::InvariantCulture)); return
    }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [decimal] -or $Value -is [int16] -or $Value -is [byte] -or $Value -is [uint32] -or $Value -is [uint64] -or $Value -is [sbyte] -or $Value -is [uint16]) {
        [void]$Sb.Append(([System.IConvertible]$Value).ToString([System.Globalization.CultureInfo]::InvariantCulture)); return
    }
    if ($Value -is [System.Security.SecureString]) { [void]$Sb.Append('"<REDACTED>"'); return }
    if ($Level -ge $MaxDepth) { [void]$Sb.Append((ConvertTo-AgentJsonString ([string]$Value))); return }

    $Pad = ' ' * ($Level + 1)
    $Entries = Get-AgentJsonEntries $Value
    if ($null -ne $Entries) {
        if ($Entries.Count -eq 0) { [void]$Sb.Append('{}'); return }
        # An object whose values are all scalars goes on one line: a port row stays one row.
        $Flat = $true
        foreach ($E in $Entries) { if (-not (Test-AgentJsonScalar $E[1])) { $Flat = $false; break } }
        if ($Flat) {
            [void]$Sb.Append('{')
            $First = $true
            foreach ($E in $Entries) {
                if (-not $First) { [void]$Sb.Append(', ') }
                $First = $false
                [void]$Sb.Append((ConvertTo-AgentJsonString $E[0])).Append(': ')
                Write-AgentJsonValue -Sb $Sb -Value $E[1] -Level ($Level + 1) -MaxDepth $MaxDepth
            }
            [void]$Sb.Append('}')
            return
        }
        [void]$Sb.Append("{`n")
        $First = $true
        foreach ($E in $Entries) {
            if (-not $First) { [void]$Sb.Append(",`n") }
            $First = $false
            [void]$Sb.Append($Pad).Append((ConvertTo-AgentJsonString $E[0])).Append(': ')
            Write-AgentJsonValue -Sb $Sb -Value $E[1] -Level ($Level + 1) -MaxDepth $MaxDepth
        }
        [void]$Sb.Append("`n").Append(' ' * $Level).Append('}')
        return
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $Items = @(foreach ($I in $Value) { , $I })
        if ($Items.Count -eq 0) { [void]$Sb.Append('[]'); return }
        $Flat = $true
        foreach ($I in $Items) { if (-not (Test-AgentJsonScalar $I)) { $Flat = $false; break } }
        if ($Flat) {
            [void]$Sb.Append('[')
            for ($X = 0; $X -lt $Items.Count; $X++) {
                if ($X -gt 0) { [void]$Sb.Append(', ') }
                Write-AgentJsonValue -Sb $Sb -Value $Items[$X] -Level ($Level + 1) -MaxDepth $MaxDepth
            }
            [void]$Sb.Append(']')
            return
        }
        [void]$Sb.Append("[`n")
        for ($X = 0; $X -lt $Items.Count; $X++) {
            if ($X -gt 0) { [void]$Sb.Append(",`n") }
            [void]$Sb.Append($Pad)
            Write-AgentJsonValue -Sb $Sb -Value $Items[$X] -Level ($Level + 1) -MaxDepth $MaxDepth
        }
        [void]$Sb.Append("`n").Append(' ' * $Level).Append(']')
        return
    }
    [void]$Sb.Append((ConvertTo-AgentJsonString ([string]$Value)))
}

# Own serializer rather than ConvertTo-Json: identical output on 5.1 and 7 (5.1 wraps some arrays as
# {value,Count}), nulls preserved, and flat objects kept on one line so a dump stays readable.
function ConvertTo-AgentJson {
    param($InputObject, [int]$MaxDepth = 60)
    $Sb = New-Object System.Text.StringBuilder
    Write-AgentJsonValue -Sb $Sb -Value $InputObject -Level 0 -MaxDepth $MaxDepth
    return $Sb.ToString()
}

# ------------------------------------------------------------------------------------------------
# Snapshot / configuration loading
# ------------------------------------------------------------------------------------------------

function ConvertFrom-AgentSecureString {
    param([System.Security.SecureString]$SecureString)
    if ($null -eq $SecureString) { return $null }
    return [System.Net.NetworkCredential]::new('', $SecureString).Password
}

# Newest first. The timestamp in the file name orders them; LastWriteTime breaks ties / odd names.
function Get-AgentSnapshotFiles {
    param([Parameter(Mandatory = $true)][string]$SnapshotDir)
    if (-not (Test-Path -LiteralPath $SnapshotDir -PathType Container)) { return }
    $Files = @(Get-ChildItem -LiteralPath $SnapshotDir -File |
        Where-Object { $_.Name -match '^NetworkMap_.*\.json$' -and $_.Name -notmatch '\.tmp(\.json)?$' })
    $Rows = foreach ($F in $Files) {
        $Stamp = $F.LastWriteTimeUtc
        $M = [regex]::Match($F.Name, '^NetworkMap_(\d{4}-\d{2}-\d{2}_\d{6})')
        if ($M.Success) {
            $Parsed = [datetime]::MinValue
            # The name carries local time; compared in UTC, like LastWriteTimeUtc of the odd names.
            if ([datetime]::TryParseExact($M.Groups[1].Value, 'yyyy-MM-dd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$Parsed)) { $Stamp = $Parsed.ToUniversalTime() }
        }
        [PSCustomObject]@{ File = $F; Stamp = $Stamp }
    }
    $Rows | Sort-Object -Property @{ Expression = 'Stamp'; Descending = $true }, @{ Expression = { $_.File.LastWriteTimeUtc }; Descending = $true } | ForEach-Object { $_.File }
}

# Returns @{ Topology; ScanTimestamp; Path }.
function Read-AgentSnapshotFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $Path), [System.Text.Encoding]::UTF8)
    $Parsed = ConvertFrom-AgentJsonText -Text $Text
    $Text = $null
    return @{ Topology = @(ConvertTo-AgentList $Parsed.Topology); ScanTimestamp = (Format-AgentDate $Parsed.ScanTimestamp); Path = $Path }
}

# Only the non-secret location fields ever leave this function - never credentials or settings.
function ConvertTo-AgentLocationList {
    param($Devices)
    foreach ($E in @(ConvertTo-AgentList $Devices)) {
        if ($null -eq $E.key) { continue }
        [ordered]@{
            key = [string]$E.key; keyType = [string]$E.keyType
            building = $E.building; room = $E.room; notes = $E.notes; lat = $E.lat; lng = $E.lng
        }
    }
}

function Read-AgentConfigLocations {
    param([Parameter(Mandatory = $true)][string]$Path)
    $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $Path), [System.Text.Encoding]::UTF8)
    $Parsed = ConvertFrom-AgentJsonText -Text $Text
    # Copy out the locations and drop the rest (credentials included) immediately.
    $Locations = @(ConvertTo-AgentLocationList $Parsed.devices)
    $Parsed = $null
    return , $Locations
}

# Same tiers as web-src/config-resolve.js: Master/Standalone serial, then hostname, then IP; exact.
function Resolve-AgentDeviceLocation {
    param($Node, $Locations)
    if (-not $Locations) { return $null }
    $Serial = $null
    foreach ($M in @(ConvertTo-AgentList $Node.StackMembers)) {
        if ($null -eq $Serial -and ($M.Role -eq 'Standalone' -or $M.Role -eq 'Master') -and $M.Serial) { $Serial = [string]$M.Serial }
    }
    $HostName = Get-AgentKnown $Node.Hostname
    $Ip = if ($Node.DeviceIP) { [string]$Node.DeviceIP } else { $null }
    foreach ($Tier in @(@('serial', $Serial), @('hostname', $HostName), @('ip', $Ip))) {
        if (-not $Tier[1]) { continue }
        foreach ($E in $Locations) {
            if ($E.keyType -ceq $Tier[0] -and $E.key -ceq [string]$Tier[1]) { return $E }
        }
    }
    return $null
}

function Format-AgentLocation {
    param($Location)
    if ($null -eq $Location) { return $null }
    $Parts = @($Location.building, $Location.room) | Where-Object { $_ }
    if (-not $Parts) { return $null }
    return ($Parts -join ' / ')
}

# ------------------------------------------------------------------------------------------------
# Config redaction / relevance
# ------------------------------------------------------------------------------------------------

# Junos keywords whose next token is a secret. Hyphenated ones are listed whole: the lookbehind
# keeps 'password' from matching inside 'authentication-password', which is listed itself. An NTP
# 'authentication-key <id> type <t> value <secret>' keeps its key id; the value is redacted.
# (One statement: tools\Build-AnonymizeLog.ps1 copies assignments that functions read, not the
# variables those assignments read in turn.)
$script:AgentSecretValueRx = [regex]::new('(?<p>(?<![\w-])(?:' + ((@('secret', 'chap-secret', 'shared-secret', 'encrypted-password', 'plain-text-password-value', 'authentication-password',
                'privacy-password', 'authentication-key', 'privacy-key', 'hmac-key', 'community', 'pre-shared-key', 'simple-password', 'password', 'key-string',
                'hello-authentication-key', 'passphrase', 'ssh-rsa', 'ssh-ed25519', 'ssh-ecdsa', 'ssh-dss') | Sort-Object -Property Length -Descending | ForEach-Object { [regex]::Escape($_) }) -join '|') +
    '|md5[ \t]+\d+[ \t]+key)[ \t]+(?:(?:ascii-text|hexadecimal)[ \t]+)?)(?!\d+[ \t]+type[ \t]|\])(?:"(?:[^"\\\r\n]|\\.)*"|[^\s;]+)', 'IgnoreCase, Multiline, CultureInvariant')
$script:AgentNtpKeyValueRx = [regex]::new('(?<p>(?<![\w-])authentication-key[ \t]+\S+[ \t]+type[ \t]+\S+[ \t]+value[ \t]+)(?:"(?:[^"\\\r\n]|\\.)*"|[^\s;]+)', 'IgnoreCase, CultureInvariant')
$script:AgentHashRx = [regex]::new('\$(?:1|5|6|8|9)\$[^\s";]*', 'CultureInvariant')

# Every config string that leaves this module passes through here. Values after the secret-bearing
# keywords are replaced, and any crypt/Junos hash ($1$ $5$ $6$ $8$ $9$) anywhere is replaced too.
function Protect-AgentConfigText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    # "md5 <n> key" (OSPF/BGP/VRRP auth) and the ascii-text/hexadecimal qualifier of pre-shared-key
    # put the secret one token later, so they are part of the keyword match.
    $Out = $script:AgentSecretValueRx.Replace($Text, '${p}"<REDACTED>"')
    $Out = $script:AgentNtpKeyValueRx.Replace($Out, '${p}"<REDACTED>"')
    $Out = $script:AgentHashRx.Replace($Out, '<REDACTED>')
    return $Out
}

# -Ports / -VlanNames: HashSets (case-insensitive) to filter on, or $null for "no filter".
function Get-AgentRelevantConfig {
    param([string]$Text, [ValidateSet('None', 'Relevant', 'Full')][string]$Mode = 'Relevant', $Ports, $VlanNames)
    if ($Mode -eq 'None') { return $null }
    if ([string]::IsNullOrWhiteSpace($Text) -or $Text -eq 'Unknown') {
        return [ordered]@{ mode = $Mode; available = $false; note = 'Configuration was not captured for this device in this snapshot (see sections.captured: CONFIG).'; text = $null }
    }
    $Lines = @($Text -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
    if ($Mode -eq 'Full') {
        return [ordered]@{ mode = 'Full'; totalLines = $Lines.Count; includedLines = $Lines.Count; text = (Protect-AgentConfigText ($Lines -join "`n")) }
    }
    $LineRx = '^(?:set|deactivate|delete|activate|protect)\s+(\S+)\s*(\S*)'
    # Interface ranges that cover a selected port are kept whole.
    $Ranges = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    if ($null -ne $Ports) {
        foreach ($L in $Lines) {
            $M = [regex]::Match($L, '^\S+\s+interfaces\s+interface-range\s+(\S+)\s+member\s+"?([^"\s]+)')
            if ($M.Success -and $Ports.Contains((Get-AgentPortBase $M.Groups[2].Value))) { [void]$Ranges.Add($M.Groups[1].Value) }
        }
    }
    $Keep = New-Object System.Collections.Generic.List[string]
    $Filters = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($L in $Lines) {
        $T = $L.Trim()
        $M = [regex]::Match($T, $LineRx)
        if (-not $M.Success) { continue }
        $Top = $M.Groups[1].Value
        $Second = $M.Groups[2].Value
        $Include = $false
        switch -Regex ($Top) {
            '^interfaces$' {
                if ($null -eq $Ports) { $Include = $true }
                elseif ($Second -match '^(irb|vlan|lo0)$') { $Include = $true }
                elseif ($Second -eq 'interface-range') {
                    $R = [regex]::Match($T, 'interface-range\s+(\S+)')
                    $Include = $R.Success -and $Ranges.Contains($R.Groups[1].Value)
                }
                else { $Include = $Ports.Contains((Get-AgentPortBase $Second)) }
            }
            '^vlans$' {
                $Include = ($null -eq $VlanNames) -or $VlanNames.Contains($Second)
            }
            '^(protocols|poe)$' {
                $I = [regex]::Match($T, '\binterface\s+"?([^"\s]+)')
                if ($I.Success -and $null -ne $Ports) {
                    $Name = Get-AgentPortBase $I.Groups[1].Value
                    $Include = ($Name -eq 'all') -or $Ports.Contains($Name) -or $Ranges.Contains($Name)
                } else { $Include = $true }
            }
            '^(ethernet-switching-options|switch-options|routing-options|forwarding-options|routing-instances|access|chassis|virtual-chassis|multi-chassis)$' { $Include = $true }
            default { $Include = $false }
        }
        if ($Include) {
            $Keep.Add($T)
            foreach ($F in [regex]::Matches($T, '\bfilter\s+(?:input|output|input-list|output-list)\s+"?([^"\s]+)')) { [void]$Filters.Add($F.Groups[1].Value) }
        }
    }
    if ($Filters.Count -gt 0) {
        foreach ($L in $Lines) {
            $M = [regex]::Match($L.Trim(), '^\S+\s+firewall\s+(?:family\s+\S+\s+)?filter\s+(\S+)')
            if ($M.Success -and $Filters.Contains($M.Groups[1].Value)) { $Keep.Add($L.Trim()) }
        }
    }
    return [ordered]@{
        mode = 'Relevant'
        note = 'interfaces/vlans/protocols/poe/switching/routing/access/chassis stanzas for the selected ports and VLANs; system, snmp, security and similar stanzas omitted. Secrets are redacted.'
        totalLines = $Lines.Count; includedLines = $Keep.Count
        text = (Protect-AgentConfigText ($Keep -join "`n"))
    }
}

# ------------------------------------------------------------------------------------------------
# OUI vendor lookup
# ------------------------------------------------------------------------------------------------

# Parses OUI_DATABASE={...} out of the built viewer or web-src/vendor/oui-data.js. The minified
# bundle writes keys quoted ("286FB9"), as bare identifiers (E80AB9), as bare numbers (480033), and
# as exponent numbers (983e3 = 983000) - all four are handled.
function ConvertFrom-AgentOuiText {
    param([string]$Text)
    $Db = @{}
    if ([string]::IsNullOrEmpty($Text)) { return $Db }
    $Start = [regex]::Match($Text, 'OUI_DATABASE\s*=\s*\{')
    if (-not $Start.Success) { return $Db }
    $Rx = New-Object System.Text.RegularExpressions.Regex('\G\s*,?\s*(?:"([0-9A-Fa-f]{6})"|([0-9A-Fa-f]{6})|(\d+(?:\.\d+)?[eE]\+?\d+))\s*:\s*"((?:[^"\\]|\\.)*)"')
    $M = $Rx.Match($Text, $Start.Index + $Start.Length)
    while ($M.Success) {
        $Key = $null
        if ($M.Groups[1].Success) { $Key = $M.Groups[1].Value }
        elseif ($M.Groups[2].Success) { $Key = $M.Groups[2].Value }
        else {
            $Num = [double]::Parse($M.Groups[3].Value, [System.Globalization.CultureInfo]::InvariantCulture)
            $Key = ([long]$Num).ToString([System.Globalization.CultureInfo]::InvariantCulture).PadLeft(6, '0')
        }
        $Vendor = $M.Groups[4].Value
        if ($Vendor.IndexOf('\') -ge 0) { try { $Vendor = [regex]::Unescape($Vendor) } catch {} }
        if ($Key.Length -eq 6) { $Db[$Key.ToUpperInvariant()] = $Vendor }
        $M = $M.NextMatch()
    }
    return $Db
}

function Get-AgentOuiDatabase {
    if ($null -ne $script:AgentOuiCache) { return $script:AgentOuiCache }
    $LibDir = $script:AgentExportLibDir
    if (-not $LibDir) { $LibDir = $PSScriptRoot }
    $Candidates = @((Join-Path $LibDir 'Network_Visualizer.html'), (Join-Path (Split-Path $LibDir -Parent) 'web-src\vendor\oui-data.js'), (Join-Path (Split-Path $LibDir -Parent) 'web-src/vendor/oui-data.js'))
    $Db = @{}
    foreach ($Path in $Candidates) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { continue }
        try {
            $Db = ConvertFrom-AgentOuiText -Text ([System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8))
        } catch { $Db = @{} }
        if ($Db.Count -gt 0) { break }
    }
    $script:AgentOuiCache = $Db
    return $Db
}

# Mirrors web-src/utils.js VENDOR_CATEGORY_RULES, plus a Printer category for printer-only vendors.
$script:AgentVendorCategoryRules = @(
    @{ Category = 'Crypto/INE'; Keywords = @('general dynamics', 'gd mission') },
    @{ Category = 'Network-Infra'; Keywords = @('cisco', 'juniper', 'aruba', 'hewlett packard enterprise', 'hpe ', 'arista', 'ubiquiti', 'extreme networks', 'netgear', 'fortinet', 'palo alto') },
    @{ Category = 'Printer'; Keywords = @('brother industries', 'canon', 'seiko epson', 'epson', 'lexmark', 'xerox', 'kyocera', 'ricoh', 'konica', 'sharp corporation', 'zebra technologies', 'toshiba tec', 'oki electric', 'oki data') },
    @{ Category = 'Phone'; Keywords = @('poly', 'yealink', 'avaya', 'grandstream', 'mitel', 'snom', 'shoretel', 'aastra') },
    @{ Category = 'Laptop-OEM'; Keywords = @('dell', 'hewlett packard', 'hewlett-packard', 'lenovo', 'panasonic', 'getac', 'apple', 'microsoft') },
    @{ Category = 'Dock/Adapter-Chipset'; Keywords = @('realtek', 'asix electronics') }
)
# HP Inc. builds both PCs and printers, so an HP OUI makes a port a printer CANDIDATE, not a printer.
$script:AgentPrinterVendorKeywords = @('hp inc', 'hewlett packard', 'hewlett-packard', 'brother industries', 'canon', 'epson', 'lexmark', 'xerox', 'kyocera', 'ricoh', 'konica', 'sharp corporation', 'zebra technologies', 'toshiba tec', 'oki electric', 'oki data')
$script:AgentPrinterTextRx = '(?i)print|\bprn|\bmfp\b|copier|plotter|laserjet|officejet|pagewide|designjet|imagerunner|bizhub|workcentre|versalink|altalink|ecosys|taskalfa'

function Get-AgentVendorInfo {
    param($Mac)
    $Key = Get-AgentMacFieldKey $Mac
    $Result = [ordered]@{ vendor = $null; category = 'Unknown'; printerVendor = $false }
    if ($null -eq $Key -or $Key.Length -lt 6) { return $Result }
    # Second-least-significant bit of the first octet: a locally administered (often randomized) MAC
    # has no registered vendor at all, which is a different answer from "unregistered OUI".
    $First = [Convert]::ToInt32($Key.Substring(0, 2), 16)
    if (($First -band 2) -ne 0) { $Result.category = 'LocallyAdministered'; return $Result }
    $Db = Get-AgentOuiDatabase
    $Vendor = $Db[$Key.Substring(0, 6).ToUpperInvariant()]
    if (-not $Vendor) { return $Result }
    $Result.vendor = $Vendor
    $Lower = $Vendor.ToLowerInvariant()
    $Result.category = 'Other'
    foreach ($Rule in $script:AgentVendorCategoryRules) {
        $Hit = $false
        foreach ($Kw in $Rule.Keywords) { if ($Lower.Contains($Kw)) { $Hit = $true; break } }
        if ($Hit) { $Result.category = $Rule.Category; break }
    }
    if ($Lower.Contains('hewlett packard enterprise')) { $Result.printerVendor = $false }
    else {
        foreach ($Kw in $script:AgentPrinterVendorKeywords) { if ($Lower.Contains($Kw)) { $Result.printerVendor = $true; break } }
    }
    return $Result
}

# ------------------------------------------------------------------------------------------------
# Fleet index: devices, interfaces, LLDP links
# ------------------------------------------------------------------------------------------------

function New-AgentDeviceRecord {
    param($Node, [int]$Id, $Locations)
    $Ip = if ($Node.DeviceIP) { [string]$Node.DeviceIP } else { $null }
    $HostName = Get-AgentKnown $Node.Hostname
    $Name = if ($HostName) { [string]$HostName } else { $Ip }
    $Members = @(ConvertTo-AgentList $Node.StackMembers)
    $Model = $null; $Serials = @()
    foreach ($M in $Members) {
        if ($M.Serial) { $Serials += [string]$M.Serial }
        if ($null -eq $Model -and ($M.IsMaster -eq $true -or $M.Role -eq 'Master' -or $M.Role -eq 'Standalone') -and $M.Model) { $Model = [string]$M.Model }
    }
    if ($null -eq $Model) { foreach ($M in $Members) { if ($M.Model) { $Model = [string]$M.Model; break } } }
    $Present = @($Members | Where-Object { $_.Status -eq 'Prsnt' }).Count

    $Addresses = New-Object System.Collections.Generic.List[string]
    if ($Ip) { $Addresses.Add($Ip) }
    $L3 = New-Object System.Collections.Generic.List[object]
    foreach ($U in @(ConvertTo-AgentList $Node.LogicalUnits)) {
        if ($U.Family -eq 'inet' -and $U.LocalAddress) {
            $A = ([string]$U.LocalAddress).Split('/')[0]
            if (-not $Addresses.Contains($A)) { $Addresses.Add($A) }
            $L3.Add($U)
        }
    }

    $Ifaces = @(ConvertTo-AgentList $Node.Interfaces)
    $IfMap = @{}
    foreach ($I in $Ifaces) { if ($I.Port -and -not $IfMap.ContainsKey([string]$I.Port)) { $IfMap[[string]$I.Port] = $I } }

    $Captured = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($S in @(ConvertTo-AgentList $Node.SectionsCaptured)) { [void]$Captured.Add([string]$S) }

    $MacCount = @{}
    foreach ($R in @(ConvertTo-AgentList $Node.MacTable)) {
        $P = if ($R.PhysicalPort) { [string]$R.PhysicalPort } else { Get-AgentPortBase ([string]$R.Interface) }
        if (-not $P) { continue }
        if ($MacCount.ContainsKey($P)) { $MacCount[$P]++ } else { $MacCount[$P] = 1 }
    }
    $ClientCount = @{}
    foreach ($C in @(ConvertTo-AgentList $Node.Clients)) {
        $P = Get-AgentPortBase ([string]$C.Port)
        if (-not $P) { continue }
        if ($ClientCount.ContainsKey($P)) { $ClientCount[$P]++ } else { $ClientCount[$P] = 1 }
    }
    $Location = Resolve-AgentDeviceLocation -Node $Node -Locations $Locations

    return @{
        Id = $Id; Node = $Node; IP = $Ip; Name = $Name; Short = (Get-AgentShortName $Name)
        Model = $Model; MemberCount = $Members.Count; PresentMembers = $Present; Serials = $Serials
        Addresses = $Addresses; L3Units = $L3; Ifaces = $Ifaces; IfMap = $IfMap; Captured = $Captured
        MacCount = $MacCount; ClientCount = $ClientCount; Location = $Location
        Links = (New-Object System.Collections.Generic.List[object])
        ExternalNeighbors = (New-Object System.Collections.Generic.List[object])
        UplinkPorts = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase))
    }
}

# A LAG member's VLANs/STP live on its ae parent.
function Get-AgentLogicalPort {
    param($Dev, [string]$Port)
    $Base = Get-AgentPortBase $Port
    $I = $Dev.IfMap[$Base]
    if ($I -and $I.Bundle) { return [string]$I.Bundle }
    return $Base
}

function Get-AgentInterface {
    param($Dev, [string]$Port)
    if (-not $Port) { return $null }
    return $Dev.IfMap[(Get-AgentPortBase $Port)]
}

function Resolve-AgentNeighborDevice {
    param($Index, $Neighbor)
    $Ip = [string]$Neighbor.ManagementIP
    if ($Ip -and $Index.ByIp.ContainsKey($Ip)) { return $Index.ByIp[$Ip] }
    $Hn = Get-AgentKnown $Neighbor.Hostname
    if ($Hn) {
        $L = ([string]$Hn).ToLowerInvariant()
        if ($Index.ByName.ContainsKey($L)) { return $Index.ByName[$L] }
        $S = (Get-AgentShortName $L)
        if ($Index.ByShort.ContainsKey($S)) { return $Index.ByShort[$S] }
    }
    return $null
}

function New-AgentFleetIndex {
    param($Topology, $Locations)
    $Index = @{
        Devices = (New-Object System.Collections.Generic.List[object])
        ByIp = @{}; ByName = @{}; ByShort = @{}; BySerial = @{}
        Links = (New-Object System.Collections.Generic.List[object])
        DomainSuffix = $null
    }
    $Id = 0
    foreach ($Node in @(ConvertTo-AgentList $Topology)) {
        $Dev = New-AgentDeviceRecord -Node $Node -Id $Id -Locations $Locations
        $Id++
        $Index.Devices.Add($Dev)
        foreach ($A in $Dev.Addresses) { if (-not $Index.ByIp.ContainsKey($A)) { $Index.ByIp[$A] = $Dev } }
        if ($Dev.Name) {
            $L = $Dev.Name.ToLowerInvariant()
            if (-not $Index.ByName.ContainsKey($L)) { $Index.ByName[$L] = $Dev }
            $S = $Dev.Short.ToLowerInvariant()
            if (-not $Index.ByShort.ContainsKey($S)) { $Index.ByShort[$S] = $Dev }
        }
        foreach ($Sr in $Dev.Serials) { if (-not $Index.BySerial.ContainsKey($Sr)) { $Index.BySerial[$Sr] = $Dev } }
    }

    # Common hostname suffix, so tables can print short names.
    $Suffixes = @{}
    foreach ($D in $Index.Devices) {
        if ($D.Name -and -not (Test-AgentIPv4 $D.Name) -and $D.Name.Contains('.')) {
            $Sfx = $D.Name.Substring($D.Name.IndexOf('.'))
            if ($Suffixes.ContainsKey($Sfx)) { $Suffixes[$Sfx]++ } else { $Suffixes[$Sfx] = 1 }
        }
    }
    if ($Suffixes.Count -gt 0) {
        # The Key breaks ties: 5.1's Sort-Object is not stable, and hashtable order differs by runtime.
        $Top = $Suffixes.GetEnumerator() | Sort-Object -Property @{ Expression = 'Value'; Descending = $true }, @{ Expression = 'Key' } | Select-Object -First 1
        if ($Top.Value -ge [math]::Max(2, [math]::Ceiling($Index.Devices.Count / 2))) { $Index.DomainSuffix = $Top.Key }
    }

    # LLDP links between scanned devices, merging the two directions of one cable.
    $ByKey = @{}
    foreach ($Dev in $Index.Devices) {
        foreach ($N in @(ConvertTo-AgentList $Dev.Node.Neighbors)) {
            $LocalPort = Get-AgentPortBase ([string]$N.LocalPort)
            $RemotePort = Get-AgentKnown $N.RemotePort
            if ($RemotePort) { $RemotePort = Get-AgentPortBase ([string]$RemotePort) }
            $Far = Resolve-AgentNeighborDevice -Index $Index -Neighbor $N
            if ($null -eq $Far -or $Far.Id -eq $Dev.Id) {
                if ($null -eq $Far) { $Dev.ExternalNeighbors.Add($N) }
                continue
            }
            if ($Dev.Id -lt $Far.Id) { $Key = "$($Dev.Id)|$LocalPort|$($Far.Id)|$RemotePort" } else { $Key = "$($Far.Id)|$RemotePort|$($Dev.Id)|$LocalPort" }
            $Link = $ByKey[$Key]
            if ($null -eq $Link) {
                # The far end may name the port differently (or not at all) - pair a one-sided record.
                foreach ($Cand in $Far.Links) {
                    if ($Cand.A.Id -eq $Far.Id -and $Cand.B.Id -eq $Dev.Id -and $null -eq $Cand.FromB -and $Cand.BPort -eq $LocalPort) { $Link = $Cand; break }
                    if ($Cand.B.Id -eq $Far.Id -and $Cand.A.Id -eq $Dev.Id -and $null -eq $Cand.FromA -and $Cand.APort -eq $LocalPort) { $Link = $Cand; break }
                }
            }
            if ($null -eq $Link) {
                $Link = @{ A = $Dev; APort = $LocalPort; B = $Far; BPort = $RemotePort; FromA = $N; FromB = $null }
                $ByKey[$Key] = $Link
                $Index.Links.Add($Link)
                $Dev.Links.Add($Link)
                $Far.Links.Add($Link)
            } elseif ($Link.A.Id -eq $Dev.Id) {
                if ($null -eq $Link.FromA) { $Link.FromA = $N }
                if (-not $Link.APort) { $Link.APort = $LocalPort }
            } else {
                if ($null -eq $Link.FromB) { $Link.FromB = $N }
                if (-not $Link.BPort) { $Link.BPort = $LocalPort }
            }
        }
    }
    foreach ($Link in $Index.Links) {
        foreach ($Side in @(@($Link.A, $Link.APort), @($Link.B, $Link.BPort))) {
            if (-not $Side[1]) { continue }
            [void]$Side[0].UplinkPorts.Add($Side[1])
            [void]$Side[0].UplinkPorts.Add((Get-AgentLogicalPort -Dev $Side[0] -Port $Side[1]))
        }
    }
    foreach ($Dev in $Index.Devices) {
        foreach ($N in $Dev.ExternalNeighbors) {
            # An unscanned neighbor that is itself a switch/router still makes this an uplink.
            if ([string]$N.Description -match '(?i)juniper|cisco|arista|aruba|switch|router|ex\d{4}|qfx') {
                $P = Get-AgentPortBase ([string]$N.LocalPort)
                [void]$Dev.UplinkPorts.Add($P)
                [void]$Dev.UplinkPorts.Add((Get-AgentLogicalPort -Dev $Dev -Port $P))
            }
        }
        foreach ($I in $Dev.Ifaces) {
            if ([string]$I.Port -match '^ae\d+$') { [void]$Dev.UplinkPorts.Add([string]$I.Port) }
            if ($I.Bundle -and $Dev.UplinkPorts.Contains([string]$I.Bundle)) { [void]$Dev.UplinkPorts.Add([string]$I.Port) }
        }
    }
    return $Index
}

function Get-AgentDisplayName {
    param($Index, $Dev)
    if ($null -eq $Dev) { return $null }
    if ($Index.DomainSuffix -and $Dev.Name.EndsWith($Index.DomainSuffix)) { return $Dev.Name.Substring(0, $Dev.Name.Length - $Index.DomainSuffix.Length) }
    return $Dev.Name
}

# EVERY device whose management IP, any interface address, hostname, short name or serial equals
# -Query (case-insensitive) - no wildcard, no substring. The By* dictionaries keep only the first
# device per key, so a duplicate hostname or a shared (VRRP/anycast) address would silently pick one;
# this walks all devices instead, so the caller can see the ambiguity.
function Find-AgentDeviceExact {
    param($Index, [string]$Query)
    $Q = ([string]$Query).Trim()
    if (-not $Q) { return }
    foreach ($D in $Index.Devices) {
        $Hit = ([string]$D.IP -ieq $Q) -or ($D.Name -and [string]$D.Name -ieq $Q) -or ($D.Short -and [string]$D.Short -ieq $Q)
        if (-not $Hit) { foreach ($A in @($D.Addresses)) { if ([string]$A -ieq $Q) { $Hit = $true; break } } }
        if (-not $Hit) { foreach ($S in @($D.Serials)) { if ([string]$S -ieq $Q) { $Hit = $true; break } } }
        if ($Hit) { $D }
    }
}

# Exact IP / hostname / short name / serial first (ALL exact matches - more than one means the query
# is ambiguous, and the caller says so), then wildcard (-like) or substring. An IPv4 query never
# falls back to a substring: 10.0.0.1 must not find 10.0.0.15.
function Find-AgentDevice {
    param($Index, [string]$Query)
    $Q = $Query.Trim()
    if (-not $Q) { return }
    $L = $Q.ToLowerInvariant()
    if ($Q -match '[\*\?]') {
        foreach ($D in $Index.Devices) {
            $Hit = ($D.Name -like $Q) -or ($D.Short -like $Q) -or ($D.IP -like $Q)
            if (-not $Hit) { foreach ($S in $D.Serials) { if ($S -like $Q) { $Hit = $true } } }
            if ($Hit) { $D }
        }
        return
    }
    $Exact = @(Find-AgentDeviceExact -Index $Index -Query $Q)
    if ($Exact.Count -gt 0) { return $Exact }
    if (Test-AgentIPv4 $Q) { return }
    foreach ($D in $Index.Devices) { if ($D.Name -and $D.Name.ToLowerInvariant().Contains($L)) { $D } }
}

function Test-AgentLinkBlocked {
    param($Link)
    foreach ($Side in @(@($Link.A, $Link.APort), @($Link.B, $Link.BPort))) {
        if (-not $Side[1]) { continue }
        $I = Get-AgentInterface -Dev $Side[0] -Port $Side[1]
        $LI = Get-AgentInterface -Dev $Side[0] -Port (Get-AgentLogicalPort -Dev $Side[0] -Port $Side[1])
        if ($I -and $I.Link -eq 'down') { return $true }
        if ($LI -and $LI.STP -eq 'BLK') { return $true }
        if ($I -and $I.STP -eq 'BLK') { return $true }
    }
    return $false
}

# BFS over LLDP links. Tries forwarding links first (the path traffic actually takes); falls back to
# any link, and says so. Returns @{ Found; Steps; UsedBlockedLinks }.
function Find-AgentPath {
    param($Index, $FromDev, $ToDev)
    if ($null -eq $FromDev -or $null -eq $ToDev) { return @{ Found = $false; Steps = @(); UsedBlockedLinks = $false } }
    if ($FromDev.Id -eq $ToDev.Id) { return @{ Found = $true; Steps = @(); UsedBlockedLinks = $false } }
    foreach ($AllowBlocked in @($false, $true)) {
        $Prev = @{}
        $Visited = New-Object 'System.Collections.Generic.HashSet[int]'
        [void]$Visited.Add($FromDev.Id)
        $Queue = New-Object System.Collections.Generic.Queue[object]
        $Queue.Enqueue($FromDev)
        $Done = $false
        while ($Queue.Count -gt 0 -and -not $Done) {
            $Cur = $Queue.Dequeue()
            $Ordered = @($Cur.Links | Sort-Object -Property @{ Expression = { if ($_.A.Id -eq $Cur.Id) { $_.B.Id } else { $_.A.Id } } }, @{ Expression = { [int](Test-AgentLinkBlocked $_) } })
            foreach ($L in $Ordered) {
                $Other = if ($L.A.Id -eq $Cur.Id) { $L.B } else { $L.A }
                if ($Visited.Contains($Other.Id)) { continue }
                if (-not $AllowBlocked -and (Test-AgentLinkBlocked $L)) { continue }
                [void]$Visited.Add($Other.Id)
                $Prev[$Other.Id] = @{ From = $Cur; Link = $L }
                if ($Other.Id -eq $ToDev.Id) { $Done = $true; break }
                $Queue.Enqueue($Other)
            }
        }
        if ($Done) {
            $Steps = New-Object System.Collections.Generic.List[object]
            $Cur = $ToDev
            while ($Cur.Id -ne $FromDev.Id) {
                $P = $Prev[$Cur.Id]
                $L = $P.Link
                if ($L.A.Id -eq $P.From.Id) { $FP = $L.APort; $TP = $L.BPort } else { $FP = $L.BPort; $TP = $L.APort }
                $Steps.Insert(0, @{ From = $P.From; FromPort = $FP; To = $Cur; ToPort = $TP; Link = $L })
                $Cur = $P.From
            }
            return @{ Found = $true; Steps = $Steps.ToArray(); UsedBlockedLinks = $AllowBlocked }
        }
    }
    return @{ Found = $false; Steps = @(); UsedBlockedLinks = $false }
}

# Where is the default gateway for this device? Returns @{ Target; Method; NextHop; Note }.
function Resolve-AgentGatewayTarget {
    param($Index, $Dev)
    $Route = $Dev.Node.DefaultRoute
    $NextHop = Get-AgentKnown $Route.NextHop
    if (-not $NextHop) {
        $Gw = Get-AgentKnown $Dev.Node.Gateway
        if ($Gw -and (Test-AgentIPv4 ([string]$Gw))) { $NextHop = [string]$Gw }
    }
    if ($NextHop -and $Index.ByIp.ContainsKey([string]$NextHop)) {
        $T = $Index.ByIp[[string]$NextHop]
        return @{ Target = $T; Method = 'device-owns-next-hop'; NextHop = $NextHop; Note = "Scanned device $($T.Name) owns the default next hop $NextHop." }
    }
    if ($NextHop) {
        foreach ($D in $Index.Devices) {
            foreach ($U in $D.L3Units) {
                if ($U.Parent -match '^(irb|vlan)$' -and (Test-AgentIpInCidr -IP $NextHop -Cidr ([string]$U.LocalAddress))) {
                    return @{ Target = $D; Method = 'device-routes-next-hop-subnet'; NextHop = $NextHop; Note = "$($D.Name) has $($U.Parent).$($U.Unit) $($U.LocalAddress), the subnet of next hop $NextHop." }
                }
            }
        }
    }
    # The router is outside the scanned fleet: walk toward the STP root bridge, which in a campus is
    # the core/distribution layer the router hangs off.
    $Bridge = @(ConvertTo-AgentList $Dev.Node.StpBridge) | Select-Object -First 1
    if ($Bridge -and $Bridge.RootId) {
        $RootMac = ([string]$Bridge.RootId) -replace '^\d+\.', ''
        foreach ($D in $Index.Devices) {
            foreach ($B in @(ConvertTo-AgentList $D.Node.StpBridge)) {
                if ($B.BridgeId -and ((([string]$B.BridgeId) -replace '^\d+\.', '') -eq $RootMac)) {
                    $What = if ($NextHop) { "No scanned switch owns next hop $NextHop" } else { 'This device has no parsed default route' }
                    return @{ Target = $D; Method = 'stp-root-bridge'; NextHop = $NextHop; Note = "$What; path is traced toward the STP root bridge $($D.Name) ($($Bridge.Scope)), where the routed gateway normally attaches. Check that the router/firewall beyond it answers for the next hop." }
                }
            }
        }
    }
    return @{ Target = $null; Method = 'unresolved'; NextHop = $NextHop; Note = 'Could not identify a scanned device toward the gateway (no device owns the next hop, and the STP root bridge is not a scanned device).' }
}

# ------------------------------------------------------------------------------------------------
# Port views
# ------------------------------------------------------------------------------------------------

function Format-AgentVlanMembership {
    param($Iface)
    foreach ($V in @(ConvertTo-AgentList $Iface.Vlans)) {
        $Tag = if ($null -ne $V.Tag) { [string]$V.Tag } else { '?' }
        $TU = if ($V.Tagged -eq $true) { 'T' } elseif ($V.Tagged -eq $false) { 'U' } else { '?' }
        "$($V.Name)($Tag,$TU,$($V.Mode))"
    }
}

function Get-AgentPortSummary {
    param($Dev, $Iface)
    $I = $Iface
    $Port = [string]$I.Port
    $Scope = $null; $Role = $null
    $Stp = $I.StpDetail
    if ($Stp) {
        $E = Get-AgentJsonEntries $Stp
        if ($E -and $E.Count -gt 0) { $Role = $E[0][1].Role }
    }
    $Dot1x = @(foreach ($D in @(ConvertTo-AgentList $I.Dot1x)) {
        if (-not ($D.State -or $D.User -or $D.MacAddress)) { continue }
        $Bits = @("$($D.State)")
        if ($D.User) { $Bits += "user=$($D.User)" }
        if ($D.MacAddress) { $Bits += "mac=$($D.MacAddress)" }
        if ($D.AuthenticatedVlan) { $Bits += "vlan=$($D.AuthenticatedVlan)" }
        if ($D.GuestVlan) { $Bits += "guestVlanConfigured=$($D.GuestVlan)" }
        $Bits -join ' '
    })
    $LldpText = @(foreach ($N in @(ConvertTo-AgentList $Dev.Node.Neighbors)) { if ((Get-AgentPortBase ([string]$N.LocalPort)) -eq $Port) { "$($N.Hostname):$($N.RemotePort)" } })
    $MedText = @(foreach ($N in @(ConvertTo-AgentList $Dev.Node.MedNeighbors)) { if ((Get-AgentPortBase ([string]$N.LocalPort)) -eq $Port) { "$($N.Hostname) ($($N.Description); $($N.Manufacturer) $($N.ModelName))" } })
    $MacCount = $null
    if ($Dev.Captured.Contains('MAC_TABLE')) { $MacCount = 0; if ($Dev.MacCount.ContainsKey($Port)) { $MacCount = $Dev.MacCount[$Port] } }
    $Clients = 0
    if ($Dev.ClientCount.ContainsKey($Port)) { $Clients = $Dev.ClientCount[$Port] }
    $Crc = $null
    if ($I.MacStatistics) { $CrcRow = $I.MacStatistics.'CRC/Align errors'; if ($CrcRow) { $Crc = $CrcRow.Receive } }
    $Fec = $null
    if ($I.FecStatistics) { $FecRow = $I.FecStatistics.'FEC Uncorrected Errors'; if ($FecRow) { $Fec = $FecRow.Errors } }
    $InE = $I.InputErrors; $OutE = $I.OutputErrors
    $Row = [ordered]@{
        port = $Port; admin = $I.Admin; link = $I.Link; desc = (Get-AgentKnown $I.Desc)
        speed = (Get-AgentFirstValue @($I.SpeedNegotiated, $I.SpeedConfigured)); duplex = (Get-AgentFirstValue @($I.DuplexNegotiated, $I.Duplex))
        autoneg = $I.AutoNegotiation; negotiation = $I.NegotiationStatus; mtu = $I.Mtu; media = $I.MediaType
        stp = $I.STP; stpRole = $Role
        vlans = (@(Format-AgentVlanMembership $I) -join ' ')
        bundle = $I.Bundle; bundleMembers = (@(ConvertTo-AgentList $I.BundleMembers) -join ' ')
        uplink = $Dev.UplinkPorts.Contains($Port)
        lastFlappedSeconds = $I.LastFlappedSeconds; carrierTransitions = $I.CarrierTransitions
        inErrors = $(if ($InE) { $InE.Errors } else { $null }); inDrops = $(if ($InE) { $InE.Drops } else { $null })
        framingErrors = $(if ($InE) { $InE.'Framing errors' } else { $null }); crcErrors = $Crc; fecUncorrected = $Fec
        outErrors = $(if ($OutE) { $OutE.Errors } else { $null }); outDrops = $(if ($OutE) { $OutE.Drops } else { $null })
        inBps = $I.InputBps; outBps = $I.OutputBps
        alarms = $I.ActiveAlarms; defects = $I.ActiveDefects; remoteFault = $I.RemoteFault
        bpduError = $I.BpduError; loopDetectError = $I.LoopDetectPduError
        poe = (Get-AgentKnown $I.PoE); poeAdmin = $I.PoeAdminStatus; poeOper = $I.PoeOperStatus; poeMax = $I.PoeMaxPower; poeUsed = $I.PoePowerConsumption; poeClass = $I.PoeClass
        dot1x = ($Dot1x -join ' | ')
        clients = $Clients; macs = $MacCount
        lldp = ($LldpText -join ' | '); med = ($MedText -join ' | ')
    }
    foreach ($K in @('vlans', 'bundleMembers', 'dot1x', 'lldp', 'med')) { if ($Row[$K] -eq '') { $Row[$K] = $null } }
    return $Row
}

# ------------------------------------------------------------------------------------------------
# Heuristic findings
# ------------------------------------------------------------------------------------------------

function New-AgentFinding {
    param([string]$Severity, [string]$Code, $Device, [string]$Port, [string]$Message, $Evidence)
    return [ordered]@{ severity = $Severity; code = $Code; device = $Device; port = $Port; message = $Message; evidence = $Evidence }
}

function Test-AgentNoneish {
    param($Value)
    if ($null -eq $Value) { return $true }
    $S = ([string]$Value).Trim()
    return ($S -eq '' -or $S -eq 'None' -or $S -eq 'Unknown' -or $S -eq 'none')
}

function Get-AgentInterfaceFindings {
    param($Dev, $Iface, [switch]$Selected)
    $I = $Iface
    $Name = $Dev.Name
    $Port = [string]$I.Port
    $Uplink = $Dev.UplinkPorts.Contains($Port)
    if (-not (Test-AgentNoneish $I.BpduError)) { New-AgentFinding 'high' 'bpdu-error' $Name $Port "BPDU error state '$($I.BpduError)' - BPDU protection has likely err-disabled this port (a switch or looped device was plugged in)." @{ BpduError = $I.BpduError; Link = $I.Link } }
    if (-not (Test-AgentNoneish $I.LoopDetectPduError)) { New-AgentFinding 'high' 'loop-detect-error' $Name $Port "Loop-detect PDU error '$($I.LoopDetectPduError)' - a physical loop was detected and the port is likely blocked." @{ LoopDetectPduError = $I.LoopDetectPduError } }
    if (-not (Test-AgentNoneish $I.EthernetSwitchingError)) { New-AgentFinding 'medium' 'ethernet-switching-error' $Name $Port "Ethernet-switching error '$($I.EthernetSwitchingError)' (e.g. MAC limit / storm control / port security shutdown)." @{ EthernetSwitchingError = $I.EthernetSwitchingError } }
    if (-not (Test-AgentNoneish $I.MacRewriteError)) { New-AgentFinding 'medium' 'mac-rewrite-error' $Name $Port "MAC rewrite error '$($I.MacRewriteError)'." @{ MacRewriteError = $I.MacRewriteError } }

    $Oper = [string]$I.PoeOperStatus
    if ($Oper -match '(?i)fault|denied|overload|error|short') { New-AgentFinding 'high' 'poe-fault' $Name $Port "PoE operational status '$Oper' - the powered device is not being powered." @{ PoeOperStatus = $I.PoeOperStatus; PoeAdminStatus = $I.PoeAdminStatus; PoePowerConsumption = $I.PoePowerConsumption; PoeMaxPower = $I.PoeMaxPower } }
    $HasMed = $false
    foreach ($N in @(ConvertTo-AgentList $Dev.Node.MedNeighbors)) { if ((Get-AgentPortBase ([string]$N.LocalPort)) -eq $Port) { $HasMed = $true } }
    if ([string]$I.PoeAdminStatus -match '(?i)disabled' -and ($HasMed -or ($Dev.ClientCount.ContainsKey($Port)))) { New-AgentFinding 'medium' 'poe-disabled-with-endpoint' $Name $Port 'PoE is administratively disabled on a port with an endpoint (a phone/AP/camera may need power).' @{ PoeAdminStatus = $I.PoeAdminStatus; LldpMed = $HasMed } }
    $Used = ConvertTo-AgentNumber $I.PoePowerConsumption
    $Max = ConvertTo-AgentNumber $I.PoeMaxPower
    if ($null -ne $Used -and $null -ne $Max -and $Max -gt 0 -and $Used -ge (0.98 * $Max)) { New-AgentFinding 'info' 'poe-at-limit' $Name $Port "PoE draw $($I.PoePowerConsumption) is at the port limit $($I.PoeMaxPower) (with LLDP power negotiation the limit IS the device's own request, so this is usually normal)." @{ PoePowerConsumption = $I.PoePowerConsumption; PoeMaxPower = $I.PoeMaxPower; PoeClass = $I.PoeClass } }

    foreach ($D in @(ConvertTo-AgentList $I.Dot1x)) {
        $St = [string]$D.State
        # Held is the quiet period after ANY failed attempt (wrong password, unknown BYOD device), and
        # Connecting/Failed are a supplicant mid-way or refused. Per port that is routine; many ports at
        # once on one switch is not, and Get-AgentDeviceFindings reports that (dot1x-widespread-failure).
        if ($St -and $St -notmatch '^(?i)(authenticated|initialize|initializing|disabled|)$') {
            New-AgentFinding 'info' 'dot1x-not-authenticated' $Name $Port "802.1X state '$St' for user '$($D.User)' mac $($D.MacAddress) - this supplicant is not authorized (routine for one port: a failed login or an unknown device; see dot1x-widespread-failure for a switch-wide pattern)." @{ State = $D.State; User = $D.User; MacAddress = $D.MacAddress; AuthenticatedVlan = $D.AuthenticatedVlan; GuestVlan = $D.GuestVlan }
        }
        # GuestVlan alone is configuration; the client is IN it when it was authorized into that VLAN.
        if ($D.GuestVlan -and $D.AuthenticatedVlan -and [string]$D.AuthenticatedVlan -eq [string]$D.GuestVlan) { New-AgentFinding 'medium' 'dot1x-guest-vlan' $Name $Port "802.1X placed client $($D.MacAddress) (user '$($D.User)') in the guest/fallback VLAN '$($D.GuestVlan)' - it failed or skipped authentication and lands in a restricted VLAN." @{ State = $D.State; User = $D.User; MacAddress = $D.MacAddress; AuthenticatedVlan = $D.AuthenticatedVlan; GuestVlan = $D.GuestVlan } }
    }

    if ($I.Link -eq 'up') {
        $InE = $I.InputErrors; $OutE = $I.OutputErrors
        $InErr = $(if ($InE) { $InE.Errors } else { $null })
        $OutErr = $(if ($OutE) { $OutE.Errors } else { $null })
        $Crc = $null; $RxFrames = $null
        if ($I.MacStatistics -and $I.MacStatistics.'CRC/Align errors') { $Crc = $I.MacStatistics.'CRC/Align errors'.Receive }
        if ($I.MacStatistics -and $I.MacStatistics.'Total packets') { $RxFrames = ConvertTo-AgentNumber $I.MacStatistics.'Total packets'.Receive }
        $Framing = $(if ($InE) { $InE.'Framing errors' } else { $null })
        # Error counters are cumulative since boot or the last clear: a cable reseated months ago keeps
        # its count forever. They are info here; Add-AgentHistoryToDump raises one to medium when the
        # counter grew between snapshots. A single snapshot only rates medium when errors are a large
        # share of everything received.
        $Since = if (Get-AgentKnown $I.StatisticsLastCleared) { "since $($I.StatisticsLastCleared)" } else { 'since boot/clear' }
        $Worst = 0
        foreach ($X in @($InErr, $Crc, $Framing)) { $Xn = ConvertTo-AgentNumber $X; if ($null -ne $Xn -and $Xn -gt $Worst) { $Worst = $Xn } }
        if ($Worst -gt 0) {
            $Ratio = if ($null -ne $RxFrames -and $RxFrames -gt 0) { $Worst / $RxFrames } else { $null }
            $Heavy = ($null -ne $Ratio -and $Ratio -ge 0.001 -and $Worst -ge 100)
            $Sev = if ($Heavy) { 'medium' } else { 'info' }
            $RateText = if ($null -ne $Ratio) { " = $([math]::Round($Ratio * 100, 4))% of $RxFrames received frames" } else { '' }
            $Tail = if ($Heavy) { 'The error share is high enough to matter even without a trend; suspect cabling, optics, or a duplex mismatch.' } else { 'Not evidence of a CURRENT fault by itself: compare with an older snapshot (history-errors-rising) before acting.' }
            New-AgentFinding $Sev 'input-errors' $Name $Port "Input errors cumulative $Since (errors=$InErr, CRC/align=$Crc, framing=$Framing$RateText). $Tail" @{ cumulative = $true; statisticsLastCleared = $I.StatisticsLastCleared; InputErrors = $InE; CrcAlign = $Crc; receivedFrames = $RxFrames }
        }
        if ($null -ne $OutErr -and $OutErr -gt 0) { New-AgentFinding 'info' 'output-errors' $Name $Port "Output errors cumulative $Since (errors=$OutErr). Compare with an older snapshot before acting." @{ cumulative = $true; statisticsLastCleared = $I.StatisticsLastCleared; OutputErrors = $OutE } }
        if ($Selected -and $OutE -and $null -ne $OutE.Drops -and $OutE.Drops -gt 0) { New-AgentFinding 'info' 'output-drops' $Name $Port "Output drops=$($OutE.Drops): congestion/queue drops, not a physical error." @{ Drops = $OutE.Drops } }
        $Duplex = Get-AgentFirstValue @($I.DuplexNegotiated, $I.Duplex)
        if ([string]$Duplex -match '(?i)half') { New-AgentFinding 'medium' 'half-duplex-up' $Name $Port "Link is up at half duplex ($Duplex) - likely an autonegotiation/duplex mismatch with the endpoint." @{ Duplex = $I.Duplex; DuplexNegotiated = $I.DuplexNegotiated; AutoNegotiation = $I.AutoNegotiation; Speed = (Get-AgentFirstValue @($I.SpeedNegotiated, $I.SpeedConfigured)) } }
        if ([string]$I.NegotiationStatus -match '(?i)incomplete') { New-AgentFinding 'medium' 'autoneg-incomplete-up' $Name $Port 'Autonegotiation incomplete on an UP link (on a down copper port this is normal noise).' @{ NegotiationStatus = $I.NegotiationStatus; AutoNegotiation = $I.AutoNegotiation } }
        if (-not (Test-AgentNoneish $I.ActiveAlarms) -or -not (Test-AgentNoneish $I.ActiveDefects)) { New-AgentFinding 'medium' 'link-alarm-on-up-port' $Name $Port "Active alarms/defects '$($I.ActiveAlarms)'/'$($I.ActiveDefects)' on an UP port." @{ ActiveAlarms = $I.ActiveAlarms; ActiveDefects = $I.ActiveDefects } }
        # The Link-level 'Remote fault' value is the CONFIGURED remote-fault option (Online/Offline), not a
        # detected fault, so it is context only.
        if ($I.RemoteFault -and $I.RemoteFault -ne 'Online') { New-AgentFinding 'info' 'remote-fault' $Name $Port "Remote-fault option is '$($I.RemoteFault)' (this is the configured link-level option, not a detected far-end fault)." @{ RemoteFault = $I.RemoteFault } }
        # An access port going down/up within a day is usually just an endpoint sleeping or rebooting;
        # an uplink doing it is not.
        if ($null -ne $I.LastFlappedSeconds -and $I.LastFlappedSeconds -lt 86400) {
            if ($Uplink) { New-AgentFinding 'medium' 'flapped-recently' $Name $Port "Uplink last changed state $([int]$I.LastFlappedSeconds)s before capture (within 24h). Carrier transitions: $($I.CarrierTransitions)." @{ LastFlappedSeconds = $I.LastFlappedSeconds; CarrierTransitions = $I.CarrierTransitions } }
            elseif ($Selected) { New-AgentFinding 'info' 'edge-flapped-recently' $Name $Port "Link last changed state $([int]$I.LastFlappedSeconds)s before capture (an endpoint powering off/on is normal; repeated flaps are not - compare carrierTransitions in history). Carrier transitions: $($I.CarrierTransitions)." @{ LastFlappedSeconds = $I.LastFlappedSeconds; CarrierTransitions = $I.CarrierTransitions } }
        }
        if ($I.STP -eq 'BLK' -and -not $Uplink) { New-AgentFinding 'medium' 'stp-blocking-edge-port' $Name $Port 'STP is BLOCKING an up port with no switch neighbor - a client here cannot pass traffic (look for a loop or rogue switch).' @{ STP = $I.STP; StpDetail = $I.StpDetail } }
        elseif ($I.STP -and $I.STP -notmatch '^(FWD|BLK|Unknown)$') { New-AgentFinding 'medium' 'stp-not-forwarding' $Name $Port "STP state '$($I.STP)' on an up port - not converged (learning/listening/discarding)." @{ STP = $I.STP; StpDetail = $I.StpDetail } }
        elseif ($I.STP -eq 'BLK' -and $Uplink -and $Selected) { New-AgentFinding 'info' 'stp-blocking-uplink' $Name $Port 'STP is blocking this uplink (normal for a redundant ALT/BKUP link; abnormal if it is the only uplink).' @{ StpDetail = $I.StpDetail } }
        # Link bring-up and optic insertion add to both, so a non-zero cumulative value is context only.
        if ($I.FecStatistics -and $I.FecStatistics.'FEC Uncorrected Errors' -and $I.FecStatistics.'FEC Uncorrected Errors'.Errors -gt 0) { New-AgentFinding 'info' 'fec-uncorrected' $Name $Port "FEC uncorrected errors cumulative $Since ($($I.FecStatistics.'FEC Uncorrected Errors'.Errors)); every link bring-up adds some. A count that grows between snapshots points at optics/fiber." @{ cumulative = $true; FecStatistics = $I.FecStatistics } }
        if ($I.PcsStatistics -and $I.PcsStatistics.'Bit errors' -and $I.PcsStatistics.'Bit errors'.Seconds -gt 0) { New-AgentFinding 'info' 'pcs-bit-errors' $Name $Port "PCS bit-error seconds cumulative $Since ($($I.PcsStatistics.'Bit errors'.Seconds)); every link bring-up or far-end reboot adds some. A count that grows between snapshots points at optics/fiber." @{ cumulative = $true; PcsStatistics = $I.PcsStatistics } }
        if ($null -ne $I.InputBytes -and $null -ne $I.OutputBytes -and $I.InputBytes -eq 0 -and $I.OutputBytes -gt 0 -and -not $Uplink) { New-AgentFinding 'info' 'transmit-only' $Name $Port 'Port transmits but has never received a byte - the endpoint may be powered off, misconfigured, or the cable is one-way.' @{ InputBytes = $I.InputBytes; OutputBytes = $I.OutputBytes } }
        $PortVlans = @(ConvertTo-AgentList $I.Vlans)
        if ($PortVlans.Count -gt 0) {
            $Use = Get-AgentVlanUse $Dev
            $PortKeys = @{}
            foreach ($V in $PortVlans) { $K = Get-AgentVlanKey $V.Name $V.Tag $Use.TagByName; if ($K) { $PortKeys[$K] = $true } }
            # RADIUS can place a client in a VLAN the port is not statically a member of.
            foreach ($D in @(ConvertTo-AgentList $I.Dot1x)) { $K = Get-AgentVlanKey $D.AuthenticatedVlan $null $Use.TagByName; if ($K) { $PortKeys[$K] = $true } }
            foreach ($C in @(ConvertTo-AgentList $Dev.Node.Clients)) {
                if ((Get-AgentPortBase ([string]$C.Port)) -ne $Port) { continue }
                $K = Get-AgentVlanKey $C.VLAN_Name $C.VLAN_Tag $Use.TagByName
                if ($K -and -not $PortKeys.ContainsKey($K)) {
                    New-AgentFinding 'medium' 'client-vlan-not-on-port' $Name $Port "Client $($C.MAC) was learned in VLAN '$($C.VLAN_Name)' but neither the port's VLAN membership nor an 802.1X-assigned VLAN includes it." @{ ClientVlan = $C.VLAN_Name; ClientVlanTag = $C.VLAN_Tag; PortVlans = (@(Format-AgentVlanMembership $I) -join ' ') }
                }
            }
        }
    } elseif ($Selected -and $I.Admin -eq 'up' -and $I.Link -eq 'down') {
        New-AgentFinding 'info' 'link-down' $Name $Port 'Port is admin-up but link-down (no device, unplugged, or bad cable). A LINK alarm, half-duplex and negotiation-incomplete on a down copper port are expected noise.' @{ Desc = $I.Desc; LastFlappedSeconds = $I.LastFlappedSeconds }
    } elseif ($Selected -and $I.Admin -eq 'down') {
        New-AgentFinding 'medium' 'admin-down' $Name $Port 'Port is administratively disabled.' @{ Admin = $I.Admin }
    }
}

# Major alarms are high and Minor ones info, except: a known standing/informational alarm is info
# whatever its class, and a Minor alarm naming failing hardware (fan, PSU, temperature) is medium.
function Get-AgentChassisAlarmSeverity {
    param($Alarm, $Alarms)
    $Desc = [string]$Alarm.Description
    if ($Desc -match '(?i)management ethernet.*(link down|down)|licen[cs]e|not supported|rescue configuration|boot from backup|backup root|recovery snapshot|autorecovery|loopback') { return 'info' }
    if ($Desc -match '(?i)^(PEM|PSU|Power Supply)\s*\d*.*(not present|removed|absent|not powered)') {
        # On a single-PSU design the empty slot alarms forever. Several PSU alarms at once are not that.
        $Others = @(ConvertTo-AgentList $Alarms | Where-Object { [string]$_.Description -match '(?i)^(PEM|PSU|Power Supply)' })
        if ($Others.Count -gt 1) { return 'high' }
        if ($Desc -match '(?i)not powered') { return 'medium' }
        return 'info'
    }
    if ([string]$Alarm.Class -match '(?i)major') { return 'high' }
    if ($Desc -match '(?i)fan|pem|psu|power supply|temperature|over ?temp|fpc .*(fail|offline)|failure|failed') { return 'medium' }
    return 'info'
}

function Get-AgentDeviceFindings {
    param($Index, $Dev)
    $N = $Dev.Node
    $Name = $Dev.Name
    if ($N.ScanStatus -and $N.ScanStatus -ne 'Ok') {
        $Note = if ($N.ScanStatus -eq 'AuthFailed') { ' (AuthFailed means the device WAS reachable over SSH; only the login failed)' } else { '' }
        $StatusHelp = $null
        if (Get-Command -Name Get-JunosScanStatusHelp -ErrorAction SilentlyContinue) { $StatusHelp = Get-JunosScanStatusHelp -Status ([string]$N.ScanStatus) }
        $Meaning = if ($StatusHelp -and -not $Note) { " ($($StatusHelp.Summary))" } else { '' }
        $Next = if ($StatusHelp -and $StatusHelp.NextStep) { " Next step for the operator: $($StatusHelp.NextStep)" } else { '' }
        $Detail = if ($N.ScanError) { " Scan error: $($N.ScanError)" } else { '' }
        New-AgentFinding 'high' 'scan-not-ok' $Name $null "Scan status '$($N.ScanStatus)'$Note$Meaning - its data in this snapshot is missing or partial.$Detail$Next" @{ ScanStatus = $N.ScanStatus; ScanError = $N.ScanError }
    }
    foreach ($A in @(ConvertTo-AgentList $N.Alarms)) {
        $Sev = Get-AgentChassisAlarmSeverity -Alarm $A -Alarms $N.Alarms
        $Note = if ($Sev -eq 'info') { ' Usually a standing, informational alarm (unused management port, single-PSU design, licence or boot-media notice).' } else { '' }
        New-AgentFinding $Sev 'chassis-alarm' $Name $null "Chassis alarm [$($A.Class)] $($A.Description) since $($A.Time).$Note" $A
    }
    foreach ($M in @(ConvertTo-AgentList $N.StackMembers)) {
        if ($M.Status -and $M.Status -ne 'Prsnt') { New-AgentFinding 'high' 'stack-member-not-present' $Name $null "Virtual-chassis member FPC $($M.FPC) status '$($M.Status)' (its ports are gone)." $M }
    }
    $Errs = Get-AgentJsonEntries $N.SectionErrors
    if ($Errs) { foreach ($E in $Errs) { New-AgentFinding 'info' 'section-error' $Name $null "Capture section $($E[0]) returned an error: $($E[1])" $null } }
    if ($null -ne $N.UptimeSeconds -and $N.UptimeSeconds -lt 86400) { New-AgentFinding 'medium' 'recently-rebooted' $Name $null "Device booted $([int]$N.UptimeSeconds)s before capture (Uptime $($N.Uptime))." @{ UptimeSeconds = $N.UptimeSeconds; Uptime = $N.Uptime } }
    foreach ($B in @(ConvertTo-AgentList $N.StpBridge)) {
        # A topology change floods the whole tree, and every non-edge port coming up (a user plugging
        # in) makes one, so a recent one is context; a fast-growing count between snapshots is not.
        if ($null -ne $B.TimeSinceLastChangeSeconds -and $B.TimeSinceLastChangeSeconds -lt 3600) { New-AgentFinding 'info' 'stp-recent-topology-change' $Name $null "STP topology change $($B.TimeSinceLastChangeSeconds)s before capture in $($B.Scope) (count $($B.TopologyChangeCount)). Any port coming up in the tree causes one; compare the count with an older snapshot before suspecting a loop." $B }
    }
    $Cpu = ConvertTo-AgentNumber $N.MasterCpuUtilization
    if ($null -ne $Cpu -and $Cpu -ge 85) { New-AgentFinding 'medium' 'high-cpu' $Name $null "Routing-engine CPU at $($N.MasterCpuUtilization)." $null }
    $Route = $N.DefaultRoute
    $NextHop = $null
    if ($Route) { $NextHop = Get-AgentKnown $Route.NextHop }
    if ($N.ScanStatus -eq 'Ok' -and -not $NextHop) {
        New-AgentFinding 'info' 'no-default-route' $Name $null "No parsed default route (state '$(if ($Route) { $Route.State } else { $null })'). Normal for a core router that learns routes dynamically; a problem for an access switch's management plane." $Route
    } elseif ($NextHop -and (Test-AgentIPv4 ([string]$NextHop))) {
        $OnLink = $false
        foreach ($U in $Dev.L3Units) { if (Test-AgentIpInCidr -IP ([string]$NextHop) -Cidr ([string]$U.LocalAddress)) { $OnLink = $true } }
        if ($Dev.L3Units.Count -gt 0 -and -not $OnLink) { New-AgentFinding 'medium' 'gateway-off-subnet' $Name $null "Default next hop $NextHop is not inside any of this device's own inet subnets ($(@($Dev.L3Units | ForEach-Object { "$($_.Parent).$($_.Unit)=$($_.LocalAddress)" }) -join ', '))." $Route }
    }
    foreach ($U in $Dev.L3Units) {
        if ($U.Link -ne 'down' -and $U.Admin -ne 'down') { continue }
        $Addr = ([string]$U.LocalAddress).Split('/')[0]
        $Carries = @()
        if ($Dev.IP -and $Addr -eq $Dev.IP) { $Carries += 'the management address' }
        $Egress = if ($N.DefaultRoute) { Get-AgentKnown $N.DefaultRoute.NextHop } else { $null }
        if ($Egress -and (Test-AgentIPv4 ([string]$Egress)) -and (Test-AgentIpInCidr -IP ([string]$Egress) -Cidr ([string]$U.LocalAddress))) { $Carries += 'the default next hop' }
        # Out-of-band and internal units (me0/em0 with no cable, bme/jsrv/em1 chassis-internal, Junos'
        # 128.0.0.x internal range) are down or odd by design, unless they carry the device's own
        # management address or default route.
        if ($Carries.Count -eq 0 -and ([string]$U.Parent -match '^(?i)(me\d|em\d|fxp\d|vme|bme\d|jsrv|lo\d|pime|pimd|dsc|gre|ipip|tap|lsi|mtun)$' -or $Addr -match '^128\.0\.' -or $Addr -match '^169\.254\.')) {
            continue
        }
        if ($Carries.Count -gt 0) { $Sev = 'high' }
        elseif ([string]$U.Parent -match '^(?i)(irb|vlan)$') { $Sev = 'info' }
        else { $Sev = 'medium' }
        $Why = if ($Carries.Count -gt 0) { " It carries $($Carries -join ' and ')." } elseif ($Sev -eq 'info') { ' An irb whose VLAN has no up port on this switch goes down by design.' } else { '' }
        New-AgentFinding $Sev 'routed-unit-down' $Name "$($U.Parent).$($U.Unit)" "L3 unit $($U.Parent).$($U.Unit) ($($U.LocalAddress)) is admin $($U.Admin) / link $($U.Link).$Why" $U
    }
    # One port's failed 802.1X is routine; most of a switch's 802.1X ports failing at once is the
    # pattern of an unreachable RADIUS server.
    $DxTotal = 0; $DxBad = 0
    foreach ($I in $Dev.Ifaces) {
        $States = @(foreach ($D in @(ConvertTo-AgentList $I.Dot1x)) { [string]$D.State })
        $States = @($States | Where-Object { $_ -and $_ -notmatch '^(?i)(initialize|initializing|disabled)$' })
        if ($States.Count -eq 0) { continue }
        $DxTotal++
        if (@($States | Where-Object { $_ -match '^(?i)(held|connecting|failed|authenticating)$' }).Count -gt 0) { $DxBad++ }
    }
    if ($DxBad -ge 5 -and ($DxBad * 2) -gt $DxTotal) {
        New-AgentFinding 'high' 'dot1x-widespread-failure' $Name $null "$DxBad of $DxTotal ports with an 802.1X session are Held/Connecting/Failed - most supplicants on this switch fail at once, which points at RADIUS reachability or the authentication server, not at the clients." @{ failing = $DxBad; withSession = $DxTotal }
    }
    foreach ($Nb in $Dev.ExternalNeighbors) {
        if ($Nb.ManagementIP -or ([string]$Nb.Description -match '(?i)juniper|switch|router')) {
            New-AgentFinding 'info' 'neighbor-not-scanned' $Name (Get-AgentPortBase ([string]$Nb.LocalPort)) "LLDP neighbor $($Nb.Hostname) ($($Nb.ManagementIP)) on this port is not in the snapshot (out of scope, unreachable, or never crawled)." @{ Hostname = $Nb.Hostname; ManagementIP = $Nb.ManagementIP; Description = $Nb.Description; Reachable = $Nb.Reachable }
        }
    }
}

# ---- Which VLANs a device USES, port by port (the trunk comparison in Get-AgentLinkFindings).
#
# A distribution trunk routinely carries far more VLANs than the closet below it needs (`vlan members
# all`, or a long list). Comparing the two ends' sets alone reads every pruned uplink as a fault. What
# separates the fault from the pruning is whether the end that lacks the VLAN has any use for it away
# from this link, so each device's use is indexed by port once and the link check asks "anywhere but
# this link?". Same semantics as the viewer's rules (web-src/rules.js vlanSplit).
#
# The default VLAN (tag 1) is different: on non-ELS platforms every unconfigured port is a member of
# it, so membership is not evidence of use. Only learned traffic in it counts.

function Get-AgentVlanKey {
    param($Name, $Tag, $TagByName)
    if ($null -ne $Tag -and ([string]$Tag) -match '^\d+$') { return "t:$([int]$Tag)" }
    $N = Get-AgentKnown $Name
    if ($N) {
        $L = ([string]$N).ToLowerInvariant()
        if ($TagByName -and $TagByName.ContainsKey($L)) { return "t:$($TagByName[$L])" }
        return "n:$L"
    }
    return $null
}

function Test-AgentDefaultVlanKey {
    param([string]$Key)
    return ($Key -eq 't:1' -or $Key -eq 'n:default')
}

function Add-AgentVlanUse {
    param([hashtable]$Map, [string]$Key, [string]$Port)
    if (-not $Key -or -not $Port) { return }
    if (-not $Map.ContainsKey($Key)) { $Map[$Key] = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
    [void]$Map[$Key].Add($Port)
}

# Cached on the device record: @{ TagByName; Members = key -> ports; Traffic = key -> ports }.
function Get-AgentVlanUse {
    param($Dev)
    if ($Dev.ContainsKey('VlanUse') -and $null -ne $Dev.VlanUse) { return $Dev.VlanUse }
    $N = $Dev.Node
    $TagByName = @{}
    foreach ($V in @(ConvertTo-AgentList $N.Vlans)) {
        if ($V.Name -and $null -ne $V.Tag -and ([string]$V.Tag) -match '^\d+$') { $TagByName[([string]$V.Name).ToLowerInvariant()] = [int]$V.Tag }
    }
    $Members = @{}; $Traffic = @{}
    foreach ($I in $Dev.Ifaces) {
        if (-not $I.Port) { continue }
        foreach ($V in @(ConvertTo-AgentList $I.Vlans)) { Add-AgentVlanUse $Members (Get-AgentVlanKey $V.Name $V.Tag $TagByName) ([string]$I.Port) }
    }
    foreach ($V in @(ConvertTo-AgentList $N.Vlans)) {
        $K = Get-AgentVlanKey $V.Name $V.Tag $TagByName
        foreach ($M in @(ConvertTo-AgentList $V.Interfaces)) { if ($M.Port) { Add-AgentVlanUse $Members $K (Get-AgentPortBase ([string]$M.Port)) } }
    }
    foreach ($R in @(ConvertTo-AgentList $N.MacTable)) {
        $P = if ($R.PhysicalPort) { [string]$R.PhysicalPort } else { Get-AgentPortBase ([string]$R.Interface) }
        Add-AgentVlanUse $Traffic (Get-AgentVlanKey $R.VlanName $R.VlanTag $TagByName) $P
    }
    foreach ($C in @(ConvertTo-AgentList $N.Clients)) {
        Add-AgentVlanUse $Traffic (Get-AgentVlanKey $C.VLAN_Name $C.VLAN_Tag $TagByName) (Get-AgentPortBase ([string]$C.Port))
    }
    $Use = @{ TagByName = $TagByName; Members = $Members; Traffic = $Traffic }
    $Dev.VlanUse = $Use
    return $Use
}

# The ports that ARE this link at one end: the LLDP port, its ae parent, and the ae's members. A
# member's own rows and MACs are the link, not "somewhere else on the device".
function Get-AgentLinkPortSet {
    param($Dev, [string]$Port)
    $Set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $Base = Get-AgentPortBase $Port
    [void]$Set.Add($Base)
    $Logical = Get-AgentLogicalPort -Dev $Dev -Port $Base
    [void]$Set.Add($Logical)
    foreach ($I in $Dev.Ifaces) { if ($I.Bundle -and [string]$I.Bundle -eq $Logical) { [void]$Set.Add([string]$I.Port) } }
    return , $Set
}

function Test-AgentUsedOutside {
    param([hashtable]$Map, [string]$Key, $Exclude)
    if (-not $Map.ContainsKey($Key)) { return $false }
    foreach ($P in $Map[$Key]) { if (-not $Exclude.Contains($P)) { return $true } }
    return $false
}

function Test-AgentVlanUsedElsewhere {
    param($Use, $Exclude, [string]$Key)
    if (Test-AgentUsedOutside $Use.Traffic $Key $Exclude) { return $true }
    if (Test-AgentDefaultVlanKey $Key) { return $false }
    return (Test-AgentUsedOutside $Use.Members $Key $Exclude)
}

# A port the interface listing reports down has no forwarding membership to compare (a dark trunk
# prints no members at all on some releases). Unknown Link is not down.
function Test-AgentPortDown {
    param($Iface)
    if ($null -eq $Iface) { return $false }
    $L = Get-AgentKnown $Iface.Link
    return ($null -ne $L -and [string]$L -ne 'up')
}

# key -> "NAME(tag)" for one logical port's VLAN membership.
function Get-AgentPortVlanKeys {
    param($Dev, $Iface)
    $Use = Get-AgentVlanUse $Dev
    $Out = [ordered]@{}
    foreach ($V in @(ConvertTo-AgentList $Iface.Vlans)) {
        $K = Get-AgentVlanKey $V.Name $V.Tag $Use.TagByName
        if (-not $K -or $Out.Contains($K)) { continue }
        $T = if ($K.StartsWith('t:')) { $K.Substring(2) } else { '?' }
        $Out[$K] = "$($V.Name)($T)"
    }
    return $Out
}

# The VLANs only the far end carries, split three ways from the near end's side. Only a VLAN BOTH
# devices use away from this link is a fault: frames in it exist on both sides and cannot cross. One
# the near device has no use for is pruning; one the far device carries here and uses nowhere else is
# over-trunking. Neither strands anything.
function Split-AgentLinkVlans {
    param($NearDev, [string]$NearPort, $FarDev, [string]$FarPort, $OnlyFarKeys)
    $NearUse = Get-AgentVlanUse $NearDev; $FarUse = Get-AgentVlanUse $FarDev
    $NearEx = Get-AgentLinkPortSet -Dev $NearDev -Port $NearPort
    $FarEx = Get-AgentLinkPortSet -Dev $FarDev -Port $FarPort
    $Split = @{ MissingHere = (New-Object System.Collections.Generic.List[string]); UnusedHere = (New-Object System.Collections.Generic.List[string]); UnusedFar = (New-Object System.Collections.Generic.List[string]) }
    foreach ($K in $OnlyFarKeys) {
        if (-not (Test-AgentVlanUsedElsewhere $NearUse $NearEx $K)) { $Split.UnusedHere.Add($K) }
        elseif (-not (Test-AgentVlanUsedElsewhere $FarUse $FarEx $K)) { $Split.UnusedFar.Add($K) }
        else { $Split.MissingHere.Add($K) }
    }
    return $Split
}

# Cross-checks both ends of one LLDP link.
function Get-AgentLinkFindings {
    param($Index, $Link, $QueryVlans)
    $A = $Link.A; $B = $Link.B
    $Where = "$($A.Name):$($Link.APort) <-> $($B.Name):$($Link.BPort)"
    if ($null -eq $Link.FromA -or $null -eq $Link.FromB) {
        $Silent = if ($null -eq $Link.FromA) { $A.Name } else { $B.Name }
        New-AgentFinding 'info' 'lldp-one-sided' $Silent $null "LLDP link $Where is seen from one end only; $Silent does not report the neighbor (LLDP disabled on that port, or the link is via an unmanaged device)." $null
    }
    if (-not $Link.APort -or -not $Link.BPort) { return }
    $IA = Get-AgentInterface -Dev $A -Port $Link.APort
    $IB = Get-AgentInterface -Dev $B -Port $Link.BPort
    if (-not $IA -or -not $IB) { return }
    if ($null -ne $IA.Mtu -and $null -ne $IB.Mtu -and $IA.Mtu -ne $IB.Mtu) { New-AgentFinding 'medium' 'mtu-mismatch' $A.Name $Link.APort "MTU mismatch on $Where ($($IA.Mtu) vs $($IB.Mtu)) - large frames are dropped one way." @{ AMtu = $IA.Mtu; BMtu = $IB.Mtu } }
    $SA = Get-AgentFirstValue @($IA.SpeedNegotiated, $IA.SpeedConfigured); $SB = Get-AgentFirstValue @($IB.SpeedNegotiated, $IB.SpeedConfigured)
    $NA = ConvertTo-AgentNumber $SA; $NB = ConvertTo-AgentNumber $SB
    if ($IA.Link -eq 'up' -and $IB.Link -eq 'up' -and $null -ne $NA -and $null -ne $NB -and ([string]$SA -notmatch '(?i)auto') -and ([string]$SB -notmatch '(?i)auto')) {
        $Ma = if ([string]$SA -match '(?i)g') { $NA * 1000 } else { $NA }
        $Mb = if ([string]$SB -match '(?i)g') { $NB * 1000 } else { $NB }
        if ($Ma -ne $Mb -and -not $IA.Bundle -and -not $IB.Bundle -and -not ([string]$IA.Port -match '^ae')) { New-AgentFinding 'medium' 'speed-mismatch' $A.Name $Link.APort "Speed differs across $Where ($SA vs $SB)." @{ A = $SA; B = $SB } }
    }
    $DA = Get-AgentFirstValue @($IA.DuplexNegotiated, $IA.Duplex); $DB = Get-AgentFirstValue @($IB.DuplexNegotiated, $IB.Duplex)
    if ($IA.Link -eq 'up' -and $IB.Link -eq 'up' -and $DA -and $DB -and $DA -ne $DB) { New-AgentFinding 'medium' 'duplex-mismatch' $A.Name $Link.APort "Duplex differs across $Where ($DA vs $DB)." @{ A = $DA; B = $DB } }
    if ($IA.AutoNegotiation -and $IB.AutoNegotiation -and $IA.AutoNegotiation -ne $IB.AutoNegotiation) { New-AgentFinding 'medium' 'autoneg-mismatch' $A.Name $Link.APort "Autonegotiation differs across $Where ($($IA.AutoNegotiation) vs $($IB.AutoNegotiation))." $null }
    if ($IA.LinkLevelType -and $IB.LinkLevelType -and $IA.LinkLevelType -ne $IB.LinkLevelType) { New-AgentFinding 'medium' 'link-level-type-mismatch' $A.Name $Link.APort "Link-level type differs across $Where ($($IA.LinkLevelType) vs $($IB.LinkLevelType))." $null }
    # VLANs: compare the logical (bundle) ports.
    $LA = Get-AgentInterface -Dev $A -Port (Get-AgentLogicalPort -Dev $A -Port $Link.APort)
    $LB = Get-AgentInterface -Dev $B -Port (Get-AgentLogicalPort -Dev $B -Port $Link.BPort)
    # A down link has no forwarding membership to compare (and the link-state checks report it).
    $LinkDown = (Test-AgentPortDown $IA) -or (Test-AgentPortDown $IB) -or (Test-AgentPortDown $LA) -or (Test-AgentPortDown $LB)
    if ($LA -and $LB -and -not $LinkDown -and $A.Captured.Contains('VLANS') -and $B.Captured.Contains('VLANS')) {
        $VA = Get-AgentPortVlanKeys -Dev $A -Iface $LA; $VB = Get-AgentPortVlanKeys -Dev $B -Iface $LB
        $QueriedKeys = @{}
        foreach ($Q in @($QueryVlans)) {
            if (-not $Q) { continue }
            foreach ($Use in @((Get-AgentVlanUse $A), (Get-AgentVlanUse $B))) { $Qk = Get-AgentVlanKey $Q.Name $Q.Tag $Use.TagByName; if ($Qk) { $QueriedKeys[$Qk] = $true } }
        }
        # One pass per direction: Near is the end that LACKS the VLANs the other end carries.
        foreach ($Dir in @(@{ Near = $A; NearPort = $Link.APort; NearL = $LA; NearSet = $VA; Far = $B; FarPort = $Link.BPort; FarL = $LB; FarSet = $VB },
                           @{ Near = $B; NearPort = $Link.BPort; NearL = $LB; NearSet = $VB; Far = $A; FarPort = $Link.APort; FarL = $LA; FarSet = $VA })) {
            $OnlyFar = @($Dir.FarSet.Keys | Where-Object { -not $Dir.NearSet.Contains($_) })
            if ($OnlyFar.Count -eq 0) { continue }
            $Split = Split-AgentLinkVlans -NearDev $Dir.Near -NearPort $Dir.NearPort -FarDev $Dir.Far -FarPort $Dir.FarPort -OnlyFarKeys $OnlyFar
            $Names = { param($Keys) @(foreach ($K in $Keys) { $Dir.FarSet[$K] }) }
            $Missing = @(& $Names $Split.MissingHere); $UnusedHere = @(& $Names $Split.UnusedHere); $UnusedFar = @(& $Names $Split.UnusedFar)
            $Queried = @(foreach ($K in $OnlyFar) { if ($QueriedKeys.ContainsKey($K)) { $Dir.FarSet[$K] } })
            $NearName = "$($Dir.Near.Name):$($Dir.NearL.Port)"; $FarName = "$($Dir.Far.Name):$($Dir.FarL.Port)"
            $Ev = [ordered]@{ missingHere = $Missing; unusedHere = $UnusedHere; unusedFar = $UnusedFar; queriedVlansAffected = $Queried; here = $NearName; far = $FarName }
            if ($Missing.Count -gt 0) {
                New-AgentFinding 'high' 'vlan-mismatch-on-link' $Dir.Near.Name ([string]$Dir.NearL.Port) "VLAN(s) [$($Missing -join ', ')] are carried by $FarName but not by $NearName on $Where, and BOTH switches use them on other ports or have traffic in them - frames in those VLANs cannot cross this link." $Ev
            }
            if ($UnusedHere.Count + $UnusedFar.Count -gt 0) {
                New-AgentFinding 'info' 'trunk-carries-unused-vlans' $Dir.Near.Name ([string]$Dir.NearL.Port) "$FarName carries VLAN(s) that $NearName does not, but nothing is stranded: unusedHere=[$($UnusedHere -join ', ')] ($($Dir.Near.Name) has no other port or traffic in them - normal pruning), unusedFar=[$($UnusedFar -join ', ')] ($($Dir.Far.Name) carries them only on this link - over-trunking). A queried VLAN listed here is judged per path hop by queried-vlan-not-carried." $Ev
            }
        }
        $NatA = @(ConvertTo-AgentList $LA.Vlans | Where-Object { $_.Mode -eq 'trunk' -and $_.Tagged -eq $false } | ForEach-Object { $_.Name })
        $NatB = @(ConvertTo-AgentList $LB.Vlans | Where-Object { $_.Mode -eq 'trunk' -and $_.Tagged -eq $false } | ForEach-Object { $_.Name })
        if ($NatA.Count -gt 0 -and $NatB.Count -gt 0 -and (($NatA -join ',') -ne ($NatB -join ','))) { New-AgentFinding 'medium' 'native-vlan-mismatch' $A.Name ([string]$LA.Port) "Native (untagged) VLAN differs across $Where ($($NatA -join ',') vs $($NatB -join ','))." $null }
    }
    $StA = if ($LA) { $LA.STP } else { $IA.STP }
    $StB = if ($LB) { $LB.STP } else { $IB.STP }
    if ($IA.Link -eq 'up' -and $IB.Link -eq 'up' -and $StA -and $StB -and $StA -ne 'BLK' -and $StB -ne 'BLK' -and ($StA -notmatch '^(FWD|Unknown)$' -or $StB -notmatch '^(FWD|Unknown)$')) {
        New-AgentFinding 'medium' 'stp-link-not-converged' $A.Name $Link.APort "STP states across $Where are $StA / $StB - not converged." $null
    }
}

function Add-AgentIpClaim {
    param([hashtable]$Map, [string]$Ip, [string]$MacKey, [string]$DevName)
    if (-not $Map.ContainsKey($Ip)) { $Map[$Ip] = @{} }
    if (-not $Map[$Ip].ContainsKey($MacKey)) { $Map[$Ip][$MacKey] = @{} }
    $Map[$Ip][$MacKey][[string]$DevName] = $true
}

# Fleet-wide: one MAC on access ports of several switches, one IP answered by several MACs.
function Get-AgentFleetDuplicateFindings {
    param($Index)
    $MacEdges = @{}
    $IpMacs = @{}
    foreach ($D in $Index.Devices) {
        foreach ($C in @(ConvertTo-AgentList $D.Node.Clients)) {
            $P = Get-AgentPortBase ([string]$C.Port)
            $K = Get-AgentMacFieldKey $C.MAC
            if (-not $K) { continue }
            if (-not $D.UplinkPorts.Contains($P)) {
                if (-not $MacEdges.ContainsKey($K)) { $MacEdges[$K] = @{} }
                $MacEdges[$K]["$($D.Name):$P"] = $D.Name
            }
            $Ip = Get-AgentKnown $C.IP
            if ($Ip) { Add-AgentIpClaim $IpMacs ([string]$Ip) $K $D.Name }
        }
        foreach ($A in @(ConvertTo-AgentList $D.Node.ArpEntries)) {
            # Chassis-internal interfaces and Junos' internal 128.0.0.x range repeat on every switch.
            if ([string]$A.Interface -match '^(?i)(bme|em1|jsrv)') { continue }
            $K = Get-AgentMacFieldKey $A.MAC
            if (-not $K -or -not $A.IP) { continue }
            Add-AgentIpClaim $IpMacs ([string]$A.IP) $K $D.Name
        }
    }
    foreach ($K in $MacEdges.Keys) {
        $Devs = @($MacEdges[$K].Values | Select-Object -Unique)
        if ($Devs.Count -gt 1) {
            $Where = @($MacEdges[$K].Keys | Sort-Object)
            New-AgentFinding 'high' 'mac-on-multiple-edge-ports' $Devs[0] $null "MAC $(ConvertTo-AgentMac $K) is learned on access ports of $($Devs.Count) switches ($($Where -join ', ')) - duplicate/cloned MAC, a loop, or a bridged device." @{ edges = $Where }
        }
    }
    foreach ($Ip in $IpMacs.Keys) {
        if ($IpMacs[$Ip].Count -lt 2 -or $Ip -match '^(128\.0\.|169\.254\.|127\.)') { continue }
        # Switches are captured minutes apart and ARP/DHCP entries outlive a re-lease, so two MACs seen
        # by DIFFERENT switches may be one address handed over. Both claims on ONE switch is not.
        $SameDev = $null
        $PerDev = @{}
        foreach ($Mk in $IpMacs[$Ip].Keys) { foreach ($Dn in $IpMacs[$Ip][$Mk].Keys) { if ($PerDev.ContainsKey($Dn)) { $PerDev[$Dn]++ } else { $PerDev[$Dn] = 1 } } }
        foreach ($Dn in $PerDev.Keys) { if ($PerDev[$Dn] -gt 1) { $SameDev = $Dn } }
        $MacText = @($IpMacs[$Ip].Keys | Sort-Object | ForEach-Object { "$(ConvertTo-AgentMac $_) (seen by $(@($IpMacs[$Ip][$_].Keys | Sort-Object) -join ', '))" }) -join '; '
        if ($SameDev) {
            New-AgentFinding 'high' 'ip-on-multiple-macs' $SameDev $null "IP $Ip is claimed by $($IpMacs[$Ip].Count) MACs at once on $SameDev - duplicate IP / IP conflict. $MacText" @{ ip = $Ip; sameDevice = $true }
        } else {
            New-AgentFinding 'medium' 'ip-on-multiple-macs' $null $null "IP $Ip is claimed by $($IpMacs[$Ip].Count) MACs, each seen by a different switch - an IP conflict, or one address re-leased during the crawl (stale ARP/DHCP). $MacText" @{ ip = $Ip; sameDevice = $false }
        }
    }
}

function Get-AgentSeverityRank {
    param([string]$Severity)
    switch ($Severity) { 'high' { 0 } 'medium' { 1 } default { 2 } }
}

# ------------------------------------------------------------------------------------------------
# Searches: MAC, IP, text
# ------------------------------------------------------------------------------------------------

function Find-AgentMacSightings {
    param($Index, [string]$MacKey)
    $Prefix = $MacKey.Length -lt 12
    foreach ($Dev in $Index.Devices) {
        $N = $Dev.Node
        $Seen = @{}
        foreach ($C in @(ConvertTo-AgentList $N.Clients)) {
            $K = Get-AgentMacFieldKey $C.MAC
            if ($null -eq $K -or -not ($(if ($Prefix) { $K.StartsWith($MacKey) } else { $K -eq $MacKey }))) { continue }
            $P = Get-AgentPortBase ([string]$C.Port)
            $Seen["$K|$P"] = $true
            [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = $P; source = 'Clients'; mac = (ConvertTo-AgentMac $K); ip = (Get-AgentKnown $C.IP); vlan = $C.VLAN_Name; vlanTag = $C.VLAN_Tag; uplinkPort = $Dev.UplinkPorts.Contains($P); dot1xUser = (Get-AgentKnown $C.Dot1x_User); dot1xState = (Get-AgentKnown $C.Dot1x_State); DevId = $Dev.Id }
        }
        foreach ($R in @(ConvertTo-AgentList $N.MacTable)) {
            $K = Get-AgentMacFieldKey $R.MacAddress
            if ($null -eq $K -or -not ($(if ($Prefix) { $K.StartsWith($MacKey) } else { $K -eq $MacKey }))) { continue }
            $P = if ($R.PhysicalPort) { [string]$R.PhysicalPort } else { Get-AgentPortBase ([string]$R.Interface) }
            if ($Seen.ContainsKey("$K|$P")) { continue }
            $Seen["$K|$P"] = $true
            [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = $P; source = 'MacTable'; mac = (ConvertTo-AgentMac $K); ip = $null; vlan = $R.VlanName; vlanTag = $null; uplinkPort = $Dev.UplinkPorts.Contains($P); flags = $R.Flags; DevId = $Dev.Id }
        }
        foreach ($R in @(ConvertTo-AgentList $N.ArpEntries)) {
            $K = Get-AgentMacFieldKey $R.MAC
            if ($null -eq $K -or -not ($(if ($Prefix) { $K.StartsWith($MacKey) } else { $K -eq $MacKey }))) { continue }
            [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = (Get-AgentKnown $R.Interface); source = 'Arp'; mac = (ConvertTo-AgentMac $K); ip = $R.IP; vlan = $null; vlanTag = $null; uplinkPort = $null; DevId = $Dev.Id }
        }
        foreach ($R in @(ConvertTo-AgentList $N.MedNeighbors)) {
            $K = Get-AgentMacFieldKey $R.MacAddress
            if ($null -eq $K -or -not ($(if ($Prefix) { $K.StartsWith($MacKey) } else { $K -eq $MacKey }))) { continue }
            $P = Get-AgentPortBase ([string]$R.LocalPort)
            [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = $P; source = 'LldpMed'; mac = (ConvertTo-AgentMac $K); ip = $R.ManagementIP; vlan = $null; vlanTag = $null; uplinkPort = $false; name = $R.Hostname; description = $R.Description; DevId = $Dev.Id }
        }
        foreach ($R in @(ConvertTo-AgentList $N.Neighbors)) {
            $K = Get-AgentMacFieldKey $R.MacAddress
            if ($null -eq $K -or -not ($(if ($Prefix) { $K.StartsWith($MacKey) } else { $K -eq $MacKey }))) { continue }
            [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = (Get-AgentPortBase ([string]$R.LocalPort)); source = 'Lldp'; mac = (ConvertTo-AgentMac $K); ip = $R.ManagementIP; vlan = $null; vlanTag = $null; uplinkPort = $true; name = $R.Hostname; DevId = $Dev.Id }
        }
        foreach ($I in $Dev.Ifaces) {
            $K = Get-AgentMacFieldKey $I.MacAddress
            if ($null -eq $K -or -not ($(if ($Prefix) { $K.StartsWith($MacKey) } else { $K -eq $MacKey }))) { continue }
            [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = [string]$I.Port; source = 'SwitchOwnPortMac'; mac = (ConvertTo-AgentMac $K); ip = $null; vlan = $null; vlanTag = $null; uplinkPort = $null; DevId = $Dev.Id }
        }
    }
}

# The access-port sighting(s) of a MAC: where the endpoint is actually plugged in.
function Select-AgentEdgeSightings {
    param($Sightings)
    @($Sightings | Where-Object { $_.source -in @('Clients', 'MacTable', 'LldpMed') -and $_.uplinkPort -eq $false -and $_.port })
}

function Find-AgentIpSightings {
    param($Index, [string]$Ip)
    foreach ($Dev in $Index.Devices) {
        if ($Dev.Addresses.Contains($Ip)) { [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = $null; source = 'DeviceAddress'; mac = $null; ip = $Ip; DevId = $Dev.Id } }
        foreach ($C in @(ConvertTo-AgentList $Dev.Node.Clients)) {
            if ([string]$C.IP -eq $Ip) { [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = (Get-AgentPortBase ([string]$C.Port)); source = 'Clients'; mac = (ConvertTo-AgentMac $C.MAC); ip = $Ip; vlan = $C.VLAN_Name; DevId = $Dev.Id } }
        }
        foreach ($R in @(ConvertTo-AgentList $Dev.Node.ArpEntries)) {
            if ([string]$R.IP -eq $Ip) { [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = (Get-AgentKnown $R.Interface); source = 'Arp'; mac = (ConvertTo-AgentMac $R.MAC); ip = $Ip; DevId = $Dev.Id } }
        }
        foreach ($R in @(ConvertTo-AgentList $Dev.Node.MedNeighbors)) {
            if ([string]$R.ManagementIP -eq $Ip) { [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = (Get-AgentPortBase ([string]$R.LocalPort)); source = 'LldpMed'; mac = (ConvertTo-AgentMac $R.MacAddress); ip = $Ip; name = $R.Hostname; DevId = $Dev.Id } }
        }
        foreach ($R in @(ConvertTo-AgentList $Dev.Node.Neighbors)) {
            if ([string]$R.ManagementIP -eq $Ip) { [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = (Get-AgentPortBase ([string]$R.LocalPort)); source = 'Lldp'; mac = (ConvertTo-AgentMac $R.MacAddress); ip = $Ip; name = $R.Hostname; DevId = $Dev.Id } }
        }
        foreach ($U in $Dev.L3Units) {
            if ($U.Parent -notmatch '^(vme|me0|em0|fxp0)$' -and (Test-AgentIpInCidr -IP $Ip -Cidr ([string]$U.LocalAddress)) -and ([string]$U.LocalAddress).Split('/')[0] -ne $Ip) {
                [ordered]@{ device = $Dev.Name; deviceIp = $Dev.IP; port = "$($U.Parent).$($U.Unit)"; source = 'RoutedSubnet'; mac = $null; ip = $Ip; subnet = $U.LocalAddress; DevId = $Dev.Id }
            }
        }
    }
}

# Text search over everything an operator would call a device by. "printer"/"printers" also matches
# printer vendors (OUI), LLDP-MED printer descriptions, and printer-ish VLAN names/port descriptions.
function Find-AgentText {
    param($Index, $Devices, [string]$Term)
    $T = $Term.Trim()
    if (-not $T) { return }
    $PrinterMode = $T -match '^(?i)printers?$'
    $Rx = if ($T.Length -le 3) { '(?i)\b' + [regex]::Escape($T) + '\b' } else { '(?i)' + [regex]::Escape($T) }
    if ($T -match '^(?i)hp$') { $Rx = '(?i)\bhp\b|hewlett[ -]packard' }
    $VendorCache = @{}
    foreach ($Dev in $Devices) {
        $N = $Dev.Node
        foreach ($I in $Dev.Ifaces) {
            $D = Get-AgentKnown $I.Desc
            if ($D -and (([string]$D -match $Rx) -or ($PrinterMode -and [string]$D -match $script:AgentPrinterTextRx))) {
                [ordered]@{ device = $Dev.Name; port = [string]$I.Port; kind = 'port-description'; matched = $D; mac = $null; DevId = $Dev.Id }
            }
        }
        foreach ($V in @(ConvertTo-AgentList $N.Vlans)) {
            if ($V.Name -and (([string]$V.Name -match $Rx) -or ($PrinterMode -and [string]$V.Name -match $script:AgentPrinterTextRx))) {
                [ordered]@{ device = $Dev.Name; port = $null; kind = 'vlan'; matched = "$($V.Name)($($V.Tag))"; vlan = $V.Name; vlanTag = $V.Tag; mac = $null; DevId = $Dev.Id }
            }
        }
        foreach ($C in @(ConvertTo-AgentList $N.Clients)) {
            $K = Get-AgentMacFieldKey $C.MAC
            if (-not $VendorCache.ContainsKey([string]$K)) { $VendorCache[[string]$K] = Get-AgentVendorInfo $C.MAC }
            $Vi = $VendorCache[[string]$K]
            $Reasons = @()
            if ($Vi.vendor -and $Vi.vendor -match $Rx) { $Reasons += "vendor $($Vi.vendor)" }
            if ($C.VLAN_Name -and [string]$C.VLAN_Name -match $Rx) { $Reasons += "vlan $($C.VLAN_Name)" }
            if ((Get-AgentKnown $C.Dot1x_User) -and [string]$C.Dot1x_User -match $Rx) { $Reasons += "dot1x user $($C.Dot1x_User)" }
            if ((Get-AgentKnown $C.PortDesc) -and [string]$C.PortDesc -match $Rx) { $Reasons += "port desc $($C.PortDesc)" }
            if ($PrinterMode) {
                if ($Vi.printerVendor) { $Reasons += "printer vendor $($Vi.vendor)" }
                if ($C.VLAN_Name -and [string]$C.VLAN_Name -match $script:AgentPrinterTextRx) { $Reasons += "printer VLAN $($C.VLAN_Name)" }
                if ((Get-AgentKnown $C.PortDesc) -and [string]$C.PortDesc -match $script:AgentPrinterTextRx) { $Reasons += "printer port desc $($C.PortDesc)" }
            }
            if ($Reasons.Count -gt 0) {
                [ordered]@{ device = $Dev.Name; port = (Get-AgentPortBase ([string]$C.Port)); kind = 'client'; matched = (@($Reasons | Select-Object -Unique) -join '; '); mac = (ConvertTo-AgentMac $C.MAC); ip = (Get-AgentKnown $C.IP); vlan = $C.VLAN_Name; vendor = $Vi.vendor; vendorCategory = $Vi.category; DevId = $Dev.Id }
            }
        }
        foreach ($M in @(ConvertTo-AgentList $N.MedNeighbors)) {
            $Text = "$($M.Hostname) $($M.Description) $($M.Manufacturer) $($M.ModelName) $($M.Class)"
            if (($Text -match $Rx) -or ($PrinterMode -and $Text -match $script:AgentPrinterTextRx)) {
                [ordered]@{ device = $Dev.Name; port = (Get-AgentPortBase ([string]$M.LocalPort)); kind = 'lldp-med'; matched = $Text.Trim(); mac = (ConvertTo-AgentMac $M.MacAddress); ip = $M.ManagementIP; DevId = $Dev.Id }
            }
        }
        foreach ($M in @(ConvertTo-AgentList $N.Neighbors)) {
            $Text = "$($M.Hostname) $($M.Description)"
            if (($Text -match $Rx) -or ($PrinterMode -and $Text -match $script:AgentPrinterTextRx)) {
                [ordered]@{ device = $Dev.Name; port = (Get-AgentPortBase ([string]$M.LocalPort)); kind = 'lldp'; matched = $Text.Trim(); mac = (ConvertTo-AgentMac $M.MacAddress); ip = $M.ManagementIP; DevId = $Dev.Id }
            }
        }
        # Endpoints that are in the MAC table but not in Clients (e.g. a silent printer): vendor match.
        $ClientKeys = @{}
        foreach ($C in @(ConvertTo-AgentList $N.Clients)) { $ClientKeys[[string](Get-AgentMacFieldKey $C.MAC)] = $true }
        foreach ($R in @(ConvertTo-AgentList $N.MacTable)) {
            $P = if ($R.PhysicalPort) { [string]$R.PhysicalPort } else { Get-AgentPortBase ([string]$R.Interface) }
            if (-not $P -or $Dev.UplinkPorts.Contains($P)) { continue }
            $K = Get-AgentMacFieldKey $R.MacAddress
            if ($null -eq $K -or $ClientKeys.ContainsKey($K)) { continue }
            if (-not $VendorCache.ContainsKey($K)) { $VendorCache[$K] = Get-AgentVendorInfo $R.MacAddress }
            $Vi = $VendorCache[$K]
            if (($Vi.vendor -and $Vi.vendor -match $Rx) -or ($PrinterMode -and $Vi.printerVendor)) {
                [ordered]@{ device = $Dev.Name; port = $P; kind = 'mac-table'; matched = "vendor $($Vi.vendor)"; mac = (ConvertTo-AgentMac $K); vlan = $R.VlanName; vendor = $Vi.vendor; vendorCategory = $Vi.category; DevId = $Dev.Id }
            }
        }
    }
}

# ------------------------------------------------------------------------------------------------
# Device detail (the per-device section of a dump)
# ------------------------------------------------------------------------------------------------

function Get-AgentDeviceSummaryRow {
    param($Index, $Dev)
    $N = $Dev.Node
    $Phys = @($Dev.Ifaces | Where-Object { [string]$_.Port -match '^(fe|ge|xe|et|mge|ce)-' })
    $Up = @($Phys | Where-Object { $_.Link -eq 'up' }).Count
    return [ordered]@{
        name = $Dev.Name; ip = $Dev.IP; model = $Dev.Model; members = $Dev.MemberCount; junos = (Get-AgentKnown $N.JunosVersion)
        scanStatus = $N.ScanStatus; location = (Format-AgentLocation $Dev.Location)
        portsUp = $(if ($Phys.Count -gt 0) { $Up } else { $null }); portsTotal = $(if ($Phys.Count -gt 0) { $Phys.Count } else { $null })
        clients = @(ConvertTo-AgentList $N.Clients).Count; alarms = @(ConvertTo-AgentList $N.Alarms).Count
    }
}

function Get-AgentDeviceDetail {
    param(
        $Index, $Dev,
        [string]$Role = 'selected',
        $PortFilter,      # HashSet or $null (= all ports)
        $FocusPorts,      # HashSet - ports shown with every interface field
        $VlanFilter,      # HashSet of VLAN names or $null
        $MacFilter,       # HashSet of MAC keys or $null
        [ValidateSet('Auto', 'Summary', 'Full')][string]$Detail = 'Auto',
        [ValidateSet('None', 'Relevant', 'Full')][string]$Config = 'Relevant',
        [int]$MaxRows = 400
    )
    $N = $Dev.Node
    $Out = [ordered]@{}
    $Out.role = $Role
    $Out.summary = [ordered]@{
        name = $Dev.Name; ip = $Dev.IP; model = $Dev.Model; junos = (Get-AgentKnown $N.JunosVersion)
        scanStatus = $N.ScanStatus; scanError = $N.ScanError; captureTimestamp = $N.CaptureTimestamp
        uptime = (Get-AgentKnown $N.Uptime); uptimeSeconds = $N.UptimeSeconds
        lastConfigured = (Get-AgentKnown $N.LastConfigured); lastConfiguredBy = (Get-AgentKnown $N.LastConfiguredBy)
        cpu = (Get-AgentKnown $N.MasterCpuUtilization); memory = (Get-AgentKnown $N.MasterMemoryUtilization)
        location = $Dev.Location
    }
    $Out.stackMembers = @(foreach ($M in @(ConvertTo-AgentList $N.StackMembers)) { [ordered]@{ fpc = $M.FPC; model = $M.Model; serial = $M.Serial; role = $M.Role; status = $M.Status; isMaster = $M.IsMaster; masterPriority = $M.MasterPriority } })
    $Out.alarms = @(ConvertTo-AgentList $N.Alarms)
    $Attempted = @(ConvertTo-AgentList $N.SectionsAttempted)
    $Out.sections = [ordered]@{
        captured = @(ConvertTo-AgentList $N.SectionsCaptured)
        attemptedButNotCaptured = @($Attempted | Where-Object { -not $Dev.Captured.Contains([string]$_) })
        errors = $N.SectionErrors
    }
    $Out.routing = [ordered]@{
        gateway = $N.Gateway; defaultRoute = $N.DefaultRoute
        l3Units = @(foreach ($U in @(ConvertTo-AgentList $N.LogicalUnits)) { if ($U.Family -match '^inet' -or ($PortFilter -and $PortFilter.Contains([string]$U.Parent))) { $U } })
    }
    $Out.stpBridge = @(ConvertTo-AgentList $N.StpBridge)

    # Interfaces
    $Rows = New-Object System.Collections.Generic.List[object]
    $Full = New-Object System.Collections.Generic.List[object]
    $Idle = New-Object System.Collections.Generic.List[string]
    foreach ($I in $Dev.Ifaces) {
        $P = [string]$I.Port
        $InFilter = ($null -eq $PortFilter) -or $PortFilter.Contains($P) -or ($Role -eq 'selected' -and $Dev.UplinkPorts.Contains($P) -and [string]$P -notmatch '\.')
        if (-not $InFilter) { continue }
        $IsFocus = $FocusPorts -and $FocusPorts.Contains($P)
        if ($Detail -eq 'Full' -or ($Detail -eq 'Auto' -and $IsFocus)) { $Full.Add($I) }
        if ($Detail -eq 'Full') { continue }
        $Row = Get-AgentPortSummary -Dev $Dev -Iface $I
        # An unused access port (up/down, nothing learned, nothing configured to notice) is a name, not a row.
        if (-not $IsFocus -and $null -eq $PortFilter -and $Row.admin -eq 'up' -and $Row.link -eq 'down' -and -not $Row.desc -and -not $Row.uplink -and
            $Row.clients -eq 0 -and ($null -eq $Row.macs -or $Row.macs -eq 0) -and -not $Row.dot1x -and -not $Row.lldp -and -not $Row.med -and
            (Test-AgentNoneish $Row.bpduError) -and (Test-AgentNoneish $Row.loopDetectError) -and ([string]$Row.poeOper -notmatch '(?i)fault|denied|overload|error')) {
            $Idle.Add($P)
            continue
        }
        $Rows.Add($Row)
    }
    $Out.interfaces = [ordered]@{
        note = $(if ($null -eq $PortFilter) { 'All ports: summary rows, except idleDownPorts.' } else { 'Selected ports plus this device''s uplinks (summary rows).' }) + ' Ports in "full" carry every captured field.'
        idleDownPorts = $(if ($Idle.Count -gt 0) { $Idle -join ' ' } else { $null })
        idleDownPortsNote = 'Admin-up, link-down ports with no description, clients, MACs, LLDP, 802.1X or error flags - listed by name only. Ask for -Port <name> to see one in full.'
        summary = $Rows.ToArray()
        full = $Full.ToArray()
    }

    $PortOk = { param($Port) ($null -eq $PortFilter) -or $PortFilter.Contains((Get-AgentPortBase ([string]$Port))) }

    $Clients = New-Object System.Collections.Generic.List[object]
    foreach ($C in @(ConvertTo-AgentList $N.Clients)) {
        $K = Get-AgentMacFieldKey $C.MAC
        $Keep = (& $PortOk $C.Port) -or ($MacFilter -and $K -and $MacFilter.Contains($K)) -or ($VlanFilter -and $C.VLAN_Name -and $VlanFilter.Contains([string]$C.VLAN_Name) -and $null -ne $PortFilter -and $Role -eq 'selected')
        if (-not $Keep) { continue }
        $Vi = Get-AgentVendorInfo $C.MAC
        $Clients.Add([ordered]@{
            mac = (ConvertTo-AgentMac $C.MAC); ip = (Get-AgentKnown $C.IP); port = (Get-AgentPortBase ([string]$C.Port)); portDesc = (Get-AgentKnown $C.PortDesc)
            vlan = $C.VLAN_Name; vlanTag = $C.VLAN_Tag; type = $C.Type; dot1xUser = (Get-AgentKnown $C.Dot1x_User); dot1xState = (Get-AgentKnown $C.Dot1x_State)
            vendor = $Vi.vendor; vendorCategory = $Vi.category; printerVendor = $Vi.printerVendor
        })
    }
    $Out.clients = $Clients.ToArray()

    $Out.medNeighbors = @(foreach ($M in @(ConvertTo-AgentList $N.MedNeighbors)) {
        if (-not (& $PortOk $M.LocalPort)) { continue }
        [ordered]@{ localPort = $M.LocalPort; hostname = $M.Hostname; mac = $M.MacAddress; ip = $M.ManagementIP; description = $M.Description; class = $M.Class; manufacturer = $M.Manufacturer; model = $M.ModelName; software = $M.SoftwareRevision; reachable = $M.Reachable; ageSeconds = $M.AgeSeconds; orgInfo = (@(foreach ($O in @(ConvertTo-AgentList $M.OrgInfo)) { "$($O.Subtype): $($O.Info)" }) -join ' | ') }
    })

    # LLDP both directions: what this device sees, and what the far device says about the same link.
    $Lldp = New-Object System.Collections.Generic.List[object]
    foreach ($Nb in @(ConvertTo-AgentList $N.Neighbors)) {
        $LP = Get-AgentPortBase ([string]$Nb.LocalPort)
        if (-not (& $PortOk $LP) -and -not ($Role -eq 'selected' -and $Dev.UplinkPorts.Contains($LP))) { continue }
        $Far = Resolve-AgentNeighborDevice -Index $Index -Neighbor $Nb
        $FarView = $null
        if ($Far) {
            $Back = $null
            foreach ($FN in @(ConvertTo-AgentList $Far.Node.Neighbors)) {
                $FDev = Resolve-AgentNeighborDevice -Index $Index -Neighbor $FN
                if ($FDev -and $FDev.Id -eq $Dev.Id -and ((Get-AgentPortBase ([string]$FN.RemotePort)) -eq $LP -or (Get-AgentPortBase ([string]$FN.LocalPort)) -eq (Get-AgentPortBase ([string]$Nb.RemotePort)))) { $Back = $FN; break }
            }
            $FarPort = Get-AgentPortBase ([string]$Nb.RemotePort)
            $FarIface = Get-AgentInterface -Dev $Far -Port $FarPort
            $FarView = [ordered]@{
                device = $Far.Name
                reportsThisLink = ($null -ne $Back)
                farLocalPort = $(if ($Back) { $Back.LocalPort } else { $null }); farSeesRemotePort = $(if ($Back) { $Back.RemotePort } else { $null })
                farPort = $(if ($FarIface) { Get-AgentPortSummary -Dev $Far -Iface $FarIface } else { $null })
            }
        }
        $Lldp.Add([ordered]@{
            localPort = $LP; remoteHost = $Nb.Hostname; remotePort = $Nb.RemotePort; managementIp = $Nb.ManagementIP; mac = $Nb.MacAddress
            description = $Nb.Description; reachable = $Nb.Reachable; ageSeconds = $Nb.AgeSeconds; scannedDevice = ($null -ne $Far); farEnd = $FarView
        })
    }
    $Out.lldpNeighbors = $Lldp.ToArray()

    # VLANs
    $Vl = New-Object System.Collections.Generic.List[object]
    foreach ($V in @(ConvertTo-AgentList $N.Vlans)) {
        $Relevant = ($null -eq $VlanFilter -and $null -eq $PortFilter) -or ($VlanFilter -and $VlanFilter.Contains([string]$V.Name))
        $Members = @(ConvertTo-AgentList $V.Interfaces)
        if (-not $Relevant -and $null -ne $PortFilter) { foreach ($M in $Members) { if ($PortFilter.Contains([string]$M.Port)) { $Relevant = $true } } }
        if ($Relevant) {
            $Vl.Add([ordered]@{ name = $V.Name; tag = $V.Tag; instance = $V.RoutingInstance; ports = (@(foreach ($M in $Members) { "$($M.Port)($(if ($M.Tagged -eq $true) { 'T' } elseif ($M.Tagged -eq $false) { 'U' } else { '?' }),$($M.Mode)$(if ($M.Active -eq $false) { ',inactive' } else { '' }))" }) -join ' ') })
        } else {
            $Vl.Add([ordered]@{ name = $V.Name; tag = $V.Tag; instance = $V.RoutingInstance; ports = $null; memberCount = $Members.Count })
        }
    }
    $Out.vlans = $Vl.ToArray()

    # MAC table / ARP, filtered
    $MacRows = New-Object System.Collections.Generic.List[object]
    $MacTotal = 0; $MacSkippedUplink = 0
    foreach ($R in @(ConvertTo-AgentList $N.MacTable)) {
        $P = if ($R.PhysicalPort) { [string]$R.PhysicalPort } else { Get-AgentPortBase ([string]$R.Interface) }
        $K = Get-AgentMacFieldKey $R.MacAddress
        $ByMac = $MacFilter -and $K -and $MacFilter.Contains($K)
        $ByVlan = $VlanFilter -and $R.VlanName -and $VlanFilter.Contains([string]$R.VlanName)
        $ByPort = $null -ne $PortFilter -and $PortFilter.Contains($P)
        $Keep = $ByMac -or $ByPort -or ($ByVlan -and $Role -eq 'selected')
        if ($null -eq $PortFilter -and $null -eq $MacFilter -and $null -eq $VlanFilter) {
            if ($Dev.UplinkPorts.Contains($P)) { $MacSkippedUplink++; continue }
            $Keep = $true
        }
        if (-not $Keep) { continue }
        $MacTotal++
        if ($MacRows.Count -ge $MaxRows) { continue }
        $Vi = Get-AgentVendorInfo $R.MacAddress
        $MacRows.Add([ordered]@{ vlan = $R.VlanName; mac = $R.MacAddress; port = $P; interface = $R.Interface; flags = $R.Flags; age = $R.Age; vendor = $Vi.vendor; vendorCategory = $Vi.category })
    }
    $Out.macTable = [ordered]@{
        captured = $Dev.Captured.Contains('MAC_TABLE'); matchingRows = $MacTotal; shownRows = $MacRows.Count; uplinkRowsOmitted = $MacSkippedUplink
        rows = $MacRows.ToArray()
    }
    $ArpRows = New-Object System.Collections.Generic.List[object]
    foreach ($R in @(ConvertTo-AgentList $N.ArpEntries)) {
        $K = Get-AgentMacFieldKey $R.MAC
        $Keep = ($null -eq $MacFilter -and $null -eq $PortFilter) -or ($MacFilter -and $K -and $MacFilter.Contains($K))
        if (-not $Keep) { continue }
        if ($ArpRows.Count -ge $MaxRows) { break }
        $ArpRows.Add($R)
    }
    $Out.arp = [ordered]@{ captured = $Dev.Captured.Contains('ARP_TABLE'); rows = $ArpRows.ToArray() }

    # Config: the ports in view (plus their bundle parents/members) and the VLANs they carry.
    $CfgPorts = $null
    $CfgVlans = $VlanFilter
    if ($null -ne $PortFilter) {
        $CfgPorts = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $CfgVlansSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        if ($VlanFilter) { foreach ($V in $VlanFilter) { [void]$CfgVlansSet.Add($V) } }
        foreach ($P in $PortFilter) {
            [void]$CfgPorts.Add($P)
            $I = $Dev.IfMap[$P]
            if ($I) {
                if ($I.Bundle) { [void]$CfgPorts.Add([string]$I.Bundle) }
                foreach ($Mb in @(ConvertTo-AgentList $I.BundleMembers)) { [void]$CfgPorts.Add([string]$Mb) }
                foreach ($V in @(ConvertTo-AgentList $I.Vlans)) { if ($V.Name) { [void]$CfgVlansSet.Add([string]$V.Name) } }
            }
        }
        $CfgVlans = $CfgVlansSet
    }
    $Out.config = Get-AgentRelevantConfig -Text ([string]$N.Configuration) -Mode $Config -Ports $CfgPorts -VlanNames $CfgVlans
    return $Out
}

# ------------------------------------------------------------------------------------------------
# Path hop view
# ------------------------------------------------------------------------------------------------

function Test-AgentVlanCarried {
    param($Dev, $Iface, $Vlan)
    if (-not $Dev.Captured.Contains('VLANS')) { return $null }
    if ($null -eq $Iface) { return $null }
    foreach ($V in @(ConvertTo-AgentList $Iface.Vlans)) {
        if (($Vlan.Name -and $V.Name -eq $Vlan.Name) -or ($null -ne $Vlan.Tag -and $null -ne $V.Tag -and [string]$V.Tag -eq [string]$Vlan.Tag)) { return $true }
    }
    return $false
}

function Get-AgentHopView {
    param($Index, $Step, [int]$Number, $QueryVlans)
    $FD = $Step.From; $TD = $Step.To
    $FL = Get-AgentLogicalPort -Dev $FD -Port $Step.FromPort
    $TL = if ($Step.ToPort) { Get-AgentLogicalPort -Dev $TD -Port $Step.ToPort } else { $null }
    $FI = Get-AgentInterface -Dev $FD -Port $Step.FromPort
    $TI = Get-AgentInterface -Dev $TD -Port $Step.ToPort
    $FLI = Get-AgentInterface -Dev $FD -Port $FL
    $TLI = if ($TL) { Get-AgentInterface -Dev $TD -Port $TL } else { $null }
    $Seen = if ($Step.Link.FromA -and $Step.Link.FromB) { 'both' } elseif ($Step.Link.FromA) { $Step.Link.A.Name } else { $Step.Link.B.Name }
    $Carry = @(foreach ($V in @($QueryVlans)) {
        if (-not $V) { continue }
        $DefinedF = $null; $DefinedT = $null
        if ($FD.Captured.Contains('VLANS')) { $DefinedF = [bool](@(ConvertTo-AgentList $FD.Node.Vlans) | Where-Object { $_.Name -eq $V.Name -or ($null -ne $V.Tag -and [string]$_.Tag -eq [string]$V.Tag) }) }
        if ($TD.Captured.Contains('VLANS')) { $DefinedT = [bool](@(ConvertTo-AgentList $TD.Node.Vlans) | Where-Object { $_.Name -eq $V.Name -or ($null -ne $V.Tag -and [string]$_.Tag -eq [string]$V.Tag) }) }
        [ordered]@{ vlan = "$($V.Name)($($V.Tag))"; carriedOnFromPort = (Test-AgentVlanCarried -Dev $FD -Iface $FLI -Vlan $V); carriedOnToPort = (Test-AgentVlanCarried -Dev $TD -Iface $TLI -Vlan $V); definedOnFromDevice = $DefinedF; definedOnToDevice = $DefinedT }
    })
    return [ordered]@{
        hop = $Number
        from = $FD.Name; fromPort = $Step.FromPort; fromLogicalPort = $FL
        to = $TD.Name; toPort = $Step.ToPort; toLogicalPort = $TL
        lldpSeenFrom = $Seen
        stpBlocking = (Test-AgentLinkBlocked $Step.Link)
        queriedVlans = $Carry
        fromPortSummary = $(if ($FI) { Get-AgentPortSummary -Dev $FD -Iface $FI } else { $null })
        fromLogicalPortSummary = $(if ($FLI -and $FL -ne (Get-AgentPortBase $Step.FromPort)) { Get-AgentPortSummary -Dev $FD -Iface $FLI } else { $null })
        toPortSummary = $(if ($TI) { Get-AgentPortSummary -Dev $TD -Iface $TI } else { $null })
        toLogicalPortSummary = $(if ($TLI -and $TL -ne (Get-AgentPortBase $Step.ToPort)) { Get-AgentPortSummary -Dev $TD -Iface $TLI } else { $null })
        fromStp = $(if ($FLI) { $FLI.StpDetail } else { $null })
        toStp = $(if ($TLI) { $TLI.StpDetail } else { $null })
    }
}

# ------------------------------------------------------------------------------------------------
# History (older snapshots, one at a time)
# ------------------------------------------------------------------------------------------------

function Get-AgentPortHistorySlice {
    param($Node, [string]$Port)
    $I = $null
    foreach ($X in @(ConvertTo-AgentList $Node.Interfaces)) { if ([string]$X.Port -eq $Port) { $I = $X; break } }
    if ($null -eq $I) { return [ordered]@{ present = $false } }
    $MacCount = $null
    if (@(ConvertTo-AgentList $Node.SectionsCaptured) -contains 'MAC_TABLE') {
        $MacCount = @(ConvertTo-AgentList $Node.MacTable | Where-Object { ($(if ($_.PhysicalPort) { [string]$_.PhysicalPort } else { Get-AgentPortBase ([string]$_.Interface) })) -eq $Port }).Count
    }
    $Crc = $null
    if ($I.MacStatistics -and $I.MacStatistics.'CRC/Align errors') { $Crc = $I.MacStatistics.'CRC/Align errors'.Receive }
    $Fec = $null
    if ($I.FecStatistics -and $I.FecStatistics.'FEC Uncorrected Errors') { $Fec = $I.FecStatistics.'FEC Uncorrected Errors'.Errors }
    $Pcs = $null
    if ($I.PcsStatistics -and $I.PcsStatistics.'Bit errors') { $Pcs = $I.PcsStatistics.'Bit errors'.Seconds }
    return [ordered]@{
        present = $true; admin = $I.Admin; link = $I.Link
        speed = (Get-AgentFirstValue @($I.SpeedNegotiated, $I.SpeedConfigured)); duplex = (Get-AgentFirstValue @($I.DuplexNegotiated, $I.Duplex))
        stp = $I.STP; vlans = (@(Format-AgentVlanMembership $I) -join ' ')
        poeOper = $I.PoeOperStatus; poeUsed = $I.PoePowerConsumption
        macs = $MacCount; clients = @(ConvertTo-AgentList $Node.Clients | Where-Object { (Get-AgentPortBase ([string]$_.Port)) -eq $Port }).Count
        lastFlappedSeconds = $I.LastFlappedSeconds; carrierTransitions = $I.CarrierTransitions
        inErrors = $(if ($I.InputErrors) { $I.InputErrors.Errors } else { $null }); crcErrors = $Crc
        outErrors = $(if ($I.OutputErrors) { $I.OutputErrors.Errors } else { $null }); outDrops = $(if ($I.OutputErrors) { $I.OutputErrors.Drops } else { $null })
        framingErrors = $(if ($I.InputErrors) { $I.InputErrors.'Framing errors' } else { $null })
        fecUncorrected = $Fec; pcsBitErrorSeconds = $Pcs
        dot1x = (@(foreach ($D in @(ConvertTo-AgentList $I.Dot1x)) { if ($D.User -or $D.MacAddress -or ($D.State -and $D.State -notmatch '^(?i)initiali[sz]e$')) { "$($D.State) $($D.User) $($D.MacAddress)".Trim() } }) -join ' | ')
        bpduError = $I.BpduError; loopDetectError = $I.LoopDetectPduError
    }
}

function Get-AgentDeviceHistorySlice {
    param($Node)
    return [ordered]@{
        present = $true; scanStatus = $Node.ScanStatus; uptimeSeconds = $Node.UptimeSeconds; uptime = (Get-AgentKnown $Node.Uptime)
        lastConfigured = (Get-AgentKnown $Node.LastConfigured); lastConfiguredBy = (Get-AgentKnown $Node.LastConfiguredBy)
        alarms = @(foreach ($A in @(ConvertTo-AgentList $Node.Alarms)) { "[$($A.Class)] $($A.Description)" })
        presentMembers = @(ConvertTo-AgentList $Node.StackMembers | Where-Object { $_.Status -eq 'Prsnt' }).Count
        clients = @(ConvertTo-AgentList $Node.Clients).Count
    }
}

# -Targets: list of @{ Ip; Name; Ports = string[]; Uplinks = string[] (optional) }. -Snapshots: list of @{ Label; ScanTimestamp;
# Topology } providers, newest first, via -ReadSnapshot { param($File) } so only one is in memory.
function Get-AgentHistory {
    param($Targets, $Files, [scriptblock]$ReadSnapshot, $Current)
    $DevHist = [ordered]@{}
    $PortHist = [ordered]@{}
    $UplinkKeys = @{}
    $CountersOnly = @{}
    foreach ($T in $Targets) {
        foreach ($U in @($T.Uplinks)) { if ($U) { $UplinkKeys["$($T.Name) $U"] = $true } }
        if ($T.CountersOnly) { $CountersOnly[[string]$T.Name] = $true }
    }
    $Labels = New-Object System.Collections.Generic.List[object]
    $Sources = New-Object System.Collections.Generic.List[object]
    $Sources.Add(@{ Label = $Current.Label; Loaded = $Current })
    foreach ($F in $Files) { $Sources.Add(@{ Label = $F.Name; File = $F }) }
    foreach ($Src in $Sources) {
        $Snap = $Src.Loaded
        if (-not $Snap) {
            try { $Snap = & $ReadSnapshot $Src.File }
            catch { $Labels.Add([ordered]@{ snapshot = $Src.Label; error = "$_" }); continue }
        }
        $Labels.Add([ordered]@{ snapshot = $Src.Label; scanTimestamp = $Snap.ScanTimestamp })
        $ByIp = @{}; $ByName = @{}
        foreach ($Nd in $Snap.Topology) {
            if ($Nd.DeviceIP -and -not $ByIp.ContainsKey([string]$Nd.DeviceIP)) { $ByIp[[string]$Nd.DeviceIP] = $Nd }
            if ($Nd.Hostname -and -not $ByName.ContainsKey([string]$Nd.Hostname)) { $ByName[[string]$Nd.Hostname] = $Nd }
        }
        foreach ($T in $Targets) {
            $Node = $null
            if ($T.Ip -and $ByIp.ContainsKey($T.Ip)) { $Node = $ByIp[$T.Ip] } elseif ($T.Name -and $ByName.ContainsKey($T.Name)) { $Node = $ByName[$T.Name] }
            if (-not $DevHist.Contains($T.Name)) { $DevHist[$T.Name] = New-Object System.Collections.Generic.List[object] }
            $Row = if ($Node) { Get-AgentDeviceHistorySlice $Node } else { [ordered]@{ present = $false } }
            $Row.Insert(0, 'snapshot', $Src.Label)
            $DevHist[$T.Name].Add($Row)
            foreach ($P in $T.Ports) {
                $Key = "$($T.Name) $P"
                if (-not $PortHist.Contains($Key)) { $PortHist[$Key] = New-Object System.Collections.Generic.List[object] }
                $PRow = if ($Node) { Get-AgentPortHistorySlice -Node $Node -Port $P } else { [ordered]@{ present = $false } }
                $PRow.Insert(0, 'snapshot', $Src.Label)
                $PortHist[$Key].Add($PRow)
            }
        }
        if (-not $Src.Loaded) { $Snap = $null; [System.GC]::Collect() }
    }
    # Changes between consecutive snapshots (newest first in each list).
    $Findings = New-Object System.Collections.Generic.List[object]
    foreach ($Name in $DevHist.Keys) {
        # A fleet overview pulls history only to judge error counters on a few ports.
        if ($CountersOnly.ContainsKey([string]$Name)) { continue }
        $Rows = $DevHist[$Name]
        for ($X = 0; $X -lt $Rows.Count - 1; $X++) {
            $New = $Rows[$X]; $Old = $Rows[$X + 1]
            if ($New.present -and $Old.present -and $null -ne $New.uptimeSeconds -and $null -ne $Old.uptimeSeconds -and $New.uptimeSeconds -lt $Old.uptimeSeconds) {
                $Findings.Add((New-AgentFinding 'medium' 'history-reboot' $Name $null "Uptime went down between $($Old.snapshot) and $($New.snapshot) ($($Old.uptimeSeconds)s -> $($New.uptimeSeconds)s): the device rebooted." $null))
            }
            if ($New.present -and $Old.present -and $New.presentMembers -lt $Old.presentMembers) {
                $Findings.Add((New-AgentFinding 'high' 'history-member-lost' $Name $null "Present VC members dropped from $($Old.presentMembers) to $($New.presentMembers) between $($Old.snapshot) and $($New.snapshot)." $null))
            }
            if ($New.present -and $Old.present -and $New.lastConfigured -ne $Old.lastConfigured -and $New.lastConfigured) {
                $Findings.Add((New-AgentFinding 'info' 'history-config-changed' $Name $null "Configuration committed between $($Old.snapshot) and $($New.snapshot) (last: $($New.lastConfigured) by $($New.lastConfiguredBy))." $null))
            }
        }
    }
    foreach ($Key in $PortHist.Keys) {
        $Rows = $PortHist[$Key]
        $DevName = $Key.Substring(0, $Key.LastIndexOf(' ')); $PortName = $Key.Substring($Key.LastIndexOf(' ') + 1)
        for ($X = 0; $X -lt $Rows.Count - 1; $X++) {
            $New = $Rows[$X]; $Old = $Rows[$X + 1]
            if (-not ($New.present -and $Old.present)) { continue }
            $CountersOnlyPort = $CountersOnly.ContainsKey($DevName)
            # Only a rise WITHIN one counter epoch counts: a lower value means a reboot or clear.
            foreach ($F in @('inErrors', 'crcErrors', 'framingErrors', 'outErrors', 'fecUncorrected', 'pcsBitErrorSeconds')) {
                if ($null -ne $New[$F] -and $null -ne $Old[$F] -and $New[$F] -gt $Old[$F]) { $Findings.Add((New-AgentFinding 'medium' 'history-errors-rising' $DevName $PortName "$F rose $($Old[$F]) -> $($New[$F]) between $($Old.snapshot) and $($New.snapshot) - errors are current, not historical." @{ counter = $F; from = $Old[$F]; to = $New[$F]; olderSnapshot = $Old.snapshot; newerSnapshot = $New.snapshot })) }
            }
            if ($CountersOnlyPort) { continue }
            if ($New.link -ne $Old.link) { $Findings.Add((New-AgentFinding 'medium' 'history-link-changed' $DevName $PortName "Link went $($Old.link) -> $($New.link) between $($Old.snapshot) and $($New.snapshot)." $null)) }
            if ($New.vlans -ne $Old.vlans) { $Findings.Add((New-AgentFinding 'medium' 'history-vlans-changed' $DevName $PortName "VLAN membership changed between $($Old.snapshot) and $($New.snapshot): [$($Old.vlans)] -> [$($New.vlans)]." $null)) }
            if ($New.stp -ne $Old.stp) { $Findings.Add((New-AgentFinding 'medium' 'history-stp-changed' $DevName $PortName "STP state $($Old.stp) -> $($New.stp) between $($Old.snapshot) and $($New.snapshot)." $null)) }
            if ($null -ne $New.carrierTransitions -and $null -ne $Old.carrierTransitions -and $New.carrierTransitions -gt $Old.carrierTransitions) {
                # A host port going down/up between daily crawls is a laptop undocking or a PC sleeping.
                $Up = $UplinkKeys.ContainsKey($Key)
                $FlapSev = if ($Up) { 'medium' } else { 'info' }
                $What = if ($Up) { 'this uplink flapped' } else { 'normal for an endpoint that sleeps, reboots or is unplugged; a large jump is worth a look' }
                $Findings.Add((New-AgentFinding $FlapSev 'history-flapped' $DevName $PortName "Carrier transitions rose $($Old.carrierTransitions) -> $($New.carrierTransitions) between $($Old.snapshot) and $($New.snapshot) ($What)." @{ uplink = $Up; from = $Old.carrierTransitions; to = $New.carrierTransitions }))
            }
            if ($New.poeOper -ne $Old.poeOper) { $Findings.Add((New-AgentFinding 'info' 'history-poe-changed' $DevName $PortName "PoE status $($Old.poeOper) -> $($New.poeOper) between $($Old.snapshot) and $($New.snapshot)." $null)) }
            if ($New.dot1x -ne $Old.dot1x) { $Findings.Add((New-AgentFinding 'info' 'history-dot1x-changed' $DevName $PortName "802.1X changed between $($Old.snapshot) and $($New.snapshot): [$($Old.dot1x)] -> [$($New.dot1x)]." $null)) }
        }
    }
    return @{ Snapshots = $Labels.ToArray(); Devices = $DevHist; Ports = $PortHist; Findings = $Findings.ToArray() }
}

# ------------------------------------------------------------------------------------------------
# Documentation shared by the context file and the dump readme
# ------------------------------------------------------------------------------------------------

function Get-AgentInterpretationTraps {
    @(
        'null means NOT MEASURED (section not captured, field not parsed, or not applicable). It is never zero. Do not read a null counter as "no errors".',
        'Output Drops are queue/congestion drops (the mechanism of congestion), not physical errors. Physical problems show as input errors, CRC/align, framing, FEC/PCS errors.',
        'A DOWN copper port normally reports Half-duplex and Negotiation "Incomplete"; ignore duplex/autoneg on down ports. A LINK alarm/defect on a down port is noise. These matter only when Link is up.',
        'Uptime is a boot TIMESTAMP ("System booted: ..."), not a duration; UptimeSeconds is the duration at capture time. LastFlappedSeconds is seconds before capture.',
        'SectionsCaptured lists which CLI sections the scan got. A missing/empty field (MacTable, Vlans, ArpEntries, PoE...) whose section is NOT in SectionsCaptured means "not collected", not "absent on the switch". SectionErrors says why (e.g. PoE unsupported on the platform).',
        'ScanStatus AuthFailed means the device WAS reachable (SSH answered) but login failed - not a network outage. Timeout/Refused/NoRoute/DnsFailed/Error/Aborted mean no or partial data for that device.',
        'Snapshot JSON quirks: an empty list can be serialized as null and a single item as a bare object instead of a one-element array; treat both as lists.',
        'Counters (errors, carrier transitions, bytes) are cumulative since StatisticsLastCleared/boot; compare snapshots in "history" to see whether they are still rising. Counter findings carry evidence.cumulative=true and are info unless the counter grew between snapshots (then medium, with evidence.increasedBetweenSnapshots) or errors are a large share of received frames.',
        'A trunk that carries more VLANs than the switch at the other end uses (`vlan members all`, pruning) is normal: vlan-mismatch-on-link (high) lists only VLANs used on BOTH switches away from the link (evidence.missingHere); pruned or over-trunked VLANs are the info finding trunk-carries-unused-vlans (unusedHere/unusedFar). Down links are not compared.',
        'STP BLK on a redundant uplink (role ALT/BKUP) is normal. BLK on an edge/access port with a client is not.',
        'Client MACs starting with a locally administered octet (2nd hex digit 2, 6, A or E) are randomized/virtual and have no vendor.',
        'Client "IP" comes from fleet ARP correlation and can be "Unknown"/null for silent or L2-only devices; Clients lists edge-learned endpoints, MacTable lists every learned MAC including uplink-learned ones.',
        'Findings are PowerShell-side HEURISTICS to point you at evidence. Verify each against the raw fields before concluding.'
    )
}

function Get-AgentCliReference {
    @'
diag [selectors] [options]     (typed into the running PS_NetworkMapper console - Start-NetworkMapper.ps1 - not a separate script)

Selectors - combine freely; each narrows or adds to what the dump contains:
  -Device <name|IP|serial>[,...]  Switch(es) to dump in full. Exact name/IP/serial, short name, substring, or wildcard (uw-cse-*).
  -Port <port>[,...]              Limit the selected device(s) to these ports (ge-0/0/12, ge-0/0/12.0, *0/0/1*, or 0/0/12). Uplinks are always added.
  -Mac <mac>[,...]                Locate a client by MAC (aa:bb:cc:dd:ee:ff, AA-BB-.., aabb.ccdd.eeff, aabbccddeeff, or a 6-10 digit prefix/OUI).
  -IP <ipv4>[,...]                Locate a client/device by IP (clients, ARP, LLDP, routed subnets).
  -Vlan <name|tag>[,...]          Focus a VLAN: membership, MAC rows, and whether each path hop carries it.
  -Find <text>[,...]              Text search: port descriptions, VLAN names, LLDP/LLDP-MED names/models, OUI vendor, 802.1X users.
                                  "-Find printer" also matches printer vendors (HP, Brother, Canon, Epson, Lexmark, Xerox, Kyocera,
                                  Ricoh, Konica, Sharp, Zebra, Toshiba TEC, OKI) and printer-ish VLAN/port names. Scoped to -Device if given.
  -From <device|MAC|IP> -To <device|MAC|IP>   L2 path over LLDP links (forwarding links preferred) with both ends of every hop.
  -Gateway                        Trace from the selected device/client (or -From) toward its default gateway (the device owning the
                                  default-route next hop, else the STP root bridge) and check the queried VLANs along the way.
Options:
  -Snapshots <N>                  Snapshots to compare for history (default 3 = latest + 2 older; 1 disables history).
  -Snapshot <file>                Use a specific snapshot instead of the newest (name in Network_Maps or a path).
  -Detail Auto|Summary|Full       Auto (default): summary rows for all ports, every field for selected/implicated ports. Full: every field for every port.
  -Config None|Relevant|Full      Switch config to include (default Relevant: interfaces/vlans/protocols/poe/switching/routing stanzas for the
                                  selected ports and VLANs). Secrets are always redacted.
  -OutFile <path>                 Dump path (default AgentDumps\dump_<timestamp>.json). The path is printed at the end.
  -Context [-ContextPath <path>]  Also (re)write this context file from the selected snapshot (the 'context' command does only that).
  -SnapshotDir <dir> -ConfigFile <path>   Override the Network_Maps folder / Configuration.json used for locations.
Values are literal: quote text with spaces ("-Find 'HP LaserJet'"), separate lists with commas (-Vlan 400,401). Parameter
names may be shortened while unambiguous. The console uses the server's in-memory device locations, so it does not
prompt. With no selectors 'diag' writes a fleet overview (every device's summary plus fleet-wide high/medium
findings). Other console commands: 'context' (rewrite this file from the newest snapshot), 'snapshots' (list),
'fieldcheck <ip>' (check the parsers against one real switch, read-only), 'help'.
'@
}

# The "Making changes" section of the context file. Device/port/VLAN values arrive already formatted
# for the console (Format-AgentConsoleValue); the Junos lines go inside single quotes, so a quote in a
# value is doubled there.
function Get-AgentChangeInstructions {
    param([string]$DeviceA, [string]$DeviceB, [string]$PortA, [string]$PortB, [string]$EdgeDevice, [string]$EdgePort, [string]$Vlan)
    $Nl = "`n"
    $Bare = { param($V) $T = [string]$V; if ($T.Length -ge 2 -and $T.StartsWith("'") -and $T.EndsWith("'")) { $T = $T.Substring(1, $T.Length - 2).Replace("''", "'") }; $T }
    $Sq = { param($V) ([string]$V).Replace("'", "''") }
    $Plain = { param($V) ([string](& $Bare $V)) -replace '[`$"]', '' }
    $VlanJ = & $Sq (& $Bare $Vlan); $PortAJ = & $Sq (& $Bare $PortA); $PortBJ = & $Sq (& $Bare $PortB); $EdgeJ = & $Sq (& $Bare $EdgePort)
    $Lines = New-Object System.Collections.Generic.List[string]
    $Lines.Add("## Making changes$Nl")
    $Lines.Add("The console can also change switches, but only when the operator started the server with ``.\Start-NetworkMapper.ps1 -EnableChanges`` (otherwise ``change`` and ``apply`` just say how to enable it). Each ``change`` line only STAGES Junos lines; ``apply`` prints a review and the operator must TYPE a one-time code (``yes-`` and four characters, shown only in the prompt) - pasted text never approves. Rules for you, the AI agent:$Nl")
    $Lines.Add("1. Propose a change only after you have diagnosed the problem from a ``diag`` dump. Prefer the smallest change that fixes it.")
    $Lines.Add("2. Before any console line, list EVERY change in plain words: the switch, the exact Junos command(s), and the purpose of each. If more than one switch will be changed, say so explicitly and name them all.")
    $Lines.Add("3. Prefer configuration statements (``set``/``delete``/...) over operational equivalents where one exists: the tool commits them with ``commit confirmed`` and Junos rolls them back automatically if the switch becomes unreachable. Leave ``-ConfirmMinutes`` at its default (5) unless there is a reason.")
    $Lines.Add("4. Operational commands (``clear ...``, ``request ...``, ``restart ...``) are NOT automatically reversible: say so, and give ``-Rollback`` text that tells the operator how to undo or recover.")
    $Lines.Add("5. Never include ``configure``, ``commit``, ``rollback``, ``exit``, ``edit``, ``load`` or ``run`` lines - the tool does configure exclusive, show | compare, commit check, commit confirmed and the confirm itself, and refuses those lines. Spell every Junos keyword out in full (``delete interfaces``, never ``del int``; ``request system reboot``, never ``req sys reb``): abbreviations are refused. A configuration line starts with set/delete/deactivate/activate/insert/rename/annotate/copy/replace pattern/protect/unprotect and a full hierarchy name; an operational line with show/clear/request/restart/ping/traceroute/test.")
    $Lines.Add("6. Wrap every Junos line in single quotes (double any single quote inside it: ``'it''s'``). Junos double quotes, ```$``, ``;`` and ``|`` are fine inside single quotes. Separate several lines for one switch with commas. Put ``-Purpose`` text in double quotes without ```$``.")
    $Lines.Add("7. End with ``plan`` and then ``apply``, and tell the operator that they must read the review and type the ``yes-xxxx`` code the prompt shows themselves.")
    $Lines.Add("8. After applying, ask the operator to rescan the changed switches (viewer: Rescan) and give the ``diag -Device ...`` line to verify; the console also writes ``AgentDumps\change_<id>.json`` with every line sent and its output - ask for that file if something failed.$Nl")
    $Lines.Add("### Change syntax$Nl")
    $Lines.Add("``````text")
    $Lines.Add("change -Device <name|IP>[,...] -Purpose ""<why>"" -Command '<junos line>'[,'<junos line>'...] [-Rollback ""<how to undo>""] [-ConfirmMinutes <0 or 3-60>]")
    $Lines.Add("plan        show the staged plan (exact lines per switch, nothing is sent)")
    $Lines.Add("discard     drop the staged plan")
    $Lines.Add("apply       review, then the operator types the yes-xxxx code; switches run one at a time and the first failure stops the rest")
    $Lines.Add("changes     show the newest change-log entries")
    $Lines.Add("``````$Nl")
    $Lines.Add("-Device must name one switch exactly (full name, short name, serial or IP; no wildcards or partial names; a name two switches share is refused); a comma list stages the same lines on each. Several ``change`` lines build one plan. -ConfirmMinutes is 0 or 3-60; 0 is a plain commit with no automatic rollback; avoid it.$Nl")
    $Lines.Add("### Change examples$Nl")
    $Lines.Add("(a) Carry VLAN $(& $Plain $Vlan) on the link between $(& $Plain $DeviceA) and $(& $Plain $DeviceB) - two switches, one change each (both ends of a trunk must carry the VLAN):$Nl")
    $Lines.Add("``````text")
    $Lines.Add("change -Device $DeviceA -Purpose ""Carry VLAN $(& $Plain $Vlan) on the uplink to $(& $Plain $DeviceB)"" -Command 'set interfaces $PortAJ unit 0 family ethernet-switching vlan members $VlanJ'")
    $Lines.Add("change -Device $DeviceB -Purpose ""Carry VLAN $(& $Plain $Vlan) on the uplink to $(& $Plain $DeviceA)"" -Command 'set interfaces $PortBJ unit 0 family ethernet-switching vlan members $VlanJ'")
    $Lines.Add("plan")
    $Lines.Add("apply")
    $Lines.Add("``````$Nl")
    $Lines.Add("(b) Force 802.1X re-authentication on one port - operational, not reversible, so it carries a rollback note:$Nl")
    $Lines.Add("``````text")
    $Lines.Add("change -Device $EdgeDevice -Purpose ""Re-authenticate the 802.1X client on $(& $Plain $EdgePort)"" -Command 'clear dot1x interface $EdgeJ' -Rollback ""Nothing to undo: the client re-authenticates by itself. If it stays unauthenticated, check the RADIUS server and the port with diag""")
    $Lines.Add("plan")
    $Lines.Add("apply")
    $Lines.Add("``````$Nl")
    $Lines.Add("(c) Change a port description (Junos double quotes inside the single-quoted line):$Nl")
    $Lines.Add("``````text")
    $Lines.Add("change -Device $EdgeDevice -Purpose ""Label the printer port"" -Command 'set interfaces $EdgeJ description ""Printer room 101""'")
    $Lines.Add("plan")
    $Lines.Add("apply")
    $Lines.Add("``````$Nl")
    return (($Lines -join $Nl) + $Nl)
}

# ------------------------------------------------------------------------------------------------
# The context file
# ------------------------------------------------------------------------------------------------

# A value as it must be typed into the console: bare when safe, otherwise single-quoted.
function Format-AgentConsoleValue {
    param($Value)
    $T = [string]$Value
    if ($T -match '^[A-Za-z0-9_.:/*+-]+$' -and $T -notmatch '^-') { return $T }
    return "'" + $T.Replace("'", "''") + "'"
}

function ConvertTo-AgentMdCell {
    param($Value)
    if ($null -eq $Value) { return '' }
    return ([string]$Value).Replace('|', '/').Replace("`r", ' ').Replace("`n", ' ')
}

function New-AgentContextMarkdown {
    param($Topology, [string]$SnapshotFile, $ScanTimestamp, $Locations, [string[]]$SnapshotNames)
    $Index = New-AgentFleetIndex -Topology $Topology -Locations $Locations
    $Sb = New-Object System.Text.StringBuilder
    $Nl = "`n"
    $Counts = @{}
    foreach ($D in $Index.Devices) { $S = [string]$D.Node.ScanStatus; if (-not $S) { $S = 'Unknown' }; if ($Counts.ContainsKey($S)) { $Counts[$S]++ } else { $Counts[$S] = 1 } }
    $CountText = (@($Counts.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Value)" }) -join ', ')
    $Dn = { param($D) Get-AgentDisplayName -Index $Index -Dev $D }

    [void]$Sb.Append("# PS_NetworkMapper - AI agent context$Nl$Nl")
    [void]$Sb.Append("- Generated: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)) UTC$Nl")
    [void]$Sb.Append("- Snapshot: $(Split-Path -Leaf $SnapshotFile) (scan time $(Format-AgentDate $ScanTimestamp))$Nl")
    [void]$Sb.Append("- Devices: $($Index.Devices.Count) ($CountText); LLDP links between scanned devices: $($Index.Links.Count)$Nl")
    if ($Index.DomainSuffix) { [void]$Sb.Append("- Host names below omit the common suffix ``$($Index.DomainSuffix)``; the CLI accepts short or full names.$Nl") }
    [void]$Sb.Append("- This file has no per-port data. It exists so you can pick the right diagnostics command.$Nl$Nl")

    # Example values drawn from this fleet so the examples are runnable as written.
    # Ties broken by name: Windows PowerShell 5.1's Sort-Object is not stable, so equal client counts
    # came out in a different order there and the examples named another switch than on pwsh 7.
    $Access = @($Index.Devices | Where-Object { $_.Node.ScanStatus -eq 'Ok' } | Sort-Object -Property @{ Expression = { @(ConvertTo-AgentList $_.Node.Clients).Count }; Descending = $true }, @{ Expression = { [string]$_.Name } })
    $Ex1 = if ($Access.Count -gt 0) { & $Dn $Access[0] } else { '<switch>' }
    $Ex2 = if ($Access.Count -gt 1) { & $Dn $Access[1] } else { '<other-switch>' }
    $ExMac = 'aa:bb:cc:dd:ee:ff'; $ExIp = '10.0.0.50'; $ExPort = 'ge-0/0/12'
    if ($Access.Count -gt 0) { $FirstClient = @(ConvertTo-AgentList $Access[0].Node.Clients) | Where-Object { $_.Port } | Select-Object -First 1; if ($FirstClient) { $ExPort = Get-AgentPortBase ([string]$FirstClient.Port) } }
    foreach ($D in $Access) {
        foreach ($C in @(ConvertTo-AgentList $D.Node.Clients)) {
            if ($ExMac -eq 'aa:bb:cc:dd:ee:ff' -and $C.MAC) { $ExMac = ConvertTo-AgentMac $C.MAC }
            if ($ExIp -eq '10.0.0.50' -and (Test-AgentIPv4 ([string]$C.IP))) { $ExIp = [string]$C.IP }
        }
    }
    $VlanCount = @{}
    foreach ($D in $Index.Devices) { foreach ($V in @(ConvertTo-AgentList $D.Node.Vlans)) { $K = "$($V.Name)"; if ($VlanCount.ContainsKey($K)) { $VlanCount[$K]++ } else { $VlanCount[$K] = 1 } } }
    $ExVlan = 'VLAN_NAME'
    $PrinterVlan = $VlanCount.Keys | Where-Object { $_ -match '(?i)print' } | Sort-Object | Select-Object -First 1
    if ($VlanCount.Count -gt 0) { $ExVlan = ($VlanCount.GetEnumerator() | Sort-Object -Property @{ Expression = 'Value'; Descending = $true }, @{ Expression = 'Key' } | Select-Object -First 1).Key }
    $ExPrinterVlan = if ($PrinterVlan) { $PrinterVlan } else { $ExVlan }
    # Typed into the console, whose parser takes literal values only: quote anything unusual.
    $Q = { param($V) Format-AgentConsoleValue $V }
    $Ex1 = & $Q $Ex1; $Ex2 = & $Q $Ex2; $ExVlan = & $Q $ExVlan; $ExPrinterVlan = & $Q $ExPrinterVlan; $ExPort = & $Q $ExPort

    [void]$Sb.Append("## Instructions for the AI agent$Nl$Nl")
    [void]$Sb.Append("You are helping an operator debug a Juniper EX/QFX campus network crawled by PS_NetworkMapper. Workflow:$Nl$Nl")
    [void]$Sb.Append("1. From the user's question and the tables below, identify the switch(es), port, VLAN, and client MAC/IP involved.$Nl")
    [void]$Sb.Append("2. Give the user exactly ONE ``diag ...`` line (reference below) to type into the running PS_NetworkMapper console - the PowerShell window where ``Start-NetworkMapper.ps1`` is serving the web viewer (start it with ``.\Start-NetworkMapper.ps1 -AgentContext`` if it is not running; -AgentContext keeps this file fresh after every scan). It is NOT a separate script and NOT a PowerShell command line: do not prefix it with ``.\`` or a script name. Prefer one combined line over several. It reads the newest snapshot, writes a JSON dump, and prints the dump's path in that console.$Nl")
    [void]$Sb.Append("3. Ask the user to attach the dump file whose path the console printed. Diagnose from it: start with ``findings`` (heuristic hints, verify them), then confirm in ``devices``, ``paths``, ``matches`` and ``history``. The dump's ``readme`` explains every section.$Nl")
    [void]$Sb.Append("4. If something is missing, give one narrower follow-up ``diag`` line (e.g. add -Port, -Mac, -Detail Full, -Config Full, -Snapshots 6).$Nl")
    [void]$Sb.Append("5. Snapshots are point-in-time; if the problem started after the scan time above, ask the user to run a new scan first (from the web viewer), then type ``context`` in the console if this file is not refreshed automatically.$Nl$Nl")
    [void]$Sb.Append("### Command reference$Nl$Nl``````text$Nl$(Get-AgentCliReference)$Nl``````$Nl$Nl")
    [void]$Sb.Append("### Example console lines$Nl$Nl")
    [void]$Sb.Append("| User says | Type into the PS_NetworkMapper console |$Nl|---|---|$Nl")
    $Examples = @(
        @("Printers on $Ex1 are not working", "diag -Device $Ex1 -Find printer -Gateway"),
        @("A computer on $Ex1 can't reach the gateway (MAC known)", "diag -Mac $ExMac -Gateway"),
        @("A computer on $Ex1 can't reach the gateway (port known)", "diag -Device $Ex1 -Port $ExPort -Gateway"),
        @("Host $ExIp can't reach a server/printer on $Ex2", "diag -From $ExIp -To $Ex2 -Vlan $ExPrinterVlan"),
        @("Users on $Ex1 can't reach things on $Ex2 in VLAN $ExVlan", "diag -From $Ex1 -To $Ex2 -Vlan $ExVlan"),
        @("Where is MAC $ExMac / what is on that port", "diag -Mac $ExMac"),
        @("Where is $ExIp", "diag -IP $ExIp"),
        @("Find the device called/printer model X", "diag -Find 'model X'"),
        @("Port $ExPort on $Ex1 keeps dropping / flapping", "diag -Device $Ex1 -Port $ExPort -Snapshots 6 -Detail Full"),
        @("Phone/AP/camera on $Ex1 has no power", "diag -Device $Ex1 -Find phone"),
        @("802.1X login fails for user jdoe", "diag -Find jdoe"),
        @("802.1X login fails on port $ExPort of $Ex1", "diag -Device $Ex1 -Port $ExPort"),
        @("Everything in VLAN $ExVlan is broken", "diag -Vlan $ExVlan -Device $Ex1 -Gateway"),
        @("What is wrong anywhere?", "diag")
    )
    foreach ($E in $Examples) { [void]$Sb.Append("| $(ConvertTo-AgentMdCell $E[0]) | ``$($E[1])`` |$Nl") }
    [void]$Sb.Append("$Nl### Interpretation traps$Nl$Nl")
    foreach ($T in (Get-AgentInterpretationTraps)) { [void]$Sb.Append("- $T$Nl") }

    # Change examples drawn from this fleet: an LLDP link for the trunk example, an edge port for the others.
    $ChA = $Ex1; $ChB = $Ex2; $ChPortA = 'xe-0/1/0'; $ChPortB = 'xe-0/1/0'
    $ChLink = $Index.Links | Where-Object { $_.APort -and $_.BPort } | Select-Object -First 1
    if ($ChLink) {
        $ChA = & $Q (& $Dn $ChLink.A); $ChB = & $Q (& $Dn $ChLink.B)
        $ChPortA = Get-AgentLogicalPort -Dev $ChLink.A -Port $ChLink.APort; $ChPortB = Get-AgentLogicalPort -Dev $ChLink.B -Port $ChLink.BPort
    }
    [void]$Sb.Append((Get-AgentChangeInstructions -DeviceA $ChA -DeviceB $ChB -PortA $ChPortA -PortB $ChPortB -EdgeDevice $Ex1 -EdgePort $ExPort -Vlan $ExVlan))

    # Device table
    [void]$Sb.Append("$Nl## Devices$Nl$Nl")
    [void]$Sb.Append("| Host | IP | Model | Junos | Scan | Location | Up/Ports | Clients | Alarms |$Nl|---|---|---|---|---|---|---|---|---|$Nl")
    # A scriptblock, not -Property Name: the devices are hashtables, and 5.1's Sort-Object does not
    # read hashtable keys as properties (every key was $null, so the table was not sorted at all).
    foreach ($D in ($Index.Devices | Sort-Object -Property @{ Expression = { [string]$_.Name } })) {
        $R = Get-AgentDeviceSummaryRow -Index $Index -Dev $D
        $Model = $R.model
        if ($D.MemberCount -gt 1) { $Model = "$Model x$($D.PresentMembers)/$($D.MemberCount)" }
        $Ports = if ($null -ne $R.portsTotal) { "$($R.portsUp)/$($R.portsTotal)" } else { '' }
        [void]$Sb.Append("| $(ConvertTo-AgentMdCell (& $Dn $D)) | $($R.ip) | $(ConvertTo-AgentMdCell $Model) | $(ConvertTo-AgentMdCell $R.junos) | $(ConvertTo-AgentMdCell $R.scanStatus) | $(ConvertTo-AgentMdCell $R.location) | $Ports | $($R.clients) | $($R.alarms) |$Nl")
    }

    # VLAN catalog
    [void]$Sb.Append("$Nl## VLAN catalog$Nl$Nl")
    $VlanMap = @{}
    foreach ($D in $Index.Devices) {
        foreach ($V in @(ConvertTo-AgentList $D.Node.Vlans)) {
            $K = "$($V.Name)|$($V.Tag)"
            if (-not $VlanMap.ContainsKey($K)) { $VlanMap[$K] = New-Object System.Collections.Generic.List[string] }
            if (-not $VlanMap[$K].Contains((& $Dn $D))) { $VlanMap[$K].Add((& $Dn $D)) }
        }
    }
    $WithVlans = @($Index.Devices | Where-Object { $_.Captured.Contains('VLANS') } | ForEach-Object { & $Dn $_ })
    if ($VlanMap.Count -eq 0) { [void]$Sb.Append("No VLAN data captured.$Nl") }
    else {
        [void]$Sb.Append("| VLAN (tag) | Switches |$Nl|---|---|$Nl")
        foreach ($K in ($VlanMap.Keys | Sort-Object { $P = $_.Split('|'); $N = 0; [void][int]::TryParse($P[1], [ref]$N); $N }, { $_ })) {
            $P = $K.Split('|')
            $List = $VlanMap[$K]
            if ($WithVlans.Count -ge 6 -and $List.Count -gt ($WithVlans.Count / 2)) {
                $Missing = @($WithVlans | Where-Object { -not $List.Contains($_) } | Sort-Object)
                $Text = if ($Missing.Count -eq 0) { "all $($List.Count) switches with VLAN data" } else { "$($List.Count) switches: all except $($Missing -join ', ')" }
            } else { $Text = (@($List | Sort-Object) -join ', ') }
            [void]$Sb.Append("| $(ConvertTo-AgentMdCell $P[0]) ($($P[1])) | $Text |$Nl")
        }
    }

    # LLDP adjacency
    [void]$Sb.Append("$Nl## LLDP adjacency (scanned devices)$Nl$Nl")
    [void]$Sb.Append("Format: ``switchA:port <-> switchB:port``; flags: [1-sided] = seen from one end only, [BLK] = STP blocking or link down on an end.$Nl$Nl")
    $LinkLines = foreach ($L in $Index.Links) {
        $Flags = @()
        if ($null -eq $L.FromA -or $null -eq $L.FromB) { $Flags += '1-sided' }
        if (Test-AgentLinkBlocked $L) { $Flags += 'BLK' }
        $FlagText = if ($Flags.Count -gt 0) { " [$($Flags -join ',')]" } else { '' }
        $AP = Get-AgentLogicalPort -Dev $L.A -Port $L.APort
        $BP = if ($L.BPort) { Get-AgentLogicalPort -Dev $L.B -Port $L.BPort } else { '?' }
        $AText = if ($AP -ne $L.APort) { "$($L.APort)($AP)" } else { $L.APort }
        $BText = if ($L.BPort -and $BP -ne $L.BPort) { "$($L.BPort)($BP)" } else { $BP }
        "- $(& $Dn $L.A):$AText <-> $(& $Dn $L.B):$BText$FlagText"
    }
    foreach ($Line in ($LinkLines | Sort-Object)) { [void]$Sb.Append("$Line$Nl") }
    $Ext = foreach ($D in $Index.Devices) { foreach ($N in $D.ExternalNeighbors) { if ($N.ManagementIP -or ([string]$N.Description -match '(?i)juniper|cisco|arista|aruba|switch|router')) { "- $(& $Dn $D):$(Get-AgentPortBase ([string]$N.LocalPort)) -> $(Get-AgentFirstValue @($N.Hostname, $N.Description, 'unnamed') -SkipUnknown) ($(Get-AgentFirstValue @($N.ManagementIP, 'no mgmt IP') -SkipUnknown)) not scanned" } } }
    if ($Ext) {
        [void]$Sb.Append("$Nl Unscanned infrastructure neighbors:$Nl$Nl")
        foreach ($Line in ($Ext | Sort-Object | Select-Object -First 60)) { [void]$Sb.Append("$Line$Nl") }
    }

    # Gateways / L3
    [void]$Sb.Append("$Nl## Gateways and L3 interfaces$Nl$Nl")
    $L3Lines = foreach ($D in $Index.Devices) {
        foreach ($U in $D.L3Units) {
            if ($U.Parent -match '^(vme|me0|em0|fxp0)$' -and ([string]$U.LocalAddress).Split('/')[0] -eq $D.IP) { continue }
            "- $(& $Dn $D): $($U.Parent).$($U.Unit) $($U.LocalAddress) (admin $($U.Admin), link $($U.Link))"
        }
    }
    if ($L3Lines) { [void]$Sb.Append("Routed (non-management) interfaces:$Nl$Nl"); foreach ($Line in $L3Lines) { [void]$Sb.Append("$Line$Nl") }; [void]$Sb.Append($Nl) }
    else { [void]$Sb.Append("No scanned switch has a routed irb/vlan interface beyond its management address: gateways for client VLANs live on a router/firewall outside the scan, so -Gateway traces toward the STP root bridge.$Nl$Nl") }
    $ByHop = @{}
    foreach ($D in $Index.Devices) {
        $R = $D.Node.DefaultRoute
        $Hop = $null
        if ($R) { $Hop = Get-AgentKnown $R.NextHop }
        if (-not $Hop) { $Hop = '(none parsed)' }
        $Own = ''
        if ($Hop -ne '(none parsed)') {
            if ($Index.ByIp.ContainsKey([string]$Hop)) { $Own = " = $(& $Dn $Index.ByIp[[string]$Hop])" } else { $Own = ' (not a scanned device)' }
        }
        $K = "$Hop$Own"
        if (-not $ByHop.ContainsKey($K)) { $ByHop[$K] = New-Object System.Collections.Generic.List[string] }
        $ByHop[$K].Add((& $Dn $D))
    }
    [void]$Sb.Append("Default-route next hop -> switches using it:$Nl$Nl")
    foreach ($K in ($ByHop.Keys | Sort-Object)) { [void]$Sb.Append("- $K <- $(@($ByHop[$K] | Sort-Object) -join ', ')$Nl") }
    $Roots = @{}
    foreach ($D in $Index.Devices) { foreach ($B in @(ConvertTo-AgentList $D.Node.StpBridge)) { if ($B.RootId) { $K = "$($B.Scope) root $($B.RootId)"; if ($Roots.ContainsKey($K)) { $Roots[$K]++ } else { $Roots[$K] = 1 } } } }
    if ($Roots.Count -gt 0) {
        [void]$Sb.Append("$Nl STP roots seen (scope, root bridge id, switches agreeing):$Nl$Nl")
        foreach ($K in ($Roots.Keys | Sort-Object)) {
            $Mac = ($K -replace '^.* root \d+\.', '')
            $Owner = $Index.Devices | Where-Object { @(ConvertTo-AgentList $_.Node.StpBridge) | Where-Object { $_.BridgeId -and (([string]$_.BridgeId -replace '^\d+\.', '') -eq $Mac) } } | Select-Object -First 1
            $OwnerText = if ($Owner) { " = $(& $Dn $Owner)" } else { '' }
            [void]$Sb.Append("- $K$OwnerText ($($Roots[$K]))$Nl")
        }
    }

    if ($SnapshotNames) {
        [void]$Sb.Append("$Nl## Snapshots available (newest first)$Nl$Nl")
        foreach ($S in ($SnapshotNames | Select-Object -First 8)) { [void]$Sb.Append("- $S$Nl") }
    }
    return $Sb.ToString()
}

# Never throws to its caller's caller in the crawl path - FleetCrawl wraps it too.
function Write-AgentContextFile {
    param($Topology, [string]$SnapshotFile, $ScanTimestamp, $Locations, [Parameter(Mandatory = $true)][string]$Path, [string]$SnapshotDir)
    $Names = @()
    if ($SnapshotDir) { $Names = @(Get-AgentSnapshotFiles -SnapshotDir $SnapshotDir | ForEach-Object { $_.Name }) }
    $Md = New-AgentContextMarkdown -Topology $Topology -SnapshotFile $SnapshotFile -ScanTimestamp $ScanTimestamp -Locations @(ConvertTo-AgentLocationList $Locations) -SnapshotNames $Names
    $Dir = Split-Path -Parent $Path
    if ($Dir -and -not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
    Set-FileContentAtomic -DestinationPath $Path -Content $Md -Encoding utf8
    return $Path
}

# ------------------------------------------------------------------------------------------------
# The dump
# ------------------------------------------------------------------------------------------------

function Get-AgentDumpReadme {
    return [ordered]@{
        purpose = 'Diagnostics dump from PS_NetworkMapper for an AI agent. Built from a crawl snapshot (and optionally older snapshots) by the ''diag'' command of the PS_NetworkMapper console (Start-NetworkMapper.ps1). Credentials are never included; config secrets are redacted.'
        howToRead = @(
            'Start with findings.items (sorted high -> medium -> info). They are heuristics: each names a device/port; confirm in devices[].interfaces / paths / history.',
            'query shows the parameters used and how each was resolved (resolved devices, ports, MACs, VLANs) plus warnings (e.g. a name that matched nothing).',
            'matches holds where a -Mac/-IP was seen (edge = access port where the endpoint plugs in; uplink sightings are transit) and -Find hits.',
            'paths[] lists hop-by-hop L2 paths over LLDP links: both ends of every hop (port summary, STP per scope, VLANs) and whether each queried VLAN is carried on each end.',
            'devices[] (role selected = full view; role path = only the hop ports) holds summary, stackMembers, alarms, sections, routing, stpBridge, interfaces (summary rows + full rows), clients (with OUI vendor), medNeighbors, lldpNeighbors (with the far end''s view of the same link), vlans, macTable, arp, config.',
            'history compares the same device/ports across snapshots (newest first) - use it to tell current problems from old counters.'
        )
        portSummaryFields = 'port admin link desc speed duplex autoneg negotiation mtu media stp stpRole vlans("NAME(tag,T|U,mode)") bundle bundleMembers uplink lastFlappedSeconds carrierTransitions inErrors inDrops framingErrors crcErrors fecUncorrected outErrors outDrops inBps outBps alarms defects remoteFault bpduError loopDetectError poe poeAdmin poeOper poeMax poeUsed poeClass dot1x("state user mac") clients macs lldp med'
        traps = @(Get-AgentInterpretationTraps)
    }
}

# Builds the whole dump object. Returns @{ Dump; HistoryTargets } - history is attached by the caller.
function New-AgentDiagnosticsDump {
    param(
        $Index,
        [hashtable]$SnapshotInfo,
        [string[]]$Device, [string[]]$Port, [string[]]$Mac, [string[]]$IP, [string[]]$Vlan,
        [string]$From, [string]$To, [switch]$Gateway, [string[]]$Find,
        [ValidateSet('Auto', 'Summary', 'Full')][string]$Detail = 'Auto',
        [ValidateSet('None', 'Relevant', 'Full')][string]$Config = 'Relevant',
        [hashtable]$QueryEcho
    )
    $Warnings = New-Object System.Collections.Generic.List[string]
    $Findings = New-Object System.Collections.Generic.List[object]
    $NewSet = { New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
    # Selection: DevId -> @{ Dev; Role; Ports (HashSet or $null = all); Focus (HashSet); Reasons }
    $Sel = [ordered]@{}
    $AddSel = {
        param($Dev, [string]$Role, [string]$PortName, [string]$Reason, [switch]$WholeDevice, [switch]$Focus)
        $Key = [string]$Dev.Id
        if (-not $Sel.Contains($Key)) {
            $Sel[$Key] = @{ Dev = $Dev; Role = $Role; Ports = (& $NewSet); Focus = (& $NewSet); Whole = $false; Reasons = (New-Object System.Collections.Generic.List[string]) }
        }
        $E = $Sel[$Key]
        if ($Role -eq 'selected') { $E.Role = 'selected' }
        if ($WholeDevice) { $E.Whole = $true }
        if ($PortName) {
            $Base = Get-AgentPortBase $PortName
            [void]$E.Ports.Add($Base)
            $Lg = Get-AgentLogicalPort -Dev $Dev -Port $Base
            [void]$E.Ports.Add($Lg)
            if ($Focus) { [void]$E.Focus.Add($Base) }
        }
        if ($Reason -and -not $E.Reasons.Contains($Reason)) { $E.Reasons.Add($Reason) }
    }
    $QueryVlans = New-Object System.Collections.Generic.List[object]
    $AddVlan = {
        param($Name, $Tag)
        foreach ($Q in $QueryVlans) { if (($Name -and $Q.Name -eq $Name) -or ($null -ne $Tag -and [string]$Q.Tag -eq [string]$Tag)) { return } }
        $QueryVlans.Add(@{ Name = $Name; Tag = $Tag })
    }
    $MacFilter = & $NewSet
    $Matches_ = [ordered]@{}

    # --- -Device
    $SelectedDevs = New-Object System.Collections.Generic.List[object]
    foreach ($Q in @($Device | Where-Object { $_ })) {
        $Found = @(Find-AgentDevice -Index $Index -Query $Q)
        if ($Found.Count -eq 0) {
            $Close = @($Index.Devices | Where-Object { $_.Short -and $Q.Length -ge 3 -and $_.Short.ToLowerInvariant().Contains($Q.Substring(0, [math]::Min(4, $Q.Length)).ToLowerInvariant()) } | Select-Object -First 8 | ForEach-Object { $_.Name })
            if ($Close.Count -gt 0) { $Warnings.Add("-Device '$Q' matched no device in this snapshot. Similar names: $($Close -join ', ').") }
            else { $Warnings.Add("-Device '$Q' matched no device in this snapshot (and no similar name). Give a hostname, short name, IP, serial or wildcard (sw-lib-*).") }
            continue
        }
        $ExactCount = @(Find-AgentDeviceExact -Index $Index -Query $Q).Count
        if ($ExactCount -gt 1) { $Warnings.Add("-Device '$Q' is ambiguous: $ExactCount devices have this exact name/IP/serial ($(@($Found | Select-Object -First 6 | ForEach-Object { "$($_.Name) ($($_.IP))" }) -join ', ')); all are included. Use a name or IP only one of them has.") }
        if ($Found.Count -gt 10) { $Warnings.Add("-Device '$Q' matched $($Found.Count) devices; only the first 10 are dumped. Narrow the pattern."); $Found = $Found[0..9] }
        foreach ($D in $Found) { if (-not ($SelectedDevs | Where-Object { $_.Id -eq $D.Id })) { $SelectedDevs.Add($D) } }
    }

    # --- -Vlan
    foreach ($Q in @($Vlan | Where-Object { $_ })) {
        $Hit = $false
        foreach ($D in $Index.Devices) {
            foreach ($V in @(ConvertTo-AgentList $D.Node.Vlans)) {
                if ([string]$V.Name -eq $Q -or [string]$V.Tag -eq $Q) { & $AddVlan ([string]$V.Name) $V.Tag; $Hit = $true }
            }
        }
        if (-not $Hit) {
            if ($Q -match '^\d+$') { & $AddVlan $null ([int]$Q) } else { & $AddVlan $Q $null }
            $Warnings.Add("-Vlan '$Q' is not defined on any scanned device.")
        }
    }

    # --- -Port (applies to the -Device selection)
    $PortQueries = @($Port | Where-Object { $_ })
    foreach ($D in $SelectedDevs) {
        if ($PortQueries.Count -eq 0) { & $AddSel $D 'selected' $null 'matched -Device' -WholeDevice; continue }
        foreach ($PQ in $PortQueries) {
            $Base = Get-AgentPortBase $PQ
            $Hits = @()
            if ($D.IfMap.ContainsKey($Base)) { $Hits = @($Base) }
            elseif ($Base -match '[\*\?]') { $Hits = @($D.Ifaces | Where-Object { [string]$_.Port -like $Base } | ForEach-Object { [string]$_.Port }) }
            else { $Hits = @($D.Ifaces | Where-Object { ([string]$_.Port).EndsWith("-$Base") } | ForEach-Object { [string]$_.Port }) }
            if ($Hits.Count -eq 0) { $Warnings.Add("-Port '$PQ' not found on $($D.Name)."); & $AddSel $D 'selected' $null 'matched -Device' }
            foreach ($H in $Hits) { & $AddSel $D 'selected' $H "port $H requested" -Focus }
        }
    }
    if ($PortQueries.Count -gt 0 -and $SelectedDevs.Count -eq 0 -and -not $Mac -and -not $IP) { $Warnings.Add('-Port needs -Device (or -Mac/-IP) to know which switch.') }

    # --- -Mac
    $MacResults = New-Object System.Collections.Generic.List[object]
    $Endpoints = New-Object System.Collections.Generic.List[object]   # @{ Dev; Port; Label }
    foreach ($Q in @($Mac | Where-Object { $_ })) {
        $Key = ConvertTo-AgentMacKey $Q
        if ($null -eq $Key) { $Warnings.Add("-Mac '$Q' is not a MAC address or prefix."); continue }
        [void]$MacFilter.Add($Key)
        $S = @(Find-AgentMacSightings -Index $Index -MacKey $Key)
        $Edge = @(Select-AgentEdgeSightings $S)
        $Vi = Get-AgentVendorInfo $Key
        $MacResults.Add([ordered]@{ query = $Q; mac = (ConvertTo-AgentMac $Key); vendor = $Vi.vendor; vendorCategory = $Vi.category; edgeSightings = @($Edge | ForEach-Object { $X = [ordered]@{}; foreach ($K in $_.Keys) { if ($K -ne 'DevId') { $X[$K] = $_[$K] } }; $X }); allSightings = @($S | Select-Object -First 200 | ForEach-Object { $X = [ordered]@{}; foreach ($K in $_.Keys) { if ($K -ne 'DevId') { $X[$K] = $_[$K] } }; $X }) })
        if ($S.Count -eq 0) { $Warnings.Add("-Mac '$Q' was not seen anywhere in this snapshot (not in Clients, MAC tables, ARP, or LLDP).") }
        $EdgeDevs = @($Edge | ForEach-Object { $_.DevId } | Select-Object -Unique)
        if ($EdgeDevs.Count -gt 1 -and $Key.Length -eq 12) { $Findings.Add((New-AgentFinding 'high' 'mac-on-multiple-edge-ports' $Edge[0].device $Edge[0].port "MAC $(ConvertTo-AgentMac $Key) is learned on access ports of $($EdgeDevs.Count) different switches - duplicate/cloned MAC, a loop, or a bridged device." @{ edges = @($Edge | ForEach-Object { "$($_.device):$($_.port)" }) })) }
        foreach ($E in ($Edge | Select-Object -First 5)) {
            $D = $Index.Devices[[int]$E.DevId]
            & $AddSel $D 'selected' $E.port "MAC $(ConvertTo-AgentMac $Key) at $($E.port)" -Focus
            if ($E.vlan) { & $AddVlan ([string]$E.vlan) $E.vlanTag }
            if ($Key.Length -eq 12) { $Endpoints.Add(@{ Dev = $D; Port = $E.port; Label = "MAC $(ConvertTo-AgentMac $Key)" }) }
        }
        if ($Edge.Count -eq 0) {
            foreach ($E in ($S | Where-Object { $_.source -in @('Clients', 'MacTable') } | Select-Object -First 3)) {
                & $AddSel $Index.Devices[[int]$E.DevId] 'selected' $E.port "MAC seen (uplink) at $($E.port)" -Focus
            }
        }
    }
    if ($MacResults.Count -gt 0) { $Matches_.mac = $MacResults.ToArray() }

    # --- -IP
    $IpResults = New-Object System.Collections.Generic.List[object]
    foreach ($Q in @($IP | Where-Object { $_ })) {
        if (-not (Test-AgentIPv4 $Q)) { $Warnings.Add("-IP '$Q' is not an IPv4 address."); continue }
        $S = @(Find-AgentIpSightings -Index $Index -Ip $Q)
        $Macs = @($S | Where-Object { $_.mac } | ForEach-Object { ConvertTo-AgentMacKey $_.mac } | Select-Object -Unique)
        $Entry = [ordered]@{ query = $Q; sightings = @($S | ForEach-Object { $X = [ordered]@{}; foreach ($K in $_.Keys) { if ($K -ne 'DevId') { $X[$K] = $_[$K] } }; $X }); macs = @($Macs | ForEach-Object { ConvertTo-AgentMac $_ }); edgeSightings = @() }
        $DevHit = $S | Where-Object { $_.source -eq 'DeviceAddress' } | Select-Object -First 1
        if ($DevHit) {
            $D = $Index.Devices[[int]$DevHit.DevId]
            & $AddSel $D 'selected' $null "IP $Q is this device" -WholeDevice
            $Endpoints.Add(@{ Dev = $D; Port = $null; Label = "device $Q" })
        }
        if ($Macs.Count -gt 1) { $Findings.Add((New-AgentFinding 'high' 'ip-on-multiple-macs' $(if ($S.Count -gt 0) { $S[0].device } else { $null }) $null "IP $Q is claimed by $($Macs.Count) different MACs ($(@($Macs | ForEach-Object { ConvertTo-AgentMac $_ }) -join ', ')) - duplicate IP / IP conflict." $null)) }
        $EdgeAll = New-Object System.Collections.Generic.List[object]
        foreach ($K in $Macs) {
            [void]$MacFilter.Add($K)
            $Edge = @(Select-AgentEdgeSightings @(Find-AgentMacSightings -Index $Index -MacKey $K))
            foreach ($E in ($Edge | Select-Object -First 3)) {
                $EdgeAll.Add($E)
                $D = $Index.Devices[[int]$E.DevId]
                & $AddSel $D 'selected' $E.port "IP $Q (MAC $(ConvertTo-AgentMac $K)) at $($E.port)" -Focus
                if ($E.vlan) { & $AddVlan ([string]$E.vlan) $E.vlanTag }
                $Endpoints.Add(@{ Dev = $D; Port = $E.port; Label = "IP $Q" })
            }
        }
        $Entry.edgeSightings = @($EdgeAll | ForEach-Object { $X = [ordered]@{}; foreach ($K in $_.Keys) { if ($K -ne 'DevId') { $X[$K] = $_[$K] } }; $X })
        $Off = $S | Where-Object { $_.source -eq 'RoutedSubnet' }
        foreach ($O in $Off) { $Entry["routedBy"] = "$($O.device) $($O.port) $($O.subnet)" }
        if ($S.Count -eq 0) { $Warnings.Add("-IP '$Q' was not seen anywhere in this snapshot (no client, ARP, LLDP or device address).") }
        $IpResults.Add($Entry)
    }
    if ($IpResults.Count -gt 0) { $Matches_.ip = $IpResults.ToArray() }

    # --- -Find
    $FindResults = New-Object System.Collections.Generic.List[object]
    foreach ($Q in @($Find | Where-Object { $_ })) {
        $Scope = if ($SelectedDevs.Count -gt 0) { $SelectedDevs } else { $Index.Devices }
        $Hits = @(Find-AgentText -Index $Index -Devices $Scope -Term $Q)
        $HitDevs = @($Hits | ForEach-Object { $_.DevId } | Select-Object -Unique)
        $FindResults.Add([ordered]@{ query = $Q; scope = $(if ($SelectedDevs.Count -gt 0) { 'selected devices' } else { 'whole fleet' }); hitCount = $Hits.Count; devicesWithHits = $HitDevs.Count; hits = @($Hits | Select-Object -First 300 | ForEach-Object { $X = [ordered]@{}; foreach ($K in $_.Keys) { if ($K -ne 'DevId') { $X[$K] = $_[$K] } }; $X }) })
        if ($Hits.Count -eq 0) { $Warnings.Add("-Find '$Q' matched nothing in the $(if ($SelectedDevs.Count -gt 0) { 'selected devices' } else { 'fleet' }).") }
        foreach ($H in $Hits) { if ($H.kind -eq 'vlan') { & $AddVlan ([string]$H.vlan) $H.vlanTag } elseif ($H.vlan -and $Q -match '^(?i)printers?$' -and [string]$H.vlan -match $script:AgentPrinterTextRx) { & $AddVlan ([string]$H.vlan) $null } }
        $Expand = ($SelectedDevs.Count -gt 0) -or ($HitDevs.Count -le 5)
        if (-not $Expand) { $Warnings.Add("-Find '$Q' hit $($HitDevs.Count) devices; only the hit list is included. Add -Device to dump a switch in full.") }
        foreach ($H in $Hits) {
            if (-not $Expand -or -not $H.port) { continue }
            $D = $Index.Devices[[int]$H.DevId]
            & $AddSel $D 'selected' $H.port "-Find '$Q' hit on $($H.port)" -Focus
            if ($H.mac) { $K = ConvertTo-AgentMacKey $H.mac; if ($K) { [void]$MacFilter.Add($K) } }
        }
    }
    if ($FindResults.Count -gt 0) { $Matches_.find = $FindResults.ToArray() }

    # Endpoint for -From/-To
    $ResolveEndpoint = {
        param([string]$Text)
        if (-not $Text) { return $null }
        $K = ConvertTo-AgentMacKey $Text
        if ($K -and $K.Length -eq 12 -and $Text -match '[:\-\.]|^[0-9A-Fa-f]{12}$') {
            [void]$MacFilter.Add($K)
            $Edge = @(Select-AgentEdgeSightings @(Find-AgentMacSightings -Index $Index -MacKey $K))
            if ($Edge.Count -gt 0) { if ($Edge[0].vlan) { & $AddVlan ([string]$Edge[0].vlan) $Edge[0].vlanTag }; return @{ Dev = $Index.Devices[[int]$Edge[0].DevId]; Port = $Edge[0].port; Label = "MAC $(ConvertTo-AgentMac $K)" } }
            $Warnings.Add("Endpoint '$Text' (MAC) not found on any access port."); return $null
        }
        if (Test-AgentIPv4 $Text) {
            if ($Index.ByIp.ContainsKey($Text)) { return @{ Dev = $Index.ByIp[$Text]; Port = $null; Label = "device $Text" } }
            $S = @(Find-AgentIpSightings -Index $Index -Ip $Text)
            foreach ($Mk in @($S | Where-Object { $_.mac } | ForEach-Object { ConvertTo-AgentMacKey $_.mac } | Select-Object -Unique)) {
                [void]$MacFilter.Add($Mk)
                $Edge = @(Select-AgentEdgeSightings @(Find-AgentMacSightings -Index $Index -MacKey $Mk))
                if ($Edge.Count -gt 0) { if ($Edge[0].vlan) { & $AddVlan ([string]$Edge[0].vlan) $Edge[0].vlanTag }; return @{ Dev = $Index.Devices[[int]$Edge[0].DevId]; Port = $Edge[0].port; Label = "IP $Text" } }
            }
            $Warnings.Add("Endpoint '$Text' (IP) not located on any access port."); return $null
        }
        $D = @(Find-AgentDevice -Index $Index -Query $Text)
        if ($D.Count -eq 0) { $Warnings.Add("Endpoint '$Text' matched no device."); return $null }
        if ($D.Count -gt 1) { $Warnings.Add("Endpoint '$Text' is ambiguous: it matched $($D.Count) devices ($(@($D | Select-Object -First 6 | ForEach-Object { "$($_.Name) ($($_.IP))" }) -join ', ')); using $($D[0].Name). Give a name or IP only one of them has.") }
        return @{ Dev = $D[0]; Port = $null; Label = $D[0].Name }
    }

    $PathJobs = New-Object System.Collections.Generic.List[object]
    $FromEp = $null
    if ($From) { $FromEp = & $ResolveEndpoint $From; if ($FromEp) { & $AddSel $FromEp.Dev 'selected' $FromEp.Port "-From endpoint" -Focus } }
    if ($To) {
        $ToEp = & $ResolveEndpoint $To
        if ($ToEp) { & $AddSel $ToEp.Dev 'selected' $ToEp.Port "-To endpoint" -Focus }
        $Starts = @()
        if ($FromEp) { $Starts = @($FromEp) } elseif ($Endpoints.Count -gt 0) { $Starts = @($Endpoints[0]) } elseif ($SelectedDevs.Count -gt 0) { $Starts = @(@{ Dev = $SelectedDevs[0]; Port = $null; Label = $SelectedDevs[0].Name }) }
        if ($Starts.Count -eq 0) { $Warnings.Add('-To needs a start: give -From, -Device, -Mac or -IP.') }
        foreach ($S in $Starts) { if ($ToEp) { $PathJobs.Add(@{ From = $S; To = $ToEp; Kind = 'to' }) } }
    }
    if ($Gateway) {
        $Starts = New-Object System.Collections.Generic.List[object]
        if ($FromEp) { $Starts.Add($FromEp) }
        foreach ($E in $Endpoints) { if ($Starts.Count -lt 3) { $Starts.Add($E) } }
        if ($Starts.Count -eq 0) { foreach ($D in ($SelectedDevs | Select-Object -First 3)) { $Starts.Add(@{ Dev = $D; Port = $null; Label = $D.Name }) } }
        if ($Starts.Count -eq 0) { $Warnings.Add('-Gateway needs a start: give -Device, -Mac, -IP or -From.') }
        $Done = @{}
        foreach ($S in $Starts) {
            if ($Done.ContainsKey([string]$S.Dev.Id)) { continue }
            $Done[[string]$S.Dev.Id] = $true
            $G = Resolve-AgentGatewayTarget -Index $Index -Dev $S.Dev
            $PathJobs.Add(@{ From = $S; To = $(if ($G.Target) { @{ Dev = $G.Target; Port = $null; Label = $G.Target.Name } } else { $null }); Kind = 'gateway'; Gateway = $G })
        }
    }

    # Paths
    $Paths = New-Object System.Collections.Generic.List[object]
    $LinksChecked = @{}
    $QV = $QueryVlans.ToArray()
    foreach ($J in $PathJobs) {
        $PathOut = [ordered]@{ kind = $J.Kind; from = $J.From.Label; fromDevice = $J.From.Dev.Name; fromPort = $J.From.Port }
        if ($J.Kind -eq 'gateway') {
            $G = $J.Gateway
            $PathOut.gateway = [ordered]@{ method = $G.Method; nextHop = $G.NextHop; target = $(if ($G.Target) { $G.Target.Name } else { $null }); note = $G.Note }
            # The next hop's MAC, and where each switch on the way learned it, pinpoints the egress port.
            if ($G.NextHop) {
                $GwMacs = @(foreach ($D in $Index.Devices) { foreach ($A in @(ConvertTo-AgentList $D.Node.ArpEntries)) { if ([string]$A.IP -eq [string]$G.NextHop) { Get-AgentMacFieldKey $A.MAC } } }) | Select-Object -Unique
                $PathOut.gateway.nextHopMacs = @($GwMacs | ForEach-Object { ConvertTo-AgentMac $_ })
                $PathOut.gateway.nextHopMacSightings = @(foreach ($K in $GwMacs) { Find-AgentMacSightings -Index $Index -MacKey $K | Where-Object { $_.source -eq 'MacTable' } | Select-Object -First 30 | ForEach-Object { "$($_.device):$($_.port) vlan $($_.vlan)" } })
            }
        }
        $PathOut.to = $(if ($J.To) { $J.To.Label } else { $null })
        $PathOut.toDevice = $(if ($J.To) { $J.To.Dev.Name } else { $null })
        $PathOut.toPort = $(if ($J.To) { $J.To.Port } else { $null })
        $PathOut.queriedVlans = @($QV | ForEach-Object { "$($_.Name)($($_.Tag))" })
        if (-not $J.To) { $PathOut.found = $false; $PathOut.hops = @(); $Paths.Add($PathOut); continue }
        $R = Find-AgentPath -Index $Index -FromDev $J.From.Dev -ToDev $J.To.Dev
        $PathOut.found = $R.Found
        $PathOut.usedBlockedLinks = $R.UsedBlockedLinks
        if ($R.UsedBlockedLinks) { $Findings.Add((New-AgentFinding 'high' 'path-only-via-blocked-links' $J.From.Dev.Name $null "The only LLDP path from $($J.From.Dev.Name) to $($J.To.Dev.Name) crosses a link that is STP-blocking or down - L2 traffic between them has no forwarding path." $null)) }
        if (-not $R.Found) { $Findings.Add((New-AgentFinding 'high' 'no-lldp-path' $J.From.Dev.Name $null "No LLDP path from $($J.From.Dev.Name) to $($J.To.Dev.Name) among scanned devices (a device in between is unscanned, LLDP is off on a link, or they are really disconnected)." $null)) }
        $Hops = New-Object System.Collections.Generic.List[object]
        $N = 0
        foreach ($Step in $R.Steps) {
            $N++
            $Hops.Add((Get-AgentHopView -Index $Index -Step $Step -Number $N -QueryVlans $QV))
            & $AddSel $Step.From 'path' $Step.FromPort "path hop $N" -Focus
            if ($Step.ToPort) { & $AddSel $Step.To 'path' $Step.ToPort "path hop $N" -Focus } else { & $AddSel $Step.To 'path' $null "path hop $N" }
            $LKey = "$($Step.Link.A.Id)|$($Step.Link.APort)|$($Step.Link.B.Id)|$($Step.Link.BPort)"
            if (-not $LinksChecked.ContainsKey($LKey)) {
                $LinksChecked[$LKey] = $true
                foreach ($F in @(Get-AgentLinkFindings -Index $Index -Link $Step.Link -QueryVlans $QV)) { $Findings.Add($F) }
            }
            foreach ($V in $QV) {
                $FL = Get-AgentInterface -Dev $Step.From -Port (Get-AgentLogicalPort -Dev $Step.From -Port $Step.FromPort)
                $TL = if ($Step.ToPort) { Get-AgentInterface -Dev $Step.To -Port (Get-AgentLogicalPort -Dev $Step.To -Port $Step.ToPort) } else { $null }
                $CF = Test-AgentVlanCarried -Dev $Step.From -Iface $FL -Vlan $V
                $CT = Test-AgentVlanCarried -Dev $Step.To -Iface $TL -Vlan $V
                if ($CF -eq $false -or $CT -eq $false) {
                    $Findings.Add((New-AgentFinding 'high' 'queried-vlan-not-carried' $Step.From.Name $Step.FromPort "VLAN $($V.Name)($($V.Tag)) is NOT carried on path hop $N ($($Step.From.Name):$($Step.FromPort) carries=$CF, $($Step.To.Name):$($Step.ToPort) carries=$CT). Traffic in that VLAN stops here." @{ hop = $N; fromCarries = $CF; toCarries = $CT }))
                }
            }
        }
        # The endpoint's own access port must carry the VLAN too.
        foreach ($Ep in @($J.From, $J.To)) {
            if (-not $Ep -or -not $Ep.Port) { continue }
            foreach ($V in $QV) {
                $EI = Get-AgentInterface -Dev $Ep.Dev -Port (Get-AgentLogicalPort -Dev $Ep.Dev -Port $Ep.Port)
                if ((Test-AgentVlanCarried -Dev $Ep.Dev -Iface $EI -Vlan $V) -eq $false -and $QV.Count -eq 1) {
                    $Findings.Add((New-AgentFinding 'medium' 'endpoint-port-lacks-vlan' $Ep.Dev.Name $Ep.Port "Endpoint port $($Ep.Dev.Name):$($Ep.Port) is not a member of queried VLAN $($V.Name)($($V.Tag)) (it carries: $(@(Format-AgentVlanMembership $EI) -join ' '))." $null))
                }
            }
        }
        $PathOut.hops = $Hops.ToArray()
        $Paths.Add($PathOut)
    }

    # VLAN-only query with no device: list where the VLAN lives.
    $VlanCatalog = $null
    if ($QueryVlans.Count -gt 0) {
        $VlanCatalog = @(foreach ($V in $QueryVlans) {
            $Where = @(foreach ($D in $Index.Devices) {
                foreach ($DV in @(ConvertTo-AgentList $D.Node.Vlans)) {
                    if (($V.Name -and $DV.Name -eq $V.Name) -or ($null -ne $V.Tag -and [string]$DV.Tag -eq [string]$V.Tag)) {
                        "$($D.Name): $(@(ConvertTo-AgentList $DV.Interfaces).Count) ports"
                    }
                }
            })
            [ordered]@{ vlan = "$($V.Name)($($V.Tag))"; definedOn = $Where }
        })
    }

    $VlanNameFilter = $null
    if ($QueryVlans.Count -gt 0) { $VlanNameFilter = & $NewSet; foreach ($V in $QueryVlans) { if ($V.Name) { [void]$VlanNameFilter.Add([string]$V.Name) } } }
    $MacArg = if ($MacFilter.Count -gt 0) { $MacFilter } else { $null }

    # Device sections + device/interface/link findings
    $DevOut = New-Object System.Collections.Generic.List[object]
    $HistoryTargets = New-Object System.Collections.Generic.List[object]
    $Overview = $Sel.Count -eq 0 -and $Paths.Count -eq 0 -and -not $Find
    foreach ($Key in $Sel.Keys) {
        $E = $Sel[$Key]
        $D = $E.Dev
        $PortFilter = if ($E.Whole) { $null } else { $E.Ports }
        $DevFindings = New-Object System.Collections.Generic.List[object]
        foreach ($F in @(Get-AgentDeviceFindings -Index $Index -Dev $D)) { $DevFindings.Add($F) }
        foreach ($I in $D.Ifaces) {
            $P = [string]$I.Port
            $IsSel = $E.Ports.Contains($P) -or $E.Focus.Contains($P)
            if ($E.Role -eq 'path' -and -not $IsSel) { continue }
            # A port-scoped selection reports its own ports and the uplinks, not the whole switch.
            if ($null -ne $PortFilter -and -not $IsSel -and -not $D.UplinkPorts.Contains($P)) { continue }
            foreach ($F in @(Get-AgentInterfaceFindings -Dev $D -Iface $I -Selected:$IsSel)) { $DevFindings.Add($F) }
        }
        if ($E.Role -eq 'selected') {
            foreach ($L in $D.Links) {
                $Mine = if ($L.A.Id -eq $D.Id) { $L.APort } else { $L.BPort }
                if ($null -ne $PortFilter -and -not $PortFilter.Contains([string]$Mine) -and -not $D.UplinkPorts.Contains([string]$Mine)) { continue }
                $LKey = "$($L.A.Id)|$($L.APort)|$($L.B.Id)|$($L.BPort)"
                if ($LinksChecked.ContainsKey($LKey)) { continue }
                $LinksChecked[$LKey] = $true
                foreach ($F in @(Get-AgentLinkFindings -Index $Index -Link $L -QueryVlans $QV)) { $DevFindings.Add($F) }
            }
        }
        # Ports named in findings get the full field view too.
        $Sorted = @($DevFindings | Sort-Object -Property @{ Expression = { Get-AgentSeverityRank $_.severity } }, @{ Expression = { [string]$_.port } })
        $Cap = 80
        if ($Sorted.Count -gt $Cap) { $Warnings.Add("$($D.Name): $($Sorted.Count) findings, only the top $Cap kept."); $Sorted = $Sorted[0..($Cap - 1)] }
        foreach ($F in $Sorted) {
            $Findings.Add($F)
            if ($F.port -and $F.severity -ne 'info' -and $E.Focus.Count -lt 40 -and $D.IfMap.ContainsKey([string]$F.port) -and $F.device -eq $D.Name -and ($null -eq $PortFilter -or $PortFilter.Contains([string]$F.port))) { [void]$E.Focus.Add([string]$F.port) }
        }
        $Detail_ = Get-AgentDeviceDetail -Index $Index -Dev $D -Role $E.Role -PortFilter $PortFilter -FocusPorts $E.Focus -VlanFilter $VlanNameFilter -MacFilter $MacArg -Detail $Detail -Config $(if ($E.Role -eq 'path' -and $Config -eq 'Full') { 'Relevant' } else { $Config })
        $Detail_.Insert(1, 'selectedBecause', $E.Reasons.ToArray())
        $DevOut.Add($Detail_)
        $HPorts = New-Object System.Collections.Generic.List[string]
        foreach ($P in $E.Focus) { if ($HPorts.Count -lt 40) { $HPorts.Add([string]$P) } }
        # Ports with a cumulative counter finding get history too, so a counter that grew between
        # snapshots is raised (Add-AgentHistoryToDump).
        foreach ($F in $Sorted) { if ($F.evidence -is [System.Collections.IDictionary] -and $F.evidence.Contains('cumulative') -and $F.port -and -not $HPorts.Contains([string]$F.port) -and $HPorts.Count -lt 60) { $HPorts.Add([string]$F.port) } }
        $HistoryTargets.Add(@{ Ip = $D.IP; Name = $D.Name; Ports = $HPorts.ToArray(); Uplinks = @($HPorts | Where-Object { $D.UplinkPorts.Contains($_) }) })
    }
    if ($Overview) {
        $OverviewCounterPorts = 0
        foreach ($D in $Index.Devices) {
            foreach ($F in @(Get-AgentDeviceFindings -Index $Index -Dev $D)) { if ($F.severity -ne 'info') { $Findings.Add($F) } }
            $CounterPorts = New-Object System.Collections.Generic.List[string]
            foreach ($I in $D.Ifaces) {
                foreach ($F in @(Get-AgentInterfaceFindings -Dev $D -Iface $I)) {
                    if ($F.severity -ne 'info') { $Findings.Add($F) }
                    # Cumulative counters stay out of the overview unless history shows them growing:
                    # those ports are compared with the older snapshots (history-errors-rising).
                    if ($F.evidence -is [System.Collections.IDictionary] -and $F.evidence.Contains('cumulative') -and -not $CounterPorts.Contains([string]$F.port)) { $CounterPorts.Add([string]$F.port) }
                }
            }
            if ($CounterPorts.Count -gt 0 -and $OverviewCounterPorts -lt 400) {
                $Take = @($CounterPorts | Select-Object -First 40)
                $OverviewCounterPorts += $Take.Count
                $HistoryTargets.Add(@{ Ip = $D.IP; Name = $D.Name; Ports = $Take; Uplinks = @($Take | Where-Object { $D.UplinkPorts.Contains($_) }); CountersOnly = $true })
            }
        }
        foreach ($L in $Index.Links) { foreach ($F in @(Get-AgentLinkFindings -Index $Index -Link $L -QueryVlans @())) { if ($F.severity -ne 'info') { $Findings.Add($F) } } }
        foreach ($F in @(Get-AgentFleetDuplicateFindings -Index $Index)) { $Findings.Add($F) }
    }

    # Dedupe and sort findings.
    $SeenF = @{}
    $FinalF = New-Object System.Collections.Generic.List[object]
    foreach ($F in ($Findings | Sort-Object -Property @{ Expression = { Get-AgentSeverityRank $_.severity } }, @{ Expression = { [string]$_.device } }, @{ Expression = { [string]$_.port } })) {
        $K = "$($F.code)|$($F.device)|$($F.port)|$($F.message)"
        if ($SeenF.ContainsKey($K)) { continue }
        $SeenF[$K] = $true
        $FinalF.Add($F)
    }
    $MaxF = if ($Overview) { 400 } else { 300 }
    $Truncated = 0
    if ($FinalF.Count -gt $MaxF) { $Truncated = $FinalF.Count - $MaxF; $FinalF = [System.Collections.Generic.List[object]]@($FinalF | Select-Object -First $MaxF) }

    $Dump = [ordered]@{}
    $Dump.readme = Get-AgentDumpReadme
    $Dump.schemaVersion = $script:AgentExportSchemaVersion
    $Dump.generated = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    $Dump.query = [ordered]@{
        parameters = $QueryEcho
        mode = $(if ($Overview) { 'fleet-overview' } else { 'targeted' })
        resolved = [ordered]@{
            devices = @(foreach ($K in $Sel.Keys) {
                $PortList = [object[]]@($Sel[$K].Ports | Sort-Object)
                if ($Sel[$K].Whole) { $PortList = 'all' }
                [ordered]@{ device = $Sel[$K].Dev.Name; role = $Sel[$K].Role; ports = $PortList; because = $Sel[$K].Reasons.ToArray() }
            })
            vlans = @($QueryVlans | ForEach-Object { "$($_.Name)($($_.Tag))" })
            macs = @($MacFilter | ForEach-Object { ConvertTo-AgentMac $_ })
        }
        warnings = $Warnings.ToArray()
    }
    $Dump.snapshot = $SnapshotInfo
    $Dump.findings = [ordered]@{
        note = 'HEURISTIC hints computed by PowerShell from the snapshot - not conclusions. Each names the evidence; verify it in devices/paths/history. Severity: high = likely service-affecting, medium = worth checking, info = context (routine on a healthy fleet: one port''s 802.1X failure, cumulative error counters, pruned trunk VLANs, standing chassis alarms). The fleet overview lists high and medium only.'
        counts = [ordered]@{ high = @($FinalF | Where-Object { $_.severity -eq 'high' }).Count; medium = @($FinalF | Where-Object { $_.severity -eq 'medium' }).Count; info = @($FinalF | Where-Object { $_.severity -eq 'info' }).Count; truncated = $Truncated }
        items = $FinalF.ToArray()
    }
    $Dump.matches = $Matches_
    if ($VlanCatalog) { $Dump.vlans = $VlanCatalog }
    $Dump.paths = $Paths.ToArray()
    if ($Overview) { $Dump.fleet = @(foreach ($D in $Index.Devices) { Get-AgentDeviceSummaryRow -Index $Index -Dev $D }) }
    $Dump.devices = $DevOut.ToArray()
    $Dump.history = $null
    return @{ Dump = $Dump; HistoryTargets = $HistoryTargets.ToArray() }
}

# Appends history findings into an existing dump.
function Add-AgentHistoryToDump {
    param($Dump, $History)
    $Dump.history = [ordered]@{
        note = 'Same device/ports across snapshots, newest first. present=false means the device/port was not in that snapshot. Counters are cumulative and reset on reboot/clear.'
        snapshots = $History.Snapshots
        devices = $History.Devices
        ports = $History.Ports
    }
    if ($History.Findings.Count -gt 0) {
        $Items = New-Object System.Collections.Generic.List[object]
        foreach ($F in $Dump.findings.items) { $Items.Add($F) }
        # A cumulative counter finding whose counter grew between snapshots is a current fault: raise
        # it to medium in place and say so, rather than listing the same port twice.
        $CounterCodes = @{ 'input-errors' = @('inErrors', 'crcErrors', 'framingErrors'); 'output-errors' = @('outErrors'); 'fec-uncorrected' = @('fecUncorrected'); 'pcs-bit-errors' = @('pcsBitErrorSeconds') }
        foreach ($H in $History.Findings) {
            $Merged = $false
            if ($H.code -eq 'history-errors-rising' -and $H.evidence) {
                foreach ($F in $Items) {
                    if ($F.device -ne $H.device -or [string]$F.port -ne [string]$H.port -or -not $CounterCodes.ContainsKey([string]$F.code)) { continue }
                    if (@($CounterCodes[[string]$F.code]) -notcontains $H.evidence.counter) { continue }
                    if ((Get-AgentSeverityRank $F.severity) -gt (Get-AgentSeverityRank 'medium')) { $F.severity = 'medium' }
                    if (([string]$F.message).StartsWith('INCREASED')) { $F.message = "$($F.message) Also: $($H.message)" }
                    else { $F.message = "INCREASED between snapshots: $($H.message) $($F.message)" }
                    if ($F.evidence -is [System.Collections.IDictionary] -and -not $F.evidence.Contains('increasedBetweenSnapshots')) { $F.evidence['increasedBetweenSnapshots'] = $H.evidence }
                    $Merged = $true
                }
            }
            if (-not $Merged) { $Items.Add($H) }
        }
        $Dump.findings.items = @($Items | Sort-Object -Property @{ Expression = { Get-AgentSeverityRank $_.severity } }, @{ Expression = { [string]$_.device } }, @{ Expression = { [string]$_.port } })
        $Dump.findings.counts.high = @($Dump.findings.items | Where-Object { $_.severity -eq 'high' }).Count
        $Dump.findings.counts.medium = @($Dump.findings.items | Where-Object { $_.severity -eq 'medium' }).Count
        $Dump.findings.counts.info = @($Dump.findings.items | Where-Object { $_.severity -eq 'info' }).Count
    }
}

# ------------------------------------------------------------------------------------------------
# The export run: snapshot selection, history, dump file. Called by the console's diag/context
# commands (Invoke-AgentConsoleCommand) inside the running Start-NetworkMapper.ps1 server.
# ------------------------------------------------------------------------------------------------

function Resolve-AgentUserPath {
    param([string]$Path)
    if (-not $Path) { return $Path }
    if ([System.IO.Path]::IsPathRooted($Path)) { return $Path }
    return (Join-Path (Get-Location).ProviderPath $Path)
}

# Returns @{ DumpPath; Dump; ContextPath; SnapshotFile }. -Locations (config "devices" entries) is
# used when -ConfigFile is not given. Progress goes to Write-Host.
function Invoke-AgentDiagnosticsExport {
    [CmdletBinding()]
    param(
        [string[]]$Device, [string[]]$Port, [string[]]$Mac, [string[]]$IP, [string[]]$Vlan,
        [string]$From, [string]$To, [switch]$Gateway, [string[]]$Find,
        [ValidateRange(1, 50)][int]$Snapshots = 3,
        [string]$Snapshot,
        [ValidateSet('Auto', 'Summary', 'Full')][string]$Detail = 'Auto',
        [ValidateSet('None', 'Relevant', 'Full')][string]$Config = 'Relevant',
        [Parameter(Mandatory = $true)][string]$SnapshotDir,
        [string]$ConfigFile,
        $Locations,
        [string]$OutFile,
        [string]$DumpDir,
        [switch]$Context,
        [string]$ContextPath
    )

    $SnapshotDir = Resolve-AgentUserPath $SnapshotDir
    $AllSnapshots = @(Get-AgentSnapshotFiles -SnapshotDir $SnapshotDir)
    $Chosen = $null
    if ($Snapshot) {
        $SnapPath = Resolve-AgentUserPath $Snapshot
        if (Test-Path -LiteralPath $SnapPath -PathType Leaf) { $Chosen = Get-Item -LiteralPath $SnapPath }
        else {
            $Chosen = $AllSnapshots | Where-Object { $_.Name -eq $Snapshot -or $_.Name -like "*$Snapshot*" } | Select-Object -First 1
        }
        if (-not $Chosen) { throw "Snapshot '$Snapshot' not found (looked in $SnapshotDir). Type 'snapshots' to list the available files." }
    } else {
        if ($AllSnapshots.Count -eq 0) { throw "No snapshots (NetworkMap_*.json) in $SnapshotDir yet. Run a scan first (Scan Network in the viewer, or Start-NetworkMapper.ps1 -SwitchIP <ip>), or point -SnapshotDir at the folder that has them." }
        $Chosen = $AllSnapshots[0]
    }
    # Older = everything after the chosen one in newest-first order (a -Snapshot path outside the
    # folder has no history).
    $Names = @($AllSnapshots | ForEach-Object { $_.FullName })
    $Pos = [array]::IndexOf($Names, $Chosen.FullName)
    $Older = if ($Pos -ge 0) { @($AllSnapshots | Select-Object -Skip ($Pos + 1)) } else { @() }

    Write-Host "Reading snapshot $($Chosen.Name) ..." -ForegroundColor Cyan
    $Current = Read-AgentSnapshotFile -Path $Chosen.FullName

    $LocationList = @()
    if ($ConfigFile) {
        $ConfigFile = Resolve-AgentUserPath $ConfigFile
        if (-not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) { throw "-ConfigFile '$ConfigFile' not found (it should be Configuration.json)." }
        try { $LocationList = @(Read-AgentConfigLocations -Path $ConfigFile) }
        catch { Write-Warning "Device locations are left out: could not read $ConfigFile ($_). The rest of the dump is unaffected." }
    } elseif ($Locations) {
        $LocationList = @(ConvertTo-AgentLocationList $Locations)
    }

    $Result = @{ DumpPath = $null; Dump = $null; ContextPath = $null; SnapshotFile = $Chosen.FullName }
    $HasQuery = $Device -or $Port -or $Mac -or $IP -or $Vlan -or $From -or $To -or $Gateway -or $Find

    if ($Context) {
        if (-not $ContextPath) { throw 'No place to write the context file is known: add -ContextPath <file.md>.' }
        $ContextPath = Resolve-AgentUserPath $ContextPath
        $Written = Write-AgentContextFile -Topology $Current.Topology -SnapshotFile $Chosen.FullName -ScanTimestamp $Current.ScanTimestamp -Locations $LocationList -Path $ContextPath -SnapshotDir $SnapshotDir
        $Size = (Get-Item -LiteralPath $Written).Length
        Write-Host "AgentContext written ($([math]::Round($Size / 1KB, 1)) KB). Give this file to the AI assistant first:" -ForegroundColor Green
        Write-Host $Written
        $Result.ContextPath = $Written
        if (-not $HasQuery) { return $Result }
    }

    $Index = New-AgentFleetIndex -Topology $Current.Topology -Locations $LocationList

    $StatusCounts = [ordered]@{}
    foreach ($D in $Index.Devices) { $S = [string]$D.Node.ScanStatus; if (-not $S) { $S = 'Unknown' }; if ($StatusCounts.Contains($S)) { $StatusCounts[$S]++ } else { $StatusCounts[$S] = 1 } }
    $SnapshotInfo = [ordered]@{
        file = $Chosen.Name; scanTimestamp = $Current.ScanTimestamp
        deviceCount = $Index.Devices.Count; scanStatusCounts = $StatusCounts; lldpLinks = $Index.Links.Count
        locationsLoaded = @($LocationList).Count
        newerSnapshotsExist = ($Pos -gt 0)
    }

    $Echo = [ordered]@{}
    foreach ($K in @('Device', 'Port', 'Mac', 'IP', 'Vlan', 'From', 'To', 'Gateway', 'Find', 'Snapshots', 'Snapshot', 'Detail', 'Config')) {
        if ($PSBoundParameters.ContainsKey($K)) {
            $V = $PSBoundParameters[$K]
            if ($V -is [switch]) { $Echo[$K] = [bool]$V } else { $Echo[$K] = $V }
        }
    }
    $Echo['Detail'] = $Detail; $Echo['Config'] = $Config; $Echo['Snapshots'] = $Snapshots

    Write-Host "Building diagnostics ..." -ForegroundColor Cyan
    $Built = New-AgentDiagnosticsDump -Index $Index -SnapshotInfo $SnapshotInfo -Device $Device -Port $Port -Mac $Mac -IP $IP -Vlan $Vlan `
        -From $From -To $To -Gateway:$Gateway -Find $Find -Detail $Detail -Config $Config -QueryEcho $Echo
    $Dump = $Built.Dump

    if ($Snapshots -gt 1 -and $Built.HistoryTargets.Count -gt 0) {
        $HistFiles = @($Older | Select-Object -First ($Snapshots - 1))
        if ($HistFiles.Count -gt 0) {
            Write-Host "Comparing with $($HistFiles.Count) older snapshot(s) ..." -ForegroundColor Cyan
            $Reader = { param($File) Read-AgentSnapshotFile -Path $File.FullName }
            $Hist = Get-AgentHistory -Targets $Built.HistoryTargets -Files $HistFiles -ReadSnapshot $Reader -Current @{ Label = $Chosen.Name; ScanTimestamp = $Current.ScanTimestamp; Topology = $Current.Topology }
            Add-AgentHistoryToDump -Dump $Dump -History $Hist
        }
    }

    if (-not $OutFile) {
        if (-not $DumpDir) { $DumpDir = Join-Path (Split-Path -Parent $SnapshotDir) 'AgentDumps' }
        $DumpDir = Resolve-AgentUserPath $DumpDir
        if (-not (Test-Path -LiteralPath $DumpDir)) { New-Item -ItemType Directory -Path $DumpDir -Force | Out-Null }
        $OutFile = Join-Path $DumpDir ("dump_{0}.json" -f ([DateTime]::Now.ToString('yyyyMMdd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)))
        # Two dumps in the same second must not overwrite each other.
        $N = 2
        while (Test-Path -LiteralPath $OutFile) { $OutFile = Join-Path $DumpDir ("dump_{0}_{1}.json" -f ([DateTime]::Now.ToString('yyyyMMdd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)), $N); $N++ }
    } else {
        $OutFile = Resolve-AgentUserPath $OutFile
        $OutDir = Split-Path -Parent $OutFile
        if ($OutDir -and -not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    }
    $Json = ConvertTo-AgentJson $Dump
    Set-FileContentAtomic -DestinationPath $OutFile -Content $Json -Encoding utf8
    $Full = (Resolve-Path -LiteralPath $OutFile).ProviderPath
    $Size = (Get-Item -LiteralPath $Full).Length

    foreach ($W in $Dump.query.warnings) { Write-Warning $W }
    $C = $Dump.findings.counts
    Write-Host ("Findings: {0} high, {1} medium, {2} info; {3} device section(s), {4} path(s)." -f $C.high, $C.medium, $C.info, @($Dump.devices).Count, @($Dump.paths).Count) -ForegroundColor White
    if ($HasQuery -and @($Dump.devices).Count -eq 0 -and @($Dump.paths).Count -eq 0 -and @($Dump.query.warnings).Count -gt 0) {
        Write-Host "Nothing you asked for was found (see the warning above), so the dump holds only the fleet overview." -ForegroundColor Yellow
    }
    Write-Host "Diagnostics dump written ($([math]::Round($Size / 1KB, 1)) KB). Give this file to the AI agent:" -ForegroundColor Green
    Write-Host $Full
    $Result.DumpPath = $Full
    $Result.Dump = $Dump
    return $Result
}

# ------------------------------------------------------------------------------------------------
# Console commands typed into the running server (lib\WebServer.ps1 reads the keys)
# ------------------------------------------------------------------------------------------------

# Type: list = string[] (comma list), string, int (with Min/Max), switch, set (one of Values).
function Get-AgentConsoleCommandSpecs {
    $Diag = [ordered]@{
        Device = @{ Type = 'list' }; Port = @{ Type = 'list' }; Mac = @{ Type = 'list' }; IP = @{ Type = 'list' }; Vlan = @{ Type = 'list' }
        From = @{ Type = 'string' }; To = @{ Type = 'string' }; Gateway = @{ Type = 'switch' }; Find = @{ Type = 'list' }
        Snapshots = @{ Type = 'int'; Min = 1; Max = 50 }; Snapshot = @{ Type = 'string' }
        Detail = @{ Type = 'set'; Values = @('Auto', 'Summary', 'Full') }; Config = @{ Type = 'set'; Values = @('None', 'Relevant', 'Full') }
        OutFile = @{ Type = 'string' }; Context = @{ Type = 'switch' }; ContextPath = @{ Type = 'string' }
        SnapshotDir = @{ Type = 'string' }; ConfigFile = @{ Type = 'string' }
    }
    return [ordered]@{
        diag      = $Diag
        context   = [ordered]@{ ContextPath = @{ Type = 'string' }; Snapshot = @{ Type = 'string' }; SnapshotDir = @{ Type = 'string' } }
        snapshots = [ordered]@{ Count = @{ Type = 'int'; Min = 1; Max = 500 }; SnapshotDir = @{ Type = 'string' } }
        # What changed between two snapshots (lib\ChangeReport.ps1). 'changes-since' is accepted as a
        # synonym; 'changes' (no suffix) is the switch-change log below.
        compare   = [ordered]@{ Snapshot = @{ Type = 'string' }; To = @{ Type = 'string' }; Json = @{ Type = 'switch' }; SnapshotDir = @{ Type = 'string' } }
        # Switch changes (lib\JunosChange.ps1). Always parseable; they refuse with the -EnableChanges
        # hint when the server was started without it.
        change    = [ordered]@{
            Device = @{ Type = 'list' }; Purpose = @{ Type = 'string' }; Command = @{ Type = 'list' }
            Rollback = @{ Type = 'string' }; ConfirmMinutes = @{ Type = 'int'; Min = 0; Max = 60 }
        }
        plan      = [ordered]@{}
        discard   = [ordered]@{}
        apply     = [ordered]@{}
        changes   = [ordered]@{ Count = @{ Type = 'int'; Min = 1; Max = 500 } }
        # Log anonymization for sharing (lib\LogAnonymizer.ps1).
        anonymize = [ordered]@{
            Path = @{ Type = 'list' }; Since = @{ Type = 'string' }; Last = @{ Type = 'int'; Min = 1; Max = 100000 }
            OutFile = @{ Type = 'string' }; KeepOui = @{ Type = 'switch' }; DropOui = @{ Type = 'switch' }
            AnonymizeVlanNames = @{ Type = 'switch' }; NoSeed = @{ Type = 'switch' }; Force = @{ Type = 'switch' }
            MapFile = @{ Type = 'string' }; SnapshotDir = @{ Type = 'string' }
        }
        # The parsers against one real switch, read-only (lib\FieldCheck.ps1). 'fieldcheck <ip>'.
        fieldcheck = [ordered]@{ IP = @{ Type = 'string' } }
        # Web viewer accounts (lib\WebAuth.ps1): 'users' lists them; 'user add|disable|enable|reset|unlock <name>'.
        users     = [ordered]@{}
        user      = [ordered]@{
            Action = @{ Type = 'set'; Values = @('add', 'disable', 'enable', 'reset', 'unlock') }; Name = @{ Type = 'string' }
            Admin = @{ Type = 'switch' }; DisplayName = @{ Type = 'string' }
        }
        help      = [ordered]@{}
    }
}

# One argument value -> string / number, or $null + an error. Only literal constants (bare words,
# quoted strings without $, numbers) and comma lists of them are accepted: the typed text is never
# evaluated, so variables, $(...), @(...), (...), {...} and "...$x..." are refused here.
# A SINGLE-quoted string is verbatim in PowerShell, so it may hold $, ", ; and | (Junos lines for
# 'change -Command' need them); the tokenizer reports them inside the string token, never as the
# Variable/Semi/Pipe tokens refused below.
function ConvertFrom-AgentConsoleValueAst {
    param($Ast)
    if ($Ast -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return @{ Value = $Ast.Value } }
    # Numbers keep the text as typed: the parser would turn a VLAN named 1kb into 1024, 0x10 into 16.
    if ($Ast -is [System.Management.Automation.Language.ConstantExpressionAst]) { return @{ Value = $Ast.Extent.Text } }
    if ($Ast -is [System.Management.Automation.Language.ArrayLiteralAst]) {
        $Items = @()
        foreach ($E in $Ast.Elements) {
            $R = ConvertFrom-AgentConsoleValueAst $E
            if ($R.Error) { return $R }
            if ($R.Value -is [System.Array]) { return @{ Error = "nested lists are not supported ('$($Ast.Extent.Text)')" } }
            $Items += , $R.Value
        }
        return @{ Value = $Items; IsList = $true }
    }
    $What = switch ($Ast.GetType().Name) {
        'VariableExpressionAst' { 'variables ($name)' }
        'SubExpressionAst' { 'subexpressions $(...)' }
        'ArrayExpressionAst' { 'array subexpressions @(...)' }
        'ParenExpressionAst' { 'parenthesized expressions (...)' }
        'ScriptBlockExpressionAst' { 'script blocks {...}' }
        'ExpandableStringExpressionAst' { 'strings containing $ (use single quotes for literal text)' }
        'HashtableAst' { 'hashtables @{...}' }
        default { "expressions ($($Ast.GetType().Name -replace 'Ast$', ''))" }
    }
    return @{ Error = "$What are not allowed: '$($Ast.Extent.Text)'. Type literal values only." }
}

# Parses one typed line into @{ Command; Parameters (hashtable, canonical names); Error }. Uses the
# PowerShell parser for tokenizing/quoting only - nothing is executed. On an error Parameters is
# empty, so a half-parsed line can never be run.
function ConvertFrom-AgentConsoleLine {
    param([AllowNull()][AllowEmptyString()][string]$Line)
    $Out = ConvertFrom-AgentConsoleLineCore -Line $Line
    if ($Out.Error) { $Out.Parameters = @{} }
    return $Out
}

function ConvertFrom-AgentConsoleLineCore {
    param([AllowNull()][AllowEmptyString()][string]$Line)
    $Out = @{ Command = $null; Parameters = @{}; Error = $null }
    if ([string]::IsNullOrWhiteSpace($Line)) { return $Out }
    $Specs = Get-AgentConsoleCommandSpecs
    $Valid = (@($Specs.Keys) -join ', ')
    if ($Line.Trim() -match '^(?i)(exit|quit|stop)$') { $Out.Error = 'To stop the server (and the viewer), press Ctrl+C.'; return $Out }
    if ($Line -match '[\r\n]') { $Out.Error = 'Type one line at a time (the line contains a line break).'; return $Out }

    $Tokens = $null; $Errors = $null
    $Ast = [System.Management.Automation.Language.Parser]::ParseInput($Line, [ref]$Tokens, [ref]$Errors)
    if ($Errors -and $Errors.Count -gt 0) { $Out.Error = "Could not read the line: $($Errors[0].Message) Check the quotes - text with spaces goes in single quotes, e.g. -Find 'HP LaserJet'."; return $Out }
    foreach ($T in $Tokens) {
        if ($T.Kind -eq 'Semi') { $Out.Error = "Only one command per line (';' is not allowed outside single quotes)."; return $Out }
        if ($T.Kind -eq 'Pipe') { $Out.Error = "Pipelines ('|') are not allowed. A Junos line that contains '|' must be inside single quotes."; return $Out }
        if ([string]$T.Kind -in @('AndAnd', 'OrOr', 'Ampersand')) { $Out.Error = "'$($T.Text)' is not allowed."; return $Out }
    }
    if ($Ast.ParamBlock -or $Ast.BeginBlock -or $Ast.ProcessBlock -or ($Ast.EndBlock.Statements.Count -ne 1) -or ($Ast.EndBlock.Traps)) {
        $Out.Error = 'Type exactly one command.'; return $Out
    }
    $Stmt = $Ast.EndBlock.Statements[0]
    if (-not ($Stmt -is [System.Management.Automation.Language.PipelineAst]) -or $Stmt.PipelineElements.Count -ne 1 -or
        -not ($Stmt.PipelineElements[0] -is [System.Management.Automation.Language.CommandAst])) {
        $Out.Error = "Not a command. Start the line with one of: $Valid."; return $Out
    }
    $Cmd = $Stmt.PipelineElements[0]
    if ($Cmd.InvocationOperator -ne [System.Management.Automation.Language.TokenKind]::Unknown) { $Out.Error = "Invocation operators ('&', '.') are not allowed."; return $Out }
    if ($Cmd.Redirections.Count -gt 0) { $Out.Error = 'Redirections are not allowed.'; return $Out }
    $Elements = $Cmd.CommandElements
    $NameAst = $Elements[0]
    if (-not ($NameAst -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or $NameAst.StringConstantType -ne 'BareWord') {
        $Out.Error = "Start the line with one of: $Valid."; return $Out
    }
    $Name = $NameAst.Value.ToLowerInvariant()
    if ($Name -eq '?') { $Name = 'help' }
    if ($Name -eq 'changes-since') { $Name = 'compare' }
    if (-not $Specs.Contains($Name)) { $Out.Error = "'$($NameAst.Value)' is not a console command. Commands: $Valid."; return $Out }
    $Out.Command = $Name
    $Spec = $Specs[$Name]
    $ParamList = if (@($Spec.Keys).Count -gt 0) { (@($Spec.Keys | ForEach-Object { "-$_" }) -join ' ') } else { '(none)' }

    $I = 1
    while ($I -lt $Elements.Count) {
        $E = $Elements[$I]
        if ($Name -eq 'help') {
            # 'help diag': the first bare word names the topic; anything else after it is ignored.
            if (-not $Out.Parameters.ContainsKey('Topic') -and $E -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $Out.Parameters['Topic'] = [string]$E.Value }
            $I++; continue
        }
        if ($Name -eq 'compare' -and -not ($E -is [System.Management.Automation.Language.CommandParameterAst])) {
            # 'compare NetworkMap_....json': a bare value names the older snapshot, like -Snapshot.
            $R = ConvertFrom-AgentConsoleValueAst $E
            if ($R.Error) { $Out.Error = $R.Error; return $Out }
            if ($R.IsList -or $Out.Parameters.ContainsKey('Snapshot')) { $Out.Error = "compare takes one snapshot to compare against (got '$($E.Extent.Text)'); use -To for the newer one."; return $Out }
            $Out.Parameters['Snapshot'] = [string]$R.Value
            $I++; continue
        }
        if ($Name -eq 'fieldcheck' -and -not ($E -is [System.Management.Automation.Language.CommandParameterAst])) {
            # 'fieldcheck 10.20.0.5': a bare value is the switch, like -IP.
            $R = ConvertFrom-AgentConsoleValueAst $E
            if ($R.Error) { $Out.Error = $R.Error; return $Out }
            if ($R.IsList -or $Out.Parameters.ContainsKey('IP')) { $Out.Error = "fieldcheck checks one switch (got '$($E.Extent.Text)')."; return $Out }
            $Out.Parameters['IP'] = [string]$R.Value
            $I++; continue
        }
        if ($Name -eq 'user' -and -not ($E -is [System.Management.Automation.Language.CommandParameterAst])) {
            # 'user add alice': the first bare word is the action, the second the account name.
            $R = ConvertFrom-AgentConsoleValueAst $E
            if ($R.Error) { $Out.Error = $R.Error; return $Out }
            if ($R.IsList) { $Out.Error = "user takes one account at a time (got '$($E.Extent.Text)')."; return $Out }
            $Word = [string]$R.Value
            if (-not $Out.Parameters.ContainsKey('Action')) {
                $Match = $null
                foreach ($A in $Spec['Action'].Values) { if ($A -eq $Word) { $Match = $A } }
                if (-not $Match) { $Out.Error = "user: '$Word' is not an action. Use: user add|disable|enable|reset|unlock <name>"; return $Out }
                $Out.Parameters['Action'] = $Match
            } elseif (-not $Out.Parameters.ContainsKey('Name')) {
                $Out.Parameters['Name'] = $Word
            } else { $Out.Error = "user: unexpected '$Word' (one action and one account name)."; return $Out }
            $I++; continue
        }
        if ($Name -eq 'anonymize' -and -not ($E -is [System.Management.Automation.Language.CommandParameterAst])) {
            # 'anonymize ScanNetwork_Debug.log': a bare value names a log to convert, like -Path.
            $R = ConvertFrom-AgentConsoleValueAst $E
            if ($R.Error) { $Out.Error = $R.Error; return $Out }
            $Prev = @()
            if ($Out.Parameters.ContainsKey('Path')) { $Prev = @($Out.Parameters['Path']) }
            $Out.Parameters['Path'] = [string[]]@($Prev + @($R.Value | ForEach-Object { [string]$_ }))
            $I++; continue
        }
        if (-not ($E -is [System.Management.Automation.Language.CommandParameterAst])) {
            $Bad = ConvertFrom-AgentConsoleValueAst $E
            if ($Bad.Error) { $Out.Error = $Bad.Error } else { $Out.Error = "'$($E.Extent.Text)' has no parameter name in front of it. Put the parameter first, e.g. $Name -Device $($E.Extent.Text) (valid for ${Name}: $ParamList)." }
            return $Out
        }
        $Typed = $E.ParameterName
        $Canon = $null
        foreach ($K in $Spec.Keys) { if ($K -eq $Typed) { $Canon = $K } }
        if (-not $Canon) {
            $Prefix = @($Spec.Keys | Where-Object { $_.StartsWith($Typed, [System.StringComparison]::OrdinalIgnoreCase) })
            if ($Prefix.Count -eq 1 -and $Typed.Length -gt 0) { $Canon = $Prefix[0] }
            elseif ($Prefix.Count -gt 1) { $Out.Error = "Parameter -$Typed is ambiguous ($(@($Prefix | ForEach-Object { "-$_" }) -join ', '))."; return $Out }
        }
        if (-not $Canon) { $Out.Error = "'$Name' has no parameter -$Typed. Valid: $ParamList"; return $Out }
        if ($Out.Parameters.ContainsKey($Canon) -and -not ($Name -eq 'anonymize' -and $Canon -eq 'Path')) { $Out.Error = "-$Canon is given more than once."; return $Out }
        $P = $Spec[$Canon]
        $I++

        if ($P.Type -eq 'switch') {
            if ($E.Argument) {
                $R = ConvertFrom-AgentConsoleValueAst $E.Argument
                if ($R.Error) { $Out.Error = $R.Error; return $Out }
                $Text = [string]$R.Value
                if ($Text -match '^(?i)(true|1|yes)$') { $Out.Parameters[$Canon] = $true }
                elseif ($Text -match '^(?i)(false|0|no)$') { $Out.Parameters[$Canon] = $false }
                else { $Out.Error = "-${Canon}:$Text - use -$Canon on its own (or -${Canon}:false)."; return $Out }
            } else { $Out.Parameters[$Canon] = $true }
            continue
        }

        $ValueAst = $E.Argument
        if (-not $ValueAst) {
            if ($I -ge $Elements.Count -or $Elements[$I] -is [System.Management.Automation.Language.CommandParameterAst]) {
                $Out.Error = "-$Canon needs a value after it (e.g. -$Canon <value>)."; return $Out
            }
            $ValueAst = $Elements[$I]
            $I++
        }
        $R = ConvertFrom-AgentConsoleValueAst $ValueAst
        if ($R.Error) { $Out.Error = $R.Error; return $Out }
        $V = $R.Value
        switch ($P.Type) {
            'list' {
                $Prev = @()
                if ($Out.Parameters.ContainsKey($Canon)) { $Prev = @($Out.Parameters[$Canon]) }
                $Out.Parameters[$Canon] = [string[]]@($Prev + @($V | ForEach-Object { [string]$_ }))
            }
            'string' {
                if ($R.IsList) { $Out.Error = "-$Canon takes one value, not a list."; return $Out }
                $Out.Parameters[$Canon] = [string]$V
            }
            'int' {
                $N = 0
                if ($R.IsList -or -not [int]::TryParse([string]$V, [ref]$N)) { $Out.Error = "-$Canon needs a whole number."; return $Out }
                if ($N -lt $P.Min -or $N -gt $P.Max) { $Out.Error = "-$Canon must be between $($P.Min) and $($P.Max)."; return $Out }
                $Out.Parameters[$Canon] = $N
            }
            'set' {
                $Match = $null
                if (-not $R.IsList) { foreach ($A in $P.Values) { if ($A -eq [string]$V) { $Match = $A } } }
                if (-not $Match) { $Out.Error = "-$Canon must be one of: $($P.Values -join ', ')."; return $Out }
                $Out.Parameters[$Canon] = $Match
            }
        }
    }
    return $Out
}

# The console's help. No topic: a one-screen overview grouped by task, with examples. A topic (a
# command name, or 'all') gives that command's full reference. Unknown topics get the overview with
# a note, so 'help' never fails.
function Get-AgentConsoleHelp {
    param([string]$Topic)
    $Overview = @'
Console commands - type them here while the viewer runs (the viewer waits while a command works).

Look into the network (output is a file for an AI assistant):
  diag [selectors] [options]      Write a diagnostics dump (JSON) and print its path.
      diag -Device sw-core-1                    one switch in full
      diag -Mac aa:bb:cc:dd:ee:ff -Gateway      where a client plugs in, and its path to the gateway
      diag -Find printer -Device sw-lib-2       search descriptions, VLANs, LLDP names and vendors
  context [-ContextPath <path>]   Rewrite AgentContext.md (fleet summary and command guide for the AI).
  snapshots [-Count <N>]          List the newest snapshots (default 10).
  compare [<snapshot>]            What changed since the previous snapshot (or since <snapshot>):
                                  devices, links, ports newly down, problems, config and version changes.

Change switches (only when started with -EnableChanges; nothing is sent until you type the code shown):
  change -Device <name|IP> -Purpose "<why>" -Command '<junos line>'    Stage Junos lines.
  plan / discard / apply          Show / drop / review-and-run the staged plan.
  changes [-Count <N>]            Show the newest change-log entries.

Share logs safely:
  anonymize [options]             Zip anonymized copies of the logs (it also writes a map file - never upload the map).
  anonymize <log name>            Convert one existing log, e.g. anonymize ScanNetwork_Debug.log
  fieldcheck <ip>                 Check the parsers against one real switch (read-only show commands) and write
                                  a report, plus an anonymized copy to give an AI assistant.

Web viewer accounts:  users (list)  |  user add <name> [-Admin]  |  user disable|enable|reset|unlock <name>
This window:          status (show the status panel again: viewer link, schedule, last snapshot, who is signed in)

More detail: help diag | help compare | help change | help anonymize | help fieldcheck | help users | help all
Values are literal: quote text with spaces ('my printer') and separate lists with commas (-Vlan 400,401).
Nothing typed here runs as PowerShell.
'@
    $Context = @'
context [-ContextPath <path>] [-Snapshot <file>]
  Rewrites AgentContext.md - the fleet summary and command guide an AI assistant reads first - from the
  newest snapshot (or -Snapshot <file name in Network_Maps, or a path>). The path is printed at the end.
  Example:  context
            context -Snapshot NetworkMap_2026-09-07_143207.json
'@
    $Snapshots = @'
snapshots [-Count <N>] [-SnapshotDir <folder>]
  Lists the newest snapshots in Network_Maps (default 10, newest first). Use a name with diag -Snapshot
  or context -Snapshot to look at an older scan.
  Example:  snapshots -Count 20
'@
    $Compare = @'
compare [<snapshot>] [-To <snapshot>] [-Json] [-SnapshotDir <folder>]
  (also: changes-since [<snapshot>]; not to be confused with 'changes', the switch-change log)
  Compares two snapshots and prints the change report: devices added / removed / no longer scanned, scan
  status changes, LLDP links added / removed / changed state, ports newly down, new problems (uplink down,
  err-disabled, STP blocking or root change, virtual-chassis member missing, new chassis alarms), Junos
  version changes and configuration changes. A configuration change is shown as a short hash, line counts
  and the hierarchies that changed (system, interfaces, ...) - configuration lines are never printed.
  Default: the newest snapshot against the one before it. <snapshot> (or -Snapshot) is the older one,
  -To the newer one: a file name in Network_Maps (type 'snapshots') or a path. -Json prints the JSON form.
  Unattended runs (Start-NetworkMapper.ps1 -Unattended) write the same report as
  Network_Maps\ChangeReport_<time>.md / .json after each crawl.
  Examples: compare
            compare NetworkMap_2026-09-01_020000.json
            changes-since NetworkMap_2026-09-01_020000.json -To NetworkMap_2026-09-07_020000.json
'@
    $DiagExamples = @'

Examples:
  diag                                          fleet overview: every switch's summary and fleet-wide findings
  diag -Device sw-core-1 -Port ge-0/0/12        one port (uplinks are added automatically)
  diag -From sw-lib-2 -To sw-core-1 -Vlan 400   L2 path between two switches, and whether VLAN 400 is carried
  diag -IP 10.20.30.40 -Gateway                 find a client by IP and trace it to its gateway
'@
    $ChangeExamples = @'

Example:
  change -Device sw-lib-2 -Purpose "Label the printer port" -Command 'set interfaces ge-0/0/5 description "Printer 101"'
  plan
  apply            (then type the yes-xxxx code the prompt shows)
'@
    $Anonymize = @'
anonymize [options] [<log name>[,...]]
  Mapper_Debug.log, Network_Maps\ScanNetwork_Debug.log, RawDumps, ChangeLog and the newest AgentDumps file ->
  AnonymizedLogs\anon_<time>.zip (+ README.txt). Host names, IPs, MACs, serials, users, descriptions and
  locations become consistent pseudonyms; secrets are removed. A leak check runs before anything is written.
  The pseudonym map goes to AnonymizedLogs\map_<time>.json - never upload the map.
Options:
  <log name>[,...]            convert just these existing logs: a name as the viewer's Logs panel lists
                              it (Mapper_Debug.log, ScanNetwork_Debug.log, Raw_10.1.2.3.txt,
                              ChangeLog/changes.jsonl), looked up where the mapper writes its logs
  -Path <file|folder>[,...]   what to anonymize instead of the defaults (a log name works here too)
  -Since <24h|7d|date>        only files and log lines since then
  -Last <N>                   only the newest N files per folder
  -OutFile <zip|folder>       where to write (default AnonymizedLogs\anon_<time>.zip)
  -DropOui (or -KeepOui:false)  also replace the MAC vendor prefix
  -AnonymizeVlanNames         also replace VLAN names (kept by default)
  -NoSeed                     do not read the newest snapshot for known names
  -Force                      write the export even if the leak check finds something (review it first)
Examples: anonymize -Since 24h
          anonymize ScanNetwork_Debug.log
'@
    $FieldCheck = @'
fieldcheck <ip>
  Checks the parsers against one real switch, read-only. Logs in twice with the saved login - the crawl's
  full batch and the quick check's batch - through the real worker. Only show commands are sent (plus
  'set cli screen-length 0' / 'screen-width 0' for this session's terminal, and quit); nothing enters
  configuration mode. Every section gets a verdict: pass (parsed), empty (captured, nothing read),
  mismatch (quick and full, or parser and raw text, disagree) or missing (never captured). It also
  reports the Junos version and model, per-section timings, whether the commit record allows configuration
  reuse, how fast the LLDP section was handed over, whether the second phase was echoed, and the PoE echo.
  Writes Network_Maps\FieldCheck_<host>_<time>.md and an anonymized copy (..._anonymized.md) with the raw
  text of only the sections that need attention - upload that one. Configuration text is never included;
  secrets are redacted. Outside the console: .\Start-NetworkMapper.ps1 -FieldCheck <ip> (exit 0 all passed,
  1 findings, 2 login or configuration error).
  Example:  fieldcheck 10.20.0.5
'@
    $Users = @'
users
  Lists the web viewer accounts: display name, last sign-in, open sessions, and flags (admin, turned
  off, must change password, ISE login set, locked out after failed sign-ins).
user add <name> [-Admin] [-DisplayName '<full name>']
  Creates an account and prints a temporary password once; the person chooses their own at first
  sign-in. -Admin lets them manage accounts and the sign-in settings (Settings > Users in the viewer).
user disable <name> | user enable <name>
  Turns an account off (its sessions are signed out at once) or on again.
user reset <name>
  Sets a new temporary password, signs the account out everywhere and clears its stored ISE login
  (that was encrypted with the old password, so it cannot be kept).
user unlock <name>
  Forgets the failed sign-ins that paused the account.
Passwords are never logged; every change is written to Audit.log.
'@
    $T = ([string]$Topic).Trim().ToLowerInvariant()
    switch -Regex ($T) {
        '^$' { return $Overview }
        '^diag$' { return ((Get-AgentCliReference) -replace '\r', '') + $DiagExamples }
        '^context$' { return $Context }
        '^snapshots?$' { return $Snapshots }
        '^(compare|changes-since|diff)$' { return $Compare }
        '^(change|changes|plan|discard|apply)$' { return (Get-JunosChangeHelp) + $ChangeExamples }
        '^anonymi[sz]e$' { return $Anonymize }
        '^(fieldcheck|field-check)$' { return $FieldCheck }
        '^(users?|accounts?)$' { return $Users }
        '^all$' {
            return ($Overview, '', ((Get-AgentCliReference) -replace '\r', '') + $DiagExamples, $Context, $Snapshots, $Compare,
                ((Get-JunosChangeHelp) + $ChangeExamples), $Anonymize, $FieldCheck, $Users) -join "`n"
        }
        default { return "No help topic '$Topic'. Topics: diag, context, snapshots, compare, change, anonymize, fieldcheck, users, all.`n`n$Overview" }
    }
}

# A console line may come from an AI assistant, so the paths it names for output are limited: the
# file type must be the one the command writes (a dump is .json, a context file .md, an anonymized
# export a .zip or a folder, a map .json), and a path outside the project folder gets a loud warning.
# Throws when refused; returns the warning text or $null.
function Test-AgentConsoleOutputPath {
    param([string]$Path, [ValidateSet('json', 'md', 'zip-or-folder')][string]$Kind, [string]$ParamName, [string]$ProjectRoot)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $Full = [System.IO.Path]::GetFullPath((Resolve-AgentUserPath $Path))
    $Ext = [System.IO.Path]::GetExtension($Full).ToLowerInvariant()
    switch ($Kind) {
        'json' { if ($Ext -ne '.json') { throw "$ParamName must name a .json file (got '$Path')." } }
        'md' { if ($Ext -ne '.md') { throw "$ParamName must name a .md file (got '$Path')." } }
        'zip-or-folder' {
            if ($Ext -and $Ext -ne '.zip') { throw "$ParamName must name a .zip file or a folder (got '$Path')." }
            if (-not $Ext -and (Test-Path -LiteralPath $Full -PathType Leaf)) { throw "$ParamName names an existing file that is not a .zip: '$Path'." }
        }
    }
    if ($ProjectRoot) {
        $Root = [System.IO.Path]::GetFullPath($ProjectRoot).TrimEnd('\', '/')
        $Sep = [System.IO.Path]::DirectorySeparatorChar
        if (-not $Full.StartsWith($Root + $Sep, [System.StringComparison]::OrdinalIgnoreCase)) {
            $Msg = "$ParamName '$Full' is OUTSIDE the project folder ($Root). The file is written there anyway - check that this is what you wanted (an AI-suggested line can point anywhere)."
            Write-Host "WARNING: $Msg" -ForegroundColor Yellow
            return $Msg
        }
    }
    return $null
}

# The console's `compare`: resolves the two snapshots (default: newest vs the one before), reads them,
# prints the Markdown report (or JSON) and returns the report.
function Resolve-AgentSnapshotChoice {
    param([string]$Name, [string]$SnapshotDir, [object[]]$Files)
    $Candidate = Resolve-AgentUserPath $Name
    if (Test-Path -LiteralPath $Candidate -PathType Leaf) { return (Get-Item -LiteralPath $Candidate) }
    foreach ($F in $Files) { if ($F.Name -eq $Name) { return $F } }
    throw "No snapshot named '$Name' in $SnapshotDir. Type 'snapshots' to list them."
}

function Invoke-AgentCompareCommand {
    param([hashtable]$Parameters, [string]$SnapshotDir, [hashtable]$Session = @{})
    $Files = @(Get-AgentSnapshotFiles -SnapshotDir $SnapshotDir)
    if ($Files.Count -eq 0) { throw "No snapshots in $SnapshotDir yet - run a scan first." }
    if ($Parameters.ContainsKey('To')) { $NewFile = Resolve-AgentSnapshotChoice -Name $Parameters.To -SnapshotDir $SnapshotDir -Files $Files } else { $NewFile = $Files[0] }
    if ($Parameters.ContainsKey('Snapshot')) { $OldFile = Resolve-AgentSnapshotChoice -Name $Parameters.Snapshot -SnapshotDir $SnapshotDir -Files $Files }
    else {
        $OldFile = $null
        $Seen = $false
        foreach ($F in $Files) { if ($Seen) { $OldFile = $F; break }; if ($F.FullName -eq $NewFile.FullName) { $Seen = $true } }
        if ($null -eq $OldFile) { throw "There is no snapshot older than $($NewFile.Name) to compare with." }
    }
    if ($OldFile.FullName -eq $NewFile.FullName) { throw 'Both sides of the comparison are the same snapshot.' }
    Write-Host "Comparing $($OldFile.Name) -> $($NewFile.Name) ..." -ForegroundColor DarkGray
    $Old = Read-AgentSnapshotFile -Path $OldFile.FullName
    $New = Read-AgentSnapshotFile -Path $NewFile.FullName
    $Report = New-MapperChangeReport -Previous $Old -Current $New
    if ($Parameters.Json) { Write-Host (ConvertTo-MapperChangeReportJson -Report $Report) }
    else { Write-Host (Format-MapperChangeReportMarkdown -Report $Report) }
    return $Report
}

# Runs one typed line. -Session: @{ SnapshotDir; DumpDir; ContextPath; Locations; ConfigFile } plus, for the change verbs, @{ ChangesEnabled; ChangeStore;
# ChangeLogDir; JunosUsername; JunosPassword; AllowedScopes; CrawlBusy }. Never throws: errors are
# printed and returned in .Error. Returns @{ Command; Ok; Error; DumpPath; ContextPath; Findings;
# Snapshots; ApprovalRequest; Change } - a non-null ApprovalRequest means 'apply' printed a review
# and the caller must now ask for a typed yes (lib\WebServer.ps1 does).
function Invoke-AgentConsoleCommand {
    param([AllowNull()][AllowEmptyString()][string]$Line, [hashtable]$Session = @{})
    $Res = @{ Command = $null; Ok = $false; Error = $null; DumpPath = $null; ContextPath = $null; Findings = $null; Snapshots = $null; ApprovalRequest = $null; Change = $null; Anonymize = $null; ChangeReport = $null; FieldCheck = $null }
    try {
        $Parsed = ConvertFrom-AgentConsoleLine -Line $Line
        $Res.Command = $Parsed.Command
        if ($Parsed.Error) { throw $Parsed.Error }
        if (-not $Parsed.Command) { $Res.Ok = $true; return $Res }
        $P = $Parsed.Parameters
        $Root = [string]$Session.ProjectRoot
        if (-not $Root -and $Session.SnapshotDir) { $Root = Split-Path -Parent (Resolve-AgentUserPath ([string]$Session.SnapshotDir)) }
        if ($Parsed.Command -eq 'anonymize') {
            if ($P.ContainsKey('OutFile')) { $null = Test-AgentConsoleOutputPath -Path $P.OutFile -Kind 'zip-or-folder' -ParamName '-OutFile' -ProjectRoot $Root }
            if ($P.ContainsKey('MapFile')) { $null = Test-AgentConsoleOutputPath -Path $P.MapFile -Kind 'json' -ParamName '-MapFile' -ProjectRoot $Root }
        } elseif ($Parsed.Command -in @('diag', 'context')) {
            if ($P.ContainsKey('OutFile')) { $null = Test-AgentConsoleOutputPath -Path $P.OutFile -Kind 'json' -ParamName '-OutFile' -ProjectRoot $Root }
            if ($P.ContainsKey('ContextPath')) { $null = Test-AgentConsoleOutputPath -Path $P.ContextPath -Kind 'md' -ParamName '-ContextPath' -ProjectRoot $Root }
        }
        if ($Parsed.Command -in @('change', 'plan', 'discard', 'apply', 'changes')) {
            $C = Invoke-JunosChangeConsoleCommand -Command $Parsed.Command -Parameters $P -Session $Session
            $Res.Change = $C
            $Res.ApprovalRequest = $C.ApprovalRequest
            $Res.Ok = $true
            return $Res
        }
        if ($Parsed.Command -eq 'anonymize') {
            Write-Host 'Working... (the web viewer waits until this finishes)' -ForegroundColor DarkGray
            $A = Invoke-LogAnonymizerConsoleCommand -Parameters $P -Session $Session
            $Res.Anonymize = $A
            if (-not $A.Ok) { throw $A.Error }
            $Res.Ok = $true
            return $Res
        }
        if ($Parsed.Command -in @('users', 'user')) {
            if (-not (Get-Command -Name Invoke-MapperUserConsoleCommand -ErrorAction SilentlyContinue)) { throw 'Account commands work in the running mapper console only (lib\WebAuth.ps1 is not loaded).' }
            $U = Invoke-MapperUserConsoleCommand -Command $Parsed.Command -Parameters $P
            if (-not $U.Ok) { throw $U.Error }
            $Res.Ok = $true
            return $Res
        }
        if ($Parsed.Command -eq 'fieldcheck') {
            if (-not $P.ContainsKey('IP')) { throw 'fieldcheck needs the switch address, e.g. fieldcheck 10.20.0.5' }
            $FcArgs = @{
                IP = $P.IP; Username = [string]$Session.JunosUsername; Password = [string]$Session.JunosPassword
                AllowedScopes = @($Session.AllowedScopes); SnapshotDir = [string]$Session.SnapshotDir; DebugLogPath = [string]$Session.DebugLogPath
            }
            # Tests only: a fake ssh behind an interpreter.
            if ($Session.FieldCheckSshExe) { $FcArgs.SshExe = [string]$Session.FieldCheckSshExe; $FcArgs.SshPrefixArgs = [string[]]@($Session.FieldCheckSshPrefixArgs) }
            Write-Host 'Working... (the web viewer waits until this finishes)' -ForegroundColor DarkGray
            $Fc = Invoke-MapperFieldCheck @FcArgs
            $Res.FieldCheck = $Fc
            if ($Fc.ExitCode -eq 2) { $Res.Error = $Fc.Error; Write-Host "Type 'help fieldcheck' for what it needs." -ForegroundColor DarkGray; return $Res }
            $Res.Ok = $true
            return $Res
        }
        $SnapDir = if ($P.ContainsKey('SnapshotDir')) { $P.SnapshotDir } else { $Session.SnapshotDir }
        if (-not $SnapDir -and $Parsed.Command -ne 'help') { throw 'No snapshot folder is known in this session: add -SnapshotDir <folder> (normally the Network_Maps folder next to Start-NetworkMapper.ps1).' }

        switch ($Parsed.Command) {
            'help' {
                Write-Host (Get-AgentConsoleHelp -Topic ([string]$P['Topic']))
            }
            'compare' {
                $Cmp = Invoke-AgentCompareCommand -Parameters $P -SnapshotDir (Resolve-AgentUserPath $SnapDir) -Session $Session
                $Res.ChangeReport = $Cmp
            }
            'snapshots' {
                $Count = if ($P.ContainsKey('Count')) { [int]$P['Count'] } else { 10 }
                $Files = @(Get-AgentSnapshotFiles -SnapshotDir (Resolve-AgentUserPath $SnapDir))
                if ($Files.Count -eq 0) { Write-Host "No snapshots in $SnapDir yet - run a scan first (Scan Network in the viewer)." -ForegroundColor Yellow }
                else {
                    Write-Host "$($Files.Count) snapshot(s) in $SnapDir, newest first:" -ForegroundColor Cyan
                    foreach ($F in ($Files | Select-Object -First $Count)) { Write-Host ("  {0}  ({1} KB)" -f $F.Name, [math]::Round($F.Length / 1KB)) }
                }
                $Res.Snapshots = @($Files | Select-Object -First $Count | ForEach-Object { $_.Name })
            }
            default {
                $Args2 = @{ SnapshotDir = $SnapDir }
                if ($Session.DumpDir) { $Args2.DumpDir = $Session.DumpDir }
                if ($null -ne $Session.Locations) { $Args2.Locations = @($Session.Locations) }
                if ($Parsed.Command -eq 'context') {
                    $Args2.Context = $true
                    $Args2.ContextPath = if ($P.ContainsKey('ContextPath')) { $P.ContextPath } else { $Session.ContextPath }
                    if ($P.ContainsKey('Snapshot')) { $Args2.Snapshot = $P.Snapshot }
                } else {
                    foreach ($K in $P.Keys) { if ($K -ne 'SnapshotDir') { $Args2[$K] = $P[$K] } }
                    if ($Args2.ContainsKey('Context') -and -not $Args2.ContainsKey('ContextPath')) { $Args2.ContextPath = $Session.ContextPath }
                }
                Write-Host 'Working... (the web viewer waits until this finishes)' -ForegroundColor DarkGray
                $Out = Invoke-AgentDiagnosticsExport @Args2
                $Res.DumpPath = $Out.DumpPath
                $Res.ContextPath = $Out.ContextPath
                if ($Out.Dump) { $Res.Findings = $Out.Dump.findings.counts }
            }
        }
        $Res.Ok = $true
    } catch {
        $Res.Error = "$_"
        Write-Host "Error: $_" -ForegroundColor Red
        if ($Res.Command -and $Res.Command -ne 'help') {
            $HelpTopic = $(if ($Res.Command -in @('plan', 'discard', 'apply', 'changes')) { 'change' } else { $Res.Command })
            Write-Host "Type 'help $HelpTopic' for its options and examples." -ForegroundColor DarkGray
        } elseif (-not $Res.Command) {
            Write-Host "Type 'help' for the list of commands." -ForegroundColor DarkGray
        }
    }
    return $Res
}

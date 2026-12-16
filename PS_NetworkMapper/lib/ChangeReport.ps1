# The change report: what changed between two snapshots, for unattended (scheduled) crawls and the
# server console's `compare` command. Dot-sourced by AgentExport.ps1, so everything that loads the
# console or the crawl has it.
#
# New-MapperChangeReport is a pure function over two parsed snapshots (@{ Topology; ScanTimestamp;
# Path }, as Read-AgentSnapshotFile returns them, or in-memory objects of the same shape): no file,
# network or clock access. Nodes may be Hashtable, Dictionary[string,object] (5.1's
# JavaScriptSerializer), OrderedHashtable or PSCustomObject - member access reads all of them.
#
# Never quotes a configuration line: a config change is reported as a short hash, line counts and the
# names of the top-level hierarchies that changed (system, interfaces, ...), so no secret can leak
# into a report, an e-mail or a chat message.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&.

$script:MapperChangeReportFormat = 'PSNetworkMapper-ChangeReport'

# ------------------------------------------------------------------------------------------------
# Small helpers (self-contained, so the pure function needs nothing else loaded)
# ------------------------------------------------------------------------------------------------

function ConvertTo-MapperCrList {
    param($Value)
    if ($null -eq $Value) { return }
    if ($Value -is [string] -or $Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) { return $Value }
    if ($Value -is [System.Collections.IEnumerable]) {
        foreach ($Item in $Value) { if ($null -ne $Item) { $Item } }
        return
    }
    return $Value
}

# The crawler writes "Unknown" for what it could not read; for comparison that is the same as null.
function Get-MapperCrKnown {
    param($Value)
    if ($null -eq $Value) { return $null }
    $S = ([string]$Value).Trim()
    if ($S -eq '' -or $S -eq 'Unknown' -or $S -eq 'Unparsed' -or $S -eq 'None') { return $null }
    return $S
}

function Get-MapperCrPortBase {
    param([string]$Port)
    if ([string]::IsNullOrEmpty($Port)) { return $Port }
    return ($Port -replace '\.\d+$', '')
}

function Get-MapperCrDeviceName {
    param($Node)
    $H = Get-MapperCrKnown $Node.Hostname
    if ($H) { return $H }
    return [string]$Node.DeviceIP
}

# One snapshot -> @{ ByIp = ip -> node; NameByIp = ip -> display name; IpByShortName = short lower host name -> ip; Order }.
function Get-MapperCrIndex {
    param($Snapshot)
    $Index = @{ ByIp = @{}; NameByIp = @{}; IpByShortName = @{}; Order = [System.Collections.Generic.List[string]]::new() }
    if ($null -eq $Snapshot) { return $Index }
    foreach ($Node in @(ConvertTo-MapperCrList $Snapshot.Topology)) {
        $Ip = [string]$Node.DeviceIP
        if (-not $Ip -or $Index.ByIp.ContainsKey($Ip)) { continue }
        $Index.ByIp[$Ip] = $Node
        $Index.Order.Add($Ip)
        $Name = Get-MapperCrDeviceName $Node
        $Index.NameByIp[$Ip] = $Name
        $H = Get-MapperCrKnown $Node.Hostname
        if ($H) {
            $Short = $H.Split('.')[0].ToLowerInvariant()
            if (-not $Index.IpByShortName.ContainsKey($Short)) { $Index.IpByShortName[$Short] = $Ip }
        }
    }
    return $Index
}

function Test-MapperCrOk {
    param($Node)
    return ($null -ne $Node -and [string]$Node.ScanStatus -eq 'Ok')
}

# Ports with an LLDP neighbor, aggregated ethernet bundles and their members: what a "down" means more on.
function Get-MapperCrUplinkPorts {
    param($Node)
    $Set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $Node) { return , $Set }
    foreach ($N in @(ConvertTo-MapperCrList $Node.Neighbors)) {
        $P = Get-MapperCrPortBase ([string]$N.LocalPort)
        if (Get-MapperCrKnown $P) { [void]$Set.Add($P) }
    }
    foreach ($I in @(ConvertTo-MapperCrList $Node.Interfaces)) {
        $P = [string]$I.Port
        if ($P -match '^ae\d+$' -or [string]$I.Bundle -match '^ae\d+$') { [void]$Set.Add($P) }
    }
    return , $Set
}

function Get-MapperCrInterfaceMap {
    param($Node)
    $Map = @{}
    if ($null -eq $Node) { return $Map }
    foreach ($I in @(ConvertTo-MapperCrList $Node.Interfaces)) {
        $P = [string]$I.Port
        if ($P -and -not $Map.ContainsKey($P)) { $Map[$P] = $I }
    }
    return $Map
}

function Get-MapperCrErrDisabled {
    param($Iface)
    if ($null -eq $Iface) { return $null }
    foreach ($F in @('BpduError', 'LoopDetectPduError', 'EthernetSwitchingError')) {
        $Raw = $Iface.$F
        if ($null -eq $Raw) { continue }
        # Get-MapperCrKnown's rule inline: this runs for every port of every device, and Junos prints
        # "None" for each of these on a healthy port.
        $V = ([string]$Raw).Trim()
        if ($V -eq '' -or $V -eq 'Unknown' -or $V -eq 'Unparsed' -or $V -eq 'None') { continue }
        return "$F=$V"
    }
    return $null
}

# up / down / err-disabled / stp-blocking / admin-down, or $null when the port is not in the snapshot.
function Get-MapperCrPortState {
    param($Iface)
    if ($null -eq $Iface) { return $null }
    if (Get-MapperCrErrDisabled $Iface) { return 'err-disabled' }
    if ([string]$Iface.Admin -eq 'down') { return 'admin-down' }
    if ([string]$Iface.Link -eq 'down') { return 'down' }
    if ([string]$Iface.STP -eq 'BLK') { return 'stp-blocking' }
    if ([string]$Iface.Link -eq 'up') { return 'up' }
    return $null
}

# Configuration text -> @{ Hash (12 hex chars of SHA-256); Lines = line -> count; Sections }. Lines that
# start with '#' (timestamps, "## Last commit") are ignored so they never read as a change.
function Get-MapperCrConfigDigest {
    param([string]$Text)
    # Ordinal: configuration text is case-sensitive, and a hashtable would fold "Foo" and "foo" into one line.
    $Lines = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([StringComparer]::Ordinal)
    $Norm = [System.Text.StringBuilder]::new()
    foreach ($Raw in ($Text -split "`n")) {
        $L = $Raw.Trim()
        if ($L -eq '' -or $L.StartsWith('#')) { continue }
        [void]$Norm.Append($L).Append("`n")
        if ($Lines.ContainsKey($L)) { $Lines[$L]++ } else { $Lines[$L] = 1 }
    }
    $Sha = [System.Security.Cryptography.SHA256]::Create()
    try { $Bytes = $Sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Norm.ToString())) } finally { $Sha.Dispose() }
    $Hex = -join ($Bytes | Select-Object -First 6 | ForEach-Object { $_.ToString('x2') })
    return @{ Hash = $Hex; Lines = $Lines }
}

# The top-level hierarchy a configuration line belongs to, by name only. Never returns any other part
# of the line: an unrecognised line is 'other'.
function Get-MapperCrConfigSection {
    param([string]$Line)
    $M = [regex]::Match($Line, '^(?:set|delete|deactivate|activate|protect|unprotect)\s+([a-z][a-z0-9-]{0,30})(?:\s|$)')
    if ($M.Success) { return $M.Groups[1].Value }
    return 'other'
}

function Compare-MapperCrConfig {
    param([string]$Before, [string]$After)
    if ([string]::Equals($Before, $After, [StringComparison]::Ordinal)) { return $null }
    $A = Get-MapperCrConfigDigest $Before
    $B = Get-MapperCrConfigDigest $After
    if ($A.Hash -eq $B.Hash) { return $null }
    $Added = 0; $Removed = 0
    $Sections = @{}
    $Bump = {
        param($Line, $Kind, $N)
        $S = Get-MapperCrConfigSection $Line
        if (-not $Sections.ContainsKey($S)) { $Sections[$S] = @{ added = 0; removed = 0 } }
        $Sections[$S][$Kind] += $N
    }
    foreach ($K in $B.Lines.Keys) {
        $Old = 0
        if ($A.Lines.ContainsKey($K)) { $Old = $A.Lines[$K] }
        $D = $B.Lines[$K] - $Old
        if ($D -gt 0) { $Added += $D; & $Bump $K 'added' $D }
    }
    foreach ($K in $A.Lines.Keys) {
        $New = 0
        if ($B.Lines.ContainsKey($K)) { $New = $B.Lines[$K] }
        $D = $A.Lines[$K] - $New
        if ($D -gt 0) { $Removed += $D; & $Bump $K 'removed' $D }
    }
    $SectionList = [System.Collections.Generic.List[object]]::new()
    foreach ($S in (@($Sections.Keys) | Sort-Object)) {
        $SectionList.Add([ordered]@{ section = [string]$S; added = [int]$Sections[$S].added; removed = [int]$Sections[$S].removed })
    }
    return [ordered]@{ before = $A.Hash; after = $B.Hash; linesAdded = [int]$Added; linesRemoved = [int]$Removed; sections = $SectionList.ToArray() }
}

# LLDP links of one snapshot: key -> @{ A; APort; B; BPort; Reporters = ips that saw it; LocalPorts }.
# A scanned device is identified by its management IP (its name can read "Unknown" in a snapshot where
# it did not answer), anything else by its LLDP name or address; both directions of one cable collapse
# into one key. A / B are display names from this snapshot.
function Get-MapperCrLinks {
    param($Index)
    $Links = @{}
    foreach ($Ip in $Index.Order) {
        $Node = $Index.ByIp[$Ip]
        $LocalId = "ip:$Ip"
        $Local = $Index.NameByIp[$Ip]
        foreach ($N in @(ConvertTo-MapperCrList $Node.Neighbors)) {
            $LPort = Get-MapperCrKnown (Get-MapperCrPortBase ([string]$N.LocalPort))
            if (-not $LPort) { continue }
            $RemoteId = $null; $Remote = $null
            $Mgmt = Get-MapperCrKnown $N.ManagementIP
            $H = Get-MapperCrKnown $N.Hostname
            if ($Mgmt -and $Index.NameByIp.ContainsKey($Mgmt)) { $RemoteId = "ip:$Mgmt"; $Remote = $Index.NameByIp[$Mgmt] }
            if (-not $RemoteId -and $H) {
                $Short = $H.Split('.')[0].ToLowerInvariant()
                if ($Index.IpByShortName.ContainsKey($Short)) { $RIp = $Index.IpByShortName[$Short]; $RemoteId = "ip:$RIp"; $Remote = $Index.NameByIp[$RIp] }
                else { $RemoteId = "name:$Short"; $Remote = $H }
            }
            if (-not $RemoteId -and $Mgmt) { $RemoteId = "ip:$Mgmt"; $Remote = $Mgmt }
            if (-not $RemoteId) { continue }
            $RPort = Get-MapperCrKnown (Get-MapperCrPortBase ([string]$N.RemotePort))
            if (-not $RPort) { $RPort = '?' }
            $E1 = ($LocalId + '|' + $LPort).ToLowerInvariant()
            $E2 = ($RemoteId + '|' + $RPort).ToLowerInvariant()
            if ([string]::CompareOrdinal($E1, $E2) -le 0) { $Key = "$E1<>$E2"; $Rec = @{ A = $Local; APort = $LPort; B = $Remote; BPort = $RPort } }
            else { $Key = "$E2<>$E1"; $Rec = @{ A = $Remote; APort = $RPort; B = $Local; BPort = $LPort } }
            if (-not $Links.ContainsKey($Key)) {
                $Rec.Reporters = [System.Collections.Generic.List[string]]::new()
                $Rec.LocalPorts = @{}
                $Links[$Key] = $Rec
            }
            if (-not $Links[$Key].Reporters.Contains($Ip)) { $Links[$Key].Reporters.Add($Ip) }
            $Links[$Key].LocalPorts[$Ip] = $LPort
        }
    }
    return $Links
}

# ------------------------------------------------------------------------------------------------
# Chassis environment ("show chassis environment", ConvertFrom-JunosChassisEnvironment rows)
# ------------------------------------------------------------------------------------------------

# Approximate temperature thresholds per sensor kind, in degrees C. The viewer's Settings > Health
# thresholds edits the same keys (settings.envChipWarnC, ...) and its rules use the same defaults
# (web-src/environment.js); a switch's own Status of Check or Failed always wins over these.
$script:MapperEnvDefaultThresholds = [ordered]@{
    envChipWarnC = 75; envChipCriticalC = 85
    envInletWarnC = 40; envInletCriticalC = 50
    envOtherWarnC = 65; envOtherCriticalC = 75
}

# The thresholds to use: the defaults, with any numeric value from -Settings (Configuration.json's
# settings object) laid over them. -SnapshotDir: read settings from the Configuration.json next to the
# Network_Maps folder (best effort; the defaults stand when it cannot be read).
function Get-MapperEnvironmentThresholds {
    param($Settings, [string]$SnapshotDir)
    $Out = @{}
    foreach ($K in $script:MapperEnvDefaultThresholds.Keys) { $Out[$K] = [double]$script:MapperEnvDefaultThresholds[$K] }
    if ($null -eq $Settings -and $SnapshotDir) {
        try {
            $Cfg = Join-Path (Split-Path -Parent $SnapshotDir) 'Configuration.json'
            if (Test-Path -LiteralPath $Cfg -PathType Leaf) {
                # Shared read (ReadWrite, Delete), as the web server reads it: a plain Get-Content holds
                # the file against the server's atomic replace on Windows, and a settings save that runs
                # at that moment finds no file for a moment.
                $Fs = [System.IO.FileStream]::new($Cfg, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
                try {
                    $Rd = New-Object System.IO.StreamReader($Fs, [System.Text.Encoding]::UTF8, $true)
                    try { $Text = $Rd.ReadToEnd() } finally { $Rd.Dispose() }
                } finally { $Fs.Dispose() }
                $Parsed = $Text | ConvertFrom-Json
                if ($null -ne $Parsed) { $Settings = $Parsed.settings }
            }
        } catch { $Settings = $null }
    }
    if ($null -ne $Settings) {
        foreach ($K in @($Out.Keys)) {
            $V = $null
            if ($Settings -is [System.Collections.IDictionary]) {
                $Has = $false
                if ($null -ne $Settings.PSObject.Methods['ContainsKey']) { $Has = $Settings.ContainsKey($K) } else { $Has = $Settings.Contains($K) }
                if ($Has) { $V = $Settings[$K] }
            }
            elseif ($Settings.PSObject.Properties[$K]) { $V = $Settings.$K }
            $D = 0.0
            if ($null -ne $V -and [double]::TryParse([string]$V, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$D)) { $Out[$K] = $D }
        }
    }
    return $Out
}

# 'chip' (CPU, ASIC, PFE, PHY), 'inlet' (inlet, intake, ambient, front) or 'other', from a sensor's item
# name. The same patterns as web-src/environment.js's sensorKind.
function Get-MapperEnvSensorKind {
    param([string]$Item)
    if ($Item -match '(?i)cpu|asic|pfe|chip|phy|\bsoc\b|fpga|bcm|broadcom|tomahawk|trident|routing engine|\bre\s*\d|\bmac\b|forwarding|processor') { return 'chip' }
    if ($Item -match '(?i)inlet|intake|ambient|air\s*in|\bfront\b') { return 'inlet' }
    return 'other'
}

# A temperature row's level: 'critical', 'warning', 'ok' or 'unknown'. The switch's own Status wins
# when it says Failed (critical) or Check (at least warning); otherwise the reading against the
# thresholds for its sensor kind.
function Get-MapperEnvTempLevel {
    param($Row, [hashtable]$Thresholds)
    if ($null -eq $Thresholds) { $Thresholds = Get-MapperEnvironmentThresholds }
    $Status = [string]$Row.Status
    $Level = 'unknown'
    $T = $Row.TemperatureC
    if ($null -ne $T -and [string]$T -ne '') {
        $C = [double]$T
        $Kind = Get-MapperEnvSensorKind -Item ([string]$Row.Item)
        $Pre = @{ chip = 'envChip'; inlet = 'envInlet'; other = 'envOther' }[$Kind]
        if ($C -ge [double]$Thresholds["${Pre}CriticalC"]) { $Level = 'critical' }
        elseif ($C -ge [double]$Thresholds["${Pre}WarnC"]) { $Level = 'warning' }
        else { $Level = 'ok' }
    } elseif ($Status -eq 'OK') { $Level = 'ok' }
    if ($Status -eq 'Failed') { return 'critical' }
    if ($Status -eq 'Check' -and $Level -ne 'critical') { return 'warning' }
    return $Level
}

function Get-MapperCrEnvLevelRank {
    param([string]$Level)
    switch ($Level) { 'critical' { return 2 } 'warning' { return 1 } }
    return 0
}

# Fan / power-supply and temperature changes of one device between two snapshots, as problems. Only
# devices whose environment was read both times are compared (a first reading is the baseline).
function Compare-MapperCrEnvironment {
    param($Old, $New, [string]$Name, [string]$Ip, [hashtable]$Thresholds, $Problems)
    $ORows = @(ConvertTo-MapperCrList $Old.Environment)
    $NRows = @(ConvertTo-MapperCrList $New.Environment)
    if ($ORows.Count -eq 0 -or $NRows.Count -eq 0) { return }
    $OByKey = @{}
    foreach ($R in $ORows) { $K = "$([string]$R.Class)|$([string]$R.Item)"; if (-not $OByKey.ContainsKey($K)) { $OByKey[$K] = $R } }
    $Bad = @('Failed', 'Check', 'Absent')
    foreach ($R in $NRows) {
        $Class = [string]$R.Class
        $Item = [string]$R.Item
        $K = "$Class|$Item"
        $Was = $null
        if ($OByKey.ContainsKey($K)) { $Was = $OByKey[$K] }
        $Now = [string]$R.Status
        if ($Class -eq 'Fans' -or $Class -eq 'Power') {
            $WasStatus = $null
            if ($null -ne $Was) { $WasStatus = [string]$Was.Status }
            $What = 'Fan'
            if ($Class -eq 'Power') { $What = 'Power supply' }
            $Slug = 'fan'
            if ($Class -eq 'Power') { $Slug = 'psu' }
            $NowBad = $Bad -contains $Now
            $WasBad = ($null -ne $WasStatus) -and ($Bad -contains $WasStatus)
            if ($NowBad -and -not $WasBad) {
                # A power-supply slot that was empty before and is empty now is not news; one listed for
                # the first time as Absent (no earlier row) is not either.
                if ($Now -eq 'Absent' -and $null -eq $Was) { continue }
                $Sev = 'warning'
                if ($Now -eq 'Failed') { $Sev = 'error' }
                $Code = "env-$Slug-failed"
                if ($Now -eq 'Absent') { $Code = "env-$Slug-absent" }
                $Before = ''
                if ($WasStatus) { $Before = " (was $WasStatus)" }
                $Problems.Add((New-MapperCrProblem $Sev $Code $Name $Ip $null "$What $Item is now $Now$Before."))
            } elseif ($WasBad -and -not $NowBad -and $Now) {
                $Problems.Add((New-MapperCrProblem 'info' "env-$Slug-recovered" $Name $Ip $null "$What $Item is $Now again (was $WasStatus)."))
            }
            continue
        }
        if ($Class -eq 'Temp') {
            $NL = Get-MapperEnvTempLevel -Row $R -Thresholds $Thresholds
            if ($NL -eq 'unknown') { continue }
            $OL = 'ok'
            if ($null -ne $Was) { $OL = Get-MapperEnvTempLevel -Row $Was -Thresholds $Thresholds }
            if ($OL -eq 'unknown') { continue }
            $Reading = ''
            if ($null -ne $R.TemperatureC -and [string]$R.TemperatureC -ne '') { $Reading = " at $([double]$R.TemperatureC) C" }
            $Own = ''
            if ($Now -eq 'Check' -or $Now -eq 'Failed') { $Own = "; the switch reports it as $Now" }
            if ((Get-MapperCrEnvLevelRank $NL) -gt (Get-MapperCrEnvLevelRank $OL)) {
                $Sev = 'warning'
                if ($NL -eq 'critical') { $Sev = 'error' }
                # Said the way it happened: over a threshold, or put in Check/Failed by the switch below them.
                $ByReading = Get-MapperEnvTempLevel -Row @{ Item = $Item; Status = 'OK'; TemperatureC = $R.TemperatureC } -Thresholds $Thresholds
                if ($Own -and (Get-MapperCrEnvLevelRank $ByReading) -lt (Get-MapperCrEnvLevelRank $NL)) {
                    $Below = ''
                    if ($Reading) { $Below = ', below the configured thresholds' }
                    $Problems.Add((New-MapperCrProblem $Sev 'env-temp-high' $Name $Ip $null "Temperature sensor $Item is now reported as $Now by the switch$Reading$Below."))
                } else {
                    $Problems.Add((New-MapperCrProblem $Sev 'env-temp-high' $Name $Ip $null "Temperature sensor $Item is now$Reading, above the $NL threshold$Own."))
                }
            } elseif ((Get-MapperCrEnvLevelRank $NL) -lt (Get-MapperCrEnvLevelRank $OL)) {
                $Problems.Add((New-MapperCrProblem 'info' 'env-temp-normal' $Name $Ip $null "Temperature sensor $Item is back below the $OL threshold$Reading."))
            }
        }
    }
}

function New-MapperCrProblem {
    param([string]$Severity, [string]$Code, [string]$Device, [string]$Ip, [string]$Port, [string]$Message)
    return [ordered]@{ severity = $Severity; code = $Code; device = $Device; ip = $Ip; port = $Port; message = $Message }
}

function Get-MapperCrSeverityRank {
    param([string]$Severity)
    switch ($Severity) { 'error' { return 3 } 'warning' { return 2 } 'info' { return 1 } }
    return 0
}

# ------------------------------------------------------------------------------------------------
# The report
# ------------------------------------------------------------------------------------------------

# -Previous: $null on a first run. -PreviousError: why the previous snapshot could not be read (the
# report then says so instead of claiming a first run). -CrawlInfo: @{ Aborted; AbortReason } from the
# crawl that wrote -Current, when known.
# -Mode quick: -Current is a quick check merged over -Previous (lib\QuickCheck.ps1). A quick check
# refreshes port, alarm, environment, virtual-chassis, STP and LLDP-presence state only and carries everything else
# over, so only what it can see is reported: ports and links down, error-disabled ports, new alarms,
# missing virtual-chassis members, STP blocking, LLDP links gone - and a switch that stopped answering
# the quick check. Devices added or removed, scan status, configuration, Junos version and new links
# are left to the next crawl.
function New-MapperChangeReport {
    param(
        $Previous,
        [Parameter(Mandatory = $true)]$Current,
        [string]$PreviousError,
        [hashtable]$CrawlInfo,
        [ValidateSet('crawl', 'quick')][string]$Mode = 'crawl',
        # Temperature thresholds for the environment changes (Get-MapperEnvironmentThresholds); the
        # approximate defaults when not given.
        [hashtable]$EnvironmentThresholds
    )
    $Quick = ($Mode -eq 'quick')
    if ($null -eq $EnvironmentThresholds) { $EnvironmentThresholds = Get-MapperEnvironmentThresholds }
    $Old = Get-MapperCrIndex $Previous
    $New = Get-MapperCrIndex $Current
    $FirstRun = ($null -eq $Previous)

    $Problems = [System.Collections.Generic.List[object]]::new()
    $Added = [System.Collections.Generic.List[object]]::new()
    $Removed = [System.Collections.Generic.List[object]]::new()
    $Unreachable = [System.Collections.Generic.List[object]]::new()
    $StatusChanges = [System.Collections.Generic.List[object]]::new()
    $LinksAdded = [System.Collections.Generic.List[object]]::new()
    $LinksRemoved = [System.Collections.Generic.List[object]]::new()
    $LinksChanged = [System.Collections.Generic.List[object]]::new()
    $IfDown = [System.Collections.Generic.List[object]]::new()
    $IfUp = [System.Collections.Generic.List[object]]::new()
    $ConfigChanges = [System.Collections.Generic.List[object]]::new()
    $VersionChanges = [System.Collections.Generic.List[object]]::new()

    if ($CrawlInfo -and $CrawlInfo.Aborted) {
        $Why = [string]$CrawlInfo.AbortReason
        $What = 'The crawl'
        if ($Quick) { $What = 'The quick check' }
        $Problems.Add((New-MapperCrProblem 'error' 'crawl-aborted' $null $null $null ("$What stopped early" + $(if ($Why) { ": $Why" } else { '.' }))))
    }

    if (-not $FirstRun) {
        # ---- quick check: a switch that answered the last check (or was crawled) and not this one
        if ($Quick) {
            foreach ($Ip in $New.Order) {
                if (-not $Old.ByIp.ContainsKey($Ip)) { continue }
                $NowQ = [string]$New.ByIp[$Ip].QuickCheckStatus
                $WasQ = [string]$Old.ByIp[$Ip].QuickCheckStatus
                $Failing = ($NowQ -and $NowQ -ne 'Ok' -and $NowQ -ne 'NotChecked')
                $WasFailing = ($WasQ -and $WasQ -ne 'Ok' -and $WasQ -ne 'NotChecked')
                if ($Failing -and -not $WasFailing) {
                    $Why = [string]$New.ByIp[$Ip].QuickCheckError
                    $Problems.Add((New-MapperCrProblem 'warning' 'quick-check-failed' $New.NameByIp[$Ip] $Ip $null ("Did not answer the quick check ($NowQ)" + $(if ($Why) { ": $Why" } else { '.' }) + ' Its previous data is kept.')))
                }
            }
        }

        # ---- devices (a quick check never adds or removes one, and keeps every scan status)
        foreach ($Ip in $New.Order) {
            if ($Quick) { break }
            $N = $New.ByIp[$Ip]
            $Name = $New.NameByIp[$Ip]
            if (-not $Old.ByIp.ContainsKey($Ip)) {
                $Added.Add([ordered]@{ ip = $Ip; name = $Name; scanStatus = [string]$N.ScanStatus })
                if (-not (Test-MapperCrOk $N)) {
                    $Problems.Add((New-MapperCrProblem 'warning' 'new-device-not-scanned' $Name $Ip $null "New device found but not scanned: $([string]$N.ScanStatus)."))
                }
                continue
            }
            $O = $Old.ByIp[$Ip]
            $Before = [string]$O.ScanStatus; $Now = [string]$N.ScanStatus
            if ($Before -ne $Now) {
                $StatusChanges.Add([ordered]@{ ip = $Ip; name = $Name; before = $Before; now = $Now })
                if ($Before -eq 'Ok') {
                    $Reason = ''
                    if (Get-Command -Name Get-JunosScanStatusHelp -ErrorAction SilentlyContinue) { $Reason = (Get-JunosScanStatusHelp -Status $Now).Summary }
                    $Unreachable.Add([ordered]@{ ip = $Ip; name = $Name; before = $Before; now = $Now; reason = $Reason })
                    $Problems.Add((New-MapperCrProblem 'error' 'device-not-scanned' $Name $Ip $null ("Was scanned Ok, now '$Now'" + $(if ($Reason) { " ($Reason)." } else { '.' }))))
                }
            }
        }
        foreach ($Ip in $Old.Order) {
            if ($Quick) { break }
            if ($New.ByIp.ContainsKey($Ip)) { continue }
            $Name = $Old.NameByIp[$Ip]
            $Removed.Add([ordered]@{ ip = $Ip; name = $Name; lastStatus = [string]$Old.ByIp[$Ip].ScanStatus })
            if (Test-MapperCrOk $Old.ByIp[$Ip]) {
                $Problems.Add((New-MapperCrProblem 'warning' 'device-missing' $Name $Ip $null 'In the previous snapshot but not found by this crawl (no neighbor pointed at it, or it is out of scope now).'))
            }
        }

        # ---- per device, for devices scanned Ok both times (otherwise every field reads as a change)
        $StpRoots = @{}
        # Interface maps by IP, built once per snapshot side: the link pass below reads them per reporter.
        $OldIfMaps = @{}; $NewIfMaps = @{}
        $IfMapOf = {
            param($Cache, $Index, $Ip)
            if (-not $Cache.ContainsKey($Ip)) { $Cache[$Ip] = Get-MapperCrInterfaceMap $Index.ByIp[$Ip] }
            return $Cache[$Ip]
        }
        $DownPorts = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($Ip in $New.Order) {
            if (-not $Old.ByIp.ContainsKey($Ip)) { continue }
            $O = $Old.ByIp[$Ip]; $N = $New.ByIp[$Ip]
            if (-not (Test-MapperCrOk $O) -or -not (Test-MapperCrOk $N)) { continue }
            $Name = $New.NameByIp[$Ip]

            # interfaces
            $OMap = & $IfMapOf $OldIfMaps $Old $Ip
            $NMap = & $IfMapOf $NewIfMaps $New $Ip
            $Uplinks = Get-MapperCrUplinkPorts $O
            foreach ($P in (Get-MapperCrUplinkPorts $N)) { [void]$Uplinks.Add($P) }
            foreach ($P in @($NMap.Keys | Sort-Object)) {
                $NI = $NMap[$P]
                $OI = $null
                if ($OMap.ContainsKey($P)) { $OI = $OMap[$P] }
                $IsUplink = $Uplinks.Contains($P)
                if ($null -ne $OI -and [string]$OI.Link -eq 'up' -and [string]$NI.Link -eq 'down') {
                    $Admin = [string]$NI.Admin
                    $IfDown.Add([ordered]@{ device = $Name; ip = $Ip; port = $P; uplink = $IsUplink; admin = $Admin })
                    [void]$DownPorts.Add("$Ip|$P")
                    if ($Admin -eq 'down') {
                        $Problems.Add((New-MapperCrProblem $(if ($IsUplink) { 'warning' } else { 'info' }) 'port-disabled' $Name $Ip $P $(if ($IsUplink) { 'Uplink was up and is now administratively disabled.' } else { 'Port was up and is now administratively disabled.' })))
                    } elseif ($IsUplink) {
                        $Problems.Add((New-MapperCrProblem 'error' 'uplink-down' $Name $Ip $P 'Uplink was up and is now down.'))
                    } else {
                        $Problems.Add((New-MapperCrProblem 'info' 'port-down' $Name $Ip $P 'Port was up and is now down (an endpoint switched off or unplugged).'))
                    }
                }
                # Back up: the other half of a flap, so the change history can say when a port came back.
                if ($null -ne $OI -and [string]$OI.Link -eq 'down' -and [string]$NI.Link -eq 'up') {
                    $IfUp.Add([ordered]@{ device = $Name; ip = $Ip; port = $P; uplink = $IsUplink })
                    $Problems.Add((New-MapperCrProblem 'info' 'port-up' $Name $Ip $P $(if ($IsUplink) { 'Uplink was down and is up again.' } else { 'Port was down and is up again.' })))
                }
                $NErr = Get-MapperCrErrDisabled $NI
                if ($NErr -and -not (Get-MapperCrErrDisabled $OI)) {
                    $Problems.Add((New-MapperCrProblem 'error' 'err-disabled' $Name $Ip $P "Port is now error-disabled ($NErr)."))
                }
                if ([string]$NI.STP -eq 'BLK' -and [string]$NI.Link -eq 'up' -and ($null -eq $OI -or [string]$OI.STP -ne 'BLK')) {
                    $Problems.Add((New-MapperCrProblem 'warning' 'stp-blocking' $Name $Ip $P $(if ($IsUplink) { 'STP now blocks this link (normal for a redundant link after a topology change; check the other uplink).' } else { 'STP now blocks this port, which has no switch neighbor (look for a loop or a rogue switch).' })))
                }
            }

            # virtual chassis members
            $OMembers = @{}
            foreach ($M in @(ConvertTo-MapperCrList $O.StackMembers)) { if ($null -ne $M.FPC) { $OMembers[[string]$M.FPC] = $M } }
            $NMembers = @{}
            foreach ($M in @(ConvertTo-MapperCrList $N.StackMembers)) { if ($null -ne $M.FPC) { $NMembers[[string]$M.FPC] = $M } }
            foreach ($F in @($OMembers.Keys | Sort-Object)) {
                if ([string]$OMembers[$F].Status -ne 'Prsnt') { continue }
                $NowStatus = $null
                if ($NMembers.ContainsKey($F)) { $NowStatus = [string]$NMembers[$F].Status }
                if ($NowStatus -ne 'Prsnt') {
                    $What = $(if ($null -eq $NowStatus) { 'is missing' } else { "is now '$NowStatus'" })
                    $Problems.Add((New-MapperCrProblem 'error' 'vc-member-missing' $Name $Ip $null "Virtual-chassis member FPC $F (was present) $What."))
                }
            }

            # chassis alarms
            $OAlarms = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($A in @(ConvertTo-MapperCrList $O.Alarms)) { [void]$OAlarms.Add(([string]$A.Class + '|' + [string]$A.Description)) }
            foreach ($A in @(ConvertTo-MapperCrList $N.Alarms)) {
                $Key = [string]$A.Class + '|' + [string]$A.Description
                if ($OAlarms.Contains($Key)) { continue }
                $Sev = $(if ([string]$A.Class -match '(?i)major') { 'error' } else { 'warning' })
                $Problems.Add((New-MapperCrProblem $Sev 'alarm-new' $Name $Ip $null "New chassis alarm [$([string]$A.Class)] $([string]$A.Description)."))
            }

            # chassis environment: fans and power supplies failing or recovering, temperatures crossing
            # a threshold (both modes: the quick check reads the environment too)
            Compare-MapperCrEnvironment -Old $O -New $N -Name $Name -Ip $Ip -Thresholds $EnvironmentThresholds -Problems $Problems

            # STP root, collected fleet-wide below
            $ORoots = @{}
            foreach ($B in @(ConvertTo-MapperCrList $O.StpBridge)) { $R = Get-MapperCrKnown $B.RootId; if ($R) { $ORoots[[string]$B.Scope] = $R } }
            foreach ($B in @(ConvertTo-MapperCrList $N.StpBridge)) {
                $R = Get-MapperCrKnown $B.RootId
                $S = [string]$B.Scope
                if (-not $R -or -not $ORoots.ContainsKey($S) -or $ORoots[$S] -eq $R) { continue }
                $K = "$S|$($ORoots[$S])|$R"
                if (-not $StpRoots.ContainsKey($K)) { $StpRoots[$K] = [System.Collections.Generic.List[string]]::new() }
                $StpRoots[$K].Add($Name)
            }

            # Version and configuration are carried over by a quick check, never re-read.
            if ($Quick) { continue }

            # Junos version
            $OV = Get-MapperCrKnown $O.JunosVersion; $NV = Get-MapperCrKnown $N.JunosVersion
            if ($OV -and $NV -and $OV -ne $NV) { $VersionChanges.Add([ordered]@{ device = $Name; ip = $Ip; before = $OV; now = $NV }) }

            # configuration (hash and counts only - never the lines)
            $OC = Get-MapperCrKnown $O.Configuration; $NC = Get-MapperCrKnown $N.Configuration
            if ($OC -and $NC) {
                $Diff = Compare-MapperCrConfig -Before ([string]$O.Configuration) -After ([string]$N.Configuration)
                if ($null -ne $Diff) {
                    $Entry = [ordered]@{ device = $Name; ip = $Ip }
                    foreach ($K in $Diff.Keys) { $Entry[$K] = $Diff[$K] }
                    $ConfigChanges.Add($Entry)
                }
            }
        }
        foreach ($K in @($StpRoots.Keys | Sort-Object)) {
            $Parts = $K.Split('|')
            $Who = @($StpRoots[$K])
            $Problems.Add((New-MapperCrProblem 'warning' 'stp-root-change' $null $null $null "STP root for $($Parts[0]) changed from $($Parts[1]) to $($Parts[2]) (seen by $($Who.Count) device(s), e.g. $($Who[0]))."))
        }

        # ---- links
        $OLinks = Get-MapperCrLinks $Old
        $NLinks = Get-MapperCrLinks $New
        foreach ($K in @($NLinks.Keys | Sort-Object)) {
            $L = $NLinks[$K]
            if (-not $OLinks.ContainsKey($K)) {
                # A quick check adds no neighbour (the next crawl reads a new one in full).
                if ($Quick) { continue }
                $LinksAdded.Add([ordered]@{ a = $L.A; aPort = $L.APort; b = $L.B; bPort = $L.BPort })
                continue
            }
            # State of the link = state of the reporting end's port, before and now.
            foreach ($Ip in $L.Reporters) {
                if (-not $Old.ByIp.ContainsKey($Ip)) { continue }
                $Port = $L.LocalPorts[$Ip]
                $OS = Get-MapperCrPortState ((& $IfMapOf $OldIfMaps $Old $Ip)[$Port])
                $NS = Get-MapperCrPortState ((& $IfMapOf $NewIfMaps $New $Ip)[$Port])
                if ($OS -and $NS -and $OS -ne $NS) {
                    $LinksChanged.Add([ordered]@{ a = $L.A; aPort = $L.APort; b = $L.B; bPort = $L.BPort; seenBy = $New.NameByIp[$Ip]; port = $Port; before = $OS; now = $NS })
                    break
                }
            }
        }
        foreach ($K in @($OLinks.Keys | Sort-Object)) {
            if ($NLinks.ContainsKey($K)) { continue }
            $L = $OLinks[$K]
            # Only a removal the new snapshot can vouch for: every device that reported the link was
            # scanned Ok again. An unreachable device's links are covered by its own problem.
            $Vouched = $true
            foreach ($Ip in $L.Reporters) { if (-not (Test-MapperCrOk $New.ByIp[$Ip])) { $Vouched = $false } }
            if (-not $Vouched) { continue }
            $PortNow = @()
            $Covered = $false
            foreach ($Ip in $L.Reporters) {
                $Port = $L.LocalPorts[$Ip]
                $S = Get-MapperCrPortState ((& $IfMapOf $NewIfMaps $New $Ip)[$Port])
                if ($S) { $PortNow += "$($New.NameByIp[$Ip]) $Port $S" }
                if ($DownPorts.Contains("$Ip|$Port")) { $Covered = $true }
            }
            $LinksRemoved.Add([ordered]@{ a = $L.A; aPort = $L.APort; b = $L.B; bPort = $L.BPort; portNow = ($PortNow -join '; ') })
            if (-not $Covered) {
                $Problems.Add((New-MapperCrProblem 'warning' 'link-removed' $L.A $null $L.APort "LLDP link $($L.A) $($L.APort) <-> $($L.B) $($L.BPort) is gone$(if ($PortNow.Count) { " (port now: $($PortNow -join '; '))" })."))
            }
        }
    }

    # Worst first, then by device and port, so the top of an e-mail is what matters.
    $SortedProblems = @($Problems | Sort-Object -Property @{ Expression = { Get-MapperCrSeverityRank $_.severity }; Descending = $true }, @{ Expression = { [string]$_.device } }, @{ Expression = { [string]$_.port } }, @{ Expression = { [string]$_.code } })
    $SortedDown = @($IfDown | Sort-Object -Property @{ Expression = { [bool]$_.uplink }; Descending = $true }, @{ Expression = { [string]$_.device } }, @{ Expression = { [string]$_.port } })
    $SortedUp = @($IfUp | Sort-Object -Property @{ Expression = { [bool]$_.uplink }; Descending = $true }, @{ Expression = { [string]$_.device } }, @{ Expression = { [string]$_.port } })

    $Counts = [ordered]@{
        devicesAdded = $Added.Count; devicesRemoved = $Removed.Count; unreachableNow = $Unreachable.Count
        scanStatusChanges = $StatusChanges.Count; linksAdded = $LinksAdded.Count; linksRemoved = $LinksRemoved.Count
        linksChanged = $LinksChanged.Count; interfacesDown = $IfDown.Count; interfacesUp = $IfUp.Count; configChanged = $ConfigChanges.Count
        versionChanged = $VersionChanges.Count
        problemsError = @($Problems | Where-Object { $_.severity -eq 'error' }).Count
        problemsWarning = @($Problems | Where-Object { $_.severity -eq 'warning' }).Count
        problemsInfo = @($Problems | Where-Object { $_.severity -eq 'info' }).Count
    }
    $ChangeTotal = 0
    foreach ($K in @('devicesAdded', 'devicesRemoved', 'scanStatusChanges', 'linksAdded', 'linksRemoved', 'linksChanged', 'interfacesDown', 'interfacesUp', 'configChanged', 'versionChanged')) { $ChangeTotal += $Counts[$K] }
    $Highest = 'none'
    foreach ($P in $Problems) { if ((Get-MapperCrSeverityRank $P.severity) -gt (Get-MapperCrSeverityRank $Highest)) { $Highest = $P.severity } }

    $Describe = {
        param($Snap)
        if ($null -eq $Snap) { return $null }
        $File = $null
        if ($Snap.Path) { $File = Split-Path -Leaf ([string]$Snap.Path) }
        return [ordered]@{ file = $File; scanTimestamp = $(if ($null -ne $Snap.ScanTimestamp) { [string]$Snap.ScanTimestamp } else { $null }); devices = @(ConvertTo-MapperCrList $Snap.Topology).Count }
    }

    $Report = [ordered]@{
        format = $script:MapperChangeReportFormat
        version = 1
        mode = $Mode
        current = (& $Describe $Current)
        previous = (& $Describe $Previous)
        firstRun = $FirstRun
        previousError = $(if ($PreviousError) { $PreviousError } else { $null })
        counts = $Counts
        changeCount = $ChangeTotal
        notable = ($ChangeTotal -gt 0 -or $Problems.Count -gt 0)
        hasProblems = ($Counts.problemsError + $Counts.problemsWarning) -gt 0
        highestSeverity = $Highest
        headline = $null
        problems = $SortedProblems
        devicesAdded = $Added.ToArray()
        devicesRemoved = $Removed.ToArray()
        unreachableNow = $Unreachable.ToArray()
        scanStatusChanges = $StatusChanges.ToArray()
        links = [ordered]@{ added = $LinksAdded.ToArray(); removed = $LinksRemoved.ToArray(); changed = $LinksChanged.ToArray() }
        interfacesDown = $SortedDown
        interfacesUp = $SortedUp
        configChanges = $ConfigChanges.ToArray()
        versionChanges = $VersionChanges.ToArray()
    }
    $Report.headline = Get-MapperChangeReportHeadline -Report $Report
    return $Report
}

function Get-MapperChangeReportHeadline {
    param($Report)
    if ($Report.firstRun) {
        $T = "First snapshot ($($Report.current.devices) device(s)) - nothing to compare with yet; this run is the baseline."
        if ($Report.previousError) { $T = "The previous snapshot could not be read ($($Report.previousError)); this run is treated as a new baseline." }
        if ($Report.counts.problemsError -gt 0) { $T = "$T $($Report.counts.problemsError) error(s)." }
        return $T
    }
    if (-not $Report.notable) { return "No changes since the previous scan ($($Report.current.devices) device(s))." }
    $Bits = @()
    $C = $Report.counts
    $ProblemCount = $C.problemsError + $C.problemsWarning
    if ($ProblemCount -gt 0) { $Bits += "$ProblemCount problem(s) ($($C.problemsError) error, $($C.problemsWarning) warning)" }
    if ($C.unreachableNow -gt 0) { $Bits += "$($C.unreachableNow) device(s) no longer scanned" }
    if ($C.devicesAdded -gt 0) { $Bits += "$($C.devicesAdded) new device(s)" }
    if ($C.devicesRemoved -gt 0) { $Bits += "$($C.devicesRemoved) device(s) gone" }
    if ($C.linksAdded + $C.linksRemoved + $C.linksChanged -gt 0) { $Bits += "$($C.linksAdded + $C.linksRemoved + $C.linksChanged) link change(s)" }
    if ($C.interfacesDown -gt 0) { $Bits += "$($C.interfacesDown) port(s) newly down" }
    if ($C.interfacesUp -gt 0) { $Bits += "$($C.interfacesUp) port(s) back up" }
    if ($C.configChanged -gt 0) { $Bits += "$($C.configChanged) config change(s)" }
    if ($C.versionChanged -gt 0) { $Bits += "$($C.versionChanged) Junos version change(s)" }
    if ($Bits.Count -eq 0) { $Bits += "$($C.problemsInfo) informational note(s)" }
    return (($Bits -join ', ') + '.')
}

# ------------------------------------------------------------------------------------------------
# Output
# ------------------------------------------------------------------------------------------------

# Markdown (also readable as plain text). -MaxItems bounds every list; the JSON keeps everything.
function Format-MapperChangeReportMarkdown {
    param([Parameter(Mandatory = $true)]$Report, [int]$MaxItems = 50)
    $Sb = [System.Text.StringBuilder]::new()
    $Line = { param($T) [void]$Sb.Append([string]$T).Append("`n") }
    $List = {
        param($Title, $Items, $Render)
        $All = @($Items)
        if ($All.Count -eq 0) { return }
        & $Line ''
        & $Line "## $Title ($($All.Count))"
        foreach ($I in ($All | Select-Object -First $MaxItems)) { & $Line ('- ' + (& $Render $I)) }
        if ($All.Count -gt $MaxItems) { & $Line "- ... and $($All.Count - $MaxItems) more (see the JSON report)" }
    }
    $Who = { param($Name, $Ip) if ($Name -and $Ip -and $Name -ne $Ip) { "$Name ($Ip)" } elseif ($Name) { "$Name" } else { "$Ip" } }

    if ([string]$Report.mode -eq 'quick') { & $Line '# Network change report (quick check)' } else { & $Line '# Network change report' }
    & $Line ''
    if ($Report.current) { & $Line "Current:  $($Report.current.file) - scanned $($Report.current.scanTimestamp), $($Report.current.devices) device(s)" }
    if ($Report.previous) { & $Line "Previous: $($Report.previous.file) - scanned $($Report.previous.scanTimestamp), $($Report.previous.devices) device(s)" }
    & $Line ''
    & $Line "**$($Report.headline)**"

    & $List 'Problems new since the previous scan' $Report.problems {
        param($P)
        $Where = (& $Who $P.device $P.ip)
        if ($P.port) { $Where = "$Where $($P.port)" }
        if ($Where) { "[$(([string]$P.severity).ToUpperInvariant())] ${Where}: $($P.message)" } else { "[$(([string]$P.severity).ToUpperInvariant())] $($P.message)" }
    }
    & $List 'Devices no longer scanned' $Report.unreachableNow { param($D) "$(& $Who $D.name $D.ip): $($D.before) -> $($D.now)$(if ($D.reason) { " ($($D.reason))" })" }
    & $List 'Devices added' $Report.devicesAdded { param($D) "$(& $Who $D.name $D.ip) ($($D.scanStatus))" }
    & $List 'Devices removed' $Report.devicesRemoved { param($D) "$(& $Who $D.name $D.ip) (last status $($D.lastStatus))" }
    $OtherStatus = @($Report.scanStatusChanges | Where-Object { $_.before -ne 'Ok' })
    & $List 'Other scan status changes' $OtherStatus { param($D) "$(& $Who $D.name $D.ip): $($D.before) -> $($D.now)" }
    & $List 'Links added' $Report.links.added { param($L) "$($L.a) $($L.aPort) <-> $($L.b) $($L.bPort)" }
    & $List 'Links removed' $Report.links.removed { param($L) "$($L.a) $($L.aPort) <-> $($L.b) $($L.bPort)$(if ($L.portNow) { " (port now: $($L.portNow))" })" }
    & $List 'Links changed state' $Report.links.changed { param($L) "$($L.a) $($L.aPort) <-> $($L.b) $($L.bPort): $($L.before) -> $($L.now) (seen on $($L.seenBy) $($L.port))" }
    & $List 'Interfaces newly down' $Report.interfacesDown { param($I) "$(& $Who $I.device $I.ip) $($I.port)$(if ($I.uplink) { ' [uplink]' })$(if ($I.admin -eq 'down') { ' (admin down)' })" }
    & $List 'Interfaces back up' $Report.interfacesUp { param($I) "$(& $Who $I.device $I.ip) $($I.port)$(if ($I.uplink) { ' [uplink]' })" }
    & $List 'Configuration changes (lines are never quoted)' $Report.configChanges {
        param($C)
        $Sec = @($C.sections | ForEach-Object { "$($_.section) +$($_.added)/-$($_.removed)" }) -join ', '
        "$(& $Who $C.device $C.ip): config $($C.before) -> $($C.after), +$($C.linesAdded)/-$($C.linesRemoved) lines$(if ($Sec) { "; $Sec" })"
    }
    & $List 'Junos version changes' $Report.versionChanges { param($V) "$(& $Who $V.device $V.ip): $($V.before) -> $($V.now)" }
    return $Sb.ToString()
}

function ConvertTo-MapperChangeReportJson {
    param([Parameter(Mandatory = $true)]$Report)
    if (Get-Command -Name ConvertTo-AgentJson -ErrorAction SilentlyContinue) { return (ConvertTo-AgentJson -InputObject $Report) }
    return ($Report | ConvertTo-Json -Depth 20)
}

# Writes ChangeReport_<stamp>.md and .json into -Directory; returns @{ Markdown; Json } paths. The
# files hold host names, IPs and versions (never configuration lines or secrets), so they are written
# in plaintext and, where possible, readable by the current user only.
function Write-MapperChangeReportFiles {
    param([Parameter(Mandatory = $true)]$Report, [Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][string]$Stamp)
    $Md = Join-Path $Directory "ChangeReport_$Stamp.md"
    $Js = Join-Path $Directory "ChangeReport_$Stamp.json"
    $Utf8 = New-Object System.Text.UTF8Encoding($false)
    foreach ($Pair in @(@($Md, (Format-MapperChangeReportMarkdown -Report $Report)), @($Js, (ConvertTo-MapperChangeReportJson -Report $Report)))) {
        $Full = $Pair[0]
        if (Get-Command -Name Resolve-PathForDotNetIo -ErrorAction SilentlyContinue) { $Full = Resolve-PathForDotNetIo -Path $Pair[0] }
        [System.IO.File]::WriteAllText($Full, '', $Utf8)
        if (([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) -and (Get-Command -Name Protect-JunosSensitiveFileAcl -ErrorAction SilentlyContinue)) { Protect-JunosSensitiveFileAcl -Path $Pair[0] }
        [System.IO.File]::WriteAllText($Full, [string]$Pair[1], $Utf8)
    }
    return @{ Markdown = $Md; Json = $Js }
}

# The stamp part of NetworkMap_<stamp>.json, so a report pairs with its snapshot by name.
function Get-MapperSnapshotStamp {
    param([string]$Path)
    $M = [regex]::Match([string](Split-Path -Leaf $Path), '^NetworkMap_(\d{4}-\d{2}-\d{2}_\d{6})')
    if ($M.Success) { return $M.Groups[1].Value }
    return (Get-Date).ToString('yyyy-MM-dd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
}

# ------------------------------------------------------------------------------------------------
# A crawl's change report, for -Unattended (lib\Unattended.ps1) and the web server's crawls (the Scan
# Network button and the in-process schedule, lib\WebServer.ps1), so the viewer's Change history has
# every crawl as well as every quick check.
# ------------------------------------------------------------------------------------------------

# The snapshot a crawl is compared with: the newest NetworkMap_* in -SnapshotDir older than the crawl's
# own file (a quick check's snapshot counts, so a change it already reported is not reported again).
function Get-MapperPreviousSnapshotFile {
    param([Parameter(Mandatory = $true)][string]$SnapshotDir, [Parameter(Mandatory = $true)][string]$OutputFile)
    $Own = Split-Path -Leaf $OutputFile
    $OwnStamp = Get-MapperSnapshotStamp -Path $OutputFile
    foreach ($F in @(Get-AgentSnapshotFiles -SnapshotDir $SnapshotDir)) {
        if ($F.Name -eq $Own) { continue }
        $M = [regex]::Match($F.Name, '^NetworkMap_(\d{4}-\d{2}-\d{2}_\d{6})')
        if ($M.Success -and [string]::CompareOrdinal($M.Groups[1].Value, $OwnStamp) -ge 0) { continue }
        return $F
    }
    return $null
}

# Builds and writes ChangeReport_<stamp>.md / .json for one Invoke-FleetCrawl result. -PreviousFile:
# the snapshot to compare with (found with Get-MapperPreviousSnapshotFile when not given).
# -OnlyNotable writes nothing when nothing changed. Returns @{ Report; ReportFiles } (ReportFiles
# $null when nothing was written), or $null when the crawl found no device.
function Write-MapperCrawlChangeReport {
    param([Parameter(Mandatory = $true)]$Result, [Parameter(Mandatory = $true)][string]$SnapshotDir, $PreviousFile, [switch]$OnlyNotable)
    $Topology = @($Result.Topology | Where-Object { $null -ne $_ })
    if ($Topology.Count -eq 0) { return $null }
    if ($null -eq $PreviousFile) { $PreviousFile = Get-MapperPreviousSnapshotFile -SnapshotDir $SnapshotDir -OutputFile ([string]$Result.OutputFile) }
    $Prev = $null; $PrevErr = $null
    if ($PreviousFile) {
        try { $Prev = Read-AgentSnapshotFile -Path $PreviousFile.FullName }
        catch { $PrevErr = "$(Split-Path -Leaf $PreviousFile.FullName): $($_.Exception.Message)" }
    }
    $Current = @{ Topology = $Topology; ScanTimestamp = [string]$Result.ScanTimestampIso; Path = [string]$Result.OutputFile }
    $Report = New-MapperChangeReport -Previous $Prev -Current $Current -PreviousError $PrevErr -CrawlInfo @{ Aborted = [bool]$Result.Aborted; AbortReason = [string]$Result.AbortReason } `
        -EnvironmentThresholds (Get-MapperEnvironmentThresholds -SnapshotDir $SnapshotDir)
    $Files = $null
    if (-not $OnlyNotable -or $Report.notable -or $Report.firstRun) {
        $Files = Write-MapperChangeReportFiles -Report $Report -Directory $SnapshotDir -Stamp (Get-MapperSnapshotStamp -Path ([string]$Result.OutputFile))
    }
    return @{ Report = $Report; ReportFiles = $Files }
}

# The web server's crawl pipeline: Invoke-FleetCrawl | Add-MapperCrawlChangeReport. Writes the
# crawl's change report when something changed and passes the result on with .Report set. Never
# throws: a report that cannot be written must not lose the crawl, so the reason goes to -DebugLogPath.
function Add-MapperCrawlChangeReport {
    param([Parameter(ValueFromPipeline = $true)]$InputObject, [Parameter(Mandatory = $true)][string]$SnapshotDir, [string]$DebugLogPath)
    process {
        if ($InputObject -is [System.Collections.IDictionary] -and $InputObject.Contains('OutputFile') -and $InputObject.OutputFile) {
            try {
                $Out = Write-MapperCrawlChangeReport -Result $InputObject -SnapshotDir $SnapshotDir -OnlyNotable
                if ($Out) { $InputObject['Report'] = $Out.Report }
            } catch {
                # Through the shared writer (SshHelpers.ps1, loaded with the crawl): its mutex keeps this line
                # from interleaving with the web server's and the workers' lines in the same log.
                if ($DebugLogPath) {
                    try { Add-JunosLogText -Path $DebugLogPath -Lines @("[$(Get-JunosLogTimestamp)] CHANGE REPORT FAILED $($_.Exception.Message)") } catch {}
                }
            }
        }
        $InputObject
    }
}

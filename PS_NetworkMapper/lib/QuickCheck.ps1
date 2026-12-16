# The quick check: a light status refresh between full crawls, so the viewer stays current without
# SNMP or syslog. Dot-sourced by FleetCrawl.ps1, so every path that can crawl can also quick-check:
# Start-NetworkMapper.ps1 -Unattended -QuickCheck (lib\Unattended.ps1) and the web server's schedule
# (lib\WebSchedule.ps1, through Start-MapperQuickCheck in lib\WebServer.ps1).
#
# What it does, and does not do:
#   - Reads the newest FINISHED snapshot (its CrawlInfo has TotalSeconds; a crawl still being written,
#     or one that died, has none) and checks only the devices that snapshot scanned Ok, inside the
#     Allowed Scopes. No discovery, no BFS, no retry - the next check is minutes away.
#   - One SSH session per switch, MaxConcurrent at a time, with the quick batch (Get-JunosBatchPlan
#     -Quick): interfaces terse, chassis alarms, chassis environment, virtual-chassis, spanning-tree interface, the brief
#     LLDP table. The worker is the crawl's own (Get-JunosNodeData.ps1 -Quick) and the parse is the
#     crawl's own (ConvertFrom-JunosCapture -Quick).
#   - MERGES rather than replaces: the new snapshot is the base with, per device that answered, the
#     quick fields laid over it (Merge-MapperQuickNode): interface admin/link state, STP port state and
#     role, BPDU errors STP reports, chassis alarms, the chassis environment (temperatures, fans, power
#     supplies), virtual-chassis member presence and status, and
#     which LLDP neighbours are still there. Everything else - configuration, commit record, version,
#     clients, MAC/ARP tables, counters, CaptureTimestamp, ScanStatus - is carried over unchanged.
#     A device that does not answer keeps all of its previous data; QuickCheckStatus says why.
#   - Writes NetworkMap_<time>_quick.json with CrawlInfo.Mode = 'quick', BaseSnapshot, DetailsFrom (when
#     the carried-over detail was last crawled) and the base's LastFullAt, so a quick snapshot never
#     counts as a full crawl, and the next warm crawl reads it like any snapshot (the commit records and
#     configurations it reuses are the base's, carried over as a pair).
#   - Compares with the base (New-MapperChangeReport -Mode quick) and writes ChangeReport_<time>_quick
#     only when something changed.
#   - Retention (Remove-MapperOldQuickSnapshots): quick snapshots older than the newest crawl are
#     deleted, and of the newer ones only the newest $script:MapperQuickKeep stay, so a check every
#     5 minutes leaves the viewer's snapshot list (20 newest files) to the crawls. Quick change reports:
#     the newest $script:MapperQuickReportKeep.
#
# Every quick check is one SSH login per switch: a check every 5 minutes on 300 switches is 86,400
# logins a day in the AAA (RADIUS/TACACS+) logs. The README says so.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&. ASCII only.

. (Join-Path $PSScriptRoot 'FileHelpers.ps1')
. (Join-Path $PSScriptRoot 'ChangeReport.ps1')

$script:MapperQuickKeep = 3
$script:MapperQuickReportKeep = 100
# INVARIANT (Run-Tests.ps1): longer than the worker's quick-batch cap (40 s in Get-JunosNodeData.ps1).
$script:QuickCheckAbandonSeconds = 60
$script:MapperQuickSnapshotPattern = '^NetworkMap_(?<stamp>\d{4}-\d{2}-\d{2}_\d{6})(?<quick>_quick)?\.json$'

# ------------------------------------------------------------------------------------------------
# Snapshot files
# ------------------------------------------------------------------------------------------------

# The finished-or-not snapshot files of -SnapshotDir, newest first: @{ File; Stamp; Quick }. In-progress
# .tmp files and anything else are left out.
function Get-MapperSnapshotList {
    param([string]$SnapshotDir)
    if ([string]::IsNullOrWhiteSpace($SnapshotDir) -or -not (Test-Path -LiteralPath $SnapshotDir -PathType Container)) { return @() }
    $Rows = foreach ($F in @(Get-ChildItem -LiteralPath $SnapshotDir -File -ErrorAction SilentlyContinue)) {
        $M = [regex]::Match($F.Name, $script:MapperQuickSnapshotPattern)
        if (-not $M.Success) { continue }
        [PSCustomObject]@{ File = $F; Stamp = $M.Groups['stamp'].Value; Quick = $M.Groups['quick'].Success }
    }
    return @($Rows | Sort-Object -Property @{ Expression = 'Stamp'; Descending = $true }, @{ Expression = { $_.File.LastWriteTimeUtc }; Descending = $true })
}

# Several fields of one parsed-JSON record at once, as a hashtable (a missing field reads $null). One
# call per record rather than one per field: the copy and the merge run it for every port in the fleet.
function Get-MapperQcFields {
    param($Object, [string[]]$Names)
    $Out = @{}
    if ($Object -is [System.Collections.Generic.IDictionary[string, object]]) {
        foreach ($Name in $Names) { $V = $null; [void]$Object.TryGetValue($Name, [ref]$V); $Out[$Name] = $V }
    } elseif ($Object -is [System.Collections.IDictionary]) {
        foreach ($Name in $Names) { $Out[$Name] = $Object[$Name] }
    } elseif ($null -ne $Object) {
        foreach ($Name in $Names) { $P = $Object.PSObject.Properties[$Name]; if ($P) { $Out[$Name] = $P.Value } else { $Out[$Name] = $null } }
    } else {
        foreach ($Name in $Names) { $Out[$Name] = $null }
    }
    return $Out
}

# Sets fields on a parsed-JSON node of any shape (Hashtable, Dictionary[string,object] from 5.1's
# JavaScriptSerializer, PSCustomObject): one field, or every entry of -Values.
function Set-MapperQcField {
    param($Object, [string]$Name, $Value, [hashtable]$Values)
    if ($null -eq $Object) { return }
    if (-not $Values) { $Values = @{ $Name = $Value } }
    $IsDict = $Object -is [System.Collections.IDictionary]
    foreach ($K in $Values.Keys) {
        if ($IsDict) { $Object[$K] = $Values[$K]; continue }
        $Prop = $Object.PSObject.Properties[$K]
        if ($Prop) { $Prop.Value = $Values[$K] } else { $Object | Add-Member -NotePropertyName $K -NotePropertyValue $Values[$K] -Force }
    }
}

# The items of a list field (array, JSON array, or one object on its own), nulls left out. Emits them
# one by one: wrap the call in @() for an array.
function ConvertTo-MapperQcList {
    param($Value)
    if ($null -eq $Value) { return }
    if ($Value -is [string] -or $Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) { return $Value }
    if ($Value -is [System.Collections.IEnumerable]) { foreach ($Item in $Value) { if ($null -ne $Item) { $Item } }; return }
    return $Value
}

# The newest finished snapshot to build a quick check on: @{ Path; Name; Topology; ScanTimestamp;
# CrawlInfo; Passed = names skipped as unfinished } or @{ Error }. A snapshot is finished once its
# CrawlInfo has TotalSeconds, which a crawl writes only in its final write. -MaxTries bounds how many
# 30 MB files are opened looking for one.
function Read-MapperQuickBaseSnapshot {
    param([Parameter(Mandatory = $true)][string]$SnapshotDir, [int]$MaxTries = 4)
    $Passed = [System.Collections.Generic.List[string]]::new()
    $Tried = 0
    foreach ($Row in @(Get-MapperSnapshotList -SnapshotDir $SnapshotDir)) {
        if ($Tried -ge $MaxTries) { break }
        $Tried++
        $Parsed = $null
        try {
            $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $Row.File.FullName), [System.Text.Encoding]::UTF8)
            $Parsed = ConvertFrom-JunosPoeHintJson -Text $Text
            $Text = $null
        } catch {
            $Passed.Add("$($Row.File.Name) (unreadable: $($_.Exception.Message))")
            continue
        }
        $Info = Get-JunosPoeHintField $Parsed 'CrawlInfo'
        $Topology = @(ConvertTo-MapperQcList (Get-JunosPoeHintField $Parsed 'Topology'))
        if ($null -eq $Info -or $null -eq (Get-JunosPoeHintField $Info 'TotalSeconds') -or $Topology.Count -eq 0) {
            $Passed.Add("$($Row.File.Name) (not finished: a crawl still running, or one that stopped before its last write)")
            continue
        }
        return @{ Path = $Row.File.FullName; Name = $Row.File.Name; Topology = $Topology; ScanTimestamp = (Get-JunosPoeHintField $Parsed 'ScanTimestamp')
                  CrawlInfo = $Info; Passed = $Passed.ToArray(); Error = $null }
    }
    $Why = 'there is no snapshot yet - run a crawl first (Scan Network, or Start-NetworkMapper.ps1 -SwitchIP <switch>)'
    if ($Passed.Count -gt 0) { $Why = "no finished snapshot among the newest ($($Passed -join '; ')) - run a crawl first" }
    return @{ Error = $Why; Passed = $Passed.ToArray() }
}

# Deletes quick snapshots older than the newest crawl snapshot, keeps the newest -Keep of the rest,
# and keeps the newest -KeepReports quick change reports. Crawl snapshots are never touched. Returns
# the names removed.
function Remove-MapperOldQuickSnapshots {
    param([Parameter(Mandatory = $true)][string]$SnapshotDir, [int]$Keep = $script:MapperQuickKeep, [int]$KeepReports = $script:MapperQuickReportKeep)
    $Removed = [System.Collections.Generic.List[string]]::new()
    $List = @(Get-MapperSnapshotList -SnapshotDir $SnapshotDir)
    $NewestCrawl = $null
    foreach ($R in $List) { if (-not $R.Quick) { $NewestCrawl = $R.Stamp; break } }
    $Kept = 0
    foreach ($R in @($List | Where-Object { $_.Quick })) {
        $Drop = $false
        if ($null -ne $NewestCrawl -and [string]::CompareOrdinal($R.Stamp, $NewestCrawl) -lt 0) { $Drop = $true }
        elseif ($Kept -ge $Keep) { $Drop = $true }
        else { $Kept++ }
        if ($Drop) {
            try { Remove-Item -LiteralPath $R.File.FullName -Force -ErrorAction Stop; $Removed.Add($R.File.Name) } catch {}
        }
    }
    if (Test-Path -LiteralPath $SnapshotDir -PathType Container) {
        $Reports = @(Get-ChildItem -LiteralPath $SnapshotDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^ChangeReport_\d{4}-\d{2}-\d{2}_\d{6}_quick\.(md|json)$' })
        $Stamps = @($Reports | ForEach-Object { $_.Name.Substring(13, 17) } | Sort-Object -Unique -Descending)
        $Old = @($Stamps | Select-Object -Skip $KeepReports)
        foreach ($F in $Reports) {
            if ($Old -contains $F.Name.Substring(13, 17)) {
                try { Remove-Item -LiteralPath $F.FullName -Force -ErrorAction Stop; $Removed.Add($F.Name) } catch {}
            }
        }
    }
    return , $Removed.ToArray()
}

# ------------------------------------------------------------------------------------------------
# The merge
# ------------------------------------------------------------------------------------------------

function Test-MapperQcSectionOk {
    param($QuickNode, [string]$Key)
    if (@($QuickNode.SectionsAttempted) -notcontains $Key) { return $false }
    $Err = $QuickNode.SectionErrors
    if ($null -eq $Err) { return $true }
    if ($Err -is [hashtable]) { return (-not $Err.ContainsKey($Key)) }
    if ($Err -is [System.Collections.IDictionary]) { return (@($Err.Keys) -notcontains $Key) }
    if ($Err.PSObject.Properties[$Key]) { return $false }
    return $true
}

function ConvertTo-MapperQcMac {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $Hex = ($Value -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
    if ($Hex.Length -ne 12) { return $null }
    return $Hex
}

# Whether a neighbour the base snapshot holds is still in the brief LLDP table: same local port
# (".unit" ignored) and the same chassis MAC, or the same system name (a name the table cut short
# counts). A record with neither to compare matches on the port alone.
function Test-MapperQuickNeighborPresent {
    param($Neighbor, $BriefRows)
    $Port = ([string](Get-JunosPoeHintField $Neighbor 'LocalPort')) -replace '\.\d+$', ''
    if (-not $Port -or $Port -eq 'Unknown') { return $true }
    $Mac = ConvertTo-MapperQcMac ([string](Get-JunosPoeHintField $Neighbor 'MacAddress'))
    $Name = [string](Get-JunosPoeHintField $Neighbor 'Hostname')
    if ($Name -eq 'Unknown') { $Name = '' }
    $Short = $Name.Split('.')[0].ToLowerInvariant()
    foreach ($Row in @($BriefRows)) {
        if (([string]$Row.LocalPort -replace '\.\d+$', '') -ne $Port) { continue }
        $RowMac = ConvertTo-MapperQcMac ([string]$Row.ChassisId)
        $RowName = ([string]$Row.SystemName).Split('.')[0].ToLowerInvariant()
        if (-not $Mac -and -not $Short) { return $true }
        if ($Mac -and $RowMac -and $Mac -eq $RowMac) { return $true }
        if ($Short -and $RowName -and ($Short -eq $RowName -or ($RowName.Length -ge 8 -and $Short.StartsWith($RowName)))) { return $true }
        if ($Mac -and -not $RowMac -and -not $Short) { return $true }
    }
    return $false
}

# Lays one device's quick result over its base node, in place, and returns it. Only sections that
# arrived without an error are used; every other field of the base is left exactly as it was.
function Merge-MapperQuickNode {
    param([Parameter(Mandatory = $true)]$Base, [Parameter(Mandatory = $true)]$Quick)

    # Interfaces: admin/link from "show interfaces terse", STP state/role from "show spanning-tree
    # interface". Port set as a crawl would see it: a port the switch no longer lists (a member that
    # left the virtual chassis) is dropped, a new one is added with what the quick check read.
    if (Test-MapperQcSectionOk $Quick 'INTERFACES_TERSE') {
        $StpOk = Test-MapperQcSectionOk $Quick 'STP'
        $QIfs = @{}
        foreach ($I in @($Quick.Interfaces)) { if ($null -ne $I -and $I.Port) { $QIfs[[string]$I.Port] = $I } }
        $Out = [System.Collections.Generic.List[object]]::new()
        $OutPorts = [System.Collections.Generic.List[string]]::new()
        $Seen = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($B in (ConvertTo-MapperQcList (Get-JunosPoeHintField $Base 'Interfaces'))) {
            $P = [string]$B.Port
            if (-not $QIfs.ContainsKey($P)) { continue }
            $Q = $QIfs[$P]
            [void]$Seen.Add($P)
            $Fields = @{ Admin = $Q.Admin; Link = $Q.Link }
            if ($StpOk) {
                $Fields.STP = $Q.STP
                $Fields.StpDetail = $Q.StpDetail
                if ($Q.BpduError -eq 'Detected') { $Fields.BpduError = 'Detected' }
            }
            Set-MapperQcField $B -Values $Fields
            $Out.Add($B); $OutPorts.Add($P)
        }
        foreach ($P in @($QIfs.Keys)) { if (-not $Seen.Contains($P)) { $Out.Add($QIfs[$P]); $OutPorts.Add($P) } }
        # By port, compared as Sort-Object compares strings (current culture, ignoring case), as the crawl orders them.
        $Sorted = $Out.ToArray()
        [System.Array]::Sort($OutPorts.ToArray(), $Sorted, [System.StringComparer]::Create([System.Globalization.CultureInfo]::CurrentCulture, $true))
        Set-MapperQcField $Base 'Interfaces' $Sorted
    }

    if (Test-MapperQcSectionOk $Quick 'ALARMS') { Set-MapperQcField $Base 'Alarms' @($Quick.Alarms | Where-Object { $null -ne $_ }) }

    # Chassis environment: every temperature, fan and power-supply row from "show chassis environment",
    # replacing the crawl's. A refused or missing section leaves the base's rows (and its section
    # record) alone. When the base never had the section (it was refused then, or the crawl predates
    # it), the section is now recorded as captured, so the rules read the quick check's rows.
    if ((Test-MapperQcSectionOk $Quick 'ENVIRONMENT') -and @($Quick.Environment | Where-Object { $null -ne $_ }).Count -gt 0) {
        Set-MapperQcField $Base 'Environment' @($Quick.Environment | Where-Object { $null -ne $_ })
        $Fields = @{}
        foreach ($Name in @('SectionsCaptured', 'SectionsAttempted')) {
            $List = @(ConvertTo-MapperQcList (Get-JunosPoeHintField $Base $Name) | ForEach-Object { [string]$_ })
            if ($List -notcontains 'ENVIRONMENT') { $Fields[$Name] = @(@($List) + 'ENVIRONMENT' | Sort-Object) }
        }
        $Errs = Get-JunosPoeHintField $Base 'SectionErrors'
        if ($null -ne $Errs) {
            if ($Errs -is [System.Collections.IDictionary]) {
                # ContainsKey where there is one: 5.1's Dictionary[string,object] only has Contains as an
                # explicit interface member, which PowerShell cannot call.
                $HasErr = $false
                if ($null -ne $Errs.PSObject.Methods['ContainsKey']) { $HasErr = $Errs.ContainsKey('ENVIRONMENT') } else { $HasErr = $Errs.Contains('ENVIRONMENT') }
                if ($HasErr) { [void]$Errs.Remove('ENVIRONMENT') }
            }
            elseif ($Errs.PSObject.Properties['ENVIRONMENT']) { $Errs.PSObject.Properties.Remove('ENVIRONMENT') }
        }
        if ($Fields.Count -gt 0) { Set-MapperQcField $Base -Values $Fields }
    }

    # Virtual-chassis members: presence, status and role from "show virtual-chassis"; the model, serial
    # and per-member Junos version the crawl read stay with the member they belong to. A standalone
    # switch that lists no members keeps its base record (read from "show chassis hardware").
    $QMembers = @($Quick.StackMembers | Where-Object { $null -ne $_ })
    if ((Test-MapperQcSectionOk $Quick 'VIRTUAL_CHASSIS') -and $QMembers.Count -gt 0) {
        $BaseByFpc = @{}
        foreach ($M in (ConvertTo-MapperQcList (Get-JunosPoeHintField $Base 'StackMembers'))) {
            $F = [string](Get-JunosPoeHintField $M 'FPC')
            if ($F -and -not $BaseByFpc.ContainsKey($F)) { $BaseByFpc[$F] = $M }
        }
        $New = foreach ($Q in $QMembers) {
            $Old = $null
            if ($BaseByFpc.ContainsKey([string]$Q.FPC)) { $Old = $BaseByFpc[[string]$Q.FPC] }
            $SameBox = ($null -ne $Old) -and (-not $Q.Serial -or [string]$Q.Serial -eq [string](Get-JunosPoeHintField $Old 'Serial'))
            $Model = $Q.Model; $Serial = $Q.Serial; $Version = $null
            if ($SameBox) {
                if (-not $Model) { $Model = Get-JunosPoeHintField $Old 'Model' }
                if (-not $Serial) { $Serial = Get-JunosPoeHintField $Old 'Serial' }
                $Version = Get-JunosPoeHintField $Old 'JunosVersion'
            }
            [ordered]@{
                FPC = $Q.FPC; Model = $Model; Serial = $Serial; Role = $Q.Role; Status = $Q.Status
                MasterPriority = $Q.MasterPriority; IsMaster = $Q.IsMaster; NeighborList = @($Q.NeighborList); JunosVersion = $Version
            }
        }
        Set-MapperQcField $Base 'StackMembers' @($New)
    }

    # LLDP: the neighbours still in the brief table stay, with everything the detail form read about
    # them; one that is gone is dropped. A new neighbour waits for the next crawl, which reads it in full.
    if (Test-MapperQcSectionOk $Quick 'LLDP_BRIEF') {
        $Rows = @($Quick.LldpBrief | Where-Object { $null -ne $_ })
        $Keep = @(ConvertTo-MapperQcList (Get-JunosPoeHintField $Base 'Neighbors') | Where-Object { Test-MapperQuickNeighborPresent -Neighbor $_ -BriefRows $Rows })
        Set-MapperQcField $Base 'Neighbors' $Keep
    }
    return $Base
}

# What the change report reads of the base, copied before the merge changes the base in place: the
# report compares this copy with the merged result. Lists the merge replaces (alarms, members,
# neighbours) are shared, not copied; interfaces, whose records the merge edits, are copied field by field.
function New-MapperQuickCompareCopy {
    param($Topology)
    $Out = foreach ($N in @($Topology)) {
        if ($null -eq $N) { continue }
        $Ifs = foreach ($I in (ConvertTo-MapperQcList (Get-JunosPoeHintField $N 'Interfaces'))) {
            Get-MapperQcFields $I @('Port', 'Admin', 'Link', 'STP', 'Bundle', 'BpduError', 'LoopDetectPduError', 'EthernetSwitchingError')
        }
        $Copy = Get-MapperQcFields $N @('DeviceIP', 'Hostname', 'ScanStatus', 'QuickCheckStatus', 'QuickCheckError', 'Neighbors', 'Alarms', 'StackMembers', 'StpBridge', 'Environment')
        $Copy.Interfaces = @($Ifs)
        $Copy
    }
    return , @($Out)
}

# ------------------------------------------------------------------------------------------------
# The run
# ------------------------------------------------------------------------------------------------

# The end-of-check lines, @{ Text; Color } like Get-FleetCrawlSummary's.
function Get-MapperQuickCheckSummary {
    param($Result)
    $L = [System.Collections.Generic.List[object]]::new()
    $Add = { param($T, $C) $L.Add(@{ Text = [string]$T; Color = $(if ($C) { $C } else { 'White' }) }) }
    $I = $Result.CrawlInfo
    & $Add '=================================================' 'Cyan'
    if ($Result.Error) {
        & $Add "Quick check not run: $($Result.Error)" 'Red'
    } else {
        $Color = 'Green'
        if ([int]$I.Failed -gt 0 -or $Result.Aborted) { $Color = 'Yellow' }
        $Head = "Quick check: $($I.Answered) of $($I.Checked) switch(es) answered in $($I.TotalSeconds) s"
        if ([int]$I.Failed -gt 0) { $Head = "$Head; $($I.Failed) did not (they keep their previous data)" }
        & $Add "$Head." $Color
        if ($Result.Aborted) { & $Add "  Stopped early: $($Result.AbortReason)" 'Red' }
        foreach ($F in @($Result.FailedDevices | Select-Object -First 15)) { & $Add ("  {0,-30} {1,-11} {2}" -f $F.Who, $F.Status, $F.Reason) 'Yellow' }
        & $Add "  Status from the quick check; everything else is from $($I.BaseSnapshot) (details captured $($I.DetailsFrom))." 'White'
        if ($Result.Report) { & $Add "  Changes: $($Result.Report.headline)" $(if ($Result.Report.hasProblems) { 'Yellow' } else { 'White' }) }
        & $Add "Snapshot saved:  $($Result.OutputFile)" 'White'
    }
    & $Add '=================================================' 'Cyan'
    return , $L.ToArray()
}

function Invoke-FleetQuickCheck {
    param(
        [Parameter(Mandatory = $true)][string[]]$AllowedScopes,
        [Parameter(Mandatory = $true)][ValidateRange(1, 64)][int]$MaxConcurrent,
        [Parameter(Mandatory = $true)][string]$WorkerPath,
        [Parameter(Mandatory = $true)][string]$Username,
        [Parameter(Mandatory = $true)][string]$Password,
        [Parameter(Mandatory = $true)][string]$SnapshotDir,
        [Parameter(Mandatory = $true)][hashtable]$ProgressTable,
        # Appended to (capped at 5 MB): a check every few minutes must not wipe the crawl's own log.
        [string]$DebugLogPath,
        [switch]$Log,
        [int]$Keep = $script:MapperQuickKeep
    )
    Clear-StaleJunosTempFiles
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    $Ci = [System.Globalization.CultureInfo]::InvariantCulture
    function Write-QcLog {
        param([string]$Message)
        if (-not $DebugLogPath) { return }
        $Message = Protect-JunosLogLine -Text $Message -Secrets @($Password) -Username $Username
        Add-JunosLogText -Path $DebugLogPath -Lines @("[$(Get-JunosLogTimestamp -Format 'HH:mm:ss')] $Message") -MaxBytes 5MB -TruncateNotice "=== QuickCheck log started over at 5 MB ==="
    }
    $Started = Get-Date
    $Stamp = $Started.ToString('yyyy-MM-dd_HHmmss', $Ci)
    $StartedIso = $Started.ToString('o', $Ci)
    $Result = @{ Topology = @(); ScanTimestampIso = $StartedIso; OutputFile = $null; VisitedCount = 0; Aborted = $false; AbortReason = $null
                 CrawlInfo = $null; Report = $null; ReportFiles = $null; Removed = @(); Error = $null; FailedDevices = @(); BaseSnapshot = $null }
    $Finish = {
        $Lines = Get-MapperQuickCheckSummary -Result $Result
        foreach ($S in $Lines) { if ($S.Text) { Write-QcLog "QUICK SUMMARY: $($S.Text)" } }
        $ProgressTable.ActiveJobs = 0; $ProgressTable.QueueDepth = 0
        $ProgressTable.Summary = @($Lines)
        $ProgressTable.Done = $true
    }
    Write-QcLog "=== Quick check $(Get-JunosLogTimestamp) ==="

    $Base = Read-MapperQuickBaseSnapshot -SnapshotDir $SnapshotDir
    foreach ($P in @($Base.Passed)) { Write-QcLog "QUICK BASE SKIPPED: $P" }
    if ($Base.Error) {
        $Result.Error = $Base.Error
        Write-QcLog "QUICK CHECK NOT RUN: $($Base.Error)"
        & $Finish
        return $Result
    }
    if (-not (Test-JunosWorkerTakesParameter -WorkerPath $WorkerPath -Name 'Quick')) {
        $Result.Error = "the worker $WorkerPath has no -Quick parameter (copy the complete lib folder)"
        & $Finish
        return $Result
    }
    $Result.BaseSnapshot = $Base.Name
    $Before = New-MapperQuickCompareCopy -Topology $Base.Topology
    Write-QcLog "QUICK BASE: $($Base.Name), $($Base.Topology.Count) device(s)"

    # Who is checked: scanned Ok by the base, inside the scopes. Everyone else is carried as is.
    $Targets = [System.Collections.Generic.List[string]]::new()
    $ByIp = @{}
    foreach ($N in $Base.Topology) {
        $Ip = [string](Get-JunosPoeHintField $N 'DeviceIP')
        if (-not $Ip -or $ByIp.ContainsKey($Ip)) { continue }
        $ByIp[$Ip] = $N
        foreach ($F in @('QuickCheckedAt', 'QuickCheckStatus', 'QuickCheckError', 'QuickCheckSeconds')) { Set-MapperQcField $N $F $null }
        if ([string](Get-JunosPoeHintField $N 'ScanStatus') -ne 'Ok') {
            Set-MapperQcField $N 'QuickCheckStatus' 'NotChecked'
            Set-MapperQcField $N 'QuickCheckError' 'Not checked: the last crawl did not scan this device Ok.'
            continue
        }
        if (-not (Test-IpInAllowedScopes -IP $Ip -AllowedScopes $AllowedScopes)) {
            Set-MapperQcField $N 'QuickCheckStatus' 'NotChecked'
            Set-MapperQcField $N 'QuickCheckError' 'Not checked: outside the Allowed Scopes in Settings.'
            Write-QcLog "QUICK SKIPPED (out of AllowedScopes): $Ip"
            continue
        }
        $Targets.Add($Ip)
    }
    $ProgressTable.QueueDepth = $Targets.Count; $ProgressTable.Visited = 0; $ProgressTable.ActiveJobs = 0

    $Queue = [System.Collections.Generic.Queue[string]]::new()
    foreach ($T in $Targets) { $Queue.Enqueue($T) }
    $Jobs = [System.Collections.Generic.List[object]]::new()
    $Done = @{}
    $DeviceSeconds = @{}
    $AuthFailures = 0
    $Pool = [runspacefactory]::CreateRunspacePool(1, $MaxConcurrent)
    $Pool.Open()
    $PendingStop = [System.Collections.Generic.List[object]]::new()
    $Record = {
        param([string]$Ip, [string]$Status, [string]$ErrorText, $Node, [double]$Seconds)
        $Done[$Ip] = @{ Status = $Status; Error = $ErrorText; Node = $Node; Seconds = $Seconds; At = (Get-Date).ToString('o', $Ci) }
    }
    try {
        while ($Queue.Count -gt 0 -or $Jobs.Count -gt 0) {
            while ($Jobs.Count -lt $MaxConcurrent -and $Queue.Count -gt 0 -and -not $Result.Aborted) {
                $Ip = $Queue.Dequeue()
                $PS = $null
                try {
                    $PS = [powershell]::Create().AddCommand($WorkerPath).AddParameter('TargetIP', $Ip).AddParameter('Username', $Username).AddParameter('Password', $Password).AddParameter('Quick', $true)
                    if ($Log) { $PS.AddParameter('Log') | Out-Null }
                    if ($DebugLogPath) { $PS.AddParameter('DebugLogPath', $DebugLogPath) | Out-Null }
                    $PS.RunspacePool = $Pool
                    $StartTime = Get-Date
                    $Handle = $PS.BeginInvoke()
                    $Jobs.Add([PSCustomObject]@{ PS = $PS; Handle = $Handle; IP = $Ip; StartTime = $StartTime })
                } catch {
                    & $Record $Ip 'Error' "The quick check could not start for this switch (internal error: $_)." $null 0
                    Write-QcLog "QUICK ERROR: could not start the job for $($Ip): $_"
                    if ($PS) { try { $PS.Dispose() } catch {} }
                }
            }
            $ProgressTable.ActiveJobs = $Jobs.Count; $ProgressTable.QueueDepth = $Queue.Count; $ProgressTable.Visited = $Done.Count

            $Finished = @()
            foreach ($Job in $Jobs) {
                $Secs = ((Get-Date) - $Job.StartTime).TotalSeconds
                if (-not $Job.Handle.IsCompleted) {
                    if ($Secs -gt $script:QuickCheckAbandonSeconds) {
                        & $Record $Job.IP 'Timeout' "No answer to the quick check within $($script:QuickCheckAbandonSeconds) s." $null $Secs
                        Write-QcLog "QUICK TIMEOUT: abandoned $($Job.IP) after $($script:QuickCheckAbandonSeconds) s"
                        $Job | Add-Member -NotePropertyName Abandoned -NotePropertyValue $true -Force
                        $Finished += $Job
                    }
                    continue
                }
                try {
                    $Out = $Job.PS.EndInvoke($Job.Handle)
                    foreach ($E in @($Job.PS.Streams.Error)) { Write-QcLog "QUICK WORKER ERROR STREAM ($($Job.IP)): $E" }
                    $R = $null
                    if ($Out -and $Out.Count -gt 0) { $R = $Out[0] }
                    if ($null -eq $R -or $null -eq $R.Node) {
                        & $Record $Job.IP 'Error' 'The quick check stopped without a result (an internal error, not a switch fault).' $null $Secs
                    } else {
                        if (-not $DebugLogPath -and $R.Logs) { foreach ($LogLine in $R.Logs) { Write-QcLog $LogLine } }
                        $St = [string]$R.Node.ScanStatus
                        & $Record $Job.IP $St ([string]$R.Node.ScanError) $R.Node $Secs
                        if ($St -eq 'AuthFailed') { $AuthFailures++ }
                    }
                } catch {
                    & $Record $Job.IP 'Error' "The quick check result could not be read (internal error: $_)." $null $Secs
                    Write-QcLog "QUICK ERROR: result of $($Job.IP): $_"
                }
                $Finished += $Job
            }
            foreach ($Job in $Finished) {
                $DeviceSeconds[$Job.IP] = ((Get-Date) - $Job.StartTime).TotalSeconds
                try { $PendingStop.Add(@{ PS = $Job.PS; Async = $Job.PS.BeginStop($null, $null) }) } catch { try { $Job.PS.Dispose() } catch {} }
                if ($Job.PSObject.Properties['Abandoned']) {
                    Stop-JunosOrphanProcessesLocal -TargetIP $Job.IP -SinceTime $Job.StartTime.AddSeconds(-2) -DebugLogPath $DebugLogPath
                }
                $null = $Jobs.Remove($Job)
            }
            # The crawl's circuit breaker: three rejected logins and the check stops, before the account
            # is locked out fleet-wide.
            if ($AuthFailures -ge 3 -and -not $Result.Aborted) {
                $Result.Aborted = $true
                $Result.AbortReason = "Stopped after $AuthFailures switches rejected the login (username/password) - carrying on could lock the account out. Fix the Juniper login in Settings."
                Write-QcLog "QUICK ABORT: $($Result.AbortReason)"
                foreach ($Job in @($Jobs)) {
                    try { $PendingStop.Add(@{ PS = $Job.PS; Async = $Job.PS.BeginStop($null, $null) }) } catch {}
                    Stop-JunosOrphanProcessesLocal -TargetIP $Job.IP -SinceTime $Job.StartTime.AddSeconds(-2) -DebugLogPath $DebugLogPath
                    & $Record $Job.IP 'Aborted' 'Not checked: the quick check stopped after repeated login failures.' $null 0
                }
                $Jobs.Clear()
                while ($Queue.Count -gt 0) { & $Record $Queue.Dequeue() 'Aborted' 'Not checked: the quick check stopped after repeated login failures.' $null 0 }
            }
            if ($Jobs.Count -gt 0) { Start-Sleep -Milliseconds 100 }
        }
    } finally {
        foreach ($Job in @($Jobs)) { try { $PendingStop.Add(@{ PS = $Job.PS; Async = $Job.PS.BeginStop($null, $null) }) } catch {} }
        $Drain = [System.Diagnostics.Stopwatch]::StartNew()
        foreach ($S in $PendingStop) {
            while (-not $S.Async.IsCompleted -and $Drain.Elapsed.TotalSeconds -lt 3) { [System.Threading.Thread]::Sleep(50) }
            if ($S.Async.IsCompleted) { try { $S.PS.EndStop($S.Async) } catch {}; try { $S.PS.Dispose() } catch {} }
        }
        try {
            $Close = $Pool.BeginClose($null, $null)
            $CloseClock = [System.Diagnostics.Stopwatch]::StartNew()
            while (-not $Close.IsCompleted -and $CloseClock.Elapsed.TotalSeconds -lt 3) { [System.Threading.Thread]::Sleep(50) }
            if ($Close.IsCompleted) { $Pool.EndClose($Close); $Pool.Dispose() }
        } catch {}
    }

    # ---- merge
    $Answered = 0; $Failed = 0
    $FailedList = [System.Collections.Generic.List[object]]::new()
    foreach ($Ip in $Targets) {
        $N = $ByIp[$Ip]
        $D = $Done[$Ip]
        if ($null -eq $D) { $D = @{ Status = 'Error'; Error = 'No result was recorded.'; Node = $null; Seconds = 0; At = $StartedIso } }
        Set-MapperQcField $N 'QuickCheckedAt' $D.At
        Set-MapperQcField $N 'QuickCheckSeconds' ([Math]::Round([double]$D.Seconds, 1))
        Set-MapperQcField $N 'QuickCheckStatus' $D.Status
        if ($D.Status -eq 'Ok' -and $null -ne $D.Node) {
            try {
                $null = Merge-MapperQuickNode -Base $N -Quick $D.Node
                $Answered++
                continue
            } catch {
                Set-MapperQcField $N 'QuickCheckStatus' 'Error'
                $D.Error = "The quick check's answer could not be merged (internal error: $_); the previous data is kept."
                Write-QcLog "QUICK MERGE ERROR ($Ip): $_"
            }
        }
        $Failed++
        $Reason = [string]$D.Error
        if (-not $Reason) { $Reason = (Get-JunosScanStatusHelp -Status ([string](Get-JunosPoeHintField $N 'QuickCheckStatus'))).Summary }
        Set-MapperQcField $N 'QuickCheckError' $Reason
        $Who = $Ip
        $H = [string](Get-JunosPoeHintField $N 'Hostname')
        if ($H -and $H -ne 'Unknown') { $Who = "$Ip $H" }
        $Short = (($Reason -replace '\s*\[exit=[^\]]*\]\s*', ' ') -replace '\s+', ' ').Trim()
        if ($Short.Length -gt 100) { $Short = $Short.Substring(0, 97) + '...' }
        $FailedList.Add(@{ Who = $Who; Status = [string](Get-JunosPoeHintField $N 'QuickCheckStatus'); Reason = $Short })
        Write-QcLog "QUICK FAILED: $Who $(Get-JunosPoeHintField $N 'QuickCheckStatus') - $Reason"
    }
    $Result.FailedDevices = $FailedList.ToArray()

    $BaseInfo = $Base.CrawlInfo
    $BaseMode = [string](Get-JunosPoeHintField $BaseInfo 'Mode')
    $DetailsFrom = $Base.ScanTimestamp
    $DetailsMode = $BaseMode
    if ($BaseMode -eq 'quick') {
        $DetailsFrom = Get-JunosPoeHintField $BaseInfo 'DetailsFrom'
        $DetailsMode = Get-JunosPoeHintField $BaseInfo 'DetailsMode'
    }
    if ($DetailsFrom -is [datetime]) { $DetailsFrom = $DetailsFrom.ToString('o', $Ci) }
    $LastFull = Get-JunosPoeHintField $BaseInfo 'LastFullAt'
    if ($LastFull -is [datetime]) { $LastFull = $LastFull.ToString('o', $Ci) }
    $Topology = @($Base.Topology)
    # Names from the base, section timings from this check (never the crawl's).
    $Timed = foreach ($Ip in $Targets) {
        $Sec = $null
        if ($Done.ContainsKey($Ip) -and $null -ne $Done[$Ip].Node) { $Sec = $Done[$Ip].Node.SectionSeconds }
        @{ DeviceIP = $Ip; Hostname = [string](Get-JunosPoeHintField $ByIp[$Ip] 'Hostname'); SectionSeconds = $Sec }
    }
    $Slowest = Get-FleetSlowestDevices -Topology @($Timed) -DeviceSeconds $DeviceSeconds -Count 5
    $Result.CrawlInfo = [ordered]@{
        Mode = 'quick'; Reason = "status refresh of the devices in $($Base.Name)"; StartedAt = $StartedIso
        BaseSnapshot = $Base.Name; DetailsFrom = $DetailsFrom; DetailsMode = $DetailsMode
        # Carried, never moved: a quick check is not a full crawl.
        LastFullAt = $LastFull; TotalSeconds = $null
        Checked = $Targets.Count; Answered = $Answered; Failed = $Failed; NotChecked = ($Topology.Count - $Targets.Count)
        SeededFromPrevious = 0; ConfigsReused = 0; SlowestDevices = $Slowest
    }
    $Result.Topology = $Topology
    $Result.VisitedCount = $Targets.Count

    # ---- write (owner-only before the content lands, then an atomic rename, like a crawl)
    $OutputFile = Join-Path $SnapshotDir "NetworkMap_$($Stamp)_quick.json"
    try {
        $Result.CrawlInfo.TotalSeconds = [Math]::Round($Clock.Elapsed.TotalSeconds, 1)
        $Json = @{ Topology = $Topology; ScanTimestamp = $StartedIso; CrawlInfo = $Result.CrawlInfo } | ConvertTo-Json -Depth 100 -Compress
        Set-FileContentAtomic -DestinationPath $OutputFile -Content $Json -Encoding utf8
        $Json = $null
        $Result.OutputFile = $OutputFile
    } catch {
        $Result.Error = "the quick check snapshot could not be saved ($_)"
        Write-QcLog "QUICK WRITE FAILED: $_"
    }

    # ---- change report against the base (written only when something changed)
    if ($Result.OutputFile) {
        try {
            $Report = New-MapperChangeReport -Mode quick -Previous @{ Topology = $Before; ScanTimestamp = $Base.ScanTimestamp; Path = $Base.Path } `
                -Current @{ Topology = $Topology; ScanTimestamp = $StartedIso; Path = $OutputFile } -CrawlInfo @{ Aborted = $Result.Aborted; AbortReason = $Result.AbortReason } `
                -EnvironmentThresholds (Get-MapperEnvironmentThresholds -SnapshotDir $SnapshotDir)
            $Result.Report = $Report
            if ($Report.notable) { $Result.ReportFiles = Write-MapperChangeReportFiles -Report $Report -Directory $SnapshotDir -Stamp "$($Stamp)_quick" }
            Write-QcLog "QUICK CHANGES: $($Report.headline)"
        } catch {
            Write-QcLog "QUICK CHANGE REPORT FAILED (snapshot unaffected): $_"
        }
        try {
            $Result.Removed = Remove-MapperOldQuickSnapshots -SnapshotDir $SnapshotDir -Keep $Keep
            if ($Result.Removed.Count -gt 0) { Write-QcLog "QUICK RETENTION: removed $($Result.Removed -join ', ')" }
        } catch { Write-QcLog "QUICK RETENTION FAILED: $_" }
    }
    Write-QcLog "QUICK DONE: $Answered of $($Targets.Count) answered, $Failed failed, $($Result.CrawlInfo.TotalSeconds) s"
    & $Finish
    return $Result
}

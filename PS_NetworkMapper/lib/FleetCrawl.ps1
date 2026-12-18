# The fleet crawl loop, shared by Start-NetworkMapper.ps1's CLI path and WebServer.ps1's
# /api/scan-network endpoint. Dot-source it, then call Invoke-FleetCrawl.

. (Join-Path $PSScriptRoot "SshHelpers.ps1")
. (Join-Path $PSScriptRoot "FileHelpers.ps1")
# Per-device PoE hints from the previous snapshot (and JunosParsers.ps1's model classifier).
. (Join-Path $PSScriptRoot "PoeHints.ps1")
# The console UI (progress bar, event lines, summary box); plain Write-Host unless the CLI turned it on.
. (Join-Path $PSScriptRoot "ConsoleUi.ps1")
# Optional: the AI agent context writer. Guarded so a missing/broken file can never stop a crawl -
# Invoke-FleetCrawl checks for Write-AgentContextFile before using it.
try { . (Join-Path $PSScriptRoot "AgentExport.ps1") } catch { Write-Warning "lib\AgentExport.ps1 could not be loaded, so AgentContext.md will not be written after scans (the scan itself is unaffected): $_" }

# Test-IpInAllowedScopes (the crawl-scope fence) lives in SshHelpers.ps1, loaded above, so the web
# server's request threads have it without loading the crawl.

# A worker's ssh.exe is an OS-level grandchild that $PS.Stop()/.Dispose() know nothing about, so
# abandoning a hung job leaks a live session. Candidates match on command line plus creation time.
# -DebugLogPath must be explicit: PowerShell resolves unscoped names via the CALL STACK.
function Stop-JunosOrphanProcessesLocal {
    param([Parameter(Mandatory=$true)][string]$TargetIP, [Parameter(Mandatory=$true)][datetime]$SinceTime, [string]$DebugLogPath)
    function Write-OrphanCleanupLogLocal {
        param([string]$Message)
        # The shared, mutex-guarded append (SshHelpers.ps1): workers write this log at the same time.
        if ($DebugLogPath) { Add-JunosLogText -Path $DebugLogPath -Lines @("[$(Get-JunosLogTimestamp -Format 'HH:mm:ss')] $Message") }
    }
    try {
        # Anchored on the "$Username@$TargetIP" token: "*10.1.1.5*" would also match 10.1.1.50-59.
        $Candidates = Get-CimInstance Win32_Process -Filter "Name='ssh.exe'" -ErrorAction Stop |
            Where-Object { $_.CommandLine -and $_.CommandLine -match "@$([regex]::Escape($TargetIP))(\s|$)" -and $_.CreationDate -ge $SinceTime }
        foreach ($Proc in $Candidates) {
            try {
                Stop-Process -Id $Proc.ProcessId -Force -ErrorAction Stop
                Write-OrphanCleanupLogLocal "ORCHESTRATOR CLEANUP: killed orphaned $($Proc.Name) (PID $($Proc.ProcessId)) for $TargetIP"
            } catch {
                Write-OrphanCleanupLogLocal "ORCHESTRATOR CLEANUP: failed to kill orphan PID $($Proc.ProcessId) ($($Proc.Name)) for $($TargetIP): $_"
            }
        }
    } catch {
        Write-OrphanCleanupLogLocal "ORCHESTRATOR CLEANUP: Stop-JunosOrphanProcessesLocal failed for $($TargetIP): $_"
    }
}

# The fleet-wide MAC -> IP map the client backfill reads. Independent of the order the devices
# finished in: a MAC with two addresses takes the lowest and is reported, rather than whichever
# device's ARP table was read last. A permanent entry on a bme interface is the switch's own internal
# virtual-chassis control-plane address, not an endpoint's, so those are left out.
function Get-FleetArpMap {
    param($Topology)

    $Candidates = @{}
    foreach ($Device in $Topology) {
        foreach ($Arp in $Device.ArpEntries) {
            if (-not $Arp.MAC -or -not $Arp.IP) { continue }
            if ($Arp.Interface -match '^bme' -and $Arp.Flags -eq 'permanent') { continue }
            if (-not $Candidates.ContainsKey($Arp.MAC)) {
                $Candidates[$Arp.MAC] = New-Object System.Collections.Generic.HashSet[string]
            }
            [void]$Candidates[$Arp.MAC].Add($Arp.IP)
        }
    }

    $MacToIp = @{}
    $Ambiguous = [System.Collections.Generic.List[string]]::new()
    foreach ($Mac in $Candidates.Keys) {
        $Set = $Candidates[$Mac]
        if ($Set.Count -eq 1) { foreach ($Address in $Set) { $MacToIp[$Mac] = $Address }; continue }
        # Sorted as addresses, not as text: "10.9.0.1" sorts after "10.10.0.1" as a string.
        $Addresses = @($Set | Sort-Object { [version]$_ })
        $Ambiguous.Add("$Mac -> $($Addresses -join ', ')")
        $MacToIp[$Mac] = $Addresses[0]
    }
    return @{ MacToIp = $MacToIp; Ambiguous = [string[]]@($Ambiguous | Sort-Object) }
}

# Fills each client whose own switch had no ARP entry for it from the fleet-wide map. The crawl runs
# this before every periodic write, and a device that finishes later can change the address a MAC
# resolves to, so a client filled by an earlier pass (-Backfilled, "<DeviceIP>|<MAC>") is filled
# again rather than keeping whatever the first pass saw.
function Update-FleetClientIp {
    param($Topology, [hashtable]$MacToIp, [System.Collections.Generic.HashSet[string]]$Backfilled)
    foreach ($Device in $Topology) {
        foreach ($Client in $Device.Clients) {
            $Mac = [string]$Client.MAC
            if (-not $Mac -or -not $MacToIp.ContainsKey($Mac)) { continue }
            $Key = "$($Device.DeviceIP)|$Mac"
            if ($Client.IP -eq 'Unknown' -or $Backfilled.Contains($Key)) {
                $Client.IP = $MacToIp[$Mac]
                [void]$Backfilled.Add($Key)
            }
        }
    }
}

# The crawl mode, from the switches and the previous snapshot (Get-JunosPoeHintTable):
#   cold - no previous snapshot, or -ColdStart: LLDP discovery from the seed only, everything fetched
#   full - seeded from the previous snapshot, everything fetched: -FullCrawl, or the last full crawl is
#          more than -FullEveryHours old (or the previous snapshot records none)
#   warm - seeded from the previous snapshot; a device whose newest commit is unchanged reuses its
#          configuration
# Time-based rather than every Nth crawl, so a schedule of any frequency gets one full crawl a day.
function Get-FleetCrawlMode {
    param([switch]$ColdStart, [switch]$FullCrawl, $PreviousTable, [datetime]$Now = (Get-Date), [int]$FullEveryHours = 24)
    $LastFull = $null
    if ($PreviousTable -and $PreviousTable.CrawlInfo) {
        $Raw = Get-JunosPoeHintField $PreviousTable.CrawlInfo 'LastFullAt'
        if ($Raw -is [datetime]) { $LastFull = $Raw }
        elseif ($Raw) {
            $Parsed = [datetime]::MinValue
            if ([datetime]::TryParse([string]$Raw, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$Parsed)) { $LastFull = $Parsed }
        }
    }
    $LastFullIso = if ($LastFull) { $LastFull.ToString('o') } else { $null }
    $Out = @{ Mode = 'warm'; Reason = $null; PreviousLastFullAt = $LastFullIso }
    if ($ColdStart) { $Out.Mode = 'cold'; $Out.Reason = '-ColdStart'; return $Out }
    if (-not $PreviousTable -or $PreviousTable.Error -or @($PreviousTable.DeviceOrder).Count -eq 0) {
        $Out.Mode = 'cold'; $Out.Reason = 'no previous snapshot to start from'; return $Out
    }
    if ($FullCrawl) { $Out.Mode = 'full'; $Out.Reason = '-FullCrawl'; return $Out }
    if (-not $LastFull) { $Out.Mode = 'full'; $Out.Reason = 'the previous snapshot records no full crawl'; return $Out }
    $Age = $Now.ToUniversalTime() - $LastFull.ToUniversalTime()
    if ($Age.TotalHours -ge $FullEveryHours) {
        $Out.Mode = 'full'; $Out.Reason = "last full crawl $([int]$Age.TotalHours) h ago (one every $FullEveryHours h)"; return $Out
    }
    $Out.Reason = "previous snapshot $($PreviousTable.File); last full crawl $([Math]::Round($Age.TotalHours, 1)) h ago"
    return $Out
}

# The -Count slowest devices by wall-clock job time (dispatch to result, all attempts), each with its
# slowest section when the worker measured one.
function Get-FleetSlowestDevices {
    param($Topology, [hashtable]$DeviceSeconds, [int]$Count = 5)
    $ByIp = @{}
    foreach ($N in @($Topology)) { if ($null -ne $N -and $N.DeviceIP) { $ByIp[[string]$N.DeviceIP] = $N } }
    $Out = [System.Collections.Generic.List[object]]::new()
    foreach ($E in @($DeviceSeconds.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First $Count)) {
        $Ip = [string]$E.Key
        $Row = [ordered]@{ DeviceIP = $Ip; Hostname = $null; Seconds = [Math]::Round([double]$E.Value, 1); SlowestSection = $null; SlowestSectionSeconds = $null }
        if ($ByIp.ContainsKey($Ip)) {
            $N = $ByIp[$Ip]
            $Row.Hostname = [string]$N.Hostname
            if ($N.SectionSeconds -is [System.Collections.IDictionary] -and $N.SectionSeconds.Count -gt 0) {
                $Top = @($N.SectionSeconds.GetEnumerator() | Sort-Object -Property Value -Descending)[0]
                $Row.SlowestSection = [string]$Top.Key; $Row.SlowestSectionSeconds = $Top.Value
            }
        }
        $Out.Add($Row)
    }
    return , $Out.ToArray()
}

# The end-of-crawl report: counts by status, every device that needs attention with a one-line
# reason, what to do per failure kind, and where the files went. Returns @{ Text; Color } lines so
# the CLI prints them in colour and the web server (whose crawl runs hostless) can replay them.
function Get-FleetCrawlSummary {
    param($Topology, [string]$OutputFile, [string]$DebugLogPath, [bool]$Aborted, [string]$AbortReason,
          [TimeSpan]$Elapsed, [string]$ViewerHint, [int]$MaxListed = 25,
          # Invoke-FleetCrawl's CrawlInfo: the mode line and the slowest devices.
          [System.Collections.IDictionary]$CrawlInfo)

    $Lines = [System.Collections.Generic.List[object]]::new()
    $Add = { param($Text, $Color) $Lines.Add(@{ Text = [string]$Text; Color = $(if ($Color) { $Color } else { 'White' }) }) }
    # Lines for the debug log only (crawl mode, slowest devices): useful when tuning, noise on the console.
    $AddDebug = { param($Text) $Lines.Add(@{ Text = [string]$Text; Color = 'White'; DebugOnly = $true }) }
    $Nodes = @($Topology | Where-Object { $null -ne $_ })
    $Counts = [ordered]@{}
    foreach ($N in $Nodes) {
        $S = [string]$N.ScanStatus; if (-not $S) { $S = 'Unknown' }
        if ($Counts.Contains($S)) { $Counts[$S]++ } else { $Counts[$S] = 1 }
    }
    $Bad = @($Nodes | Where-Object { [string]$_.ScanStatus -ne 'Ok' })
    $Took = if ($Elapsed) { '{0}m {1:00}s' -f [int][Math]::Floor($Elapsed.TotalMinutes), $Elapsed.Seconds } else { $null }

    & $Add '=================================================' 'Cyan'
    if ($Aborted) {
        & $Add "Crawl STOPPED early after $($Nodes.Count) device(s)$(if ($Took) { " ($Took)" })." 'Red'
        if ($AbortReason) { & $Add "  Why: $AbortReason" 'Red' }
    } elseif ($Bad.Count -eq 0) {
        & $Add "Crawl complete: all $($Nodes.Count) device(s) scanned successfully$(if ($Took) { " in $Took" })." 'Green'
    } else {
        & $Add "Crawl complete$(if ($Took) { " in $Took" }): $($Nodes.Count) device(s), $($Bad.Count) need attention." 'Yellow'
    }
    foreach ($K in $Counts.Keys) {
        $Help = Get-JunosScanStatusHelp -Status $K
        $Meaning = if ($K -eq 'Ok') { '' } else { " - $($Help.Summary)" }
        & $Add (("  {0,4}  {1,-11}{2}" -f $Counts[$K], $K, $Meaning).TrimEnd()) $(if ($K -eq 'Ok') { 'Green' } else { 'Yellow' })
    }
    if ($Bad.Count -gt 0) {
        & $Add '' 'White'
        & $Add "Devices that need attention:" 'Yellow'
        foreach ($N in ($Bad | Sort-Object { [string]$_.ScanStatus }, { $V = $null; if ([version]::TryParse([string]$_.DeviceIP, [ref]$V)) { $V } else { [version]'0.0' } } | Select-Object -First $MaxListed)) {
            $Who = [string]$N.DeviceIP
            if ($N.Hostname -and [string]$N.Hostname -ne 'Unknown') { $Who = "$Who $($N.Hostname)" }
            $Help = Get-JunosScanStatusHelp -Status ([string]$N.ScanStatus)
            $Reason = $Help.Summary
            # For these statuses the generic text says little; the device's own error says which part failed.
            if (@('Error', 'Partial', 'Aborted') -contains $Help.Status -and $N.ScanError) {
                $Own = (([string]$N.ScanError) -replace '\s*\[exit=[^\]]*\]\s*', ' ' -replace '\s+', ' ').Trim()
                if ($Own.Length -gt 120) { $Own = $Own.Substring(0, 117) + '...' }
                if ($Own) { $Reason = $Own }
            }
            # .Device: the console UI's summary box lays these out as a table.
            $Lines.Add(@{ Text = [string]("  {0,-30} {1,-11} {2}" -f $Who, $Help.Status, $Reason); Color = 'Yellow'; Device = @{ Who = $Who; Status = [string]$Help.Status; Reason = [string]$Reason } })
        }
        if ($Bad.Count -gt $MaxListed) { & $Add "  ... and $($Bad.Count - $MaxListed) more (the viewer's dashboard lists them all)." 'Yellow' }
        & $Add '' 'White'
        & $Add 'What to do:' 'White'
        foreach ($K in @($Bad | ForEach-Object { [string]$_.ScanStatus } | Select-Object -Unique)) {
            $Help = Get-JunosScanStatusHelp -Status $K
            if ($Help.NextStep) { & $Add "  $($Help.Status): $($Help.NextStep)" 'White' }
        }
        & $Add "  Each device's exact error is in the viewer (click the device) and in the debug log." 'White'
    }
    if ($CrawlInfo) {
        $ModeText = "Crawl mode: $($CrawlInfo.Mode)"
        if ($CrawlInfo.Reason) { $ModeText = "$ModeText ($($CrawlInfo.Reason))" }
        & $AddDebug $ModeText
        if ([int]$CrawlInfo.SeededFromPrevious -gt 0 -or [int]$CrawlInfo.ConfigsReused -gt 0) {
            & $AddDebug "  $([int]$CrawlInfo.SeededFromPrevious) device(s) queued from the previous snapshot; $([int]$CrawlInfo.ConfigsReused) configuration(s) unchanged and reused."
        }
        $Slow = @($CrawlInfo.SlowestDevices | Where-Object { $null -ne $_ })
        if ($Slow.Count -gt 0) {
            & $AddDebug "Slowest devices:"
            foreach ($D in $Slow) {
                $Who = [string]$D.DeviceIP
                if ($D.Hostname -and [string]$D.Hostname -ne 'Unknown') { $Who = "$Who $($D.Hostname)" }
                $Part = if ($D.SlowestSection) { " (slowest section $($D.SlowestSection) $($D.SlowestSectionSeconds)s)" } else { '' }
                & $AddDebug ("  {0,-30} {1,6}s{2}" -f $Who, $D.Seconds, $Part)
            }
        }
    }
    & $Add '' 'White'
    & $Add "Snapshot saved:  $OutputFile" 'White'
    if ($DebugLogPath) { & $Add "Debug log:       $DebugLogPath" 'White' }
    if ($ViewerHint) { & $Add $ViewerHint 'Cyan' }
    & $Add '=================================================' 'Cyan'
    return , $Lines.ToArray()
}

function Invoke-FleetCrawl {
    param(
        [Parameter(Mandatory=$true)][string]$StartIP,
        [Parameter(Mandatory=$true)][string[]]$AllowedScopes,
        [Parameter(Mandatory=$true)][ValidateRange(1, 64)][int]$MaxConcurrent,
        [Parameter(Mandatory=$true)][string]$WorkerPath,
        [Parameter(Mandatory=$true)][string]$Username,
        [Parameter(Mandatory=$true)][string]$Password,
        [Parameter(Mandatory=$true)][string]$SnapshotDir,
        # Shared with the polling HTTP handler: single writer here, single reader there, so no lock.
        [Parameter(Mandatory=$true)][hashtable]$ProgressTable,
        [string]$DebugLogPath,
        [switch]$Log,
        # When set, the AI agent context markdown is (re)written here after the final snapshot write.
        [string]$AgentContextPath,
        # Configuration.json `devices` (location entries only) for the context's location column.
        [object[]]$AgentContextLocations,
        # One line for the end-of-crawl summary saying how to open the viewer (Start-NetworkMapper.ps1
        # passes it; the web server's own scans leave it out - the viewer is already open).
        [string]$ViewerHint,
        # Ignore the previous snapshot for discovery and configuration reuse: crawl outward from
        # -StartIP over LLDP alone and fetch everything (PoE hints are still read).
        [switch]$ColdStart,
        # Fetch everything from every device (no configuration reuse), still seeding the queue from the
        # previous snapshot. A crawl is also full when the last full one is older than 24 hours.
        [switch]$FullCrawl
    )

    # Sweep up plaintext credential/askpass files a prior crashed run left in %TEMP%.
    Clear-StaleJunosTempFiles

    $CrawlClock = [System.Diagnostics.Stopwatch]::StartNew()
    # Swallow logging failures (e.g. read-only log dir) - losing a debug line shouldn't kill the crawl.
    function Write-DebugLogLocal {
        param([string]$Message)
        if ($DebugLogPath) {
            # Worker error/warning streams are relayed verbatim, so scrub the credentials here.
            $Message = Protect-JunosLogLine -Text $Message -Secrets @($Password) -Username $Username
            # Shared, mutex-guarded append (SshHelpers.ps1): every worker writes this file concurrently.
            Add-JunosLogText -Path $DebugLogPath -Lines @("[$(Get-JunosLogTimestamp -Format 'HH:mm:ss')] $Message")
        }
    }
    if ($DebugLogPath) { Add-JunosLogText -Path $DebugLogPath -Overwrite -Lines @("=== Fleet Crawl Debug Log - $(Get-JunosLogTimestamp) ===") }

    # Single write path for init/periodic/final writes.
    function Write-TopologyOutputLocal {
        param($Topology, [string]$Path, [string]$ScanTimestampIso)
        # -Compress, not the default pretty-printer. Measured on Windows PowerShell 5.1 with a
        # 350-device topology at the current field density: 142.5 MiB pretty vs 30.6 MiB compressed
        # (4.66x), which more than halves peak working set for the write (3.3 GB -> 1.8 GB) and
        # shrinks the retained snapshots the browser eager-loads by the same factor. Nothing reads
        # a snapshot by lines - the web server sends the file verbatim as bytes - and Configuration
        # is a JSON string with escaped newlines either way, so indentation never aided review.
        $PlainJson = @{ Topology = $Topology; ScanTimestamp = $ScanTimestampIso; CrawlInfo = $CrawlInfo } | ConvertTo-Json -Depth 100 -Compress
        # A snapshot holds every device's unredacted config: Set-FileContentAtomic writes it to a temp
        # file that is readable by the current user only before a byte lands, then swaps it into place
        # (a crash mid-write never leaves a truncated snapshot) keeping it that way.
        Set-FileContentAtomic -DestinationPath $Path -Content $PlainJson -Encoding utf8
    }

    # Without a synthetic node a device that never produced one vanishes: its IP is in $Visited and
    # nothing re-dispatches it. Mirrors Get-JunosNodeData.ps1's $NodeData initializer field-for-field.
    function New-PlaceholderNodeLocal {
        param([string]$IP, [string]$Status, [string]$ScanErrorText)
        return @{
            DeviceIP = $IP; Hostname = "Unknown"; JunosVersion = "Unknown"; Gateway = "Unknown";
            # C3. @() not @{}: an empty hashtable serializes as {}, which window.asArray turns into a
            # one-element array holding an empty object, and four consumers call it on this field.
            StackMembers = @(); Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @();
            Uptime = "Unknown"; LastConfigured = "Unknown"; LastConfiguredBy = "Unknown"; Alarms = @();
            MasterCpuUtilization = "Unknown"; MasterMemoryUtilization = "Unknown";
            MedNeighbors = @(); Configuration = "Unknown"; Vlans = @();
            # Both empty by definition: this node exists because the device produced nothing, so no
            # section was captured and there is no capture instant to record.
            MacTable = @(); SectionsCaptured = @(); CaptureTimestamp = $null
            # Same reason: no command was attempted, so none was refused and none answered.
            SectionsAttempted = @(); SectionErrors = @{}; StpBridge = @()
            DefaultRoute = @{}; ChassisInventory = @(); LogicalUnits = @()
            # P1. $null, not 0: a device that never answered has an unknown uptime, and zero would read
            # as "booted this second" - which is a reset against every later snapshot.
            UptimeSeconds = $null; FpcUptimes = @()
            # Nothing was asked, so nothing is known about PoE either.
            PoeCapability = 'Unknown'; PoeSkipped = $null; PoeEvidence = $null
            CommitInfo = $null; ConfigSource = $null; SectionSeconds = @{}; ScanSeconds = $null
            # No "show chassis environment" was asked either.
            Environment = @()
            ScanStatus = $Status
            ScanError  = $ScanErrorText
        }
    }

    # A client's ARP entry often lives on the L3 gateway, so backfill from a fleet-wide MAC->IP map.
    # -Report (the last write only) says which MACs were ambiguous, once per crawl.
    $BackfilledClients = New-Object System.Collections.Generic.HashSet[string]
    function Update-ClientIpCorrelationLocal {
        param([System.Collections.Generic.List[object]]$Topology, [switch]$Report)
        $Map = Get-FleetArpMap -Topology $Topology
        if ($Report -and $Map.Ambiguous.Count -gt 0) {
            Write-DebugLogLocal "AMBIGUOUS ARP: $($Map.Ambiguous.Count) MAC address(es) map to more than one IP (the lowest IP is shown): $($Map.Ambiguous -join '; ')"
        }
        Update-FleetClientIp -Topology $Topology -MacToIp $Map.MacToIp -Backfilled $BackfilledClients
    }

    $ScanDateTime = Get-Date
    # InvariantCulture: on th-TH the current culture's calendar names the file 2569-..., and AgentExport
    # parses these names back with the invariant calendar.
    $ScanTimestamp = $ScanDateTime.ToString("yyyy-MM-dd_HHmmss", [System.Globalization.CultureInfo]::InvariantCulture)
    $ScanTimestampIso = $ScanDateTime.ToString("o")
    $OutputExtension = ".json"
    $OutputFile = Join-Path $SnapshotDir "NetworkMap_$ScanTimestamp$OutputExtension"

    # The previous snapshot, read before this crawl writes its own (empty) snapshot - which would
    # otherwise be the newest file. It supplies the PoE hints, the warm-start seed list and each
    # device's commit record and configuration. Best-effort: no table means a cold crawl, and every
    # device is sent "show poe interface" as before.
    $WorkerTakesPoeHint = Test-JunosWorkerTakesPoeHint -WorkerPath $WorkerPath
    $WorkerTakesEarlySink = Test-JunosWorkerTakesParameter -WorkerPath $WorkerPath -Name 'EarlyNeighborSink'
    $WorkerTakesPreviousConfig = Test-JunosWorkerTakesParameter -WorkerPath $WorkerPath -Name 'PreviousConfig'
    # Descriptions this crawl's own LLDP tables give for each management IP, best evidence for a
    # device the previous snapshot does not hold.
    $LivePoeLldp = @{}
    $PreviousClock = [System.Diagnostics.Stopwatch]::StartNew()
    $PoeHintTable = Get-JunosPoeHintTable -SnapshotDir $SnapshotDir -IncludeConfig:(-not $ColdStart -and -not $FullCrawl)
    if ($PoeHintTable.Error) {
        Write-DebugLogLocal "PREVIOUS SNAPSHOT: none usable ($($PoeHintTable.Error)); LLDP-only PoE hints, cold crawl."
    } else {
        Write-DebugLogLocal "PREVIOUS SNAPSHOT: $($PoeHintTable.DeviceOrder.Count) device(s), $($PoeHintTable.Records.Count) PoE record(s) from $($PoeHintTable.File) in $([Math]::Round($PreviousClock.Elapsed.TotalSeconds, 1))s"
    }

    $CrawlMode = Get-FleetCrawlMode -ColdStart:$ColdStart -FullCrawl:$FullCrawl -PreviousTable $PoeHintTable -Now $ScanDateTime
    Write-DebugLogLocal "CRAWL MODE: $($CrawlMode.Mode) - $($CrawlMode.Reason)"
    # Recorded in every write of this snapshot; LastFullAt moves to this crawl only once a cold or full
    # crawl has finished without aborting.
    $CrawlInfo = [ordered]@{
        Mode = $CrawlMode.Mode; Reason = $CrawlMode.Reason; StartedAt = $ScanTimestampIso
        LastFullAt = $CrawlMode.PreviousLastFullAt; TotalSeconds = $null
        SeededFromPrevious = 0; ConfigsReused = 0; SlowestDevices = @()
    }
    # Each device's per-device record for -PreviousConfig, warm crawls only.
    $ReuseConfig = ($CrawlMode.Mode -eq 'warm') -and $WorkerTakesPreviousConfig
    # Wall-clock seconds each device's job(s) took, dispatch to result, summed over attempts.
    $DeviceSeconds = @{}
    $EarlySink = $null
    if ($WorkerTakesEarlySink) { $EarlySink = [System.Collections.Concurrent.ConcurrentQueue[object]]::new() }

    $RunspacePool = [runspacefactory]::CreateRunspacePool(1, $MaxConcurrent)
    $RunspacePool.Open()

    $Jobs = [System.Collections.Generic.List[PSCustomObject]]::new()

    # INVARIANT: must exceed the worker's own worst case or the orchestrator abandons jobs still going
    # to succeed; no higher either, since a dead switch holds a runspace slot for the whole budget.
    # The worker's one SSH batch is capped at WaitForExit(120000); the remaining 25s covers the rest.
    $JobAbandonSeconds = 145
    $Queue = [System.Collections.Generic.Queue[string]]::new()
    $Visited = [System.Collections.Generic.HashSet[string]]::new()
    $Enqueued = [System.Collections.Generic.HashSet[string]]::new()
    $TopologyList = [System.Collections.Generic.List[object]]::new()
    # Early and final discovery both walk a switch's neighbours; one out-of-scope line per pair.
    $OutOfScopeLogged = [System.Collections.Generic.HashSet[string]]::new()

    # Retry pass for a device lost to a transient fault: the failed IP goes to the BACK of the same
    # queue, reusing dispatch, discovery, periodic writes and the circuit breaker. AuthFailed is
    # deliberately absent - retrying a bad credential locks the account out; Aborted, we're stopping.
    $RetryableStatuses = @("Timeout", "Partial", "Error", "Refused", "NoRoute", "DnsFailed")
    $MaxAttempts = 2
    $Attempts = @{}
    # A Partial carries real data, so if the retry produces nothing the stashed node is still better.
    $LastFailedNode = @{}

    # $true means requeued and the caller must NOT record a node: last-write-wins would clobber it.
    function Request-JobRetryLocal {
        param([string]$IP, [string]$Status)
        if ($RetryableStatuses -notcontains $Status) { return $false }
        if ($Attempts[$IP] -ge $MaxAttempts) {
            Write-DebugLogLocal "RETRY EXHAUSTED: $IP failed $($Attempts[$IP]) attempts, last status '$Status' ($((Get-JunosScanStatusHelp -Status $Status).Summary)) - recorded as failed"
            return $false
        }
        $Queue.Enqueue($IP)
        Write-DebugLogLocal "RETRY QUEUED: $IP (attempt $($Attempts[$IP]) failed with status '$Status' - $((Get-JunosScanStatusHelp -Status $Status).Summary)); it will be tried again after the devices already queued"
        return $true
    }

    # Walks a recorded node's neighbours into the queue. Own try/catch: a throw reaching a caller's
    # catch would append an "Error" placeholder that last-write-wins by DeviceIP would let clobber
    # good data.
    function Add-NeighborsToQueueLocal {
        param($Node, [string]$SourceIP, [string]$How = 'neighbor')
        try {
            foreach ($Neigh in $Node.Neighbors) {
                $NIP = $Neigh.ManagementIP
                # "Unknown" is the initializer default, and R5 records neighbours that advertise
                # Bridge/Router capability but no management address with Reachable = $false.
                # Neither is an address to connect to.
                if ([string]::IsNullOrEmpty($NIP) -or $NIP -eq "Unknown") { continue }
                if ($Neigh.Reachable -eq $false) { continue }
                # The neighbour's advertised System Description names its model: the PoE hint for a
                # device the previous snapshot does not know.
                Add-JunosPoeHintLldp -Lldp $LivePoeLldp -IP $NIP -Description ([string]$Neigh.Description)
                $InScope = Test-IpInAllowedScopes -IP $NIP -AllowedScopes $AllowedScopes

                if ($InScope -and !$Visited.Contains($NIP) -and !$Enqueued.Contains($NIP)) {
                    $Queue.Enqueue($NIP)
                    $Enqueued.Add($NIP) | Out-Null
                    Write-DebugLogLocal "ENQUEUED: $NIP ($How of $SourceIP)"
                } elseif (-not $InScope -and $OutOfScopeLogged.Add("$SourceIP|$NIP")) {
                    Write-DebugLogLocal "SKIPPED (out of AllowedScopes): $NIP seen as neighbor of $SourceIP - not scanned because it is outside the Allowed Scopes in Settings"
                }
            }
        } catch {
            Write-DebugLogLocal "ORCHESTRATOR ERROR: failed while enqueuing neighbors for ${SourceIP}: $_"
            Write-MapperUiEvent -Level warn -Source 'crawl' -Text "${SourceIP}: scanned, but its LLDP neighbours could not be added to the crawl, so switches behind it may be missing ($_)." `
                -Plain "`n[!] ${SourceIP}: scanned, but its LLDP neighbours could not be added to the crawl, so switches behind it may be missing ($_)." -PlainColor Yellow
        }
    }

    # Prefers a discarded earlier attempt's data over an empty placeholder. Callers own $PendingWrites.
    # A stashed node was dropped before its neighbours were walked - the retry was going to rediscover
    # them - so when the stash is what gets recorded they are walked here, or everything behind that
    # switch is missing from the crawl. -NoDiscovery is for the abort path, which is draining the queue.
    function Add-FinalNodeLocal {
        param([string]$IP, [string]$Status, [string]$ScanErrorText, [switch]$NoDiscovery)
        if ($LastFailedNode.ContainsKey($IP)) {
            $Stashed = $LastFailedNode[$IP]
            $TopologyList.Add($Stashed)
            $LastFailedNode.Remove($IP)
            if (-not $NoDiscovery) { Add-NeighborsToQueueLocal -Node $Stashed -SourceIP $IP }
        } else {
            $TopologyList.Add((New-PlaceholderNodeLocal -IP $IP -Status $Status -ScanErrorText $ScanErrorText))
        }
    }

    $Queue.Enqueue($StartIP)
    $Enqueued.Add($StartIP) | Out-Null
    # Warm start: every device the previous snapshot scanned, inside the scopes, is queued now behind the
    # seed instead of waiting to be rediscovered layer by layer. LLDP discovery still runs and adds new
    # devices; one that no longer answers is recorded with whatever status its scan returns, exactly as
    # a discovered device would be.
    if ($CrawlMode.Mode -ne 'cold') {
        foreach ($PrevIP in $PoeHintTable.DeviceOrder) {
            if ($Enqueued.Contains($PrevIP)) { continue }
            if (-not (Test-IpInAllowedScopes -IP $PrevIP -AllowedScopes $AllowedScopes)) {
                Write-DebugLogLocal "WARM START SKIPPED (out of AllowedScopes): $PrevIP from the previous snapshot"
                continue
            }
            $Queue.Enqueue($PrevIP)
            $Enqueued.Add($PrevIP) | Out-Null
            $CrawlInfo.SeededFromPrevious++
        }
        Write-DebugLogLocal "WARM START: $($CrawlInfo.SeededFromPrevious) device(s) from $($PoeHintTable.File) queued with the seed"
    }
    $LastWriteTime = Get-Date
    $PendingWrites = 0
    # The progress line's failure count: nodes in $TopologyList already looked at, and how many were not Ok.
    $FailedSeen = 0
    $FailedCount = 0
    # Grows adaptively with the measured cost of a write - see the periodic-write block below.
    $BaseWriteIntervalSeconds = 5
    $MaxWriteIntervalSeconds = 120
    $WriteIntervalSeconds = $BaseWriteIntervalSeconds

    # Circuit breaker: one mistyped password would otherwise lock the account out fleet-wide.
    $ConsecutiveAuthFailures = 0
    $TotalAuthFailures = 0
    $AuthFailureThreshold = 3
    # Lets the caller tell an aborted crawl from a complete one - both fall into the same return.
    $WasAborted = $false
    $AbortReason = $null

    # Instances whose BeginStop() is in flight, awaiting EndStop()+Dispose() once it completes.
    $PendingDisposal = [System.Collections.Generic.List[PSCustomObject]]::new()
    # Accumulated across both final drains, so the pool close below knows a pipeline was abandoned.
    $AbandonedPipelines = 0

    # Bounds the final drain: an aborted job can reach it having had no polling window at all.
    $FinalDrainSeconds = 3

    function Complete-PendingDisposalsLocal {
        param([bool]$OnlyCompleted = $true)
        for ($i = $PendingDisposal.Count - 1; $i -ge 0; $i--) {
            $Entry = $PendingDisposal[$i]
            if ($Entry.Async.IsCompleted) {
                try { $Entry.PS.EndStop($Entry.Async) } catch {}
                try { $Entry.PS.Dispose() } catch {}
                $PendingDisposal.RemoveAt($i)
            }
        }
        if ($OnlyCompleted) { return }

        # Final drain. Dispose() blocks as long as the synchronous Stop() this avoids (a pipeline
        # wedged in WaitForExit(50000) freezes the orchestrator, and in the web path the HttpListener
        # loop), so give the stops a bounded window and abandon what is left. Ctrl+C breaks pipeline
        # OUTPUT, so anything reported from here must go to a file.
        $DrainClock = [System.Diagnostics.Stopwatch]::StartNew()
        while ($PendingDisposal.Count -gt 0 -and $DrainClock.Elapsed.TotalSeconds -lt $FinalDrainSeconds) {
            [System.Threading.Thread]::Sleep(100)
            for ($i = $PendingDisposal.Count - 1; $i -ge 0; $i--) {
                $Entry = $PendingDisposal[$i]
                if ($Entry.Async.IsCompleted) {
                    try { $Entry.PS.EndStop($Entry.Async) } catch {}
                    try { $Entry.PS.Dispose() } catch {}
                    $PendingDisposal.RemoveAt($i)
                }
            }
        }
        $Leaked = $PendingDisposal.Count
        if ($Leaked -gt 0) {
            $PendingDisposal.Clear()
            Write-DebugLogLocal "ORCHESTRATOR: abandoned $Leaked pipeline(s) still stopping after $($FinalDrainSeconds)s - Dispose() would have blocked on them."
        }
        # Sole output: callers capture it to decide whether waiting on the pool is worthwhile.
        return $Leaked
    }

    # Set once the snapshot holds everything this crawl found (the normal final write or the error
    # salvage); otherwise the finally below saves what it can (Ctrl+C stops the pipeline, which no
    # catch sees, and the periodic write may be up to two minutes behind).
    $FinalWritten = $false
    try {
        # The console gets two lines; the details (concurrency, why this mode) go to the debug log.
        $SeedText = if ($CrawlInfo.SeededFromPrevious -gt 0) { ", $($CrawlInfo.SeededFromPrevious) known device(s) queued" } else { '' }
        Write-MapperUiEvent -Level info -Source 'crawl' -Text "Crawling from $StartIP ($($CrawlMode.Mode)$SeedText). Ctrl+C stops early; scanned devices are kept." `
            -Plain "`nCrawling from $StartIP ($($CrawlMode.Mode)$SeedText). Ctrl+C stops early; scanned devices are kept." -PlainColor Cyan
        Write-DebugLogLocal "CRAWL START: from $StartIP, up to $MaxConcurrent at a time, mode $($CrawlMode.Mode) ($($CrawlMode.Reason))$SeedText."

        # Inside the try so a failure here still reaches the catch and the finally reaps the .tmp.
        Write-TopologyOutputLocal -Topology @() -Path $OutputFile -ScanTimestampIso $ScanTimestampIso

        while ($Queue.Count -gt 0 -or $Jobs.Count -gt 0) {

            # 0. Finish off any async Stop()s that completed since the last iteration.
            $null = Complete-PendingDisposalsLocal

            # 0b. Neighbours a running job already read from its LLDP section (Get-JunosNodeData.ps1
            # -EarlyNeighborSink). The finished node's neighbours are walked again; the queue dedupes.
            if ($EarlySink) {
                $EarlyItem = $null
                while ($EarlySink.TryDequeue([ref]$EarlyItem)) {
                    Add-NeighborsToQueueLocal -Node @{ Neighbors = @($EarlyItem.Neighbors) } -SourceIP ([string]$EarlyItem.SourceIP) -How "early LLDP neighbor ($($EarlyItem.AtSeconds)s)"
                }
            }

            # 1. Fill available thread slots. The circuit breaker only counts COMPLETED results, so it
            # can't stop the first wave: $MaxConcurrent jobs can be in flight against a bad credential.
            # Once ANY auth failure is seen, throttle to one dispatch per iteration.
            $DispatchLimitThisIteration = if ($TotalAuthFailures -gt 0) { 1 } else { $MaxConcurrent }
            $DispatchedThisIteration = 0
            while ($Jobs.Count -lt $MaxConcurrent -and $Queue.Count -gt 0 -and $DispatchedThisIteration -lt $DispatchLimitThisIteration) {
                $NextIP = $Queue.Dequeue()
                # A retry deliberately re-dispatches a visited IP, bounded by $MaxAttempts instead.
                $PriorAttempts = if ($Attempts.ContainsKey($NextIP)) { $Attempts[$NextIP] } else { 0 }
                if ($PriorAttempts -eq 0) {
                    if (!$Visited.Add($NextIP)) { continue }
                } elseif ($PriorAttempts -ge $MaxAttempts) {
                    continue
                }
                $Attempts[$NextIP] = $PriorAttempts + 1

                # Reset before the try: $PS is function-scoped and the catch would Dispose() a stale one.
                $PS = $null
                try {
                    $PS = [powershell]::Create().AddCommand($WorkerPath).AddParameter("TargetIP", $NextIP).AddParameter("Username", $Username).AddParameter("Password", $Password)
                    if ($Log) { $PS.AddParameter("Log") | Out-Null }
                    # A job abandoned as hung never reaches EndInvoke, so it must log as it goes.
                    if ($DebugLogPath) { $PS.AddParameter("DebugLogPath", $DebugLogPath) | Out-Null }
                    if ($WorkerTakesPoeHint) {
                        # A retry reads the earlier attempt's node first: it is newer than the snapshot.
                        $PriorNode = if ($LastFailedNode.ContainsKey($NextIP)) { $LastFailedNode[$NextIP] } else { $null }
                        $PoeHint = Get-JunosPoeHintForDevice -IP $NextIP -Table $PoeHintTable -Previous $PriorNode -LiveLldp $LivePoeLldp
                        if ($PoeHint.Skip) { Write-DebugLogLocal "POE HINT: $NextIP - 'show poe interface' not sent: $($PoeHint.Reason)" }
                        $PS.AddParameter("PoeHint", $PoeHint) | Out-Null
                    }

                    if ($EarlySink) { $PS.AddParameter("EarlyNeighborSink", $EarlySink) | Out-Null }
                    if ($ReuseConfig -and $PoeHintTable.Devices.ContainsKey($NextIP)) {
                        $Prev = $PoeHintTable.Devices[$NextIP]
                        # Only a complete scan's configuration: a Partial one may have been cut off mid-stream,
                        # and reusing it would carry the truncated text forward until the next full crawl.
                        if ($Prev.ScanStatus -eq 'Ok' -and $null -ne $Prev.Commit -and -not [string]::IsNullOrWhiteSpace($Prev.Configuration) -and $Prev.Configuration -ne 'Unknown') {
                            $PS.AddParameter("PreviousConfig", @{ Commit = $Prev.Commit; Configuration = $Prev.Configuration }) | Out-Null
                        }
                    }

                    $PS.RunspacePool = $RunspacePool
                    # Captured BEFORE BeginInvoke(): its ssh.exe's CreationDate could predate a later stamp.
                    $JobStartTime = Get-Date
                    $Handle = $PS.BeginInvoke()
                    # Only a job we gave up on can have left an ssh.exe behind; a normal return cleaned up.
                    $Jobs.Add([PSCustomObject]@{ PS = $PS; Handle = $Handle; IP = $NextIP; StartTime = $JobStartTime; Abandoned = $false })
                } catch {
                    Write-DebugLogLocal "ORCHESTRATOR ERROR: failed to start job for $($NextIP): $_"
                    Write-MapperUiEvent -Level fail -Source 'crawl' -Text "$($NextIP): could not start the scan for this switch (internal error: $_). It is left out of this crawl." `
                        -Plain "`n[!] $($NextIP): could not start the scan for this switch (internal error: $_). It is left out of this crawl." -PlainColor Red
                    if ($PS) { try { $PS.Dispose() } catch {} }
                }
                $DispatchedThisIteration++
            }

            # Devices recorded with a status other than Ok so far (each node is added once).
            for (; $FailedSeen -lt $TopologyList.Count; $FailedSeen++) { if ([string]$TopologyList[$FailedSeen].ScanStatus -ne 'Ok') { $FailedCount++ } }
            if (Test-MapperUiVt) {
                Write-MapperUiProgress -Progress @{ Scanned = $TopologyList.Count; Visited = $Visited.Count; Queued = $Queue.Count; Active = $Jobs.Count
                    Failed = $FailedCount; Elapsed = $CrawlClock.Elapsed; Note = "from $StartIP" }
            } else {
                Write-Host "`rScanning: $($Jobs.Count) in progress, $($Queue.Count) waiting, $($TopologyList.Count) done    " -NoNewline -ForegroundColor Cyan
            }
            $ProgressTable.Visited = $Visited.Count
            $ProgressTable.QueueDepth = $Queue.Count
            $ProgressTable.ActiveJobs = $Jobs.Count
            # For the server console's progress bar.
            $ProgressTable.Scanned = $TopologyList.Count
            $ProgressTable.Failed = $FailedCount

            # 2. Process Jobs (Completed OR Hung)
            $JobsToRemove = @()

            foreach ($Job in $Jobs) {
                if (-not $Job.Handle.IsCompleted -and ((Get-Date) - $Job.StartTime).TotalSeconds -gt $JobAbandonSeconds) {
                    Write-DebugLogLocal "ORCHESTRATOR TIMEOUT: Abandoning hung thread for $($Job.IP) after $($JobAbandonSeconds)s"

                    if (Request-JobRetryLocal -IP $Job.IP -Status "Timeout") {
                        Write-DebugLogLocal "RETRY: $($Job.IP): no result after $($JobAbandonSeconds) s - gave up on this attempt; it will be tried once more."
                    } else {
                        Write-MapperUiEvent -Level fail -Source 'crawl' -Text "$($Job.IP): Timeout - no result after $($JobAbandonSeconds) s, so it was given up on. Recorded as Timeout." `
                            -Plain "`n[!] $($Job.IP): Timeout - no result after $($JobAbandonSeconds) s, so it was given up on. Recorded as Timeout." -PlainColor Red
                        Add-FinalNodeLocal -IP $Job.IP -Status "Timeout" `
                            -ScanErrorText "The scan of this switch did not finish within $($JobAbandonSeconds) s and was abandoned (the SSH session hung, or the switch was too slow to answer)."
                        $PendingWrites++
                    }
                    # A timeout resets only the streak; $TotalAuthFailures is a whole-crawl tally.
                    $ConsecutiveAuthFailures = 0

                    $Job.Abandoned = $true
                    $JobsToRemove += $Job
                    continue
                }

                if ($Job.Handle.IsCompleted) {
                    try {
                        $Result = $Job.PS.EndInvoke($Job.Handle)

                        # Non-terminating worker errors don't fail EndInvoke and surface nowhere else.
                        if ($Job.PS.HadErrors) {
                            foreach ($ErrRecord in $Job.PS.Streams.Error) {
                                Write-DebugLogLocal "WORKER ERROR STREAM ($($Job.IP)): $ErrRecord"
                            }
                        }

                        # Same for Write-Warning: hostless runspace jobs never display it.
                        if ($Job.PS.Streams.Warning.Count -gt 0) {
                            foreach ($WarnRecord in $Job.PS.Streams.Warning) {
                                Write-DebugLogLocal "WORKER WARNING STREAM ($($Job.IP)): $WarnRecord"
                            }
                        }

                        if ($Result -and $Result.Node) {
                            $Node = $Result.Node
                            # Only without $DebugLogPath: with it the worker already wrote these lines.
                            if (-not $DebugLogPath -and $Result.Logs) { foreach ($LogLine in $Result.Logs) { Write-DebugLogLocal $LogLine } }

                            # Dropped rather than recorded: the re-dispatch rediscovers the neighbors.
                            if (Request-JobRetryLocal -IP $Job.IP -Status $Node.ScanStatus) {
                                # The enclosing try's finally adds $Job to $JobsToRemove.
                                $LastFailedNode[$Job.IP] = $Node
                                Write-DebugLogLocal "RETRY: $($Job.IP): $($Node.ScanStatus) - $((Get-JunosScanStatusHelp -Status $Node.ScanStatus).Summary). It will be tried once more."
                                continue
                            }

                            # Retries are spent. If the first attempt was a Partial and this one came
                            # back with nothing, the Partial is the better record: it was stashed for
                            # exactly this, and recording the empty node instead would lose its data
                            # and never walk its neighbours. AuthFailed is kept as it is - the
                            # circuit breaker below has to see it.
                            if ($LastFailedNode.ContainsKey($Job.IP) -and $LastFailedNode[$Job.IP].ScanStatus -eq 'Partial' `
                                    -and @('Ok', 'Partial', 'AuthFailed') -notcontains $Node.ScanStatus) {
                                Write-DebugLogLocal "RETRY WORSE: $($Job.IP) returned '$($Node.ScanStatus)' after a Partial; keeping the Partial."
                                $Node = $LastFailedNode[$Job.IP]
                            }

                            $NodeName = if ($Node.Hostname -and [string]$Node.Hostname -ne 'Unknown') { "$($Node.Hostname) ($($Job.IP))" } else { [string]$Job.IP }
                            if ($Node.ScanStatus -eq 'Ok') {
                                # Successes stay off the console (a 350-switch crawl would print 350 lines); the
                                # progress line counts them and the summary lists only what needs attention.
                                Write-DebugLogLocal "SCANNED OK: $($NodeName): $(@($Node.Neighbors).Count) LLDP neighbour(s), $(@($Node.Clients).Count) client(s)"
                            } elseif ($Node.ScanStatus -eq 'Partial') {
                                Write-MapperUiEvent -Level warn -Source 'crawl' -Text "$($NodeName): Partial - $((Get-JunosScanStatusHelp -Status 'Partial').Summary)." `
                                    -Plain "`n[!] $($NodeName): Partial - $((Get-JunosScanStatusHelp -Status 'Partial').Summary)." -PlainColor Yellow
                            } else {
                                Write-MapperUiEvent -Level fail -Source 'crawl' -Text "$($NodeName): $($Node.ScanStatus) - $((Get-JunosScanStatusHelp -Status $Node.ScanStatus).Summary)." `
                                    -Plain "`n[!] $($NodeName): $($Node.ScanStatus) - $((Get-JunosScanStatusHelp -Status $Node.ScanStatus).Summary)." -PlainColor Red
                            }

                            # Before the neighbor loop, so a malformed neighbor can't cost the node its data.
                            $TopologyList.Add($Node)
                            $LastFailedNode.Remove($Job.IP)
                            $PendingWrites++

                            if ($Node.ScanStatus -eq "AuthFailed") {
                                $ConsecutiveAuthFailures++
                                $TotalAuthFailures++
                                Write-DebugLogLocal "ORCHESTRATOR: auth failures - consecutive=$ConsecutiveAuthFailures total=$TotalAuthFailures (threshold $AuthFailureThreshold)"
                            } else {
                                $ConsecutiveAuthFailures = 0
                            }

                            Add-NeighborsToQueueLocal -Node $Node -SourceIP $Job.IP
                        } else {
                            # Get-JunosNodeData always returns a Node, so the worker died before its own
                            # error handling could. Recorded, or the device vanishes from the output.
                            Write-DebugLogLocal "ORCHESTRATOR WARNING: $($Job.IP) produced no result (worker returned nothing)."

                            if (Request-JobRetryLocal -IP $Job.IP -Status "Error") {
                                Write-DebugLogLocal "RETRY: $($Job.IP): the scan stopped without reporting a result (internal error, details in the debug log). It will be tried once more."
                            } else {
                                Write-MapperUiEvent -Level fail -Source 'crawl' -Text "$($Job.IP): Error - the scan stopped without reporting a result (internal error). See the WORKER ERROR STREAM lines for this IP in the debug log." `
                                    -Plain "`n[!] $($Job.IP): Error - the scan stopped without reporting a result (internal error). See the WORKER ERROR STREAM lines for this IP in the debug log." -PlainColor Red
                                Add-FinalNodeLocal -IP $Job.IP -Status "Error" `
                                    -ScanErrorText "The scan worker stopped without reporting a result (an internal error, not a switch fault). See the WORKER ERROR STREAM lines for this IP in the debug log."
                                $PendingWrites++
                            }
                        }
                    } catch {
                        Write-DebugLogLocal "ORCHESTRATOR ERROR parsing result from $($Job.IP): $_"

                        if (Request-JobRetryLocal -IP $Job.IP -Status "Error") {
                            Write-DebugLogLocal "RETRY: $($Job.IP): the scan result could not be processed (internal error: $_). It will be tried once more."
                        } else {
                            Write-MapperUiEvent -Level fail -Source 'crawl' -Text "$($Job.IP): Error - the scan result could not be processed (internal error: $_)." `
                                -Plain "`n[!] $($Job.IP): Error - the scan result could not be processed (internal error: $_)." -PlainColor Red
                            Add-FinalNodeLocal -IP $Job.IP -Status "Error" `
                                -ScanErrorText "The crawl could not process this switch's scan result (an internal error, not a switch fault): $_"
                            $PendingWrites++
                        }
                    } finally {
                        $JobsToRemove += $Job
                    }
                }
            }

            # 3. Clean up processed or hung jobs. PowerShell.Stop() is synchronous and can't preempt an
            # uninterruptible native call, so a stuck pipeline would freeze this loop. BeginStop() returns
            # immediately; EndStop()+Dispose() are deferred to $PendingDisposal and drained by step 0.
            foreach ($DeadJob in $JobsToRemove) {
                $JobSecs = ((Get-Date) - $DeadJob.StartTime).TotalSeconds
                if ($DeviceSeconds.ContainsKey($DeadJob.IP)) { $DeviceSeconds[$DeadJob.IP] += $JobSecs } else { $DeviceSeconds[$DeadJob.IP] = $JobSecs }
                try {
                    $StopHandle = $DeadJob.PS.BeginStop($null, $null)
                    $PendingDisposal.Add([PSCustomObject]@{ PS = $DeadJob.PS; Async = $StopHandle })
                } catch {
                    Write-DebugLogLocal "BeginStop() failed for $($DeadJob.IP): $_"
                    try { $DeadJob.PS.Dispose() } catch {}
                }

                # Abandoned jobs only: the reap is a machine-wide Win32_Process query and can't tell this
                # crawl's leftovers from an operator's own session to the same switch.
                if (-not $DeadJob.Abandoned) {
                    $Jobs.Remove($DeadJob) | Out-Null
                    continue
                }
                # -2s margin: DateTime.Now quantizes ~15.6ms while the filter compares WMI's CreationDate.
                Stop-JunosOrphanProcessesLocal -TargetIP $DeadJob.IP -SinceTime $DeadJob.StartTime.AddSeconds(-2) -DebugLogPath $DebugLogPath

                $Jobs.Remove($DeadJob) | Out-Null
            }

            if ($ConsecutiveAuthFailures -ge $AuthFailureThreshold -or $TotalAuthFailures -ge $AuthFailureThreshold) {
                Write-DebugLogLocal "ORCHESTRATOR ABORT: consecutive=$ConsecutiveAuthFailures total=$TotalAuthFailures auth failures (threshold $AuthFailureThreshold) - aborting crawl to avoid a fleet-wide lockout."
                if (Test-MapperUiVt) {
                    Write-MapperUiEvent -Level fail -Source 'crawl' -Text "Stopping the crawl: $TotalAuthFailures switches rejected the login (username/password). Carrying on could lock the account out on every switch. Fix the Juniper login in the viewer's Settings tab (and check the account is not already locked), then scan again."
                } else {
                    Write-Host "`n[!] Stopping the crawl: $TotalAuthFailures switches rejected the login (username/password). Carrying on could lock the account out on every switch." -ForegroundColor Red
                    Write-Host "    Fix the Juniper login in the viewer's Settings tab (and check the account is not already locked), then scan again." -ForegroundColor Red
                }
                $WasAborted = $true
                $AbortReason = "Stopped after $TotalAuthFailures switches rejected the login (username/password) - carrying on could lock the account out. Fix the Juniper login in Settings, then scan again."

                # Step 3 only handled jobs that finished this cycle; reap the still-in-flight ones here.
                foreach ($LiveJob in $Jobs) {
                    try {
                        $StopHandle = $LiveJob.PS.BeginStop($null, $null)
                        $PendingDisposal.Add([PSCustomObject]@{ PS = $LiveJob.PS; Async = $StopHandle })
                    } catch { try { $LiveJob.PS.Dispose() } catch {} }
                    # Killed mid-flight these devices are already in $Visited, so without a node they vanish.
                    # A retry in flight keeps its first attempt's data when there is any.
                    Add-FinalNodeLocal -IP $LiveJob.IP -Status "Aborted" -NoDiscovery `
                        -ScanErrorText "Not scanned: the crawl stopped (repeated login failures on other switches) while this switch was still being scanned."
                    $PendingWrites++
                    # Same -2s margin as the step-3 cleanup above - see comment there.
                    Stop-JunosOrphanProcessesLocal -TargetIP $LiveJob.IP -SinceTime $LiveJob.StartTime.AddSeconds(-2) -DebugLogPath $DebugLogPath
                }
                $Jobs.Clear()

                # A retry waiting in the queue is in $Visited with no node and no live job, so the sweep
                # above misses it. Only IPs already dispatched: a merely-enqueued IP has no node expected.
                foreach ($QueuedIP in @($Queue.ToArray())) {
                    if (-not $Attempts.ContainsKey($QueuedIP)) { continue }
                    Add-FinalNodeLocal -IP $QueuedIP -Status "Aborted" -NoDiscovery `
                        -ScanErrorText "Not scanned: the crawl stopped (repeated login failures on other switches) while this switch was waiting to be retried."
                    $PendingWrites++
                }
                $Queue.Clear()
                break
            }

            # 4. Periodic snapshot write
            if ($PendingWrites -gt 0 -and ((Get-Date) - $LastWriteTime).TotalSeconds -gt $WriteIntervalSeconds) {
                try {
                    $WriteStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
                    Update-ClientIpCorrelationLocal -Topology $TopologyList
                    Write-TopologyOutputLocal -Topology $TopologyList -Path $OutputFile -ScanTimestampIso $ScanTimestampIso
                    $WriteStopwatch.Stop()
                    # This runs on the orchestrator thread while abandon timers keep running, and its
                    # cost grows with the fleet (re-correlating clients, re-serializing configs). Back the
                    # interval off to ~10x the last write's duration; the final write is unconditional.
                    $WriteIntervalSeconds = [Math]::Max($BaseWriteIntervalSeconds, [Math]::Min($MaxWriteIntervalSeconds, [int]($WriteStopwatch.Elapsed.TotalSeconds * 10)))
                    $PendingWrites = 0
                    $LastWriteTime = Get-Date
                } catch {
                    Write-DebugLogLocal "PERIODIC WRITE FAILED (will retry next cycle): $_"
                    Write-MapperUiEvent -Level warn -Source 'crawl' -Text "Could not save the snapshot so far to $OutputFile ($_). Retrying shortly; the crawl continues." `
                        -Plain "`n[!] Could not save the snapshot so far to $OutputFile ($_). Retrying shortly; the crawl continues." -PlainColor Yellow
                }
                [System.GC]::Collect()
            }

            Start-Sleep -Milliseconds 250
        }

        # Best-effort drain: the crawl is ending either way, so a wedged pipeline just gets abandoned.
        $AbandonedPipelines += Complete-PendingDisposalsLocal -OnlyCompleted:$false

        # The crawl's own record, in the final write: how long it took, its slowest devices, and - for a
        # cold or full crawl that ran to the end - the new last-full-crawl time.
        try {
            $CrawlInfo.TotalSeconds = [Math]::Round($CrawlClock.Elapsed.TotalSeconds, 1)
            if (@('cold', 'full') -contains $CrawlInfo.Mode -and -not $WasAborted) { $CrawlInfo.LastFullAt = $ScanTimestampIso }
            $CrawlInfo.ConfigsReused = @($TopologyList | Where-Object { $null -ne $_ -and $_.ConfigSource -eq 'previous' }).Count
            $CrawlInfo.SlowestDevices = Get-FleetSlowestDevices -Topology $TopologyList -DeviceSeconds $DeviceSeconds -Count 5
            $PendingWrites++
        } catch {
            Write-DebugLogLocal "CRAWL INFO FAILED (scan unaffected): $_"
        }

        # A failure here must not stop the crawl reporting completion - the caller still gets the list.
        try {
            if ($PendingWrites -gt 0) {
                Update-ClientIpCorrelationLocal -Topology $TopologyList -Report
                Write-TopologyOutputLocal -Topology $TopologyList -Path $OutputFile -ScanTimestampIso $ScanTimestampIso
            }
            $FinalWritten = $true
        } catch {
            $FinalWritten = $true # failed for a reason a retry in the finally would hit again
            Write-DebugLogLocal "FINAL WRITE FAILED: $_"
            Write-MapperUiEvent -Level fail -Source 'crawl' -Text "The final snapshot could not be saved to $OutputFile ($_). The file may hold only part of this crawl - check free disk space and that the Network_Maps folder is writable, then scan again." `
                -Plain "`n[!] The final snapshot could not be saved to $OutputFile ($_). The file may hold only part of this crawl - check free disk space and that the Network_Maps folder is writable, then scan again." -PlainColor Red
        }

        # Never allowed to fail the crawl: the snapshot is already on disk.
        $SummaryLines = @()
        try {
            $SummaryLines = Get-FleetCrawlSummary -Topology $TopologyList -OutputFile $OutputFile -DebugLogPath $DebugLogPath `
                -Aborted $WasAborted -AbortReason $AbortReason -Elapsed $CrawlClock.Elapsed -ViewerHint $ViewerHint -CrawlInfo $CrawlInfo
        } catch {
            Write-DebugLogLocal "SUMMARY FAILED (scan unaffected): $_"
            $SummaryLines = @(@{ Text = "Crawl finished: $($Visited.Count) device(s). Snapshot saved: $OutputFile"; Color = 'White' })
        }
        $SummaryCounts = $null
        try { $SummaryCounts = Get-MapperUiCrawlCounts -Topology $TopologyList } catch {}
        if (Test-MapperUiVt) {
            Write-MapperUiCrawlSummary -Lines $SummaryLines -Counts $SummaryCounts
        } else {
            Write-Host "`n"
            foreach ($SummaryLine in $SummaryLines) { if (-not $SummaryLine.DebugOnly) { Write-Host $SummaryLine.Text -ForegroundColor $SummaryLine.Color } }
        }
        foreach ($SummaryLine in $SummaryLines) { if ($SummaryLine.Text) { Write-DebugLogLocal "CRAWL SUMMARY: $($SummaryLine.Text)" } }

        # Never allowed to fail the scan: the snapshot is already on disk, the context is a convenience.
        if ($AgentContextPath) {
            try {
                if (-not (Get-Command -Name Write-AgentContextFile -ErrorAction SilentlyContinue)) { throw "lib\AgentExport.ps1 is not loaded" }
                $null = Write-AgentContextFile -Topology $TopologyList -SnapshotFile $OutputFile -ScanTimestamp $ScanTimestampIso -Locations $AgentContextLocations -Path $AgentContextPath -SnapshotDir $SnapshotDir
                Write-DebugLogLocal "AGENT CONTEXT UPDATED: $AgentContextPath"
            } catch {
                Write-DebugLogLocal "AGENT CONTEXT WRITE FAILED (scan unaffected): $_"
                Write-Warning "AgentContext.md was not updated ($_). The snapshot is fine; type 'context' at the server console to retry."
            }
        }

        # Cleared alongside Done, or a post-crawl poll keeps reporting work that no longer exists.
        $ProgressTable.ActiveJobs = 0
        $ProgressTable.QueueDepth = $Queue.Count
        # Before Done: the web server prints these lines once it sees Done (its crawl runs hostless).
        $ProgressTable.Summary = @($SummaryLines)
        $ProgressTable.SummaryCounts = $SummaryCounts
        # The status panel's 'Snapshot' result when this crawl ran in the console's own process (-SwitchIP).
        if ($SummaryCounts) { $script:MapperUiLastCrawl = @{ Total = [int]$SummaryCounts.Total; Bad = [int]$SummaryCounts.Bad; Aborted = [bool]$WasAborted; File = $OutputFile } }
        $ProgressTable.Done = $true
        return @{ Topology = $TopologyList; ScanTimestampIso = $ScanTimestampIso; OutputFile = $OutputFile; VisitedCount = $Visited.Count; Aborted = $WasAborted; AbortReason = $AbortReason; CrawlInfo = $CrawlInfo }
    }
    catch {
        # Otherwise an unexpected throw skips the final write and leaves a web scan polling forever.
        Write-DebugLogLocal "ORCHESTRATOR FATAL: unhandled error in crawl loop: $_"
        Write-MapperUiEvent -Level fail -Source 'crawl' -Text "The crawl stopped on an internal error: $_ (details in the debug log)" `
            -Plain "`n[!] The crawl stopped on an internal error: $_ (details in the debug log)" -PlainColor Red
        $FinalWritten = $true
        try {
            if ($TopologyList.Count -gt 0) {
                Update-ClientIpCorrelationLocal -Topology $TopologyList -Report
                Write-TopologyOutputLocal -Topology $TopologyList -Path $OutputFile -ScanTimestampIso $ScanTimestampIso
                Write-MapperUiEvent -Level warn -Source 'crawl' -Text "The $($TopologyList.Count) device(s) scanned before the error were saved to $OutputFile." `
                    -Plain "[!] The $($TopologyList.Count) device(s) scanned before the error were saved to $OutputFile." -PlainColor Yellow
            }
        } catch {
            Write-DebugLogLocal "ORCHESTRATOR FATAL: emergency salvage write also failed: $_"
        }
        $ProgressTable.ActiveJobs = 0
        $ProgressTable.QueueDepth = $Queue.Count
        $ProgressTable.Done = $true
        throw
    }
    finally {
        # An interrupted crawl reaches here with jobs still in $Jobs - stop and reap them the same way.
        foreach ($LiveJob in $Jobs) {
            try {
                $StopHandle = $LiveJob.PS.BeginStop($null, $null)
                $PendingDisposal.Add([PSCustomObject]@{ PS = $LiveJob.PS; Async = $StopHandle })
            } catch { try { $LiveJob.PS.Dispose() } catch {} }
            Stop-JunosOrphanProcessesLocal -TargetIP $LiveJob.IP -SinceTime $LiveJob.StartTime.AddSeconds(-2) -DebugLogPath $DebugLogPath
        }
        $Jobs.Clear()

        # Interrupted (Ctrl+C): keep what was scanned since the last periodic write. CrawlInfo.TotalSeconds
        # stays unset, so the file still reads as an unfinished crawl (QuickCheck, warm start).
        if (-not $FinalWritten) {
            try {
                if ($TopologyList.Count -gt 0) {
                    Write-DebugLogLocal "ORCHESTRATOR: crawl interrupted - saving the $($TopologyList.Count) device(s) scanned so far."
                    Update-ClientIpCorrelationLocal -Topology $TopologyList
                    Write-TopologyOutputLocal -Topology $TopologyList -Path $OutputFile -ScanTimestampIso $ScanTimestampIso
                }
            } catch {
                Write-DebugLogLocal "ORCHESTRATOR: interrupted-crawl save failed: $_"
            }
            try { $ProgressTable.ActiveJobs = 0; $ProgressTable.Done = $true } catch {}
        }

        # The normal-exit path drains this, but a re-throw from the catch above skips that.
        $AbandonedPipelines += Complete-PendingDisposalsLocal -OnlyCompleted:$false

        # Close() blocks on a wedged runspace as long as Dispose() does, so close asynchronously, wait
        # the same bounded window, and abandon the pool if it hasn't finished.
        try {
            $CloseHandle = $RunspacePool.BeginClose($null, $null)
            # No wait when the drain already gave up: the same wedged runspace is what the close awaits.
            $CloseClock = [System.Diagnostics.Stopwatch]::StartNew()
            while (-not $CloseHandle.IsCompleted -and $AbandonedPipelines -eq 0 -and $CloseClock.Elapsed.TotalSeconds -lt $FinalDrainSeconds) { [System.Threading.Thread]::Sleep(100) }
            if ($CloseHandle.IsCompleted) {
                $RunspacePool.EndClose($CloseHandle)
                $RunspacePool.Dispose()
            } else {
                Write-DebugLogLocal "ORCHESTRATOR: runspace pool still closing after $($FinalDrainSeconds)s - abandoned rather than blocking on Close()."
            }
        } catch {
            Write-DebugLogLocal "ORCHESTRATOR: runspace pool close failed: $_"
        }
    }
}

# The quick check (status refresh between crawls) - same loader, so every crawl entry point has it.
. (Join-Path $PSScriptRoot "QuickCheck.ps1")

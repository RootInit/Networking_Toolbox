# Per-device PoE hints for the crawl: what the previous snapshot says about each device's model and
# PoE answers, so the worker can leave "show poe interface" out of the batch on a switch with no PoE
# hardware. The decision itself is Resolve-JunosPoeHint (JunosParsers.ps1); this file only finds and
# reads the snapshot. Dot-sourced by FleetCrawl.ps1 (CLI crawl, and the web scan's runspace) and by
# the web rescan's runspace.
#
# Everything here is best-effort: a missing or unreadable snapshot means "no hints",
# and with no hint the worker sends the command exactly as before.

. (Join-Path $PSScriptRoot "FileHelpers.ps1")
. (Join-Path $PSScriptRoot "JunosParsers.ps1")

# Windows PowerShell 5.1's ConvertFrom-Json is slow and size-limited on a fleet snapshot, so 5.1 uses
# JavaScriptSerializer directly (the same choice AgentExport.ps1 makes); pwsh 7 uses -AsHashtable.
function ConvertFrom-JunosPoeHintJson {
    param([Parameter(Mandatory = $true)][string]$Text)
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        try { return (ConvertFrom-Json -InputObject $Text -AsHashtable) } catch { return (ConvertFrom-Json -InputObject $Text) }
    }
    Add-Type -AssemblyName System.Web.Extensions
    $Serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $Serializer.MaxJsonLength = [int]::MaxValue
    $Serializer.RecursionLimit = 1000
    return $Serializer.DeserializeObject($Text)
}

# The snapshot files in -SnapshotDir, newest first, never a crawl's in-progress .tmp file. Whether each
# is finished is decided by Get-JunosPoeHintTable, which has to parse it. A quick check's
# NetworkMap_<stamp>_quick.json counts: it carries the configuration, commit record, LastFullAt and
# everything else a warm crawl reuses unchanged from the crawl it was built on (lib\QuickCheck.ps1),
# with fresher port state.
function Get-JunosPoeHintSnapshotFiles {
    param([string]$SnapshotDir)
    if ([string]::IsNullOrWhiteSpace($SnapshotDir) -or -not (Test-Path -LiteralPath $SnapshotDir -PathType Container)) { return @() }
    $Files = @(Get-ChildItem -LiteralPath $SnapshotDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^NetworkMap_\d{4}-\d{2}-\d{2}_\d{6}(_quick)?\.json$' })
    # The timestamp in the name orders them; LastWriteTime breaks ties.
    return @($Files | Sort-Object -Property @{ Expression = { $_.Name.Substring(11, 17) }; Descending = $true }, @{ Expression = 'LastWriteTimeUtc'; Descending = $true })
}

# Reads and parses one snapshot file.
function Read-JunosPoeHintSnapshot {
    param([string]$Path)
    $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $Path), [System.Text.Encoding]::UTF8)
    return (ConvertFrom-JunosPoeHintJson -Text $Text)
}

# The hint table from one snapshot file:
#   Records - DeviceIP -> ConvertTo-JunosPoeHintRecord (models, HadPoeData, Evidence)
#   Lldp    - management IP -> the LLDP System Descriptions other switches saw for it
#   Devices - DeviceIP -> @{ ScanStatus; Commit; Configuration } for the crawl's warm start and
#             configuration reuse (Configuration only with -IncludeConfig)
#   DeviceOrder - the DeviceIPs in snapshot order
#   CrawlInfo - the snapshot's crawl metadata (mode, last full crawl), or $null
#   File / Error - what was read, or why nothing was
function Get-JunosPoeHintTable {
    param(
        [string]$SnapshotDir,
        # Read the snapshot through this file rather than the newest in -SnapshotDir (tests).
        [string]$Path,
        # Keep each device's configuration text in Devices (for reuse when its commit is unchanged).
        [switch]$IncludeConfig
    )

    $Table = @{ Records = @{}; Lldp = @{}; Devices = @{}; DeviceOrder = [System.Collections.Generic.List[string]]::new(); CrawlInfo = $null; File = $null; Error = $null }
    try {
        $Parsed = $null
        if ($Path) {
            $Parsed = Read-JunosPoeHintSnapshot -Path $Path
        } else {
            # The newest FINISHED snapshot (CrawlInfo.TotalSeconds is written only by a crawl's final
            # write, as lib\QuickCheck.ps1 also checks): a crawl still running, or one stopped by Ctrl+C
            # or a task time limit, would seed a warm crawl with only part of the fleet. A few files are
            # tried; when none is finished (e.g. snapshots older than TotalSeconds) the newest is used.
            $Files = @(Get-JunosPoeHintSnapshotFiles -SnapshotDir $SnapshotDir)
            if ($Files.Count -eq 0) { $Table.Error = 'no previous snapshot'; return $Table }
            foreach ($F in @($Files | Select-Object -First 4)) {
                try { $Candidate = Read-JunosPoeHintSnapshot -Path $F.FullName } catch { continue }
                $Info = Get-JunosPoeHintField $Candidate 'CrawlInfo'
                if ($null -ne $Info -and $null -ne (Get-JunosPoeHintField $Info 'TotalSeconds')) { $Parsed = $Candidate; $Path = $F.FullName; break }
                $Candidate = $null
            }
            if (-not $Path) {
                $Path = $Files[0].FullName
                $Parsed = Read-JunosPoeHintSnapshot -Path $Path
            }
        }
        $Table.File = Split-Path -Leaf $Path
        $Table.CrawlInfo = Get-JunosPoeHintField $Parsed 'CrawlInfo'
        $Topology = Get-JunosPoeHintField $Parsed 'Topology'
        foreach ($Node in @($Topology)) {
            if ($null -eq $Node) { continue }
            $Ip = [string](Get-JunosPoeHintField $Node 'DeviceIP')
            if ($Ip) {
                if (-not $Table.Devices.ContainsKey($Ip)) { $Table.DeviceOrder.Add($Ip) }
                $Config = $null
                if ($IncludeConfig -and [string](Get-JunosPoeHintField $Node 'ConfigSource')) { $Config = [string](Get-JunosPoeHintField $Node 'Configuration') }
                $Table.Devices[$Ip] = @{ ScanStatus = [string](Get-JunosPoeHintField $Node 'ScanStatus'); Commit = (Get-JunosPoeHintField $Node 'CommitInfo'); Configuration = $Config }
                $Record = ConvertTo-JunosPoeHintRecord -Node $Node
                # A placeholder (the device never answered) says nothing; keep any earlier real record.
                if (@($Record.Models).Count -gt 0 -or $Record.HadPoeData -or $Record.Evidence) { $Table.Records[$Ip] = $Record }
            }
            foreach ($Neigh in @(Get-JunosPoeHintField $Node 'Neighbors')) {
                $NIp = [string](Get-JunosPoeHintField $Neigh 'ManagementIP')
                $Desc = [string](Get-JunosPoeHintField $Neigh 'Description')
                if (-not $NIp -or $NIp -eq 'Unknown' -or -not $Desc -or $Desc -eq 'Unknown') { continue }
                Add-JunosPoeHintLldp -Lldp $Table.Lldp -IP $NIp -Description $Desc
            }
        }
    } catch {
        # Never fatal: the crawl simply runs without hints.
        $Table.Records = @{}; $Table.Lldp = @{}; $Table.Devices = @{}; $Table.DeviceOrder.Clear(); $Table.CrawlInfo = $null
        $Table.Error = "could not read the previous snapshot: $($_.Exception.Message)"
    }
    return $Table
}

function Add-JunosPoeHintLldp {
    param([hashtable]$Lldp, [string]$IP, [string]$Description)
    if (-not $IP -or [string]::IsNullOrWhiteSpace($Description) -or $Description -eq 'Unknown') { return }
    if (-not $Lldp.ContainsKey($IP)) { $Lldp[$IP] = [System.Collections.Generic.List[string]]::new() }
    if (-not $Lldp[$IP].Contains($Description)) { $Lldp[$IP].Add($Description) }
}

# The -PoeHint for one device. -Previous, when given, overrides the table's record (the crawl passes
# an earlier attempt's node when retrying); -LiveLldp holds descriptions seen during this crawl.
function Get-JunosPoeHintForDevice {
    param(
        [Parameter(Mandatory = $true)][string]$IP,
        [AllowNull()]$Table,
        [AllowNull()]$Previous,
        [AllowNull()][hashtable]$LiveLldp
    )
    $Record = $null
    if ($null -ne $Previous) {
        $Record = ConvertTo-JunosPoeHintRecord -Node $Previous
        if (@($Record.Models).Count -eq 0 -and -not $Record.HadPoeData -and -not $Record.Evidence) { $Record = $null }
    }
    if (-not $Record -and $Table -and $Table.Records.ContainsKey($IP)) { $Record = $Table.Records[$IP] }
    $Descs = [System.Collections.Generic.List[string]]::new()
    if ($LiveLldp -and $LiveLldp.ContainsKey($IP)) { foreach ($D in $LiveLldp[$IP]) { if (-not $Descs.Contains($D)) { $Descs.Add($D) } } }
    if ($Table -and $Table.Lldp.ContainsKey($IP)) { foreach ($D in $Table.Lldp[$IP]) { if (-not $Descs.Contains($D)) { $Descs.Add($D) } } }
    return Resolve-JunosPoeHint -Previous $Record -LldpDescriptions @($Descs.ToArray())
}

# Whether a worker script declares a parameter. Test fakes may not, and binding an unknown parameter
# fails the whole job.
function Test-JunosWorkerTakesParameter {
    param([string]$WorkerPath, [string]$Name)
    try {
        $Cmd = Get-Command -Name $WorkerPath -ErrorAction Stop
        return [bool]($Cmd.Parameters -and $Cmd.Parameters.ContainsKey($Name))
    } catch { return $false }
}

function Test-JunosWorkerTakesPoeHint {
    param([string]$WorkerPath)
    return Test-JunosWorkerTakesParameter -WorkerPath $WorkerPath -Name 'PoeHint'
}

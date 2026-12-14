# Per-device PoE hints for the crawl: what the previous snapshot says about each device's model and
# PoE answers, so the worker can leave "show poe interface" out of the batch on a switch with no PoE
# hardware. The decision itself is Resolve-JunosPoeHint (JunosParsers.ps1); this file only finds and
# reads the snapshot. Dot-sourced by FleetCrawl.ps1 (CLI crawl, and the web scan's runspace) and by
# the web rescan's runspace.
#
# Everything here is best-effort: a missing, unreadable or undecryptable snapshot means "no hints",
# and with no hint the worker sends the command exactly as before.

. (Join-Path $PSScriptRoot "TopologyCrypto.ps1")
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

# The newest finished snapshot in -SnapshotDir (never a crawl's in-progress .tmp file), or $null.
function Get-JunosPoeHintSnapshotFile {
    param([string]$SnapshotDir)
    if ([string]::IsNullOrWhiteSpace($SnapshotDir) -or -not (Test-Path -LiteralPath $SnapshotDir -PathType Container)) { return $null }
    $Files = @(Get-ChildItem -LiteralPath $SnapshotDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^NetworkMap_\d{4}-\d{2}-\d{2}_\d{6}\.json(\.enc)?$' })
    if ($Files.Count -eq 0) { return $null }
    # The timestamp in the name orders them; LastWriteTime breaks ties.
    return @($Files | Sort-Object -Property @{ Expression = { $_.Name.Substring(11, 17) }; Descending = $true }, @{ Expression = 'LastWriteTimeUtc'; Descending = $true })[0]
}

# The hint table from one snapshot file:
#   Records - DeviceIP -> ConvertTo-JunosPoeHintRecord (models, HadPoeData, Evidence)
#   Lldp    - management IP -> the LLDP System Descriptions other switches saw for it
#   File / Error - what was read, or why nothing was
# -Password is the snapshot password; only needed for an encrypted (.json.enc) snapshot.
function Get-JunosPoeHintTable {
    param(
        [string]$SnapshotDir,
        [AllowNull()][AllowEmptyString()][string]$Password,
        # Read the snapshot through this file rather than the newest in -SnapshotDir (tests).
        [string]$Path
    )

    $Table = @{ Records = @{}; Lldp = @{}; File = $null; Error = $null }
    try {
        if (-not $Path) {
            $File = Get-JunosPoeHintSnapshotFile -SnapshotDir $SnapshotDir
            if (-not $File) { $Table.Error = 'no previous snapshot'; return $Table }
            $Path = $File.FullName
        }
        $Table.File = Split-Path -Leaf $Path
        $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $Path), [System.Text.Encoding]::UTF8)
        $Parsed = ConvertFrom-JunosPoeHintJson -Text $Text
        $Text = $null
        $Format = Get-JunosPoeHintField $Parsed 'format'
        if ($Format -is [string] -and $Format -match '^PSNetworkMapper-Encrypted') {
            if ([string]::IsNullOrEmpty($Password)) { $Table.Error = 'previous snapshot is encrypted and no snapshot password is available'; return $Table }
            # Unprotect-TopologyPayload reads the envelope's fields as properties.
            $Envelope = if ($Parsed -is [System.Collections.IDictionary]) { New-Object PSObject -Property $Parsed } else { $Parsed }
            $Plain = Unprotect-TopologyPayload -Envelope $Envelope -Password $Password -ExpectedFormats @('PSNetworkMapper-EncryptedTopology')
            $Parsed = $null
            $Parsed = ConvertFrom-JunosPoeHintJson -Text $Plain
            $Plain = $null
        }
        $Topology = Get-JunosPoeHintField $Parsed 'Topology'
        if ($null -eq $Topology -and $Parsed -is [System.Collections.IEnumerable] -and $Parsed -isnot [System.Collections.IDictionary]) { $Topology = $Parsed }
        foreach ($Node in @($Topology)) {
            if ($null -eq $Node) { continue }
            $Ip = [string](Get-JunosPoeHintField $Node 'DeviceIP')
            if ($Ip) {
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
        $Table.Records = @{}; $Table.Lldp = @{}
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

# Whether a worker script declares -PoeHint. Test fakes and older workers do not, and binding an
# unknown parameter fails the whole job.
function Test-JunosWorkerTakesPoeHint {
    param([string]$WorkerPath)
    try {
        $Cmd = Get-Command -Name $WorkerPath -ErrorAction Stop
        return [bool]($Cmd.Parameters -and $Cmd.Parameters.ContainsKey('PoeHint'))
    } catch { return $false }
}

# "Anonymize logs" (Settings > Logs & privacy; Configuration.json settings.anonymizeLogs, off by
# default). When it is on, every log line and every AI-facing report the mapper writes is anonymized
# BEFORE it reaches the disk, with lib\LogAnonymizer.ps1 and ONE pseudonym map per install, so the same
# IP or host name is the same token in every file and every run (198.18.4.1, sw-0003, host-0012).
#
# What is covered (README "Anonymize logs"):
#   logs     Mapper_Debug.log, Network_Maps\ScanNetwork_Debug.log, Network_Maps\QuickCheck_Debug.log
#            (every writer goes through Add-JunosLogText, lib\SshHelpers.ps1, which calls
#            ConvertTo-MapperPrivateLogLines here), RawDumps\Raw_<ip>.txt / RawErr_<ip>.txt (-Log, the
#            file name too) and UnattendedLogs\Run_*.log / QuickRun_*.log.
#   reports  AgentContext.md, AgentDumps\dump_*.json and change_*.json, FieldCheck_*.md (only the
#            anonymized copy is written) and ChangeReport_*.md - each written only when the leak check
#            (Test-AnonymizedOutput) finds nothing; otherwise it is not written at all.
#   real     snapshots (NetworkMap_*.json), ChangeReport_*.json (the viewer's Change history),
#            ChangeLog\changes.jsonl (the change audit trail the console reads back), Configuration.json
#            and the console output on screen: the operator's own tools need the real names.
#
# The map: <project>\LogPseudonyms\LogPseudonyms.anon-map.jsonl - one JSON object per line, append-only:
# a header, then {"category","pseudonym","real"} entries in the order they were handed out, and
# {"seeded":"NetworkMap_<time>.json"} for each snapshot whose names were registered. It is the only
# way back from a token to the real value, so it is created readable by the current user only (Windows
# ACL), is gitignored, is never listed by the Logs panel (/api/logs) and is refused as an input by
# every export (Test-LogAnonMapFile, lib\LogAnonymizer.ps1).
#
# Many writers share it: the web server, the crawl's runspace and every worker runspace in this process,
# and a scheduled run in another process. One named mutex per map file serialises them; each process
# keeps the map it has read in AppDomain data and reads only the lines added since (the file only grows),
# so a token handed out anywhere is the token everywhere. Which file (if any) is active travels in the
# process environment ($env:PSNM_ANONYMIZE_LOGS_MAP), which every runspace of the process and every child
# process sees.
#
# Fail closed: a log line that cannot be anonymized (the engine did not load, the map stayed locked) is
# replaced by a "[... withheld ...]" line, never written as it was.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&.

$script:MapperLogPrivacyEnvName = 'PSNM_ANONYMIZE_LOGS_MAP'
$script:MapperLogPrivacyDirName = 'LogPseudonyms'
$script:MapperLogPrivacyFileName = 'LogPseudonyms.anon-map.jsonl'
$script:MapperLogPrivacyFormat = 'PSNetworkMapper-LogPseudonyms'
# How long a log writer waits for the map before it withholds its lines.
$script:MapperLogPrivacyWaitMs = 60000
# The sweep re-anonymizes a log in pieces of about this many characters, releasing the map between them.
$script:MapperLogPrivacySweepChunk = 262144
# A seed registers a snapshot's values this many at a time per hold of the map's lock.
$script:MapperLogPrivacySeedBatch = 4000

# ------------------------------------------------------------------------------------------------
# The setting and the active map
# ------------------------------------------------------------------------------------------------

function Get-MapperLogPrivacyMapPath {
    param([Parameter(Mandatory = $true)][string]$ProjectRoot)
    return (Join-Path (Join-Path $ProjectRoot $script:MapperLogPrivacyDirName) $script:MapperLogPrivacyFileName)
}

# The map file in use in this process, or '' when "Anonymize logs" is off.
function Get-MapperLogPrivacyActivePath {
    $P = [System.Environment]::GetEnvironmentVariable($script:MapperLogPrivacyEnvName)
    if ($P) { return [string]$P }
    return ''
}

function Test-MapperLogPrivacyEnabled {
    return [bool](Get-MapperLogPrivacyActivePath)
}

# settings.anonymizeLogs from a parsed Configuration.json "settings" object (PSCustomObject or
# dictionary). Only a JSON true turns it on; absent, null or anything else is off.
function Get-MapperAnonymizeLogsSetting {
    param($Settings)
    if ($null -eq $Settings) { return $false }
    $V = $null
    if ($Settings -is [System.Collections.IDictionary]) {
        if ($Settings.Contains('anonymizeLogs')) { $V = $Settings['anonymizeLogs'] }
    } elseif ($Settings.PSObject.Properties['anonymizeLogs']) {
        $V = $Settings.anonymizeLogs
    }
    return ($V -is [bool] -and $V)
}

function Read-MapperAnonymizeLogsSetting {
    param([string]$ConfigPath)
    if (-not $ConfigPath -or -not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { return $false }
    try {
        $Parsed = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
        return (Get-MapperAnonymizeLogsSetting $Parsed.settings)
    } catch { return $false }
}

# Creates the map file (header line only) when missing, readable by the current user only.
function Initialize-MapperLogPrivacyFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-Path -LiteralPath $Path -PathType Leaf) { return }
    $Dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
    $Full = Resolve-PathForDotNetIo -Path $Path
    # Created empty and locked down before anything real is written into it.
    [System.IO.File]::WriteAllText($Full, '')
    if ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) { Protect-JunosSensitiveFileAcl -Path $Full }
    $Header = '{"format":"' + $script:MapperLogPrivacyFormat + '","warning":"DO NOT UPLOAD OR SHARE THIS FILE. It maps every token in the anonymized logs back to the real host name, IP, MAC, serial and user."}' + "`n"
    [System.IO.File]::AppendAllText($Full, $Header, (New-Object System.Text.UTF8Encoding($false)))
}

# Turns "Anonymize logs" on or off for this process (and the runspaces and child processes it starts).
# Returns the map path when on, else $null.
function Set-MapperLogPrivacy {
    param([Parameter(Mandatory = $true)][string]$ProjectRoot, [bool]$Enabled)
    if (-not $Enabled) {
        [System.Environment]::SetEnvironmentVariable($script:MapperLogPrivacyEnvName, $null)
        return $null
    }
    $Path = [System.IO.Path]::GetFullPath((Get-MapperLogPrivacyMapPath -ProjectRoot $ProjectRoot))
    Initialize-MapperLogPrivacyFile -Path $Path
    [System.Environment]::SetEnvironmentVariable($script:MapperLogPrivacyEnvName, $Path)
    return $Path
}

# ------------------------------------------------------------------------------------------------
# The shared map: AppDomain state, the named mutex, incremental reads and appends
# ------------------------------------------------------------------------------------------------

function Get-MapperLogPrivacyState {
    param([Parameter(Mandatory = $true)][string]$Path)
    $Key = 'PSNM.LogPrivacy|' + $Path.ToUpperInvariant()
    $S = [System.AppDomain]::CurrentDomain.GetData($Key)
    if ($null -eq $S) {
        # Known: values a seed already handled in this process (Register-LogAnonSnapshotValues).
        # FillPending: seeds running in the background (Start-MapperLogPrivacyFillJob); DirtyLogs: each log
        # written meanwhile -> the offset its first such line starts at (the seed's post-check).
        $S = [hashtable]::Synchronized(@{ Path = $Path; Map = $null; Offset = [long]0; Persisted = 0; Seeded = $null; Known = $null
            FillPending = 0; DirtyLogs = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::OrdinalIgnoreCase) })
        [System.AppDomain]::CurrentDomain.SetData($Key, $S)
    }
    return $S
}

function Get-MapperLogPrivacyMutexName {
    param([string]$Path)
    # Same hashing as the log mutexes (lib\SshHelpers.ps1), on a name no log file can have.
    return (Get-JunosLogMutexName -Path ($Path + '|pseudonym-map')).Replace('JunosMapperLog_', 'JunosMapperAnonMap_')
}

# Runs -Script with the map file's mutex held and the shared state synced with the file; appends what
# -Script added to the map. Throws when the mutex is not had within -TimeoutMs. -StateOnly: for a
# -Script that touches the state's counters only, the map is not read in (startup does not wait for it).
function Invoke-MapperLogPrivacyLocked {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][scriptblock]$Script, [int]$TimeoutMs = $script:MapperLogPrivacyWaitMs, [switch]$StateOnly)
    $Mutex = New-Object System.Threading.Mutex($false, (Get-MapperLogPrivacyMutexName -Path $Path))
    $Acquired = $false
    try {
        try { $Acquired = $Mutex.WaitOne($TimeoutMs) } catch [System.Threading.AbandonedMutexException] { $Acquired = $true }
        if (-not $Acquired) { throw "the pseudonym map stayed locked for $([int]($TimeoutMs / 1000)) s" }
        $State = Get-MapperLogPrivacyState -Path $Path
        if (-not $StateOnly) { Sync-MapperLogPrivacyMap -State $State }
        try {
            return (& $Script $State)
        } finally {
            Save-MapperLogPrivacyNewEntries -State $State
        }
    } finally {
        if ($Acquired) { try { $Mutex.ReleaseMutex() } catch {} }
        $Mutex.Dispose()
    }
}

# Parses JSONL text into objects; a torn or unreadable line is skipped.
function ConvertFrom-MapperLogPrivacyLines {
    param([string]$Text)
    $Out = [System.Collections.Generic.List[object]]::new()
    $Lines = @($Text.Split("`n") | Where-Object { $_.Trim().StartsWith('{') })
    if ($Lines.Count -eq 0) { return , $Out.ToArray() }
    $Parsed = $null
    try { $Parsed = ('[' + ($Lines -join ',') + ']') | ConvertFrom-Json } catch { $Parsed = $null }
    if ($null -eq $Parsed) {
        $Parsed = foreach ($L in $Lines) { try { $L | ConvertFrom-Json } catch {} }
    }
    foreach ($P in @($Parsed)) { if ($null -ne $P) { $Out.Add($P) } }
    return , $Out.ToArray()
}

# Under the lock: brings the shared map up to date with the file (only the bytes added since the last
# read). A file that shrank or vanished was replaced: the map starts over from it.
function Sync-MapperLogPrivacyMap {
    param([Parameter(Mandatory = $true)]$State)
    $Path = $State.Path
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Initialize-MapperLogPrivacyFile -Path $Path }
    $Len = (New-Object System.IO.FileInfo($Path)).Length
    if ($null -eq $State.Map -or $Len -lt $State.Offset) {
        $State.Map = New-LogPseudonymMap
        $State.Offset = [long]0
        $State.Persisted = 0
        $State.Seeded = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $State.Known = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    }
    if ($Len -le $State.Offset) { return }
    $Fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        [void]$Fs.Seek($State.Offset, [System.IO.SeekOrigin]::Begin)
        $Buf = New-Object byte[] ([int]($Len - $State.Offset))
        $Read = 0
        while ($Read -lt $Buf.Length) { $N = $Fs.Read($Buf, $Read, $Buf.Length - $Read); if ($N -le 0) { break }; $Read += $N }
    } finally { $Fs.Dispose() }
    # Only whole lines: a line is complete once its newline is there.
    $Last = [Array]::LastIndexOf($Buf, [byte]10, $Read - 1)
    if ($Last -lt 0) { return }
    $Text = [System.Text.Encoding]::UTF8.GetString($Buf, 0, $Last + 1)
    $Entries = [System.Collections.Generic.List[object]]::new()
    foreach ($O in (ConvertFrom-MapperLogPrivacyLines -Text $Text)) {
        if ($O.PSObject.Properties['seeded'] -and $O.seeded) { [void]$State.Seeded.Add([string]$O.seeded); continue }
        if ($O.PSObject.Properties['category']) { $Entries.Add($O) }
    }
    if ($Entries.Count -gt 0) { Import-LogPseudonymMap -Map $State.Map -Entries $Entries.ToArray() }
    $State.Offset += ($Last + 1)
    $State.Persisted = $State.Map.Entries.Count
}

function ConvertTo-MapperLogPrivacyJsonLine {
    param([hashtable]$Fields)
    $Parts = foreach ($K in @($Fields.Keys | Sort-Object)) { '"' + $K + '":"' + (ConvertTo-LogAnonJsonEscaped ([string]$Fields[$K])) + '"' }
    return '{' + ($Parts -join ',') + '}'
}

function Add-MapperLogPrivacyFileText {
    param([Parameter(Mandatory = $true)]$State, [string]$Text)
    $Bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text)
    $Fs = [System.IO.FileStream]::new($State.Path, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
    try { $Fs.Write($Bytes, 0, $Bytes.Length) } finally { $Fs.Dispose() }
    $State.Offset += $Bytes.Length
}

# Under the lock: appends the entries handed out since the last save.
function Save-MapperLogPrivacyNewEntries {
    param([Parameter(Mandatory = $true)]$State)
    $Map = $State.Map
    if ($null -eq $Map -or $Map.Entries.Count -le $State.Persisted) { return }
    $Sb = [System.Text.StringBuilder]::new()
    for ($I = $State.Persisted; $I -lt $Map.Entries.Count; $I++) {
        $E = $Map.Entries[$I]
        # The same line ConvertTo-MapperLogPrivacyJsonLine writes (keys sorted), built without a sort per entry.
        [void]$Sb.Append('{"category":"').Append((ConvertTo-LogAnonJsonEscaped ([string]$E.category))).Append('","pseudonym":"').Append((ConvertTo-LogAnonJsonEscaped ([string]$E.pseudonym))).Append('","real":"').Append((ConvertTo-LogAnonJsonEscaped ([string]$E.real))).Append("`"}`n")
    }
    Add-MapperLogPrivacyFileText -State $State -Text $Sb.ToString()
    $State.Persisted = $Map.Entries.Count
}

# Every entry of a map file (for an export that starts from it). Reads complete lines only.
function Read-MapperLogPrivacyEntries {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    $Fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try { $Sr = [System.IO.StreamReader]::new($Fs, [System.Text.Encoding]::UTF8); try { $Text = $Sr.ReadToEnd() } finally { $Sr.Dispose() } } finally { $Fs.Dispose() }
    $Cut = $Text.LastIndexOf("`n")
    if ($Cut -lt 0) { return @() }
    # Assigned first: the function returns its array as one object, which a pipeline would not unroll.
    $All = ConvertFrom-MapperLogPrivacyLines -Text $Text.Substring(0, $Cut + 1)
    return @($All | Where-Object { $_.PSObject.Properties['category'] })
}

# ------------------------------------------------------------------------------------------------
# Anonymizing text, lines and files
# ------------------------------------------------------------------------------------------------

function Get-MapperLogPrivacyPathOrThrow {
    param([string]$Path)
    if (-not $Path) { $Path = Get-MapperLogPrivacyActivePath }
    if (-not $Path) { throw 'log anonymization is not on' }
    if (-not (Get-Command -Name ConvertTo-AnonymizedText -ErrorAction SilentlyContinue)) { throw 'the log anonymizer (lib\LogAnonymizer.ps1) is not loaded' }
    return $Path
}

# Anonymizes -Text with the install's map. Throws when it cannot (never returns the text unchanged).
# -LogPath / -LogOffset: the log the text is about to be written to, and where in it. While a seed runs
# in the background (Start-MapperLogPrivacyFillJob) the map does not know every name yet: the log is
# noted from that offset on, and the seed re-anonymizes that part once it is done (its post-check).
function ConvertTo-MapperPrivateText {
    param([AllowNull()][AllowEmptyString()][string]$Text, [string]$Path, [string[]]$SecretValues, [int]$TimeoutMs = $script:MapperLogPrivacyWaitMs, [string]$LogPath, [long]$LogOffset = 0)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $Path = Get-MapperLogPrivacyPathOrThrow $Path
    $Opt = @{ SecretValues = @($SecretValues | Where-Object { $_ }) }
    return (Invoke-MapperLogPrivacyLocked -Path $Path -TimeoutMs $TimeoutMs -Script {
        param($State)
        if ($LogPath -and $State.FillPending -gt 0) {
            $From = [long]0
            if (-not $State.DirtyLogs.TryGetValue($LogPath, [ref]$From) -or $LogOffset -lt $From) { $State.DirtyLogs[$LogPath] = $LogOffset }
        }
        ConvertTo-AnonymizedText -Text $Text -Map $State.Map -Options $Opt
    })
}

# Add-JunosLogText's hook: the lines as they may be written to -Path at -Offset (Add-JunosLogText calls
# it holding the log's mutex, so nothing else lands in between). Never throws; a line that cannot be
# anonymized is withheld, with a note saying why.
function ConvertTo-MapperPrivateLogLines {
    param([AllowNull()][AllowEmptyCollection()][string[]]$Lines, [string]$Path, [long]$Offset = 0)
    if ($null -eq $Lines -or $Lines.Count -eq 0) { return , @() }
    try {
        $Safe = ConvertTo-MapperPrivateText -Text ($Lines -join "`n") -LogPath $Path -LogOffset $Offset
        return , ([string[]]$Safe.Split("`n"))
    } catch {
        $Why = ([string]$_.Exception.Message) -replace '[\r\n]+', ' '
        if ($Why.Length -gt 160) { $Why = $Why.Substring(0, 160) }
        return , @("[$([DateTime]::Now.ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture))] [$($Lines.Count) log line(s) withheld: Anonymize logs is on and they could not be anonymized ($Why)]")
    }
}

# A copy of the parts of the map the leak check reads, taken under the lock, so the check itself (slow
# on a big map) runs without holding up the log writers.
function Copy-MapperLogPrivacyCheckMap {
    param([Parameter(Mandatory = $true)]$Map)
    $Cmp = [System.StringComparer]::OrdinalIgnoreCase
    $C = New-LogPseudonymMap
    foreach ($K in $Map.Forward.Keys) { $C.Forward[$K] = $Map.Forward[$K] }
    foreach ($K in $Map.Literals.Keys) { $C.Literals[$K] = $Map.Literals[$K] }
    $C.Issued.UnionWith($Map.Issued)
    $C.RealSubnets.UnionWith($Map.RealSubnets)
    return $C
}

# The leak check (Test-AnonymizedOutput) of anonymized texts against the install's map.
function Test-MapperPrivateText {
    param([Parameter(Mandatory = $true)][hashtable]$Texts, [string]$Path, [string[]]$SecretValues)
    $Path = Get-MapperLogPrivacyPathOrThrow $Path
    $Copy = Invoke-MapperLogPrivacyLocked -Path $Path -Script { param($State) Copy-MapperLogPrivacyCheckMap -Map $State.Map }
    return (Test-AnonymizedOutput -Map $Copy -Texts $Texts -SecretValues @($SecretValues | Where-Object { $_ }))
}

# A file name with its real parts (Raw_10.1.2.3.txt, FieldCheck_core-sw1_...) anonymized and reduced
# to characters safe on every file system.
function ConvertTo-MapperPrivateFileName {
    param([Parameter(Mandatory = $true)][string]$Name, [string]$Path)
    $Safe = ConvertTo-MapperPrivateText -Text $Name -Path $Path
    return ($Safe -replace '[^A-Za-z0-9._-]', '_')
}

# Writes an AI-facing report already anonymized: the text is anonymized, leak-checked, and written only
# when the check finds nothing (UTF-8 without BOM, atomically). Throws otherwise, writing nothing.
# Returns @{ Path; Leaks }.
function Write-MapperPrivateFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [AllowEmptyString()][string]$Text,
        [string[]]$SecretValues,
        [string]$MapPath
    )
    # A report is not swept afterwards like a log: it waits for a seed running in the background.
    [void](Wait-MapperLogPrivacyFill -Path $MapPath)
    $Safe = ConvertTo-MapperPrivateText -Text $Text -Path $MapPath -SecretValues $SecretValues
    $Leaf = [System.IO.Path]::GetFileName($Path)
    $Leaks = Test-MapperPrivateText -Texts @{ $Leaf = $Safe } -Path $MapPath -SecretValues $SecretValues
    if ([int]$Leaks.Total -gt 0) {
        $Cats = (@($Leaks.ByCategory.Keys | Sort-Object | ForEach-Object { "$_=$($Leaks.ByCategory[$_])" }) -join ', ')
        throw "Anonymize logs is on and the leak check of $Leaf found $($Leaks.Total) value(s) that were not anonymized ($Cats), so it was not written"
    }
    $Dir = Split-Path -Parent $Path
    if ($Dir -and -not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
    $Full = Resolve-PathForDotNetIo -Path $Path
    $Tmp = "$Full.$([guid]::NewGuid().ToString('N').Substring(0, 8)).tmp"
    try {
        [System.IO.File]::WriteAllText($Tmp, [string]$Safe, (New-Object System.Text.UTF8Encoding($false)))
        Move-FileAtomic -SourcePath $Tmp -DestinationPath $Full
    } finally {
        if (Test-Path -LiteralPath $Tmp) { Remove-Item -LiteralPath $Tmp -Force -ErrorAction SilentlyContinue }
    }
    return @{ Path = $Path; Leaks = $Leaks }
}

# ------------------------------------------------------------------------------------------------
# Seeding from a snapshot, and the sweep after a crawl
# ------------------------------------------------------------------------------------------------

# Registers every name the snapshot knows (switches, IPs, MACs, serials, descriptions, users) plus the
# saved locations, the switch login name and this computer's names, once per snapshot file. A crawl
# calls it when it starts (the newest snapshot) and when it has written its own, so free-text mentions
# that no pattern recognizes are replaced too. Returns $true when it registered something new.
#
# Fast on a big fleet (lib\LogAnonymizer.ps1 Get-LogAnonSnapshotValues): the snapshot is read and
# scanned without the lock, each distinct value once; the registration then takes the lock once per
# batch of values and appends each batch to the map file in one write, so log writers wait at most one
# batch. Values this process already handled (State.Known) and values the map holds cost a lookup.
# One seed at a time per map (a second named mutex, also across processes): a crawl that starts while
# the startup seed runs waits for it and then finds the snapshot seeded.
function Update-MapperLogPrivacySeed {
    param([string]$SnapshotPath, $Locations, [string[]]$Usernames, [string]$Path)
    $Path = Get-MapperLogPrivacyPathOrThrow $Path
    $Name = ''
    if ($SnapshotPath) { $Name = [System.IO.Path]::GetFileName($SnapshotPath) }
    $Users = @($Usernames | Where-Object { $_ }) + @([Environment]::UserName | Where-Object { $_ })
    $Hosts = @($env:COMPUTERNAME, $env:USERDOMAIN) | Where-Object { $_ }
    $LocationList = @()
    if ($null -ne $Locations) { $LocationList = @(ConvertTo-AgentLocationList $Locations) }
    $SeedMutex = New-Object System.Threading.Mutex($false, ((Get-MapperLogPrivacyMutexName -Path $Path) + '_seed'))
    $SeedHeld = $false
    try {
        # Not had in time (a seed of a huge snapshot elsewhere): this one runs anyway - registering is idempotent.
        try { $SeedHeld = $SeedMutex.WaitOne(600000) } catch [System.Threading.AbandonedMutexException] { $SeedHeld = $true }
        $Done = Invoke-MapperLogPrivacyLocked -Path $Path -Script {
            param($State)
            $Known = [bool]($Name -and $State.Seeded.Contains($Name))
            # The snapshot is known; saved locations and the login can have changed since, and are cheap.
            # (Otherwise they come after the switches below, which are to be sw-NNNN, not host-NNNN.)
            if ($Known) { Register-LogAnonymizerSeed -Map $State.Map -Topology @() -Locations $LocationList -Usernames $Users -Hostnames $Hosts }
            $Known
        }
        if ($Done) { return $false }
        $Seed = $null
        if ($SnapshotPath -and (Test-Path -LiteralPath $SnapshotPath -PathType Leaf)) {
            $Seed = Get-LogAnonSnapshotValues -Json ([System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $SnapshotPath), [System.Text.Encoding]::UTF8))
        }
        if ($Seed) {
            # Every real /24 first, so no fake /24 handed out later is one the site really uses; then the
            # switches (sw-NNNN in topology order), their configurations, and the rest in batches.
            $Nodes = @(foreach ($N in $Seed.Topology) {
                if ($null -eq $N) { continue }
                [PSCustomObject]@{ Hostname = $N.Hostname; DeviceIP = $N.DeviceIP; Gateway = $N.Gateway; Vlans = $N.Vlans; StackMembers = $N.StackMembers; ChassisInventory = $N.ChassisInventory }
            })
            $Configs = @(foreach ($N in $Seed.Topology) { if ($null -ne $N -and $N.Configuration) { [string]$N.Configuration } })
            [void](Invoke-MapperLogPrivacyLocked -Path $Path -Script {
                param($State)
                $State.Map.RealSubnets.UnionWith($Seed.Subnets)
                Register-LogAnonymizerSeed -Map $State.Map -Topology $Nodes -Locations $LocationList -Usernames $Users -Hostnames $Hosts
            })
            # The configurations (descriptions, SNMP location, login users in set form) and the snapshot
            # without its per-port arrays (scan errors, alarms, commit info) get every pass, about one
            # sweep chunk per lock; the per-port arrays hold only fields, addresses and serials - $Seed.Values.
            $Pieces = [System.Collections.Generic.List[string]]::new()
            foreach ($C in $Configs) { $Pieces.Add($C) }
            $Pruned = [string]$Seed.Pruned
            $Pos = 0
            while ($Pos -lt $Pruned.Length) {
                # Cut between two objects ("},"), never inside a "key":"value" pair the JSON rules read.
                $End = [Math]::Min($Pruned.Length, $Pos + $script:MapperLogPrivacySweepChunk)
                if ($End -lt $Pruned.Length) {
                    $Cut = $Pruned.IndexOf('},', $End, [System.StringComparison]::Ordinal)
                    if ($Cut -lt 0) { $End = $Pruned.Length } else { $End = $Cut + 2 }
                }
                $Pieces.Add($Pruned.Substring($Pos, $End - $Pos))
                $Pos = $End
            }
            $RegOpt = @{ RegisterOnly = $true }
            $At = 0
            while ($At -lt $Pieces.Count) {
                $Batch = [System.Collections.Generic.List[string]]::new()
                $Size = 0
                while ($At -lt $Pieces.Count -and ($Batch.Count -eq 0 -or $Size + $Pieces[$At].Length -le $script:MapperLogPrivacySweepChunk)) {
                    $Batch.Add($Pieces[$At]); $Size += $Pieces[$At].Length; $At++
                }
                $Text = $Batch -join "`n"
                [void](Invoke-MapperLogPrivacyLocked -Path $Path -Script { param($State) [void](ConvertTo-AnonymizedText -Text $Text -Map $State.Map -Options $RegOpt) })
            }
            $Values = $Seed.Values
            for ($At = 0; $At -lt $Values.Count; $At += $script:MapperLogPrivacySeedBatch) {
                [void](Invoke-MapperLogPrivacyLocked -Path $Path -Script {
                    param($State)
                    Register-LogAnonSnapshotValues -Map $State.Map -Values $Values -Start $At -Count $script:MapperLogPrivacySeedBatch -Known $State.Known
                })
            }
        } else {
            [void](Invoke-MapperLogPrivacyLocked -Path $Path -Script {
                param($State)
                Register-LogAnonymizerSeed -Map $State.Map -Topology @() -Locations $LocationList -Usernames $Users -Hostnames $Hosts
            })
        }
        if ($Name) {
            [void](Invoke-MapperLogPrivacyLocked -Path $Path -Script {
                param($State)
                if (-not $State.Seeded.Contains($Name)) {
                    Save-MapperLogPrivacyNewEntries -State $State
                    Add-MapperLogPrivacyFileText -State $State -Text ((ConvertTo-MapperLogPrivacyJsonLine @{ seeded = $Name }) + "`n")
                    [void]$State.Seeded.Add($Name)
                }
            })
        }
        return $true
    } finally {
        if ($SeedHeld) { try { $SeedMutex.ReleaseMutex() } catch {} }
        $SeedMutex.Dispose()
    }
}

# The newest snapshot in -SnapshotDir, seeded unless it already was. Never throws.
function Update-MapperLogPrivacySeedFromNewest {
    param([string]$SnapshotDir, $Locations, [string[]]$Usernames)
    if (-not (Test-MapperLogPrivacyEnabled) -or -not $SnapshotDir) { return $false }
    try {
        $Newest = @(Get-AgentSnapshotFiles -SnapshotDir $SnapshotDir) | Select-Object -First 1
        $P = $null
        if ($Newest) { $P = $Newest.FullName }
        return (Update-MapperLogPrivacySeed -SnapshotPath $P -Locations $Locations -Usernames $Usernames)
    } catch { return $false }
}

# ------------------------------------------------------------------------------------------------
# The seed in the background, and its post-check
# ------------------------------------------------------------------------------------------------

# Starts Invoke-MapperLogPrivacyFill (the newest snapshot's seed) in a background runspace and returns at
# once: on a large fleet the seed takes seconds, and neither startup nor the Save request that turned
# the setting on waits for it. Before it returns, the map's state counts the seed as pending, so every
# log line written from now on is noted for the post-check (ConvertTo-MapperPrivateText). One job at a
# time; a second call while one runs does nothing.
function Start-MapperLogPrivacyFillJob {
    param([string]$SnapshotDir, $Locations, [string[]]$Usernames)
    if ($script:MapperLogPrivacyFillJob) {
        if (-not $script:MapperLogPrivacyFillJob.Handle.IsCompleted) { return }
        try { $script:MapperLogPrivacyFillJob.PS.EndInvoke($script:MapperLogPrivacyFillJob.Handle) | Out-Null } catch {}
        try { $script:MapperLogPrivacyFillJob.PS.Dispose() } catch {}
        try { $script:MapperLogPrivacyFillJob.Runspace.Dispose() } catch {}
        $script:MapperLogPrivacyFillJob = $null
    }
    $Path = Get-MapperLogPrivacyActivePath
    if (-not $SnapshotDir -or -not $Path) { return }
    [void](Invoke-MapperLogPrivacyLocked -Path $Path -StateOnly -Script { param($State) $State.FillPending++ })
    # The lib is loaded by the job itself, not as a startup script: Open() would run that before returning.
    $Runspace = [runspacefactory]::CreateRunspace([System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault())
    $PS = [powershell]::Create().AddScript('param($Lib, $Path, $SnapshotDir, $Locations, $Usernames) . (Join-Path $Lib ''AgentExport.ps1''); Invoke-MapperLogPrivacyFill -Path $Path -SnapshotDir $SnapshotDir -Locations $Locations -Usernames $Usernames').
        AddArgument($PSScriptRoot).AddArgument($Path).AddArgument($SnapshotDir).AddArgument($Locations).AddArgument(@($Usernames))
    try {
        $Runspace.Open()
        $PS.Runspace = $Runspace
        $Handle = $PS.BeginInvoke()
    } catch {
        $PS.Dispose()
        $Runspace.Dispose()
        [void](Invoke-MapperLogPrivacyLocked -Path $Path -StateOnly -Script { param($State) Complete-MapperLogPrivacyFill -State $State })
        throw
    }
    $script:MapperLogPrivacyFillJob = [PSCustomObject]@{ PS = $PS; Runspace = $Runspace; Handle = $Handle }
}

# Under the lock: one pending seed is done. When none is left, returns the logs written meanwhile
# (path -> offset) and forgets them; otherwise an empty list.
function Complete-MapperLogPrivacyFill {
    param([Parameter(Mandatory = $true)]$State)
    $Out = @{}
    if ($State.FillPending -gt 0) { $State.FillPending-- }
    if ($State.FillPending -eq 0) {
        foreach ($K in @($State.DirtyLogs.Keys)) { $Out[$K] = $State.DirtyLogs[$K] }
        $State.DirtyLogs.Clear()
    }
    return $Out
}

# The background seed (Start-MapperLogPrivacyFillJob): seeds the newest snapshot, then re-anonymizes
# what was logged while it ran (Invoke-MapperLogPrivacyTailSweep) - those lines were written with the
# map as it was, which catches addresses, MACs, serials and every name registered before, but not yet
# a name only this snapshot knows. Writes one summary line to Mapper_Debug.log. Never throws.
function Invoke-MapperLogPrivacyFill {
    param([Parameter(Mandatory = $true)][string]$Path, [string]$SnapshotDir, $Locations, [string[]]$Usernames)
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    $New = $false
    $Dirty = @{}
    try {
        $New = Update-MapperLogPrivacySeedFromNewest -SnapshotDir $SnapshotDir -Locations $Locations -Usernames $Usernames
    } finally {
        try { $Dirty = Invoke-MapperLogPrivacyLocked -Path $Path -StateOnly -Script { param($State) Complete-MapperLogPrivacyFill -State $State } } catch { $Dirty = @{} }
    }
    $Seconds = [Math]::Round($Clock.Elapsed.TotalSeconds, 1)
    $Notes = [System.Collections.Generic.List[string]]::new()
    foreach ($Log in @($Dirty.Keys)) {
        $R = Invoke-MapperLogPrivacyTailSweep -LogPath $Log -From $Dirty[$Log] -Path $Path
        if ($R.Findings -lt 0) { $Notes.Add("$([System.IO.Path]::GetFileName($Log)): not re-checked ($($R.Error))") }
        elseif ($R.Findings -gt 0) { $Notes.Add("$([System.IO.Path]::GetFileName($Log)): $($R.Findings) possible leak(s)") }
    }
    if (-not $New -and $Dirty.Count -eq 0) { return }
    $Line = "LOG PRIVACY: the newest snapshot's names were registered in the background ($Seconds s)"
    if (-not $New) { $Line = "LOG PRIVACY: the newest snapshot's names were already registered ($Seconds s)" }
    if ($Dirty.Count -gt 0) {
        $Line += "; $($Dirty.Count) log(s) written meanwhile were re-anonymized with them"
        if ($Notes.Count -eq 0) { $Line += ', leak check clean' } else { $Line += " - $($Notes -join '; '). Review those logs before sharing them" }
    }
    $Debug = Join-Path (Split-Path -Parent (Split-Path -Parent $Path)) 'Mapper_Debug.log'
    Add-JunosLogText -Path $Debug -Lines @("[$(Get-JunosLogTimestamp)] $Line.")
}

# Re-anonymizes -LogPath from byte -From to its end with the map as it is now, then leak-checks that
# part. Holds the log's mutex throughout, as Add-JunosLogText does while it anonymizes and writes, so
# every line anonymized before the seed finished is already in the file and none is written in
# between. A log that was started over since (shorter than -From) is done from its start.
# Returns @{ Findings (-1: not done); Error }.
function Invoke-MapperLogPrivacyTailSweep {
    param([Parameter(Mandatory = $true)][string]$LogPath, [long]$From = 0, [string]$Path)
    $Mutex = $null; $Acquired = $false
    try {
        $Mutex = New-Object System.Threading.Mutex($false, (Get-JunosLogMutexName -Path $LogPath))
        try { $Acquired = $Mutex.WaitOne(10000) } catch [System.Threading.AbandonedMutexException] { $Acquired = $true }
        if (-not (Test-Path -LiteralPath $LogPath -PathType Leaf)) { return @{ Findings = 0; Error = $null } }
        $Fs = [System.IO.FileStream]::new($LogPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
        try {
            if ($Fs.Length -lt $From) { $From = 0 }
            $Buf = New-Object byte[] ([int]($Fs.Length - $From))
            [void]$Fs.Seek($From, [System.IO.SeekOrigin]::Begin)
            $Read = 0
            while ($Read -lt $Buf.Length) { $N = $Fs.Read($Buf, $Read, $Buf.Length - $Read); if ($N -le 0) { break }; $Read += $N }
            $Tail = (New-Object System.Text.UTF8Encoding($false)).GetString($Buf, 0, $Read)
            $Safe = ConvertTo-MapperPrivateTextChunked -Text $Tail -Path $Path
            if ($Safe -cne $Tail) {
                $Bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Safe)
                $Fs.SetLength($From)
                [void]$Fs.Seek($From, [System.IO.SeekOrigin]::Begin)
                $Fs.Write($Bytes, 0, $Bytes.Length)
            }
        } finally { $Fs.Dispose() }
        $Leaks = Test-MapperPrivateText -Texts @{ ([System.IO.Path]::GetFileName($LogPath)) = $Safe } -Path $Path
        return @{ Findings = [int]$Leaks.Total; Error = $null }
    } catch {
        return @{ Findings = -1; Error = [string]$_.Exception.Message }
    } finally {
        if ($Acquired) { try { $Mutex.ReleaseMutex() } catch {} }
        if ($Mutex) { $Mutex.Dispose() }
    }
}

# Waits (up to -TimeoutMs) until no seed of the map is pending in this process. Returns $true when none is.
function Wait-MapperLogPrivacyFill {
    param([string]$Path, [int]$TimeoutMs = 600000)
    if (-not $Path) { $Path = Get-MapperLogPrivacyActivePath }
    if (-not $Path) { return $true }
    $State = Get-MapperLogPrivacyState -Path $Path
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    while ($State.FillPending -gt 0) {
        if ($Clock.ElapsedMilliseconds -ge $TimeoutMs) { return $false }
        Start-Sleep -Milliseconds 100
    }
    return $true
}

function Read-MapperLogPrivacyText {
    param([string]$Path)
    $Fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try { $Sr = [System.IO.StreamReader]::new($Fs, [System.Text.Encoding]::UTF8, $true); try { return $Sr.ReadToEnd() } finally { $Sr.Dispose() } } finally { $Fs.Dispose() }
}

# Anonymizes a text in pieces split at line ends, taking the map's lock once per piece.
function ConvertTo-MapperPrivateTextChunked {
    param([string]$Text, [string]$Path)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $Sb = [System.Text.StringBuilder]::new()
    $Pos = 0
    while ($Pos -lt $Text.Length) {
        $End = [Math]::Min($Text.Length, $Pos + $script:MapperLogPrivacySweepChunk)
        if ($End -lt $Text.Length) {
            $Nl = $Text.IndexOf("`n", $End)
            if ($Nl -lt 0) { $End = $Text.Length } else { $End = $Nl + 1 }
        }
        [void]$Sb.Append((ConvertTo-MapperPrivateText -Text $Text.Substring($Pos, $End - $Pos) -Path $Path))
        $Pos = $End
    }
    return $Sb.ToString()
}

# After a crawl has taught the map new names: re-anonymizes the given logs with it (a name logged
# before the map knew it is replaced now; tokens already there stay as they are), then leak-checks
# them. Lines appended while a log was being converted are kept and converted too. Returns one
# @{ Path; Findings; ByCategory } per log that exists. Never throws.
function Invoke-MapperLogPrivacySweep {
    param([string[]]$LogPaths, [string]$Path)
    $Out = [System.Collections.Generic.List[object]]::new()
    try { $Path = Get-MapperLogPrivacyPathOrThrow $Path } catch { return , $Out.ToArray() }
    $Seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($Log in @($LogPaths | Where-Object { $_ })) {
        try {
            $Full = [System.IO.Path]::GetFullPath([string]$Log)
            if (-not $Seen.Add($Full) -or -not (Test-Path -LiteralPath $Full -PathType Leaf)) { continue }
            $Before = Read-MapperLogPrivacyText -Path $Full
            $Safe = ConvertTo-MapperPrivateTextChunked -Text $Before -Path $Path
            $Mutex = $null; $Acquired = $false
            try {
                $Mutex = New-Object System.Threading.Mutex($false, (Get-JunosLogMutexName -Path $Full))
                try { $Acquired = $Mutex.WaitOne(10000) } catch [System.Threading.AbandonedMutexException] { $Acquired = $true }
                $Now = Read-MapperLogPrivacyText -Path $Full
                if ($Now.Length -ge $Before.Length -and $Now.StartsWith($Before, [System.StringComparison]::Ordinal)) {
                    $Safe += (ConvertTo-MapperPrivateText -Text $Now.Substring($Before.Length) -Path $Path)
                } else {
                    # Started over (size cap) while it was being converted: convert what is there now.
                    $Safe = ConvertTo-MapperPrivateTextChunked -Text $Now -Path $Path
                }
                if ($Safe -cne $Now) { [System.IO.File]::WriteAllText($Full, $Safe, (New-Object System.Text.UTF8Encoding($false))) }
            } finally {
                if ($Acquired) { try { $Mutex.ReleaseMutex() } catch {} }
                if ($Mutex) { $Mutex.Dispose() }
            }
            $Leaks = Test-MapperPrivateText -Texts @{ ([System.IO.Path]::GetFileName($Full)) = $Safe } -Path $Path
            $Out.Add(@{ Path = $Full; Findings = [int]$Leaks.Total; ByCategory = $Leaks.ByCategory })
        } catch {
            $Out.Add(@{ Path = [string]$Log; Findings = -1; Error = [string]$_.Exception.Message })
        }
    }
    return , $Out.ToArray()
}

# The logs a crawl's sweep covers: the crawl's own log and the mapper's fixed debug logs.
function Get-MapperLogPrivacySweepPaths {
    param([string]$DebugLogPath, [string]$SnapshotDir)
    $L = [System.Collections.Generic.List[string]]::new()
    if ($DebugLogPath) { $L.Add($DebugLogPath) }
    $MapPath = Get-MapperLogPrivacyActivePath
    if ($MapPath) { $L.Add((Join-Path (Split-Path -Parent (Split-Path -Parent $MapPath)) 'Mapper_Debug.log')) }
    if ($SnapshotDir) {
        $L.Add((Join-Path $SnapshotDir 'ScanNetwork_Debug.log'))
        $L.Add((Join-Path $SnapshotDir 'QuickCheck_Debug.log'))
    }
    return , $L.ToArray()
}

# A crawl's whole privacy step once its snapshot is written: seed from it, then sweep the logs. Returns
# a one-line summary for the crawl log, or $null when "Anonymize logs" is off. Never throws.
function Invoke-MapperLogPrivacyAfterCrawl {
    param([string]$SnapshotPath, [string]$DebugLogPath, [string]$SnapshotDir, $Locations, [string[]]$Usernames)
    if (-not (Test-MapperLogPrivacyEnabled)) { return $null }
    try {
        [void](Update-MapperLogPrivacySeed -SnapshotPath $SnapshotPath -Locations $Locations -Usernames $Usernames)
        $Res = @(Invoke-MapperLogPrivacySweep -LogPaths (Get-MapperLogPrivacySweepPaths -DebugLogPath $DebugLogPath -SnapshotDir $SnapshotDir))
        $Bad = @($Res | Where-Object { $_.Findings -ne 0 })
        if ($Bad.Count -eq 0) { return "LOG PRIVACY: $($Res.Count) log(s) re-anonymized with the names from this crawl; leak check clean." }
        $Parts = foreach ($B in $Bad) {
            if ($B.Findings -lt 0) { "$([System.IO.Path]::GetFileName($B.Path)): not checked ($($B.Error))" }
            else { "$([System.IO.Path]::GetFileName($B.Path)): $($B.Findings) possible leak(s)" }
        }
        return "LOG PRIVACY: leak check after this crawl - $($Parts -join '; '). Review those logs before sharing them."
    } catch {
        return "LOG PRIVACY: the post-crawl step failed ($($_.Exception.Message)); the logs were anonymized as they were written."
    }
}

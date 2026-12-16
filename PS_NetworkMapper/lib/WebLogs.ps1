# The viewer's log viewer (web-src/logs.js, Settings > Logs & privacy > View): pages of a log from the
# Logs list (Get-MapperLogCatalog, lib\LogAnonymizer.ps1), as written or anonymized. Dot-sourced by
# WebServer.ps1; the routes run after the request gate (loopback, Host, session token, body cap) and
# the same-origin check, like every other /api route.
#
#   GET /api/logs/view?name=<n>&tail=N             the last N lines (default 2000, at most 5000)
#   GET /api/logs/view?name=<n>&before=<o>&tail=N  the N lines that end at offset <o> ("Load earlier")
#   GET /api/logs/view?name=<n>&after=<o>          what was written from offset <o> on (follow)
#   GET /api/logs/anonymized?name=<n>&tail=...     the same pages of the anonymized log; without
#                                                  tail/before/after it is still the download
#
# A log is named only by its exact catalog name; no path is built from the request. Offsets are byte
# offsets into what is paged: the file for /view, the anonymized text for /anonymized. A page is at
# most $script:MapperLogPageMaxBytes. The log on disk is only ever read (shared, so writers go on).
#
# Anonymized: one map per log, copied from a map seeded once from the newest snapshot (the same seed as
# the console's `anonymize`), so a log keeps one consistent mapping across pages and polls. The result
# is cached per log, keyed on its size and time; lines appended since are anonymized on their own with
# the same map. When new lines teach the map a name (a user after "user:"), the part already done is
# anonymized again and the generation (gen) changes: the viewer then reloads instead of mixing pages.
# Only the newest $script:MapperLogAnonViewMaxBytes of a log are anonymized (the reply says so).
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&. ASCII only.

$script:MapperLogPageDefaultLines = 2000
$script:MapperLogPageMaxLines = 5000
$script:MapperLogPageMaxBytes = 1MB
$script:MapperLogAnonViewMaxBytes = 4MB
$script:MapperLogAnonViewLimit = 6
$script:MapperLogAnonViews = @{}
$script:MapperLogAnonBase = $null
$script:MapperLogAnonGen = 0
$script:MapperLogLineCountCache = @{}
# One byte per character: offsets in the decoded text are byte offsets, and newline searches run natively.
$script:MapperLogLatin1 = [System.Text.Encoding]::GetEncoding(28591)
$script:MapperLogUtf8 = New-Object System.Text.UTF8Encoding($false)

# tail / before / after from the query. Returns @{ Error; Paged; Mode; Lines; Offset; Gen }; Paged is
# false when none of them is there (the anonymized route then sends the download, as before).
function Get-MapperLogPageRequest {
    param([AllowNull()][string]$Query)
    $Out = @{ Error = $null; Paged = $false; Mode = 'tail'; Lines = $script:MapperLogPageDefaultLines; Offset = [long]0; Gen = -1 }
    $Tail = Get-QueryParam -Query $Query -Name 'tail'
    $Before = Get-QueryParam -Query $Query -Name 'before'
    $After = Get-QueryParam -Query $Query -Name 'after'
    $Gen = Get-QueryParam -Query $Query -Name 'gen'
    if ($null -ne $Tail) {
        $Out.Paged = $true
        if ($Tail -notmatch '^\d{1,6}\z' -or [int]$Tail -lt 1 -or [int]$Tail -gt $script:MapperLogPageMaxLines) { $Out.Error = "tail must be a whole number from 1 to $($script:MapperLogPageMaxLines)."; return $Out }
        $Out.Lines = [int]$Tail
    }
    if ($null -ne $Before -and $null -ne $After) { $Out.Error = 'Give before or after, not both.'; return $Out }
    foreach ($P in @(@('before', $Before), @('after', $After))) {
        if ($null -eq $P[1]) { continue }
        $Out.Paged = $true
        if ($P[1] -notmatch '^\d{1,15}\z') { $Out.Error = "$($P[0]) must be an offset from an earlier page (a whole number)."; return $Out }
        $Out.Mode = $P[0]
        $Out.Offset = [long]$P[1]
    }
    if ($null -ne $Gen) {
        if ($Gen -notmatch '^\d{1,9}\z') { $Out.Error = 'gen must be the gen of an earlier page.'; return $Out }
        $Out.Gen = [int]$Gen
    }
    return $Out
}

function Read-MapperLogStreamBytes {
    param([Parameter(Mandatory = $true)][System.IO.Stream]$Stream, [long]$From, [long]$Count)
    $Buf = New-Object byte[] ([int][Math]::Max(0, $Count))
    if ($Count -le 0) { return , $Buf }
    [void]$Stream.Seek($From, [System.IO.SeekOrigin]::Begin)
    $Got = 0
    while ($Got -lt $Buf.Length) {
        $N = $Stream.Read($Buf, $Got, $Buf.Length - $Got)
        if ($N -le 0) { break }
        $Got += $N
    }
    if ($Got -lt $Buf.Length) { $Short = New-Object byte[] $Got; [Array]::Copy($Buf, $Short, $Got); return , $Short }
    return , $Buf
}

function Get-MapperLogNewlines {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return 0 }
    return ($Text.Length - $Text.Replace("`n", '').Length)
}

# Newlines in -Stream from -From to -To, in 4 MB pieces.
function Measure-MapperLogStreamNewlines {
    param([Parameter(Mandatory = $true)][System.IO.Stream]$Stream, [long]$From, [long]$To)
    $Total = [long]0
    $Pos = $From
    while ($Pos -lt $To) {
        $N = [Math]::Min([long]4MB, $To - $Pos)
        $Buf = Read-MapperLogStreamBytes -Stream $Stream -From $Pos -Count $N
        if ($Buf.Length -eq 0) { break }
        $Total += Get-MapperLogNewlines ($script:MapperLogLatin1.GetString($Buf))
        $Pos += $Buf.Length
    }
    return $Total
}

# One page of -Stream (-Length bytes; the bytes after it are not read). -Mode tail: the last -Lines
# lines; before: the -Lines lines that end at -Offset (a line start from an earlier page); after: the
# lines from -Offset on, at most -Lines. Never more than -MaxBytes. Returns @{ Reset; Start; End; Size;
# Lines; Partial; Clipped; More; Newlines }: Start/End are offsets, End where the next 'after' page
# starts. A last line without its newline yet (being written) is in Lines with Partial set, and End is
# its start, so the next 'after' page brings it again, whole. Clipped: a line longer than -MaxBytes
# was cut. Reset: -Offset is past the end (the log was cut or replaced).
function Read-MapperLogStreamPage {
    param(
        [Parameter(Mandatory = $true)][System.IO.Stream]$Stream,
        [long]$Length,
        [string]$Mode = 'tail',
        [long]$Offset = 0,
        [int]$Lines = 2000,
        [long]$MaxBytes = 1MB
    )
    $P = @{ Reset = $false; Start = [long]0; End = [long]0; Size = $Length; Lines = @(); Partial = $false; Clipped = $false; More = $false; Newlines = 0 }
    if ($Mode -ne 'tail' -and $Offset -gt $Length) { $P.Reset = $true; return $P }
    if ($Lines -lt 1) { $Lines = 1 }
    if ($Mode -eq 'after') {
        $From = $Offset
        $To = [Math]::Min($Length, $Offset + $MaxBytes)
    } else {
        $To = $Length
        if ($Mode -eq 'before') { $To = $Offset }
        $From = [Math]::Max([long]0, $To - $MaxBytes)
    }
    $Buf = Read-MapperLogStreamBytes -Stream $Stream -From $From -Count ($To - $From)
    $To = $From + $Buf.Length
    $L1 = $script:MapperLogLatin1.GetString($Buf)
    $A = 0
    $B = $L1.Length
    $Nl = [char]10
    if ($Mode -eq 'after') {
        if ($To -lt $Length) {
            # Capped: up to the last whole line, unless one line is longer than the cap.
            $P.More = $true
            $Last = $L1.LastIndexOf($Nl)
            if ($Last -ge 0) { $B = $Last + 1 } else { $P.Clipped = $true }
        }
        $Pos = 0
        $N = 0
        while ($N -lt $Lines -and $Pos -lt $B) {
            $I = $L1.IndexOf($Nl, $Pos, $B - $Pos)
            if ($I -lt 0) { break }
            $N++
            $Pos = $I + 1
        }
        if ($N -ge $Lines -and $Pos -lt $B) { $B = $Pos; $P.More = $true }
    } else {
        $Search = $B - 1
        if ($Search -ge 0 -and $L1[$Search] -eq $Nl) { $Search-- }
        $Count = 0
        $Found = $false
        while ($Search -ge 0) {
            $I = $L1.LastIndexOf($Nl, $Search)
            if ($I -lt 0) { break }
            $Count++
            if ($Count -ge $Lines) { $A = $I + 1; $Found = $true; break }
            $Search = $I - 1
        }
        if (-not $Found -and $From -gt 0) {
            # The window starts inside a line: begin at the next line start, unless there is none.
            $First = $L1.IndexOf($Nl)
            if ($First -ge 0 -and $First + 1 -lt $B) { $A = $First + 1 } else { $P.Clipped = $true }
        }
    }
    $P.Start = $From + $A
    $P.End = $From + $B
    if ($B -le $A) { return $P }
    $Text = $script:MapperLogUtf8.GetString($Buf, $A, $B - $A)
    if ($P.Start -eq 0 -and $Text.Length -gt 0 -and $Text[0] -eq [char]0xFEFF) { $Text = $Text.Substring(1) }
    $P.Newlines = Get-MapperLogNewlines $L1.Substring($A, $B - $A)
    $Parts = $Text.Split($Nl)
    $Count = $Parts.Length
    if ($Buf[$B - 1] -eq 10) {
        $Count--
    } elseif ($From + $B -eq $Length -and -not $P.Clipped) {
        $P.Partial = $true
        $LastNl = $L1.LastIndexOf($Nl, $B - 1)
        if ($LastNl -lt $A) { $P.End = $P.Start } else { $P.End = $From + $LastNl + 1 }
    }
    $Out = New-Object string[] $Count
    for ($I = 0; $I -lt $Count; $I++) { $Out[$I] = $Parts[$I].TrimEnd([char]13) }
    $P.Lines = $Out
    return $P
}

# Newlines in a whole file, kept per file and counted again only for what was appended.
function Get-MapperLogFileNewlines {
    param([Parameter(Mandatory = $true)][System.IO.FileStream]$Stream, [long]$Length)
    $Key = $Stream.Name.ToUpperInvariant()
    $C = $null
    if ($script:MapperLogLineCountCache.ContainsKey($Key)) { $C = $script:MapperLogLineCountCache[$Key] }
    if ($C -and $Length -ge $C.Size) {
        if ((Get-MapperLogStreamFingerprint -Stream $Stream -End $C.Size) -ceq $C.Fp) {
            if ($Length -gt $C.Size) { $C.Count += Measure-MapperLogStreamNewlines -Stream $Stream -From $C.Size -To $Length; $C.Size = $Length; $C.Fp = Get-MapperLogStreamFingerprint -Stream $Stream -End $Length }
            return $C.Count
        }
    }
    if ($script:MapperLogLineCountCache.Count -ge 32) { $script:MapperLogLineCountCache.Clear() }
    $C = @{ Size = $Length; Count = (Measure-MapperLogStreamNewlines -Stream $Stream -From 0 -To $Length); Fp = (Get-MapperLogStreamFingerprint -Stream $Stream -End $Length) }
    $script:MapperLogLineCountCache[$Key] = $C
    return $C.Count
}

function Get-MapperLogStreamFingerprint {
    param([Parameter(Mandatory = $true)][System.IO.Stream]$Stream, [long]$End, [long]$Floor = 0)
    $N = [Math]::Min([long]256, $End - $Floor)
    return [Convert]::ToBase64String((Read-MapperLogStreamBytes -Stream $Stream -From ($End - $N) -Count $N))
}

# What the base map is seeded from, as one string: the newest snapshot (name, size, time), the switch
# login (the password only as a hash) and the saved locations. Cheap: a directory listing.
function Get-MapperLogAnonBaseKey {
    param([Parameter(Mandatory = $true)][hashtable]$Session)
    $SnapDir = [string]$Session.SnapshotDir
    $Parts = [System.Collections.Generic.List[string]]::new()
    if ($SnapDir -and (Test-Path -LiteralPath $SnapDir -PathType Container)) {
        $Newest = @(Get-AgentSnapshotFiles -SnapshotDir $SnapDir) | Select-Object -First 1
        if ($Newest) { $Parts.Add($Newest.FullName); $Parts.Add([string]$Newest.Length); $Parts.Add([string]$Newest.LastWriteTimeUtc.Ticks) }
    }
    $Parts.Add([string]$Session.JunosUsername)
    # The password only as a hash: it changes the key without being kept in it.
    $Sha = [System.Security.Cryptography.SHA256]::Create()
    try { $Parts.Add([Convert]::ToBase64String($Sha.ComputeHash($script:MapperLogUtf8.GetBytes([string]$Session.JunosPassword)))) } finally { $Sha.Dispose() }
    $Parts.Add((ConvertTo-Json -InputObject @($Session.Locations) -Compress -Depth 6))
    return ($Parts -join '|')
}

# The map every anonymized view copies, seeded once from the newest snapshot, the saved locations and
# the switch login (New-LogAnonymizerSeededMap, as the console's `anonymize` seeds). Seeded again when
# any of those change. -Session: Get-MapperConsoleSession.
function Get-MapperLogAnonBase {
    param([Parameter(Mandatory = $true)][hashtable]$Session)
    $SnapDir = [string]$Session.SnapshotDir
    $Key = Get-MapperLogAnonBaseKey -Session $Session
    if ($script:MapperLogAnonBase -and $script:MapperLogAnonBase.Key -ceq $Key) { return $script:MapperLogAnonBase }
    $Opt = @{ KeepOui = $true; AnonymizeVlanNames = $false; SecretValues = @() }
    $Users = @()
    if ($Session.JunosUsername) { $Users = @([string]$Session.JunosUsername) }
    $Sec = @()
    if ($Session.JunosPassword) { $Sec = @([string]$Session.JunosPassword) }
    # The engine's progress lines are for the console command; here they would break into the prompt.
    $Seeded = New-LogAnonymizerSeededMap -SnapshotDir $SnapDir -Locations $Session.Locations -Usernames $Users -SecretValues $Sec -Options $Opt 6>$null 3>$null
    $Opt.SecretValues = @($Seeded.Secrets)
    $script:MapperLogAnonViews = @{}
    $script:MapperLogAnonBase = @{ Key = $Key; Map = $Seeded.Map; Opt = $Opt; Secrets = @($Seeded.Secrets); SnapshotName = $Seeded.SnapshotName; Seeded = [bool]$Seeded.Seeded }
    return $script:MapperLogAnonBase
}

function Add-MapperLogAnonLeaks {
    param($View, $Leaks)
    if (-not $Leaks) { return }
    $View.Leaks += [int]$Leaks.Total
    foreach ($K in @($Leaks.ByCategory.Keys)) {
        if ($View.LeakCategories.ContainsKey($K)) { $View.LeakCategories[$K] += [int]$Leaks.ByCategory[$K] } else { $View.LeakCategories[$K] = [int]$Leaks.ByCategory[$K] }
    }
}

# The anonymized view of one log (-Path, catalog -Name), brought up to date: built on first use,
# extended with what was appended since, rebuilt when the log was cut or replaced. Returns the view:
# @{ Stream (the anonymized complete lines, UTF-8); PartialBytes (the line still being written,
# anonymized); Newlines; Gen; Start (where in the log it begins); Clipped; Leaks; LeakCategories; ... }.
function Update-MapperLogAnonView {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)]$Base)
    $Full = [System.IO.Path]::GetFullPath($Path)
    $Key = $Full.ToUpperInvariant()
    $Info = New-Object System.IO.FileInfo($Full)
    $V = $null
    if ($script:MapperLogAnonViews.ContainsKey($Key)) { $V = $script:MapperLogAnonViews[$Key] }
    if ($V -and $V.BaseKey -cne $Base.Key) { $V = $null }
    if ($V) {
        $V.Used = [DateTime]::UtcNow.Ticks
        if ($V.Size -eq $Info.Length -and $V.Mtime -eq $Info.LastWriteTimeUtc.Ticks) { return $V }
    }
    $Fs = [System.IO.File]::Open($Full, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
    try {
        $Size = $Fs.Length
        $Append = $false
        if ($V -and $Size -ge $V.Done -and ($Size - $V.Start) -le $script:MapperLogAnonViewMaxBytes) {
            $Append = ((Get-MapperLogStreamFingerprint -Stream $Fs -End $V.Done -Floor $V.Start) -ceq $V.Fp)
        }
        if (-not $Append) {
            $Start = [long]0
            $Clipped = $false
            if ($Size -gt $script:MapperLogAnonViewMaxBytes) {
                # Only the newest part, from the first line that starts inside it.
                $From = $Size - $script:MapperLogAnonViewMaxBytes
                $Probe = $script:MapperLogLatin1.GetString((Read-MapperLogStreamBytes -Stream $Fs -From $From -Count ([Math]::Min([long]1MB, $Size - $From))))
                $I = $Probe.IndexOf([char]10)
                $Start = $From
                if ($I -ge 0) { $Start = $From + $I + 1 }
                $Clipped = $true
            }
            $script:MapperLogAnonGen++
            $V = @{
                Name = $Name; Path = $Full; BaseKey = $Base.Key; Map = (Copy-LogPseudonymMap -Map $Base.Map)
                Start = $Start; Clipped = $Clipped; Done = $Start; Fp = ''
                Stream = (New-Object System.IO.MemoryStream); PartialBytes = (New-Object byte[] 0); Newlines = [long]0
                Leaks = 0; LeakCategories = @{}; PartialLeaks = 0; Gen = $script:MapperLogAnonGen
                LitVer = -1; DomVer = -1; Size = [long]-1; Mtime = [long]-1; Used = [DateTime]::UtcNow.Ticks
            }
            $V.LitVer = $V.Map.LiteralVersion
            $V.DomVer = $V.Map.DomainVersion
        }
        $New = Read-MapperLogStreamBytes -Stream $Fs -From $V.Done -Count ($Size - $V.Done)
        $Size = $V.Done + $New.Length
        $CompleteLen = $script:MapperLogLatin1.GetString($New).LastIndexOf([char]10) + 1
        $Complete = $script:MapperLogUtf8.GetString($New, 0, $CompleteLen)
        if ($V.Done -eq 0 -and $Complete.Length -gt 0 -and $Complete[0] -eq [char]0xFEFF) { $Complete = $Complete.Substring(1) }
        $Partial = $script:MapperLogUtf8.GetString($New, $CompleteLen, $New.Length - $CompleteLen)
        if ($V.Done -eq 0 -and $CompleteLen -eq 0 -and $Partial.Length -gt 0 -and $Partial[0] -eq [char]0xFEFF) { $Partial = $Partial.Substring(1) }
        $Map = $V.Map
        $Opt = $Base.Opt
        $RegOpt = @{}
        foreach ($K in $Opt.Keys) { $RegOpt[$K] = $Opt[$K] }
        $RegOpt.RegisterOnly = $true
        $RegOpt.FastRegister = $true
        # Pass 1 over everything new first, as the export does: a name one line reveals is caught in all.
        if ($Complete) { [void](ConvertTo-AnonymizedText -Text $Complete -Map $Map -Options $RegOpt) }
        if ($Partial) { [void](ConvertTo-AnonymizedText -Text $Partial -Map $Map -Options $RegOpt) }
        if ($V.Stream.Length -gt 0 -and ($Map.LiteralVersion -ne $V.LitVer -or $Map.DomainVersion -ne $V.DomVer)) {
            # The new lines taught the map a name: the part already done is anonymized again with it
            # (anonymizing anonymized text changes only what it did not know), as a new generation.
            $Again = ConvertTo-AnonymizedText -Text ($script:MapperLogUtf8.GetString($V.Stream.ToArray())) -Map $Map -Options $Opt
            $Bytes = $script:MapperLogUtf8.GetBytes($Again)
            $V.Stream.Dispose()
            $V.Stream = New-Object System.IO.MemoryStream
            $V.Stream.Write($Bytes, 0, $Bytes.Length)
            $V.Newlines = Get-MapperLogNewlines $Again
            $V.Leaks = 0
            $V.LeakCategories = @{}
            Add-MapperLogAnonLeaks -View $V -Leaks (Test-AnonymizedOutput -Map $Map -Texts @{ $Name = $Again } -SecretValues $Base.Secrets)
            $script:MapperLogAnonGen++
            $V.Gen = $script:MapperLogAnonGen
        }
        if ($Complete) {
            $Anon = ConvertTo-AnonymizedText -Text $Complete -Map $Map -Options $Opt
            $Bytes = $script:MapperLogUtf8.GetBytes($Anon)
            [void]$V.Stream.Seek(0, [System.IO.SeekOrigin]::End)
            $V.Stream.Write($Bytes, 0, $Bytes.Length)
            $V.Newlines += Get-MapperLogNewlines $Anon
            Add-MapperLogAnonLeaks -View $V -Leaks (Test-AnonymizedOutput -Map $Map -Texts @{ $Name = $Anon } -SecretValues $Base.Secrets)
            $V.Done += $CompleteLen
            $V.Fp = Get-MapperLogStreamFingerprint -Stream $Fs -End $V.Done -Floor $V.Start
        }
        $V.PartialBytes = New-Object byte[] 0
        $V.PartialLeaks = 0
        if ($Partial) {
            $AnonPartial = ConvertTo-AnonymizedText -Text $Partial -Map $Map -Options $Opt
            $V.PartialBytes = $script:MapperLogUtf8.GetBytes($AnonPartial)
            $PL = Test-AnonymizedOutput -Map $Map -Texts @{ $Name = $AnonPartial } -SecretValues $Base.Secrets
            if ($PL) { $V.PartialLeaks = [int]$PL.Total }
        }
        $Map.Counts.Clear()
        $V.LitVer = $Map.LiteralVersion
        $V.DomVer = $Map.DomainVersion
        $V.Size = $Size
        $V.Mtime = $Info.LastWriteTimeUtc.Ticks
        $V.Used = [DateTime]::UtcNow.Ticks
        $script:MapperLogAnonViews[$Key] = $V
        Limit-MapperLogAnonViews
        return $V
    } finally {
        $Fs.Dispose()
    }
}

# Keeps at most $script:MapperLogAnonViewLimit views; the least recently viewed go first.
function Limit-MapperLogAnonViews {
    while ($script:MapperLogAnonViews.Count -gt $script:MapperLogAnonViewLimit) {
        $Oldest = @($script:MapperLogAnonViews.GetEnumerator() | Sort-Object -Property { $_.Value.Used })[0]
        $Oldest.Value.Stream.Dispose()
        $script:MapperLogAnonViews.Remove($Oldest.Key)
    }
}

# ------------------------------------------------------------------------------------------------
# Background anonymization. Seeding from a big snapshot and the first pass over a log take tens of
# seconds, which on the single accept loop would stall every other request. That work runs in one
# background runspace instead, one job at a time; the request is answered 202 (Retry-After) with
# { preparing = true; message } and the viewer asks again. A view that only has to take in a few
# appended lines is still brought up to date on the spot.
# ------------------------------------------------------------------------------------------------
$script:MapperLogAnonLibDir = $PSScriptRoot
$script:MapperLogAnonRunspace = $null
# @{ Kind ('view' | 'download'); Name; ViewKey; PS; Handle; Started; Temp } while a job runs.
$script:MapperLogAnonJob = $null
# A finished job whose requester has not asked again yet: @{ Kind; Name; Res; Temp; Error; Finished }.
$script:MapperLogAnonDone = $null
$script:MapperLogAnonDoneKeepMinutes = 10
$script:MapperLogAnonSyncMaxBytes = 256KB
$script:MapperLogAnonRetrySeconds = 2
$script:MapperLogAnonJobScript = @'
param($Kind, $Session, $Path, $Name, $Base, $View, $Gen, $MaxBytes, $OutFile)
if ($Kind -eq 'download') {
    return @{ Res = (Invoke-LogAnonymizerConsoleCommand -Parameters @{ Path = @($Path); OutFile = $OutFile } -Session $Session 6>$null 3>$null) }
}
$script:MapperLogAnonBase = $Base
$script:MapperLogAnonViews = @{}
if ($View) { $script:MapperLogAnonViews[[System.IO.Path]::GetFullPath($Path).ToUpperInvariant()] = $View }
$script:MapperLogAnonGen = $Gen
$script:MapperLogAnonViewMaxBytes = $MaxBytes
$B = Get-MapperLogAnonBase -Session $Session
$V = Update-MapperLogAnonView -Path $Path -Name $Name -Base $B
return @{ Base = $B; View = $V; Gen = $script:MapperLogAnonGen }
'@

function Start-MapperLogAnonJob {
    param([Parameter(Mandatory = $true)][string]$Kind, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][hashtable]$Arguments, [string]$ViewKey, [string]$Temp)
    $Rs = $script:MapperLogAnonRunspace
    if (-not $Rs -or $Rs.RunspaceStateInfo.State -ne [System.Management.Automation.Runspaces.RunspaceState]::Opened) {
        if ($Rs) { try { $Rs.Dispose() } catch {} }
        $Iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
        [void]$Iss.StartupScripts.Add((Join-Path $script:MapperLogAnonLibDir 'LogAnonymizer.ps1'))
        [void]$Iss.StartupScripts.Add((Join-Path $script:MapperLogAnonLibDir 'WebLogs.ps1'))
        $Rs = [runspacefactory]::CreateRunspace($Iss)
        $Rs.Open()
        $script:MapperLogAnonRunspace = $Rs
    }
    $Ps = [powershell]::Create()
    $Ps.Runspace = $Rs
    [void]$Ps.AddScript($script:MapperLogAnonJobScript)
    [void]$Ps.AddParameter('Kind', $Kind)
    foreach ($K in $Arguments.Keys) { [void]$Ps.AddParameter($K, $Arguments[$K]) }
    $script:MapperLogAnonJob = @{ Kind = $Kind; Name = $Name; ViewKey = $ViewKey; PS = $Ps; Handle = $Ps.BeginInvoke(); Started = [DateTime]::UtcNow; Temp = $Temp }
}

# Takes in a finished job: a view becomes the current one (with its base map); a download or a failure
# waits in $script:MapperLogAnonDone for its requester. Nothing happens while the job still runs.
function Receive-MapperLogAnonJob {
    $D = $script:MapperLogAnonDone
    if ($D -and ([DateTime]::UtcNow - $D.Finished).TotalMinutes -gt $script:MapperLogAnonDoneKeepMinutes) { Clear-MapperLogAnonDone }
    $J = $script:MapperLogAnonJob
    if (-not $J -or -not $J.Handle.IsCompleted) { return }
    $script:MapperLogAnonJob = $null
    $Out = $null
    $Err = $null
    try {
        $R = $J.PS.EndInvoke($J.Handle)
        if ($R.Count -gt 0) { $Out = $R[$R.Count - 1] }
        if (-not ($Out -is [hashtable])) {
            $Out = $null
            $Err = 'the background job returned nothing'
            if ($J.PS.Streams.Error.Count -gt 0) { $Err = [string]$J.PS.Streams.Error[0] }
        }
    } catch {
        $Err = $_.Exception.GetBaseException().Message
    } finally {
        $J.PS.Dispose()
    }
    if ($J.Kind -eq 'view' -and $Out) {
        if (-not $script:MapperLogAnonBase -or $script:MapperLogAnonBase.Key -cne $Out.Base.Key) { $script:MapperLogAnonViews = @{} }
        $script:MapperLogAnonBase = $Out.Base
        $script:MapperLogAnonViews[$J.ViewKey] = $Out.View
        if ($Out.Gen -gt $script:MapperLogAnonGen) { $script:MapperLogAnonGen = $Out.Gen }
        Limit-MapperLogAnonViews
        return
    }
    Clear-MapperLogAnonDone
    $Res = $null
    if ($Out) { $Res = $Out.Res }
    $script:MapperLogAnonDone = @{ Kind = $J.Kind; Name = $J.Name; Res = $Res; Temp = $J.Temp; Error = $Err; Finished = [DateTime]::UtcNow }
}

function Clear-MapperLogAnonDone {
    $D = $script:MapperLogAnonDone
    $script:MapperLogAnonDone = $null
    if ($D -and $D.Temp -and (Test-Path -LiteralPath $D.Temp)) { Remove-Item -LiteralPath $D.Temp -Recurse -Force -ErrorAction SilentlyContinue }
}

# The finished job for this request (-Kind, -Name), taken out of $script:MapperLogAnonDone; $null if none.
function Get-MapperLogAnonDone {
    param([string]$Kind, [string]$Name)
    $D = $script:MapperLogAnonDone
    if (-not $D -or $D.Kind -ne $Kind -or $D.Name -cne $Name) { return $null }
    $script:MapperLogAnonDone = $null
    return $D
}

# What the running job is doing, for the 202 reply.
function Get-MapperLogAnonJobText {
    $J = $script:MapperLogAnonJob
    if (-not $J) { return 'Preparing the anonymized copy ...' }
    $Secs = [int]([DateTime]::UtcNow - $J.Started).TotalSeconds
    if ($J.Kind -eq 'download') { return "Making the anonymized download of $($J.Name) ($Secs s so far) ..." }
    return "Anonymizing $($J.Name) ($Secs s so far; the first time on a large log or fleet takes a while) ..."
}

function Send-MapperLogAnonPreparing {
    param($Response)
    $Response.Headers['Retry-After'] = [string]$script:MapperLogAnonRetrySeconds
    Send-WebJson -Response $Response -StatusCode 202 -Object @{ preparing = $true; message = (Get-MapperLogAnonJobText); retryAfter = $script:MapperLogAnonRetrySeconds }
}

# The anonymized view of -Entry (a catalog entry) when it can be had without stalling the accept loop:
# @{ Base; View }. Otherwise the work is started (or is already running) in the background: @{ Wait = $true }.
# A failed background run for this log: @{ Error }.
function Get-MapperLogAnonViewNow {
    param([Parameter(Mandatory = $true)]$Entry, [Parameter(Mandatory = $true)][hashtable]$Session)
    Receive-MapperLogAnonJob
    $Failed = Get-MapperLogAnonDone -Kind 'view' -Name $Entry.Name
    if ($Failed) { return @{ Error = $Failed.Error } }
    if ($script:MapperLogAnonJob) { return @{ Wait = $true } }
    $Key = Get-MapperLogAnonBaseKey -Session $Session
    $Base = $script:MapperLogAnonBase
    $ViewKey = [System.IO.Path]::GetFullPath($Entry.FullPath).ToUpperInvariant()
    $View = $null
    if ($Base -and $Base.Key -ceq $Key -and $script:MapperLogAnonViews.ContainsKey($ViewKey)) { $View = $script:MapperLogAnonViews[$ViewKey] }
    if ($View) {
        $Len = (New-Object System.IO.FileInfo($Entry.FullPath)).Length
        if ($Len -ge $View.Done -and ($Len - $View.Done) -le $script:MapperLogAnonSyncMaxBytes) {
            return @{ Base = $Base; View = (Update-MapperLogAnonView -Path $Entry.FullPath -Name $Entry.Name -Base $Base) }
        }
    }
    Start-MapperLogAnonJob -Kind 'view' -Name $Entry.Name -ViewKey $ViewKey -Arguments @{
        Session = $Session; Path = $Entry.FullPath; Name = $Entry.Name; Base = $Base; View = $View; Gen = $script:MapperLogAnonGen; MaxBytes = $script:MapperLogAnonViewMaxBytes
    }
    return @{ Wait = $true }
}

# Shutdown: stops a running job and closes the runspace without waiting on it.
function Stop-MapperLogAnonJobs {
    $J = $script:MapperLogAnonJob
    $script:MapperLogAnonJob = $null
    if ($J) { try { [void]$J.PS.BeginStop($null, $null) } catch {} }
    Clear-MapperLogAnonDone
    if ($J -and $J.Temp -and (Test-Path -LiteralPath $J.Temp)) { Remove-Item -LiteralPath $J.Temp -Recurse -Force -ErrorAction SilentlyContinue }
    if ($script:MapperLogAnonRunspace -and -not $J) { try { $script:MapperLogAnonRunspace.Dispose() } catch {} }
    $script:MapperLogAnonRunspace = $null
}

# One page of an anonymized view: its complete lines plus the line still being written.
function Read-MapperLogAnonViewPage {
    param([Parameter(Mandatory = $true)]$View, [string]$Mode = 'tail', [long]$Offset = 0, [int]$Lines = 2000, [long]$MaxBytes = 1MB)
    $Len = $View.Stream.Length
    try {
        if ($View.PartialBytes.Length -gt 0) {
            [void]$View.Stream.Seek(0, [System.IO.SeekOrigin]::End)
            $View.Stream.Write($View.PartialBytes, 0, $View.PartialBytes.Length)
        }
        return (Read-MapperLogStreamPage -Stream $View.Stream -Length $View.Stream.Length -Mode $Mode -Offset $Offset -Lines $Lines -MaxBytes $MaxBytes)
    } finally {
        $View.Stream.SetLength($Len)
    }
}

# GET /api/logs/view and the paged GET /api/logs/anonymized: one page as JSON (see the top of this file).
function Invoke-GetLogPageAction {
    param($Response, [AllowNull()][string]$Name, [AllowNull()][string]$Query, [switch]$Anonymized)
    if ([string]::IsNullOrEmpty($Name) -or $Name.Length -gt 400) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = 'Say which log to show: ?name=<a name from the Logs list>.' }
        return
    }
    $Req = Get-MapperLogPageRequest -Query $Query
    if ($Req.Error) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = $Req.Error }
        return
    }
    $What = 'show'
    $Page = $null
    if ($Anonymized) { $What = 'anonymize' }
    try {
        $Entry = $null
        foreach ($E in (Get-MapperServerLogCatalog)) { if ($E.Name -ceq $Name) { $Entry = $E; break } }
        if (-not $Entry) {
            Write-MapperDebugLog "LOG VIEW REFUSED [not in the list] name=$(ConvertTo-SafeLogField -Text $Name -MaxLength 200)"
            Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "There is no log named '$Name' in the list. Reload the Logs list and pick one from it." }
            return
        }
        $Ci = [System.Globalization.CultureInfo]::InvariantCulture
        $Info = New-Object System.IO.FileInfo($Entry.FullPath)
        $Out = @{
            name = $Entry.Name; kind = $Entry.Kind; anonymized = [bool]$Anonymized; mode = $Req.Mode
            fileSize = [long]$Info.Length; modified = $Info.LastWriteTimeUtc.ToString('o', $Ci)
            reset = $false; gen = 0; firstLine = $null; clipped = $false; clippedFrom = $null; leaks = 0; leakCategories = @{}
        }
        if ($Anonymized) {
            $Now = Get-MapperLogAnonViewNow -Entry $Entry -Session (Get-MapperConsoleSession)
            if ($Now.Wait) { Send-MapperLogAnonPreparing -Response $Response; return }
            if ($Now.ContainsKey('Error')) {
                Write-MapperDebugLog "LOG VIEW ERROR [$(ConvertTo-SafeLogField -Text $Name -MaxLength 200)] background: $($Now.Error)"
                Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not anonymize $($Name): $($Now.Error)" }
                return
            }
            $Base = $Now.Base
            $View = $Now.View
            $Out.gen = $View.Gen
            $Out.clipped = [bool]$View.Clipped
            if ($View.Clipped) { $Out.clippedFrom = $View.Start }
            $Out.leaks = [int]$View.Leaks + [int]$View.PartialLeaks
            $Out.leakCategories = $View.LeakCategories
            $Out.seeded = [bool]$Base.Seeded
            if ($Req.Mode -ne 'tail' -and $Req.Gen -ge 0 -and $Req.Gen -ne $View.Gen) {
                # Offsets of another generation mean nothing here: the viewer starts again from the tail.
                $Out.reset = $true
                $Out.lines = @()
            } else {
                $Page = Read-MapperLogAnonViewPage -View $View -Mode $Req.Mode -Offset $Req.Offset -Lines $Req.Lines -MaxBytes $script:MapperLogPageMaxBytes
                if ($Req.Mode -eq 'tail') { $Out.firstLine = [long]($View.Newlines - $Page.Newlines + 1) }
            }
        } else {
            $Fs = [System.IO.File]::Open($Entry.FullPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
            try {
                $Len = $Fs.Length
                $Page = Read-MapperLogStreamPage -Stream $Fs -Length $Len -Mode $Req.Mode -Offset $Req.Offset -Lines $Req.Lines -MaxBytes $script:MapperLogPageMaxBytes
                if ($Req.Mode -eq 'tail' -and -not $Page.Reset) { $Out.firstLine = [long]((Get-MapperLogFileNewlines -Stream $Fs -Length $Len) - $Page.Newlines + 1) }
            } finally { $Fs.Dispose() }
        }
        if ($Page) {
            $Out.reset = [bool]$Page.Reset
            $Out.start = $Page.Start
            $Out.end = $Page.End
            $Out.size = $Page.Size
            $Out.lines = [string[]]$Page.Lines
            $Out.partial = [bool]$Page.Partial
            $Out.more = [bool]$Page.More
            $Out.hasEarlier = ($Page.Start -gt 0)
            if ($Page.Clipped) { $Out.lineClipped = $true }
        }
        Send-WebJson -Response $Response -StatusCode 200 -Object $Out
    } catch {
        if ($script:WebResponseStarted) { Write-MapperDebugLog "LOG VIEW ABORTED Client disconnected mid-response: $_"; return }
        Write-MapperDebugLog "LOG VIEW ERROR [$(ConvertTo-SafeLogField -Text $Name -MaxLength 200)] $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not $What $($Name): $_" }
    }
}

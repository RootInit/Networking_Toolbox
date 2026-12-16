[CmdletBinding()]
param (
    [Parameter(Mandatory=$true)]
    [string]$TargetIP,

    [Parameter(Mandatory=$true)]
    [string]$Username,

    [Parameter(Mandatory=$true)]
    [string]$Password,

    [switch]$HumanReadable,

    # Only write raw payload text files if this flag is present.
    [switch]$Log,

    # Written as failures happen: a job the orchestrator abandons as hung never calls EndInvoke.
    [string]$DebugLogPath,

    # The orchestrator's PoE decision for this device (Resolve-JunosPoeHint in JunosParsers.ps1): when
    # Skip is $true, "show poe interface" is left out of the batch because the model has no PoE
    # hardware. Optional - no hint means the command is sent.
    [hashtable]$PoeHint,

    # The orchestrator's channel for early discovery: as soon as the LLDP section is complete, the
    # neighbours it names are enqueued here as @{ SourceIP; Neighbors; AtSeconds }, so the crawl can
    # start on them while this batch is still running. Optional.
    [System.Collections.Concurrent.ConcurrentQueue[object]]$EarlyNeighborSink,

    # The previous snapshot's record of this device: @{ Commit = @{ Time; User; Via }; Configuration }.
    # When given, "show configuration" is sent only if the device's newest commit differs from Commit;
    # otherwise Configuration is reused (ConfigSource = 'previous'). Optional: no record, always fetched.
    [hashtable]$PreviousConfig,

    # The quick check (lib\QuickCheck.ps1): the short status batch of Get-JunosBatchPlan -Quick in one
    # session, capped at 40 s rather than 120 s. No early LLDP, no configuration
    # decision, no PoE. The node it returns is only ever merged into the previous snapshot, never saved.
    [switch]$Quick,

    # The field check (lib\FieldCheck.ps1): the result also carries Capture - the raw text, every echo
    # with its arrival time, and when the early LLDP hand-off and the second phase happened. Never set
    # by a crawl or a quick check: the raw text holds the configuration.
    [switch]$FieldCheck,

    # Tests only: a fake ssh behind an interpreter, as Open-JunosCliSession takes. Production leaves
    # both unset and ssh.exe is found on PATH.
    [string]$SshExe,
    [string[]]$SshPrefixArgs = @()
)

$WorkerScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { $PWD }
. (Join-Path $WorkerScriptDir "SshHelpers.ps1")
. (Join-Path $WorkerScriptDir "JunosParsers.ps1")

# Everything below runs inside a try/finally so the plaintext askpass files are always removed.
$AskPass = $null
$Capture = $null
try {

$AskPass = New-JunosAskPass -Password $Password

# SECURITY: the config backup holds secrets (SNMP communities, RADIUS/TACACS+ keys), so redact it
# here, bounded to the next echoed prompt line. The prefix is non-greedy so it anchors on the
# FIRST/real config command; a greedy one would leave the earlier real secrets unredacted.
function Save-RawDump {
    param([string]$RawOutput)
    # Web paths run in a runspace pool with no working directory, so anchor next to $DebugLogPath.
    $DumpDir = if ($DebugLogPath) { Join-Path (Split-Path -Parent $DebugLogPath) "RawDumps" } else { Join-Path $PWD "RawDumps" }
    if (-not (Test-Path -LiteralPath $DumpDir)) { New-Item -ItemType Directory -Path $DumpDir -Force | Out-Null }
    $RawLogPath = Join-Path $DumpDir "Raw_$TargetIP.txt"
    $RedactedOutput = $RawOutput -replace '(?ms)(^.*?>\s*show\s+configuration\s*\|\s*display\s+set[^\r\n]*[\r\n]+).*?(?=[\r\n]+(?:\{[^}]+\}[\r\n]+)?\S+@\S+[>#]|\z)', '$1[CONFIGURATION REDACTED - not written to RawDumps by design; see the Configuration field in NetworkMap output]'
    if (Test-MapperLogPrivacyEnabled) { return (Save-PrivateRawDump -Name "Raw_$TargetIP.txt" -Text $RedactedOutput -DumpDir $DumpDir) }
    $RedactedOutput | Out-File -LiteralPath $RawLogPath -Force -Encoding utf8
    return $RawLogPath
}

# "Anonymize logs" on (lib\LogPrivacy.ps1): the dump and its file name (Raw_<ip>.txt) are anonymized
# before they are written; when that fails nothing is written.
function Save-PrivateRawDump {
    param([string]$Name, [string]$Text, [string]$DumpDir)
    try {
        $Safe = ConvertTo-MapperPrivateText -Text $Text -SecretValues @($Password)
        $Path = Join-Path $DumpDir (ConvertTo-MapperPrivateFileName -Name $Name)
        [System.IO.File]::WriteAllText($Path, [string]$Safe, (New-Object System.Text.UTF8Encoding($false)))
        return $Path
    } catch { return $null }
}

# No redaction needed - ssh's stderr carries no secrets, but its known-hosts line proves a handshake.
function Save-RawErrDump {
    param([string]$ErrOutput)
    $DumpDir = if ($DebugLogPath) { Join-Path (Split-Path -Parent $DebugLogPath) "RawDumps" } else { Join-Path $PWD "RawDumps" }
    if (-not (Test-Path -LiteralPath $DumpDir)) { New-Item -ItemType Directory -Path $DumpDir -Force | Out-Null }
    $RawErrLogPath = Join-Path $DumpDir "RawErr_$TargetIP.txt"
    if (Test-MapperLogPrivacyEnabled) { return (Save-PrivateRawDump -Name "RawErr_$TargetIP.txt" -Text $ErrOutput -DumpDir $DumpDir) }
    $ErrOutput | Out-File -LiteralPath $RawErrLogPath -Force -Encoding utf8
    return $RawErrLogPath
}

$Logs = [System.Collections.Generic.List[string]]::new()

function Write-LogMsg {
    param([string]$msg)
    # Scrubbed before it reaches $Logs or the file: an exception text can carry anything.
    $Line = Protect-JunosLogLine -Text "[$TargetIP] $msg" -Secrets @($Password) -Username $Username
    $Logs.Add($Line)
    # Many workers, the orchestrator and the web server share this log: Add-JunosLogText (SshHelpers.ps1)
    # serialises every writer on one named mutex per log file.
    if ($DebugLogPath) { Add-JunosLogText -Path $DebugLogPath -Lines @("[$(Get-JunosLogTimestamp)] $Line") }
}

# ReadToEndAsync completes when the child closes its end, so a killed ssh.exe resolves immediately.
# .Result rethrows a faulted task; an unreadable stream is reported as empty.
function Get-StreamTaskText {
    param($Task)
    try {
        if ($Task.Wait(5000)) {
            $Text = $Task.Result
            if ($null -ne $Text) { return $Text }
        }
    } catch {}
    return ""
}

# Streaming state shared by the helpers below - a hashtable, because a function cannot assign its
# caller's variables. Echoes: one @{ Key; At } per echoed command, in arrival order.
$Stream = @{ Echoes = [System.Collections.Generic.List[object]]::new(); ScanFrom = 0; KeyOrder = $null
             LldpPublished = $false; ConfigReused = $false
             LldpAt = $null; LldpAtEnd = $false; Phase2At = $null; Phase2Reason = $null }
# An echoed command behind a real prompt, as Split-JunosCaptureSections recognises one. The streaming
# form needs the line's newline (a partial line is rescanned next time); the final pass also accepts
# end of stream, where the closing quit often has none.
$EchoPattern = '(?:\{[^{}\r\n]+\}[ \t]*)?[^\s>#{}]+@[^\s@>#{}]+[>#][ \t]*(?<cmd>show[ \t]+[^\r\n]*?|quit)[ \t]*\r?\n'
$EchoPatternFinal = '(?:\{[^{}\r\n]+\}[ \t]*)?[^\s>#{}]+@[^\s@>#{}]+[>#][ \t]*(?<cmd>show[ \t]+[^\r\n]*?|quit)[ \t]*(?:\r?\n|\z)'

function Update-EchoLog {
    param([System.Text.StringBuilder]$Buffer, [double]$AtSeconds, [switch]$Final)
    $Len = $Buffer.Length
    $From = $Stream.ScanFrom
    if ($From -ge $Len) { return }
    $Text = $Buffer.ToString($From, $Len - $From)
    $Pattern = if ($Final) { $EchoPatternFinal } else { $EchoPattern }
    $LastEnd = 0
    foreach ($M in [regex]::Matches($Text, $Pattern, 'IgnoreCase')) {
        $Cmd = $M.Groups['cmd'].Value.Trim()
        $Key = if ($Cmd -match '^(?i)quit$') { 'QUIT' } else { Get-JunosSectionKeyForCommand -Command $Cmd }
        $Stream.Echoes.Add(@{ Key = $Key; At = $AtSeconds })
        $LastEnd = $M.Index + $M.Length
    }
    # A prompt line is far shorter than 512 characters, so an incomplete one at the tail is rescanned.
    $Stream.ScanFrom = [Math]::Max($From + $LastEnd, $Len - 512)
}

# A section is complete once the echo of any LATER command of the batch has arrived (or, for a command
# the release refused without an echo of its own, once a later one did).
function Test-SectionDone {
    param([string]$Key)
    $Pos = $Stream.KeyOrder.IndexOf($Key)
    foreach ($E in $Stream.Echoes) { if ($E.Key -and $Stream.KeyOrder.IndexOf([string]$E.Key) -gt $Pos) { return $true } }
    return $false
}

function Publish-EarlyLldp {
    # -AtEnd: the session ended before the section was seen complete (read by the field check).
    param([System.Text.StringBuilder]$Buffer, [double]$AtSeconds, [switch]$AtEnd)
    $Stream.LldpPublished = $true
    $Stream.LldpAt = [Math]::Round($AtSeconds, 2)
    $Stream.LldpAtEnd = [bool]$AtEnd
    try {
        $Dict = Split-JunosCaptureSections -RawOutput ($Buffer.ToString() -replace "`r`n", "`n")
        $Early = @(Get-JunosLldpEarlyNeighbors -Text $Dict["LLDP"] -TargetIP $TargetIP)
        Write-LogMsg ("EARLY LLDP: {0} neighbour address(es) readable after {1:0.0} s" -f $Early.Count, $AtSeconds)
        if ($EarlyNeighborSink -and $Early.Count -gt 0) {
            $EarlyNeighborSink.Enqueue(@{ SourceIP = $TargetIP; Neighbors = $Early; AtSeconds = [Math]::Round($AtSeconds, 1) })
        }
    } catch {
        Write-LogMsg "EARLY LLDP: the LLDP section could not be read early ($($_.Exception.Message)); its neighbours are queued when the scan finishes."
    }
}

# Phase 2 of the batch once the newest commit is known: without "show configuration" when it matches
# the previous snapshot's record, the whole of Phase2 otherwise.
function Resolve-ConfigDecision {
    param([System.Text.StringBuilder]$Buffer, [hashtable]$Plan)
    $Current = $null
    try {
        $Dict = Split-JunosCaptureSections -RawOutput ($Buffer.ToString() -replace "`r`n", "`n")
        $Current = ConvertFrom-JunosSystemCommit -Text $Dict["COMMIT"]
    } catch {}
    if (Test-JunosCommitUnchanged -Previous $PreviousConfig.Commit -Current $Current) {
        $Stream.ConfigReused = $true
        return @($Plan.Phase2 | Where-Object { $_ -notmatch '^show configuration' })
    }
    $Why = if ($null -eq $Current) { 'no readable commit record' } else { "newest commit $($Current.Time) by $($Current.User) differs from the previous snapshot's" }
    Write-LogMsg "CONFIG: fetching ($Why)"
    return $Plan.Phase2
}

function Write-Phase2 {
    param($Process, [string[]]$Commands)
    foreach ($Cmd in $Commands) { $Process.StandardInput.WriteLine($Cmd) }
    $Process.StandardInput.Close()
}

# Seconds per section key: from its echo to the next echo (or the end of the stream).
function Get-SectionSeconds {
    param([double]$EndSeconds)
    $Out = @{}
    for ($I = 0; $I -lt $Stream.Echoes.Count; $I++) {
        $Key = [string]$Stream.Echoes[$I].Key
        if (-not $Key -or $Key -eq 'QUIT') { continue }
        $Until = if ($I + 1 -lt $Stream.Echoes.Count) { [double]$Stream.Echoes[$I + 1].At } else { $EndSeconds }
        $Secs = [Math]::Max(0, $Until - [double]$Stream.Echoes[$I].At)
        if ($Out.ContainsKey($Key)) { $Out[$Key] = $Out[$Key] + $Secs } else { $Out[$Key] = $Secs }
    }
    foreach ($K in @($Out.Keys)) { $Out[$K] = [Math]::Round($Out[$K], 1) }
    return $Out
}

function Invoke-InteractiveBatch {
    $SshArgs = Get-JunosSshArgs -Username $Username -TargetIP $TargetIP
    # ssh.exe is started DIRECTLY, not via `cmd.exe /c`: Windows does not kill a child with its parent
    # and .NET Framework 4.x has no Kill(entireProcessTree), so killing a wrapper left ssh.exe holding
    # the session and a write handle on the unredacted config text.
    $SshArgText = $SshArgs -join ' '
    if ($SshExe) {
        # Test hook: quote the prefix (a script path may hold spaces); the ssh arguments never do.
        $Prefix = @($SshPrefixArgs | ForEach-Object { if ([string]$_ -match '\s') { '"' + $_ + '"' } else { [string]$_ } })
        $SshArgText = (@($Prefix) + @($SshArgs)) -join ' '
    } else {
        $SshExe = "ssh.exe"
        $SshCmd = Get-Command "ssh.exe" -CommandType Application -ErrorAction SilentlyContinue
        if ($SshCmd) { $SshExe = @($SshCmd)[0].Source }
    }
    # No quoting needed (the regexes admit no whitespace); ArgumentList doesn't exist on .NET 4.x.
    $ProcInfo = New-Object System.Diagnostics.ProcessStartInfo($SshExe, $SshArgText)
    $ProcInfo.UseShellExecute = $false; $ProcInfo.CreateNoWindow = $true
    $ProcInfo.RedirectStandardInput = $true
    $ProcInfo.RedirectStandardOutput = $true
    $ProcInfo.RedirectStandardError = $true
    # Junos emits UTF-8; the default here is the console codepage, which mangles multi-byte text.
    $ProcInfo.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $ProcInfo.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    foreach ($EnvKey in $AskPass.EnvironmentVariables.Keys) { $ProcInfo.EnvironmentVariables[$EnvKey] = $AskPass.EnvironmentVariables[$EnvKey] }

    if ($HumanReadable) { Write-Host "  -> Establishing Interactive Shell & Injecting Commands..." -ForegroundColor DarkGray }

    $Process = $null
    # If ssh.exe exits immediately the pipe breaks and WriteLine throws; the finally still cleans up.
    $Output = ""; $ErrText = ""; $TimedOut = $false; $ExitCode = $null
    $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        # A missing ssh.exe throws a Win32Exception naming nothing actionable - rethrow with the path.
        try {
            # 5.1 would otherwise send a UTF-8 BOM ahead of the first line (SshHelpers.ps1).
            Repair-JunosStdinEncoding
            $Process = [System.Diagnostics.Process]::Start($ProcInfo)
        } catch {
            throw "Could not start ssh.exe ('$SshExe'): $_. Install the Windows OpenSSH client (Settings > Apps > Optional features > OpenSSH Client) or put ssh.exe on PATH."
        }
        # Both reads start BEFORE the first write: reading one synchronously deadlocks on a full pipe.
        # stdout is read in chunks as it arrives (not ReadToEndAsync) so the LLDP section can be handed
        # to the orchestrator, and the configuration decision made, while the session is still running.
        $OutBuffer = [System.Text.StringBuilder]::new()
        $CharBuf = New-Object char[] 16384
        $OutTask = $Process.StandardOutput.ReadAsync($CharBuf, 0, $CharBuf.Length)
        $ErrTask = $Process.StandardError.ReadToEndAsync()

        foreach ($Cmd in $Plan.Phase1) { $Process.StandardInput.WriteLine($Cmd) }
        $Phase2Written = $false
        if (-not $DecideConfig) {
            Write-Phase2 -Process $Process -Commands $Plan.Phase2; $Phase2Written = $true
            $Stream.Phase2At = 0; $Stream.Phase2Reason = 'with the first phase'
        }

        $Eof = $false
        $LastOutputAt = $null
        while ($true) {
            if ($OutTask.Wait(200)) {
                $Got = 0
                try { $Got = $OutTask.Result } catch { $Got = 0 }
                if ($Got -le 0) { $Eof = $true; break }
                [void]$OutBuffer.Append($CharBuf, 0, $Got)
                $LastOutputAt = $Stopwatch.Elapsed.TotalSeconds
                Update-EchoLog -Buffer $OutBuffer -AtSeconds $LastOutputAt
                $OutTask = $Process.StandardOutput.ReadAsync($CharBuf, 0, $CharBuf.Length)
            }
            $Now = $Stopwatch.Elapsed.TotalSeconds
            if (-not $Stream.LldpPublished -and (Test-SectionDone -Key 'LLDP')) { Publish-EarlyLldp -Buffer $OutBuffer -AtSeconds $Now }
            if (-not $Phase2Written) {
                # Decided as soon as the commit record is complete (the next command's echo arrived). The
                # fallbacks fetch the configuration: the output went quiet for 5 s (the CLI may be waiting
                # for input) or 30 s passed without a readable record.
                $Idle = ($null -ne $LastOutputAt) -and ($Now - $LastOutputAt -gt 5)
                if ((Test-SectionDone -Key 'COMMIT') -or $Idle -or $Now -gt 30) {
                    $Stream.Phase2At = [Math]::Round($Now, 2)
                    $Stream.Phase2Reason = if (Test-SectionDone -Key 'COMMIT') { 'commit record complete' } elseif ($Idle) { 'output idle for 5 s' } else { 'no commit record after 30 s' }
                    $Phase2 = Resolve-ConfigDecision -Buffer $OutBuffer -Plan $Plan
                    try { Write-Phase2 -Process $Process -Commands $Phase2 } catch { Write-LogMsg "Could not write the rest of the batch (the session already ended): $($_.Exception.Message)" }
                    $Phase2Written = $true
                }
            }
            if ($Now -gt $BatchTimeoutSeconds) {
                # Targets ssh.exe itself. Kill() races HasExited and throws if it exited in between.
                try { $Process.Kill() } catch {}
                $TimedOut = $true
                Write-LogMsg "TIMEOUT: the command batch was still running after $BatchTimeoutSeconds s, so the SSH session was stopped. Output received up to that point is kept."
                break
            }
        }
        # After a kill the pending read completes with what was buffered, then end-of-stream.
        if (-not $Eof) {
            $DrainClock = [System.Diagnostics.Stopwatch]::StartNew()
            while ($DrainClock.Elapsed.TotalSeconds -lt 5 -and $OutTask.Wait(1000)) {
                $Got = 0
                try { $Got = $OutTask.Result } catch { $Got = 0 }
                if ($Got -le 0) { break }
                [void]$OutBuffer.Append($CharBuf, 0, $Got)
                $OutTask = $Process.StandardOutput.ReadAsync($CharBuf, 0, $CharBuf.Length)
            }
        }
        $EndSeconds = $Stopwatch.Elapsed.TotalSeconds
        # Kill() is async: ExitCode isn't valid until teardown finishes.
        if (-not $Process.WaitForExit(10000)) { try { $Process.Kill() } catch {}; $Process.WaitForExit() }

        $Output = $OutBuffer.ToString()
        Update-EchoLog -Buffer $OutBuffer -AtSeconds $EndSeconds -Final
        if (-not $Stream.LldpPublished -and $OutBuffer.Length -gt 0) { Publish-EarlyLldp -Buffer $OutBuffer -AtSeconds $EndSeconds -AtEnd }
        # Named $ErrText, not $Error - $Error is PowerShell's automatic error-history variable.
        $ErrText = Get-StreamTaskText -Task $ErrTask
        try { $ExitCode = $Process.ExitCode } catch { $ExitCode = $null }
    } finally {
        if ($Process) {
            # A WriteLine throwing on a broken pipe skips the timeout kill above.
            try { if (-not $Process.HasExited) { $Process.Kill() } } catch {}
            $Process.Dispose()
        }
    }

    return @{
        Output = $Output; Error = $ErrText; TimedOut = $TimedOut
        ExitCode = $ExitCode; ElapsedSeconds = [Math]::Round($Stopwatch.Elapsed.TotalSeconds, 1)
        SectionSeconds = (Get-SectionSeconds -EndSeconds $EndSeconds)
    }
}

# The initializer lives in JunosParsers.ps1 with the parse that fills it, so a test can build the same
# node from a synthetic capture. FleetCrawl.ps1's placeholder mirrors it key-for-key.
$NodeData = New-JunosNodeData -TargetIP $TargetIP

# Decided before the session: the model is only read after the batch has been written.
$SkipPoe = ($null -ne $PoeHint) -and ($PoeHint.Skip -eq $true)
# With a previous commit record and configuration, Phase 2 waits for "show system commit" to answer.
$DecideConfig = ($null -ne $PreviousConfig) -and ($null -ne $PreviousConfig.Commit) -and
    -not [string]::IsNullOrWhiteSpace([string]$PreviousConfig.Configuration) -and ([string]$PreviousConfig.Configuration -ne 'Unknown')
$Plan = Get-JunosBatchPlan -SkipPoe:$SkipPoe -Quick:$Quick
# The session cap. INVARIANT (Run-Tests.ps1): below the orchestrators' abandon deadlines - 145 s for a
# crawl, $script:QuickCheckAbandonSeconds for a quick check.
$BatchTimeoutSeconds = 120
if ($Quick) {
    $BatchTimeoutSeconds = 40
    $DecideConfig = $false
    # Nothing to hand over early: the quick check follows no neighbour.
    $Stream.LldpPublished = $true
}
$KeyOrder = [System.Collections.Generic.List[string]]::new()
foreach ($Cmd in @($Plan.Phase1) + @($Plan.Phase2)) {
    $K = if ($Cmd -eq 'quit') { 'QUIT' } else { Get-JunosSectionKeyForCommand -Command $Cmd }
    if ($K -and -not $KeyOrder.Contains($K)) { $KeyOrder.Add($K) }
}
$Stream.KeyOrder = $KeyOrder

try {
    if ($HumanReadable) { Write-Host "`nGathering node data for $TargetIP..." -ForegroundColor Cyan }

    $Result = Invoke-InteractiveBatch
    # Set before the output is even inspected: a session that timed out still produced its partial
    # data at this moment, and an age is exactly what makes partial data usable.
    $NodeData.CaptureTimestamp = (Get-Date).ToUniversalTime().ToString("o")

    $NodeData.ScanSeconds = $Result.ElapsedSeconds
    $NodeData.SectionSeconds = $Result.SectionSeconds
    if ($Result.SectionSeconds -and $Result.SectionSeconds.Count -gt 0) {
        $Slowest = @($Result.SectionSeconds.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Key) $($_.Value)s" })
        Write-LogMsg "TIMING: session $($Result.ElapsedSeconds)s; slowest sections: $($Slowest -join ', ')"
    }

    $RawOutput = $Result.Output
    # Normalize to bare LF so no regex below has to tolerate a mix.
    if ($RawOutput) { $RawOutput = $RawOutput -replace "`r`n", "`n" }
    if ($FieldCheck) {
        $Capture = @{
            RawOutput = $RawOutput; Echoes = @($Stream.Echoes); ExitCode = $Result.ExitCode; TimedOut = $Result.TimedOut
            LldpAt = $Stream.LldpAt; LldpAtEnd = $Stream.LldpAtEnd; Phase2At = $Stream.Phase2At; Phase2Reason = $Stream.Phase2Reason
            DecideConfig = [bool]$DecideConfig; ConfigReused = [bool]$Stream.ConfigReused
        }
    }

    if ($Log -and -not [string]::IsNullOrWhiteSpace($RawOutput)) {
        $RawLogPath = Save-RawDump -RawOutput $RawOutput
        Write-LogMsg "Raw payload saved to $RawLogPath (configuration output redacted)"
    } elseif ($Result.TimedOut -and -not [string]::IsNullOrWhiteSpace($RawOutput)) {
        # Partial output from a killed batch shows how far it got, so dump it even without -Log.
        $RawLogPath = Save-RawDump -RawOutput $RawOutput
        Write-LogMsg "Partial payload (session timed out) saved to $RawLogPath (configuration output redacted)"
    }

    if ([string]::IsNullOrWhiteSpace($RawOutput)) {
        # ssh's stderr says WHY (timed out, permission denied, host key failure), capped so it can't
        # blow up the log. The pty advisory is benign but often the ONLY stderr line, which sent
        # operators chasing pty problems - filtered here; Save-RawErrDump keeps the original.
        $PtyAdvisory = 'Pseudo-terminal will not be allocated because stdin is not a terminal\.?'
        $SshSaid = if (-not [string]::IsNullOrWhiteSpace($Result.Error)) {
            $Trimmed = (($Result.Error -split "`r?`n" | Where-Object { $_ -notmatch $PtyAdvisory }) -join "`n").Trim()
            if ([string]::IsNullOrWhiteSpace($Trimmed)) {
                "nothing except the harmless 'Pseudo-terminal will not be allocated' notice (this computer's ssh_config sets RequestTTY)"
            } elseif ($Trimmed.Length -gt 4000) { $Trimmed.Substring(0, 4000) + "...(truncated)" } else { $Trimmed }
        } else { "nothing (no error output)" }
        # Matched against the raw stderr, as the ScanStatus below is.
        $FailClass = Get-JunosScanFailureClass -Stderr $Result.Error
        # The plain-words cause first, then ssh's own words, then the timing tag. The tag tells "ssh
        # exited with nothing to show" from "idle until our WaitForExit killed it".
        $WhatHappened = switch ($FailClass) {
            'AuthFailed' { 'Login rejected: the switch answered SSH but refused the username/password.' }
            'Refused'    { 'Connection refused: the switch, or a firewall in front of it, refused SSH on port 22.' }
            'DnsFailed'  { 'Name lookup failed: nothing was contacted.' }
            'NoRoute'    { 'No route: this computer has no network path to the address.' }
            'Timeout'    { 'Connection timed out: no answer to SSH on port 22.' }
            default {
                if ($Result.TimedOut) { "No output: the SSH session sat silent until the $BatchTimeoutSeconds s limit and was stopped." }
                elseif ($SshSaid -like 'nothing*') {
                    $HowEnded = if ("$($Result.ExitCode)" -eq '0') { 'ssh ended without an error' } else { "ssh exited (code $($Result.ExitCode)) without saying why" }
                    "No output: $HowEnded but the switch sent nothing back - usually the session was closed right after login (a login class without CLI access, or a forced command). Try logging in by hand with the same account."
                }
                else { 'No output: ssh ended before the switch sent anything back.' }
            }
        }
        $DiagTag = "[exit=$($Result.ExitCode) elapsed=$($Result.ElapsedSeconds)s timedOut=$($Result.TimedOut)]"
        $ErrSummary = "$WhatHappened ssh said: $SshSaid $DiagTag"
        if ($HumanReadable) { Write-Host "  [!] $($TargetIP): no data collected. $ErrSummary" -ForegroundColor Red }
        Write-LogMsg "CRITICAL: no data collected ($FailClass). $ErrSummary"
        if (-not [string]::IsNullOrWhiteSpace($Result.Error)) {
            try {
                $RawErrLogPath = Save-RawErrDump -ErrOutput $Result.Error
                Write-LogMsg "ssh error output saved to $RawErrLogPath"
            } catch { Write-LogMsg "Could not save the ssh error output to RawDumps: $_" }
        }
        # This early return skips the hashtable-to-array conversion, so force @() or JSON emits "{}".
        $NodeData.Interfaces = @()
        # Classified from $Result.Error, not $ErrSummary - the latter carries the explanation and tag.
        $NodeData.ScanStatus = $FailClass
        $NodeData.ScanError = $ErrSummary
        if ($FieldCheck) { return @{ Node = $NodeData; Logs = $Logs; Capture = $Capture } }
        return @{ Node = $NodeData; Logs = $Logs }
    }

    # Everything from here to the finished node is ConvertFrom-JunosCapture (JunosParsers.ps1, dot-sourced
    # above - this script is what every runspace and job runs, so the parsers load wherever it does).
    # $NodeData is filled in place: a parser fault part-way through keeps every field read before it,
    # and the catch below then marks the node Error. The same call decides Partial: a timeout, a section
    # the session never reached, or an ssh exit before the closing quit was echoed.
    $ParseLog = [System.Collections.Generic.List[string]]::new()
    try {
        $null = ConvertFrom-JunosCapture -RawOutput $RawOutput -TargetIP $TargetIP -NodeData $NodeData `
            -LogMessages $ParseLog -TimedOut:$Result.TimedOut -ExitCode $Result.ExitCode -PoeHint $PoeHint `
            -ReusedConfiguration $(if ($Stream.ConfigReused) { [string]$PreviousConfig.Configuration } else { $null }) -Quick:$Quick
    } finally {
        foreach ($ParseLogLine in $ParseLog) { Write-LogMsg $ParseLogLine }
    }

    # A session that died early (not timed out - that case was dumped above) shows how far it got too.
    if ($NodeData.ScanStatus -eq "Partial" -and -not $Log -and -not $Result.TimedOut) {
        try {
            $RawLogPath = Save-RawDump -RawOutput $RawOutput
            Write-LogMsg "Partial payload (session ended early) saved to $RawLogPath (configuration output redacted)"
        } catch { Write-LogMsg "Could not save the partial output to RawDumps: $_" }
    }

} catch {
    Write-LogMsg "CRITICAL: internal error while reading this switch's output (a parser fault, not a switch problem): $_"
    Write-LogMsg "Stack trace (for a bug report): $($_.ScriptStackTrace)"
    # Reached only after a successful session, so anything here is a parser fault - dump $RawOutput.
    if (-not [string]::IsNullOrWhiteSpace($RawOutput)) {
        try {
            $RawLogPath = Save-RawDump -RawOutput $RawOutput
            Write-LogMsg "The output that caused this error is saved to $RawLogPath (configuration redacted) - include it in a bug report."
        } catch { Write-LogMsg "Could not save the output to RawDumps: $_" }
    }
    if ($HumanReadable) { Write-Host "`n[!] Internal error while reading the switch output: $_ (details in the debug log)" -ForegroundColor Red }
    # Flagged so a parser failure isn't mistaken for a clean scan.
    $NodeData.ScanStatus = "Error"
    $NodeData.ScanError = "Internal error while reading this switch's output (the switch answered; the parser failed): $($_.ToString()). The raw output is in RawDumps\Raw_$TargetIP.txt when it could be saved."
}

# A completed parse has already converted Interfaces to its sorted array; one that threw part-way
# still holds the port-keyed hashtable, which must not reach JSON as "{}". A no-op on an array.
$NodeData.Interfaces = ConvertTo-JunosInterfaceArray -Interfaces $NodeData.Interfaces

# --- Human-readable CLI output ---
if ($HumanReadable) {
    Write-Host "`n==================================================================" -ForegroundColor Cyan
    Write-Host " SWITCH NODE REPORT: $($NodeData.DeviceIP) / $($NodeData.Hostname)" -ForegroundColor Yellow
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host "Junos Version : $($NodeData.JunosVersion)"
    Write-Host "Default GW    : $($NodeData.Gateway)"
    Write-Host "Uptime        : $($NodeData.Uptime)"
    Write-Host "Last Config   : $($NodeData.LastConfigured) by $($NodeData.LastConfiguredBy)"
    Write-Host "RE CPU / Mem  : $($NodeData.MasterCpuUtilization) / $($NodeData.MasterMemoryUtilization)"
    if ($NodeData.Alarms.Count -gt 0) {
        Write-Host "Alarms        : $($NodeData.Alarms.Count) ACTIVE" -ForegroundColor Red
    } else {
        Write-Host "Alarms        : None" -ForegroundColor Green
    }
    if ($NodeData.Configuration -ne "Unknown") {
        $ConfigLineCount = ($NodeData.Configuration -split "`n").Count
        Write-Host "Config Backup : $ConfigLineCount lines captured (not shown here - not written to RawDumps either; see the JSON output)" -ForegroundColor DarkGray
    } else {
        Write-Host "Config Backup : FAILED or empty" -ForegroundColor Red
    }
    if ($Log) { Write-Host "Raw Log Dump  : .\RawDumps\Raw_$TargetIP.txt" -ForegroundColor DarkGray }
    
    Write-Host "`n--- Stack Members ---" -ForegroundColor Cyan
    if ($NodeData.StackMembers.Count -gt 0) {
        $NodeData.StackMembers | Select-Object FPC, Role, Model, Serial | Format-Table -AutoSize | Out-String | Write-Host
    } else { Write-Host "No hardware info parsed.`n" -ForegroundColor DarkGray }
    
    Write-Host "--- LLDP Neighbors ---" -ForegroundColor Cyan
    if ($NodeData.Neighbors.Count -gt 0) {
        $NodeData.Neighbors | Select-Object LocalPort, Hostname, ManagementIP, RemotePort | Format-Table -AutoSize | Out-String | Write-Host
    } else { Write-Host "No neighbors found.`n" -ForegroundColor DarkGray }
    
    Write-Host "--- Active Edge Clients (Preview) ---" -ForegroundColor Cyan
    if ($NodeData.Clients.Count -gt 0) {
        $NodeData.Clients | Select-Object IP, Port, VLAN_Tag, Dot1x_State, Dot1x_User -First 15 | Format-Table -AutoSize | Out-String | Write-Host
        Write-Host " (Showing first 15 of $($NodeData.Clients.Count) clients...)`n" -ForegroundColor DarkGray
    } else { Write-Host "No clients found.`n" -ForegroundColor DarkGray }
    
    Write-Host "--- Interfaces (Preview) ---" -ForegroundColor Cyan
    if ($NodeData.Interfaces.Count -gt 0) {
        $PhysicalPorts = $NodeData.Interfaces | Where-Object { $_.Port -notmatch "\.\d+$" }
        $PhysicalPorts | Select-Object Port, Admin, Link, STP, PoE, Desc -First 15 | Format-Table -AutoSize | Out-String | Write-Host
        Write-Host " (Showing first 15 interfaces of $($PhysicalPorts.Count) total...)`n" -ForegroundColor DarkGray
    }
    exit
}

# Partial (a timeout or an early ssh exit that still delivered output) was decided inside
# ConvertFrom-JunosCapture, before the human-readable report above.

if ($FieldCheck) { return @{ Node = $NodeData; Logs = $Logs; Capture = $Capture } }
return @{ Node = $NodeData; Logs = $Logs }

} finally {
    if ($AskPass) { Remove-JunosAskPass -AskPassContext $AskPass }
}

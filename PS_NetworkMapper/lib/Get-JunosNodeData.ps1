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
    $RedactedOutput | Out-File -LiteralPath $RawLogPath -Force -Encoding utf8
    return $RawLogPath
}

# No redaction needed - ssh's stderr carries no secrets, but its known-hosts line proves a handshake.
function Save-RawErrDump {
    param([string]$ErrOutput)
    $DumpDir = if ($DebugLogPath) { Join-Path (Split-Path -Parent $DebugLogPath) "RawDumps" } else { Join-Path $PWD "RawDumps" }
    if (-not (Test-Path -LiteralPath $DumpDir)) { New-Item -ItemType Directory -Path $DumpDir -Force | Out-Null }
    $RawErrLogPath = Join-Path $DumpDir "RawErr_$TargetIP.txt"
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
        $OutTask = $Process.StandardOutput.ReadToEndAsync()
        $ErrTask = $Process.StandardError.ReadToEndAsync()

        $Process.StandardInput.WriteLine("set cli screen-length 0")
        # A forced pty with no real terminal gets sshd's default 80 columns, wrapping long records.
        $Process.StandardInput.WriteLine("set cli screen-width 0")
        $Process.StandardInput.WriteLine("show version")
        $Process.StandardInput.WriteLine("show virtual-chassis")
        $Process.StandardInput.WriteLine("show chassis hardware")
        $Process.StandardInput.WriteLine("show route 0/0 exact")
        $Process.StandardInput.WriteLine("show interfaces terse")
        $Process.StandardInput.WriteLine("show interfaces descriptions")
        $Process.StandardInput.WriteLine("show spanning-tree interface")
        # Section 4.3. One stanza per spanning-tree scope: root ID, root port, and the topology-change
        # count and age that answer "why is this broken NOW". The only net-new command in the batch;
        # "spanning-tree bridge" and "spanning-tree interface" are distinct prefixes, so no collision.
        $Process.StandardInput.WriteLine("show spanning-tree bridge")
        # Left out only on a model the orchestrator's hint says has no PoE hardware, where it answers
        # "syntax error, expecting <command>." and nothing else. ConvertFrom-JunosCapture records the
        # skip as an answered section with no PoE ports, so the capture is not Partial.
        if (-not $SkipPoe) { $Process.StandardInput.WriteLine("show poe interface") }
        # Three upgrades in place, not additions: each is a more detailed form of the command it
        # replaces, so the section key and the batch length are unchanged and the prefix collision
        # section 4.3 documents never arises.
        $Process.StandardInput.WriteLine("show dot1x interface detail")
        $Process.StandardInput.WriteLine("show lldp neighbors detail")
        $Process.StandardInput.WriteLine("show vlans extensive")
        $Process.StandardInput.WriteLine("show ethernet-switching table")
        $Process.StandardInput.WriteLine("show arp no-resolve expiration-time")
        # ORDERING: after ARP, then smallest/most-critical first, so a timeout costs the least.
        $Process.StandardInput.WriteLine("show system uptime")
        $Process.StandardInput.WriteLine("show chassis alarms")
        $Process.StandardInput.WriteLine("show chassis routing-engine")
        $Process.StandardInput.WriteLine("show configuration | display set")
        $Process.StandardInput.WriteLine("show interfaces extensive")
        $Process.StandardInput.WriteLine("quit")
        $Process.StandardInput.Close()

        $Process.WaitForExit(120000) | Out-Null
        if (-not $Process.HasExited) {
            # Targets ssh.exe itself. Kill() races HasExited and throws if it exited in between.
            try { $Process.Kill() } catch {}
            $TimedOut = $true
            Write-LogMsg "TIMEOUT: the command batch was still running after 120 s, so the SSH session was stopped. Output received up to that point is kept."
            # Kill() is async: ExitCode isn't valid until teardown finishes.
            $Process.WaitForExit()
        }

        $Output = Get-StreamTaskText -Task $OutTask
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
    }
}

# The initializer lives in JunosParsers.ps1 with the parse that fills it, so a test can build the same
# node from a synthetic capture. FleetCrawl.ps1's placeholder mirrors it key-for-key.
$NodeData = New-JunosNodeData -TargetIP $TargetIP

# Decided before the session: the batch is written blind, so the model cannot be read mid-session.
$SkipPoe = ($null -ne $PoeHint) -and ($PoeHint.Skip -eq $true)

try {
    if ($HumanReadable) { Write-Host "`nGathering node data for $TargetIP..." -ForegroundColor Cyan }

    $Result = Invoke-InteractiveBatch
    # Set before the output is even inspected: a session that timed out still produced its partial
    # data at this moment, and an age is exactly what makes partial data usable.
    $NodeData.CaptureTimestamp = (Get-Date).ToUniversalTime().ToString("o")

    $RawOutput = $Result.Output
    # Normalize to bare LF so no regex below has to tolerate a mix.
    if ($RawOutput) { $RawOutput = $RawOutput -replace "`r`n", "`n" }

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
                if ($Result.TimedOut) { 'No output: the SSH session sat silent until the 120 s limit and was stopped.' }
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
            -LogMessages $ParseLog -TimedOut:$Result.TimedOut -ExitCode $Result.ExitCode -PoeHint $PoeHint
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

return @{ Node = $NodeData; Logs = $Logs }

} finally {
    if ($AskPass) { Remove-JunosAskPass -AskPassContext $AskPass }
}

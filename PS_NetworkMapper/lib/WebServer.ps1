# The web server's main thread: the routes that touch the crawl/rescan/ping jobs, the schedule, the
# log and change caches and Configuration.json (queued to it by the request threads, answered one at a
# time), the console, and Start-MapperWebServer, which starts the listener and the request threads.
# The request side (gate, sessions, the routes that run on the request threads) is lib\WebCore.ps1;
# accounts and sign-in are lib\WebAuth.ps1; HTTPS for -Remote is lib\WebRemote.ps1.
# Dot-source it, then Start-MapperWebServer.

. (Join-Path $PSScriptRoot "WebCore.ps1")
. (Join-Path $PSScriptRoot "FleetCrawl.ps1")
# Settings > Scheduled crawls: the in-process schedule and the Windows task routes.
. (Join-Path $PSScriptRoot "WebSchedule.ps1")
# The Analysis dashboard's Change history: the change report routes (/api/changes...).
. (Join-Path $PSScriptRoot "WebChanges.ps1")
# The Logs list's viewer: pages of a log, as written or anonymized (/api/logs/view).
. (Join-Path $PSScriptRoot "WebLogs.ps1")
# The in-browser SSH terminal (/api/terminal/check, the /api/terminal/ws WebSocket).
. (Join-Path $PSScriptRoot "WebTerminal.ps1")
# Its credential seam, filled in with the viewer's accounts (replaces the placeholder functions).
. (Join-Path $PSScriptRoot "WebTerminalAccounts.ps1")

# Resolves the ENGINE executable, not the host process: in the ISE, MainModule.FileName is
# powershell_ise.exe, whose -File opens the file in the editor - yet Start-Process still succeeds,
# so every click reports "launched" while leaking a plaintext credential file.
function Get-PowerShellEnginePath {
    $Candidates = @()
    if ($PSHOME) {
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            # "pwsh.exe for Windows and pwsh for macOS and Linux" - try both, no platform test.
            $Candidates += (Join-Path $PSHOME "pwsh.exe")
            $Candidates += (Join-Path $PSHOME "pwsh")
        } else {
            $Candidates += (Join-Path $PSHOME "powershell.exe")
        }
    }
    foreach ($Candidate in $Candidates) {
        if ([System.IO.File]::Exists($Candidate)) { return $Candidate }
    }

    # Correct whenever the host IS the engine; the ISE is excluded or the bug above returns.
    $HostPath = try { [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName } catch { $null }
    if (-not [string]::IsNullOrWhiteSpace($HostPath) -and
        [System.IO.Path]::GetFileName($HostPath) -ne "powershell_ise.exe") {
        return $HostPath
    }
    return "powershell.exe"
}

# Launches Connect-Switch.ps1. Fixed script, no free-form command surface, $TargetIP regex-locked.
function Invoke-ConnectAction {
    param($Response, [string]$Body, [string]$ConnectScriptPath, [string]$JunosUsername, [string]$JunosPassword, [string]$PowerShellExePath = "powershell.exe", [string[]]$AllowedScopes)

    if ([string]::IsNullOrWhiteSpace($JunosUsername) -or [string]::IsNullOrWhiteSpace($JunosPassword)) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "No switch login is saved yet. Enter the Juniper username and password in the Settings tab, save, then try again." }
        return
    }

    $Parsed = $null
    try { $Parsed = $Body | ConvertFrom-Json } catch {}
    $TargetIP = if ($Parsed) { [string]$Parsed.ip } else { $null }

    if (-not $TargetIP -or $TargetIP -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\z') {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "That is not an IPv4 address. Enter the switch's management IP, for example 10.1.1.5." }
        return
    }

    # A manually-supplied target must clear the same fence crawl-discovered neighbors do.
    # Distinct from "outside the scopes": an empty list refuses everything, and "outside ()" reads
    # like a bug rather than the unconfigured state it is.
    if ($AllowedScopes.Count -eq 0) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "No crawl scope configured: nothing may be contacted until 'Allowed Scopes' is set. Add your management prefixes (for example 10.20.) in the Settings tab, save, then try again." }
        return
    }
    if (-not (Test-IpInAllowedScopes -IP $TargetIP -AllowedScopes $AllowedScopes)) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "$TargetIP is outside the Allowed Scopes ($($AllowedScopes -join ', ')). Check the address, or add its prefix under Allowed Scopes in the Settings tab." }
        return
    }

    # Outside the try so the catch can see it; Connect-Switch.ps1 normally removes it itself.
    $CredFile = $null
    try {
        $CredFile = New-JunosCredentialFile -Username $JunosUsername -Password $JunosPassword
        $ArgString = @("-NoExit", "-File", "`"$ConnectScriptPath`"", "-TargetIP", $TargetIP, "-CredentialFile", "`"$CredFile`"") -join ' '
        Start-Process -FilePath $PowerShellExePath -ArgumentList $ArgString | Out-Null
        Write-MapperActorAudit -Event 'connect.window-opened' -Target $TargetIP
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "launched"; ip = $TargetIP }
    } catch {
        # If the body already went out, Start-Process succeeded and the file is about to be read.
        if ($script:WebResponseStarted) {
            Write-MapperDebugLog "CONNECT ABORTED [$TargetIP] Client disconnected mid-response: $_"
            return
        }
        # Launch failed before Connect-Switch.ps1 could clean up its own credential file.
        if ($CredFile) { Remove-JunosCredentialFile -CredentialFile $CredFile }
        Write-MapperDebugLog "CONNECT ERROR [$TargetIP] Failed to launch SSH session: $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not open the SSH window for $($TargetIP): $_" }
    }
}

# Async because a scan can take ~50s and the accept loop serves one request at a time.
# The single-device rescan job: resolves the PoE hint for the device from the newest snapshot (the
# same Get-JunosPoeHintTable the crawl uses), then runs the worker and returns its result unchanged.
# Any hint failure just means no hint - the worker then sends "show poe interface" as it always did.
$script:RescanWithPoeHintScript = @'
param($WorkerPath, $TargetIP, $Username, $Password, $DebugLogPath, $SnapshotDir, $PoeHintsPath)
$WorkerArgs = @{ TargetIP = $TargetIP; Username = $Username; Password = $Password }
if ($DebugLogPath) { $WorkerArgs.DebugLogPath = $DebugLogPath }
try {
    . $PoeHintsPath
    if (Test-JunosWorkerTakesPoeHint -WorkerPath $WorkerPath) {
        $PoeHintTable = Get-JunosPoeHintTable -SnapshotDir $SnapshotDir
        $WorkerArgs.PoeHint = Get-JunosPoeHintForDevice -IP $TargetIP -Table $PoeHintTable
    }
} catch {}
& $WorkerPath @WorkerArgs
'@

function Invoke-RescanAction {
    param($Response, [string]$Body, [string]$WorkerPath, [string]$JunosUsername, [string]$JunosPassword, [string[]]$AllowedScopes)

    if ([string]::IsNullOrWhiteSpace($JunosUsername) -or [string]::IsNullOrWhiteSpace($JunosPassword)) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "No switch login is saved yet. Enter the Juniper username and password in the Settings tab, save, then try again." }
        return
    }

    $Parsed = $null
    try { $Parsed = $Body | ConvertFrom-Json } catch {}
    $TargetIP = if ($Parsed) { [string]$Parsed.ip } else { $null }

    if (-not $TargetIP -or $TargetIP -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\z') {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "That is not an IPv4 address. Enter the switch's management IP, for example 10.1.1.5." }
        return
    }

    # Distinct from "outside the scopes": an empty list refuses everything, and "outside ()" reads
    # like a bug rather than the unconfigured state it is.
    if ($AllowedScopes.Count -eq 0) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "No crawl scope configured: nothing may be contacted until 'Allowed Scopes' is set. Add your management prefixes (for example 10.20.) in the Settings tab, save, then try again." }
        return
    }
    if (-not (Test-IpInAllowedScopes -IP $TargetIP -AllowedScopes $AllowedScopes)) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "$TargetIP is outside the Allowed Scopes ($($AllowedScopes -join ', ')). Check the address, or add its prefix under Allowed Scopes in the Settings tab." }
        return
    }

    # Reap a previously-timed-out job that has since finished.
    for ($i = $script:OrphanedScans.Count - 1; $i -ge 0; $i--) {
        $Orphan = $script:OrphanedScans[$i]
        if ($Orphan.Handle.IsCompleted) {
            try {
                $Orphan.PS.EndInvoke($Orphan.Handle) | Out-Null
                Write-MapperDebugLog "RESCAN ORPHAN [$($Orphan.IP)] Job completed after client timeout (result discarded)"
            } catch {
                Write-MapperDebugLog "RESCAN ORPHAN [$($Orphan.IP)] Job completed after client timeout but failed: $_"
            }
            # Unguarded Dispose() would skip RemoveAt on throw, wedging this slot until restart.
            try { $Orphan.PS.Dispose() } catch {}
            # No ssh.exe reap here. The job has COMPLETED, so the worker's own finally has already killed
            # the one process it spawned; a reap keyed on "@<ip>" and a start time could only match some
            # other session to the same switch - an operator's Connect window opened while the rescan ran.
            $script:OrphanedScans.RemoveAt($i)
        }
    }

    # A result the browser never polled would hold the slot forever. Collected=true: already reaped.
    if ($script:PendingScan -and $script:PendingScan.Handle.IsCompleted) {
        $Finished = $script:PendingScan
        if (-not $Finished.Collected) {
            try {
                $Finished.PS.EndInvoke($Finished.Handle) | Out-Null
                Write-MapperDebugLog "RESCAN ORPHAN [$($Finished.IP)] Job completed after client abandoned poll (result discarded)"
            } catch {
                Write-MapperDebugLog "RESCAN ORPHAN [$($Finished.IP)] Job completed after client abandoned poll but failed: $_"
            }
            try { $Finished.PS.Dispose() } catch {}
            # No ssh.exe reap here. The job has COMPLETED, so the worker's own finally has already killed
            # the one process it spawned; a reap keyed on "@<ip>" and a start time could only match some
            # other session to the same switch - an operator's Connect window opened while the rescan ran.
        }
        $script:PendingScan = $null
    }

    if ($script:PendingScan) {
        Send-WebJson -Response $Response -StatusCode 409 -Object @{
            error = "A rescan of $($script:PendingScan.IP) (started by $($script:PendingScan.StartedBy)) is already running. Wait for it to finish, then try again."; jobId = $script:PendingScan.JobId; ip = $script:PendingScan.IP; startedBy = $script:PendingScan.StartedBy
        }
        return
    }

    # Never -HumanReadable (it ends in `exit`) and never -Log; -DebugLogPath IS passed.
    $JobId = [guid]::NewGuid().ToString()
    # The PoE hint is resolved INSIDE the job, not here: reading the previous snapshot
    # takes seconds, and this thread is the accept loop. The script returns exactly what the worker
    # returns, so Invoke-RescanStatusAction is unchanged.
    $PS = [powershell]::Create().AddScript($script:RescanWithPoeHintScript).
        AddArgument($WorkerPath).AddArgument($TargetIP).AddArgument($JunosUsername).AddArgument($JunosPassword).
        AddArgument([string]$script:DebugLogPath).AddArgument([string]$script:MapperConsoleSnapshotDir).
        AddArgument((Join-Path $PSScriptRoot "PoeHints.ps1"))
    $PS.RunspacePool = $script:RescanPool
    # Nothing else references $PS until BeginInvoke succeeds, so a throw here leaks it.
    try {
        $Handle = $PS.BeginInvoke()
    } catch {
        $PS.Dispose()
        throw
    }

    # Collected/Outcome: set on first completion so later polls get the same result.
    $script:PendingScan = [PSCustomObject]@{ PS = $PS; Handle = $Handle; IP = $TargetIP; JobId = $JobId; StartTime = (Get-Date); Collected = $false; Outcome = $null; StartedBy = (Get-MapperActor).User }
    Write-MapperActorAudit -Event 'rescan.started' -Target $TargetIP -Detail @{ jobId = $JobId }
    Send-WebJson -Response $Response -StatusCode 202 -Object @{ status = "started"; jobId = $JobId; ip = $TargetIP }
}

# Async for the same reason as Invoke-RescanAction: 4 pings at 2s can stall the loop ~8s.
function Invoke-PingAction {
    param($Response, [string]$Body)

    $Parsed = $null
    try { $Parsed = $Body | ConvertFrom-Json } catch {}
    $TargetIP = if ($Parsed) { [string]$Parsed.ip } else { $null }

    # Strict dotted-quad - stops this becoming a generic "resolve and probe anything" endpoint.
    if (-not $TargetIP -or $TargetIP -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\z') {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "That is not an IPv4 address. Enter the switch's management IP, for example 10.1.1.5." }
        return
    }

    for ($i = $script:OrphanedPings.Count - 1; $i -ge 0; $i--) {
        $Orphan = $script:OrphanedPings[$i]
        if ($Orphan.Handle.IsCompleted) {
            try {
                $Orphan.PS.EndInvoke($Orphan.Handle) | Out-Null
                Write-MapperDebugLog "PING ORPHAN [$($Orphan.IP)] Job completed after client timeout (result discarded)"
            } catch {
                Write-MapperDebugLog "PING ORPHAN [$($Orphan.IP)] Job completed after client timeout but failed: $_"
            }
            try { $Orphan.PS.Dispose() } catch {}
            $script:OrphanedPings.RemoveAt($i)
        }
    }

    if ($script:PendingPing -and $script:PendingPing.Handle.IsCompleted) {
        $Finished = $script:PendingPing
        if (-not $Finished.Collected) {
            try {
                $Finished.PS.EndInvoke($Finished.Handle) | Out-Null
                Write-MapperDebugLog "PING ORPHAN [$($Finished.IP)] Job completed after client abandoned poll (result discarded)"
            } catch {
                Write-MapperDebugLog "PING ORPHAN [$($Finished.IP)] Job completed after client abandoned poll but failed: $_"
            }
            try { $Finished.PS.Dispose() } catch {}
        }
        $script:PendingPing = $null
    }

    if ($script:PendingPing) {
        Send-WebJson -Response $Response -StatusCode 409 -Object @{
            error = "A ping of $($script:PendingPing.IP) is already running. Wait for it to finish, then try again."; jobId = $script:PendingPing.JobId; ip = $script:PendingPing.IP
        }
        return
    }

    $JobId = [guid]::NewGuid().ToString()
    $PS = [powershell]::Create().AddScript({
        param($TargetIP)
        try {
            # -Quiet avoided (no latency detail). PS 7+ returns one object per ping including timeouts,
            # so it must filter on Status; on 5.1 -ErrorAction Stop would discard earlier successes.
            if ($PSVersionTable.PSVersion.Major -ge 6) {
                $AllResults = Test-Connection -TargetName $TargetIP -Count 4 -TimeoutSeconds 2 -ErrorAction SilentlyContinue
                $Results = @($AllResults | Where-Object { $_.Status -eq 'Success' })
            } else {
                $Results = @(Test-Connection -ComputerName $TargetIP -Count 4 -ErrorAction SilentlyContinue)
            }
        } catch {
            # Zero replies, not a failure - an unreachable device is an expected result.
            $Results = @()
        }

        $ReplyCount = $Results.Count
        $Latencies = @($Results | ForEach-Object {
            if ($null -ne $_.PSObject.Properties['Latency']) { $_.Latency }
            elseif ($null -ne $_.PSObject.Properties['ResponseTime']) { $_.ResponseTime }
        } | Where-Object { $null -ne $_ })

        $AvgLatency = if ($Latencies.Count -gt 0) { [math]::Round(($Latencies | Measure-Object -Average).Average, 1) } else { $null }

        [PSCustomObject]@{ ReplyCount = $ReplyCount; AvgLatency = $AvgLatency }
    }).AddArgument($TargetIP)
    $PS.RunspacePool = $script:PingPool
    try {
        $Handle = $PS.BeginInvoke()
    } catch {
        $PS.Dispose()
        throw
    }

    $script:PendingPing = [PSCustomObject]@{ PS = $PS; Handle = $Handle; IP = $TargetIP; JobId = $JobId; StartTime = (Get-Date); Collected = $false; Outcome = $null }
    Send-WebJson -Response $Response -StatusCode 202 -Object @{ status = "started"; jobId = $JobId; ip = $TargetIP }
}

# Polled while a ping is outstanding; response shape mirrors Invoke-RescanStatusAction.
function Invoke-PingStatusAction {
    param($Response, [string]$JobId)

    if (-not $JobId -or -not $script:PendingPing -or $script:PendingPing.JobId -ne $JobId) {
        Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "The server no longer tracks this job (it was replaced by a newer one, or the server restarted). Start it again." }
        return
    }

    $Job = $script:PendingPing

    if ($Job.Handle.IsCompleted) {
        # Collect once and cache: EndInvoke throws if called twice, and a poll may be retried.
        if (-not $Job.Collected) {
            try {
                $Result = $Job.PS.EndInvoke($Job.Handle)

                # Non-terminating worker errors don't fail EndInvoke and surface nowhere else.
                if ($Job.PS.HadErrors) {
                    foreach ($ErrRecord in $Job.PS.Streams.Error) {
                        Write-MapperDebugLog "PING ERROR STREAM [$($Job.IP)] $ErrRecord"
                    }
                }
                if ($Job.PS.Streams.Warning.Count -gt 0) {
                    foreach ($WarnRecord in $Job.PS.Streams.Warning) {
                        Write-MapperDebugLog "PING WARNING STREAM [$($Job.IP)] $WarnRecord"
                    }
                }

                # Unwrap by index, matching how EndInvoke results are handled elsewhere here.
                $Payload = if ($Result -and $Result.Count -gt 0) { $Result[0] } else { $null }
                $ReplyCount = if ($Payload) { $Payload.ReplyCount } else { 0 }
                $AvgLatency = if ($Payload) { $Payload.AvgLatency } else { $null }

                $Job.Outcome = @{
                    status = "complete"; ok = $true; ip = $Job.IP
                    alive = ($ReplyCount -gt 0); sent = 4; received = $ReplyCount; avgLatencyMs = $AvgLatency
                }
            } catch {
                $Job.Outcome = @{ status = "complete"; ok = $false; ip = $Job.IP; reason = "the ping could not run on this computer ($_)" }
            }
            try { $Job.PS.Dispose() } catch {}
            $Job.Collected = $true
        }

        Send-WebJson -Response $Response -StatusCode 200 -Object $Job.Outcome
        return
    }

    $Elapsed = ((Get-Date) - $Job.StartTime).TotalSeconds
    if ($Elapsed -gt 20) {
        # Not force-stopped: .Stop() can't interrupt a synchronous native ping; the pool has slack.
        $script:OrphanedPings.Add($Job)
        $script:PendingPing = $null
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "timeout"; ip = $Job.IP; elapsedSeconds = [math]::Round($Elapsed) }
        return
    }

    Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "running"; ip = $Job.IP; elapsedSeconds = [math]::Round($Elapsed) }
}

# Polled by the browser every ~2s while a rescan is outstanding.
function Invoke-RescanStatusAction {
    param($Response, [string]$JobId)

    if (-not $JobId -or -not $script:PendingScan -or $script:PendingScan.JobId -ne $JobId) {
        Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "The server no longer tracks this job (it was replaced by a newer one, or the server restarted). Start it again." }
        return
    }

    $Job = $script:PendingScan

    if ($Job.Handle.IsCompleted) {
        if (-not $Job.Collected) {
            try {
                $Result = $Job.PS.EndInvoke($Job.Handle)

                if ($Job.PS.HadErrors) {
                    foreach ($ErrRecord in $Job.PS.Streams.Error) {
                        Write-MapperDebugLog "RESCAN ERROR STREAM [$($Job.IP)] $ErrRecord"
                    }
                }
                if ($Job.PS.Streams.Warning.Count -gt 0) {
                    foreach ($WarnRecord in $Job.PS.Streams.Warning) {
                        Write-MapperDebugLog "RESCAN WARNING STREAM [$($Job.IP)] $WarnRecord"
                    }
                }

                # ok:false omits `node` - a failed scan's fields are placeholders, not real data.
                $Logs = if ($Result -and $Result.Logs) { @($Result.Logs) } else { @() }
                $HasCritical = $false
                foreach ($LogLine in $Logs) { if ($LogLine -match 'CRITICAL') { $HasCritical = $true; break } }

                if (-not $Result -or -not $Result.Node -or $HasCritical) {
                    # Not replayed here: the worker's -DebugLogPath already wrote these lines. The
                    # reason follows the viewer's "Rescan failed: " - the status in plain words, the
                    # next step, then the worker's own explanation.
                    $FailReason = "no result came back from the scan (internal error) - see Mapper_Debug.log"
                    if ($Result -and $Result.Node) {
                        $FailHelp = Get-JunosScanStatusHelp -Status ([string]$Result.Node.ScanStatus)
                        $FailReason = "$($FailHelp.Status) - $($FailHelp.Summary). $($FailHelp.NextStep)"
                        if ($Result.Node.ScanError) { $FailReason = "$FailReason Details: $($Result.Node.ScanError)" }
                    }
                    $Job.Outcome = @{
                        status = "complete"; ok = $false; ip = $Job.IP
                        reason = $FailReason; logs = $Logs
                    }
                } else {
                    $Job.Outcome = @{ status = "complete"; ok = $true; ip = $Job.IP; node = $Result.Node; logs = $Logs }
                }
            } catch {
                $Job.Outcome = @{ status = "complete"; ok = $false; ip = $Job.IP; reason = "internal error while collecting the result ($_) - see Mapper_Debug.log" }
                Write-MapperDebugLog "RESCAN [$($Job.IP)] Scan failed: $_"
            }
            try { $Job.PS.Dispose() } catch {}
            # No ssh.exe reap here. The job has COMPLETED, so the worker's own finally has already killed
            # the one process it spawned; a reap keyed on "@<ip>" and a start time could only match some
            # other session to the same switch - an operator's Connect window opened while the rescan ran.
            $Job.Collected = $true
        }

        Send-WebJson -Response $Response -StatusCode 200 -Depth 20 -Object $Job.Outcome
        return
    }

    $Elapsed = ((Get-Date) - $Job.StartTime).TotalSeconds
    # INVARIANT: must outlast the worker's per-batch WaitForExit. Matches $JobAbandonSeconds.
    if ($Elapsed -gt 145) {
        # Not force-stopped: only the worker's own finally removes its plaintext %TEMP% password file.
        $script:OrphanedScans.Add($Job)
        $script:PendingScan = $null
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "timeout"; ip = $Job.IP; elapsedSeconds = [math]::Round($Elapsed) }
        return
    }

    Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "running"; ip = $Job.IP; elapsedSeconds = [math]::Round($Elapsed) }
}

# Async, same accept-loop reasoning as Invoke-RescanAction. One scan in flight; a second 409s.
function Invoke-ScanNetworkAction {
    param($Response, [string]$Body, [string]$WorkerPath, [string]$JunosUsername, [string]$JunosPassword,
          [string]$MaxConcurrent, [string[]]$AllowedScopes, [string]$SnapshotDir,
          [string]$AgentContextPath, [object[]]$AgentContextLocations)

    $Parsed = $null
    try { $Parsed = $Body | ConvertFrom-Json } catch {}
    $StartIP = if ($Parsed -and $Parsed.startIp) { [string]$Parsed.startIp } else { $null }
    $R = Start-MapperScanNetwork -StartIP $StartIP -WorkerPath $WorkerPath -JunosUsername $JunosUsername -JunosPassword $JunosPassword `
        -MaxConcurrent $MaxConcurrent -AllowedScopes $AllowedScopes -SnapshotDir $SnapshotDir `
        -AgentContextPath $AgentContextPath -AgentContextLocations $AgentContextLocations
    Send-WebJson -Response $Response -StatusCode $R.Status -Object $R.Body
}

# Who started a crawl or quick check, for the 409 another user gets and for the status everyone polls.
function Get-MapperJobOwner {
    param([string]$Trigger)
    $Now = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    if ($Trigger -eq 'schedule') { return @{ By = 'the schedule'; From = 'this computer'; At = $Now } }
    $A = Get-MapperActor
    return @{ By = $A.User; From = $A.Ip; At = $Now }
}

# The 409 body when the one crawl/quick-check slot is taken: who, from where, since when, and the job
# id, so the viewer can follow that job instead of starting another.
function Get-MapperScanBusyBody {
    param($Job)
    $What = "A crawl from $($Job.StartIP)"
    if ($Job.Kind -eq 'quick') { $What = 'A quick check' }
    $When = ''
    if ($Job.StartTime -is [datetime]) { $When = ' at ' + $Job.StartTime.ToString('HH:mm') }
    $Owner = ''
    if ($Job.StartedBy) {
        $Owner = " started by $($Job.StartedBy)"
        if ($Job.StartedFrom) { $Owner += " from $($Job.StartedFrom)" }
    } elseif ($Job.Trigger -eq 'schedule') {
        $Owner = ' started by the schedule'
    }
    $Msg = "$What$Owner$When is already running."
    return @{
        error = "$Msg Its progress shows here; wait for it to finish."; reason = 'scan-running'
        jobId = $Job.JobId; ip = $Job.StartIP; kind = $Job.Kind; startedBy = $Job.StartedBy; startedFrom = $Job.StartedFrom; startedAt = $Job.StartedAt
        scheduled = ($Job.Trigger -eq 'schedule'); quick = ($Job.Kind -eq 'quick')
    }
}

# Starts a fleet crawl in a background runspace: the one code path behind the viewer's Scan Network
# button and the in-process schedule (lib\WebSchedule.ps1). Returns @{ Status; Body } - 202 started,
# 400 refused (no login, bad IP, scope), 409 a scan is already running. -FullCrawl fetches everything.
function Start-MapperScanNetwork {
    param([AllowNull()][string]$StartIP, [string]$WorkerPath, [string]$JunosUsername, [string]$JunosPassword,
          [string]$MaxConcurrent, [string[]]$AllowedScopes, [string]$SnapshotDir,
          [string]$AgentContextPath, [object[]]$AgentContextLocations, [switch]$FullCrawl, [string]$Trigger = 'viewer')

    if ([string]::IsNullOrWhiteSpace($JunosUsername) -or [string]::IsNullOrWhiteSpace($JunosPassword)) {
        return @{ Status = 400; Body = @{ error = "No switch login is saved yet. Enter the Juniper username and password in the Settings tab, save, then try again." } }
    }

    if (-not $StartIP -or $StartIP -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\z') {
        return @{ Status = 400; Body = @{ error = "Enter the starting switch's management IPv4 address, for example 10.1.1.5." } }
    }

    # Scope fence - the entry-point IP is reached before the crawl filters anything itself.
    if ($AllowedScopes.Count -eq 0) {
        return @{ Status = 400; Body = @{ error = "No crawl scope configured: nothing may be contacted until 'Allowed Scopes' is set. Add your management prefixes (for example 10.20.) in the Settings tab, save, then try again." } }
    }
    if (-not (Test-IpInAllowedScopes -IP $StartIP -AllowedScopes $AllowedScopes)) {
        return @{ Status = 400; Body = @{ error = "$StartIP is outside the Allowed Scopes ($($AllowedScopes -join ', ')). Check the address, or add its prefix under Allowed Scopes in the Settings tab." } }
    }

    Clear-MapperFinishedScanNetworkJob
    if ($script:PendingScanNetwork) {
        return @{ Status = 409; Body = (Get-MapperScanBusyBody -Job $script:PendingScanNetwork) }
    }

    # Without this, Invoke-FleetCrawl's Write-DebugLogLocal is a no-op for web-triggered scans.
    $DebugLogPath = Join-Path $SnapshotDir "ScanNetwork_Debug.log"

    $ProgressTable = [hashtable]::Synchronized(@{ Visited = 0; QueueDepth = 1; ActiveJobs = 0; Done = $false })
    $PS = [powershell]::Create().AddCommand("Invoke-FleetCrawl").
        AddParameter("StartIP", $StartIP).
        AddParameter("AllowedScopes", $AllowedScopes).
        AddParameter("MaxConcurrent", [int]$MaxConcurrent).
        AddParameter("WorkerPath", $WorkerPath).
        AddParameter("Username", $JunosUsername).
        AddParameter("Password", $JunosPassword).
        AddParameter("SnapshotDir", $SnapshotDir).
        AddParameter("ProgressTable", $ProgressTable).
        AddParameter("DebugLogPath", $DebugLogPath)
    if ($FullCrawl) { $PS.AddParameter("FullCrawl", $true) | Out-Null }
    # Start-NetworkMapper.ps1 -AgentContext: FleetCrawl.ps1 (the runspace's startup script) loads
    # AgentExport.ps1 and rewrites the context after the final snapshot write.
    if ($AgentContextPath) { $PS.AddParameter("AgentContextPath", $AgentContextPath).AddParameter("AgentContextLocations", @($AgentContextLocations)) | Out-Null }
    # Piped on to the change report (lib\ChangeReport.ps1), written when something changed, so the
    # viewer's Change history has the crawls as well as the quick checks.
    $PS.AddCommand("Add-MapperCrawlChangeReport").AddParameter("SnapshotDir", $SnapshotDir).AddParameter("DebugLogPath", $DebugLogPath) | Out-Null

    # A fresh runspace doesn't inherit Invoke-FleetCrawl's definition from this session.
    $InitialState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $FleetCrawlPath = Join-Path $PSScriptRoot "FleetCrawl.ps1"
    $InitialState.StartupScripts.Add($FleetCrawlPath) | Out-Null
    $Runspace = [runspacefactory]::CreateRunspace($InitialState)
    try {
        $Runspace.Open()
        $PS.Runspace = $Runspace
        $Handle = $PS.BeginInvoke()
    } catch {
        $PS.Dispose()
        $Runspace.Dispose()
        throw
    }
    $Owner = Get-MapperJobOwner -Trigger $Trigger
    $JobId = [guid]::NewGuid().ToString()
    $script:PendingScanNetwork = [PSCustomObject]@{ PS = $PS; Runspace = $Runspace; Handle = $Handle; StartIP = $StartIP; StartTime = (Get-Date); ProgressTable = $ProgressTable; Collected = $false; Outcome = $null; CrawlInfo = $null; Trigger = $Trigger; FullCrawl = [bool]$FullCrawl; Kind = 'crawl'
        JobId = $JobId; StartedBy = $Owner.By; StartedFrom = $Owner.From; StartedAt = $Owner.At }
    Write-MapperDebugLog "SCAN-NETWORK START [$StartIP] trigger=$Trigger full=$([bool]$FullCrawl) by=$($Owner.By)"
    if ($Trigger -ne 'schedule') { Write-MapperActorAudit -Event 'scan.started' -Target $StartIP -Detail @{ jobId = $JobId; full = [bool]$FullCrawl } }
    else { Write-MapperAudit -Event 'scan.started' -User 'schedule' -Ip 'local' -Target $StartIP -Detail @{ jobId = $JobId; full = [bool]$FullCrawl } }
    return @{ Status = 202; Body = @{ status = "started"; startIp = $StartIP; jobId = $JobId; startedBy = $Owner.By; startedAt = $Owner.At } }
}

# Reaps a finished crawl or quick-check job from the one slot they share. Required before starting
# another, or a scan the browser never polled 409s every future click; the reap collects the outcome
# first, so a scheduled run's result is never lost to it.
function Clear-MapperFinishedScanNetworkJob {
    if ($script:PendingScanNetwork -and $script:PendingScanNetwork.Handle.IsCompleted) {
        $Finished = $script:PendingScanNetwork
        if (-not $Finished.Collected) {
            Complete-MapperScanNetworkJob -Job $Finished
            Write-MapperDebugLog "SCAN-NETWORK ORPHAN [$($Finished.StartIP)] Job completed after client abandoned poll (outcome kept for the schedule status only)"
        }
        $script:PendingScanNetwork = $null
    }
}

# "A network scan from 10.1.1.5" / "A quick check", for 409s and skip messages.
function Get-MapperScanJobText {
    param($Job)
    if ($Job.Kind -eq 'quick') { return 'A quick check' }
    return "A network scan from $($Job.StartIP)"
}

# Starts a quick check (lib\QuickCheck.ps1) in a background runspace, in the same slot as a crawl, so
# a crawl and a quick check never overlap and the viewer follows it through /api/scan-network/status
# exactly like a crawl. Returns @{ Status; Body } - 202 started, 400 refused (no login, no scopes),
# 409 a crawl or quick check is already running.
function Start-MapperQuickCheck {
    param([string]$WorkerPath, [string]$JunosUsername, [string]$JunosPassword, [string]$MaxConcurrent,
          [string[]]$AllowedScopes, [string]$SnapshotDir, [string]$Trigger = 'schedule')
    if ([string]::IsNullOrWhiteSpace($JunosUsername) -or [string]::IsNullOrWhiteSpace($JunosPassword)) {
        return @{ Status = 400; Body = @{ error = "No switch login is saved yet. Enter the Juniper username and password in the Settings tab, save, then try again." } }
    }
    if ($AllowedScopes.Count -eq 0) {
        return @{ Status = 400; Body = @{ error = "No crawl scope configured: nothing may be contacted until 'Allowed Scopes' is set in the Settings tab." } }
    }
    Clear-MapperFinishedScanNetworkJob
    if ($script:PendingScanNetwork) {
        return @{ Status = 409; Body = (Get-MapperScanBusyBody -Job $script:PendingScanNetwork) }
    }
    $ProgressTable = [hashtable]::Synchronized(@{ Visited = 0; QueueDepth = 0; ActiveJobs = 0; Done = $false })
    $PS = [powershell]::Create().AddCommand('Invoke-FleetQuickCheck').
        AddParameter('AllowedScopes', $AllowedScopes).
        AddParameter('MaxConcurrent', [int]$MaxConcurrent).
        AddParameter('WorkerPath', $WorkerPath).
        AddParameter('Username', $JunosUsername).
        AddParameter('Password', $JunosPassword).
        AddParameter('SnapshotDir', $SnapshotDir).
        AddParameter('ProgressTable', $ProgressTable).
        AddParameter('DebugLogPath', (Join-Path $SnapshotDir 'QuickCheck_Debug.log'))
    $InitialState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $InitialState.StartupScripts.Add((Join-Path $PSScriptRoot 'FleetCrawl.ps1')) | Out-Null
    $Runspace = [runspacefactory]::CreateRunspace($InitialState)
    try {
        $Runspace.Open()
        $PS.Runspace = $Runspace
        $Handle = $PS.BeginInvoke()
    } catch {
        $PS.Dispose()
        $Runspace.Dispose()
        throw
    }
    $Owner = Get-MapperJobOwner -Trigger $Trigger
    $JobId = [guid]::NewGuid().ToString()
    $script:PendingScanNetwork = [PSCustomObject]@{ PS = $PS; Runspace = $Runspace; Handle = $Handle; StartIP = 'quick check'; StartTime = (Get-Date); ProgressTable = $ProgressTable; Collected = $false; Outcome = $null; CrawlInfo = $null; Trigger = $Trigger; FullCrawl = $false; Kind = 'quick'
        JobId = $JobId; StartedBy = $Owner.By; StartedFrom = $Owner.From; StartedAt = $Owner.At }
    Write-MapperDebugLog "QUICK-CHECK START trigger=$Trigger by=$($Owner.By)"
    if ($Trigger -ne 'schedule') { Write-MapperActorAudit -Event 'quickcheck.started' -Detail @{ jobId = $JobId } }
    return @{ Status = 202; Body = @{ status = 'started'; quick = $true; jobId = $JobId; startedBy = $Owner.By; startedAt = $Owner.At } }
}

# One console line per quick check that found something (the accept loop). A clean one prints nothing:
# at one every few minutes, "all OK" lines would bury the ones that matter (the viewer shows the time
# of the last check either way).
function Write-MapperQuickCheckDoneLine {
    param([object[]]$Lines)
    $First = @($Lines | Where-Object { $null -ne $_ -and $null -ne $_.Text -and $_.Text -notmatch '^=+$' } | Select-Object -First 1)
    if ($First.Count -gt 0 -and $First[0].Color -ne 'Green') {
        Write-MapperUiEvent -Level $(if ($First[0].Color -eq 'Red') { 'fail' } else { 'warn' }) -Source 'quick check' -Text $First[0].Text `
            -Plain "`r[Quick check $((Get-Date).ToString('HH:mm'))] $($First[0].Text)" -PlainColor $First[0].Color
    }
}

# ------------------------------------------------------------------------------------------------
# The console UI (lib\ConsoleUi.ps1) on the server: the status panel and the crawl events. These run
# only in 'vt' mode, except Write-MapperStatusPanel, which prints plain lines otherwise.
# ------------------------------------------------------------------------------------------------

# 'yyyy-MM-dd HH:mm' for another day, 'HH:mm' for today.
function Format-MapperUiWhen {
    param($When)
    if ($null -eq $When) { return $null }
    $D = $null
    if ($When -is [datetime]) { $D = $When } else { try { $D = [datetime]::Parse([string]$When, [System.Globalization.CultureInfo]::InvariantCulture) } catch { return [string]$When } }
    if ($D.Date -eq (Get-Date).Date) { return $D.ToString('HH:mm') }
    return $D.ToString('yyyy-MM-dd HH:mm')
}

# What the status panel shows now. Cheap: in-memory state plus one directory listing; never reads a
# snapshot. Never includes a password, token or ISE login (the launch link is the one already shown).
function Get-MapperUiHeaderState {
    $I = $script:MapperUiServerInfo
    if (-not $I) { $I = @{} }
    $St = @{ Right = 'viewer server'; ViewerUrl = $I.ViewerUrl; ViewerScope = $I.ViewerScope; OtherUrls = @($I.OtherUrls)
        LaunchText = $I.LaunchText; LaunchUrl = $I.LaunchUrl; CertificateText = $I.CertificateText; Fingerprint = $I.Fingerprint
        ChangesOn = [bool]$I.EnableChanges; ChangeLogPath = $I.ChangeLogPath
        Hint = "Commands: $($I.Commands) - 'help' lists them, 'status' shows this panel again. Ctrl+C stops the server." }
    try {
        $Sch = $script:MapperScheduleState
        if ($Sch -and $Sch.Schedule -and $Sch.Schedule.enabled) {
            $St.CrawlSchedule = Get-MapperScheduleText $Sch.Schedule
            if ($Sch.NextRunAt) { $St.CrawlNext = Format-MapperUiWhen $Sch.NextRunAt }
        }
        if ($Sch -and $Sch.Schedule -and $Sch.Schedule.quickCheck) {
            $St.QuickEvery = $Sch.Schedule.quickEveryMinutes
            if ($Sch.QuickNextRunAt) { $St.QuickNext = Format-MapperUiWhen $Sch.QuickNextRunAt }
            $Q = $Sch.QuickLastRun
            if ($Q) {
                $At = Format-MapperUiWhen $(if ($Q.finishedAt) { $Q.finishedAt } else { $Q.startedAt })
                switch ([string]$Q.result) {
                    'ok' { $St.QuickLast = "$At, all answered"; $St.QuickLastLevel = 'Green' }
                    'problems' { $St.QuickLast = "$At, $([int]$Q.failedCount) did not answer"; $St.QuickLastLevel = 'Yellow' }
                    'running' { $St.QuickLast = 'running now'; $St.QuickLastLevel = 'Cyan' }
                    default { $St.QuickLast = "$At, $([string]$Q.result)"; $St.QuickLastLevel = 'Red' }
                }
            }
        }
    } catch {}
    try {
        $Newest = $null
        if ($I.SnapshotDir -and (Test-Path -LiteralPath $I.SnapshotDir -PathType Container)) {
            $Newest = Get-ChildItem -LiteralPath $I.SnapshotDir -Filter 'NetworkMap_*.json' -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -notmatch '\.tmp' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        }
        $Last = $script:MapperUiLastCrawl
        if ($Newest) {
            $St.SnapshotText = "$(Format-MapperUiWhen $Newest.LastWriteTime)$(if ($Newest.Name -match '_quick\.json$') { ' (quick check)' })"
            if ($Last -and $Last.File -and ([System.IO.Path]::GetFileName([string]$Last.File) -eq $Newest.Name)) {
                if ($Last.Aborted) { $St.SnapshotResult = "stopped early, $([int]$Last.Total) device(s)"; $St.SnapshotLevel = 'Red' }
                elseif ([int]$Last.Bad -eq 0) { $St.SnapshotResult = "OK, $([int]$Last.Total) device(s)"; $St.SnapshotLevel = 'Green' }
                else { $St.SnapshotResult = "$([int]$Last.Bad) of $([int]$Last.Total) need attention"; $St.SnapshotLevel = 'Yellow' }
            } else { $St.SnapshotResult = $Newest.Name; $St.SnapshotLevel = 'DarkGray' }
        }
    } catch {}
    try {
        $Users = [System.Collections.Generic.List[string]]::new()
        $Displays = 0
        foreach ($Sx in @($script:MapperShared.Sessions.Values)) {
            $U = [string]$Sx.Username
            if ($U -like 'display:*') { $Displays++ } elseif ($U -and -not $Users.Contains($U)) { $Users.Add($U) }
        }
        $Names = @($Users | Sort-Object | ForEach-Object { Format-MapperUiFit -Text $_ -Width 24 })
        $Text = $(if ($Names.Count -eq 0) { 'nobody' } else { "$($Names.Count) user(s): $(($Names | Select-Object -First 6) -join ', ')$(if ($Names.Count -gt 6) { " and $($Names.Count - 6) more" })" })
        if ($Displays -gt 0) { $Text += ", $Displays wall display(s)" }
        $St.Sessions = $Text
    } catch {}
    return $St
}

# The status panel: at startup and on 'status'. Plain mode prints the same facts as plain lines.
function Write-MapperStatusPanel {
    $St = Get-MapperUiHeaderState
    if (Test-MapperUiVt) {
        $Ui = Get-MapperConsoleUi
        Write-MapperUiAbove -Lines (Format-MapperUiHeader -State $St -Width (Get-MapperUiWidth) -Ascii:$Ui.Ascii)
        return
    }
    Write-Host "Viewer:      $($St.ViewerUrl) $($St.ViewerScope)" -ForegroundColor Cyan
    Write-Host "Crawls:      $(if ($St.CrawlSchedule) { "$($St.CrawlSchedule); next $($St.CrawlNext)" } else { 'off' })"
    Write-Host "Quick check: $(if ($St.QuickEvery) { "every $($St.QuickEvery) min; next $($St.QuickNext)$(if ($St.QuickLast) { "; last $($St.QuickLast)" })" } else { 'off' })"
    Write-Host "Snapshot:    $(if ($St.SnapshotText) { "$($St.SnapshotText) $($St.SnapshotResult)" } else { 'none yet' })"
    Write-Host "Signed in:   $($St.Sessions)"
    Write-Host "Changes:     $(if ($St.ChangesOn) { 'ON (-EnableChanges)' } else { 'off' })" -ForegroundColor $(if ($St.ChangesOn) { 'Yellow' } else { 'Gray' })
    if ($St.LaunchUrl) { Write-Host $St.LaunchText -ForegroundColor Cyan; Write-Host "  $($St.LaunchUrl)" -ForegroundColor White }
    if ($St.Fingerprint) { Write-Host $St.CertificateText -ForegroundColor Cyan; Write-Host "  $($St.Fingerprint)" -ForegroundColor White }
}

# One 'crawl started' event per web-started crawl (a scheduled one has its own [Schedule] event).
function Write-MapperUiCrawlStarted {
    param($Job)
    if (-not $Job -or $script:MapperUiAnnouncedJob -eq $Job.JobId) { return }
    $script:MapperUiAnnouncedJob = $Job.JobId
    if ($Job.Kind -eq 'quick' -or $Job.Trigger -eq 'schedule' -or $Job.ProgressTable.Done) { return }
    Write-MapperUiEvent -Level info -Source 'crawl' -Text "$(if ($Job.FullCrawl) { 'Full crawl' } else { 'Crawl' }) from $($Job.StartIP) started by $($Job.StartedBy)."
}

# The progress bar's numbers for a running server crawl.
function Get-MapperUiJobProgress {
    param($Job)
    $P = $Job.ProgressTable
    $Scanned = $(if ($null -ne $P.Scanned) { [int]$P.Scanned } else { [Math]::Max(0, [int]$P.Visited - [int]$P.ActiveJobs) })
    return @{ Scanned = $Scanned; Visited = [int]$P.Visited; Queued = [int]$P.QueueDepth; Active = [int]$P.ActiveJobs; Failed = [int]$P.Failed
        Elapsed = ((Get-Date) - [datetime]$Job.StartTime); StartedBy = [string]$Job.StartedBy }
}

# A finished server crawl: the event, the summary box, and the panel's 'Snapshot' result.
function Write-MapperUiCrawlDone {
    param($Job, [object[]]$Lines)
    $P = $Job.ProgressTable
    $Counts = $P.SummaryCounts
    if (@($Lines).Count -gt 0) { Write-MapperUiCrawlSummary -Lines $Lines -Counts $Counts }
    else { Write-MapperUiEvent -Level ok -Source 'crawl' -Text "Finished - $($P.Visited) device(s) visited. Details: Network_Maps\ScanNetwork_Debug.log" }
    $File = $null
    foreach ($L in @($Lines)) { if ($L -and [string]$L.Text -match '^Snapshot saved:\s+(.+)$') { $File = $Matches[1].Trim() } }
    $Head = @($Lines | Where-Object { $_ -and $_.Text -and $_.Text -notmatch '^=+$' -and -not $_.DebugOnly } | Select-Object -First 1)
    if ($Counts) { $script:MapperUiLastCrawl = @{ Total = [int]$Counts.Total; Bad = [int]$Counts.Bad; Aborted = ($Head.Count -gt 0 -and $Head[0].Color -eq 'Red'); File = $File } }
}

# The crawl's console lines, once per accept-loop pass: the live progress line, then the replayed
# summary when it finishes.
function Update-MapperScanConsole {
    param([Parameter(Mandatory = $true)][hashtable]$ConsoleState)
    if ($script:PendingScanNetwork) {
        # A new job replaces a finished one in the same pass (Clear-MapperFinishedScanNetworkJob), so
        # the slot is never seen empty: without this a quick check after a crawl would never print.
        if ($script:PendingScanNetwork.JobId -ne $script:ScanProgressJobId) { $script:ScanProgressJobId = $script:PendingScanNetwork.JobId; $script:ScanProgressSnapshot = $null }
        $Progress = $script:PendingScanNetwork.ProgressTable
        $UiVt = Test-MapperUiVt
        if ($UiVt) { Write-MapperUiCrawlStarted -Job $script:PendingScanNetwork }
        if ($Progress.Done) {
            # Console UI: not while the typed approval is pending - the box would push the question away.
            if ($script:ScanProgressSnapshot -ne 'done' -and -not ($UiVt -and $ConsoleState.Approval)) {
                # The crawl runs hostless, so its summary (FleetCrawl.ps1's
                # Get-FleetCrawlSummary) is replayed here.
                $DoneLines = @($Progress.Summary)
                if ($UiVt -and $script:PendingScanNetwork.Kind -ne 'quick') {
                    Write-MapperUiCrawlDone -Job $script:PendingScanNetwork -Lines $DoneLines
                } elseif ($script:PendingScanNetwork.Kind -eq 'quick') {
                    Write-MapperQuickCheckDoneLine $DoneLines
                } elseif ($DoneLines.Count -gt 0) {
                    Write-Host "`r[Scan] Finished.                                                  "
                    foreach ($DoneLine in $DoneLines) { if ($null -ne $DoneLine.Text -and -not $DoneLine.DebugOnly) { Write-Host $DoneLine.Text -ForegroundColor $DoneLine.Color } }
                } else {
                    Write-Host "`r[Scan] Finished - $($Progress.Visited) device(s) visited. Details: Network_Maps\ScanNetwork_Debug.log            " -ForegroundColor Green
                }
                $script:ScanProgressSnapshot = 'done'
            }
        } else {
            $Snapshot = "$($Progress.Visited)|$($Progress.QueueDepth)|$($Progress.ActiveJobs)"
            if ($UiVt) {
                # Redrawn only when it changed (Write-MapperUiProgress compares), and never over a typed line.
                if ($script:PendingScanNetwork.Kind -ne 'quick' -and -not $ConsoleState.Prompted -and -not $ConsoleState.Approval) {
                    Write-MapperUiProgress -Progress (Get-MapperUiJobProgress -Job $script:PendingScanNetwork)
                    $script:ScanProgressSnapshot = 'vt'
                }
            # Not while a console line is half typed: the \r redraw would overwrite it.
            } elseif ($script:PendingScanNetwork.Kind -ne 'quick' -and $Snapshot -ne $script:ScanProgressSnapshot -and -not $ConsoleState.Prompted -and -not $ConsoleState.Approval) {
                Write-Host "`r[Scan] $($Progress.ActiveJobs) in progress, $($Progress.QueueDepth) waiting, $($Progress.Visited) visited (started by $($script:PendingScanNetwork.StartedBy))    " -NoNewline -ForegroundColor Cyan
                $script:ScanProgressSnapshot = $Snapshot
            }
        }
    } elseif ($script:ScanProgressSnapshot) {
        $script:ScanProgressSnapshot = $null
    }
}

# Collects a finished crawl job once: its outcome (what /api/scan-network/status reports) and its
# CrawlInfo (mode, duration) go onto the job; the runspace is disposed. Never throws.
function Complete-MapperScanNetworkJob {
    param([Parameter(Mandatory = $true)]$Job)
    if ($Job.Collected) { return }
    try {
        $Result = $Job.PS.EndInvoke($Job.Handle)

        if ($Job.PS.HadErrors) {
            foreach ($ErrRecord in $Job.PS.Streams.Error) {
                Write-MapperDebugLog "SCAN-NETWORK ERROR STREAM [$($Job.StartIP)] $ErrRecord"
            }
        }
        if ($Job.PS.Streams.Warning.Count -gt 0) {
            foreach ($WarnRecord in $Job.PS.Streams.Warning) {
                Write-MapperDebugLog "SCAN-NETWORK WARNING STREAM [$($Job.StartIP)] $WarnRecord"
            }
        }

        # Index explicitly: a 1-item collection unwraps to a bare object, breaking the array shape.
        $Payload = if ($Result -and $Result.Count -gt 0) { $Result[0] } else { $null }

        if ($Job.Kind -eq 'quick') {
            # A quick check: its own outcome shape (what the viewer and the schedule status show).
            if (-not $Payload) {
                $Job.Outcome = @{ status = 'complete'; ok = $false; quick = $true; mode = 'quick'; reason = 'the quick check returned nothing. Details are in Network_Maps\QuickCheck_Debug.log.' }
            } elseif (-not $Payload.OutputFile) {
                $Why = [string]$Payload.Error
                if (-not $Why) { $Why = 'no snapshot was written' }
                $Job.Outcome = @{ status = 'complete'; ok = $false; quick = $true; mode = 'quick'; reason = $Why }
            } else {
                $I = $Payload.CrawlInfo
                $Job.CrawlInfo = $I
                $Job.Outcome = @{
                    status = 'complete'; ok = $true; quick = $true; mode = 'quick'
                    scanTimestamp = $Payload.ScanTimestampIso; outputFile = (Split-Path $Payload.OutputFile -Leaf)
                    visitedCount = $Payload.VisitedCount; durationSeconds = $I.TotalSeconds
                    checkedCount = $I.Checked; answeredCount = $I.Answered; failedCount = $I.Failed
                    baseSnapshot = $I.BaseSnapshot; detailsFrom = $I.DetailsFrom
                }
                if ($Payload.Report) { $Job.Outcome.changes = [string]$Payload.Report.headline; $Job.Outcome.hasProblems = [bool]$Payload.Report.hasProblems }
                if ($Payload.Aborted) { $Job.Outcome.aborted = $true; $Job.Outcome.abortReason = $Payload.AbortReason }
            }
        } elseif (-not $Payload -or -not $Payload.Topology) {
            $Job.Outcome = @{ status = "complete"; ok = $false; reason = "the crawl returned no data. Details are in Network_Maps\ScanNetwork_Debug.log." }
        } else {
            # Deliberately NOT carrying $Payload.Topology: it is already on disk where
            # Invoke-GetSnapshotAction serves it, and re-serializing it per poll stalled the loop.
            $Job.Outcome = @{
                status = "complete"; ok = $true
                scanTimestamp = $Payload.ScanTimestampIso
                outputFile = (Split-Path $Payload.OutputFile -Leaf); visitedCount = $Payload.VisitedCount
            }
            if ($Payload.Aborted) {
                $Job.Outcome.aborted = [bool]$Payload.Aborted
                $Job.Outcome.abortReason = $Payload.AbortReason
            }
            if ($Payload.Report) { $Job.Outcome.changes = [string]$Payload.Report.headline; $Job.Outcome.hasProblems = [bool]$Payload.Report.hasProblems }
            if ($Payload.CrawlInfo) {
                $Job.CrawlInfo = $Payload.CrawlInfo
                $Job.Outcome.mode = [string]$Payload.CrawlInfo.Mode
                $Job.Outcome.durationSeconds = $Payload.CrawlInfo.TotalSeconds
            }
        }
    } catch {
        $Job.Outcome = @{ status = "complete"; ok = $false; reason = "the crawl stopped on an internal error ($_). Details are in Network_Maps\ScanNetwork_Debug.log." }
        Write-MapperDebugLog "SCAN-NETWORK [$($Job.StartIP)] failed: $_"
    }
    try { $Job.PS.Dispose() } catch {}
    try { $Job.Runspace.Dispose() } catch {}
    $Job.Collected = $true
}

# Polled every ~2s. No timeout ceiling: a fleet crawl can legitimately run for many minutes.
function Invoke-ScanNetworkStatusAction {
    param($Response)

    if (-not $script:PendingScanNetwork) {
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = 'idle' }
        return
    }

    $Job = $script:PendingScanNetwork

    if ($Job.Handle.IsCompleted) {
        Complete-MapperScanNetworkJob -Job $Job
        $Out = @{}
        foreach ($K in $Job.Outcome.Keys) { $Out[$K] = $Job.Outcome[$K] }
        $Out.jobId = $Job.JobId; $Out.startedBy = $Job.StartedBy; $Out.startedFrom = $Job.StartedFrom; $Out.startedAt = $Job.StartedAt
        Send-WebJson -Response $Response -StatusCode 200 -Object $Out
        return
    }

    Send-WebJson -Response $Response -StatusCode 200 -Object @{
        status = "running"; startIp = $Job.StartIP
        elapsedSeconds = [math]::Round(((Get-Date) - $Job.StartTime).TotalSeconds)
        visited = $Job.ProgressTable.Visited; queueDepth = $Job.ProgressTable.QueueDepth; activeJobs = $Job.ProgressTable.ActiveJobs
        scheduled = ($Job.Trigger -eq 'schedule'); quick = ($Job.Kind -eq 'quick')
        jobId = $Job.JobId; startedBy = $Job.StartedBy; startedFrom = $Job.StartedFrom; startedAt = $Job.StartedAt
    }
}

# ------------------------------------------------------------------------------------------------
# The viewer's Logs panel: the logs this mapper wrote (Get-MapperLogCatalog, lib\LogAnonymizer.ps1)
# and an anonymized copy of one, made by the same engine as the console's `anonymize`; its viewer's
# pages (as written and anonymized) are in lib\WebLogs.ps1. A file is
# named only by its catalog name and must match a listed entry exactly: no path is ever built from
# the request, so "..\", absolute paths and anything outside the fixed log places are 404.
# ------------------------------------------------------------------------------------------------
# The anonymizer holds the whole file (several copies) in memory and runs on the accept loop.
$script:MaxAnonymizeLogBytes = 64MB

function Get-MapperServerLogCatalog {
    if (-not (Get-Command -Name Get-MapperLogCatalog -ErrorAction SilentlyContinue)) {
        throw 'the log anonymizer (lib\LogAnonymizer.ps1) did not load - see the warning printed at startup'
    }
    $Root = $null
    if ($script:DebugLogPath) { $Root = Split-Path -Parent $script:DebugLogPath }
    elseif ($script:MapperConsoleSnapshotDir) { $Root = Split-Path -Parent $script:MapperConsoleSnapshotDir }
    if (-not $Root) { throw 'the server does not know where its logs are (no debug log path or snapshot folder)' }
    return (Get-MapperLogCatalog -ProjectRoot $Root -DebugLogPath $script:DebugLogPath -SnapshotDir $script:MapperConsoleSnapshotDir -ChangeLogDir $script:MapperChangeLogDir -DumpDir $script:MapperConsoleDumpDir)
}

function Invoke-GetLogsAction {
    param($Response)
    try {
        $Catalog = Get-MapperServerLogCatalog
        $List = @(foreach ($E in $Catalog) {
            @{ name = $E.Name; size = $E.Size; modified = $E.Modified.ToUniversalTime().ToString('o', [System.Globalization.CultureInfo]::InvariantCulture); kind = $E.Kind; tooLarge = ($E.Size -gt $script:MaxAnonymizeLogBytes) }
        })
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ logs = $List; maxBytes = $script:MaxAnonymizeLogBytes }
    } catch {
        if ($script:WebResponseStarted) { Write-MapperDebugLog "GET-LOGS ABORTED Client disconnected mid-response: $_"; return }
        Write-MapperDebugLog "GET-LOGS ERROR $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not list the logs: $_" }
    }
}

# The download name: the anonymized file name (Raw_10.1.2.3.txt was renamed by the anonymizer too)
# plus "_anonymized", reduced to characters that are safe in a header and on every file system.
function Get-MapperAnonymizedDownloadName {
    param([string]$EntryName)
    $Leaf = [System.IO.Path]::GetFileName(($EntryName -replace '\\', '/').Split('/')[-1])
    $Ext = [System.IO.Path]::GetExtension($Leaf)
    $Base = $Leaf.Substring(0, $Leaf.Length - $Ext.Length)
    $Name = ($Base -replace '[^A-Za-z0-9._-]', '_') + '_anonymized' + ($Ext -replace '[^A-Za-z0-9.]', '')
    if (-not $Ext) { $Name += '.txt' }
    return $Name
}

# The download is made in the background (lib\WebLogs.ps1): the first request starts it and is answered
# 202 with Retry-After; asking again while it runs gets 202 again; the request after it finished gets
# the file (or the error).
function Invoke-GetAnonymizedLogAction {
    param($Response, [AllowNull()][string]$Name)
    if ([string]::IsNullOrEmpty($Name) -or $Name.Length -gt 400) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = 'Say which log to anonymize: ?name=<a name from the Logs list>.' }
        return
    }
    $Done = $null
    try {
        $Entry = $null
        foreach ($E in (Get-MapperServerLogCatalog)) { if ($E.Name -ceq $Name) { $Entry = $E; break } }
        $SafeName = ConvertTo-SafeLogField -Text $Name -MaxLength 200
        if (-not $Entry) {
            Write-MapperDebugLog "LOG ANONYMIZE REFUSED [not in the list] name=$SafeName"
            Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "There is no log named '$Name' in the list. Reload the Logs list and pick one from it." }
            return
        }
        $Size = (Get-Item -LiteralPath $Entry.FullPath).Length
        if ($Size -gt $script:MaxAnonymizeLogBytes) {
            Send-WebJson -Response $Response -StatusCode 413 -Object @{ error = "$Name is $([math]::Round($Size / 1MB)) MB, over the $([math]::Round($script:MaxAnonymizeLogBytes / 1MB)) MB the viewer converts. Use the console instead: anonymize $Name" }
            return
        }
        Receive-MapperLogAnonJob
        $Done = Get-MapperLogAnonDone -Kind 'download' -Name $Entry.Name
        if (-not $Done) {
            if (-not $script:MapperLogAnonJob) {
                Clear-MapperLogAnonDone
                $Temp = Join-Path ([System.IO.Path]::GetTempPath()) ("psnm_anon_" + [guid]::NewGuid().ToString('N'))
                Write-MapperDebugLog "LOG ANONYMIZE [$SafeName] started from the viewer"
                Start-MapperLogAnonJob -Kind 'download' -Name $Entry.Name -Temp $Temp -Arguments @{ Session = (Get-MapperConsoleSession); Path = $Entry.FullPath; OutFile = $Temp }
            }
            Send-MapperLogAnonPreparing -Response $Response
            return
        }
        $Res = $Done.Res
        if (-not $Res -or -not $Res.Ok) {
            $Status = 500
            $Why = $Done.Error
            if ($Res) { $Why = $Res.Error; if ($Res.Leaks -and $Res.Leaks.Total -gt 0) { $Status = 409 } }
            Write-MapperDebugLog "LOG ANONYMIZE FAILED [$SafeName] $Why"
            Send-WebJson -Response $Response -StatusCode $Status -Object @{ error = "No anonymized copy of $Name was made: $Why" }
            return
        }
        $EntryName = @($Res.Files)[0]
        $OutPath = Join-Path $Done.Temp ($EntryName -replace '/', [System.IO.Path]::DirectorySeparatorChar)
        $Bytes = [System.IO.File]::ReadAllBytes($OutPath)
        $DownloadName = Get-MapperAnonymizedDownloadName -EntryName $EntryName
        $MapLeaf = [System.IO.Path]::GetFileName([string]$Res.MapPath)
        Write-MapperDebugLog "LOG ANONYMIZED [$SafeName] -> $DownloadName ($($Bytes.Length) bytes; pseudonym map AnonymizedLogs\$MapLeaf)"
        Write-MapperUiEvent -Level info -Source 'logs' -Text "Anonymized copy of $Name sent to the viewer. Its pseudonym map (keep it, never share it): $($Res.MapPath)" `
            -Plain "`n[Logs] Anonymized copy of $Name sent to the viewer. Its pseudonym map (keep it, never share it): $($Res.MapPath)" -PlainColor DarkGray
        $Response.Headers.Add('Content-Disposition', "attachment; filename=`"$DownloadName`"")
        $Response.Headers.Add('X-PSNM-Anon-Map', "AnonymizedLogs/$MapLeaf")
        Send-WebResponse -Response $Response -StatusCode 200 -Bytes $Bytes -ContentType 'text/plain; charset=utf-8'
    } catch {
        if ($script:WebResponseStarted) { Write-MapperDebugLog "LOG ANONYMIZE ABORTED Client disconnected mid-response: $_"; return }
        Write-MapperDebugLog "LOG ANONYMIZE ERROR $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not anonymize $($Name): $_" }
    } finally {
        if ($Done -and $Done.Temp -and (Test-Path -LiteralPath $Done.Temp)) { Remove-Item -LiteralPath $Done.Temp -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# The 409 a stale save gets: who saved since, and when.
function Get-MapperConfigConflictBody {
    param([string]$CurrentVersion)
    $C = $null
    if ($script:MapperShared) { $C = $script:MapperShared.ConfigState }
    $Msg = 'Settings were changed since you loaded them (outside this viewer, or before the mapper started) - reload.'
    $By = $null
    $At = $null
    if ($C -and $C.ChangedBy -and $C.Version -ceq $CurrentVersion) {
        $By = [string]$C.ChangedBy
        $At = [string]$C.ChangedAt
        $Local = $At
        $T = [datetime]::MinValue
        if ([datetime]::TryParse($At, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$T)) { $Local = $T.ToLocalTime().ToString('HH:mm') }
        $Msg = "Settings were changed by $By at $Local - reload."
    }
    return @{ error = $Msg; reason = 'conflict'; changedBy = $By; changedAt = $At; version = $CurrentVersion }
}

# ------------------------------------------------------------------------------------------------
# settings.hiddenDevices: devices and rules hidden from the viewer's physical map (web-src/map-hidden.js),
# one list shared by every user. Entry: kind (serial|ip|hostname|model|range), value, name (the device's
# name when it was hidden), note, by, at, diagram ("Also hide in Diagram"). The server checks every
# field, refuses anything else, and stamps by/at itself: a new entry gets the signed-in user and the
# time, a kept entry keeps what it had. Each hide, unhide and edit is one audit line naming the device.
# ------------------------------------------------------------------------------------------------
$script:MapperHiddenKinds = @('serial', 'ip', 'hostname', 'model', 'range')
$script:MapperHiddenFields = @('kind', 'value', 'name', 'note', 'by', 'at', 'diagram')
$script:MapperHiddenMax = 500

function ConvertTo-MapperIPv4Number {
    param([string]$Text)
    $M = [regex]::Match([string]$Text, '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\z')
    if (-not $M.Success) { return $null }
    [double]$N = 0
    for ($I = 1; $I -le 4; $I++) {
        $O = [int]$M.Groups[$I].Value
        if ($O -gt 255) { return $null }
        $N = $N * 256 + $O
    }
    return $N
}

# Text from ConvertFrom-Json: pwsh 7 turns ISO date strings into [datetime], Windows PowerShell does not.
function ConvertTo-MapperJsonText {
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) }
    if ($null -eq $Value) { return '' }
    return [string]$Value
}

# What is wrong with a rule value, or $null when it is fine. Mirrors validateRule in map-hidden.js.
function Get-MapperHiddenValueProblem {
    param([string]$Kind, [string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return 'has no value' }
    if ($Kind -ceq 'serial') {
        if ($Value -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}\z') { return "serial '$Value' may only have letters, digits, '.', '_', '/' or '-' (at most 64 characters)" }
    } elseif ($Kind -ceq 'ip') {
        if ($null -eq (ConvertTo-MapperIPv4Number $Value)) { return "'$Value' is not an IPv4 address" }
    } elseif ($Kind -ceq 'hostname' -or $Kind -ceq 'model') {
        $Re = '^[A-Za-z0-9._*?-]{1,128}\z'
        if ($Kind -ceq 'model') { $Re = '^[A-Za-z0-9._*?+/-]{1,64}\z' }
        if ($Value -cnotmatch $Re) { return "$Kind glob '$Value' has a character that is not allowed" }
        if ($Value -match '^[*?.]*\z') { return "$Kind glob '$Value' would hide every device" }
    } elseif ($Kind -ceq 'range') {
        $C = [regex]::Match($Value, '^([0-9.]+)/(\d{1,2})\z')
        $D = [regex]::Match($Value, '^([0-9.]+)\s*-\s*([0-9.]+)\z')
        if ($C.Success) {
            $Bits = [int]$C.Groups[2].Value
            if ($null -eq (ConvertTo-MapperIPv4Number $C.Groups[1].Value) -or $Bits -gt 32) { return "'$Value' is not an IPv4 CIDR" }
            if ($Bits -lt 8) { return "CIDR '$Value' is wider than /8" }
        } elseif ($D.Success) {
            $Lo = ConvertTo-MapperIPv4Number $D.Groups[1].Value
            $Hi = ConvertTo-MapperIPv4Number $D.Groups[2].Value
            if ($null -eq $Lo -or $null -eq $Hi -or $Lo -gt $Hi) { return "'$Value' is not an IPv4 range (low-high)" }
        } else {
            return "'$Value' is not an IPv4 range (a CIDR such as 10.4.9.0/24, or 10.4.9.10-10.4.9.40)"
        }
    }
    return $null
}

# The name an audit line gives an entry: the device's name, else its key; a rule by what it matches.
function Get-MapperHiddenLabel {
    param($Entry)
    if (($Entry.kind -ceq 'serial' -or $Entry.kind -ceq 'ip') -and $Entry.name) { return [string]$Entry.name }
    return ([string]$Entry.kind + ' ' + [string]$Entry.value)
}

# Checks settings.hiddenDevices and normalizes it against the saved list ($Old).
# Returns @{ Ok; Error; Entries; Added; Removed; Edited }.
function ConvertTo-MapperHiddenDevices {
    param($Value, $Old, [string]$User, [string]$Now)
    $R = @{ Ok = $false; Error = $null; Entries = @(); Added = @(); Removed = @(); Edited = @() }
    $Items = @()
    if ($null -ne $Value) {
        if ($Value -isnot [System.Array]) { $R.Error = 'must be a list.'; return $R }
        $Items = @($Value)
    }
    if ($Items.Count -gt $script:MapperHiddenMax) { $R.Error = "has $($Items.Count) entries; at most $($script:MapperHiddenMax) are kept. Use a rule (hostname, model or IP range) instead."; return $R }
    $OldByKey = @{}
    foreach ($O in @($Old)) {
        if ($null -eq $O -or $null -eq $O.PSObject.Properties['kind'] -or $null -eq $O.PSObject.Properties['value']) { continue }
        $OldByKey[([string]$O.kind + ':' + ([string]$O.value).ToLowerInvariant())] = $O
    }
    $Seen = @{}
    $Out = [System.Collections.Generic.List[object]]::new()
    $Added = [System.Collections.Generic.List[object]]::new()
    $Edited = [System.Collections.Generic.List[object]]::new()
    $N = 0
    foreach ($E in $Items) {
        $N++
        $Where = "entry $N"
        if ($null -eq $E -or $E -isnot [System.Management.Automation.PSCustomObject]) { $R.Error = "$Where is not an object."; return $R }
        foreach ($P in $E.PSObject.Properties) {
            if ($script:MapperHiddenFields -cnotcontains $P.Name) { $R.Error = "$Where has a field the viewer does not write ('$($P.Name)')."; return $R }
        }
        $Kind = [string]$E.kind
        if ($script:MapperHiddenKinds -cnotcontains $Kind) { $R.Error = "$Where has kind '$Kind'; it must be serial, ip, hostname, model or range."; return $R }
        if ($E.value -isnot [string]) { $R.Error = "$Where has no text value."; return $R }
        $Val = $E.value.Trim()
        $Problem = Get-MapperHiddenValueProblem -Kind $Kind -Value $Val
        if ($Problem) { $R.Error = "$Where $Problem."; return $R }
        $Texts = @{}
        foreach ($F in @(@('name', 128), @('note', 200))) {
            $T = ''
            $Prop = $E.PSObject.Properties[$F[0]]
            if ($null -ne $Prop -and $null -ne $Prop.Value) {
                if ($Prop.Value -isnot [string] -and $Prop.Value -isnot [datetime]) { $R.Error = "$Where has a $($F[0]) that is not text."; return $R }
                $T = (ConvertTo-MapperJsonText $Prop.Value).Trim()
            }
            if ($T.Length -gt $F[1]) { $R.Error = "$Where has a $($F[0]) longer than $($F[1]) characters."; return $R }
            if ($T -match '[\x00-\x1F\x7F]') { $R.Error = "$Where has a control character in its $($F[0])."; return $R }
            $Texts[$F[0]] = $T
        }
        $Diagram = $false
        $DProp = $E.PSObject.Properties['diagram']
        if ($null -ne $DProp -and $null -ne $DProp.Value) {
            if ($DProp.Value -isnot [bool]) { $R.Error = "$Where has a diagram flag that is not true or false."; return $R }
            $Diagram = [bool]$DProp.Value
        }
        $Key = $Kind + ':' + $Val.ToLowerInvariant()
        if ($Seen.ContainsKey($Key)) { $R.Error = "$Where repeats $Kind '$Val'."; return $R }
        $Seen[$Key] = $true
        $Prev = $OldByKey[$Key]
        $By = $User
        $At = $Now
        if ($null -ne $Prev) { $By = ConvertTo-MapperJsonText $Prev.by; $At = ConvertTo-MapperJsonText $Prev.at }
        $Entry = [PSCustomObject][ordered]@{ kind = $Kind; value = $Val; name = $Texts['name']; note = $Texts['note']; by = $By; at = $At; diagram = $Diagram }
        $Out.Add($Entry)
        if ($null -eq $Prev) {
            $Added.Add($Entry)
        } elseif ((ConvertTo-MapperJsonText $Prev.note) -cne $Entry.note -or [bool]$Prev.diagram -ne $Entry.diagram) {
            $Edited.Add(@{ Entry = $Entry; Prev = $Prev })
        }
    }
    $Removed = @(foreach ($K in @($OldByKey.Keys)) { if (-not $Seen.ContainsKey($K)) { $OldByKey[$K] } })
    $R.Ok = $true
    $R.Entries = $Out.ToArray()
    $R.Added = $Added.ToArray()
    $R.Removed = $Removed
    $R.Edited = $Edited.ToArray()
    return $R
}

# One audit line per hide, unhide and edit, each naming the device (or the rule).
function Write-MapperHiddenAudit {
    param($Check)
    foreach ($A in @($Check.Added)) {
        Write-MapperActorAudit -Event 'map.hide' -Target (Get-MapperHiddenLabel $A) -Detail @{ rule = ([string]$A.kind + ' ' + [string]$A.value); note = [string]$A.note; diagram = $(if ($A.diagram) { 'yes' } else { 'no' }) }
    }
    foreach ($D in @($Check.Removed)) {
        Write-MapperActorAudit -Event 'map.unhide' -Target (Get-MapperHiddenLabel $D) -Detail @{ rule = ([string]$D.kind + ' ' + [string]$D.value); hiddenBy = (ConvertTo-MapperJsonText $D.by) }
    }
    foreach ($X in @($Check.Edited)) {
        $Det = @{ rule = ([string]$X.Entry.kind + ' ' + [string]$X.Entry.value) }
        if ((ConvertTo-MapperJsonText $X.Prev.note) -cne $X.Entry.note) { $Det.note = [string]$X.Entry.note }
        if ([bool]$X.Prev.diagram -ne $X.Entry.diagram) { $Det.diagram = $(if ($X.Entry.diagram) { 'yes' } else { 'no' }) }
        Write-MapperActorAudit -Event 'map.hide-edit' -Target (Get-MapperHiddenLabel $X.Entry) -Detail $Det
    }
}

# The browser sends the config JSON; it is written to Configuration.json, readable by this user only.
# Optimistic concurrency: the request carries If-Match with the version (ETag) it loaded; a save
# made against an older version gets 409 and changes nothing, so two people never overwrite each
# other's settings silently. Requests come one at a time (the main thread), so check-then-write holds.
function Invoke-SaveConfigAction {
    param($Response, [string]$Body, [string]$ConfigPath, $Request)

    $Parsed = $null
    try { $Parsed = $Body | ConvertFrom-Json } catch {}
    # Presence check, not truthiness: an empty array is falsy, and `devices: []` is legitimate.
    if (-not $Parsed -or $null -eq $Parsed.devices) {
        $Declared = -1
        try { if ($Request) { $Declared = [long]$Request.ContentLength64 } } catch {}
        Write-MapperDebugLog "SAVE-CONFIG REFUSED: the body was not settings JSON ($([System.Text.Encoding]::UTF8.GetByteCount([string]$Body)) bytes received, Content-Length $Declared)"
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "The settings sent by the viewer were not understood (expected JSON with a 'devices' list). Reload the viewer and try again." }
        return
    }

    # $Username is interpolated unquoted into an ssh.exe command line, so a metacharacter is a
    # command-injection vector. Empty stays legal - {username:"", password:""} clears credentials.
    if ($Parsed.credentials) {
        $NewUsername = [string]$Parsed.credentials.username
        if ($NewUsername -and $NewUsername -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}\z') {
            Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Invalid username: it must start with a letter or digit and contain only letters, digits, '.', '_' or '-' (at most 32 characters). Nothing was saved." }
            return
        }
    }

    # The crawl fence lives here rather than on the command line, so it has to be validated here too.
    # Not an injection vector - Test-IpInAllowedScopes only does string comparison - but a typo'd
    # entry silently fences nothing, which is the failure worth catching loudly.
    $NewScopes = $null
    if ($null -ne $Parsed.settings -and $null -ne $Parsed.settings.allowedScopes) {
        $NewScopes = @($Parsed.settings.allowedScopes |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { ([string]$_).Trim() })
        foreach ($Scope in $NewScopes) {
            if ($Scope -notmatch '^\d{1,3}(\.\d{1,3}){0,3}\.?\z') {
                Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Invalid allowed scope '$Scope': expected a dotted IPv4 prefix such as 10.20. or 192.0.2. (a full address like 10.4.1.7 is allowed too). Nothing was saved." }
                return
            }
            foreach ($Octet in ($Scope.TrimEnd('.') -split '\.')) {
                if ([int]$Octet -gt 255) {
                    Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Invalid allowed scope '$Scope': '$Octet' is not a number from 0 to 255. Nothing was saved." }
                    return
                }
            }
        }
    }

    # Scheduled crawls (settings.schedule): validated and normalized here, applied live after the
    # write. A settings object without the key means the schedule is off.
    $NewSchedule = $null
    if ($null -ne $Parsed.settings) {
        $ScheduleField = Get-MapperScheduleField $Parsed.settings 'schedule'
        $ScheduleCheck = ConvertTo-MapperInProcessSchedule $ScheduleField.Value
        if (-not $ScheduleCheck.Ok) {
            Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Scheduled crawls: $($ScheduleCheck.Error) Nothing was saved." }
            return
        }
        $NewSchedule = $ScheduleCheck.Schedule
        if ($ScheduleField.Has) { $Parsed.settings.schedule = [PSCustomObject]$NewSchedule }
    }

    # Devices hidden from the map (settings.hiddenDevices): checked against the saved list, by/at stamped.
    $HiddenCheck = $null
    $HiddenHas = $false
    if ($null -ne $Parsed.settings) {
        $HiddenField = Get-MapperScheduleField $Parsed.settings 'hiddenDevices'
        $HiddenHas = $HiddenField.Has
        $OldHidden = $null
        try {
            $OldBytes = Read-MapperConfigBytes -ConfigPath $ConfigPath
            if ($null -ne $OldBytes) {
                $OldText = [System.Text.Encoding]::UTF8.GetString($OldBytes)
                if ($OldText.Length -gt 0 -and $OldText[0] -eq [char]0xFEFF) { $OldText = $OldText.Substring(1) }
                $OldCfg = $OldText | ConvertFrom-Json
                if ($null -ne $OldCfg -and $null -ne $OldCfg.settings) { $OldHidden = (Get-MapperScheduleField $OldCfg.settings 'hiddenDevices').Value }
            }
        } catch { $OldHidden = $null }
        $HiddenActor = Get-MapperActor
        $HiddenCheck = ConvertTo-MapperHiddenDevices -Value $HiddenField.Value -Old $OldHidden -User $HiddenActor.User -Now ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture))
        if (-not $HiddenCheck.Ok) {
            Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Hidden devices: $($HiddenCheck.Error) Nothing was saved." }
            return
        }
        # Assigned, not Add-Member'd: a PSObject-wrapped array is written as {value, Count} by Windows PowerShell.
        if ($HiddenHas) { $Parsed.settings.hiddenDevices = [object[]]$HiddenCheck.Entries }
    }

    $CurrentVersion = $null
    if ($null -ne $Request) {
        $CurrentVersion = Get-MapperConfigVersion -Bytes (Read-MapperConfigBytes -ConfigPath $ConfigPath)
        $IfMatch = $null
        try { $IfMatch = [string]$Request.Headers['If-Match'] } catch {}
        if ([string]::IsNullOrWhiteSpace($IfMatch)) {
            Send-WebJson -Response $Response -StatusCode 428 -Object @{ error = 'This save did not say which version of the settings it started from. Reload the viewer and try again. Nothing was saved.'; reason = 'version-missing'; version = $CurrentVersion }
            return
        }
        if ($IfMatch.Trim() -cne $CurrentVersion -and $IfMatch.Trim() -ne '*') {
            $Conflict = Get-MapperConfigConflictBody -CurrentVersion $CurrentVersion
            Write-MapperActorAudit -Event 'settings.save-conflict' -Detail @{ changedBy = $Conflict.changedBy }
            $Response.Headers['ETag'] = $CurrentVersion
            Send-WebJson -Response $Response -StatusCode 409 -Object $Conflict
            return
        }
    }
    $OldUser = [string]$script:JunosUsername
    $OldPw = [string]$script:JunosPassword
    $OldScopes = (@($script:AllowedScopes) -join ',')

    try {
        # Atomic: this is the operator's only copy of their device list and credentials. It holds the
        # switch login, so Set-FileContentAtomic keeps it readable by the current user only at every step.
        Set-FileContentAtomic -DestinationPath $ConfigPath -Content ($Parsed | ConvertTo-Json -Depth 10) -Encoding utf8

        # Push saved credentials into the live copies, after the file write - a failed save must not
        # update them. Presence check: `credentials:null` leaves them alone.
        if ($Parsed.credentials) {
            $script:JunosUsername = [string]$Parsed.credentials.username
            $script:JunosPassword = [string]$Parsed.credentials.password
        }
        # Same ordering, same reason. Applying it live is the point: a first-time operator sets the
        # scope in Settings and can scan immediately instead of restarting the server.
        if ($null -ne $NewScopes) {
            $script:AllowedScopes = $NewScopes
        }
        # Locations only, for the AI agent context written after the next web-triggered scan.
        $script:AgentContextLocations = @($Parsed.devices)
        if ($null -ne $NewSchedule) { Set-MapperScheduleConfig -Schedule $NewSchedule }

        $NewVersion = Get-MapperConfigVersion -Bytes (Read-MapperConfigBytes -ConfigPath $ConfigPath)
        $Actor = Get-MapperActor
        if ($script:MapperShared) {
            $script:MapperShared.JunosUsername = $script:JunosUsername
            $script:MapperShared.JunosPassword = $script:JunosPassword
            $script:MapperShared.AllowedScopes = @($script:AllowedScopes)
            $C = $script:MapperShared.ConfigState
            $C.Version = $NewVersion
            $C.ChangedBy = $Actor.User
            $C.ChangedFrom = $Actor.Ip
            $C.ChangedAt = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        }
        # What changed, never a value from the login.
        $Detail = @{ devices = @($Parsed.devices).Count; version = $NewVersion.Trim('"')
            switchLoginChanged = $(if ($OldUser -cne [string]$script:JunosUsername -or $OldPw -cne [string]$script:JunosPassword) { 'yes' } else { 'no' })
            scopesChanged = $(if ($OldScopes -ne (@($script:AllowedScopes) -join ',')) { 'yes' } else { 'no' }) }
        if ($null -ne $NewSchedule) { $Detail.schedule = (Get-MapperScheduleText $NewSchedule) }
        if ($null -ne $HiddenCheck) { $Detail.hiddenDevices = @($HiddenCheck.Entries).Count }
        Write-MapperActorAudit -Event 'settings.saved' -Detail $Detail
        if ($null -ne $HiddenCheck) { Write-MapperHiddenAudit -Check $HiddenCheck }
        $Response.Headers['ETag'] = $NewVersion
        $Reply = @{ status = "saved"; version = $NewVersion }
        if ($HiddenHas) { $Reply.hiddenDevices = [object[]]$HiddenCheck.Entries }
        Send-WebJson -Response $Response -StatusCode 200 -Object $Reply
    } catch {
        if ($script:WebResponseStarted) {
            Write-MapperDebugLog "SAVE-CONFIG ABORTED [$ConfigPath] Client disconnected mid-response: $_"
            return
        }
        Write-MapperDebugLog "SAVE-CONFIG ERROR [$ConfigPath] Failed to save configuration: $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not save the settings to $($ConfigPath): $_ (is the file read-only or open in another program?). The previous settings are unchanged." }
    }
}

# ------------------------------------------------------------------------------------------------
# Console commands (diag / context / snapshots / help) typed while the server runs. The accept loop
# polls the keyboard between WaitOne() slices, so serving never blocks on input; a finished line is
# handed to Invoke-AgentConsoleCommand (lib\AgentExport.ps1), which parses it as literal values only.
# ------------------------------------------------------------------------------------------------

# $null when the keyboard can be polled, else why not (redirected stdin, ISE, no console at all).
function Get-MapperConsoleInputProblem {
    try {
        if ($Host.Name -match 'ISE') { return 'the PowerShell ISE has no console keyboard to poll' }
        if ([Console]::IsInputRedirected) { return 'console input is redirected' }
        $null = [Console]::KeyAvailable
        return $null
    } catch {
        return "console input is unavailable ($($_.Exception.Message))"
    }
}

function New-MapperConsoleState {
    param([switch]$Disabled)
    # MaxLength fits a multi-line 'change -Command ...' on one line. Approval is the pending typed-yes
    # prompt after 'apply' (see Start-MapperConsoleApproval); ApprovalHandler replaces the real
    # apply/cancel calls in tests.
    return @{ Enabled = -not $Disabled; Buffer = New-Object System.Text.StringBuilder; Prompted = $false; LastLine = $null; MaxLength = 8000; Overflow = $false
        Approval = $null; ApprovalHandler = $null; ApprovalSettleMs = 1000; ApprovalTimeoutSec = 300 }
}

# Applies one key to the line buffer, echoing it. Returns the finished line on Enter, else $null.
# Ctrl+C never arrives here (TreatControlCAsInput stays off), so it still stops the server.
function Update-MapperConsoleLine {
    param([Parameter(Mandatory = $true)][hashtable]$State, [Parameter(Mandatory = $true)][System.ConsoleKeyInfo]$Key)
    $Buf = $State.Buffer
    $Erase = {
        param([int]$Count)
        if ($Count -gt 0) { Write-Host (("`b" * $Count) + (' ' * $Count) + ("`b" * $Count)) -NoNewline }
    }
    $Prompt = {
        if (-not $State.Prompted) {
            # Starts on a fresh line when a scan progress line (written with -NoNewline) is showing.
            # Tracked, not read from [Console]::CursorLeft: off Windows that sends a cursor-position
            # query whose reply arrives as keyboard input (or never, and garbles later reads).
            if (Test-MapperUiVt) {
                # The prompt takes the progress line's place; the bar comes back after Enter.
                Clear-MapperUiProgress
                $null = Update-MapperUiVtMode
                Write-Host (Format-MapperUiPrompt) -NoNewline
            } else {
                if ($script:ScanProgressSnapshot -and $script:ScanProgressSnapshot -ne 'done') { Write-Host '' }
                Write-Host 'mapper> ' -NoNewline -ForegroundColor DarkCyan
            }
            $State.Prompted = $true
        }
    }
    switch ($Key.Key) {
        ([System.ConsoleKey]::Enter) {
            if (-not $State.Prompted -and $Buf.Length -eq 0) { return $null }
            Write-Host ''
            $Line = $Buf.ToString()
            [void]$Buf.Clear()
            $State.Prompted = $false
            if ($State.Overflow) {
                # A cut-off line could still parse (fewer -Command lines, '-ConfirmMinutes 1' for
                # 10): refuse it whole rather than run what is left.
                $State.Overflow = $false
                Write-Host "Line refused: it is longer than $([int]$State.MaxLength) characters and was cut off. Nothing was run. Split it into several shorter lines (several 'change' lines build one plan)." -ForegroundColor Red
                return $null
            }
            if ($Line.Trim()) { $State.LastLine = $Line }
            return $Line
        }
        ([System.ConsoleKey]::Backspace) {
            if ($Buf.Length -gt 0 -and -not $State.Overflow) { [void]$Buf.Remove($Buf.Length - 1, 1); & $Erase 1 }
            return $null
        }
        ([System.ConsoleKey]::Escape) {
            & $Erase $Buf.Length
            [void]$Buf.Clear()
            $State.Overflow = $false
            return $null
        }
        ([System.ConsoleKey]::UpArrow) {
            if ($State.LastLine) {
                & $Prompt
                & $Erase $Buf.Length
                [void]$Buf.Clear()
                [void]$Buf.Append($State.LastLine)
                Write-Host $State.LastLine -NoNewline
            }
            return $null
        }
    }
    $Ch = $Key.KeyChar
    if ([int]$Ch -lt 32 -or [int]$Ch -eq 127) { return $null }
    if ($Buf.Length -ge $State.MaxLength) {
        if (-not $State.Overflow) { Write-Host '' ; Write-Host "(line over $([int]$State.MaxLength) characters - it will be refused on Enter)" -ForegroundColor Red }
        $State.Overflow = $true
        return $null
    }
    & $Prompt
    [void]$Buf.Append($Ch)
    Write-Host $Ch -NoNewline
    return $null
}

# What a running crawl or rescan blocks: a change session to a device the crawl abandons would be
# killed by Stop-JunosOrphanProcessesLocal, and the crawl would snapshot half-changed state. $null
# when nothing runs.
function Get-MapperCrawlBusy {
    if ($script:PendingScanNetwork -and -not $script:PendingScanNetwork.Collected -and -not $script:PendingScanNetwork.Handle.IsCompleted) {
        if ($script:PendingScanNetwork.Kind -eq 'quick') { return 'A quick check is running' }
        return "A network scan (crawl from $($script:PendingScanNetwork.StartIP)) is running"
    }
    if ($script:PendingScan -and -not $script:PendingScan.Collected -and -not $script:PendingScan.Handle.IsCompleted) {
        return "A rescan of $($script:PendingScan.IP) is running"
    }
    return $null
}

# The in-memory session state a console command runs with. The switch password is handed to the
# change code only; nothing here prints or logs it. Junos credentials and scopes are read live,
# so a Settings save is picked up.
function Get-MapperConsoleSession {
    return @{
        SnapshotDir    = $script:MapperConsoleSnapshotDir
        DumpDir        = $script:MapperConsoleDumpDir
        ContextPath    = $(if ($script:AgentContextPath) { $script:AgentContextPath } else { $script:MapperConsoleContextPath })
        Locations      = @($script:AgentContextLocations)
        ChangesEnabled = [bool]$script:MapperChangesEnabled
        ChangeStore    = $script:MapperChangeStore
        ChangeLogDir   = $script:MapperChangeLogDir
        JunosUsername  = $script:JunosUsername
        JunosPassword  = $script:JunosPassword
        AllowedScopes  = @($script:AllowedScopes)
        CrawlBusy      = (Get-MapperCrawlBusy)
        # For 'anonymize': where the default logs live.
        ProjectRoot    = $(if ($script:DebugLogPath) { Split-Path -Parent $script:DebugLogPath } else { $null })
        DebugLogPath   = $script:DebugLogPath
    }
}

# Runs one finished line. Never throws: a failing command prints an error and the server carries on.
function Invoke-MapperConsoleLine {
    param([string]$Line)
    if ([string]::IsNullOrWhiteSpace($Line)) { return $null }
    if ($Line.Trim() -ieq 'status') {
        # The status panel again (viewer link, schedule, last snapshot, who is signed in).
        try { Write-MapperStatusPanel } catch { Write-MapperDebugLog "CONSOLE STATUS ERROR $_"; Write-Host "Error: $_ (details in Mapper_Debug.log)" -ForegroundColor Red }
        Write-MapperDebugLog 'CONSOLE COMMAND [status] ok=True'
        return @{ Command = 'status'; Ok = $true; ApprovalRequest = $null }
    }
    try {
        if (-not (Get-Command -Name Invoke-AgentConsoleCommand -ErrorAction SilentlyContinue)) {
            Write-Host "Console commands are unavailable: lib\AgentExport.ps1 did not load (see the warning printed at startup). The viewer still works." -ForegroundColor Red
            return $null
        }
        $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $Result = Invoke-AgentConsoleCommand -Line $Line -Session (Get-MapperConsoleSession)
        $Stopwatch.Stop()
        # The command name only - never the typed line, which could hold anything.
        Write-MapperDebugLog "CONSOLE COMMAND [$($Result.Command)] ok=$($Result.Ok) in $([math]::Round($Stopwatch.Elapsed.TotalSeconds, 1))s"
        return $Result
    } catch {
        Write-MapperDebugLog "CONSOLE COMMAND ERROR [$($_.Exception.GetBaseException().GetType().FullName)] $_"
        Write-Host "Error: $_ (details in Mapper_Debug.log)" -ForegroundColor Red
        return $null
    }
}

# ------------------------------------------------------------------------------------------------
# The typed-yes approval after 'apply' - a state machine inside the same non-blocking poll, so the
# web server keeps serving while the operator reads the review.
#   1. Start: every key already buffered is drained and DISCARDED (a pasted block that contained
#      'apply' and then 'yes' must not approve). Keys arriving during a short settle window are
#      discarded too; only then is the question printed.
#   2. After the question, keys build an answer line (echoed). Enter: exactly the request's one-time
#      token (yes-7f3a: "yes-" + the change id's random suffix; trimmed, any case) applies; anything
#      else - a plain 'yes' included - cancels and keeps the plan. A canned or pasted 'yes' (an AI's
#      next block, a slow paste spanning the settle window) therefore cannot approve.
#   3. No answer within ApprovalTimeoutSec cancels.
# ------------------------------------------------------------------------------------------------

function Start-MapperConsoleApproval {
    param([Parameter(Mandatory = $true)][hashtable]$State, [Parameter(Mandatory = $true)]$Request, [System.Collections.Queue]$KeyQueue)
    $Now = [DateTime]::UtcNow
    $Token = [string]$Request.ApprovalToken
    if (-not $Token) {
        if (Get-Command -Name Get-JunosChangeApprovalToken -ErrorAction SilentlyContinue) { $Token = Get-JunosChangeApprovalToken -ChangeId ([string]$Request.ChangeId) }
        else { $Token = 'yes-' + ([guid]::NewGuid().ToString('N').Substring(0, 4)) }
    }
    $State.Approval = @{
        Request = $Request; Token = $Token; Buffer = (New-Object System.Text.StringBuilder); Discarded = 0; Asked = $false
        AskAt = $Now.AddMilliseconds([int]$State.ApprovalSettleMs); Deadline = $Now.AddSeconds([int]$State.ApprovalTimeoutSec)
    }
    $State.Approval.Discarded += (Clear-MapperConsoleKeys -KeyQueue $KeyQueue)
    [void]$State.Buffer.Clear()
    $State.Prompted = $false
}

# Discards every key that is already waiting; returns how many.
function Clear-MapperConsoleKeys {
    param([System.Collections.Queue]$KeyQueue)
    $N = 0
    if ($KeyQueue) { $N = $KeyQueue.Count; $KeyQueue.Clear(); return $N }
    try { while ([Console]::KeyAvailable) { $null = [Console]::ReadKey($true); $N++; if ($N -gt 100000) { break } } } catch {}
    return $N
}

function Invoke-MapperConsoleApprovalAnswer {
    param([Parameter(Mandatory = $true)][hashtable]$State, [string]$Answer, [string]$Reason)
    $Request = $State.Approval.Request
    $Token = [string]$State.Approval.Token
    $State.Approval = $null
    $Yes = ($null -ne $Answer -and $Token -and $Answer.Trim() -ieq $Token)
    if (-not $Yes -and -not $Reason -and $null -ne $Answer -and $Answer.Trim() -ieq 'yes') { $Reason = "answered 'yes' instead of the code $Token" }
    if (-not $Reason) { $Reason = $(if ($Yes) { 'approved' } else { 'cancelled by the operator' }) }
    if ($State.ApprovalHandler) { return (& $State.ApprovalHandler $Request $Yes $Reason) }
    try {
        if ($Yes) {
            Write-MapperDebugLog "CHANGE APPROVED psnm $($Request.ChangeId) ($($Request.DeviceCount) device(s))"
            $null = Invoke-JunosChangeApproved -Request $Request -Session (Get-MapperConsoleSession)
        } else {
            Write-MapperDebugLog "CHANGE NOT APPROVED psnm $($Request.ChangeId) ($Reason)"
            Invoke-JunosChangeCancelled -Request $Request -Session (Get-MapperConsoleSession) -Reason $Reason
        }
    } catch {
        Write-MapperDebugLog "CHANGE ERROR [$($_.Exception.GetBaseException().GetType().FullName)] $_"
        Write-Host "The change could not be completed: $_ (details in Mapper_Debug.log; 'changes' shows what was recorded)." -ForegroundColor Red
    }
}

# Runs every poll, key or not: asks the question once the settle window is over, enforces the timeout.
function Update-MapperConsoleApprovalTick {
    param([Parameter(Mandatory = $true)][hashtable]$State)
    $A = $State.Approval
    if (-not $A) { return }
    $Now = [DateTime]::UtcNow
    if ($Now -ge $A.Deadline) {
        Write-Host ''
        Write-Host "No answer within $([int]$State.ApprovalTimeoutSec) s." -ForegroundColor Yellow
        $null = Invoke-MapperConsoleApprovalAnswer -State $State -Answer $null -Reason "no answer within $([int]$State.ApprovalTimeoutSec) s (timed out)"
        return
    }
    if (-not $A.Asked -and $Now -ge $A.AskAt) {
        if ($A.Discarded -gt 0) { Write-Host "($($A.Discarded) key(s) typed or pasted before this question were discarded.)" -ForegroundColor DarkGray }
        # Kept on the request so the console UI can type it back after printing an event above it.
        $A.Question = "Type $($A.Token) to apply these changes to $($A.Request.DeviceCount) device(s), or no to cancel: "
        Write-Host $A.Question -NoNewline -ForegroundColor Magenta
        $A.Asked = $true
    }
}

function Update-MapperConsoleApprovalKey {
    param([Parameter(Mandatory = $true)][hashtable]$State, [Parameter(Mandatory = $true)][System.ConsoleKeyInfo]$Key)
    $A = $State.Approval
    if (-not $A.Asked) { $A.Discarded++; return }
    $Buf = $A.Buffer
    switch ($Key.Key) {
        ([System.ConsoleKey]::Enter) {
            Write-Host ''
            $null = Invoke-MapperConsoleApprovalAnswer -State $State -Answer $Buf.ToString()
            return
        }
        ([System.ConsoleKey]::Backspace) {
            if ($Buf.Length -gt 0) { [void]$Buf.Remove($Buf.Length - 1, 1); Write-Host "`b `b" -NoNewline }
            return
        }
        ([System.ConsoleKey]::Escape) {
            if ($Buf.Length -gt 0) { Write-Host (("`b" * $Buf.Length) + (' ' * $Buf.Length) + ("`b" * $Buf.Length)) -NoNewline }
            [void]$Buf.Clear()
            return
        }
    }
    $Ch = $Key.KeyChar
    if ([int]$Ch -lt 32 -or [int]$Ch -eq 127) { return }
    if ($Buf.Length -ge 32) { return }
    [void]$Buf.Append($Ch)
    Write-Host $Ch -NoNewline
}

# Drains pending keys without blocking; runs a line when Enter completes one. -KeyQueue (tests)
# replaces the console keyboard with a queue of ConsoleKeyInfo.
function Invoke-MapperConsolePoll {
    param([Parameter(Mandatory = $true)][hashtable]$State, [System.Collections.Queue]$KeyQueue)
    if (-not $State.Enabled) { return }
    if ($State.Approval) { Update-MapperConsoleApprovalTick -State $State }
    $Budget = 512
    while ($Budget -gt 0) {
        $Budget--
        try {
            if ($KeyQueue) {
                if ($KeyQueue.Count -eq 0) { return }
                $Key = [System.ConsoleKeyInfo]$KeyQueue.Dequeue()
            } else {
                if (-not [Console]::KeyAvailable) { return }
                $Key = [Console]::ReadKey($true)
            }
        } catch {
            $State.Enabled = $false
            Write-MapperDebugLog "CONSOLE INPUT DISABLED $_"
            Write-Warning "Console commands are now off: the keyboard can no longer be read ($($_.Exception.Message)). The web viewer keeps running."
            return
        }
        if ($State.Approval) {
            Update-MapperConsoleApprovalTick -State $State
            if ($State.Approval) { Update-MapperConsoleApprovalKey -State $State -Key $Key }
            continue
        }
        $Line = Update-MapperConsoleLine -State $State -Key $Key
        if ($null -ne $Line) {
            $Result = Invoke-MapperConsoleLine -Line $Line
            if ($Result -and $Result.ApprovalRequest) {
                Start-MapperConsoleApproval -State $State -Request $Result.ApprovalRequest -KeyQueue $KeyQueue
                return
            }
        }
    }
}

# ------------------------------------------------------------------------------------------------
# The main thread's routes: requests queued by the request threads (Invoke-MapperOnMainThread), each
# with its body already read. $script:MapperServerSettings holds what Start-MapperWebServer was given.
# ------------------------------------------------------------------------------------------------
function Invoke-MapperMainRoute {
    param($Request, $Response)
    $Cfg = $script:MapperServerSettings
    $Path = [string]$Request.Url.AbsolutePath
    $Method = [string]$Request.HttpMethod
    $Port = [int]$Cfg.Port
    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = 'cross-origin' }
        return
    }
    if ($Method -eq 'GET' -and $Path -eq '/api/logs') { Invoke-GetLogsAction -Response $Response; return }
    if ($Method -eq 'GET' -and $Path -eq '/api/logs/anonymized') {
        $LogName = Get-QueryParam -Query $Request.Url.Query -Name 'name'
        # tail/before/after: a page for the viewer (lib\WebLogs.ps1); without them, the download.
        if ((Get-MapperLogPageRequest -Query $Request.Url.Query).Paged) { Invoke-GetLogPageAction -Response $Response -Name $LogName -Query $Request.Url.Query -Anonymized }
        else { Invoke-GetAnonymizedLogAction -Response $Response -Name $LogName }
        return
    }
    if ($Method -eq 'GET' -and $Path -eq '/api/logs/view') {
        Invoke-GetLogPageAction -Response $Response -Name (Get-QueryParam -Query $Request.Url.Query -Name 'name') -Query $Request.Url.Query
        return
    }
    if ($Method -eq 'POST' -and $Path -eq '/api/connect') {
        # Opens a PowerShell window on the mapper computer's own desktop: useless (and surprising) for
        # someone at another computer, who uses the in-browser terminal instead.
        if (-not (Test-MapperLoopbackRequest -Request $Request)) {
            Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = 'Connect opens an SSH window on the computer running the mapper, so it only works there. From another computer, use the terminal in the viewer.'; reason = 'local-only' }
            return
        }
        Invoke-ConnectAction -Response $Response -Body (Read-WebRequestBody -Request $Request) -ConnectScriptPath $Cfg.ConnectScriptPath -JunosUsername $script:JunosUsername -JunosPassword $script:JunosPassword -PowerShellExePath $Cfg.PowerShellExePath -AllowedScopes $script:AllowedScopes
        return
    }
    if ($Method -eq 'POST' -and $Path -eq '/api/rescan') {
        Invoke-RescanAction -Response $Response -Body (Read-WebRequestBody -Request $Request) -WorkerPath $Cfg.WorkerPath -JunosUsername $script:JunosUsername -JunosPassword $script:JunosPassword -AllowedScopes $script:AllowedScopes
        return
    }
    if ($Method -eq 'GET' -and $Path -eq '/api/rescan/status') { Invoke-RescanStatusAction -Response $Response -JobId (Get-QueryParam -Query $Request.Url.Query -Name 'jobId'); return }
    if ($Method -eq 'POST' -and $Path -eq '/api/ping') { Invoke-PingAction -Response $Response -Body (Read-WebRequestBody -Request $Request); return }
    if ($Method -eq 'GET' -and $Path -eq '/api/ping/status') { Invoke-PingStatusAction -Response $Response -JobId (Get-QueryParam -Query $Request.Url.Query -Name 'jobId'); return }
    if ($Method -eq 'POST' -and $Path -eq '/api/scan-network') {
        Invoke-ScanNetworkAction -Response $Response -Body (Read-WebRequestBody -Request $Request) -WorkerPath $Cfg.WorkerPath -JunosUsername $script:JunosUsername -JunosPassword $script:JunosPassword -MaxConcurrent $Cfg.MaxConcurrent -AllowedScopes $script:AllowedScopes -SnapshotDir $Cfg.SnapshotDir -AgentContextPath $script:AgentContextPath -AgentContextLocations $script:AgentContextLocations
        return
    }
    if ($Method -eq 'GET' -and $Path -eq '/api/scan-network/status') { Invoke-ScanNetworkStatusAction -Response $Response; return }
    if ($Method -eq 'POST' -and $Path -eq '/api/save-config') {
        Invoke-SaveConfigAction -Response $Response -Body (Read-WebRequestBody -Request $Request -MaxBytes $script:MaxSaveConfigBodyBytes) -ConfigPath $Cfg.ConfigPath -Request $Request
        return
    }
    if (Invoke-MapperChangesRoute -Request $Request -Response $Response -Port $Port -SnapshotDir $Cfg.SnapshotDir) { return }
    if (Invoke-MapperScheduleRoute -Request $Request -Response $Response -Port $Port) { return }
    Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "There is no API route for $Method $Path." }
}

# Answers one queued request. Never throws; always releases the waiting request thread.
function Invoke-MapperMainItem {
    param([Parameter(Mandatory = $true)]$Item)
    if ($Item.Abandoned) { try { $Item.Done.Set() } catch {}; return }
    $script:MapperRequestSession = $Item.Session
    $script:WebResponseStarted = $false
    $Sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        Invoke-MapperMainRoute -Request $Item.Request -Response $Item.Response
    } catch {
        $E = $_.Exception
        if ($E -is [System.IO.InvalidDataException]) {
            if (-not $script:WebResponseStarted) { try { Send-WebJson -Response $Item.Response -StatusCode 413 -Object @{ error = $E.Message; reason = 'too-large' } } catch {} }
        } else {
            Write-MapperDebugLog "UNHANDLED REQUEST ERROR [$($Item.Request.HttpMethod) $($Item.Request.Url.AbsolutePath)] [$($E.GetBaseException().GetType().FullName)] $_`nStackTrace: $($_.ScriptStackTrace)"
            if (-not $script:WebResponseStarted) { try { Send-WebJson -Response $Item.Response -StatusCode 500 -Object @{ error = "Internal server error: $_ (details in Mapper_Debug.log)." } } catch {} }
        }
    } finally {
        $script:MapperRequestSession = $null
        $Sw.Stop()
        if ($Sw.Elapsed.TotalSeconds -ge 5) { Write-MapperDebugLog "SLOW REQUEST [$($Item.Request.HttpMethod) $($Item.Request.Url.AbsolutePath)] held the main thread for $([math]::Round($Sw.Elapsed.TotalSeconds, 1))s" }
        try { $Item.Done.Set() } catch {}
    }
}

# Answers everything queued so far (bounded, so the console and the schedule still get their turn).
function Invoke-MapperMainQueue {
    param([int]$Max = 64)
    $S = $script:MapperShared
    $N = 0
    $Item = $null
    while ($N -lt $Max -and $S.MainQueue.TryDequeue([ref]$Item)) {
        $N++
        Invoke-MapperMainItem -Item $Item
    }
    return $N
}

# Creates the shared state and loads the accounts. Start-NetworkMapper.ps1 calls it before the server
# starts (first-admin setup, the console sign-in for the launch link); Start-MapperWebServer reuses it.
function Initialize-MapperWebState {
    param([int]$Port = 8787, [switch]$Remote, [Parameter(Mandatory = $true)][string]$AccountsPath, [string]$AuditLogPath, [int]$WorkerCount = 12, [int]$MaxRequestsPerSession = 6)
    $script:MapperShared = New-MapperSharedState -Port $Port -Remote:$Remote -WorkerCount $WorkerCount -MaxRequestsPerSession $MaxRequestsPerSession
    if (-not $AuditLogPath) { $AuditLogPath = Join-Path (Split-Path -Parent $AccountsPath) 'Audit.log' }
    $script:MapperShared.AuditLogPath = $AuditLogPath
    Initialize-MapperAccounts -AccountsPath $AccountsPath
    return $script:MapperShared
}

function Start-MapperWorker {
    param([Parameter(Mandatory = $true)]$Listener, [int]$Index)
    $Iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    try { if (Test-MapperWindowsHost) { $Iss.ExecutionPolicy = [Microsoft.PowerShell.ExecutionPolicy]::Bypass } } catch {}
    $Rs = [runspacefactory]::CreateRunspace($Iss)
    try { $Rs.Name = "MapperRequest$Index" } catch {}
    $Rs.Open()
    $Ps = [powershell]::Create()
    $Ps.Runspace = $Rs
    [void]$Ps.AddScript($script:MapperWorkerScript).AddArgument($script:MapperShared).AddArgument($Listener).AddArgument($PSScriptRoot)
    $H = $Ps.BeginInvoke()
    return [PSCustomObject]@{ Index = $Index; PS = $Ps; Runspace = $Rs; Handle = $H; Started = (Get-Date) }
}

# How long shutdown waits for in-flight pipelines (and then each runspace pool) before abandoning them.
$script:ShutdownStopSeconds = 5

# BeginStop() on every pipeline at once, then ONE bounded wait shared by all of them, then
# EndStop()+Dispose() for those that finished. Returns how many were abandoned still stopping.
# Never calls the synchronous Stop(): it blocks on an uninterruptible native wait (a worker's
# WaitForExit), sequentially per pipeline, which turned Ctrl+C into minutes of hang.
function Stop-MapperPipelinesBounded {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Pipelines, [double]$TimeoutSeconds = 5)
    $Entries = [System.Collections.Generic.List[object]]::new()
    foreach ($PS in @($Pipelines)) {
        if ($null -eq $PS) { continue }
        try {
            $Entries.Add([PSCustomObject]@{ PS = $PS; Async = $PS.BeginStop($null, $null) })
        } catch {
            # Already stopped/disposed, or never started: nothing to wait for.
            try { $PS.Dispose() } catch {}
        }
    }
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    $Leaked = 0
    foreach ($Entry in $Entries) {
        $RemainingMs = [int][math]::Max(0, ($TimeoutSeconds * 1000) - $Clock.ElapsedMilliseconds)
        $Done = $Entry.Async.IsCompleted
        if (-not $Done) { try { $Done = $Entry.Async.AsyncWaitHandle.WaitOne($RemainingMs) } catch { $Done = $false } }
        if ($Done) {
            try { $Entry.PS.EndStop($Entry.Async) } catch {}
            try { $Entry.PS.Dispose() } catch {}
        } else {
            $Leaked++
        }
    }
    if ($Leaked -gt 0) {
        Write-MapperDebugLog "SHUTDOWN: abandoned $Leaked pipeline(s) still stopping after $($TimeoutSeconds)s - Dispose() would have blocked on them."
    }
    return $Leaked
}

# Close() blocks on a wedged runspace as long as Stop() does, so close asynchronously and give up
# after the bounded wait.
function Close-MapperRunspacePoolBounded {
    param($Pool, [double]$TimeoutSeconds = 5, [string]$Name = 'pool')
    if ($null -eq $Pool) { return }
    $Handle = $Pool.BeginClose($null, $null)
    $Done = $Handle.IsCompleted
    if (-not $Done -and $TimeoutSeconds -gt 0) { $Done = $Handle.AsyncWaitHandle.WaitOne([int]($TimeoutSeconds * 1000)) }
    if ($Done) {
        try { $Pool.EndClose($Handle) } catch {}
        $Pool.Dispose()
    } else {
        Write-MapperDebugLog "SHUTDOWN: $Name still closing - abandoned rather than blocking on Close()."
    }
}

function Start-MapperWebServer {
    param(
        [Parameter(Mandatory=$true)][string]$VisualizerRoot,
        # Set only when Start-NetworkMapper.ps1 found a single-file bundle next to itself.
        [AllowNull()][AllowEmptyString()][string]$SingleFileVisualizerPath,
        [Parameter(Mandatory=$true)][string]$ConnectScriptPath,
        [Parameter(Mandatory=$true)][string]$WorkerPath,
        [Parameter(Mandatory=$true)][string]$ConfigPath,
        [string]$JunosUsername = "",
        [string]$JunosPassword = "",
        [Parameter(Mandatory=$true)][int]$MaxConcurrent,
        # Empty is legal and fail-closed: nothing is crawlable until a scope is saved in Settings.
        [Parameter(Mandatory=$true)][AllowEmptyCollection()][string[]]$AllowedScopes,
        [Parameter(Mandatory=$true)][string]$SnapshotDir,
        [int]$Port = 8787,
        # Optional - Write-MapperDebugLog no-ops without it rather than failing to start.
        [AllowNull()][AllowEmptyString()][string]$DebugLogPath,
        # Optional - when set, web-triggered scans also rewrite the AI agent context file here.
        [AllowNull()][AllowEmptyString()][string]$AgentContextPath,
        [object[]]$AgentContextLocations = @(),
        # Console diagnostics commands: where dumps go, and where 'context' writes when
        # -AgentContextPath is not set. -NoConsoleCommands turns the keyboard prompt off.
        [AllowNull()][AllowEmptyString()][string]$AgentDumpDir,
        [AllowNull()][AllowEmptyString()][string]$AgentConsoleContextPath,
        [switch]$NoConsoleCommands,
        # Switch changes from the console (change / plan / apply ...). Off by default; console-only,
        # there is no HTTP route. -ChangeLogDir holds the append-only changes.jsonl audit log.
        [switch]$EnableChanges,
        [AllowNull()][AllowEmptyString()][string]$ChangeLogDir,
        [switch]$NoBrowser,
        # Accounts.json (and Audit.log next to it unless -AuditLogPath). Initialize-MapperWebState
        # has normally loaded it already; without that, Start-MapperWebServer does.
        [AllowNull()][AllowEmptyString()][string]$AccountsPath,
        [AllowNull()][AllowEmptyString()][string]$AuditLogPath,
        # -Remote: HTTPS on every interface (or -BindAddress), from -AllowedClients only when set.
        # -RemoteCertificate is Get-MapperServerCertificate's answer; -HostName adds names browsers use.
        [switch]$Remote,
        [AllowNull()][AllowEmptyString()][string]$BindAddress,
        [AllowNull()][string[]]$AllowedClients,
        [AllowNull()][string[]]$HostName,
        $RemoteCertificate,
        # Request threads (each serves one request at a time) and the per-session concurrency cap.
        [ValidateRange(2, 64)][int]$RequestThreads = 12,
        [ValidateRange(1, 32)][int]$MaxRequestsPerSession = 6
    )

    # Must precede anything that can fail: Write-MapperDebugLog is a no-op until this is set.
    $script:DebugLogPath = $DebugLogPath
    $script:JunosUsername = $JunosUsername
    $script:MapperLogSecrets = @($JunosPassword) | Where-Object { $_ }

    if (-not $script:MapperShared -or $script:MapperShared.Port -ne $Port -or [bool]$script:MapperShared.Remote -ne [bool]$Remote) {
        if (-not $AccountsPath) { throw 'Start-MapperWebServer needs -AccountsPath (or Initialize-MapperWebState first).' }
        $null = Initialize-MapperWebState -Port $Port -Remote:$Remote -AccountsPath $AccountsPath -AuditLogPath $AuditLogPath -WorkerCount $RequestThreads -MaxRequestsPerSession $MaxRequestsPerSession
    }
    $Shared = $script:MapperShared
    $Shared.WorkerCount = $RequestThreads
    $Shared.MaxRequestsPerSession = $MaxRequestsPerSession
    $Shared.DebugLogPath = $DebugLogPath
    $Shared.ConfigPath = $ConfigPath
    $Shared.SnapshotDir = $SnapshotDir
    $Shared.VisualizerRoot = $VisualizerRoot
    $Shared.SingleFileVisualizerPath = $SingleFileVisualizerPath
    $Shared.JunosUsername = $JunosUsername
    $Shared.JunosPassword = $JunosPassword
    $Shared.AllowedScopes = @($AllowedScopes)
    $Shared.LogSecrets = @($script:MapperLogSecrets)
    $Shared.LaunchToken = New-MapperApiToken
    $Shared.Stopping = $false
    $Shared.ConfigState.Version = Get-MapperConfigVersion -Bytes (Read-MapperConfigBytes -ConfigPath $ConfigPath)
    # The terminal (lib\WebTerminal.ps1): one session pool and table for every request thread, which
    # load the terminal files and serve its two routes.
    $Term = Initialize-MapperTerminalService -Settings @{}
    if (-not $Term.ContainsKey('StartLock')) { $Term.StartLock = New-Object object }
    $Shared.TerminalState = $Term
    $Shared.WorkerInitScripts = @((Join-Path $PSScriptRoot 'WebTerminal.ps1'), (Join-Path $PSScriptRoot 'WebTerminalAccounts.ps1'))
    $Shared.ExtraRouteFunctions = @('Invoke-MapperTerminalWorkerRoute')

    if ((Get-MapperAccountCount) -eq 0) {
        throw 'There are no accounts yet, so nobody could sign in. Start the mapper from Start-NetworkMapper.ps1 (it asks for the first admin), or add one with -AddAdmin.'
    }

    $Prefix = "http://localhost:$Port/"
    $BaseUrl = "http://localhost:$Port"
    if ($Remote) {
        $Problem = Get-MapperRemotePlatformProblem
        if ($Problem) { throw $Problem }
        if (-not $RemoteCertificate) { throw 'Remote access needs a certificate (Start-NetworkMapper.ps1 finds or makes one).' }
        $Cidrs = @(ConvertTo-MapperCidrList -Text $AllowedClients)
        $Names = Get-MapperRemoteHostNames -BindAddress $BindAddress -ExtraNames $HostName
        $Allow = [System.Collections.Generic.List[string]]::new()
        foreach ($N in @('localhost', '127.0.0.1', '::1') + @($Names)) { foreach ($F in (Get-MapperHostHeaderForms -Name $N -Port $Port)) { $L = $F.ToLowerInvariant(); if (-not $Allow.Contains($L)) { $Allow.Add($L) } } }
        $Shared.HostAllowList = $Allow.ToArray()
        $Shared.AllowedClients = $Cidrs
        $Prefix = Get-MapperRemoteUrl -BindAddress $BindAddress -Port $Port
        $BaseUrl = "https://localhost:$Port"
        $Shared.RemoteInfo = [ordered]@{
            url = "https://$($Names[0]):$Port/"; port = $Port; bindAddress = $(if ($BindAddress) { $BindAddress } else { 'all interfaces' })
            hostNames = @($Names); allowedClients = @($Cidrs | ForEach-Object { $_.Text })
            certificateFingerprint = $RemoteCertificate.Fingerprint; certificateThumbprint = $RemoteCertificate.Thumbprint
            certificateSource = $RemoteCertificate.Source; certificateExpires = $RemoteCertificate.Certificate.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd')
        }
        $Check = Test-MapperRemotePrerequisites -Port $Port -BindAddress $BindAddress -Thumbprint $RemoteCertificate.Thumbprint -AllowedClients $AllowedClients -PfxPath $RemoteCertificate.PfxPath -Elevated:(Test-MapperElevated)
        if (-not $Check.Ok) {
            Write-MapperDebugLog ("REMOTE SETUP MISSING: " + ($Check.Problems -join ' | '))
            $Msg = "Remote access is not set up on this computer yet:`n  - " + ($Check.Problems -join "`n  - ") +
                "`nRun this once in an elevated PowerShell (Run as administrator) in this folder, then start the mapper again:`n    " + $Check.Commands[0] +
                "`nIt runs these (and adds a firewall rule):`n    " + (($Check.Commands | Select-Object -Skip 1) -join "`n    ")
            throw $Msg
        }
    } else {
        $Shared.HostAllowList = $null
        $Shared.AllowedClients = @()
    }

    $Listener = [System.Net.HttpListener]::new()
    $Listener.Prefixes.Add($Prefix)
    try {
        $Listener.Start()
    } catch {
        Write-MapperDebugLog "SERVER BIND FAILED [$Prefix] $_"
        if ($Remote -and "$_" -match '(?i)access is denied|denied') {
            throw "Windows refused to let this account listen on $Prefix (the URL reservation is missing). Run once, as administrator: .\Enable-MapperRemoteAccess.ps1 -Port $Port. Details: $_"
        }
        throw "Could not start the web server on $Prefix - another program is probably using port $Port (often a second copy of the mapper still running). Close it, or start with -WebPort <another port>. Details: $_"
    }
    # Bookends SERVER SHUTDOWN below; together they bound when this process could actually serve.
    Write-MapperDebugLog "SERVER START listening on $Prefix (PID $PID, $RequestThreads request threads)"
    Write-MapperAudit -Event 'server.start' -User 'console' -Ip 'local' -Detail @{ url = $Prefix; remote = [bool]$Remote }

    # Own try/catch: a throw from the second .Open() would leak the listener and the first pool.
    # Sized 3, not 1: an orphaned job is never force-stopped, so a hung one holds a runspace
    # indefinitely; the spare slots absorb that instead of wedging every later job behind it.
    $Workers = [System.Collections.Generic.List[object]]::new()
    try {
        $script:RescanPool = [runspacefactory]::CreateRunspacePool(1, 3)
        $script:RescanPool.Open()
        $script:PendingScan = $null
        $script:OrphanedScans = [System.Collections.Generic.List[object]]::new()
        $script:PendingScanNetwork = $null
        # A ping can hang unboundedly: the PS 5.1 Test-Connection branch has no timeout at all.
        $script:PingPool = [runspacefactory]::CreateRunspacePool(1, 3)
        $script:PingPool.Open()
        $script:PendingPing = $null
        $script:OrphanedPings = [System.Collections.Generic.List[object]]::new()
    } catch {
        try { if ($script:PingPool) { $script:PingPool.Close(); $script:PingPool.Dispose() } } catch {}
        try { if ($script:RescanPool) { $script:RescanPool.Close(); $script:RescanPool.Dispose() } } catch {}
        try { $Listener.Stop() } catch {}
        try { $Listener.Close() } catch {}
        throw
    }
    # Script scope lets Invoke-SaveConfigAction update these live without a process restart.
    $script:JunosUsername = $JunosUsername
    $script:JunosPassword = $JunosPassword
    $script:AllowedScopes = $AllowedScopes
    $script:AgentContextPath = $AgentContextPath
    $script:AgentContextLocations = @($AgentContextLocations)
    $script:MapperConsoleSnapshotDir = $SnapshotDir
    $script:MapperConsoleDumpDir = $(if ($AgentDumpDir) { $AgentDumpDir } else { Join-Path (Split-Path -Parent $SnapshotDir) 'AgentDumps' })
    $script:MapperConsoleContextPath = $(if ($AgentConsoleContextPath) { $AgentConsoleContextPath } else { Join-Path (Split-Path -Parent $SnapshotDir) 'AgentContext.md' })
    $script:MapperChangesEnabled = [bool]$EnableChanges
    $script:MapperChangeLogDir = $(if ($ChangeLogDir) { $ChangeLogDir } else { Join-Path (Split-Path -Parent $SnapshotDir) 'ChangeLog' })
    # What a scheduled crawl starts with (lib\WebSchedule.ps1); credentials and scopes are read live.
    $script:MapperScanSettings = @{ WorkerPath = $WorkerPath; MaxConcurrent = [string]$MaxConcurrent; SnapshotDir = $SnapshotDir }
    Initialize-MapperScheduleState -ConfigPath $ConfigPath
    $script:MapperChangeStore = $null
    if (Get-Command -Name New-JunosChangeStore -ErrorAction SilentlyContinue) { $script:MapperChangeStore = New-JunosChangeStore }

    # What the main thread's routes need (Invoke-MapperMainRoute).
    $script:MapperServerSettings = @{
        Port = $Port; ConnectScriptPath = $ConnectScriptPath; WorkerPath = $WorkerPath; MaxConcurrent = $MaxConcurrent
        SnapshotDir = $SnapshotDir; ConfigPath = $ConfigPath
        # The SSH launch must reuse the engine running this process - see Get-PowerShellEnginePath.
        PowerShellExePath = (Get-PowerShellEnginePath)
    }

    # The request threads. Started after everything they read is in the shared state.
    try {
        for ($i = 1; $i -le $RequestThreads; $i++) { $Workers.Add((Start-MapperWorker -Listener $Listener -Index $i)) }
    } catch {
        Write-MapperDebugLog "REQUEST THREADS FAILED TO START $_"
        $Shared.Stopping = $true
        try { $Listener.Stop() } catch {}
        foreach ($W in $Workers) { try { $W.PS.Dispose(); $W.Runspace.Dispose() } catch {} }
        throw "Could not start the web server's request threads: $_"
    }

    # The launch URL carries this run's launch token (loopback only); the server swaps it for a
    # session of the account the console signed in as, or sends the browser to the sign-in page.
    $LaunchUrl = "$BaseUrl/?$($script:MapperLaunchQueryName)=$($Shared.LaunchToken)"
    # Checked before the banner: the console UI is drawn only where the keyboard can be polled.
    $ConsoleProblem = $null
    if (-not $NoConsoleCommands) { $ConsoleProblem = Get-MapperConsoleInputProblem }
    if ((Test-MapperUiVt) -and ($NoConsoleCommands -or $ConsoleProblem)) { Set-MapperConsoleUiPlain -Reason 'console commands are off' }
    $G = $Shared.LaunchGrant
    # What the status panel shows that does not change while the server runs ('status' redraws it).
    $script:MapperUiServerInfo = @{
        LaunchUrl = $LaunchUrl; Remote = [bool]$Remote; Prefix = $Prefix; EnableChanges = [bool]$EnableChanges
        ChangeLogPath = (Join-Path $script:MapperChangeLogDir 'changes.jsonl'); SnapshotDir = $SnapshotDir
        LaunchText = $(if ($G) { "Open the viewer on this computer with this link (signs you in as $($G.Username); it changes every time the mapper starts):" } else { 'Open the viewer with this link and sign in with your mapper account (the link changes every time the mapper starts):' })
        ViewerUrl = $(if ($Remote) { [string]$Shared.RemoteInfo.url } else { [string]$Prefix })
        ViewerScope = $(if ($Remote) { "(HTTPS, $(if ($Cidrs.Count -gt 0) { 'from ' + (($Cidrs | ForEach-Object { $_.Text }) -join ', ') + ' and this computer' } else { 'from any address that can reach this computer' }))" } else { '(this computer only)' })
        OtherUrls = $(if ($Remote) { @($Shared.RemoteInfo.hostNames | Select-Object -Skip 1 | ForEach-Object { "https://$($_):$Port/" }) } else { @() })
        CertificateText = $(if ($Remote) { "Certificate ($($RemoteCertificate.Source)), SHA-256 fingerprint - check that the browser shows exactly this before trusting it:" } else { $null })
        Fingerprint = $(if ($Remote) { [string]$RemoteCertificate.Fingerprint } else { $null })
        Commands = "diag, context, snapshots, anonymize, users, user$(if ($EnableChanges) { ', change/plan/apply' })"
    }
    if (Test-MapperUiVt) {
        Write-Host ''
        Write-MapperStatusPanel
        if ($Remote -and $RemoteCertificate.Warning) { Write-Warning $RemoteCertificate.Warning }
    } elseif ($Remote) {
        Write-Host "`nViewer running at $($Shared.RemoteInfo.url) (HTTPS, $(if ($Cidrs.Count -gt 0) { 'from ' + (($Cidrs | ForEach-Object { $_.Text }) -join ', ') + ' and this computer' } else { 'from any address that can reach this computer' })). Press Ctrl+C here to stop it." -ForegroundColor Cyan
        Write-Host "Other addresses for it: $(($Shared.RemoteInfo.hostNames | Select-Object -Skip 1 | ForEach-Object { "https://$($_):$Port/" }) -join '  ')" -ForegroundColor DarkGray
        Write-Host "Certificate ($($RemoteCertificate.Source)), SHA-256 fingerprint - check that the browser shows exactly this before trusting it:" -ForegroundColor Cyan
        Write-Host "  $($RemoteCertificate.Fingerprint)" -ForegroundColor White
        if ($RemoteCertificate.Warning) { Write-Warning $RemoteCertificate.Warning }
    } else {
        Write-Host "`nViewer running on $Prefix (this computer only). Press Ctrl+C here to stop it." -ForegroundColor Cyan
    }
    if (-not (Test-MapperUiVt)) {
        if ($G) {
            Write-Host "Open the viewer on this computer with this link (signs you in as $($G.Username); it changes every time the mapper starts):" -ForegroundColor Cyan
        } else {
            Write-Host "Open the viewer with this link and sign in with your mapper account (the link changes every time the mapper starts):" -ForegroundColor Cyan
        }
        Write-Host "  $LaunchUrl" -ForegroundColor White
    }
    # Guarded: an unguarded throw would leave the listener bound with the accept loop never entered.
    try {
        if (-not $NoBrowser) { Start-Process $LaunchUrl }
    } catch {
        Write-MapperDebugLog "BROWSER LAUNCH FAILED [$Prefix] $_"
        Write-MapperUiEvent -Level warn -Source 'viewer' -Text "Could not open a browser automatically ($_). The server is running - copy the viewer link above into a browser." `
            -Plain "Could not open a browser automatically ($_). The server is running - copy the viewer link above into a browser." -PlainColor Yellow
    }

    # Keyboard commands for the AI diagnostics export. Checked once: without a pollable console
    # (redirected stdin, ISE, a service) the server runs exactly as before, minus the prompt.
    $ConsoleState = New-MapperConsoleState -Disabled
    if (-not $NoConsoleCommands) {
        if ($ConsoleProblem) {
            Write-MapperDebugLog "CONSOLE COMMANDS OFF ($ConsoleProblem)"
            Write-Warning "Console diagnostics commands are disabled: $ConsoleProblem. The web viewer is unaffected."
        } else {
            $ConsoleState = New-MapperConsoleState
            if (-not (Test-MapperUiVt)) {
                Write-Host "Commands can be typed here while the viewer runs: diag, context, snapshots, anonymize, users, user$(if ($EnableChanges) { ', change/plan/apply' }). Type 'help' for the list." -ForegroundColor Cyan
                if ($EnableChanges) {
                    Write-Host "SWITCH CHANGES ARE ON (-EnableChanges): 'change', 'plan' and 'apply' can configure switches, each apply only after you type the code it shows. Audit log: $(Join-Path $script:MapperChangeLogDir 'changes.jsonl')" -ForegroundColor Yellow
                }
            }
        }
    }
    if ($EnableChanges) { Write-MapperDebugLog "SWITCH CHANGES ENABLED (console only)" }
    $UiNow = Get-MapperConsoleUi
    Write-MapperDebugLog "CONSOLE UI $($UiNow.Mode)$(if ($UiNow.Reason) { " ($($UiNow.Reason))" })$(if ($UiNow.Mode -eq 'vt' -and $UiNow.Ascii) { ' ASCII glyphs' })"
    if (Test-MapperUiVt) {
        # Lets an event line erase and type back a half-typed command or approval answer.
        (Get-MapperConsoleUi).ConsoleState = $ConsoleState
        Write-Host ''
        Write-Host (Format-MapperUiRule -Label 'Events' -Width (Get-MapperUiWidth) -Ascii:((Get-MapperConsoleUi).Ascii))
        Write-MapperUiEvent -Level ok -Source 'server' -Text "Viewer running at $($script:MapperUiServerInfo.ViewerUrl). Press Ctrl+C here to stop it."
    } else {
        if ($script:MapperScheduleState.NextRunAt) {
            Write-Host "Scheduled crawls are on ($(Get-MapperScheduleText $script:MapperScheduleState.Schedule)); the next one starts at $($script:MapperScheduleState.NextRunAt.ToString('yyyy-MM-dd HH:mm')) while this window stays open." -ForegroundColor Cyan
        }
        if ($script:MapperScheduleState.QuickNextRunAt) {
            Write-Host "Quick checks are on (every $($script:MapperScheduleState.Schedule.quickEveryMinutes) min, one SSH login per switch each time); the first one starts at $($script:MapperScheduleState.QuickNextRunAt.ToString('HH:mm'))." -ForegroundColor Cyan
        }
    }
    # Shorter slices while the prompt is on, so typed keys echo promptly.
    $PollMs = $(if ($ConsoleState.Enabled) { 100 } else { 250 })

    # The crawl runs in a background runspace, so FleetCrawl.ps1's Write-Host never reaches here.
    $script:ScanProgressSnapshot = $null
    $NextSweep = (Get-Date).AddSeconds(30)
    try {
        while ($Listener.IsListening) {
          # Outermost per-iteration guard: anything escaping the inner try/catches dies unlogged.
          try {
            # A wait on the queue signal in short slices, not a blocking call: Ctrl+C must stop it.
            [void]$Shared.MainSignal.WaitOne($PollMs)
            [void](Invoke-MapperMainQueue)
            Invoke-MapperScheduleTick -Hold:($null -ne $ConsoleState.Approval)
            Update-MapperScanConsole -ConsoleState $ConsoleState
            # Synchronous: a diag run (~10 s on a large fleet) holds queued main-thread requests until
            # done (the request threads keep serving everything else).
            if ($ConsoleState.Enabled) { Invoke-MapperConsolePoll -State $ConsoleState }
            if ((Get-Date) -ge $NextSweep) {
                $NextSweep = (Get-Date).AddSeconds(30)
                try { Clear-MapperExpiredSessions } catch { Write-MapperDebugLog "SESSION SWEEP ERROR $_" }
                # A request thread that ended (it should not) is replaced.
                for ($i = 0; $i -lt $Workers.Count; $i++) {
                    $W = $Workers[$i]
                    if ($W.Handle.IsCompleted -and -not $Shared.Stopping -and $Listener.IsListening) {
                        $Why = ''
                        try { $W.PS.EndInvoke($W.Handle) | Out-Null } catch { $Why = "$_" }
                        try { foreach ($E in $W.PS.Streams.Error) { $Why += " $E" } } catch {}
                        Write-MapperDebugLog "REQUEST THREAD $($W.Index) ENDED - restarting it. $Why"
                        try { $W.PS.Dispose(); $W.Runspace.Dispose() } catch {}
                        $Workers[$i] = Start-MapperWorker -Listener $Listener -Index $W.Index
                    }
                }
            }
          } catch {
            Write-MapperDebugLog "MAIN LOOP ITERATION FATAL (contained) [$($_.Exception.GetBaseException().GetType().FullName)] $_`nStackTrace: $($_.ScriptStackTrace)"
            Write-MapperUiEvent -Level fail -Source 'server' -Text "The web server hit an internal error and carried on: $_ (details in Mapper_Debug.log)." `
                -Plain "`nThe web server hit an internal error and carried on: $_ (details in Mapper_Debug.log)." -PlainColor Red
            Start-Sleep -Milliseconds 250
          }
        }
        Write-MapperDebugLog "MAIN LOOP EXITED (IsListening=$($Listener.IsListening))"
    } catch {
        Write-MapperDebugLog "SERVER FATAL [$($_.Exception.GetBaseException().GetType().FullName)] $_`nStackTrace: $($_.ScriptStackTrace)"
        throw
    } finally {
        # FIRST statement in the finally: Ctrl+C raises a PipelineStoppedException the catch above
        # doesn't intercept, so neither SERVER FATAL nor MAIN LOOP EXITED is written on the most
        # common exit. Raw .NET because Ctrl+C breaks pipeline OUTPUT - log to a file, never a stream.
        # Add-JunosLogText writes straight to the file and emits nothing, so it is safe here.
        try {
            if ($script:DebugLogPath) {
                Add-JunosLogText -Path $script:DebugLogPath -Lines @("[$(Get-JunosLogTimestamp)] SERVER SHUTDOWN (IsListening=$($Listener.IsListening))")
            }
        } catch {}

        $Shared.Stopping = $true
        # Independently try/catch'd: one unrelated resource throwing must not leak the rest.
        try { Stop-MapperTerminalSessions } catch { Write-MapperDebugLog "SHUTDOWN ERROR [terminal sessions] $_" }
        try { $Listener.Stop() } catch { Write-MapperDebugLog "SHUTDOWN ERROR [Listener.Stop] $_" }
        try { $Listener.Close() } catch { Write-MapperDebugLog "SHUTDOWN ERROR [Listener.Close] $_" }
        # Requests still queued for the main thread get no answer: release their threads.
        try { $Left = $null; while ($Shared.MainQueue.TryDequeue([ref]$Left)) { $Left.Abandoned = $true; try { $Left.Done.Set() } catch {} } } catch {}
        # Every session's ISE key is wiped from memory.
        try { foreach ($Sx in @($Shared.Sessions.Values)) { [void](Remove-MapperSession -TokenHash $Sx.TokenHash -Reason 'server stopped') } } catch {}
        try { if ($Shared.LaunchGrant) { Clear-MapperKey $Shared.LaunchGrant.IseKey; $Shared.LaunchGrant = $null } } catch {}
        # Ctrl+C must not hang. PowerShell.Stop() is synchronous and cannot interrupt a worker parked in
        # $Process.WaitForExit(120000) - only the ssh.exe exiting ends that wait - so the rescans' ssh
        # processes are killed FIRST, then every pipeline gets BeginStop() and one bounded wait between
        # them, the way FleetCrawl's PendingDisposal does. Whatever has not stopped is abandoned: the
        # process is exiting anyway, and Dispose()/Close() would block exactly as long as Stop() did.
        $StopList = [System.Collections.Generic.List[object]]::new()
        try { foreach ($W in $Workers) { if (-not $W.Handle.IsCompleted) { $StopList.Add($W.PS) } } } catch { Write-MapperDebugLog "SHUTDOWN ERROR [request threads] $_" }
        try {
            # .Collected: PS is already disposed, and the reap could hit an unrelated ssh.exe.
            if ($script:PendingScan -and -not $script:PendingScan.Collected) {
                # Same ssh.exe grandchild leak as the other rescan cleanup points.
                Stop-JunosOrphanProcessesLocal -TargetIP $script:PendingScan.IP -SinceTime $script:PendingScan.StartTime.AddSeconds(-2) -DebugLogPath $script:DebugLogPath
                $StopList.Add($script:PendingScan.PS)
            }
        } catch { Write-MapperDebugLog "SHUTDOWN ERROR [PendingScan cleanup] $_" }
        try {
            foreach ($Orphan in $script:OrphanedScans) {
                try { Stop-JunosOrphanProcessesLocal -TargetIP $Orphan.IP -SinceTime $Orphan.StartTime.AddSeconds(-2) -DebugLogPath $script:DebugLogPath } catch {}
                $StopList.Add($Orphan.PS)
            }
        } catch { Write-MapperDebugLog "SHUTDOWN ERROR [OrphanedScans cleanup] $_" }
        try {
            if ($script:PendingScanNetwork -and -not $script:PendingScanNetwork.Collected) { $StopList.Add($script:PendingScanNetwork.PS) }
        } catch { Write-MapperDebugLog "SHUTDOWN ERROR [PendingScanNetwork cleanup] $_" }
        try {
            if ($script:PendingPing -and -not $script:PendingPing.Collected) { $StopList.Add($script:PendingPing.PS) }
            foreach ($Orphan in $script:OrphanedPings) { $StopList.Add($Orphan.PS) }
        } catch { Write-MapperDebugLog "SHUTDOWN ERROR [ping cleanup] $_" }
        try { Stop-MapperLogAnonJobs } catch { Write-MapperDebugLog "SHUTDOWN ERROR [log anonymizer job] $_" }
        $AbandonedPipelines = 0
        try { $AbandonedPipelines = Stop-MapperPipelinesBounded -Pipelines $StopList.ToArray() -TimeoutSeconds $script:ShutdownStopSeconds } catch { Write-MapperDebugLog "SHUTDOWN ERROR [pipeline stop] $_" }
        try {
            if ($script:PendingScanNetwork -and -not $script:PendingScanNetwork.Collected -and $AbandonedPipelines -eq 0) { $script:PendingScanNetwork.Runspace.Dispose() }
        } catch { Write-MapperDebugLog "SHUTDOWN ERROR [PendingScanNetwork runspace] $_" }
        # No wait when a pipeline was abandoned: the wedged runspace is exactly what Close() awaits.
        $PoolWait = $(if ($AbandonedPipelines -gt 0) { 0 } else { $script:ShutdownStopSeconds })
        try { Close-MapperRunspacePoolBounded -Pool $script:RescanPool -TimeoutSeconds $PoolWait -Name 'RescanPool' } catch { Write-MapperDebugLog "SHUTDOWN ERROR [RescanPool cleanup] $_" }
        try { Close-MapperRunspacePoolBounded -Pool $script:PingPool -TimeoutSeconds $PoolWait -Name 'PingPool' } catch { Write-MapperDebugLog "SHUTDOWN ERROR [PingPool cleanup] $_" }
        if ($AbandonedPipelines -eq 0) { foreach ($W in $Workers) { try { $W.Runspace.Dispose() } catch {} } }
        try { Write-MapperAudit -Event 'server.stop' -User 'console' -Ip 'local' } catch {}
    }
}

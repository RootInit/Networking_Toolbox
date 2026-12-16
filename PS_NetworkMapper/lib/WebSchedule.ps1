# Settings > Scheduled crawls, served by lib\WebServer.ps1 (which dot-sources this file).
#
# 1. "While the mapper is running": settings.schedule in Configuration.json (validated by
#    ConvertTo-MapperInProcessSchedule, lib\MapperSchedule.ps1). The accept loop calls
#    Invoke-MapperScheduleTick between requests; a due run starts the crawl through
#    Start-MapperScanNetwork, the same code path as the viewer's Scan Network button, and is skipped
#    (and logged) while any crawl or rescan is running. The viewer picks the new snapshot up through
#    /api/scan-network/status exactly as after a manual scan.
#    Quick checks (settings.schedule.quickCheck, every quickEveryMinutes) run the same way through
#    Start-MapperQuickCheck, in the same job slot, so a quick check and a crawl never overlap. A due
#    quick check is skipped (logged as SCHEDULE QUICK SKIPPED) while anything else runs. A due crawl
#    takes priority: it waits for a running quick check (at most about a minute) instead of being
#    skipped, and a quick check due at the same moment is skipped for it.
# 2. Windows scheduled tasks: lists the tasks whose name carries the mapper prefix, creates new ones
#    ("only when you are logged on", LogonType Interactive, as the current user) and enables, disables,
#    runs or deletes them. The command line comes only from Get-MapperScheduleTaskSpec with validated
#    inputs: nothing free-form from the browser reaches it. "Run whether logged on or not" needs the
#    Windows password, which a web page must never collect, so it stays in Register-MapperSchedule.ps1.
#    Every ScheduledTasks cmdlet sits behind $script:MapperTaskOps (Get-MapperTaskOps), so the tests
#    replace them with fakes and run on any platform.
#
# Routes (all behind Get-MapperRequestRejection: loopback, Host, session token, body cap; then the
# same-origin check; POST bodies must be JSON):
#   GET  /api/schedule               the in-process schedule, next run, last run, last skip
#   GET  /api/schedule/tasks         the mapper's Windows tasks (or why they are unavailable here)
#   POST /api/schedule/tasks         create one: {seed, kind: daily|hourly, at: HH:mm, everyHours, crawlType: normal|full}
#   POST /api/schedule/tasks/action  {name, action: enable|disable|run|delete}
# The in-process schedule itself is saved with the rest of Settings (POST /api/save-config).
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&.

. (Join-Path $PSScriptRoot 'MapperSchedule.ps1')

$script:MapperScheduleRoutes = @{
    '/api/schedule'              = @('GET')
    '/api/schedule/tasks'        = @('GET', 'POST')
    '/api/schedule/tasks/action' = @('POST')
}
$script:MapperSaveSecretCommand = '.\Start-NetworkMapper.ps1 -SaveUnattendedSecret'
$script:MapperRegisterCommand = '.\Register-MapperSchedule.ps1 -SwitchIP <switch address> -DailyAt 02:30'
$script:MapperTaskOps = $null
# Tests replace this to start a fake crawl; $null means Start-MapperScanNetwork with the live settings.
$script:MapperScheduleStartScan = $null
# Tests replace this to start a fake quick check; $null means Start-MapperQuickCheck with the live settings.
$script:MapperScheduleStartQuick = $null

function ConvertTo-MapperIsoTime {
    param($Value)
    if ($null -eq $Value) { return $null }
    $D = $Value -as [datetime]
    if ($null -eq $D -or $D.Year -lt 2000) { return $null }
    return $D.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
}

function New-MapperScheduleState {
    param([string]$ConfigPath)
    $Dir = $null
    if ($ConfigPath) { $Dir = Split-Path -Parent $ConfigPath }
    return @{
        Schedule = (Get-MapperDefaultInProcessSchedule); NextRunAt = $null; LastRun = $null; LastSkip = $null
        QuickNextRunAt = $null; QuickLastRun = $null; QuickLastSkip = $null
        ActiveJob = $null; ConfigPath = $ConfigPath; ScriptDir = $Dir
    }
}

function Get-MapperScheduleState {
    if ($null -eq $script:MapperScheduleState) { $script:MapperScheduleState = New-MapperScheduleState }
    return $script:MapperScheduleState
}

# settings.schedule from Configuration.json, validated; off when missing, unreadable or invalid.
function Read-MapperScheduleFromConfig {
    param([string]$ConfigPath)
    if (-not $ConfigPath -or -not (Test-Path -LiteralPath $ConfigPath)) { return (Get-MapperDefaultInProcessSchedule) }
    try {
        $Cfg = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Write-MapperDebugLog "SCHEDULE OFF: could not read $ConfigPath ($_)"
        return (Get-MapperDefaultInProcessSchedule)
    }
    $Value = $null
    if ($null -ne $Cfg -and $null -ne $Cfg.settings) { $Value = (Get-MapperScheduleField $Cfg.settings 'schedule').Value }
    $Conv = ConvertTo-MapperInProcessSchedule $Value
    if (-not $Conv.Ok) {
        Write-MapperDebugLog "SCHEDULE OFF: settings.schedule in Configuration.json is not valid ($($Conv.Error))"
        return (Get-MapperDefaultInProcessSchedule)
    }
    return $Conv.Schedule
}

function Initialize-MapperScheduleState {
    param([string]$ConfigPath, [datetime]$Now = (Get-Date))
    $script:MapperScheduleState = New-MapperScheduleState -ConfigPath $ConfigPath
    Set-MapperScheduleConfig -Schedule (Read-MapperScheduleFromConfig -ConfigPath $ConfigPath) -Now $Now
}

function Get-MapperScheduleText {
    param($Schedule)
    if (-not $Schedule.enabled) { return 'off' }
    $When = $(if ($Schedule.mode -eq 'daily') { "daily at $($Schedule.dailyAt)" } else { "every $($Schedule.every) $($Schedule.unit)" })
    return "$When, $($Schedule.crawlType) crawl from $($Schedule.startIp)"
}

# The crawl part and the quick-check part of a schedule, each as text, to tell which one changed.
function Get-MapperScheduleParts {
    param($Schedule)
    $Crawl = [ordered]@{}
    foreach ($K in @($Schedule.Keys)) { if (@('quickCheck', 'quickEveryMinutes') -notcontains $K) { $Crawl[$K] = $Schedule[$K] } }
    return @{ Crawl = ($Crawl | ConvertTo-Json -Compress); Quick = "$($Schedule.quickCheck)|$($Schedule.quickEveryMinutes)" }
}

# Applies a validated schedule live. An unchanged part keeps its next run, so saving some other
# setting (or only the quick-check interval) does not push the next crawl back, and the other way round.
function Set-MapperScheduleConfig {
    param([Parameter(Mandatory = $true)]$Schedule, [datetime]$Now = (Get-Date))
    $State = Get-MapperScheduleState
    $Old = Get-MapperScheduleParts $State.Schedule
    $New = Get-MapperScheduleParts $Schedule
    $State.Schedule = $Schedule
    if ($Old.Crawl -ne $New.Crawl -or ($null -eq $State.NextRunAt -and $Schedule.enabled)) {
        $State.NextRunAt = Get-MapperScheduleNextRun -Schedule $Schedule -After $Now
        $Next = $(if ($State.NextRunAt) { ' next ' + $State.NextRunAt.ToString('yyyy-MM-dd HH:mm') } else { '' })
        Write-MapperDebugLog "SCHEDULE SET $(Get-MapperScheduleText $Schedule)$Next"
    }
    if ($Old.Quick -ne $New.Quick -or ($null -eq $State.QuickNextRunAt -and $Schedule.quickCheck)) {
        $State.QuickNextRunAt = Get-MapperQuickCheckNextRun -Schedule $Schedule -After $Now
        $Text = 'off'
        if ($Schedule.quickCheck) { $Text = "every $($Schedule.quickEveryMinutes) min, next $($State.QuickNextRunAt.ToString('yyyy-MM-dd HH:mm'))" }
        Write-MapperDebugLog "SCHEDULE QUICK SET $Text"
    }
}

# The record of a finished scheduled run, from the job's outcome and the crawl's CrawlInfo.
function Get-MapperScheduleRunRecord {
    param([Parameter(Mandatory = $true)]$Job, [datetime]$Now = (Get-Date))
    $O = $Job.Outcome
    $Info = $Job.CrawlInfo
    $Duration = $null
    if ($Info -and $null -ne $Info.TotalSeconds) { $Duration = [double]$Info.TotalSeconds }
    $Finished = $Now
    if ($null -ne $Duration -and $Job.StartTime) { $Finished = ([datetime]$Job.StartTime).AddSeconds($Duration) }
    $Result = 'failed'
    if ($O -and $O.ok) { $Result = $(if ($O.aborted) { 'problems' } else { 'ok' }) }
    $Reason = $null
    if ($O -and $O.reason) { $Reason = [string]$O.reason }
    if ($O -and $O.abortReason) { $Reason = [string]$O.abortReason }
    return [ordered]@{
        startedAt = (ConvertTo-MapperIsoTime $Job.StartTime); finishedAt = (ConvertTo-MapperIsoTime $Finished)
        result = $Result; reason = $Reason
        mode = $(if ($Info) { [string]$Info.Mode } else { $null }); durationSeconds = $Duration
        visitedCount = $(if ($O) { $O.visitedCount } else { $null }); outputFile = $(if ($O) { $O.outputFile } else { $null })
        startIp = $Job.StartIP; crawlType = $(if ($Job.FullCrawl) { 'full' } else { 'normal' })
    }
}

# The record of a finished scheduled quick check, from the job's outcome.
function Get-MapperQuickRunRecord {
    param([Parameter(Mandatory = $true)]$Job, [datetime]$Now = (Get-Date))
    $O = $Job.Outcome
    $Duration = $null
    if ($O -and $null -ne $O.durationSeconds) { $Duration = [double]$O.durationSeconds }
    $Finished = $Now
    if ($null -ne $Duration -and $Job.StartTime) { $Finished = ([datetime]$Job.StartTime).AddSeconds($Duration) }
    $Result = 'failed'
    if ($O -and $O.ok) { $Result = $(if ($O.aborted -or [int]$O.failedCount -gt 0) { 'problems' } else { 'ok' }) }
    $Reason = $null
    if ($O -and $O.reason) { $Reason = [string]$O.reason }
    if ($O -and $O.abortReason) { $Reason = [string]$O.abortReason }
    $Get = { param($Name) if ($O -and $null -ne $O[$Name]) { return $O[$Name] } return $null }
    return [ordered]@{
        startedAt = (ConvertTo-MapperIsoTime $Job.StartTime); finishedAt = (ConvertTo-MapperIsoTime $Finished)
        result = $Result; reason = $Reason; durationSeconds = $Duration
        checkedCount = (& $Get 'checkedCount'); answeredCount = (& $Get 'answeredCount'); failedCount = (& $Get 'failedCount')
        outputFile = (& $Get 'outputFile'); changes = (& $Get 'changes'); hasProblems = [bool](& $Get 'hasProblems')
    }
}

function Invoke-MapperScheduleStartQuick {
    if ($script:MapperScheduleStartQuick) { return (& $script:MapperScheduleStartQuick) }
    $S = $script:MapperScanSettings
    return (Start-MapperQuickCheck -WorkerPath $S.WorkerPath -JunosUsername $script:JunosUsername -JunosPassword $script:JunosPassword `
        -MaxConcurrent $S.MaxConcurrent -AllowedScopes @($script:AllowedScopes) -SnapshotDir $S.SnapshotDir -Trigger 'schedule')
}

function Invoke-MapperScheduleStartScan {
    param([Parameter(Mandatory = $true)]$Schedule)
    if ($script:MapperScheduleStartScan) { return (& $script:MapperScheduleStartScan $Schedule) }
    $S = $script:MapperScanSettings
    return (Start-MapperScanNetwork -StartIP $Schedule.startIp -WorkerPath $S.WorkerPath -JunosUsername $script:JunosUsername -JunosPassword $script:JunosPassword `
        -MaxConcurrent $S.MaxConcurrent -AllowedScopes @($script:AllowedScopes) -SnapshotDir $S.SnapshotDir `
        -AgentContextPath $script:AgentContextPath -AgentContextLocations @($script:AgentContextLocations) `
        -FullCrawl:($Schedule.crawlType -eq 'full') -Trigger 'schedule')
}

# Called by the accept loop between requests. Collects a finished scheduled run, then starts the next
# crawl or quick check when one is due - or skips it, logged, while something else is running. A due
# crawl comes first: it waits for a running quick check rather than being skipped, and a quick check
# due at the same time is skipped for it. -Hold (a console change waiting for its typed approval)
# keeps a due run waiting: started now, it would make that approval refuse to apply. Never throws.
function Invoke-MapperScheduleTick {
    param([datetime]$Now = (Get-Date), [switch]$Hold)
    $State = Get-MapperScheduleState
    try {
        $Job = $State.ActiveJob
        if ($Job -and ($Job.Collected -or $Job.Handle.IsCompleted)) {
            Complete-MapperScanNetworkJob -Job $Job
            $State.ActiveJob = $null
            if ($Job.Kind -eq 'quick') {
                $State.QuickLastRun = Get-MapperQuickRunRecord -Job $Job -Now $Now
                $Q = $State.QuickLastRun
                Write-MapperDebugLog "SCHEDULE QUICK FINISHED result=$($Q.result) checked=$($Q.checkedCount) failed=$($Q.failedCount) seconds=$($Q.durationSeconds) file=$($Q.outputFile)"
            } else {
                $State.LastRun = Get-MapperScheduleRunRecord -Job $Job -Now $Now
                Write-MapperDebugLog "SCHEDULE RUN FINISHED [$($Job.StartIP)] result=$($State.LastRun.result) mode=$($State.LastRun.mode) seconds=$($State.LastRun.durationSeconds) file=$($State.LastRun.outputFile)"
            }
        }
        $CrawlDue = ($State.Schedule.enabled -and $null -ne $State.NextRunAt -and $Now -ge $State.NextRunAt)
        $QuickDue = ($State.Schedule.quickCheck -and $null -ne $State.QuickNextRunAt -and $Now -ge $State.QuickNextRunAt)
        if ((-not $CrawlDue -and -not $QuickDue) -or $Hold) { return }

        $Busy = Get-MapperCrawlBusy
        if ($CrawlDue) {
            $Running = $script:PendingScanNetwork
            if ($Busy -and $Running -and $Running.Kind -eq 'quick' -and -not $Running.Collected) {
                # Wait (NextRunAt stays put): the quick check ends within about a minute, then the crawl starts.
                if ($QuickDue) { Skip-MapperScheduledQuick -State $State -Now $Now -Reason 'A quick check is still running' }
                return
            }
            $Due = $State.NextRunAt
            $State.NextRunAt = Get-MapperScheduleNextRun -Schedule $State.Schedule -After $Now -Previous $Due
            if ($QuickDue) {
                Skip-MapperScheduledQuick -State $State -Now $Now -Reason 'A scheduled crawl is due at the same time and takes priority'
                $QuickDue = $false
            }
            if ($Busy) {
                $State.LastSkip = [ordered]@{ at = (ConvertTo-MapperIsoTime $Now); reason = "$Busy, so this scheduled crawl was skipped." }
                Write-MapperDebugLog "SCHEDULE SKIPPED (due $($Due.ToString('yyyy-MM-dd HH:mm'))): $Busy"
                Write-MapperUiEvent -Level warn -Source 'schedule' -Text "Skipped the scheduled crawl: $Busy." -Plain "`n[Schedule] Skipped the scheduled crawl: $Busy." -PlainColor Yellow
                return
            }
            $R = Invoke-MapperScheduleStartScan -Schedule $State.Schedule
            if ($R.Status -eq 202) {
                $State.ActiveJob = $script:PendingScanNetwork
                $State.LastRun = [ordered]@{ startedAt = (ConvertTo-MapperIsoTime $Now); finishedAt = $null; result = 'running'; reason = $null; mode = $null
                    durationSeconds = $null; visitedCount = $null; outputFile = $null; startIp = $State.Schedule.startIp; crawlType = $State.Schedule.crawlType }
                Write-MapperDebugLog "SCHEDULE RUN STARTED [$($State.Schedule.startIp)] $($State.Schedule.crawlType) crawl"
                Write-MapperUiEvent -Level info -Source 'schedule' -Text "Started the scheduled $($State.Schedule.crawlType) crawl from $($State.Schedule.startIp)." `
                    -Plain "`n[Schedule] Started the scheduled $($State.Schedule.crawlType) crawl from $($State.Schedule.startIp)." -PlainColor Cyan
            } else {
                $Why = [string]$R.Body.error
                $State.LastRun = [ordered]@{ startedAt = (ConvertTo-MapperIsoTime $Now); finishedAt = (ConvertTo-MapperIsoTime $Now); result = 'not-started'; reason = $Why
                    mode = $null; durationSeconds = $null; visitedCount = $null; outputFile = $null; startIp = $State.Schedule.startIp; crawlType = $State.Schedule.crawlType }
                Write-MapperDebugLog "SCHEDULE RUN NOT STARTED (HTTP $($R.Status)): $Why"
                Write-MapperUiEvent -Level warn -Source 'schedule' -Text "Could not start the scheduled crawl: $Why" -Plain "`n[Schedule] Could not start the scheduled crawl: $Why" -PlainColor Yellow
            }
            return
        }

        # A quick check is due and no crawl is.
        if ($Busy) {
            Skip-MapperScheduledQuick -State $State -Now $Now -Reason $Busy
            return
        }
        $State.QuickNextRunAt = Get-MapperQuickCheckNextRun -Schedule $State.Schedule -After $Now -Previous $State.QuickNextRunAt
        $R = Invoke-MapperScheduleStartQuick
        if ($R.Status -eq 202) {
            $State.ActiveJob = $script:PendingScanNetwork
            $State.QuickLastRun = [ordered]@{ startedAt = (ConvertTo-MapperIsoTime $Now); finishedAt = $null; result = 'running'; reason = $null; durationSeconds = $null
                checkedCount = $null; answeredCount = $null; failedCount = $null; outputFile = $null; changes = $null; hasProblems = $false }
            Write-MapperDebugLog 'SCHEDULE QUICK STARTED'
        } else {
            $Why = [string]$R.Body.error
            $State.QuickLastRun = [ordered]@{ startedAt = (ConvertTo-MapperIsoTime $Now); finishedAt = (ConvertTo-MapperIsoTime $Now); result = 'not-started'; reason = $Why; durationSeconds = $null
                checkedCount = $null; answeredCount = $null; failedCount = $null; outputFile = $null; changes = $null; hasProblems = $false }
            Write-MapperDebugLog "SCHEDULE QUICK NOT STARTED (HTTP $($R.Status)): $Why"
        }
    } catch {
        Write-MapperDebugLog "SCHEDULE TICK ERROR $_"
    }
}

# Records and logs a skipped quick check and moves its next run on. Not printed to the console: at
# one check every few minutes that would flood it; the Scheduled crawls panel shows the last skip.
function Skip-MapperScheduledQuick {
    param([Parameter(Mandatory = $true)]$State, [datetime]$Now, [string]$Reason)
    $Due = $State.QuickNextRunAt
    $State.QuickNextRunAt = Get-MapperQuickCheckNextRun -Schedule $State.Schedule -After $Now -Previous $Due
    $State.QuickLastSkip = [ordered]@{ at = (ConvertTo-MapperIsoTime $Now); reason = "$Reason, so this quick check was skipped." }
    Write-MapperDebugLog "SCHEDULE QUICK SKIPPED (due $($Due.ToString('yyyy-MM-dd HH:mm'))): $Reason"
}

function Get-MapperScheduleStatus {
    param([datetime]$Now = (Get-Date))
    $State = Get-MapperScheduleState
    $Job = $script:PendingScanNetwork
    $Running = [bool]($Job -and -not $Job.Collected -and -not $Job.Handle.IsCompleted)
    return [ordered]@{
        schedule = $State.Schedule
        nextRunAt = (ConvertTo-MapperIsoTime $State.NextRunAt)
        lastRun = $State.LastRun
        lastSkip = $State.LastSkip
        quickNextRunAt = (ConvertTo-MapperIsoTime $State.QuickNextRunAt)
        quickLastRun = $State.QuickLastRun
        quickLastSkip = $State.QuickLastSkip
        scanRunning = $Running
        scanRunningScheduled = [bool]($Running -and $Job.Trigger -eq 'schedule')
        quickRunning = [bool]($Running -and $Job.Kind -eq 'quick')
        serverTime = (ConvertTo-MapperIsoTime $Now)
        limits = $script:MapperInProcessScheduleLimits
        # Who runs the crawl or quick check (another user's shows in every viewer), the settings
        # version and the newest snapshot: what every open viewer polls every 15 s to stay current.
        scanJobId = $(if ($Running) { $Job.JobId } else { $null })
        scanStartedBy = $(if ($Running) { $Job.StartedBy } else { $null })
        scanStartedFrom = $(if ($Running) { $Job.StartedFrom } else { $null })
        scanStartedAt = $(if ($Running) { $Job.StartedAt } else { $null })
        scanStartIp = $(if ($Running) { $Job.StartIP } else { $null })
        configVersion = $(if ($script:MapperShared -and $script:MapperShared.ConfigState) { $script:MapperShared.ConfigState.Version } else { $null })
        configChangedBy = $(if ($script:MapperShared -and $script:MapperShared.ConfigState) { $script:MapperShared.ConfigState.ChangedBy } else { $null })
        configChangedAt = $(if ($script:MapperShared -and $script:MapperShared.ConfigState) { $script:MapperShared.ConfigState.ChangedAt } else { $null })
        newestSnapshot = $(if ($script:MapperScanSettings -and $script:MapperScanSettings.SnapshotDir -and (Get-Command -Name Get-MapperNewestSnapshot -ErrorAction SilentlyContinue)) { Get-MapperNewestSnapshot -SnapshotDir $script:MapperScanSettings.SnapshotDir } else { $null })
    }
}

# ------------------------------------------------------------------------------------------------
# Windows scheduled tasks
# ------------------------------------------------------------------------------------------------
function Get-MapperDefaultTaskOps {
    return @{
        IsAvailable = {
            return ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT -and $null -ne (Get-Command -Name Register-ScheduledTask -ErrorAction SilentlyContinue))
        }
        Account = {
            try { return [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { return [string][System.Environment]::UserName }
        }
        List = {
            param([string]$Prefix)
            foreach ($T in @(Get-ScheduledTask -TaskName "$Prefix*" -ErrorAction SilentlyContinue)) {
                $Info = $null
                try { $Info = Get-ScheduledTaskInfo -InputObject $T -ErrorAction Stop } catch {}
                [PSCustomObject]@{
                    Name = $T.TaskName; Path = $T.TaskPath; State = [string]$T.State; Description = $T.Description
                    LogonType = [string]$T.Principal.LogonType
                    NextRunTime = $(if ($Info) { $Info.NextRunTime } else { $null })
                    LastRunTime = $(if ($Info) { $Info.LastRunTime } else { $null })
                    LastTaskResult = $(if ($Info) { $Info.LastTaskResult } else { $null })
                }
            }
        }
        Register = {
            param($Spec, [string]$Account)
            $Action = New-ScheduledTaskAction -Execute $Spec.Execute -Argument $Spec.Argument -WorkingDirectory $Spec.WorkingDirectory
            if ($Spec.Trigger.Kind -eq 'Daily') {
                $Trigger = New-ScheduledTaskTrigger -Daily -At $Spec.Trigger.At
            } else {
                $Trigger = New-ScheduledTaskTrigger -Once -At $Spec.Trigger.At -RepetitionInterval (New-TimeSpan -Hours $Spec.Trigger.EveryHours)
            }
            $Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                -ExecutionTimeLimit (New-TimeSpan -Hours $Spec.ExecutionTimeLimitHours)
            # "Run only when user is logged on": Task Scheduler needs no secret for this logon type.
            $Principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType Interactive -RunLevel Limited
            $null = Register-ScheduledTask -TaskName $Spec.TaskName -TaskPath '\' -Description $Spec.Description -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal
        }
        Enable = { param([string]$Name) $null = Enable-ScheduledTask -TaskName $Name -TaskPath '\' }
        Disable = { param([string]$Name) $null = Disable-ScheduledTask -TaskName $Name -TaskPath '\' }
        Start = { param([string]$Name) Start-ScheduledTask -TaskName $Name -TaskPath '\' }
        Unregister = { param([string]$Name) Unregister-ScheduledTask -TaskName $Name -TaskPath '\' -Confirm:$false }
    }
}

function Get-MapperTaskOps {
    if ($script:MapperTaskOps) { return $script:MapperTaskOps }
    return (Get-MapperDefaultTaskOps)
}

function Get-MapperTasksUnavailableText {
    return "Windows scheduled tasks are only available when the mapper runs on Windows (this computer is $([System.Environment]::OSVersion.Platform)). The 'While the mapper is running' schedule above works everywhere."
}

# The mapper's own tasks only: whatever the List op returns is filtered by the name prefix again.
function Get-MapperScheduledTaskList {
    $Ops = Get-MapperTaskOps
    $Out = [System.Collections.Generic.List[object]]::new()
    foreach ($T in @(& $Ops.List $script:MapperScheduleTaskPrefix)) {
        if ($null -eq $T -or -not (Test-MapperScheduleTaskName ([string]$T.Name))) { continue }
        if ($T.Path -and [string]$T.Path -ne '\') { continue }
        $Out.Add([ordered]@{
            name = [string]$T.Name; state = [string]$T.State; description = [string]$T.Description
            onlyWhenLoggedOn = ([string]$T.LogonType -eq 'Interactive')
            nextRun = (ConvertTo-MapperIsoTime $T.NextRunTime); lastRun = (ConvertTo-MapperIsoTime $T.LastRunTime)
            lastResult = $T.LastTaskResult
            lastResultText = $(if ($null -eq (ConvertTo-MapperIsoTime $T.LastRunTime)) { 'Has not run yet' } else { Get-MapperTaskResultText $T.LastTaskResult })
        })
    }
    return $Out.ToArray()
}

function Test-MapperUnattendedSecretSaved {
    $State = Get-MapperScheduleState
    if (-not $State.ScriptDir) { return $false }
    return (Test-Path -LiteralPath (Join-Path $State.ScriptDir 'UnattendedSecrets.json'))
}

function Get-MapperTasksResponse {
    $Ops = Get-MapperTaskOps
    $Base = [ordered]@{
        available = $false; reason = $null; tasks = @(); account = $null; prefix = $script:MapperScheduleTaskPrefix
        secretSaved = (Test-MapperUnattendedSecretSaved); saveSecretCommand = $script:MapperSaveSecretCommand
        registerCommand = $script:MapperRegisterCommand
    }
    if (-not (& $Ops.IsAvailable)) {
        $Base.reason = Get-MapperTasksUnavailableText
        return @{ Status = 200; Body = $Base }
    }
    try {
        $Base.tasks = @(Get-MapperScheduledTaskList)
    } catch {
        Write-MapperDebugLog "SCHEDULE TASKS LIST FAILED $_"
        return @{ Status = 500; Body = @{ error = "Task Scheduler could not be read: $_" } }
    }
    $Base.available = $true
    $Base.account = [string](& $Ops.Account)
    return @{ Status = 200; Body = $Base }
}

# {seed, kind, at, everyHours, crawlType} -> @{ Ok; Error; Value = @{ Seed; DailyAt; EveryHours; FullCrawl } }
function ConvertTo-MapperTaskRequest {
    param($Parsed)
    $Bad = { param([string]$Msg) return @{ Ok = $false; Error = $Msg; Value = $null } }
    $Seed = (Get-MapperScheduleField $Parsed 'seed').Value
    if ($Seed -isnot [string] -or $Seed.Trim() -eq '') { return (& $Bad 'Enter the switch to start from: an IPv4 address such as 10.1.1.5, or a host name.') }
    $Seed = $Seed.Trim()
    $IsIpShape = $Seed -match '^\d{1,3}(\.\d{1,3}){3}\z'
    if ($Seed.Length -gt 253 -or -not (Test-MapperScheduleSeed $Seed) -or ($IsIpShape -and -not (Test-MapperIPv4Address $Seed))) {
        return (& $Bad "'$Seed' is not an IPv4 address or a host name. Use something like 10.1.1.5 or core-sw1.example.net.")
    }
    $Kind = (Get-MapperScheduleField $Parsed 'kind').Value
    if (@('daily', 'hourly') -cnotcontains [string]$Kind) { return (& $Bad "Choose 'daily' (once a day) or 'hourly' (every N hours).") }
    $At = (Get-MapperScheduleField $Parsed 'at').Value
    if ($At -isnot [string] -or $At -notmatch '^([01]\d|2[0-3]):[0-5]\d\z') { return (& $Bad 'Time: use 24-hour HH:mm, for example 02:30.') }
    $Every = 0
    if ($Kind -eq 'hourly') {
        $N = ConvertTo-MapperWholeNumber (Get-MapperScheduleField $Parsed 'everyHours').Value
        if ($null -eq $N -or $N -lt 1 -or $N -gt 23) { return (& $Bad 'Every how many hours: a whole number from 1 to 23. For once a day, choose daily.') }
        $Every = [int]$N
    }
    $Type = (Get-MapperScheduleField $Parsed 'crawlType').Value
    if (@('normal', 'full') -cnotcontains [string]$Type) { return (& $Bad "The crawl type must be 'normal' or 'full'.") }
    return @{ Ok = $true; Error = $null; Value = @{ Seed = $Seed; DailyAt = $At; EveryHours = $Every; FullCrawl = ($Type -eq 'full') } }
}

function Invoke-MapperTaskCreate {
    param($Parsed)
    $Ops = Get-MapperTaskOps
    if (-not (& $Ops.IsAvailable)) { return @{ Status = 400; Body = @{ error = (Get-MapperTasksUnavailableText); available = $false } } }
    $Req = ConvertTo-MapperTaskRequest $Parsed
    if (-not $Req.Ok) { return @{ Status = 400; Body = @{ error = $Req.Error } } }
    $V = $Req.Value
    $State = Get-MapperScheduleState
    if (-not $State.ScriptDir) { return @{ Status = 400; Body = @{ error = 'The mapper does not know its own folder, so it cannot build the task. Restart Start-NetworkMapper.ps1.' } } }
    $Name = Get-MapperScheduleWebTaskName -SwitchIP $V.Seed -DailyAt $V.DailyAt -EveryHours $V.EveryHours -FullCrawl:$V.FullCrawl
    try {
        $Spec = Get-MapperScheduleTaskSpec -ScriptDir $State.ScriptDir -SwitchIP $V.Seed -TaskName $Name -DailyAt $V.DailyAt -EveryHours $V.EveryHours -FullCrawl:$V.FullCrawl
    } catch {
        return @{ Status = 400; Body = @{ error = "$_" } }
    }
    if (-not (Test-MapperScheduleTaskName $Spec.TaskName)) { return @{ Status = 400; Body = @{ error = 'The task name did not come out as a mapper task name. Nothing was created.' } } }
    $Existing = @(Get-MapperScheduledTaskList | Where-Object { $_.name -eq $Spec.TaskName })
    if ($Existing.Count -gt 0) { return @{ Status = 409; Body = @{ error = "A task with the same switch, timing and crawl type already exists: '$($Spec.TaskName)'." } } }
    $Account = [string](& $Ops.Account)
    try {
        & $Ops.Register $Spec $Account
    } catch {
        Write-MapperDebugLog "SCHEDULE TASK CREATE FAILED [$($Spec.TaskName)] $_"
        return @{ Status = 409; Body = @{ error = "Task Scheduler did not create the task: $_" } }
    }
    Write-MapperDebugLog "SCHEDULE TASK CREATED [$($Spec.TaskName)] as $Account, only when logged on"
    return @{ Status = 201; Body = @{ status = 'created'; name = $Spec.TaskName; secretSaved = (Test-MapperUnattendedSecretSaved) } }
}

function Invoke-MapperTaskAction {
    param($Parsed)
    $Ops = Get-MapperTaskOps
    if (-not (& $Ops.IsAvailable)) { return @{ Status = 400; Body = @{ error = (Get-MapperTasksUnavailableText); available = $false } } }
    $Action = [string](Get-MapperScheduleField $Parsed 'action').Value
    $Name = (Get-MapperScheduleField $Parsed 'name').Value
    $Verbs = @{ enable = 'Enable'; disable = 'Disable'; run = 'Start'; delete = 'Unregister' }
    if (-not $Verbs.ContainsKey($Action) -or @($Verbs.Keys) -cnotcontains $Action) { return @{ Status = 400; Body = @{ error = "Unknown action '$Action'. Use enable, disable, run or delete." } } }
    if ($Name -isnot [string] -or -not (Test-MapperScheduleTaskName $Name)) {
        return @{ Status = 400; Body = @{ error = "Only the mapper's own tasks can be changed here (their names start with '$($script:MapperScheduleTaskPrefix) ')." } }
    }
    $Known = @(Get-MapperScheduledTaskList | Where-Object { $_.name -eq $Name })
    if ($Known.Count -eq 0) { return @{ Status = 404; Body = @{ error = "There is no mapper task named '$Name' (it may have been deleted). Refresh the list." } } }
    try {
        & $Ops[$Verbs[$Action]] $Name
    } catch {
        Write-MapperDebugLog "SCHEDULE TASK $($Action.ToUpper()) FAILED [$Name] $_"
        return @{ Status = 409; Body = @{ error = "Task Scheduler refused to $Action '$Name': $_" } }
    }
    Write-MapperDebugLog "SCHEDULE TASK $($Action.ToUpper()) [$Name]"
    return @{ Status = 200; Body = @{ status = 'done'; action = $Action; name = $Name } }
}

# Test-MapperJsonRequest is in WebCore.ps1 (the request threads use it too).

# Answers the /api/schedule routes; $false for any other path. The request gate has already checked
# loopback, Host, the session token and the declared body size.
function Invoke-MapperScheduleRoute {
    param($Request, $Response, [int]$Port)
    $Path = [string]$Request.Url.AbsolutePath
    if (-not $script:MapperScheduleRoutes.ContainsKey($Path)) { return $false }
    $Allowed = $script:MapperScheduleRoutes[$Path]
    $Method = [string]$Request.HttpMethod
    if ($Allowed -cnotcontains $Method) {
        try { $Response.Headers.Add('Allow', ($Allowed -join ', ')) } catch {}
        Send-WebJson -Response $Response -StatusCode 405 -Object @{ error = "$Path accepts $($Allowed -join ' or ') only." }
        return $true
    }
    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
        return $true
    }
    $Parsed = $null
    if ($Method -eq 'POST') {
        if (-not (Test-MapperJsonRequest -Request $Request)) {
            Send-WebJson -Response $Response -StatusCode 415 -Object @{ error = 'Send the request as JSON (Content-Type: application/json).' }
            return $true
        }
        $Body = Read-WebRequestBody -Request $Request
        try { $Parsed = $Body | ConvertFrom-Json } catch {}
        if ($null -eq $Parsed -or $Parsed -isnot [System.Management.Automation.PSCustomObject]) {
            Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = 'The request was not a JSON object. Reload the viewer and try again.' }
            return $true
        }
    }
    $R = $null
    if ($Path -eq '/api/schedule') {
        $R = @{ Status = 200; Body = (Get-MapperScheduleStatus) }
    } elseif ($Path -eq '/api/schedule/tasks' -and $Method -eq 'GET') {
        $R = Get-MapperTasksResponse
    } elseif ($Path -eq '/api/schedule/tasks') {
        $R = Invoke-MapperTaskCreate -Parsed $Parsed
        if (Get-Command -Name Write-MapperActorAudit -ErrorAction SilentlyContinue) { Write-MapperActorAudit -Event 'schedule.task.create' -Target ([string]$R.Body.name) -Detail @{ status = $R.Status } }
    } else {
        $R = Invoke-MapperTaskAction -Parsed $Parsed
        if (Get-Command -Name Write-MapperActorAudit -ErrorAction SilentlyContinue) { Write-MapperActorAudit -Event ('schedule.task.' + [string]$Parsed.action) -Target ([string]$Parsed.name) -Detail @{ status = $R.Status } }
    }
    Send-WebJson -Response $Response -StatusCode $R.Status -Object $R.Body
    return $true
}

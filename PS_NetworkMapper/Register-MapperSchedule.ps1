<#
.SYNOPSIS
    Creates, updates or removes the Windows Scheduled Task that runs unattended PS_NetworkMapper crawls.

.DESCRIPTION
    The task runs, as the current Windows account:
        powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <this folder>\Start-NetworkMapper.ps1 -SwitchIP <seed> -Unattended
    once a day (-DailyAt) or every N hours (-EveryHours). Each run writes a snapshot, a change report
    (Network_Maps\ChangeReport_<time>.md/.json) and a run summary (UnattendedLogs\Run_<time>.log).
    The task's "Last Run Result" is the exit code: 0 ok, 1 crawl problems, 2 configuration/credential
    error.

    Before the first run, store the secrets once, interactively, AS THE SAME ACCOUNT:
        .\Start-NetworkMapper.ps1 -SaveUnattendedSecret
    They are protected with Windows DPAPI for this account on this computer, so the task must run as
    this account - which is what this script registers.

    "Run whether user is logged on or not" (the default here) needs the account's Windows password: it
    is asked for once with Get-Credential and handed to Task Scheduler, which stores it (Windows keeps it
    in the LSA secret store; this script does not save it anywhere). Task Scheduler's "Do not store
    password" (S4U) mode is NOT used on purpose: it gives the task no access to the account's DPAPI keys,
    so the secrets file could not be read, and no network credentials. With -OnlyWhenLoggedOn the task
    runs only while this account is logged on, and no password is asked for.

    With -QuickCheck -EveryMinutes N the task runs a quick check instead (Start-NetworkMapper.ps1
    -Unattended -QuickCheck; no -SwitchIP): every N minutes (2-60), one SSH login per switch of the
    newest snapshot, writing Network_Maps\NetworkMap_<time>_quick.json. Register it next to the crawl
    task (its default name differs), never instead of it: a quick check needs a crawl to build on.
    Exit codes: 0 every switch answered, 1 some did not, 2 configuration error or no snapshot yet.

    Windows only (the ScheduledTasks module). -WhatIf shows the task without registering it, on any
    platform.

.EXAMPLE
    .\Register-MapperSchedule.ps1 -SwitchIP 10.20.0.1 -DailyAt 02:30
.EXAMPLE
    .\Register-MapperSchedule.ps1 -SwitchIP 10.20.0.1 -EveryHours 4 -WhatIf
.EXAMPLE
    .\Register-MapperSchedule.ps1 -SwitchIP 10.20.0.1 -DailyAt 03:00 -FullCrawl
.EXAMPLE
    .\Register-MapperSchedule.ps1 -QuickCheck -EveryMinutes 5
.EXAMPLE
    .\Register-MapperSchedule.ps1 -Unregister
.EXAMPLE
    .\Register-MapperSchedule.ps1 -QuickCheck -Unregister
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # The seed switch. Required unless -Unregister or -QuickCheck.
    [string]$SwitchIP,
    # Default: 'PS_NetworkMapper unattended crawl', or 'PS_NetworkMapper quick check' with -QuickCheck.
    [string]$TaskName,
    # 24-hour time of the daily run (and the first run with -EveryHours).
    [string]$DailyAt = '02:30',
    # Run every N hours (1-23) instead of once a day.
    [ValidateRange(0, 24)][int]$EveryHours = 0,
    [ValidateRange(1, 64)][int]$MaxConcurrent = 50,
    [switch]$Log,
    # Every run fetches everything (-FullCrawl) instead of the normal warm crawl.
    [switch]$FullCrawl,
    # Only run while this account is logged on (no password asked).
    [switch]$OnlyWhenLoggedOn,
    # A quick check every -EveryMinutes (2-60) instead of a crawl.
    [switch]$QuickCheck,
    [ValidateRange(2, 60)][int]$EveryMinutes = 5,
    # Remove the task instead.
    [switch]$Unregister
)

$ErrorActionPreference = 'Stop'
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $TaskName) { if ($QuickCheck) { $TaskName = 'PS_NetworkMapper quick check' } else { $TaskName = 'PS_NetworkMapper unattended crawl' } }
. (Join-Path $ScriptDir 'lib\MapperSchedule.ps1')

function Assert-MapperScheduledTasksAvailable {
    if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT -or -not (Get-Command -Name Register-ScheduledTask -ErrorAction SilentlyContinue)) {
        throw 'Register-MapperSchedule.ps1 needs Windows and its ScheduledTasks module (Windows 8 / Server 2012 or later). Nothing was changed.'
    }
}

if ($Unregister) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Unregister scheduled task')) {
        Assert-MapperScheduledTasksAvailable
        if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            Write-Host "Removed the scheduled task '$TaskName'." -ForegroundColor Green
        } else {
            Write-Host "There is no scheduled task named '$TaskName'." -ForegroundColor Yellow
        }
    }
    return
}

if (-not $SwitchIP -and -not $QuickCheck) { throw 'Give -SwitchIP <seed switch address> (or -QuickCheck for a quick-check task, or -Unregister to remove the task).' }
$Spec = Get-MapperScheduleTaskSpec -ScriptDir $ScriptDir -SwitchIP $SwitchIP -TaskName $TaskName -DailyAt $DailyAt -EveryHours $EveryHours `
    -MaxConcurrent $MaxConcurrent -Log:$Log -FullCrawl:$FullCrawl -QuickCheck:$QuickCheck -EveryMinutes $EveryMinutes

$Account = [System.Environment]::UserName
try { $Account = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch {}
$When = $(if ($Spec.Trigger.Kind -eq 'Daily') { "daily at $($Spec.Trigger.At.ToString('HH:mm'))" } elseif ($Spec.Trigger.Kind -eq 'Minutes') { "every $($Spec.Trigger.EveryMinutes) minute(s) from $($Spec.Trigger.At.ToString('HH:mm'))" } else { "every $($Spec.Trigger.EveryHours) hour(s) from $($Spec.Trigger.At.ToString('HH:mm'))" })
Write-Host "Task:      $($Spec.TaskName)"
Write-Host "Runs:      $When, as $Account$(if ($OnlyWhenLoggedOn) { ' (only while logged on)' } else { ' (whether logged on or not)' })"
Write-Host "Command:   $($Spec.Execute) $($Spec.Argument)"
Write-Host "Start in:  $($Spec.WorkingDirectory)"

if (-not (Test-Path -LiteralPath (Join-Path $ScriptDir 'UnattendedSecrets.json'))) {
    Write-Host "Note: no UnattendedSecrets.json yet. Run .\Start-NetworkMapper.ps1 -SaveUnattendedSecret as $Account before the first run, or every run exits with code 2." -ForegroundColor Yellow
}

if (-not $PSCmdlet.ShouldProcess($Spec.TaskName, 'Register or update scheduled task')) { return }
Assert-MapperScheduledTasksAvailable

$Action = New-ScheduledTaskAction -Execute $Spec.Execute -Argument $Spec.Argument -WorkingDirectory $Spec.WorkingDirectory
if ($Spec.Trigger.Kind -eq 'Daily') {
    $Trigger = New-ScheduledTaskTrigger -Daily -At $Spec.Trigger.At
} elseif ($Spec.Trigger.Kind -eq 'Minutes') {
    $Trigger = New-ScheduledTaskTrigger -Once -At $Spec.Trigger.At -RepetitionInterval (New-TimeSpan -Minutes $Spec.Trigger.EveryMinutes)
} else {
    # No -RepetitionDuration: repeat indefinitely ([TimeSpan]::MaxValue is rejected on some Windows builds).
    $Trigger = New-ScheduledTaskTrigger -Once -At $Spec.Trigger.At -RepetitionInterval (New-TimeSpan -Hours $Spec.Trigger.EveryHours)
}
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Hours $Spec.ExecutionTimeLimitHours)

$Register = @{ TaskName = $Spec.TaskName; Description = $Spec.Description; Action = $Action; Trigger = $Trigger; Settings = $Settings; Force = $true }
if ($OnlyWhenLoggedOn) {
    $Register.Principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType Interactive -RunLevel Limited
} else {
    Write-Host "Task Scheduler needs the Windows password of $Account to run the task while nobody is logged on." -ForegroundColor Cyan
    $Cred = Get-Credential -UserName $Account -Message "Windows password of $Account (stored by Task Scheduler, not by PS_NetworkMapper)"
    if ($null -eq $Cred) { throw 'No password given; nothing was changed. Use -OnlyWhenLoggedOn to register without one.' }
    $Register.User = $Cred.UserName
    $Register.Password = $Cred.GetNetworkCredential().Password
    $Register.RunLevel = 'Limited'
}
$null = Register-ScheduledTask @Register
Write-Host "Scheduled task '$($Spec.TaskName)' registered. Test it now with: Start-ScheduledTask -TaskName '$($Spec.TaskName)'" -ForegroundColor Green
if ($QuickCheck) {
    Write-Host "Then check UnattendedLogs\QuickRun_<time>.log and the task's Last Run Result (0 every switch answered, 1 some did not, 2 configuration error or no snapshot yet)." -ForegroundColor DarkGray
} else {
    Write-Host "Then check UnattendedLogs\Run_<time>.log and the task's Last Run Result (0 ok, 1 crawl problems, 2 configuration error)." -ForegroundColor DarkGray
}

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

    Encryption: the task passes -Encrypt only when the install is encrypted - -Encrypt given here, or
    this folder has Configuration.json.enc and no newer Configuration.json (the same rule
    Start-NetworkMapper.ps1 uses). Otherwise the task runs unencrypted, the default.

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

    Windows only (the ScheduledTasks module). -WhatIf shows the task without registering it, on any
    platform.

.EXAMPLE
    .\Register-MapperSchedule.ps1 -SwitchIP 10.20.0.1 -DailyAt 02:30
.EXAMPLE
    .\Register-MapperSchedule.ps1 -SwitchIP 10.20.0.1 -EveryHours 4 -WhatIf
.EXAMPLE
    .\Register-MapperSchedule.ps1 -Unregister
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # The seed switch. Required unless -Unregister.
    [string]$SwitchIP,
    [string]$TaskName = 'PS_NetworkMapper unattended crawl',
    # 24-hour time of the daily run (and the first run with -EveryHours).
    [string]$DailyAt = '02:30',
    # Run every N hours (1-23) instead of once a day.
    [ValidateRange(0, 24)][int]$EveryHours = 0,
    # The task runs encrypted (passes -Encrypt). Not needed when this folder already has only
    # Configuration.json.enc: that is detected.
    [switch]$Encrypt,
    # Accepted for older commands: plain text is the default. Forces plain text (the task passes
    # -NoEncryption) when Configuration.json.enc exists and would otherwise be detected.
    [switch]$NoEncryption,
    [ValidateRange(1, 64)][int]$MaxConcurrent = 25,
    [switch]$Log,
    # Only run while this account is logged on (no password asked).
    [switch]$OnlyWhenLoggedOn,
    # Remove the task instead.
    [switch]$Unregister
)

$ErrorActionPreference = 'Stop'
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
. (Join-Path $ScriptDir 'lib\MapperSchedule.ps1')
. (Join-Path $ScriptDir 'lib\EncryptionMode.ps1')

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

if (-not $SwitchIP) { throw 'Give -SwitchIP <seed switch address> (or -Unregister to remove the task).' }
$Mode = Resolve-MapperEncryptionMode -ScriptDir $ScriptDir -Encrypt:$Encrypt -NoEncryption:$NoEncryption
foreach ($W in $Mode.Warnings) { Write-Host $W -ForegroundColor Yellow }
# -NoEncryption on the task line only where it changes something (a Configuration.json.enc is there).
$TaskNoEncryption = (-not $Mode.Encrypted) -and $NoEncryption -and (Test-Path -LiteralPath (Join-Path $ScriptDir 'Configuration.json.enc'))
$Spec = Get-MapperScheduleTaskSpec -ScriptDir $ScriptDir -SwitchIP $SwitchIP -TaskName $TaskName -DailyAt $DailyAt -EveryHours $EveryHours `
    -Encrypt:([bool]$Mode.Encrypted) -NoEncryption:$TaskNoEncryption -MaxConcurrent $MaxConcurrent -Log:$Log

$Account = [System.Environment]::UserName
try { $Account = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch {}
$When = $(if ($Spec.Trigger.Kind -eq 'Daily') { "daily at $($Spec.Trigger.At.ToString('HH:mm'))" } else { "every $($Spec.Trigger.EveryHours) hour(s) from $($Spec.Trigger.At.ToString('HH:mm'))" })
Write-Host "Task:      $($Spec.TaskName)"
Write-Host "Runs:      $When, as $Account$(if ($OnlyWhenLoggedOn) { ' (only while logged on)' } else { ' (whether logged on or not)' })"
Write-Host "Command:   $($Spec.Execute) $($Spec.Argument)"
Write-Host "Start in:  $($Spec.WorkingDirectory)"
Write-Host "Encrypted: $(if ($Mode.Encrypted) { 'yes (-Encrypt)' } else { 'no' })"

if (-not (Test-Path -LiteralPath (Join-Path $ScriptDir 'UnattendedSecrets.json'))) {
    Write-Host "Note: no UnattendedSecrets.json yet. Run .\Start-NetworkMapper.ps1$(if ($Mode.Encrypted) { ' -Encrypt' } elseif ($TaskNoEncryption) { ' -NoEncryption' }) -SaveUnattendedSecret as $Account before the first run, or every run exits with code 2." -ForegroundColor Yellow
}

if (-not $PSCmdlet.ShouldProcess($Spec.TaskName, 'Register or update scheduled task')) { return }
Assert-MapperScheduledTasksAvailable

$Action = New-ScheduledTaskAction -Execute $Spec.Execute -Argument $Spec.Argument -WorkingDirectory $Spec.WorkingDirectory
if ($Spec.Trigger.Kind -eq 'Daily') {
    $Trigger = New-ScheduledTaskTrigger -Daily -At $Spec.Trigger.At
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
Write-Host "Then check UnattendedLogs\Run_<time>.log and the task's Last Run Result (0 ok, 1 crawl problems, 2 configuration error)." -ForegroundColor DarkGray

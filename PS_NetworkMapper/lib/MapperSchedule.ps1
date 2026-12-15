# The pure half of Register-MapperSchedule.ps1: what the scheduled task runs and when, as data. No
# ScheduledTasks cmdlet is called here, so the argument building is testable on any platform.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&.

# A value safe to put on the task's command line unquoted: an IPv4 address or a DNS name.
function Test-MapperScheduleSeed {
    param([string]$SwitchIP)
    return ($SwitchIP -match '^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*)$')
}

# Quotes one Windows command-line argument (CommandLineToArgvW rules) when it needs it.
function ConvertTo-MapperScheduleArg {
    param([string]$Value)
    if ($Value -ne '' -and $Value -notmatch '[\s"]') { return $Value }
    $Escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $Escaped = [regex]::Replace($Escaped, '(\\+)$', '$1$1')
    return '"' + $Escaped + '"'
}

# Returns @{ TaskName; Description; Execute; Argument; WorkingDirectory; Trigger = @{ Kind; At;
# EveryHours }; ExecutionTimeLimitHours }. Throws on invalid input.
#   -DailyAt 'HH:mm'      once a day (default 02:30)
#   -EveryHours N         every N hours (1-24), starting at -DailyAt today
#   -Encrypt              the install is encrypted: the task passes -Encrypt
#   -NoEncryption         the task passes -NoEncryption (plain text even if Configuration.json.enc
#                         exists); ignored with -Encrypt. Neither: no flag, plain text is the default.
function Get-MapperScheduleTaskSpec {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptDir,
        [Parameter(Mandatory = $true)][string]$SwitchIP,
        [string]$TaskName = 'PS_NetworkMapper unattended crawl',
        [string]$DailyAt = '02:30',
        [int]$EveryHours = 0,
        [switch]$Encrypt,
        [switch]$NoEncryption,
        [ValidateRange(1, 64)][int]$MaxConcurrent = 25,
        [switch]$Log,
        [string]$PowerShellPath,
        [int]$ExecutionTimeLimitHours = 6
    )
    if (-not (Test-MapperScheduleSeed $SwitchIP)) { throw "-SwitchIP '$SwitchIP' is not an IPv4 address or a host name." }
    if ($DailyAt -notmatch '^([01]?\d|2[0-3]):([0-5]\d)$') { throw "-DailyAt '$DailyAt' must be a 24-hour time like 02:30." }
    if ($EveryHours -lt 0 -or $EveryHours -gt 24) { throw '-EveryHours must be from 1 to 24 (or 0 for once a day).' }
    if ([string]::IsNullOrWhiteSpace($TaskName) -or $TaskName -match '[\\/:*?"<>|]') { throw "-TaskName '$TaskName' is empty or contains a character Task Scheduler does not allow." }
    if (-not $PowerShellPath) {
        # The 64-bit Windows PowerShell 5.1: the mapper refuses to run in a 32-bit host.
        $Root = $env:SystemRoot
        if (-not $Root) { $Root = 'C:\Windows' }
        $PowerShellPath = $Root.TrimEnd('\') + '\System32\WindowsPowerShell\v1.0\powershell.exe'
    }
    $Start = $ScriptDir.TrimEnd('\', '/') + '\Start-NetworkMapper.ps1'
    $ArgList = [System.Collections.Generic.List[string]]::new()
    foreach ($A in @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File')) { $ArgList.Add($A) }
    $ArgList.Add((ConvertTo-MapperScheduleArg $Start))
    $ArgList.Add('-SwitchIP'); $ArgList.Add($SwitchIP)
    $ArgList.Add('-Unattended')
    if ($Encrypt) { $ArgList.Add('-Encrypt') } elseif ($NoEncryption) { $ArgList.Add('-NoEncryption') }
    if ($MaxConcurrent -ne 25) { $ArgList.Add('-MaxConcurrent'); $ArgList.Add([string]$MaxConcurrent) }
    if ($Log) { $ArgList.Add('-Log') }

    $Parts = $DailyAt.Split(':')
    $At = [datetime]::Today.AddHours([int]$Parts[0]).AddMinutes([int]$Parts[1])
    $Trigger = @{ Kind = 'Daily'; At = $At; EveryHours = 0 }
    if ($EveryHours -gt 0 -and $EveryHours -lt 24) { $Trigger = @{ Kind = 'Hourly'; At = $At; EveryHours = $EveryHours } }

    $When = $(if ($Trigger.Kind -eq 'Daily') { "daily at $DailyAt" } else { "every $EveryHours hour(s) from $DailyAt" })
    return @{
        TaskName = $TaskName
        Description = "PS_NetworkMapper: unattended crawl from $SwitchIP, $When. Writes a snapshot and a change report; exit code 0 ok, 1 crawl problems, 2 configuration error. Must run as the account that ran -SaveUnattendedSecret."
        Execute = $PowerShellPath
        Argument = ($ArgList -join ' ')
        ArgumentList = $ArgList.ToArray()
        WorkingDirectory = $ScriptDir
        Trigger = $Trigger
        ExecutionTimeLimitHours = $ExecutionTimeLimitHours
    }
}

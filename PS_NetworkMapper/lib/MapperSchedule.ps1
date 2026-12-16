# The pure half of Register-MapperSchedule.ps1: what the scheduled task runs and when, as data. No
# ScheduledTasks cmdlet is called here, so the argument building is testable on any platform.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&.

# Every task the mapper creates or manages carries this name prefix; the viewer's Settings > Scheduled
# crawls panel lists and acts on nothing else (Test-MapperScheduleTaskName).
$script:MapperScheduleTaskPrefix = 'PS_NetworkMapper'

# A value safe to put on the task's command line unquoted: an IPv4 address or a DNS name.
function Test-MapperScheduleSeed {
    param([string]$SwitchIP)
    return ($SwitchIP -match '^(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*)\z')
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
# EveryHours; EveryMinutes }; ExecutionTimeLimitHours }. Throws on invalid input.
#   -QuickCheck -EveryMinutes N   a quick check (Start-NetworkMapper.ps1 -Unattended -QuickCheck) every
#                                 N minutes (2-60) from -DailyAt today; no -SwitchIP. Trigger Kind 'Minutes'.
#   -DailyAt 'HH:mm'      once a day (default 02:30)
#   -EveryHours N         every N hours (1-24), starting at -DailyAt today
function Get-MapperScheduleTaskSpec {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptDir,
        [string]$SwitchIP,
        [string]$TaskName,
        [string]$DailyAt = '02:30',
        [int]$EveryHours = 0,
        [ValidateRange(1, 64)][int]$MaxConcurrent = 50,
        [switch]$Log,
        # Every run fetches everything (Start-NetworkMapper.ps1 -FullCrawl) instead of the warm default.
        [switch]$FullCrawl,
        [string]$PowerShellPath,
        [int]$ExecutionTimeLimitHours = 6,
        # A quick check every -EveryMinutes instead of a crawl.
        [switch]$QuickCheck,
        [int]$EveryMinutes = 5
    )
    if (-not $TaskName) { if ($QuickCheck) { $TaskName = 'PS_NetworkMapper quick check' } else { $TaskName = 'PS_NetworkMapper unattended crawl' } }
    if ($QuickCheck) {
        if ($FullCrawl) { throw '-QuickCheck and -FullCrawl do not go together: a quick check never crawls.' }
        if ($EveryMinutes -lt 2 -or $EveryMinutes -gt 60) { throw '-EveryMinutes must be from 2 to 60.' }
    } elseif (-not (Test-MapperScheduleSeed $SwitchIP)) { throw "-SwitchIP '$SwitchIP' is not an IPv4 address or a host name." }
    if ($DailyAt -notmatch '^([01]?\d|2[0-3]):([0-5]\d)\z') { throw "-DailyAt '$DailyAt' must be a 24-hour time like 02:30." }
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
    if ($QuickCheck) {
        $ArgList.Add('-Unattended'); $ArgList.Add('-QuickCheck')
    } else {
        $ArgList.Add('-SwitchIP'); $ArgList.Add($SwitchIP)
        $ArgList.Add('-Unattended')
    }
    if ($MaxConcurrent -ne 50) { $ArgList.Add('-MaxConcurrent'); $ArgList.Add([string]$MaxConcurrent) }
    if ($Log) { $ArgList.Add('-Log') }
    if ($FullCrawl) { $ArgList.Add('-FullCrawl') }

    $Parts = $DailyAt.Split(':')
    $At = [datetime]::Today.AddHours([int]$Parts[0]).AddMinutes([int]$Parts[1])
    $Trigger = @{ Kind = 'Daily'; At = $At; EveryHours = 0; EveryMinutes = 0 }
    if ($EveryHours -gt 0 -and $EveryHours -lt 24) { $Trigger = @{ Kind = 'Hourly'; At = $At; EveryHours = $EveryHours; EveryMinutes = 0 } }
    if ($QuickCheck) {
        $Trigger = @{ Kind = 'Minutes'; At = $At; EveryHours = 0; EveryMinutes = $EveryMinutes }
        # A quick check that has not finished in 15 minutes is stuck; Task Scheduler ends it.
        return @{
            TaskName = $TaskName
            Description = "PS_NetworkMapper: quick check (port, alarm, virtual-chassis, STP and LLDP status of the switches in the newest snapshot) every $EveryMinutes minute(s) from $DailyAt. One SSH login per switch per run. Exit code 0 every switch answered, 1 some did not, 2 configuration error or no snapshot yet. Must run as the account that ran -SaveUnattendedSecret."
            Execute = $PowerShellPath
            Argument = ($ArgList -join ' ')
            ArgumentList = $ArgList.ToArray()
            WorkingDirectory = $ScriptDir
            Trigger = $Trigger
            ExecutionTimeLimitHours = 1
        }
    }

    $When = $(if ($Trigger.Kind -eq 'Daily') { "daily at $DailyAt" } else { "every $EveryHours hour(s) from $DailyAt" })
    if ($FullCrawl) { $When = "$When, full crawl" }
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

# True for a task name the mapper owns: the prefix, a space, then only letters, digits, space, '.', '_'
# and '-'. No wildcard or path character can pass, so a name is never a pattern or a folder.
function Test-MapperScheduleTaskName {
    param([AllowNull()][string]$Name)
    if ([string]::IsNullOrEmpty($Name) -or $Name.Length -gt 200) { return $false }
    $Prefix = [regex]::Escape($script:MapperScheduleTaskPrefix)
    return ($Name -cmatch "^$Prefix [A-Za-z0-9][A-Za-z0-9 ._-]*\z")
}

# The task name the viewer gives a task it creates: one name per seed, timing and crawl type.
function Get-MapperScheduleWebTaskName {
    param([Parameter(Mandatory = $true)][string]$SwitchIP, [string]$DailyAt = '02:30', [int]$EveryHours = 0, [switch]$FullCrawl)
    $Hhmm = $DailyAt.Replace(':', '')
    $When = $(if ($EveryHours -gt 0 -and $EveryHours -lt 24) { "every ${EveryHours}h from $Hhmm" } else { "daily $Hhmm" })
    $Name = "$($script:MapperScheduleTaskPrefix) crawl $SwitchIP $When"
    if ($FullCrawl) { $Name = "$Name full" }
    return $Name
}

# What a task's Last Run Result means, in plain words. The mapper's own exit codes (Unattended.ps1)
# and the Task Scheduler status codes a task shows before and while it runs.
function Get-MapperTaskResultText {
    param([AllowNull()]$Code)
    if ($null -eq $Code -or [string]$Code -eq '') { return 'Unknown' }
    $N = [long]0
    if (-not [long]::TryParse([string]$Code, [ref]$N)) { return 'Unknown' }
    switch ($N) {
        0 { return 'Finished OK' }
        1 { return 'Finished, but the crawl had problems (see UnattendedLogs)' }
        2 { return 'Stopped: settings or saved login problem (see UnattendedLogs)' }
        267008 { return 'Ready' }
        267009 { return 'Running now' }
        267010 { return 'Disabled' }
        267011 { return 'Has not run yet' }
        267014 { return 'Stopped by a user' }
        2147750687 { return 'Already running' }
        2147943645 { return 'Did not run: the account was not logged on' }
    }
    return ('Exit code 0x{0:X}' -f $N)
}

# ------------------------------------------------------------------------------------------------
# The in-process schedule: "while the mapper is running" recrawls, stored in Configuration.json as
# settings.schedule and run by the web server (lib\WebSchedule.ps1). A missing key means off.
#   { enabled: bool, mode: 'interval'|'daily', every: int, unit: 'minutes'|'hours',
#     dailyAt: 'HH:mm', crawlType: 'normal'|'full', startIp: 'a.b.c.d',
#     quickCheck: bool, quickEveryMinutes: int }
# quickCheck runs a quick check (lib\QuickCheck.ps1) every quickEveryMinutes, with or without the
# crawl schedule; it needs no start switch (it checks the switches of the newest snapshot).
# ------------------------------------------------------------------------------------------------
$script:MapperInProcessScheduleLimits = @{ MinutesMin = 5; MinutesMax = 1440; HoursMin = 1; HoursMax = 24; QuickMin = 2; QuickMax = 60 }

function Get-MapperDefaultInProcessSchedule {
    return [ordered]@{ enabled = $false; mode = 'interval'; every = 6; unit = 'hours'; dailyAt = '02:30'; crawlType = 'normal'; startIp = ''; quickCheck = $false; quickEveryMinutes = 5 }
}

# One field of a parsed-JSON object or a hashtable: @{ Has; Value }.
function Get-MapperScheduleField {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return @{ Has = $false; Value = $null } }
    if ($Object -is [hashtable]) {
        if ($Object.ContainsKey($Name)) { return @{ Has = $true; Value = $Object[$Name] } }
        return @{ Has = $false; Value = $null }
    }
    if ($Object -is [System.Collections.IDictionary]) {
        if (@($Object.Keys) -contains $Name) { return @{ Has = $true; Value = $Object[$Name] } }
        return @{ Has = $false; Value = $null }
    }
    $Prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $Prop) { return @{ Has = $false; Value = $null } }
    return @{ Has = $true; Value = $Prop.Value }
}

# A JSON number that is a whole number, as [long]; $null for anything else (strings, booleans, 1.5).
function ConvertTo-MapperWholeNumber {
    param($Value)
    if ($null -eq $Value -or $Value -is [bool] -or $Value -is [string]) { return $null }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [byte]) { return [long]$Value }
    if ($Value -is [double] -or $Value -is [decimal] -or $Value -is [single]) {
        if ([math]::Floor([double]$Value) -eq [double]$Value -and [math]::Abs([double]$Value) -lt 1e9) { return [long]$Value }
    }
    return $null
}

function Test-MapperIPv4Address {
    param([AllowNull()][string]$Value)
    if ([string]::IsNullOrEmpty($Value) -or $Value -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\z') { return $false }
    foreach ($O in $Value.Split('.')) { if ([int]$O -gt 255) { return $false } }
    return $true
}

# Validates a settings.schedule value. Returns @{ Ok; Schedule (normalized, ordered); Error }. $null
# (no key) is the default, off. Unknown keys are dropped.
function ConvertTo-MapperInProcessSchedule {
    param([AllowNull()]$Value)
    $Out = Get-MapperDefaultInProcessSchedule
    if ($null -eq $Value) { return @{ Ok = $true; Schedule = $Out; Error = $null } }
    if ($Value -is [string] -or $Value -is [array] -or $Value -is [bool] -or $Value -is [ValueType]) {
        return @{ Ok = $false; Schedule = $null; Error = 'The schedule must be an object.' }
    }
    $L = $script:MapperInProcessScheduleLimits

    $F = Get-MapperScheduleField $Value 'enabled'
    if ($F.Has) {
        if ($F.Value -isnot [bool]) { return @{ Ok = $false; Schedule = $null; Error = "The schedule's on/off switch must be true or false." } }
        $Out.enabled = $F.Value
    }
    $F = Get-MapperScheduleField $Value 'mode'
    if ($F.Has) {
        if (@('interval', 'daily') -cnotcontains [string]$F.Value) { return @{ Ok = $false; Schedule = $null; Error = "Choose how often to recrawl: 'interval' (every N minutes or hours) or 'daily' (once a day)." } }
        $Out.mode = [string]$F.Value
    }
    $F = Get-MapperScheduleField $Value 'unit'
    if ($F.Has) {
        if (@('minutes', 'hours') -cnotcontains [string]$F.Value) { return @{ Ok = $false; Schedule = $null; Error = "The repeat unit must be 'minutes' or 'hours'." } }
        $Out.unit = [string]$F.Value
    }
    $F = Get-MapperScheduleField $Value 'every'
    if ($F.Has) {
        $N = ConvertTo-MapperWholeNumber $F.Value
        if ($null -eq $N) { return @{ Ok = $false; Schedule = $null; Error = 'Repeat every: enter a whole number.' } }
        if ($N -gt 100000) { $N = 100000 }
        if ($N -lt -1) { $N = -1 }
        $Out.every = [int]$N
    }
    if ($Out.unit -eq 'minutes' -and ($Out.every -lt $L.MinutesMin -or $Out.every -gt $L.MinutesMax)) {
        return @{ Ok = $false; Schedule = $null; Error = "Repeat every: minutes must be from $($L.MinutesMin) to $($L.MinutesMax)." }
    }
    if ($Out.unit -eq 'hours' -and ($Out.every -lt $L.HoursMin -or $Out.every -gt $L.HoursMax)) {
        return @{ Ok = $false; Schedule = $null; Error = "Repeat every: hours must be from $($L.HoursMin) to $($L.HoursMax)." }
    }
    $F = Get-MapperScheduleField $Value 'dailyAt'
    if ($F.Has) {
        if ($F.Value -isnot [string] -or $F.Value -notmatch '^([01]\d|2[0-3]):[0-5]\d\z') { return @{ Ok = $false; Schedule = $null; Error = 'Time of day: use 24-hour HH:mm, for example 02:30 or 18:45.' } }
        $Out.dailyAt = [string]$F.Value
    }
    $F = Get-MapperScheduleField $Value 'crawlType'
    if ($F.Has) {
        if (@('normal', 'full') -cnotcontains [string]$F.Value) { return @{ Ok = $false; Schedule = $null; Error = "The crawl type must be 'normal' or 'full'." } }
        $Out.crawlType = [string]$F.Value
    }
    $F = Get-MapperScheduleField $Value 'startIp'
    if ($F.Has -and $null -ne $F.Value) {
        if ($F.Value -isnot [string]) { return @{ Ok = $false; Schedule = $null; Error = 'Start from switch: enter an IPv4 address such as 10.1.1.5.' } }
        $Out.startIp = $F.Value.Trim()
    }
    if ($Out.startIp -ne '' -and -not (Test-MapperIPv4Address $Out.startIp)) {
        return @{ Ok = $false; Schedule = $null; Error = "Start from switch: '$($Out.startIp)' is not an IPv4 address (four numbers from 0 to 255, such as 10.1.1.5)." }
    }
    if ($Out.enabled -and $Out.startIp -eq '') {
        return @{ Ok = $false; Schedule = $null; Error = 'Start from switch: enter the IPv4 address of the switch each scheduled crawl starts from.' }
    }
    $F = Get-MapperScheduleField $Value 'quickCheck'
    if ($F.Has) {
        if ($F.Value -isnot [bool]) { return @{ Ok = $false; Schedule = $null; Error = "The quick check's on/off switch must be true or false." } }
        $Out.quickCheck = $F.Value
    }
    $F = Get-MapperScheduleField $Value 'quickEveryMinutes'
    if ($F.Has) {
        $N = ConvertTo-MapperWholeNumber $F.Value
        if ($null -eq $N -or $N -lt $L.QuickMin -or $N -gt $L.QuickMax) { return @{ Ok = $false; Schedule = $null; Error = "Quick check every: a whole number of minutes from $($L.QuickMin) to $($L.QuickMax)." } }
        $Out.quickEveryMinutes = [int]$N
    }
    return @{ Ok = $true; Schedule = $Out; Error = $null }
}

# When the next quick check is due, strictly after -After; $null when quick checks are off. With
# -Previous it keeps its rhythm like an interval crawl.
function Get-MapperQuickCheckNextRun {
    param([Parameter(Mandatory = $true)]$Schedule, [Parameter(Mandatory = $true)][datetime]$After, [AllowNull()]$Previous)
    if (-not $Schedule.quickCheck) { return $null }
    $Step = [timespan]::FromMinutes([int]$Schedule.quickEveryMinutes)
    if ($null -eq $Previous) { return $After.Add($Step) }
    $Base = [datetime]$Previous
    if ($Base -gt $After) { return $Base }
    $Behind = [math]::Floor(($After - $Base).Ticks / $Step.Ticks) + 1
    return $Base.AddTicks([long]($Behind * $Step.Ticks))
}

# When the schedule next fires, strictly after -After; $null when it is off. With -Previous (the time
# the last run was due) an interval keeps its rhythm: Previous + k * interval, the first one after -After.
function Get-MapperScheduleNextRun {
    param([Parameter(Mandatory = $true)]$Schedule, [Parameter(Mandatory = $true)][datetime]$After, [AllowNull()]$Previous)
    if (-not $Schedule.enabled) { return $null }
    if ($Schedule.mode -eq 'daily') {
        $Parts = ([string]$Schedule.dailyAt).Split(':')
        $Candidate = $After.Date.AddHours([int]$Parts[0]).AddMinutes([int]$Parts[1])
        if ($Candidate -le $After) { $Candidate = $Candidate.AddDays(1) }
        return $Candidate
    }
    $Step = $(if ($Schedule.unit -eq 'minutes') { [timespan]::FromMinutes([int]$Schedule.every) } else { [timespan]::FromHours([int]$Schedule.every) })
    if ($null -eq $Previous) { return $After.Add($Step) }
    $Base = [datetime]$Previous
    if ($Base -gt $After) { return $Base }
    $Behind = [math]::Floor(($After - $Base).Ticks / $Step.Ticks) + 1
    return $Base.AddTicks([long]($Behind * $Step.Ticks))
}

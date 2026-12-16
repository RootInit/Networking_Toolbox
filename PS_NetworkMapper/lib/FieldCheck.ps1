# The field check: the parsers against one real switch, read-only. The console's `fieldcheck <ip>`
# (lib\AgentExport.ps1) and Start-NetworkMapper.ps1 -FieldCheck <ip> run it.
#
# It logs in twice with the saved login, through the real worker (lib\Get-JunosNodeData.ps1): once
# with the crawl's full batch, once with the quick check's batch (-Quick). Both batches are only
# `show` commands, plus `set cli screen-length 0` / `screen-width 0` (this session's terminal only)
# and `quit`; Assert-MapperFieldCheckReadOnly refuses to start otherwise. Nothing enters
# configuration mode. The full run is given a previous commit record that never matches, so the
# worker takes its two-phase path (the rest of the batch is typed after "show system commit" has
# answered) and still fetches the configuration.
#
# Every section of both captures gets a verdict:
#   pass      parsed, with plausible counts;
#   empty     the section was captured (or refused) but the parser read nothing from it;
#   mismatch  two readings disagree: the quick and the full parse, or the parser and the raw text;
#   missing   the section was never echoed back (the session ended before it, or the echo was not seen).
# plus the worker's own behaviour (commit record and configuration reuse, the early LLDP hand-off, the
# second phase, the PoE echo). It writes Network_Maps\FieldCheck_<host>_<time>.md and an anonymized
# copy (lib\LogAnonymizer.ps1) that carries the raw text of only the sections that need attention, for
# an AI assistant to fix the parser from. Configuration text is never included; secrets are redacted
# in both files.
#
# Dot-sourced by lib\AgentExport.ps1 after LogAnonymizer.ps1. Must run on Windows PowerShell 5.1 and
# pwsh 7: no ??, ?., ternary, &&.

. (Join-Path $PSScriptRoot 'JunosParsers.ps1')

$script:FieldCheckExit = @{ Ok = 0; Findings = 1; ConfigError = 2 }
# Sections whose command a switch may refuse because it lacks the feature: a refusal there is an answer.
$script:FieldCheckRefusalOk = @('POE', 'DOT1X', 'VIRTUAL_CHASSIS')
# Sections that legitimately print nothing (no neighbours, no STP, no default route, ...).
$script:FieldCheckBlankOk = @('LLDP', 'LLDP_BRIEF', 'ROUTE', 'INTERFACES_DESC', 'STP', 'STP_BRIDGE', 'POE', 'DOT1X', 'MAC_TABLE', 'ARP_TABLE', 'ALARMS', 'VIRTUAL_CHASSIS')
$script:FieldCheckPortLineRx = '(?m)^\s*(?:ge|xe|et|mge|ae)-\d'
$script:FieldCheckMacLineRx = '(?m)(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}'

# The exact command lists the two worker runs can send (Phase2 of the full batch is at most this).
function Get-MapperFieldCheckPlans {
    $Full = Get-JunosBatchPlan
    $Quick = Get-JunosBatchPlan -Quick
    return [ordered]@{
        full  = @(@($Full.Phase1) + @($Full.Phase2))
        quick = @(@($Quick.Phase1) + @($Quick.Phase2))
    }
}

# Commands that are not read-only, from any list: everything except "show ...", the two "set cli"
# terminal settings and "quit".
function Get-MapperFieldCheckUnsafeCommands {
    param([string[]]$Commands)
    $Bad = @()
    foreach ($C in @($Commands)) {
        $T = ([string]$C).Trim()
        if ($T -match '^show\s+\S' -and $T -notmatch '(?i)\|\s*(?:save|request)\b') { continue }
        if ($T -ceq 'set cli screen-length 0' -or $T -ceq 'set cli screen-width 0' -or $T -ceq 'quit') { continue }
        $Bad += $T
    }
    return $Bad
}

function Assert-MapperFieldCheckReadOnly {
    $Plans = Get-MapperFieldCheckPlans
    foreach ($K in $Plans.Keys) {
        $Bad = @(Get-MapperFieldCheckUnsafeCommands -Commands $Plans[$K])
        if ($Bad.Count -gt 0) { throw "The $K batch is not read-only ($($Bad -join '; ')). Nothing was sent." }
    }
}

# Section key -> the command that produced it, for one batch.
function Get-MapperFieldCheckCommandMap {
    param([switch]$Quick)
    $Map = @{}
    $P = Get-JunosBatchPlan -Quick:$Quick
    foreach ($C in @(@($P.Phase1) + @($P.Phase2))) {
        $K = Get-JunosSectionKeyForCommand -Command $C
        if ($K -and -not $Map.ContainsKey($K)) { $Map[$K] = $C }
    }
    return $Map
}

# Every section key one batch can produce, in the order the batch sends them: the required keys
# (Get-JunosBatchSectionKeys) and the optional ones (Get-JunosOptionalSectionKeys: COMMIT, ENVIRONMENT).
function Get-MapperFieldCheckSectionOrder {
    param([switch]$Quick)
    $Out = [System.Collections.Generic.List[string]]::new()
    $P = Get-JunosBatchPlan -Quick:$Quick
    foreach ($C in @(@($P.Phase1) + @($P.Phase2))) {
        $K = Get-JunosSectionKeyForCommand -Command $C
        if ($K -and -not $Out.Contains($K)) { $Out.Add($K) }
    }
    return $Out.ToArray()
}

# "show chassis environment" read against its own text: the rows the parser kept against the lines
# that carry a status word, and the temperatures it read against the "degrees C" readings printed.
function Get-MapperFieldCheckEnvironmentCounts {
    param([AllowNull()][string]$Text, $Node)
    $Rows = @(Get-MapperFieldCheckList $Node.Environment)
    $RawRows = 0; $RawTemps = 0
    foreach ($L in ([string]$Text -split "`r?`n")) {
        if ($L -match '(?i)^\s*Class\s+Item\b') { continue }
        if ($L -match '(?i)(?:^|\s)(?:OK|Check|Failed|Failure|Fault|Faulty|Absent|Empty|Not\s+present|Testing|Present|Unknown|Offline|Online)(?:\s|$)') { $RawRows++ }
        if ($L -match '(?i)-?\d+(?:\.\d+)?\s*(?:degrees?|deg\.?)\s*C\b') { $RawTemps++ }
    }
    $Temps = @($Rows | Where-Object { $_.Class -eq 'Temp' })
    $WithC = @($Temps | Where-Object { $null -ne $_.TemperatureC })
    $Fans = @($Rows | Where-Object { $_.Class -eq 'Fans' }).Count
    $Psus = @($Rows | Where-Object { $_.Class -eq 'Power' }).Count
    $NotOk = @($Rows | Where-Object { $_.Status -and $_.Status -ne 'OK' } | ForEach-Object { "$($_.Item) $($_.Status)" })
    $Hottest = $null
    foreach ($T in $WithC) { if ($null -eq $Hottest -or [double]$T.TemperatureC -gt [double]$Hottest.TemperatureC) { $Hottest = $T } }
    $Members = @($Rows | Where-Object { $null -ne $_.Member } | ForEach-Object { [string]$_.Member } | Sort-Object -Unique)
    $Present = @(Get-MapperFieldCheckList $Node.StackMembers | Where-Object { $_.Status -eq 'Prsnt' } | ForEach-Object { [string]$_.FPC })
    $NoRows = @()
    if ($Present.Count -gt 1 -and $Rows.Count -gt 0) { $NoRows = @($Present | Where-Object { $Members -notcontains $_ } | ForEach-Object { "fpc$_" }) }
    return @{ Rows = $Rows.Count; RawRows = $RawRows; Temps = $Temps.Count; WithC = $WithC.Count; RawTemps = $RawTemps; Fans = $Fans; Psus = $Psus
              NotOk = $NotOk; Hottest = $Hottest; Members = $Members; NoRows = $NoRows }
}

function New-MapperFieldCheckRow {
    param([string]$Batch, [string]$Section, [string]$Command, [string]$Parser, [string]$Verdict, [string]$Detail, $Seconds, [string]$RawKey)
    return [ordered]@{ Batch = $Batch; Section = $Section; Command = $Command; Parser = $Parser; Verdict = $Verdict; Detail = $Detail; Seconds = $Seconds; RawKey = $RawKey }
}

function Get-MapperFieldCheckList {
    param($Value)
    if ($null -eq $Value) { return @() }
    return @($Value)
}

# What a section's own parser read: @{ Count; Detail; Verdict (optional override) }.
function Test-MapperFieldCheckSection {
    param([string]$Key, [AllowNull()][string]$Text, $Node)
    $Port = $script:FieldCheckPortLineRx
    switch ($Key) {
        'VERSION' {
            $Ok = ([string]$Node.JunosVersion -ne 'Unknown')
            return @{ Count = [int]$Ok; Detail = "Junos $($Node.JunosVersion), host name $($Node.Hostname)" }
        }
        'LLDP' {
            $Blocks = [regex]::Matches([string]$Text, '(?i)Local Interface\s*:').Count
            $Sw = @(Get-MapperFieldCheckList $Node.Neighbors).Count
            $Med = @(Get-MapperFieldCheckList $Node.MedNeighbors).Count
            return @{ Count = $Blocks; Detail = "$Blocks neighbour block(s): $Sw switch/router, $Med phone/access point, $($Blocks - $Sw - $Med) other (not followed)" }
        }
        'COMMIT' {
            $C = $Node.CommitInfo
            if ($null -eq $C) { return @{ Count = 0; Detail = "no line of the form '0   <yyyy-mm-dd hh:mm:ss zone> by <user> via <how>' was read" } }
            return @{ Count = 1; Detail = "newest commit $($C.Time) by $($C.User) via $($C.Via)" }
        }
        'VIRTUAL_CHASSIS' {
            $M = @(ConvertFrom-JunosVirtualChassis -Text $Text)
            $Pr = @($M | Where-Object { $_.Status -eq 'Prsnt' }).Count
            $Np = @($M | Where-Object { $_.Status -ne 'Prsnt' }).Count
            return @{ Count = $M.Count; Detail = "$($M.Count) member row(s): $Pr Prsnt, $Np other (NotPrsnt)" }
        }
        'CHASSIS_HARDWARE' {
            $N = @(Get-MapperFieldCheckList $Node.ChassisInventory).Count
            return @{ Count = $N; Detail = "$N inventory item(s)" }
        }
        'ROUTE' {
            $R = $Node.DefaultRoute
            if ($R -and $R.State -eq 'Unparsed') { return @{ Count = 0; Detail = 'a default route was printed but not read' } }
            if ($R -and $R.NextHop) { return @{ Count = 1; Detail = "default route via $($R.NextHop) ($($R.Protocol))" } }
            return @{ Count = 1; Detail = 'no default route' }
        }
        'INTERFACES_TERSE' {
            $N = @(Get-MapperFieldCheckList $Node.Interfaces).Count
            $U = @(Get-MapperFieldCheckList $Node.LogicalUnits).Count
            return @{ Count = $N; Detail = "$N physical port(s), $U logical unit(s)" }
        }
        'INTERFACES_DESC' {
            $N = @(Get-MapperFieldCheckList $Node.Interfaces | Where-Object { [string]$_.Desc -ne 'Unknown' -and $_.Desc }).Count
            if ($N -eq 0 -and [string]$Text -notmatch $Port) { return @{ Count = 1; Detail = 'no port descriptions are set' } }
            return @{ Count = $N; Detail = "$N port description(s)" }
        }
        'INTERFACES_EXT' {
            $Blocks = [regex]::Matches([string]$Text, '(?m)^Physical interface:').Count
            $N = @(Get-MapperFieldCheckList $Node.Interfaces | Where-Object { $null -ne $_.Mtu }).Count
            return @{ Count = $N; Detail = "$Blocks interface block(s), $N port(s) with MTU and counters read" }
        }
        'STP' {
            $ByPort = ConvertFrom-JunosStpInterface -Text $Text
            $Incon = 0
            foreach ($P in $ByPort.Keys) { foreach ($R in @($ByPort[$P])) { if ($R.Inconsistency) { $Incon++ } } }
            $RawIncon = [regex]::Matches([string]$Text, '\([A-Za-z]+-Incon\)').Count
            if ($ByPort.Count -eq 0 -and [string]$Text -notmatch $Port) { return @{ Count = 1; Detail = 'no port rows (spanning tree not running?)' } }
            $D = "$($ByPort.Count) port(s), $Incon inconsistent (e.g. Bpdu-Incon) record(s)"
            if ($RawIncon -ne $Incon) { return @{ Count = $ByPort.Count; Verdict = 'mismatch'; Detail = "$D, but the text has $RawIncon '(...-Incon)' marker(s)" } }
            return @{ Count = $ByPort.Count; Detail = $D }
        }
        'STP_BRIDGE' {
            $N = @(Get-MapperFieldCheckList $Node.StpBridge).Count
            return @{ Count = $N; Detail = "$N spanning-tree scope(s)" }
        }
        'POE' {
            $Rows = ConvertFrom-JunosPoeInterface -Text $Text
            if ($Rows.Count -eq 0 -and [string]$Text -notmatch $Port) { return @{ Count = 0; Detail = 'no port rows' } }
            return @{ Count = $Rows.Count; Detail = "$($Rows.Count) PoE port row(s)" }
        }
        'DOT1X' {
            $ByPort = ConvertFrom-JunosDot1xInterface -Text $Text
            $Sup = 0
            foreach ($P in $ByPort.Keys) { foreach ($R in @($ByPort[$P])) { if ($R.MacAddress -or $R.User) { $Sup++ } } }
            $Form = 'table form'
            if ([string]$Text -match '(?im)^\s*(?:Role\s*:|Supplicant\s*:|Number of connected supplicants\s*:)') { $Form = 'detail form' }
            $RawSup = [regex]::Matches([string]$Text, '(?im)^\s*Supplicant\s*:').Count
            if ($ByPort.Count -eq 0 -and [string]$Text -notmatch $Port) { return @{ Count = 1; Detail = "no 802.1X ports ($Form)" } }
            $D = "$($ByPort.Count) port(s), $Sup supplicant(s), $Form"
            if ($RawSup -gt 0 -and $RawSup -ne $Sup) { return @{ Count = $ByPort.Count; Verdict = 'mismatch'; Detail = "$D, but the text has $RawSup 'Supplicant:' line(s)" } }
            return @{ Count = $ByPort.Count; Detail = $D }
        }
        'VLANS' {
            $N = @(Get-MapperFieldCheckList $Node.Vlans).Count
            return @{ Count = $N; Detail = "$N VLAN(s)" }
        }
        'MAC_TABLE' {
            $N = @(Get-MapperFieldCheckList $Node.MacTable).Count
            if ($N -eq 0 -and [string]$Text -notmatch $script:FieldCheckMacLineRx) { return @{ Count = 1; Detail = 'no MAC entries' } }
            return @{ Count = $N; Detail = "$N MAC table row(s)" }
        }
        'ARP_TABLE' {
            $N = @(Get-MapperFieldCheckList $Node.ArpEntries).Count
            if ($N -eq 0 -and [string]$Text -notmatch $script:FieldCheckMacLineRx) { return @{ Count = 1; Detail = 'no ARP entries' } }
            if ([string]$Text -match '(?im)^\s*Total entries:\s*(?<n>\d+)' -and [int]$Matches.n -ne $N) {
                return @{ Count = $N; Verdict = 'mismatch'; Detail = "$N ARP entr(ies) read, the switch says Total entries: $($Matches.n)" }
            }
            return @{ Count = $N; Detail = "$N ARP entr(ies)" }
        }
        'UPTIME' {
            $N = @(Get-MapperFieldCheckList $Node.FpcUptimes).Count
            return @{ Count = [int]($null -ne $Node.UptimeSeconds); Detail = "$N member uptime(s), booted $($Node.Uptime)" }
        }
        'ALARMS' {
            $N = @(Get-MapperFieldCheckList $Node.Alarms).Count
            if ([string]$Text -match '(?i)no alarms currently active') { return @{ Count = 1; Detail = 'no alarms' } }
            if ([string]$Text -match '(?im)^\s*(?<n>\d+)\s+alarms?\s+currently active' -and [int]$Matches.n -ne $N) {
                $V = 'mismatch'
                if ($N -eq 0) { $V = 'empty' }
                return @{ Count = $N; Verdict = $V; Detail = "$N alarm(s) read, the switch says $($Matches.n)" }
            }
            return @{ Count = $N; Detail = "$N alarm(s)" }
        }
        'ROUTING_ENGINE' {
            $Ok = ([string]$Node.MasterCpuUtilization -ne 'Unknown')
            return @{ Count = [int]$Ok; Detail = "master RE CPU $($Node.MasterCpuUtilization), memory $($Node.MasterMemoryUtilization)" }
        }
        'CONFIG' {
            if ([string]$Node.Configuration -eq 'Unknown' -or -not $Node.Configuration) { return @{ Count = 0; Detail = 'no configuration text' } }
            $N = @(([string]$Node.Configuration) -split "`n").Count
            return @{ Count = $N; Detail = "$N line(s), ConfigSource $($Node.ConfigSource) (the text is never put in this report)" }
        }
        'ENVIRONMENT' {
            $E = Get-MapperFieldCheckEnvironmentCounts -Text $Text -Node $Node
            $D = "$($E.Rows) item(s) read of $($E.RawRows) status line(s): $($E.Temps) temperature(s) ($($E.WithC) with a reading, $($E.RawTemps) 'degrees C' printed), $($E.Fans) fan(s), $($E.Psus) power suppl(ies)"
            if ($E.Hottest) { $D = "$D; hottest $($E.Hottest.Item) $([double]$E.Hottest.TemperatureC) C" }
            if ($E.Members.Count -gt 0) { $D = "$D; member(s) $((@($E.Members | ForEach-Object { "fpc$_" })) -join ', ')" }
            if ($E.NotOk.Count -gt 0) { $D = "$D; not OK: $(Format-MapperFieldCheckSample $E.NotOk)" }
            if ($E.Rows -eq 0) { return @{ Count = 0; Detail = "no item read from $($E.RawRows) status line(s)" } }
            if ($E.Rows -ne $E.RawRows -or $E.WithC -ne $E.RawTemps) { return @{ Count = $E.Rows; Verdict = 'mismatch'; Detail = "$D - the parser and the text disagree" } }
            if ($E.NoRows.Count -gt 0) { return @{ Count = $E.Rows; Verdict = 'mismatch'; Detail = "$D; no rows for present member(s) $($E.NoRows -join ', ')" } }
            return @{ Count = $E.Rows; Detail = $D }
        }
        'LLDP_BRIEF' {
            $R = @(Get-MapperFieldCheckList $Node.LldpBrief)
            if ($R.Count -eq 0 -and [string]$Text -notmatch $Port) { return @{ Count = 1; Detail = 'no neighbour rows' } }
            return @{ Count = $R.Count; Detail = "$($R.Count) neighbour row(s)" }
        }
    }
    return @{ Count = 0; Detail = 'no check for this section' }
}

# One row per section key of one batch.
function Get-MapperFieldCheckSectionRows {
    param([string]$Batch, $Result, [switch]$Quick)
    $Rows = [System.Collections.Generic.List[object]]::new()
    $Node = $Result.Node
    $Dict = @{}
    if ($Result.Capture -and $Result.Capture.RawOutput) { $Dict = Split-JunosCaptureSections -RawOutput ([string]$Result.Capture.RawOutput) }
    $Attempted = @(Get-MapperFieldCheckList $Node.SectionsAttempted | ForEach-Object { [string]$_ })
    $Errors = $Node.SectionErrors
    if ($null -eq $Errors) { $Errors = @{} }
    $Seconds = $Node.SectionSeconds
    if ($null -eq $Seconds) { $Seconds = @{} }
    $Cmds = Get-MapperFieldCheckCommandMap -Quick:$Quick
    $Keys = @(Get-MapperFieldCheckSectionOrder -Quick:$Quick)
    foreach ($K in $Keys) {
        $Cmd = [string]$Cmds[$K]
        $Sec = $null
        if ($Seconds.ContainsKey($K)) { $Sec = $Seconds[$K] }
        $Text = [string]$Dict[$K]
        $Parser = Get-MapperFieldCheckParserName -Key $K
        if ($Attempted -notcontains $K) {
            $Rows.Add((New-MapperFieldCheckRow $Batch $K $Cmd $Parser 'missing' 'never echoed back: the session ended before this command, or its echo was not recognised' $Sec $K))
            continue
        }
        $ErrMsg = $null
        if ($Errors.ContainsKey($K)) { $ErrMsg = [string]$Errors[$K] }
        if ($ErrMsg) {
            if ($script:FieldCheckRefusalOk -contains $K) { $Rows.Add((New-MapperFieldCheckRow $Batch $K $Cmd $Parser 'pass' "refused (the feature is absent on this switch): $ErrMsg" $Sec $K)) }
            else { $Rows.Add((New-MapperFieldCheckRow $Batch $K $Cmd $Parser 'empty' "the command was refused: $ErrMsg" $Sec $K)) }
            continue
        }
        if ([string]::IsNullOrWhiteSpace($Text) -and -not ($K -eq 'CONFIG' -and $Node.ConfigSource -eq 'previous')) {
            if ($script:FieldCheckBlankOk -contains $K) { $Rows.Add((New-MapperFieldCheckRow $Batch $K $Cmd $Parser 'pass' 'printed nothing (nothing of this kind on the switch)' $Sec $K)) }
            else { $Rows.Add((New-MapperFieldCheckRow $Batch $K $Cmd $Parser 'empty' 'echoed, but printed nothing' $Sec $K)) }
            continue
        }
        $T = Test-MapperFieldCheckSection -Key $K -Text $Text -Node $Node
        $V = 'pass'
        if ([int]$T.Count -le 0) { $V = 'empty' }
        if ($T.Verdict) { $V = [string]$T.Verdict }
        $Rows.Add((New-MapperFieldCheckRow $Batch $K $Cmd $Parser $V ([string]$T.Detail) $Sec $K))
        if ($K -eq 'VERSION' -and -not $Quick) { $Rows.Add((Get-MapperFieldCheckMemberVersionRow -Text $Text -Node $Node -Command $Cmd)) }
    }
    return $Rows.ToArray()
}

function Get-MapperFieldCheckParserName {
    param([string]$Key)
    $Names = @{
        VERSION = 'ConvertFrom-JunosCapture (Hostname/Junos)'; LLDP = 'ConvertFrom-JunosCapture (LLDP blocks)'; COMMIT = 'ConvertFrom-JunosSystemCommit'
        VIRTUAL_CHASSIS = 'ConvertFrom-JunosVirtualChassis'; CHASSIS_HARDWARE = 'ConvertFrom-JunosChassisHardware'; ROUTE = 'ConvertFrom-JunosDefaultRoute'
        INTERFACES_TERSE = 'ConvertFrom-JunosInterfacesTerse'; INTERFACES_DESC = 'ConvertFrom-JunosCapture (descriptions)'; STP = 'ConvertFrom-JunosStpInterface'
        STP_BRIDGE = 'ConvertFrom-JunosStpBridge'; POE = 'ConvertFrom-JunosPoeInterface'; DOT1X = 'ConvertFrom-JunosDot1xInterface'; VLANS = 'ConvertFrom-JunosVlanTable'
        MAC_TABLE = 'ConvertFrom-JunosMacTable'; ARP_TABLE = 'ConvertFrom-JunosCapture (ARP)'; UPTIME = 'ConvertFrom-JunosSystemUptime'; ALARMS = 'ConvertFrom-JunosCapture (alarms)'
        ROUTING_ENGINE = 'ConvertFrom-JunosCapture (RE health)'; CONFIG = 'ConvertFrom-JunosCapture (configuration)'; INTERFACES_EXT = 'ConvertFrom-JunosInterfaceExtensive'
        LLDP_BRIEF = 'ConvertFrom-JunosLldpBrief'; ENVIRONMENT = 'ConvertFrom-JunosChassisEnvironment'
    }
    if ($Names.ContainsKey($Key)) { return $Names[$Key] }
    return ''
}

# Per-member versions from the fpcN blocks of "show version".
function Get-MapperFieldCheckMemberVersionRow {
    param([string]$Text, $Node, [string]$Command)
    $Parser = 'ConvertFrom-JunosMemberVersions'
    $Blocks = @([regex]::Matches($Text, '(?m)^fpc(\d+):') | ForEach-Object { $_.Groups[1].Value })
    $Mv = ConvertFrom-JunosMemberVersions -Text $Text
    $Read = @($Mv.Keys | Sort-Object | ForEach-Object { "fpc$_ $($Mv[$_])" }) -join ', '
    $Present = @(Get-MapperFieldCheckList $Node.StackMembers | Where-Object { $_.Status -eq 'Prsnt' })
    $NoVersion = @($Present | Where-Object { -not $_.JunosVersion } | ForEach-Object { "fpc$($_.FPC)" })
    if ($Blocks.Count -eq 0) {
        $V = 'pass'; $D = 'no fpcN blocks (a standalone answer): the member version is the switch version'
        if ($Present.Count -gt 1) { $V = 'mismatch'; $D = "no fpcN blocks, but $($Present.Count) members are present" }
        return (New-MapperFieldCheckRow 'full' 'VERSION (members)' $Command $Parser $V $D $null 'VERSION')
    }
    if ($Mv.Count -eq 0) { return (New-MapperFieldCheckRow 'full' 'VERSION (members)' $Command $Parser 'empty' "$($Blocks.Count) fpcN block(s), no version read from any" $null 'VERSION') }
    if ($Mv.Count -ne $Blocks.Count -or $NoVersion.Count -gt 0) {
        $D = "$($Blocks.Count) fpcN block(s), version read for $($Mv.Count) ($Read)"
        if ($NoVersion.Count -gt 0) { $D = "$D; present member(s) without a version: $($NoVersion -join ', ')" }
        return (New-MapperFieldCheckRow 'full' 'VERSION (members)' $Command $Parser 'mismatch' $D $null 'VERSION')
    }
    return (New-MapperFieldCheckRow 'full' 'VERSION (members)' $Command $Parser 'pass' $Read $null 'VERSION')
}

function Get-MapperFieldCheckPortMap {
    param($Node)
    $Map = @{}
    foreach ($I in @(Get-MapperFieldCheckList $Node.Interfaces)) { if ($I.Port) { $Map[[string]$I.Port] = $I } }
    return $Map
}

function Format-MapperFieldCheckSample {
    param([string[]]$Items, [int]$Max = 8)
    $All = @($Items)
    $Text = (@($All | Select-Object -First $Max) -join '; ')
    if ($All.Count -gt $Max) { $Text = "$Text; and $($All.Count - $Max) more" }
    return $Text
}

# Quick against full: the same switch read twice, seconds apart, by different commands or parsers.
function Get-MapperFieldCheckCrossRows {
    param($Full, $Quick)
    $Rows = [System.Collections.Generic.List[object]]::new()
    $F = $Full.Node; $Q = $Quick.Node
    $FA = @(Get-MapperFieldCheckList $F.SectionsAttempted); $QA = @(Get-MapperFieldCheckList $Q.SectionsAttempted)
    $B = 'quick vs full'
    $Need = {
        param([string]$FKey, [string]$QKey, [string]$Section, [string]$Parser)
        $Gone = @()
        if ($FA -notcontains $FKey) { $Gone += "full $FKey" }
        if ($QA -notcontains $QKey) { $Gone += "quick $QKey" }
        if ($Gone.Count -gt 0) { $Rows.Add((New-MapperFieldCheckRow $B $Section '' $Parser 'missing' "cannot compare: not captured ($($Gone -join ', '))" $null '')); return $false }
        return $true
    }

    if (& $Need 'INTERFACES_TERSE' 'INTERFACES_TERSE' 'Interface states' 'ConvertFrom-JunosCapture (terse)') {
        $FP = Get-MapperFieldCheckPortMap $F; $QP = Get-MapperFieldCheckPortMap $Q
        $Diff = @()
        foreach ($P in @(@($FP.Keys) + @($QP.Keys) | Sort-Object -Unique)) {
            if (-not $FP.ContainsKey($P)) { $Diff += "$P only in quick"; continue }
            if (-not $QP.ContainsKey($P)) { $Diff += "$P only in full"; continue }
            $A = "$($FP[$P].Admin)/$($FP[$P].Link)"; $C = "$($QP[$P].Admin)/$($QP[$P].Link)"
            if ($A -ne $C) { $Diff += "$P full $A, quick $C" }
        }
        if ($Diff.Count -gt 0) { $Rows.Add((New-MapperFieldCheckRow $B 'Interface states' '' 'ConvertFrom-JunosCapture (terse)' 'mismatch' "$($Diff.Count) difference(s) (admin/link): $(Format-MapperFieldCheckSample $Diff). Rerun if a port flapped between the two logins." $null 'INTERFACES_TERSE')) }
        else { $Rows.Add((New-MapperFieldCheckRow $B 'Interface states' '' 'ConvertFrom-JunosCapture (terse)' 'pass' "$($FP.Count) port(s), the same admin/link state in both" $null '')) }
    }
    if (& $Need 'STP' 'STP' 'STP port states' 'ConvertFrom-JunosStpInterface') {
        $FP = Get-MapperFieldCheckPortMap $F; $QP = Get-MapperFieldCheckPortMap $Q
        $Diff = @(); $Same = 0
        foreach ($P in $FP.Keys) {
            if (-not $QP.ContainsKey($P)) { continue }
            $A = [string]$FP[$P].STP; $C = [string]$QP[$P].STP
            if ($A -ne $C) { $Diff += "$P full $A, quick $C" } elseif ($A -ne 'Unknown') { $Same++ }
            if ([string]$FP[$P].BpduError -eq 'Detected' -and [string]$QP[$P].BpduError -ne 'Detected') { $Diff += "$P BPDU error in full only" }
        }
        if ($Diff.Count -gt 0) { $Rows.Add((New-MapperFieldCheckRow $B 'STP port states' '' 'ConvertFrom-JunosStpInterface' 'mismatch' "$($Diff.Count) difference(s): $(Format-MapperFieldCheckSample $Diff)" $null 'STP')) }
        else { $Rows.Add((New-MapperFieldCheckRow $B 'STP port states' '' 'ConvertFrom-JunosStpInterface' 'pass' "$Same port(s) with a state, the same in both" $null '')) }
    }
    if (& $Need 'VIRTUAL_CHASSIS' 'VIRTUAL_CHASSIS' 'Virtual-chassis members' 'ConvertFrom-JunosVirtualChassis') {
        $Fm = @(Get-MapperFieldCheckList $F.StackMembers | ForEach-Object { "fpc$($_.FPC) $($_.Status)" } | Sort-Object)
        $Qm = @(Get-MapperFieldCheckList $Q.StackMembers | ForEach-Object { "fpc$($_.FPC) $($_.Status)" } | Sort-Object)
        if (($Fm -join ',') -ne ($Qm -join ',')) { $Rows.Add((New-MapperFieldCheckRow $B 'Virtual-chassis members' '' 'ConvertFrom-JunosVirtualChassis' 'mismatch' "full $($Fm.Count) [$($Fm -join ', ')], quick $($Qm.Count) [$($Qm -join ', ')]" $null 'VIRTUAL_CHASSIS')) }
        else { $Rows.Add((New-MapperFieldCheckRow $B 'Virtual-chassis members' '' 'ConvertFrom-JunosVirtualChassis' 'pass' "$($Fm.Count) member(s) in both: $($Fm -join ', ')" $null '')) }
    }
    if (& $Need 'ALARMS' 'ALARMS' 'Chassis alarms' 'ConvertFrom-JunosCapture (alarms)') {
        $FAl = @(Get-MapperFieldCheckList $F.Alarms).Count; $QAl = @(Get-MapperFieldCheckList $Q.Alarms).Count
        if ($FAl -ne $QAl) { $Rows.Add((New-MapperFieldCheckRow $B 'Chassis alarms' '' 'ConvertFrom-JunosCapture (alarms)' 'mismatch' "full $FAl, quick $QAl" $null 'ALARMS')) }
        else { $Rows.Add((New-MapperFieldCheckRow $B 'Chassis alarms' '' 'ConvertFrom-JunosCapture (alarms)' 'pass' "$FAl in both" $null '')) }
    }
    if (& $Need 'ENVIRONMENT' 'ENVIRONMENT' 'Chassis environment' 'ConvertFrom-JunosChassisEnvironment') {
        # Readings move between two logins; the item set and every status should not.
        $Fe = @(Get-MapperFieldCheckList $F.Environment | ForEach-Object { "$($_.Item) $($_.Status)" } | Sort-Object)
        $Qe = @(Get-MapperFieldCheckList $Q.Environment | ForEach-Object { "$($_.Item) $($_.Status)" } | Sort-Object)
        $OnlyF = @($Fe | Where-Object { $Qe -notcontains $_ }); $OnlyQ = @($Qe | Where-Object { $Fe -notcontains $_ })
        if ($OnlyF.Count -gt 0 -or $OnlyQ.Count -gt 0) {
            $D = "full $($Fe.Count) item(s), quick $($Qe.Count)"
            if ($OnlyF.Count -gt 0) { $D = "$D; only in full: $(Format-MapperFieldCheckSample $OnlyF)" }
            if ($OnlyQ.Count -gt 0) { $D = "$D; only in quick: $(Format-MapperFieldCheckSample $OnlyQ)" }
            $Rows.Add((New-MapperFieldCheckRow $B 'Chassis environment' '' 'ConvertFrom-JunosChassisEnvironment' 'mismatch' "$D. Rerun if a fan or power supply changed between the two logins." $null 'ENVIRONMENT'))
        } else { $Rows.Add((New-MapperFieldCheckRow $B 'Chassis environment' '' 'ConvertFrom-JunosChassisEnvironment' 'pass' "$($Fe.Count) item(s), the same status in both" $null '')) }
    }
    if (& $Need 'LLDP' 'LLDP_BRIEF' 'LLDP brief vs detail' 'ConvertFrom-JunosLldpBrief') {
        $FDict = Split-JunosCaptureSections -RawOutput ([string]$Full.Capture.RawOutput)
        $Blocks = [regex]::Matches([string]$FDict['LLDP'], '(?i)Local Interface\s*:').Count
        $Brief = @(Get-MapperFieldCheckList $Q.LldpBrief)
        $Names = @{}
        foreach ($N in @(@(Get-MapperFieldCheckList $F.Neighbors) + @(Get-MapperFieldCheckList $F.MedNeighbors))) {
            if ($N.LocalPort -and $N.Hostname -and [string]$N.Hostname -ne 'Unknown') { $Names[[string]$N.LocalPort] = [string]$N.Hostname }
        }
        $Diff = @(); $Cut = @()
        foreach ($R in $Brief) {
            if (-not $R.SystemName -or -not $Names.ContainsKey([string]$R.LocalPort)) { continue }
            $Long = $Names[[string]$R.LocalPort]; $Short = [string]$R.SystemName
            if ($Long -eq $Short) { continue }
            if ($Long.StartsWith($Short)) { $Cut += $Short.Length } else { $Diff += "$($R.LocalPort) brief '$Short', detail '$Long'" }
        }
        $D = "brief $($Brief.Count) row(s), detail $Blocks block(s)"
        if ($Cut.Count -gt 0) { $D = "$D; $($Cut.Count) brief name(s) truncated at $((@($Cut | Sort-Object -Unique)) -join '/') characters (prefix of the detail name)" }
        else { $D = "$D; no brief name truncated" }
        if ($Diff.Count -gt 0 -or $Brief.Count -ne $Blocks) {
            if ($Diff.Count -gt 0) { $D = "$D; names differ: $(Format-MapperFieldCheckSample $Diff)" }
            $Rows.Add((New-MapperFieldCheckRow $B 'LLDP brief vs detail' '' 'ConvertFrom-JunosLldpBrief' 'mismatch' $D $null 'LLDP_BRIEF'))
        } else { $Rows.Add((New-MapperFieldCheckRow $B 'LLDP brief vs detail' '' 'ConvertFrom-JunosLldpBrief' 'pass' $D $null '')) }
    }
    return $Rows.ToArray()
}

# The worker's own behaviour, from the full run's capture: @{ Name; Ok; Detail }.
function Get-MapperFieldCheckWorkerChecks {
    param($Full, $Quick)
    $Out = [System.Collections.Generic.List[object]]::new()
    $F = $Full.Node; $Cap = $Full.Capture
    $Raw = ''
    if ($Cap) { $Raw = [string]$Cap.RawOutput }
    $Echoes = @()
    if ($Cap) { $Echoes = @(Get-MapperFieldCheckList $Cap.Echoes) }
    $EchoAt = {
        param([string]$Key)
        foreach ($E in $Echoes) { if ([string]$E.Key -eq $Key) { return [double]$E.At } }
        return $null
    }

    # Commit record -> configuration reuse.
    $C = $F.CommitInfo
    if ($null -ne $C) {
        $Reuse = Test-JunosCommitUnchanged -Previous $C -Current $C
        $Out.Add([ordered]@{ Name = 'Commit record and configuration reuse'; Ok = [bool]$Reuse; Detail = "parsed (newest commit $($C.Time) by $($C.User) via $($C.Via)); the next crawl can reuse the configuration while it is unchanged: $(if ($Reuse) { 'yes' } else { 'no' })" })
    } else {
        $Out.Add([ordered]@{ Name = 'Commit record and configuration reuse'; Ok = $false; Detail = 'not parsed: every crawl downloads the whole configuration again (see the COMMIT section below)' })
    }

    # The second phase, typed after the commit decision.
    if ($Cap -and $Cap.DecideConfig) {
        $Want = @('CONFIG', 'INTERFACES_EXT', 'QUIT')
        $Seen = @(); $Gone = @()
        foreach ($K in $Want) {
            $At = & $EchoAt $K
            if ($null -ne $At) { $Seen += ("{0} at {1:0.0} s" -f $K, $At) } else { $Gone += $K }
        }
        $Why = [string]$Cap.Phase2Reason
        $Ok = ($Gone.Count -eq 0) -and ($Why -eq 'commit record complete')
        $D = "typed $(if ($null -ne $Cap.Phase2At) { '{0:0.0} s' -f [double]$Cap.Phase2At } else { '(never)' }) into the session ($Why); echoed: $(if ($Seen.Count) { $Seen -join ', ' } else { 'nothing' })"
        if ($Gone.Count -gt 0) { $D = "$D; NOT echoed: $($Gone -join ', ')" }
        if ($Why -and $Why -ne 'commit record complete') { $D = "$D; the decision fell back to a timer, so the commit section's end was not recognised" }
        $Out.Add([ordered]@{ Name = 'Second phase (typed ahead after the commit check)'; Ok = $Ok; Detail = $D })
    } else {
        $Out.Add([ordered]@{ Name = 'Second phase (typed ahead after the commit check)'; Ok = $false; Detail = 'not exercised: the full run did not take the two-phase path' })
    }

    # Early LLDP hand-off.
    $Marker = $null
    if ($Raw -match '\{(?<m>(?:master|backup|linecard)[^{}\r\n]*)\}') { $Marker = '{' + $Matches.m + '}' }
    $MarkerText = 'prompts without a {master:N} line'
    if ($Marker) { $MarkerText = "prompts preceded by $Marker" }
    if ($Cap -and $null -ne $Cap.LldpAt) {
        $LldpEcho = & $EchoAt 'LLDP'
        $NextEcho = & $EchoAt 'COMMIT'
        $D = "handed over {0:0.00} s into a {1:0.0} s session" -f [double]$Cap.LldpAt, [double]$F.ScanSeconds
        if ($null -ne $NextEcho) { $D = "$D, {0:0.00} s after the next command's echo arrived" -f ([Math]::Max(0, [double]$Cap.LldpAt - $NextEcho)) }
        if ($null -ne $LldpEcho -and $null -ne $NextEcho) { $D = "$D (the LLDP section took {0:0.00} s)" -f ($NextEcho - $LldpEcho) }
        $D = "$D; $MarkerText"
        if ($Cap.LldpAtEnd) { $Out.Add([ordered]@{ Name = 'Early LLDP hand-off'; Ok = $false; Detail = "only when the session ended - the end of the LLDP section was not recognised while it ran; $MarkerText" }) }
        else { $Out.Add([ordered]@{ Name = 'Early LLDP hand-off'; Ok = $true; Detail = $D }) }
    } else {
        $Out.Add([ordered]@{ Name = 'Early LLDP hand-off'; Ok = $false; Detail = "never happened; $MarkerText" })
    }

    # How the PoE command was echoed.
    $PoeEchoes = @([regex]::Matches($Raw, '(?m)[>#][ \t]*(?<cmd>show[ \t]+poe\b[^\r\n]*)$') | ForEach-Object { "'" + $_.Groups['cmd'].Value.TrimEnd() + "'" })
    $Attempted = @(Get-MapperFieldCheckList $F.SectionsAttempted)
    if ($Attempted -contains 'POE') {
        $Form = 'one echo'
        if ($PoeEchoes.Count -gt 1) { $Form = "$($PoeEchoes.Count) echoes (the line was redrawn)" }
        $Refused = ''
        if ($F.SectionErrors -and $F.SectionErrors.ContainsKey('POE')) { $Refused = "; refused: $($F.SectionErrors['POE'])" }
        $Out.Add([ordered]@{ Name = 'PoE echo'; Ok = $true; Detail = "$Form`: $($PoeEchoes -join ' then ')$Refused; PoE capability $($F.PoeCapability)" })
    } else {
        $Out.Add([ordered]@{ Name = 'PoE echo'; Ok = $false; Detail = "the POE section was not recognised; echo text seen: $(if ($PoeEchoes.Count) { $PoeEchoes -join ', ' } else { 'none' })" })
    }

    foreach ($Pair in @(@('Full batch session', $Full), @('Quick batch session', $Quick))) {
        $N = $Pair[1].Node
        $Ok = ([string]$N.ScanStatus -eq 'Ok')
        $D = "status $($N.ScanStatus), {0} s" -f $N.ScanSeconds
        if ($N.ScanError) { $D = "$D - $($N.ScanError)" }
        $Out.Add([ordered]@{ Name = $Pair[0]; Ok = $Ok; Detail = $D })
    }
    return $Out.ToArray()
}

function Get-MapperFieldCheckFacts {
    param($Full, $Quick)
    $F = $Full.Node
    $Dict = @{}
    if ($Full.Capture) { $Dict = Split-JunosCaptureSections -RawOutput ([string]$Full.Capture.RawOutput) }
    $Model = $null
    $Members = @(Get-MapperFieldCheckList $F.StackMembers)
    $Master = @($Members | Where-Object { $_.IsMaster })
    if ($Master.Count -gt 0 -and $Master[0].Model) { $Model = [string]$Master[0].Model }
    if (-not $Model -and [string]$Dict['VERSION'] -match '(?im)^\s*Model:\s*(?<m>\S+)') { $Model = $Matches.m }
    if (-not $Model -and $Members.Count -gt 0 -and $Members[0].Model) { $Model = [string]$Members[0].Model }
    if (-not $Model) { $Model = 'Unknown' }
    return [ordered]@{
        Hostname = [string]$F.Hostname; IP = [string]$F.DeviceIP; Model = $Model; JunosVersion = [string]$F.JunosVersion
        Members = @($Members | ForEach-Object { "fpc$($_.FPC) $($_.Model) $($_.Status) $($_.Role) Junos $(if ($_.JunosVersion) { $_.JunosVersion } else { '?' })" })
        FullSeconds = $F.ScanSeconds; QuickSeconds = $Quick.Node.ScanSeconds
    }
}

# Everything the report says, from the two worker results.
function Get-MapperFieldCheckAnalysis {
    param([Parameter(Mandatory = $true)]$Full, [Parameter(Mandatory = $true)]$Quick)
    $Rows = @(@(Get-MapperFieldCheckSectionRows -Batch 'full' -Result $Full) + @(Get-MapperFieldCheckSectionRows -Batch 'quick' -Result $Quick -Quick) + @(Get-MapperFieldCheckCrossRows -Full $Full -Quick $Quick))
    $Checks = @(Get-MapperFieldCheckWorkerChecks -Full $Full -Quick $Quick)
    $Counts = [ordered]@{ pass = 0; empty = 0; mismatch = 0; missing = 0 }
    foreach ($R in $Rows) { $Counts[$R.Verdict] = [int]$Counts[$R.Verdict] + 1 }
    $BadChecks = @($Checks | Where-Object { -not $_.Ok })
    $Findings = ($Rows.Count - $Counts.pass) + $BadChecks.Count
    return [ordered]@{ Facts = (Get-MapperFieldCheckFacts -Full $Full -Quick $Quick); Rows = $Rows; Checks = $Checks; Counts = $Counts; Findings = $Findings
        Full = $Full; Quick = $Quick }
}

function ConvertTo-MapperFieldCheckCell {
    param($Value)
    return ([string]$Value -replace '\|', '\|' -replace '[\r\n]+', ' ')
}

# Secrets out of any raw text that goes into a report: the login's password, config secret values and hashes.
function Protect-MapperFieldCheckText {
    param([string]$Text, [string[]]$Secrets)
    $T = Protect-AgentConfigText $Text
    foreach ($S in @($Secrets | Where-Object { $_ -and ([string]$_).Length -ge 4 } | Sort-Object -Property Length -Descending)) { $T = $T.Replace([string]$S, '<REDACTED>') }
    return $T
}

# The report as Markdown. The raw text of every section that needs attention is included (never the
# configuration), secrets redacted.
function Format-MapperFieldCheckMarkdown {
    param([Parameter(Mandatory = $true)]$Analysis, [string[]]$Secrets, [string]$Generated)
    $Nl = "`n"
    $Fa = $Analysis.Facts
    $Sb = [System.Text.StringBuilder]::new()
    [void]$Sb.Append("# Field check: $($Fa.Hostname) ($($Fa.IP))$Nl$Nl")
    [void]$Sb.Append("Written $Generated by PS_NetworkMapper ``fieldcheck``. Read-only: the switch was sent only ``show`` commands, ``set cli screen-length 0`` / ``set cli screen-width 0`` (this session's terminal only) and ``quit``; nothing entered configuration mode.$Nl$Nl")
    [void]$Sb.Append("For an AI assistant: each row below is one parser run against this real switch. Rows that are not ``pass`` have their raw section text at the end; fix the parser in ``lib/JunosParsers.ps1`` (or the worker, ``lib/Get-JunosNodeData.ps1``) so the text is read, and add the text as a test fixture in ``Run-Tests.ps1``.$Nl$Nl")
    [void]$Sb.Append("## Summary$Nl$Nl")
    $C = $Analysis.Counts
    if ($Analysis.Findings -eq 0) { [void]$Sb.Append("- Result: everything passed$Nl") } else { [void]$Sb.Append("- Result: $($Analysis.Findings) finding(s)$Nl") }
    [void]$Sb.Append("- Switch: $($Fa.Model), Junos $($Fa.JunosVersion)$Nl")
    foreach ($M in @($Fa.Members)) { [void]$Sb.Append("  - $M$Nl") }
    [void]$Sb.Append("- Sessions: full batch $($Fa.FullSeconds) s, quick batch $($Fa.QuickSeconds) s$Nl")
    [void]$Sb.Append("- Sections: $($C.pass) pass, $($C.empty) empty, $($C.mismatch) mismatch, $($C.missing) missing$Nl$Nl")

    [void]$Sb.Append("## Parsers and sections$Nl$Nl")
    [void]$Sb.Append("pass = parsed with plausible counts; empty = captured (or refused) but nothing read; mismatch = two readings disagree (quick vs full, or the parser vs the raw text); missing = never echoed back.$Nl$Nl")
    [void]$Sb.Append("| Batch | Section | Command | Parser | Verdict | Detail | Seconds |$Nl|---|---|---|---|---|---|---|$Nl")
    foreach ($R in $Analysis.Rows) {
        $Sec = ''
        if ($null -ne $R.Seconds) { $Sec = [string]$R.Seconds }
        $Cmd = ''
        if ($R.Command) { $Cmd = '`' + $R.Command + '`' }
        [void]$Sb.Append("| $($R.Batch) | $($R.Section) | $(ConvertTo-MapperFieldCheckCell $Cmd) | $($R.Parser) | **$($R.Verdict)** | $(ConvertTo-MapperFieldCheckCell $R.Detail) | $Sec |$Nl")
    }
    [void]$Sb.Append("$Nl## Worker behaviour$Nl$Nl| Check | Result | Detail |$Nl|---|---|---|$Nl")
    foreach ($K in $Analysis.Checks) {
        $Res = 'ok'
        if (-not $K.Ok) { $Res = '**finding**' }
        [void]$Sb.Append("| $($K.Name) | $Res | $(ConvertTo-MapperFieldCheckCell $K.Detail) |$Nl")
    }

    [void]$Sb.Append("$Nl## Section timings (seconds)$Nl$Nl| Section | Full | Quick |$Nl|---|---|---|$Nl")
    $FS = $Analysis.Full.Node.SectionSeconds; $QS = $Analysis.Quick.Node.SectionSeconds
    if ($null -eq $FS) { $FS = @{} }
    if ($null -eq $QS) { $QS = @{} }
    $Order = @(@(Get-MapperFieldCheckSectionOrder) + @('LLDP_BRIEF'))
    foreach ($K in $Order) {
        if (-not $FS.ContainsKey($K) -and -not $QS.ContainsKey($K)) { continue }
        $A = ''; $B = ''
        if ($FS.ContainsKey($K)) { $A = [string]$FS[$K] }
        if ($QS.ContainsKey($K)) { $B = [string]$QS[$K] }
        [void]$Sb.Append("| $K | $A | $B |$Nl")
    }

    # Raw text: each section once per batch, configuration never.
    $Need = [System.Collections.Generic.List[string]]::new()
    foreach ($R in $Analysis.Rows) {
        if ($R.Verdict -eq 'pass' -or -not $R.RawKey) { continue }
        $Batches = @($R.Batch)
        if ($R.Batch -eq 'quick vs full') {
            $Batches = @('quick', 'full')
            if ($R.RawKey -eq 'LLDP_BRIEF') { $Need.Add('full|LLDP') }
        }
        foreach ($Bt in $Batches) { $Id = "$Bt|$($R.RawKey)"; if (-not $Need.Contains($Id)) { $Need.Add($Id) } }
    }
    $Raws = @{
        full  = Split-JunosCaptureSections -RawOutput ([string]$Analysis.Full.Capture.RawOutput)
        quick = Split-JunosCaptureSections -RawOutput ([string]$Analysis.Quick.Capture.RawOutput)
    }
    [void]$Sb.Append("$Nl## Raw text of the sections that need attention$Nl$Nl")
    if ($Need.Count -eq 0) { [void]$Sb.Append("None: every section passed.$Nl") }
    foreach ($Id in $Need) {
        $Bt, $Key = $Id -split '\|', 2
        $Dict = $Raws[$Bt]
        [void]$Sb.Append("### $Bt`: $Key$Nl$Nl")
        if ($Key -eq 'CONFIG') { [void]$Sb.Append("(The configuration text is never included.)$Nl$Nl"); continue }
        if (-not $Dict.ContainsKey($Key)) { [void]$Sb.Append("(Not captured: the section was never echoed. The end of the session is below.)$Nl$Nl")
            $Cap = $Analysis[$(if ($Bt -eq 'full') { 'Full' } else { 'Quick' })].Capture
            $Tail = [string]$Cap.RawOutput
            # The session's last lines show where it stopped; a configuration in them is cut out.
            $Tail = $Tail -replace '(?ms)(show\s+configuration\s*\|\s*display\s+set[^\n]*\n).*?(?=\n\S+@\S+[>#]|\z)', '$1[configuration not included]'
            $TailLines = @($Tail -split "`n")
            $Tail = (@($TailLines | Select-Object -Last 15) -join "`n")
            [void]$Sb.Append('```text' + $Nl + (Protect-MapperFieldCheckText -Text $Tail -Secrets $Secrets).TrimEnd() + $Nl + '```' + $Nl + $Nl)
            continue
        }
        $Body = ([string]$Dict[$Key]).TrimEnd()
        $Lines = @($Body -split "`n")
        if ($Lines.Count -gt 400) { $Body = (@($Lines | Select-Object -First 400) -join "`n") + "`n... ($($Lines.Count - 400) more line(s) cut)" }
        if ([string]::IsNullOrWhiteSpace($Body)) { $Body = '(printed nothing)' }
        [void]$Sb.Append('```text' + $Nl + (Protect-MapperFieldCheckText -Text $Body -Secrets $Secrets) + $Nl + '```' + $Nl + $Nl)
    }

    foreach ($Pair in @(@('full', $Analysis.Full), @('quick', $Analysis.Quick))) {
        $L = @(Get-MapperFieldCheckList $Pair[1].Logs)
        if ($L.Count -eq 0) { continue }
        [void]$Sb.Append("## Worker log ($($Pair[0]) batch)$Nl$Nl" + '```text' + $Nl)
        foreach ($Line in $L) { [void]$Sb.Append((Protect-MapperFieldCheckText -Text ([string]$Line) -Secrets $Secrets) + $Nl) }
        [void]$Sb.Append('```' + $Nl + $Nl)
    }
    return $Sb.ToString()
}

function ConvertTo-MapperFieldCheckFileName {
    param([string]$Name)
    $N = ([string]$Name) -replace '[^A-Za-z0-9._-]', '_'
    if (-not $N -or $N -eq 'Unknown') { $N = 'switch' }
    return $N
}

# Both files: the plain report and the anonymized copy (written only when its leak check is clean).
# Returns @{ ReportPath; AnonymizedPath; LeakFindings }.
function Write-MapperFieldCheckReport {
    param([Parameter(Mandatory = $true)]$Analysis, [Parameter(Mandatory = $true)][string]$Directory, [string]$Username, [string]$Password, [datetime]$Now = (Get-Date))
    $Ci = [System.Globalization.CultureInfo]::InvariantCulture
    $Stamp = $Now.ToString('yyyy-MM-dd_HHmmss', $Ci)
    $Secrets = @($Password)
    $Text = Format-MapperFieldCheckMarkdown -Analysis $Analysis -Secrets $Secrets -Generated ($Now.ToString('yyyy-MM-dd HH:mm:ss', $Ci))
    if (-not (Test-Path -LiteralPath $Directory)) { New-Item -ItemType Directory -Path $Directory -Force | Out-Null }
    $Host1 = ConvertTo-MapperFieldCheckFileName ([string]$Analysis.Facts.Hostname)
    if ($Host1 -eq 'switch') { $Host1 = ConvertTo-MapperFieldCheckFileName ([string]$Analysis.Facts.IP) }
    $Utf8 = New-Object System.Text.UTF8Encoding($false)
    $Plain = Join-Path $Directory "FieldCheck_$($Host1)_$Stamp.md"
    [System.IO.File]::WriteAllText((Resolve-PathForDotNetIo -Path $Plain), $Text, $Utf8)

    $Map = New-LogPseudonymMap
    $Nodes = @($Analysis.Full.Node, $Analysis.Quick.Node)
    $Users = @()
    if ($Username) { $Users = @($Username) }
    Register-LogAnonymizerSeed -Map $Map -Topology $Nodes -Usernames $Users -Options @{ SecretValues = $Secrets }
    $Opt = @{ SecretValues = $Secrets }
    $Anon = ConvertTo-AnonymizedText -Text $Text -Map $Map -Options $Opt
    $AnonHost = ConvertTo-MapperFieldCheckFileName (ConvertTo-AnonymizedText -Text ([string]$Analysis.Facts.Hostname) -Map $Map -Options $Opt)
    if ($AnonHost -eq 'switch' -or $AnonHost -eq $Host1) { $AnonHost = 'switch' }
    $Leaks = Test-AnonymizedOutput -Map $Map -Texts @{ 'fieldcheck.md' = $Anon } -SecretValues $Secrets
    $AnonPath = $null
    if ([int]$Leaks.Total -eq 0) {
        $AnonPath = Join-Path $Directory "FieldCheck_$($AnonHost)_$($Stamp)_anonymized.md"
        [System.IO.File]::WriteAllText((Resolve-PathForDotNetIo -Path $AnonPath), $Anon, $Utf8)
    }
    return @{ ReportPath = $Plain; AnonymizedPath = $AnonPath; LeakFindings = $Leaks }
}

# A short plain-language summary for the console.
function Write-MapperFieldCheckSummary {
    param($Analysis, $Files)
    $Fa = $Analysis.Facts; $C = $Analysis.Counts
    Write-Host ''
    Write-Host "Field check of $($Fa.Hostname) ($($Fa.IP)): $($Fa.Model), Junos $($Fa.JunosVersion)." -ForegroundColor Cyan
    $Total = @($Analysis.Rows).Count
    $Color = 'Green'
    if ($Analysis.Findings -gt 0) { $Color = 'Yellow' }
    Write-Host "  $($C.pass) of $Total parser checks passed ($($C.empty) empty, $($C.mismatch) mismatch, $($C.missing) missing)." -ForegroundColor $Color
    foreach ($R in @($Analysis.Rows | Where-Object { $_.Verdict -ne 'pass' })) { Write-Host "  - $($R.Batch) $($R.Section): $($R.Verdict) - $($R.Detail)" -ForegroundColor Yellow }
    foreach ($K in @($Analysis.Checks)) {
        if ($K.Ok) { Write-Host "  $($K.Name): ok" -ForegroundColor DarkGray } else { Write-Host "  - $($K.Name): $($K.Detail)" -ForegroundColor Yellow }
    }
    if ($Analysis.Findings -eq 0) { Write-Host '  Everything passed: the parsers read this switch correctly.' -ForegroundColor Green }
    else { Write-Host "  $($Analysis.Findings) finding(s). Share the anonymized report with your AI assistant so it can fix the parsers." -ForegroundColor Yellow }
    Write-Host "  Report (keep it here, it names your switch): $($Files.ReportPath)" -ForegroundColor DarkGray
    if ($Files.AnonymizedPath) { Write-Host "  Upload this file to the AI assistant: $($Files.AnonymizedPath)" -ForegroundColor Green }
    else { Write-Host "  The anonymized copy was NOT written: its leak check found $($Files.LeakFindings.Total) value(s) that were not anonymized. Do not upload the report; review it first." -ForegroundColor Red }
}

# The whole check. Never throws: returns @{ ExitCode; Error; Analysis; ReportPath; AnonymizedPath }.
# ExitCode 0 everything passed, 1 findings, 2 login or configuration error (nothing checked).
# -SshExe / -SshPrefixArgs: tests only (a fake ssh), passed through to the worker.
function Invoke-MapperFieldCheck {
    param(
        [string]$IP, [string]$Username, [string]$Password, [string[]]$AllowedScopes,
        [string]$WorkerPath, [string]$SnapshotDir, [string]$DebugLogPath,
        [string]$SshExe, [string[]]$SshPrefixArgs
    )
    $Out = @{ ExitCode = $script:FieldCheckExit.ConfigError; Error = $null; Analysis = $null; ReportPath = $null; AnonymizedPath = $null }
    try {
        $IP = ([string]$IP).Trim()
        if ($IP -notmatch '^\d{1,3}(?:\.\d{1,3}){3}$') { throw "fieldcheck needs a switch's IPv4 address (got '$IP'), e.g. fieldcheck 10.20.0.5" }
        if ([string]::IsNullOrWhiteSpace($Username) -or [string]::IsNullOrEmpty($Password)) { throw "No Juniper login is saved. Enter the username and password in the viewer's Settings tab and save, then run the field check again." }
        if (@($AllowedScopes | Where-Object { $_ }).Count -eq 0) { throw "No Allowed Scopes are set, so no switch may be contacted. Add your management prefixes in the viewer's Settings tab." }
        if (-not (Test-JunosChangeIpInScope -IP $IP -AllowedScopes @($AllowedScopes))) { throw "$IP is outside the Allowed Scopes ($(@($AllowedScopes) -join ', ')). Check the address, or add its prefix in the viewer's Settings tab." }
        if (-not $WorkerPath) { $WorkerPath = Join-Path $PSScriptRoot 'Get-JunosNodeData.ps1' }
        if (-not (Test-Path -LiteralPath $WorkerPath -PathType Leaf)) { throw "$WorkerPath is missing. Copy the complete lib folder next to Start-NetworkMapper.ps1." }
        if (-not $SnapshotDir) { throw 'No Network_Maps folder is known to write the report to.' }
        Assert-MapperFieldCheckReadOnly

        $Base = @{ TargetIP = $IP; Username = $Username; Password = $Password; FieldCheck = $true }
        if ($DebugLogPath) { $Base.DebugLogPath = $DebugLogPath }
        if ($SshExe) { $Base.SshExe = $SshExe; $Base.SshPrefixArgs = @($SshPrefixArgs) }
        # A record that never matches: the worker waits for "show system commit", decides, then types
        # the rest - the path a warm recrawl takes - and still fetches the configuration.
        $FullArgs = @{}
        foreach ($K in $Base.Keys) { $FullArgs[$K] = $Base[$K] }
        $FullArgs.PreviousConfig = @{ Commit = @{ Time = 'field-check'; User = 'field-check'; Via = 'field-check' }; Configuration = 'field check: never reused' }
        $FullArgs.EarlyNeighborSink = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()

        Write-Host "Field check of $IP - read-only, with the saved login. Full batch (up to 120 s)..." -ForegroundColor Cyan
        $Full = & $WorkerPath @FullArgs
        if ($null -eq $Full -or $null -eq $Full.Node) { throw 'The worker returned nothing for the full batch.' }
        if (@(Get-MapperFieldCheckList $Full.Node.SectionsAttempted).Count -eq 0) {
            throw "Could not log in to $IP or read anything ($($Full.Node.ScanStatus)): $($Full.Node.ScanError)"
        }
        Write-Host "Quick batch (up to 40 s)..." -ForegroundColor Cyan
        $QuickArgs = @{ Quick = $true }
        foreach ($K in $Base.Keys) { $QuickArgs[$K] = $Base[$K] }
        $Quick = & $WorkerPath @QuickArgs
        if ($null -eq $Quick -or $null -eq $Quick.Node) { throw 'The worker returned nothing for the quick batch.' }

        $Out.ExitCode = $script:FieldCheckExit.Findings
        $Analysis = Get-MapperFieldCheckAnalysis -Full $Full -Quick $Quick
        $Out.Analysis = $Analysis
        $Files = Write-MapperFieldCheckReport -Analysis $Analysis -Directory $SnapshotDir -Username $Username -Password $Password
        $Out.ReportPath = $Files.ReportPath
        $Out.AnonymizedPath = $Files.AnonymizedPath
        Write-MapperFieldCheckSummary -Analysis $Analysis -Files $Files
        if ($Analysis.Findings -eq 0 -and $Files.AnonymizedPath) { $Out.ExitCode = $script:FieldCheckExit.Ok }
    } catch {
        $Msg = Protect-MapperFieldCheckText -Text ([string]$_.Exception.Message) -Secrets @($Password)
        $Out.Error = $Msg
        if ($Out.ExitCode -eq $script:FieldCheckExit.ConfigError) { Write-Host "Field check: nothing was checked. $Msg" -ForegroundColor Red }
        else { Write-Host "Field check failed: $Msg" -ForegroundColor Red }
    }
    return $Out
}

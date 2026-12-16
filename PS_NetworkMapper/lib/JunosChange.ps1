# Switch changes from the server console: `change` stages Junos lines per device, `plan` shows them,
# `discard` drops them, `apply` prints a review and (after the operator TYPES yes - see the approval
# state machine in lib\WebServer.ps1) runs them over SSH, `changes` lists the audit log.
#
# Off unless Start-NetworkMapper.ps1 was started with -EnableChanges, and console-only: there is no
# HTTP route to any of this (a test asserts it). The typed text is never executed as PowerShell: the
# console parser (lib\AgentExport.ps1) accepts literal values only, and the Junos lines are sent to
# the switch CLI as text, one at a time, through lib\JunosCliSession.ps1.
#
# Safety model:
#   - Config statements (set/delete/...) are wrapped by the tool: configure exclusive, the lines,
#     show | compare, commit check, commit confirmed N, then a FRESH ssh login confirms the commit.
#     If that login fails the change is not confirmed and Junos rolls it back by itself after N min.
#   - Operational commands run as given and are NOT reversible; the review says so and shows the
#     -Rollback note the AI was told to supply.
#   - Lines that would take over the session flow (configure, commit, rollback, exit, edit, load...)
#     are refused at staging time, and so is anything not spelled out in full (Junos expands "comm"
#     to commit), so classification and risk warnings always see the real command.
#   - -Device must match exactly one switch exactly; after login the prompt must name that switch.
#   - A config statement that prints anything fails the change before commit. A commit that does not
#     report "commit complete" is checked in `show system commit` from a fresh login before anything
#     is logged; the confirm requires THIS change pending in entry 0, and is verified afterwards.
#   - Devices run one at a time; the first failure stops the rest.
#   - Every device gets a 'started' line in ChangeLog\changes.jsonl (append-only) before anything is
#     sent, and its result as soon as it is done; AgentDumps\change_<id>.json is written at the end.
#     Passwords are never printed or logged; device output and logged commands are redacted with
#     Protect-AgentConfigText.
#
# Dot-sourced by lib\AgentExport.ps1. Must run on Windows PowerShell 5.1 and pwsh 7.

. (Join-Path $PSScriptRoot "JunosCliSession.ps1")

$script:JunosChangeConfigVerbs = @('set', 'delete', 'deactivate', 'activate', 'insert', 'rename', 'annotate', 'copy', 'replace', 'protect', 'unprotect', 'wildcard')
# Junos accepts any unambiguous PREFIX of a keyword ("conf", "del", "req sys reb"), so a deny-list of
# whole words is bypassed by abbreviations. The tool therefore accepts FULL keywords only, from these
# allow-lists, and refuses everything else with a request to spell the command out.
$script:JunosChangeOpVerbs = @('show', 'clear', 'request', 'restart', 'ping', 'traceroute', 'test')
# The second word of a configuration statement: a top-level hierarchy, spelled out.
$script:JunosChangeConfigHierarchies = @('access', 'access-profile', 'accounting-options', 'applications', 'apply-groups', 'bridge-domains', 'chassis', 'class-of-service',
    'ethernet-switching-options', 'event-options', 'firewall', 'forwarding-options', 'groups', 'interfaces', 'multi-chassis', 'poe', 'policy-options', 'protocols',
    'routing-instances', 'routing-options', 'security', 'services', 'snmp', 'switch-options', 'system', 'virtual-chassis', 'vlans')
# The second word of `request`, spelled out.
$script:JunosChangeRequestAreas = @('system', 'chassis', 'support', 'virtual-chassis', 'security', 'dot1x', 'ethernet-switching', 'poe', 'routing-engine', 'interface')
# Words that take over the session flow (the tool configures, commits, exits by itself).
$script:JunosChangeFlowWords = @('configure', 'commit', 'rollback', 'exit', 'quit', 'top', 'up', 'edit', 'load', 'run', 'start', 'save', 'status', 'help')
# `request system <word>` actions that take the switch out of service: spelled out or refused.
$script:JunosChangeRequestSystemRisky = @('reboot', 'halt', 'power-off', 'power-cycle', 'zeroize', 'software', 'snapshot')
$script:JunosChangeEnableHint = "Switch changes are turned off. To stage and apply changes, stop the server (Ctrl+C) and start it again with: .\Start-NetworkMapper.ps1 -EnableChanges - see 'Applying changes suggested by an AI assistant' in the README."

# A change result status in plain words, for the console. The status names themselves are data
# (changes.jsonl, change_<id>.json) and do not change.
function Get-JunosChangeStatusText {
    param([string]$Status)
    switch ($Status) {
        'applied-confirmed' { return 'done: committed, and confirmed after a fresh login' }
        'applied' { return 'done' }
        'applied-pending-auto-rollback' { return 'committed but NOT confirmed: Junos will undo it by itself' }
        'unknown-check-switch' { return "result unknown: check 'show system commit' on the switch" }
        'failed' { return 'failed' }
        'not-attempted' { return 'not attempted (an earlier switch failed)' }
        default { return $Status }
    }
}
$script:JunosChangeDefaultConfirmMinutes = 5
$script:JunosChangeMinConfirmMinutes = 3
$script:JunosChangeApprovalTimeoutSec = 300

# ------------------------------------------------------------------------------------------------
# Classification
# ------------------------------------------------------------------------------------------------

# The keywords in -Words that -Word is a proper prefix of: 'del' -> delete, 'conf' -> configure.
function Get-JunosChangeKeywordPrefix {
    param([string]$Word, [string[]]$Words)
    if (-not $Word) { return @() }
    return @($Words | Where-Object { $_.Length -gt $Word.Length -and $_.StartsWith($Word, [System.StringComparison]::OrdinalIgnoreCase) })
}

# One Junos line -> @{ Class = 'config'|'operational'; Line; Error }. Error is set for lines the tool
# refuses (it owns the configure/commit flow, or the line is not spelled out) - and then the whole
# `change` stages nothing. Only FULL keywords from the allow-lists above are accepted: Junos would
# expand "del" to delete or "comm" to commit, which would slip past the classification, the
# configure exclusive / commit confirmed wrapper and the high-risk warnings.
function Get-JunosChangeLineClass {
    param([AllowNull()][AllowEmptyString()][string]$Line)
    $Out = @{ Class = $null; Line = $null; Error = $null }
    if ($null -eq $Line) { $Line = '' }
    if ($Line -match '[\r\n]') { $Out.Error = 'multi-line input is not allowed: give each Junos line as its own quoted item in the -Command list'; return $Out }
    if ($Line -match '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]') { $Out.Error = 'control characters are not allowed in a Junos line'; return $Out }
    $T = $Line.Trim()
    if (-not $T) { $Out.Error = 'an empty Junos line'; return $Out }
    if ($T.Length -gt 1024) { $Out.Error = 'a Junos line longer than 1024 characters'; return $Out }
    $Out.Line = $T
    $Words = @($T -split '\s+')
    $First = $Words[0].ToLowerInvariant()
    $Second = if ($Words.Count -gt 1) { $Words[1].ToLowerInvariant() } else { '' }
    $Third = if ($Words.Count -gt 2) { $Words[2].ToLowerInvariant() } else { '' }
    $Spell = 'Spell Junos commands out in full: Junos accepts abbreviations, this tool does not, so that it can classify and check every line.'
    $FlowError = "lines are not allowed: the tool enters configuration mode, compares, checks, commits (with automatic rollback) and exits by itself. Give only the set/delete/... statements, or the operational command."
    if ($First -eq 'run') { $Out.Error = "'run' is not needed: give the operational command itself (it runs in operational mode)."; return $Out }
    if ($First -eq 'start') { $Out.Error = "'start' (shell) is interactive and not supported here; use Connect from the viewer for manual work."; return $Out }
    if ($script:JunosChangeFlowWords -contains $First) { $Out.Error = "'$First' $FlowError"; return $Out }
    $IsConfig = $script:JunosChangeConfigVerbs -contains $First
    $IsOp = $script:JunosChangeOpVerbs -contains $First
    if (-not $IsConfig -and -not $IsOp) {
        $Flow = @(Get-JunosChangeKeywordPrefix -Word $First -Words $script:JunosChangeFlowWords)
        $Verb = @(Get-JunosChangeKeywordPrefix -Word $First -Words (@($script:JunosChangeConfigVerbs) + @($script:JunosChangeOpVerbs)))
        if ($Flow.Count -gt 0) { $Out.Error = "'$First' is an abbreviation of '$($Flow -join "' / '")', and '$($Flow[0])' $FlowError"; return $Out }
        if ($Verb.Count -gt 0) { $Out.Error = "'$First' looks like an abbreviated '$($Verb -join "' / '")'. $Spell"; return $Out }
        $Out.Error = "'$First' is not a supported command. A line must start with a full keyword: $($script:JunosChangeConfigVerbs -join ', ') (configuration) or $($script:JunosChangeOpVerbs -join ', ') (operational). $Spell"
        return $Out
    }
    if ($T -match '(?i)\bplain-text-password\b') { $Out.Error = "'plain-text-password' prompts interactively; use 'encrypted-password' with a hash, or make that change by hand."; return $Out }
    if ($IsConfig) {
        if ($First -eq 'set' -and $Second -match '^(cli|date)$') { $Out.Error = "'set $Second' is an operational CLI setting the tool manages (or should not change) - not allowed."; return $Out }
        if ($First -eq 'replace' -and $Second -ne 'pattern') { $Out.Error = "only 'replace pattern ...' is a configuration statement; '$T' is not supported."; return $Out }
        $Hier = $Second
        if ($First -eq 'replace') { $Hier = $null }
        elseif ($First -eq 'wildcard') {
            if ($Second -ne 'delete') { $Out.Error = "only 'wildcard delete <hierarchy> ...' is supported; '$T' is not. $Spell"; return $Out }
            $Hier = $Third
        }
        if ($null -ne $Hier) {
            if (-not $Hier) { $Out.Error = "'$T' names no hierarchy: it would act on the whole configuration. Give the full statement ('$First interfaces ge-0/0/1 ...')."; return $Out }
            if ($script:JunosChangeConfigHierarchies -notcontains $Hier) {
                $Ab = @(Get-JunosChangeKeywordPrefix -Word $Hier -Words $script:JunosChangeConfigHierarchies)
                if ($Ab.Count -gt 0) { $Out.Error = "'$Hier' looks like an abbreviated '$($Ab -join "' / '")'. $Spell"; return $Out }
                $Out.Error = "'$Hier' is not a configuration hierarchy this tool accepts (spelled out in full: $($script:JunosChangeConfigHierarchies -join ', '))."
                return $Out
            }
        }
        $Out.Class = 'config'
        return $Out
    }
    if ($First -eq 'request') {
        if ($script:JunosChangeRequestAreas -notcontains $Second) {
            $Ab = @(Get-JunosChangeKeywordPrefix -Word $Second -Words $script:JunosChangeRequestAreas)
            if ($Ab.Count -gt 0) { $Out.Error = "'request $Second' looks like an abbreviated 'request $($Ab -join "' / 'request ")'. $Spell"; return $Out }
            $Out.Error = "'request $Second' is not supported (spelled out in full: request $($script:JunosChangeRequestAreas -join ', request '))."
            return $Out
        }
        if ($Second -eq 'system' -and $Third -and $script:JunosChangeRequestSystemRisky -notcontains $Third) {
            $Ab = @(Get-JunosChangeKeywordPrefix -Word $Third -Words $script:JunosChangeRequestSystemRisky)
            if ($Ab.Count -gt 0) { $Out.Error = "'request system $Third' looks like an abbreviated 'request system $($Ab -join "' / 'request system ")'. $Spell"; return $Out }
        }
    }
    $Out.Class = 'operational'
    return $Out
}

# The comment the commit carries in `show system commit`: "psnm <id>: <purpose>", quotes, backslashes
# and anything outside printable ASCII removed, so it can never close the quoted CLI argument.
function Get-JunosChangeCommitComment {
    param([string]$ChangeId, [string[]]$Purposes, [string]$Suffix)
    $P = (@($Purposes | Where-Object { $_ }) -join ' / ')
    $P = [regex]::Replace($P, '[^\x20-\x7e]', ' ')
    $P = $P -replace '["\\;|?]', '' -replace '\s+', ' '
    $P = $P.Trim()
    if ($P.Length -gt 60) { $P = $P.Substring(0, 57).TrimEnd() + '...' }
    $Text = "psnm $ChangeId"
    if ($Suffix) { $Text = "$Text $Suffix" } elseif ($P) { $Text = "${Text}: $P" }
    return '"' + $Text + '"'
}

# The answer that approves one apply: "yes-" + the change id's random suffix (7f3a). A canned or pasted
# "yes" cannot match it, because the suffix exists only once the review is printed.
function Get-JunosChangeApprovalToken {
    param([string]$ChangeId)
    $M = [regex]::Match([string]$ChangeId, '([0-9a-f]{4})$')
    if ($M.Success) { return 'yes-' + $M.Groups[1].Value }
    $Bytes = New-Object byte[] 2
    $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $Rng.GetBytes($Bytes) } finally { $Rng.Dispose() }
    return ('yes-{0:x2}{1:x2}' -f $Bytes[0], $Bytes[1])
}

function New-JunosChangeId {
    $Bytes = New-Object byte[] 2
    $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $Rng.GetBytes($Bytes) } finally { $Rng.Dispose() }
    return ('{0}-{1:x2}{2:x2}' -f ([DateTime]::Now.ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)), $Bytes[0], $Bytes[1])
}

# ------------------------------------------------------------------------------------------------
# Plan store (lives in server memory; the console session hands it in)
# ------------------------------------------------------------------------------------------------

function New-JunosChangeStore {
    return @{ Entries = ([System.Collections.Generic.List[object]]::new()); NextEntry = 1; Version = 0; IndexCache = $null }
}

function Test-JunosChangeIpInScope {
    param([string]$IP, [string[]]$AllowedScopes)
    if (Get-Command -Name Test-IpInAllowedScopes -ErrorAction SilentlyContinue) { return [bool](Test-IpInAllowedScopes -IP $IP -AllowedScopes $AllowedScopes) }
    if ([string]::IsNullOrEmpty($IP)) { return $false }
    foreach ($Scope in @($AllowedScopes)) {
        $S = ([string]$Scope).TrimEnd('.')
        if ($S -and ($IP -eq $S -or $IP.StartsWith("$S."))) { return $true }
    }
    return $false
}

# The newest snapshot's fleet index, cached on the store per file + write time.
function Get-JunosChangeFleetIndex {
    param([hashtable]$Session, [hashtable]$Store)
    $Dir = [string]$Session.SnapshotDir
    if (-not $Dir) { throw 'No snapshot folder is known, so devices cannot be resolved. Run a scan first.' }
    $Dir = Resolve-AgentUserPath $Dir
    $Newest = @(Get-AgentSnapshotFiles -SnapshotDir $Dir) | Select-Object -First 1
    if (-not $Newest) { throw "No snapshots in $Dir. Run a scan first: devices are resolved against the newest snapshot." }
    $Key = "$($Newest.FullName)|$($Newest.LastWriteTimeUtc.Ticks)"
    if ($Store -and $Store.IndexCache -and $Store.IndexCache.Key -eq $Key) { return $Store.IndexCache }
    $Snap = Read-AgentSnapshotFile -Path $Newest.FullName
    $Locations = @()
    if ($null -ne $Session.Locations) { $Locations = @(ConvertTo-AgentLocationList $Session.Locations) }
    $Index = New-AgentFleetIndex -Topology $Snap.Topology -Locations $Locations
    $Cache = @{ Key = $Key; Index = $Index; SnapshotFile = $Newest.Name; ScanTimestamp = $Snap.ScanTimestamp }
    if ($Store) { $Store.IndexCache = $Cache }
    return $Cache
}

# Exact match only (Find-AgentDeviceExact: IP / any interface address, hostname, short name, serial;
# no substring or wildcard), and exactly one switch: a duplicate hostname or a shared address is an
# error listing the candidates, never "the first one".
function Resolve-JunosChangeDevice {
    param($Index, [string]$Query)
    $Q = $Query.Trim()
    if (-not $Q) { throw 'An empty -Device value.' }
    if ($Q -match '[\*\?]') { throw "-Device '$Q': wildcards are not allowed for changes. Name each switch (comma list for several)." }
    $Hits = @(Find-AgentDeviceExact -Index $Index -Query $Q)
    if ($Hits.Count -eq 0) { throw "-Device '$Q' does not match any switch in the newest snapshot exactly (hostname, short name, serial or IP; partial names are not accepted for changes)." }
    if ($Hits.Count -gt 1) {
        $Names = @($Hits | Select-Object -First 8 | ForEach-Object { "$($_.Name) ($($_.IP))" }) -join ', '
        throw "-Device '$Q' is ambiguous: it matches $($Hits.Count) switches exactly ($Names). Use a name or IP that only one of them has."
    }
    $D = $Hits[0]
    if (-not (Test-AgentIPv4 ([string]$D.IP))) { throw "-Device '$Q' ($($D.Name)) has no management IPv4 address in the snapshot." }
    return $D
}

# Stages one `change` line. All-or-nothing: any refused line or unresolved device throws and nothing
# is added. Returns the new entries.
function Add-JunosChangeEntry {
    param(
        [Parameter(Mandatory = $true)][hashtable]$Store,
        [Parameter(Mandatory = $true)]$Index,
        [string[]]$Device, [string]$Purpose, [string[]]$Command, [string]$Rollback,
        $ConfirmMinutes, [string[]]$AllowedScopes
    )
    if (-not $Device -or @($Device).Count -eq 0) { throw 'change needs -Device <name|IP>[,...].' }
    if ([string]::IsNullOrWhiteSpace($Purpose)) { throw 'change needs -Purpose "<why this change is made>".' }
    if ($Purpose -match '[\x00-\x1f\x7f]') { throw '-Purpose cannot contain control characters or line breaks.' }
    if ($Purpose.Length -gt 300) { throw '-Purpose is limited to 300 characters.' }
    if ($Rollback -and $Rollback -match '[\x00-\x1f\x7f]') { throw '-Rollback cannot contain control characters or line breaks.' }
    if (-not $Command -or @($Command).Count -eq 0) { throw "change needs -Command '<junos line>'[,'<junos line>'...]." }
    if (@($Command).Count -gt 100) { throw 'At most 100 Junos lines per change.' }
    $Confirm = $script:JunosChangeDefaultConfirmMinutes
    if ($null -ne $ConfirmMinutes) {
        $Confirm = [int]$ConfirmMinutes
        if ($Confirm -lt 0 -or $Confirm -gt 60) { throw '-ConfirmMinutes must be between 0 and 60.' }
        if ($Confirm -gt 0 -and $Confirm -lt $script:JunosChangeMinConfirmMinutes) { throw "-ConfirmMinutes must be 0 (plain commit) or at least $($script:JunosChangeMinConfirmMinutes): a shorter window can run out before the fresh login has confirmed the commit." }
    }
    $Config = [System.Collections.Generic.List[string]]::new()
    $Op = [System.Collections.Generic.List[string]]::new()
    $N = 0
    foreach ($C in @($Command)) {
        $N++
        $K = Get-JunosChangeLineClass -Line ([string]$C)
        if ($K.Error) { throw "Command $N ('$(([string]$C).Trim())'): $($K.Error) Nothing was staged." }
        if ($K.Class -eq 'config') { $Config.Add($K.Line) } else { $Op.Add($K.Line) }
    }
    $Devs = [System.Collections.Generic.List[object]]::new()
    foreach ($Q in @($Device)) {
        $D = Resolve-JunosChangeDevice -Index $Index -Query ([string]$Q)
        if (@($AllowedScopes).Count -eq 0) { throw 'No allowed scopes are configured (Settings tab), so no switch may be changed.' }
        if (-not (Test-JunosChangeIpInScope -IP $D.IP -AllowedScopes $AllowedScopes)) { throw "$($D.Name) ($($D.IP)) is outside the configured allowed scopes ($(@($AllowedScopes) -join ', ')). Nothing was staged." }
        foreach ($Seen in $Devs) { if ($Seen.IP -eq $D.IP) { throw "-Device names $($D.Name) twice." } }
        $Devs.Add($D)
    }
    $Added = @()
    foreach ($D in $Devs) {
        $E = [ordered]@{
            Id = $Store.NextEntry; DeviceName = $D.Name; DeviceShort = (Get-AgentDisplayName -Index $Index -Dev $D); IP = $D.IP
            Location = (Format-AgentLocation $D.Location); ScanStatus = [string]$D.Node.ScanStatus
            Purpose = $Purpose.Trim(); Commands = [string[]]@($Command | ForEach-Object { ([string]$_).Trim() })
            ConfigLines = [string[]]$Config.ToArray(); OpLines = [string[]]$Op.ToArray()
            Rollback = $(if ($Rollback) { $Rollback.Trim() } else { $null }); ConfirmMinutes = $Confirm
            StagedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
        }
        $Store.NextEntry++
        $Store.Entries.Add($E)
        $Added += , $E
    }
    $Store.Version++
    return , $Added
}

# ------------------------------------------------------------------------------------------------
# Per-device plan, exact steps, warnings, review text
# ------------------------------------------------------------------------------------------------

# Groups the staged entries by device (first-staged device first) and computes the exact lines.
function Get-JunosChangeDevicePlans {
    param([Parameter(Mandatory = $true)]$Entries, [string]$ChangeId)
    $Order = [System.Collections.Generic.List[string]]::new()
    $Groups = @{}
    foreach ($E in @($Entries)) {
        if (-not $Groups.ContainsKey($E.IP)) { $Groups[$E.IP] = [System.Collections.Generic.List[object]]::new(); $Order.Add($E.IP) }
        $Groups[$E.IP].Add($E)
    }
    $Plans = @()
    foreach ($Ip in $Order) {
        $Es = @($Groups[$Ip])
        $Config = @(); $Op = @(); $Purposes = @()
        foreach ($E in $Es) {
            foreach ($L in @($E.ConfigLines)) { $Config += , @{ Line = $L; Entry = $E.Id } }
            foreach ($L in @($E.OpLines)) { $Op += , @{ Line = $L; Entry = $E.Id } }
            if ($Purposes -notcontains $E.Purpose) { $Purposes += $E.Purpose }
        }
        # Auto-rollback wins: 0 (plain commit) only when every entry with config lines asked for it.
        $Mins = @($Es | Where-Object { @($_.ConfigLines).Count -gt 0 } | ForEach-Object { [int]$_.ConfirmMinutes })
        $NonZero = @($Mins | Where-Object { $_ -gt 0 })
        $Confirm = 0
        if ($NonZero.Count -gt 0) { $Confirm = ($NonZero | Measure-Object -Minimum).Minimum } elseif ($Mins.Count -eq 0) { $Confirm = $script:JunosChangeDefaultConfirmMinutes }
        $P = [ordered]@{
            IP = $Ip; Name = $Es[0].DeviceName; Short = $Es[0].DeviceShort; Location = $Es[0].Location; ScanStatus = $Es[0].ScanStatus
            Entries = $Es; Purposes = $Purposes; ConfigLines = $Config; OpLines = $Op; ConfirmMinutes = [int]$Confirm
            Steps = $null
        }
        $P.Steps = @(Get-JunosChangeDeviceSteps -Plan $P -ChangeId $ChangeId)
        $Plans += , $P
    }
    return , $Plans
}

# The exact lines, in execution order, with the session each runs in. The executor walks this same
# list, so what the review shows is what is sent.
function Get-JunosChangeDeviceSteps {
    param([Parameter(Mandatory = $true)]$Plan, [string]$ChangeId)
    $S = [System.Collections.Generic.List[object]]::new()
    $Sess = 1
    if (@($Plan.ConfigLines).Count -gt 0) {
        $S.Add(@{ Session = 1; Line = 'configure exclusive'; Kind = 'configure'; Source = 'tool' })
        foreach ($C in $Plan.ConfigLines) { $S.Add(@{ Session = 1; Line = $C.Line; Kind = 'config'; Source = "entry $($C.Entry)" }) }
        $S.Add(@{ Session = 1; Line = 'show | compare'; Kind = 'compare'; Source = 'tool' })
        $S.Add(@{ Session = 1; Line = 'commit check'; Kind = 'check'; Source = 'tool' })
        $Comment = Get-JunosChangeCommitComment -ChangeId $ChangeId -Purposes $Plan.Purposes
        if ($Plan.ConfirmMinutes -gt 0) {
            $S.Add(@{ Session = 1; Line = "commit confirmed $($Plan.ConfirmMinutes) comment $Comment"; Kind = 'commit'; Source = 'tool' })
            $S.Add(@{ Session = 1; Line = 'exit'; Kind = 'exit'; Source = 'tool' })
            $Sess = 2
            # Confirm only what is visibly still pending: if the commit were already gone (rolled back),
            # an empty confirming commit would report success for nothing.
            $S.Add(@{ Session = 2; Line = 'show system commit'; Kind = 'pending'; Source = 'tool' })
            $S.Add(@{ Session = 2; Line = 'configure exclusive'; Kind = 'configure'; Source = 'tool' })
            $S.Add(@{ Session = 2; Line = "commit comment $(Get-JunosChangeCommitComment -ChangeId $ChangeId -Suffix 'confirmed')"; Kind = 'confirm'; Source = 'tool' })
            $S.Add(@{ Session = 2; Line = 'exit'; Kind = 'exit'; Source = 'tool' })
            # ...and check the history shows exactly that: entry 0 the confirm, entry 1 the change.
            $S.Add(@{ Session = 2; Line = 'show system commit'; Kind = 'verify'; Source = 'tool' })
        } else {
            $S.Add(@{ Session = 1; Line = "commit comment $Comment"; Kind = 'commit'; Source = 'tool' })
            $S.Add(@{ Session = 1; Line = 'exit'; Kind = 'exit'; Source = 'tool' })
        }
    }
    foreach ($O in @($Plan.OpLines)) { $S.Add(@{ Session = $Sess; Line = $O.Line; Kind = 'op'; Source = "entry $($O.Entry)" }) }
    return $S.ToArray()
}

# Interface names a Junos line mentions (physical ports and ae bundles), without unit.
function Get-JunosChangeLineInterfaces {
    param([string]$Line)
    @([regex]::Matches($Line, '(?<![\w-])((?:ge|xe|et|mge|fe|ce|sxe)-\d+/\d+/\d+|ae\d+)(?:\.\d+)?(?![\w/-])') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
}

# High-risk patterns: warned about, never blocked (except a running crawl, which blocks apply).
function Get-JunosChangeLineRisks {
    param([string]$Line, [string]$Class)
    $R = @()
    $L = $Line.Trim()
    if ($L -match '(?i)^request\s+system\s+(reboot|halt|power-off|power-cycle|zeroize|software|snapshot)\b') { $R += "'request system $($Matches[1].ToLowerInvariant())' takes the switch (or its software) out of service" }
    if ($L -match '(?i)^restart\b') { $R += "'restart' restarts a Junos process; traffic or management can drop" }
    if ($Class -eq 'config') {
        if ($L -match '(?i)^\S+\s+(system|snmp|routing-options)\b') { $R += "changes the '$($Matches[1].ToLowerInvariant())' hierarchy (management, logins, routing)" }
        if ($L -match '(?i)\bprotocols\s+(lldp|lldp-med|rstp|stp|vstp|mstp)\b') { $R += "changes 'protocols $($Matches[1].ToLowerInvariant())' (loop prevention / neighbour discovery)" }
        if ($L -match '(?i)^delete\s+(interfaces|vlans)\b' -and $L -notmatch '(?i)\s(disable|description(\s.*)?)$') { $R += "'delete $($Matches[1].ToLowerInvariant())' removes interface/VLAN configuration" }
    }
    if ($L -match '(?i)(?<![\w-])(me0|vme|em0|fxp0|irb|lo0)(?:\.\d+)?(?![\w-])') { $R += "touches '$($Matches[1].ToLowerInvariant())' (management / routed interface)" }
    return $R
}

# Warnings per device plan: high-risk lines, uplinks/LAGs from the snapshot, ConfirmMinutes 0, a
# device whose last scan was not Ok.
function Get-JunosChangeWarnings {
    param($Plans, $Index)
    $W = @()
    foreach ($P in @($Plans)) {
        $Dev = $null
        if ($Index -and $Index.ByIp.ContainsKey([string]$P.IP)) { $Dev = $Index.ByIp[[string]$P.IP] }
        foreach ($St in @($P.Steps)) {
            if ($St.Source -eq 'tool') { continue }
            $Class = if ($St.Kind -eq 'op') { 'operational' } else { 'config' }
            $Shown = Protect-AgentConfigText $St.Line
            foreach ($Risk in @(Get-JunosChangeLineRisks -Line $St.Line -Class $Class)) { $W += , @{ IP = $P.IP; Text = "HIGH RISK: '$Shown' - $Risk." } }
            if ($Dev) {
                foreach ($If in @(Get-JunosChangeLineInterfaces -Line $St.Line)) {
                    $Iface = $Dev.IfMap[$If]
                    $IsLag = ($If -match '^ae\d+$') -or ($Iface -and $Iface.Bundle)
                    if ($Dev.UplinkPorts.Contains($If) -or $IsLag) {
                        $Far = @()
                        foreach ($Lk in $Dev.Links) {
                            if ($Lk.A.Id -eq $Dev.Id -and ($Lk.APort -eq $If -or (Get-AgentLogicalPort -Dev $Dev -Port $Lk.APort) -eq $If)) { $Far += (Get-AgentDisplayName -Index $Index -Dev $Lk.B) }
                            elseif ($Lk.B.Id -eq $Dev.Id -and ($Lk.BPort -eq $If -or ($Lk.BPort -and (Get-AgentLogicalPort -Dev $Dev -Port $Lk.BPort) -eq $If))) { $Far += (Get-AgentDisplayName -Index $Index -Dev $Lk.A) }
                        }
                        $What = @()
                        if ($Dev.UplinkPorts.Contains($If)) { $What += 'an uplink to another switch (LLDP)' }
                        if ($IsLag) { if ($If -match '^ae\d+$') { $What += 'an aggregated (LAG) bundle' } else { $What += "a member of LAG $($Iface.Bundle)" } }
                        $FarText = if ($Far.Count -gt 0) { " towards $(@($Far | Select-Object -Unique) -join ', ')" } else { '' }
                        $W += , @{ IP = $P.IP; Text = "HIGH RISK: '$Shown' - $If is $($What -join ' and ')$FarText in the latest snapshot; a mistake can cut off this switch or others." }
                    }
                }
            }
        }
        if (@($P.ConfigLines).Count -gt 0 -and $P.ConfirmMinutes -eq 0) {
            $W += , @{ IP = $P.IP; Text = 'NO AUTOMATIC ROLLBACK: -ConfirmMinutes 0 makes this a plain commit. If it cuts off management, nothing undoes it.' }
        }
        if ($P.ScanStatus -and $P.ScanStatus -ne 'Ok') { $W += , @{ IP = $P.IP; Text = "The latest scan of this switch ended '$($P.ScanStatus)', so the snapshot may be incomplete." } }
    }
    return , $W
}

function Format-JunosChangeReview {
    param($Plans, $Warnings, [string]$ChangeId, [string]$Title = 'CHANGE REVIEW', [string]$Username, [string]$CrawlBusy, [string]$SnapshotFile)
    $Nl = "`n"
    $Bar = '=' * 78
    $Sb = New-Object System.Text.StringBuilder
    [void]$Sb.Append("$Bar$Nl $Title")
    if ($ChangeId) { [void]$Sb.Append("  change id psnm $ChangeId") }
    [void]$Sb.Append("$Nl Nothing has been sent to any switch. After login, the prompt must name the planned switch, or nothing is sent to it.")
    if ($SnapshotFile) { [void]$Sb.Append(" Devices resolved from $SnapshotFile.") }
    [void]$Sb.Append("$Nl$Bar$Nl")
    $Plans = @($Plans)
    if ($Plans.Count -gt 1) {
        $Names = (@($Plans | ForEach-Object { "$($_.Short) ($($_.IP))" }) -join ', ')
        [void]$Sb.Append("$Nl!!! WARNING: $($Plans.Count) SWITCHES WILL BE CHANGED: $Names$Nl")
        [void]$Sb.Append("!!! They run one at a time in the order below. The first failure stops the rest.$Nl")
    }
    $Total = 0
    $Dn = 0
    foreach ($P in $Plans) {
        $Dn++
        [void]$Sb.Append("$Nl$('-' * 78)$Nl")
        $Loc = if ($P.Location) { "  location: $($P.Location)" } else { '  location: unknown' }
        [void]$Sb.Append("[$Dn/$($Plans.Count)] $($P.Short)  $($P.IP)$Loc$Nl")
        foreach ($E in @($P.Entries)) { [void]$Sb.Append("  Purpose (entry $($E.Id)): $($E.Purpose)$Nl") }
        $HasConfig = @($P.ConfigLines).Count -gt 0
        $HasOp = @($P.OpLines).Count -gt 0
        $Order = if ($HasConfig -and $HasOp) { 'configuration first, then the operational commands' } elseif ($HasConfig) { 'configuration change' } else { 'operational commands only' }
        [void]$Sb.Append("  Exact lines sent, in order ($Order):$Nl")
        $Cur = 0; $N = 0
        foreach ($St in @($P.Steps)) {
            if ($St.Session -ne $Cur) {
                $Cur = $St.Session
                $Who = if ($Username) { "$Username@$($P.IP)" } else { $P.IP }
                if ($Cur -eq 1) { [void]$Sb.Append("    ssh session 1 ($Who):$Nl") }
                else { [void]$Sb.Append("    ssh session 2 (a FRESH login to $($P.IP) - proves the switch is still reachable before confirming):$Nl") }
            }
            $N++; $Total++
            $Tag = if ($St.Source -eq 'tool') { '[added by the tool]' } else { "[$($St.Source)]" }
            if ($St.Kind -eq 'op') { $Tag = "$Tag NOT automatically reversible" }
            [void]$Sb.Append(("     {0,2}  {1}   {2}" -f $N, (Protect-AgentConfigText $St.Line), $Tag) + $Nl)
        }
        [void]$Sb.Append("    (each session first sends: set cli screen-length 0 / set cli screen-width 0 / set cli complete-on-space off)$Nl")
        [void]$Sb.Append("  Rollback:$Nl")
        if ($HasConfig) {
            if ($P.ConfirmMinutes -gt 0) {
                [void]$Sb.Append("    configuration: AUTOMATIC. Committed with 'commit confirmed $($P.ConfirmMinutes)'; confirmed only after the fresh login in session 2 works,$Nl")
                [void]$Sb.Append("    the prompt names this switch, and 'show system commit' lists THIS commit (psnm id) as entry 0, still pending.$Nl")
                [void]$Sb.Append("    If that login fails, Junos rolls the change back by itself $($P.ConfirmMinutes) minute(s) after the commit.$Nl")
            } else {
                [void]$Sb.Append("    configuration: NONE - plain commit (-ConfirmMinutes 0). Undo means a new change.$Nl")
            }
            [void]$Sb.Append("    Any error before the commit (any output from a set/delete line counts as one): 'rollback 0' + 'exit' are sent and nothing is committed.$Nl")
            [void]$Sb.Append("    If the commit itself does not report 'commit complete', a fresh login reads 'show system commit' to find out what happened.$Nl")
        }
        if ($HasOp) {
            foreach ($E in @($P.Entries | Where-Object { @($_.OpLines).Count -gt 0 })) {
                $Rb = if ($E.Rollback) { Protect-AgentConfigText $E.Rollback } else { 'none given' }
                [void]$Sb.Append("    operational (entry $($E.Id)): NOT automatically reversible. Rollback note: $Rb$Nl")
            }
        }
        $Mine = @(@($Warnings) | Where-Object { $_.IP -eq $P.IP })
        if ($Mine.Count -gt 0) {
            [void]$Sb.Append("  WARNINGS:$Nl")
            foreach ($Wn in $Mine) { [void]$Sb.Append("  WARNING: $($Wn.Text)$Nl") }
        }
    }
    [void]$Sb.Append("$Nl$('-' * 78)$Nl")
    $WCount = @($Warnings).Count
    [void]$Sb.Append("Summary: $($Plans.Count) switch(es), $Total line(s) including the tool's own; $WCount warning(s).$Nl")
    if ($CrawlBusy) { [void]$Sb.Append("BLOCKED: $CrawlBusy. Changes are refused while it runs (it could kill the change session). Wait for it to finish, then type apply again.$Nl") }
    return $Sb.ToString()
}

# Prints review/result text, colouring warning lines.
function Write-JunosChangeText {
    param([string]$Text)
    foreach ($L in ($Text -split "`n")) {
        if ($L -match '^!!!|^BLOCKED') { Write-Host $L -ForegroundColor Red }
        elseif ($L -match '^\s*WARNING') { Write-Host $L -ForegroundColor Yellow }
        elseif ($L -match '^(=+|-+)$') { Write-Host $L -ForegroundColor DarkGray }
        else { Write-Host $L }
    }
}

# ------------------------------------------------------------------------------------------------
# Audit log
# ------------------------------------------------------------------------------------------------

function Get-JunosChangeOperator {
    $U = [Environment]::UserName
    try { if ($env:USERDOMAIN) { $U = "$env:USERDOMAIN\$U" } } catch {}
    return $U
}

# Appends one JSON line. Single-line by construction: the serializer escapes newlines in strings, so
# the only raw newlines are layout, which are folded away.
function Write-JunosChangeAudit {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$Record)
    $Dir = Split-Path -Parent $Path
    if ($Dir -and -not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
    $Json = (ConvertTo-AgentJson $Record) -replace "\r?\n\s*", ' '
    [System.IO.File]::AppendAllText($Path, $Json + "`n", (New-Object System.Text.UTF8Encoding($false)))
}

# Streams the newest -Count records (oldest first); wrap the call in @().
function Get-JunosChangeAuditEntries {
    param([string]$Path, [int]$Count = 10)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
    $Lines = @([System.IO.File]::ReadAllLines($Path, [System.Text.Encoding]::UTF8) | Where-Object { $_.Trim() })
    foreach ($L in ($Lines | Select-Object -Last $Count)) {
        $Rec = $null
        try { $Rec = ConvertFrom-AgentJsonText -Text $L } catch {}
        if ($null -ne $Rec) { , $Rec }
    }
}

# A device result as the log stores it: commands, compare and outputs redacted.
function ConvertTo-JunosChangeAuditRecord {
    param($Plan, $Result, [string]$ChangeId, [string]$Status, [string]$Note)
    $Steps = @()
    if ($Result) {
        foreach ($St in @($Result.Steps)) {
            $Steps += , [ordered]@{ session = $St.Session; line = (Protect-AgentConfigText $St.Line); kind = $St.Kind; source = $St.Source; ok = $St.Ok; errors = @($St.Errors | ForEach-Object { Protect-AgentConfigText $_ }); output = (Protect-AgentConfigText $St.Output) }
        }
    }
    $Classification = @()
    foreach ($E in @($Plan.Entries)) {
        foreach ($C in @($E.ConfigLines)) { $Classification += , [ordered]@{ entry = $E.Id; line = (Protect-AgentConfigText $C); class = 'config' } }
        foreach ($C in @($E.OpLines)) { $Classification += , [ordered]@{ entry = $E.Id; line = (Protect-AgentConfigText $C); class = 'operational' } }
    }
    return [ordered]@{
        timestamp = (Get-Date).ToString('o'); changeId = "psnm $ChangeId"; operator = (Get-JunosChangeOperator)
        device = [ordered]@{ name = $Plan.Name; ip = $Plan.IP; location = $Plan.Location }
        purposes = @($Plan.Purposes)
        entries = @(@($Plan.Entries) | ForEach-Object { [ordered]@{ id = $_.Id; purpose = $_.Purpose; commands = @($_.Commands | ForEach-Object { Protect-AgentConfigText $_ }); rollbackNote = (Protect-AgentConfigText $_.Rollback); confirmMinutes = $_.ConfirmMinutes } })
        classification = $Classification
        plannedLines = @(@($Plan.Steps) | ForEach-Object { Protect-AgentConfigText $_.Line })
        confirmMinutes = $Plan.ConfirmMinutes
        compare = $(if ($Result) { Protect-AgentConfigText $Result.Compare } else { $null })
        steps = $Steps
        status = $Status
        note = $Note
        autoRollbackAt = $(if ($Result) { $Result.AutoRollbackAt } else { $null })
        warnings = $(if ($Result -and $Result.Warnings) { @($Result.Warnings | ForEach-Object { Protect-AgentConfigText $_ }) } else { @() })
        confirmedEntry = $(if ($Result) { Protect-AgentConfigText $Result.ConfirmedEntry } else { $null })
    }
}

# ------------------------------------------------------------------------------------------------
# Execution
# ------------------------------------------------------------------------------------------------

# `show system commit` -> entries (newest first) as @{ Index; Header; Comment }. The comment is the
# indented line(s) under an entry.
function ConvertFrom-JunosCommitHistory {
    param([AllowNull()][AllowEmptyString()][string]$Text)
    # Unrolled on purpose: callers wrap the call in @().
    $Entries = [System.Collections.Generic.List[object]]::new()
    if (-not $Text) { return }
    $Cur = $null
    foreach ($L in ($Text -split "`r?`n")) {
        if ($L -match '^\s*(\d+)\s+(\d{4}-\d{2}-\d{2}\s.*?)\s*$') {
            $Cur = @{ Index = [int]$Matches[1]; Header = $Matches[2]; Comment = '' }
            $Entries.Add($Cur)
        } elseif ($Cur -and $L.Trim() -and $L -match '^\s') {
            $Cur.Comment = ($Cur.Comment + ' ' + $L.Trim()).Trim()
        } elseif ($L.Trim()) { $Cur = $null }
    }
    return $Entries.ToArray()
}

# Whether one history entry is this change's commit (-Kind 'commit': "psnm <id>: ...") or its
# confirming commit (-Kind 'confirm': "psnm <id> confirmed").
function Test-JunosChangeCommitEntry {
    param($Entry, [string]$ChangeId, [ValidateSet('commit', 'confirm')][string]$Kind = 'commit')
    if ($null -eq $Entry -or -not $ChangeId) { return $false }
    $C = [string]$Entry.Comment
    if ($Kind -eq 'confirm') { return ($C -match ('^psnm ' + [regex]::Escape($ChangeId) + ' confirmed\s*$')) }
    return ($C -match ('^psnm ' + [regex]::Escape($ChangeId) + '(?::|\s*$)'))
}

# Minutes left on a pending 'commit confirmed' entry, or -1 when the entry is not pending.
function Get-JunosChangePendingMinutes {
    param($Entry)
    if ($null -eq $Entry) { return -1 }
    $M = [regex]::Match([string]$Entry.Header, '(?i)commit confirmed, rollback in\s*(\d+)\s*min')
    if (-not $M.Success) { return -1 }
    return [int]$M.Groups[1].Value
}

# Lines a configuration statement printed besides the prompt and its [edit ...] / {master:0} lines.
function Get-JunosChangeConfigNoise {
    param([AllowNull()][AllowEmptyString()][string]$Output)
    if (-not $Output) { return @() }
    return @(($Output -split "`r?`n") | Where-Object { $_.Trim() -and $_ -notmatch '^\s*\[edit[^\]]*\]\s*$' -and $_ -notmatch '^\s*\{[^}]*\}\s*$' } | ForEach-Object { $_.Trim() })
}

# The host part of the learned prompt ("admin@sw1.example.net" -> sw1), lower case.
function Get-JunosChangePromptHost {
    param([string]$PromptId)
    if (-not $PromptId -or $PromptId.IndexOf('@') -lt 0) { return $null }
    $H = $PromptId.Substring($PromptId.IndexOf('@') + 1)
    return ($H.Split('.')[0]).ToLowerInvariant()
}

# Runs one device's steps. Returns @{ Status; Error; Note; Steps; Compare; Committed; Confirmed;
# AutoRollbackAt; Warnings; ConfirmedEntry }. Status: applied-confirmed (config committed, confirmed
# after a fresh login, and the confirm verified in `show system commit`), applied (plain commit and/or
# operational commands done), applied-pending-auto-rollback (committed, NOT confirmed: Junos reverts
# it), unknown-check-switch (the tool could not tell what the switch did - check it), failed.
function Invoke-JunosChangeDevice {
    param([Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][hashtable]$Session, [string]$ChangeId)
    $R = @{ Status = $null; Error = $null; Note = $null; Steps = ([System.Collections.Generic.List[object]]::new()); Compare = $null; Committed = $false; Confirmed = $false; AutoRollbackAt = $null
        Warnings = ([System.Collections.Generic.List[string]]::new()); ConfirmedEntry = $null }
    $Cli = $null
    $CurSession = 0
    $CommitDoneUtc = $null
    $OpenArgs = @{ TargetIP = [string]$Plan.IP; Username = [string]$Session.JunosUsername; Password = [string]$Session.JunosPassword }
    if ($Session.ChangeSshExe) { $OpenArgs.SshExe = [string]$Session.ChangeSshExe }
    if ($Session.ChangeSshPrefixArgs) { $OpenArgs.SshPrefixArgs = [string[]]@($Session.ChangeSshPrefixArgs) }
    if ($Session.ChangeForcePty) { $OpenArgs.ForcePty = $true }
    $StepTimeout = 60
    if ($Session.ChangeStepTimeoutSec) { $StepTimeout = [int]$Session.ChangeStepTimeoutSec }
    $CommitTimeout = [math]::Max($StepTimeout, 180)
    if ($Session.ChangeCommitTimeoutSec) { $CommitTimeout = [int]$Session.ChangeCommitTimeoutSec }
    $Expected = $null
    if ($Plan.Name -and -not (Test-AgentIPv4 ([string]$Plan.Name))) { $Expected = (Get-AgentShortName ([string]$Plan.Name)).ToLowerInvariant() }

    $Record = {
        param($St, $Res)
        $R.Steps.Add([ordered]@{ Session = $St.Session; Line = $St.Line; Kind = $St.Kind; Source = $St.Source; Ok = [bool]$Res.Ok; Errors = @($Res.Errors); Output = [string]$Res.Output })
        $Mark = if ($Res.Ok) { 'ok' } else { 'ERROR' }
        $Color = if ($Res.Ok) { 'DarkGray' } else { 'Red' }
        Write-Host ("    [{0}] {1}" -f $Mark, (Protect-AgentConfigText $St.Line)) -ForegroundColor $Color
        if (-not $Res.Ok) { foreach ($E in @($Res.Errors)) { Write-Host "          $(Protect-AgentConfigText $E)" -ForegroundColor Red } }
    }
    # Leaves configuration mode without committing anything.
    $Abandon = {
        if ($Cli -and -not $Cli.Eof -and $Cli.Mode -eq 'config') {
            $null = Invoke-JunosCliCommand -Session $Cli -Line 'rollback 0' -TimeoutSec 30
            $X = Invoke-JunosCliCommand -Session $Cli -Line 'exit' -TimeoutSec 30
            $R.Steps.Add([ordered]@{ Session = $CurSession; Line = 'rollback 0 / exit'; Kind = 'abandon'; Source = 'tool'; Ok = [bool]$X.Ok; Errors = @($X.Errors); Output = '' })
            Write-Host '    [ok] rollback 0 / exit (uncommitted changes in this session discarded)' -ForegroundColor DarkGray
        }
    }
    # Logs in and checks the prompt names the planned switch, before anything is sent. Returns
    # @{ Ok; Cli; Error }.
    $Login = {
        param([string]$Label)
        $O = Open-JunosCliSession @OpenArgs
        if (-not $O.Ok) { return @{ Ok = $false; Cli = $null; Error = $O.Error } }
        $Got = Get-JunosChangePromptHost $O.Session.PromptId
        if ($Expected -and $Got -ne $Expected) {
            Close-JunosCliSession -Session $O.Session -NoExit
            $Msg = "Identity check failed: $($Plan.IP) answered as '$($O.Session.PromptId)', but the plan is for $($Plan.Name). Nothing was sent in this session (stale snapshot, re-addressed or replaced switch?)."
            $R.Steps.Add([ordered]@{ Session = $Label; Line = '(prompt hostname check)'; Kind = 'identity'; Source = 'tool'; Ok = $false; Errors = @($Msg); Output = [string]$O.Session.PromptId })
            Write-Host "    $Msg" -ForegroundColor Red
            return @{ Ok = $false; Cli = $null; Error = $Msg; Identity = $true }
        }
        if (-not $Expected) { $R.Warnings.Add("The snapshot has no hostname for $($Plan.IP), so the login could not be checked against it (prompt: $($O.Session.PromptId)).") }
        foreach ($Setup in @('set cli screen-length 0', 'set cli screen-width 0', 'set cli complete-on-space off')) {
            $null = Invoke-JunosCliCommand -Session $O.Session -Line $Setup -TimeoutSec 30
        }
        return @{ Ok = $true; Cli = $O.Session; Error = $null }
    }
    # A fresh login that reads `show system commit` to learn whether this change is committed.
    # Returns @{ State = committed|not-committed|unknown; Pending (minutes or -1); Entry; Error }.
    $VerifyCommit = {
        Write-Host '    fresh login to check show system commit ...' -ForegroundColor DarkGray
        $L = & $Login 'verify'
        if (-not $L.Ok) { return @{ State = 'unknown'; Pending = -1; Entry = $null; Error = $L.Error } }
        try {
            $H = Invoke-JunosCliCommand -Session $L.Cli -Line 'show system commit' -TimeoutSec $StepTimeout
            $R.Steps.Add([ordered]@{ Session = 'verify'; Line = 'show system commit'; Kind = 'verify'; Source = 'tool'; Ok = [bool]$H.Ok; Errors = @($H.Errors); Output = [string]$H.Output })
            if (-not $H.Ok) { return @{ State = 'unknown'; Pending = -1; Entry = $null; Error = "show system commit failed: $(@($H.Errors) -join '; ')" } }
            $Hist = @(ConvertFrom-JunosCommitHistory $H.Output)
            if ($Hist.Count -eq 0) { return @{ State = 'unknown'; Pending = -1; Entry = $null; Error = 'show system commit listed no entries' } }
            if (Test-JunosChangeCommitEntry -Entry $Hist[0] -ChangeId $ChangeId) { return @{ State = 'committed'; Pending = (Get-JunosChangePendingMinutes $Hist[0]); Entry = $Hist[0]; Error = $null } }
            foreach ($E in @($Hist | Select-Object -Skip 1 -First 5)) {
                if (Test-JunosChangeCommitEntry -Entry $E -ChangeId $ChangeId) { return @{ State = 'unknown'; Pending = -1; Entry = $E; Error = "psnm $ChangeId is listed as entry $($E.Index), not 0: something committed after it" } }
            }
            return @{ State = 'not-committed'; Pending = -1; Entry = $Hist[0]; Error = $null }
        } finally { Close-JunosCliSession -Session $L.Cli }
    }
    $RollbackText = { if ($R.AutoRollbackAt) { "at about $($R.AutoRollbackAt)" } else { "$($Plan.ConfirmMinutes) minute(s) after the commit" } }
    try {
        foreach ($St in @($Plan.Steps)) {
            if ($St.Session -ne $CurSession) {
                if ($Cli) { Close-JunosCliSession -Session $Cli; $Cli = $null }
                $CurSession = $St.Session
                $Label = if ($CurSession -eq 1) { 'logging in' } else { 'fresh login to confirm' }
                Write-Host "    ssh session $CurSession ($Label) ..." -ForegroundColor DarkGray
                $LoginStart = [DateTime]::UtcNow
                $L = & $Login $CurSession
                if (-not $L.Ok) {
                    if ($R.Committed -and -not $R.Confirmed -and $Plan.ConfirmMinutes -gt 0) {
                        $R.Status = 'applied-pending-auto-rollback'
                        $R.Error = $L.Error
                        $R.Note = "The fresh login failed after 'commit confirmed $($Plan.ConfirmMinutes)', so the change was NOT confirmed. Junos rolls it back by itself $(& $RollbackText). Do not commit on this switch until then (any commit confirms it)."
                    } else {
                        $R.Status = 'failed'; $R.Error = $L.Error
                        if ($R.Committed) { $R.Note = 'The configuration was committed; the operational commands were not run.' }
                    }
                    if (-not $L.Identity) { Write-Host "    $($L.Error)" -ForegroundColor Red }
                    return $R
                }
                $Cli = $L.Cli
                if ($CommitDoneUtc -and $Plan.ConfirmMinutes -gt 0) {
                    $Used = ([DateTime]::UtcNow - $CommitDoneUtc).TotalSeconds
                    if ($Used -gt ($Plan.ConfirmMinutes * 60 / 2)) {
                        $Msg = "The fresh login took $([int]([DateTime]::UtcNow - $LoginStart).TotalSeconds) s; $([int]$Used) s of the $($Plan.ConfirmMinutes)-minute confirm window are used."
                        $R.Warnings.Add($Msg); Write-Host "    WARNING: $Msg" -ForegroundColor Yellow
                    }
                }
            }
            $T = $StepTimeout
            if ($St.Kind -in @('commit', 'confirm', 'check')) { $T = $CommitTimeout }
            if ($St.Kind -eq 'confirm' -and $CommitDoneUtc) {
                # Too late to confirm safely: the timer could fire between here and "commit complete",
                # and the confirming commit would then commit the rolled-back configuration.
                $Left = ($Plan.ConfirmMinutes * 60) - ([DateTime]::UtcNow - $CommitDoneUtc).TotalSeconds
                if ($Left -lt 60) {
                    & $Record $St @{ Ok = $false; Errors = @("only $([int][math]::Max(0, $Left)) s of the confirm window left - not confirming"); Output = '' }
                    & $Abandon
                    $R.Status = 'applied-pending-auto-rollback'
                    $R.Error = "Not confirming: the $($Plan.ConfirmMinutes)-minute window was almost over ($([int][math]::Max(0, $Left)) s left)."
                    $R.Note = "The change was NOT confirmed. Junos rolls it back by itself $(& $RollbackText). Use a longer -ConfirmMinutes."
                    return $R
                }
            }
            $Res = Invoke-JunosCliCommand -Session $Cli -Line $St.Line -TimeoutSec $T
            switch ($St.Kind) {
                'configure' {
                    if ($Res.Ok -and $Res.Mode -ne 'config') { $Res.Ok = $false; $Res.Errors = @('did not enter configuration mode') }
                    & $Record $St $Res
                    if (-not $Res.Ok) {
                        $Holder = @(($Res.Output -split "`n") | Where-Object { $_ -match '\S' } | Select-Object -First 4) -join ' / '
                        & $Abandon
                        if ($St.Session -eq 2) {
                            $R.Status = 'applied-pending-auto-rollback'
                            $R.Error = "Could not enter configuration mode to confirm: $Holder"
                            $R.Note = "The change was NOT confirmed. Junos rolls it back by itself $(& $RollbackText)."
                        } else {
                            $R.Status = 'failed'; $R.Error = "Could not get the exclusive configuration lock: $Holder"
                        }
                        return $R
                    }
                }
                'config' {
                    # A statement Junos accepts prints nothing but the prompt and its [edit] line;
                    # anything else (an error in any format, a warning) fails the change before commit.
                    $Noise = @(Get-JunosChangeConfigNoise $Res.Output)
                    if ($Res.Ok -and $Noise.Count -gt 0) { $Res.Ok = $false; $Res.Errors = @("Junos printed output for this statement (a statement that is accepted prints nothing): $(($Noise | Select-Object -First 3) -join ' / ')") }
                    & $Record $St $Res
                    if (-not $Res.Ok) { & $Abandon; $R.Status = 'failed'; $R.Error = "'$($St.Line)': $(@($Res.Errors) -join '; ')"; $R.Note = 'Nothing was committed.'; return $R }
                }
                'compare' {
                    $R.Compare = $Res.Output
                    & $Record $St $Res
                    if ($Res.Output) { foreach ($L in ((Protect-AgentConfigText $Res.Output) -split "`n")) { Write-Host "          $L" -ForegroundColor Gray } }
                    if (-not $Res.Ok) { & $Abandon; $R.Status = 'failed'; $R.Error = "show | compare failed: $(@($Res.Errors) -join '; ')"; $R.Note = 'Nothing was committed.'; return $R }
                    if (-not $Res.Output.Trim()) { & $Abandon; $R.Status = 'failed'; $R.Error = 'show | compare is empty: the lines change nothing (already configured?). Nothing was committed.'; return $R }
                }
                'check' {
                    $Good = $Res.Output -match '(?im)^\s*configuration check succeeds\s*$'
                    if ($Good -and -not $Res.TimedOut -and -not $Res.Eof) {
                        foreach ($E in @($Res.Errors)) { $R.Warnings.Add("commit check: $E") }
                        $Res.Ok = $true; $Res.Errors = @()
                    } elseif ($Res.Ok) { $Res.Ok = $false; $Res.Errors = @($Res.Errors) + 'commit check did not report success' }
                    & $Record $St $Res
                    if (-not $Res.Ok) { & $Abandon; $R.Status = 'failed'; $R.Error = "commit check failed: $(@($Res.Errors) -join '; ')"; $R.Note = 'Nothing was committed (commit check only).'; return $R }
                }
                'commit' {
                    $Complete = $Res.Output -match '(?im)^\s*commit complete\s*$'
                    if ($Complete) {
                        # "commit complete" is what counts: a VC member's error line next to it is
                        # reported, not taken for a failed commit.
                        foreach ($E in @($Res.Errors)) { $R.Warnings.Add("commit: $E") }
                        $Res.Ok = $true; $Res.Errors = @()
                        & $Record $St $Res
                        $R.Committed = $true
                        $CommitDoneUtc = [DateTime]::UtcNow
                        if ($Plan.ConfirmMinutes -gt 0) { $R.AutoRollbackAt = (Get-Date).AddMinutes($Plan.ConfirmMinutes).ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture) }
                        break
                    }
                    if ($Res.Ok) { $Res.Ok = $false; $Res.Errors = @($Res.Errors) + 'commit did not report "commit complete"' }
                    & $Record $St $Res
                    $Why = @($Res.Errors) -join '; '
                    $Hung = $Res.TimedOut -or $Res.Eof
                    if (-not $Hung) { & $Abandon }
                    Close-JunosCliSession -Session $Cli; $Cli = $null
                    if ($Plan.ConfirmMinutes -gt 0) { $R.AutoRollbackAt = (Get-Date).AddMinutes($Plan.ConfirmMinutes).ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture) }
                    # Never "nothing was committed" without looking: ask the switch.
                    $V = & $VerifyCommit
                    if ($V.State -eq 'committed') {
                        $R.Committed = $true
                        if ($Plan.ConfirmMinutes -gt 0 -and $V.Pending -ge 0) {
                            $R.Status = 'applied-pending-auto-rollback'; $R.Error = "commit reported: $Why"
                            $R.Note = "show system commit lists psnm $ChangeId as a pending commit confirmed (rollback in $($V.Pending) min), so it WAS committed; the tool does not confirm a commit that reported errors. Junos rolls it back by itself $(& $RollbackText). Do not commit on this switch until then (any commit confirms it)."
                        } else {
                            $R.Status = 'unknown-check-switch'; $R.Error = "commit reported: $Why"
                            $R.Note = "show system commit lists psnm $ChangeId as committed (entry 0) although the commit reported errors. The change is in effect; check the switch."
                        }
                    } elseif ($V.State -eq 'not-committed' -and -not $Hung) {
                        $R.Status = 'failed'; $R.Error = "commit failed: $Why"
                        $R.Note = "Verified with a fresh login: psnm $ChangeId is not in show system commit, so nothing was committed."
                    } else {
                        $R.Status = 'unknown-check-switch'; $R.Error = "commit result unknown: $Why"
                        $What = if ($V.Error) { $V.Error } else { "psnm $ChangeId was not listed yet, but the commit may still have been running" }
                        $R.Note = "Could not tell whether psnm $ChangeId was committed ($What). Check 'show system commit' on the switch: if it is listed as pending, Junos rolls it back by itself $(& $RollbackText); do not commit on this switch until then."
                    }
                    return $R
                }
                'pending' {
                    # Entry 0 only, and it must be THIS change, still pending: an older entry or a
                    # comment that merely contains "rollback in" proves nothing.
                    $Hist = @(ConvertFrom-JunosCommitHistory $Res.Output)
                    $E0 = $null
                    if ($Hist.Count -gt 0) { $E0 = $Hist[0] }
                    $Left = Get-JunosChangePendingMinutes $E0
                    if ($Res.Ok) {
                        if (-not (Test-JunosChangeCommitEntry -Entry $E0 -ChangeId $ChangeId)) { $Res.Ok = $false; $Res.Errors = @("entry 0 of show system commit is not psnm $ChangeId") }
                        elseif ($Left -lt 0) { $Res.Ok = $false; $Res.Errors = @("no pending 'commit confirmed' (rollback in ...) for psnm $ChangeId in entry 0") }
                        elseif ($Left -lt 1) { $Res.Ok = $false; $Res.Errors = @("psnm $ChangeId rolls back in less than a minute - too late to confirm safely") }
                    }
                    & $Record $St $Res
                    if (-not $Res.Ok) {
                        $R.Status = 'applied-pending-auto-rollback'
                        $R.Error = "Not confirming: $(@($Res.Errors) -join '; ')"
                        $R.Note = "The change was NOT confirmed. If it is still pending, Junos rolls it back by itself $(& $RollbackText). Check 'show system commit' on the switch."
                        return $R
                    }
                }
                'confirm' {
                    $Complete = $Res.Output -match '(?im)^\s*commit complete\s*$'
                    if ($Complete) {
                        foreach ($E in @($Res.Errors)) { $R.Warnings.Add("confirming commit: $E") }
                        $Res.Ok = $true; $Res.Errors = @()
                    } elseif ($Res.Ok) { $Res.Ok = $false; $Res.Errors = @($Res.Errors) + 'the confirming commit did not report "commit complete"' }
                    & $Record $St $Res
                    if (-not $Res.Ok) {
                        if (-not ($Res.TimedOut -or $Res.Eof)) { & $Abandon }
                        $R.Status = 'unknown-check-switch'; $R.Error = "Confirming commit failed: $(@($Res.Errors) -join '; ')"
                        $R.Note = "The change is probably NOT confirmed: Junos then rolls it back by itself $(& $RollbackText). Check 'show system commit' on the switch (a 'psnm $ChangeId confirmed' entry 0 means it was confirmed)."
                        return $R
                    }
                    $R.Confirmed = $true
                }
                'verify' {
                    # After the confirm: entry 0 is the confirming commit, entry 1 this change.
                    $Hist = @(ConvertFrom-JunosCommitHistory $Res.Output)
                    $Okv = $Res.Ok -and $Hist.Count -ge 2 -and (Test-JunosChangeCommitEntry -Entry $Hist[0] -ChangeId $ChangeId -Kind 'confirm') -and
                        (Get-JunosChangePendingMinutes $Hist[0]) -lt 0 -and (Test-JunosChangeCommitEntry -Entry $Hist[1] -ChangeId $ChangeId)
                    if ($Res.Ok -and -not $Okv) { $Res.Ok = $false; $Res.Errors = @("show system commit does not list 'psnm $ChangeId confirmed' as entry 0 with psnm $ChangeId as entry 1") }
                    & $Record $St $Res
                    if (-not $Res.Ok) {
                        $R.Status = 'unknown-check-switch'; $R.Error = "Confirm not verified: $(@($Res.Errors) -join '; ')"
                        $R.Note = "The confirming commit reported 'commit complete', but the commit history does not show it as expected. Check 'show system commit' on the switch."
                        return $R
                    }
                    $R.ConfirmedEntry = "$($Hist[0].Index) $($Hist[0].Header) | $($Hist[0].Comment)"
                }
                'exit' { & $Record $St $Res }
                'op' {
                    & $Record $St $Res
                    if ($Res.Output) { foreach ($L in ((Protect-AgentConfigText $Res.Output) -split "`n" | Select-Object -First 40)) { Write-Host "          $L" -ForegroundColor Gray } }
                    if (-not $Res.Ok) {
                        $R.Status = 'failed'; $R.Error = "'$($St.Line)': $(@($Res.Errors) -join '; ')"
                        if ($R.Committed) { $R.Note = 'The configuration part was committed' + $(if ($R.Confirmed) { ' and confirmed' } else { '' }) + '; the remaining operational commands were not run.' }
                        return $R
                    }
                }
            }
        }
        if (@($Plan.ConfigLines).Count -gt 0 -and $Plan.ConfirmMinutes -gt 0) { $R.Status = 'applied-confirmed' } else { $R.Status = 'applied' }
        return $R
    } catch {
        $R.Status = 'failed'; $R.Error = "Internal error: $_"
        if ($R.Committed -and -not $R.Confirmed -and $Plan.ConfirmMinutes -gt 0) {
            $R.Status = 'applied-pending-auto-rollback'
            $R.Note = "The change was committed but NOT confirmed. Junos rolls it back by itself $(& $RollbackText)."
        } elseif (-not $R.Committed -and @($R.Steps | Where-Object { $_.Kind -eq 'commit' }).Count -gt 0) {
            $R.Status = 'unknown-check-switch'
            $R.Note = "A commit was sent and its result is unknown. Check 'show system commit' on the switch for psnm $ChangeId."
        }
        return $R
    } finally {
        if ($Cli) { try { Close-JunosCliSession -Session $Cli } catch {} }
    }
}

# Text for "who/what is busy" or $null. -Session.CrawlBusy may be a string or a scriptblock.
function Get-JunosChangeCrawlBusy {
    param([hashtable]$Session)
    $B = $Session.CrawlBusy
    if ($B -is [scriptblock]) { $B = & $B }
    if ($B) { return [string]$B }
    return $null
}

function Get-JunosChangeLogPath {
    param([hashtable]$Session)
    $Dir = [string]$Session.ChangeLogDir
    if (-not $Dir) {
        if ($Session.SnapshotDir) { $Dir = Join-Path (Split-Path -Parent (Resolve-AgentUserPath ([string]$Session.SnapshotDir))) 'ChangeLog' }
        else { $Dir = Join-Path (Get-Location).ProviderPath 'ChangeLog' }
    }
    return (Join-Path $Dir 'changes.jsonl')
}

function Get-JunosChangeDumpDir {
    param([hashtable]$Session)
    if ($Session.DumpDir) { return (Resolve-AgentUserPath ([string]$Session.DumpDir)) }
    if ($Session.SnapshotDir) { return (Join-Path (Split-Path -Parent (Resolve-AgentUserPath ([string]$Session.SnapshotDir))) 'AgentDumps') }
    return (Join-Path (Get-Location).ProviderPath 'AgentDumps')
}

# Called by the console once the operator typed exactly "yes". Re-checks everything that could have
# changed while the prompt waited, runs the devices in order, stops at the first failure, logs every
# device, writes the dump, clears the plan. Returns @{ Ok; ChangeId; Results; DumpPath; LogPath }.
function Invoke-JunosChangeApproved {
    param([Parameter(Mandatory = $true)]$Request, [Parameter(Mandatory = $true)][hashtable]$Session)
    $Out = @{ Ok = $false; ChangeId = $Request.ChangeId; Results = @(); DumpPath = $null; LogPath = (Get-JunosChangeLogPath -Session $Session); Error = $null }
    $Store = $Session.ChangeStore
    try {
        if (-not $Session.ChangesEnabled) { throw $script:JunosChangeEnableHint }
        if (-not $Store -or $Store.Version -ne $Request.StoreVersion) { throw 'The staged plan changed after the review. Nothing was sent; type apply again.' }
        $Busy = Get-JunosChangeCrawlBusy -Session $Session
        if ($Busy) { throw "$Busy. Nothing was sent; wait for it to finish and type apply again." }
        if ([string]::IsNullOrWhiteSpace([string]$Session.JunosUsername) -or [string]::IsNullOrEmpty([string]$Session.JunosPassword)) { throw 'No Juniper login is configured (Settings tab). Nothing was sent.' }
        foreach ($P in @($Request.Plans)) {
            if (-not (Test-JunosChangeIpInScope -IP $P.IP -AllowedScopes @($Session.AllowedScopes))) { throw "$($P.Name) ($($P.IP)) is outside the allowed scopes now. Nothing was sent." }
        }
    } catch {
        $Out.Error = "$_"
        Write-Host "Not applied: $_" -ForegroundColor Red
        return $Out
    }

    $Id = $Request.ChangeId
    $Plans = @($Request.Plans)
    Write-Host ''
    Write-Host "Applying psnm $Id to $($Plans.Count) switch(es), one at a time (the web viewer waits until this finishes) ..." -ForegroundColor Cyan
    $Results = [System.Collections.Generic.List[object]]::new()
    $Records = [System.Collections.Generic.List[object]]::new()
    $Stop = $false
    $N = 0
    $NoteOf = { param($X) if ($X.Error -and $X.Note) { "$($X.Error) $($X.Note)" } elseif ($X.Error) { $X.Error } else { $X.Note } }
    # Each record is appended the moment it exists: a 'started' line before anything is sent to a
    # switch, its result as soon as that switch is done. A Ctrl+C, a closed window or a crash part
    # way through still leaves every switch that was touched in the log.
    $Log = {
        param($Rec)
        try { Write-JunosChangeAudit -Path $Out.LogPath -Record $Rec } catch { Write-Host "Could not write the change log $($Out.LogPath): $_. The outcome is still shown below and in the change result file." -ForegroundColor Red }
    }
    try {
        foreach ($P in $Plans) {
            $N++
            if ($Stop) {
                $X = @{ Plan = $P; Status = 'not-attempted'; Error = $null; Note = 'Not attempted because an earlier switch failed.'; Result = $null }
                $Results.Add($X)
                $Rec = ConvertTo-JunosChangeAuditRecord -Plan $P -Result $null -ChangeId $Id -Status $X.Status -Note (& $NoteOf $X)
                $Records.Add($Rec); & $Log $Rec
                continue
            }
            Write-Host ''
            Write-Host "[$N/$($Plans.Count)] $($P.Short) ($($P.IP))" -ForegroundColor Cyan
            & $Log (ConvertTo-JunosChangeAuditRecord -Plan $P -Result $null -ChangeId $Id -Status 'started' -Note "Sending to $($P.IP) now.")
            $X = @{ Plan = $P; Status = 'unknown-check-switch'; Error = 'interrupted'; Note = "The run stopped while this switch was being changed. Check 'show system commit' on it for psnm $Id."; Result = $null }
            try {
                $Res = Invoke-JunosChangeDevice -Plan $P -Session $Session -ChangeId $Id
                $X = @{ Plan = $P; Status = $Res.Status; Error = $Res.Error; Note = $Res.Note; Result = $Res }
            } finally {
                $Results.Add($X)
                $Rec = ConvertTo-JunosChangeAuditRecord -Plan $P -Result $X.Result -ChangeId $Id -Status $X.Status -Note (& $NoteOf $X)
                $Records.Add($Rec); & $Log $Rec
            }
            $Color = 'Green'
            if ($X.Status -eq 'failed') { $Color = 'Red' } elseif ($X.Status -in @('applied-pending-auto-rollback', 'unknown-check-switch')) { $Color = 'Yellow' }
            Write-Host "    => $($X.Status) - $(Get-JunosChangeStatusText $X.Status)$(if ($X.Error) { ". $($X.Error)" })" -ForegroundColor $Color
            if ($X.Note) { Write-Host "       $($X.Note)" -ForegroundColor Yellow }
            if ($Res.Warnings) { foreach ($Wn in $Res.Warnings) { Write-Host "       warning: $(Protect-AgentConfigText $Wn)" -ForegroundColor Yellow } }
            if ($X.Status -notin @('applied-confirmed', 'applied')) { $Stop = $true }
            if (Get-Command -Name Write-MapperDebugLog -ErrorAction SilentlyContinue) { Write-MapperDebugLog "CHANGE psnm $Id [$($P.IP)] $($X.Status)" }
        }
    } finally {
        # The dump too, even when the loop was interrupted.
        try {
            $DumpDir = Get-JunosChangeDumpDir -Session $Session
            if (-not (Test-Path -LiteralPath $DumpDir)) { New-Item -ItemType Directory -Path $DumpDir -Force | Out-Null }
            $DumpPath = Join-Path $DumpDir "change_$Id.json"
            $Devices = @($Results | ForEach-Object { $_.Plan.Short })
            $Dump = [ordered]@{
                kind = 'PSNetworkMapper change result'; changeId = "psnm $Id"; operator = (Get-JunosChangeOperator); finishedAt = (Get-Date).ToString('o')
                readme = 'One record per switch, in execution order. status: applied-confirmed (committed, confirmed after a fresh login, confirm verified in show system commit), applied (plain commit and/or operational commands ran), applied-pending-auto-rollback (committed but NOT confirmed - Junos reverts it at autoRollbackAt), unknown-check-switch (the tool could not tell - check show system commit on the switch), failed, not-attempted (an earlier switch failed). steps holds every line sent with its (redacted) output. Verify with a rescan and a diag of the same switches.'
                results = @($Records)
                next = "After a rescan of these switches (viewer: Rescan, or a new scan), type: diag -Device $(@($Devices | ForEach-Object { Format-AgentConsoleValue $_ }) -join ',')"
            }
            # For an AI agent to verify from: anonymized when "Anonymize logs" is on (lib\LogPrivacy.ps1).
            if ((Get-Command -Name Test-MapperLogPrivacyEnabled -ErrorAction SilentlyContinue) -and (Test-MapperLogPrivacyEnabled)) { [void](Write-MapperPrivateFile -Path $DumpPath -Text (ConvertTo-AgentJson $Dump)) }
            else { Set-FileContentAtomic -DestinationPath $DumpPath -Content (ConvertTo-AgentJson $Dump) -Encoding utf8 }
            $Out.DumpPath = $DumpPath
        } catch { Write-Host "Could not write the change result file (change_$Id.json) to $(Get-JunosChangeDumpDir -Session $Session): $_. The change log still has the outcome." -ForegroundColor Red }
        $Store.Entries.Clear(); $Store.Version++
    }

    $Out.Results = @($Results)
    $Out.Ok = (@($Results | Where-Object { $_.Status -notin @('applied-confirmed', 'applied') }).Count -eq 0)
    Write-Host ''
    Write-Host 'Result:' -ForegroundColor Cyan
    foreach ($X in $Results) {
        $Color = 'Green'
        if ($X.Status -in @('failed', 'not-attempted')) { $Color = 'Red' } elseif ($X.Status -in @('applied-pending-auto-rollback', 'unknown-check-switch')) { $Color = 'Yellow' }
        Write-Host ("  {0,-30} {1,-30} {2}" -f "$($X.Plan.Short) ($($X.Plan.IP))", $X.Status, (Get-JunosChangeStatusText $X.Status)) -ForegroundColor $Color
    }
    Write-Host "Logged to $($Out.LogPath)" -ForegroundColor DarkGray
    if ($Out.DumpPath) { Write-Host 'Change result written. Give this file to the AI agent:' -ForegroundColor Green; Write-Host $Out.DumpPath }
    $Done = @($Results | Where-Object { $_.Status -in @('applied-confirmed', 'applied') } | ForEach-Object { Format-AgentConsoleValue $_.Plan.Short })
    if ($Done.Count -gt 0) {
        Write-Host "Next: rescan these switches (viewer: Rescan), then type:  diag -Device $($Done -join ',')  to verify." -ForegroundColor Cyan
    }
    Write-Host 'The staged plan has been cleared.' -ForegroundColor DarkGray
    return $Out
}

# The operator answered anything but yes, or the prompt timed out. The plan is kept.
function Invoke-JunosChangeCancelled {
    param([Parameter(Mandatory = $true)]$Request, [Parameter(Mandatory = $true)][hashtable]$Session, [string]$Reason = 'cancelled by the operator')
    $Path = Get-JunosChangeLogPath -Session $Session
    foreach ($P in @($Request.Plans)) {
        try { Write-JunosChangeAudit -Path $Path -Record (ConvertTo-JunosChangeAuditRecord -Plan $P -Result $null -ChangeId $Request.ChangeId -Status 'cancelled' -Note $Reason) } catch {}
    }
    Write-Host "Cancelled ($Reason). Nothing was sent. The plan is kept: 'plan' shows it, 'discard' drops it, 'apply' reviews it again." -ForegroundColor Yellow
}

# ------------------------------------------------------------------------------------------------
# Console verbs (routed here by Invoke-AgentConsoleCommand)
# ------------------------------------------------------------------------------------------------

function Get-JunosChangeHelp {
    @'
Switch changes (only when the server was started with -EnableChanges; nothing touches a switch until you type yes):

  change -Device <name|IP>[,...] -Purpose "<why>" -Command '<junos line>'[,'<junos line>'...]
         [-Rollback "<how to undo an operational command>"] [-ConfirmMinutes <0 or 3-60, default 5>]
                                    Stage lines for one or more switches. Several change lines build one plan.
  plan                              Show the staged plan (exact lines per switch). Nothing is sent.
  discard                           Drop the staged plan.
  apply                             Review the plan, then type the one-time code it asks for (yes-xxxx) to run it.
  changes [-Count <N>]              Show the newest entries of the change log (ChangeLog\changes.jsonl).

Junos lines: wrap each in single quotes and double any ' inside ('it''s'). $, ", ; and | are fine in single quotes.
  Spell every keyword out in full ('delete interfaces ...', not 'del int ...'): abbreviations are refused.
  set/delete/deactivate/activate/insert/rename/annotate/copy/replace pattern/protect/unprotect lines are
  configuration (the second word must be a full hierarchy: interfaces, vlans, protocols, system, ...):
  the tool wraps them in configure exclusive, show | compare, commit check and commit confirmed <N>, and
  confirms only after a fresh SSH login works (else Junos rolls back by itself).
  show/clear/request/restart/ping/traceroute/test lines run in operational mode and are NOT reversible.
  Anything else, and configure/commit/rollback/exit/quit/top/up/edit/load/run/start lines, is refused.
'@
}

# Returns a hashtable merged into the console result: @{ ApprovalRequest; Plans; Staged }.
function Invoke-JunosChangeConsoleCommand {
    param([Parameter(Mandatory = $true)][string]$Command, [hashtable]$Parameters = @{}, [hashtable]$Session = @{})
    $Res = @{ ApprovalRequest = $null; Staged = $null; Plans = $null; Entries = $null }
    if ($Command -eq 'changes') {
        $Count = if ($Parameters.ContainsKey('Count')) { [int]$Parameters['Count'] } else { 10 }
        $Path = Get-JunosChangeLogPath -Session $Session
        $Rows = @(Get-JunosChangeAuditEntries -Path $Path -Count $Count)
        if ($Rows.Count -eq 0) { Write-Host "No changes logged yet ($Path)." -ForegroundColor Yellow }
        else {
            Write-Host "Newest $($Rows.Count) change-log entr$(if ($Rows.Count -eq 1) { 'y' } else { 'ies' }) ($Path):" -ForegroundColor Cyan
            foreach ($Row in $Rows) {
                $When = $Row.timestamp
                if ($When -is [datetime]) { $When = $When.ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture) } else { $When = ([string]$When).Replace('T', ' '); $When = $When.Substring(0, [math]::Min(19, $When.Length)) }
                Write-Host ("  {0}  {1}  {2,-24} {3,-30} {4}" -f $When, $Row.changeId, "$($Row.device.name)", $Row.status, (@($Row.purposes) -join ' / '))
                if ($Row.note) { Write-Host "      $($Row.note)" -ForegroundColor DarkGray }
            }
        }
        $Res.Entries = $Rows
        return $Res
    }
    if (-not $Session.ChangesEnabled) { throw $script:JunosChangeEnableHint }
    $Store = $Session.ChangeStore
    if (-not $Store) { throw 'No change store in this session.' }
    switch ($Command) {
        'change' {
            $Idx = Get-JunosChangeFleetIndex -Session $Session -Store $Store
            $Confirm = $null
            if ($Parameters.ContainsKey('ConfirmMinutes')) { $Confirm = [int]$Parameters['ConfirmMinutes'] }
            $Added = Add-JunosChangeEntry -Store $Store -Index $Idx.Index -Device $Parameters['Device'] -Purpose $Parameters['Purpose'] `
                -Command $Parameters['Command'] -Rollback $Parameters['Rollback'] -ConfirmMinutes $Confirm -AllowedScopes @($Session.AllowedScopes)
            foreach ($E in $Added) {
                $Kinds = @()
                if (@($E.ConfigLines).Count) { $Kinds += "$(@($E.ConfigLines).Count) configuration line(s)" }
                if (@($E.OpLines).Count) { $Kinds += "$(@($E.OpLines).Count) operational command(s), NOT automatically reversible" }
                Write-Host "Staged entry $($E.Id) for $($E.DeviceShort) ($($E.IP)): $($Kinds -join ', ')." -ForegroundColor Green
            }
            $DevCount = @($Store.Entries | ForEach-Object { $_.IP } | Select-Object -Unique).Count
            Write-Host "Plan: $($Store.Entries.Count) entr$(if ($Store.Entries.Count -eq 1) { 'y' } else { 'ies' }) on $DevCount switch(es). Nothing has been sent. Type 'plan' to review, 'apply' to run it." -ForegroundColor DarkGray
            $Res.Staged = $Added
        }
        'plan' {
            if ($Store.Entries.Count -eq 0) { Write-Host 'No changes are staged.' -ForegroundColor Yellow; return $Res }
            $Plans = Get-JunosChangeDevicePlans -Entries $Store.Entries -ChangeId '<id at apply>'
            $Idx = $null
            try { $Idx = (Get-JunosChangeFleetIndex -Session $Session -Store $Store).Index } catch {}
            $W = Get-JunosChangeWarnings -Plans $Plans -Index $Idx
            Write-JunosChangeText (Format-JunosChangeReview -Plans $Plans -Warnings $W -Title 'STAGED PLAN (not applied)' -Username $Session.JunosUsername -CrawlBusy (Get-JunosChangeCrawlBusy -Session $Session))
            Write-Host "Type 'apply' to review and run it, or 'discard' to drop it." -ForegroundColor DarkGray
            $Res.Plans = $Plans
        }
        'discard' {
            $N = $Store.Entries.Count
            $Store.Entries.Clear(); $Store.Version++
            Write-Host "Discarded $N staged entr$(if ($N -eq 1) { 'y' } else { 'ies' }). Nothing was sent." -ForegroundColor Yellow
        }
        'apply' {
            if ($Store.Entries.Count -eq 0) { Write-Host "No changes are staged. Stage them with 'change ...' first." -ForegroundColor Yellow; return $Res }
            $Id = New-JunosChangeId
            $Plans = Get-JunosChangeDevicePlans -Entries $Store.Entries -ChangeId $Id
            $Idx = $null; $SnapName = $null
            try { $C = Get-JunosChangeFleetIndex -Session $Session -Store $Store; $Idx = $C.Index; $SnapName = $C.SnapshotFile } catch { Write-Host "Warning: the snapshot could not be read for the uplink checks ($_)." -ForegroundColor Yellow }
            $W = Get-JunosChangeWarnings -Plans $Plans -Index $Idx
            $Busy = Get-JunosChangeCrawlBusy -Session $Session
            $Text = Format-JunosChangeReview -Plans $Plans -Warnings $W -ChangeId $Id -Username $Session.JunosUsername -CrawlBusy $Busy -SnapshotFile $SnapName
            Write-JunosChangeText $Text
            $Res.Plans = $Plans
            $Res.ReviewText = $Text
            if ($Busy) { return $Res }
            if ([string]::IsNullOrWhiteSpace([string]$Session.JunosUsername) -or [string]::IsNullOrEmpty([string]$Session.JunosPassword)) {
                Write-Host 'BLOCKED: no Juniper login is configured (Settings tab).' -ForegroundColor Red
                return $Res
            }
            $Res.ApprovalRequest = @{ ChangeId = $Id; Plans = $Plans; DeviceCount = @($Plans).Count; StoreVersion = $Store.Version; WarningCount = @($W).Count; ReviewText = $Text
                ApprovalToken = (Get-JunosChangeApprovalToken -ChangeId $Id) }
        }
    }
    return $Res
}

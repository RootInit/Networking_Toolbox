# Unattended (scheduled) crawls: Start-NetworkMapper.ps1 -Unattended and -SaveUnattendedSecret.
#
# Secrets: the switch login an unattended run uses is stored by -SaveUnattendedSecret in
# UnattendedSecrets.json next to the configuration, each value protected with Windows DPAPI in CurrentUser scope
# (ConvertFrom-SecureString without -Key). Only the same Windows account on the same computer can read
# it back, so the scheduled task must run as the account that saved it. Nothing is ever stored in
# plaintext: off Windows (pwsh on Linux/macOS) ConvertFrom-SecureString without -Key only hex-encodes
# the text, so the store refuses to work there rather than fall back.
#
# Trade-off (README "Unattended and scheduled crawls"): anything running as that Windows account -
# including malware in that account's session - can decrypt the store, exactly as it could read a
# password the user types. DPAPI protects against other accounts, a copied disk or a backup of the file.
#
# Exit codes of an unattended run: 0 ok; 1 the crawl had problems (stopped early, a device not
# scanned Ok, the snapshot not written); 2 configuration or credential error (nothing was crawled).
# With -QuickCheck (lib\QuickCheck.ps1): 0 every switch checked answered; 1 some did not, the check
# stopped early or its snapshot was not written; 2 configuration or credential error, or no finished
# snapshot to build on yet (nothing was checked). A quick run's summary is UnattendedLogs\QuickRun_<time>.log
# (the newest $script:MapperQuickRunLogKeep kept) and its log Network_Maps\QuickCheck_Debug.log, so
# a check every few minutes never pushes the crawls' own Run_*.log files or Mapper_Debug.log out.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&.

. (Join-Path $PSScriptRoot 'FileHelpers.ps1')
# Invoke-FleetCrawl, Test-IpInAllowedScopes, and (through AgentExport.ps1) the snapshot reader and
# lib\ChangeReport.ps1.
. (Join-Path $PSScriptRoot 'FleetCrawl.ps1')

$script:MapperSecretFormat = 'PSNetworkMapper-UnattendedSecrets'
# Quick-check run summaries kept (UnattendedLogs\QuickRun_*.log): a day at one check an hour, or
# four hours at one every five minutes.
$script:MapperQuickRunLogKeep = 48
# The only keys the store accepts; anything else in the file is ignored.
$script:MapperSecretKeys = @('JunosUsername', 'JunosPassword')
$script:MapperUnattendedExit = @{ Ok = 0; CrawlProblems = 1; ConfigError = 2 }

function Test-MapperDpapiAvailable {
    return ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
}

# The DPAPI codec: plaintext <-> the hex blob ConvertFrom-SecureString writes without -Key.
function Get-MapperDpapiCodec {
    return @{
        Name = 'DPAPI-CurrentUser'
        Protect = { param([string]$Plain) ConvertFrom-SecureString -SecureString (ConvertTo-SecureString -String $Plain -AsPlainText -Force) }
        Unprotect = { param([string]$Blob) [System.Net.NetworkCredential]::new('', (ConvertTo-SecureString -String $Blob)).Password }
    }
}

function Get-MapperCurrentAccount {
    if (Test-MapperDpapiAvailable) {
        try { return [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch {}
    }
    return [string][System.Environment]::UserName
}

# -Codec is for tests only (a stand-in that runs off Windows); without it DPAPI is required.
function Resolve-MapperSecretCodec {
    param([hashtable]$Codec)
    if ($Codec) { return $Codec }
    if (-not (Test-MapperDpapiAvailable)) {
        throw "Unattended secrets need Windows DPAPI, which this platform does not have ($([System.Environment]::OSVersion.Platform)). On Linux/macOS, ConvertFrom-SecureString without -Key would store the text merely hex-encoded, so the mapper refuses instead of storing secrets in plaintext. Run unattended crawls from Windows (Windows PowerShell 5.1 or pwsh 7 on Windows)."
    }
    return (Get-MapperDpapiCodec)
}

# Writes the store. -Values: name -> plaintext string ($null/empty values are left out).
function Save-MapperUnattendedSecret {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][hashtable]$Values, [hashtable]$Codec)
    $C = Resolve-MapperSecretCodec -Codec $Codec
    $Entries = [ordered]@{}
    foreach ($K in $script:MapperSecretKeys) {
        if ($Values.ContainsKey($K) -and -not [string]::IsNullOrEmpty([string]$Values[$K])) { $Entries[$K] = [string](& $C.Protect ([string]$Values[$K])) }
    }
    $Doc = [ordered]@{
        format = $script:MapperSecretFormat
        version = 1
        protection = $C.Name
        account = (Get-MapperCurrentAccount)
        computer = [System.Environment]::MachineName
        saved = (Get-Date).ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
        note = 'Values are protected with Windows DPAPI for the account and computer above; only that account on that computer can read them. The scheduled task must run as that account.'
        entries = $Entries
    }
    $Json = $Doc | ConvertTo-Json -Depth 5
    $Dir = Split-Path -Parent $Path
    if ($Dir -and -not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
    Set-FileContentAtomic -DestinationPath $Path -Content $Json -Encoding utf8
    if ((Test-MapperDpapiAvailable) -and (Get-Command -Name Protect-JunosSensitiveFileAcl -ErrorAction SilentlyContinue)) { Protect-JunosSensitiveFileAcl -Path $Path }
}

# Reads the store -> @{ Values = name -> plaintext; Account; Computer; Saved }. Throws a message that
# names the account the file belongs to when it cannot be decrypted.
function Read-MapperUnattendedSecret {
    param([Parameter(Mandatory = $true)][string]$Path, [hashtable]$Codec)
    $C = Resolve-MapperSecretCodec -Codec $Codec
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "No unattended secrets file at $Path. Run .\Start-NetworkMapper.ps1 -SaveUnattendedSecret once, interactively, as the Windows account the scheduled task will run as."
    }
    try { $Doc = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $Path), [System.Text.Encoding]::UTF8) | ConvertFrom-Json } catch { throw "$Path is not readable JSON ($($_.Exception.Message)). Run -SaveUnattendedSecret again to recreate it." }
    if ([string]$Doc.format -ne $script:MapperSecretFormat) { throw "$Path is not an unattended secrets file (format '$($Doc.format)')." }
    if ([string]$Doc.protection -ne $C.Name) { throw "$Path was protected with '$($Doc.protection)', not '$($C.Name)'. Run -SaveUnattendedSecret again." }
    $Values = @{}
    if ($null -ne $Doc.entries) {
        foreach ($P in $Doc.entries.PSObject.Properties) {
            if ($script:MapperSecretKeys -notcontains $P.Name) { continue }
            try { $Values[$P.Name] = [string](& $C.Unprotect ([string]$P.Value)) }
            catch {
                throw "Could not decrypt $Path (entry $($P.Name)): it was saved by '$($Doc.account)' on '$($Doc.computer)', and this process runs as '$(Get-MapperCurrentAccount)' on '$([System.Environment]::MachineName)'. DPAPI only lets the same account on the same computer read it: run the scheduled task as '$($Doc.account)', or run -SaveUnattendedSecret again as this account. ($($_.Exception.Message))"
            }
        }
    }
    return @{ Values = $Values; Account = [string]$Doc.account; Computer = [string]$Doc.computer; Saved = [string]$Doc.saved }
}

# Configuration.json -> @{ Parsed; Error }. Never prompts.
function Read-MapperConfigForUnattended {
    param([string]$ConfigPath)
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        return @{ Parsed = $null; Error = "$ConfigPath does not exist. Run .\Start-NetworkMapper.ps1 interactively first and save the switch login and Allowed Scopes in the viewer's Settings tab." }
    }
    try {
        $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $ConfigPath), [System.Text.Encoding]::UTF8)
        return @{ Parsed = ($Text | ConvertFrom-Json); Error = $null }
    } catch {
        return @{ Parsed = $null; Error = "Could not read ${ConfigPath}: $($_.Exception.Message)" }
    }
}

function Get-MapperAllowedScopesFromConfig {
    param($Parsed)
    if ($null -eq $Parsed -or $null -eq $Parsed.settings) { return @() }
    return @($Parsed.settings.allowedScopes | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { ([string]$_).Trim() })
}

# The interactive half: prompts once and writes the store. -ReadSecret / -ReadLine are scriptblocks
# taking a prompt (tests pass fakes); by default Read-Host.
function Set-MapperUnattendedSecret {
    param(
        [Parameter(Mandatory = $true)][string]$ConfigPath,
        [Parameter(Mandatory = $true)][string]$SecretPath,
        [scriptblock]$ReadSecret,
        [scriptblock]$ReadLine,
        [hashtable]$Codec
    )
    $C = Resolve-MapperSecretCodec -Codec $Codec
    if (-not $ReadSecret) { $ReadSecret = { param($Prompt) [System.Net.NetworkCredential]::new('', (Read-Host -Prompt $Prompt -AsSecureString)).Password } }
    if (-not $ReadLine) { $ReadLine = { param($Prompt) Read-Host -Prompt $Prompt } }

    $Values = @{}
    $Parsed = (Read-MapperConfigForUnattended -ConfigPath $ConfigPath).Parsed

    $CfgUser = $null; $CfgPass = $null
    if ($Parsed -and $Parsed.credentials) { $CfgUser = [string]$Parsed.credentials.username; $CfgPass = [string]$Parsed.credentials.password }
    $UseCfg = $false
    if ($CfgUser -and $CfgPass) {
        $A = [string](& $ReadLine "Use the switch login saved in the configuration (user '$CfgUser')? (Y/n)")
        $UseCfg = ($A -notmatch '^(?i)n')
    }
    if ($UseCfg) { $Values.JunosUsername = $CfgUser; $Values.JunosPassword = $CfgPass }
    else {
        $U = ([string](& $ReadLine 'Juniper switch username')).Trim()
        if ($U -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}\z') { throw "Invalid username '$U': it must start with a letter or digit and contain only letters, digits, '.', '_' or '-'. Nothing was saved." }
        $P = [string](& $ReadSecret "Password for '$U'")
        if ([string]::IsNullOrEmpty($P)) { throw 'The switch password cannot be empty. Nothing was saved.' }
        $Values.JunosUsername = $U; $Values.JunosPassword = $P
    }

    Save-MapperUnattendedSecret -Path $SecretPath -Values $Values -Codec $C
    $Account = Get-MapperCurrentAccount
    Write-Host "Saved $SecretPath (protected with $($C.Name) for '$Account' on $([System.Environment]::MachineName))." -ForegroundColor Green
    Write-Host "Stored: $(@($script:MapperSecretKeys | Where-Object { $Values.ContainsKey($_) }) -join ', ')." -ForegroundColor DarkGray
    Write-Host "The scheduled task must run as '$Account' on this computer - DPAPI lets no other account read the file. See Register-MapperSchedule.ps1." -ForegroundColor Cyan
    return @{ Path = $SecretPath; Account = $Account; Keys = @($script:MapperSecretKeys | Where-Object { $Values.ContainsKey($_) }) }
}

# Replaces every given secret value (whole, case-sensitive, 4+ characters) with <redacted>, longest
# first. Used on the run summary and the debug-log copy of it.
function Protect-MapperSecretText {
    param([AllowNull()][AllowEmptyString()][string]$Text, [string[]]$Secrets)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $Out = $Text
    foreach ($S in @($Secrets | Where-Object { $_ -and $_.Length -ge 4 } | Sort-Object -Property Length -Descending)) {
        $Out = $Out.Replace([string]$S, '<redacted>')
    }
    return $Out
}

# ------------------------------------------------------------------------------------------------
# The run
# ------------------------------------------------------------------------------------------------

# Never prompts and never throws: every failure becomes an exit code, a line in the per-run summary file
# (UnattendedLogs\Run_<time>.log) and, once the crawl has started, a line in the debug log.
# Returns @{ ExitCode; SummaryPath; Report; ReportFiles; SnapshotFile }.
# -Codec: test seam (see Run-Tests.ps1).
function Invoke-MapperUnattendedRun {
    param(
        [string]$SwitchIP,
        [Parameter(Mandatory = $true)][string]$ScriptDir,
        [int]$MaxConcurrent = 50,
        [switch]$Log,
        [switch]$ColdStart,
        [switch]$FullCrawl,
        [string]$ConfigPath,
        [string]$SnapshotDir,
        [string]$DebugLogPath,
        [string]$WorkerPath,
        [string]$SecretPath,
        [string]$RunLogDir,
        [string]$AgentContextFile,
        [hashtable]$Codec,
        [int]$KeepRunLogs = 90,
        [switch]$QuickCheck
    )
    $Ci = [System.Globalization.CultureInfo]::InvariantCulture
    if (-not $ConfigPath) { $ConfigPath = Join-Path $ScriptDir 'Configuration.json' }
    if (-not $SnapshotDir) { $SnapshotDir = Join-Path $ScriptDir 'Network_Maps' }
    if (-not $DebugLogPath) {
        if ($QuickCheck) { $DebugLogPath = Join-Path $SnapshotDir 'QuickCheck_Debug.log' } else { $DebugLogPath = Join-Path $ScriptDir 'Mapper_Debug.log' }
    }
    if (-not $WorkerPath) { $WorkerPath = Join-Path $ScriptDir 'lib\Get-JunosNodeData.ps1' }
    if (-not $SecretPath) { $SecretPath = Join-Path $ScriptDir 'UnattendedSecrets.json' }
    if (-not $RunLogDir) { $RunLogDir = Join-Path $ScriptDir 'UnattendedLogs' }

    $Started = Get-Date
    $Stamp = $Started.ToString('yyyy-MM-dd_HHmmss', $Ci)
    # The process-wide switch is put back as it was at the end (a test, or a caller that runs on).
    $PrivacyBefore = Get-MapperLogPrivacyActivePath
    $Out = @{ ExitCode = $script:MapperUnattendedExit.ConfigError; SummaryPath = $null; Report = $null; ReportFiles = $null; SnapshotFile = $null }
    $Lines = [System.Collections.Generic.List[string]]::new()
    $Secrets = [System.Collections.Generic.List[string]]::new()
    $CrawlStarted = $false
    $Note = {
        param([string]$Text, [string]$Color)
        $Lines.Add("[$((Get-Date).ToString('HH:mm:ss', $Ci))] $Text")
        if (-not $Color) { $Color = 'White' }
        Write-Host $Text -ForegroundColor $Color
    }
    $What = "seed $SwitchIP"
    if ($QuickCheck) { $What = 'quick check' }
    & $Note "PS_NetworkMapper unattended run started $($Started.ToString('o', $Ci)) as $(Get-MapperCurrentAccount) on $([System.Environment]::MachineName); $What." 'Cyan'

    try {
        # ---- configuration and credentials (exit 2 on any problem; nothing is crawled)
        if (-not $QuickCheck -and [string]::IsNullOrWhiteSpace($SwitchIP)) { throw [System.ArgumentException]::new('-Unattended needs -SwitchIP <seed switch address>.') }
        if (-not $QuickCheck -and $SwitchIP -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$') { throw [System.ArgumentException]::new("-SwitchIP '$SwitchIP' is not an IP address or host name.") }

        $Store = $null
        try { $Store = Read-MapperUnattendedSecret -Path $SecretPath -Codec $Codec }
        catch { throw [System.ArgumentException]::new("$($_.Exception.Message)") }
        $SV = $Store.Values
        foreach ($K in @($SV.Keys)) { if ($SV[$K] -and ([string]$SV[$K]).Length -ge 4 -and $K -ne 'JunosUsername') { $Secrets.Add([string]$SV[$K]) } }
        & $Note "Secrets: $SecretPath (saved by $($Store.Account) on $($Store.Computer), $($Store.Saved))."

        $Cfg = Read-MapperConfigForUnattended -ConfigPath $ConfigPath
        if ($Cfg.Error) { throw [System.ArgumentException]::new($Cfg.Error) }
        $Parsed = $Cfg.Parsed
        # "Anonymize logs" (lib\LogPrivacy.ps1) for this run: its logs, summary and reports.
        if ($Parsed -and (Get-MapperAnonymizeLogsSetting $Parsed.settings)) {
            $null = Set-MapperLogPrivacy -ProjectRoot $ScriptDir -Enabled $true
            & $Note 'Anonymize logs is on: the logs, this summary and the reports are written anonymized.' 'DarkGray'
        }
        $User = [string]$SV.JunosUsername; $Pass = [string]$SV.JunosPassword
        if ((-not $User -or -not $Pass) -and $Parsed -and $Parsed.credentials) {
            $User = [string]$Parsed.credentials.username; $Pass = [string]$Parsed.credentials.password
            if ($Pass -and $Pass.Length -ge 4) { $Secrets.Add($Pass) }
            & $Note 'Switch login: from the configuration file (none in the secrets file).' 'DarkGray'
        }
        if (-not $User -or -not $Pass) { throw [System.ArgumentException]::new('No Juniper switch login is available: run .\Start-NetworkMapper.ps1 -SaveUnattendedSecret.') }
        $Scopes = Get-MapperAllowedScopesFromConfig -Parsed $Parsed
        if ($Scopes.Count -eq 0) { throw [System.ArgumentException]::new("No Allowed Scopes are set in $ConfigPath, so the crawl has no boundary. Add them in the viewer's Settings tab.") }
        if (-not $QuickCheck -and -not (Test-IpInAllowedScopes -IP $SwitchIP -AllowedScopes $Scopes)) { throw [System.ArgumentException]::new("-SwitchIP $SwitchIP is outside the Allowed Scopes ($($Scopes -join ', ')).") }
        if (-not (Test-Path -LiteralPath $WorkerPath -PathType Leaf)) { throw [System.ArgumentException]::new("$WorkerPath is missing. Copy the complete lib folder next to Start-NetworkMapper.ps1.") }
        if (-not (Test-Path -LiteralPath $SnapshotDir)) { New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null }

        if ($QuickCheck) {
            $Out.ExitCode = $script:MapperUnattendedExit.CrawlProblems
            $CrawlStarted = $true
            $Progress = @{}
            & $Note "Quick check of the switches in the newest snapshot (Allowed Scopes: $($Scopes -join ', '))..." 'Cyan'
            $Result = $null
            try {
                $Result = Invoke-FleetQuickCheck -AllowedScopes $Scopes -MaxConcurrent $MaxConcurrent -WorkerPath $WorkerPath -Username $User -Password $Pass `
                    -SnapshotDir $SnapshotDir -ProgressTable $Progress -DebugLogPath $DebugLogPath -Log:$Log
            } catch { & $Note "The quick check failed: $($_.Exception.Message)" 'Red' }
            foreach ($S in @($Progress.Summary)) { if ($S -and $S.Text) { $Lines.Add("  $($S.Text)") } }
            $Ok = $false
            if ($null -ne $Result) {
                # Nothing to build on (no finished snapshot yet) or a worker without -Quick: nothing was
                # checked, which is a setup problem (exit 2), not a switch problem.
                if ($Result.Error -and -not $Result.BaseSnapshot) { $CrawlStarted = $false; throw [System.ArgumentException]::new("Nothing was quick-checked: $($Result.Error).") }
                $Out.SnapshotFile = [string]$Result.OutputFile
                $Out.Report = $Result.Report
                $Out.ReportFiles = $Result.ReportFiles
                $I = $Result.CrawlInfo
                $Written = ($Result.OutputFile -and (Test-Path -LiteralPath $Result.OutputFile -PathType Leaf))
                $Ok = $Written -and -not $Result.Aborted -and [int]$I.Failed -eq 0
                & $Note "Quick check finished: $($I.Answered) of $($I.Checked) switch(es) answered$(if ($Result.Aborted) { ", STOPPED EARLY: $($Result.AbortReason)" })$(if (-not $Written) { ', snapshot NOT written' })." $(if ($Ok) { 'Green' } else { 'Yellow' })
                if ($Result.Report) { & $Note "Changes: $($Result.Report.headline)" $(if ($Result.Report.hasProblems) { 'Yellow' } else { 'White' }) }
                if ($Result.ReportFiles) { & $Note "  $($Result.ReportFiles.Markdown)" }
            }
            if ($Ok) { $Out.ExitCode = $script:MapperUnattendedExit.Ok } else { $Out.ExitCode = $script:MapperUnattendedExit.CrawlProblems }
        } else {
            # The previous snapshot, found before the crawl writes its own first file.
            $PrevFile = @(Get-AgentSnapshotFiles -SnapshotDir $SnapshotDir) | Select-Object -First 1

            # ---- the crawl (problems from here on are exit 1)
            $Out.ExitCode = $script:MapperUnattendedExit.CrawlProblems
            $CrawlStarted = $true
            $Progress = @{}
            $CrawlArgs = @{
                StartIP = $SwitchIP; AllowedScopes = $Scopes; MaxConcurrent = $MaxConcurrent; WorkerPath = $WorkerPath
                Username = $User; Password = $Pass; SnapshotDir = $SnapshotDir; ProgressTable = $Progress
                DebugLogPath = $DebugLogPath; Log = [bool]$Log; ColdStart = [bool]$ColdStart; FullCrawl = [bool]$FullCrawl
                ViewerHint = 'Unattended run: no viewer. The change report and the run summary are written next to the snapshot and in UnattendedLogs.'
            }
            if ($AgentContextFile) { $CrawlArgs.AgentContextPath = $AgentContextFile; if ($Parsed.devices) { $CrawlArgs.AgentContextLocations = @($Parsed.devices) } }
            & $Note "Crawling from $SwitchIP (Allowed Scopes: $($Scopes -join ', '))..." 'Cyan'
            $Result = $null
            try { $Result = Invoke-FleetCrawl @CrawlArgs }
            catch { & $Note "The crawl failed: $($_.Exception.Message)" 'Red' }
            foreach ($S in @($Progress.Summary)) { if ($S -and $S.Text) { $Lines.Add("  $($S.Text)") } }

            $CrawlOk = $false
            $Topology = @()
            if ($null -ne $Result) {
                $Out.SnapshotFile = [string]$Result.OutputFile
                $Topology = @($Result.Topology | Where-Object { $null -ne $_ })
                $NotOk = @($Topology | Where-Object { [string]$_.ScanStatus -ne 'Ok' }).Count
                $Written = (Test-Path -LiteralPath $Result.OutputFile -PathType Leaf)
                $CrawlOk = (-not $Result.Aborted) -and $NotOk -eq 0 -and $Written -and $Topology.Count -gt 0
                & $Note "Crawl finished: $($Topology.Count) device(s), $NotOk not scanned Ok$(if ($Result.Aborted) { ", STOPPED EARLY: $($Result.AbortReason)" })$(if (-not $Written) { ', snapshot NOT written' })." $(if ($CrawlOk) { 'Green' } else { 'Yellow' })
            }

            # ---- change report (never fails the run beyond what the crawl already decided)
            if ($null -ne $Result -and $Topology.Count -gt 0) {
                try {
                    $CrOut = Write-MapperCrawlChangeReport -Result $Result -SnapshotDir $SnapshotDir -PreviousFile $PrevFile
                    $Report = $CrOut.Report
                    $Out.Report = $Report
                    $Out.ReportFiles = $CrOut.ReportFiles
                    & $Note "Change report: $($Report.headline)" $(if ($Report.hasProblems) { 'Yellow' } else { 'White' })
                    & $Note "  $($Out.ReportFiles.Markdown)"

                } catch {
                    & $Note "The change report could not be written: $($_.Exception.Message)" 'Red'
                }
            }
            if ($CrawlOk) { $Out.ExitCode = $script:MapperUnattendedExit.Ok } else { $Out.ExitCode = $script:MapperUnattendedExit.CrawlProblems }
        }
    } catch {
        $Code = $script:MapperUnattendedExit.ConfigError
        if ($CrawlStarted) { $Code = $script:MapperUnattendedExit.CrawlProblems }
        $Out.ExitCode = $Code
        & $Note "$(if ($Code -eq 2) { 'CONFIGURATION ERROR' } else { 'ERROR' }): $($_.Exception.Message)" 'Red'
    }

    $Meaning = switch ($Out.ExitCode) { 0 { 'ok' } 1 { 'crawl problems - see above' } default { 'configuration or credential error - nothing was crawled' } }
    if ($QuickCheck) { $Meaning = switch ($Out.ExitCode) { 0 { 'ok' } 1 { 'some switches did not answer, or the snapshot was not written - see above' } default { 'configuration or credential error, or no snapshot yet - nothing was checked' } } }
    & $Note "Finished in $([int]((Get-Date) - $Started).TotalSeconds)s, exit code $($Out.ExitCode) ($Meaning)." $(if ($Out.ExitCode -eq 0) { 'Green' } else { 'Yellow' })

    # ---- the per-run summary file and the debug log (secrets scrubbed from both)
    $Scrubbed = @(foreach ($L in $Lines) { Protect-MapperSecretText -Text $L -Secrets $Secrets.ToArray() })
    try {
        if (-not (Test-Path -LiteralPath $RunLogDir)) { New-Item -ItemType Directory -Path $RunLogDir -Force | Out-Null }
        # Names are per second; a second run within the same second (a retry, a manual run next to the
        # task) must not overwrite the first one's summary.
        $Prefix = 'Run'; $Keep = $KeepRunLogs
        if ($QuickCheck) { $Prefix = 'QuickRun'; $Keep = $script:MapperQuickRunLogKeep }
        $Out.SummaryPath = Join-Path $RunLogDir "$($Prefix)_$Stamp.log"
        $Suffix = 1
        while (Test-Path -LiteralPath $Out.SummaryPath) { $Suffix++; $Out.SummaryPath = Join-Path $RunLogDir "$($Prefix)_${Stamp}_$Suffix.log" }
        $SummaryText = (($Scrubbed -join "`r`n") + "`r`n")
        if (Test-MapperLogPrivacyEnabled) { $SummaryText = ConvertTo-MapperPrivateText -Text $SummaryText -SecretValues $Secrets.ToArray() }
        [System.IO.File]::WriteAllText((Resolve-PathForDotNetIo -Path $Out.SummaryPath), $SummaryText, (New-Object System.Text.UTF8Encoding($false)))
        $Old = @(Get-ChildItem -LiteralPath $RunLogDir -File -Filter "$($Prefix)_*.log" | Sort-Object -Property Name -Descending | Select-Object -Skip $Keep)
        foreach ($F in $Old) { Remove-Item -LiteralPath $F.FullName -Force -ErrorAction SilentlyContinue }
    } catch { Write-Warning "Could not write the run summary in ${RunLogDir}: $_" }
    if ($DebugLogPath) {
        try {
            if (Get-Command -Name Add-JunosLogText -ErrorAction SilentlyContinue) { Add-JunosLogText -Path $DebugLogPath -Lines @($Scrubbed | ForEach-Object { "UNATTENDED: $_" }) }
            elseif (-not (Test-MapperLogPrivacyEnabled)) { [System.IO.File]::AppendAllText((Resolve-PathForDotNetIo -Path $DebugLogPath), ((@($Scrubbed | ForEach-Object { "UNATTENDED: $_" }) -join "`r`n") + "`r`n")) }
        } catch {}
    }
    if ((Get-MapperLogPrivacyActivePath) -ne $PrivacyBefore) { [System.Environment]::SetEnvironmentVariable('PSNM_ANONYMIZE_LOGS_MAP', $(if ($PrivacyBefore) { $PrivacyBefore } else { $null })) }
    return $Out
}

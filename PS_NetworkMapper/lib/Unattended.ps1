# Unattended (scheduled) crawls: Start-NetworkMapper.ps1 -Unattended and -SaveUnattendedSecret.
#
# Secrets: an unattended run cannot type the encryption password, so -SaveUnattendedSecret stores it
# (and the switch login, and the optional SMTP password / webhook URL) in UnattendedSecrets.json next
# to the configuration, each value protected with Windows DPAPI in CurrentUser scope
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
# scanned Ok, the snapshot not written) or an alert could not be sent; 2 configuration or credential
# error (nothing was crawled).
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&.

. (Join-Path $PSScriptRoot 'TopologyCrypto.ps1')
. (Join-Path $PSScriptRoot 'FileHelpers.ps1')
. (Join-Path $PSScriptRoot 'MapperAlerts.ps1')
# Invoke-FleetCrawl, Test-IpInAllowedScopes, and (through AgentExport.ps1) the snapshot reader and
# lib\ChangeReport.ps1.
. (Join-Path $PSScriptRoot 'FleetCrawl.ps1')

$script:MapperSecretFormat = 'PSNetworkMapper-UnattendedSecrets'
# The only keys the store accepts; anything else in the file is ignored.
$script:MapperSecretKeys = @('EncryptionPassword', 'JunosUsername', 'JunosPassword', 'SmtpPassword', 'WebhookUrl')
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

# Configuration.json(.enc) -> @{ Parsed; Error }. Never prompts.
function Read-MapperConfigForUnattended {
    param([string]$ConfigPath, [switch]$NoEncryption, [string]$EncryptionPassword)
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        return @{ Parsed = $null; Error = "$ConfigPath does not exist. Run .\Start-NetworkMapper.ps1$(if ($NoEncryption) { ' -NoEncryption' }) interactively first and save the switch login and Allowed Scopes in the viewer's Settings tab." }
    }
    try {
        $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $ConfigPath), [System.Text.Encoding]::UTF8)
        if ($NoEncryption) { return @{ Parsed = ($Text | ConvertFrom-Json); Error = $null } }
        if ([string]::IsNullOrEmpty($EncryptionPassword)) { return @{ Parsed = $null; Error = 'No encryption password is stored for unattended runs. Run .\Start-NetworkMapper.ps1 -SaveUnattendedSecret (or use -NoEncryption on purpose).' } }
        $Plain = Unprotect-TopologyPayload -Envelope ($Text | ConvertFrom-Json) -Password $EncryptionPassword -ExpectedFormats @('PSNetworkMapper-EncryptedConfig')
        return @{ Parsed = ($Plain | ConvertFrom-Json); Error = $null }
    } catch {
        return @{ Parsed = $null; Error = "Could not open ${ConfigPath}: $($_.Exception.Message) If the encryption password changed, run -SaveUnattendedSecret again." }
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
        [switch]$NoEncryption,
        [scriptblock]$ReadSecret,
        [scriptblock]$ReadLine,
        [hashtable]$Codec
    )
    $C = Resolve-MapperSecretCodec -Codec $Codec
    if (-not $ReadSecret) { $ReadSecret = { param($Prompt) [System.Net.NetworkCredential]::new('', (Read-Host -Prompt $Prompt -AsSecureString)).Password } }
    if (-not $ReadLine) { $ReadLine = { param($Prompt) Read-Host -Prompt $Prompt } }

    $Existing = @{}
    if (Test-Path -LiteralPath $SecretPath -PathType Leaf) {
        try { $Existing = (Read-MapperUnattendedSecret -Path $SecretPath -Codec $C).Values } catch { Write-Host "The existing $SecretPath cannot be read ($_); it will be replaced." -ForegroundColor Yellow }
    }
    $Values = @{}
    $Parsed = $null
    if (-not $NoEncryption) {
        if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { throw "$ConfigPath does not exist yet. Run .\Start-NetworkMapper.ps1 interactively first, choose the encryption password and save the switch login and Allowed Scopes in the viewer's Settings tab." }
        $Opened = $null
        for ($Attempt = 1; $Attempt -le 3 -and $null -eq $Opened; $Attempt++) {
            $Pw = [string](& $ReadSecret 'Encryption password for Configuration.json.enc and the snapshots')
            if ([string]::IsNullOrEmpty($Pw)) { Write-Host 'The password cannot be empty.' -ForegroundColor Red; continue }
            $R = Read-MapperConfigForUnattended -ConfigPath $ConfigPath -EncryptionPassword $Pw
            if ($R.Error) { Write-Host "That password does not open Configuration.json.enc." -ForegroundColor Red } else { $Opened = $R.Parsed; $Values.EncryptionPassword = $Pw }
        }
        if ($null -eq $Opened) { throw 'Configuration.json.enc could not be opened with the password typed; nothing was saved.' }
        $Parsed = $Opened
    } elseif (Test-Path -LiteralPath $ConfigPath -PathType Leaf) {
        $R = Read-MapperConfigForUnattended -ConfigPath $ConfigPath -NoEncryption
        $Parsed = $R.Parsed
    }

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

    foreach ($Pair in @(@('SmtpPassword', 'SMTP password for alerts'), @('WebhookUrl', 'Webhook URL for alerts (https://...)'))) {
        $Key = $Pair[0]
        $Hint = $(if ($Existing.ContainsKey($Key)) { 'Enter = keep the stored one, - = remove it' } else { 'Enter = none' })
        $V = [string](& $ReadSecret "$($Pair[1]) ($Hint)")
        if ($V -eq '-') { continue }
        if ([string]::IsNullOrEmpty($V)) { if ($Existing.ContainsKey($Key)) { $Values[$Key] = $Existing[$Key] }; continue }
        if ($Key -eq 'WebhookUrl' -and $V -notmatch '^https://\S+$') { throw 'The webhook URL must start with https:// and contain no spaces. Nothing was saved.' }
        $Values[$Key] = $V
    }

    Save-MapperUnattendedSecret -Path $SecretPath -Values $Values -Codec $C
    $Account = Get-MapperCurrentAccount
    Write-Host "Saved $SecretPath (protected with $($C.Name) for '$Account' on $([System.Environment]::MachineName))." -ForegroundColor Green
    Write-Host "Stored: $(@($script:MapperSecretKeys | Where-Object { $Values.ContainsKey($_) }) -join ', ')." -ForegroundColor DarkGray
    Write-Host "The scheduled task must run as '$Account' on this computer - DPAPI lets no other account read the file. See Register-MapperSchedule.ps1." -ForegroundColor Cyan
    return @{ Path = $SecretPath; Account = $Account; Keys = @($script:MapperSecretKeys | Where-Object { $Values.ContainsKey($_) }) }
}

# ------------------------------------------------------------------------------------------------
# The run
# ------------------------------------------------------------------------------------------------

# Never prompts and never throws: every failure becomes an exit code, a line in the per-run summary file
# (UnattendedLogs\Run_<time>.log) and, once the crawl has started, a line in the debug log.
# Returns @{ ExitCode; SummaryPath; Report; ReportFiles; Alerts; SnapshotFile }.
# -Codec, -SmtpSender, -WebhookSender: test seams (see Run-Tests.ps1).
function Invoke-MapperUnattendedRun {
    param(
        [string]$SwitchIP,
        [Parameter(Mandatory = $true)][string]$ScriptDir,
        [switch]$NoEncryption,
        [int]$MaxConcurrent = 25,
        [switch]$Log,
        [string]$ConfigPath,
        [string]$SnapshotDir,
        [string]$DebugLogPath,
        [string]$WorkerPath,
        [string]$SecretPath,
        [string]$SettingsPath,
        [string]$RunLogDir,
        [string]$AgentContextFile,
        [hashtable]$Codec,
        [scriptblock]$SmtpSender,
        [scriptblock]$WebhookSender,
        [int]$KeepRunLogs = 90
    )
    $Ci = [System.Globalization.CultureInfo]::InvariantCulture
    if (-not $ConfigPath) { $ConfigPath = Join-Path $ScriptDir $(if ($NoEncryption) { 'Configuration.json' } else { 'Configuration.json.enc' }) }
    if (-not $SnapshotDir) { $SnapshotDir = Join-Path $ScriptDir 'Network_Maps' }
    if (-not $DebugLogPath) { $DebugLogPath = Join-Path $ScriptDir 'Mapper_Debug.log' }
    if (-not $WorkerPath) { $WorkerPath = Join-Path $ScriptDir 'lib\Get-JunosNodeData.ps1' }
    if (-not $SecretPath) { $SecretPath = Join-Path $ScriptDir 'UnattendedSecrets.json' }
    if (-not $SettingsPath) { $SettingsPath = Join-Path $ScriptDir 'Unattended.json' }
    if (-not $RunLogDir) { $RunLogDir = Join-Path $ScriptDir 'UnattendedLogs' }

    $Started = Get-Date
    $Stamp = $Started.ToString('yyyy-MM-dd_HHmmss', $Ci)
    $Out = @{ ExitCode = $script:MapperUnattendedExit.ConfigError; SummaryPath = $null; Report = $null; ReportFiles = $null; Alerts = @(); SnapshotFile = $null }
    $Lines = [System.Collections.Generic.List[string]]::new()
    $Secrets = [System.Collections.Generic.List[string]]::new()
    $CrawlStarted = $false
    $Note = {
        param([string]$Text, [string]$Color)
        $Lines.Add("[$((Get-Date).ToString('HH:mm:ss', $Ci))] $Text")
        if (-not $Color) { $Color = 'White' }
        Write-Host $Text -ForegroundColor $Color
    }
    & $Note "PS_NetworkMapper unattended run started $($Started.ToString('o', $Ci)) as $(Get-MapperCurrentAccount) on $([System.Environment]::MachineName); seed $SwitchIP; $(if ($NoEncryption) { 'unencrypted snapshots (-NoEncryption)' } else { 'encrypted snapshots' })." 'Cyan'

    try {
        # ---- configuration and credentials (exit 2 on any problem; nothing is crawled)
        if ([string]::IsNullOrWhiteSpace($SwitchIP)) { throw [System.ArgumentException]::new('-Unattended needs -SwitchIP <seed switch address>.') }
        if ($SwitchIP -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$') { throw [System.ArgumentException]::new("-SwitchIP '$SwitchIP' is not an IP address or host name.") }

        $AlertCfg = Get-MapperAlertSettings -Path $SettingsPath
        if (@($AlertCfg.Errors).Count -gt 0) { throw [System.ArgumentException]::new("Unattended.json has problems: $(@($AlertCfg.Errors) -join ' ')") }
        $Alerts = $AlertCfg.Settings
        if ($Alerts.Source) { & $Note "Alert settings: $($Alerts.Source) (threshold '$($Alerts.Threshold)'; SMTP $(if ($Alerts.Smtp.Enabled) { 'on' } else { 'off' }); webhook $(if ($Alerts.Webhook.Enabled) { "on ($($Alerts.Webhook.Kind))" } else { 'off' }))." }
        else { & $Note "No Unattended.json: alerts are off (the change report is still written)." 'DarkGray' }

        $Store = $null
        try { $Store = Read-MapperUnattendedSecret -Path $SecretPath -Codec $Codec }
        catch { throw [System.ArgumentException]::new("$($_.Exception.Message)") }
        $SV = $Store.Values
        foreach ($K in @($SV.Keys)) { if ($SV[$K] -and ([string]$SV[$K]).Length -ge 4 -and $K -ne 'JunosUsername') { $Secrets.Add([string]$SV[$K]) } }
        & $Note "Secrets: $SecretPath (saved by $($Store.Account) on $($Store.Computer), $($Store.Saved))."

        $Cfg = Read-MapperConfigForUnattended -ConfigPath $ConfigPath -NoEncryption:$NoEncryption -EncryptionPassword ([string]$SV.EncryptionPassword)
        if ($Cfg.Error) { throw [System.ArgumentException]::new($Cfg.Error) }
        $Parsed = $Cfg.Parsed
        $User = [string]$SV.JunosUsername; $Pass = [string]$SV.JunosPassword
        if ((-not $User -or -not $Pass) -and $Parsed -and $Parsed.credentials) {
            $User = [string]$Parsed.credentials.username; $Pass = [string]$Parsed.credentials.password
            if ($Pass -and $Pass.Length -ge 4) { $Secrets.Add($Pass) }
            & $Note 'Switch login: from the configuration file (none in the secrets file).' 'DarkGray'
        }
        if (-not $User -or -not $Pass) { throw [System.ArgumentException]::new('No Juniper switch login is available: run .\Start-NetworkMapper.ps1 -SaveUnattendedSecret.') }
        $Scopes = Get-MapperAllowedScopesFromConfig -Parsed $Parsed
        if ($Scopes.Count -eq 0) { throw [System.ArgumentException]::new("No Allowed Scopes are set in $ConfigPath, so the crawl has no boundary. Add them in the viewer's Settings tab.") }
        if (-not (Test-IpInAllowedScopes -IP $SwitchIP -AllowedScopes $Scopes)) { throw [System.ArgumentException]::new("-SwitchIP $SwitchIP is outside the Allowed Scopes ($($Scopes -join ', ')).") }
        if (-not (Test-Path -LiteralPath $WorkerPath -PathType Leaf)) { throw [System.ArgumentException]::new("$WorkerPath is missing. Copy the complete lib folder next to Start-NetworkMapper.ps1.") }
        if (-not (Test-Path -LiteralPath $SnapshotDir)) { New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null }

        $KeyArgs = @{}
        if (-not $NoEncryption) {
            Assert-TopologyCryptoRuntime
            $Salt = [byte[]]::new(16)
            $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            try { $Rng.GetBytes($Salt) } finally { $Rng.Dispose() }
            $Iter = Get-TopologyPbkdf2Iterations
            $Km = Get-TopologyKeyMaterial -Password ([string]$SV.EncryptionPassword) -Salt $Salt -Iterations $Iter
            $KeyArgs = @{ EncKey = $Km.EncKey; MacKey = $Km.MacKey; Salt = $Salt; Iterations = $Iter; SnapshotPassword = [string]$SV.EncryptionPassword }
        }

        # The previous snapshot, found before the crawl writes its own first file.
        $PrevFile = @(Get-AgentSnapshotFiles -SnapshotDir $SnapshotDir) | Select-Object -First 1

        # ---- the crawl (problems from here on are exit 1)
        $Out.ExitCode = $script:MapperUnattendedExit.CrawlProblems
        $CrawlStarted = $true
        $Progress = @{}
        $CrawlArgs = @{
            StartIP = $SwitchIP; AllowedScopes = $Scopes; MaxConcurrent = $MaxConcurrent; WorkerPath = $WorkerPath
            Username = $User; Password = $Pass; SnapshotDir = $SnapshotDir; ProgressTable = $Progress
            DebugLogPath = $DebugLogPath; Log = [bool]$Log
            ViewerHint = 'Unattended run: no viewer. The change report and the run summary are written next to the snapshot and in UnattendedLogs.'
        }
        foreach ($K in $KeyArgs.Keys) { $CrawlArgs[$K] = $KeyArgs[$K] }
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
                $Prev = $null; $PrevErr = $null
                if ($PrevFile) {
                    try {
                        $Pw = [string]$SV.EncryptionPassword
                        $Prev = Read-AgentSnapshotFile -Path $PrevFile.FullName -GetPassword { $Pw }.GetNewClosure()
                    } catch { $PrevErr = "$(Split-Path -Leaf $PrevFile.FullName): $($_.Exception.Message)" }
                }
                $Current = @{ Topology = $Topology; ScanTimestamp = [string]$Result.ScanTimestampIso; Path = [string]$Result.OutputFile }
                $Report = New-MapperChangeReport -Previous $Prev -Current $Current -PreviousError $PrevErr -CrawlInfo @{ Aborted = [bool]$Result.Aborted; AbortReason = [string]$Result.AbortReason }
                $Out.Report = $Report
                $Out.ReportFiles = Write-MapperChangeReportFiles -Report $Report -Directory $SnapshotDir -Stamp (Get-MapperSnapshotStamp -Path $Result.OutputFile)
                & $Note "Change report: $($Report.headline)" $(if ($Report.hasProblems) { 'Yellow' } else { 'White' })
                & $Note "  $($Out.ReportFiles.Markdown)"

                $Sent = Send-MapperAlerts -Report $Report -Settings $Alerts -Secrets @{ SmtpPassword = [string]$SV.SmtpPassword; WebhookUrl = [string]$SV.WebhookUrl } -KnownSecrets $Secrets.ToArray() -SmtpSender $SmtpSender -WebhookSender $WebhookSender
                $Out.Alerts = $Sent
                foreach ($A in $Sent) {
                    if ($A.Sent) { & $Note "Alert sent: $($A.Channel)." 'Green' }
                    elseif ($A.Skipped) { & $Note "Alert not needed: $($A.Channel) (threshold '$($Alerts.Threshold)')." 'DarkGray' }
                    else { & $Note "ALERT FAILED: $($A.Channel): $($A.Error)" 'Red'; $CrawlOk = $false }
                }
            } catch {
                & $Note "The change report could not be written: $($_.Exception.Message)" 'Red'
            }
        }
        if ($CrawlOk) { $Out.ExitCode = $script:MapperUnattendedExit.Ok } else { $Out.ExitCode = $script:MapperUnattendedExit.CrawlProblems }
    } catch {
        $Code = $script:MapperUnattendedExit.ConfigError
        if ($CrawlStarted) { $Code = $script:MapperUnattendedExit.CrawlProblems }
        $Out.ExitCode = $Code
        & $Note "$(if ($Code -eq 2) { 'CONFIGURATION ERROR' } else { 'ERROR' }): $($_.Exception.Message)" 'Red'
    }

    $Meaning = switch ($Out.ExitCode) { 0 { 'ok' } 1 { 'crawl problems or an alert failed - see above' } default { 'configuration or credential error - nothing was crawled' } }
    & $Note "Finished in $([int]((Get-Date) - $Started).TotalSeconds)s, exit code $($Out.ExitCode) ($Meaning)." $(if ($Out.ExitCode -eq 0) { 'Green' } else { 'Yellow' })

    # ---- the per-run summary file and the debug log (secrets scrubbed from both)
    $Scrubbed = @(foreach ($L in $Lines) { Protect-MapperAlertText -Text $L -Secrets $Secrets.ToArray() -ValuesOnly })
    try {
        if (-not (Test-Path -LiteralPath $RunLogDir)) { New-Item -ItemType Directory -Path $RunLogDir -Force | Out-Null }
        # Names are per second; a second run within the same second (a retry, a manual run next to the
        # task) must not overwrite the first one's summary.
        $Out.SummaryPath = Join-Path $RunLogDir "Run_$Stamp.log"
        $Suffix = 1
        while (Test-Path -LiteralPath $Out.SummaryPath) { $Suffix++; $Out.SummaryPath = Join-Path $RunLogDir "Run_${Stamp}_$Suffix.log" }
        [System.IO.File]::WriteAllText((Resolve-PathForDotNetIo -Path $Out.SummaryPath), (($Scrubbed -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
        $Old = @(Get-ChildItem -LiteralPath $RunLogDir -File -Filter 'Run_*.log' | Sort-Object -Property Name -Descending | Select-Object -Skip $KeepRunLogs)
        foreach ($F in $Old) { Remove-Item -LiteralPath $F.FullName -Force -ErrorAction SilentlyContinue }
    } catch { Write-Warning "Could not write the run summary in ${RunLogDir}: $_" }
    if ($DebugLogPath) {
        try {
            if (Get-Command -Name Add-JunosLogText -ErrorAction SilentlyContinue) { Add-JunosLogText -Path $DebugLogPath -Lines @($Scrubbed | ForEach-Object { "UNATTENDED: $_" }) }
            else { [System.IO.File]::AppendAllText((Resolve-PathForDotNetIo -Path $DebugLogPath), ((@($Scrubbed | ForEach-Object { "UNATTENDED: $_" }) -join "`r`n") + "`r`n")) }
        } catch {}
    }
    return $Out
}

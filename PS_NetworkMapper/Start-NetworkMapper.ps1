param (
    # Omit to launch the viewer against existing snapshots without crawling.
    [Parameter(HelpMessage="Starting IP address of the first switch - omit to launch the viewer against existing snapshots without crawling")]
    [string]$SwitchIP,

    [ValidateRange(1, 64)]
    [int]$MaxConcurrent = 50,
    [switch]$Log,
    # Crawl from -SwitchIP over LLDP only, ignoring the previous snapshot (by default every device it
    # holds is queued at once and unchanged configurations are reused).
    [switch]$ColdStart,
    # Fetch everything from every device this crawl (one crawl a day is full automatically).
    [switch]$FullCrawl,

    # The viewer's port: 8787 on this computer only (http://localhost), 8443 with -Remote (HTTPS).
    [ValidateRange(1, 65535)]
    [int]$WebPort,

    # Lets other computers open the viewer over HTTPS (Windows only). Run Enable-MapperRemoteAccess.ps1
    # once, as administrator, first; the mapper itself never needs admin. See README "Remote access".
    [switch]$Remote,
    # With -Remote: the one local address to serve on (default: every interface).
    [string]$BindAddress,
    # With -Remote: only these addresses / CIDR ranges may connect (others are dropped), e.g.
    # -AllowedClients 10.20.0.0/16,192.0.2.7. This computer always may.
    [string[]]$AllowedClients,
    # With -Remote: extra names browsers use for this computer (a DNS alias); added to the certificate
    # the mapper makes and to the names the server answers to.
    [string[]]$HostName,
    # With -Remote: the HTTPS certificate - a .pfx (its password is asked, or read from <file>.pass
    # when the mapper made it), or the thumbprint of one in LocalMachine\My or CurrentUser\My.
    # Neither: the mapper makes a self-signed one (Certificates\NetworkMapper_https.pfx).
    [string]$CertificatePath,
    [string]$CertificateThumbprint,

    # Creates an admin account with this username (asks for its password), then exits. Use it for the
    # first admin on a computer where the startup prompt cannot run, or when every admin is locked out.
    [string]$AddAdmin,

    # After every crawl (this one and web-triggered ones) write AgentContext.md: the fleet summary
    # and command docs an AI agent reads to build a `diag ...` line for the operator to type into
    # this server's console (type 'help' there). Plaintext.
    [switch]$AgentContext,
    # Where to write it; implies -AgentContext. Default: AgentContext.md next to this script.
    [string]$AgentContextPath,

    # Don't open a browser tab at startup (headless use, tests); the URL is still printed.
    [switch]$NoBrowser,

    # Plain coloured lines in this window instead of the console UI (status panel, event log, progress
    # bar, summary box). The plain lines are also used automatically where the UI cannot draw: no
    # virtual terminal support, redirected output, the ISE, -Unattended, or a window under 80 columns.
    [switch]$PlainConsole,

    # Lets the server console stage and apply switch configuration changes (change / plan / apply,
    # e.g. lines an AI assistant suggested). Off by default. Every apply prints a review and needs a
    # typed "yes"; config lines use commit confirmed; every change is logged to ChangeLog\changes.jsonl.
    # Console only - there is no HTTP route for changes.
    [switch]$EnableChanges,

    # Scheduled use: crawl from -SwitchIP without any prompt and without the web server, write the
    # snapshot, a change report against the previous snapshot (Network_Maps\ChangeReport_<time>.md /
    # .json) and a run summary (UnattendedLogs\Run_<time>.log), then exit: 0 ok, 1 crawl problems,
    # 2 configuration/credential error. The switch login comes from UnattendedSecrets.json (Windows
    # DPAPI) - run -SaveUnattendedSecret once first, as the same Windows account the scheduled task
    # runs as. Register-MapperSchedule.ps1 creates the task.
    [switch]$Unattended,

    # With -Unattended: a quick check instead of a crawl (no -SwitchIP needed). One SSH login per
    # switch the newest snapshot scanned Ok, reading port, alarm, virtual-chassis, STP and LLDP state
    # only; writes Network_Maps\NetworkMap_<time>_quick.json (everything else carried over from that
    # snapshot) and, when something changed, ChangeReport_<time>_quick.md / .json. Exit 0 every switch
    # answered, 1 some did not, 2 configuration/credential error or no snapshot yet.
    # Register-MapperSchedule.ps1 -QuickCheck -EveryMinutes <n> creates the task.
    [switch]$QuickCheck,

    # Prompts once for the switch login, stores it DPAPI-protected (current Windows account only) in
    # UnattendedSecrets.json, and exits. Windows only: it refuses rather than store plaintext.
    [switch]$SaveUnattendedSecret,

    # Checks the parsers against one real switch, read-only, then exits: the crawl's full batch and the
    # quick check's batch, each in one SSH login with the saved login (only show commands). Writes
    # Network_Maps\FieldCheck_<host>_<time>.md and an anonymized copy to give an AI assistant.
    # Exit 0 everything passed, 1 findings, 2 login or configuration error. The same as typing
    # 'fieldcheck <ip>' in the running console.
    [string]$FieldCheck
)

# A fleet crawl holds the whole topology as live objects - roughly 1.5 GB of object graph at 350
# devices - plus the serialized snapshot while it writes. A 32-bit host runs out of address space
# long before it runs out of RAM, and the failure arrives as an OutOfMemoryException hours in, with
# the crawl lost. Fail up front instead.
if (-not [Environment]::Is64BitProcess) {
    throw "PS_NetworkMapper needs 64-bit PowerShell: this window is 32-bit, which runs out of memory partway through a large crawl. Start it again from 64-bit Windows PowerShell ($env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe - not the SysWOW64 copy, which is 32-bit) or from PowerShell 7 (pwsh)."
}

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { $PWD }
$WorkerPath = Join-Path $ScriptDir "lib\Get-JunosNodeData.ps1"
$ConnectScriptPath = Join-Path $ScriptDir "lib\Connect-Switch.ps1"
# web-src/ is a dev-only sibling; a release ships only this script + lib/.
$VisualizerRoot = Join-Path $ScriptDir "web-src"
# Scoped to this one path - never widen to $ScriptDir, which would expose lib/'s *.ps1 and logs.
$SingleFileVisualizerPath = Join-Path $ScriptDir "lib\Network_Visualizer.html"
if (-not (Test-Path -LiteralPath $SingleFileVisualizerPath -PathType Leaf)) {
    $SingleFileVisualizerPath = $null
}
$ConfigPath = Join-Path $ScriptDir "Configuration.json"
. (Join-Path $ScriptDir "lib\WebServer.ps1")
$DebugLog = Join-Path $ScriptDir "Mapper_Debug.log"
$SnapshotDir = Join-Path $ScriptDir "Network_Maps"
# Web viewer accounts (git-ignored, readable by this account only) and the audit log next to them.
$AccountsPath = Join-Path $ScriptDir "Accounts.json"
$AuditLogPath = Join-Path $ScriptDir "Audit.log"
if (-not $PSBoundParameters.ContainsKey('WebPort')) { $WebPort = $(if ($Remote) { 8443 } else { 8787 }) }

# -AddAdmin: one admin account, then exit (no server, no crawl).
if ($PSBoundParameters.ContainsKey('AddAdmin')) {
    if (-not (Test-MapperConsoleCanPrompt)) { Write-Host "-AddAdmin asks for the password, so it needs an interactive PowerShell window." -ForegroundColor Red; exit 2 }
    $null = Initialize-MapperWebState -Port $WebPort -AccountsPath $AccountsPath -AuditLogPath $AuditLogPath
    $AddAdminResult = Invoke-MapperConsoleAdminSetup -Username $AddAdmin
    if (-not $AddAdminResult.Ok) { Write-Host $AddAdminResult.Error -ForegroundColor Red; exit 2 }
    Clear-MapperKey $AddAdminResult.IseKey
    exit 0
}
if (-not (Test-Path -LiteralPath $SnapshotDir)) { New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null }

# Both before any prompt: -Unattended must never wait for a keyboard, and -SaveUnattendedSecret asks
# its own questions. Each exits with its own code; nothing below runs.
if ($QuickCheck -and -not $Unattended) {
    Write-Host "-QuickCheck runs with -Unattended (.\Start-NetworkMapper.ps1 -Unattended -QuickCheck). In the viewer, turn on 'Quick check every N minutes' under Settings > Scheduled crawls." -ForegroundColor Red
    exit 2
}
if ($SaveUnattendedSecret -or $Unattended) {
    . (Join-Path $ScriptDir "lib\Unattended.ps1")
    $UnattendedSecretPath = Join-Path $ScriptDir "UnattendedSecrets.json"
    if ($SaveUnattendedSecret) {
        try {
            $null = Set-MapperUnattendedSecret -ConfigPath $ConfigPath -SecretPath $UnattendedSecretPath
            exit 0
        } catch {
            Write-Host "Nothing was saved: $($_.Exception.Message)" -ForegroundColor Red
            exit 2
        }
    }
    $UnattendedContext = $null
    if ($AgentContextPath) { $UnattendedContext = $AgentContextPath } elseif ($AgentContext) { $UnattendedContext = Join-Path $ScriptDir "AgentContext.md" }
    # A quick check logs to Network_Maps\QuickCheck_Debug.log (its default), not over the crawl's log.
    $UnattendedLog = $DebugLog
    if ($QuickCheck) { $UnattendedLog = $null }
    $UnattendedRun = Invoke-MapperUnattendedRun -SwitchIP $SwitchIP -ScriptDir $ScriptDir -MaxConcurrent $MaxConcurrent -Log:$Log `
        -ColdStart:$ColdStart -FullCrawl:$FullCrawl `
        -QuickCheck:$QuickCheck `
        -ConfigPath $ConfigPath -SnapshotDir $SnapshotDir -DebugLogPath $UnattendedLog -WorkerPath $WorkerPath -SecretPath $UnattendedSecretPath `
        -AgentContextFile $UnattendedContext
    exit $UnattendedRun.ExitCode
}

# Works on 5.1 and pwsh 7+, unlike manually marshaling the BSTR.
function ConvertFrom-SecurePassword {
    param([Parameter(Mandatory=$true)][securestring]$SecureString)
    return [System.Net.NetworkCredential]::new('', $SecureString).Password
}

$JunosUsername = $null
$JunosPassword = $null
# The crawl fence, configured in the viewer's Settings tab rather than on the command line so no
# network prefix is baked into the repo. Empty is the safe state: Test-IpInAllowedScopes matches
# nothing against an empty list, so every crawl, rescan and connect is refused until one is set.
$AllowedScopes = @()
$ConfigParsed = $null

if (Test-Path -LiteralPath $ConfigPath) {
    try {
        # -Encoding UTF8 explicit, or a BOM-less file is read as ANSI and non-ASCII is corrupted.
        $ConfigParsed = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($ConfigParsed.credentials) {
            $JunosUsername = $ConfigParsed.credentials.username
            $JunosPassword = $ConfigParsed.credentials.password
        }
        # Tolerates the key being absent, a bare string, or an array with blank entries.
        $AllowedScopes = @(if ($ConfigParsed.settings) { $ConfigParsed.settings.allowedScopes |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { ([string]$_).Trim() } })
    } catch {
        Write-Host "Could not read $ConfigPath ($_)." -ForegroundColor Red
        Write-Host "Continuing without a saved login or Allowed Scopes. Fix or delete the file, or re-enter them in the viewer's Settings tab (saving rewrites the file)." -ForegroundColor Yellow
    }
}

# Before any prompt: -FieldCheck checks one switch and exits with its own code.
if ($PSBoundParameters.ContainsKey('FieldCheck')) {
    if (-not (Get-Command -Name Invoke-MapperFieldCheck -ErrorAction SilentlyContinue)) {
        Write-Host "Cannot run the field check: lib\AgentExport.ps1 did not load (see the warning above). Copy the complete lib folder next to Start-NetworkMapper.ps1." -ForegroundColor Red
        exit 2
    }
    $FieldCheckRun = Invoke-MapperFieldCheck -IP $FieldCheck -Username $JunosUsername -Password $JunosPassword -AllowedScopes $AllowedScopes `
        -WorkerPath $WorkerPath -SnapshotDir $SnapshotDir -DebugLogPath $DebugLog
    exit $FieldCheckRun.ExitCode
}

# The agent context is written by Invoke-FleetCrawl after its final snapshot write; a failure there
# warns and never fails the scan.
$AgentContextFile = $null
if ($AgentContext -or $AgentContextPath) {
    $AgentContextFile = if ($AgentContextPath) { $AgentContextPath } else { Join-Path $ScriptDir "AgentContext.md" }
    if (-not [System.IO.Path]::IsPathRooted($AgentContextFile)) { $AgentContextFile = Join-Path (Get-Location).Path $AgentContextFile }
}
# Location entries only (never credentials) - the context's location column.
$AgentContextLocations = @()
if ($ConfigParsed -and $ConfigParsed.devices) { $AgentContextLocations = @($ConfigParsed.devices) }

# -Remote: HTTPS needs Windows, a certificate, and the one-time admin set-up. Checked before any
# prompt or crawl.
$RemoteCertificate = $null
if ($Remote) {
    $RemoteProblem = Get-MapperRemotePlatformProblem
    if ($RemoteProblem) { Write-Host $RemoteProblem -ForegroundColor Red; exit 2 }
    try { $null = ConvertTo-MapperCidrList -Text $AllowedClients } catch { Write-Host "-AllowedClients: $_" -ForegroundColor Red; exit 2 }
    $RemoteNames = Get-MapperRemoteHostNames -BindAddress $BindAddress -ExtraNames $HostName
    $RemoteIps = @($RemoteNames | Where-Object { ConvertTo-MapperIpAddress $_ }) + @('127.0.0.1')
    $RemoteDns = @($RemoteNames | Where-Object { -not (ConvertTo-MapperIpAddress $_) }) + @('localhost')
    try {
        $RemoteCertificate = Get-MapperServerCertificate -MapperRoot $ScriptDir -CertificatePath $CertificatePath -CertificateThumbprint $CertificateThumbprint -DnsNames $RemoteDns -IpAddresses $RemoteIps `
            -PasswordPrompt { param($Path) Read-Host -Prompt "Password of $Path" -AsSecureString }
    } catch { Write-Host "Remote access needs a certificate: $_" -ForegroundColor Red; exit 2 }
    if ($RemoteCertificate.Generated) { Write-Host "Made a self-signed HTTPS certificate for this computer: $($RemoteCertificate.PfxPath)" -ForegroundColor Cyan }
    $RemoteCheck = Test-MapperRemotePrerequisites -Port $WebPort -BindAddress $BindAddress -Thumbprint $RemoteCertificate.Thumbprint -AllowedClients $AllowedClients -PfxPath $RemoteCertificate.PfxPath -CertificateThumbprint $CertificateThumbprint -Elevated:(Test-MapperElevated)
    if (-not $RemoteCheck.Ok) {
        Write-Host "Remote access is not set up on this computer yet:" -ForegroundColor Red
        foreach ($P in $RemoteCheck.Problems) { Write-Host "  - $P" -ForegroundColor Red }
        Write-Host "Run this once in an elevated PowerShell (Run as administrator) in this folder, then start the mapper again:" -ForegroundColor Yellow
        Write-Host "    $($RemoteCheck.Commands[0])" -ForegroundColor White
        Write-Host "It runs these (and adds a firewall rule):" -ForegroundColor DarkGray
        foreach ($C in ($RemoteCheck.Commands | Select-Object -Skip 1)) { Write-Host "    $C" -ForegroundColor DarkGray }
        exit 2
    }
}

# The web viewer's accounts (lib\WebAuth.ps1): loaded now so the console can create the first admin,
# and choose which account the printed launch link signs in as, before a long crawl starts.
$null = Initialize-MapperWebState -Port $WebPort -Remote:$Remote -AccountsPath $AccountsPath -AuditLogPath $AuditLogPath
$CanPrompt = Test-MapperConsoleCanPrompt
if ((Get-MapperAccountCount) -eq 0) {
    if (-not $CanPrompt) {
        Write-Host "No web viewer accounts exist yet, and this window cannot ask for one. Run once in an interactive PowerShell window: .\Start-NetworkMapper.ps1 -AddAdmin <your name>" -ForegroundColor Red
        exit 2
    }
    $FirstAdmin = Invoke-MapperConsoleAdminSetup -First
    if (-not $FirstAdmin.Ok) { Write-Host $FirstAdmin.Error -ForegroundColor Red; exit 2 }
    Set-MapperLaunchGrant -Username $FirstAdmin.Account.username -IseKey $FirstAdmin.IseKey
} elseif ($CanPrompt -and -not $NoBrowser) {
    Write-Host ""
    $LaunchAccount = Read-MapperConsoleLaunchAccount
    if ($LaunchAccount) { Set-MapperLaunchGrant -Username $LaunchAccount.Account.username -IseKey $LaunchAccount.IseKey }
}

# The console UI (lib\ConsoleUi.ps1), chosen once, after every path that exits early (-Unattended never
# gets here and stays plain). Falls back to the plain lines by itself; -PlainConsole forces them.
$null = Initialize-MapperConsoleUi -PlainConsole:$PlainConsole -ConsoleCommandsOff:([bool](Get-MapperConsoleInputProblem))

# Console, dump and change-log options for Start-MapperWebServer.
$WebServerExtraArgs = @{
    NoBrowser               = [bool]$NoBrowser
    AgentDumpDir            = (Join-Path $ScriptDir "AgentDumps")
    AgentConsoleContextPath = $(if ($AgentContextFile) { $AgentContextFile } else { Join-Path $ScriptDir "AgentContext.md" })
    EnableChanges           = [bool]$EnableChanges
    ChangeLogDir            = (Join-Path $ScriptDir "ChangeLog")
    AccountsPath            = $AccountsPath
    AuditLogPath            = $AuditLogPath
    Remote                  = [bool]$Remote
    BindAddress             = $BindAddress
    AllowedClients          = $AllowedClients
    HostName                = $HostName
    RemoteCertificate       = $RemoteCertificate
}

# Proceeds regardless of credentials - browsing snapshots needs none, and the rest fail cleanly.
if (-not $SwitchIP) {
    Start-MapperWebServer -VisualizerRoot $VisualizerRoot -SingleFileVisualizerPath $SingleFileVisualizerPath -ConnectScriptPath $ConnectScriptPath -WorkerPath $WorkerPath -Port $WebPort -ConfigPath $ConfigPath -JunosUsername $JunosUsername -JunosPassword $JunosPassword -MaxConcurrent $MaxConcurrent -AllowedScopes $AllowedScopes -SnapshotDir $SnapshotDir -DebugLogPath $DebugLog -AgentContextPath $AgentContextFile -AgentContextLocations $AgentContextLocations @WebServerExtraArgs
    return
}

# Crawling needs SSH credentials.
if (-not $JunosUsername -or -not $JunosPassword) {
    throw "Cannot crawl: no Juniper login is saved. Run .\Start-NetworkMapper.ps1 without -SwitchIP, enter the username and password in the viewer's Settings tab and save, then run the crawl again (or start it from the viewer)."
}

if ($Log) { Write-Host "-Log: each switch's raw CLI output is saved to $(Join-Path $ScriptDir 'RawDumps') (configuration text redacted)." -ForegroundColor Yellow }

. (Join-Path $ScriptDir "lib\FleetCrawl.ps1")

# The same fence the crawl and the web UI apply: without it a typo'd out-of-scope -SwitchIP reaches
# an SSH login with saved credentials before the crawl can filter it.
if ($AllowedScopes.Count -eq 0) {
    Write-Host "Cannot crawl: no Allowed Scopes are set, so the crawl has no boundary to stay inside. Run .\Start-NetworkMapper.ps1 without -SwitchIP, add your management prefixes (e.g. 10.20.) under 'Allowed Scopes' in the viewer's Settings tab and save, then run the crawl again." -ForegroundColor Red
    exit 1
}
if (-not (Test-IpInAllowedScopes -IP $SwitchIP -AllowedScopes $AllowedScopes)) {
    Write-Host "Cannot crawl: -SwitchIP $SwitchIP is outside the Allowed Scopes ($($AllowedScopes -join ', ')). Check the address for a typo, or add its prefix under 'Allowed Scopes' in the viewer's Settings tab." -ForegroundColor Red
    exit 1
}

if (-not (Test-Path -LiteralPath $WorkerPath)) { Write-Host "Cannot crawl: $WorkerPath is missing. Copy the complete lib folder next to Start-NetworkMapper.ps1." -ForegroundColor Red; exit 1 }

$CrawlProgress = @{}  # unused by the CLI path - passed only because Invoke-FleetCrawl requires it
# Discarded, not captured: the return value carries the entire topology as live objects, and
# Start-MapperWebServer below blocks until Ctrl+C. Holding it would keep ~1.5 GB resident for the
# whole server session to no purpose - the server reads snapshots back from disk.
$null = Invoke-FleetCrawl -StartIP $SwitchIP -AllowedScopes $AllowedScopes -MaxConcurrent $MaxConcurrent `
    -WorkerPath $WorkerPath -Username $JunosUsername -Password $JunosPassword `
    -SnapshotDir $SnapshotDir -ProgressTable $CrawlProgress `
    -DebugLogPath $DebugLog -Log:$Log -ColdStart:$ColdStart -FullCrawl:$FullCrawl `
    -AgentContextPath $AgentContextFile -AgentContextLocations $AgentContextLocations `
    -ViewerHint "Next: the viewer starts below and opens in your browser. If no tab opens, use the viewer link it prints."

# Blocks serving requests until Ctrl+C.
Start-MapperWebServer -VisualizerRoot $VisualizerRoot -SingleFileVisualizerPath $SingleFileVisualizerPath -ConnectScriptPath $ConnectScriptPath -WorkerPath $WorkerPath -Port $WebPort -ConfigPath $ConfigPath -JunosUsername $JunosUsername -JunosPassword $JunosPassword -MaxConcurrent $MaxConcurrent -AllowedScopes $AllowedScopes -SnapshotDir $SnapshotDir -DebugLogPath $DebugLog -AgentContextPath $AgentContextFile -AgentContextLocations $AgentContextLocations @WebServerExtraArgs

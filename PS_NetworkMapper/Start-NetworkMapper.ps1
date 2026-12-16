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

    # Bound to localhost only - see WebServer.ps1's header comment.
    [int]$WebPort = 8787,

    # After every crawl (this one and web-triggered ones) write AgentContext.md: the fleet summary
    # and command docs an AI agent reads to build a `diag ...` line for the operator to type into
    # this server's console (type 'help' there). Plaintext.
    [switch]$AgentContext,
    # Where to write it; implies -AgentContext. Default: AgentContext.md next to this script.
    [string]$AgentContextPath,

    # Don't open a browser tab at startup (headless use, tests); the URL is still printed.
    [switch]$NoBrowser,

    # Lets the server console stage and apply switch configuration changes (change / plan / apply,
    # e.g. lines an AI assistant suggested). Off by default. Every apply prints a review and needs a
    # typed "yes"; config lines use commit confirmed; every change is logged to ChangeLog\changes.jsonl.
    # Console only - there is no HTTP route for changes.
    [switch]$EnableChanges,

    # The password the viewer's sign-in page (/login) accepts, for a browser that did not open the
    # printed launch link. A SecureString: (Read-Host -AsSecureString) or a vault, never plain text on
    # the command line. Without it the console asks for one at startup (blank = sign-in off, the
    # launch link only).
    [securestring]$WebPassword,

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
if (Test-Path -LiteralPath $SingleFileVisualizerPath -PathType Leaf) {
    Write-Host "Viewer: using the single-file build at $SingleFileVisualizerPath" -ForegroundColor DarkGray
} else {
    $SingleFileVisualizerPath = $null
}
$ConfigPath = Join-Path $ScriptDir "Configuration.json"
. (Join-Path $ScriptDir "lib\WebServer.ps1")
$DebugLog = Join-Path $ScriptDir "Mapper_Debug.log"
$SnapshotDir = Join-Path $ScriptDir "Network_Maps"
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

# "Anonymize logs" (Settings > Logs & privacy, settings.anonymizeLogs): on for this process and every
# runspace and process it starts (lib\LogPrivacy.ps1). Logs and AI-facing reports are then written
# anonymized with this install's pseudonym map (LogPseudonyms\ - never share it); the console stays real.
$AnonymizeLogs = $false
if ($ConfigParsed) { $AnonymizeLogs = Get-MapperAnonymizeLogsSetting $ConfigParsed.settings }
$null = Set-MapperLogPrivacy -ProjectRoot $ScriptDir -Enabled $AnonymizeLogs
if ($AnonymizeLogs) {
    Write-Host "Anonymize logs is on: logs and AI reports are written anonymized. The key that reverses them is in $(Join-Path $ScriptDir 'LogPseudonyms') - never share it." -ForegroundColor DarkGray
    $SeedLocations = @()
    if ($ConfigParsed.devices) { $SeedLocations = @($ConfigParsed.devices) }
    if ($PSBoundParameters.ContainsKey('FieldCheck')) {
        # A one-shot run that writes its report and exits: registered before it starts.
        [void](Update-MapperLogPrivacySeedFromNewest -SnapshotDir $SnapshotDir -Locations $SeedLocations -Usernames @($JunosUsername))
    } else {
        # The newest snapshot's names are registered in the background: on a large fleet that takes
        # seconds, and what is logged meanwhile is re-anonymized with them once they are.
        try { Start-MapperLogPrivacyFillJob -SnapshotDir $SnapshotDir -Locations $SeedLocations -Usernames @($JunosUsername) }
        catch { Write-Host "Anonymize logs: could not register the newest snapshot's names in the background ($_). Logs are still anonymized; names only that snapshot knows are registered by the next crawl." -ForegroundColor Yellow }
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
    Write-Host "AgentContext.md (for an AI assistant) will be updated after each scan: $AgentContextFile" -ForegroundColor DarkGray
}
# Location entries only (never credentials) - the context's location column.
$AgentContextLocations = @()
if ($ConfigParsed -and $ConfigParsed.devices) { $AgentContextLocations = @($ConfigParsed.devices) }

# The viewer's sign-in password (lib\WebServer.ps1 /login): -WebPassword when given, else one chosen
# now at the console. Blank keeps sign-in off: only the printed launch link works.
# Kept out of every log like the other passwords (Start-MapperWebServer adds it to the scrub list).
$WebLoginPassword = $null
$WebLoginMinLength = 8
if ($WebPassword) {
    $WebLoginPassword = ConvertFrom-SecurePassword -SecureString $WebPassword
    if ($WebLoginPassword.Length -lt $WebLoginMinLength) { throw "-WebPassword is too short: use at least $WebLoginMinLength characters." }
} else {
    # Only with a keyboard: a redirected or -NonInteractive start (a scheduled task, a test) keeps
    # sign-in off instead of failing on the prompt.
    $CanPrompt = $false
    try { $CanPrompt = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not ([Environment]::GetCommandLineArgs() -match '^-NonI') } catch { $CanPrompt = $false }
    if ($CanPrompt) {
        Write-Host ""
        Write-Host "The web viewer opens with the link printed below. A password also lets another browser, or a tab left from an earlier run, sign in." -ForegroundColor Cyan
        do {
            $Again = $false
            $WebLoginPassword = ConvertFrom-SecurePassword -SecureString (Read-Host -Prompt "Set a password for the web viewer (blank = launch link only)" -AsSecureString)
            if ($WebLoginPassword -and $WebLoginPassword.Length -lt $WebLoginMinLength) {
                Write-Host "Use at least $WebLoginMinLength characters, or leave it blank." -ForegroundColor Red
                $Again = $true
            }
        } while ($Again)
        if (-not $WebLoginPassword) { $WebLoginPassword = $null }
    }
}

# Console, dump and change-log options for Start-MapperWebServer.
$WebServerExtraArgs = @{
    NoBrowser               = [bool]$NoBrowser
    AgentDumpDir            = (Join-Path $ScriptDir "AgentDumps")
    AgentConsoleContextPath = $(if ($AgentContextFile) { $AgentContextFile } else { Join-Path $ScriptDir "AgentContext.md" })
    EnableChanges           = [bool]$EnableChanges
    ChangeLogDir            = (Join-Path $ScriptDir "ChangeLog")
    WebLoginPassword        = $WebLoginPassword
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

Write-Host "Starting a crawl from $SwitchIP..." -ForegroundColor Cyan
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

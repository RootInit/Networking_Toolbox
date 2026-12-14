param (
    # Omit to launch the viewer against existing snapshots without crawling.
    [Parameter(HelpMessage="Starting IP address of the first switch - omit to launch the viewer against existing snapshots without crawling")]
    [string]$SwitchIP,

    [ValidateRange(1, 64)]
    [int]$MaxConcurrent = 25,
    [switch]$Log,
    # Disabling encryption writes plain .json and uses a plaintext Configuration.json; an existing
    # .enc is ignored, not migrated.
    [switch]$NoEncryption,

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
    [switch]$EnableChanges
)

# A fleet crawl holds the whole topology as live objects - roughly 1.5 GB of object graph at 350
# devices - plus the serialized snapshot while it writes. A 32-bit host runs out of address space
# long before it runs out of RAM, and the failure arrives as an OutOfMemoryException hours in, with
# the crawl lost. Fail up front instead.
if (-not [Environment]::Is64BitProcess) {
    throw "PS_NetworkMapper requires 64-bit PowerShell. This process is 32-bit; relaunch with $env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe (SysWOW64 is the 32-bit one)."
}

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { $PWD }
$WorkerPath = Join-Path $ScriptDir "lib\Get-JunosNodeData.ps1"
$ConnectScriptPath = Join-Path $ScriptDir "lib\Connect-Switch.ps1"
# web-src/ is a dev-only sibling; a release ships only this script + lib/.
$VisualizerRoot = Join-Path $ScriptDir "web-src"
# Scoped to this one path - never widen to $ScriptDir, which would expose lib/'s *.ps1 and logs.
$SingleFileVisualizerPath = Join-Path $ScriptDir "lib\Network_Visualizer.html"
if (Test-Path -LiteralPath $SingleFileVisualizerPath -PathType Leaf) {
    Write-Host "Using portable single-file visualizer: $SingleFileVisualizerPath" -ForegroundColor Cyan
} else {
    $SingleFileVisualizerPath = $null
}
# Distinct filenames per mode so the two never collide or silently migrate into each other.
$ConfigPath = Join-Path $ScriptDir $(if ($NoEncryption) { "Configuration.json" } else { "Configuration.json.enc" })
. (Join-Path $ScriptDir "lib\WebServer.ps1")
. (Join-Path $ScriptDir "lib\TopologyCrypto.ps1")
$DebugLog = Join-Path $ScriptDir "Mapper_Debug.log"
$SnapshotDir = Join-Path $ScriptDir "Network_Maps"
if (-not (Test-Path -LiteralPath $SnapshotDir)) { New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null }

# Works on 5.1 and pwsh 7+, unlike manually marshaling the BSTR.
function ConvertFrom-SecurePassword {
    param([Parameter(Mandatory=$true)][securestring]$SecureString)
    return [System.Net.NetworkCredential]::new('', $SecureString).Password
}

$EncryptionPassword = $null
# Normally the same string as $EncryptionPassword, but kept separate: that one also gates rewriting
# Configuration.json.enc, so the decrypt-failure path blanks it while snapshot encryption stays on.
$SnapshotEncryptionPassword = $null
$JunosUsername = $null
$JunosPassword = $null
# The crawl fence, configured in the viewer's Settings tab rather than on the command line so no
# network prefix is baked into the repo. Empty is the safe state: Test-IpInAllowedScopes matches
# nothing against an empty list, so every crawl, rescan and connect is refused until one is set.
$AllowedScopes = @()

if ($NoEncryption) {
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
            Write-Host "Failed to read Configuration.json: $_" -ForegroundColor Red
        }
    }
} else {
    # Before the prompt, so an unsupported runtime says so once instead of failing key derivation.
    Assert-TopologyCryptoRuntime

    Write-Host ""
    $ConfigExists = Test-Path -LiteralPath $ConfigPath
    if ($ConfigExists) {
        # Read-Host -AsSecureString accepts a bare Enter, and an empty password breaks key derivation.
        do {
            $EncryptionPassword = ConvertFrom-SecurePassword -SecureString (Read-Host -Prompt "Enter encryption password" -AsSecureString)
            if ([string]::IsNullOrEmpty($EncryptionPassword)) { Write-Host "Password cannot be empty." -ForegroundColor Red }
        } while ([string]::IsNullOrEmpty($EncryptionPassword))
    } else {
        # First run: this password keys the new configuration and every snapshot of the session, and
        # a typo is unrecoverable - so it is typed twice (Read-ConfirmedNewPassword, TopologyCrypto.ps1).
        Write-Host "No Configuration.json.enc yet - choose the encryption password for this install." -ForegroundColor Cyan
        $EncryptionPassword = Read-ConfirmedNewPassword -ReadSecret { param($Prompt) ConvertFrom-SecurePassword -SecureString (Read-Host -Prompt $Prompt -AsSecureString) }
    }

    if ($ConfigExists) {
        $Attempts = 0
        $DecryptedConfigJson = $null
        while ($null -eq $DecryptedConfigJson -and $Attempts -lt 3) {
            $Attempts++
            try {
                $Envelope = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
                $DecryptedConfigJson = Unprotect-TopologyPayload -Envelope $Envelope -Password $EncryptionPassword -ExpectedFormats @("PSNetworkMapper-EncryptedConfig")
            } catch {
                Write-Host "Failed to decrypt Configuration.json.enc: $_" -ForegroundColor Red
                if ($Attempts -lt 3) {
                    $EncryptionPassword = ConvertFrom-SecurePassword -SecureString (Read-Host -Prompt "Re-enter encryption password (attempt $($Attempts + 1) of 3)" -AsSecureString)
                }
            }
        }

        if ($DecryptedConfigJson) {
            $ConfigParsed = $DecryptedConfigJson | ConvertFrom-Json
            if ($ConfigParsed.credentials) {
                $JunosUsername = $ConfigParsed.credentials.username
                $JunosPassword = $ConfigParsed.credentials.password
            }
            # Tolerates the key being absent, a bare string, or an array with blank entries.
            $AllowedScopes = @(if ($ConfigParsed.settings) { $ConfigParsed.settings.allowedScopes |
                Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                ForEach-Object { ([string]$_).Trim() } })
        } else {
            Write-Host "`nCould not decrypt Configuration.json.enc after $Attempts attempt(s)." -ForegroundColor Yellow
            $Continue = Read-Host "Continue without server-side Juniper credentials/settings? (y/N)"
            if ($Continue -notmatch '^(?i)y') { throw "Aborted: could not decrypt Configuration.json.enc." }

            # Blanked so it can't silently rewrite the file on the next /api/save-config call.
            $EncryptionPassword = $null

            # Snapshot encryption gets its own password rather than inheriting the blanking: otherwise
            # no key material is derived and Invoke-FleetCrawl writes every device's full unredacted
            # config as plaintext, which giving up server-side credentials did not consent to.
            Write-Host "Configuration.json.enc will be left untouched. New snapshots are still encrypted, but with a separate password the viewer will prompt you for." -ForegroundColor Yellow
            do {
                $SnapshotEncryptionPassword = ConvertFrom-SecurePassword -SecureString (Read-Host -Prompt "Enter a password to encrypt new snapshots with" -AsSecureString)
                if ([string]::IsNullOrEmpty($SnapshotEncryptionPassword)) { Write-Host "Password cannot be empty." -ForegroundColor Red }
            } while ([string]::IsNullOrEmpty($SnapshotEncryptionPassword))
        }
    }
}

# AesGcm is .NET Core/5+ only; this must also run under Windows PowerShell 5.1, so AES-256-CBC +
# HMAC-SHA256, which also works in the browser's Web Crypto API that decrypts this format. Runs in
# server-only mode too, so a browser-triggered scan has key material for Invoke-FleetCrawl.
$PBKDF2_ITERATIONS = Get-TopologyPbkdf2Iterations
$EncKeyBytes = $null; $MacKeyBytes = $null; $SaltBytes = $null

if (-not $NoEncryption -and -not $SnapshotEncryptionPassword) { $SnapshotEncryptionPassword = $EncryptionPassword }
if (-not $NoEncryption -and $SnapshotEncryptionPassword) {
    # Only $EncryptionPassword reaches /api/session-password, so a blanked one means the viewer prompts.
    if ($EncryptionPassword) {
        Write-Host "Output encryption enabled - the viewer will use this password automatically while this server is running; opening the file elsewhere (or after a restart) will prompt for it." -ForegroundColor Yellow
    } else {
        Write-Host "Output encryption enabled - the viewer will prompt for this password when opening a snapshot." -ForegroundColor Yellow
    }

    $SaltBytes = [byte[]]::new(16)
    $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $Rng.GetBytes($SaltBytes)
    $Rng.Dispose()

    $KeyMaterial = Get-TopologyKeyMaterial -Password $SnapshotEncryptionPassword -Salt $SaltBytes -Iterations $PBKDF2_ITERATIONS
    $EncKeyBytes = $KeyMaterial.EncKey
    $MacKeyBytes = $KeyMaterial.MacKey
}

# The agent context is written by Invoke-FleetCrawl after its final snapshot write; a failure there
# warns and never fails the scan.
$AgentContextFile = $null
if ($AgentContext -or $AgentContextPath) {
    $AgentContextFile = if ($AgentContextPath) { $AgentContextPath } else { Join-Path $ScriptDir "AgentContext.md" }
    if (-not [System.IO.Path]::IsPathRooted($AgentContextFile)) { $AgentContextFile = Join-Path (Get-Location).Path $AgentContextFile }
    Write-Host "AI agent context will be written to $AgentContextFile after each scan." -ForegroundColor Cyan
}
# Location entries only (never credentials) - the context's location column.
$AgentContextLocations = @()
if ($ConfigParsed -and $ConfigParsed.devices) { $AgentContextLocations = @($ConfigParsed.devices) }

# The server console's diagnostics commands (diag / context / snapshots / help) reuse this session's
# snapshot password, so the operator is not asked again; it is never printed or logged.
$WebServerExtraArgs = @{
    NoBrowser               = [bool]$NoBrowser
    SnapshotPassword        = $SnapshotEncryptionPassword
    AgentDumpDir            = (Join-Path $ScriptDir "AgentDumps")
    AgentConsoleContextPath = $(if ($AgentContextFile) { $AgentContextFile } else { Join-Path $ScriptDir "AgentContext.md" })
    EnableChanges           = [bool]$EnableChanges
    ChangeLogDir            = (Join-Path $ScriptDir "ChangeLog")
}

# Proceeds regardless of credentials - browsing snapshots needs none, and the rest fail cleanly.
if (-not $SwitchIP) {
    Start-MapperWebServer -NoEncryption:$NoEncryption -VisualizerRoot $VisualizerRoot -SingleFileVisualizerPath $SingleFileVisualizerPath -ConnectScriptPath $ConnectScriptPath -WorkerPath $WorkerPath -Port $WebPort -ConfigPath $ConfigPath -EncryptionPassword $EncryptionPassword -JunosUsername $JunosUsername -JunosPassword $JunosPassword -MaxConcurrent $MaxConcurrent -AllowedScopes $AllowedScopes -SnapshotDir $SnapshotDir -EncKey $EncKeyBytes -MacKey $MacKeyBytes -Salt $SaltBytes -Iterations $PBKDF2_ITERATIONS -DebugLogPath $DebugLog -AgentContextPath $AgentContextFile -AgentContextLocations $AgentContextLocations @WebServerExtraArgs
    return
}

# Crawling needs SSH credentials regardless of -NoEncryption.
if (-not $JunosUsername -or -not $JunosPassword) {
    throw "No Juniper login configured - set it in the Settings tab of the web viewer, then run a crawl."
}

Write-Host "Initializing Enterprise Orchestrator starting at $SwitchIP..." -ForegroundColor Cyan
if ($Log) { Write-Host "[LOGGING ENABLED] Raw payloads will be saved to .\RawDumps\" -ForegroundColor Yellow }

. (Join-Path $ScriptDir "lib\FleetCrawl.ps1")

# The same fence the crawl and the web UI apply: without it a typo'd out-of-scope -SwitchIP reaches
# an SSH login with saved credentials before the crawl can filter it.
if ($AllowedScopes.Count -eq 0) {
    Write-Host "No crawl scope configured - the crawl has no boundary to stay inside, so it will not start. Run .\Start-NetworkMapper.ps1 with no -SwitchIP, set 'Allowed Scopes' in the viewer's Settings tab, save, then re-run with -SwitchIP." -ForegroundColor Red
    exit 1
}
if (-not (Test-IpInAllowedScopes -IP $SwitchIP -AllowedScopes $AllowedScopes)) {
    Write-Host "SwitchIP '$SwitchIP' is outside the configured allowed scopes ($($AllowedScopes -join ', ')). Adjust them in the viewer's Settings tab if this IP should be permitted." -ForegroundColor Red
    exit 1
}

if (-not (Test-Path -LiteralPath $WorkerPath)) { Write-Host "Worker script missing at $WorkerPath!" -ForegroundColor Red; exit 1 }

# Fail closed rather than downgrade: Invoke-FleetCrawl treats absent key material as "write
# plaintext", and only an explicit -NoEncryption may ask for that.
if (-not $NoEncryption -and -not $EncKeyBytes) {
    throw "Refusing to crawl: snapshot encryption was requested but no key material could be derived. Re-run and supply an encryption password, or pass -NoEncryption to write plaintext snapshots deliberately."
}

$CrawlProgress = @{}  # unused by the CLI path - passed only because Invoke-FleetCrawl requires it
# Discarded, not captured: the return value carries the entire topology as live objects, and
# Start-MapperWebServer below blocks until Ctrl+C. Holding it would keep ~1.5 GB resident for the
# whole server session to no purpose - the server reads snapshots back from disk.
$null = Invoke-FleetCrawl -StartIP $SwitchIP -AllowedScopes $AllowedScopes -MaxConcurrent $MaxConcurrent `
    -WorkerPath $WorkerPath -Username $JunosUsername -Password $JunosPassword `
    -SnapshotDir $SnapshotDir -ProgressTable $CrawlProgress `
    -EncKey $EncKeyBytes -MacKey $MacKeyBytes -Salt $SaltBytes -Iterations $PBKDF2_ITERATIONS `
    -DebugLogPath $DebugLog -Log:$Log `
    -AgentContextPath $AgentContextFile -AgentContextLocations $AgentContextLocations `
    -SnapshotPassword $SnapshotEncryptionPassword

# Blocks serving requests until Ctrl+C.
Start-MapperWebServer -NoEncryption:$NoEncryption -VisualizerRoot $VisualizerRoot -SingleFileVisualizerPath $SingleFileVisualizerPath -ConnectScriptPath $ConnectScriptPath -WorkerPath $WorkerPath -Port $WebPort -ConfigPath $ConfigPath -EncryptionPassword $EncryptionPassword -JunosUsername $JunosUsername -JunosPassword $JunosPassword -MaxConcurrent $MaxConcurrent -AllowedScopes $AllowedScopes -SnapshotDir $SnapshotDir -EncKey $EncKeyBytes -MacKey $MacKeyBytes -Salt $SaltBytes -Iterations $PBKDF2_ITERATIONS -DebugLogPath $DebugLog -AgentContextPath $AgentContextFile -AgentContextLocations $AgentContextLocations @WebServerExtraArgs

param (
    # Omit to launch the viewer against existing snapshots without crawling.
    [Parameter(HelpMessage="Starting IP address of the first switch - omit to launch the viewer against existing snapshots without crawling")]
    [string]$SwitchIP,

    [ValidateRange(1, 64)]
    [int]$MaxConcurrent = 25,
    [switch]$Log,
    # Encryption is off by default: plain Configuration.json and .json snapshots. -Encrypt turns it on
    # (Configuration.json.enc, .json.enc snapshots, a password typed at startup). An install that has
    # only Configuration.json.enc stays encrypted without -Encrypt; with both files the newer one is
    # used, with a warning (lib\EncryptionMode.ps1).
    [switch]$Encrypt,
    # Accepted so older commands and scheduled tasks keep working: plain text is the default now. It
    # still forces plain text when Configuration.json.enc exists (that file is then ignored).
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
    [switch]$EnableChanges,

    # The password the viewer's sign-in page (/login) accepts, for a browser that did not open the
    # printed launch link. A SecureString: (Read-Host -AsSecureString) or a vault, never plain text on
    # the command line. Default: the encryption password typed at startup; without encryption the
    # console asks for one (blank = sign-in off, the launch link only).
    [securestring]$WebPassword,

    # Scheduled use: crawl from -SwitchIP without any prompt and without the web server, write the
    # snapshot, a change report against the previous snapshot (Network_Maps\ChangeReport_<time>.md /
    # .json) and a run summary (UnattendedLogs\Run_<time>.log), then exit: 0 ok, 1 crawl problems,
    # 2 configuration/credential error. The passwords come from UnattendedSecrets.json (Windows DPAPI) -
    # run -SaveUnattendedSecret once first, as the same Windows account the scheduled task runs as. Register-MapperSchedule.ps1 creates the task.
    [switch]$Unattended,

    # Prompts once for the encryption password (checked against Configuration.json.enc) and the switch
    # login, stores them DPAPI-protected (current Windows account only) in UnattendedSecrets.json, and
    # exits. Windows only: it refuses rather than store plaintext.
    [switch]$SaveUnattendedSecret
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
# Encrypted or not: -Encrypt, -NoEncryption, or which configuration file this install has. Distinct
# filenames per mode so the two never collide or silently migrate into each other.
. (Join-Path $ScriptDir "lib\EncryptionMode.ps1")
$EncryptionMode = Resolve-MapperEncryptionMode -ScriptDir $ScriptDir -Encrypt:$Encrypt -NoEncryption:$NoEncryption
# From here on $NoEncryption means "this run is plain text", however that was decided.
$NoEncryption = [switch](-not $EncryptionMode.Encrypted)
$ConfigPath = $EncryptionMode.ConfigPath
. (Join-Path $ScriptDir "lib\WebServer.ps1")
. (Join-Path $ScriptDir "lib\TopologyCrypto.ps1")
$DebugLog = Join-Path $ScriptDir "Mapper_Debug.log"
$SnapshotDir = Join-Path $ScriptDir "Network_Maps"
if (-not (Test-Path -LiteralPath $SnapshotDir)) { New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null }

# Both before any prompt: -Unattended must never wait for a keyboard, and -SaveUnattendedSecret asks
# its own questions. Each exits with its own code; nothing below runs.
if ($SaveUnattendedSecret -or $Unattended) {
    . (Join-Path $ScriptDir "lib\Unattended.ps1")
    $UnattendedSecretPath = Join-Path $ScriptDir "UnattendedSecrets.json"
    if ($SaveUnattendedSecret) {
        foreach ($W in $EncryptionMode.Warnings) { Write-Host $W -ForegroundColor Yellow }
        foreach ($N in $EncryptionMode.Notes) { Write-Host $N -ForegroundColor DarkGray }
        Write-Host $(if ($NoEncryption) { 'This install is not encrypted: no encryption password is stored.' } else { 'This install is encrypted: the encryption password is stored too.' }) -ForegroundColor Cyan
        try {
            $null = Set-MapperUnattendedSecret -ConfigPath $ConfigPath -SecretPath $UnattendedSecretPath -NoEncryption:$NoEncryption
            exit 0
        } catch {
            Write-Host "Nothing was saved: $($_.Exception.Message)" -ForegroundColor Red
            exit 2
        }
    }
    $UnattendedContext = $null
    if ($AgentContextPath) { $UnattendedContext = $AgentContextPath } elseif ($AgentContext) { $UnattendedContext = Join-Path $ScriptDir "AgentContext.md" }
    $UnattendedRun = Invoke-MapperUnattendedRun -SwitchIP $SwitchIP -ScriptDir $ScriptDir -NoEncryption:$NoEncryption -MaxConcurrent $MaxConcurrent -Log:$Log `
        -ConfigPath $ConfigPath -SnapshotDir $SnapshotDir -DebugLogPath $DebugLog -WorkerPath $WorkerPath -SecretPath $UnattendedSecretPath `
        -AgentContextFile $UnattendedContext -ModeWarnings $EncryptionMode.Warnings -ModeNotes $EncryptionMode.Notes
    exit $UnattendedRun.ExitCode
}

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

foreach ($W in $EncryptionMode.Warnings) { Write-Host $W -ForegroundColor Yellow }
foreach ($N in $EncryptionMode.Notes) { Write-Host $N -ForegroundColor DarkGray }
if ($NoEncryption) {
    Write-Host "Encryption is off: Configuration.json and new snapshots are plain text. Start with -Encrypt to encrypt them." -ForegroundColor DarkGray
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
} else {
    # Before the prompt, so an unsupported runtime says so once instead of failing key derivation.
    Assert-TopologyCryptoRuntime

    Write-Host ""
    $ConfigExists = Test-Path -LiteralPath $ConfigPath
    if ($ConfigExists) {
        # Read-Host -AsSecureString accepts a bare Enter, and an empty password breaks key derivation.
        do {
            $EncryptionPassword = ConvertFrom-SecurePassword -SecureString (Read-Host -Prompt "Encryption password for Configuration.json.enc and the snapshots" -AsSecureString)
            if ([string]::IsNullOrEmpty($EncryptionPassword)) { Write-Host "The password cannot be empty - type the password you chose the first time you ran the mapper." -ForegroundColor Red }
        } while ([string]::IsNullOrEmpty($EncryptionPassword))
    } else {
        # First run: this password keys the new configuration and every snapshot of the session, and
        # a typo is unrecoverable - so it is typed twice (Read-ConfirmedNewPassword, TopologyCrypto.ps1).
        Write-Host "First run: no Configuration.json.enc yet." -ForegroundColor Cyan
        Write-Host "Choose an encryption password. It protects the saved switch login and every snapshot, and it cannot be recovered - store it somewhere safe." -ForegroundColor Cyan
        Write-Host "(To run without encryption instead, press Ctrl+C and start again without -Encrypt.)" -ForegroundColor DarkGray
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
                Write-Host "Could not open Configuration.json.enc: $_" -ForegroundColor Red
                if ($Attempts -lt 3) {
                    $EncryptionPassword = ConvertFrom-SecurePassword -SecureString (Read-Host -Prompt "Try the password again (attempt $($Attempts + 1) of 3)" -AsSecureString)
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
            Write-Host "`nConfiguration.json.enc could not be opened after $Attempts attempt(s)." -ForegroundColor Yellow
            Write-Host "Either the password is wrong, or the file is damaged. Your options:" -ForegroundColor Yellow
            Write-Host "  - Stop (answer N) and run again with the right password." -ForegroundColor Yellow
            Write-Host "  - Continue (answer y) without the saved switch login and Allowed Scopes: you can browse existing snapshots, but scanning and saving Settings stay off until you restart with the right password." -ForegroundColor Yellow
            Write-Host "  - If the password is lost: move Configuration.json.enc aside and start again (unencrypted, or with -Encrypt to choose a new password), then re-enter the login and scopes in Settings." -ForegroundColor Yellow
            $Continue = Read-Host "Continue without the saved login and settings? (y/N)"
            if ($Continue -notmatch '^(?i)y') { throw "Stopped: Configuration.json.enc could not be opened (wrong password or damaged file). Run .\Start-NetworkMapper.ps1 again with the right password." }

            # Blanked so it can't silently rewrite the file on the next /api/save-config call.
            $EncryptionPassword = $null

            # Snapshot encryption gets its own password rather than inheriting the blanking: otherwise
            # no key material is derived and Invoke-FleetCrawl writes every device's full unredacted
            # config as plaintext, which giving up server-side credentials did not consent to.
            Write-Host "Configuration.json.enc will be left untouched. New snapshots are still encrypted - choose a password for them now; the viewer will ask for it when it opens them." -ForegroundColor Yellow
            do {
                $SnapshotEncryptionPassword = ConvertFrom-SecurePassword -SecureString (Read-Host -Prompt "Password for new snapshots" -AsSecureString)
                if ([string]::IsNullOrEmpty($SnapshotEncryptionPassword)) { Write-Host "The password cannot be empty." -ForegroundColor Red }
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
        Write-Host "Snapshots are encrypted. While this server runs the viewer uses the password automatically; opening a snapshot anywhere else (or after a restart) asks for it." -ForegroundColor DarkGray
    } else {
        Write-Host "Snapshots are encrypted. The viewer will ask for the snapshot password when it opens one." -ForegroundColor DarkGray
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
    Write-Host "AgentContext.md (for an AI assistant) will be updated after each scan: $AgentContextFile" -ForegroundColor DarkGray
}
# Location entries only (never credentials) - the context's location column.
$AgentContextLocations = @()
if ($ConfigParsed -and $ConfigParsed.devices) { $AgentContextLocations = @($ConfigParsed.devices) }

# The viewer's sign-in password (lib\WebServer.ps1 /login): -WebPassword when given, else the password
# typed above to unlock the encryption (or, after a failed unlock, the snapshot password), else -
# without encryption - one chosen now. Blank keeps sign-in off: only the printed launch link works.
# Kept out of every log like the other passwords (Start-MapperWebServer adds it to the scrub list).
$WebLoginPassword = $null
$WebLoginMinLength = 8
if ($WebPassword) {
    $WebLoginPassword = ConvertFrom-SecurePassword -SecureString $WebPassword
    if ($WebLoginPassword.Length -lt $WebLoginMinLength) { throw "-WebPassword is too short: use at least $WebLoginMinLength characters." }
} elseif ($EncryptionPassword) {
    $WebLoginPassword = $EncryptionPassword
} elseif ($SnapshotEncryptionPassword) {
    $WebLoginPassword = $SnapshotEncryptionPassword
} elseif ($NoEncryption) {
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

# The server console's diagnostics commands (diag / context / snapshots / help) reuse this session's
# snapshot password, so the operator is not asked again; it is never printed or logged.
$WebServerExtraArgs = @{
    NoBrowser               = [bool]$NoBrowser
    SnapshotPassword        = $SnapshotEncryptionPassword
    AgentDumpDir            = (Join-Path $ScriptDir "AgentDumps")
    AgentConsoleContextPath = $(if ($AgentContextFile) { $AgentContextFile } else { Join-Path $ScriptDir "AgentContext.md" })
    EnableChanges           = [bool]$EnableChanges
    ChangeLogDir            = (Join-Path $ScriptDir "ChangeLog")
    WebLoginPassword        = $WebLoginPassword
}

# Proceeds regardless of credentials - browsing snapshots needs none, and the rest fail cleanly.
if (-not $SwitchIP) {
    Start-MapperWebServer -NoEncryption:$NoEncryption -VisualizerRoot $VisualizerRoot -SingleFileVisualizerPath $SingleFileVisualizerPath -ConnectScriptPath $ConnectScriptPath -WorkerPath $WorkerPath -Port $WebPort -ConfigPath $ConfigPath -EncryptionPassword $EncryptionPassword -JunosUsername $JunosUsername -JunosPassword $JunosPassword -MaxConcurrent $MaxConcurrent -AllowedScopes $AllowedScopes -SnapshotDir $SnapshotDir -EncKey $EncKeyBytes -MacKey $MacKeyBytes -Salt $SaltBytes -Iterations $PBKDF2_ITERATIONS -DebugLogPath $DebugLog -AgentContextPath $AgentContextFile -AgentContextLocations $AgentContextLocations @WebServerExtraArgs
    return
}

# Crawling needs SSH credentials whether or not the run is encrypted.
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

# Fail closed rather than downgrade: Invoke-FleetCrawl treats absent key material as "write
# plaintext", and only an unencrypted run may ask for that.
if (-not $NoEncryption -and -not $EncKeyBytes) {
    throw "Cannot crawl: snapshots must be encrypted but no encryption password is set for this session. Run again and enter the password."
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
    -SnapshotPassword $SnapshotEncryptionPassword `
    -ViewerHint "Next: the viewer starts below and opens in your browser. If no tab opens, use the viewer link it prints."

# Blocks serving requests until Ctrl+C.
Start-MapperWebServer -NoEncryption:$NoEncryption -VisualizerRoot $VisualizerRoot -SingleFileVisualizerPath $SingleFileVisualizerPath -ConnectScriptPath $ConnectScriptPath -WorkerPath $WorkerPath -Port $WebPort -ConfigPath $ConfigPath -EncryptionPassword $EncryptionPassword -JunosUsername $JunosUsername -JunosPassword $JunosPassword -MaxConcurrent $MaxConcurrent -AllowedScopes $AllowedScopes -SnapshotDir $SnapshotDir -EncKey $EncKeyBytes -MacKey $MacKeyBytes -Salt $SaltBytes -Iterations $PBKDF2_ITERATIONS -DebugLogPath $DebugLog -AgentContextPath $AgentContextFile -AgentContextLocations $AgentContextLocations @WebServerExtraArgs

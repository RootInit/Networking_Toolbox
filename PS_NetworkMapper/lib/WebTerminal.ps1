# The in-browser SSH terminal: a WebSocket endpoint that bridges the viewer's xterm.js to an SSH
# shell on one switch. Dot-sourced by WebServer.ps1 (routes) and by every session runspace.
#
#   GET /api/terminal/check?device=<ip>   may this browser open a terminal to <ip>? (JSON; the viewer
#                                         asks first, because a refused WebSocket hides its HTTP status)
#   GET /api/terminal/ws?device=<ip>      the WebSocket itself
#
# Transport: SSH.NET 2024.1.0 (lib\vendor\sshnet, MIT, SHA-256 pinned below and checked before
# loading) - a real PTY (xterm-256color) with window-change requests. ssh.exe with redirected stdio
# cannot resize its -tt PTY, so it is not used here.
#
# Every request passes the server's own gate first (Get-MapperRequestRejection: loopback, Host,
# session token), and the upgrade additionally needs a same-origin Origin header
# (Test-MapperTerminalUpgradeRequest): WebSockets are not covered by CORS, so without the Origin
# check any page in the browser could open one with the user's cookie. The device must be inside
# Allowed Scopes and in the newest snapshot (or listed in TerminalSettings.json AllowedDevices).
#
# Each session runs in its own runspace from a dedicated pool, so the accept loop never waits on it.
# The WebSocket <-> SSH pump is C# (lib\WebTerminalBridge.ps1): script blocks cannot run on the
# threads SSH.NET and the sockets use.
#
# Protocol (one WebSocket per session):
#   binary frames   terminal bytes, both directions (keystrokes in, switch output out)
#   text frames     JSON control objects, flat (no nesting):
#     server -> browser  hello {session, device, credentialMode, idleTimeoutSec, maxDurationSec, notice}
#                        status {state: connecting}
#                        hostkey {status: new|replaced|changed, ip, algorithm, fingerprint, knownFingerprint}
#                        connected {resize, fingerprint}
#                        notice {code: idle-warning|max-duration-warning, seconds}
#                        pong {t}
#                        error {code, message}
#                        closed {reason, message}       (then the WebSocket close handshake)
#     browser -> server  start {cols, rows, username?, password?, acceptHostKey?}   (first frame)
#                        resize {cols, rows}
#                        ping {t}
#                        close {reason}
#
# Host keys: trust on first use, one key per switch IP in Terminal_known_hosts (OpenSSH known_hosts
# line format: "<ip> <algorithm> <base64 key>"). A different key blocks the connection; only a start
# frame whose acceptHostKey is exactly the presented key's SHA256 fingerprint (the user clicked
# "Accept the new key" after reading the warning) replaces it.
#
# Audit: one JSON line per event in TerminalLog\terminal-audit.jsonl - who (web user, web session,
# client IP), which switch, the switch username, start/end, bytes each way, end reason. Never what
# was typed or shown, and never a password. Recordings (asciicast v2, output only) are made in the
# browser and never reach the server.
#
# ------------------------------------------------------------------------------------------------
# CREDENTIAL SEAM - the contract the user-accounts work replaces. Three functions:
#
#   Get-MapperTerminalWebSession -Request <HttpListenerRequest> -Port <int>
#       Runs on the accept loop, after the request gate. Returns a hashtable:
#         @{ User = <display name>; UserKey = <stable id for per-user caps>; WebSessionId = <opaque,
#            never the token itself>; ClientIP = <peer address> }
#       Today: User/UserKey 'local' (the per-launch token holder). Add whatever
#       Get-MapperTerminalCredential needs to this hashtable (it is copied into the session runspace).
#
#   Get-MapperTerminalCredentialMode -Session <that hashtable>
#       Runs on the accept loop. 'prompt' (the browser asks for a username/password and sends them in
#       the start frame) or 'account' (the server already has them; the browser never asks).
#       Today: 'prompt'.
#
#   Get-MapperTerminalCredential -Session <that hashtable>
#       Runs INSIDE the session runspace, once per connection attempt, after the browser's start frame
#       arrived ($Session.StartFrame: a Dictionary[string,object] of that frame). Returns
#         [pscustomobject]@{ UserName = <string>; Password = <SecureString>; Source = 'prompt'|'account' }
#       or $null (the browser is told 'no-credentials'). The caller removes 'password' from the start
#       frame afterwards whatever happens; never log, store or return it anywhere else.
#       Today: reads username/password from the start frame (prompt mode).
#       The runspace gets the CURRENT definition of every function named in
#       $script:MapperTerminalSessionFunctions (copied by name at session start), so an implementation
#       defined in another file after this one is what runs; list any helper it calls there too.
# ------------------------------------------------------------------------------------------------
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&. ASCII only.

. (Join-Path $PSScriptRoot 'WebTerminalBridge.ps1')

$script:MapperTerminalLibDir = $PSScriptRoot
$script:MapperTerminalSshNetVersion = '2024.1.0'
# Load order matters on Windows PowerShell: dependencies first, so Renci.SshNet binds to them.
# pwsh 7 already carries Microsoft.Bcl.AsyncInterfaces and System.Threading.Tasks.Extensions.
$script:MapperTerminalVendorFiles = @{
    'net462' = @(
        @{ Name = 'System.Runtime.CompilerServices.Unsafe.dll'; Sha256 = '1ad2dd7225d5162a0fd3a3b337a1949448520e3130a4bc8e010ec02f76097500' }
        @{ Name = 'System.Threading.Tasks.Extensions.dll'; Sha256 = '2c9cad6410e37e44fa73cccb576f418184f1ae5a0a257e165a136bdaa941a0c6' }
        @{ Name = 'Microsoft.Bcl.AsyncInterfaces.dll'; Sha256 = 'd50d47b9c5de82d563aff208a600da56564d055cfed97421685e5475230d3e70' }
        @{ Name = 'Renci.SshNet.dll'; Sha256 = 'aa45f9cc2574e62456fdde4e4c884167fe1dce07f2bd779d0beaa56e97fbc252' }
    )
    'netstandard2.0' = @(
        @{ Name = 'Renci.SshNet.dll'; Sha256 = 'f45d005857f71120d7de5cacfb7155327f5bc294b5d7f4bcad69c78e5492827b' }
    )
}

# TerminalSettings.json (optional, beside Configuration.json) overrides these. Kept out of
# Configuration.json because the Settings tab rewrites that file from its own form.
$script:MapperTerminalSettingRanges = [ordered]@{
    IdleTimeoutMinutes    = @{ Default = 30; Min = 1; Max = 1440 }
    MaxSessionHours       = @{ Default = 8; Min = 1; Max = 24 }
    MaxSessionsPerUser    = @{ Default = 4; Min = 1; Max = 32 }
    MaxSessions           = @{ Default = 12; Min = 1; Max = 64 }
    SshPort               = @{ Default = 22; Min = 1; Max = 65535 }
    ConnectTimeoutSeconds = @{ Default = 20; Min = 5; Max = 120 }
}
# Functions whose current definitions are copied into each session runspace (see the seam above).
$script:MapperTerminalSessionFunctions = @('Get-MapperTerminalCredential', 'New-MapperTerminalSshTransport')
# The function that opens the SSH side; the tests swap in a fake.
$script:MapperTerminalTransportCommand = 'New-MapperTerminalSshTransport'
$script:MapperTerminalState = $null
# How long the browser has to send its start frame after the upgrade (it asks for the password first).
$script:MapperTerminalHandshakeSeconds = 30
$script:MapperTerminalSnapshotCache = @{ Key = $null; Devices = @{} }
$script:MapperTerminalUsernamePattern = '^[^\s\x00-\x1f\x7f]{1,64}\z'
$script:MapperTerminalFingerprintPattern = '^SHA256:[A-Za-z0-9+/]{43}\z'

$script:MapperTerminalNotice = 'This session runs with your own switch account, is audited (who, which switch, when and how many bytes - never what you type) and can change the configuration if your account allows it.'

# ---- paths and settings ----------------------------------------------------------------------

function Get-MapperTerminalPaths {
    param([Parameter(Mandatory = $true)][string]$SnapshotDir)
    $Root = Split-Path -Parent $SnapshotDir
    return @{
        Root       = $Root
        KnownHosts = Join-Path $Root 'Terminal_known_hosts'
        AuditDir   = Join-Path $Root 'TerminalLog'
        Audit      = Join-Path (Join-Path $Root 'TerminalLog') 'terminal-audit.jsonl'
        Settings   = Join-Path $Root 'TerminalSettings.json'
        VendorDir  = Join-Path (Join-Path $script:MapperTerminalLibDir 'vendor') 'sshnet'
        LibDir     = $script:MapperTerminalLibDir
    }
}

# Defaults, overridden by TerminalSettings.json. A bad value keeps the default and is reported in
# Problems (shown by /api/terminal/check) rather than refusing every terminal.
function Get-MapperTerminalSettings {
    param([AllowNull()][AllowEmptyString()][string]$Path)
    $S = @{ AllowedDevices = @(); Problems = @(); HighWaterBytes = 1048576; WarnBeforeSeconds = 60; HandshakeTimeoutSeconds = $script:MapperTerminalHandshakeSeconds; KeepAliveSeconds = 30 }
    foreach ($K in $script:MapperTerminalSettingRanges.Keys) { $S[$K] = $script:MapperTerminalSettingRanges[$K].Default }
    if ([string]::IsNullOrEmpty($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $S }
    $J = $null
    try { $J = [System.IO.File]::ReadAllText($Path) | ConvertFrom-Json } catch { $S.Problems += "TerminalSettings.json is not valid JSON ($($_.Exception.Message)); the defaults are used."; return $S }
    if ($null -eq $J) { return $S }
    foreach ($K in $script:MapperTerminalSettingRanges.Keys) {
        $P = $J.PSObject.Properties[$K]
        if ($null -eq $P) { continue }
        $R = $script:MapperTerminalSettingRanges[$K]
        $V = 0
        if ([int]::TryParse([string]$P.Value, [ref]$V) -and $V -ge $R.Min -and $V -le $R.Max) { $S[$K] = $V }
        else { $S.Problems += "TerminalSettings.json: $K must be a whole number from $($R.Min) to $($R.Max); the default $($R.Default) is used." }
    }
    $D = $J.PSObject.Properties['AllowedDevices']
    if ($null -ne $D) {
        $S.AllowedDevices = @(foreach ($Ip in @($D.Value)) { if (Test-MapperTerminalIp ([string]$Ip)) { [string]$Ip } else { $S.Problems += "TerminalSettings.json: AllowedDevices entry '$Ip' is not an IPv4 address; ignored." } })
    }
    return $S
}

function Test-MapperTerminalIp {
    param([AllowNull()][AllowEmptyString()][string]$IP)
    if ([string]::IsNullOrEmpty($IP) -or $IP -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\z') { return $false }
    foreach ($O in $IP.Split('.')) { if ([int]$O -gt 255) { return $false } }
    return $true
}

# ---- the device check ------------------------------------------------------------------------

# DeviceIP -> Hostname of the newest snapshot, cached per file (name, size, time). A regex pass, not a
# JSON parse: a fleet snapshot is tens of MB, and only the device list is needed.
function Get-MapperTerminalSnapshotDevices {
    param([AllowNull()][AllowEmptyString()][string]$SnapshotDir)
    if ([string]::IsNullOrEmpty($SnapshotDir) -or -not (Test-Path -LiteralPath $SnapshotDir -PathType Container)) { return @{} }
    $Files = @(Get-ChildItem -LiteralPath $SnapshotDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^NetworkMap_\d{4}-\d{2}-\d{2}_\d{6}(_quick)?\.json\z' })
    if ($Files.Count -eq 0) { return @{} }
    $Newest = @($Files | Sort-Object -Property @{ Expression = { $_.Name.Substring(11, 17) }; Descending = $true }, @{ Expression = 'LastWriteTimeUtc'; Descending = $true })[0]
    $Key = "$($Newest.Name)|$($Newest.Length)|$($Newest.LastWriteTimeUtc.Ticks)"
    if ($script:MapperTerminalSnapshotCache.Key -eq $Key) { return $script:MapperTerminalSnapshotCache.Devices }
    $Devices = @{}
    try {
        $Text = [System.IO.File]::ReadAllText($Newest.FullName)
        $Rx = [regex]'"DeviceIP"\s*:\s*"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"'
        $HostRx = [regex]'"Hostname"\s*:\s*"((?:[^"\\]|\\.){0,253})"'
        foreach ($M in $Rx.Matches($Text)) {
            $Ip = $M.Groups[1].Value
            if ($Devices.ContainsKey($Ip)) { continue }
            $Name = ''
            $H = $HostRx.Match($Text, $M.Index + $M.Length, [Math]::Min(4096, $Text.Length - $M.Index - $M.Length))
            if ($H.Success) { $Name = ($H.Groups[1].Value -replace '\\(.)', '$1') }
            $Devices[$Ip] = $Name
        }
    } catch {
        $Devices = @{}
    }
    $script:MapperTerminalSnapshotCache = @{ Key = $Key; Devices = $Devices }
    return $Devices
}

# @{ Ok; Status; Code; Error; Ip; Name }.
function Resolve-MapperTerminalDevice {
    param([AllowNull()][AllowEmptyString()][string]$IP, [AllowNull()][AllowEmptyString()][string]$SnapshotDir,
        [AllowNull()][AllowEmptyCollection()][string[]]$AllowedScopes, [hashtable]$Settings)
    if (-not (Test-MapperTerminalIp $IP)) {
        return @{ Ok = $false; Status = 400; Code = 'bad-device'; Error = 'device must be the IPv4 management address of a switch, for example 10.1.1.5.' }
    }
    $Scopes = @($AllowedScopes | Where-Object { $_ })
    if ($Scopes.Count -eq 0) {
        return @{ Ok = $false; Status = 403; Code = 'no-scopes'; Error = "No crawl scope is configured, so no switch may be contacted. Add your management prefixes under Allowed Scopes in the Settings tab." }
    }
    if (-not (Test-IpInAllowedScopes -IP $IP -AllowedScopes $Scopes)) {
        return @{ Ok = $false; Status = 403; Code = 'out-of-scope'; Error = "$IP is outside the Allowed Scopes ($($Scopes -join ', '))." }
    }
    $Devices = Get-MapperTerminalSnapshotDevices -SnapshotDir $SnapshotDir
    if ($Devices.ContainsKey($IP)) { return @{ Ok = $true; Status = 200; Ip = $IP; Name = [string]$Devices[$IP] } }
    if ($Settings -and @($Settings.AllowedDevices) -contains $IP) { return @{ Ok = $true; Status = 200; Ip = $IP; Name = '' } }
    return @{ Ok = $false; Status = 403; Code = 'not-in-snapshot'; Error = "$IP is not a switch in the newest snapshot. Crawl it first, or list it under AllowedDevices in TerminalSettings.json." }
}

# ---- the credential seam (see the header) ------------------------------------------------------

function Get-MapperTerminalWebSession {
    param($Request, [int]$Port)
    $Token = $null
    try { $Token = $Request.Headers[$script:MapperApiTokenHeader] } catch {}
    if ([string]::IsNullOrEmpty($Token)) { $Token = Get-MapperRequestCookie -Request $Request -Name (Get-MapperSessionCookieName -Port $Port) }
    $Id = 'web-none'
    if (-not [string]::IsNullOrEmpty($Token)) {
        $Sha = [System.Security.Cryptography.SHA256]::Create()
        try { $Hash = $Sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Token)) } finally { $Sha.Dispose() }
        $Id = 'web-' + ((@($Hash[0..5] | ForEach-Object { $_.ToString('x2') })) -join '')
    }
    $Peer = ''
    try { $Peer = [string]$Request.RemoteEndPoint.Address } catch {}
    return @{ User = 'local'; UserKey = 'local'; WebSessionId = $Id; ClientIP = $Peer }
}

function Get-MapperTerminalCredentialMode {
    param([hashtable]$Session)
    return 'prompt'
}

function Get-MapperTerminalCredential {
    param([hashtable]$Session)
    $Frame = $Session.StartFrame
    if ($null -eq $Frame) { return $null }
    $User = [PsnmTerminal.FlatJson]::GetString($Frame, 'username')
    $Plain = [PsnmTerminal.FlatJson]::GetString($Frame, 'password')
    [void]$Frame.Remove('password')
    if ([string]::IsNullOrEmpty($User) -or [string]::IsNullOrEmpty($Plain)) { return $null }
    $Secure = New-Object System.Security.SecureString
    foreach ($C in $Plain.ToCharArray()) { $Secure.AppendChar($C) }
    $Secure.MakeReadOnly()
    $Plain = $null
    return [pscustomobject]@{ UserName = $User; Password = $Secure; Source = 'prompt' }
}

# ---- the upgrade gate ------------------------------------------------------------------------

# The server's own request gate, plus what a WebSocket upgrade needs: an Origin header naming this
# server (a browser always sends one on a WebSocket; Referer does not count) and a real upgrade
# request. $null when allowed, else @{ Status; Error; Reason }.
function Test-MapperTerminalUpgradeRequest {
    param($Request, [int]$Port, [AllowNull()][string]$ApiToken)
    $Gate = Get-MapperRequestRejection -Request $Request -Port $Port -ApiToken $ApiToken
    if ($Gate) { return $Gate }
    $Origin = $null
    try { $Origin = $Request.Headers['Origin'] } catch {}
    if ([string]::IsNullOrEmpty($Origin)) {
        return @{ Status = 403; Error = 'Refused: a terminal WebSocket must carry an Origin header (open it from the viewer page).'; Reason = 'no-origin' }
    }
    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
        return @{ Status = 403; Error = $script:MapperCrossOriginError; Reason = 'cross-origin' }
    }
    $IsUpgrade = $false
    try { $IsUpgrade = [bool]$Request.IsWebSocketRequest } catch {}
    if (-not $IsUpgrade) {
        return @{ Status = 400; Error = '/api/terminal/ws only accepts a WebSocket upgrade.'; Reason = 'not-websocket' }
    }
    return $null
}

# http.sys has server WebSockets from Windows 8 / Server 2012; the managed listener (pwsh on Linux
# and macOS) always has them.
function Test-MapperTerminalWebSocketSupport {
    $OnWindows = ($PSVersionTable.PSVersion.Major -lt 6)
    if (-not $OnWindows) { try { $OnWindows = [bool](Get-Variable -Name IsWindows -ValueOnly -ErrorAction Stop) } catch { $OnWindows = $false } }
    if (-not $OnWindows) { return $true }
    return ([Environment]::OSVersion.Version -ge [version]'6.2')
}

# ---- known hosts -------------------------------------------------------------------------------

function Get-MapperTerminalKnownHost {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$IP)
    $None = @{ Algorithm = $null; Key = $null; Fingerprint = $null }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $None }
    foreach ($Line in [System.IO.File]::ReadAllLines($Path)) {
        $T = $Line.Trim()
        if ($T -eq '' -or $T.StartsWith('#')) { continue }
        $Parts = $T -split '\s+'
        if ($Parts.Count -ge 3 -and $Parts[0] -ceq $IP) {
            return @{ Algorithm = $Parts[1]; Key = $Parts[2]; Fingerprint = (Get-MapperTerminalFingerprint $Parts[2]) }
        }
    }
    return $None
}

function Get-MapperTerminalFingerprint {
    param([AllowNull()][AllowEmptyString()][string]$KeyBase64)
    if ([string]::IsNullOrEmpty($KeyBase64)) { return $null }
    try {
        $Sha = [System.Security.Cryptography.SHA256]::Create()
        try { $Hash = $Sha.ComputeHash([Convert]::FromBase64String($KeyBase64)) } finally { $Sha.Dispose() }
        return 'SHA256:' + [Convert]::ToBase64String($Hash).TrimEnd('=')
    } catch { return $null }
}

# Replaces (or adds) the one line for -IP. Serialized across sessions by the same named mutex the
# shared logs use.
function Set-MapperTerminalKnownHost {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$IP, [Parameter(Mandatory = $true)][string]$Algorithm, [Parameter(Mandatory = $true)][string]$Key)
    if (-not (Test-MapperTerminalIp $IP)) { throw "Not an IPv4 address: $IP" }
    if ($Algorithm -notmatch '^[A-Za-z0-9@.+-]{1,64}\z' -or $Key -notmatch '^[A-Za-z0-9+/]+={0,2}\z') { throw "Refusing to store a malformed host key for $IP." }
    $Mutex = $null
    $Held = $false
    try {
        try { $Mutex = New-Object System.Threading.Mutex($false, (Get-JunosLogMutexName -Path $Path)) } catch { $Mutex = $null }
        if ($Mutex) { try { $Held = $Mutex.WaitOne(5000) } catch [System.Threading.AbandonedMutexException] { $Held = $true } }
        # Another session is rewriting the file: writing anyway could drop its key (or ours).
        if ($Mutex -and -not $Held) { throw "The terminal's known-hosts file is busy; the host key for $IP was not stored. Try again." }
        $Lines = New-Object System.Collections.Generic.List[string]
        $Existed = Test-Path -LiteralPath $Path -PathType Leaf
        if ($Existed) {
            foreach ($L in [System.IO.File]::ReadAllLines($Path)) {
                $P = $L.Trim() -split '\s+'
                if ($P.Count -ge 1 -and $P[0] -ceq $IP) { continue }
                $Lines.Add($L)
            }
        } else {
            $Lines.Add('# PS_NetworkMapper terminal: trusted SSH host keys, one line per switch IP: <ip> <algorithm> <base64 key>.')
            $Lines.Add('# Written on first connection (trust on first use); a changed key is only replaced after the user accepts it in the viewer.')
        }
        $Lines.Add("$IP $Algorithm $Key")
        $Text = ($Lines -join "`n") + "`n"
        if (Get-Command -Name Set-FileContentAtomic -CommandType Function -ErrorAction SilentlyContinue) {
            # Temp file + rename, owner-only: a session reading it unlocked (Get-MapperTerminalKnownHost)
            # never sees a truncated file, which would read as "no key stored" and trust a changed key.
            Set-FileContentAtomic -DestinationPath $Path -Content $Text -Encoding ascii -NoNewline
        } else {
            [System.IO.File]::WriteAllText($Path, $Text, [System.Text.Encoding]::ASCII)
        }
        if (-not $Existed) { Protect-MapperTerminalFile -Path $Path }
    } finally {
        if ($Held) { try { $Mutex.ReleaseMutex() } catch {} }
        if ($Mutex) { $Mutex.Dispose() }
    }
}

function Protect-MapperTerminalFile {
    param([string]$Path)
    # The shared helper also does chmod 600 off Windows; without it the known hosts and the terminal
    # audit were left world-readable there.
    if (Get-Command -Name Protect-MapperSecretFile -CommandType Function -ErrorAction SilentlyContinue) { Protect-MapperSecretFile -Path $Path; return }
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        $Win = $false
        try { $Win = [bool](Get-Variable -Name IsWindows -ValueOnly -ErrorAction Stop) } catch {}
        if (-not $Win) { return }
    }
    if (Get-Command -Name Protect-JunosSensitiveFileAcl -ErrorAction SilentlyContinue) { Protect-JunosSensitiveFileAcl -Path $Path }
}

# ---- audit -------------------------------------------------------------------------------------

# One JSON line per event. The record is built by the callers from known fields only; nothing typed
# or shown in the terminal and no password ever reaches it.
function Write-MapperTerminalAudit {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Record)
    try {
        $Dir = Split-Path -Parent $Path
        if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
        $Out = [ordered]@{ time = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [System.Globalization.CultureInfo]::InvariantCulture) }
        foreach ($K in $Record.Keys) { $Out[$K] = $Record[$K] }
        $Line = $Out | ConvertTo-Json -Compress -Depth 3
        $New = -not (Test-Path -LiteralPath $Path -PathType Leaf)
        Add-JunosLogText -Path $Path -Lines @($Line)
        if ($New) { Protect-MapperTerminalFile -Path $Path }
    } catch {}
}

function Write-MapperTerminalDebug {
    param([AllowNull()][AllowEmptyString()][string]$Path, [string]$Message)
    if ([string]::IsNullOrEmpty($Path)) { return }
    try { Add-JunosLogText -Path $Path -Lines @("[$(Get-JunosLogTimestamp)] $Message") } catch {}
}

# ---- sessions ----------------------------------------------------------------------------------

function Initialize-MapperTerminalService {
    param([hashtable]$Settings)
    if ($script:MapperTerminalState) { return $script:MapperTerminalState }
    $Pool = [runspacefactory]::CreateRunspacePool(1, 66)
    $Pool.Open()
    $script:MapperTerminalState = @{ Pool = $Pool; Sessions = [hashtable]::Synchronized(@{}); TypeLock = New-Object object }
    return $script:MapperTerminalState
}

# Collects finished session runspaces. Cheap; called on every terminal request.
function Update-MapperTerminalSessions {
    $State = $script:MapperTerminalState
    if (-not $State) { return }
    foreach ($Id in @($State.Sessions.Keys)) {
        $E = $State.Sessions[$Id]
        if ($E.Handle -and $E.Handle.IsCompleted) {
            try { [void]$E.PS.EndInvoke($E.Handle) } catch {}
            try { $E.PS.Dispose() } catch {}
            $State.Sessions.Remove($Id)
        }
    }
}

function Get-MapperTerminalSessionCounts {
    param([string]$UserKey)
    Update-MapperTerminalSessions
    $All = 0
    $Mine = 0
    if ($script:MapperTerminalState) {
        foreach ($E in @($script:MapperTerminalState.Sessions.Values)) {
            if ($E.State -eq 'ended') { continue }
            $All++
            if ($E.UserKey -eq $UserKey) { $Mine++ }
        }
    }
    return @{ Total = $All; Mine = $Mine }
}

# $null, or @{ Status = 429; Code; Error } when a new session would exceed a cap.
function Get-MapperTerminalCapacityProblem {
    param([string]$UserKey, [hashtable]$Settings)
    $C = Get-MapperTerminalSessionCounts -UserKey $UserKey
    if ($C.Total -ge $Settings.MaxSessions) {
        return @{ Status = 429; Code = 'too-many-sessions'; Error = "The server already runs $($C.Total) terminal sessions (the limit is $($Settings.MaxSessions)). Close one first." }
    }
    if ($C.Mine -ge $Settings.MaxSessionsPerUser) {
        return @{ Status = 429; Code = 'too-many-user-sessions'; Error = "You already have $($C.Mine) terminal sessions open (the limit is $($Settings.MaxSessionsPerUser)). Close one first." }
    }
    return $null
}

$script:MapperTerminalSessionScript = @'
param($LibDir, $Definitions, $Context, $Entry, $Device, $WebSession, $Settings, $Paths, $TypeLock, $DebugLogPath)
. (Join-Path $LibDir 'SshHelpers.ps1')
. (Join-Path $LibDir 'WebTerminal.ps1')
foreach ($Name in @($Definitions.Keys)) { Set-Item -LiteralPath "function:$Name" -Value ([scriptblock]::Create($Definitions[$Name])) }
Invoke-MapperTerminalSession -Context $Context -Entry $Entry -Device $Device -WebSession $WebSession -Settings $Settings -Paths $Paths -TypeLock $TypeLock -DebugLogPath $DebugLogPath
'@

function Start-MapperTerminalSession {
    param($Context, [hashtable]$Device, [hashtable]$WebSession, [hashtable]$Settings, [hashtable]$Paths, [AllowNull()][string]$DebugLogPath)
    $State = Initialize-MapperTerminalService -Settings $Settings
    $Bytes = New-Object byte[] 6
    $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $Rng.GetBytes($Bytes) } finally { $Rng.Dispose() }
    $Id = 't-' + ((@($Bytes | ForEach-Object { $_.ToString('x2') })) -join '')
    $Entry = [hashtable]::Synchronized(@{ Id = $Id; UserKey = $WebSession.UserKey; User = $WebSession.User; DeviceIp = $Device.Ip; DeviceName = $Device.Name
        StartedUtc = [DateTime]::UtcNow; State = 'starting'; Bridge = $null; StopRequested = $false; EndReason = $null; PS = $null; Handle = $null })
    $Definitions = @{}
    foreach ($Name in @($script:MapperTerminalSessionFunctions) + @($Settings.TransportCommand)) {
        $Cmd = Get-Command -Name $Name -CommandType Function -ErrorAction SilentlyContinue
        if ($Cmd) { $Definitions[$Name] = $Cmd.Definition }
    }
    $PS = [powershell]::Create()
    $PS.RunspacePool = $State.Pool
    [void]$PS.AddScript($script:MapperTerminalSessionScript).AddArgument($Paths.LibDir).AddArgument($Definitions).AddArgument($Context).AddArgument($Entry).AddArgument($Device).AddArgument($WebSession).AddArgument($Settings).AddArgument($Paths).AddArgument($State.TypeLock).AddArgument($DebugLogPath)
    $Entry.PS = $PS
    $State.Sessions[$Id] = $Entry
    $Entry.Handle = $PS.BeginInvoke()
    return $Entry
}

# Shutdown: every session is told to stop (each closes its WebSocket with reason server-shutdown and
# writes its audit line), then a bounded wait. Never blocks Ctrl+C for long.
function Stop-MapperTerminalSessions {
    param([double]$TimeoutSeconds = 5)
    $State = $script:MapperTerminalState
    if (-not $State) { return }
    foreach ($E in @($State.Sessions.Values)) {
        $E.StopRequested = $true
        try { if ($E.Bridge) { $E.Bridge.RequestStop('server-shutdown') } } catch {}
    }
    $Deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    foreach ($E in @($State.Sessions.Values)) {
        $Left = [int][Math]::Max(0, ($Deadline - [DateTime]::UtcNow).TotalMilliseconds)
        try { if ($E.Handle -and -not $E.Handle.IsCompleted) { [void]$E.Handle.AsyncWaitHandle.WaitOne($Left) } } catch {}
    }
    Update-MapperTerminalSessions
    try { [void]$State.Pool.BeginClose($null, $null) } catch {}
    $script:MapperTerminalState = $null
}

# Adds the C# bridge once per process (types are process-wide; the lock stops two sessions that
# start together from both compiling it).
function Initialize-MapperTerminalTypes {
    param($TypeLock)
    if ('PsnmTerminal.Bridge' -as [type]) { return }
    $Taken = $false
    if ($TypeLock) { [System.Threading.Monitor]::Enter($TypeLock); $Taken = $true }
    try {
        if (-not ('PsnmTerminal.Bridge' -as [type])) {
            if ($PSVersionTable.PSVersion.Major -ge 6) {
                Add-Type -TypeDefinition $script:MapperTerminalBridgeSource -Language CSharp
            } else {
                Add-Type -TypeDefinition $script:MapperTerminalBridgeSource -Language CSharp -ReferencedAssemblies 'System.dll', 'System.Core.dll'
            }
        }
    } finally {
        if ($Taken) { [System.Threading.Monitor]::Exit($TypeLock) }
    }
}

# Verifies every vendored SSH.NET file against its pinned SHA-256, then loads it. Returns the
# Renci.SshNet assembly; throws on a mismatch, a missing file or a different version already loaded.
function Import-MapperTerminalSshLibrary {
    param([Parameter(Mandatory = $true)][string]$VendorDir)
    $Flavor = 'net462'
    if ($PSVersionTable.PSVersion.Major -ge 6) { $Flavor = 'netstandard2.0' }
    $Dir = Join-Path $VendorDir $Flavor
    # The hashes first, every time: a file swapped on disk is reported even after a good load.
    $Verified = @()
    foreach ($F in $script:MapperTerminalVendorFiles[$Flavor]) {
        $Path = Join-Path $Dir $F.Name
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "The SSH library file $Path is missing; reinstall the mapper from the release zip." }
        $Sha = [System.Security.Cryptography.SHA256]::Create()
        try { $Actual = (@($Sha.ComputeHash([System.IO.File]::ReadAllBytes($Path)) | ForEach-Object { $_.ToString('x2') })) -join '' } finally { $Sha.Dispose() }
        if ($Actual -ne $F.Sha256) { throw "The SSH library file $Path failed its integrity check (SHA-256 $Actual, expected $($F.Sha256)); it was not loaded. Reinstall the mapper from the release zip." }
        $Verified += $Path
    }
    $Main = $null
    foreach ($Path in $Verified) {
        $Name = [System.IO.Path]::GetFileNameWithoutExtension($Path)
        $Already = $null
        foreach ($A in [AppDomain]::CurrentDomain.GetAssemblies()) { if ($A.GetName().Name -eq $Name) { $Already = $A; break } }
        if ($Already) { $Loaded = $Already }
        elseif ($Flavor -eq 'net462') { $Loaded = [System.Reflection.Assembly]::UnsafeLoadFrom($Path) }
        else { $Loaded = [System.Reflection.Assembly]::LoadFrom($Path) }
        if ($Name -eq 'Renci.SshNet') { $Main = $Loaded }
    }
    if ($Main.GetName().Version -ne [version]"$script:MapperTerminalSshNetVersion.0") {
        throw "A different SSH.NET ($($Main.GetName().Version)) is already loaded in this PowerShell; the terminal needs $script:MapperTerminalSshNetVersion. Start the mapper in a fresh window."
    }
    return $Main
}

# The default transport: SSH.NET. Returns the PsnmTerminal.SshTransport (Stream, Resize, HostKey*,
# ErrorCode/ErrorMessage, Banner, Dispose()). A fake for the tests returns an object of the same shape.
function New-MapperTerminalSshTransport {
    param([hashtable]$Device, $Credential, [hashtable]$KnownHost, [AllowNull()][string]$AcceptFingerprint, [int]$Cols, [int]$Rows, [hashtable]$Settings, [hashtable]$Paths)
    try {
        $Asm = Import-MapperTerminalSshLibrary -VendorDir $Paths.VendorDir
    } catch {
        return [pscustomobject]@{ ErrorCode = 'library-error'; ErrorMessage = $_.Exception.Message; HostKeyDecision = $null; Stream = $null; Banner = ''; CanResize = $false }
    }
    $Accept = $AcceptFingerprint
    if ([string]::IsNullOrEmpty($Accept)) { $Accept = [NullString]::Value }
    return [PsnmTerminal.SshTransport]::Open($Asm, $Device.Ip, [int]$Settings.SshPort, $Credential.UserName, $Credential.Password,
        $KnownHost.Algorithm, $KnownHost.Key, $Accept, $Cols, $Rows, [int]$Settings.ConnectTimeoutSeconds, [int]$Settings.KeepAliveSeconds)
}

function ConvertTo-MapperTerminalJson {
    param([System.Collections.IDictionary]$Object)
    $Parts = foreach ($K in $Object.Keys) {
        $V = $Object[$K]
        if ($null -eq $V) { $J = 'null' }
        elseif ($V -is [bool]) { $J = $(if ($V) { 'true' } else { 'false' }) }
        elseif ($V -is [int] -or $V -is [long] -or $V -is [double]) { $J = ([double]$V).ToString([System.Globalization.CultureInfo]::InvariantCulture) }
        else { $J = [PsnmTerminal.FlatJson]::Quote([string]$V) }
        [PsnmTerminal.FlatJson]::Quote([string]$K) + ':' + $J
    }
    return '{' + ($Parts -join ',') + '}'
}

$script:MapperTerminalReasonText = @{
    'handshake-timeout' = 'The browser did not start the session in time.'
    'bad-start'         = 'The browser sent an invalid start frame.'
    'no-credentials'    = 'No switch username and password were given.'
    'bad-username'      = 'That username contains spaces or control characters.'
    'auth-failed'       = 'The switch refused the username or password.'
    'hostkey-changed'   = 'The switch host key changed; the connection was blocked.'
    'unreachable'       = 'The switch could not be reached on its SSH port.'
    'timeout'           = 'The switch did not answer in time.'
    'idle-timeout'      = 'Closed after the idle timeout.'
    'max-duration'      = 'Closed at the maximum session length.'
    'remote-closed'     = 'The switch closed the session.'
    'user-closed'       = 'Closed.'
    'client-closed'     = 'The browser closed the session.'
    'server-shutdown'   = 'The mapper is shutting down.'
    'library-error'     = 'The SSH library could not be loaded.'
}

# The whole life of one session, in its runspace. Upgrades the request, reads the start frame, gets
# the credential through the seam, connects, pumps, and always ends with a closed frame and an audit
# line.
function Invoke-MapperTerminalSession {
    param($Context, $Entry, [hashtable]$Device, [hashtable]$WebSession, [hashtable]$Settings, [hashtable]$Paths, $TypeLock, [AllowNull()][string]$DebugLogPath)
    $Bridge = $null
    $Transport = $null
    $Reason = 'server-error'
    $Message = ''
    $SwitchUser = ''
    $CredSource = ''
    $Fingerprint = $null
    $Connected = $false
    $StartedUtc = [DateTime]::UtcNow
    $Base = [ordered]@{ session = $Entry.Id; webUser = $WebSession.User; webSession = $WebSession.WebSessionId; clientIp = $WebSession.ClientIP; device = $Device.Ip; deviceName = $Device.Name }
    try {
        Initialize-MapperTerminalTypes -TypeLock $TypeLock
        try {
            $Ws = [PsnmTerminal.Upgrade]::Accept($Context, 15000)
        } catch {
            $Reason = 'upgrade-failed'
            if ($_.Exception -is [System.PlatformNotSupportedException] -or $_.Exception.GetBaseException() -is [System.PlatformNotSupportedException]) { $Reason = 'websocket-unsupported' }
            $Message = $_.Exception.Message
            try { $Context.Response.StatusCode = 501; $Context.Response.Close() } catch {}
            return
        }
        $Bridge = New-Object PsnmTerminal.Bridge($Ws, [long]$Settings.HighWaterBytes)
        $Entry.Bridge = $Bridge
        if ($Entry.StopRequested) { $Bridge.RequestStop('server-shutdown') }
        $Bridge.SendControl((ConvertTo-MapperTerminalJson ([ordered]@{ type = 'hello'; session = $Entry.Id; ip = $Device.Ip; name = $Device.Name
            credentialMode = (Get-MapperTerminalCredentialMode -Session $WebSession); idleTimeoutSec = [int]$Settings.IdleTimeoutMinutes * 60
            maxDurationSec = [int]$Settings.MaxSessionHours * 3600; notice = $script:MapperTerminalNotice })))

        $Text = $Bridge.ReceiveControl([int]$Settings.HandshakeTimeoutSeconds * 1000)
        if ($null -eq $Text) { $Reason = 'handshake-timeout'; return }
        if ($Text -eq '') { $Reason = 'client-closed'; return }
        $Start = [PsnmTerminal.FlatJson]::Parse($Text)
        $Text = $null
        $Cols = [PsnmTerminal.FlatJson]::GetInt($Start, 'cols', 2, 1000)
        $Rows = [PsnmTerminal.FlatJson]::GetInt($Start, 'rows', 1, 500)
        $Accept = [PsnmTerminal.FlatJson]::GetString($Start, 'acceptHostKey')
        if ($null -eq $Start -or [PsnmTerminal.FlatJson]::GetString($Start, 'type') -ne 'start' -or $null -eq $Cols -or $null -eq $Rows -or
            ($Accept -and $Accept -notmatch $script:MapperTerminalFingerprintPattern)) {
            if ($Start) { [void]$Start.Remove('password') }
            $Reason = 'bad-start'
            return
        }
        $WebSession.StartFrame = $Start
        try { $Cred = Get-MapperTerminalCredential -Session $WebSession } finally { [void]$Start.Remove('password'); $WebSession.StartFrame = $null }
        if (-not $Cred -or [string]::IsNullOrEmpty($Cred.UserName) -or $null -eq $Cred.Password) { $Reason = 'no-credentials'; return }
        if ($Cred.UserName -notmatch $script:MapperTerminalUsernamePattern) { $Reason = 'bad-username'; return }
        $SwitchUser = $Cred.UserName
        $CredSource = [string]$Cred.Source
        if ($Entry.StopRequested) { $Reason = 'server-shutdown'; return }

        $Known = Get-MapperTerminalKnownHost -Path $Paths.KnownHosts -IP $Device.Ip
        $Entry.State = 'connecting'
        $Bridge.SendControl((ConvertTo-MapperTerminalJson ([ordered]@{ type = 'status'; state = 'connecting' })))
        $Transport = & $Settings.TransportCommand -Device $Device -Credential $Cred -KnownHost $Known -AcceptFingerprint $Accept -Cols $Cols -Rows $Rows -Settings $Settings -Paths $Paths
        $Cred = $null
        $Fingerprint = $Transport.HostKeyFingerprint
        if ($Transport.HostKeyDecision -eq 'changed') {
            $Reason = 'hostkey-changed'
            $Bridge.SendControl((ConvertTo-MapperTerminalJson ([ordered]@{ type = 'hostkey'; status = 'changed'; ip = $Device.Ip; algorithm = $Transport.HostKeyAlgorithm
                fingerprint = $Transport.HostKeyFingerprint; knownAlgorithm = $Known.Algorithm; knownFingerprint = $Known.Fingerprint })))
            $Rec = [ordered]@{ event = 'hostkey-changed' }; foreach ($K in $Base.Keys) { $Rec[$K] = $Base[$K] }
            $Rec.knownFingerprint = $Known.Fingerprint; $Rec.presentedFingerprint = $Transport.HostKeyFingerprint
            Write-MapperTerminalAudit -Path $Paths.Audit -Record $Rec
            return
        }
        if ($Transport.ErrorCode) {
            $Reason = $Transport.ErrorCode
            $Message = $Transport.ErrorMessage
            return
        }
        if ($Transport.HostKeyDecision -eq 'new' -or $Transport.HostKeyDecision -eq 'replaced') {
            Set-MapperTerminalKnownHost -Path $Paths.KnownHosts -IP $Device.Ip -Algorithm $Transport.HostKeyAlgorithm -Key $Transport.HostKey
            $Rec = [ordered]@{ event = "hostkey-$($Transport.HostKeyDecision)" }; foreach ($K in $Base.Keys) { $Rec[$K] = $Base[$K] }
            $Rec.algorithm = $Transport.HostKeyAlgorithm; $Rec.fingerprint = $Transport.HostKeyFingerprint; $Rec.previousFingerprint = $Known.Fingerprint
            Write-MapperTerminalAudit -Path $Paths.Audit -Record $Rec
            $Bridge.SendControl((ConvertTo-MapperTerminalJson ([ordered]@{ type = 'hostkey'; status = $Transport.HostKeyDecision; ip = $Device.Ip
                algorithm = $Transport.HostKeyAlgorithm; fingerprint = $Transport.HostKeyFingerprint; knownFingerprint = $Known.Fingerprint })))
        }
        $Connected = $true
        $Entry.State = 'connected'
        $StartedUtc = [DateTime]::UtcNow
        $Rec = [ordered]@{ event = 'start' }; foreach ($K in $Base.Keys) { $Rec[$K] = $Base[$K] }
        $Rec.switchUser = $SwitchUser; $Rec.credentialSource = $CredSource; $Rec.hostKey = $Fingerprint
        Write-MapperTerminalAudit -Path $Paths.Audit -Record $Rec
        Write-MapperTerminalDebug -Path $DebugLogPath -Message "TERMINAL START $($Entry.Id) $($Device.Ip) as $SwitchUser from $($WebSession.ClientIP)"
        $Bridge.SendControl((ConvertTo-MapperTerminalJson ([ordered]@{ type = 'connected'; resize = [bool]$Transport.CanResize; fingerprint = $Fingerprint })))
        $Banner = [string]$Transport.Banner
        if ($Banner) { [void]$Bridge.SendBinary([System.Text.Encoding]::UTF8.GetBytes(($Banner -replace "`r?`n", "`r`n"))) }
        $Reason = $Bridge.Run($Transport.Stream, $Transport, [int]$Settings.IdleTimeoutMinutes * 60, [int]$Settings.MaxSessionHours * 3600, [int]$Settings.WarnBeforeSeconds)
        if ($Entry.StopRequested -and $Reason -ne 'server-shutdown') { $Reason = 'server-shutdown' }
    } catch {
        $Reason = 'server-error'
        $Message = $_.Exception.Message
        Write-MapperTerminalDebug -Path $DebugLogPath -Message "TERMINAL ERROR $($Entry.Id) $($Device.Ip): $($_.Exception.GetType().FullName) $Message"
    } finally {
        try { if ($Transport -and $Transport.PSObject.Methods['Dispose']) { $Transport.Dispose() } } catch {}
        if ($Bridge) {
            if (-not $Message -and $script:MapperTerminalReasonText.ContainsKey($Reason)) { $Message = $script:MapperTerminalReasonText[$Reason] }
            if ($Reason -ne 'hostkey-changed' -and -not $Connected -and $Reason -ne 'client-closed') {
                $Bridge.SendControl((ConvertTo-MapperTerminalJson ([ordered]@{ type = 'error'; code = $Reason; message = $Message })))
            }
            $Bridge.SendControl((ConvertTo-MapperTerminalJson ([ordered]@{ type = 'closed'; reason = $Reason; message = $Message })))
            try { $Bridge.Close($Reason, 3000) } catch {}
            # The close handshake is done; end the TCP connection too. The managed listener (pwsh on
            # Linux) keeps it open otherwise, and a client that waits for the server to close it (as
            # the WebSocket spec says it should) never reports the close.
            try { $Context.Response.Abort() } catch {}
        }
        $EndUtc = [DateTime]::UtcNow
        $Rec = [ordered]@{ event = 'end' }; foreach ($K in $Base.Keys) { $Rec[$K] = $Base[$K] }
        $Rec.switchUser = $SwitchUser; $Rec.credentialSource = $CredSource; $Rec.connected = $Connected
        $Rec.start = $StartedUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        $Rec.end = $EndUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        $Rec.durationSec = [int]($EndUtc - $StartedUtc).TotalSeconds
        $Rec.bytesIn = $(if ($Bridge) { [long]$Bridge.BytesFromClient } else { 0 })
        $Rec.bytesOut = $(if ($Bridge) { [long]$Bridge.BytesToClient } else { 0 })
        $Rec.endReason = $Reason
        Write-MapperTerminalAudit -Path $Paths.Audit -Record $Rec
        Write-MapperTerminalDebug -Path $DebugLogPath -Message "TERMINAL END $($Entry.Id) $($Device.Ip) reason=$Reason in=$($Rec.bytesIn) out=$($Rec.bytesOut)"
        if ($Bridge) { try { $Bridge.Dispose() } catch {} }
        $Entry.EndReason = $Reason
        $Entry.State = 'ended'
    }
}

# ---- the routes --------------------------------------------------------------------------------

function Send-MapperTerminalRefusal {
    param($Response, [hashtable]$Problem, [string]$AuditPath, [hashtable]$WebSession, [string]$IP)
    if ($AuditPath -and $WebSession) {
        Write-MapperTerminalAudit -Path $AuditPath -Record ([ordered]@{ event = 'refused'; webUser = $WebSession.User; webSession = $WebSession.WebSessionId; clientIp = $WebSession.ClientIP
            device = $IP; reason = $(if ($Problem.Code) { $Problem.Code } else { $Problem.Reason }) })
    }
    Send-WebJson -Response $Response -StatusCode $Problem.Status -Object @{ ok = $false; error = $Problem.Error; code = $(if ($Problem.Code) { $Problem.Code } else { $Problem.Reason }) }
}

# True when the request was a terminal route (answered, or upgraded and handed to a session).
function Invoke-MapperTerminalRoute {
    param($Context, [int]$Port, [string]$SnapshotDir, [AllowNull()][AllowEmptyCollection()][string[]]$AllowedScopes,
        [AllowNull()][string]$ApiToken, [AllowNull()][AllowEmptyString()][string]$DebugLogPath)
    $Request = $Context.Request
    $Response = $Context.Response
    $Path = [string]$Request.Url.AbsolutePath
    if ($Path -ne '/api/terminal/check' -and $Path -ne '/api/terminal/ws') { return $false }
    if ([string]$Request.HttpMethod -cne 'GET') {
        try { $Response.Headers.Add('Allow', 'GET') } catch {}
        Send-WebJson -Response $Response -StatusCode 405 -Object @{ ok = $false; error = "$Path accepts GET only." }
        return $true
    }
    $Paths = Get-MapperTerminalPaths -SnapshotDir $SnapshotDir
    $Settings = Get-MapperTerminalSettings -Path $Paths.Settings
    $Settings.TransportCommand = $script:MapperTerminalTransportCommand
    $IP = Get-QueryParam -Query $Request.Url.Query -Name 'device'

    if ($Path -eq '/api/terminal/check') {
        if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
            Send-WebJson -Response $Response -StatusCode 403 -Object @{ ok = $false; error = $script:MapperCrossOriginError; code = 'cross-origin' }
            return $true
        }
        $WebSession = Get-MapperTerminalWebSession -Request $Request -Port $Port
        $Dev = Resolve-MapperTerminalDevice -IP $IP -SnapshotDir $SnapshotDir -AllowedScopes $AllowedScopes -Settings $Settings
        if (-not $Dev.Ok) { Send-WebJson -Response $Response -StatusCode $Dev.Status -Object @{ ok = $false; error = $Dev.Error; code = $Dev.Code }; return $true }
        if (-not (Test-MapperTerminalWebSocketSupport)) {
            Send-WebJson -Response $Response -StatusCode 501 -Object @{ ok = $false; code = 'websocket-unsupported'; error = 'This Windows version has no server WebSockets (they need Windows 8 / Server 2012 or later). Use Launch SSH Session instead.' }
            return $true
        }
        $Counts = Get-MapperTerminalSessionCounts -UserKey $WebSession.UserKey
        $Cap = Get-MapperTerminalCapacityProblem -UserKey $WebSession.UserKey -Settings $Settings
        $Known = Get-MapperTerminalKnownHost -Path $Paths.KnownHosts -IP $Dev.Ip
        $Hint = ''
        try { if ($script:JunosUsername) { $Hint = [string]$script:JunosUsername } } catch {}
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ ok = ($null -eq $Cap); error = $(if ($Cap) { $Cap.Error } else { $null }); code = $(if ($Cap) { $Cap.Code } else { $null })
            device = @{ ip = $Dev.Ip; name = $Dev.Name }; credentialMode = (Get-MapperTerminalCredentialMode -Session $WebSession); usernameHint = $Hint
            knownHostKey = $Known.Fingerprint
            limits = @{ idleTimeoutMinutes = $Settings.IdleTimeoutMinutes; maxSessionHours = $Settings.MaxSessionHours; maxSessionsPerUser = $Settings.MaxSessionsPerUser; maxSessions = $Settings.MaxSessions }
            sessions = @{ mine = $Counts.Mine; total = $Counts.Total }; settingsProblems = @($Settings.Problems) }
        return $true
    }

    # /api/terminal/ws
    $Gate = Test-MapperTerminalUpgradeRequest -Request $Request -Port $Port -ApiToken $ApiToken
    if ($Gate) {
        Send-WebJson -Response $Response -StatusCode $Gate.Status -Object @{ ok = $false; error = $Gate.Error; code = $Gate.Reason }
        return $true
    }
    $WebSession = Get-MapperTerminalWebSession -Request $Request -Port $Port
    $Dev = Resolve-MapperTerminalDevice -IP $IP -SnapshotDir $SnapshotDir -AllowedScopes $AllowedScopes -Settings $Settings
    if (-not $Dev.Ok) { Send-MapperTerminalRefusal -Response $Response -Problem $Dev -AuditPath $Paths.Audit -WebSession $WebSession -IP $IP; return $true }
    if (-not (Test-MapperTerminalWebSocketSupport)) {
        Send-MapperTerminalRefusal -Response $Response -Problem @{ Status = 501; Code = 'websocket-unsupported'; Error = 'This Windows version has no server WebSockets.' } -AuditPath $Paths.Audit -WebSession $WebSession -IP $IP
        return $true
    }
    $Cap = Get-MapperTerminalCapacityProblem -UserKey $WebSession.UserKey -Settings $Settings
    if ($Cap) { Send-MapperTerminalRefusal -Response $Response -Problem $Cap -AuditPath $Paths.Audit -WebSession $WebSession -IP $IP; return $true }
    [void](Start-MapperTerminalSession -Context $Context -Device @{ Ip = $Dev.Ip; Name = $Dev.Name } -WebSession $WebSession -Settings $Settings -Paths $Paths -DebugLogPath $DebugLogPath)
    return $true
}

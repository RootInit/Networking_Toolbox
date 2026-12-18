# The terminal's credential seam (lib\WebTerminal.ps1 header), filled in with the web viewer's
# accounts (lib\WebAuth.ps1), and the terminal routes served from the request threads.
#
# Loaded after WebTerminal.ps1 - on the main thread by WebServer.ps1 and on every request thread
# through WorkerInitScripts - so the definitions here replace the placeholder ones:
#
#   Get-MapperTerminalWebSession     the signed-in account (User/UserKey = its username), the web
#                                    session id, the client address; for the WebSocket itself also the
#                                    account's ISE login, decrypted with the key held by that web
#                                    session and passed on as a SecureString (never the key).
#   Get-MapperTerminalCredentialMode 'account' when that login is unlocked, else 'prompt'.
#   Get-MapperTerminalCredential     (inside the session runspace) the typed login when the browser
#                                    sent one, else the account's.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&. ASCII only.

$script:MapperTerminalWsPath = '/api/terminal/ws'

# The session runspace loads WebTerminal.ps1 (the placeholders) and then the functions named here, so
# the hello frame's credentialMode and the credential both come from the accounts versions.
foreach ($Name in @('Get-MapperTerminalCredential', 'Get-MapperTerminalCredentialMode')) {
    if (@($script:MapperTerminalSessionFunctions) -notcontains $Name) { $script:MapperTerminalSessionFunctions = @($script:MapperTerminalSessionFunctions) + @($Name) }
}

# Every request thread shares the one session pool and session table (created on the main thread).
if ($script:MapperShared -and $script:MapperShared.ContainsKey('TerminalState') -and $script:MapperShared.TerminalState) {
    $script:MapperTerminalState = $script:MapperShared.TerminalState
}

function ConvertTo-MapperSecureString {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $null }
    $Secure = New-Object System.Security.SecureString
    foreach ($C in $Text.ToCharArray()) { $Secure.AppendChar($C) }
    $Secure.MakeReadOnly()
    return $Secure
}

# The account behind this request: the session the request gate resolved ($script:MapperRequestSession),
# or the one the cookie names. @{ Session; Account } or $null.
function Get-MapperTerminalAccountSession {
    param($Request)
    $S = $script:MapperRequestSession
    if (-not $S -and $Request) {
        try { $R = Resolve-MapperRequestSession -Request $Request -Touch:$false; $S = $R.Session } catch { $S = $null }
    }
    if (-not $S) { return $null }
    return @{ Session = $S; Account = (Get-MapperAccount -Username $S.Username) }
}

function Get-MapperTerminalWebSession {
    param($Request, [int]$Port)
    $Peer = ''
    try { $Peer = [string]$Request.RemoteEndPoint.Address } catch {}
    $Found = Get-MapperTerminalAccountSession -Request $Request
    if (-not $Found) { return @{ User = '(signed out)'; UserKey = ''; WebSessionId = 'web-none'; ClientIP = $Peer; HasAccountLogin = $false } }
    $S = $Found.Session
    $A = $Found.Account
    $Out = @{ User = [string]$S.Username; UserKey = ([string]$S.Username).ToLowerInvariant(); WebSessionId = 'web-' + [string]$S.Id; ClientIP = $Peer
        HasAccountLogin = $false; IseUsername = $null; IsePassword = $null }
    $Unlockable = ($A -and $A.ise -and ($S.IseKey -is [byte[]]))
    $Out.HasAccountLogin = [bool]$Unlockable
    if ($Unlockable) { $Out.IseUsername = [string]$A.ise.username }
    # Only the WebSocket gets the password itself, as a SecureString; the check route needs the mode only.
    $Path = ''
    try { $Path = [string]$Request.Url.AbsolutePath } catch {}
    if ($Unlockable -and $Path -eq $script:MapperTerminalWsPath) {
        $Plain = $null
        try {
            $Plain = Unprotect-MapperIseSecret -Key $S.IseKey -Record $A.ise
            $Out.IsePassword = ConvertTo-MapperSecureString $Plain
        } catch {
            $Out.HasAccountLogin = $false
            $Out.IseUsername = $null
        } finally { $Plain = $null }
    }
    return $Out
}

function Get-MapperTerminalCredentialMode {
    param([hashtable]$Session)
    if ($Session -and $Session.HasAccountLogin) { return 'account' }
    return 'prompt'
}

# Runs inside the session runspace (copied there by name). A login typed in the browser wins - it is
# what the user chose for this session; otherwise the account's saved one.
function Get-MapperTerminalCredential {
    param([hashtable]$Session)
    $Frame = $Session.StartFrame
    if ($null -eq $Frame) { return $null }
    $User = [PsnmTerminal.FlatJson]::GetString($Frame, 'username')
    $Plain = [PsnmTerminal.FlatJson]::GetString($Frame, 'password')
    [void]$Frame.Remove('password')
    if (-not [string]::IsNullOrEmpty($User) -and -not [string]::IsNullOrEmpty($Plain)) {
        $Secure = New-Object System.Security.SecureString
        foreach ($C in $Plain.ToCharArray()) { $Secure.AppendChar($C) }
        $Secure.MakeReadOnly()
        $Plain = $null
        return [pscustomobject]@{ UserName = $User; Password = $Secure; Source = 'prompt' }
    }
    $Plain = $null
    if ($Session.HasAccountLogin -and $Session.IsePassword -and $Session.IseUsername) {
        return [pscustomobject]@{ UserName = [string]$Session.IseUsername; Password = $Session.IsePassword; Source = 'account' }
    }
    return $null
}

# The request gate (session, Host, client address) already ran in Invoke-MapperRequest; what the
# upgrade adds is an Origin header naming this server, and a real WebSocket request.
function Test-MapperTerminalUpgradeRequest {
    param($Request, [int]$Port, [AllowNull()][string]$ApiToken)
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

# ExtraRouteFunctions entry (lib\WebCore.ps1 Invoke-MapperSessionRoute): the two terminal routes on a
# request thread. The capacity check and the session start run under one lock, so two requests at
# once cannot both take the last slot. A WebSocket handed to a session is not closed by the caller.
function Invoke-MapperTerminalWorkerRoute {
    param($Request, $Response, $Session)
    $Path = ''
    try { $Path = [string]$Request.Url.AbsolutePath } catch {}
    if ($Path -ne '/api/terminal/check' -and $Path -ne $script:MapperTerminalWsPath) { return $false }
    $S = $script:MapperShared
    $Context = $script:MapperRequestContext
    if (-not $Context) { return $false }
    $script:JunosUsername = [string]$S.JunosUsername
    $State = $script:MapperTerminalState
    $Lock = $null
    if ($State -and $State.ContainsKey('StartLock')) { $Lock = $State.StartLock }
    $Taken = $false
    $New = @()
    if ($Lock -and $Path -eq $script:MapperTerminalWsPath) { [System.Threading.Monitor]::Enter($Lock); $Taken = $true }
    try {
        # Both looks at the session table happen under the lock, which is the only place a session
        # starts: a session that appears in between is this request's own, never a concurrent one's.
        $Before = @()
        if ($State) { $Before = @($State.Sessions.Keys) }
        [void](Invoke-MapperTerminalRoute -Context $Context -Port $S.Port -SnapshotDir $S.SnapshotDir -AllowedScopes @($S.AllowedScopes) -ApiToken $null -DebugLogPath $S.DebugLogPath)
        if ($Path -eq $script:MapperTerminalWsPath -and $script:MapperTerminalState) {
            $New = @($script:MapperTerminalState.Sessions.Keys | Where-Object { $Before -notcontains $_ })
        }
    } finally {
        if ($Taken) { [System.Threading.Monitor]::Exit($Lock) }
    }
    if ($Path -eq $script:MapperTerminalWsPath -and $script:MapperTerminalState) {
        if ($New.Count -gt 0) {
            $script:MapperResponseHandedOff = $true
            $Ip = ''
            try { $Ip = Get-MapperClientIp -Request $Request } catch {}
            $Entry = $script:MapperTerminalState.Sessions[$New[0]]
            Write-MapperAudit -Event 'terminal.opened' -User ([string]$Session.Username) -Ip $Ip -Target ([string]$Entry.DeviceIp) -Detail @{ terminalSession = [string]$Entry.Id }
        }
    }
    return $true
}

# The ISE login test (My account) on the terminal's own path: SSH.NET, password then
# keyboard-interactive, so it says what the terminal will do. The host key is checked against
# Terminal_known_hosts but never stored by a test.
function Test-MapperIseLoginSshNet {
    param([string]$IP, [string]$Username, [string]$Password, [int]$TimeoutSeconds = 20)
    $S = $script:MapperShared
    $Transport = $null
    $Secure = $null
    try {
        $Paths = Get-MapperTerminalPaths -SnapshotDir $S.SnapshotDir
        $Settings = Get-MapperTerminalSettings -Path $Paths.Settings
        $Lock = $null
        if ($script:MapperTerminalState) { $Lock = $script:MapperTerminalState.TypeLock }
        Initialize-MapperTerminalTypes -TypeLock $Lock
        $Asm = Import-MapperTerminalSshLibrary -VendorDir $Paths.VendorDir
        $Known = Get-MapperTerminalKnownHost -Path $Paths.KnownHosts -IP $IP
        $Secure = ConvertTo-MapperSecureString $Password
        $Transport = [PsnmTerminal.SshTransport]::Open($Asm, $IP, [int]$Settings.SshPort, $Username, $Secure,
            $Known.Algorithm, $Known.Key, [NullString]::Value, 80, 24, [Math]::Min($TimeoutSeconds, [int]$Settings.ConnectTimeoutSeconds), 30)
        if ($Transport.HostKeyDecision -eq 'changed') {
            return @{ Ok = $false; Message = "$IP presented a different SSH host key than the terminal knows ($($Transport.HostKeyFingerprint)); the login was not tried. Check the switch before trusting it." }
        }
        if ($Transport.ErrorCode) {
            $Why = [string]$Transport.ErrorMessage
            if ($Transport.ErrorCode -match 'auth') { return @{ Ok = $false; Message = "$IP refused the login for $($Username): the username or password is wrong, or ISE does not allow it." } }
            return @{ Ok = $false; Message = "The login to $IP did not work ($($Transport.ErrorCode)): $(ConvertTo-SafeLogField -Text $Why -MaxLength 200)" }
        }
        return @{ Ok = $true; Message = "Signed in to $IP as $Username over SSH, the way the terminal does." }
    } catch {
        return @{ Ok = $false; Message = "The login test could not run: $($_.Exception.Message)" }
    } finally {
        if ($Transport) { try { $Transport.Dispose() } catch {} }
        if ($Secure) { $Secure.Dispose() }
    }
}

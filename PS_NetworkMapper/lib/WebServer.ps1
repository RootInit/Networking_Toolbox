# HttpListener-based local webserver for Network_Visualizer. It can open an SSH session with in-memory
# switch credentials and serves the saved switch login to the Settings tab, so every request
# passes Get-MapperRequestRejection first: loopback peer only (on Windows http.sys listens on every
# interface whatever the "localhost" prefix says), a localhost Host header, a per-launch session
# token on every /api/* call, and a request-body cap. A browser without the token signs in at /login
# with the startup password (Invoke-MapperLoginAction). Dot-source it, then Start-MapperWebServer.

. (Join-Path $PSScriptRoot "SshHelpers.ps1")
. (Join-Path $PSScriptRoot "FileHelpers.ps1")
. (Join-Path $PSScriptRoot "FleetCrawl.ps1")
# Settings > Scheduled crawls: the in-process schedule and the Windows task routes.
. (Join-Path $PSScriptRoot "WebSchedule.ps1")
# The Analysis dashboard's Change history: the change report routes (/api/changes...).
. (Join-Path $PSScriptRoot "WebChanges.ps1")

$script:ContentTypes = @{
    ".html" = "text/html; charset=utf-8"
    ".js"   = "application/javascript; charset=utf-8"
    ".mjs"  = "application/javascript; charset=utf-8"
    ".json" = "application/json; charset=utf-8"
    ".css"  = "text/css; charset=utf-8"
    ".svg"  = "image/svg+xml"
    ".png"  = "image/png"
    ".ico"  = "image/x-icon"
}

# Set once the body starts going out: StatusCode/ContentLength64 are read-only after submission.
$script:WebResponseStarted = $false

function Send-WebResponse {
    param($Response, [int]$StatusCode, [byte[]]$Bytes, [string]$ContentType = "text/plain; charset=utf-8")
    $Response.StatusCode = $StatusCode
    $Response.ContentType = $ContentType
    $Response.ContentLength64 = $Bytes.Length
    try {
        $script:WebResponseStarted = $true
        $Response.OutputStream.Write($Bytes, 0, $Bytes.Length)
    } finally {
        # Close() throws too if the client vanished mid-write; must not mask the Write failure.
        try { $Response.OutputStream.Close() } catch {}
    }
}

function Send-WebJson {
    param($Response, [int]$StatusCode, [hashtable]$Object, [int]$Depth = 10)
    try {
        $Json = $Object | ConvertTo-Json -Depth $Depth -Compress
    } catch {
        # Every client does .json() on every response, so a non-JSON 500 body loses the real error.
        $ErrJson = @{ error = "The server could not build its reply (internal error: $_)." } | ConvertTo-Json -Compress
        Send-WebResponse -Response $Response -StatusCode 500 -Bytes ([System.Text.Encoding]::UTF8.GetBytes($ErrJson)) -ContentType "application/json; charset=utf-8"
        return
    }
    Send-WebResponse -Response $Response -StatusCode $StatusCode -Bytes ([System.Text.Encoding]::UTF8.GetBytes($Json)) -ContentType "application/json; charset=utf-8"
}

# Every /api route answers a request from another page (or a browser extension) with this.
$script:MapperCrossOriginError = "Refused: this request did not come from the viewer page. Open the viewer from the link printed in the PowerShell window running Start-NetworkMapper.ps1."

# Truncate-at-size rather than real rotation - the log only needs to stay bounded.
$script:DebugLogMaxBytes = 10MB

# Appends to Mapper_Debug.log. An array batch costs one open/close; each line keeps its own prefix.
function Write-MapperDebugLog {
    param([string[]]$Message)
    if (-not $script:DebugLogPath) { return }
    if ($null -eq $Message -or $Message.Count -eq 0) { return }
    # The session's passwords, the switch login in user@host form and askpass paths never reach the log.
    $LogSecrets = @($script:MapperLogSecrets) + @($script:JunosPassword)
    $Message = @(foreach ($Line in $Message) { Protect-JunosLogLine -Text $Line -Secrets $LogSecrets -Username $script:JunosUsername })
    # Best-effort (Add-JunosLogText never throws): a full disk must not take down the caller. The
    # shared, mutex-guarded append, because a rescan worker writes this same file concurrently.
    $Now = Get-JunosLogTimestamp
    $Stamped = @(foreach ($Line in $Message) { "[$Now] " + $Line })
    Add-JunosLogText -Path $script:DebugLogPath -Lines $Stamped -MaxBytes $script:DebugLogMaxBytes -TruncateNotice "=== Mapper_Debug.log truncated at $Now (exceeded $($script:DebugLogMaxBytes) bytes) ==="
}

# Caps client-controlled text hitting the log; larger than elsewhere - JS stacks run long.
$script:ClientErrorFieldMaxLength = 4000

# Server-side throttle: utils.js dedupes only client-side, so a modified client could flood.
$script:ClientErrorRateLimitMax = 50
$script:ClientErrorRateLimitWindowSeconds = 60
$script:ClientErrorRateLimitCount = 0
$script:ClientErrorRateLimitWindowStart = Get-Date

# CR/LF become visible escapes so a value can't forge a second "[timestamp] ..." entry.
function ConvertTo-SafeLogField {
    param([string]$Text, [int]$MaxLength = $script:ClientErrorFieldMaxLength)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $Safe = $Text -replace "`r`n", '\r\n' -replace "`r", '\r' -replace "`n", '\n'
    if ($Safe.Length -gt $MaxLength) { $Safe = $Safe.Substring(0, $MaxLength) + "...(truncated)" }
    return $Safe
}

# Forwards browser errors into Mapper_Debug.log. Tolerant of a bad body - a sink must not throw.
function Invoke-ClientErrorAction {
    param($Response, [string]$Body)

    # 200 even when throttled: fire-and-forget from the browser's side.
    $Now = Get-Date
    if (($Now - $script:ClientErrorRateLimitWindowStart).TotalSeconds -ge $script:ClientErrorRateLimitWindowSeconds) {
        $script:ClientErrorRateLimitWindowStart = $Now
        $script:ClientErrorRateLimitCount = 0
    }
    $script:ClientErrorRateLimitCount++
    if ($script:ClientErrorRateLimitCount -gt $script:ClientErrorRateLimitMax) {
        # Once per window only, or the throttle notice becomes the flood it prevents.
        if ($script:ClientErrorRateLimitCount -eq $script:ClientErrorRateLimitMax + 1) {
            Write-MapperDebugLog "CLIENT ERROR RATE LIMIT: exceeded $script:ClientErrorRateLimitMax reports in $($script:ClientErrorRateLimitWindowSeconds)s - dropping further reports until the window resets."
        }
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "logged" }
        return
    }

    $Parsed = $null
    try { $Parsed = $Body | ConvertFrom-Json } catch {}

    $MessageText = if ($Parsed -and $Parsed.message) { [string]$Parsed.message } else { "(no message)" }
    $SourceText = if ($Parsed -and $Parsed.source) { [string]$Parsed.source } else { "unknown" }
    $UrlText = if ($Parsed -and $Parsed.url) { [string]$Parsed.url } else { "" }
    $StackText = if ($Parsed -and $Parsed.stack) { [string]$Parsed.stack } else { "" }

    # These compose the single HeaderLine below, so a smuggled CR/LF would fabricate an entry.
    $MessageText = ConvertTo-SafeLogField $MessageText
    $SourceText = ConvertTo-SafeLogField $SourceText
    $UrlText = ConvertTo-SafeLogField $UrlText
    # The page URL's query and fragment are UI state, not needed to place the error, and could hold
    # anything; the path is enough.
    $UrlText = $UrlText -replace '[?#].*$', ''

    $HeaderLine = "CLIENT ERROR [$SourceText] $MessageText"
    if ($UrlText) { $HeaderLine += " (at $UrlText)" }
    # One write for the whole stack: a stack is ~40 lines and this is the accept loop.
    $LogLines = [System.Collections.Generic.List[string]]::new()
    $LogLines.Add($HeaderLine)
    if ($StackText) {
        # Length-cap only - each line still needs its own real prefix, so leave newlines alone.
        if ($StackText.Length -gt $script:ClientErrorFieldMaxLength) {
            $StackText = $StackText.Substring(0, $script:ClientErrorFieldMaxLength) + "...(truncated)"
        }
        foreach ($StackLine in ($StackText -split "`n")) {
            # TrimEnd only strips a trailing CR; a mid-line one would overwrite the prefix on playback.
            $LogLines.Add("    $($StackLine.Replace("`r", '\r').TrimEnd())")
        }
    }
    Write-MapperDebugLog $LogLines.ToArray()

    Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "logged" }
}

# Request-body caps. Every /api/* body is a small JSON object; save-config carries the whole
# Configuration.json (devices, scopes, credentials), so it gets more room.
$script:MaxRequestBodyBytes = 1MB
$script:MaxSaveConfigBodyBytes = 8MB

# ContentEncoding falls back to the ANSI codepage on 5.1 when no charset is declared; decode UTF-8.
# Reads at most -MaxBytes: a chunked body declares no length, so the cap is enforced while reading.
function Read-WebRequestBody {
    param($Request, [long]$MaxBytes = $script:MaxRequestBodyBytes)
    # InvalidDataException: the dispatcher answers that type with a 413 instead of a 500.
    if ($Request.ContentLength64 -gt $MaxBytes) { throw [System.IO.InvalidDataException]::new("Request body too large ($($Request.ContentLength64) bytes; the limit is $MaxBytes).") }
    $Buffer = [System.IO.MemoryStream]::new()
    try {
        $Chunk = New-Object byte[] 65536
        while ($true) {
            $Read = $Request.InputStream.Read($Chunk, 0, $Chunk.Length)
            if ($Read -le 0) { break }
            if ($Buffer.Length + $Read -gt $MaxBytes) { throw [System.IO.InvalidDataException]::new("Request body too large (over $MaxBytes bytes).") }
            $Buffer.Write($Chunk, 0, $Read)
        }
        return [System.Text.Encoding]::UTF8.GetString($Buffer.ToArray())
    } finally {
        $Buffer.Dispose()
        try { $Request.InputStream.Close() } catch {}
    }
}

# ------------------------------------------------------------------------------------------------
# Request gate. Origin/Referer (Test-SameOriginRequest) only stop a browser page on another site;
# curl sets any header it likes. So, before any route runs:
#   - the TCP peer must be loopback. On Windows the "http://localhost:<port>/" prefix makes http.sys
#     ROUTE by Host header, but it still listens on every interface, so a LAN host sending
#     "Host: localhost:8787" reached the API (/api/config hands out the saved switch login).
#   - the Host header must name this server on loopback (DNS-rebinding guard; http.sys checks it too).
#   - every /api/* call must carry the per-launch session token: another OS user on the same machine
#     (an RDS or shared jump host) IS loopback. The token reaches the browser without any viewer
#     change: Start-MapperWebServer opens "/?psnm_launch=<token>", the server answers with an
#     HttpOnly SameSite=Strict cookie and a redirect to "/", and the browser sends the cookie on every
#     same-origin fetch('/api/...'). The X-PSNM-Token header is accepted too, for clients that are
#     not a browser. The token is new each launch, so a tab from an earlier run must be reopened.
#   - a declared body over the cap is refused before it is read.
# ------------------------------------------------------------------------------------------------
$script:MapperApiTokenHeader = 'X-PSNM-Token'
$script:MapperLaunchQueryName = 'psnm_launch'

function New-MapperApiToken {
    $Bytes = New-Object byte[] 32
    $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $Rng.GetBytes($Bytes) } finally { $Rng.Dispose() }
    return (($Bytes | ForEach-Object { $_.ToString('x2') }) -join '')
}

# Port-qualified: cookies are not port-scoped, so two instances on one machine must not share a name.
function Get-MapperSessionCookieName {
    param([int]$Port)
    return "psnm_session_$Port"
}

# The session cookie, identical whether the launch link or the password sign-in set it.
function Get-MapperSessionCookieHeader {
    param([int]$Port, [string]$ApiToken)
    return "$(Get-MapperSessionCookieName -Port $Port)=$ApiToken; Path=/; HttpOnly; SameSite=Strict"
}

# Length-independent compare, so the time taken does not reveal how much of a guess was right.
function Test-MapperTokenEqual {
    param([AllowNull()][string]$Presented, [AllowNull()][string]$Expected)
    if ([string]::IsNullOrEmpty($Presented) -or [string]::IsNullOrEmpty($Expected)) { return $false }
    $Diff = $Presented.Length -bxor $Expected.Length
    for ($i = 0; $i -lt $Expected.Length; $i++) {
        $P = $(if ($i -lt $Presented.Length) { [int]$Presented[$i] } else { 0 })
        $Diff = $Diff -bor ($P -bxor [int]$Expected[$i])
    }
    return $Diff -eq 0
}

# The value of one cookie from the raw Cookie header (HttpListener's own parser differs by runtime).
function Get-MapperRequestCookie {
    param($Request, [string]$Name)
    $Header = $null
    try { $Header = $Request.Headers['Cookie'] } catch {}
    if ([string]::IsNullOrEmpty($Header)) { return $null }
    foreach ($Part in ($Header -split ';')) {
        $Pair = $Part.Trim() -split '=', 2
        if ($Pair.Length -eq 2 -and $Pair[0].Trim() -ceq $Name) { return $Pair[1].Trim() }
    }
    return $null
}

# True when the request carries this launch's token, in the session cookie or the X-PSNM-Token header.
function Test-MapperApiToken {
    param($Request, [int]$Port, [AllowNull()][string]$ApiToken)
    if ([string]::IsNullOrEmpty($ApiToken)) { return $false }
    $FromHeader = $null
    try { $FromHeader = $Request.Headers[$script:MapperApiTokenHeader] } catch {}
    if (Test-MapperTokenEqual -Presented $FromHeader -Expected $ApiToken) { return $true }
    return (Test-MapperTokenEqual -Presented (Get-MapperRequestCookie -Request $Request -Name (Get-MapperSessionCookieName -Port $Port)) -Expected $ApiToken)
}

# Loopback peer only: 127.0.0.0/8, ::1, and an IPv4-mapped loopback (::ffff:127.0.0.1) from a
# dual-stack socket. A request with no readable peer address is refused.
function Test-MapperLoopbackRequest {
    param($Request)
    $Address = $null
    try { $Address = $Request.RemoteEndPoint.Address } catch {}
    if ($null -eq $Address) { return $false }
    if ($Address -isnot [System.Net.IPAddress]) {
        $Parsed = $null
        if (-not [System.Net.IPAddress]::TryParse([string]$Address, [ref]$Parsed)) { return $false }
        $Address = $Parsed
    }
    if ($Address.IsIPv4MappedToIPv6) { $Address = $Address.MapToIPv4() }
    return [System.Net.IPAddress]::IsLoopback($Address)
}

# The Host header must be this server's own loopback name and port.
function Test-MapperHostHeader {
    param($Request, [int]$Port)
    $HostHeader = $null
    try { $HostHeader = $Request.Headers['Host'] } catch {}
    if ([string]::IsNullOrEmpty($HostHeader)) { return $false }
    $Allowed = @("localhost:$Port", "127.0.0.1:$Port", "[::1]:$Port")
    foreach ($A in $Allowed) { if ($HostHeader.Trim() -eq $A) { return $true } }
    return $false
}

# $null when the request may proceed to the routes, else @{ Status; Error } to send instead.
# -ApiToken empty means the token check is off (Start-MapperWebServer -DisableApiToken).
function Get-MapperRequestRejection {
    param($Request, [int]$Port, [AllowNull()][string]$ApiToken)
    if (-not (Test-MapperLoopbackRequest -Request $Request)) {
        return @{ Status = 403; Error = 'Refused: this server only answers requests from this computer (loopback).'; Reason = 'not-loopback' }
    }
    if (-not (Test-MapperHostHeader -Request $Request -Port $Port)) {
        return @{ Status = 403; Error = "Refused: unexpected Host header (expected localhost:$Port)."; Reason = 'bad-host' }
    }
    $Path = [string]$Request.Url.AbsolutePath
    if ($Path.StartsWith('/api/', [StringComparison]::OrdinalIgnoreCase)) {
        # The sign-in POST is how a browser without the launch link GETS the token, so it is the one
        # /api/ route that runs without it (Invoke-MapperLoginAction does its own checks).
        $IsLogin = ($Path -eq $script:MapperLoginApiPath -and $Request.HttpMethod -eq 'POST')
        if ($ApiToken -and -not $IsLogin -and -not (Test-MapperApiToken -Request $Request -Port $Port -ApiToken $ApiToken)) {
            return @{ Status = 403; Error = 'Session token missing or stale. The token changes every time the mapper starts: sign in again at /login, or reopen the viewer from the link printed in the PowerShell window.'; Reason = 'no-token' }
        }
        $Cap = $(if ($Path -eq '/api/save-config') { $script:MaxSaveConfigBodyBytes } elseif ($IsLogin) { $script:MaxLoginBodyBytes } else { $script:MaxRequestBodyBytes })
        if ($Request.ContentLength64 -gt $Cap) {
            return @{ Status = 413; Error = "Request body too large ($($Request.ContentLength64) bytes; the limit is $Cap)."; Reason = 'too-large' }
        }
    }
    return $null
}

# A GET of the viewer page carrying "?psnm_launch=<this launch's token>": answer with the session
# cookie and a redirect to the same path without the query, so the token leaves the address bar.
# Returns $true when it handled the request.
function Invoke-MapperLaunchRedirect {
    param($Request, $Response, [int]$Port, [AllowNull()][string]$ApiToken)
    if ([string]::IsNullOrEmpty($ApiToken) -or $Request.HttpMethod -ne 'GET') { return $false }
    $Presented = Get-QueryParam -Query $Request.Url.Query -Name $script:MapperLaunchQueryName
    if ($null -eq $Presented) { return $false }
    $Path = [string]$Request.Url.AbsolutePath
    if ($Path.StartsWith('/api/', [StringComparison]::OrdinalIgnoreCase)) { return $false }
    if (-not (Test-MapperTokenEqual -Presented $Presented -Expected $ApiToken)) { return $false }
    $Response.Headers.Add('Set-Cookie', (Get-MapperSessionCookieHeader -Port $Port -ApiToken $ApiToken))
    $Response.Headers.Add('Cache-Control', 'no-store')
    # Always "/": echoing the request path would make "//other.host" an open redirect.
    $Response.Headers.Add('Location', '/')
    Send-WebResponse -Response $Response -StatusCode 302 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('Redirecting'))
    return $true
}

# The viewer page itself, as opposed to its static assets.
function Test-MapperEntryPagePath {
    param([string]$AbsolutePath)
    return ($AbsolutePath -eq '/' -or $AbsolutePath -eq '/index.html' -or $AbsolutePath -eq '/Network_Visualizer.html')
}

# ------------------------------------------------------------------------------------------------
# Password sign-in. A browser without this launch's cookie (a bookmark, a tab from an earlier run, a
# second browser) gets a small sign-in page instead of the viewer. The right password earns the same
# session cookie the launch link sets. The password is the web viewer password (-WebPassword, or the
# one chosen at the startup prompt). None set: the page says sign-in is off and points at the launch link.
#   - compared in constant time (both sides hashed to a fixed length first);
#   - never logged, and on the MapperLogSecrets scrub list;
#   - $script:MapperLoginMaxFailures wrong passwords in a row lock sign-in for a lockout that doubles
#     with every further failure (capped); each failure is logged as "WEB LOGIN FAILED from <addr>";
#   - POST only, same-origin (Origin/Referer must be this server), body capped at MaxLoginBodyBytes,
#     and behind the loopback and Host checks like every request;
#   - the page is no-store, cannot be framed, and runs no script.
# ------------------------------------------------------------------------------------------------
$script:MapperLoginPagePath = '/login'
$script:MapperLoginApiPath = '/api/login'
$script:MaxLoginBodyBytes = 16KB
$script:MapperLoginMaxFailures = 5
$script:MapperLoginLockoutBaseSeconds = 30
$script:MapperLoginLockoutMaxSeconds = 900
$script:MapperLoginState = @{ Failures = 0; LockedUntil = [DateTime]::MinValue }

# Hashing first makes the compare fixed-length, so neither the time taken nor an early exit says how
# long the password is or how much of a guess was right.
function Test-MapperPasswordEqual {
    param([AllowNull()][string]$Presented, [AllowNull()][string]$Expected)
    if ([string]::IsNullOrEmpty($Expected)) { return $false }
    if ($null -eq $Presented) { $Presented = '' }
    $Sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $A = $Sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Presented))
        $B = $Sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Expected))
    } finally { $Sha.Dispose() }
    $Diff = 0
    for ($i = 0; $i -lt $B.Length; $i++) { $Diff = $Diff -bor ($A[$i] -bxor $B[$i]) }
    return ($Diff -eq 0 -and -not [string]::IsNullOrEmpty($Presented))
}

function Get-MapperRequestPeerText {
    param($Request)
    $Peer = '?'
    try { $Peer = [string]$Request.RemoteEndPoint.Address } catch {}
    return (ConvertTo-SafeLogField -Text $Peer -MaxLength 100)
}

# The sign-in page. -LoginEnabled: a password is set for this session, so the form is shown.
function Get-MapperLoginPageHtml {
    param([bool]$LoginEnabled, [string]$Message)
    $Note = ''
    if ($Message) { $Note = '<p class="msg" role="alert">' + [System.Net.WebUtility]::HtmlEncode($Message) + '</p>' }
    $Head = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
        '<meta name="robots" content="noindex"><title>PS_NetworkMapper - sign in</title><style>' +
        ':root{color-scheme:dark}body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#14161a;color:#e4e6ea;margin:0}' +
        '.card{max-width:26em;margin:4em auto;background:#1c1f26;border:1px solid #3a3f4a;border-radius:10px;padding:1.6em 1.8em;box-shadow:0 2px 10px rgba(0,0,0,.4);line-height:1.5}' +
        'h1{font-size:1.3em;margin:0 0 .6em;color:#7fa8d9}label{display:block;font-weight:600;margin:1em 0 .3em}' +
        'input[type=password]{width:100%;box-sizing:border-box;padding:.55em .7em;font-size:1em;color:#e4e6ea;background:#232833;border:1px solid #4a5160;border-radius:6px}' +
        'button{margin-top:1em;width:100%;padding:.6em;font-size:1em;font-weight:600;color:#fff;background:#2B7CE9;border:0;border-radius:6px;cursor:pointer}' +
        '.msg{background:#3a1f22;border:1px solid #7a3a3f;color:#f3b4b4;border-radius:6px;padding:.5em .7em}' +
        '.hint{color:#9aa3b0;font-size:.9em}code{background:#232833;padding:0 .25em;border-radius:3px}</style></head><body><main class="card">'
    if ($LoginEnabled) {
        $Body = '<h1>Sign in to the network viewer</h1>' + $Note +
            '<p>Type the web viewer password set when the mapper started.</p>' +
            '<form method="post" action="' + $script:MapperLoginApiPath + '">' +
            '<label for="password">Password</label>' +
            '<input type="password" id="password" name="password" autocomplete="current-password" autofocus required>' +
            '<button type="submit">Sign in</button></form>' +
            '<p class="hint">Or open the <code>http://localhost:...?psnm_launch=...</code> link printed in the PowerShell window running Start-NetworkMapper.ps1; it signs you in without a password.</p>'
    } else {
        $Body = '<h1>Open the viewer from the PowerShell window</h1>' + $Note +
            '<p>Password sign-in is off for this session: no password was set when the mapper started.</p>' +
            '<p>Copy the <code>http://localhost:...?psnm_launch=...</code> link printed in the PowerShell window running Start-NetworkMapper.ps1 and open it in this browser. ' +
            'The link changes every time the mapper starts.</p>' +
            '<p class="hint">To sign in with a password next time, set a web viewer password when the mapper asks at startup (or start it with -WebPassword).</p>'
    }
    return $Head + $Body + '</main></body></html>'
}

function Send-MapperLoginPage {
    param($Response, [int]$StatusCode = 200, [bool]$LoginEnabled, [string]$Message)
    $Html = Get-MapperLoginPageHtml -LoginEnabled $LoginEnabled -Message $Message
    # Never cached (the page is per-launch state) and never framed (no clickjacking of the form).
    $Response.Headers.Add('Cache-Control', 'no-store, max-age=0')
    $Response.Headers.Add('Pragma', 'no-cache')
    $Response.Headers.Add('X-Frame-Options', 'DENY')
    $Response.Headers.Add('X-Content-Type-Options', 'nosniff')
    $Response.Headers.Add('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    Send-WebResponse -Response $Response -StatusCode $StatusCode -Bytes ([System.Text.Encoding]::UTF8.GetBytes($Html)) -ContentType 'text/html; charset=utf-8'
}

# POST /api/login. A browser form (application/x-www-form-urlencoded, password=...) gets a 303 to the
# viewer with the cookie, or the page again with the reason; a JSON client ({"password":"..."}) gets
# JSON. -LoginPassword empty: sign-in is off. Never logs or echoes the presented password.
function Invoke-MapperLoginAction {
    param($Request, $Response, [int]$Port, [AllowNull()][string]$ApiToken, [AllowNull()][string]$LoginPassword)
    $ContentType = ''
    try { $ContentType = [string]$Request.ContentType } catch {}
    $IsJson = $ContentType -match '^\s*application/json'
    $Peer = Get-MapperRequestPeerText -Request $Request
    $Enabled = -not [string]::IsNullOrEmpty($LoginPassword)
    $Fail = {
        param([int]$Status, [string]$Text, [string]$Reason)
        if ($IsJson) { $Response.Headers.Add('Cache-Control', 'no-store'); Send-WebJson -Response $Response -StatusCode $Status -Object @{ error = $Text; reason = $Reason } }
        else { Send-MapperLoginPage -Response $Response -StatusCode $Status -LoginEnabled $Enabled -Message $Text }
    }
    if ([string]::IsNullOrEmpty($ApiToken)) {
        & $Fail 409 "Sign-in is not needed: this server was started with -DisableApiToken, so the viewer opens without a session. Open http://localhost:$Port/" 'token-off'
        return
    }
    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
        Write-MapperDebugLog "WEB LOGIN REFUSED [cross-origin] from $Peer"
        & $Fail 403 $script:MapperCrossOriginError 'cross-origin'
        return
    }
    if (-not $Enabled) {
        & $Fail 403 'Password sign-in is off for this session (no password was set when the mapper started). Open the viewer with the link printed in the PowerShell window running Start-NetworkMapper.ps1.' 'login-off'
        return
    }
    $Now = [DateTime]::UtcNow
    if ($Now -lt $script:MapperLoginState.LockedUntil) {
        $Wait = [int][math]::Ceiling(($script:MapperLoginState.LockedUntil - $Now).TotalSeconds)
        $Response.Headers.Add('Retry-After', "$Wait")
        Write-MapperDebugLog "WEB LOGIN REFUSED [locked] from $Peer ($Wait s of the lockout left)"
        & $Fail 429 "Too many wrong passwords. Sign-in is paused for $Wait more second(s); try again after that, or use the link printed in the PowerShell window." 'locked'
        return
    }
    $Body = Read-WebRequestBody -Request $Request -MaxBytes $script:MaxLoginBodyBytes
    $Presented = $null
    if ($IsJson) {
        try { $Parsed = $Body | ConvertFrom-Json; if ($Parsed.password -is [string]) { $Presented = $Parsed.password } } catch {}
    } else {
        $Presented = Get-QueryParam -Query $Body -Name 'password'
    }
    $Body = $null
    if (Test-MapperPasswordEqual -Presented $Presented -Expected $LoginPassword) {
        $script:MapperLoginState.Failures = 0
        $script:MapperLoginState.LockedUntil = [DateTime]::MinValue
        Write-MapperDebugLog "WEB LOGIN OK from $Peer"
        $Response.Headers.Add('Set-Cookie', (Get-MapperSessionCookieHeader -Port $Port -ApiToken $ApiToken))
        $Response.Headers.Add('Cache-Control', 'no-store')
        if ($IsJson) {
            Send-WebJson -Response $Response -StatusCode 200 -Object @{ ok = $true }
        } else {
            # 303: the browser follows with a GET. Always "/", never a request-supplied target.
            $Response.Headers.Add('Location', '/')
            Send-WebResponse -Response $Response -StatusCode 303 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('Signed in'))
        }
        return
    }
    $script:MapperLoginState.Failures++
    $N = $script:MapperLoginState.Failures
    $LockText = ''
    if ($N -ge $script:MapperLoginMaxFailures) {
        $Exp = [math]::Min($N - $script:MapperLoginMaxFailures, 10)
        $Seconds = [math]::Min($script:MapperLoginLockoutBaseSeconds * [math]::Pow(2, $Exp), $script:MapperLoginLockoutMaxSeconds)
        $script:MapperLoginState.LockedUntil = [DateTime]::UtcNow.AddSeconds($Seconds)
        $LockText = "; sign-in locked for $Seconds s"
    }
    Write-MapperDebugLog "WEB LOGIN FAILED from $Peer ($N wrong in a row$LockText)"
    $Msg = 'That password is not right. Use the password typed when the mapper started.'
    if ($LockText) { $Msg = "That password is not right. After $N wrong tries sign-in is paused for a while; wait, then try again, or use the link printed in the PowerShell window." }
    & $Fail 401 $Msg 'bad-password'
}

# Rejections are logged, but at most once a minute per reason: a LAN scanner hitting the port must
# not fill Mapper_Debug.log.
$script:MapperRejectionLogged = @{}
function Write-MapperRejectionLog {
    param($Request, [hashtable]$Rejection)
    $Now = Get-Date
    $Last = $script:MapperRejectionLogged[$Rejection.Reason]
    if ($Last -and ($Now - $Last).TotalSeconds -lt 60) { return }
    $script:MapperRejectionLogged[$Rejection.Reason] = $Now
    $Peer = '?'
    try { $Peer = [string]$Request.RemoteEndPoint.Address } catch {}
    $HostText = ''
    try { $HostText = ConvertTo-SafeLogField -Text ([string]$Request.Headers['Host']) -MaxLength 200 } catch {}
    $PathText = ConvertTo-SafeLogField -Text ([string]$Request.Url.AbsolutePath) -MaxLength 200
    Write-MapperDebugLog "REQUEST REFUSED [$($Rejection.Reason)] $($Request.HttpMethod) $PathText from $Peer (Host: $HostText) -> $($Rejection.Status) (further refusals for this reason are not logged for 60s)"
}

# [System.Web.HttpUtility] isn't reliably present on both target runtimes; WebUtility is.
function Get-QueryParam {
    param([string]$Query, [string]$Name)
    if ([string]::IsNullOrEmpty($Query)) { return $null }
    foreach ($Pair in $Query.TrimStart('?') -split '&') {
        $Parts = $Pair -split '=', 2
        if ($Parts.Length -eq 2 -and [System.Net.WebUtility]::UrlDecode($Parts[0]) -eq $Name) {
            return [System.Net.WebUtility]::UrlDecode($Parts[1])
        }
    }
    return $null
}

# CSRF/DNS-rebinding guard. Localhost binding proves only that the caller runs as this user, not
# that it is our page. Origin (Referer as fallback) is unforgeable by page JS; fail closed if absent.
function Test-SameOriginRequest {
    param($Request, [int]$Port)
    $Expected = "http://localhost:$Port"
    $Origin = $Request.Headers["Origin"]
    if ($Origin) { return $Origin -eq $Expected }
    $Referer = $Request.Headers["Referer"]
    if ($Referer) { return $Referer -eq "$Expected/" -or $Referer.StartsWith("$Expected/") }
    return $false
}

# Resolves the ENGINE executable, not the host process: in the ISE, MainModule.FileName is
# powershell_ise.exe, whose -File opens the file in the editor - yet Start-Process still succeeds,
# so every click reports "launched" while leaking a plaintext credential file.
function Get-PowerShellEnginePath {
    $Candidates = @()
    if ($PSHOME) {
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            # "pwsh.exe for Windows and pwsh for macOS and Linux" - try both, no platform test.
            $Candidates += (Join-Path $PSHOME "pwsh.exe")
            $Candidates += (Join-Path $PSHOME "pwsh")
        } else {
            $Candidates += (Join-Path $PSHOME "powershell.exe")
        }
    }
    foreach ($Candidate in $Candidates) {
        if ([System.IO.File]::Exists($Candidate)) { return $Candidate }
    }

    # Correct whenever the host IS the engine; the ISE is excluded or the bug above returns.
    $HostPath = try { [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName } catch { $null }
    if (-not [string]::IsNullOrWhiteSpace($HostPath) -and
        [System.IO.Path]::GetFileName($HostPath) -ne "powershell_ise.exe") {
        return $HostPath
    }
    return "powershell.exe"
}

# Launches Connect-Switch.ps1. Fixed script, no free-form command surface, $TargetIP regex-locked.
function Invoke-ConnectAction {
    param($Response, [string]$Body, [string]$ConnectScriptPath, [string]$JunosUsername, [string]$JunosPassword, [string]$PowerShellExePath = "powershell.exe", [string[]]$AllowedScopes)

    if ([string]::IsNullOrWhiteSpace($JunosUsername) -or [string]::IsNullOrWhiteSpace($JunosPassword)) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "No switch login is saved yet. Enter the Juniper username and password in the Settings tab, save, then try again." }
        return
    }

    $Parsed = $null
    try { $Parsed = $Body | ConvertFrom-Json } catch {}
    $TargetIP = if ($Parsed) { [string]$Parsed.ip } else { $null }

    if (-not $TargetIP -or $TargetIP -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\z') {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "That is not an IPv4 address. Enter the switch's management IP, for example 10.1.1.5." }
        return
    }

    # A manually-supplied target must clear the same fence crawl-discovered neighbors do.
    # Distinct from "outside the scopes": an empty list refuses everything, and "outside ()" reads
    # like a bug rather than the unconfigured state it is.
    if ($AllowedScopes.Count -eq 0) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "No crawl scope configured: nothing may be contacted until 'Allowed Scopes' is set. Add your management prefixes (for example 10.20.) in the Settings tab, save, then try again." }
        return
    }
    if (-not (Test-IpInAllowedScopes -IP $TargetIP -AllowedScopes $AllowedScopes)) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "$TargetIP is outside the Allowed Scopes ($($AllowedScopes -join ', ')). Check the address, or add its prefix under Allowed Scopes in the Settings tab." }
        return
    }

    # Outside the try so the catch can see it; Connect-Switch.ps1 normally removes it itself.
    $CredFile = $null
    try {
        $CredFile = New-JunosCredentialFile -Username $JunosUsername -Password $JunosPassword
        $ArgString = @("-NoExit", "-File", "`"$ConnectScriptPath`"", "-TargetIP", $TargetIP, "-CredentialFile", "`"$CredFile`"") -join ' '
        Start-Process -FilePath $PowerShellExePath -ArgumentList $ArgString | Out-Null
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "launched"; ip = $TargetIP }
    } catch {
        # If the body already went out, Start-Process succeeded and the file is about to be read.
        if ($script:WebResponseStarted) {
            Write-MapperDebugLog "CONNECT ABORTED [$TargetIP] Client disconnected mid-response: $_"
            return
        }
        # Launch failed before Connect-Switch.ps1 could clean up its own credential file.
        if ($CredFile) { Remove-JunosCredentialFile -CredentialFile $CredFile }
        Write-MapperDebugLog "CONNECT ERROR [$TargetIP] Failed to launch SSH session: $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not open the SSH window for $($TargetIP): $_" }
    }
}

# Async because a scan can take ~50s and the accept loop serves one request at a time.
# The single-device rescan job: resolves the PoE hint for the device from the newest snapshot (the
# same Get-JunosPoeHintTable the crawl uses), then runs the worker and returns its result unchanged.
# Any hint failure just means no hint - the worker then sends "show poe interface" as it always did.
$script:RescanWithPoeHintScript = @'
param($WorkerPath, $TargetIP, $Username, $Password, $DebugLogPath, $SnapshotDir, $PoeHintsPath)
$WorkerArgs = @{ TargetIP = $TargetIP; Username = $Username; Password = $Password }
if ($DebugLogPath) { $WorkerArgs.DebugLogPath = $DebugLogPath }
try {
    . $PoeHintsPath
    if (Test-JunosWorkerTakesPoeHint -WorkerPath $WorkerPath) {
        $PoeHintTable = Get-JunosPoeHintTable -SnapshotDir $SnapshotDir
        $WorkerArgs.PoeHint = Get-JunosPoeHintForDevice -IP $TargetIP -Table $PoeHintTable
    }
} catch {}
& $WorkerPath @WorkerArgs
'@

function Invoke-RescanAction {
    param($Response, [string]$Body, [string]$WorkerPath, [string]$JunosUsername, [string]$JunosPassword, [string[]]$AllowedScopes)

    if ([string]::IsNullOrWhiteSpace($JunosUsername) -or [string]::IsNullOrWhiteSpace($JunosPassword)) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "No switch login is saved yet. Enter the Juniper username and password in the Settings tab, save, then try again." }
        return
    }

    $Parsed = $null
    try { $Parsed = $Body | ConvertFrom-Json } catch {}
    $TargetIP = if ($Parsed) { [string]$Parsed.ip } else { $null }

    if (-not $TargetIP -or $TargetIP -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\z') {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "That is not an IPv4 address. Enter the switch's management IP, for example 10.1.1.5." }
        return
    }

    # Distinct from "outside the scopes": an empty list refuses everything, and "outside ()" reads
    # like a bug rather than the unconfigured state it is.
    if ($AllowedScopes.Count -eq 0) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "No crawl scope configured: nothing may be contacted until 'Allowed Scopes' is set. Add your management prefixes (for example 10.20.) in the Settings tab, save, then try again." }
        return
    }
    if (-not (Test-IpInAllowedScopes -IP $TargetIP -AllowedScopes $AllowedScopes)) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "$TargetIP is outside the Allowed Scopes ($($AllowedScopes -join ', ')). Check the address, or add its prefix under Allowed Scopes in the Settings tab." }
        return
    }

    # Reap a previously-timed-out job that has since finished.
    for ($i = $script:OrphanedScans.Count - 1; $i -ge 0; $i--) {
        $Orphan = $script:OrphanedScans[$i]
        if ($Orphan.Handle.IsCompleted) {
            try {
                $Orphan.PS.EndInvoke($Orphan.Handle) | Out-Null
                Write-MapperDebugLog "RESCAN ORPHAN [$($Orphan.IP)] Job completed after client timeout (result discarded)"
            } catch {
                Write-MapperDebugLog "RESCAN ORPHAN [$($Orphan.IP)] Job completed after client timeout but failed: $_"
            }
            # Unguarded Dispose() would skip RemoveAt on throw, wedging this slot until restart.
            try { $Orphan.PS.Dispose() } catch {}
            # No ssh.exe reap here. The job has COMPLETED, so the worker's own finally has already killed
            # the one process it spawned; a reap keyed on "@<ip>" and a start time could only match some
            # other session to the same switch - an operator's Connect window opened while the rescan ran.
            $script:OrphanedScans.RemoveAt($i)
        }
    }

    # A result the browser never polled would hold the slot forever. Collected=true: already reaped.
    if ($script:PendingScan -and $script:PendingScan.Handle.IsCompleted) {
        $Finished = $script:PendingScan
        if (-not $Finished.Collected) {
            try {
                $Finished.PS.EndInvoke($Finished.Handle) | Out-Null
                Write-MapperDebugLog "RESCAN ORPHAN [$($Finished.IP)] Job completed after client abandoned poll (result discarded)"
            } catch {
                Write-MapperDebugLog "RESCAN ORPHAN [$($Finished.IP)] Job completed after client abandoned poll but failed: $_"
            }
            try { $Finished.PS.Dispose() } catch {}
            # No ssh.exe reap here. The job has COMPLETED, so the worker's own finally has already killed
            # the one process it spawned; a reap keyed on "@<ip>" and a start time could only match some
            # other session to the same switch - an operator's Connect window opened while the rescan ran.
        }
        $script:PendingScan = $null
    }

    if ($script:PendingScan) {
        Send-WebJson -Response $Response -StatusCode 409 -Object @{
            error = "A rescan of $($script:PendingScan.IP) is already running. Wait for it to finish, then try again."; jobId = $script:PendingScan.JobId; ip = $script:PendingScan.IP
        }
        return
    }

    # Never -HumanReadable (it ends in `exit`) and never -Log; -DebugLogPath IS passed.
    $JobId = [guid]::NewGuid().ToString()
    # The PoE hint is resolved INSIDE the job, not here: reading the previous snapshot
    # takes seconds, and this thread is the accept loop. The script returns exactly what the worker
    # returns, so Invoke-RescanStatusAction is unchanged.
    $PS = [powershell]::Create().AddScript($script:RescanWithPoeHintScript).
        AddArgument($WorkerPath).AddArgument($TargetIP).AddArgument($JunosUsername).AddArgument($JunosPassword).
        AddArgument([string]$script:DebugLogPath).AddArgument([string]$script:MapperConsoleSnapshotDir).
        AddArgument((Join-Path $PSScriptRoot "PoeHints.ps1"))
    $PS.RunspacePool = $script:RescanPool
    # Nothing else references $PS until BeginInvoke succeeds, so a throw here leaks it.
    try {
        $Handle = $PS.BeginInvoke()
    } catch {
        $PS.Dispose()
        throw
    }

    # Collected/Outcome: set on first completion so later polls get the same result.
    $script:PendingScan = [PSCustomObject]@{ PS = $PS; Handle = $Handle; IP = $TargetIP; JobId = $JobId; StartTime = (Get-Date); Collected = $false; Outcome = $null }
    Send-WebJson -Response $Response -StatusCode 202 -Object @{ status = "started"; jobId = $JobId; ip = $TargetIP }
}

# Async for the same reason as Invoke-RescanAction: 4 pings at 2s can stall the loop ~8s.
function Invoke-PingAction {
    param($Response, [string]$Body)

    $Parsed = $null
    try { $Parsed = $Body | ConvertFrom-Json } catch {}
    $TargetIP = if ($Parsed) { [string]$Parsed.ip } else { $null }

    # Strict dotted-quad - stops this becoming a generic "resolve and probe anything" endpoint.
    if (-not $TargetIP -or $TargetIP -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\z') {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "That is not an IPv4 address. Enter the switch's management IP, for example 10.1.1.5." }
        return
    }

    for ($i = $script:OrphanedPings.Count - 1; $i -ge 0; $i--) {
        $Orphan = $script:OrphanedPings[$i]
        if ($Orphan.Handle.IsCompleted) {
            try {
                $Orphan.PS.EndInvoke($Orphan.Handle) | Out-Null
                Write-MapperDebugLog "PING ORPHAN [$($Orphan.IP)] Job completed after client timeout (result discarded)"
            } catch {
                Write-MapperDebugLog "PING ORPHAN [$($Orphan.IP)] Job completed after client timeout but failed: $_"
            }
            try { $Orphan.PS.Dispose() } catch {}
            $script:OrphanedPings.RemoveAt($i)
        }
    }

    if ($script:PendingPing -and $script:PendingPing.Handle.IsCompleted) {
        $Finished = $script:PendingPing
        if (-not $Finished.Collected) {
            try {
                $Finished.PS.EndInvoke($Finished.Handle) | Out-Null
                Write-MapperDebugLog "PING ORPHAN [$($Finished.IP)] Job completed after client abandoned poll (result discarded)"
            } catch {
                Write-MapperDebugLog "PING ORPHAN [$($Finished.IP)] Job completed after client abandoned poll but failed: $_"
            }
            try { $Finished.PS.Dispose() } catch {}
        }
        $script:PendingPing = $null
    }

    if ($script:PendingPing) {
        Send-WebJson -Response $Response -StatusCode 409 -Object @{
            error = "A ping of $($script:PendingPing.IP) is already running. Wait for it to finish, then try again."; jobId = $script:PendingPing.JobId; ip = $script:PendingPing.IP
        }
        return
    }

    $JobId = [guid]::NewGuid().ToString()
    $PS = [powershell]::Create().AddScript({
        param($TargetIP)
        try {
            # -Quiet avoided (no latency detail). PS 7+ returns one object per ping including timeouts,
            # so it must filter on Status; on 5.1 -ErrorAction Stop would discard earlier successes.
            if ($PSVersionTable.PSVersion.Major -ge 6) {
                $AllResults = Test-Connection -TargetName $TargetIP -Count 4 -TimeoutSeconds 2 -ErrorAction SilentlyContinue
                $Results = @($AllResults | Where-Object { $_.Status -eq 'Success' })
            } else {
                $Results = @(Test-Connection -ComputerName $TargetIP -Count 4 -ErrorAction SilentlyContinue)
            }
        } catch {
            # Zero replies, not a failure - an unreachable device is an expected result.
            $Results = @()
        }

        $ReplyCount = $Results.Count
        $Latencies = @($Results | ForEach-Object {
            if ($null -ne $_.PSObject.Properties['Latency']) { $_.Latency }
            elseif ($null -ne $_.PSObject.Properties['ResponseTime']) { $_.ResponseTime }
        } | Where-Object { $null -ne $_ })

        $AvgLatency = if ($Latencies.Count -gt 0) { [math]::Round(($Latencies | Measure-Object -Average).Average, 1) } else { $null }

        [PSCustomObject]@{ ReplyCount = $ReplyCount; AvgLatency = $AvgLatency }
    }).AddArgument($TargetIP)
    $PS.RunspacePool = $script:PingPool
    try {
        $Handle = $PS.BeginInvoke()
    } catch {
        $PS.Dispose()
        throw
    }

    $script:PendingPing = [PSCustomObject]@{ PS = $PS; Handle = $Handle; IP = $TargetIP; JobId = $JobId; StartTime = (Get-Date); Collected = $false; Outcome = $null }
    Send-WebJson -Response $Response -StatusCode 202 -Object @{ status = "started"; jobId = $JobId; ip = $TargetIP }
}

# Polled while a ping is outstanding; response shape mirrors Invoke-RescanStatusAction.
function Invoke-PingStatusAction {
    param($Response, [string]$JobId)

    if (-not $JobId -or -not $script:PendingPing -or $script:PendingPing.JobId -ne $JobId) {
        Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "The server no longer tracks this job (it was replaced by a newer one, or the server restarted). Start it again." }
        return
    }

    $Job = $script:PendingPing

    if ($Job.Handle.IsCompleted) {
        # Collect once and cache: EndInvoke throws if called twice, and a poll may be retried.
        if (-not $Job.Collected) {
            try {
                $Result = $Job.PS.EndInvoke($Job.Handle)

                # Non-terminating worker errors don't fail EndInvoke and surface nowhere else.
                if ($Job.PS.HadErrors) {
                    foreach ($ErrRecord in $Job.PS.Streams.Error) {
                        Write-MapperDebugLog "PING ERROR STREAM [$($Job.IP)] $ErrRecord"
                    }
                }
                if ($Job.PS.Streams.Warning.Count -gt 0) {
                    foreach ($WarnRecord in $Job.PS.Streams.Warning) {
                        Write-MapperDebugLog "PING WARNING STREAM [$($Job.IP)] $WarnRecord"
                    }
                }

                # Unwrap by index, matching how EndInvoke results are handled elsewhere here.
                $Payload = if ($Result -and $Result.Count -gt 0) { $Result[0] } else { $null }
                $ReplyCount = if ($Payload) { $Payload.ReplyCount } else { 0 }
                $AvgLatency = if ($Payload) { $Payload.AvgLatency } else { $null }

                $Job.Outcome = @{
                    status = "complete"; ok = $true; ip = $Job.IP
                    alive = ($ReplyCount -gt 0); sent = 4; received = $ReplyCount; avgLatencyMs = $AvgLatency
                }
            } catch {
                $Job.Outcome = @{ status = "complete"; ok = $false; ip = $Job.IP; reason = "the ping could not run on this computer ($_)" }
            }
            try { $Job.PS.Dispose() } catch {}
            $Job.Collected = $true
        }

        Send-WebJson -Response $Response -StatusCode 200 -Object $Job.Outcome
        return
    }

    $Elapsed = ((Get-Date) - $Job.StartTime).TotalSeconds
    if ($Elapsed -gt 20) {
        # Not force-stopped: .Stop() can't interrupt a synchronous native ping; the pool has slack.
        $script:OrphanedPings.Add($Job)
        $script:PendingPing = $null
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "timeout"; ip = $Job.IP; elapsedSeconds = [math]::Round($Elapsed) }
        return
    }

    Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "running"; ip = $Job.IP; elapsedSeconds = [math]::Round($Elapsed) }
}

# Polled by the browser every ~2s while a rescan is outstanding.
function Invoke-RescanStatusAction {
    param($Response, [string]$JobId)

    if (-not $JobId -or -not $script:PendingScan -or $script:PendingScan.JobId -ne $JobId) {
        Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "The server no longer tracks this job (it was replaced by a newer one, or the server restarted). Start it again." }
        return
    }

    $Job = $script:PendingScan

    if ($Job.Handle.IsCompleted) {
        if (-not $Job.Collected) {
            try {
                $Result = $Job.PS.EndInvoke($Job.Handle)

                if ($Job.PS.HadErrors) {
                    foreach ($ErrRecord in $Job.PS.Streams.Error) {
                        Write-MapperDebugLog "RESCAN ERROR STREAM [$($Job.IP)] $ErrRecord"
                    }
                }
                if ($Job.PS.Streams.Warning.Count -gt 0) {
                    foreach ($WarnRecord in $Job.PS.Streams.Warning) {
                        Write-MapperDebugLog "RESCAN WARNING STREAM [$($Job.IP)] $WarnRecord"
                    }
                }

                # ok:false omits `node` - a failed scan's fields are placeholders, not real data.
                $Logs = if ($Result -and $Result.Logs) { @($Result.Logs) } else { @() }
                $HasCritical = $false
                foreach ($LogLine in $Logs) { if ($LogLine -match 'CRITICAL') { $HasCritical = $true; break } }

                if (-not $Result -or -not $Result.Node -or $HasCritical) {
                    # Not replayed here: the worker's -DebugLogPath already wrote these lines. The
                    # reason follows the viewer's "Rescan failed: " - the status in plain words, the
                    # next step, then the worker's own explanation.
                    $FailReason = "no result came back from the scan (internal error) - see Mapper_Debug.log"
                    if ($Result -and $Result.Node) {
                        $FailHelp = Get-JunosScanStatusHelp -Status ([string]$Result.Node.ScanStatus)
                        $FailReason = "$($FailHelp.Status) - $($FailHelp.Summary). $($FailHelp.NextStep)"
                        if ($Result.Node.ScanError) { $FailReason = "$FailReason Details: $($Result.Node.ScanError)" }
                    }
                    $Job.Outcome = @{
                        status = "complete"; ok = $false; ip = $Job.IP
                        reason = $FailReason; logs = $Logs
                    }
                } else {
                    $Job.Outcome = @{ status = "complete"; ok = $true; ip = $Job.IP; node = $Result.Node; logs = $Logs }
                }
            } catch {
                $Job.Outcome = @{ status = "complete"; ok = $false; ip = $Job.IP; reason = "internal error while collecting the result ($_) - see Mapper_Debug.log" }
                Write-MapperDebugLog "RESCAN [$($Job.IP)] Scan failed: $_"
            }
            try { $Job.PS.Dispose() } catch {}
            # No ssh.exe reap here. The job has COMPLETED, so the worker's own finally has already killed
            # the one process it spawned; a reap keyed on "@<ip>" and a start time could only match some
            # other session to the same switch - an operator's Connect window opened while the rescan ran.
            $Job.Collected = $true
        }

        Send-WebJson -Response $Response -StatusCode 200 -Depth 20 -Object $Job.Outcome
        return
    }

    $Elapsed = ((Get-Date) - $Job.StartTime).TotalSeconds
    # INVARIANT: must outlast the worker's per-batch WaitForExit. Matches $JobAbandonSeconds.
    if ($Elapsed -gt 145) {
        # Not force-stopped: only the worker's own finally removes its plaintext %TEMP% password file.
        $script:OrphanedScans.Add($Job)
        $script:PendingScan = $null
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "timeout"; ip = $Job.IP; elapsedSeconds = [math]::Round($Elapsed) }
        return
    }

    Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "running"; ip = $Job.IP; elapsedSeconds = [math]::Round($Elapsed) }
}

# Async, same accept-loop reasoning as Invoke-RescanAction. One scan in flight; a second 409s.
function Invoke-ScanNetworkAction {
    param($Response, [string]$Body, [string]$WorkerPath, [string]$JunosUsername, [string]$JunosPassword,
          [string]$MaxConcurrent, [string[]]$AllowedScopes, [string]$SnapshotDir,
          [string]$AgentContextPath, [object[]]$AgentContextLocations)

    $Parsed = $null
    try { $Parsed = $Body | ConvertFrom-Json } catch {}
    $StartIP = if ($Parsed -and $Parsed.startIp) { [string]$Parsed.startIp } else { $null }
    $R = Start-MapperScanNetwork -StartIP $StartIP -WorkerPath $WorkerPath -JunosUsername $JunosUsername -JunosPassword $JunosPassword `
        -MaxConcurrent $MaxConcurrent -AllowedScopes $AllowedScopes -SnapshotDir $SnapshotDir `
        -AgentContextPath $AgentContextPath -AgentContextLocations $AgentContextLocations
    Send-WebJson -Response $Response -StatusCode $R.Status -Object $R.Body
}

# Starts a fleet crawl in a background runspace: the one code path behind the viewer's Scan Network
# button and the in-process schedule (lib\WebSchedule.ps1). Returns @{ Status; Body } - 202 started,
# 400 refused (no login, bad IP, scope), 409 a scan is already running. -FullCrawl fetches everything.
function Start-MapperScanNetwork {
    param([AllowNull()][string]$StartIP, [string]$WorkerPath, [string]$JunosUsername, [string]$JunosPassword,
          [string]$MaxConcurrent, [string[]]$AllowedScopes, [string]$SnapshotDir,
          [string]$AgentContextPath, [object[]]$AgentContextLocations, [switch]$FullCrawl, [string]$Trigger = 'viewer')

    if ([string]::IsNullOrWhiteSpace($JunosUsername) -or [string]::IsNullOrWhiteSpace($JunosPassword)) {
        return @{ Status = 400; Body = @{ error = "No switch login is saved yet. Enter the Juniper username and password in the Settings tab, save, then try again." } }
    }

    if (-not $StartIP -or $StartIP -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\z') {
        return @{ Status = 400; Body = @{ error = "Enter the starting switch's management IPv4 address, for example 10.1.1.5." } }
    }

    # Scope fence - the entry-point IP is reached before the crawl filters anything itself.
    if ($AllowedScopes.Count -eq 0) {
        return @{ Status = 400; Body = @{ error = "No crawl scope configured: nothing may be contacted until 'Allowed Scopes' is set. Add your management prefixes (for example 10.20.) in the Settings tab, save, then try again." } }
    }
    if (-not (Test-IpInAllowedScopes -IP $StartIP -AllowedScopes $AllowedScopes)) {
        return @{ Status = 400; Body = @{ error = "$StartIP is outside the Allowed Scopes ($($AllowedScopes -join ', ')). Check the address, or add its prefix under Allowed Scopes in the Settings tab." } }
    }

    Clear-MapperFinishedScanNetworkJob
    if ($script:PendingScanNetwork) {
        return @{ Status = 409; Body = @{ error = "$(Get-MapperScanJobText -Job $script:PendingScanNetwork) is already running. Wait for it to finish (progress shows here and in the server window)."; ip = $script:PendingScanNetwork.StartIP } }
    }

    # Without this, Invoke-FleetCrawl's Write-DebugLogLocal is a no-op for web-triggered scans.
    $DebugLogPath = Join-Path $SnapshotDir "ScanNetwork_Debug.log"

    $ProgressTable = [hashtable]::Synchronized(@{ Visited = 0; QueueDepth = 1; ActiveJobs = 0; Done = $false })
    $PS = [powershell]::Create().AddCommand("Invoke-FleetCrawl").
        AddParameter("StartIP", $StartIP).
        AddParameter("AllowedScopes", $AllowedScopes).
        AddParameter("MaxConcurrent", [int]$MaxConcurrent).
        AddParameter("WorkerPath", $WorkerPath).
        AddParameter("Username", $JunosUsername).
        AddParameter("Password", $JunosPassword).
        AddParameter("SnapshotDir", $SnapshotDir).
        AddParameter("ProgressTable", $ProgressTable).
        AddParameter("DebugLogPath", $DebugLogPath)
    if ($FullCrawl) { $PS.AddParameter("FullCrawl", $true) | Out-Null }
    # Start-NetworkMapper.ps1 -AgentContext: FleetCrawl.ps1 (the runspace's startup script) loads
    # AgentExport.ps1 and rewrites the context after the final snapshot write.
    if ($AgentContextPath) { $PS.AddParameter("AgentContextPath", $AgentContextPath).AddParameter("AgentContextLocations", @($AgentContextLocations)) | Out-Null }
    # Piped on to the change report (lib\ChangeReport.ps1), written when something changed, so the
    # viewer's Change history has the crawls as well as the quick checks.
    $PS.AddCommand("Add-MapperCrawlChangeReport").AddParameter("SnapshotDir", $SnapshotDir).AddParameter("DebugLogPath", $DebugLogPath) | Out-Null

    # A fresh runspace doesn't inherit Invoke-FleetCrawl's definition from this session.
    $InitialState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $FleetCrawlPath = Join-Path $PSScriptRoot "FleetCrawl.ps1"
    $InitialState.StartupScripts.Add($FleetCrawlPath) | Out-Null
    $Runspace = [runspacefactory]::CreateRunspace($InitialState)
    try {
        $Runspace.Open()
        $PS.Runspace = $Runspace
        $Handle = $PS.BeginInvoke()
    } catch {
        $PS.Dispose()
        $Runspace.Dispose()
        throw
    }
    $script:PendingScanNetwork = [PSCustomObject]@{ PS = $PS; Runspace = $Runspace; Handle = $Handle; StartIP = $StartIP; StartTime = (Get-Date); ProgressTable = $ProgressTable; Collected = $false; Outcome = $null; CrawlInfo = $null; Trigger = $Trigger; FullCrawl = [bool]$FullCrawl; Kind = 'crawl' }
    Write-MapperDebugLog "SCAN-NETWORK START [$StartIP] trigger=$Trigger full=$([bool]$FullCrawl)"
    return @{ Status = 202; Body = @{ status = "started"; startIp = $StartIP } }
}

# Reaps a finished crawl or quick-check job from the one slot they share. Required before starting
# another, or a scan the browser never polled 409s every future click; the reap collects the outcome
# first, so a scheduled run's result is never lost to it.
function Clear-MapperFinishedScanNetworkJob {
    if ($script:PendingScanNetwork -and $script:PendingScanNetwork.Handle.IsCompleted) {
        $Finished = $script:PendingScanNetwork
        if (-not $Finished.Collected) {
            Complete-MapperScanNetworkJob -Job $Finished
            Write-MapperDebugLog "SCAN-NETWORK ORPHAN [$($Finished.StartIP)] Job completed after client abandoned poll (outcome kept for the schedule status only)"
        }
        $script:PendingScanNetwork = $null
    }
}

# "A network scan from 10.1.1.5" / "A quick check", for 409s and skip messages.
function Get-MapperScanJobText {
    param($Job)
    if ($Job.Kind -eq 'quick') { return 'A quick check' }
    return "A network scan from $($Job.StartIP)"
}

# Starts a quick check (lib\QuickCheck.ps1) in a background runspace, in the same slot as a crawl, so
# a crawl and a quick check never overlap and the viewer follows it through /api/scan-network/status
# exactly like a crawl. Returns @{ Status; Body } - 202 started, 400 refused (no login, no scopes),
# 409 a crawl or quick check is already running.
function Start-MapperQuickCheck {
    param([string]$WorkerPath, [string]$JunosUsername, [string]$JunosPassword, [string]$MaxConcurrent,
          [string[]]$AllowedScopes, [string]$SnapshotDir, [string]$Trigger = 'schedule')
    if ([string]::IsNullOrWhiteSpace($JunosUsername) -or [string]::IsNullOrWhiteSpace($JunosPassword)) {
        return @{ Status = 400; Body = @{ error = "No switch login is saved yet. Enter the Juniper username and password in the Settings tab, save, then try again." } }
    }
    if ($AllowedScopes.Count -eq 0) {
        return @{ Status = 400; Body = @{ error = "No crawl scope configured: nothing may be contacted until 'Allowed Scopes' is set in the Settings tab." } }
    }
    Clear-MapperFinishedScanNetworkJob
    if ($script:PendingScanNetwork) {
        return @{ Status = 409; Body = @{ error = "$(Get-MapperScanJobText -Job $script:PendingScanNetwork) is already running."; ip = $script:PendingScanNetwork.StartIP } }
    }
    $ProgressTable = [hashtable]::Synchronized(@{ Visited = 0; QueueDepth = 0; ActiveJobs = 0; Done = $false })
    $PS = [powershell]::Create().AddCommand('Invoke-FleetQuickCheck').
        AddParameter('AllowedScopes', $AllowedScopes).
        AddParameter('MaxConcurrent', [int]$MaxConcurrent).
        AddParameter('WorkerPath', $WorkerPath).
        AddParameter('Username', $JunosUsername).
        AddParameter('Password', $JunosPassword).
        AddParameter('SnapshotDir', $SnapshotDir).
        AddParameter('ProgressTable', $ProgressTable).
        AddParameter('DebugLogPath', (Join-Path $SnapshotDir 'QuickCheck_Debug.log'))
    $InitialState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $InitialState.StartupScripts.Add((Join-Path $PSScriptRoot 'FleetCrawl.ps1')) | Out-Null
    $Runspace = [runspacefactory]::CreateRunspace($InitialState)
    try {
        $Runspace.Open()
        $PS.Runspace = $Runspace
        $Handle = $PS.BeginInvoke()
    } catch {
        $PS.Dispose()
        $Runspace.Dispose()
        throw
    }
    $script:PendingScanNetwork = [PSCustomObject]@{ PS = $PS; Runspace = $Runspace; Handle = $Handle; StartIP = 'quick check'; StartTime = (Get-Date); ProgressTable = $ProgressTable; Collected = $false; Outcome = $null; CrawlInfo = $null; Trigger = $Trigger; FullCrawl = $false; Kind = 'quick' }
    Write-MapperDebugLog "QUICK-CHECK START trigger=$Trigger"
    return @{ Status = 202; Body = @{ status = 'started'; quick = $true } }
}

# One console line per finished quick check (the accept loop): at one every few minutes, the full
# end-of-crawl box would bury the console.
function Write-MapperQuickCheckDoneLine {
    param([object[]]$Lines)
    $First = @($Lines | Where-Object { $null -ne $_ -and $null -ne $_.Text -and $_.Text -notmatch '^=+$' } | Select-Object -First 1)
    if ($First.Count -gt 0) { Write-Host "`r[Quick check $((Get-Date).ToString('HH:mm'))] $($First[0].Text)" -ForegroundColor $First[0].Color }
}

# Collects a finished crawl job once: its outcome (what /api/scan-network/status reports) and its
# CrawlInfo (mode, duration) go onto the job; the runspace is disposed. Never throws.
function Complete-MapperScanNetworkJob {
    param([Parameter(Mandatory = $true)]$Job)
    if ($Job.Collected) { return }
    try {
        $Result = $Job.PS.EndInvoke($Job.Handle)

        if ($Job.PS.HadErrors) {
            foreach ($ErrRecord in $Job.PS.Streams.Error) {
                Write-MapperDebugLog "SCAN-NETWORK ERROR STREAM [$($Job.StartIP)] $ErrRecord"
            }
        }
        if ($Job.PS.Streams.Warning.Count -gt 0) {
            foreach ($WarnRecord in $Job.PS.Streams.Warning) {
                Write-MapperDebugLog "SCAN-NETWORK WARNING STREAM [$($Job.StartIP)] $WarnRecord"
            }
        }

        # Index explicitly: a 1-item collection unwraps to a bare object, breaking the array shape.
        $Payload = if ($Result -and $Result.Count -gt 0) { $Result[0] } else { $null }

        if ($Job.Kind -eq 'quick') {
            # A quick check: its own outcome shape (what the viewer and the schedule status show).
            if (-not $Payload) {
                $Job.Outcome = @{ status = 'complete'; ok = $false; quick = $true; mode = 'quick'; reason = 'the quick check returned nothing. Details are in Network_Maps\QuickCheck_Debug.log.' }
            } elseif (-not $Payload.OutputFile) {
                $Why = [string]$Payload.Error
                if (-not $Why) { $Why = 'no snapshot was written' }
                $Job.Outcome = @{ status = 'complete'; ok = $false; quick = $true; mode = 'quick'; reason = $Why }
            } else {
                $I = $Payload.CrawlInfo
                $Job.CrawlInfo = $I
                $Job.Outcome = @{
                    status = 'complete'; ok = $true; quick = $true; mode = 'quick'
                    scanTimestamp = $Payload.ScanTimestampIso; outputFile = (Split-Path $Payload.OutputFile -Leaf)
                    visitedCount = $Payload.VisitedCount; durationSeconds = $I.TotalSeconds
                    checkedCount = $I.Checked; answeredCount = $I.Answered; failedCount = $I.Failed
                    baseSnapshot = $I.BaseSnapshot; detailsFrom = $I.DetailsFrom
                }
                if ($Payload.Report) { $Job.Outcome.changes = [string]$Payload.Report.headline; $Job.Outcome.hasProblems = [bool]$Payload.Report.hasProblems }
                if ($Payload.Aborted) { $Job.Outcome.aborted = $true; $Job.Outcome.abortReason = $Payload.AbortReason }
            }
        } elseif (-not $Payload -or -not $Payload.Topology) {
            $Job.Outcome = @{ status = "complete"; ok = $false; reason = "the crawl returned no data. Details are in Network_Maps\ScanNetwork_Debug.log." }
        } else {
            # Deliberately NOT carrying $Payload.Topology: it is already on disk where
            # Invoke-GetSnapshotAction serves it, and re-serializing it per poll stalled the loop.
            $Job.Outcome = @{
                status = "complete"; ok = $true
                scanTimestamp = $Payload.ScanTimestampIso
                outputFile = (Split-Path $Payload.OutputFile -Leaf); visitedCount = $Payload.VisitedCount
            }
            if ($Payload.Aborted) {
                $Job.Outcome.aborted = [bool]$Payload.Aborted
                $Job.Outcome.abortReason = $Payload.AbortReason
            }
            if ($Payload.Report) { $Job.Outcome.changes = [string]$Payload.Report.headline; $Job.Outcome.hasProblems = [bool]$Payload.Report.hasProblems }
            if ($Payload.CrawlInfo) {
                $Job.CrawlInfo = $Payload.CrawlInfo
                $Job.Outcome.mode = [string]$Payload.CrawlInfo.Mode
                $Job.Outcome.durationSeconds = $Payload.CrawlInfo.TotalSeconds
            }
        }
    } catch {
        $Job.Outcome = @{ status = "complete"; ok = $false; reason = "the crawl stopped on an internal error ($_). Details are in Network_Maps\ScanNetwork_Debug.log." }
        Write-MapperDebugLog "SCAN-NETWORK [$($Job.StartIP)] failed: $_"
    }
    try { $Job.PS.Dispose() } catch {}
    try { $Job.Runspace.Dispose() } catch {}
    $Job.Collected = $true
}

# Polled every ~2s. No timeout ceiling: a fleet crawl can legitimately run for many minutes.
function Invoke-ScanNetworkStatusAction {
    param($Response)

    if (-not $script:PendingScanNetwork) {
        Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "No network scan has been started since the server started." }
        return
    }

    $Job = $script:PendingScanNetwork

    if ($Job.Handle.IsCompleted) {
        Complete-MapperScanNetworkJob -Job $Job
        Send-WebJson -Response $Response -StatusCode 200 -Object $Job.Outcome
        return
    }

    Send-WebJson -Response $Response -StatusCode 200 -Object @{
        status = "running"; startIp = $Job.StartIP
        elapsedSeconds = [math]::Round(((Get-Date) - $Job.StartTime).TotalSeconds)
        visited = $Job.ProgressTable.Visited; queueDepth = $Job.ProgressTable.QueueDepth; activeJobs = $Job.ProgressTable.ActiveJobs
        scheduled = ($Job.Trigger -eq 'schedule'); quick = ($Job.Kind -eq 'quick')
    }
}

# Serves Configuration.json as-is: it holds the saved switch login, which the Settings tab shows.
# Bypasses Send-WebJson: -AsHashtable is pwsh 6+.
function Invoke-GetConfigAction {
    param($Response, [string]$ConfigPath)

    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "No settings saved yet. Fill in the Settings tab and save." }
        return
    }

    try {
        # -Encoding UTF8 explicit, or 5.1 reads a BOM-less UTF-8 file as ANSI and mangles non-ASCII.
        $Raw = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8
        # The body holds the switch password - keep it out of proxy and browser disk caches.
        $Response.Headers.Add("Cache-Control", "no-store")
        Send-WebResponse -Response $Response -StatusCode 200 -Bytes ([System.Text.Encoding]::UTF8.GetBytes($Raw)) -ContentType "application/json; charset=utf-8"
    } catch {
        if ($script:WebResponseStarted) {
            Write-MapperDebugLog "GET-CONFIG ABORTED [$ConfigPath] Client disconnected mid-response: $_"
            return
        }
        Write-MapperDebugLog "GET-CONFIG ERROR [$ConfigPath] Failed to read configuration file: $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not read the settings file $($ConfigPath): $_" }
    }
}

# ------------------------------------------------------------------------------------------------
# The viewer's Logs panel: the logs this mapper wrote (Get-MapperLogCatalog, lib\LogAnonymizer.ps1)
# and an anonymized copy of one, made by the same engine as the console's `anonymize`. A file is
# named only by its catalog name and must match a listed entry exactly: no path is ever built from
# the request, so "..\", absolute paths and anything outside the fixed log places are 404.
# ------------------------------------------------------------------------------------------------
# The anonymizer holds the whole file (several copies) in memory and runs on the accept loop.
$script:MaxAnonymizeLogBytes = 64MB

function Get-MapperServerLogCatalog {
    if (-not (Get-Command -Name Get-MapperLogCatalog -ErrorAction SilentlyContinue)) {
        throw 'the log anonymizer (lib\LogAnonymizer.ps1) did not load - see the warning printed at startup'
    }
    $Root = $null
    if ($script:DebugLogPath) { $Root = Split-Path -Parent $script:DebugLogPath }
    elseif ($script:MapperConsoleSnapshotDir) { $Root = Split-Path -Parent $script:MapperConsoleSnapshotDir }
    if (-not $Root) { throw 'the server does not know where its logs are (no debug log path or snapshot folder)' }
    return (Get-MapperLogCatalog -ProjectRoot $Root -DebugLogPath $script:DebugLogPath -SnapshotDir $script:MapperConsoleSnapshotDir -ChangeLogDir $script:MapperChangeLogDir -DumpDir $script:MapperConsoleDumpDir)
}

function Invoke-GetLogsAction {
    param($Response)
    try {
        $Catalog = Get-MapperServerLogCatalog
        $List = @(foreach ($E in $Catalog) {
            @{ name = $E.Name; size = $E.Size; modified = $E.Modified.ToUniversalTime().ToString('o', [System.Globalization.CultureInfo]::InvariantCulture); kind = $E.Kind; tooLarge = ($E.Size -gt $script:MaxAnonymizeLogBytes) }
        })
        $Response.Headers.Add('Cache-Control', 'no-store')
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ logs = $List; maxBytes = $script:MaxAnonymizeLogBytes; anonymizeLogs = (Test-MapperLogPrivacyEnabled) }
    } catch {
        if ($script:WebResponseStarted) { Write-MapperDebugLog "GET-LOGS ABORTED Client disconnected mid-response: $_"; return }
        Write-MapperDebugLog "GET-LOGS ERROR $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not list the logs: $_" }
    }
}

# The download name: the anonymized file name (Raw_10.1.2.3.txt was renamed by the anonymizer too)
# plus "_anonymized", reduced to characters that are safe in a header and on every file system.
function Get-MapperAnonymizedDownloadName {
    param([string]$EntryName)
    $Leaf = [System.IO.Path]::GetFileName(($EntryName -replace '\\', '/').Split('/')[-1])
    $Ext = [System.IO.Path]::GetExtension($Leaf)
    $Base = $Leaf.Substring(0, $Leaf.Length - $Ext.Length)
    $Name = ($Base -replace '[^A-Za-z0-9._-]', '_') + '_anonymized' + ($Ext -replace '[^A-Za-z0-9.]', '')
    if (-not $Ext) { $Name += '.txt' }
    return $Name
}

function Invoke-GetAnonymizedLogAction {
    param($Response, [AllowNull()][string]$Name)
    if ([string]::IsNullOrEmpty($Name) -or $Name.Length -gt 400) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = 'Say which log to anonymize: ?name=<a name from the Logs list>.' }
        return
    }
    $Temp = $null
    try {
        $Entry = $null
        foreach ($E in (Get-MapperServerLogCatalog)) { if ($E.Name -ceq $Name) { $Entry = $E; break } }
        $SafeName = ConvertTo-SafeLogField -Text $Name -MaxLength 200
        if (-not $Entry) {
            Write-MapperDebugLog "LOG ANONYMIZE REFUSED [not in the list] name=$SafeName"
            Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "There is no log named '$Name' in the list. Reload the Logs list and pick one from it." }
            return
        }
        $Size = (Get-Item -LiteralPath $Entry.FullPath).Length
        if ($Size -gt $script:MaxAnonymizeLogBytes) {
            Send-WebJson -Response $Response -StatusCode 413 -Object @{ error = "$Name is $([math]::Round($Size / 1MB)) MB, over the $([math]::Round($script:MaxAnonymizeLogBytes / 1MB)) MB the viewer converts. Use the console instead: anonymize $Name" }
            return
        }
        $Temp = Join-Path ([System.IO.Path]::GetTempPath()) ("psnm_anon_" + [guid]::NewGuid().ToString('N'))
        $Session = Get-MapperConsoleSession
        Write-MapperDebugLog "LOG ANONYMIZE [$SafeName] started from the viewer"
        # The engine's progress lines are for the console command; here they would break into the prompt.
        $Res = Invoke-LogAnonymizerConsoleCommand -Parameters @{ Path = @($Entry.FullPath); OutFile = $Temp } -Session $Session 6>$null 3>$null
        if (-not $Res.Ok) {
            $Status = 500
            if ($Res.Leaks -and $Res.Leaks.Total -gt 0) { $Status = 409 }
            Write-MapperDebugLog "LOG ANONYMIZE FAILED [$SafeName] $($Res.Error)"
            Send-WebJson -Response $Response -StatusCode $Status -Object @{ error = "No anonymized copy of $Name was made: $($Res.Error)" }
            return
        }
        $EntryName = @($Res.Files)[0]
        $OutPath = Join-Path $Temp ($EntryName -replace '/', [System.IO.Path]::DirectorySeparatorChar)
        $Bytes = [System.IO.File]::ReadAllBytes($OutPath)
        $DownloadName = Get-MapperAnonymizedDownloadName -EntryName $EntryName
        $MapLeaf = [System.IO.Path]::GetFileName([string]$Res.MapPath)
        Write-MapperDebugLog "LOG ANONYMIZED [$SafeName] -> $DownloadName ($($Bytes.Length) bytes; pseudonym map AnonymizedLogs\$MapLeaf)"
        Write-Host "`n[Logs] Anonymized copy of $Name sent to the viewer. Its pseudonym map (keep it, never share it): $($Res.MapPath)" -ForegroundColor DarkGray
        $Response.Headers.Add('Content-Disposition', "attachment; filename=`"$DownloadName`"")
        $Response.Headers.Add('Cache-Control', 'no-store')
        $Response.Headers.Add('X-Content-Type-Options', 'nosniff')
        $Response.Headers.Add('X-PSNM-Anon-Map', "AnonymizedLogs/$MapLeaf")
        Send-WebResponse -Response $Response -StatusCode 200 -Bytes $Bytes -ContentType 'text/plain; charset=utf-8'
    } catch {
        if ($script:WebResponseStarted) { Write-MapperDebugLog "LOG ANONYMIZE ABORTED Client disconnected mid-response: $_"; return }
        Write-MapperDebugLog "LOG ANONYMIZE ERROR $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not anonymize $($Name): $_" }
    } finally {
        if ($Temp -and (Test-Path -LiteralPath $Temp)) { Remove-Item -LiteralPath $Temp -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# Backs the startup autoload. Mirrors forceLoadFolder's filter - a mid-crawl *.tmp must not load.
function Invoke-GetSnapshotsAction {
    param($Response, [string]$SnapshotDir)

    if (-not (Test-Path -LiteralPath $SnapshotDir)) {
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ snapshots = @() }
        return
    }

    try {
        # Most-recent-first covers the use case; older files stay on disk, just aren't offered.
        $MaxSnapshots = 20
        $Files = Get-ChildItem -LiteralPath $SnapshotDir -File |
            Where-Object { $_.Name -match '^NetworkMap_.*\.json$' -and $_.Name -notmatch '\.tmp\.json$' } |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First $MaxSnapshots

        # Names and sizes only: one ConvertTo-Json over a ~40MB archive takes 5.1 minutes, on this thread.
        $Snapshots = @($Files | ForEach-Object { @{ name = $_.Name; size = $_.Length } })

        Send-WebJson -Response $Response -StatusCode 200 -Object @{ snapshots = $Snapshots }
    } catch {
        if ($script:WebResponseStarted) {
            Write-MapperDebugLog "GET-SNAPSHOTS ABORTED [$SnapshotDir] Client disconnected mid-response: $_"
            return
        }
        Write-MapperDebugLog "GET-SNAPSHOTS ERROR [$SnapshotDir] Failed to list snapshot(s): $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not list the snapshots in $($SnapshotDir): $_" }
    }
}

# Serves ONE snapshot verbatim: the file already IS the JSON document the client wants.
function Invoke-GetSnapshotAction {
    param($Response, [string]$SnapshotDir, [string]$Name)

    # Same filter the listing applies. \z, not $, which also matches before a trailing newline.
    if ([string]::IsNullOrWhiteSpace($Name) -or
        $Name -notmatch '^NetworkMap_.*\.json\z' -or
        $Name -match '\.tmp\.json\z') {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Not a snapshot file name (expected NetworkMap_<date>.json)." }
        return
    }

    # The anchored regex still admits path separators and .. segments; confine to $SnapshotDir.
    try {
        $RootFull = [System.IO.Path]::GetFullPath($SnapshotDir)
        if (-not $RootFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) { $RootFull += [System.IO.Path]::DirectorySeparatorChar }
        $FullPath = [System.IO.Path]::GetFullPath((Join-Path $RootFull $Name))

        if (-not $FullPath.StartsWith($RootFull, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $FullPath -PathType Leaf)) {
            Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "Snapshot $Name is not in the snapshot folder (moved or deleted?). Reload the viewer to refresh the list." }
            return
        }

        Send-WebResponse -Response $Response -StatusCode 200 -Bytes ([System.IO.File]::ReadAllBytes($FullPath)) -ContentType "application/json; charset=utf-8"
    } catch {
        if ($script:WebResponseStarted) {
            Write-MapperDebugLog "GET-SNAPSHOT ABORTED [$Name] Client disconnected mid-response: $_"
            return
        }
        Write-MapperDebugLog "GET-SNAPSHOT ERROR [$Name] Failed to read snapshot: $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not read snapshot $($Name): $_" }
    }
}

# The browser sends the config JSON; it is written to Configuration.json, readable by this user only.
function Invoke-SaveConfigAction {
    param($Response, [string]$Body, [string]$ConfigPath)

    $Parsed = $null
    try { $Parsed = $Body | ConvertFrom-Json } catch {}
    # Presence check, not truthiness: an empty array is falsy, and `devices: []` is legitimate.
    if (-not $Parsed -or $null -eq $Parsed.devices) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "The settings sent by the viewer were not understood (expected JSON with a 'devices' list). Reload the viewer and try again." }
        return
    }

    # $Username is interpolated unquoted into an ssh.exe command line, so a metacharacter is a
    # command-injection vector. Empty stays legal - {username:"", password:""} clears credentials.
    if ($Parsed.credentials) {
        $NewUsername = [string]$Parsed.credentials.username
        if ($NewUsername -and $NewUsername -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}\z') {
            Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Invalid username: it must start with a letter or digit and contain only letters, digits, '.', '_' or '-' (at most 32 characters). Nothing was saved." }
            return
        }
    }

    # The crawl fence lives here rather than on the command line, so it has to be validated here too.
    # Not an injection vector - Test-IpInAllowedScopes only does string comparison - but a typo'd
    # entry silently fences nothing, which is the failure worth catching loudly.
    $NewScopes = $null
    if ($null -ne $Parsed.settings -and $null -ne $Parsed.settings.allowedScopes) {
        $NewScopes = @($Parsed.settings.allowedScopes |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { ([string]$_).Trim() })
        foreach ($Scope in $NewScopes) {
            if ($Scope -notmatch '^\d{1,3}(\.\d{1,3}){0,3}\.?\z') {
                Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Invalid allowed scope '$Scope': expected a dotted IPv4 prefix such as 10.20. or 192.0.2. (a full address like 10.4.1.7 is allowed too). Nothing was saved." }
                return
            }
            foreach ($Octet in ($Scope.TrimEnd('.') -split '\.')) {
                if ([int]$Octet -gt 255) {
                    Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Invalid allowed scope '$Scope': '$Octet' is not a number from 0 to 255. Nothing was saved." }
                    return
                }
            }
        }
    }

    # "Anonymize logs" (settings.anonymizeLogs, lib\LogPrivacy.ps1): true or false; absent means off.
    $NewAnonymizeLogs = $false
    if ($null -ne $Parsed.settings -and $Parsed.settings.PSObject.Properties['anonymizeLogs']) {
        if ($Parsed.settings.anonymizeLogs -isnot [bool]) {
            Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Anonymize logs must be on or off (true or false). Nothing was saved." }
            return
        }
        $NewAnonymizeLogs = [bool]$Parsed.settings.anonymizeLogs
    }

    # Scheduled crawls (settings.schedule): validated and normalized here, applied live after the
    # write. A settings object without the key means the schedule is off.
    $NewSchedule = $null
    if ($null -ne $Parsed.settings) {
        $ScheduleField = Get-MapperScheduleField $Parsed.settings 'schedule'
        $ScheduleCheck = ConvertTo-MapperInProcessSchedule $ScheduleField.Value
        if (-not $ScheduleCheck.Ok) {
            Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Scheduled crawls: $($ScheduleCheck.Error) Nothing was saved." }
            return
        }
        $NewSchedule = $ScheduleCheck.Schedule
        if ($ScheduleField.Has) { $Parsed.settings.schedule = [PSCustomObject]$NewSchedule }
    }

    try {
        # Atomic: this is the operator's only copy of their device list and credentials.
        Set-FileContentAtomic -DestinationPath $ConfigPath -Content ($Parsed | ConvertTo-Json -Depth 10) -Encoding utf8
        # The atomic rename gives the file a default ACL, and it holds the switch login.
        Protect-JunosSensitiveFileAcl -Path $ConfigPath

        # Push saved credentials into the live copies, after the file write - a failed save must not
        # update them. Presence check: `credentials:null` leaves them alone.
        if ($Parsed.credentials) {
            $script:JunosUsername = [string]$Parsed.credentials.username
            $script:JunosPassword = [string]$Parsed.credentials.password
        }
        # Same ordering, same reason. Applying it live is the point: a first-time operator sets the
        # scope in Settings and can scan immediately instead of restarting the server.
        if ($null -ne $NewScopes) {
            $script:AllowedScopes = $NewScopes
        }
        # Locations only, for the AI agent context written after the next web-triggered scan.
        $script:AgentContextLocations = @($Parsed.devices)
        if ($null -ne $NewSchedule) { Set-MapperScheduleConfig -Schedule $NewSchedule }
        Set-MapperServerLogPrivacy -Enabled $NewAnonymizeLogs -ConfigPath $ConfigPath -Locations @($Parsed.devices)

        Send-WebJson -Response $Response -StatusCode 200 -Object @{ status = "saved" }
    } catch {
        if ($script:WebResponseStarted) {
            Write-MapperDebugLog "SAVE-CONFIG ABORTED [$ConfigPath] Client disconnected mid-response: $_"
            return
        }
        Write-MapperDebugLog "SAVE-CONFIG ERROR [$ConfigPath] Failed to save configuration: $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not save the settings to $($ConfigPath): $_ (is the file read-only or open in another program?). The previous settings are unchanged." }
    }
}

# Applies "Anonymize logs" live after a save. Turned on: the newest snapshot's names are registered first
# (once per snapshot), so the very next log line already loses them. Never throws: the save succeeded.
# Registers the newest snapshot's names with the pseudonym map in a background runspace: on a large
# fleet that takes tens of seconds, and the Save request that turned the setting on must not wait for
# it. Writers meanwhile anonymize with what is already registered (addresses, MACs and serials are
# caught by pattern regardless); the map's own lock keeps the two apart. One job at a time.
function Start-MapperLogPrivacySeedJob {
    param([string]$SnapshotDir, $Locations, [string[]]$Usernames)
    if ($script:MapperLogPrivacySeedJob) {
        if (-not $script:MapperLogPrivacySeedJob.Handle.IsCompleted) { return }
        try { $script:MapperLogPrivacySeedJob.PS.EndInvoke($script:MapperLogPrivacySeedJob.Handle) | Out-Null } catch {}
        try { $script:MapperLogPrivacySeedJob.PS.Dispose() } catch {}
        try { $script:MapperLogPrivacySeedJob.Runspace.Dispose() } catch {}
        $script:MapperLogPrivacySeedJob = $null
    }
    if (-not $SnapshotDir) { return }
    $InitialState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $InitialState.StartupScripts.Add((Join-Path $PSScriptRoot "AgentExport.ps1")) | Out-Null
    $Runspace = [runspacefactory]::CreateRunspace($InitialState)
    $PS = [powershell]::Create().AddCommand("Update-MapperLogPrivacySeedFromNewest").
        AddParameter("SnapshotDir", $SnapshotDir).AddParameter("Locations", $Locations).AddParameter("Usernames", @($Usernames))
    try {
        $Runspace.Open()
        $PS.Runspace = $Runspace
        $Handle = $PS.BeginInvoke()
    } catch {
        $PS.Dispose()
        $Runspace.Dispose()
        throw
    }
    $script:MapperLogPrivacySeedJob = [PSCustomObject]@{ PS = $PS; Runspace = $Runspace; Handle = $Handle }
}

function Set-MapperServerLogPrivacy {
    param([bool]$Enabled, [string]$ConfigPath, $Locations)
    try {
        $Was = Test-MapperLogPrivacyEnabled
        $Root = Split-Path -Parent ([System.IO.Path]::GetFullPath($ConfigPath))
        $null = Set-MapperLogPrivacy -ProjectRoot $Root -Enabled $Enabled
        if ($Enabled -and -not $Was) {
            Write-Host "`n[Settings] Anonymize logs is on: logs and AI reports are written anonymized from now on. The key is in $(Join-Path $Root 'LogPseudonyms') - never share it." -ForegroundColor DarkGray
            Start-MapperLogPrivacySeedJob -SnapshotDir $script:MapperConsoleSnapshotDir -Locations $Locations -Usernames @($script:JunosUsername)
        } elseif ($Was -and -not $Enabled) {
            Write-Host "`n[Settings] Anonymize logs is off: logs are written in full again." -ForegroundColor DarkGray
        }
        if ($Enabled -ne $Was) { Write-MapperDebugLog "LOG PRIVACY: Anonymize logs turned $(if ($Enabled) { 'on' } else { 'off' }) from the viewer." }
    } catch {
        Write-MapperDebugLog "LOG PRIVACY ERROR applying the setting: $_"
    }
}

# Serves a file under $VisualizerRoot; rejects anything resolving outside it before touching disk.
function Invoke-StaticFile {
    param($Response, [string]$AbsolutePath, [string]$VisualizerRoot)

    $RelPath = $AbsolutePath.TrimStart('/')
    if ([string]::IsNullOrWhiteSpace($RelPath)) { $RelPath = "index.html" }

    $RootFull = [System.IO.Path]::GetFullPath($VisualizerRoot)
    if (-not $RootFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) { $RootFull += [System.IO.Path]::DirectorySeparatorChar }
    $FullPath = [System.IO.Path]::GetFullPath((Join-Path $RootFull $RelPath))

    # Trailing separator makes this a path-prefix match, or "Network_Visualizer_old" would pass.
    # -LiteralPath: without it a name containing [ ] or * is read as a wildcard.
    if (-not $FullPath.StartsWith($RootFull, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $FullPath -PathType Leaf)) {
        Send-WebResponse -Response $Response -StatusCode 404 -Bytes ([System.Text.Encoding]::UTF8.GetBytes("Not found"))
        return
    }

    $Ext = [System.IO.Path]::GetExtension($FullPath).ToLowerInvariant()
    $CType = if ($script:ContentTypes.ContainsKey($Ext)) { $script:ContentTypes[$Ext] } else { "application/octet-stream" }
    Send-WebResponse -Response $Response -StatusCode 200 -Bytes ([System.IO.File]::ReadAllBytes($FullPath)) -ContentType $CType
}

# Single-file bundle mode: only "/" and "/Network_Visualizer.html" resolve, never $VisualizerRoot.
function Invoke-SingleFileVisualizer {
    param($Response, [string]$AbsolutePath, [string]$SingleFileVisualizerPath)

    if ($AbsolutePath -ne "/" -and $AbsolutePath -ne "/Network_Visualizer.html") {
        Send-WebResponse -Response $Response -StatusCode 404 -Bytes ([System.Text.Encoding]::UTF8.GetBytes("Not found"))
        return
    }
    Send-WebResponse -Response $Response -StatusCode 200 -Bytes ([System.IO.File]::ReadAllBytes($SingleFileVisualizerPath)) -ContentType "text/html; charset=utf-8"
}

# ------------------------------------------------------------------------------------------------
# Console commands (diag / context / snapshots / help) typed while the server runs. The accept loop
# polls the keyboard between WaitOne() slices, so serving never blocks on input; a finished line is
# handed to Invoke-AgentConsoleCommand (lib\AgentExport.ps1), which parses it as literal values only.
# ------------------------------------------------------------------------------------------------

# $null when the keyboard can be polled, else why not (redirected stdin, ISE, no console at all).
function Get-MapperConsoleInputProblem {
    try {
        if ($Host.Name -match 'ISE') { return 'the PowerShell ISE has no console keyboard to poll' }
        if ([Console]::IsInputRedirected) { return 'console input is redirected' }
        $null = [Console]::KeyAvailable
        return $null
    } catch {
        return "console input is unavailable ($($_.Exception.Message))"
    }
}

function New-MapperConsoleState {
    param([switch]$Disabled)
    # MaxLength fits a multi-line 'change -Command ...' on one line. Approval is the pending typed-yes
    # prompt after 'apply' (see Start-MapperConsoleApproval); ApprovalHandler replaces the real
    # apply/cancel calls in tests.
    return @{ Enabled = -not $Disabled; Buffer = New-Object System.Text.StringBuilder; Prompted = $false; LastLine = $null; MaxLength = 8000; Overflow = $false
        Approval = $null; ApprovalHandler = $null; ApprovalSettleMs = 1000; ApprovalTimeoutSec = 300 }
}

# Applies one key to the line buffer, echoing it. Returns the finished line on Enter, else $null.
# Ctrl+C never arrives here (TreatControlCAsInput stays off), so it still stops the server.
function Update-MapperConsoleLine {
    param([Parameter(Mandatory = $true)][hashtable]$State, [Parameter(Mandatory = $true)][System.ConsoleKeyInfo]$Key)
    $Buf = $State.Buffer
    $Erase = {
        param([int]$Count)
        if ($Count -gt 0) { Write-Host (("`b" * $Count) + (' ' * $Count) + ("`b" * $Count)) -NoNewline }
    }
    $Prompt = {
        if (-not $State.Prompted) {
            # Starts on a fresh line when a scan progress line (written with -NoNewline) is showing.
            # Tracked, not read from [Console]::CursorLeft: off Windows that sends a cursor-position
            # query whose reply arrives as keyboard input (or never, and garbles later reads).
            if ($script:ScanProgressSnapshot -and $script:ScanProgressSnapshot -ne 'done') { Write-Host '' }
            Write-Host 'mapper> ' -NoNewline -ForegroundColor DarkCyan
            $State.Prompted = $true
        }
    }
    switch ($Key.Key) {
        ([System.ConsoleKey]::Enter) {
            if (-not $State.Prompted -and $Buf.Length -eq 0) { return $null }
            Write-Host ''
            $Line = $Buf.ToString()
            [void]$Buf.Clear()
            $State.Prompted = $false
            if ($State.Overflow) {
                # A cut-off line could still parse (fewer -Command lines, '-ConfirmMinutes 1' for
                # 10): refuse it whole rather than run what is left.
                $State.Overflow = $false
                Write-Host "Line refused: it is longer than $([int]$State.MaxLength) characters and was cut off. Nothing was run. Split it into several shorter lines (several 'change' lines build one plan)." -ForegroundColor Red
                return $null
            }
            if ($Line.Trim()) { $State.LastLine = $Line }
            return $Line
        }
        ([System.ConsoleKey]::Backspace) {
            if ($Buf.Length -gt 0 -and -not $State.Overflow) { [void]$Buf.Remove($Buf.Length - 1, 1); & $Erase 1 }
            return $null
        }
        ([System.ConsoleKey]::Escape) {
            & $Erase $Buf.Length
            [void]$Buf.Clear()
            $State.Overflow = $false
            return $null
        }
        ([System.ConsoleKey]::UpArrow) {
            if ($State.LastLine) {
                & $Prompt
                & $Erase $Buf.Length
                [void]$Buf.Clear()
                [void]$Buf.Append($State.LastLine)
                Write-Host $State.LastLine -NoNewline
            }
            return $null
        }
    }
    $Ch = $Key.KeyChar
    if ([int]$Ch -lt 32 -or [int]$Ch -eq 127) { return $null }
    if ($Buf.Length -ge $State.MaxLength) {
        if (-not $State.Overflow) { Write-Host '' ; Write-Host "(line over $([int]$State.MaxLength) characters - it will be refused on Enter)" -ForegroundColor Red }
        $State.Overflow = $true
        return $null
    }
    & $Prompt
    [void]$Buf.Append($Ch)
    Write-Host $Ch -NoNewline
    return $null
}

# What a running crawl or rescan blocks: a change session to a device the crawl abandons would be
# killed by Stop-JunosOrphanProcessesLocal, and the crawl would snapshot half-changed state. $null
# when nothing runs.
function Get-MapperCrawlBusy {
    if ($script:PendingScanNetwork -and -not $script:PendingScanNetwork.Collected -and -not $script:PendingScanNetwork.Handle.IsCompleted) {
        if ($script:PendingScanNetwork.Kind -eq 'quick') { return 'A quick check is running' }
        return "A network scan (crawl from $($script:PendingScanNetwork.StartIP)) is running"
    }
    if ($script:PendingScan -and -not $script:PendingScan.Collected -and -not $script:PendingScan.Handle.IsCompleted) {
        return "A rescan of $($script:PendingScan.IP) is running"
    }
    return $null
}

# The in-memory session state a console command runs with. The switch password is handed to the
# change code only; nothing here prints or logs it. Junos credentials and scopes are read live,
# so a Settings save is picked up.
function Get-MapperConsoleSession {
    return @{
        SnapshotDir    = $script:MapperConsoleSnapshotDir
        DumpDir        = $script:MapperConsoleDumpDir
        ContextPath    = $(if ($script:AgentContextPath) { $script:AgentContextPath } else { $script:MapperConsoleContextPath })
        Locations      = @($script:AgentContextLocations)
        ChangesEnabled = [bool]$script:MapperChangesEnabled
        ChangeStore    = $script:MapperChangeStore
        ChangeLogDir   = $script:MapperChangeLogDir
        JunosUsername  = $script:JunosUsername
        JunosPassword  = $script:JunosPassword
        AllowedScopes  = @($script:AllowedScopes)
        CrawlBusy      = (Get-MapperCrawlBusy)
        # For 'anonymize': where the default logs live.
        ProjectRoot    = $(if ($script:DebugLogPath) { Split-Path -Parent $script:DebugLogPath } else { $null })
        DebugLogPath   = $script:DebugLogPath
    }
}

# Runs one finished line. Never throws: a failing command prints an error and the server carries on.
function Invoke-MapperConsoleLine {
    param([string]$Line)
    if ([string]::IsNullOrWhiteSpace($Line)) { return $null }
    try {
        if (-not (Get-Command -Name Invoke-AgentConsoleCommand -ErrorAction SilentlyContinue)) {
            Write-Host "Console commands are unavailable: lib\AgentExport.ps1 did not load (see the warning printed at startup). The viewer still works." -ForegroundColor Red
            return $null
        }
        $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $Result = Invoke-AgentConsoleCommand -Line $Line -Session (Get-MapperConsoleSession)
        $Stopwatch.Stop()
        # The command name only - never the typed line, which could hold anything.
        Write-MapperDebugLog "CONSOLE COMMAND [$($Result.Command)] ok=$($Result.Ok) in $([math]::Round($Stopwatch.Elapsed.TotalSeconds, 1))s"
        return $Result
    } catch {
        Write-MapperDebugLog "CONSOLE COMMAND ERROR [$($_.Exception.GetBaseException().GetType().FullName)] $_"
        Write-Host "Error: $_ (details in Mapper_Debug.log)" -ForegroundColor Red
        return $null
    }
}

# ------------------------------------------------------------------------------------------------
# The typed-yes approval after 'apply' - a state machine inside the same non-blocking poll, so the
# web server keeps serving while the operator reads the review.
#   1. Start: every key already buffered is drained and DISCARDED (a pasted block that contained
#      'apply' and then 'yes' must not approve). Keys arriving during a short settle window are
#      discarded too; only then is the question printed.
#   2. After the question, keys build an answer line (echoed). Enter: exactly the request's one-time
#      token (yes-7f3a: "yes-" + the change id's random suffix; trimmed, any case) applies; anything
#      else - a plain 'yes' included - cancels and keeps the plan. A canned or pasted 'yes' (an AI's
#      next block, a slow paste spanning the settle window) therefore cannot approve.
#   3. No answer within ApprovalTimeoutSec cancels.
# ------------------------------------------------------------------------------------------------

function Start-MapperConsoleApproval {
    param([Parameter(Mandatory = $true)][hashtable]$State, [Parameter(Mandatory = $true)]$Request, [System.Collections.Queue]$KeyQueue)
    $Now = [DateTime]::UtcNow
    $Token = [string]$Request.ApprovalToken
    if (-not $Token) {
        if (Get-Command -Name Get-JunosChangeApprovalToken -ErrorAction SilentlyContinue) { $Token = Get-JunosChangeApprovalToken -ChangeId ([string]$Request.ChangeId) }
        else { $Token = 'yes-' + ([guid]::NewGuid().ToString('N').Substring(0, 4)) }
    }
    $State.Approval = @{
        Request = $Request; Token = $Token; Buffer = (New-Object System.Text.StringBuilder); Discarded = 0; Asked = $false
        AskAt = $Now.AddMilliseconds([int]$State.ApprovalSettleMs); Deadline = $Now.AddSeconds([int]$State.ApprovalTimeoutSec)
    }
    $State.Approval.Discarded += (Clear-MapperConsoleKeys -KeyQueue $KeyQueue)
    [void]$State.Buffer.Clear()
    $State.Prompted = $false
}

# Discards every key that is already waiting; returns how many.
function Clear-MapperConsoleKeys {
    param([System.Collections.Queue]$KeyQueue)
    $N = 0
    if ($KeyQueue) { $N = $KeyQueue.Count; $KeyQueue.Clear(); return $N }
    try { while ([Console]::KeyAvailable) { $null = [Console]::ReadKey($true); $N++; if ($N -gt 100000) { break } } } catch {}
    return $N
}

function Invoke-MapperConsoleApprovalAnswer {
    param([Parameter(Mandatory = $true)][hashtable]$State, [string]$Answer, [string]$Reason)
    $Request = $State.Approval.Request
    $Token = [string]$State.Approval.Token
    $State.Approval = $null
    $Yes = ($null -ne $Answer -and $Token -and $Answer.Trim() -ieq $Token)
    if (-not $Yes -and -not $Reason -and $null -ne $Answer -and $Answer.Trim() -ieq 'yes') { $Reason = "answered 'yes' instead of the code $Token" }
    if (-not $Reason) { $Reason = $(if ($Yes) { 'approved' } else { 'cancelled by the operator' }) }
    if ($State.ApprovalHandler) { return (& $State.ApprovalHandler $Request $Yes $Reason) }
    try {
        if ($Yes) {
            Write-MapperDebugLog "CHANGE APPROVED psnm $($Request.ChangeId) ($($Request.DeviceCount) device(s))"
            $null = Invoke-JunosChangeApproved -Request $Request -Session (Get-MapperConsoleSession)
        } else {
            Write-MapperDebugLog "CHANGE NOT APPROVED psnm $($Request.ChangeId) ($Reason)"
            Invoke-JunosChangeCancelled -Request $Request -Session (Get-MapperConsoleSession) -Reason $Reason
        }
    } catch {
        Write-MapperDebugLog "CHANGE ERROR [$($_.Exception.GetBaseException().GetType().FullName)] $_"
        Write-Host "The change could not be completed: $_ (details in Mapper_Debug.log; 'changes' shows what was recorded)." -ForegroundColor Red
    }
}

# Runs every poll, key or not: asks the question once the settle window is over, enforces the timeout.
function Update-MapperConsoleApprovalTick {
    param([Parameter(Mandatory = $true)][hashtable]$State)
    $A = $State.Approval
    if (-not $A) { return }
    $Now = [DateTime]::UtcNow
    if ($Now -ge $A.Deadline) {
        Write-Host ''
        Write-Host "No answer within $([int]$State.ApprovalTimeoutSec) s." -ForegroundColor Yellow
        $null = Invoke-MapperConsoleApprovalAnswer -State $State -Answer $null -Reason "no answer within $([int]$State.ApprovalTimeoutSec) s (timed out)"
        return
    }
    if (-not $A.Asked -and $Now -ge $A.AskAt) {
        if ($A.Discarded -gt 0) { Write-Host "($($A.Discarded) key(s) typed or pasted before this question were discarded.)" -ForegroundColor DarkGray }
        Write-Host "Type $($A.Token) to apply these changes to $($A.Request.DeviceCount) device(s), or no to cancel: " -NoNewline -ForegroundColor Magenta
        $A.Asked = $true
    }
}

function Update-MapperConsoleApprovalKey {
    param([Parameter(Mandatory = $true)][hashtable]$State, [Parameter(Mandatory = $true)][System.ConsoleKeyInfo]$Key)
    $A = $State.Approval
    if (-not $A.Asked) { $A.Discarded++; return }
    $Buf = $A.Buffer
    switch ($Key.Key) {
        ([System.ConsoleKey]::Enter) {
            Write-Host ''
            $null = Invoke-MapperConsoleApprovalAnswer -State $State -Answer $Buf.ToString()
            return
        }
        ([System.ConsoleKey]::Backspace) {
            if ($Buf.Length -gt 0) { [void]$Buf.Remove($Buf.Length - 1, 1); Write-Host "`b `b" -NoNewline }
            return
        }
        ([System.ConsoleKey]::Escape) {
            if ($Buf.Length -gt 0) { Write-Host (("`b" * $Buf.Length) + (' ' * $Buf.Length) + ("`b" * $Buf.Length)) -NoNewline }
            [void]$Buf.Clear()
            return
        }
    }
    $Ch = $Key.KeyChar
    if ([int]$Ch -lt 32 -or [int]$Ch -eq 127) { return }
    if ($Buf.Length -ge 32) { return }
    [void]$Buf.Append($Ch)
    Write-Host $Ch -NoNewline
}

# Drains pending keys without blocking; runs a line when Enter completes one. -KeyQueue (tests)
# replaces the console keyboard with a queue of ConsoleKeyInfo.
function Invoke-MapperConsolePoll {
    param([Parameter(Mandatory = $true)][hashtable]$State, [System.Collections.Queue]$KeyQueue)
    if (-not $State.Enabled) { return }
    if ($State.Approval) { Update-MapperConsoleApprovalTick -State $State }
    $Budget = 512
    while ($Budget -gt 0) {
        $Budget--
        try {
            if ($KeyQueue) {
                if ($KeyQueue.Count -eq 0) { return }
                $Key = [System.ConsoleKeyInfo]$KeyQueue.Dequeue()
            } else {
                if (-not [Console]::KeyAvailable) { return }
                $Key = [Console]::ReadKey($true)
            }
        } catch {
            $State.Enabled = $false
            Write-MapperDebugLog "CONSOLE INPUT DISABLED $_"
            Write-Warning "Console commands are now off: the keyboard can no longer be read ($($_.Exception.Message)). The web viewer keeps running."
            return
        }
        if ($State.Approval) {
            Update-MapperConsoleApprovalTick -State $State
            if ($State.Approval) { Update-MapperConsoleApprovalKey -State $State -Key $Key }
            continue
        }
        $Line = Update-MapperConsoleLine -State $State -Key $Key
        if ($null -ne $Line) {
            $Result = Invoke-MapperConsoleLine -Line $Line
            if ($Result -and $Result.ApprovalRequest) {
                Start-MapperConsoleApproval -State $State -Request $Result.ApprovalRequest -KeyQueue $KeyQueue
                return
            }
        }
    }
}

# Starts the listener, opens a browser, then serves one request at a time until Ctrl+C.
# How long shutdown waits for in-flight pipelines (and then each runspace pool) before abandoning them.
$script:ShutdownStopSeconds = 5

# BeginStop() on every pipeline at once, then ONE bounded wait shared by all of them, then
# EndStop()+Dispose() for those that finished. Returns how many were abandoned still stopping.
# Never calls the synchronous Stop(): it blocks on an uninterruptible native wait (a worker's
# WaitForExit), sequentially per pipeline, which turned Ctrl+C into minutes of hang.
function Stop-MapperPipelinesBounded {
    param([AllowNull()][AllowEmptyCollection()][object[]]$Pipelines, [double]$TimeoutSeconds = 5)
    $Entries = [System.Collections.Generic.List[object]]::new()
    foreach ($PS in @($Pipelines)) {
        if ($null -eq $PS) { continue }
        try {
            $Entries.Add([PSCustomObject]@{ PS = $PS; Async = $PS.BeginStop($null, $null) })
        } catch {
            # Already stopped/disposed, or never started: nothing to wait for.
            try { $PS.Dispose() } catch {}
        }
    }
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    $Leaked = 0
    foreach ($Entry in $Entries) {
        $RemainingMs = [int][math]::Max(0, ($TimeoutSeconds * 1000) - $Clock.ElapsedMilliseconds)
        $Done = $Entry.Async.IsCompleted
        if (-not $Done) { try { $Done = $Entry.Async.AsyncWaitHandle.WaitOne($RemainingMs) } catch { $Done = $false } }
        if ($Done) {
            try { $Entry.PS.EndStop($Entry.Async) } catch {}
            try { $Entry.PS.Dispose() } catch {}
        } else {
            $Leaked++
        }
    }
    if ($Leaked -gt 0) {
        Write-MapperDebugLog "SHUTDOWN: abandoned $Leaked pipeline(s) still stopping after $($TimeoutSeconds)s - Dispose() would have blocked on them."
    }
    return $Leaked
}

# Close() blocks on a wedged runspace as long as Stop() does, so close asynchronously and give up
# after the bounded wait.
function Close-MapperRunspacePoolBounded {
    param($Pool, [double]$TimeoutSeconds = 5, [string]$Name = 'pool')
    if ($null -eq $Pool) { return }
    $Handle = $Pool.BeginClose($null, $null)
    $Done = $Handle.IsCompleted
    if (-not $Done -and $TimeoutSeconds -gt 0) { $Done = $Handle.AsyncWaitHandle.WaitOne([int]($TimeoutSeconds * 1000)) }
    if ($Done) {
        try { $Pool.EndClose($Handle) } catch {}
        $Pool.Dispose()
    } else {
        Write-MapperDebugLog "SHUTDOWN: $Name still closing - abandoned rather than blocking on Close()."
    }
}

function Start-MapperWebServer {
    param(
        [Parameter(Mandatory=$true)][string]$VisualizerRoot,
        # Set only when Start-NetworkMapper.ps1 found a single-file bundle next to itself.
        [AllowNull()][AllowEmptyString()][string]$SingleFileVisualizerPath,
        [Parameter(Mandatory=$true)][string]$ConnectScriptPath,
        [Parameter(Mandatory=$true)][string]$WorkerPath,
        [Parameter(Mandatory=$true)][string]$ConfigPath,
        [string]$JunosUsername = "",
        [string]$JunosPassword = "",
        [Parameter(Mandatory=$true)][int]$MaxConcurrent,
        # Empty is legal and fail-closed: nothing is crawlable until a scope is saved in Settings.
        [Parameter(Mandatory=$true)][AllowEmptyCollection()][string[]]$AllowedScopes,
        [Parameter(Mandatory=$true)][string]$SnapshotDir,
        [int]$Port = 8787,
        # Optional - Write-MapperDebugLog no-ops without it rather than failing to start.
        [AllowNull()][AllowEmptyString()][string]$DebugLogPath,
        # Optional - when set, web-triggered scans also rewrite the AI agent context file here.
        [AllowNull()][AllowEmptyString()][string]$AgentContextPath,
        [object[]]$AgentContextLocations = @(),
        # Console diagnostics commands: where dumps go, and where 'context' writes when
        # -AgentContextPath is not set. -NoConsoleCommands turns the keyboard prompt off.
        [AllowNull()][AllowEmptyString()][string]$AgentDumpDir,
        [AllowNull()][AllowEmptyString()][string]$AgentConsoleContextPath,
        [switch]$NoConsoleCommands,
        # Switch changes from the console (change / plan / apply ...). Off by default; console-only,
        # there is no HTTP route. -ChangeLogDir holds the append-only changes.jsonl audit log.
        [switch]$EnableChanges,
        [AllowNull()][AllowEmptyString()][string]$ChangeLogDir,
        [switch]$NoBrowser,
        # Turns the per-launch session token off (loopback, Host and body-size checks stay on). An
        # escape hatch only: without the token any local account can call /api/config (the switch login).
        [switch]$DisableApiToken,
        # The password the sign-in page (/login) accepts; empty turns password sign-in off (the
        # launch link still works). Start-NetworkMapper.ps1 passes -WebPassword or the password
        # chosen at its startup prompt.
        [AllowNull()][AllowEmptyString()][string]$WebLoginPassword
    )

    # Must precede anything that can fail: Write-MapperDebugLog is a no-op until this is set.
    $script:DebugLogPath = $DebugLogPath
    $script:MapperApiToken = $(if ($DisableApiToken) { $null } else { New-MapperApiToken })
    # The token is a credential too: scrub it should it ever reach a log line.
    $script:MapperWebLoginPassword = $WebLoginPassword
    $script:MapperLoginState = @{ Failures = 0; LockedUntil = [DateTime]::MinValue }
    $script:MapperLogSecrets = @($JunosPassword, $script:MapperApiToken, $WebLoginPassword) | Where-Object { $_ }
    $script:JunosUsername = $JunosUsername

    $Listener = [System.Net.HttpListener]::new()
    $Prefix = "http://localhost:$Port/"
    $Listener.Prefixes.Add($Prefix)

    try {
        $Listener.Start()
    } catch {
        Write-MapperDebugLog "SERVER BIND FAILED [$Prefix] $_"
        throw "Could not start the web server on $Prefix - another program is probably using port $Port (often a second copy of the mapper still running). Close it, or start with -WebPort <another port>. Details: $_"
    }
    # Bookends SERVER SHUTDOWN below; together they bound when this process could actually serve.
    Write-MapperDebugLog "SERVER START listening on $Prefix (PID $PID)"

    # Own try/catch: a throw from the second .Open() would leak the listener and the first pool.
    # Sized 3, not 1: an orphaned job is never force-stopped, so a hung one holds a runspace
    # indefinitely; the spare slots absorb that instead of wedging every later job behind it.
    try {
        $script:RescanPool = [runspacefactory]::CreateRunspacePool(1, 3)
        $script:RescanPool.Open()
        $script:PendingScan = $null
        $script:OrphanedScans = [System.Collections.Generic.List[object]]::new()
        $script:PendingScanNetwork = $null
        # A ping can hang unboundedly: the PS 5.1 Test-Connection branch has no timeout at all.
        $script:PingPool = [runspacefactory]::CreateRunspacePool(1, 3)
        $script:PingPool.Open()
        $script:PendingPing = $null
        $script:OrphanedPings = [System.Collections.Generic.List[object]]::new()
    } catch {
        try { if ($script:PingPool) { $script:PingPool.Close(); $script:PingPool.Dispose() } } catch {}
        try { if ($script:RescanPool) { $script:RescanPool.Close(); $script:RescanPool.Dispose() } } catch {}
        try { $Listener.Stop() } catch {}
        try { $Listener.Close() } catch {}
        throw
    }
    # Script scope lets Invoke-SaveConfigAction update these live without a process restart.
    $script:JunosUsername = $JunosUsername
    $script:JunosPassword = $JunosPassword
    $script:AllowedScopes = $AllowedScopes
    $script:AgentContextPath = $AgentContextPath
    $script:AgentContextLocations = @($AgentContextLocations)
    $script:MapperConsoleSnapshotDir = $SnapshotDir
    $script:MapperConsoleDumpDir = $(if ($AgentDumpDir) { $AgentDumpDir } else { Join-Path (Split-Path -Parent $SnapshotDir) 'AgentDumps' })
    $script:MapperConsoleContextPath = $(if ($AgentConsoleContextPath) { $AgentConsoleContextPath } else { Join-Path (Split-Path -Parent $SnapshotDir) 'AgentContext.md' })
    $script:MapperChangesEnabled = [bool]$EnableChanges
    $script:MapperChangeLogDir = $(if ($ChangeLogDir) { $ChangeLogDir } else { Join-Path (Split-Path -Parent $SnapshotDir) 'ChangeLog' })
    # What a scheduled crawl starts with (lib\WebSchedule.ps1); credentials and scopes are read live.
    $script:MapperScanSettings = @{ WorkerPath = $WorkerPath; MaxConcurrent = [string]$MaxConcurrent; SnapshotDir = $SnapshotDir }
    Initialize-MapperScheduleState -ConfigPath $ConfigPath
    $script:MapperChangeStore = $null
    if (Get-Command -Name New-JunosChangeStore -ErrorAction SilentlyContinue) { $script:MapperChangeStore = New-JunosChangeStore }

    # The SSH launch must reuse the engine running this process - see Get-PowerShellEnginePath.
    $PowerShellExePath = Get-PowerShellEnginePath

    # The launch URL carries this run's token once; the server swaps it for a session cookie.
    $LaunchUrl = $(if ($script:MapperApiToken) { "$($Prefix)?$($script:MapperLaunchQueryName)=$($script:MapperApiToken)" } else { $Prefix })
    Write-Host "`nViewer running on $Prefix (this computer only). Press Ctrl+C here to stop it." -ForegroundColor Cyan
    if ($script:MapperApiToken) {
        Write-Host "Open the viewer with this link (it changes every time the mapper starts; use it again to reconnect a browser tab):" -ForegroundColor Cyan
        Write-Host "  $LaunchUrl" -ForegroundColor White
        if ($WebLoginPassword) {
            Write-Host "Another browser or a stale tab can sign in at $($Prefix.TrimEnd('/'))$($script:MapperLoginPagePath) with the web viewer password set at startup." -ForegroundColor DarkGray
        } else {
            Write-Host "Password sign-in is off (no password set this session): only the link above opens the viewer." -ForegroundColor DarkGray
        }
    } else {
        Write-MapperDebugLog "API TOKEN DISABLED (-DisableApiToken): any local account can call the API"
        Write-Warning "-DisableApiToken is set: the session token is off, so any program or user on this computer can call the viewer's API (including the one that hands out the saved switch login)."
    }
    # Guarded: an unguarded throw would leave the listener bound with the accept loop never entered.
    try {
        if (-not $NoBrowser) { Start-Process $LaunchUrl }
    } catch {
        Write-MapperDebugLog "BROWSER LAUNCH FAILED [$Prefix] $_"
        Write-Host "Could not open a browser automatically ($_). The server is running - copy the viewer link above into a browser." -ForegroundColor Yellow
    }

    # Keyboard commands for the AI diagnostics export. Checked once: without a pollable console
    # (redirected stdin, ISE, a service) the server runs exactly as before, minus the prompt.
    $ConsoleState = New-MapperConsoleState -Disabled
    if (-not $NoConsoleCommands) {
        $ConsoleProblem = Get-MapperConsoleInputProblem
        if ($ConsoleProblem) {
            Write-MapperDebugLog "CONSOLE COMMANDS OFF ($ConsoleProblem)"
            Write-Warning "Console diagnostics commands are disabled: $ConsoleProblem. The web viewer is unaffected."
        } else {
            $ConsoleState = New-MapperConsoleState
            Write-Host "Commands can be typed here while the viewer runs: diag, context, snapshots, anonymize$(if ($EnableChanges) { ', change/plan/apply' }). Type 'help' for the list." -ForegroundColor Cyan
            if ($EnableChanges) {
                Write-Host "SWITCH CHANGES ARE ON (-EnableChanges): 'change', 'plan' and 'apply' can configure switches, each apply only after you type the code it shows. Audit log: $(Join-Path $script:MapperChangeLogDir 'changes.jsonl')" -ForegroundColor Yellow
            }
        }
    }
    if ($EnableChanges) { Write-MapperDebugLog "SWITCH CHANGES ENABLED (console only)" }
    if ($script:MapperScheduleState.NextRunAt) {
        Write-Host "Scheduled crawls are on ($(Get-MapperScheduleText $script:MapperScheduleState.Schedule)); the next one starts at $($script:MapperScheduleState.NextRunAt.ToString('yyyy-MM-dd HH:mm')) while this window stays open." -ForegroundColor Cyan
    }
    if ($script:MapperScheduleState.QuickNextRunAt) {
        Write-Host "Quick checks are on (every $($script:MapperScheduleState.Schedule.quickEveryMinutes) min, one SSH login per switch each time); the first one starts at $($script:MapperScheduleState.QuickNextRunAt.ToString('HH:mm'))." -ForegroundColor Cyan
    }
    # Shorter slices while the prompt is on, so typed keys echo promptly.
    $PollMs = $(if ($ConsoleState.Enabled) { 100 } else { 250 })

    # The crawl runs in a background runspace, so FleetCrawl.ps1's Write-Host never reaches here.
    $script:ScanProgressSnapshot = $null
    try {
        while ($Listener.IsListening) {
          # Outermost per-iteration guard: anything escaping the inner try/catches dies unlogged.
          try {
            # BeginGetContext/WaitOne($PollMs), not a blocking GetContext(): a blocking call ignores Ctrl+C.
            # Once per request too: a steady stream of requests never reaches the wait slices below.
            Invoke-MapperScheduleTick
            try {
                $AsyncResult = $Listener.BeginGetContext($null, $null)
                while (-not $AsyncResult.AsyncWaitHandle.WaitOne($PollMs)) {
                    Invoke-MapperScheduleTick
                    if ($script:PendingScanNetwork) {
                        $Progress = $script:PendingScanNetwork.ProgressTable
                        if ($Progress.Done) {
                            if ($script:ScanProgressSnapshot -ne 'done') {
                                # The crawl runs hostless, so its summary (FleetCrawl.ps1's
                                # Get-FleetCrawlSummary) is replayed here.
                                $DoneLines = @($Progress.Summary)
                                if ($script:PendingScanNetwork.Kind -eq 'quick') {
                                    Write-MapperQuickCheckDoneLine $DoneLines
                                } elseif ($DoneLines.Count -gt 0) {
                                    Write-Host "`r[Scan] Finished.                                                  "
                                    foreach ($DoneLine in $DoneLines) { if ($null -ne $DoneLine.Text) { Write-Host $DoneLine.Text -ForegroundColor $DoneLine.Color } }
                                } else {
                                    Write-Host "`r[Scan] Finished - $($Progress.Visited) device(s) visited. Details: Network_Maps\ScanNetwork_Debug.log            " -ForegroundColor Green
                                }
                                $script:ScanProgressSnapshot = 'done'
                            }
                        } else {
                            $Snapshot = "$($Progress.Visited)|$($Progress.QueueDepth)|$($Progress.ActiveJobs)"
                            # Not while a console line is half typed: the \r redraw would overwrite it.
                            if ($script:PendingScanNetwork.Kind -ne 'quick' -and $Snapshot -ne $script:ScanProgressSnapshot -and -not $ConsoleState.Prompted -and -not $ConsoleState.Approval) {
                                Write-Host "`r[Scan] $($Progress.ActiveJobs) in progress, $($Progress.QueueDepth) waiting, $($Progress.Visited) visited    " -NoNewline -ForegroundColor Cyan
                                $script:ScanProgressSnapshot = $Snapshot
                            }
                        }
                    } elseif ($script:ScanProgressSnapshot) {
                        $script:ScanProgressSnapshot = $null
                    }
                    # Synchronous: a diag run (~10 s on a large fleet) holds queued requests until done.
                    if ($ConsoleState.Enabled) { Invoke-MapperConsolePoll -State $ConsoleState }
                }
                $Context = $Listener.EndGetContext($AsyncResult)
            } catch {
                Write-MapperDebugLog "ACCEPT LOOP ERROR [$($_.Exception.GetBaseException().GetType().FullName)] $_`nStackTrace: $($_.ScriptStackTrace)"
                Write-Host "`nThe web server could not accept a request and is retrying: $_ (details in Mapper_Debug.log)." -ForegroundColor Red
                # Stops a CPU-spinning retry loop when the listener fails every call; a hiccup costs 250ms.
                Start-Sleep -Milliseconds 250
                continue
            }
            $Request = $Context.Request
            $Response = $Context.Response
            $script:WebResponseStarted = $false

            # One thread serves everything, so a blocking handler looks like "server down" at the client.
            $RequestStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

            try {
                # Before any route: loopback peer, Host header, session token on /api/*, body cap.
                $Rejection = Get-MapperRequestRejection -Request $Request -Port $Port -ApiToken $script:MapperApiToken
                if ($Rejection) {
                    Write-MapperRejectionLog -Request $Request -Rejection $Rejection
                    Send-WebJson -Response $Response -StatusCode $Rejection.Status -Object @{ error = $Rejection.Error; reason = $Rejection.Error }
                } elseif (Invoke-MapperLaunchRedirect -Request $Request -Response $Response -Port $Port -ApiToken $script:MapperApiToken) {
                    # Answered: session cookie set, redirected to "/".
                } elseif ($Request.Url.AbsolutePath -eq $script:MapperLoginApiPath) {
                    if ($Request.HttpMethod -ne "POST") {
                        Send-WebJson -Response $Response -StatusCode 405 -Object @{ error = "Sign in with a POST from the sign-in page at /login." }
                    } else {
                        Invoke-MapperLoginAction -Request $Request -Response $Response -Port $Port -ApiToken $script:MapperApiToken -LoginPassword $script:MapperWebLoginPassword
                    }
                } elseif ($Request.HttpMethod -eq "GET" -and $Request.Url.AbsolutePath -eq $script:MapperLoginPagePath) {
                    if (-not $script:MapperApiToken -or (Test-MapperApiToken -Request $Request -Port $Port -ApiToken $script:MapperApiToken)) {
                        # Already signed in (or no session needed): straight to the viewer.
                        $Response.Headers.Add('Cache-Control', 'no-store')
                        $Response.Headers.Add('Location', '/')
                        Send-WebResponse -Response $Response -StatusCode 302 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('Redirecting'))
                    } else {
                        Send-MapperLoginPage -Response $Response -StatusCode 200 -LoginEnabled (-not [string]::IsNullOrEmpty($script:MapperWebLoginPassword))
                    }
                } elseif ($script:MapperApiToken -and $Request.HttpMethod -eq "GET" -and (Test-MapperEntryPagePath -AbsolutePath $Request.Url.AbsolutePath) -and
                          -not (Test-MapperApiToken -Request $Request -Port $Port -ApiToken $script:MapperApiToken)) {
                    # No (or a stale) session: the sign-in page, in place, so the address stays "/".
                    Send-MapperLoginPage -Response $Response -StatusCode 401 -LoginEnabled (-not [string]::IsNullOrEmpty($script:MapperWebLoginPassword))
                } elseif ($Request.HttpMethod -eq "GET" -and $Request.Url.AbsolutePath -eq "/api/logs") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        Invoke-GetLogsAction -Response $Response
                    }
                } elseif ($Request.HttpMethod -eq "GET" -and $Request.Url.AbsolutePath -eq "/api/logs/anonymized") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        $LogName = Get-QueryParam -Query $Request.Url.Query -Name "name"
                        Invoke-GetAnonymizedLogAction -Response $Response -Name $LogName
                    }
                } elseif ($Request.HttpMethod -eq "POST" -and $Request.Url.AbsolutePath -eq "/api/connect") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        $Body = Read-WebRequestBody -Request $Request
                        Invoke-ConnectAction -Response $Response -Body $Body -ConnectScriptPath $ConnectScriptPath -JunosUsername $script:JunosUsername -JunosPassword $script:JunosPassword -PowerShellExePath $PowerShellExePath -AllowedScopes $script:AllowedScopes
                    }
                } elseif ($Request.HttpMethod -eq "POST" -and $Request.Url.AbsolutePath -eq "/api/rescan") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        $Body = Read-WebRequestBody -Request $Request
                        Invoke-RescanAction -Response $Response -Body $Body -WorkerPath $WorkerPath -JunosUsername $script:JunosUsername -JunosPassword $script:JunosPassword -AllowedScopes $script:AllowedScopes
                    }
                } elseif ($Request.HttpMethod -eq "GET" -and $Request.Url.AbsolutePath -eq "/api/rescan/status") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        $JobId = Get-QueryParam -Query $Request.Url.Query -Name "jobId"
                        Invoke-RescanStatusAction -Response $Response -JobId $JobId
                    }
                } elseif ($Request.HttpMethod -eq "POST" -and $Request.Url.AbsolutePath -eq "/api/ping") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        $Body = Read-WebRequestBody -Request $Request
                        Invoke-PingAction -Response $Response -Body $Body
                    }
                } elseif ($Request.HttpMethod -eq "GET" -and $Request.Url.AbsolutePath -eq "/api/ping/status") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        $JobId = Get-QueryParam -Query $Request.Url.Query -Name "jobId"
                        Invoke-PingStatusAction -Response $Response -JobId $JobId
                    }
                } elseif ($Request.HttpMethod -eq "POST" -and $Request.Url.AbsolutePath -eq "/api/client-error") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        $Body = Read-WebRequestBody -Request $Request
                        Invoke-ClientErrorAction -Response $Response -Body $Body
                    }
                } elseif ($Request.HttpMethod -eq "POST" -and $Request.Url.AbsolutePath -eq "/api/scan-network") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        $Body = Read-WebRequestBody -Request $Request
                        Invoke-ScanNetworkAction -Response $Response -Body $Body -WorkerPath $WorkerPath -JunosUsername $script:JunosUsername -JunosPassword $script:JunosPassword -MaxConcurrent $MaxConcurrent -AllowedScopes $script:AllowedScopes -SnapshotDir $SnapshotDir -AgentContextPath $script:AgentContextPath -AgentContextLocations $script:AgentContextLocations
                    }
                } elseif ($Request.HttpMethod -eq "GET" -and $Request.Url.AbsolutePath -eq "/api/scan-network/status") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        Invoke-ScanNetworkStatusAction -Response $Response
                    }
                } elseif ($Request.HttpMethod -eq "GET" -and $Request.Url.AbsolutePath -eq "/api/config") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        Invoke-GetConfigAction -Response $Response -ConfigPath $ConfigPath
                    }
                } elseif ($Request.HttpMethod -eq "GET" -and $Request.Url.AbsolutePath -eq "/api/snapshots") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        Invoke-GetSnapshotsAction -Response $Response -SnapshotDir $SnapshotDir
                    }
                } elseif ($Request.HttpMethod -eq "GET" -and $Request.Url.AbsolutePath -eq "/api/snapshot") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        $SnapshotName = Get-QueryParam -Query $Request.Url.Query -Name "name"
                        Invoke-GetSnapshotAction -Response $Response -SnapshotDir $SnapshotDir -Name $SnapshotName
                    }
                } elseif ($Request.HttpMethod -eq "POST" -and $Request.Url.AbsolutePath -eq "/api/save-config") {
                    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
                        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
                    } else {
                        $Body = Read-WebRequestBody -Request $Request -MaxBytes $script:MaxSaveConfigBodyBytes
                        Invoke-SaveConfigAction -Response $Response -Body $Body -ConfigPath $ConfigPath
                    }
                } elseif (Invoke-MapperChangesRoute -Request $Request -Response $Response -Port $Port -SnapshotDir $SnapshotDir) {
                    # Answered: /api/changes, /api/changes/latest-stamp, /api/changes/<name> (lib\WebChanges.ps1).
                } elseif (Invoke-MapperScheduleRoute -Request $Request -Response $Response -Port $Port) {
                    # Answered: /api/schedule, /api/schedule/tasks, /api/schedule/tasks/action (lib\WebSchedule.ps1).
                } elseif ($SingleFileVisualizerPath) {
                    Invoke-SingleFileVisualizer -Response $Response -AbsolutePath $Request.Url.AbsolutePath -SingleFileVisualizerPath $SingleFileVisualizerPath
                } else {
                    Invoke-StaticFile -Response $Response -AbsolutePath $Request.Url.AbsolutePath -VisualizerRoot $VisualizerRoot
                }
            } catch {
                # A disconnect after the body started is a client event; a 500 would just throw again.
                if ($script:WebResponseStarted) {
                    Write-MapperDebugLog "REQUEST ABORTED [$($Request.HttpMethod) $($Request.Url.AbsolutePath)] Client disconnected mid-response: $_"
                } elseif ($_.Exception -is [System.IO.InvalidDataException]) {
                    # Read-WebRequestBody's cap, hit by a chunked body that declared no length.
                    Write-MapperRejectionLog -Request $Request -Rejection @{ Reason = 'too-large'; Status = 413 }
                    try { Send-WebJson -Response $Response -StatusCode 413 -Object @{ error = $_.Exception.Message; reason = $_.Exception.Message } } catch {}
                } else {
                    Write-MapperDebugLog "UNHANDLED REQUEST ERROR [$($Request.HttpMethod) $($Request.Url.AbsolutePath)] [$($_.Exception.GetBaseException().GetType().FullName)] $_`nStackTrace: $($_.ScriptStackTrace)"
                    try { Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Internal server error: $_ (details in Mapper_Debug.log)." } } catch {}
                }
            } finally {
                $RequestStopwatch.Stop()
                if ($RequestStopwatch.Elapsed.TotalSeconds -ge 5) {
                    Write-MapperDebugLog "SLOW REQUEST [$($Request.HttpMethod) $($Request.Url.AbsolutePath)] blocked the accept loop for $([math]::Round($RequestStopwatch.Elapsed.TotalSeconds, 1))s"
                }
            }
          } catch {
            Write-MapperDebugLog "ACCEPT LOOP ITERATION FATAL (contained) [$($_.Exception.GetBaseException().GetType().FullName)] $_`nStackTrace: $($_.ScriptStackTrace)"
            Write-Host "`nThe web server hit an internal error while handling a request and carried on: $_ (details in Mapper_Debug.log)." -ForegroundColor Red
            # Read off $Context: if unpacking it threw, $Response points at the previous iteration's.
            try { if ($Context) { $Context.Response.Abort() } } catch {}
            Start-Sleep -Milliseconds 250
          }
        }
        Write-MapperDebugLog "ACCEPT LOOP EXITED (IsListening=$($Listener.IsListening))"
    } catch {
        Write-MapperDebugLog "SERVER FATAL [$($_.Exception.GetBaseException().GetType().FullName)] $_`nStackTrace: $($_.ScriptStackTrace)"
        throw
    } finally {
        # FIRST statement in the finally: Ctrl+C raises a PipelineStoppedException the catch above
        # doesn't intercept, so neither SERVER FATAL nor ACCEPT LOOP EXITED is written on the most
        # common exit. Raw .NET because Ctrl+C breaks pipeline OUTPUT - log to a file, never a stream.
        # Add-JunosLogText writes straight to the file and emits nothing, so it is safe here.
        try {
            if ($script:DebugLogPath) {
                Add-JunosLogText -Path $script:DebugLogPath -Lines @("[$(Get-JunosLogTimestamp)] SERVER SHUTDOWN (IsListening=$($Listener.IsListening))")
            }
        } catch {}

        # Independently try/catch'd: one unrelated resource throwing must not leak the rest.
        try { $Listener.Stop() } catch { Write-MapperDebugLog "SHUTDOWN ERROR [Listener.Stop] $_" }
        try { $Listener.Close() } catch { Write-MapperDebugLog "SHUTDOWN ERROR [Listener.Close] $_" }
        # Ctrl+C must not hang. PowerShell.Stop() is synchronous and cannot interrupt a worker parked in
        # $Process.WaitForExit(120000) - only the ssh.exe exiting ends that wait - so the rescans' ssh
        # processes are killed FIRST, then every pipeline gets BeginStop() and one bounded wait between
        # them, the way FleetCrawl's PendingDisposal does. Whatever has not stopped is abandoned: the
        # process is exiting anyway, and Dispose()/Close() would block exactly as long as Stop() did.
        $StopList = [System.Collections.Generic.List[object]]::new()
        try {
            # .Collected: PS is already disposed, and the reap could hit an unrelated ssh.exe.
            if ($script:PendingScan -and -not $script:PendingScan.Collected) {
                # Same ssh.exe grandchild leak as the other rescan cleanup points.
                Stop-JunosOrphanProcessesLocal -TargetIP $script:PendingScan.IP -SinceTime $script:PendingScan.StartTime.AddSeconds(-2) -DebugLogPath $script:DebugLogPath
                $StopList.Add($script:PendingScan.PS)
            }
        } catch { Write-MapperDebugLog "SHUTDOWN ERROR [PendingScan cleanup] $_" }
        try {
            foreach ($Orphan in $script:OrphanedScans) {
                try { Stop-JunosOrphanProcessesLocal -TargetIP $Orphan.IP -SinceTime $Orphan.StartTime.AddSeconds(-2) -DebugLogPath $script:DebugLogPath } catch {}
                $StopList.Add($Orphan.PS)
            }
        } catch { Write-MapperDebugLog "SHUTDOWN ERROR [OrphanedScans cleanup] $_" }
        try {
            if ($script:PendingScanNetwork -and -not $script:PendingScanNetwork.Collected) { $StopList.Add($script:PendingScanNetwork.PS) }
        } catch { Write-MapperDebugLog "SHUTDOWN ERROR [PendingScanNetwork cleanup] $_" }
        try {
            if ($script:PendingPing -and -not $script:PendingPing.Collected) { $StopList.Add($script:PendingPing.PS) }
            foreach ($Orphan in $script:OrphanedPings) { $StopList.Add($Orphan.PS) }
        } catch { Write-MapperDebugLog "SHUTDOWN ERROR [ping cleanup] $_" }
        $AbandonedPipelines = 0
        try { $AbandonedPipelines = Stop-MapperPipelinesBounded -Pipelines $StopList.ToArray() -TimeoutSeconds $script:ShutdownStopSeconds } catch { Write-MapperDebugLog "SHUTDOWN ERROR [pipeline stop] $_" }
        try {
            if ($script:PendingScanNetwork -and -not $script:PendingScanNetwork.Collected -and $AbandonedPipelines -eq 0) { $script:PendingScanNetwork.Runspace.Dispose() }
        } catch { Write-MapperDebugLog "SHUTDOWN ERROR [PendingScanNetwork runspace] $_" }
        # No wait when a pipeline was abandoned: the wedged runspace is exactly what Close() awaits.
        $PoolWait = $(if ($AbandonedPipelines -gt 0) { 0 } else { $script:ShutdownStopSeconds })
        try { Close-MapperRunspacePoolBounded -Pool $script:RescanPool -TimeoutSeconds $PoolWait -Name 'RescanPool' } catch { Write-MapperDebugLog "SHUTDOWN ERROR [RescanPool cleanup] $_" }
        try { Close-MapperRunspacePoolBounded -Pool $script:PingPool -TimeoutSeconds $PoolWait -Name 'PingPool' } catch { Write-MapperDebugLog "SHUTDOWN ERROR [PingPool cleanup] $_" }
    }
}

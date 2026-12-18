# The web server's request side: the HTTP helpers, the request gate, the routes that run on the
# request threads, and the request-thread loop. Dot-sourced by WebServer.ps1 (the main thread) and by
# every request thread's runspace (which loads only this file and what it loads, not the crawl).
#
# Threads: Start-MapperWebServer (WebServer.ps1) starts N request threads that all take connections
# from the one HttpListener. Each request is gated (peer, Host, body cap), its session resolved
# (lib\WebAuth.ps1) and then answered on that thread, except the routes in
# $script:MapperMainThreadRoutes: those touch the crawl/rescan/ping jobs, the schedule, the log and
# change caches or Configuration.json, and are queued to the main thread, which answers them one at a
# time (so they need no locks) while the request thread keeps the slow network side.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&. ASCII only.

. (Join-Path $PSScriptRoot "SshHelpers.ps1")
. (Join-Path $PSScriptRoot "FileHelpers.ps1")
# Accounts, sessions, sign-in, lockout, audit.
. (Join-Path $PSScriptRoot "WebAuth.ps1")
# -Remote: HTTPS, certificates, -AllowedClients.
. (Join-Path $PSScriptRoot "WebRemote.ps1")
# The offline basemap: /api/basemap (HTTP Range), /api/basemap/status, and its labels' fonts and icons
# (/api/basemap/glyphs/..., /api/basemap/sprite...).
. (Join-Path $PSScriptRoot "Basemap.ps1")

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
    # Snapshots, settings and logs carry switch configuration and the login: nothing is cached, and
    # nothing is content-sniffed. The indexer, not Add: a handler may have set its own Cache-Control.
    if (-not $Response.Headers['Cache-Control']) { $Response.Headers['Cache-Control'] = 'no-store' }
    Add-MapperSecurityHeaders -Response $Response
    $Response.ContentLength64 = $Bytes.Length
    try {
        $script:WebResponseStarted = $true
        Write-MapperStreamBytes -Stream $Response.OutputStream -Bytes $Bytes -Live:(Test-MapperLiveResponse $Response)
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
$script:MapperCrossOriginError = "Refused: this request did not come from the viewer page. Reload the viewer (the address the mapper printed when it started) and try again."

# Truncate-at-size rather than real rotation - the log only needs to stay bounded.
$script:DebugLogMaxBytes = 10MB

# Appends to Mapper_Debug.log. An array batch costs one open/close; each line keeps its own prefix.
function Write-MapperDebugLog {
    param([string[]]$Message)
    if (-not $script:DebugLogPath) { return }
    if ($null -eq $Message -or $Message.Count -eq 0) { return }
    # The session's passwords, the switch login in user@host form and askpass paths never reach the log.
    $LogSecrets = @($script:MapperLogSecrets) + @($script:JunosPassword)
    $LogUser = $script:JunosUsername
    if ($script:MapperShared) {
        $LogSecrets += @($script:MapperShared.LogSecrets) + @($script:MapperShared.JunosPassword)
        if (-not $LogUser) { $LogUser = $script:MapperShared.JunosUsername }
    }
    $LogSecrets = @($LogSecrets | Where-Object { $_ })
    $Message = @(foreach ($Line in $Message) { Protect-JunosLogLine -Text $Line -Secrets $LogSecrets -Username $LogUser })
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
    # Request threads share one window (the main lock); tests without a server use the script copy.
    $Now = Get-Date
    $Count = 0
    $Lock = $null
    if ($script:MapperShared) { $Lock = $script:MapperShared.Locks.ClientError; Enter-MapperLock $Lock }
    try {
        if ($script:MapperShared) { $script:ClientErrorRateLimitWindowStart = $script:MapperShared.ClientError.WindowStart; $script:ClientErrorRateLimitCount = $script:MapperShared.ClientError.Count }
        if (($Now - $script:ClientErrorRateLimitWindowStart).TotalSeconds -ge $script:ClientErrorRateLimitWindowSeconds) {
            $script:ClientErrorRateLimitWindowStart = $Now
            $script:ClientErrorRateLimitCount = 0
        }
        $script:ClientErrorRateLimitCount++
        $Count = $script:ClientErrorRateLimitCount
        if ($script:MapperShared) { $script:MapperShared.ClientError.WindowStart = $script:ClientErrorRateLimitWindowStart; $script:MapperShared.ClientError.Count = $Count }
    } finally { if ($Lock) { Exit-MapperLock $Lock } }
    if ($Count -gt $script:ClientErrorRateLimitMax) {
        # Once per window only, or the throttle notice becomes the flood it prevents.
        if ($Count -eq $script:ClientErrorRateLimitMax + 1) {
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
    # InvalidDataException: the dispatcher answers that type with a 413 instead of a 500;
    # TimeoutException (a body that stops arriving) drops the connection.
    try {
        return [System.Text.Encoding]::UTF8.GetString((Read-MapperRequestBodyBytes -Request $Request -MaxBytes $MaxBytes))
    } finally {
        try { $Request.InputStream.Close() } catch {}
    }
}


# ------------------------------------------------------------------------------------------------
# Writing to the client with a deadline: a client that stops reading must not hold a request thread
# forever. Each chunk gets $script:MapperWriteTimeoutMs; past it the connection is dropped.
# ------------------------------------------------------------------------------------------------
$script:MapperWriteChunkBytes = 65536
$script:MapperWriteTimeoutMs = 30000
$script:MapperBodyReadTimeoutMs = 30000

function Test-MapperLiveResponse {
    param($Response)
    return ($Response -is [System.Net.HttpListenerResponse])
}

function Write-MapperStreamBytes {
    param($Stream, [byte[]]$Bytes, [int]$Offset = 0, [int]$Count = -1, [switch]$Live)
    if ($Count -lt 0) { $Count = $Bytes.Length - $Offset }
    if (-not $Live) { $Stream.Write($Bytes, $Offset, $Count); return }
    $Pos = $Offset
    $End = $Offset + $Count
    while ($Pos -lt $End) {
        $N = [math]::Min($script:MapperWriteChunkBytes, $End - $Pos)
        $T = $Stream.WriteAsync($Bytes, $Pos, $N)
        if (-not $T.Wait($script:MapperWriteTimeoutMs)) { throw [System.TimeoutException]::new("The client did not read the reply for $([int]($script:MapperWriteTimeoutMs / 1000)) s; the connection was dropped.") }
        $Pos += $N
    }
}

# Headers on every reply. HSTS only over HTTPS (remote); the viewer is never framed.
function Add-MapperSecurityHeaders {
    param($Response)
    try {
        $Response.Headers['X-Content-Type-Options'] = 'nosniff'
        $Response.Headers['X-Frame-Options'] = 'DENY'
        # same-origin, not no-referrer: a same-origin GET carries no Origin header, and its Referer is
        # how Test-SameOriginRequest knows the call came from the viewer page.
        $Response.Headers['Referrer-Policy'] = 'same-origin'
        if ($script:MapperShared -and $script:MapperShared.Remote) { $Response.Headers['Strict-Transport-Security'] = 'max-age=31536000' }
    } catch {}
}

# ------------------------------------------------------------------------------------------------
# Request gate (Get-MapperRequestRejection), run before any route:
#   - the TCP peer: loopback always; another computer only with -Remote (HTTPS), and only from
#     -AllowedClients when that is set (others are dropped without an answer);
#   - the Host header must be one of this server's names (DNS-rebinding guard);
#   - a declared body over the route's cap is refused before it is read.
# Then the session (lib\WebAuth.ps1): every route but the sign-in page, POST /api/login and the
# launch link needs a signed-in session; every /api/* call must come from the viewer page itself
# (Test-SameOriginRequest).
# ------------------------------------------------------------------------------------------------
$script:MapperLaunchQueryName = 'psnm_launch'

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

# The Host header values this server answers to (lower case).
function Get-MapperAllowedHosts {
    param([int]$Port)
    if ($script:MapperShared -and $script:MapperShared.HostAllowList) { return @($script:MapperShared.HostAllowList) }
    if ($script:MapperShared -and $script:MapperShared.Port) { $Port = [int]$script:MapperShared.Port }
    return @("localhost:$Port", "127.0.0.1:$Port", "[::1]:$Port")
}

function Test-MapperHostHeader {
    param($Request, [int]$Port)
    $HostHeader = $null
    try { $HostHeader = $Request.Headers['Host'] } catch {}
    if ([string]::IsNullOrEmpty($HostHeader)) { return $false }
    $H = $HostHeader.Trim().ToLowerInvariant()
    foreach ($A in (Get-MapperAllowedHosts -Port $Port)) { if ($H -ceq $A) { return $true } }
    return $false
}

# The body cap for a route.
function Get-MapperBodyCap {
    param([string]$Path)
    if ($Path -eq '/api/save-config') { return $script:MaxSaveConfigBodyBytes }
    if ($Path -eq '/api/login') { return $script:MaxLoginBodyBytes }
    return $script:MaxRequestBodyBytes
}

# $null when the request may go on to the session check, else @{ Status; Error; Reason; Drop }.
# Drop: close the connection without an answer (a client outside -AllowedClients).
function Get-MapperRequestRejection {
    param($Request, [int]$Port)
    if (-not (Test-MapperLoopbackRequest -Request $Request)) {
        $S = $script:MapperShared
        if (-not $S -or -not $S.Remote) {
            return @{ Status = 403; Error = 'Refused: this server only answers requests from this computer (loopback). Start the mapper with -Remote for other computers.'; Reason = 'not-loopback' }
        }
        $Cidrs = @($S.AllowedClients)
        if ($Cidrs.Count -gt 0) {
            $Ip = Get-MapperClientIp -Request $Request
            if (-not (Test-MapperIpInCidrList -Address $Ip -List $Cidrs)) {
                return @{ Status = 403; Error = 'Refused: this address is not in -AllowedClients.'; Reason = 'client-not-allowed'; Drop = $true }
            }
        }
    }
    if (-not (Test-MapperHostHeader -Request $Request -Port $Port)) {
        return @{ Status = 403; Error = 'Refused: unexpected Host header (use the address the mapper printed when it started).'; Reason = 'bad-host' }
    }
    $Path = [string]$Request.Url.AbsolutePath
    $Cap = Get-MapperBodyCap -Path $Path
    if ($Request.ContentLength64 -gt $Cap) {
        return @{ Status = 413; Error = "Request body too large ($($Request.ContentLength64) bytes; the limit is $Cap)."; Reason = 'too-large' }
    }
    return $null
}

# The viewer page itself, as opposed to its static assets.
function Test-MapperEntryPagePath {
    param([string]$AbsolutePath)
    return ($AbsolutePath -eq '/' -or $AbsolutePath -eq '/index.html' -or $AbsolutePath -eq '/Network_Visualizer.html')
}

# Rejections are logged, but at most once a minute per reason: a LAN scanner hitting the port must
# not fill Mapper_Debug.log.
$script:MapperRejectionLogged = [hashtable]::Synchronized(@{})
function Write-MapperRejectionLog {
    param($Request, [hashtable]$Rejection)
    $Table = $script:MapperRejectionLogged
    if ($script:MapperShared -and $script:MapperShared.RejectionLogged) { $Table = $script:MapperShared.RejectionLogged }
    $Now = Get-Date
    $Last = $Table[$Rejection.Reason]
    if ($Last -and ($Now - $Last).TotalSeconds -lt 60) { return }
    $Table[$Rejection.Reason] = $Now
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

# CSRF guard: the request must come from the viewer page on this very server. Origin (Referer as
# fallback) cannot be set by page script; absent both, fail closed. The expected origin is the
# request's own scheme and Host (the Host was already checked against this server's names).
function Test-SameOriginRequest {
    param($Request, [int]$Port)
    $Scheme = 'http'
    if ($script:MapperShared -and $script:MapperShared.Remote) { $Scheme = 'https' }
    $HostHeader = $null
    try { $HostHeader = [string]$Request.Headers['Host'] } catch {}
    if ([string]::IsNullOrEmpty($HostHeader)) {
        if ($Port -le 0) { return $false }
        $HostHeader = "localhost:$Port"
    }
    $Expected = "${Scheme}://" + $HostHeader.Trim().ToLowerInvariant()
    $Origin = $null
    try { $Origin = [string]$Request.Headers['Origin'] } catch {}
    if ($Origin) { return ($Origin.ToLowerInvariant() -ceq $Expected) }
    # Fetch metadata: a browser marks every request with where it came from, and page script cannot
    # change it. Only a request from this page's own origin is let through on it alone.
    $Site = $null
    try { $Site = [string]$Request.Headers['Sec-Fetch-Site'] } catch {}
    if ($Site) { return ($Site.Trim().ToLowerInvariant() -ceq 'same-origin') }
    $Referer = $null
    try { $Referer = [string]$Request.Headers['Referer'] } catch {}
    if ($Referer) {
        $R = $Referer.ToLowerInvariant()
        return ($R -ceq "$Expected/" -or $R.StartsWith("$Expected/"))
    }
    return $false
}

# A JSON request body: the Content-Type must say so (a cross-site HTML form cannot send one).
function Test-MapperJsonRequest {
    param($Request)
    $Type = $null
    try { $Type = [string]$Request.ContentType } catch {}
    if ([string]::IsNullOrEmpty($Type)) { try { $Type = [string]$Request.Headers['Content-Type'] } catch {} }
    return ($Type -match '^\s*application/json\s*(;|$)')
}

function Test-MapperAcceptsGzip {
    param($Request)
    $A = $null
    try { $A = [string]$Request.Headers['Accept-Encoding'] } catch {}
    return ($A -match '(?i)(^|[,\s])gzip(\s*;\s*q=(?!0(\.0*)?\s*(,|$))[\d.]+)?\s*(,|$)')
}

# ------------------------------------------------------------------------------------------------
# Files: snapshots, the viewer and its assets. Streamed in chunks (never read whole), gzip when the
# browser takes it (not for already-compressed types), ETag + If-None-Match (304 when unchanged).
# Ten people opening a 190 MB snapshot cost ten 64 KB buffers, not 1.9 GB.
# ------------------------------------------------------------------------------------------------
function Get-MapperFileETag {
    param([Parameter(Mandatory = $true)][System.IO.FileInfo]$File)
    return ('"' + $File.Length.ToString('x') + '-' + $File.LastWriteTimeUtc.Ticks.ToString('x') + '"')
}

function Test-MapperETagMatch {
    param($Request, [string]$ETag)
    $H = $null
    try { $H = [string]$Request.Headers['If-None-Match'] } catch {}
    if ([string]::IsNullOrEmpty($H)) { return $false }
    foreach ($Part in ($H -split ',')) {
        $P = $Part.Trim()
        if ($P.StartsWith('W/')) { $P = $P.Substring(2) }
        if ($P -ceq $ETag -or $P -eq '*') { return $true }
    }
    return $false
}

function Send-MapperFileResponse {
    param($Request, $Response, [Parameter(Mandatory = $true)][string]$Path, [string]$ContentType = 'application/octet-stream',
          [string]$CacheControl = 'no-store', [switch]$NoGzip)
    $Info = [System.IO.FileInfo]::new($Path)
    $ETag = Get-MapperFileETag -File $Info
    $Response.Headers['Cache-Control'] = $CacheControl
    $Response.Headers['ETag'] = $ETag
    $Response.Headers['Vary'] = 'Accept-Encoding, Cookie'
    Add-MapperSecurityHeaders -Response $Response
    $Live = Test-MapperLiveResponse $Response
    if (Test-MapperETagMatch -Request $Request -ETag $ETag) {
        $Response.StatusCode = 304
        $script:WebResponseStarted = $true
        try { $Response.OutputStream.Close() } catch {}
        return
    }
    $Response.StatusCode = 200
    $Response.ContentType = $ContentType
    $IsHead = ([string]$Request.HttpMethod -eq 'HEAD')
    $Compressible = (-not $NoGzip) -and $Info.Length -gt 1024 -and ($ContentType -match '^(application/(json|javascript)|text/|image/svg)')
    $Gzip = $Compressible -and (Test-MapperAcceptsGzip -Request $Request)
    $Out = $Response.OutputStream
    $Fs = $null
    try {
        if ($IsHead) {
            if (-not $Gzip) { $Response.ContentLength64 = $Info.Length }
            $script:WebResponseStarted = $true
            return
        }
        $Fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete', 65536)
        $Buf = New-Object byte[] $script:MapperWriteChunkBytes
        if (-not $Gzip) {
            $Response.ContentLength64 = $Fs.Length
            $script:WebResponseStarted = $true
            while (($N = $Fs.Read($Buf, 0, $Buf.Length)) -gt 0) { Write-MapperStreamBytes -Stream $Out -Bytes $Buf -Offset 0 -Count $N -Live:$Live }
        } else {
            $Response.Headers['Content-Encoding'] = 'gzip'
            if ($Live) { $Response.SendChunked = $true }
            $script:WebResponseStarted = $true
            # Compressed into a small staging buffer, then written with the deadline above.
            $Stage = [System.IO.MemoryStream]::new()
            $Gz = [System.IO.Compression.GZipStream]::new($Stage, [System.IO.Compression.CompressionLevel]::Fastest, $true)
            try {
                while (($N = $Fs.Read($Buf, 0, $Buf.Length)) -gt 0) {
                    $Gz.Write($Buf, 0, $N)
                    if ($Stage.Length -ge 32768) {
                        Write-MapperStreamBytes -Stream $Out -Bytes $Stage.GetBuffer() -Offset 0 -Count ([int]$Stage.Length) -Live:$Live
                        $Stage.SetLength(0)
                    }
                }
                $Gz.Dispose()
                $Gz = $null
                if ($Stage.Length -gt 0) { Write-MapperStreamBytes -Stream $Out -Bytes $Stage.GetBuffer() -Offset 0 -Count ([int]$Stage.Length) -Live:$Live }
            } finally {
                if ($Gz) { $Gz.Dispose() }
                $Stage.Dispose()
            }
        }
    } finally {
        if ($Fs) { $Fs.Dispose() }
        try { $Out.Close() } catch {}
    }
}

# Copies a reply made on the main thread (a buffered mock response) to the client; gzip for larger
# text replies when the browser takes it.
function Send-MapperBufferedResponse {
    param($Request, $Response, [Parameter(Mandatory = $true)]$Buffered)
    $Bytes = $Buffered.OutputStream.ToArray()
    $Response.StatusCode = [int]$Buffered.StatusCode
    if ($Response.StatusCode -le 0) { $Response.StatusCode = 500 }
    if ($Buffered.ContentType) { $Response.ContentType = [string]$Buffered.ContentType }
    foreach ($K in @($Buffered.Headers.AllKeys)) {
        if ($K -eq 'Content-Length' -or $K -eq 'Transfer-Encoding') { continue }
        foreach ($V in @($Buffered.Headers.GetValues($K))) {
            if ($K -eq 'Set-Cookie') { $Response.Headers.Add('Set-Cookie', $V) } else { $Response.Headers[$K] = $V }
        }
    }
    Add-MapperSecurityHeaders -Response $Response
    $Live = Test-MapperLiveResponse $Response
    if ($Bytes.Length -gt 16384 -and ([string]$Response.ContentType -match '^(application/json|text/)') -and (Test-MapperAcceptsGzip -Request $Request)) {
        $Ms = [System.IO.MemoryStream]::new()
        $Gz = [System.IO.Compression.GZipStream]::new($Ms, [System.IO.Compression.CompressionLevel]::Fastest, $true)
        $Gz.Write($Bytes, 0, $Bytes.Length)
        $Gz.Dispose()
        $Bytes = $Ms.ToArray()
        $Ms.Dispose()
        $Response.Headers['Content-Encoding'] = 'gzip'
        $Response.Headers['Vary'] = 'Accept-Encoding, Cookie'
    }
    $Response.ContentLength64 = $Bytes.Length
    try {
        $script:WebResponseStarted = $true
        Write-MapperStreamBytes -Stream $Response.OutputStream -Bytes $Bytes -Live:$Live
    } finally {
        try { $Response.OutputStream.Close() } catch {}
    }
}

# A request as the main thread sees it: the same properties the routes read, with the body already
# read (with its deadline) by the request thread.
function New-MapperBufferedRequest {
    param($Request, [byte[]]$Body)
    $H = [System.Net.WebHeaderCollection]::new()
    foreach ($K in @($Request.Headers.AllKeys)) { foreach ($V in @($Request.Headers.GetValues($K))) { $H.Add($K, $V) } }
    if ($null -eq $Body) { $Body = New-Object byte[] 0 }
    return [PSCustomObject]@{
        HttpMethod = [string]$Request.HttpMethod; Url = $Request.Url; Headers = $H; ContentType = [string]$Request.ContentType
        ContentLength64 = [long]$Body.Length; HasEntityBody = ($Body.Length -gt 0); RemoteEndPoint = $Request.RemoteEndPoint
        InputStream = [System.IO.MemoryStream]::new($Body)
    }
}

function New-MapperBufferedResponse {
    return [PSCustomObject]@{
        StatusCode = 0; ContentType = ''; ContentLength64 = 0
        OutputStream = [System.IO.MemoryStream]::new(); Headers = [System.Net.WebHeaderCollection]::new()
    }
}

# Reads the whole body (up to -MaxBytes) as bytes, with the read deadline.
function Read-MapperRequestBodyBytes {
    param($Request, [long]$MaxBytes = $script:MaxRequestBodyBytes)
    if ($Request.ContentLength64 -gt $MaxBytes) { throw [System.IO.InvalidDataException]::new("Request body too large ($($Request.ContentLength64) bytes; the limit is $MaxBytes).") }
    $Buffer = [System.IO.MemoryStream]::new()
    try {
        $Chunk = New-Object byte[] 65536
        $Live = ($Request -is [System.Net.HttpListenerRequest])
        while ($true) {
            if ($Live) {
                $T = $Request.InputStream.ReadAsync($Chunk, 0, $Chunk.Length)
                if (-not $T.Wait($script:MapperBodyReadTimeoutMs)) { throw [System.TimeoutException]::new("The request body did not arrive within $([int]($script:MapperBodyReadTimeoutMs / 1000)) s.") }
                $Read = $T.Result
            } else {
                $Read = $Request.InputStream.Read($Chunk, 0, $Chunk.Length)
            }
            if ($Read -le 0) { break }
            if ($Buffer.Length + $Read -gt $MaxBytes) { throw [System.IO.InvalidDataException]::new("Request body too large (over $MaxBytes bytes).") }
            $Buffer.Write($Chunk, 0, $Read)
        }
        return , $Buffer.ToArray()
    } finally {
        $Buffer.Dispose()
    }
}

# ------------------------------------------------------------------------------------------------
# Routes that run on the request threads
# ------------------------------------------------------------------------------------------------

# A short digest of the settings file: its version for optimistic concurrency (ETag / If-Match).
function Get-MapperConfigVersion {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes) { return '"empty"' }
    $Sha = [System.Security.Cryptography.SHA256]::Create()
    try { $H = $Sha.ComputeHash($Bytes) } finally { $Sha.Dispose() }
    return ('"' + (($H[0..11] | ForEach-Object { $_.ToString('x2') }) -join '') + '"')
}

function Read-MapperConfigBytes {
    param([string]$ConfigPath)
    # Atomic replace (Set-FileContentAtomic) can briefly hold the file, and on Windows can briefly
    # leave no file under the name while a save swaps it in (a request thread reads while the main
    # thread saves): retry a few times. Missing on every try is "nothing saved yet".
    for ($i = 0; $i -lt 5; $i++) {
        $Missing = $false
        if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
            $Missing = $true
        } else {
            try {
                $Fs = [System.IO.FileStream]::new($ConfigPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
                try {
                    $Ms = [System.IO.MemoryStream]::new()
                    $Fs.CopyTo($Ms)
                    return , $Ms.ToArray()
                } finally { $Fs.Dispose() }
            } catch [System.IO.FileNotFoundException] { $Missing = $true } catch {
                if ($i -eq 4) { throw }
            }
        }
        if ($Missing -and $i -eq 4) { return $null }
        Start-Sleep -Milliseconds 25
    }
}

# Serves Configuration.json as-is (it holds the saved switch login, which the Settings tab shows),
# with its version in the ETag header; /api/save-config must send it back in If-Match.
# -Redact (a wall display): the same document without the saved switch login.
function Invoke-GetConfigAction {
    param($Response, [string]$ConfigPath, [switch]$Redact)
    try {
        $Bytes = Read-MapperConfigBytes -ConfigPath $ConfigPath
        $Response.Headers['ETag'] = Get-MapperConfigVersion -Bytes $Bytes
        $C = $null
        if ($script:MapperShared) { $C = $script:MapperShared.ConfigState }
        if ($C -and $C.ChangedBy) {
            $Response.Headers['X-PSNM-Config-Changed-By'] = [string]$C.ChangedBy
            $Response.Headers['X-PSNM-Config-Changed-At'] = [string]$C.ChangedAt
        }
        if ($null -eq $Bytes) {
            # Nothing saved yet: an empty settings object, which the viewer reads as no devices, login or settings.
            Send-WebResponse -Response $Response -StatusCode 200 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('{}')) -ContentType "application/json; charset=utf-8"
            return
        }
        # Strip a UTF-8 BOM: the viewer parses the text as JSON.
        $Text = [System.Text.Encoding]::UTF8.GetString($Bytes)
        if ($Text.Length -gt 0 -and $Text[0] -eq [char]0xFEFF) { $Text = $Text.Substring(1) }
        if ($Redact) {
            $O = $Text | ConvertFrom-Json
            if ($O -is [System.Management.Automation.PSCustomObject]) {
                foreach ($K in @('credentials', 'iseCredentials')) { if ($O.PSObject.Properties[$K]) { $O.PSObject.Properties.Remove($K) } }
                $Text = $O | ConvertTo-Json -Depth 32
            } else { $Text = '{}' }
        }
        Send-WebResponse -Response $Response -StatusCode 200 -Bytes ([System.Text.Encoding]::UTF8.GetBytes($Text)) -ContentType "application/json; charset=utf-8"
    } catch {
        if ($script:WebResponseStarted) {
            Write-MapperDebugLog "GET-CONFIG ABORTED [$ConfigPath] Client disconnected mid-response: $_"
            return
        }
        Write-MapperDebugLog "GET-CONFIG ERROR [$ConfigPath] Failed to read configuration file: $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not read the settings file $($ConfigPath): $_" }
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
        $Snapshots = @($Files | ForEach-Object { @{ name = $_.Name; size = $_.Length; etag = (Get-MapperFileETag -File $_) } })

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

# The newest snapshot's name and ETag (the viewers' 15 s status poll), or $null.
function Get-MapperNewestSnapshot {
    param([string]$SnapshotDir)
    if (-not $SnapshotDir -or -not (Test-Path -LiteralPath $SnapshotDir)) { return $null }
    $F = Get-ChildItem -LiteralPath $SnapshotDir -File -Filter 'NetworkMap_*.json' -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch '\.tmp\.json$' } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $F) { return $null }
    return @{ name = $F.Name; size = $F.Length; etag = (Get-MapperFileETag -File $F); modified = $F.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) }
}

# Serves ONE snapshot verbatim (streamed): the file already IS the JSON document the client wants.
# no-store (whole switch configurations must not sit in a browser cache), but with an ETag: a viewer
# that already holds this snapshot sends If-None-Match and gets a 304 instead of the file again.
function Invoke-GetSnapshotAction {
    param($Response, [string]$SnapshotDir, [string]$Name, $Request)

    # A plain file name (a renamed copy such as "NetworkMap_x - Copy (2).json" too): no separator, no
    # drive or stream colon. \z, not $, which also matches before a trailing newline.
    if ([string]::IsNullOrWhiteSpace($Name) -or
        $Name -notmatch '^NetworkMap_[A-Za-z0-9 ._()-]+\.json\z' -or
        $Name -match '\.tmp\.json\z') {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Not a snapshot file name (expected NetworkMap_<date>.json)." }
        return
    }

    # Confined to $SnapshotDir as well, in case the name rule above is ever loosened.
    try {
        $RootFull = [System.IO.Path]::GetFullPath($SnapshotDir)
        if (-not $RootFull.EndsWith([System.IO.Path]::DirectorySeparatorChar)) { $RootFull += [System.IO.Path]::DirectorySeparatorChar }
        $FullPath = [System.IO.Path]::GetFullPath((Join-Path $RootFull $Name))

        if (-not $FullPath.StartsWith($RootFull, [StringComparison]::OrdinalIgnoreCase) -or -not (Test-Path -LiteralPath $FullPath -PathType Leaf)) {
            Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "Snapshot $Name is not in the snapshot folder (moved or deleted?). Reload the viewer to refresh the list." }
            return
        }
        if ($null -eq $Request) { $Request = [PSCustomObject]@{ HttpMethod = 'GET'; Headers = [System.Net.WebHeaderCollection]::new() } }
        Send-MapperFileResponse -Request $Request -Response $Response -Path $FullPath -ContentType "application/json; charset=utf-8" -CacheControl 'no-store'
    } catch {
        if ($script:WebResponseStarted) {
            Write-MapperDebugLog "GET-SNAPSHOT ABORTED [$Name] Client disconnected mid-response: $_"
            try { $Response.Abort() } catch {}
            return
        }
        Write-MapperDebugLog "GET-SNAPSHOT ERROR [$Name] Failed to read snapshot: $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not read snapshot $($Name): $_" }
    }
}

# Serves a file under $VisualizerRoot; rejects anything resolving outside it before touching disk.
function Invoke-StaticFile {
    param($Response, [string]$AbsolutePath, [string]$VisualizerRoot, $Request)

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
    if ($null -eq $Request) { $Request = [PSCustomObject]@{ HttpMethod = 'GET'; Headers = [System.Net.WebHeaderCollection]::new() } }
    Send-MapperFileResponse -Request $Request -Response $Response -Path $FullPath -ContentType $CType -CacheControl 'no-cache'
}

# Whatever no route took. An unknown /api path (or a known one with the wrong method) is a JSON 404,
# since every client parses API replies as JSON; a page is read only with GET or HEAD.
function Invoke-MapperFallbackRoute {
    param($Request, $Response, [string]$VisualizerRoot, [string]$SingleFileVisualizerPath)
    $Path = [string]$Request.Url.AbsolutePath
    $Method = [string]$Request.HttpMethod
    if ($Path -eq '/api' -or $Path.StartsWith('/api/', [StringComparison]::OrdinalIgnoreCase)) {
        Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "There is no API route for $Method $Path." }
        return
    }
    if ($Method -cne 'GET' -and $Method -cne 'HEAD') {
        $Response.Headers['Allow'] = 'GET, HEAD'
        Send-WebResponse -Response $Response -StatusCode 405 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('Method not allowed'))
        return
    }
    if ($SingleFileVisualizerPath) { Invoke-SingleFileVisualizer -Response $Response -AbsolutePath $Path -SingleFileVisualizerPath $SingleFileVisualizerPath -Request $Request }
    else { Invoke-StaticFile -Response $Response -AbsolutePath $Path -VisualizerRoot $VisualizerRoot -Request $Request }
}

# Single-file bundle mode: only "/" and "/Network_Visualizer.html" resolve, never $VisualizerRoot.
function Invoke-SingleFileVisualizer {
    param($Response, [string]$AbsolutePath, [string]$SingleFileVisualizerPath, $Request)

    if ($AbsolutePath -ne "/" -and $AbsolutePath -ne "/Network_Visualizer.html") {
        Send-WebResponse -Response $Response -StatusCode 404 -Bytes ([System.Text.Encoding]::UTF8.GetBytes("Not found"))
        return
    }
    if ($null -eq $Request) { $Request = [PSCustomObject]@{ HttpMethod = 'GET'; Headers = [System.Net.WebHeaderCollection]::new() } }
    Send-MapperFileResponse -Request $Request -Response $Response -Path $SingleFileVisualizerPath -ContentType "text/html; charset=utf-8" -CacheControl 'no-cache'
}

# ------------------------------------------------------------------------------------------------
# Shared state. One synchronized table, created by Start-MapperWebServer and handed to every request
# thread; the main thread owns the crawl/rescan/ping jobs, the schedule, the change and log caches,
# and Configuration.json writes (requests for those are queued to it - see Invoke-MapperOnMainThread),
# so those need no locks. What request threads share is below, each guarded by its own lock.
# ------------------------------------------------------------------------------------------------
function New-MapperSharedState {
    param([int]$Port = 8787, [switch]$Remote, [int]$WorkerCount = 12, [int]$MaxRequestsPerSession = 6)
    $Locks = [hashtable]::Synchronized(@{})
    foreach ($N in @('Accounts', 'Login', 'Sessions', 'ClientError', 'IpSlots', 'Stats')) { $Locks[$N] = New-Object object }
    return [hashtable]::Synchronized(@{
        Locks = $Locks
        Port = $Port; Remote = [bool]$Remote; RemoteInfo = $null; HostAllowList = $null; AllowedClients = @()
        Sessions = [System.Collections.Concurrent.ConcurrentDictionary[string, object]]::new()
        LoginFailures = [hashtable]::Synchronized(@{}); LoginGlobal = [System.Collections.Generic.List[datetime]]::new()
        AccountStore = $null; AccountsPath = $null; AuditLogPath = $null
        LaunchToken = $null; LaunchGrant = $null
        LogSecrets = @(); JunosPassword = $null; JunosUsername = $null; AllowedScopes = @()
        MaxRequestsPerSession = $MaxRequestsPerSession; WorkerCount = $WorkerCount
        MaxUnauthenticatedPerIp = 4; IpSlots = @{}
        MainQueue = [System.Collections.Concurrent.ConcurrentQueue[object]]::new(); MainSignal = [System.Threading.AutoResetEvent]::new($false)
        MaxMainQueue = 256; MainWaitSeconds = 120
        Stopping = $false
        ConfigPath = $null; SnapshotDir = $null; BasemapPath = $null; VisualizerRoot = $null; SingleFileVisualizerPath = $null; DebugLogPath = $null
        ConfigState = [hashtable]::Synchronized(@{ Version = $null; ChangedBy = $null; ChangedAt = $null; ChangedFrom = $null })
        RejectionLogged = [hashtable]::Synchronized(@{})
        ClientError = @{ Count = 0; WindowStart = (Get-Date) }
        Stats = @{ Requests = 0; Active = 0; Status = @{} }
        ExtraRouteFunctions = @(); WorkerInitScripts = @()
    })
}

# The routes the main thread answers (they touch the jobs, the schedule, the caches or the settings
# file). Everything else runs on the request thread that accepted it.
$script:MapperMainThreadRoutes = @{
    '/api/connect' = 'POST'; '/api/rescan' = 'POST'; '/api/rescan/status' = 'GET'; '/api/ping' = 'POST'; '/api/ping/status' = 'GET'
    '/api/scan-network' = 'POST'; '/api/scan-network/status' = 'GET'; '/api/save-config' = 'POST'
    '/api/logs' = 'GET'; '/api/logs/anonymized' = 'GET'; '/api/logs/view' = 'GET'
}

function Test-MapperMainThreadRoute {
    param([string]$Path)
    if ($script:MapperMainThreadRoutes.ContainsKey($Path)) { return $true }
    if ($Path -eq '/api/changes' -or $Path.StartsWith('/api/changes/')) { return $true }
    if ($Path -eq '/api/schedule' -or $Path.StartsWith('/api/schedule/')) { return $true }
    return $false
}

# Hands a request to the main thread and waits for its reply. The body is read here first (with the
# read deadline), so the main thread never waits on the network.
function Invoke-MapperOnMainThread {
    param($Request, $Response, $Session)
    $S = $script:MapperShared
    $Path = [string]$Request.Url.AbsolutePath
    $Body = $null
    if ($Request.HasEntityBody) { $Body = Read-MapperRequestBodyBytes -Request $Request -MaxBytes (Get-MapperBodyCap -Path $Path) }
    if ($S.MainQueue.Count -ge $S.MaxMainQueue) {
        $Response.Headers['Retry-After'] = '2'
        Send-WebJson -Response $Response -StatusCode 503 -Object @{ error = 'The mapper is very busy right now. Try again in a moment.'; reason = 'busy' }
        return
    }
    $Item = [hashtable]::Synchronized(@{
        Request = (New-MapperBufferedRequest -Request $Request -Body $Body); Response = (New-MapperBufferedResponse)
        Session = $Session; Done = [System.Threading.ManualResetEventSlim]::new($false); Abandoned = $false; Error = $null
    })
    $S.MainQueue.Enqueue($Item)
    [void]$S.MainSignal.Set()
    if (-not $Item.Done.Wait([int]$S.MainWaitSeconds * 1000)) {
        $Item.Abandoned = $true
        $Response.Headers['Retry-After'] = '5'
        Send-WebJson -Response $Response -StatusCode 503 -Object @{ error = "The mapper's main thread did not answer within $($S.MainWaitSeconds) s (a long console command may be running). Try again shortly."; reason = 'busy' }
        return
    }
    $Item.Done.Dispose()
    Send-MapperBufferedResponse -Request $Request -Response $Response -Buffered $Item.Response
}

# Unauthenticated requests (the sign-in POST) per client address, so one address cannot tie up every
# request thread with slow sign-in bodies.
function Enter-MapperIpSlot {
    param([string]$Ip)
    $S = $script:MapperShared
    $L = $S.Locks.IpSlots
    Enter-MapperLock $L
    try {
        $N = 0
        if ($S.IpSlots.ContainsKey($Ip)) { $N = [int]$S.IpSlots[$Ip] }
        if ($N -ge $S.MaxUnauthenticatedPerIp) { return $false }
        $S.IpSlots[$Ip] = $N + 1
        return $true
    } finally { Exit-MapperLock $L }
}
function Exit-MapperIpSlot {
    param([string]$Ip)
    $S = $script:MapperShared
    $L = $S.Locks.IpSlots
    Enter-MapperLock $L
    try {
        if ($S.IpSlots.ContainsKey($Ip)) {
            $N = [int]$S.IpSlots[$Ip] - 1
            if ($N -le 0) { $S.IpSlots.Remove($Ip) } else { $S.IpSlots[$Ip] = $N }
        }
    } finally { Exit-MapperLock $L }
}

function Add-MapperRequestStat {
    param([int]$Status)
    $S = $script:MapperShared
    $L = $S.Locks.Stats
    Enter-MapperLock $L
    try {
        $S.Stats.Requests = $S.Stats.Requests + 1
        $K = [string]$Status
        if ($S.Stats.Status.ContainsKey($K)) { $S.Stats.Status[$K] = $S.Stats.Status[$K] + 1 } else { $S.Stats.Status[$K] = 1 }
    } finally { Exit-MapperLock $L }
}

# The paths a session that must change its password may still use.
$script:MapperMustChangeAllowed = @('/api/session', '/api/account/password', '/api/logout', '/api/client-error')

# One request, start to finish, on a request thread. Never throws.
function Invoke-MapperRequest {
    param([Parameter(Mandatory = $true)]$Context)
    $S = $script:MapperShared
    $Request = $Context.Request
    $Response = $Context.Response
    $script:WebResponseStarted = $false
    $script:MapperRequestSession = $null
    # The context itself, for a route that takes the connection over (the terminal's WebSocket); such a
    # route sets MapperResponseHandedOff and the response is then not closed here.
    $script:MapperRequestContext = $Context
    $script:MapperResponseHandedOff = $false
    $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $Path = ''
    $Method = ''
    $Session = $null
    $IpSlot = $null
    try {
        $Path = [string]$Request.Url.AbsolutePath
        $Method = [string]$Request.HttpMethod
        $IsApi = ($Path -eq '/api' -or $Path.StartsWith('/api/', [StringComparison]::OrdinalIgnoreCase))
        $Rejection = Get-MapperRequestRejection -Request $Request -Port $S.Port
        if ($Rejection) {
            Write-MapperRejectionLog -Request $Request -Rejection $Rejection
            if ($Rejection.Drop) { try { $Response.Abort() } catch {}; return }
            Send-WebJson -Response $Response -StatusCode $Rejection.Status -Object @{ error = $Rejection.Error; reason = $Rejection.Reason }
            return
        }
        if (Invoke-MapperLaunchRedirect -Request $Request -Response $Response) { return }
        if (Invoke-MapperDisplayPairRedirect -Request $Request -Response $Response) { return }
        $Loop = Test-MapperLoopbackRequest -Request $Request
        if ($Path -eq $script:MapperLoginPagePath -and ($Method -eq 'GET' -or $Method -eq 'HEAD')) {
            $Existing = Resolve-MapperRequestSession -Request $Request
            if ($Existing.Session) {
                $Response.Headers['Location'] = '/'
                Send-WebResponse -Response $Response -StatusCode 302 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('Redirecting'))
            } else {
                Send-MapperLoginPage -Response $Response -StatusCode 200 -Loopback $Loop
            }
            return
        }
        if ($Path -eq $script:MapperLoginApiPath) {
            if ($Method -ne 'POST') {
                $Response.Headers['Allow'] = 'POST'
                Send-WebJson -Response $Response -StatusCode 405 -Object @{ error = 'Sign in with a POST from the sign-in page at /login.' }
                return
            }
            $IpSlot = Get-MapperClientIp -Request $Request
            if (-not (Enter-MapperIpSlot -Ip $IpSlot)) {
                $IpSlot = $null
                $Response.Headers['Retry-After'] = '2'
                Send-WebJson -Response $Response -StatusCode 429 -Object @{ error = 'Too many sign-ins at once from this address. Try again in a moment.'; reason = 'busy' }
                return
            }
            Invoke-MapperLoginRoute -Request $Request -Response $Response
            return
        }
        $Background = $false
        try { $Background = ([string]$Request.Headers['X-PSNM-Background'] -eq '1') } catch {}
        $Resolved = Resolve-MapperRequestSession -Request $Request -Touch:(-not $Background)
        $Session = $Resolved.Session
        # A wall display (lib\WebAuth.ps1, "Wall displays"): read-only, and only without a user session.
        if (-not $Session) { $Session = Resolve-MapperDisplaySession -Request $Request }
        if (-not $Session) {
            if ($Path -eq '/api/session') { [void](Invoke-MapperAccountRoute -Request $Request -Response $Response); return }
            $Why = 'You are signed out. Sign in again.'
            if ($Resolved.Reason -eq 'expired') { $Why = "Your session ended ($($Resolved.Detail)). Sign in again." }
            if ($IsApi) {
                Send-WebJson -Response $Response -StatusCode 401 -Object @{ error = $Why; reason = $Resolved.Reason }
            } elseif (($Method -eq 'GET' -or $Method -eq 'HEAD') -and (Test-MapperEntryPagePath -AbsolutePath $Path)) {
                $Msg = $null
                if ($Resolved.Reason -eq 'expired') { $Msg = $Why }
                Send-MapperLoginPage -Response $Response -StatusCode 401 -Message $Msg -Loopback $Loop
            } else {
                Send-WebResponse -Response $Response -StatusCode 401 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('Sign in first: open / to get the sign-in page.'))
            }
            return
        }
        $script:MapperRequestSession = $Session
        if ($Session.Kind -eq 'display' -and -not (Test-MapperDisplayRequestAllowed -Path $Path -Method $Method)) {
            Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = 'A wall display is read-only: sign in with a user account to do this.'; reason = 'display-read-only' }
            return
        }
        if ($IsApi -and $Session.MustChangePassword -and $script:MapperMustChangeAllowed -notcontains $Path) {
            Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = 'Choose your own password first (My account).'; reason = 'must-change-password' }
            return
        }
        if ($IsApi -and -not (Test-SameOriginRequest -Request $Request -Port $S.Port)) {
            Write-MapperRejectionLog -Request $Request -Rejection @{ Reason = 'cross-origin'; Status = 403 }
            Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = 'cross-origin' }
            return
        }
        if (-not (Enter-MapperSessionRequest -Session $Session)) {
            $Session = $null
            $Response.Headers['Retry-After'] = '1'
            $Response.Headers['X-PSNM-Retry'] = '1'
            Send-WebJson -Response $Response -StatusCode 429 -Object @{ error = 'Too many requests at once from this session; retrying.'; reason = 'session-busy' }
            return
        }
        try {
            Invoke-MapperSessionRoute -Request $Request -Response $Response -Session $Session -Path $Path -Method $Method
        } finally {
            Exit-MapperSessionRequest -Session $Session
        }
    } catch {
        $E = $_.Exception
        while ($E -is [System.Management.Automation.MethodInvocationException] -or $E -is [System.AggregateException]) { if ($E.InnerException) { $E = $E.InnerException } else { break } }
        if ($script:WebResponseStarted) {
            Write-MapperDebugLog "REQUEST ABORTED [$Method $Path] Client disconnected mid-response: $($E.Message)"
            try { $Response.Abort() } catch {}
        } elseif ($E -is [System.IO.InvalidDataException]) {
            Write-MapperRejectionLog -Request $Request -Rejection @{ Reason = 'too-large'; Status = 413 }
            try { Send-WebJson -Response $Response -StatusCode 413 -Object @{ error = $E.Message; reason = 'too-large' } } catch {}
        } elseif ($E -is [System.TimeoutException]) {
            Write-MapperDebugLog "REQUEST TIMEOUT [$Method $Path] $($E.Message)"
            try { $Response.Abort() } catch {}
        } else {
            Write-MapperDebugLog "UNHANDLED REQUEST ERROR [$Method $Path] [$($E.GetType().FullName)] $_`nStackTrace: $($_.ScriptStackTrace)"
            try { Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Internal server error: $($E.Message) (details in Mapper_Debug.log)." } } catch {}
        }
    } finally {
        if ($IpSlot) { Exit-MapperIpSlot -Ip $IpSlot }
        $script:MapperRequestSession = $null
        $Stopwatch.Stop()
        $Code = 0
        try { $Code = [int]$Response.StatusCode } catch {}
        try { Add-MapperRequestStat -Status $Code } catch {}
        if ($Stopwatch.Elapsed.TotalSeconds -ge 10) {
            Write-MapperDebugLog "SLOW REQUEST [$Method $Path] took $([math]::Round($Stopwatch.Elapsed.TotalSeconds, 1))s"
        }
        if (-not $script:MapperResponseHandedOff) { try { $Response.Close() } catch {} }
        $script:MapperRequestContext = $null
        $script:MapperResponseHandedOff = $false
    }
}

# The routes behind the session check.
function Invoke-MapperSessionRoute {
    param($Request, $Response, $Session, [string]$Path, [string]$Method)
    $S = $script:MapperShared
    if (Invoke-MapperAccountRoute -Request $Request -Response $Response) { return }
    # Routes added by other lib files loaded on the request threads (WorkerInitScripts), by function name.
    foreach ($F in @($S.ExtraRouteFunctions)) { if ($F -and (& $F -Request $Request -Response $Response -Session $Session)) { return } }
    if (Test-MapperMainThreadRoute -Path $Path) {
        Invoke-MapperOnMainThread -Request $Request -Response $Response -Session $Session
        return
    }
    if ($Method -eq 'GET' -and $Path -eq '/api/config') { Invoke-GetConfigAction -Response $Response -ConfigPath $S.ConfigPath -Redact:($Session.Kind -eq 'display'); return }
    if ($Method -eq 'GET' -and $Path -eq '/api/snapshots') { Invoke-GetSnapshotsAction -Response $Response -SnapshotDir $S.SnapshotDir; return }
    if (($Method -eq 'GET' -or $Method -eq 'HEAD') -and $Path -eq '/api/snapshot') {
        Invoke-GetSnapshotAction -Response $Response -SnapshotDir $S.SnapshotDir -Name (Get-QueryParam -Query $Request.Url.Query -Name 'name') -Request $Request
        return
    }
    if (($Method -eq 'GET' -or $Method -eq 'HEAD') -and $Path -eq '/api/basemap') { Invoke-GetBasemapAction -Request $Request -Response $Response -Path $S.BasemapPath; return }
    if ($Method -eq 'GET' -and $Path -eq '/api/basemap/status') { Invoke-GetBasemapStatusAction -Response $Response -Path $S.BasemapPath; return }
    if (($Method -eq 'GET' -or $Method -eq 'HEAD') -and $Path.StartsWith('/api/basemap/', [StringComparison]::Ordinal) -and (Invoke-GetBasemapAssetAction -Request $Request -Response $Response -UrlPath $Path -BasemapPath $S.BasemapPath)) { return }
    if ($Method -eq 'POST' -and $Path -eq '/api/client-error') {
        $Bytes = Read-MapperRequestBodyBytes -Request $Request
        Invoke-ClientErrorAction -Response $Response -Body ([System.Text.Encoding]::UTF8.GetString($Bytes))
        return
    }
    Invoke-MapperFallbackRoute -Request $Request -Response $Response -VisualizerRoot $S.VisualizerRoot -SingleFileVisualizerPath $S.SingleFileVisualizerPath
}

# A request thread: takes connections from the shared listener until the server stops.
function Invoke-MapperWorkerLoop {
    param([Parameter(Mandatory = $true)]$Listener)
    $S = $script:MapperShared
    while (-not $S.Stopping) {
        $Context = $null
        try { $Context = $Listener.GetContext() } catch {
            if ($S.Stopping -or -not $Listener.IsListening) { break }
            Write-MapperDebugLog "REQUEST THREAD ACCEPT ERROR [$($_.Exception.GetBaseException().GetType().FullName)] $_"
            Start-Sleep -Milliseconds 250
            continue
        }
        Invoke-MapperRequest -Context $Context
    }
}

# The script each request thread runs (its own runspace: loads WebCore.ps1, then serves).
$script:MapperWorkerScript = @'
param($Shared, $Listener, $LibDir)
. (Join-Path $LibDir 'WebCore.ps1')
$script:MapperShared = $Shared
$script:DebugLogPath = $Shared.DebugLogPath
if ($Shared.WorkerInitScripts) { foreach ($P in @($Shared.WorkerInitScripts)) { . $P } }
Invoke-MapperWorkerLoop -Listener $Listener
'@

<#
.SYNOPSIS
    Load test for the web viewer's server: a real server on loopback and many signed-in users hitting
    every endpoint at once.

.DESCRIPTION
    Starts lib\WebServer.ps1 in a child process (plain HTTP on loopback; with -Https on Windows run as
    administrator, the real http.sys HTTPS path set up by Enable-MapperRemoteAccess.ps1 and removed
    again afterwards), creates one account per simulated user, and lets every user sign in and loop
    over the viewer's endpoints for -Seconds: session, settings (read and save with If-Match),
    snapshot list and downloads (gzip, If-None-Match), schedule, change reports, logs, scan status,
    static files, a scan request, the Users admin list, and a signed-out request.

    Then it checks: no 5xx and no dropped connection; Configuration.json, Accounts.json and Audit.log
    are intact; no settings update was lost (each user's last successful save is in the final file,
    and every save either applied or got 409); the server's memory stayed bounded while snapshots
    were streamed. It prints p50/p95/p99 latency and writes the numbers as JSON to -ResultPath.

    Exit code 0 when every check passed, 1 otherwise.

.EXAMPLE
    .\tools\Invoke-WebLoadTest.ps1 -Users 50 -Seconds 30
.EXAMPLE
    .\tools\Invoke-WebLoadTest.ps1 -Users 20 -Seconds 10 -FixtureDir C:\temp\maps    # snapshots from generate-fixture.mjs
#>
param(
    [ValidateRange(1, 200)][int]$Users = 30,
    [ValidateRange(2, 600)][int]$Seconds = 20,
    [switch]$Https,
    # NetworkMap_*.json to serve (for example from web-src/tools/generate-fixture.mjs --out <dir>);
    # without it two synthetic snapshots of -SnapshotMB are written.
    [string]$FixtureDir,
    [ValidateRange(1, 400)][int]$SnapshotMB = 8,
    [ValidateRange(2, 64)][int]$RequestThreads = 12,
    [string]$ResultPath,
    [switch]$KeepTemp
)

$ErrorActionPreference = 'Stop'
$ToolDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ToolDir
$LibDir = Join-Path $ProjectRoot 'lib'
$Engine = (Get-Process -Id $PID).Path
$IsWin = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
. (Join-Path $LibDir 'WebServer.ps1')

if ($Https) {
    if (-not $IsWin) { Write-Host 'The HTTPS load test needs Windows (http.sys).' -ForegroundColor Red; exit 2 }
    if (-not (Test-MapperElevated)) { Write-Host 'The HTTPS load test sets up http.sys bindings and needs an elevated PowerShell.' -ForegroundColor Red; exit 2 }
}

$Root = Join-Path ([System.IO.Path]::GetTempPath()) ('psnm_load_' + [guid]::NewGuid().ToString('N').Substring(0, 12))
$Maps = Join-Path $Root 'Network_Maps'
New-Item -ItemType Directory -Path $Maps -Force | Out-Null
$Tcp = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $Tcp.Start(); $Port = $Tcp.LocalEndpoint.Port; $Tcp.Stop()
if ($Https) { $Port = 18400 + (Get-Random -Minimum 0 -Maximum 500) }
$Scheme = 'http'
if ($Https) { $Scheme = 'https' }
$BaseUrl = "${Scheme}://localhost:$Port"
$Result = [ordered]@{ ok = $false; users = $Users; seconds = $Seconds; https = [bool]$Https; port = $Port; checks = [ordered]@{}; problems = @() }
$Problems = [System.Collections.Generic.List[string]]::new()
$ServerProc = $null
$CertThumb = $null

function Write-Step { param([string]$Text) Write-Host "[load] $Text" -ForegroundColor Cyan }

try {
    # ---- fixtures
    $SnapNames = @()
    if ($FixtureDir) {
        foreach ($F in @(Get-ChildItem -LiteralPath $FixtureDir -Filter 'NetworkMap_*.json')) { Copy-Item -LiteralPath $F.FullName -Destination $Maps; $SnapNames += $F.Name }
        if ($SnapNames.Count -eq 0) { throw "No NetworkMap_*.json in $FixtureDir." }
    } else {
        foreach ($Stamp in @('2026-12-01_000000', '2026-12-02_000000')) {
            $Name = "NetworkMap_$Stamp.json"
            $Path = Join-Path $Maps $Name
            $W = [System.IO.StreamWriter]::new($Path, $false, [System.Text.UTF8Encoding]::new($false))
            try {
                $W.Write('{"ScanTimestamp":"2026-12-01T00:00:00Z","Topology":[')
                $Pad = 'x' * 900
                $N = [int](($SnapshotMB * 1MB) / 1000)
                for ($i = 0; $i -lt $N; $i++) {
                    if ($i -gt 0) { $W.Write(',') }
                    $W.Write('{"DeviceIP":"10.' + [int]($i / 65536 % 256) + '.' + [int]($i / 256 % 256) + '.' + ($i % 256) + '","Hostname":"sw-' + $i + '","ScanStatus":"Ok","Note":"' + $Pad + '"}')
                }
                $W.Write(']}')
            } finally { $W.Dispose() }
            $SnapNames += $Name
        }
    }
    '{"format":"PSNetworkMapper-ChangeReport","mode":"quick","counts":{"problemsError":0,"problemsWarning":1,"problemsInfo":0},"highestSeverity":"warning","changeCount":1,"headline":"load report","problems":[]}' |
        Set-Content -LiteralPath (Join-Path $Maps 'ChangeReport_2026-12-02_000500_quick.json') -Encoding ascii
    $SnapBytes = (Get-ChildItem -LiteralPath $Maps -Filter 'NetworkMap_*.json' | Measure-Object -Property Length -Sum).Sum
    $Result.snapshotBytes = $SnapBytes
    $ConfigPath = Join-Path $Root 'Configuration.json'
    '{"devices":[],"settings":{"allowedScopes":["192.0.2."],"loadTest":{}}}' | Set-Content -LiteralPath $ConfigPath -Encoding ascii

    # ---- accounts (fast PBKDF2: the load is on the server, not on hashing)
    $AccountsPath = Join-Path $Root 'Accounts.json'
    $null = Initialize-MapperWebState -Port $Port -AccountsPath $AccountsPath -AuditLogPath (Join-Path $Root 'Audit.log')
    $Creds = @()
    for ($u = 1; $u -le $Users; $u++) {
        $Name = 'user{0:D3}' -f $u
        $Pw = "load-password-$u-" + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $null = New-MapperAccount -Username $Name -Password $Pw -Admin:($u -eq 1) -Iterations 1000
        $Creds += , @($Name, $Pw)
    }

    # ---- HTTPS: certificate, http.sys bindings (Enable-MapperRemoteAccess.ps1), client trust
    if ($Https) {
        Write-Step 'making a certificate and binding it with Enable-MapperRemoteAccess.ps1'
        $CertPath = Join-Path $Root 'Certificates\NetworkMapper_https.pfx'
        $Cert = New-MapperSelfSignedCertificate -DnsNames @('localhost') -IpAddresses @('127.0.0.1', '::1')
        Save-MapperCertificatePfx -Certificate $Cert -Path $CertPath
        $CertThumb = $Cert.Thumbprint
        $EnableOut = & $Engine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $ProjectRoot 'Enable-MapperRemoteAccess.ps1') -Port $Port -CertificatePath $CertPath -NoFirewall 2>&1 | Out-String
        Write-Host $EnableOut
        if ($LASTEXITCODE -ne 0) { throw "Enable-MapperRemoteAccess.ps1 failed (exit $LASTEXITCODE)." }
        $Result.enableOutput = $EnableOut
        # Clients trust it for this run only (LocalMachine\Root, removed in the finally block).
        $RootStore = New-Object System.Security.Cryptography.X509Certificates.X509Store ('Root', 'LocalMachine')
        $RootStore.Open('ReadWrite'); try { $RootStore.Add([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Cert.RawData)) } finally { $RootStore.Close() }
    }

    # ---- the server
    $ServerScript = Join-Path $Root 'server.ps1'
    @'
param([string]$Lib, [string]$Root, [int]$Port, [int]$Threads, [string]$Https)
$ErrorActionPreference = 'Stop'
. (Join-Path $Lib 'WebServer.ps1')
$Cert = $null
$Remote = ($Https -eq '1')
if ($Remote) { $Cert = Get-MapperServerCertificate -MapperRoot $Root -CertificatePath (Join-Path $Root 'Certificates\NetworkMapper_https.pfx') }
$Proj = Split-Path -Parent $Lib
Start-MapperWebServer -VisualizerRoot (Join-Path $Proj 'web-src') -SingleFileVisualizerPath (Join-Path $Lib 'Network_Visualizer.html') `
    -ConnectScriptPath (Join-Path $Proj 'Connect-Switch.ps1') -WorkerPath (Join-Path $Lib 'Get-JunosNodeData.ps1') -ConfigPath (Join-Path $Root 'Configuration.json') `
    -MaxConcurrent 4 -AllowedScopes @('192.0.2.') -SnapshotDir (Join-Path $Root 'Network_Maps') -Port $Port -DebugLogPath (Join-Path $Root 'Mapper_Debug.log') `
    -AccountsPath (Join-Path $Root 'Accounts.json') -AuditLogPath (Join-Path $Root 'Audit.log') -NoBrowser -NoConsoleCommands -RequestThreads $Threads `
    -Remote:$Remote -RemoteCertificate $Cert -HostName 'localhost'
'@ | Set-Content -LiteralPath $ServerScript -Encoding ascii
    $In = Join-Path $Root 'server.in'; Set-Content -LiteralPath $In -Value '' -Encoding ascii
    $Out = Join-Path $Root 'server.out'; $Err = Join-Path $Root 'server.err'
    $HttpsArg = '0'
    if ($Https) { $HttpsArg = '1' }
    $ServerProc = Start-Process -FilePath $Engine -PassThru -NoNewWindow -RedirectStandardInput $In -RedirectStandardOutput $Out -RedirectStandardError $Err `
        -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $ServerScript, '-Lib', $LibDir, '-Root', $Root, '-Port', [string]$Port, '-Threads', [string]$RequestThreads, '-Https', $HttpsArg)
    [System.Net.ServicePointManager]::DefaultConnectionLimit = 1000
    $Up = $false
    $Deadline = [DateTime]::UtcNow.AddSeconds(90)
    while (-not $Up -and [DateTime]::UtcNow -lt $Deadline -and -not $ServerProc.HasExited) {
        Start-Sleep -Milliseconds 300
        try {
            $R = [System.Net.HttpWebRequest]::Create("$BaseUrl/login"); $R.Proxy = $null; $R.Timeout = 3000
            $Resp = $R.GetResponse(); $Up = ([int]$Resp.StatusCode -eq 200); $Resp.Dispose()
        } catch {}
    }
    if (-not $Up) {
        $Text = (Get-Content -LiteralPath $Out -Raw -ErrorAction SilentlyContinue) + (Get-Content -LiteralPath $Err -Raw -ErrorAction SilentlyContinue)
        throw "The server did not come up on $BaseUrl. Output: $Text"
    }
    Write-Step "server up on $BaseUrl (PID $($ServerProc.Id), $RequestThreads request threads); $Users users for $Seconds s; snapshots $([math]::Round($SnapBytes / 1MB, 1)) MB in total"

    # ---- the users
    $UserScript = {
        param([string]$BaseUrl, [string]$User, [string]$Password, [int]$Seconds, [string[]]$Snaps, $Bag, [bool]$Admin)
        [System.Net.ServicePointManager]::DefaultConnectionLimit = 1000
        $Origin = $BaseUrl
        $Token = $null
        $Stats = @{ LastSaved = $null; Saves = 0; Conflicts = 0; Busy = 0; Errors = [System.Collections.Generic.List[string]]::new() }
        function Invoke-Req {
            param([string]$Method, [string]$Path, [string]$Body, [hashtable]$Headers = @{}, [switch]$Gzip, [switch]$NoSession, [switch]$Discard)
            for ($Try = 0; $Try -lt 6; $Try++) {
                $R = [System.Net.HttpWebRequest]::Create($BaseUrl + $Path)
                $R.Proxy = $null; $R.Timeout = 60000; $R.ReadWriteTimeout = 60000; $R.AllowAutoRedirect = $false; $R.Method = $Method
                $R.Headers.Add('Origin', $Origin)
                if ($Token -and -not $NoSession) { $R.Headers.Add('X-PSNM-Token', $Token) }
                foreach ($K in $Headers.Keys) { $R.Headers.Add($K, $Headers[$K]) }
                if ($Gzip) { $R.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip }
                $Sw = [System.Diagnostics.Stopwatch]::StartNew()
                $Status = 0; $Text = $null; $H = $null; $Len = 0
                try {
                    if (-not [string]::IsNullOrEmpty($Body)) {
                        $B = [System.Text.Encoding]::UTF8.GetBytes($Body)
                        $R.ContentType = 'application/json'; $R.ContentLength = $B.Length
                        $S = $R.GetRequestStream(); try { $S.Write($B, 0, $B.Length) } finally { $S.Dispose() }
                    }
                    $Resp = $null
                    try { $Resp = $R.GetResponse() } catch [System.Net.WebException] { $Resp = $_.Exception.Response; if ($null -eq $Resp) { throw } }
                    $Status = [int]$Resp.StatusCode
                    $H = $Resp.Headers
                    $Rs = $Resp.GetResponseStream()
                    if ($Discard) {
                        $Buf = New-Object byte[] 65536
                        while (($N = $Rs.Read($Buf, 0, $Buf.Length)) -gt 0) { $Len += $N }
                    } else {
                        $Rd = [System.IO.StreamReader]::new($Rs); $Text = $Rd.ReadToEnd(); $Rd.Dispose(); $Len = $Text.Length
                    }
                    $Resp.Dispose()
                } catch {
                    $Status = 0
                    $Stats.Errors.Add("$Method $Path : $($_.Exception.Message)")
                }
                $Sw.Stop()
                $Bag.Add("$Method $($Path -replace '\?.*$', '')|$Status|$($Sw.Elapsed.TotalMilliseconds)")
                if ($Status -eq 429) {
                    $Stats.Busy++
                    $Wait = 1
                    if ($H -and $H['Retry-After']) { [void][int]::TryParse([string]$H['Retry-After'], [ref]$Wait) }
                    Start-Sleep -Milliseconds ([math]::Min(2000, [math]::Max(200, $Wait * 300)))
                    continue
                }
                return @{ Status = $Status; Text = $Text; Headers = $H; Length = $Len }
            }
            return @{ Status = 429; Text = $null; Headers = $null; Length = 0 }
        }
        # Twenty sign-ins at once from one address: the server lets a few through at a time (the rest
        # get 429 with Retry-After) and each one is a full PBKDF2, slow on Windows PowerShell 5.1, so
        # keep asking - as a person would - for up to a minute.
        $LoginUntil = [DateTime]::UtcNow.AddSeconds(60)
        do {
            $Login = Invoke-Req -Method 'POST' -Path '/api/login' -Body (@{ username = $User; password = $Password } | ConvertTo-Json -Compress) -NoSession
        } while ($Login.Status -eq 429 -and [DateTime]::UtcNow -lt $LoginUntil)
        if ($Login.Status -ne 200 -or [string]$Login.Headers['Set-Cookie'] -notmatch 'psnm_session_\d+=([0-9a-f]{64})') {
            $Stats.Errors.Add("sign-in failed: $($Login.Status)")
            return $Stats
        }
        $Token = $Matches[1]
        $SnapTags = @{}
        $Counter = 0
        $Deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
        $Step = Get-Random -Minimum 0 -Maximum 16
        while ([DateTime]::UtcNow -lt $Deadline) {
            $Step++
            switch ($Step % 16) {
                0 { $null = Invoke-Req -Method 'GET' -Path '/api/session' }
                1 { $null = Invoke-Req -Method 'GET' -Path '/api/config' }
                2 { $null = Invoke-Req -Method 'GET' -Path '/api/snapshots' }
                3 {
                    $Name = $Snaps[(Get-Random -Minimum 0 -Maximum $Snaps.Count)]
                    $H = @{}
                    if ($SnapTags.ContainsKey($Name) -and (Get-Random -Minimum 0 -Maximum 2) -eq 1) { $H['If-None-Match'] = $SnapTags[$Name] }
                    $R = Invoke-Req -Method 'GET' -Path ('/api/snapshot?name=' + [uri]::EscapeDataString($Name)) -Headers $H -Gzip -Discard
                    if ($R.Headers -and $R.Headers['ETag']) { $SnapTags[$Name] = [string]$R.Headers['ETag'] }
                }
                4 { $null = Invoke-Req -Method 'GET' -Path '/api/schedule' -Headers @{ 'X-PSNM-Background' = '1' } }
                5 { $null = Invoke-Req -Method 'GET' -Path '/api/changes/latest-stamp' -Headers @{ 'X-PSNM-Background' = '1' } }
                6 { $null = Invoke-Req -Method 'GET' -Path '/api/changes?limit=5' }
                7 { $null = Invoke-Req -Method 'GET' -Path '/api/logs' }
                8 { $null = Invoke-Req -Method 'GET' -Path '/api/scan-network/status' -Headers @{ 'X-PSNM-Background' = '1' } }
                9 { $null = Invoke-Req -Method 'GET' -Path '/' -Gzip -Discard }
                10 { $null = Invoke-Req -Method 'GET' -Path '/login' -Discard }
                11 {
                    # Settings save: read, change only this user's key, save with If-Match; on 409 read again.
                    $Counter++
                    for ($Attempt = 0; $Attempt -lt 8; $Attempt++) {
                        $G = Invoke-Req -Method 'GET' -Path '/api/config'
                        if ($G.Status -ne 200) { break }
                        $Doc = $G.Text | ConvertFrom-Json
                        if ($null -eq $Doc.settings.loadTest) { $Doc.settings | Add-Member -NotePropertyName loadTest -NotePropertyValue ([PSCustomObject]@{}) -Force }
                        $Doc.settings.loadTest | Add-Member -NotePropertyName $User -NotePropertyValue $Counter -Force
                        $P = Invoke-Req -Method 'POST' -Path '/api/save-config' -Body ($Doc | ConvertTo-Json -Depth 10 -Compress) -Headers @{ 'If-Match' = [string]$G.Headers['ETag'] }
                        if ($P.Status -eq 200) { $Stats.Saves++; $Stats.LastSaved = $Counter; break }
                        if ($P.Status -eq 409) { $Stats.Conflicts++; Start-Sleep -Milliseconds (Get-Random -Minimum 5 -Maximum 60); continue }
                        $Why = ''
                        try { $Why = [string]($P.Text | ConvertFrom-Json).error } catch { $Why = [string]$P.Text }
                        if ($Why.Length -gt 200) { $Why = $Why.Substring(0, 200) }
                        $Stats.Errors.Add("save answered $($P.Status) ($Why; sent $([System.Text.Encoding]::UTF8.GetByteCount(($Doc | ConvertTo-Json -Depth 10 -Compress))) bytes)")
                        break
                    }
                }
                12 { $null = Invoke-Req -Method 'POST' -Path '/api/scan-network' -Body '{"ip":"192.0.2.1"}' }
                13 { $null = Invoke-Req -Method 'GET' -Path '/api/admin/users' }
                14 { $null = Invoke-Req -Method 'GET' -Path '/api/config' -NoSession }
                15 { $null = Invoke-Req -Method 'HEAD' -Path ('/api/snapshot?name=' + [uri]::EscapeDataString($Snaps[0])) -Discard }
            }
        }
        $null = Invoke-Req -Method 'POST' -Path '/api/logout' -Body '{}'
        return $Stats
    }

    $Bag = [System.Collections.Concurrent.ConcurrentBag[string]]::new()
    $Pool = [runspacefactory]::CreateRunspacePool(1, $Users)
    $Pool.Open()
    $Jobs = @()
    $Proc = Get-Process -Id $ServerProc.Id
    $Proc.Refresh(); $Baseline = $Proc.WorkingSet64
    $Peak = $Baseline
    for ($u = 0; $u -lt $Users; $u++) {
        $Ps = [powershell]::Create(); $Ps.RunspacePool = $Pool
        [void]$Ps.AddScript($UserScript).AddArgument($BaseUrl).AddArgument($Creds[$u][0]).AddArgument($Creds[$u][1]).AddArgument($Seconds).AddArgument([string[]]$SnapNames).AddArgument($Bag).AddArgument($u -eq 0)
        $Jobs += [PSCustomObject]@{ PS = $Ps; Handle = $Ps.BeginInvoke(); User = $Creds[$u][0] }
    }
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    while (@($Jobs | Where-Object { -not $_.Handle.IsCompleted }).Count -gt 0) {
        Start-Sleep -Milliseconds 250
        try { $Proc.Refresh(); if ($Proc.WorkingSet64 -gt $Peak) { $Peak = $Proc.WorkingSet64 } } catch {}
        if ($Clock.Elapsed.TotalSeconds -gt ($Seconds + 180)) { $Problems.Add('the users did not finish within 3 minutes of the deadline'); break }
    }
    $UserStats = @{}
    foreach ($J in $Jobs) {
        try { $UserStats[$J.User] = @($J.PS.EndInvoke($J.Handle))[0] } catch { $Problems.Add("user $($J.User) failed: $_") }
        $J.PS.Dispose()
    }
    $Pool.Close(); $Pool.Dispose()

    # ---- results
    $Rows = @($Bag.ToArray() | ForEach-Object { $P = $_ -split '\|'; [PSCustomObject]@{ Name = $P[0]; Status = [int]$P[1]; Ms = [double]$P[2] } })
    $Total = $Rows.Count
    $Five = @($Rows | Where-Object { $_.Status -ge 500 })
    $Dropped = @($Rows | Where-Object { $_.Status -eq 0 })
    $Sorted = @($Rows | Sort-Object -Property Ms)
    function Get-Pct { param($List, [double]$P) if ($List.Count -eq 0) { return 0 } ; $I = [int][math]::Ceiling($P * $List.Count) - 1; if ($I -lt 0) { $I = 0 }; return [math]::Round($List[$I].Ms, 1) }
    $Result.requests = $Total
    $Result.requestsPerSecond = [math]::Round($Total / [math]::Max(1, $Clock.Elapsed.TotalSeconds), 1)
    $Result.p50Ms = Get-Pct $Sorted 0.50
    $Result.p95Ms = Get-Pct $Sorted 0.95
    $Result.p99Ms = Get-Pct $Sorted 0.99
    $Result.status = [ordered]@{}
    foreach ($G in ($Rows | Group-Object -Property Status | Sort-Object -Property Name)) { $Result.status[[string]$G.Name] = $G.Count }
    $PerRoute = @()
    foreach ($G in ($Rows | Group-Object -Property Name | Sort-Object -Property Name)) {
        $S = @($G.Group | Sort-Object -Property Ms)
        $PerRoute += [ordered]@{ route = $G.Name; count = $S.Count; p50 = (Get-Pct $S 0.5); p95 = (Get-Pct $S 0.95); statuses = (($G.Group | Group-Object Status | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join ' ') }
    }
    $Result.routes = $PerRoute
    $Result.serverBaselineMB = [math]::Round($Baseline / 1MB, 1)
    $Result.serverPeakMB = [math]::Round($Peak / 1MB, 1)
    $Saves = 0; $Conflicts = 0; $Busy = 0
    foreach ($K in $UserStats.Keys) { $S = $UserStats[$K]; if ($S) { $Saves += $S.Saves; $Conflicts += $S.Conflicts; $Busy += $S.Busy; foreach ($E in @($S.Errors)) { $Problems.Add("$K : $E") } } }
    $Result.saves = $Saves; $Result.conflicts409 = $Conflicts; $Result.retried429 = $Busy

    $Result.checks.no5xx = ($Five.Count -eq 0)
    if ($Five.Count -gt 0) { $Problems.Add("$($Five.Count) 5xx answers: " + (($Five | Select-Object -First 5 | ForEach-Object { "$($_.Name)=$($_.Status)" }) -join ', ')) }
    $Result.checks.noDroppedConnections = ($Dropped.Count -eq 0)
    if ($Dropped.Count -gt 0) { $Problems.Add("$($Dropped.Count) requests got no answer") }

    # Configuration.json intact, and every user's last successful save is in it (no lost update).
    $Cfg = $null
    try { $Cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json } catch { $Problems.Add("Configuration.json is not valid JSON: $_") }
    $Lost = @()
    if ($Cfg) {
        foreach ($K in $UserStats.Keys) {
            $S = $UserStats[$K]
            if (-not $S -or $null -eq $S.LastSaved) { continue }
            $Have = $null
            $Prop = $Cfg.settings.loadTest.PSObject.Properties[$K]
            if ($Prop) { $Have = [int]$Prop.Value }
            if ($Have -ne [int]$S.LastSaved) { $Lost += "$K saved $($S.LastSaved), file has $Have" }
        }
    }
    $Result.checks.configValid = ($null -ne $Cfg)
    $Result.checks.noLostUpdates = ($null -ne $Cfg -and $Lost.Count -eq 0 -and $Saves -gt 0)
    foreach ($L in $Lost) { $Problems.Add("lost update: $L") }
    if ($Saves -eq 0) { $Problems.Add('no settings save succeeded') }
    $SaveAnswers = @($Rows | Where-Object { $_.Name -eq 'POST /api/save-config' })
    $Result.checks.savesAppliedOr409 = (@($SaveAnswers | Where-Object { @(200, 409) -notcontains $_.Status }).Count -eq 0)
    if (-not $Result.checks.savesAppliedOr409) {
        $Problems.Add('a settings save answered something other than 200 or 409')
        # What the server saw (its own debug log line for a refused save).
        try {
            $Dbg = @(Get-Content -LiteralPath (Join-Path $Root 'Mapper_Debug.log') -ErrorAction Stop | Where-Object { $_ -match 'SAVE-CONFIG' } | Select-Object -Last 3)
            foreach ($D in $Dbg) { $Problems.Add("server: $D") }
        } catch {}
    }

    $Acc = $null
    try { $Acc = Get-Content -LiteralPath $AccountsPath -Raw | ConvertFrom-Json } catch { $Problems.Add("Accounts.json is not valid JSON: $_") }
    $Result.checks.accountsValid = ($null -ne $Acc -and @($Acc.accounts).Count -eq $Users)
    $AuditLines = @(Get-Content -LiteralPath (Join-Path $Root 'Audit.log') -ErrorAction SilentlyContinue)
    $BadAudit = @($AuditLines | Where-Object { $_ -notmatch '^\d{4}-\d\d-\d\dT[0-9:.]+Z user=\S+ ip=\S+ event=\S+' -and $_ -notmatch '^=== ' })
    $SavedLines = @($AuditLines | Where-Object { $_ -match ' event=settings\.saved' }).Count
    $Result.checks.auditIntact = ($AuditLines.Count -gt 0 -and $BadAudit.Count -eq 0 -and $SavedLines -eq $Saves)
    if (-not $Result.checks.auditIntact) { $Problems.Add("Audit.log: $($BadAudit.Count) malformed line(s); $SavedLines settings.saved lines for $Saves saves") }
    $AuditText = $AuditLines -join "`n"
    $Leaked = @($Creds | Where-Object { $AuditText.Contains($_[1]) })
    $Result.checks.auditHasNoPasswords = ($Leaked.Count -eq 0)

    # Memory: streaming, so N users downloading a large snapshot must not hold N copies.
    $Bound = $Baseline + 400MB + (2 * ($SnapBytes / [math]::Max(1, $SnapNames.Count)))
    $Result.memoryBoundMB = [math]::Round($Bound / 1MB, 1)
    $Result.checks.memoryBounded = ($Peak -le $Bound)
    if (-not $Result.checks.memoryBounded) { $Problems.Add("server memory peaked at $([math]::Round($Peak / 1MB)) MB (bound $([math]::Round($Bound / 1MB)) MB)") }
    $Result.checks.serverStillUp = (-not $ServerProc.HasExited)

    Write-Host ''
    Write-Host ("{0,-34} {1,7} {2,8} {3,8}  {4}" -f 'route', 'count', 'p50 ms', 'p95 ms', 'statuses') -ForegroundColor Cyan
    foreach ($P in $PerRoute) { Write-Host ("{0,-34} {1,7} {2,8} {3,8}  {4}" -f $P.route, $P.count, $P.p50, $P.p95, $P.statuses) }
    Write-Host ''
    Write-Host ("{0} requests in {1:N1} s ({2}/s) from {3} users; p50 {4} ms, p95 {5} ms, p99 {6} ms" -f $Total, $Clock.Elapsed.TotalSeconds, $Result.requestsPerSecond, $Users, $Result.p50Ms, $Result.p95Ms, $Result.p99Ms) -ForegroundColor Cyan
    Write-Host ("settings saves: {0} applied, {1} answered 409 and retried; 429 retries: {2}" -f $Saves, $Conflicts, $Busy) -ForegroundColor Cyan
    Write-Host ("server memory: {0} MB before, {1} MB peak (bound {2} MB); snapshots {3:N1} MB" -f $Result.serverBaselineMB, $Result.serverPeakMB, $Result.memoryBoundMB, ($SnapBytes / 1MB)) -ForegroundColor Cyan
} catch {
    $Problems.Add("load test error: $_")
} finally {
    if ($ServerProc -and -not $ServerProc.HasExited) { try { Stop-Process -Id $ServerProc.Id -Force; $ServerProc.WaitForExit(10000) | Out-Null } catch {} }
    if ($Https -and $CertThumb) {
        try { & $Engine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $ProjectRoot 'Enable-MapperRemoteAccess.ps1') -Port $Port -Remove -NoFirewall 2>&1 | Out-Null } catch {}
        foreach ($StoreName in @('Root', 'My')) {
            try {
                $St = New-Object System.Security.Cryptography.X509Certificates.X509Store ($StoreName, 'LocalMachine')
                $St.Open('ReadWrite')
                try { foreach ($C in @($St.Certificates | Where-Object { $_.Thumbprint -eq $CertThumb })) { $St.Remove($C) } } finally { $St.Close() }
            } catch {}
        }
    }
    if (-not $KeepTemp) { Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue }
}

foreach ($K in @($Result.checks.Keys)) { if (-not $Result.checks[$K]) { if (-not ($Problems | Where-Object { $_ -match [regex]::Escape($K) })) { $Problems.Add("check failed: $K") } } }
$Result.problems = @($Problems | Select-Object -First 40)
$Result.ok = ($Problems.Count -eq 0 -and $Result.checks.Count -gt 0)
if ($ResultPath) { $Result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ResultPath -Encoding utf8 }
if ($Result.ok) { Write-Host 'LOAD TEST PASSED' -ForegroundColor Green; exit 0 }
Write-Host 'LOAD TEST FAILED' -ForegroundColor Red
foreach ($P in $Result.problems) { Write-Host "  - $P" -ForegroundColor Red }
exit 1

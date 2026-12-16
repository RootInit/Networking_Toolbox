# The viewer's Change history (web-src/changes.js): the change reports the crawls and the quick checks
# write into Network_Maps (ChangeReport_<time>.json, ChangeReport_<time>_quick.json - lib\ChangeReport.ps1,
# lib\QuickCheck.ps1), served read-only. Dot-sourced by WebServer.ps1; Invoke-MapperChangesRoute runs
# after the request gate (loopback, Host, session token, body cap) like every other route.
#
#   GET /api/changes?since=<iso>&limit=N   the reports, newest first, with their summary fields
#   GET /api/changes/latest-stamp          the newest report's name and time only (a directory
#                                          listing, no file is read): the viewer polls it every 15 s
#   GET /api/changes/<name>                one report, verbatim; <name> must be a ChangeReport_*.json
#                                          name, so no path can be named
#   GET /api/changes/batch?names=a,b,..    up to $script:MapperChangesBatchMax reports in one reply:
#                                          { reports: { <name>: <report> }, missing: [..], unreadable: [..],
#                                          remaining: [..] } - remaining: asked for but over the size cap,
#                                          to be asked for again
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&. ASCII only.

# The whole name: no directory part, no other extension. \z, not $, which also matches before a newline.
$script:MapperChangeReportNamePattern = '^ChangeReport_(?<stamp>\d{4}-\d{2}-\d{2}_\d{6})(?<quick>_quick)?\.json\z'
$script:MapperChangesDefaultLimit = 50
$script:MapperChangesMaxLimit = 500
$script:MapperChangesBatchMax = 50
$script:MapperChangesBatchMaxBytes = 32MB
# Summaries of reports already read, by name; a report is never rewritten, so size and time key it.
$script:MapperChangeSummaryCache = @{}

function Test-MapperChangeReportName {
    param([AllowNull()][string]$Name)
    if ([string]::IsNullOrEmpty($Name) -or $Name.Length -gt 64) { return $false }
    return ($Name -cmatch $script:MapperChangeReportNamePattern)
}

# The report's time (from its name, which carries the snapshot's local time) as a UTC DateTime, or $null.
function Get-MapperChangeReportTime {
    param([string]$Name)
    $M = [regex]::Match($Name, $script:MapperChangeReportNamePattern)
    if (-not $M.Success) { return $null }
    $Parsed = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($M.Groups['stamp'].Value, 'yyyy-MM-dd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$Parsed)) { return $null }
    return $Parsed.ToUniversalTime()
}

function ConvertTo-MapperChangeIsoTime {
    param([datetime]$Time)
    return $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
}

# The change report files of -SnapshotDir, newest first: @{ Name; Time (UTC); Quick; File }. Nothing
# is read but the directory.
function Get-MapperChangeReportList {
    param([Parameter(Mandatory = $true)][string]$SnapshotDir)
    if (-not (Test-Path -LiteralPath $SnapshotDir -PathType Container)) { return @() }
    $Rows = foreach ($F in @(Get-ChildItem -LiteralPath $SnapshotDir -File -Filter 'ChangeReport_*.json' -ErrorAction SilentlyContinue)) {
        if (-not (Test-MapperChangeReportName $F.Name)) { continue }
        $T = Get-MapperChangeReportTime $F.Name
        if ($null -eq $T) { continue }
        [PSCustomObject]@{ Name = $F.Name; Time = $T; Quick = $F.Name.EndsWith('_quick.json'); File = $F }
    }
    return @($Rows | Sort-Object -Property @{ Expression = 'Time'; Descending = $true }, @{ Expression = 'Name'; Descending = $true })
}

function Get-MapperChangeField {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    $P = $Object.PSObject.Properties[$Name]
    if ($P) { return $P.Value }
    return $null
}

# One list row: name, time, mode, severity counts, headline. A report that cannot be read is listed
# with readable = $false rather than dropped, so a damaged file is visible.
function Get-MapperChangeReportSummary {
    param([Parameter(Mandatory = $true)]$Entry)
    $Key = "$($Entry.Name)|$($Entry.File.Length)|$($Entry.File.LastWriteTimeUtc.Ticks)"
    if ($script:MapperChangeSummaryCache.ContainsKey($Key)) { return $script:MapperChangeSummaryCache[$Key] }
    $Mode = 'crawl'
    if ($Entry.Quick) { $Mode = 'quick' }
    $Row = [ordered]@{ name = $Entry.Name; time = (ConvertTo-MapperChangeIsoTime $Entry.Time); mode = $Mode; readable = $true
        counts = [ordered]@{ error = 0; warning = 0; info = 0 }; highestSeverity = 'none'; changeCount = 0; headline = '' }
    try {
        $Text = [System.IO.File]::ReadAllText($Entry.File.FullName, [System.Text.Encoding]::UTF8)
        $J = $Text | ConvertFrom-Json
        $C = Get-MapperChangeField $J 'counts'
        $Row.counts.error = [int](Get-MapperChangeField $C 'problemsError')
        $Row.counts.warning = [int](Get-MapperChangeField $C 'problemsWarning')
        $Row.counts.info = [int](Get-MapperChangeField $C 'problemsInfo')
        $H = [string](Get-MapperChangeField $J 'highestSeverity')
        if (@('error', 'warning', 'info', 'none') -contains $H) { $Row.highestSeverity = $H }
        $Row.changeCount = [int](Get-MapperChangeField $J 'changeCount')
        $Row.headline = [string](Get-MapperChangeField $J 'headline')
        $M = [string](Get-MapperChangeField $J 'mode')
        if ($M -eq 'quick' -or $M -eq 'crawl') { $Row.mode = $M }
    } catch {
        $Row.readable = $false
        $Row.headline = 'This report could not be read (the file is damaged or was cut short).'
    }
    if ($script:MapperChangeSummaryCache.Count -gt 2000) { $script:MapperChangeSummaryCache.Clear() }
    $script:MapperChangeSummaryCache[$Key] = $Row
    return $Row
}

# GET /api/changes. -Since: an ISO time; only reports after it are listed. -Limit: 1..MaxLimit.
# Returns @{ Status; Body }.
function Get-MapperChangesResponse {
    param([Parameter(Mandatory = $true)][string]$SnapshotDir, [AllowNull()][string]$Since, [AllowNull()][string]$Limit)
    $N = $script:MapperChangesDefaultLimit
    if (-not [string]::IsNullOrEmpty($Limit)) {
        $Parsed = 0
        if (-not [int]::TryParse($Limit, [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$Parsed) -or $Parsed -lt 1) {
            return @{ Status = 400; Body = @{ error = "limit must be a whole number from 1 to $($script:MapperChangesMaxLimit)." } }
        }
        $N = [math]::Min($Parsed, $script:MapperChangesMaxLimit)
    }
    $After = $null
    if (-not [string]::IsNullOrEmpty($Since)) {
        $T = [datetime]::MinValue
        if (-not [datetime]::TryParse($Since, [System.Globalization.CultureInfo]::InvariantCulture, ([System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal), [ref]$T)) {
            return @{ Status = 400; Body = @{ error = 'since must be a time like 2026-12-15T14:05:00Z.' } }
        }
        $After = $T
    }
    $All = @(Get-MapperChangeReportList -SnapshotDir $SnapshotDir)
    $Matching = @($All | Where-Object { $null -eq $After -or $_.Time -gt $After })
    $Rows = @($Matching | Select-Object -First $N | ForEach-Object { Get-MapperChangeReportSummary -Entry $_ })
    $Latest = $null
    if ($All.Count -gt 0) { $Latest = @{ name = $All[0].Name; time = (ConvertTo-MapperChangeIsoTime $All[0].Time) } }
    return @{ Status = 200; Body = @{ reports = $Rows; total = $Matching.Count; latest = $Latest } }
}

# GET /api/changes/latest-stamp: a directory listing, nothing read.
function Get-MapperChangesLatestResponse {
    param([Parameter(Mandatory = $true)][string]$SnapshotDir)
    $All = @(Get-MapperChangeReportList -SnapshotDir $SnapshotDir)
    if ($All.Count -eq 0) { return @{ Status = 200; Body = @{ name = $null; time = $null; count = 0 } } }
    return @{ Status = 200; Body = @{ name = $All[0].Name; time = (ConvertTo-MapperChangeIsoTime $All[0].Time); count = $All.Count } }
}

# GET /api/changes/batch. The reports are copied into the reply as they are on disk (nothing is parsed);
# one that does not look like a whole JSON object (cut short) is listed as unreadable instead.
# Returns @{ Status; Body } for an error, else @{ Status = 200; Json }.
function Get-MapperChangesBatchResponse {
    param([Parameter(Mandatory = $true)][string]$SnapshotDir, [AllowNull()][string]$Names)
    $List = [System.Collections.Generic.List[string]]::new()
    foreach ($N in @(([string]$Names) -split ',')) {
        $N = $N.Trim()
        if (-not $N -or $List.Contains($N)) { continue }
        if (-not (Test-MapperChangeReportName $N)) {
            return @{ Status = 400; Body = @{ error = 'names must be change report names (ChangeReport_<date>_<time>.json or ChangeReport_<date>_<time>_quick.json), separated by commas.' } }
        }
        $List.Add($N)
    }
    if ($List.Count -eq 0) { return @{ Status = 400; Body = @{ error = 'Say which reports: ?names=<name>,<name>,...' } } }
    if ($List.Count -gt $script:MapperChangesBatchMax) { return @{ Status = 400; Body = @{ error = "At most $($script:MapperChangesBatchMax) reports per request." } } }
    $Sb = [System.Text.StringBuilder]::new()
    [void]$Sb.Append('{"reports":{')
    $Missing = [System.Collections.Generic.List[string]]::new()
    $Unreadable = [System.Collections.Generic.List[string]]::new()
    $Remaining = [System.Collections.Generic.List[string]]::new()
    $Bytes = 0
    $First = $true
    foreach ($N in $List) {
        if ($Remaining.Count -gt 0) { $Remaining.Add($N); continue }
        $Full = Join-Path $SnapshotDir $N
        if (-not (Test-Path -LiteralPath $Full -PathType Leaf)) { $Missing.Add($N); continue }
        $Text = $null
        try { $Text = [System.IO.File]::ReadAllText($Full, [System.Text.Encoding]::UTF8).Trim() } catch { $Unreadable.Add($N); continue }
        if (-not $Text.StartsWith('{') -or -not $Text.EndsWith('}')) { $Unreadable.Add($N); continue }
        if (-not $First -and $Bytes + $Text.Length -gt $script:MapperChangesBatchMaxBytes) { $Remaining.Add($N); continue }
        if (-not $First) { [void]$Sb.Append(',') }
        $First = $false
        $Bytes += $Text.Length
        # A validated name is letters, digits, '_', '-' and '.': nothing in it needs escaping.
        [void]$Sb.Append('"').Append($N).Append('":').Append($Text)
    }
    $Arr = { param($L) if ($L.Count -eq 0) { return '[]' } return '["' + ($L -join '","') + '"]' }
    [void]$Sb.Append('},"missing":').Append((& $Arr $Missing)).Append(',"unreadable":').Append((& $Arr $Unreadable))
    [void]$Sb.Append(',"remaining":').Append((& $Arr $Remaining)).Append('}')
    return @{ Status = 200; Json = $Sb.ToString() }
}

# Answers /api/changes, /api/changes/latest-stamp, /api/changes/batch and /api/changes/<name>; $false
# for any other path.
function Invoke-MapperChangesRoute {
    param($Request, $Response, [int]$Port, [Parameter(Mandatory = $true)][string]$SnapshotDir)
    $Path = [string]$Request.Url.AbsolutePath
    $Prefix = '/api/changes/'
    if ($Path -ne '/api/changes' -and -not $Path.StartsWith($Prefix, [StringComparison]::Ordinal)) { return $false }
    if ([string]$Request.HttpMethod -cne 'GET') {
        try { $Response.Headers.Add('Allow', 'GET') } catch {}
        Send-WebJson -Response $Response -StatusCode 405 -Object @{ error = "$Path accepts GET only." }
        return $true
    }
    if (-not (Test-SameOriginRequest -Request $Request -Port $Port)) {
        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = $script:MapperCrossOriginError }
        return $true
    }
    if ($Path -eq '/api/changes') {
        $R = Get-MapperChangesResponse -SnapshotDir $SnapshotDir -Since (Get-QueryParam -Query $Request.Url.Query -Name 'since') -Limit (Get-QueryParam -Query $Request.Url.Query -Name 'limit')
        Send-WebJson -Response $Response -StatusCode $R.Status -Object $R.Body
        return $true
    }
    $Name = $Path.Substring($Prefix.Length)
    if ($Name -eq 'batch') {
        $R = Get-MapperChangesBatchResponse -SnapshotDir $SnapshotDir -Names (Get-QueryParam -Query $Request.Url.Query -Name 'names')
        if ($R.Status -ne 200) { Send-WebJson -Response $Response -StatusCode $R.Status -Object $R.Body }
        else { Send-WebResponse -Response $Response -StatusCode 200 -Bytes ([System.Text.Encoding]::UTF8.GetBytes($R.Json)) -ContentType 'application/json; charset=utf-8' }
        return $true
    }
    if ($Name -eq 'latest-stamp') {
        $R = Get-MapperChangesLatestResponse -SnapshotDir $SnapshotDir
        Send-WebJson -Response $Response -StatusCode $R.Status -Object $R.Body
        return $true
    }
    if (-not (Test-MapperChangeReportName $Name)) {
        Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = 'Not a change report name (expected ChangeReport_<date>_<time>.json or ChangeReport_<date>_<time>_quick.json).' }
        return $true
    }
    $Full = Join-Path $SnapshotDir $Name
    if (-not (Test-Path -LiteralPath $Full -PathType Leaf)) {
        Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "Change report $Name is not in the snapshot folder (the newest 100 quick-check reports are kept). Reload the Change history." }
        return $true
    }
    try {
        Send-WebResponse -Response $Response -StatusCode 200 -Bytes ([System.IO.File]::ReadAllBytes($Full)) -ContentType 'application/json; charset=utf-8'
    } catch {
        if ($script:WebResponseStarted) { Write-MapperDebugLog "GET-CHANGE ABORTED [$Name] Client disconnected mid-response: $_"; return $true }
        Write-MapperDebugLog "GET-CHANGE ERROR [$Name] $_"
        Send-WebJson -Response $Response -StatusCode 500 -Object @{ error = "Could not read change report $($Name): $_" }
    }
    return $true
}

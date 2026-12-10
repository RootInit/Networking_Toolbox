<#
.SYNOPSIS
    Writes a JSON diagnostics dump (and/or the AI agent context file) from PS_NetworkMapper snapshots.

.DESCRIPTION
    Workflow: an AI agent reads AgentContext.md (written after each scan by
    Start-NetworkMapper.ps1 -AgentContext, or by this script with -Context), gives the operator ONE
    command line for this script, and the operator hands the resulting dump file back to the agent.

    Reads the newest Network_Maps\NetworkMap_*.json(.enc) unless -Snapshot is given. Encrypted
    snapshots prompt once for the password (or take -Password as a SecureString). Configuration.json
    is read for device locations only - credentials are never read into the output, and switch
    config secrets are always redacted.

.EXAMPLE
    .\Export-NetworkDiagnostics.ps1 -Device uw-lan-acc01 -Find printer -Gateway
.EXAMPLE
    .\Export-NetworkDiagnostics.ps1 -Mac aa:bb:cc:dd:ee:ff -Gateway
.EXAMPLE
    .\Export-NetworkDiagnostics.ps1 -From uw-lan-acc01 -To uw-cse-acc01 -Vlan VLAN_PRINTERS
.EXAMPLE
    .\Export-NetworkDiagnostics.ps1 -Context
#>
[CmdletBinding()]
param(
    # Switch(es) to dump in full: exact name/IP/serial, short name, substring, or wildcard.
    [string[]]$Device,
    # Ports on the selected device(s): ge-0/0/12, ge-0/0/12.0, wildcard, or a trailing 0/0/12.
    [string[]]$Port,
    # Client MAC(s) in any common format, or a 6-10 hex digit prefix.
    [string[]]$Mac,
    [string[]]$IP,
    # VLAN name(s) or tag(s).
    [string[]]$Vlan,
    # Path endpoints: a device, a client MAC, or an IP.
    [string]$From,
    [string]$To,
    # Trace from the selected device/client (or -From) toward its default gateway.
    [switch]$Gateway,
    # Text search; "printer" also matches printer vendors / printer-ish VLAN and port names.
    [string[]]$Find,
    # Snapshots to include in history, counting the selected one. 1 disables history.
    [ValidateRange(1, 50)][int]$Snapshots = 3,
    # A specific snapshot (file name in -SnapshotDir, or a path). Default: the newest.
    [string]$Snapshot,
    [ValidateSet('Auto', 'Summary', 'Full')][string]$Detail = 'Auto',
    [ValidateSet('None', 'Relevant', 'Full')][string]$Config = 'Relevant',
    [string]$SnapshotDir,
    # Configuration.json(.enc) for device locations. Default: next to this script (.enc preferred).
    [string]$ConfigFile,
    [string]$OutFile,
    # Write the AI agent context file (markdown) from the selected snapshot.
    [switch]$Context,
    [string]$ContextPath,
    # Non-interactive use; prompted for when an encrypted file needs it and this is omitted.
    [System.Security.SecureString]$Password
)

$ErrorActionPreference = 'Stop'
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { $PWD.Path }
. (Join-Path $ScriptDir 'lib\AgentExport.ps1')

if (-not $SnapshotDir) { $SnapshotDir = Join-Path $ScriptDir 'Network_Maps' }
if (-not $ConfigFile) {
    $Enc = Join-Path $ScriptDir 'Configuration.json.enc'
    $Plain = Join-Path $ScriptDir 'Configuration.json'
    if (Test-Path -LiteralPath $Enc) { $ConfigFile = $Enc } elseif (Test-Path -LiteralPath $Plain) { $ConfigFile = $Plain }
}

# One prompt per run, shared by every encrypted file it touches.
$script:CachedPassword = $null
$GetPassword = {
    if ($null -ne $script:CachedPassword) { return $script:CachedPassword }
    $Secure = $Password
    if (-not $Secure) {
        Assert-TopologyCryptoRuntime
        $Secure = Read-Host -Prompt 'Enter encryption password' -AsSecureString
    }
    $PlainText = ConvertFrom-AgentSecureString $Secure
    if ([string]::IsNullOrEmpty($PlainText)) { throw 'Password cannot be empty.' }
    $script:CachedPassword = $PlainText
    return $PlainText
}

# --- pick the snapshot
$AllSnapshots = @(Get-AgentSnapshotFiles -SnapshotDir $SnapshotDir)
$Chosen = $null
if ($Snapshot) {
    if (Test-Path -LiteralPath $Snapshot -PathType Leaf) { $Chosen = Get-Item -LiteralPath $Snapshot }
    else {
        $Chosen = $AllSnapshots | Where-Object { $_.Name -eq $Snapshot -or $_.Name -like "*$Snapshot*" } | Select-Object -First 1
    }
    if (-not $Chosen) { throw "Snapshot '$Snapshot' not found (looked in $SnapshotDir)." }
} else {
    if ($AllSnapshots.Count -eq 0) { throw "No NetworkMap_*.json(.enc) snapshots in $SnapshotDir. Run a scan first, or pass -SnapshotDir." }
    $Chosen = $AllSnapshots[0]
}
# Older = everything after the chosen one in newest-first order (a -Snapshot path outside the
# folder has no history).
$Names = @($AllSnapshots | ForEach-Object { $_.FullName })
$Pos = [array]::IndexOf($Names, $Chosen.FullName)
$Older = if ($Pos -ge 0) { @($AllSnapshots | Select-Object -Skip ($Pos + 1)) } else { @() }

Write-Host "Reading snapshot $($Chosen.Name) ..." -ForegroundColor Cyan
$Current = Read-AgentSnapshotFile -Path $Chosen.FullName -GetPassword $GetPassword

$Locations = @()
if ($ConfigFile -and (Test-Path -LiteralPath $ConfigFile)) {
    try { $Locations = Read-AgentConfigLocations -Path $ConfigFile -GetPassword $GetPassword }
    catch { Write-Warning "Device locations unavailable (could not read $ConfigFile): $_" }
}

$HasQuery = $Device -or $Port -or $Mac -or $IP -or $Vlan -or $From -or $To -or $Gateway -or $Find

if ($Context) {
    if (-not $ContextPath) { $ContextPath = Join-Path $ScriptDir 'AgentContext.md' }
    $Written = Write-AgentContextFile -Topology $Current.Topology -SnapshotFile $Chosen.FullName -ScanTimestamp $Current.ScanTimestamp -Locations $Locations -Path $ContextPath -SnapshotDir $SnapshotDir
    $Size = (Get-Item -LiteralPath $Written).Length
    Write-Host "Agent context written: $Written ($([math]::Round($Size / 1KB, 1)) KB)" -ForegroundColor Green
    if (-not $HasQuery) { return }
}

$Index = New-AgentFleetIndex -Topology $Current.Topology -Locations $Locations

$StatusCounts = [ordered]@{}
foreach ($D in $Index.Devices) { $S = [string]$D.Node.ScanStatus; if (-not $S) { $S = 'Unknown' }; if ($StatusCounts.Contains($S)) { $StatusCounts[$S]++ } else { $StatusCounts[$S] = 1 } }
$SnapshotInfo = [ordered]@{
    file = $Chosen.Name; encrypted = $Current.Encrypted; scanTimestamp = $Current.ScanTimestamp
    deviceCount = $Index.Devices.Count; scanStatusCounts = $StatusCounts; lldpLinks = $Index.Links.Count
    locationsLoaded = @($Locations).Count
    newerSnapshotsExist = ($Pos -gt 0)
}

$Echo = [ordered]@{}
foreach ($K in @('Device', 'Port', 'Mac', 'IP', 'Vlan', 'From', 'To', 'Gateway', 'Find', 'Snapshots', 'Snapshot', 'Detail', 'Config')) {
    $V = Get-Variable -Name $K -ValueOnly
    if ($PSBoundParameters.ContainsKey($K)) { if ($V -is [switch]) { $Echo[$K] = [bool]$V } else { $Echo[$K] = $V } }
}
$Echo['Detail'] = $Detail; $Echo['Config'] = $Config; $Echo['Snapshots'] = $Snapshots

Write-Host "Building diagnostics ..." -ForegroundColor Cyan
$Result = New-AgentDiagnosticsDump -Index $Index -SnapshotInfo $SnapshotInfo -Device $Device -Port $Port -Mac $Mac -IP $IP -Vlan $Vlan `
    -From $From -To $To -Gateway:$Gateway -Find $Find -Detail $Detail -Config $Config -QueryEcho $Echo
$Dump = $Result.Dump

if ($Snapshots -gt 1 -and $Result.HistoryTargets.Count -gt 0) {
    $HistFiles = @($Older | Select-Object -First ($Snapshots - 1))
    if ($HistFiles.Count -gt 0) {
        Write-Host "Comparing with $($HistFiles.Count) older snapshot(s) ..." -ForegroundColor Cyan
        $Reader = { param($File) Read-AgentSnapshotFile -Path $File.FullName -GetPassword $GetPassword }
        $Hist = Get-AgentHistory -Targets $Result.HistoryTargets -Files $HistFiles -ReadSnapshot $Reader -Current @{ Label = $Chosen.Name; ScanTimestamp = $Current.ScanTimestamp; Topology = $Current.Topology }
        Add-AgentHistoryToDump -Dump $Dump -History $Hist
    }
}

if (-not $OutFile) {
    $DumpDir = Join-Path $ScriptDir 'AgentDumps'
    if (-not (Test-Path -LiteralPath $DumpDir)) { New-Item -ItemType Directory -Path $DumpDir -Force | Out-Null }
    $OutFile = Join-Path $DumpDir ("dump_{0}.json" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
} else {
    $OutDir = Split-Path -Parent $OutFile
    if ($OutDir -and -not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
}
$Json = ConvertTo-AgentJson $Dump
Set-FileContentAtomic -DestinationPath $OutFile -Content $Json -Encoding utf8
$Full = (Resolve-Path -LiteralPath $OutFile).Path
$Size = (Get-Item -LiteralPath $Full).Length

foreach ($W in $Dump.query.warnings) { Write-Warning $W }
$C = $Dump.findings.counts
Write-Host ("Findings: {0} high, {1} medium, {2} info; {3} device section(s), {4} path(s)." -f $C.high, $C.medium, $C.info, @($Dump.devices).Count, @($Dump.paths).Count) -ForegroundColor White
Write-Host "Diagnostics dump written ($([math]::Round($Size / 1KB, 1)) KB). Give this file to the AI agent:" -ForegroundColor Green
Write-Host $Full

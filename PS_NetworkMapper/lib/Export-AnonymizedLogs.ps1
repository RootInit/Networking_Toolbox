<#
.SYNOPSIS
    Writes anonymized copies of PS_NetworkMapper's logs to a zip you can share (an AI assistant, a
    forum, a vendor ticket), for use when the server is not running. The running server's console
    has the same thing as the `anonymize` command.

.DESCRIPTION
    Host names, IPs, MACs, serial numbers, user names, port/LLDP descriptions and locations become
    consistent pseudonyms (sw-0001, 198.18.4.17, aa:bb:cc:00:00:2a, SERIAL-0003, USER-0002,
    DESC-0011, LOC-0001); secrets are removed. The newest snapshot seeds the known names, so a bare
    switch name in an error message is caught too. A leak check scans the result and nothing is
    written if it finds anything (unless -Force).

    The pseudonym -> real map is written separately (AnonymizedLogs\map_<time>.json, encrypted when
    a password was entered). Never upload the map.

.EXAMPLE
    .\Export-AnonymizedLogs.ps1
    .\Export-AnonymizedLogs.ps1 -Since 24h
    .\Export-AnonymizedLogs.ps1 -Path ..\RawDumps -Last 5 -DropOui
    .\Export-AnonymizedLogs.ps1 -Path ..\Mapper_Debug.log,..\ChangeLog -OutFile C:\Temp\share.zip
#>
[CmdletBinding()]
param(
    # Files or folders. Default: Mapper_Debug.log, Network_Maps\ScanNetwork_Debug.log, RawDumps\,
    # Network_Maps\RawDumps\, ChangeLog\ and the newest AgentDumps\ file.
    [string[]]$Path,
    # Only files written since then, and only log lines stamped since then: 24h, 7d, 90m or a date.
    [string]$Since,
    # Only the newest N files of each folder.
    [ValidateRange(0, 100000)][int]$Last = 0,
    # A .zip (default AnonymizedLogs\anon_<time>.zip) or a folder.
    [string]$OutFile,
    # Keep the MAC vendor prefix (default). -KeepOui:$false or -DropOui replaces it too.
    [switch]$KeepOui = $true,
    [switch]$DropOui,
    # VLAN names are kept by default; they are usually generic and help debugging.
    [switch]$AnonymizeVlanNames,
    # Don't read the newest snapshot / configuration for known names.
    [switch]$NoSeed,
    # Write the export even when the leak check finds something (review it yourself first).
    [switch]$Force,
    [string]$SnapshotDir,
    [string]$ConfigFile,
    [string]$MapFile,
    # Never prompt for the encryption password (skip seeding from encrypted files instead).
    [switch]$NoPrompt
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'AgentExport.ps1')

$ProjectRoot = Split-Path -Parent $PSScriptRoot
if (-not $ConfigFile -and -not $NoSeed) {
    foreach ($Candidate in @('Configuration.json.enc', 'Configuration.json')) {
        $C = Join-Path $ProjectRoot $Candidate
        if (Test-Path -LiteralPath $C) { $ConfigFile = $C; break }
    }
}

$ExportArgs = @{
    ProjectRoot = $ProjectRoot; Last = $Last; KeepOui = ([bool]$KeepOui -and -not $DropOui)
    AnonymizeVlanNames = $AnonymizeVlanNames; NoSeed = $NoSeed; Force = $Force; NoPrompt = $NoPrompt
}
if ($Path) { $ExportArgs.Path = $Path }
if ($Since) { $ExportArgs.Since = $Since }
if ($OutFile) { $ExportArgs.OutFile = $OutFile }
if ($SnapshotDir) { $ExportArgs.SnapshotDir = $SnapshotDir }
if ($ConfigFile) { $ExportArgs.ConfigFile = $ConfigFile }
if ($MapFile) { $ExportArgs.MapFile = $MapFile }

$Result = Invoke-LogAnonymizerExport @ExportArgs
if (-not $Result.Ok) {
    Write-Host "Error: $($Result.Error)" -ForegroundColor Red
    exit 1
}

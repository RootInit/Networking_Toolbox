<#
.SYNOPSIS
    Builds the runtime-only release zip (PS_NetworkMapper-<version>.zip) and checks it.

.DESCRIPTION
    A release ships what an operator runs, nothing else: Start-NetworkMapper.ps1,
    Enable-MapperRemoteAccess.ps1 (the one-time admin set-up for -Remote HTTPS),
    Register-MapperSchedule.ps1 (the scheduled-task helper for unattended crawls), the standalone
    Anonymize-Log.ps1, Update-Basemap.ps1 (the offline basemap download), README.md, and lib\ (every *.ps1, the built Network_Visualizer.html, and the
    vendored SSH.NET DLLs and licenses under lib\vendor\).
    web-src\, tools\, docs\ and the test suites stay in the repository.

    Checks before the zip is written, any one of which stops the build:
      - every runtime file exists (lib\Network_Visualizer.html must be built and committed);
      - every .ps1 in the package parses without errors;
      - every lib\*.ps1 that a packaged script dot-sources by name is in the package;
      - all packaged .ps1 files are ASCII (Windows PowerShell 5.1 reads BOM-less files as ANSI).

    The zip is written with forward-slash entry names through System.IO.Compression, not
    Compress-Archive: Windows PowerShell 5.1's Compress-Archive stores backslashes, which other
    unzip tools turn into file names containing "\" instead of folders.

.PARAMETER Version
    The release version, e.g. v0.2. Used only in the zip's file name.

.PARAMETER OutDir
    Where to write the zip. Default: <repo>\PS_NetworkMapper\dist (git-ignored).

.EXAMPLE
    .\tools\Build-Release.ps1 -Version v0.2
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^v\d+\.\d+(\.\d+)?$')]
    [string]$Version,
    [string]$OutDir
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot   # tools\ -> PS_NetworkMapper\
if (-not $OutDir) { $OutDir = Join-Path $Root 'dist' }
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
$OutDir = (Resolve-Path -LiteralPath $OutDir).ProviderPath

# ---- the file list: relative paths inside PS_NetworkMapper\
$Files = [System.Collections.Generic.List[string]]::new()
foreach ($Top in @('README.md', 'Start-NetworkMapper.ps1', 'Enable-MapperRemoteAccess.ps1', 'Register-MapperSchedule.ps1', 'Anonymize-Log.ps1', 'Update-Basemap.ps1')) { $Files.Add($Top) }
$Files.Add('lib/Network_Visualizer.html')
foreach ($Lib in (Get-ChildItem -LiteralPath (Join-Path $Root 'lib') -Filter '*.ps1' -File | Sort-Object Name)) {
    $Files.Add('lib/' + $Lib.Name)
}
# Vendored third-party binaries (lib\vendor\sshnet: SSH.NET for the in-browser terminal) with their
# licenses. lib\WebTerminal.ps1 checks each DLL's pinned SHA-256 before loading it.
$VendorRoot = Join-Path $Root 'lib/vendor'
if (Test-Path -LiteralPath $VendorRoot) {
    $LibPrefix = (Join-Path $Root 'lib').Length + 1
    foreach ($V in (Get-ChildItem -LiteralPath $VendorRoot -Recurse -File | Sort-Object FullName)) {
        $Files.Add('lib/' + $V.FullName.Substring($LibPrefix).Replace('\', '/'))
    }
}

$Problems = [System.Collections.Generic.List[string]]::new()
foreach ($Rel in $Files) {
    if (-not (Test-Path -LiteralPath (Join-Path $Root $Rel) -PathType Leaf)) { $Problems.Add("missing: $Rel") }
}

# ---- parse, ASCII and dot-source checks
$LibNames = @($Files | Where-Object { $_ -like 'lib/*.ps1' } | ForEach-Object { $_.Substring(4) })
foreach ($Rel in ($Files | Where-Object { $_ -like '*.ps1' })) {
    $Full = Join-Path $Root $Rel
    if (-not (Test-Path -LiteralPath $Full)) { continue }
    $Errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($Full, [ref]$null, [ref]$Errors)
    foreach ($E in @($Errors)) { $Problems.Add("parse error in ${Rel} line $($E.Extent.StartLineNumber): $($E.Message)") }

    $Bytes = [System.IO.File]::ReadAllBytes($Full)
    foreach ($B in $Bytes) { if ($B -gt 127) { $Problems.Add("non-ASCII byte in $Rel"); break } }

    # Dot-sourced siblings: '. (Join-Path $PSScriptRoot "X.ps1")' and '. "$PSScriptRoot\lib\X.ps1"' forms.
    $Text = [System.Text.Encoding]::ASCII.GetString($Bytes)
    foreach ($M in [regex]::Matches($Text, '(?m)^\s*\.\s+[^\r\n]*?([A-Za-z][A-Za-z0-9-]*\.ps1)')) {
        $Name = $M.Groups[1].Value
        if ($LibNames -notcontains $Name -and @('Start-NetworkMapper.ps1', 'Enable-MapperRemoteAccess.ps1', 'Register-MapperSchedule.ps1', 'Anonymize-Log.ps1', 'Update-Basemap.ps1') -notcontains $Name) {
            $Problems.Add("$Rel dot-sources $Name, which is not in the package")
        }
    }
}

if ($Problems.Count -gt 0) {
    $Problems | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    throw "Release build refused: $($Problems.Count) problem(s) above."
}

# ---- write the zip
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$ZipPath = Join-Path $OutDir "PS_NetworkMapper-$Version.zip"
if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
$Zip = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Create)
try {
    foreach ($Rel in $Files) {
        $Entry = 'PS_NetworkMapper/' + $Rel
        [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($Zip, (Join-Path $Root $Rel), $Entry, [System.IO.Compression.CompressionLevel]::Optimal)
    }
} finally {
    $Zip.Dispose()
}

$Size = (Get-Item -LiteralPath $ZipPath).Length
Write-Host "Built $ZipPath ($($Files.Count) files, $([Math]::Round($Size / 1KB)) KB)" -ForegroundColor Green
# The path is the pipeline output, so CI can capture it.
$ZipPath

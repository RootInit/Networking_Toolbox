<#
.SYNOPSIS
    Downloads the streets, buildings and land use around your devices into Basemap\campus.pmtiles, so
    the Map keeps a basemap when the internet is not reachable.

.DESCRIPTION
    Run it once at install, while the internet is reachable, and again whenever you want fresher map
    data or have placed devices further afield. The mapper serves the file to the viewer itself; the
    viewer needs nothing else from the internet for the Map's background.

    The area is the box around every device placed on the Map (Configuration.json), widened by
    -MarginKm on each side; or give -West, -South, -East and -North (decimal degrees). Only the tiles
    inside that box are downloaded, using HTTP range requests, from a daily OpenStreetMap build that
    Protomaps publishes (https://docs.protomaps.com/basemaps/downloads; map data (c) OpenStreetMap
    contributors, ODbL). -Source takes any other PMTiles v3 archive instead: a URL, or a file you
    copied in (for a computer that never reaches the internet).

    It also copies the fonts and icons the basemap's labels are drawn with into Basemap\assets (about
    2 MB, from https://github.com/protomaps/basemaps-assets, or -AssetsSource). If that part fails the
    basemap still works, without street names or icons; run again with -AssetsOnly to fetch just them.

    The new file replaces the old one only once it is complete: a failed or interrupted run leaves the
    previous basemap in place. A running mapper picks the new file up on the viewer's next load.

.EXAMPLE
    .\Update-Basemap.ps1
.EXAMPLE
    .\Update-Basemap.ps1 -MarginKm 5 -MaxZoom 16
.EXAMPLE
    .\Update-Basemap.ps1 -West -122.20 -South 37.38 -East -122.05 -North 37.45
.EXAMPLE
    .\Update-Basemap.ps1 -Source D:\Maps\region.pmtiles
.EXAMPLE
    .\Update-Basemap.ps1 -AssetsOnly -AssetsSource D:\Maps\basemaps-assets
.EXAMPLE
    .\Update-Basemap.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # A PMTiles v3 URL or file. Default: the newest daily Protomaps build of the last -DaysBack days.
    [string]$Source,
    [double]$West, [double]$South, [double]$East, [double]$North,
    # Extra distance around the outermost devices, in kilometres.
    [ValidateRange(0, 200)][double]$MarginKm = 2,
    [ValidateRange(0, 15)][int]$MinZoom = 0,
    # 15 shows individual buildings and is the most detail a Protomaps build has (the viewer zooms in
    # further by enlarging zoom-15 tiles).
    [ValidateRange(0, 15)][int]$MaxZoom = 15,
    # Refuse an area whose tiles add up to more than this many megabytes.
    [ValidateRange(1, 65536)][int]$MaxMegabytes = 1024,
    [ValidateRange(1, 60)][int]$DaysBack = 10,
    # Where to write it (default: Basemap\campus.pmtiles next to this script).
    [string]$OutputPath,
    [string]$ConfigPath,
    # Where the label fonts and icons come from: the basemaps-assets repository (default), another URL
    # laid out the same way, or a copy of it in a folder (fonts\..., sprites\v4\...).
    [string]$AssetsSource,
    # Fetch only the fonts and icons, keeping the basemap file as it is.
    [switch]$AssetsOnly
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $ScriptDir 'lib\FileHelpers.ps1')
. (Join-Path $ScriptDir 'lib\Basemap.ps1')
if (-not $ConfigPath) { $ConfigPath = Join-Path $ScriptDir 'Configuration.json' }
if (-not $OutputPath) { $OutputPath = Join-Path (Join-Path $ScriptDir 'Basemap') 'campus.pmtiles' }

# The fonts and icons beside the basemap file. Never fatal: the basemap works without them.
function Save-BasemapAssetsStep {
    $Dir = Get-MapperBasemapAssetsDir -BasemapPath $OutputPath
    $From = $AssetsSource
    if (-not $From) { $From = $script:BasemapAssetsSource }
    Write-Host "Label fonts and icons: $From"
    if (-not $PSCmdlet.ShouldProcess($Dir, 'Download the label fonts and icons')) { return $true }
    try { $R = Save-MapperBasemapAssets -Directory $Dir -Source $From } catch {
        Write-Host "  Could not fetch them: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host '  The basemap is drawn without street names or icons until .\Update-Basemap.ps1 -AssetsOnly succeeds.' -ForegroundColor Yellow
        return $false
    }
    if ($R.Failed.Count) {
        Write-Host ("  {0} of {1} file(s) could not be fetched, for example {2}." -f $R.Failed.Count, ($R.Failed.Count + $R.Files), $R.Failed[0]) -ForegroundColor Yellow
        Write-Host '  Labels or icons may be missing until .\Update-Basemap.ps1 -AssetsOnly succeeds.' -ForegroundColor Yellow
        return $false
    }
    Write-Host ("  Wrote {0} file(s), {1}, to {2}." -f $R.Files, (Format-PmtSize $R.Bytes), $Dir) -ForegroundColor Green
    return $true
}

try {
    if ($AssetsOnly) {
        if (Save-BasemapAssetsStep) { exit 0 }
        exit 1
    }
    if ($MinZoom -gt $MaxZoom) { throw "-MinZoom ($MinZoom) is greater than -MaxZoom ($MaxZoom)." }
    $Given = @('West', 'South', 'East', 'North' | Where-Object { $PSBoundParameters.ContainsKey($_) })
    if ($Given.Count -eq 4) {
        $Box = @($West, $South, $East, $North)
        $From = 'the box you gave'
    } elseif ($Given.Count -eq 0) {
        $Box = Get-MapperBasemapBounds -ConfigPath $ConfigPath -MarginKm $MarginKm
        $From = "the devices placed on the Map, plus $MarginKm km"
    } else {
        throw 'Give all four of -West, -South, -East and -North, or none (the box then comes from the devices placed on the Map).'
    }
    $Inv = [System.Globalization.CultureInfo]::InvariantCulture
    Write-Host ("Area ({0}): west {1}, south {2}, east {3}, north {4}; zoom {5}-{6}." -f $From,
        $Box[0].ToString('0.#####', $Inv), $Box[1].ToString('0.#####', $Inv), $Box[2].ToString('0.#####', $Inv), $Box[3].ToString('0.#####', $Inv), $MinZoom, $MaxZoom)

    if (-not $Source) {
        Write-Host 'Looking for the newest Protomaps OpenStreetMap build...'
        $Source = Find-PmtProtomapsBuild -DaysBack $DaysBack
    }
    Write-Host "Source: $Source"
    if (-not $PSCmdlet.ShouldProcess($OutputPath, 'Download the basemap tiles for this area')) { exit 0 }

    $Watch = [System.Diagnostics.Stopwatch]::StartNew()
    $Last = [ref]([DateTime]::MinValue)
    $Result = Export-PmtilesRegion -Source $Source -Destination $OutputPath -West $Box[0] -South $Box[1] -East $Box[2] -North $Box[3] `
        -MinZoom $MinZoom -MaxZoom $MaxZoom -MaxBytes ([long]$MaxMegabytes * 1MB) -Progress {
            param([string]$Text)
            # At most one download line every two seconds; every other line as it comes.
            if ($Text -like 'downloaded*') {
                if (([DateTime]::UtcNow - $Last.Value).TotalSeconds -lt 2) { return }
                $Last.Value = [DateTime]::UtcNow
            }
            Write-Host "  $Text"
        }.GetNewClosure()

    # What the mapper's /api/basemap/status reports alongside the file.
    $Sidecar = [System.IO.Path]::ChangeExtension($Result.Path, '.json')
    $Side = [ordered]@{
        source = $Result.Source; created = [DateTime]::UtcNow.ToString('o', $Inv)
        bounds = $Result.Bounds; minZoom = $Result.MinZoom; maxZoom = $Result.MaxZoom
        tiles = $Result.Tiles; bytes = $Result.Bytes
        attribution = 'Protomaps, (c) OpenStreetMap contributors (ODbL)'
    }
    if (Get-Command -Name Set-FileContentAtomic -CommandType Function -ErrorAction SilentlyContinue) {
        Set-FileContentAtomic -DestinationPath $Sidecar -Content ($Side | ConvertTo-Json -Depth 4) -Encoding ascii
    } else {
        [System.IO.File]::WriteAllText($Sidecar, ($Side | ConvertTo-Json -Depth 4))
    }
    Write-Host ("Wrote {0}: {1} tiles, {2} ({3} downloaded in {4} request(s), {5:N0} s)." -f $Result.Path, $Result.Tiles,
        (Format-PmtSize $Result.Bytes), (Format-PmtSize $Result.Downloaded), $Result.Requests, $Watch.Elapsed.TotalSeconds) -ForegroundColor Green
    $null = Save-BasemapAssetsStep
    exit 0
} catch {
    Write-Host "Update-Basemap: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host 'The previous basemap, if any, is unchanged.'
    exit 1
}

# The offline basemap: a regional PMTiles extract the mapper keeps on disk and serves to the viewer,
# so the Map still has streets and buildings under it when the internet goes down after install.
#
#   - Export-PmtilesRegion cuts a bounding box and zoom range out of a PMTiles v3 archive (an HTTPS URL
#     read with range requests, such as a daily Protomaps OpenStreetMap build, or a local file) and
#     writes a new, self-contained PMTiles v3 file. Only the tiles inside the box are downloaded.
#   - Get-MapperBasemapBounds turns the device locations in Configuration.json into that box.
#   - Invoke-GetBasemapAction / Invoke-GetBasemapStatusAction serve the file to the viewer with HTTP
#     Range support (lib\WebCore.ps1 routes /api/basemap and /api/basemap/status here).
#   - Save-MapperBasemapAssets / Invoke-GetBasemapAssetAction: the fonts and icons the basemap's labels
#     need, copied at install and served from /api/basemap/glyphs and /api/basemap/sprite.
#
# The format (https://github.com/protomaps/PMTiles/blob/main/spec/v3/spec.md): a 127-byte header, a
# root directory, JSON metadata, leaf directories, then the tile data. A directory lists entries
# (TileId, Offset, Length, RunLength) as varint columns; RunLength 0 marks a pointer to a leaf
# directory. TileIds number every tile of every zoom along a Hilbert curve.
#
# Dot-source it. Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&.

$script:PmtHeaderBytes = 127
# Readers fetch the header and the root directory in one request of this size; the spec keeps both
# inside it, and so does what Export-PmtilesRegion writes.
$script:PmtFirstFetchBytes = 16384
$script:PmtCompressionNone = 1
$script:PmtCompressionGzip = 2

# ---- encoding ------------------------------------------------------------------------------------

function Read-PmtVarint {
    param([byte[]]$Bytes, [ref]$Position)
    [long]$Value = 0
    $Shift = 0
    while ($true) {
        if ($Position.Value -ge $Bytes.Length) { throw 'PMTiles: a directory ends in the middle of a number (truncated or corrupt).' }
        $B = $Bytes[$Position.Value]
        $Position.Value++
        $Value = $Value -bor ([long]($B -band 0x7F) -shl $Shift)
        if (($B -band 0x80) -eq 0) { return $Value }
        $Shift += 7
        if ($Shift -gt 63) { throw 'PMTiles: a number in a directory is too long (corrupt).' }
    }
}

function Write-PmtVarint {
    param([System.IO.Stream]$Stream, [long]$Value)
    if ($Value -lt 0) { throw "PMTiles: cannot write a negative number ($Value)." }
    while ($Value -ge 0x80) {
        $Stream.WriteByte([byte](($Value -band 0x7F) -bor 0x80))
        $Value = $Value -shr 7
    }
    $Stream.WriteByte([byte]$Value)
}

function ConvertFrom-PmtCompressed {
    param([byte[]]$Bytes, [int]$Compression)
    if ($Compression -eq $script:PmtCompressionNone -or $Compression -eq 0) { return ,$Bytes }
    if ($Compression -ne $script:PmtCompressionGzip) { throw "PMTiles: internal compression type $Compression is not supported (gzip or none only)." }
    $In = [System.IO.MemoryStream]::new($Bytes)
    $Gz = [System.IO.Compression.GZipStream]::new($In, [System.IO.Compression.CompressionMode]::Decompress)
    $Out = [System.IO.MemoryStream]::new()
    try { $Gz.CopyTo($Out) } finally { $Gz.Dispose(); $In.Dispose() }
    return ,$Out.ToArray()
}

function ConvertTo-PmtCompressed {
    param([byte[]]$Bytes, [int]$Compression)
    if ($Compression -eq $script:PmtCompressionNone -or $Compression -eq 0) { return ,$Bytes }
    if ($Compression -ne $script:PmtCompressionGzip) { throw "PMTiles: internal compression type $Compression is not supported (gzip or none only)." }
    $Out = [System.IO.MemoryStream]::new()
    $Gz = [System.IO.Compression.GZipStream]::new($Out, [System.IO.Compression.CompressionMode]::Compress, $true)
    try { $Gz.Write($Bytes, 0, $Bytes.Length) } finally { $Gz.Dispose() }
    return ,$Out.ToArray()
}

# ---- tile ids ------------------------------------------------------------------------------------

# The Hilbert-curve id of tile z/x/y: every tile of the zooms below z comes first ((4^z - 1) / 3 of
# them), then the position of x/y along the curve at zoom z.
function ConvertTo-PmtTileId {
    param([int]$Z, [long]$X, [long]$Y)
    if ($Z -lt 0 -or $Z -gt 26) { throw "PMTiles: zoom $Z is outside 0-26." }
    [long]$N = [long]1 -shl $Z
    if ($X -lt 0 -or $Y -lt 0 -or $X -ge $N -or $Y -ge $N) { throw "PMTiles: tile $Z/$X/$Y is outside its zoom level." }
    [long]$Acc = (([long]1 -shl (2 * $Z)) - 1) / 3
    [long]$D = 0
    [long]$S = $N -shr 1
    while ($S -gt 0) {
        $Rx = 0; if (($X -band $S) -ne 0) { $Rx = 1 }
        $Ry = 0; if (($Y -band $S) -ne 0) { $Ry = 1 }
        $D += $S * $S * ((3 * $Rx) -bxor $Ry)
        if ($Ry -eq 0) {
            if ($Rx -eq 1) { $X = $S - 1 - $X; $Y = $S - 1 - $Y }
            $T = $X; $X = $Y; $Y = $T
        }
        $S = $S -shr 1
    }
    return [long]($Acc + $D)
}

# The tile x (column) and y (row) a longitude/latitude falls in at zoom z, clamped to the world.
function Get-PmtTileXY {
    param([int]$Z, [double]$Lon, [double]$Lat)
    [long]$N = [long]1 -shl $Z
    $Lat = [Math]::Max(-85.0511287798, [Math]::Min(85.0511287798, $Lat))
    $Rad = $Lat * [Math]::PI / 180
    $X = [long][Math]::Floor(($Lon + 180.0) / 360.0 * $N)
    $Y = [long][Math]::Floor((1.0 - [Math]::Log([Math]::Tan($Rad) + 1.0 / [Math]::Cos($Rad)) / [Math]::PI) / 2.0 * $N)
    return @([long][Math]::Max(0, [Math]::Min($N - 1, $X)), [long][Math]::Max(0, [Math]::Min($N - 1, $Y)))
}

# Every tile id inside the box at zooms MinZoom..MaxZoom, ascending.
function Get-PmtTileIdsInBounds {
    param([double]$West, [double]$South, [double]$East, [double]$North, [int]$MinZoom, [int]$MaxZoom, [long]$Limit = 2000000)
    $Ids = [System.Collections.Generic.List[long]]::new()
    for ($Z = $MinZoom; $Z -le $MaxZoom; $Z++) {
        $Nw = Get-PmtTileXY -Z $Z -Lon $West -Lat $North
        $Se = Get-PmtTileXY -Z $Z -Lon $East -Lat $South
        $Count = ($Se[0] - $Nw[0] + 1) * ($Se[1] - $Nw[1] + 1)
        if ($Ids.Count + $Count -gt $Limit) { throw "The area holds more than $Limit tiles at zoom ${Z}: choose a smaller area or a lower -MaxZoom." }
        for ($X = $Nw[0]; $X -le $Se[0]; $X++) {
            for ($Y = $Nw[1]; $Y -le $Se[1]; $Y++) { $Ids.Add((ConvertTo-PmtTileId -Z $Z -X $X -Y $Y)) }
        }
    }
    $Ids.Sort()
    return ,$Ids
}

# ---- header and directories -------------------------------------------------------------------

function ConvertFrom-PmtHeader {
    param([byte[]]$Bytes)
    if ($Bytes.Length -lt 7 -or [System.Text.Encoding]::ASCII.GetString($Bytes, 0, 7) -cne 'PMTiles') { throw 'Not a PMTiles archive (the first bytes are not "PMTiles").' }
    if ($Bytes.Length -lt $script:PmtHeaderBytes) { throw 'PMTiles: the file is shorter than a header (truncated).' }
    if ($Bytes[7] -ne 3) { throw "PMTiles version $($Bytes[7]) is not supported (version 3 only)." }
    $U = { param([int]$At) [long][BitConverter]::ToUInt64($Bytes, $At) }
    $I = { param([int]$At) [BitConverter]::ToInt32($Bytes, $At) / 10000000.0 }
    return [ordered]@{
        RootOffset = (& $U 8); RootLength = (& $U 16); MetadataOffset = (& $U 24); MetadataLength = (& $U 32)
        LeafOffset = (& $U 40); LeafLength = (& $U 48); DataOffset = (& $U 56); DataLength = (& $U 64)
        AddressedTiles = (& $U 72); TileEntries = (& $U 80); TileContents = (& $U 88)
        Clustered = ($Bytes[96] -eq 1); InternalCompression = [int]$Bytes[97]; TileCompression = [int]$Bytes[98]; TileType = [int]$Bytes[99]
        MinZoom = [int]$Bytes[100]; MaxZoom = [int]$Bytes[101]
        MinLon = (& $I 102); MinLat = (& $I 106); MaxLon = (& $I 110); MaxLat = (& $I 114)
        CenterZoom = [int]$Bytes[118]; CenterLon = (& $I 119); CenterLat = (& $I 123)
    }
}

function ConvertTo-PmtHeaderBytes {
    param([System.Collections.IDictionary]$H)
    $B = New-Object byte[] $script:PmtHeaderBytes
    [System.Text.Encoding]::ASCII.GetBytes('PMTiles').CopyTo($B, 0)
    $B[7] = 3
    $Put64 = { param([int]$At, [long]$V) [BitConverter]::GetBytes([uint64]$V).CopyTo($B, $At) }
    $Put32 = { param([int]$At, [double]$Deg) [BitConverter]::GetBytes([int][Math]::Round($Deg * 10000000.0)).CopyTo($B, $At) }
    & $Put64 8 $H.RootOffset; & $Put64 16 $H.RootLength; & $Put64 24 $H.MetadataOffset; & $Put64 32 $H.MetadataLength
    & $Put64 40 $H.LeafOffset; & $Put64 48 $H.LeafLength; & $Put64 56 $H.DataOffset; & $Put64 64 $H.DataLength
    & $Put64 72 $H.AddressedTiles; & $Put64 80 $H.TileEntries; & $Put64 88 $H.TileContents
    $B[96] = [byte]$(if ($H.Clustered) { 1 } else { 0 })
    $B[97] = [byte]$H.InternalCompression; $B[98] = [byte]$H.TileCompression; $B[99] = [byte]$H.TileType
    $B[100] = [byte]$H.MinZoom; $B[101] = [byte]$H.MaxZoom
    & $Put32 102 $H.MinLon; & $Put32 106 $H.MinLat; & $Put32 110 $H.MaxLon; & $Put32 114 $H.MaxLat
    $B[118] = [byte]$H.CenterZoom
    & $Put32 119 $H.CenterLon; & $Put32 123 $H.CenterLat
    return ,$B
}

# Entries are [long[]] @(TileId, Offset, Length, RunLength), sorted by TileId.
function ConvertFrom-PmtDirectory {
    param([byte[]]$Bytes)
    $P = 0
    $N = Read-PmtVarint -Bytes $Bytes -Position ([ref]$P)
    if ($N -gt 10000000) { throw 'PMTiles: a directory claims more than 10 million entries (corrupt).' }
    $E = New-Object 'long[][]' $N
    [long]$Last = 0
    for ($i = 0; $i -lt $N; $i++) { $Last += (Read-PmtVarint -Bytes $Bytes -Position ([ref]$P)); $E[$i] = [long[]]@($Last, 0, 0, 0) }
    for ($i = 0; $i -lt $N; $i++) { $E[$i][3] = Read-PmtVarint -Bytes $Bytes -Position ([ref]$P) }
    for ($i = 0; $i -lt $N; $i++) { $E[$i][2] = Read-PmtVarint -Bytes $Bytes -Position ([ref]$P) }
    for ($i = 0; $i -lt $N; $i++) {
        $V = Read-PmtVarint -Bytes $Bytes -Position ([ref]$P)
        if ($V -eq 0 -and $i -gt 0) { $E[$i][1] = $E[$i - 1][1] + $E[$i - 1][2] } else { $E[$i][1] = $V - 1 }
    }
    return ,$E
}

function ConvertTo-PmtDirectoryBytes {
    param([object[]]$Entries)
    $S = [System.IO.MemoryStream]::new()
    Write-PmtVarint -Stream $S -Value $Entries.Count
    [long]$Last = 0
    foreach ($E in $Entries) { Write-PmtVarint -Stream $S -Value ($E[0] - $Last); $Last = $E[0] }
    foreach ($E in $Entries) { Write-PmtVarint -Stream $S -Value $E[3] }
    foreach ($E in $Entries) { Write-PmtVarint -Stream $S -Value $E[2] }
    for ($i = 0; $i -lt $Entries.Count; $i++) {
        if ($i -gt 0 -and $Entries[$i][1] -eq ($Entries[$i - 1][1] + $Entries[$i - 1][2])) { Write-PmtVarint -Stream $S -Value 0 }
        else { Write-PmtVarint -Stream $S -Value ($Entries[$i][1] + 1) }
    }
    return ,$S.ToArray()
}

# The entry that covers TileId: the last one whose TileId is <= it. A tile entry covers it when the id
# falls inside its run; a leaf pointer (RunLength 0) always "covers" it, and the caller descends.
function Find-PmtEntry {
    param([object[]]$Entries, [long]$TileId)
    $Lo = 0; $Hi = $Entries.Count - 1; $Hit = -1
    while ($Lo -le $Hi) {
        $Mid = [int](($Lo + $Hi) / 2)
        if ($Mid -lt $Lo) { $Mid = $Lo }
        if ($Entries[$Mid][0] -le $TileId) { $Hit = $Mid; $Lo = $Mid + 1 } else { $Hi = $Mid - 1 }
    }
    if ($Hit -lt 0) { return $null }
    $E = $Entries[$Hit]
    if ($E[3] -eq 0) { return ,$E }
    if ($TileId - $E[0] -lt $E[3]) { return ,$E }
    return $null
}

# ---- sources -------------------------------------------------------------------------------------

# A reader: @{ Name; Read = { param([long]$Offset, [long]$Length) -> byte[] }; Requests; Bytes }.
function New-PmtSourceReader {
    param([Parameter(Mandatory = $true)][string]$Source, [int]$TimeoutSeconds = 60)
    $Stats = @{ Requests = 0; Bytes = [long]0 }
    if ($Source -match '^https?://') {
        # Windows PowerShell 5.1 does not offer TLS 1.2 by default.
        try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12 } catch {}
        $Url = $Source
        $Read = {
            param([long]$Offset, [long]$Length)
            if ($Length -le 0) { return ,(New-Object byte[] 0) }
            $Req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($Url)
            $Req.AddRange($Offset, $Offset + $Length - 1)
            $Req.Timeout = $TimeoutSeconds * 1000
            $Req.ReadWriteTimeout = $TimeoutSeconds * 1000
            $Req.UserAgent = 'PS_NetworkMapper-basemap'
            $Resp = $null
            try {
                $Resp = $Req.GetResponse()
                $Code = [int]$Resp.StatusCode
                # A server that ignores Range answers 200 with the whole file: usable only from the start.
                if ($Code -ne 206 -and -not ($Code -eq 200 -and $Offset -eq 0)) { throw "the server answered HTTP $Code to a range request (it must support HTTP Range)" }
                $Buf = New-Object byte[] $Length
                $Stream = $Resp.GetResponseStream()
                [long]$Got = 0
                while ($Got -lt $Length) {
                    $N = $Stream.Read($Buf, [int]$Got, [int][Math]::Min(1048576, $Length - $Got))
                    if ($N -le 0) { break }
                    $Got += $N
                }
                if ($Got -lt $Length) { throw "the download ended early ($Got of $Length bytes)" }
                $Stats.Requests++; $Stats.Bytes += $Length
                return ,$Buf
            } finally { if ($Resp) { $Resp.Dispose() } }
        }.GetNewClosure()
        return @{ Name = $Source; Read = $Read; Stats = $Stats }
    }
    $Full = [System.IO.Path]::GetFullPath($Source)
    if (-not (Test-Path -LiteralPath $Full -PathType Leaf)) { throw "Basemap source not found: $Source" }
    $Read = {
        param([long]$Offset, [long]$Length)
        $Fs = [System.IO.FileStream]::new($Full, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        try {
            # A file shorter than a header gets what there is, so the header check can say what it is not.
            if ($Offset -eq 0 -and $Length -gt $Fs.Length) { $Length = $Fs.Length }
            if ($Offset + $Length -gt $Fs.Length) { throw "a read past the end of $Full ($($Offset + $Length) > $($Fs.Length) bytes): the file is truncated" }
            [void]$Fs.Seek($Offset, [System.IO.SeekOrigin]::Begin)
            $Buf = New-Object byte[] $Length
            [long]$Got = 0
            while ($Got -lt $Length) {
                $N = $Fs.Read($Buf, [int]$Got, [int][Math]::Min(1048576, $Length - $Got))
                if ($N -le 0) { break }
                $Got += $N
            }
            $Stats.Requests++; $Stats.Bytes += $Length
            return ,$Buf
        } finally { $Fs.Dispose() }
    }.GetNewClosure()
    return @{ Name = $Full; Read = $Read; Stats = $Stats }
}

# The newest daily Protomaps OpenStreetMap build: they are named by date and kept for about a week, so
# today's is tried first and then each day before it. Returns the URL, or throws.
function Find-PmtProtomapsBuild {
    param([int]$DaysBack = 10, [string]$BaseUrl = 'https://build.protomaps.com/', [scriptblock]$Probe)
    if (-not $Probe) {
        $Probe = {
            param([string]$Url)
            try { $R = New-PmtSourceReader -Source $Url -TimeoutSeconds 20; $null = ConvertFrom-PmtHeader -Bytes (& $R.Read 0 $script:PmtHeaderBytes); return $true } catch { return $false }
        }
    }
    $Day = [DateTime]::UtcNow.Date
    for ($i = 0; $i -le $DaysBack; $i++) {
        $Url = $BaseUrl + $Day.AddDays(-$i).ToString('yyyyMMdd', [System.Globalization.CultureInfo]::InvariantCulture) + '.pmtiles'
        if (& $Probe $Url) { return $Url }
    }
    throw "No Protomaps build was found at $BaseUrl for the last $DaysBack days (is the internet reachable from here?). Pass -Source with a PMTiles URL or file."
}

function Format-PmtSize {
    param([long]$Bytes)
    if ($Bytes -lt 1MB) { return ('{0:N0} KB' -f [Math]::Ceiling($Bytes / 1KB)) }
    return ('{0:N1} MB' -f ($Bytes / 1MB))
}

# ---- extraction ----------------------------------------------------------------------------------

# Writes the tiles of the box (zooms MinZoom..MaxZoom) from -Source into a new PMTiles v3 file at
# -Destination (via a temp file and a rename, so a failed run leaves the previous basemap in place).
# Returns a summary hashtable. -Progress receives one status line at a time.
function Export-PmtilesRegion {
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$Destination,
        [Parameter(Mandatory = $true)][double]$West, [Parameter(Mandatory = $true)][double]$South,
        [Parameter(Mandatory = $true)][double]$East, [Parameter(Mandatory = $true)][double]$North,
        [int]$MinZoom = 0, [int]$MaxZoom = 15,
        # Refuse before downloading anything when the tiles add up to more than this.
        [long]$MaxBytes = 1GB,
        # Ranges closer than this are fetched as one request (fewer round trips, a little extra data).
        [long]$GapBytes = 65536, [long]$MaxRequestBytes = 8MB,
        # Header plus root directory stay within this; past it the entries go to leaf directories.
        [ValidateRange(256, 16384)][int]$MaxRootBytes = 16384,
        [scriptblock]$Progress,
        # A reader to use instead of New-PmtSourceReader -Source (tests).
        [hashtable]$Reader
    )
    if ($West -ge $East -or $South -ge $North) { throw "The box is empty: west $West must be less than east $East, and south $South less than north $North." }
    if ($West -lt -180 -or $East -gt 180 -or $South -lt -90 -or $North -gt 90) { throw 'The box must lie within longitude -180..180 and latitude -90..90.' }
    if (-not $Progress) { $Progress = { param([string]$Text) } }
    if (-not $Reader) { $Reader = New-PmtSourceReader -Source $Source }

    $First = & $Reader.Read 0 $script:PmtHeaderBytes
    $H = ConvertFrom-PmtHeader -Bytes $First
    $Ic = $H.InternalCompression
    if ($Ic -ne $script:PmtCompressionGzip -and $Ic -ne $script:PmtCompressionNone) { throw "PMTiles: this archive's internal compression ($Ic) is not supported (gzip or none only)." }
    $Root = ConvertFrom-PmtDirectory -Bytes (ConvertFrom-PmtCompressed -Bytes (& $Reader.Read $H.RootOffset $H.RootLength) -Compression $Ic)
    $MetaRaw = & $Reader.Read $H.MetadataOffset $H.MetadataLength

    $Z0 = [Math]::Max($MinZoom, $H.MinZoom)
    $Z1 = [Math]::Min($MaxZoom, $H.MaxZoom)
    if ($Z0 -gt $Z1) { throw "The source holds zooms $($H.MinZoom)-$($H.MaxZoom), none of $MinZoom-$MaxZoom." }
    $Ids = Get-PmtTileIdsInBounds -West $West -South $South -East $East -North $North -MinZoom $Z0 -MaxZoom $Z1
    & $Progress "$($Ids.Count) tile position(s) at zoom $Z0-$Z1 in the box; reading the source's directories..."

    # Resolve every id to its bytes in the source's tile data, descending into leaf directories (cached).
    $Leaves = @{}
    $Hits = [System.Collections.Generic.List[object]]::new()   # @(TileId, SourceOffset, Length)
    foreach ($Id in $Ids) {
        $Dir = $Root
        for ($Depth = 0; $Depth -lt 4; $Depth++) {
            $E = Find-PmtEntry -Entries $Dir -TileId $Id
            if ($null -eq $E) { break }
            if ($E[3] -gt 0) { $Hits.Add([long[]]@($Id, $E[1], $E[2])); break }
            $Key = "$($E[1]):$($E[2])"
            if (-not $Leaves.ContainsKey($Key)) {
                $Leaves[$Key] = ConvertFrom-PmtDirectory -Bytes (ConvertFrom-PmtCompressed -Bytes (& $Reader.Read ($H.LeafOffset + $E[1]) $E[2]) -Compression $Ic)
            }
            $Dir = $Leaves[$Key]
        }
    }
    if ($Hits.Count -eq 0) { throw 'The source has no tiles inside the box (is it the right area, or the right file?).' }

    # One copy of each distinct content, in source order: a clustered source stays clustered.
    $Unique = @{}
    foreach ($Hit in $Hits) { $Unique["$($Hit[1])"] = [long[]]@($Hit[1], $Hit[2]) }
    $Contents = @($Unique.Values | Sort-Object -Property { $_[0] })
    [long]$Total = 0
    foreach ($C in $Contents) { $Total += $C[1] }
    if ($Total -gt $MaxBytes) { throw "The tiles in the box add up to $(Format-PmtSize $Total), more than the $(Format-PmtSize $MaxBytes) limit: choose a smaller area or a lower -MaxZoom." }
    & $Progress "$($Hits.Count) tile(s), $($Contents.Count) distinct, $(Format-PmtSize $Total) to download..."

    $DestFull = [System.IO.Path]::GetFullPath($Destination)
    $DestDir = Split-Path -Parent $DestFull
    if (-not (Test-Path -LiteralPath $DestDir -PathType Container)) { New-Item -ItemType Directory -Path $DestDir -Force | Out-Null }
    $DataTmp = "$DestFull.$PID.data.tmp"
    $OutTmp = "$DestFull.$PID.tmp"
    try {
        # Tile data, fetched in coalesced ranges and appended in source order.
        $NewOffset = @{}
        [long]$Written = 0
        $Data = [System.IO.FileStream]::new($DataTmp, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
        try {
            $i = 0
            while ($i -lt $Contents.Count) {
                $Start = $Contents[$i][0]; $End = $Start + $Contents[$i][1]; $j = $i + 1
                while ($j -lt $Contents.Count -and $Contents[$j][0] -le $End + $GapBytes -and ([Math]::Max($End, $Contents[$j][0] + $Contents[$j][1]) - $Start) -le $MaxRequestBytes) {
                    $End = [Math]::Max($End, $Contents[$j][0] + $Contents[$j][1]); $j++
                }
                $Chunk = & $Reader.Read ($H.DataOffset + $Start) ($End - $Start)
                for ($k = $i; $k -lt $j; $k++) {
                    $NewOffset["$($Contents[$k][0])"] = $Written
                    $Data.Write($Chunk, [int]($Contents[$k][0] - $Start), [int]$Contents[$k][1])
                    $Written += $Contents[$k][1]
                }
                & $Progress "downloaded $(Format-PmtSize $Written) of $(Format-PmtSize $Total)"
                $i = $j
            }
        } finally { $Data.Dispose() }

        # The new directory: one entry per tile, consecutive ids with the same content merged into runs.
        $Entries = [System.Collections.Generic.List[object]]::new()
        foreach ($Hit in $Hits) {
            $Off = $NewOffset["$($Hit[1])"]
            if ($Entries.Count -gt 0) {
                $Prev = $Entries[$Entries.Count - 1]
                if ($Prev[1] -eq $Off -and $Prev[0] + $Prev[3] -eq $Hit[0]) { $Prev[3]++; continue }
            }
            $Entries.Add([long[]]@($Hit[0], $Off, $Hit[2], 1))
        }

        # The root directory, or a root of pointers to leaf directories when it would not fit the first fetch.
        $LeafBytes = New-Object byte[] 0
        $RootBytes = ConvertTo-PmtCompressed -Bytes (ConvertTo-PmtDirectoryBytes -Entries $Entries.ToArray()) -Compression $Ic
        $LeafSize = 4096
        if ($script:PmtHeaderBytes + $RootBytes.Length -gt $MaxRootBytes) { $LeafSize = [Math]::Max(64, [int][Math]::Ceiling($Entries.Count / 256.0)) }
        while ($script:PmtHeaderBytes + $RootBytes.Length -gt $MaxRootBytes) {
            $LeafStream = [System.IO.MemoryStream]::new()
            $Pointers = [System.Collections.Generic.List[object]]::new()
            for ($s = 0; $s -lt $Entries.Count; $s += $LeafSize) {
                $Part = $Entries.GetRange($s, [Math]::Min($LeafSize, $Entries.Count - $s)).ToArray()
                $Bytes = ConvertTo-PmtCompressed -Bytes (ConvertTo-PmtDirectoryBytes -Entries $Part) -Compression $Ic
                $Pointers.Add([long[]]@($Part[0][0], $LeafStream.Length, $Bytes.Length, 0))
                $LeafStream.Write($Bytes, 0, $Bytes.Length)
            }
            $LeafBytes = $LeafStream.ToArray()
            $RootBytes = ConvertTo-PmtCompressed -Bytes (ConvertTo-PmtDirectoryBytes -Entries $Pointers.ToArray()) -Compression $Ic
            $LeafSize *= 2
        }

        [long]$Addressed = 0
        foreach ($E in $Entries) { $Addressed += $E[3] }
        $Out = [ordered]@{
            RootOffset = [long]$script:PmtHeaderBytes; RootLength = [long]$RootBytes.Length
            MetadataOffset = [long]($script:PmtHeaderBytes + $RootBytes.Length); MetadataLength = [long]$MetaRaw.Length
            LeafOffset = [long]($script:PmtHeaderBytes + $RootBytes.Length + $MetaRaw.Length); LeafLength = [long]$LeafBytes.Length
            DataOffset = [long]($script:PmtHeaderBytes + $RootBytes.Length + $MetaRaw.Length + $LeafBytes.Length); DataLength = $Written
            AddressedTiles = $Addressed; TileEntries = [long]$Entries.Count; TileContents = [long]$Contents.Count
            Clustered = $H.Clustered; InternalCompression = $Ic; TileCompression = $H.TileCompression; TileType = $H.TileType
            MinZoom = $Z0; MaxZoom = $Z1
            MinLon = [Math]::Max($West, $H.MinLon); MinLat = [Math]::Max($South, $H.MinLat); MaxLon = [Math]::Min($East, $H.MaxLon); MaxLat = [Math]::Min($North, $H.MaxLat)
            CenterZoom = [Math]::Min($Z1, [Math]::Max($Z0, 14)); CenterLon = ($West + $East) / 2; CenterLat = ($South + $North) / 2
        }
        $Fs = [System.IO.FileStream]::new($OutTmp, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
        try {
            foreach ($Part in @((ConvertTo-PmtHeaderBytes -H $Out), $RootBytes, $MetaRaw, $LeafBytes)) { $Fs.Write($Part, 0, $Part.Length) }
            $In = [System.IO.FileStream]::new($DataTmp, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read)
            try { $In.CopyTo($Fs) } finally { $In.Dispose() }
        } finally { $Fs.Dispose() }
        if (Get-Command -Name Move-FileAtomic -CommandType Function -ErrorAction SilentlyContinue) {
            Move-FileAtomic -SourcePath $OutTmp -DestinationPath $DestFull
        } else {
            Move-Item -LiteralPath $OutTmp -Destination $DestFull -Force
        }
    } finally {
        foreach ($T in @($DataTmp, $OutTmp)) { if (Test-Path -LiteralPath $T) { Remove-Item -LiteralPath $T -Force -ErrorAction SilentlyContinue } }
    }
    return @{
        Path = $DestFull; Source = $Reader.Name; Bytes = (Get-Item -LiteralPath $DestFull).Length
        Tiles = $Addressed; Contents = $Contents.Count; MinZoom = $Z0; MaxZoom = $Z1
        Bounds = @($Out.MinLon, $Out.MinLat, $Out.MaxLon, $Out.MaxLat)
        Requests = $Reader.Stats.Requests; Downloaded = $Reader.Stats.Bytes
    }
}

# ---- the campus box ------------------------------------------------------------------------------

# The box around every device location in Configuration.json, widened by -MarginKm on each side:
# @(West, South, East, North). Throws when nothing is placed on the map yet.
function Get-MapperBasemapBounds {
    param([Parameter(Mandatory = $true)][string]$ConfigPath, [double]$MarginKm = 2)
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { throw "$ConfigPath was not found: place devices on the Map first, or pass -West, -South, -East and -North." }
    $Parsed = [System.IO.File]::ReadAllText([System.IO.Path]::GetFullPath($ConfigPath)) | ConvertFrom-Json
    $Lats = [System.Collections.Generic.List[double]]::new(); $Lons = [System.Collections.Generic.List[double]]::new()
    foreach ($D in @($Parsed.devices)) {
        if ($null -eq $D) { continue }
        $Lat = $D.lat; $Lng = $D.lng
        if (($Lat -is [double] -or $Lat -is [int] -or $Lat -is [long] -or $Lat -is [decimal]) -and ($Lng -is [double] -or $Lng -is [int] -or $Lng -is [long] -or $Lng -is [decimal])) {
            if ([Math]::Abs([double]$Lat) -le 85 -and [Math]::Abs([double]$Lng) -le 180) { $Lats.Add([double]$Lat); $Lons.Add([double]$Lng) }
        }
    }
    if ($Lats.Count -eq 0) { throw "No device in $ConfigPath has a map location yet: place devices on the Map first, or pass -West, -South, -East and -North." }
    $MinLat = ($Lats | Measure-Object -Minimum).Minimum; $MaxLat = ($Lats | Measure-Object -Maximum).Maximum
    $MinLon = ($Lons | Measure-Object -Minimum).Minimum; $MaxLon = ($Lons | Measure-Object -Maximum).Maximum
    $DLat = $MarginKm / 111.32
    $DLon = $MarginKm / (111.32 * [Math]::Max(0.05, [Math]::Cos((($MinLat + $MaxLat) / 2) * [Math]::PI / 180)))
    return @(
        [double][Math]::Max([double]-180.0, $MinLon - $DLon), [double][Math]::Max([double]-85.0, $MinLat - $DLat),
        [double][Math]::Min([double]180.0, $MaxLon + $DLon), [double][Math]::Min([double]85.0, $MaxLat + $DLat)
    )
}

# ---- serving -------------------------------------------------------------------------------------

# The one range of a "Range: bytes=..." header as @(Start, End) inclusive, $null for none or one this
# server does not honour (several ranges, other units: the whole file is sent instead), or 'unsatisfiable'.
function Get-MapperByteRange {
    param([string]$Header, [long]$Size)
    if ([string]::IsNullOrWhiteSpace($Header)) { return $null }
    $M = [regex]::Match($Header.Trim(), '^bytes=(\d*)-(\d*)\z')
    if (-not $M.Success) { return $null }
    $A = $M.Groups[1].Value; $B = $M.Groups[2].Value
    if ($A -eq '' -and $B -eq '') { return $null }
    if ($A -eq '') {
        # The last N bytes.
        $N = [long]$B
        if ($N -le 0 -or $Size -eq 0) { return 'unsatisfiable' }
        return ,([long[]]@([Math]::Max([long]0, $Size - $N), ($Size - 1)))
    }
    $Start = [long]$A
    if ($Start -ge $Size) { return 'unsatisfiable' }
    $End = $Size - 1
    if ($B -ne '') { $End = [Math]::Min([long]$B, $Size - 1) }
    if ($End -lt $Start) { return 'unsatisfiable' }
    return ,([long[]]@($Start, $End))
}

# GET/HEAD /api/basemap: the basemap file, whole or one byte range (206), as the viewer's PMTiles reader
# asks for it. The path is fixed by the server, never taken from the request. An If-Range that no
# longer matches (the file was replaced mid-read) gets the whole new file, so a reader never splices
# two versions together.
function Invoke-GetBasemapAction {
    param($Request, $Response, [string]$Path)
    if ([string]::IsNullOrEmpty($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = 'No offline basemap has been made yet. Run .\Update-Basemap.ps1 once while the internet is reachable.'; reason = 'no-basemap' }
        return
    }
    $Info = [System.IO.FileInfo]::new($Path)
    $Size = $Info.Length
    $ETag = Get-MapperFileETag -File $Info
    $Response.Headers['Accept-Ranges'] = 'bytes'
    $Response.Headers['Cache-Control'] = 'no-cache'
    $Response.Headers['ETag'] = $ETag
    $Response.Headers['Vary'] = 'Cookie'
    Add-MapperSecurityHeaders -Response $Response
    $RangeHeader = $null; $IfRange = $null
    try { $RangeHeader = [string]$Request.Headers['Range']; $IfRange = [string]$Request.Headers['If-Range'] } catch {}
    if ([string]::IsNullOrEmpty($RangeHeader) -and (Test-MapperETagMatch -Request $Request -ETag $ETag)) {
        $Response.StatusCode = 304
        $script:WebResponseStarted = $true
        try { $Response.OutputStream.Close() } catch {}
        return
    }
    if (-not [string]::IsNullOrEmpty($IfRange) -and $IfRange.Trim() -cne $ETag) { $RangeHeader = $null }
    $Range = Get-MapperByteRange -Header $RangeHeader -Size $Size
    if ($Range -is [string]) {
        $Response.Headers['Content-Range'] = "bytes */$Size"
        Send-WebJson -Response $Response -StatusCode 416 -Object @{ error = 'That byte range is outside the basemap file.'; reason = 'range' }
        return
    }
    [long]$Start = 0; [long]$End = $Size - 1
    if ($null -ne $Range) {
        $Start = $Range[0]; $End = $Range[1]
        $Response.StatusCode = 206
        $Response.Headers['Content-Range'] = "bytes $Start-$End/$Size"
    } else {
        $Response.StatusCode = 200
    }
    [long]$Count = [Math]::Max([long]0, $End - $Start + 1)
    $Response.ContentType = 'application/octet-stream'
    $Response.ContentLength64 = $Count
    $script:WebResponseStarted = $true
    $Out = $Response.OutputStream
    $Fs = $null
    try {
        if ([string]$Request.HttpMethod -eq 'HEAD' -or $Count -eq 0) { return }
        $Live = Test-MapperLiveResponse $Response
        $Fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete', 65536)
        [void]$Fs.Seek($Start, [System.IO.SeekOrigin]::Begin)
        $Buf = New-Object byte[] 65536
        [long]$Left = $Count
        while ($Left -gt 0) {
            $N = $Fs.Read($Buf, 0, [int][Math]::Min([long]$Buf.Length, $Left))
            if ($N -le 0) { break }
            Write-MapperStreamBytes -Stream $Out -Bytes $Buf -Offset 0 -Count $N -Live:$Live
            $Left -= $N
        }
    } finally {
        if ($Fs) { $Fs.Dispose() }
        try { $Out.Close() } catch {}
    }
}

# ---- labels and icons: glyphs and the sprite ------------------------------------------------------
# The vector tiles hold the street and place names, but MapLibre draws text from glyph files (signed
# distance fields, one file per font per block of 256 code points) and icons from a sprite sheet. The
# Protomaps basemap style asks for these fonts and this sprite. Save-MapperBasemapAssets copies them
# into Basemap\assets\ at install; Invoke-GetBasemapAssetAction serves them. Without them the viewer
# draws the basemap with no labels or icons.
$script:BasemapAssetsSource = 'https://raw.githubusercontent.com/protomaps/basemaps-assets/main'
$script:BasemapFonts = @('Noto Sans Regular', 'Noto Sans Medium', 'Noto Sans Italic')
# Basic Latin and Latin-1, Latin Extended-A/B, IPA and Greek, Cyrillic, Latin Extended Additional, and
# general punctuation: what English place names use. Names in other scripts are left unlabelled.
$script:BasemapGlyphStarts = @(0, 256, 512, 768, 1024, 7680, 8192)
$script:BasemapSpriteName = 'dark'
$script:BasemapSpriteFiles = @('dark.json', 'dark.png', 'dark@2x.json', 'dark@2x.png')

function Get-MapperBasemapAssetsDir {
    param([Parameter(Mandatory = $true)][string]$BasemapPath)
    return (Join-Path (Split-Path -Parent $BasemapPath) 'assets')
}

# Copies the glyphs and the sprite from -Source (the basemaps-assets repository on GitHub, or a folder
# laid out the same way: fonts\<font>\<start>-<end>.pbf and sprites\v4\dark*.{json,png}) into
# -Directory. Each file is written whole or not at all, and a file that cannot be fetched leaves the
# copy already there in place. Returns @{ Files; Bytes; Failed = @(relative paths) }.
function Save-MapperBasemapAssets {
    param([Parameter(Mandatory = $true)][string]$Directory, [string]$Source = $script:BasemapAssetsSource,
          [int]$TimeoutSeconds = 30, [scriptblock]$Fetch)
    if (-not $Fetch) {
        if ($Source -match '^https?://') {
            try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12 } catch {}
            $Base = $Source.TrimEnd('/')
            $Fetch = {
                param([string]$Rel)
                $Url = $Base + '/' + (($Rel -split '/' | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/')
                $Req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($Url)
                $Req.Timeout = $TimeoutSeconds * 1000; $Req.ReadWriteTimeout = $TimeoutSeconds * 1000
                $Req.UserAgent = 'PS_NetworkMapper-basemap'
                $Resp = $null
                try {
                    $Resp = $Req.GetResponse()
                    $Ms = New-Object System.IO.MemoryStream
                    $Resp.GetResponseStream().CopyTo($Ms)
                    return ,$Ms.ToArray()
                } finally { if ($Resp) { $Resp.Dispose() } }
            }.GetNewClosure()
        } else {
            $Root = [System.IO.Path]::GetFullPath($Source)
            if (-not (Test-Path -LiteralPath $Root -PathType Container)) { throw "Basemap assets folder not found: $Source" }
            $Fetch = { param([string]$Rel) return ,[System.IO.File]::ReadAllBytes((Join-Path $Root ($Rel -replace '/', [System.IO.Path]::DirectorySeparatorChar))) }.GetNewClosure()
        }
    }
    $Wanted = New-Object System.Collections.Generic.List[string]
    foreach ($F in $script:BasemapFonts) { foreach ($G in $script:BasemapGlyphStarts) { $Wanted.Add("fonts/$F/$G-$($G + 255).pbf") } }
    foreach ($F in $script:BasemapSpriteFiles) { $Wanted.Add("sprites/v4/$F") }
    $Failed = New-Object System.Collections.Generic.List[string]
    [int]$Files = 0; [long]$Bytes = 0
    foreach ($Rel in $Wanted) {
        try { $Data = & $Fetch $Rel } catch { $Failed.Add($Rel); continue }
        if ($null -eq $Data -or $Data.Length -eq 0) { $Failed.Add($Rel); continue }
        $Dest = Join-Path $Directory ($Rel -replace '/', [System.IO.Path]::DirectorySeparatorChar)
        $Dir = Split-Path -Parent $Dest
        if (-not (Test-Path -LiteralPath $Dir)) { $null = New-Item -ItemType Directory -Path $Dir -Force }
        $Tmp = $Dest + '.part'
        [System.IO.File]::WriteAllBytes($Tmp, [byte[]]$Data)
        if (Test-Path -LiteralPath $Dest) { [System.IO.File]::Delete($Dest) }
        [System.IO.File]::Move($Tmp, $Dest)
        $Files++; $Bytes += $Data.Length
    }
    return @{ Files = $Files; Bytes = $Bytes; Failed = $Failed.ToArray() }
}

# Which of the assets are on disk: @{ glyphs; sprite }. glyphs needs the Basic Latin block of every
# font; sprite needs both resolutions.
function Get-MapperBasemapAssetState {
    param([string]$BasemapPath)
    $State = @{ glyphs = $false; sprite = $false }
    if ([string]::IsNullOrEmpty($BasemapPath)) { return $State }
    $Dir = Get-MapperBasemapAssetsDir -BasemapPath $BasemapPath
    $Fonts = Join-Path $Dir 'fonts'
    $State.glyphs = @($script:BasemapFonts | Where-Object { -not (Test-Path -LiteralPath (Join-Path (Join-Path $Fonts $_) '0-255.pbf') -PathType Leaf) }).Count -eq 0
    $Sprites = Join-Path (Join-Path $Dir 'sprites') 'v4'
    $State.sprite = @($script:BasemapSpriteFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Path $Sprites $_) -PathType Leaf) }).Count -eq 0
    return $State
}

# GET /api/basemap/glyphs/<font>/<start>-<end>.pbf and /api/basemap/sprite[@2x].{json,png}. -UrlPath
# is the request's (still percent-encoded) path; returns $false when it is not one of these, so the
# caller can go on. Only the known fonts and whole 256-code-point blocks are served, from the folder
# the server chose. A block that was not downloaded answers 200 with no glyphs, which MapLibre takes
# as "nothing to draw" rather than retrying.
function Invoke-GetBasemapAssetAction {
    param($Request, $Response, [string]$UrlPath, [string]$BasemapPath)
    $File = $null; $Type = $null; $EmptyOk = $false
    if ($UrlPath -cmatch '^/api/basemap/glyphs/([A-Za-z%0-9 ,]{1,120})/([0-9]{1,5})-([0-9]{1,5})\.pbf\z') {
        $Font = [Uri]::UnescapeDataString($Matches[1])
        [int]$Start = $Matches[2]; [int]$End = $Matches[3]
        # A fontstack can list fallbacks ("A,B"); the first known one is served.
        $Pick = @($Font -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $script:BasemapFonts -ccontains $_ }) | Select-Object -First 1
        if (-not $Pick -or ($Start % 256) -ne 0 -or $End -ne ($Start + 255) -or $End -gt 65535) {
            Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = 'No such glyph range.'; reason = 'not-found' }
            return $true
        }
        $File = Join-Path (Join-Path (Join-Path (Get-MapperBasemapAssetsDir -BasemapPath $BasemapPath) 'fonts') $Pick) "$Start-$End.pbf"
        $Type = 'application/x-protobuf'; $EmptyOk = $true
    } elseif ($UrlPath -cmatch '^/api/basemap/sprite(@2x)?\.(json|png)\z') {
        $File = Join-Path (Join-Path (Join-Path (Get-MapperBasemapAssetsDir -BasemapPath $BasemapPath) 'sprites') 'v4') ($script:BasemapSpriteName + $Matches[1] + '.' + $Matches[2])
        if ($Matches[2] -eq 'json') { $Type = 'application/json' } else { $Type = 'image/png' }
    } else {
        return $false
    }
    $Bytes = $null
    if ([string]::IsNullOrEmpty($BasemapPath)) { $File = $null }
    if ($File -and (Test-Path -LiteralPath $File -PathType Leaf)) { $Bytes = [System.IO.File]::ReadAllBytes($File) }
    elseif ($EmptyOk) { $Bytes = New-Object byte[] 0 }
    else {
        Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = 'The basemap icons have not been downloaded. Run .\Update-Basemap.ps1 while the internet is reachable.'; reason = 'no-sprite' }
        return $true
    }
    Add-MapperSecurityHeaders -Response $Response
    # Fixed for a given install; a re-run of Update-Basemap changes them rarely, so an hour is plenty.
    $Response.Headers['Cache-Control'] = 'private, max-age=3600'
    $Response.StatusCode = 200
    $Response.ContentType = $Type
    $Response.ContentLength64 = $Bytes.Length
    $script:WebResponseStarted = $true
    $Out = $Response.OutputStream
    try {
        if ($Bytes.Length -gt 0 -and [string]$Request.HttpMethod -ne 'HEAD') { $Out.Write($Bytes, 0, $Bytes.Length) }
    } finally { try { $Out.Close() } catch {} }
    return $true
}

# What the viewer needs to decide whether to use the offline basemap: @{ available; bytes; modified;
# minZoom; maxZoom; bounds = [w, s, e, n]; tileType; source; glyphs; sprite }.
function Get-MapperBasemapInfo {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @{ available = $false } }
    $Info = [System.IO.FileInfo]::new($Path)
    $Fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
    try {
        $Bytes = New-Object byte[] $script:PmtHeaderBytes
        $null = $Fs.Read($Bytes, 0, $Bytes.Length)
    } finally { $Fs.Dispose() }
    try { $H = ConvertFrom-PmtHeader -Bytes $Bytes } catch { return @{ available = $false; error = "$($_.Exception.Message)" } }
    $Source = $null
    $Side = [System.IO.Path]::ChangeExtension($Path, '.json')
    if (Test-Path -LiteralPath $Side -PathType Leaf) { try { $Source = [string](([System.IO.File]::ReadAllText($Side) | ConvertFrom-Json).source) } catch {} }
    # A local source is named by its file name only: the status is readable by wall displays too.
    if ($Source -and $Source -notmatch '^https?://') { $Source = @($Source -split '[\\/]')[-1] }
    $Assets = Get-MapperBasemapAssetState -BasemapPath $Path
    $Types = @{ 1 = 'mvt'; 2 = 'png'; 3 = 'jpg'; 4 = 'webp'; 5 = 'avif' }
    $Type = 'unknown'
    if ($Types.ContainsKey($H.TileType)) { $Type = $Types[$H.TileType] }
    return @{
        available = $true; bytes = $Info.Length; modified = $Info.LastWriteTimeUtc.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
        minZoom = $H.MinZoom; maxZoom = $H.MaxZoom; bounds = @($H.MinLon, $H.MinLat, $H.MaxLon, $H.MaxLat); tileType = $Type; source = $Source
        glyphs = $Assets.glyphs; sprite = $Assets.sprite
    }
}

function Invoke-GetBasemapStatusAction {
    param($Response, [string]$Path)
    Send-WebJson -Response $Response -StatusCode 200 -Object (Get-MapperBasemapInfo -Path $Path)
}

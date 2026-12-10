# Shared filesystem-write helpers. Dot-source it rather than running it.

# Raw [System.IO.File] calls resolve a relative path against [Environment]::CurrentDirectory, which
# PowerShell does NOT keep in step with $PWD. The leaf is rejoined rather than resolved because the
# target often doesn't exist yet, which Convert-Path rejects.
function Resolve-PathForDotNetIo {
    param([Parameter(Mandatory = $true)][string]$Path)

    $Dir = Split-Path -Path $Path -Parent
    $Leaf = Split-Path -Path $Path -Leaf
    $ResolvedDir = if ([string]::IsNullOrEmpty($Dir)) { Convert-Path -LiteralPath '.' } else { Convert-Path -LiteralPath $Dir }
    return Join-Path $ResolvedDir $Leaf
}

# Swaps an already-written temp file into place in a single rename, so a crash mid-write can never
# leave $DestinationPath truncated. File.Replace rather than File.Move(overwrite), which doesn't
# exist on .NET Framework; Replace requires $dst to already exist, hence the placeholder.
# [NullString]::Value for the backup argument: a bare $null coerces to "" and Replace rejects that.
#
# Retried on a sharing violation. The destination is a live snapshot: antivirus scans each new file,
# and the web server's snapshot endpoint ReadAllBytes it, so a Replace can collide with either and
# throw IOException (sharing violation) or UnauthorizedAccessException (a handle with pending delete).
# For the final write of a crawl nothing retries after this, so one collision lost the whole result.
# Five tries with a doubling back-off (100ms .. 1.6s, ~3s in all) outlast an AV scan or one read of a
# large snapshot. Anything else - a missing source, a bad path - is not transient and throws at once.
function Move-FileAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestinationPath,
        [ValidateRange(1, 20)][int]$MaxAttempts = 5,
        [ValidateRange(0, 10000)][int]$InitialDelayMilliseconds = 100,
        # Test seam: replaces the File.Replace call, taking (source, destination). Not for production use.
        [scriptblock]$ReplaceAction
    )

    $ResolvedSource = Convert-Path -LiteralPath $SourcePath
    $ResolvedDestination = Resolve-PathForDotNetIo -Path $DestinationPath

    $Delay = $InitialDelayMilliseconds
    for ($Attempt = 1; $Attempt -le $MaxAttempts; $Attempt++) {
        try {
            # Inside the loop: a reader that held the destination open with FileShare.Delete can leave
            # it gone between attempts, and Replace requires it to exist.
            if (-not (Test-Path -LiteralPath $ResolvedDestination)) {
                New-Item -ItemType File -Path $ResolvedDestination -Force | Out-Null
            }
            if ($ReplaceAction) {
                & $ReplaceAction $ResolvedSource $ResolvedDestination
            } else {
                [System.IO.File]::Replace($ResolvedSource, $ResolvedDestination, [NullString]::Value)
            }
            return
        } catch {
            # A .NET exception thrown from a method call arrives wrapped in MethodInvocationException;
            # a scriptblock's `throw [IOException]` arrives as itself. Walk the chain for either.
            $Inner = $_.Exception
            $Transient = $false
            while ($null -ne $Inner) {
                # FileNotFoundException/DirectoryNotFoundException derive from IOException but are not
                # going to clear up by waiting.
                if (($Inner -is [System.IO.IOException] -and $Inner -isnot [System.IO.FileNotFoundException] -and
                        $Inner -isnot [System.IO.DirectoryNotFoundException]) -or
                    $Inner -is [System.UnauthorizedAccessException]) {
                    $Transient = $true
                    break
                }
                $Inner = $Inner.InnerException
            }
            if (-not $Transient -or $Attempt -ge $MaxAttempts) { throw }
            Start-Sleep -Milliseconds $Delay
            $Delay = $Delay * 2
        }
    }
}

# Write-then-Move-FileAtomic wrapper. The temp name mixes $PID with a GUID so two near-simultaneous
# writers can't collide. -LiteralPath throughout avoids glob-interpreting bracket characters.
function Set-FileContentAtomic {
    param(
        [Parameter(Mandatory = $true)][string]$DestinationPath,
        [Parameter(Mandatory = $true)][string]$Content,
        [string]$Encoding = 'utf8',
        # Off by default, matching Out-File's own default of a trailing newline.
        [switch]$NoNewline
    )

    $TempPath = "$DestinationPath.$PID.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        Set-Content -LiteralPath $TempPath -Value $Content -Encoding $Encoding -NoNewline:$NoNewline
        Move-FileAtomic -SourcePath $TempPath -DestinationPath $DestinationPath
    } finally {
        if (Test-Path -LiteralPath $TempPath) { Remove-Item -LiteralPath $TempPath -Force }
    }
}

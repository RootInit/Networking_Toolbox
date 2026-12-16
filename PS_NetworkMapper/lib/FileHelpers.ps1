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

# True on Windows (5.1 and pwsh 7); $IsWindows does not exist on 5.1.
function Test-FileHelpersWindows {
    return ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
}

# An ACL with one full-control entry for the current user and nothing inherited (Windows only).
function New-OwnerOnlyFileSecurity {
    $Sec = New-Object System.Security.AccessControl.FileSecurity
    $Sec.SetAccessRuleProtection($true, $false)
    $User = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $Sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($User, [System.Security.AccessControl.FileSystemRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)))
    return $Sec
}

# Gives an existing file the owner-only ACL (Windows) or mode 600 (elsewhere). Throws on failure.
function Set-OwnerOnlyFileAccess {
    param([Parameter(Mandatory = $true)][string]$Path)
    $Full = Resolve-PathForDotNetIo -Path $Path
    if (Test-FileHelpersWindows) {
        $Sec = New-OwnerOnlyFileSecurity
        # .NET Framework (5.1) has File.SetAccessControl; .NET (pwsh 7) has it as an extension method.
        if ([System.IO.File].GetMethod('SetAccessControl', [type[]]@([string], [System.Security.AccessControl.FileSecurity]))) {
            [System.IO.File]::SetAccessControl($Full, $Sec)
        } else {
            [System.IO.FileSystemAclExtensions]::SetAccessControl((New-Object System.IO.FileInfo($Full)), $Sec)
        }
        return
    }
    $ModeType = 'System.IO.UnixFileMode' -as [type]
    if ($ModeType) { [System.IO.File]::SetUnixFileMode($Full, [System.IO.UnixFileMode]'UserRead, UserWrite') }
    else { & chmod 600 -- $Full; if ($LASTEXITCODE -ne 0) { throw "chmod 600 failed on $Full" } }
}

# Creates -Path as a new, empty file that only the current user can open, restricted from the moment it
# exists: on Windows the ACL is given at creation (FileStream with a FileSecurity on .NET Framework,
# FileSystemAclExtensions.Create on .NET); elsewhere the file is created with mode 600 (.NET 7+) or
# chmod 600 before anything is written. Throws if the file exists or cannot be restricted.
function New-OwnerOnlyFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    $Full = Resolve-PathForDotNetIo -Path $Path
    $Fs = $null
    try {
        if (Test-FileHelpersWindows) {
            $Sec = New-OwnerOnlyFileSecurity
            $Rights = [System.Security.AccessControl.FileSystemRights]::Write
            if ($PSVersionTable.PSEdition -eq 'Core') {
                $Fs = [System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.FileInfo($Full)), [System.IO.FileMode]::CreateNew, $Rights, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::None, $Sec)
            } else {
                $Fs = New-Object System.IO.FileStream($Full, [System.IO.FileMode]::CreateNew, $Rights, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::None, $Sec)
            }
            return
        }
        $OptType = 'System.IO.FileStreamOptions' -as [type]
        if ($OptType -and ('System.IO.UnixFileMode' -as [type])) {
            $Opt = New-Object System.IO.FileStreamOptions
            $Opt.Mode = [System.IO.FileMode]::CreateNew
            $Opt.Access = [System.IO.FileAccess]::Write
            $Opt.UnixCreateMode = [System.IO.UnixFileMode]'UserRead, UserWrite'
            $Fs = New-Object System.IO.FileStream($Full, $Opt)
            $Fs.Dispose()
            $Fs = $null
            # The umask can only take bits away; this pins the mode to exactly 600.
            Set-OwnerOnlyFileAccess -Path $Full
            return
        }
        $Fs = New-Object System.IO.FileStream($Full, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $Fs.Dispose()
        $Fs = $null
        Set-OwnerOnlyFileAccess -Path $Full
    } finally {
        if ($Fs) { $Fs.Dispose() }
    }
}

# Swaps an already-written temp file into place in a single rename, so a crash mid-write can never
# leave $DestinationPath truncated. File.Replace rather than File.Move(overwrite), which doesn't
# exist on .NET Framework; Replace requires $dst to already exist, hence the placeholder.
# [NullString]::Value for the backup argument: a bare $null coerces to "" and Replace rejects that.
#
# -OwnerOnly: the destination stays readable by the current user only throughout. On Windows File.Replace
# keeps the REPLACED file's ACL, so the placeholder is created owner-only and an existing destination
# is restricted before the swap; elsewhere it is a rename, and the source's mode 600 carries over.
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
        [switch]$OwnerOnly,
        # Test seam: replaces the File.Replace call, taking (source, destination). Not for production use.
        [scriptblock]$ReplaceAction
    )

    $ResolvedSource = Convert-Path -LiteralPath $SourcePath
    $ResolvedDestination = Resolve-PathForDotNetIo -Path $DestinationPath

    # Best-effort, like the hardening it replaces: a volume without ACLs must not stop the save.
    if ($OwnerOnly -and (Test-FileHelpersWindows) -and (Test-Path -LiteralPath $ResolvedDestination)) {
        try { Set-OwnerOnlyFileAccess -Path $ResolvedDestination } catch { Write-Warning "Could not restrict '$ResolvedDestination' to the current user: $_" }
    }

    $Delay = $InitialDelayMilliseconds
    for ($Attempt = 1; $Attempt -le $MaxAttempts; $Attempt++) {
        try {
            # Inside the loop: a reader that held the destination open with FileShare.Delete can leave
            # it gone between attempts, and Replace requires it to exist.
            if (-not (Test-Path -LiteralPath $ResolvedDestination)) {
                if ($OwnerOnly) { New-OwnerOnlyFile -Path $ResolvedDestination }
                else { New-Item -ItemType File -Path $ResolvedDestination -Force | Out-Null }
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
# What it writes (Configuration.json with the switch login, the DPAPI store, snapshots with every
# config) is readable by the current user only at every step: the temp file is created owner-only
# before a byte is written (Set-Content truncates it and keeps its ACL / mode), and the swap keeps it so.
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
        New-OwnerOnlyFile -Path $TempPath
        Set-Content -LiteralPath $TempPath -Value $Content -Encoding $Encoding -NoNewline:$NoNewline
        Move-FileAtomic -SourcePath $TempPath -DestinationPath $DestinationPath -OwnerOnly
    } finally {
        if (Test-Path -LiteralPath $TempPath) { Remove-Item -LiteralPath $TempPath -Force }
    }
}

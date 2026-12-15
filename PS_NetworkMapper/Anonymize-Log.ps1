# GENERATED FILE - DO NOT EDIT. Built by tools/Build-AnonymizeLog.ps1 from tools/Anonymize-Log.template.ps1
# and the functions it needs from lib/LogAnonymizer.ps1, lib/AgentExport.ps1, lib/TopologyCrypto.ps1 and
# lib/FileHelpers.ps1. To change it, edit those files and regenerate (then commit both):
#     .\tools\Build-AnonymizeLog.ps1
# Run-Tests.ps1 fails when this file differs from a fresh build. Self-contained on purpose: copy it
# alone anywhere and run it. Runs on Windows PowerShell 5.1 and PowerShell 7.

<#
.SYNOPSIS
    Writes an anonymized copy of one or more log files, safe to share with an AI assistant, a forum
    or a vendor. A single self-contained file: copy it anywhere and run it.

.DESCRIPTION
    For each input file, <name>.anon<ext> is written next to it (Mapper_Debug.log ->
    Mapper_Debug.anon.log); a name that holds a real value is anonymized too
    (Raw_10.40.1.10.txt -> Raw_198.18.0.10.anon.txt).

    Host names, IPv4/IPv6 addresses, MACs, serial numbers, user names, port/LLDP descriptions,
    locations and domain names become consistent pseudonyms (sw-0001, host-0002, 198.18.4.17,
    2001:db8:1::5, aa:bb:cc:00:00:2a, SERIAL-0003, USER-0002, DESC-0011, LOC-0001, dom1.example).
    Secrets (password/secret/community/key values, $9$/$1$/$6$ hashes, Authorization headers,
    private keys) become <REDACTED> and are never mapped. Interface names, VLAN IDs, Junos versions,
    models, timestamps and error text stay readable.

    Pseudonyms are consistent across every file given in one run, and with -Map across runs.

    The pseudonym -> real map is written to <first-input-name>.anon-map.json (or -MapFile), never
    into -OutDir. DO NOT UPLOAD THE MAP: it turns every pseudonym back into the real value. Keep it
    to translate the answer you get back.

    A leak check then scans every output for registered real values, IP/MAC-shaped strings that are
    not pseudonyms, and secret patterns. A file with findings is NOT written (the findings are
    printed, masked) and the script exits 1, unless -Force.

    Anonymized is not public: the topology's shape, models, versions and error text remain, and a
    value no pattern recognizes (a person's name in a free-text note) can get through; list such
    values with -Seed. Skim the output before you share it.

    Inside PS_NetworkMapper, lib\Export-AnonymizedLogs.ps1 (or the server console's `anonymize`
    command) is the "zip the standard logs" variant: it collects Mapper_Debug.log, RawDumps,
    ChangeLog and the newest AgentDumps file into one zip, seeded from the newest snapshot.

.PARAMETER Path
    The files to anonymize. Wildcards are allowed (*.log), and files can be piped in
    (Get-ChildItem *.log | .\Anonymize-Log.ps1). Files that are themselves outputs of this script
    (*.anon.*, *.anon-map.json) are skipped.

.PARAMETER MorePaths
    Further files after the first, space-separated: .\Anonymize-Log.ps1 a.log b.log c.txt

.PARAMETER OutDir
    Write the copies to this folder instead of next to each input. The map is never written here.

.PARAMETER OutFile
    The output path, when there is exactly one input.

.PARAMETER MapFile
    Where to write the map. Default: <first-input-name>.anon-map.json next to the first input (or,
    with -Map, the -Map file itself, updated). ".enc" is appended when it is encrypted.

.PARAMETER Map
    An earlier run's map (.json or .json.enc): known values keep their pseudonyms and new ones are
    numbered after them, so separate runs stay consistent. The updated map is written back to it
    (encrypted again if it was) unless -MapFile says otherwise.

.PARAMETER Snapshot
    A PS_NetworkMapper snapshot (NetworkMap_*.json or .json.enc), or a folder holding them (the
    newest is used). Every host name, IP, MAC, serial, user and description it knows is registered
    first, so a bare switch name in an error message is caught too. Without it, only the pattern
    rules (and -Seed, -Map) apply.

.PARAMETER Seed
    Extra literal strings to replace wherever they appear as a word, e.g. a company name or the
    names of people: -Seed 'Acme Corp','Jane Doe'. Each becomes SEED-NNNN.

.PARAMETER Password
    The password for an encrypted -Snapshot / -Map, and for -EncryptMap, as a SecureString. When it
    is needed and not given, you are prompted (Read-Host -AsSecureString).

.PARAMETER EncryptMap
    Write the map encrypted (AES-256 + HMAC, PBKDF2; the PS_NetworkMapper envelope, which
    lib\Protect-MapperFile.ps1 -Decrypt opens). Prompts for a password unless -Password is given.

.PARAMETER DropOui
    Replace the MAC vendor prefix (OUI) too. By default it is kept, the rest of the MAC is a counter.

.PARAMETER AnonymizeVlanNames
    Replace VLAN names too (VLANNAME-NNNN). By default they are kept: they are usually generic and
    help debugging.

.PARAMETER Force
    Write a file even when the leak check finds something in it. Review that file before sharing it.

.EXAMPLE
    .\Anonymize-Log.ps1 Mapper_Debug.log

    Writes Mapper_Debug.anon.log and Mapper_Debug.anon-map.json next to it.

.EXAMPLE
    .\Anonymize-Log.ps1 .\RawDumps\*.txt, .\Mapper_Debug.log -OutDir C:\Temp\share

    Anonymizes all files with one consistent set of pseudonyms into C:\Temp\share. The map goes next
    to the first input, not into the share folder.

.EXAMPLE
    Get-ChildItem .\logs -Filter *.log | .\Anonymize-Log.ps1 -Snapshot .\Network_Maps -Seed 'Acme Corp'

    Seeds from the newest snapshot (asks for its password if it is encrypted) and always replaces
    "Acme Corp".

.EXAMPLE
    .\Anonymize-Log.ps1 today.log -Map .\Mapper_Debug.anon-map.json

    Continues the numbering of an earlier run: the same switch is sw-0003 in both outputs.

.EXAMPLE
    .\Anonymize-Log.ps1 Mapper_Debug.log -EncryptMap -DropOui -AnonymizeVlanNames
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('FullName')]
    [string[]]$Path,
    # Further files given space-separated (.\Anonymize-Log.ps1 a.log b.log), as in -Path.
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$MorePaths,
    [string]$OutDir,
    [string]$OutFile,
    [string]$MapFile,
    [string]$Map,
    [string]$Snapshot,
    [string[]]$Seed,
    [System.Security.SecureString]$Password,
    [switch]$EncryptMap,
    [switch]$DropOui,
    [switch]$AnonymizeVlanNames,
    [switch]$Force
)

begin {
$ErrorActionPreference = 'Stop'
$AnonLogInputs = [System.Collections.Generic.List[string]]::new()
$AnonLogProcessRan = $false

# ================================================================================================
# From lib/TopologyCrypto.ps1 (5 statement(s); generated - edit lib/TopologyCrypto.ps1, not this copy)
# ================================================================================================

# Single source of truth for the iteration count, so it can't drift between crawler and webserver. A
# function so it resolves through dot-sourcing layers. Safe to raise: it is stored per envelope.
function Get-TopologyPbkdf2Iterations {
    return 600000
}

# The SHA-256 Rfc2898DeriveBytes overload Get-TopologyKeyMaterial needs (the 3-arg constructor is
# SHA-1 only and derives different keys) requires .NET Framework 4.7.2+. Windows Server 2016 and
# Windows 10 up to 1709 ship 4.6.2/4.7/4.7.1 by default, so this is reachable on plausible targets.
# Without the check the shortfall surfaces from inside a password-retry loop, re-prompting three
# times for something no password can fix. Called once at startup, not at dot-source time.
function Assert-TopologyCryptoRuntime {
    $Signature = [type[]]@([string], [byte[]], [int], [System.Security.Cryptography.HashAlgorithmName])
    if ($null -eq [System.Security.Cryptography.Rfc2898DeriveBytes].GetConstructor($Signature)) {
        throw "This computer's .NET Framework is too old for the mapper's encryption (it needs .NET Framework 4.7.2 or later for PBKDF2-SHA256). Install .NET Framework 4.7.2+, run under PowerShell 7 (pwsh), or start with -NoEncryption."
    }
}

function Get-TopologyKeyMaterial {
    param(
        [Parameter(Mandatory=$true)][string]$Password,
        [Parameter(Mandatory=$true)][byte[]]$Salt,
        [Parameter(Mandatory=$true)][int]$Iterations
    )
    $Kdf = [System.Security.Cryptography.Rfc2898DeriveBytes]::new($Password, $Salt, $Iterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $KeyMaterial = $Kdf.GetBytes(64)
    $Kdf.Dispose()
    return @{ EncKey = $KeyMaterial[0..31]; MacKey = $KeyMaterial[32..63] }
}

# IV is fresh per call; caller derives EncKey/MacKey/Salt via Get-TopologyKeyMaterial.
function Protect-TopologyPayload {
    param(
        [Parameter(Mandatory=$true)][string]$PlainJson,
        [Parameter(Mandatory=$true)][byte[]]$EncKey,
        [Parameter(Mandatory=$true)][byte[]]$MacKey,
        [Parameter(Mandatory=$true)][byte[]]$Salt,
        [Parameter(Mandatory=$true)][int]$Iterations,
        [string]$Format = "PSNetworkMapper-EncryptedTopology"
    )

    $Aes = [System.Security.Cryptography.Aes]::Create()
    $Aes.KeySize = 256
    $Aes.Key = $EncKey
    $Aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $Aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $Aes.GenerateIV()
    $IvBytes = $Aes.IV

    $PlainBytes = [System.Text.Encoding]::UTF8.GetBytes($PlainJson)
    $Encryptor = $Aes.CreateEncryptor()
    $CipherBytes = $Encryptor.TransformFinalBlock($PlainBytes, 0, $PlainBytes.Length)
    $Encryptor.Dispose()
    $Aes.Dispose()

    $Hmac = [System.Security.Cryptography.HMACSHA256]::new($MacKey)
    # Hashed in two blocks rather than over ($IvBytes + $CipherBytes): PowerShell's + on byte[]
    # builds an Object[] and boxes every byte, which costs ~30x the ciphertext in memory and throws
    # "Array dimensions exceeded supported range" on a fleet-sized snapshot. The bytes fed to
    # HMACSHA256 are identical, so the envelope stays compatible with topology-crypto.js.
    $null = $Hmac.TransformBlock($IvBytes, 0, $IvBytes.Length, $null, 0)
    $null = $Hmac.TransformFinalBlock($CipherBytes, 0, $CipherBytes.Length)
    $MacBytes = $Hmac.Hash
    $Hmac.Dispose()

    return [ordered]@{
        format       = $Format
        version      = 1
        kdf          = "PBKDF2-SHA256"
        iterations   = $Iterations
        cipher       = "AES-256-CBC"
        macAlgorithm = "HMAC-SHA256"
        salt         = [Convert]::ToBase64String($Salt)
        iv           = [Convert]::ToBase64String($IvBytes)
        mac          = [Convert]::ToBase64String($MacBytes)
        ciphertext   = [Convert]::ToBase64String($CipherBytes)
    }
}

# Must stay in lockstep with topology-crypto.js's decryptEnvelope. Verifies the HMAC before
# decrypting, so a wrong password fails with one clear error instead of an AES padding exception.
function Unprotect-TopologyPayload {
    param(
        [Parameter(Mandatory=$true)]$Envelope,
        [Parameter(Mandatory=$true)][string]$Password,
        [string[]]$ExpectedFormats = @("PSNetworkMapper-EncryptedTopology")
    )

    if (-not $Envelope -or $ExpectedFormats -cnotcontains $Envelope.format) {
        throw "Not a recognized encrypted file: its format is '$(if ($Envelope) { $Envelope.format })', expected $($ExpectedFormats -join ' or '). Check that this is the right file (a snapshot, Configuration.json.enc, or an anonymizer map)."
    }
    # PowerShell's -ne coerces the right operand, so a JSON string "1" compares equal - check the type.
    if ($Envelope.version -isnot [int] -and $Envelope.version -isnot [long] -and $Envelope.version -isnot [double] -and $Envelope.version -isnot [decimal]) {
        throw "Unsupported envelope version: $($Envelope.version). The file is damaged, or was written by a newer PS_NetworkMapper."
    }
    if ($Envelope.version -cne 1) {
        throw "Unsupported envelope version: $($Envelope.version). The file is damaged, or was written by a newer PS_NetworkMapper."
    }
    if ($Envelope.kdf -cne "PBKDF2-SHA256" -or $Envelope.cipher -cne "AES-256-CBC" -or $Envelope.macAlgorithm -cne "HMAC-SHA256") {
        throw "Unsupported encryption parameters: $($Envelope.kdf)/$($Envelope.cipher)/$($Envelope.macAlgorithm). The file is damaged, or was written by a newer PS_NetworkMapper."
    }
    # Same bounds as topology-crypto.js - a CPU-burn guard against a tampered file, not a security
    # boundary. A numeric runtime type is required, mirroring the JS Number.isInteger check.
    $IterationsValue = $Envelope.iterations
    $IsNumericType = $IterationsValue -is [int] -or $IterationsValue -is [long] -or $IterationsValue -is [double] -or $IterationsValue -is [decimal]
    if (-not $IsNumericType) {
        throw "Iteration count out of range: $($Envelope.iterations)"
    }
    # 1e300 parses as a double whose [long] cast throws before the range check - bound it as a double.
    if ($IterationsValue -lt [long]::MinValue -or $IterationsValue -gt [long]::MaxValue) {
        throw "Iteration count out of range: $($Envelope.iterations)"
    }
    $IterCheck = [long]$IterationsValue
    if ($IterCheck -ne $IterationsValue -or $IterCheck -lt 1000 -or $IterCheck -gt 5000000) {
        throw "Iteration count out of range: $($Envelope.iterations)"
    }

    try {
        $SaltBytes = [Convert]::FromBase64String($Envelope.salt)
        $IvBytes = [Convert]::FromBase64String($Envelope.iv)
        $CipherBytes = [Convert]::FromBase64String($Envelope.ciphertext)
        $MacBytes = [Convert]::FromBase64String($Envelope.mac)
    } catch {
        throw "Incorrect password, or the file is corrupted."
    }

    # FromBase64String("") succeeds with a 0-length array, escaping the catch above and surfacing as
    # a raw binding exception downstream instead of this function's clean error.
    if ($SaltBytes.Length -eq 0 -or $IvBytes.Length -eq 0 -or $CipherBytes.Length -eq 0 -or $MacBytes.Length -eq 0) {
        throw "Incorrect password, or the file is corrupted."
    }
    # Below PBKDF2's 8-byte salt minimum, Rfc2898DeriveBytes throws a raw exception on some runtimes.
    if ($SaltBytes.Length -lt 8) {
        throw "Incorrect password, or the file is corrupted."
    }

    $KeyMaterial = Get-TopologyKeyMaterial -Password $Password -Salt $SaltBytes -Iterations $IterCheck

    $Hmac = [System.Security.Cryptography.HMACSHA256]::new($KeyMaterial.MacKey)
    # Two blocks, not ($IvBytes + $CipherBytes) - see the note in Protect-TopologyPayload.
    $null = $Hmac.TransformBlock($IvBytes, 0, $IvBytes.Length, $null, 0)
    $null = $Hmac.TransformFinalBlock($CipherBytes, 0, $CipherBytes.Length)
    $ComputedMac = $Hmac.Hash
    $Hmac.Dispose()

    # Not constant-time - acceptable for a localhost-only server with a single local operator.
    $MacOk = $ComputedMac.Length -eq $MacBytes.Length
    if ($MacOk) {
        for ($i = 0; $i -lt $ComputedMac.Length; $i++) {
            if ($ComputedMac[$i] -ne $MacBytes[$i]) { $MacOk = $false; break }
        }
    }
    if (-not $MacOk) { throw "Incorrect password, or the file is corrupted." }

    $Aes = [System.Security.Cryptography.Aes]::Create()
    $Aes.KeySize = 256
    $Aes.Key = $KeyMaterial.EncKey
    $Aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $Aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $Aes.IV = $IvBytes

    $Decryptor = $Aes.CreateDecryptor()
    $PlainBytes = $Decryptor.TransformFinalBlock($CipherBytes, 0, $CipherBytes.Length)
    $Decryptor.Dispose()
    $Aes.Dispose()

    return [System.Text.Encoding]::UTF8.GetString($PlainBytes)
}

# ================================================================================================
# From lib/FileHelpers.ps1 (3 statement(s); generated - edit lib/FileHelpers.ps1, not this copy)
# ================================================================================================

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

# ================================================================================================
# From lib/AgentExport.ps1 (13 statement(s); generated - edit lib/AgentExport.ps1, not this copy)
# ================================================================================================

# Serialized snapshots store an empty array as null and a single item as a bare object. Callers wrap
# the call in @() - this function streams items, so a one-item result would otherwise unwrap.
function ConvertTo-AgentList {
    param($Value)
    if ($null -eq $Value) { return }
    if ($Value -is [string] -or $Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) {
        return $Value
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        foreach ($Item in $Value) { if ($null -ne $Item) { $Item } }
        return
    }
    return $Value
}

# Windows PowerShell 5.1's ConvertFrom-Json is slow and size-limited on a fleet snapshot (tens of
# MB), so 5.1 uses JavaScriptSerializer directly; pwsh 7 uses -AsHashtable, which is faster than
# building PSCustomObjects. Either way the result is dictionaries and object[] arrays.
function ConvertFrom-AgentJsonText {
    param([Parameter(Mandatory = $true)][string]$Text)
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        try {
            return (ConvertFrom-Json -InputObject $Text -AsHashtable)
        } catch {
            # -AsHashtable rejects keys that differ only by case; PSCustomObject tolerates them.
            return (ConvertFrom-Json -InputObject $Text)
        }
    }
    Add-Type -AssemblyName System.Web.Extensions
    $Serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $Serializer.MaxJsonLength = [int]::MaxValue
    $Serializer.RecursionLimit = 1000
    return $Serializer.DeserializeObject($Text)
}

# pwsh 7's ConvertFrom-Json turns ISO-8601 strings into DateTime; 5.1's serializer leaves them as
# strings. Rendered back to the text the snapshot held, so both runtimes produce the same output.
function Format-AgentDate {
    param($Value)
    if ($Value -isnot [datetime]) { return $Value }
    $Ci = [System.Globalization.CultureInfo]::InvariantCulture
    if ($Value.Kind -eq [System.DateTimeKind]::Utc) { return $Value.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $Ci) }
    if ($Value.Kind -eq [System.DateTimeKind]::Local) { return $Value.ToString('o', $Ci) }
    return $Value.ToString('yyyy-MM-ddTHH:mm:ss.FFFFFFF', $Ci).TrimEnd('.')
}

function ConvertTo-AgentJsonString {
    param([string]$Text)
    $S = $Text.Replace('\', '\\').Replace('"', '\"').Replace("`r", '\r').Replace("`n", '\n').Replace("`t", '\t')
    if ($S -match '[\x00-\x1f]') {
        $S = [regex]::Replace($S, '[\x00-\x1f]', { param($M) '\u{0:x4}' -f [int][char]$M.Value })
    }
    return '"' + $S + '"'
}

function Test-AgentJsonScalar {
    param($Value)
    if ($null -eq $Value) { return $true }
    if ($Value -is [string] -or $Value -is [bool] -or $Value -is [char] -or $Value -is [datetime] -or $Value -is [enum]) { return $true }
    if ($Value -is [System.ValueType]) { return $true }
    return $false
}

function Get-AgentJsonEntries {
    param($Value)
    # Returns ordered (name, value) pairs for a dictionary or PSCustomObject; $null if neither.
    if ($Value -is [System.Collections.IDictionary]) {
        $Out = New-Object System.Collections.Generic.List[object]
        foreach ($K in $Value.Keys) { $Out.Add(@([string]$K, $Value[$K])) }
        return , $Out
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $Out = New-Object System.Collections.Generic.List[object]
        foreach ($P in $Value.PSObject.Properties) { $Out.Add(@([string]$P.Name, $P.Value)) }
        return , $Out
    }
    return $null
}

function Write-AgentJsonValue {
    param([System.Text.StringBuilder]$Sb, $Value, [int]$Level, [int]$MaxDepth)
    if ($null -eq $Value) { [void]$Sb.Append('null'); return }
    if ($Value -is [string]) { [void]$Sb.Append((ConvertTo-AgentJsonString $Value)); return }
    if ($Value -is [char]) { [void]$Sb.Append((ConvertTo-AgentJsonString ([string]$Value))); return }
    if ($Value -is [bool]) { if ($Value) { [void]$Sb.Append('true') } else { [void]$Sb.Append('false') }; return }
    if ($Value -is [datetime]) { [void]$Sb.Append((ConvertTo-AgentJsonString (Format-AgentDate $Value))); return }
    if ($Value -is [enum]) { [void]$Sb.Append((ConvertTo-AgentJsonString ([string]$Value))); return }
    if ($Value -is [double] -or $Value -is [single]) {
        if ([double]::IsNaN($Value) -or [double]::IsInfinity($Value)) { [void]$Sb.Append('null'); return }
        [void]$Sb.Append(([double]$Value).ToString('R', [System.Globalization.CultureInfo]::InvariantCulture)); return
    }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [decimal] -or $Value -is [int16] -or $Value -is [byte] -or $Value -is [uint32] -or $Value -is [uint64] -or $Value -is [sbyte] -or $Value -is [uint16]) {
        [void]$Sb.Append(([System.IConvertible]$Value).ToString([System.Globalization.CultureInfo]::InvariantCulture)); return
    }
    if ($Value -is [System.Security.SecureString]) { [void]$Sb.Append('"<REDACTED>"'); return }
    if ($Level -ge $MaxDepth) { [void]$Sb.Append((ConvertTo-AgentJsonString ([string]$Value))); return }

    $Pad = ' ' * ($Level + 1)
    $Entries = Get-AgentJsonEntries $Value
    if ($null -ne $Entries) {
        if ($Entries.Count -eq 0) { [void]$Sb.Append('{}'); return }
        # An object whose values are all scalars goes on one line: a port row stays one row.
        $Flat = $true
        foreach ($E in $Entries) { if (-not (Test-AgentJsonScalar $E[1])) { $Flat = $false; break } }
        if ($Flat) {
            [void]$Sb.Append('{')
            $First = $true
            foreach ($E in $Entries) {
                if (-not $First) { [void]$Sb.Append(', ') }
                $First = $false
                [void]$Sb.Append((ConvertTo-AgentJsonString $E[0])).Append(': ')
                Write-AgentJsonValue -Sb $Sb -Value $E[1] -Level ($Level + 1) -MaxDepth $MaxDepth
            }
            [void]$Sb.Append('}')
            return
        }
        [void]$Sb.Append("{`n")
        $First = $true
        foreach ($E in $Entries) {
            if (-not $First) { [void]$Sb.Append(",`n") }
            $First = $false
            [void]$Sb.Append($Pad).Append((ConvertTo-AgentJsonString $E[0])).Append(': ')
            Write-AgentJsonValue -Sb $Sb -Value $E[1] -Level ($Level + 1) -MaxDepth $MaxDepth
        }
        [void]$Sb.Append("`n").Append(' ' * $Level).Append('}')
        return
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $Items = @(foreach ($I in $Value) { , $I })
        if ($Items.Count -eq 0) { [void]$Sb.Append('[]'); return }
        $Flat = $true
        foreach ($I in $Items) { if (-not (Test-AgentJsonScalar $I)) { $Flat = $false; break } }
        if ($Flat) {
            [void]$Sb.Append('[')
            for ($X = 0; $X -lt $Items.Count; $X++) {
                if ($X -gt 0) { [void]$Sb.Append(', ') }
                Write-AgentJsonValue -Sb $Sb -Value $Items[$X] -Level ($Level + 1) -MaxDepth $MaxDepth
            }
            [void]$Sb.Append(']')
            return
        }
        [void]$Sb.Append("[`n")
        for ($X = 0; $X -lt $Items.Count; $X++) {
            if ($X -gt 0) { [void]$Sb.Append(",`n") }
            [void]$Sb.Append($Pad)
            Write-AgentJsonValue -Sb $Sb -Value $Items[$X] -Level ($Level + 1) -MaxDepth $MaxDepth
        }
        [void]$Sb.Append("`n").Append(' ' * $Level).Append(']')
        return
    }
    [void]$Sb.Append((ConvertTo-AgentJsonString ([string]$Value)))
}

# Own serializer rather than ConvertTo-Json: identical output on 5.1 and 7 (5.1 wraps some arrays as
# {value,Count}), nulls preserved, and flat objects kept on one line so a dump stays readable.
function ConvertTo-AgentJson {
    param($InputObject, [int]$MaxDepth = 60)
    $Sb = New-Object System.Text.StringBuilder
    Write-AgentJsonValue -Sb $Sb -Value $InputObject -Level 0 -MaxDepth $MaxDepth
    return $Sb.ToString()
}

# Newest first. The timestamp in the file name orders them; LastWriteTime breaks ties / odd names.
function Get-AgentSnapshotFiles {
    param([Parameter(Mandatory = $true)][string]$SnapshotDir)
    if (-not (Test-Path -LiteralPath $SnapshotDir -PathType Container)) { return }
    $Files = @(Get-ChildItem -LiteralPath $SnapshotDir -File |
        Where-Object { $_.Name -match '^NetworkMap_.*\.json(\.enc)?$' -and $_.Name -notmatch '\.tmp(\.json)?(\.enc)?$' })
    $Rows = foreach ($F in $Files) {
        $Stamp = $F.LastWriteTimeUtc
        $M = [regex]::Match($F.Name, '^NetworkMap_(\d{4}-\d{2}-\d{2}_\d{6})')
        if ($M.Success) {
            $Parsed = [datetime]::MinValue
            # The name carries local time; compared in UTC, like LastWriteTimeUtc of the odd names.
            if ([datetime]::TryParseExact($M.Groups[1].Value, 'yyyy-MM-dd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$Parsed)) { $Stamp = $Parsed.ToUniversalTime() }
        }
        [PSCustomObject]@{ File = $F; Stamp = $Stamp }
    }
    $Rows | Sort-Object -Property @{ Expression = 'Stamp'; Descending = $true }, @{ Expression = { $_.File.LastWriteTimeUtc }; Descending = $true } | ForEach-Object { $_.File }
}

# Junos keywords whose next token is a secret. Hyphenated ones are listed whole: the lookbehind
# keeps 'password' from matching inside 'authentication-password', which is listed itself. An NTP
# 'authentication-key <id> type <t> value <secret>' keeps its key id; the value is redacted.
# (One statement: tools\Build-AnonymizeLog.ps1 copies assignments that functions read, not the
# variables those assignments read in turn.)
$script:AgentSecretValueRx = [regex]::new('(?<p>(?<![\w-])(?:' + ((@('secret', 'chap-secret', 'shared-secret', 'encrypted-password', 'plain-text-password-value', 'authentication-password',
                'privacy-password', 'authentication-key', 'privacy-key', 'hmac-key', 'community', 'pre-shared-key', 'simple-password', 'password', 'key-string',
                'hello-authentication-key', 'passphrase', 'ssh-rsa', 'ssh-ed25519', 'ssh-ecdsa', 'ssh-dss') | Sort-Object -Property Length -Descending | ForEach-Object { [regex]::Escape($_) }) -join '|') +
    '|md5[ \t]+\d+[ \t]+key)[ \t]+(?:(?:ascii-text|hexadecimal)[ \t]+)?)(?!\d+[ \t]+type[ \t]|\])(?:"(?:[^"\\\r\n]|\\.)*"|[^\s;]+)', 'IgnoreCase, Multiline, CultureInvariant')

$script:AgentNtpKeyValueRx = [regex]::new('(?<p>(?<![\w-])authentication-key[ \t]+\S+[ \t]+type[ \t]+\S+[ \t]+value[ \t]+)(?:"(?:[^"\\\r\n]|\\.)*"|[^\s;]+)', 'IgnoreCase, CultureInvariant')

$script:AgentHashRx = [regex]::new('\$(?:1|5|6|8|9)\$[^\s";]*', 'CultureInvariant')

# Every config string that leaves this module passes through here. Values after the secret-bearing
# keywords are replaced, and any crypt/Junos hash ($1$ $5$ $6$ $8$ $9$) anywhere is replaced too.
function Protect-AgentConfigText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    # "md5 <n> key" (OSPF/BGP/VRRP auth) and the ascii-text/hexadecimal qualifier of pre-shared-key
    # put the secret one token later, so they are part of the keyword match.
    $Out = $script:AgentSecretValueRx.Replace($Text, '${p}"<REDACTED>"')
    $Out = $script:AgentNtpKeyValueRx.Replace($Out, '${p}"<REDACTED>"')
    $Out = $script:AgentHashRx.Replace($Out, '<REDACTED>')
    return $Out
}

# ================================================================================================
# From lib/LogAnonymizer.ps1 (107 statement(s); generated - edit lib/LogAnonymizer.ps1, not this copy)
# ================================================================================================

$script:LogAnonState = $null

$script:LogAnonCurrentCategory = $null

$script:LogAnonOct = '(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'

$script:LogAnonIPv4Core = "$($script:LogAnonOct)(?:\.$($script:LogAnonOct)){3}"

# Not inside a longer dotted number (OIDs, 4-part versions): no digit or "digit." before, no digit or
# ".digit" after. A letter or "_" before is fine, so Raw_10.1.2.3.txt is caught.
# The patterns run over every byte of every exported file (twice), so the hot ones are Compiled.
$script:LogAnonIPv4Rx = [regex]::new("(?<![0-9])(?<![0-9]\.)$($script:LogAnonIPv4Core)(?![0-9])(?!\.[0-9])", 'CultureInvariant, Compiled')

# A run of 5+ dotted numbers: an address with a port (netstat/tcpdump "10.1.2.3.22") or an SNMP OID
# carrying an address (...4.20.1.1.10.1.2.3). The evaluator replaces only a 4-part window that is a
# KNOWN real address, or the first four of exactly five parts when that /24 is a real one - so
# versions and ordinary OIDs stay.
$script:LogAnonDottedRunRx = [regex]::new('(?<![0-9])(?<![0-9]\.)[0-9]{1,5}(?:\.[0-9]{1,5}){4,}(?![0-9])(?!\.[0-9])', 'CultureInvariant, Compiled')

# An address with dashes or underscores for dots (host10-30-0-10, ip_10_30_0_10); replaced when the
# address or its /24 is a real one.
$script:LogAnonDashedIpRx = [regex]::new("(?<![0-9])(?<a>$($script:LogAnonOct))(?<s>[-_])(?<b>$($script:LogAnonOct))\k<s>(?<c>$($script:LogAnonOct))\k<s>(?<d>$($script:LogAnonOct))(?![0-9])", 'CultureInvariant, Compiled')

$script:LogAnonIPv4ExactRx = [regex]::new("^$($script:LogAnonIPv4Core)$", 'CultureInvariant')

$script:LogAnonMacColonRx = [regex]::new('(?<![0-9A-Za-z:-])[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}(?![0-9A-Za-z]|[:-][0-9A-Fa-f])', 'CultureInvariant, Compiled')

$script:LogAnonMacDotRx = [regex]::new('(?<![0-9A-Za-z.])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![0-9A-Za-z]|\.[0-9A-Fa-f])', 'CultureInvariant, Compiled')

# A bare 12-hex string is a MAC right after a MAC-ish label - mac / mac address, also inside a longer
# key (ChassisMac, "BaseMac":), station / Calling-Station-Id / Called-Station-Id (RADIUS, 802.1X),
# bssid. Anywhere else it is replaced only when it is a MAC the map already knows (LogAnonMacKnownRx).
$script:LogAnonMacBareRx = [regex]::new('(?<p>(?:mac|station|bssid)(?:[ _-]?(?:address|addr|id))?["'']?\s*[:=]?\s*["'']?)(?<v>[0-9a-f]{12})(?![0-9a-z])', 'IgnoreCase, CultureInvariant, Compiled')

# Bare or 0x-prefixed 12 hex digits anywhere; the evaluator replaces only a known real MAC.
$script:LogAnonMacKnownRx = [regex]::new('(?<![0-9A-Za-z])(?<x>0[xX])?(?<v>[0-9A-Fa-f]{12})(?![0-9A-Za-z])', 'CultureInvariant, Compiled')

# Leak check: a MAC in any notation (also bare, 0x and space-separated) - flagged when it is a known real one.
$script:LogAnonMacAnyRx = [regex]::new('(?<![0-9A-Za-z])(?:0[xX])?(?:[0-9A-Fa-f]{2}(?:[:\- ]?[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})(?![0-9A-Za-z])', 'CultureInvariant, Compiled')

$script:LogAnonMacExactRx = [regex]::new('^(?:[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})$', 'CultureInvariant')

# Candidates only; Get-LogAnonIPv6Token validates (8 groups or '::', at least two non-empty groups),
# so times (10:22:33), MACs and PowerShell's [Type]::Member are never taken for addresses.
$script:LogAnonIPv6Rx = [regex]::new('(?<![0-9A-Za-z:.])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{0,4}::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{0,4})(?![0-9A-Za-z:])', 'CultureInvariant, Compiled')

# Juniper chassis/FPC serials: two letters + 4 digits + 6 alphanumerics (PE3714100218, WS3718350048),
# and JN + 10 hex (MX chassis). Anything else is caught by context ("Serial", JSON Serial fields) or
# by seeding from the snapshot.
$script:LogAnonSerialRx = [regex]::new('(?<![A-Za-z0-9-])(?:[A-Z]{2}[0-9]{4}[A-Z0-9]{6}|JN[0-9A-F]{10})(?![A-Za-z0-9-])', 'CultureInvariant, Compiled')

$script:LogAnonInterfaceRx = [regex]::new('^(?:ge|xe|et|mge|fe|so|gr|ip|lt|vt|fxp|em|me|vme|lo|ae|irb|vlan|reth|st|vcp|bme|jsrv|pp|ppd|ppe|sp|pfe|pfh|cbp|esi|dsc|lsi|mtun|pimd|pime|tap|gre|ipip|vtep|fab|swfab)(?:-[0-9]+(?:/[0-9]+){0,2}(?::[0-9]+)?)?[0-9]*(?:\.[0-9]+)?\*?$', 'IgnoreCase, CultureInvariant')

# Hardware/OS descriptions (chassis inventory, LLDP system descriptions of Juniper gear) are kept:
# they name models and releases, which is what a debugger needs, not anything about the site.
$script:LogAnonTechnicalRx = [regex]::new('\b(?:ex|qfx|srx|mx|acx|ptx|nfx|ocx|vsrx|vmx)[0-9]{2,}[\w-]*|\b(?:juniper networks|junos|base-?[tx]|sfp\+?|sfp28|qsfp[0-9]*\+?|xcvr|routing engine|power supply|fan tray|virtual chassis|builtin|ethernet switch|[0-9]+x[0-9]+(?:/[0-9]+)*\s*(?:g|base|sfp)\w*|[0-9]+gbase\S*|1000base\S*)\b', 'IgnoreCase, CultureInvariant')

$script:LogAnonSafeWords = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'unknown', 'none', 'null', 'n/a', 'na', '-', '--', 'default', 'true', 'false', 'yes', 'no', 'up', 'down',
    'localhost', 'not available', 'builtin', 'empty', 'any', 'all', 'auto', 'enabled', 'disabled', 'www'
), [System.StringComparer]::OrdinalIgnoreCase)

# Generic account names: replacing them gains nothing and makes Junos output harder to read.
$script:LogAnonSafeUsers = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'root', 'admin', 'administrator', 'operator', 'nobody', 'system', 'super-user', 'read-only', 'unknown', 'none', 'n/a'
), [System.StringComparer]::OrdinalIgnoreCase)

# A word after "user:" / "for user" that is English, not an account ("Invalid Junos username: must ...").
$script:LogAnonUserStopWords = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'must', 'is', 'was', 'the', 'a', 'an', 'not', 'none', 'null', 'required', 'cannot', 'can', 'missing', 'empty',
    'invalid', 'from', 'to', 'and', 'or', 'in', 'on', 'of', 'for', 'with', 'name', 'names', 'password', 'account',
    'session', 'interface', 'class', 'authentication', 'has', 'had', 'will', 'should', 'unknown', 'given', 'set'
), [System.StringComparer]::OrdinalIgnoreCase)

# Words that must never become literal seeds, whatever field they came from.
$script:LogAnonKeywords = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'set', 'show', 'delete', 'interfaces', 'interface', 'vlans', 'vlan', 'protocols', 'system', 'snmp', 'lldp', 'rstp', 'mstp',
    'stp', 'dot1x', 'poe', 'unit', 'family', 'ethernet-switching', 'inet', 'inet6', 'trunk', 'access', 'uplink', 'downlink',
    'members', 'native-vlan-id', 'description', 'disable', 'master', 'backup', 'linecard', 'standalone', 'switch', 'router',
    'printer', 'phone', 'camera', 'server', 'client', 'guest', 'spare', 'unused', 'reserved', 'test', 'core', 'edge', 'dist',
    'distribution', 'management', 'mgmt', 'voice', 'data', 'wifi', 'wireless', 'staff', 'student', 'printers', 'error', 'warning',
    'info', 'debug', 'fatal', 'partial', 'success', 'failed', 'timeout', 'authenticated', 'dynamic', 'static', 'learn', 'local'
), [System.StringComparer]::OrdinalIgnoreCase)

# Public vendor/tool domains: anonymizing them hides nothing about the site.
$script:LogAnonSafeDomains = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'juniper.net', 'microsoft.com', 'github.com', 'githubusercontent.com', 'powershellgallery.com', 'openssh.com',
    'example.com', 'example.net', 'example.org', 'ietf.org', 'iana.org', 'ieee.org', 'anthropic.com', 'claude.ai'
), [System.StringComparer]::OrdinalIgnoreCase)

# Lowercase only: hostnames are lowercase in practice and .NET namespaces (System.Net) are not.
$script:LogAnonTlds = 'com|net|org|edu|gov|mil|int|local|lan|corp|internal|intranet|intra|home|arpa|io|biz|info|us|uk|de|fr|nl|ca|au|ch|se|no|dk|fi|eu|jp|cn|it|es|be|at|nz|ie'

# A quoted or bare config value, including a JSON-escaped \"...\" one (changes.jsonl command lines).
$script:LogAnonQv = '\\"(?:[^"\\]|\\[^"])*?\\"|"(?:[^"\\\r\n]|\\.)*"|[^\s;"''\\]+'

# Category -> pseudonym format.
$script:LogAnonTokenFormats = @{
    switch = 'sw-{0:D4}'; host = 'host-{0:D4}'; user = 'USER-{0:D4}'; serial = 'SERIAL-{0:D4}'; desc = 'DESC-{0:D4}'
    location = 'LOC-{0:D4}'; vlan = 'VLANNAME-{0:D4}'; domain = 'dom{0}.example'; ntdomain = 'NTDOM-{0:D2}'
    seed = 'SEED-{0:D4}'
}

# JSON keys whose string value is anonymized by category (case-insensitive).
$script:LogAnonJsonKeyCategory = @{
    desc = 'desc'; description = 'desc'; portdesc = 'desc'; portdescription = 'desc'; systemdescription = 'desc'; sysdescr = 'desc'
    hostname = 'host'; systemname = 'host'; sysname = 'host'
    serial = 'serial'; serialnumber = 'serial'; 'serial-number' = 'serial'
    dot1x_user = 'user'; lastconfiguredby = 'user'; operator = 'user'; user = 'user'; username = 'user'; login = 'user'
    building = 'location'; room = 'location'; notes = 'location'; location = 'location'; contact = 'location'
    snmplocation = 'location'; snmpcontact = 'location'
    vlan_name = 'vlan'; vlanname = 'vlan'
    domain = 'domain'; domainname = 'domain'
}

function New-LogPseudonymMap {
    $Cmp = [System.StringComparer]::OrdinalIgnoreCase
    return [PSCustomObject]@{
        Format         = 'PSNetworkMapper-AnonymizationMap'
        # Kind-prefixed real value (ip4:/ip6:/mac:/txt:) -> pseudonym.
        Forward        = [System.Collections.Generic.Dictionary[string, string]]::new($Cmp)
        # Every pseudonym handed out: a value already in here is never anonymized twice.
        Issued         = [System.Collections.Generic.HashSet[string]]::new($Cmp)
        Entries        = [System.Collections.Generic.List[object]]::new()
        Counters       = @{}
        Counts         = @{}
        Subnets        = [System.Collections.Generic.Dictionary[string, string]]::new($Cmp)
        RealSubnets    = [System.Collections.Generic.HashSet[string]]::new($Cmp)
        SubnetCount    = 0
        V6Prefixes     = [System.Collections.Generic.Dictionary[string, int]]::new($Cmp)
        V6HostCount    = 0
        MacCount       = 0
        DomainList     = [System.Collections.Generic.List[string]]::new()
        DomainVersion  = 0
        FqdnRx         = $null
        FqdnRxVersion  = -1
        # Real text -> pseudonym, matched anywhere in free text (longest first, word-bounded).
        Literals       = [System.Collections.Generic.Dictionary[string, string]]::new($Cmp)
        # Literal -> its category, so a free-text replacement is counted as host/user/... too.
        LiteralCategories = [System.Collections.Generic.Dictionary[string, string]]::new($Cmp)
        LiteralVersion = 0
        LiteralRx      = $null
        LiteralRxVersion = -1
        VlanNames      = [System.Collections.Generic.HashSet[string]]::new($Cmp)
        # Evaluator caches (raw match -> output); case-sensitive, since the output keeps the case.
        FieldCache     = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        MacCache       = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        Ip4Cache       = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    }
}

function Get-LogAnonOptions {
    param([hashtable]$Options)
    $O = @{ KeepOui = $true; AnonymizeVlanNames = $false; SecretValues = @(); RegisterOnly = $false; FastRegister = $false; Json = $false }
    if ($Options) { foreach ($K in $Options.Keys) { $O[$K] = $Options[$K] } }
    if ($O.ContainsKey('DropOui') -and $O.DropOui) { $O.KeepOui = $false }
    return $O
}

function Add-LogAnonCount {
    param($Map, [string]$Category)
    if ($Map.Counts.ContainsKey($Category)) { $Map.Counts[$Category]++ } else { $Map.Counts[$Category] = 1 }
}

function Add-LogAnonEntry {
    param($Map, [string]$Category, [string]$Real, [string]$Pseudonym, [string]$Key)
    $Map.Forward[$Key] = $Pseudonym
    [void]$Map.Issued.Add($Pseudonym)
    $Map.Entries.Add([ordered]@{ category = $Category; pseudonym = $Pseudonym; real = $Real })
}

function Test-LogAnonSafeWord {
    param([string]$Value)
    return $script:LogAnonSafeWords.Contains($Value.Trim())
}

function Test-LogAnonInterfaceName {
    param([string]$Value)
    return $script:LogAnonInterfaceRx.IsMatch($Value.Trim())
}

function Test-LogAnonTechnicalText {
    param([string]$Value)
    return $script:LogAnonTechnicalRx.IsMatch($Value)
}

# Whether a registered text value is also replaced wherever it appears in free text. Short, generic
# or keyword-like values are not: replacing every "uplink" or "core" would wreck readability.
function Test-LogAnonLiteralOk {
    param($Map, [string]$Category, [string]$Value)
    $V = $Value.Trim()
    # An explicit seed (a company or person name the operator listed) is always replaced.
    if ($Category -eq 'seed') { return ($V.Length -ge 2) }
    if ($V.Length -lt 3 -or $Category -eq 'ntdomain') { return $false }
    if ($V -match '^[0-9.:/ -]+$') { return $false }
    if ($script:LogAnonSafeWords.Contains($V)) { return $false }
    # A VLAN named STAFF or VOICE is replaced everywhere once the operator asked for VLAN names to go.
    if ($Category -ne 'vlan' -and $script:LogAnonKeywords.Contains($V)) { return $false }
    if ($Category -eq 'user' -and $script:LogAnonSafeUsers.Contains($V)) { return $false }
    if (Test-LogAnonInterfaceName $V) { return $false }
    if ($Category -ne 'vlan' -and $Map.VlanNames.Contains($V)) { return $false }
    if ($V -match '^[0-9]+\.[0-9]+[A-Z][0-9]') { return $false }   # a Junos release (21.4R3-S5)
    # A single plain word in a description/location is too likely to be ordinary English.
    if (($Category -eq 'desc' -or $Category -eq 'location') -and $V -match '^[A-Za-z]+$' -and $V.Length -lt 8) { return $false }
    return $true
}

function ConvertTo-LogAnonJsonEscaped {
    param([string]$Value)
    $Sb = [System.Text.StringBuilder]::new()
    foreach ($C in $Value.ToCharArray()) {
        switch ($C) {
            '\' { [void]$Sb.Append('\\') }
            '"' { [void]$Sb.Append('\"') }
            "`n" { [void]$Sb.Append('\n') }
            "`r" { [void]$Sb.Append('\r') }
            "`t" { [void]$Sb.Append('\t') }
            default {
                if ([int]$C -lt 32) { [void]$Sb.Append(('\u{0:x4}' -f [int]$C)) } else { [void]$Sb.Append($C) }
            }
        }
    }
    return $Sb.ToString()
}

$script:LogAnonJsonUnescapeEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $E = $M.Value.Substring(1)
    switch -CaseSensitive ($E[0]) {
        'n' { return "`n" }
        'r' { return "`r" }
        't' { return "`t" }
        'b' { return [string][char]8 }
        'f' { return [string][char]12 }
        'u' { return [string][char][Convert]::ToInt32($E.Substring(1), 16) }
        default { return [string]$E[0] }
    }
}

$script:LogAnonJsonEscapeRx = [regex]::new('\\(?:u[0-9A-Fa-f]{4}|.)', 'CultureInvariant')

function ConvertFrom-LogAnonJsonString {
    param([string]$Value)
    if ($Value.IndexOf('\') -lt 0) { return $Value }
    return $script:LogAnonJsonEscapeRx.Replace($Value, $script:LogAnonJsonUnescapeEval)
}

function Add-LogAnonLiteral {
    param($Map, [string]$Category, [string]$Value, [string]$Token)
    if (-not (Test-LogAnonLiteralOk -Map $Map -Category $Category -Value $Value)) { return }
    $V = $Value.Trim()
    if (-not $Map.Literals.ContainsKey($V)) { $Map.Literals[$V] = $Token; $Map.LiteralCategories[$V] = $Category; $Map.LiteralVersion++ }
    # Spelling variants of the same name: dashes as underscores (uw_cmu_core01), dots as dashes
    # (sw1-example-net), URL-encoded (uw%2Dcmu%2Dcore01). Each gets the matching variant of the token.
    $Variants = [System.Collections.Generic.List[object]]::new()
    if ($V.IndexOf('-') -ge 0) { $Variants.Add(@($V.Replace('-', '_'), $Token.Replace('-', '_'))) }
    if ($V.IndexOf('.') -ge 0) { $Variants.Add(@($V.Replace('.', '-'), $Token.Replace('.', '-'))); $Variants.Add(@($V.Replace('.', '_'), $Token.Replace('.', '_'))) }
    if ($V.IndexOf('-') -ge 0 -or $V.IndexOf('.') -ge 0) { $Variants.Add(@($V.Replace('-', '%2D').Replace('.', '%2E'), $Token.Replace('-', '%2D').Replace('.', '%2E'))) }
    foreach ($Va in $Variants) {
        if ($Va[0] -cne $V -and -not $Map.Literals.ContainsKey($Va[0])) {
            $Map.Literals[$Va[0]] = $Va[1]; $Map.LiteralCategories[$Va[0]] = $Category
            [void]$Map.Issued.Add($Va[1]); $Map.LiteralVersion++
        }
    }
    # The same value inside a JSON file has its backslashes and quotes escaped (lab\\user581).
    $Esc = ConvertTo-LogAnonJsonEscaped $V
    if ($Esc -cne $V -and -not $Map.Literals.ContainsKey($Esc)) {
        $EscToken = ConvertTo-LogAnonJsonEscaped $Token
        $Map.Literals[$Esc] = $EscToken
        $Map.LiteralCategories[$Esc] = $Category
        [void]$Map.Issued.Add($EscToken)
        $Map.LiteralVersion++
    }
}

# Text categories share one namespace, so "AP-1108" seen as an LLDP host name and later as a port
# description gets the same token.
function Get-LogAnonTextToken {
    param($Map, [string]$Category, [string]$Value)
    $V = $Value.Trim()
    if (-not $V) { return $Value }
    if ($Map.Issued.Contains($V)) { return $V }
    $Key = 'txt:' + $V
    $T = $null
    if ($Map.Forward.TryGetValue($Key, [ref]$T)) { Add-LogAnonCount $Map $Category; return $T }
    $N = 1
    if ($Map.Counters.ContainsKey($Category)) { $N = $Map.Counters[$Category] + 1 }
    $Map.Counters[$Category] = $N
    $Fmt = $script:LogAnonTokenFormats[$Category]
    if (-not $Fmt) { $Fmt = ($Category.ToUpperInvariant() + '-{0:D4}') }
    $T = $Fmt -f $N
    Add-LogAnonEntry -Map $Map -Category $Category -Real $V -Pseudonym $T -Key $Key
    Add-LogAnonLiteral -Map $Map -Category $Category -Value $V -Token $T
    Add-LogAnonCount $Map $Category
    return $T
}

function Get-LogAnonDomainToken {
    param($Map, [string]$Domain)
    $D = $Domain.Trim().TrimEnd('.')
    if (-not $D -or $Map.Issued.Contains($D)) { return $Domain }
    if ($script:LogAnonSafeDomains.Contains($D)) { return $Domain }
    $Known = $Map.Forward.ContainsKey('txt:' + $D)
    $T = Get-LogAnonTextToken -Map $Map -Category 'domain' -Value $D
    if (-not $Known) {
        $Lower = $D.ToLowerInvariant()
        if (-not $Map.DomainList.Contains($Lower)) {
            $Map.DomainList.Add($Lower)
            $Sorted = @($Map.DomainList | Sort-Object -Property Length -Descending)
            $Map.DomainList.Clear()
            foreach ($S in $Sorted) { $Map.DomainList.Add($S) }
            $Map.DomainVersion++
        }
    }
    return $T
}

# host.domain -> <host token>.<domain token>. The domain is the longest known suffix, else the last
# two labels (three for co.uk-style names).
function Get-LogAnonFqdnToken {
    param($Map, [string]$Fqdn, [string]$HostCategory = 'host')
    $F = $Fqdn.Trim().TrimEnd('.')
    if (-not $F -or $Map.Issued.Contains($F)) { return $Fqdn }
    $T = $null
    if ($Map.Forward.TryGetValue('txt:' + $F, [ref]$T)) { Add-LogAnonCount $Map $HostCategory; return $T }
    $Lower = $F.ToLowerInvariant()
    $Suffix = $null
    foreach ($D in $Map.DomainList) {
        if ($Lower -eq $D) { return (Get-LogAnonDomainToken -Map $Map -Domain $F) }
        if ($Lower.EndsWith('.' + $D)) { $Suffix = $D; break }
    }
    $Labels = $F.Split('.')
    if (-not $Suffix) {
        if ($Labels.Count -lt 2) { return (Get-LogAnonTextToken -Map $Map -Category $HostCategory -Value $F) }
        $Take = 2
        if ($Labels.Count -ge 3 -and $Labels[-1].Length -eq 2 -and $Labels[-2] -match '^(?i:co|com|ac|org|net|gov|edu)$') { $Take = 3 }
        $Suffix = ($Labels[($Labels.Count - $Take)..($Labels.Count - 1)] -join '.').ToLowerInvariant()
        if ($Labels.Count -le $Take) { return (Get-LogAnonDomainToken -Map $Map -Domain $F) }
    }
    if ($script:LogAnonSafeDomains.Contains($Suffix)) { return $Fqdn }
    $HostPart = $F.Substring(0, $F.Length - $Suffix.Length - 1)
    $RealSuffix = $F.Substring($F.Length - $Suffix.Length)
    $H = $HostPart
    if (-not $Map.Issued.Contains($HostPart) -and -not (Test-LogAnonSafeWord $HostPart)) {
        $H = Get-LogAnonTextToken -Map $Map -Category $HostCategory -Value $HostPart
    }
    $DTok = Get-LogAnonDomainToken -Map $Map -Domain $RealSuffix
    $T = "$H.$DTok"
    Add-LogAnonEntry -Map $Map -Category 'fqdn' -Real $F -Pseudonym $T -Key ('txt:' + $F)
    Add-LogAnonLiteral -Map $Map -Category 'host' -Value $F -Token $T
    return $T
}

function Test-LogAnonSafeIPv4 {
    param([string]$Ip)
    $O = $Ip.Split('.')
    $A = [int]$O[0]; $B = [int]$O[1]; $C = [int]$O[2]
    if ($A -eq 0 -or $A -eq 127 -or $A -ge 224) { return $true }
    if ($A -eq 169 -and $B -eq 254) { return $true }
    if (($A -eq 192 -and $B -eq 0 -and $C -eq 2) -or ($A -eq 198 -and $B -eq 51 -and $C -eq 100) -or ($A -eq 203 -and $B -eq 0 -and $C -eq 113)) { return $true }
    # A contiguous netmask (128.0.0.0, 192.0.0.0) not already covered above.
    $Bits = (([long]$A -shl 24) -bor ([long]$B -shl 16) -bor ([long]$C -shl 8) -bor [long]$O[3])
    $Inv = (-bnot $Bits) -band 0xFFFFFFFFL
    if ($A -ge 128 -and (($Inv + 1) -band $Inv) -eq 0) { return $true }
    return $false
}

function Get-LogAnonFakeSubnet {
    param($Map)
    while ($true) {
        $I = $Map.SubnetCount
        $Map.SubnetCount++
        if ($I -lt 512) { $Cand = '198.{0}.{1}' -f (18 + [math]::Floor($I / 256)), ($I % 256) }
        else { $J = $I - 512; $Cand = '{0}.{1}.{2}' -f (240 + [math]::Floor($J / 65536) % 16), ([math]::Floor($J / 256) % 256), ($J % 256) }
        if (-not $Map.RealSubnets.Contains($Cand)) { return $Cand }
    }
}

function Get-LogAnonIPv4Token {
    param($Map, [string]$Ip)
    if ($Map.Issued.Contains($Ip) -or (Test-LogAnonSafeIPv4 $Ip)) { return $Ip }
    $T = $null
    if ($Map.Forward.TryGetValue('ip4:' + $Ip, [ref]$T)) { Add-LogAnonCount $Map 'ip'; return $T }
    $Dot = $Ip.LastIndexOf('.')
    $Prefix = $Ip.Substring(0, $Dot)
    [void]$Map.RealSubnets.Add($Prefix)
    $Fake = $null
    if (-not $Map.Subnets.TryGetValue($Prefix, [ref]$Fake)) {
        $Fake = Get-LogAnonFakeSubnet $Map
        $Map.Subnets[$Prefix] = $Fake
    }
    $T = $Fake + $Ip.Substring($Dot)
    Add-LogAnonEntry -Map $Map -Category 'ip' -Real $Ip -Pseudonym $T -Key ('ip4:' + $Ip)
    Add-LogAnonCount $Map 'ip'
    return $T
}

function Get-LogAnonIPv6Token {
    param($Map, [string]$Text)
    if ($Map.Issued.Contains($Text)) { return $Text }
    $Groups = $Text.Split(':')
    $NonEmpty = @($Groups | Where-Object { $_ -ne '' }).Count
    if ($NonEmpty -lt 2) { return $Text }
    if ($Text.IndexOf('::') -lt 0 -and $Groups.Count -ne 8) { return $Text }
    $Addr = $null
    if (-not [System.Net.IPAddress]::TryParse($Text, [ref]$Addr)) { return $Text }
    if ($Addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return $Text }
    $Canon = $Addr.ToString().ToLowerInvariant()
    if ($Canon -eq '::' -or $Canon -eq '::1' -or $Canon.StartsWith('ff') -or $Canon.StartsWith('2001:db8:')) { return $Text }
    $T = $null
    if ($Map.Forward.TryGetValue('ip6:' + $Canon, [ref]$T)) { Add-LogAnonCount $Map 'ip6'; return $T }
    $Bytes = $Addr.GetAddressBytes()
    $Map.V6HostCount++
    if ($Bytes[0] -eq 0xfe -and ($Bytes[1] -band 0xc0) -eq 0x80) {
        $T = 'fe80::{0:x}' -f $Map.V6HostCount
    } else {
        $PrefixKey = (($Bytes[0..7] | ForEach-Object { '{0:x2}' -f $_ }) -join '')
        $Idx = 0
        if (-not $Map.V6Prefixes.TryGetValue($PrefixKey, [ref]$Idx)) { $Idx = $Map.V6Prefixes.Count + 1; $Map.V6Prefixes[$PrefixKey] = $Idx }
        $T = '2001:db8:{0:x}::{1:x}' -f $Idx, $Map.V6HostCount
    }
    Add-LogAnonEntry -Map $Map -Category 'ip6' -Real $Canon -Pseudonym $T -Key ('ip6:' + $Canon)
    Add-LogAnonCount $Map 'ip6'
    return $T
}

function Get-LogAnonMacToken {
    param($Map, [string]$Text, [bool]$KeepOui = $true)
    if ($Map.Issued.Contains($Text)) { return $Text }
    $Hex = ($Text -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
    if ($Hex.Length -ne 12) { return $Text }
    if ($Hex -eq '000000000000' -or $Hex -eq 'ffffffffffff' -or $Hex.StartsWith('0180c2') -or $Hex.StartsWith('01005e') -or $Hex.StartsWith('3333')) { return $Text }
    $FakeHex = $null
    if (-not $Map.Forward.TryGetValue('mac:' + $Hex, [ref]$FakeHex)) {
        $Oui = '020000'
        if ($KeepOui) { $Oui = $Hex.Substring(0, 6) }
        do {
            $Map.MacCount++
            $FakeHex = $Oui + ('{0:x6}' -f ($Map.MacCount % 0x1000000))
        } while ($Map.Forward.ContainsKey('mac:' + $FakeHex))
        $Canon = ($FakeHex -replace '(..)(?!$)', '$1:')
        $Map.Forward['mac:' + $Hex] = $FakeHex
        $Map.Entries.Add([ordered]@{ category = 'mac'; pseudonym = $Canon; real = ($Hex -replace '(..)(?!$)', '$1:') })
    }
    # Same notation and case as the original.
    $Out = $null
    if ($Text -match '^[0-9A-Fa-f]{4}\.') { $Out = $FakeHex.Substring(0, 4) + '.' + $FakeHex.Substring(4, 4) + '.' + $FakeHex.Substring(8, 4) }
    elseif ($Text -match '^[0-9A-Fa-f]{2}([:-])') { $Out = ($FakeHex -replace '(..)(?!$)', ('$1' + $Matches[1])) }
    else { $Out = $FakeHex }
    if ($Text -cmatch '[A-F]' -and $Text -cnotmatch '[a-f]') { $Out = $Out.ToUpperInvariant() }
    [void]$Map.Issued.Add($Out)
    Add-LogAnonCount $Map 'mac'
    return $Out
}

# Anonymizes one field value by category; values that are an address are mapped as addresses.
function Get-LogAnonFieldToken {
    param([string]$Category, [string]$Value)
    $S = $script:LogAnonState
    $Map = $S.Map
    $V = $Value.Trim()
    if (-not $V) { return $Value }
    if ($Map.Issued.Contains($V) -or (Test-LogAnonSafeWord $V)) { return $Value }
    if ($script:LogAnonIPv4ExactRx.IsMatch($V)) { return (Get-LogAnonIPv4Token -Map $Map -Ip $V) }
    if ($script:LogAnonMacExactRx.IsMatch($V)) { return (Get-LogAnonMacToken -Map $Map -Text $V -KeepOui ([bool]$S.Opt.KeepOui)) }
    switch ($Category) {
        'desc' {
            if ((Test-LogAnonInterfaceName $V) -or (Test-LogAnonTechnicalText $V)) { return $Value }
            if ($Map.VlanNames.Contains($V) -and -not $S.Opt.AnonymizeVlanNames) { return $Value }
        }
        'host' {
            if (Test-LogAnonInterfaceName $V) { return $Value }
            if ($V -match '\.' -and $V -match '[A-Za-z]' -and $V -notmatch '\s') { return (Get-LogAnonFqdnToken -Map $Map -Fqdn $V) }
            if ($V -match '\s') { $Category = 'desc' }
        }
        'switch' {
            if ($V -match '\.' -and $V -match '[A-Za-z]') { return (Get-LogAnonFqdnToken -Map $Map -Fqdn $V -HostCategory 'switch') }
        }
        'user' {
            if ($script:LogAnonSafeUsers.Contains($V) -or $script:LogAnonUserStopWords.Contains($V)) { return $Value }
            # DOMAIN\user (the Windows operator, a dot1x identity): the user keeps the token it has
            # everywhere else; the NetBIOS domain gets its own (never matched as a bare word).
            if ($V -match '^([^\\\s]+)\\([^\\\s]+)$') {
                $Known = $null
                if ($Map.Forward.TryGetValue('txt:' + $V, [ref]$Known)) { Add-LogAnonCount $Map 'user'; return $Known }
                $D = Get-LogAnonTextToken -Map $Map -Category 'ntdomain' -Value $Matches[1]
                $U = $Matches[2]
                if (-not $script:LogAnonSafeUsers.Contains($U)) { $U = Get-LogAnonTextToken -Map $Map -Category 'user' -Value $U }
                $T = "$D\$U"
                Add-LogAnonEntry -Map $Map -Category 'user' -Real $V -Pseudonym $T -Key ('txt:' + $V)
                Add-LogAnonLiteral -Map $Map -Category 'user' -Value $V -Token $T
                return $T
            }
        }
        'serial' {
            if ($V -notmatch '[0-9]') { return $Value }
        }
        'vlan' {
            if (-not $S.Opt.AnonymizeVlanNames -or $V -match '^[0-9]+$') { return $Value }
        }
        'domain' {
            return (Get-LogAnonDomainToken -Map $Map -Domain $V)
        }
    }
    return (Get-LogAnonTextToken -Map $Map -Category $Category -Value $V)
}

function Split-LogAnonQuoted {
    param([string]$Value)
    if ($Value.Length -ge 4 -and $Value.StartsWith('\"') -and $Value.EndsWith('\"')) { return @('\"', $Value.Substring(2, $Value.Length - 4)) }
    if ($Value.Length -ge 2 -and $Value.StartsWith('"') -and $Value.EndsWith('"')) { return @('"', $Value.Substring(1, $Value.Length - 2)) }
    return @('', $Value)
}

# Replaces group 'v' of each match with its token, keeping the quoting and everything around it.
$script:LogAnonContextEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $G = $M.Groups['v']
    $Parts = Split-LogAnonQuoted $G.Value
    $Inner = $Parts[1]
    if ($Parts[0] -eq '\"') { $Inner = ConvertFrom-LogAnonJsonString $Inner }
    $New = Get-LogAnonFieldToken -Category $script:LogAnonCurrentCategory -Value $Inner
    if ($New -ceq $Inner) { return $M.Value }
    $Rel = $G.Index - $M.Index
    return $M.Value.Substring(0, $Rel) + $Parts[0] + $New + $Parts[0] + $M.Value.Substring($Rel + $G.Length)
}

# "Key": "value" in JSON (snapshots, dumps, changes.jsonl).
# The key list is part of the pattern: on a snapshot-sized file, an evaluator call per JSON field
# would dominate the run time.
$script:LogAnonJsonFieldRx = [regex]::new('"(?<k>' + (@($script:LogAnonJsonKeyCategory.Keys | Sort-Object -Property Length -Descending | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')"\s*:\s*"(?<v>(?:[^"\\]|\\.)*)"', 'IgnoreCase, CultureInvariant')

$script:LogAnonJsonFieldEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $Cat = $script:LogAnonJsonKeyCategory[$M.Groups['k'].Value.ToLowerInvariant()]
    if (-not $Cat) { return $M.Value }
    $G = $M.Groups['v']
    if ($G.Length -eq 0) { return $M.Value }
    $Map = $script:LogAnonState.Map
    $CacheKey = $Cat + '|' + $G.Value
    $Esc = $null
    if ($Map.FieldCache.TryGetValue($CacheKey, [ref]$Esc)) {
        if ($Esc -ceq $G.Value) { return $M.Value }
        Add-LogAnonCount $Map $Cat
    } else {
        $Inner = ConvertFrom-LogAnonJsonString $G.Value
        $New = Get-LogAnonFieldToken -Category $Cat -Value $Inner
        $Esc = $G.Value
        if ($New -cne $Inner) { $Esc = ConvertTo-LogAnonJsonEscaped $New }
        $Map.FieldCache[$CacheKey] = $Esc
        if ($Esc -ceq $G.Value) { return $M.Value }
    }
    $Rel = $G.Index - $M.Index
    return $M.Value.Substring(0, $Rel) + $Esc + $M.Value.Substring($Rel + $G.Length)
}

$script:LogAnonLatLngRx = [regex]::new('(?<p>"(?:lat|lng|lon|latitude|longitude)"\s*:\s*)(?<v>"?-?[0-9]+(?:\.[0-9]+)?"?)', 'IgnoreCase, CultureInvariant')

$Qv = $script:LogAnonQv

# Free-text contexts: @(regex, category). Order matters only where two could see the same text.
$script:LogAnonContextRules = @(
    # Junos config, in set form (also inside a JSON string or a console 'change' line) and in braces.
    @([regex]::new("(?<p>(?:^|[""'\s])(?:set|delete|deactivate|activate)\s[^\r\n""']*?\bdescription\s+)(?<v>$Qv)", 'IgnoreCase, Multiline, CultureInvariant'), 'desc'),
    @([regex]::new('(?<p>^\s*description\s+)(?<v>"(?:[^"\\\r\n]|\\.)*"|[^\s;]+)(?=\s*;)', 'IgnoreCase, Multiline, CultureInvariant'), 'desc'),
    @([regex]::new("(?<p>\bsnmp\s+(?:location|contact)\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'location'),
    @([regex]::new("(?<p>\bsystem\s+location\s+(?:building|floor|rack|country-code|postal-code|lata|npa-nxx|vendor-name|altitude|latitude|longitude|hcoord|vcoord)\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'location'),
    @([regex]::new('(?<p>^\s*(?:location|contact)\s+)(?<v>"(?:[^"\\\r\n]|\\.)*"|[^\s;]+)(?=\s*;)', 'IgnoreCase, Multiline, CultureInvariant'), 'location'),
    @([regex]::new("(?<p>\bhost-name\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'host'),
    @([regex]::new("(?<p>\bdomain-(?:name|search)\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'domain'),
    @([regex]::new("(?<p>\blogin\s+user\s+)(?<v>$Qv)", 'IgnoreCase, CultureInvariant'), 'user'),
    # Junos operational output.
    @([regex]::new('(?<p>^[ \t]*Hostname:[ \t]*)(?<v>\S+)', 'IgnoreCase, Multiline, CultureInvariant'), 'host'),
    @([regex]::new('(?<p>^[ \t]*System name[ \t]*:[ \t]*)(?<v>\S[^\r\n]*?)(?=[ \t]*\r?$)', 'IgnoreCase, Multiline, CultureInvariant'), 'host'),
    @([regex]::new('(?<p>^[ \t]*System Description[ \t]*:[ \t]*)(?<v>\S[^\r\n]*?)(?=[ \t]*\r?$)', 'IgnoreCase, Multiline, CultureInvariant'), 'desc'),
    @([regex]::new('(?<p>^[ \t]*Port (?:ID )?description[ \t]*:[ \t]*)(?<v>\S[^\r\n]*?)(?=[ \t]*\r?$)', 'IgnoreCase, Multiline, CultureInvariant'), 'desc'),
    @([regex]::new('(?<p>^[ \t]*Description[ \t]*:[ \t]*)(?<v>\S[^\r\n]*?)(?=[ \t]*\r?$)', 'IgnoreCase, Multiline, CultureInvariant'), 'desc'),
    @([regex]::new('(?<p>\bserial(?:[ _-]?(?:number|no\.?|num|#))?[ \t]*[:=#]?[ \t]*)(?<v>(?=[A-Za-z-]*[0-9])[A-Za-z0-9][A-Za-z0-9-]{3,})(?![\w-])', 'IgnoreCase, CultureInvariant'), 'serial'),
    # Accounts.
    @([regex]::new('(?<p>\b(?:user[ _-]?name|user|login(?:[ _-]?name)?|supplicant|LastConfiguredBy|Last[ _]configured[ _]by|operator)[ \t]*[:=][ \t]*)(?<v>[A-Za-z0-9][\w.\\@-]{0,63})', 'IgnoreCase, CultureInvariant'), 'user'),
    @([regex]::new('(?<p>\b(?:commit(?:ted)?|configured|changed|modified|updated|edited)\b[^\r\n]{0,64}?\bby[ \t]+)(?<v>[A-Za-z0-9][\w.\\@-]{0,63})', 'IgnoreCase, CultureInvariant'), 'user'),
    @([regex]::new('(?<p>\b(?:invalid[ \t]+user|for[ \t]+(?:invalid[ \t]+)?user|authenticated[ \t]+user|(?:Failed|Accepted)[ \t]+(?:password|publickey|keyboard-interactive(?:/pam)?)[ \t]+for(?:[ \t]+invalid[ \t]+user)?)[ \t]+)(?<v>[A-Za-z0-9][\w.\\@-]{0,63})', 'IgnoreCase, CultureInvariant'), 'user'),
    @([regex]::new('(?<p>\bssh(?:\.exe)?\b[^\r\n]{0,200}?\s-l[ \t]+)(?<v>[A-Za-z0-9][\w.-]{0,31})', 'IgnoreCase, CultureInvariant'), 'user')
)

$script:LogAnonVlanRules = @(
    @([regex]::new('(?<p>(?:^|["''\s])(?:set|delete)\s+vlans\s+)(?<v>[A-Za-z_][\w.-]*)', 'IgnoreCase, Multiline, CultureInvariant'), 'vlan'),
    @([regex]::new('(?<p>\bvlan\s+members\s+)(?<v>[A-Za-z_][\w.-]*)', 'IgnoreCase, CultureInvariant'), 'vlan')
)

Remove-Variable -Name Qv

# The value column of 'show interfaces descriptions' (only inside that command's output).
$script:LogAnonDescSectionRx = [regex]::new('(?<h>^[^\r\n]*>[ \t]*show interfaces descriptions[^\r\n]*\r?\n)(?<b>.*?)(?=^[^\s@]+@[^\s>#]+[>#]|\z)', 'IgnoreCase, Multiline, Singleline, CultureInvariant')

$script:LogAnonDescLineRx = [regex]::new('(?<p>^\S+[ \t]+(?:up|down)[ \t]+(?:up|down)[ \t]+)(?<v>\S[^\r\n]*?)(?=[ \t]*\r?$)', 'IgnoreCase, Multiline, CultureInvariant')

$script:LogAnonDescSectionEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $script:LogAnonCurrentCategory = 'desc'
    $Body = $script:LogAnonDescLineRx.Replace($M.Groups['b'].Value, $script:LogAnonContextEval)
    return $M.Groups['h'].Value + $Body
}

function Invoke-LogAnonContextPasses {
    param([string]$Text)
    $S = $script:LogAnonState
    $T = $script:LogAnonJsonFieldRx.Replace($Text, $script:LogAnonJsonFieldEval)
    $T = $script:LogAnonLatLngRx.Replace($T, [System.Text.RegularExpressions.MatchEvaluator]{
        param($M)
        Add-LogAnonCount $script:LogAnonState.Map 'location'
        $Q = ''
        if ($M.Groups['v'].Value.StartsWith('"')) { $Q = '"' }
        return $M.Groups['p'].Value + $Q + '0' + $Q
    })
    $T = $script:LogAnonDescSectionRx.Replace($T, $script:LogAnonDescSectionEval)
    $Rules = $script:LogAnonContextRules
    if ($S.Opt.AnonymizeVlanNames) { $Rules = @($Rules) + @($script:LogAnonVlanRules) }
    foreach ($R in $Rules) {
        $script:LogAnonCurrentCategory = $R[1]
        $T = $R[0].Replace($T, $script:LogAnonContextEval)
    }
    return $T
}

# Builds one regex from a set of literals as a trie: each position costs at most the length of the
# longest common prefix, not one comparison per literal (.NET Framework does not factor alternations).
# Greedy optional groups make the longest literal win; the boundary lookahead backtracks to a shorter
# one. Iterative (reverse pre-order), so a long literal cannot hit the call-depth limit.
function ConvertTo-LogAnonTriePattern {
    param([string[]]$Words)
    $Root = @{ C = [System.Collections.Generic.SortedDictionary[char, object]]::new(); E = $false; P = '' }
    foreach ($W in $Words) {
        if (-not $W) { continue }
        $Node = $Root
        foreach ($Ch in $W.ToLowerInvariant().ToCharArray()) {
            $Next = $null
            if (-not $Node.C.TryGetValue($Ch, [ref]$Next)) {
                $Next = @{ C = [System.Collections.Generic.SortedDictionary[char, object]]::new(); E = $false; P = '' }
                $Node.C[$Ch] = $Next
            }
            $Node = $Next
        }
        $Node.E = $true
    }
    $Order = [System.Collections.Generic.List[object]]::new()
    $Stack = [System.Collections.Generic.Stack[object]]::new()
    $Stack.Push($Root)
    while ($Stack.Count -gt 0) {
        $N = $Stack.Pop()
        $Order.Add($N)
        foreach ($Child in $N.C.Values) { $Stack.Push($Child) }
    }
    for ($I = $Order.Count - 1; $I -ge 0; $I--) {
        $N = $Order[$I]
        $Parts = [System.Collections.Generic.List[string]]::new()
        foreach ($Kv in $N.C.GetEnumerator()) { $Parts.Add([regex]::Escape([string]$Kv.Key) + $Kv.Value.P) }
        if ($Parts.Count -eq 0) { $N.P = ''; continue }
        $Inner = $Parts[0]
        if ($Parts.Count -gt 1) { $Inner = '(?:' + ($Parts -join '|') + ')' }
        if ($N.E) { $N.P = '(?:' + $Inner + ')?' } else { $N.P = $Inner }
    }
    return $Root.P
}

function Get-LogAnonLiteralRegex {
    param($Map)
    if ($Map.LiteralRxVersion -eq $Map.LiteralVersion) { return $Map.LiteralRx }
    $Map.LiteralRx = $null
    if ($Map.Literals.Count -gt 0) {
        $P = ConvertTo-LogAnonTriePattern -Words @($Map.Literals.Keys)
        $Map.LiteralRx = [regex]::new("(?<![A-Za-z0-9-])(?:$P)(?![A-Za-z0-9-])", 'IgnoreCase, CultureInvariant')
    }
    $Map.LiteralRxVersion = $Map.LiteralVersion
    return $Map.LiteralRx
}

$script:LogAnonLiteralEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $Map = $script:LogAnonState.Map
    $T = $null
    if ($Map.Literals.TryGetValue($M.Value, [ref]$T)) {
        $C = $null
        if (-not $Map.LiteralCategories.TryGetValue($M.Value, [ref]$C)) { $C = 'literal' }
        Add-LogAnonCount $Map $C
        return $T
    }
    return $M.Value
}

function Get-LogAnonFqdnRegex {
    param($Map)
    if ($Map.FqdnRxVersion -eq $Map.DomainVersion) { return $Map.FqdnRx }
    $Known = ''
    if ($Map.DomainList.Count -gt 0) { $Known = '(?i:' + (@($Map.DomainList | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')|' }
    $Map.FqdnRx = [regex]::new("(?<![\w.@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:$Known(?:$($script:LogAnonTlds)))(?![\w-]|\.[A-Za-z0-9])", 'CultureInvariant')
    $Map.FqdnRxVersion = $Map.DomainVersion
    return $Map.FqdnRx
}

$script:LogAnonAtRx = [regex]::new('(?<![\w.+%-])(?<u>[A-Za-z0-9][\w.+%-]{0,63})@(?<h>[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*)', 'CultureInvariant')

$script:LogAnonAtEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $S = $script:LogAnonState
    $Map = $S.Map
    $U = $M.Groups['u'].Value
    $H = $M.Groups['h'].Value
    # A version (pwsh@7.4.6) is not a host.
    if ($H -match '^[0-9.]+$' -and -not $script:LogAnonIPv4ExactRx.IsMatch($H)) { return $M.Value }
    $NewU = $U
    if (-not $Map.Issued.Contains($U) -and -not $script:LogAnonSafeUsers.Contains($U)) { $NewU = Get-LogAnonTextToken -Map $Map -Category 'user' -Value $U }
    $NewH = $H
    if ($Map.Issued.Contains($H)) { $NewH = $H }
    elseif ($script:LogAnonIPv4ExactRx.IsMatch($H)) { $NewH = Get-LogAnonIPv4Token -Map $Map -Ip $H }
    elseif ($H -match '\.') { $NewH = Get-LogAnonFqdnToken -Map $Map -Fqdn $H }
    else { $NewH = Get-LogAnonFieldToken -Category 'host' -Value $H }
    return "$NewU@$NewH"
}

$script:LogAnonPathRules = @(
    @([regex]::new('(?<p>\b[A-Za-z]:(?:\\\\|\\|/)(?:Users|Documents and Settings)(?:\\\\|\\|/))(?<v>[^\\/\s"''<>|:*?]+)', 'IgnoreCase, CultureInvariant'), 'user'),
    @([regex]::new('(?<p>(?<![\w.])/(?:home|Users)/)(?<v>[^/\s"''<>|:*?]+)', 'CultureInvariant'), 'user'),
    @([regex]::new('(?<p>(?<![\w\\:])\\\\)(?<v>[A-Za-z0-9][\w.-]*)(?=\\)', 'CultureInvariant'), 'host')
)

$script:LogAnonPathEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $V = $M.Groups['v'].Value
    if ($V -match '^(?i:Public|Default|All Users|Default User|USER-[0-9]+)$') { return $M.Value }
    $Map = $script:LogAnonState.Map
    $New = $null
    if ($script:LogAnonCurrentCategory -eq 'host') { $New = Get-LogAnonFieldToken -Category 'host' -Value $V }
    elseif ($Map.Issued.Contains($V)) { $New = $V }
    else { $New = Get-LogAnonTextToken -Map $Map -Category 'user' -Value $V }
    return $M.Groups['p'].Value + $New
}

$script:LogAnonMacEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $Map = $script:LogAnonState.Map
    $Out = $null
    if ($Map.MacCache.TryGetValue($M.Value, [ref]$Out)) { if ($Out -cne $M.Value) { Add-LogAnonCount $Map 'mac' }; return $Out }
    $Out = Get-LogAnonMacToken -Map $Map -Text $M.Value -KeepOui ([bool]$script:LogAnonState.Opt.KeepOui)
    $Map.MacCache[$M.Value] = $Out
    return $Out
}

$script:LogAnonMacBareEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    return $M.Groups['p'].Value + (Get-LogAnonMacToken -Map $script:LogAnonState.Map -Text $M.Groups['v'].Value -KeepOui ([bool]$script:LogAnonState.Opt.KeepOui))
}

$script:LogAnonSerialEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    return (Get-LogAnonTextToken -Map $script:LogAnonState.Map -Category 'serial' -Value $M.Value)
}

$script:LogAnonIPv6Eval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    return (Get-LogAnonIPv6Token -Map $script:LogAnonState.Map -Text $M.Value)
}

$script:LogAnonIPv4Eval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    # Cached (raw -> output): a log repeats the same few addresses thousands of times, and a
    # dictionary hit is far cheaper than the function call.
    $Map = $script:LogAnonState.Map
    $Out = $null
    if ($Map.Ip4Cache.TryGetValue($M.Value, [ref]$Out)) {
        if ($Out -cne $M.Value) { if ($Map.Counts.ContainsKey('ip')) { $Map.Counts['ip']++ } else { $Map.Counts['ip'] = 1 } }
        return $Out
    }
    $Out = Get-LogAnonIPv4Token -Map $Map -Ip $M.Value
    $Map.Ip4Cache[$M.Value] = $Out
    return $Out
}

# Is a.b.c.d (as four strings) a valid dotted quad? No leading zeros, each 0-255.
function Test-LogAnonOctets {
    param([string[]]$Parts)
    foreach ($O in $Parts) {
        if ($O.Length -lt 1 -or $O.Length -gt 3 -or ($O.Length -gt 1 -and $O[0] -eq '0')) { return $false }
        if ([int]$O -gt 255) { return $false }
    }
    return $true
}

# Real addresses inside a dotted run (see LogAnonDottedRunRx): returns the run with them replaced,
# or -Check: the list of real addresses found (for the leak check).
function Convert-LogAnonDottedRun {
    param($Map, [string]$Run, [switch]$Check)
    $Parts = $Run.Split('.')
    $Found = [System.Collections.Generic.List[string]]::new()
    $I = 0
    while ($I -le $Parts.Count - 4) {
        $Win = $Parts[$I..($I + 3)]
        if (Test-LogAnonOctets $Win) {
            $Ip = $Win -join '.'
            $Known = $Map.Forward.ContainsKey('ip4:' + $Ip)
            $PortForm = ($Parts.Count -eq 5 -and $I -eq 0 -and $Parts[4].Length -le 5 -and [int]$Parts[4] -le 65535 -and $Map.RealSubnets.Contains(($Win[0..2] -join '.')))
            if (($Known -or $PortForm) -and -not $Map.Issued.Contains($Ip) -and -not (Test-LogAnonSafeIPv4 $Ip)) {
                if ($Check) { $Found.Add($Ip) }
                else {
                    $New = (Get-LogAnonIPv4Token -Map $Map -Ip $Ip).Split('.')
                    for ($J = 0; $J -lt 4; $J++) { $Parts[$I + $J] = $New[$J] }
                }
                $I += 4
                continue
            }
        }
        $I++
    }
    if ($Check) { return , $Found.ToArray() }
    return ($Parts -join '.')
}

$script:LogAnonDottedRunEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    return (Convert-LogAnonDottedRun -Map $script:LogAnonState.Map -Run $M.Value)
}

$script:LogAnonDashedIpEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $Map = $script:LogAnonState.Map
    $Ip = '{0}.{1}.{2}.{3}' -f $M.Groups['a'].Value, $M.Groups['b'].Value, $M.Groups['c'].Value, $M.Groups['d'].Value
    $Sub = '{0}.{1}.{2}' -f $M.Groups['a'].Value, $M.Groups['b'].Value, $M.Groups['c'].Value
    if ($Map.Issued.Contains($Ip) -or (Test-LogAnonSafeIPv4 $Ip)) { return $M.Value }
    if (-not $Map.Forward.ContainsKey('ip4:' + $Ip) -and -not $Map.RealSubnets.Contains($Sub)) { return $M.Value }
    return (Get-LogAnonIPv4Token -Map $Map -Ip $Ip).Replace('.', $M.Groups['s'].Value)
}

$script:LogAnonMacKnownEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $Map = $script:LogAnonState.Map
    $V = $M.Groups['v'].Value
    if (-not $Map.Forward.ContainsKey('mac:' + $V.ToLowerInvariant())) { return $M.Value }
    return $M.Groups['x'].Value + (Get-LogAnonMacToken -Map $Map -Text $V -KeepOui ([bool]$script:LogAnonState.Opt.KeepOui))
}

$script:LogAnonFqdnEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    return (Get-LogAnonFqdnToken -Map $script:LogAnonState.Map -Fqdn $M.Value)
}

$script:LogAnonHashRx = [regex]::new('\$(?:1|5|6|8|9|2[aby])\$[^\s";\\<]*', 'CultureInvariant')

$script:LogAnonPrivateKeyRx = [regex]::new('-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----', 'Singleline, CultureInvariant')

$script:LogAnonJsonSecretRx = [regex]::new('(?<p>"(?:password|passwd|secret|community|passphrase|token|apiKey|api_key|privateKey|authKey|sharedSecret|preSharedKey|ciphertext|salt|iv|hmac|EncryptionPassword|JunosPassword|SnapshotPassword|ConfigPassword|Authorization)"\s*:\s*")(?<v>(?:[^"\\]|\\.)+)"', 'IgnoreCase, CultureInvariant')

$script:LogAnonJsonMacSecretRx = [regex]::new('(?<p>"mac"\s*:\s*")(?<v>[A-Za-z0-9+/]{16,}={0,2})"', 'CultureInvariant')

$script:LogAnonAuthRx = [regex]::new('(?<p>\b(?:Proxy-)?Authorization[ \t]*[:=][ \t]*(?:(?:Basic|Bearer|Digest|NTLM|Negotiate|Token)[ \t]+)?)(?<v>[^\s"'',;]+)', 'IgnoreCase, CultureInvariant')

$script:LogAnonAskPassRx = [regex]::new('(?<p>\bSSH_ASKPASS[ \t]*[=:][ \t]*)(?<v>"[^"\r\n]*"|\S+)', 'IgnoreCase, CultureInvariant')

$script:LogAnonAtTypeRx = [regex]::new('(?<p>@type[ \t]+)(?<v>"[^"\r\n]*"|\S+)', 'IgnoreCase, CultureInvariant')

# Starts only where a path-like token starts (the lookbehind): unanchored, the leading loop was
# retried at every character of a long token.
$script:LogAnonTempCredRx = [regex]::new('(?<![^\s"''<>|])[^\s"''<>|]*?(?:ssh_pass_|ssh_askpass_|junos_cred_)[\w-]+\.(?:txt|bat|json)', 'IgnoreCase, CultureInvariant')

$script:LogAnonKvSecretRx = [regex]::new('(?<p>\b(?:password|passwd|pwd|secret|community|passphrase|api[_-]?key|token)\b[ \t]*[:=][ \t]*)(?<v>"[^"\r\n]*"|''[^''\r\n]*''|[^\s,;"''}\]]+)', 'IgnoreCase, CultureInvariant')

$script:LogAnonCliSecretRx = [regex]::new('(?<p>(?:^|\s)-(?:Password|JunosPassword|EncryptionPassword|SnapshotPassword|ConfigPassword|SessionPassword)[ \t:]+)(?<v>"[^"\r\n]*"|''[^''\r\n]*''|\S+)', 'IgnoreCase, Multiline, CultureInvariant')

$script:LogAnonBase64Rx = [regex]::new('(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])', 'CultureInvariant')

# Lines that look like Junos configuration get the shared config redaction (Protect-AgentConfigText).
# A JSON line ({..} or "key": ..) is left to the JSON-string pass, which keeps the escaping valid.
$script:LogAnonConfigLineRx = [regex]::new('^(?![ \t]*[{"])(?![ \t]*\[[ \t]*[{"\]])[^\r\n]*(?:(?:^|["''\s])(?:set|delete|deactivate|activate)\s+[a-z][^\r\n]*|;[ \t]*(?:##[^\r\n]*)?)(?=\r?$)', 'Multiline, CultureInvariant')

# JSON strings that hold Junos configuration (a config field, a change-log command line).
$script:LogAnonJsonConfigStringRx = [regex]::new('"(?=(?:set|delete|deactivate|activate)\s|(?:[^"\\]|\\.)*?\\n\s*(?:set|delete|deactivate|activate)\s)(?<v>(?:[^"\\]|\\.)*)"', 'CultureInvariant')

$script:LogAnonRedactValueEval = [System.Text.RegularExpressions.MatchEvaluator]{
    param($M)
    $V = $M.Groups['v'].Value
    if ($V -match '^\\?"?<REDACTED') { return $M.Value }
    Add-LogAnonCount $script:LogAnonState.Map 'secret'
    $Rel = $M.Groups['v'].Index - $M.Index
    $Q = ''
    if ($V.StartsWith('"')) { $Q = '"' } elseif ($V.StartsWith("'")) { $Q = "'" }
    return $M.Value.Substring(0, $Rel) + $Q + '<REDACTED>' + $Q + $M.Value.Substring($Rel + $M.Groups['v'].Length)
}

function Protect-LogAnonConfigLines {
    param([string]$Text)
    $Out = $script:LogAnonConfigLineRx.Replace($Text, [System.Text.RegularExpressions.MatchEvaluator]{
        param($M)
        $R = Protect-AgentConfigText $M.Value
        if ($R -cne $M.Value) { Add-LogAnonCount $script:LogAnonState.Map 'secret' }
        return $R
    })
    return $Out
}

function Protect-LogAnonSecrets {
    param([string]$Text, [hashtable]$Opt)
    $T = $Text
    # Known secret values (the session's passwords) first, anywhere, also in their JSON-escaped form.
    $Secrets = @($Opt.SecretValues | Where-Object { $_ -and ([string]$_).Length -ge 4 } | ForEach-Object { [string]$_ } | Sort-Object -Property Length -Descending)
    foreach ($Sec in $Secrets) {
        foreach ($Form in @($Sec, (ConvertTo-LogAnonJsonEscaped $Sec)) | Select-Object -Unique) {
            if ($T.Contains($Form)) { Add-LogAnonCount $script:LogAnonState.Map 'secret'; $T = $T.Replace($Form, '<REDACTED>') }
        }
    }
    $T = $script:LogAnonPrivateKeyRx.Replace($T, '<REDACTED PRIVATE KEY>')
    $T = $script:LogAnonJsonConfigStringRx.Replace($T, [System.Text.RegularExpressions.MatchEvaluator]{
        param($M)
        $Plain = ConvertFrom-LogAnonJsonString $M.Groups['v'].Value
        $Safe = Protect-LogAnonConfigLines $Plain
        if ($Safe -ceq $Plain) { return $M.Value }
        return '"' + (ConvertTo-LogAnonJsonEscaped $Safe) + '"'
    })
    $T = Protect-LogAnonConfigLines $T
    $T = $script:LogAnonHashRx.Replace($T, [System.Text.RegularExpressions.MatchEvaluator]{
        param($M)
        Add-LogAnonCount $script:LogAnonState.Map 'secret'
        return '<REDACTED>'
    })
    foreach ($Rx in @($script:LogAnonJsonSecretRx, $script:LogAnonJsonMacSecretRx, $script:LogAnonAuthRx, $script:LogAnonAskPassRx, $script:LogAnonAtTypeRx, $script:LogAnonKvSecretRx, $script:LogAnonCliSecretRx)) {
        $T = $Rx.Replace($T, $script:LogAnonRedactValueEval)
    }
    # Prefiltered: the pattern has to start at every path-like run, which is slow on a big file.
    if ($T.IndexOf('ssh_pass_', [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or $T.IndexOf('ssh_askpass_', [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or $T.IndexOf('junos_cred_', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $T = $script:LogAnonTempCredRx.Replace($T, '<temp-credential-file>')
    }
    $T = $script:LogAnonBase64Rx.Replace($T, [System.Text.RegularExpressions.MatchEvaluator]{
        param($M)
        $V = $M.Value
        # Needs mixed case and digits: a long run of letters is a word or an identifier, not a blob.
        if ($V -cmatch '[a-z]' -and $V -cmatch '[A-Z]' -and $V -match '[0-9]') { Add-LogAnonCount $script:LogAnonState.Map 'secret'; return '<REDACTED-BASE64>' }
        return $V
    })
    return $T
}

# -Options: KeepOui ($true; DropOui = $true is the same as KeepOui = $false), AnonymizeVlanNames
# ($false), SecretValues (strings removed wherever they appear), RegisterOnly (seeding: register
# what is found, skip the free-text literal pass; the return value is then not meant for output),
# FastRegister (with RegisterOnly: also skip the MAC/IP replacement passes, only noting real /24s).
# Use the same options for every file of one export.
function ConvertTo-AnonymizedText {
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyString()][string]$Text,
        [Parameter(Mandatory = $true)]$Map,
        [hashtable]$Options = @{}
    )
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $Opt = Get-LogAnonOptions $Options
    $Prev = $script:LogAnonState
    $PrevCat = $script:LogAnonCurrentCategory
    $script:LogAnonState = @{ Map = $Map; Opt = $Opt }
    try {
        $T = Protect-LogAnonSecrets -Text $Text -Opt $Opt
        $T = Invoke-LogAnonContextPasses -Text $T
        if (-not $Opt.RegisterOnly) {
            $Rx = Get-LogAnonLiteralRegex $Map
            if ($Rx) { $T = $Rx.Replace($T, $script:LogAnonLiteralEval) }
        }
        $T = $script:LogAnonAtRx.Replace($T, $script:LogAnonAtEval)
        foreach ($R in $script:LogAnonPathRules) {
            $script:LogAnonCurrentCategory = $R[1]
            $T = $R[0].Replace($T, $script:LogAnonPathEval)
        }
        # FastRegister (the export's first pass over its files): addresses only need their /24
        # noted there - their tokens are made in the second pass, and they register no free-text
        # literal - so the costly MAC / IPv6 / IPv4 replacement passes are skipped.
        if ($Opt.FastRegister) {
            foreach ($M in $script:LogAnonIPv4Rx.Matches($T)) { $V = $M.Value; [void]$Map.RealSubnets.Add($V.Substring(0, $V.LastIndexOf('.'))) }
        } else {
            $T = $script:LogAnonMacColonRx.Replace($T, $script:LogAnonMacEval)
            $T = $script:LogAnonMacDotRx.Replace($T, $script:LogAnonMacEval)
            $T = $script:LogAnonMacBareRx.Replace($T, $script:LogAnonMacBareEval)
            $T = $script:LogAnonMacKnownRx.Replace($T, $script:LogAnonMacKnownEval)
        }
        $T = $script:LogAnonSerialRx.Replace($T, $script:LogAnonSerialEval)
        if (-not $Opt.FastRegister) {
            $T = $script:LogAnonIPv6Rx.Replace($T, $script:LogAnonIPv6Eval)
            $T = $script:LogAnonDottedRunRx.Replace($T, $script:LogAnonDottedRunEval)
            $T = $script:LogAnonIPv4Rx.Replace($T, $script:LogAnonIPv4Eval)
            $T = $script:LogAnonDashedIpRx.Replace($T, $script:LogAnonDashedIpEval)
        }
        $T = (Get-LogAnonFqdnRegex $Map).Replace($T, $script:LogAnonFqdnEval)
        return $T
    } finally {
        $script:LogAnonState = $Prev
        $script:LogAnonCurrentCategory = $PrevCat
    }
}

# Pre-registers every hostname, IP, MAC, serial, user and description the topology knows, so free-text
# mentions are replaced even where no pattern would recognize them (a bare "uw-mor-acc01" in an error
# message, a serial in a chassis table). -Topology: parsed nodes (any of the snapshot shapes).
# -SnapshotJson: the snapshot's plaintext JSON (optional; scanned with the JSON field rules, which
# reach every nested Desc/Hostname/Serial/... without walking objects in PowerShell). -Locations:
# Configuration.json "devices" entries. -Usernames / -Hostnames: extra values (the Junos login, the
# Windows user and computer name). -Literals: strings to replace wherever they appear as a word
# (a company or person name), whatever the pattern rules think of them; each becomes SEED-NNNN.
function Register-LogAnonymizerSeed {
    param(
        [Parameter(Mandatory = $true)]$Map,
        $Topology,
        [AllowNull()][AllowEmptyString()][string]$SnapshotJson,
        $Locations,
        [string[]]$Usernames,
        [string[]]$Hostnames,
        [string[]]$Literals,
        [hashtable]$Options = @{}
    )
    $Opt = Get-LogAnonOptions $Options
    $RegOpt = @{}
    foreach ($K in $Opt.Keys) { $RegOpt[$K] = $Opt[$K] }
    $RegOpt.RegisterOnly = $true
    $Nodes = @()
    if ($null -ne $Topology) { $Nodes = @(ConvertTo-AgentList $Topology) }

    # Real /24s first, so no fake /24 is ever one the site really uses.
    $AllText = [System.Text.StringBuilder]::new()
    if ($SnapshotJson) { [void]$AllText.Append($SnapshotJson) }
    foreach ($N in $Nodes) { [void]$AllText.Append(' ' + [string]$N.DeviceIP + ' ' + [string]$N.Gateway) }
    foreach ($M in $script:LogAnonIPv4Rx.Matches($AllText.ToString())) {
        $V = $M.Value
        [void]$Map.RealSubnets.Add($V.Substring(0, $V.LastIndexOf('.')))
    }
    $AllText = $null

    foreach ($N in $Nodes) {
        foreach ($V in @(ConvertTo-AgentList $N.Vlans)) { if ($V.Name) { [void]$Map.VlanNames.Add([string]$V.Name) } }
    }

    $script:LogAnonPrevStateSeed = $script:LogAnonState
    $script:LogAnonState = @{ Map = $Map; Opt = $RegOpt }
    try {
        # Switches first, so they get sw-0001.. in topology order.
        foreach ($N in $Nodes) {
            $H = [string]$N.Hostname
            if ($H -and -not (Test-LogAnonSafeWord $H)) { [void](Get-LogAnonFieldToken -Category 'switch' -Value $H) }
            if ($N.DeviceIP) { [void](Get-LogAnonIPv4Token -Map $Map -Ip ([string]$N.DeviceIP)) }
        }
        foreach ($N in $Nodes) {
            foreach ($M in @(ConvertTo-AgentList $N.StackMembers)) { if ($M.Serial) { [void](Get-LogAnonFieldToken -Category 'serial' -Value ([string]$M.Serial)) } }
            foreach ($C in @(ConvertTo-AgentList $N.ChassisInventory)) { if ($C.Serial) { [void](Get-LogAnonFieldToken -Category 'serial' -Value ([string]$C.Serial)) } }
            if ($Opt.AnonymizeVlanNames) {
                foreach ($V in @(ConvertTo-AgentList $N.Vlans)) { if ($V.Name) { [void](Get-LogAnonFieldToken -Category 'vlan' -Value ([string]$V.Name)) } }
            }
        }
        foreach ($L in @(ConvertTo-AgentList $Locations)) {
            foreach ($F in @('building', 'room', 'notes')) { if ($L.$F) { [void](Get-LogAnonFieldToken -Category 'location' -Value ([string]$L.$F)) } }
            if ($L.key) {
                $Kt = [string]$L.keyType
                $Cat = 'host'
                if ($Kt -eq 'serial') { $Cat = 'serial' }
                [void](Get-LogAnonFieldToken -Category $Cat -Value ([string]$L.key))
            }
        }
        foreach ($U in @($Usernames | Where-Object { $_ })) { [void](Get-LogAnonFieldToken -Category 'user' -Value ([string]$U)) }
        foreach ($H in @($Hostnames | Where-Object { $_ })) { [void](Get-LogAnonFieldToken -Category 'host' -Value ([string]$H)) }
        foreach ($L in @($Literals | Where-Object { $_ -and ([string]$_).Trim().Length -ge 2 })) {
            $V = ([string]$L).Trim()
            $T = Get-LogAnonTextToken -Map $Map -Category 'seed' -Value $V
            # Already known under another category (a host name, say): keep its token, but make sure
            # it is replaced in free text even where that category's literal rules would not.
            Add-LogAnonLiteral -Map $Map -Category 'seed' -Value $V -Token $T
        }
    } finally {
        $script:LogAnonState = $script:LogAnonPrevStateSeed
    }

    # Config text (descriptions, SNMP location, login users, domain-name) and the whole snapshot JSON.
    foreach ($N in $Nodes) {
        if ($N.Configuration) { [void](ConvertTo-AnonymizedText -Text ([string]$N.Configuration) -Map $Map -Options $RegOpt) }
    }
    if ($SnapshotJson) { [void](ConvertTo-AnonymizedText -Text $SnapshotJson -Map $Map -Options $RegOpt) }
    # A snapshot is noise in the replacement counts of the export itself.
    $Map.Counts.Clear()
}

# Scans anonymized output for anything that should not be there: a real value the map knows (every
# value that was promised to be replaced in free text), an IPv4/IPv6/MAC-shaped string that is neither
# a pseudonym nor in the kept set, a known secret value, or a secret pattern. -Texts: name -> text.
# Returns @{ Total; ByCategory (hashtable); Findings (list of @{ File; Line; Category; Hint }) }.
# A finding's Hint is masked (first and last character) so the report itself leaks little.
function Test-AnonymizedOutput {
    param([Parameter(Mandatory = $true)]$Map, [Parameter(Mandatory = $true)][hashtable]$Texts, [string[]]$SecretValues, [int]$MaxFindings = 200)
    $Findings = [System.Collections.Generic.List[object]]::new()
    $ByCat = @{}
    $Long = @($Map.Literals.Keys | Where-Object { $_.Length -ge 6 })
    $Short = @($Map.Literals.Keys | Where-Object { $_.Length -lt 6 })
    $LongRx = $null; $ShortRx = $null
    if ($Long.Count -gt 0) { $LongRx = [regex]::new('(?<![A-Za-z0-9])(?:' + (ConvertTo-LogAnonTriePattern -Words $Long) + ')(?![A-Za-z0-9])', 'IgnoreCase, CultureInvariant') }
    if ($Short.Count -gt 0) { $ShortRx = [regex]::new('(?<![A-Za-z0-9-])(?:' + (ConvertTo-LogAnonTriePattern -Words $Short) + ')(?![A-Za-z0-9-])', 'IgnoreCase, CultureInvariant') }
    $SecretRx = @(
        @([regex]::new('\$(?:1|5|6|8|9|2[aby])\$[^\s"<]', 'CultureInvariant'), 'secret-hash'),
        @([regex]::new('-----BEGIN [A-Z0-9 ]*PRIVATE KEY', 'CultureInvariant'), 'secret-key'),
        @([regex]::new('"(?:password|passwd|secret|community|passphrase|ciphertext|EncryptionPassword|JunosPassword)"\s*:\s*"(?!<REDACTED|")', 'IgnoreCase, CultureInvariant'), 'secret-json'),
        @([regex]::new('(?:^|(?<=["''\s]))set\s[^\r\n]*?\b(?:secret|chap-secret|shared-secret|encrypted-password|plain-text-password-value|authentication-password|privacy-password|authentication-key|privacy-key|hmac-key|community|pre-shared-key|simple-password|key-string|hello-authentication-key|passphrase|md5\s+\d+\s+key)\s+(?:(?:ascii-text|hexadecimal)\s+)?(?!\\?"<REDACTED|<REDACTED|\d+\s+type\s)\S', 'IgnoreCase, Multiline, CultureInvariant'), 'secret-config'),
        @([regex]::new('\bauthentication-key\s+\S+\s+type\s+\S+\s+value\s+(?!\\?"<REDACTED|<REDACTED)\S', 'IgnoreCase, CultureInvariant'), 'secret-config'),
        @([regex]::new('\bAuthorization[ \t]*[:=][ \t]*(?:Basic|Bearer)[ \t]+(?!<REDACTED)\S', 'IgnoreCase, CultureInvariant'), 'secret-header')
    )
    $SecretList = @($SecretValues | Where-Object { $_ -and ([string]$_).Length -ge 4 } | ForEach-Object { [string]$_ })

    $Add = {
        param($File, $Text, $Index, $Category, $Value)
        if ($ByCat.ContainsKey($Category)) { $ByCat[$Category]++ } else { $ByCat[$Category] = 1 }
        if ($Findings.Count -ge $MaxFindings) { return }
        $Line = [regex]::Matches($Text.Substring(0, $Index), "`n").Count + 1
        $Hint = '*'
        if ($Value.Length -ge 3) { $Hint = $Value.Substring(0, 1) + ('*' * [math]::Min(8, $Value.Length - 2)) + $Value.Substring($Value.Length - 1) }
        $Findings.Add([ordered]@{ File = $File; Line = $Line; Category = $Category; Hint = $Hint })
    }

    foreach ($Name in @($Texts.Keys)) {
        $Text = [string]$Texts[$Name]
        if (-not $Text) { continue }
        foreach ($Rx in @($LongRx, $ShortRx)) {
            if (-not $Rx) { continue }
            foreach ($M in $Rx.Matches($Text)) { if (-not $Map.Issued.Contains($M.Value)) { & $Add $Name $Text $M.Index 'known-value' $M.Value } }
        }
        foreach ($M in $script:LogAnonIPv4Rx.Matches($Text)) {
            if (-not $Map.Issued.Contains($M.Value) -and -not (Test-LogAnonSafeIPv4 $M.Value)) { & $Add $Name $Text $M.Index 'ipv4' $M.Value }
        }
        # Addresses with a port or inside an OID, and with dashes/underscores for dots.
        foreach ($M in $script:LogAnonDottedRunRx.Matches($Text)) {
            $Found = Convert-LogAnonDottedRun -Map $Map -Run $M.Value -Check
            foreach ($Ip in $Found) { & $Add $Name $Text $M.Index 'ipv4' $Ip }
        }
        foreach ($M in $script:LogAnonDashedIpRx.Matches($Text)) {
            $Ip = '{0}.{1}.{2}.{3}' -f $M.Groups['a'].Value, $M.Groups['b'].Value, $M.Groups['c'].Value, $M.Groups['d'].Value
            if ($Map.Issued.Contains($Ip) -or (Test-LogAnonSafeIPv4 $Ip)) { continue }
            if ($Map.Forward.ContainsKey('ip4:' + $Ip) -or $Map.RealSubnets.Contains(($Ip.Substring(0, $Ip.LastIndexOf('.'))))) { & $Add $Name $Text $M.Index 'ipv4' $M.Value }
        }
        # A known real MAC in any other notation (bare, 0x, space-separated, a JSON string).
        foreach ($M in $script:LogAnonMacAnyRx.Matches($Text)) {
            if ($Map.Issued.Contains($M.Value) -or $script:LogAnonMacExactRx.IsMatch($M.Value)) { continue }
            $Hex = ($M.Value -replace '^0[xX]', '' -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
            if ($Map.Forward.ContainsKey('mac:' + $Hex)) { & $Add $Name $Text $M.Index 'mac' $M.Value }
        }
        foreach ($Rx in @($script:LogAnonMacColonRx, $script:LogAnonMacDotRx)) {
            foreach ($M in $Rx.Matches($Text)) {
                if ($Map.Issued.Contains($M.Value)) { continue }
                $Hex = ($M.Value -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
                if ($Hex -eq '000000000000' -or $Hex -eq 'ffffffffffff' -or $Hex.StartsWith('0180c2') -or $Hex.StartsWith('01005e') -or $Hex.StartsWith('3333')) { continue }
                & $Add $Name $Text $M.Index 'mac' $M.Value
            }
        }
        foreach ($M in $script:LogAnonIPv6Rx.Matches($Text)) {
            if ($Map.Issued.Contains($M.Value)) { continue }
            $Probe = New-LogPseudonymMap
            if ((Get-LogAnonIPv6Token -Map $Probe -Text $M.Value) -cne $M.Value) { & $Add $Name $Text $M.Index 'ipv6' $M.Value }
        }
        foreach ($R in $SecretRx) {
            foreach ($M in $R[0].Matches($Text)) { & $Add $Name $Text $M.Index $R[1] $M.Value }
        }
        foreach ($Sec in $SecretList) {
            $I = $Text.IndexOf($Sec)
            while ($I -ge 0) { & $Add $Name $Text $I 'secret-value' $Sec; $I = $Text.IndexOf($Sec, $I + 1) }
        }
    }
    $Total = 0
    foreach ($K in $ByCat.Keys) { $Total += $ByCat[$K] }
    return @{ Total = $Total; ByCategory = $ByCat; Findings = $Findings }
}

# Writes pseudonym -> real as JSON, encrypted with -Password when one is given (TopologyCrypto
# envelope, format PSNetworkMapper-EncryptedAnonMap; lib\Protect-MapperFile.ps1 -Decrypt opens it).
# Returns the path written (".enc" appended when encrypted).
function Save-LogPseudonymMap {
    param([Parameter(Mandatory = $true)]$Map, [Parameter(Mandatory = $true)][string]$Path, [AllowNull()][AllowEmptyString()][string]$Password, [hashtable]$Info = @{})
    $Doc = [ordered]@{
        format  = $Map.Format
        version = 1
        warning = 'DO NOT UPLOAD OR SHARE THIS FILE. It maps every pseudonym in the anonymized export back to the real hostname, IP, MAC, serial, user name and description.'
        created = (Get-Date).ToUniversalTime().ToString('o')
        info    = $Info
        entries = @($Map.Entries)
    }
    $Json = ConvertTo-AgentJson $Doc
    $Dir = Split-Path -Parent $Path
    if ($Dir -and -not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
    if ($Password) {
        $Salt = New-Object byte[] 16
        $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $Rng.GetBytes($Salt)
        $Rng.Dispose()
        $Iter = Get-TopologyPbkdf2Iterations
        $Keys = Get-TopologyKeyMaterial -Password $Password -Salt $Salt -Iterations $Iter
        $Env = Protect-TopologyPayload -PlainJson $Json -EncKey $Keys.EncKey -MacKey $Keys.MacKey -Salt $Salt -Iterations $Iter -Format 'PSNetworkMapper-EncryptedAnonMap'
        if (-not $Path.EndsWith('.enc')) { $Path = $Path + '.enc' }
        Set-FileContentAtomic -DestinationPath $Path -Content (ConvertTo-AgentJson $Env) -Encoding utf8
    } else {
        Set-FileContentAtomic -DestinationPath $Path -Content $Json -Encoding utf8
    }
    return $Path
}

# Reads a map file written by Save-LogPseudonymMap (plaintext, or encrypted: -GetPassword is then
# called for the password). Returns @{ Entries; Info; Encrypted; Password } - Password is the one
# that opened it, so a continued map can be written back encrypted the same way.
function Read-LogPseudonymMapFile {
    param([Parameter(Mandatory = $true)][string]$Path, [scriptblock]$GetPassword)
    $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $Path), [System.Text.Encoding]::UTF8)
    $Doc = ConvertFrom-AgentJsonText -Text $Text
    $Encrypted = $false
    $Pw = $null
    if ($Doc.format -is [string] -and $Doc.format -match '^PSNetworkMapper-Encrypted') {
        if (-not $GetPassword) { throw "$([System.IO.Path]::GetFileName($Path)) is encrypted and no password is available." }
        $Pw = & $GetPassword
        $Doc = ConvertFrom-AgentJsonText -Text (Unprotect-TopologyPayload -Envelope $Doc -Password $Pw -ExpectedFormats @('PSNetworkMapper-EncryptedAnonMap'))
        $Encrypted = $true
    }
    if ($Doc.format -cne 'PSNetworkMapper-AnonymizationMap') { throw "$([System.IO.Path]::GetFileName($Path)) is not an anonymization map (format '$($Doc.format)')." }
    return @{ Entries = @(ConvertTo-AgentList $Doc.entries); Info = $Doc.info; Encrypted = $Encrypted; Password = $Pw }
}

# The fake /24 index Get-LogAnonFakeSubnet handed out for a fake prefix ('198.18.4' -> 4).
function Get-LogAnonFakeSubnetIndex {
    param([string]$Prefix)
    $O = $Prefix.Split('.')
    if ($O.Count -ne 3) { return -1 }
    $A = [int]$O[0]; $B = [int]$O[1]; $C = [int]$O[2]
    if ($A -eq 198 -and ($B -eq 18 -or $B -eq 19)) { return (($B - 18) * 256 + $C) }
    if ($A -ge 240 -and $A -le 255) { return (512 + ($A - 240) * 65536 + $B * 256 + $C) }
    return -1
}

# Loads the entries of an earlier map into -Map, so a new run gives every known value the token it
# had and numbers new ones after the highest seen (separate runs stay consistent with each other).
function Import-LogPseudonymMap {
    param([Parameter(Mandatory = $true)]$Map, $Entries)
    $NumberRx = @{}
    foreach ($K in $script:LogAnonTokenFormats.Keys) {
        $P = [regex]::Escape($script:LogAnonTokenFormats[$K]) -replace '\\\{0(?::D[0-9])?}', '([0-9]+)'
        $NumberRx[$K] = [regex]::new('^' + $P + '$', 'IgnoreCase, CultureInvariant')
    }
    foreach ($E in @(ConvertTo-AgentList $Entries)) {
        $Cat = [string]$E.category
        $Real = [string]$E.real
        $Pseudo = [string]$E.pseudonym
        if (-not $Cat -or -not $Real -or -not $Pseudo) { continue }
        switch ($Cat) {
            'ip' {
                if ($Map.Forward.ContainsKey('ip4:' + $Real)) { continue }
                Add-LogAnonEntry -Map $Map -Category 'ip' -Real $Real -Pseudonym $Pseudo -Key ('ip4:' + $Real)
                $RealPrefix = $Real.Substring(0, $Real.LastIndexOf('.'))
                $FakePrefix = $Pseudo.Substring(0, $Pseudo.LastIndexOf('.'))
                [void]$Map.RealSubnets.Add($RealPrefix)
                $Map.Subnets[$RealPrefix] = $FakePrefix
                $Idx = Get-LogAnonFakeSubnetIndex $FakePrefix
                if ($Idx -ge $Map.SubnetCount) { $Map.SubnetCount = $Idx + 1 }
            }
            'ip6' {
                if ($Map.Forward.ContainsKey('ip6:' + $Real)) { continue }
                Add-LogAnonEntry -Map $Map -Category 'ip6' -Real $Real -Pseudonym $Pseudo -Key ('ip6:' + $Real)
                $M = [regex]::Match($Pseudo, '^(?:fe80::|2001:db8:(?<p>[0-9a-f]+)::)(?<h>[0-9a-f]+)$')
                if (-not $M.Success) { continue }
                $H = [Convert]::ToInt32($M.Groups['h'].Value, 16)
                if ($H -gt $Map.V6HostCount) { $Map.V6HostCount = $H }
                $Addr = $null
                if ($M.Groups['p'].Success -and [System.Net.IPAddress]::TryParse($Real, [ref]$Addr)) {
                    $Bytes = $Addr.GetAddressBytes()
                    $Map.V6Prefixes[(($Bytes[0..7] | ForEach-Object { '{0:x2}' -f $_ }) -join '')] = [Convert]::ToInt32($M.Groups['p'].Value, 16)
                }
            }
            'mac' {
                $RealHex = ($Real -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
                $FakeHex = ($Pseudo -replace '[^0-9A-Fa-f]', '').ToLowerInvariant()
                if ($RealHex.Length -ne 12 -or $FakeHex.Length -ne 12 -or $Map.Forward.ContainsKey('mac:' + $RealHex)) { continue }
                $Map.Forward['mac:' + $RealHex] = $FakeHex
                $Map.Entries.Add([ordered]@{ category = 'mac'; pseudonym = $Pseudo; real = $Real })
                [void]$Map.Issued.Add($Pseudo)
                $N = [Convert]::ToInt32($FakeHex.Substring(6), 16)
                if ($N -gt $Map.MacCount) { $Map.MacCount = $N }
            }
            default {
                if ($Map.Forward.ContainsKey('txt:' + $Real)) { continue }
                Add-LogAnonEntry -Map $Map -Category $Cat -Real $Real -Pseudonym $Pseudo -Key ('txt:' + $Real)
                $LitCat = $Cat
                if ($Cat -eq 'fqdn') { $LitCat = 'host' }
                Add-LogAnonLiteral -Map $Map -Category $LitCat -Value $Real -Token $Pseudo
                if ($NumberRx.ContainsKey($Cat)) {
                    $M = $NumberRx[$Cat].Match($Pseudo)
                    if ($M.Success) {
                        $N = [int]$M.Groups[1].Value
                        if (-not $Map.Counters.ContainsKey($Cat) -or $Map.Counters[$Cat] -lt $N) { $Map.Counters[$Cat] = $N }
                    }
                }
                if ($Cat -eq 'domain') {
                    $Lower = $Real.ToLowerInvariant()
                    if (-not $Map.DomainList.Contains($Lower)) {
                        $Map.DomainList.Add($Lower)
                        $Sorted = @($Map.DomainList | Sort-Object -Property Length -Descending)
                        $Map.DomainList.Clear()
                        foreach ($S in $Sorted) { $Map.DomainList.Add($S) }
                        $Map.DomainVersion++
                    }
                }
            }
        }
    }
}

$script:LogAnonTextExtensions = @('.log', '.txt', '.json', '.jsonl', '.md', '.csv', '.xml', '.cfg', '.conf')

# Shared read: the server may be appending to Mapper_Debug.log while it is copied.
function Read-LogAnonFile {
    param([string]$Path)
    $Fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $Sr = [System.IO.StreamReader]::new($Fs, [System.Text.Encoding]::UTF8, $true)
        try { return $Sr.ReadToEnd() } finally { $Sr.Dispose() }
    } finally { $Fs.Dispose() }
}

# One snapshot file (NetworkMap_*.json or .json.enc) as @{ Name; Json; Topology }.
function Read-LogAnonSnapshotFileSeed {
    param([Parameter(Mandatory = $true)][string]$Path, [scriptblock]$GetPassword)
    $Text = [System.IO.File]::ReadAllText((Resolve-PathForDotNetIo -Path $Path), [System.Text.Encoding]::UTF8)
    $Parsed = ConvertFrom-AgentJsonText -Text $Text
    if ($Parsed.format -is [string] -and $Parsed.format -match '^PSNetworkMapper-Encrypted') {
        if (-not $GetPassword) { throw "$([System.IO.Path]::GetFileName($Path)) is encrypted and no password is available." }
        $Text = Unprotect-TopologyPayload -Envelope $Parsed -Password (& $GetPassword) -ExpectedFormats @('PSNetworkMapper-EncryptedTopology')
        $Parsed = ConvertFrom-AgentJsonText -Text $Text
    }
    $Topology = $Parsed.Topology
    if ($null -eq $Topology -and ($Parsed -is [System.Collections.IEnumerable]) -and -not ($Parsed -is [System.Collections.IDictionary])) { $Topology = $Parsed }
    return @{ Name = [System.IO.Path]::GetFileName($Path); Json = $Text; Topology = @(ConvertTo-AgentList $Topology) }
}

# ------------------------------------------------------------------------------------------------
# Anonymize-Log.ps1's own driver (from tools/Anonymize-Log.template.ps1)
# ------------------------------------------------------------------------------------------------

function Get-AnonLogFullPath {
    param([string]$Path)
    if (-not [System.IO.Path]::IsPathRooted($Path)) { $Path = Join-Path (Get-Location).ProviderPath $Path }
    return [System.IO.Path]::GetFullPath($Path)
}

# Expands the -Path values (literal paths first, then wildcards) into unique files.
function Resolve-AnonLogInputs {
    param([string[]]$Paths, [System.Collections.Generic.List[string]]$Notes)
    $Out = [System.Collections.Generic.List[object]]::new()
    $Seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($P in $Paths) {
        if ([string]::IsNullOrWhiteSpace($P)) { continue }
        $Items = @()
        if (Test-Path -LiteralPath $P -PathType Leaf) { $Items = @(Get-Item -LiteralPath $P -Force) }
        elseif (Test-Path -LiteralPath $P -PathType Container) { $Notes.Add("Skipped (a folder; pass its files, e.g. '$P\*.log'): $P"); continue }
        else { $Items = @(Get-ChildItem -Path $P -File -Force -ErrorAction SilentlyContinue) }
        if ($Items.Count -eq 0) { $Notes.Add("Not found: $P"); continue }
        foreach ($I in $Items) {
            if ($I.Name -match '\.anon-map\.json(\.enc)?$' -or $I.Name -match '\.anon(\.[^.]*)?$') { $Notes.Add("Skipped (an output of this script): $($I.Name)"); continue }
            if ($Seen.Add($I.FullName)) { $Out.Add($I) }
        }
    }
    return , $Out
}

# True when $Path is $Dir or inside it.
function Test-AnonLogInside {
    param([string]$Path, [string]$Dir)
    $Sep = [System.IO.Path]::DirectorySeparatorChar
    $P = $Path.TrimEnd('\', '/')
    $D = $Dir.TrimEnd('\', '/')
    $Cmp = [System.StringComparison]::OrdinalIgnoreCase
    return ($P.Equals($D, $Cmp) -or $P.StartsWith($D + $Sep, $Cmp) -or $P.StartsWith($D + '/', $Cmp))
}

function ConvertTo-AnonLogPlain {
    param([System.Security.SecureString]$Secure)
    if ($null -eq $Secure) { return $null }
    return [System.Net.NetworkCredential]::new('', $Secure).Password
}

function Format-AnonLogCounts {
    param([hashtable]$Counts)
    $T = (@($Counts.Keys | Sort-Object | ForEach-Object { "$_=$($Counts[$_])" }) -join ', ')
    if (-not $T) { $T = '(nothing)' }
    return $T
}
}

process {
    $AnonLogProcessRan = $true
    foreach ($P in $Path) { if ($P) { $AnonLogInputs.Add($P) } }
}

end {
$ExitCode = 0
# powershell.exe -File with a redirected but empty stdin (a scheduled task, CI, a parent that pipes
# its output) hands the script an empty pipeline, and then process {} never runs: the -Path given on
# the command line was silently dropped and only -MorePaths were anonymized.
if (-not $AnonLogProcessRan -and $PSBoundParameters.ContainsKey('Path')) { foreach ($P in $Path) { if ($P) { $AnonLogInputs.Add($P) } } }
foreach ($P in $MorePaths) { if ($P) { $AnonLogInputs.Add($P) } }
try {
    if ($OutFile -and $OutDir) { throw '-OutFile and -OutDir cannot be used together.' }
    $Notes = [System.Collections.Generic.List[string]]::new()
    $Inputs = Resolve-AnonLogInputs -Paths @($AnonLogInputs) -Notes $Notes
    foreach ($N in $Notes) { Write-Host "  $N" -ForegroundColor DarkGray }
    if ($Inputs.Count -eq 0) { throw 'No input files: give one or more log files or folders (for example .\Anonymize-Log.ps1 .\Network_Maps\Mapper_Debug.log).' }
    if ($Notes.Count -gt 0 -and @($Notes | Where-Object { $_ -like 'Not found:*' }).Count -gt 0) { $ExitCode = 1 }
    if ($OutFile -and $Inputs.Count -ne 1) { throw "-OutFile needs exactly one input file ($($Inputs.Count) given); use -OutDir for several." }

    # One password for every encrypted input; asked for at most once (again only after a wrong one).
    $PwState = @{ Value = (ConvertTo-AnonLogPlain $Password); Given = ($null -ne $Password) }
    $GetPassword = {
        if ([string]::IsNullOrEmpty($PwState.Value)) {
            $Secure = Read-Host -Prompt 'Encryption password (Enter to cancel)' -AsSecureString
            $Plain = ConvertTo-AnonLogPlain $Secure
            if ([string]::IsNullOrEmpty($Plain)) { throw 'No password given, so the encrypted file(s) could not be read. Nothing was written.' }
            $PwState.Value = $Plain
        }
        return $PwState.Value
    }
    $WithPassword = {
        param([scriptblock]$Action)
        for ($Try = 1; ; $Try++) {
            try { return (& $Action) } catch {
                if ($PwState.Given -or $Try -ge 3 -or "$_" -notmatch 'Incorrect password') { throw }
                Write-Host "  $_ Try again." -ForegroundColor Yellow
                $PwState.Value = $null
            }
        }
    }

    $Opt = @{ KeepOui = (-not $DropOui); AnonymizeVlanNames = [bool]$AnonymizeVlanNames; SecretValues = @() }
    $PseudoMap = New-LogPseudonymMap
    $MapEncrypted = [bool]$EncryptMap
    $MapPassword = $null
    $MapInPath = $null
    if ($Map) {
        $MapInPath = Get-AnonLogFullPath $Map
        if (-not (Test-Path -LiteralPath $MapInPath -PathType Leaf)) { throw "-Map not found: $Map (give the path of an existing *.anon-map.json, or leave -Map out to start a new map)" }
        $Old = & $WithPassword { Read-LogPseudonymMapFile -Path $MapInPath -GetPassword $GetPassword }
        Import-LogPseudonymMap -Map $PseudoMap -Entries $Old.Entries
        if ($Old.Encrypted) { $MapEncrypted = $true; $MapPassword = $Old.Password }
        Write-Host "Continuing map $([System.IO.Path]::GetFileName($MapInPath)) ($($PseudoMap.Entries.Count) known value(s))." -ForegroundColor Cyan
    }

    $SnapName = $null
    $Snap = $null
    if ($Snapshot) {
        $SnapPath = Get-AnonLogFullPath $Snapshot
        if (Test-Path -LiteralPath $SnapPath -PathType Container) {
            $Newest = @(Get-AgentSnapshotFiles -SnapshotDir $SnapPath)
            if ($Newest.Count -eq 0) { throw "No NetworkMap_*.json(.enc) snapshot in $Snapshot" }
            $SnapPath = $Newest[0].FullName
        } elseif (-not (Test-Path -LiteralPath $SnapPath -PathType Leaf)) { throw "-Snapshot not found: $Snapshot" }
        Write-Host "Reading snapshot $([System.IO.Path]::GetFileName($SnapPath)) to seed known names ..." -ForegroundColor Cyan
        $Snap = & $WithPassword { Read-LogAnonSnapshotFileSeed -Path $SnapPath -GetPassword $GetPassword }
        $SnapName = $Snap.Name
    }
    $Users = @([Environment]::UserName)
    $Hosts = @($env:COMPUTERNAME, $env:USERDOMAIN)
    if ($Snap) {
        Register-LogAnonymizerSeed -Map $PseudoMap -Topology $Snap.Topology -SnapshotJson $Snap.Json -Usernames $Users -Hostnames $Hosts -Literals $Seed -Options $Opt
        $Snap = $null
    } else {
        Register-LogAnonymizerSeed -Map $PseudoMap -Usernames $Users -Hostnames $Hosts -Literals $Seed -Options $Opt
    }
    # An encryption password that ended up in a log is removed, like any secret.
    $Secrets = @($PwState.Value, $MapPassword) | Where-Object { $_ } | Select-Object -Unique
    $Opt.SecretValues = @($Secrets)

    # Pass 1 registers what every file reveals (a user named after "user:" in one file is then caught
    # bare in another); pass 2 writes. Without it the result would depend on the file order.
    Write-Host "Anonymizing $($Inputs.Count) file(s) ..." -ForegroundColor Cyan
    $Files = [System.Collections.Generic.List[object]]::new()
    foreach ($I in $Inputs) {
        $Files.Add(@{ Item = $I; Raw = (Read-LogAnonFile -Path $I.FullName) })
    }
    $RegOpt = @{}; foreach ($K in $Opt.Keys) { $RegOpt[$K] = $Opt[$K] }; $RegOpt.RegisterOnly = $true
    foreach ($F in $Files) {
        [void](ConvertTo-AnonymizedText -Text $F.Raw -Map $PseudoMap -Options $RegOpt)
        [void](ConvertTo-AnonymizedText -Text $F.Item.Name -Map $PseudoMap -Options $RegOpt)
    }

    $OutDirFull = $null
    if ($OutDir) { $OutDirFull = Get-AnonLogFullPath $OutDir }
    $Targets = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($F in $Files) {
        $PseudoMap.Counts.Clear()
        $F.Safe = ConvertTo-AnonymizedText -Text $F.Raw -Map $PseudoMap -Options $Opt
        $SafeName = (ConvertTo-AnonymizedText -Text $F.Item.Name -Map $PseudoMap -Options $Opt) -replace '[<>:"/\\|?*]', '_'
        $F.Counts = @{}; foreach ($K in $PseudoMap.Counts.Keys) { $F.Counts[$K] = $PseudoMap.Counts[$K] }
        $F.Raw = $null
        if ($OutFile) {
            $Target = Get-AnonLogFullPath $OutFile
        } else {
            $Ext = [System.IO.Path]::GetExtension($SafeName)
            $Base = $SafeName.Substring(0, $SafeName.Length - $Ext.Length)
            $Dir = $F.Item.DirectoryName
            if ($OutDirFull) { $Dir = $OutDirFull }
            $Target = Join-Path $Dir ($Base + '.anon' + $Ext)
            $N = 2
            while (-not $Targets.Add($Target)) { $Target = Join-Path $Dir ($Base + ".anon_$N" + $Ext); $N++ }
        }
        if ($Target -eq $F.Item.FullName) { throw "The output would overwrite the input: $Target" }
        $F.Target = $Target
        $F.Leaks = Test-AnonymizedOutput -Map $PseudoMap -Texts @{ $F.Item.Name = $F.Safe; "$($F.Item.Name) (output file name)" = [System.IO.Path]::GetFileName($Target) } -SecretValues @($Secrets)
        $F.Written = $false
    }

    # The map: never inside the folder that is about to be shared.
    $FirstDir = $Files[0].Item.DirectoryName
    if ($MapFile) { $MapOut = Get-AnonLogFullPath $MapFile }
    elseif ($MapInPath) { $MapOut = $MapInPath }
    else {
        $MapDir = $FirstDir
        if ($OutDirFull -and (Test-AnonLogInside -Path $MapDir -Dir $OutDirFull)) { $MapDir = Split-Path -Parent $OutDirFull }
        if (-not $MapDir) { throw 'There is no folder outside -OutDir to put the map in; pass -MapFile <path> to choose where it goes.' }
        $MapOut = Join-Path $MapDir ([System.IO.Path]::GetFileNameWithoutExtension($Files[0].Item.Name) + '.anon-map.json')
    }
    if ($MapEncrypted -and -not $MapOut.EndsWith('.enc', [System.StringComparison]::OrdinalIgnoreCase)) { $MapOut += '.enc' }
    if ($OutDirFull -and (Test-AnonLogInside -Path $MapOut -Dir $OutDirFull)) { throw "The map must not be written into -OutDir (it would be shared with the copies): $MapOut" }
    foreach ($F in $Files) { if ($F.Target -eq $MapOut) { throw "-MapFile is also an output file: $MapOut" } }

    foreach ($F in $Files) {
        if ($F.Leaks.Total -gt 0) {
            Write-Host "LEAK CHECK: $($F.Leaks.Total) possible leak(s) in the anonymized $($F.Item.Name):" -ForegroundColor Red
            foreach ($L in ($F.Leaks.Findings | Select-Object -First 25)) { Write-Host ("  {0} line {1}: {2} ({3})" -f $L.File, $L.Line, $L.Category, $L.Hint) -ForegroundColor Red }
            if (-not $Force) { $ExitCode = 1; continue }
        }
        $TDir = Split-Path -Parent $F.Target
        if ($TDir -and -not (Test-Path -LiteralPath $TDir)) { New-Item -ItemType Directory -Path $TDir -Force | Out-Null }
        [System.IO.File]::WriteAllText($F.Target, $F.Safe, [System.Text.UTF8Encoding]::new($false))
        $F.Written = $true
    }

    $MapWritten = $null
    if (@($Files | Where-Object { $_.Written }).Count -gt 0) {
        if ($MapEncrypted -and -not $MapPassword) {
            if ($PwState.Given) { $MapPassword = $PwState.Value }
            else {
                $A = ConvertTo-AnonLogPlain (Read-Host -Prompt 'Password to encrypt the map' -AsSecureString)
                $B = ConvertTo-AnonLogPlain (Read-Host -Prompt 'Repeat the password' -AsSecureString)
                if ([string]::IsNullOrEmpty($A) -or $A -cne $B) { throw 'The map passwords were empty or did not match; the copies were written, the map was not.' }
                $MapPassword = $A
            }
        }
        if ($MapEncrypted) { Assert-TopologyCryptoRuntime }
        $Info = [ordered]@{
            tool = 'Anonymize-Log.ps1'; files = @($Files | Where-Object { $_.Written } | ForEach-Object { [System.IO.Path]::GetFileName($_.Target) })
            snapshot = $SnapName; keepOui = (-not $DropOui); anonymizeVlanNames = [bool]$AnonymizeVlanNames
        }
        $MapWritten = Save-LogPseudonymMap -Map $PseudoMap -Path $MapOut -Password $MapPassword -Info $Info
    }

    Write-Host ''
    Write-Host 'Summary' -ForegroundColor Cyan
    foreach ($F in $Files) {
        Write-Host "  $($F.Item.FullName)" -ForegroundColor White
        Write-Host "    replaced:   $(Format-AnonLogCounts $F.Counts)"
        if ($F.Leaks.Total -eq 0) { Write-Host '    leak check: no findings' -ForegroundColor Green }
        else { Write-Host "    leak check: $($F.Leaks.Total) finding(s): $(Format-AnonLogCounts $F.Leaks.ByCategory)" -ForegroundColor Red }
        if ($F.Written) {
            $Note = ''
            if ($F.Leaks.Total -gt 0) { $Note = '  (written anyway with -Force - REVIEW IT BEFORE SHARING)' }
            Write-Host "    output:     $($F.Target)$Note" -ForegroundColor Green
        } else {
            Write-Host '    output:     NOT WRITTEN (leak check; review the lines above, or use -Force)' -ForegroundColor Red
        }
    }
    if ($MapWritten) {
        $Kind = 'plaintext'
        if ($MapEncrypted) { $Kind = 'encrypted' }
        Write-Host "  Pseudonym map ($Kind): $MapWritten" -ForegroundColor Yellow
        Write-Warning 'DO NOT UPLOAD OR SHARE THE MAP FILE. It turns every pseudonym back into the real value; keep it to translate answers.'
        if (-not $MapEncrypted) {
            Write-Host '  !!! The map is PLAINTEXT and sits next to the inputs: it holds every real name, IP, MAC and user.' -ForegroundColor Red
            Write-Host '  !!! Share only the *.anon.* copies, never *.anon-map.json; use -EncryptMap to encrypt it.' -ForegroundColor Red
        }
    } else {
        Write-Host '  No file was written, so no map was written.' -ForegroundColor Yellow
    }
    Write-Host '  Anonymized is not public: topology shape, models, versions and error text remain. Skim the output before you share it.' -ForegroundColor DarkGray
} catch {
    Write-Host "Error: $_" -ForegroundColor Red
    $ExitCode = 1
}
exit $ExitCode
}

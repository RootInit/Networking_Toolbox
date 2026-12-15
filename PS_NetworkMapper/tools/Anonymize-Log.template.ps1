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

#@@LIBRARY@@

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

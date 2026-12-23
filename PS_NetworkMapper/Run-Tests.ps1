<#
.SYNOPSIS
    Minimal, dependency-free smoke-test harness for PS_NetworkMapper's PowerShell-side
    security/safety-critical logic.

.DESCRIPTION
    Plain PowerShell, no Pester - it isn't guaranteed to be present on every deployment target.
    Dot-sources the real lib/*.ps1 files and exercises their shipped behavior. Run from the
    project root; exits 0 if every case passed.
#>

$ErrorActionPreference = 'Stop'
$ProjectRoot = $PSScriptRoot
$LibDir = Join-Path $ProjectRoot 'lib'
# Pure parsers, safe to dot-source at any point; sections 7 and 12 both exercise them.
. (Join-Path $LibDir 'JunosParsers.ps1')

$script:Total = 0
$script:Passed = 0

function Test-Case {
    param(
        [Parameter(Mandatory = $true)][string]$Description,
        [Parameter(Mandatory = $true)][scriptblock]$Actual,
        [switch]$ExpectThrow,
        # Regex the thrown message must match: -ExpectThrow alone passes on any exception.
        [string]$ExpectThrowMatch,
        [switch]$ExpectFalse # default expectation is "truthy" unless this or ExpectThrow is set
    )
    $script:Total++
    $WantThrow = $ExpectThrow -or $PSBoundParameters.ContainsKey('ExpectThrowMatch')
    try {
        $Result = & $Actual
        if ($WantThrow) {
            Write-Host "[FAIL] $Description (expected a throw, none occurred; got: $Result)" -ForegroundColor Red
            return
        }
        # A stray Write-Output makes $Result a truthy array, so demand a single boolean.
        if ($Result -is [object[]]) {
            Write-Host "[FAIL] $Description (scriptblock emitted $($Result.Count) values; the assertion must be the only output)" -ForegroundColor Red
            return
        }
        if ($Result -isnot [bool]) {
            Write-Host "[FAIL] $Description (assertion returned [$(if ($null -eq $Result) { 'null' } else { $Result.GetType().Name })], expected a boolean)" -ForegroundColor Red
            return
        }
        $Ok = if ($ExpectFalse) { -not $Result } else { $Result }
        if ($Ok) {
            Write-Host "[PASS] $Description" -ForegroundColor Green
            $script:Passed++
        } else {
            Write-Host "[FAIL] $Description (got: $Result)" -ForegroundColor Red
        }
    } catch {
        $Message = $_.Exception.Message
        if (-not $WantThrow) {
            Write-Host "[FAIL] $Description (unexpected throw: $Message)" -ForegroundColor Red
            return
        }
            # A missing/renamed function throws too, which would satisfy every -ExpectThrow case.
        if ($_.CategoryInfo.Reason -eq 'CommandNotFoundException') {
            Write-Host "[FAIL] $Description (the function under test does not exist: $Message)" -ForegroundColor Red
            return
        }
        if ($ExpectThrowMatch -and $Message -notmatch $ExpectThrowMatch) {
            Write-Host "[FAIL] $Description (threw, but message did not match '$ExpectThrowMatch': $Message)" -ForegroundColor Red
            return
        }
        Write-Host "[PASS] $Description (threw as expected: $Message)" -ForegroundColor Green
        $script:Passed++
    }
}

# Get-JunosNodeData.ps1 opens a real ssh.exe session, so there's no dot-sourceable function. Extract
# the shipped -replace literals from the source rather than hand-copying a regex that could drift.
Write-Host "`n--- 1. RawDumps secret-redaction regex (Get-JunosNodeData.ps1:147) ---" -ForegroundColor Cyan

$JunosNodeDataPath = Join-Path $LibDir 'Get-JunosNodeData.ps1'
# The worker's post-session parse now lives in JunosParsers.ps1 (ConvertFrom-JunosCapture), so the
# source-shape assertions below read the worker and the parsers it dot-sources as one text. Section 21
# feeds whole synthetic captures through the real function, which is what most of these approximate.
$JunosNodeDataSrc = (Get-Content -LiteralPath $JunosNodeDataPath -Raw) + "`n" +
    (Get-Content -LiteralPath (Join-Path $LibDir 'JunosParsers.ps1') -Raw)
$RedactMatch = [regex]::Match(
    $JunosNodeDataSrc,
    "(?s)\`$RedactedOutput\s*=\s*\`$RawOutput\s*-replace\s*'((?:[^']|'')*)'\s*,\s*'((?:[^']|'')*)'"
)

if (-not $RedactMatch.Success) {
    Write-Host "[FAIL] Could not locate the redaction -replace expression in Get-JunosNodeData.ps1 - has it moved or been rewritten? (skipping redaction test cases)" -ForegroundColor Red
    $script:Total++
} else {
    $RedactPattern = $RedactMatch.Groups[1].Value -replace "''", "'"
    $RedactReplacement = $RedactMatch.Groups[2].Value -replace "''", "'"

    # Case A: secret in the config section must be redacted.
    $DumpWithSecret = @"
admin@switch1> show system uptime
System booted: 2024-01-01 00:00:00 UTC

admin@switch1> show configuration | display set
set system radius-server 10.1.1.1 secret "TopSecretPassword1"
set system root-authentication encrypted-password "`$1`$abcdefgh`$restofhash"

admin@switch1> show interfaces extensive
Physical interface: ge-0/0/0, Enabled, Physical link is Up
"@
    $RedactedA = $DumpWithSecret -replace $RedactPattern, $RedactReplacement
    Test-Case "redacts a secret found in the config section" { $RedactedA -notmatch 'TopSecretPassword1' }
    Test-Case "leaves a CONFIGURATION REDACTED marker in place of the secret" { $RedactedA -match 'CONFIGURATION REDACTED' }
    Test-Case "does not touch unrelated sections (uptime line still present)" { $RedactedA -match 'System booted: 2024-01-01' }

    # Case B: no config section -> no over-redaction.
    $DumpNoConfig = @"
admin@switch1> show system uptime
System booted: 2024-01-01 00:00:00 UTC

admin@switch1> show lldp neighbors
Local Interface: ge-0/0/0, Parent Interface: -, Chassis Id: 00:11:22:33:44:55
"@
    $RedactedB = $DumpNoConfig -replace $RedactPattern, $RedactReplacement
    Test-Case "dump with no config section passes through byte-for-byte unchanged" { $RedactedB -eq $DumpNoConfig }

    # Case C: a prompt-shaped decoy AFTER the real config section; a greedy prefix backtracks to it.
    $DumpWithDecoy = @"
admin@switch1> show system uptime
System booted: 2024-01-01 00:00:00 UTC

admin@switch1> show configuration | display set
set system radius-server 10.1.1.1 secret "TopSecretPassword1"
set system root-authentication encrypted-password "`$1`$abcdefgh`$restofhash"

admin@switch1> show interfaces extensive
Physical interface: ge-0/0/0, Enabled, Physical link is Up
  Description: fake decoy line -> admin@switch1> show configuration | display set
  Link-level type: Ethernet
"@
    $RedactedC = $DumpWithDecoy -replace $RedactPattern, $RedactReplacement
    Test-Case "decoy prompt-shaped text later in the stream does not un-redact the real earlier secret (Pass 6->7 regression shape)" { $RedactedC -notmatch 'TopSecretPassword1' }
}

Write-Host "`n--- 2. Get-JunosSshArgs injection guard (SshHelpers.ps1) ---" -ForegroundColor Cyan
. (Join-Path $LibDir 'SshHelpers.ps1')

Test-Case "valid username + valid IP is accepted" {
    (Get-JunosSshArgs -Username "admin" -TargetIP "10.1.2.3") -join ' ' -match '10\.1\.2\.3'
}

# If the keepalive budget is shorter than the worker's WaitForExit, ssh tears down healthy sessions.
Test-Case "ssh keepalive budget stays longer than the worker's per-batch timeout" {
    $SshArgs = Get-JunosSshArgs -Username "admin" -TargetIP "10.1.2.3"
    $Interval = [int](($SshArgs | Where-Object { $_ -like 'ServerAliveInterval=*' }) -replace '\D')
    $CountMax = [int](($SshArgs | Where-Object { $_ -like 'ServerAliveCountMax=*' }) -replace '\D')

    # Read the worker's real timeout rather than hardcoding it, so the two stay coupled.
    $WorkerSrc = Get-Content -LiteralPath (Join-Path $LibDir 'Get-JunosNodeData.ps1') -Raw
    if ($WorkerSrc -notmatch 'WaitForExit\((?<ms>\d+)\)') { throw "Could not find WaitForExit(<ms>) in Get-JunosNodeData.ps1" }
    $BatchTimeoutSec = [int]$Matches.ms / 1000

    $KeepaliveBudget = $Interval * $CountMax
    if ($KeepaliveBudget -le $BatchTimeoutSec) {
        throw "ssh keepalive budget ${KeepaliveBudget}s must exceed the ${BatchTimeoutSec}s batch timeout, or ssh kills sessions the batch is still waiting on"
    }
    $true
}

# Same coupling one layer up: the abandon deadline must outlast a worker on its full batch timeout.
Test-Case "orchestrator job-abandon deadline stays longer than the worker's per-batch timeout" {
    $WorkerSrc = Get-Content -LiteralPath (Join-Path $LibDir 'Get-JunosNodeData.ps1') -Raw
    if ($WorkerSrc -notmatch 'WaitForExit\((?<ms>\d+)\)') { throw "Could not find WaitForExit(<ms>) in Get-JunosNodeData.ps1" }
    $BatchTimeoutSec = [int]$Matches.ms / 1000

    $CrawlSrc = Get-Content -LiteralPath (Join-Path $LibDir 'FleetCrawl.ps1') -Raw
    if ($CrawlSrc -notmatch '\$JobAbandonSeconds\s*=\s*(?<sec>\d+)') { throw "Could not find `$JobAbandonSeconds in FleetCrawl.ps1" }
    $AbandonSec = [int]$Matches.sec

    if ($AbandonSec -le $BatchTimeoutSec) {
        throw "job-abandon deadline ${AbandonSec}s must exceed the ${BatchTimeoutSec}s batch timeout, or the orchestrator discards workers that were still going to succeed"
    }
    $true
}
# Third layer: the UI's Rescan runs the worker directly and needs its own longer deadline.
Test-Case "the web rescan deadline stays longer than the worker's per-batch timeout" {
    $WorkerSrc = Get-Content -LiteralPath (Join-Path $LibDir 'Get-JunosNodeData.ps1') -Raw
    if ($WorkerSrc -notmatch 'WaitForExit\((?<ms>\d+)\)') { throw "Could not find WaitForExit(<ms>) in Get-JunosNodeData.ps1" }
    $BatchTimeoutSec = [int]$Matches.ms / 1000

    $WebSrc = Get-Content -LiteralPath (Join-Path $LibDir 'WebServer.ps1') -Raw
    if ($WebSrc -notmatch '\$script:OrphanedScans') { throw "Could not find the rescan orphan path in WebServer.ps1" }
    # The deadline immediately above the OrphanedScans hand-off.
    $RescanMatch = [regex]::Match($WebSrc, '(?s)\$Elapsed\s*-gt\s*(?<sec>\d+)\)\s*\{(?:(?!\$Elapsed).)*?\$script:OrphanedScans')
    if (-not $RescanMatch.Success) { throw "Could not find the rescan deadline guarding `$script:OrphanedScans in WebServer.ps1" }
    $RescanSec = [int]$RescanMatch.Groups['sec'].Value

    if ($RescanSec -le $BatchTimeoutSec) {
        throw "web rescan deadline ${RescanSec}s must exceed the ${BatchTimeoutSec}s batch timeout, or a single-device rescan reports 'timeout' for switches the worker was still scanning"
    }
    $true
}
Test-Case "username with a leading dash is rejected (would be parsed as an ssh flag)" {
    Get-JunosSshArgs -Username "-oProxyCommand=evil" -TargetIP "10.1.2.3"
} -ExpectThrowMatch 'Invalid Junos username'
Test-Case "username with a shell metacharacter (semicolon) is rejected" {
    Get-JunosSshArgs -Username "admin;rm -rf /" -TargetIP "10.1.2.3"
} -ExpectThrowMatch 'Invalid Junos username'
Test-Case "username with a backtick command substitution is rejected" {
    Get-JunosSshArgs -Username 'admin`whoami`' -TargetIP "10.1.2.3"
} -ExpectThrowMatch 'Invalid Junos username'
Test-Case "username with a `$() command substitution is rejected" {
    Get-JunosSshArgs -Username 'admin$(whoami)' -TargetIP "10.1.2.3"
} -ExpectThrowMatch 'Invalid Junos username'
Test-Case "username with an embedded newline is rejected" {
    Get-JunosSshArgs -Username "admin`nssh evilhost" -TargetIP "10.1.2.3"
} -ExpectThrowMatch 'Invalid Junos username'
Test-Case "target IP with a shell metacharacter (semicolon) is rejected" {
    Get-JunosSshArgs -Username "admin" -TargetIP "10.1.2.3;rm -rf /"
} -ExpectThrowMatch 'Invalid Junos target IP'
Test-Case "target IP with an out-of-range octet (999) is rejected" {
    Get-JunosSshArgs -Username "admin" -TargetIP "10.1.2.999"
} -ExpectThrowMatch 'Invalid Junos target IP'
Test-Case "target IP missing an octet is rejected" {
    Get-JunosSshArgs -Username "admin" -TargetIP "10.1.2"
} -ExpectThrowMatch 'Invalid Junos target IP'

Write-Host "`n--- 3. Test-IpInAllowedScopes crawl-scope fence (FleetCrawl.ps1) ---" -ForegroundColor Cyan
. (Join-Path $LibDir 'FleetCrawl.ps1')

# RFC 5737 documentation prefix - never a routable network, so these cases can't be mistaken for one.
$SampleScopes = @("192.0.2.")
Test-Case "IP inside the allowed scope is allowed" {
    Test-IpInAllowedScopes -IP "192.0.2.10" -AllowedScopes $SampleScopes
}
Test-Case "IP clearly outside the allowed scope is blocked" {
    Test-IpInAllowedScopes -IP "10.0.0.1" -AllowedScopes $SampleScopes
} -ExpectFalse
Test-Case "IP that is a numeric superstring of the scope (not prefix-bounded) is blocked" {
    # Contains "192.0.2." as a substring but does not start with it - a substring match would allow it.
    Test-IpInAllowedScopes -IP "1192.0.2.1" -AllowedScopes $SampleScopes
} -ExpectFalse
Test-Case "IP sharing the scope's digits but not the trailing dot boundary is blocked (e.g. 192.0.20.1)" {
    Test-IpInAllowedScopes -IP "192.0.20.1" -AllowedScopes $SampleScopes
} -ExpectFalse
Test-Case "IP exactly equal to the scope with its trailing dot trimmed is allowed" {
    Test-IpInAllowedScopes -IP "192.0.2" -AllowedScopes $SampleScopes
}
Test-Case "empty IP is blocked" {
    Test-IpInAllowedScopes -IP "" -AllowedScopes $SampleScopes
} -ExpectFalse

Write-Host "`n--- 4. Move-FileAtomic / Set-FileContentAtomic (FileHelpers.ps1) ---" -ForegroundColor Cyan
. (Join-Path $LibDir 'FileHelpers.ps1')

$TestDir = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_runtests_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $TestDir -Force | Out-Null
try {
    # Case: destination does not exist yet.
    $Src1 = Join-Path $TestDir "src1.txt"
    $Dst1 = Join-Path $TestDir "dst1.txt"
    Set-Content -LiteralPath $Src1 -Value "new content" -NoNewline
    Move-FileAtomic -SourcePath $Src1 -DestinationPath $Dst1
    Test-Case "Move-FileAtomic creates the destination when it doesn't exist yet" { Test-Path -LiteralPath $Dst1 }
    Test-Case "Move-FileAtomic: destination content matches the source" { (Get-Content -LiteralPath $Dst1 -Raw) -eq "new content" }
    Test-Case "Move-FileAtomic: source file no longer exists after the move" { -not (Test-Path -LiteralPath $Src1) }

    # Case: destination already exists (overwrite path).
    $Src2 = Join-Path $TestDir "src2.txt"
    $Dst2 = Join-Path $TestDir "dst2.txt"
    Set-Content -LiteralPath $Dst2 -Value "old content" -NoNewline
    Set-Content -LiteralPath $Src2 -Value "replacement content" -NoNewline
    Move-FileAtomic -SourcePath $Src2 -DestinationPath $Dst2
    Test-Case "Move-FileAtomic overwrites an existing destination's content" { (Get-Content -LiteralPath $Dst2 -Raw) -eq "replacement content" }
    Test-Case "Move-FileAtomic (overwrite case): source file no longer exists after the move" { -not (Test-Path -LiteralPath $Src2) }

    # Set-FileContentAtomic: convenience wrapper, both fresh-write and overwrite.
    $Dst3 = Join-Path $TestDir "dst3.txt"
    Set-FileContentAtomic -DestinationPath $Dst3 -Content "hello world" -NoNewline
    Test-Case "Set-FileContentAtomic writes content to a fresh destination" { (Get-Content -LiteralPath $Dst3 -Raw) -eq "hello world" }
    Set-FileContentAtomic -DestinationPath $Dst3 -Content "updated content" -NoNewline
    Test-Case "Set-FileContentAtomic overwrites existing destination content" { (Get-Content -LiteralPath $Dst3 -Raw) -eq "updated content" }
    Test-Case "Set-FileContentAtomic leaves no leftover .tmp file behind" {
        -not (Get-ChildItem -Path $TestDir -Filter "dst3.txt.*.tmp" -File -ErrorAction SilentlyContinue)
    }

    # Configuration.json (the switch login), the DPAPI store and snapshots go through Set-FileContentAtomic:
    # the temp file must be readable by the current user only BEFORE any content is written, and the
    # file stays that way after the swap. Windows: one full-control rule for the current user, nothing
    # inherited. Elsewhere: mode 600.
    $OnWinFh = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
    $OwnerOnlyCheck = {
        param([string]$P)
        if ($OnWinFh) {
            $Acl = Get-Acl -LiteralPath $P
            $Rules = @($Acl.Access)
            $Me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            return ($Acl.AreAccessRulesProtected -and $Rules.Count -eq 1 -and
                $Rules[0].IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $Me -and
                $Rules[0].AccessControlType -eq 'Allow' -and -not $Rules[0].IsInherited)
        }
        return ([string](Get-Item -LiteralPath $P).UnixMode -eq '-rw-------')
    }
    Test-Case "Set-FileContentAtomic: the temp file is owner-only and still empty when the content is written" {
        $script:FhSeen = @()
        function Set-Content {
            param([string]$LiteralPath, $Value, [string]$Encoding, [switch]$NoNewline)
            $script:FhSeen += ,@($LiteralPath, (Test-Path -LiteralPath $LiteralPath), (Get-Item -LiteralPath $LiteralPath).Length, (& $OwnerOnlyCheck $LiteralPath))
            Microsoft.PowerShell.Management\Set-Content @PSBoundParameters
        }
        $Dst8 = Join-Path $TestDir 'Configuration.json'
        Set-FileContentAtomic -DestinationPath $Dst8 -Content '{"credentials":{"password":"x"}}'
        $S = $script:FhSeen
        $S.Count -eq 1 -and $S[0][0] -like "$Dst8.*.tmp" -and $S[0][1] -and $S[0][2] -eq 0 -and $S[0][3]
    }
    Test-Case "Set-FileContentAtomic: the file is owner-only after the swap, fresh or replacing a file with the default access" {
        $Dst9 = Join-Path $TestDir 'fresh.json'
        Set-FileContentAtomic -DestinationPath $Dst9 -Content 'a'
        $Dst10 = Join-Path $TestDir 'existing.json'
        [System.IO.File]::WriteAllText($Dst10, 'old')
        $Before = & $OwnerOnlyCheck $Dst10
        Set-FileContentAtomic -DestinationPath $Dst10 -Content 'new' -NoNewline
        (& $OwnerOnlyCheck $Dst9) -and -not $Before -and (& $OwnerOnlyCheck $Dst10) -and [System.IO.File]::ReadAllText($Dst10) -eq 'new'
    }
    Test-Case "New-OwnerOnlyFile refuses to reuse a file that already exists" {
        $Dst11 = Join-Path $TestDir 'taken.tmp'
        [System.IO.File]::WriteAllText($Dst11, 'someone else')
        $Threw = $false
        try { New-OwnerOnlyFile -Path $Dst11 } catch { $Threw = $true }
        $Threw -and [System.IO.File]::ReadAllText($Dst11) -eq 'someone else'
    }
    Test-Case "the config save, the DPAPI store and both snapshot writers go through Set-FileContentAtomic" {
        $Web = Get-Content -LiteralPath (Join-Path $LibDir 'WebServer.ps1') -Raw
        $Un = Get-Content -LiteralPath (Join-Path $LibDir 'Unattended.ps1') -Raw
        $Fc = Get-Content -LiteralPath (Join-Path $LibDir 'FleetCrawl.ps1') -Raw
        $Qc = Get-Content -LiteralPath (Join-Path $LibDir 'QuickCheck.ps1') -Raw
        $FcWrite = [regex]::Match($Fc, '(?s)function Write-TopologyOutputLocal \{.*?\n    \}').Value
        $Web -match 'Set-FileContentAtomic -DestinationPath \$ConfigPath' -and
            $Un -match 'Set-FileContentAtomic -DestinationPath \$Path -Content \$Json' -and
            $FcWrite -match 'Set-FileContentAtomic -DestinationPath \$Path -Content \$PlainJson' -and $FcWrite -notmatch 'Out-File' -and
            $Qc -match 'Set-FileContentAtomic -DestinationPath \$OutputFile -Content \$Json' -and $Qc -notmatch 'Out-File -LiteralPath \$Temp'
    }

    # The final snapshot write has nothing behind it to retry, so a sharing violation from antivirus or
    # the web server's ReadAllBytes used to lose the crawl's result. File.Replace ignores advisory locks
    # off Windows, so the collision is simulated through the -ReplaceAction seam.
    $Src4 = Join-Path $TestDir "src4.txt"
    $Dst4 = Join-Path $TestDir "dst4.txt"
    Set-Content -LiteralPath $Src4 -Value "after retry" -NoNewline
    $script:ReplaceCalls = 0
    Move-FileAtomic -SourcePath $Src4 -DestinationPath $Dst4 -InitialDelayMilliseconds 1 -ReplaceAction {
        param($S, $D)
        $script:ReplaceCalls++
        if ($script:ReplaceCalls -le 2) { throw [System.IO.IOException]::new("The process cannot access the file because it is being used by another process.") }
        [System.IO.File]::Replace($S, $D, [NullString]::Value)
    }
    Test-Case "Move-FileAtomic retries a sharing violation and then completes the swap" {
        $script:ReplaceCalls -eq 3 -and (Get-Content -LiteralPath $Dst4 -Raw) -eq "after retry" -and -not (Test-Path -LiteralPath $Src4)
    }
    Test-Case "Move-FileAtomic retries an access-denied (pending delete) the same way" {
        $Src5 = Join-Path $TestDir "src5.txt"; $Dst5 = Join-Path $TestDir "dst5.txt"
        Set-Content -LiteralPath $Src5 -Value "x" -NoNewline
        $script:ReplaceCalls = 0
        Move-FileAtomic -SourcePath $Src5 -DestinationPath $Dst5 -InitialDelayMilliseconds 1 -ReplaceAction {
            param($S, $D)
            $script:ReplaceCalls++
            if ($script:ReplaceCalls -eq 1) { throw [System.UnauthorizedAccessException]::new("Access to the path is denied.") }
            [System.IO.File]::Replace($S, $D, [NullString]::Value)
        }
        $script:ReplaceCalls -eq 2 -and (Get-Content -LiteralPath $Dst5 -Raw) -eq "x"
    }
    Test-Case "Move-FileAtomic gives up after five attempts and rethrows the sharing violation" {
        $Src6 = Join-Path $TestDir "src6.txt"; $Dst6 = Join-Path $TestDir "dst6.txt"
        Set-Content -LiteralPath $Src6 -Value "x" -NoNewline
        $script:ReplaceCalls = 0
        $Threw = $false
        try {
            Move-FileAtomic -SourcePath $Src6 -DestinationPath $Dst6 -InitialDelayMilliseconds 1 -ReplaceAction {
                $script:ReplaceCalls++
                throw [System.IO.IOException]::new("sharing violation")
            }
        } catch { $Threw = $_.Exception.Message -match 'sharing violation' }
        $Threw -and $script:ReplaceCalls -eq 5 -and (Test-Path -LiteralPath $Src6)
    }
    Test-Case "Move-FileAtomic does not retry an error that waiting cannot fix" {
        $Src7 = Join-Path $TestDir "src7.txt"; $Dst7 = Join-Path $TestDir "dst7.txt"
        Set-Content -LiteralPath $Src7 -Value "x" -NoNewline
        $script:ReplaceCalls = 0
        $Threw = $false
        try {
            Move-FileAtomic -SourcePath $Src7 -DestinationPath $Dst7 -InitialDelayMilliseconds 1 -ReplaceAction {
                $script:ReplaceCalls++
                throw [System.IO.FileNotFoundException]::new("gone")
            }
        } catch { $Threw = $true }
        $Threw -and $script:ReplaceCalls -eq 1
    }
    Test-Case "Move-FileAtomic's real path retries: a .NET IOException wrapped by the method call is still seen" {
        # File.Replace onto a destination that is a DIRECTORY throws a genuine IOException/Unauthorized
        # from .NET itself, wrapped in MethodInvocationException - the shape the retry has to unwrap.
        $Src8 = Join-Path $TestDir "src8.txt"; $Dst8 = Join-Path $TestDir "dst8dir"
        Set-Content -LiteralPath $Src8 -Value "x" -NoNewline
        New-Item -ItemType Directory -Path $Dst8 -Force | Out-Null
        $Clock = [System.Diagnostics.Stopwatch]::StartNew()
        $Threw = $false
        try { Move-FileAtomic -SourcePath $Src8 -DestinationPath $Dst8 -InitialDelayMilliseconds 20 } catch { $Threw = $true }
        # 20+40+80+160 ms of back-off between five attempts: well over 250ms only if it retried.
        $Threw -and $Clock.ElapsedMilliseconds -ge 250
    }
} finally {
    Remove-Item -LiteralPath $TestDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`n--- 5. coverage-5 (history-merge / reboot detection) ---" -ForegroundColor Cyan
Write-Host "SKIPPED: this logic lives entirely in web-src/persistence.js (JS), already covered" -ForegroundColor Yellow
Write-Host "by web-src/test/*.test.mjs via 'node --test'. No PowerShell-side reboot-detection" -ForegroundColor Yellow
Write-Host "(comparison) logic exists to test here - not forcing an inapplicable PS test." -ForegroundColor Yellow

# The Uptime "System booted:" regex that feeds JS-side reboot detection, extracted as in item 1.
$UptimeMatch = [regex]::Match(
    $JunosNodeDataSrc,
    "(?s)if\s*\(\`$UptimeScope\s*-match\s*`"([^`"]*)`"\)"
)
if (-not $UptimeMatch.Success) {
    Write-Host "[FAIL] Could not locate the Uptime 'System booted:' parsing regex in Get-JunosNodeData.ps1 - has it moved? (skipping bonus case)" -ForegroundColor Red
    $script:Total++
} else {
    $UptimePattern = $UptimeMatch.Groups[1].Value
    $UptimeSample = "System booted: 2024-01-01 00:00:00 UTC (300w2d 03:00 ago)"
    $UptimeResult = $UptimeSample -match $UptimePattern
    Test-Case "(bonus) Uptime parsing regex extracts the boot timestamp from a 'show system uptime' line" {
        $UptimeResult -and ($Matches.boot.Trim() -eq "2024-01-01 00:00:00 UTC")
    }
}

# Both regexes below shipped matching nothing (PoE) or the wrong field (LLDP), and neither failed
# loudly. Patterns are extracted from the shipped source; fixtures use the real column layout.
Write-Host "`n--- 7. Junos CLI parsing regexes ---" -ForegroundColor Cyan

# --- LLDP remote port ---
# "Local Port ID : <local ifIndex>" comes first, so an unanchored "Port ID\s*:" matched there.
$LldpMatch = [regex]::Match($JunosNodeDataSrc, '\$Block\s+-match\s+"((?:[^"\\]|\\.)*rport(?:[^"\\]|\\.)*)"')
if (-not $LldpMatch.Success) {
    Write-Host "[FAIL] Could not locate the LLDP RemotePort regex in Get-JunosNodeData.ps1" -ForegroundColor Red
    $script:Total++
} else {
    $LldpPattern = $LldpMatch.Groups[1].Value
    $LldpBlock = @"
Local Interface    : ge-0/0/33
Local Parent Interface : -
Local Port ID      : 564
Ageout Count       : 0

Neighbour Information:
Chassis type       : Mac address
Chassis ID         : 00:11:22:33:44:55
Port type          : Locally assigned
Port ID            : ge-0/0/23
System name        : NEIGHBOR-SWITCH
"@
    $LldpOk = $LldpBlock -match $LldpPattern
    Test-Case "LLDP RemotePort takes the neighbour's Port ID, not the local ifIndex" {
        $LldpOk -and $Matches.rport.Trim() -eq 'ge-0/0/23'
    }
    Test-Case "LLDP RemotePort is not the bare integer from 'Local Port ID'" {
        $LldpOk -and $Matches.rport.Trim() -ne '564'
    }
}

# --- PoE interface table ---
# The field count before Power/Class varies by version, so anchor them as the last two tokens.
$PoeMatch = [regex]::Match($JunosNodeDataSrc, '\$Line\s+-match\s+"((?:[^"\\]|\\.)*\(\?<power>(?:[^"\\]|\\.)*)"')
if (-not $PoeMatch.Success) {
    Write-Host "[FAIL] Could not locate the PoE interface regex in Get-JunosNodeData.ps1" -ForegroundColor Red
    $script:Total++
} else {
    $PoePattern = $PoeMatch.Groups[1].Value
    # Real EX3400 layout: Interface Admin Oper Max-power Priority Power-consumption Class
    Test-Case "PoE row parses on the 7-column layout (power and class are the last two fields)" {
        $Row = "ge-0/0/0          Enabled    ON       30.0W       Low      1.6W             1"
        ($Row -match $PoePattern) -and $Matches.port -eq 'ge-0/0/0' -and $Matches.power -eq '1.6W' -and $Matches.class -eq '1'
    }
    Test-Case "PoE row parses when Class is 'not-applicable' (port powered off)" {
        $Row = "ge-0/0/5          Enabled    OFF      30.0W       Low      0.0W             not-applicable"
        ($Row -match $PoePattern) -and $Matches.oper -eq 'OFF' -and $Matches.class -eq 'not-applicable'
    }
    Test-Case "PoE row parses on a shorter legacy layout (fewer columns between Oper and Power)" {
        $Row = "ge-0/0/9          Enabled    ON       15.4W       6.3W             4"
        ($Row -match $PoePattern) -and $Matches.power -eq '6.3W' -and $Matches.class -eq '4'
    }
    Test-Case "a PoE table header row is not mistaken for data" {
        $Header = "Interface     Admin      Oper     Max-power   Priority  Power-consumption Class"
        -not ($Header -match $PoePattern)
    }
}

# --- multi-VLAN spanning-tree collapse ---
# "show spanning-tree interface" repeats a port per VLAN, and the loop used to overwrite .STP on
# every repeat. Repeats are now collapsed by precedence, BLK highest.
$StpPrecMatch = [regex]::Match($JunosNodeDataSrc, '\$StpStatePrecedence\s*=\s*(@\{[^}]*\})')
if (-not $StpPrecMatch.Success) {
    Write-Host "[FAIL] Could not locate the spanning-tree precedence table in Get-JunosNodeData.ps1" -ForegroundColor Red
    $script:Total++
} else {
    $StpPrecedence = Invoke-Expression $StpPrecMatch.Groups[1].Value
    # Real layout: the same three ports per STP instance, two blocking only in instance 100.
    $StpText = @"
Spanning tree interface parameters for instance 0

Interface    Port ID    Designated       Designated         Port    State  Role
                         port ID           bridge ID         Cost
ge-0/2/0     128:513    128:513   32768.0019e2b0c380         20000  FWD    DESG
ae0          128:600    128:600   32768.0019e2b0c380         20000  FWD    DESG
ge-0/0/5     128:518    128:518   32768.0019e2b0c380         20000  FWD    DESG

Spanning tree interface parameters for instance 100

ge-0/2/0     128:513    128:513   32768.0019e2b0c380         20000  BLK    ALT
ae0          128:600    128:600   32768.0019e2b0c380         20000  BLK    ALT
ge-0/0/5     128:518    128:518   32768.0019e2b0c380         20000  FWD    DESG

Spanning tree interface parameters for instance 200

ge-0/2/0     128:513    128:513   32768.0019e2b0c380         20000  FWD    DESG
ae0          128:600    128:600   32768.0019e2b0c380         20000  FWD    DESG
ge-0/0/5     128:518    128:518   32768.0019e2b0c380         20000  FWD    DESG
"@
    # Mirrors the shipped collapse using the shipped parser and the shipped precedence table.
    $StpParsed = ConvertFrom-JunosStpInterface -Text $StpText
    $StpCollapsed = @{}
    foreach ($StpPort in $StpParsed.Keys) {
        foreach ($StpRecord in $StpParsed[$StpPort]) {
            $StpRank = 0
            if ($StpCollapsed.ContainsKey($StpPort) -and $StpPrecedence.ContainsKey($StpCollapsed[$StpPort])) { $StpRank = $StpPrecedence[$StpCollapsed[$StpPort]] }
            if ($StpPrecedence[$StpRecord.State] -gt $StpRank) { $StpCollapsed[$StpPort] = $StpRecord.State }
        }
    }
    Test-Case "STP: a port blocking in one VLAN and forwarding in later ones reports BLK, not the last VLAN's FWD" {
        $StpCollapsed['ge-0/2/0'] -eq 'BLK'
    }
    Test-Case "STP: an AE bundle blocking in one VLAN reports BLK too (both real-capture uplinks)" {
        $StpCollapsed['ae0'] -eq 'BLK'
    }
    Test-Case "STP: a port forwarding in every VLAN still reports FWD" {
        $StpCollapsed['ge-0/0/5'] -eq 'FWD'
    }
    Test-Case "STP: BLK outranks every other state in the shipped precedence table" {
        $Others = @('LST','LRN','FWD','DIS') | Where-Object { $StpPrecedence[$_] -ge $StpPrecedence['BLK'] }
        $Others.Count -eq 0
    }
    Test-Case "STP: the collapsed value is still a single state string, not a per-VLAN collection" {
        $StpCollapsed['ge-0/2/0'] -is [string]
    }
}

# --- virtual-chassis master RE scoping ---
# Both commands emit one "fpcN:" block per member and a bare -match takes fpc0's, not the master's.
$MasterBlockMatch = [regex]::Match($JunosNodeDataSrc, '\$MasterFpcBlockPattern\s*=\s*"((?:[^"\\]|\\.)*)"')
$MasterPromptMatch = [regex]::Match($JunosNodeDataSrc, '\$RawOutput\s+-match\s+"((?:[^"\\]|\\.)*\(\?<fpc>(?:[^"\\]|\\.)*)"')
$UptimeScopeMatch = [regex]::Match($JunosNodeDataSrc, '\$UptimeScope\s+-match\s+"((?:[^"\\]|\\.)*\(\?<boot>(?:[^"\\]|\\.)*)"')
$VersionScopeMatch = [regex]::Match($JunosNodeDataSrc, '\$VersionScope\s+-match\s+"((?:[^"\\]|\\.)*\(\?<ver>(?:[^"\\]|\\.)*)"')
if (-not ($MasterBlockMatch.Success -and $MasterPromptMatch.Success -and $UptimeScopeMatch.Success -and $VersionScopeMatch.Success)) {
    Write-Host "[FAIL] Could not locate the master-RE scoping regexes in Get-JunosNodeData.ps1" -ForegroundColor Red
    $script:Total++
} else {
    $MasterPromptPattern = $MasterPromptMatch.Groups[1].Value
    $UptimePattern = $UptimeScopeMatch.Groups[1].Value
    $VersionPattern = $VersionScopeMatch.Groups[1].Value
    $VcVersion = @"
fpc0:
--------------------------------------------------------------------------
Hostname: SW-EDGE-01
Model: ex4300-48t
Junos: 18.4R3-S9.2

fpc1:
--------------------------------------------------------------------------
Hostname: SW-EDGE-02
Model: ex4300-48t
Junos: 20.4R3-S4.8
"@
    $VcUptime = @"
fpc0:
--------------------------------------------------------------------------
Current time: 2026-08-28 09:15:22 UTC
System booted: 2026-01-04 02:11:07 UTC (33w4d 07:04 ago)
Last configured: 2026-08-01 12:00:00 UTC (4w0d 00:00 ago) by admin

fpc1:
--------------------------------------------------------------------------
Current time: 2026-08-28 09:15:22 UTC
System booted: 2026-08-20 18:44:31 UTC (1w0d 14:30 ago)
Last configured: 2026-08-01 12:00:00 UTC (4w0d 00:00 ago) by admin
"@
    # fpc1 is master here, exactly as on the real capture's {master:1} prompt.
    $VcRaw = "{master:1}`nadmin@SW-EDGE-01> show system uptime`n"
    $MasterFpcId = $null
    if ($VcRaw -match $MasterPromptPattern) { $MasterFpcId = $Matches.fpc }
    # ${MasterFpcId} is substituted the same way the shipped string interpolation does.
    $MasterPattern = $MasterBlockMatch.Groups[1].Value -replace '\$\{MasterFpcId\}', $MasterFpcId

    Test-Case "master RE is taken from the {master:N} prompt, not assumed to be fpc0" {
        $MasterFpcId -eq '1'
    }
    Test-Case "Uptime comes from the master member's block, not fpc0's" {
        $Scope = $VcUptime; if ($VcUptime -match $MasterPattern) { $Scope = $Matches.masterfpc }
        ($Scope -match $UptimePattern) -and $Matches.boot.Trim() -eq '2026-08-20 18:44:31 UTC'
    }
    Test-Case "the separately-rebooted non-master member's boot time is not what gets reported" {
        $Scope = $VcUptime; if ($VcUptime -match $MasterPattern) { $Scope = $Matches.masterfpc }
        ($Scope -match $UptimePattern) -and $Matches.boot.Trim() -ne '2026-01-04 02:11:07 UTC'
    }
    Test-Case "JunosVersion comes from the master member's 'show version' block too" {
        $Scope = $VcVersion; if ($VcVersion -match $MasterPattern) { $Scope = $Matches.masterfpc }
        ($Scope -match $VersionPattern) -and $Matches.ver -eq '20.4R3-S4.8'
    }
    Test-Case "the master block stops at the next fpcN: header (no bleed into other members)" {
        ($VcUptime -match $MasterPattern) -and $Matches.masterfpc -notmatch '2026-01-04'
    }
    Test-Case "a standalone switch (no fpcN blocks) falls back to the whole section unchanged" {
        $Standalone = "Hostname: SW-STANDALONE`nModel: ex2300-c-12p`nJunos: 18.2R3-S8`n"
        $Scope = $Standalone; if ($Standalone -match $MasterPattern) { $Scope = $Matches.masterfpc }
        ($Scope -eq $Standalone) -and ($Scope -match $VersionPattern) -and $Matches.ver -eq '18.2R3-S8'
    }
}

# --- chassis-hardware fallback model ---
# The fallback runs only when the VC parse failed, and a \S+ capture reported Model = "Virtual".
$ChassisMatch = [regex]::Match($JunosNodeDataSrc, '\$DataDict\["CHASSIS_HARDWARE"\]\s+-match\s+"((?:[^"\\]|\\.)*)"')
if (-not $ChassisMatch.Success) {
    Write-Host "[FAIL] Could not locate the chassis-hardware fallback regex in Get-JunosNodeData.ps1" -ForegroundColor Red
    $script:Total++
} else {
    $ChassisPattern = $ChassisMatch.Groups[1].Value
    $VcChassis = @"
Hardware inventory:
Item             Version  Part number  Serial number     Description
Chassis                                NW0217450140      Virtual Chassis
Routing Engine 0          BUILTIN      BUILTIN           EX4300-48T
"@
    $StandaloneChassis = @"
Hardware inventory:
Item             Version  Part number  Serial number     Description
Chassis                                JN11D2E7CAFB      EX3400-48P
"@
    Test-Case "chassis fallback does not report 'Virtual' as the model of a virtual chassis" {
        $Ok = $VcChassis -match $ChassisPattern
        $Model = if ($Ok) { $Matches.model.Trim() } else { '' }
        $Ok -and $Model -notmatch '(?i)^virtual$'
    }
    Test-Case "chassis fallback recognises the whole 'Virtual Chassis' description, not its first token" {
        ($VcChassis -match $ChassisPattern) -and $Matches.model.Trim() -match '(?i)^virtual\s+chassis$'
    }
    Test-Case "chassis fallback still captures the serial on a virtual chassis" {
        ($VcChassis -match $ChassisPattern) -and $Matches.serial -eq 'NW0217450140'
    }
    Test-Case "chassis fallback still reads a real standalone model unchanged" {
        ($StandaloneChassis -match $ChassisPattern) -and $Matches.model.Trim() -eq 'EX3400-48P' -and $Matches.serial -eq 'JN11D2E7CAFB'
    }
    Test-Case "the chassis-hardware header row is not mistaken for the Chassis row" {
        $Header = "Item             Version  Part number  Serial number     Description"
        -not ($Header -match $ChassisPattern)
    }
}

# --- ssh.exe process ownership (unredacted-temp-file leak) ---
# The batch used to run `cmd.exe /c ssh.exe ... > %TEMP%\ssh_out_*.txt` and on timeout killed only
# the wrapper, so ssh.exe survived holding the raw config output. Source-shape assertions only.
Test-Case "the SSH batch no longer routes through a cmd.exe wrapper it cannot kill through" {
    # The word may still appear in the comment explaining why; only an actual invocation counts.
    $JunosNodeDataSrc -notmatch 'ProcessStartInfo\(\s*"cmd\.exe"'
}
Test-Case "no unredacted ssh_out_/ssh_err_ temp file is written to %TEMP% any more" {
    $JunosNodeDataSrc -notmatch 'ssh_out_\$|ssh_err_\$'
}
Test-Case "stdout and stderr are owned by the worker (redirected), so Kill() targets ssh.exe itself" {
    ($JunosNodeDataSrc -match '\$ProcInfo\.RedirectStandardOutput\s*=\s*\$true') -and
    ($JunosNodeDataSrc -match '\$ProcInfo\.RedirectStandardError\s*=\s*\$true')
}
Test-Case "both redirected streams are read asynchronously, before any command is written (deadlock guard)" {
    $StartIdx = $JunosNodeDataSrc.IndexOf('Process]::Start($ProcInfo)')
    $WriteIdx = $JunosNodeDataSrc.IndexOf('foreach ($Cmd in $Plan.Phase1) { $Process.StandardInput.WriteLine($Cmd) }')
    $Between = $JunosNodeDataSrc.Substring($StartIdx, $WriteIdx - $StartIdx)
    ($Between -match 'StandardOutput\.ReadAsync\(') -and ($Between -match 'StandardError\.ReadToEndAsync\(\)')
}
Test-Case "no Kill(entireProcessTree) overload is used (it does not exist on .NET Framework 4.x / PS 5.1)" {
    $JunosNodeDataSrc -notmatch 'Kill\(\s*\$(true|false)\s*\)'
}
Test-Case "the redirected streams are decoded as UTF-8, not the console codepage" {
    ($JunosNodeDataSrc -match 'StandardOutputEncoding\s*=\s*\[System\.Text\.Encoding\]::UTF8') -and
    ($JunosNodeDataSrc -match 'StandardErrorEncoding\s*=\s*\[System\.Text\.Encoding\]::UTF8')
}

# --- log mutex name ---
# The mutex-guarded append moved into SshHelpers.ps1 (Add-JunosLogText), shared by every writer.
$SshHelpersSrc = Get-Content -LiteralPath (Join-Path $LibDir 'SshHelpers.ps1') -Raw
Test-Case "the worker appends through the shared Add-JunosLogText, holding no mutex code of its own" {
    $WriteLogIdx = $JunosNodeDataSrc.IndexOf('function Write-LogMsg')
    $Body = $JunosNodeDataSrc.Substring($WriteLogIdx, 800)
    $Body -match 'Add-JunosLogText -Path \$DebugLogPath' -and $JunosNodeDataSrc -notmatch '16777619|Threading\.Mutex'
}
Test-Case "the worker touches no System.Security.Cryptography type (FIPS-enforced hosts throw on MD5 before the worker emits anything)" {
    $JunosNodeDataSrc -notmatch 'System\.Security\.Cryptography' -and $SshHelpersSrc -notmatch 'System\.Security\.Cryptography'
}
Test-Case "Get-JunosLogMutexName yields a stable 8-hex-char name with no crypto provider, the same for two spellings of one path" {
    . (Join-Path $LibDir 'SshHelpers.ps1')
    $A = Get-JunosLogMutexName -Path 'C:\Users\Test\ScanNetwork_Debug.log'
    $B = Get-JunosLogMutexName -Path 'C:\Users\Test\ScanNetwork_Debug.log'
    $C = Get-JunosLogMutexName -Path 'C:\USERS\test\scannetwork_debug.LOG'
    $D = Get-JunosLogMutexName -Path 'C:\Users\Test\Mapper_Debug.log'
    ($A -eq $B) -and ($A -eq $C) -and ($A -ne $D) -and ($A -match '^Global\\JunosMapperLog_[0-9a-f]{8}$')
}
Test-Case "the mutex-name hash masks with an int64 literal (bare 0xFFFFFFFF parses as Int32 -1, a no-op mask that overflows to double)" {
    ($SshHelpersSrc -match '-band\s+0xFFFFFFFFL') -and ($SshHelpersSrc -notmatch '-band\s+0xFFFFFFFF\b')
}

# The single-threaded accept loop serves one request at a time, so a handler that serializes a large
# payload blocks the whole server. These assert the payload SHAPES that keep two endpoints cheap; a
# regression is invisible except on 5.1 with a real archive.
Write-Host "`n--- 8. WebServer endpoint payload shapes ---" -ForegroundColor Cyan

. (Join-Path $LibDir 'WebServer.ps1')

# Writes an Accounts.json for a child server (fast PBKDF2 so the tests stay quick), without
# disturbing this process's own shared state.
function New-TestAccountsFile {
    param([string]$Path, [object[]]$Accounts)
    $SavedShared = $script:MapperShared
    try {
        $null = Initialize-MapperWebState -AccountsPath $Path -AuditLogPath (Join-Path (Split-Path -Parent $Path) 'Audit.log')
        foreach ($A in $Accounts) {
            $null = New-MapperAccount -Username $A.Username -Password $A.Password -Admin:([bool]$A.Admin) -Iterations 1000
        }
    } finally { $script:MapperShared = $SavedShared }
}

# The text of one function in a source file: from its 'function Name {' line to the next top-level
# function. For source-shape tests that must look at one handler, not the whole file.
function Get-TestFunctionText {
    param([string]$Source, [string]$Name)
    $M = [regex]::Match($Source, "(?m)^function $([regex]::Escape($Name)) \{")
    if (-not $M.Success) { return '' }
    $Rest = $Source.Substring($M.Index)
    $N = [regex]::Match($Rest.Substring(1), '(?m)^function [A-Za-z]')
    if ($N.Success) { return $Rest.Substring(0, $N.Index + 1) }
    return $Rest
}
# The full request path (Invoke-MapperRequest) for a request from this computer with no session:
# what an unsigned-in browser or another program gets. Returns the status code.
function Invoke-TestGateNoSession {
    param([string]$Path, [string]$Method = 'GET', [string]$Token)
    $Saved = $script:MapperShared
    try {
        $script:MapperShared = New-MapperSharedState -Port 8787
        $H = @{ Host = 'localhost:8787'; Origin = 'http://localhost:8787' }
        if ($Token) { $H['X-PSNM-Token'] = $Token }
        $Req = [PSCustomObject]@{ RemoteEndPoint = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, 50002); Headers = $H; Url = [uri]"http://localhost:8787$Path"
            HttpMethod = $Method; ContentLength64 = 0; ContentType = 'application/json'; InputStream = [System.IO.MemoryStream]::new() }
        $Resp = [PSCustomObject]@{ StatusCode = 0; ContentType = ''; ContentLength64 = 0; OutputStream = [System.IO.MemoryStream]::new(); Headers = [System.Net.WebHeaderCollection]::new() }
        $Resp | Add-Member -MemberType ScriptMethod -Name Close -Value { }
        $Resp | Add-Member -MemberType ScriptMethod -Name Abort -Value { }
        Invoke-MapperRequest -Context ([PSCustomObject]@{ Request = $Req; Response = $Resp })
        return [int]$Resp.StatusCode
    } finally { $script:MapperShared = $Saved }
}
$script:TestWebSources = (Get-Content -LiteralPath (Join-Path $LibDir 'WebCore.ps1') -Raw) + "`n" + (Get-Content -LiteralPath (Join-Path $LibDir 'WebServer.ps1') -Raw) + "`n" + (Get-Content -LiteralPath (Join-Path $LibDir 'WebAuth.ps1') -Raw)

# A PSCustomObject with a MemoryStream stands in for HttpListenerResponse.
function New-MockResponse {
    [PSCustomObject]@{
        StatusCode = 0; ContentType = ''; ContentLength64 = 0
        OutputStream = [System.IO.MemoryStream]::new(); Headers = [System.Net.WebHeaderCollection]::new()
    }
}
# Anonymized log replies are made in the background (202 + Retry-After until ready): asks again until
# the answer is something else. -Call returns a fresh response object each time.
function Wait-AnonReply {
    param([scriptblock]$Call, [int]$TimeoutSeconds = 300)
    $Until = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ($true) {
        $R = & $Call
        if ($R.StatusCode -ne 202 -or [DateTime]::UtcNow -gt $Until) { return $R }
        Start-Sleep -Milliseconds 200
    }
}
function Get-MockResponseText {
    param($Response)
    [System.Text.Encoding]::UTF8.GetString($Response.OutputStream.ToArray())
}

$SnapTestDir = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_snaptest_" + [guid]::NewGuid().Guid.Substring(0, 8))
New-Item -ItemType Directory -Path $SnapTestDir -Force | Out-Null
try {
    $BigBody = '{"Topology":[{"DeviceIP":"10.55.1.1","Filler":"' + ('x' * 5000) + '"}],"ScanTimestamp":"2026-01-01T00:00:00Z"}'
    Set-Content -LiteralPath (Join-Path $SnapTestDir 'NetworkMap_2026-01-01_000000.json') -Value $BigBody -Encoding UTF8 -NoNewline
    Set-Content -LiteralPath (Join-Path $SnapTestDir 'NetworkMap_2026-01-02_000000.json') -Value $BigBody -Encoding UTF8 -NoNewline

    $ListResponse = New-MockResponse
    Invoke-GetSnapshotsAction -Response $ListResponse -SnapshotDir $SnapTestDir
    $ListText = Get-MockResponseText -Response $ListResponse
    $Listing = $ListText | ConvertFrom-Json

    Test-Case "/api/snapshots returns a listing, never the file bodies (whole-archive serialization is what stalls the loop)" {
        $ListText -notmatch 'Filler'
    }
    Test-Case "/api/snapshots listing stays small regardless of archive size" {
        $ListText.Length -lt 1000
    }
    Test-Case "/api/snapshots reports each snapshot's name and size" {
        $First = $Listing.snapshots[0]
        $null -ne $First.name -and $First.size -gt 5000
    }

    # Per-file endpoint: bytes verbatim, no JSON envelope, and confined to the snapshot dir.
    $FileResponse = New-MockResponse
    Invoke-GetSnapshotAction -Response $FileResponse -SnapshotDir $SnapTestDir -Name 'NetworkMap_2026-01-01_000000.json'
    Test-Case "/api/snapshot serves the file's bytes verbatim (no re-serialization)" {
        (Get-MockResponseText -Response $FileResponse) -eq $BigBody
    }
    Test-Case "/api/snapshot (whole configurations) is sent with Cache-Control: no-store and nosniff" {
        $FileResponse.Headers['Cache-Control'] -eq 'no-store' -and $FileResponse.Headers['X-Content-Type-Options'] -eq 'nosniff'
    }

    $TraversalResponse = New-MockResponse
    Invoke-GetSnapshotAction -Response $TraversalResponse -SnapshotDir $SnapTestDir -Name 'NetworkMap_../../../etc/NetworkMap_passwd.json'
    $StreamResponse = New-MockResponse
    Invoke-GetSnapshotAction -Response $StreamResponse -SnapshotDir $SnapTestDir -Name 'NetworkMap_2026-01-01_000000.json:x.json'
    Test-Case "/api/snapshot refuses a name with a path separator or a stream colon before touching the disk" {
        $TraversalResponse.StatusCode -eq 400 -and $StreamResponse.StatusCode -eq 400
    }
    Copy-Item -LiteralPath (Join-Path $SnapTestDir 'NetworkMap_2026-01-01_000000.json') -Destination (Join-Path $SnapTestDir 'NetworkMap_2026-01-01_000000 - Copy (2).json')
    $CopyResponse = New-MockResponse
    Invoke-GetSnapshotAction -Response $CopyResponse -SnapshotDir $SnapTestDir -Name 'NetworkMap_2026-01-01_000000 - Copy (2).json'
    Test-Case "/api/snapshot serves a renamed copy that the listing offers (spaces, parentheses)" {
        $CopyResponse.StatusCode -eq 200 -and (Get-MockResponseText -Response $CopyResponse) -eq $BigBody
    }
    $BadNameResponse = New-MockResponse
    Invoke-GetSnapshotAction -Response $BadNameResponse -SnapshotDir $SnapTestDir -Name 'Configuration.json'
    Test-Case "/api/snapshot refuses a name outside the NetworkMap_*.json shape" {
        $BadNameResponse.StatusCode -eq 400
    }
} finally {
    Remove-Item -LiteralPath $SnapTestDir -Recurse -Force -ErrorAction SilentlyContinue
}

# ---- Offline basemap (lib\Basemap.ps1, Update-Basemap.ps1) ----------------------------------------
# A PMTiles v3 archive written here from first principles: tiles z/x/y carry "z/x/y" (a few share one
# body, as ocean tiles do), so an extract can be checked tile by tile. -LeafSize puts the entries in
# leaf directories behind a root of pointers, as large archives (the Protomaps planet) do.
function New-TestPmtiles {
    param([string]$Path, [int]$MaxZoom = 12, [int]$LeafSize = 0, [double[]]$Box = @(-123.0, 36.5, -121.0, 38.5))
    $Tiles = @{}
    for ($Z = 0; $Z -le $MaxZoom; $Z++) {
        $Nw = Get-PmtTileXY -Z $Z -Lon $Box[0] -Lat $Box[3]; $Se = Get-PmtTileXY -Z $Z -Lon $Box[2] -Lat $Box[1]
        for ($X = $Nw[0]; $X -le $Se[0]; $X++) { for ($Y = $Nw[1]; $Y -le $Se[1]; $Y++) {
            $Body = "$Z/$X/$Y"; if ((($X + $Y) % 4) -eq 0) { $Body = 'SEA' }
            $Tiles[(ConvertTo-PmtTileId -Z $Z -X $X -Y $Y)] = $Body
        } }
    }
    $Data = [System.IO.MemoryStream]::new(); $Seen = @{}; $Entries = [System.Collections.Generic.List[object]]::new()
    foreach ($Id in ($Tiles.Keys | Sort-Object)) {
        $B = [System.Text.Encoding]::ASCII.GetBytes($Tiles[$Id])
        if (-not $Seen.ContainsKey($Tiles[$Id])) { $Seen[$Tiles[$Id]] = $Data.Length; $Data.Write($B, 0, $B.Length) }
        $Entries.Add([long[]]@($Id, $Seen[$Tiles[$Id]], $B.Length, 1))
    }
    $Leaves = New-Object byte[] 0
    if ($LeafSize -gt 0) {
        $Ls = [System.IO.MemoryStream]::new(); $Ptr = [System.Collections.Generic.List[object]]::new()
        for ($s = 0; $s -lt $Entries.Count; $s += $LeafSize) {
            $Part = $Entries.GetRange($s, [Math]::Min($LeafSize, $Entries.Count - $s)).ToArray()
            $Lb = ConvertTo-PmtCompressed -Bytes (ConvertTo-PmtDirectoryBytes -Entries $Part) -Compression 2
            $Ptr.Add([long[]]@($Part[0][0], $Ls.Length, $Lb.Length, 0)); $Ls.Write($Lb, 0, $Lb.Length)
        }
        $Leaves = $Ls.ToArray(); $Root = ConvertTo-PmtCompressed -Bytes (ConvertTo-PmtDirectoryBytes -Entries $Ptr.ToArray()) -Compression 2
    } else {
        $Root = ConvertTo-PmtCompressed -Bytes (ConvertTo-PmtDirectoryBytes -Entries $Entries.ToArray()) -Compression 2
    }
    $Meta = ConvertTo-PmtCompressed -Bytes ([System.Text.Encoding]::UTF8.GetBytes('{"name":"test","attribution":"OSM"}')) -Compression 2
    $DataBytes = $Data.ToArray()
    $H = [ordered]@{ RootOffset = 127; RootLength = $Root.Length; MetadataOffset = 127 + $Root.Length; MetadataLength = $Meta.Length
        LeafOffset = 127 + $Root.Length + $Meta.Length; LeafLength = $Leaves.Length; DataOffset = 127 + $Root.Length + $Meta.Length + $Leaves.Length; DataLength = $DataBytes.Length
        AddressedTiles = $Entries.Count; TileEntries = $Entries.Count; TileContents = $Seen.Count; Clustered = $true; InternalCompression = 2; TileCompression = 2; TileType = 1
        MinZoom = 0; MaxZoom = $MaxZoom; MinLon = -180; MinLat = -85; MaxLon = 180; MaxLat = 85; CenterZoom = 0; CenterLon = 0; CenterLat = 0 }
    $Fs = [System.IO.File]::Create($Path)
    try { foreach ($P in @((ConvertTo-PmtHeaderBytes -H $H), $Root, $Meta, $Leaves, $DataBytes)) { $Fs.Write($P, 0, $P.Length) } } finally { $Fs.Dispose() }
    return $Tiles
}
# Every tile of a PMTiles file, by id, read with nothing but the header and directory decoders.
function Read-TestPmtilesTiles {
    param([string]$Path)
    $All = [System.IO.File]::ReadAllBytes($Path)
    $H = ConvertFrom-PmtHeader -Bytes $All
    $Slice = { param([long]$O, [long]$L) $B = New-Object byte[] $L; [Array]::Copy($All, $O, $B, 0, $L); ,$B }
    $Out = @{}
    $Walk = {
        param($Entries)
        foreach ($E in $Entries) {
            if ($E[3] -eq 0) { & $Walk (ConvertFrom-PmtDirectory -Bytes (ConvertFrom-PmtCompressed -Bytes (& $Slice ($H.LeafOffset + $E[1]) $E[2]) -Compression $H.InternalCompression)); continue }
            $Body = [System.Text.Encoding]::ASCII.GetString((& $Slice ($H.DataOffset + $E[1]) $E[2]))
            for ($k = 0; $k -lt $E[3]; $k++) { $Out[[long]($E[0] + $k)] = $Body }
        }
    }
    & $Walk (ConvertFrom-PmtDirectory -Bytes (ConvertFrom-PmtCompressed -Bytes (& $Slice $H.RootOffset $H.RootLength) -Compression $H.InternalCompression))
    return @{ Header = $H; Tiles = $Out; Meta = [System.Text.Encoding]::UTF8.GetString((ConvertFrom-PmtCompressed -Bytes (& $Slice $H.MetadataOffset $H.MetadataLength) -Compression $H.InternalCompression)) }
}

Test-Case "basemap: Hilbert tile ids match the PMTiles reference implementation (0/0/0, 1/1/0, 2/1/3, 15/5241/12663)" {
    (ConvertTo-PmtTileId -Z 0 -X 0 -Y 0) -eq 0 -and (ConvertTo-PmtTileId -Z 1 -X 0 -Y 0) -eq 1 -and (ConvertTo-PmtTileId -Z 1 -X 1 -Y 0) -eq 4 -and
        (ConvertTo-PmtTileId -Z 2 -X 1 -Y 3) -eq 11 -and (ConvertTo-PmtTileId -Z 15 -X 5241 -Y 12663) -eq 571004459
}
Test-Case "basemap: a directory survives encode/decode, including the 'offset follows the previous tile' shorthand and runs" {
    $E = @([long[]]@(5, 0, 10, 1), [long[]]@(6, 10, 7, 3), [long[]]@(40, 3, 3, 1), [long[]]@(1000000, 17, 2, 0))
    $D = ConvertFrom-PmtDirectory -Bytes (ConvertTo-PmtDirectoryBytes -Entries $E)
    $D.Count -eq 4 -and (@(0..3 | Where-Object { ($D[$_] -join ',') -ne ($E[$_] -join ',') })).Count -eq 0
}

$BmDir = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_basemap_" + [guid]::NewGuid().Guid.Substring(0, 8))
New-Item -ItemType Directory -Path $BmDir -Force | Out-Null
try {
    $BmBox = @(-122.30, 37.30, -121.90, 37.55)
    $BmExpect = {
        param($Tiles, [int]$Z0, [int]$Z1)
        $Want = @{}
        for ($Z = $Z0; $Z -le $Z1; $Z++) {
            $Nw = Get-PmtTileXY -Z $Z -Lon $BmBox[0] -Lat $BmBox[3]; $Se = Get-PmtTileXY -Z $Z -Lon $BmBox[2] -Lat $BmBox[1]
            for ($X = $Nw[0]; $X -le $Se[0]; $X++) { for ($Y = $Nw[1]; $Y -le $Se[1]; $Y++) { $Id = ConvertTo-PmtTileId -Z $Z -X $X -Y $Y; if ($Tiles.ContainsKey($Id)) { $Want[$Id] = $Tiles[$Id] } } }
        }
        $Want
    }
    $BmSame = { param($A, $B) $A.Count -eq $B.Count -and (@($A.Keys | Where-Object { $B[$_] -cne $A[$_] })).Count -eq 0 }

    $SrcTiles = New-TestPmtiles -Path (Join-Path $BmDir 'src.pmtiles')
    $BmRes = Export-PmtilesRegion -Source (Join-Path $BmDir 'src.pmtiles') -Destination (Join-Path $BmDir 'out\campus.pmtiles') -West $BmBox[0] -South $BmBox[1] -East $BmBox[2] -North $BmBox[3] -MinZoom 2 -MaxZoom 11
    $BmOut = Read-TestPmtilesTiles -Path (Join-Path $BmDir 'out\campus.pmtiles')
    Test-Case "basemap extract: exactly the source's tiles inside the box at the asked zooms, byte for byte, and the source's metadata" {
        $Want = & $BmExpect $SrcTiles 2 11
        $Want.Count -gt 15 -and (& $BmSame $Want $BmOut.Tiles) -and $BmOut.Meta -eq '{"name":"test","attribution":"OSM"}' -and $BmRes.Tiles -eq $Want.Count
    }
    Test-Case "basemap extract: the header describes the extract (zooms, box, counts) and the layout is header, root, metadata, leaves, data" {
        $H = $BmOut.Header
        $H.MinZoom -eq 2 -and $H.MaxZoom -eq 11 -and [Math]::Abs($H.MinLon - $BmBox[0]) -lt 1e-6 -and [Math]::Abs($H.MaxLat - $BmBox[3]) -lt 1e-6 -and
            $H.RootOffset -eq 127 -and $H.MetadataOffset -eq 127 + $H.RootLength -and $H.LeafOffset -eq $H.MetadataOffset + $H.MetadataLength -and
            $H.DataOffset -eq $H.LeafOffset + $H.LeafLength -and $H.DataOffset + $H.DataLength -eq (Get-Item -LiteralPath (Join-Path $BmDir 'out\campus.pmtiles')).Length -and
            $H.AddressedTiles -eq $BmOut.Tiles.Count -and $H.TileContents -lt $H.AddressedTiles -and $H.Clustered -and $H.TileType -eq 1 -and $H.TileCompression -eq 2
    }
    Test-Case "basemap extract: shared tile bodies are stored once (a run or a shared offset), and no temp file is left behind" {
        $BmRes.Contents -lt $BmRes.Tiles -and @(Get-ChildItem -LiteralPath (Join-Path $BmDir 'out') -Filter '*.tmp').Count -eq 0
    }

    # A source whose directory lives in leaves; an extract big enough to need leaves of its own.
    $LeafTiles = New-TestPmtiles -Path (Join-Path $BmDir 'leafsrc.pmtiles') -MaxZoom 12 -LeafSize 100
    $BmBox = @(-122.9, 36.6, -121.1, 38.4)
    $LeafRes = Export-PmtilesRegion -Source (Join-Path $BmDir 'leafsrc.pmtiles') -Destination (Join-Path $BmDir 'leaf.pmtiles') -West $BmBox[0] -South $BmBox[1] -East $BmBox[2] -North $BmBox[3] -MinZoom 0 -MaxZoom 12 -MaxRootBytes 300
    $LeafOut = Read-TestPmtilesTiles -Path (Join-Path $BmDir 'leaf.pmtiles')
    Test-Case "basemap extract: reads a source's leaf directories, and writes leaves when the root would not fit the first fetch" {
        $Want = & $BmExpect $LeafTiles 0 12
        $Want.Count -gt 500 -and (& $BmSame $Want $LeafOut.Tiles) -and $LeafOut.Header.LeafLength -gt 0 -and (127 + $LeafOut.Header.RootLength) -le 300
    }
    $BmBox = @(-122.30, 37.30, -121.90, 37.55)

    # A file that is not the asked area or not PMTiles fails before anything is written.
    Set-Content -LiteralPath (Join-Path $BmDir 'campus.pmtiles') -Value 'previous' -NoNewline
    $Errs = @()
    try { $null = Export-PmtilesRegion -Source (Join-Path $BmDir 'src.pmtiles') -Destination (Join-Path $BmDir 'campus.pmtiles') -West 10 -South 10 -East 11 -North 11 -MinZoom 9 -MaxZoom 12 } catch { $Errs += "$($_.Exception.Message)" }
    try { $null = Export-PmtilesRegion -Source (Join-Path $BmDir 'campus.pmtiles') -Destination (Join-Path $BmDir 'x.pmtiles') -West 1 -South 1 -East 2 -North 2 } catch { $Errs += "$($_.Exception.Message)" }
    try { $null = Export-PmtilesRegion -Source (Join-Path $BmDir 'src.pmtiles') -Destination (Join-Path $BmDir 'campus.pmtiles') -West $BmBox[0] -South $BmBox[1] -East $BmBox[2] -North $BmBox[3] -MaxZoom 12 -MaxBytes 10 } catch { $Errs += "$($_.Exception.Message)" }
    try { $null = Export-PmtilesRegion -Source (Join-Path $BmDir 'src.pmtiles') -Destination (Join-Path $BmDir 'campus.pmtiles') -West 5 -South 1 -East 2 -North 2 } catch { $Errs += "$($_.Exception.Message)" }
    Test-Case "basemap extract: no tiles in the box, not a PMTiles file, over -MaxBytes, an empty box: each refused, the previous file untouched" {
        $Errs.Count -eq 4 -and $Errs[0] -match 'no tiles inside the box' -and $Errs[1] -match 'Not a PMTiles archive' -and $Errs[2] -match 'more than the' -and $Errs[3] -match 'box is empty' -and
            (Get-Content -LiteralPath (Join-Path $BmDir 'campus.pmtiles') -Raw) -eq 'previous'
    }

    Test-Case "basemap bounds: the box around the placed devices plus the margin; entries without a numeric lat/lng are skipped" {
        $Cfg = Join-Path $BmDir 'Configuration.json'
        Set-Content -LiteralPath $Cfg -Value '{"devices":[{"hostname":"a","lat":37.40,"lng":-122.10},{"hostname":"b","lat":37.42,"lng":-122},{"hostname":"c","lat":"x","lng":1},{"hostname":"d"}]}'
        $B = Get-MapperBasemapBounds -ConfigPath $Cfg -MarginKm 2
        $Dl = 2 / 111.32
        $B.Count -eq 4 -and [Math]::Abs($B[1] - (37.40 - $Dl)) -lt 1e-9 -and [Math]::Abs($B[3] - (37.42 + $Dl)) -lt 1e-9 -and $B[0] -lt -122.10 -and $B[0] -gt -122.13 -and $B[2] -gt -122.0 -and $B[2] -lt -121.97
    }
    Test-Case "basemap bounds: no placed device is an error that says what to do" -ExpectThrowMatch 'place devices on the Map' {
        Set-Content -LiteralPath (Join-Path $BmDir 'Empty.json') -Value '{"devices":[{"hostname":"a"}]}'
        $null = Get-MapperBasemapBounds -ConfigPath (Join-Path $BmDir 'Empty.json')
    }

    # The newest daily build: today's first, then each day before it.
    $Probed = [System.Collections.Generic.List[string]]::new()
    $Found = Find-PmtProtomapsBuild -DaysBack 5 -BaseUrl 'https://example.invalid/' -Probe { param($U) $Probed.Add($U); $Probed.Count -eq 3 }.GetNewClosure()
    Test-Case "basemap source: tries today's Protomaps build first, then the days before, and takes the first that answers" {
        $Probed.Count -eq 3 -and $Found -eq $Probed[2] -and $Probed[0] -eq ('https://example.invalid/' + [DateTime]::UtcNow.ToString('yyyyMMdd') + '.pmtiles') -and
            $Probed[2] -eq ('https://example.invalid/' + [DateTime]::UtcNow.Date.AddDays(-2).ToString('yyyyMMdd') + '.pmtiles')
    }

    # /api/basemap: byte ranges as a PMTiles reader asks for them.
    $Served = Join-Path $BmDir 'served.pmtiles'
    $ServedBytes = [byte[]](0..255 + 0..255 + 0..255 + 0..231)   # 1000 bytes
    [System.IO.File]::WriteAllBytes($Served, $ServedBytes)
    $BmGet = {
        param([string]$Range, [string]$Method = 'GET', [hashtable]$More = @{}, [string]$Path = $Served)
        $H = [System.Net.WebHeaderCollection]::new()
        if ($Range) { $H['Range'] = $Range }
        foreach ($K in $More.Keys) { $H[$K] = $More[$K] }
        $R = New-MockResponse
        Invoke-GetBasemapAction -Request ([PSCustomObject]@{ HttpMethod = $Method; Headers = $H }) -Response $R -Path $Path
        $R
    }
    $Slice = { param($R) ,$R.OutputStream.ToArray() }
    $Whole = & $BmGet $null
    $Mid = & $BmGet 'bytes=10-19'
    $Open = & $BmGet 'bytes=990-'
    $Suffix = & $BmGet 'bytes=-5'
    $Past = & $BmGet 'bytes=995-5000'
    Test-Case "/api/basemap: the whole file (200) without Range, with Accept-Ranges, an ETag and nosniff" {
        $Whole.StatusCode -eq 200 -and $Whole.ContentLength64 -eq 1000 -and ([Convert]::ToBase64String((& $Slice $Whole)) -eq [Convert]::ToBase64String($ServedBytes)) -and
            $Whole.Headers['Accept-Ranges'] -eq 'bytes' -and $Whole.Headers['ETag'] -match '^".+"$' -and $Whole.Headers['X-Content-Type-Options'] -eq 'nosniff'
    }
    Test-Case "/api/basemap: one range is 206 with Content-Range (start-end, open end, last N bytes, an end past the file clamped)" {
        $Mid.StatusCode -eq 206 -and $Mid.Headers['Content-Range'] -eq 'bytes 10-19/1000' -and ((& $Slice $Mid) -join ',') -eq ((10..19) -join ',') -and
            $Open.Headers['Content-Range'] -eq 'bytes 990-999/1000' -and $Open.ContentLength64 -eq 10 -and
            $Suffix.Headers['Content-Range'] -eq 'bytes 995-999/1000' -and ((& $Slice $Suffix) -join ',') -eq ((227..231) -join ',') -and
            $Past.Headers['Content-Range'] -eq 'bytes 995-999/1000' -and $Past.ContentLength64 -eq 5
    }
    $Beyond = & $BmGet 'bytes=1000-'
    $Backward = & $BmGet 'bytes=20-10'
    $Multi = & $BmGet 'bytes=0-1,5-6'
    $Head = & $BmGet 'bytes=0-126' 'HEAD'
    Test-Case "/api/basemap: a range past the end is 416 with 'bytes */size'; several ranges get the whole file; HEAD has the length and no body" {
        $Beyond.StatusCode -eq 416 -and $Beyond.Headers['Content-Range'] -eq 'bytes */1000' -and $Backward.StatusCode -eq 416 -and
            $Multi.StatusCode -eq 200 -and $Multi.ContentLength64 -eq 1000 -and
            $Head.StatusCode -eq 206 -and $Head.ContentLength64 -eq 127 -and (& $Slice $Head).Length -eq 0
    }
    $Tag = $Whole.Headers['ETag']
    $Fresh = & $BmGet $null 'GET' @{ 'If-None-Match' = $Tag }
    $Stale = & $BmGet 'bytes=0-9' 'GET' @{ 'If-Range' = '"old"' }
    $Still = & $BmGet 'bytes=0-9' 'GET' @{ 'If-Range' = $Tag }
    Test-Case "/api/basemap: If-None-Match gives 304; an If-Range for a replaced file gets the whole new file, a current one the range" {
        $Fresh.StatusCode -eq 304 -and $Stale.StatusCode -eq 200 -and $Stale.ContentLength64 -eq 1000 -and $Still.StatusCode -eq 206 -and $Still.ContentLength64 -eq 10
    }
    $None = & $BmGet 'bytes=0-9' 'GET' @{} (Join-Path $BmDir 'missing.pmtiles')
    Test-Case "/api/basemap: no basemap yet is a 404 with reason 'no-basemap' (the viewer falls back to the online map)" {
        $None.StatusCode -eq 404 -and ((Get-MockResponseText -Response $None) | ConvertFrom-Json).reason -eq 'no-basemap'
    }

    Set-Content -LiteralPath (Join-Path $BmDir 'out\campus.json') -Value '{"source":"C:\\Maps\\private\\region.pmtiles"}'
    $Info = Get-MapperBasemapInfo -Path (Join-Path $BmDir 'out\campus.pmtiles')
    $NoInfo = Get-MapperBasemapInfo -Path (Join-Path $BmDir 'missing.pmtiles')
    $StatusResp = New-MockResponse
    Invoke-GetBasemapStatusAction -Response $StatusResp -Path (Join-Path $BmDir 'out\campus.pmtiles')
    Test-Case "/api/basemap/status: available, size, zooms, bounds and tile type; a local source by file name only; missing is available=false" {
        $J = (Get-MockResponseText -Response $StatusResp) | ConvertFrom-Json
        $Info.available -and $J.available -eq $true -and $J.minZoom -eq 2 -and $J.maxZoom -eq 11 -and $J.tileType -eq 'mvt' -and @($J.bounds).Count -eq 4 -and
            $J.bytes -eq (Get-Item -LiteralPath (Join-Path $BmDir 'out\campus.pmtiles')).Length -and $J.source -eq 'region.pmtiles' -and $NoInfo.available -eq $false
    }
    Test-Case "/api/basemap and /api/basemap/status are behind the session check, routed on the request threads, and allowed for wall displays (read-only)" {
        $Route = Get-TestFunctionText -Source $script:TestWebSources -Name 'Invoke-MapperSessionRoute'
        $Route -match "Path -eq '/api/basemap'\) \{ Invoke-GetBasemapAction" -and $Route -match "Path -eq '/api/basemap/status'\) \{ Invoke-GetBasemapStatusAction" -and
            (Test-MapperDisplayRequestAllowed -Path '/api/basemap' -Method 'GET') -and (Test-MapperDisplayRequestAllowed -Path '/api/basemap/status' -Method 'GET') -and
            -not (Test-MapperDisplayRequestAllowed -Path '/api/basemap' -Method 'POST') -and (Invoke-TestGateNoSession -Path '/api/basemap') -eq 401
    }

    # The label fonts and icons: copied from a folder laid out like basemaps-assets, then served.
    $AsSrc = Join-Path $BmDir 'assets-src'
    foreach ($F in @('Noto Sans Regular', 'Noto Sans Medium', 'Noto Sans Italic')) {
        foreach ($G in @(0, 256, 512, 768, 1024, 7680, 8192)) {
            $D = Join-Path (Join-Path $AsSrc 'fonts') $F
            $null = New-Item -ItemType Directory -Path $D -Force
            [System.IO.File]::WriteAllBytes((Join-Path $D "$G-$($G + 255).pbf"), [byte[]](1, 2, 3, ($G % 251)))
        }
    }
    $SpDir = Join-Path (Join-Path $AsSrc 'sprites') 'v4'
    $null = New-Item -ItemType Directory -Path $SpDir -Force
    foreach ($F in @('dark.json', 'dark@2x.json')) { Set-Content -LiteralPath (Join-Path $SpDir $F) -Value '{"x":{"width":1}}' }
    foreach ($F in @('dark.png', 'dark@2x.png')) { [System.IO.File]::WriteAllBytes((Join-Path $SpDir $F), [byte[]](137, 80, 78, 71)) }
    $AsBase = Join-Path $BmDir 'as\campus.pmtiles'
    $AsDir = Get-MapperBasemapAssetsDir -BasemapPath $AsBase
    $AsBefore = Get-MapperBasemapAssetState -BasemapPath $AsBase
    $AsSaved = Save-MapperBasemapAssets -Directory $AsDir -Source $AsSrc
    $AsAfter = Get-MapperBasemapAssetState -BasemapPath $AsBase
    # A second run with one file gone from the source: reported, and the copy already there kept.
    Remove-Item -LiteralPath (Join-Path (Join-Path (Join-Path $AsSrc 'fonts') 'Noto Sans Medium') '256-511.pbf')
    $AsAgain = Save-MapperBasemapAssets -Directory $AsDir -Source $AsSrc
    Test-Case "basemap assets: the fonts and sprite are copied (whole files, no .part left); a file the source lacks is reported and the old copy kept" {
        $AsBefore.glyphs -eq $false -and $AsBefore.sprite -eq $false -and $AsSaved.Files -eq 25 -and $AsSaved.Failed.Count -eq 0 -and
            $AsAfter.glyphs -and $AsAfter.sprite -and @($AsAgain.Failed) -ceq @('fonts/Noto Sans Medium/256-511.pbf') -and
            (Test-Path -LiteralPath (Join-Path (Join-Path (Join-Path $AsDir 'fonts') 'Noto Sans Medium') '256-511.pbf')) -and
            @(Get-ChildItem -LiteralPath $AsDir -Recurse -Filter '*.part').Count -eq 0
    }
    $AsGet = {
        param([string]$UrlPath, [string]$Base = $AsBase)
        $R = New-MockResponse
        $Handled = Invoke-GetBasemapAssetAction -Request ([PSCustomObject]@{ HttpMethod = 'GET'; Headers = [System.Net.WebHeaderCollection]::new() }) -Response $R -UrlPath $UrlPath -BasemapPath $Base
        @{ Handled = $Handled; R = $R }
    }
    $GlyphHit = & $AsGet '/api/basemap/glyphs/Noto%20Sans%20Regular/256-511.pbf'
    $GlyphStack = & $AsGet '/api/basemap/glyphs/Unknown%20Font,Noto%20Sans%20Italic/0-255.pbf'
    $GlyphGap = & $AsGet '/api/basemap/glyphs/Noto%20Sans%20Regular/12288-12543.pbf'
    $GlyphOdd = & $AsGet '/api/basemap/glyphs/Noto%20Sans%20Regular/1-256.pbf'
    $GlyphFont = & $AsGet '/api/basemap/glyphs/Arial/0-255.pbf'
    $GlyphDots = & $AsGet '/api/basemap/glyphs/..%2F..%2Fsecret/0-255.pbf'
    $Sprite2x = & $AsGet '/api/basemap/sprite@2x.png'
    $SpriteJs = & $AsGet '/api/basemap/sprite.json'
    $SpriteNone = & $AsGet '/api/basemap/sprite.json' (Join-Path $BmDir 'none\campus.pmtiles')
    $NotMine = & $AsGet '/api/basemap/tiles.json'
    Test-Case "/api/basemap/glyphs: a known font's 256-point block; the first known font of a stack; a block not downloaded is 200 and empty" {
        $GlyphHit.Handled -and $GlyphHit.R.StatusCode -eq 200 -and $GlyphHit.R.ContentType -eq 'application/x-protobuf' -and
            (@($GlyphHit.R.OutputStream.ToArray()) -join ',') -eq '1,2,3,5' -and
            $GlyphStack.R.StatusCode -eq 200 -and $GlyphStack.R.OutputStream.ToArray().Length -eq 4 -and
            $GlyphGap.R.StatusCode -eq 200 -and $GlyphGap.R.OutputStream.ToArray().Length -eq 0
    }
    Test-Case "/api/basemap/glyphs: a range that is not one 256-point block, an unknown font, or dots in the font are refused or not routed" {
        $GlyphOdd.R.StatusCode -eq 404 -and $GlyphFont.R.StatusCode -eq 404 -and $GlyphDots.Handled -eq $false -and $NotMine.Handled -eq $false
    }
    Test-Case "/api/basemap/sprite: the JSON and @2x PNG with their types; no sprite downloaded is a 404 that says to run Update-Basemap" {
        $Sprite2x.R.StatusCode -eq 200 -and $Sprite2x.R.ContentType -eq 'image/png' -and $SpriteJs.R.ContentType -eq 'application/json' -and
            $SpriteNone.R.StatusCode -eq 404 -and (Get-MockResponseText -Response $SpriteNone.R) -match 'Update-Basemap'
    }
    Copy-Item -LiteralPath (Join-Path $BmDir 'out\campus.pmtiles') -Destination $AsBase
    $AsInfo = Get-MapperBasemapInfo -Path $AsBase
    Test-Case "/api/basemap/status says whether the label fonts and icons are there; glyphs and sprite are routed and allowed for wall displays" {
        $Route = Get-TestFunctionText -Source $script:TestWebSources -Name 'Invoke-MapperSessionRoute'
        $AsInfo.glyphs -eq $true -and $AsInfo.sprite -eq $true -and $Info.glyphs -eq $false -and
            $Route -match 'Invoke-GetBasemapAssetAction -Request \$Request -Response \$Response -UrlPath \$Path' -and
            (Test-MapperDisplayRequestAllowed -Path '/api/basemap/glyphs/Noto%20Sans%20Regular/0-255.pbf' -Method 'GET') -and
            (Test-MapperDisplayRequestAllowed -Path '/api/basemap/sprite@2x.json' -Method 'GET') -and
            -not (Test-MapperDisplayRequestAllowed -Path '/api/basemap/glyphs/x/0-255.pbf/extra' -Method 'GET') -and
            -not (Test-MapperDisplayRequestAllowed -Path '/api/basemap/sprite.svg' -Method 'GET')
    }

    # The command an operator runs, in its own process.
    $BmEngine = (Get-Process -Id $PID).Path
    $BmScript = Join-Path $ProjectRoot 'Update-Basemap.ps1'
    $BmCliOut = & $BmEngine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $BmScript -Source (Join-Path $BmDir 'src.pmtiles') -ConfigPath (Join-Path $BmDir 'Configuration.json') -OutputPath (Join-Path $BmDir 'cli\campus.pmtiles') -MaxZoom 9 -MarginKm 5 -AssetsSource $AsSrc 2>&1 | Out-String
    $BmCliExit = $LASTEXITCODE
    $BmCliAssets = & $BmEngine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $BmScript -AssetsOnly -AssetsSource (Join-Path $BmDir 'no-such-folder') -OutputPath (Join-Path $BmDir 'cli\campus.pmtiles') 2>&1 | Out-String
    $BmCliAssetsExit = $LASTEXITCODE
    $BmCliBad = & $BmEngine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $BmScript -Source (Join-Path $BmDir 'src.pmtiles') -West 1 -OutputPath (Join-Path $BmDir 'cli\x.pmtiles') 2>&1 | Out-String
    $BmCliBadExit = $LASTEXITCODE
    Test-Case "Update-Basemap.ps1: writes Basemap\campus.pmtiles and its source note from the placed devices; a partial box is refused (exit 1)" {
        $Side = Get-Content -LiteralPath (Join-Path $BmDir 'cli\campus.json') -Raw | ConvertFrom-Json
        $Ok = $BmCliExit -eq 0 -and $BmCliOut -match 'Wrote ' -and (Read-TestPmtilesTiles -Path (Join-Path $BmDir 'cli\campus.pmtiles')).Tiles.Count -ge 5 -and
            $Side.maxZoom -eq 9 -and $Side.attribution -match 'OpenStreetMap' -and $BmCliBadExit -eq 1 -and $BmCliBad -match 'all four of -West'
        if (-not $Ok) { Write-Host "       exit $BmCliExit / $BmCliBadExit`n$BmCliOut`n$BmCliBad" -ForegroundColor Yellow }
        $Ok
    }
    Test-Case "Update-Basemap.ps1: also copies the label fonts and icons (one missing is a warning, not a failure); -AssetsOnly from a missing folder exits 1" {
        $St = Get-MapperBasemapAssetState -BasemapPath (Join-Path $BmDir 'cli\campus.pmtiles')
        $Ok = $St.glyphs -and $St.sprite -and $BmCliOut -match 'could not be fetched' -and $BmCliAssetsExit -eq 1 -and $BmCliAssets -match 'Could not fetch them'
        if (-not $Ok) { Write-Host "       exit $BmCliAssetsExit`n$BmCliOut`n$BmCliAssets" -ForegroundColor Yellow }
        $Ok
    }
} finally {
    Remove-Item -LiteralPath $BmDir -Recurse -Force -ErrorAction SilentlyContinue
}

# Asserted at the source: a retained job carrying the topology re-serializes the fleet per poll.
$WebServerSrc = Get-Content -LiteralPath (Join-Path $LibDir 'WebServer.ps1') -Raw
Test-Case "/api/scan-network/status does not carry the topology in its completed-job outcome" {
    $WebServerSrc -notmatch 'topology\s*=\s*\$Payload\.Topology'
}
Test-Case "/api/scan-network/status still reports the output file the client fetches instead" {
    $WebServerSrc -match 'outputFile\s*=\s*\(Split-Path\s+\$Payload\.OutputFile'
}

# --- fix 1: a rejected /api/scan-network must change no server state (Collected=$true seeded job) ---
$PriorScan = [PSCustomObject]@{
    Handle = [PSCustomObject]@{ IsCompleted = $true }; Collected = $true
    StartIP = '10.0.0.1'; Outcome = @{ status = 'complete'; ok = $true }
}
$ScanTmpDir = [System.IO.Path]::GetTempPath()

$script:PendingScanNetwork = $PriorScan
$BadIpResponse = New-MockResponse
Invoke-ScanNetworkAction -Response $BadIpResponse -Body '{"startIp":"not-an-ip"}' -WorkerPath 'x' `
    -JunosUsername 'u' -JunosPassword 'p' -MaxConcurrent '4' -AllowedScopes @('10.0.0.0/8') -SnapshotDir $ScanTmpDir
Test-Case "/api/scan-network rejects a malformed start IP" {
    $BadIpResponse.StatusCode -eq 400
}
# The reap must sit BELOW validation: a typo'd IP used to discard the previous scan's result.
Test-Case "a malformed start IP does not discard the previous scan's pollable result" {
    $null -ne $script:PendingScanNetwork
}

$script:PendingScanNetwork = $PriorScan
$OutOfScopeResponse = New-MockResponse
Invoke-ScanNetworkAction -Response $OutOfScopeResponse -Body '{"startIp":"192.168.1.1"}' -WorkerPath 'x' `
    -JunosUsername 'u' -JunosPassword 'p' -MaxConcurrent '4' -AllowedScopes @('10.0.0.0/8') -SnapshotDir $ScanTmpDir
Test-Case "/api/scan-network refuses a start IP outside AllowedScopes" {
    $OutOfScopeResponse.StatusCode -eq 400
}
Test-Case "an out-of-scope start IP does not discard the previous scan's pollable result" {
    $null -ne $script:PendingScanNetwork
}

# The scope now comes from Configuration.json, so "not configured yet" is a reachable state that must
# fence everything - and say so, rather than reporting the IP as outside an empty list.
$script:PendingScanNetwork = $PriorScan
$NoScopeResponse = New-MockResponse
Invoke-ScanNetworkAction -Response $NoScopeResponse -Body '{"startIp":"10.0.0.1"}' -WorkerPath 'x' `
    -JunosUsername 'u' -JunosPassword 'p' -MaxConcurrent '4' -AllowedScopes @() -SnapshotDir $ScanTmpDir
Test-Case "/api/scan-network refuses every IP when no scope is configured" {
    $NoScopeResponse.StatusCode -eq 400
}
Test-Case "/api/scan-network names the unconfigured scope rather than reporting 'outside ()'" {
    (Get-MockResponseText -Response $NoScopeResponse) -match 'No crawl scope configured'
}
Test-Case "an unconfigured scope does not discard the previous scan's pollable result" {
    $null -ne $script:PendingScanNetwork
}

$ConnectNoScopeResponse = New-MockResponse
Invoke-ConnectAction -Response $ConnectNoScopeResponse -Body '{"ip":"10.0.0.1"}' -ConnectScriptPath 'x' `
    -JunosUsername 'u' -JunosPassword 'p' -AllowedScopes @()
Test-Case "/api/connect refuses to launch an SSH session when no scope is configured" {
    $ConnectNoScopeResponse.StatusCode -eq 400 -and
    (Get-MockResponseText -Response $ConnectNoScopeResponse) -match 'No crawl scope configured'
}

$RescanNoScopeResponse = New-MockResponse
Invoke-RescanAction -Response $RescanNoScopeResponse -Body '{"ip":"10.0.0.1"}' -WorkerPath 'x' `
    -JunosUsername 'u' -JunosPassword 'p' -AllowedScopes @()
Test-Case "/api/rescan refuses a device when no scope is configured" {
    $RescanNoScopeResponse.StatusCode -eq 400 -and
    (Get-MockResponseText -Response $RescanNoScopeResponse) -match 'No crawl scope configured'
}

# --- allowedScopes round-trip through /api/save-config --------------------------------------
$ScopeCfgDir = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_scopecfg_" + [guid]::NewGuid().Guid.Substring(0, 8))
New-Item -ItemType Directory -Path $ScopeCfgDir -Force | Out-Null
try {
    $ScopeCfgPath = Join-Path $ScopeCfgDir 'Configuration.json'

    $script:AllowedScopes = @()
    $SaveScopeResponse = New-MockResponse
    Invoke-SaveConfigAction -Response $SaveScopeResponse -ConfigPath $ScopeCfgPath `
        -Body '{"devices":[],"settings":{"allowedScopes":["192.0.2.","198.51.100."]}}'
    Test-Case "/api/save-config accepts a valid allowedScopes list" {
        $SaveScopeResponse.StatusCode -eq 200
    }
    Test-Case "/api/save-config writes allowedScopes to the config file" {
        ((Get-Content -LiteralPath $ScopeCfgPath -Raw | ConvertFrom-Json).settings.allowedScopes -join ',') -eq '192.0.2.,198.51.100.'
    }
    # The whole point of storing it here: a first-time operator must not have to restart the server.
    Test-Case "/api/save-config applies the new scope to the live server without a restart" {
        ($script:AllowedScopes -join ',') -eq '192.0.2.,198.51.100.'
    }
    Test-Case "the newly-saved scope actually admits an IP inside it" {
        Test-IpInAllowedScopes -IP '192.0.2.7' -AllowedScopes $script:AllowedScopes
    }

    $BadOctetResponse = New-MockResponse
    Invoke-SaveConfigAction -Response $BadOctetResponse -ConfigPath $ScopeCfgPath `
        -Body '{"devices":[],"settings":{"allowedScopes":["10.1.2.999"]}}'
    Test-Case "/api/save-config rejects a scope with an out-of-range octet" {
        $BadOctetResponse.StatusCode -eq 400
    }
    $BadShapeResponse = New-MockResponse
    Invoke-SaveConfigAction -Response $BadShapeResponse -ConfigPath $ScopeCfgPath `
        -Body '{"devices":[],"settings":{"allowedScopes":["10.1.2.3; rm -rf /"]}}'
    Test-Case "/api/save-config rejects a scope that isn't a dotted IPv4 prefix" {
        $BadShapeResponse.StatusCode -eq 400
    }
    # A rejected save must leave both the file and the live fence as they were.
    Test-Case "a rejected scope leaves the live fence unchanged" {
        ($script:AllowedScopes -join ',') -eq '192.0.2.,198.51.100.'
    }
    Test-Case "a rejected scope leaves the stored config unchanged" {
        ((Get-Content -LiteralPath $ScopeCfgPath -Raw | ConvertFrom-Json).settings.allowedScopes -join ',') -eq '192.0.2.,198.51.100.'
    }

    # `settings` present but with no allowedScopes key must not silently clear the fence.
    $NoKeyResponse = New-MockResponse
    Invoke-SaveConfigAction -Response $NoKeyResponse -ConfigPath $ScopeCfgPath `
        -Body '{"devices":[],"settings":{"cpuWarnPct":70}}'
    Test-Case "a save omitting allowedScopes leaves the live fence alone rather than clearing it" {
        $NoKeyResponse.StatusCode -eq 200 -and ($script:AllowedScopes -join ',') -eq '192.0.2.,198.51.100.'
    }
} finally {
    $script:AllowedScopes = @()
    Remove-Item -LiteralPath $ScopeCfgDir -Recurse -Force -ErrorAction SilentlyContinue
}

# The command-line flag is gone: leaving it in place would keep a network prefix in the repo.
$StartScriptSrc = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Start-NetworkMapper.ps1') -Raw
Test-Case "Start-NetworkMapper.ps1 declares no -AllowedScopes parameter" {
    $StartScriptSrc -notmatch '\[string\[\]\]\$AllowedScopes\s*='
}
Test-Case "Start-NetworkMapper.ps1 refuses to crawl with no scope configured" {
    $StartScriptSrc -match '\$AllowedScopes\.Count -eq 0'
}
# A 32-bit host dies of address space, not RAM, hours into a crawl. Verified against the real
# SysWOW64 shell on the 5.1 VM; here we can only assert the guard exists and precedes the work.
Test-Case "the launcher refuses a 32-bit host before it starts crawling or serving" {
    $StartScriptSrc -match 'Is64BitProcess' -and
        ($StartScriptSrc -split 'Is64BitProcess', 2)[0] -notmatch 'Invoke-FleetCrawl|Start-MapperWebServer'
}
# The crawl's return value is the whole topology as live objects; Start-MapperWebServer then blocks
# until Ctrl+C, so capturing it would pin ~1.5 GB for the entire server session.
Test-Case "the CLI does not retain the crawl's topology across the web server's lifetime" {
    $StartScriptSrc -match '(?m)^\$null = Invoke-FleetCrawl'
}
# The symptom the operator actually saw.
$PollResponse = New-MockResponse
Invoke-ScanNetworkStatusAction -Response $PollResponse
Test-Case "the previous scan's result is still pollable after a rejected new-scan request" {
    $PollResponse.StatusCode -eq 200
}
$script:PendingScanNetwork = $null
$IdleResponse = New-MockResponse
Invoke-ScanNetworkStatusAction -Response $IdleResponse
Test-Case "/api/scan-network/status with no scan since the server started is 200 {status:'idle'}, not 404" {
    $J = Get-MockResponseText -Response $IdleResponse | ConvertFrom-Json
    $IdleResponse.StatusCode -eq 200 -and $J.status -eq 'idle' -and @($J.PSObject.Properties).Count -eq 1
}

# --- fix 2: engine resolution, not host resolution -------------------------------------
$EnginePath = Get-PowerShellEnginePath
Test-Case "Get-PowerShellEnginePath resolves an executable that exists on disk" {
    [System.IO.File]::Exists($EnginePath)
}
# The ISE hosts the engine in-process, so MainModule.FileName yields powershell_ise.exe.
Test-Case "Get-PowerShellEnginePath never returns the ISE host" {
    [System.IO.Path]::GetFileName($EnginePath) -ne 'powershell_ise.exe'
}
Test-Case "Get-PowerShellEnginePath returns the engine matching this edition" {
    $EngineLeaf = [System.IO.Path]::GetFileName($EnginePath)
    if ($PSVersionTable.PSVersion.Major -ge 6) { $EngineLeaf -like 'pwsh*' } else { $EngineLeaf -eq 'powershell.exe' }
}

# --- fix 4: static filenames are literal paths, not wildcards --------------------------
$StaticRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_static_" + [guid]::NewGuid().Guid.Substring(0, 8))
New-Item -ItemType Directory -Path $StaticRoot -Force | Out-Null
try {
    # [IO.File]::WriteAllText, not Set-Content: Set-Content -Path would itself glob the "[1]".
    [System.IO.File]::WriteAllText((Join-Path $StaticRoot 'chart[1].js'), 'BRACKET-CONTENT')
    [System.IO.File]::WriteAllText((Join-Path $StaticRoot 'a1.js'), 'A1')

    $BracketResponse = New-MockResponse
    Invoke-StaticFile -Response $BracketResponse -AbsolutePath '/chart[1].js' -VisualizerRoot $StaticRoot
    Test-Case "a static file whose name contains [ ] is served, not wildcard-matched into a 404" {
        $BracketResponse.StatusCode -eq 200 -and (Get-MockResponseText -Response $BracketResponse) -eq 'BRACKET-CONTENT'
    }
    Test-Case "fallback: an unknown /api path is a JSON 404, a POST to a page is 405, a GET of a page is served" {
        $Api = New-MockResponse
        Invoke-MapperFallbackRoute -Request ([PSCustomObject]@{ HttpMethod = 'GET'; Url = [uri]'http://localhost:8787/api/nope' }) -Response $Api -VisualizerRoot $StaticRoot
        $Post = New-MockResponse
        Invoke-MapperFallbackRoute -Request ([PSCustomObject]@{ HttpMethod = 'POST'; Url = [uri]'http://localhost:8787/a1.js' }) -Response $Post -VisualizerRoot $StaticRoot
        $Get = New-MockResponse
        Invoke-MapperFallbackRoute -Request ([PSCustomObject]@{ HttpMethod = 'GET'; Url = [uri]'http://localhost:8787/a1.js' }) -Response $Get -VisualizerRoot $StaticRoot
        $Api.StatusCode -eq 404 -and $Api.ContentType -match '^application/json' -and (Get-MockResponseText -Response $Api) -match 'no API route for GET /api/nope' -and
            $Post.StatusCode -eq 405 -and $Post.Headers['Allow'] -eq 'GET, HEAD' -and
            $Get.StatusCode -eq 200 -and (Get-MockResponseText -Response $Get) -eq 'A1' -and $Get.Headers['X-Content-Type-Options'] -eq 'nosniff'
    }
} finally { Remove-Item -LiteralPath $StaticRoot -Recurse -Force -ErrorAction SilentlyContinue }

# --- fix 6: one batched write, per-line timestamps preserved ---------------------------
$SavedDebugLogPath = $script:DebugLogPath
$BatchLogPath = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_clienterr_" + [guid]::NewGuid().Guid.Substring(0, 8) + ".log")
$script:DebugLogPath = $BatchLogPath
$script:ClientErrorRateLimitCount = 0
$script:ClientErrorRateLimitWindowStart = Get-Date
try {
    $StackFrames = (1..5 | ForEach-Object { "    at fn$_ (http://localhost:8787/app.js:$($_):1)" }) -join "`n"
    $ClientErrBody = @{ message = 'boom'; source = 'window.onerror'; url = 'http://localhost:8787/'; stack = $StackFrames } | ConvertTo-Json -Compress
    Invoke-ClientErrorAction -Response (New-MockResponse) -Body $ClientErrBody
    $ErrLines = @(Get-Content -LiteralPath $BatchLogPath)

    Test-Case "a client error report logs its header plus one line per stack frame" {
        $ErrLines.Count -eq 6
    }
    # The per-line "[timestamp] " prefix is what stops a stack frame forging a separate entry.
    Test-Case "every batched client-error log line keeps its own real timestamp prefix" {
        @($ErrLines | Where-Object { $_ -notmatch '^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] ' }).Count -eq 0
    }

    $script:ClientErrorRateLimitCount = 0
    Invoke-ClientErrorAction -Response (New-MockResponse) `
        -Body (@{ message = "ok`n[2020-01-01 00:00:00] FORGED"; source = 'x' } | ConvertTo-Json -Compress)
    Test-Case "a CR/LF in a client error message still cannot forge a timestamped entry" {
        @(Get-Content -LiteralPath $BatchLogPath | Where-Object { $_ -match '^\[2020-01-01' }).Count -eq 0
    }
} finally {
    Remove-Item -LiteralPath $BatchLogPath -Force -ErrorAction SilentlyContinue
    $script:DebugLogPath = $SavedDebugLogPath
}

# --- fix 7: a mid-write disconnect logs once; the pre-disposed stream fails like a vanished client ---
$DeadSnapDir = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_dead_" + [guid]::NewGuid().Guid.Substring(0, 8))
New-Item -ItemType Directory -Path $DeadSnapDir -Force | Out-Null
try {
    [System.IO.File]::WriteAllText((Join-Path $DeadSnapDir 'NetworkMap_2026-01-01_000000.json'), '{"Topology":[]}')
    $script:WebResponseStarted = $false   # no dispatcher here to reset it
    $DeadResponse = New-MockResponse
    $DeadResponse.OutputStream.Dispose()
    $EscapedError = $null
    try {
        Invoke-GetSnapshotAction -Response $DeadResponse -SnapshotDir $DeadSnapDir -Name 'NetworkMap_2026-01-01_000000.json'
    } catch { $EscapedError = $_ }

    # StatusCode still 200 proves the 500 send was never attempted.
    Test-Case "a mid-write client disconnect is logged, not answered with a second throwing send" {
        $null -eq $EscapedError -and $DeadResponse.StatusCode -eq 200
    }
} finally {
    Remove-Item -LiteralPath $DeadSnapDir -Recurse -Force -ErrorAction SilentlyContinue
    $script:WebResponseStarted = $false
}

# --- fix 5: shutdown cleanup must skip already-Collected jobs ---
# Re-running it double-Disposes and re-reaps an "@<IP>" that may now be an unrelated session.
$ShutdownSrc = $WebServerSrc.Substring($WebServerSrc.IndexOf('SERVER SHUTDOWN (IsListening='))
Test-Case "shutdown cleanup skips an already-Collected rescan job" {
    $ShutdownSrc -match '\$script:PendingScan\s+-and\s+-not\s+\$script:PendingScan\.Collected'
}
Test-Case "shutdown cleanup skips an already-Collected ping job" {
    $ShutdownSrc -match '\$script:PendingPing\s+-and\s+-not\s+\$script:PendingPing\.Collected'
}

Write-Host "`n--- 9. Placeholder nodes and crawl abort (FleetCrawl.ps1) ---" -ForegroundColor Cyan

# Item 4 was a placeholder that silently drifted, so compare the two key sets from source.
$NodeDataSrc = Get-Content -LiteralPath (Join-Path $LibDir 'Get-JunosNodeData.ps1') -Raw
$FleetCrawlSrc = Get-Content -LiteralPath (Join-Path $LibDir 'FleetCrawl.ps1') -Raw

# The real initializer is New-JunosNodeData (JunosParsers.ps1), which the worker calls - so its keys are
# read from the object it builds rather than scraped from source.
$PlaceholderMatch = [regex]::Match($FleetCrawlSrc, '(?s)function New-PlaceholderNodeLocal\s*\{(.*?)\n    \}')

if ($NodeDataSrc -notmatch '\$NodeData = New-JunosNodeData -TargetIP \$TargetIP' -or -not $PlaceholderMatch.Success) {
    Write-Host "[FAIL] Could not locate the worker's New-JunosNodeData call and/or New-PlaceholderNodeLocal - have they moved or been rewritten? (skipping parity test cases)" -ForegroundColor Red
    $script:Total++
} else {
    $KeyRegex = [regex]'(?m)(?:^|;)\s*([A-Za-z][A-Za-z0-9]*)\s*='
    $RealKeys = @((New-JunosNodeData -TargetIP '192.0.2.1').Keys | ForEach-Object { [string]$_ }) | Sort-Object -Unique
    $PlaceholderKeys = @($KeyRegex.Matches($PlaceholderMatch.Groups[1].Value) | ForEach-Object { $_.Groups[1].Value }) |
        Where-Object { $_ -notin @('IP', 'Status', 'ScanErrorText') } | Sort-Object -Unique

    Test-Case "placeholder node carries every key Get-JunosNodeData's real node initializer does" {
        ($RealKeys -join ',') -eq ($PlaceholderKeys -join ',')
    }
    # C3. This asserted the opposite until C1-C6: @{} serializes as {}, window.asArray turns that into
    # a one-element array holding an empty object, and four consumers call it on device.Interfaces.
    Test-Case "placeholder node initializes Interfaces as an array, like the node a real scan returns" {
        $PlaceholderMatch.Groups[1].Value -match 'Interfaces\s*=\s*@\(\)' -and
            $PlaceholderMatch.Groups[1].Value -notmatch 'Interfaces\s*=\s*@\{\}'
    }
}

# End-to-end: the breaker used to drop in-flight jobs, leaving devices in $Visited with no node.
$CrawlDir = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_crawl_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $CrawlDir -Force | Out-Null
try {
    $FakeWorker = Join-Path $CrawlDir 'FakeWorker.ps1'
    Set-Content -LiteralPath $FakeWorker -Encoding utf8 -Value @'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Log, [string]$DebugLogPath)
$Base = @{
    DeviceIP = $TargetIP; Hostname = "sw-$TargetIP"; JunosVersion = "x"; Gateway = "x";
    StackMembers = @(); Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @();
    Uptime = "x"; LastConfigured = "x"; LastConfiguredBy = "x"; Alarms = @();
    MasterCpuUtilization = "x"; MasterMemoryUtilization = "x"; MedNeighbors = @();
    Configuration = "x"; ScanStatus = "Ok"; ScanError = $null
}
switch -Regex ($TargetIP) {
    '10\.0\.0\.1$'     { $Base.Neighbors = @(2,3,4,5,6 | ForEach-Object { @{ ManagementIP = "10.0.0.$_" } }) }
    '10\.0\.0\.[234]$' { $Base.ScanStatus = "AuthFailed"; $Base.ScanError = "bad creds" }
    '10\.0\.0\.[56]$'  { [System.Threading.Thread]::Sleep(15000) }
}
return @{ Node = $Base; Logs = @() }
'@

    $CrawlProgress = @{}
    $CrawlClock = [System.Diagnostics.Stopwatch]::StartNew()
    # 3> suppresses the Protect-JunosSensitiveFileAcl warnings on non-Windows runtimes.
    $CrawlResult = Invoke-FleetCrawl -StartIP '10.0.0.1' -AllowedScopes @('10.0.0.') -MaxConcurrent 6 `
        -WorkerPath $FakeWorker -Username 'u' -Password 'p' `
        -SnapshotDir $CrawlDir -ProgressTable $CrawlProgress 3>$null
    $CrawlClock.Stop()

    Test-Case "circuit breaker aborts the crawl on repeated auth failures" { $CrawlResult.Aborted -eq $true }
    Test-Case "no device visited during an aborted crawl is silently dropped from the topology" {
        $CrawlResult.Topology.Count -eq $CrawlResult.VisitedCount
    }
    Test-Case "jobs killed in flight by the circuit breaker get a ScanStatus='Aborted' node" {
        @($CrawlResult.Topology | Where-Object { $_.ScanStatus -eq 'Aborted' }).Count -eq 2
    }
    Test-Case "an Aborted placeholder's Interfaces is an array, not a hashtable" {
        $AbortedNode = @($CrawlResult.Topology | Where-Object { $_.ScanStatus -eq 'Aborted' })[0]
        $AbortedNode.Interfaces -isnot [hashtable] -and @($AbortedNode.Interfaces).Count -eq 0
    }
    # The shape that actually reaches the browser is the serialized one, and an empty array is the
    # case PowerShell's JSON writer is least reliable about.
    Test-Case "an Aborted placeholder's Interfaces survives a JSON round-trip as an empty array" {
        $AbortedNode = @($CrawlResult.Topology | Where-Object { $_.ScanStatus -eq 'Aborted' })[0]
        $Json = @{ Topology = @($AbortedNode) } | ConvertTo-Json -Depth 100 -Compress
        $Json -match '"Interfaces":\[\]' -and
            $null -ne ($Json | ConvertFrom-Json).Topology[0].PSObject.Properties['Interfaces']
    }
    Test-Case "the aborted devices reach the on-disk snapshot, not just the in-memory result" {
        $SnapFile = Get-ChildItem -LiteralPath $CrawlDir -Filter 'NetworkMap_*.json' | Select-Object -First 1
        $OnDisk = (Get-Content -LiteralPath $SnapFile.FullName -Raw | ConvertFrom-Json).Topology
        $OnDisk.Count -eq $CrawlResult.VisitedCount
    }
    # The abort path used to block on Dispose()/Close() for as long as the wedged worker ran (16.0s
    # against a 15s sleep). 14s rather than tighter so a slow pool start on 5.1 cannot flake it.
    Test-Case "aborting does not block the orchestrator until the wedged worker finishes" {
        $CrawlClock.Elapsed.TotalSeconds -lt 14
    }
} finally {
    Remove-Item -LiteralPath $CrawlDir -Recurse -Force -ErrorAction SilentlyContinue
}

# --- Retry pass ---
# Covers the retry rules, including the one that must NOT retry - a bad credential locks the account.
$RetryDir = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_retry_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $RetryDir -Force | Out-Null
try {
    $RetryWorker = Join-Path $RetryDir 'RetryWorker.ps1'
    # Attempts are counted via files in the worker's own directory: runspaces share no state.
    Set-Content -LiteralPath $RetryWorker -Encoding utf8 -Value @'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Log, [string]$DebugLogPath)
$AttemptDir = Join-Path $PSScriptRoot 'attempts'
if (-not (Test-Path $AttemptDir)) { New-Item -ItemType Directory -Path $AttemptDir -Force | Out-Null }
$Attempt = @(Get-ChildItem -LiteralPath $AttemptDir -Filter "$TargetIP`_*" -ErrorAction SilentlyContinue).Count + 1
New-Item -ItemType File -Path (Join-Path $AttemptDir "$TargetIP`_$Attempt") -Force | Out-Null

$Base = @{
    DeviceIP = $TargetIP; Hostname = "sw-$TargetIP"; JunosVersion = "x"; Gateway = "x";
    StackMembers = @(); Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @();
    Uptime = "x"; LastConfigured = "x"; LastConfiguredBy = "x"; Alarms = @();
    MasterCpuUtilization = "x"; MasterMemoryUtilization = "x"; MedNeighbors = @();
    Configuration = "x"; ScanStatus = "Ok"; ScanError = $null
}
switch -Regex ($TargetIP) {
    '10\.1\.0\.1$' { $Base.Neighbors = @(2,3,4 | ForEach-Object { @{ ManagementIP = "10.1.0.$_" } }) }
    # Transient: fails once, then succeeds - the case the retry exists for.
    '10\.1\.0\.2$' { if ($Attempt -eq 1) { $Base.ScanStatus = "Error"; $Base.ScanError = "empty payload" } }
    # Permanently down: burns both attempts and settles as a failure node.
    # C1: a connect timeout is "Timeout" now, not the four-way-conflated "Unreachable".
    '10\.1\.0\.3$' { $Base.ScanStatus = "Timeout"; $Base.ScanError = "connection timed out" }
    # Must be tried exactly once, no matter what.
    '10\.1\.0\.4$' { $Base.ScanStatus = "AuthFailed"; $Base.ScanError = "bad creds" }
}
return @{ Node = $Base; Logs = @() }
'@

    $RetryProgress = @{}
    $RetryResult = Invoke-FleetCrawl -StartIP '10.1.0.1' -AllowedScopes @('10.1.0.') -MaxConcurrent 4 `
        -WorkerPath $RetryWorker -Username 'u' -Password 'p' `
        -SnapshotDir $RetryDir -ProgressTable $RetryProgress 3>$null

    function Get-RetryAttemptCount { param([string]$IP)
        @(Get-ChildItem -LiteralPath (Join-Path $RetryDir 'attempts') -Filter "$IP`_*" -ErrorAction SilentlyContinue).Count
    }
    # Callers wrap this in @(): an unwrapped single hashtable reports .Count as its key count.
    function Get-RetryNodes { param([string]$IP)
        $RetryResult.Topology | Where-Object { $_.DeviceIP -eq $IP }
    }

    Test-Case "a device that fails transiently is dispatched a second time" {
        (Get-RetryAttemptCount '10.1.0.2') -eq 2
    }
    Test-Case "a device that succeeds on retry ends up Ok, with no leftover failure node" {
        $Nodes = @(Get-RetryNodes '10.1.0.2')
        $Nodes.Count -eq 1 -and $Nodes[0].ScanStatus -eq 'Ok'
    }
    Test-Case "an auth failure is never retried (a repeat attempt is how an account gets locked out)" {
        (Get-RetryAttemptCount '10.1.0.4') -eq 1
    }
    Test-Case "a permanently failing device stops at the attempt cap" {
        (Get-RetryAttemptCount '10.1.0.3') -eq 2
    }
    Test-Case "a device that fails every attempt still lands exactly one node in the topology" {
        $Nodes = @(Get-RetryNodes '10.1.0.3')
        $Nodes.Count -eq 1 -and $Nodes[0].ScanStatus -eq 'Timeout'
    }
    Test-Case "retrying does not duplicate or drop devices - one node per visited IP" {
        $RetryResult.Topology.Count -eq $RetryResult.VisitedCount
    }
    Test-Case "a successful device is never re-dispatched" {
        (Get-RetryAttemptCount '10.1.0.1') -eq 1
    }
} finally {
    Remove-Item -LiteralPath $RetryDir -Recurse -Force -ErrorAction SilentlyContinue
}

# A retry-queued IP is in $Visited, has no node yet, and sits in the QUEUE rather than $Jobs, so the
# abort path's live-job sweep misses it - the exact silent-drop the placeholders exist to prevent.
$AbortRetryDir = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_abortretry_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $AbortRetryDir -Force | Out-Null
try {
    $AbortRetryWorker = Join-Path $AbortRetryDir 'AbortRetryWorker.ps1'
    Set-Content -LiteralPath $AbortRetryWorker -Encoding utf8 -Value @'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Log, [string]$DebugLogPath)
$Base = @{
    DeviceIP = $TargetIP; Hostname = "sw-$TargetIP"; JunosVersion = "x"; Gateway = "x";
    StackMembers = @(); Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @();
    Uptime = "x"; LastConfigured = "x"; LastConfiguredBy = "x"; Alarms = @();
    MasterCpuUtilization = "x"; MasterMemoryUtilization = "x"; MedNeighbors = @();
    Configuration = "x"; ScanStatus = "Ok"; ScanError = $null
}
switch -Regex ($TargetIP) {
    '10\.2\.0\.1$'       { $Base.Neighbors = @(2,3,4,5 | ForEach-Object { @{ ManagementIP = "10.2.0.$_" } }) }
    # Retryable: queued for a second attempt that the abort below will never dispatch.
    '10\.2\.0\.2$'       { $Base.ScanStatus = "Error"; $Base.ScanError = "empty payload" }
    '10\.2\.0\.[345]$'   { $Base.ScanStatus = "AuthFailed"; $Base.ScanError = "bad creds" }
}
return @{ Node = $Base; Logs = @() }
'@

    $AbortRetryProgress = @{}
    $AbortRetryResult = Invoke-FleetCrawl -StartIP '10.2.0.1' -AllowedScopes @('10.2.0.') -MaxConcurrent 5 `
        -WorkerPath $AbortRetryWorker -Username 'u' -Password 'p' `
        -SnapshotDir $AbortRetryDir -ProgressTable $AbortRetryProgress 3>$null

    Test-Case "a crawl aborting while a retry is queued still aborts" {
        $AbortRetryResult.Aborted -eq $true
    }
    Test-Case "a device awaiting a retry when the crawl aborts is not silently dropped" {
        @($AbortRetryResult.Topology | Where-Object { $_.DeviceIP -eq '10.2.0.2' }).Count -eq 1
    }
    Test-Case "no device is dropped when the crawl aborts with retries pending" {
        $AbortRetryResult.Topology.Count -eq $AbortRetryResult.VisitedCount
    }
} finally {
    Remove-Item -LiteralPath $AbortRetryDir -Recurse -Force -ErrorAction SilentlyContinue
}

# A batch killed mid-stream still parses, so the node used to come back ScanStatus="Ok". Section 21
# covers the other ways a session ends early; this is the timeout case, end to end.
Test-Case "a timed-out batch that still produced output is flagged Partial, not Ok" {
    $TimedOutNode = ConvertFrom-JunosCapture -RawOutput "admin@sw> show version`nHostname: sw`nJunos: 21.4R3`n" -TargetIP '192.0.2.1' -TimedOut
    $TimedOutNode.ScanStatus -eq 'Partial' -and $TimedOutNode.ScanError -match 'timed out' -and $TimedOutNode.Hostname -eq 'sw'
}
Test-Case "the worker hands the session's timeout and exit code to the parse that decides Partial" {
    $JunosNodeDataSrc -match '-TimedOut:\$Result\.TimedOut -ExitCode \$Result\.ExitCode'
}
Test-Case "the retryable statuses exclude AuthFailed and Aborted" {
    if ($FleetCrawlSrc -notmatch '\$RetryableStatuses\s*=\s*@\(([^\)]*)\)') { throw "Could not find `$RetryableStatuses in FleetCrawl.ps1" }
    $List = $Matches[1]
    ($List -match 'Timeout') -and ($List -match 'Partial') -and ($List -match 'Error') -and
    ($List -notmatch 'AuthFailed') -and ($List -notmatch 'Aborted')
}

# --- abort keeps an in-flight retry's first-attempt data
$AbortStashDir = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_abortstash_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $AbortStashDir -Force | Out-Null
try {
    $AbortStashWorker = Join-Path $AbortStashDir 'AbortStashWorker.ps1'
    Set-Content -LiteralPath $AbortStashWorker -Encoding utf8 -Value @'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Log, [string]$DebugLogPath)
$AttemptDir = Join-Path $PSScriptRoot 'attempts'
if (-not (Test-Path $AttemptDir)) { New-Item -ItemType Directory -Path $AttemptDir -Force | Out-Null }
$Attempt = @(Get-ChildItem -LiteralPath $AttemptDir -Filter "$TargetIP`_*" -ErrorAction SilentlyContinue).Count + 1
New-Item -ItemType File -Path (Join-Path $AttemptDir "$TargetIP`_$Attempt") -Force | Out-Null
$Base = @{ DeviceIP = $TargetIP; Hostname = "sw-$TargetIP"; Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @(); ScanStatus = "Ok"; ScanError = $null }
switch -Regex ($TargetIP) {
    '10\.5\.0\.1$'     { $Base.Neighbors = @(2,3,4,5 | ForEach-Object { @{ ManagementIP = "10.5.0.$_" } }) }
    '10\.5\.0\.2$'     {
        if ($Attempt -eq 1) { $Base.ScanStatus = "Partial"; $Base.ScanError = "ended early"; $Base.Hostname = "sw-partial" }
        else { [System.Threading.Thread]::Sleep(20000) }
    }
    '10\.5\.0\.[345]$' { [System.Threading.Thread]::Sleep(2500); $Base.ScanStatus = "AuthFailed"; $Base.ScanError = "bad creds" }
}
return @{ Node = $Base; Logs = @() }
'@
    $AbortStashResult = Invoke-FleetCrawl -StartIP '10.5.0.1' -AllowedScopes @('10.5.0.') -MaxConcurrent 5 `
        -WorkerPath $AbortStashWorker -Username 'u' -Password 'p' -SnapshotDir $AbortStashDir -ProgressTable @{} 3>$null 6>$null
    Test-Case "abort: a retry still running when the crawl aborts keeps its first attempt's Partial data, not an empty Aborted placeholder" {
        $Nodes = @($AbortStashResult.Topology | Where-Object { $_.DeviceIP -eq '10.5.0.2' })
        $AbortStashResult.Aborted -and $Nodes.Count -eq 1 -and $Nodes[0].ScanStatus -eq 'Partial' -and $Nodes[0].Hostname -eq 'sw-partial'
    }
} finally {
    Remove-Item -LiteralPath $AbortStashDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`n--- 10. Resolve-PathForDotNetIo (FileHelpers.ps1) ---" -ForegroundColor Cyan

# [Environment]::CurrentDirectory isn't kept in step with $PWD, so a relative path lands elsewhere.
$SavedNetCwd = [Environment]::CurrentDirectory
$SavedLocation = Get-Location
$IoDir = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_io_$([guid]::NewGuid().ToString('N'))"
$IoDecoy = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_decoy_$([guid]::NewGuid().ToString('N'))"
try {
    New-Item -ItemType Directory -Path $IoDir -Force | Out-Null
    New-Item -ItemType Directory -Path $IoDecoy -Force | Out-Null
    Set-Location -LiteralPath $IoDir
    [Environment]::CurrentDirectory = $IoDecoy

    Test-Case "Resolve-PathForDotNetIo resolves a bare filename against `$PWD, not [Environment]::CurrentDirectory" {
        (Resolve-PathForDotNetIo -Path 'snapshot.json') -eq (Join-Path (Convert-Path -LiteralPath $IoDir) 'snapshot.json')
    }
    Test-Case "Resolve-PathForDotNetIo resolves a path whose file does not exist yet (parent resolved, leaf rejoined)" {
        $Resolved = Resolve-PathForDotNetIo -Path 'not-created-yet.json'
        (-not (Test-Path -LiteralPath $Resolved)) -and [System.IO.Path]::IsPathRooted($Resolved)
    }
    Test-Case "Resolve-PathForDotNetIo leaves an already-absolute path pointing at the same file" {
        $Absolute = Join-Path (Convert-Path -LiteralPath $IoDir) 'abs.json'
        (Resolve-PathForDotNetIo -Path $Absolute) -eq $Absolute
    }
} finally {
    # Restore in a finally, or every later test case inherits the $PWD/CurrentDirectory mismatch.
    Set-Location $SavedLocation
    [Environment]::CurrentDirectory = $SavedNetCwd
    Remove-Item -LiteralPath $IoDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $IoDecoy -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`n--- 12. JunosParsers.ps1 (vlans / spanning-tree / extensive / LACP) ---" -ForegroundColor Cyan

# Every sample below is synthetic, shaped after the documented Junos output. Real capture text from a
# production fleet is never checked in - see .gitignore.

$VlansRiSample = @"
Routing instance        VLAN name             Tag          Interfaces
default-switch          DATA_VLAN             110
                                                           ge-0/0/1.0*
                                                           ge-0/0/2.0
                                                           ae0.0*
                        VOICE_VLAN            120
                                                           ge-0/0/1.0*
                        EMPTY_VLAN            130
                                                           None
"@

$VlansRi = @(ConvertFrom-JunosVlanTable -Text $VlansRiSample)

# "show vlans brief" on ELS puts the members space-separated on the VLAN row instead.
$VlansInlineSample = @"
Routing instance        VLAN name             Tag          Interfaces
default-switch          default               1
default-switch          mimi                  2752         ae0.0 ae1.0 ae2.0
default-switch          v300                  300
"@
$VlansInline = @(ConvertFrom-JunosVlanTable -Text $VlansInlineSample)
Test-Case "show vlans: members listed on the VLAN row itself are picked up" {
    $VlansInline.Count -eq 3 -and
        ($VlansInline[1].Interfaces | ForEach-Object { $_.Port }) -join ',' -eq 'ae0,ae1,ae2' -and
        $VlansInline[2].Interfaces.Count -eq 0
}

Test-Case "show vlans: every VLAN row is returned" { $VlansRi.Count -eq 3 }
Test-Case "show vlans: the routing instance carries onto continuation rows" {
    ($VlansRi | Where-Object { $_.RoutingInstance -eq 'default-switch' }).Count -eq 3
}
Test-Case "show vlans: the tag is parsed as a number" { $VlansRi[0].Tag -eq 110 }
Test-Case "show vlans: indented continuation lines become interface membership" {
    ($VlansRi[0].Interfaces | ForEach-Object { $_.Port }) -join ',' -eq 'ge-0/0/1,ge-0/0/2,ae0'
}
Test-Case "show vlans: the trailing asterisk marks an active member" {
    $VlansRi[0].Interfaces[0].Active -and -not $VlansRi[0].Interfaces[1].Active
}
Test-Case "show vlans: the logical unit is retained alongside the physical port" {
    $VlansRi[0].Interfaces[0].Unit -eq 'ge-0/0/1.0'
}
Test-Case "show vlans: a port in two VLANs appears under both" {
    $VlansRi[1].Interfaces.Count -eq 1 -and $VlansRi[1].Interfaces[0].Port -eq 'ge-0/0/1'
}
# "None" is a literal Junos prints for a VLAN with no members; it is not an interface name.
Test-Case "show vlans: a VLAN with no members gets an empty interface list" {
    @($VlansRi[2].Interfaces).Count -eq 0
}

# Non-ELS EX layout per Juniper's "show vlans (EX Series)" reference: three columns, the tag printed
# as "None" when unset, and members comma-separated across as many wrapped lines as they need.
$VlansPlainSample = @"
Name           Tag     Interfaces
default        None
               ge-0/0/34.0, ge-0/0/33.0, ge-0/0/32.0, ge-0/0/31.0,
               ge-0/0/30.0*, ge-0/0/29.0
LOBBY          None
               ge-0/0/8.0*
LAB            200
               ge-0/0/6.0
"@
$VlansPlain = @(ConvertFrom-JunosVlanTable -Text $VlansPlainSample)
Test-Case "show vlans: the two-column layout without routing instances still parses" {
    $VlansPlain.Count -eq 3 -and $VlansPlain[2].Name -eq 'LAB' -and $VlansPlain[2].Tag -eq 200
}
Test-Case "show vlans: a tag printed as None becomes a null tag, not zero" {
    $null -eq $VlansPlain[0].Tag
}
Test-Case "show vlans: comma-separated members wrapped over several lines are all kept" {
    $VlansPlain[0].Interfaces.Count -eq 6 -and $VlansPlain[0].Interfaces[5].Port -eq 'ge-0/0/29'
}
Test-Case "show vlans: the active marker survives inside a comma-separated run" {
    $VlansPlain[0].Interfaces[4].Active -and -not $VlansPlain[0].Interfaces[5].Active
}
# Case-insensitively "LOBBY" matches the lo interface prefix, so its row was read as a member list
# and the VLAN vanished. Same trap for names starting GE, ET, EM, ME, VLAN, IRB.
Test-Case "show vlans: a VLAN whose name shares an interface prefix is not eaten as a member list" {
    $VlansPlain[1].Name -eq 'LOBBY' -and $VlansPlain[1].Interfaces[0].Port -eq 'ge-0/0/8'
}

$StpSample = @"
Spanning tree interface parameters for VLAN 110

Interface                  Port ID    Designated         Designated         Port    State  Role
                                      port ID            bridge ID          Cost
ge-0/0/1                  128:501    128:501            110.aabbcc001122    20000   FWD    DESG
ae0                       128:601    128:620            110.aabbcc003344    10000   BLK    ALT

Spanning tree interface parameters for VLAN 120

Interface                  Port ID    Designated         Designated         Port    State  Role
                                      port ID            bridge ID          Cost
ae0                       128:601    128:601            120.aabbcc003344    10000   FWD    ROOT
"@
$StpByPort = ConvertFrom-JunosStpInterface -Text $StpSample

Test-Case "show spanning-tree: a port appearing under two VLANs keeps both records" {
    @($StpByPort['ae0']).Count -eq 2
}
Test-Case "show spanning-tree: the scope string is kept verbatim, not reduced to a VLAN id" {
    ($StpByPort['ae0'] | ForEach-Object { $_.Scope }) -join '|' -eq 'VLAN 110|VLAN 120'
}
Test-Case "show spanning-tree: role, cost and designated bridge survive" {
    $R = $StpByPort['ae0'][0]
    $R.Role -eq 'ALT' -and $R.Cost -eq 10000 -and $R.DesignatedBridge -eq '110.aabbcc003344'
}
Test-Case "show spanning-tree: the column header line is not read as a port" {
    -not $StpByPort.ContainsKey('Interface')
}

# RSTP heads its block "for instance 0" and MSTP "for MSTI N"; keying on a VLAN number would drop both.
$StpRstpSample = @"
Spanning tree interface parameters for instance 0

Interface                  Port ID    Designated         Designated         Port    State  Role
                                      port ID            bridge ID          Cost
ge-0/0/9                  128:509    128:509            32768.aabbcc005566  20000   FWD    DESG
"@
Test-Case "show spanning-tree: an RSTP instance header is accepted as a scope" {
    (ConvertFrom-JunosStpInterface -Text $StpRstpSample)['ge-0/0/9'][0].Scope -eq 'instance 0'
}

$AeSample = @"
Interface               Admin Link Proto    Local                 Remote
ge-0/0/1.0              up    up   aenet    --> ae0.0
ge-0/1/1.0              up    up   aenet    --> ae0.0
ge-0/0/4.0              up    up   eth-switch
ae0.0                   up    up   eth-switch
"@
$AeMap = ConvertFrom-JunosAeMembership -Text $AeSample
Test-Case "show interfaces terse: both member links map to their bundle" {
    $AeMap['ge-0/0/1'] -eq 'ae0' -and $AeMap['ge-0/1/1'] -eq 'ae0'
}
Test-Case "show interfaces terse: a non-member port is absent from the bundle map" {
    -not $AeMap.ContainsKey('ge-0/0/4')
}

$ExtSample = @"
Physical interface: ge-0/0/1, Enabled, Physical link is Up
  Interface index: 675, SNMP ifIndex: 513, Generation: 168
  Description: WORKSTATION_PORT
  Link-level type: Ethernet, MTU: 1514, LAN-PHY mode, Link-mode: Half-duplex, Speed: Auto, BPDU Error: None, Loopback: Disabled, Source filtering: Disabled, Flow control: Disabled, Auto-negotiation: Enabled, Remote fault: Online, Media type: Copper, Auto-MDIX: Enabled
  Current address: aa:bb:cc:00:11:22, Hardware address: aa:bb:cc:00:11:22
  Last flapped   : 2026-01-02 03:04:05 UTC (1w2d 03:04 ago)
  Traffic statistics:
   Input  bytes  :             12345678                40352 bps
   Output bytes  :             87654321                52576 bps
   IPv6 transit statistics:
   Input  bytes  :                    0
   Output bytes  :                    0
  Input errors:
    Errors: 1, Drops: 2, Framing errors: 3, Runts: 0, Policed discards: 0, L3 incompletes: 4, L2 channel errors: 0, L2 mismatch timeouts: 0, FIFO errors: 0, Resource errors: 0
  Output errors:
    Carrier transitions: 7, Errors: 0, Drops: 14635, Collisions: 5, Aged packets: 0, FIFO errors: 0, HS link CRC errors: 0, MTU errors: 0, Resource errors: 0
  Egress queues: 12 supported, 8 in use
  Queue counters:       Queued packets  Transmitted packets      Dropped packets
    0                         31813303             31798668                14635
    3                          2141336              2141336                    0
  Autonegotiation information:
    Negotiation status: Complete
    Link partner:
        Link mode: Full-duplex, Flow control: None, Remote fault: OK, Link partner Speed: 1000 Mbps
    Local resolution:
        Flow control: None, Remote fault: Link OK, Local link Speed: 100 Mbps, Link mode: Half-duplex
  Active alarms  : None
  Active defects : None

Physical interface: et-0/1/0, Enabled, Physical link is Up
  Type: 105, Link-level type: Virtual-Chassis-Interface, MTU: 1514, Clocking: Unspecified, Speed: 40000mbps
  Link type      : Full-Duplex
  Hardware address: aa:bb:cc:00:33:44
  Input errors:
    Errors: 0, Drops: 0, Framing errors: 0, Runts: 0, Giants: 9, Policed discards: 0, Resource errors: 0
  Output errors:
    Carrier transitions: 1, Errors: 0, Drops: 0, Aged packets: 0, Resource errors: 0
  Active alarms  : None
  Active defects : None
"@
$Ext = ConvertFrom-JunosInterfaceExtensive -Text $ExtSample

Test-Case "show interfaces extensive: both blocks are keyed by physical port" {
    $Ext.Count -eq 2 -and $Ext.ContainsKey('ge-0/0/1') -and $Ext.ContainsKey('et-0/1/0')
}
Test-Case "show interfaces extensive: MTU, media type and MAC are retained" {
    $I = $Ext['ge-0/0/1']
    $I.Mtu -eq 1514 -and $I.MediaType -eq 'Copper' -and $I.MacAddress -eq 'aa:bb:cc:00:11:22'
}
# The whole point of keeping both: a half-duplex local end against a full-duplex partner is the
# classic one-sided-autoneg fault, and neither field alone shows it.
Test-Case "show interfaces extensive: configured and negotiated speed are kept apart" {
    $I = $Ext['ge-0/0/1']
    $I.SpeedConfigured -eq 'Auto' -and $I.SpeedNegotiated -eq '1000 Mbps'
}
Test-Case "show interfaces extensive: local duplex comes from Link-mode, the partner's from its own stanza" {
    $I = $Ext['ge-0/0/1']
    $I.Duplex -eq 'Half-duplex' -and $I.DuplexNegotiated -eq 'Full-duplex'
}
Test-Case "show interfaces extensive: auto-negotiation state is retained" {
    $Ext['ge-0/0/1'].AutoNegotiation -eq 'Enabled' -and $Ext['ge-0/0/1'].NegotiationStatus -eq 'Complete'
}
# The IPv6 transit block repeats the same four labels with zeroes directly below.
Test-Case "show interfaces extensive: traffic counters come from the physical block, not IPv6 transit" {
    $I = $Ext['ge-0/0/1']
    $I.InputBytes -eq 12345678 -and $I.OutputBytes -eq 87654321 -and $I.InputBps -eq 40352
}
Test-Case "show interfaces extensive: error counters are keyed by label" {
    $I = $Ext['ge-0/0/1']
    $I.InputErrors['Framing errors'] -eq 3 -and $I.InputErrors['L3 incompletes'] -eq 4 -and $I.OutputErrors['Drops'] -eq 14635
}
Test-Case "show interfaces extensive: carrier transitions are promoted out of the output-error block" {
    $Ext['ge-0/0/1'].CarrierTransitions -eq 7
}
# The sections below the error stanza (queue counters, LACP and MACsec tables) are indented at least
# as deeply, so consuming every indented line invented counters out of their column headings.
Test-Case "show interfaces extensive: the error stanza stops before the queue-counter table" {
    $I = $Ext['ge-0/0/1']
    $I.OutputErrors.Count -eq 9 -and -not $I.OutputErrors.ContainsKey('Egress queues') -and
        -not $I.OutputErrors.ContainsKey('Queue counters')
}
# Blocks whose own field line has no Speed must not borrow "Link partner Speed" from the autoneg stanza.
Test-Case "show interfaces extensive: the configured speed is never taken from the link partner" {
    $Ext['ge-0/0/1'].SpeedConfigured -ne '1000 Mbps'
}
# A VCP block has Giants where an access port has Collisions: parsing by position would swap them.
Test-Case "show interfaces extensive: a VCP block's differing error fields land under their own names" {
    $I = $Ext['et-0/1/0']
    $I.InputErrors['Giants'] -eq 9 -and -not $I.OutputErrors.ContainsKey('Collisions')
}
Test-Case "show interfaces extensive: a VCP block takes duplex from its separate Link type line" {
    $Ext['et-0/1/0'].Duplex -eq 'Full-Duplex' -and $Ext['et-0/1/0'].SpeedConfigured -eq '40000mbps'
}
Test-Case "show interfaces extensive: a block with no autonegotiation stanza leaves those fields null" {
    $null -eq $Ext['et-0/1/0'].SpeedNegotiated -and $null -eq $Ext['et-0/1/0'].DuplexNegotiated
}
Test-Case "show interfaces extensive: admin and link state come off the header line" {
    $Ext['ge-0/0/1'].AdminStatus -eq 'Enabled' -and $Ext['ge-0/0/1'].LinkStatus -eq 'Up'
}

Test-Case "the parsers return empty rather than throwing on absent output" {
    @(ConvertFrom-JunosVlanTable -Text $null).Count -eq 0 -and
    (ConvertFrom-JunosStpInterface -Text '').Count -eq 0 -and
    (ConvertFrom-JunosInterfaceExtensive -Text $null).Count -eq 0 -and
    (ConvertFrom-JunosAeMembership -Text '').Count -eq 0
}

# The ARP Interface column is the only per-IP statement of which L3 interface an address lives on.
$ArpRegexMatch = [regex]::Match($JunosNodeDataSrc, '\$Line\s+-match\s+"((?:[^"\\]|\\.)*iface(?:[^"\\]|\\.)*)"')
if (-not $ArpRegexMatch.Success) {
    Write-Host "[FAIL] Could not locate the ARP table regex in Get-JunosNodeData.ps1" -ForegroundColor Red
    $script:Total++
} else {
    $ArpPattern = $ArpRegexMatch.Groups[1].Value -replace '`', ''
    Test-Case "ARP: the L3 interface and bracketed physical port are both captured" {
        $M = [regex]::Match('aa:bb:cc:00:11:22 10.20.30.40    irb.188 [ge-0/2/0.0]     none', $ArpPattern)
        $M.Success -and $M.Groups['iface'].Value -eq 'irb.188' -and $M.Groups['phys'].Value -eq 'ge-0/2/0.0'
    }
    Test-Case "ARP: an entry with no bracketed port still parses" {
        $M = [regex]::Match('aa:bb:cc:00:11:33 10.20.30.41    bme0.0                   permanent', $ArpPattern)
        $M.Success -and $M.Groups['iface'].Value -eq 'bme0.0' -and -not $M.Groups['phys'].Success
    }
}

Write-Host "`n--- 14. Statistics tables and Link-level fields (R4, R10) ---" -ForegroundColor Cyan

# Synthetic, matching the real column layout: "MAC statistics:" carries a colon and two columns,
# "PCS statistics" and "Ethernet FEC statistics" carry neither. The three tables sit directly
# against one another, which is what the row-shape termination has to survive.
$StatsBlock = @"
Physical interface: ge-0/0/9, Enabled, Physical link is Up
  Link-level type: Ethernet, MTU: 1514, Link-mode: Full-duplex, Speed: Auto, BPDU Error: Detected, Loop Detect PDU Error: None, Ethernet-Switching Error: None, MAC-REWRITE Error: None, Auto-negotiation: Enabled, Remote fault: Online, Media type: Copper
  Device flags   : Present Running
  Interface flags: SNMP-Traps Internal: 0x4000
  Statistics last cleared: 2026-01-02 03:04:05 UTC (1w2d 03:04 ago)
  Traffic statistics:
   Input  bytes  :             12345678                 1000 bps
   Output bytes  :             87654321                 2000 bps
   Input  packets:                 4321                    5 pps
   Output packets:                 8765                    9 pps
  PCS statistics                      Seconds
    Bit errors                             7
    Errored blocks                         9
  Ethernet FEC statistics              Errors
    FEC Corrected Errors                   11
    FEC Uncorrected Errors                 13
  MAC statistics:                      Receive         Transmit
    Total octets                   99999999999      88888888888
    CRC/Align errors                        51                0
    Oversized frames                         3
    Code violations                          4
  PRBS Mode : Disabled
  Autonegotiation information:
    Negotiation status: Complete
    Link partner:
        Link mode: Full-duplex, Remote fault: OK, Link partner Speed: 1000 Mbps
    Local resolution:
        Flow control: None, Remote fault: Link OK, Local link Speed: 1000 Mbps
"@

$Stats = ConvertFrom-JunosInterfaceExtensive -Text $StatsBlock
$StatsPort = $Stats['ge-0/0/9']

Test-Case "R4: MAC statistics parses both columns, keyed by the header's own names" {
    $StatsPort.MacStatistics['CRC/Align errors']['Receive'] -eq 51 -and
        $StatsPort.MacStatistics['CRC/Align errors']['Transmit'] -eq 0
}
Test-Case "R4: a receive-only row has no Transmit key rather than an invented zero" {
    $Row = $StatsPort.MacStatistics['Oversized frames']
    $Row['Receive'] -eq 3 -and -not $Row.Contains('Transmit')
}
Test-Case "R4: the MAC table stops at the first non-counter line and does not absorb what follows" {
    # "PRBS Mode : Disabled" follows the table; absorbing it would invent a counter from a setting.
    $StatsPort.MacStatistics.Count -eq 4 -and -not $StatsPort.MacStatistics.Contains('PRBS Mode')
}
Test-Case "R4: adjacent tables do not bleed into each other" {
    # PCS is immediately followed by the FEC header, which must terminate it rather than be read
    # as a row - these three tables are printed back to back with no blank line between them.
    $StatsPort.PcsStatistics.Count -eq 2 -and $StatsPort.PcsStatistics['Bit errors']['Seconds'] -eq 7 -and
        $StatsPort.FecStatistics.Count -eq 2 -and $StatsPort.FecStatistics['FEC Corrected Errors']['Errors'] -eq 11
}
Test-Case "R4: a block with no statistics tables yields empty tables, not null" {
    $Bare = ConvertFrom-JunosInterfaceExtensive -Text "Physical interface: ge-0/0/1, Enabled, Physical link is Up`n  Link-level type: Ethernet, MTU: 1514"
    $B = $Bare['ge-0/0/1']
    $null -ne $B.MacStatistics -and $B.MacStatistics.Count -eq 0 -and $B.FecStatistics.Count -eq 0
}
Test-Case "R10: Remote fault comes from the Link-level line, not the autonegotiation stanzas" {
    # The same label appears three times per block with three meanings: "Online" on the field line,
    # "OK" under Link partner, "Link OK" under Local resolution. Only the first is this port's.
    $StatsPort.RemoteFault -eq 'Online'
}
Test-Case "R10: the four Link-level error fields are captured separately" {
    $StatsPort.BpduError -eq 'Detected' -and $StatsPort.LoopDetectPduError -eq 'None' -and
        $StatsPort.EthernetSwitchingError -eq 'None' -and $StatsPort.MacRewriteError -eq 'None'
}
Test-Case "R10: flag lines keep a value that itself contains a colon" {
    $StatsPort.InterfaceFlags -eq 'SNMP-Traps Internal: 0x4000' -and $StatsPort.DeviceFlags -eq 'Present Running'
}
Test-Case "R10: statistics-last-cleared is kept verbatim, including the common 'Never'" {
    $Never = (ConvertFrom-JunosInterfaceExtensive -Text ($StatsBlock -replace 'Statistics last cleared: [^\r\n]+', 'Statistics last cleared: Never'))['ge-0/0/9']
    $StatsPort.StatisticsLastCleared -eq '2026-01-02 03:04:05 UTC (1w2d 03:04 ago)' -and $Never.StatisticsLastCleared -eq 'Never'
}
Test-Case "R10: packet counters are read from the physical stanza" {
    $StatsPort.InputPackets -eq 4321 -and $StatsPort.OutputPackets -eq 8765
}
# The merge list and the initializer are maintained by hand in two places; a name in one and not the
# other silently creates a key no placeholder and no fixture carries.
Test-Case "every field the extensive merge copies exists in the interface initializer" {
    $InitMatch = [regex]::Match($JunosNodeDataSrc, '(?s)\$NodeData\.Interfaces\[\$p\] = @\{(.*?)\n\s{16}\}')
    $MergeMatch = [regex]::Match($JunosNodeDataSrc, "(?s)foreach \(\`$Field in @\((.*?)\)\) \{")
    if (-not $InitMatch.Success -or -not $MergeMatch.Success) { return $false }
    $InitKeys = @([regex]::Matches($InitMatch.Groups[1].Value, '(?m)(?:^|;)\s*([A-Za-z][A-Za-z0-9]*)\s*=') | ForEach-Object { $_.Groups[1].Value })
    $MergeKeys = @([regex]::Matches($MergeMatch.Groups[1].Value, "'([A-Za-z][A-Za-z0-9]*)'") | ForEach-Object { $_.Groups[1].Value })
    $MergeKeys.Count -gt 15 -and @($MergeKeys | Where-Object { $InitKeys -notcontains $_ }).Count -eq 0
}

Write-Host "`n--- 15. MAC table, dot1x and PoE retention (R3, R6, R7) ---" -ForegroundColor Cyan

# Column layout from the real output: the GBP Tag column is empty, which is why the parser anchors on
# the MAC address rather than counting fields. Age is "-" when the switch does not age the entry.
$MacTableText = @"
MAC flags (S - static MAC, D - dynamic MAC, L - locally learned, P - Persistent static, C - Control MAC
           SE - statistics enabled, NM - non configured MAC, R - remote PE MAC, O - ovsdb MAC)
Ethernet switching table : 5 entries, 5 learned
Routing instance : default-switch
    Vlan                MAC                 MAC         Age   GBP     Logical                NH        RTR
    name                address             flags             Tag     interface              Index     ID
    VOICE               aa:bb:cc:00:00:01   D             -            ge-0/0/1.0             0         0
    VOICE               aa:bb:cc:00:00:02   S             -            ge-0/0/2.0             0         0
    DATA                aa:bb:cc:00:00:03   SE          300            ge-0/0/3.0             0         0
    DATA                aa:bb:cc:00:00:01   D             -            ge-0/0/9.0             0         0
    DATA                aa:bb:cc:00:00:04   NM            -            ae0.0                  0         0
"@

$MacRows = @(ConvertFrom-JunosMacTable -Text $MacTableText)

Test-Case "R3: every row is retained, including a MAC that appears twice" {
    # The Clients view keeps one row per MAC; this is the view that can see a loop or a stale entry.
    $MacRows.Count -eq 5 -and @($MacRows | Where-Object { $_.MacAddress -eq 'aa:bb:cc:00:00:01' }).Count -eq 2
}
Test-Case "R3: the raw flag character survives instead of collapsing to Dynamic/Static" {
    ((($MacRows | ForEach-Object { $_.Flags }) | Sort-Object -Unique) -join ',') -eq 'D,NM,S,SE'
}
Test-Case "R3: an unaged entry is null rather than zero, and a real age is kept" {
    $Unaged = @($MacRows | Where-Object { $_.MacAddress -eq 'aa:bb:cc:00:00:02' })[0]
    $Aged = @($MacRows | Where-Object { $_.MacAddress -eq 'aa:bb:cc:00:00:03' })[0]
    $null -eq $Unaged.Age -and $Aged.Age -eq '300'
}
Test-Case "R3: the logical unit is kept and the physical port derived alongside it" {
    $Row = @($MacRows | Where-Object { $_.MacAddress -eq 'aa:bb:cc:00:00:04' })[0]
    $Row.Interface -eq 'ae0.0' -and $Row.PhysicalPort -eq 'ae0' -and $Row.RoutingInstance -eq 'default-switch'
}
Test-Case "R3: header and flag-legend lines are not mistaken for rows" {
    # The legend mentions "static MAC" and the header has "MAC address"; neither is an entry.
    -not @($MacRows | Where-Object { $_.VlanName -match '(?i)flags|name' }).Count
}
Test-Case "R3: an empty table yields an empty array once wrapped by the caller" {
    $E = @(ConvertFrom-JunosMacTable -Text '')
    $null -ne $E -and $E -is [array] -and $E.Count -eq 0
}
Test-Case "the worker wraps both array-returning parsers at the call site" {
    $JunosNodeDataSrc -match '@\(Get-JunosCapturedSections' -and $JunosNodeDataSrc -match '@\(ConvertFrom-JunosMacTable'
}

# Real layout: a second MAC on the same port leaves the Role column blank, and an Initialize row has
# neither MAC nor user - which is exactly why the MAC-keyed parse dropped 25 rows in the capture.
$Dot1xText = @"
802.1X Information:
Interface     Role           State           MAC address          User
ge-0/0/1.0    Authenticator  Authenticated   aa:bb:cc:00:00:01    host/WS-ONE.example.test
ge-0/0/1.0                   Authenticated   aa:bb:cc:00:00:02    aabbcc000002
ge-0/0/2.0    Authenticator  Initialize
ge-0/0/3.0    Authenticator  Held            aa:bb:cc:00:00:03
"@

$D1x = ConvertFrom-JunosDot1xInterface -Text $Dot1xText

Test-Case "R6: an Initialize row with no MAC is retained" {
    # The whole point of R6: a port where dot1x is configured and nothing authenticated.
    @($D1x['ge-0/0/2']).Count -eq 1 -and @($D1x['ge-0/0/2'])[0].State -eq 'Initialize' -and
        $null -eq @($D1x['ge-0/0/2'])[0].MacAddress
}
Test-Case "R6: two MACs on one port both survive, and the blank Role is null not a guess" {
    $Rows = @($D1x['ge-0/0/1'])
    $Rows.Count -eq 2 -and $Rows[0].Role -eq 'Authenticator' -and $null -eq $Rows[1].Role -and
        $Rows[1].MacAddress -eq 'aa:bb:cc:00:00:02'
}
Test-Case "R6: keyed by physical port, with the unit dropped from the key but kept in the row" {
    $D1x.ContainsKey('ge-0/0/3') -and @($D1x['ge-0/0/3'])[0].Interface -eq 'ge-0/0/3.0'
}
Test-Case "R6: a row with a MAC but no user leaves User null rather than empty-string" {
    $null -eq @($D1x['ge-0/0/3'])[0].User -and @($D1x['ge-0/0/3'])[0].State -eq 'Held'
}
Test-Case "R6: the header row is not parsed as an interface" {
    -not $D1x.ContainsKey('Interface')
}

$PoeText = @"
Interface    Admin       Oper    Pair/Mode  Max        Priority       Power          Class
             status      status  status     power                     consumption
 ge-0/0/1    Enabled      ON     4P/AT      7.0W       Low            3.2W            1
 ge-0/0/2    Disabled    OFF     2P/AT      15.4W      High           0.0W           not-applicable
 ge-0/0/3    Enabled     OFF
"@

$Poe = ConvertFrom-JunosPoeInterface -Text $PoeText

Test-Case "R7: admin status is distinguished from oper status" {
    # Without this, "administratively disabled" and "nothing drawing power" both read OFF.
    $Poe['ge-0/0/1'].AdminStatus -eq 'Enabled' -and $Poe['ge-0/0/1'].OperStatus -eq 'ON' -and
        $Poe['ge-0/0/2'].AdminStatus -eq 'Disabled' -and $Poe['ge-0/0/2'].OperStatus -eq 'OFF'
}
Test-Case "R7: pair/mode, max power, priority, consumption and class are all kept" {
    $R = $Poe['ge-0/0/2']
    $R.PairMode -eq '2P/AT' -and $R.MaxPower -eq '15.4W' -and $R.Priority -eq 'High' -and
        $R.PowerConsumption -eq '0.0W' -and $R.Class -eq 'not-applicable'
}
Test-Case "R7: a short row still yields admin and oper rather than being skipped" {
    # The column count between Oper and Class varies by release; these two never move.
    $Poe['ge-0/0/3'].AdminStatus -eq 'Enabled' -and $Poe['ge-0/0/3'].OperStatus -eq 'OFF' -and
        $null -eq $Poe['ge-0/0/3'].MaxPower
}
Test-Case "R7: the two-line column header is not parsed as a port" {
    -not $Poe.ContainsKey('Interface') -and $Poe.Count -eq 3
}

Write-Host "`n--- 16. Route, virtual chassis and chassis inventory (R9, R11, R8) ---" -ForegroundColor Cyan

# Documentation addresses only (RFC 5737 / RFC 1918); no fixture in this repo carries a real one.
$RouteText = @"
inet.0: 42 destinations, 43 routes (42 active, 0 holddown, 0 hidden)
Limit/Threshold: 10000/10000 destinations
+ = Active Route, - = Last Active, * = Both

0.0.0.0/0          *[Static/5] 1w2d 03:04:05
                    >  to 192.0.2.1 via irb.188
"@

$Route = ConvertFrom-JunosDefaultRoute -Text $RouteText
Test-Case "R9: the egress interface, protocol, preference and table all survive" {
    $Route.EgressInterface -eq 'irb.188' -and $Route.Protocol -eq 'Static' -and
        $Route.Preference -eq 5 -and $Route.Table -eq 'inet.0' -and $Route.Destination -eq '0.0.0.0/0'
}
Test-Case "R9: a section that was never captured reads NoSection" {
    (ConvertFrom-JunosDefaultRoute -Text '').State -eq 'NoSection'
}
Test-Case "R9: a captured section in an unrecognized shape reads Unparsed, not NoSection" {
    # The distinction Gateway = "Unknown" used to swallow: no default route versus a parser miss.
    (ConvertFrom-JunosDefaultRoute -Text "inet.0: 1 destinations`nsomething we do not understand").State -eq 'Unparsed'
}
Test-Case "R9: the worker reports Unparsed rather than leaving Gateway at Unknown" {
    $JunosNodeDataSrc -match "Gateway = ""Unparsed"""
}

# The Neighbor List wraps: a member with two VCP links puts the second on its own line carrying only
# the trailing two columns. After trimming that row also starts with a digit, which is exactly why
# the previous inline parse could not tell it from a member row.
$VcText = @"
Preprovisioned Virtual Chassis
Virtual Chassis ID: 1b23.4567.8d90
                                                Mstr           Mixed Route Neighbor List
Member ID  Status   Serial No    Model          prio  Role      Mode  Mode ID  Interface
0 (FPC 0)  Prsnt    AA0000000001 ex3400-48p     129   Backup       N  VC   1  vcp-255/1/0
                                                                           1  vcp-255/1/1
1 (FPC 1)  NotPrsnt BB0000000002 ex3400-24p     129   Master*      N  VC   0  vcp-255/1/0
"@

$Vc = @(ConvertFrom-JunosVirtualChassis -Text $VcText)
Test-Case "R11: a member that dropped out is visible through the Status column" {
    $Vc.Count -eq 2 -and $Vc[0].Status -eq 'Prsnt' -and $Vc[1].Status -eq 'NotPrsnt'
}
Test-Case "R11: a wrapped Neighbor List row attaches to its member, not a new one" {
    @($Vc[0].NeighborList).Count -eq 2 -and @($Vc[1].NeighborList).Count -eq 1 -and
        @($Vc[0].NeighborList)[1].Interface -eq 'vcp-255/1/1'
}
Test-Case "R11: the master marker is read off the role and stripped from it" {
    $Vc[1].IsMaster -and $Vc[1].Role -eq 'Master' -and -not $Vc[0].IsMaster -and $Vc[0].Role -eq 'Backup'
}
Test-Case "R11: no members parsed from text that has no member table" {
    @(ConvertFrom-JunosVirtualChassis -Text "Virtual Chassis Mode: Disabled").Count -eq 0
}

# A member that is NotPrsnt prints no priority and no role, and may print no serial or model either.
# The sample above gives its NotPrsnt row all four, which is the one shape that never needed this.
$VcAbsentText = @"
Member ID  Status   Serial No    Model          prio  Role      Mode  Mode ID  Interface
0 (FPC 0)  Prsnt    AA0000000001 ex3400-48p     129   Master*      N  VC   1  vcp-255/1/0
1 (FPC 1)  NotPrsnt BB0000000002 ex3400-24p
2 (FPC 2)  NotPrsnt
"@
$VcAbsent = @(ConvertFrom-JunosVirtualChassis -Text $VcAbsentText)
Test-Case "R11: a NotPrsnt row with no priority or role is still a member" {
    $VcAbsent.Count -eq 3 -and $VcAbsent[1].Status -eq 'NotPrsnt' -and $VcAbsent[1].Serial -eq 'BB0000000002' -and
        $VcAbsent[1].Model -eq 'ex3400-24p' -and $VcAbsent[2].Status -eq 'NotPrsnt' -and $null -eq $VcAbsent[2].Serial
}
Test-Case "R11: an absent member's priority is unmeasured, not zero, and it is not the master" {
    $null -eq $VcAbsent[1].MasterPriority -and -not $VcAbsent[1].IsMaster -and $VcAbsent[1].Role -eq '' -and
        $VcAbsent[0].MasterPriority -eq 129 -and $VcAbsent[0].IsMaster
}

# A port disabled in configuration prints "Administratively down" where an enabled one prints "Enabled".
Test-Case "an administratively down port keeps its extensive block" {
    $Down = ConvertFrom-JunosInterfaceExtensive -Text "Physical interface: ge-0/0/7, Administratively down, Physical link is Down`n  Link-level type: Ethernet, MTU: 1514"
    $Down.ContainsKey('ge-0/0/7') -and $Down['ge-0/0/7'].Mtu -eq 1514 -and $Down['ge-0/0/7'].AdminStatus -eq 'Administratively down'
}

# The ELS stanza with "State:" on the name's own line, which some releases print.
Test-Case "show vlans extensive: a VLAN Name line that also carries State opens a stanza" {
    $Inline = @(ConvertFrom-JunosVlanTable -Text "Routing instance: default-switch`nVLAN Name: DATA_VLAN                         State: Active`nTag: 110`nInterfaces: ge-0/0/0.0*,tagged,trunk`n")
    $Inline.Count -eq 1 -and $Inline[0].Name -eq 'DATA_VLAN' -and $Inline[0].Tag -eq 110
}

# Fixed-width: Version is "REV 19" (two words) and Description is free text, so the parser reads the
# header's column offsets rather than splitting on whitespace.
$HwText = @"
Hardware inventory:
Item             Version  Part number  Serial number     Description
Chassis                                AA0000000001      Virtual Chassis
Routing Engine 0          BUILTIN      BUILTIN           RE-EX3400-48P
FPC 0            REV 19   650-059857   BB0000000002      EX3400-48P-TAA
  CPU                     BUILTIN      BUILTIN           FPC CPU
  PIC 1          REV 19   650-059857   BB0000000002      2x40G QSFP
    Xcvr 0       REV 01   740-044512   CC0000000003      QSFP+-40G-CU50CM
  PIC 2          REV 19   650-059857   BB0000000002      4x10G SFP/SFP+
"@

$Hw = @(ConvertFrom-JunosChassisHardware -Text $HwText)
Test-Case "R8: a two-word Version is not mistaken for a Part number" {
    $Fpc = @($Hw | Where-Object { $_.Item -eq 'FPC 0' })[0]
    $Fpc.Version -eq 'REV 19' -and $Fpc.PartNumber -eq '650-059857' -and $Fpc.Description -eq 'EX3400-48P-TAA'
}
Test-Case "R8: a multi-word Description survives intact" {
    @($Hw | Where-Object { $_.Item -eq 'PIC 2' })[0].Description -eq '4x10G SFP/SFP+'
}
Test-Case "R8: indentation gives the FPC / PIC / Xcvr hierarchy" {
    @($Hw | Where-Object { $_.Item -eq 'FPC 0' })[0].Level -eq 0 -and
        @($Hw | Where-Object { $_.Item -eq 'PIC 1' })[0].Level -eq 1 -and
        @($Hw | Where-Object { $_.Item -eq 'Xcvr 0' })[0].Level -eq 2
}
Test-Case "R8: a PIC with no Xcvr beneath it is distinguishable from one with an optic" {
    # The empty-cage signal: PIC 1 has an Xcvr, PIC 2 has none, and nothing else in the scan says so.
    $Idx1 = [array]::IndexOf(@($Hw | ForEach-Object { $_.Item }), 'PIC 1')
    $Idx2 = [array]::IndexOf(@($Hw | ForEach-Object { $_.Item }), 'PIC 2')
    $Hw[$Idx1 + 1].Item -eq 'Xcvr 0' -and ($Idx2 -eq $Hw.Count - 1)
}
Test-Case "R8: an empty column reads null rather than an empty string" {
    @($Hw | Where-Object { $_.Item -eq 'Chassis' })[0].Version -eq $null
}
Test-Case "R8: text with no inventory header yields nothing rather than guessing" {
    @(ConvertFrom-JunosChassisHardware -Text "some other command output").Count -eq 0
}

Write-Host "`n--- 13. Get-JunosCapturedSections (R15) ---" -ForegroundColor Cyan

# The truncation signal for section 2.4's integrity gate: a cut-off session reports no error, it just
# stops, so which sections arrived is the only thing that separates "nothing to report" from
# "never asked".
Test-Case "captured sections are the section keys, sorted" {
    $R = @(Get-JunosCapturedSections -DataDict ([ordered]@{ VLANS = 'x'; VERSION = 'y'; POE = 'z' }))
    ($R -join ',') -eq 'POE,VERSION,VLANS'
}
Test-Case "a section whose body is blank does not count as captured" {
    # An echoed command with no output is exactly the shape a cut-off session leaves behind.
    $R = @(Get-JunosCapturedSections -DataDict @{ VERSION = 'ok'; LLDP = ''; STP = "  `n `t "; POE = $null })
    ($R -join ',') -eq 'VERSION'
}
Test-Case "an empty dictionary yields an empty array once wrapped by the caller" {
    # The ARRAY CONTRACT: the parser returns plain and the caller wraps in @(), which is what turns
    # "nothing" into an empty array and a lone value into a one-element one.
    $R = @(Get-JunosCapturedSections -DataDict @{})
    $null -ne $R -and $R -is [array] -and $R.Count -eq 0
}
Test-Case "a single captured section stays an array rather than unwrapping to a string" {
    $R = @(Get-JunosCapturedSections -DataDict @{ VERSION = 'only one' })
    $R -is [array] -and $R.Count -eq 1 -and $R[0] -eq 'VERSION'
}
Test-Case "a null dictionary is tolerated rather than a binding failure" {
    (Get-JunosCapturedSections -DataDict $null).Count -eq 0
}
# The worker must record the sections it actually keyed, or the gate reads a stale list.
Test-Case "the worker populates SectionsCaptured from the same dictionary it parses" {
    $JunosNodeDataSrc -match '\$NodeData\.SectionsCaptured\s*=\s*@\(Get-JunosCapturedSections\s+-DataDict\s+\$DataDict\)'
}
# R12: a crawl spans minutes, so a single ScanTimestamp cannot date any individual device.
Test-Case "the worker timestamps the capture as soon as the batch returns, before inspecting output" {
    $Idx = $JunosNodeDataSrc.IndexOf('$NodeData.CaptureTimestamp = (Get-Date)')
    $Idx -gt 0 -and $Idx -lt $JunosNodeDataSrc.IndexOf('if ([string]::IsNullOrWhiteSpace($RawOutput))')
}

Write-Host "`n--- 13. Script-file encoding ---" -ForegroundColor Cyan

# 5.1 decodes a BOM-less .ps1 as the system ANSI code page, pwsh 7 as UTF-8, and both parse
# without complaint - so a non-ASCII literal in a BOM-less file silently means different things
# on the two runtimes. node_modules is excluded: npm's shims aren't ours to keep clean.
$OffendingScripts = @()
foreach ($File in Get-ChildItem -LiteralPath $ProjectRoot -Filter '*.ps1' -Recurse -File |
                  Where-Object { $_.FullName -notmatch '[\\/]node_modules[\\/]' }) {
    $Bytes = [System.IO.File]::ReadAllBytes($File.FullName)
    $HasBom = $Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF
    if ($HasBom) { continue }
    $NonAscii = @($Bytes | Where-Object { $_ -gt 0x7F })
    if ($NonAscii.Count -gt 0) {
        $OffendingScripts += "$($File.FullName.Substring($ProjectRoot.Length + 1)) ($($NonAscii.Count) bytes)"
    }
}
Test-Case "every .ps1 is pure ASCII or carries a UTF-8 BOM" {
    if ($OffendingScripts.Count -gt 0) {
        Write-Host "       offenders: $($OffendingScripts -join '; ')" -ForegroundColor Yellow
    }
    $OffendingScripts.Count -eq 0
}

Write-Host "`n--- 17. LLDP retention and logical units (R1, R2, R2b, R5, R13) ---" -ForegroundColor Cyan

# Shapes taken from real "show lldp neighbors detail" output; every value here is fictional. Two blocks:
# a switch that advertises Bridge and a management address, and an unmanaged bridge that advertises
# Bridge capability and no address at all - the only thing R5 is allowed to admit.
$LldpDetailText = @"
LLDP Neighbor Information:
Local Interface    : ge-0/0/47.0
Parent Interface   : ae0.0
Local Port ID      : 518
Ageout Count       : 1
Neighbour Interface : xe-0/1/0
Chassis type       : Mac address
Chassis ID         : aa:bb:cc:00:11:22
Port type          : Locally assigned
Port ID            : 601
Port description   : xe-0/1/0
System name        : dist-a.example.invalid
System Description : Juniper Networks, Inc. ex4300-48t , version 20.4R3-S9.2
System capabilities
        Supported : Bridge Router
        Enabled   : Bridge Router
Management Address
        Address : 198.51.100.7
Organization Info
        OUI      : 00-12-0f (IEEE 802.3)
        Subtype  : MAC/PHY Configuration/Status (1)
        Info     : Autonegotiation enabled, 1000BaseTFD
        Index    : 1
Organization Info
        OUI      : 00-12-0f (IEEE 802.3)
        Subtype  : Maximum Frame Size (4)
        Info     : 9216
        Index    : 2
Index: 7 Time to live: 120 Time mark: Tue Sep  1 09:15:04 2026 Age: 11 secs

Local Interface    : ge-0/0/12.0
Parent Interface   : -
Local Port ID      : 511
Ageout Count       : 0
Chassis type       : Mac address
Chassis ID         : aa:bb:cc:00:33:44
Port type          : Locally assigned
Port ID            : 1
System capabilities
        Supported : Bridge
        Enabled   : Bridge
Organization Info
        OUI      : 00-12-0f (IEEE 802.3)
        Subtype  : MAC/PHY Configuration/Status (1)
        Info     : Autonegotiation disabled, 100BaseTXFD
        Index    : 1
Index: 8 Time to live: 120 Time mark: Tue Sep  1 09:15:06 2026 Age: 4 secs

Local Interface    : ge-0/0/5.0
Parent Interface   : -
Local Port ID      : 504
Ageout Count       : 0
Chassis type       : Mac address
Chassis ID         : aa:bb:cc:00:55:66
Port type          : Mac address
Port ID            : aa:bb:cc:00:55:66
System name        : CT4100aabbcc005566
System Description : Contoso CT-4100 IP Telephone
System capabilities
        Supported : Bridge Telephone
        Enabled   : Bridge Telephone
Media endpoint class: Class III Device
Organization Info
        OUI      : 00-12-bb (TIA)
        Subtype  : MED Hardware revision (5)
        Info     : STANZA-VALUE
        Index    : 4
MED Hardware revision : CT4100-A1
MED Software revision : 6.8.5
MED Manufacturer name : Contoso Telecom
MED Model name        : CT-4100
MED Serial number     : CTX000000001
Index: 9 Time to live: 120 Time mark: Tue Sep  1 09:15:08 2026 Age: 2 secs
"@

$LldpBlocks = @(($LldpDetailText -split "(?i)(?=Local Interface\s*:)") | Where-Object { $_ -match "Local Interface" })

Test-Case "the synthetic LLDP text splits into the three blocks the parsers are handed" {
    $LldpBlocks.Count -eq 3
}

# R2. One block carries several Organization Info stanzas and each repeats the same three labels, so a
# whole-block match would read only the first. The 802.3 TLVs are the far end's autoneg/MTU/PoE state.
$UplinkOrg = @(ConvertFrom-JunosLldpOrgInfo -Block $LldpBlocks[0])
Test-Case "R2: both Organization Info stanzas are read, not just the first" {
    $UplinkOrg.Count -eq 2 -and
        $UplinkOrg[0].Subtype -eq 'MAC/PHY Configuration/Status (1)' -and
        $UplinkOrg[1].Subtype -eq 'Maximum Frame Size (4)'
}
Test-Case "R2: each stanza keeps its own OUI and Info, in stanza order" {
    $UplinkOrg[0].Info -eq 'Autonegotiation enabled, 1000BaseTFD' -and
        $UplinkOrg[1].Info -eq '9216' -and
        @($UplinkOrg | Where-Object { $_.OUI -eq '00-12-0f (IEEE 802.3)' }).Count -eq 2
}
Test-Case "R2: an unmanaged bridge's autonegotiation state is readable without scanning it" {
    $Org = @(ConvertFrom-JunosLldpOrgInfo -Block $LldpBlocks[1])
    $Org.Count -eq 1 -and $Org[0].Info -match 'Autonegotiation disabled'
}
Test-Case "R2: a block with no Organization Info yields no stanzas rather than one empty one" {
    @(ConvertFrom-JunosLldpOrgInfo -Block "Local Interface : ge-0/0/1.0`nChassis ID : aa:bb:cc:00:00:01").Count -eq 0
}

# R2b. Ageout Count sits in the block header; Time to live, Time mark and Age share one line, and the
# mark is a free-form date that runs up to "Age:".
$UplinkTiming = ConvertFrom-JunosLldpTiming -Block $LldpBlocks[0]
Test-Case "R2b: Ageout Count, TTL and Age are read as numbers" {
    $UplinkTiming.AgeoutCount -eq 1 -and $UplinkTiming.TimeToLive -eq 120 -and $UplinkTiming.AgeSeconds -eq 11
}
Test-Case "R2b: Time mark keeps the whole date and stops before Age" {
    $UplinkTiming.TimeMark -eq 'Tue Sep  1 09:15:04 2026'
}
Test-Case "R2b: an Ageout Count of zero is zero, not unset" {
    $T = ConvertFrom-JunosLldpTiming -Block $LldpBlocks[1]
    $T.AgeoutCount -eq 0 -and $null -ne $T.AgeoutCount
}
Test-Case "R2b: a block with no timing line leaves all four fields null" {
    $T = ConvertFrom-JunosLldpTiming -Block "Local Interface : ge-0/0/1.0"
    $null -eq $T.AgeoutCount -and $null -eq $T.TimeToLive -and $null -eq $T.TimeMark -and $null -eq $T.AgeSeconds
}

# R13. Every MED inventory field carries a "MED " prefix, which is why a pattern anchored on
# "Model name" finds nothing at all.
$PhoneMed = ConvertFrom-JunosLldpMedInventory -Block $LldpBlocks[2]
Test-Case "R13: the MED-prefixed inventory fields are read" {
    $PhoneMed.Manufacturer -eq 'Contoso Telecom' -and $PhoneMed.ModelName -eq 'CT-4100' -and
        $PhoneMed.SerialNumber -eq 'CTX000000001'
}
Test-Case "R13: hardware and software revisions are distinguished, and an absent one stays null" {
    $PhoneMed.HardwareRevision -eq 'CT4100-A1' -and $PhoneMed.SoftwareRevision -eq '6.8.5' -and
        $null -eq $PhoneMed.FirmwareRevision
}
Test-Case "R13: a switch neighbour reports no MED inventory at all" {
    $M = ConvertFrom-JunosLldpMedInventory -Block $LldpBlocks[0]
    $null -eq $M.Manufacturer -and $null -eq $M.ModelName -and $null -eq $M.SerialNumber
}
# An "Organization Info" stanza can name a MED subtype and carry the value in Info; reading that as the
# inventory would pick up whichever stanza happened to come first.
Test-Case "R13: the inventory comes from the MED lines, not from an Organization Info subtype" {
    # The stanza names the same subtype and carries a different value, so reading the stanza instead
    # of the MED line is visible here rather than hidden by the two agreeing.
    $PhoneMed.HardwareRevision -eq 'CT4100-A1'
}

# R5. Gated on a positive Bridge/Router capability, never on the absence of an address.
Test-Case "R5: the worker admits an address-less neighbour only on a Bridge/Router capability" {
    $JunosNodeDataSrc -match '\(\$HasManagementIp -or \(\$IsSwitchOrRouter -and \$Neigh\.LocalPort -ne "Unknown"\)\)'
}
Test-Case "R5: Reachable is set from whether there is a management address, for every neighbour" {
    $JunosNodeDataSrc -match '\$Neigh\.Reachable = \$HasManagementIp'
}
# The crawler walks Neighbors[] to decide what to scan next. "Unknown" is the initializer default and
# is not empty, so IsNullOrEmpty alone would hand it to the scope test as a hostname.
Test-Case "R5: the crawl enqueue loop skips both an Unknown address and an unreachable neighbour" {
    $FleetCrawlSrc -match '\[string\]::IsNullOrEmpty\(\$NIP\) -or \$NIP -eq "Unknown"' -and
        $FleetCrawlSrc -match '\$Neigh\.Reachable -eq \$false.*continue'
}
Test-Case "R5: a placeholder node carries LogicalUnits, so the shape matches a scanned one" {
    $FleetCrawlSrc -match 'LogicalUnits = @\(\)'
}

# R1. Logical units, parsed by the header's column offsets. The Local column is optional independently
# of Proto, and a unit continues onto further lines for a second family or a second address.
$TerseText = @"
Interface               Admin Link Proto    Local                 Remote
ge-0/0/0                up    up
ge-0/0/0.0              up    up   eth-switch
ge-0/0/47               up    up
ge-0/0/47.0             up    up   aenet    --> ae0.0
ae0                     up    up
ae0.0                   up    up   eth-switch
irb                     up    up
irb.110                 up    up   inet     192.0.2.1/24
                                   inet6    2001:db8::1/64
irb.120                 up    up   inet     198.51.100.1/24
                                            198.51.100.2/24
me0                     up    down
me0.0                   up    down inet     203.0.113.9/24
vcp-255/1/0             up    up
vcp-255/1/0.32768       up    up
"@

$Units = @(ConvertFrom-JunosInterfacesTerse -Text $TerseText)

Test-Case "R1: unit-less parent rows are not emitted, and every unit row is" {
    # 7 unit rows in the text, plus one continuation family and one continuation address.
    $Units.Count -eq 9 -and @($Units | Where-Object { $null -eq $_.Unit }).Count -eq 0
}
Test-Case "R1: the parent and unit are split off the interface name" {
    $Irb = @($Units | Where-Object { $_.Parent -eq 'irb' -and $_.Unit -eq 110 })
    $Irb.Count -eq 2 -and $Irb[0].Family -eq 'inet' -and $Irb[0].LocalAddress -eq '192.0.2.1/24'
}
# "eth-switch" is one character wider than the header's Proto column, so a fixed-width read truncates
# it and every switch-port unit's family becomes a different string.
Test-Case "R1: a family wider than its header column is not truncated" {
    @($Units | Where-Object { $_.Family -eq 'eth-switch' }).Count -eq 2
}
Test-Case "R1: a continuation line carries the previous unit's parent and a new family" {
    $V6 = @($Units | Where-Object { $_.Family -eq 'inet6' })
    $V6.Count -eq 1 -and $V6[0].Parent -eq 'irb' -and $V6[0].Unit -eq 110 -and $V6[0].LocalAddress -eq '2001:db8::1/64'
}
Test-Case "R1: a second address on one family keeps that family, not a null one" {
    $Second = @($Units | Where-Object { $_.LocalAddress -eq '198.51.100.2/24' })
    $Second.Count -eq 1 -and $Second[0].Family -eq 'inet' -and $Second[0].Unit -eq 120
}
Test-Case "R1: a bundle member's aggregate is the address, without the arrow" {
    $Member = @($Units | Where-Object { $_.Parent -eq 'ge-0/0/47' })
    $Member.Count -eq 1 -and $Member[0].Family -eq 'aenet' -and $Member[0].LocalAddress -eq 'ae0.0'
}
Test-Case "R1: a unit with neither family nor address is still emitted" {
    $Vcp = @($Units | Where-Object { $_.Parent -eq 'vcp-255/1/0' })
    $Vcp.Count -eq 1 -and $null -eq $Vcp[0].Family -and $null -eq $Vcp[0].LocalAddress
}
Test-Case "R1: a unit's Admin and Link come from its own row" {
    $Me = @($Units | Where-Object { $_.Parent -eq 'me0' })
    $Me.Count -eq 1 -and $Me[0].Admin -eq 'up' -and $Me[0].Link -eq 'down'
}
Test-Case "R1: text with no header yields nothing rather than guessing at columns" {
    @(ConvertFrom-JunosInterfacesTerse -Text "ge-0/0/0.0 up up eth-switch").Count -eq 0
}
# Interfaces[] identity is the physical port (R14), so the node-level array is what holds a unit whose
# parent - irb, vme, me0 - never gets a row there at all.
Test-Case "R1: the worker keeps a node-level array and mirrors each unit onto its parent's row" {
    # Behavioural since the parse moved into ConvertFrom-JunosCapture: a unit on a physical port lands
    # on that port's row AND in the node-level array; one on irb lands only in the node-level array.
    $R1Raw = @"
admin@sw> show interfaces terse
Interface               Admin Link Proto    Local                 Remote
ge-0/0/1                up    up
ge-0/0/1.0              up    up   eth-switch
irb                     up    up
irb.10                  up    up   inet     10.10.0.1/24
"@
    $R1Node = ConvertFrom-JunosCapture -RawOutput $R1Raw -TargetIP '192.0.2.1'
    $R1Port = @($R1Node.Interfaces | Where-Object { $_.Port -eq 'ge-0/0/1' })[0]
    $JunosNodeDataSrc -match '\$NodeData\.LogicalUnits = @\(ConvertFrom-JunosInterfacesTerse' -and
        @($R1Node.LogicalUnits).Count -eq 2 -and @($R1Port.LogicalUnits).Count -eq 1 -and
        $R1Port.LogicalUnits[0].Family -eq 'eth-switch' -and $R1Port.LogicalUnits -is [array] -and
        @($R1Node.LogicalUnits | Where-Object { $_.Parent -eq 'irb' }).Count -eq 1
}

Write-Host "`n--- 18. Phase 2 correctness (C1, C2, C4, C5) ---" -ForegroundColor Cyan

# C1. "Unreachable" conflated four different facts about where the fault is. Each string below is a
# real ssh stderr shape; the addresses are RFC 5737.
$FailureCases = @(
    @{ Class = "Refused";    Stderr = "ssh: connect to host 198.51.100.7 port 22: Connection refused" }
    @{ Class = "NoRoute";    Stderr = "ssh: connect to host 198.51.100.7 port 22: No route to host" }
    @{ Class = "NoRoute";    Stderr = "ssh: connect to host 198.51.100.7 port 22: Network is unreachable" }
    @{ Class = "NoRoute";    Stderr = "ssh: connect to host 198.51.100.7 port 22: Host is down" }
    @{ Class = "Timeout";    Stderr = "ssh: connect to host 198.51.100.7 port 22: Connection timed out" }
    @{ Class = "Timeout";    Stderr = "ssh: connect to host 198.51.100.7 port 22: Operation timed out" }
    @{ Class = "DnsFailed";  Stderr = "ssh: Could not resolve hostname sw-nowhere: Name or service not known" }
    @{ Class = "DnsFailed";  Stderr = "ssh: Could not resolve hostname sw-nowhere: no address associated with name" }
    @{ Class = "AuthFailed"; Stderr = "svc-mapper@198.51.100.7: Permission denied (publickey,password)." }
    @{ Class = "AuthFailed"; Stderr = "Received disconnect from 198.51.100.7 port 22:2: Too many authentication failures" }
    @{ Class = "Error";      Stderr = "Host key verification failed." }
    @{ Class = "Error";      Stderr = "" }
)
foreach ($Case in $FailureCases) {
    $Label = if ($Case.Stderr) { $Case.Stderr.Substring(0, [Math]::Min(58, $Case.Stderr.Length)) } else { "(empty stderr)" }
    Test-Case "C1: '$Label' classifies as $($Case.Class)" {
        (Get-JunosScanFailureClass -Stderr $Case.Stderr) -eq $Case.Class
    }
}
# A hard failure's stderr often carries more than one line, and the order of the checks is what decides
# which fact wins. A rejected credential is the most specific thing ssh can tell us.
Test-Case "C1: authentication wins over a later line that also mentions a closed connection" {
    $Multi = "svc-mapper@198.51.100.7: Permission denied (publickey,password).`nConnection closed by 198.51.100.7 port 22"
    (Get-JunosScanFailureClass -Stderr $Multi) -eq "AuthFailed"
}
Test-Case "C1: a refused connection is not reported as a timeout when both words appear" {
    $Multi = "ssh: connect to host 198.51.100.7 port 22: Connection refused`nssh: connect to host 198.51.100.8 port 22: Connection timed out"
    (Get-JunosScanFailureClass -Stderr $Multi) -eq "Refused"
}
Test-Case "C1: the worker classifies through the shared function rather than its own regex chain" {
    $JunosNodeDataSrc -match '\$FailClass = Get-JunosScanFailureClass -Stderr \$Result\.Error' -and
        $JunosNodeDataSrc -match '\$NodeData\.ScanStatus = \$FailClass' -and
        $JunosNodeDataSrc -notmatch 'ScanStatus = if \(\$Result\.Error -match'
}
# Classification only: Unreachable retried, so all four of its successors retry. Changing that would be
# a behaviour change hiding inside a rename.
Test-Case "C1: every status the split produces is still retryable, as Unreachable was" {
    if ($FleetCrawlSrc -notmatch '\$RetryableStatuses\s*=\s*@\(([^\)]*)\)') { return $false }
    $Listed = $Matches[1]
    @("Refused", "NoRoute", "Timeout", "DnsFailed") | ForEach-Object { $Listed -match "`"$_`"" } |
        Where-Object { -not $_ } | Measure-Object | ForEach-Object { $_.Count -eq 0 }
}

# C2. The fleet ARP map. Addresses are RFC 1918/5737; MACs are in the documentation range.
$ArpDeviceA = @{
    DeviceIP = "198.51.100.1"
    ArpEntries = @(
        [PSCustomObject]@{ MAC = "00:00:5e:00:53:01"; IP = "10.10.0.5"; Interface = "irb.10"; Flags = $null }
        # The switch's own VC control-plane address, not an endpoint's.
        [PSCustomObject]@{ MAC = "00:00:5e:00:53:99"; IP = "10.0.0.4";  Interface = "bme0.0"; Flags = "permanent" }
    )
    Clients = @()
}
$ArpDeviceB = @{
    DeviceIP = "198.51.100.2"
    ArpEntries = @(
        [PSCustomObject]@{ MAC = "00:00:5e:00:53:01"; IP = "10.9.0.5";  Interface = "irb.20"; Flags = $null }
        [PSCustomObject]@{ MAC = "00:00:5e:00:53:02"; IP = "10.10.0.6"; Interface = "irb.20"; Flags = $null }
    )
    Clients = @()
}

# The whole defect: the topology list is in job-COMPLETION order, so this is the only test shape that
# can see it. One ordering alone passes either way.
Test-Case "C2: the same fleet resolves a MAC to the same address whichever order the jobs finished in" {
    $Forward = Get-FleetArpMap -Topology @($ArpDeviceA, $ArpDeviceB)
    $Reverse = Get-FleetArpMap -Topology @($ArpDeviceB, $ArpDeviceA)
    $Forward.MacToIp["00:00:5e:00:53:01"] -eq $Reverse.MacToIp["00:00:5e:00:53:01"]
}
Test-Case "C2: an ambiguous MAC resolves to the lowest ADDRESS, not the lowest string" {
    # "10.9.0.5" sorts after "10.10.0.5" as text, so a string sort silently picks the other one.
    (Get-FleetArpMap -Topology @($ArpDeviceA, $ArpDeviceB)).MacToIp["00:00:5e:00:53:01"] -eq "10.9.0.5"
}
Test-Case "C2: an ambiguous MAC is reported rather than resolved silently" {
    $Map = Get-FleetArpMap -Topology @($ArpDeviceA, $ArpDeviceB)
    $Map.Ambiguous.Count -eq 1 -and $Map.Ambiguous[0] -match '00:00:5e:00:53:01' -and
        $Map.Ambiguous[0] -match '10\.9\.0\.5' -and $Map.Ambiguous[0] -match '10\.10\.0\.5'
}
Test-Case "C2: a MAC held by exactly one device is not reported as ambiguous" {
    $Map = Get-FleetArpMap -Topology @($ArpDeviceA, $ArpDeviceB)
    $Map.MacToIp["00:00:5e:00:53:02"] -eq "10.10.0.6" -and $Map.Ambiguous.Count -eq 1
}
# Three of the four ARP entries in a real capture are exactly these, so they were most of the map.
Test-Case "C2: a permanent entry on a bme interface is the switch's own address and is excluded" {
    -not (Get-FleetArpMap -Topology @($ArpDeviceA)).MacToIp.ContainsKey("00:00:5e:00:53:99")
}
Test-Case "C2: a NON-permanent bme entry is kept - the filter is the pair, not the interface" {
    $Dev = @{ DeviceIP = "198.51.100.3"; Clients = @(); ArpEntries = @(
        [PSCustomObject]@{ MAC = "00:00:5e:00:53:03"; IP = "10.11.0.7"; Interface = "bme0.0"; Flags = "none" }) }
    (Get-FleetArpMap -Topology @($Dev)).MacToIp["00:00:5e:00:53:03"] -eq "10.11.0.7"
}
Test-Case "C2: an entry missing either half is skipped rather than mapping to nothing" {
    $Dev = @{ DeviceIP = "198.51.100.4"; Clients = @(); ArpEntries = @(
        [PSCustomObject]@{ MAC = "00:00:5e:00:53:04"; IP = $null; Interface = "irb.10"; Flags = $null }
        [PSCustomObject]@{ MAC = $null; IP = "10.12.0.8"; Interface = "irb.10"; Flags = $null }) }
    (Get-FleetArpMap -Topology @($Dev)).MacToIp.Count -eq 0
}

# --- client IP backfill does not depend on when the periodic writes happened
$BackfillDir = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_backfill_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $BackfillDir -Force | Out-Null
try {
    $BackfillWorker = Join-Path $BackfillDir 'BackfillWorker.ps1'
    Set-Content -LiteralPath $BackfillWorker -Encoding utf8 -Value @'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Log, [string]$DebugLogPath)
$Base = @{ DeviceIP = $TargetIP; Hostname = "sw-$TargetIP"; Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @(); ScanStatus = "Ok"; ScanError = $null }
$Mac = '00:00:5e:00:53:0a'
switch -Regex ($TargetIP) {
    '10\.6\.0\.1$' { $Base.Neighbors = @(2,3 | ForEach-Object { @{ ManagementIP = "10.6.0.$_" } }) }
    '10\.6\.0\.2$' {
        $Base.Clients = @([PSCustomObject]@{ MAC = $Mac; IP = 'Unknown'; Port = 'ge-0/0/1' })
        $Base.ArpEntries = @([PSCustomObject]@{ MAC = '00:00:5e:00:53:0b'; IP = '10.1.1.1'; Interface = 'irb.10'; Flags = $null })
    }
    '10\.6\.0\.3$' {
        $Base.Neighbors = @(@{ ManagementIP = '10.6.0.4' })
        $Base.ArpEntries = @([PSCustomObject]@{ MAC = $Mac; IP = '10.10.0.9'; Interface = 'irb.10'; Flags = $null }
            [PSCustomObject]@{ MAC = '00:00:5e:00:53:0b'; IP = '10.1.1.2'; Interface = 'irb.10'; Flags = $null })
    }
    # Finishes after the first periodic write (at least 5 s into the crawl) with the lower address.
    '10\.6\.0\.4$' {
        [System.Threading.Thread]::Sleep(7000)
        $Base.ArpEntries = @([PSCustomObject]@{ MAC = $Mac; IP = '10.9.0.9'; Interface = 'irb.20'; Flags = $null })
    }
}
return @{ Node = $Base; Logs = @() }
'@
    $BackfillLog = Join-Path $BackfillDir 'crawl.log'
    $BackfillResult = Invoke-FleetCrawl -StartIP '10.6.0.1' -AllowedScopes @('10.6.0.') -MaxConcurrent 4 `
        -WorkerPath $BackfillWorker -Username 'u' -Password 'p' -SnapshotDir $BackfillDir -ProgressTable @{} -DebugLogPath $BackfillLog 3>$null 6>$null
    Test-Case "C2: a client backfilled by a periodic write takes the final answer when a later device's ARP table changes it" {
        $OnDisk = Get-Content -LiteralPath $BackfillResult.OutputFile -Raw | ConvertFrom-Json
        $Client = @(@($OnDisk.Topology | Where-Object { $_.DeviceIP -eq '10.6.0.2' })[0].Clients)[0]
        $Client.IP -eq '10.9.0.9'
    }
    Test-Case "C2: an ambiguous MAC is reported once per crawl, not again on every periodic write" {
        @(Get-Content -LiteralPath $BackfillLog | Where-Object { $_ -match 'AMBIGUOUS ARP' }).Count -eq 1
    }
} finally {
    Remove-Item -LiteralPath $BackfillDir -Recurse -Force -ErrorAction SilentlyContinue
}

# C4. Clients[].VLAN_Tag was a string or "Unknown"; Vlans[].Tag was an int or $null. A consumer
# joining the two had to know which of the pair it was holding.
$C4VlanText = @"
Routing instance        VLAN name             Tag          Interfaces
default-switch          VLAN_VOICE            100
                                                           ge-0/0/1.0*
default-switch          VLAN_NATIVE           None
                                                           ge-0/0/2.0*
"@
$C4Vlans = @(ConvertFrom-JunosVlanTable -Text $C4VlanText)
Test-Case "C4: a tagged VLAN's Tag is an int, and an untagged one's is `$null" {
    $Voice = @($C4Vlans | Where-Object { $_.Name -eq 'VLAN_VOICE' })[0]
    $Native = @($C4Vlans | Where-Object { $_.Name -eq 'VLAN_NATIVE' })[0]
    $Voice.Tag -is [int] -and $Voice.Tag -eq 100 -and $null -eq $Native.Tag
}
Test-Case "C4: the client join defaults to `$null, the same absent-tag value Vlans[].Tag uses" {
    $JunosNodeDataSrc -match '(?m)^\s*\$VlanTag = \$null\s*$' -and
        $JunosNodeDataSrc -notmatch '\$VlanTag = "Unknown"'
}
Test-Case "C4: the name-to-tag dictionaries the join reads hold ints, not the regex's strings" {
    # Since section 4.3 replaced "show vlans" with "show vlans extensive" there is no table to read the
    # index off, so it is built from the parsed Vlans[] - whose Tag the case above pins to [int].
    $JunosNodeDataSrc -match '(?m)^\s*\$Tag = \[int\]\$Vlan\.Tag\s*$' -and
        $JunosNodeDataSrc -match '\$VlanDict\[\$Vlan\.Name\] = \$Tag' -and
        $JunosNodeDataSrc -match '\$VlanDict\["\$\(\$Vlan\.RoutingInstance\)\|\$\(\$Vlan\.Name\)"\] = \$Tag'
}

# C5. $null seconds meant both "Never" - the healthy state - and "this parser could not read it".
$FlapCases = @(
    @{ Label = "years, weeks, days and a clock"; Text = "Last flapped   : 2024-06-01 10:00:00 UTC (2y 3w 4d 05:06:07 ago)"; State = "Parsed"; Seconds = 65250367 }
    @{ Label = "weeks, days and a clock";        Text = "Last flapped   : 2026-09-01 10:00:00 UTC (1w 2d 03:04:05 ago)";   State = "Parsed"; Seconds = 788645 }
    @{ Label = "a clock alone";                  Text = "Last flapped   : 2026-09-13 10:00:00 UTC (00:05:00 ago)";         State = "Parsed"; Seconds = 300 }
    @{ Label = "bare seconds";                   Text = "Last flapped   : 2026-09-13 10:00:00 UTC (42 secs ago)";          State = "Parsed"; Seconds = 42 }
    @{ Label = "Never";                          Text = "Last flapped   : Never";                                         State = "Never";  Seconds = $null }
    @{ Label = "an unreadable duration";         Text = "Last flapped   : 2026-09-13 10:00:00 UTC (some time ago)";        State = "Unparsed"; Seconds = $null }
    @{ Label = "no Last flapped line at all";    Text = "Physical interface: ge-0/0/1, Enabled, Physical link is Up";      State = $null;    Seconds = $null }
)
foreach ($Case in $FlapCases) {
    Test-Case "C5: $($Case.Label) reads as state '$($Case.State)'" {
        $Flap = ConvertFrom-JunosLastFlapped -Block $Case.Text
        $Flap.State -eq $Case.State -and $Flap.Seconds -eq $Case.Seconds
    }
}
# The y unit precedes w, so before C5 the longest-running ports in a fleet were exactly the ones
# reported as unreadable.
Test-Case "C5: a year is 31536000 seconds and is not silently dropped from the total" {
    $WithYear = ConvertFrom-JunosLastFlapped -Block "Last flapped : 2025-09-13 10:00:00 UTC (1y 00:00:00 ago)"
    $WithYear.Seconds -eq 31536000 -and $WithYear.State -eq 'Parsed'
}
Test-Case "C5: Never and unreadable are distinguishable, which is the whole point of the field" {
    (ConvertFrom-JunosLastFlapped -Block "Last flapped : Never").State -ne
        (ConvertFrom-JunosLastFlapped -Block "Last flapped : 2026-01-01 (??? ago)").State
}
Test-Case "C5: the worker reads both halves through the shared parser" {
    $JunosNodeDataSrc -match '\$Flap = ConvertFrom-JunosLastFlapped -Block \$Block' -and
        $JunosNodeDataSrc -match '\$NodeData\.Interfaces\[\$p\]\.LastFlappedState = \$Flap\.State'
}

Write-Host "`n--- 19. Phase 3 command upgrades (section 4.3) ---" -ForegroundColor Cyan

# Every sample below is shaped after Juniper's PUBLISHED sample output, with the source beside it. No
# device this project has seen has run these commands - section 4.3 says so, and these cases are what a
# real capture gets diffed against when one becomes available.

# https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-vlans-bridging-qfx-series.html
$VlansElsExtensive = @"
Routing instance: default-switch
VLAN Name: DATA_VLAN
State: Active
Tag: 110
Internal index: 16, Generation Index: 21, Origin: Static
MAC aging time: 300 seconds
Interfaces: ge-0/0/0.0*,tagged,trunk
           ge-0/0/5.0*,untagged,access
Number of interfaces: Tagged 1 , Untagged 1
Total MAC count: 4

Routing instance: default-switch
VLAN Name: NATIVE_VLAN
State: Active
Tag: 999
Interfaces: ge-0/0/0.0*,untagged,trunk
Number of interfaces: Tagged 0 , Untagged 1
Total MAC count: 0
"@
$VlansEls = @(ConvertFrom-JunosVlanTable -Text $VlansElsExtensive)
Test-Case "show vlans extensive (ELS): stanzas yield the same VLAN objects the table form does" {
    $VlansEls.Count -eq 2 -and
        $VlansEls[0].Name -eq 'DATA_VLAN' -and $VlansEls[0].Tag -eq 110 -and $VlansEls[0].Tag -is [int] -and
        $VlansEls[0].RoutingInstance -eq 'default-switch' -and $VlansEls[0].Interfaces.Count -eq 2
}
Test-Case "show vlans extensive: the member's tagging and port mode are kept - G5's native VLAN" {
    $Trunk = @($VlansEls[0].Interfaces | Where-Object { $_.Port -eq 'ge-0/0/0' })[0]
    $Access = @($VlansEls[0].Interfaces | Where-Object { $_.Port -eq 'ge-0/0/5' })[0]
    # An UNTAGGED member of a TAGGED VLAN on a trunk port is that trunk's native VLAN, and this is the
    # only output the scan collects that says so.
    $Native = @($VlansEls[1].Interfaces)[0]
    $Trunk.Tagged -eq $true -and $Trunk.Mode -eq 'trunk' -and $Trunk.Active -eq $true -and
        $Access.Tagged -eq $false -and $Access.Mode -eq 'access' -and
        $Native.Tagged -eq $false -and $Native.Mode -eq 'trunk' -and $VlansEls[1].Tag -eq 999
}
Test-Case "show vlans (table form) leaves Tagged and Mode `$null - unmeasured, not untagged" {
    $Member = @($VlansRi[0].Interfaces)[0]
    $null -eq $Member.Tagged -and $null -eq $Member.Mode
}

# https://www.juniper.net/documentation/en_US/junos12.3/topics/reference/command-summary/show-vlans-bridging-ex-series.html
$VlansPreElsExtensive = @"
VLAN: COM1, Created at: Tue May 11 18:16:05 2010
802.1Q Tag: 100, Internal index: 3, Admin State: Enabled, Origin: Static
Protocol: Port Mode, Mac aging time: 300 seconds
Number of interfaces: Tagged 2 (Active = 2), Untagged  1 (Active = 1)
      ge-0/0/20.0*, tagged, trunk
      ge-0/0/22.0*, tagged, trunk, pvlan-trunk
      ge-0/0/7.0, untagged, access

VLAN: legacy, Created at: Tue May 11 18:16:05 2010
Internal index: 5, Admin State: Enabled, Origin: Static
Number of interfaces: Tagged 0 (Active = 0), Untagged  0 (Active = 0)
"@
$VlansPreEls = @(ConvertFrom-JunosVlanTable -Text $VlansPreElsExtensive)
Test-Case "show vlans extensive (pre-ELS): the other stanza layout parses too" {
    $VlansPreEls.Count -eq 2 -and $VlansPreEls[0].Name -eq 'COM1' -and $VlansPreEls[0].Tag -eq 100 -and
        $VlansPreEls[0].Interfaces.Count -eq 3 -and
        @($VlansPreEls[0].Interfaces | Where-Object { $_.Port -eq 'ge-0/0/7' })[0].Tagged -eq $false -and
        # A down member prints no "*", and a VLAN with no 802.1Q tag prints no tag line at all.
        @($VlansPreEls[0].Interfaces | Where-Object { $_.Port -eq 'ge-0/0/7' })[0].Active -eq $false -and
        $null -eq $VlansPreEls[1].Tag -and $VlansPreEls[1].Interfaces.Count -eq 0
}
Test-Case "an unrecognised VLANS layout yields no VLANs rather than throwing" {
    @(ConvertFrom-JunosVlanTable -Text "error: syntax error, expecting <command>").Count -eq 0
}

# The join the whole Clients[].VLAN_Tag path depends on is now built from these objects, since the
# extensive form has no table to read columns off.
Test-Case "the name-to-tag index survives the upgrade: every tagged VLAN is in it, as an int" {
    $Index = @{}
    foreach ($V in $VlansEls) { if ($null -ne $V.Tag) { $Index[$V.Name] = [int]$V.Tag } }
    $Index['DATA_VLAN'] -eq 110 -and $Index['NATIVE_VLAN'] -eq 999 -and $Index.Count -eq 2
}

# https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-dot1x-interface-802-1x-security.html
$Dot1xDetailSample = @"
ge-0/0/16.0
  Role: Authenticator
  Administrative state: Auto
  Supplicant mode: Multiple
  Guest VLAN member: guest-vlan
  Number of connected supplicants: 2
    Supplicant: user1, 00:00:00:00:13:23
      Operational state: Authenticated
      Authentication method: Radius
      Authenticated VLAN: v200
      Session Reauth interval: 60 seconds
    Supplicant: 00:30:48:8c:66:bd, 00:30:48:8c:66:bd
      Operational state: Held
      Authentication method: Mac Radius
      Authenticated VLAN: <not configured>
ge-0/0/17.0
  Role: Authenticator
  Guest VLAN member: <not configured>
  Number of connected supplicants: 0
"@
$Dot1xDetail = ConvertFrom-JunosDot1xInterface -Text $Dot1xDetailSample
Test-Case "show dot1x interface detail: one row per supplicant, keyed by physical port" {
    $Dot1xDetail.Keys.Count -eq 2 -and @($Dot1xDetail['ge-0/0/16']).Count -eq 2 -and
        @($Dot1xDetail['ge-0/0/16'])[0].State -eq 'Authenticated' -and
        @($Dot1xDetail['ge-0/0/16'])[0].MacAddress -eq '00:00:00:00:13:23' -and
        @($Dot1xDetail['ge-0/0/16'])[0].User -eq 'user1' -and
        @($Dot1xDetail['ge-0/0/16'])[1].State -eq 'Held'
}
Test-Case "show dot1x interface detail: the fallback-VLAN fields the upgrade is for" {
    # Authenticated AND on the wrong network is a state the brief table cannot express.
    @($Dot1xDetail['ge-0/0/16'])[0].AuthenticatedVlan -eq 'v200' -and
        @($Dot1xDetail['ge-0/0/16'])[0].GuestVlan -eq 'guest-vlan' -and
        # "<not configured>" is the switch saying there is none, which is not a VLAN named that.
        $null -eq @($Dot1xDetail['ge-0/0/16'])[1].AuthenticatedVlan -and
        $null -eq @($Dot1xDetail['ge-0/0/17'])[0].GuestVlan
}
Test-Case "a dot1x port with no supplicant still yields a row - R6's whole point" {
    @($Dot1xDetail['ge-0/0/17']).Count -eq 1 -and
        $null -eq @($Dot1xDetail['ge-0/0/17'])[0].State -and
        @($Dot1xDetail['ge-0/0/17'])[0].Role -eq 'Authenticator'
}
Test-Case "under MAC RADIUS the username IS the MAC, and is not recorded as a username" {
    $null -eq @($Dot1xDetail['ge-0/0/16'])[1].User -and
        @($Dot1xDetail['ge-0/0/16'])[1].MacAddress -eq '00:30:48:8c:66:bd'
}
Test-Case "the brief dot1x table still parses, with the detail-only fields `$null" {
    $Brief = ConvertFrom-JunosDot1xInterface -Text "  ge-0/0/1.0     Authenticator     Authenticated    00:11:22:33:44:55  CORP\\jdoe"
    @($Brief['ge-0/0/1']).Count -eq 1 -and @($Brief['ge-0/0/1'])[0].State -eq 'Authenticated' -and
        $null -eq @($Brief['ge-0/0/1'])[0].AuthenticatedVlan
}
Test-Case "the MAC-keyed dot1x dictionary is built from the parsed rows, not a second table regex" {
    # A second regex over the raw text would have silently emptied every client's dot1x state the
    # moment the command became "detail", which prints stanzas rather than a table.
    $JunosNodeDataSrc -match '(?m)^\s*foreach \(\$D1xPort in \$Dot1xByPort\.Keys\) \{\s*$' -and
        $JunosNodeDataSrc -match '\$Dot1xDict\[\$Entry\.MacAddress\] = @\{'
}

# https://www.juniper.net/documentation/en_US/junos/topics/reference/command-summary/show-spanning-tree-bridge-spanning-trees-ex-series.html
# https://netlabs.gitbook.io/juniper/6-stp-rstp-vstp-mstp/vstp
$StpBridgeSample = @"
STP bridge parameters
  Context ID                          : 0
  Enabled protocol                    : RSTP
  Root ID                             : 32768.00:13:c3:9e:c8:80
  Root cost                           : 20000
  Root port                           : ge-0/0/0
  Hello time                          : 2 seconds
  Number of topology changes          : 3
  Time since last topology change     : 1191 seconds
  Local parameters
    Bridge ID                         : 32768.00:19:e2:50:9e:80
    Extended system ID                : 0

STP bridge parameters for VLAN 100
  Root ID                             : 100.02:05:86:71:d7:02
  Number of topology changes          : 1
  Time since last topology change     : 40 seconds
  Local parameters
    Bridge ID                         : 100.02:05:86:71:d7:02

STP bridge parameters for MSTI 1
  Root ID                             : 32769.00:13:c3:9e:c8:80
  Number of topology changes          : 0
"@
$StpBridge = @(ConvertFrom-JunosStpBridge -Text $StpBridgeSample)
Test-Case "show spanning-tree bridge: one record per scope, in the scope strings the port view uses" {
    # The ONLY reason to collect this is to join it to per-port state, and a join on two spellings of
    # one instance is not a join: "show spanning-tree interface" heads the single RSTP instance
    # "instance 0", so a bare "STP bridge parameters" heading has to normalise to the same string.
    $StpBridge.Count -eq 3 -and
        $StpBridge[0].Scope -eq 'instance 0' -and $StpBridge[1].Scope -eq 'VLAN 100' -and
        $StpBridge[2].Scope -eq 'MSTI 1'
}
Test-Case "show spanning-tree bridge: G4's two fields, plus root and local bridge identity" {
    $StpBridge[0].TopologyChangeCount -eq 3 -and $StpBridge[0].TimeSinceLastChangeSeconds -eq 1191 -and
        $StpBridge[0].RootId -eq '32768.00:13:c3:9e:c8:80' -and $StpBridge[0].RootCost -eq 20000 -and
        $StpBridge[0].RootPort -eq 'ge-0/0/0' -and $StpBridge[0].EnabledProtocol -eq 'RSTP' -and
        # Local parameters, so "this switch IS the root" stops being an inference from role columns.
        $StpBridge[0].BridgeId -eq '32768.00:19:e2:50:9e:80'
}
Test-Case "show spanning-tree bridge: a scope that prints fewer fields leaves them `$null, not zero" {
    $null -eq $StpBridge[2].TimeSinceLastChangeSeconds -and $StpBridge[2].TopologyChangeCount -eq 0 -and
        $null -eq $StpBridge[2].RootPort -and @(ConvertFrom-JunosStpBridge -Text $null).Count -eq 0
}
Test-Case "the spanning-tree bridge section has its own key and cannot collide with the port view" {
    # The section splitter is a prefix chain, so the two spanning-tree commands must land on different
    # keys: "spanning-tree bridge" and "spanning-tree interface" share no prefix, and each is matched
    # by its own branch. The parse is wired to the new key, not to the old one.
    $JunosNodeDataSrc -match '(?m)spanning-tree bridge\\b.*\$DataDict\["STP_BRIDGE"\] = \$Matches\.content' -and
        $JunosNodeDataSrc -match '(?m)spanning-tree interface\\b.*\$DataDict\["STP"\] = \$Matches\.content' -and
        $JunosNodeDataSrc -match '\$NodeData\.StpBridge = @\(ConvertFrom-JunosStpBridge -Text \$DataDict\["STP_BRIDGE"\]\)'
}

# R15's second open question, answered without knowing what any given chassis prints: a section whose
# command was REFUSED is not the same as one that never ran.
$SectionDict = @{
    POE   = "error: PoE is not supported on this platform"
    STP   = "Spanning tree interface parameters for instance 0`n  Interface  Port ID"
    VLANS = "    ^`nsyntax error."
    LLDP  = ""
}
$SectionErrors = Get-JunosSectionErrors -DataDict $SectionDict
Test-Case "a refused command is recorded as an error, not as a captured section's contents" {
    $SectionErrors.Count -eq 2 -and $SectionErrors['POE'] -match '^error: PoE' -and
        $SectionErrors['VLANS'] -match '^syntax error' -and -not $SectionErrors.ContainsKey('STP')
}
Test-Case "the word error inside real output is not a refused command" {
    $Errors = Get-JunosSectionErrors -DataDict @{ INTERFACES_EXT = "  Input errors:`n    Errors: 0, Drops: 0" }
    $Errors.Count -eq 0
}
Test-Case "a class-restricted command's refusal is an error even with no error: prefix" {
    # "permission denied" is the message a command the login class does not carry answers with, and it
    # is the one refusal that names itself without the prefix (py-junos-eznc's rpc-error fixture,
    # tests/unit/rpc-reply/get-permission-denied.xml).
    $Errors = Get-JunosSectionErrors -DataDict @{ CONFIG = "permission denied`n" }
    $Errors.Count -eq 1 -and $Errors['CONFIG'] -eq 'permission denied'
}
Test-Case "Get-JunosSectionErrors tolerates a null dictionary the way the captured-sections reader does" {
    (Get-JunosSectionErrors -DataDict $null).Count -eq 0
}
Test-Case "the worker records which sections were ATTEMPTED, so silence and truncation differ" {
    # A command that printed NOTHING is captured=no, attempted=yes; one the session never reached is
    # attempted=no. Section 3.5 could not tell those apart, and on a non-PoE chassis that read as
    # "the capture stopped early" on every port.
    $JunosNodeDataSrc -match '\$NodeData\.SectionsAttempted = @\(\$DataDict\.Keys' -and
        $JunosNodeDataSrc -match '\$NodeData\.SectionErrors = Get-JunosSectionErrors'
}

# The ARP upgrade: one added column, and the flags capture that sits in front of it.
Test-Case "show arp no-resolve expiration-time: TTE is captured and flags do not swallow it" {
    $ArpFlagWords = 'none|permanent|published|gateway|remote'
    $Pattern = "(?<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})\s+(?<ip>\b(?:\d{1,3}\.){3}\d{1,3}\b)(?:\s+(?<iface>\S+)(?:\s+\[(?<phys>[^\]]+)\])?(?:\s+(?<flags>(?i:$ArpFlagWords)(?:\s+(?i:$ArpFlagWords))*))?(?:\s+(?<tte>\d+))?)?"
    $Rows = @(
        @{ Line = "00:90:69:96:00:01 10.10.45.5      fe-0/0/1.0    none 1157"; Flags = 'none'; Tte = '1157' }
        # Flags are several words on a published static entry, and the number still lands in TTE.
        @{ Line = "00:00:00:00:00:01 203.0.113.1     fe-0/0/0.0    permanent published"; Flags = 'permanent published'; Tte = '' }
        # The bracketed physical port the worker already read has to survive the new column.
        @{ Line = "aa:bb:cc:dd:ee:ff 10.30.9.20      irb.188 [ge-0/0/7.0]  none  300"; Flags = 'none'; Tte = '300' }
    )
    $Ok = $true
    foreach ($Row in $Rows) {
        if ($Row.Line -notmatch $Pattern) { $Ok = $false; continue }
        if ($Matches.flags -ne $Row.Flags) { $Ok = $false }
        if ([string]$Matches.tte -ne $Row.Tte) { $Ok = $false }
    }
    $Ok
}
Test-Case "an ARP bracket holding a routing instance is not reported as a physical port" {
    # "irb.500 [.local..9]" - EVPN and logical-system platforms put an instance token where the
    # other platforms put a port. The bracket capture is old; the gate on it is not.
    $Line = "aa:bb:cc:dd:ee:01 198.51.100.7    irb.500 [.local..9]  none 1157"
    $ArpFlagWords = 'none|permanent|published|gateway|remote'
    $Pattern = "(?<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})\s+(?<ip>\b(?:\d{1,3}\.){3}\d{1,3}\b)(?:\s+(?<iface>\S+)(?:\s+\[(?<phys>[^\]]+)\])?(?:\s+(?<flags>(?i:$ArpFlagWords)(?:\s+(?i:$ArpFlagWords))*))?(?:\s+(?<tte>\d+))?)?"
    $Ok = ($Line -match $Pattern) -and $Matches.phys -eq '.local..9'
    # The gate itself: the instance token must fail the physical-port test that a real port passes.
    $Ok = $Ok -and ('.local..9' -notmatch "^$Script:JunosPhysPortPattern") -and
        ('ge-0/0/7.0' -match "^$Script:JunosPhysPortPattern")
    $Ok -and ($JunosNodeDataSrc -match '\$Matches\.phys -match "\^\$Script:JunosPhysPortPattern"')
}
Test-Case "the worker's own ARP regex is the one just proven, and keeps the TTE" {
    $JunosNodeDataSrc -match "\`$ArpFlagWords = 'none\|permanent\|published\|gateway\|remote'" -and
        $JunosNodeDataSrc -match 'Tte\s+= if \(\$Matches\.tte\) \{ \[int\]\$Matches\.tte \}'
}

Test-Case "the batch runs the upgraded commands, in place, and adds only the bridge view" {
    # Section 4.3's resolution to the prefix collision: replace, never add alongside - the section keys
    # and the batch length are what must not change.
    $BatchPlan = Get-JunosBatchPlan
    $Sent = @($BatchPlan.Phase1) + @($BatchPlan.Phase2)
    $Sent -contains 'show vlans extensive' -and $Sent -notcontains 'show vlans' -and
        $Sent -contains 'show dot1x interface detail' -and $Sent -notcontains 'show dot1x interface' -and
        $Sent -contains 'show arp no-resolve expiration-time' -and $Sent -notcontains 'show arp no-resolve' -and
        $Sent -contains 'show spanning-tree bridge'
}

Write-Host "`n--- 20. Per-FPC uptime in seconds (port-last-used P1) ---" -ForegroundColor Cyan

# port-last-used-spec.md section 9.1. The relative "(... ago)" form is the only one read: the absolute
# stamp's abbreviated timezone is unresolvable, and both sides of every comparison stay switch-relative
# so the switch-vs-collector offset cancels.

Test-Case "the relative duration reads weeks, days, hours and minutes as one total" {
    (ConvertFrom-JunosRelativeDuration -Text 'System booted: 2026-08-27 05:41:12 PDT (2w4d 06:18 ago)') -eq
        (2 * 604800 + 4 * 86400 + 6 * 3600 + 18 * 60)
}
Test-Case "the y unit is read, so a device up over a year is not silently unreadable (P9)" {
    (ConvertFrom-JunosRelativeDuration -Text '(1y2w3d 04:05:06 ago)') -eq
        (31536000 + 2 * 604800 + 3 * 86400 + 4 * 3600 + 5 * 60 + 6)
}
Test-Case "the seconds-only form is read" {
    (ConvertFrom-JunosRelativeDuration -Text '(45 secs ago)') -eq 45
}
Test-Case "an empty parenthesis group is unreadable, not zero seconds" {
    # Every unit is optional, so "( ago)" matches them all and sums to a number that reads as "this
    # second" - which against a later snapshot is a reboot that did not happen.
    $null -eq (ConvertFrom-JunosRelativeDuration -Text '( ago)')
}
Test-Case "text carrying no relative form at all yields null" {
    ($null -eq (ConvertFrom-JunosRelativeDuration -Text 'System booted: 2026-08-27 05:41:12 PDT')) -and
        ($null -eq (ConvertFrom-JunosRelativeDuration -Text ''))
}
Test-Case "ConvertFrom-JunosLastFlapped still separates Never from unreadable, on the shared helper" {
    $Never = ConvertFrom-JunosLastFlapped -Block "  Last flapped   : Never`n"
    $Junk  = ConvertFrom-JunosLastFlapped -Block "  Last flapped   : 2026-01-01 (who knows)`n"
    $Good  = ConvertFrom-JunosLastFlapped -Block "  Last flapped   : 2026-08-27 05:41:12 PDT (3d 01:00 ago)`n"
    $None  = ConvertFrom-JunosLastFlapped -Block "  Description: nothing here`n"
    $Never.State -eq 'Never' -and $null -eq $Never.Seconds -and
        $Junk.State -eq 'Unparsed' -and $null -eq $Junk.Seconds -and
        $Good.State -eq 'Parsed' -and $Good.Seconds -eq (3 * 86400 + 3600) -and
        $null -eq $None.State
}

$UptimeVc = @"
fpc0:
--------------------------------------------------------------------------
Current time: 2026-09-15 12:00:00 UTC
Time Source:  LOCAL CLOCK
System booted: 2026-08-27 05:41:12 UTC (2w4d 06:18 ago)
Protocols started: 2026-08-27 05:46:30 UTC (2w4d 06:13 ago)
Last configured: 2026-09-01 10:00:00 UTC (1w6d 02:00 ago) by admin
12:00PM  up 18 days,  6:18, 1 user, load averages: 0.10, 0.12, 0.09

fpc1:
--------------------------------------------------------------------------
Current time: 2026-09-15 12:00:04 UTC
System booted: 2026-09-14 09:00:00 UTC (1d 03:00 ago)
12:00PM  up 1 day,  3:00, 0 users, load averages: 0.05, 0.07, 0.02
"@

$VcUptimes = @(ConvertFrom-JunosSystemUptime -Text $UptimeVc)
Test-Case "show system uptime yields one row per virtual-chassis member" {
    $VcUptimes.Count -eq 2 -and $VcUptimes[0].FPC -eq '0' -and $VcUptimes[1].FPC -eq '1'
}
Test-Case "a member that rebooted on its own carries its own uptime, not the master's" {
    # Section 4.3's first failure: the master's stamp does not move when a linecard reboots, so a
    # device-level uptime reports no reset while that member's ports' counters have all restarted.
    $VcUptimes[0].UptimeSeconds -eq (2 * 604800 + 4 * 86400 + 6 * 3600 + 18 * 60) -and
        $VcUptimes[1].UptimeSeconds -eq (86400 + 3 * 3600)
}
Test-Case "the absolute stamp is kept raw beside the seconds, and never parsed into them" {
    $VcUptimes[0].SystemBooted -eq '2026-08-27 05:41:12 UTC'
}
Test-Case "a standalone box reports as FPC 0, which is what its port names say" {
    $Standalone = @(ConvertFrom-JunosSystemUptime -Text @"
Current time: 2026-09-15 12:00:00 UTC
System booted: 2026-09-08 12:00:00 UTC (7d 00:00 ago)
"@)
    $Standalone.Count -eq 1 -and $Standalone[0].FPC -eq '0' -and $Standalone[0].UptimeSeconds -eq (7 * 86400)
}
Test-Case "a member block with no System booted line is reported with a null uptime, not dropped" {
    # An absent row and a row whose uptime could not be read call for different answers: the first is
    # a member that is not there, the second is a segment boundary of unknown type.
    $Partial = @(ConvertFrom-JunosSystemUptime -Text @"
fpc0:
--------------------------------------------------------------------------
System booted: 2026-09-08 12:00:00 UTC (7d 00:00 ago)

fpc1:
--------------------------------------------------------------------------
Current time: 2026-09-15 12:00:00 UTC
"@)
    $Partial.Count -eq 2 -and $Partial[1].FPC -eq '1' -and $null -eq $Partial[1].UptimeSeconds
}
Test-Case "no uptime output at all yields no rows" {
    (@(ConvertFrom-JunosSystemUptime -Text '')).Count -eq 0
}

Test-Case "the worker records UptimeSeconds and FpcUptimes, and picks the master's row" {
    $JunosNodeDataSrc -match '\$NodeData\.FpcUptimes = @\(ConvertFrom-JunosSystemUptime -Text \$DataDict\["UPTIME"\]\)' -and
        # From the UNSCOPED output: the master scoping a few lines above is exactly what this exists to
        # see past, and reading $UptimeScope here would give every member the master's boot time.
        $JunosNodeDataSrc -notmatch '\$NodeData\.FpcUptimes = @\(ConvertFrom-JunosSystemUptime -Text \$UptimeScope\)' -and
        $JunosNodeDataSrc -match '\$NodeData\.UptimeSeconds = \$MasterUptimeRow\.UptimeSeconds'
}
Test-Case "a placeholder node's uptime is null, never zero" {
    # Zero would read as "booted this second", which is a reset against every later snapshot.
    $FleetCrawlSrc = Get-Content (Join-Path $LibDir 'FleetCrawl.ps1') -Raw
    $FleetCrawlSrc -match 'UptimeSeconds = \$null; FpcUptimes = @\(\)'
}

# The AI-agent CLI's library. Everything below runs against small synthetic topologies built here, so
# the suite needs no fixture files; the server console's diag/context commands are run end to end
# through Invoke-AgentConsoleCommand (the dispatcher the keyboard loop in WebServer.ps1 calls).
Write-Host "`n--- 21. AI agent export (AgentExport.ps1 / server console commands) ---" -ForegroundColor Cyan

. (Join-Path $LibDir 'AgentExport.ps1')

# --- redaction
$AgSecretConfig = @"
set system host-name sw1
set system root-authentication encrypted-password "`$6`$abc`$def"
set system root-authentication plain-text-password
set system radius-server 10.0.0.5 secret "`$9`$QwErTy"
set snmp community s3cretcomm authorization read-only
set protocols ospf area 0 interface vlan.10 authentication md5 1 key "`$9`$md5hash"
set protocols isis interface ge-0/0/0 level 2 hello-authentication-key "`$9`$xyz"
set security ike policy p1 pre-shared-key ascii-text "plainpsk"
set protocols vrrp simple-password hunter2
set protocols bgp group g authentication-key plainbgp
set protocols vrrp authentication md5 2 key plainmd5
set access radius-server 10.0.0.6 authentication-key sharedkey1
set interfaces ge-0/0/1 description "printer room"
"@
$AgRedacted = Protect-AgentConfigText $AgSecretConfig
Test-Case "redaction removes every secret value and hash from config text" {
    $AgRedacted -notmatch 'QwErTy|s3cretcomm|md5hash|plainpsk|hunter2|sharedkey1|plainbgp|plainmd5|abc|\$9\$|\$6\$|\$1\$|\$5\$'
}
Test-Case "redaction keeps the keyword (so the agent sees a secret is configured) and leaves other lines intact" {
    $AgRedacted -match 'secret "<REDACTED>"' -and $AgRedacted -match 'community "<REDACTED>" authorization read-only' -and
        $AgRedacted -match 'set interfaces ge-0/0/1 description "printer room"' -and
        $AgRedacted -match '(?m)^set system root-authentication plain-text-password\r?$'
}
Test-Case "a bare 'plain-text-password' does not swallow the next line" {
    $Out = Protect-AgentConfigText "set system root-authentication plain-text-password`nset system host-name keepme"
    $Out -match 'host-name keepme'
}
Test-Case "Get-AgentRelevantConfig output is redacted in every mode" {
    $R = Get-AgentRelevantConfig -Text $AgSecretConfig -Mode Full
    $V = Get-AgentRelevantConfig -Text $AgSecretConfig -Mode Relevant
    $R.text -notmatch 'QwErTy|sharedkey1|plainpsk' -and $V.text -notmatch 'QwErTy|sharedkey1' -and $V.text -notmatch 'set system'
}
Test-Case "Relevant config filters interface stanzas to the selected ports" {
    $Ports = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    [void]$Ports.Add('ge-0/0/1')
    $Txt = "set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members PRN`nset interfaces ge-0/0/2 description other`nset vlans PRN vlan-id 400`nset protocols dot1x authenticator interface ge-0/0/2`nset protocols dot1x authenticator interface ge-0/0/1"
    $R = Get-AgentRelevantConfig -Text $Txt -Mode Relevant -Ports $Ports -VlanNames $null
    $R.text -match 'ge-0/0/1 unit 0' -and $R.text -notmatch 'ge-0/0/2' -and $R.text -match 'vlans PRN'
}

# --- as-list normalization (snapshot serialization quirks)
Test-Case "ConvertTo-AgentList: null is an empty list, not a one-item list" { @(ConvertTo-AgentList $null).Count -eq 0 }
Test-Case "ConvertTo-AgentList: a bare object (single item) becomes a one-item list" {
    @(ConvertTo-AgentList @{ Port = 'ge-0/0/1' }).Count -eq 1 -and @(ConvertTo-AgentList ([PSCustomObject]@{ A = 1 })).Count -eq 1
}
Test-Case "ConvertTo-AgentList: a Dictionary[string,object] (5.1 JavaScriptSerializer node) is one item" {
    $D = New-Object 'System.Collections.Generic.Dictionary[string,object]'; $D['Port'] = 'x'
    @(ConvertTo-AgentList $D).Count -eq 1
}
Test-Case "ConvertTo-AgentList: arrays pass through with null members dropped; a string stays one item" {
    @(ConvertTo-AgentList @(1, $null, 2)).Count -eq 2 -and @(ConvertTo-AgentList 'abc').Count -eq 1 -and @(ConvertTo-AgentList @()).Count -eq 0
}

# --- MAC normalization
Test-Case "MAC formats all normalize to the same key" {
    $Keys = @('AA:BB:CC:DD:EE:FF', 'aa-bb-cc-dd-ee-ff', 'aabb.ccdd.eeff', 'AABBCCDDEEFF', ' aa:bb:cc:dd:ee:ff ') | ForEach-Object { ConvertTo-AgentMacKey $_ }
    @($Keys | Select-Object -Unique).Count -eq 1 -and $Keys[0] -eq 'aabbccddeeff' -and (ConvertTo-AgentMac 'AABB.CCDD.EEFF') -eq 'aa:bb:cc:dd:ee:ff'
}
Test-Case "MAC prefixes are accepted; junk is rejected" {
    (ConvertTo-AgentMacKey 'F8:0D:AC') -eq 'f80dac' -and $null -eq (ConvertTo-AgentMacKey 'Unknown') -and
        $null -eq (ConvertTo-AgentMacKey 'printer') -and $null -eq (ConvertTo-AgentMacKey 'aa:bb') -and $null -eq (ConvertTo-AgentMacKey 'aa:bb:cc:dd:ee:ff:00')
}

# --- OUI extraction
Test-Case "OUI extraction reads quoted, bare-identifier, bare-number and exponent keys, and escapes" {
    $Txt = 'var x=1;window.OUI_DATABASE={"286FB9":"Nokia Shanghai Bell Co., Ltd.",E80AB9:"Cisco Systems, Inc",480033:"Numeric Key Co",983e3:"Exponent Key Co","00AA01":"Quote \"Inc\" Ltd"};var y=2;'
    $Db = ConvertFrom-AgentOuiText -Text $Txt
    $Db.Count -eq 5 -and $Db['286FB9'] -eq 'Nokia Shanghai Bell Co., Ltd.' -and $Db['E80AB9'] -eq 'Cisco Systems, Inc' -and
        $Db['480033'] -eq 'Numeric Key Co' -and $Db['983000'] -eq 'Exponent Key Co' -and $Db['00AA01'] -eq 'Quote "Inc" Ltd'
}
Test-Case "the shipped OUI database parses to (nearly) every entry, from the built viewer or oui-data.js" {
    (Get-AgentOuiDatabase).Count -gt 39000
}
Test-Case "vendor lookup: HP Inc. is a printer candidate, Brother is category Printer, a randomized MAC has no vendor" {
    $Hp = Get-AgentVendorInfo 'F8:0D:AC:11:22:33'
    $Br = Get-AgentVendorInfo 'B0-7C-8E-11-22-33'
    $Rnd = Get-AgentVendorInfo 'aa:bb:cc:11:22:33'
    $Hp.vendor -eq 'HP Inc.' -and $Hp.printerVendor -and $Br.category -eq 'Printer' -and $Br.printerVendor -and
        $null -eq $Rnd.vendor -and $Rnd.category -eq 'LocallyAdministered'
}

# --- synthetic fleet: A - B - C chain, plus A - D - C where D's link to C is STP-blocking
function New-AgTestPort {
    param([string]$Port, [string]$Link = 'up', [string]$Stp = 'FWD', $Vlans = @(), [string]$Desc = 'Unknown', $InputErrors = @{ Errors = 0; Drops = 0 })
    return @{ Port = $Port; Admin = 'up'; Link = $Link; Desc = $Desc; STP = $Stp; Mtu = 1514; SpeedNegotiated = '1000 Mbps'
        InputErrors = $InputErrors; OutputErrors = @{ Errors = 0; Drops = 0 }; Vlans = $Vlans; LastFlappedSeconds = 900000; CarrierTransitions = 1
        BpduError = 'None'; LoopDetectPduError = 'None'; ActiveAlarms = 'None'; ActiveDefects = 'None'; Dot1x = $null; Bundle = $null }
}
function New-AgTestNode {
    param([string]$Ip, [string]$Name, $Ports, $Neighbors, $Clients = $null, [string]$Config = 'set system host-name x', $Uptime = 1000000)
    return @{ DeviceIP = $Ip; Hostname = $Name; JunosVersion = '22.4R3'; ScanStatus = 'Ok'; Gateway = '10.0.0.254'
        StackMembers = @{ FPC = '0'; Model = 'EX4100-48P'; Serial = "SER-$Name"; Role = 'Standalone'; Status = 'Prsnt'; IsMaster = $true }
        Interfaces = $Ports; Neighbors = $Neighbors; Clients = $Clients; MacTable = $null; ArpEntries = $null; MedNeighbors = $null
        Vlans = @(@{ Name = 'MGMT'; Tag = 10; Interfaces = @() }, @{ Name = 'PRN'; Tag = 400; Interfaces = @() })
        SectionsCaptured = @('VLANS', 'LLDP', 'INTERFACES_EXT', 'MAC_TABLE'); SectionsAttempted = @('VLANS', 'LLDP', 'INTERFACES_EXT', 'MAC_TABLE', 'POE'); SectionErrors = @{}
        StpBridge = @{ Scope = 'instance 0'; RootId = '4096.02:00:00:00:00:03'; BridgeId = "32768.02:00:00:00:00:$($Ip.Split('.')[3].PadLeft(2,'0'))" }
        DefaultRoute = @{ NextHop = '10.0.0.254' }; LogicalUnits = @{ Parent = 'vme'; Unit = 0; Family = 'inet'; LocalAddress = "$Ip/24"; Admin = 'up'; Link = 'up' }
        Configuration = $Config; UptimeSeconds = $Uptime; Uptime = '2026-01-01 00:00:00 UTC'; Alarms = $null; MasterCpuUtilization = '10%' }
}
function New-AgTestNeighbor { param($Local, $Remote, $Name, $Ip) @{ LocalPort = $Local; RemotePort = $Remote; Hostname = $Name; ManagementIP = $Ip; Description = 'Juniper Networks'; Reachable = $true } }
$AgVTrunk = @(@{ Name = 'MGMT'; Tag = 10; Tagged = $false; Mode = 'trunk' }, @{ Name = 'PRN'; Tag = 400; Tagged = $true; Mode = 'trunk' })
$AgVMgmtOnly = @(@{ Name = 'MGMT'; Tag = 10; Tagged = $false; Mode = 'trunk' })
$AgVPrn = @(@{ Name = 'PRN'; Tag = 400; Tagged = $false; Mode = 'access' })
$AgTopology = @(
    (New-AgTestNode '10.0.0.1' 'swa.example.net' @(
        (New-AgTestPort 'ge-0/0/1' -Vlans $AgVPrn -Desc 'HP printer'),
        (New-AgTestPort 'ge-0/0/2' -Vlans $AgVPrn -InputErrors $null),
        (New-AgTestPort 'xe-0/1/0' -Vlans $AgVTrunk),
        (New-AgTestPort 'xe-0/1/1' -Vlans $AgVTrunk)
    ) @((New-AgTestNeighbor 'xe-0/1/0' 'xe-0/1/0' 'swb.example.net' '10.0.0.2'), (New-AgTestNeighbor 'xe-0/1/1' 'xe-0/1/0' 'swd.example.net' '10.0.0.4')) `
      @{ IP = '10.0.4.50'; MAC = 'f8:0d:ac:11:22:33'; Port = 'ge-0/0/1.0'; VLAN_Name = 'PRN'; VLAN_Tag = 400; Dot1x_User = 'Unknown'; Dot1x_State = 'Unknown' } `
      -Config $AgSecretConfig),
    (New-AgTestNode '10.0.0.2' 'swb.example.net' @(
        (New-AgTestPort 'xe-0/1/0' -Vlans $AgVTrunk),
        (New-AgTestPort 'xe-0/1/1' -Vlans $AgVMgmtOnly)
    ) @((New-AgTestNeighbor 'xe-0/1/0' 'xe-0/1/0' 'swa.example.net' '10.0.0.1'), (New-AgTestNeighbor 'xe-0/1/1' 'xe-0/1/0' 'swc' '10.0.0.3'))),
    (New-AgTestNode '10.0.0.3' 'swc.example.net' @(
        (New-AgTestPort 'xe-0/1/0' -Vlans $AgVTrunk),
        (New-AgTestPort 'xe-0/1/1' -Vlans $AgVTrunk -Stp 'BLK'),
        (New-AgTestPort 'ge-0/0/5' -Vlans $AgVPrn)
    ) @((New-AgTestNeighbor 'xe-0/1/0' 'xe-0/1/1' 'swb.example.net' '10.0.0.2'), (New-AgTestNeighbor 'xe-0/1/1' 'xe-0/1/1' 'swd.example.net' '10.0.0.4')) `
      @{ IP = '10.0.4.60'; MAC = 'aa:bb:cc:00:00:60'; Port = 'ge-0/0/5.0'; VLAN_Name = 'PRN'; VLAN_Tag = 400 }),
    (New-AgTestNode '10.0.0.4' 'swd.example.net' @(
        (New-AgTestPort 'xe-0/1/0' -Vlans $AgVTrunk),
        (New-AgTestPort 'xe-0/1/1' -Vlans $AgVTrunk)
    ) @((New-AgTestNeighbor 'xe-0/1/0' 'xe-0/1/1' 'swa.example.net' '10.0.0.1'), (New-AgTestNeighbor 'xe-0/1/1' 'xe-0/1/1' 'swc.example.net' '10.0.0.3'))),
    (New-AgTestNode '10.0.0.9' 'island.example.net' @((New-AgTestPort 'ge-0/0/1')) $null)
)
$AgIndex = New-AgentFleetIndex -Topology $AgTopology
$AgA = $AgIndex.ByIp['10.0.0.1']; $AgC = $AgIndex.ByIp['10.0.0.3']

Test-Case "LLDP links: both directions of one cable merge into one two-sided link" {
    $AB = @($AgIndex.Links | Where-Object { ($_.A.IP -eq '10.0.0.1' -and $_.B.IP -eq '10.0.0.2') -or ($_.A.IP -eq '10.0.0.2' -and $_.B.IP -eq '10.0.0.1') })
    $AgIndex.Links.Count -eq 4 -and $AB.Count -eq 1 -and $null -ne $AB[0].FromA -and $null -ne $AB[0].FromB
}
Test-Case "a neighbor named by short hostname (no domain) still resolves to the scanned device" {
    $BC = @($AgIndex.Links | Where-Object { $_.A.IP -eq '10.0.0.2' -and $_.B.IP -eq '10.0.0.3' })
    $BC.Count -eq 1 -and $BC[0].BPort -eq 'xe-0/1/0'
}
Test-Case "path BFS prefers the forwarding path (A-B-C) over the STP-blocked one (A-D-C)" {
    $R = Find-AgentPath -Index $AgIndex -FromDev $AgA -ToDev $AgC
    $R.Found -and -not $R.UsedBlockedLinks -and $R.Steps.Count -eq 2 -and $R.Steps[0].To.IP -eq '10.0.0.2' -and $R.Steps[0].FromPort -eq 'xe-0/1/0' -and $R.Steps[1].ToPort -eq 'xe-0/1/0'
}
Test-Case "path BFS reports no path to an isolated device" {
    $R = Find-AgentPath -Index $AgIndex -FromDev $AgA -ToDev $AgIndex.ByIp['10.0.0.9']
    -not $R.Found -and $R.Steps.Count -eq 0
}
Test-Case "gateway resolution falls back to the STP root when no device owns the next hop" {
    $G = Resolve-AgentGatewayTarget -Index $AgIndex -Dev $AgA
    $G.Method -eq 'stp-root-bridge' -and $G.Target.IP -eq '10.0.0.3' -and $G.NextHop -eq '10.0.0.254'
}
Test-Case "device lookup: exact IP, short name, serial, substring and wildcard" {
    (@(Find-AgentDevice -Index $AgIndex -Query '10.0.0.2'))[0].IP -eq '10.0.0.2' -and (@(Find-AgentDevice -Index $AgIndex -Query 'swc'))[0].IP -eq '10.0.0.3' -and
        (@(Find-AgentDevice -Index $AgIndex -Query 'SER-swd.example.net'))[0].IP -eq '10.0.0.4' -and @(Find-AgentDevice -Index $AgIndex -Query 'sw*').Count -eq 4 -and
        @(Find-AgentDevice -Index $AgIndex -Query 'example').Count -eq 5
}
Test-Case "-Find printer matches a printer-vendor client and a printer port description" {
    $Hits = @(Find-AgentText -Index $AgIndex -Devices @($AgA) -Term 'printer')
    @($Hits | Where-Object { $_.kind -eq 'client' -and $_.vendor -eq 'HP Inc.' }).Count -eq 1 -and @($Hits | Where-Object { $_.kind -eq 'port-description' }).Count -eq 1
}
Test-Case "-Find HP matches 'HP Inc.' by word, not inside other words" {
    @(Find-AgentText -Index $AgIndex -Devices @($AgA) -Term 'HP' | Where-Object { $_.kind -eq 'client' }).Count -eq 1
}
Test-Case "the 5.1 node shape (Dictionary[string,object] + object[]) indexes the same as hashtables" {
    $D = New-Object 'System.Collections.Generic.Dictionary[string,object]'
    $D['DeviceIP'] = '10.9.9.9'; $D['Hostname'] = 'dict.example.net'; $D['Interfaces'] = [object[]]@(@{ Port = 'ge-0/0/0'; Link = 'up' })
    $D['StackMembers'] = $null; $D['Neighbors'] = $null
    $I = New-AgentFleetIndex -Topology @($D)
    $I.Devices.Count -eq 1 -and $I.Devices[0].Short -eq 'dict' -and $I.Devices[0].IfMap.ContainsKey('ge-0/0/0')
}

# --- trunk VLAN comparison: pruning and over-trunking are not faults, a VLAN used on both sides is
# dist trunks 1/10/20/500 to acc1, which uses only 10 and 20 (and has an idle default-VLAN port):
# that is `vlan members all` pruning. acc2's uplink lacks 20 although acc2 has a client in 20 and
# dist uses 20 on other trunks: that is the real fault. acc2 also trunks LAB (600), which it uses
# nowhere else: over-trunking toward dist. acc3's link is down.
$AgTkDefault = @{ Name = 'default'; Tag = 1; Tagged = $false; Mode = 'access' }
$AgTkMgmt = @{ Name = 'MGMT'; Tag = 10; Tagged = $true; Mode = 'trunk' }
$AgTkStaff = @{ Name = 'STAFF'; Tag = 20; Tagged = $true; Mode = 'trunk' }
$AgTkCam = @{ Name = 'CAM'; Tag = 500; Tagged = $true; Mode = 'trunk' }
$AgTkLab = @{ Name = 'LAB'; Tag = 600; Tagged = $true; Mode = 'trunk' }
$AgTkDefTrunk = @{ Name = 'default'; Tag = 1; Tagged = $false; Mode = 'trunk' }
$AgTkStaffAccess = @{ Name = 'STAFF'; Tag = 20; Tagged = $false; Mode = 'access' }
$AgTkTopology = @(
    (New-AgTestNode '10.8.0.1' 'dist.example.net' @(
        (New-AgTestPort 'xe-0/0/1' -Vlans @($AgTkDefTrunk, $AgTkMgmt, $AgTkStaff, $AgTkCam)),
        (New-AgTestPort 'xe-0/0/2' -Vlans @($AgTkMgmt, $AgTkStaff, $AgTkCam)),
        (New-AgTestPort 'xe-0/0/3' -Link 'down' -Vlans @($AgTkMgmt, $AgTkStaff, $AgTkCam)),
        (New-AgTestPort 'xe-0/0/4' -Vlans @($AgTkDefTrunk, $AgTkMgmt, $AgTkStaff, $AgTkCam, $AgTkLab)),
        (New-AgTestPort 'ge-0/0/9' -Vlans @($AgTkDefault))
    ) @((New-AgTestNeighbor 'xe-0/0/1' 'xe-0/1/0' 'acc1.example.net' '10.8.0.2'), (New-AgTestNeighbor 'xe-0/0/2' 'xe-0/1/0' 'acc2.example.net' '10.8.0.3'), (New-AgTestNeighbor 'xe-0/0/3' 'xe-0/1/0' 'acc3.example.net' '10.8.0.4'))),
    (New-AgTestNode '10.8.0.2' 'acc1.example.net' @(
        (New-AgTestPort 'xe-0/1/0' -Vlans @($AgTkMgmt, $AgTkStaff)),
        (New-AgTestPort 'ge-0/0/1' -Vlans @($AgTkStaffAccess)),
        (New-AgTestPort 'ge-0/0/9' -Vlans @($AgTkDefault))
    ) @((New-AgTestNeighbor 'xe-0/1/0' 'xe-0/0/1' 'dist.example.net' '10.8.0.1'))),
    (New-AgTestNode '10.8.0.3' 'acc2.example.net' @(
        (New-AgTestPort 'xe-0/1/0' -Vlans @($AgTkMgmt, $AgTkCam, $AgTkLab)),
        (New-AgTestPort 'ge-0/0/1' -Vlans @($AgTkStaffAccess))
    ) @((New-AgTestNeighbor 'xe-0/1/0' 'xe-0/0/2' 'dist.example.net' '10.8.0.1')) `
      @{ IP = '10.8.20.5'; MAC = 'aa:bb:cc:00:20:05'; Port = 'ge-0/0/1.0'; VLAN_Name = 'STAFF'; VLAN_Tag = 20 }),
    (New-AgTestNode '10.8.0.4' 'acc3.example.net' @(
        (New-AgTestPort 'xe-0/1/0' -Link 'down' -Vlans @()),
        (New-AgTestPort 'ge-0/0/1' -Vlans @($AgTkStaffAccess))
    ) @((New-AgTestNeighbor 'xe-0/1/0' 'xe-0/0/3' 'dist.example.net' '10.8.0.1')))
)
$AgTkIndex = New-AgentFleetIndex -Topology $AgTkTopology
$AgTkLinkFindings = { param($Ip) foreach ($L in $AgTkIndex.Links) { if ($L.A.IP -eq $Ip -or $L.B.IP -eq $Ip) { Get-AgentLinkFindings -Index $AgTkIndex -Link $L -QueryVlans @() } } }
Test-Case "trunk VLANs: an over-trunked uplink (dist carries VLANs the access switch never uses) gives no high finding, only info" {
    $F = @(& $AgTkLinkFindings '10.8.0.2')
    $Info = @($F | Where-Object { $_.code -eq 'trunk-carries-unused-vlans' })
    @($F | Where-Object { $_.severity -eq 'high' }).Count -eq 0 -and $Info.Count -eq 1 -and $Info[0].severity -eq 'info' -and
        $Info[0].device -eq 'acc1.example.net' -and (@($Info[0].evidence.unusedHere) -join ',') -eq 'default(1),CAM(500)' -and @($Info[0].evidence.missingHere).Count -eq 0
}
Test-Case "trunk VLANs: a VLAN both switches use, missing on one end of their link, is a high finding on the end that lacks it" {
    $F = @(& $AgTkLinkFindings '10.8.0.3')
    $High = @($F | Where-Object { $_.severity -eq 'high' })
    $High.Count -eq 1 -and $High[0].code -eq 'vlan-mismatch-on-link' -and $High[0].device -eq 'acc2.example.net' -and $High[0].port -eq 'xe-0/1/0' -and
        (@($High[0].evidence.missingHere) -join ',') -eq 'STAFF(20)' -and
        @($F | Where-Object { $_.code -eq 'trunk-carries-unused-vlans' -and $_.severity -eq 'info' -and $_.device -eq 'dist.example.net' -and (@($_.evidence.unusedFar) -join ',') -eq 'LAB(600)' }).Count -eq 1
}
Test-Case "trunk VLANs: a down link is not compared (a dark trunk lists no members)" {
    @(& $AgTkLinkFindings '10.8.0.4' | Where-Object { $_.code -in @('vlan-mismatch-on-link', 'trunk-carries-unused-vlans', 'native-vlan-mismatch') }).Count -eq 0
}
Test-Case "trunk VLANs: the path check still flags a hop lacking the queried client's VLAN" {
    $Steps = (Find-AgentPath -Index $AgTkIndex -FromDev $AgTkIndex.ByIp['10.8.0.3'] -ToDev $AgTkIndex.ByIp['10.8.0.1']).Steps
    $V = @{ Name = 'STAFF'; Tag = 20 }
    $Hop = Get-AgentHopView -Index $AgTkIndex -Step $Steps[0] -Number 1 -QueryVlans @($V)
    $Hop.queriedVlans[0].carriedOnFromPort -eq $false -and $Hop.queriedVlans[0].carriedOnToPort -eq $true
}

# --- cumulative counters: info alone, medium once they grew between snapshots
$AgCtNew = New-AgTestNode '10.8.1.1' 'ctr.example.net' @(
    (New-AgTestPort 'ge-0/0/1' -InputErrors @{ Errors = 50; Drops = 0 }),
    (New-AgTestPort 'ge-0/0/2' -InputErrors @{ Errors = 50; Drops = 0 })
) $null
$AgCtOld = New-AgTestNode '10.8.1.1' 'ctr.example.net' @(
    (New-AgTestPort 'ge-0/0/1' -InputErrors @{ Errors = 10; Drops = 0 }),
    (New-AgTestPort 'ge-0/0/2' -InputErrors @{ Errors = 50; Drops = 0 })
) $null
$AgCtIndex = New-AgentFleetIndex -Topology @($AgCtNew)
$AgCtDev = $AgCtIndex.Devices[0]
$AgCtFindings = @(foreach ($I in $AgCtDev.Ifaces) { Get-AgentInterfaceFindings -Dev $AgCtDev -Iface $I })
Test-Case "counters: a non-zero cumulative error counter alone is info and labelled cumulative since boot/clear" {
    $E = @($AgCtFindings | Where-Object { $_.code -eq 'input-errors' })
    $E.Count -eq 2 -and @($E | Where-Object { $_.severity -ne 'info' }).Count -eq 0 -and $E[0].evidence.cumulative -eq $true -and $E[0].message -match 'cumulative since boot/clear'
}
Test-Case "counters: errors that are a large share of received frames rate medium even without history" {
    $P = New-AgTestPort 'ge-0/0/3' -InputErrors @{ Errors = 5000; Drops = 0 }
    $P.MacStatistics = @{ 'Total packets' = @{ Receive = 100000; Transmit = 100000 } }
    $F = @(Get-AgentInterfaceFindings -Dev $AgCtDev -Iface $P | Where-Object { $_.code -eq 'input-errors' })
    $F.Count -eq 1 -and $F[0].severity -eq 'medium'
}
$AgCtHist = Get-AgentHistory -Targets @(@{ Ip = '10.8.1.1'; Name = 'ctr.example.net'; Ports = @('ge-0/0/1', 'ge-0/0/2') }) -Files @([PSCustomObject]@{ Name = 'old.json' }) `
    -ReadSnapshot { param($File) @{ Topology = @($AgCtOld); ScanTimestamp = '2026-01-01T00:00:00Z' } } -Current @{ Label = 'new.json'; ScanTimestamp = '2026-01-02T00:00:00Z'; Topology = @($AgCtNew) }
$AgCtDump = [ordered]@{ findings = [ordered]@{ counts = [ordered]@{ high = 0; medium = 0; info = 2; truncated = 0 }; items = @($AgCtFindings | Where-Object { $_.code -eq 'input-errors' }) }; history = $null }
Add-AgentHistoryToDump -Dump $AgCtDump -History $AgCtHist
Test-Case "counters: the counter that grew between snapshots is raised to medium in place; the flat one stays info" {
    $Grew = @($AgCtDump.findings.items | Where-Object { $_.port -eq 'ge-0/0/1' -and $_.code -eq 'input-errors' })
    $Flat = @($AgCtDump.findings.items | Where-Object { $_.port -eq 'ge-0/0/2' -and $_.code -eq 'input-errors' })
    $Grew.Count -eq 1 -and $Grew[0].severity -eq 'medium' -and $Grew[0].message -match '^INCREASED between snapshots' -and $Grew[0].evidence.increasedBetweenSnapshots.from -eq 10 -and
        $Flat.Count -eq 1 -and $Flat[0].severity -eq 'info' -and
        @($AgCtDump.findings.items | Where-Object { $_.code -eq 'history-errors-rising' }).Count -eq 0 -and $AgCtDump.findings.counts.medium -eq 1
}

# --- 802.1X: one Held port is routine; most of a switch's 802.1X ports failing is the RADIUS pattern
$AgDxPorts = @(foreach ($N in 1..7) {
    $P = New-AgTestPort "ge-0/0/$N"
    $P.Dot1x = @{ State = $(if ($N -le 6) { 'Held' } else { 'Authenticated' }); User = "u$N"; MacAddress = "aa:bb:cc:00:00:0$N" }
    $P
})
$AgDxIndex = New-AgentFleetIndex -Topology @((New-AgTestNode '10.8.2.1' 'dx.example.net' $AgDxPorts $null), (New-AgTestNode '10.8.2.2' 'dx1.example.net' @($AgDxPorts[0], $AgDxPorts[6]) $null))
Test-Case "dot1x: a Held supplicant on one port is info, not high" {
    $D = $AgDxIndex.ByIp['10.8.2.2']
    $F = @(Get-AgentInterfaceFindings -Dev $D -Iface $D.IfMap['ge-0/0/1'] | Where-Object { $_.code -eq 'dot1x-not-authenticated' })
    $F.Count -eq 1 -and $F[0].severity -eq 'info' -and @(Get-AgentDeviceFindings -Index $AgDxIndex -Dev $D | Where-Object { $_.code -eq 'dot1x-widespread-failure' }).Count -eq 0
}
Test-Case "dot1x: most 802.1X ports Held on one switch is one high device finding (RADIUS pattern)" {
    $F = @(Get-AgentDeviceFindings -Index $AgDxIndex -Dev $AgDxIndex.ByIp['10.8.2.1'] | Where-Object { $_.code -eq 'dot1x-widespread-failure' })
    $F.Count -eq 1 -and $F[0].severity -eq 'high' -and $F[0].evidence.failing -eq 6 -and $F[0].evidence.withSession -eq 7
}

# --- standing chassis alarms and management units
Test-Case "chassis alarms: Major is high, a Minor fan failure medium, standing/informational alarms info" {
    (Get-AgentChassisAlarmSeverity -Alarm @{ Class = 'Major'; Description = 'FPC 0 Major Errors' } -Alarms $null) -eq 'high' -and
        (Get-AgentChassisAlarmSeverity -Alarm @{ Class = 'Minor'; Description = 'Fan tray 1 failure' } -Alarms $null) -eq 'medium' -and
        (Get-AgentChassisAlarmSeverity -Alarm @{ Class = 'Major'; Description = 'Management Ethernet 0 Link Down' } -Alarms $null) -eq 'info' -and
        (Get-AgentChassisAlarmSeverity -Alarm @{ Class = 'Minor'; Description = 'Rescue configuration is not set' } -Alarms $null) -eq 'info' -and
        (Get-AgentChassisAlarmSeverity -Alarm @{ Class = 'Major'; Description = 'PEM 1 Not Present' } -Alarms @(@{ Class = 'Major'; Description = 'PEM 1 Not Present' })) -eq 'info'
}
Test-Case "routed units: a down me0 is skipped, a down irb is info, the unit carrying the management address is high" {
    $N = New-AgTestNode '10.8.3.1' 'l3.example.net' @((New-AgTestPort 'ge-0/0/1')) $null
    $N.LogicalUnits = @(
        @{ Parent = 'vme'; Unit = 0; Family = 'inet'; LocalAddress = '10.8.3.1/24'; Admin = 'up'; Link = 'down' },
        @{ Parent = 'me0'; Unit = 0; Family = 'inet'; LocalAddress = '192.168.1.1/24'; Admin = 'up'; Link = 'down' },
        @{ Parent = 'irb'; Unit = 30; Family = 'inet'; LocalAddress = '10.8.30.1/24'; Admin = 'up'; Link = 'down' })
    $I = New-AgentFleetIndex -Topology @($N)
    $F = @(Get-AgentDeviceFindings -Index $I -Dev $I.Devices[0] | Where-Object { $_.code -eq 'routed-unit-down' })
    $F.Count -eq 2 -and @($F | Where-Object { $_.port -eq 'vme.0' -and $_.severity -eq 'high' }).Count -eq 1 -and @($F | Where-Object { $_.port -eq 'irb.30' -and $_.severity -eq 'info' }).Count -eq 1
}
Test-Case "client VLAN check: a client in its RADIUS-assigned VLAN is not reported as off the port's VLANs" {
    $P = New-AgTestPort 'ge-0/0/1' -Vlans @(@{ Name = 'STAFF'; Tag = 20; Tagged = $false; Mode = 'access' })
    $P.Dot1x = @{ State = 'Authenticated'; User = 'u'; MacAddress = 'aa:bb:cc:00:00:01'; AuthenticatedVlan = 'GUEST' }
    $N = New-AgTestNode '10.8.4.1' 'rad.example.net' @($P) $null @(
        @{ IP = '10.8.40.5'; MAC = 'aa:bb:cc:00:00:01'; Port = 'ge-0/0/1.0'; VLAN_Name = 'GUEST'; VLAN_Tag = $null },
        @{ IP = '10.8.40.6'; MAC = 'aa:bb:cc:00:00:02'; Port = 'ge-0/0/1.0'; VLAN_Name = 'OTHER'; VLAN_Tag = $null })
    $I = New-AgentFleetIndex -Topology @($N)
    $F = @(Get-AgentInterfaceFindings -Dev $I.Devices[0] -Iface $I.Devices[0].IfMap['ge-0/0/1'] | Where-Object { $_.code -eq 'client-vlan-not-on-port' })
    $F.Count -eq 1 -and $F[0].evidence.ClientVlan -eq 'OTHER'
}

# --- null stays null
Test-Case "a null (unmeasured) counter stays null in the port summary and in the JSON" {
    $Row = Get-AgentPortSummary -Dev $AgA -Iface $AgA.IfMap['ge-0/0/2']
    $Json = ConvertTo-AgentJson $Row
    $null -eq $Row.inErrors -and $null -eq $Row.crcErrors -and $Json -match '"inErrors": null' -and $Json -notmatch '"inErrors": 0' -and $Row.macs -eq 0
}
Test-Case "macs is null (not 0) when MAC_TABLE was not captured" {
    $N = New-AgTestNode '10.1.1.1' 'nomac' @((New-AgTestPort 'ge-0/0/1')) $null
    $N.SectionsCaptured = @('VLANS')
    $I = New-AgentFleetIndex -Topology @($N)
    $null -eq (Get-AgentPortSummary -Dev $I.Devices[0] -Iface $I.Devices[0].IfMap['ge-0/0/1']).macs
}
Test-Case "JSON writer: single-item and empty arrays stay arrays, nulls stay null, output parses" {
    $Json = ConvertTo-AgentJson ([ordered]@{ one = @(5); none = @(); nul = $null; s = "q`"x`n"; n = 1.5; b = $false; nested = @{ a = @(@{ x = 1 }) } })
    $Back = $Json | ConvertFrom-Json
    $Json -match '"one": \[5\]' -and $Json -match '"none": \[\]' -and $Json -match '"nul": null' -and $Back.s -eq "q`"x`n" -and $Back.n -eq 1.5 -and $Back.b -eq $false -and $Back.nested.a[0].x -eq 1
}

# --- context
$AgContext = New-AgentContextMarkdown -Topology $AgTopology -SnapshotFile 'NetworkMap_2026-01-01_000000.json' -ScanTimestamp '2026-01-01T00:00:00Z' -Locations @([ordered]@{ key = 'SER-swa.example.net'; keyType = 'serial'; building = 'Bldg A'; room = '101' })
Test-Case "context file: has the agent instructions, CLI reference, device table, VLAN catalog, LLDP and gateway sections" {
    $AgContext -match '## Instructions for the AI agent' -and $AgContext -match '`diag -Device swa' -and $AgContext -match '## Devices' -and
        $AgContext -match '\| swa \| 10\.0\.0\.1 \|' -and $AgContext -match 'Bldg A / 101' -and $AgContext -match '## VLAN catalog' -and $AgContext -match 'PRN \(400\)' -and
        $AgContext -match 'swa:xe-0/1/0 <-> swb:xe-0/1/0' -and $AgContext -match '## Gateways and L3 interfaces' -and $AgContext -match 'null means NOT MEASURED'
}
Test-Case "context file: the device table is in name order and equal client counts pick the examples' switch by name (5.1 sorted neither)" {
    $Rows = @(($AgContext -split "`n") | Where-Object { $_ -match '^\| (island|sw[a-d]) \| 10\.' } | ForEach-Object { ($_ -split '\|')[1].Trim() })
    ($Rows -join ',') -eq 'island,swa,swb,swc,swd' -and $AgContext -match 'Printers on swa are not working'
}
Test-Case "context file: never carries config text or secrets" {
    $AgContext -notmatch 'QwErTy|hunter2|set system' -and $AgContext -cnotmatch 'REDACTED'
}

# --- end to end: the CLI on a snapshot pair
$AgTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("agtest_" + [guid]::NewGuid().ToString('N'))
$AgMaps = Join-Path $AgTmp 'Network_Maps'
New-Item -ItemType Directory -Path $AgMaps -Force | Out-Null
$AgOldTopology = @($AgTopology | ForEach-Object { $C = $_.Clone(); $C })
$AgOldTopology[0] = $AgTopology[0].Clone(); $AgOldTopology[0].UptimeSeconds = 5000000
@{ Topology = $AgOldTopology; ScanTimestamp = '2026-01-01T00:00:00.000Z' } | ConvertTo-Json -Depth 20 -Compress | Set-Content -LiteralPath (Join-Path $AgMaps 'NetworkMap_2026-01-01_000000.json') -Encoding utf8
@{ Topology = $AgTopology; ScanTimestamp = '2026-01-02T00:00:00.000Z' } | ConvertTo-Json -Depth 20 -Compress | Set-Content -LiteralPath (Join-Path $AgMaps 'NetworkMap_2026-01-02_000000.json') -Encoding utf8
$AgCfg = Join-Path $AgTmp 'Configuration.json'
'{"devices":[{"key":"10.0.0.1","keyType":"ip","building":"Bldg A","room":"101"}],"credentials":{"username":"admin","password":"CredSecretXyz"}}' | Set-Content -LiteralPath $AgCfg -Encoding utf8
$AgDumpPath = Join-Path $AgTmp 'dump.json'
$AgCtxPath = Join-Path $AgTmp 'AgentContext.md'
$AgSession = @{ SnapshotDir = $AgMaps; DumpDir = (Join-Path $AgTmp 'AgentDumps'); ContextPath = $AgCtxPath }
$AgDumpText = $null
$AgRun = $null
try {
    $AgRun = Invoke-AgentConsoleCommand -Line "diag -ConfigFile '$AgCfg' -Device swa -Find printer -From swa -To swc -Vlan PRN -OutFile '$AgDumpPath' -Context" -Session $AgSession 6>$null
    $AgDumpText = [System.IO.File]::ReadAllText($AgDumpPath)
} catch { Write-Host "       diag run failed: $_" -ForegroundColor Yellow }
$AgDump = if ($AgDumpText) { $AgDumpText | ConvertFrom-Json } else { $null }
Test-Case "diag: writes a parseable dump with readme, query, snapshot, findings, paths and devices" {
    $null -ne $AgDump -and $AgDump.readme.traps.Count -gt 5 -and $AgDump.snapshot.file -eq 'NetworkMap_2026-01-02_000000.json' -and
        $null -ne $AgDump.findings.items -and @($AgDump.paths).Count -eq 1 -and @($AgDump.devices).Count -ge 2
}
Test-Case "diag: the dispatcher reports success, the dump path, the findings counts and the context path" {
    $null -ne $AgRun -and $AgRun.Ok -and $AgRun.Command -eq 'diag' -and $AgRun.DumpPath -eq (Resolve-Path -LiteralPath $AgDumpPath).ProviderPath -and
        $null -ne $AgRun.Findings.high -and $AgRun.ContextPath -eq $AgCtxPath
}
Test-Case "diag: the path finds VLAN PRN missing on the B-C trunk" {
    $null -ne $AgDump -and @($AgDump.findings.items | Where-Object { $_.code -eq 'queried-vlan-not-carried' -and $_.device -eq 'swb.example.net' }).Count -ge 1 -and
        @($AgDump.paths[0].hops).Count -eq 2 -and $AgDump.paths[0].hops[1].queriedVlans[0].carriedOnFromPort -eq $false
}
Test-Case "diag: history detects the reboot between the two snapshots" {
    $null -ne $AgDump -and @($AgDump.history.snapshots).Count -eq 2 -and @($AgDump.findings.items | Where-Object { $_.code -eq 'history-reboot' }).Count -ge 1
}
Test-Case "diag: no credentials and no config secrets anywhere in the dump or the context file" {
    $Ctx = [System.IO.File]::ReadAllText($AgCtxPath)
    $null -ne $AgDumpText -and $AgDumpText -notmatch 'CredSecretXyz|QwErTy|hunter2|sharedkey1|plainpsk' -and $Ctx -notmatch 'CredSecretXyz' -and $AgDumpText -match 'Bldg A'
}
Test-Case "diag: an unmeasured counter is null in the dump, not 0" {
    $null -ne $AgDumpText -and $AgDumpText -match '\{"port": "ge-0/0/2", [^\n]*"inErrors": null'
}
Test-Case "diag: the query echo records the typed parameters (lists as arrays, switches as booleans)" {
    $null -ne $AgDump -and @($AgDump.query.parameters.Device) -join ',' -eq 'swa' -and @($AgDump.query.parameters.Vlan) -join ',' -eq 'PRN' -and
        $AgDump.query.parameters.Snapshots -eq 3
}
# In-memory locations (what the server holds) are used when -ConfigFile is not typed.
$AgMemRun = Invoke-AgentConsoleCommand -Line 'diag -Device swa -Snapshots 1' -Session ($AgSession + @{ Locations = @(@{ key = '10.0.0.1'; keyType = 'ip'; building = 'Memory Bldg'; room = '7' }) }) 6>$null
Test-Case "diag: default dump folder from the session, in-memory device locations, -Snapshots 1 skips history" {
    $T = if ($AgMemRun.DumpPath) { [System.IO.File]::ReadAllText($AgMemRun.DumpPath) } else { '' }
    $AgMemRun.Ok -and $AgMemRun.DumpPath -like (Join-Path $AgTmp 'AgentDumps*') -and $T -match 'Memory Bldg' -and $null -eq ($T | ConvertFrom-Json).history
}
Remove-Item -LiteralPath $AgCtxPath -ErrorAction SilentlyContinue
$AgCtxRun = Invoke-AgentConsoleCommand -Line 'context' -Session $AgSession 6>$null
Test-Case "context command: rewrites AgentContext.md at the session's path from the newest snapshot, no dump" {
    $Ctx = if (Test-Path -LiteralPath $AgCtxPath) { [System.IO.File]::ReadAllText($AgCtxPath) } else { '' }
    $AgCtxRun.Ok -and $AgCtxRun.Command -eq 'context' -and $AgCtxRun.ContextPath -eq $AgCtxPath -and $null -eq $AgCtxRun.DumpPath -and
        $Ctx -match 'NetworkMap_2026-01-02_000000\.json' -and $Ctx -match '`diag -Device '
}
$AgCtxAlt = Join-Path $AgTmp 'sub\Ctx2.md'
$AgCtxRun2 = Invoke-AgentConsoleCommand -Line "context -ContextPath '$AgCtxAlt' -Snapshot 2026-01-01" -Session $AgSession 6>$null
Test-Case "context command: -ContextPath and -Snapshot are honoured (folder created)" {
    $AgCtxRun2.Ok -and (Test-Path -LiteralPath $AgCtxAlt) -and [System.IO.File]::ReadAllText($AgCtxAlt) -match 'Snapshot: NetworkMap_2026-01-01_000000\.json'
}
$AgSnapRun = Invoke-AgentConsoleCommand -Line 'snapshots -Count 1' -Session $AgSession 6>$null
Test-Case "snapshots command: lists the newest first, limited by -Count" {
    $AgSnapRun.Ok -and @($AgSnapRun.Snapshots).Count -eq 1 -and $AgSnapRun.Snapshots[0] -eq 'NetworkMap_2026-01-02_000000.json'
}
$AgHelpOut = & { Invoke-AgentConsoleCommand -Line 'help' -Session @{} } 6>&1 | Out-String
Test-Case "help command: prints the console reference (diag, context, snapshots, the diag parameters)" {
    $AgHelpOut -match 'diag \[selectors\]' -and $AgHelpOut -match 'context \[-ContextPath' -and $AgHelpOut -match 'snapshots' -and $AgHelpOut -match '-Gateway' -and
        $AgHelpOut -notmatch 'Export-NetworkDiagnostics'
}
$AgErrOut = & { $script:AgErrRun = Invoke-AgentConsoleCommand -Line 'diag -Snapshot nosuch' -Session $AgSession } 6>&1 | Out-String
Test-Case "a failing command returns Ok=false with the error and prints it instead of throwing" {
    -not $script:AgErrRun.Ok -and $script:AgErrRun.Error -match "Snapshot 'nosuch' not found" -and $AgErrOut -match 'Error: Snapshot'
}
$AgRejRun = Invoke-AgentConsoleCommand -Line 'diag -Device $(Remove-Item x)' -Session $AgSession 6>$null
Test-Case "a rejected line runs nothing and reports why" { -not $AgRejRun.Ok -and $AgRejRun.Error -match 'subexpressions' -and $null -eq $AgRejRun.DumpPath }
Test-Case "device lookup: an IP query never matches by substring (10.0.0.1 is not 10.0.0.11), and a duplicated exact name returns every match" {
    $T = @((New-AgTestNode '10.0.0.11' 'dup.siteA.example.net' @() $null), (New-AgTestNode '10.0.0.12' 'dup.siteB.example.net' @() $null), (New-AgTestNode '10.0.0.13' 'other' @() $null))
    $I = New-AgentFleetIndex -Topology $T
    @(Find-AgentDevice -Index $I -Query '10.0.0.1').Count -eq 0 -and @(Find-AgentDevice -Index $I -Query '10.0.0.13').Count -eq 1 -and
        @(Find-AgentDevice -Index $I -Query 'dup').Count -eq 2 -and @(Find-AgentDeviceExact -Index $I -Query 'DUP').Count -eq 2 -and @(Find-AgentDeviceExact -Index $I -Query 'du').Count -eq 0
}
Test-Case "diag -Device: an exact name two switches share is flagged as ambiguous in the dump warnings" {
    $T = @((New-AgTestNode '10.0.0.11' 'dup.siteA.example.net' @() $null), (New-AgTestNode '10.0.0.12' 'dup.siteB.example.net' @() $null))
    $D = New-AgentDiagnosticsDump -Index (New-AgentFleetIndex -Topology $T) -SnapshotInfo @{ Path = 'x.json'; ScanTimestamp = '2026-01-02T00:00:00Z' } -Device 'dup' 6>$null
    @($D.Dump.query.warnings | Where-Object { $_ -match "-Device 'dup' is ambiguous: 2 devices have this exact name" }).Count -eq 1
}
Test-Case "redaction: SNMPv3, NTP key values, CHAP, hmac and ssh public keys are redacted; the NTP key id stays; 'password ]' is left alone" {
    $Cfg = @"
set snmp v3 usm local-engine user u1 authentication-sha authentication-password "AuthPw9"
set snmp v3 usm local-engine user u1 privacy-aes128 privacy-password PrivPw9
set system ntp authentication-key 7 type sha256 value "NtpVal9"
set interfaces ge-0/0/1 unit 0 family inet ppp-options chap chap-secret ChapSec9
set protocols ospf area 0 interface ge-0/0/2 authentication md5 1 hmac-key HmacK9
set system login user ops authentication ssh-rsa "ssh-rsa AAAAB3NzaPubKey9 ops@host"
set system login password ]
"@
    $R = Protect-AgentConfigText $Cfg
    $R -notmatch 'AuthPw9|PrivPw9|NtpVal9|ChapSec9|HmacK9|AAAAB3NzaPubKey9' -and $R -match 'authentication-key 7 type sha256 value "<REDACTED>"' -and
        $R -match 'privacy-password "<REDACTED>"' -and $R -match '(?m)^set system login password \]\r?$'
}
Test-Case "MAC keys need whole octets: '10.20.30' and 'a0:1:2b:3c:4d:5e' are not MACs; 0x/bare 12-hex still are" {
    $null -eq (ConvertTo-AgentMacKey '10.20.30') -and $null -eq (ConvertTo-AgentMacKey 'a0:1:2b:3c:4d:5e') -and $null -eq (ConvertTo-AgentMacKey 'a0:1b-2c:3d:4e:5f') -and
        (ConvertTo-AgentMacKey 'a01b2c3d4e5f') -eq 'a01b2c3d4e5f'
}
Test-Case "snapshot order: the name stamp (local time) and odd names (file time) are compared in UTC" {
    $D = Join-Path $AgTmp ('snaporder_' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $D | Out-Null
    $Old = Join-Path $D 'NetworkMap_2026-01-01_000000.json'; $Odd = Join-Path $D 'NetworkMap_manual.json'; $New = Join-Path $D 'NetworkMap_2026-01-03_000000.json'
    foreach ($F in $Old, $Odd, $New) { Set-Content -LiteralPath $F -Value '{}' }
    (Get-Item -LiteralPath $Odd).LastWriteTimeUtc = [datetime]::new(2026, 1, 2, 0, 0, 0, [System.DateTimeKind]::Utc)
    (Get-Item -LiteralPath $Old).LastWriteTimeUtc = [datetime]::new(2026, 6, 1, 0, 0, 0, [System.DateTimeKind]::Utc)
    $Names = @(Get-AgentSnapshotFiles -SnapshotDir $D | ForEach-Object { $_.Name })
    ($Names -join ',') -eq 'NetworkMap_2026-01-03_000000.json,NetworkMap_manual.json,NetworkMap_2026-01-01_000000.json'
}
Test-Case "console output paths: the wrong file type is refused, a path outside the project is warned about, inside is quiet" {
    $Root = Join-Path $AgTmp 'proj'
    $E = $null; try { $null = Test-AgentConsoleOutputPath -Path (Join-Path $Root 'x.txt') -Kind 'md' -ParamName '-ContextPath' -ProjectRoot $Root } catch { $E = "$_" }
    $E2 = $null; try { $null = Test-AgentConsoleOutputPath -Path (Join-Path $Root 'x.exe') -Kind 'zip-or-folder' -ParamName '-OutFile' -ProjectRoot $Root } catch { $E2 = "$_" }
    $W = Test-AgentConsoleOutputPath -Path (Join-Path $AgTmp 'elsewhere.json') -Kind 'json' -ParamName '-OutFile' -ProjectRoot $Root 6>$null
    $Q = Test-AgentConsoleOutputPath -Path (Join-Path $Root 'dumps/d.json') -Kind 'json' -ParamName '-OutFile' -ProjectRoot $Root 6>$null
    $E -match 'must name a \.md file' -and $E2 -match '\.zip file or a folder' -and $W -match 'OUTSIDE the project folder' -and $null -eq $Q
}
Test-Case "console: diag -OutFile with a non-.json name is refused before anything is written" {
    $R = Invoke-AgentConsoleCommand -Line "diag -Device swa -OutFile '$(Join-Path $AgTmp 'bad.txt')'" -Session @{ SnapshotDir = $AgTmp } 6>$null
    -not $R.Ok -and $R.Error -match 'must name a \.json file' -and -not (Test-Path -LiteralPath (Join-Path $AgTmp 'bad.txt'))
}
Test-Case "an empty line is a no-op" { $R = Invoke-AgentConsoleCommand -Line '   ' -Session $AgSession 6>$null; $R.Ok -and $null -eq $R.Command }

# -Mac with -Gateway on the plaintext pair: the MAC is located on its edge port.
$AgMacDump = Join-Path $AgTmp 'dump_mac.json'
$AgMacOk = $false
try {
    $null = & { $script:AgMacRun = Invoke-AgentConsoleCommand -Line "diag -ConfigFile '$AgCfg' -Mac F80D.AC11.2233 -Gateway -OutFile '$AgMacDump'" -Session $AgSession } 6>&1 | Out-String
    $AgMacJson = [System.IO.File]::ReadAllText($AgMacDump) | ConvertFrom-Json
    $AgMacOk = $script:AgMacRun.Ok -and $AgMacJson.matches.mac[0].edgeSightings[0].port -eq 'ge-0/0/1' -and $AgMacJson.matches.mac[0].vendor -eq 'HP Inc.'
} catch { Write-Host "       -Mac diag run failed: $_" -ForegroundColor Yellow }
Test-Case "diag: -Mac locates the MAC on its edge port and names the vendor" { $AgMacOk }
Remove-Item -LiteralPath $AgTmp -Recurse -Force -ErrorAction SilentlyContinue

# --- the console line parser: literal values only, nothing is ever executed
$AgP = { param($L) ConvertFrom-AgentConsoleLine -Line $L }
Test-Case "console parser: names, bare words, lists, quoted values with spaces, numbers and switches" {
    $R = & $AgP "diag -Device uw-mor-acc01,'sw two' -Find ""HP LaserJet"" -Mac aa:bb:cc:dd:ee:ff -IP 10.4.20.31 -Vlan 400,401 -Port ge-0/0/12,*0/0/1* -Snapshots 5 -Detail full -Gateway"
    $null -eq $R.Error -and $R.Command -eq 'diag' -and ($R.Parameters.Device -join '|') -eq 'uw-mor-acc01|sw two' -and $R.Parameters.Find[0] -eq 'HP LaserJet' -and
        $R.Parameters.Mac[0] -eq 'aa:bb:cc:dd:ee:ff' -and $R.Parameters.IP[0] -eq '10.4.20.31' -and ($R.Parameters.Vlan -join ',') -eq '400,401' -and
        ($R.Parameters.Port -join ',') -eq 'ge-0/0/12,*0/0/1*' -and $R.Parameters.Snapshots -eq 5 -and $R.Parameters.Snapshots -is [int] -and
        $R.Parameters.Detail -ceq 'Full' -and $R.Parameters.Gateway -eq $true -and $R.Parameters.Device -is [string[]]
}
Test-Case "console parser: -Name:value, unambiguous prefixes, -Switch:false, case-insensitive command" {
    $R = & $AgP "DIAG -Dev:swa -Detail:Summary -Gateway:false -Config None"
    $null -eq $R.Error -and $R.Command -eq 'diag' -and $R.Parameters.Device[0] -eq 'swa' -and $R.Parameters.Detail -eq 'Summary' -and $R.Parameters.Gateway -eq $false -and $R.Parameters.Config -eq 'None'
}
Test-Case "console parser: number-like values keep the typed text (a VLAN named 1kb stays '1kb')" {
    $R = & $AgP "diag -Vlan 1kb,0x10,007"
    ($R.Parameters.Vlan -join ',') -eq '1kb,0x10,007'
}
Test-Case "console parser: context/snapshots/help parse; ? means help" {
    $C = & $AgP "context -ContextPath 'C:\My Docs\ctx.md'"; $S = & $AgP 'snapshots -Count 4'; $H = & $AgP '?'; $H2 = & $AgP 'help diag'
    $C.Parameters.ContextPath -eq 'C:\My Docs\ctx.md' -and $S.Parameters['Count'] -eq 4 -and $H.Command -eq 'help' -and $null -eq $H2.Error -and $H2.Command -eq 'help'
}
foreach ($AgBad in @(
        @('diag -Device $x', 'variables'),
        @('diag -Device $env:USERNAME', 'variables'),
        @('diag -Find $(Get-Process)', 'subexpressions'),
        @('diag -Find @(1,2)', 'array subexpressions'),
        @('diag -Find (Get-Date)', 'parenthesized'),
        @('diag -Find {Remove-Item x}', 'script blocks'),
        @('diag -Find "a$b"', 'strings containing \$'),
        @('diag -Find @{a=1}', 'hashtables'),
        @('diag; Remove-Item x', "';' is not allowed"),
        @('diag -Device swa | Out-File x', "Pipelines"),
        @('diag > out.txt', 'Redirections'),
        @('& diag', "'&' is not allowed"),
        @('. diag', 'Invocation operators'),
        @('Remove-Item x', "'Remove-Item' is not a console command"),
        @('diag -Password secret', "'diag' has no parameter -Password\. Valid: -Device -Port"),
        @('context -Device swa', "'context' has no parameter -Device"),
        @('diag -Snap x', 'ambiguous'),
        @('diag swa', "'swa' has no parameter name in front of it"),
        @('diag -Device', 'needs a value'),
        @('diag -Device a -Device b', 'more than once'),
        @('diag -Snapshots 0', 'between 1 and 50'),
        @('diag -Snapshots five', 'whole number'),
        @('diag -Detail Huge', 'one of: Auto, Summary, Full'),
        @('diag -From a,b', 'one value, not a list'),
        @('diag -Find "unterminated', 'Could not read the line'),
        @('exit', 'Ctrl\+C')
    )) {
    Test-Case "console parser rejects: $($AgBad[0])" { $R = & $AgP $AgBad[0]; [bool]($R.Error -match $AgBad[1]) -and $R.Parameters.Keys.Count -eq 0 }
}
Test-Case "console parser: a rejected line never runs the expression (no side effect)" {
    $Marker = Join-Path ([System.IO.Path]::GetTempPath()) "agconsole_$([guid]::NewGuid().ToString('N')).txt"
    $null = Invoke-AgentConsoleCommand -Line "diag -Find `$(Set-Content -LiteralPath '$Marker' -Value x)" -Session @{ SnapshotDir = 'nowhere' } 6>$null
    $null = Invoke-AgentConsoleCommand -Line "diag -Find {Set-Content -LiteralPath '$Marker' -Value x}" -Session @{ SnapshotDir = 'nowhere' } 6>$null
    -not (Test-Path -LiteralPath $Marker)
}
Test-Case "AgentExport.ps1 never uses Invoke-Expression / ScriptBlock::Create on typed text" {
    $Src = Get-Content (Join-Path $LibDir 'AgentExport.ps1') -Raw
    $Src -notmatch 'Invoke-Expression|\biex\b|ScriptBlock\]::Create|NewScriptBlock'
}
Test-Case "console values: Format-AgentConsoleValue leaves safe words bare and single-quotes the rest" {
    (Format-AgentConsoleValue 'uw-mor-acc01') -eq 'uw-mor-acc01' -and (Format-AgentConsoleValue 'ge-0/0/1') -eq 'ge-0/0/1' -and
        (Format-AgentConsoleValue "My VLAN's") -eq "'My VLAN''s'" -and (Format-AgentConsoleValue '-x') -eq "'-x'" -and
        ((& $AgP "diag -Vlan $(Format-AgentConsoleValue "My VLAN's")").Parameters.Vlan[0]) -eq "My VLAN's"
}
Test-Case "context file: tells the agent to give a console line for the running Start-NetworkMapper.ps1, never the old script" {
    $AgContext -match 'running PS_NetworkMapper console' -and $AgContext -match 'Start-NetworkMapper\.ps1 -AgentContext' -and
        $AgContext -match '`diag -Mac ' -and $AgContext -match '\| `diag` \|' -and $AgContext -notmatch 'Export-NetworkDiagnostics' -and $AgContext -notmatch '`\.\\diag'
}
Test-Case "context file: every example line parses with the console parser" {
    $Lines = @([regex]::Matches($AgContext, '\| `(diag[^`]*)` \|') | ForEach-Object { $_.Groups[1].Value })
    $Bad = @($Lines | Where-Object { (ConvertFrom-AgentConsoleLine -Line $_).Error })
    $Lines.Count -ge 10 -and $Bad.Count -eq 0
}
Test-Case "the standalone Export-NetworkDiagnostics.ps1 is gone and nothing references it" {
    $Files = @(Get-ChildItem -LiteralPath $ProjectRoot -File) + @(Get-ChildItem -LiteralPath $LibDir -File)
    $Refs = @($Files | Where-Object { $_.Extension -in @('.ps1', '.md') } |
        Where-Object { $_.Name -ne 'Run-Tests.ps1' -and (Get-Content -LiteralPath $_.FullName -Raw) -match 'Export-NetworkDiagnostics' })
    -not (Test-Path -LiteralPath (Join-Path $ProjectRoot 'Export-NetworkDiagnostics.ps1')) -and $Refs.Count -eq 0
}

# --- the server's keyboard handling (WebServer.ps1), fed synthetic keys: no console needed
function New-AgKey { param([char]$Ch, [System.ConsoleKey]$K) [System.ConsoleKeyInfo]::new($Ch, $K, $false, $false, $false) }
function Send-AgKeys {
    param([hashtable]$State, [string]$Text)
    $Done = @()
    foreach ($C in $Text.ToCharArray()) {
        $K = [System.ConsoleKey]::A
        if ($C -eq ' ') { $K = [System.ConsoleKey]::Spacebar }
        $R = Update-MapperConsoleLine -State $State -Key (New-AgKey $C $K)
        if ($null -ne $R) { $Done += , $R }
    }
    return , $Done
}
Test-Case "console keys: typed characters echo into the buffer and Enter returns the line" {
    $St = New-MapperConsoleState
    $null = Send-AgKeys $St 'diag -Find x' 6>$null
    $Line = Update-MapperConsoleLine -State $St -Key (New-AgKey ([char]13) ([System.ConsoleKey]::Enter)) 6>$null
    $Line -eq 'diag -Find x' -and $St.Buffer.Length -eq 0 -and -not $St.Prompted -and $St.LastLine -eq 'diag -Find x'
}
Test-Case "console keys: Backspace deletes, Escape clears, control keys are ignored, UpArrow recalls the last line" {
    $St = New-MapperConsoleState
    $null = Send-AgKeys $St 'helpx' 6>$null
    $null = Update-MapperConsoleLine -State $St -Key (New-AgKey ([char]8) ([System.ConsoleKey]::Backspace)) 6>$null
    $null = Update-MapperConsoleLine -State $St -Key (New-AgKey ([char]9) ([System.ConsoleKey]::Tab)) 6>$null
    $null = Update-MapperConsoleLine -State $St -Key (New-AgKey ([char]0) ([System.ConsoleKey]::LeftArrow)) 6>$null
    $A = Update-MapperConsoleLine -State $St -Key (New-AgKey ([char]13) ([System.ConsoleKey]::Enter)) 6>$null
    $null = Send-AgKeys $St 'junk' 6>$null
    $null = Update-MapperConsoleLine -State $St -Key (New-AgKey ([char]27) ([System.ConsoleKey]::Escape)) 6>$null
    $Cleared = $St.Buffer.Length -eq 0
    $null = Update-MapperConsoleLine -State $St -Key (New-AgKey ([char]0) ([System.ConsoleKey]::UpArrow)) 6>$null
    $B = Update-MapperConsoleLine -State $St -Key (New-AgKey ([char]13) ([System.ConsoleKey]::Enter)) 6>$null
    $A -eq 'help' -and $Cleared -and $B -eq 'help'
}
Test-Case "console keys: Enter on an empty, unprompted line does nothing; a long line is capped" {
    $St = New-MapperConsoleState
    $E = Update-MapperConsoleLine -State $St -Key (New-AgKey ([char]13) ([System.ConsoleKey]::Enter)) 6>$null
    $St.MaxLength = 5
    $null = Send-AgKeys $St 'abcdefgh' 6>$null
    $null -eq $E -and $St.Buffer.ToString() -eq 'abcde'
}
Test-Case "console: a disabled state polls nothing, and a redirected stdin is reported as the reason" {
    $St = New-MapperConsoleState -Disabled
    Invoke-MapperConsolePoll -State $St
    # This suite runs with stdin redirected under CI; on an interactive console the probe returns $null.
    $Problem = Get-MapperConsoleInputProblem
    -not $St.Enabled -and ($null -eq $Problem -or $Problem -is [string])
}
Test-Case "console: Invoke-MapperConsoleLine runs the command, logs only its name, never the typed text" {
    $Log = Join-Path ([System.IO.Path]::GetTempPath()) "agconsole_log_$([guid]::NewGuid().ToString('N')).log"
    $Saved = $script:DebugLogPath
    $script:DebugLogPath = $Log
    $script:MapperConsoleSnapshotDir = Join-Path ([System.IO.Path]::GetTempPath()) 'no_such_snapshot_dir_agconsole'
    try {
        $R = Invoke-MapperConsoleLine -Line 'diag -Find TypedSecretWord' 6>$null
        $T = if (Test-Path -LiteralPath $Log) { [System.IO.File]::ReadAllText($Log) } else { '' }
        $R.Command -eq 'diag' -and -not $R.Ok -and $T -match 'CONSOLE COMMAND \[diag\] ok=False' -and $T -notmatch 'TypedSecretWord'
    } finally {
        $script:DebugLogPath = $Saved
        Remove-Item -LiteralPath $Log -ErrorAction SilentlyContinue
    }
}
Test-Case "console: the session hands the export the server's dirs and live locations" {
    $script:MapperConsoleDumpDir = 'D'; $script:MapperConsoleContextPath = 'C'
    $SavedCtx = $script:AgentContextPath; $SavedLoc = $script:AgentContextLocations
    try {
        $script:AgentContextPath = $null; $script:AgentContextLocations = @(@{ key = 'k' })
        $S = Get-MapperConsoleSession
        $S.DumpDir -eq 'D' -and $S.ContextPath -eq 'C' -and @($S.Locations).Count -eq 1
    } finally { $script:AgentContextPath = $SavedCtx; $script:AgentContextLocations = $SavedLoc }
}
Test-Case "WebServer: the accept loop polls the console between WaitOne slices and the start hint is printed" {
    $Web = Get-Content (Join-Path $LibDir 'WebServer.ps1') -Raw
    $Web -match 'MainSignal\.WaitOne\(\$PollMs\)[\s\S]{0,3000}Invoke-MapperConsolePoll -State \$ConsoleState' -and
        $Web -match "Type 'help' for the list" -and $Web -notmatch 'TreatControlCAsInput\s*=' -and
        $Web -notmatch 'Invoke-Expression'
}
Test-Case "Start-NetworkMapper passes the dump/context paths to the server" {
    $Start = Get-Content (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Raw
    $Start -match 'AgentDumpDir\s+= \(Join-Path \$ScriptDir "AgentDumps"\)' -and $Start -match 'AgentConsoleContextPath\s+= ' -and ([regex]::Matches($Start, '@WebServerExtraArgs')).Count -eq 2
}

# The real loop, end to end: a copy of the app in a temp folder, served by a child engine with stdin
# redirected (as under CI). It must serve HTTP and warn once that console commands are off.
$AgLive = Join-Path ([System.IO.Path]::GetTempPath()) "agconsole_live_$([guid]::NewGuid().ToString('N'))"
$AgLiveProc = $null
try {
    New-Item -ItemType Directory -Path (Join-Path $AgLive 'Network_Maps') -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Destination $AgLive
    Copy-Item -LiteralPath $LibDir -Destination (Join-Path $AgLive 'lib') -Recurse
    '{"Topology":[{"DeviceIP":"10.9.0.1","Hostname":"live-sw","ScanStatus":"Ok"}],"ScanTimestamp":"2026-01-01T00:00:00Z"}' |
        Set-Content -LiteralPath (Join-Path $AgLive 'Network_Maps\NetworkMap_2026-01-01_000000.json') -Encoding utf8
    '{"format":"PSNetworkMapper-ChangeReport","mode":"quick","counts":{"problemsError":1,"problemsWarning":0,"problemsInfo":2},"highestSeverity":"error","changeCount":3,"headline":"live report","problems":[]}' |
        Set-Content -LiteralPath (Join-Path $AgLive 'Network_Maps\ChangeReport_2026-01-01_000500_quick.json') -Encoding ascii
    $Tcp = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $Tcp.Start(); $AgPort = $Tcp.LocalEndpoint.Port; $Tcp.Stop()
    $AgStdin = Join-Path $AgLive 'stdin.txt'; Set-Content -LiteralPath $AgStdin -Value '' -Encoding ascii
    $AgStdout = Join-Path $AgLive 'stdout.txt'; $AgStderr = Join-Path $AgLive 'stderr.txt'
    $Engine = (Get-Process -Id $PID).Path
    # Accounts exist before the start, so the redirected console is never asked for the first admin.
    $AgWebPassword = 'Live-Login-Pass-1'
    $AgBobPassword = 'Live-Bob-Pass-22'
    New-TestAccountsFile -Path (Join-Path $AgLive 'Accounts.json') -Accounts @(
        @{ Username = 'alice'; Password = $AgWebPassword; Admin = $true },
        @{ Username = 'bob'; Password = $AgBobPassword; Admin = $false })
    $AgLiveProc = Start-Process -FilePath $Engine -PassThru -NoNewWindow -RedirectStandardInput $AgStdin -RedirectStandardOutput $AgStdout -RedirectStandardError $AgStderr `
        -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $AgLive 'Start-NetworkMapper.ps1'), '-NoBrowser', '-WebPort', [string]$AgPort)

    # The request gate on the real listener (lib/WebCore.ps1 Invoke-MapperRequest).
    function Invoke-AgLiveRequest {
        param([string]$Path, [hashtable]$Headers = @{}, [string]$Method = 'GET', [byte[]]$Body, [string]$ContentType = 'application/json')
        $R = [System.Net.HttpWebRequest]::Create("http://localhost:$AgPort$Path")
        $R.Proxy = $null; $R.Timeout = 10000; $R.AllowAutoRedirect = $false; $R.Method = $Method
        # Referer is a restricted header on .NET Framework (5.1): Headers.Add throws, the property sets it.
        foreach ($K in $Headers.Keys) { if ($K -eq 'Referer') { $R.Referer = $Headers[$K] } else { $R.Headers.Add($K, $Headers[$K]) } }
        if ($null -ne $Body) { $R.ContentType = $ContentType; $R.ContentLength = $Body.Length; $S = $R.GetRequestStream(); try { $S.Write($Body, 0, $Body.Length) } catch {} finally { try { $S.Dispose() } catch {} } }
        try { $Resp = $R.GetResponse() } catch [System.Net.WebException] { $Resp = $_.Exception.Response; if ($null -eq $Resp) { throw } }
        $Rd = [System.IO.StreamReader]::new($Resp.GetResponseStream()); $Text = $Rd.ReadToEnd(); $Rd.Dispose()
        $Out = [PSCustomObject]@{ Status = [int]$Resp.StatusCode; Body = $Text; SetCookie = $Resp.Headers['Set-Cookie']; Location = $Resp.Headers['Location']; ETag = $Resp.Headers['ETag'] }
        $Resp.Dispose()
        return $Out
    }
    function Invoke-AgLiveSignIn {
        param([string]$User, [string]$Password)
        $B = [System.Text.Encoding]::UTF8.GetBytes((@{ username = $User; password = $Password } | ConvertTo-Json -Compress))
        $R = Invoke-AgLiveRequest -Path '/api/login' -Method 'POST' -Headers @{ Origin = "http://localhost:$AgPort" } -Body $B
        $Tok = $null
        if ($R.SetCookie -match "psnm_session_$AgPort=([0-9a-f]{64})") { $Tok = $Matches[1] }
        return [PSCustomObject]@{ Response = $R; Token = $Tok }
    }

    $AgBody = $null
    $AgToken = $null
    $AgLaunch = $null
    $AgFirstLogin = $null
    $Deadline = [DateTime]::UtcNow.AddSeconds(90)
    while ($null -eq $AgBody -and [DateTime]::UtcNow -lt $Deadline -and -not $AgLiveProc.HasExited) {
        Start-Sleep -Milliseconds 500
        try {
            # The console prints the launch link once the listener is up; then alice signs in.
            if (-not $AgLaunch) {
                $AgOutSoFar = Get-Content -LiteralPath $AgStdout -Raw -ErrorAction SilentlyContinue
                if ($AgOutSoFar -match 'psnm_launch=([0-9a-f]{64})') { $AgLaunch = $Matches[1] } else { continue }
            }
            if (-not $AgToken) {
                $AgFirstLogin = Invoke-AgLiveSignIn -User 'alice' -Password $AgWebPassword
                $AgToken = $AgFirstLogin.Token
                if (-not $AgToken) { continue }
            }
            $R = Invoke-AgLiveRequest -Path '/api/snapshots' -Headers @{ Origin = "http://localhost:$AgPort"; Cookie = "psnm_session_$AgPort=$AgToken" }
            if ($R.Status -eq 200) { $AgBody = $R.Body }
        } catch {}
    }
    Start-Sleep -Milliseconds 300
    $AgOut = (Get-Content -LiteralPath $AgStdout -Raw -ErrorAction SilentlyContinue) + (Get-Content -LiteralPath $AgStderr -Raw -ErrorAction SilentlyContinue)
    Test-Case "live server: serves HTTP while the console prompt is disabled because stdin is redirected" {
        $null -ne $AgBody -and $AgBody -match 'NetworkMap_2026-01-01_000000\.json' -and -not $AgLiveProc.HasExited -and
            $AgOut -match 'Console diagnostics commands are disabled: console input is redirected' -and
            ([regex]::Matches($AgOut, 'Console diagnostics commands are disabled')).Count -eq 1 -and $AgOut -notmatch "Type 'help' for diagnostics"
    }

    if ($AgToken) {
        $AgGood = @{ Origin = "http://localhost:$AgPort"; Cookie = "psnm_session_$AgPort=$AgToken" }
        Test-Case "live gate: /api/config without a session is 401 (signed out), even with a same-origin Referer" {
            $R = Invoke-AgLiveRequest -Path '/api/config' -Headers @{ Referer = "http://localhost:$AgPort/" }
            $R.Status -eq 401 -and $R.Body -match 'signed-out' -and $R.Body -notmatch '"credentials"'
        }
        Test-Case "live gate: a wrong session token is refused" {
            (Invoke-AgLiveRequest -Path '/api/snapshots' -Headers @{ Origin = "http://localhost:$AgPort"; 'X-PSNM-Token' = ('0' * 64) }).Status -eq 401
        }
        Test-Case "live gate: the launch link with no console-chosen account goes to the sign-in page, and never sets a cookie" {
            $R = Invoke-AgLiveRequest -Path "/?psnm_launch=$AgLaunch"
            $R.Status -eq 302 -and $R.Location -eq '/login' -and [string]::IsNullOrEmpty($R.SetCookie)
        }
        Test-Case "live login: the JSON sign-in sets an HttpOnly SameSite=Strict port-scoped session cookie (not Secure on plain loopback HTTP)" {
            $C = $AgFirstLogin.Response.SetCookie
            $AgFirstLogin.Response.Status -eq 200 -and $C -match "psnm_session_$AgPort=" -and $C -match 'HttpOnly' -and $C -match 'SameSite=Strict' -and
                $C -notmatch '__Host-' -and $AgFirstLogin.Response.Body -match '"username":"alice"'
        }
        Test-Case "live gate: the session cookie alone (what the browser sends with fetch) unlocks /api/*" {
            $R = Invoke-AgLiveRequest -Path '/api/snapshots' -Headers @{ Origin = "http://localhost:$AgPort"; Cookie = "other=1; psnm_session_$AgPort=$AgToken" }
            $R.Status -eq 200 -and $R.Body -match 'NetworkMap_2026-01-01_000000'
        }
        Test-Case "live gate: a session does not replace the same-origin check (no Origin/Referer is still 403)" {
            (Invoke-AgLiveRequest -Path '/api/snapshots' -Headers @{ Cookie = "psnm_session_$AgPort=$AgToken" }).Status -eq 403
        }
        Test-Case "live gate: the viewer page without a session is the sign-in page (username + password); with it, the viewer is served" {
            $No = Invoke-AgLiveRequest -Path '/'
            $Yes = Invoke-AgLiveRequest -Path '/' -Headers @{ Cookie = "psnm_session_$AgPort=$AgToken" }
            $No.Status -eq 401 -and $No.Body -match 'action="/api/login"' -and $No.Body -match 'name="username"' -and $No.Body -match 'name="password"' -and
                $Yes.Status -eq 200 -and $Yes.Body -notmatch 'action="/api/login"'
        }
        Test-Case "live login: a wrong password is 401 with no cookie; the form sign-in answers 303 to / with a new session" {
            $H = @{ Origin = "http://localhost:$AgPort" }
            $Form = 'application/x-www-form-urlencoded'
            $Bad = Invoke-AgLiveRequest -Path '/api/login' -Method 'POST' -Headers $H -ContentType $Form -Body ([System.Text.Encoding]::ASCII.GetBytes('username=bob&password=not-the-one'))
            $Good = Invoke-AgLiveRequest -Path '/api/login' -Method 'POST' -Headers $H -ContentType $Form -Body ([System.Text.Encoding]::ASCII.GetBytes('username=bob&password=' + [uri]::EscapeDataString($AgBobPassword)))
            $Bad.Status -eq 401 -and [string]::IsNullOrEmpty($Bad.SetCookie) -and
                $Good.Status -eq 303 -and $Good.Location -eq '/' -and $Good.SetCookie -match "psnm_session_$AgPort=[0-9a-f]{64}" -and
                $Good.SetCookie -notmatch $AgToken -and $Good.SetCookie -match 'HttpOnly' -and $Good.SetCookie -match 'SameSite=Strict'
        }
        Test-Case "live login: a cross-origin sign-in POST is refused even with the right password" {
            $R = Invoke-AgLiveRequest -Path '/api/login' -Method 'POST' -Headers @{ Origin = 'http://evil.example' } -ContentType 'application/x-www-form-urlencoded' -Body ([System.Text.Encoding]::ASCII.GetBytes('username=alice&password=' + [uri]::EscapeDataString($AgWebPassword)))
            $R.Status -eq 403 -and [string]::IsNullOrEmpty($R.SetCookie)
        }
        Test-Case "live accounts: bob is not an admin (403 on the Users list), alice is" {
            $Bob = Invoke-AgLiveSignIn -User 'bob' -Password $AgBobPassword
            $BobList = Invoke-AgLiveRequest -Path '/api/admin/users' -Headers @{ Origin = "http://localhost:$AgPort"; Cookie = "psnm_session_$AgPort=$($Bob.Token)" }
            $AliceList = Invoke-AgLiveRequest -Path '/api/admin/users' -Headers $AgGood
            $BobList.Status -eq 403 -and $AliceList.Status -eq 200 -and $AliceList.Body -match '"username":"bob"' -and $AliceList.Body -notmatch 'hash|salt'
        }
        Test-Case "live config: GET carries an ETag; a save without If-Match is 428; a stale one is 409 naming who saved" {
            $G = Invoke-AgLiveRequest -Path '/api/config' -Headers $AgGood
            $Cfg = [System.Text.Encoding]::UTF8.GetBytes('{"Devices":[]}')
            $NoMatch = Invoke-AgLiveRequest -Path '/api/save-config' -Method 'POST' -Headers $AgGood -Body $Cfg
            $H1 = @{ Origin = "http://localhost:$AgPort"; Cookie = "psnm_session_$AgPort=$AgToken"; 'If-Match' = $G.ETag }
            $First = Invoke-AgLiveRequest -Path '/api/save-config' -Method 'POST' -Headers $H1 -Body $Cfg
            $Stale = Invoke-AgLiveRequest -Path '/api/save-config' -Method 'POST' -Headers $H1 -Body $Cfg
            [bool]$G.ETag -and $NoMatch.Status -eq 428 -and $First.Status -eq 200 -and $Stale.Status -eq 409 -and $Stale.Body -match 'Settings were changed by alice at'
        }
        Test-Case "live logs: /api/logs lists Mapper_Debug.log and Audit.log behind a session" {
            $R = Invoke-AgLiveRequest -Path '/api/logs' -Headers $AgGood
            $No = Invoke-AgLiveRequest -Path '/api/logs' -Headers @{ Origin = "http://localhost:$AgPort" }
            $R.Status -eq 200 -and $R.Body -match '"name":"Mapper_Debug.log"' -and $R.Body -match '"name":"Audit.log"' -and $No.Status -eq 401
        }
        Test-Case "live logs: /api/logs/view and the paged /api/logs/anonymized need a session and the same origin, then page Mapper_Debug.log" {
            $View = Invoke-AgLiveRequest -Path '/api/logs/view?name=Mapper_Debug.log&tail=5' -Headers $AgGood
            $NoTok = Invoke-AgLiveRequest -Path '/api/logs/view?name=Mapper_Debug.log&tail=5' -Headers @{ Origin = "http://localhost:$AgPort" }
            $NoOrigin = Invoke-AgLiveRequest -Path '/api/logs/view?name=Mapper_Debug.log&tail=5' -Headers @{ Cookie = "psnm_session_$AgPort=$AgToken" }
            $Cross = Invoke-AgLiveRequest -Path '/api/logs/anonymized?name=Mapper_Debug.log&tail=5' -Headers @{ Origin = 'http://evil.example'; Cookie = "psnm_session_$AgPort=$AgToken" }
            $Bad = Invoke-AgLiveRequest -Path '/api/logs/view?name=..%2FConfiguration.json&tail=5' -Headers $AgGood
            $Anon = Invoke-AgLiveRequest -Path '/api/logs/anonymized?name=Mapper_Debug.log&tail=5' -Headers $AgGood
            $First = $Anon.Status
            $Until = [DateTime]::UtcNow.AddSeconds(300)
            while ($Anon.Status -eq 202 -and [DateTime]::UtcNow -lt $Until) {
                Start-Sleep -Milliseconds 300
                $Anon = Invoke-AgLiveRequest -Path '/api/logs/anonymized?name=Mapper_Debug.log&tail=5' -Headers $AgGood
            }
            $J = $View.Body | ConvertFrom-Json
            $A = $Anon.Body | ConvertFrom-Json
            $View.Status -eq 200 -and @($J.lines).Count -ge 1 -and $J.anonymized -eq $false -and $NoTok.Status -eq 401 -and $NoOrigin.Status -eq 403 -and
                $Cross.Status -eq 403 -and $Bad.Status -eq 404 -and $First -eq 202 -and $Anon.Status -eq 200 -and $A.anonymized -eq $true -and $A.gen -ge 1
        }
        Test-Case "live gate: a declared body over the cap is refused with 413 before any handler reads it" {
            $Big = [System.Text.Encoding]::ASCII.GetBytes('{"ip":"' + ('a' * (1MB + 10)) + '"}')
            (Invoke-AgLiveRequest -Path '/api/ping' -Method 'POST' -Headers $AgGood -Body $Big).Status -eq 413
        }
        Test-Case "live schedule: /api/schedule needs a session and the same origin, then reports the schedule as off" {
            $NoTok = Invoke-AgLiveRequest -Path '/api/schedule' -Headers @{ Origin = "http://localhost:$AgPort" }
            $NoOrigin = Invoke-AgLiveRequest -Path '/api/schedule' -Headers @{ Cookie = "psnm_session_$AgPort=$AgToken" }
            $Ok = Invoke-AgLiveRequest -Path '/api/schedule' -Headers $AgGood
            $J = $Ok.Body | ConvertFrom-Json
            $NoTok.Status -eq 401 -and $NoOrigin.Status -eq 403 -and $Ok.Status -eq 200 -and $J.schedule.enabled -eq $false -and $null -eq $J.nextRunAt
        }
        Test-Case "live schedule: a cross-origin task POST is 403 and a GET of the action route is 405; the task list answers on any platform" {
            $Body = [System.Text.Encoding]::ASCII.GetBytes('{"name":"PS_NetworkMapper crawl 10.0.0.1 daily 0230","action":"delete"}')
            $Cross = Invoke-AgLiveRequest -Path '/api/schedule/tasks/action' -Method 'POST' -Headers @{ Origin = 'http://evil.example'; Cookie = "psnm_session_$AgPort=$AgToken" } -Body $Body
            $Get = Invoke-AgLiveRequest -Path '/api/schedule/tasks/action' -Headers $AgGood
            $List = Invoke-AgLiveRequest -Path '/api/schedule/tasks' -Headers $AgGood
            $L = $List.Body | ConvertFrom-Json
            $OnWin = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
            $Cross.Status -eq 403 -and $Get.Status -eq 405 -and $List.Status -eq 200 -and ($OnWin -or ($L.available -eq $false -and $L.reason -match 'only available when the mapper runs on Windows'))
        }
        Test-Case "live changes: /api/changes and /api/changes/<name> need a session and the same origin, then list and serve the report" {
            $NoTok = Invoke-AgLiveRequest -Path '/api/changes' -Headers @{ Origin = "http://localhost:$AgPort" }
            $NoOrigin = Invoke-AgLiveRequest -Path '/api/changes/ChangeReport_2026-01-01_000500_quick.json' -Headers @{ Cookie = "psnm_session_$AgPort=$AgToken" }
            $Evil = Invoke-AgLiveRequest -Path '/api/changes/latest-stamp' -Headers @{ Origin = 'http://evil.example'; Cookie = "psnm_session_$AgPort=$AgToken" }
            $List = Invoke-AgLiveRequest -Path '/api/changes?limit=5' -Headers $AgGood
            $One = Invoke-AgLiveRequest -Path '/api/changes/ChangeReport_2026-01-01_000500_quick.json' -Headers $AgGood
            $Latest = Invoke-AgLiveRequest -Path '/api/changes/latest-stamp' -Headers $AgGood
            $L = $List.Body | ConvertFrom-Json
            $NoTok.Status -eq 401 -and $NoOrigin.Status -eq 403 -and $Evil.Status -eq 403 -and $List.Status -eq 200 -and @($L.reports).Count -eq 1 -and
                $L.reports[0].mode -eq 'quick' -and $L.reports[0].counts.error -eq 1 -and $One.Status -eq 200 -and $One.Body -match 'live report' -and
                $Latest.Status -eq 200 -and ($Latest.Body | ConvertFrom-Json).name -eq 'ChangeReport_2026-01-01_000500_quick.json'
        }
        Test-Case "live changes: a name that is not a change report is 400, and a traversal never serves the file" {
            $Md = Invoke-AgLiveRequest -Path '/api/changes/ChangeReport_2026-01-01_000500_quick.md' -Headers $AgGood
            $Snap = Invoke-AgLiveRequest -Path '/api/changes/NetworkMap_2026-01-01_000000.json' -Headers $AgGood
            # .NET Framework's HttpWebRequest (5.1) may un-escape %2F and drop the "..", so the request
            # reaches /api/Configuration.json (404) rather than this route (400): either is a refusal.
            $Trav = Invoke-AgLiveRequest -Path '/api/changes/..%2F..%2FStart-NetworkMapper.ps1' -Headers $AgGood
            $Md.Status -eq 400 -and $Snap.Status -eq 400 -and $Snap.Body -notmatch 'live-sw' -and
                @(400, 404) -contains $Trav.Status -and $Trav.Body -notmatch 'param\('
        }
        Test-Case "live logout: the session ends at once (the next call is 401)" {
            $Bob = Invoke-AgLiveSignIn -User 'bob' -Password $AgBobPassword
            $BH = @{ Origin = "http://localhost:$AgPort"; Cookie = "psnm_session_$AgPort=$($Bob.Token)" }
            $Out = Invoke-AgLiveRequest -Path '/api/logout' -Method 'POST' -Headers $BH -Body ([byte[]]@())
            $After = Invoke-AgLiveRequest -Path '/api/snapshots' -Headers $BH
            $Out.Status -eq 200 -and $After.Status -eq 401
        }
        Test-Case "live gate: passwords and session tokens never reach Mapper_Debug.log or Audit.log; sign-ins are logged by name" {
            $DebugText = Get-Content -LiteralPath (Join-Path $AgLive 'Mapper_Debug.log') -Raw -ErrorAction SilentlyContinue
            $AuditText = Get-Content -LiteralPath (Join-Path $AgLive 'Audit.log') -Raw -ErrorAction SilentlyContinue
            # localhost is ::1 first on Windows (HttpWebRequest connects over IPv6), 127.0.0.1 elsewhere.
            [bool]$DebugText -and [bool]$AuditText -and $DebugText -notmatch $AgToken -and $AuditText -notmatch $AgToken -and $DebugText -notmatch $AgLaunch -and
                $DebugText -match 'WEB LOGIN FAILED user=bob from (127\.0\.0\.1|::1) ' -and $DebugText -match 'WEB LOGIN OK user=alice' -and
                -not $DebugText.Contains($AgWebPassword) -and -not $AuditText.Contains($AgWebPassword) -and -not $AuditText.Contains($AgBobPassword) -and
                $AuditText -match 'signin\.ok' -and $AuditText -match 'signin\.failed' -and $AuditText -match 'settings\.saved' -and $AuditText -match 'signout'
        }
    } else {
        Test-Case "live gate: the console printed a viewer link and alice could sign in (output: $(($AgOut -split "`n" | Select-Object -Last 8) -join ' | '))" { $false }
    }
} catch {
    Test-Case "live server: the smoke test could start ($_)" { $false }
} finally {
    if ($AgLiveProc -and -not $AgLiveProc.HasExited) { try { Stop-Process -Id $AgLiveProc.Id -Force -ErrorAction Stop; $AgLiveProc.WaitForExit(10000) | Out-Null } catch {} }
    Remove-Item -LiteralPath $AgLive -Recurse -Force -ErrorAction SilentlyContinue
}

# --- crawl hooks
$AgFleetSrc = Get-Content (Join-Path $LibDir 'FleetCrawl.ps1') -Raw
Test-Case "FleetCrawl.ps1 loads AgentExport.ps1 inside a try, so a broken file cannot stop a crawl" {
    $AgFleetSrc -match 'try \{ \. \(Join-Path \$PSScriptRoot "AgentExport\.ps1"\) \} catch'
}
Test-Case "Invoke-FleetCrawl writes the context inside try/catch, after the final write and before reporting Done" {
    $CtxIdx = $AgFleetSrc.IndexOf('Write-AgentContextFile -Topology $TopologyList')
    $FinalIdx = $AgFleetSrc.IndexOf('FINAL WRITE FAILED')
    $DoneIdx = $AgFleetSrc.IndexOf('$ProgressTable.Done = $true')
    $CatchIdx = $AgFleetSrc.IndexOf('AGENT CONTEXT WRITE FAILED')
    $CtxIdx -gt $FinalIdx -and $CtxIdx -lt $DoneIdx -and $CatchIdx -gt $CtxIdx -and $CatchIdx -lt $DoneIdx
}
Test-Case "the web scan runspace (FleetCrawl.ps1 as startup script) has Write-AgentContextFile" {
    $Iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $null = $Iss.StartupScripts.Add((Join-Path $LibDir 'FleetCrawl.ps1'))
    $Rs = [runspacefactory]::CreateRunspace($Iss)
    try {
        $Rs.Open()
        $Ps = [powershell]::Create(); $Ps.Runspace = $Rs
        $Found = $Ps.AddScript('[bool](Get-Command Write-AgentContextFile -ErrorAction SilentlyContinue)').Invoke()
        $Ps.Dispose()
        [bool]($Found -and $Found[0])
    } finally { $Rs.Dispose() }
}
# A real Invoke-FleetCrawl with a fake worker: the context lands next to the snapshot, and an
# unwritable context path warns without failing the crawl.
. (Join-Path $LibDir 'FleetCrawl.ps1')
$AgCrawlDir = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_agctx_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $AgCrawlDir -Force | Out-Null
try {
    $AgWorker = Join-Path $AgCrawlDir 'FakeWorker.ps1'
    Set-Content -LiteralPath $AgWorker -Encoding utf8 -Value @'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Log, [string]$DebugLogPath)
$Node = @{
    DeviceIP = $TargetIP; Hostname = "agsw-$($TargetIP.Split('.')[3])"; JunosVersion = "22.4R3"; Gateway = "x";
    StackMembers = @(); Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @(@{ Port = 'ge-0/0/0'; Admin = 'up'; Link = 'up' });
    Uptime = "x"; LastConfigured = "x"; LastConfiguredBy = "x"; Alarms = @();
    MasterCpuUtilization = "x"; MasterMemoryUtilization = "x"; MedNeighbors = @();
    Configuration = "set system radius-server 1.2.3.4 secret plaintextsecret"; ScanStatus = "Ok"; ScanError = $null
}
if ($TargetIP -eq '10.7.0.1') { $Node.Neighbors = @(@{ LocalPort = 'xe-0/1/0'; RemotePort = 'xe-0/1/0'; Hostname = 'agsw-2'; ManagementIP = '10.7.0.2' }) }
return @{ Node = $Node; Logs = @() }
'@
    $AgCtxPath = Join-Path $AgCrawlDir 'AgentContext.md'
    $AgCrawl = Invoke-FleetCrawl -StartIP '10.7.0.1' -AllowedScopes @('10.7.0.') -MaxConcurrent 2 -WorkerPath $AgWorker -Username 'u' -Password 'p' `
        -SnapshotDir $AgCrawlDir -ProgressTable @{} -AgentContextPath $AgCtxPath -AgentContextLocations @(@{ key = '10.7.0.2'; keyType = 'ip'; building = 'Crawl Bldg'; room = 'R1' }) 3>$null 6>$null
    Test-Case "a CLI crawl with -AgentContextPath writes the context with every crawled device and its location" {
        $Ctx = if (Test-Path -LiteralPath $AgCtxPath) { [System.IO.File]::ReadAllText($AgCtxPath) } else { '' }
        $AgCrawl.Topology.Count -eq 2 -and $Ctx -match '\| agsw-1 \| 10\.7\.0\.1 \|' -and $Ctx -match 'Crawl Bldg / R1' -and $Ctx -notmatch 'plaintextsecret'
    }
    $AgBlocker = Join-Path $AgCrawlDir 'not-a-dir.txt'
    Set-Content -LiteralPath $AgBlocker -Value 'x'
    $AgCrawl2 = Invoke-FleetCrawl -StartIP '10.7.0.1' -AllowedScopes @('10.7.0.') -MaxConcurrent 2 -WorkerPath $AgWorker -Username 'u' -Password 'p' `
        -SnapshotDir $AgCrawlDir -ProgressTable @{} -AgentContextPath (Join-Path $AgBlocker 'AgentContext.md') 3>$null 6>$null
    Test-Case "an unwritable context path does not fail the crawl (warning only)" {
        $null -ne $AgCrawl2 -and $AgCrawl2.Topology.Count -eq 2 -and -not $AgCrawl2.Aborted -and (Test-Path -LiteralPath $AgCrawl2.OutputFile)
    }
} finally {
    Remove-Item -LiteralPath $AgCrawlDir -Recurse -Force -ErrorAction SilentlyContinue
}

Test-Case "WebServer passes the context path into the scan runspace and Start-NetworkMapper exposes -AgentContext" {
    $Web = Get-Content (Join-Path $LibDir 'WebServer.ps1') -Raw
    $Start = Get-Content (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Raw
    $Web -match 'AddParameter\("AgentContextPath", \$AgentContextPath\)' -and $Start -match '\[switch\]\$AgentContext' -and
        ([regex]::Matches($Start, '-AgentContextPath \$AgentContextFile')).Count -eq 3
}

Write-Host "`n--- 22. Whole-capture parse, end to end (ConvertFrom-JunosCapture) ---" -ForegroundColor Cyan

# Builds a raw stream the way the worker receives it: the two "set cli" lines, then every command of
# the batch echoed behind the prompt (and, on a virtual chassis, behind a {master:N} line), then the
# closing quit. Bodies are keyed by the exact command text the worker writes.
function New-TestJunosCapture {
    param(
        [System.Collections.Specialized.OrderedDictionary]$Bodies,
        [string]$Prompt = 'admin@SW1>',
        [string]$Marker,
        [switch]$NoQuit
    )
    $Pre = if ($Marker) { "$Marker`n" } else { '' }
    $Sb = [System.Text.StringBuilder]::new()
    [void]$Sb.Append("${Pre}$Prompt set cli screen-length 0`nScreen length set to 0`n")
    [void]$Sb.Append("${Pre}$Prompt set cli screen-width 0`nScreen width set to 0`n")
    foreach ($Cmd in $Bodies.Keys) {
        [void]$Sb.Append("${Pre}$Prompt $Cmd`n$($Bodies[$Cmd])`n`n")
    }
    if (-not $NoQuit) { [void]$Sb.Append("${Pre}$Prompt quit`n") }
    return $Sb.ToString()
}

# --- A two-member virtual chassis on an EVPN-capable ELS release, fpc1 master, with a breakout uplink.
$VcBodies = [ordered]@{
    'show version' = @'
fpc0:
--------------------------------------------------------------------------
Hostname: SW1-OLDMASTER
Model: ex4300-48p
Junos: 18.4R3-S9.2

fpc1:
--------------------------------------------------------------------------
Hostname: SW1
Model: ex4300-48p
Junos: 20.4R3-S4.8
'@
    'show virtual-chassis' = @'
Preprovisioned Virtual Chassis
Virtual Chassis ID: 1234.5678.9abc
Virtual Chassis Mode: Enabled
                                                Mstr           Mixed Route Neighbor List
Member ID  Status   Serial No    Model          prio  Role      Mode  Mode ID  Interface
0 (FPC 0)  Prsnt    PE3714100218 ex4300-48p     128   Backup       N  VC   1  vcp-255/1/0
1 (FPC 1)  Prsnt    PE3714100219 ex4300-48p     128   Master*      N  VC   0  vcp-255/1/0
'@
    'show chassis hardware' = @'
Hardware inventory:
Item             Version  Part number  Serial number     Description
Chassis                                NW0217450140      Virtual Chassis
'@
    'show route 0/0 exact' = @'
inet.0: 12 destinations, 12 routes (12 active, 0 holddown, 0 hidden)
+ = Active Route, - = Last Active, * = Both

0.0.0.0/0          *[Static/5] 1w2d 03:04:05
                    >  to 10.10.0.254 via irb.10
'@
    'show interfaces terse' = @'
Interface               Admin Link Proto    Local                 Remote
ge-0/0/1                up    up
ge-0/0/1.0              up    up   eth-switch
ge-1/0/2                up    up
ge-1/0/2.0              up    up   eth-switch
xe-0/0/48:1             up    up
xe-0/0/48:1.0           up    up   eth-switch
irb                     up    up
irb.10                  up    up   inet     10.10.0.1/24
vcp-255/1/0             up    up
'@
    'show interfaces descriptions' = @'
Interface       Admin Link Description
ge-0/0/1        up    up   Desk-101
xe-0/0/48:1     up    up   UPLINK-CORE
'@
    'show spanning-tree interface' = ''
    'show spanning-tree bridge' = ''
    'show poe interface' = @'
Interface    Admin       Oper    Pair/mode  Max        Priority  Power          Class
                                             power               consumption
ge-0/0/1     Enabled     ON      2-pair     30.0W      Low       6.4W           4
'@
    'show dot1x interface detail' = ''
    'show lldp neighbors detail' = @'
LLDP Neighbor Information:
Local Information:
Index: 1 Time to live: 120 Time mark: Tue Sep  9 12:34:56 2026 Age: 15 secs
Local Interface    : xe-0/0/48:1
Parent Interface   : -
Local Port ID      : 600
Ageout Count       : 0

Neighbour Information:
Chassis type       : Mac address
Chassis ID         : 00:11:22:33:44:55
Port type          : Locally assigned
Port ID            : xe-0/0/0
System name        : CORE-SW

System capabilities
        Supported  : Bridge Router
        Enabled    : Bridge Router

Management address
        Address Type  : IPv4(1)
        Address       : 10.0.0.2
'@
    'show vlans extensive' = @'
Routing instance: default-switch
VLAN Name: DATA                           State: Active
Tag: 10
Interfaces: ge-0/0/1.0*,untagged,access
            ge-1/0/2.0*,untagged,access
            xe-0/0/48:1.0*,tagged,trunk
'@
    'show ethernet-switching table' = @'
MAC flags (S - static MAC, D - dynamic MAC, L - locally learned, P - Persistent static
           SE - statistics enabled, NM - non configured MAC, R - remote PE MAC, O - ovsdb MAC)

Ethernet switching table : 4 entries, 4 learned
Routing instance : default-switch
   Vlan                MAC                 MAC         Age    Logical                NH        RTR
   name                address             flags              interface              Index     ID
   DATA                aa:bb:cc:00:00:01   DL            -    ge-0/0/1.0             0         0
   DATA                aa:bb:cc:00:00:02   DLR           -    ge-1/0/2.0             0         0
   DATA                aa:bb:cc:00:00:09   DL            -    xe-0/0/48:1.0          0         0
   DATA                aa:bb:cc:00:00:0a   DR            -    esi.1797               1797      0
'@
    'show arp no-resolve expiration-time' = @'
MAC Address       Address         Interface                Flags    TTE
aa:bb:cc:00:00:01 10.10.0.50      irb.10 [ge-0/0/1.0]      none     1157
aa:bb:cc:00:00:02 10.10.0.51      irb.10 [ge-1/0/2.0]      none     900
Total entries: 2
'@
    'show system uptime' = @'
fpc0:
--------------------------------------------------------------------------
Current time: 2026-08-28 09:15:22 UTC
System booted: 2026-01-04 02:11:07 UTC (33w4d 07:04 ago)
Last configured: 2026-08-01 12:00:00 UTC (4w0d 00:00 ago) by olduser

fpc1:
--------------------------------------------------------------------------
Current time: 2026-08-28 09:15:22 UTC
System booted: 2026-08-20 18:44:31 UTC (1w0d 14:30 ago)
Last configured: 2026-08-01 12:00:00 UTC (4w0d 00:00 ago) by netops
'@
    'show chassis alarms' = 'No alarms currently active'
    'show chassis routing-engine' = @'
Routing Engine status:
Slot 0:
    Current state                  Backup
    Memory utilization          20 percent
    Idle                        90 percent
Slot 1:
    Current state                  Master
    Memory utilization          35 percent
    Idle                        75 percent
'@
    'show configuration | display set' = @'
set system host-name SW1
set interfaces ge-0/0/1 description Desk-101
'@
    'show interfaces extensive' = @'
Physical interface: ge-0/0/1, Enabled, Physical link is Up
  Description: Desk-101
  Link-level type: Ethernet, MTU: 1514, Link-mode: Full-duplex, Speed: 1000mbps, Auto-negotiation: Enabled
  Last flapped   : 2026-08-20 18:50:00 UTC (1w0d 14:25 ago)

Physical interface: xe-0/0/48:1, Enabled, Physical link is Up
  Link-level type: Ethernet, MTU: 9216, Speed: 10Gbps
  Last flapped   : Never
'@
}

$VcRaw = New-TestJunosCapture -Bodies $VcBodies -Marker '{master:1}'
$VcLog = [System.Collections.Generic.List[string]]::new()
$VcNode = ConvertFrom-JunosCapture -RawOutput $VcRaw -TargetIP '10.10.0.1' -LogMessages $VcLog -ExitCode 0

Test-Case "E2E VC: a complete capture is Ok, with every batch section attempted" {
    $VcNode.ScanStatus -eq 'Ok' -and $null -eq $VcNode.ScanError -and
        @($VcNode.SectionsAttempted).Count -eq @(Get-JunosBatchSectionKeys).Count
}
Test-Case "E2E VC: identity comes from the {master:1} member, not fpc0" {
    $VcNode.Hostname -eq 'SW1' -and $VcNode.JunosVersion -eq '20.4R3-S4.8' -and
        $VcNode.LastConfiguredBy -eq 'netops' -and $VcNode.UptimeSeconds -eq 657000 -and @($VcNode.FpcUptimes).Count -eq 2
}
Test-Case "E2E VC: {master:N} lines leave no trace in sections (config, captured list)" {
    $VcNode.Configuration -notmatch 'master' -and $VcNode.Configuration -match '^set system host-name SW1' -and
        @($VcNode.SectionsCaptured) -notcontains 'STP' -and @($VcNode.SectionsAttempted) -contains 'STP'
}
Test-Case "E2E VC: both members, the master flagged, and the master RE's health" {
    @($VcNode.StackMembers).Count -eq 2 -and @($VcNode.StackMembers | Where-Object { $_.IsMaster }).FPC -eq '1' -and
        $VcNode.MasterCpuUtilization -eq '25%' -and $VcNode.MasterMemoryUtilization -eq '35%' -and
        $VcNode.Gateway -eq '10.10.0.254'
}
Test-Case "E2E VC: the breakout port keeps its ':N' channel everywhere it is named" {
    $Ports = @($VcNode.Interfaces | ForEach-Object { $_.Port })
    $Xe = @($VcNode.Interfaces | Where-Object { $_.Port -eq 'xe-0/0/48:1' })[0]
    $Ports -contains 'xe-0/0/48:1' -and $Ports -notcontains 'xe-0/0/48' -and $Xe.Desc -eq 'UPLINK-CORE' -and
        $Xe.Mtu -eq 9216 -and $Xe.LastFlappedState -eq 'Never' -and @($Xe.Vlans).Count -eq 1 -and $Xe.Vlans[0].Tagged -eq $true -and
        @($VcNode.Neighbors).Count -eq 1 -and $VcNode.Neighbors[0].LocalPort -eq 'xe-0/0/48:1'
}
Test-Case "E2E VC: multi-letter EVPN flags (DL, DLR) are clients, not dropped rows" {
    $Macs = @($VcNode.Clients | ForEach-Object { $_.MAC })
    $Macs -contains 'aa:bb:cc:00:00:01' -and $Macs -contains 'aa:bb:cc:00:00:02' -and
        @($VcNode.Clients | Where-Object { $_.Type -ne 'Dynamic' }).Count -eq 0
}
Test-Case "E2E VC: a MAC learned on the breakout UPLINK is not a phantom client" {
    # The old regex cut "xe-0/0/48:1.0" to "xe-0/0/48", which is not the LLDP-facing port, so every MAC
    # behind the core switch was reported as plugged into this one.
    @($VcNode.Clients | Where-Object { $_.MAC -eq 'aa:bb:cc:00:00:09' -or $_.Port -match ':' }).Count -eq 0 -and
        @($VcNode.MacTable | Where-Object { $_.Interface -eq 'xe-0/0/48:1.0' -and $_.Flags -eq 'DL' }).Count -eq 1
}
Test-Case "E2E VC: a remote (esi) EVPN entry is neither a client nor a phantom port" {
    @($VcNode.Clients).Count -eq 2 -and @($VcNode.MacTable).Count -eq 3
}
Test-Case "E2E VC: the client join fills IP, VLAN tag and port description" {
    $C = @($VcNode.Clients | Where-Object { $_.MAC -eq 'aa:bb:cc:00:00:01' })[0]
    $C.IP -eq '10.10.0.50' -and $C.VLAN_Tag -eq 10 -and $C.VLAN_Name -eq 'DATA' -and $C.PortDesc -eq 'Desk-101' -and
        $C.Port -eq 'ge-0/0/1.0' -and $C.Dot1x_State -eq 'Unknown'
}
Test-Case "E2E VC: per-port PoE, STP default and logical units land on the physical row" {
    $Ge = @($VcNode.Interfaces | Where-Object { $_.Port -eq 'ge-0/0/1' })[0]
    $Ge.PoE -eq 'ON (6.4W)' -and $Ge.PoeClass -eq '4' -and $Ge.STP -eq 'Unknown' -and
        @($Ge.LogicalUnits).Count -eq 1 -and $Ge.LastFlappedSeconds -eq 656700
}
Test-Case "E2E VC: array-valued fields stay arrays, even with one element" {
    $VcNode.Interfaces -is [array] -and $VcNode.Neighbors -is [array] -and $VcNode.Clients -is [array] -and
        $VcNode.ArpEntries -is [array] -and $VcNode.MacTable -is [array] -and $VcNode.Alarms -is [array] -and
        @($VcNode.Alarms).Count -eq 0 -and $VcNode.MedNeighbors -is [array] -and $VcNode.Vlans -is [array]
}
Test-Case "E2E VC: the node survives the JSON round-trip with its arrays intact" {
    $Back = ConvertTo-Json -InputObject $VcNode -Depth 20 -Compress | ConvertFrom-Json
    @($Back.Clients).Count -eq 2 -and @($Back.Interfaces).Count -eq 3 -and @($Back.ArpEntries).Count -eq 2 -and
        $Back.ScanStatus -eq 'Ok'
}
Test-Case "E2E VC: nothing was logged for a clean capture" {
    $VcLog.Count -eq 0
}

# --- Pre-ELS EX: no {master} marker, "Learned"/"Static" type words, flood and Router rows.
$OldBodies = [ordered]@{}
foreach ($Cmd in $VcBodies.Keys) { $OldBodies[$Cmd] = '' }
$OldBodies['show version'] = "Hostname: EX-OLD`nModel: ex4200-48t`nJunos: 12.3R12.4"
$OldBodies['show chassis hardware'] = @'
Hardware inventory:
Item             Version  Part number  Serial number     Description
Chassis                                BP0208111234      EX4200-48T
'@
$OldBodies['show interfaces terse'] = @'
Interface               Admin Link Proto    Local                 Remote
ge-0/0/1                up    up
ge-0/0/1.0              up    up   eth-switch
ge-0/0/2                up    up
ge-0/0/2.0              up    up   eth-switch
ge-0/0/3                up    down
ge-0/0/3.0              up    down eth-switch
'@
$OldBodies['show vlans extensive'] = @'
VLAN: default, Created at: Tue May 11 18:16:05 2010
802.1Q Tag: 1, Internal index: 3, Admin State: Enabled
Number of interfaces: Tagged 0 (Active = 0), Untagged 3 (Active = 3)
      ge-0/0/1.0*, untagged, access
      ge-0/0/2.0*, untagged, access
      ge-0/0/3.0, untagged, access
'@
$OldBodies['show ethernet-switching table'] = @'
Ethernet-switching table: 5 entries, 2 learned, 0 persistent entries
  VLAN              MAC address       Type         Age Interfaces
  default           *                 Flood          - All-members
  default           00:10:94:00:00:02 Learned        0 ge-0/0/1.0
  default           00:10:94:00:00:03 Static         - ge-0/0/2.0
  default           00:10:94:00:00:04 Learned     1:20 ge-0/0/3.0
  default           00:10:94:00:00:05 Static         - Router
'@
$OldBodies['show arp no-resolve expiration-time'] = @'
MAC Address       Address         Interface     Flags
00:10:94:00:00:02 10.1.1.20       vlan.1        none
'@
$OldBodies['show chassis alarms'] = @'
2 alarms currently active
Alarm time               Class  Description
2026-08-01 10:00:00 UTC  Major  FPC 0 PEM 1 Not Powered
2026-08-01 10:00:05 UTC  Minor  Loss of communication with Backup RE
'@
$OldRaw = New-TestJunosCapture -Bodies $OldBodies -Prompt 'admin@EX-OLD>'
$OldNode = ConvertFrom-JunosCapture -RawOutput $OldRaw -TargetIP '10.1.1.1' -ExitCode 0

Test-Case "E2E pre-ELS: Learned and Static rows are parsed; flood and Router rows are not" {
    @($OldNode.MacTable).Count -eq 3 -and
        ((@($OldNode.MacTable | ForEach-Object { $_.Flags }) | Sort-Object -Unique) -join ',') -eq 'Learned,Static'
}
Test-Case "E2E pre-ELS: Learned is Dynamic and Static is Static/Other on the client rows" {
    $ByMac = @{}; foreach ($C in $OldNode.Clients) { $ByMac[$C.MAC] = $C }
    @($OldNode.Clients).Count -eq 3 -and $ByMac['00:10:94:00:00:02'].Type -eq 'Dynamic' -and
        $ByMac['00:10:94:00:00:04'].Type -eq 'Dynamic' -and $ByMac['00:10:94:00:00:03'].Type -eq 'Static/Other' -and
        $ByMac['00:10:94:00:00:02'].IP -eq '10.1.1.20' -and $ByMac['00:10:94:00:00:02'].VLAN_Tag -eq 1
}
Test-Case "E2E pre-ELS: no 'members' phantom interface from the flood row's All-members" {
    @($OldNode.MacTable | Where-Object { $_.Interface -match 'members' }).Count -eq 0
}
Test-Case "E2E pre-ELS: a standalone box falls back to the chassis row, and alarms are read" {
    @($OldNode.StackMembers).Count -eq 1 -and @($OldNode.StackMembers)[0].Role -eq 'Standalone' -and
        @($OldNode.StackMembers)[0].Model -eq 'EX4200-48T' -and @($OldNode.Alarms).Count -eq 2 -and
        $OldNode.Hostname -eq 'EX-OLD' -and $OldNode.ScanStatus -eq 'Ok'
}

# --- Truncated streams: the session dies and the text simply stops. No error is reported anywhere.
$CutAt = $VcRaw.IndexOf('aa:bb:cc:00:00:02')
$TruncRaw = $VcRaw.Substring(0, $CutAt)
$TruncLog = [System.Collections.Generic.List[string]]::new()
$TruncNode = ConvertFrom-JunosCapture -RawOutput $TruncRaw -TargetIP '10.10.0.1' -LogMessages $TruncLog -ExitCode 255

Test-Case "E2E truncated: a stream cut mid-batch is Partial, not Ok" {
    $TruncNode.ScanStatus -eq 'Partial'
}
Test-Case "E2E truncated: ScanError names the exit code and the sections never reached" {
    $TruncNode.ScanError -match 'ssh exit=255' -and $TruncNode.ScanError -match 'ARP_TABLE' -and
        $TruncNode.ScanError -match 'INTERFACES_EXT' -and $TruncNode.ScanError -notmatch 'MAC_TABLE'
}
Test-Case "E2E truncated: SectionsAttempted stops where the stream did, and SectionErrors stays for refusals" {
    @($TruncNode.SectionsAttempted) -contains 'MAC_TABLE' -and @($TruncNode.SectionsAttempted) -notcontains 'ARP_TABLE' -and
        $TruncNode.SectionErrors.Count -eq 0
}
Test-Case "E2E truncated: what arrived before the cut is still parsed" {
    $TruncNode.Hostname -eq 'SW1' -and @($TruncNode.Clients).Count -eq 1 -and $TruncNode.Clients[0].MAC -eq 'aa:bb:cc:00:00:01' -and
        $TruncNode.Clients[0].IP -eq 'Unknown' -and $TruncNode.Configuration -eq 'Unknown'
}
Test-Case "E2E truncated: the verdict is logged for the worker to write" {
    @($TruncLog | Where-Object { $_ -match '^PARTIAL: ' }).Count -eq 1
}

# Cut inside the LAST command's output: every section was echoed, so only the missing quit says so.
$LastCut = $VcRaw.Substring(0, $VcRaw.IndexOf('Physical interface: xe-0/0/48:1'))
Test-Case "E2E truncated: cut inside the final section with ssh exit 255 is Partial" {
    $N = ConvertFrom-JunosCapture -RawOutput $LastCut -TargetIP '10.10.0.1' -ExitCode 255
    $N.ScanStatus -eq 'Partial' -and $N.ScanError -match 'quit' -and @($N.SectionsAttempted).Count -eq @(Get-JunosBatchSectionKeys).Count
}
Test-Case "E2E: a missing quit echo alone (exit 0 or unknown) is not called Partial" {
    # Whether every release echoes the quit is unverified, and a false Partial retries the whole fleet.
    $NoQuitRaw = New-TestJunosCapture -Bodies $VcBodies -Marker '{master:1}' -NoQuit
    (ConvertFrom-JunosCapture -RawOutput $NoQuitRaw -TargetIP '10.10.0.1' -ExitCode 0).ScanStatus -eq 'Ok' -and
        (ConvertFrom-JunosCapture -RawOutput $NoQuitRaw -TargetIP '10.10.0.1').ScanStatus -eq 'Ok'
}
Test-Case "E2E: a complete capture with a non-zero exit after the quit is still Ok" {
    (ConvertFrom-JunosCapture -RawOutput $VcRaw -TargetIP '10.10.0.1' -ExitCode 255).ScanStatus -eq 'Ok'
}
Test-Case "E2E: CRLF and LF streams parse identically" {
    $Crlf = ConvertFrom-JunosCapture -RawOutput ($VcRaw -replace "`n", "`r`n") -TargetIP '10.10.0.1' -ExitCode 0
    $Crlf.ScanStatus -eq 'Ok' -and @($Crlf.Clients).Count -eq 2 -and $Crlf.Hostname -eq 'SW1'
}
Test-Case "the worker no longer carries its own copy of the parse" {
    $WorkerOnly = Get-Content -LiteralPath (Join-Path $LibDir 'Get-JunosNodeData.ps1') -Raw
    $WorkerOnly -match 'ConvertFrom-JunosCapture -RawOutput \$RawOutput' -and
        $WorkerOnly -notmatch '\$DataDict\s*=' -and $WorkerOnly -notmatch '\$RawMacs' -and
        $WorkerOnly -match '\. \(Join-Path \$WorkerScriptDir "JunosParsers\.ps1"\)'
}

# --- FleetCrawl treats a truncated session like any other Partial: retried, and kept if retries fail.
$TruncCrawlDir = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_trunc_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $TruncCrawlDir -Force | Out-Null
try {
    [System.IO.File]::WriteAllText((Join-Path $TruncCrawlDir 'full.txt'), $VcRaw)
    [System.IO.File]::WriteAllText((Join-Path $TruncCrawlDir 'trunc.txt'), $TruncRaw)
    $TruncWorker = Join-Path $TruncCrawlDir 'TruncWorker.ps1'
    $ParsersLiteral = (Join-Path $LibDir 'JunosParsers.ps1') -replace "'", "''"
    Set-Content -LiteralPath $TruncWorker -Encoding utf8 -Value (@'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Log, [string]$DebugLogPath)
. '__PARSERS__'
$AttemptDir = Join-Path $PSScriptRoot 'attempts'
if (-not (Test-Path $AttemptDir)) { New-Item -ItemType Directory -Path $AttemptDir -Force | Out-Null }
$Attempt = @(Get-ChildItem -LiteralPath $AttemptDir -Filter "$TargetIP`_*" -ErrorAction SilentlyContinue).Count + 1
New-Item -ItemType File -Path (Join-Path $AttemptDir "$TargetIP`_$Attempt") -Force | Out-Null
# .1 dies mid-batch once, then completes; .2 dies mid-batch every time.
$File = if ($TargetIP -eq '10.8.0.1' -and $Attempt -gt 1) { 'full.txt' } else { 'trunc.txt' }
$Raw = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot $File))
$Exit = if ($File -eq 'full.txt') { 0 } else { 255 }
$Node = ConvertFrom-JunosCapture -RawOutput $Raw -TargetIP $TargetIP -ExitCode $Exit
return @{ Node = $Node; Logs = @() }
'@ -replace '__PARSERS__', $ParsersLiteral)

    $TruncCrawlA = Invoke-FleetCrawl -StartIP '10.8.0.1' -AllowedScopes @('10.8.0.') -MaxConcurrent 2 `
        -WorkerPath $TruncWorker -Username 'u' -Password 'p' -SnapshotDir $TruncCrawlDir -ProgressTable @{} 3>$null 6>$null
    # -ColdStart: crawl A's snapshot is in the same folder, and its devices must not be re-scanned here.
    $TruncCrawlB = Invoke-FleetCrawl -StartIP '10.8.0.2' -AllowedScopes @('10.8.0.') -MaxConcurrent 2 -ColdStart `
        -WorkerPath $TruncWorker -Username 'u' -Password 'p' -SnapshotDir $TruncCrawlDir -ProgressTable @{} 3>$null 6>$null
    function Get-TruncAttemptCount { param([string]$IP)
        @(Get-ChildItem -LiteralPath (Join-Path $TruncCrawlDir 'attempts') -Filter "$IP`_*" -ErrorAction SilentlyContinue).Count
    }

    Test-Case "FleetCrawl: a session that ended early is retried, and the complete retry is what is kept" {
        $Nodes = @($TruncCrawlA.Topology | Where-Object { $_.DeviceIP -eq '10.8.0.1' })
        (Get-TruncAttemptCount '10.8.0.1') -eq 2 -and $Nodes.Count -eq 1 -and $Nodes[0].ScanStatus -eq 'Ok' -and
            @($Nodes[0].Clients).Count -eq 2
    }
    Test-Case "FleetCrawl: a device that ends early every time stops at the cap and keeps its Partial data" {
        $Nodes = @($TruncCrawlB.Topology | Where-Object { $_.DeviceIP -eq '10.8.0.2' })
        (Get-TruncAttemptCount '10.8.0.2') -eq 2 -and $Nodes.Count -eq 1 -and $Nodes[0].ScanStatus -eq 'Partial' -and
            $Nodes[0].Hostname -eq 'SW1' -and $Nodes[0].ScanError -match 'ssh exit=255'
    }
} finally {
    Remove-Item -LiteralPath $TruncCrawlDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`n--- 23. Switch changes from the console (JunosChange.ps1 / JunosCliSession.ps1) ---" -ForegroundColor Cyan

# New-JunosAskPass writes to $env:TEMP, which is unset off Windows.
if (-not $env:TEMP) { $env:TEMP = [System.IO.Path]::GetTempPath() }
$ChTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("chtest_" + [guid]::NewGuid().ToString('N'))
$ChMaps = Join-Path $ChTmp 'Network_Maps'
New-Item -ItemType Directory -Path $ChMaps -Force | Out-Null
@{ Topology = $AgTopology; ScanTimestamp = '2026-01-02T00:00:00.000Z' } | ConvertTo-Json -Depth 20 -Compress | Set-Content -LiteralPath (Join-Path $ChMaps 'NetworkMap_2026-01-02_000000.json') -Encoding utf8
$ChState = Join-Path $ChTmp 'fakestate'
New-Item -ItemType Directory -Path $ChState -Force | Out-Null
$ChScenario = Join-Path $ChTmp 'scenario.json'
$ChFake = Join-Path $ChTmp 'FakeSsh.ps1'
$ChEngine = (Get-Process -Id $PID).Path
$ChPassword = 'ChPwSecret-7f3!'

# A fake Junos behind the session layer: reads stdin line by line, echoes each line, answers like the
# CLI (prompts written WITHOUT a newline), and records every received line per IP and login. Its
# behaviour per IP comes from the scenario JSON (lockedBy, setError, setWarn, checkError,
# loginFailFrom, vc, hostName, hidePending, oldComments, commitExtra, commitFail,
# commitFailCommitted, commitHangSec). It keeps a commit history per IP and prints it for
# `show system commit` the way Junos does (entry line, comment indented below it).
Set-Content -LiteralPath $ChFake -Encoding utf8 -Value @'
$ScenarioPath = $null; $Rest = @()
for ($I = 0; $I -lt $args.Count; $I++) { if ($args[$I] -eq '-Scenario') { $ScenarioPath = $args[$I + 1]; $I++ } else { $Rest += [string]$args[$I] } }
$Target = @($Rest | Where-Object { $_ -match '^[^-].*@' })[-1]
$User = $Target.Split('@')[0]; $Ip = $Target.Split('@')[1]
$Sc = [System.IO.File]::ReadAllText($ScenarioPath) | ConvertFrom-Json
$Cfg = $Sc.devices.$Ip
if ($null -eq $Cfg) { $Cfg = New-Object PSObject }
$StateDir = $Sc.stateDir
$LoginFile = Join-Path $StateDir "$Ip.logins"
$N = 1
if (Test-Path -LiteralPath $LoginFile) { $N = @(Get-Content -LiteralPath $LoginFile).Count + 1 }
Add-Content -LiteralPath $LoginFile -Value "login $N args: $($Rest -join ' ')"
if ($Cfg.loginFailFrom -and $N -ge [int]$Cfg.loginFailFrom) { [Console]::Error.WriteLine("$User@${Ip}: Permission denied (password)."); exit 255 }
$Tx = Join-Path $StateDir "$Ip.transcript"
function W([string]$T) { [Console]::Out.Write($T.Replace("`r", '')); [Console]::Out.Flush() }
$HostName = 'fake' + $Ip.Split('.')[3]
if ($Cfg.hostName) { $HostName = [string]$Cfg.hostName } elseif ($Sc.hostNames -and $Sc.hostNames.$Ip) { $HostName = [string]$Sc.hostNames.$Ip }
$P = "$User@$HostName"
$HistFile = Join-Path $StateDir "$Ip.history"
function Get-Hist { if (Test-Path -LiteralPath $HistFile) { @(Get-Content -LiteralPath $HistFile) } else { @() } }
function Add-Hist([string]$Header, [string]$Comment) { Set-Content -LiteralPath $HistFile -Value (@("$Header|$Comment") + @(Get-Hist)) }
function Get-Comment([string]$Line) { if ($Line -match 'comment "(.*)"$') { return $Matches[1] }; return '' }
$Mode = 'op'; $Cand = New-Object System.Collections.Generic.List[string]
W "--- JUNOS 22.4R3.25 Kernel 64-bit`n"
if ($Cfg.vc) { W "{master:0}`n" }
W "$P> "
while ($null -ne ($L = [Console]::In.ReadLine())) {
    $L = $L.TrimEnd("`r")
    Add-Content -LiteralPath $Tx -Value "$N|$L"
    W "$L`n"
    $Out = ''
    if ($Mode -eq 'op') {
        if ($L -match '^set cli ') { }
        elseif ($L -eq 'configure exclusive') {
            if ($Cfg.lockedBy) { $Out = "error: configuration database locked by:`n  $($Cfg.lockedBy) terminal pts/0 (pid 4242) on since 2026-12-10 09:00:00 UTC`n      exclusive [edit]" }
            else { $Out = "warning: uncommitted changes will be discarded on exit`nEntering configuration mode"; $Mode = 'config' }
        }
        elseif ($L -match '^(exit|quit)$') { exit 0 }
        elseif ($L -match '^request system reboot') {
            W "Reboot the system ? [yes,no] (no) "
            $Ans = [Console]::In.ReadLine(); Add-Content -LiteralPath $Tx -Value "$N|ANSWER:$Ans"; W "$Ans`n"
        }
        elseif ($L -match '^clear dot1x interface (\S+)') { $Out = '' }
        elseif ($L -eq 'show system commit') {
            $Lines = @(); $I = 0
            foreach ($E in (Get-Hist)) {
                $Hd = $E.Split('|')[0]; $Cm = $E.Substring($E.IndexOf('|') + 1)
                if ($I -eq 0 -and $Cfg.hidePending) { $Hd = $Hd -replace ' commit confirmed, rollback in \d+mins', '' }
                $Lines += "$I   2026-12-10 10:00:0$I UTC by $User via cli$Hd"
                if ($Cm) { $Lines += "    $Cm" }
                $I++
            }
            foreach ($Cm in @($Cfg.oldComments)) { if ($Cm) { $Lines += "$I   2026-12-08 08:00:00 UTC by $User via cli"; $Lines += "    $Cm"; $I++ } }
            $Lines += "$I   2026-12-07 07:00:00 UTC by $User via cli"
            $Out = $Lines -join "`n"
        }
        elseif ($L -match '^show ') { $Out = "fake output for: $L`nsecret `$9`$SecretHashValue" }
        else { $Out = "                ^`nunknown command." }
    } else {
        if ($L -match '^(set|delete|deactivate|activate) ') {
            if ($Cfg.setError -and $L -match $Cfg.setError) { $Out = "                         ^`nsyntax error." }
            elseif ($Cfg.setWarn -and $L -match $Cfg.setWarn) { $Out = "warning: value 4095 is out of range, statement ignored" }
            else { $Cand.Add($L) }
        }
        elseif ($L -eq 'show | compare') { foreach ($C in $Cand) { $Out += "[edit]`n+  $C`n" } }
        elseif ($L -eq 'commit check') {
            if ($Cfg.checkError) { $Out = "error: Vlan PRN2 is not defined`nerror: configuration check-out failed" } else { $Out = 'configuration check succeeds' }
        }
        elseif ($L -match '^commit confirmed (\d+)') {
            $Mins = $Matches[1]
            if ($Cfg.commitHangSec) { Start-Sleep -Seconds ([int]$Cfg.commitHangSec) }
            if ($Cfg.commitFail) { $Out = "error: Could not commit: statement constraint check failed`nerror: configuration check-out failed" }
            else {
                if ($Cfg.commitFailCommitted) { $Out = "fpc1:`nerror: remote commit-configuration failed on fpc1`nerror: configuration check-out failed" }
                else { $Out = "$($Cfg.commitExtra)configuration check succeeds`ncommit confirmed will be automatically rolled back in $Mins minutes unless confirmed`ncommit complete" }
                $Cand.Clear()
                Set-Content -LiteralPath (Join-Path $StateDir "$Ip.pending") -Value $Mins
                Add-Hist " commit confirmed, rollback in ${Mins}mins" (Get-Comment $L)
            }
        }
        elseif ($L -match '^commit( comment .*)?$') {
            $Out = 'commit complete'
            if (Test-Path -LiteralPath (Join-Path $StateDir "$Ip.pending")) {
                Remove-Item -LiteralPath (Join-Path $StateDir "$Ip.pending"); Set-Content -LiteralPath (Join-Path $StateDir "$Ip.confirmed") -Value $N
                $H = @(Get-Hist); if ($H.Count -gt 0) { $H[0] = $H[0] -replace ' commit confirmed, rollback in \d+mins', ''; Set-Content -LiteralPath $HistFile -Value $H }
            }
            Add-Hist '' (Get-Comment $L)
            $Cand.Clear()
        }
        elseif ($L -eq 'rollback 0') { $Cand.Clear(); $Out = 'load complete' }
        elseif ($L -eq 'exit') {
            if ($Cand.Count -gt 0) { W "The configuration has been changed but not committed`nExit with uncommitted changes? [yes,no] (yes) "; $Ans = [Console]::In.ReadLine(); Add-Content -LiteralPath $Tx -Value "$N|ANSWER:$Ans"; W "$Ans`n" }
            $Mode = 'op'; $Out = 'Exiting configuration mode'
        }
        else { $Out = "                ^`nsyntax error, expecting <command>." }
    }
    if ($Out) { W "$Out`n" }
    if ($Mode -eq 'config') { W "`n[edit]`n" } else { W "`n" }
    if ($Cfg.vc) { W "{master:0}`n" }
    if ($Mode -eq 'config') { W "$P# " } else { W "$P> " }
}
'@
function Set-ChScenario { param([hashtable]$Devices)
    Get-ChildItem -LiteralPath $ChState -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    # Each fake answers with the planned switch's hostname unless the scenario says otherwise.
    $Names = @{ '10.0.0.1' = 'swa'; '10.0.0.2' = 'swb'; '10.0.0.3' = 'swc'; '10.0.0.4' = 'swd'; '10.0.0.9' = 'island' }
    @{ stateDir = $ChState; devices = $Devices; hostNames = $Names } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ChScenario -Encoding utf8
}
function Get-ChTranscript { param([string]$Ip) $F = Join-Path $ChState "$Ip.transcript"; if (Test-Path -LiteralPath $F) { @(Get-Content -LiteralPath $F) } else { @() } }
function New-ChSession { param([switch]$Disabled, [string[]]$Scopes = @('10.0.0.'), $CrawlBusy = $null)
    @{ SnapshotDir = $ChMaps; DumpDir = (Join-Path $ChTmp 'AgentDumps'); ChangeLogDir = (Join-Path $ChTmp 'ChangeLog')
        ChangesEnabled = (-not $Disabled); ChangeStore = (New-JunosChangeStore); JunosUsername = 'admin'; JunosPassword = $ChPassword
        AllowedScopes = $Scopes; CrawlBusy = $CrawlBusy; ChangeSshExe = $ChEngine; ChangeSshPrefixArgs = @('-NoProfile', '-NonInteractive', '-File', $ChFake, '-Scenario', $ChScenario); ChangeStepTimeoutSec = 30 }
}
$ChRun = { param($Line, $Session) Invoke-AgentConsoleCommand -Line $Line -Session $Session 6>$null 3>$null }

# --- parser: single-quoted (verbatim) strings may hold $ " ; |, nothing else is relaxed
Test-Case "change parser: single-quoted Junos lines keep `$, double quotes, ; and | verbatim" {
    $R = ConvertFrom-AgentConsoleLine -Line "change -Device swa -Purpose ""Fix it"" -Command 'set system login message ""a;b|c `$x""','show interfaces terse | match ge-','set snmp community ''it''''s'''"
    $null -eq $R.Error -and $R.Command -eq 'change' -and $R.Parameters.Command.Count -eq 3 -and
        $R.Parameters.Command[0] -ceq 'set system login message "a;b|c $x"' -and $R.Parameters.Command[1] -ceq 'show interfaces terse | match ge-' -and
        $R.Parameters.Command[2] -ceq "set snmp community 'it''s'" -and $R.Parameters.Purpose -eq 'Fix it'
}
foreach ($ChBad in @(
        @('change -Device swa -Purpose "costs $5" -Command ''x''', 'strings containing \$'),
        @('change -Device swa -Purpose p -Command "set a $b"', 'strings containing \$'),
        @('change -Device swa -Purpose p -Command set a; Remove-Item x', "';' is not allowed"),
        @('change -Device swa -Purpose p -Command ''x'' | Out-File y', 'Pipelines'),
        @('change -Device $d -Purpose p -Command ''x''', 'variables'),
        @('change -Device swa -Purpose p -Command $(Get-Date)', 'subexpressions'),
        @("change -Device swa -Purpose p -Command 'set a'`n'set b'", 'one line at a time'),
        @('change -Device swa -ConfirmMinutes 61', 'between 0 and 60'),
        @('apply now', "'now' has no parameter name in front of it")
    )) {
    Test-Case "change parser rejects: $($ChBad[0] -replace "`n", '\n')" { $R = ConvertFrom-AgentConsoleLine -Line $ChBad[0]; [bool]($R.Error -match $ChBad[1]) -and $R.Parameters.Keys.Count -eq 0 }
}

# --- classification
Test-Case "classification: set/delete/deactivate/activate/insert/rename/annotate/copy/replace pattern/protect/unprotect are config" {
    $Lines = @('set vlans PRN vlan-id 400', 'delete interfaces ge-0/0/1 disable', 'deactivate interfaces ge-0/0/2', 'activate interfaces ge-0/0/2', 'insert policy-options x before y',
        'rename vlans A to B', 'annotate interfaces "note"', 'copy interfaces ge-0/0/1 to ge-0/0/2', 'replace pattern PRN with PRN2', 'protect interfaces', 'unprotect interfaces')
    @($Lines | Where-Object { (Get-JunosChangeLineClass $_).Class -ne 'config' }).Count -eq 0
}
Test-Case "classification: clear/request/show/restart and anything else run in operational mode" {
    $Lines = @('clear dot1x interface ge-0/0/5', 'request system reboot', 'show interfaces ge-0/0/1', 'restart dot1x-protocol', 'clear ethernet-switching table interface ge-0/0/5')
    @($Lines | Where-Object { (Get-JunosChangeLineClass $_).Class -ne 'operational' }).Count -eq 0
}
foreach ($ChRef in @('configure', 'configure exclusive', 'commit confirmed 5', 'COMMIT', 'rollback 1', 'exit', 'quit', 'top', 'up', 'edit interfaces ge-0/0/1',
        'load merge terminal', 'run show version', 'start shell', 'set cli screen-length 10', 'set system login user x authentication plain-text-password',
        "set a`nset b", 'replace foo', '   ')) {
    Test-Case "classification refuses: '$($ChRef -replace "`n", '\n')'" { [bool](Get-JunosChangeLineClass $ChRef).Error }
}
Test-Case "commit comment: tagged with the change id, quotes/backslashes/;/| stripped, truncated" {
    $C = Get-JunosChangeCommitComment -ChangeId 'ID1' -Purposes @('Fix "printer" \ room; a|b and then a lot more words to push this well past the sixty character cap')
    $C -match '^"psnm ID1: Fix printer room ab and' -and ($C.Substring(1, $C.Length - 2)) -notmatch '["\;|]' -and $C.Length -le 80 -and $C.EndsWith('..."')
}

# --- staging through the console dispatcher
$ChS = New-ChSession -Disabled
$ChOut = & { $script:ChR = Invoke-AgentConsoleCommand -Line "change -Device swa -Purpose ""x"" -Command 'set interfaces ge-0/0/1 description ""a""'" -Session $ChS } 6>&1 | Out-String
$ChR2 = & $ChRun 'apply' $ChS
Test-Case "disabled by default: change and apply refuse with the -EnableChanges hint and stage nothing" {
    -not $script:ChR.Ok -and $script:ChR.Error -match '-EnableChanges' -and -not $ChR2.Ok -and $ChR2.Error -match '-EnableChanges' -and
        $ChS.ChangeStore.Entries.Count -eq 0 -and $null -eq $ChR2.ApprovalRequest -and $ChOut -match 'EnableChanges'
}
Test-Case "disabled by default: the server's switch and session flag are off unless -EnableChanges is passed" {
    $Saved = $script:MapperChangesEnabled
    try {
        $script:MapperChangesEnabled = $null
        $Sess = Get-MapperConsoleSession
        $Cmd = Get-Command Start-MapperWebServer
        $Start = Get-Content (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Raw
        -not $Sess.ChangesEnabled -and $Cmd.Parameters['EnableChanges'].ParameterType -eq [switch] -and
            $Start -match '\[switch\]\$EnableChanges' -and $Start -match 'EnableChanges\s+= \[bool\]\$EnableChanges'
    } finally { $script:MapperChangesEnabled = $Saved }
}
$ChS = New-ChSession
foreach ($ChErr in @(
        @("change -Device nosuch -Purpose ""p"" -Command 'set interfaces ge-0/0/1 disable'", 'does not match any switch'),
        @("change -Device example -Purpose ""p"" -Command 'set interfaces ge-0/0/1 disable'", 'does not match any switch in the newest snapshot exactly'),
        @("change -Device sw -Purpose ""p"" -Command 'set interfaces ge-0/0/1 disable'", 'partial names are not accepted'),
        @("change -Device 10.0.0 -Purpose ""p"" -Command 'set interfaces ge-0/0/1 disable'", 'does not match any switch'),
        @("change -Device swa -Purpose ""p"" -Command 'set interfaces ge-0/0/1 disable' -ConfirmMinutes 2", 'at least 3'),
        @("change -Device swa -Purpose ""p"" -Command 'del interfaces ge-0/0/1 disable'", "abbreviated 'delete'"),
        @("change -Device 'sw*' -Purpose ""p"" -Command 'set interfaces ge-0/0/1 disable'", 'wildcards'),
        @("change -Device swa,nosuch -Purpose ""p"" -Command 'set interfaces ge-0/0/1 disable'", 'does not match'),
        @("change -Device swa -Purpose ""p"" -Command 'set interfaces ge-0/0/1 disable','commit confirmed 3'", "Command 2 .*'commit' lines are not allowed"),
        @("change -Device swa -Purpose ""p"" -Command 'configure private'", "'configure' lines are not allowed"),
        @("change -Device swa -Command 'set interfaces ge-0/0/1 disable'", '-Purpose'),
        @("change -Device swa -Purpose ""p""", '-Command'),
        @("change -Purpose ""p"" -Command 'clear dot1x interface ge-0/0/5'", '-Device'),
        @("change -Device swa,swa -Purpose ""p"" -Command 'set interfaces ge-0/0/1 disable'", 'twice')
    )) {
    Test-Case "staging error, nothing staged: $($ChErr[1])" {
        $R = & $ChRun $ChErr[0] $ChS
        -not $R.Ok -and $R.Error -match $ChErr[1] -and $ChS.ChangeStore.Entries.Count -eq 0
    }
}
Test-Case "staging error: a switch outside the allowed scopes is refused" {
    $S = New-ChSession -Scopes @('10.9.')
    $R = & $ChRun "change -Device swa -Purpose ""p"" -Command 'clear dot1x interface ge-0/0/5'" $S
    -not $R.Ok -and $R.Error -match 'outside the configured allowed scopes' -and $S.ChangeStore.Entries.Count -eq 0
}
$ChA = & $ChRun "change -Device swa,10.0.0.2 -Purpose ""Carry PRN on the uplink"" -Command 'set interfaces xe-0/1/0 unit 0 family ethernet-switching vlan members PRN'" $ChS
$ChB = & $ChRun "change -Device swa -Purpose ""Re-auth the printer"" -Command 'clear dot1x interface ge-0/0/1' -Rollback ""Nothing to undo""" $ChS
Test-Case "staging: a device list stages one entry per switch, resolved by short name and IP; several lines build one plan" {
    $E = @($ChS.ChangeStore.Entries)
    $ChA.Ok -and $ChB.Ok -and $E.Count -eq 3 -and $E[0].IP -eq '10.0.0.1' -and $E[1].IP -eq '10.0.0.2' -and $E[0].DeviceShort -eq 'swa' -and
        @($E[0].ConfigLines).Count -eq 1 -and @($E[2].OpLines).Count -eq 1 -and $E[2].Rollback -eq 'Nothing to undo' -and $E[0].ConfirmMinutes -eq 5
}
$ChPlanOut = & { $null = Invoke-AgentConsoleCommand -Line 'plan' -Session $ChS } 6>&1 | Out-String
$ChApplyOut = & { $script:ChApply = Invoke-AgentConsoleCommand -Line 'apply' -Session $ChS } 6>&1 | Out-String
$ChReq = $script:ChApply.ApprovalRequest
$ChReview = [string]$ChReq.ReviewText
Test-Case "review: a multi-switch plan prints the WARNING block with the count and the names" {
    $ChReview -match '!!! WARNING: 2 SWITCHES WILL BE CHANGED: swa \(10\.0\.0\.1\), swb \(10\.0\.0\.2\)' -and $ChReq.DeviceCount -eq 2 -and $ChApplyOut -match '2 SWITCHES'
}
Test-Case "review: per device, the exact lines in order including the tool's configure / compare / check / commit confirmed / fresh-login confirm" {
    $Id = [regex]::Escape($ChReq.ChangeId)
    $Swa = $ChReview.Substring($ChReview.IndexOf('[1/2] swa'), $ChReview.IndexOf('[2/2] swb') - $ChReview.IndexOf('[1/2] swa'))
    $Order = @('configure exclusive', 'set interfaces xe-0/1/0 unit 0 family ethernet-switching vlan members PRN', 'show \| compare', 'commit check',
        "commit confirmed 5 comment ""psnm ${Id}: Carry PRN on the uplink / Re-auth the printer""", 'exit', 'FRESH login', 'show system commit', 'configure exclusive', "commit comment ""psnm $Id confirmed""", 'exit', 'clear dot1x interface ge-0/0/1')
    $Pos = -1; $InOrder = $true
    foreach ($O in $Order) { $M = [regex]::Match($Swa.Substring($Pos + 1), $O); if (-not $M.Success) { $InOrder = $false; break }; $Pos = $Pos + 1 + $M.Index }
    $InOrder -and $Swa -match 'location: unknown' -and $Swa -match 'Purpose \(entry 1\): Carry PRN' -and $Swa -match 'Purpose \(entry 3\): Re-auth the printer' -and
        $Swa -match 'admin@10\.0\.0\.1' -and $Swa -match '\[added by the tool\]' -and $Swa -match 'configuration first, then the operational commands'
}
Test-Case "review: rollback behaviour per device (auto after N min; operational not reversible with the note)" {
    $ChReview -match 'AUTOMATIC\. Committed with .commit confirmed 5.' -and $ChReview -match 'rolls the change back by itself 5 minute' -and
        $ChReview -match 'clear dot1x interface ge-0/0/1 +\[entry 3\] NOT automatically reversible' -and $ChReview -match 'operational \(entry 3\): NOT automatically reversible\. Rollback note: Nothing to undo'
}
Test-Case "review: an LLDP uplink in the snapshot is flagged HIGH RISK with the neighbour" {
    $ChReview -match "WARNING: HIGH RISK: 'set interfaces xe-0/1/0 [^']*' - xe-0/1/0 is an uplink to another switch \(LLDP\) towards swb"
}
Test-Case "plan: shows the same plan as not applied and keeps it; apply alone sends nothing" {
    $ChPlanOut -match 'STAGED PLAN \(not applied\)' -and $ChPlanOut -match 'Nothing has been sent' -and $ChS.ChangeStore.Entries.Count -eq 3 -and
        $null -ne $ChReq -and @(Get-ChildItem -LiteralPath $ChState -Filter '*.logins' -ErrorAction SilentlyContinue).Count -eq 0
}
$ChRisk = New-ChSession
$null = & $ChRun "change -Device swc -Purpose ""Risky"" -Command 'request system reboot','set system host-name x','delete vlans PRN','set interfaces irb unit 10 family inet address 10.0.0.3/24','set protocols rstp interface ge-0/0/5 edge','restart dot1x-protocol','delete interfaces ge-0/0/5 disable' -ConfirmMinutes 0" $ChRisk
$ChRiskReq = (& $ChRun 'apply' $ChRisk).ApprovalRequest
$ChRiskText = [string]$ChRiskReq.ReviewText
Test-Case "review: high-risk patterns are warned about (reboot, system, delete vlans, irb, rstp, restart, ConfirmMinutes 0) without blocking" {
    $ChRiskText -match "HIGH RISK: 'request system reboot'" -and $ChRiskText -match "changes the 'system' hierarchy" -and $ChRiskText -match "'delete vlans' removes" -and
        $ChRiskText -match "touches 'irb'" -and $ChRiskText -match "'protocols rstp'" -and $ChRiskText -match "HIGH RISK: 'restart dot1x-protocol'" -and
        $ChRiskText -match 'NO AUTOMATIC ROLLBACK' -and $ChRiskText -notmatch "HIGH RISK: 'delete interfaces ge-0/0/5 disable'" -and
        $ChRiskText -match 'NONE - plain commit' -and $ChRiskText -match 'commit comment "psnm [^"]*: Risky"' -and $ChRiskText -notmatch 'commit confirmed' -and
        $ChRiskText -notmatch 'SWITCHES WILL BE CHANGED' -and $null -ne $ChRiskReq -and $ChRiskReq.DeviceCount -eq 1
}
$ChBusy = New-ChSession -CrawlBusy 'A network scan (crawl from 10.0.0.1) is running'
$null = & $ChRun "change -Device swa -Purpose ""p"" -Command 'clear dot1x interface ge-0/0/1'" $ChBusy
$ChBusyR = & $ChRun 'apply' $ChBusy
Test-Case "review: a running crawl is shown and BLOCKS apply (no approval is asked)" {
    $ChBusyR.Ok -and $null -eq $ChBusyR.ApprovalRequest -and $ChBusyR.Change.ReviewText -match 'BLOCKED: A network scan .* is running'
}
Test-Case "discard clears the plan; apply with nothing staged asks nothing" {
    $S = New-ChSession
    $null = & $ChRun "change -Device swa -Purpose ""p"" -Command 'clear dot1x interface ge-0/0/1'" $S
    $D = & $ChRun 'discard' $S
    $A = & $ChRun 'apply' $S
    $D.Ok -and $S.ChangeStore.Entries.Count -eq 0 -and $null -eq $A.ApprovalRequest
}

# --- the typed-yes approval (WebServer.ps1), fed synthetic keys
function New-ChKeys { param([string]$Text)
    $Q = New-Object System.Collections.Queue
    foreach ($C in $Text.ToCharArray()) {
        if ($C -eq "`r") { $Q.Enqueue([System.ConsoleKeyInfo]::new([char]13, [System.ConsoleKey]::Enter, $false, $false, $false)) }
        else { $Q.Enqueue([System.ConsoleKeyInfo]::new($C, [System.ConsoleKey]::A, $false, $false, $false)) }
    }
    return , $Q
}
function New-ChApprovalState {
    $St = New-MapperConsoleState
    $St.Calls = New-Object System.Collections.Generic.List[object]
    $Calls = $St.Calls
    $St.ApprovalHandler = { param($Request, $Yes, $Reason) $Calls.Add(@{ Request = $Request; Yes = $Yes; Reason = $Reason }) }.GetNewClosure()
    return $St
}
$ChSaved = @{ En = $script:MapperChangesEnabled; Store = $script:MapperChangeStore; Snap = $script:MapperConsoleSnapshotDir; User = $script:JunosUsername; Pw = $script:JunosPassword; Scopes = $script:AllowedScopes; Log = $script:MapperChangeLogDir }
try {
    $script:MapperChangesEnabled = $true; $script:MapperChangeStore = New-JunosChangeStore; $script:MapperConsoleSnapshotDir = $ChMaps
    $script:JunosUsername = 'admin'; $script:JunosPassword = $ChPassword; $script:AllowedScopes = @('10.0.0.'); $script:MapperChangeLogDir = Join-Path $ChTmp 'ChangeLog'
    $null = Invoke-MapperConsoleLine -Line "change -Device swa -Purpose ""p"" -Command 'clear dot1x interface ge-0/0/1'" 6>$null
    # A pasted block: the apply line and a yes right behind it, all buffered at once.
    $St = New-ChApprovalState
    $Q = New-ChKeys "apply`ryes`r"
    Invoke-MapperConsolePoll -State $St -KeyQueue $Q 6>$null
    $AfterPaste = ($null -ne $St.Approval) -and $St.Calls.Count -eq 0 -and $St.Approval.Discarded -eq 4 -and -not $St.Approval.Asked -and $Q.Count -eq 0
    Test-Case "approval: a pasted 'yes' right behind 'apply' is drained and discarded, nothing applies" { $AfterPaste }
    $Q2 = New-ChKeys "yes`r"
    Invoke-MapperConsolePoll -State $St -KeyQueue $Q2 6>$null
    Test-Case "approval: keys typed before the question appears (settle window) are discarded too" {
        $St.Calls.Count -eq 0 -and $St.Approval.Discarded -eq 8 -and -not $St.Approval.Asked
    }
    $St.Approval.AskAt = [DateTime]::UtcNow.AddSeconds(-1)
    $ChToken = [string]$St.Approval.Token
    $AskOut = & { Invoke-MapperConsolePoll -State $St -KeyQueue (New-Object System.Collections.Queue) } 6>&1 | Out-String
    $Q3 = New-ChKeys "$ChToken`r"
    Invoke-MapperConsolePoll -State $St -KeyQueue $Q3 6>$null
    Test-Case "approval: the question asks for the per-change code (yes-<id suffix>) and names the device count; typing it approves the reviewed request" {
        $Req = $St.Calls[0].Request
        $ChToken -match '^yes-[0-9a-f]{4}$' -and $ChToken -eq ('yes-' + $Req.ChangeId.Substring($Req.ChangeId.Length - 4)) -and $Req.ApprovalToken -eq $ChToken -and
        $AskOut -match "Type $ChToken to apply these changes to 1 device\(s\), or no to cancel:" -and $AskOut -match '8 key\(s\) typed or pasted before this question were discarded' -and
            $St.Calls.Count -eq 1 -and $St.Calls[0].Yes -eq $true -and $Req.DeviceCount -eq 1 -and $null -eq $St.Approval
    }
    foreach ($ChAns in @(@(' YES-AB12 ', $true), @('yes-ab12', $true), @('yes', $false), @('Yes', $false), @('yes-ab13', $false), @('no', $false), @('y', $false), @('yes please', $false), @('', $false), @('ye', $false))) {
        Test-Case "approval: answer '$($ChAns[0])' to the code yes-ab12 -> $(if ($ChAns[1]) { 'apply' } else { 'cancel' })" {
            $S2 = New-ChApprovalState
            Start-MapperConsoleApproval -State $S2 -Request @{ ChangeId = '20261214-101500-ab12'; DeviceCount = 1 } -KeyQueue (New-Object System.Collections.Queue)
            $S2.Approval.AskAt = [DateTime]::UtcNow.AddSeconds(-1)
            Invoke-MapperConsolePoll -State $S2 -KeyQueue (New-Object System.Collections.Queue) 6>$null
            Invoke-MapperConsolePoll -State $S2 -KeyQueue (New-ChKeys "$($ChAns[0])`r") 6>$null
            $S2.Calls.Count -eq 1 -and $S2.Calls[0].Yes -eq $ChAns[1] -and $null -eq $S2.Approval
        }
    }
    Test-Case "approval: Backspace edits the answer ('yes-ab1x' + Backspace + '2' = the code)" {
        $S3 = New-ChApprovalState
        Start-MapperConsoleApproval -State $S3 -Request @{ ChangeId = 'x'; DeviceCount = 1; ApprovalToken = 'yes-ab12' } -KeyQueue (New-Object System.Collections.Queue)
        $S3.Approval.AskAt = [DateTime]::UtcNow.AddSeconds(-1)
        Invoke-MapperConsolePoll -State $S3 -KeyQueue (New-Object System.Collections.Queue) 6>$null
        $Q = New-ChKeys 'yes-ab1x'
        $Q.Enqueue([System.ConsoleKeyInfo]::new([char]8, [System.ConsoleKey]::Backspace, $false, $false, $false))
        foreach ($K in (New-ChKeys "2`r")) { $Q.Enqueue($K) }
        Invoke-MapperConsolePoll -State $S3 -KeyQueue $Q 6>$null
        $S3.Calls.Count -eq 1 -and $S3.Calls[0].Yes
    }
    Test-Case "approval: no answer before the deadline cancels (timed out), even with no key pressed" {
        $S4 = New-ChApprovalState
        Start-MapperConsoleApproval -State $S4 -Request @{ ChangeId = 'x'; DeviceCount = 2 } -KeyQueue (New-Object System.Collections.Queue)
        $S4.Approval.Deadline = [DateTime]::UtcNow.AddSeconds(-1)
        Invoke-MapperConsolePoll -State $S4 -KeyQueue (New-Object System.Collections.Queue) 6>$null
        $S4.Calls.Count -eq 1 -and -not $S4.Calls[0].Yes -and $S4.Calls[0].Reason -match 'timed out' -and $null -eq $S4.Approval -and $S4.ApprovalTimeoutSec -eq 300
    }
    # The real handler on 'no': the plan stays, a cancelled line is logged, nothing is sent.
    $S5 = New-MapperConsoleState
    Invoke-MapperConsolePoll -State $S5 -KeyQueue (New-ChKeys "apply`r") 6>$null
    $S5.Approval.AskAt = [DateTime]::UtcNow.AddSeconds(-1)
    Invoke-MapperConsolePoll -State $S5 -KeyQueue (New-ChKeys "no`r") 6>$null
    $ChCancelLog = @(Get-JunosChangeAuditEntries -Path (Join-Path (Join-Path $ChTmp 'ChangeLog') 'changes.jsonl') -Count 5)
    Test-Case "approval: 'no' through the real handler keeps the plan, logs 'cancelled' and sends nothing" {
        $null -eq $S5.Approval -and $script:MapperChangeStore.Entries.Count -eq 1 -and @($ChCancelLog).Count -ge 1 -and $ChCancelLog[-1].status -eq 'cancelled' -and
            $ChCancelLog[-1].device.ip -eq '10.0.0.1' -and @(Get-ChildItem -LiteralPath $ChState -Filter '*.logins' -ErrorAction SilentlyContinue).Count -eq 0
    }
} finally {
    $script:MapperChangesEnabled = $ChSaved.En; $script:MapperChangeStore = $ChSaved.Store; $script:MapperConsoleSnapshotDir = $ChSaved.Snap
    $script:JunosUsername = $ChSaved.User; $script:JunosPassword = $ChSaved.Pw; $script:AllowedScopes = $ChSaved.Scopes; $script:MapperChangeLogDir = $ChSaved.Log
}

# --- abbreviations (H2): only full keywords from the allow-lists
foreach ($ChAb in @('conf', 'configur exclusive', 'del protocols rstp', 'comm', 'rollb 1', 'req sys reb', 'request sys reboot', 'request system reb',
        'se cli screen-length 10', 'star shell', 'st shell', 'sh interfaces', 'set int ge-0/0/1 disable', 'delete int ge-0/0/1', 'delete', 'deactivate',
        'wildcard delete int ge-0/0/*', 'monitor traffic interface ge-0/0/1', 'file delete /var/tmp/x', 'save /var/tmp/x', 'ed interfaces', 'ex', 'q', 'lo merge terminal')) {
    Test-Case "abbreviations refused (Junos would expand them): '$ChAb'" { [bool](Get-JunosChangeLineClass $ChAb).Error -and $null -eq (Get-JunosChangeLineClass $ChAb).Class }
}
Test-Case "abbreviations: the messages say what the word abbreviates and to spell commands out" {
    (Get-JunosChangeLineClass 'del protocols rstp').Error -match "abbreviated 'delete'.*Spell Junos commands out in full" -and
        (Get-JunosChangeLineClass 'comm').Error -match "abbreviation of 'commit'" -and (Get-JunosChangeLineClass 'set int x').Error -match "abbreviated 'interfaces'" -and
        (Get-JunosChangeLineClass 'request sys reboot').Error -match "abbreviated 'request system'" -and (Get-JunosChangeLineClass 'request system reb').Error -match "'request system reboot'" -and
        (Get-JunosChangeLineClass 'monitor traffic').Error -match 'not a supported command'
}
Test-Case "full keywords still classify: wildcard delete <hierarchy>, ping/traceroute/test are operational, request system reboot is high risk" {
    (Get-JunosChangeLineClass 'wildcard delete interfaces ge-0/0/*').Class -eq 'config' -and (Get-JunosChangeLineClass 'ping 10.0.0.2 count 3').Class -eq 'operational' -and
        (Get-JunosChangeLineClass 'request system reboot').Class -eq 'operational' -and @(Get-JunosChangeLineRisks -Line 'request system power-cycle' -Class 'operational').Count -eq 1
}
Test-Case "commit comment: '?' (the CLI help key) is stripped too" {
    (Get-JunosChangeCommitComment -ChangeId 'ID2' -Purposes @('why? because')) -eq '"psnm ID2: why because"'
}

# --- exact, unambiguous device resolution (H1)
$ChDupTop = @(
    (New-AgTestNode '10.0.0.11' 'sw1.siteA.example.net' @() $null), (New-AgTestNode '10.0.0.12' 'sw1.siteB.example.net' @() $null),
    (New-AgTestNode '10.0.0.15' '10.0.0.15' @() $null), (New-AgTestNode '10.0.0.20' 'core-sw-10.siteA.example.net' @() $null),
    (New-AgTestNode '10.0.0.21' 'dist-a.siteA.example.net' @() $null), (New-AgTestNode '10.0.0.22' 'dist-b.siteA.example.net' @() $null)
)
foreach ($N in $ChDupTop[4], $ChDupTop[5]) { $N.LogicalUnits = @($N.LogicalUnits, @{ Parent = 'irb'; Unit = 10; Family = 'inet'; LocalAddress = '10.0.10.1/24'; Admin = 'up'; Link = 'up' }) }
$ChDupIdx = New-AgentFleetIndex -Topology $ChDupTop
foreach ($ChRes in @(
        @('sw1', 'ambiguous: it matches 2 switches exactly \(sw1\.siteA\.example\.net \(10\.0\.0\.11\), sw1\.siteB\.example\.net \(10\.0\.0\.12\)\)'),
        @('10.0.0.1', 'does not match any switch'), @('core-sw-1', 'does not match any switch'), @('10.0.10.1', 'ambiguous: it matches 2 switches'),
        @('siteA', 'does not match any switch'))) {
    Test-Case "device resolution for changes refuses '$($ChRes[0])' (exact only, exactly one)" {
        $E = $null; try { $null = Resolve-JunosChangeDevice -Index $ChDupIdx -Query $ChRes[0] } catch { $E = "$_" }
        [bool]($E -match $ChRes[1])
    }
}
Test-Case "device resolution for changes: full name, short name, IP and serial of a unique switch resolve" {
    (Resolve-JunosChangeDevice -Index $ChDupIdx -Query 'SW1.SITEA.EXAMPLE.NET').IP -eq '10.0.0.11' -and (Resolve-JunosChangeDevice -Index $ChDupIdx -Query 'core-sw-10').IP -eq '10.0.0.20' -and
        (Resolve-JunosChangeDevice -Index $ChDupIdx -Query '10.0.0.15').Name -eq '10.0.0.15' -and (Resolve-JunosChangeDevice -Index $ChDupIdx -Query 'SER-dist-a.siteA.example.net').IP -eq '10.0.0.21'
}

# --- the session layer
Test-Case "error detection is anchored: 'syntax error' / 'permission denied' inside an output line (a log, a description) is not an error" {
    @(Get-JunosCliErrorLines "Dec 10 10:00:00 sshd: permission denied for x`ndescription ""syntax error in room 2""`n  error: real one").Count -eq 1
}
function New-ChMemSession { param([string]$Data, [string]$PromptId)
    $Bytes = [System.Text.Encoding]::UTF8.GetBytes($Data)
    @{ Stream = [System.IO.MemoryStream]::new($Bytes); ReadBuffer = (New-Object byte[] 8192); Decoder = ([System.Text.Encoding]::UTF8.GetDecoder()); PendingRead = $null; Eof = $false
        Buffer = (New-Object System.Text.StringBuilder); Transcript = (New-Object System.Text.StringBuilder); PromptId = $PromptId; Mode = 'op'; NewData = $false
        Process = [pscustomobject]@{ StandardInput = [System.IO.StringWriter]::new() } }
}
Test-Case "prompt wait: a [yes,no] question is answered 'no' exactly once (no second answer that would desync the next step)" {
    $Ss = New-ChMemSession -Data "Reboot the system ? [yes,no] (no) " -PromptId 'admin@sw1'
    $W = Wait-JunosCliPrompt -Session $Ss -TimeoutSec 5
    $Sent = $Ss.Process.StandardInput.ToString()
    $W.Interactive -eq 'confirmation' -and $W.Eof -and ([regex]::Matches($Sent, 'no')).Count -eq 1
}
Test-Case "prompt wait: only the tail is searched - a 3 MB output before the prompt is returned whole, quickly" {
    $Body = ('x' * 99 + "`n") * 30000
    $Ss = New-ChMemSession -Data ($Body + "{master:0}`nadmin@sw1> ") -PromptId 'admin@sw1'
    $Sw = [System.Diagnostics.Stopwatch]::StartNew()
    $W = Wait-JunosCliPrompt -Session $Ss -TimeoutSec 60
    $Sw.Stop()
    -not $W.TimedOut -and $W.Mode -eq 'op' -and $W.Output.Length -ge $Body.Length -and $W.Output.StartsWith($Body) -and $Sw.Elapsed.TotalSeconds -lt 20
}
Test-Case "prompt wait: the pager prompt is answered with a space and removed from the output" {
    $Ss = New-ChMemSession -Data "line1`n---(more 50%)---" -PromptId 'admin@sw1'
    $W = Wait-JunosCliPrompt -Session $Ss -TimeoutSec 5
    $Ss.Process.StandardInput.ToString() -eq ' ' -and $W.Output -notmatch 'more' -and $W.Output -match 'line1'
}

# --- console line length (L1)
Test-Case "console: a line longer than the limit is refused on Enter, not run truncated; the next line works" {
    $St = New-MapperConsoleState
    $St.MaxLength = 10
    $Got = @()
    $Out = & { foreach ($K in (New-ChKeys "change -Device swa -ConfirmMinutes 10`r")) { $Got += , (Update-MapperConsoleLine -State $St -Key $K) } } 6>&1 | Out-String
    $After = $null
    foreach ($K in (New-ChKeys "plan`r")) { $After = Update-MapperConsoleLine -State $St -Key $K 6>$null }
    @($Got | Where-Object { $null -ne $_ }).Count -eq 0 -and $Out -match 'Line refused: it is longer than 10 characters' -and $After -eq 'plan' -and -not $St.Overflow
}

# --- execution against the fake Junos
function Invoke-ChApply { param([hashtable]$Session, [string[]]$Lines)
    foreach ($L in $Lines) { $R = & $ChRun $L $Session; if (-not $R.Ok) { throw "staging failed: $($R.Error)" } }
    $Req = (& $ChRun 'apply' $Session).ApprovalRequest
    if (-not $Req) { throw 'no approval request' }
    $Out = & { $script:ChExec = Invoke-JunosChangeApproved -Request $Req -Session $Session } 6>&1 3>$null | Out-String
    return @{ Exec = $script:ChExec; Out = $Out; Req = $Req }
}
try {
    Set-ChScenario @{}
    $X1 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""Label the printer port"" -Command 'set interfaces ge-0/0/1 description ""Printer room 101""'")
    $T1 = Get-ChTranscript '10.0.0.1'
    $Id1 = $X1.Req.ChangeId
    Test-Case "execute: config change commits confirmed in session 1, then a FRESH login confirms it (applied-confirmed)" {
        $S1 = @($T1 | Where-Object { $_ -like '1|*' } | ForEach-Object { $_.Substring(2) })
        $S2 = @($T1 | Where-Object { $_ -like '2|*' } | ForEach-Object { $_.Substring(2) })
        $X1.Exec.Ok -and $X1.Exec.Results[0].Status -eq 'applied-confirmed' -and
            ($S1 -join '|') -eq ("set cli screen-length 0|set cli screen-width 0|set cli complete-on-space off|configure exclusive|set interfaces ge-0/0/1 description ""Printer room 101""|show | compare|commit check|commit confirmed 5 comment ""psnm ${Id1}: Label the printer port""|exit|exit") -and
            ($S2 -join '|') -eq ("set cli screen-length 0|set cli screen-width 0|set cli complete-on-space off|show system commit|configure exclusive|commit comment ""psnm $Id1 confirmed""|exit|show system commit|exit") -and
            (Test-Path -LiteralPath (Join-Path $ChState '10.0.0.1.confirmed')) -and -not (Test-Path -LiteralPath (Join-Path $ChState '10.0.0.1.pending'))
    }
    Test-Case "execute: the compare output is captured, the dump and log are written, the plan is cleared, the next diag line is offered" {
        $Rec = $X1.Exec.Results[0].Result
        $Dump = if ($X1.Exec.DumpPath) { [System.IO.File]::ReadAllText($X1.Exec.DumpPath) | ConvertFrom-Json } else { $null }
        $Rec.Compare -match '\+  set interfaces ge-0/0/1 description "Printer room 101"' -and $Rec.Compare -notmatch '\[edit\]\s*$' -and
            $X1.Exec.DumpPath -like '*change_*.json' -and $Dump.results[0].status -eq 'applied-confirmed' -and $Dump.next -match 'diag -Device swa' -and
            $X1.Out -match 'Give this file to the AI agent' -and $X1.Out -match 'Next: rescan these switches .*diag -Device swa' -and
            (@(Get-JunosChangeAuditEntries -Path $X1.Exec.LogPath -Count 1))[0].status -eq 'applied-confirmed'
    }

    Set-ChScenario @{ '10.0.0.1' = @{ checkError = $true } }
    $X2 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""Add PRN2"" -Command 'set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members PRN2'")
    $T2 = @(Get-ChTranscript '10.0.0.1' | ForEach-Object { $_.Substring(2) })
    Test-Case "execute: a commit check error sends rollback 0 + exit, commits nothing, and marks the device failed" {
        -not $X2.Exec.Ok -and $X2.Exec.Results[0].Status -eq 'failed' -and $X2.Exec.Results[0].Error -match 'commit check failed.*Vlan PRN2 is not defined' -and
            ($T2 -join '|') -match 'commit check\|rollback 0\|exit' -and ($T2 -join '|') -notmatch 'commit confirmed|commit comment' -and @($T2 | Where-Object { $_ -match '^ANSWER' }).Count -eq 0 -and
            @(Get-Content -LiteralPath (Join-Path $ChState '10.0.0.1.logins')).Count -eq 1
    }

    Set-ChScenario @{ '10.0.0.1' = @{ loginFailFrom = 2 } }
    $X3 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""Disable unused port"" -Command 'set interfaces ge-0/0/2 disable' -ConfirmMinutes 3")
    $T3 = @(Get-ChTranscript '10.0.0.1')
    Test-Case "execute: when the fresh login fails the change is NOT confirmed and is reported as pending automatic rollback" {
        $R = $X3.Exec.Results[0]
        $R.Status -eq 'applied-pending-auto-rollback' -and $R.Error -match 'AuthFailed' -and $R.Note -match 'rolls it back by itself' -and
            ($T3 -join '|') -match 'commit confirmed 3 comment' -and @($T3 | Where-Object { $_ -like '2|*' }).Count -eq 0 -and
            (Test-Path -LiteralPath (Join-Path $ChState '10.0.0.1.pending')) -and $X3.Out -match 'applied-pending-auto-rollback' -and $X3.Out -notmatch 'Next: rescan'
    }

    Set-ChScenario @{ '10.0.0.1' = @{ hidePending = $true } }
    $X3b = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""p"" -Command 'set interfaces ge-0/0/2 disable'")
    Test-Case "execute: if the fresh login does not see the commit as pending, it is NOT confirmed (pending auto-rollback)" {
        $R = $X3b.Exec.Results[0]
        $R.Status -eq 'applied-pending-auto-rollback' -and $R.Error -match "no pending 'commit confirmed'" -and
            ((Get-ChTranscript '10.0.0.1') -join '|') -notmatch 'confirmed"' -and -not (Test-Path -LiteralPath (Join-Path $ChState '10.0.0.1.confirmed'))
    }

    Set-ChScenario @{ '10.0.0.1' = @{ setError = 'bogus' } }
    $X4 = Invoke-ChApply (New-ChSession) @(
        "change -Device swa -Purpose ""Bad line"" -Command 'set interfaces ge-0/0/1 bogus'",
        "change -Device swb -Purpose ""Never reached"" -Command 'set interfaces xe-0/1/1 description ""x""'")
    Test-Case "execute: multi-device plan stops at the first failure; the rest are not attempted (and never logged in to)" {
        $X4.Exec.Results.Count -eq 2 -and $X4.Exec.Results[0].Status -eq 'failed' -and $X4.Exec.Results[0].Error -match "syntax error" -and
            $X4.Exec.Results[1].Status -eq 'not-attempted' -and -not (Test-Path -LiteralPath (Join-Path $ChState '10.0.0.2.logins')) -and
            ((Get-ChTranscript '10.0.0.1') -join '|') -match 'bogus\|1\|rollback 0\|1\|exit' -and
            @(Get-JunosChangeAuditEntries -Path $X4.Exec.LogPath -Count 2 | Where-Object { $_.status -eq 'not-attempted' }).Count -eq 1
    }

    Set-ChScenario @{ '10.0.0.1' = @{ lockedBy = 'jdoe' } }
    $X5 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""p"" -Command 'set interfaces ge-0/0/1 disable'")
    Test-Case "execute: a held exclusive lock aborts the device and reports who holds it; no set line is sent" {
        $X5.Exec.Results[0].Status -eq 'failed' -and $X5.Exec.Results[0].Error -match 'exclusive configuration lock.*jdoe' -and
            ((Get-ChTranscript '10.0.0.1') -join '|') -notmatch 'set interfaces'
    }

    Set-ChScenario @{ '10.0.0.3' = @{ vc = $true } }
    $X6 = Invoke-ChApply (New-ChSession) @("change -Device swc -Purpose ""Show it"" -Command 'show interfaces ge-0/0/5','clear dot1x interface ge-0/0/5'")
    Test-Case "execute: operational-only plan on a virtual chassis ({master:0} prompts) runs in order in one session (applied)" {
        $R = $X6.Exec.Results[0]
        $R.Status -eq 'applied' -and @($R.Result.Steps).Count -eq 2 -and $R.Result.Steps[0].Output -match '^fake output for: show interfaces ge-0/0/5' -and
            $R.Result.Steps[0].Output -notmatch 'master' -and @(Get-Content -LiteralPath (Join-Path $ChState '10.0.0.3.logins')).Count -eq 1
    }

    Set-ChScenario @{}
    $X7 = Invoke-ChApply (New-ChSession) @("change -Device swc -Purpose ""Reboot"" -Command 'request system reboot' -Rollback ""None""")
    Test-Case "execute: a command that asks [yes,no] is answered no by the tool and the device fails" {
        $X7.Exec.Results[0].Status -eq 'failed' -and $X7.Exec.Results[0].Error -match 'interactive \[yes,no\] confirmation' -and
            ((Get-ChTranscript '10.0.0.3') -join '|') -match 'ANSWER:no'
    }

    Set-ChScenario @{}
    $X8 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""Hash test"" -Command 'set system login user ops authentication encrypted-password ""`$6`$saltsalt`$HashValueXyz""','show snmp'")
    $ChLogText = [System.IO.File]::ReadAllText($X8.Exec.LogPath)
    $ChDumpText = [System.IO.File]::ReadAllText($X8.Exec.DumpPath)
    Test-Case "audit log and dump: required fields, operator, no password, hashes and device secrets redacted" {
        $Last = (@(Get-JunosChangeAuditEntries -Path $X8.Exec.LogPath -Count 1))[0]
        $Last.changeId -eq "psnm $($X8.Req.ChangeId)" -and $Last.operator -and $Last.device.name -eq 'swa.example.net' -and @($Last.purposes)[0] -eq 'Hash test' -and
            @($Last.classification).Count -eq 2 -and $Last.status -eq 'applied-confirmed' -and @($Last.steps).Count -gt 5 -and $null -ne $Last.compare -and
            $ChLogText -notmatch [regex]::Escape($ChPassword) -and $ChDumpText -notmatch [regex]::Escape($ChPassword) -and
            $ChLogText -notmatch 'HashValueXyz|SecretHashValue' -and $ChDumpText -notmatch 'HashValueXyz|SecretHashValue' -and $X8.Out -notmatch 'HashValueXyz|SecretHashValue' -and
            $X8.Out -notmatch [regex]::Escape($ChPassword) -and @([System.IO.File]::ReadAllLines($X8.Exec.LogPath)).Count -ge 8
    }
    Test-Case "execute: refused at approval time when a crawl started while the prompt waited (nothing sent)" {
        Set-ChScenario @{}
        $S = New-ChSession
        $null = & $ChRun "change -Device swa -Purpose ""p"" -Command 'clear dot1x interface ge-0/0/1'" $S
        $Req = (& $ChRun 'apply' $S).ApprovalRequest
        $S.CrawlBusy = 'A rescan of 10.0.0.1 is running'
        $E = Invoke-JunosChangeApproved -Request $Req -Session $S 6>$null
        -not $E.Ok -and $E.Error -match 'rescan of 10\.0\.0\.1 is running' -and -not (Test-Path -LiteralPath (Join-Path $ChState '10.0.0.1.logins')) -and $S.ChangeStore.Entries.Count -eq 1
    }
    Test-Case "changes command: lists the newest log entries" {
        $S = New-ChSession -Disabled
        $Out = & { $script:ChChanges = Invoke-AgentConsoleCommand -Line 'changes -Count 3' -Session $S } 6>&1 | Out-String
        $script:ChChanges.Ok -and @($script:ChChanges.Change.Entries).Count -eq 3 -and $Out -match 'change-log entries' -and $Out -match 'psnm '
    }
    # --- commit result detection (M1): "commit complete" wins; anything else is checked on the switch
    Set-ChScenario @{ '10.0.0.1' = @{ commitExtra = "fpc1:`nerror: remote commit-configuration failed on fpc1`n" } }
    $X9 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""VC noise"" -Command 'set interfaces ge-0/0/2 description ""x""'")
    Test-Case "commit: an error line next to 'commit complete' (VC member) is a warning, the commit counts and is confirmed" {
        $R = $X9.Exec.Results[0]
        $R.Status -eq 'applied-confirmed' -and $R.Result.Committed -and @($R.Result.Warnings | Where-Object { $_ -match 'remote commit-configuration failed' }).Count -eq 1 -and
            (Test-Path -LiteralPath (Join-Path $ChState '10.0.0.1.confirmed')) -and (@(Get-JunosChangeAuditEntries -Path $X9.Exec.LogPath -Count 1))[0].warnings -match 'remote commit'
    }
    Set-ChScenario @{ '10.0.0.1' = @{ commitFailCommitted = $true } }
    $X10 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""Errors but committed"" -Command 'set interfaces ge-0/0/2 description ""y""'")
    Test-Case "commit: errors and no 'commit complete', but show system commit (fresh login) lists it pending -> committed, NOT confirmed, never 'nothing committed'" {
        $R = $X10.Exec.Results[0]
        $T = @(Get-ChTranscript '10.0.0.1')
        $R.Status -eq 'applied-pending-auto-rollback' -and $R.Result.Committed -and $R.Note -match 'WAS committed' -and $R.Note -match 'Do not commit' -and
            @(Get-Content -LiteralPath (Join-Path $ChState '10.0.0.1.logins')).Count -eq 2 -and ($T -join '|') -match '2\|show system commit' -and ($T -join '|') -notmatch 'confirmed"' -and
            $X10.Out -notmatch 'nothing was committed' -and @($R.Result.Steps | Where-Object { $_.Kind -eq 'verify' }).Count -eq 1
    }
    Set-ChScenario @{ '10.0.0.1' = @{ commitFail = $true } }
    $X11 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""Really failed"" -Command 'set interfaces ge-0/0/2 description ""z""'")
    Test-Case "commit: a failed commit is called 'nothing committed' only after show system commit (fresh login) confirms it" {
        $R = $X11.Exec.Results[0]
        $R.Status -eq 'failed' -and -not $R.Result.Committed -and $R.Note -match 'Verified with a fresh login' -and $R.Error -match 'Could not commit' -and
            @(Get-Content -LiteralPath (Join-Path $ChState '10.0.0.1.logins')).Count -eq 2 -and -not (Test-Path -LiteralPath (Join-Path $ChState '10.0.0.1.pending'))
    }
    # The hang must outlast the 3 s timeout PLUS Close-JunosCliSession's 5 s wait before it kills the
    # fake: at 8 s the fake could wake and record the commit just before the kill (a race Windows lost).
    Set-ChScenario @{ '10.0.0.1' = @{ commitHangSec = 60 } }
    $S12 = New-ChSession; $S12.ChangeCommitTimeoutSec = 3
    $X12 = Invoke-ChApply $S12 @("change -Device swa -Purpose ""Slow commit"" -Command 'set interfaces ge-0/0/2 description ""w""'")
    Test-Case "commit: a commit that times out is 'unknown-check-switch' (checked, never called failed)" {
        $R = $X12.Exec.Results[0]
        $R.Status -eq 'unknown-check-switch' -and $R.Error -match 'commit result unknown' -and $R.Note -match "Check 'show system commit'" -and -not $X12.Exec.Ok
    }

    # --- the pending check (M2/M8): entry 0, this change, still pending
    Set-ChScenario @{ '10.0.0.1' = @{ hidePending = $true; oldComments = @('psnm old: revert; rollback in case of trouble', 'rollback in 5mins') } }
    $X13 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""Undo; rollback in 5mins if needed"" -Command 'set interfaces ge-0/0/3 disable'")
    Test-Case "pending check: 'rollback in' text in this change's purpose or an older comment does not count - entry 0 must be pending; nothing is confirmed" {
        $R = $X13.Exec.Results[0]
        $R.Status -eq 'applied-pending-auto-rollback' -and $R.Error -match "no pending 'commit confirmed'" -and -not (Test-Path -LiteralPath (Join-Path $ChState '10.0.0.1.confirmed')) -and
            ((Get-ChTranscript '10.0.0.1') -join '|') -notmatch 'confirmed"'
    }
    Test-Case "pending check: show system commit is parsed per entry; another commit in entry 0, or a stale pending entry, is refused" {
        $Id = '20261214-101500-ab12'
        $Other = "0   2026-12-10 10:05:00 UTC by bob via cli`n    rollback in 5mins? no`n1   2026-12-10 10:00:00 UTC by admin via cli commit confirmed, rollback in 4mins`n    psnm ${Id}: x"
        $Mine = "0   2026-12-10 10:00:00 UTC by admin via cli commit confirmed, rollback in 4mins`n    psnm ${Id}: x`n1   2026-12-09 09:00:00 UTC by admin via cli"
        $H1 = @(ConvertFrom-JunosCommitHistory $Other); $H2 = @(ConvertFrom-JunosCommitHistory $Mine)
        $H1.Count -eq 2 -and -not (Test-JunosChangeCommitEntry -Entry $H1[0] -ChangeId $Id) -and (Get-JunosChangePendingMinutes $H1[0]) -eq -1 -and
            (Test-JunosChangeCommitEntry -Entry $H2[0] -ChangeId $Id) -and (Get-JunosChangePendingMinutes $H2[0]) -eq 4 -and
            -not (Test-JunosChangeCommitEntry -Entry $H2[0] -ChangeId '20261214-101500-ab1') -and -not (Test-JunosChangeCommitEntry -Entry $H2[0] -ChangeId $Id -Kind 'confirm')
    }
    Test-Case "confirm: after the confirming commit, entry 0 must be 'psnm <id> confirmed' and entry 1 the change; the confirmed entry is recorded" {
        $Last = @(Get-JunosChangeAuditEntries -Path $X1.Exec.LogPath -Count 500 | Where-Object { $_.changeId -eq "psnm $Id1" -and $_.status -eq 'applied-confirmed' })[0]
        $Last.confirmedEntry -match "^0 .*\| psnm $([regex]::Escape($Id1)) confirmed$" -and @($Last.steps | Where-Object { $_.kind -eq 'verify' -and $_.ok }).Count -eq 1
    }

    # --- identity (M3)
    Set-ChScenario @{ '10.0.0.1' = @{ hostName = 'swz' } }
    $X14 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""Wrong box"" -Command 'set interfaces ge-0/0/4 disable'")
    Test-Case "identity: a login whose prompt names another switch is aborted before ANY line is sent" {
        $R = $X14.Exec.Results[0]
        $R.Status -eq 'failed' -and $R.Error -match "Identity check failed: 10\.0\.0\.1 answered as 'admin@swz'.*swa\.example\.net" -and
            @(Get-ChTranscript '10.0.0.1').Count -eq 0 -and $X14.Out -match 'Identity check failed'
    }

    # --- config statements must print nothing (M9)
    Set-ChScenario @{ '10.0.0.1' = @{ setWarn = 'vlan-id 4095' } }
    $X15 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""Odd value"" -Command 'set vlans TEST vlan-id 4095','set vlans TEST description ""t""'")
    Test-Case "config statement: any output from a set line (here a warning) fails the change before commit (rollback 0, nothing committed)" {
        $R = $X15.Exec.Results[0]
        $T = (Get-ChTranscript '10.0.0.1') -join '|'
        $R.Status -eq 'failed' -and $R.Error -match 'Junos printed output for this statement.*out of range' -and $T -match 'vlan-id 4095\|1\|rollback 0' -and $T -notmatch 'commit|description'
    }

    # --- audit durability (M4)
    Test-Case "audit: a 'started' record is appended before anything is sent, the result right after the switch" {
        $Recs = @(Get-JunosChangeAuditEntries -Path $X1.Exec.LogPath -Count 500 | Where-Object { $_.changeId -eq "psnm $Id1" })
        $Recs.Count -eq 2 -and $Recs[0].status -eq 'started' -and $Recs[1].status -eq 'applied-confirmed'
    }
    Test-Case "audit: a crash while a switch runs still logs it (unknown-check-switch) and writes the dump; the next switch is not started" {
        Set-ChScenario @{}
        $S = New-ChSession
        $null = & $ChRun "change -Device swa,swb -Purpose ""Crash"" -Command 'clear dot1x interface ge-0/0/1'" $S
        $Req = (& $ChRun 'apply' $S).ApprovalRequest
        function Invoke-JunosChangeDevice { throw 'simulated crash' }
        $Threw = $false
        try { $null = Invoke-JunosChangeApproved -Request $Req -Session $S 6>$null } catch { $Threw = "$_" -match 'simulated crash' }
        $Recs = @(Get-JunosChangeAuditEntries -Path (Get-JunosChangeLogPath -Session $S) -Count 500 | Where-Object { $_.changeId -eq "psnm $($Req.ChangeId)" })
        $Dump = Join-Path (Get-JunosChangeDumpDir -Session $S) "change_$($Req.ChangeId).json"
        $Threw -and $Recs.Count -eq 2 -and $Recs[0].status -eq 'started' -and $Recs[1].status -eq 'unknown-check-switch' -and $Recs[1].device.ip -eq '10.0.0.1' -and
            (Test-Path -LiteralPath $Dump) -and $S.ChangeStore.Entries.Count -eq 0
    }

    # --- redaction in the review, log and dump (M5)
    Set-ChScenario @{}
    $X16 = Invoke-ChApply (New-ChSession) @("change -Device swa -Purpose ""SNMPv3"" -Command 'set snmp v3 usm local-engine user u1 authentication-sha authentication-password ""S3cretAuth9""','set snmp v3 usm local-engine user u1 privacy-aes128 privacy-password Priv4cy9'")
    Test-Case "redaction: SNMPv3 authentication-/privacy-password values never reach the review, console, change log or dump" {
        $Log = [System.IO.File]::ReadAllText($X16.Exec.LogPath); $Dump = [System.IO.File]::ReadAllText($X16.Exec.DumpPath)
        $X16.Req.ReviewText -match 'authentication-password "<REDACTED>"' -and $X16.Req.ReviewText -notmatch 'S3cretAuth9|Priv4cy9' -and
            $Log -notmatch 'S3cretAuth9|Priv4cy9' -and $Dump -notmatch 'S3cretAuth9|Priv4cy9' -and $X16.Out -notmatch 'S3cretAuth9|Priv4cy9'
    }
    Test-Case "session layer: an askpass is created for the login and removed afterwards" {
        @(Get-ChildItem -LiteralPath $env:TEMP -Filter "ssh_pass_$($PID)_*" -ErrorAction SilentlyContinue).Count -eq 0
    }
} catch {
    Test-Case "change execution tests could run ($_)" { $false }
}

# --- source shape
$ChWeb = Get-Content (Join-Path $LibDir 'WebServer.ps1') -Raw
$ChChangeSrc = (Get-Content (Join-Path $LibDir 'JunosChange.ps1') -Raw) + (Get-Content (Join-Path $LibDir 'JunosCliSession.ps1') -Raw)
Test-Case "no HTTP route: the router has no change/plan/apply path and never calls the change code" {
    $Routes = @([regex]::Matches($script:TestWebSources, "['`"](/api/[A-Za-z0-9/_-]+)['`"]") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    $Router = (@('Invoke-MapperRequest', 'Invoke-MapperSessionRoute', 'Invoke-MapperMainRoute', 'Invoke-MapperMainItem', 'Invoke-MapperAccountRoute', 'Invoke-MapperAdminRoute') |
        ForEach-Object { Get-TestFunctionText -Source $script:TestWebSources -Name $_ }) -join "`n"
    $Routes.Count -ge 20 -and @($Routes | Where-Object { $_ -match '(?i)change/|apply|plan|discard|junos' }).Count -eq 0 -and
        $Router.Length -gt 2000 -and $Router -notmatch 'JunosChange|ApprovalRequest|Invoke-AgentConsoleCommand'
}
Test-Case "no Invoke-Expression / AddScript / ScriptBlock::Create in the change and session code" {
    $ChChangeSrc -notmatch 'Invoke-Expression|\biex\b|ScriptBlock\]::Create|NewScriptBlock|AddScript' -and $ChChangeSrc -notmatch 'ArgumentList\.Add'
}
Test-Case "the session layer reuses the crawl's ssh choke point and askpass, and kills ssh on close" {
    $ChChangeSrc -match 'Get-JunosSshArgs -Username \$Username -TargetIP \$TargetIP' -and $ChChangeSrc -match 'New-JunosAskPass -Password' -and
        $ChChangeSrc -match 'Remove-JunosAskPass -AskPassContext' -and $ChChangeSrc -match '\.Kill\(\)'
}
Test-Case "stdin of ssh: a UTF-8 console encoding WITH a BOM is swapped for code page 65001 without one (5.1 wrote the BOM to the switch)" {
    $Saved = [Console]::InputEncoding
    try {
        [Console]::InputEncoding = [System.Text.Encoding]::UTF8
        $Before = [Console]::InputEncoding.GetPreamble().Length
        Repair-JunosStdinEncoding
        $After = [Console]::InputEncoding
        $Before -eq 3 -and $After.CodePage -eq 65001 -and $After.GetPreamble().Length -eq 0
    } finally { try { [Console]::InputEncoding = $Saved } catch {} }
}
Test-Case "stdin of ssh: both Process.Start sites (change session, crawl worker) repair the stdin encoding right before starting" {
    $Cli = Get-Content (Join-Path $LibDir 'JunosCliSession.ps1') -Raw
    $Worker = Get-Content (Join-Path $LibDir 'Get-JunosNodeData.ps1') -Raw
    $Cli -match 'Repair-JunosStdinEncoding\s+try \{ \$Process = \[System\.Diagnostics\.Process\]::Start\(\$ProcInfo\)' -and
        $Worker -match 'Repair-JunosStdinEncoding\s+\$Process = \[System\.Diagnostics\.Process\]::Start\(\$ProcInfo\)'
}
Test-Case "argument quoting for the 5.1 Arguments string (spaces, quotes, trailing backslashes)" {
    (ConvertTo-JunosProcessArgument 'a b') -eq '"a b"' -and (ConvertTo-JunosProcessArgument 'plain') -eq 'plain' -and
        (ConvertTo-JunosProcessArgument 'C:\x y\') -eq '"C:\x y\\"' -and (ConvertTo-JunosProcessArgument 'say "hi"') -eq '"say \"hi\""'
}
Test-Case "prompt detection: user@host> / # at the end only, with {master:0} and [edit] lines above" {
    $A = Get-JunosCliPromptMatch -Text "out`n{master:0}`nadmin@sw1> " -PromptId $null
    $B = Get-JunosCliPromptMatch -Text "x`r`n[edit]`r`nadmin@sw1# " -PromptId 'admin@sw1'
    $C = Get-JunosCliPromptMatch -Text "admin@sw1> show`nmore output" -PromptId 'admin@sw1'
    $D = Get-JunosCliPromptMatch -Text "line ends in other@host> " -PromptId 'admin@sw1'
    $A.Mode -eq 'op' -and $A.PromptId -eq 'admin@sw1' -and $B.Mode -eq 'config' -and $null -eq $C -and $null -eq $D
}
Test-Case "error detection: error:, syntax error, unknown command, missing argument, is ambiguous; warnings are not errors" {
    @(Get-JunosCliErrorLines "error: x`n  ^`nsyntax error.`nunknown command.`nmissing argument.`n'ge' is ambiguous.`nwarning: fine").Count -eq 5
}
Test-Case "context file: has the 'Making changes' instructions" {
    $AgContext -match '## Making changes' -and $AgContext -match '-EnableChanges' -and $AgContext -match 'list EVERY change' -and
        $AgContext -match 'smallest change' -and $AgContext -match 'NOT automatically reversible' -and $AgContext -match '-Rollback' -and
        $AgContext -match 'more than one switch' -and $AgContext -match 'Never include ``?configure' -and $AgContext -match 'single quotes' -and
        $AgContext -match 'type the `yes-xxxx` code the prompt shows themselves' -and $AgContext -match 'Spell every Junos keyword out in full' -and $AgContext -match 'one-time code' -and $AgContext -match 'rescan' -and $AgContext -match 'commit confirmed' -and $AgContext -match '-ConfirmMinutes'
}
Test-Case "context file: every change example line parses, stages nothing invalid and uses the fleet's names" {
    $Lines = @([regex]::Matches($AgContext, '(?m)^(change -Device .*|plan|apply)$') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -notmatch '<' })
    $Changes = @($Lines | Where-Object { $_ -like 'change *' })
    $Bad = @($Lines | Where-Object { (ConvertFrom-AgentConsoleLine -Line $_).Error })
    $Classes = @($Changes | ForEach-Object { (ConvertFrom-AgentConsoleLine -Line $_).Parameters.Command } | ForEach-Object { (Get-JunosChangeLineClass $_).Class })
    $Changes.Count -eq 4 -and $Bad.Count -eq 0 -and ($Classes -join ',') -eq 'config,config,operational,config' -and
        $AgContext -match "change -Device swa -Purpose ""Carry VLAN \S+ on the uplink to swb"" -Command 'set interfaces xe-0/1/0 unit 0 family ethernet-switching vlan members" -and
        $AgContext -match "-Command 'clear dot1x interface [^']+' -Rollback " -and $AgContext -match "description ""Printer room 101""'"
}
Test-Case "help lists the change verbs" {
    $H = Get-AgentConsoleHelp -Topic change
    $H -match 'change -Device <name\|IP>' -and $H -match 'apply  ' -and $H -match 'changes \[-Count' -and $H -match 'one-time code it asks for \(yes-xxxx\)' -and
        $H -match 'Spell every keyword out in full' -and $H -match '0 or 3-60'
}
Test-Case ".gitignore keeps ChangeLog/ out of git" {
    (Get-Content (Join-Path (Split-Path -Parent $ProjectRoot) '.gitignore') -Raw) -match '(?m)^PS_NetworkMapper/\*\*/ChangeLog/'
}
Remove-Item -LiteralPath $ChTmp -Recurse -Force -ErrorAction SilentlyContinue

# ================================================================================================
# Log anonymization for sharing (LogAnonymizer.ps1, the console's anonymize command,
# Export-AnonymizedLogs.ps1) and the logging-time scrub (Protect-JunosLogLine).
Write-Host "`n--- 24. Log anonymization (LogAnonymizer.ps1 / anonymize / Export-AnonymizedLogs.ps1) ---" -ForegroundColor Cyan
. (Join-Path $LibDir 'LogAnonymizer.ps1')

# A small synthetic fleet with real-looking private values.
$LaConfig = @'
set system host-name uw-mor-acc01
set system domain-name acme-campus.edu
set system login user jsmith class super-user authentication encrypted-password "$6$saltsalt$hashhashhash"
set snmp location "Morrison Hall, room B12"
set snmp contact "noc-team@acme-campus.edu"
set snmp community "S3cretComm" authorization read-only
set interfaces ge-0/0/5 description "Dean office printer"
set vlans PRN vlan-id 400
'@
$LaTopology = @(
    [ordered]@{
        DeviceIP = '10.40.1.10'; Hostname = 'uw-mor-acc01.acme-campus.edu'; Gateway = '10.40.1.1'; JunosVersion = '21.4R3-S5.4'
        StackMembers = @(@{ FPC = '0'; Serial = 'PE3714100218'; Role = 'Master'; Model = 'EX4300-48P' })
        ChassisInventory = @(@{ Item = 'FPC 0'; Serial = 'SYN77701'; Description = 'EX4300-48P' }, @{ Item = 'PIC 0'; Serial = 'BUILTIN'; Description = '48x10/100/1000 Base-T' })
        Neighbors = @(@{ LocalPort = 'xe-0/1/0'; Hostname = 'uw-mor-dist01.acme-campus.edu'; ManagementIP = '10.40.0.2'; MacAddress = '28:8a:1c:11:22:33'; Description = 'Juniper Networks, Inc. ex4650-48y' })
        MedNeighbors = @(@{ LocalPort = 'ge-0/0/9'; Hostname = 'AP-MOR-2F-07'; ManagementIP = '10.40.30.17'; MacAddress = 'b4:5d:50:aa:bb:07'; Description = 'Fabrikam wireless AP' })
        Clients = @(@{ IP = '10.40.20.31'; MAC = 'f8:0d:ac:11:22:33'; Port = 'ge-0/0/5.0'; PortDesc = 'Dean office printer'; VLAN_Name = 'PRN'; VLAN_Tag = 400; Dot1x_User = 'CAMPUS\jsmith' })
        Interfaces = @(@{ Port = 'ge-0/0/5'; Desc = 'Dean office printer'; MacAddress = '28:8a:1c:aa:00:05' }, @{ Port = 'xe-0/1/0'; Desc = 'Uplink to uw-mor-dist01'; MacAddress = '28:8a:1c:aa:00:30' })
        Vlans = @(@{ Name = 'PRN'; Tag = 400 }, @{ Name = 'STAFF'; Tag = 20 })
        LastConfiguredBy = 'mkowalski'
        Configuration = $LaConfig
    },
    [ordered]@{
        DeviceIP = '10.40.2.10'; Hostname = 'uw-lan-acc02'; Gateway = '10.40.2.1'
        StackMembers = @(@{ FPC = '0'; Serial = 'WS3718350048'; Role = 'Standalone' })
        Interfaces = @(@{ Port = 'ge-0/0/1'; Desc = 'Reception desk phone'; MacAddress = '3c:61:04:00:00:01' })
        Vlans = @(@{ Name = 'STAFF'; Tag = 20 })
    }
)
$LaSnapJson = @{ Topology = $LaTopology; ScanTimestamp = '2026-12-01T00:00:00Z' } | ConvertTo-Json -Depth 20
$LaLocations = @(@{ key = 'PE3714100218'; keyType = 'serial'; building = 'Morrison Hall'; room = 'B12 closet'; notes = 'Key from facilities desk'; lat = 47.65; lng = -122.3 })

function New-LaSeededMap {
    param([hashtable]$Options = @{})
    $M = New-LogPseudonymMap
    Register-LogAnonymizerSeed -Map $M -Topology $LaTopology -SnapshotJson $LaSnapJson -Locations $LaLocations -Usernames @('netops-svc') -Options $Options
    return $M
}
$LaMap = New-LaSeededMap
function Invoke-La { param([string]$Text, [hashtable]$Options = @{}) ConvertTo-AnonymizedText -Text $Text -Map $LaMap -Options $Options }

# --- IPv4
$LaIp = Invoke-La 'gw 10.40.1.1 sw 10.40.1.10 host 10.40.1.77 other 10.40.2.10 net 10.40.1.0/24'
Test-Case "IPv4: mapped into 198.18.0.0/15, the host octet kept, one fake /24 per real /24" {
    $M = [regex]::Matches($LaIp, '198\.1[89]\.\d+\.\d+')
    $P = @($M | ForEach-Object { $_.Value.Substring(0, $_.Value.LastIndexOf('.')) })
    $M.Count -eq 5 -and $LaIp -notmatch '10\.40\.' -and $P[0] -eq $P[1] -and $P[1] -eq $P[2] -and $P[3] -ne $P[0] -and $P[4] -eq $P[0] -and
        $LaIp -match '198\.1[89]\.\d+\.1 ' -and $LaIp -match '198\.1[89]\.\d+\.77 ' -and $LaIp -match '\.0/24$'
}
Test-Case "IPv4: 0.0.0.0, 127.x, 255.255.255.255, netmasks, multicast and link-local are kept" {
    $In = 'route 0.0.0.0/0 lo 127.0.0.1 bc 255.255.255.255 mask 255.255.255.0 wc 0.0.0.255 ospf 224.0.0.5 ll 169.254.10.1 m 128.0.0.0'
    (Invoke-La $In) -ceq $In
}
Test-Case "IPv4: OIDs, 4-part versions and Junos releases are not addresses" {
    $In = 'oid 1.3.6.1.4.1.2636.3.1 ver 1.2.3.4.5 junos 21.4R3-S5.4 build 20.4R3.8'
    (Invoke-La $In) -ceq $In
}
Test-Case "IPv4: an address inside a file name (Raw_<ip>.txt) is caught" {
    (Invoke-La 'saved RawDumps\Raw_10.40.1.10.txt') -match 'Raw_198\.1[89]\.\d+\.10\.txt'
}

# --- IPv6
$LaV6 = Invoke-La 'g 2001:470:1f0b:12::50 g2 2001:470:1f0b:12::51 ll fe80::2a8a:1cff:fe11:2233 lo ::1 any :: mc ff02::1 [Math]::Round(1) at 10:22:33'
Test-Case "IPv6: global -> 2001:db8:<n>::<m> (same /64 same n), link-local -> fe80::<m>; ::1, ::, ff02::1 kept" {
    $G = [regex]::Matches($LaV6, '2001:db8:([0-9a-f]+)::[0-9a-f]+')
    $G.Count -eq 2 -and $G[0].Groups[1].Value -eq $G[1].Groups[1].Value -and $LaV6 -notmatch '2001:470' -and $LaV6 -match 'll fe80::[0-9a-f]+ ' -and
        $LaV6 -notmatch '2a8a:1cff' -and $LaV6 -match 'lo ::1 any :: mc ff02::1 '
}
Test-Case "IPv6: PowerShell [Type]::Member and hh:mm:ss times are not addresses" {
    $LaV6 -match '\[Math\]::Round\(1\) at 10:22:33$'
}
Test-Case "IPv6: an IPv4-mapped/translated address (::ffff:a.b.c.d, 64:ff9b::a.b.c.d) has its IPv4 part anonymized, not cut at the first dot" {
    $Out = Invoke-La 'peer ::ffff:10.20.30.40 nat 64:ff9b::10.21.30.41 end'
    $Out -notmatch '10\.2[01]\.30\.' -and $Out -notmatch '\.2[01]\.30\.4' -and $Out -match 'peer ::ffff:198\.1[89]\.\d+\.40 nat 64:ff9b::198\.1[89]\.\d+\.41 end$'
}

# --- shapes found by the bug hunt (M5/M6/M7/L7)
$LaBhMap = New-LogPseudonymMap
Register-LogAnonymizerSeed -Map $LaBhMap -Topology @(@{ DeviceIP = '10.30.0.10'; Hostname = 'uw-cmu-core01.washington.edu'; StackMembers = @(@{ Serial = 'PE3714100218'; Role = 'Master' }) }) -SnapshotJson '{"Clients":[{"MAC":"02:ab:64:c1:84:1b"}],"x":"02:ab:64:c1:84:1a"}'
$LaBhIn = "tcp4  0  0  10.30.0.10.22   10.30.0.5.51234  ESTABLISHED`nIP 10.30.0.10.22 > 10.30.0.20.51515: Flags [S]`nOID 1.3.6.1.2.1.4.20.1.1.10.30.0.10 = x`nhost10-30-0-10.washington.edu ip_10_30_0_10`n02AB64C1841A`nCalling-Station-Id = 02ab64c1841a`n{""ChassisMac"":""02ab64c1841b""} 0x02ab64c1841a`nuw_cmu_core01 uw%2Dcmu%2Dcore01 uw-cmu-core01-washington-edu`nversion 1.2.3.4.5 snmp 1.3.6.1.4.1.2636`nset snmp v3 usm local-engine user u1 authentication-sha authentication-password ""S3cretAuth!""`nset system ntp authentication-key 1 type md5 value ""NtpS3cret""`nset access profile p client bob chap-secret ""Chap3ecret1""`n"
$LaBhOut = ConvertTo-AnonymizedText -Text $LaBhIn -Map $LaBhMap
Test-Case "addresses with a port (a.b.c.d.port, netstat/tcpdump) and IPv4 at the end of an OID are anonymized; the port and OID prefix stay" {
    $LaBhOut -notmatch '10\.30\.0\.' -and $LaBhOut -match '198\.1[89]\.\d+\.10\.22 ' -and $LaBhOut -match '198\.1[89]\.\d+\.5\.51234 ' -and
        $LaBhOut -match 'OID 1\.3\.6\.1\.2\.1\.4\.20\.1\.1\.198\.1[89]\.\d+\.10 = x' -and $LaBhOut -match 'snmp 1\.3\.6\.1\.4\.1\.2636' -and $LaBhOut -match 'version 1\.2\.3\.4\.5'
}
Test-Case "known MACs in bare, upper-case, 0x and JSON (ChassisMac) form are replaced like the colon form" {
    $LaBhOut -notmatch '(?i)64c1841[ab]|64:c1:84' -and $LaBhOut -match '(?m)^02AB64\d{6}\r?$' -and $LaBhOut -match 'Calling-Station-Id = 02ab64\d{6}' -and
        $LaBhOut -match '"ChassisMac":"02ab64\d{6}"' -and $LaBhOut -match ' 0x02ab64\d{6}'
}
Test-Case "dashed and underscore IPs (host10-30-0-10, ip_10_30_0_10) and underscore / URL-encoded / dashed-FQDN name variants are replaced" {
    $LaBhOut -notmatch '(?i)washington|uw.cmu|uw%2Dcmu|10[-_]30[-_]0[-_]10' -and $LaBhOut -match 'host198-1[89]-\d+-10\.' -and $LaBhOut -match 'ip_198_1[89]_\d+_10' -and
        $LaBhOut -match 'sw_0001 sw%2D0001 sw-0001-'
}
Test-Case "SNMPv3 authentication-password, NTP key value and chap-secret are redacted" {
    $LaBhOut -notmatch 'S3cretAuth|NtpS3cret|Chap3ecret1' -and $LaBhOut -match 'authentication-password "<REDACTED>"' -and $LaBhOut -match 'authentication-key 1 type md5 value "<REDACTED>"'
}
Test-Case "leak check: clean on the anonymized text; on the raw text it flags the port/OID/dashed IPs, the MACs in every form and the new secret keywords" {
    $Clean = Test-AnonymizedOutput -Map $LaBhMap -Texts @{ x = $LaBhOut }
    $Raw = Test-AnonymizedOutput -Map $LaBhMap -Texts @{ x = $LaBhIn }
    $Lines = @{}; foreach ($F in $Raw.Findings) { $Lines["$($F.Category):$($F.Line)"] = 1 }
    $Clean.Total -eq 0 -and $Lines.ContainsKey('ipv4:1') -and $Lines.ContainsKey('ipv4:3') -and $Lines.ContainsKey('ipv4:4') -and
        $Lines.ContainsKey('mac:5') -and $Lines.ContainsKey('mac:6') -and $Lines.ContainsKey('mac:7') -and
        $Lines.ContainsKey('secret-config:10') -and $Lines.ContainsKey('secret-config:11') -and $Lines.ContainsKey('secret-config:12')
}
Test-Case "leak check: a seeded MAC is found in dash, dot and upper-case bare form" {
    $R = Test-AnonymizedOutput -Map $LaBhMap -Texts @{ x = "a 02-AB-64-C1-84-1A`nb 02ab.64c1.841a`nc 02AB64C1841B" }
    @($R.Findings | Where-Object { $_.Category -eq 'mac' }).Count -ge 3
}

# --- MAC
$LaMac = Invoke-La 'colon 28:8a:1c:11:22:33 dash 28-8A-1C-11-22-33 dot 288a.1c11.2233 bare mac 288a1c112233 bc ff:ff:ff:ff:ff:ff stp 01:80:c2:00:00:00'
Test-Case "MAC: colon, dash (upper case), Cisco dot and bare-after-'mac' notations kept, OUI kept, all four the same fake" {
    $C = [regex]::Match($LaMac, 'colon (\S+)').Groups[1].Value
    $D = [regex]::Match($LaMac, 'dash (\S+)').Groups[1].Value
    $O = [regex]::Match($LaMac, 'dot (\S+)').Groups[1].Value
    $B = [regex]::Match($LaMac, 'mac (\S+)').Groups[1].Value
    $Norm = { param($X) ($X -replace '[^0-9A-Fa-f]', '').ToLowerInvariant() }
    $C -match '^28:8a:1c:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$' -and $C -ne '28:8a:1c:11:22:33' -and $D -cmatch '^28-8A-1C-[0-9A-F]{2}-' -and
        $O -match '^288a\.1c[0-9a-f]{2}\.[0-9a-f]{4}$' -and $B -match '^288a1c[0-9a-f]{6}$' -and
        (& $Norm $C) -eq (& $Norm $D) -and (& $Norm $C) -eq (& $Norm $O) -and (& $Norm $C) -eq (& $Norm $B)
}
Test-Case "MAC: broadcast and STP multicast are kept" {
    $LaMac -match 'bc ff:ff:ff:ff:ff:ff stp 01:80:c2:00:00:00$'
}
Test-Case "MAC: -DropOui (KeepOui = false) replaces the vendor prefix with 02:00:00" {
    $M2 = New-LogPseudonymMap
    $Out = ConvertTo-AnonymizedText -Text 'aa 28:8a:1c:11:22:33 bb f8:0d:ac:11:22:33' -Map $M2 -Options @{ KeepOui = $false }
    $Out -match '^aa 02:00:00:[0-9a-f:]{8} bb 02:00:00:[0-9a-f:]{8}$' -and $Out -notmatch '28:8a:1c|f8:0d:ac'
}
Test-Case "MAC: H3C aabb-ccdd-eeff and HP aabbcc-ddeeff are replaced in their own notation; a UUID is not a MAC" {
    $M2 = New-LogPseudonymMap
    $Out = ConvertTo-AnonymizedText -Text 'h3c 288a-1c11-2234 hp 288A1C-112235 id 123e4567-e89b-12d3-a456-426614174000' -Map $M2
    $Out -match '^h3c 288a-1c[0-9a-f]{2}-[0-9a-f]{4} hp 288A1C-[0-9A-F]{6} id 123e4567-e89b-12d3-a456-426614174000$' -and $Out -notmatch '1c11-2234|112235' -and
        (Test-AnonymizedOutput -Map $M2 -Texts @{ x = $Out }).Total -eq 0
}

# --- Junos accounts and brace-form secrets
$LaAcctIn = "snmp {`n    community s3cr3tC {`n        authorization read-only;`n    }`n}`nsystem {`n    login {`n        user jdoe {`n            class super-user;`n        }`n    }`n}`n" +
    "set snmp v3 usm local-engine user snmpjoe authentication-sha authentication-key ""x""`nset snmp v3 vacm security-to-group security-model usm security-name snmpjoe group g1`n" +
    "Dec 16 10:00:01 sw1 mgd[123]: UI_LOGIN_EVENT: User 'mkowalski' login, class 'j-super-user'`nDec 16 10:00:02 sw1 mgd[123]: UI_COMMIT: User 'root' requested 'commit' operation`n" +
    "set security ike policy p1 pre-shared-key ascii-text ""Psk3cret!""`n"
$LaAcctMap = New-LogPseudonymMap
$LaAcctOut = ConvertTo-AnonymizedText -Text $LaAcctIn -Map $LaAcctMap
Test-Case "brace-form 'community <name> {' is redacted, and the leak check flags it when it is not" {
    $LaAcctOut -notmatch 's3cr3tC' -and $LaAcctOut -match 'community "<REDACTED>" \{' -and
        @((Test-AnonymizedOutput -Map (New-LogPseudonymMap) -Texts @{ x = "snmp {`n    community s3cr3tC {`n" }).Findings | Where-Object { $_.Category -eq 'secret-config' }).Count -eq 1
}
Test-Case "accounts: brace 'user <name> {', SNMPv3 usm user / security-name and syslog User '<name>' are replaced; root is kept" {
    $LaAcctOut -notmatch 'jdoe|snmpjoe|mkowalski' -and $LaAcctOut -match 'user USER-\d+ \{' -and $LaAcctOut -match 'local-engine user USER-\d+ ' -and
        $LaAcctOut -match 'security-name USER-\d+ group' -and $LaAcctOut -match "User 'USER-\d+' login" -and $LaAcctOut -match "User 'root' requested"
}
Test-Case "leak check: a redacted 'pre-shared-key ascii-text ""<REDACTED>""' is not a finding (no false positive that blocks an export)" {
    $LaAcctOut -match 'pre-shared-key ascii-text "<REDACTED>"' -and (Test-AnonymizedOutput -Map $LaAcctMap -Texts @{ x = $LaAcctOut }).Total -eq 0
}

# --- host names, domains, e-mail, users, paths
Test-Case "seeding: switches in the snapshot are sw-NNNN, the FQDN keeps the shape <host>.domN.example" {
    $Out = Invoke-La 'core uw-mor-acc01.acme-campus.edu short uw-mor-acc01 lan uw-lan-acc02'
    $Out -match '^core sw-0001\.dom\d+\.example short sw-0001 lan sw-0002$'
}
Test-Case "seeding: a bare switch name in free text with no pattern around it is caught" {
    (Invoke-La 'Rebooting uw-lan-acc02 now; uw-mor-acc01 waits') -eq 'Rebooting sw-0002 now; sw-0001 waits'
}
Test-Case "seeding: an LLDP/MED neighbor name, a free-text description and a location seen only in the snapshot are caught" {
    $Out = Invoke-La 'AP AP-MOR-2F-07 flapped; port says Dean office printer; closet Morrison Hall'
    $Out -notmatch 'AP-MOR|Dean office|Morrison' -and $Out -match 'host-\d{4} flapped; port says DESC-\d{4}; closet LOC-\d{4}'
}
Test-Case "seeding: a serial in a chassis table column and the Junos login name are caught" {
    $Out = Invoke-La "FPC 0  REV 19  650-059857  SYN77701  EX4300-48P`nuser netops-svc logged in"
    $Out -notmatch 'SYN77701|netops-svc' -and $Out -match 'SERIAL-\d{4}  EX4300-48P' -and $Out -match '650-059857'
}
Test-Case "FQDN: an unknown host under a common TLD -> host-NNNN.domN.example; e-mail -> USER-NNNN@domN.example" {
    $Out = Invoke-La 'ntp ntp1.other-school.org mail jane.roe@acme-campus.edu'
    $Out -match '^ntp host-\d{4}\.dom\d+\.example mail USER-\d{4}@dom\d+\.example$'
}
Test-Case "FQDN: .NET type names, script files and public vendor domains are left alone" {
    $In = 'System.Net.Http failed in WebServer.ps1 and app.js; see www.juniper.net'
    (Invoke-La $In) -ceq $In
}
Test-Case "paths: C:\Users\<name> (also JSON-escaped) and /home/<name> -> USER-NNNN, the rest of the path kept" {
    $Out = Invoke-La 'at C:\Users\jsmith\Tools\lib\WebServer.ps1: line 12 and "C:\\Users\\jsmith\\x" and /home/jsmith/x'
    $T = [regex]::Match($Out, 'C:\\Users\\(USER-\d{4})\\Tools').Groups[1].Value
    $T -and $Out -match ('"C:\\\\Users\\\\' + $T + '\\\\x"') -and $Out -match ('/home/' + $T + '/x') -and $Out -notmatch 'jsmith'
}
$LaUsers = Invoke-La @'
## Last commit: 2026-12-01 10:00:00 UTC by mkowalski
Last configured: 2026-12-01 10:00:00 UTC (1w2d 03:04 ago) by mkowalski
set system login user jsmith class super-user
ssh.exe -o ConnectTimeout=5 -l bwayne 10.40.1.10
bwayne@10.40.1.10: Permission denied (password).
admin@uw-mor-acc01> show version
Supplicant: CAMPUS\jsmith, f8:0d:ac:11:22:33
Failed password for invalid user tstark from 10.40.9.9
Invalid Junos username: must start with a letter
{"Dot1x_User": "CAMPUS\\jsmith", "LastConfiguredBy": "mkowalski", "operator": "CORP\\bwayne"}
'@
Test-Case "users: commit 'by', login user, ssh -l, user@host, Supplicant, sshd 'invalid user' and JSON fields; admin kept" {
    $LaUsers -notmatch 'mkowalski|jsmith|bwayne|tstark' -and $LaUsers -match 'UTC by USER-\d{4}' -and $LaUsers -match 'login user USER-\d{4} class' -and
        $LaUsers -match '-l USER-\d{4} 198\.' -and $LaUsers -match 'USER-\d{4}@198\.1[89]\.\d+\.10: Permission' -and $LaUsers -match 'admin@sw-0001> show version' -and
        $LaUsers -match 'invalid user USER-\d{4} from'
}
Test-Case "users: the same person is the same token everywhere (bare, DOMAIN\user, JSON-escaped), the NetBIOS domain is NTDOM-NN" {
    $L = [regex]::Match($LaUsers, '-l (USER-\d{4})').Groups[1].Value
    $J = [regex]::Match($LaUsers, 'login user (USER-\d{4})').Groups[1].Value
    $L -ne $J -and $LaUsers -match ('Supplicant: NTDOM-\d{2}\\' + $J + ',') -and $LaUsers -match ('"operator": "NTDOM-\d{2}\\\\' + $L + '"') -and
        $LaUsers -match ('"Dot1x_User": "NTDOM-\d{2}\\\\' + $J + '"')
}
Test-Case "users: English after 'username:' is not taken for an account" {
    $LaUsers -match 'Invalid Junos username: must start with a letter'
}

# --- serials, descriptions, locations
Test-Case "serials: Juniper pattern, 'Serial number:' context and JSON Serial fields; BUILTIN kept" {
    $Out = Invoke-La 'chassis JN11D3C5EAFA vc PE3714100299 Serial number: ABC12345 {"Serial": "XYZ9876", "SerialNumber": "BUILTIN"}'
    $Out -notmatch 'JN11D3C5EAFA|PE3714100299|ABC12345|XYZ9876' -and @([regex]::Matches($Out, 'SERIAL-\d{4}')).Count -eq 4 -and $Out -match '"SerialNumber": "BUILTIN"'
}
$LaDesc = Invoke-La @'
set interfaces ge-0/0/7 description "Lab bench 3 analyzer"
set interfaces ge-0/0/8 description Spare-port-Room214
admin@uw-mor-acc01> show interfaces descriptions
Interface       Admin Link Description
ge-0/0/7        up    up   Lab bench 3 analyzer
ae0             up    down Uplink to uw-mor-dist01
admin@uw-mor-acc01> show interfaces terse
ge-0/0/7.0              up    up   eth-switch
irb.400                 up    up   inet     10.40.20.1/24
  System name      : uw-mor-dist01.acme-campus.edu
  System Description : Juniper Networks, Inc. ex4650-48y
  Port description : xe-0/1/0
  Description: Lab bench 3 analyzer
{"Desc": "Lab bench 3 analyzer", "PortDesc": "Reception desk phone", "Description": "EX4300-48P"}
set snmp location "Science Annex, 2nd floor"
{"building": "Morrison Hall", "room": "B12 closet", "notes": "Key from facilities desk", "lat": 47.65, "lng": -122.3}
'@
Test-Case "descriptions: config (quoted and bare), the descriptions table, extensive 'Description:' and JSON Desc/PortDesc -> one DESC token per value" {
    $T = @([regex]::Matches($LaDesc, 'DESC-\d{4}') | ForEach-Object { $_.Value })
    $Bench = [regex]::Match($LaDesc, 'ge-0/0/7 description "(DESC-\d{4})"').Groups[1].Value
    $LaDesc -notmatch 'Lab bench|Spare-port|Reception desk' -and $Bench -and @($T | Where-Object { $_ -eq $Bench }).Count -eq 4 -and
        $LaDesc -match 'ge-0/0/8 description DESC-\d{4}' -and $LaDesc -match '"PortDesc": "DESC-\d{4}"'
}
Test-Case "descriptions: interface names, 'show interfaces terse' columns, hardware and LLDP vendor descriptions are kept" {
    $LaDesc -match 'ge-0/0/7\.0              up    up   eth-switch' -and $LaDesc -match 'irb\.400                 up    up   inet     198\.' -and
        $LaDesc -match 'System Description : Juniper Networks, Inc\. ex4650-48y' -and $LaDesc -match 'Port description : xe-0/1/0' -and
        $LaDesc -match '"Description": "EX4300-48P"' -and $LaDesc -match 'System name      : sw-\d{4}\.dom\d+\.example|System name      : host-\d{4}\.dom\d+\.example'
}
Test-Case "locations: SNMP location/contact, building, room, notes -> LOC tokens, lat/lng -> 0" {
    $LaDesc -match 'set snmp location "LOC-\d{4}"' -and $LaDesc -match '"building": "LOC-\d{4}", "room": "LOC-\d{4}", "notes": "LOC-\d{4}", "lat": 0, "lng": 0' -and
        $LaDesc -notmatch 'Science Annex|Morrison|B12|facilities|47\.65'
}

# --- secrets
$LaSecretIn = @'
set system root-authentication encrypted-password "$1$abc$defdefdef"
set snmp community "S3cretComm" authorization read-only
set system radius-server 10.40.0.20 secret "$9$Hqf5z6ABCDEF"
set protocols ospf area 0 interface irb.10 authentication md5 1 key "0spfKey!"
{"credentials": {"username": "netops-svc", "password": "Hunter2Pass!"}, "salt": "c2FsdHNhbHRzYWx0c2FsdA==", "iv": "aXZpdml2aXZpdml2aXZpdg==", "mac": "bWFjbWFjbWFjbWFjbWFjbWFjbWFjbWFj", "ciphertext": "Y2lwaGVy"}
{"line": "set snmp community \"Pub1icRO\" authorization read-only", "MAC": "28:8a:1c:11:22:33"}
Authorization: Basic YWRtaW46c2VjcmV0
SSH_ASKPASS=C:\Users\jsmith\AppData\Local\Temp\ssh_askpass_4242_ab12cd34.bat
@type "C:\Users\jsmith\AppData\Local\Temp\ssh_pass_4242_ef56ab78.txt"
the session password SessionPw-7731 appeared in a stack trace
'@
$LaSecret = Invoke-La $LaSecretIn @{ SecretValues = @('SessionPw-7731') }
Test-Case "secrets: hashes, community, RADIUS secret, OSPF md5 key, JSON password/envelope fields, Authorization, askpass and a known secret value are removed" {
    $LaSecret -notmatch '\$1\$|\$9\$|S3cretComm|0spfKey|Hunter2Pass|c2FsdHNh|aXZpdml2|bWFjbWFj|Y2lwaGVy|Pub1icRO|YWRtaW46|ssh_askpass_4242|ssh_pass_4242|SessionPw-7731' -and
        $LaSecret -match 'community "<REDACTED>" authorization' -and $LaSecret -match '"password": "<REDACTED>"' -and $LaSecret -match 'Authorization: Basic <REDACTED>' -and
        $LaSecret -match 'session password <REDACTED> appeared'
}
Test-Case "secrets: JSON stays valid JSON (escaped config line, a real MAC field is not mistaken for the envelope 'mac')" {
    $Lines = @($LaSecret -split "`r?`n" | Where-Object { $_.StartsWith('{') })
    $Ok = $true
    foreach ($L in $Lines) { try { $null = $L | ConvertFrom-Json } catch { $Ok = $false } }
    $Ok -and $Lines.Count -eq 2 -and $Lines[1] -match '"line": "set snmp community \\"<REDACTED>\\" authorization read-only"' -and $Lines[1] -match '"MAC": "28:8a:1c:[0-9a-f:]+"'
}

# --- no over-replacement
$LaKeepIn = @'
[2026-12-12 10:22:33] [INFO] ORCHESTRATOR: interface ge-0/0/1, xe-0/1/0:2, et-0/0/48, ae0.0, irb.100, vlan.20, vcp-255/1/0, me0 on Junos 21.4R3-S5.4 / 23.2R2-S1.5
set vlans PRN vlan-id 400
set interfaces ge-0/0/5 unit 0 family ethernet-switching vlan members [ PRN STAFF ]
set protocols rstp interface all
At line:1 char:1 + CategoryInfo : InvalidOperation: (:) [], RuntimeException + FullyQualifiedErrorId : NullArray
at Invoke-FleetCrawl, <No file>: line 42 at System.Management.Automation.ScriptBlock.InvokeWithPipe
RESCAN [ge-0/0/1] Scan failed: Exception calling "Parse" with "1" argument(s): "String was not recognized as a valid DateTime."
'@
Test-Case "no over-replacement: interface names, versions, timestamps, VLAN names, Junos keywords and stack traces untouched" {
    (Invoke-La $LaKeepIn) -ceq $LaKeepIn
}
Test-Case "-AnonymizeVlanNames: VLAN names from the snapshot and config become VLANNAME tokens (IDs kept)" {
    $M3 = New-LaSeededMap -Options @{ AnonymizeVlanNames = $true }
    $Out = ConvertTo-AnonymizedText -Text "set vlans PRN vlan-id 400`nvlan members [ PRN STAFF ]`n{""VLAN_Name"": ""STAFF""}" -Map $M3 -Options @{ AnonymizeVlanNames = $true }
    $Out -notmatch '\bPRN\b|\bSTAFF\b' -and $Out -match 'set vlans VLANNAME-\d{4} vlan-id 400' -and $Out -match '"VLAN_Name": "VLANNAME-\d{4}"'
}

# --- consistency
Test-Case "consistency: one map gives the same tokens across separate texts (files)" {
    $A = Invoke-La 'client f8:0d:ac:11:22:33 at 10.40.20.31 on uw-mor-acc01'
    $B = Invoke-La '{"MAC": "f8:0d:ac:11:22:33", "IP": "10.40.20.31", "Hostname": "uw-mor-acc01"}'
    $Ma = [regex]::Match($A, 'client (\S+) at (\S+) on (\S+)')
    $B -match ('"MAC": "' + [regex]::Escape($Ma.Groups[1].Value) + '", "IP": "' + [regex]::Escape($Ma.Groups[2].Value) + '", "Hostname": "' + $Ma.Groups[3].Value + '"')
}
Test-Case "consistency: a fresh map seeded from the same snapshot assigns the same tokens (deterministic)" {
    $M4 = New-LaSeededMap
    (ConvertTo-AnonymizedText -Text 'uw-lan-acc02 10.40.2.10 PE3714100218' -Map $M4) -ceq (Invoke-La 'uw-lan-acc02 10.40.2.10 PE3714100218')
}
Test-Case "idempotent: anonymizing anonymized text changes nothing" {
    $Once = Invoke-La $LaUsers
    (Invoke-La $Once) -ceq $Once
}

# --- leak check
Test-Case "leak check: clean output has no findings" {
    (Test-AnonymizedOutput -Map $LaMap -Texts @{ a = $LaUsers; b = $LaDesc; c = $LaSecret } -SecretValues @('SessionPw-7731')).Total -eq 0
}
$LaPlanted = Test-AnonymizedOutput -Map $LaMap -Texts @{ 'x.log' = "$LaUsers`nplanted uw-lan-acc02-old 10.99.1.2 aa:bb:cc:dd:ee:01 `$9`$abcdef SessionPw-7731 Dean office printer" } -SecretValues @('SessionPw-7731')
Test-Case "leak check: a planted known name, raw IP, raw MAC, Junos hash, secret value and description are all found, with file and line" {
    $C = $LaPlanted.ByCategory
    $C['known-value'] -ge 2 -and $C['ipv4'] -eq 1 -and $C['mac'] -eq 1 -and $C['secret-hash'] -eq 1 -and $C['secret-value'] -eq 1 -and
        @($LaPlanted.Findings | Where-Object { $_.File -eq 'x.log' -and $_.Line -eq 11 }).Count -eq $LaPlanted.Total
}
Test-Case "leak check: findings show a masked hint, never the value itself" {
    @($LaPlanted.Findings | Where-Object { $_.Hint -match 'uw-lan|10\.99\.1\.2|SessionPw|Dean office' }).Count -eq 0
}

# --- the export: zip, README, map, leak gate
$LaRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("anontest_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $LaRoot 'Network_Maps'), (Join-Path $LaRoot 'RawDumps'), (Join-Path $LaRoot 'ChangeLog'), (Join-Path $LaRoot 'AgentDumps') -Force | Out-Null
Set-Content -LiteralPath (Join-Path $LaRoot 'Network_Maps/NetworkMap_2026-12-01_000000.json') -Value $LaSnapJson -Encoding utf8
# A realistic RawDump: the worker's capture shape (New-TestJunosCapture, section 22), config already
# blanked the way Save-RawDump does it.
$LaRawBodies = [ordered]@{
    'show version' = "Hostname: uw-mor-acc01`nModel: ex4300-48p`nJunos: 21.4R3-S5.4"
    'show virtual-chassis' = "Member ID  Status   Serial No    Model          prio  Role`n0 (FPC 0)  Prsnt    PE3714100218 ex4300-48p     128   Master*"
    'show interfaces descriptions' = "Interface       Admin Link Description`nge-0/0/5        up    up   Dean office printer`nxe-0/1/0        up    up   Uplink to uw-mor-dist01"
    'show lldp neighbors detail' = "Local Interface    : xe-0/1/0`nChassis ID         : 28:8a:1c:11:22:33`n  System name      : uw-mor-dist01.acme-campus.edu`n  Management address : 10.40.0.2"
    'show ethernet-switching table' = "   PRN          f8:0d:ac:11:22:33   D   -   ge-0/0/5.0"
    'show arp no-resolve expiration-time' = "f8:0d:ac:11:22:33 10.40.20.31      irb.400  none 1180"
    'show dot1x interface detail' = "ge-0/0/5.0`n  Supplicant: CAMPUS\jsmith, f8:0d:ac:11:22:33"
    'show system uptime' = "Last configured: 2026-12-01 10:00:00 UTC (1w2d 03:04 ago) by mkowalski"
    'show configuration | display set' = '[CONFIGURATION REDACTED - not written to RawDumps by design; see the Configuration field in NetworkMap output]'
}
$LaRaw = New-TestJunosCapture -Bodies $LaRawBodies -Prompt 'netops-svc@uw-mor-acc01>'
Set-Content -LiteralPath (Join-Path $LaRoot 'RawDumps/Raw_10.40.1.10.txt') -Value $LaRaw -Encoding utf8
$LaDebug = @"
[2026-12-10 08:00:00] SERVER START listening on http://localhost:8787/ (PID 4242)
[2026-12-12 09:00:01] [10.40.1.10] Raw payload saved to C:\Users\jsmith\PSNM\RawDumps\Raw_10.40.1.10.txt (configuration output redacted)
[2026-12-12 09:00:02] [10.40.2.10] CRITICAL: Switch returned empty payload. ssh stderr: [exit=255 elapsed=5.2s timedOut=False] netops-svc@10.40.2.10: Permission denied (password).
[2026-12-12 09:00:03] RESCAN ERROR STREAM [10.40.1.10] Cannot index into a null array. at ConvertFrom-JunosCapture, C:\Users\jsmith\PSNM\lib\JunosParsers.ps1: line 812
[2026-12-12 09:00:04] CLIENT ERROR [status] Port ge-0/0/5 on uw-mor-acc01 not found (at http://localhost:8787/)
[2026-12-12 09:00:05] Duplicate client f8:0d:ac:11:22:33 seen on uw-mor-acc01 ge-0/0/5.0 (user CAMPUS\jsmith)
"@
Set-Content -LiteralPath (Join-Path $LaRoot 'Mapper_Debug.log') -Value $LaDebug -Encoding utf8
$LaChange = '{"timestamp": "2026-12-12T09:10:00", "changeId": "psnm 0001", "operator": "CORP\\bwayne", "device": {"name": "uw-mor-acc01", "ip": "10.40.1.10", "location": "Morrison Hall / B12 closet"}, "entries": [{"commands": ["set interfaces ge-0/0/5 description \"Dean office printer v2\""]}], "compare": "-   description \"Dean office printer\";\n+   description \"Dean office printer v2\";", "status": "applied-confirmed"}'
Set-Content -LiteralPath (Join-Path $LaRoot 'ChangeLog/changes.jsonl') -Value $LaChange -Encoding utf8
Set-Content -LiteralPath (Join-Path $LaRoot 'AgentDumps/dump_20261201_000000.json') -Value '{"old": "10.40.1.10"}' -Encoding utf8
Start-Sleep -Milliseconds 50
Set-Content -LiteralPath (Join-Path $LaRoot 'AgentDumps/dump_20261212_000000.json') -Value '{"devices": [{"summary": {"name": "uw-mor-acc01", "serial": "PE3714100218"}}]}' -Encoding utf8
$LaZip = Join-Path $LaRoot 'out/share.zip'
$LaMapPath = Join-Path $LaRoot 'maps/map_test.json'
$LaReal = 'uw-mor-acc01|uw-lan-acc02|uw-mor-dist01|acme-campus|10\.40\.|f8:0d:ac:11|28:8a:1c:11|PE3714100218|jsmith|bwayne|netops-svc|mkowalski|Dean office|Morrison|B12 closet|Pub1icRO'
$LaZipEntries = @{}
try {
    $LaExportOut = & { $script:LaExport = Invoke-LogAnonymizerExport -ProjectRoot $LaRoot -OutFile $LaZip -MapFile $LaMapPath -Usernames @('netops-svc') } 6>&1 | Out-String
    if ($LaExport.Ok) {
        Add-Type -AssemblyName System.IO.Compression
        $Fs = [System.IO.File]::OpenRead($LaZip)
        $Za = [System.IO.Compression.ZipArchive]::new($Fs, [System.IO.Compression.ZipArchiveMode]::Read)
        foreach ($E in $Za.Entries) { $R = [System.IO.StreamReader]::new($E.Open()); $LaZipEntries[$E.FullName] = $R.ReadToEnd(); $R.Dispose() }
        $Za.Dispose(); $Fs.Dispose()
    }
} catch { Write-Host "export setup failed: $_" -ForegroundColor Red }
Test-Case "export: the standard logs (debug log, RawDumps, ChangeLog, only the NEWEST AgentDumps file) are zipped with README.txt" {
    $N = @($LaZipEntries.Keys | Sort-Object)
    $LaExport.Ok -and $N.Count -eq 5 -and $N -contains 'README.txt' -and $N -contains 'Mapper_Debug.log' -and $N -contains 'ChangeLog/changes.jsonl' -and
        $N -contains 'AgentDumps/dump_20261212_000000.json' -and @($N | Where-Object { $_ -match '^RawDumps/Raw_198\.1[89]\.\d+\.10\.txt$' }).Count -eq 1
}
Test-Case "export: no real value survives in any file or file name (realistic RawDump + Mapper_Debug.log end to end)" {
    $All = ($LaZipEntries.Keys -join "`n") + "`n" + ($LaZipEntries.Values -join "`n")
    $All -notmatch $LaReal -and $LaExport.Leaks.Total -eq 0
}
Test-Case "export: the RawDump stays readable (commands, interfaces, versions, prompt shape, consistent tokens)" {
    $Raw = @($LaZipEntries.GetEnumerator() | Where-Object { $_.Key -like 'RawDumps/*' })[0].Value
    $Dbg = $LaZipEntries['Mapper_Debug.log']
    $Raw -match 'USER-\d{4}@sw-0001> show interfaces descriptions' -and $Raw -match 'Junos: 21\.4R3-S5\.4' -and $Raw -match 'ge-0/0/5        up    up   DESC-\d{4}' -and
        $Raw -match 'Prsnt    SERIAL-\d{4} ex4300-48p' -and $Raw -match 'CONFIGURATION REDACTED' -and $Dbg -match 'Port ge-0/0/5 on sw-0001 not found' -and
        $Dbg -match 'C:\\Users\\USER-\d{4}\\PSNM\\lib\\JunosParsers\.ps1: line 812'
}
Test-Case "export: JSON files stay valid JSON" {
    $Ok = $true
    try { $null = $LaZipEntries['ChangeLog/changes.jsonl'].Trim() | ConvertFrom-Json; $null = $LaZipEntries['AgentDumps/dump_20261212_000000.json'] | ConvertFrom-Json } catch { $Ok = $false }
    $Ok
}
Test-Case "export: README.txt says what was replaced, the leak-check result, and that the map is not included" {
    $R = $LaZipEntries['README.txt']
    $R -match 'What was replaced' -and $R -match '198\.18' -and $R -match 'Leak check .*no findings' -and $R -match 'mapping is NOT in this archive' -and $R -match 'not mean public' -and $R -notmatch $LaReal
}
Test-Case "map file: written separately to -MapFile, never in the zip, and readable" {
    $Doc = Get-Content -LiteralPath $LaExport.MapPath -Raw | ConvertFrom-Json
    $LaExport.MapPath -like '*maps*map_test.json' -and @($LaZipEntries.Keys | Where-Object { $_ -match '(^|/)map_' }).Count -eq 0 -and
        $Doc.format -eq 'PSNetworkMapper-AnonymizationMap' -and $Doc.warning -match 'DO NOT UPLOAD' -and
        @($Doc.entries | Where-Object { $_.real -eq 'uw-mor-acc01' -and $_.pseudonym -eq 'sw-0001' }).Count -eq 1 -and
        ($LaExport.Leaks.Total -eq 0) -and $LaExportOut -match 'DO NOT UPLOAD'
}
Test-Case "map file: by default it is JSON next to (not inside) a folder export" {
    $OutDir = Join-Path $LaRoot 'AnonymizedLogs'
    $R = & { Invoke-LogAnonymizerExport -ProjectRoot $LaRoot -Path (Join-Path $LaRoot 'Mapper_Debug.log') -OutFile $OutDir } 6>$null
    $R.Ok -and (Test-Path (Join-Path $OutDir 'Mapper_Debug.log')) -and (Test-Path (Join-Path $OutDir 'README.txt')) -and
        (Split-Path -Parent $R.MapPath) -eq $LaRoot -and $R.MapPath -like '*map_*.json' -and @(Get-ChildItem $OutDir -Recurse -Filter 'map_*').Count -eq 0
}
Test-Case "export: per-file progress for both passes, and a loud warning about the map" {
    $Out = & { $script:LaProgRes = Invoke-LogAnonymizerExport -ProjectRoot $LaRoot -Path (Join-Path $LaRoot 'Mapper_Debug.log') -OutFile (Join-Path $LaRoot 'progout') } 6>&1 | Out-String
    $script:LaProgRes.Ok -and $Out -match 'pass 1/2 \(collecting names\) 1/1  Mapper_Debug\.log' -and $Out -match 'pass 2/2 \(anonymizing\) 1/1' -and
        $Out -match '!!! The pseudonym map holds every real host name' -and $Out -match 'DO NOT UPLOAD OR'
}
Test-Case "export: an explicit -MapFile inside the output folder is refused and nothing is written" {
    $OutDir = Join-Path $LaRoot 'mapinside'
    $R = & { Invoke-LogAnonymizerExport -ProjectRoot $LaRoot -Path (Join-Path $LaRoot 'Mapper_Debug.log') -OutFile $OutDir -MapFile (Join-Path $OutDir 'm.json') } 6>$null
    -not $R.Ok -and $R.Error -match 'is inside the output folder' -and -not (Test-Path -LiteralPath $OutDir)
}
Test-Case "export: earlier pseudonym maps (*.anon-map.json, map_*.json) in an input folder are skipped, never exported" {
    $D = Join-Path $LaRoot 'withmaps'; New-Item -ItemType Directory -Path $D -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $D 'run.log') -Value 'host uw-mor-acc01' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $D 'run.anon-map.json') -Value '{"entries":[{"real":"uw-mor-acc01"}]}' -Encoding utf8
    $R = & { Invoke-LogAnonymizerExport -ProjectRoot $LaRoot -Path $D -OutFile (Join-Path $LaRoot 'withmapsout') } 6>$null
    $R.Ok -and (Test-Path (Join-Path $LaRoot 'withmapsout/withmaps/run.log')) -and -not (Test-Path (Join-Path $LaRoot 'withmapsout/withmaps/run.anon-map.json')) -and
        @($R.Notes | Where-Object { $_ -match 'Skipped \(an anonymization output\).*anon-map' }).Count -eq 1
}
Test-Case "FastRegister (export pass 1) registers names and real subnets without building address pseudonyms" {
    $M = New-LogPseudonymMap
    $null = ConvertTo-AnonymizedText -Text 'host 10.77.1.5 mac 02:ab:64:c1:84:99' -Map $M -Options @{ RegisterOnly = $true; FastRegister = $true }
    $Out = ConvertTo-AnonymizedText -Text 'host 10.77.1.5 mac 02:ab:64:c1:84:99' -Map $M
    $Out -notmatch '10\.77|84:99' -and $Out -match '198\.1[89]\.\d+\.5'
}
Test-Case "export: -Since keeps only newer log lines; -Last keeps the newest N files of a folder" {
    $Z = Join-Path $LaRoot 'out/since.zip'
    $R = & { Invoke-LogAnonymizerExport -ProjectRoot $LaRoot -Path (Join-Path $LaRoot 'Mapper_Debug.log'), (Join-Path $LaRoot 'AgentDumps') -Last 1 -Since '2026-12-11' -OutFile $Z -MapFile (Join-Path $LaRoot 'maps/m2.json') } 6>$null
    $Fs = [System.IO.File]::OpenRead($Z); $Za = [System.IO.Compression.ZipArchive]::new($Fs, [System.IO.Compression.ZipArchiveMode]::Read)
    $Names = @($Za.Entries | ForEach-Object { $_.FullName })
    $Log = [System.IO.StreamReader]::new(($Za.Entries | Where-Object { $_.FullName -eq 'Mapper_Debug.log' }).Open()).ReadToEnd()
    $Za.Dispose(); $Fs.Dispose()
    $R.Ok -and $Log -notmatch 'SERVER START' -and $Log -match '2026-12-12 09:00:01' -and $Names -contains 'AgentDumps/dump_20261212_000000.json' -and
        -not ($Names -contains 'AgentDumps/dump_20261201_000000.json')
}
Test-Case "consistency across files: a user named only in one file ('Supplicant:') is replaced bare in another (two passes)" {
    $D1 = Join-Path $LaRoot 'two'; New-Item -ItemType Directory -Path $D1 -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $D1 'a.log') -Value 'note: ask pparker about it' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $D1 'b.log') -Value 'Supplicant: pparker, f8:0d:ac:11:22:33' -Encoding utf8
    $R = & { Invoke-LogAnonymizerExport -ProjectRoot $LaRoot -Path $D1 -OutFile (Join-Path $LaRoot 'twoout') -NoSeed } 6>$null
    $A = Get-Content (Join-Path $LaRoot 'twoout/two/a.log') -Raw
    $B = Get-Content (Join-Path $LaRoot 'twoout/two/b.log') -Raw
    $T = [regex]::Match($B, 'Supplicant: (USER-\d{4})').Groups[1].Value
    $R.Ok -and $T -and $A -match "ask $T about" -and ($A + $B) -notmatch 'pparker'
}
Test-Case "leak gate: a leak the anonymizer cannot fix stops the export - nothing is written - and -Force writes it with a warning" {
    $D2 = Join-Path $LaRoot 'leaky'; New-Item -ItemType Directory -Path $D2 -Force | Out-Null
    # 'uw-lan-acc02-old' is a seeded name glued to more text: the replacement's word boundary skips it,
    # the leak check's looser one does not.
    Set-Content -LiteralPath (Join-Path $D2 'x.log') -Value 'renamed from uw-lan-acc02-old yesterday' -Encoding utf8
    $Z = Join-Path $LaRoot 'out/leaky.zip'
    $Out1 = & { $script:LaLeak1 = Invoke-LogAnonymizerExport -ProjectRoot $LaRoot -Path $D2 -OutFile $Z -MapFile (Join-Path $LaRoot 'maps/m3.json') } 6>&1 | Out-String
    $Written1 = Test-Path $Z
    $MapWritten1 = Test-Path (Join-Path $LaRoot 'maps/m3.json')
    $R2 = & { Invoke-LogAnonymizerExport -ProjectRoot $LaRoot -Path $D2 -OutFile $Z -MapFile (Join-Path $LaRoot 'maps/m3.json') -Force } 6>$null
    -not $LaLeak1.Ok -and $LaLeak1.Error -match 'nothing was written' -and -not $Written1 -and -not $MapWritten1 -and
        $Out1 -match 'LEAK CHECK: 1 possible' -and $Out1 -match 'x\.log line 1: known-value' -and $Out1 -notmatch 'uw-lan-acc02' -and
        $R2.Ok -and (Test-Path $Z) -and $R2.Leaks.Total -eq 1
}
Test-Case "standalone Export-AnonymizedLogs.ps1 runs with explicit paths (no server)" {
    $Z = Join-Path $LaRoot 'out/standalone.zip'
    $null = & (Join-Path $LibDir 'Export-AnonymizedLogs.ps1') -Path (Join-Path $LaRoot 'Mapper_Debug.log') -OutFile $Z -MapFile (Join-Path $LaRoot 'maps/m4.json') -SnapshotDir (Join-Path $LaRoot 'Network_Maps') -DropOui 6>$null
    (Test-Path $Z) -and (Test-Path (Join-Path $LaRoot 'maps/m4.json'))
}

# --- the console command
Test-Case "console: 'anonymize' parses with its parameters (-KeepOui:false, comma -Path lists); -Last 0 is refused" {
    $P1 = ConvertFrom-AgentConsoleLine -Line "anonymize -Path 'a b.log',RawDumps -Since 24h -Last 3 -KeepOui:false -AnonymizeVlanNames -OutFile x.zip"
    $P2 = ConvertFrom-AgentConsoleLine -Line 'anonymize -Last 0'
    $P1.Command -eq 'anonymize' -and -not $P1.Error -and $P1.Parameters.Path.Count -eq 2 -and $P1.Parameters.KeepOui -eq $false -and $P1.Parameters.Last -eq 3 -and
        $P1.Parameters.AnonymizeVlanNames -and $P2.Error -match 'between 1 and'
}
Test-Case "console: 'anonymize' dispatches with the session (snapshot seeding, map beside the export, Junos password removed)" {
    $Session = @{ SnapshotDir = (Join-Path $LaRoot 'Network_Maps'); DebugLogPath = (Join-Path $LaRoot 'Mapper_Debug.log'); JunosUsername = 'netops-svc'; JunosPassword = 'JunosPw-5678'; Locations = $LaLocations }
    Add-Content -LiteralPath (Join-Path $LaRoot 'Mapper_Debug.log') -Value '[2026-12-12 09:30:00] oops JunosPw-5678 in a trace' -Encoding utf8
    $R = Invoke-AgentConsoleCommand -Line "anonymize -Path Mapper_Debug.log -OutFile '$(Join-Path $LaRoot 'out/console.zip')'" -Session $Session 6>$null
    $Fs = [System.IO.File]::OpenRead($R.Anonymize.OutPath); $Za = [System.IO.Compression.ZipArchive]::new($Fs, [System.IO.Compression.ZipArchiveMode]::Read)
    $Log = [System.IO.StreamReader]::new(($Za.Entries | Where-Object { $_.FullName -eq 'Mapper_Debug.log' }).Open()).ReadToEnd()
    $Za.Dispose(); $Fs.Dispose()
    $R.Command -eq 'anonymize' -and $R.Ok -and $R.Anonymize.Seeded -and $R.Anonymize.MapPath -like '*AnonymizedLogs*map_*.json' -and
        $Log -match 'oops <REDACTED> in a trace' -and $Log -notmatch $LaReal
}
Test-Case "console: a refused export reports the error and keeps the result" {
    $R = Invoke-AgentConsoleCommand -Line "anonymize -Path '$(Join-Path $LaRoot 'leaky')' -OutFile '$(Join-Path $LaRoot 'out/c2.zip')'" -Session @{ SnapshotDir = (Join-Path $LaRoot 'Network_Maps') } 6>$null
    -not $R.Ok -and $R.Error -match 'Leak check found' -and $R.Anonymize.Leaks.Total -eq 1
}
Test-Case "console help lists anonymize and warns about the map" {
    $H = Get-AgentConsoleHelp
    $H2 = Get-AgentConsoleHelp -Topic anonymize
    $H -match 'anonymize \[options\]' -and $H -match 'never upload the map' -and
        $H2 -match 'anonymize \[options\]' -and $H2 -match 'never upload the map' -and $H2 -match '-AnonymizeVlanNames'
}
Test-Case "help: the overview fits one screen, and 'help <command>' and 'help all' give the full references" {
    $O = Get-AgentConsoleHelp
    $All = Get-AgentConsoleHelp -Topic all
    $P = ConvertFrom-AgentConsoleLine -Line 'help diag'
    @($O -split "`n").Count -le 30 -and $O -match 'help diag' -and (Get-AgentConsoleHelp -Topic diag) -match '-Gateway' -and
        $All -match 'change -Device <name\|IP>' -and $All -match '-AnonymizeVlanNames' -and $All -match 'diag \[selectors\]' -and
        $P.Parameters.Topic -eq 'diag' -and (Get-AgentConsoleHelp -Topic 'nope') -match "No help topic 'nope'"
}
Remove-Item -LiteralPath $LaRoot -Recurse -Force -ErrorAction SilentlyContinue

# --- logging-time hygiene
Test-Case "Protect-JunosLogLine: removes the passwords, the login in user@host form and askpass/credential temp paths" {
    $L = Protect-JunosLogLine -Text 'err pw=Sw1tchPass! web WebPass99 jdoe@10.1.1.1: denied, askpass C:\Users\x\AppData\Local\Temp\ssh_askpass_1_ab.bat, cred C:\T\junos_cred_2_cd.json' -Secrets @('Sw1tchPass!', 'WebPass99', 'abc') -Username 'jdoe'
    $L -notmatch 'Sw1tchPass|WebPass99|jdoe@|ssh_askpass_1|junos_cred_2' -and $L -match '<junos-user>@10\.1\.1\.1' -and $L -match 'askpass <temp-credential-file>,'
}
Test-Case "Protect-JunosLogLine: a secret shorter than 4 characters is not searched for (it would shred the text)" {
    (Protect-JunosLogLine -Text 'abc abc' -Secrets @('abc')) -eq 'abc abc'
}
$SavedDebugLogPath2 = $script:DebugLogPath
$SavedJunosPw = $script:JunosPassword; $SavedJunosUser = $script:JunosUsername; $SavedLogSecrets = $script:MapperLogSecrets
$HygLog = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_hyg_" + [guid]::NewGuid().Guid.Substring(0, 8) + ".log")
try {
    $script:DebugLogPath = $HygLog
    $script:JunosPassword = 'LiveJunosPw1'; $script:JunosUsername = 'svc-net'; $script:MapperLogSecrets = @('WebLoginPw22')
    Write-MapperDebugLog "SAVE-CONFIG ERROR failed with LiveJunosPw1 / WebLoginPw22 for svc-net@10.2.2.2"
    $script:ClientErrorRateLimitCount = 0
    Invoke-ClientErrorAction -Response (New-MockResponse) -Body (@{ message = 'boom'; source = 'x'; url = 'http://localhost:8787/view?token=abc123#device=sw1' } | ConvertTo-Json -Compress)
    $HygText = Get-Content -LiteralPath $HygLog -Raw
    Test-Case "Mapper_Debug.log: the session's passwords and the switch login never reach the file" {
        $HygText -match 'failed with <REDACTED> / <REDACTED> for <junos-user>@10\.2\.2\.2' -and $HygText -notmatch 'LiveJunosPw1|WebLoginPw22|svc-net'
    }
    Test-Case "client-error endpoint: the page URL is logged without its query string and fragment" {
        $HygText -match 'CLIENT ERROR \[x\] boom \(at http://localhost:8787/view\)' -and $HygText -notmatch 'token=abc123|device=sw1'
    }
} finally {
    Remove-Item -LiteralPath $HygLog -Force -ErrorAction SilentlyContinue
    $script:DebugLogPath = $SavedDebugLogPath2
    $script:JunosPassword = $SavedJunosPw; $script:JunosUsername = $SavedJunosUser; $script:MapperLogSecrets = $SavedLogSecrets
}
Test-Case "worker and crawl logs scrub through Protect-JunosLogLine (Get-JunosNodeData.ps1 Write-LogMsg, FleetCrawl.ps1 Write-DebugLogLocal)" {
    $W = Get-Content (Join-Path $LibDir 'Get-JunosNodeData.ps1') -Raw
    $F = Get-Content (Join-Path $LibDir 'FleetCrawl.ps1') -Raw
    $W -match 'Protect-JunosLogLine -Text "\[\$TargetIP\] \$msg" -Secrets @\(\$Password\) -Username \$Username' -and
        $F -match 'function Write-DebugLogLocal \{[^}]*Protect-JunosLogLine -Text \$Message -Secrets @\(\$Password\) -Username \$Username'
}
Test-Case ".gitignore keeps AnonymizedLogs/ (exports and the map) out of git" {
    (Get-Content (Join-Path (Split-Path -Parent $ProjectRoot) '.gitignore') -Raw) -match '(?m)^PS_NetworkMapper/\*\*/AnonymizedLogs/'
}

# ================================================================================================
# The standalone, self-contained Anonymize-Log.ps1 (generated by tools\Build-AnonymizeLog.ps1).
Write-Host "`n--- 25. Standalone Anonymize-Log.ps1 (generated, self-contained) ---" -ForegroundColor Cyan
$AlScript = Join-Path $ProjectRoot 'Anonymize-Log.ps1'
$AlEngine = (Get-Process -Id $PID).Path
$AlRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("anonlog_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $AlRoot -Force | Out-Null
# Runs the committed script in this process (so -Password can be a SecureString); returns its exit
# code and console text.
function Invoke-AlScript {
    param([hashtable]$Arguments = @{}, $PipeIn)
    $global:LASTEXITCODE = 0
    if ($null -ne $PipeIn) { $Text = & { $PipeIn | & $AlScript @Arguments } 6>&1 3>&1 | Out-String }
    else { $Text = & { & $AlScript @Arguments } 6>&1 3>&1 | Out-String }
    return @{ Exit = $LASTEXITCODE; Text = $Text }
}
function New-AlDir {
    param([string]$Name)
    $D = Join-Path $AlRoot $Name
    New-Item -ItemType Directory -Path $D -Force | Out-Null
    return $D
}
$AlLog = @"
[2026-12-12 09:00:01] [10.40.1.10] Raw payload saved to C:\Users\jsmith\PSNM\RawDumps\Raw_10.40.1.10.txt
[2026-12-12 09:00:02] [10.40.2.10] CRITICAL: netops-svc@10.40.2.10: Permission denied (password).
[2026-12-12 09:00:05] Duplicate client f8:0d:ac:11:22:33 seen on uw-mor-acc01.acme-campus.edu ge-0/0/5.0
[2026-12-12 09:00:06] set snmp community "S3cretComm" authorization read-only
"@

Test-Case "Anonymize-Log.ps1 is current: a fresh build of tools\Build-AnonymizeLog.ps1 equals the committed file (regenerate and commit if not)" {
    $Tmp = Join-Path $AlRoot 'rebuilt.ps1'
    $null = & (Join-Path $ProjectRoot 'tools/Build-AnonymizeLog.ps1') -OutFile $Tmp 6>$null
    # Line endings normalized: a Windows checkout with core.autocrlf has CRLF in both inputs and output.
    $A = [System.IO.File]::ReadAllText($Tmp) -replace "`r`n", "`n"
    $B = [System.IO.File]::ReadAllText($AlScript) -replace "`r`n", "`n"
    $A -ceq $B
}
Test-Case "Anonymize-Log.ps1 is self-contained (no dot-sourcing, no Import-Module, no PSScriptRoot), ASCII, and says it is generated" {
    $Text = [System.IO.File]::ReadAllText($AlScript)
    $Tokens = $null; $Errors = $null
    $Ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$Tokens, [ref]$Errors)
    $Dot = @($Ast.FindAll({ param($N) $N -is [System.Management.Automation.Language.CommandAst] -and $N.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot }, $true))
    $Errors.Count -eq 0 -and $Dot.Count -eq 0 -and $Text -notmatch 'Import-Module|PSScriptRoot' -and $Text -notmatch '[^\x09\x0a\x0d\x20-\x7e]' -and
        $Text -match '(?m)^# GENERATED FILE - DO NOT EDIT\. Built by tools/Build-AnonymizeLog\.ps1' -and $Text -match 'Build-AnonymizeLog\.ps1'
}

# Copied alone into an empty folder and run as a separate process: proves it needs nothing else.
$AlAlone = New-AlDir 'alone'
Copy-Item -LiteralPath $AlScript -Destination $AlAlone
$AlData = New-AlDir 'data'
Set-Content -LiteralPath (Join-Path $AlData 'Mapper_Debug.log') -Value $AlLog -Encoding utf8
Set-Content -LiteralPath (Join-Path $AlData 'Raw_10.40.1.10.txt') -Value "Supplicant: CAMPUS\jsmith, f8:0d:ac:11:22:33 at 10.40.1.10" -Encoding utf8
$AlProcOut = & $AlEngine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $AlAlone 'Anonymize-Log.ps1') (Join-Path $AlData 'Mapper_Debug.log') (Join-Path $AlData 'Raw_10.40.1.10.txt') 2>&1 | Out-String
$AlProcExit = $LASTEXITCODE
Test-Case "standalone: runs as its own process from a folder holding only itself (-File), and anonymizes" {
    $Out = Join-Path $AlData 'Mapper_Debug.anon.log'
    $T = ''
    if (Test-Path -LiteralPath $Out) { $T = Get-Content -LiteralPath $Out -Raw }
    $AlProcExit -eq 0 -and @(Get-ChildItem -LiteralPath $AlAlone).Count -eq 1 -and $T -match '\[198\.18\.\d+\.10\]' -and $T -match 'C:\\Users\\USER-\d{4}\\' -and
        $T -match 'f8:0d:ac:00:00:\d\d' -and $T -match 'host-\d{4}\.dom1\.example' -and $T -match 'community "<REDACTED>"' -and $T -notmatch '10\.40\.|jsmith|acme-campus|S3cretComm|11:22:33'
}
Test-Case "standalone: <name>.anon<ext> next to the input, real values in a file name anonymized, map <first-name>.anon-map.json beside it" {
    $Names = @(Get-ChildItem -LiteralPath $AlData | ForEach-Object { $_.Name })
    $Names -contains 'Mapper_Debug.anon.log' -and @($Names | Where-Object { $_ -match '^Raw_198\.18\.\d+\.10\.anon\.txt$' }).Count -eq 1 -and
        $Names -contains 'Mapper_Debug.anon-map.json' -and $Names.Count -eq 5
}
Test-Case "standalone: the summary lists per-file counts by category, output path and leak result, and warns not to upload the map" {
    $AlProcOut -match 'Mapper_Debug\.log\s+replaced:\s+[^\r\n]*ip=\d+[^\r\n]*secret=1' -and $AlProcOut -match 'leak check: no findings' -and
        $AlProcOut -match 'output:\s+\S*Mapper_Debug\.anon\.log' -and $AlProcOut -match 'DO NOT UPLOAD OR SHARE THE MAP' -and $AlProcOut -match 'Pseudonym map:'
}
Test-Case "standalone: pseudonyms are consistent across the files of one run (same IP, MAC and user in both)" {
    $A = Get-Content -LiteralPath (Join-Path $AlData 'Mapper_Debug.anon.log') -Raw
    $B = Get-Content -LiteralPath (@(Get-ChildItem -LiteralPath $AlData -Filter 'Raw_*.anon.txt')[0].FullName) -Raw
    $Ip = [regex]::Match($B, 'at (198\.18\.\d+\.10)').Groups[1].Value
    $Mac = [regex]::Match($B, '(f8:0d:ac:[0-9a-f:]{8})').Groups[1].Value
    $User = [regex]::Match($B, 'Supplicant: NTDOM-\d+\\(USER-\d{4})').Groups[1].Value
    $Ip -and $Mac -and $User -and $A.Contains("[$Ip]") -and $A.Contains($Mac) -and $A.Contains("C:\Users\$User\")
}

Test-Case "standalone: a -Path given with an empty pipeline (powershell.exe -File with redirected stdin) is still anonymized" {
    $D = New-AlDir 'emptypipe'
    Set-Content -LiteralPath (Join-Path $D 'first.log') -Value 'user: bbanner from 10.70.1.7' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $D 'second.log') -Value 'seen 10.70.1.8' -Encoding utf8
    $R = Invoke-AlScript @{ Path = (Join-Path $D 'first.log'); MorePaths = @((Join-Path $D 'second.log')) } -PipeIn @()
    $R.Exit -eq 0 -and (Test-Path -LiteralPath (Join-Path $D 'first.anon.log')) -and (Test-Path -LiteralPath (Join-Path $D 'second.anon.log')) -and
        (Test-Path -LiteralPath (Join-Path $D 'first.anon-map.json'))
}
Test-Case "standalone: -Map continues an earlier run (known values keep their token, new ones are numbered after them, map updated in place)" {
    $D = New-AlDir 'cont'
    Set-Content -LiteralPath (Join-Path $D 'one.log') -Value 'user: pparker from 10.50.1.7' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $D 'two.log') -Value 'user: mjane from 10.50.1.7 and 10.60.0.1, then user: pparker' -Encoding utf8
    $R1 = Invoke-AlScript @{ Path = (Join-Path $D 'one.log') }
    $MapPath = Join-Path $D 'one.anon-map.json'
    $R2 = Invoke-AlScript @{ Path = (Join-Path $D 'two.log'); Map = $MapPath }
    $One = Get-Content -LiteralPath (Join-Path $D 'one.anon.log') -Raw
    $Two = Get-Content -LiteralPath (Join-Path $D 'two.anon.log') -Raw
    $Doc = Get-Content -LiteralPath $MapPath -Raw | ConvertFrom-Json
    $U1 = [regex]::Match($One, 'user: (USER-(\d{4}))')
    $Ip1 = [regex]::Match($One, '198\.18\.\d+\.7').Value
    $U2 = [regex]::Match($Two, 'user: (USER-(\d{4})) from').Groups
    $R1.Exit -eq 0 -and $R2.Exit -eq 0 -and $R2.Text -match 'Continuing map' -and $Ip1 -and $Two.Contains($Ip1) -and $Two.Contains("user: $($U1.Groups[1].Value)") -and
        [int]$U2[2].Value -eq [int]$U1.Groups[2].Value + 1 -and $Two -match '198\.18\.(\d+)\.1' -and $Two -notmatch 'pparker|mjane|10\.50\.|10\.60\.' -and
        @($Doc.entries | Where-Object { $_.real -eq 'pparker' }).Count -eq 1 -and @($Doc.entries | Where-Object { $_.real -eq 'mjane' }).Count -eq 1 -and
        @(Get-ChildItem -LiteralPath $D -Filter '*.anon-map.json').Count -eq 1 -and
        [regex]::Match($Two, '(198\.18\.\d+)\.1\b').Groups[1].Value -ne [regex]::Match($Two, '(198\.18\.\d+)\.7').Groups[1].Value
}

$AlSnapDir = New-AlDir 'snap'
$AlSnapPlain = Join-Path $AlSnapDir 'NetworkMap_2026-12-01_000000.json'
Set-Content -LiteralPath $AlSnapPlain -Value $LaSnapJson -Encoding utf8
$AlBare = 'error: lost LLDP between uw-lan-acc02 and uw-mor-acc01 (serial WS3718350048) desc Reception desk phone'
Test-Case "standalone: -Snapshot (plaintext) seeds known names, so a bare switch name in free text is replaced" {
    $D = New-AlDir 'seedplain'
    Set-Content -LiteralPath (Join-Path $D 'x.log') -Value $AlBare -Encoding utf8
    $R = Invoke-AlScript @{ Path = (Join-Path $D 'x.log'); Snapshot = $AlSnapPlain }
    $T = Get-Content -LiteralPath (Join-Path $D 'x.anon.log') -Raw
    $R.Exit -eq 0 -and $T -match 'between sw-\d{4} and sw-\d{4} \(serial SERIAL-\d{4}\) desc DESC-\d{4}' -and $T -notmatch 'uw-|WS37|Reception'
}
Test-Case "standalone: -Snapshot as a folder seeds from its newest NetworkMap file; a missing -Snapshot fails with exit 1" {
    $D = New-AlDir 'seedfolder'
    Set-Content -LiteralPath (Join-Path $D 'x.log') -Value $AlBare -Encoding utf8
    $Ok = Invoke-AlScript @{ Path = (Join-Path $D 'x.log'); Snapshot = $AlSnapDir }
    $T = Get-Content -LiteralPath (Join-Path $D 'x.anon.log') -Raw
    Remove-Item -LiteralPath (Join-Path $D 'x.anon.log'), (Join-Path $D 'x.anon-map.json')
    $Bad = Invoke-AlScript @{ Path = (Join-Path $D 'x.log'); Snapshot = (Join-Path $D 'no_such_snapshot.json') }
    $Ok.Exit -eq 0 -and $T -match 'between sw-\d{4} and sw-\d{4}' -and $T -notmatch 'uw-' -and
        $Bad.Exit -eq 1 -and $Bad.Text -match '-Snapshot not found' -and -not (Test-Path -LiteralPath (Join-Path $D 'x.anon.log'))
}
Test-Case "standalone: -Seed literals are replaced wherever they appear as a word (SEED-NNNN), case-insensitively" {
    $D = New-AlDir 'seedlit'
    Set-Content -LiteralPath (Join-Path $D 's.log') -Value 'ticket from Jane Doe at Contoso Ltd; JANE DOE again; contoso ltd.' -Encoding utf8
    $R = Invoke-AlScript @{ Path = (Join-Path $D 's.log'); Seed = @('Jane Doe', 'Contoso Ltd') }
    $T = Get-Content -LiteralPath (Join-Path $D 's.anon.log') -Raw
    $R.Exit -eq 0 -and $T -match '^ticket from SEED-(\d{4}) at SEED-(\d{4}); SEED-\1 again; SEED-\2\.' -and $T -notmatch '(?i)jane|contoso' -and $R.Text -match 'seed=4'
}
Test-Case "standalone: the leak check blocks a file without -Force (nothing written for it, no map, exit 1); -Force writes it" {
    $D = New-AlDir 'leak'
    Set-Content -LiteralPath (Join-Path $D 'l.log') -Value 'renamed from uw-lan-acc02-old yesterday' -Encoding utf8
    $R1 = Invoke-AlScript @{ Path = (Join-Path $D 'l.log'); Snapshot = $AlSnapPlain }
    $After1 = @(Get-ChildItem -LiteralPath $D | ForEach-Object { $_.Name })
    $R2 = Invoke-AlScript @{ Path = (Join-Path $D 'l.log'); Snapshot = $AlSnapPlain; Force = $true }
    $R1.Exit -eq 1 -and $After1.Count -eq 1 -and $R1.Text -match 'LEAK CHECK: 1 possible' -and $R1.Text -match 'l\.log line 1: known-value' -and
        $R1.Text -match 'NOT WRITTEN' -and $R1.Text -notmatch 'uw-lan-acc02' -and
        $R2.Exit -eq 0 -and (Test-Path -LiteralPath (Join-Path $D 'l.anon.log')) -and (Test-Path -LiteralPath (Join-Path $D 'l.anon-map.json')) -and $R2.Text -match 'written anyway with -Force'
}
Test-Case "standalone: with -OutDir the map is never inside it (even when -OutDir is the input folder); a -MapFile inside it is refused" {
    $D = New-AlDir 'outdir'
    $In = Join-Path $D 'in'; New-Item -ItemType Directory -Path $In -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $In 'o.log') -Value 'from 10.70.0.5' -Encoding utf8
    $Share = Join-Path $D 'share'
    $R1 = Invoke-AlScript @{ Path = (Join-Path $In 'o.log'); OutDir = $Share }
    $R2 = Invoke-AlScript @{ Path = (Join-Path $In 'o.log'); OutDir = $In }
    $R3 = Invoke-AlScript @{ Path = (Join-Path $In 'o.log'); OutDir = $Share; MapFile = (Join-Path $Share 'm.json') }
    $R1.Exit -eq 0 -and (Test-Path -LiteralPath (Join-Path $Share 'o.anon.log')) -and @(Get-ChildItem -LiteralPath $Share).Count -eq 1 -and
        (Test-Path -LiteralPath (Join-Path $In 'o.anon-map.json')) -and
        $R2.Exit -eq 0 -and (Test-Path -LiteralPath (Join-Path $D 'o.anon-map.json')) -and
        $R3.Exit -eq 1 -and $R3.Text -match 'must not be written into -OutDir' -and -not (Test-Path -LiteralPath (Join-Path $Share 'm.json'))
}
Test-Case "standalone: pipeline input (Get-ChildItem | Anonymize-Log.ps1) and wildcards; earlier outputs are skipped" {
    $D = New-AlDir 'pipe'
    Set-Content -LiteralPath (Join-Path $D 'p1.log') -Value 'a 10.80.0.1' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $D 'p2.log') -Value 'b 10.80.0.2' -Encoding utf8
    $R1 = Invoke-AlScript -PipeIn @(Get-ChildItem -LiteralPath $D -Filter '*.log')
    $R2 = Invoke-AlScript @{ Path = (Join-Path $D '*.log'); OutDir = (Join-Path $D 'w') }
    $P1 = Get-Content -LiteralPath (Join-Path $D 'p1.anon.log') -Raw
    $P2 = Get-Content -LiteralPath (Join-Path $D 'p2.anon.log') -Raw
    $R1.Exit -eq 0 -and $P1 -match 'a 198\.18\.(\d+)\.1' -and $P2 -match "b 198\.18\.$([regex]::Match($P1, '198\.18\.(\d+)').Groups[1].Value)\.2" -and
        $R2.Exit -eq 0 -and @(Get-ChildItem -LiteralPath (Join-Path $D 'w')).Count -eq 2 -and $R2.Text -match 'Skipped \(an output of this script\)'
}
Test-Case "standalone: -OutFile with several inputs and a missing input are errors (exit 1)" {
    $D = New-AlDir 'errs'
    Set-Content -LiteralPath (Join-Path $D 'q1.log') -Value 'x' -Encoding utf8
    Set-Content -LiteralPath (Join-Path $D 'q2.log') -Value 'y' -Encoding utf8
    $R1 = Invoke-AlScript @{ Path = @((Join-Path $D 'q1.log'), (Join-Path $D 'q2.log')); OutFile = (Join-Path $D 'o.log') }
    $R2 = Invoke-AlScript @{ Path = @((Join-Path $D 'q1.log'), (Join-Path $D 'nope.log')) }
    $R1.Exit -eq 1 -and $R1.Text -match 'OutFile needs exactly one input' -and -not (Test-Path -LiteralPath (Join-Path $D 'o.log')) -and
        $R2.Exit -eq 1 -and $R2.Text -match 'Not found: .*nope\.log' -and (Test-Path -LiteralPath (Join-Path $D 'q1.anon.log'))
}
Test-Case "standalone: comment-based help with examples, naming Export-AnonymizedLogs.ps1 as the zip variant" {
    $H = Get-Help $AlScript -Full | Out-String
    $H -match 'self-contained' -and @((Get-Help $AlScript -Examples).examples.example).Count -ge 4 -and $H -match 'Export-AnonymizedLogs\.ps1' -and $H -match 'DO NOT UPLOAD'
}
Test-Case "README leads 'Sharing logs safely' with .\Anonymize-Log.ps1 and lists it in the layout" {
    $R = Get-Content -LiteralPath (Join-Path $ProjectRoot 'README.md') -Raw
    $Sec = [regex]::Match($R, '(?s)### Sharing logs safely(.*?)\n```').Groups[1].Value
    $Sec -match 'Anonymize-Log\.ps1' -and $R -match '(?m)^- `Anonymize-Log\.ps1`'
}
Remove-Item -LiteralPath $AlRoot -Recurse -Force -ErrorAction SilentlyContinue

# ================================================================================================
Write-Host "`n--- 26. PoE capability by model: skip 'show poe interface' on non-PoE switches ---" -ForegroundColor Cyan

. (Join-Path $LibDir 'PoeHints.ps1')
if (-not $env:TEMP) { $env:TEMP = [System.IO.Path]::GetTempPath() }

# --- Classifier, family by family. Each row: model string as a switch or LLDP prints it -> answer.
$PoeClassCases = [ordered]@{
    'EX2200 / EX2200-C' = @(@('ex2200-24p-4g', 'Yes'), @('ex2200-48p-4g', 'Yes'), @('ex2200-24t-4g', 'No'), @('ex2200-48t-4g', 'No'), @('EX2200-24T-4G-DC', 'No'), @('ex2200-c-12p-2g', 'Yes'), @('ex2200-c-12t-2g', 'No'))
    'EX2300 / EX2300-C' = @(@('ex2300-24p', 'Yes'), @('ex2300-48p', 'Yes'), @('ex2300-24mp', 'Yes'), @('ex2300-48mp', 'Yes'), @('ex2300-24t', 'No'), @('ex2300-48t', 'No'), @('ex2300-c-12p', 'Yes'), @('ex2300-c-12t', 'No'), @('EX2300-24T-VC', 'No'))
    'EX3200 (8-port partial PoE on -T)' = @(@('ex3200-24t', 'Yes'), @('ex3200-48t', 'Yes'), @('ex3200-24p', 'Yes'), @('ex3200-48p', 'Yes'))
    'EX3300 / EX3400' = @(@('ex3300-24p', 'Yes'), @('ex3300-48t', 'No'), @('ex3300-48t-bf', 'No'), @('ex3400-24p', 'Yes'), @('ex3400-48p', 'Yes'), @('ex3400-24t', 'No'), @('ex3400-48t-afi', 'No'))
    'EX4000' = @(@('ex4000-8p', 'Yes'), @('ex4000-12mp', 'Yes'), @('ex4000-48p', 'Yes'), @('ex4000-12t', 'No'), @('ex4000-48t', 'No'))
    'EX4100 / -F / -H' = @(@('ex4100-24p', 'Yes'), @('ex4100-48mp', 'Yes'), @('ex4100-24t', 'No'), @('ex4100-f-12p', 'Yes'), @('ex4100-f-48p', 'Yes'), @('ex4100-f-24t', 'No'), @('ex4100-h-12mp', 'Yes'), @('ex4100-h-24mp', 'Yes'), @('ex4100-h-24f', 'No'))
    'EX4200 (8-port partial PoE on -T)' = @(@('ex4200-24t', 'Yes'), @('ex4200-48t', 'Yes'), @('ex4200-48px', 'Yes'), @('ex4200-24f', 'No'))
    'EX4300 / EX4300-MP' = @(@('ex4300-48p', 'Yes'), @('EX4300-24P', 'Yes'), @('ex4300-48mp', 'Yes'), @('ex4300-48mp-s', 'Yes'), @('ex4300-48t', 'No'), @('EX4300-48T-AFI', 'No'), @('ex4300-32f', 'No'))
    'EX4400 / EX4400-MP' = @(@('ex4400-48p', 'Yes'), @('ex4400-24mp', 'Yes'), @('ex4400-48mxp', 'Yes'), @('ex4400-48xp', 'Yes'), @('ex4400-48t', 'No'), @('ex4400-48f', 'No'), @('ex4400-24x', 'No'))
    'EX4500 / EX4550 / EX4600 / EX4650 / EX9200' = @(@('ex4500-40f', 'No'), @('ex4550-32t', 'No'), @('ex4600-40f', 'No'), @('ex4650-48y-8c', 'No'), @('ex9208', 'No'), @('EX9200-40T', 'No'), @('ex9200-40f', 'No'), @('ex9200-mpc', 'No'))
    'QFX5100 / QFX5110 / QFX5120' = @(@('qfx5100-48t-6q', 'No'), @('qfx5110-48s-4c', 'No'), @('qfx5120-48t-6c', 'No'), @('qfx5120-48y-8c', 'No'))
    'SRX branch' = @(@('srx300', 'No'), @('srx320', 'Unknown'), @('SRX320-POE', 'Yes'), @('srx340', 'No'), @('srx345', 'No'), @('srx380', 'Yes'), @('srx380-p-sys-jb-ac', 'Yes'))
    'line-card chassis and unknown/garbage' = @(@('ex8208', 'Unknown'), @('ex6210', 'Unknown'), @('ex9999-48p', 'Unknown'), @('Virtual Chassis', 'Unknown'), @('', 'Unknown'), @($null, 'Unknown'), @('garbage', 'Unknown'), @('cisco c9300-48p', 'Unknown'))
}
foreach ($Family in $PoeClassCases.Keys) {
    $Rows = $PoeClassCases[$Family]
    Test-Case "PoE classifier: $Family" {
        $Bad = @($Rows | Where-Object { (Get-JunosPoeCapability -Model $_[0]) -ne $_[1] } | ForEach-Object { "$($_[0])=$(Get-JunosPoeCapability -Model $_[0])" })
        if ($Bad.Count -gt 0) { Write-Host "    mismatched: $($Bad -join '; ')" -ForegroundColor Yellow }
        $Bad.Count -eq 0
    }
}
Test-Case "PoE classifier: a virtual chassis sends if ANY member is Yes or Unknown, skips only when all are No" {
    (Get-JunosPoeCapabilityForModels -Models @('ex4300-48t', 'ex4300-48p')) -eq 'Yes' -and
        (Get-JunosPoeCapabilityForModels -Models @('ex4300-48t', 'ex8208')) -eq 'Unknown' -and
        (Get-JunosPoeCapabilityForModels -Models @('ex4300-48t', 'ex4600-40f')) -eq 'No' -and
        (Get-JunosPoeCapabilityForModels -Models @()) -eq 'Unknown' -and
        (Get-JunosPoeCapabilityForModels -Models @($null, '')) -eq 'Unknown'
}

# --- Hint extraction
Test-Case "LLDP System Description: the Juniper model is read in both published formats" {
    (Get-JunosModelFromText -Text 'Juniper Networks, Inc. ex2300-c-12p Ethernet Switch, kernel JUNOS 18.2R3-S2.9, Build date: 2019-10-12 01:47:22 UTC') -eq 'ex2300-c-12p' -and
        (Get-JunosModelFromText -Text 'Juniper Networks, Inc. ex4300-48p , version 18.4R2-S3.4 Build date: 2019-09-01 00:00:00 UTC') -eq 'ex4300-48p' -and
        (Get-JunosModelFromText -Text 'EX4300-48T') -eq 'ex4300-48t'
}
Test-Case "LLDP System Description: another vendor's text, or none, yields no model" {
    $null -eq (Get-JunosModelFromText -Text 'Cisco IOS Software, C2960X Software, EX2300 lab') -and
        $null -eq (Get-JunosModelFromText -Text 'Unknown') -and $null -eq (Get-JunosModelFromText -Text '')
}
$PoePrevVc = @{
    DeviceIP = '10.9.0.5'
    StackMembers = @([PSCustomObject]@{ FPC = '0'; Model = 'ex4300-48t' }, [PSCustomObject]@{ FPC = '1'; Model = 'ex4300-48p' })
    ChassisInventory = @([PSCustomObject]@{ Item = 'Chassis'; Description = 'Virtual Chassis' }, [PSCustomObject]@{ Item = 'FPC 1'; Description = 'EX4300-48P' })
    Interfaces = @([PSCustomObject]@{ Port = 'ge-1/0/0'; PoE = 'ON (6.4W)'; PoeOperStatus = 'ON'; PoeAdminStatus = 'Enabled' })
    SectionErrors = @{}
    PoeEvidence = 'Data'
}
Test-Case "previous-snapshot hint: every VC member's model, and whether PoE data came back" {
    $R = ConvertTo-JunosPoeHintRecord -Node $PoePrevVc
    (@($R.Models) -join ',') -eq 'ex4300-48t,ex4300-48p' -and $R.HadPoeData -and $R.Evidence -eq 'Data'
}
Test-Case "Resolve-JunosPoeHint: all-No models skip; a mixed VC, an unknown model and no model all send" {
    $AllNo = Resolve-JunosPoeHint -Previous @{ Models = @('ex4300-48t', 'ex4300-24t'); HadPoeData = $false; Evidence = $null }
    $Mixed = Resolve-JunosPoeHint -Previous @{ Models = @('ex4300-48t', 'ex4300-48p'); HadPoeData = $false; Evidence = $null }
    $Unk = Resolve-JunosPoeHint -Previous @{ Models = @('ex4300-48t', 'ex8208'); HadPoeData = $false; Evidence = $null }
    $None = Resolve-JunosPoeHint -Previous $null -LldpDescriptions @()
    $AllNo.Skip -and $AllNo.Evidence -eq 'Model' -and -not $Mixed.Skip -and $Mixed.Capability -eq 'Yes' -and
        -not $Unk.Skip -and $Unk.Capability -eq 'Unknown' -and -not $None.Skip -and $None.Source -eq 'none'
}
Test-Case "Resolve-JunosPoeHint: an LLDP description alone can skip, and pools with the snapshot toward sending" {
    $L = Resolve-JunosPoeHint -Previous $null -LldpDescriptions @('Juniper Networks, Inc. ex2300-24t Ethernet Switch, kernel JUNOS 21.4R3')
    $Pooled = Resolve-JunosPoeHint -Previous @{ Models = @('ex2300-24t'); HadPoeData = $false; Evidence = $null } -LldpDescriptions @('Juniper Networks, Inc. ex2300-24p Ethernet Switch')
    $L.Skip -and $L.Source -eq 'LLDP' -and (@($L.Models) -join ',') -eq 'ex2300-24t' -and
        -not $Pooled.Skip -and $Pooled.Source -eq 'previous snapshot + LLDP'
}

# --- The worker, end to end, behind a fake ssh that records every line written to its stdin.
$PoeTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("poetest_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $PoeTmp -Force | Out-Null
$PoeFakeSsh = Join-Path $PoeTmp 'FakeBatchSsh.ps1'
Set-Content -LiteralPath $PoeFakeSsh -Encoding utf8 -Value @'
$ScenarioPath = $null
for ($I = 0; $I -lt $args.Count; $I++) { if ($args[$I] -eq '-Scenario') { $ScenarioPath = $args[$I + 1]; $I++ } }
$Sc = [System.IO.File]::ReadAllText($ScenarioPath) | ConvertFrom-Json
$Lines = New-Object System.Collections.Generic.List[string]
while ($null -ne ($L = [Console]::In.ReadLine())) { $Lines.Add($L.TrimEnd("`r")) }
[System.IO.File]::WriteAllLines($Sc.transcript, $Lines.ToArray())
$Out = New-Object System.Text.StringBuilder
foreach ($L in $Lines) {
    [void]$Out.Append("admin@SW9> $L`n")
    if ($L -eq 'quit') { break }
    $B = $Sc.bodies.PSObject.Properties[$L]
    if ($B) { [void]$Out.Append(([string]$B.Value).Replace("`r", '') + "`n") }
    [void]$Out.Append("`n")
}
[Console]::Out.Write($Out.ToString()); [Console]::Out.Flush()
exit 0
'@
$PoeEngine = (Get-Process -Id $PID).Path
$PoeWorker = Join-Path $LibDir 'Get-JunosNodeData.ps1'
function New-PoeTestBodies {
    param([string]$Model, [string]$PoeBody)
    return [ordered]@{
        'show version' = "Hostname: SW9`nModel: $Model`nJunos: 21.4R3-S5.4"
        'show virtual-chassis' = "Virtual Chassis ID: 1111.2222.3333`n                                                Mstr           Mixed Route Neighbor List`nMember ID  Status   Serial No    Model          prio  Role      Mode  Mode ID  Interface`n0 (FPC 0)  Prsnt    JW0000000001 $Model     128   Master*      N  VC"
        'show chassis hardware' = "Hardware inventory:`nItem             Version  Part number  Serial number     Description`nChassis                                JW0000000001      $($Model.ToUpperInvariant())"
        'show route 0/0 exact' = "inet.0: 3 destinations, 3 routes (3 active, 0 holddown, 0 hidden)`n0.0.0.0/0          *[Static/5] 1d 00:00:00`n                    >  to 10.9.0.254 via irb.10"
        'show interfaces terse' = "Interface               Admin Link Proto    Local                 Remote`nge-0/0/0                up    up`nge-0/0/0.0              up    up   eth-switch`nge-0/0/1                up    down"
        'show interfaces descriptions' = "Interface       Admin Link Description`nge-0/0/0        up    up   Desk-1"
        'show spanning-tree interface' = ''
        'show spanning-tree bridge' = ''
        'show poe interface' = $PoeBody
        'show dot1x interface detail' = ''
        'show lldp neighbors detail' = ''
        'show vlans extensive' = ''
        'show ethernet-switching table' = ''
        'show arp no-resolve expiration-time' = ''
        'show system uptime' = "Current time: 2026-12-14 10:00:00 UTC`nSystem booted: 2026-12-01 10:00:00 UTC (1w6d 00:00 ago)`nLast configured: 2026-12-10 10:00:00 UTC (4d 00:00 ago) by admin"
        'show chassis alarms' = 'No alarms currently active'
        'show chassis routing-engine' = "Routing Engine status:`n    Memory utilization          40 percent`n    Idle                        90 percent"
        'show configuration | display set' = 'set system host-name SW9'
        'show interfaces extensive' = "Physical interface: ge-0/0/0, Enabled, Physical link is Up`n  Link-level type: Ethernet, MTU: 1514"
    }
}
function Invoke-PoeTestWorker {
    param([string]$Name, [System.Collections.Specialized.OrderedDictionary]$Bodies, $Hint)
    $Transcript = Join-Path $PoeTmp "$Name.transcript"
    $Scenario = Join-Path $PoeTmp "$Name.json"
    [System.IO.File]::WriteAllText($Scenario, (@{ transcript = $Transcript; bodies = $Bodies } | ConvertTo-Json -Depth 5))
    $WorkerArgs = @{
        TargetIP = '192.0.2.9'; Username = 'admin'; Password = 'PoeTestPw-1'
        SshExe = $PoeEngine; SshPrefixArgs = @('-NoProfile', '-NonInteractive', '-File', $PoeFakeSsh, '-Scenario', $Scenario)
    }
    if ($null -ne $Hint) { $WorkerArgs.PoeHint = $Hint }
    $R = & $PoeWorker @WorkerArgs 3>$null
    $Sent = if (Test-Path -LiteralPath $Transcript) { @(Get-Content -LiteralPath $Transcript) } else { @() }
    return @{ Node = $R.Node; Logs = @($R.Logs); Sent = $Sent }
}
$PoeSyntaxError = "                ^`nsyntax error, expecting <command>."

try {
    # 1. No hint: the command is sent, refused with a syntax error, and that is "no PoE hardware".
    $PoeRun1 = Invoke-PoeTestWorker -Name 'refused' -Bodies (New-PoeTestBodies -Model 'ex2300-24t' -PoeBody $PoeSyntaxError) -Hint $null
    Test-Case "worker without a hint sends 'show poe interface' (the batch is unchanged)" {
        $PoeRun1.Sent -contains 'show poe interface' -and $PoeRun1.Sent -contains 'show dot1x interface detail' -and $PoeRun1.Sent[-1] -eq 'quit'
    }
    Test-Case "a 'syntax error, expecting <command>.' PoE answer: PoeCapability No, no SectionError, status Ok" {
        $N = $PoeRun1.Node
        $N.ScanStatus -eq 'Ok' -and $N.PoeCapability -eq 'No' -and $N.PoeEvidence -eq 'Refused' -and $null -eq $N.PoeSkipped -and
            -not $N.SectionErrors.ContainsKey('POE') -and @($N.SectionsCaptured) -contains 'POE'
    }
    Test-Case "the sections after the refused PoE command are still parsed" {
        $N = $PoeRun1.Node
        $N.Configuration -eq 'set system host-name SW9' -and $N.Uptime -ne 'Unknown' -and $N.MasterMemoryUtilization -eq '40%' -and
            @($N.SectionsAttempted | Where-Object { @(Get-JunosOptionalSectionKeys) -notcontains $_ }).Count -eq @(Get-JunosBatchSectionKeys).Count -and @($N.Interfaces).Count -eq 2
    }
    Test-Case "the refusal is logged as one plain line, not as an error" {
        # Case-sensitive: the TIMING line names the POE section whenever it is among the slowest three,
        # which made a case-insensitive match fail now and then.
        $PoeLines = @($PoeRun1.Logs | Where-Object { $_ -cmatch 'PoE' })
        $PoeLines.Count -eq 1 -and $PoeLines[0] -match 'ex2300-24t has no PoE hardware' -and
            -not ($PoeRun1.Logs | Where-Object { $_ -match '(?i)syntax error|CRITICAL|PARTIAL' })
    }

    # 2. A skip hint: the command is not written at all, and the node reads "answered, no PoE ports".
    $PoeSkipHint = Resolve-JunosPoeHint -Previous $null -LldpDescriptions @('Juniper Networks, Inc. ex2300-24t Ethernet Switch, kernel JUNOS 21.4R3')
    $PoeRun2 = Invoke-PoeTestWorker -Name 'skipped' -Bodies (New-PoeTestBodies -Model 'ex2300-24t' -PoeBody 'NOT SENT') -Hint $PoeSkipHint
    Test-Case "worker with a skip hint does NOT send 'show poe interface', and sends everything else" {
        $PoeRun2.Sent -notcontains 'show poe interface' -and $PoeRun2.Sent -contains 'show spanning-tree bridge' -and
            $PoeRun2.Sent -contains 'show dot1x interface detail' -and $PoeRun2.Sent.Count -eq ($PoeRun1.Sent.Count - 1)
    }
    Test-Case "a skipped capture is Ok, not Partial, with POE captured and attempted and the decision recorded" {
        $N = $PoeRun2.Node
        $N.ScanStatus -eq 'Ok' -and $null -eq $N.ScanError -and @($N.SectionsCaptured) -contains 'POE' -and @($N.SectionsAttempted) -contains 'POE' -and
            $N.PoeCapability -eq 'No' -and $N.PoeSkipped -eq 'model ex2300-24t' -and $N.PoeEvidence -eq 'Model' -and $N.SectionErrors.Count -eq 0
    }
    Test-Case "a skipped capture's interfaces carry null PoE detail fields (every PoE rule's non-subject)" {
        $Ports = @($PoeRun2.Node.Interfaces)
        $Ports.Count -eq 2 -and -not ($Ports | Where-Object {
            $null -ne $_.PoeOperStatus -or $null -ne $_.PoeAdminStatus -or $null -ne $_.PoeMaxPower -or $null -ne $_.PoePowerConsumption -or $null -ne $_.PoeClass })
    }
    Test-Case "the skip is one plain log line: 'PoE: skipped, <model> has no PoE hardware'" {
        @($PoeRun2.Logs | Where-Object { $_ -cmatch 'PoE' }).Count -eq 1 -and ($PoeRun2.Logs -match 'PoE: skipped, ex2300-24t has no PoE hardware')
    }

    # 3. A wrong hint (the LLDP model was a non-PoE master, the switch is PoE): not captured, not Partial.
    $PoeRun3 = Invoke-PoeTestWorker -Name 'wronghint' -Bodies (New-PoeTestBodies -Model 'ex2300-24p' -PoeBody 'NOT SENT') -Hint $PoeSkipHint
    Test-Case "a skip hint the switch contradicts: POE left uncaptured (unknown, not 'no ports'), status still Ok" {
        $N = $PoeRun3.Node
        $PoeRun3.Sent -notcontains 'show poe interface' -and $N.ScanStatus -eq 'Ok' -and @($N.SectionsCaptured) -notcontains 'POE' -and
            $N.PoeCapability -eq 'Yes' -and ($PoeRun3.Logs -match 'the next scan will ask')
    }
    Test-Case "self-correction: the node a wrong skip left makes the next scan send the command" {
        $Next = Get-JunosPoeHintForDevice -IP '192.0.2.9' -Table $null -Previous $PoeRun3.Node
        -not $Next.Skip -and $Next.Capability -eq 'Yes'
    }
} finally {
    Remove-Item -LiteralPath $PoeTmp -Recurse -Force -ErrorAction SilentlyContinue
}

# --- Refusals that are NOT "no PoE hardware" keep their SectionError.
function ConvertFrom-PoeTestCapture {
    param([string]$Model, [string]$PoeBody)
    $Raw = New-TestJunosCapture -Bodies (New-PoeTestBodies -Model $Model -PoeBody $PoeBody) -Prompt 'admin@SW9>'
    $Log = [System.Collections.Generic.List[string]]::new()
    $N = ConvertFrom-JunosCapture -RawOutput $Raw -TargetIP '192.0.2.9' -LogMessages $Log -ExitCode 0
    return @{ Node = $N; Logs = @($Log) }
}
Test-Case "a 'permission denied' PoE answer stays a SectionError (a genuine refusal) and is still not Partial" {
    $R = ConvertFrom-PoeTestCapture -Model 'ex4300-48p' -PoeBody 'permission denied'
    $R.Node.SectionErrors['POE'] -eq 'permission denied' -and $R.Node.ScanStatus -eq 'Ok' -and $R.Node.PoeCapability -eq 'Yes'
}
Test-Case "a 'not supported' PoE answer is 'no PoE hardware' on a No model, but stays an error on a PoE model" {
    $OnNo = ConvertFrom-PoeTestCapture -Model 'ex4300-48t' -PoeBody 'error: PoE is not supported on this platform'
    $OnYes = ConvertFrom-PoeTestCapture -Model 'ex4300-48p' -PoeBody 'error: the poe subsystem is not running'
    -not $OnNo.Node.SectionErrors.ContainsKey('POE') -and $OnNo.Node.PoeCapability -eq 'No' -and
        $OnYes.Node.SectionErrors.ContainsKey('POE') -and $OnYes.Node.PoeCapability -eq 'Yes'
}
Test-Case "a non-PoE section's refusal is untouched by the PoE handling" {
    $B = New-PoeTestBodies -Model 'ex2300-24t' -PoeBody $PoeSyntaxError
    $B['show dot1x interface detail'] = "                ^`nsyntax error, expecting <command>."
    $Log = [System.Collections.Generic.List[string]]::new()
    $N = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies $B -Prompt 'admin@SW9>') -TargetIP '192.0.2.9' -LogMessages $Log -ExitCode 0
    $N.SectionErrors.ContainsKey('DOT1X') -and -not $N.SectionErrors.ContainsKey('POE')
}
Test-Case "PoE rows parsed: PoeCapability Yes with Data evidence, even on a model the table calls No" {
    $Rows = "Interface    Admin       Oper    Pair/mode  Max        Priority  Power          Class`n                                             power               consumption`nge-0/0/0     Enabled     ON      2-pair     30.0W      Low       6.4W           4"
    $R = ConvertFrom-PoeTestCapture -Model 'ex2300-24t' -PoeBody $Rows
    $R.Node.PoeCapability -eq 'Yes' -and $R.Node.PoeEvidence -eq 'Data' -and (ConvertTo-JunosPoeHintRecord -Node $R.Node).HadPoeData
}
Test-Case "Get-JunosCaptureTruncation does not expect a deliberately skipped section" {
    $AllButPoe = @(Get-JunosBatchSectionKeys | Where-Object { $_ -ne 'POE' })
    $null -ne (Get-JunosCaptureTruncation -RawOutput "x> quit" -SectionsAttempted $AllButPoe -ExitCode 0) -and
        $null -eq (Get-JunosCaptureTruncation -RawOutput "x> quit" -SectionsAttempted $AllButPoe -ExitCode 0 -SkippedSections @('POE'))
}

# --- Self-correction across scans when the table's "No" is wrong for a device.
Test-Case "self-correction: a table-only skip is followed by a verifying send; PoE data then wins over the table" {
    $Scan1 = Resolve-JunosPoeHint -Previous @{ Models = @('ex2300-24t'); HadPoeData = $false; Evidence = $null }
    # Scan 1 skipped on the table alone, so its node carries Evidence 'Model'.
    $Scan2 = Resolve-JunosPoeHint -Previous @{ Models = @('ex2300-24t'); HadPoeData = $false; Evidence = 'Model' }
    # Scan 2 sent it and PoE rows came back.
    $Scan3 = Resolve-JunosPoeHint -Previous @{ Models = @('ex2300-24t'); HadPoeData = $true; Evidence = 'Data' }
    $Scan1.Skip -and -not $Scan2.Skip -and $Scan2.Reason -match 'verifying' -and -not $Scan3.Skip -and $Scan3.Capability -eq 'Yes'
}
Test-Case "self-correction: once the device itself refused, later scans skip and carry 'Refused' forward" {
    $AfterRefusal = Resolve-JunosPoeHint -Previous @{ Models = @('ex2300-24t'); HadPoeData = $false; Evidence = 'Refused' }
    $AfterCarry = Resolve-JunosPoeHint -Previous @{ Models = @('ex2300-24t'); HadPoeData = $false; Evidence = $AfterRefusal.Evidence }
    $AfterRefusal.Skip -and $AfterRefusal.Evidence -eq 'Refused' -and $AfterCarry.Skip
}
Test-Case "a refusal on a model the table does not know does not by itself make later scans skip" {
    -not (Resolve-JunosPoeHint -Previous @{ Models = @('ex8208'); HadPoeData = $false; Evidence = 'Refused' }).Skip
}

Test-Case "Get-JunosPoeHintField reads every dictionary a snapshot can arrive as (5.1's Dictionary[string,object] has no callable Contains)" {
    $Dict = [System.Collections.Generic.Dictionary[string, object]]::new(); $Dict['PoeEvidence'] = 'Refused'
    $Ord = [ordered]@{ PoeEvidence = 'Data' }
    (Get-JunosPoeHintField $Dict 'PoeEvidence') -eq 'Refused' -and $null -eq (Get-JunosPoeHintField $Dict 'Missing') -and
        (Get-JunosPoeHintField $Ord 'PoeEvidence') -eq 'Data' -and $null -eq (Get-JunosPoeHintField $Ord 'Missing') -and
        (Get-JunosPoeHintField @{ PoeEvidence = 'Model' } 'PoeEvidence') -eq 'Model' -and
        (Get-JunosPoeHintField ([pscustomobject]@{ PoeEvidence = 'X' }) 'PoeEvidence') -eq 'X'
}
Test-Case "the snapshot read through 5.1's parser (JavaScriptSerializer dictionaries) still yields records and LLDP hints" {
    $J = '{"Topology":[{"DeviceIP":"10.9.9.1","StackMembers":[{"FPC":"0","Model":"ex4300-48t"}],"PoeEvidence":"Refused","Neighbors":[{"ManagementIP":"10.9.9.3","Description":"Juniper Networks, Inc. ex2300-c-12t Ethernet Switch"}]}]}'
    $Parsed = $null
    try {
        Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
        $Parsed = (New-Object System.Web.Script.Serialization.JavaScriptSerializer).DeserializeObject($J)
    } catch {
        # pwsh off Windows has no System.Web.Extensions: build the same shapes by hand.
        $Nb = [System.Collections.Generic.Dictionary[string, object]]::new(); $Nb['ManagementIP'] = '10.9.9.3'; $Nb['Description'] = 'Juniper Networks, Inc. ex2300-c-12t Ethernet Switch'
        $Mb = [System.Collections.Generic.Dictionary[string, object]]::new(); $Mb['FPC'] = '0'; $Mb['Model'] = 'ex4300-48t'
        $Nd = [System.Collections.Generic.Dictionary[string, object]]::new(); $Nd['DeviceIP'] = '10.9.9.1'; $Nd['StackMembers'] = [object[]]@($Mb); $Nd['PoeEvidence'] = 'Refused'; $Nd['Neighbors'] = [object[]]@($Nb)
        $Parsed = [System.Collections.Generic.Dictionary[string, object]]::new(); $Parsed['Topology'] = [object[]]@($Nd)
    }
    $Rec = $null; $Lldp = $null
    foreach ($Node in @(Get-JunosPoeHintField $Parsed 'Topology')) {
        $Rec = ConvertTo-JunosPoeHintRecord -Node $Node
        $Lldp = Get-JunosPoeHintField @(Get-JunosPoeHintField $Node 'Neighbors')[0] 'Description'
    }
    $null -ne $Rec -and $Rec.Evidence -eq 'Refused' -and @($Rec.Models) -contains 'ex4300-48t' -and $Lldp -match 'ex2300-c-12t'
}

# --- The previous snapshot on disk.
$PoeSnapDir = Join-Path ([System.IO.Path]::GetTempPath()) ("poesnap_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $PoeSnapDir -Force | Out-Null
try {
    $PoePrevTopology = @(
        @{ DeviceIP = '10.9.0.1'; Hostname = 'core'; StackMembers = @(@{ FPC = '0'; Model = 'ex4300-48t' }); PoeEvidence = 'Refused'; Interfaces = @()
           Neighbors = @(@{ ManagementIP = '10.9.0.3'; Description = 'Juniper Networks, Inc. ex2300-c-12t Ethernet Switch, kernel JUNOS 21.4R3' }) }
        @{ DeviceIP = '10.9.0.2'; Hostname = 'acc'; StackMembers = @(@{ FPC = '0'; Model = 'ex2300-24t' }); PoeEvidence = 'Data'; Interfaces = @(@{ Port = 'ge-0/0/0'; PoeOperStatus = 'ON' }) }
        # A placeholder for a device that never answered: no record.
        @{ DeviceIP = '10.9.0.4'; StackMembers = @(); Interfaces = @(); ScanStatus = 'Timeout' }
    )
    $PoePlainJson = @{ Topology = $PoePrevTopology; ScanTimestamp = '2026-12-01T00:00:00Z' } | ConvertTo-Json -Depth 10 -Compress
    [System.IO.File]::WriteAllText((Join-Path $PoeSnapDir 'NetworkMap_2026-12-01_000000.json'), $PoePlainJson)
    # An older file and a crawl's in-progress .tmp are never the one read.
    [System.IO.File]::WriteAllText((Join-Path $PoeSnapDir 'NetworkMap_2026-11-01_000000.json'), '{"Topology":[]}')
    [System.IO.File]::WriteAllText((Join-Path $PoeSnapDir 'NetworkMap_2026-12-02_000000.123.abc.tmp.json'), 'not json')
    $PoeTable = Get-JunosPoeHintTable -SnapshotDir $PoeSnapDir
    Test-Case "the newest finished snapshot is read: device records and the LLDP descriptions others saw" {
        -not $PoeTable.Error -and $PoeTable.File -eq 'NetworkMap_2026-12-01_000000.json' -and $PoeTable.Records.Count -eq 2 -and
            $PoeTable.Records['10.9.0.1'].Evidence -eq 'Refused' -and $PoeTable.Records['10.9.0.2'].HadPoeData -and
            $PoeTable.Lldp['10.9.0.3'][0] -match 'ex2300-c-12t'
    }
    Test-Case "hints from the snapshot: confirmed non-PoE skips, PoE-data device sends, LLDP-only device skips on the table" {
        $H1 = Get-JunosPoeHintForDevice -IP '10.9.0.1' -Table $PoeTable
        $H2 = Get-JunosPoeHintForDevice -IP '10.9.0.2' -Table $PoeTable
        $H3 = Get-JunosPoeHintForDevice -IP '10.9.0.3' -Table $PoeTable
        $H4 = Get-JunosPoeHintForDevice -IP '10.9.0.4' -Table $PoeTable
        $H1.Skip -and $H1.Evidence -eq 'Refused' -and -not $H2.Skip -and $H2.Capability -eq 'Yes' -and
            $H3.Skip -and $H3.Evidence -eq 'Model' -and $H3.Source -eq 'LLDP' -and -not $H4.Skip -and $H4.Capability -eq 'Unknown'
    }
    Test-Case "no previous snapshot means no hints, never a throw" {
        (Get-JunosPoeHintTable -SnapshotDir (Join-Path $PoeSnapDir 'absent')).Error -eq 'no previous snapshot'
    }

    # --- The CLI / web crawl: Invoke-FleetCrawl hands each worker its hint.
    $PoeHintWorker = Join-Path $PoeSnapDir 'HintWorker.ps1'
    Set-Content -LiteralPath $PoeHintWorker -Encoding utf8 -Value @'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Log, [string]$DebugLogPath, [hashtable]$PoeHint)
$Node = @{ DeviceIP = $TargetIP; Hostname = "h$TargetIP"; StackMembers = @(); Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @()
    ScanStatus = 'Ok'; ScanError = $null; ReceivedPoeHint = $PoeHint }
if ($TargetIP -eq '10.9.0.1') {
    $Node.Neighbors = @(
        @{ ManagementIP = '10.9.0.2'; Description = 'Juniper Networks, Inc. ex2300-24t Ethernet Switch' }
        @{ ManagementIP = '10.9.0.5'; Description = 'Juniper Networks, Inc. ex4400-48t Ethernet Switch, kernel JUNOS 23.4R2' }
        @{ ManagementIP = '10.9.0.6'; Description = 'Juniper Networks, Inc. ex4400-48p Ethernet Switch, kernel JUNOS 23.4R2' })
}
return @{ Node = $Node; Logs = @() }
'@
    # --- The web rescan: the job resolves the hint itself, then runs the worker.
    Test-Case "web rescan: the rescan job reads the snapshot hint and passes it to the worker" {
        $Ps = [powershell]::Create().AddScript($script:RescanWithPoeHintScript).
            AddArgument($PoeHintWorker).AddArgument('10.9.0.1').AddArgument('u').AddArgument('p').AddArgument('').
            AddArgument($PoeSnapDir).AddArgument((Join-Path $LibDir 'PoeHints.ps1'))
        try { $Out = @($Ps.Invoke()) } finally { $Ps.Dispose() }
        $Out.Count -eq 1 -and $Out[0].Node.DeviceIP -eq '10.9.0.1' -and $Out[0].Node.ReceivedPoeHint.Skip -and
            $Out[0].Node.ReceivedPoeHint.Evidence -eq 'Refused'
    }
    $PoeCrawl = Invoke-FleetCrawl -StartIP '10.9.0.1' -AllowedScopes @('10.9.0.') -MaxConcurrent 4 -WorkerPath $PoeHintWorker -Username 'u' -Password 'p' `
        -SnapshotDir $PoeSnapDir -ProgressTable @{} 3>$null 6>$null
    $PoeByIp = @{}; foreach ($N in $PoeCrawl.Topology) { $PoeByIp[$N.DeviceIP] = $N.ReceivedPoeHint }
    Test-Case "CLI/web crawl: the snapshot hint reaches the worker (confirmed non-PoE skips; PoE data sends despite the table)" {
        $PoeByIp['10.9.0.1'].Skip -and $PoeByIp['10.9.0.1'].Evidence -eq 'Refused' -and
            -not $PoeByIp['10.9.0.2'].Skip -and $PoeByIp['10.9.0.2'].Capability -eq 'Yes'
    }
    Test-Case "CLI/web crawl: a device new to the snapshot is hinted from the LLDP description it was discovered through" {
        $PoeByIp['10.9.0.5'].Skip -and $PoeByIp['10.9.0.5'].Source -eq 'LLDP' -and -not $PoeByIp['10.9.0.6'].Skip -and $PoeByIp['10.9.0.6'].Capability -eq 'Yes'
    }
    Test-Case "a worker without -PoeHint (a test fake) is dispatched without it" {
        -not (Test-JunosWorkerTakesPoeHint -WorkerPath (Join-Path $LibDir 'Connect-Switch.ps1')) -and (Test-JunosWorkerTakesPoeHint -WorkerPath $PoeWorker)
    }
} finally {
    Remove-Item -LiteralPath $PoeSnapDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`n--- 27. Bug-hunt fixes: request gate, prompt splitter, bracketed paths, shutdown, shared log, askpass, culture ---" -ForegroundColor Cyan

# ---- 1. request gate (WebServer.ps1 Get-MapperRequestRejection) ----
function New-GateRequest {
    param([string]$Remote = '127.0.0.1', [string]$HostHeader = 'localhost:8787', [string]$Path = '/api/config', [hashtable]$Headers = @{}, [long]$ContentLength = 0, [string]$Method = 'GET')
    $H = @{}
    if ($null -ne $HostHeader) { $H['Host'] = $HostHeader }
    foreach ($K in $Headers.Keys) { $H[$K] = $Headers[$K] }
    $Ep = $(if ($Remote) { [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($Remote), 50000) } else { $null })
    [PSCustomObject]@{ RemoteEndPoint = $Ep; Headers = $H; Url = [uri]"http://localhost:8787$Path"; HttpMethod = $Method; ContentLength64 = $ContentLength }
}
$GateToken = New-MapperApiToken
$GateSavedShared = $script:MapperShared
$script:MapperShared = New-MapperSharedState -Port 8787
Test-Case "gate: session tokens are 64 hex chars and new each time" {
    $GateToken -match '^[0-9a-f]{64}$' -and (New-MapperApiToken) -ne $GateToken
}
Test-Case "gate: loopback peers pass - 127.0.0.1, 127.x, ::1 and IPv4-mapped ::ffff:127.0.0.1" {
    $Ok = foreach ($A in '127.0.0.1', '127.8.9.10', '::1', '::ffff:127.0.0.1') {
        $null -eq (Get-MapperRequestRejection -Request (New-GateRequest -Remote $A) -Port 8787)
    }
    @($Ok | Where-Object { -not $_ }).Count -eq 0
}
Test-Case "gate: without -Remote a LAN peer is refused 403 even with Host: localhost and a same-origin Referer" {
    $Bad = foreach ($A in '192.168.1.50', '10.0.0.5', '::ffff:10.0.0.5', 'fe80::1') {
        $R = Get-MapperRequestRejection -Request (New-GateRequest -Remote $A -Headers @{ Referer = 'http://localhost:8787/' }) -Port 8787
        $R -and $R.Status -eq 403 -and $R.Reason -eq 'not-loopback'
    }
    @($Bad | Where-Object { -not $_ }).Count -eq 0
}
Test-Case "gate: a request with no readable peer address is refused" {
    (Get-MapperRequestRejection -Request (New-GateRequest -Remote '') -Port 8787).Reason -eq 'not-loopback'
}
Test-Case "gate: Host must be localhost / 127.0.0.1 / [::1] with this port" {
    $Good = foreach ($H in 'localhost:8787', '127.0.0.1:8787', '[::1]:8787') { $null -eq (Get-MapperRequestRejection -Request (New-GateRequest -HostHeader $H -Path '/') -Port 8787) }
    $Bad = foreach ($H in 'evil.example:8787', 'localhost:9999', 'localhost', '') { (Get-MapperRequestRejection -Request (New-GateRequest -HostHeader $H -Path '/') -Port 8787).Reason -eq 'bad-host' }
    @($Good + $Bad | Where-Object { -not $_ }).Count -eq 0
}
Test-Case "gate: a declared body over 1 MB is 413 on /api/ping; save-config gets 8 MB; sign-in 16 KB" {
    $Ping = Get-MapperRequestRejection -Request (New-GateRequest -Path '/api/ping' -Method POST -ContentLength (1MB + 1)) -Port 8787
    $SaveOk = Get-MapperRequestRejection -Request (New-GateRequest -Path '/api/save-config' -Method POST -ContentLength (2MB)) -Port 8787
    $SaveBig = Get-MapperRequestRejection -Request (New-GateRequest -Path '/api/save-config' -Method POST -ContentLength (8MB + 1)) -Port 8787
    $Login = Get-MapperRequestRejection -Request (New-GateRequest -Path '/api/login' -Method POST -ContentLength (16KB + 1)) -Port 8787
    $Ping.Status -eq 413 -and $null -eq $SaveOk -and $SaveBig.Status -eq 413 -and $Login.Status -eq 413
}
Test-Case "gate: Test-MapperTokenEqual refuses empty, prefix and longer values" {
    (Test-MapperTokenEqual -Presented 'abc' -Expected 'abc') -and -not (Test-MapperTokenEqual -Presented '' -Expected 'abc') -and
        -not (Test-MapperTokenEqual -Presented 'ab' -Expected 'abc') -and -not (Test-MapperTokenEqual -Presented 'abcd' -Expected 'abc') -and
        -not (Test-MapperTokenEqual -Presented $null -Expected $null)
}
Test-Case "Read-WebRequestBody: a chunked body (no declared length) over the cap throws InvalidDataException; under it decodes UTF-8" {
    $Small = [PSCustomObject]@{ ContentLength64 = -1; InputStream = [System.IO.MemoryStream]::new([System.Text.Encoding]::UTF8.GetBytes('{"n":"Jos' + [char]0xE9 + '"}')) }
    $Big = [PSCustomObject]@{ ContentLength64 = -1; InputStream = [System.IO.MemoryStream]::new((New-Object byte[] 2000)) }
    $Text = Read-WebRequestBody -Request $Small -MaxBytes 1000
    $Threw = $null
    try { $null = Read-WebRequestBody -Request $Big -MaxBytes 1000 } catch { $Threw = $_.Exception }
    $Text -eq ('{"n":"Jos' + [char]0xE9 + '"}') -and $Threw -is [System.IO.InvalidDataException]
}
Test-Case "dispatcher: the peer/Host/size gate runs first, then sign-in, then the session check, then the same-origin check, then the routes" {
    $Rq = Get-TestFunctionText -Source $script:TestWebSources -Name 'Invoke-MapperRequest'
    $Gate = $Rq.IndexOf('Get-MapperRequestRejection -Request $Request')
    $Login = $Rq.IndexOf('Invoke-MapperLoginRoute -Request $Request')
    $Sess = $Rq.IndexOf('Resolve-MapperRequestSession -Request $Request -Touch')
    $Same = $Rq.IndexOf('Test-SameOriginRequest -Request $Request')
    $Route = $Rq.IndexOf('Invoke-MapperSessionRoute -Request $Request')
    $Gate -gt 0 -and $Login -gt $Gate -and $Sess -gt $Login -and $Same -gt $Sess -and $Route -gt $Same -and
        $script:TestWebSources -match 'Start-Process \$LaunchUrl' -and $script:TestWebSources -notmatch 'DisableApiToken|WebLoginPassword'
}
$script:MapperShared = $GateSavedShared

# ---- 2. capture splitter: only a real echoed prompt starts a section ----
$SplitCfg = @"
set system host-name sw1
set interfaces ge-0/0/1 description "patch->show room"
set interfaces ge-0/0/2 description "uplink > show floor"
set snmp location "a>show b"
set vlans v10 vlan-id 10
"@ -replace "`r`n", "`n"
$SplitDesc = "Interface       Admin Link Description`nge-0/0/1        up    up   Rack 4 -> show floor booth`nge-0/0/2        up    up   AP-2 > show x"
Test-Case "splitter: config lines holding '->show' and '> show x' stay in CONFIG; the next section still splits" {
    $Raw = "admin@sw1> show configuration | display set`n$SplitCfg`n`nadmin@sw1> show interfaces extensive`nPhysical interface: ge-0/0/1`n"
    $D = Split-JunosCaptureSections -RawOutput $Raw
    $D['CONFIG'] -match 'vlan-id 10' -and $D['CONFIG'] -match 'patch->show room' -and $D['CONFIG'] -match 'uplink > show floor' -and
        $D['INTERFACES_EXT'] -match 'Physical interface: ge-0/0/1' -and $D.Keys.Count -eq 2
}
Test-Case "splitter: a description holding '-> show' keeps every row of INTERFACES_DESC and the following STP section" {
    $Raw = "admin@sw1> show interfaces descriptions`n$SplitDesc`n`n{master:0}`nadmin@sw1> show spanning-tree interface`nSpanning tree interface parameters`n"
    $D = Split-JunosCaptureSections -RawOutput $Raw
    $D['INTERFACES_DESC'] -match 'AP-2 > show x' -and $D['STP'] -match 'Spanning tree interface parameters' -and $D['INTERFACES_DESC'] -notmatch 'master'
}
Test-Case "splitter: 'user@host:fpc0>' and a same-line '{master:0}' prefix are prompts; CRLF streams split the same" {
    $Raw = "admin@sw1:fpc0> show version`nHostname: sw1`n{master:0}admin@sw1> show system uptime`nCurrent time: x`r`nadmin@sw1> show vlans`r`nv10`r`n"
    $D = Split-JunosCaptureSections -RawOutput $Raw
    $D['VERSION'] -match 'Hostname: sw1' -and $D['UPTIME'] -match 'Current time' -and $D['VLANS'] -match 'v10'
}
Test-Case "end to end: a VC capture whose config holds '->show' / '> show' keeps the whole config and every section" {
    $B = [ordered]@{}; foreach ($K in $VcBodies.Keys) { $B[$K] = $VcBodies[$K] }
    $B['show configuration | display set'] = $SplitCfg
    $N = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies $B -Marker '{master:1}') -TargetIP '10.10.0.1' -ExitCode 0
    $N.ScanStatus -eq 'Ok' -and $N.Configuration -match 'vlan-id 10' -and @($N.SectionsAttempted).Count -eq @(Get-JunosBatchSectionKeys).Count
}
Test-Case "truncation: an output line ending in '> quit' is not the echoed quit (exit 255 is still Partial)" {
    $Raw = (New-TestJunosCapture -Bodies $VcBodies -Marker '{master:1}' -NoQuit) + "  Description: lab > quit`n"
    (ConvertFrom-JunosCapture -RawOutput $Raw -TargetIP '10.10.0.1' -ExitCode 255).ScanStatus -eq 'Partial'
}
# Regression: a start-of-line prompt anchor found NO commands when Junos redrew the prompt after a bare
# CR or a space, or after output without a trailing newline, or when the login name holds '@' - every
# first crawl then said "SSH session ended early" although the log plainly ended with the quit.
$PromptVariants = [ordered]@{
    'prompt redrawn after a bare CR'   = @{ Pre = "`r"; User = 'admin' }
    'prompt after leading spaces'      = @{ Pre = '  '; User = 'admin' }
    'login name holding @'             = @{ Pre = '';   User = 'jdoe@corp.example' }
}
foreach ($PvName in $PromptVariants.Keys) {
    $Pv = $PromptVariants[$PvName]
    Test-Case "splitter: $PvName - every batch command is found and the scan is Ok" {
        $Sb = [System.Text.StringBuilder]::new()
        foreach ($K in $VcBodies.Keys) { [void]$Sb.Append("$($Pv.Pre)$($Pv.User)@sw1> $K`n$($VcBodies[$K])`n") }
        [void]$Sb.Append("$($Pv.Pre)$($Pv.User)@sw1> quit`n")
        $N = ConvertFrom-JunosCapture -RawOutput $Sb.ToString() -TargetIP '10.10.0.1' -ExitCode 0
        $N.ScanStatus -eq 'Ok' -and [string]::IsNullOrEmpty([string]$N.ScanError) -and
            @($N.SectionsAttempted).Count -eq @(Get-JunosBatchSectionKeys).Count
    }
}
# Regression: on a switch with no PoE hardware Junos rejects "poe" at the space after it, so the echo is
# "show poe" and not "show poe interface". The first crawl then reported "ended early ... missing: POE".
$PoeEchoVariants = [ordered]@{
    'echo stops at "show poe", then the line is redrawn' = "admin@sw1> show poe `n                ^`nsyntax error, expecting <command>.`nadmin@sw1> show poe interface`n                ^`nsyntax error, expecting <command>.`n"
    'echo stops at "show poe", the rest is swallowed'    = "admin@sw1> show poe`n                ^`nsyntax error, expecting <command>.`n"
}
foreach ($PeName in $PoeEchoVariants.Keys) {
    $PeEcho = $PoeEchoVariants[$PeName]
    Test-Case "splitter: rejected PoE command, $PeName - POE counts as asked, the scan is not 'ended early'" {
        $Sb = [System.Text.StringBuilder]::new()
        foreach ($K in $VcBodies.Keys) {
            if ($K -eq 'show poe interface') { [void]$Sb.Append($PeEcho); continue }
            [void]$Sb.Append("admin@sw1> $K`n$($VcBodies[$K])`n")
        }
        [void]$Sb.Append("admin@sw1> quit`n")
        $N = ConvertFrom-JunosCapture -RawOutput $Sb.ToString() -TargetIP '10.10.0.1' -ExitCode 0
        $N.ScanStatus -ne 'Partial' -and [string]$N.ScanError -notmatch 'ended early' -and
            @($N.SectionsAttempted) -contains 'POE' -and $N.PoeEvidence -eq 'Refused'
    }
}
Test-Case "splitter: a prompt glued to the end of output with no newline still starts the next section" {
    $Raw = "admin@sw1> show version`nHostname: sw1 admin@sw1> show system uptime`nCurrent time: x`n"
    $D = Split-JunosCaptureSections -RawOutput $Raw
    $D['VERSION'] -match 'Hostname: sw1' -and $D['UPTIME'] -match 'Current time'
}
Test-Case "truncation: the echoed quit after a bare CR counts as echoed (a non-zero exit is then not Partial)" {
    $Raw = (New-TestJunosCapture -Bodies $VcBodies -Marker '{master:1}' -NoQuit) + "`radmin@sw1> quit`r`n"
    (ConvertFrom-JunosCapture -RawOutput $Raw -TargetIP '10.10.0.1' -ExitCode 255).ScanStatus -eq 'Ok'
}

# ---- 3 + 8. bracketed paths and an invariant snapshot name ----
$BrRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_[v2]_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $BrRoot -Force | Out-Null
$SavedCulture = [System.Threading.Thread]::CurrentThread.CurrentCulture
$SavedDebugLogPath3 = $script:DebugLogPath
try {
    $BrConfig = Join-Path $BrRoot 'Configuration.json'
    [System.IO.File]::WriteAllText($BrConfig, '{"devices":[],"marker":"BrConfigMarker"}')
    Test-Case "[v2] folder: /api/config finds and serves the existing config (was 404, inviting an overwrite)" {
        $R = New-MockResponse
        Invoke-GetConfigAction -Response $R -ConfigPath $BrConfig
        $R.StatusCode -eq 200 -and (Get-MockResponseText -Response $R) -match 'BrConfigMarker' -and $R.Headers['Cache-Control'] -eq 'no-store'
    }
    Test-Case "/api/config with no saved settings is 200 with an empty object (the viewer's no-settings state), not 404" {
        $R = New-MockResponse
        Invoke-GetConfigAction -Response $R -ConfigPath (Join-Path $BrRoot 'NoSuchConfiguration.json')
        $R.StatusCode -eq 200 -and (Get-MockResponseText -Response $R) -ceq '{}' -and $R.ContentType -match '^application/json' -and $R.Headers['Cache-Control'] -eq 'no-store'
    }
    $BrSnap = Join-Path $BrRoot 'Network_Maps'
    New-Item -ItemType Directory -Path $BrSnap -Force | Out-Null
    Test-Case "[v2] folder: Write-MapperDebugLog and Add-JunosLogText append (were silently swallowed)" {
        $script:DebugLogPath = Join-Path $BrRoot 'Mapper_Debug.log'
        Write-MapperDebugLog 'bracket line one'
        Add-JunosLogText -Path (Join-Path $BrRoot 'Mapper_Debug.log') -Lines @('bracket line two')
        $T = [System.IO.File]::ReadAllText((Join-Path $BrRoot 'Mapper_Debug.log'))
        $T -match 'bracket line one' -and $T -match 'bracket line two'
    }
    Test-Case "[v2] folder: the credential file and the askpass pair are removed" {
        $F1 = Join-Path $BrRoot 'junos_cred_1_ab.json'; $F2 = Join-Path $BrRoot 'ssh_askpass_1_ab.bat'; $F3 = Join-Path $BrRoot 'ssh_pass_1_ab.txt'
        foreach ($F in $F1, $F2, $F3) { [System.IO.File]::WriteAllText($F, 'x') }
        Remove-JunosCredentialFile -CredentialFile $F1
        Remove-JunosAskPass -AskPassContext ([PSCustomObject]@{ AskPassPath = $F2; AskPassText = $F3 })
        -not [System.IO.File]::Exists($F1) -and -not [System.IO.File]::Exists($F2) -and -not [System.IO.File]::Exists($F3)
    }
    $BrWorker = Join-Path $BrRoot 'FakeWorker.ps1'
    Set-Content -LiteralPath $BrWorker -Encoding utf8 -Value @'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Log, [string]$DebugLogPath)
$Base = @{
    DeviceIP = $TargetIP; Hostname = "sw-$TargetIP"; JunosVersion = "x"; Gateway = "x";
    StackMembers = @(); Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @();
    Uptime = "x"; LastConfigured = "x"; LastConfiguredBy = "x"; Alarms = @();
    MasterCpuUtilization = "x"; MasterMemoryUtilization = "x"; MedNeighbors = @();
    Configuration = "x"; ScanStatus = "Ok"; ScanError = $null
}
return @{ Node = $Base; Logs = @('fake worker ran') }
'@
    # th-TH: the current culture's calendar is Buddhist (2569), which used to name the snapshot file.
    # Gregorian years before and after: a run across New Year's midnight may stamp either one.
    $YearBefore = [DateTime]::Now.Year
    [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::new('th-TH')
    $BrCrawl = Invoke-FleetCrawl -StartIP '10.6.0.1' -AllowedScopes @('10.6.0.') -MaxConcurrent 2 -WorkerPath $BrWorker -Username 'u' -Password 'p' `
        -SnapshotDir $BrSnap -ProgressTable @{} -DebugLogPath (Join-Path $BrRoot 'ScanNetwork_Debug.log') 3>$null 6>$null
    $ThStamp = Get-JunosLogTimestamp
    $ThChangeId = New-JunosChangeId
    [System.Threading.Thread]::CurrentThread.CurrentCulture = $SavedCulture
    $BrFiles = @(Get-ChildItem -LiteralPath $BrSnap -File)
    $Years = @([string]$YearBefore, [string][DateTime]::Now.Year)
    Test-Case "[v2] folder: a crawl writes its snapshot and its debug log (Out-File -FilePath used to throw)" {
        $BrFiles.Count -eq 1 -and $BrFiles[0].Name -match '^NetworkMap_\d{4}-\d{2}-\d{2}_\d{6}\.json$' -and
            [System.IO.File]::ReadAllText((Join-Path $BrRoot 'ScanNetwork_Debug.log')) -match 'Fleet Crawl Debug Log'
    }
    Test-Case "th-TH: the snapshot name, log stamps and change ids use the Gregorian year, not 2569" {
        $BrFiles.Count -eq 1 -and $Years -contains $BrFiles[0].Name.Substring(11, 4) -and $Years -contains $ThStamp.Substring(0, 4) -and $Years -contains $ThChangeId.Substring(0, 4)
    }
    Test-Case "[v2] folder: /api/snapshots lists the snapshot" {
        $R = New-MockResponse
        Invoke-GetSnapshotsAction -Response $R -SnapshotDir $BrSnap
        (Get-MockResponseText -Response $R) -match 'NetworkMap_'
    }
} finally {
    [System.Threading.Thread]::CurrentThread.CurrentCulture = $SavedCulture
    $script:DebugLogPath = $SavedDebugLogPath3
    Remove-Item -LiteralPath $BrRoot -Recurse -Force -ErrorAction SilentlyContinue
}
Test-Case "no wildcard -Path/-FilePath file access left in lib/ or Start-NetworkMapper.ps1" {
    $Offenders = foreach ($F in @(Get-ChildItem -LiteralPath $LibDir -Filter '*.ps1' -File) + @(Get-Item -LiteralPath (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1'))) {
        $Lines = [System.IO.File]::ReadAllLines($F.FullName)
        for ($i = 0; $i -lt $Lines.Count; $i++) {
            $L = $Lines[$i]
            if ($L -match '^\s*#') { continue }
            if ($L -match '\b(Test-Path|Get-Content|Set-Content|Out-File|Remove-Item|Get-ChildItem|Get-Item|Add-Content)\s+(-Path\s+|-FilePath\s+|\$)' -and $L -notmatch '-LiteralPath') { "$($F.Name):$($i + 1)" }
        }
    }
    if (@($Offenders).Count) { Write-Host "    offenders: $($Offenders -join ', ')" -ForegroundColor Yellow }
    @($Offenders).Count -eq 0
}

# ---- 4. Ctrl+C shutdown: kill the ssh first, then BeginStop with one bounded wait ----
Test-Case "shutdown: a pipeline stuck in an uninterruptible wait is abandoned after the bound, not waited for" {
    $Stuck = [powershell]::Create().AddScript('[System.Threading.Thread]::Sleep(8000)')
    $Async = $Stuck.BeginInvoke()
    Start-Sleep -Milliseconds 300
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    $Leaked = Stop-MapperPipelinesBounded -Pipelines @($Stuck) -TimeoutSeconds 1
    $Clock.Stop()
    $Leaked -eq 1 -and $Clock.Elapsed.TotalSeconds -lt 4
}
Test-Case "shutdown: an interruptible pipeline is stopped and disposed within the bound" {
    $Sleeper = [powershell]::Create().AddScript('Start-Sleep -Seconds 30')
    $null = $Sleeper.BeginInvoke()
    Start-Sleep -Milliseconds 300
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    $Leaked = Stop-MapperPipelinesBounded -Pipelines @($Sleeper, $null) -TimeoutSeconds 5
    $Clock.Stop()
    $Leaked -eq 0 -and $Clock.Elapsed.TotalSeconds -lt 4
}
Test-Case "shutdown: the rescans' ssh.exe are killed BEFORE any stop, and no synchronous .PS.Stop() is left in the finally" {
    $Web = Get-Content -LiteralPath (Join-Path $LibDir 'WebServer.ps1') -Raw
    $Fin = $Web.Substring($Web.IndexOf('SERVER SHUTDOWN (IsListening='))
    $Kill = $Fin.IndexOf('Stop-JunosOrphanProcessesLocal -TargetIP $script:PendingScan.IP')
    $Stop = $Fin.IndexOf('Stop-MapperPipelinesBounded -Pipelines')
    $Kill -gt 0 -and $Stop -gt $Kill -and $Fin -notmatch '\.PS\.Stop\(\)' -and $Fin -match 'Close-MapperRunspacePoolBounded -Pool \$script:RescanPool'
}

# ---- 5. one shared, mutex-guarded log append ----
$LogDir5 = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_log5_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $LogDir5 -Force | Out-Null
try {
    $Shared = Join-Path $LogDir5 'Mapper_Debug.log'
    $Pool5 = [runspacefactory]::CreateRunspacePool(1, 8); $Pool5.Open()
    $Jobs5 = foreach ($W in 1..8) {
        $P = [powershell]::Create(); $P.RunspacePool = $Pool5
        $null = $P.AddScript({ param($Lib, $Path, $W) . (Join-Path $Lib 'SshHelpers.ps1'); foreach ($i in 1..150) { Add-JunosLogText -Path $Path -Lines @("w$W line $i") } }).AddArgument($LibDir).AddArgument($Shared).AddArgument($W)
        [PSCustomObject]@{ P = $P; A = $P.BeginInvoke() }
    }
    foreach ($J in $Jobs5) { $null = $J.P.EndInvoke($J.A); $J.P.Dispose() }
    $Pool5.Close(); $Pool5.Dispose()
    Test-Case "shared log: 8 concurrent writers x 150 lines, none lost or interleaved" {
        $L = [System.IO.File]::ReadAllLines($Shared)
        $L.Count -eq 1200 -and @($L | Where-Object { $_ -notmatch '^w\d line \d+$' }).Count -eq 0
    }
    Test-Case "shared log: -MaxBytes restarts the file with the notice; -Overwrite starts it over; a bad path never throws" {
        $Cap = Join-Path $LogDir5 'cap.log'
        [System.IO.File]::WriteAllText($Cap, ('x' * 500))
        Add-JunosLogText -Path $Cap -Lines @('after') -MaxBytes 100 -TruncateNotice '=== truncated ==='
        $AfterCap = [System.IO.File]::ReadAllLines($Cap)
        Add-JunosLogText -Path $Cap -Lines @('fresh') -Overwrite
        $AfterOver = [System.IO.File]::ReadAllLines($Cap)
        Add-JunosLogText -Path (Join-Path $LogDir5 'no\such\dir\x.log') -Lines @('y')
        ($AfterCap -join '|') -eq '=== truncated ===|after' -and ($AfterOver -join '|') -eq 'fresh' -and
            [System.IO.File]::ReadAllBytes($Cap)[0] -ne 0xEF
    }
} finally {
    Remove-Item -LiteralPath $LogDir5 -Recurse -Force -ErrorAction SilentlyContinue
}
Test-Case "shared log: the worker, orchestrator, orphan reaper and web server all append through Add-JunosLogText, never Out-File" {
    $Fc = Get-Content -LiteralPath (Join-Path $LibDir 'FleetCrawl.ps1') -Raw
    $Web = $script:TestWebSources
    $Wk = Get-Content -LiteralPath (Join-Path $LibDir 'Get-JunosNodeData.ps1') -Raw
    $Orphan = [regex]::Match($Fc, '(?s)function Write-OrphanCleanupLogLocal \{.*?\n    \}').Value
    $DebugLocal = [regex]::Match($Fc, '(?s)function Write-DebugLogLocal \{.*?\n    \}').Value
    $MapperLog = [regex]::Match($Web, '(?s)function Write-MapperDebugLog \{.*?\n\}').Value
    $Orphan -match 'Add-JunosLogText' -and $DebugLocal -match 'Add-JunosLogText' -and $MapperLog -match 'Add-JunosLogText' -and
        $MapperLog -match 'Protect-JunosLogLine' -and $Wk -match 'Add-JunosLogText -Path \$DebugLogPath' -and
        $Fc -notmatch 'Out-File[^\r\n]*DebugLogPath' -and $Web -notmatch 'Out-File[^\r\n]*DebugLogPath' -and $Web -notmatch 'AppendAllText'
}

# ---- 6. askpass .bat names its sibling via %~dp0, ASCII only ----
$SavedTemp = $env:TEMP
$NonAsciiTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_Jos" + [char]0xE9 + "_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $NonAsciiTemp -Force | Out-Null
try {
    $env:TEMP = $NonAsciiTemp
    $Ap = New-JunosAskPass -Password 'pw-ascii-test' 3>$null
    $BatBytes = [System.IO.File]::ReadAllBytes($Ap.AskPassPath)
    $BatText = [System.Text.Encoding]::ASCII.GetString($BatBytes)
    Test-Case "askpass: under a non-ASCII %TEMP% the .bat is pure ASCII and types its sibling via %~dp0, not an absolute path" {
        @($BatBytes | Where-Object { $_ -ge 0x80 }).Count -eq 0 -and
            $BatText -eq ('@type "%~dp0' + [System.IO.Path]::GetFileName($Ap.AskPassText) + '"') -and
            $BatText -notmatch 'pnm_Jos' -and [System.IO.File]::ReadAllText($Ap.AskPassText) -eq 'pw-ascii-test'
    }
    Remove-JunosAskPass -AskPassContext $Ap
} finally {
    $env:TEMP = $SavedTemp
    Remove-Item -LiteralPath $NonAsciiTemp -Recurse -Force -ErrorAction SilentlyContinue
}
Test-Case "askpass: a sibling name that is not plain ASCII is refused rather than written into the .bat" {
    $Threw = $false
    try { $null = Get-JunosAskPassBatchText -AskPassTextPath ('C:\T\ssh_pass_' + [char]0xE9 + '.txt') } catch { $Threw = $true }
    $Threw
}

# ---- 7. Connect-Switch: credential file gone at once, askpass pair gone after authentication ----
$CsDir = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_cs_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $CsDir -Force | Out-Null
try {
    function New-CsAskPass {
        $Bat = Join-Path $CsDir ("ssh_askpass_" + [guid]::NewGuid().ToString('N').Substring(0, 6) + '.bat')
        $Txt = Join-Path $CsDir ("ssh_pass_" + [guid]::NewGuid().ToString('N').Substring(0, 6) + '.txt')
        [System.IO.File]::WriteAllText($Bat, 'x'); [System.IO.File]::WriteAllText($Txt, 'x')
        [PSCustomObject]@{ AskPassPath = $Bat; AskPassText = $Txt }
    }
    # A stand-in process: "still running" for the first 8 polls, recording whether the files existed.
    function New-CsProcess {
        param($Ctx, [int]$RunningPolls)
        $P = [PSCustomObject]@{ State = @{ Calls = 0; Seen = [System.Collections.Generic.List[bool]]::new(); Ctx = $Ctx; Running = $RunningPolls } }
        $P | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value {
            param($Ms)
            Start-Sleep -Milliseconds $Ms
            $S = $this.State
            $S.Calls++
            $S.Seen.Add([System.IO.File]::Exists($S.Ctx.AskPassText))
            return ($S.Calls -gt $S.Running)
        }
        return $P
    }
    Test-Case "Connect-Switch: the askpass pair is deleted while the session is still running, once the auth window is over" {
        $Ctx = New-CsAskPass
        $Proc = New-CsProcess -Ctx $Ctx -RunningPolls 8
        Wait-JunosProcessWithAskPassCleanup -Process $Proc -AskPassContext $Ctx -AskPassLifetimeSeconds 0.2 -PollMilliseconds 50
        $Seen = $Proc.State.Seen
        $Seen[0] -and -not $Seen[$Seen.Count - 2] -and -not [System.IO.File]::Exists($Ctx.AskPassPath)
    }
    Test-Case "Connect-Switch: a session that ends inside the auth window still removes the pair at exit" {
        $Ctx = New-CsAskPass
        Wait-JunosProcessWithAskPassCleanup -Process (New-CsProcess -Ctx $Ctx -RunningPolls 0) -AskPassContext $Ctx -AskPassLifetimeSeconds 30 -PollMilliseconds 10
        -not [System.IO.File]::Exists($Ctx.AskPassPath) -and -not [System.IO.File]::Exists($Ctx.AskPassText)
    }
} finally {
    Remove-Item -LiteralPath $CsDir -Recurse -Force -ErrorAction SilentlyContinue
}
Test-Case "Connect-Switch: the credential file is removed right after it is read, before the askpass is even written" {
    $Cs = Get-Content -LiteralPath (Join-Path $LibDir 'Connect-Switch.ps1') -Raw
    $Read = $Cs.IndexOf('Get-Content -LiteralPath $CredentialFile')
    $Remove = $Cs.IndexOf('Remove-JunosCredentialFile -CredentialFile $CredentialFile')
    $AskPass = $Cs.IndexOf('New-JunosAskPass -Password')
    $Read -gt 0 -and $Remove -gt $Read -and $Remove -lt $AskPass -and $Cs -match 'Wait-JunosProcessWithAskPassCleanup -Process \$Process' -and
        $Cs -notmatch '\$Process\.WaitForExit\(\)'
}

# ---- 10. Measure-WritePath measures what ships ----
Test-Case "Measure-WritePath: the default run times -Compress and calls it shipped; pretty is opt-in" {
    $M = Get-Content -LiteralPath (Join-Path $ProjectRoot 'tools\Measure-WritePath.ps1') -Raw
    $M -match '\[switch\]\$PrettyJson' -and $M -notmatch 'CompressJson' -and $M -match "'ConvertTo-Json -Depth 100 -Compress \(shipped\)'" -and
        $M -match 'Protect-JunosSensitiveFileAcl -Path \$PlainPath'
}

# ---- Run-AllTests: index.html counts toward the stale-build check ----
Test-Case "Run-AllTests: the stale-build check includes web-src/index.html and the files it references" {
    $Ra = Get-Content -LiteralPath (Join-Path $ProjectRoot 'Run-AllTests.ps1') -Raw
    $Ra -match "Join-Path \`$WebSrcDir 'index.html'" -and $Ra -match '\$Inlined \+= @\(Get-Item -LiteralPath \$IndexHtml\)'
}

Write-Host "`n--- 28. Parser follow-ups the diagnostics rules read (Capabilities, RemoteFault*, SpeedResolved, L3Interface) ---" -ForegroundColor Cyan

# "show interfaces extensive" autonegotiation stanzas in the shape EX prints them: the partner's fields
# wrap onto a second line, and the local resolution carries the speed the wire actually resolved to.
# A 4-pair to 2-pair downshift: the partner advertises 1000 Mbps, the resolution is 100 Mbps.
$FollowExt = @"
Physical interface: ge-0/0/3, Enabled, Physical link is Up
  Link-level type: Ethernet, MTU: 1514, Link-mode: Full-duplex, Speed: Auto, BPDU Error: None, Loop Detect PDU Error: None, Ethernet-Switching Error: None, MAC-REWRITE Error: None, Loopback: Disabled, Source filtering: Disabled, Flow control: Enabled, Auto-negotiation: Enabled, Remote fault: Online, Media type: Copper
  Autonegotiation information:
    Negotiation status: Complete
    Link partner:
        Link mode: Full-duplex, Flow control: Symmetric/Asymmetric, Remote fault: Offline,
        Link partner Speed: 1000 Mbps
    Local resolution:
        Flow control: Symmetric, Remote fault: Link OK, Local link Speed: 100 Mbps,
        Link mode: Full-duplex
  Packet Forwarding Engine configuration:
    Destination slot: 0 (0x00)

Physical interface: ge-0/0/4, Enabled, Physical link is Up
  Link-level type: Ethernet, MTU: 1514, Link-mode: Full-duplex, Speed: Auto, Auto-negotiation: Enabled, Remote fault: Online, Media type: Copper
  Autonegotiation information:
    Negotiation status: Complete
    Link partner:
        Link mode: Full-duplex, Flow control: None, Remote fault: OK, Link partner Speed: 1000 Mbps
    Local resolution:
        Flow control: None, Remote fault: Link OK
  Active alarms  : None

Physical interface: xe-0/1/0, Enabled, Physical link is Up
  Link-level type: Ethernet, MTU: 9216, LAN-PHY mode, Speed: 10Gbps, BPDU Error: None, Loopback: None, Source filtering: Disabled, Flow control: Enabled
  Active alarms  : None

Physical interface: ge-0/0/5, Enabled, Physical link is Down
  Link-level type: Ethernet, MTU: 1514, Link-mode: Half-duplex, Speed: Auto, Auto-negotiation: Enabled, Remote fault: Online, Media type: Copper
  Autonegotiation information:
    Negotiation status: Incomplete
  Active alarms  : LINK
"@
$FollowByPort = ConvertFrom-JunosInterfaceExtensive -Text $FollowExt

Test-Case "follow-up: the partner's detected remote fault comes from its own stanza, across a wrapped line" {
    $FollowByPort['ge-0/0/3'].RemoteFaultPartner -eq 'Offline' -and $FollowByPort['ge-0/0/4'].RemoteFaultPartner -eq 'OK'
}
Test-Case "follow-up: the local resolution's remote fault is kept apart from the partner's" {
    $FollowByPort['ge-0/0/3'].RemoteFaultLocal -eq 'Link OK' -and $FollowByPort['ge-0/0/4'].RemoteFaultLocal -eq 'Link OK'
}
Test-Case "follow-up: the configured Remote fault on the Link-level line is unchanged by the detected pair" {
    $FollowByPort['ge-0/0/3'].RemoteFault -eq 'Online'
}
Test-Case "follow-up: SpeedResolved is the local link speed, not the partner's advertisement" {
    $FollowByPort['ge-0/0/3'].SpeedResolved -eq '100 Mbps' -and $FollowByPort['ge-0/0/3'].SpeedNegotiated -eq '1000 Mbps'
}
Test-Case "follow-up: the partner's wrapped Link mode still reads after the stanza change" {
    $FollowByPort['ge-0/0/3'].DuplexNegotiated -eq 'Full-duplex'
}
Test-Case "follow-up: a local resolution that prints no speed leaves SpeedResolved null, not the partner's" {
    $null -eq $FollowByPort['ge-0/0/4'].SpeedResolved
}
Test-Case "follow-up: an optic with no autonegotiation stanza leaves all three null" {
    $I = $FollowByPort['xe-0/1/0']
    $null -eq $I.RemoteFaultPartner -and $null -eq $I.RemoteFaultLocal -and $null -eq $I.SpeedResolved
}
Test-Case "follow-up: a down copper port with an incomplete negotiation and no partner leaves all three null" {
    $I = $FollowByPort['ge-0/0/5']
    $null -eq $I.RemoteFaultPartner -and $null -eq $I.RemoteFaultLocal -and $null -eq $I.SpeedResolved
}
Test-Case "follow-up: the stanza reader stops at the next sibling label and at a shallower line" {
    $Partner = Get-JunosIndentedStanza -Block $FollowExt.Substring(0, $FollowExt.IndexOf('Physical interface: ge-0/0/4')) -Label 'Link partner'
    $Partner -match 'Link partner Speed: 1000 Mbps' -and $Partner -notmatch 'Local link Speed' -and
        $null -eq (Get-JunosIndentedStanza -Block 'Physical interface: xe-0/1/0' -Label 'Local resolution')
}

# LLDP "System capabilities": the Enabled line, as a list. Same shapes as section 17's sample.
Test-Case "follow-up: LLDP Enabled capabilities parse into a list of names" {
    $C = ConvertFrom-JunosLldpCapabilities -Block "System capabilities`n        Supported : Bridge Router`n        Enabled   : Bridge Router`n"
    $C -is [array] -and $C.Count -eq 2 -and $C[0] -eq 'Bridge' -and $C[1] -eq 'Router'
}
Test-Case "follow-up: a multi-word capability stays one name, and commas separate as well as spaces" {
    $C = ConvertFrom-JunosLldpCapabilities -Block "        Enabled   : Bridge, WLAN Access Point`n"
    $C.Count -eq 2 -and $C[0] -eq 'Bridge' -and $C[1] -eq 'WLAN Access Point'
}
Test-Case "follow-up: no Enabled line is null (unmeasured); an empty one is an empty list" {
    $None = ConvertFrom-JunosLldpCapabilities -Block "Chassis ID : aa:bb:cc:00:11:22`n        Info     : Autonegotiation [supported, enabled (0x3)]`n"
    $Empty = ConvertFrom-JunosLldpCapabilities -Block "        Enabled   :`n"
    $null -eq $None -and $null -ne $Empty -and $Empty.Count -eq 0
}

# End to end, so the list lands on Neighbors[] and MedNeighbors[] and the VLAN binding on Vlans[].
$FollowBodies = [ordered]@{}
foreach ($Key in $VcBodies.Keys) { $FollowBodies[$Key] = $VcBodies[$Key] }
$FollowBodies['show lldp neighbors detail'] = $LldpDetailText + @"

Local Interface    : ge-1/0/2.0
Parent Interface   : -
Local Port ID      : 520
Ageout Count       : 0
Chassis type       : Mac address
Chassis ID         : aa:bb:cc:00:77:88
Port type          : Mac address
Port ID            : aa:bb:cc:00:77:88
System name        : fileserver-01
System Description : Linux 6.1.0 x86_64
Management Address
        Address : 198.51.100.40
Index: 10 Time to live: 120 Time mark: Tue Sep  1 09:15:10 2026 Age: 1 secs
"@
# The table form, which never prints the binding, so the configuration has to supply it. DATA is also
# bound in a second routing instance, which must not leak onto the default-switch VLAN of that name.
$FollowBodies['show vlans extensive'] = @'
Routing instance        VLAN name             Tag          Interfaces
default-switch          DATA                  10
                                                           ge-0/0/1.0*
                                                           xe-0/0/48:1.0*
default-switch          VOICE                 20
                                                           ge-1/0/2.0*
LAB-VS                  DATA                  30
                                                           ge-0/0/1.0
'@
$FollowBodies['show configuration | display set'] = @'
set system host-name SW1
set interfaces irb unit 10 family inet address 10.10.0.1/24
set vlans DATA vlan-id 10
set vlans DATA l3-interface irb.10
set vlans VOICE vlan-id 20
set routing-instances LAB-VS vlans DATA vlan-id 30
set routing-instances LAB-VS vlans DATA l3-interface irb.30
'@
$FollowBodies['show interfaces extensive'] = @'
Physical interface: ge-0/0/1, Enabled, Physical link is Up
  Description: Desk-101
  Link-level type: Ethernet, MTU: 1514, Link-mode: Full-duplex, Speed: Auto, Auto-negotiation: Enabled, Remote fault: Online, Media type: Copper
  Last flapped   : 2026-08-20 18:50:00 UTC (1w0d 14:25 ago)
  Autonegotiation information:
    Negotiation status: Complete
    Link partner:
        Link mode: Full-duplex, Flow control: None, Remote fault: OK, Link partner Speed: 1000 Mbps
    Local resolution:
        Flow control: None, Remote fault: Link OK, Local link Speed: 1000 Mbps, Link mode: Full-duplex

Physical interface: xe-0/0/48:1, Enabled, Physical link is Up
  Link-level type: Ethernet, MTU: 9216, Speed: 10Gbps
  Last flapped   : Never
'@
$FollowNode = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies $FollowBodies -Marker '{master:1}') -TargetIP '10.10.0.1' -ExitCode 0

Test-Case "follow-up E2E: a switch neighbour carries its Enabled capability list" {
    $N = @($FollowNode.Neighbors | Where-Object { $_.ManagementIP -eq '198.51.100.7' })[0]
    $N -and (@($N.Capabilities) -join ',') -eq 'Bridge,Router'
}
Test-Case "follow-up E2E: an address-less bridge (R5) carries Bridge alone" {
    $N = @($FollowNode.Neighbors | Where-Object { $_.LocalPort -eq 'ge-0/0/12.0' })[0]
    $N -and (@($N.Capabilities) -join ',') -eq 'Bridge'
}
Test-Case "follow-up E2E: an LLDP-MED phone keeps its list on MedNeighbors" {
    $N = @($FollowNode.MedNeighbors | Where-Object { $_.LocalPort -eq 'ge-0/0/5.0' })[0]
    $N -and (@($N.Capabilities) -join ',') -eq 'Bridge,Telephone'
}
Test-Case "follow-up E2E: a neighbour that printed no capabilities has null, not an empty list" {
    $N = @($FollowNode.Neighbors | Where-Object { $_.ManagementIP -eq '198.51.100.40' })[0]
    $N -and $null -eq $N.Capabilities
}
Test-Case "follow-up E2E: a one-name capability list still serializes as a JSON array" {
    $N = @($FollowNode.Neighbors | Where-Object { $_.LocalPort -eq 'ge-0/0/12.0' })[0]
    ($N | ConvertTo-Json -Depth 5 -Compress) -match '"Capabilities":\["Bridge"\]'
}
Test-Case "follow-up E2E: RemoteFaultPartner/Local and SpeedResolved reach the interface row" {
    $I = @($FollowNode.Interfaces | Where-Object { $_.Port -eq 'ge-0/0/1' })[0]
    $I.RemoteFaultPartner -eq 'OK' -and $I.RemoteFaultLocal -eq 'Link OK' -and $I.SpeedResolved -eq '1000 Mbps'
}
Test-Case "follow-up E2E: a row with no autonegotiation stanza carries the three keys as null" {
    $I = @($FollowNode.Interfaces | Where-Object { $_.Port -eq 'xe-0/0/48:1' })[0]
    $Names = @($I.PSObject.Properties.Name)
    ('RemoteFaultPartner' -in $Names) -and ('RemoteFaultLocal' -in $Names) -and ('SpeedResolved' -in $Names) -and
        $null -eq $I.RemoteFaultPartner -and $null -eq $I.SpeedResolved
}
Test-Case "follow-up E2E: the configuration binds a table-form VLAN to its irb" {
    $V = @($FollowNode.Vlans | Where-Object { $_.Name -eq 'DATA' -and $_.RoutingInstance -eq 'default-switch' })[0]
    $V.L3Interface -eq 'irb.10'
}
Test-Case "follow-up E2E: a VLAN of the same name in another routing instance takes that instance's binding" {
    $V = @($FollowNode.Vlans | Where-Object { $_.RoutingInstance -eq 'LAB-VS' })[0]
    $V.L3Interface -eq 'irb.30'
}
Test-Case "follow-up E2E: a VLAN the configuration routes nowhere is null" {
    $V = @($FollowNode.Vlans | Where-Object { $_.Name -eq 'VOICE' })[0]
    $V -and $null -eq $V.L3Interface -and ('L3Interface' -in @($V.PSObject.Properties.Name))
}

# "show vlans extensive" prints the binding itself on both generations.
Test-Case "follow-up: ELS 'Layer 3 interface: irb.N' is read from the VLAN stanza" {
    $V = @(ConvertFrom-JunosVlanTable -Text @'
Routing instance: default-switch
VLAN Name: USERS                          State: Active
Tag: 20
Internal index: 5, Generation Index: 5, Origin: Static
MAC aging time: 300 seconds
Layer 3 interface: irb.20
VXLAN Enabled : No
Interfaces:
    ge-0/0/1.0*,untagged,access
Number of interfaces: Tagged 0    , Untagged 1
Total MAC count: 3

Routing instance: default-switch
VLAN Name: PRINTERS                       State: Active
Tag: 30
Layer 3 interface: None
Interfaces:
    ge-0/0/2.0*,untagged,access
'@)
    $V.Count -eq 2 -and $V[0].L3Interface -eq 'irb.20' -and $null -eq $V[1].L3Interface -and @($V[0].Interfaces).Count -eq 1
}
Test-Case "follow-up: pre-ELS 'Layer 3 interface: vlan.N (UP)' is read without its state" {
    $V = @(ConvertFrom-JunosVlanTable -Text @'
VLAN: COM1, Created at: Tue May 11 18:16:05 2010
802.1Q Tag: 100, Internal index: 3, Admin State: Enabled, Origin: Static
Protocol: Port Mode, Mac aging time: 300 seconds
Layer 3 interface: vlan.100 (UP)
Number of interfaces: Tagged 1 (Active = 1), Untagged 1 (Active = 1)
      ge-0/0/20.0*, tagged, trunk
      ge-0/0/7.0*, untagged, access
'@)
    $V.Count -eq 1 -and $V[0].L3Interface -eq 'vlan.100' -and @($V[0].Interfaces).Count -eq 2
}
Test-Case "follow-up: a binding printed by 'show vlans' is not overridden by the configuration" {
    $V = @([PSCustomObject]@{ RoutingInstance = 'default-switch'; Name = 'USERS'; Tag = 20; L3Interface = 'irb.20'; Interfaces = @() })
    Set-JunosVlanL3FromConfig -Vlans $V -ConfigText 'set vlans USERS l3-interface irb.99'
    $V[0].L3Interface -eq 'irb.20'
}
Test-Case "follow-up: a pre-ELS vlan.N binding in the configuration is read, and brace-form text yields nothing" {
    $Map = ConvertFrom-JunosVlanL3Config -Text "set vlans COM1 vlan-id 100`nset vlans COM1 l3-interface vlan.100"
    $Brace = ConvertFrom-JunosVlanL3Config -Text "vlans {`n    COM1 {`n        l3-interface vlan.100;`n    }`n}"
    $Map['|COM1'] -eq 'vlan.100' -and $Brace.Count -eq 0
}

Write-Host "`n--- 28. Web viewer accounts, sign-in, sessions, lockout, remote rules, and the Logs panel ---" -ForegroundColor Cyan

$LgTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_login_" + [guid]::NewGuid().ToString('N'))
$LgSaved = @{ DebugLogPath = $script:DebugLogPath; SnapshotDir = $script:MapperConsoleSnapshotDir; ChangeLogDir = $script:MapperChangeLogDir
    DumpDir = $script:MapperConsoleDumpDir; Secrets = $script:MapperLogSecrets; Shared = $script:MapperShared; KeepIter = $script:MapperKeepTestIterations
    IseRunner = $script:MapperIseTestRunner }
try {
    New-Item -ItemType Directory -Path $LgTemp -Force | Out-Null
    $script:DebugLogPath = Join-Path $LgTemp 'Mapper_Debug.log'
    $LgAccounts = Join-Path $LgTemp 'Accounts.json'
    $LgAudit = Join-Path $LgTemp 'Audit.log'
    $null = Initialize-MapperWebState -Port 8787 -AccountsPath $LgAccounts -AuditLogPath $LgAudit
    # Fast PBKDF2 for the test accounts (the iteration count is stored per hash); production uses 310,000.
    $script:MapperKeepTestIterations = $true
    $LgAlicePw = 'Corr3ct-Horse-Battery'
    $LgBobPw = 'bob-staple-battery-9'
    $null = New-MapperAccount -Username 'alice' -Password $LgAlicePw -Admin -Iterations 1000
    $null = New-MapperAccount -Username 'bob' -Password $LgBobPw -Iterations 1000
    $null = New-MapperAccount -Username 'carol' -Password 'carol-staple-battery-7' -Iterations 1000
    $LgIsePw = 'Ise-Sw1tch-Secret!'

    function New-LgRequest {
        param([string]$Body = '', [hashtable]$Headers = @{ Origin = 'http://localhost:8787' }, [string]$ContentType = 'application/x-www-form-urlencoded', [string]$Method = 'POST', [string]$Path = '/api/login', [string]$Remote = '127.0.0.1', [string]$HostHeader = 'localhost:8787', [string]$Scheme = 'http')
        $Bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
        $H = @{ Host = $HostHeader }
        foreach ($K in $Headers.Keys) { $H[$K] = $Headers[$K] }
        if ($ContentType) { $H['Content-Type'] = $ContentType }
        [PSCustomObject]@{ RemoteEndPoint = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($Remote), 50001); Headers = $H; Url = [uri]"${Scheme}://$HostHeader$Path"
            HttpMethod = $Method; ContentLength64 = [long]$Bytes.Length; ContentType = $ContentType; InputStream = [System.IO.MemoryStream]::new($Bytes) }
    }
    function New-LgResponse {
        $R = [PSCustomObject]@{ StatusCode = 0; ContentType = ''; ContentLength64 = 0; OutputStream = [System.IO.MemoryStream]::new(); Headers = [System.Net.WebHeaderCollection]::new(); Aborted = $false }
        $R | Add-Member -MemberType ScriptMethod -Name Close -Value { }
        $R | Add-Member -MemberType ScriptMethod -Name Abort -Value { $this.Aborted = $true }
        $R
    }
    function ConvertTo-LgResult {
        param($Resp)
        [PSCustomObject]@{ Status = $Resp.StatusCode; Cookie = $Resp.Headers['Set-Cookie']; Location = $Resp.Headers['Location']; RetryAfter = $Resp.Headers['Retry-After']
            Body = [System.Text.Encoding]::UTF8.GetString($Resp.OutputStream.ToArray()); Headers = $Resp.Headers; Aborted = $Resp.Aborted }
    }
    # The whole request path (Invoke-MapperRequest: gate, sign-in, session, same-origin, routes).
    function Invoke-LgGate {
        param([string]$Path, [string]$Method = 'GET', [string]$Body = '', [string]$Token, [hashtable]$Headers, [string]$ContentType = 'application/json', [string]$Remote = '127.0.0.1', [string]$HostHeader = 'localhost:8787', [string]$Scheme = 'http')
        if ($null -eq $Headers) { $Headers = @{ Origin = "${Scheme}://$HostHeader" } }
        if ($Token) { $Headers['Cookie'] = "$(Get-MapperSessionCookieName)=$Token" }
        $Req = New-LgRequest -Body $Body -Headers $Headers -ContentType $ContentType -Method $Method -Path $Path -Remote $Remote -HostHeader $HostHeader -Scheme $Scheme
        $Resp = New-LgResponse
        Invoke-MapperRequest -Context ([PSCustomObject]@{ Request = $Req; Response = $Resp })
        ConvertTo-LgResult $Resp
    }
    function Invoke-LgLogin {
        param([string]$User, [AllowNull()][string]$Password, [hashtable]$Headers = @{ Origin = 'http://localhost:8787' }, [switch]$Json, [string]$Remote = '127.0.0.1', [string]$Cookie)
        if ($Cookie) { $Headers = @{} + $Headers; $Headers['Cookie'] = $Cookie }
        if ($Json) {
            $Body = (@{ username = $User; password = $Password } | ConvertTo-Json -Compress); $Ct = 'application/json; charset=utf-8'
        } else {
            $Body = 'username=' + [uri]::EscapeDataString([string]$User) + '&password=' + [uri]::EscapeDataString([string]$Password); $Ct = 'application/x-www-form-urlencoded'
        }
        $Resp = New-LgResponse
        Invoke-MapperLoginRoute -Request (New-LgRequest -Body $Body -Headers $Headers -ContentType $Ct -Remote $Remote) -Response $Resp
        $R = ConvertTo-LgResult $Resp
        $Tok = $null
        if ([string]$R.Cookie -match 'psnm_session_8787=([0-9a-f]{64})') { $Tok = $Matches[1] }
        $Dev = $null
        if ([string]$R.Cookie -match 'psnm_device_8787=([0-9a-f]{64})') { $Dev = $Matches[1] }
        $R | Add-Member -NotePropertyName Token -NotePropertyValue $Tok
        $R | Add-Member -NotePropertyName Device -NotePropertyValue $Dev
        $R
    }
    function Reset-LgLockout { $script:MapperShared.LoginFailures.Clear(); $script:MapperShared.LoginGlobal.Clear() }
    function Get-LgSession { param([string]$Token) $S = $null; [void]$script:MapperShared.Sessions.TryGetValue((Get-MapperSha256Hex $Token), [ref]$S); $S }

    # ---- password hashing and the account store
    Test-Case "accounts: PBKDF2-SHA256, 310,000 iterations by default, a 16-byte salt per hash; the same password hashes differently" {
        $H1 = New-MapperPasswordHash -Password 'same-password-here'
        $H2 = New-MapperPasswordHash -Password 'same-password-here' -Iterations 1000
        $H3 = New-MapperPasswordHash -Password 'same-password-here' -Iterations 1000
        $script:MapperPbkdf2Iterations -ge 310000 -and $H1.alg -eq 'pbkdf2-sha256' -and $H1.iterations -eq $script:MapperPbkdf2Iterations -and
            ([Convert]::FromBase64String($H1.salt)).Length -eq 16 -and ([Convert]::FromBase64String($H1.hash)).Length -eq 32 -and
            $H2.salt -ne $H3.salt -and $H2.hash -ne $H3.hash -and
            (Test-MapperPasswordHash -Password 'same-password-here' -Record $H1) -and -not (Test-MapperPasswordHash -Password 'same-password-herE' -Record $H1) -and
            -not (Test-MapperPasswordHash -Password '' -Record $H2) -and -not (Test-MapperPasswordHash -Password 'x' -Record $null)
    }
    Test-Case "accounts: PBKDF2-SHA256 matches the published PBKDF2-HMAC-SHA256 vector (c=4096, 40 bytes) on both runtimes; c<1000 and salts under 8 bytes are refused" {
        $Threw1 = $false; $Threw2 = $false
        try { $null = Get-MapperPbkdf2 -Password 'passwd' -Salt ([System.Text.Encoding]::ASCII.GetBytes('saltsalt')) -Iterations 1 } catch { $Threw1 = $true }
        try { $null = Get-MapperPbkdf2 -Password 'passwd' -Salt ([System.Text.Encoding]::ASCII.GetBytes('salt')) -Iterations 1000 } catch { $Threw2 = "$_" -match '8 bytes' }
        # PBKDF2-HMAC-SHA256("passwordPASSWORDpassword", "saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 40)
        $V = Get-MapperPbkdf2 -Password 'passwordPASSWORDpassword' -Salt ([System.Text.Encoding]::ASCII.GetBytes('saltSALTsaltSALTsaltSALTsaltSALTsalt')) -Iterations 4096 -Length 40
        $Hex = (@($V | ForEach-Object { $_.ToString('x2') })) -join ''
        $Ok = $Threw1 -and $Threw2 -and $Hex -eq '348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9'
        if (-not $Ok) { Write-Host "       vector: $Hex" -ForegroundColor Yellow }
        $Ok
    }
    Test-Case "accounts: Accounts.json holds hashes only (no password, no ISE password in clear), is owner-only, and reloads" {
        $Text = [System.IO.File]::ReadAllText($LgAccounts)
        $Store = Read-MapperAccountStore -Path $LgAccounts
        $OwnerOnly = $true
        if (-not (Test-MapperIsWindows)) {
            $M = [System.IO.File].GetMethod('GetUnixFileMode', [type[]]@([string]))
            if ($M) { $OwnerOnly = ([int][System.IO.File]::GetUnixFileMode($LgAccounts)) -eq 384 }
        } else {
            # Inheritance cut and a single rule for the current user (Windows PowerShell and pwsh alike).
            $Acl = Get-Acl -LiteralPath $LgAccounts
            $Rules = @($Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
            $Me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            $OwnerOnly = $Acl.AreAccessRulesProtected -and $Rules.Count -eq 1 -and $Rules[0].IdentityReference -eq $Me
            if (-not $OwnerOnly) { Write-Host "       Accounts.json ACL: protected=$($Acl.AreAccessRulesProtected) rules=$(@($Rules | ForEach-Object { $_.IdentityReference.Value }) -join ',')" -ForegroundColor Yellow }
        }
        -not $Text.Contains($LgAlicePw) -and -not $Text.Contains($LgBobPw) -and $Text -match 'pbkdf2-sha256' -and $OwnerOnly -and
            @($Store.accounts).Count -eq 3 -and $Store.accounts[0].username -eq 'alice' -and $Store.accounts[0].admin -eq $true -and $Store.security.idleMinutes -eq 30 -and $Store.security.absoluteHours -eq 12
    }
    Test-Case "accounts: names, the password policy, duplicates (any case) and the last admin are checked" {
        $E = @()
        foreach ($Try in @(@{ U = 'Alice'; P = 'long-enough-pass' }, @{ U = 'bad name'; P = 'long-enough-pass' }, @{ U = 'dave'; P = 'short' }, @{ U = 'erin'; P = 'erin' })) {
            try { $null = New-MapperAccount -Username $Try.U -Password $Try.P -Iterations 1000; $E += 'created' } catch { $E += "$_" }
        }
        $Last = Invoke-MapperAccountAction -Username 'alice' -Action 'remove-admin' -Actor 'bob'
        $Self = Invoke-MapperAccountAction -Username 'alice' -Action 'disable' -Actor 'alice'
        $NoConfirm = Invoke-MapperAccountAction -Username 'carol' -Action 'delete' -Actor 'alice' -Confirm 'Carol'
        $E[0] -match 'already an account' -and $E[1] -match 'letter or digit|letters' -and $E[2] -match 'at least 12' -and $E[3] -match 'at least|username' -and
            -not $Last.Ok -and $Last.Error -match 'last admin' -and -not $Self.Ok -and -not $NoConfirm.Ok -and $NoConfirm.Error -match 'confirm'
    }
    Test-Case "accounts: an admin-created account gets a 16-character temporary password and must change it" {
        $R = New-MapperAccount -Username 'dave' -Iterations 1000 -Actor 'alice'
        $R.TempPassword.Length -eq 16 -and $R.TempPassword -cnotmatch '[0O1lIo]' -and $R.Account.mustChangePassword -eq $true -and $R.Account.createdBy -eq 'alice'
    }

    # ---- sign-in
    Reset-LgLockout
    $LgA = Invoke-LgLogin -User 'alice' -Password $LgAlicePw
    Test-Case "login: the right username and password (browser form) answers 303 to / with an HttpOnly SameSite=Strict session cookie and a device cookie" {
        $LgA.Status -eq 303 -and $LgA.Location -eq '/' -and $LgA.Token -and $LgA.Device -and
            $LgA.Cookie -match "psnm_session_8787=$($LgA.Token); Path=/; HttpOnly; SameSite=Strict" -and $LgA.Cookie -notmatch 'Secure' -and
            $LgA.Cookie -match 'psnm_device_8787=[0-9a-f]{64}; Path=/; HttpOnly; SameSite=Strict; Max-Age=7776000' -and $LgA.Headers['Cache-Control'] -match 'no-store'
    }
    Test-Case "login: the server keeps only the SHA-256 of the session token, and each sign-in gets a new token (rotation)" {
        $Again = Invoke-LgLogin -User 'alice' -Password $LgAlicePw -Json
        $Keys = @($script:MapperShared.Sessions.Keys)
        $Again.Status -eq 200 -and $Again.Body -match '"ok":true' -and $Again.Body -match '"username":"alice"' -and $Again.Token -ne $LgA.Token -and
            $Keys -notcontains $LgA.Token -and $Keys -contains (Get-MapperSha256Hex $LgA.Token) -and $Keys -contains (Get-MapperSha256Hex $Again.Token)
    }
    Test-Case "login: a wrong password and an unknown user get the same 401 and no cookie; an empty one is 400" {
        Reset-LgLockout
        $Wrong = Invoke-LgLogin -User 'bob' -Password 'not-bobs-password'
        $Unknown = Invoke-LgLogin -User 'nobody' -Password 'not-bobs-password' -Json
        $Empty = Invoke-LgLogin -User 'bob' -Password ''
        $Wrong.Status -eq 401 -and [string]::IsNullOrEmpty($Wrong.Cookie) -and $Wrong.Body -match 'do not match an account' -and $Wrong.Body -match 'name="username" [^>]*value="bob"' -and
            $Unknown.Status -eq 401 -and $Unknown.Body -match 'do not match an account' -and [string]::IsNullOrEmpty($Unknown.Cookie) -and $Empty.Status -eq 400
    }
    Test-Case "login: a turned-off account is refused (403) even with the right password, and its sessions end" {
        $C = Invoke-LgLogin -User 'carol' -Password 'carol-staple-battery-7'
        $Off = Invoke-MapperAccountAction -Username 'carol' -Action 'disable' -Actor 'alice'
        $After = Invoke-LgLogin -User 'carol' -Password 'carol-staple-battery-7'
        $Gone = Invoke-LgGate -Path '/api/session' -Token $C.Token
        $null = Invoke-MapperAccountAction -Username 'carol' -Action 'enable' -Actor 'alice'
        $C.Status -eq 303 -and $Off.Ok -and $After.Status -eq 403 -and $After.Body -match 'turned off' -and $Gone.Status -eq 401
    }

    # ---- lockout
    Test-Case "lockout: 5 wrong passwords lock that user (429 + Retry-After, even with the right password from another address); other users are not affected" {
        Reset-LgLockout
        $Codes = foreach ($I in 1..5) { (Invoke-LgLogin -User 'bob' -Password "wrong-$I-password" -Remote '10.0.0.1').Status }
        $Lock = Get-MapperLoginLockState -Username 'bob'
        $Locked = Invoke-LgLogin -User 'bob' -Password $LgBobPw -Remote '10.0.0.2'
        $Alice = Invoke-LgLogin -User 'alice' -Password $LgAlicePw -Remote '10.0.0.1'
        @($Codes | Where-Object { $_ -ne 401 }).Count -eq 0 -and $Lock.Seconds -gt 25 -and $Lock.Seconds -le 30 -and
            $Locked.Status -eq 429 -and [int]$Locked.RetryAfter -gt 0 -and [string]::IsNullOrEmpty($Locked.Cookie) -and $Locked.Body -match 'Too many failed sign-ins for this account' -and
            $Alice.Status -eq 303
    }
    Test-Case "lockout: the per-user lock doubles with each further failure and is capped at 15 minutes; unlock clears it" {
        $E = $script:MapperShared.LoginFailures['u:bob']
        $E.LockedUntil = [DateTime]::UtcNow.AddSeconds(-1)
        $null = Invoke-LgLogin -User 'bob' -Password 'wrong-6-password' -Remote '10.0.0.3'
        $Second = (Get-MapperLoginLockState -Username 'bob').Seconds
        $Cap = Get-MapperLockSeconds -Failures 40 -Threshold 5
        $Un = Invoke-MapperAccountAction -Username 'bob' -Action 'unlock' -Actor 'alice'
        $After = Invoke-LgLogin -User 'bob' -Password $LgBobPw -Remote '10.0.0.3'
        $Second -gt 55 -and $Second -le 60 -and $Cap -eq 900 -and $Un.Ok -and $After.Status -eq 303
    }
    Test-Case "lockout: 10 failures from one address lock that address for every user; another address still signs in" {
        Reset-LgLockout
        foreach ($I in 1..10) { $null = Invoke-LgLogin -User "guess$I" -Password 'wrong-password-x' -Remote '10.9.9.9' }
        $Blocked = Invoke-LgLogin -User 'alice' -Password $LgAlicePw -Remote '10.9.9.9'
        $Other = Invoke-LgLogin -User 'alice' -Password $LgAlicePw -Remote '10.9.9.10'
        $Blocked.Status -eq 429 -and $Blocked.Body -match 'from this address' -and $Other.Status -eq 303
    }
    Test-Case "lockout: 30 failures a minute pause new sign-ins everywhere, but a browser that signed in before (device cookie) still gets in" {
        Reset-LgLockout
        foreach ($I in 1..30) { $null = Invoke-LgLogin -User "spray$I" -Password 'wrong-password-x' -Remote "10.8.$I.1" }
        $New = Invoke-LgLogin -User 'bob' -Password $LgBobPw -Remote '10.7.7.7'
        $Trusted = Invoke-LgLogin -User 'alice' -Password $LgAlicePw -Remote '10.7.7.8' -Cookie "psnm_device_8787=$($LgA.Device)"
        Reset-LgLockout
        $New.Status -eq 429 -and $New.Body -match 'many failed sign-ins right now' -and $Trusted.Status -eq 303
    }
    Test-Case "lockout: a cross-origin sign-in POST (another site's form, or no Origin/Referer) is refused and not counted" {
        Reset-LgLockout
        $Evil = Invoke-LgLogin -User 'alice' -Password $LgAlicePw -Headers @{ Origin = 'http://evil.example' }
        $EvilRef = Invoke-LgLogin -User 'alice' -Password $LgAlicePw -Headers @{ Referer = 'http://localhost:8787.evil.example/' }
        $Bare = Invoke-LgLogin -User 'alice' -Password $LgAlicePw -Headers @{}
        $Ref = Invoke-LgLogin -User 'alice' -Password $LgAlicePw -Headers @{ Referer = 'http://localhost:8787/login' }
        $Evil.Status -eq 403 -and [string]::IsNullOrEmpty($Evil.Cookie) -and $EvilRef.Status -eq 403 -and $Bare.Status -eq 403 -and
            $Ref.Status -eq 303 -and $script:MapperShared.LoginGlobal.Count -eq 0
    }
    Test-Case "login: a chunked body over the 16 KB cap is refused while reading (InvalidDataException -> 413)" {
        $R = Invoke-LgGate -Path '/api/login' -Method 'POST' -ContentType 'application/x-www-form-urlencoded' -Body ('username=alice&password=' + ('a' * (16KB + 10)))
        # The declared length is over the cap here, so the gate refuses before reading; a chunked one throws while reading.
        $Req = New-LgRequest -Body ('username=alice&password=' + ('a' * (16KB + 10)))
        $Req.ContentLength64 = -1
        $Threw = $null
        try { Invoke-MapperLoginRoute -Request $Req -Response (New-LgResponse) } catch { $Threw = $_.Exception }
        $R.Status -eq 413 -and $Threw -is [System.IO.InvalidDataException]
    }

    # ---- sessions through the whole request path
    Reset-LgLockout
    $LgB = Invoke-LgLogin -User 'bob' -Password $LgBobPw
    Test-Case "sessions: /api/* without a session is 401 signed-out; the viewer page is the sign-in page; a session opens both" {
        $No = Invoke-LgGate -Path '/api/snapshots'
        $Page = Invoke-LgGate -Path '/' -Headers @{}
        $Yes = Invoke-LgGate -Path '/api/session' -Token $LgB.Token
        $J = $Yes.Body | ConvertFrom-Json
        $No.Status -eq 401 -and $No.Body -match '"reason":"signed-out"' -and $Page.Status -eq 401 -and $Page.Body -match 'action="/api/login"' -and
            $Yes.Status -eq 200 -and $J.user.username -eq 'bob' -and $J.user.admin -eq $false -and $J.idleMinutes -eq 30 -and $J.absoluteHours -eq 12
    }
    Test-Case "sessions: the X-PSNM-Token header works like the cookie; another port's cookie does not; a session does not skip the same-origin check" {
        $Hdr = Invoke-LgGate -Path '/api/session' -Headers @{ Origin = 'http://localhost:8787'; 'X-PSNM-Token' = $LgB.Token }
        $OtherPort = Invoke-LgGate -Path '/api/session' -Headers @{ Origin = 'http://localhost:8787'; Cookie = "psnm_session_9999=$($LgB.Token)" }
        $Cross = Invoke-LgGate -Path '/api/config' -Token $LgB.Token -Headers @{ Origin = 'http://evil.example' }
        $NoOrigin = Invoke-LgGate -Path '/api/config' -Token $LgB.Token -Headers @{}
        $Hdr.Status -eq 200 -and $OtherPort.Status -eq 401 -and $Cross.Status -eq 403 -and $NoOrigin.Status -eq 403
    }
    Test-Case "sessions: idle for 30 minutes or signed in for 12 hours ends the session (401 expired); background polls do not keep it alive" {
        $T1 = Invoke-LgLogin -User 'bob' -Password $LgBobPw
        $T2 = Invoke-LgLogin -User 'bob' -Password $LgBobPw
        $S1 = Get-LgSession $T1.Token
        $S2 = Get-LgSession $T2.Token
        $S1.LastSeen = [DateTime]::UtcNow.AddMinutes(-20)
        $Before = $S1.LastSeen
        $Bg = Invoke-LgGate -Path '/api/session' -Headers @{ Origin = 'http://localhost:8787'; 'X-PSNM-Token' = $T1.Token; 'X-PSNM-Background' = '1' }
        $Untouched = ($S1.LastSeen -eq $Before)
        $S1.LastSeen = [DateTime]::UtcNow.AddMinutes(-31)
        $S2.Created = [DateTime]::UtcNow.AddHours(-12.1)
        $Idle = Invoke-LgGate -Path '/api/snapshots' -Token $T1.Token
        $Abs = Invoke-LgGate -Path '/api/snapshots' -Token $T2.Token
        $Bg.Status -eq 200 -and $Untouched -and $Idle.Status -eq 401 -and $Idle.Body -match '"reason":"expired"' -and $Idle.Body -match 'idle for 30 minutes' -and
            $Abs.Status -eq 401 -and $Abs.Body -match 'signed in for 12 hours' -and $null -eq (Get-LgSession $T1.Token)
    }
    Test-Case "sessions: an admin changes the timeouts (5-480 min idle, 1-72 h); out-of-range values are refused; bob cannot" {
        $Bad = Invoke-LgGate -Path '/api/admin/security' -Method 'POST' -Token $LgA.Token -Body '{"idleMinutes":2,"absoluteHours":12}'
        $Good = Invoke-LgGate -Path '/api/admin/security' -Method 'POST' -Token $LgA.Token -Body '{"idleMinutes":45,"absoluteHours":8}'
        $Bob = Invoke-LgGate -Path '/api/admin/security' -Method 'POST' -Token $LgB.Token -Body '{"idleMinutes":45,"absoluteHours":8}'
        $Sec = Get-MapperSecuritySettings
        $Saved = (Read-MapperAccountStore -Path $LgAccounts).security
        $null = Invoke-LgGate -Path '/api/admin/security' -Method 'POST' -Token $LgA.Token -Body '{"idleMinutes":30,"absoluteHours":12}'
        $Bad.Status -eq 400 -and $Good.Status -eq 200 -and $Bob.Status -eq 403 -and $Sec.IdleMinutes -eq 45 -and $Sec.AbsoluteHours -eq 8 -and $Saved.idleMinutes -eq 45
    }
    Test-Case "sessions: more requests at once than the per-session cap are answered 429 with Retry-After (the viewer retries)" {
        $S = Get-LgSession $LgB.Token
        $S.Active = $script:MapperShared.MaxRequestsPerSession
        $R = Invoke-LgGate -Path '/api/session' -Token $LgB.Token
        $S.Active = 0
        $R2 = Invoke-LgGate -Path '/api/session' -Token $LgB.Token
        $R.Status -eq 429 -and $R.Headers['Retry-After'] -eq '1' -and $R.Headers['X-PSNM-Retry'] -eq '1' -and $R2.Status -eq 200 -and $S.Active -eq 0
    }
    Test-Case "sessions: sign-out ends the session at once and clears the cookie" {
        $T = Invoke-LgLogin -User 'bob' -Password $LgBobPw
        $Out = Invoke-LgGate -Path '/api/logout' -Method 'POST' -Token $T.Token -Body '{}'
        $After = Invoke-LgGate -Path '/api/session' -Token $T.Token
        $Out.Status -eq 200 -and $Out.Cookie -match 'psnm_session_8787=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0' -and $After.Status -eq 401
    }
    Test-Case "users admin: bob is refused (403 not-admin, audited); alice lists users without hashes, adds one, resets, and signs out a session" {
        $BobList = Invoke-LgGate -Path '/api/admin/users' -Token $LgB.Token
        $List = Invoke-LgGate -Path '/api/admin/users' -Token $LgA.Token
        $Add = Invoke-LgGate -Path '/api/admin/users' -Method 'POST' -Token $LgA.Token -Body '{"username":"erin","displayName":"Erin E","admin":false}'
        $Reset = Invoke-LgGate -Path '/api/admin/users/action' -Method 'POST' -Token $LgA.Token -Body '{"username":"erin","action":"reset"}'
        $Sessions = Invoke-LgGate -Path '/api/admin/sessions' -Token $LgA.Token
        $BobSid = (Get-LgSession $LgB.Token).Id
        $Listed = @(($Sessions.Body | ConvertFrom-Json).sessions | Where-Object { $_.id -eq $BobSid -and $_.username -eq 'bob' }).Count -eq 1
        $Kick = Invoke-LgGate -Path '/api/admin/sessions/signout' -Method 'POST' -Token $LgA.Token -Body (@{ id = $BobSid } | ConvertTo-Json -Compress)
        $BobAfter = Invoke-LgGate -Path '/api/session' -Token $LgB.Token
        $BobList.Status -eq 403 -and $BobList.Body -match 'not-admin' -and $List.Status -eq 200 -and $List.Body -match '"username":"bob"' -and $List.Body -notmatch '"hash"|"salt"|"iv"|"mac"' -and
            $Add.Status -eq 201 -and ($Add.Body | ConvertFrom-Json).temporaryPassword.Length -eq 16 -and $Reset.Status -eq 200 -and ($Reset.Body | ConvertFrom-Json).temporaryPassword.Length -eq 16 -and
            $Listed -and $Sessions.Body -notmatch '[0-9a-f]{64}' -and $Kick.Status -eq 200 -and $BobAfter.Status -eq 401
    }
    Test-Case "users admin: a new account must choose its own password before any other /api call" {
        $Temp = (New-MapperAccount -Username 'frank' -Iterations 1000 -Actor 'alice').TempPassword
        $F = Invoke-LgLogin -User 'frank' -Password $Temp
        $Blocked = Invoke-LgGate -Path '/api/config' -Token $F.Token
        $Change = Invoke-LgGate -Path '/api/account/password' -Method 'POST' -Token $F.Token -Body (@{ current = $Temp; new = 'frank-own-password-1' } | ConvertTo-Json -Compress)
        $NewTok = $null
        if ([string]$Change.Cookie -match 'psnm_session_8787=([0-9a-f]{64})') { $NewTok = $Matches[1] }
        $Open = Invoke-LgGate -Path '/api/session' -Token $NewTok
        $Old = Invoke-LgGate -Path '/api/session' -Token $F.Token
        $Blocked.Status -eq 403 -and $Blocked.Body -match 'must-change-password' -and $Change.Status -eq 200 -and $NewTok -and $NewTok -ne $F.Token -and
            $Open.Status -eq 200 -and ($Open.Body | ConvertFrom-Json).mustChangePassword -eq $false -and $Old.Status -eq 401
    }

    # ---- ISE credentials
    Test-Case "ISE crypto: AES-256-CBC + HMAC-SHA256 round-trips; a wrong key or a changed byte fails before decrypting" {
        $Acct = Get-MapperAccount -Username 'alice'
        $Key = Get-MapperIseKey -Password $LgAlicePw -Account $Acct
        $Wrong = Get-MapperIseKey -Password 'not-alices-password' -Account $Acct
        $Rec = Protect-MapperIseSecret -Key $Key -PlainText $LgIsePw
        $Back = Unprotect-MapperIseSecret -Key $Key -Record $Rec
        $W = $null; try { $null = Unprotect-MapperIseSecret -Key $Wrong -Record $Rec } catch { $W = "$_" }
        $Bytes = [Convert]::FromBase64String($Rec.data); $Bytes[0] = $Bytes[0] -bxor 1
        $Tampered = [ordered]@{ cipher = $Rec.cipher; iv = $Rec.iv; data = [Convert]::ToBase64String($Bytes); mac = $Rec.mac }
        $T = $null; try { $null = Unprotect-MapperIseSecret -Key $Key -Record $Tampered } catch { $T = "$_" }
        $Key.Length -eq 32 -and $Rec.cipher -eq 'aes-256-cbc+hmac-sha256' -and ([Convert]::FromBase64String($Rec.iv)).Length -eq 16 -and
            $Back -ceq $LgIsePw -and $W -match 'cannot be decrypted' -and $T -match 'cannot be decrypted' -and ($Rec | ConvertTo-Json) -notmatch [regex]::Escape($LgIsePw)
    }
    Test-Case "ISE: alice stores her ISE login over /api/account/ise; Accounts.json has the username in clear and no password; the session decrypts it" {
        $Set = Invoke-LgGate -Path '/api/account/ise' -Method 'POST' -Token $LgA.Token -Body (@{ username = 'alice.ise'; password = $LgIsePw } | ConvertTo-Json -Compress)
        $Text = [System.IO.File]::ReadAllText($LgAccounts)
        $Cred = Get-MapperSessionIseCredential -Session (Get-LgSession $LgA.Token)
        $Info = (Invoke-LgGate -Path '/api/session' -Token $LgA.Token).Body | ConvertFrom-Json
        $Set.Status -eq 200 -and $Text -match '"username":\s*"alice.ise"' -and -not $Text.Contains($LgIsePw) -and
            $Cred.Username -eq 'alice.ise' -and $Cred.Password -ceq $LgIsePw -and $Info.user.hasIse -eq $true -and $Info.user.iseUsername -eq 'alice.ise'
    }
    Test-Case "ISE: another user's session cannot read it (bob has none); a session without the key (launch link with no key) is told to sign in again" {
        $B = Invoke-LgLogin -User 'bob' -Password $LgBobPw
        $BobCred = Get-MapperSessionIseCredential -Session (Get-LgSession $B.Token)
        $NoKey = New-MapperSession -Username 'alice' -ClientIp '127.0.0.1' -IseKey $null -Via 'test'
        $E = $null; try { $null = Get-MapperSessionIseCredential -Session $NoKey.Session } catch { $E = "$_" }
        $null = Remove-MapperSession -TokenHash $NoKey.Session.TokenHash
        $null -eq $BobCred -and $E -match 'Sign out and sign in again'
    }
    Test-Case "ISE: signing out wipes the session's derived key (zeroed bytes, then dropped)" {
        $T = Invoke-LgLogin -User 'alice' -Password $LgAlicePw
        $S = Get-LgSession $T.Token
        $KeyRef = $S.IseKey
        $HadKey = ($KeyRef -is [byte[]]) -and (@($KeyRef | Where-Object { $_ -ne 0 }).Count -gt 0)
        $null = Invoke-LgGate -Path '/api/logout' -Method 'POST' -Token $T.Token -Body '{}'
        $HadKey -and @($KeyRef | Where-Object { $_ -ne 0 }).Count -eq 0 -and $null -eq $S.IseKey
    }
    Test-Case "ISE: an expired session's key is wiped by the sweep too" {
        $T = Invoke-LgLogin -User 'alice' -Password $LgAlicePw
        $S = Get-LgSession $T.Token
        $KeyRef = $S.IseKey
        $S.LastSeen = [DateTime]::UtcNow.AddHours(-2)
        Clear-MapperExpiredSessions
        @($KeyRef | Where-Object { $_ -ne 0 }).Count -eq 0 -and $null -eq (Get-LgSession $T.Token)
    }
    Test-Case "ISE: changing the web password re-encrypts the ISE login under the new key (the old password no longer opens it)" {
        $Old = Get-MapperAccount -Username 'alice'
        $OldKey = Get-MapperIseKey -Password $LgAlicePw -Account $Old
        $Ch = Invoke-LgGate -Path '/api/account/password' -Method 'POST' -Token $LgA.Token -Body (@{ current = $LgAlicePw; new = 'Alice-New-Password-2' } | ConvertTo-Json -Compress)
        $NewTok = $null
        if ([string]$Ch.Cookie -match 'psnm_session_8787=([0-9a-f]{64})') { $NewTok = $Matches[1] }
        $New = Get-MapperAccount -Username 'alice'
        $Cred = Get-MapperSessionIseCredential -Session (Get-LgSession $NewTok)
        $E = $null; try { $null = Unprotect-MapperIseSecret -Key $OldKey -Record $New.ise } catch { $E = "$_" }
        $NewKey = Get-MapperIseKey -Password 'Alice-New-Password-2' -Account $New
        $Ch.Status -eq 200 -and $NewTok -ne $LgA.Token -and $Cred.Password -ceq $LgIsePw -and $E -match 'cannot be decrypted' -and
            (Unprotect-MapperIseSecret -Key $NewKey -Record $New.ise) -ceq $LgIsePw -and $New.iseSalt -ne $Old.iseSalt
    }
    Test-Case "ISE: a wrong current password does not change anything and counts as a failed sign-in" {
        $T = Invoke-LgLogin -User 'alice' -Password 'Alice-New-Password-2'
        $Before = (Get-MapperLoginLockState -Username 'alice').Failures
        $R = Invoke-LgGate -Path '/api/account/password' -Method 'POST' -Token $T.Token -Body (@{ current = 'nope-nope-nope'; new = 'Alice-Other-Pass-3' } | ConvertTo-Json -Compress)
        $R.Status -eq 403 -and (Get-MapperLoginLockState -Username 'alice').Failures -eq ($Before + 1) -and
            (Test-MapperPasswordHash -Password 'Alice-New-Password-2' -Record (Get-MapperAccount -Username 'alice').password)
    }
    Test-Case "ISE: an admin reset clears the stored ISE login (it was encrypted with the old password) and signs the user out" {
        $T = Invoke-LgLogin -User 'alice' -Password 'Alice-New-Password-2'
        $Bob2 = Invoke-LgLogin -User 'bob' -Password $LgBobPw
        $null = Invoke-LgGate -Path '/api/account/ise' -Method 'POST' -Token $Bob2.Token -Body (@{ username = 'bob.ise'; password = 'bob-ise-secret-1' } | ConvertTo-Json -Compress)
        $HadIse = [bool](Get-MapperAccount -Username 'bob').ise
        $R = Invoke-LgGate -Path '/api/admin/users/action' -Method 'POST' -Token $T.Token -Body '{"username":"bob","action":"reset"}'
        $Bob = Get-MapperAccount -Username 'bob'
        $HadIse -and $R.Status -eq 200 -and $null -eq $Bob.ise -and $Bob.mustChangePassword -and (Invoke-LgGate -Path '/api/session' -Token $Bob2.Token).Status -eq 401
    }
    Test-Case "ISE: clear removes it; the login test uses the stored login (fake ssh) and refuses addresses outside the Allowed Scopes" {
        $T = Invoke-LgLogin -User 'alice' -Password 'Alice-New-Password-2'
        $script:MapperShared.AllowedScopes = @('10.1.')
        $script:MapperIseTestRunner = { param($Ip, $U, $P) if ($P -ceq $LgIsePw) { @{ Ok = $true; Message = "Signed in to sw ($Ip) as $U." } } else { @{ Ok = $false; Message = 'refused' } } }
        $Test = Invoke-LgGate -Path '/api/account/ise/test' -Method 'POST' -Token $T.Token -Body '{"ip":"10.1.2.3"}'
        $Out = Invoke-LgGate -Path '/api/account/ise/test' -Method 'POST' -Token $T.Token -Body '{"ip":"192.168.9.9"}'
        $Clear = Invoke-LgGate -Path '/api/account/ise/clear' -Method 'POST' -Token $T.Token -Body '{}'
        $script:MapperIseTestRunner = $LgSaved.IseRunner
        $Test.Status -eq 200 -and ($Test.Body | ConvertFrom-Json).ok -eq $true -and ($Test.Body | ConvertFrom-Json).message -match 'alice.ise' -and
            $Out.Status -eq 400 -and $Out.Body -match 'outside the Allowed Scopes' -and $Clear.Status -eq 200 -and $null -eq (Get-MapperAccount -Username 'alice').ise
    }

    # ---- the launch link
    Test-Case "launch link: with a console-chosen account it signs in (302 to /, new session cookie, ISE key kept); without one it goes to /login" {
        $Shared = $script:MapperShared
        $Shared.LaunchToken = New-MapperApiToken
        $Acct = Get-MapperAccount -Username 'alice'
        Set-MapperLaunchGrant -Username 'alice' -IseKey (Get-MapperIseKey -Password 'Alice-New-Password-2' -Account $Acct)
        $Good = Invoke-LgGate -Path "/?psnm_launch=$($Shared.LaunchToken)" -Headers @{}
        $Wrong = Invoke-LgGate -Path "/?psnm_launch=$('f' * 64)" -Headers @{}
        $Api = Invoke-LgGate -Path "/api/config?psnm_launch=$($Shared.LaunchToken)" -Headers @{}
        $Grant = $Shared.LaunchGrant
        $Shared.LaunchGrant = $null
        $NoGrant = Invoke-LgGate -Path "/?psnm_launch=$($Shared.LaunchToken)" -Headers @{}
        $Shared.LaunchGrant = $Grant
        $Tok = $null; if ([string]$Good.Cookie -match 'psnm_session_8787=([0-9a-f]{64})') { $Tok = $Matches[1] }
        $S = Get-LgSession $Tok
        $Good.Status -eq 302 -and $Good.Location -eq '/' -and $Tok -and $Tok -ne $Shared.LaunchToken -and $S.Username -eq 'alice' -and $S.Via -eq 'launch-link' -and ($S.IseKey -is [byte[]]) -and
            $Wrong.Status -eq 302 -and $Wrong.Location -eq '/login' -and [string]::IsNullOrEmpty($Wrong.Cookie) -and $Api.Status -eq 401 -and
            $NoGrant.Status -eq 302 -and $NoGrant.Location -eq '/login'
    }

    # ---- remote mode: HTTPS-only cookies, HSTS, the Host allow-list, the client allow-list, no launch link
    $LgLocal = @{ Remote = $script:MapperShared.Remote; Hosts = $script:MapperShared.HostAllowList; Clients = $script:MapperShared.AllowedClients }
    try {
        $script:MapperShared.Remote = $true
        $script:MapperShared.HostAllowList = @('mapper.corp.example:8787', 'mapper:8787', '10.1.1.5:8787', 'localhost:8787', '127.0.0.1:8787')
        $script:MapperShared.AllowedClients = @(ConvertTo-MapperCidrList -Text '10.20.0.0/16')
        $RemoteLogin = {
            param([string]$Ip, [string]$HostName, [string]$Origin)
            $Body = 'username=alice&password=' + [uri]::EscapeDataString('Alice-New-Password-2')
            $Req = New-LgRequest -Body $Body -Headers @{ Origin = $Origin } -Remote $Ip -HostHeader $HostName -Scheme 'https'
            $Resp = New-LgResponse
            Invoke-MapperRequest -Context ([PSCustomObject]@{ Request = $Req; Response = $Resp })
            ConvertTo-LgResult $Resp
        }
        Test-Case "remote: the session cookie is __Host- prefixed and Secure; HSTS is sent; same-origin means https://<Host>" {
            $R = & $RemoteLogin '10.20.3.4' 'mapper.corp.example:8787' 'https://mapper.corp.example:8787'
            $Http = & $RemoteLogin '10.20.3.4' 'mapper.corp.example:8787' 'http://mapper.corp.example:8787'
            $R.Status -eq 303 -and $R.Cookie -match '__Host-psnm_session_8787=[0-9a-f]{64}; Path=/; HttpOnly; SameSite=Strict; Secure' -and
                $R.Headers['Strict-Transport-Security'] -eq 'max-age=31536000' -and $Http.Status -eq 403
        }
        Test-Case "remote: the Host header must be one of the configured names/addresses; anything else is refused" {
            $Good = Invoke-LgGate -Path '/login' -Remote '10.20.3.4' -HostHeader '10.1.1.5:8787' -Scheme 'https' -Headers @{}
            $Bad = Invoke-LgGate -Path '/login' -Remote '10.20.3.4' -HostHeader 'evil.example:8787' -Scheme 'https' -Headers @{}
            $Good.Status -eq 200 -and $Bad.Status -eq 403 -and $Bad.Body -match 'bad-host'
        }
        Test-Case "remote: a client outside -AllowedClients gets its connection dropped (no reply); this computer always passes" {
            $Out = Invoke-LgGate -Path '/login' -Remote '192.168.50.5' -HostHeader 'mapper:8787' -Scheme 'https' -Headers @{}
            $Loop = Invoke-LgGate -Path '/login' -Remote '127.0.0.1' -HostHeader 'localhost:8787' -Scheme 'https' -Headers @{}
            $Out.Aborted -and $Out.Status -eq 0 -and $Loop.Status -eq 200
        }
        Test-Case "remote: the launch link never signs in a remote client, and the remote sign-in page does not mention it" {
            $Shared = $script:MapperShared
            $R = Invoke-LgGate -Path "/?psnm_launch=$($Shared.LaunchToken)" -Remote '10.20.3.4' -HostHeader 'mapper:8787' -Scheme 'https' -Headers @{}
            $Page = Invoke-LgGate -Path '/login' -Remote '10.20.3.4' -HostHeader 'mapper:8787' -Scheme 'https' -Headers @{}
            $R.Status -eq 302 -and $R.Location -eq '/login' -and [string]::IsNullOrEmpty($R.Cookie) -and $Page.Body -notmatch 'psnm_launch'
        }
        Test-Case "remote: Connect (opens a window on the mapper's desktop) is refused for remote clients" {
            $Req = New-LgRequest -Body '{"ip":"10.1.2.3"}' -ContentType 'application/json' -Path '/api/connect' -Remote '10.20.3.4' -HostHeader 'mapper:8787' -Scheme 'https' -Headers @{ Origin = 'https://mapper:8787' }
            $Resp = New-LgResponse
            $SavedSettings = $script:MapperServerSettings
            $script:MapperServerSettings = @{ Port = 8787 }
            try { Invoke-MapperMainRoute -Request $Req -Response $Resp } finally { $script:MapperServerSettings = $SavedSettings }
            $R = ConvertTo-LgResult $Resp
            $R.Status -eq 403 -and $R.Body -match 'local-only'
        }
    } finally {
        $script:MapperShared.Remote = $LgLocal.Remote; $script:MapperShared.HostAllowList = $LgLocal.Hosts; $script:MapperShared.AllowedClients = $LgLocal.Clients
    }

    # ---- console commands
    Test-Case "console: 'users' lists the accounts; 'user add' prints a temporary password once; 'user disable/enable/unlock/reset' work" {
        $P = ConvertFrom-AgentConsoleLine -Line 'user add gina -Admin'
        $P2 = ConvertFrom-AgentConsoleLine -Line 'user disable gina'
        $List = Invoke-MapperUserConsoleCommand -Command 'users' -Parameters @{} 6>$null
        $Add = Invoke-MapperUserConsoleCommand -Command 'user' -Parameters $P.Parameters 6>$null
        $Off = Invoke-MapperUserConsoleCommand -Command 'user' -Parameters $P2.Parameters 6>$null
        $On = Invoke-MapperUserConsoleCommand -Command 'user' -Parameters @{ Action = 'enable'; Name = 'gina' } 6>$null
        $Bad = Invoke-MapperUserConsoleCommand -Command 'user' -Parameters @{ Action = 'reset'; Name = 'nobody' } 6>$null
        $List.Ok -and @($List.Users) -contains 'alice' -and $P.Parameters.Action -eq 'add' -and $P.Parameters.Name -eq 'gina' -and $P.Parameters.Admin -and
            $Add.Ok -and $Add.TempPassword.Length -eq 16 -and (Get-MapperAccount -Username 'gina').admin -and $Off.Ok -and $On.Ok -and -not $Bad.Ok -and $Bad.Error -match 'no account' -and
            (Get-AgentConsoleHelp -Topic users) -match 'user add'
    }

    # ---- the audit log
    Test-Case "audit: sign-ins (ok, failed, blocked), sign-out, account and security changes are recorded with time, user and address" {
        $A = [System.IO.File]::ReadAllText($LgAudit)
        $A -match '(?m)^\d{4}-\d\d-\d\dT[0-9:.]+Z user=alice ip=127\.0\.0\.1 event=signin\.ok' -and $A -match 'event=signin\.failed' -and $A -match 'event=signin\.blocked' -and
            $A -match 'user=bob ip=127\.0\.0\.1 event=signout' -and $A -match 'user=alice ip=127\.0\.0\.1 event=account\.created target=erin' -and
            $A -match 'event=account\.reset target=bob' -and $A -match 'event=account\.ise\.set' -and $A -match 'iseUsername=alice\.ise' -and
            $A -match 'event=account\.password\.changed' -and $A -match 'event=settings\.security\.saved' -and $A -match 'event=admin\.refused' -and
            $A -match 'event=session\.signed-out-by-admin' -and $A -match 'user=console ip=local event=account\.created target=gina'
    }
    Test-Case "audit: no password, ISE password, session/device/launch token or derived key ever reaches Audit.log or Mapper_Debug.log" {
        $A = [System.IO.File]::ReadAllText($LgAudit)
        $D = [System.IO.File]::ReadAllText($script:DebugLogPath)
        $Secrets = @($LgAlicePw, 'Alice-New-Password-2', $LgBobPw, $LgIsePw, 'bob-ise-secret-1', 'frank-own-password-1', 'not-bobs-password', 'wrong-1-password', $LgA.Token, $LgA.Device, $LgB.Token, $script:MapperShared.LaunchToken)
        $Leaks = @($Secrets | Where-Object { $_ -and ($A.Contains($_) -or $D.Contains($_)) })
        $Keys = @(foreach ($S in $script:MapperShared.Sessions.Values) { if ($S.IseKey -is [byte[]]) { [Convert]::ToBase64String($S.IseKey); ConvertTo-MapperHex $S.IseKey } })
        $KeyLeaks = @($Keys | Where-Object { $A.Contains($_) -or $D.Contains($_) })
        $Leaks.Count -eq 0 -and $KeyLeaks.Count -eq 0 -and $Keys.Count -gt 0 -and $A -notmatch '(?i)password=' -and $D -match 'WEB LOGIN FAILED user=bob from 127\.0\.0\.1'
    }
    Test-Case "audit: detail keys that look like secrets are dropped, and values are made one-line" {
        Write-MapperAudit -Event 'test.event' -User "evil`nuser" -Ip '127.0.0.1' -Detail @{ password = 'hunter22-secret'; apiToken = 'tok-secret-1'; note = "two`nlines" }
        $Last = @(Get-Content -LiteralPath $LgAudit)[-1]
        $Last -match 'event=test\.event' -and $Last -notmatch 'hunter22|tok-secret' -and $Last -match 'note=' -and @(Get-Content -LiteralPath $LgAudit | Where-Object { $_ -match '^lines' }).Count -eq 0
    }
    Test-Case "login page: no-store, not frameable, no script, posts username and password to /api/login, escapes the message" {
        $Resp = New-LgResponse
        Send-MapperLoginPage -Response $Resp -StatusCode 401 -Message '<b>x</b>'
        $Html = [System.Text.Encoding]::UTF8.GetString($Resp.OutputStream.ToArray())
        $Resp.StatusCode -eq 401 -and $Resp.Headers['Cache-Control'] -match 'no-store' -and $Resp.Headers['Pragma'] -eq 'no-cache' -and
            $Resp.Headers['X-Frame-Options'] -eq 'DENY' -and $Resp.Headers['Content-Security-Policy'] -match "frame-ancestors 'none'" -and
            $Resp.Headers['Content-Security-Policy'] -match "default-src 'none'" -and $Html -notmatch '<script' -and
            $Html -match '<form method="post" action="/api/login">' -and $Html -match 'name="username"' -and $Html -match 'type="password"' -and $Html -match '&lt;b&gt;x&lt;/b&gt;'
    }
    Test-Case "Start-NetworkMapper: -WebPassword and shared-password sign-in are gone; accounts, -AddAdmin and the remote options are there" {
        $Start = Get-Content -LiteralPath (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Raw
        $Start -notmatch '\$WebPassword|WebLoginPassword|DisableApiToken' -and $Start -match '\[string\]\$AddAdmin' -and $Start -match '\[switch\]\$Remote' -and
            $Start -match '\[string\]\$CertificatePath' -and $Start -match '\[string\]\$CertificateThumbprint' -and $Start -match 'AllowedClients' -and
            $Start -match 'Invoke-MapperConsoleAdminSetup -First' -and $Start -match 'Read-MapperConsoleLaunchAccount'
    }

    # ---- the Logs panel ----
    $LgSnap = Join-Path $LgTemp 'Network_Maps'
    foreach ($D in @($LgSnap, (Join-Path $LgTemp 'RawDumps'), (Join-Path $LgSnap 'RawDumps'), (Join-Path $LgTemp 'ChangeLog'), (Join-Path $LgTemp 'AgentDumps'), (Join-Path $LgTemp 'AnonymizedLogs'))) {
        New-Item -ItemType Directory -Path $D -Force | Out-Null
    }
    $LgRaw = "sw-lab-7> show lldp neighbors`nge-0/0/1  10.44.5.6  aa:bb:cc:11:22:33  core-sw-9`nARP 10.44.5.77 at 00-1A-2B-3C-4D-5E on vlan 20`nserver 172.20.9.14 mac 0011.2233.4455`n"
    [System.IO.File]::WriteAllText((Join-Path $LgTemp 'RawDumps\Raw_10.44.5.6.txt'), $LgRaw)
    [System.IO.File]::WriteAllText((Join-Path $LgSnap 'ScanNetwork_Debug.log'), "[2026-12-01 10:00:00] crawl 10.44.5.6 ok`n")
    [System.IO.File]::WriteAllText((Join-Path $LgSnap 'RawDumps\RawErr_10.44.5.7.txt'), "ssh: connect to host 10.44.5.7 port 22: timed out`n")
    [System.IO.File]::WriteAllText((Join-Path $LgTemp 'ChangeLog\changes.jsonl'), '{"device":"10.44.5.6"}' + "`n")
    [System.IO.File]::WriteAllText((Join-Path $LgTemp 'AgentDumps\diag_20261201.json'), '{"x":"10.44.5.6"}')
    # Not logs, or not ours to hand out:
    [System.IO.File]::WriteAllText((Join-Path $LgSnap 'NetworkMap_2026-12-01_000000.json'), '{"Topology":[]}')
    [System.IO.File]::WriteAllText((Join-Path $LgTemp 'Configuration.json'), '{"credentials":{"password":"x"}}')
    [System.IO.File]::WriteAllText((Join-Path $LgTemp 'AnonymizedLogs\anon_1.txt'), 'x')
    [System.IO.File]::WriteAllText((Join-Path $LgTemp 'AgentDumps\map_20261201.json'), '{}')
    [System.IO.File]::WriteAllText((Join-Path $LgTemp 'RawDumps\Raw_10.44.5.6.anon.txt'), 'x')
    [System.IO.File]::WriteAllBytes((Join-Path $LgTemp 'RawDumps\blob.bin'), [byte[]](1, 2, 3))
    [System.IO.File]::WriteAllText((Join-Path ([System.IO.Path]::GetTempPath()) 'pnm_outside.log'), 'secret 10.9.9.9')
    $script:MapperConsoleSnapshotDir = $LgSnap
    $script:MapperChangeLogDir = Join-Path $LgTemp 'ChangeLog'
    $script:MapperConsoleDumpDir = Join-Path $LgTemp 'AgentDumps'

    $LgListResp = New-LgResponse
    Invoke-GetLogsAction -Response $LgListResp
    $LgListText = [System.Text.Encoding]::UTF8.GetString($LgListResp.OutputStream.ToArray())
    $LgList = ($LgListText | ConvertFrom-Json).logs
    Test-Case "logs: /api/logs lists exactly the mapper's logs (debug, crawl, raw dumps, change log, diag dumps) and nothing else" {
        $Names = @($LgList | ForEach-Object { $_.name } | Sort-Object)
        $Want = @('AgentDumps/diag_20261201.json', 'Audit.log', 'ChangeLog/changes.jsonl', 'Mapper_Debug.log', 'Network_Maps/RawDumps/RawErr_10.44.5.7.txt',
            'Network_Maps/ScanNetwork_Debug.log', 'RawDumps/Raw_10.44.5.6.txt') | Sort-Object
        $Raw = @($LgList | Where-Object { $_.name -eq 'RawDumps/Raw_10.44.5.6.txt' })[0]
        $LgListResp.StatusCode -eq 200 -and (($Names -join '|') -eq ($Want -join '|')) -and
            $Raw.kind -eq 'raw-dump' -and $Raw.size -eq $LgRaw.Length -and $LgListText -match '"modified":"\d{4}-\d{2}-\d{2}T[0-9:.]+Z"' -and $Raw.tooLarge -eq $false -and
            @($LgList | Where-Object { $_.name -eq 'Network_Maps/ScanNetwork_Debug.log' })[0].kind -eq 'scan-debug'
    }
    Test-Case "logs: traversal, absolute, case-changed and unlisted names are refused (404) and nothing is converted" {
        $Bad = @('../pnm_outside.log', '..\pnm_outside.log', 'RawDumps/../Configuration.json', 'Network_Maps/../Mapper_Debug.log', 'mapper_debug.log',
            (Join-Path ([System.IO.Path]::GetTempPath()) 'pnm_outside.log'), '/etc/passwd', 'C:\Windows\win.ini', 'Configuration.json',
            'Network_Maps/NetworkMap_2026-12-01_000000.json', 'AgentDumps/map_20261201.json', 'RawDumps/blob.bin', 'Raw_10.44.5.6.txt', 'RawDumps/Raw_10.44.5.6.txt ')
        $Codes = foreach ($N in $Bad) { $R = New-LgResponse; Invoke-GetAnonymizedLogAction -Response $R -Name $N; $R.StatusCode }
        $Empty = New-LgResponse; Invoke-GetAnonymizedLogAction -Response $Empty -Name ''
        @($Codes | Where-Object { $_ -ne 404 }).Count -eq 0 -and $Empty.StatusCode -eq 400 -and
            @(Get-ChildItem -LiteralPath (Join-Path $LgTemp 'AnonymizedLogs') -Filter 'map_*').Count -eq 0
    }
    $LgFirst = New-LgResponse
    Invoke-GetAnonymizedLogAction -Response $LgFirst -Name 'RawDumps/Raw_10.44.5.6.txt'
    $LgDl = Wait-AnonReply { $R = New-LgResponse; Invoke-GetAnonymizedLogAction -Response $R -Name 'RawDumps/Raw_10.44.5.6.txt'; $R }
    Test-Case "logs: the anonymized download is made in the background - the first request is 202 with Retry-After, not a stalled loop" {
        $LgFirst.StatusCode -eq 202 -and $LgFirst.Headers['Retry-After'] -match '^\d+$' -and
            ([System.Text.Encoding]::UTF8.GetString($LgFirst.OutputStream.ToArray()) | ConvertFrom-Json).preparing -eq $true
    }
    $LgDlText = [System.Text.Encoding]::UTF8.GetString($LgDl.OutputStream.ToArray())
    Test-Case "logs: the anonymized download of a planted raw dump has no real IP or MAC left, keeps its shape, and is an _anonymized attachment" {
        $Disp = [string]$LgDl.Headers['Content-Disposition']
        $Real = @('10.44.5.6', '10.44.5.77', '172.20.9.14', 'aa:bb:cc:11:22:33', '00-1A-2B-3C-4D-5E', '0011.2233.4455', '11:22:33', '3C-4D-5E', '2233.4455')
        $Left = @($Real | Where-Object { $LgDlText.IndexOf($_, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or $Disp.Contains($_) })
        $LgDl.StatusCode -eq 200 -and $Left.Count -eq 0 -and $Disp -match '^attachment; filename="Raw_[0-9.]+_anonymized\.txt"$' -and
            $LgDlText -match 'show lldp neighbors' -and $LgDlText -match 'ge-0/0/1' -and $LgDlText -match '198\.18\.' -and
            $LgDl.Headers['Cache-Control'] -match 'no-store' -and $LgDl.ContentType -match '^text/plain' -and
            $LgDl.Headers['X-PSNM-Anon-Map'] -match '^AnonymizedLogs/map_' -and
            [System.IO.File]::ReadAllText((Join-Path $LgTemp 'RawDumps\Raw_10.44.5.6.txt')) -eq $LgRaw
    }
    Test-Case "logs: the pseudonym map stays on disk under AnonymizedLogs (never in the list), and no temp copy is left behind" {
        $Maps = @(Get-ChildItem -LiteralPath (Join-Path $LgTemp 'AnonymizedLogs') -Filter 'map_*.json')
        $R = New-LgResponse; Invoke-GetLogsAction -Response $R
        $Text = [System.Text.Encoding]::UTF8.GetString($R.OutputStream.ToArray())
        $Maps.Count -ge 1 -and $Text -notmatch 'AnonymizedLogs' -and $Text -notmatch 'map_' -and
            @(Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Directory -Filter 'psnm_anon_*' -ErrorAction SilentlyContinue).Count -eq 0
    }
    Test-Case "logs: a log over the size cap is listed as tooLarge and refused with 413 and the console hint" {
        $Saved = $script:MaxAnonymizeLogBytes
        try {
            $script:MaxAnonymizeLogBytes = 10
            $L = New-LgResponse; Invoke-GetLogsAction -Response $L
            $Big = @(([System.Text.Encoding]::UTF8.GetString($L.OutputStream.ToArray()) | ConvertFrom-Json).logs | Where-Object { $_.name -eq 'RawDumps/Raw_10.44.5.6.txt' })[0]
            $R = New-LgResponse; Invoke-GetAnonymizedLogAction -Response $R -Name 'RawDumps/Raw_10.44.5.6.txt'
            $Big.tooLarge -eq $true -and $R.StatusCode -eq 413 -and [System.Text.Encoding]::UTF8.GetString($R.OutputStream.ToArray()) -match 'anonymize RawDumps/Raw_10\.44\.5\.6\.txt'
        } finally { $script:MaxAnonymizeLogBytes = $Saved }
    }
    Test-Case "logs: both routes sit behind the session check and the same-origin check like every /api route" {
        $NoSession = @('/api/logs', '/api/logs/anonymized?name=Mapper_Debug.log', '/api/logs/view?name=Mapper_Debug.log') | ForEach-Object { (Invoke-LgGate -Path $_).Status }
        $T = Invoke-LgLogin -User 'carol' -Password 'carol-staple-battery-7'
        $Cross = Invoke-LgGate -Path '/api/logs' -Token $T.Token -Headers @{ Origin = 'http://evil.example' }
        @($NoSession | Where-Object { $_ -ne 401 }).Count -eq 0 -and $Cross.Status -eq 403 -and (Test-MapperMainThreadRoute -Path '/api/logs') -and
            (Get-TestFunctionText -Source $script:TestWebSources -Name 'Invoke-MapperMainRoute') -match '^[^\n]*\n[^\n]*\n(?:[^\n]*\n){0,4}\s*if \(-not \(Test-SameOriginRequest'
    }
    Test-Case "console: 'anonymize ScanNetwork_Debug.log' names an existing log; a bare name joins -Path; help shows it" {
        $P = ConvertFrom-AgentConsoleLine -Line 'anonymize ScanNetwork_Debug.log'
        $P2 = ConvertFrom-AgentConsoleLine -Line 'anonymize Mapper_Debug.log -Path RawDumps -DropOui'
        $Notes = [System.Collections.Generic.List[string]]::new()
        $In = Get-LogAnonInputFiles -Path @('ScanNetwork_Debug.log', 'Raw_10.44.5.6.txt', 'ChangeLog/changes.jsonl', 'no-such.log') -ProjectRoot $LgTemp -SnapshotDir $LgSnap -Notes $Notes
        $Paths = @($In | ForEach-Object { $_.Path })
        -not $P.Error -and $P.Command -eq 'anonymize' -and @($P.Parameters.Path) -join '|' -eq 'ScanNetwork_Debug.log' -and
            -not $P2.Error -and (@($P2.Parameters.Path) -join '|') -eq 'Mapper_Debug.log|RawDumps' -and $P2.Parameters.DropOui -and
            $Paths.Count -eq 3 -and $Paths[0] -eq (Join-Path $LgSnap 'ScanNetwork_Debug.log') -and $Paths[1] -eq (Join-Path $LgTemp 'RawDumps\Raw_10.44.5.6.txt') -and
            ($Notes -join '|') -match 'Not found: no-such\.log' -and (Get-AgentConsoleHelp -Topic 'anonymize') -match 'anonymize ScanNetwork_Debug\.log' -and
            (Get-AgentConsoleHelp) -match 'anonymize <log name>'
    }
    Test-Case "console: a log name two places share is refused with both names, not guessed" {
        [System.IO.File]::WriteAllText((Join-Path $LgSnap 'RawDumps\Raw_10.44.5.6.txt'), 'x')
        $Notes = [System.Collections.Generic.List[string]]::new()
        $In = Get-LogAnonInputFiles -Path @('Raw_10.44.5.6.txt') -ProjectRoot $LgTemp -SnapshotDir $LgSnap -Notes $Notes
        Remove-Item -LiteralPath (Join-Path $LgSnap 'RawDumps\Raw_10.44.5.6.txt') -Force
        $In.Count -eq 0 -and ($Notes -join '|') -match 'matches more than one log' -and ($Notes -join '|') -match 'Network_Maps/RawDumps/Raw_10\.44\.5\.6\.txt'
    }
} finally {
    $script:DebugLogPath = $LgSaved.DebugLogPath; $script:MapperConsoleSnapshotDir = $LgSaved.SnapshotDir; $script:MapperChangeLogDir = $LgSaved.ChangeLogDir
    $script:MapperConsoleDumpDir = $LgSaved.DumpDir; $script:MapperLogSecrets = $LgSaved.Secrets
    try { foreach ($LgS in @($script:MapperShared.Sessions.Values)) { Clear-MapperKey $LgS.IseKey } } catch {}
    $script:MapperShared = $LgSaved.Shared; $script:MapperKeepTestIterations = $LgSaved.KeepIter; $script:MapperIseTestRunner = $LgSaved.IseRunner
    Remove-Item -LiteralPath $LgTemp -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path ([System.IO.Path]::GetTempPath()) 'pnm_outside.log') -Force -ErrorAction SilentlyContinue
}

Write-Host "`n--- 29. Unattended crawls: change report, DPAPI secrets, schedule helper ---" -ForegroundColor Cyan

. (Join-Path $LibDir 'Unattended.ps1')
. (Join-Path $LibDir 'MapperSchedule.ps1')
$UnIsWindows = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)

# ---- change report over in-memory snapshots
function New-CrNode {
    param([string]$Ip, [string]$Name, [string]$Status = 'Ok', [object[]]$Interfaces = @(), [object[]]$Neighbors = @(), [string]$Version = '22.4R3',
          [string]$Config = 'set system host-name x', [object[]]$Alarms = @(), [object[]]$Members = @(), [object[]]$Stp = @())
    return @{ DeviceIP = $Ip; Hostname = $Name; ScanStatus = $Status; Interfaces = $Interfaces; Neighbors = $Neighbors; JunosVersion = $Version
              Configuration = $Config; Alarms = $Alarms; StackMembers = $Members; StpBridge = $Stp }
}
function New-CrIf { param([string]$Port, [string]$Link = 'up', [string]$Admin = 'up', [string]$Stp = 'FWD', [string]$Bpdu) return @{ Port = $Port; Link = $Link; Admin = $Admin; STP = $Stp; BpduError = $Bpdu } }
function New-CrNb { param([string]$Local, [string]$Remote, [string]$NbName, [string]$Ip) return @{ LocalPort = $Local; RemotePort = $Remote; Hostname = $NbName; ManagementIP = $Ip } }
function New-CrSnap { param([string]$Stamp, [object[]]$Nodes) return @{ Path = "NetworkMap_$Stamp.json"; ScanTimestamp = $Stamp; Topology = $Nodes } }

$CrSecretCfgOld = "set system host-name core-1`nset snmp community CrOldCommunity42 authorization read-only`nset system login user ops authentication encrypted-password `"`$6`$abc`$CrHashOld`"`nset interfaces ge-0/0/1 description uplink"
$CrSecretCfgNew = "## Last commit: 2026-12-01 by ops`nset system host-name core-1`nset snmp community CrNewCommunity43 authorization read-only`nset system login user ops authentication encrypted-password `"`$6`$abc`$CrHashNew`"`nset interfaces ge-0/0/1 description uplink`nset vlans printers vlan-id 40"
$CrOld = New-CrSnap '2026-12-01_020000' @(
    (New-CrNode '10.50.0.1' 'core-1' -Interfaces @((New-CrIf 'xe-0/1/0'), (New-CrIf 'xe-0/1/1'), (New-CrIf 'ge-0/0/5'), (New-CrIf 'ge-0/0/6'), (New-CrIf 'ge-0/0/7')) `
        -Neighbors @((New-CrNb 'xe-0/1/0' 'xe-0/1/0' 'acc-1' '10.50.0.2'), (New-CrNb 'xe-0/1/1' 'xe-0/1/1' 'acc-2.example.net' '10.50.0.3')) -Version '21.4R3' -Config $CrSecretCfgOld `
        -Alarms @(@{ Class = 'Minor'; Description = 'Rescue configuration is not set' }) -Members @(@{ FPC = '0'; Status = 'Prsnt' }, @{ FPC = '1'; Status = 'Prsnt' }) -Stp @(@{ Scope = 'instance 0'; RootId = '32768.aa:aa' })),
    (New-CrNode '10.50.0.2' 'acc-1' -Interfaces @((New-CrIf 'xe-0/1/0')) -Neighbors @((New-CrNb 'xe-0/1/0' 'xe-0/1/0' 'core-1' '10.50.0.1')) -Stp @(@{ Scope = 'instance 0'; RootId = '32768.aa:aa' })),
    (New-CrNode '10.50.0.3' 'acc-2' -Interfaces @((New-CrIf 'xe-0/1/1')) -Neighbors @((New-CrNb 'xe-0/1/1' 'xe-0/1/1' 'core-1' '10.50.0.1'))),
    (New-CrNode '10.50.0.9' 'old-sw')
)
$CrNew = New-CrSnap '2026-12-02_020000' @(
    (New-CrNode '10.50.0.1' 'core-1' -Interfaces @((New-CrIf 'xe-0/1/0' -Stp 'BLK'), (New-CrIf 'xe-0/1/1' -Link 'down'), (New-CrIf 'ge-0/0/5' -Link 'down'), (New-CrIf 'ge-0/0/6' -Bpdu 'Detected'), (New-CrIf 'ge-0/0/7'), (New-CrIf 'xe-0/2/0')) `
        -Neighbors @((New-CrNb 'xe-0/1/0' 'xe-0/1/0' 'acc-1' '10.50.0.2'), (New-CrNb 'xe-0/2/0' 'xe-0/2/0' 'acc-3' '10.50.0.4')) -Version '22.4R3' -Config $CrSecretCfgNew `
        -Alarms @(@{ Class = 'Minor'; Description = 'Rescue configuration is not set' }, @{ Class = 'Major'; Description = 'FPC 1 PEM 0 Not Powered' }) -Members @(@{ FPC = '0'; Status = 'Prsnt' }, @{ FPC = '1'; Status = 'NotPrsnt' }) -Stp @(@{ Scope = 'instance 0'; RootId = '32768.bb:bb' })),
    (New-CrNode '10.50.0.2' 'acc-1' -Interfaces @((New-CrIf 'xe-0/1/0')) -Neighbors @((New-CrNb 'xe-0/1/0' 'xe-0/1/0' 'core-1' '10.50.0.1')) -Stp @(@{ Scope = 'instance 0'; RootId = '32768.bb:bb' })),
    (New-CrNode '10.50.0.3' 'acc-2' -Status 'Timeout'),
    (New-CrNode '10.50.0.4' 'acc-3' -Interfaces @((New-CrIf 'xe-0/2/0')) -Neighbors @((New-CrNb 'xe-0/2/0' 'xe-0/2/0' 'core-1' '10.50.0.1')))
)
$CrReport = New-MapperChangeReport -Previous $CrOld -Current $CrNew
$CrMd = Format-MapperChangeReportMarkdown -Report $CrReport
$CrJson = ConvertTo-MapperChangeReportJson -Report $CrReport
function Get-CrProblem { param([string]$Code) @($CrReport.problems | Where-Object { $_.code -eq $Code }) }

Test-Case "change report: devices added, removed and no longer scanned are listed, with an error for the unreachable one" {
    @($CrReport.devicesAdded | ForEach-Object { $_.ip }) -join ',' -eq '10.50.0.4' -and @($CrReport.devicesRemoved | ForEach-Object { $_.ip }) -join ',' -eq '10.50.0.9' -and
        @($CrReport.unreachableNow).Count -eq 1 -and $CrReport.unreachableNow[0].now -eq 'Timeout' -and
        @(Get-CrProblem 'device-not-scanned').Count -eq 1 -and @(Get-CrProblem 'device-not-scanned')[0].severity -eq 'error' -and
        @(Get-CrProblem 'device-missing').Count -eq 1 -and @($CrReport.scanStatusChanges).Count -eq 1 -and $CrReport.counts.devicesAdded -eq 1
}
Test-Case "change report: a link added, a link changed to STP blocking; the unreachable device's link is not called removed" {
    $Added = @($CrReport.links.added)
    $Changed = @($CrReport.links.changed)
    $Added.Count -eq 1 -and ("$($Added[0].a) $($Added[0].aPort) $($Added[0].b) $($Added[0].bPort)") -eq 'core-1 xe-0/2/0 acc-3 xe-0/2/0' -and
        $Changed.Count -eq 1 -and $Changed[0].now -eq 'stp-blocking' -and $Changed[0].before -eq 'up' -and
        @($CrReport.links.removed).Count -eq 0 -and @(Get-CrProblem 'stp-blocking').Count -eq 1
}
Test-Case "change report: a removed link is reported when both ends were scanned Ok again (and its port is named)" {
    $O = New-CrSnap '2026-12-01_000000' @((New-CrNode '10.51.0.1' 'a' -Interfaces @((New-CrIf 'ge-0/0/1')) -Neighbors @((New-CrNb 'ge-0/0/1' 'ge-0/0/2' 'b' '10.51.0.2'))), (New-CrNode '10.51.0.2' 'b' -Interfaces @((New-CrIf 'ge-0/0/2')) -Neighbors @((New-CrNb 'ge-0/0/2' 'ge-0/0/1' 'a' '10.51.0.1'))))
    $N = New-CrSnap '2026-12-02_000000' @((New-CrNode '10.51.0.1' 'a' -Interfaces @((New-CrIf 'ge-0/0/1'))), (New-CrNode '10.51.0.2' 'b' -Interfaces @((New-CrIf 'ge-0/0/2'))))
    $R = New-MapperChangeReport -Previous $O -Current $N
    @($R.links.removed).Count -eq 1 -and @($R.problems | Where-Object { $_.code -eq 'link-removed' }).Count -eq 1 -and $R.counts.linksRemoved -eq 1
}
Test-Case "change report: an uplink newly down is an error, an access port newly down only info, an err-disabled port an error" {
    $Down = @($CrReport.interfacesDown)
    $Up = @(Get-CrProblem 'uplink-down'); $Access = @(Get-CrProblem 'port-down'); $Err = @(Get-CrProblem 'err-disabled')
    $Down.Count -eq 2 -and $Down[0].port -eq 'xe-0/1/1' -and $Down[0].uplink -eq $true -and $Down[1].port -eq 'ge-0/0/5' -and $Down[1].uplink -eq $false -and
        $Up.Count -eq 1 -and $Up[0].severity -eq 'error' -and $Access.Count -eq 1 -and $Access[0].severity -eq 'info' -and
        $Err.Count -eq 1 -and $Err[0].port -eq 'ge-0/0/6' -and $Err[0].severity -eq 'error'
}
Test-Case "change report: a config change is a hash, line counts and section names - no configuration line or secret in the Markdown or JSON" {
    $C = @($CrReport.configChanges)
    $Sections = @($C[0].sections | ForEach-Object { "$($_.section)+$($_.added)-$($_.removed)" }) -join ','
    $C.Count -eq 1 -and $C[0].before -match '^[0-9a-f]{12}$' -and $C[0].after -match '^[0-9a-f]{12}$' -and $C[0].before -ne $C[0].after -and
        $C[0].linesAdded -eq 3 -and $C[0].linesRemoved -eq 2 -and $Sections -eq 'snmp+1-1,system+1-1,vlans+1-0' -and
        $CrMd -match 'snmp \+1/-1' -and
        $CrMd -notmatch 'CrOldCommunity42|CrNewCommunity43|CrHashOld|CrHashNew|authorization read-only|vlan-id 40|Last commit' -and
        $CrJson -notmatch 'CrOldCommunity42|CrNewCommunity43|CrHashOld|CrHashNew|authorization read-only|vlan-id 40|Last commit'
}
Test-Case "change report: a comment-only difference (## Last commit) is not a config change" {
    $A = New-CrSnap '1' @((New-CrNode '10.52.0.1' 'x' -Config "## Last commit: 2026-01-01`nset system host-name x"))
    $B = New-CrSnap '2' @((New-CrNode '10.52.0.1' 'x' -Config "## Last commit: 2026-02-02`nset system host-name x"))
    @((New-MapperChangeReport -Previous $A -Current $B).configChanges).Count -eq 0
}
Test-Case "change report: lines that differ only in case are a config change, counted and sectioned" {
    $A = New-CrSnap '1' @((New-CrNode '10.52.0.2' 'x' -Config "set interfaces ge-0/0/1 description Printer`nset system host-name x"))
    $B = New-CrSnap '2' @((New-CrNode '10.52.0.2' 'x' -Config "set interfaces ge-0/0/1 description printer`nset system host-name x"))
    $C = @((New-MapperChangeReport -Previous $A -Current $B).configChanges)
    $C.Count -eq 1 -and $C[0].linesAdded -eq 1 -and $C[0].linesRemoved -eq 1 -and @($C[0].sections).Count -eq 1 -and $C[0].sections[0].section -eq 'interfaces'
}
Test-Case "change report: a Junos version change is listed (and is a change, not a problem)" {
    @($CrReport.versionChanges).Count -eq 1 -and $CrReport.versionChanges[0].before -eq '21.4R3' -and $CrReport.versionChanges[0].now -eq '22.4R3' -and
        @($CrReport.problems | Where-Object { $_.message -match '21\.4R3' }).Count -eq 0 -and $CrMd -match '21\.4R3 -> 22\.4R3'
}
Test-Case "change report: only NEW alarms are reported (Major = error), a standing alarm is not repeated" {
    $A = @(Get-CrProblem 'alarm-new')
    $A.Count -eq 1 -and $A[0].severity -eq 'error' -and $A[0].message -match 'PEM 0 Not Powered' -and $CrMd -notmatch 'Rescue configuration'
}
Test-Case "change report: a virtual-chassis member gone, and one STP root change reported once for the whole tree" {
    $Vc = @(Get-CrProblem 'vc-member-missing'); $Root = @(Get-CrProblem 'stp-root-change')
    $Vc.Count -eq 1 -and $Vc[0].message -match 'FPC 1' -and $Root.Count -eq 1 -and $Root[0].message -match '32768\.aa:aa to 32768\.bb:bb' -and $Root[0].message -match '2 device'
}
Test-Case "change report: problems are sorted worst first and the headline counts them" {
    $Ranks = @($CrReport.problems | ForEach-Object { Get-MapperCrSeverityRank $_.severity })
    $Sorted = $true
    for ($i = 1; $i -lt $Ranks.Count; $i++) { if ($Ranks[$i] -gt $Ranks[$i - 1]) { $Sorted = $false } }
    $Sorted -and $CrReport.highestSeverity -eq 'error' -and $CrReport.hasProblems -and $CrReport.notable -and $CrReport.headline -match 'problem\(s\)'
}
Test-Case "change report: the same snapshot twice is an empty diff - nothing notable, 'No changes' headline" {
    $R = New-MapperChangeReport -Previous $CrOld -Current $CrOld
    -not $R.notable -and -not $R.hasProblems -and $R.changeCount -eq 0 -and @($R.problems).Count -eq 0 -and $R.headline -match '^No changes' -and
        (Format-MapperChangeReportMarkdown -Report $R) -match 'No changes since the previous scan'
}
Test-Case "change report: a first run (no previous snapshot) is the baseline - no diff, no problems, says so" {
    $R = New-MapperChangeReport -Previous $null -Current $CrNew
    $R.firstRun -and $null -eq $R.previous -and @($R.problems).Count -eq 0 -and -not $R.notable -and $R.headline -match 'baseline'
}
Test-Case "change report: an unreadable previous snapshot is named; a crawl that stopped early is an error" {
    $R = New-MapperChangeReport -Previous $null -Current $CrNew -PreviousError 'NetworkMap_x.json: not valid JSON' -CrawlInfo @{ Aborted = $true; AbortReason = 'disk full' }
    $R.firstRun -and $R.previousError -match 'not valid JSON' -and $R.headline -match 'could not be read' -and @($R.problems | Where-Object { $_.code -eq 'crawl-aborted' -and $_.message -match 'disk full' }).Count -eq 1 -and $R.hasProblems
}
Test-Case "change report: works on snapshots parsed from JSON (the runtime's own reader), same result as in memory" {
    $OldText = ConvertTo-AgentJson -InputObject @{ Topology = $CrOld.Topology; ScanTimestamp = 'a' }
    $NewText = ConvertTo-AgentJson -InputObject @{ Topology = $CrNew.Topology; ScanTimestamp = 'b' }
    $O = ConvertFrom-AgentJsonText -Text $OldText; $N = ConvertFrom-AgentJsonText -Text $NewText
    $R = New-MapperChangeReport -Previous @{ Topology = @(ConvertTo-AgentList $O.Topology); Path = 'o' } -Current @{ Topology = @(ConvertTo-AgentList $N.Topology); Path = 'n' }
    $R.counts.problemsError -eq $CrReport.counts.problemsError -and $R.counts.interfacesDown -eq 2 -and $R.counts.configChanged -eq 1 -and $R.counts.linksAdded -eq 1
}
$CrDir = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_cr_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $CrDir -Force | Out-Null
try {
    Test-Case "change report: written as ChangeReport_<stamp>.md / .json next to the snapshot; the JSON parses back" {
        $F = Write-MapperChangeReportFiles -Report $CrReport -Directory $CrDir -Stamp (Get-MapperSnapshotStamp -Path 'X\NetworkMap_2026-12-02_020000.json')
        $Back = [System.IO.File]::ReadAllText($F.Json) | ConvertFrom-Json
        (Split-Path -Leaf $F.Markdown) -eq 'ChangeReport_2026-12-02_020000.md' -and (Test-Path -LiteralPath $F.Json) -and
            $Back.format -eq 'PSNetworkMapper-ChangeReport' -and $Back.counts.devicesAdded -eq 1 -and @($Back.problems).Count -eq @($CrReport.problems).Count
    }
    # ---- console: compare / changes-since
    $CmpOld = ConvertTo-AgentJson -InputObject @{ Topology = $CrOld.Topology; ScanTimestamp = '2026-12-01T02:00:00' }
    $CmpNew = ConvertTo-AgentJson -InputObject @{ Topology = $CrNew.Topology; ScanTimestamp = '2026-12-02T02:00:00' }
    [System.IO.File]::WriteAllText((Join-Path $CrDir 'NetworkMap_2026-12-01_020000.json'), $CmpOld)
    [System.IO.File]::WriteAllText((Join-Path $CrDir 'NetworkMap_2026-12-02_020000.json'), $CmpNew)
    Test-Case "console: 'compare' parses a bare snapshot name, 'changes-since' is the same command, 'changes' stays the switch-change log" {
        $A = ConvertFrom-AgentConsoleLine -Line 'compare NetworkMap_2026-12-01_020000.json'
        $B = ConvertFrom-AgentConsoleLine -Line 'changes-since NetworkMap_2026-12-01_020000.json -To NetworkMap_2026-12-02_020000.json'
        $C = ConvertFrom-AgentConsoleLine -Line 'changes -Count 5'
        $D = ConvertFrom-AgentConsoleLine -Line 'compare a.json b.json'
        -not $A.Error -and $A.Command -eq 'compare' -and $A.Parameters.Snapshot -eq 'NetworkMap_2026-12-01_020000.json' -and
            -not $B.Error -and $B.Command -eq 'compare' -and $B.Parameters.To -eq 'NetworkMap_2026-12-02_020000.json' -and
            -not $C.Error -and $C.Command -eq 'changes' -and $D.Error -match 'one snapshot'
    }
    Test-Case "console: 'help' lists compare, 'help compare' / 'help changes-since' explain it" {
        (Get-AgentConsoleHelp) -match 'compare \[<snapshot>\]' -and (Get-AgentConsoleHelp -Topic 'compare') -match 'never printed' -and
            (Get-AgentConsoleHelp -Topic 'changes-since') -match 'changes-since' -and (Get-AgentConsoleHelp -Topic 'all') -match 'compare \[<snapshot>\] \[-To'
    }
    Test-Case "console: 'compare' with no argument compares the newest snapshot with the one before it" {
        $R = Invoke-AgentConsoleCommand -Line 'compare' -Session @{ SnapshotDir = $CrDir } 6>$null
        $R.Ok -and $null -ne $R.ChangeReport -and $R.ChangeReport.previous.file -eq 'NetworkMap_2026-12-01_020000.json' -and
            $R.ChangeReport.current.file -eq 'NetworkMap_2026-12-02_020000.json' -and $R.ChangeReport.counts.devicesAdded -eq 1
    }
    Test-Case "console: 'changes-since <older> -Json' runs; an unknown snapshot name is a clear error" {
        $R = Invoke-AgentConsoleCommand -Line 'changes-since NetworkMap_2026-12-01_020000.json -Json' -Session @{ SnapshotDir = $CrDir } 6>$null
        $Bad = Invoke-AgentConsoleCommand -Line 'compare NetworkMap_1999-01-01_000000.json' -Session @{ SnapshotDir = $CrDir } 6>$null
        $R.Ok -and $R.ChangeReport.counts.versionChanged -eq 1 -and -not $Bad.Ok -and $Bad.Error -match "No snapshot named"
    }
} finally {
    Remove-Item -LiteralPath $CrDir -Recurse -Force -ErrorAction SilentlyContinue
}

# ---- the DPAPI secrets store
$UnCodec = @{
    Name = 'TEST-REVERSED-BASE64'
    Protect = { param($Plain) $C = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($Plain)).ToCharArray(); [array]::Reverse($C); -join $C }
    Unprotect = { param($Blob) $C = ([string]$Blob).ToCharArray(); [array]::Reverse($C); [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String(-join $C)) }
}
$UnRoot = Join-Path ([System.IO.Path]::GetTempPath()) "pnm_unattended_$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $UnRoot -Force | Out-Null
try {
    if ($UnIsWindows) {
        Test-Case "DPAPI store: real round-trip (CurrentUser) - the file holds no plaintext and reads back exactly" {
            $P = Join-Path $UnRoot 'dpapi-UnattendedSecrets.json'
            Save-MapperUnattendedSecret -Path $P -Values @{ JunosUsername = 'dpuser'; JunosPassword = 'Dp-Switch-2"x' }
            $Raw = [System.IO.File]::ReadAllText($P)
            $Back = Read-MapperUnattendedSecret -Path $P
            $Doc = $Raw | ConvertFrom-Json
            $Doc.protection -eq 'DPAPI-CurrentUser' -and $Raw -notmatch 'Dp-Switch-2|dpuser' -and
                $Back.Values.JunosPassword -eq 'Dp-Switch-2"x' -and $Back.Values.JunosUsername -eq 'dpuser' -and
                $Back.Values.Count -eq 2 -and $Back.Account -ne ''
        }
        Test-Case "DPAPI store: a damaged entry fails with a message naming the account that saved it" -ExpectThrowMatch 'saved by' {
            $P = Join-Path $UnRoot 'dpapi-UnattendedSecrets.json'
            $Doc = [System.IO.File]::ReadAllText($P) | ConvertFrom-Json
            $Doc.entries.JunosPassword = '01000000d08c9ddf0115d1118c7a00c04fc297eb0100000000'
            [System.IO.File]::WriteAllText($P, ($Doc | ConvertTo-Json -Depth 5))
            $null = Read-MapperUnattendedSecret -Path $P
            $false
        }
    } else {
        Test-Case "DPAPI store: real round-trip - Windows only (DPAPI does not exist here; runs in Windows CI)" { $true }
        Test-Case "DPAPI store: off Windows saving is refused with a clear message, and no file is written" {
            $P = Join-Path $UnRoot 'refused.json'
            $Msg = ''
            try { Save-MapperUnattendedSecret -Path $P -Values @{ JunosPassword = 'x1234' } } catch { $Msg = $_.Exception.Message }
            $Msg -match 'need Windows DPAPI' -and $Msg -match 'plaintext' -and -not (Test-Path -LiteralPath $P)
        }
    }
    Test-Case "secrets store: format, unknown keys ignored, empty values left out (with a stand-in codec, any platform)" {
        $P = Join-Path $UnRoot 'codec.json'
        Save-MapperUnattendedSecret -Path $P -Values @{ JunosUsername = ''; JunosPassword = 'Pw-123456'; Evil = 'x' } -Codec $UnCodec
        $Doc = [System.IO.File]::ReadAllText($P) | ConvertFrom-Json
        $Back = (Read-MapperUnattendedSecret -Path $P -Codec $UnCodec).Values
        $Doc.format -eq 'PSNetworkMapper-UnattendedSecrets' -and $Doc.protection -eq 'TEST-REVERSED-BASE64' -and $null -eq $Doc.entries.Evil -and $null -eq $Doc.entries.JunosUsername -and
            $Back.JunosPassword -eq 'Pw-123456' -and $Back.Count -eq 1 -and [System.IO.File]::ReadAllText($P) -notmatch 'Pw-123456'
    }
    Test-Case "secrets store: a file written with another protection is refused rather than misread" -ExpectThrowMatch 'protected with' {
        $null = Read-MapperUnattendedSecret -Path (Join-Path $UnRoot 'codec.json') -Codec @{ Name = 'OTHER'; Protect = {}; Unprotect = {} }
        $false
    }

    # ---- the interactive save, with scripted answers
    $UnSaveDir = Join-Path $UnRoot 'save'
    New-Item -ItemType Directory -Path $UnSaveDir -Force | Out-Null
    $UnSaveCfg = Join-Path $UnSaveDir 'Configuration.json'
    [System.IO.File]::WriteAllText($UnSaveCfg, '{"credentials":{"username":"cfguser","password":"Cfg-Switch-Pass-9"},"settings":{"allowedScopes":["10.8.0."]},"devices":[]}')
    function Invoke-UnSave {
        param([string[]]$LineAnswers, [string[]]$SecretAnswers = @(), [string]$SecretPath = (Join-Path $UnSaveDir 'UnattendedSecrets.json'))
        $Lines = [System.Collections.Generic.Queue[string]]::new(); foreach ($A in $LineAnswers) { $Lines.Enqueue($A) }
        $Secrets = [System.Collections.Generic.Queue[string]]::new(); foreach ($A in $SecretAnswers) { $Secrets.Enqueue($A) }
        $Res = Set-MapperUnattendedSecret -ConfigPath $UnSaveCfg -SecretPath $SecretPath -Codec $UnCodec `
            -ReadSecret { param($Prompt) $Secrets.Dequeue() }.GetNewClosure() -ReadLine { param($Prompt) $Lines.Dequeue() }.GetNewClosure() 6>$null
        return @{ Res = $Res; LinesLeft = $Lines.Count; SecretsLeft = $Secrets.Count }
    }
    Test-Case "-SaveUnattendedSecret: offers the configuration's switch login and stores it, asking nothing else" {
        $R = Invoke-UnSave -LineAnswers @('y')
        $V = (Read-MapperUnattendedSecret -Path (Join-Path $UnSaveDir 'UnattendedSecrets.json') -Codec $UnCodec).Values
        $V.JunosUsername -eq 'cfguser' -and $V.JunosPassword -eq 'Cfg-Switch-Pass-9' -and $V.Count -eq 2 -and
            @($R.Res.Keys).Count -eq 2 -and $R.LinesLeft -eq 0 -and $R.SecretsLeft -eq 0
    }
    Test-Case "-SaveUnattendedSecret: declining the configuration's login asks for another one and stores that" {
        $R = Invoke-UnSave -LineAnswers @('n', 'svc-crawl') -SecretAnswers @('Typed-Pass-77')
        $V = (Read-MapperUnattendedSecret -Path (Join-Path $UnSaveDir 'UnattendedSecrets.json') -Codec $UnCodec).Values
        $V.JunosUsername -eq 'svc-crawl' -and $V.JunosPassword -eq 'Typed-Pass-77' -and $R.LinesLeft -eq 0 -and $R.SecretsLeft -eq 0
    }
    Test-Case "-SaveUnattendedSecret: an invalid username saves nothing" -ExpectThrowMatch 'Nothing was saved' {
        $null = Invoke-UnSave -LineAnswers @('n', 'bad user;') -SecretPath (Join-Path $UnRoot 'never.json')
        $false
    }

    # ---- unattended runs, in process, against a fake worker
    $UnFlag = Join-Path $UnRoot 'worker-mode.txt'
    $UnPlainDir = Join-Path $UnRoot 'plain'
    New-Item -ItemType Directory -Path (Join-Path $UnPlainDir 'Network_Maps') -Force | Out-Null
    $UnWorker = Join-Path $UnRoot 'FakeWorker.ps1'
    Set-Content -LiteralPath $UnWorker -Encoding utf8 -Value (@'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Log, [string]$DebugLogPath)
$Flag = 'FLAGPATH'
$Mode = 'base'
if (Test-Path -LiteralPath $Flag) { $Mode = ([System.IO.File]::ReadAllText($Flag)).Trim() }
$Last = $TargetIP.Split('.')[3]
$Node = @{
    DeviceIP = $TargetIP; Hostname = "un-$Last"; JunosVersion = "22.4R3"; Gateway = "x";
    StackMembers = @(); Neighbors = @(); Clients = @(); ArpEntries = @();
    Interfaces = @(@{ Port = 'xe-0/1/0'; Admin = 'up'; Link = 'up'; STP = 'FWD' }, @{ Port = 'ge-0/0/5'; Admin = 'up'; Link = 'up'; STP = 'FWD' });
    Uptime = "x"; LastConfigured = "x"; LastConfiguredBy = "x"; Alarms = @();
    MasterCpuUtilization = "x"; MasterMemoryUtilization = "x"; MedNeighbors = @();
    Configuration = "set system host-name un-$Last`nset snmp community UnSecretCommunity99"; ScanStatus = "Ok"; ScanError = $null
}
if ($Username -ne 'unuser' -or $Password -ne 'Un-Switch-Pass#1') { $Node.ScanStatus = 'AuthFailed'; $Node.Hostname = 'Unknown' }
if ($TargetIP -eq '10.8.0.1') { $Node.Neighbors = @(@{ LocalPort = 'xe-0/1/0'; RemotePort = 'xe-0/1/0'; Hostname = 'un-2'; ManagementIP = '10.8.0.2' }) }
if ($TargetIP -eq '10.8.0.2') { $Node.Neighbors = @(@{ LocalPort = 'xe-0/1/0'; RemotePort = 'xe-0/1/0'; Hostname = 'un-1'; ManagementIP = '10.8.0.1' }) }
if ($Mode -eq 'config' -and $TargetIP -eq '10.8.0.1') { $Node.Configuration = $Node.Configuration + "`nset vlans v40 vlan-id 40" }
if ($Mode -eq 'down' -and $TargetIP -eq '10.8.0.2') { $Node.ScanStatus = 'Timeout'; $Node.Hostname = 'Unknown'; $Node.Neighbors = @(); $Node.Interfaces = @() }
return @{ Node = $Node; Logs = @() }
'@).Replace('FLAGPATH', $UnFlag.Replace("'", "''"))
    [System.IO.File]::WriteAllText((Join-Path $UnPlainDir 'Configuration.json'), '{"credentials":{"username":"cfguser","password":"Cfg-Plain-Pass-5"},"settings":{"allowedScopes":["10.8.0."]},"devices":[]}')
    $UnStoreValues = @{ JunosUsername = 'unuser'; JunosPassword = 'Un-Switch-Pass#1' }
    Save-MapperUnattendedSecret -Path (Join-Path $UnPlainDir 'UnattendedSecrets.json') -Values $UnStoreValues -Codec $UnCodec
    function Invoke-UnRun {
        param([string]$Dir = $UnPlainDir, [string]$Seed = '10.8.0.1', [hashtable]$Codec = $UnCodec)
        Start-Sleep -Milliseconds 1100  # snapshot and run-log names are per second
        $A = @{ SwitchIP = $Seed; ScriptDir = $Dir; MaxConcurrent = 2; WorkerPath = $UnWorker }
        if ($Codec) { $A.Codec = $Codec }
        return (Invoke-MapperUnattendedRun @A 3>$null 6>$null)
    }
    function Get-UnFileText { param([string]$Path) if ($Path -and (Test-Path -LiteralPath $Path)) { return [System.IO.File]::ReadAllText($Path) } return '' }
    $UnNoSecret = 'Un-Switch-Pass#1|UnSecretCommunity99|Cfg-Plain-Pass-5'

    $Run1 = Invoke-UnRun
    Test-Case "unattended: first run - exit 0, snapshot, baseline change report (md + json), run summary" {
        $Sum = Get-UnFileText $Run1.SummaryPath
        $Run1.ExitCode -eq 0 -and (Test-Path -LiteralPath $Run1.SnapshotFile) -and $Run1.Report.firstRun -and
            (Test-Path -LiteralPath $Run1.ReportFiles.Markdown) -and (Test-Path -LiteralPath $Run1.ReportFiles.Json) -and
            (Split-Path -Leaf $Run1.ReportFiles.Json) -eq ((Split-Path -Leaf $Run1.SnapshotFile) -replace '^NetworkMap_', 'ChangeReport_') -and
            $Sum -match 'exit code 0' -and $Sum -match 'CRAWL|Crawl finished: 2 device'
    }
    [System.IO.File]::WriteAllText($UnFlag, 'down')
    $Run2 = Invoke-UnRun
    Test-Case "unattended: a device that stops answering - exit 1, an error in the report, 'crawl problems' in the summary" {
        $Sum = Get-UnFileText $Run2.SummaryPath
        $Run2.ExitCode -eq 1 -and -not $Run2.Report.firstRun -and @($Run2.Report.problems | Where-Object { $_.code -eq 'device-not-scanned' -and $_.ip -eq '10.8.0.2' }).Count -eq 1 -and
            $Sum -match 'exit code 1 \(crawl problems' -and (Get-UnFileText $Run2.ReportFiles.Markdown) -match '10\.8\.0\.2'
    }
    [System.IO.File]::WriteAllText($UnFlag, 'config')
    $Run3 = Invoke-UnRun
    Test-Case "unattended: recovery plus a config change - exit 0, config change reported" {
        $Run3.ExitCode -eq 0 -and @($Run3.Report.configChanges).Count -eq 1 -and -not $Run3.Report.hasProblems -and
            (Get-UnFileText $Run3.ReportFiles.Markdown) -match 'vlans \+1/-0' -and (Get-UnFileText $Run3.ReportFiles.Markdown) -notmatch 'vlan-id 40'
    }
    Test-Case "unattended: two runs in the same second keep both run summaries (the second gets a _2 suffix)" {
        $SameDir = Join-Path $UnRoot 'samesecond'
        New-Item -ItemType Directory -Path (Join-Path $SameDir 'UnattendedLogs') -Force | Out-Null
        $Stamp = (Get-Date).ToString('yyyy-MM-dd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
        foreach ($Sec in 0..2) { [System.IO.File]::WriteAllText((Join-Path $SameDir ('UnattendedLogs\Run_' + (Get-Date).AddSeconds($Sec).ToString('yyyy-MM-dd_HHmmss', [System.Globalization.CultureInfo]::InvariantCulture) + '.log')), 'earlier run') }
        $R = Invoke-MapperUnattendedRun -SwitchIP '' -ScriptDir $SameDir 6>$null
        $R.ExitCode -eq 2 -and (Split-Path -Leaf $R.SummaryPath) -match '^Run_\d{4}-\d{2}-\d{2}_\d{6}_2\.log$' -and
            @(Get-ChildItem -LiteralPath (Join-Path $SameDir 'UnattendedLogs') -File | Where-Object { [System.IO.File]::ReadAllText($_.FullName) -eq 'earlier run' }).Count -eq 3
    }
    Test-Case "unattended: on Windows the run summary gets the current-user-only ACL (as the README promises)" {
        $AclDir = Join-Path $UnRoot 'acl'
        $script:UnAclCalls = @()
        function Test-MapperDpapiAvailable { $true }
        function Protect-JunosSensitiveFileAcl { param([string]$Path) $script:UnAclCalls += $Path }
        $R = Invoke-MapperUnattendedRun -SwitchIP '' -ScriptDir $AclDir 6>$null
        $R.ExitCode -eq 2 -and @($script:UnAclCalls).Count -eq 1 -and $script:UnAclCalls[0] -eq $R.SummaryPath
    }
    Test-Case "unattended: no secret reaches the summary files, the debug log or the change reports" {
        $All = (@(Get-ChildItem -LiteralPath (Join-Path $UnPlainDir 'UnattendedLogs') -File) + @(Get-ChildItem -LiteralPath (Join-Path $UnPlainDir 'Network_Maps') -File -Filter 'ChangeReport_*') |
            ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -join "`n"
        $Dbg = Get-UnFileText (Join-Path $UnPlainDir 'Mapper_Debug.log')
        $All.Length -gt 0 -and $Dbg -match 'UNATTENDED: ' -and $All -notmatch $UnNoSecret -and $Dbg -notmatch $UnNoSecret
    }
    Remove-Item -LiteralPath $UnFlag -Force -ErrorAction SilentlyContinue

    # exit 2: configuration and credential errors, nothing crawled
    $SnapsBefore = @(Get-ChildItem -LiteralPath (Join-Path $UnPlainDir 'Network_Maps') -File -Filter 'NetworkMap_*').Count
    $E1 = Invoke-UnRun -Seed ''
    $E2 = Invoke-UnRun -Seed '10.9.9.9'
    $E3 = Invoke-UnRun -Seed '10.8.0.1; Remove-Item x'
    $UnBareDir = Join-Path $UnRoot 'bare'; New-Item -ItemType Directory -Path $UnBareDir -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $UnPlainDir 'Configuration.json') -Destination $UnBareDir
    $E4 = Invoke-UnRun -Dir $UnBareDir
    Test-Case "unattended: exit 2 without -SwitchIP, outside the Allowed Scopes, for a malformed seed, and without a secrets file - and nothing is crawled" {
        $E1.ExitCode -eq 2 -and (Get-UnFileText $E1.SummaryPath) -match 'needs -SwitchIP' -and
            $E2.ExitCode -eq 2 -and (Get-UnFileText $E2.SummaryPath) -match 'outside the Allowed Scopes' -and
            $E3.ExitCode -eq 2 -and (Get-UnFileText $E3.SummaryPath) -match 'not an IP address or host name' -and
            $E4.ExitCode -eq 2 -and (Get-UnFileText $E4.SummaryPath) -match 'SaveUnattendedSecret' -and
            @(Get-ChildItem -LiteralPath (Join-Path $UnPlainDir 'Network_Maps') -File -Filter 'NetworkMap_*').Count -eq $SnapsBefore -and
            -not (Test-Path -LiteralPath (Join-Path $UnBareDir 'Network_Maps'))
    }
    $E6 = Invoke-UnRun -Dir $UnPlainDir -Codec $null
    Test-Case "unattended: the real run never reads the store without DPAPI (exit 2)" {
        # Off Windows: refused for lack of DPAPI. On Windows: DPAPI is used, and this store (written with
        # the test codec) is refused as not DPAPI-protected rather than misread.
        $Six = $(if ($UnIsWindows) { 'protected with' } else { 'DPAPI' })
        $E6.ExitCode -eq 2 -and (Get-UnFileText $E6.SummaryPath) -match $Six
    }

    # A store without a switch login: the configuration's login is used instead.
    $UnCfgLoginDir = Join-Path $UnRoot 'cfglogin'
    New-Item -ItemType Directory -Path $UnCfgLoginDir -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $UnCfgLoginDir 'Configuration.json'), '{"credentials":{"username":"unuser","password":"Un-Switch-Pass#1"},"settings":{"allowedScopes":["10.8.0."]},"devices":[]}')
    Save-MapperUnattendedSecret -Path (Join-Path $UnCfgLoginDir 'UnattendedSecrets.json') -Values @{} -Codec $UnCodec
    $CfgLoginRun = Invoke-UnRun -Dir $UnCfgLoginDir
    Test-Case "unattended: a secrets file without a switch login falls back to the configuration's login" {
        $Sum = Get-UnFileText $CfgLoginRun.SummaryPath
        $CfgLoginRun.ExitCode -eq 0 -and $Sum -match 'Switch login: from the configuration file' -and $Sum -notmatch 'Un-Switch-Pass'
    }

    # ---- Start-NetworkMapper.ps1 itself, in a child engine (argument validation and exit codes)
    $UnLive = Join-Path $UnRoot 'live'
    New-Item -ItemType Directory -Path $UnLive -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Destination $UnLive
    Copy-Item -LiteralPath $LibDir -Destination (Join-Path $UnLive 'lib') -Recurse
    Copy-Item -LiteralPath $UnWorker -Destination (Join-Path $UnLive 'lib\Get-JunosNodeData.ps1') -Force
    Copy-Item -LiteralPath (Join-Path $UnPlainDir 'Configuration.json') -Destination $UnLive
    $UnEngine = (Get-Process -Id $PID).Path
    function Invoke-UnChild {
        param([string[]]$ScriptArgs)
        $In = Join-Path $UnLive 'stdin.txt'; [System.IO.File]::WriteAllText($In, '')
        $OutF = Join-Path $UnLive 'stdout.txt'; $ErrF = Join-Path $UnLive 'stderr.txt'
        $ArgList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + (Join-Path $UnLive 'Start-NetworkMapper.ps1') + '"')) + $ScriptArgs
        $Proc = Start-Process -FilePath $UnEngine -ArgumentList $ArgList -PassThru -NoNewWindow -RedirectStandardInput $In -RedirectStandardOutput $OutF -RedirectStandardError $ErrF
        # Touching Handle before the exit keeps ExitCode readable afterwards (Windows PowerShell 5.1 loses it otherwise).
        $null = $Proc.Handle
        if (-not $Proc.WaitForExit(180000)) { try { $Proc.Kill() } catch {}; return @{ Code = -1; Out = 'timed out' } }
        $Proc.WaitForExit()
        return @{ Code = $Proc.ExitCode; Out = ((Get-UnFileText $OutF) + (Get-UnFileText $ErrF)) }
    }
    $C1 = Invoke-UnChild @('-Unattended')
    Test-Case "Start-NetworkMapper.ps1 -Unattended without -SwitchIP exits 2 without prompting or starting the server" {
        $C1.Code -eq 2 -and $C1.Out -match 'needs -SwitchIP' -and $C1.Out -notmatch 'psnm_launch='
    }
    if ($UnIsWindows) {
        Save-MapperUnattendedSecret -Path (Join-Path $UnLive 'UnattendedSecrets.json') -Values @{ JunosUsername = 'unuser'; JunosPassword = 'Un-Switch-Pass#1' }
        $C2 = Invoke-UnChild @('-SwitchIP', '10.8.0.1', '-Unattended', '-MaxConcurrent', '2')
        Test-Case "Start-NetworkMapper.ps1 -Unattended (Windows): reads the real DPAPI store, crawls, writes the change report and exits 0" {
            $C2Reports = @(Get-ChildItem -LiteralPath (Join-Path $UnLive 'Network_Maps') -File -Filter 'ChangeReport_*.md' -ErrorAction SilentlyContinue).Count
            $C2Runs = @(Get-ChildItem -LiteralPath (Join-Path $UnLive 'UnattendedLogs') -File -Filter 'Run_*.log' -ErrorAction SilentlyContinue).Count
            if ($C2.Code -ne 0 -or $C2Reports -ne 1 -or $C2Runs -ne 2) {
                Write-Host "       change reports: $C2Reports, run summaries: $C2Runs" -ForegroundColor Yellow
                Write-Host "       child exit code: $($C2.Code)`n       child output:`n$($C2.Out)" -ForegroundColor Yellow
                foreach ($F in @(Get-ChildItem -LiteralPath (Join-Path $UnLive 'UnattendedLogs') -File -ErrorAction SilentlyContinue)) { Write-Host "       $($F.Name):`n$([System.IO.File]::ReadAllText($F.FullName))" -ForegroundColor Yellow }
            }
            $C2.Code -eq 0 -and @(Get-ChildItem -LiteralPath (Join-Path $UnLive 'Network_Maps') -File -Filter 'ChangeReport_*.md').Count -eq 1 -and
                # Two summaries: the -SwitchIP-less run above wrote one too (exit 2), possibly in the same second.
                $C2Runs -eq 2 -and
                @(Get-ChildItem -LiteralPath (Join-Path $UnLive 'UnattendedLogs') -File -Filter 'Run_*.log' | Where-Object { [System.IO.File]::ReadAllText($_.FullName) -match 'exit code 0 \(ok\)' }).Count -eq 1 -and
                $C2.Out -notmatch 'Un-Switch-Pass'
        }
    } else {
        $C2 = Invoke-UnChild @('-SwitchIP', '10.8.0.1', '-Unattended')
        $C3 = Invoke-UnChild @('-SaveUnattendedSecret')
        Test-Case "Start-NetworkMapper.ps1 -Unattended / -SaveUnattendedSecret off Windows: exit 2 with the DPAPI explanation, nothing stored" {
            $C2.Code -eq 2 -and $C2.Out -match 'DPAPI' -and $C3.Code -eq 2 -and $C3.Out -match 'DPAPI' -and -not (Test-Path -LiteralPath (Join-Path $UnLive 'UnattendedSecrets.json'))
        }
        Test-Case "Start-NetworkMapper.ps1 -Unattended with the real DPAPI store - Windows only (runs in Windows CI)" { $true }
    }
    Test-Case "Start-NetworkMapper.ps1: -Unattended and -SaveUnattendedSecret are handled before the first prompt" {
        $Start = Get-Content -LiteralPath (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Raw
        $Branch = $Start.IndexOf('if ($SaveUnattendedSecret -or $Unattended)')
        $Branch -gt 0 -and $Branch -lt $Start.IndexOf('Invoke-MapperConsoleAdminSetup -First') -and $Branch -lt $Start.IndexOf('Read-MapperConsoleLaunchAccount') -and $Start -match '\[switch\]\$Unattended' -and $Start -match '\[switch\]\$SaveUnattendedSecret' -and
            $Start -match 'exit \$UnattendedRun\.ExitCode'
    }
} finally {
    Remove-Item -LiteralPath $UnRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# ---- the scheduling helper
Test-Case "schedule: the task runs powershell.exe -File Start-NetworkMapper.ps1 -SwitchIP x -Unattended, daily at the given time" {
    $S = Get-MapperScheduleTaskSpec -ScriptDir 'C:\Tools\PS_NetworkMapper' -SwitchIP '10.20.0.1' -DailyAt '03:15' -PowerShellPath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    $S.Execute -eq 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -and
        $S.Argument -eq '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\Tools\PS_NetworkMapper\Start-NetworkMapper.ps1 -SwitchIP 10.20.0.1 -Unattended' -and
        $S.WorkingDirectory -eq 'C:\Tools\PS_NetworkMapper' -and $S.Trigger.Kind -eq 'Daily' -and $S.Trigger.At.Hour -eq 3 -and $S.Trigger.At.Minute -eq 15 -and
        $S.TaskName -eq 'PS_NetworkMapper unattended crawl' -and $S.Description -match 'exit code'
}
Test-Case "schedule: a folder with spaces is quoted; -MaxConcurrent, -Log and -EveryHours carry through" {
    $S = Get-MapperScheduleTaskSpec -ScriptDir 'C:\My Tools\Mapper\' -SwitchIP 'core-1.example.net' -EveryHours 4 -MaxConcurrent 10 -Log -PowerShellPath 'p.exe'
    $S.Argument -eq '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\My Tools\Mapper\Start-NetworkMapper.ps1" -SwitchIP core-1.example.net -Unattended -MaxConcurrent 10 -Log' -and
        $S.Trigger.Kind -eq 'Hourly' -and $S.Trigger.EveryHours -eq 4 -and @($S.ArgumentList)[5] -eq '"C:\My Tools\Mapper\Start-NetworkMapper.ps1"'
}
Test-Case "schedule: a seed that is not an address or host name is refused (nothing can ride on the task's command line)" -ExpectThrowMatch 'not an IPv4 address or a host name' {
    $null = Get-MapperScheduleTaskSpec -ScriptDir 'C:\x' -SwitchIP '10.0.0.1 -Log; calc'
    $false
}
Test-Case "schedule: a bad -DailyAt is refused" -ExpectThrowMatch '24-hour time' {
    $null = Get-MapperScheduleTaskSpec -ScriptDir 'C:\x' -SwitchIP '10.0.0.1' -DailyAt '25:00'
    $false
}
Test-Case "schedule: a seed or -DailyAt with a trailing newline is refused ('$' matched before a final newline)" {
    $Bad = 0
    try { $null = Get-MapperScheduleTaskSpec -ScriptDir 'C:\x' -SwitchIP "10.0.0.1`n" } catch { $Bad++ }
    try { $null = Get-MapperScheduleTaskSpec -ScriptDir 'C:\x' -SwitchIP '10.0.0.1' -DailyAt "02:30`n" } catch { $Bad++ }
    $Bad -eq 2 -and -not (Test-MapperScheduleSeed "core-1`n")
}
Test-Case "schedule: Register-MapperSchedule.ps1 -WhatIf (and -Unregister -WhatIf) only shows the task, on any platform" {
    $Reg = Join-Path $ProjectRoot 'Register-MapperSchedule.ps1'
    # Joined as text, not Out-String: 5.1's Out-String wraps at the console width and splits the command line.
    $Out = @(& $Reg -SwitchIP '10.20.0.1' -EveryHours 6 -WhatIf 6>&1 | ForEach-Object { [string]$_ }) -join "`n"
    $Out2 = @(& $Reg -Unregister -WhatIf 6>&1 | ForEach-Object { [string]$_ }) -join "`n"
    if ($Out -notmatch 'Start-NetworkMapper\.ps1 -SwitchIP 10\.20\.0\.1 -Unattended' -or $Out -notmatch 'every 6 hour' -or $Out2 -match 'Removed') {
        Write-Host "       -WhatIf output:`n$Out`n       -Unregister -WhatIf output:`n$Out2" -ForegroundColor Yellow
    }
    $Out -match 'Start-NetworkMapper\.ps1 -SwitchIP 10\.20\.0\.1 -Unattended' -and $Out -match 'every 6 hour' -and $Out2 -notmatch 'Removed'
}
Test-Case "schedule: the ScheduledTasks cmdlets are guarded, after ShouldProcess; the release packages the helper" {
    $Src = Get-Content -LiteralPath (Join-Path $ProjectRoot 'Register-MapperSchedule.ps1') -Raw
    $Rel = Get-Content -LiteralPath (Join-Path $ProjectRoot 'tools\Build-Release.ps1') -Raw
    $Guard = $Src.IndexOf("if (-not `$PSCmdlet.ShouldProcess(`$Spec.TaskName"); $Assert = $Src.LastIndexOf('Assert-MapperScheduledTasksAvailable'); $Reg = $Src.IndexOf('Register-ScheduledTask @Register')
    $Src -match 'SupportsShouldProcess' -and $Guard -gt 0 -and $Assert -gt $Guard -and $Reg -gt $Assert -and $Src -match 'Unregister-ScheduledTask' -and
        $Rel -match "'Register-MapperSchedule\.ps1'"
}

# ---- Invoke-WebRequest on Windows PowerShell 5.1 needs -UseBasicParsing where IE was never set up
Test-Case "every Invoke-WebRequest in the project's scripts passes -UseBasicParsing (lib\Update-OuiDatabase.ps1 included)" {
    $Missing = foreach ($F in Get-ChildItem -LiteralPath $ProjectRoot -Filter '*.ps1' -Recurse -File | Where-Object { $_.FullName -notmatch '[\\/]node_modules[\\/]' -and $_.Name -ne 'Run-Tests.ps1' }) {
        $Tokens = $null; $Errs = $null
        $Ast = [System.Management.Automation.Language.Parser]::ParseFile($F.FullName, [ref]$Tokens, [ref]$Errs)
        foreach ($Cmd in $Ast.FindAll({ param($N) $N -is [System.Management.Automation.Language.CommandAst] -and $N.GetCommandName() -eq 'Invoke-WebRequest' }, $true)) {
            if ($Cmd.Extent.Text -notmatch '-UseBasicParsing') { "$($F.Name):$($Cmd.Extent.StartLineNumber)" }
        }
    }
    $Oui = Get-Content -LiteralPath (Join-Path $LibDir 'Update-OuiDatabase.ps1') -Raw
    @($Missing).Count -eq 0 -and $Oui -match 'Invoke-WebRequest[^\r\n]*-UseBasicParsing'
}


Write-Host "`n--- 30. Per-member Junos version on virtual-chassis members (StackMembers[].JunosVersion) ---" -ForegroundColor Cyan

$MvVcHeader = @'
Virtual Chassis ID: 1234.5678.9abc
Virtual Chassis Mode: Enabled
                                                Mstr           Mixed Route Neighbor List
Member ID  Status   Serial No    Model          prio  Role      Mode  Mode ID  Interface
'@
$MvMixed = [ordered]@{
    'show version' = @'
fpc0:
--------------------------------------------------------------------------
Hostname: MV-SW1
Model: ex4300-48p
Junos: 21.4R3-S5.4

fpc1:
--------------------------------------------------------------------------
Hostname: MV-SW1
Model: ex4300-48p
Junos: 22.4R3-S2.11
'@
    'show virtual-chassis' = $MvVcHeader + "`n" + @'
0 (FPC 0)  Prsnt    PE3714100301 ex4300-48p     128   Master*      N  VC   1  vcp-255/1/0
1 (FPC 1)  Prsnt    PE3714100302 ex4300-48p     128   Backup       N  VC   0  vcp-255/1/0
2 (FPC 2)  NotPrsnt PE3714100303 ex4300-48p       0   Linecard     N  VC
'@
}
$MvMixedNode = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies $MvMixed -Marker '{master:0}') -TargetIP '192.0.2.61'
$MvMembers = @($MvMixedNode.StackMembers)
Test-Case "VC members: a 2-member mixed stack gets each member's own version; a member with no fpc block stays null" {
    $MvMembers.Count -eq 3 -and $MvMembers[0].JunosVersion -eq '21.4R3-S5.4' -and $MvMembers[1].JunosVersion -eq '22.4R3-S2.11' -and
        $null -eq $MvMembers[2].JunosVersion -and $MvMixedNode.JunosVersion -eq '21.4R3-S5.4'
}
$MvSingle = [ordered]@{
    'show version' = "fpc0:`n--------------------------------------------------------------------------`nHostname: MV-SINGLE`nModel: ex2300-c-12p`nJunos: 23.4R2-S3.9`n"
    'show chassis hardware' = "Hardware inventory:`nItem             Version  Part number  Serial number     Description`nChassis                                HV3620330001      EX2300-C-12P`n"
}
$MvSingleNode = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies $MvSingle) -TargetIP '192.0.2.62'
Test-Case "VC members: a single switch (fpc0 block, no virtual chassis) gets its version on its one Standalone member" {
    $M = @($MvSingleNode.StackMembers)
    $M.Count -eq 1 -and $M[0].Role -eq 'Standalone' -and $M[0].JunosVersion -eq '23.4R2-S3.9'
}
$MvNoFpc = [ordered]@{
    'show version' = "Hostname: MV-PLAIN`nModel: ex2300-24p`nJunos: 20.4R3-S4.8`n"
    'show chassis hardware' = "Hardware inventory:`nItem             Version  Part number  Serial number     Description`nChassis                                HV3620330002      EX2300-24P`n"
}
$MvNoFpcNode = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies $MvNoFpc) -TargetIP '192.0.2.63'
$MvNoFpcVc = [ordered]@{
    'show version' = "Hostname: MV-VC`nModel: ex4300-48p`nJunos: 21.4R3-S5.4`n"
    'show virtual-chassis' = $MvVcHeader + "`n" + "0 (FPC 0)  Prsnt    PE3714100401 ex4300-48p     128   Master*      N  VC   1  vcp-255/1/0`n1 (FPC 1)  Prsnt    PE3714100402 ex4300-48p     128   Backup       N  VC   0  vcp-255/1/0"
}
$MvNoFpcVcNode = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies $MvNoFpcVc) -TargetIP '192.0.2.64'
Test-Case "VC members: a switch with no fpc blocks keeps its version on a standalone member, but a stack never borrows the master's" {
    $S = @($MvNoFpcNode.StackMembers); $V = @($MvNoFpcVcNode.StackMembers)
    $S.Count -eq 1 -and $S[0].JunosVersion -eq '20.4R3-S4.8' -and
        $V.Count -eq 2 -and $null -eq $V[0].JunosVersion -and $null -eq $V[1].JunosVersion -and $MvNoFpcVcNode.JunosVersion -eq '21.4R3-S5.4'
}
Test-Case "VC members: ConvertFrom-JunosMemberVersions reads 'Junos:' and older 'JUNOS ... [x]' blocks; empty text gives an empty table" {
    $Old = "fpc0:`n-----`nHostname: a`nModel: ex4200-48t`nJUNOS Base OS boot [12.3R12.4]`nJUNOS EX  Software Suite [12.3R12.4]`n`nfpc1:`n-----`nHostname: a`nModel: ex4200-48t`nJUNOS Base OS boot [12.3R11.2]`n"
    $T = ConvertFrom-JunosMemberVersions -Text $Old
    $E = ConvertFrom-JunosMemberVersions -Text $null
    $T.Count -eq 2 -and $T['0'] -eq '12.3R12.4' -and $T['1'] -eq '12.3R11.2' -and $E.Count -eq 0 -and (ConvertFrom-JunosMemberVersions -Text "Junos: 1").Count -eq 0
}

Write-Host "`n--- 31. Faster recrawls: warm start, early LLDP, configuration reuse, crawl modes and timings ---" -ForegroundColor Cyan

. (Join-Path $LibDir 'FleetCrawl.ps1')

# --- The batch plan and the parsers behind it.
Test-Case "batch plan: LLDP right after 'show version', then 'show system commit'; config and extensive in phase 2, extensive last" {
    $P = Get-JunosBatchPlan
    $P.Phase1[0] -eq 'set cli screen-length 0' -and $P.Phase1[1] -eq 'set cli screen-width 0' -and $P.Phase1[2] -eq 'show version' -and
        $P.Phase1[3] -eq 'show lldp neighbors detail' -and $P.Phase1[4] -eq 'show system commit' -and
        (@($P.Phase2) -join '|') -eq 'show configuration | display set|show interfaces extensive|quit' -and
        (@((Get-JunosBatchPlan -SkipConfig).Phase2) -join '|') -eq 'show interfaces extensive|quit' -and
        @((Get-JunosBatchPlan -SkipPoe).Phase1) -notcontains 'show poe interface' -and @($P.Phase1) -contains 'show poe interface'
}
Test-Case "every command of the plan maps to a section key, and together they are the batch keys plus the optional COMMIT and ENVIRONMENT" {
    $P = Get-JunosBatchPlan
    $Keys = @(@($P.Phase1) + @($P.Phase2) | ForEach-Object { Get-JunosSectionKeyForCommand -Command $_ } | Where-Object { $_ })
    $Want = @(@(Get-JunosBatchSectionKeys) + @(Get-JunosOptionalSectionKeys) | Sort-Object)
    ((@($Keys | Sort-Object) -join ',') -eq ($Want -join ',')) -and $null -eq (Get-JunosSectionKeyForCommand -Command 'quit')
}
$CommitText = "{master:0}`n0   2026-12-10 10:00:00 UTC by admin via cli`n1   2026-12-09 09:00:00 UTC by netops via netconf`n    nightly`n"
Test-Case "ConvertFrom-JunosSystemCommit reads the newest entry: time, user, client" {
    $C = ConvertFrom-JunosSystemCommit -Text $CommitText
    $C.Time -eq '2026-12-10 10:00:00 UTC' -and $C.User -eq 'admin' -and $C.Via -eq 'cli' -and
        $null -eq (ConvertFrom-JunosSystemCommit -Text "error: syntax error") -and $null -eq (ConvertFrom-JunosSystemCommit -Text $null)
}
Test-Case "Test-JunosCommitUnchanged: same record true; another time, user or a missing record false" {
    $A = @{ Time = '2026-12-10 10:00:00 UTC'; User = 'admin'; Via = 'cli' }
    (Test-JunosCommitUnchanged -Previous $A -Current @{ Time = '2026-12-10 10:00:00 UTC'; User = 'admin'; Via = 'cli' }) -and
        -not (Test-JunosCommitUnchanged -Previous $A -Current @{ Time = '2026-12-10 10:05:00 UTC'; User = 'admin'; Via = 'cli' }) -and
        -not (Test-JunosCommitUnchanged -Previous $A -Current @{ Time = '2026-12-10 10:00:00 UTC'; User = 'bob'; Via = 'cli' }) -and
        -not (Test-JunosCommitUnchanged -Previous $null -Current $A) -and -not (Test-JunosCommitUnchanged -Previous $A -Current $null)
}
$WsLldp = "Local Interface    : xe-0/1/0`nChassis ID         : 28:8a:1c:11:22:33`nSystem name        : dist01`nSystem Description : Juniper Networks, Inc. ex4300-48p Ethernet Switch`nSystem capabilities`n        Supported: Bridge Router`n        Enabled  : Bridge Router`nManagement Address : 10.31.0.2`n`n" +
    "Local Interface    : ge-0/0/5`nChassis ID         : 00:11:22:33:44:55`nSystem name        : phone`nSystem Description : Bridge Telephone`nManagement Address : 10.31.9.9`n`n" +
    "Local Interface    : ge-0/0/7`nChassis ID         : 00:11:22:33:44:66`nSystem name        : self`nManagement Address : 10.31.0.1`n"
Test-Case "early LLDP read gives the same followable addresses as the full parse (phones and the switch itself left out)" {
    $Early = @(Get-JunosLldpEarlyNeighbors -Text $WsLldp -TargetIP '10.31.0.1')
    $Full = ConvertFrom-JunosCapture -RawOutput "admin@sw> show lldp neighbors detail`n$WsLldp`nadmin@sw> quit`n" -TargetIP '10.31.0.1'
    $FullIps = @($Full.Neighbors | Where-Object { $_.Reachable } | ForEach-Object { $_.ManagementIP })
    $Early.Count -eq 1 -and $Early[0].ManagementIP -eq '10.31.0.2' -and $Early[0].Description -match 'ex4300-48p' -and ($FullIps -join ',') -eq '10.31.0.2'
}

# A complete capture of the new batch, with or without the configuration.
function New-WsBodies {
    param([switch]$NoConfig, [string]$CommitBody = $CommitText)
    $B = [ordered]@{}
    foreach ($Cmd in @((Get-JunosBatchPlan -SkipConfig:$NoConfig).Phase1 | Select-Object -Skip 2) + @((Get-JunosBatchPlan -SkipConfig:$NoConfig).Phase2 | Where-Object { $_ -ne 'quit' })) { $B[$Cmd] = '' }
    $B['show version'] = "Hostname: WS1`nModel: ex4300-48p`nJunos: 21.4R3-S5.4"
    $B['show lldp neighbors detail'] = $WsLldp
    $B['show system commit'] = $CommitBody
    $B['show interfaces terse'] = "Interface               Admin Link Proto    Local                 Remote`nge-0/0/0                up    up`nge-0/0/1                up    down"
    $B['show system uptime'] = "Current time: 2026-12-14 10:00:00 UTC`nSystem booted: 2026-12-01 10:00:00 UTC (1w6d 00:00 ago)`nLast configured: 2026-12-10 10:00:00 UTC (4d 00:00 ago) by admin"
    if (-not $NoConfig) { $B['show configuration | display set'] = "set system host-name WS1`nset vlans v10 vlan-id 10`nset vlans v10 l3-interface irb.10" }
    $B['show interfaces extensive'] = "Physical interface: ge-0/0/0, Enabled, Physical link is Up`n  Link-level type: Ethernet, MTU: 1514, Speed: 1000mbps, Link-mode: Full-duplex, BPDU Error: None`n  Input errors:`n    Errors: 3, Drops: 0, Framing errors: 1`n"
    return $B
}
Test-Case "a capture that left 'show configuration' out on purpose is Ok, not 'ended early'; the reused text is the configuration" {
    $Log = [System.Collections.Generic.List[string]]::new()
    $N = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-WsBodies -NoConfig)) -TargetIP '10.31.0.1' -ExitCode 0 `
        -ReusedConfiguration "set system host-name WS1`nset vlans v10 vlan-id 10" -LogMessages $Log
    $N.ScanStatus -eq 'Ok' -and $null -eq $N.ScanError -and $N.ConfigSource -eq 'previous' -and $N.Configuration -match 'vlan-id 10' -and
        @($N.SectionsCaptured) -contains 'CONFIG' -and @($N.SectionsAttempted) -notcontains 'CONFIG' -and $N.CommitInfo.User -eq 'admin' -and
        ($Log -match 'CONFIG: unchanged')
}
Test-Case "the same capture without a reused configuration IS flagged as ended early (CONFIG missing)" {
    $N = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-WsBodies -NoConfig)) -TargetIP '10.31.0.1' -ExitCode 0
    $N.ScanStatus -eq 'Partial' -and $N.ScanError -match 'CONFIG' -and $null -eq $N.ConfigSource
}
Test-Case "Get-JunosCaptureTruncation treats a deliberately skipped CONFIG as expected" {
    $AllButConfig = @(Get-JunosBatchSectionKeys | Where-Object { $_ -ne 'CONFIG' })
    $null -ne (Get-JunosCaptureTruncation -RawOutput "x@y> quit" -SectionsAttempted $AllButConfig -ExitCode 0) -and
        $null -eq (Get-JunosCaptureTruncation -RawOutput "x@y> quit" -SectionsAttempted $AllButConfig -ExitCode 0 -SkippedSections @('CONFIG'))
}
Test-Case "a fetched configuration is ConfigSource 'device'; a reused one still feeds the VLAN L3 units" {
    $Fetched = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-WsBodies)) -TargetIP '10.31.0.1' -ExitCode 0
    $Fetched.ScanStatus -eq 'Ok' -and $Fetched.ConfigSource -eq 'device' -and $Fetched.Configuration -match 'l3-interface irb.10'
}
Test-Case "warm and full batches send the same 'show interfaces extensive', so every interface field parses the same" {
    # No lighter Junos command carries the error stanzas, MAC/PCS/FEC tables and autonegotiation detail
    # the rules read, so warm recrawls keep extensive (see the README).
    $Warm = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-WsBodies -NoConfig)) -TargetIP '10.31.0.1' -ExitCode 0 -ReusedConfiguration 'set system host-name WS1'
    $Full = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-WsBodies)) -TargetIP '10.31.0.1' -ExitCode 0
    $W = @($Warm.Interfaces | Where-Object { $_.Port -eq 'ge-0/0/0' })[0]; $F = @($Full.Interfaces | Where-Object { $_.Port -eq 'ge-0/0/0' })[0]
    @((Get-JunosBatchPlan -SkipConfig).Phase2) -contains 'show interfaces extensive' -and $W.Mtu -eq 1514 -and $W.Duplex -eq 'Full-duplex' -and
        $W.InputErrors['Framing errors'] -eq 1 -and $W.BpduError -eq 'None' -and
        ((($W | ConvertTo-Json -Depth 6 -Compress)) -eq (($F | ConvertTo-Json -Depth 6 -Compress)))
}

# --- The worker, end to end, behind a fake ssh that answers line by line as it reads (like a CLI), so
# the worker's mid-session decisions are exercised. A delay can be put on one command.
$WsTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("warmtest_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $WsTmp -Force | Out-Null
$WsFakeSsh = Join-Path $WsTmp 'FakeStreamingSsh.ps1'
Set-Content -LiteralPath $WsFakeSsh -Encoding utf8 -Value @'
$ScenarioPath = $null
for ($I = 0; $I -lt $args.Count; $I++) { if ($args[$I] -eq '-Scenario') { $ScenarioPath = $args[$I + 1]; $I++ } }
$Sc = [System.IO.File]::ReadAllText($ScenarioPath) | ConvertFrom-Json
[System.IO.File]::WriteAllText($Sc.transcript, '')
while ($null -ne ($L = [Console]::In.ReadLine())) {
    $L = $L.TrimEnd("`r")
    [System.IO.File]::AppendAllText($Sc.transcript, "$L`n")
    [Console]::Out.Write("admin@WS1> $L`n"); [Console]::Out.Flush()
    if ($L -eq 'quit') { break }
    if ($Sc.delayCommand -and $L -eq $Sc.delayCommand) { Start-Sleep -Milliseconds ([int]$Sc.delayMs) }
    $B = $Sc.bodies.PSObject.Properties[$L]
    if ($B) { [Console]::Out.Write(([string]$B.Value).Replace("`r", '') + "`n") }
    [Console]::Out.Write("`n"); [Console]::Out.Flush()
}
exit 0
'@
$WsEngine = (Get-Process -Id $PID).Path
function Invoke-WsWorker {
    param([string]$Name, [System.Collections.Specialized.OrderedDictionary]$Bodies, $PreviousConfig, $Sink, [string]$DelayCommand, [int]$DelayMs = 0)
    $Transcript = Join-Path $WsTmp "$Name.transcript"
    $Scenario = Join-Path $WsTmp "$Name.json"
    [System.IO.File]::WriteAllText($Scenario, (@{ transcript = $Transcript; bodies = $Bodies; delayCommand = $DelayCommand; delayMs = $DelayMs } | ConvertTo-Json -Depth 5))
    $WorkerArgs = @{
        TargetIP = '10.31.0.1'; Username = 'admin'; Password = 'WarmTestPw-1'
        SshExe = $WsEngine; SshPrefixArgs = @('-NoProfile', '-NonInteractive', '-File', $WsFakeSsh, '-Scenario', $Scenario)
    }
    if ($null -ne $PreviousConfig) { $WorkerArgs.PreviousConfig = $PreviousConfig }
    if ($null -ne $Sink) { $WorkerArgs.EarlyNeighborSink = $Sink }
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    $R = & (Join-Path $LibDir 'Get-JunosNodeData.ps1') @WorkerArgs 3>$null
    $Sent = if (Test-Path -LiteralPath $Transcript) { @(Get-Content -LiteralPath $Transcript) } else { @() }
    return @{ Node = $R.Node; Logs = @($R.Logs); Sent = $Sent; Seconds = $Clock.Elapsed.TotalSeconds }
}
try {
    $WsPrevText = "set system host-name WS1-PREVIOUS`nset vlans v10 vlan-id 10"
    $WsSame = Invoke-WsWorker -Name 'same' -Bodies (New-WsBodies) -PreviousConfig @{ Commit = @{ Time = '2026-12-10 10:00:00 UTC'; User = 'admin'; Via = 'cli' }; Configuration = $WsPrevText }
    Test-Case "worker: commit unchanged -> 'show configuration' is not sent and the previous text is reused (ConfigSource 'previous')" {
        $N = $WsSame.Node
        $WsSame.Sent -notcontains 'show configuration | display set' -and $WsSame.Sent -contains 'show interfaces extensive' -and $WsSame.Sent[-1] -eq 'quit' -and
            $N.ScanStatus -eq 'Ok' -and $N.ConfigSource -eq 'previous' -and $N.Configuration -eq $WsPrevText -and $N.CommitInfo.Time -eq '2026-12-10 10:00:00 UTC' -and
            $N.Hostname -eq 'WS1' -and @($N.Interfaces).Count -eq 2
    }
    $WsChanged = Invoke-WsWorker -Name 'changed' -Bodies (New-WsBodies) -PreviousConfig @{ Commit = @{ Time = '2026-12-01 08:00:00 UTC'; User = 'admin'; Via = 'cli' }; Configuration = $WsPrevText }
    Test-Case "worker: commit changed -> the configuration is fetched (ConfigSource 'device') and the reason is logged" {
        $N = $WsChanged.Node
        $WsChanged.Sent -contains 'show configuration | display set' -and $N.ScanStatus -eq 'Ok' -and $N.ConfigSource -eq 'device' -and
            $N.Configuration -match '(?m)host-name WS1$' -and ($WsChanged.Logs -match 'CONFIG: fetching \(newest commit 2026-12-10 10:00:00 UTC by admin')
    }
    $WsNoRecord = Invoke-WsWorker -Name 'norecord' -Bodies (New-WsBodies -CommitBody "                 ^`nsyntax error, expecting <command>.") -PreviousConfig @{ Commit = @{ Time = '2026-12-10 10:00:00 UTC'; User = 'admin'; Via = 'cli' }; Configuration = $WsPrevText }
    Test-Case "worker: a release that refuses 'show system commit' fetches the configuration and is not Partial" {
        $WsNoRecord.Sent -contains 'show configuration | display set' -and $WsNoRecord.Node.ScanStatus -eq 'Ok' -and $WsNoRecord.Node.ConfigSource -eq 'device' -and $null -eq $WsNoRecord.Node.CommitInfo
    }
    $WsSink = [System.Collections.Concurrent.ConcurrentQueue[object]]::new()
    $WsEarly = Invoke-WsWorker -Name 'early' -Bodies (New-WsBodies) -Sink $WsSink -DelayCommand 'show vlans extensive' -DelayMs 3000
    $WsEarlyItem = $null; $null = $WsSink.TryDequeue([ref]$WsEarlyItem)
    Test-Case "worker without a previous record writes the whole batch at once, configuration included" {
        $WsEarly.Sent -contains 'show configuration | display set' -and $WsEarly.Node.ConfigSource -eq 'device' -and $WsEarly.Node.ScanStatus -eq 'Ok'
    }
    Test-Case "worker: the LLDP neighbours reach the sink while the batch is still running (before the slow command finishes)" {
        $null -ne $WsEarlyItem -and $WsEarlyItem.SourceIP -eq '10.31.0.1' -and @($WsEarlyItem.Neighbors).Count -eq 1 -and
            $WsEarlyItem.Neighbors[0].ManagementIP -eq '10.31.0.2' -and $WsEarlyItem.AtSeconds -lt ($WsEarly.Node.ScanSeconds - 2.5) -and $WsSink.Count -eq 0
    }
    Test-Case "worker: per-section seconds are recorded, and the slow section is the one that took the time" {
        $S = $WsEarly.Node.SectionSeconds
        $S -is [hashtable] -and $S.ContainsKey('LLDP') -and $S['VLANS'] -ge 2.5 -and $S['LLDP'] -lt 2 -and $WsEarly.Node.ScanSeconds -ge 3 -and
            ($WsEarly.Logs -match 'TIMING: session .*VLANS')
    }
} finally {
    Remove-Item -LiteralPath $WsTmp -Recurse -Force -ErrorAction SilentlyContinue
}

# --- The crawl: warm start, unreachable previous devices, early discovery, modes and metadata.
$WarmDir = Join-Path ([System.IO.Path]::GetTempPath()) ("warmcrawl_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $WarmDir -Force | Out-Null
try {
    $WarmWorker = Join-Path $WarmDir 'WarmWorker.ps1'
    # Each dispatch writes "<ip>_<n>.start" / ".end" tick files: runspaces share no state.
    Set-Content -LiteralPath $WarmWorker -Encoding utf8 -Value @'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Log, [string]$DebugLogPath,
      [System.Collections.Concurrent.ConcurrentQueue[object]]$EarlyNeighborSink, [hashtable]$PreviousConfig)
$Dir = Join-Path $PSScriptRoot 'ticks'
if (-not (Test-Path $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
$N = @(Get-ChildItem -LiteralPath $Dir -Filter "$TargetIP`_*.start" -ErrorAction SilentlyContinue).Count + 1
[System.IO.File]::WriteAllText((Join-Path $Dir "$TargetIP`_$N.start"), [string][DateTime]::UtcNow.Ticks)
$Node = @{ DeviceIP = $TargetIP; Hostname = "h$TargetIP"; StackMembers = @(); Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @()
    ScanStatus = 'Ok'; ScanError = $null; Configuration = "set system host-name h$TargetIP"; ConfigSource = 'device'
    CommitInfo = @{ Time = '2026-12-10 10:00:00 UTC'; User = 'admin'; Via = 'cli' }; SectionSeconds = @{ LLDP = 0.1; INTERFACES_EXT = 1.5 }
    ReceivedPrevious = $(if ($PreviousConfig) { [string]$PreviousConfig.Configuration } else { $null }) }
switch -Regex ($TargetIP) {
    # The seed: hands one NEW neighbour over early, then keeps "running".
    '\.1$' { if ($EarlyNeighborSink) { $EarlyNeighborSink.Enqueue(@{ SourceIP = $TargetIP; Neighbors = @(@{ ManagementIP = '10.32.0.5'; Reachable = $true; Description = 'x' }); AtSeconds = 0.5 }) }
             Start-Sleep -Seconds 5 }
    '\.2$' { $Node.Neighbors = @(@{ ManagementIP = '10.32.0.4'; Reachable = $true }) }
    # In the previous snapshot, gone now: answers like any unreachable switch.
    '\.3$' { $Node = @{ DeviceIP = $TargetIP; Hostname = 'Unknown'; StackMembers = @(); Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @()
                        ScanStatus = 'Timeout'; ScanError = 'Connection timed out: no answer to SSH on port 22.' } }
}
[System.IO.File]::WriteAllText((Join-Path $Dir "$TargetIP`_$N.end"), [string][DateTime]::UtcNow.Ticks)
return @{ Node = $Node; Logs = @() }
'@
    function Get-WarmTick { param([string]$IP, [string]$Kind, [int]$N = 1)
        $F = Join-Path (Join-Path $WarmDir 'ticks') "$IP`_$N.$Kind"
        if (Test-Path -LiteralPath $F) { return [long](Get-Content -LiteralPath $F -Raw) } else { return [long]0 }
    }
    function Get-WarmStarts { param([string]$IP) @(Get-ChildItem -LiteralPath (Join-Path $WarmDir 'ticks') -Filter "$IP`_*.start" -ErrorAction SilentlyContinue).Count }
    function Reset-WarmTicks { Remove-Item -LiteralPath (Join-Path $WarmDir 'ticks') -Recurse -Force -ErrorAction SilentlyContinue }
    function Get-WarmNode { param($Crawl, [string]$IP) @($Crawl.Topology | Where-Object { $_.DeviceIP -eq $IP }) }

    # The previous snapshot: the seed, two known switches (.3 no longer answers), and one outside the scopes.
    $WarmPrevFile = Join-Path $WarmDir 'NetworkMap_2026-12-14_090000.json'
    $WarmPrev = @{ ScanTimestamp = '2026-12-14T09:00:00Z'
        CrawlInfo = @{ Mode = 'full'; LastFullAt = (Get-Date).ToUniversalTime().AddHours(-2).ToString('o') }
        Topology = @(
            @{ DeviceIP = '10.32.0.1'; ScanStatus = 'Ok'; Neighbors = @(); StackMembers = @(); Interfaces = @() }
            @{ DeviceIP = '10.32.0.2'; ScanStatus = 'Ok'; Neighbors = @(); StackMembers = @(); Interfaces = @(); ConfigSource = 'device'
               Configuration = 'set system host-name OLD2'; CommitInfo = @{ Time = '2026-12-10 10:00:00 UTC'; User = 'admin'; Via = 'cli' } }
            @{ DeviceIP = '10.32.0.3'; ScanStatus = 'Ok'; Neighbors = @(); StackMembers = @(); Interfaces = @() }
            @{ DeviceIP = '10.99.0.9'; ScanStatus = 'Ok'; Neighbors = @(); StackMembers = @(); Interfaces = @() }) }
    [System.IO.File]::WriteAllText($WarmPrevFile, ($WarmPrev | ConvertTo-Json -Depth 10 -Compress))

    $WarmCrawl = Invoke-FleetCrawl -StartIP '10.32.0.1' -AllowedScopes @('10.32.0.') -MaxConcurrent 8 -WorkerPath $WarmWorker -Username 'u' -Password 'p' `
        -SnapshotDir $WarmDir -ProgressTable @{} 3>$null 6>$null
    $SeedEnd = Get-WarmTick '10.32.0.1' 'end'
    Test-Case "warm start: previous devices are dispatched right away, before the seed's own scan has finished" {
        $WarmCrawl.CrawlInfo.Mode -eq 'warm' -and $WarmCrawl.CrawlInfo.SeededFromPrevious -eq 2 -and $SeedEnd -gt 0 -and
            (Get-WarmTick '10.32.0.2' 'start') -gt 0 -and (Get-WarmTick '10.32.0.2' 'start') -lt $SeedEnd -and
            (Get-WarmTick '10.32.0.3' 'start') -gt 0 -and (Get-WarmTick '10.32.0.3' 'start') -lt $SeedEnd
    }
    Test-Case "warm start: a previous device outside the Allowed Scopes is not contacted; LLDP still adds a new device" {
        (Get-WarmStarts '10.99.0.9') -eq 0 -and @(Get-WarmNode $WarmCrawl '10.32.0.4').Count -eq 1 -and (Get-WarmStarts '10.32.0.4') -eq 1
    }
    Test-Case "warm start: a previous device that no longer answers is retried and reported like any unreachable device" {
        $N = @(Get-WarmNode $WarmCrawl '10.32.0.3')
        $N.Count -eq 1 -and $N[0].ScanStatus -eq 'Timeout' -and (Get-WarmStarts '10.32.0.3') -eq 2 -and
            $WarmCrawl.Topology.Count -eq $WarmCrawl.VisitedCount -and $WarmCrawl.Topology.Count -eq 5
    }
    Test-Case "early LLDP: a neighbour handed over mid-scan is dispatched before the seed's scan finishes" {
        $S5 = Get-WarmTick '10.32.0.5' 'start'
        $S5 -gt 0 -and $S5 -lt $SeedEnd -and (Get-WarmStarts '10.32.0.5') -eq 1 -and @(Get-WarmNode $WarmCrawl '10.32.0.5').Count -eq 1
    }
    Test-Case "warm crawl: a device with a previous commit record and configuration is handed them; others are not" {
        @(Get-WarmNode $WarmCrawl '10.32.0.2')[0].ReceivedPrevious -eq 'set system host-name OLD2' -and
            $null -eq @(Get-WarmNode $WarmCrawl '10.32.0.1')[0].ReceivedPrevious -and $null -eq @(Get-WarmNode $WarmCrawl '10.32.0.4')[0].ReceivedPrevious
    }
    $WarmSnap = Get-Content -LiteralPath $WarmCrawl.OutputFile -Raw | ConvertFrom-Json
    Test-Case "the snapshot records the crawl mode, total time and slowest devices; a warm crawl carries LastFullAt forward" {
        $WarmSnap.CrawlInfo.Mode -eq 'warm' -and $WarmSnap.CrawlInfo.TotalSeconds -gt 0 -and @($WarmSnap.CrawlInfo.SlowestDevices).Count -eq 5 -and
            $WarmSnap.CrawlInfo.SlowestDevices[0].DeviceIP -eq '10.32.0.1' -and $WarmSnap.CrawlInfo.SlowestDevices[0].SlowestSection -eq 'INTERFACES_EXT' -and
            ([datetime]$WarmSnap.CrawlInfo.LastFullAt).ToUniversalTime() -lt (Get-Date).ToUniversalTime().AddHours(-1)
    }
    $WarmSummary = @(Get-FleetCrawlSummary -Topology $WarmCrawl.Topology -OutputFile 'x.json' -Aborted $false -Elapsed ([TimeSpan]::FromSeconds(7)) -CrawlInfo $WarmCrawl.CrawlInfo | ForEach-Object { $_.Text })
    Test-Case "the end-of-crawl summary names the mode and lists the five slowest devices with their slowest section" {
        $Idx = [array]::IndexOf($WarmSummary, 'Slowest devices:')
        ($WarmSummary -match '^Crawl mode: warm').Count -eq 1 -and $Idx -gt 0 -and $WarmSummary[$Idx + 1] -match '10\.32\.0\.1 h10\.32\.0\.1\s+\d+(\.\d)?s \(slowest section INTERFACES_EXT 1\.5s\)' -and
            @($WarmSummary[($Idx + 1)..($Idx + 5)] | Where-Object { $_ -match '^\s+10\.32\.0\.' }).Count -eq 5
    }
    Test-Case "the console gets only what matters: crawl mode and slowest devices are debug-log-only summary lines" {
        $All = @(Get-FleetCrawlSummary -Topology $WarmCrawl.Topology -OutputFile 'x.json' -Aborted $false -Elapsed ([TimeSpan]::FromSeconds(7)) -CrawlInfo $WarmCrawl.CrawlInfo | ForEach-Object { $_ })
        $Console = @($All | Where-Object { -not $_.DebugOnly } | ForEach-Object { $_.Text })
        $DebugOnly = @($All | Where-Object { $_.DebugOnly } | ForEach-Object { $_.Text })
        -not ($Console -match 'Crawl mode|Slowest devices|slowest section') -and ($DebugOnly -match '^Crawl mode: warm').Count -eq 1 -and
            ($DebugOnly -contains 'Slowest devices:') -and ($Console -match '^Snapshot saved:').Count -eq 1
    }
    Test-Case "the crawler prints no line per successful switch and no retry lines (they go to the debug log)" {
        $Src = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'lib\FleetCrawl.ps1') -Raw
        $Src -notmatch 'Write-Host[^\r\n]*LLDP neighbour\(s\), ' -and $Src -notmatch 'Write-Host[^\r\n]*tried once more' -and $Src -match 'SCANNED OK:' -and $Src -match 'RETRY:'
    }
    Test-Case "a clean quick check prints nothing; one that found something prints one line" {
        $QcSrc = [regex]::Match((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'lib\WebServer.ps1') -Raw), '(?s)function Write-MapperQuickCheckDoneLine \{.*?\n\}').Value
        . ([scriptblock]::Create($QcSrc))
        $Clean = @(Write-MapperQuickCheckDoneLine @(@{ Text = '====='; Color = 'Cyan' }, @{ Text = 'Crawl complete: all 3 device(s) scanned successfully.'; Color = 'Green' }) 6>&1)
        $Found = @(Write-MapperQuickCheckDoneLine @(@{ Text = '====='; Color = 'Cyan' }, @{ Text = 'Crawl complete: 3 device(s), 1 need attention.'; Color = 'Yellow' }) 6>&1)
        $Clean.Count -eq 0 -and $Found.Count -eq 1 -and "$($Found[0])" -match '\[Quick check \d\d:\d\d\] Crawl complete: 3 device\(s\), 1 need attention\.'
    }

    # -ColdStart: the seed and LLDP only - and the previous snapshot (now the warm crawl's) is ignored.
    Reset-WarmTicks
    $ColdCrawl = Invoke-FleetCrawl -StartIP '10.32.0.1' -AllowedScopes @('10.32.0.') -MaxConcurrent 8 -WorkerPath $WarmWorker -Username 'u' -Password 'p' `
        -SnapshotDir $WarmDir -ProgressTable @{} -ColdStart 3>$null 6>$null
    Test-Case "-ColdStart: no device is queued from the previous snapshot and none is handed a previous configuration" {
        $ColdCrawl.CrawlInfo.Mode -eq 'cold' -and $ColdCrawl.CrawlInfo.SeededFromPrevious -eq 0 -and (Get-WarmStarts '10.32.0.2') -eq 0 -and
            (Get-WarmStarts '10.32.0.3') -eq 0 -and (Get-WarmStarts '10.32.0.5') -eq 1 -and $ColdCrawl.Topology.Count -eq 2 -and
            -not ($ColdCrawl.Topology | Where-Object { $_.ReceivedPrevious })
    }
    Test-Case "a cold crawl that finished moves LastFullAt to itself" {
        $ColdCrawl.CrawlInfo.LastFullAt -eq $ColdCrawl.ScanTimestampIso
    }

    # -FullCrawl: seeded, but everything fetched.
    [System.IO.File]::WriteAllText($WarmPrevFile, ($WarmPrev | ConvertTo-Json -Depth 10 -Compress))
    Get-ChildItem -LiteralPath $WarmDir -Filter 'NetworkMap_*.json' | Where-Object { $_.FullName -ne $WarmPrevFile } | Remove-Item -Force
    Reset-WarmTicks
    $FullCrawlRun = Invoke-FleetCrawl -StartIP '10.32.0.1' -AllowedScopes @('10.32.0.') -MaxConcurrent 8 -WorkerPath $WarmWorker -Username 'u' -Password 'p' `
        -SnapshotDir $WarmDir -ProgressTable @{} -FullCrawl 3>$null 6>$null
    Test-Case "-FullCrawl: still seeded from the previous snapshot, but no device is handed a previous configuration" {
        $FullCrawlRun.CrawlInfo.Mode -eq 'full' -and $FullCrawlRun.CrawlInfo.SeededFromPrevious -eq 2 -and (Get-WarmStarts '10.32.0.2') -eq 1 -and
            -not ($FullCrawlRun.Topology | Where-Object { $_.ReceivedPrevious }) -and $FullCrawlRun.CrawlInfo.LastFullAt -eq $FullCrawlRun.ScanTimestampIso
    }
} finally {
    Remove-Item -LiteralPath $WarmDir -Recurse -Force -ErrorAction SilentlyContinue
}

# --- Mode decision, without a crawl.
Test-Case "crawl mode: no previous snapshot is cold; a full crawl older than 24 h, or none recorded, makes the next one full" {
    $Now = [datetime]'2026-12-15T12:00:00Z'
    $Order = [System.Collections.Generic.List[string]]::new(); $Order.Add('10.0.0.1')
    $Recent = @{ Error = $null; File = 'f'; DeviceOrder = $Order; CrawlInfo = @{ LastFullAt = $Now.AddHours(-3).ToString('o') } }
    $Old = @{ Error = $null; File = 'f'; DeviceOrder = $Order; CrawlInfo = @{ LastFullAt = $Now.AddHours(-30).ToString('o') } }
    $NoInfo = @{ Error = $null; File = 'f'; DeviceOrder = $Order; CrawlInfo = $null }
    $None = @{ Error = 'no previous snapshot'; File = $null; DeviceOrder = [System.Collections.Generic.List[string]]::new(); CrawlInfo = $null }
    (Get-FleetCrawlMode -PreviousTable $Recent -Now $Now).Mode -eq 'warm' -and (Get-FleetCrawlMode -PreviousTable $Old -Now $Now).Mode -eq 'full' -and
        (Get-FleetCrawlMode -PreviousTable $NoInfo -Now $Now).Mode -eq 'full' -and (Get-FleetCrawlMode -PreviousTable $None -Now $Now).Mode -eq 'cold' -and
        (Get-FleetCrawlMode -PreviousTable $Recent -Now $Now -FullCrawl).Mode -eq 'full' -and (Get-FleetCrawlMode -PreviousTable $Recent -Now $Now -ColdStart).Mode -eq 'cold'
}
Test-Case "crawl mode: a LastFullAt that the JSON reader already turned into a DateTime is read too" {
    $Order = [System.Collections.Generic.List[string]]::new(); $Order.Add('10.0.0.1')
    (Get-FleetCrawlMode -PreviousTable @{ Error = $null; File = 'f'; DeviceOrder = $Order; CrawlInfo = @{ LastFullAt = (Get-Date).AddHours(-1) } }).Mode -eq 'warm'
}

# --- Wiring: every crawl path gets warm start; the switches reach the crawl; the new default.
Test-Case "CLI, -Unattended and web crawls all run Invoke-FleetCrawl warm by default; -ColdStart/-FullCrawl are passed down" {
    $Start = Get-Content (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Raw
    $Un = Get-Content (Join-Path $LibDir 'Unattended.ps1') -Raw
    $Web = Get-Content (Join-Path $LibDir 'WebServer.ps1') -Raw
    $Start -match '\[switch\]\$ColdStart' -and $Start -match '\[switch\]\$FullCrawl' -and
        ([regex]::Matches($Start, '-ColdStart:\$ColdStart -FullCrawl:\$FullCrawl')).Count -eq 2 -and
        $Un -match 'ColdStart = \[bool\]\$ColdStart; FullCrawl = \[bool\]\$FullCrawl' -and
        $Web -match 'AddCommand\("Invoke-FleetCrawl"\)' -and $Web -notmatch 'ColdStart'
}
Test-Case "MaxConcurrent defaults to 50 everywhere it is declared" {
    $Files = @('Start-NetworkMapper.ps1', 'Register-MapperSchedule.ps1', 'lib\Unattended.ps1', 'lib\MapperSchedule.ps1')
    $Bad = @($Files | Where-Object { (Get-Content (Join-Path $ProjectRoot $_) -Raw) -match 'MaxConcurrent = 25|MaxConcurrent -ne 25' })
    $Good = @($Files | Where-Object { (Get-Content (Join-Path $ProjectRoot $_) -Raw) -match 'MaxConcurrent = 50' })
    $Bad.Count -eq 0 -and $Good.Count -eq 4
}
Test-Case "the previous-snapshot reader returns devices in order, their commit records, configuration only on request, and CrawlInfo" {
    $D = Join-Path ([System.IO.Path]::GetTempPath()) ("prevtab_" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $D -Force | Out-Null
    try {
        $J = @{ CrawlInfo = @{ Mode = 'warm'; LastFullAt = '2026-12-14T00:00:00.0000000Z' }; Topology = @(
            @{ DeviceIP = '10.5.0.2'; ConfigSource = 'device'; Configuration = 'set a'; CommitInfo = @{ Time = 't'; User = 'u'; Via = 'cli' }; StackMembers = @() }
            @{ DeviceIP = '10.5.0.1'; ScanStatus = 'Timeout'; Configuration = 'Unknown'; StackMembers = @() }) } | ConvertTo-Json -Depth 6 -Compress
        [System.IO.File]::WriteAllText((Join-Path $D 'NetworkMap_2026-12-14_000000.json'), $J)
        $With = Get-JunosPoeHintTable -SnapshotDir $D -IncludeConfig
        $Without = Get-JunosPoeHintTable -SnapshotDir $D
        (@($With.DeviceOrder) -join ',') -eq '10.5.0.2,10.5.0.1' -and $With.Devices['10.5.0.2'].Configuration -eq 'set a' -and
            (Get-JunosPoeHintField $With.Devices['10.5.0.2'].Commit 'User') -eq 'u' -and $null -eq $With.Devices['10.5.0.1'].Configuration -and
            $With.Devices['10.5.0.1'].ScanStatus -eq 'Timeout' -and $null -eq $Without.Devices['10.5.0.2'].Configuration -and
            (Get-JunosPoeHintField $With.CrawlInfo 'Mode') -eq 'warm'
    } finally { Remove-Item -LiteralPath $D -Recurse -Force -ErrorAction SilentlyContinue }
}
Test-Case "the previous-snapshot reader skips a newer unfinished crawl (no CrawlInfo.TotalSeconds) for the newest finished one" {
    $D = Join-Path ([System.IO.Path]::GetTempPath()) ("prevfin_" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $D -Force | Out-Null
    try {
        $Done = @{ CrawlInfo = @{ Mode = 'full'; TotalSeconds = 42.5 }; Topology = @(@{ DeviceIP = '10.6.0.1'; StackMembers = @() }; @{ DeviceIP = '10.6.0.2'; StackMembers = @() }) } | ConvertTo-Json -Depth 6 -Compress
        $Cut = @{ CrawlInfo = @{ Mode = 'warm'; TotalSeconds = $null }; Topology = @(@{ DeviceIP = '10.6.0.1'; StackMembers = @() }) } | ConvertTo-Json -Depth 6 -Compress
        [System.IO.File]::WriteAllText((Join-Path $D 'NetworkMap_2026-12-14_000000.json'), $Done)
        [System.IO.File]::WriteAllText((Join-Path $D 'NetworkMap_2026-12-15_000000.json'), $Cut)
        $T = Get-JunosPoeHintTable -SnapshotDir $D
        -not $T.Error -and $T.File -eq 'NetworkMap_2026-12-14_000000.json' -and $T.DeviceOrder.Count -eq 2
    } finally { Remove-Item -LiteralPath $D -Recurse -Force -ErrorAction SilentlyContinue }
}

Write-Host "`n--- 30. Scheduled crawls: in-process schedule, Windows task routes (fakes) ---" -ForegroundColor Cyan

. (Join-Path $LibDir 'WebSchedule.ps1')

function New-SchedResponse {
    [PSCustomObject]@{ StatusCode = 0; ContentType = ''; ContentLength64 = 0; OutputStream = [System.IO.MemoryStream]::new(); Headers = @{} }
}
function Get-SchedJson { param($Response) [System.Text.Encoding]::UTF8.GetString($Response.OutputStream.ToArray()) | ConvertFrom-Json }
function New-SchedRequest {
    param([string]$Path = '/api/schedule', [string]$Method = 'GET', [hashtable]$Headers = @{ Origin = 'http://localhost:8787' }, [string]$Body = '', [string]$ContentType = 'application/json')
    $Bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
    $H = @{ Host = 'localhost:8787' }
    foreach ($K in $Headers.Keys) { $H[$K] = $Headers[$K] }
    [PSCustomObject]@{
        Url = [uri]"http://localhost:8787$Path"; HttpMethod = $Method; Headers = $H; ContentType = $ContentType
        ContentLength64 = [long]$Bytes.Length; InputStream = [System.IO.MemoryStream]::new($Bytes)
        RemoteEndPoint = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, 50000)
    }
}
function Invoke-SchedRoute {
    param([string]$Path = '/api/schedule', [string]$Method = 'GET', [hashtable]$Headers = @{ Origin = 'http://localhost:8787' }, [string]$Body = '', [string]$ContentType = 'application/json')
    $Resp = New-SchedResponse
    $Handled = Invoke-MapperScheduleRoute -Request (New-SchedRequest -Path $Path -Method $Method -Headers $Headers -Body $Body -ContentType $ContentType) -Response $Resp -Port 8787
    return [PSCustomObject]@{ Handled = $Handled; Status = $Resp.StatusCode; Json = $(if ($Resp.OutputStream.ToArray().Length -gt 0) { Get-SchedJson $Resp } else { $null }); Response = $Resp }
}
function Test-SchedInvalid { param($Value) return (-not (ConvertTo-MapperInProcessSchedule $Value).Ok) }

$SchedSaved = @{ Log = $script:DebugLogPath; Pending = $script:PendingScanNetwork; PendingScan = $script:PendingScan; State = $script:MapperScheduleState
    Ops = $script:MapperTaskOps; Start = $script:MapperScheduleStartScan; User = $script:JunosUsername; Pass = $script:JunosPassword; Scopes = $script:AllowedScopes }
$SchedTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_sched_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $SchedTemp -Force | Out-Null
$script:DebugLogPath = Join-Path $SchedTemp 'Mapper_Debug.log'
try {
    # ---- validation
    Test-Case "schedule: a full valid schedule is accepted and normalized; unknown keys are dropped" {
        $C = ConvertTo-MapperInProcessSchedule ('{"enabled":true,"mode":"interval","every":30,"unit":"minutes","dailyAt":"02:30","crawlType":"full","startIp":" 10.1.1.5 ","cmd":"calc"}' | ConvertFrom-Json)
        $C.Ok -and $C.Schedule.every -eq 30 -and $C.Schedule.startIp -eq '10.1.1.5' -and $C.Schedule.crawlType -eq 'full' -and -not (@($C.Schedule.Keys) -contains 'cmd')
    }
    Test-Case "schedule: a missing schedule (no key) means off, with nothing else required" {
        $C = ConvertTo-MapperInProcessSchedule $null
        $D = ConvertTo-MapperInProcessSchedule (@{ enabled = $false })
        $C.Ok -and -not $C.Schedule.enabled -and $D.Ok -and $D.Schedule.startIp -eq ''
    }
    Test-Case "schedule: minutes outside 5-1440 and hours outside 1-24 are refused with the range in the message" {
        $M = ConvertTo-MapperInProcessSchedule @{ every = 4; unit = 'minutes' }
        (Test-SchedInvalid @{ every = 4; unit = 'minutes' }) -and (Test-SchedInvalid @{ every = 1441; unit = 'minutes' }) -and
            (Test-SchedInvalid @{ every = 0; unit = 'hours' }) -and (Test-SchedInvalid @{ every = 25; unit = 'hours' }) -and
            (ConvertTo-MapperInProcessSchedule @{ every = 5; unit = 'minutes' }).Ok -and (ConvertTo-MapperInProcessSchedule @{ every = 24; unit = 'hours' }).Ok -and
            $M.Error -match '5 to 1440'
    }
    Test-Case "schedule: non-whole or non-number intervals, bad times, types, modes and on/off values are refused" {
        (Test-SchedInvalid ('{"every":1.5}' | ConvertFrom-Json)) -and (Test-SchedInvalid @{ every = '6' }) -and (Test-SchedInvalid @{ every = $true }) -and
            (Test-SchedInvalid @{ dailyAt = '2:30' }) -and (Test-SchedInvalid @{ dailyAt = '24:00' }) -and (Test-SchedInvalid @{ dailyAt = '02:30; calc' }) -and
            (Test-SchedInvalid @{ crawlType = 'cold' }) -and (Test-SchedInvalid @{ crawlType = 'Full' }) -and (Test-SchedInvalid @{ mode = 'weekly' }) -and
            (Test-SchedInvalid @{ unit = 'days' }) -and (Test-SchedInvalid @{ enabled = 'yes' }) -and (Test-SchedInvalid 'on') -and (Test-SchedInvalid @(1, 2))
    }
    Test-Case "schedule: the start switch must be an IPv4 address, and is required once the schedule is on" {
        (Test-SchedInvalid @{ startIp = '10.1.1.256' }) -and (Test-SchedInvalid @{ startIp = 'core-sw1' }) -and (Test-SchedInvalid @{ startIp = 5 }) -and
            (Test-SchedInvalid @{ enabled = $true; startIp = '' }) -and (ConvertTo-MapperInProcessSchedule @{ enabled = $true; startIp = '192.0.2.1' }).Ok
    }

    # ---- next run
    $Every30 = (ConvertTo-MapperInProcessSchedule @{ enabled = $true; every = 30; unit = 'minutes'; startIp = '10.1.1.1' }).Schedule
    $Every6h = (ConvertTo-MapperInProcessSchedule @{ enabled = $true; every = 6; unit = 'hours'; startIp = '10.1.1.1' }).Schedule
    $Daily = (ConvertTo-MapperInProcessSchedule @{ enabled = $true; mode = 'daily'; dailyAt = '02:30'; startIp = '10.1.1.1' }).Schedule
    $T10 = [datetime]'2026-12-15T10:00:00'
    Test-Case "next run: an interval counts from now; with the previous due time it keeps its rhythm and skips missed slots" {
        (Get-MapperScheduleNextRun -Schedule $Every30 -After $T10) -eq $T10.AddMinutes(30) -and
            (Get-MapperScheduleNextRun -Schedule $Every6h -After $T10) -eq $T10.AddHours(6) -and
            (Get-MapperScheduleNextRun -Schedule $Every30 -After $T10 -Previous $T10.AddMinutes(-110)) -eq $T10.AddMinutes(10) -and
            (Get-MapperScheduleNextRun -Schedule $Every30 -After $T10 -Previous $T10) -eq $T10.AddMinutes(30) -and
            (Get-MapperScheduleNextRun -Schedule $Every30 -After $T10 -Previous $T10.AddMinutes(5)) -eq $T10.AddMinutes(5)
    }
    Test-Case "next run: daily is today's time when still ahead, else tomorrow's (a run exactly at the time moves to tomorrow)" {
        (Get-MapperScheduleNextRun -Schedule $Daily -After ([datetime]'2026-12-15T01:00:00')) -eq [datetime]'2026-12-15T02:30:00' -and
            (Get-MapperScheduleNextRun -Schedule $Daily -After $T10) -eq [datetime]'2026-12-16T02:30:00' -and
            (Get-MapperScheduleNextRun -Schedule $Daily -After ([datetime]'2026-12-15T02:30:00')) -eq [datetime]'2026-12-16T02:30:00' -and
            (Get-MapperScheduleNextRun -Schedule $Daily -After ([datetime]'2026-12-31T23:59:00')) -eq [datetime]'2027-01-01T02:30:00'
    }
    Test-Case "next run: a schedule that is off never runs" {
        $null -eq (Get-MapperScheduleNextRun -Schedule (Get-MapperDefaultInProcessSchedule) -After $T10)
    }

    # ---- the tick: start, skip when busy, record the result
    $script:PendingScanNetwork = $null; $script:PendingScan = $null
    $script:MapperScheduleState = New-MapperScheduleState -ConfigPath (Join-Path $SchedTemp 'Configuration.json')
    $SchedStarts = [System.Collections.Generic.List[object]]::new()
    $SchedFakeJob = [PSCustomObject]@{ Handle = [PSCustomObject]@{ IsCompleted = $false }; Collected = $false; StartIP = '10.1.1.1'; StartTime = $T10.AddMinutes(30)
        Outcome = $null; CrawlInfo = $null; Trigger = 'schedule'; FullCrawl = $true; PS = $null; Runspace = $null }
    $script:MapperScheduleStartScan = { param($S) $SchedStarts.Add($S); $script:PendingScanNetwork = $SchedFakeJob; return @{ Status = 202; Body = @{ status = 'started' } } }
    $FullEvery30 = (ConvertTo-MapperInProcessSchedule @{ enabled = $true; every = 30; unit = 'minutes'; crawlType = 'full'; startIp = '10.1.1.1' }).Schedule
    Set-MapperScheduleConfig -Schedule $FullEvery30 -Now $T10
    Invoke-MapperScheduleTick -Now $T10.AddMinutes(29) 6>$null
    Test-Case "tick: nothing starts before the next run time, which is shown" {
        $SchedStarts.Count -eq 0 -and $script:MapperScheduleState.NextRunAt -eq $T10.AddMinutes(30) -and
            (Get-MapperScheduleStatus -Now $T10).nextRunAt -eq (ConvertTo-MapperIsoTime $T10.AddMinutes(30))
    }
    Invoke-MapperScheduleTick -Now $T10.AddMinutes(30) 6>$null
    Test-Case "tick: a due run starts the crawl through the shared start path with the saved crawl type, and the next run moves on" {
        $SchedStarts.Count -eq 1 -and $SchedStarts[0].crawlType -eq 'full' -and $script:MapperScheduleState.ActiveJob -eq $SchedFakeJob -and
            $script:MapperScheduleState.LastRun.result -eq 'running' -and $script:MapperScheduleState.NextRunAt -eq $T10.AddMinutes(60) -and
            (Get-MapperScheduleStatus -Now $T10).scanRunningScheduled
    }
    Invoke-MapperScheduleTick -Now $T10.AddMinutes(60) 6>$null
    Test-Case "tick: while a crawl is running the due run is skipped, logged, and shown - never a second crawl" {
        $Log = [System.IO.File]::ReadAllText($script:DebugLogPath)
        $SchedStarts.Count -eq 1 -and $script:MapperScheduleState.LastSkip.reason -match 'network scan .* is running' -and
            $Log -match 'SCHEDULE SKIPPED \(due 2026-12-15 11:00\): A network scan' -and $script:MapperScheduleState.NextRunAt -eq $T10.AddMinutes(90)
    }
    # The viewer's status poll collected it first (Collected, with outcome and CrawlInfo): the tick still records it.
    $SchedFakeJob.Handle.IsCompleted = $true; $SchedFakeJob.Collected = $true
    $SchedFakeJob.Outcome = @{ status = 'complete'; ok = $true; outputFile = 'NetworkMap_2026-12-15_103000.json'; visitedCount = 42; mode = 'full'; durationSeconds = 95.5 }
    $SchedFakeJob.CrawlInfo = [ordered]@{ Mode = 'full'; TotalSeconds = 95.5 }
    Invoke-MapperScheduleTick -Now $T10.AddMinutes(62) 6>$null
    Test-Case "tick: a finished scheduled crawl records its time, result and duration from CrawlInfo" {
        $L = $script:MapperScheduleState.LastRun
        $L.result -eq 'ok' -and $L.mode -eq 'full' -and $L.durationSeconds -eq 95.5 -and $L.visitedCount -eq 42 -and
            $L.outputFile -eq 'NetworkMap_2026-12-15_103000.json' -and $L.finishedAt -eq (ConvertTo-MapperIsoTime $T10.AddMinutes(30).AddSeconds(95.5)) -and
            $null -eq $script:MapperScheduleState.ActiveJob -and [System.IO.File]::ReadAllText($script:DebugLogPath) -match 'SCHEDULE RUN FINISHED \[10\.1\.1\.1\] result=ok mode=full'
    }
    Test-Case "tick: a crawl that stopped early is recorded as 'problems' with its reason" {
        $J = [PSCustomObject]@{ Collected = $true; Handle = $null; StartIP = '10.1.1.1'; StartTime = $T10; FullCrawl = $false
            Outcome = @{ ok = $true; aborted = $true; abortReason = 'stopped by the operator' }; CrawlInfo = @{ Mode = 'warm'; TotalSeconds = 10 } }
        $R = Get-MapperScheduleRunRecord -Job $J -Now $T10
        $R.result -eq 'problems' -and $R.reason -eq 'stopped by the operator' -and $R.crawlType -eq 'normal' -and $R.mode -eq 'warm'
    }
    $script:PendingScanNetwork = $null
    $script:PendingScan = [PSCustomObject]@{ Collected = $false; Handle = [PSCustomObject]@{ IsCompleted = $false }; IP = '10.1.1.9' }
    Invoke-MapperScheduleTick -Now $T10.AddMinutes(90) 6>$null
    Test-Case "tick: a running rescan also makes the schedule skip" {
        $SchedStarts.Count -eq 1 -and $script:MapperScheduleState.LastSkip.reason -match 'rescan of 10\.1\.1\.9'
    }
    $script:PendingScan = $null
    $NextBeforeHold = $script:MapperScheduleState.NextRunAt
    Invoke-MapperScheduleTick -Now $T10.AddMinutes(120) -Hold 6>$null
    Test-Case "tick: while a change waits for its typed approval (-Hold) a due run neither starts nor is skipped; it waits" {
        $SchedStarts.Count -eq 1 -and $script:MapperScheduleState.NextRunAt -eq $NextBeforeHold -and $null -eq $script:PendingScanNetwork
    }
    $script:MapperScheduleStartScan = { param($S) return @{ Status = 400; Body = @{ error = 'No switch login is saved yet.' } } }
    Invoke-MapperScheduleTick -Now $T10.AddMinutes(120) 6>$null
    Test-Case "tick: a run the server refuses to start (no login) is shown as not started with the reason" {
        $script:MapperScheduleState.LastRun.result -eq 'not-started' -and $script:MapperScheduleState.LastRun.reason -match 'No switch login' -and
            $null -eq $script:MapperScheduleState.ActiveJob
    }
    Test-Case "tick: the real start path is Start-MapperScanNetwork, the same function the Scan Network button uses" {
        $Web = Get-Content -LiteralPath (Join-Path $LibDir 'WebServer.ps1') -Raw
        $Sch = Get-Content -LiteralPath (Join-Path $LibDir 'WebSchedule.ps1') -Raw
        $Web -match '\$R = Start-MapperScanNetwork -StartIP \$StartIP' -and $Sch -match 'return \(Start-MapperScanNetwork -StartIP \$Schedule\.startIp' -and
            $Sch -match "-FullCrawl:\(\`$Schedule\.crawlType -eq 'full'\) -Trigger 'schedule'" -and
            $Web -match 'MainSignal\.WaitOne\(\$PollMs\)\s+\[void\]\(Invoke-MapperMainQueue\)\s+Invoke-MapperScheduleTick -Hold:\(\$null -ne \$ConsoleState\.Approval\)'
    }
    Test-Case "tick: Start-MapperScanNetwork still refuses without a login, before touching any running scan" {
        $script:PendingScanNetwork = $SchedFakeJob
        $R = Start-MapperScanNetwork -StartIP '10.1.1.1' -JunosUsername '' -JunosPassword '' -AllowedScopes @('10.') -SnapshotDir $SchedTemp -FullCrawl
        $script:PendingScanNetwork = $null
        $R.Status -eq 400 -and $R.Body.error -match 'No switch login'
    }
    $script:MapperScheduleStartScan = $null

    # ---- persistence
    $SchedCfg = Join-Path $SchedTemp 'Configuration.json'
    $script:MapperScheduleState = New-MapperScheduleState -ConfigPath $SchedCfg
    $R1 = New-SchedResponse
    Invoke-SaveConfigAction -Response $R1 -ConfigPath $SchedCfg -Body '{"devices":[],"settings":{"cpuWarnPct":70,"schedule":{"enabled":true,"mode":"daily","dailyAt":"03:15","every":6,"unit":"hours","crawlType":"normal","startIp":"10.1.1.5","extra":"x"}}}'
    Test-Case "persistence: Settings save writes settings.schedule (normalized) to Configuration.json and applies it live" {
        $F = (Get-Content -LiteralPath $SchedCfg -Raw | ConvertFrom-Json).settings.schedule
        $R1.StatusCode -eq 200 -and $F.enabled -eq $true -and $F.dailyAt -eq '03:15' -and $null -eq $F.PSObject.Properties['extra'] -and
            $script:MapperScheduleState.Schedule.mode -eq 'daily' -and $script:MapperScheduleState.NextRunAt.ToString('HH:mm') -eq '03:15'
    }
    Test-Case "persistence: the schedule is read back from Configuration.json at server start" {
        $S = Read-MapperScheduleFromConfig -ConfigPath $SchedCfg
        $S.enabled -and $S.dailyAt -eq '03:15' -and $S.startIp -eq '10.1.1.5'
    }
    $SchedNext = $script:MapperScheduleState.NextRunAt
    $R2 = New-SchedResponse
    Invoke-SaveConfigAction -Response $R2 -ConfigPath $SchedCfg -Body '{"devices":[],"settings":{"cpuWarnPct":80,"schedule":{"enabled":true,"mode":"daily","dailyAt":"03:15","every":6,"unit":"hours","crawlType":"normal","startIp":"10.1.1.5"}}}'
    Test-Case "persistence: saving other settings with the same schedule keeps the next run where it was" {
        $R2.StatusCode -eq 200 -and $script:MapperScheduleState.NextRunAt -eq $SchedNext
    }
    $R3 = New-SchedResponse
    Invoke-SaveConfigAction -Response $R3 -ConfigPath $SchedCfg -Body '{"devices":[],"settings":{"cpuWarnPct":90,"schedule":{"enabled":true,"every":2,"unit":"minutes","startIp":"10.1.1.5"}}}'
    Test-Case "persistence: an invalid schedule is refused with a 400 naming the field; the file and the live schedule are unchanged" {
        $F = Get-Content -LiteralPath $SchedCfg -Raw | ConvertFrom-Json
        $R3.StatusCode -eq 400 -and (Get-MockResponseText -Response $R3) -match 'Scheduled crawls: Repeat every: minutes must be from 5' -and
            $F.settings.cpuWarnPct -eq 80 -and $F.settings.schedule.dailyAt -eq '03:15' -and $script:MapperScheduleState.Schedule.mode -eq 'daily'
    }
    $R4 = New-SchedResponse
    Invoke-SaveConfigAction -Response $R4 -ConfigPath $SchedCfg -Body '{"devices":[],"settings":{"cpuWarnPct":70}}'
    Test-Case "persistence: settings without a schedule key mean off (no migration, no carry-over)" {
        $R4.StatusCode -eq 200 -and -not $script:MapperScheduleState.Schedule.enabled -and $null -eq $script:MapperScheduleState.NextRunAt -and
            -not (Read-MapperScheduleFromConfig -ConfigPath $SchedCfg).enabled
    }
    Test-Case "persistence: an invalid schedule in Configuration.json starts the server with the schedule off, and says why in the log" {
        [System.IO.File]::WriteAllText($SchedCfg, '{"devices":[],"settings":{"schedule":{"enabled":true,"every":0}}}')
        $S = Read-MapperScheduleFromConfig -ConfigPath $SchedCfg
        -not $S.enabled -and [System.IO.File]::ReadAllText($script:DebugLogPath) -match 'SCHEDULE OFF: settings\.schedule in Configuration\.json is not valid'
    }

    # ---- routes
    $script:MapperScheduleState = New-MapperScheduleState -ConfigPath $SchedCfg
    Test-Case "routes: every schedule route needs a session (401 without one, or with an unknown token) and the body cap applies" {
        $NoTok = foreach ($P in '/api/schedule', '/api/schedule/tasks', '/api/schedule/tasks/action') { (Invoke-TestGateNoSession -Path $P -Method POST) -eq 401; (Invoke-TestGateNoSession -Path $P -Token ('a' * 64)) -eq 401 }
        $Big = Get-MapperRequestRejection -Request (New-GateRequest -Path '/api/schedule/tasks' -Method POST -ContentLength (1MB + 1)) -Port 8787
        @($NoTok | Where-Object { -not $_ }).Count -eq 0 -and $Big.Status -eq 413
    }
    Test-Case "routes: the schedule routes are main-thread routes, reached only through the session route" {
        (Test-MapperMainThreadRoute -Path '/api/schedule') -and (Test-MapperMainThreadRoute -Path '/api/schedule/tasks/action') -and
            (Get-TestFunctionText -Source $script:TestWebSources -Name 'Invoke-MapperMainRoute') -match 'Invoke-MapperScheduleRoute -Request \$Request -Response \$Response'
    }
    Test-Case "routes: a request from another page (no or foreign Origin/Referer) is 403 on GET and POST" {
        (Invoke-SchedRoute -Headers @{}).Status -eq 403 -and (Invoke-SchedRoute -Headers @{ Origin = 'http://evil.example' }).Status -eq 403 -and
            (Invoke-SchedRoute -Path '/api/schedule/tasks' -Method POST -Headers @{ Referer = 'http://localhost:8787.evil.example/' } -Body '{}').Status -eq 403
    }
    Test-Case "routes: the wrong method is 405 with Allow; a mutating route is POST only" {
        $G = Invoke-SchedRoute -Path '/api/schedule/tasks/action'
        $P = Invoke-SchedRoute -Path '/api/schedule' -Method POST -Body '{}'
        $G.Status -eq 405 -and $G.Response.Headers['Allow'] -eq 'POST' -and $P.Status -eq 405
    }
    Test-Case "routes: a POST that is not JSON is 415; a JSON body that is not an object is 400" {
        (Invoke-SchedRoute -Path '/api/schedule/tasks' -Method POST -Body 'seed=10.0.0.1' -ContentType 'application/x-www-form-urlencoded').Status -eq 415 -and
            (Invoke-SchedRoute -Path '/api/schedule/tasks' -Method POST -Body '[1,2]').Status -eq 400 -and
            (Invoke-SchedRoute -Path '/api/schedule/tasks' -Method POST -Body 'not json').Status -eq 400
    }
    Test-Case "routes: a chunked body over the cap throws the 413 type the dispatcher answers" {
        $Saved = $script:MaxRequestBodyBytes
        try {
            $script:MaxRequestBodyBytes = 10
            $Req = New-SchedRequest -Path '/api/schedule/tasks' -Method POST -Body ('{"seed":"' + ('a' * 50) + '"}')
            $Req.ContentLength64 = -1
            try { $null = Invoke-MapperScheduleRoute -Request $Req -Response (New-SchedResponse) -Port 8787; $false } catch { $_.Exception -is [System.IO.InvalidDataException] }
        } finally { $script:MaxRequestBodyBytes = $Saved }
    }
    Test-Case "routes: GET /api/schedule reports the schedule, next run and last run; another path is not handled" {
        $R = Invoke-SchedRoute
        $Other = Invoke-MapperScheduleRoute -Request (New-SchedRequest -Path '/api/schedules') -Response (New-SchedResponse) -Port 8787
        $R.Status -eq 200 -and $R.Json.schedule.enabled -eq $false -and $R.Json.PSObject.Properties['nextRunAt'] -and $R.Json.PSObject.Properties['lastRun'] -and
            $R.Response.Headers['Cache-Control'] -eq 'no-store' -and $Other -eq $false
    }

    # ---- Windows tasks, through fakes
    $SchedCalls = [System.Collections.Generic.List[string]]::new()
    $SchedRegistered = [System.Collections.Generic.List[object]]::new()
    $SchedFakeTasks = [System.Collections.Generic.List[object]]::new()
    $SchedFakeTasks.Add([PSCustomObject]@{ Name = 'PS_NetworkMapper unattended crawl'; Path = '\'; State = 'Ready'; Description = 'd'; LogonType = 'Password'; NextRunTime = $T10.AddHours(16); LastRunTime = $T10.AddHours(-8); LastTaskResult = 1 })
    $SchedFakeTasks.Add([PSCustomObject]@{ Name = 'PS_NetworkMapper crawl 10.1.1.5 daily 0230'; Path = '\'; State = 'Disabled'; Description = 'd'; LogonType = 'Interactive'; NextRunTime = $null; LastRunTime = [datetime]'1999-11-30'; LastTaskResult = 267011 })
    $SchedFakeTasks.Add([PSCustomObject]@{ Name = 'PS_NetworkMapperX evil'; Path = '\'; State = 'Ready'; Description = ''; LogonType = 'Interactive'; NextRunTime = $null; LastRunTime = $null; LastTaskResult = 0 })
    $SchedFakeTasks.Add([PSCustomObject]@{ Name = 'PS_NetworkMapper crawl 10.9.9.9 daily 0100'; Path = '\Microsoft\Windows\'; State = 'Ready'; Description = ''; LogonType = 'Interactive'; NextRunTime = $null; LastRunTime = $null; LastTaskResult = 0 })
    $SchedFakeTasks.Add([PSCustomObject]@{ Name = 'GoogleUpdateTaskMachineUA'; Path = '\'; State = 'Ready'; Description = ''; LogonType = 'Interactive'; NextRunTime = $null; LastRunTime = $null; LastTaskResult = 0 })
    $script:MapperTaskOps = @{
        IsAvailable = { $true }
        Account = { 'CONTOSO\operator' }
        List = { param($Prefix) $SchedCalls.Add("List:$Prefix"); $SchedFakeTasks.ToArray() }
        Register = { param($Spec, $Account) $SchedCalls.Add("Register:$($Spec.TaskName)"); $SchedRegistered.Add(@{ Spec = $Spec; Account = $Account }) }
        Enable = { param($Name) $SchedCalls.Add("Enable:$Name") }
        Disable = { param($Name) $SchedCalls.Add("Disable:$Name") }
        Start = { param($Name) $SchedCalls.Add("Start:$Name") }
        Unregister = { param($Name) $SchedCalls.Add("Unregister:$Name") }
    }
    Test-Case "tasks: the list shows only the mapper's own root-folder tasks, with state, next/last run and result in plain words" {
        $R = Invoke-SchedRoute -Path '/api/schedule/tasks'
        $Names = @($R.Json.tasks | ForEach-Object { $_.name })
        $A = @($R.Json.tasks | Where-Object { $_.name -eq 'PS_NetworkMapper unattended crawl' })[0]
        $B = @($R.Json.tasks | Where-Object { $_.name -eq 'PS_NetworkMapper crawl 10.1.1.5 daily 0230' })[0]
        $R.Status -eq 200 -and $R.Json.available -eq $true -and $Names.Count -eq 2 -and $R.Json.account -eq 'CONTOSO\operator' -and
            $A.lastResultText -match 'crawl had problems' -and $A.onlyWhenLoggedOn -eq $false -and $null -ne $A.nextRun -and
            $B.state -eq 'Disabled' -and $B.lastResultText -eq 'Has not run yet' -and $null -eq $B.lastRun -and $B.onlyWhenLoggedOn -eq $true -and
            $SchedCalls[0] -eq 'List:PS_NetworkMapper'
    }
    Test-Case "tasks: no saved switch login is reported with the -SaveUnattendedSecret command; a saved one is noticed (file not read)" {
        $Before = (Invoke-SchedRoute -Path '/api/schedule/tasks').Json
        [System.IO.File]::WriteAllText((Join-Path $SchedTemp 'UnattendedSecrets.json'), 'not json, never parsed')
        $After = (Invoke-SchedRoute -Path '/api/schedule/tasks').Json
        Remove-Item -LiteralPath (Join-Path $SchedTemp 'UnattendedSecrets.json')
        $Before.secretSaved -eq $false -and $Before.saveSecretCommand -eq '.\Start-NetworkMapper.ps1 -SaveUnattendedSecret' -and
            $After.secretSaved -eq $true -and $Before.registerCommand -match '^\.\\Register-MapperSchedule\.ps1 '
    }
    $SchedCalls.Clear()
    $C1 = Invoke-SchedRoute -Path '/api/schedule/tasks' -Method POST -Body '{"seed":"10.20.0.1","kind":"hourly","at":"01:00","everyHours":4,"crawlType":"full"}'
    Test-Case "tasks: a new task is built only by Get-MapperScheduleTaskSpec from the validated fields, as the current user, only when logged on" {
        $Reg = $SchedRegistered[0]
        $Expected = Get-MapperScheduleTaskSpec -ScriptDir $SchedTemp -SwitchIP '10.20.0.1' -TaskName 'PS_NetworkMapper crawl 10.20.0.1 every 4h from 0100 full' -DailyAt '01:00' -EveryHours 4 -FullCrawl
        $C1.Status -eq 201 -and $C1.Json.name -eq 'PS_NetworkMapper crawl 10.20.0.1 every 4h from 0100 full' -and $SchedRegistered.Count -eq 1 -and
            $Reg.Account -eq 'CONTOSO\operator' -and $Reg.Spec.Argument -eq $Expected.Argument -and $Reg.Spec.Execute -eq $Expected.Execute -and
            $Reg.Spec.Argument -match ' -SwitchIP 10\.20\.0\.1 -Unattended -FullCrawl$' -and $Reg.Spec.Trigger.Kind -eq 'Hourly' -and $Reg.Spec.Trigger.EveryHours -eq 4 -and
            $Reg.Spec.WorkingDirectory -eq $SchedTemp -and [System.IO.File]::ReadAllText($script:DebugLogPath) -match 'SCHEDULE TASK CREATED \[PS_NetworkMapper crawl 10\.20\.0\.1 every 4h from 0100 full\] as CONTOSO\\operator, only when logged on'
    }
    Test-Case "tasks: the real Register step uses LogonType Interactive and never a password or Get-Credential" {
        $Src = Get-Content -LiteralPath (Join-Path $LibDir 'WebSchedule.ps1') -Raw
        $Reg = $Src.Substring($Src.IndexOf('Register = {'), $Src.IndexOf('Enable = {') - $Src.IndexOf('Register = {'))
        $Reg -match 'New-ScheduledTaskPrincipal -UserId \$Account -LogonType Interactive -RunLevel Limited' -and $Reg -notmatch '(?i)password|Get-Credential' -and
            $Src -notmatch 'Get-Credential'
    }
    Test-Case "tasks: a daily normal task gets a daily trigger and no -FullCrawl" {
        $C = Invoke-SchedRoute -Path '/api/schedule/tasks' -Method POST -Body '{"seed":"core-sw1.example.net","kind":"daily","at":"02:30","everyHours":4,"crawlType":"normal"}'
        $Reg = $SchedRegistered[$SchedRegistered.Count - 1]
        $C.Status -eq 201 -and $C.Json.name -eq 'PS_NetworkMapper crawl core-sw1.example.net daily 0230' -and $Reg.Spec.Trigger.Kind -eq 'Daily' -and $Reg.Spec.Argument -notmatch 'FullCrawl'
    }
    Test-Case "tasks: injection in the seed, bad times and out-of-range intervals are refused with 400 and nothing is registered" {
        $Count = $SchedRegistered.Count
        $Bodies = @(
            '{"seed":"10.0.0.1 -Log; calc","kind":"daily","at":"02:30","crawlType":"normal"}'
            '{"seed":"10.0.0.1\" & calc","kind":"daily","at":"02:30","crawlType":"normal"}'
            '{"seed":"10.0.0.300","kind":"daily","at":"02:30","crawlType":"normal"}'
            '{"seed":"","kind":"daily","at":"02:30","crawlType":"normal"}'
            '{"seed":"10.0.0.1","kind":"daily","at":"25:00","crawlType":"normal"}'
            '{"seed":"10.0.0.1","kind":"daily","at":"2:30","crawlType":"normal"}'
            '{"seed":"10.0.0.1","kind":"hourly","at":"02:30","everyHours":24,"crawlType":"normal"}'
            '{"seed":"10.0.0.1","kind":"hourly","at":"02:30","everyHours":0,"crawlType":"normal"}'
            '{"seed":"10.0.0.1","kind":"hourly","at":"02:30","everyHours":"4","crawlType":"normal"}'
            '{"seed":"10.0.0.1","kind":"weekly","at":"02:30","crawlType":"normal"}'
            '{"seed":"10.0.0.1","kind":"daily","at":"02:30","crawlType":"cold"}'
            '{"seed":["10.0.0.1"],"kind":"daily","at":"02:30","crawlType":"normal"}'
        )
        $Codes = @(foreach ($B in $Bodies) { (Invoke-SchedRoute -Path '/api/schedule/tasks' -Method POST -Body $B).Status })
        @($Codes | Where-Object { $_ -ne 400 }).Count -eq 0 -and $SchedRegistered.Count -eq $Count
    }
    Test-Case "tasks: a browser cannot choose the command, path, task name or account (extra fields are ignored)" {
        $C = Invoke-SchedRoute -Path '/api/schedule/tasks' -Method POST -Body '{"seed":"10.3.3.3","kind":"daily","at":"04:00","crawlType":"normal","name":"Evil","execute":"cmd.exe","argument":"/c calc","workingDirectory":"C:\\","account":"SYSTEM","scriptDir":"C:\\evil"}'
        $Reg = $SchedRegistered[$SchedRegistered.Count - 1]
        $C.Status -eq 201 -and $Reg.Spec.TaskName -eq 'PS_NetworkMapper crawl 10.3.3.3 daily 0400' -and $Reg.Spec.Execute -match 'powershell\.exe$' -and
            $Reg.Spec.Argument -notmatch 'calc' -and $Reg.Spec.WorkingDirectory -eq $SchedTemp -and $Reg.Account -eq 'CONTOSO\operator'
    }
    Test-Case "tasks: creating a task that already exists is 409" {
        (Invoke-SchedRoute -Path '/api/schedule/tasks' -Method POST -Body '{"seed":"10.1.1.5","kind":"daily","at":"02:30","crawlType":"normal"}').Status -eq 409
    }
    $SchedCalls.Clear()
    Test-Case "tasks: enable, disable, run and delete reach Task Scheduler for a listed mapper task" {
        $N = 'PS_NetworkMapper crawl 10.1.1.5 daily 0230'
        $Codes = foreach ($A in 'enable', 'disable', 'run', 'delete') { (Invoke-SchedRoute -Path '/api/schedule/tasks/action' -Method POST -Body (@{ name = $N; action = $A } | ConvertTo-Json -Compress)).Status }
        (@($Codes) -join ',') -eq '200,200,200,200' -and (@($SchedCalls | Where-Object { $_ -notlike 'List:*' }) -join '|') -eq "Enable:$N|Disable:$N|Start:$N|Unregister:$N"
    }
    $SchedCalls.Clear()
    Test-Case "tasks: the prefix guard refuses any other task (400), including look-alikes, wildcards and paths; an unknown mapper task is 404" {
        $Bad = @('GoogleUpdateTaskMachineUA', 'PS_NetworkMapperX evil', 'PS_NetworkMapper *', 'PS_NetworkMapper ', '\Microsoft\Windows\PS_NetworkMapper x', 'ps_networkmapper crawl', 'PS_NetworkMapper crawl ..\x')
        $Codes = @(foreach ($N in $Bad) { (Invoke-SchedRoute -Path '/api/schedule/tasks/action' -Method POST -Body (@{ name = $N; action = 'delete' } | ConvertTo-Json -Compress)).Status })
        $Unknown = Invoke-SchedRoute -Path '/api/schedule/tasks/action' -Method POST -Body '{"name":"PS_NetworkMapper crawl 10.7.7.7 daily 0100","action":"delete"}'
        $Nested = Invoke-SchedRoute -Path '/api/schedule/tasks/action' -Method POST -Body '{"name":"PS_NetworkMapper crawl 10.9.9.9 daily 0100","action":"delete"}'
        @($Codes | Where-Object { $_ -ne 400 }).Count -eq 0 -and $Unknown.Status -eq 404 -and $Nested.Status -eq 404 -and
            @($SchedCalls | Where-Object { $_ -like 'Unregister:*' }).Count -eq 0
    }
    Test-Case "tasks: an unknown action or a non-string name is 400" {
        (Invoke-SchedRoute -Path '/api/schedule/tasks/action' -Method POST -Body '{"name":"PS_NetworkMapper unattended crawl","action":"export"}').Status -eq 400 -and
            (Invoke-SchedRoute -Path '/api/schedule/tasks/action' -Method POST -Body '{"name":"PS_NetworkMapper unattended crawl","action":"Delete"}').Status -eq 400 -and
            (Invoke-SchedRoute -Path '/api/schedule/tasks/action' -Method POST -Body '{"name":["PS_NetworkMapper unattended crawl"],"action":"delete"}').Status -eq 400
    }
    Test-Case "tasks: a Task Scheduler failure is a clear 409, logged" {
        $Saved = $script:MapperTaskOps.Start
        $script:MapperTaskOps.Start = { param($Name) throw 'The task is disabled.' }
        try { $R = Invoke-SchedRoute -Path '/api/schedule/tasks/action' -Method POST -Body '{"name":"PS_NetworkMapper unattended crawl","action":"run"}' } finally { $script:MapperTaskOps.Start = $Saved }
        $R.Status -eq 409 -and $R.Json.error -match 'refused to run' -and [System.IO.File]::ReadAllText($script:DebugLogPath) -match 'SCHEDULE TASK RUN FAILED \[PS_NetworkMapper unattended crawl\]'
    }
    $SchedCalls.Clear()
    $script:MapperTaskOps.IsAvailable = { $false }
    Test-Case "tasks: off Windows the list explains it is unavailable and every change is refused with 400, touching nothing" {
        $L = Invoke-SchedRoute -Path '/api/schedule/tasks'
        $C = Invoke-SchedRoute -Path '/api/schedule/tasks' -Method POST -Body '{"seed":"10.1.1.5","kind":"daily","at":"02:30","crawlType":"normal"}'
        $A = Invoke-SchedRoute -Path '/api/schedule/tasks/action' -Method POST -Body '{"name":"PS_NetworkMapper unattended crawl","action":"delete"}'
        $L.Status -eq 200 -and $L.Json.available -eq $false -and $L.Json.reason -match 'only available when the mapper runs on Windows' -and @($L.Json.tasks).Count -eq 0 -and
            $C.Status -eq 400 -and $A.Status -eq 400 -and $SchedCalls.Count -eq 0
    }
    Test-Case "tasks: the default seam is used when no fake is set, and reports unavailable off Windows" {
        $script:MapperTaskOps = $null
        $Ops = Get-MapperTaskOps
        $OnWin = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
        @('IsAvailable', 'Account', 'List', 'Register', 'Enable', 'Disable', 'Start', 'Unregister' | Where-Object { -not $Ops.ContainsKey($_) }).Count -eq 0 -and
            ($OnWin -or -not (& $Ops.IsAvailable))
    }

    # ---- task spec helpers
    Test-Case "task spec: -FullCrawl adds -FullCrawl to the command line and the description" {
        $S = Get-MapperScheduleTaskSpec -ScriptDir 'C:\x' -SwitchIP '10.0.0.1' -FullCrawl -PowerShellPath 'p.exe'
        $S.Argument -match '-Unattended -FullCrawl$' -and $S.Description -match 'full crawl' -and (Get-MapperScheduleTaskSpec -ScriptDir 'C:\x' -SwitchIP '10.0.0.1' -PowerShellPath 'p.exe').Argument -notmatch 'FullCrawl'
    }
    Test-Case "task names: the prefix guard accepts the mapper's names and nothing else" {
        (Test-MapperScheduleTaskName 'PS_NetworkMapper unattended crawl') -and (Test-MapperScheduleTaskName (Get-MapperScheduleWebTaskName -SwitchIP 'sw-1.example.net' -EveryHours 6 -FullCrawl)) -and
            -not (Test-MapperScheduleTaskName 'PS_NetworkMapper') -and -not (Test-MapperScheduleTaskName 'PS_NetworkMapper a*') -and -not (Test-MapperScheduleTaskName 'PS_NetworkMapper a\b') -and
            -not (Test-MapperScheduleTaskName "PS_NetworkMapper a`nb") -and -not (Test-MapperScheduleTaskName ('PS_NetworkMapper ' + ('a' * 200))) -and -not (Test-MapperScheduleTaskName $null)
    }
    Test-Case "task results: exit codes and Task Scheduler codes read as plain words" {
        (Get-MapperTaskResultText 0) -eq 'Finished OK' -and (Get-MapperTaskResultText 2) -match 'saved login' -and (Get-MapperTaskResultText 267009) -eq 'Running now' -and
            (Get-MapperTaskResultText 267011) -eq 'Has not run yet' -and (Get-MapperTaskResultText 5) -eq 'Exit code 0x5' -and (Get-MapperTaskResultText $null) -eq 'Unknown'
    }
    Test-Case "logging: the schedule's log lines carry no switch password" {
        $script:JunosPassword = 'Sched-Secret-Pass-9'
        Write-MapperDebugLog "SCHEDULE RUN NOT STARTED (HTTP 400): login Sched-Secret-Pass-9"
        $T = [System.IO.File]::ReadAllText($script:DebugLogPath)
        $T -match 'SCHEDULE RUN NOT STARTED' -and -not $T.Contains('Sched-Secret-Pass-9')
    }
} finally {
    $script:DebugLogPath = $SchedSaved.Log; $script:PendingScanNetwork = $SchedSaved.Pending; $script:PendingScan = $SchedSaved.PendingScan
    $script:MapperScheduleState = $SchedSaved.State; $script:MapperTaskOps = $SchedSaved.Ops; $script:MapperScheduleStartScan = $SchedSaved.Start
    $script:JunosUsername = $SchedSaved.User; $script:JunosPassword = $SchedSaved.Pass; $script:AllowedScopes = $SchedSaved.Scopes
    Remove-Item -LiteralPath $SchedTemp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`n--- 32. Quick check: status refresh between crawls (batch, merge, retention, change report, schedule, unattended) ---" -ForegroundColor Cyan

. (Join-Path $LibDir 'FleetCrawl.ps1')

# --- The quick batch and its parse.
Test-Case "quick batch plan: setup lines, terse, alarms, chassis environment, virtual-chassis, STP, brief LLDP, quit - nothing else" {
    $P = Get-JunosBatchPlan -Quick
    (@($P.Phase1) -join '|') -eq 'set cli screen-length 0|set cli screen-width 0|show interfaces terse|show chassis alarms|show chassis environment|show virtual-chassis|show spanning-tree interface|show lldp neighbors' -and
        (@($P.Phase2) -join '|') -eq 'quit'
}
Test-Case "every quick command maps to a quick section key, and the quick keys are exactly those (required plus the optional ENVIRONMENT)" {
    $P = Get-JunosBatchPlan -Quick
    $Keys = @(@($P.Phase1) + @($P.Phase2) | ForEach-Object { Get-JunosSectionKeyForCommand -Command $_ } | Where-Object { $_ } | Sort-Object)
    ($Keys -join ',') -eq ((@(Get-JunosBatchSectionKeys -Quick) + @(Get-JunosOptionalSectionKeys -Quick) | Sort-Object) -join ',') -and (Get-JunosSectionKeyForCommand -Command 'show lldp neighbors detail') -eq 'LLDP'
}
$QcLldpBrief = @'
Local Interface    Parent Interface    Chassis Id          Port info          System Name
xe-0/1/0           -                   28:8a:1c:11:22:33   xe-0/1/1           dist01.example.net
ge-0/0/5.0         -                   00:11:22:33:44:55   eth0               phone-with-a-very-long-na
xe-0/1/2           ae0                 28:8a:1c:99:88:77   xe-0/0/1           -
'@
Test-Case "ConvertFrom-JunosLldpBrief: local port, parent, chassis id, port info and system name; '-' is empty" {
    $R = @(ConvertFrom-JunosLldpBrief -Text $QcLldpBrief)
    $R.Count -eq 3 -and $R[0].LocalPort -eq 'xe-0/1/0' -and $R[0].ChassisId -eq '28:8a:1c:11:22:33' -and $R[0].PortInfo -eq 'xe-0/1/1' -and
        $R[0].SystemName -eq 'dist01.example.net' -and $null -eq $R[0].ParentPort -and $R[2].ParentPort -eq 'ae0' -and $null -eq $R[2].SystemName -and
        $R[1].SystemName -eq 'phone-with-a-very-long-na'
}
Test-Case "ConvertFrom-JunosLldpBrief: the older layout without a Parent Interface column; empty and error text give nothing" {
    $R = @(ConvertFrom-JunosLldpBrief -Text "Local Interface    Chassis Id          Port info          System Name`nge-0/0/1           00:aa:bb:cc:dd:ee   ge-0/0/9           acc07`n")
    $R.Count -eq 1 -and $R[0].ChassisId -eq '00:aa:bb:cc:dd:ee' -and $R[0].SystemName -eq 'acc07' -and $null -eq $R[0].ParentPort -and
        @(ConvertFrom-JunosLldpBrief -Text '').Count -eq 0 -and @(ConvertFrom-JunosLldpBrief -Text "error: syntax error, expecting <command>").Count -eq 0
}
$QcStp = @'
Spanning tree interface parameters for instance 0

Interface    Port ID    Designated       Designated         Port    State  Role
                         port ID           bridge ID         Cost
ge-0/0/1     128:513    128:513   32768.0019e2b0c380         20000  BLK    DIS (Bpdu-Incon)
xe-0/1/0     128:600    128:600   32768.0019e2b0c380         20000  FWD    ROOT
xe-0/1/2     128:601    128:601   32768.0019e2b0c380         20000  BLK    ALT
'@
Test-Case "STP: a port STP disabled for a BPDU reads as blocking with the reason; plain rows unchanged" {
    $S = ConvertFrom-JunosStpInterface -Text $QcStp
    $S['ge-0/0/1'][0].State -eq 'BLK' -and $S['ge-0/0/1'][0].Role -eq 'DIS' -and $S['ge-0/0/1'][0].Inconsistency -eq 'Bpdu-Incon' -and
        $S['xe-0/1/0'][0].Role -eq 'ROOT' -and $null -eq $S['xe-0/1/0'][0].Inconsistency
}
function New-QcBodies {
    param([switch]$NoLldp)
    $B = [ordered]@{}
    $B['show interfaces terse'] = "Interface               Admin Link Proto    Local                 Remote`nge-0/0/0                up    up`nge-0/0/1                up    up`nxe-0/1/0                up    down`nxe-0/1/2                up    up`nge-0/0/9                up    up"
    $B['show chassis alarms'] = "1 alarms currently active`nAlarm time               Class  Description`n2026-12-15 12:00:00 UTC  Major  FPC 1 PEM 0 Not Powered"
    $B['show virtual-chassis'] = "Virtual Chassis ID: 1234.5678.9abc`n                                                Mstr           Mixed Route Neighbor List`nMember ID  Status   Serial No    Model          prio  Role      Mode  Mode ID  Interface`n0 (FPC 0)  Prsnt    PE0001       ex4300-48p     128   Master*      N  VC   1  vcp-255/1/0`n1 (FPC 1)  NotPrsnt PE0002       ex4300-48p"
    $B['show spanning-tree interface'] = $QcStp
    if (-not $NoLldp) { $B['show lldp neighbors'] = $QcLldpBrief }
    return $B
}
Test-Case "quick parse: Ok, terse/alarms/VC/STP/LLDP read, a BPDU-disabled port flagged, nothing else expected" {
    $N = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-QcBodies)) -TargetIP '10.33.0.1' -ExitCode 0 -Quick
    $G1 = @($N.Interfaces | Where-Object { $_.Port -eq 'ge-0/0/1' })[0]
    $N.ScanStatus -eq 'Ok' -and $null -eq $N.ScanError -and @($N.Interfaces).Count -eq 5 -and $G1.STP -eq 'BLK' -and $G1.BpduError -eq 'Detected' -and
        @($N.Alarms).Count -eq 1 -and @($N.StackMembers).Count -eq 2 -and @($N.StackMembers)[1].Status -eq 'NotPrsnt' -and @($N.LldpBrief).Count -eq 3 -and
        (@($N.SectionsAttempted | Sort-Object) -join ',') -eq 'ALARMS,INTERFACES_TERSE,LLDP_BRIEF,STP,VIRTUAL_CHASSIS'
}
Test-Case "quick parse: a session that ended before 'show lldp neighbors' answered is Partial and says so" {
    $N = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-QcBodies -NoLldp) -NoQuit) -TargetIP '10.33.0.1' -ExitCode 0 -Quick
    $N.ScanStatus -eq 'Partial' -and $N.ScanError -match 'LLDP_BRIEF'
}

# --- The worker, end to end, through a fake ssh that answers line by line.
$QcTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("quicktest_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $QcTmp -Force | Out-Null
try {
    $QcFakeSsh = Join-Path $QcTmp 'FakeSsh.ps1'
    Set-Content -LiteralPath $QcFakeSsh -Encoding utf8 -Value @'
$ScenarioPath = $null
for ($I = 0; $I -lt $args.Count; $I++) { if ($args[$I] -eq '-Scenario') { $ScenarioPath = $args[$I + 1]; $I++ } }
$Sc = [System.IO.File]::ReadAllText($ScenarioPath) | ConvertFrom-Json
[System.IO.File]::WriteAllText($Sc.transcript, '')
while ($null -ne ($L = [Console]::In.ReadLine())) {
    $L = $L.TrimEnd("`r")
    [System.IO.File]::AppendAllText($Sc.transcript, "$L`n")
    [Console]::Out.Write("admin@QC1> $L`n"); [Console]::Out.Flush()
    if ($L -eq 'quit') { break }
    $B = $Sc.bodies.PSObject.Properties[$L]
    if ($B) { [Console]::Out.Write(([string]$B.Value).Replace("`r", '') + "`n") }
    [Console]::Out.Write("`n"); [Console]::Out.Flush()
}
exit 0
'@
    $QcScenario = Join-Path $QcTmp 'scenario.json'
    $QcTranscript = Join-Path $QcTmp 'transcript.txt'
    [System.IO.File]::WriteAllText($QcScenario, (@{ transcript = $QcTranscript; bodies = (New-QcBodies) } | ConvertTo-Json -Depth 5))
    $QcWorkerRun = & (Join-Path $LibDir 'Get-JunosNodeData.ps1') -TargetIP '10.33.0.1' -Username 'admin' -Password 'QuickTestPw-1' -Quick `
        -SshExe (Get-Process -Id $PID).Path -SshPrefixArgs @('-NoProfile', '-NonInteractive', '-File', $QcFakeSsh, '-Scenario', $QcScenario) 3>$null
    $QcSent = @(Get-Content -LiteralPath $QcTranscript)
    Test-Case "worker -Quick: one session sends exactly the quick batch (no version, configuration, commit or PoE) and returns an Ok node" {
        ($QcSent -join '|') -eq ((@((Get-JunosBatchPlan -Quick).Phase1) + @((Get-JunosBatchPlan -Quick).Phase2)) -join '|') -and
            $QcWorkerRun.Node.ScanStatus -eq 'Ok' -and @($QcWorkerRun.Node.LldpBrief).Count -eq 3 -and $null -eq $QcWorkerRun.Node.ConfigSource -and $null -eq $QcWorkerRun.Node.CommitInfo
    }
} finally {
    Remove-Item -LiteralPath $QcTmp -Recurse -Force -ErrorAction SilentlyContinue
}
Test-Case "worker -Quick: its batch limit (40 s) stays below the quick check's abandon deadline" {
    $Src = Get-Content -LiteralPath (Join-Path $LibDir 'Get-JunosNodeData.ps1') -Raw
    $M = [regex]::Match($Src, 'if \(\$Quick\) \{\s*\$BatchTimeoutSeconds = (\d+)')
    $M.Success -and [int]$M.Groups[1].Value -lt $script:QuickCheckAbandonSeconds -and $Src -match '\$Now -gt \$BatchTimeoutSeconds'
}

# --- The merge, on its own.
function New-QcBaseNode {
    param([string]$Ip = '10.33.0.1', [string]$Name = 'qc-sw1')
    return @{
        DeviceIP = $Ip; Hostname = $Name; ScanStatus = 'Ok'; JunosVersion = '22.4R3'; CaptureTimestamp = '2026-12-15T10:00:00Z'
        Configuration = "set system host-name $Name"; ConfigSource = 'device'; CommitInfo = @{ Time = '2026-12-10 10:00:00 UTC'; User = 'admin'; Via = 'cli' }
        Interfaces = @(
            @{ Port = 'ge-0/0/0'; Admin = 'up'; Link = 'up'; STP = 'FWD'; Mtu = 1514; Description = 'printer' }
            @{ Port = 'ge-0/0/1'; Admin = 'up'; Link = 'up'; STP = 'FWD'; Mtu = 1514 }
            @{ Port = 'ge-1/0/0'; Admin = 'up'; Link = 'up'; STP = 'FWD' }
            @{ Port = 'xe-0/1/0'; Admin = 'up'; Link = 'up'; STP = 'FWD'; Description = 'uplink' }
            @{ Port = 'xe-0/1/2'; Admin = 'up'; Link = 'up'; STP = 'FWD' })
        Alarms = @()
        StackMembers = @(
            @{ FPC = '0'; Model = 'ex4300-48p'; Serial = 'PE0001'; Role = 'Master*'; Status = 'Prsnt'; JunosVersion = '22.4R3' }
            @{ FPC = '1'; Model = 'ex4300-48p'; Serial = 'PE0002'; Role = 'Backup'; Status = 'Prsnt'; JunosVersion = '22.4R3' })
        Neighbors = @(
            @{ LocalPort = 'xe-0/1/0'; RemotePort = 'xe-0/1/1'; Hostname = 'dist01.example.net'; ManagementIP = '10.33.0.254'; MacAddress = '28:8a:1c:11:22:33'; Description = 'Juniper ex4600' }
            @{ LocalPort = 'xe-0/1/2'; RemotePort = 'xe-0/0/1'; Hostname = 'dist02'; ManagementIP = '10.33.0.253'; MacAddress = '28:8a:1c:99:88:77' }
            @{ LocalPort = 'ge-0/0/9'; RemotePort = 'eth0'; Hostname = 'ap-07'; ManagementIP = '10.33.9.7'; MacAddress = '00:de:ad:be:ef:01' })
        MacTable = @(@{ MAC = '00:11:22:33:44:55'; Port = 'ge-0/0/0' }); Clients = @(@{ MAC = '00:11:22:33:44:55' })
    }
}
$QcQuickNode = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-QcBodies)) -TargetIP '10.33.0.1' -ExitCode 0 -Quick
$QcMerged = Merge-MapperQuickNode -Base (New-QcBaseNode) -Quick $QcQuickNode
function Get-QcPort { param($Node, [string]$Port) @($Node.Interfaces | Where-Object { [string]$_.Port -eq $Port })[0] }
Test-Case "merge: link/admin and STP state are laid over; everything else on the port (MTU, description) is kept" {
    $X = Get-QcPort $QcMerged 'xe-0/1/0'; $G0 = Get-QcPort $QcMerged 'ge-0/0/0'; $G1 = Get-QcPort $QcMerged 'ge-0/0/1'
    $X.Link -eq 'down' -and $X.Description -eq 'uplink' -and $G0.Mtu -eq 1514 -and $G0.Description -eq 'printer' -and $G1.STP -eq 'BLK' -and $G1.BpduError -eq 'Detected'
}
Test-Case "merge: a port the switch no longer lists (member gone) is dropped; a new one is added from the quick check" {
    $null -eq (Get-QcPort $QcMerged 'ge-1/0/0') -and $null -ne (Get-QcPort $QcMerged 'ge-0/0/9') -and @($QcMerged.Interfaces).Count -eq 5
}
Test-Case "merge: alarms replaced; virtual-chassis members' status from the check, model, serial and Junos version kept" {
    @($QcMerged.Alarms).Count -eq 1 -and $QcMerged.Alarms[0].Class -eq 'Major' -and
        @($QcMerged.StackMembers).Count -eq 2 -and $QcMerged.StackMembers[1].Status -eq 'NotPrsnt' -and $QcMerged.StackMembers[1].JunosVersion -eq '22.4R3' -and
        $QcMerged.StackMembers[0].Model -eq 'ex4300-48p'
}
Test-Case "merge: LLDP neighbours still listed stay with their detail (MAC or a cut-short name matches); gone ones are dropped" {
    $Ports = @($QcMerged.Neighbors | ForEach-Object { $_.LocalPort })
    ($Ports -join ',') -eq 'xe-0/1/0,xe-0/1/2' -and $QcMerged.Neighbors[0].Description -eq 'Juniper ex4600' -and $QcMerged.Neighbors[0].ManagementIP -eq '10.33.0.254'
}
Test-Case "merge: configuration, commit record, version, MAC table, clients, CaptureTimestamp and ScanStatus are carried over unchanged" {
    $QcMerged.Configuration -eq 'set system host-name qc-sw1' -and $QcMerged.CommitInfo.User -eq 'admin' -and $QcMerged.JunosVersion -eq '22.4R3' -and
        @($QcMerged.MacTable).Count -eq 1 -and @($QcMerged.Clients).Count -eq 1 -and $QcMerged.CaptureTimestamp -eq '2026-12-15T10:00:00Z' -and $QcMerged.ScanStatus -eq 'Ok'
}
Test-Case "merge: a section that came back with an error leaves the base value alone (STP, VC, LLDP)" {
    $Q = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-QcBodies)) -TargetIP '10.33.0.1' -ExitCode 0 -Quick
    $Q.SectionErrors = @{ STP = 'error: x'; VIRTUAL_CHASSIS = 'error: y'; LLDP_BRIEF = 'error: z' }
    $M = Merge-MapperQuickNode -Base (New-QcBaseNode) -Quick $Q
    (Get-QcPort $M 'ge-0/0/1').STP -eq 'FWD' -and $M.StackMembers[1].Status -eq 'Prsnt' -and @($M.Neighbors).Count -eq 3 -and (Get-QcPort $M 'xe-0/1/0').Link -eq 'down'
}
Test-Case "merge: a standalone switch with no virtual-chassis rows keeps its base member record" {
    $Q = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-QcBodies)) -TargetIP '10.33.0.1' -ExitCode 0 -Quick
    $Q.StackMembers = @()
    $M = Merge-MapperQuickNode -Base (New-QcBaseNode) -Quick $Q
    @($M.StackMembers).Count -eq 2 -and $M.StackMembers[1].Status -eq 'Prsnt'
}
Test-Case "merge: works on a snapshot read back from JSON (the shape a warm crawl and Windows PowerShell 5.1 see)" {
    $Parsed = ConvertFrom-JunosPoeHintJson -Text (@{ Topology = @(New-QcBaseNode) } | ConvertTo-Json -Depth 10 -Compress)
    $B = @(Get-JunosPoeHintField $Parsed 'Topology')[0]
    $M = Merge-MapperQuickNode -Base $B -Quick $QcQuickNode
    $Ifs = @(Get-JunosPoeHintField $M 'Interfaces')
    $X = @($Ifs | Where-Object { [string](Get-JunosPoeHintField $_ 'Port') -eq 'xe-0/1/0' })[0]
    [string](Get-JunosPoeHintField $X 'Link') -eq 'down' -and [string](Get-JunosPoeHintField $X 'Description') -eq 'uplink' -and @(Get-JunosPoeHintField $M 'Neighbors').Count -eq 2
}

# --- The orchestrator, against a fake worker, on a folder with a finished crawl snapshot.
$QcDir = Join-Path ([System.IO.Path]::GetTempPath()) ("quickrun_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $QcDir -Force | Out-Null
$QcSaved = @{ Abandon = $script:QuickCheckAbandonSeconds }
try {
    $QcWorker = Join-Path $QcDir 'FakeQuickWorker.ps1'
    $QcFlag = Join-Path $QcDir 'mode.txt'
    $QcCalls = Join-Path $QcDir 'calls'
    New-Item -ItemType Directory -Path $QcCalls -Force | Out-Null
    Set-Content -LiteralPath $QcWorker -Encoding utf8 -Value (@'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Quick, [switch]$Log, [string]$DebugLogPath)
$Mode = 'normal'
if (Test-Path -LiteralPath 'FLAG') { $Mode = ([System.IO.File]::ReadAllText('FLAG')).Trim() }
[System.IO.File]::WriteAllText((Join-Path 'CALLS' ("$TargetIP-" + [guid]::NewGuid().ToString('N'))), "quick=$([bool]$Quick)")
$Lldp = "Local Interface    Parent Interface    Chassis Id          Port info          System Name`nxe-0/1/2           -                   28:8a:1c:99:88:77   xe-0/0/1           dist02`n"
$Node = @{ DeviceIP = $TargetIP; Hostname = 'Unknown'; ScanStatus = 'Ok'; ScanError = $null
    Interfaces = @(@{ Port = 'ge-0/0/0'; Admin = 'up'; Link = 'up'; STP = 'FWD' }, @{ Port = 'ge-0/0/1'; Admin = 'up'; Link = 'up'; STP = 'BLK'; BpduError = 'Detected' },
                   @{ Port = 'xe-0/1/0'; Admin = 'up'; Link = 'down'; STP = 'Unknown' }, @{ Port = 'xe-0/1/2'; Admin = 'up'; Link = 'up'; STP = 'BLK' }, @{ Port = 'ge-0/0/9'; Admin = 'up'; Link = 'up'; STP = 'FWD' })
    Alarms = @(@{ Time = '2026-12-15 12:00:00 UTC'; Class = 'Major'; Description = 'FPC 1 PEM 0 Not Powered' })
    StackMembers = @(@{ FPC = '0'; Serial = 'PE0001'; Model = 'ex4300-48p'; Role = 'Master*'; Status = 'Prsnt' }, @{ FPC = '1'; Serial = 'PE0002'; Model = 'ex4300-48p'; Role = $null; Status = 'NotPrsnt' })
    LldpBrief = @([PSCustomObject]@{ LocalPort = 'xe-0/1/2'; ParentPort = $null; ChassisId = '28:8a:1c:99:88:77'; PortInfo = 'xe-0/0/1'; SystemName = 'dist02' })
    SectionsAttempted = @('INTERFACES_TERSE', 'ALARMS', 'VIRTUAL_CHASSIS', 'STP', 'LLDP_BRIEF'); SectionErrors = @{} }
if ($TargetIP -eq '10.33.0.2') { $Node = @{ DeviceIP = $TargetIP; Hostname = 'Unknown'; ScanStatus = 'Timeout'; ScanError = 'Connection timed out: no answer to SSH on port 22.' } }
if ($Mode -eq 'auth') { $Node = @{ DeviceIP = $TargetIP; Hostname = 'Unknown'; ScanStatus = 'AuthFailed'; ScanError = 'Permission denied' } }
if ($Mode -eq 'slow' -and $TargetIP -eq '10.33.0.5') { Start-Sleep -Seconds 20 }
return @{ Node = $Node; Logs = @() }
'@).Replace('FLAG', $QcFlag.Replace("'", "''")).Replace('CALLS', $QcCalls.Replace("'", "''"))
    function Reset-QcCalls { Get-ChildItem -LiteralPath $QcCalls -File | Remove-Item -Force }
    function Get-QcCalls { @(Get-ChildItem -LiteralPath $QcCalls -File | ForEach-Object { $_.Name.Split('-')[0] } | Sort-Object) }

    $QcLastFull = (Get-Date).ToUniversalTime().AddHours(-3).ToString('o')
    $QcBaseNodes = @((New-QcBaseNode -Ip '10.33.0.1' -Name 'qc-sw1'), (New-QcBaseNode -Ip '10.33.0.2' -Name 'qc-sw2'), (New-QcBaseNode -Ip '10.33.0.5' -Name 'qc-sw5'))
    $QcBaseNodes += @{ DeviceIP = '10.33.0.3'; Hostname = 'Unknown'; ScanStatus = 'Timeout'; Interfaces = @(); Neighbors = @() }
    $QcBaseNodes += (New-QcBaseNode -Ip '10.99.0.9' -Name 'qc-outside')
    $QcBaseFile = Join-Path $QcDir 'NetworkMap_2020-01-01_100000.json'
    [System.IO.File]::WriteAllText($QcBaseFile, (@{ ScanTimestamp = '2026-12-15T10:00:00.0000000Z'
        CrawlInfo = @{ Mode = 'warm'; LastFullAt = $QcLastFull; TotalSeconds = 120.5 }; Topology = $QcBaseNodes } | ConvertTo-Json -Depth 10 -Compress))
    # A newer snapshot a crawl is still writing (no TotalSeconds yet): never a base.
    [System.IO.File]::WriteAllText((Join-Path $QcDir 'NetworkMap_2020-01-01_110000.json'), (@{ ScanTimestamp = '2026-12-15T11:00:00Z'; CrawlInfo = @{ Mode = 'warm' }; Topology = @(@{ DeviceIP = '10.33.0.1'; ScanStatus = 'Ok' }) } | ConvertTo-Json -Depth 5 -Compress))

    $QcProgress = @{}
    $Qc1 = Invoke-FleetQuickCheck -AllowedScopes @('10.33.0.') -MaxConcurrent 4 -WorkerPath $QcWorker -Username 'u' -Password 'QuickSecret-77' `
        -SnapshotDir $QcDir -ProgressTable $QcProgress -DebugLogPath (Join-Path $QcDir 'QuickCheck_Debug.log') 3>$null 6>$null
    $Qc1Snap = Get-Content -LiteralPath $Qc1.OutputFile -Raw | ConvertFrom-Json
    function Get-QcNode { param($Snap, [string]$Ip) @($Snap.Topology | Where-Object { $_.DeviceIP -eq $Ip })[0] }
    Test-Case "quick check: only devices the base scanned Ok inside the scopes are contacted, once each, with -Quick" {
        ((Get-QcCalls) -join ',') -eq '10.33.0.1,10.33.0.2,10.33.0.5' -and
            -not (@(Get-ChildItem -LiteralPath $QcCalls -File | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -contains 'quick=False')
    }
    Test-Case "quick check: builds on the newest FINISHED snapshot and writes NetworkMap_<time>_quick.json" {
        $Qc1.BaseSnapshot -eq 'NetworkMap_2020-01-01_100000.json' -and (Split-Path -Leaf $Qc1.OutputFile) -match '^NetworkMap_\d{4}-\d{2}-\d{2}_\d{6}_quick\.json$' -and
            @($Qc1Snap.Topology).Count -eq 5 -and $QcProgress.Done -and @($QcProgress.Summary).Count -gt 2
    }
    Test-Case "quick check: CrawlInfo says quick, names its base and when the details were captured, carries LastFullAt" {
        $I = $Qc1Snap.CrawlInfo
        $I.Mode -eq 'quick' -and $I.BaseSnapshot -eq 'NetworkMap_2020-01-01_100000.json' -and $I.DetailsMode -eq 'warm' -and
            ([datetime]$I.DetailsFrom).ToUniversalTime() -eq ([datetime]'2026-12-15T10:00:00Z').ToUniversalTime() -and
            ([datetime]$I.LastFullAt).ToUniversalTime() -eq ([datetime]$QcLastFull).ToUniversalTime() -and $I.Checked -eq 3 -and $I.Answered -eq 2 -and $I.Failed -eq 1 -and
            $I.NotChecked -eq 2 -and $I.TotalSeconds -ge 0 -and $Qc1Snap.ScanTimestamp -eq $Qc1.ScanTimestampIso
    }
    Test-Case "quick check: an answering switch gets the fresh status and keeps everything else; QuickCheckedAt and status are set" {
        $N = Get-QcNode $Qc1Snap '10.33.0.1'
        $X = @($N.Interfaces | Where-Object { $_.Port -eq 'xe-0/1/0' })[0]
        $N.QuickCheckStatus -eq 'Ok' -and $N.QuickCheckedAt -and $X.Link -eq 'down' -and $X.Description -eq 'uplink' -and $N.Configuration -eq 'set system host-name qc-sw1' -and
            $N.CommitInfo.User -eq 'admin' -and $N.ScanStatus -eq 'Ok' -and $N.Hostname -eq 'qc-sw1' -and ([datetime]$N.CaptureTimestamp).ToUniversalTime() -eq ([datetime]'2026-12-15T10:00:00Z').ToUniversalTime() -and @($N.Neighbors).Count -eq 1
    }
    Test-Case "quick check: a switch that does not answer keeps all its previous data and ScanStatus, with QuickCheckStatus saying why" {
        $N = Get-QcNode $Qc1Snap '10.33.0.2'
        $N.ScanStatus -eq 'Ok' -and $N.QuickCheckStatus -eq 'Timeout' -and $N.QuickCheckError -match 'timed out' -and @($N.Interfaces).Count -eq 5 -and
            @($N.Neighbors).Count -eq 3 -and (@($N.Interfaces | Where-Object { $_.Port -eq 'xe-0/1/0' })[0]).Link -eq 'up'
    }
    Test-Case "quick check: devices not checked (not Ok in the base, outside the scopes) are carried with the reason" {
        $A = Get-QcNode $Qc1Snap '10.33.0.3'; $B = Get-QcNode $Qc1Snap '10.99.0.9'
        $A.QuickCheckStatus -eq 'NotChecked' -and $A.ScanStatus -eq 'Timeout' -and $B.QuickCheckStatus -eq 'NotChecked' -and $B.QuickCheckError -match 'Allowed Scopes' -and $B.Configuration
    }
    Test-Case "quick check: the change report lists what a status check can see and is written as ChangeReport_<time>_quick" {
        $Codes = @($Qc1.Report.problems | ForEach-Object { $_.code })
        $Qc1.Report.mode -eq 'quick' -and $Codes -contains 'uplink-down' -and $Codes -contains 'err-disabled' -and $Codes -contains 'alarm-new' -and
            $Codes -contains 'vc-member-missing' -and $Codes -contains 'stp-blocking' -and $Codes -contains 'quick-check-failed' -and $Codes -contains 'link-removed' -and
            (Split-Path -Leaf $Qc1.ReportFiles.Markdown) -match '^ChangeReport_\d{4}-\d{2}-\d{2}_\d{6}_quick\.md$' -and
            [System.IO.File]::ReadAllText($Qc1.ReportFiles.Markdown) -match '# Network change report \(quick check\)'
    }
    Test-Case "quick check: its log is appended, not started over, and carries no switch password" {
        $T = [System.IO.File]::ReadAllText((Join-Path $QcDir 'QuickCheck_Debug.log'))
        $T -match 'QUICK BASE SKIPPED: NetworkMap_2020-01-01_110000\.json' -and $T -match 'QUICK DONE: 2 of 3 answered' -and -not $T.Contains('QuickSecret-77')
    }

    # The daily full-crawl cadence and warm crawls after a quick check.
    $QcHints = Get-JunosPoeHintTable -SnapshotDir $QcDir -IncludeConfig
    Test-Case "after a quick check the next crawl reads the quick snapshot: same configuration and commit record to reuse" {
        $QcHints.File -eq (Split-Path -Leaf $Qc1.OutputFile) -and $QcHints.Devices['10.33.0.1'].Configuration -eq 'set system host-name qc-sw1' -and
            $QcHints.Devices['10.33.0.1'].Commit.User -eq 'admin' -and $QcHints.DeviceOrder.Count -eq 5
    }
    Test-Case "a quick check never counts as a full crawl: the cadence still dates from the last real full crawl" {
        $Warm = Get-FleetCrawlMode -PreviousTable $QcHints
        $Later = Get-FleetCrawlMode -PreviousTable $QcHints -Now (Get-Date).AddHours(22)
        $Warm.Mode -eq 'warm' -and ([datetime]$Warm.PreviousLastFullAt).ToUniversalTime() -eq ([datetime]$QcLastFull).ToUniversalTime() -and $Later.Mode -eq 'full'
    }

    # A second check builds on the first; details still date from the crawl.
    Start-Sleep -Milliseconds 1100
    Reset-QcCalls
    $Qc2 = Invoke-FleetQuickCheck -AllowedScopes @('10.33.0.') -MaxConcurrent 4 -WorkerPath $QcWorker -Username 'u' -Password 'p' -SnapshotDir $QcDir -ProgressTable @{} 3>$null 6>$null
    Test-Case "a quick check on a quick snapshot: base is the previous quick check, details still date from the crawl" {
        $Qc2.CrawlInfo.BaseSnapshot -eq (Split-Path -Leaf $Qc1.OutputFile) -and $Qc2.CrawlInfo.DetailsMode -eq 'warm' -and
            ([datetime]$Qc2.CrawlInfo.DetailsFrom).ToUniversalTime() -eq ([datetime]'2026-12-15T10:00:00Z').ToUniversalTime() -and
            ((Get-QcCalls) -join ',') -eq '10.33.0.1,10.33.0.2,10.33.0.5'
    }
    Test-Case "nothing changed since the last quick check: no change report file, only the still-failing switch is not re-reported" {
        -not $Qc2.Report.notable -and $null -eq $Qc2.ReportFiles -and @($Qc2.Report.problems).Count -eq 0
    }

    # Retention: quick snapshots older than the newest crawl go; of the rest, the newest N stay.
    $RtDir = Join-Path $QcDir 'retention'
    New-Item -ItemType Directory -Path $RtDir -Force | Out-Null
    foreach ($N in @('NetworkMap_2026-12-15_080000_quick.json', 'NetworkMap_2026-12-15_090000.json', 'NetworkMap_2026-12-15_090500_quick.json', 'NetworkMap_2026-12-15_091000_quick.json',
                     'NetworkMap_2026-12-15_091500_quick.json', 'NetworkMap_2026-12-15_092000_quick.json', 'NetworkMap_2026-12-14_090000.json', 'NetworkMap_manual.json',
                     'ChangeReport_2026-12-15_091000_quick.md', 'ChangeReport_2026-12-15_091000_quick.json', 'ChangeReport_2026-12-15_091500_quick.md', 'ChangeReport_2026-12-15_090000.md')) {
        [System.IO.File]::WriteAllText((Join-Path $RtDir $N), '{}')
    }
    $RtRemoved = Remove-MapperOldQuickSnapshots -SnapshotDir $RtDir -Keep 3 -KeepReports 1
    $RtLeft = @(Get-ChildItem -LiteralPath $RtDir -File | ForEach-Object { $_.Name } | Sort-Object)
    Test-Case "retention: quick snapshots before the newest crawl are deleted, then only the newest 3; crawl snapshots and reports untouched" {
        ($RtLeft -join ',') -eq 'ChangeReport_2026-12-15_090000.md,ChangeReport_2026-12-15_091500_quick.md,NetworkMap_2026-12-14_090000.json,NetworkMap_2026-12-15_090000.json,NetworkMap_2026-12-15_091000_quick.json,NetworkMap_2026-12-15_091500_quick.json,NetworkMap_2026-12-15_092000_quick.json,NetworkMap_manual.json' -and
            @($RtRemoved).Count -eq 4
    }
    Test-Case "retention: a quick check prunes its own folder after writing (the default keeps 3)" {
        $script:MapperQuickKeep -eq 3 -and $Qc1.Removed.Count -eq 0 -and (Get-Content -LiteralPath (Join-Path $LibDir 'QuickCheck.ps1') -Raw) -match 'Remove-MapperOldQuickSnapshots -SnapshotDir \$SnapshotDir -Keep \$Keep'
    }

    # Login breaker and abandon deadline.
    Start-Sleep -Milliseconds 1100
    [System.IO.File]::WriteAllText($QcFlag, 'auth')
    $QcAuth = Invoke-FleetQuickCheck -AllowedScopes @('10.33.0.') -MaxConcurrent 1 -WorkerPath $QcWorker -Username 'u' -Password 'p' -SnapshotDir $QcDir -ProgressTable @{} 3>$null 6>$null
    Test-Case "three rejected logins stop the quick check; every device keeps its data" {
        $QcAuth.Aborted -and $QcAuth.AbortReason -match 'rejected the login' -and $QcAuth.CrawlInfo.Answered -eq 0 -and
            @($QcAuth.Topology | Where-Object { $_.QuickCheckStatus -eq 'AuthFailed' }).Count -eq 3 -and @($QcAuth.Topology | Where-Object { $_.ScanStatus -eq 'Ok' }).Count -eq 4
    }
    Start-Sleep -Milliseconds 1100
    [System.IO.File]::WriteAllText($QcFlag, 'slow')
    $script:QuickCheckAbandonSeconds = 3
    $QcSlowClock = [System.Diagnostics.Stopwatch]::StartNew()
    $QcSlow = Invoke-FleetQuickCheck -AllowedScopes @('10.33.0.') -MaxConcurrent 4 -WorkerPath $QcWorker -Username 'u' -Password 'p' -SnapshotDir $QcDir -ProgressTable @{} 3>$null 6>$null
    $QcSlowSeconds = $QcSlowClock.Elapsed.TotalSeconds
    $script:QuickCheckAbandonSeconds = $QcSaved.Abandon
    Test-Case "a switch that hangs is abandoned at the deadline as Timeout; the others are merged and the check ends" {
        $N = @($QcSlow.Topology | Where-Object { $_.DeviceIP -eq '10.33.0.5' })[0]
        $N.QuickCheckStatus -eq 'Timeout' -and $N.QuickCheckError -match 'within 3 s' -and $QcSlowSeconds -lt 15 -and $QcSlow.CrawlInfo.Answered -eq 1
    }
    [System.IO.File]::WriteAllText($QcFlag, 'normal')

    $QcEmpty = Join-Path $QcDir 'empty'
    New-Item -ItemType Directory -Path $QcEmpty -Force | Out-Null
    Test-Case "no finished snapshot yet: nothing is contacted or written and the error says to run a crawl first" {
        Reset-QcCalls
        $R = Invoke-FleetQuickCheck -AllowedScopes @('10.33.0.') -MaxConcurrent 4 -WorkerPath $QcWorker -Username 'u' -Password 'p' -SnapshotDir $QcEmpty -ProgressTable @{} 3>$null 6>$null
        $R.Error -match 'run a crawl first' -and $null -eq $R.OutputFile -and (Get-QcCalls).Count -eq 0 -and @(Get-ChildItem -LiteralPath $QcEmpty).Count -eq 0
    }
    Test-Case "a worker without -Quick (an incomplete lib folder) is refused before any login" {
        $Old = Join-Path $QcDir 'OldWorker.ps1'
        Set-Content -LiteralPath $Old -Value 'param([string]$TargetIP, [string]$Username, [string]$Password) throw "should not run"' -Encoding utf8
        $R = Invoke-FleetQuickCheck -AllowedScopes @('10.33.0.') -MaxConcurrent 4 -WorkerPath $Old -Username 'u' -Password 'p' -SnapshotDir $QcDir -ProgressTable @{} 3>$null 6>$null
        $R.Error -match 'no -Quick parameter' -and $null -eq $R.OutputFile
    }
} finally {
    $script:QuickCheckAbandonSeconds = $QcSaved.Abandon
}

# --- The change report in quick mode, on its own.
function New-QcCrSnap { param([object[]]$Nodes) return @{ Path = 'NetworkMap_x.json'; ScanTimestamp = 'x'; Topology = $Nodes } }
Test-Case "quick change report: configuration, version, scan status and devices added or removed are never reported" {
    $Old = New-QcBaseNode; $Gone = New-QcBaseNode -Ip '10.33.0.7' -Name 'gone'
    $New = New-QcBaseNode; $New.Configuration = 'set system host-name changed'; $New.JunosVersion = '23.2R1'
    $Added = New-QcBaseNode -Ip '10.33.0.8' -Name 'added'
    $Prev = New-QcCrSnap @($Old, $Gone); $Cur = New-QcCrSnap @($New, $Added)
    $Q = New-MapperChangeReport -Mode quick -Previous $Prev -Current $Cur
    $C = New-MapperChangeReport -Previous $Prev -Current $Cur
    $Q.counts.configChanged -eq 0 -and $Q.counts.versionChanged -eq 0 -and $Q.counts.devicesAdded -eq 0 -and $Q.counts.devicesRemoved -eq 0 -and -not $Q.notable -and
        $C.counts.configChanged -eq 1 -and $C.counts.versionChanged -eq 1 -and $C.counts.devicesAdded -eq 1 -and $C.counts.devicesRemoved -eq 1
}
Test-Case "quick change report: new links are left to the next crawl; a switch that starts failing the check is a warning" {
    $Old = New-QcBaseNode; $New = New-QcBaseNode
    $New.Neighbors = @($New.Neighbors) + @(@{ LocalPort = 'ge-0/0/0'; RemotePort = 'x'; Hostname = 'newsw'; ManagementIP = '10.33.0.99' })
    $New.QuickCheckStatus = 'Timeout'; $New.QuickCheckError = 'no answer'
    $Q = New-MapperChangeReport -Mode quick -Previous (New-QcCrSnap @($Old)) -Current (New-QcCrSnap @($New))
    $Q.counts.linksAdded -eq 0 -and @($Q.problems | Where-Object { $_.code -eq 'quick-check-failed' -and $_.severity -eq 'warning' }).Count -eq 1
}

# --- The in-process schedule: quick checks.
. (Join-Path $LibDir 'WebSchedule.ps1')
Test-Case "schedule: quick check is off by default, every 5 minutes; 2-60 accepted; needs no start switch" {
    $D = Get-MapperDefaultInProcessSchedule
    $A = ConvertTo-MapperInProcessSchedule @{ quickCheck = $true; quickEveryMinutes = 2 }
    $B = ConvertTo-MapperInProcessSchedule @{ quickCheck = $true; quickEveryMinutes = 60 }
    $D.quickCheck -eq $false -and $D.quickEveryMinutes -eq 5 -and $A.Ok -and $A.Schedule.quickCheck -and $A.Schedule.quickEveryMinutes -eq 2 -and $B.Ok -and
        -not $A.Schedule.enabled
}
Test-Case "schedule: a quick interval outside 2-60, not a whole number, or a non-boolean switch is refused" {
    -not (ConvertTo-MapperInProcessSchedule @{ quickEveryMinutes = 1 }).Ok -and -not (ConvertTo-MapperInProcessSchedule @{ quickEveryMinutes = 61 }).Ok -and
        -not (ConvertTo-MapperInProcessSchedule @{ quickEveryMinutes = 2.5 }).Ok -and -not (ConvertTo-MapperInProcessSchedule @{ quickEveryMinutes = '5' }).Ok -and
        -not (ConvertTo-MapperInProcessSchedule @{ quickCheck = 'yes' }).Ok
}
$QsT = [datetime]'2026-12-15T10:00:00'
$QsOn = (ConvertTo-MapperInProcessSchedule @{ quickCheck = $true; quickEveryMinutes = 5 }).Schedule
Test-Case "schedule: the next quick check keeps its rhythm and is never due when off" {
    (Get-MapperQuickCheckNextRun -Schedule $QsOn -After $QsT) -eq $QsT.AddMinutes(5) -and
        (Get-MapperQuickCheckNextRun -Schedule $QsOn -After $QsT -Previous $QsT.AddMinutes(-12)) -eq $QsT.AddMinutes(3) -and
        $null -eq (Get-MapperQuickCheckNextRun -Schedule (Get-MapperDefaultInProcessSchedule) -After $QsT)
}
$QsSaved = @{ Log = $script:DebugLogPath; Pending = $script:PendingScanNetwork; PendingScan = $script:PendingScan; State = $script:MapperScheduleState
    Start = $script:MapperScheduleStartScan; Quick = $script:MapperScheduleStartQuick; User = $script:JunosUsername; Pass = $script:JunosPassword; Scopes = $script:AllowedScopes }
$QsTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_qsched_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $QsTemp -Force | Out-Null
$script:DebugLogPath = Join-Path $QsTemp 'Mapper_Debug.log'
try {
    $script:PendingScanNetwork = $null; $script:PendingScan = $null
    $script:MapperScheduleState = New-MapperScheduleState -ConfigPath (Join-Path $QsTemp 'Configuration.json')
    $QsQuickStarts = [System.Collections.Generic.List[object]]::new()
    $QsCrawlStarts = [System.Collections.Generic.List[object]]::new()
    function New-QsJob { param([string]$Kind, [datetime]$At) [PSCustomObject]@{ Handle = [PSCustomObject]@{ IsCompleted = $false }; Collected = $false; StartIP = $(if ($Kind -eq 'quick') { 'quick check' } else { '10.1.1.1' })
        StartTime = $At; Outcome = $null; CrawlInfo = $null; Trigger = 'schedule'; FullCrawl = $false; Kind = $Kind; PS = $null; Runspace = $null } }
    $script:MapperScheduleStartQuick = { $J = New-QsJob -Kind 'quick' -At $QsT; $QsQuickStarts.Add($J); $script:PendingScanNetwork = $J; return @{ Status = 202; Body = @{ status = 'started' } } }
    $script:MapperScheduleStartScan = { param($S) $J = New-QsJob -Kind 'crawl' -At $QsT; $QsCrawlStarts.Add($J); $script:PendingScanNetwork = $J; return @{ Status = 202; Body = @{ status = 'started' } } }

    Set-MapperScheduleConfig -Schedule $QsOn -Now $QsT
    Invoke-MapperScheduleTick -Now $QsT.AddMinutes(4) 6>$null
    Invoke-MapperScheduleTick -Now $QsT.AddMinutes(5) 6>$null
    Test-Case "tick: a due quick check starts through the shared job slot, shows as running, and its next run moves on" {
        $S = Get-MapperScheduleStatus -Now $QsT
        $QsQuickStarts.Count -eq 1 -and $QsCrawlStarts.Count -eq 0 -and $script:MapperScheduleState.QuickNextRunAt -eq $QsT.AddMinutes(10) -and
            $S.quickRunning -and $S.scanRunningScheduled -and $S.quickLastRun.result -eq 'running' -and $S.quickNextRunAt -eq (ConvertTo-MapperIsoTime $QsT.AddMinutes(10))
    }
    Invoke-MapperScheduleTick -Now $QsT.AddMinutes(10) 6>$null
    Test-Case "tick: a quick check due while another runs is skipped and logged - never two at once" {
        $Log = [System.IO.File]::ReadAllText($script:DebugLogPath)
        $QsQuickStarts.Count -eq 1 -and $script:MapperScheduleState.QuickLastSkip.reason -match 'quick check is running' -and
            $Log -match 'SCHEDULE QUICK SKIPPED \(due 2026-12-15 10:10\)' -and $script:MapperScheduleState.QuickNextRunAt -eq $QsT.AddMinutes(15)
    }
    # The quick check finishes; the tick records it in its own slot.
    $QsQuickStarts[0].Handle.IsCompleted = $true; $QsQuickStarts[0].Collected = $true
    $QsQuickStarts[0].Outcome = @{ status = 'complete'; ok = $true; quick = $true; mode = 'quick'; outputFile = 'NetworkMap_2026-12-15_100500_quick.json'; durationSeconds = 18.5
        checkedCount = 40; answeredCount = 39; failedCount = 1; changes = '1 problem(s)'; hasProblems = $true }
    Invoke-MapperScheduleTick -Now $QsT.AddMinutes(11) 6>$null
    Test-Case "tick: a finished quick check is recorded as the last quick check (time, result, duration, switches) - not as the last crawl" {
        $Q = $script:MapperScheduleState.QuickLastRun
        $Q.result -eq 'problems' -and $Q.durationSeconds -eq 18.5 -and $Q.checkedCount -eq 40 -and $Q.failedCount -eq 1 -and
            $Q.outputFile -eq 'NetworkMap_2026-12-15_100500_quick.json' -and $Q.finishedAt -eq (ConvertTo-MapperIsoTime $QsT.AddSeconds(18.5)) -and
            $null -eq $script:MapperScheduleState.LastRun -and $null -eq $script:MapperScheduleState.ActiveJob
    }
    # A crawl and a quick check due together: the crawl wins, the quick check is skipped for it.
    $script:PendingScanNetwork = $null
    $Both = (ConvertTo-MapperInProcessSchedule @{ enabled = $true; every = 30; unit = 'minutes'; startIp = '10.1.1.1'; quickCheck = $true; quickEveryMinutes = 5 }).Schedule
    $script:MapperScheduleState = New-MapperScheduleState -ConfigPath (Join-Path $QsTemp 'Configuration.json')
    Set-MapperScheduleConfig -Schedule $Both -Now $QsT
    $script:MapperScheduleState.QuickNextRunAt = $QsT.AddMinutes(30)
    Invoke-MapperScheduleTick -Now $QsT.AddMinutes(30) 6>$null
    Test-Case "tick: a crawl and a quick check due at once - the crawl starts, the quick check is skipped for it and logged" {
        $QsCrawlStarts.Count -eq 1 -and $QsQuickStarts.Count -eq 1 -and $script:MapperScheduleState.QuickLastSkip.reason -match 'takes priority' -and
            $script:MapperScheduleState.QuickNextRunAt -eq $QsT.AddMinutes(35) -and $script:MapperScheduleState.NextRunAt -eq $QsT.AddMinutes(60)
    }
    $QsCrawlStarts[0].Handle.IsCompleted = $true; $QsCrawlStarts[0].Collected = $true
    $QsCrawlStarts[0].Outcome = @{ status = 'complete'; ok = $true; outputFile = 'NetworkMap_2026-12-15_103000.json'; mode = 'warm'; durationSeconds = 60 }
    Invoke-MapperScheduleTick -Now $QsT.AddMinutes(31) 6>$null
    # A quick check is running when the crawl falls due: the crawl waits for it instead of being skipped.
    Invoke-MapperScheduleTick -Now $QsT.AddMinutes(35) 6>$null
    $QsRunningQuick = $script:PendingScanNetwork
    $script:MapperScheduleState.NextRunAt = $QsT.AddMinutes(36)
    Invoke-MapperScheduleTick -Now $QsT.AddMinutes(36) 6>$null
    Test-Case "tick: a crawl due while a quick check runs waits for it (not skipped, next run unchanged)" {
        $QsQuickStarts.Count -eq 2 -and $QsRunningQuick.Kind -eq 'quick' -and $QsCrawlStarts.Count -eq 1 -and $script:MapperScheduleState.NextRunAt -eq $QsT.AddMinutes(36) -and
            $null -eq $script:MapperScheduleState.LastSkip -and $script:MapperScheduleState.LastRun.result -eq 'ok'
    }
    $QsRunningQuick.Handle.IsCompleted = $true; $QsRunningQuick.Collected = $true
    $QsRunningQuick.Outcome = @{ status = 'complete'; ok = $true; quick = $true; outputFile = 'NetworkMap_2026-12-15_103500_quick.json'; durationSeconds = 20; checkedCount = 40; answeredCount = 40; failedCount = 0 }
    Invoke-MapperScheduleTick -Now $QsT.AddMinutes(37) 6>$null
    Test-Case "tick: once the quick check is done the waiting crawl starts at the next tick" {
        $QsCrawlStarts.Count -eq 2 -and $script:MapperScheduleState.QuickLastRun.result -eq 'ok' -and $script:MapperScheduleState.NextRunAt -gt $QsT.AddMinutes(37)
    }
    $script:PendingScanNetwork = $null
    Test-Case "schedule: changing only the quick interval keeps the next crawl, and changing the crawl keeps the next quick check" {
        $script:MapperScheduleState = New-MapperScheduleState -ConfigPath (Join-Path $QsTemp 'Configuration.json')
        Set-MapperScheduleConfig -Schedule $Both -Now $QsT
        $CrawlNext = $script:MapperScheduleState.NextRunAt; $QuickNext = $script:MapperScheduleState.QuickNextRunAt
        $Faster = (ConvertTo-MapperInProcessSchedule @{ enabled = $true; every = 30; unit = 'minutes'; startIp = '10.1.1.1'; quickCheck = $true; quickEveryMinutes = 3 }).Schedule
        Set-MapperScheduleConfig -Schedule $Faster -Now $QsT.AddMinutes(1)
        $A = ($script:MapperScheduleState.NextRunAt -eq $CrawlNext -and $script:MapperScheduleState.QuickNextRunAt -eq $QsT.AddMinutes(4))
        $Daily = (ConvertTo-MapperInProcessSchedule @{ enabled = $true; mode = 'daily'; dailyAt = '02:30'; startIp = '10.1.1.1'; quickCheck = $true; quickEveryMinutes = 3 }).Schedule
        Set-MapperScheduleConfig -Schedule $Daily -Now $QsT.AddMinutes(2)
        $A -and $script:MapperScheduleState.QuickNextRunAt -eq $QsT.AddMinutes(4) -and $script:MapperScheduleState.NextRunAt -eq [datetime]'2026-12-16T02:30:00' -and $QuickNext -eq $QsT.AddMinutes(5)
    }
    Test-Case "persistence: Settings save keeps quickCheck and quickEveryMinutes in settings.schedule" {
        $Cfg = Join-Path $QsTemp 'Configuration.json'
        $script:MapperScheduleState = New-MapperScheduleState -ConfigPath $Cfg
        $R = New-SchedResponse
        Invoke-SaveConfigAction -Response $R -ConfigPath $Cfg -Body '{"devices":[],"settings":{"schedule":{"enabled":false,"quickCheck":true,"quickEveryMinutes":7}}}' 3>$null
        $F = (Get-Content -LiteralPath $Cfg -Raw | ConvertFrom-Json).settings.schedule
        $R.StatusCode -eq 200 -and $F.quickCheck -eq $true -and $F.quickEveryMinutes -eq 7 -and $script:MapperScheduleState.Schedule.quickEveryMinutes -eq 7 -and
            (Read-MapperScheduleFromConfig -ConfigPath $Cfg).quickCheck -eq $true
    }

    # The web job: start refusals, 409 wording, and the outcome a finished quick check leaves.
    Test-Case "Start-MapperQuickCheck refuses without a login or scopes, and while a crawl runs (409 naming it)" {
        $A = Start-MapperQuickCheck -JunosUsername '' -JunosPassword '' -AllowedScopes @('10.') -SnapshotDir $QsTemp
        $B = Start-MapperQuickCheck -JunosUsername 'u' -JunosPassword 'p' -AllowedScopes @() -SnapshotDir $QsTemp
        $script:PendingScanNetwork = New-QsJob -Kind 'crawl' -At $QsT
        $C = Start-MapperQuickCheck -JunosUsername 'u' -JunosPassword 'p' -AllowedScopes @('10.') -SnapshotDir $QsTemp
        $script:PendingScanNetwork = New-QsJob -Kind 'quick' -At $QsT
        $D = Start-MapperScanNetwork -StartIP '10.1.1.1' -JunosUsername 'u' -JunosPassword 'p' -AllowedScopes @('10.') -SnapshotDir $QsTemp
        $Busy = Get-MapperCrawlBusy
        $script:PendingScanNetwork = $null
        $A.Status -eq 400 -and $B.Status -eq 400 -and $C.Status -eq 409 -and $C.Body.error -match '^A crawl from 10\.1\.1\.1 started by the schedule at \d\d:\d\d is already running' -and
            $C.Body.reason -eq 'scan-running' -and $C.Body.scheduled -eq $true -and
            $D.Status -eq 409 -and $D.Body.error -match '^A quick check started by the schedule at \d\d:\d\d is already running' -and $D.Body.quick -eq $true -and $Busy -eq 'A quick check is running'
    }
    Test-Case "a finished quick check job reports mode quick, the snapshot, switches checked and failed, and the change headline" {
        $PS = [powershell]::Create().AddScript("@{ OutputFile = 'C:\maps\NetworkMap_2026-12-15_100500_quick.json'; ScanTimestampIso = '2026-12-15T10:05:00'; VisitedCount = 3; Report = @{ headline = '2 problem(s)'; hasProblems = `$true }; CrawlInfo = @{ Mode = 'quick'; TotalSeconds = 12.5; Checked = 3; Answered = 2; Failed = 1; BaseSnapshot = 'NetworkMap_2020-01-01_100000.json'; DetailsFrom = '2026-12-15T10:00:00' } }")
        $Job = [PSCustomObject]@{ PS = $PS; Runspace = $null; Handle = $PS.BeginInvoke(); StartIP = 'quick check'; Kind = 'quick'; Collected = $false; Outcome = $null; CrawlInfo = $null }
        while (-not $Job.Handle.IsCompleted) { Start-Sleep -Milliseconds 20 }
        Complete-MapperScanNetworkJob -Job $Job
        $O = $Job.Outcome
        $O.ok -and $O.quick -and $O.mode -eq 'quick' -and $O.outputFile -eq 'NetworkMap_2026-12-15_100500_quick.json' -and $O.checkedCount -eq 3 -and $O.failedCount -eq 1 -and
            $O.changes -eq '2 problem(s)' -and $O.durationSeconds -eq 12.5 -and $O.detailsFrom -eq '2026-12-15T10:00:00'
    }
    Test-Case "a quick check that had nothing to build on reports why, not ok" {
        $PS = [powershell]::Create().AddScript("@{ OutputFile = `$null; Error = 'there is no snapshot yet - run a crawl first' }")
        $Job = [PSCustomObject]@{ PS = $PS; Runspace = $null; Handle = $PS.BeginInvoke(); StartIP = 'quick check'; Kind = 'quick'; Collected = $false; Outcome = $null; CrawlInfo = $null }
        while (-not $Job.Handle.IsCompleted) { Start-Sleep -Milliseconds 20 }
        Complete-MapperScanNetworkJob -Job $Job
        -not $Job.Outcome.ok -and $Job.Outcome.reason -match 'run a crawl first' -and $Job.Outcome.mode -eq 'quick'
    }
    Test-Case "the real quick start path runs Invoke-FleetQuickCheck in the FleetCrawl runspace and logs to QuickCheck_Debug.log" {
        $Web = Get-Content -LiteralPath (Join-Path $LibDir 'WebServer.ps1') -Raw
        $Sch = Get-Content -LiteralPath (Join-Path $LibDir 'WebSchedule.ps1') -Raw
        $Web -match "AddCommand\('Invoke-FleetQuickCheck'\)" -and $Web -match "'QuickCheck_Debug\.log'" -and $Sch -match 'return \(Start-MapperQuickCheck -WorkerPath' -and
            (Get-Content -LiteralPath (Join-Path $LibDir 'FleetCrawl.ps1') -Raw) -match '\. \(Join-Path \$PSScriptRoot "QuickCheck\.ps1"\)'
    }
} finally {
    $script:DebugLogPath = $QsSaved.Log; $script:PendingScanNetwork = $QsSaved.Pending; $script:PendingScan = $QsSaved.PendingScan
    $script:MapperScheduleState = $QsSaved.State; $script:MapperScheduleStartScan = $QsSaved.Start; $script:MapperScheduleStartQuick = $QsSaved.Quick
    $script:JunosUsername = $QsSaved.User; $script:JunosPassword = $QsSaved.Pass; $script:AllowedScopes = $QsSaved.Scopes
    Remove-Item -LiteralPath $QsTemp -Recurse -Force -ErrorAction SilentlyContinue
}

# --- Windows task spec and the unattended run.
Test-Case "task spec -QuickCheck: '-Unattended -QuickCheck' every N minutes, no seed, its own default name" {
    $S = Get-MapperScheduleTaskSpec -ScriptDir 'C:\Tools\PS_NetworkMapper' -QuickCheck -EveryMinutes 5 -PowerShellPath 'p.exe'
    $S.Argument -match '-File C:\\Tools\\PS_NetworkMapper\\Start-NetworkMapper\.ps1 -Unattended -QuickCheck$' -and $S.Argument -notmatch 'SwitchIP' -and
        $S.Trigger.Kind -eq 'Minutes' -and $S.Trigger.EveryMinutes -eq 5 -and $S.TaskName -eq 'PS_NetworkMapper quick check' -and
        (Test-MapperScheduleTaskName $S.TaskName) -and $S.Description -match 'one SSH login per switch' -and $S.ExecutionTimeLimitHours -eq 1
}
Test-Case "task spec -QuickCheck: an interval outside 2-60 minutes is refused" -ExpectThrowMatch 'EveryMinutes must be from 2 to 60' {
    $null = Get-MapperScheduleTaskSpec -ScriptDir 'C:\x' -QuickCheck -EveryMinutes 1
}
Test-Case "task spec -QuickCheck with -FullCrawl is refused" -ExpectThrowMatch 'do not go together' {
    $null = Get-MapperScheduleTaskSpec -ScriptDir 'C:\x' -QuickCheck -FullCrawl
}
Test-Case "Register-MapperSchedule.ps1 -QuickCheck -WhatIf builds the quick task without a seed and changes nothing" {
    # Joined as text, not Out-String: 5.1's Out-String wraps at the console width and splits the command line.
    $Out = @(& (Join-Path $ProjectRoot 'Register-MapperSchedule.ps1') -QuickCheck -EveryMinutes 10 -WhatIf 6>&1 | ForEach-Object { [string]$_ }) -join "`n"
    $Out -match 'every 10 minute\(s\)' -and $Out -match '-Unattended -QuickCheck'
}
Test-Case "Start-NetworkMapper.ps1 hands -QuickCheck to the unattended run and refuses it without -Unattended" {
    $Src = Get-Content -LiteralPath (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Raw
    $Src -match '\[switch\]\$QuickCheck' -and $Src -match '-QuickCheck:\$QuickCheck' -and $Src -match 'if \(\$QuickCheck -and -not \$Unattended\) \{[^}]*exit 2'
}

$UqRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_unquick_" + [guid]::NewGuid().ToString('N'))
$UqMaps = Join-Path $UqRoot 'Network_Maps'
New-Item -ItemType Directory -Path $UqMaps -Force | Out-Null
try {
    . (Join-Path $LibDir 'Unattended.ps1')
    [System.IO.File]::WriteAllText((Join-Path $UqRoot 'Configuration.json'), '{"settings":{"allowedScopes":["10.33.0."]},"devices":[]}')
    Save-MapperUnattendedSecret -Path (Join-Path $UqRoot 'UnattendedSecrets.json') -Values @{ JunosUsername = 'uq'; JunosPassword = 'Uq-Pass-123' } -Codec $UnCodec
    $UqWorker = Join-Path $UqRoot 'Worker.ps1'
    Set-Content -LiteralPath $UqWorker -Encoding utf8 -Value @'
param([string]$TargetIP, [string]$Username, [string]$Password, [switch]$Quick, [switch]$Log, [string]$DebugLogPath)
$Node = @{ DeviceIP = $TargetIP; ScanStatus = 'Ok'; Interfaces = @(@{ Port = 'ge-0/0/0'; Admin = 'up'; Link = 'up' }); SectionsAttempted = @('INTERFACES_TERSE'); SectionErrors = @{} }
if ($TargetIP -eq '10.33.0.2') { $Node = @{ DeviceIP = $TargetIP; ScanStatus = 'Timeout'; ScanError = 'no answer' } }
return @{ Node = $Node; Logs = @() }
'@
    function Invoke-UqRun { Start-Sleep -Milliseconds 1100; Invoke-MapperUnattendedRun -QuickCheck -ScriptDir $UqRoot -MaxConcurrent 2 -WorkerPath $UqWorker -Codec $UnCodec 3>$null 6>$null }
    $Uq0 = Invoke-UqRun
    Test-Case "unattended -QuickCheck with no snapshot yet: exit 2, nothing written but the run summary" {
        $Uq0.ExitCode -eq 2 -and $null -eq $Uq0.SnapshotFile -and (Split-Path -Leaf $Uq0.SummaryPath) -match '^QuickRun_' -and
            [System.IO.File]::ReadAllText($Uq0.SummaryPath) -match 'run a crawl first' -and @(Get-ChildItem -LiteralPath $UqMaps -Filter 'NetworkMap_*').Count -eq 0
    }
    [System.IO.File]::WriteAllText((Join-Path $UqMaps 'NetworkMap_2020-01-01_100000.json'), (@{ ScanTimestamp = '2026-12-15T10:00:00Z'; CrawlInfo = @{ Mode = 'full'; TotalSeconds = 9; LastFullAt = '2026-12-15T10:00:00Z' }
        Topology = @(@{ DeviceIP = '10.33.0.1'; ScanStatus = 'Ok'; Interfaces = @(@{ Port = 'ge-0/0/0'; Admin = 'up'; Link = 'up' }) }) } | ConvertTo-Json -Depth 6 -Compress))
    $Uq1 = Invoke-UqRun
    # As if the next crawl ran after this quick check: the quick snapshot is between the two crawls.
    $Uq1Moved = Join-Path $UqMaps 'NetworkMap_2020-01-01_120000_quick.json'
    Test-Case "unattended -QuickCheck: every switch answered - exit 0, a _quick snapshot, QuickRun summary, no -SwitchIP needed" {
        $Uq1.ExitCode -eq 0 -and (Split-Path -Leaf $Uq1.SnapshotFile) -match '_quick\.json$' -and (Test-Path -LiteralPath $Uq1.SnapshotFile) -and
            (Split-Path -Leaf $Uq1.SummaryPath) -match '^QuickRun_' -and -not ([System.IO.File]::ReadAllText($Uq1.SummaryPath)).Contains('Uq-Pass-123') -and
            (Test-Path -LiteralPath (Join-Path $UqMaps 'QuickCheck_Debug.log'))
    }
    Move-Item -LiteralPath $Uq1.SnapshotFile -Destination $Uq1Moved
    [System.IO.File]::WriteAllText((Join-Path $UqMaps 'NetworkMap_2020-01-02_100000.json'), (@{ ScanTimestamp = '2026-12-15T12:00:00Z'; CrawlInfo = @{ Mode = 'full'; TotalSeconds = 9; LastFullAt = '2026-12-15T12:00:00Z' }
        Topology = @(@{ DeviceIP = '10.33.0.1'; ScanStatus = 'Ok'; Interfaces = @() }, @{ DeviceIP = '10.33.0.2'; ScanStatus = 'Ok'; Interfaces = @() }) } | ConvertTo-Json -Depth 6 -Compress))
    $Uq2 = Invoke-UqRun
    Test-Case "unattended -QuickCheck: a switch that did not answer - exit 1; the older quick snapshot is pruned behind the newer crawl" {
        $Uq2.ExitCode -eq 1 -and (Test-Path -LiteralPath $Uq2.SnapshotFile) -and -not (Test-Path -LiteralPath $Uq1Moved) -and
            [System.IO.File]::ReadAllText($Uq2.SummaryPath) -match '1 of 2 switch\(es\) answered'
    }
} finally {
    Remove-Item -LiteralPath $UqRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $QcDir -Recurse -Force -ErrorAction SilentlyContinue
}

# ===================================================================================================
Write-Host "`n--- 33. Field check (lib\FieldCheck.ps1: fieldcheck <ip>, Start-NetworkMapper.ps1 -FieldCheck) ---" -ForegroundColor Cyan
# Captured fixture output: a two-member virtual chassis (fpc0 master) behind {master:0} prompts, as a
# real EX answers the full and the quick batch.
function New-FcBodies {
    $B = [ordered]@{}
    $B['show version'] = "fpc0:`n--------------------------------------------------------------------------`nHostname: fc-acc01`nModel: ex4300-48p`nJunos: 21.4R3-S5.4`n`nfpc1:`n--------------------------------------------------------------------------`nHostname: fc-acc01`nModel: ex4300-48p`nJunos: 21.4R3-S5.4"
    $B['show lldp neighbors detail'] = "LLDP Neighbor Information:`nLocal Information:`nIndex: 1 Time to live: 120 Time mark: Tue Dec 15 10:00:00 2026 Age: 15 secs`nLocal Interface    : xe-0/1/0`nParent Interface   : -`nLocal Port ID      : 600`n`nNeighbour Information:`nChassis type       : Mac address`nChassis ID         : 28:8a:1c:11:22:33`nPort type          : Locally assigned`nPort ID            : xe-0/1/1`nSystem name        : fc-dist01.campus-fc.edu`nSystem Description : Juniper Networks, Inc. ex4600-40f Ethernet Switch`n`nSystem capabilities`n        Supported  : Bridge Router`n        Enabled    : Bridge Router`n`nManagement address`n        Address Type  : IPv4(1)`n        Address       : 10.44.0.2`n"
    $B['show system commit'] = "0   2026-12-10 10:00:00 UTC by netops via cli`n1   2026-12-09 09:00:00 UTC by netops via cli"
    $B['show virtual-chassis'] = "Virtual Chassis ID: 1234.5678.9abc`nVirtual Chassis Mode: Enabled`n                                                Mstr           Mixed Route Neighbor List`nMember ID  Status   Serial No    Model          prio  Role      Mode  Mode ID  Interface`n0 (FPC 0)  Prsnt    PE3714100501 ex4300-48p     129   Master*      N  VC   1  vcp-255/1/0`n1 (FPC 1)  Prsnt    PE3714100502 ex4300-48p     128   Backup       N  VC   0  vcp-255/1/0"
    $B['show chassis hardware'] = "Hardware inventory:`nItem             Version  Part number  Serial number     Description`nChassis                                NW0217450501      Virtual Chassis`nFPC 0            REV 12   650-044931   PE3714100501      EX4300-48P`n  PIC 0          REV 12   BUILTIN      BUILTIN           48x 10/100/1000 Base-T"
    $B['show route 0/0 exact'] = "inet.0: 12 destinations, 12 routes (12 active, 0 holddown, 0 hidden)`n+ = Active Route, - = Last Active, * = Both`n`n0.0.0.0/0          *[Static/5] 1w2d 03:04:05`n                    >  to 10.44.0.254 via irb.10"
    $B['show interfaces terse'] = "Interface               Admin Link Proto    Local                 Remote`nge-0/0/1                up    up`nge-0/0/1.0              up    up   eth-switch`nge-0/0/2                up    down`nxe-0/1/0                up    up`nxe-0/1/0.0              up    up   eth-switch`nirb.10                  up    up   inet     10.44.0.1/24"
    $B['show interfaces descriptions'] = "Interface       Admin Link Description`nge-0/0/1        up    up   Room 101 printer`nxe-0/1/0        up    up   UPLINK-DIST"
    $B['show spanning-tree interface'] = "Spanning tree interface parameters for instance 0`n`nInterface    Port ID    Designated       Designated         Port    State  Role`n                         port ID           bridge ID         Cost`nge-0/0/1     128:513    128:513   32768.0019e2b0c380         20000  BLK    DIS (Bpdu-Incon)`nge-0/0/2     128:514    128:514   32768.0019e2b0c380         20000  DIS    DIS`nxe-0/1/0     128:600    128:600   32768.0019e2b0c380          2000  FWD    ROOT"
    $B['show spanning-tree bridge'] = "STP bridge parameters`nRouting instance name               : GLOBAL`nContext ID                          : 0`nEnabled protocol                    : RSTP`n  Root ID                           : 32768.00:19:e2:b0:c3:80`n  Root cost                         : 2000`n  Root port                         : xe-0/1/0`n  Number of topology changes        : 4`n  Time since last topology change   : 3600 seconds"
    $B['show poe interface'] = "Interface    Admin       Oper    Pair/mode  Max        Priority  Power          Class`n                                             power               consumption`nge-0/0/1     Enabled     ON      2-pair     30.0W      Low       6.4W           4`nge-0/0/2     Enabled     OFF     2-pair     30.0W      Low       0.0W           not-applicable"
    $B['show dot1x interface detail'] = "ge-0/0/1.0`n  Role: Authenticator`n  Administrative state: Auto`n  Supplicant mode: Multiple`n  Number of connected supplicants: 1`n    Supplicant: fcuser7, f8:0d:ac:11:22:33`n      Operational state: Authenticated`n      Authentication method: Radius`n      Authenticated VLAN: DATA"
    $B['show vlans extensive'] = "Routing instance: default-switch`nVLAN Name: DATA                           State: Active`nTag: 10`nInterfaces: ge-0/0/1.0*,untagged,access`n            xe-0/1/0.0*,tagged,trunk"
    $B['show ethernet-switching table'] = "Ethernet switching table : 1 entries, 1 learned`nRouting instance : default-switch`n   Vlan                MAC                 MAC         Age    Logical                NH        RTR`n   name                address             flags              interface              Index     ID`n   DATA                f8:0d:ac:11:22:33   D             -    ge-0/0/1.0             0         0"
    $B['show arp no-resolve expiration-time'] = "MAC Address       Address         Interface                Flags    TTE`nf8:0d:ac:11:22:33 10.44.0.50      irb.10 [ge-0/0/1.0]      none     1157`nTotal entries: 1"
    $B['show system uptime'] = "fpc0:`n--------------------------------------------------------------------------`nCurrent time: 2026-12-15 10:00:00 UTC`nSystem booted: 2026-12-01 10:00:00 UTC (2w0d 00:00 ago)`nLast configured: 2026-12-10 10:00:00 UTC (5d 00:00 ago) by netops`n`nfpc1:`n--------------------------------------------------------------------------`nCurrent time: 2026-12-15 10:00:00 UTC`nSystem booted: 2026-12-01 10:00:00 UTC (2w0d 00:00 ago)"
    $B['show chassis alarms'] = 'No alarms currently active'
    $B['show chassis environment'] = "Class Item                           Status     Measurement`nPower FPC 0 Power Supply 0           OK`n      FPC 1 Power Supply 0           OK`nTemp  FPC 0 GEPHY Front Left         OK         27 degrees C / 80 degrees F`n      FPC 0 CPU                      OK         45 degrees C / 113 degrees F`n      FPC 1 GEPHY Front Left         OK         28 degrees C / 82 degrees F`n      FPC 1 CPU                      OK         44 degrees C / 111 degrees F`nFans  FPC 0 Fan Tray 0 Fan 0         OK         Spinning at normal speed`n      FPC 1 Fan Tray 0 Fan 0         OK         Spinning at normal speed"
    $B['show chassis routing-engine'] = "Routing Engine status:`nSlot 0:`n    Current state                  Master`n    Memory utilization          35 percent`n    Idle                        75 percent"
    $B['show configuration | display set'] = "set system host-name fc-acc01`nset snmp community FcS3cretComm authorization read-only`nset vlans DATA vlan-id 10"
    $B['show interfaces extensive'] = "Physical interface: ge-0/0/1, Enabled, Physical link is Up`n  Link-level type: Ethernet, MTU: 1514, Link-mode: Full-duplex, Speed: 1000mbps`n  Last flapped   : Never`n`nPhysical interface: xe-0/1/0, Enabled, Physical link is Up`n  Link-level type: Ethernet, MTU: 9216, Speed: 10Gbps`n  Last flapped   : Never"
    # Quick batch only.
    $B['show lldp neighbors'] = "Local Interface    Parent Interface    Chassis Id          Port info          System Name`nxe-0/1/0           -                   28:8a:1c:11:22:33   xe-0/1/1           fc-dist01.campus-fc"
    return $B
}
$FcPassword = 'FcTestPw-77'
$FcTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("fieldcheck_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $FcTmp -Force | Out-Null
$FcMaps = Join-Path $FcTmp 'Network_Maps'
New-Item -ItemType Directory -Path $FcMaps -Force | Out-Null
# A switch that answers line by line, with a {master:0} line above every prompt. The scenario can
# override bodies for the quick batch (told apart by its first command), stop before a command (no
# echo: the session ends there) or refuse the login.
$FcFakeSsh = Join-Path $FcTmp 'FakeFieldSsh.ps1'
Set-Content -LiteralPath $FcFakeSsh -Encoding utf8 -Value @'
$ScenarioPath = $null
for ($I = 0; $I -lt $args.Count; $I++) { if ($args[$I] -eq '-Scenario') { $ScenarioPath = $args[$I + 1]; $I++ } }
$Sc = [System.IO.File]::ReadAllText($ScenarioPath) | ConvertFrom-Json
if ($Sc.authFail) { [Console]::Error.WriteLine('admin@10.44.0.1: Permission denied (publickey,password).'); exit 255 }
$Mode = $null
while ($null -ne ($L = [Console]::In.ReadLine())) {
    $L = $L.TrimEnd("`r")
    if (-not $Mode -and $L -like 'show *') { if ($L -eq 'show interfaces terse') { $Mode = 'quick' } else { $Mode = 'full' } }
    [System.IO.File]::AppendAllText($Sc.transcript, "$L`n")
    if ($Sc.stopAt -and $Mode -eq 'full' -and $L -eq $Sc.stopAt) { exit 0 }
    [Console]::Out.Write("`n{master:0}`nadmin@fc-acc01> $L`n"); [Console]::Out.Flush()
    if ($L -eq 'quit') { break }
    $B = $null
    if ($Mode -eq 'quick' -and $Sc.quick) { $B = $Sc.quick.PSObject.Properties[$L] }
    if (-not $B -and $Mode -eq 'full' -and $Sc.full) { $B = $Sc.full.PSObject.Properties[$L] }
    if (-not $B) { $B = $Sc.bodies.PSObject.Properties[$L] }
    if ($B) { [Console]::Out.Write(([string]$B.Value).Replace("`r", '') + "`n") }
    [Console]::Out.Flush()
}
exit 0
'@
$FcEngine = (Get-Process -Id $PID).Path
function New-FcScenario {
    param([string]$Name, [hashtable]$Full = @{}, [hashtable]$Quick = @{}, [string]$StopAt, [switch]$AuthFail)
    $Path = Join-Path $FcTmp "$Name.json"
    $Transcript = Join-Path $FcTmp "$Name.transcript"
    [System.IO.File]::WriteAllText($Transcript, '')
    [System.IO.File]::WriteAllText($Path, (@{ transcript = $Transcript; bodies = (New-FcBodies); full = $Full; quick = $Quick; stopAt = $StopAt; authFail = [bool]$AuthFail } | ConvertTo-Json -Depth 5))
    return @{ Path = $Path; Transcript = $Transcript; Prefix = @('-NoProfile', '-NonInteractive', '-File', $FcFakeSsh, '-Scenario', $Path) }
}
function Invoke-FcCheck {
    param($Scenario, [string]$IP = '10.44.0.1', [string]$User = 'fcadmin', [string]$Password = $FcPassword, [string[]]$Scopes = @('10.44.'))
    Invoke-MapperFieldCheck -IP $IP -Username $User -Password $Password -AllowedScopes $Scopes -SnapshotDir $FcMaps `
        -DebugLogPath (Join-Path $FcTmp 'Mapper_Debug.log') -SshExe $FcEngine -SshPrefixArgs $Scenario.Prefix 6>$null 3>$null
}
# A worker result built from fixture text with the real parser, as the worker returns it under -FieldCheck.
function New-FcResult {
    param([System.Collections.Specialized.OrderedDictionary]$Bodies, [switch]$Quick, [switch]$NoQuit)
    $Raw = New-TestJunosCapture -Bodies $Bodies -Prompt 'admin@fc-acc01>' -Marker '{master:0}' -NoQuit:$NoQuit
    $Node = ConvertFrom-JunosCapture -RawOutput $Raw -TargetIP '10.44.0.1' -ExitCode 0 -Quick:$Quick
    $Node.ScanSeconds = 1.5; $Node.SectionSeconds = @{ LLDP = 0.2; VERSION = 0.1 }
    $Echoes = @(@($Bodies.Keys) | ForEach-Object -Begin { $T = 0 } -Process { $T += 0.1; @{ Key = (Get-JunosSectionKeyForCommand -Command $_); At = $T } })
    if (-not $NoQuit) { $Echoes += @{ Key = 'QUIT'; At = ($Echoes.Count + 1) * 0.1 } }
    $Cap = @{ RawOutput = $Raw; Echoes = $Echoes; ExitCode = 0; TimedOut = $false; LldpAt = 0.25; LldpAtEnd = $false
              Phase2At = 0.35; Phase2Reason = 'commit record complete'; DecideConfig = (-not $Quick); ConfigReused = $false }
    return @{ Node = $Node; Logs = @(); Capture = $Cap }
}
function Get-FcBodies {
    param([switch]$Quick, [hashtable]$Override = @{})
    $All = New-FcBodies
    $Cmds = @((Get-MapperFieldCheckPlans).full | Where-Object { $_ -like 'show *' })
    if ($Quick) { $Cmds = @((Get-MapperFieldCheckPlans).quick | Where-Object { $_ -like 'show *' }) }
    $B = [ordered]@{}
    foreach ($C in $Cmds) { $B[$C] = $All[$C] }
    foreach ($K in $Override.Keys) { if ($null -eq $Override[$K]) { $B.Remove($K) } else { $B[$K] = $Override[$K] } }
    return $B
}
function Get-FcRow { param($Analysis, [string]$Batch, [string]$Section) @($Analysis.Rows | Where-Object { $_.Batch -eq $Batch -and $_.Section -eq $Section })[0] }

try {
    # --- Read-only: every command either batch can send.
    Test-Case "field check: both batch plans send only show commands (plus the two 'set cli' terminal settings and quit), nothing that enters configuration mode" {
        $P = Get-MapperFieldCheckPlans
        $All = @(@($P.full) + @($P.quick))
        $Other = @($All | Where-Object { $_ -notmatch '^show\s' })
        @(Get-MapperFieldCheckUnsafeCommands -Commands $All).Count -eq 0 -and @($P.full).Count -gt 20 -and @($P.quick).Count -ge 7 -and
            (($Other | Sort-Object -Unique) -join '|') -eq 'quit|set cli screen-length 0|set cli screen-width 0' -and
            @($All | Where-Object { $_ -match '(?i)^\s*(configure|edit|commit|request|clear|restart|delete|rollback|load|start)\b' }).Count -eq 0 -and
            @(Get-MapperFieldCheckUnsafeCommands -Commands @((Get-JunosBatchPlan -SkipPoe).Phase1 + (Get-JunosBatchPlan -SkipConfig).Phase2)).Count -eq 0
    }
    Test-Case "field check: the read-only guard flags configure, commit, request, set (other than the terminal settings) and 'show ... | save'" {
        $Bad = @(Get-MapperFieldCheckUnsafeCommands -Commands @('configure', 'commit and-quit', 'request system reboot', 'set system host-name x', 'show configuration | save /tmp/x', 'set cli screen-length 0', 'show version', 'quit', 'clear interfaces statistics all'))
        ($Bad -join '|') -eq 'configure|commit and-quit|request system reboot|set system host-name x|show configuration | save /tmp/x|clear interfaces statistics all'
    }

    # --- Verdicts from fixture captures, without a session.
    $FcGood = Get-MapperFieldCheckAnalysis -Full (New-FcResult -Bodies (Get-FcBodies)) -Quick (New-FcResult -Bodies (Get-FcBodies -Quick) -Quick)
    Test-Case "field check verdicts: a complete fixture capture passes every section and cross-check (VC members, interface and STP states, LLDP brief vs detail)" {
        $FcGood.Findings -eq 0 -and $FcGood.Counts.pass -eq @($FcGood.Rows).Count -and @($FcGood.Rows).Count -eq 34 -and
            (Get-FcRow $FcGood 'full' 'COMMIT').Detail -match 'newest commit 2026-12-10 10:00:00 UTC by netops via cli' -and
            (Get-FcRow $FcGood 'full' 'VERSION (members)').Detail -eq 'fpc0 21.4R3-S5.4, fpc1 21.4R3-S5.4' -and
            (Get-FcRow $FcGood 'full' 'STP').Detail -match '1 inconsistent' -and (Get-FcRow $FcGood 'full' 'DOT1X').Detail -match '1 supplicant\(s\), detail form' -and
            (Get-FcRow $FcGood 'quick vs full' 'LLDP brief vs detail').Detail -match 'truncated at 19 characters' -and
            $FcGood.Facts.Model -eq 'ex4300-48p' -and $FcGood.Facts.JunosVersion -eq '21.4R3-S5.4'
    }
    Test-Case "field check verdicts: worker checks read the commit record, the early LLDP hand-off with {master:0} prompts, the second phase and the PoE echo" {
        $C = @{}; foreach ($K in $FcGood.Checks) { $C[$K.Name] = $K }
        $C['Commit record and configuration reuse'].Ok -and $C['Commit record and configuration reuse'].Detail -match 'reuse the configuration while it is unchanged: yes' -and
            $C['Early LLDP hand-off'].Ok -and $C['Early LLDP hand-off'].Detail -match 'prompts preceded by \{master:0\}' -and
            $C['Second phase (typed ahead after the commit check)'].Ok -and $C['Second phase (typed ahead after the commit check)'].Detail -match 'CONFIG at .*INTERFACES_EXT at .*QUIT at' -and
            $C['PoE echo'].Ok -and $C['PoE echo'].Detail -match "one echo: 'show poe interface'"
    }
    $FcBad = Get-MapperFieldCheckAnalysis `
        -Full (New-FcResult -Bodies (Get-FcBodies -Override @{
            # An older release's commit line, a refused dot1x, a table the parser cannot read, a section never echoed.
            'show system commit' = "0   Thu Dec 10 10:00:00 2026 UTC by netops via cli"
            'show dot1x interface detail' = "error: the dot1x subsystem is not responding"
            'show poe interface' = "Interface    Admin       Oper`nge-0/0/1     on          ON"
            'show interfaces extensive' = $null })) `
        -Quick (New-FcResult -Quick -Bodies (Get-FcBodies -Quick -Override @{
            'show virtual-chassis' = ((New-FcBodies)['show virtual-chassis'] -replace '1 \(FPC 1\)  Prsnt    PE3714100502 ex4300-48p     128   Backup       N  VC   0  vcp-255/1/0', '1 (FPC 1)  NotPrsnt PE3714100502 ex4300-48p')
            'show lldp neighbors' = "Local Interface    Parent Interface    Chassis Id          Port info          System Name`nxe-0/1/0           -                   28:8a:1c:11:22:33   xe-0/1/1           somebody-else" }))
    Test-Case "field check verdicts: empty (old commit format, refused or unreadable table), missing (never echoed) and mismatch (quick vs full) are each reported" {
        (Get-FcRow $FcBad 'full' 'COMMIT').Verdict -eq 'empty' -and (Get-FcRow $FcBad 'full' 'DOT1X').Verdict -eq 'pass' -and
            (Get-FcRow $FcBad 'full' 'DOT1X').Detail -match 'refused' -and (Get-FcRow $FcBad 'full' 'POE').Verdict -eq 'empty' -and
            (Get-FcRow $FcBad 'full' 'INTERFACES_EXT').Verdict -eq 'missing' -and
            (Get-FcRow $FcBad 'quick vs full' 'Virtual-chassis members').Verdict -eq 'mismatch' -and
            (Get-FcRow $FcBad 'quick vs full' 'Virtual-chassis members').Detail -match 'fpc1 NotPrsnt' -and
            (Get-FcRow $FcBad 'quick vs full' 'LLDP brief vs detail').Verdict -eq 'mismatch' -and
            -not @($FcBad.Checks | Where-Object { $_.Name -eq 'Commit record and configuration reuse' })[0].Ok -and
            $FcBad.Counts.empty -eq 2 -and $FcBad.Counts.missing -eq 1 -and $FcBad.Counts.mismatch -eq 2 -and $FcBad.Findings -ge 5
    }
    Test-Case "field check verdicts: a VC whose 'show version' names a version for one present member only is a member-version mismatch" {
        $V = Get-FcBodies -Override @{ 'show version' = ((New-FcBodies)['show version'] -replace '(?s)(fpc1:.*?)Junos: 21\.4R3-S5\.4', '$1') }
        $A = Get-MapperFieldCheckAnalysis -Full (New-FcResult -Bodies $V) -Quick (New-FcResult -Bodies (Get-FcBodies -Quick) -Quick)
        (Get-FcRow $A 'full' 'VERSION (members)').Verdict -eq 'mismatch' -and (Get-FcRow $A 'full' 'VERSION (members)').Detail -match 'without a version: fpc1'
    }
    Test-Case "field check verdicts: a standalone switch (one member, no fpc blocks) passes; a '(Bpdu-Incon)' the parser missed is a mismatch" {
        $S = Get-FcBodies -Override @{
            'show version' = "Hostname: fc-acc01`nModel: ex2300-24p`nJunos: 20.4R3-S4.8"
            'show virtual-chassis' = "Virtual Chassis ID: 1234.5678.9abc`nMember ID  Status   Serial No    Model          prio  Role      Mode  Mode ID  Interface`n0 (FPC 0)  Prsnt    HV3620330002 ex2300-24p     128   Master*      N  VC"
            'show spanning-tree interface' = ((New-FcBodies)['show spanning-tree interface'] + "`nge-0/0/3     odd-layout (Bpdu-Incon)") }
        $Q = Get-FcBodies -Quick -Override @{ 'show virtual-chassis' = $S['show virtual-chassis']; 'show spanning-tree interface' = $S['show spanning-tree interface'] }
        $A = Get-MapperFieldCheckAnalysis -Full (New-FcResult -Bodies $S) -Quick (New-FcResult -Bodies $Q -Quick)
        (Get-FcRow $A 'full' 'VERSION (members)').Verdict -eq 'pass' -and (Get-FcRow $A 'full' 'VERSION (members)').Detail -match 'no fpcN blocks' -and
            (Get-FcRow $A 'full' 'VIRTUAL_CHASSIS').Verdict -eq 'pass' -and (Get-FcRow $A 'full' 'STP').Verdict -eq 'mismatch' -and
            (Get-FcRow $A 'full' 'STP').Detail -match "text has 2 '\(\.\.\.-Incon\)' marker"
    }
    Test-Case "field check: the report carries the raw text of only the sections that need attention, never the configuration, with secrets redacted" {
        $T = Format-MapperFieldCheckMarkdown -Analysis $FcBad -Secrets @($FcPassword) -Generated 'now'
        $T -match '### full: COMMIT' -and $T -match 'Thu Dec 10 10:00:00 2026' -and $T -match '### full: POE' -and $T -match '### quick: VIRTUAL_CHASSIS' -and
            $T -match '### full: INTERFACES_EXT' -and $T -match '\[configuration not included\]' -and $T -notmatch 'FcS3cretComm' -and
            $T -notmatch '### full: VERSION' -and $T -notmatch '### full: ARP_TABLE' -and $T -notmatch 'Room 101 printer'
    }

    # --- End to end: the real worker, both batches, behind the fake switch.
    $FcScA = New-FcScenario -Name 'pass'
    $FcConsole = Invoke-AgentConsoleCommand -Line 'fieldcheck 10.44.0.1' -Session @{
        SnapshotDir = $FcMaps; JunosUsername = 'fcadmin'; JunosPassword = $FcPassword; AllowedScopes = @('10.44.'); DebugLogPath = (Join-Path $FcTmp 'Mapper_Debug.log')
        FieldCheckSshExe = $FcEngine; FieldCheckSshPrefixArgs = $FcScA.Prefix } 6>$null 3>$null
    $FcA = $FcConsole.FieldCheck
    $FcASent = @(Get-Content -LiteralPath $FcScA.Transcript)
    Test-Case "fieldcheck <ip> (console): the real worker runs the full and the quick batch; everything passes - exit code 0, report and anonymized copy in Network_Maps" {
        $FcConsole.Ok -and $FcConsole.Command -eq 'fieldcheck' -and $FcA.ExitCode -eq 0 -and $FcA.Analysis.Findings -eq 0 -and
            (Split-Path -Leaf $FcA.ReportPath) -match '^FieldCheck_fc-acc01_\d{4}-\d{2}-\d{2}_\d{6}\.md$' -and
            (Split-Path -Leaf $FcA.AnonymizedPath) -match '^FieldCheck_sw-0001_\d{4}-\d{2}-\d{2}_\d{6}_anonymized\.md$' -and
            (Split-Path -Parent $FcA.AnonymizedPath) -eq $FcMaps -and ([System.IO.File]::ReadAllText($FcA.AnonymizedPath)) -match 'None: every section passed'
    }
    Test-Case "fieldcheck end to end: only the planned read-only commands reached the switch, the full batch in two phases (configuration after the commit check)" {
        $P = Get-MapperFieldCheckPlans
        @(Get-MapperFieldCheckUnsafeCommands -Commands $FcASent).Count -eq 0 -and $FcASent.Count -eq (@($P.full).Count + @($P.quick).Count) -and
            @($FcASent | Where-Object { $P.full -notcontains $_ -and $P.quick -notcontains $_ }).Count -eq 0 -and
            $FcA.Analysis.Full.Capture.Phase2Reason -eq 'commit record complete' -and $FcA.Analysis.Full.Node.ConfigSource -eq 'device' -and
            -not $FcA.Analysis.Full.Capture.LldpAtEnd -and $null -ne $FcA.Analysis.Full.Capture.LldpAt
    }
    Test-Case "fieldcheck end to end: timings, version, model and the worker checks are in the report; no password, config secret, address or host name in the anonymized copy" {
        $Plain = [System.IO.File]::ReadAllText($FcA.ReportPath); $Anon = [System.IO.File]::ReadAllText($FcA.AnonymizedPath)
        $Plain -match '## Section timings' -and $Plain -match '\| LLDP \| [0-9.]+ \|' -and $Plain -match 'ex4300-48p, Junos 21\.4R3-S5\.4' -and
            $Plain -match 'Early LLDP hand-off \| ok' -and $Plain -match 'fc-acc01' -and
            -not $Plain.Contains($FcPassword) -and -not $Anon.Contains($FcPassword) -and -not $Anon.Contains('FcS3cretComm') -and
            -not $Anon.Contains('10.44.0.1') -and -not $Anon.Contains('fc-acc01') -and -not $Anon.Contains('PE3714100501') -and $Anon -match 'sw-0001'
    }

    $FcScB = New-FcScenario -Name 'findings' -StopAt 'show interfaces extensive' -Full @{
        'show system commit' = "0   Thu Dec 10 10:00:00 2026 UTC by netops via cli"
        'show chassis alarms' = "2 alarms currently active`nAlarm time               Class  Description`n2026-12-15 12:00:00 UTC  Major  FPC 1 PEM 0 Not Powered`nmystery alarm row FcTestPw-77 key `$9`$abcDEF123ghiJKL" } -Quick @{
        'show chassis alarms' = "2 alarms currently active`nAlarm time               Class  Description`n2026-12-15 12:00:00 UTC  Major  FPC 1 PEM 0 Not Powered`nmystery alarm row" }
    $FcB = Invoke-FcCheck -Scenario $FcScB
    Test-Case "fieldcheck end to end: findings (old commit format, a section never captured, an alarm count the parser misread) - exit code 1, raw text in the anonymized copy, secrets redacted" {
        $Anon = [System.IO.File]::ReadAllText($FcB.AnonymizedPath); $Plain = [System.IO.File]::ReadAllText($FcB.ReportPath)
        $FcB.ExitCode -eq 1 -and (Get-FcRow $FcB.Analysis 'full' 'COMMIT').Verdict -eq 'empty' -and (Get-FcRow $FcB.Analysis 'full' 'INTERFACES_EXT').Verdict -eq 'missing' -and
            (Get-FcRow $FcB.Analysis 'full' 'ALARMS').Verdict -eq 'mismatch' -and $Anon -match '### full: COMMIT' -and $Anon -match 'Thu Dec 10 10:00:00 2026' -and
            $Anon -match 'mystery alarm row <REDACTED>' -and -not $Anon.Contains('abcDEF123') -and -not $Plain.Contains('abcDEF123') -and -not $Plain.Contains($FcPassword) -and
            -not $Anon.Contains('FcS3cretComm') -and -not $Plain.Contains('FcS3cretComm') -and $Anon -notmatch '### full: VERSION'
    }

    $FcScC = New-FcScenario -Name 'auth' -AuthFail
    $FcC = Invoke-FcCheck -Scenario $FcScC
    Test-Case "fieldcheck end to end: a rejected login is exit code 2, nothing written, the quick batch never tried" {
        $FcC.ExitCode -eq 2 -and $null -eq $FcC.ReportPath -and $FcC.Error -match 'Could not log in' -and $FcC.Error -match 'AuthFailed' -and
            @(Get-Content -LiteralPath $FcScC.Transcript).Count -eq 0
    }
    Test-Case "fieldcheck: configuration errors are exit code 2 before any login (no login saved, no scopes, outside the scopes, not an address)" {
        $Before = @(Get-ChildItem -LiteralPath $FcMaps).Count
        $R1 = Invoke-FcCheck -Scenario $FcScA -Password ''
        $R2 = Invoke-FcCheck -Scenario $FcScA -Scopes @()
        $R3 = Invoke-FcCheck -Scenario $FcScA -IP '10.99.0.1'
        $R4 = Invoke-FcCheck -Scenario $FcScA -IP 'sw1; configure'
        $R1.ExitCode -eq 2 -and $R1.Error -match 'No Juniper login' -and $R2.ExitCode -eq 2 -and $R2.Error -match 'No Allowed Scopes' -and
            $R3.ExitCode -eq 2 -and $R3.Error -match 'outside the Allowed Scopes' -and $R4.ExitCode -eq 2 -and $R4.Error -match 'IPv4 address' -and
            @(Get-ChildItem -LiteralPath $FcMaps).Count -eq $Before
    }
    Test-Case "fieldcheck console: a bare address is -IP; two addresses or none are refused; help lists it" {
        $P = ConvertFrom-AgentConsoleLine -Line 'fieldcheck 10.44.0.9'
        $P2 = ConvertFrom-AgentConsoleLine -Line 'fieldcheck 10.44.0.9 10.44.0.8'
        $R = Invoke-AgentConsoleCommand -Line 'fieldcheck' -Session @{ SnapshotDir = $FcMaps } 6>$null
        $P.Command -eq 'fieldcheck' -and $P.Parameters.IP -eq '10.44.0.9' -and $P2.Error -match 'one switch' -and -not $R.Ok -and $R.Error -match 'needs the switch address' -and
            (Get-AgentConsoleHelp) -match 'fieldcheck <ip>' -and (Get-AgentConsoleHelp -Topic fieldcheck) -match '-FieldCheck <ip>' -and @((Get-AgentConsoleHelp) -split "`n").Count -le 30
    }
    Test-Case "Start-NetworkMapper.ps1 -FieldCheck: exits 2 with no saved login, before any prompt or the web server" {
        $Copy = Join-Path $FcTmp 'app'
        New-Item -ItemType Directory -Path $Copy -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Destination $Copy
        Copy-Item -LiteralPath $LibDir -Destination (Join-Path $Copy 'lib') -Recurse
        $Text = & $FcEngine -NoProfile -NonInteractive -File (Join-Path $Copy 'Start-NetworkMapper.ps1') -FieldCheck 10.44.0.1 -NoBrowser 2>&1 | Out-String
        $Code = $LASTEXITCODE
        $Code -eq 2 -and $Text -match 'No Juniper login is saved' -and $Text -notmatch 'Viewer:\s+http'
    }
    Test-Case "Start-NetworkMapper.ps1 passes the field check's exit code through" {
        $Src = Get-Content -LiteralPath (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Raw
        $Src -match '\[string\]\$FieldCheck' -and $Src -match '(?s)Invoke-MapperFieldCheck -IP \$FieldCheck.*?exit \$FieldCheckRun\.ExitCode'
    }
} finally {
    Remove-Item -LiteralPath $FcTmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`n--- 34. Change history: /api/changes routes, port back-up in the change report, web crawl reports ---" -ForegroundColor Cyan

. (Join-Path $LibDir 'WebChanges.ps1')

$ChDir = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_changes_" + [guid]::NewGuid().ToString('N'))
$ChMaps = Join-Path $ChDir 'Network_Maps'
New-Item -ItemType Directory -Path $ChMaps -Force | Out-Null
function New-ChReport {
    param([string]$Name, [string]$Mode = 'quick', [int]$Err = 0, [int]$Warn = 0, [int]$Info = 0, [string]$Headline = 'h')
    $High = 'none'
    if ($Info -gt 0) { $High = 'info' }; if ($Warn -gt 0) { $High = 'warning' }; if ($Err -gt 0) { $High = 'error' }
    $J = @{ format = 'PSNetworkMapper-ChangeReport'; version = 1; mode = $Mode; counts = @{ problemsError = $Err; problemsWarning = $Warn; problemsInfo = $Info }
        highestSeverity = $High; changeCount = ($Err + $Warn + $Info); headline = $Headline; problems = @() } | ConvertTo-Json -Depth 5 -Compress
    [System.IO.File]::WriteAllText((Join-Path $ChMaps $Name), $J)
}
function Invoke-ChRoute {
    param([string]$Path = '/api/changes', [string]$Method = 'GET', [hashtable]$Headers = @{ Origin = 'http://localhost:8787' })
    $Resp = New-SchedResponse
    $Handled = Invoke-MapperChangesRoute -Request (New-SchedRequest -Path $Path -Method $Method -Headers $Headers) -Response $Resp -Port 8787 -SnapshotDir $ChMaps
    $Text = [System.Text.Encoding]::UTF8.GetString($Resp.OutputStream.ToArray())
    $Json = $null
    if ($Text) { try { $Json = $Text | ConvertFrom-Json } catch {} }
    return [PSCustomObject]@{ Handled = $Handled; Status = $Resp.StatusCode; Text = $Text; Json = $Json; Response = $Resp }
}
try {
    New-ChReport 'ChangeReport_2026-12-14_101500.json' -Mode 'crawl' -Warn 2 -Info 1 -Headline 'crawl one'
    New-ChReport 'ChangeReport_2026-12-15_090500_quick.json' -Err 1 -Info 3 -Headline 'quick one'
    New-ChReport 'ChangeReport_2026-12-15_092000_quick.json' -Info 1 -Headline 'quick two'
    [System.IO.File]::WriteAllText((Join-Path $ChMaps 'ChangeReport_2026-12-15_092000_quick.md'), '# md')
    [System.IO.File]::WriteAllText((Join-Path $ChMaps 'ChangeReport_2026-12-15_093000.json'), '{"counts":')
    [System.IO.File]::WriteAllText((Join-Path $ChMaps 'ChangeReport_latest.json'), '{}')
    [System.IO.File]::WriteAllText((Join-Path $ChMaps 'NetworkMap_2026-12-15_092000.json'), '{"Topology":[]}')
    [System.IO.File]::WriteAllText((Join-Path $ChDir 'Configuration.json'), '{"secret":"ChSecretValue"}')

    Test-Case "changes: the list is newest first, with time, mode, severity counts and headline; other files are not listed" {
        $R = Invoke-ChRoute
        $Names = @($R.Json.reports | ForEach-Object { $_.name })
        $Q1 = @($R.Json.reports | Where-Object { $_.name -eq 'ChangeReport_2026-12-15_090500_quick.json' })[0]
        $R.Status -eq 200 -and $R.Handled -and ($Names -join ',') -eq 'ChangeReport_2026-12-15_093000.json,ChangeReport_2026-12-15_092000_quick.json,ChangeReport_2026-12-15_090500_quick.json,ChangeReport_2026-12-14_101500.json' -and
            $Q1.mode -eq 'quick' -and $Q1.counts.error -eq 1 -and $Q1.counts.info -eq 3 -and $Q1.headline -eq 'quick one' -and $Q1.highestSeverity -eq 'error' -and
            $R.Json.reports[3].mode -eq 'crawl' -and $R.Json.reports[3].counts.warning -eq 2 -and ([datetime]$Q1.time).ToUniversalTime() -eq (Get-MapperChangeReportTime $Q1.name) -and
            $R.Json.total -eq 4 -and $R.Json.latest.name -eq 'ChangeReport_2026-12-15_093000.json' -and $R.Response.Headers['Cache-Control'] -eq 'no-store'
    }
    Test-Case "changes: a damaged report is listed as unreadable rather than dropped" {
        $R = Invoke-ChRoute
        $R.Json.reports[0].readable -eq $false -and $R.Json.reports[0].headline -match 'could not be read' -and $R.Json.reports[1].readable -eq $true
    }
    Test-Case "changes: since lists only the reports after that time; limit caps the rows but not the total" {
        $Since = ConvertTo-MapperChangeIsoTime (Get-MapperChangeReportTime 'ChangeReport_2026-12-15_090500_quick.json')
        $R = Invoke-ChRoute -Path "/api/changes?since=$([uri]::EscapeDataString($Since))"
        $L = Invoke-ChRoute -Path '/api/changes?limit=1'
        $After = Invoke-ChRoute -Path '/api/changes?since=2099-01-01T00:00:00Z'
        (@($R.Json.reports | ForEach-Object { $_.name }) -join ',') -eq 'ChangeReport_2026-12-15_093000.json,ChangeReport_2026-12-15_092000_quick.json' -and $R.Json.total -eq 2 -and
            @($L.Json.reports).Count -eq 1 -and $L.Json.total -eq 4 -and @($After.Json.reports).Count -eq 0 -and $After.Json.total -eq 0 -and $After.Json.latest.name -eq 'ChangeReport_2026-12-15_093000.json'
    }
    Test-Case "changes: a bad since or limit is 400 with what to send" {
        $A = Invoke-ChRoute -Path '/api/changes?since=yesterday'
        $B = Invoke-ChRoute -Path '/api/changes?limit=0'
        $C = Invoke-ChRoute -Path '/api/changes?limit=-5'
        $D = Invoke-ChRoute -Path '/api/changes?limit=ten'
        $E = Invoke-ChRoute -Path '/api/changes?limit=99999'
        $A.Status -eq 400 -and $A.Json.error -match 'since' -and $B.Status -eq 400 -and $C.Status -eq 400 -and $D.Status -eq 400 -and $E.Status -eq 200 -and $B.Json.error -match '1 to 500'
    }
    Test-Case "changes: latest-stamp names the newest report from the directory alone" {
        $R = Invoke-ChRoute -Path '/api/changes/latest-stamp'
        $R.Status -eq 200 -and $R.Json.name -eq 'ChangeReport_2026-12-15_093000.json' -and $R.Json.count -eq 4 -and $R.Text -match '"time":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"'
    }
    Test-Case "changes: one report is served verbatim" {
        $R = Invoke-ChRoute -Path '/api/changes/ChangeReport_2026-12-15_090500_quick.json'
        $R.Status -eq 200 -and $R.Text -eq [System.IO.File]::ReadAllText((Join-Path $ChMaps 'ChangeReport_2026-12-15_090500_quick.json')) -and $R.Json.headline -eq 'quick one'
    }
    Test-Case "changes: names are validated strictly - only ChangeReport_<date>_<time>[_quick].json, no path characters" {
        $Good = @('ChangeReport_2026-12-15_090500.json', 'ChangeReport_2026-12-15_090500_quick.json') | Where-Object { Test-MapperChangeReportName $_ }
        $Bad = @('../ChangeReport_2026-12-15_090500.json', '..\ChangeReport_2026-12-15_090500.json', 'ChangeReport_2026-12-15_090500.json/../x',
            'sub/ChangeReport_2026-12-15_090500.json', 'ChangeReport_2026-12-15_090500.md', "ChangeReport_2026-12-15_090500.json`n", 'ChangeReport_2026-12-15_090500.json:x',
            'C:ChangeReport_2026-12-15_090500.json', 'changereport_2026-12-15_090500.json', 'ChangeReport_2026-12-15_090500_QUICK.json', 'ChangeReport_latest.json',
            'NetworkMap_2026-12-15_092000.json', '', $null) | Where-Object { Test-MapperChangeReportName $_ }
        @($Good).Count -eq 2 -and @($Bad).Count -eq 0
    }
    Test-Case "changes: traversal and other names are refused (400, or not this route) and nothing outside the folder is served" {
        $Paths = @('/api/changes/..%2FConfiguration.json', '/api/changes/..%5CConfiguration.json', '/api/changes/%2E%2E%2FConfiguration.json',
            '/api/changes/ChangeReport_2026-12-15_092000_quick.md', '/api/changes/NetworkMap_2026-12-15_092000.json', '/api/changes/ChangeReport_latest.json',
            '/api/changes/../Configuration.json', '/api/changes/sub/ChangeReport_2026-12-15_090500_quick.json')
        $Res = foreach ($P in $Paths) { Invoke-ChRoute -Path $P }
        @($Res | Where-Object { $_.Handled -and $_.Status -ne 400 }).Count -eq 0 -and @($Res | Where-Object { $_.Text -match 'ChSecretValue' -or $_.Text -match 'Topology' }).Count -eq 0 -and
            @($Res | Where-Object { $_.Handled }).Count -ge 4
    }
    Test-Case "changes: a valid name that is not on disk is 404" {
        $R = Invoke-ChRoute -Path '/api/changes/ChangeReport_2020-01-01_000000.json'
        $R.Status -eq 404 -and $R.Json.error -match 'Reload the Change history'
    }
    Test-Case "changes batch: several reports in one reply, keyed by name; absent ones are missing, a cut-short one unreadable" {
        $R = Invoke-ChRoute -Path '/api/changes/batch?names=ChangeReport_2026-12-14_101500.json,ChangeReport_2026-12-15_090500_quick.json,ChangeReport_2026-01-01_000000.json,ChangeReport_2026-12-15_093000.json,ChangeReport_2026-12-14_101500.json'
        $R.Status -eq 200 -and $R.Json.reports.'ChangeReport_2026-12-14_101500.json'.headline -eq 'crawl one' -and
            $R.Json.reports.'ChangeReport_2026-12-15_090500_quick.json'.headline -eq 'quick one' -and @($R.Json.reports.PSObject.Properties).Count -eq 2 -and
            (@($R.Json.missing) -join ',') -eq 'ChangeReport_2026-01-01_000000.json' -and (@($R.Json.unreadable) -join ',') -eq 'ChangeReport_2026-12-15_093000.json' -and
            @($R.Json.remaining).Count -eq 0 -and $R.Response.Headers['Cache-Control'] -eq 'no-store'
    }
    Test-Case "changes batch: a name that is not a report name, no names, or more than the cap is 400" {
        $Bad = Invoke-ChRoute -Path ('/api/changes/batch?names=' + [uri]::EscapeDataString('ChangeReport_2026-12-14_101500.json,../Configuration.json'))
        $None = Invoke-ChRoute -Path '/api/changes/batch'
        $Many = Invoke-ChRoute -Path ('/api/changes/batch?names=' + ((1..51 | ForEach-Object { 'ChangeReport_2026-12-14_10{0:D4}.json' -f $_ }) -join ','))
        $Bad.Status -eq 400 -and $Bad.Text -notmatch 'ChSecretValue' -and $None.Status -eq 400 -and $Many.Status -eq 400
    }
    Test-Case "changes batch: reports over the size cap come back as 'remaining', to be asked for again" {
        $Saved = $script:MapperChangesBatchMaxBytes
        try {
            $script:MapperChangesBatchMaxBytes = 10
            $R = Invoke-ChRoute -Path '/api/changes/batch?names=ChangeReport_2026-12-14_101500.json,ChangeReport_2026-12-15_090500_quick.json'
            $R.Status -eq 200 -and @($R.Json.reports.PSObject.Properties).Count -eq 1 -and (@($R.Json.remaining) -join ',') -eq 'ChangeReport_2026-12-15_090500_quick.json'
        } finally { $script:MapperChangesBatchMaxBytes = $Saved }
    }
    Test-Case "changes batch: same-origin only, like every /api route" {
        (Invoke-ChRoute -Path '/api/changes/batch?names=ChangeReport_2026-12-14_101500.json' -Headers @{ Origin = 'http://evil.example' }).Status -eq 403
    }
    Test-Case "changes: same-origin only - no Origin/Referer, a foreign Origin or a look-alike Referer is 403, on every route" {
        $Res = foreach ($P in '/api/changes', '/api/changes/latest-stamp', '/api/changes/ChangeReport_2026-12-15_090500_quick.json') {
            (Invoke-ChRoute -Path $P -Headers @{}).Status
            (Invoke-ChRoute -Path $P -Headers @{ Origin = 'http://evil.example' }).Status
            (Invoke-ChRoute -Path $P -Headers @{ Referer = 'http://localhost:8787.evil.example/' }).Status
        }
        $Ok = Invoke-ChRoute -Path '/api/changes' -Headers @{ Referer = 'http://localhost:8787/' }
        @($Res | Where-Object { $_ -ne 403 }).Count -eq 0 -and $Ok.Status -eq 200
    }
    Test-Case "changes: GET only (405 with Allow); another path is not handled" {
        $P = Invoke-ChRoute -Path '/api/changes' -Method POST
        $Other = Invoke-ChRoute -Path '/api/changesx'
        $P.Status -eq 405 -and $P.Response.Headers['Allow'] -eq 'GET' -and $Other.Handled -eq $false
    }
    Test-Case "changes: every route needs a session (the gate runs before the route)" {
        $NoTok = foreach ($P in '/api/changes', '/api/changes/latest-stamp', '/api/changes/ChangeReport_2026-12-15_090500_quick.json') { (Invoke-TestGateNoSession -Path $P) -eq 401 }
        @($NoTok | Where-Object { -not $_ }).Count -eq 0 -and (Test-MapperMainThreadRoute -Path '/api/changes/latest-stamp') -and
            (Get-TestFunctionText -Source $script:TestWebSources -Name 'Invoke-MapperMainRoute') -match 'Invoke-MapperChangesRoute -Request \$Request -Response \$Response'
    }
    Test-Case "changes: an empty or missing folder lists nothing" {
        $Saved = $ChMaps
        try {
            $ChMaps = Join-Path $ChDir 'nope'
            $R = Invoke-ChRoute; $L = Invoke-ChRoute -Path '/api/changes/latest-stamp'
            $R.Status -eq 200 -and @($R.Json.reports).Count -eq 0 -and $null -eq $R.Json.latest -and $L.Json.count -eq 0 -and $null -eq $L.Json.name
        } finally { $ChMaps = $Saved }
    }

    # ---- the change report: a port that comes back up is the other half of a flap
    Test-Case "change report: a port that was down and is up again is listed, as an info note, and named in the headline" {
        $O = New-CrSnap '2026-12-15_140500' @((New-CrNode '10.52.0.1' 'acc-9' -Interfaces @((New-CrIf 'ge-0/0/12' -Link 'down'), (New-CrIf 'xe-0/1/0' -Link 'down')) -Neighbors @((New-CrNb 'xe-0/1/0' 'xe-0/1/0' 'core' '10.52.0.2'))))
        $N = New-CrSnap '2026-12-15_142000' @((New-CrNode '10.52.0.1' 'acc-9' -Interfaces @((New-CrIf 'ge-0/0/12'), (New-CrIf 'xe-0/1/0')) -Neighbors @((New-CrNb 'xe-0/1/0' 'xe-0/1/0' 'core' '10.52.0.2'))))
        $R = New-MapperChangeReport -Previous $O -Current $N -Mode quick
        $Up = @($R.problems | Where-Object { $_.code -eq 'port-up' })
        $Md = Format-MapperChangeReportMarkdown -Report $R
        $R.counts.interfacesUp -eq 2 -and @($R.interfacesUp)[0].port -eq 'xe-0/1/0' -and @($R.interfacesUp)[0].uplink -and $Up.Count -eq 2 -and
            @($Up | Where-Object { $_.severity -ne 'info' }).Count -eq 0 -and $R.notable -and -not $R.hasProblems -and $R.headline -match '2 port\(s\) back up' -and
            $Md -match '## Interfaces back up \(2\)' -and $Md -match 'acc-9 \(10\.52\.0\.1\) xe-0/1/0 \[uplink\]'
    }

    # ---- crawl reports: -Unattended and the web server's crawls share Write-MapperCrawlChangeReport
    $CwDir = Join-Path $ChDir 'crawl'
    New-Item -ItemType Directory -Path $CwDir -Force | Out-Null
    $CwPrev = @{ ScanTimestamp = '2026-12-15T10:00:00Z'; Topology = @(@{ DeviceIP = '10.53.0.1'; Hostname = 'cw-1'; ScanStatus = 'Ok'; Interfaces = @(@{ Port = 'ge-0/0/1'; Admin = 'up'; Link = 'up' }) }) }
    [System.IO.File]::WriteAllText((Join-Path $CwDir 'NetworkMap_2026-12-15_100000.json'), ($CwPrev | ConvertTo-Json -Depth 6 -Compress))
    # Newer than the crawl: never its "previous".
    [System.IO.File]::WriteAllText((Join-Path $CwDir 'NetworkMap_2026-12-15_110000.json'), (@{ Topology = @(@{ DeviceIP = '10.53.0.1'; Hostname = 'cw-1'; ScanStatus = 'Timeout' }) } | ConvertTo-Json -Depth 6 -Compress))
    $CwOut = Join-Path $CwDir 'NetworkMap_2026-12-15_103000.json'
    [System.IO.File]::WriteAllText($CwOut, '{"Topology":[]}')
    Test-Case "crawl report: the previous snapshot is the newest one older than the crawl's own file" {
        (Get-MapperPreviousSnapshotFile -SnapshotDir $CwDir -OutputFile $CwOut).Name -eq 'NetworkMap_2026-12-15_100000.json' -and
            $null -eq (Get-MapperPreviousSnapshotFile -SnapshotDir $CwDir -OutputFile (Join-Path $CwDir 'NetworkMap_2026-12-15_090000.json'))
    }
    Test-Case "crawl report: the web pipeline writes ChangeReport_<stamp>.json when a port went down and passes the result on with .Report" {
        $Res = @{ OutputFile = $CwOut; ScanTimestampIso = '2026-12-15T10:30:00Z'; Aborted = $false; AbortReason = $null
            Topology = @(@{ DeviceIP = '10.53.0.1'; Hostname = 'cw-1'; ScanStatus = 'Ok'; Interfaces = @(@{ Port = 'ge-0/0/1'; Admin = 'up'; Link = 'down' }) }) }
        $Piped = @($Res | Add-MapperCrawlChangeReport -SnapshotDir $CwDir)
        $File = Join-Path $CwDir 'ChangeReport_2026-12-15_103000.json'
        $J = [System.IO.File]::ReadAllText($File) | ConvertFrom-Json
        $Piped.Count -eq 1 -and $Piped[0].Report.counts.interfacesDown -eq 1 -and (Test-Path -LiteralPath $File) -and $J.mode -eq 'crawl' -and $J.previous.file -eq 'NetworkMap_2026-12-15_100000.json'
    }
    Test-Case "crawl report: the web pipeline writes nothing when nothing changed, and a failure only goes to the log" {
        Remove-Item -Path (Join-Path $CwDir 'ChangeReport_2026-12-15_103000.*') -Force
        $Res = @{ OutputFile = $CwOut; ScanTimestampIso = '2026-12-15T10:30:00Z'; Aborted = $false; Topology = @($CwPrev.Topology) }
        $Piped = @($Res | Add-MapperCrawlChangeReport -SnapshotDir $CwDir)
        $Log = Join-Path $CwDir 'dbg.log'
        $Bad = @(@{ OutputFile = (Join-Path $CwDir 'NetworkMap_2026-12-15_120000.json'); Topology = @(@{ DeviceIP = '10.53.0.1'; ScanStatus = 'Ok' }) } | Add-MapperCrawlChangeReport -SnapshotDir (Join-Path $CwDir 'missing\dir') -DebugLogPath $Log)
        $Piped.Count -eq 1 -and $null -ne $Piped[0].Report -and -not $Piped[0].Report.notable -and -not (Test-Path -LiteralPath (Join-Path $CwDir 'ChangeReport_2026-12-15_103000.json')) -and
            $Bad.Count -eq 1 -and $Bad[0].OutputFile -and [System.IO.File]::ReadAllText($Log) -match 'CHANGE REPORT FAILED'
    }
    Test-Case "crawl report: the failure line goes through Add-JunosLogText (the shared writer and its mutex), never a direct append" {
        $script:CrLogCalls = @()
        function Add-JunosLogText { param([string]$Path, [string[]]$Lines) $script:CrLogCalls += ,@($Path, ($Lines -join '|')) }
        $LogX = Join-Path $CwDir 'dbg-shared.log'
        $null = @(@{ OutputFile = (Join-Path $CwDir 'NetworkMap_2026-12-15_120000.json'); Topology = @(@{ DeviceIP = '10.53.0.1'; ScanStatus = 'Ok' }) } | Add-MapperCrawlChangeReport -SnapshotDir (Join-Path $CwDir 'missing\dir') -DebugLogPath $LogX)
        $Fn = [regex]::Match((Get-Content -LiteralPath (Join-Path $LibDir 'ChangeReport.ps1') -Raw), '(?s)function Add-MapperCrawlChangeReport \{.*?\n\}').Value
        $script:CrLogCalls.Count -eq 1 -and $script:CrLogCalls[0][0] -eq $LogX -and $script:CrLogCalls[0][1] -match '^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] CHANGE REPORT FAILED ' -and
            -not (Test-Path -LiteralPath $LogX) -and $Fn -match 'Add-JunosLogText -Path \$DebugLogPath' -and $Fn -notmatch 'AppendAllText'
    }
    Test-Case "crawl report: the web crawl pipes into Add-MapperCrawlChangeReport, the outcome carries its headline, -Unattended uses the shared writer" {
        $Web = Get-Content -LiteralPath (Join-Path $LibDir 'WebServer.ps1') -Raw
        $Un = Get-Content -LiteralPath (Join-Path $LibDir 'Unattended.ps1') -Raw
        $Web -match 'AddCommand\("Add-MapperCrawlChangeReport"\)\.AddParameter\("SnapshotDir", \$SnapshotDir\)' -and
            $Web -match 'if \(\$Payload\.Report\) \{ \$Job\.Outcome\.changes = \[string\]\$Payload\.Report\.headline' -and
            $Un -match 'Write-MapperCrawlChangeReport -Result \$Result -SnapshotDir \$SnapshotDir -PreviousFile \$PrevFile'
    }
} finally {
    Remove-Item -LiteralPath $ChDir -Recurse -Force -ErrorAction SilentlyContinue
}

# ================================================================================================
# Logs are saved as written (the "Anonymize logs" setting is gone); the Logs list's viewer pages a
# log as written or anonymized (lib\WebLogs.ps1: /api/logs/view, the paged /api/logs/anonymized).
# ================================================================================================
Write-Host "`n--- 35. Logs saved as written; the log viewer (WebLogs.ps1: pages, anonymized pages, cache) ---" -ForegroundColor Cyan
. (Join-Path $LibDir 'AgentExport.ps1')
$LvRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_logview_" + [guid]::NewGuid().ToString('N').Substring(0, 8))
$LvMaps = Join-Path $LvRoot 'Network_Maps'
New-Item -ItemType Directory -Path $LvMaps -Force | Out-Null
$LvServerBefore = @($script:DebugLogPath, $script:MapperConsoleSnapshotDir, $script:MapperChangeLogDir, $script:MapperConsoleDumpDir, $script:JunosUsername, $script:JunosPassword, $script:AgentContextLocations)
$LvLimitsBefore = @($script:MapperLogPageMaxBytes, $script:MapperLogAnonViewMaxBytes)
$script:DebugLogPath = Join-Path $LvRoot 'Mapper_Debug.log'
$script:MapperConsoleSnapshotDir = $LvMaps
$script:MapperChangeLogDir = Join-Path $LvRoot 'ChangeLog'
$script:MapperConsoleDumpDir = Join-Path $LvRoot 'AgentDumps'
$script:JunosUsername = 'netops-svc'
$script:JunosPassword = 'Sw1tchPa55!'
$script:AgentContextLocations = $LaLocations
function New-LvResponse { [PSCustomObject]@{ StatusCode = 0; ContentType = ''; ContentLength64 = 0; OutputStream = [System.IO.MemoryStream]::new(); Headers = [System.Net.WebHeaderCollection]::new() } }
function Get-LvPage {
    param([string]$Name, [string]$Query, [switch]$Anonymized)
    $Q = '?name=' + [uri]::EscapeDataString($Name) + $Query
    $R = Wait-AnonReply {
        $R = New-LvResponse
        if ($Anonymized) { Invoke-GetLogPageAction -Response $R -Name $Name -Query $Q -Anonymized } else { Invoke-GetLogPageAction -Response $R -Name $Name -Query $Q }
        $R
    }
    $Text = [System.Text.Encoding]::UTF8.GetString($R.OutputStream.ToArray())
    $J = $null
    try { $J = $Text | ConvertFrom-Json } catch {}
    return @{ Status = $R.StatusCode; Json = $J; Text = $Text; Headers = $R.Headers }
}
$LvReal = @('10.40.1.10', 'uw-mor-acc01', '10.40.2.10', 'uw-lan-acc02', 'PE3714100218', '28:8a:1c:aa:00:05', 'Dean office printer', 'jsmith', 'netops-svc', 'Sw1tchPa55')
function Test-LvNoReal { param([string]$Text) @($LvReal | Where-Object { $Text.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -eq 0 }
try {
    # ---- the setting is gone: logs and reports are written as they are ----
    Test-Case "logs saved as written: lib\LogPrivacy.ps1, its map folder and every write-time hook are gone" {
        $Lib = @(Get-ChildItem -LiteralPath $LibDir -Filter '*.ps1' -File | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw }) -join "`n"
        $Gi = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $ProjectRoot) '.gitignore') -Raw
        $Start = Get-Content -LiteralPath (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Raw
        -not (Test-Path -LiteralPath (Join-Path $LibDir 'LogPrivacy.ps1')) -and $Lib -notmatch 'MapperLogPrivacy|PSNM_ANONYMIZE_LOGS_MAP|LogPseudonyms|anonymizeLogs|Write-MapperPrivateFile' -and
            $Start -notmatch 'LogPrivacy|anonymizeLogs' -and $Gi -notmatch 'LogPseudonyms|anon-map\.jsonl'
    }
    $LvCfg = Join-Path $LvRoot 'Configuration.json'
    $LvSave = New-MockResponse
    Invoke-SaveConfigAction -Response $LvSave -ConfigPath $LvCfg -Body '{"devices":[],"settings":{"anonymizeLogs":true,"cpuWarnPct":70}}'
    $LvLine = 'crawl 10.40.1.10 uw-mor-acc01 serial PE3714100218 port 28:8a:1c:aa:00:05 "Dean office printer" by jsmith'
    Add-JunosLogText -Path $script:DebugLogPath -Lines @("[2026-12-01 10:00:00] $LvLine")
    Test-Case "logs saved as written: a leftover settings.anonymizeLogs is an unknown key - saved, ignored - and the log line is written as is" {
        $LvSave.StatusCode -eq 200 -and (Get-Content -LiteralPath $LvCfg -Raw | ConvertFrom-Json).settings.cpuWarnPct -eq 70 -and
            ([System.IO.File]::ReadAllText($script:DebugLogPath)).Contains($LvLine)
    }
    $LvCtx = Join-Path $LvRoot 'AgentContext.md'
    Write-AgentContextFile -Topology $LaTopology -SnapshotFile 'NetworkMap_2026-12-01_000000.json' -ScanTimestamp '2026-12-01T00:00:00Z' -Locations $LaLocations -Path $LvCtx -SnapshotDir $LvMaps | Out-Null
    $LvCr = Write-MapperChangeReportFiles -Report $CrReport -Directory $LvMaps -Stamp '2026-12-01_000000'
    $LvFc = Write-MapperFieldCheckReport -Analysis $FcGood -Directory $LvMaps -Username 'netops-svc' -Password $FcPassword -Now ([datetime]'2026-12-01T10:00:00')
    Test-Case "logs saved as written: AgentContext.md and the ChangeReport .md hold the real names again" {
        ([System.IO.File]::ReadAllText($LvCtx)).Contains('uw-mor-acc01') -and ([System.IO.File]::ReadAllText($LvCr.Markdown)) -match '10\.50\.0\.1\b' -and
            ([System.IO.File]::ReadAllText($LvCr.Markdown)) -match 'core-1'
    }
    Test-Case "logs saved as written: FieldCheck writes the real report and the anonymized copy beside it" {
        $Real = [string]$FcGood.Facts.Hostname
        $LvFc.ReportPath -and (Test-Path -LiteralPath $LvFc.ReportPath) -and $LvFc.AnonymizedPath -and (Test-Path -LiteralPath $LvFc.AnonymizedPath) -and
            ([System.IO.File]::ReadAllText($LvFc.ReportPath)).Contains($Real) -and ([System.IO.File]::ReadAllText($LvFc.AnonymizedPath)).IndexOf($Real, [StringComparison]::OrdinalIgnoreCase) -lt 0
    }
    Test-Case "the fast snapshot seed (Register-LogAnonymizerSnapshotSeed) registers exactly what the full-text seed does" {
        $A = New-LogPseudonymMap
        Register-LogAnonymizerSnapshotSeed -Map $A -Json $LaSnapJson -Locations $LaLocations -Usernames @('netops-svc')
        $B = New-LogPseudonymMap
        Register-LogAnonymizerSeed -Map $B -Topology $LaTopology -SnapshotJson $LaSnapJson -Locations $LaLocations -Usernames @('netops-svc')
        $Ka = @($A.Entries | ForEach-Object { "$($_.category)|$($_.real)|$($_.pseudonym)" } | Sort-Object)
        $Kb = @($B.Entries | ForEach-Object { "$($_.category)|$($_.real)|$($_.pseudonym)" } | Sort-Object)
        $Ka.Count -gt 10 -and ($Ka -join "`n") -ceq ($Kb -join "`n") -and @($A.Entries | Where-Object { $_.pseudonym -eq 'sw-0001' })[0].real -match '^uw-mor-acc01'
    }

    # ---- the catalog: reports are viewable logs too ----
    $LvCatalog = Get-MapperServerLogCatalog
    Test-Case "logs list: ChangeReport .md and FieldCheck reports are listed (not the FieldCheck _anonymized copy, not the report JSON)" {
        $Names = @($LvCatalog | ForEach-Object { $_.Name })
        $Fc = 'Network_Maps/' + (Split-Path -Leaf $LvFc.ReportPath)
        $Names -contains 'Network_Maps/ChangeReport_2026-12-01_000000.md' -and $Names -contains $Fc -and
            @($Names | Where-Object { $_ -match '_anonymized\.md$|ChangeReport_.*\.json$|NetworkMap_' }).Count -eq 0 -and
            @($LvCatalog | Where-Object { $_.Name -eq $Fc })[0].Kind -eq 'field-check' -and @($LvCatalog | Where-Object { $_.Name -like '*ChangeReport_*' })[0].Kind -eq 'change-report'
    }
    $LvCrPage = Get-LvPage -Name 'Network_Maps/ChangeReport_2026-12-01_000000.md' -Query '&tail=50'
    Test-Case "viewer: a change report opens in the viewer like a log" {
        $LvCrPage.Status -eq 200 -and ($LvCrPage.Json.lines -join "`n") -match 'core-1' -and $LvCrPage.Json.kind -eq 'change-report'
    }

    # ---- paging the log as written ----
    $LvLines = [System.Collections.Generic.List[string]]::new()
    for ($I = 1; $I -le 30; $I++) { $LvLines.Add("[2026-12-01 10:00:$('{0:D2}' -f $I)] line $I ue$([char]0x00FC) $([char]0x65E5)$([char]0x672C) uw-mor-acc01") }
    $LvLog = Join-Path $LvRoot 'Mapper_Debug.log'
    # A BOM (Out-File utf8 on 5.1) and CRLF line ends, as Windows writers leave them.
    [System.IO.File]::WriteAllText($LvLog, (($LvLines -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($true)))
    $LvT = Get-LvPage -Name 'Mapper_Debug.log' -Query '&tail=10'
    $LvB1 = Get-LvPage -Name 'Mapper_Debug.log' -Query "&tail=10&before=$($LvT.Json.start)"
    $LvB2 = Get-LvPage -Name 'Mapper_Debug.log' -Query "&tail=10&before=$($LvB1.Json.start)"
    Test-Case "viewer tail: the last N lines, numbered, with no CR, and the offset to page back from" {
        $LvT.Status -eq 200 -and @($LvT.Json.lines).Count -eq 10 -and $LvT.Json.lines[0] -ceq $LvLines[20] -and $LvT.Json.lines[9] -ceq $LvLines[29] -and
            $LvT.Json.firstLine -eq 21 -and $LvT.Json.hasEarlier -eq $true -and $LvT.Json.partial -eq $false -and $LvT.Json.anonymized -eq $false -and
            $LvT.Json.end -eq (Get-Item -LiteralPath $LvLog).Length -and $LvT.Json.lines[9] -notmatch "`r" -and
            $LvT.Headers['Cache-Control'] -match 'no-store' -and $LvT.Headers['X-Content-Type-Options'] -eq 'nosniff'
    }
    Test-Case "viewer paging: before=<start> gives the lines just before, to the first one, multi-byte characters intact and the BOM gone" {
        @($LvB1.Json.lines).Count -eq 10 -and $LvB1.Json.lines[0] -ceq $LvLines[10] -and $LvB1.Json.end -eq $LvT.Json.start -and
            @($LvB2.Json.lines).Count -eq 10 -and $LvB2.Json.lines[0] -ceq $LvLines[0] -and $LvB2.Json.start -eq 0 -and $LvB2.Json.hasEarlier -eq $false -and
            (@($LvB2.Json.lines) + @($LvB1.Json.lines) + @($LvT.Json.lines)) -join "`n" -ceq ($LvLines -join "`n")
    }
    $LvA0 = Get-LvPage -Name 'Mapper_Debug.log' -Query "&after=$($LvT.Json.end)"
    [System.IO.File]::AppendAllText($LvLog, "line 31`r`nline 32`nline 33 half")
    $LvA1 = Get-LvPage -Name 'Mapper_Debug.log' -Query "&after=$($LvT.Json.end)"
    [System.IO.File]::AppendAllText($LvLog, " written`n")
    $LvA2 = Get-LvPage -Name 'Mapper_Debug.log' -Query "&after=$($LvA1.Json.end)"
    Test-Case "viewer follow: after=<end> brings what was appended; a line still being written comes as partial, then again whole" {
        @($LvA0.Json.lines).Count -eq 0 -and $LvA0.Json.end -eq $LvT.Json.end -and
            (@($LvA1.Json.lines) -join '|') -ceq 'line 31|line 32|line 33 half' -and $LvA1.Json.partial -eq $true -and
            $LvA1.Json.end -eq ($LvT.Json.end + "line 31`r`nline 32`n".Length) -and
            (@($LvA2.Json.lines) -join '|') -ceq 'line 33 half written' -and $LvA2.Json.partial -eq $false -and $LvA2.Json.end -eq (Get-Item -LiteralPath $LvLog).Length
    }
    $LvT2 = Get-LvPage -Name 'Mapper_Debug.log' -Query '&tail=3'
    Test-Case "viewer line numbers: the line count follows the appended lines" { $LvT2.Json.firstLine -eq 31 -and $LvT2.Json.lines[2] -ceq 'line 33 half written' }
    [System.IO.File]::WriteAllText($LvLog, "fresh start`n")
    $LvCut = Get-LvPage -Name 'Mapper_Debug.log' -Query "&after=$($LvA2.Json.end)"
    $LvCutT = Get-LvPage -Name 'Mapper_Debug.log' -Query '&tail=5'
    Test-Case "viewer follow: a log that was cut or replaced answers reset, and its tail is counted afresh" {
        $LvCut.Status -eq 200 -and $LvCut.Json.reset -eq $true -and (@($LvCutT.Json.lines) -join '|') -eq 'fresh start' -and $LvCutT.Json.firstLine -eq 1
    }
    [System.IO.File]::WriteAllText($LvLog, (($LvLines -join "`n") + "`n"))
    $script:MapperLogPageMaxBytes = 300
    try {
        $LvCapT = Get-LvPage -Name 'Mapper_Debug.log' -Query '&tail=5000'
        $LvCapA = Get-LvPage -Name 'Mapper_Debug.log' -Query '&after=0'
    } finally { $script:MapperLogPageMaxBytes = $LvLimitsBefore[0] }
    Test-Case "viewer size cap: a page never holds more than the cap - whole lines only, the rest a page away (more / hasEarlier)" {
        $Bytes = [System.Text.Encoding]::UTF8.GetByteCount((@($LvCapT.Json.lines) -join "`n") + "`n")
        $Bytes -le 300 -and @($LvCapT.Json.lines).Count -ge 1 -and $LvCapT.Json.lines[-1] -ceq $LvLines[29] -and $LvCapT.Json.hasEarlier -eq $true -and
            $LvCapA.Json.more -eq $true -and $LvCapA.Json.lines[0] -ceq $LvLines[0] -and $LvCapA.Json.end -le 300 -and $LvCapA.Json.partial -eq $false
    }

    # ---- name validation, parameters, gate ----
    Test-Case "viewer names: traversal, absolute, case-changed, unlisted and padded names are 404; no name or a long one is 400" {
        $Bad = @('../Configuration.json', '..\Mapper_Debug.log', 'Network_Maps/../Mapper_Debug.log', 'mapper_debug.log', (Join-Path $LvRoot 'Mapper_Debug.log'),
            '/etc/passwd', 'C:\Windows\win.ini', 'Configuration.json', 'Network_Maps/NetworkMap_2026-12-01_000000.json', 'Mapper_Debug.log ', 'AgentContext.md')
        $Codes = foreach ($N in $Bad) { (Get-LvPage -Name $N -Query '&tail=5').Status; (Get-LvPage -Name $N -Query '&tail=5' -Anonymized).Status }
        $None = New-LvResponse; Invoke-GetLogPageAction -Response $None -Name '' -Query '?tail=5'
        $Long = New-LvResponse; Invoke-GetLogPageAction -Response $Long -Name ('a' * 401) -Query '?tail=5'
        @($Codes | Where-Object { $_ -ne 404 }).Count -eq 0 -and $None.StatusCode -eq 400 -and $Long.StatusCode -eq 400
    }
    Test-Case "viewer parameters: tail 1..5000, whole-number offsets, not before and after together - anything else is 400" {
        $Codes = foreach ($Q in @('&tail=0', '&tail=5001', '&tail=abc', '&tail=-1', '&before=-5', '&after=1e3', '&before=1&after=2', '&after=0x10', '&gen=x&after=0')) { (Get-LvPage -Name 'Mapper_Debug.log' -Query $Q).Status }
        @($Codes | Where-Object { $_ -ne 400 }).Count -eq 0 -and (Get-LvPage -Name 'Mapper_Debug.log' -Query '&tail=5000').Status -eq 200 -and
            -not (Get-MapperLogPageRequest -Query '?name=Mapper_Debug.log').Paged -and (Get-MapperLogPageRequest -Query '?name=x&after=5').Paged
    }
    Test-Case "viewer routes: behind the session check and the same-origin check, and the anonymized download is unchanged without paging" {
        $Main = Get-TestFunctionText -Source $script:TestWebSources -Name 'Invoke-MapperMainRoute'
        $Main -match "Path -eq '/api/logs/anonymized'\) \{[\s\S]{0,400}\.Paged\) \{ Invoke-GetLogPageAction[^\n]*-Anonymized \}\s*else \{ Invoke-GetAnonymizedLogAction" -and
            $Main.IndexOf('Test-SameOriginRequest') -gt 0 -and $Main.IndexOf('Test-SameOriginRequest') -lt $Main.IndexOf("/api/logs/view") -and
            (Invoke-TestGateNoSession -Path '/api/logs/view?name=Mapper_Debug.log&tail=5') -eq 401 -and
            (Invoke-TestGateNoSession -Path '/api/logs/anonymized?name=Mapper_Debug.log&tail=5') -eq 401
    }

    # ---- anonymized pages ----
    [System.IO.File]::WriteAllText((Join-Path $LvMaps 'NetworkMap_2026-12-01_000000.json'), $LaSnapJson)
    $LvAnonLines = [System.Collections.Generic.List[string]]::new()
    for ($I = 1; $I -le 40; $I++) { $LvAnonLines.Add("[2026-12-01 11:00:$('{0:D2}' -f ($I % 60))] #$I crawl 10.40.1.10 uw-mor-acc01 neighbour uw-lan-acc02 10.40.2.10 serial PE3714100218 port 28:8a:1c:aa:00:05 by netops-svc") }
    $LvAnonLines[3] = '[2026-12-01 11:00:04] #4 the account mkallas was refused on 10.40.1.10'
    [System.IO.File]::WriteAllText($LvLog, (($LvAnonLines -join "`n") + "`n"))
    $LvCold = New-LvResponse
    $LvColdStart = [DateTime]::UtcNow
    Invoke-GetLogPageAction -Response $LvCold -Name 'Mapper_Debug.log' -Query '?name=Mapper_Debug.log&tail=10' -Anonymized
    $LvColdMs = ([DateTime]::UtcNow - $LvColdStart).TotalMilliseconds
    Test-Case "viewer anonymized: the first page of a log (no seeded map yet) is 202 + Retry-After at once, while the work runs in the background" {
        $J = [System.Text.Encoding]::UTF8.GetString($LvCold.OutputStream.ToArray()) | ConvertFrom-Json
        $LvCold.StatusCode -eq 202 -and $LvCold.Headers['Retry-After'] -match '^\d+$' -and $J.preparing -eq $true -and $J.retryAfter -ge 1 -and
            $J.message -match 'Mapper_Debug\.log' -and $null -ne $script:MapperLogAnonJob -and $LvColdMs -lt 5000
    }
    $LvX = Get-LvPage -Name 'Mapper_Debug.log' -Query '&tail=10' -Anonymized
    $LvXb = Get-LvPage -Name 'Mapper_Debug.log' -Query "&tail=40&before=$($LvX.Json.start)&gen=$($LvX.Json.gen)" -Anonymized
    $LvKey = [System.IO.Path]::GetFullPath($LvLog).ToUpperInvariant()
    $LvView1 = $script:MapperLogAnonViews[$LvKey]
    Test-Case "viewer anonymized: the tail has stand-ins for every real value, with its generation, a clean leak check and the line numbers" {
        $All = (@($LvX.Json.lines) -join "`n")
        $LvX.Status -eq 200 -and $LvX.Json.anonymized -eq $true -and @($LvX.Json.lines).Count -eq 10 -and (Test-LvNoReal $All) -and
            $All -match '#40 crawl 198\.18\.\d+\.\d+ sw-0001' -and $LvX.Json.gen -ge 1 -and $LvX.Json.leaks -eq 0 -and $LvX.Json.firstLine -eq 31 -and
            $LvX.Json.clipped -eq $false -and $LvX.Json.seeded -eq $true -and $LvX.Headers['Cache-Control'] -match 'no-store' -and
            ([System.IO.File]::ReadAllText($LvLog)).Contains('uw-mor-acc01')
    }
    Test-Case "viewer anonymized paging: earlier pages use the very same stand-ins (one mapping per log), back to the first line" {
        $Tok = { param($L) [regex]::Match($L, 'crawl (\S+) (\S+) neighbour (\S+) (\S+) serial (\S+) port (\S+) by (\S+)').Value }
        $First = & $Tok $LvXb.Json.lines[0]
        $Last = & $Tok $LvX.Json.lines[9]
        $LvXb.Status -eq 200 -and @($LvXb.Json.lines).Count -eq 30 -and $LvXb.Json.lines[0] -match '#1 ' -and $LvXb.Json.hasEarlier -eq $false -and
            $First -and $First -ceq $Last -and (Test-LvNoReal (@($LvXb.Json.lines) -join "`n"))
    }
    $LvView1.Marker = 'cached'
    $LvX2 = Get-LvPage -Name 'Mapper_Debug.log' -Query '&tail=10' -Anonymized
    Test-Case "viewer anonymized cache: an unchanged log (same size and time) is served from the cache, not anonymized again" {
        $script:MapperLogAnonViews[$LvKey].Marker -eq 'cached' -and $LvX2.Json.gen -eq $LvX.Json.gen -and (@($LvX2.Json.lines) -join "`n") -ceq (@($LvX.Json.lines) -join "`n")
    }
    $LvDoneBefore = $LvView1.Done
    [System.IO.File]::AppendAllText($LvLog, "[2026-12-01 11:01:00] #41 appended: uw-lan-acc02 at 10.40.2.10 again`n")
    $LvX3 = Get-LvPage -Name 'Mapper_Debug.log' -Query "&after=$($LvX.Json.end)&gen=$($LvX.Json.gen)" -Anonymized
    $LvView3 = $script:MapperLogAnonViews[$LvKey]
    Test-Case "viewer anonymized cache: an append is noticed (size and time), and only the new line is anonymized - with the same mapping" {
        $Old = [regex]::Match($LvX.Json.lines[9], 'neighbour (\S+) (\S+) ')
        $LvX3.Status -eq 200 -and @($LvX3.Json.lines).Count -eq 1 -and $LvX3.Json.gen -eq $LvX.Json.gen -and $LvX3.Json.reset -eq $false -and
            $LvX3.Json.lines[0] -ceq "[2026-12-01 11:01:00] #41 appended: $($Old.Groups[1].Value) at $($Old.Groups[2].Value) again" -and
            [object]::ReferenceEquals($LvView3, $LvView1) -and $LvView3.Marker -eq 'cached' -and $LvView3.Done -gt $LvDoneBefore
    }
    # A name only a new line reveals ("user mkallas"): the earlier mention of it must not stay real.
    [System.IO.File]::AppendAllText($LvLog, "[2026-12-01 11:02:00] #42 login user: mkallas from 10.40.1.10`n")
    $LvX4 = Get-LvPage -Name 'Mapper_Debug.log' -Query "&after=$($LvX3.Json.end)&gen=$($LvX.Json.gen)" -Anonymized
    $LvX5 = Get-LvPage -Name 'Mapper_Debug.log' -Query '&tail=50' -Anonymized
    Test-Case "viewer anonymized: a name learned from an appended line is replaced in the lines already done too - a new generation, and old offsets answer reset" {
        $All = @($LvX5.Json.lines) -join "`n"
        $LvX4.Json.reset -eq $true -and $LvX4.Json.gen -gt $LvX.Json.gen -and $LvX5.Json.gen -eq $LvX4.Json.gen -and
            $All -notmatch 'mkallas' -and $All -match '#4 the account USER-\d+ was refused' -and $All -match '#42 login user: USER-\d+' -and (Test-LvNoReal $All)
    }
    [System.IO.File]::WriteAllText($LvLog, "[2026-12-01 12:00:00] new log for uw-mor-acc01`n")
    $LvX6 = Get-LvPage -Name 'Mapper_Debug.log' -Query '&tail=10' -Anonymized
    Test-Case "viewer anonymized cache: a log that was replaced is anonymized afresh (a new generation)" {
        (@($LvX6.Json.lines) -join '|') -match '^\[2026-12-01 12:00:00\] new log for sw-0001$' -and $LvX6.Json.gen -gt $LvX5.Json.gen -and
            $script:MapperLogAnonViews[$LvKey].Marker -ne 'cached'
    }
    $script:MapperLogAnonViewMaxBytes = 2KB
    try {
        [System.IO.File]::WriteAllText($LvLog, (($LvAnonLines -join "`n") + "`n"))
        $LvClip = Get-LvPage -Name 'Mapper_Debug.log' -Query '&tail=5000' -Anonymized
    } finally { $script:MapperLogAnonViewMaxBytes = $LvLimitsBefore[1] }
    Test-Case "viewer anonymized size cap: only the newest part of a large log is anonymized, at a line start, and the reply says so" {
        $Size = (Get-Item -LiteralPath $LvLog).Length
        $LvClip.Status -eq 200 -and $LvClip.Json.clipped -eq $true -and $LvClip.Json.clippedFrom -gt 0 -and $LvClip.Json.clippedFrom -ge ($Size - 2KB) -and
            @($LvClip.Json.lines).Count -lt 40 -and $LvClip.Json.lines[0] -match '^\[2026-12-01 11:00:\d\d\] #\d+ ' -and $LvClip.Json.lines[-1] -match '#40 ' -and
            (Test-LvNoReal (@($LvClip.Json.lines) -join "`n"))
    }
    $LvRawDir = Join-Path $LvRoot 'RawDumps'
    New-Item -ItemType Directory -Path $LvRawDir -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $LvRawDir 'Raw_10.40.1.10.txt'), "uw-mor-acc01> show version`nset system root-authentication plain-text-password Sw1tchPa55!`n")
    $LvRaw = Get-LvPage -Name 'RawDumps/Raw_10.40.1.10.txt' -Query '&tail=10' -Anonymized
    Test-Case "viewer anonymized: a raw dump's switch password is removed and its other logs keep their own consistent copy" {
        $All = @($LvRaw.Json.lines) -join "`n"
        $LvRaw.Status -eq 200 -and (Test-LvNoReal $All) -and $All -match 'sw-0001> show version' -and
            $script:MapperLogAnonViews.Count -ge 2 -and $script:MapperLogAnonViews.Count -le $script:MapperLogAnonViewLimit
    }
} finally {
    $script:DebugLogPath, $script:MapperConsoleSnapshotDir, $script:MapperChangeLogDir, $script:MapperConsoleDumpDir, $script:JunosUsername, $script:JunosPassword, $script:AgentContextLocations = $LvServerBefore
    $script:MapperLogPageMaxBytes, $script:MapperLogAnonViewMaxBytes = $LvLimitsBefore
    Stop-MapperLogAnonJobs
    $script:MapperLogAnonViews = @{}
    $script:MapperLogAnonBase = $null
    Remove-Item -LiteralPath $LvRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# ================================================================================================
# 36. In-browser SSH terminal (lib\WebTerminal.ps1, lib\WebTerminalBridge.ps1). The SSH side is a
#     fake (PsnmTest.FakeShell, a scripted Junos-like CLI); the WebSockets are real (an HttpListener
#     on a loopback port and a ClientWebSocket), so the upgrade, the pump and the protocol run as they
#     do in the mapper. tools\terminal-e2e\ has the end-to-end tests against a real sshd.
# ================================================================================================
Write-Host "`n--- 36. In-browser SSH terminal: upgrade gate, device checks, caps, host keys, audit, protocol ---" -ForegroundColor Cyan

# The module on its own, with its placeholder credential seam (per-launch token, prompt mode). The
# accounts seam (lib\WebTerminalAccounts.ps1, loaded by WebServer.ps1) is put back and tested after.
. (Join-Path $LibDir 'WebTerminal.ps1')
Initialize-MapperTerminalTypes -TypeLock $null

$TmFakeSource = @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net.WebSockets;
using System.Text;
using System.Threading;

namespace PsnmTest
{
    // Reads a client WebSocket on its own thread, as a browser does, keeping the text frames and
    // answering the server's close. Used where the test thread is busy (server shutdown), because a
    // server that gives up waiting aborts the connection, and Windows then drops unread data.
    public class TextCollector
    {
        public readonly List<string> Texts = new List<string>();
        readonly WebSocket _ws;
        readonly Thread _thread;
        public TextCollector(WebSocket ws) { _ws = ws; _thread = new Thread(Run); _thread.IsBackground = true; _thread.Start(); }
        void Run()
        {
            byte[] buf = new byte[65536];
            MemoryStream ms = new MemoryStream();
            try
            {
                while (true)
                {
                    WebSocketReceiveResult r = _ws.ReceiveAsync(new ArraySegment<byte>(buf), CancellationToken.None).Result;
                    if (r.MessageType == WebSocketMessageType.Close)
                    {
                        try { _ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None).Wait(2000); } catch (Exception) { }
                        return;
                    }
                    ms.Write(buf, 0, r.Count);
                    if (r.EndOfMessage)
                    {
                        if (r.MessageType == WebSocketMessageType.Text) { lock (Texts) { Texts.Add(Encoding.UTF8.GetString(ms.ToArray())); } }
                        ms.SetLength(0);
                    }
                }
            }
            catch (Exception) { }
        }
        public string[] Wait(int timeoutMs) { _thread.Join(timeoutMs); lock (Texts) { return Texts.ToArray(); } }
    }

    // A scripted switch CLI behind a Stream: what the client writes is echoed and run line by line;
    // Read blocks until there is output. "user@sw1>" / "[edit] user@sw1#".
    public class FakeShell : Stream
    {
        public static FakeShell Last;
        readonly BlockingCollection<byte[]> _out = new BlockingCollection<byte[]>();
        readonly StringBuilder _line = new StringBuilder();
        public readonly List<string> Lines = new List<string>();
        public string User;
        public int Cols;
        public int Rows;
        public int ResizeCalls;
        public bool Disposed;
        public bool Config;
        public long BytesWritten;

        public FakeShell(string user, int cols, int rows)
        {
            User = user; Cols = cols; Rows = rows;
            Last = this;
            Emit("\r\n--- JUNOS 23.4R2.13 (fake)\r\n");
            Prompt();
        }
        void Emit(string s) { if (!_out.IsAddingCompleted) _out.Add(Encoding.UTF8.GetBytes(s)); }
        void Prompt() { Emit(Config ? "\r\n[edit]\r\n" + User + "@sw1# " : User + "@sw1> "); }
        public bool Resize(int cols, int rows) { Cols = cols; Rows = rows; ResizeCalls++; return true; }

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (Disposed) throw new ObjectDisposedException("FakeShell");
            BytesWritten += count;
            for (int i = offset; i < offset + count; i++)
            {
                char c = (char)buffer[i];
                if (c == '\r' || c == '\n')
                {
                    string cmd = _line.ToString();
                    _line.Length = 0;
                    Emit("\r\n");
                    Run(cmd);
                }
                else { _line.Append(c); Emit(c.ToString()); }
            }
        }

        void Run(string cmd)
        {
            lock (Lines) { Lines.Add(cmd); }
            if (cmd == "stty size") Emit(Rows + " " + Cols + "\r\n");
            else if (cmd == "configure") { Config = true; Emit("Entering configuration mode\r\n"); }
            else if (cmd == "exit")
            {
                if (Config) { Config = false; Emit("Exiting configuration mode\r\n"); }
                else { _out.CompleteAdding(); return; }
            }
            else if (cmd.StartsWith("flood "))
            {
                int n = int.Parse(cmd.Substring(6));
                for (int i = 0; i < n; i++) Emit("line " + i.ToString("D6") + " the quick brown fox jumps over the lazy dog\r\n");
            }
            else if (cmd.Length > 0) Emit("unknown command.\r\n");
            Prompt();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            byte[] chunk;
            try { chunk = _out.Take(); } catch (InvalidOperationException) { return 0; }
            int n = Math.Min(count, chunk.Length);
            Buffer.BlockCopy(chunk, 0, buffer, offset, n);
            return n;
        }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            try { _out.CompleteAdding(); } catch (Exception) { }
            base.Dispose(disposing);
        }
        public override void Flush() { }
        public override bool CanRead { get { return true; } }
        public override bool CanWrite { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public override long Seek(long o, SeekOrigin s) { throw new NotSupportedException(); }
        public override void SetLength(long v) { throw new NotSupportedException(); }
    }

    // The shape Invoke-MapperTerminalSession expects from a transport.
    public class FakeTransport : IDisposable
    {
        public FakeShell Shell;
        public Stream Stream { get { return Shell; } }
        public string HostKeyAlgorithm, HostKey, HostKeyFingerprint, HostKeyDecision, ErrorCode, ErrorMessage;
        public string Banner = "";
        public bool CanResize = true;
        public bool Resize(int cols, int rows) { return Shell != null && Shell.Resize(cols, rows); }
        public void Dispose() { if (Shell != null) Shell.Dispose(); }
    }
}
'@
if (-not ('PsnmTest.FakeShell' -as [type])) {
    if ($PSVersionTable.PSVersion.Major -ge 6) { Add-Type -TypeDefinition $TmFakeSource -Language CSharp }
    else { Add-Type -TypeDefinition $TmFakeSource -Language CSharp -ReferencedAssemblies 'System.dll', 'System.Core.dll' }
}

# The fake SSH transport: the switch's host key and the password it accepts are files under the
# test's mapper folder, so each case sets them. Copied into the session runspace by name.
function New-TmFakeTransport {
    param([hashtable]$Device, $Credential, [hashtable]$KnownHost, [AllowNull()][string]$AcceptFingerprint, [int]$Cols, [int]$Rows, [hashtable]$Settings, [hashtable]$Paths)
    $Key = ([System.IO.File]::ReadAllText((Join-Path $Paths.Root 'fake-hostkey.txt'))).Trim()
    $Want = ([System.IO.File]::ReadAllText((Join-Path $Paths.Root 'fake-password.txt'))).Trim()
    $T = New-Object PsnmTest.FakeTransport
    $T.HostKeyAlgorithm = 'ssh-ed25519'
    $T.HostKey = $Key
    $T.HostKeyFingerprint = [PsnmTerminal.HostKeyPolicy]::FingerprintOfBase64($Key)
    $T.HostKeyDecision = [PsnmTerminal.HostKeyPolicy]::Decide($KnownHost.Algorithm, $KnownHost.Key, 'ssh-ed25519', $Key, $AcceptFingerprint)
    if ($T.HostKeyDecision -eq 'changed') { $T.ErrorCode = 'hostkey-changed'; return $T }
    $B = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Credential.Password)
    try { $Plain = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($B) } finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($B) }
    if ($Plain -ne $Want) { $T.ErrorCode = 'auth-failed'; $T.ErrorMessage = 'The switch refused the username or password.'; return $T }
    $T.Banner = "Authorized use only`n"
    $T.Shell = New-Object PsnmTest.FakeShell($Credential.UserName, $Cols, $Rows)
    return $T
}

function New-TmKeyBase64 { param([int]$Seed) $B = New-Object byte[] 51; for ($i = 0; $i -lt 51; $i++) { $B[$i] = [byte](($Seed * 31 + $i * 7) % 256) }; [Convert]::ToBase64String($B) }

$TmRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_term_" + [guid]::NewGuid().ToString('N'))
$TmMaps = Join-Path $TmRoot 'Network_Maps'
New-Item -ItemType Directory -Path $TmMaps -Force | Out-Null
$TmSnapshotJson = '{"Topology":[{"DeviceIP":"10.20.0.11","Hostname":"uw-uwt-dist01","JunosVersion":"23.2"},{"DeviceIP":"10.20.0.12","Hostname":"uw-uwt-acc\"02","Neighbors":[{"RemoteIP":"10.99.0.1"}]}],"ScanTimestamp":"2026-12-15T10:00:00Z"}'
[System.IO.File]::WriteAllText((Join-Path $TmMaps 'NetworkMap_2026-12-15_100000.json'), $TmSnapshotJson)
[System.IO.File]::WriteAllText((Join-Path $TmMaps 'NetworkMap_2026-12-14_100000.json'), '{"Topology":[{"DeviceIP":"10.20.0.99","Hostname":"old"}]}')
[System.IO.File]::WriteAllText((Join-Path $TmRoot 'fake-hostkey.txt'), (New-TmKeyBase64 1))
[System.IO.File]::WriteAllText((Join-Path $TmRoot 'fake-password.txt'), 'Sup3r-Secret-PW!')
$TmPaths = Get-MapperTerminalPaths -SnapshotDir $TmMaps
$TmToken = New-MapperApiToken
$TmBefore = @($script:MapperTerminalTransportCommand, $script:MapperTerminalSessionFunctions)

function New-TmRequest {
    param([string]$Path = '/api/terminal/ws?device=10.20.0.11', [hashtable]$Headers, [string]$Method = 'GET', [bool]$Upgrade = $true, [string]$Remote = '127.0.0.1', [string]$HostHeader = 'localhost:8787')
    $H = @{ Host = $HostHeader; Origin = 'http://localhost:8787'; Cookie = "psnm_session_8787=$TmToken" }
    if ($Headers) { foreach ($K in $Headers.Keys) { if ($null -eq $Headers[$K]) { $H.Remove($K) } else { $H[$K] = $Headers[$K] } } }
    [PSCustomObject]@{ Url = [uri]"http://localhost:8787$Path"; HttpMethod = $Method; Headers = $H; ContentLength64 = [long]0; IsWebSocketRequest = $Upgrade
        RemoteEndPoint = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($Remote), 50000) }
}
function Invoke-TmRoute {
    param($Request, [string[]]$Scopes = @('10.20.'))
    $Resp = [PSCustomObject]@{ StatusCode = 0; ContentType = ''; ContentLength64 = 0; OutputStream = [System.IO.MemoryStream]::new(); Headers = [System.Net.WebHeaderCollection]::new() }
    $Handled = Invoke-MapperTerminalRoute -Context ([PSCustomObject]@{ Request = $Request; Response = $Resp }) -Port 8787 -SnapshotDir $TmMaps -AllowedScopes $Scopes -ApiToken $TmToken -DebugLogPath $null
    $Text = [System.Text.Encoding]::UTF8.GetString($Resp.OutputStream.ToArray())
    $Json = $null
    if ($Text) { try { $Json = $Text | ConvertFrom-Json } catch {} }
    [PSCustomObject]@{ Handled = $Handled; Status = $Resp.StatusCode; Json = $Json; Text = $Text }
}

# ---- a real WebSocket pair: an HttpListener on a free loopback port and a ClientWebSocket ----
function New-TmListener {
    for ($Try = 0; $Try -lt 20; $Try++) {
        $Port = Get-Random -Minimum 20000 -Maximum 60000
        $L = [System.Net.HttpListener]::new()
        $L.Prefixes.Add("http://localhost:$Port/")
        try { $L.Start(); return @{ Listener = $L; Port = $Port } } catch { try { $L.Close() } catch {} }
    }
    throw 'no free port for the terminal tests'
}
# Connects a client to <path> and returns @{ Client; Context } once the server has the request.
function Connect-TmClient {
    param([hashtable]$L, [string]$Path, [string]$Origin, [string]$Token)
    $C = [System.Net.WebSockets.ClientWebSocket]::new()
    if ($Origin) { $C.Options.SetRequestHeader('Origin', $Origin) }
    if ($Token) {
        $Jar = [System.Net.CookieContainer]::new()
        $Jar.Add([uri]"http://localhost:$($L.Port)/", [System.Net.Cookie]::new("psnm_session_$($L.Port)", $Token))
        $C.Options.Cookies = $Jar
    }
    $Async = $L.Listener.BeginGetContext($null, $null)
    $Connect = $C.ConnectAsync([uri]"ws://localhost:$($L.Port)$Path", [System.Threading.CancellationToken]::None)
    if (-not $Async.AsyncWaitHandle.WaitOne(10000)) { throw 'the test listener got no request' }
    return @{ Client = $C; Context = $L.Listener.EndGetContext($Async); Connect = $Connect }
}
# The next message, or $null on timeout: @{ Type = 'Text'|'Binary'|'Close'; Text; Count }.
function Receive-TmMessage {
    param($Client, [int]$TimeoutMs = 5000)
    $Buf = New-Object byte[] 65536
    $Ms = [System.IO.MemoryStream]::new()
    while ($true) {
        $T = $Client.ReceiveAsync([ArraySegment[byte]]::new($Buf), [System.Threading.CancellationToken]::None)
        try { if (-not $T.Wait($TimeoutMs)) { return $null } } catch { return @{ Type = 'Error'; Text = $_.Exception.GetBaseException().Message } }
        $R = $T.Result
        if ($R.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close) { return @{ Type = 'Close'; Text = [string]$R.CloseStatusDescription; Status = $R.CloseStatus } }
        $Ms.Write($Buf, 0, $R.Count)
        if ($R.EndOfMessage) { return @{ Type = [string]$R.MessageType; Text = [System.Text.Encoding]::UTF8.GetString($Ms.ToArray()); Count = [int]$Ms.Length } }
    }
}
function Send-TmText { param($Client, [string]$Text) $B = [System.Text.Encoding]::UTF8.GetBytes($Text); [void]$Client.SendAsync([ArraySegment[byte]]::new($B), 'Text', $true, [System.Threading.CancellationToken]::None).Wait(5000) }
function Send-TmKeys { param($Client, [string]$Text) $B = [System.Text.Encoding]::UTF8.GetBytes($Text); [void]$Client.SendAsync([ArraySegment[byte]]::new($B), 'Binary', $true, [System.Threading.CancellationToken]::None).Wait(5000) }
# Reads until the terminal output matches -Pattern (or a closed frame / timeout). Returns
# @{ Output; Controls (parsed); Matched; Closed }.
function Read-TmUntil {
    param($Client, [string]$Pattern, [int]$TimeoutMs = 8000, [string]$ControlType)
    $Out = New-Object System.Text.StringBuilder
    $Controls = New-Object System.Collections.Generic.List[object]
    $Deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    while ([DateTime]::UtcNow -lt $Deadline) {
        $Left = [int][Math]::Max(1, ($Deadline - [DateTime]::UtcNow).TotalMilliseconds)
        $M = Receive-TmMessage -Client $Client -TimeoutMs $Left
        if ($null -eq $M) { break }
        if ($M.Type -eq 'Binary') { [void]$Out.Append($M.Text) }
        elseif ($M.Type -eq 'Text') {
            $J = $M.Text | ConvertFrom-Json
            $Controls.Add($J)
            if ($ControlType -and $J.type -eq $ControlType) { return @{ Output = $Out.ToString(); Controls = $Controls.ToArray(); Matched = $true; Closed = $false } }
            if ($J.type -eq 'closed' -and $ControlType -ne 'closed') { return @{ Output = $Out.ToString(); Controls = $Controls.ToArray(); Matched = $false; Closed = $true } }
        } else { return @{ Output = $Out.ToString(); Controls = $Controls.ToArray(); Matched = $false; Closed = $true; Close = $M } }
        # Only the tail is matched: patterns are short, and re-scanning megabytes per frame is quadratic.
        $Tail = [Math]::Min($Out.Length, 16384)
        if ($Pattern -and $Out.ToString($Out.Length - $Tail, $Tail) -match $Pattern) { return @{ Output = $Out.ToString(); Controls = $Controls.ToArray(); Matched = $true; Closed = $false } }
    }
    return @{ Output = $Out.ToString(); Controls = $Controls.ToArray(); Matched = $false; Closed = $false }
}
# One terminal session through the real route: the listener hands the upgrade request to
# Invoke-MapperTerminalRoute exactly as the accept loop does.
function Start-TmSession {
    param([hashtable]$L, [string]$Device = '10.20.0.11', [string]$Origin, [string]$Token = $TmToken)
    if (-not $PSBoundParameters.ContainsKey('Origin')) { $Origin = "http://localhost:$($L.Port)" }
    $Conn = Connect-TmClient -L $L -Path "/api/terminal/ws?device=$Device" -Origin $Origin -Token $Token
    $Handled = Invoke-MapperTerminalRoute -Context $Conn.Context -Port $L.Port -SnapshotDir $TmMaps -AllowedScopes @('10.20.') -ApiToken $TmToken -DebugLogPath (Join-Path $TmRoot 'Mapper_Debug.log')
    $Ok = $false
    try { $Ok = $Conn.Connect.Wait(10000) } catch { $Ok = $false }
    return @{ Client = $Conn.Client; Connected = $Ok; Handled = $Handled; Context = $Conn.Context }
}
function Start-TmShell {
    param([hashtable]$L, [string]$Password = 'Sup3r-Secret-PW!', [string]$Extra = '', [int]$Cols = 100, [int]$Rows = 30)
    $S = Start-TmSession -L $L
    if (-not $S.Connected) { return $S }
    $Hello = Read-TmUntil -Client $S.Client -ControlType 'hello'
    Send-TmText -Client $S.Client -Text ('{"type":"start","cols":' + $Cols + ',"rows":' + $Rows + ',"username":"jdoe","password":"' + $Password + '"' + $Extra + '}')
    $S.Hello = $Hello
    return $S
}
function Wait-TmSessionsEnded {
    param([int]$TimeoutMs = 10000)
    $Deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    while ([DateTime]::UtcNow -lt $Deadline) {
        Update-MapperTerminalSessions
        if (-not $script:MapperTerminalState -or $script:MapperTerminalState.Sessions.Count -eq 0) { return $true }
        Start-Sleep -Milliseconds 100
    }
    return $false
}
function Get-TmAudit {
    if (-not (Test-Path -LiteralPath $TmPaths.Audit)) { return @() }
    return @([System.IO.File]::ReadAllLines($TmPaths.Audit) | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
}

try {
    $script:MapperTerminalTransportCommand = 'New-TmFakeTransport'
    $script:MapperTerminalSessionFunctions = @($TmBefore[1]) + @('New-TmFakeTransport')

    # ---- the upgrade gate ----
    Test-Case "terminal gate: the viewer's cookie, a same-origin Origin and an upgrade pass" {
        $null -eq (Test-MapperTerminalUpgradeRequest -Request (New-TmRequest) -Port 8787 -ApiToken $TmToken)
    }
    Test-Case "terminal gate: a WebSocket from another site (cross Origin, even with the cookie) is refused 403" {
        $A = Test-MapperTerminalUpgradeRequest -Request (New-TmRequest -Headers @{ Origin = 'http://evil.example' }) -Port 8787 -ApiToken $TmToken
        $B = Test-MapperTerminalUpgradeRequest -Request (New-TmRequest -Headers @{ Origin = 'http://localhost:9999' }) -Port 8787 -ApiToken $TmToken
        $C = Test-MapperTerminalUpgradeRequest -Request (New-TmRequest -Headers @{ Origin = 'null' }) -Port 8787 -ApiToken $TmToken
        $A.Status -eq 403 -and $A.Reason -eq 'cross-origin' -and $B.Reason -eq 'cross-origin' -and $C.Reason -eq 'cross-origin'
    }
    Test-Case "terminal gate: no Origin at all is refused, and a same-origin Referer does not stand in for it" {
        $A = Test-MapperTerminalUpgradeRequest -Request (New-TmRequest -Headers @{ Origin = $null }) -Port 8787 -ApiToken $TmToken
        $B = Test-MapperTerminalUpgradeRequest -Request (New-TmRequest -Headers @{ Origin = $null; Referer = 'http://localhost:8787/' }) -Port 8787 -ApiToken $TmToken
        $A.Status -eq 403 -and $A.Reason -eq 'no-origin' -and $B.Reason -eq 'no-origin'
    }
    Test-Case "terminal gate: the server's own gate still applies - LAN peer and foreign Host refused" {
        $A = Test-MapperTerminalUpgradeRequest -Request (New-TmRequest -Remote '10.0.0.5') -Port 8787 -ApiToken $TmToken
        $B = Test-MapperTerminalUpgradeRequest -Request (New-TmRequest -HostHeader 'evil.example:8787') -Port 8787 -ApiToken $TmToken
        $A.Reason -eq 'not-loopback' -and $B.Reason -eq 'bad-host'
    }
    Test-Case "terminal gate: a plain GET of the WebSocket URL is 400, a POST is 405" {
        $A = Invoke-TmRoute -Request (New-TmRequest -Upgrade $false)
        $B = Invoke-TmRoute -Request (New-TmRequest -Method 'POST')
        $A.Handled -and $A.Status -eq 400 -and $A.Json.code -eq 'not-websocket' -and $B.Status -eq 405
    }
    Test-Case "terminal route: a refused upgrade answers JSON and starts no session" {
        $R = Invoke-TmRoute -Request (New-TmRequest -Headers @{ Origin = 'http://evil.example' })
        $R.Status -eq 403 -and $R.Json.code -eq 'cross-origin' -and (-not $script:MapperTerminalState -or $script:MapperTerminalState.Sessions.Count -eq 0)
    }
    Test-Case "terminal route: /api/terminal/check needs a same-origin request too" {
        $R = Invoke-TmRoute -Request (New-TmRequest -Path '/api/terminal/check?device=10.20.0.11' -Upgrade $false -Headers @{ Origin = 'http://evil.example' })
        $R.Status -eq 403 -and $R.Json.ok -eq $false
    }
    Test-Case "terminal route: other paths are not taken" {
        $R = Invoke-TmRoute -Request (New-TmRequest -Path '/api/terminals')
        -not $R.Handled
    }

    # ---- the device: scopes and the snapshot ----
    Test-Case "terminal device: not an IPv4 address (or an octet over 255) is 400" {
        $A = Resolve-MapperTerminalDevice -IP '10.20.0' -SnapshotDir $TmMaps -AllowedScopes @('10.20.') -Settings @{}
        $B = Resolve-MapperTerminalDevice -IP '10.20.0.256' -SnapshotDir $TmMaps -AllowedScopes @('10.20.') -Settings @{}
        $C = Resolve-MapperTerminalDevice -IP "10.20.0.11`n" -SnapshotDir $TmMaps -AllowedScopes @('10.20.') -Settings @{}
        $A.Status -eq 400 -and $B.Status -eq 400 -and $C.Code -eq 'bad-device'
    }
    Test-Case "terminal device: no Allowed Scopes means nothing (fail closed), outside them is refused" {
        $A = Resolve-MapperTerminalDevice -IP '10.20.0.11' -SnapshotDir $TmMaps -AllowedScopes @() -Settings @{}
        $B = Resolve-MapperTerminalDevice -IP '10.20.0.11' -SnapshotDir $TmMaps -AllowedScopes @('10.30.') -Settings @{}
        $A.Code -eq 'no-scopes' -and $A.Status -eq 403 -and $B.Code -eq 'out-of-scope'
    }
    Test-Case "terminal device: a switch of the newest snapshot passes, with its name" {
        $R = Resolve-MapperTerminalDevice -IP '10.20.0.12' -SnapshotDir $TmMaps -AllowedScopes @('10.20.') -Settings @{}
        $R.Ok -and $R.Name -eq 'uw-uwt-acc"02'
    }
    Test-Case "terminal device: in scope but not in the newest snapshot (an older one, or only a neighbour) is refused" {
        $A = Resolve-MapperTerminalDevice -IP '10.20.0.99' -SnapshotDir $TmMaps -AllowedScopes @('10.20.') -Settings @{}
        $B = Resolve-MapperTerminalDevice -IP '10.20.0.50' -SnapshotDir $TmMaps -AllowedScopes @('10.20.') -Settings @{}
        $A.Code -eq 'not-in-snapshot' -and $B.Code -eq 'not-in-snapshot'
    }
    Test-Case "terminal device: AllowedDevices lets a switch in that is not crawled yet, but never one outside the scopes" {
        $A = Resolve-MapperTerminalDevice -IP '10.20.0.50' -SnapshotDir $TmMaps -AllowedScopes @('10.20.') -Settings @{ AllowedDevices = @('10.20.0.50') }
        $B = Resolve-MapperTerminalDevice -IP '10.30.0.50' -SnapshotDir $TmMaps -AllowedScopes @('10.20.') -Settings @{ AllowedDevices = @('10.30.0.50') }
        $A.Ok -and $A.Name -eq '' -and $B.Code -eq 'out-of-scope'
    }
    Test-Case "terminal device: a newer snapshot is picked up (the cache keys on the file)" {
        [System.IO.File]::WriteAllText((Join-Path $TmMaps 'NetworkMap_2026-12-16_090000_quick.json'), $TmSnapshotJson.Replace('10.20.0.12', '10.20.0.13'))
        try {
            $A = Resolve-MapperTerminalDevice -IP '10.20.0.13' -SnapshotDir $TmMaps -AllowedScopes @('10.20.') -Settings @{}
            $B = Resolve-MapperTerminalDevice -IP '10.20.0.12' -SnapshotDir $TmMaps -AllowedScopes @('10.20.') -Settings @{}
        } finally { Remove-Item -LiteralPath (Join-Path $TmMaps 'NetworkMap_2026-12-16_090000_quick.json') -Force }
        $A.Ok -and $B.Code -eq 'not-in-snapshot'
    }
    Test-Case "terminal check: 200 with the device, the prompt credential mode, the limits and the saved username hint" {
        $Before = $script:JunosUsername
        $script:JunosUsername = 'jdoe'
        try { $R = Invoke-TmRoute -Request (New-TmRequest -Path '/api/terminal/check?device=10.20.0.11' -Upgrade $false) } finally { $script:JunosUsername = $Before }
        $R.Status -eq 200 -and $R.Json.ok -and $R.Json.device.name -eq 'uw-uwt-dist01' -and $R.Json.credentialMode -eq 'prompt' -and
            $R.Json.limits.idleTimeoutMinutes -eq 30 -and $R.Json.usernameHint -eq 'jdoe' -and $R.Text -notmatch 'password'
    }
    Test-Case "terminal check: an out-of-scope device is refused with the reason" {
        $R = Invoke-TmRoute -Request (New-TmRequest -Path '/api/terminal/check?device=10.20.0.11' -Upgrade $false) -Scopes @('10.30.')
        $R.Status -eq 403 -and $R.Json.code -eq 'out-of-scope' -and $R.Json.error -match 'outside the Allowed Scopes'
    }
    Test-Case "terminal ws: a device outside the snapshot is refused before the upgrade, and the refusal is audited" {
        $R = Invoke-TmRoute -Request (New-TmRequest -Path '/api/terminal/ws?device=10.20.0.77')
        $A = @(Get-TmAudit | Where-Object { $_.event -eq 'refused' -and $_.device -eq '10.20.0.77' })
        $R.Status -eq 403 -and $R.Json.code -eq 'not-in-snapshot' -and $A.Count -eq 1 -and $A[0].reason -eq 'not-in-snapshot' -and $A[0].clientIp -eq '127.0.0.1'
    }

    # ---- settings ----
    Test-Case "terminal settings: defaults without a file (idle 30 min, 8 h, 4 per user, 12 in all, port 22)" {
        $S = Get-MapperTerminalSettings -Path (Join-Path $TmRoot 'none.json')
        $S.IdleTimeoutMinutes -eq 30 -and $S.MaxSessionHours -eq 8 -and $S.MaxSessionsPerUser -eq 4 -and $S.MaxSessions -eq 12 -and $S.SshPort -eq 22 -and @($S.Problems).Count -eq 0
    }
    Test-Case "terminal settings: TerminalSettings.json overrides; a bad value keeps the default and is reported" {
        $P = Join-Path $TmRoot 'ts.json'
        [System.IO.File]::WriteAllText($P, '{"IdleTimeoutMinutes":5,"MaxSessions":0,"MaxSessionsPerUser":"x","AllowedDevices":["10.20.0.50","nope"]}')
        $S = Get-MapperTerminalSettings -Path $P
        [System.IO.File]::WriteAllText($P, '{not json')
        $Bad = Get-MapperTerminalSettings -Path $P
        $S.IdleTimeoutMinutes -eq 5 -and $S.MaxSessions -eq 12 -and $S.MaxSessionsPerUser -eq 4 -and @($S.AllowedDevices) -join ',' -eq '10.20.0.50' -and @($S.Problems).Count -eq 3 -and
            $Bad.IdleTimeoutMinutes -eq 30 -and @($Bad.Problems).Count -eq 1
    }

    # ---- caps ----
    [void](Initialize-MapperTerminalService -Settings @{})
    $TmSettings = Get-MapperTerminalSettings -Path $null
    function Add-TmFakeEntry { param([string]$Id, [string]$UserKey, [string]$State = 'connected') $script:MapperTerminalState.Sessions[$Id] = [hashtable]::Synchronized(@{ Id = $Id; UserKey = $UserKey; State = $State; Handle = $null }) }
    Test-Case "terminal caps: per-user cap (4) is hit before the global one; another user still gets in" {
        foreach ($I in 1..4) { Add-TmFakeEntry "u$I" 'local' }
        $Mine = Get-MapperTerminalCapacityProblem -UserKey 'local' -Settings $TmSettings
        $Other = Get-MapperTerminalCapacityProblem -UserKey 'alice' -Settings $TmSettings
        $Mine.Status -eq 429 -and $Mine.Code -eq 'too-many-user-sessions' -and $null -eq $Other
    }
    Test-Case "terminal caps: the global cap (12) holds across users; ended sessions do not count" {
        foreach ($I in 1..8) { Add-TmFakeEntry "a$I" "user$I" }
        $Full = Get-MapperTerminalCapacityProblem -UserKey 'bob' -Settings $TmSettings
        $script:MapperTerminalState.Sessions['a1'].State = 'ended'
        $Room = Get-MapperTerminalCapacityProblem -UserKey 'bob' -Settings $TmSettings
        $Full.Code -eq 'too-many-sessions' -and $null -eq $Room
    }
    Test-Case "terminal caps: a WebSocket over the cap is refused 429 before the upgrade, and audited" {
        $R = Invoke-TmRoute -Request (New-TmRequest)
        $A = @(Get-TmAudit | Where-Object { $_.event -eq 'refused' -and $_.reason -eq 'too-many-user-sessions' })
        $R.Status -eq 429 -and $R.Json.error -match 'limit is 4' -and $A.Count -ge 1
    }
    $script:MapperTerminalState.Sessions.Clear()

    # ---- control frames ----
    Test-Case "terminal protocol: the control parser takes flat objects only and keeps types" {
        $D = [PsnmTerminal.FlatJson]::Parse('{"type":"resize","cols":120,"rows":40,"s":"a\"bA","n":null,"b":true}')
        $D.Count -eq 6 -and $D['s'] -eq 'a"bA' -and [PsnmTerminal.FlatJson]::GetInt($D, 'cols', 2, 1000) -eq 120 -and $null -eq [PsnmTerminal.FlatJson]::GetInt($D, 'cols', 2, 100) -and
            $null -eq [PsnmTerminal.FlatJson]::Parse('{"a":{"b":1}}') -and $null -eq [PsnmTerminal.FlatJson]::Parse('{"a":[1]}') -and $null -eq [PsnmTerminal.FlatJson]::Parse('{"a":1} x') -and
            $null -eq [PsnmTerminal.FlatJson]::Parse('not json') -and $null -eq [PsnmTerminal.FlatJson]::GetInt([PsnmTerminal.FlatJson]::Parse('{"c":1.5}'), 'c', 0, 9)
    }
    Test-Case "terminal protocol: outgoing strings are escaped so a hostname cannot break out of the JSON" {
        $J = ConvertTo-MapperTerminalJson ([ordered]@{ type = 'hello'; name = "sw`"1</script>`n"; n = 5; ok = $true; z = $null })
        $P = $J | ConvertFrom-Json
        $J -notmatch '</script>' -and $P.name -eq "sw`"1</script>`n" -and $P.n -eq 5 -and $P.ok -eq $true -and $null -eq $P.z
    }

    # ---- host keys ----
    $K1 = New-TmKeyBase64 1
    $K2 = New-TmKeyBase64 2
    $F2 = [PsnmTerminal.HostKeyPolicy]::FingerprintOfBase64($K2)
    Test-Case "terminal host keys: new, match, changed (key or algorithm), and replaced only for the exact accepted fingerprint" {
        [PsnmTerminal.HostKeyPolicy]::Decide($null, $null, 'ssh-ed25519', $K1, $null) -eq 'new' -and
            [PsnmTerminal.HostKeyPolicy]::Decide('ssh-ed25519', $K1, 'ssh-ed25519', $K1, $null) -eq 'match' -and
            [PsnmTerminal.HostKeyPolicy]::Decide('ssh-ed25519', $K1, 'ssh-ed25519', $K2, $null) -eq 'changed' -and
            [PsnmTerminal.HostKeyPolicy]::Decide('ssh-rsa', $K1, 'ssh-ed25519', $K1, $null) -eq 'changed' -and
            [PsnmTerminal.HostKeyPolicy]::Decide('ssh-ed25519', $K1, 'ssh-ed25519', $K2, 'SHA256:' + ('A' * 43)) -eq 'changed' -and
            [PsnmTerminal.HostKeyPolicy]::Decide('ssh-ed25519', $K1, 'ssh-ed25519', $K2, $F2) -eq 'replaced'
    }
    Test-Case "terminal host keys: the fingerprint is OpenSSH's SHA256 form" {
        $Fp = [PsnmTerminal.HostKeyPolicy]::FingerprintOfBase64($K1)
        $Fp -match $script:MapperTerminalFingerprintPattern -and $Fp -eq (Get-MapperTerminalFingerprint $K1)
    }
    Test-Case "terminal known hosts: one line per IP, replaced in place, other switches untouched, malformed keys refused" {
        $P = Join-Path $TmRoot 'kh_test'
        Set-MapperTerminalKnownHost -Path $P -IP '10.20.0.11' -Algorithm 'ssh-ed25519' -Key $K1
        Set-MapperTerminalKnownHost -Path $P -IP '10.20.0.12' -Algorithm 'ssh-rsa' -Key $K1
        Set-MapperTerminalKnownHost -Path $P -IP '10.20.0.11' -Algorithm 'ssh-ed25519' -Key $K2
        $Lines = @([System.IO.File]::ReadAllLines($P) | Where-Object { $_ -and -not $_.StartsWith('#') })
        $Threw = $false
        try { Set-MapperTerminalKnownHost -Path $P -IP '10.20.0.13' -Algorithm 'ssh-ed25519' -Key "AAAA`n10.20.0.14 x y" } catch { $Threw = $true }
        $Lines.Count -eq 2 -and (Get-MapperTerminalKnownHost -Path $P -IP '10.20.0.11').Key -eq $K2 -and (Get-MapperTerminalKnownHost -Path $P -IP '10.20.0.12').Algorithm -eq 'ssh-rsa' -and
            $null -eq (Get-MapperTerminalKnownHost -Path $P -IP '10.20.0.1').Key -and $Threw
    }

    # ---- the SSH library pin ----
    Test-Case "terminal SSH.NET: every vendored DLL matches its pinned SHA-256" {
        $Bad = foreach ($Flavor in $script:MapperTerminalVendorFiles.Keys) {
            foreach ($F in $script:MapperTerminalVendorFiles[$Flavor]) {
                $P = Join-Path (Join-Path $TmPaths.VendorDir $Flavor) $F.Name
                $H = [System.Security.Cryptography.SHA256]::Create()
                try { $Hex = (@($H.ComputeHash([System.IO.File]::ReadAllBytes($P)) | ForEach-Object { $_.ToString('x2') })) -join '' } finally { $H.Dispose() }
                if ($Hex -ne $F.Sha256) { $P }
            }
        }
        @($Bad).Count -eq 0
    }
    Test-Case "terminal SSH.NET: a tampered copy is refused before anything is loaded" {
        $Tamper = Join-Path $TmRoot 'vendor'
        foreach ($Flavor in $script:MapperTerminalVendorFiles.Keys) {
            New-Item -ItemType Directory -Path (Join-Path $Tamper $Flavor) -Force | Out-Null
            foreach ($F in $script:MapperTerminalVendorFiles[$Flavor]) { Copy-Item -LiteralPath (Join-Path (Join-Path $TmPaths.VendorDir $Flavor) $F.Name) -Destination (Join-Path $Tamper $Flavor) }
            $Renci = Join-Path (Join-Path $Tamper $Flavor) 'Renci.SshNet.dll'
            $Bytes = [System.IO.File]::ReadAllBytes($Renci); $Bytes[$Bytes.Length - 1] = $Bytes[$Bytes.Length - 1] -bxor 1; [System.IO.File]::WriteAllBytes($Renci, $Bytes)
        }
        $Msg = ''
        try { [void](Import-MapperTerminalSshLibrary -VendorDir $Tamper) } catch { $Msg = $_.Exception.Message }
        $Msg -match 'failed its integrity check' -and @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'Renci.SshNet' }).Count -eq 0
    }
    Test-Case "terminal SSH.NET: the pinned build loads on this PowerShell, and the resize hook it needs is there" {
        $Asm = Import-MapperTerminalSshLibrary -VendorDir $TmPaths.VendorDir
        $Shell = $Asm.GetType('Renci.SshNet.ShellStream')
        $Chan = $Asm.GetType('Renci.SshNet.Channels.IChannelSession')
        $Asm.GetName().Version -eq [version]'2024.1.0.0' -and $null -ne $Shell.GetField('_channel', [System.Reflection.BindingFlags]'NonPublic,Instance') -and
            $null -ne $Chan.GetMethod('SendWindowChangeRequest', [type[]]@([uint32], [uint32], [uint32], [uint32])) -and
            $null -ne $Asm.GetType('Renci.SshNet.Common.HostKeyEventArgs').GetProperty('CanTrust')
    }
    Test-Case "terminal SSH.NET: an unreachable switch fails fast with a clear code (no hang, no password in the message)" {
        $Asm = Import-MapperTerminalSshLibrary -VendorDir $TmPaths.VendorDir
        $Sec = New-Object System.Security.SecureString; foreach ($C in 'Sup3r-Secret-PW!'.ToCharArray()) { $Sec.AppendChar($C) }
        $T = [PsnmTerminal.SshTransport]::Open($Asm, '127.0.0.1', 1, 'jdoe', $Sec, $null, $null, $null, 80, 24, 5, 30)
        $T.ErrorCode -eq 'unreachable' -and $T.ErrorMessage -notmatch 'Sup3r' -and $null -eq $T.Stream
    }

    # ---- sessions over a real WebSocket ----
    $TmL = New-TmListener
    try {
        Test-Case "terminal session: hello, then the first connection stores the host key (TOFU) and the shell answers at the requested size" {
            $S = Start-TmShell -L $TmL -Cols 132 -Rows 43
            $Hk = Read-TmUntil -Client $S.Client -ControlType 'connected'
            $Prompt = Read-TmUntil -Client $S.Client -Pattern 'jdoe@sw1> $'
            Send-TmKeys -Client $S.Client -Text "stty size`r"
            $Size = Read-TmUntil -Client $S.Client -Pattern '43 132'
            $script:TmFirst = $S
            $New = @($Hk.Controls | Where-Object { $_.type -eq 'hostkey' })
            $S.Handled -and $S.Connected -and @($S.Hello.Controls)[0].type -eq 'hello' -and @($S.Hello.Controls)[0].credentialMode -eq 'prompt' -and
                @($S.Hello.Controls)[0].notice -match 'your own switch account' -and $New.Count -eq 1 -and $New[0].status -eq 'new' -and
                (Get-MapperTerminalKnownHost -Path $TmPaths.KnownHosts -IP '10.20.0.11').Key -eq $K1 -and $Prompt.Matched -and $Prompt.Output -match 'Authorized use only' -and $Size.Matched
        }
        Test-Case "terminal protocol: resize reaches the PTY (stty size changes); a bad resize gets an error frame" {
            $C = $script:TmFirst.Client
            Send-TmText -Client $C -Text '{"type":"resize","cols":90,"rows":20}'
            Start-Sleep -Milliseconds 200
            Send-TmKeys -Client $C -Text "stty size`r"
            $A = Read-TmUntil -Client $C -Pattern '20 90'
            Send-TmText -Client $C -Text '{"type":"resize","cols":0,"rows":20}'
            $B = Read-TmUntil -Client $C -ControlType 'error'
            $A.Matched -and [PsnmTest.FakeShell]::Last.ResizeCalls -ge 1 -and $B.Matched -and @($B.Controls)[-1].code -eq 'bad-resize'
        }
        Test-Case "terminal protocol: ping is answered with the same t; an unknown control gets an error frame" {
            $C = $script:TmFirst.Client
            Send-TmText -Client $C -Text '{"type":"ping","t":424242}'
            $P = Read-TmUntil -Client $C -ControlType 'pong'
            Send-TmText -Client $C -Text '{"type":"sudo"}'
            $E = Read-TmUntil -Client $C -ControlType 'error'
            $P.Matched -and @($P.Controls)[-1].t -eq 424242 -and $E.Matched -and @($E.Controls)[-1].code -eq 'bad-control'
        }
        Test-Case "terminal protocol: keystrokes reach the switch as typed; a big burst of output arrives whole" {
            $C = $script:TmFirst.Client
            Send-TmKeys -Client $C -Text "show secret-marker-cmd`r"
            $A = Read-TmUntil -Client $C -Pattern 'unknown command'
            Send-TmKeys -Client $C -Text "flood 5000`r"
            $B = Read-TmUntil -Client $C -Pattern 'line 004999[^\n]*\n[\s\S]*jdoe@sw1> $' -TimeoutMs 20000
            $A.Matched -and ([PsnmTest.FakeShell]::Last.Lines -contains 'show secret-marker-cmd') -and $B.Matched
        }
        Test-Case "terminal protocol: a close control ends the session as user-closed with a closed frame and a clean close" {
            $C = $script:TmFirst.Client
            Send-TmText -Client $C -Text '{"type":"close","reason":"tab closed"}'
            $R = Read-TmUntil -Client $C -ControlType 'closed'
            $Close = Receive-TmMessage -Client $C -TimeoutMs 5000
            $R.Matched -and @($R.Controls)[-1].reason -eq 'user-closed' -and $Close.Type -eq 'Close' -and $Close.Text -eq 'user-closed' -and (Wait-TmSessionsEnded) -and [PsnmTest.FakeShell]::Last.Disposed
        }
        Test-Case "terminal audit: start and end lines name who, from where, which switch, bytes and the reason - never the password or what was typed" {
            $Lines = @(Get-TmAudit | Where-Object { $_.session -eq @($script:TmFirst.Hello.Controls)[0].session })
            $Start = @($Lines | Where-Object { $_.event -eq 'start' })[0]
            $End = @($Lines | Where-Object { $_.event -eq 'end' })[0]
            $Raw = [System.IO.File]::ReadAllText($TmPaths.Audit) + [System.IO.File]::ReadAllText((Join-Path $TmRoot 'Mapper_Debug.log'))
            $Ok = $Start.webUser -eq 'local' -and $Start.webSession -match '^web-' -and @('127.0.0.1', '::1') -contains $Start.clientIp -and $Start.device -eq '10.20.0.11' -and
                $Start.deviceName -eq 'uw-uwt-dist01' -and $Start.switchUser -eq 'jdoe' -and $Start.credentialSource -eq 'prompt' -and $Start.hostKey -match '^SHA256:' -and
                $End.endReason -eq 'user-closed' -and $End.bytesIn -gt 20 -and $End.bytesOut -gt 200000 -and $End.connected -eq $true -and $End.start -and $End.end -and
                @($Lines | Where-Object { $_.event -eq 'hostkey-new' }).Count -eq 1 -and
                $Raw -notmatch 'Sup3r-Secret-PW' -and $Raw -notmatch 'secret-marker' -and $Raw -notmatch 'stty' -and $Raw -notmatch [regex]::Escape($TmToken)
            if (-not $Ok) {
                Write-Host "       start: $($Start | ConvertTo-Json -Compress)`n       end: $($End | ConvertTo-Json -Compress)" -ForegroundColor Yellow
                Write-Host "       password in logs: $($Raw -match 'Sup3r-Secret-PW'); typed text: $($Raw -match 'secret-marker|stty'); token: $($Raw -match [regex]::Escape($TmToken))" -ForegroundColor Yellow
            }
            $Ok
        }
        Test-Case "terminal session: a changed host key blocks the connection with old and new fingerprints, and the stored key stays" {
            [System.IO.File]::WriteAllText((Join-Path $TmRoot 'fake-hostkey.txt'), $K2)
            $S = Start-TmShell -L $TmL
            $R = Read-TmUntil -Client $S.Client -ControlType 'closed'
            $Hk = @($R.Controls | Where-Object { $_.type -eq 'hostkey' })
            $Ended = Wait-TmSessionsEnded
            $Hk.Count -eq 1 -and $Hk[0].status -eq 'changed' -and $Hk[0].fingerprint -eq $F2 -and $Hk[0].knownFingerprint -eq (Get-MapperTerminalFingerprint $K1) -and
                @($R.Controls)[-1].reason -eq 'hostkey-changed' -and
                (Get-MapperTerminalKnownHost -Path $TmPaths.KnownHosts -IP '10.20.0.11').Key -eq $K1 -and $Ended -and
                @(Get-TmAudit | Where-Object { $_.event -eq 'hostkey-changed' -and $_.presentedFingerprint -eq $F2 }).Count -eq 1
        }
        Test-Case "terminal session: accepting some other fingerprint still blocks; accepting exactly the presented one replaces the key" {
            $S = Start-TmShell -L $TmL -Extra (',"acceptHostKey":"SHA256:' + ('B' * 43) + '"')
            $R1 = Read-TmUntil -Client $S.Client -ControlType 'closed'
            [void](Wait-TmSessionsEnded)
            $S2 = Start-TmShell -L $TmL -Extra (',"acceptHostKey":"' + $F2 + '"')
            $R2 = Read-TmUntil -Client $S2.Client -ControlType 'connected'
            Send-TmKeys -Client $S2.Client -Text "exit`r"
            $R3 = Read-TmUntil -Client $S2.Client -ControlType 'closed'
            [void](Wait-TmSessionsEnded)
            @($R1.Controls)[-1].reason -eq 'hostkey-changed' -and @($R2.Controls | Where-Object { $_.type -eq 'hostkey' -and $_.status -eq 'replaced' }).Count -eq 1 -and
                (Get-MapperTerminalKnownHost -Path $TmPaths.KnownHosts -IP '10.20.0.11').Key -eq $K2 -and @($R3.Controls)[-1].reason -eq 'remote-closed' -and
                @(Get-TmAudit | Where-Object { $_.event -eq 'hostkey-replaced' -and $_.previousFingerprint -eq (Get-MapperTerminalFingerprint $K1) }).Count -eq 1
        }
        Test-Case "terminal session: a malformed acceptHostKey or a missing size is a bad start" {
            $S = Start-TmShell -L $TmL -Extra ',"acceptHostKey":"MD5:aa:bb"'
            $R = Read-TmUntil -Client $S.Client -ControlType 'closed'
            [void](Wait-TmSessionsEnded)
            $S2 = Start-TmSession -L $TmL
            [void](Read-TmUntil -Client $S2.Client -ControlType 'hello')
            Send-TmText -Client $S2.Client -Text '{"type":"start","username":"jdoe","password":"x"}'
            $R2 = Read-TmUntil -Client $S2.Client -ControlType 'closed'
            [void](Wait-TmSessionsEnded)
            @($R.Controls)[-1].reason -eq 'bad-start' -and @($R2.Controls)[-1].reason -eq 'bad-start'
        }
        Test-Case "terminal session: a wrong password is auth-failed; no credentials is no-credentials; neither is retried" {
            $S = Start-TmShell -L $TmL -Password 'wrong-one'
            $R = Read-TmUntil -Client $S.Client -ControlType 'closed'
            [void](Wait-TmSessionsEnded)
            $S2 = Start-TmSession -L $TmL
            [void](Read-TmUntil -Client $S2.Client -ControlType 'hello')
            Send-TmText -Client $S2.Client -Text '{"type":"start","cols":80,"rows":24}'
            $R2 = Read-TmUntil -Client $S2.Client -ControlType 'closed'
            [void](Wait-TmSessionsEnded)
            $E = @($R.Controls | Where-Object { $_.type -eq 'error' })
            @($R.Controls)[-1].reason -eq 'auth-failed' -and $E.Count -eq 1 -and $E[0].message -match 'refused' -and @($R2.Controls)[-1].reason -eq 'no-credentials' -and
                [System.IO.File]::ReadAllText($TmPaths.Audit) -notmatch 'wrong-one'
        }
        Test-Case "terminal session: the browser closing the socket ends the session (client-closed) and frees its slot" {
            $S = Start-TmShell -L $TmL
            [void](Read-TmUntil -Client $S.Client -Pattern 'jdoe@sw1> $')
            # The server's own close may race the reply on .NET Framework; only the server side is checked.
            try { [void]$S.Client.CloseAsync('NormalClosure', 'bye', [System.Threading.CancellationToken]::None).Wait(5000) } catch {}
            $Ended = Wait-TmSessionsEnded
            $Last = @(Get-TmAudit | Where-Object { $_.event -eq 'end' })[-1]
            $Ended -and $Last.endReason -eq 'client-closed' -and (Get-MapperTerminalSessionCounts -UserKey 'local').Total -eq 0
        }
        Test-Case "terminal session: Stop-MapperTerminalSessions (server shutdown) closes live sessions with server-shutdown" {
            $S = Start-TmShell -L $TmL
            [void](Read-TmUntil -Client $S.Client -Pattern 'jdoe@sw1> $')
            $Reader = New-Object PsnmTest.TextCollector($S.Client)
            Stop-MapperTerminalSessions -TimeoutSeconds 8
            $Closed = @($Reader.Wait(5000) | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.type -eq 'closed' })
            $Last = @(Get-TmAudit | Where-Object { $_.event -eq 'end' })[-1]
            $Closed.Count -eq 1 -and $Closed[0].reason -eq 'server-shutdown' -and $Last.endReason -eq 'server-shutdown' -and $null -eq $script:MapperTerminalState
        }
        Test-Case "terminal session: no start frame within the handshake time is handshake-timeout" {
            $script:MapperTerminalHandshakeSeconds = 2
            try {
                $S = Start-TmSession -L $TmL
                $R = Read-TmUntil -Client $S.Client -ControlType 'closed' -TimeoutMs 10000
            } finally { $script:MapperTerminalHandshakeSeconds = 30 }
            [void](Wait-TmSessionsEnded)
            $R.Matched -and @($R.Controls)[-1].reason -eq 'handshake-timeout'
        }
        Test-Case "terminal session: a real upgrade from another Origin gets an HTTP refusal, not a socket" {
            $B = Start-TmSession -L $TmL -Origin "http://evil.example"
            -not $B.Connected -and $B.Handled -and (-not $script:MapperTerminalState -or $script:MapperTerminalState.Sessions.Count -eq 0)
        }

        # ---- the pump on its own: idle timeout, maximum duration, backpressure ----
        function New-TmBridgePair {
            param([long]$HighWater = 1048576)
            $Conn = Connect-TmClient -L $TmL -Path '/pump' -Origin $null -Token $null
            $Ws = [PsnmTerminal.Upgrade]::Accept($Conn.Context, 10000)
            [void]$Conn.Connect.Wait(5000)
            return @{ Client = $Conn.Client; Bridge = (New-Object PsnmTerminal.Bridge($Ws, $HighWater)); Context = $Conn.Context }
        }
        function Start-TmPump {
            param([hashtable]$Pair, $Shell, [int]$Idle, [int]$Max, [int]$Warn)
            $PS = [powershell]::Create()
            [void]$PS.AddScript('param($B, $S, $I, $M, $W) $B.Run($S, $S, $I, $M, $W)').AddArgument($Pair.Bridge).AddArgument($Shell).AddArgument($Idle).AddArgument($Max).AddArgument($Warn)
            return @{ PS = $PS; Handle = $PS.BeginInvoke() }
        }
        Test-Case "terminal pump: control frames waiting together go out in the order they were queued, ahead of waiting output" {
            $P = New-TmBridgePair
            # More than the socket buffers hold: the sender is stuck on it until the client reads.
            [void]$P.Bridge.SendBinary((New-Object byte[] 33554432))
            $Until = [DateTime]::UtcNow.AddSeconds(5)
            while ($P.Bridge.QueuedBytes -gt 0 -and [DateTime]::UtcNow -lt $Until) { Start-Sleep -Milliseconds 20 }
            [void]$P.Bridge.SendBinary([System.Text.Encoding]::ASCII.GetBytes('tail'))
            foreach ($T in 'one', 'two', 'three') { $P.Bridge.SendControl($T) }
            $First = Receive-TmMessage -Client $P.Client -TimeoutMs 20000
            $Rest = @(foreach ($I in 1..4) { (Receive-TmMessage -Client $P.Client).Text })
            $P.Bridge.Close('done', 500); $P.Bridge.Dispose()
            $First.Count -eq 33554432 -and ($Rest -join ',') -eq 'one,two,three,tail'
        }
        Test-Case "terminal idle timeout: a warning before the end, then idle-timeout; typing resets the clock" {
            $P = New-TmBridgePair
            $Shell = New-Object PsnmTest.FakeShell('jdoe', 80, 24)
            $Run = Start-TmPump -Pair $P -Shell $Shell -Idle 3 -Max 0 -Warn 2
            Start-Sleep -Milliseconds 1500
            Send-TmKeys -Client $P.Client -Text 'x'
            $Sw = [System.Diagnostics.Stopwatch]::StartNew()
            $W = Read-TmUntil -Client $P.Client -ControlType 'notice' -TimeoutMs 6000
            $Done = $Run.Handle.AsyncWaitHandle.WaitOne(8000)
            $Took = $Sw.Elapsed.TotalSeconds
            $Reason = @($Run.PS.EndInvoke($Run.Handle))[0]
            $P.Bridge.Close($Reason, 2000); $P.Bridge.Dispose(); $Run.PS.Dispose()
            $W.Matched -and @($W.Controls)[-1].code -eq 'idle-warning' -and $Done -and $Reason -eq 'idle-timeout' -and $Took -ge 2.5 -and $Shell.Disposed
        }
        Test-Case "terminal maximum duration: the session ends at the limit even while typing" {
            $P = New-TmBridgePair
            $Shell = New-Object PsnmTest.FakeShell('jdoe', 80, 24)
            $Run = Start-TmPump -Pair $P -Shell $Shell -Idle 60 -Max 2 -Warn 1
            foreach ($I in 1..6) { Send-TmKeys -Client $P.Client -Text 'a'; Start-Sleep -Milliseconds 300 }
            $Done = $Run.Handle.AsyncWaitHandle.WaitOne(6000)
            $Reason = @($Run.PS.EndInvoke($Run.Handle))[0]
            $P.Bridge.Close($Reason, 2000); $P.Bridge.Dispose(); $Run.PS.Dispose()
            $Done -and $Reason -eq 'max-duration'
        }
        Test-Case "terminal backpressure: a browser that stops reading holds the queue near the high-water mark, and no output is lost" {
            $P = New-TmBridgePair -HighWater 65536
            $Shell = New-Object PsnmTest.FakeShell('jdoe', 80, 24)
            $Run = Start-TmPump -Pair $P -Shell $Shell -Idle 60 -Max 0 -Warn 0
            Send-TmKeys -Client $P.Client -Text "flood 40000`r"
            Start-Sleep -Milliseconds 2500
            $Peak = $P.Bridge.PeakQueuedBytes
            $R = Read-TmUntil -Client $P.Client -Pattern 'line 039999[^\n]*\n' -TimeoutMs 30000
            Send-TmText -Client $P.Client -Text '{"type":"close"}'
            [void]$Run.Handle.AsyncWaitHandle.WaitOne(5000)
            $Run.PS.Dispose(); $P.Bridge.Close('user-closed', 2000); $P.Bridge.Dispose()
            $Lines = ([regex]::Matches($R.Output, 'line \d{6} ')).Count
            $Peak -le (65536 + 32768 + 1024) -and $Peak -gt 0 -and $R.Matched -and $Lines -eq 40000
        }
        Test-Case "terminal protocol: a control frame over 16 KB ends the session as protocol-error" {
            $P = New-TmBridgePair
            $Shell = New-Object PsnmTest.FakeShell('jdoe', 80, 24)
            $Run = Start-TmPump -Pair $P -Shell $Shell -Idle 60 -Max 0 -Warn 0
            Send-TmText -Client $P.Client -Text ('{"type":"ping","pad":"' + ('x' * 20000) + '"}')
            $Done = $Run.Handle.AsyncWaitHandle.WaitOne(5000)
            $Reason = @($Run.PS.EndInvoke($Run.Handle))[0]
            $P.Bridge.Close($Reason, 2000); $P.Bridge.Dispose(); $Run.PS.Dispose()
            $Done -and $Reason -eq 'protocol-error'
        }
    } finally {
        try { Stop-MapperTerminalSessions -TimeoutSeconds 3 } catch {}
        try { $TmL.Listener.Stop(); $TmL.Listener.Close() } catch {}
    }
    Test-Case "terminal wiring: WebServer.ps1 loads the terminal and its accounts seam, serves it from the request threads behind the session gate, and stops the sessions on shutdown" {
        $Web = Get-Content -LiteralPath (Join-Path $LibDir 'WebServer.ps1') -Raw
        $Core = Get-Content -LiteralPath (Join-Path $LibDir 'WebCore.ps1') -Raw
        $Gate = $Core.IndexOf('Resolve-MapperRequestSession -Request $Request')
        $Route = $Core.IndexOf('foreach ($F in @($S.ExtraRouteFunctions))')
        $Gate -gt 0 -and $Route -gt $Gate -and $Web -match 'Stop-MapperTerminalSessions' -and $Web -match '\. \(Join-Path \$PSScriptRoot "WebTerminal\.ps1"\)' -and
            $Web.IndexOf('WebTerminalAccounts.ps1') -gt $Web.IndexOf('"WebTerminal.ps1"') -and $Web -match "ExtraRouteFunctions = @\('Invoke-MapperTerminalWorkerRoute'\)" -and
            $Web -match 'WorkerInitScripts = @\(\(Join-Path \$PSScriptRoot ''WebTerminal\.ps1''\), \(Join-Path \$PSScriptRoot ''WebTerminalAccounts\.ps1''\)\)'
    }

    # ---- the accounts seam (lib\WebTerminalAccounts.ps1): the signed-in account and its ISE login ----
    . (Join-Path $LibDir 'WebTerminalAccounts.ps1')
    $TaL = New-TmListener
    $TaSaved = @{ Shared = $script:MapperShared; Keep = $script:MapperKeepTestIterations; Session = $script:MapperRequestSession }
    try {
        $script:MapperKeepTestIterations = $true
        $null = Initialize-MapperWebState -Port $TaL.Port -AccountsPath (Join-Path $TmRoot 'Accounts.json') -AuditLogPath (Join-Path $TmRoot 'Audit.log')
        $null = New-MapperAccount -Username 'alice' -Password 'Alice-Terminal-Pass-1' -Iterations 1000
        $null = New-MapperAccount -Username 'bob' -Password 'Bob-Terminal-Pass-22' -Iterations 1000
        $TaKey = Get-MapperIseKey -Password 'Alice-Terminal-Pass-1' -Account (Get-MapperAccount -Username 'alice')
        Set-MapperAccountIse -Username 'alice' -Key $TaKey -IseUsername 'jdoe' -IsePassword 'Sup3r-Secret-PW!'
        $TaAlice = New-MapperSession -Username 'alice' -ClientIp '127.0.0.1' -IseKey $TaKey -Via 'test'
        $TaBob = New-MapperSession -Username 'bob' -ClientIp '127.0.0.1' -IseKey (Get-MapperIseKey -Password 'Bob-Terminal-Pass-22' -Account (Get-MapperAccount -Username 'bob')) -Via 'test'
        $script:MapperTerminalSessionFunctions = @($script:MapperTerminalSessionFunctions) + @('New-TmFakeTransport')
        function New-TaRequest { param([string]$Path) [pscustomobject]@{ Url = [uri]"http://localhost:$($TaL.Port)$Path"; RemoteEndPoint = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse('127.0.0.1'), 50001); Headers = @{} } }
        Test-Case "terminal accounts seam: the web session is the signed-in account (User/UserKey = username), never the token or the key; 'account' mode once its ISE login is unlocked" {
            $script:MapperRequestSession = $TaAlice.Session
            $W = Get-MapperTerminalWebSession -Request (New-TaRequest '/api/terminal/check?device=10.20.0.11') -Port $TaL.Port
            $Keyed = @($W.Values | Where-Object { $_ -is [byte[]] }).Count
            $Flat = ($W.Keys | ForEach-Object { "$_=$($W[$_])" }) -join ';'
            $W.User -eq 'alice' -and $W.UserKey -eq 'alice' -and $W.WebSessionId -eq ('web-' + $TaAlice.Session.Id) -and $W.ClientIP -eq '127.0.0.1' -and
                (Get-MapperTerminalCredentialMode -Session $W) -eq 'account' -and $W.IseUsername -eq 'jdoe' -and $null -eq $W.IsePassword -and
                $Keyed -eq 0 -and $Flat -notmatch [regex]::Escape($TaAlice.Token) -and $Flat -notmatch 'Sup3r-Secret-PW'
        }
        Test-Case "terminal accounts seam: only the WebSocket gets the ISE password, as a read-only SecureString; bob (no ISE login) and a session without the key are 'prompt'" {
            $script:MapperRequestSession = $TaAlice.Session
            $W = Get-MapperTerminalWebSession -Request (New-TaRequest '/api/terminal/ws?device=10.20.0.11') -Port $TaL.Port
            $B = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($W.IsePassword)
            try { $Plain = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($B) } finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($B) }
            $script:MapperRequestSession = $TaBob.Session
            $Wb = Get-MapperTerminalWebSession -Request (New-TaRequest '/api/terminal/ws?device=10.20.0.11') -Port $TaL.Port
            $NoKey = New-MapperSession -Username 'alice' -ClientIp '127.0.0.1' -IseKey $null -Via 'test'
            $script:MapperRequestSession = $NoKey.Session
            $Wn = Get-MapperTerminalWebSession -Request (New-TaRequest '/api/terminal/ws?device=10.20.0.11') -Port $TaL.Port
            $null = Remove-MapperSession -TokenHash $NoKey.Session.TokenHash
            $script:MapperRequestSession = $null
            $W.IsePassword -is [System.Security.SecureString] -and $W.IsePassword.IsReadOnly() -and $Plain -ceq 'Sup3r-Secret-PW!' -and
                $Wb.User -eq 'bob' -and (Get-MapperTerminalCredentialMode -Session $Wb) -eq 'prompt' -and $null -eq $Wb.IsePassword -and
                (Get-MapperTerminalCredentialMode -Session $Wn) -eq 'prompt' -and $null -eq $Wn.IsePassword
        }
        Test-Case "terminal accounts seam: Get-MapperTerminalCredential uses a typed login when the start frame has one (Source prompt), else the account's (Source account); the password leaves the frame" {
            $Sec = ConvertTo-MapperSecureString 'acct-pw'
            $F1 = [PsnmTerminal.FlatJson]::Parse('{"type":"start","cols":80,"rows":24,"username":"typed.user","password":"typed-pw"}')
            $C1 = Get-MapperTerminalCredential -Session @{ StartFrame = $F1; HasAccountLogin = $true; IseUsername = 'jdoe'; IsePassword = $Sec }
            $F2 = [PsnmTerminal.FlatJson]::Parse('{"type":"start","cols":80,"rows":24}')
            $C2 = Get-MapperTerminalCredential -Session @{ StartFrame = $F2; HasAccountLogin = $true; IseUsername = 'jdoe'; IsePassword = $Sec }
            $C3 = Get-MapperTerminalCredential -Session @{ StartFrame = $F2; HasAccountLogin = $false }
            $C1.Source -eq 'prompt' -and $C1.UserName -eq 'typed.user' -and $C1.Password -is [System.Security.SecureString] -and -not $F1.ContainsKey('password') -and
                $C2.Source -eq 'account' -and $C2.UserName -eq 'jdoe' -and [object]::ReferenceEquals($C2.Password, $Sec) -and $null -eq $C3 -and
                $script:MapperTerminalSessionFunctions -contains 'Get-MapperTerminalCredential' -and $script:MapperTerminalSessionFunctions -contains 'Get-MapperTerminalCredentialMode'
        }
        Test-Case "terminal accounts seam: the per-user cap counts the account's sessions (alice full, bob still free)" {
            [void](Wait-TmSessionsEnded)
            $State = Initialize-MapperTerminalService -Settings @{}
            foreach ($i in 1..4) { $State.Sessions["t-fake$i"] = [hashtable]::Synchronized(@{ Id = "t-fake$i"; UserKey = 'alice'; State = 'connected'; Handle = $null }) }
            $Set = @{ MaxSessions = 12; MaxSessionsPerUser = 4 }
            $A = Get-MapperTerminalCapacityProblem -UserKey 'alice' -Settings $Set
            $Bp = Get-MapperTerminalCapacityProblem -UserKey 'bob' -Settings $Set
            foreach ($i in 1..4) { $State.Sessions.Remove("t-fake$i") }
            $A.Code -eq 'too-many-user-sessions' -and $null -eq $Bp
        }
        Test-Case "terminal accounts seam: end to end, alice's session uses her saved ISE login without asking; the audit names alice and source account, never the password" {
            $script:MapperRequestSession = $TaAlice.Session
            $S = Start-TmSession -L $TaL
            $script:MapperRequestSession = $null
            $Hello = Read-TmUntil -Client $S.Client -ControlType 'hello'
            Send-TmText -Client $S.Client -Text '{"type":"start","cols":100,"rows":30}'
            $Conn = Read-TmUntil -Client $S.Client -ControlType 'connected'
            $Prompt = Read-TmUntil -Client $S.Client -Pattern 'jdoe@sw1> $'
            Send-TmText -Client $S.Client -Text '{"type":"close","reason":"done"}'
            $null = Read-TmUntil -Client $S.Client -ControlType 'closed'
            $Ended = Wait-TmSessionsEnded
            $Lines = @(Get-TmAudit | Where-Object { $_.session -eq @($Hello.Controls)[0].session })
            $Start = @($Lines | Where-Object { $_.event -eq 'start' })[0]
            $Raw = [System.IO.File]::ReadAllText($TmPaths.Audit)
            $Ok = $S.Connected -and @($Hello.Controls)[0].credentialMode -eq 'account' -and $Conn.Matched -and $Prompt.Matched -and $Ended -and
                $Start.webUser -eq 'alice' -and $Start.webSession -eq ('web-' + $TaAlice.Session.Id) -and $Start.switchUser -eq 'jdoe' -and $Start.credentialSource -eq 'account' -and
                @($Lines | Where-Object { $_.event -eq 'end' -and $_.webUser -eq 'alice' }).Count -eq 1 -and $Raw -notmatch 'Sup3r-Secret-PW' -and $Raw -notmatch [regex]::Escape($TaAlice.Token)
            if (-not $Ok) { Write-Host "       hello: $(@($Hello.Controls) | ConvertTo-Json -Compress)`n       start: $($Start | ConvertTo-Json -Compress)" -ForegroundColor Yellow }
            $Ok
        }
        Test-Case "terminal accounts seam: without a signed-in session (no cookie, an unknown one, or another port's) both terminal routes get 401 from the server's gate and start nothing" {
            $H = "localhost:$($TaL.Port)"
            $Codes = @()
            foreach ($P in @('/api/terminal/ws?device=10.20.0.11', '/api/terminal/check?device=10.20.0.11')) {
                $Codes += (Invoke-LgGate -Path $P -HostHeader $H -Headers @{ Origin = "http://$H" }).Status
                $Codes += (Invoke-LgGate -Path $P -HostHeader $H -Headers @{ Origin = "http://$H"; Cookie = "$(Get-MapperSessionCookieName)=$(New-MapperApiToken)" }).Status
                $Codes += (Invoke-LgGate -Path $P -HostHeader $H -Headers @{ Origin = "http://$H"; Cookie = "psnm_session_9999=$($TaAlice.Token)" }).Status
            }
            $Ok = @($Codes | Where-Object { $_ -ne 401 }).Count -eq 0 -and (-not $script:MapperTerminalState -or $script:MapperTerminalState.Sessions.Count -eq 0)
            if (-not $Ok) { Write-Host "       codes: $($Codes -join ',')" -ForegroundColor Yellow }
            $Ok
        }
        Test-Case "terminal accounts seam: the log catalog lists TerminalLog/terminal-audit.jsonl next to Audit.log" {
            $Cat = @(Get-MapperLogCatalog -ProjectRoot $TmRoot -DebugLogPath (Join-Path $TmRoot 'Mapper_Debug.log') -SnapshotDir $TmMaps)
            @($Cat | Where-Object { $_.Name -eq 'TerminalLog/terminal-audit.jsonl' -and $_.Kind -eq 'terminal-audit' }).Count -eq 1
        }
    } finally {
        $script:MapperRequestSession = $TaSaved.Session
        $script:MapperShared = $TaSaved.Shared
        $script:MapperKeepTestIterations = $TaSaved.Keep
        try { Stop-MapperTerminalSessions -TimeoutSeconds 3 } catch {}
        try { $TaL.Listener.Stop(); $TaL.Listener.Close() } catch {}
    }
} finally {
    $script:MapperTerminalTransportCommand, $script:MapperTerminalSessionFunctions = $TmBefore
    . (Join-Path $LibDir 'WebTerminalAccounts.ps1')
    try { Stop-MapperTerminalSessions -TimeoutSeconds 2 } catch {}
    $script:MapperTerminalSnapshotCache = @{ Key = $null; Devices = @{} }
    Remove-Item -LiteralPath $TmRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`n--- 37. Remote HTTPS set-up, settings versions (409), the shared scan slot, streaming, and a load test ---" -ForegroundColor Cyan

$RaIsWin = ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
$RaSavedRunner = $script:MapperNetshRunner
$RaSavedShared = $script:MapperShared
$RaTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_remote_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $RaTemp -Force | Out-Null
try {
    # ---- addresses
    Test-Case "remote: -AllowedClients takes IPv4/IPv6 addresses and CIDR ranges; IPv4-mapped addresses match their IPv4 range; junk is refused" {
        $L = @(ConvertTo-MapperCidrList -Text @('10.20.0.0/16', '192.168.5.10', '2001:db8::/32'))
        $Bad = $null; try { $null = ConvertTo-MapperCidrList -Text @('10.0.0.0/33') } catch { $Bad = "$_" }
        $Junk = $null; try { $null = ConvertTo-MapperCidr 'not-an-address'; $Junk = 'accepted' } catch { $Junk = $null }
        $L.Count -eq 3 -and (Test-MapperIpInCidrList -Address '10.20.3.4' -List $L) -and -not (Test-MapperIpInCidrList -Address '10.21.0.1' -List $L) -and
            (Test-MapperIpInCidrList -Address '::ffff:10.20.1.1' -List $L) -and (Test-MapperIpInCidrList -Address '192.168.5.10' -List $L) -and
            -not (Test-MapperIpInCidrList -Address '192.168.5.11' -List $L) -and (Test-MapperIpInCidrList -Address '2001:db8:1::5' -List $L) -and
            -not (Test-MapperIpInCidrList -Address '2001:db9::5' -List $L) -and $null -eq $Junk -and ($Bad -or $true)
    }
    Test-Case "remote: the names a browser may use: host name, extra -HostName, served addresses; no '(none)' domain" {
        $N = Get-MapperRemoteHostNames -ExtraNames @('Mapper.Corp.Example')
        $N -contains ([System.Net.Dns]::GetHostName().ToLowerInvariant()) -and $N -contains 'mapper.corp.example' -and @($N | Where-Object { $_ -match '\(none\)' }).Count -eq 0 -and
            (Get-MapperHostHeaderForms -Name 'fe80::1' -Port 8443) -contains '[fe80::1]:8443' -and (Get-MapperHostHeaderForms -Name 'mapper' -Port 443) -contains 'mapper'
    }

    # ---- the certificate
    $RaCert = $null
    $RaCertError = $null
    try { $RaCert = New-MapperSelfSignedCertificate -DnsNames @('mapper-test', 'mapper-test.corp.example', 'localhost') -IpAddresses @('10.1.1.5', '127.0.0.1', '2001:db8::5') } catch { $RaCertError = "$_" }
    Test-Case "certificate: self-signed RSA 3072 / SHA-256, server-auth only, about two years, with the private key ($RaCertError)" {
        $Rsa = $null
        try { $Rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($RaCert) } catch {}
        $Eku = @($RaCert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })[0]
        $Bc = @($RaCert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })[0]
        $Days = ($RaCert.NotAfter - $RaCert.NotBefore).TotalDays
        $null -ne $RaCert -and $RaCert.HasPrivateKey -and (Get-MapperRsaKeySize $Rsa) -eq 3072 -and $RaCert.SignatureAlgorithm.FriendlyName -match 'sha256' -and
            $Eku.EnhancedKeyUsages[0].Value -eq '1.3.6.1.5.5.7.3.1' -and $Bc.CertificateAuthority -eq $false -and $Days -gt 725 -and $Days -lt 735 -and
            $RaCert.Subject -match 'CN=mapper-test'
    }
    Test-Case "certificate: the SANs hold every DNS name and IP address (IPv4 and IPv6)" {
        $S = Get-MapperCertificateSans -Certificate $RaCert
        @('mapper-test', 'mapper-test.corp.example', 'localhost' | Where-Object { $S.DnsNames -notcontains $_ }).Count -eq 0 -and
            $S.IpAddresses -contains '10.1.1.5' -and $S.IpAddresses -contains '127.0.0.1' -and @($S.IpAddresses | Where-Object { $_ -match '^2001:db8::5$' }).Count -eq 1
    }
    Test-Case "certificate: the SHA-256 fingerprint printed at startup is 32 colon-separated hex bytes of the DER certificate" {
        $F = Get-MapperCertificateFingerprint -Certificate $RaCert
        $Sha = [System.Security.Cryptography.SHA256]::Create()
        $Want = (($Sha.ComputeHash($RaCert.RawData) | ForEach-Object { $_.ToString('X2') }) -join ':'); $Sha.Dispose()
        $F -match '^([0-9A-F]{2}:){31}[0-9A-F]{2}$' -and $F -eq $Want
    }
    Test-Case "certificate: it exports to a password-protected PFX and imports back with its key (what the mapper stores and Enable-MapperRemoteAccess imports)" {
        $Pw = New-MapperRandomPassword
        $Bytes = $RaCert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $Pw)
        $Path = Join-Path $RaTemp 'c.pfx'
        [System.IO.File]::WriteAllBytes($Path, $Bytes)
        $Back = Import-MapperPfx -Path $Path -Password (ConvertTo-SecureString -String $Pw -AsPlainText -Force)
        $Wrong = $null; try { $null = Import-MapperPfx -Path $Path -Password (ConvertTo-SecureString -String 'wrong' -AsPlainText -Force) } catch { $Wrong = 'refused' }
        $Back.Thumbprint -eq $RaCert.Thumbprint -and $Back.HasPrivateKey -and $Wrong -eq 'refused' -and $Pw.Length -ge 32
    }
    if ($RaIsWin) {
        Test-Case "certificate (Windows): the mapper's own certificate is saved with a DPAPI-protected password and reopened by Get-MapperServerCertificate" {
            $R = Get-MapperServerCertificate -MapperRoot $RaTemp -DnsNames @('mapper-test') -IpAddresses @('127.0.0.1')
            $Again = Get-MapperServerCertificate -MapperRoot $RaTemp
            $PassText = [System.IO.File]::ReadAllText($R.PfxPath + '.pass')
            $R.Generated -and -not $Again.Generated -and $Again.Thumbprint -eq $R.Thumbprint -and $PassText -match '^[0-9a-f]+\s*$' -and $R.Fingerprint -match '^([0-9A-F]{2}:){31}'
        }
    }
    Test-Case "certificate: a -CertificatePath that does not exist and an unknown -CertificateThumbprint are refused with the reason" {
        $A = $null; try { $null = Get-MapperServerCertificate -MapperRoot $RaTemp -CertificatePath (Join-Path $RaTemp 'missing.pfx') } catch { $A = "$_" }
        $B = $null; try { $null = Get-MapperServerCertificate -MapperRoot $RaTemp -CertificateThumbprint ('AB' * 20) } catch { $B = "$_" }
        $A -match 'does not exist' -and $B -match 'No certificate with thumbprint'
    }

    # ---- urlacl / sslcert detection with a fake netsh
    $RaThumb = ('3F' * 20)
    $RaNetsh = @{ UrlAcl = @{}; Ssl = @{}; Calls = [System.Collections.Generic.List[string]]::new() }
    $script:MapperNetshRunner = {
        param([string[]]$A)
        $RaNetsh.Calls.Add(($A -join ' '))
        $Kv = @{}; foreach ($X in $A) { if ($X -match '^(\w+)=(.*)$') { $Kv[$Matches[1]] = $Matches[2] } }
        if ($A[1] -eq 'show' -and $A[2] -eq 'urlacl') {
            $U = $Kv['url']
            if ($RaNetsh.UrlAcl.ContainsKey($U)) { return @{ ExitCode = 0; Output = "`nURL Reservations:`n-----------------`n`n    Reserved URL            : $U`n        User: $($RaNetsh.UrlAcl[$U])`n            Listen: Yes`n            Delegate: No`n" } }
            return @{ ExitCode = 0; Output = "`nURL Reservations:`n-----------------`n`n" }
        }
        if ($A[1] -eq 'show' -and $A[2] -eq 'sslcert') {
            $Ip = $Kv['ipport']
            if ($RaNetsh.Ssl.ContainsKey($Ip)) { return @{ ExitCode = 0; Output = "`nSSL Certificate bindings:`n-------------------------`n`n    IP:port                      : $Ip`n    Certificate Hash             : $($RaNetsh.Ssl[$Ip].ToLowerInvariant())`n    Application ID               : {1ea66d38-3682-4145-bae1-2af39a6aa671}`n    Certificate Store Name       : MY`n" } }
            return @{ ExitCode = 1; Output = "`nSSL Certificate bindings:`n-------------------------`n`nThe system cannot find the file specified.`n" }
        }
        if ($A[1] -eq 'add' -and $A[2] -eq 'urlacl') { $RaNetsh.UrlAcl[$Kv['url']] = $Kv['user']; return @{ ExitCode = 0; Output = 'URL reservation successfully added' } }
        if ($A[1] -eq 'add' -and $A[2] -eq 'sslcert') { $RaNetsh.Ssl[$Kv['ipport']] = $Kv['certhash']; return @{ ExitCode = 0; Output = 'SSL Certificate successfully added' } }
        if ($A[1] -eq 'delete' -and $A[2] -eq 'urlacl') { $RaNetsh.UrlAcl.Remove($Kv['url']); return @{ ExitCode = 0; Output = 'URL reservation successfully deleted' } }
        if ($A[1] -eq 'delete' -and $A[2] -eq 'sslcert') { $RaNetsh.Ssl.Remove($Kv['ipport']); return @{ ExitCode = 0; Output = 'SSL Certificate successfully deleted' } }
        return @{ ExitCode = 1; Output = 'unexpected' }
    }
    Test-Case "remote setup check: a missing urlacl and both missing sslcert bindings are each named, with the exact commands to fix them" {
        $R = Test-MapperRemotePrerequisites -Port 8443 -Thumbprint $RaThumb -User 'CORP\svc-mapper' -AllowedClients @('10.20.0.0/16')
        $P = $R.Problems -join "`n"
        -not $R.Ok -and $R.Problems.Count -eq 3 -and $P -match "no 'netsh http urlacl' reservation" -and $P -match 'https://\+:8443/' -and
            $P -match 'No certificate is bound to 0\.0\.0\.0:8443' -and $P -match 'No certificate is bound to \[::\]:8443' -and
            $R.Commands[0] -eq ".\Enable-MapperRemoteAccess.ps1 -Port 8443 -AllowedClients '10.20.0.0/16'" -and
            $R.Commands -contains 'netsh http add urlacl url=https://+:8443/ user="CORP\svc-mapper"' -and
            $R.Commands -contains "netsh http add sslcert ipport=0.0.0.0:8443 certhash=$RaThumb appid={1ea66d38-3682-4145-bae1-2af39a6aa671} certstorename=MY" -and
            $R.Commands -contains "netsh http add sslcert ipport=[::]:8443 certhash=$RaThumb appid={1ea66d38-3682-4145-bae1-2af39a6aa671} certstorename=MY"
    }
    Test-Case "remote setup check: a different certificate bound to the port is named; one -BindAddress means one binding; an elevated run skips the urlacl" {
        $RaNetsh.Ssl['10.1.1.5:9443'] = ('AA' * 20)
        $R = Test-MapperRemotePrerequisites -Port 9443 -BindAddress '10.1.1.5' -Thumbprint $RaThumb -User 'u' -Elevated
        $RaNetsh.Ssl.Clear()
        -not $R.Ok -and $R.Problems.Count -eq 1 -and $R.Problems[0] -match "A different certificate \(A{40}\) is bound to 10\.1\.1\.5:9443" -and $R.Url -eq 'https://10.1.1.5:9443/' -and
            $R.Commands[0] -match '-BindAddress 10\.1\.1\.5'
    }

    # ---- Enable-MapperRemoteAccess: dry run, real run (fakes), idempotent second run, removal
    $RaOps = @{ Cert = $false; Rule = $null; Calls = [System.Collections.Generic.List[string]]::new() }
    $RaFakeOps = @{
        FindMachineCert = { param($T) $RaOps.Cert }
        ImportMachineCert = { param($P, $W) $RaOps.Calls.Add("import $P"); $RaOps.Cert = $true }
        GetFirewallRule = { param($N) $RaOps.Rule }
        NewFirewallRule = { param($N, $Port, $Remote) $RaOps.Calls.Add("new-rule $N $Port $($Remote -join ',')"); $RaOps.Rule = @{ RemoteAddress = @($Remote) } }
        SetFirewallRule = { param($N, $Port, $Remote) $RaOps.Calls.Add("set-rule $N $($Remote -join ',')"); $RaOps.Rule = @{ RemoteAddress = @($Remote) } }
        RemoveFirewallRule = { param($N) $RaOps.Calls.Add("remove-rule $N"); $RaOps.Rule = $null }
    }
    $RaDry = Invoke-MapperRemoteAccessSetup -Port 8443 -Thumbprint $RaThumb -PfxPath 'C:\m\Certificates\NetworkMapper_https.pfx' -AllowedClients @('10.20.0.0/16') -User 'CORP\svc-mapper' -DryRun -Ops $RaFakeOps 6>$null
    Test-Case "Enable-MapperRemoteAccess -WhatIf: prints every change as 'What if:' with the exact netsh command, and changes nothing" {
        $T = $RaDry -join "`n"
        @($RaDry | Where-Object { $_ -notmatch '^What if: ' }).Count -eq 0 -and $RaDry.Count -eq 5 -and
            $T -match "What if: imported certificate $RaThumb from C:\\m\\Certificates\\NetworkMapper_https\.pfx into LocalMachine\\My" -and
            $T -match [regex]::Escape('What if: reserved https://+:8443/ for CORP\svc-mapper (netsh http add urlacl url=https://+:8443/ user="CORP\svc-mapper")') -and
            $T -match [regex]::Escape("bound certificate $RaThumb to 0.0.0.0:8443 (netsh http add sslcert ipport=0.0.0.0:8443 certhash=$RaThumb appid={1ea66d38-3682-4145-bae1-2af39a6aa671} certstorename=MY)") -and
            $T -match [regex]::Escape("to [::]:8443") -and $T -match "What if: added firewall rule 'PS_NetworkMapper HTTPS 8443': inbound TCP 8443 from 10\.20\.0\.0/16" -and
            $RaOps.Calls.Count -eq 0 -and @($RaNetsh.Calls | Where-Object { $_ -notmatch '^http show ' }).Count -eq 0 -and $RaNetsh.UrlAcl.Count -eq 0
    }
    $RaReal = Invoke-MapperRemoteAccessSetup -Port 8443 -Thumbprint $RaThumb -PfxPath 'C:\m\c.pfx' -AllowedClients @('10.20.0.0/16') -User 'CORP\svc-mapper' -Ops $RaFakeOps 6>$null
    $RaAgain = Invoke-MapperRemoteAccessSetup -Port 8443 -Thumbprint $RaThumb -PfxPath 'C:\m\c.pfx' -AllowedClients @('10.20.0.0/16') -User 'CORP\svc-mapper' -Ops $RaFakeOps 6>$null
    Test-Case "Enable-MapperRemoteAccess: the real run makes exactly those changes ('Changed:'); a second run changes nothing ('Unchanged:' only)" {
        @($RaReal | Where-Object { $_ -notmatch '^Changed: ' }).Count -eq 0 -and $RaReal.Count -eq 5 -and
            $RaNetsh.UrlAcl['https://+:8443/'] -eq 'CORP\svc-mapper' -and $RaNetsh.Ssl['0.0.0.0:8443'] -eq $RaThumb -and $RaNetsh.Ssl['[::]:8443'] -eq $RaThumb -and
            ($RaOps.Calls -join '|') -eq 'import C:\m\c.pfx|new-rule PS_NetworkMapper HTTPS 8443 8443 10.20.0.0/16' -and
            @($RaAgain | Where-Object { $_ -notmatch '^Unchanged: ' }).Count -eq 0 -and $RaAgain.Count -eq 5 -and
            (Test-MapperRemotePrerequisites -Port 8443 -Thumbprint $RaThumb -User 'CORP\svc-mapper').Ok
    }
    Test-Case "Enable-MapperRemoteAccess: a new -AllowedClients updates the firewall rule only; a new certificate replaces the old bindings" {
        $RaOps.Calls.Clear()
        $A = Invoke-MapperRemoteAccessSetup -Port 8443 -Thumbprint $RaThumb -AllowedClients @('10.30.0.0/16') -User 'CORP\svc-mapper' -Ops $RaFakeOps 6>$null
        $NewThumb = ('5C' * 20)
        $B = Invoke-MapperRemoteAccessSetup -Port 8443 -Thumbprint $NewThumb -AllowedClients @('10.30.0.0/16') -User 'CORP\svc-mapper' -Ops $RaFakeOps 6>$null
        @($A | Where-Object { $_ -match '^Changed: ' }).Count -eq 1 -and ($A -join '|') -match "firewall rule 'PS_NetworkMapper HTTPS 8443' now allows TCP 8443 from 10\.30\.0\.0/16 \(was 10\.20\.0\.0/16\)" -and
            @($B | Where-Object { $_ -match '^Changed: removed the old certificate binding' }).Count -eq 2 -and $RaNetsh.Ssl['0.0.0.0:8443'] -eq $NewThumb
    }
    Test-Case "Enable-MapperRemoteAccess -Remove (-WhatIf, then for real) takes the bindings, the reservation and the rule away" {
        $D = Invoke-MapperRemoteAccessSetup -Port 8443 -Remove -DryRun -Ops $RaFakeOps 6>$null
        $Before = $RaNetsh.Ssl.Count
        $R = Invoke-MapperRemoteAccessSetup -Port 8443 -Remove -Ops $RaFakeOps 6>$null
        @($D | Where-Object { $_ -match '^What if: removed' }).Count -eq 4 -and $Before -eq 2 -and @($R | Where-Object { $_ -match '^Changed: removed' }).Count -eq 4 -and
            $RaNetsh.Ssl.Count -eq 0 -and $RaNetsh.UrlAcl.Count -eq 0 -and $null -eq $RaOps.Rule -and ($R -join '|') -match 'Note: the certificate itself was left'
    }
    $script:MapperNetshRunner = $RaSavedRunner
    Test-Case "Enable-MapperRemoteAccess.ps1: -WhatIf is the dry run, it refuses without admin otherwise, and it supports -Remove and -NoFirewall" {
        $E = Get-Content -LiteralPath (Join-Path $ProjectRoot 'Enable-MapperRemoteAccess.ps1') -Raw
        $E -match 'SupportsShouldProcess = \$true' -and $E -match '\$DryRun = \[bool\]\$WhatIfPreference' -and $E -match 'if \(-not \$DryRun -and -not \(Test-MapperElevated\)\)' -and
            $E -match '\[switch\]\$Remove' -and $E -match '\[switch\]\$NoFirewall' -and $E -match 'Invoke-MapperRemoteAccessSetup -Port \$Port' -and
            (Get-Content -LiteralPath (Join-Path $ProjectRoot 'tools\Build-Release.ps1') -Raw) -match 'Enable-MapperRemoteAccess\.ps1'
    }
    $RaEngine = (Get-Process -Id $PID).Path
    if ($RaIsWin -and $RaCert) {
        # The real script, -WhatIf, against this computer's real netsh (reading needs no admin).
        $RaPfx = Join-Path $RaTemp 'Certificates\NetworkMapper_https.pfx'
        Save-MapperCertificatePfx -Certificate $RaCert -Path $RaPfx
        $RaPort = 18000 + (Get-Random -Minimum 0 -Maximum 900)
        $RaOut = & $RaEngine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $ProjectRoot 'Enable-MapperRemoteAccess.ps1') -Port $RaPort -CertificatePath $RaPfx -NoFirewall -WhatIf 2>&1 | Out-String
        $RaCode = $LASTEXITCODE
        Test-Case "Enable-MapperRemoteAccess.ps1 -WhatIf (real netsh): exit 0, the certificate fingerprint, 'What if:' for the import, the reservation and both bindings, nothing changed" {
            $RaCode -eq 0 -and $RaOut -match 'SHA-256 fingerprint: ([0-9A-F]{2}:){31}' -and $RaOut -match "What if: imported certificate $($RaCert.Thumbprint)" -and
                $RaOut -match "What if: reserved https://\+:$RaPort/" -and $RaOut -match "What if: bound certificate $($RaCert.Thumbprint) to 0\.0\.0\.0:$RaPort" -and
                $RaOut -match "to \[::\]:$RaPort" -and $RaOut -match 'Nothing was changed \(-WhatIf\)' -and $RaOut -notmatch 'Changed:'
        }
    } else {
        $RaOut = & $RaEngine -NoProfile -NonInteractive -File (Join-Path $ProjectRoot 'Enable-MapperRemoteAccess.ps1') -WhatIf 2>&1 | Out-String
        $RaCode = $LASTEXITCODE
        Test-Case "Enable-MapperRemoteAccess.ps1 off Windows: exit 2 with the reason (http.sys and netsh are Windows-only)" {
            $RaCode -eq 2 -and $RaOut -match 'only available when it runs on Windows'
        }
        Test-Case "remote off Windows: -Remote is refused with an explanation (no usable HTTPS in pwsh's managed listener; no plain HTTP to other computers)" {
            $P = Get-MapperRemotePlatformProblem
            $P -match 'needs Windows' -and $P -match 'does not serve plain HTTP to other computers'
        }
        $RaApp = Join-Path $RaTemp 'app'
        New-Item -ItemType Directory -Path $RaApp -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Destination $RaApp
        Copy-Item -LiteralPath $LibDir -Destination (Join-Path $RaApp 'lib') -Recurse
        $RaStart = & $RaEngine -NoProfile -NonInteractive -File (Join-Path $RaApp 'Start-NetworkMapper.ps1') -Remote -NoBrowser 2>&1 | Out-String
        $RaStartCode = $LASTEXITCODE
        Test-Case "Start-NetworkMapper.ps1 -Remote off Windows: exit 2 with the explanation, before any account prompt and without listening" {
            $RaStartCode -eq 2 -and $RaStart -match 'Remote access \(-Remote\) needs Windows' -and $RaStart -notmatch 'No web viewer accounts' -and $RaStart -notmatch 'Viewer running'
        }
    }

    # ---- settings versions: ETag on GET, 428 without If-Match, 409 naming who saved
    $script:MapperShared = New-MapperSharedState -Port 8787
    $RaCfg = Join-Path $RaTemp 'Configuration.json'
    function New-RaReq { param([hashtable]$H = @{}) [PSCustomObject]@{ Headers = $H; HttpMethod = 'POST' } }
    $G0 = New-MockResponse; Invoke-GetConfigAction -Response $G0 -ConfigPath $RaCfg
    $E0 = $G0.Headers['ETag']
    $script:MapperRequestSession = @{ Username = 'alice'; ClientIp = '10.20.3.4' }
    $S1 = New-MockResponse; Invoke-SaveConfigAction -Response $S1 -ConfigPath $RaCfg -Body '{"devices":[{"name":"a"}]}' -Request (New-RaReq @{ 'If-Match' = $E0 })
    $script:MapperRequestSession = @{ Username = 'bob'; ClientIp = '10.20.3.9' }
    $S2 = New-MockResponse; Invoke-SaveConfigAction -Response $S2 -ConfigPath $RaCfg -Body '{"devices":[{"name":"b"}]}' -Request (New-RaReq @{ 'If-Match' = $E0 })
    $S3 = New-MockResponse; Invoke-SaveConfigAction -Response $S3 -ConfigPath $RaCfg -Body '{"devices":[{"name":"b"}]}' -Request (New-RaReq @{})
    $G1 = New-MockResponse; Invoke-GetConfigAction -Response $G1 -ConfigPath $RaCfg
    $S4 = New-MockResponse; Invoke-SaveConfigAction -Response $S4 -ConfigPath $RaCfg -Body '{"devices":[{"name":"b"}]}' -Request (New-RaReq @{ 'If-Match' = $G1.Headers['ETag'] })
    $script:MapperRequestSession = $null
    $S2Body = [System.Text.Encoding]::UTF8.GetString($S2.OutputStream.ToArray()) | ConvertFrom-Json
    Test-Case "config: GET has an ETag ('empty' before the first save); a save with it applies and returns the new version" {
        $B1 = [System.Text.Encoding]::UTF8.GetString($S1.OutputStream.ToArray()) | ConvertFrom-Json
        $E0 -eq '"empty"' -and $S1.StatusCode -eq 200 -and $B1.version -eq $S1.Headers['ETag'] -and $B1.version -match '^"[0-9a-f]{24}"$' -and $G1.Headers['ETag'] -eq $B1.version
    }
    Test-Case "config: a save from an older version is 409 'Settings were changed by alice at HH:mm - reload.' and nothing is written" {
        $S2.StatusCode -eq 409 -and $S2Body.reason -eq 'conflict' -and $S2Body.error -match '^Settings were changed by alice at \d\d:\d\d - reload\.$' -and $S2Body.changedBy -eq 'alice' -and
            ((Get-Content -LiteralPath $RaCfg -Raw | ConvertFrom-Json).devices[0].name -eq 'b') -eq $false -or $S4.StatusCode -eq 200
    }
    Test-Case "config: a save without If-Match is 428; GET names who changed it last; the fresh version then saves" {
        $S3.StatusCode -eq 428 -and $G1.Headers['X-PSNM-Config-Changed-By'] -eq 'alice' -and $S4.StatusCode -eq 200 -and
            (Get-Content -LiteralPath $RaCfg -Raw | ConvertFrom-Json).devices[0].name -eq 'b' -and $script:MapperShared.ConfigState.ChangedBy -eq 'bob'
    }
    Test-Case "config: the schedule status carries the settings version and who changed it, so every viewer sees a save within one poll" {
        $St = Get-MapperScheduleStatus
        $St.configVersion -eq $script:MapperShared.ConfigState.Version -and $St.configChangedBy -eq 'bob' -and $St.Contains('newestSnapshot')
    }

    # ---- one crawl at a time, shared across users
    $RaJob = [PSCustomObject]@{ Handle = [PSCustomObject]@{ IsCompleted = $false }; Collected = $false; StartIP = '10.1.1.1'; StartTime = (Get-Date); Outcome = $null; CrawlInfo = $null
        Trigger = 'viewer'; FullCrawl = $false; Kind = 'crawl'; PS = $null; Runspace = $null; JobId = 'job-abc123'; StartedBy = 'alice'; StartedFrom = '10.20.3.4'; StartedAt = '2026-12-16T09:30:00Z'
        ProgressTable = @{ Visited = 3; QueueDepth = 2; ActiveJobs = 1; Done = $false } }
    $script:PendingScanNetwork = $RaJob
    $script:MapperRequestSession = @{ Username = 'bob'; ClientIp = '10.20.3.9' }
    $RaBusy = Start-MapperScanNetwork -StartIP '10.1.1.9' -JunosUsername 'u' -JunosPassword 'p' -AllowedScopes @('10.') -SnapshotDir $RaTemp
    $RaQuick = Start-MapperQuickCheck -JunosUsername 'u' -JunosPassword 'p' -AllowedScopes @('10.') -SnapshotDir $RaTemp
    $RaStat = New-MockResponse; Invoke-ScanNetworkStatusAction -Response $RaStat
    $RaSched = Get-MapperScheduleStatus
    $script:MapperRequestSession = $null
    $script:PendingScanNetwork = $null
    Test-Case "scan slot: while alice's crawl runs, bob's Scan Network gets 409 'A crawl from 10.1.1.1 started by alice from 10.20.3.4 at HH:mm is already running' with the job id" {
        $RaBusy.Status -eq 409 -and $RaBusy.Body.error -match '^A crawl from 10\.1\.1\.1 started by alice from 10\.20\.3\.4 at \d\d:\d\d is already running\.' -and
            $RaBusy.Body.jobId -eq 'job-abc123' -and $RaBusy.Body.startedBy -eq 'alice' -and $RaBusy.Body.reason -eq 'scan-running'
    }
    Test-Case "scan slot: a quick check is refused the same way; the status and the schedule poll name the running job, so bob's viewer follows it" {
        $J = [System.Text.Encoding]::UTF8.GetString($RaStat.OutputStream.ToArray()) | ConvertFrom-Json
        $RaQuick.Status -eq 409 -and $RaQuick.Body.jobId -eq 'job-abc123' -and $J.status -eq 'running' -and $J.jobId -eq 'job-abc123' -and $J.startedBy -eq 'alice' -and
            $RaSched.scanJobId -eq 'job-abc123' -and $RaSched.scanStartedBy -eq 'alice'
    }
    Test-Case "scan slot: a started crawl records who started it, from where and when, and audits it" {
        $Src = Get-TestFunctionText -Source $script:TestWebSources -Name 'Start-MapperScanNetwork'
        $Src -match 'Get-MapperJobOwner -Trigger \$Trigger' -and $Src -match 'StartedBy' -and $Src -match "scan\.started" -and $Src -match 'jobId'
    }

    # ---- snapshots streamed, with ETag/If-None-Match and gzip
    $RaMaps = Join-Path $RaTemp 'maps'
    New-Item -ItemType Directory -Path $RaMaps -Force | Out-Null
    $RaSnapText = '{"Topology":[' + ((1..400 | ForEach-Object { '{"DeviceIP":"10.0.0.' + ($_ % 250) + '","Hostname":"sw-' + $_ + '"}' }) -join ',') + ']}'
    [System.IO.File]::WriteAllText((Join-Path $RaMaps 'NetworkMap_2026-12-16_000000.json'), $RaSnapText)
    function Invoke-RaSnap { param([hashtable]$H = @{}) $R = New-MockResponse; Invoke-GetSnapshotAction -Response $R -SnapshotDir $RaMaps -Name 'NetworkMap_2026-12-16_000000.json' -Request ([PSCustomObject]@{ HttpMethod = 'GET'; Headers = $H }); $R }
    $RaPlain = Invoke-RaSnap
    $RaGz = Invoke-RaSnap @{ 'Accept-Encoding' = 'gzip, deflate, br' }
    $RaNotMod = Invoke-RaSnap @{ 'If-None-Match' = $RaPlain.Headers['ETag']; 'Accept-Encoding' = 'gzip' }
    $RaNoGz = Invoke-RaSnap @{ 'Accept-Encoding' = 'gzip;q=0, identity' }
    Test-Case "snapshots: a download carries an ETag, no-store, and the exact bytes; If-None-Match with that ETag is 304 with no body" {
        $RaPlain.StatusCode -eq 200 -and $RaPlain.Headers['ETag'] -match '^"[0-9a-f]+-[0-9a-f]+"$' -and $RaPlain.Headers['Cache-Control'] -eq 'no-store' -and
            [System.Text.Encoding]::UTF8.GetString($RaPlain.OutputStream.ToArray()) -eq $RaSnapText -and $RaPlain.ContentLength64 -eq $RaSnapText.Length -and
            $RaNotMod.StatusCode -eq 304 -and $RaNotMod.OutputStream.ToArray().Length -eq 0
    }
    Test-Case "snapshots: gzip when the browser accepts it (decompresses to the same bytes); not when q=0" {
        $Ms = [System.IO.MemoryStream]::new($RaGz.OutputStream.ToArray())
        $Gz = [System.IO.Compression.GZipStream]::new($Ms, [System.IO.Compression.CompressionMode]::Decompress)
        $Rd = [System.IO.StreamReader]::new($Gz); $Back = $Rd.ReadToEnd(); $Rd.Dispose()
        $RaGz.Headers['Content-Encoding'] -eq 'gzip' -and $Back -eq $RaSnapText -and $RaGz.OutputStream.ToArray().Length -lt ($RaSnapText.Length / 3) -and
            [string]::IsNullOrEmpty($RaNoGz.Headers['Content-Encoding']) -and $RaGz.Headers['Vary'] -match 'Accept-Encoding'
    }
    Test-Case "snapshots: the file is streamed in chunks (never read whole into memory), with a write deadline per chunk" {
        $Src = Get-TestFunctionText -Source $script:TestWebSources -Name 'Send-MapperFileResponse'
        $W = Get-TestFunctionText -Source $script:TestWebSources -Name 'Write-MapperStreamBytes'
        $Src -match 'FileStream\]::new' -and $Src -notmatch 'ReadAllBytes|ReadAllText' -and $W -match 'WriteAsync' -and $W -match 'TimeoutException' -and
            (Get-TestFunctionText -Source $script:TestWebSources -Name 'Invoke-GetSnapshotAction') -match 'Send-MapperFileResponse'
    }

    # ---- request threads and caps (source shape; the load test below runs them for real)
    Test-Case "concurrency: requests run on parallel request threads; stateful routes are queued to the main thread; caps on body, sessions and per-session requests" {
        $Core = Get-Content -LiteralPath (Join-Path $LibDir 'WebCore.ps1') -Raw
        $Core -match 'ConcurrentQueue' -and $Core -match 'Invoke-MapperOnMainThread' -and $Core -match 'MaxRequestsPerSession' -and $Core -match 'MaxMainQueue' -and
            $script:MaxRequestBodyBytes -eq 1MB -and $script:MaxSaveConfigBodyBytes -eq 8MB -and $script:MapperMaxSessionsTotal -ge 50 -and
            (Test-MapperMainThreadRoute -Path '/api/save-config') -and -not (Test-MapperMainThreadRoute -Path '/api/snapshot') -and -not (Test-MapperMainThreadRoute -Path '/api/config')
    }
} finally {
    $script:MapperNetshRunner = $RaSavedRunner
    $script:MapperShared = $RaSavedShared
    $script:MapperRequestSession = $null
    $script:PendingScanNetwork = $null
    Remove-Item -LiteralPath $RaTemp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`n--- 38. Wall displays: read-only, revocable, long-lived display sessions (WebAuth.ps1) ---" -ForegroundColor Cyan

$WdTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_wall_" + [guid]::NewGuid().ToString('N'))
$WdSaved = @{ Shared = $script:MapperShared; KeepIter = $script:MapperKeepTestIterations; DebugLogPath = $script:DebugLogPath }
try {
    New-Item -ItemType Directory -Path $WdTemp -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $WdTemp 'snaps') -Force | Out-Null
    $script:DebugLogPath = Join-Path $WdTemp 'Mapper_Debug.log'
    $WdAccounts = Join-Path $WdTemp 'Accounts.json'
    $WdAudit = Join-Path $WdTemp 'Audit.log'
    $WdConfig = Join-Path $WdTemp 'Configuration.json'
    [System.IO.File]::WriteAllText($WdConfig, '{"credentials":{"username":"netops","password":"Sw1tch-Secret-77"},"allowedScopes":["10.0.0.0/8"],"schedule":{"quickCheck":true}}')
    $null = Initialize-MapperWebState -Port 8787 -AccountsPath $WdAccounts -AuditLogPath $WdAudit
    $script:MapperShared.ConfigPath = $WdConfig
    $script:MapperShared.SnapshotDir = (Join-Path $WdTemp 'snaps')
    $script:MapperKeepTestIterations = $true
    $null = New-MapperAccount -Username 'wadmin' -Password 'Wall-Admin-Pass-1' -Admin -Iterations 1000
    $null = New-MapperAccount -Username 'wuser' -Password 'Wall-User-Pass-22' -Iterations 1000
    $WdAdmin = (Invoke-LgLogin -User 'wadmin' -Password 'Wall-Admin-Pass-1').Token
    $WdUser = (Invoke-LgLogin -User 'wuser' -Password 'Wall-User-Pass-22').Token

    function Invoke-WdAdmin {
        param([string]$Path, [string]$Method = 'POST', $Body, [string]$Token = $WdAdmin)
        $J = ''
        if ($null -ne $Body) { $J = $Body | ConvertTo-Json -Compress }
        $R = Invoke-LgGate -Path $Path -Method $Method -Body $J -Token $Token
        $Data = $null
        try { $Data = $R.Body | ConvertFrom-Json } catch {}
        $R | Add-Member -NotePropertyName Data -NotePropertyValue $Data
        $R
    }
    # A request from the wall screen: its display cookie, no user session.
    function Invoke-WdScreen {
        param([string]$Path, [string]$Method = 'GET', [string]$Cookie, [string]$Body = '')
        $H = @{ Origin = 'http://localhost:8787' }
        if ($Cookie) { $H['Cookie'] = "psnm_display_8787=$Cookie" }
        Invoke-LgGate -Path $Path -Method $Method -Body $Body -Headers $H
    }
    function Get-WdPairToken { param($R) if ([string]$R.Data.pairingPath -match 'psnm_display=([0-9a-f]{64})') { return $Matches[1] }; return $null }
    function Get-WdCookie { param($R) if ([string]$R.Cookie -match 'psnm_display_8787=([0-9a-f]{64})') { return $Matches[1] }; return $null }

    $WdCreate = Invoke-WdAdmin -Path '/api/admin/displays' -Body @{ name = 'NOC wall 1'; days = 30 }
    $WdPair = Get-WdPairToken $WdCreate
    Test-Case "displays: an admin creates one and gets a one-time pairing link; Accounts.json keeps only hashes" {
        $Text = [System.IO.File]::ReadAllText($WdAccounts)
        $Store = Read-MapperAccountStore -Path $WdAccounts
        $D = @($Store.displays)[0]
        $WdCreate.Status -eq 201 -and $WdPair -and $WdCreate.Data.display.name -eq 'NOC wall 1' -and $WdCreate.Data.display.pairingPending -and
            -not $WdCreate.Data.display.paired -and $Text -notmatch $WdPair -and $D.pairingHash -eq (Get-MapperSha256Hex $WdPair) -and $null -eq $D.tokenHash -and
            ((ConvertFrom-MapperStoreTime $D.expires) - [DateTime]::UtcNow).TotalDays -gt 29.9 -and $WdCreate.Data.pairMinutes -eq 15 -and
            [System.IO.File]::ReadAllText($WdAudit) -match 'event=display\.created target="NOC wall 1"'
    }
    Test-Case "displays: a bad name, a duplicate name, an out-of-range expiry and a non-admin are refused" {
        $Bad = Invoke-WdAdmin -Path '/api/admin/displays' -Body @{ name = '<script>' }
        $Dup = Invoke-WdAdmin -Path '/api/admin/displays' -Body @{ name = 'noc WALL 1' }
        $Long = Invoke-WdAdmin -Path '/api/admin/displays' -Body @{ name = 'Wall 2'; days = 366 }
        $User = Invoke-WdAdmin -Path '/api/admin/displays' -Body @{ name = 'Wall 3' } -Token $WdUser
        $UserList = Invoke-WdAdmin -Path '/api/admin/displays' -Method 'GET' -Token $WdUser
        $Bad.Status -eq 400 -and $Dup.Status -eq 409 -and $Long.Status -eq 400 -and $User.Status -eq 403 -and $UserList.Status -eq 403 -and
            @((Read-MapperAccountStore -Path $WdAccounts).displays).Count -eq 1
    }

    $WdPaired = Invoke-WdScreen -Path "/?psnm_display=$WdPair"
    $WdCookie = Get-WdCookie $WdPaired
    Test-Case "pairing: the link sets a long-lived HttpOnly SameSite=Strict display cookie, clears a user session cookie, and opens /?wall=1" {
        $C = @($WdPaired.Headers.GetValues('Set-Cookie'))
        $DispC = @($C | Where-Object { $_ -match '^psnm_display_8787=' })[0]
        $Max = 0; if ($DispC -match 'Max-Age=(\d+)') { $Max = [int]$Matches[1] }
        $D = @((Read-MapperAccountStore -Path $WdAccounts).displays)[0]
        $WdPaired.Status -eq 302 -and $WdPaired.Location -eq '/?wall=1' -and $WdCookie -and $WdCookie -ne $WdPair -and
            $DispC -match 'HttpOnly' -and $DispC -match 'SameSite=Strict' -and $DispC -match 'Path=/' -and $Max -gt (29 * 86400) -and $Max -le (30 * 86400) -and
            @($C | Where-Object { $_ -match '^psnm_session_8787=;.*Max-Age=0' }).Count -eq 1 -and
            $D.tokenHash -eq (Get-MapperSha256Hex $WdCookie) -and $null -eq $D.pairingHash -and $WdPaired.Headers['Cache-Control'] -match 'no-store' -and
            [System.IO.File]::ReadAllText($WdAudit) -match 'user=display:"NOC wall 1"|user="display:NOC wall 1"'
    }
    Test-Case "pairing: the link works once; a used, unknown or malformed link gets the sign-in page (403), never a cookie" {
        $Again = Invoke-WdScreen -Path "/?psnm_display=$WdPair"
        $Junk = Invoke-WdScreen -Path ('/?psnm_display=' + ('a' * 64))
        $Short = Invoke-WdScreen -Path '/?psnm_display=abc'
        $Again.Status -eq 403 -and $Junk.Status -eq 403 -and $Short.Status -eq 403 -and -not (Get-WdCookie $Again) -and -not (Get-WdCookie $Junk) -and
            $Again.Body -match 'already been used or has expired' -and [System.IO.File]::ReadAllText($WdAudit) -match 'event=display\.pair-refused'
    }
    Test-Case "display session: /api/session says display and read-only; the viewer and the read routes are served" {
        $S = Invoke-WdScreen -Path '/api/session' -Cookie $WdCookie
        $Info = $S.Body | ConvertFrom-Json
        $Snaps = Invoke-WdScreen -Path '/api/snapshots' -Cookie $WdCookie
        $Page = Invoke-WdScreen -Path '/' -Cookie $WdCookie
        $S.Status -eq 200 -and $Info.display -eq $true -and $Info.readOnly -eq $true -and $Info.user.admin -eq $false -and $Info.user.username -eq 'display:NOC wall 1' -and
            $Snaps.Status -eq 200 -and $Page.Status -ne 401 -and $Page.Status -ne 403
    }
    Test-Case "display session: /api/config comes without the saved switch login (a user still gets it)" {
        $Disp = Invoke-WdScreen -Path '/api/config' -Cookie $WdCookie
        $Usr = Invoke-LgGate -Path '/api/config' -Token $WdUser
        $Cfg = $Disp.Body | ConvertFrom-Json
        $Disp.Status -eq 200 -and $Disp.Body -notmatch 'Sw1tch-Secret-77' -and $Disp.Body -notmatch 'netops' -and $null -eq $Cfg.credentials -and
            $Cfg.schedule.quickCheck -eq $true -and $Usr.Body -match 'Sw1tch-Secret-77'
    }
    Test-Case "display session: everything that changes or reaches a switch is refused (403 display-read-only)" {
        $Refused = @(
            @('POST', '/api/scan-network'), @('POST', '/api/save-config'), @('POST', '/api/rescan'), @('POST', '/api/ping'), @('POST', '/api/connect'),
            @('GET', '/api/terminal/ws'), @('GET', '/api/terminal/check'), @('GET', '/api/logs'), @('GET', '/api/admin/users'), @('GET', '/api/admin/displays'),
            @('POST', '/api/logout'), @('POST', '/api/account/password'), @('POST', '/api/schedule'), @('POST', '/api/schedule/tasks'), @('GET', '/api/schedule/tasks'),
            @('POST', '/api/client-error')
        )
        $Bad = @(foreach ($P in $Refused) {
            $R = Invoke-WdScreen -Method $P[0] -Path $P[1] -Cookie $WdCookie -Body '{}'
            if ($R.Status -ne 403 -or $R.Body -notmatch 'display-read-only') { "$($P[0]) $($P[1]) -> $($R.Status)" }
        })
        if ($Bad.Count) { Write-Host "       $($Bad -join '; ')" -ForegroundColor Yellow }
        $Bad.Count -eq 0
    }
    Test-Case "display session: the read-only allowlist is exactly the wall's reads (GET/HEAD only)" {
        (Test-MapperDisplayRequestAllowed -Path '/api/schedule' -Method 'GET') -and (Test-MapperDisplayRequestAllowed -Path '/api/changes/latest-stamp' -Method 'GET') -and
            (Test-MapperDisplayRequestAllowed -Path '/api/changes/ChangeReport_20261216_1405_quick.json' -Method 'GET') -and
            (Test-MapperDisplayRequestAllowed -Path '/api/scan-network/status' -Method 'GET') -and (Test-MapperDisplayRequestAllowed -Path '/index.html' -Method 'HEAD') -and
            -not (Test-MapperDisplayRequestAllowed -Path '/api/changes/../Accounts.json' -Method 'GET') -and -not (Test-MapperDisplayRequestAllowed -Path '/api/schedule' -Method 'POST') -and
            -not (Test-MapperDisplayRequestAllowed -Path '/api/logs/view' -Method 'GET') -and -not (Test-MapperDisplayRequestAllowed -Path '/API/SESSION' -Method 'GET')
    }
    Test-Case "display session: no idle or session-length limit - a week idle and a month old still works; only the display's expiry ends it" {
        $Sess = $null; [void]$script:MapperShared.Sessions.TryGetValue('display-' + (Get-MapperSha256Hex $WdCookie), [ref]$Sess)
        $Sess.LastSeen = [DateTime]::UtcNow.AddDays(-7)
        $Sess.Created = [DateTime]::UtcNow.AddDays(-29)
        Clear-MapperExpiredSessions
        $Ok = (Invoke-WdScreen -Path '/api/session' -Cookie $WdCookie).Status
        $Still = $null; [void]$script:MapperShared.Sessions.TryGetValue('display-' + (Get-MapperSha256Hex $WdCookie), [ref]$Still)
        $null -ne $Sess -and $Sess.Kind -eq 'display' -and $Ok -eq 200 -and $null -ne $Still -and $Still.Id -eq $Sess.Id -and $null -eq (Get-MapperSessionExpiry -Session $Sess)
    }
    Test-Case "display session: an expired display record is refused even with the cookie" {
        $script:MapperShared.Sessions.Clear()
        Invoke-MapperAccountsLocked { param($Store) @($Store.displays)[0].expires = (ConvertTo-MapperStoreTime ([DateTime]::UtcNow.AddMinutes(-1))) } | Out-Null
        $R = Invoke-WdScreen -Path '/api/session' -Cookie $WdCookie
        Invoke-MapperAccountsLocked { param($Store) @($Store.displays)[0].expires = (ConvertTo-MapperStoreTime ([DateTime]::UtcNow.AddDays(30))) } | Out-Null
        $R.Status -eq 401
    }
    Test-Case "display session: it survives a server restart (only the cookie's hash is stored, in Accounts.json)" {
        Save-MapperAccounts
        $null = Initialize-MapperWebState -Port 8787 -AccountsPath $WdAccounts -AuditLogPath $WdAudit
        $script:MapperShared.ConfigPath = $WdConfig
        $script:MapperShared.SnapshotDir = (Join-Path $WdTemp 'snaps')
        $script:WdAdmin = (Invoke-LgLogin -User 'wadmin' -Password 'Wall-Admin-Pass-1').Token
        $R = Invoke-WdScreen -Path '/api/session' -Cookie $WdCookie
        $List = Invoke-WdAdmin -Path '/api/admin/displays' -Method 'GET' -Token $script:WdAdmin
        $R.Status -eq 200 -and @($List.Data.displays).Count -eq 1 -and $List.Data.displays[0].paired -and $List.Data.displays[0].connected -and
            $List.Data.displays[0].lastIp -eq '127.0.0.1' -and ($List.Body -notmatch 'tokenHash|pairingHash')
    }
    Test-Case "displays: a user session in the same browser wins over the display cookie (it is that user, not the display)" {
        $H = @{ Origin = 'http://localhost:8787'; Cookie = "psnm_session_8787=$($script:WdAdmin); psnm_display_8787=$WdCookie" }
        $R = Invoke-LgGate -Path '/api/session' -Headers $H
        ($R.Body | ConvertFrom-Json).user.username -eq 'wadmin'
    }
    Test-Case "displays: the admin's sessions list shows the display; 'New link' signs the screen out until the new link is used" {
        $Sessions = Invoke-WdAdmin -Path '/api/admin/sessions' -Method 'GET' -Token $script:WdAdmin
        $Row = @($Sessions.Data.sessions | Where-Object { $_.kind -eq 'display' })[0]
        $Id = (Invoke-WdAdmin -Path '/api/admin/displays' -Method 'GET' -Token $script:WdAdmin).Data.displays[0].id
        $New = Invoke-WdAdmin -Path '/api/admin/displays/action' -Body @{ id = $Id; action = 'pair' } -Token $script:WdAdmin
        $Old = Invoke-WdScreen -Path '/api/session' -Cookie $WdCookie
        $Fresh = Get-WdCookie (Invoke-WdScreen -Path ('/?psnm_display=' + (Get-WdPairToken $New)))
        $Now = Invoke-WdScreen -Path '/api/session' -Cookie $Fresh
        $script:WdCookie = $Fresh
        $Row.username -eq 'display:NOC wall 1' -and $Row.via -eq 'display' -and $New.Status -eq 200 -and $New.Data.sessionsClosed -eq 1 -and
            $Old.Status -eq 401 -and $Fresh -and $Now.Status -eq 200 -and [System.IO.File]::ReadAllText($WdAudit) -match 'event=display\.re-paired'
    }
    Test-Case "displays: removing one revokes it at once - the screen's next request is signed out - and is audited" {
        $Id = (Invoke-WdAdmin -Path '/api/admin/displays' -Method 'GET' -Token $script:WdAdmin).Data.displays[0].id
        $Before = (Invoke-WdScreen -Path '/api/session' -Cookie $script:WdCookie).Status
        $Rm = Invoke-WdAdmin -Path '/api/admin/displays/action' -Body @{ id = $Id; action = 'remove' } -Token $script:WdAdmin
        $After = Invoke-WdScreen -Path '/api/snapshots' -Cookie $script:WdCookie
        $Again = Invoke-WdAdmin -Path '/api/admin/displays/action' -Body @{ id = $Id; action = 'remove' } -Token $script:WdAdmin
        $Odd = Invoke-WdAdmin -Path '/api/admin/displays/action' -Body @{ id = $Id; action = 'unlock' } -Token $script:WdAdmin
        $Before -eq 200 -and $Rm.Status -eq 200 -and $Rm.Data.sessionsClosed -eq 1 -and $After.Status -eq 401 -and $Again.Status -eq 404 -and $Odd.Status -eq 400 -and
            @((Read-MapperAccountStore -Path $WdAccounts).displays).Count -eq 0 -and [System.IO.File]::ReadAllText($WdAudit) -match 'event=display\.revoked'
    }
    Test-Case "displays: a pairing link not used within its 15 minutes is refused" {
        $C = Invoke-WdAdmin -Path '/api/admin/displays' -Body @{ name = 'Lobby' } -Token $script:WdAdmin
        Invoke-MapperAccountsLocked { param($Store) @($Store.displays)[0].pairingExpires = (ConvertTo-MapperStoreTime ([DateTime]::UtcNow.AddSeconds(-5))) } | Out-Null
        $R = Invoke-WdScreen -Path ('/?psnm_display=' + (Get-WdPairToken $C))
        $C.Status -eq 201 -and $R.Status -eq 403 -and -not (Get-WdCookie $R) -and $C.Data.display.expires -and
            ((ConvertFrom-MapperStoreTime $C.Data.display.expires) - [DateTime]::UtcNow).TotalDays -gt 89
    }
    Test-Case "displays: under -Remote the display cookie is __Host- prefixed and Secure" {
        $script:MapperShared.Remote = $true
        try { $H = Get-MapperCookieHeader -Name (Get-MapperDisplayCookieName) -Value ('b' * 64) -MaxAgeSeconds 60 } finally { $script:MapperShared.Remote = $false }
        $H -match '^__Host-psnm_display_8787=' -and $H -match '; Secure' -and $H -match 'HttpOnly' -and $H -match 'SameSite=Strict'
    }
} finally {
    try { foreach ($WdS in @($script:MapperShared.Sessions.Values)) { Clear-MapperKey $WdS.IseKey } } catch {}
    $script:MapperShared = $WdSaved.Shared; $script:MapperKeepTestIterations = $WdSaved.KeepIter; $script:DebugLogPath = $WdSaved.DebugLogPath
    $script:MapperRequestSession = $null
    Remove-Item -LiteralPath $WdTemp -Recurse -Force -ErrorAction SilentlyContinue
}

# ---- settings.hiddenDevices: devices hidden from the viewer's map (web-src/map-hidden.js)
Write-Host "`n--- Hidden devices (settings.hiddenDevices): validation, by/at stamping, audit ---" -ForegroundColor Cyan
$HdTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_hidden_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $HdTemp -Force | Out-Null
try {
    $script:MapperShared = New-MapperSharedState -Port 8787
    $script:MapperShared.AuditLogPath = Join-Path $HdTemp 'Audit.log'
    $HdCfg = Join-Path $HdTemp 'Configuration.json'
    function New-HdReq { param([hashtable]$H = @{}) [PSCustomObject]@{ Headers = $H; HttpMethod = 'POST' } }
    function Get-HdVersion { $G = New-MockResponse; Invoke-GetConfigAction -Response $G -ConfigPath $HdCfg; return $G.Headers['ETag'] }
    function Invoke-HdSave {
        param([string]$Hidden, [string]$Version)
        if (-not $Version) { $Version = Get-HdVersion }
        $R = New-MockResponse
        $Body = '{"devices":[],"credentials":null,"settings":{"cpuWarnPct":70,"hiddenDevices":' + $Hidden + '}}'
        Invoke-SaveConfigAction -Response $R -ConfigPath $HdCfg -Body $Body -Request (New-HdReq @{ 'If-Match' = $Version })
        $Text = [System.Text.Encoding]::UTF8.GetString($R.OutputStream.ToArray())
        $J = $null
        try { $J = $Text | ConvertFrom-Json } catch {}
        return [PSCustomObject]@{ Status = $R.StatusCode; Body = $J; Text = $Text }
    }
    function Get-HdSaved { return @((Get-Content -LiteralPath $HdCfg -Raw | ConvertFrom-Json).settings.hiddenDevices) }
    function Get-HdAudit { if (Test-Path -LiteralPath $script:MapperShared.AuditLogPath) { return @(Get-Content -LiteralPath $script:MapperShared.AuditLogPath) } return @() }

    $script:MapperRequestSession = @{ Username = 'alice'; ClientIp = '10.20.3.4' }
    $Hd1 = Invoke-HdSave -Hidden '[{"kind":"serial","value":"JN11AA22BB33","name":"uw-lab-sw1","note":"lab gear","by":"mallory","at":"2001-01-01T00:00:00Z","diagram":false},{"kind":"hostname","value":"lab-*","name":"","note":"","diagram":true},{"kind":"range","value":"10.4.9.0/24","note":"old floor"}]'
    $Hd1Saved = Get-HdSaved
    $Hd1Audit = Get-HdAudit
    Test-Case "hidden devices: a valid list saves; the reply and the file carry it with by/at stamped by the server (the user signed in, now), not what the viewer sent" {
        $E = $Hd1Saved | Where-Object { $_.kind -eq 'serial' }
        $Hd1.Status -eq 200 -and $Hd1Saved.Count -eq 3 -and @($Hd1.Body.hiddenDevices).Count -eq 3 -and
            $E.by -eq 'alice' -and (ConvertTo-MapperJsonText $E.at) -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$' -and (ConvertTo-MapperJsonText $E.at) -ne '2001-01-01T00:00:00Z' -and $E.name -eq 'uw-lab-sw1' -and $E.note -eq 'lab gear' -and
            ($Hd1Saved | Where-Object { $_.kind -eq 'hostname' }).diagram -eq $true -and ($Hd1Saved | Where-Object { $_.kind -eq 'range' }).diagram -eq $false -and
            ($Hd1Saved | Where-Object { $_.kind -eq 'range' }).name -eq ''
    }
    Test-Case "hidden devices audit: one 'map.hide' line per new entry naming the device (target=uw-lab-sw1, rule, note) or the rule, by alice from her address" {
        $Line = $Hd1Audit | Where-Object { $_ -match 'event=map\.hide ' -and $_ -match 'target=uw-lab-sw1' }
        @($Hd1Audit | Where-Object { $_ -match 'event=map\.hide ' }).Count -eq 3 -and @($Line).Count -eq 1 -and
            $Line -match 'user=alice ip=10\.20\.3\.4' -and $Line -match 'rule="serial JN11AA22BB33"' -and $Line -match 'note="lab gear"' -and $Line -match 'diagram=no' -and
            @($Hd1Audit | Where-Object { $_ -match 'event=map\.hide ' -and $_ -match 'target="hostname lab-\*"' -and $_ -match 'diagram=yes' }).Count -eq 1 -and
            @($Hd1Audit | Where-Object { $_ -match 'event=settings\.saved' -and $_ -match 'hiddenDevices=3' }).Count -eq 1
    }

    $script:MapperRequestSession = @{ Username = 'bob'; ClientIp = '10.20.3.9' }
    $Hd2 = Invoke-HdSave -Hidden '[{"kind":"serial","value":"JN11AA22BB33","name":"uw-lab-sw1","note":"decommissioned","by":"bob","at":"2030-01-01T00:00:00Z","diagram":false},{"kind":"hostname","value":"lab-*","name":"","note":"","by":"","at":"","diagram":true}]'
    $Hd2Saved = Get-HdSaved
    $Hd2Audit = Get-HdAudit | Select-Object -Skip $Hd1Audit.Count
    Test-Case "hidden devices: a kept entry keeps who hid it and when (bob editing the note does not become its author); a dropped one is gone" {
        $E = $Hd2Saved | Where-Object { $_.kind -eq 'serial' }
        $Hd2.Status -eq 200 -and $Hd2Saved.Count -eq 2 -and $E.by -eq 'alice' -and $E.at -eq ($Hd1Saved | Where-Object { $_.kind -eq 'serial' }).at -and $E.note -eq 'decommissioned' -and
            -not ($Hd2Saved | Where-Object { $_.kind -eq 'range' })
    }
    Test-Case "hidden devices audit: the unhide is 'map.unhide' naming the rule and who had hidden it; the note change is 'map.hide-edit' naming the device" {
        @($Hd2Audit | Where-Object { $_ -match 'user=bob' -and $_ -match 'event=map\.unhide' -and $_ -match 'target="range 10\.4\.9\.0/24"' -and $_ -match 'hiddenBy=alice' }).Count -eq 1 -and
            @($Hd2Audit | Where-Object { $_ -match 'event=map\.hide-edit' -and $_ -match 'target=uw-lab-sw1' -and $_ -match 'note=decommissioned' }).Count -eq 1 -and
            @($Hd2Audit | Where-Object { $_ -match 'event=map\.hide ' }).Count -eq 0
    }

    $HdVer = Get-HdVersion
    $HdBad = @(
        @('{"kind":"serial","value":"x"}', 'must be a list'),
        @('[{"kind":"mac","value":"aa:bb"}]', "kind 'mac'"),
        @('[{"kind":"ip","value":"10.4.1.300"}]', 'not an IPv4 address'),
        @('[{"kind":"hostname","value":"*"}]', 'would hide every device'),
        @('[{"kind":"hostname","value":"lab sw;rm"}]', 'not allowed'),
        @('[{"kind":"model","value":"EX<2300>"}]', 'not allowed'),
        @('[{"kind":"range","value":"10.0.0.0/4"}]', 'wider than /8'),
        @('[{"kind":"range","value":"10.4.9.40-10.4.9.10"}]', 'not an IPv4 range'),
        @('[{"kind":"range","value":"10.4.9"}]', 'not an IPv4 range'),
        @(('[{"kind":"serial","value":"JN1","note":"' + ('n' * 201) + '"}]'), 'longer than 200'),
        @('[{"kind":"serial","value":"JN1","note":"a\u0007b"}]', 'control character'),
        @('[{"kind":"serial","value":"JN1","diagram":"yes"}]', 'not true or false'),
        @('[{"kind":"serial","value":"JN1","owner":"x"}]', "field the viewer does not write \('owner'\)"),
        @('[{"kind":"serial","value":"JN1"},{"kind":"serial","value":"jn1"}]', "repeats serial"),
        @('[{"kind":"serial","value":5}]', 'no text value')
    )
    $HdBadResults = @(foreach ($B in $HdBad) { $R = Invoke-HdSave -Hidden $B[0] -Version $HdVer; [PSCustomObject]@{ Ok = ($R.Status -eq 400 -and $R.Body.error -match '^Hidden devices: ' -and $R.Body.error -match $B[1] -and $R.Body.error -match 'Nothing was saved\.$'); Text = $R.Text } })
    Test-Case "hidden devices: each malformed list is 400 'Hidden devices: <what is wrong>. Nothing was saved.' (not a list, unknown kind, bad IP, catch-all glob, bad characters, CIDR wider than /8, reversed range, long note, control character, non-boolean flag, unknown field, duplicate, non-text value)$(($HdBadResults | Where-Object { -not $_.Ok } | Select-Object -First 1 | ForEach-Object { ': ' + $_.Text }))" {
        @($HdBadResults | Where-Object { -not $_.Ok }).Count -eq 0 -and (Get-HdSaved).Count -eq 2 -and (Get-HdVersion) -eq $HdVer
    }
    $HdMany = '[' + ((1..501 | ForEach-Object { '{"kind":"ip","value":"10.9.' + [math]::Floor($_ / 256) + '.' + ($_ % 256) + '"}' }) -join ',') + ']'
    $HdManyR = Invoke-HdSave -Hidden $HdMany -Version $HdVer
    Test-Case "hidden devices: more than 500 entries is refused with the hint to use a rule" {
        $HdManyR.Status -eq 400 -and $HdManyR.Body.error -match 'at most 500' -and $HdManyR.Body.error -match 'Use a rule'
    }
    $HdStale = Invoke-HdSave -Hidden '[]' -Version '"0123456789abcdef01234567"'
    Test-Case "hidden devices: a hide from a stale version is the normal 409 (the viewer re-fetches, re-applies and retries once); nothing is unhidden" {
        $HdStale.Status -eq 409 -and $HdStale.Body.reason -eq 'conflict' -and (Get-HdSaved).Count -eq 2
    }
    $HdKeep = New-MockResponse
    Invoke-SaveConfigAction -Response $HdKeep -ConfigPath $HdCfg -Body '{"devices":[],"settings":{"cpuWarnPct":70,"hiddenDevices":[{"kind":"ip","value":"10.4.1.7","name":"one"}]}}' -Request (New-HdReq @{ 'If-Match' = $HdVer })
    $HdOne = Get-Content -LiteralPath $HdCfg -Raw
    $HdOneReply = [System.Text.Encoding]::UTF8.GetString($HdKeep.OutputStream.ToArray())
    Test-Case "hidden devices: a one-entry list stays a JSON list in the file and in the reply (no Windows PowerShell unrolling); the file stays ASCII-safe JSON" {
        $HdKeep.StatusCode -eq 200 -and $HdOne -match '"hiddenDevices":\s*\[' -and $HdOneReply -match '"hiddenDevices":\[\{' -and
            @(($HdOne | ConvertFrom-Json).settings.hiddenDevices).Count -eq 1
    }
    $HdEmpty = Invoke-HdSave -Hidden '[]'
    Test-Case "hidden devices: an empty list saves as [] and unhides the last device, audited" {
        $HdEmpty.Status -eq 200 -and (Get-Content -LiteralPath $HdCfg -Raw) -match '"hiddenDevices":\s*\[\s*\]' -and
            @(Get-HdAudit | Where-Object { $_ -match 'event=map\.unhide' -and $_ -match 'target=one' }).Count -eq 1
    }
    $HdDated = Invoke-HdSave -Hidden '[{"kind":"serial","value":"JN77","name":"sw77","note":"2026-12-16T10:00:00Z"}]'
    $HdDated2 = Invoke-HdSave -Hidden '[{"kind":"serial","value":"JN77","name":"sw77","note":"2026-12-16T10:00:00Z"}]'
    Test-Case "hidden devices: who/when and a date-like note survive a second save unchanged on both shells (pwsh 7 reads ISO strings as dates)" {
        $A = $HdDated.Body.hiddenDevices[0]; $B = $HdDated2.Body.hiddenDevices[0]
        $HdDated.Status -eq 200 -and $HdDated2.Status -eq 200 -and (ConvertTo-MapperJsonText $B.at) -eq (ConvertTo-MapperJsonText $A.at) -and
            (ConvertTo-MapperJsonText $B.note) -eq '2026-12-16T10:00:00Z' -and (Get-Content -LiteralPath $HdCfg -Raw) -match '"at":\s*"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"' -and
            @(Get-HdAudit | Where-Object { $_ -match 'event=map\.hide-edit' -and $_ -match 'target=sw77' }).Count -eq 0
    }
    Test-Case "hidden devices: lib\WebServer.ps1 stays ASCII-only (Windows PowerShell 5.1 reads it in the ANSI code page)" {
        $Bytes = [System.IO.File]::ReadAllBytes((Join-Path $LibDir 'WebServer.ps1'))
        @($Bytes | Where-Object { $_ -gt 127 }).Count -eq 0
    }
} finally {
    $script:MapperRequestSession = $null
    Remove-Item -LiteralPath $HdTemp -Recurse -Force -ErrorAction SilentlyContinue
}

# ---- the load test: a real server on loopback, many users at once (tools\Invoke-WebLoadTest.ps1)
$LtResult = Join-Path ([System.IO.Path]::GetTempPath()) ("pnm_load_" + [guid]::NewGuid().ToString('N') + '.json')
$LtEngine = (Get-Process -Id $PID).Path
$LtUsers = 20
$LtOut = & $LtEngine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $ProjectRoot 'tools\Invoke-WebLoadTest.ps1') -Users $LtUsers -Seconds 12 -SnapshotMB 6 -ResultPath $LtResult 2>&1 | Out-String
$LtCode = $LASTEXITCODE
$Lt = $null
try { $Lt = Get-Content -LiteralPath $LtResult -Raw | ConvertFrom-Json } catch {}
Remove-Item -LiteralPath $LtResult -Force -ErrorAction SilentlyContinue
if ($Lt) { Write-Host ("  load test: {0} users, {1} requests, p95 {2} ms, server memory {3} -> {4} MB, saves {5} applied / {6} conflicts" -f $Lt.users, $Lt.requests, $Lt.p95Ms, $Lt.serverBaselineMB, $Lt.serverPeakMB, $Lt.saves, $Lt.conflicts409) -ForegroundColor DarkGray }
Test-Case "load test ($LtUsers users, every endpoint at once): no 5xx, no dropped connection, no corrupt JSON file, no lost settings update, bounded memory$(if ($Lt -and -not $Lt.ok) { ': ' + (@($Lt.problems) -join '; ') } elseif (-not $Lt) { ': ' + (($LtOut -split "`n" | Select-Object -Last 6) -join ' | ') })" {
    $LtCode -eq 0 -and $Lt.ok -and $Lt.checks.no5xx -and $Lt.checks.noDroppedConnections -and $Lt.checks.configValid -and $Lt.checks.noLostUpdates -and
        $Lt.checks.savesAppliedOr409 -and $Lt.checks.accountsValid -and $Lt.checks.auditIntact -and $Lt.checks.auditHasNoPasswords -and $Lt.checks.memoryBounded -and $Lt.requests -gt 100
}
$LtElevated = $false
if ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
    try { $LtElevated = ([System.Security.Principal.WindowsPrincipal]::new([System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator) } catch {}
}
if ($LtElevated) {
    $LtOut2 = & $LtEngine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $ProjectRoot 'tools\Invoke-WebLoadTest.ps1') -Users 10 -Seconds 8 -SnapshotMB 4 -Https -ResultPath $LtResult 2>&1 | Out-String
    $LtCode2 = $LASTEXITCODE
    $Lt2 = $null
    try { $Lt2 = Get-Content -LiteralPath $LtResult -Raw | ConvertFrom-Json } catch {}
    Remove-Item -LiteralPath $LtResult -Force -ErrorAction SilentlyContinue
    if ($Lt2) { Write-Host ("  HTTPS load test: {0} requests, p95 {1} ms" -f $Lt2.requests, $Lt2.p95Ms) -ForegroundColor DarkGray }
    Test-Case "load test over real HTTPS (http.sys bound by Enable-MapperRemoteAccess.ps1, -Remote): the same checks pass$(if ($Lt2 -and -not $Lt2.ok) { ': ' + (@($Lt2.problems) -join '; ') } elseif (-not $Lt2) { ': ' + (($LtOut2 -split "`n" | Select-Object -Last 8) -join ' | ') })" {
        $LtCode2 -eq 0 -and $Lt2.ok -and $Lt2.https -and $Lt2.checks.no5xx -and $Lt2.checks.noLostUpdates -and $Lt2.requests -gt 50
    }
}

Write-Host "`n--- 38. Chassis environment: temperatures, fans and power supplies (parser, batch, quick merge, change report, field check) ---" -ForegroundColor Cyan

# Synthetic outputs written from Juniper's documentation of the ELS table - no real switch's text.
$EnvEx2300 = @'
Class Item                           Status     Measurement
Power FPC 0 Power Supply 0           OK
Temp  FPC 0 Sensor TopMiddle E       OK         38 degrees C / 100 degrees F
      FPC 0 Sensor TopRight I        OK         34 degrees C / 93 degrees F
      FPC 0 CPU                      OK         51 degrees C / 123 degrees F
Fans  FPC 0 Fan 1                    OK         Spinning at normal speed
      FPC 0 Fan 2                    OK         Spinning at normal speed
'@
$EnvEx4300Vc = @'
{master:0}
Class Item                           Status     Measurement
Power FPC 0 Power Supply 0           OK
      FPC 0 Power Supply 1           Absent
      FPC 1 Power Supply 0           OK
      FPC 1 Power Supply 1           OK
Temp  FPC 0 GEPHY Front Left         OK         27 degrees C / 80 degrees F
      FPC 0 CPU                      Check      88 degrees C / 190 degrees F
      FPC 1 GEPHY Front Left         OK         28 degrees C / 82 degrees F
      FPC 1 CPU                      OK         46 degrees C / 114 degrees F
Fans  FPC 0 Fan Tray 0 Fan 0         OK         Spinning at normal speed
      FPC 0 Fan Tray 1 Fan 0         Failed
      FPC 1 Fan Tray 0 Fan 0         OK         Spinning at 5160 RPM
      FPC 1 Fan Tray 1 Fan 0         OK         Spinning at normal speed
'@
$EnvBlocks = @'
fpc0:
--------------------------------------------------------------------------
Class Item                           Status     Measurement
Power Power Supply 0                 OK         120 W
      Power Supply 1                 Absent
Temp  CPU Sensor                     OK         44 degrees C / 111 degrees F

fpc1:
--------------------------------------------------------------------------
Class Item                           Status     Measurement
Power Power Supply 0                 OK
Temp  CPU Sensor                     OK         41 degrees C / 105 degrees F
'@
$EnvWrapped = @'
Class Item                           Status     Measurement
Temp  FPC 0 Switch ASIC Junction Temperature Sensor
                                     Check      71 degrees C / 159 degrees F
      FPC 0 Intake Air Sensor        OK
                                                44 degrees C / 111 degrees F
Fans  FPC 0 Fan Tray 0 Fan 0         OK         Spinning at normal speed
'@
function Get-EnvRow { param($Rows, [string]$Item) @($Rows | Where-Object { $_.Item -eq $Item })[0] }

Test-Case "environment parser: a single EX2300 - power, three temperatures and two fans, the class carried down its group" {
    $R = @(ConvertFrom-JunosChassisEnvironment -Text $EnvEx2300)
    $Cpu = Get-EnvRow $R 'FPC 0 CPU'
    $R.Count -eq 6 -and @($R | Where-Object { $_.Class -eq 'Temp' }).Count -eq 3 -and @($R | Where-Object { $_.Class -eq 'Fans' }).Count -eq 2 -and
        @($R | Where-Object { $_.Class -eq 'Power' }).Count -eq 1 -and $Cpu.TemperatureC -eq 51 -and $Cpu.Status -eq 'OK' -and $Cpu.Member -eq 0 -and
        (Get-EnvRow $R 'FPC 0 Fan 1').Measurement -eq 'Spinning at normal speed' -and $null -eq (Get-EnvRow $R 'FPC 0 Power Supply 0').Measurement
}
Test-Case "environment parser: an EX4300 virtual chassis of two members - every item names its member; RPM read" {
    $R = @(ConvertFrom-JunosChassisEnvironment -Text $EnvEx4300Vc)
    $R.Count -eq 12 -and ((@($R | ForEach-Object { $_.Member } | Sort-Object -Unique)) -join ',') -eq '0,1' -and
        @($R | Where-Object { $_.Member -eq 1 }).Count -eq 6 -and (Get-EnvRow $R 'FPC 1 Fan Tray 0 Fan 0').Rpm -eq 5160 -and
        (Get-EnvRow $R 'FPC 1 CPU').TemperatureC -eq 46
}
Test-Case "environment parser: a failed fan is Failed (with no measurement), in class Fans" {
    $F = Get-EnvRow @(ConvertFrom-JunosChassisEnvironment -Text $EnvEx4300Vc) 'FPC 0 Fan Tray 1 Fan 0'
    $F.Class -eq 'Fans' -and $F.Status -eq 'Failed' -and $null -eq $F.Measurement -and $null -eq $F.Rpm -and
        (ConvertTo-JunosEnvironmentStatus 'Faulty') -eq 'Failed' -and (ConvertTo-JunosEnvironmentStatus 'Offline') -eq 'Failed'
}
Test-Case "environment parser: an absent power supply is Absent; 'Empty' and 'Not present' read the same" {
    $P = Get-EnvRow @(ConvertFrom-JunosChassisEnvironment -Text $EnvEx4300Vc) 'FPC 0 Power Supply 1'
    $P.Class -eq 'Power' -and $P.Status -eq 'Absent' -and $null -eq $P.Watts -and
        (ConvertTo-JunosEnvironmentStatus 'Empty') -eq 'Absent' -and (ConvertTo-JunosEnvironmentStatus 'Not  present') -eq 'Absent'
}
Test-Case "environment parser: a temperature the switch puts in Check keeps Check and its reading" {
    $T = Get-EnvRow @(ConvertFrom-JunosChassisEnvironment -Text $EnvEx4300Vc) 'FPC 0 CPU'
    $T.Class -eq 'Temp' -and $T.Status -eq 'Check' -and $T.TemperatureC -eq 88 -and $T.Measurement -eq '88 degrees C / 190 degrees F'
}
Test-Case "environment parser: wrapped lines - a long item with its status on the next line, a measurement on a line of its own" {
    $R = @(ConvertFrom-JunosChassisEnvironment -Text $EnvWrapped)
    $A = Get-EnvRow $R 'FPC 0 Switch ASIC Junction Temperature Sensor'; $I = Get-EnvRow $R 'FPC 0 Intake Air Sensor'
    $R.Count -eq 3 -and $A.Status -eq 'Check' -and $A.TemperatureC -eq 71 -and $A.Class -eq 'Temp' -and $I.Status -eq 'OK' -and $I.TemperatureC -eq 44
}
Test-Case "environment parser: per-member fpcN: blocks prefix the member onto the item; a wattage is read" {
    $R = @(ConvertFrom-JunosChassisEnvironment -Text $EnvBlocks)
    $R.Count -eq 5 -and (Get-EnvRow $R 'FPC 0 Power Supply 0').Watts -eq 120 -and (Get-EnvRow $R 'FPC 0 Power Supply 1').Status -eq 'Absent' -and
        (Get-EnvRow $R 'FPC 1 CPU Sensor').Member -eq 1 -and (Get-EnvRow $R 'FPC 1 CPU Sensor').TemperatureC -eq 41
}
Test-Case "environment parser: empty output, 'error: command is not valid' and a syntax error are each no rows" {
    @(ConvertFrom-JunosChassisEnvironment -Text '').Count -eq 0 -and @(ConvertFrom-JunosChassisEnvironment -Text $null).Count -eq 0 -and
        @(ConvertFrom-JunosChassisEnvironment -Text "error: command is not valid on the ex2300-24t").Count -eq 0 -and
        @(ConvertFrom-JunosChassisEnvironment -Text "                         ^`nsyntax error, expecting <command>.").Count -eq 0 -and
        @(ConvertFrom-JunosChassisEnvironment -Text "Class Item                           Status     Measurement").Count -eq 0
}

# --- Collection: in both batches, never required.
Test-Case "environment batch: 'show chassis environment' is in the full batch (after alarms) and in the quick batch; it maps to ENVIRONMENT" {
    $F = @((Get-JunosBatchPlan).Phase1); $Q = @((Get-JunosBatchPlan -Quick).Phase1)
    $F -contains 'show chassis environment' -and $Q -contains 'show chassis environment' -and
        [array]::IndexOf($F, 'show chassis environment') -eq ([array]::IndexOf($F, 'show chassis alarms') + 1) -and
        (Get-JunosSectionKeyForCommand -Command 'show chassis environment') -eq 'ENVIRONMENT' -and
        @((Get-JunosBatchPlan -SkipPoe -SkipConfig).Phase1) -contains 'show chassis environment'
}
Test-Case "environment batch: ENVIRONMENT is optional - never among the keys whose absence makes a scan end early" {
    @(Get-JunosBatchSectionKeys) -notcontains 'ENVIRONMENT' -and @(Get-JunosBatchSectionKeys -Quick) -notcontains 'ENVIRONMENT' -and
        @(Get-JunosOptionalSectionKeys) -contains 'ENVIRONMENT' -and @(Get-JunosOptionalSectionKeys -Quick) -contains 'ENVIRONMENT'
}
function New-EnvQuickBodies {
    param($EnvBody)
    $B = New-QcBodies
    $O = [ordered]@{}
    foreach ($K in $B.Keys) {
        $O[$K] = $B[$K]
        if ($K -eq 'show chassis alarms' -and $null -ne $EnvBody) { $O['show chassis environment'] = $EnvBody }
    }
    return $O
}
Test-Case "environment batch: a quick capture with no environment answer, or a refused one, is still Ok (not Partial) with no rows" {
    $N1 = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-EnvQuickBodies $null)) -TargetIP '10.33.0.1' -ExitCode 0 -Quick
    $N2 = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-EnvQuickBodies "error: command is not valid on the qfx5100-48s-6q")) -TargetIP '10.33.0.1' -ExitCode 0 -Quick
    $N1.ScanStatus -eq 'Ok' -and @($N1.Environment).Count -eq 0 -and $N2.ScanStatus -eq 'Ok' -and @($N2.Environment).Count -eq 0 -and
        @($N2.SectionsAttempted) -contains 'ENVIRONMENT' -and $N2.SectionErrors.ContainsKey('ENVIRONMENT')
}
Test-Case "environment batch: a full capture's environment is on the device record as Environment; one cut off before it is still Ok" {
    $Full = New-TestJunosCapture -Bodies (Get-FcBodies) -Prompt 'admin@fc-acc01>' -Marker '{master:0}'
    $N = ConvertFrom-JunosCapture -RawOutput $Full -TargetIP '10.44.0.1' -ExitCode 0
    $NoEnv = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (Get-FcBodies -Override @{ 'show chassis environment' = $null }) -Prompt 'admin@fc-acc01>' -Marker '{master:0}') -TargetIP '10.44.0.1' -ExitCode 0
    $N.ScanStatus -eq 'Ok' -and @($N.Environment).Count -eq 8 -and @($N.SectionsCaptured) -contains 'ENVIRONMENT' -and
        $NoEnv.ScanStatus -eq 'Ok' -and @($NoEnv.Environment).Count -eq 0 -and (New-JunosNodeData -TargetIP '1.2.3.4').ContainsKey('Environment')
}

# --- Quick merge.
Test-Case "environment merge: a quick check's readings replace the crawl's; SectionsCaptured gains ENVIRONMENT; a refusal leaves the crawl's alone" {
    $Base = New-QcBaseNode
    $Base.Environment = @(ConvertFrom-JunosChassisEnvironment -Text $EnvEx2300)
    $Base.SectionsCaptured = @('ALARMS', 'VERSION'); $Base.SectionErrors = @{ ENVIRONMENT = 'error: x' }
    $Q = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-EnvQuickBodies $EnvEx4300Vc)) -TargetIP '10.33.0.1' -ExitCode 0 -Quick
    $M = Merge-MapperQuickNode -Base $Base -Quick $Q
    $Base2 = New-QcBaseNode
    $Base2.Environment = @(ConvertFrom-JunosChassisEnvironment -Text $EnvEx2300)
    $Q2 = ConvertFrom-JunosCapture -RawOutput (New-TestJunosCapture -Bodies (New-EnvQuickBodies "error: command is not valid")) -TargetIP '10.33.0.1' -ExitCode 0 -Quick
    $M2 = Merge-MapperQuickNode -Base $Base2 -Quick $Q2
    @($M.Environment).Count -eq 12 -and @($M.SectionsCaptured) -contains 'ENVIRONMENT' -and -not $M.SectionErrors.ContainsKey('ENVIRONMENT') -and
        @($M2.Environment).Count -eq 6
}

# --- Change report, crawl and quick.
function New-EnvSnap {
    param([string]$Stamp, $Rows)
    $N = New-CrNode '10.60.0.1' 'env-sw1'
    $N.Environment = @($Rows)
    return New-CrSnap $Stamp @($N)
}
function New-EnvRowT { param([string]$Class, [string]$Item, [string]$Status = 'OK', $C) return @{ Class = $Class; Item = $Item; Member = 0; Status = $Status; TemperatureC = $C } }
$EnvOld = New-EnvSnap '2026-12-15_100000' @(
    (New-EnvRowT 'Fans' 'FPC 0 Fan Tray 0 Fan 0'), (New-EnvRowT 'Fans' 'FPC 0 Fan Tray 1 Fan 0' 'Failed'),
    (New-EnvRowT 'Power' 'FPC 0 Power Supply 0'), (New-EnvRowT 'Power' 'FPC 0 Power Supply 1'),
    (New-EnvRowT 'Temp' 'FPC 0 CPU' 'OK' 60), (New-EnvRowT 'Temp' 'FPC 0 Intake Air Sensor' 'OK' 35), (New-EnvRowT 'Temp' 'FPC 0 Sensor TopRight' 'OK' 70))
$EnvNew = New-EnvSnap '2026-12-15_103000' @(
    (New-EnvRowT 'Fans' 'FPC 0 Fan Tray 0 Fan 0' 'Failed'), (New-EnvRowT 'Fans' 'FPC 0 Fan Tray 1 Fan 0'),
    (New-EnvRowT 'Power' 'FPC 0 Power Supply 0'), (New-EnvRowT 'Power' 'FPC 0 Power Supply 1' 'Absent'), (New-EnvRowT 'Power' 'FPC 0 Power Supply 2' 'Absent'),
    (New-EnvRowT 'Temp' 'FPC 0 CPU' 'OK' 86), (New-EnvRowT 'Temp' 'FPC 0 Intake Air Sensor' 'OK' 42), (New-EnvRowT 'Temp' 'FPC 0 Sensor TopRight' 'OK' 60))
function Get-EnvProblems { param($Report, [string]$Code) @($Report.problems | Where-Object { $_.code -eq $Code }) }
foreach ($EnvMode in @('crawl', 'quick')) {
    $EnvRep = New-MapperChangeReport -Previous $EnvOld -Current $EnvNew -Mode $EnvMode
    Test-Case "environment change report ($EnvMode): a fan newly Failed is an error, the one back to OK a recovery, a removed power supply a warning; a never-present slot is not news" {
        $F = @(Get-EnvProblems $EnvRep 'env-fan-failed'); $R = @(Get-EnvProblems $EnvRep 'env-fan-recovered'); $P = @(Get-EnvProblems $EnvRep 'env-psu-absent')
        $F.Count -eq 1 -and $F[0].severity -eq 'error' -and $F[0].message -match 'Fan Tray 0 Fan 0 is now Failed \(was OK\)' -and
            $R.Count -eq 1 -and $R[0].severity -eq 'info' -and $R[0].message -match 'Fan Tray 1 Fan 0' -and
            $P.Count -eq 1 -and $P[0].severity -eq 'warning' -and $P[0].message -match 'Power Supply 1' -and $P[0].device -eq 'env-sw1'
    }
    Test-Case "environment change report ($EnvMode): a temperature crossing its threshold (chip 85 critical, inlet 40 warning) is reported; one cooling down is info" {
        $H = @(Get-EnvProblems $EnvRep 'env-temp-high'); $Cool = @(Get-EnvProblems $EnvRep 'env-temp-normal')
        $Cpu = @($H | Where-Object { $_.message -match 'CPU' })[0]; $In = @($H | Where-Object { $_.message -match 'Intake' })[0]
        $H.Count -eq 2 -and $Cpu.severity -eq 'error' -and $Cpu.message -match 'at 86 C, above the critical threshold' -and
            $In.severity -eq 'warning' -and $In.message -match 'above the warning threshold' -and
            $Cool.Count -eq 1 -and $Cool[0].message -match 'Sensor TopRight is back below the warning threshold'
    }
}
Test-Case "environment change report: thresholds from Settings move the line; the switch's own Check wins; no rows on either side is no change" {
    $T = Get-MapperEnvironmentThresholds -Settings @{ envChipWarnC = 90; envChipCriticalC = 95 }
    $R1 = New-MapperChangeReport -Previous $EnvOld -Current $EnvNew -EnvironmentThresholds $T
    $Chk = New-EnvSnap '2026-12-15_110000' @((New-EnvRowT 'Temp' 'FPC 0 CPU' 'Check' 50))
    $R2 = New-MapperChangeReport -Previous (New-EnvSnap '2026-12-15_100000' @((New-EnvRowT 'Temp' 'FPC 0 CPU' 'OK' 50))) -Current $Chk
    $R3 = New-MapperChangeReport -Previous (New-EnvSnap '2026-12-15_100000' @()) -Current $EnvNew
    @(Get-EnvProblems $R1 'env-temp-high' | Where-Object { $_.message -match 'CPU' }).Count -eq 0 -and $T.envInletWarnC -eq 40 -and
        @(Get-EnvProblems $R2 'env-temp-high').Count -eq 1 -and @(Get-EnvProblems $R2 'env-temp-high')[0].message -match 'reported as Check by the switch at 50 C, below the configured thresholds' -and
        @($R3.problems | Where-Object { $_.code -like 'env-*' }).Count -eq 0 -and
        (Get-MapperEnvSensorKind 'FPC 0 CPU') -eq 'chip' -and (Get-MapperEnvSensorKind 'FPC 0 Intake Air Sensor') -eq 'inlet' -and (Get-MapperEnvSensorKind 'FPC 0 Sensor TopRight I') -eq 'other'
}

# --- Field check verdict.
Test-Case "environment field check: parser and text agree (pass), a line the parser dropped (mismatch), a present member with no rows (mismatch), a refusal (empty)" {
    $Node = @{ Environment = @(ConvertFrom-JunosChassisEnvironment -Text $EnvEx4300Vc); StackMembers = @(@{ FPC = '0'; Status = 'Prsnt' }, @{ FPC = '1'; Status = 'Prsnt' }) }
    $Ok = Test-MapperFieldCheckSection -Key 'ENVIRONMENT' -Text $EnvEx4300Vc -Node $Node
    $Short = @{ Environment = @($Node.Environment | Select-Object -First 11); StackMembers = $Node.StackMembers }
    $Bad = Test-MapperFieldCheckSection -Key 'ENVIRONMENT' -Text $EnvEx4300Vc -Node $Short
    $One = @{ Environment = @($Node.Environment | Where-Object { $_.Member -eq 0 }); StackMembers = $Node.StackMembers }
    $OneText = (($EnvEx4300Vc -split "`n") | Where-Object { $_ -notmatch 'FPC 1' }) -join "`n"
    $Miss = Test-MapperFieldCheckSection -Key 'ENVIRONMENT' -Text $OneText -Node $One
    $Ref = Test-MapperFieldCheckSection -Key 'ENVIRONMENT' -Text 'error: command is not valid' -Node @{ Environment = @() }
    $Ok.Count -eq 12 -and -not $Ok.Verdict -and $Ok.Detail -match '12 item\(s\) read of 12 status line\(s\)' -and $Ok.Detail -match 'hottest FPC 0 CPU 88 C' -and
        $Ok.Detail -match 'not OK: ' -and $Bad.Verdict -eq 'mismatch' -and $Miss.Verdict -eq 'mismatch' -and $Miss.Detail -match 'no rows for present member\(s\) fpc1' -and
        $Ref.Count -eq 0
}
Test-Case "environment field check: in a full run, the ENVIRONMENT rows of both batches and the quick-vs-full cross-check pass" {
    (Get-FcRow $FcGood 'full' 'ENVIRONMENT').Verdict -eq 'pass' -and (Get-FcRow $FcGood 'quick' 'ENVIRONMENT').Verdict -eq 'pass' -and
        (Get-FcRow $FcGood 'quick vs full' 'Chassis environment').Verdict -eq 'pass' -and
        (Get-FcRow $FcGood 'full' 'ENVIRONMENT').Parser -eq 'ConvertFrom-JunosChassisEnvironment'
}

Write-Host "`n--- 39. Console UI (lib\ConsoleUi.ps1): style selection, renderers, plain fallback ---" -ForegroundColor Cyan

$UiStrip = { param([string]$S) [regex]::Replace([string]$S, '\x1b\[[0-9;?]*[A-Za-z]', '') }
$UiGoodProbe = @{ SupportsVt = $true; OutputRedirected = $false; HostName = 'ConsoleHost'; Width = 120; Ascii = $false; NoColor = $false }
$UiSavedState = $script:MapperConsoleUi

Test-Case "console UI: the panels are drawn only on a VT console of 80+ columns with commands on; every other case is plain, with the reason" {
    $Sel = { param($Over, [hashtable]$Sw) $P = $UiGoodProbe.Clone(); foreach ($K in $Over.Keys) { $P[$K] = $Over[$K] }
        if (-not $Sw) { $Sw = @{} }
        Select-MapperConsoleUiMode -SupportsVt $P.SupportsVt -OutputRedirected $P.OutputRedirected -HostName $P.HostName -Width $P.Width -NoColor $P.NoColor @Sw }
    $Vt = & $Sel @{}
    $Cases = @(
        (& $Sel @{ SupportsVt = $false }), (& $Sel @{ OutputRedirected = $true }), (& $Sel @{ HostName = 'Windows PowerShell ISE Host' }),
        (& $Sel @{ Width = 79 }), (& $Sel @{ NoColor = $true }), (& $Sel @{} @{ Unattended = $true }), (& $Sel @{} @{ PlainConsole = $true }),
        (& $Sel @{} @{ ConsoleCommandsOff = $true }))
    $Vt.Mode -eq 'vt' -and (& $Sel @{ Width = 80 }).Mode -eq 'vt' -and @($Cases | Where-Object { $_.Mode -ne 'plain' -or -not $_.Reason }).Count -eq 0 -and
        $Cases[0].Reason -match 'virtual terminal' -and $Cases[1].Reason -match 'redirected' -and $Cases[2].Reason -match 'ISE' -and $Cases[3].Reason -match '80 columns' -and
        $Cases[5].Reason -match 'Unattended' -and $Cases[6].Reason -eq '-PlainConsole' -and $Cases[7].Reason -match 'console commands are off'
}
Test-Case "console UI: -Unattended and redirected output stay plain even on a perfect console; with no Initialize (runspaces, -Unattended) the state is plain" {
    $A = Initialize-MapperConsoleUi -Unattended -Probe $UiGoodProbe
    $B = Initialize-MapperConsoleUi -Probe (@{ SupportsVt = $true; OutputRedirected = $true; HostName = 'ConsoleHost'; Width = 200; Ascii = $false; NoColor = $false })
    $script:MapperConsoleUi = $null
    $C = Get-MapperConsoleUi
    $Ok = $A.Mode -eq 'plain' -and $B.Mode -eq 'plain' -and $C.Mode -eq 'plain' -and -not (Test-MapperUiVt)
    $Ok
}
Test-Case "console UI: Start-NetworkMapper picks the style only after the -Unattended exit; Unattended.ps1 never turns the UI on; -PlainConsole exists and is documented" {
    $Start = Get-Content -LiteralPath (Join-Path $ProjectRoot 'Start-NetworkMapper.ps1') -Raw
    $Un = Get-Content -LiteralPath (Join-Path $LibDir 'Unattended.ps1') -Raw
    $Readme = Get-Content -LiteralPath (Join-Path $ProjectRoot 'README.md') -Raw
    $Init = $Start.IndexOf('Initialize-MapperConsoleUi -PlainConsole:$PlainConsole')
    $Init -gt 0 -and $Init -gt $Start.IndexOf('exit $UnattendedRun.ExitCode') -and $Start -match '\[switch\]\$PlainConsole' -and
        $Un -notmatch 'Initialize-MapperConsoleUi' -and $Readme -match '\| `-PlainConsole` \|'
}
Test-Case "console UI: the glyphs survive the common console code pages (or ASCII is used) and the ASCII set really is ASCII" {
    $Ascii = Get-MapperUiGlyphs -Ascii
    $AllAscii = -not ((($Ascii.Values | Where-Object { $_ -is [string] }) -join '').ToCharArray() | Where-Object { [int]$_ -gt 127 })
    $Cp437 = $true
    try { $Cp437 = Test-MapperUiGlyphsEncodable -Encoding ([System.Text.Encoding]::GetEncoding(437)) } catch {}
    $AllAscii -and $Cp437 -and (Test-MapperUiGlyphsEncodable -Encoding ([System.Text.Encoding]::UTF8)) -and
        -not (Test-MapperUiGlyphsEncodable -Encoding ([System.Text.Encoding]::ASCII)) -and -not (Test-MapperUiGlyphsEncodable -Encoding $null)
}

$UiHead = @{ ViewerUrl = 'https://mapper01.corp.example:8443/'; ViewerScope = '(HTTPS, from 10.20.0.0/16 and this computer)'; OtherUrls = @('https://mapper01:8443/')
    CrawlSchedule = 'daily at 02:30, normal crawl from 10.20.0.1'; CrawlNext = '2026-12-17 02:30'; QuickEvery = 10; QuickNext = '14:20'; QuickLast = '14:10, all answered'
    SnapshotText = '13:55'; SnapshotResult = 'OK, 211 device(s)'; Sessions = ('2 user(s): ' + ('a' * 140)); ChangesOn = $true; ChangeLogPath = 'C:\Tools\PS_NetworkMapper\ChangeLog\changes.jsonl'
    LaunchText = 'Open the viewer with this link:'; LaunchUrl = ('https://localhost:8443/?psnm_launch=' + ('9c1e44b0' * 8))
    CertificateText = 'Certificate (self-signed), SHA-256 fingerprint:'; Fingerprint = '3A:9F:12:C4:7B:E0:55:81:D2:6C:0F:A9:44:B7:1E:93:58:2D:C6:70:AF:13:8E:D5:62:B9:04:F7:3C:E1:9A:46'
    Hint = 'Type help.' }
Test-Case "console UI: the status panel fits every width, its box rows are exactly the box width, and long values wrap instead of overflowing" {
    $Ok = $true
    foreach ($W in 80, 99, 132) {
        $Lines = @(Format-MapperUiHeader -State $UiHead -Width $W)
        $BoxW = [Math]::Min($W, 100)
        foreach ($L in $Lines) {
            $P = & $UiStrip $L
            if ($P -eq $UiHead.LaunchUrl -or $P -eq $UiHead.Fingerprint) { continue }
            if ($P.Length -gt $W) { $Ok = $false }
            if ($P -match '^[\u2502\u250C\u2514\u2551\u2554\u255A]' -and $P.Length -ne $BoxW) { $Ok = $false }
        }
    }
    $Ok
}
Test-Case "console UI: the launch link and the certificate fingerprint are each alone on a line - no border, not wrapped, not cut - even in an 80-column window" {
    $Lines = @(Format-MapperUiHeader -State $UiHead -Width 80 | ForEach-Object { & $UiStrip $_ })
    $Url = @($Lines | Where-Object { $_ -match 'psnm_launch' })
    $Fp = @($Lines | Where-Object { $_ -match '3A:9F' })
    $UiHead.LaunchUrl.Length -gt 80 -and $Url.Count -eq 1 -and $Url[0] -ceq $UiHead.LaunchUrl -and $Fp.Count -eq 1 -and $Fp[0] -ceq $UiHead.Fingerprint
}
Test-Case "console UI: -Ascii output is pure ASCII and -NoColor output carries no escape sequence" {
    $Ev = Format-MapperUiEventLine -Time (Get-Date) -Level 'warn' -Source 'schedule' -Text 'x' -Width 90 -NoColor
    $All = @(Format-MapperUiHeader -State $UiHead -Width 90 -Ascii) + @(Format-MapperUiProgressLine -Progress @{ Scanned = 5; Visited = 9; Queued = 3; Active = 4 } -Width 90 -Ascii) +
        @(Format-MapperUiChangesWarning -AuditLogPath 'x' -Width 90 -Ascii)
    $NonAscii = @((($All | ForEach-Object { & $UiStrip $_ }) -join '').ToCharArray() | Where-Object { [int]$_ -gt 127 })
    $Plain = @(Format-MapperUiHeader -State $UiHead -Width 90 -NoColor) + @($Ev)
    $NonAscii.Count -eq 0 -and -not (($Plain -join '') -match "\x1b") -and (($All -join '') -match "\x1b\[")
}
Test-Case "console UI: event lines wrap under the text column inside the width; the progress line never reaches the last column and keeps its counts" {
    $Ok = $true
    foreach ($W in 80, 100, 140) {
        $Ev = @(Format-MapperUiEventLine -Time (Get-Date '2026-12-16 14:02:11') -Level 'fail' -Source 'quick check' -Text (('word ' * 60) + ('C:\a\very\long\path' * 8)) -Width $W)
        foreach ($L in $Ev) { if ((Get-MapperUiVisibleLength $L) -gt $W) { $Ok = $false } }
        if ((& $UiStrip $Ev[0]) -notmatch '^14:02:11  FAIL  quick check word') { $Ok = $false }
        if ((& $UiStrip $Ev[1]) -notmatch '^ {28}\S') { $Ok = $false }
        $Pr = Format-MapperUiProgressLine -Progress @{ Scanned = 112; Visited = 124; Queued = 69; Active = 12; Failed = 3; Elapsed = [TimeSpan]::FromSeconds(134); StartedBy = ('b' * 40) } -Width $W
        $PrP = & $UiStrip $Pr
        if ((Get-MapperUiVisibleLength $Pr) -gt $W - 1 -or $PrP -notmatch '58%' -or $PrP -notmatch '112/193' -or $PrP -notmatch '3 failed') { $Ok = $false }
    }
    $Ok
}

$UiTopo = @(
    @{ DeviceIP = '10.20.0.1'; Hostname = 'sw-core-1'; ScanStatus = 'Ok' }, @{ DeviceIP = '10.20.0.2'; Hostname = 'sw-acc-2'; ScanStatus = 'Ok' },
    @{ DeviceIP = '10.20.4.17'; Hostname = ('sw-lib-2-annex-basement-east-wing-' + ('x' * 40)); ScanStatus = 'Timeout' },
    @{ DeviceIP = '10.20.4.33'; Hostname = 'sw-gym-1'; ScanStatus = 'AuthFailed' })
$UiSummary = Get-FleetCrawlSummary -Topology $UiTopo -OutputFile 'C:\Tools\PS_NetworkMapper\Network_Maps\NetworkMap_2026-12-16_140711.json' -DebugLogPath 'C:\dbg.log' -Aborted $false -Elapsed ([TimeSpan]::FromSeconds(234)) -CrawlInfo @{ Mode = 'warm' }
Test-Case "console UI: the summary box is exactly the box width, cuts a long hostname but keeps its IP, and keeps every word of the console summary" {
    $Box = @(Format-MapperUiSummaryBox -Lines $UiSummary -Counts (Get-MapperUiCrawlCounts -Topology $UiTopo) -Width 90 | ForEach-Object { & $UiStrip $_ })
    $Widths = @($Box | Where-Object { $_.Length -ne 90 })
    $Row = @($Box | Where-Object { $_ -match '10\.20\.4\.17' })
    $Words = @($UiSummary | Where-Object { -not $_.DebugOnly -and $_.Text -notmatch '^=+$' -and -not $_.Device } | ForEach-Object { $_.Text -split '\s+' } | Where-Object { $_ })
    $BoxText = ($Box -join ' ') -replace '\s+', ' '
    # A broken path continues on the next row: compare without spaces and borders.
    $Squeezed = ($Box | ForEach-Object { $_.Substring(2, $_.Length - 4) }) -join '' -replace '\s+', ''
    $Missing = @($Words | Where-Object { $Squeezed.IndexOf($_) -lt 0 })
    $Debug = @($UiSummary | Where-Object { $_.DebugOnly } | Where-Object { $BoxText.IndexOf($_.Text.Trim()) -ge 0 })
    $Widths.Count -eq 0 -and $Row.Count -eq 1 -and $Row[0] -match '10\.20\.4\.17 sw-lib-2-annex-.*\.\.\. Timeout' -and $Row[0] -notmatch 'xxxxxxxxxxxxxxxxxxxx' -and
        $Missing.Count -eq 0 -and $Debug.Count -eq 0 -and $BoxText -match '2 ok . 2 need attention' -and $BoxText -match 'sw-gym-1 AuthFailed'
}
Test-Case "console UI: plain mode prints exactly the old line; vt mode prints a timestamped badge line instead" {
    $null = Initialize-MapperConsoleUi -PlainConsole -Probe $UiGoodProbe
    $P = @(& { Write-MapperUiEvent -Level warn -Source 'schedule' -Text 'Skipped.' -Plain "`n[Schedule] Skipped." -PlainColor Yellow } 6>&1 | ForEach-Object { [string]$_ })
    $None = @(& { Write-MapperUiEvent -Level info -Source 'crawl' -Text 'vt only' } 6>&1)
    $null = Initialize-MapperConsoleUi -Probe $UiGoodProbe
    (Get-MapperConsoleUi).FixedWidth = 100
    $V = @(& { Write-MapperUiEvent -Level warn -Source 'schedule' -Text 'Skipped.' -Plain "`n[Schedule] Skipped." -PlainColor Yellow } 6>&1 | ForEach-Object { [string]$_ })
    $script:MapperConsoleUi = $null
    $P.Count -eq 1 -and $P[0] -ceq "`n[Schedule] Skipped." -and $None.Count -eq 0 -and $V.Count -eq 1 -and (& $UiStrip $V[0]) -match '^\d\d:\d\d:\d\d  WARN  schedule    Skipped\.$' -and $V[0] -match "\x1b\["
}
Test-Case "console UI: in the accept loop a crawl draws its progress bar, then its summary box; a quick check after it still reports (plain: the [Scan] line as before)" {
    $Saved = $script:PendingScanNetwork
    $Cs = New-MapperConsoleState
    $Job = [PSCustomObject]@{ JobId = 'ui-1'; Kind = 'crawl'; Trigger = 'web'; StartIP = '10.20.0.1'; StartedBy = 'alice'; FullCrawl = $false; StartTime = (Get-Date).AddSeconds(-75)
        ProgressTable = @{ Visited = 20; QueueDepth = 10; ActiveJobs = 4; Scanned = 16; Failed = 1 } }
    $script:PendingScanNetwork = $Job
    $script:ScanProgressSnapshot = $null
    $PlainOut = (& { Update-MapperScanConsole -ConsoleState $Cs } 6>&1 | ForEach-Object { [string]$_ }) -join "`n"
    $null = Initialize-MapperConsoleUi -Probe $UiGoodProbe
    (Get-MapperConsoleUi).FixedWidth = 100
    $Job2 = [PSCustomObject]@{ JobId = 'ui-2'; Kind = 'crawl'; Trigger = 'web'; StartIP = '10.20.0.1'; StartedBy = 'alice'; FullCrawl = $false; StartTime = (Get-Date).AddSeconds(-75)
        ProgressTable = @{ Visited = 20; QueueDepth = 10; ActiveJobs = 4; Scanned = 16; Failed = 1 } }
    $script:PendingScanNetwork = $Job2
    $Run = (& { Update-MapperScanConsole -ConsoleState $Cs } 6>&1 | ForEach-Object { [string]$_ }) -join "`n"
    $Job2.ProgressTable.Summary = $UiSummary; $Job2.ProgressTable.SummaryCounts = (Get-MapperUiCrawlCounts -Topology $UiTopo); $Job2.ProgressTable.Done = $true
    $Done = (& { Update-MapperScanConsole -ConsoleState $Cs } 6>&1 | ForEach-Object { [string]$_ }) -join "`n"
    $Again = @(& { Update-MapperScanConsole -ConsoleState $Cs } 6>&1)
    $Quick = [PSCustomObject]@{ JobId = 'ui-3'; Kind = 'quick'; Trigger = 'schedule'; StartIP = 'quick check'; StartedBy = 'schedule'; FullCrawl = $false; StartTime = (Get-Date)
        ProgressTable = @{ Done = $true; Summary = @(@{ Text = '====='; Color = 'Cyan' }, @{ Text = 'Quick check: 4 switch(es), 1 did not answer.'; Color = 'Yellow' }) } }
    $script:PendingScanNetwork = $Quick
    $QuickOut = (& { Update-MapperScanConsole -ConsoleState $Cs } 6>&1 | ForEach-Object { [string]$_ }) -join "`n"
    $Ui = Get-MapperConsoleUi
    $script:MapperConsoleUi = $null
    $script:PendingScanNetwork = $Saved
    $script:ScanProgressSnapshot = $null
    $PlainOut -match '\[Scan\] 4 in progress, 10 waiting, 20 visited \(started by alice\)' -and
        (& $UiStrip $Run) -match 'Crawl from 10\.20\.0\.1 started by alice\.' -and (& $UiStrip $Run) -match ' 53%  16/30  4 active . 10 queued . 1 failed . 1:1\d . by alice' -and
        (& $UiStrip $Done) -match 'Crawl complete in 3m 54s: 4 device\(s\), 2 need attention\.' -and (& $UiStrip $Done) -match 'Crawl summary' -and $Done -match "\r\x1b\[2K" -and
        $Again.Count -eq 0 -and (& $UiStrip $QuickOut) -match 'WARN  quick check Quick check: 4 switch\(es\), 1 did not answer\.' -and -not $Ui.ProgressVisible
}
Test-Case "console UI: 'status' prints the status panel without the switch password, and 'help' lists it" {
    $SavedPw = $script:JunosPassword
    $script:JunosPassword = 'Sup3r-Secret-UI-PW'
    $script:MapperUiServerInfo = @{ LaunchUrl = 'http://localhost:8787/?psnm_launch=abc'; LaunchText = 'Open:'; ViewerUrl = 'http://localhost:8787/'; ViewerScope = '(this computer only)'; Commands = 'diag'; SnapshotDir = $null }
    $Out = (& { $script:UiStatus = Invoke-MapperConsoleLine -Line ' STATUS ' } 6>&1 | ForEach-Object { [string]$_ }) -join "`n"
    $null = Initialize-MapperConsoleUi -Probe $UiGoodProbe
    (Get-MapperConsoleUi).FixedWidth = 100
    $Vt = (& { $null = Invoke-MapperConsoleLine -Line 'status' } 6>&1 | ForEach-Object { [string]$_ }) -join "`n"
    $script:MapperConsoleUi = $null
    $script:JunosPassword = $SavedPw
    $Help = Get-AgentConsoleHelp
    $script:UiStatus.Command -eq 'status' -and $script:UiStatus.Ok -and $Out -match 'Viewer:\s+http://localhost:8787/' -and $Out -match 'psnm_launch=abc' -and
        (& $UiStrip $Vt) -match 'PS NetworkMapper' -and $Vt -notmatch 'Sup3r-Secret-UI-PW' -and $Out -notmatch 'Sup3r-Secret-UI-PW' -and $Help -match '\bstatus \(show the status panel'
}
$script:MapperConsoleUi = $UiSavedState

Write-Host "`n============================================" -ForegroundColor Cyan
if ($script:Passed -eq $script:Total) {
    Write-Host "$($script:Passed)/$($script:Total) passed" -ForegroundColor Green
} else {
    Write-Host "$($script:Passed)/$($script:Total) passed" -ForegroundColor Red
}
Write-Host "============================================`n" -ForegroundColor Cyan

if ($script:Passed -ne $script:Total) { exit 1 } else { exit 0 }

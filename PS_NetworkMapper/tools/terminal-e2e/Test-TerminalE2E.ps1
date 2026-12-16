<#
.SYNOPSIS
    End-to-end check of the terminal's SSH transport (vendored SSH.NET, lib\WebTerminal.ps1) against a
    real sshd, e.g. the one tools/terminal-e2e/start-sshd.sh starts with fake-junos.sh as the shell.

.DESCRIPTION
    Test-only; never shipped. Proves, on the PowerShell it runs on: the pinned SSH.NET loads after its
    hash check; trust on first use returns the host key; a PTY is allocated at the requested size
    (stty size); typing reaches the shell and its output comes back; a window-change request resizes
    the PTY; a wrong stored key is refused as 'changed' before any password is sent; a wrong password
    is 'auth-failed'; and 'exit' closes the stream (Read returns 0).

.EXAMPLE
    pwsh -NoProfile -File tools/terminal-e2e/Test-TerminalE2E.ps1 -Device 127.0.0.5 -User psnmtest -Password 'Te5t-Pass!'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Device,
    [Parameter(Mandatory = $true)][string]$User,
    [Parameter(Mandatory = $true)][string]$Password,
    [int]$Port = 22
)
$ErrorActionPreference = 'Stop'
$Lib = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'lib'
. (Join-Path $Lib 'WebServer.ps1')
Initialize-MapperTerminalTypes -TypeLock $null

$Failed = 0
function Check([string]$Name, [bool]$Ok, [string]$Detail) {
    if ($Ok) { Write-Host "PASS $Name" -ForegroundColor Green } else { Write-Host "FAIL $Name -- $Detail" -ForegroundColor Red; $script:Failed++ }
}
function New-Secure([string]$Text) { $S = New-Object System.Security.SecureString; foreach ($C in $Text.ToCharArray()) { $S.AppendChar($C) }; $S.MakeReadOnly(); return $S }
function Read-Until($Stream, [string]$Pattern, [int]$TimeoutMs = 8000) {
    $Buf = New-Object byte[] 32768
    $Sb = New-Object System.Text.StringBuilder
    $Deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    while ([DateTime]::UtcNow -lt $Deadline) {
        $Task = $Stream.ReadAsync($Buf, 0, $Buf.Length)
        if (-not $Task.Wait([int][Math]::Max(1, ($Deadline - [DateTime]::UtcNow).TotalMilliseconds))) { break }
        if ($Task.Result -le 0) { return @{ Text = $Sb.ToString(); Closed = $true; Matched = $false } }
        [void]$Sb.Append([System.Text.Encoding]::UTF8.GetString($Buf, 0, $Task.Result))
        if ($Sb.ToString() -match $Pattern) { return @{ Text = $Sb.ToString(); Closed = $false; Matched = $true } }
    }
    return @{ Text = $Sb.ToString(); Closed = $false; Matched = $false }
}
function Send-Line($Stream, [string]$Text) { $B = [System.Text.Encoding]::UTF8.GetBytes($Text + "`r"); $Stream.Write($B, 0, $B.Length); $Stream.Flush() }

$Paths = @{ VendorDir = Join-Path $Lib 'vendor/sshnet' }
$Settings = @{ SshPort = $Port; ConnectTimeoutSeconds = 15; KeepAliveSeconds = 30 }
$Dev = @{ Ip = $Device; Name = 'e2e' }
$Cred = [pscustomobject]@{ UserName = $User; Password = (New-Secure $Password) }

# 1. First connection: TOFU, PTY at 100x30, typing and output, resize, close.
$T = New-MapperTerminalSshTransport -Device $Dev -Credential $Cred -KnownHost @{} -AcceptFingerprint $null -Cols 100 -Rows 30 -Settings $Settings -Paths $Paths
Check 'connects with no stored key (trust on first use)' (-not $T.ErrorCode -and $T.HostKeyDecision -eq 'new') "$($T.ErrorCode) $($T.ErrorMessage)"
if (-not $T.ErrorCode) {
    Check 'the host key fingerprint is the OpenSSH SHA256 form' ($T.HostKeyFingerprint -match '^SHA256:[A-Za-z0-9+/]{43}$') $T.HostKeyFingerprint
    $R = Read-Until $T.Stream ([regex]::Escape("$User@") + '\S+> $')
    Check 'the Junos-like prompt arrives' $R.Matched $R.Text
    Send-Line $T.Stream 'stty size'
    $R = Read-Until $T.Stream '30 100'
    Check 'a PTY is allocated at the requested size (stty size = 30 100)' $R.Matched $R.Text
    Check 'resize is available' ([bool]$T.CanResize) ''
    [void]$T.Resize(132, 43)
    Start-Sleep -Milliseconds 300
    Send-Line $T.Stream 'stty size'
    $R = Read-Until $T.Stream '43 132'
    Check 'a window-change request resizes the PTY (stty size = 43 132)' $R.Matched $R.Text
    Send-Line $T.Stream 'show interfaces terse'
    $R = Read-Until $T.Stream 'ge-0/0/47'
    Check 'a typed command runs and its output comes back' $R.Matched $R.Text
    Send-Line $T.Stream 'configure'
    $R = Read-Until $T.Stream '\[edit\]\s*\r?\n\S+# $'
    Check 'configuration mode shows [edit] and a # prompt' $R.Matched $R.Text
    Send-Line $T.Stream 'exit'
    Send-Line $T.Stream 'exit'
    $R = Read-Until $T.Stream 'never-matches' 8000
    Check 'exit closes the shell: the stream reads 0' $R.Closed $R.Text
    $Key = @{ Algorithm = $T.HostKeyAlgorithm; Key = $T.HostKey }
    $T.Dispose()

    # 2. A stored key that does not match is refused as changed.
    $Wrong = @{ Algorithm = $Key.Algorithm; Key = [Convert]::ToBase64String([byte[]](1..51)) }
    $T2 = New-MapperTerminalSshTransport -Device $Dev -Credential $Cred -KnownHost $Wrong -AcceptFingerprint $null -Cols 80 -Rows 24 -Settings $Settings -Paths $Paths
    Check 'a different stored key blocks the connection (changed)' ($T2.HostKeyDecision -eq 'changed' -and $null -eq $T2.Stream) "$($T2.HostKeyDecision) $($T2.ErrorCode)"
    if ($T2.Stream) { $T2.Dispose() }

    # 3. The matching key and a wrong password: auth-failed, no password in the message.
    $Bad = [pscustomobject]@{ UserName = $User; Password = (New-Secure 'definitely-wrong-pw') }
    $T3 = New-MapperTerminalSshTransport -Device $Dev -Credential $Bad -KnownHost $Key -AcceptFingerprint $null -Cols 80 -Rows 24 -Settings $Settings -Paths $Paths
    Check 'a wrong password is auth-failed (matching key)' ($T3.HostKeyDecision -eq 'match' -and $T3.ErrorCode -eq 'auth-failed' -and "$($T3.ErrorMessage)" -notmatch 'definitely-wrong') "$($T3.HostKeyDecision) $($T3.ErrorCode) $($T3.ErrorMessage)"
}
if ($Failed) { Write-Host "$Failed check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host 'all checks passed' -ForegroundColor Green

<#
.SYNOPSIS
    One-time Windows setup (run as administrator) so Start-NetworkMapper.ps1 -Remote can serve the
    web viewer over HTTPS to other computers without itself running as administrator.

.DESCRIPTION
    Does three things, each only when it is not already so (running it again changes nothing):
      1. Puts the certificate into LocalMachine\My (http.sys reads it from there).
      2. "netsh http add urlacl": lets the account that runs the mapper listen on https://+:<port>/.
      3. "netsh http add sslcert": binds the certificate to <address>:<port> for HTTPS, with the
         mapper's own application id.
      4. An inbound Windows Firewall rule for TCP <port> (Domain and Private profiles), limited to
         -AllowedClients when given.
    Every line it prints starts with "Changed:", "Unchanged:", "What if:" or "Note:", so you can see
    exactly what it did. -WhatIf prints what it would do and changes nothing (no admin needed).
    -Remove takes the reservation, the bindings and the firewall rule away again.

    Without -CertificatePath or -CertificateThumbprint it uses the certificate the mapper made for
    itself (Certificates\NetworkMapper_https.pfx): start the mapper once with -Remote first (it makes
    the certificate, then stops and prints the command to run here).

.EXAMPLE
    .\Enable-MapperRemoteAccess.ps1 -WhatIf
.EXAMPLE
    .\Enable-MapperRemoteAccess.ps1 -Port 8443 -AllowedClients '10.20.0.0/16','192.168.5.10'
.EXAMPLE
    .\Enable-MapperRemoteAccess.ps1 -CertificateThumbprint 3F2A...C1 -User 'CORP\svc-mapper'
.EXAMPLE
    .\Enable-MapperRemoteAccess.ps1 -Remove
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [int]$Port = 8443,
    # One local address to bind to; default all addresses (0.0.0.0 and [::]).
    [string]$BindAddress,
    # A .pfx to import into LocalMachine\My (asks for its password unless a DPAPI-protected .pass file
    # written by the mapper sits next to it).
    [string]$CertificatePath,
    # A certificate already in LocalMachine\My.
    [string]$CertificateThumbprint,
    # Addresses or CIDR ranges the firewall rule allows (default: any). The mapper's -AllowedClients
    # should match.
    [string[]]$AllowedClients,
    # The Windows account that runs the mapper (default: you).
    [string]$User,
    [switch]$Remove,
    # Leave the firewall alone (another tool manages it).
    [switch]$NoFirewall
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $ScriptDir 'lib\WebRemote.ps1')
$FileHelpers = Join-Path $ScriptDir 'lib\FileHelpers.ps1'
if (Test-Path -LiteralPath $FileHelpers) { . $FileHelpers }

$DryRun = [bool]$WhatIfPreference
if (-not (Test-MapperWindowsHost)) {
    Write-Host 'Enable-MapperRemoteAccess.ps1 configures Windows (http.sys, netsh, Windows Firewall). Remote access to the mapper is only available when it runs on Windows.' -ForegroundColor Red
    exit 2
}
if (-not $DryRun -and -not (Test-MapperElevated)) {
    Write-Host 'Run this once in a PowerShell window opened with "Run as administrator" (or add -WhatIf to see what it would do).' -ForegroundColor Red
    exit 2
}
if (-not $User) { $User = Get-MapperCurrentUserName }
# The mapper's own parser, so a comma-joined list (what `-File ... -AllowedClients a,b` passes from cmd)
# is read the same way here. It throws on a bad entry rather than returning nothing.
try { $null = ConvertTo-MapperCidrList -Text $AllowedClients }
catch { Write-Host "-AllowedClients: $($_.Exception.Message)" -ForegroundColor Red; exit 2 }

$Thumb = $null
$PfxPath = $null
$PfxPassword = $null
if (-not $Remove) {
    if ($CertificateThumbprint) {
        $Thumb = ($CertificateThumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    } else {
        $PfxPath = $CertificatePath
        if (-not $PfxPath) { $PfxPath = Get-MapperDefaultCertificatePath -MapperRoot $ScriptDir }
        if (-not (Test-Path -LiteralPath $PfxPath -PathType Leaf)) {
            Write-Host "No certificate at $PfxPath. Start the mapper once with -Remote (it makes one there), or give -CertificatePath <file.pfx> or -CertificateThumbprint <thumbprint>." -ForegroundColor Red
            exit 2
        }
        $PfxPassword = Read-MapperPfxPassword -Path $PfxPath
        try { $Cert = Import-MapperPfx -Path $PfxPath -Password $PfxPassword } catch {
            if ($PfxPassword) { Write-Host "Could not open $PfxPath with its stored password: $($_.Exception.Message)" -ForegroundColor Red; exit 2 }
            $PfxPassword = Read-Host -Prompt "Password of $PfxPath" -AsSecureString
            try { $Cert = Import-MapperPfx -Path $PfxPath -Password $PfxPassword } catch { Write-Host "Could not open $PfxPath : $($_.Exception.Message)" -ForegroundColor Red; exit 2 }
        }
        $Thumb = $Cert.Thumbprint
        Write-Host "Certificate $Thumb ($($Cert.Subject), valid until $($Cert.NotAfter.ToString('yyyy-MM-dd')))" -ForegroundColor Cyan
        Write-Host "SHA-256 fingerprint: $(Get-MapperCertificateFingerprint -Certificate $Cert)" -ForegroundColor Cyan
    }
}

try {
    $Lines = Invoke-MapperRemoteAccessSetup -Port $Port -BindAddress $BindAddress -Thumbprint $Thumb -PfxPath $PfxPath -PfxPassword $PfxPassword `
        -AllowedClients $AllowedClients -User $User -Remove:$Remove -DryRun:$DryRun -NoFirewall:$NoFirewall
} catch {
    Write-Host "Stopped: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
$Changed = @($Lines | Where-Object { $_ -like 'Changed:*' }).Count
if ($DryRun) {
    Write-Host 'Nothing was changed (-WhatIf).' -ForegroundColor Yellow
} elseif ($Remove) {
    Write-Host "Done: $Changed change(s). Remote access to the mapper on port $Port is off." -ForegroundColor Green
} else {
    Write-Host "Done: $Changed change(s). Now start the mapper as $User with: .\Start-NetworkMapper.ps1 -Remote -WebPort $Port$(if ($AllowedClients) { ' -AllowedClients ' + (($AllowedClients | ForEach-Object { "'$_'" }) -join ',') })" -ForegroundColor Green
}
exit 0

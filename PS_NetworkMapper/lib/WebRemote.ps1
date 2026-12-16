# Remote access over HTTPS for the web viewer (Start-NetworkMapper.ps1 -Remote). Dot-sourced by
# WebCore.ps1 and by Enable-MapperRemoteAccess.ps1; self-contained (no other lib file needed).
#
#   Transport   HttpListener on Windows is http.sys. http.sys does TLS itself with a certificate that
#               an administrator bound to the port once ("netsh http add sslcert"), and it lets a
#               non-admin process listen on https://+:<port>/ only after "netsh http add urlacl".
#               Enable-MapperRemoteAccess.ps1 does both (and the firewall rule) once, as admin; the
#               mapper itself never needs admin. It checks both at startup and prints the exact command
#               when one is missing, then refuses to start.
#   Other OSes  pwsh's managed HttpListener on Linux/macOS has no usable HTTPS, and plain HTTP to other
#               computers is not offered, so -Remote is refused there with an explanation.
#   Certificate -CertificateThumbprint (already in LocalMachine\My or CurrentUser\My), -CertificatePath
#               (a .pfx), or a self-signed one the mapper makes on first use: RSA 3072, SHA-256, valid two
#               years, SANs = this computer's host name, FQDN, every address it serves on and any
#               -HostName. It is kept as Certificates\NetworkMapper_https.pfx (readable by this account
#               only); the PFX password is random and stored next to it DPAPI-protected for this user.
#               The SHA-256 fingerprint is printed at every start so users can check what the browser
#               shows before they trust it.
#   Clients     -AllowedClients takes addresses and CIDR ranges (IPv4 and IPv6); others are dropped
#               before any route runs. Loopback is always allowed.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&. ASCII only.

# Identifies the mapper's sslcert bindings in "netsh http show sslcert" (any fixed GUID would do).
$script:MapperHttpAppId = '{1ea66d38-3682-4145-bae1-2af39a6aa671}'
$script:MapperDefaultRemotePort = 8443
$script:MapperCertFolderName = 'Certificates'
$script:MapperCertFileName = 'NetworkMapper_https.pfx'
$script:MapperCertYears = 2
$script:MapperCertRenewDays = 30
# Tests replace these: & $Runner <args[]> -> @{ ExitCode; Output }.
$script:MapperNetshRunner = $null

function Test-MapperWindowsHost {
    return ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
}

function Test-MapperElevated {
    if (-not (Test-MapperWindowsHost)) { return $false }
    try {
        $Id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        return ([System.Security.Principal.WindowsPrincipal]::new($Id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-MapperCurrentUserName {
    if (Test-MapperWindowsHost) {
        try { return [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch {}
    }
    return [System.Environment]::UserName
}

# ------------------------------------------------------------------------------------------------
# Addresses and CIDR ranges
# ------------------------------------------------------------------------------------------------
function ConvertTo-MapperIpAddress {
    param($Address)
    if ($null -eq $Address) { return $null }
    $A = $null
    if ($Address -is [System.Net.IPAddress]) { $A = $Address }
    else {
        $T = ([string]$Address).Trim()
        if ($T.StartsWith('[') -and $T.EndsWith(']')) { $T = $T.Substring(1, $T.Length - 2) }
        $P = $null
        if (-not [System.Net.IPAddress]::TryParse($T, [ref]$P)) { return $null }
        $A = $P
    }
    if ($A.IsIPv4MappedToIPv6) { $A = $A.MapToIPv4() }
    return $A
}

# '10.20.0.0/16', '192.0.2.7', '2001:db8::/32' -> @{ Text; Bytes; Prefix }. Throws on a bad entry.
function ConvertTo-MapperCidr {
    param([Parameter(Mandatory = $true)][string]$Text)
    $T = $Text.Trim()
    $Parts = $T -split '/', 2
    $A = ConvertTo-MapperIpAddress $Parts[0]
    if (-not $A) { throw "'$Text' is not an IP address or CIDR range (for example 10.20.0.0/16 or 192.0.2.7)." }
    $Bytes = $A.GetAddressBytes()
    $Max = $Bytes.Length * 8
    $Prefix = $Max
    if ($Parts.Length -eq 2) {
        $N = 0
        if (-not [int]::TryParse($Parts[1], [ref]$N) -or $N -lt 0 -or $N -gt $Max) { throw "'$Text' has a bad prefix length (0 to $Max)." }
        $Prefix = $N
    }
    return @{ Text = $T; Bytes = $Bytes; Prefix = $Prefix }
}

function ConvertTo-MapperCidrList {
    param([AllowNull()][string[]]$Text)
    $Out = [System.Collections.Generic.List[object]]::new()
    foreach ($Entry in @($Text)) {
        if ($null -eq $Entry) { continue }
        foreach ($Piece in ($Entry -split '[,;\s]+')) {
            if ($Piece) { $Out.Add((ConvertTo-MapperCidr -Text $Piece)) }
        }
    }
    return $Out.ToArray()
}

function Test-MapperIpInCidr {
    param($Address, $Cidr)
    $A = ConvertTo-MapperIpAddress $Address
    if (-not $A) { return $false }
    $B = $A.GetAddressBytes()
    if ($B.Length -ne $Cidr.Bytes.Length) { return $false }
    $Bits = $Cidr.Prefix
    for ($i = 0; $i -lt $B.Length; $i++) {
        if ($Bits -le 0) { return $true }
        $Take = [math]::Min(8, $Bits)
        $Mask = [byte]((0xFF -shl (8 - $Take)) -band 0xFF)
        if (($B[$i] -band $Mask) -ne ($Cidr.Bytes[$i] -band $Mask)) { return $false }
        $Bits -= $Take
    }
    return $true
}

function Test-MapperIpInCidrList {
    param($Address, [object[]]$List)
    foreach ($C in @($List)) { if ($C -and (Test-MapperIpInCidr -Address $Address -Cidr $C)) { return $true } }
    return $false
}

# This computer's unicast addresses (no loopback, no IPv6 link-local), for SANs and the Host check.
function Get-MapperLocalAddresses {
    $Out = [System.Collections.Generic.List[string]]::new()
    try {
        foreach ($Nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($Nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
            if ($Nic.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
            foreach ($U in $Nic.GetIPProperties().UnicastAddresses) {
                $A = $U.Address
                if ([System.Net.IPAddress]::IsLoopback($A)) { continue }
                if ($A.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 -and ($A.IsIPv6LinkLocal -or $A.IsIPv6Multicast)) { continue }
                $S = $A.ToString()
                if (-not $Out.Contains($S)) { $Out.Add($S) }
            }
        }
    } catch {}
    return $Out.ToArray()
}

# The names a browser may use for this server: host name, FQDN, served addresses, extra names.
function Get-MapperRemoteHostNames {
    param([AllowNull()][string]$BindAddress, [AllowNull()][string[]]$ExtraNames)
    $Names = [System.Collections.Generic.List[string]]::new()
    $Add = { param($N) if ($N) { $L = ([string]$N).Trim().TrimEnd('.').ToLowerInvariant(); if ($L -and -not $Names.Contains($L)) { $Names.Add($L) } } }
    $HostName = [System.Net.Dns]::GetHostName()
    & $Add $HostName
    try {
        $G = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        # Linux reports "(none)" when no domain is set.
        if ($G.DomainName -and $G.DomainName -match '^[A-Za-z0-9][A-Za-z0-9.-]*\z') { & $Add ($G.HostName + '.' + $G.DomainName) }
    } catch {}
    foreach ($E in @($ExtraNames)) { & $Add $E }
    if ($BindAddress -and $BindAddress -ne '0.0.0.0' -and $BindAddress -ne '+' -and $BindAddress -ne '*') { & $Add (ConvertTo-MapperIpAddress $BindAddress).ToString() }
    else { foreach ($A in (Get-MapperLocalAddresses)) { & $Add $A } }
    return , $Names.ToArray()
}

# "host:port" forms the Host header may take for one name (IPv6 in brackets; 443 also bare).
function Get-MapperHostHeaderForms {
    param([string]$Name, [int]$Port)
    $N = $Name
    $Ip = ConvertTo-MapperIpAddress $Name
    if ($Ip -and $Ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { $N = '[' + $Ip.ToString() + ']' }
    $Out = @("${N}:$Port")
    if ($Port -eq 443) { $Out += $N }
    return $Out
}

# ------------------------------------------------------------------------------------------------
# Certificates
# ------------------------------------------------------------------------------------------------
function Get-MapperCertificateFingerprint {
    param([Parameter(Mandatory = $true)]$Certificate)
    $Sha = [System.Security.Cryptography.SHA256]::Create()
    try { $H = $Sha.ComputeHash($Certificate.RawData) } finally { $Sha.Dispose() }
    return (($H | ForEach-Object { $_.ToString('X2') }) -join ':')
}

# The DNS names and IP addresses in the certificate's subjectAltName (Windows and OpenSSL formats).
function Get-MapperCertificateSans {
    param([Parameter(Mandatory = $true)]$Certificate)
    $Dns = [System.Collections.Generic.List[string]]::new()
    $Ips = [System.Collections.Generic.List[string]]::new()
    foreach ($Ext in $Certificate.Extensions) {
        if ($Ext.Oid.Value -ne '2.5.29.17') { continue }
        $Text = $Ext.Format($false)
        foreach ($M in [regex]::Matches($Text, '(?i)DNS(?: Name)?\s*[:=]\s*([^,\r\n]+)')) { $Dns.Add($M.Groups[1].Value.Trim()) }
        foreach ($M in [regex]::Matches($Text, '(?i)IP Address\s*[:=]\s*([^,\r\n]+)')) {
            $V = $M.Groups[1].Value.Trim()
            $A = ConvertTo-MapperIpAddress $V
            if ($A) { $Ips.Add($A.ToString()) } else { $Ips.Add($V) }
        }
    }
    return @{ DnsNames = $Dns.ToArray(); IpAddresses = $Ips.ToArray() }
}

# The key length in bits. Some .NET builds override only KeySize's setter (PowerShell then calls the
# property write-only), so the public modulus length is the fallback.
function Get-MapperRsaKeySize {
    param($Rsa)
    if ($null -eq $Rsa) { return 0 }
    $Size = 0
    try { $Size = [int]$Rsa.KeySize } catch { $Size = 0 }
    if ($Size -le 0) {
        try { $Size = $Rsa.ExportParameters($false).Modulus.Length * 8 } catch { $Size = 0 }
    }
    return $Size
}

# A self-signed server certificate (CertificateRequest: .NET Framework 4.7.2+ and .NET Core 2.0+).
function New-MapperSelfSignedCertificate {
    param([Parameter(Mandatory = $true)][string[]]$DnsNames, [string[]]$IpAddresses = @(), [int]$Years = $script:MapperCertYears)
    $ReqType = 'System.Security.Cryptography.X509Certificates.CertificateRequest' -as [type]
    if (-not $ReqType) { throw 'Making a certificate needs .NET Framework 4.7.2 or later (or PowerShell 7). Install it, or pass -CertificatePath / -CertificateThumbprint.' }
    $Rsa = $null
    try { $Rsa = [System.Security.Cryptography.RSA]::Create(3072) } catch {}
    if (-not $Rsa -or (Get-MapperRsaKeySize $Rsa) -lt 3072) {
        if (Test-MapperWindowsHost) { $Rsa = New-Object System.Security.Cryptography.RSACng 3072 }
        else { throw 'This .NET cannot make a 3072-bit RSA key.' }
    }
    $Cn = $DnsNames[0] -replace '[,=+<>#;"\\]', ''
    $Subject = New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName ("CN=$Cn, O=PS_NetworkMapper")
    $Req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest ($Subject, $Rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $Req.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension ($false, $false, 0, $true)))
    $Usage = [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]'DigitalSignature, KeyEncipherment'
    $Req.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509KeyUsageExtension ($Usage, $true)))
    $Eku = New-Object System.Security.Cryptography.OidCollection
    [void]$Eku.Add((New-Object System.Security.Cryptography.Oid ('1.3.6.1.5.5.7.3.1', 'Server Authentication')))
    $Req.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension ($Eku, $false)))
    $San = New-Object System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder
    foreach ($D in $DnsNames) { if ($D) { $San.AddDnsName($D) } }
    foreach ($I in @($IpAddresses)) { $A = ConvertTo-MapperIpAddress $I; if ($A) { $San.AddIpAddress($A) } }
    $Req.CertificateExtensions.Add($San.Build())
    $Now = [DateTimeOffset]::UtcNow
    return $Req.CreateSelfSigned($Now.AddDays(-1), $Now.AddYears($Years))
}

function New-MapperRandomPassword {
    $B = New-Object byte[] 24
    $R = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $R.GetBytes($B) } finally { $R.Dispose() }
    return [Convert]::ToBase64String($B)
}

# Writes the PFX (readable by this account only) and its random password, DPAPI-protected for this
# user (Windows only: DPAPI does not exist elsewhere, and remote access is Windows-only anyway).
function Save-MapperCertificatePfx {
    param([Parameter(Mandatory = $true)]$Certificate, [Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-MapperWindowsHost)) { throw 'Saving the certificate uses DPAPI, which needs Windows.' }
    $Dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir -Force | Out-Null }
    $Pw = New-MapperRandomPassword
    $Bytes = $Certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $Pw)
    [System.IO.File]::WriteAllBytes($Path, $Bytes)
    $Secure = ConvertTo-SecureString -String $Pw -AsPlainText -Force
    $Pw = $null
    $Protected = ConvertFrom-SecureString -SecureString $Secure
    [System.IO.File]::WriteAllText($Path + '.pass', $Protected, [System.Text.Encoding]::ASCII)
    foreach ($F in @($Path, ($Path + '.pass'))) {
        if (Get-Command -Name Protect-JunosSensitiveFileAcl -ErrorAction SilentlyContinue) { Protect-JunosSensitiveFileAcl -Path $F }
    }
}

# The PFX password stored next to it, or $null (then the caller asks).
function Read-MapperPfxPassword {
    param([Parameter(Mandatory = $true)][string]$Path)
    $P = $Path + '.pass'
    if (-not (Test-Path -LiteralPath $P -PathType Leaf)) { return $null }
    try { return (ConvertTo-SecureString -String ([System.IO.File]::ReadAllText($P).Trim())) } catch { return $null }
}

function Import-MapperPfx {
    param([Parameter(Mandatory = $true)][string]$Path, [System.Security.SecureString]$Password, [string]$Flags = 'DefaultKeySet')
    $X = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]$Flags
    # The constructor, not Import(): .NET 5+ refuses Import on a certificate object (immutable).
    if ($Password) { return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Path, $Password, $X) }
    return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Path, [string]$null, $X)
}

function Find-MapperStoreCertificate {
    param([Parameter(Mandatory = $true)][string]$Thumbprint, [string[]]$Locations = @('LocalMachine', 'CurrentUser'))
    $T = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    foreach ($L in $Locations) {
        $Store = $null
        try {
            $Store = New-Object System.Security.Cryptography.X509Certificates.X509Store ('My', [System.Security.Cryptography.X509Certificates.StoreLocation]$L)
            $Store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            foreach ($C in $Store.Certificates) { if ($C.Thumbprint -eq $T) { return @{ Certificate = $C; Location = $L } } }
        } catch {} finally { if ($Store) { $Store.Close() } }
    }
    return $null
}

function Get-MapperDefaultCertificatePath {
    param([Parameter(Mandatory = $true)][string]$MapperRoot)
    return (Join-Path (Join-Path $MapperRoot $script:MapperCertFolderName) $script:MapperCertFileName)
}

# Which certificate remote access uses. Returns @{ Certificate; Thumbprint; Fingerprint; Source;
# PfxPath; Generated; Warning }. Throws with a readable reason when none can be had.
function Get-MapperServerCertificate {
    param([Parameter(Mandatory = $true)][string]$MapperRoot, [string]$CertificatePath, [string]$CertificateThumbprint,
          [string[]]$DnsNames = @(), [string[]]$IpAddresses = @(), [scriptblock]$PasswordPrompt)
    $Out = @{ Certificate = $null; Thumbprint = $null; Fingerprint = $null; Source = $null; PfxPath = $null; Generated = $false; Warning = $null }
    if ($CertificateThumbprint) {
        $F = Find-MapperStoreCertificate -Thumbprint $CertificateThumbprint
        if (-not $F) { throw "No certificate with thumbprint $CertificateThumbprint is in LocalMachine\My or CurrentUser\My." }
        $Out.Certificate = $F.Certificate
        $Out.Source = "$($F.Location)\My"
    } else {
        $Path = $CertificatePath
        $IsDefault = $false
        if (-not $Path) { $Path = Get-MapperDefaultCertificatePath -MapperRoot $MapperRoot; $IsDefault = $true }
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            if (-not $IsDefault) { throw "The certificate file $Path does not exist." }
            if (-not $DnsNames -or $DnsNames.Count -eq 0) { $DnsNames = @([System.Net.Dns]::GetHostName()) }
            $New = New-MapperSelfSignedCertificate -DnsNames $DnsNames -IpAddresses $IpAddresses
            Save-MapperCertificatePfx -Certificate $New -Path $Path
            $Out.Generated = $true
        }
        $Pw = Read-MapperPfxPassword -Path $Path
        if (-not $Pw -and $PasswordPrompt) { $Pw = & $PasswordPrompt $Path }
        try { $Out.Certificate = Import-MapperPfx -Path $Path -Password $Pw -Flags 'EphemeralKeySet' } catch {
            try { $Out.Certificate = Import-MapperPfx -Path $Path -Password $Pw } catch { throw "Could not open $Path (wrong password, or not a .pfx): $($_.Exception.Message)" }
        }
        $Out.PfxPath = $Path
        $Out.Source = $(if ($IsDefault) { 'self-signed (made by the mapper)' } else { 'PFX file' })
    }
    $C = $Out.Certificate
    $Out.Thumbprint = $C.Thumbprint
    $Out.Fingerprint = Get-MapperCertificateFingerprint -Certificate $C
    $Days = ($C.NotAfter.ToUniversalTime() - [DateTime]::UtcNow).TotalDays
    if ($Days -lt 0) { $Out.Warning = "The certificate expired on $($C.NotAfter.ToString('yyyy-MM-dd')). Browsers will refuse it: delete $($Out.PfxPath) (a new one is made at the next start) and run Enable-MapperRemoteAccess.ps1 again." }
    elseif ($Days -lt $script:MapperCertRenewDays) { $Out.Warning = "The certificate expires on $($C.NotAfter.ToString('yyyy-MM-dd')) ($([int]$Days) days)." }
    return $Out
}

# ------------------------------------------------------------------------------------------------
# http.sys bindings (netsh). Reading them needs no admin; changing them does.
# ------------------------------------------------------------------------------------------------
function Invoke-MapperNetsh {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    if ($script:MapperNetshRunner) { return (& $script:MapperNetshRunner $Arguments) }
    $Out = & netsh.exe @Arguments 2>&1 | Out-String
    return @{ ExitCode = $LASTEXITCODE; Output = $Out }
}

function Get-MapperRemoteUrl {
    param([AllowNull()][string]$BindAddress, [int]$Port)
    if (-not $BindAddress -or $BindAddress -eq '0.0.0.0' -or $BindAddress -eq '+' -or $BindAddress -eq '*') { return "https://+:$Port/" }
    $A = ConvertTo-MapperIpAddress $BindAddress
    if (-not $A) { throw "-BindAddress '$BindAddress' is not an IP address." }
    if ($A.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return "https://[$($A.ToString())]:$Port/" }
    return "https://$($A.ToString()):$Port/"
}

function Get-MapperSslIpPorts {
    param([AllowNull()][string]$BindAddress, [int]$Port)
    if (-not $BindAddress -or $BindAddress -eq '0.0.0.0' -or $BindAddress -eq '+' -or $BindAddress -eq '*') { return @("0.0.0.0:$Port", "[::]:$Port") }
    $A = ConvertTo-MapperIpAddress $BindAddress
    if ($A.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return @("[$($A.ToString())]:$Port") }
    return @("$($A.ToString()):$Port")
}

# @{ Reserved; User } for a URL reservation.
function Get-MapperUrlAclState {
    param([Parameter(Mandatory = $true)][string]$Url)
    $R = Invoke-MapperNetsh -Arguments @('http', 'show', 'urlacl', "url=$Url")
    $Text = [string]$R.Output
    $Out = @{ Reserved = $false; User = $null }
    if ($Text.IndexOf($Url, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and $Text -match '(?im)^\s*User\s*:\s*(.+?)\s*$') {
        $Out.Reserved = $true
        $Out.User = $Matches[1]
    }
    return $Out
}

# @{ Bound; Thumbprint; AppId } for one ip:port.
function Get-MapperSslCertState {
    param([Parameter(Mandatory = $true)][string]$IpPort)
    $R = Invoke-MapperNetsh -Arguments @('http', 'show', 'sslcert', "ipport=$IpPort")
    $Text = [string]$R.Output
    $Out = @{ Bound = $false; Thumbprint = $null; AppId = $null }
    if ($Text -match '(?i)Certificate Hash\s*:\s*([0-9a-f]{40})') {
        $Out.Bound = $true
        $Out.Thumbprint = $Matches[1].ToUpperInvariant()
        if ($Text -match '(?i)Application ID\s*:\s*(\{[0-9a-f-]{36}\})') { $Out.AppId = $Matches[1] }
    }
    return $Out
}

# The one-time admin command, and the raw netsh lines it runs, for this setup.
function Get-MapperRemoteAccessCommands {
    param([int]$Port, [AllowNull()][string]$BindAddress, [string]$Thumbprint, [string]$User, [AllowNull()][string[]]$AllowedClients, [AllowNull()][string]$PfxPath, [AllowNull()][string]$CertificateThumbprint)
    $Helper = ".\Enable-MapperRemoteAccess.ps1 -Port $Port"
    if ($BindAddress) { $Helper += " -BindAddress $BindAddress" }
    if ($CertificateThumbprint) { $Helper += " -CertificateThumbprint $CertificateThumbprint" }
    elseif ($PfxPath) { $Helper += " -CertificatePath `"$PfxPath`"" }
    if ($AllowedClients -and @($AllowedClients).Count -gt 0) { $Helper += " -AllowedClients " + ((@($AllowedClients) | ForEach-Object { "'$_'" }) -join ',') }
    $Lines = [System.Collections.Generic.List[string]]::new()
    $Lines.Add($Helper)
    $Url = Get-MapperRemoteUrl -BindAddress $BindAddress -Port $Port
    $Lines.Add("netsh http add urlacl url=$Url user=`"$User`"")
    foreach ($Ip in (Get-MapperSslIpPorts -BindAddress $BindAddress -Port $Port)) {
        $Lines.Add("netsh http add sslcert ipport=$Ip certhash=$Thumbprint appid=$($script:MapperHttpAppId) certstorename=MY")
    }
    return , $Lines.ToArray()
}

# What stops an https listener from starting, as plain sentences, with the exact fix.
# Returns @{ Ok; Problems[]; Commands[] }.
function Test-MapperRemotePrerequisites {
    param([int]$Port, [AllowNull()][string]$BindAddress, [Parameter(Mandatory = $true)][string]$Thumbprint, [string]$User = (Get-MapperCurrentUserName),
          [AllowNull()][string[]]$AllowedClients, [AllowNull()][string]$PfxPath, [AllowNull()][string]$CertificateThumbprint, [switch]$Elevated)
    $Problems = [System.Collections.Generic.List[string]]::new()
    $Url = Get-MapperRemoteUrl -BindAddress $BindAddress -Port $Port
    if (-not $Elevated) {
        $U = Get-MapperUrlAclState -Url $Url
        if (-not $U.Reserved) { $Problems.Add("Windows has not allowed this account to listen on $Url (no 'netsh http urlacl' reservation).") }
    }
    $Want = $Thumbprint.ToUpperInvariant()
    foreach ($Ip in (Get-MapperSslIpPorts -BindAddress $BindAddress -Port $Port)) {
        $S = Get-MapperSslCertState -IpPort $Ip
        if (-not $S.Bound) { $Problems.Add("No certificate is bound to $Ip for HTTPS ('netsh http sslcert').") }
        elseif ($S.Thumbprint -ne $Want) { $Problems.Add("A different certificate ($($S.Thumbprint)) is bound to $Ip; the mapper's is $Want.") }
    }
    $Cmd = Get-MapperRemoteAccessCommands -Port $Port -BindAddress $BindAddress -Thumbprint $Want -User $User -AllowedClients $AllowedClients -PfxPath $PfxPath -CertificateThumbprint $CertificateThumbprint
    return @{ Ok = ($Problems.Count -eq 0); Problems = $Problems.ToArray(); Commands = $Cmd; Url = $Url }
}

# Why remote access cannot run on this computer, or $null.
function Get-MapperRemotePlatformProblem {
    if (-not (Test-MapperWindowsHost)) {
        return 'Remote access (-Remote) needs Windows: there HttpListener is http.sys, which does TLS. PowerShell on Linux/macOS uses a managed HttpListener without usable HTTPS, and the mapper does not serve plain HTTP to other computers. Run the mapper on Windows for remote access, or use it on this computer only (without -Remote).'
    }
    if (-not ('System.Security.Cryptography.X509Certificates.CertificateRequest' -as [type])) {
        return 'Remote access needs .NET Framework 4.7.2 or later (Windows PowerShell 5.1) or PowerShell 7.'
    }
    return $null
}

# ------------------------------------------------------------------------------------------------
# Enable-MapperRemoteAccess.ps1: the one-time admin setup (and -Remove). Idempotent: every step looks
# first and changes only what differs. -DryRun prints "What if:" lines and changes nothing. $Ops
# replaces the real system calls in tests (keys: FindMachineCert, ImportMachineCert, GetFirewallRule,
# NewFirewallRule, SetFirewallRule, RemoveFirewallRule). Returns the lines it printed.
# ------------------------------------------------------------------------------------------------
function Get-MapperDefaultRemoteOps {
    return @{
        FindMachineCert = { param($Thumb) [bool](Find-MapperStoreCertificate -Thumbprint $Thumb -Locations @('LocalMachine')) }
        ImportMachineCert = {
            param($PfxPath, $Password)
            $C = Import-MapperPfx -Path $PfxPath -Password $Password -Flags 'MachineKeySet, PersistKeySet'
            $Store = New-Object System.Security.Cryptography.X509Certificates.X509Store ('My', [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
            $Store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
            try { $Store.Add($C) } finally { $Store.Close() }
        }
        GetFirewallRule = { param($Name) $R = Get-NetFirewallRule -DisplayName $Name -ErrorAction SilentlyContinue; if ($R) { @{ RemoteAddress = @(($R | Get-NetFirewallAddressFilter).RemoteAddress) } } else { $null } }
        NewFirewallRule = { param($Name, $Port, $Remote) New-NetFirewallRule -DisplayName $Name -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -RemoteAddress $Remote -Profile Domain, Private | Out-Null }
        SetFirewallRule = { param($Name, $Port, $Remote) Get-NetFirewallRule -DisplayName $Name | Set-NetFirewallRule -RemoteAddress $Remote -LocalPort $Port -Protocol TCP | Out-Null }
        RemoveFirewallRule = { param($Name) Remove-NetFirewallRule -DisplayName $Name | Out-Null }
    }
}

function Invoke-MapperRemoteAccessSetup {
    param([int]$Port = $script:MapperDefaultRemotePort, [AllowNull()][string]$BindAddress, [string]$Thumbprint, [string]$PfxPath,
          [System.Security.SecureString]$PfxPassword, [AllowNull()][string[]]$AllowedClients, [string]$User = (Get-MapperCurrentUserName),
          [switch]$Remove, [switch]$DryRun, [hashtable]$Ops, [switch]$NoFirewall)
    if (-not $Ops) { $Ops = Get-MapperDefaultRemoteOps }
    $Printed = [System.Collections.Generic.List[string]]::new()
    $Say = {
        param([string]$Kind, [string]$Text)
        $Line = $Kind + ': ' + $Text
        $Printed.Add($Line)
        $Color = 'Gray'
        if ($Kind -eq 'Changed') { $Color = 'Green' } elseif ($Kind -eq 'What if') { $Color = 'Yellow' } elseif ($Kind -eq 'Problem') { $Color = 'Red' }
        Write-Host $Line -ForegroundColor $Color
    }
    $Do = {
        param([string]$Text, [scriptblock]$Action)
        if ($DryRun) { & $Say 'What if' $Text; return }
        & $Action
        & $Say 'Changed' $Text
    }
    $RunNetsh = {
        param([string[]]$NetshArgs)
        $R = Invoke-MapperNetsh -Arguments $NetshArgs
        if ($R.ExitCode -ne 0) { throw ("netsh " + ($NetshArgs -join ' ') + " failed: " + ([string]$R.Output).Trim()) }
    }
    $Url = Get-MapperRemoteUrl -BindAddress $BindAddress -Port $Port
    $IpPorts = Get-MapperSslIpPorts -BindAddress $BindAddress -Port $Port
    $RuleName = "PS_NetworkMapper HTTPS $Port"
    $Remote = @('Any')
    $Cidrs = @(ConvertTo-MapperCidrList -Text $AllowedClients)
    if ($Cidrs.Count -gt 0) { $Remote = @($Cidrs | ForEach-Object { $_.Text }) }

    if ($Remove) {
        foreach ($Ip in $IpPorts) {
            $S = Get-MapperSslCertState -IpPort $Ip
            if ($S.Bound) { $IpCopy = $Ip; & $Do "removed the HTTPS certificate binding on $Ip (netsh http delete sslcert ipport=$Ip)" { & $RunNetsh @('http', 'delete', 'sslcert', "ipport=$IpCopy") } }
            else { & $Say 'Unchanged' "no certificate binding on $Ip" }
        }
        $U = Get-MapperUrlAclState -Url $Url
        if ($U.Reserved) { & $Do "removed the URL reservation $Url (netsh http delete urlacl url=$Url)" { & $RunNetsh @('http', 'delete', 'urlacl', "url=$Url") } }
        else { & $Say 'Unchanged' "no URL reservation for $Url" }
        if (-not $NoFirewall) {
            if (& $Ops.GetFirewallRule $RuleName) { & $Do "removed the firewall rule '$RuleName'" { & $Ops.RemoveFirewallRule $RuleName } }
            else { & $Say 'Unchanged' "no firewall rule '$RuleName'" }
        }
        & $Say 'Note' 'the certificate itself was left in LocalMachine\My (remove it in certlm.msc if no longer needed).'
        return , $Printed.ToArray()
    }

    if (-not $Thumbprint) { throw 'No certificate: give -CertificatePath or -CertificateThumbprint, or start the mapper with -Remote once so it makes its own.' }
    $Thumb = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()

    # 1. http.sys reads the certificate from LocalMachine\My.
    if (& $Ops.FindMachineCert $Thumb) { & $Say 'Unchanged' "certificate $Thumb is already in LocalMachine\My" }
    elseif ($PfxPath) { & $Do "imported certificate $Thumb from $PfxPath into LocalMachine\My" { & $Ops.ImportMachineCert $PfxPath $PfxPassword } }
    else { throw "Certificate $Thumb is not in LocalMachine\My. Import it there (certlm.msc), or give -CertificatePath with its .pfx." }

    # 2. The URL reservation lets the mapper's own (non-admin) account listen on the HTTPS prefix.
    $U = Get-MapperUrlAclState -Url $Url
    if ($U.Reserved -and $U.User -and ($U.User -ieq $User -or $U.User.EndsWith('\' + ($User -split '\\')[-1], [StringComparison]::OrdinalIgnoreCase))) {
        & $Say 'Unchanged' "URL reservation $Url for $($U.User)"
    } else {
        if ($U.Reserved) { & $Do "removed the URL reservation $Url held by $($U.User)" { & $RunNetsh @('http', 'delete', 'urlacl', "url=$Url") } }
        & $Do "reserved $Url for $User (netsh http add urlacl url=$Url user=`"$User`")" { & $RunNetsh @('http', 'add', 'urlacl', "url=$Url", "user=$User") }
    }

    # 3. The certificate binding for each address:port.
    foreach ($Ip in $IpPorts) {
        $S = Get-MapperSslCertState -IpPort $Ip
        $IpCopy = $Ip
        if ($S.Bound -and $S.Thumbprint -eq $Thumb) { & $Say 'Unchanged' "certificate $Thumb is bound to $Ip"; continue }
        if ($S.Bound) { & $Do "removed the old certificate binding $($S.Thumbprint) on $Ip" { & $RunNetsh @('http', 'delete', 'sslcert', "ipport=$IpCopy") } }
        & $Do "bound certificate $Thumb to $Ip (netsh http add sslcert ipport=$Ip certhash=$Thumb appid=$($script:MapperHttpAppId) certstorename=MY)" {
            & $RunNetsh @('http', 'add', 'sslcert', "ipport=$IpCopy", "certhash=$Thumb", "appid=$($script:MapperHttpAppId)", 'certstorename=MY')
        }
    }

    # 4. Inbound firewall rule, limited to -AllowedClients when given.
    if (-not $NoFirewall) {
        $Rule = & $Ops.GetFirewallRule $RuleName
        $Want = ($Remote | Sort-Object) -join ','
        if ($Rule) {
            $Have = (@($Rule.RemoteAddress) | Sort-Object) -join ','
            if ($Have -eq $Want) { & $Say 'Unchanged' "firewall rule '$RuleName' (TCP $Port from $Want)" }
            else { & $Do "firewall rule '$RuleName' now allows TCP $Port from $Want (was $Have)" { & $Ops.SetFirewallRule $RuleName $Port $Remote } }
        } else {
            & $Do "added firewall rule '$RuleName': inbound TCP $Port from $Want (Domain and Private networks)" { & $Ops.NewFirewallRule $RuleName $Port $Remote }
        }
    }
    return , $Printed.ToArray()
}

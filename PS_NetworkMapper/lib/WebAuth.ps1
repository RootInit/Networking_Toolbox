# User accounts, sessions and sign-in for the web viewer. Dot-sourced by WebServer.ps1.
#
#   Accounts.json      next to Start-NetworkMapper.ps1 (git-ignored, readable by the service account
#                      only). One record per person: username, display name, admin flag, disabled,
#                      a PBKDF2-SHA256 password hash (per-user salt), created / last sign-in times,
#                      the trusted browsers that signed in before, and the person's own ISE
#                      (TACACS+/RADIUS) switch login for the in-browser terminal.
#   ISE login          username in clear; password encrypted with AES-256-CBC + HMAC-SHA256
#                      (encrypt-then-MAC). AES-GCM is not in .NET Framework 4.7.2, and the same
#                      Accounts.json must open under Windows PowerShell 5.1 and PowerShell 7, so one
#                      format is used on both. The key is PBKDF2 of the person's web password with a
#                      salt of its own: the server can decrypt it only while that person is signed in.
#                      The derived key lives in the session (memory) and is wiped at sign-out/expiry.
#   Sessions           random 256-bit tokens in an HttpOnly SameSite=Strict cookie (Secure over
#                      HTTPS); the server keeps only their SHA-256. Idle and absolute timeouts, a new
#                      token at every sign-in, caps per user and overall.
#   Lockout            per username and per client address, each with exponential back-off, plus a
#                      global failed-sign-in rate limit. A browser that signed in as that user before
#                      (trusted-device cookie) is not stopped by that user's lockout or the global
#                      limit, so an attacker cannot lock everybody out.
#   Audit.log          append-only: who did what from where (never a secret).
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&. ASCII only.

$script:MapperPbkdf2Iterations = 310000
$script:MapperPasswordMinLength = 12
$script:MapperPasswordMaxLength = 256
$script:MapperAccountNamePattern = '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}\z'
$script:MapperIseUserPattern = '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}\z'
$script:MapperDisplayNameMaxLength = 64
$script:MapperIseCipherName = 'aes-256-cbc+hmac-sha256'
$script:MapperSessionIdleDefaultMinutes = 30
$script:MapperSessionAbsoluteDefaultHours = 12
$script:MapperSessionIdleRange = @(5, 480)
$script:MapperSessionAbsoluteRange = @(1, 72)
$script:MapperMaxSessionsPerUser = 10
$script:MapperMaxSessionsTotal = 200
$script:MapperMaxDevicesPerUser = 10
$script:MapperDeviceCookieDays = 90
# Wall displays (read-only, admin-made, revocable): see "Wall displays" below.
$script:MapperDisplayDefaultDays = 90
$script:MapperDisplayMaxDays = 365
$script:MapperDisplayPairMinutes = 15
$script:MapperMaxDisplays = 20
$script:MapperDisplayNamePattern = '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}\z'
$script:MapperLoginUserMaxFailures = 5
$script:MapperLoginIpMaxFailures = 10
$script:MapperLoginLockoutBaseSeconds = 30
$script:MapperLoginLockoutMaxSeconds = 900
$script:MapperLoginFailureForgetMinutes = 15
$script:MapperLoginGlobalMaxFailures = 30
$script:MapperLoginGlobalWindowSeconds = 60
$script:MapperLoginPagePath = '/login'
$script:MapperLoginApiPath = '/api/login'
$script:MaxLoginBodyBytes = 16KB
$script:MapperTempPasswordAlphabet = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
# Tests replace this with a fake SSH login: & $Runner $IP $Username $Password -> @{ Ok; Message }.
$script:MapperIseTestRunner = $null

# ------------------------------------------------------------------------------------------------
# Small helpers
# ------------------------------------------------------------------------------------------------
function Test-MapperIsWindows {
    return ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT)
}

# Monitor-based locks: re-entrant, held by the thread that runs this request. Always pair with
# Exit-MapperLock in a finally.
function Enter-MapperLock {
    param([Parameter(Mandatory = $true)]$Lock, [int]$TimeoutMs = 30000)
    if (-not [System.Threading.Monitor]::TryEnter($Lock, $TimeoutMs)) {
        throw [System.TimeoutException]::new('The server is busy (a shared lock was held for too long). Try again.')
    }
}
function Exit-MapperLock {
    param([Parameter(Mandatory = $true)]$Lock)
    [System.Threading.Monitor]::Exit($Lock)
}

function Get-MapperRandomBytes {
    param([int]$Count = 32)
    $B = New-Object byte[] $Count
    $R = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $R.GetBytes($B) } finally { $R.Dispose() }
    return , $B
}

function ConvertTo-MapperHex {
    param([byte[]]$Bytes)
    $Sb = New-Object System.Text.StringBuilder ($Bytes.Length * 2)
    foreach ($B in $Bytes) { [void]$Sb.Append($B.ToString('x2')) }
    return $Sb.ToString()
}

function Get-MapperSha256Hex {
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { $Text = '' }
    $Sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (ConvertTo-MapperHex $Sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))) } finally { $Sha.Dispose() }
}

function Test-MapperBytesEqual {
    param([byte[]]$A, [byte[]]$B)
    if ($null -eq $A -or $null -eq $B) { return $false }
    $Diff = $A.Length -bxor $B.Length
    for ($i = 0; $i -lt $B.Length; $i++) {
        $X = 0
        if ($i -lt $A.Length) { $X = $A[$i] }
        $Diff = $Diff -bor ($X -bxor $B[$i])
    }
    return ($Diff -eq 0)
}

# Length-independent compare of two strings.
function Test-MapperTokenEqual {
    param([AllowNull()][string]$Presented, [AllowNull()][string]$Expected)
    if ([string]::IsNullOrEmpty($Presented) -or [string]::IsNullOrEmpty($Expected)) { return $false }
    $Diff = $Presented.Length -bxor $Expected.Length
    for ($i = 0; $i -lt $Expected.Length; $i++) {
        $P = 0
        if ($i -lt $Presented.Length) { $P = [int]$Presented[$i] }
        $Diff = $Diff -bor ($P -bxor [int]$Expected[$i])
    }
    return $Diff -eq 0
}

function New-MapperApiToken {
    return (ConvertTo-MapperHex (Get-MapperRandomBytes 32))
}

function Get-MapperIsoNow {
    return [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
}

# pwsh 7's ConvertFrom-Json turns ISO strings into DateTime; 5.1 leaves them as text. Both become text.
function ConvertTo-MapperStoreTime {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) }
    $S = [string]$Value
    if ([string]::IsNullOrWhiteSpace($S)) { return $null }
    return $S
}

function ConvertFrom-MapperStoreTime {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $T = [datetime]::MinValue
    if ([datetime]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, ([System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal), [ref]$T)) { return $T }
    return $null
}

# Readable by the account running the mapper only: an ACL on Windows, mode 600 elsewhere.
function Protect-MapperSecretFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-MapperIsWindows) {
        if (Get-Command -Name Protect-JunosSensitiveFileAcl -ErrorAction SilentlyContinue) { Protect-JunosSensitiveFileAcl -Path $Path }
        return
    }
    try {
        $M = [System.IO.File].GetMethod('SetUnixFileMode', [type[]]@([string], [System.IO.UnixFileMode]))
        if ($M) { [System.IO.File]::SetUnixFileMode($Path, [System.IO.UnixFileMode]'UserRead, UserWrite') }
    } catch {}
}

# ------------------------------------------------------------------------------------------------
# Password hashing and the ISE credential cipher
# ------------------------------------------------------------------------------------------------

# PBKDF2-HMAC-SHA256. .NET 6+ has the one-shot static (native, fast); .NET Framework 4.7.2+ has the
# constructor that takes the hash algorithm. Older frameworks only do SHA-1, which is refused.
function Get-MapperPbkdf2 {
    param([AllowEmptyString()][string]$Password, [Parameter(Mandatory = $true)][byte[]]$Salt, [Parameter(Mandatory = $true)][int]$Iterations, [int]$Length = 32)
    if ($Iterations -lt 1000) { throw "PBKDF2 needs at least 1000 iterations (got $Iterations)." }
    # .NET Framework refuses salts under 8 bytes; refuse them everywhere so both runtimes agree.
    if ($Salt.Length -lt 8) { throw "PBKDF2 needs a salt of at least 8 bytes (got $($Salt.Length))." }
    $Pw = [System.Text.Encoding]::UTF8.GetBytes([string]$Password)
    try {
        $Static = [System.Security.Cryptography.Rfc2898DeriveBytes].GetMethod('Pbkdf2', [type[]]@([byte[]], [byte[]], [int], [System.Security.Cryptography.HashAlgorithmName], [int]))
        if ($Static) {
            return , ([byte[]][System.Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2($Pw, $Salt, $Iterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256, $Length))
        }
        $Ctor = [System.Security.Cryptography.Rfc2898DeriveBytes].GetConstructor([type[]]@([byte[]], [byte[]], [int], [System.Security.Cryptography.HashAlgorithmName]))
        if (-not $Ctor) {
            throw 'Password hashing needs .NET Framework 4.7.2 or later (PBKDF2 with SHA-256). Install it (Windows 10 1803 / Server 2019 have it built in), or run the mapper in PowerShell 7.'
        }
        $D = [System.Security.Cryptography.Rfc2898DeriveBytes]::new($Pw, $Salt, $Iterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
        try { return , ([byte[]]$D.GetBytes($Length)) } finally { $D.Dispose() }
    } finally {
        [Array]::Clear($Pw, 0, $Pw.Length)
    }
}

function New-MapperPasswordHash {
    param([Parameter(Mandatory = $true)][string]$Password, [int]$Iterations = $script:MapperPbkdf2Iterations)
    $Salt = Get-MapperRandomBytes 16
    $Hash = Get-MapperPbkdf2 -Password $Password -Salt $Salt -Iterations $Iterations -Length 32
    return [ordered]@{ alg = 'pbkdf2-sha256'; iterations = $Iterations; salt = [Convert]::ToBase64String($Salt); hash = [Convert]::ToBase64String($Hash) }
}

function Test-MapperPasswordHash {
    param([AllowNull()][string]$Password, $Record)
    if ($null -eq $Record -or [string]$Record.alg -ne 'pbkdf2-sha256') { return $false }
    if ($null -eq $Password) { $Password = '' }
    try {
        $Salt = [Convert]::FromBase64String([string]$Record.salt)
        $Want = [Convert]::FromBase64String([string]$Record.hash)
        $Got = Get-MapperPbkdf2 -Password $Password -Salt $Salt -Iterations ([int]$Record.iterations) -Length $Want.Length
    } catch { return $false }
    return (Test-MapperBytesEqual $Got $Want)
}

# A hash to compare against when the username is unknown, so a miss costs as long as a wrong password.
$script:MapperDummyHash = $null
function Get-MapperDummyHash {
    if ($null -eq $script:MapperDummyHash) { $script:MapperDummyHash = New-MapperPasswordHash -Password ([guid]::NewGuid().ToString()) }
    return $script:MapperDummyHash
}

# The ISE key: PBKDF2 of the web password with the account's own ISE salt. 32 bytes; the cipher and
# MAC keys are derived from it with HMAC-SHA256 so that one PBKDF2 run is enough.
function Get-MapperIseKey {
    param([Parameter(Mandatory = $true)][string]$Password, [Parameter(Mandatory = $true)]$Account)
    $Salt = [Convert]::FromBase64String([string]$Account.iseSalt)
    $Iter = [int]$Account.iseIterations
    if ($Iter -lt 1000) { $Iter = $script:MapperPbkdf2Iterations }
    return , (Get-MapperPbkdf2 -Password $Password -Salt $Salt -Iterations $Iter -Length 32)
}

function Get-MapperSubKey {
    param([byte[]]$Key, [string]$Label)
    $H = New-Object System.Security.Cryptography.HMACSHA256 (, $Key)
    try { return , ([byte[]]$H.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($Label))) } finally { $H.Dispose() }
}

function Get-MapperIseMac {
    param([byte[]]$MacKey, [byte[]]$Iv, [byte[]]$Data)
    $Ms = New-Object System.IO.MemoryStream
    $V = [System.Text.Encoding]::ASCII.GetBytes($script:MapperIseCipherName)
    $Ms.Write($V, 0, $V.Length); $Ms.Write($Iv, 0, $Iv.Length); $Ms.Write($Data, 0, $Data.Length)
    $H = New-Object System.Security.Cryptography.HMACSHA256 (, $MacKey)
    try { return , ([byte[]]$H.ComputeHash($Ms.ToArray())) } finally { $H.Dispose(); $Ms.Dispose() }
}

function Protect-MapperIseSecret {
    param([Parameter(Mandatory = $true)][byte[]]$Key, [Parameter(Mandatory = $true)][string]$PlainText)
    $EncKey = Get-MapperSubKey $Key 'psnm-ise-enc-v1'
    $MacKey = Get-MapperSubKey $Key 'psnm-ise-mac-v1'
    $Plain = [System.Text.Encoding]::UTF8.GetBytes($PlainText)
    $Aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $Aes.KeySize = 256
        $Aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $Aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $Aes.Key = $EncKey
        $Aes.GenerateIV()
        $Iv = $Aes.IV
        $Enc = $Aes.CreateEncryptor()
        try { $Ct = $Enc.TransformFinalBlock($Plain, 0, $Plain.Length) } finally { $Enc.Dispose() }
    } finally {
        $Aes.Dispose()
        [Array]::Clear($Plain, 0, $Plain.Length)
        [Array]::Clear($EncKey, 0, $EncKey.Length)
    }
    $Mac = Get-MapperIseMac -MacKey $MacKey -Iv $Iv -Data $Ct
    [Array]::Clear($MacKey, 0, $MacKey.Length)
    return [ordered]@{ cipher = $script:MapperIseCipherName; iv = [Convert]::ToBase64String($Iv); data = [Convert]::ToBase64String($Ct); mac = [Convert]::ToBase64String($Mac) }
}

# Throws when the key is wrong or the record was changed (the MAC is checked before anything is decrypted).
function Unprotect-MapperIseSecret {
    param([Parameter(Mandatory = $true)][byte[]]$Key, [Parameter(Mandatory = $true)]$Record)
    if ([string]$Record.cipher -ne $script:MapperIseCipherName) { throw "The stored ISE password uses an unknown format ($([string]$Record.cipher)); set it again in My account." }
    $Iv = [Convert]::FromBase64String([string]$Record.iv)
    $Ct = [Convert]::FromBase64String([string]$Record.data)
    $Want = [Convert]::FromBase64String([string]$Record.mac)
    $MacKey = Get-MapperSubKey $Key 'psnm-ise-mac-v1'
    $Got = Get-MapperIseMac -MacKey $MacKey -Iv $Iv -Data $Ct
    [Array]::Clear($MacKey, 0, $MacKey.Length)
    if (-not (Test-MapperBytesEqual $Got $Want)) { throw 'The stored ISE password cannot be decrypted with this key (wrong password, or the record was changed).' }
    $EncKey = Get-MapperSubKey $Key 'psnm-ise-enc-v1'
    $Aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $Aes.KeySize = 256
        $Aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $Aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $Aes.Key = $EncKey
        $Aes.IV = $Iv
        $Dec = $Aes.CreateDecryptor()
        try { $Plain = $Dec.TransformFinalBlock($Ct, 0, $Ct.Length) } finally { $Dec.Dispose() }
    } finally {
        $Aes.Dispose()
        [Array]::Clear($EncKey, 0, $EncKey.Length)
    }
    try { return [System.Text.Encoding]::UTF8.GetString($Plain) } finally { [Array]::Clear($Plain, 0, $Plain.Length) }
}

function Clear-MapperKey {
    param($Key)
    if ($Key -is [byte[]]) { [Array]::Clear($Key, 0, $Key.Length) }
}

# A temporary password: 16 characters from an alphabet without look-alikes (no 0/O, 1/l/I).
function New-MapperTempPassword {
    param([int]$Length = 16)
    $A = $script:MapperTempPasswordAlphabet
    $Sb = New-Object System.Text.StringBuilder
    while ($Sb.Length -lt $Length) {
        foreach ($B in (Get-MapperRandomBytes 32)) {
            # Rejection sampling keeps every character equally likely.
            if ($B -lt (256 - (256 % $A.Length))) { [void]$Sb.Append($A[$B % $A.Length]) }
            if ($Sb.Length -ge $Length) { break }
        }
    }
    return $Sb.ToString()
}

# $null when acceptable, else why not.
function Test-MapperPasswordPolicy {
    param([AllowNull()][string]$Password, [string]$Username)
    if ([string]::IsNullOrEmpty($Password)) { return 'Type a password.' }
    if ($Password.Length -lt $script:MapperPasswordMinLength) { return "Use at least $($script:MapperPasswordMinLength) characters (a few words in a row are easy to remember)." }
    if ($Password.Length -gt $script:MapperPasswordMaxLength) { return "Use at most $($script:MapperPasswordMaxLength) characters." }
    if ($Username -and $Password -ieq $Username) { return 'The password cannot be the username.' }
    return $null
}

# ------------------------------------------------------------------------------------------------
# The account store (Accounts.json). Every read and write holds the Accounts lock: requests run on
# several threads at once.
# ------------------------------------------------------------------------------------------------
function ConvertTo-MapperAccountRecord {
    param($A)
    $Get = {
        param($O, [string]$Name)
        if ($null -eq $O) { return $null }
        if ($O -is [System.Collections.IDictionary]) { if ($O.Contains($Name)) { return $O[$Name] } ; return $null }
        $P = $O.PSObject.Properties[$Name]
        if ($P) { return $P.Value }
        return $null
    }
    $Pw = & $Get $A 'password'
    $Ise = & $Get $A 'ise'
    $IseRec = $null
    if ($null -ne $Ise -and (& $Get $Ise 'data')) {
        $IseRec = [ordered]@{
            username = [string](& $Get $Ise 'username'); cipher = [string](& $Get $Ise 'cipher')
            iv = [string](& $Get $Ise 'iv'); data = [string](& $Get $Ise 'data'); mac = [string](& $Get $Ise 'mac')
            setAt = (ConvertTo-MapperStoreTime (& $Get $Ise 'setAt'))
        }
    }
    $Devices = @()
    foreach ($D in @(& $Get $A 'devices')) {
        if ($null -eq $D) { continue }
        $H = [string](& $Get $D 'hash')
        if ($H -notmatch '^[0-9a-f]{64}\z') { continue }
        $Devices += , ([ordered]@{ hash = $H; created = (ConvertTo-MapperStoreTime (& $Get $D 'created')); lastUsed = (ConvertTo-MapperStoreTime (& $Get $D 'lastUsed')) })
    }
    $PwRec = $null
    if ($null -ne $Pw) {
        $PwRec = [ordered]@{ alg = [string](& $Get $Pw 'alg'); iterations = [int](& $Get $Pw 'iterations'); salt = [string](& $Get $Pw 'salt'); hash = [string](& $Get $Pw 'hash') }
    }
    $IseIter = [int](& $Get $A 'iseIterations')
    if ($IseIter -lt 1000) { $IseIter = $script:MapperPbkdf2Iterations }
    return [ordered]@{
        username = [string](& $Get $A 'username')
        displayName = [string](& $Get $A 'displayName')
        admin = [bool](& $Get $A 'admin')
        disabled = [bool](& $Get $A 'disabled')
        mustChangePassword = [bool](& $Get $A 'mustChangePassword')
        password = $PwRec
        iseSalt = [string](& $Get $A 'iseSalt')
        iseIterations = $IseIter
        ise = $IseRec
        created = (ConvertTo-MapperStoreTime (& $Get $A 'created'))
        createdBy = [string](& $Get $A 'createdBy')
        lastSignIn = (ConvertTo-MapperStoreTime (& $Get $A 'lastSignIn'))
        lastSignInIp = [string](& $Get $A 'lastSignInIp')
        devices = $Devices
    }
}

function New-MapperEmptyAccountStore {
    return [ordered]@{
        version = 1
        security = [ordered]@{ idleMinutes = $script:MapperSessionIdleDefaultMinutes; absoluteHours = $script:MapperSessionAbsoluteDefaultHours }
        accounts = [System.Collections.ArrayList]::new()
        displays = [System.Collections.ArrayList]::new()
    }
}

function Read-MapperAccountStore {
    param([Parameter(Mandatory = $true)][string]$Path)
    $Store = New-MapperEmptyAccountStore
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $Store }
    $Text = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $Store }
    try { $J = $Text | ConvertFrom-Json } catch { throw "Accounts.json ($Path) is not valid JSON: $($_.Exception.Message). Restore it from a backup, or move it away and start again to create a new first admin." }
    if ($null -ne $J.security) {
        $I = [int]$J.security.idleMinutes
        $Ab = [int]$J.security.absoluteHours
        if ($I -ge $script:MapperSessionIdleRange[0] -and $I -le $script:MapperSessionIdleRange[1]) { $Store.security.idleMinutes = $I }
        if ($Ab -ge $script:MapperSessionAbsoluteRange[0] -and $Ab -le $script:MapperSessionAbsoluteRange[1]) { $Store.security.absoluteHours = $Ab }
    }
    foreach ($A in @($J.accounts)) {
        if ($null -eq $A) { continue }
        $R = ConvertTo-MapperAccountRecord $A
        if ($R.username -notmatch $script:MapperAccountNamePattern) { continue }
        [void]$Store.accounts.Add($R)
    }
    foreach ($D in @($J.displays)) {
        if ($null -eq $D) { continue }
        $R = ConvertTo-MapperDisplayRecord $D
        if ($R.id -notmatch '^[0-9a-f]{16}\z' -or $R.name -notmatch $script:MapperDisplayNamePattern) { continue }
        [void]$Store.displays.Add($R)
    }
    return $Store
}

function Save-MapperAccountStore {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$Store)
    $Out = [ordered]@{ version = 1; security = $Store.security; accounts = @($Store.accounts); displays = @($Store.displays) }
    $Json = $Out | ConvertTo-Json -Depth 8
    Set-FileContentAtomic -DestinationPath $Path -Content $Json -Encoding utf8
    Protect-MapperSecretFile -Path $Path
}

# The live store, loaded once per process into the shared state.
function Get-MapperAccountStore {
    $S = $script:MapperShared
    if ($null -eq $S.AccountStore) {
        if (-not $S.AccountsPath) { $S.AccountStore = New-MapperEmptyAccountStore }
        else { $S.AccountStore = Read-MapperAccountStore -Path $S.AccountsPath }
    }
    return $S.AccountStore
}

function Initialize-MapperAccounts {
    param([Parameter(Mandatory = $true)][string]$AccountsPath)
    $script:MapperShared.AccountsPath = $AccountsPath
    $script:MapperShared.AccountStore = Read-MapperAccountStore -Path $AccountsPath
}

function Save-MapperAccounts {
    $S = $script:MapperShared
    if ($S.AccountsPath) { Save-MapperAccountStore -Path $S.AccountsPath -Store (Get-MapperAccountStore) }
}

# Runs -Script while holding the Accounts lock. The script gets the store.
function Invoke-MapperAccountsLocked {
    param([Parameter(Mandatory = $true)][scriptblock]$Script)
    $L = $script:MapperShared.Locks.Accounts
    Enter-MapperLock $L
    try { return (& $Script (Get-MapperAccountStore)) } finally { Exit-MapperLock $L }
}

function Find-MapperAccountRecord {
    param($Store, [AllowNull()][string]$Username)
    if ([string]::IsNullOrEmpty($Username)) { return $null }
    foreach ($A in $Store.accounts) { if ([string]$A.username -ieq $Username) { return $A } }
    return $null
}

# A copy, taken under the lock: the stored record is changed in place by other requests, and a reader
# must never see half of a change (a new ISE iv with the old ciphertext).
function Get-MapperAccount {
    param([AllowNull()][string]$Username)
    return (Invoke-MapperAccountsLocked {
        param($Store)
        $R = Find-MapperAccountRecord $Store $Username
        if ($null -eq $R) { return $null }
        return (ConvertTo-MapperAccountRecord $R)
    })
}

function Get-MapperAccountCount {
    return (Invoke-MapperAccountsLocked { param($Store) $Store.accounts.Count })
}

function Get-MapperSecuritySettings {
    $Sec = (Get-MapperAccountStore).security
    return @{ IdleMinutes = [int]$Sec.idleMinutes; AbsoluteHours = [int]$Sec.absoluteHours }
}

# What the viewer may see of an account: never a hash, salt, key or the ISE password.
function ConvertTo-MapperPublicAccount {
    param($A)
    $Lock = Get-MapperLoginLockState -Username $A.username
    $IseUser = $null
    $IseSet = $null
    if ($A.ise) { $IseUser = $A.ise.username; $IseSet = $A.ise.setAt }
    return [ordered]@{
        username = $A.username; displayName = $A.displayName; admin = [bool]$A.admin; disabled = [bool]$A.disabled
        mustChangePassword = [bool]$A.mustChangePassword; created = $A.created; createdBy = $A.createdBy
        lastSignIn = $A.lastSignIn; lastSignInIp = $A.lastSignInIp
        hasIse = [bool]$A.ise; iseUsername = $IseUser; iseSetAt = $IseSet
        lockedSeconds = $Lock.Seconds; failedSignIns = $Lock.Failures
        sessions = @(Get-MapperSessionList | Where-Object { $_.username -ieq $A.username }).Count
    }
}

function Test-MapperAccountName {
    param([AllowNull()][string]$Username)
    if ([string]::IsNullOrEmpty($Username) -or $Username -notmatch $script:MapperAccountNamePattern) {
        return 'A username starts with a letter or digit and has only letters, digits, ".", "_" or "-" (at most 32 characters).'
    }
    return $null
}

# Creates an account. -Password: the person's own (first admin); without it a temporary password is
# made and returned, and the person must change it at first sign-in. Returns @{ Account; TempPassword }.
function New-MapperAccount {
    param([Parameter(Mandatory = $true)][string]$Username, [string]$DisplayName, [AllowNull()][string]$Password,
          [switch]$Admin, [string]$Actor = 'console', [int]$Iterations = $script:MapperPbkdf2Iterations)
    $Bad = Test-MapperAccountName $Username
    if ($Bad) { throw $Bad }
    if ($DisplayName -and $DisplayName.Length -gt $script:MapperDisplayNameMaxLength) { throw "The display name is at most $($script:MapperDisplayNameMaxLength) characters." }
    if ($DisplayName -match '[\x00-\x1f\x7f]') { throw 'The display name cannot hold control characters.' }
    $Temp = $null
    $Must = $false
    if ([string]::IsNullOrEmpty($Password)) { $Temp = New-MapperTempPassword; $Password = $Temp; $Must = $true }
    else {
        $Why = Test-MapperPasswordPolicy -Password $Password -Username $Username
        if ($Why) { throw $Why }
    }
    # Hashed outside the lock: PBKDF2 takes a moment and must not hold up other requests.
    $Hash = New-MapperPasswordHash -Password $Password -Iterations $Iterations
    $Rec = [ordered]@{
        username = $Username; displayName = $(if ($DisplayName) { $DisplayName } else { $Username })
        admin = [bool]$Admin; disabled = $false; mustChangePassword = $Must
        password = $Hash; iseSalt = [Convert]::ToBase64String((Get-MapperRandomBytes 16)); iseIterations = $Iterations; ise = $null
        created = (Get-MapperIsoNow); createdBy = $Actor; lastSignIn = $null; lastSignInIp = $null; devices = @()
    }
    Invoke-MapperAccountsLocked {
        param($Store)
        if (Find-MapperAccountRecord $Store $Username) { throw "There is already an account named '$Username'." }
        [void]$Store.accounts.Add($Rec)
        try { Save-MapperAccounts } catch { $Store.accounts.Remove($Rec); throw }
    } | Out-Null
    return @{ Account = $Rec; TempPassword = $Temp }
}

function Get-MapperEnabledAdminCount {
    param($Store)
    $N = 0
    foreach ($A in $Store.accounts) { if ($A.admin -and -not $A.disabled) { $N++ } }
    return $N
}

# Admin actions on one account. Returns @{ Ok; Error; TempPassword; Status }.
function Invoke-MapperAccountAction {
    param([Parameter(Mandatory = $true)][string]$Username, [Parameter(Mandatory = $true)][string]$Action, [string]$Actor = 'console', [string]$Confirm)
    $Actions = @('disable', 'enable', 'reset', 'make-admin', 'remove-admin', 'unlock', 'delete')
    if ($Actions -notcontains $Action) { return @{ Ok = $false; Status = 400; Error = "Unknown action '$Action'. Use one of: $($Actions -join ', ')." } }
    $Temp = $null
    $Hash = $null
    $NewIseSalt = $null
    if ($Action -eq 'reset') {
        $Temp = New-MapperTempPassword
        $Hash = New-MapperPasswordHash -Password $Temp
        $NewIseSalt = [Convert]::ToBase64String((Get-MapperRandomBytes 16))
    }
    $R = Invoke-MapperAccountsLocked {
        param($Store)
        $A = Find-MapperAccountRecord $Store $Username
        if (-not $A) { return @{ Ok = $false; Status = 404; Error = "There is no account named '$Username'." } }
        $IsSelf = ($Actor -ieq $A.username)
        switch ($Action) {
            'disable' {
                if ($IsSelf) { return @{ Ok = $false; Status = 400; Error = 'You cannot turn off your own account.' } }
                if ($A.admin -and -not $A.disabled -and (Get-MapperEnabledAdminCount $Store) -le 1) { return @{ Ok = $false; Status = 400; Error = 'This is the last admin that is turned on. Make another account an admin first.' } }
                $A.disabled = $true
            }
            'enable' { $A.disabled = $false }
            'reset' {
                $A.password = $Hash; $A.mustChangePassword = $true; $A.ise = $null; $A.iseSalt = $NewIseSalt; $A.devices = @()
            }
            'make-admin' { $A.admin = $true }
            'remove-admin' {
                if (-not $A.admin) { return @{ Ok = $true; Status = 200 } }
                if (-not $A.disabled -and (Get-MapperEnabledAdminCount $Store) -le 1) { return @{ Ok = $false; Status = 400; Error = 'This is the last admin. Make another account an admin first.' } }
                $A.admin = $false
            }
            'unlock' { }
            'delete' {
                if ($IsSelf) { return @{ Ok = $false; Status = 400; Error = 'You cannot delete your own account.' } }
                if ($Confirm -cne $A.username) { return @{ Ok = $false; Status = 400; Error = "To delete the account, confirm its username exactly ('$($A.username)')." } }
                if ($A.admin -and -not $A.disabled -and (Get-MapperEnabledAdminCount $Store) -le 1) { return @{ Ok = $false; Status = 400; Error = 'This is the last admin. Make another account an admin first.' } }
                $Store.accounts.Remove($A)
            }
        }
        if ($Action -ne 'unlock') { Save-MapperAccounts }
        return @{ Ok = $true; Status = 200; Username = $A.username }
    }
    if ($R.Ok) {
        if (@('disable', 'reset', 'delete') -contains $Action) { Remove-MapperUserSessions -Username $Username -Reason "account $Action by $Actor" }
        if (@('reset', 'unlock', 'enable') -contains $Action) { Clear-MapperLoginFailures -Username $Username }
        $R.TempPassword = $Temp
    }
    return $R
}

# ------------------------------------------------------------------------------------------------
# Lockout and the global rate limit (in memory; a restart forgets them)
# ------------------------------------------------------------------------------------------------
function Get-MapperLockSeconds {
    param([int]$Failures, [int]$Threshold)
    if ($Failures -lt $Threshold) { return 0 }
    $Exp = [math]::Min($Failures - $Threshold, 10)
    return [int][math]::Min($script:MapperLoginLockoutBaseSeconds * [math]::Pow(2, $Exp), $script:MapperLoginLockoutMaxSeconds)
}

function Get-MapperLoginEntry {
    param([string]$Key)
    $T = $script:MapperShared.LoginFailures
    $E = $T[$Key]
    if ($E -and ([DateTime]::UtcNow - $E.Last).TotalMinutes -gt $script:MapperLoginFailureForgetMinutes -and [DateTime]::UtcNow -ge $E.LockedUntil) {
        $T.Remove($Key)
        return $null
    }
    return $E
}

function Get-MapperLoginLockState {
    param([string]$Username, [string]$Ip)
    $Out = @{ Seconds = 0; Failures = 0 }
    $Key = $null
    if ($Username) { $Key = 'u:' + $Username.ToLowerInvariant() } elseif ($Ip) { $Key = 'ip:' + $Ip }
    if (-not $Key) { return $Out }
    $E = Get-MapperLoginEntry $Key
    if ($E) {
        $Out.Failures = $E.Count
        $Left = ($E.LockedUntil - [DateTime]::UtcNow).TotalSeconds
        if ($Left -gt 0) { $Out.Seconds = [int][math]::Ceiling($Left) }
    }
    return $Out
}

function Get-MapperGlobalFailureCount {
    $G = $script:MapperShared.LoginGlobal
    $Cut = [DateTime]::UtcNow.AddSeconds(-$script:MapperLoginGlobalWindowSeconds)
    $L = $script:MapperShared.Locks.Login
    Enter-MapperLock $L
    try {
        while ($G.Count -gt 0 -and $G[0] -lt $Cut) { $G.RemoveAt(0) }
        return $G.Count
    } finally { Exit-MapperLock $L }
}

# $null when this sign-in may be tried, else @{ Seconds; Scope ('ip'|'global'|'user'); Message }.
# -TrustedDevice: this browser signed in as this user before; the user lockout and the global limit
# do not stop it (the address lockout still does).
function Get-MapperLoginBlock {
    param([string]$Username, [string]$Ip, [switch]$TrustedDevice)
    $IpState = Get-MapperLoginLockState -Ip $Ip
    if ($IpState.Seconds -gt 0) {
        return @{ Seconds = $IpState.Seconds; Scope = 'ip'; Message = "Too many failed sign-ins from this address. Try again in $($IpState.Seconds) s." }
    }
    if (-not $TrustedDevice) {
        if ((Get-MapperGlobalFailureCount) -ge $script:MapperLoginGlobalMaxFailures) {
            return @{ Seconds = $script:MapperLoginGlobalWindowSeconds; Scope = 'global'; Message = "The mapper is receiving many failed sign-ins right now, so new sign-ins are paused for up to $($script:MapperLoginGlobalWindowSeconds) s. A browser that signed in here before is not affected." }
        }
        if ($Username) {
            $U = Get-MapperLoginLockState -Username $Username
            if ($U.Seconds -gt 0) {
                return @{ Seconds = $U.Seconds; Scope = 'user'; Message = "Too many failed sign-ins for this account. Try again in $($U.Seconds) s, or ask an admin to unlock it." }
            }
        }
    }
    return $null
}

function Add-MapperLoginFailureEntry {
    param([string]$Key, [int]$Threshold)
    $T = $script:MapperShared.LoginFailures
    $E = Get-MapperLoginEntry $Key
    if (-not $E) { $E = @{ Count = 0; LockedUntil = [DateTime]::MinValue; Last = [DateTime]::UtcNow } }
    $E.Count = $E.Count + 1
    $E.Last = [DateTime]::UtcNow
    $Sec = Get-MapperLockSeconds -Failures $E.Count -Threshold $Threshold
    if ($Sec -gt 0) { $E.LockedUntil = [DateTime]::UtcNow.AddSeconds($Sec) }
    $T[$Key] = $E
    return $E
}

# Counts a failed sign-in against the user, the address and the global window.
function Register-MapperLoginFailure {
    param([string]$Username, [string]$Ip)
    $L = $script:MapperShared.Locks.Login
    Enter-MapperLock $L
    try {
        $Out = @{ UserFailures = 0; UserLockSeconds = 0; IpFailures = 0 }
        if ($Username) {
            $E = Add-MapperLoginFailureEntry -Key ('u:' + $Username.ToLowerInvariant()) -Threshold $script:MapperLoginUserMaxFailures
            $Out.UserFailures = $E.Count
            $Out.UserLockSeconds = Get-MapperLockSeconds -Failures $E.Count -Threshold $script:MapperLoginUserMaxFailures
        }
        if ($Ip) { $Out.IpFailures = (Add-MapperLoginFailureEntry -Key ('ip:' + $Ip) -Threshold $script:MapperLoginIpMaxFailures).Count }
        [void]$script:MapperShared.LoginGlobal.Add([DateTime]::UtcNow)
        return $Out
    } finally { Exit-MapperLock $L }
}

function Clear-MapperLoginFailures {
    param([string]$Username, [string]$Ip)
    if ($Username) { $script:MapperShared.LoginFailures.Remove('u:' + $Username.ToLowerInvariant()) }
    if ($Ip) { $script:MapperShared.LoginFailures.Remove('ip:' + $Ip) }
}

# ------------------------------------------------------------------------------------------------
# Sessions
# ------------------------------------------------------------------------------------------------
function Get-MapperCookieBaseName {
    param([string]$Kind = 'session')
    $Port = [int]$script:MapperShared.Port
    if ($script:MapperShared.Remote) { return "__Host-psnm_${Kind}_$Port" }
    return "psnm_${Kind}_$Port"
}

function Get-MapperSessionCookieName { return (Get-MapperCookieBaseName 'session') }

function Get-MapperCookieHeader {
    param([string]$Name, [string]$Value, [int]$MaxAgeSeconds = -1)
    $H = "$Name=$Value; Path=/; HttpOnly; SameSite=Strict"
    if ($script:MapperShared.Remote) { $H += '; Secure' }
    if ($MaxAgeSeconds -ge 0) { $H += "; Max-Age=$MaxAgeSeconds" }
    return $H
}

function Get-MapperSessionCookieHeader {
    param([string]$Token)
    return (Get-MapperCookieHeader -Name (Get-MapperSessionCookieName) -Value $Token)
}

function Get-MapperRequestCookie {
    param($Request, [string]$Name)
    $Header = $null
    try { $Header = $Request.Headers['Cookie'] } catch {}
    if ([string]::IsNullOrEmpty($Header)) { return $null }
    foreach ($Part in ($Header -split ';')) {
        $Pair = $Part.Trim() -split '=', 2
        if ($Pair.Length -eq 2 -and $Pair[0].Trim() -ceq $Name) { return $Pair[1].Trim() }
    }
    return $null
}

# The session token a request carries: the cookie, or the X-PSNM-Token header (non-browser clients).
function Get-MapperRequestToken {
    param($Request)
    $H = $null
    try { $H = $Request.Headers['X-PSNM-Token'] } catch {}
    if ($H -and $H -match '^[0-9a-f]{64}\z') { return $H }
    $C = Get-MapperRequestCookie -Request $Request -Name (Get-MapperSessionCookieName)
    if ($C -and $C -match '^[0-9a-f]{64}\z') { return $C }
    return $null
}

function Get-MapperClientIp {
    param($Request)
    $Address = $null
    try { $Address = $Request.RemoteEndPoint.Address } catch {}
    if ($null -eq $Address) { return '?' }
    if ($Address -isnot [System.Net.IPAddress]) {
        $P = $null
        if (-not [System.Net.IPAddress]::TryParse([string]$Address, [ref]$P)) { return '?' }
        $Address = $P
    }
    if ($Address.IsIPv4MappedToIPv6) { $Address = $Address.MapToIPv4() }
    return $Address.ToString()
}

function Get-MapperRequestUserAgent {
    param($Request)
    $Ua = ''
    try { $Ua = [string]$Request.Headers['User-Agent'] } catch {}
    if ($Ua.Length -gt 200) { $Ua = $Ua.Substring(0, 200) }
    return ($Ua -replace '[\x00-\x1f\x7f]', '')
}

# Creates a session for -Username and returns @{ Token; Session } - or @{ Error; Status } at the
# overall cap. The oldest of the user's own sessions is closed when they already have the most.
function New-MapperSession {
    param([Parameter(Mandatory = $true)][string]$Username, [string]$ClientIp, [string]$UserAgent, $IseKey, [string]$Via = 'password', [bool]$MustChangePassword = $false)
    $Sessions = $script:MapperShared.Sessions
    Clear-MapperExpiredSessions
    $Mine = @(foreach ($S in $Sessions.Values) { if ($S.Username -ieq $Username) { $S } })
    if ($Mine.Count -ge $script:MapperMaxSessionsPerUser) {
        $Oldest = @($Mine | Sort-Object -Property { $_.LastSeen })[0]
        Remove-MapperSession -TokenHash $Oldest.TokenHash -Reason 'too many sessions for this user (oldest closed)'
    }
    if ($Sessions.Count -ge $script:MapperMaxSessionsTotal) {
        return @{ Status = 503; Error = "The mapper already has $($script:MapperMaxSessionsTotal) open sessions. Ask an admin to sign some out (Settings > Users), or try again later." }
    }
    $Token = New-MapperApiToken
    $Hash = Get-MapperSha256Hex $Token
    $Now = [DateTime]::UtcNow
    $S = [hashtable]::Synchronized(@{
        Id = (ConvertTo-MapperHex (Get-MapperRandomBytes 8)); TokenHash = $Hash; Username = $Username
        Created = $Now; LastSeen = $Now; ClientIp = $ClientIp; UserAgent = $UserAgent; IseKey = $IseKey; Via = $Via
        MustChangePassword = $MustChangePassword; Active = 0
    })
    [void]$Sessions.TryAdd($Hash, $S)
    return @{ Token = $Token; Session = $S }
}

# Why a session is no longer valid, or $null. Does not remove it.
function Get-MapperSessionExpiry {
    param($Session, [datetime]$Now = [DateTime]::UtcNow)
    # A wall display has no idle or session-length limit: it lasts as long as its display record
    # (revoking the record removes the session at once), up to the expiry the admin chose.
    if ($Session.Kind -eq 'display') {
        if ($Now -ge $Session.DisplayExpires) { return 'the wall display reached its expiry date' }
        return $null
    }
    $Sec = Get-MapperSecuritySettings
    if (($Now - $Session.LastSeen).TotalMinutes -ge $Sec.IdleMinutes) { return "idle for $($Sec.IdleMinutes) minutes" }
    if (($Now - $Session.Created).TotalHours -ge $Sec.AbsoluteHours) { return "signed in for $($Sec.AbsoluteHours) hours" }
    return $null
}

# The live session for a request, or @{ Session = $null; Reason }. Touches LastSeen when -Touch.
function Resolve-MapperRequestSession {
    param($Request, [switch]$Touch)
    $Token = Get-MapperRequestToken -Request $Request
    if (-not $Token) { return @{ Session = $null; Reason = 'signed-out' } }
    $Hash = Get-MapperSha256Hex $Token
    $S = $null
    if (-not $script:MapperShared.Sessions.TryGetValue($Hash, [ref]$S) -or $null -eq $S) { return @{ Session = $null; Reason = 'signed-out' } }
    $Why = Get-MapperSessionExpiry -Session $S
    if ($Why) {
        Remove-MapperSession -TokenHash $Hash -Reason "expired ($Why)"
        return @{ Session = $null; Reason = 'expired'; Detail = $Why }
    }
    $A = Get-MapperAccount -Username $S.Username
    if (-not $A -or $A.disabled) {
        Remove-MapperSession -TokenHash $Hash -Reason 'account removed or turned off'
        return @{ Session = $null; Reason = 'signed-out' }
    }
    if ($Touch) { $S.LastSeen = [DateTime]::UtcNow }
    return @{ Session = $S; Reason = $null; Account = $A }
}

function Remove-MapperSession {
    param([string]$TokenHash, [string]$Id, [string]$Reason = 'signed out')
    $Sessions = $script:MapperShared.Sessions
    if (-not $TokenHash -and $Id) {
        foreach ($S in $Sessions.Values) { if ($S.Id -ceq $Id) { $TokenHash = $S.TokenHash; break } }
    }
    if (-not $TokenHash) { return $false }
    $Removed = $null
    if ($Sessions.TryRemove($TokenHash, [ref]$Removed) -and $null -ne $Removed) {
        Clear-MapperKey $Removed.IseKey
        $Removed.IseKey = $null
        Write-MapperDebugLog "SESSION CLOSED user=$($Removed.Username) id=$($Removed.Id) ($Reason)"
        return $true
    }
    return $false
}

function Remove-MapperUserSessions {
    param([Parameter(Mandatory = $true)][string]$Username, [string]$ExceptTokenHash, [string]$Reason = 'signed out')
    $N = 0
    foreach ($S in @($script:MapperShared.Sessions.Values)) {
        if ($S.Username -ieq $Username -and $S.TokenHash -cne $ExceptTokenHash) {
            if (Remove-MapperSession -TokenHash $S.TokenHash -Reason $Reason) { $N++ }
        }
    }
    return $N
}

function Clear-MapperExpiredSessions {
    $Now = [DateTime]::UtcNow
    foreach ($S in @($script:MapperShared.Sessions.Values)) {
        $Why = Get-MapperSessionExpiry -Session $S -Now $Now
        if ($Why) {
            if (Remove-MapperSession -TokenHash $S.TokenHash -Reason "expired ($Why)") {
                Write-MapperAudit -Event 'session.expired' -User $S.Username -Ip $S.ClientIp -Detail @{ reason = $Why; session = $S.Id }
            }
        }
    }
    $G = $script:MapperShared.LaunchGrant
    if ($G -and [DateTime]::UtcNow -ge $G.Expires) {
        Clear-MapperKey $G.IseKey
        $script:MapperShared.LaunchGrant = $null
    }
}

function Get-MapperSessionList {
    $Now = [DateTime]::UtcNow
    return @(foreach ($S in @($script:MapperShared.Sessions.Values)) {
        [ordered]@{
            id = $S.Id; username = $S.Username; clientIp = $S.ClientIp; userAgent = $S.UserAgent; via = $S.Via; kind = $(if ($S.Kind) { [string]$S.Kind } else { 'user' })
            signedIn = $S.Created.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            lastSeen = $S.LastSeen.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            idleSeconds = [int]($Now - $S.LastSeen).TotalSeconds
        }
    })
}

# Per-session concurrency: $true when the request may run (and counts it), $false at the cap.
function Enter-MapperSessionRequest {
    param($Session)
    $L = $script:MapperShared.Locks.Sessions
    Enter-MapperLock $L
    try {
        if ($Session.Active -ge $script:MapperShared.MaxRequestsPerSession) { return $false }
        $Session.Active = $Session.Active + 1
        return $true
    } finally { Exit-MapperLock $L }
}
function Exit-MapperSessionRequest {
    param($Session)
    $L = $script:MapperShared.Locks.Sessions
    Enter-MapperLock $L
    try { if ($Session.Active -gt 0) { $Session.Active = $Session.Active - 1 } } finally { Exit-MapperLock $L }
}

# ------------------------------------------------------------------------------------------------
# Trusted devices: a browser that signed in as a user gets a long-lived random cookie; its SHA-256 is
# kept on the account. Such a browser is not stopped by that user's lockout or the global limit.
# ------------------------------------------------------------------------------------------------
function Test-MapperTrustedDevice {
    param($Request, [string]$Username)
    $Token = Get-MapperRequestCookie -Request $Request -Name (Get-MapperCookieBaseName 'device')
    if (-not $Token -or $Token -notmatch '^[0-9a-f]{64}\z' -or -not $Username) { return $false }
    $Hash = Get-MapperSha256Hex $Token
    $A = Get-MapperAccount -Username $Username
    if (-not $A) { return $false }
    $Cut = [DateTime]::UtcNow.AddDays(-$script:MapperDeviceCookieDays)
    foreach ($D in @($A.devices)) {
        if ($D.hash -ceq $Hash) {
            $When = ConvertFrom-MapperStoreTime $D.created
            if ($When -and $When -ge $Cut) { return $true }
        }
    }
    return $false
}

# Called on a good sign-in (under no lock): records the device, the time and address. Returns the
# device cookie header to set.
function Register-MapperSignIn {
    param([string]$Username, [string]$Ip, $Request)
    $Existing = Get-MapperRequestCookie -Request $Request -Name (Get-MapperCookieBaseName 'device')
    $Token = $null
    if ($Existing -and $Existing -match '^[0-9a-f]{64}\z') { $Token = $Existing } else { $Token = New-MapperApiToken }
    $Hash = Get-MapperSha256Hex $Token
    Invoke-MapperAccountsLocked {
        param($Store)
        $A = Find-MapperAccountRecord $Store $Username
        if (-not $A) { return }
        $Now = Get-MapperIsoNow
        $A.lastSignIn = $Now
        $A.lastSignInIp = $Ip
        $Kept = @(@($A.devices) | Where-Object { $_.hash -cne $Hash })
        $Found = @(@($A.devices) | Where-Object { $_.hash -ceq $Hash })
        $Created = $Now
        if ($Found.Count -gt 0 -and $Found[0].created) { $Created = $Found[0].created }
        $Kept = @($Kept | Sort-Object -Property { [string]$_.lastUsed } -Descending | Select-Object -First ($script:MapperMaxDevicesPerUser - 1))
        $A.devices = @(@([ordered]@{ hash = $Hash; created = $Created; lastUsed = $Now }) + $Kept)
        try { Save-MapperAccounts } catch { Write-MapperDebugLog "ACCOUNTS SAVE FAILED after sign-in of $Username : $_" }
    } | Out-Null
    return (Get-MapperCookieHeader -Name (Get-MapperCookieBaseName 'device') -Value $Token -MaxAgeSeconds ($script:MapperDeviceCookieDays * 86400))
}

# ------------------------------------------------------------------------------------------------
# Signing in. Returns @{ Ok; Status; Error; Reason; Token; Session; Account; DeviceCookie }.
# ------------------------------------------------------------------------------------------------
function Invoke-MapperSignIn {
    param([AllowNull()][string]$Username, [AllowNull()][string]$Password, $Request, [string]$Via = 'password')
    $Ip = Get-MapperClientIp -Request $Request
    $Username = ([string]$Username).Trim()
    if ($Username.Length -gt 64) { $Username = $Username.Substring(0, 64) }
    $SafeUser = ConvertTo-SafeLogField -Text $Username -MaxLength 64
    if (-not $Username -or [string]::IsNullOrEmpty($Password)) {
        return @{ Ok = $false; Status = 400; Reason = 'missing'; Error = 'Type your username and password.' }
    }
    $Trusted = Test-MapperTrustedDevice -Request $Request -Username $Username
    $Block = Get-MapperLoginBlock -Username $Username -Ip $Ip -TrustedDevice:$Trusted
    if ($Block) {
        Write-MapperAudit -Event 'signin.blocked' -User $SafeUser -Ip $Ip -Detail @{ scope = $Block.Scope; seconds = $Block.Seconds }
        return @{ Ok = $false; Status = 429; Reason = 'locked'; Error = $Block.Message; RetryAfter = $Block.Seconds; Scope = $Block.Scope }
    }
    $A = Get-MapperAccount -Username $Username
    $Record = Get-MapperDummyHash
    if ($A) { $Record = $A.password }
    $Good = Test-MapperPasswordHash -Password $Password -Record $Record
    if (-not $A -or -not $Good) {
        $F = Register-MapperLoginFailure -Username $Username -Ip $Ip
        $Known = 'no'
        if ($A) { $Known = 'yes' }
        Write-MapperAudit -Event 'signin.failed' -User $SafeUser -Ip $Ip -Detail @{ knownUser = $Known; failures = $F.UserFailures; lockSeconds = $F.UserLockSeconds }
        Write-MapperDebugLog "WEB LOGIN FAILED user=$SafeUser from $Ip ($($F.UserFailures) in a row for this user)"
        $Msg = 'That username and password do not match an account here.'
        if ($F.UserLockSeconds -gt 0) { $Msg = "That username and password do not match. After $($F.UserFailures) failed tries this account is paused for $($F.UserLockSeconds) s." }
        return @{ Ok = $false; Status = 401; Reason = 'bad-password'; Error = $Msg }
    }
    if ($A.disabled) {
        Write-MapperAudit -Event 'signin.refused' -User $A.username -Ip $Ip -Detail @{ reason = 'account turned off' }
        return @{ Ok = $false; Status = 403; Reason = 'disabled'; Error = 'This account is turned off. Ask a mapper admin to turn it on again.' }
    }
    $Key = $null
    try { $Key = Get-MapperIseKey -Password $Password -Account $A } catch { Write-MapperDebugLog "ISE KEY DERIVATION FAILED for $($A.username): $_" }
    $New = New-MapperSession -Username $A.username -ClientIp $Ip -UserAgent (Get-MapperRequestUserAgent $Request) -IseKey $Key -Via $Via -MustChangePassword ([bool]$A.mustChangePassword)
    if ($New.Error) { Clear-MapperKey $Key; return @{ Ok = $false; Status = $New.Status; Reason = 'too-many-sessions'; Error = $New.Error } }
    Clear-MapperLoginFailures -Username $A.username
    $Device = Register-MapperSignIn -Username $A.username -Ip $Ip -Request $Request
    Write-MapperAudit -Event 'signin.ok' -User $A.username -Ip $Ip -Detail @{ session = $New.Session.Id; via = $Via; trustedBrowser = $(if ($Trusted) { 'yes' } else { 'no' }) }
    Write-MapperDebugLog "WEB LOGIN OK user=$($A.username) from $Ip"
    return @{ Ok = $true; Status = 200; Token = $New.Token; Session = $New.Session; Account = $A; DeviceCookie = $Device }
}

# ------------------------------------------------------------------------------------------------
# The launch link (loopback only): the console operator signed in at startup, so the link opens a
# session as that account (the grant holds the ISE key for the life of the grant).
# ------------------------------------------------------------------------------------------------
function Set-MapperLaunchGrant {
    param([Parameter(Mandatory = $true)][string]$Username, $IseKey)
    $Old = $script:MapperShared.LaunchGrant
    if ($Old) { Clear-MapperKey $Old.IseKey }
    $Hours = (Get-MapperSecuritySettings).AbsoluteHours
    $script:MapperShared.LaunchGrant = @{ Username = $Username; IseKey = $IseKey; Expires = [DateTime]::UtcNow.AddHours($Hours) }
}

# Checks a console-typed username and password; returns @{ Ok; Error; Account; IseKey }.
function Test-MapperConsoleSignIn {
    param([string]$Username, [string]$Password)
    $A = Get-MapperAccount -Username $Username
    if (-not $A -or -not (Test-MapperPasswordHash -Password $Password -Record $A.password)) { return @{ Ok = $false; Error = 'That username and password do not match an account.' } }
    if ($A.disabled) { return @{ Ok = $false; Error = 'That account is turned off.' } }
    return @{ Ok = $true; Account = $A; IseKey = (Get-MapperIseKey -Password $Password -Account $A) }
}

# ------------------------------------------------------------------------------------------------
# ISE credentials (the in-browser terminal's switch login)
# ------------------------------------------------------------------------------------------------
function Set-MapperAccountIse {
    param([Parameter(Mandatory = $true)][string]$Username, [Parameter(Mandatory = $true)][byte[]]$Key, [string]$IseUsername, [string]$IsePassword)
    if ($IseUsername -notmatch $script:MapperIseUserPattern) { throw 'The ISE username starts with a letter or digit and has only letters, digits, ".", "_" or "-" (at most 32 characters).' }
    if ([string]::IsNullOrEmpty($IsePassword)) { throw 'Type the ISE password.' }
    if ($IsePassword.Length -gt 512) { throw 'The ISE password is too long.' }
    $Enc = Protect-MapperIseSecret -Key $Key -PlainText $IsePassword
    Invoke-MapperAccountsLocked {
        param($Store)
        $A = Find-MapperAccountRecord $Store $Username
        if (-not $A) { throw 'The account no longer exists.' }
        $A.ise = [ordered]@{ username = $IseUsername; cipher = $Enc.cipher; iv = $Enc.iv; data = $Enc.data; mac = $Enc.mac; setAt = (Get-MapperIsoNow) }
        Save-MapperAccounts
    } | Out-Null
}

function Clear-MapperAccountIse {
    param([Parameter(Mandatory = $true)][string]$Username)
    Invoke-MapperAccountsLocked {
        param($Store)
        $A = Find-MapperAccountRecord $Store $Username
        if ($A) { $A.ise = $null; Save-MapperAccounts }
    } | Out-Null
}

# @{ Username; Password } for this session's user, or $null when none is set. Throws when it is set
# but this session has no key (it cannot be decrypted).
function Get-MapperSessionIseCredential {
    param([Parameter(Mandatory = $true)]$Session)
    $A = Get-MapperAccount -Username $Session.Username
    if (-not $A -or -not $A.ise) { return $null }
    if (-not ($Session.IseKey -is [byte[]])) { throw 'This session cannot unlock your ISE login. Sign out and sign in again with your password.' }
    $Pw = Unprotect-MapperIseSecret -Key $Session.IseKey -Record $A.ise
    return [PSCustomObject]@{ Username = [string]$A.ise.username; Password = $Pw }
}

# A quick read-only SSH login with the given credentials ('show version | match Hostname').
# Returns @{ Ok; Message }. Never logs the password.
function Test-MapperIseLogin {
    param([string]$IP, [string]$Username, [string]$Password, [int]$TimeoutSeconds = 25)
    if ($script:MapperIseTestRunner) { return (& $script:MapperIseTestRunner $IP $Username $Password) }
    # The terminal's own SSH path (SSH.NET, password then keyboard-interactive) when it is loaded, so
    # the test says what the terminal will do (lib\WebTerminalAccounts.ps1).
    if (Get-Command -Name Test-MapperIseLoginSshNet -CommandType Function -ErrorAction SilentlyContinue) {
        return (Test-MapperIseLoginSshNet -IP $IP -Username $Username -Password $Password -TimeoutSeconds $TimeoutSeconds)
    }
    return @{ Ok = $false; Message = 'The login test needs the terminal (lib\WebTerminal.ps1), which is not loaded.' }
}

# ------------------------------------------------------------------------------------------------
# Changing your own password re-encrypts the ISE login with the new key; other sessions of the same
# user are signed out and this one gets a new token.
# ------------------------------------------------------------------------------------------------
function Set-MapperOwnPassword {
    param([Parameter(Mandatory = $true)]$Session, [string]$Current, [string]$New)
    $A = Get-MapperAccount -Username $Session.Username
    if (-not $A) { return @{ Ok = $false; Status = 404; Error = 'Your account no longer exists.' } }
    # A wrong current password counts as a failed sign-in (below), so the same lockout applies here:
    # otherwise a borrowed session could guess the account's password through this route unthrottled.
    foreach ($Lock in @((Get-MapperLoginLockState -Ip $Session.ClientIp), (Get-MapperLoginLockState -Username $A.username))) {
        if ($Lock.Seconds -gt 0) {
            return @{ Ok = $false; Status = 429; Error = "Too many wrong passwords. Try again in $($Lock.Seconds) s."; RetryAfter = $Lock.Seconds }
        }
    }
    if (-not (Test-MapperPasswordHash -Password $Current -Record $A.password)) {
        $Ip = $Session.ClientIp
        $null = Register-MapperLoginFailure -Username $A.username -Ip $Ip
        return @{ Ok = $false; Status = 403; Error = 'Your current password is not right.' }
    }
    $Why = Test-MapperPasswordPolicy -Password $New -Username $A.username
    if ($Why) { return @{ Ok = $false; Status = 400; Error = $Why } }
    if ($New -ceq $Current) { return @{ Ok = $false; Status = 400; Error = 'Choose a password different from the current one.' } }
    $Iter = [int]$A.password.iterations
    if ($Iter -lt $script:MapperPbkdf2Iterations -and -not $script:MapperKeepTestIterations) { $Iter = $script:MapperPbkdf2Iterations }
    $Hash = New-MapperPasswordHash -Password $New -Iterations $Iter
    $NewSalt = [Convert]::ToBase64String((Get-MapperRandomBytes 16))
    $Probe = [ordered]@{ iseSalt = $NewSalt; iseIterations = $Iter }
    $NewKey = Get-MapperIseKey -Password $New -Account $Probe
    $Plain = $null
    $IseUser = $null
    if ($A.ise) {
        $OldKey = Get-MapperIseKey -Password $Current -Account $A
        try { $Plain = Unprotect-MapperIseSecret -Key $OldKey -Record $A.ise; $IseUser = $A.ise.username } catch { $Plain = $null } finally { Clear-MapperKey $OldKey }
    }
    $Enc = $null
    if ($null -ne $Plain) { $Enc = Protect-MapperIseSecret -Key $NewKey -PlainText $Plain; $Plain = $null }
    Invoke-MapperAccountsLocked {
        param($Store)
        $R = Find-MapperAccountRecord $Store $A.username
        $R.password = $Hash
        $R.iseSalt = $NewSalt
        $R.iseIterations = $Iter
        $R.mustChangePassword = $false
        if ($Enc) { $R.ise = [ordered]@{ username = $IseUser; cipher = $Enc.cipher; iv = $Enc.iv; data = $Enc.data; mac = $Enc.mac; setAt = $A.ise.setAt } }
        else { $R.ise = $null }
        Save-MapperAccounts
    } | Out-Null
    $Others = Remove-MapperUserSessions -Username $A.username -ExceptTokenHash $Session.TokenHash -Reason 'password changed'
    # Rotate this session: a new token under the new key.
    $OldHash = $Session.TokenHash
    $Token = New-MapperApiToken
    $NewHash = Get-MapperSha256Hex $Token
    $Removed = $null
    [void]$script:MapperShared.Sessions.TryRemove($OldHash, [ref]$Removed)
    Clear-MapperKey $Session.IseKey
    $Session.IseKey = $NewKey
    $Session.TokenHash = $NewHash
    $Session.MustChangePassword = $false
    $Session.Created = [DateTime]::UtcNow
    [void]$script:MapperShared.Sessions.TryAdd($NewHash, $Session)
    return @{ Ok = $true; Status = 200; Token = $Token; OtherSessionsClosed = $Others; IseKept = [bool]$Enc; IseLost = ([bool]$A.ise -and -not $Enc) }
}

# ------------------------------------------------------------------------------------------------
# Audit log: one line per event, "<UTC time> user=<u> ip=<ip> event=<e> key=value ...". Values are
# made one-line and quoted when they hold spaces. Never pass a secret here.
# ------------------------------------------------------------------------------------------------
function ConvertTo-MapperAuditValue {
    param($Value)
    $T = ConvertTo-SafeLogField -Text ([string]$Value) -MaxLength 300
    if ($null -eq $T) { $T = '' }
    $T = $T -replace '"', "'"
    if ($T -match '[\s=]' -or $T -eq '') { return '"' + $T + '"' }
    return $T
}

function Write-MapperAudit {
    param([Parameter(Mandatory = $true)][string]$Event, [string]$User = '-', [string]$Ip = '-', [string]$Target, $Detail)
    $Path = $script:MapperShared.AuditLogPath
    if (-not $Path) { return }
    if (-not $User) { $User = '-' }
    if (-not $Ip) { $Ip = '-' }
    $Parts = [System.Collections.Generic.List[string]]::new()
    $Parts.Add((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [System.Globalization.CultureInfo]::InvariantCulture))
    $Parts.Add('user=' + (ConvertTo-MapperAuditValue $User))
    $Parts.Add('ip=' + (ConvertTo-MapperAuditValue $Ip))
    $Parts.Add('event=' + (ConvertTo-MapperAuditValue $Event))
    if ($Target) { $Parts.Add('target=' + (ConvertTo-MapperAuditValue $Target)) }
    if ($Detail -is [System.Collections.IDictionary]) {
        foreach ($K in @($Detail.Keys | Sort-Object)) {
            if ($K -notmatch '^[A-Za-z][A-Za-z0-9_]{0,31}\z') { continue }
            if ($K -match '(?i)password|secret|token|key') { continue }
            $Parts.Add("$K=" + (ConvertTo-MapperAuditValue $Detail[$K]))
        }
    } elseif ($null -ne $Detail) {
        $Parts.Add('detail=' + (ConvertTo-MapperAuditValue $Detail))
    }
    $Line = $Parts -join ' '
    $Secrets = @($script:MapperShared.LogSecrets) + @($script:MapperShared.JunosPassword)
    $Line = Protect-JunosLogLine -Text $Line -Secrets $Secrets
    $New = -not (Test-Path -LiteralPath $Path)
    Add-JunosLogText -Path $Path -Lines @($Line) -MaxBytes 50MB -TruncateNotice "=== Audit.log reached 50 MB and was started again at $(Get-MapperIsoNow) ==="
    if ($New) { Protect-MapperSecretFile -Path $Path }
}

# The user and address of the request being handled (set by the dispatcher), for audit lines.
function Get-MapperActor {
    $S = $script:MapperRequestSession
    if ($S) { return @{ User = [string]$S.Username; Ip = [string]$S.ClientIp; Session = $S } }
    return @{ User = 'console'; Ip = 'local'; Session = $null }
}

function Write-MapperActorAudit {
    param([Parameter(Mandatory = $true)][string]$Event, [string]$Target, $Detail)
    $A = Get-MapperActor
    Write-MapperAudit -Event $Event -User $A.User -Ip $A.Ip -Target $Target -Detail $Detail
}

# ------------------------------------------------------------------------------------------------
# The sign-in page: server-rendered, no script, never cached or framed.
# ------------------------------------------------------------------------------------------------
function Get-MapperLoginPageHtml {
    param([string]$Message, [string]$Username, [bool]$Loopback = $true)
    $Note = ''
    if ($Message) { $Note = '<p class="msg" role="alert">' + [System.Net.WebUtility]::HtmlEncode($Message) + '</p>' }
    $UserValue = ''
    if ($Username) { $UserValue = ' value="' + [System.Net.WebUtility]::HtmlEncode($Username) + '"' }
    $Head = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
        '<meta name="robots" content="noindex"><title>PS_NetworkMapper - sign in</title><style>' +
        ':root{color-scheme:dark}body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#14161a;color:#e4e6ea;margin:0}' +
        '.card{max-width:26em;margin:4em auto;background:#1c1f26;border:1px solid #3a3f4a;border-radius:10px;padding:1.6em 1.8em;box-shadow:0 2px 10px rgba(0,0,0,.4);line-height:1.5}' +
        'h1{font-size:1.3em;margin:0 0 .6em;color:#7fa8d9}label{display:block;font-weight:600;margin:1em 0 .3em}' +
        'input{width:100%;box-sizing:border-box;padding:.55em .7em;font-size:1em;color:#e4e6ea;background:#232833;border:1px solid #4a5160;border-radius:6px}' +
        'button{margin-top:1.2em;width:100%;padding:.6em;font-size:1em;font-weight:600;color:#fff;background:#2B7CE9;border:0;border-radius:6px;cursor:pointer}' +
        '.msg{background:#3a1f22;border:1px solid #7a3a3f;color:#f3b4b4;border-radius:6px;padding:.5em .7em}' +
        '.hint{color:#9aa3b0;font-size:.9em}code{background:#232833;padding:0 .25em;border-radius:3px}</style></head><body><main class="card">'
    $Body = '<h1>Sign in to the network viewer</h1>' + $Note +
        '<form method="post" action="' + $script:MapperLoginApiPath + '">' +
        '<label for="username">Username</label>' +
        '<input type="text" id="username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="64" required' + $UserValue + $(if ($Username) { '' } else { ' autofocus' }) + '>' +
        '<label for="password">Password</label>' +
        '<input type="password" id="password" name="password" autocomplete="current-password" maxlength="256" required' + $(if ($Username) { ' autofocus' } else { '' }) + '>' +
        '<button type="submit">Sign in</button></form>' +
        '<p class="hint">Use the mapper account an admin created for you. Forgot the password? An admin can reset it in Settings &gt; Users, or at the mapper console with <code>user reset &lt;name&gt;</code>.</p>'
    if ($Loopback) {
        $Body += '<p class="hint">On the computer running the mapper, the <code>?psnm_launch=...</code> link printed in its PowerShell window also signs you in.</p>'
    }
    return $Head + $Body + '</main></body></html>'
}

function Send-MapperLoginPage {
    param($Response, [int]$StatusCode = 200, [string]$Message, [string]$Username, [bool]$Loopback = $true)
    $Html = Get-MapperLoginPageHtml -Message $Message -Username $Username -Loopback $Loopback
    $Response.Headers['Cache-Control'] = 'no-store, max-age=0'
    $Response.Headers['Pragma'] = 'no-cache'
    $Response.Headers['X-Frame-Options'] = 'DENY'
    $Response.Headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    Send-WebResponse -Response $Response -StatusCode $StatusCode -Bytes ([System.Text.Encoding]::UTF8.GetBytes($Html)) -ContentType 'text/html; charset=utf-8'
}

# ------------------------------------------------------------------------------------------------
# Routes
# ------------------------------------------------------------------------------------------------
function Get-MapperSessionInfo {
    param($Session)
    if ($Session.Kind -eq 'display') {
        return [ordered]@{
            signedIn = $true; display = $true; readOnly = $true
            user = [ordered]@{ username = $Session.Username; displayName = $Session.DisplayName; admin = $false; hasIse = $false; iseUsername = $null; iseSetAt = $null; lastSignIn = $null }
            mustChangePassword = $false; canUnlockIse = $false; sessionId = $Session.Id
            expiresAt = $Session.DisplayExpires.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            remote = [bool]$script:MapperShared.Remote; passwordMinLength = $script:MapperPasswordMinLength
        }
    }
    $A = Get-MapperAccount -Username $Session.Username
    $Sec = Get-MapperSecuritySettings
    $Exp = $Session.Created.AddHours($Sec.AbsoluteHours)
    $IseUser = $null
    if ($A -and $A.ise) { $IseUser = $A.ise.username }
    return [ordered]@{
        signedIn = $true
        user = [ordered]@{ username = $Session.Username; displayName = $(if ($A) { $A.displayName } else { $Session.Username }); admin = [bool]($A -and $A.admin)
            hasIse = [bool]($A -and $A.ise); iseUsername = $IseUser; iseSetAt = $(if ($A -and $A.ise) { $A.ise.setAt } else { $null })
            lastSignIn = $(if ($A) { $A.lastSignIn } else { $null }) }
        mustChangePassword = [bool]$Session.MustChangePassword
        canUnlockIse = ($Session.IseKey -is [byte[]])
        sessionId = $Session.Id
        idleMinutes = $Sec.IdleMinutes; absoluteHours = $Sec.AbsoluteHours
        expiresAt = $Exp.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
        remote = [bool]$script:MapperShared.Remote
        passwordMinLength = $script:MapperPasswordMinLength
    }
}

function ConvertFrom-MapperJsonBody {
    param([string]$Body)
    $P = $null
    try { $P = $Body | ConvertFrom-Json } catch {}
    if ($null -eq $P -or $P -isnot [System.Management.Automation.PSCustomObject]) { return $null }
    return $P
}

function Get-MapperJsonField {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $P = $Object.PSObject.Properties[$Name]
    if ($P) { return $P.Value }
    return $null
}

# POST /api/login: a form (application/x-www-form-urlencoded) gets a 303 to the viewer, or the page
# again with the reason; a JSON client gets JSON.
function Invoke-MapperLoginRoute {
    param($Request, $Response)
    $ContentType = ''
    try { $ContentType = [string]$Request.ContentType } catch {}
    $IsJson = $ContentType -match '^\s*application/json'
    $Loop = Test-MapperLoopbackRequest -Request $Request
    if (-not (Test-SameOriginRequest -Request $Request)) {
        Write-MapperDebugLog "WEB LOGIN REFUSED [cross-origin] from $(Get-MapperClientIp $Request)"
        if ($IsJson) { Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = 'cross-origin' } }
        else { Send-MapperLoginPage -Response $Response -StatusCode 403 -Message $script:MapperCrossOriginError -Loopback $Loop }
        return
    }
    $Body = Read-WebRequestBody -Request $Request -MaxBytes $script:MaxLoginBodyBytes
    $User = $null
    $Pw = $null
    if ($IsJson) {
        $P = ConvertFrom-MapperJsonBody $Body
        if ($P) {
            $U = Get-MapperJsonField $P 'username'; if ($U -is [string]) { $User = $U }
            $X = Get-MapperJsonField $P 'password'; if ($X -is [string]) { $Pw = $X }
        }
    } else {
        $User = Get-QueryParam -Query $Body -Name 'username'
        $Pw = Get-QueryParam -Query $Body -Name 'password'
    }
    $Body = $null
    $R = Invoke-MapperSignIn -Username $User -Password $Pw -Request $Request
    $Pw = $null
    if (-not $R.Ok) {
        if ($R.RetryAfter) { $Response.Headers['Retry-After'] = [string]$R.RetryAfter }
        if ($IsJson) { Send-WebJson -Response $Response -StatusCode $R.Status -Object @{ error = $R.Error; reason = $R.Reason } }
        else { Send-MapperLoginPage -Response $Response -StatusCode $R.Status -Message $R.Error -Username $User -Loopback $Loop }
        return
    }
    $Response.Headers.Add('Set-Cookie', (Get-MapperSessionCookieHeader -Token $R.Token))
    $Response.Headers.Add('Set-Cookie', $R.DeviceCookie)
    if ($IsJson) {
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ ok = $true; session = (Get-MapperSessionInfo -Session $R.Session) }
    } else {
        $Response.Headers['Location'] = '/'
        Send-WebResponse -Response $Response -StatusCode 303 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('Signed in'))
    }
}

# GET of the viewer with ?psnm_launch=<token>: loopback only. Signs in as the console's account, or
# goes to the sign-in page when the console did not choose one. Returns $true when handled.
function Invoke-MapperLaunchRedirect {
    param($Request, $Response)
    $Token = $script:MapperShared.LaunchToken
    if ([string]::IsNullOrEmpty($Token) -or $Request.HttpMethod -ne 'GET') { return $false }
    $Presented = Get-QueryParam -Query $Request.Url.Query -Name 'psnm_launch'
    if ($null -eq $Presented) { return $false }
    $Path = [string]$Request.Url.AbsolutePath
    if ($Path.StartsWith('/api/', [StringComparison]::OrdinalIgnoreCase)) { return $false }
    if (-not (Test-MapperLoopbackRequest -Request $Request) -or -not (Test-MapperTokenEqual -Presented $Presented -Expected $Token)) {
        # A remote client never gets a launch-link session; a wrong token is just the sign-in page.
        $Response.Headers['Location'] = '/login'
        Send-WebResponse -Response $Response -StatusCode 302 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('Redirecting'))
        return $true
    }
    $G = $script:MapperShared.LaunchGrant
    if (-not $G -or [DateTime]::UtcNow -ge $G.Expires -or -not (Get-MapperAccount -Username $G.Username)) {
        $Response.Headers['Location'] = '/login'
        Send-WebResponse -Response $Response -StatusCode 302 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('Redirecting'))
        return $true
    }
    $A = Get-MapperAccount -Username $G.Username
    $Key = $null
    if ($G.IseKey -is [byte[]]) { $Key = [byte[]]$G.IseKey.Clone() }
    $Ip = Get-MapperClientIp -Request $Request
    $New = New-MapperSession -Username $A.username -ClientIp $Ip -UserAgent (Get-MapperRequestUserAgent $Request) -IseKey $Key -Via 'launch-link' -MustChangePassword ([bool]$A.mustChangePassword)
    if ($New.Error) {
        Clear-MapperKey $Key
        Send-MapperLoginPage -Response $Response -StatusCode $New.Status -Message $New.Error
        return $true
    }
    Write-MapperAudit -Event 'signin.ok' -User $A.username -Ip $Ip -Detail @{ session = $New.Session.Id; via = 'launch-link' }
    $Response.Headers.Add('Set-Cookie', (Get-MapperSessionCookieHeader -Token $New.Token))
    $Response.Headers['Location'] = '/'
    Send-WebResponse -Response $Response -StatusCode 302 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('Redirecting'))
    return $true
}

# Every /api/account/*, /api/admin/*, /api/logout and /api/session route. $false for other paths.
# The gate has already checked the peer, the Host header and (for everything but /api/session) the
# session; the same-origin check is done here for each.
function Invoke-MapperAccountRoute {
    param($Request, $Response)
    $Path = [string]$Request.Url.AbsolutePath
    $Method = [string]$Request.HttpMethod
    $Routes = @{
        '/api/session' = 'GET'; '/api/logout' = 'POST'
        '/api/account/password' = 'POST'; '/api/account/ise' = 'POST'; '/api/account/ise/clear' = 'POST'; '/api/account/ise/test' = 'POST'
        '/api/admin/users' = 'GET,POST'; '/api/admin/users/action' = 'POST'
        '/api/admin/sessions' = 'GET'; '/api/admin/sessions/signout' = 'POST'
        '/api/admin/security' = 'GET,POST'
        '/api/admin/displays' = 'GET,POST'; '/api/admin/displays/action' = 'POST'
    }
    if (-not $Routes.ContainsKey($Path)) { return $false }
    $Allowed = @($Routes[$Path] -split ',')
    if ($Allowed -cnotcontains $Method) {
        $Response.Headers['Allow'] = ($Allowed -join ', ')
        Send-WebJson -Response $Response -StatusCode 405 -Object @{ error = "$Path accepts $($Allowed -join ' or ') only." }
        return $true
    }
    if (-not (Test-SameOriginRequest -Request $Request)) {
        Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = $script:MapperCrossOriginError; reason = 'cross-origin' }
        return $true
    }
    $S = $script:MapperRequestSession
    if ($Path -eq '/api/session') {
        if (-not $S) {
            $R = Resolve-MapperRequestSession -Request $Request
            Send-WebJson -Response $Response -StatusCode 401 -Object @{ signedIn = $false; reason = $R.Reason; error = 'You are signed out.' }
            return $true
        }
        Send-WebJson -Response $Response -StatusCode 200 -Object (Get-MapperSessionInfo -Session $S)
        return $true
    }
    if (-not $S) {
        Send-WebJson -Response $Response -StatusCode 401 -Object @{ error = 'You are signed out. Sign in again.'; reason = 'signed-out' }
        return $true
    }
    $Ip = $S.ClientIp
    $P = $null
    # Sign-out carries no body: it must work from any form or beacon, so only the other POSTs need JSON.
    if ($Method -eq 'POST' -and $Path -ne '/api/logout') {
        if (-not (Test-MapperJsonRequest -Request $Request)) {
            Send-WebJson -Response $Response -StatusCode 415 -Object @{ error = 'Send the request as JSON (Content-Type: application/json).' }
            return $true
        }
        $P = ConvertFrom-MapperJsonBody (Read-WebRequestBody -Request $Request)
        if (-not $P) { Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = 'The request was not a JSON object. Reload the viewer and try again.' }; return $true }
    }
    switch ($Path) {
        '/api/logout' {
            $null = Remove-MapperSession -TokenHash $S.TokenHash -Reason 'signed out'
            Write-MapperAudit -Event 'signout' -User $S.Username -Ip $Ip -Detail @{ session = $S.Id }
            $Response.Headers.Add('Set-Cookie', (Get-MapperCookieHeader -Name (Get-MapperSessionCookieName) -Value '' -MaxAgeSeconds 0))
            Send-WebJson -Response $Response -StatusCode 200 -Object @{ ok = $true }
        }
        '/api/account/password' {
            $R = Set-MapperOwnPassword -Session $S -Current ([string](Get-MapperJsonField $P 'current')) -New ([string](Get-MapperJsonField $P 'new'))
            if (-not $R.Ok) {
                Write-MapperAudit -Event 'account.password.change-refused' -User $S.Username -Ip $Ip -Detail @{ reason = $R.Error }
                if ($R.RetryAfter) { $Response.Headers['Retry-After'] = [string]$R.RetryAfter }
                Send-WebJson -Response $Response -StatusCode $R.Status -Object @{ error = $R.Error }
                return $true
            }
            Write-MapperAudit -Event 'account.password.changed' -User $S.Username -Ip $Ip -Detail @{ otherSessionsClosed = $R.OtherSessionsClosed; iseKept = $R.IseKept }
            $Response.Headers.Add('Set-Cookie', (Get-MapperSessionCookieHeader -Token $R.Token))
            Send-WebJson -Response $Response -StatusCode 200 -Object @{ ok = $true; otherSessionsClosed = $R.OtherSessionsClosed; iseLost = $R.IseLost; session = (Get-MapperSessionInfo -Session $S) }
        }
        '/api/account/ise' {
            if (-not ($S.IseKey -is [byte[]])) { Send-WebJson -Response $Response -StatusCode 409 -Object @{ error = 'This session cannot store an ISE login. Sign out and sign in again with your password.' }; return $true }
            $U = [string](Get-MapperJsonField $P 'username')
            $X = [string](Get-MapperJsonField $P 'password')
            try { Set-MapperAccountIse -Username $S.Username -Key $S.IseKey -IseUsername $U -IsePassword $X } catch {
                Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = $_.Exception.Message }
                return $true
            } finally { $X = $null }
            Write-MapperAudit -Event 'account.ise.set' -User $S.Username -Ip $Ip -Detail @{ iseUsername = $U }
            Send-WebJson -Response $Response -StatusCode 200 -Object @{ ok = $true; session = (Get-MapperSessionInfo -Session $S) }
        }
        '/api/account/ise/clear' {
            Clear-MapperAccountIse -Username $S.Username
            Write-MapperAudit -Event 'account.ise.cleared' -User $S.Username -Ip $Ip
            Send-WebJson -Response $Response -StatusCode 200 -Object @{ ok = $true; session = (Get-MapperSessionInfo -Session $S) }
        }
        '/api/account/ise/test' {
            $TargetIp = [string](Get-MapperJsonField $P 'ip')
            if ($TargetIp -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\z') { Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Choose a switch (its management IPv4 address) to test the login on." }; return $true }
            $Scopes = @($script:MapperShared.AllowedScopes)
            if ($Scopes.Count -eq 0 -or -not (Test-IpInAllowedScopes -IP $TargetIp -AllowedScopes $Scopes)) {
                Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "$TargetIp is outside the Allowed Scopes, so the mapper will not connect to it." }
                return $true
            }
            $Cred = $null
            $U = [string](Get-MapperJsonField $P 'username')
            $X = [string](Get-MapperJsonField $P 'password')
            if ($U -and $X) {
                if ($U -notmatch $script:MapperIseUserPattern) { Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = 'The ISE username starts with a letter or digit and has only letters, digits, ".", "_" or "-".' }; return $true }
                $Cred = [PSCustomObject]@{ Username = $U; Password = $X }
            } else {
                try { $Cred = Get-MapperSessionIseCredential -Session $S } catch { Send-WebJson -Response $Response -StatusCode 409 -Object @{ error = $_.Exception.Message }; return $true }
                if (-not $Cred) { Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = 'Set your ISE login first, or type it here to test it before saving.' }; return $true }
            }
            $T = Test-MapperIseLogin -IP $TargetIp -Username $Cred.Username -Password $Cred.Password
            $Cred = $null; $X = $null
            Write-MapperAudit -Event 'account.ise.tested' -User $S.Username -Ip $Ip -Target $TargetIp -Detail @{ ok = $(if ($T.Ok) { 'yes' } else { 'no' }) }
            Send-WebJson -Response $Response -StatusCode 200 -Object @{ ok = [bool]$T.Ok; message = [string]$T.Message }
        }
        default {
            # /api/admin/*
            $A = Get-MapperAccount -Username $S.Username
            if (-not $A -or -not $A.admin) {
                Write-MapperAudit -Event 'admin.refused' -User $S.Username -Ip $Ip -Target $Path
                Send-WebJson -Response $Response -StatusCode 403 -Object @{ error = 'Only a mapper admin can do this.'; reason = 'not-admin' }
                return $true
            }
            Invoke-MapperAdminRoute -Path $Path -Method $Method -Parsed $P -Session $S -Response $Response
        }
    }
    return $true
}

function Invoke-MapperAdminRoute {
    param([string]$Path, [string]$Method, $Parsed, $Session, $Response)
    $Ip = $Session.ClientIp
    $Actor = $Session.Username
    if ($Path -eq '/api/admin/users' -and $Method -eq 'GET') {
        $List = Invoke-MapperAccountsLocked { param($Store) @($Store.accounts) }
        $Out = @(foreach ($A in $List) { ConvertTo-MapperPublicAccount $A })
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ users = $Out; you = $Actor; passwordMinLength = $script:MapperPasswordMinLength }
        return
    }
    if ($Path -eq '/api/admin/users') {
        $U = ([string](Get-MapperJsonField $Parsed 'username')).Trim()
        $Dn = ([string](Get-MapperJsonField $Parsed 'displayName')).Trim()
        $Adm = [bool](Get-MapperJsonField $Parsed 'admin')
        try { $R = New-MapperAccount -Username $U -DisplayName $Dn -Admin:$Adm -Actor $Actor } catch {
            Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = $_.Exception.Message }
            return
        }
        Write-MapperAudit -Event 'account.created' -User $Actor -Ip $Ip -Target $U -Detail @{ admin = $(if ($Adm) { 'yes' } else { 'no' }) }
        Send-WebJson -Response $Response -StatusCode 201 -Object @{ ok = $true; user = (ConvertTo-MapperPublicAccount $R.Account); temporaryPassword = $R.TempPassword }
        return
    }
    if ($Path -eq '/api/admin/users/action') {
        $U = [string](Get-MapperJsonField $Parsed 'username')
        $Act = [string](Get-MapperJsonField $Parsed 'action')
        $R = Invoke-MapperAccountAction -Username $U -Action $Act -Actor $Actor -Confirm ([string](Get-MapperJsonField $Parsed 'confirm'))
        if (-not $R.Ok) {
            Send-WebJson -Response $Response -StatusCode $R.Status -Object @{ error = $R.Error }
            return
        }
        Write-MapperAudit -Event "account.$Act" -User $Actor -Ip $Ip -Target $U
        $Body = @{ ok = $true; action = $Act; username = $U }
        if ($R.TempPassword) { $Body.temporaryPassword = $R.TempPassword }
        Send-WebJson -Response $Response -StatusCode 200 -Object $Body
        return
    }
    if ($Path -eq '/api/admin/sessions') {
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ sessions = @(Get-MapperSessionList); you = $Session.Id }
        return
    }
    if ($Path -eq '/api/admin/sessions/signout') {
        $Id = [string](Get-MapperJsonField $Parsed 'id')
        $Target = $null
        foreach ($X in $script:MapperShared.Sessions.Values) { if ($X.Id -ceq $Id) { $Target = $X } }
        if (-not $Target) { Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = 'That session is already closed.' }; return }
        $null = Remove-MapperSession -TokenHash $Target.TokenHash -Reason "signed out by admin $Actor"
        Write-MapperAudit -Event 'session.signed-out-by-admin' -User $Actor -Ip $Ip -Target $Target.Username -Detail @{ session = $Id }
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ ok = $true }
        return
    }
    if ($Path -eq '/api/admin/displays' -or $Path -eq '/api/admin/displays/action') {
        Invoke-MapperDisplayAdminRoute -Path $Path -Method $Method -Parsed $Parsed -Session $Session -Response $Response
        return
    }
    if ($Path -eq '/api/admin/security' -and $Method -eq 'GET') {
        Send-WebJson -Response $Response -StatusCode 200 -Object (Get-MapperSecurityView)
        return
    }
    if ($Path -eq '/api/admin/security') {
        $I = Get-MapperJsonField $Parsed 'idleMinutes'
        $Ab = Get-MapperJsonField $Parsed 'absoluteHours'
        $Ii = 0; $Aa = 0
        if (-not [int]::TryParse([string]$I, [ref]$Ii) -or $Ii -lt $script:MapperSessionIdleRange[0] -or $Ii -gt $script:MapperSessionIdleRange[1]) {
            Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Idle timeout: a whole number of minutes from $($script:MapperSessionIdleRange[0]) to $($script:MapperSessionIdleRange[1])." }
            return
        }
        if (-not [int]::TryParse([string]$Ab, [ref]$Aa) -or $Aa -lt $script:MapperSessionAbsoluteRange[0] -or $Aa -gt $script:MapperSessionAbsoluteRange[1]) {
            Send-WebJson -Response $Response -StatusCode 400 -Object @{ error = "Longest session: a whole number of hours from $($script:MapperSessionAbsoluteRange[0]) to $($script:MapperSessionAbsoluteRange[1])." }
            return
        }
        Invoke-MapperAccountsLocked { param($Store) $Store.security.idleMinutes = $Ii; $Store.security.absoluteHours = $Aa; Save-MapperAccounts } | Out-Null
        Write-MapperAudit -Event 'settings.security.saved' -User $Actor -Ip $Ip -Detail @{ idleMinutes = $Ii; absoluteHours = $Aa }
        Send-WebJson -Response $Response -StatusCode 200 -Object (Get-MapperSecurityView)
        return
    }
    Send-WebJson -Response $Response -StatusCode 404 -Object @{ error = "There is no API route for $Method $Path." }
}

function Get-MapperSecurityView {
    $Sec = Get-MapperSecuritySettings
    $R = $script:MapperShared.RemoteInfo
    return [ordered]@{
        idleMinutes = $Sec.IdleMinutes; absoluteHours = $Sec.AbsoluteHours
        idleRange = $script:MapperSessionIdleRange; absoluteRange = $script:MapperSessionAbsoluteRange
        remote = [bool]$script:MapperShared.Remote
        remoteInfo = $R
        lockout = [ordered]@{ userMaxFailures = $script:MapperLoginUserMaxFailures; ipMaxFailures = $script:MapperLoginIpMaxFailures; baseSeconds = $script:MapperLoginLockoutBaseSeconds; maxSeconds = $script:MapperLoginLockoutMaxSeconds; globalMaxFailuresPerMinute = $script:MapperLoginGlobalMaxFailures }
        limits = [ordered]@{ sessionsPerUser = $script:MapperMaxSessionsPerUser; sessionsTotal = $script:MapperMaxSessionsTotal; requestsPerSession = $script:MapperShared.MaxRequestsPerSession; workers = $script:MapperShared.WorkerCount }
    }
}

# ------------------------------------------------------------------------------------------------
# Wall displays: a NOC screen that stays signed in for weeks without anyone's password on it.
#
# An admin creates a display (Settings > Users > Wall displays) and gets a one-time pairing link,
# good for $MapperDisplayPairMinutes minutes. Opening it on the wall screen's browser swaps it for a
# long-lived, HttpOnly, SameSite=Strict display cookie (Secure and __Host- under -Remote) and opens
# the viewer in wall mode. Only the cookie's SHA-256 is stored, in Accounts.json, so a display
# survives a server restart. A display session is read-only: GET/HEAD of the viewer and of the few
# read routes wall mode polls (Test-MapperDisplayRequestAllowed), and /api/config without the saved
# switch login. It cannot crawl, ping, open a terminal, save settings or reach /api/admin. It has no
# idle limit, only the expiry the admin set (default $MapperDisplayDefaultDays days, at most
# $MapperDisplayMaxDays), and revoking it (or making a new pairing link) ends it at once.
# ------------------------------------------------------------------------------------------------
function ConvertTo-MapperDisplayRecord {
    param($D)
    $Get = { param($O, $N) if ($O -is [System.Collections.IDictionary]) { return $O[$N] } $P = $O.PSObject.Properties[$N]; if ($P) { return $P.Value } return $null }
    $Hex = { param($V) $T = [string]$V; if ($T -match '^[0-9a-f]{64}\z') { return $T } return $null }
    return [ordered]@{
        id = [string](& $Get $D 'id'); name = [string](& $Get $D 'name')
        tokenHash = (& $Hex (& $Get $D 'tokenHash')); pairingHash = (& $Hex (& $Get $D 'pairingHash'))
        pairingExpires = (ConvertTo-MapperStoreTime (& $Get $D 'pairingExpires'))
        created = (ConvertTo-MapperStoreTime (& $Get $D 'created')); createdBy = [string](& $Get $D 'createdBy')
        expires = (ConvertTo-MapperStoreTime (& $Get $D 'expires'))
        lastUsed = (ConvertTo-MapperStoreTime (& $Get $D 'lastUsed')); lastIp = [string](& $Get $D 'lastIp')
    }
}

function Get-MapperDisplayStoreList {
    param($Store)
    if ($null -eq $Store.displays) { $Store.displays = [System.Collections.ArrayList]::new() }
    return $Store.displays
}

function ConvertTo-MapperPublicDisplay {
    param($D)
    $Now = [DateTime]::UtcNow
    $PairBy = ConvertFrom-MapperStoreTime $D.pairingExpires
    $Exp = ConvertFrom-MapperStoreTime $D.expires
    return [ordered]@{
        id = $D.id; name = $D.name; created = $D.created; createdBy = $D.createdBy; expires = $D.expires
        expired = [bool]($Exp -and $Now -ge $Exp)
        paired = [bool]$D.tokenHash
        pairingPending = [bool]($D.pairingHash -and $PairBy -and $Now -lt $PairBy)
        pairingExpires = $(if ($D.pairingHash) { $D.pairingExpires } else { $null })
        lastUsed = $D.lastUsed; lastIp = $D.lastIp
        connected = [bool](@(foreach ($S in @($script:MapperShared.Sessions.Values)) { if ($S.DisplayId -ceq $D.id) { $S } }).Count)
    }
}

function Get-MapperDisplayCookieName { return (Get-MapperCookieBaseName 'display') }

# The read-only allowlist of a display session: the viewer's own files and the routes wall mode reads.
function Test-MapperDisplayRequestAllowed {
    param([string]$Path, [string]$Method)
    if ($Method -ne 'GET' -and $Method -ne 'HEAD') { return $false }
    $IsApi = ($Path -eq '/api' -or $Path.StartsWith('/api/', [StringComparison]::OrdinalIgnoreCase))
    if (-not $IsApi) { return $true }
    $Allowed = @('/api/session', '/api/snapshots', '/api/snapshot', '/api/config', '/api/schedule', '/api/scan-network/status', '/api/changes', '/api/changes/latest-stamp', '/api/changes/batch', '/api/basemap', '/api/basemap/status')
    if ($Allowed -ccontains $Path) { return $true }
    # The basemap's label fonts and icons (lib\Basemap.ps1 validates the font and range).
    if ($Path -cmatch '^/api/basemap/(glyphs/[A-Za-z%0-9 ,]{1,120}/[0-9]{1,5}-[0-9]{1,5}\.pbf|sprite(@2x)?\.(json|png))\z') { return $true }
    # One change report by name (lib\WebChanges.ps1 validates the name).
    return ($Path -cmatch '^/api/changes/ChangeReport_[A-Za-z0-9._-]+\.json\z')
}

# Ends every session of display -Id (revoked, re-paired, or removed).
function Remove-MapperDisplaySessions {
    param([string]$Id, [string]$Reason = 'wall display revoked')
    $N = 0
    foreach ($S in @($script:MapperShared.Sessions.Values)) {
        if ($S.DisplayId -and $S.DisplayId -ceq $Id) { if (Remove-MapperSession -TokenHash $S.TokenHash -Reason $Reason) { $N++ } }
    }
    return $N
}

# Creates a display; returns @{ Ok; Display; PairingToken } or @{ Ok = $false; Status; Error }.
function New-MapperDisplay {
    param([string]$Name, $Days, [string]$Actor)
    $Name = ([string]$Name).Trim()
    if ($Name -notmatch $script:MapperDisplayNamePattern) {
        return @{ Ok = $false; Status = 400; Error = 'Name the display (1 to 40 letters, digits, spaces, ".", "_" or "-"), for example "NOC wall 1".' }
    }
    $D = 0
    if ($null -eq $Days -or [string]$Days -eq '') { $D = $script:MapperDisplayDefaultDays }
    elseif (-not [int]::TryParse([string]$Days, [ref]$D) -or $D -lt 1 -or $D -gt $script:MapperDisplayMaxDays) {
        return @{ Ok = $false; Status = 400; Error = "Valid for: a whole number of days from 1 to $($script:MapperDisplayMaxDays)." }
    }
    $Pair = New-MapperApiToken
    $R = Invoke-MapperAccountsLocked {
        param($Store)
        $null = Get-MapperDisplayStoreList $Store; $List = $Store.displays
        if ($List.Count -ge $script:MapperMaxDisplays) { return @{ Ok = $false; Status = 409; Error = "There are already $($script:MapperMaxDisplays) wall displays. Remove one first." } }
        foreach ($X in $List) { if ([string]$X.name -ieq $Name) { return @{ Ok = $false; Status = 409; Error = "There is already a wall display called '$Name'." } } }
        $Now = [DateTime]::UtcNow
        $Rec = [ordered]@{
            id = (ConvertTo-MapperHex (Get-MapperRandomBytes 8)); name = $Name; tokenHash = $null
            pairingHash = (Get-MapperSha256Hex $Pair); pairingExpires = (ConvertTo-MapperStoreTime $Now.AddMinutes($script:MapperDisplayPairMinutes))
            created = (ConvertTo-MapperStoreTime $Now); createdBy = $Actor; expires = (ConvertTo-MapperStoreTime $Now.AddDays($D))
            lastUsed = $null; lastIp = ''
        }
        [void]$List.Add($Rec)
        Save-MapperAccounts
        return @{ Ok = $true; Display = (ConvertTo-MapperPublicDisplay $Rec) }
    }
    if ($R.Ok) { $R.PairingToken = $Pair }
    return $R
}

# 'pair' (a new one-time link; the screen paired before is signed out) or 'remove'.
function Invoke-MapperDisplayAction {
    param([string]$Id, [string]$Action, [string]$Actor)
    if ($Action -cne 'pair' -and $Action -cne 'remove') { return @{ Ok = $false; Status = 400; Error = "Unknown wall display action '$Action' (pair or remove)." } }
    $Pair = $null
    if ($Action -eq 'pair') { $Pair = New-MapperApiToken }
    $R = Invoke-MapperAccountsLocked {
        param($Store)
        $null = Get-MapperDisplayStoreList $Store; $List = $Store.displays
        $Rec = $null
        foreach ($X in $List) { if ([string]$X.id -ceq $Id) { $Rec = $X } }
        if (-not $Rec) { return @{ Ok = $false; Status = 404; Error = 'That wall display is already gone.' } }
        if ($Action -eq 'remove') {
            $List.Remove($Rec)
        } else {
            $Now = [DateTime]::UtcNow
            $Rec.tokenHash = $null
            $Rec.pairingHash = Get-MapperSha256Hex $Pair
            $Rec.pairingExpires = ConvertTo-MapperStoreTime $Now.AddMinutes($script:MapperDisplayPairMinutes)
        }
        Save-MapperAccounts
        return @{ Ok = $true; Name = [string]$Rec.name; Display = $(if ($Action -eq 'pair') { ConvertTo-MapperPublicDisplay $Rec } else { $null }) }
    }
    if ($R.Ok) {
        $R.Closed = Remove-MapperDisplaySessions -Id $Id -Reason "wall display $(if ($Action -eq 'remove') { 'removed' } else { 're-paired' }) by $Actor"
        if ($Pair) { $R.PairingToken = $Pair }
    }
    return $R
}

# GET of the viewer with ?psnm_display=<one-time token>: pairs this browser as the display and opens
# wall mode. Any address may pair (the screen is usually remote); the token is single-use and short-
# lived. Returns $true when handled.
function Invoke-MapperDisplayPairRedirect {
    param($Request, $Response)
    if ($Request.HttpMethod -ne 'GET') { return $false }
    $Presented = Get-QueryParam -Query $Request.Url.Query -Name 'psnm_display'
    if ($null -eq $Presented) { return $false }
    $Path = [string]$Request.Url.AbsolutePath
    if ($Path.StartsWith('/api/', [StringComparison]::OrdinalIgnoreCase)) { return $false }
    $Ip = Get-MapperClientIp -Request $Request
    $Response.Headers['Cache-Control'] = 'no-store, max-age=0'
    $Response.Headers['Referrer-Policy'] = 'no-referrer'
    $Token = $null
    $Rec = $null
    if ($Presented -match '^[0-9a-f]{64}\z') {
        $Hash = Get-MapperSha256Hex $Presented
        $Token = New-MapperApiToken
        $Rec = Invoke-MapperAccountsLocked {
            param($Store)
            $Now = [DateTime]::UtcNow
            foreach ($X in @(Get-MapperDisplayStoreList $Store)) {
                if (-not $X.pairingHash -or -not (Test-MapperTokenEqual -Presented $Hash -Expected $X.pairingHash)) { continue }
                $By = ConvertFrom-MapperStoreTime $X.pairingExpires
                $Exp = ConvertFrom-MapperStoreTime $X.expires
                if (-not $By -or $Now -ge $By -or -not $Exp -or $Now -ge $Exp) { return $null }
                $X.pairingHash = $null
                $X.pairingExpires = $null
                $X.tokenHash = Get-MapperSha256Hex $Token
                $X.lastUsed = ConvertTo-MapperStoreTime $Now
                $X.lastIp = $Ip
                Save-MapperAccounts
                return (ConvertTo-MapperDisplayRecord $X)
            }
            return $null
        }
    }
    if (-not $Rec) {
        Write-MapperAudit -Event 'display.pair-refused' -Ip $Ip -Detail @{ reason = 'unknown, used or expired pairing link' }
        Send-MapperLoginPage -Response $Response -StatusCode 403 -Message 'That wall display link has already been used or has expired. Ask a mapper admin for a new one (Settings > Users > Wall displays).' -Loopback (Test-MapperLoopbackRequest -Request $Request)
        return $true
    }
    $null = Remove-MapperDisplaySessions -Id $Rec.id -Reason 'wall display paired again'
    $Seconds = [int][math]::Max(60, ((ConvertFrom-MapperStoreTime $Rec.expires) - [DateTime]::UtcNow).TotalSeconds)
    Write-MapperAudit -Event 'display.paired' -User ('display:' + $Rec.name) -Ip $Ip -Detail @{ display = $Rec.id; expires = $Rec.expires }
    $Response.Headers.Add('Set-Cookie', (Get-MapperCookieHeader -Name (Get-MapperDisplayCookieName) -Value $Token -MaxAgeSeconds $Seconds))
    # A user session in the same browser would win over the display: the wall screen is the display.
    $Response.Headers.Add('Set-Cookie', (Get-MapperCookieHeader -Name (Get-MapperSessionCookieName) -Value '' -MaxAgeSeconds 0))
    $Response.Headers['Location'] = '/?wall=1'
    Send-WebResponse -Response $Response -StatusCode 302 -Bytes ([System.Text.Encoding]::UTF8.GetBytes('Redirecting'))
    return $true
}

# The display session for a request that has no user session, or $null.
function Resolve-MapperDisplaySession {
    param($Request)
    $Token = Get-MapperRequestCookie -Request $Request -Name (Get-MapperDisplayCookieName)
    if (-not $Token -or $Token -notmatch '^[0-9a-f]{64}\z') { return $null }
    $Hash = Get-MapperSha256Hex $Token
    $Key = 'display-' + $Hash
    $Sessions = $script:MapperShared.Sessions
    $S = $null
    if ($Sessions.TryGetValue($Key, [ref]$S) -and $null -ne $S) {
        if (Get-MapperSessionExpiry -Session $S) { $null = Remove-MapperSession -TokenHash $Key -Reason 'wall display expired'; return $null }
        $S.LastSeen = [DateTime]::UtcNow
        return $S
    }
    $Ip = Get-MapperClientIp -Request $Request
    $Rec = Invoke-MapperAccountsLocked {
        param($Store)
        $Now = [DateTime]::UtcNow
        foreach ($X in @(Get-MapperDisplayStoreList $Store)) {
            if (-not $X.tokenHash -or -not (Test-MapperTokenEqual -Presented $Hash -Expected $X.tokenHash)) { continue }
            $Exp = ConvertFrom-MapperStoreTime $X.expires
            if (-not $Exp -or $Now -ge $Exp) { return $null }
            $X.lastUsed = ConvertTo-MapperStoreTime $Now
            $X.lastIp = $Ip
            try { Save-MapperAccounts } catch { Write-MapperDebugLog "ACCOUNTS SAVE FAILED after wall display $($X.name) connected: $_" }
            return (ConvertTo-MapperDisplayRecord $X)
        }
        return $null
    }
    if (-not $Rec) { return $null }
    Clear-MapperExpiredSessions
    if ($Sessions.Count -ge $script:MapperMaxSessionsTotal) { return $null }
    $Now = [DateTime]::UtcNow
    $S = [hashtable]::Synchronized(@{
        Id = (ConvertTo-MapperHex (Get-MapperRandomBytes 8)); TokenHash = $Key; Username = ('display:' + $Rec.name); DisplayName = $Rec.name
        Created = $Now; LastSeen = $Now; ClientIp = $Ip; UserAgent = (Get-MapperRequestUserAgent $Request); IseKey = $null; Via = 'display'
        MustChangePassword = $false; Active = 0; Kind = 'display'; DisplayId = $Rec.id; DisplayExpires = (ConvertFrom-MapperStoreTime $Rec.expires)
    })
    if (-not $Sessions.TryAdd($Key, $S)) { $Existing = $null; [void]$Sessions.TryGetValue($Key, [ref]$Existing); return $Existing }
    Write-MapperAudit -Event 'display.connected' -User $S.Username -Ip $Ip -Detail @{ display = $Rec.id; session = $S.Id }
    return $S
}

# GET/POST /api/admin/displays and POST /api/admin/displays/action (the caller checked admin).
function Invoke-MapperDisplayAdminRoute {
    param([string]$Path, [string]$Method, $Parsed, $Session, $Response)
    $Actor = $Session.Username
    $Ip = $Session.ClientIp
    if ($Path -eq '/api/admin/displays' -and $Method -eq 'GET') {
        $List = Invoke-MapperAccountsLocked { param($Store) @(Get-MapperDisplayStoreList $Store | ForEach-Object { ConvertTo-MapperDisplayRecord $_ }) }
        Send-WebJson -Response $Response -StatusCode 200 -Object @{ displays = @(foreach ($D in $List) { ConvertTo-MapperPublicDisplay $D }); defaultDays = $script:MapperDisplayDefaultDays; maxDays = $script:MapperDisplayMaxDays; pairMinutes = $script:MapperDisplayPairMinutes }
        return
    }
    if ($Path -eq '/api/admin/displays') {
        $R = New-MapperDisplay -Name ([string](Get-MapperJsonField $Parsed 'name')) -Days (Get-MapperJsonField $Parsed 'days') -Actor $Actor
        if (-not $R.Ok) { Send-WebJson -Response $Response -StatusCode $R.Status -Object @{ error = $R.Error }; return }
        Write-MapperAudit -Event 'display.created' -User $Actor -Ip $Ip -Target $R.Display.name -Detail @{ display = $R.Display.id; expires = $R.Display.expires }
        Send-WebJson -Response $Response -StatusCode 201 -Object @{ ok = $true; display = $R.Display; pairingPath = ('/?psnm_display=' + $R.PairingToken); pairMinutes = $script:MapperDisplayPairMinutes }
        return
    }
    $Id = [string](Get-MapperJsonField $Parsed 'id')
    $Act = [string](Get-MapperJsonField $Parsed 'action')
    $R = Invoke-MapperDisplayAction -Id $Id -Action $Act -Actor $Actor
    if (-not $R.Ok) { Send-WebJson -Response $Response -StatusCode $R.Status -Object @{ error = $R.Error }; return }
    Write-MapperAudit -Event $(if ($Act -eq 'remove') { 'display.revoked' } else { 'display.re-paired' }) -User $Actor -Ip $Ip -Target $R.Name -Detail @{ display = $Id; sessionsClosed = $R.Closed }
    $Body = @{ ok = $true; action = $Act; id = $Id; sessionsClosed = $R.Closed }
    if ($R.PairingToken) { $Body.pairingPath = '/?psnm_display=' + $R.PairingToken; $Body.display = $R.Display; $Body.pairMinutes = $script:MapperDisplayPairMinutes }
    Send-WebJson -Response $Response -StatusCode 200 -Object $Body
}

# ------------------------------------------------------------------------------------------------
# Console: 'users' and 'user add|disable|enable|reset|unlock <name>' (lib\AgentExport.ps1 parses the
# line). Temporary passwords are printed once and never logged.
# ------------------------------------------------------------------------------------------------
function Invoke-MapperUserConsoleCommand {
    param([string]$Command, [hashtable]$Parameters)
    $Out = @{ Ok = $false; Error = $null; TempPassword = $null; Users = $null }
    if ($Command -eq 'users') {
        $List = Invoke-MapperAccountsLocked { param($Store) @($Store.accounts) }
        if ($List.Count -eq 0) { Write-Host 'No accounts yet. Add one with: user add <name> -Admin' -ForegroundColor Yellow }
        else {
            Write-Host "$($List.Count) account(s):" -ForegroundColor Cyan
            foreach ($A in $List) {
                $Flags = @()
                if ($A.admin) { $Flags += 'admin' }
                if ($A.disabled) { $Flags += 'TURNED OFF' }
                if ($A.mustChangePassword) { $Flags += 'must change password' }
                if ($A.ise) { $Flags += "ISE login $($A.ise.username)" }
                $L = Get-MapperLoginLockState -Username $A.username
                if ($L.Seconds -gt 0) { $Flags += "locked $($L.Seconds) s" }
                $Last = 'never signed in'
                if ($A.lastSignIn) { $Last = "last sign-in $($A.lastSignIn) from $($A.lastSignInIp)" }
                $N = @(Get-MapperSessionList | Where-Object { $_.username -ieq $A.username }).Count
                Write-Host ("  {0,-20} {1,-24} {2}; {3} session(s){4}" -f $A.username, $A.displayName, $Last, $N, $(if ($Flags.Count) { '; ' + ($Flags -join ', ') } else { '' }))
            }
        }
        $Out.Users = @($List | ForEach-Object { $_.username })
        $Out.Ok = $true
        return $Out
    }
    $Action = [string]$Parameters['Action']
    $Name = [string]$Parameters['Name']
    if (-not $Action) { $Out.Error = 'Say what to do: user add <name> [-Admin] [-DisplayName ''Full Name''] | user disable <name> | user enable <name> | user reset <name> | user unlock <name>'; return $Out }
    if (-not $Name) { $Out.Error = "Say which account: user $Action <name>"; return $Out }
    if ($Action -eq 'add') {
        try {
            $R = New-MapperAccount -Username $Name -DisplayName ([string]$Parameters['DisplayName']) -Admin:([bool]$Parameters['Admin']) -Actor 'console'
        } catch { $Out.Error = $_.Exception.Message; return $Out }
        Write-MapperAudit -Event 'account.created' -User 'console' -Ip 'local' -Target $Name -Detail @{ admin = $(if ($Parameters['Admin']) { 'yes' } else { 'no' }) }
        Write-Host "Account '$Name' created$(if ($Parameters['Admin']) { ' (admin)' })." -ForegroundColor Green
        Write-Host "Temporary password (shown once - give it to them; they choose their own at first sign-in): $($R.TempPassword)" -ForegroundColor Yellow
        $Out.TempPassword = $R.TempPassword
        $Out.Ok = $true
        return $Out
    }
    $Map = @{ disable = 'disable'; enable = 'enable'; reset = 'reset'; unlock = 'unlock' }
    if (-not $Map.ContainsKey($Action)) { $Out.Error = "Unknown action '$Action'. Use add, disable, enable, reset or unlock."; return $Out }
    $R = Invoke-MapperAccountAction -Username $Name -Action $Map[$Action] -Actor 'console'
    if (-not $R.Ok) { $Out.Error = $R.Error; return $Out }
    Write-MapperAudit -Event "account.$Action" -User 'console' -Ip 'local' -Target $Name
    switch ($Action) {
        'disable' { Write-Host "Account '$Name' is turned off and its sessions were signed out." -ForegroundColor Green }
        'enable' { Write-Host "Account '$Name' is turned on again." -ForegroundColor Green }
        'unlock' { Write-Host "Failed sign-ins for '$Name' were forgotten; it can sign in again now." -ForegroundColor Green }
        'reset' {
            Write-Host "The password of '$Name' was reset, its sessions were signed out and its stored ISE login was cleared (it was encrypted with the old password)." -ForegroundColor Green
            Write-Host "Temporary password (shown once; they choose their own at next sign-in): $($R.TempPassword)" -ForegroundColor Yellow
            $Out.TempPassword = $R.TempPassword
        }
    }
    $Out.Ok = $true
    return $Out
}

# ------------------------------------------------------------------------------------------------
# Console set-up at startup (Start-NetworkMapper.ps1): the first admin, -AddAdmin, and the account
# the printed launch link signs in as. Passwords are read as SecureStrings and never echoed or logged.
# ------------------------------------------------------------------------------------------------
function Test-MapperConsoleCanPrompt {
    $CanPrompt = $false
    try { $CanPrompt = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not ([Environment]::GetCommandLineArgs() -match '^-NonI') } catch { $CanPrompt = $false }
    return $CanPrompt
}

function Read-MapperConsoleSecret {
    param([string]$Prompt)
    $S = Read-Host -Prompt $Prompt -AsSecureString
    return [System.Net.NetworkCredential]::new('', $S).Password
}

# Asks for a new password twice until it meets the policy. $null when the operator gives up (blank).
function Read-MapperNewPassword {
    param([string]$Username)
    while ($true) {
        $P1 = Read-MapperConsoleSecret "Password for '$Username' (at least $($script:MapperPasswordMinLength) characters; blank = cancel)"
        if ([string]::IsNullOrEmpty($P1)) { return $null }
        $Why = Test-MapperPasswordPolicy -Password $P1 -Username $Username
        if ($Why) { Write-Host $Why -ForegroundColor Red; continue }
        $P2 = Read-MapperConsoleSecret 'The same password again'
        if ($P1 -cne $P2) { Write-Host 'The two passwords differ. Try again.' -ForegroundColor Red; continue }
        return $P1
    }
}

# Creates an admin account at the console. Returns @{ Ok; Account; IseKey } (the key lets the launch
# link sign in as this account straight away).
function Invoke-MapperConsoleAdminSetup {
    param([string]$Username, [switch]$First)
    if ($First) {
        Write-Host ''
        Write-Host 'No mapper accounts exist yet. Create the first admin account now: everyone signs in to the viewer with their own account, and admins manage the others (Settings > Users, or the console commands users / user add).' -ForegroundColor Cyan
    }
    while (-not $Username) {
        $Suggest = ([System.Environment]::UserName -replace '[^A-Za-z0-9._-]', '')
        $U = Read-Host -Prompt "Username for the new admin$(if ($Suggest) { " [$Suggest]" })"
        if (-not $U) { $U = $Suggest }
        $Bad = Test-MapperAccountName $U
        if ($Bad) { Write-Host $Bad -ForegroundColor Red; continue }
        $Username = $U
    }
    $Bad = Test-MapperAccountName $Username
    if ($Bad) { return @{ Ok = $false; Error = $Bad } }
    if (Get-MapperAccount -Username $Username) { return @{ Ok = $false; Error = "There is already an account named '$Username'. Reset its password with: user reset $Username" } }
    $Display = Read-Host -Prompt "Display name for '$Username' (Enter = $Username)"
    $Pw = Read-MapperNewPassword -Username $Username
    if (-not $Pw) { return @{ Ok = $false; Error = 'No password given; no account was created.' } }
    try { $R = New-MapperAccount -Username $Username -DisplayName $Display -Password $Pw -Admin -Actor 'console' } catch { return @{ Ok = $false; Error = $_.Exception.Message } }
    Write-MapperAudit -Event 'account.created' -User 'console' -Ip 'local' -Target $Username -Detail @{ admin = 'yes'; first = $(if ($First) { 'yes' } else { 'no' }) }
    $Key = Get-MapperIseKey -Password $Pw -Account $R.Account
    $Pw = $null
    Write-Host "Admin account '$Username' created." -ForegroundColor Green
    return @{ Ok = $true; Account = $R.Account; IseKey = $Key }
}

# Asks which account the launch link signs in as (Enter skips: the link then opens the sign-in page).
function Read-MapperConsoleLaunchAccount {
    for ($Try = 1; $Try -le 3; $Try++) {
        $U = Read-Host -Prompt 'Sign the viewer link in as which mapper account? (Enter = sign in in the browser instead)'
        if (-not $U) { return $null }
        $Pw = Read-MapperConsoleSecret "Password for '$U'"
        $R = Test-MapperConsoleSignIn -Username $U -Password $Pw
        $Pw = $null
        if ($R.Ok) {
            Write-MapperAudit -Event 'signin.console' -User $R.Account.username -Ip 'local' -Detail @{ via = 'launch-link grant' }
            return $R
        }
        Write-MapperAudit -Event 'signin.console-failed' -User (ConvertTo-SafeLogField -Text $U -MaxLength 64) -Ip 'local'
        Write-Host $R.Error -ForegroundColor Red
    }
    return $null
}

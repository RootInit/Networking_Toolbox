# Shared SSH/askpass plumbing and credential loading, dot-sourced by Get-JunosNodeData.ps1 (batch)
# and Connect-Switch.ps1 (interactive). The ssh.exe invocation stays separate per script: batch
# redirects its stdio into the worker, interactive needs a directly attached console.

# Replaces a file's ACL with a single full-control ACE for the current user, dropping inherited
# access. Touches the ACL only, so it is reusable on files that already hold data. Best-effort:
# warns instead of throwing, so callers must treat hardening as possibly absent.
function Protect-JunosSensitiveFileAcl {
    param([Parameter(Mandatory=$true)][string]$Path)
    try {
        $CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $Acl = New-Object System.Security.AccessControl.FileSecurity
        $Acl.SetAccessRuleProtection($true, $false)
        $Rule = New-Object System.Security.AccessControl.FileSystemAccessRule($CurrentUser, [System.Security.AccessControl.FileSystemRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)
        $Acl.AddAccessRule($Rule)
        [System.IO.File]::SetAccessControl($Path, $Acl)
    } catch {
        Write-Warning "ACL hardening failed for file '$Path': $_"
    }
}

# Writes {Username, Password} to a short-lived %TEMP% file for handoff to Connect-Switch.ps1, which
# runs as a separate process. The reader must call Remove-JunosCredentialFile in a finally block.
function New-JunosCredentialFile {
    param([Parameter(Mandatory=$true)][string]$Username, [Parameter(Mandatory=$true)][string]$Password)
    $CredPath = Join-Path $env:TEMP "junos_cred_$($PID)_$([guid]::NewGuid().Guid.Substring(0,8)).json"
    $Json = @{ Username = $Username; Password = $Password } | ConvertTo-Json -Compress
    # OPEN QUESTION (unverifiable off Windows): whether a hardened ACL on an empty file survives the
    # later WriteAllText, or NTFS resets it to the parent's inherited default.
    try {
        # Create empty and harden the ACL BEFORE writing plaintext, so the content is never on disk
        # under %TEMP%'s default ACL. Only a guarantee when Protect-JunosSensitiveFileAcl succeeds.
        [System.IO.File]::WriteAllText($CredPath, "")
        Protect-JunosSensitiveFileAcl -Path $CredPath
        # WriteAllText, not Out-File -Encoding utf8: "utf8" means BOM on 5.1 but no-BOM on Core, and
        # the reader is always powershell.exe (5.1), whose Get-Content falls back to ANSI on a
        # BOM-less file and corrupts non-ASCII credentials. WriteAllText is UTF-8-no-BOM on both.
        [System.IO.File]::WriteAllText($CredPath, $Json)
    } catch {
        # The caller never receives a path, so it can't clean up after a partial write.
        if (Test-Path -LiteralPath $CredPath) {
            Remove-Item -LiteralPath $CredPath -Force -ErrorAction SilentlyContinue
        }
        throw
    }
    return $CredPath
}

function Remove-JunosCredentialFile {
    param([Parameter(Mandatory=$true)][string]$CredentialFile)
    Remove-Item -LiteralPath $CredentialFile -Force -ErrorAction SilentlyContinue
}

# The askpass .bat body: types its sibling password file, addressed relative to the .bat itself.
function Get-JunosAskPassBatchText {
    param([Parameter(Mandatory=$true)][string]$AskPassTextPath)
    $Leaf = [System.IO.Path]::GetFileName($AskPassTextPath)
    if ($Leaf -notmatch '^[A-Za-z0-9._-]+\z') { throw "Askpass file name is not plain ASCII: $Leaf" }
    return "@type `"%~dp0$Leaf`""
}

# Writes the plaintext-password askpass temp files SSH_ASKPASS needs. Caller must call
# Remove-JunosAskPass in a finally block - these hold the real switch password while they exist.
function New-JunosAskPass {
    param([Parameter(Mandatory=$true)][string]$Password)
    $AskPassPath = Join-Path $env:TEMP "ssh_askpass_$($PID)_$([guid]::NewGuid().Guid.Substring(0,8)).bat"
    $AskPassText = Join-Path $env:TEMP "ssh_pass_$($PID)_$([guid]::NewGuid().Guid.Substring(0,8)).txt"
    try {
        # Same create-empty-then-harden ordering as New-JunosCredentialFile above.
        [System.IO.File]::WriteAllText($AskPassText, "")
        Protect-JunosSensitiveFileAcl -Path $AskPassText
        [System.IO.File]::WriteAllText($AskPassText, $Password)
        [System.IO.File]::WriteAllText($AskPassPath, "")
        Protect-JunosSensitiveFileAcl -Path $AskPassPath
        # The .bat names its sibling through %~dp0 (cmd expands it from the script's own path), never
        # the absolute %TEMP% path: cmd reads a .bat in the OEM code page, so a non-ASCII profile name
        # (C:\Users\Jos<e-acute>\...) written into the file decoded to a wrong path, ssh got an empty
        # password and every device failed as AuthFailed. The leaf is ASCII (PID + hex GUID), and the
        # content is written as ASCII so no BOM or multi-byte sequence ever reaches cmd.
        [System.IO.File]::WriteAllText($AskPassPath, (Get-JunosAskPassBatchText -AskPassTextPath $AskPassText), [System.Text.Encoding]::ASCII)
    } catch {
        # The caller never receives a context object, so it can't clean up after a partial write.
        if (Test-Path -LiteralPath $AskPassText) {
            Remove-Item -LiteralPath $AskPassText -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $AskPassPath) {
            Remove-Item -LiteralPath $AskPassPath -Force -ErrorAction SilentlyContinue
        }
        throw
    }
    return [PSCustomObject]@{
        AskPassPath          = $AskPassPath
        AskPassText          = $AskPassText
        EnvironmentVariables = @{ DISPLAY = "dummy:0"; SSH_ASKPASS = $AskPassPath; SSH_ASKPASS_REQUIRE = "force" }
    }
}

function Remove-JunosAskPass {
    param([Parameter(Mandatory=$true)]$AskPassContext)
    Remove-Item -LiteralPath $AskPassContext.AskPassPath, $AskPassContext.AskPassText -Force -ErrorAction SilentlyContinue
}

# ------------------------------------------------------------------------------------------------
# Shared log append. Mapper_Debug.log and the crawl log have several writers at once - the web
# server's accept loop, the crawl orchestrator and its orphan reaper, and every worker process - and
# Out-File -Append takes an exclusive handle, so an unserialised writer silently lost its line (the
# worker alone used the mutex; the orchestrator's RETRY/TIMEOUT/CLEANUP lines were the casualties).
# Every writer goes through Add-JunosLogText, which serialises on one named mutex per log file.
# ------------------------------------------------------------------------------------------------

# The per-log-file mutex name. Hashed in-script (FNV-1a) rather than with a .NET provider: under the
# Windows FIPS policy, MD5 and every *Managed hash class throw from their constructor, and
# String.GetHashCode is per-process randomised on Core. 0xFFFFFFFFL, not 0xFFFFFFFF - PowerShell
# parses the latter as Int32 -1, making the mask a no-op. The path is made absolute and upper-cased
# first so every process spelling the same file differently still lands on the same mutex.
function Get-JunosLogMutexName {
    param([Parameter(Mandatory=$true)][string]$Path)
    $Key = $Path
    try { $Key = [System.IO.Path]::GetFullPath($Path) } catch {}
    $Key = $Key.ToUpperInvariant()
    $Hash = [long]2166136261
    foreach ($Byte in [System.Text.Encoding]::UTF8.GetBytes($Key)) {
        $Hash = $Hash -bxor $Byte
        $Hash = ($Hash * 16777619) -band 0xFFFFFFFFL
    }
    return "Global\JunosMapperLog_" + ('{0:x8}' -f $Hash)
}

# A log stamp in the invariant calendar: Get-Date -Format uses the current culture's, which is the
# Buddhist year 2569 on th-TH and a Hijri date on ar-SA.
function Get-JunosLogTimestamp {
    param([string]$Format = 'yyyy-MM-dd HH:mm:ss')
    return [DateTime]::Now.ToString($Format, [System.Globalization.CultureInfo]::InvariantCulture)
}

# Appends lines (already stamped and scrubbed by the caller) to a shared log file as UTF-8 without a
# BOM. -Overwrite starts the file over; -MaxBytes starts it over with -TruncateNotice once the file
# has grown past that size. Best-effort and silent: it never throws and never writes to the pipeline
# (the web server calls it from a finally while Ctrl+C is stopping the pipeline). The literal path is
# used as-is, so a folder named "[v2]" is not read as a wildcard.
function Add-JunosLogText {
    param(
        [Parameter(Mandatory=$true)][AllowEmptyString()][string]$Path,
        [AllowNull()][AllowEmptyCollection()][string[]]$Lines,
        [switch]$Overwrite,
        [long]$MaxBytes = 0,
        [string]$TruncateNotice,
        [int]$TimeoutMilliseconds = 5000
    )
    if ([string]::IsNullOrEmpty($Path) -or $null -eq $Lines -or $Lines.Count -eq 0) { return }
    $FullPath = $Path
    try {
        if (-not [System.IO.Path]::IsPathRooted($Path)) {
            $FullPath = Join-Path (Get-Location -PSProvider FileSystem).ProviderPath $Path
        }
    } catch {}
    $Mutex = $null
    $Acquired = $false
    try {
        try { $Mutex = New-Object System.Threading.Mutex($false, (Get-JunosLogMutexName -Path $FullPath)) } catch { $Mutex = $null }
        if ($Mutex) {
            # AbandonedMutexException still grants the mutex: its previous owner died mid-write.
            try { $Acquired = $Mutex.WaitOne($TimeoutMilliseconds) } catch [System.Threading.AbandonedMutexException] { $Acquired = $true } catch { $Acquired = $false }
        }
        # Written even on a mutex timeout: a line that might collide beats a line certainly dropped.
        $Mode = [System.IO.FileMode]::Append
        $Offset = [long]0
        $Notice = $null
        if ($Overwrite) {
            $Mode = [System.IO.FileMode]::Create
        } else {
            try {
                $Info = New-Object System.IO.FileInfo($FullPath)
                if ($Info.Exists) { $Offset = $Info.Length }
                if ($MaxBytes -gt 0 -and $Info.Exists -and $Info.Length -gt $MaxBytes) {
                    $Mode = [System.IO.FileMode]::Create
                    $Offset = 0
                    if ($TruncateNotice) { $Notice = $TruncateNotice }
                }
            } catch {}
        }
        # "Anonymize logs" (lib\LogPrivacy.ps1): the lines are anonymized before anything reaches the
        # file, and withheld when they cannot be. Under the log's mutex, so the post-check of a seed that
        # runs in the background (Invoke-MapperLogPrivacyTailSweep, which holds it too) never misses a line.
        if ([System.Environment]::GetEnvironmentVariable('PSNM_ANONYMIZE_LOGS_MAP')) {
            try {
                if (Get-Command -Name ConvertTo-MapperPrivateLogLines -ErrorAction SilentlyContinue) { $Lines = ConvertTo-MapperPrivateLogLines -Lines $Lines -Path $FullPath -Offset $Offset }
                else { $Lines = @("[$(Get-JunosLogTimestamp)] [$($Lines.Count) log line(s) withheld: Anonymize logs is on and lib\LogPrivacy.ps1 is not loaded]") }
            } catch { $Lines = @("[$(Get-JunosLogTimestamp)] [$($Lines.Count) log line(s) withheld: Anonymize logs is on and they could not be anonymized]") }
        }
        $AllLines = @($Lines)
        if ($Notice) { $AllLines = @($Notice) + $AllLines }
        $Text = ($AllLines -join [Environment]::NewLine) + [Environment]::NewLine
        $Bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text)
        # Retried briefly: an editor, a tail or antivirus can still hold the file for a moment.
        for ($Attempt = 1; $Attempt -le 5; $Attempt++) {
            $Stream = $null
            try {
                $Stream = New-Object System.IO.FileStream($FullPath, $Mode, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
                $Stream.Write($Bytes, 0, $Bytes.Length)
                break
            } catch {
                if ($Attempt -lt 5) { Start-Sleep -Milliseconds (25 * $Attempt) }
            } finally {
                if ($Stream) { try { $Stream.Dispose() } catch {} }
            }
        }
    } catch {
    } finally {
        if ($Acquired) { try { $Mutex.ReleaseMutex() } catch {} }
        if ($Mutex) { try { $Mutex.Dispose() } catch {} }
    }
}

# Waits for an interactive ssh.exe to exit, deleting the askpass pair once ssh can no longer need it:
# after -AskPassLifetimeSeconds (authentication is over long before - ConnectTimeout is 5 s and the
# password is asked at most NumberOfPasswordPrompts times in a row), or at exit if that comes first.
# A console window closed mid-session kills this process before any finally, so waiting for the
# session to end left the plaintext password in %TEMP% until the next run's 4-hour sweep.
function Wait-JunosProcessWithAskPassCleanup {
    param(
        [Parameter(Mandatory=$true)]$Process,
        [Parameter(Mandatory=$true)]$AskPassContext,
        [double]$AskPassLifetimeSeconds = 30,
        [int]$PollMilliseconds = 500
    )
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    $Removed = $false
    while (-not $Process.WaitForExit($PollMilliseconds)) {
        if (-not $Removed -and $Clock.Elapsed.TotalSeconds -ge $AskPassLifetimeSeconds) {
            Remove-JunosAskPass -AskPassContext $AskPassContext
            $Removed = $true
        }
    }
    if (-not $Removed) { Remove-JunosAskPass -AskPassContext $AskPassContext }
}

# Last line of defence for Mapper_Debug.log, the crawl log and crash text: removes the given secret
# values (switch password, web viewer password), the switch login name in its user@host form, and
# askpass/credential temp-file paths before a line is written. A secret shorter than 4 characters is
# not searched for - replacing it everywhere would shred ordinary text.
function Protect-JunosLogLine {
    param([AllowNull()][AllowEmptyString()][string]$Text, [string[]]$Secrets, [string]$Username)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $Out = $Text
    foreach ($Secret in @($Secrets | Sort-Object -Property Length -Descending)) {
        if ($Secret -and $Secret.Length -ge 4 -and $Out.Contains($Secret)) { $Out = $Out.Replace($Secret, '<REDACTED>') }
    }
    if ($Out.IndexOf('ssh_pass_') -ge 0 -or $Out.IndexOf('ssh_askpass_') -ge 0 -or $Out.IndexOf('junos_cred_') -ge 0) {
        $Out = [regex]::Replace($Out, '[^\s"''<>|]*(?:ssh_pass_|ssh_askpass_|junos_cred_)[\w-]+\.(?:txt|bat|json)', '<temp-credential-file>')
    }
    if ($Username -and $Out.IndexOf("$Username@") -ge 0) {
        $Out = [regex]::Replace($Out, '(?<![\w.-])' + [regex]::Escape($Username) + '@', '<junos-user>@')
    }
    return $Out
}

# Plaintext password files are normally removed in a `finally`, which a hard kill skips - so sweep
# at the start of each session. Age-gated so a concurrent session's in-use files survive.
function Clear-StaleJunosTempFiles {
    param([int]$MaxAgeHours = 4)
    $Cutoff = (Get-Date).AddHours(-$MaxAgeHours)
    $Patterns = @("junos_cred_*.json", "ssh_pass_*.txt", "ssh_askpass_*.bat")
    foreach ($Pattern in $Patterns) {
        try {
            Get-ChildItem -LiteralPath $env:TEMP -Filter $Pattern -File -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -lt $Cutoff } |
                Remove-Item -Force -ErrorAction SilentlyContinue
        } catch {}
    }
}

# Standard SSH options for Junos: short connect timeout, no host-key prompt/storage (internal,
# frequently reimaged switches), and password-only auth so SSH_ASKPASS is used.
function Get-JunosSshArgs {
    param(
        [Parameter(Mandatory=$true)][string]$Username,
        [Parameter(Mandatory=$true)][string]$TargetIP
    )
    # SECURITY: the single choke point every SSH-invoking caller funnels through, so both checks
    # close command injection even for values that never passed WebServer.ps1's save-time check.
    if ($Username -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,31}\z') {
        throw "Invalid Junos username: must start with a letter or digit and contain only letters, digits, '.', '_', or '-'"
    }
    # Octet-range regex, stricter than WebServer.ps1's shape check, so "10.1.2.999" is rejected.
    $Octet = '(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
    if ($TargetIP -notmatch "^$Octet\.$Octet\.$Octet\.$Octet\z") {
        throw "Invalid Junos target IP: must be a well-formed IPv4 address (four dot-separated octets, each 0-255)"
    }
    # ServerAliveInterval/CountMax let a dead session's ssh.exe terminate ITSELF - defense in depth,
    # since Get-JunosNodeData.ps1 cannot kill it if the PowerShell host itself dies.
    #
    # INVARIANT: this budget (15s x 10 = 150s) must stay LONGER than the worker's per-batch
    # WaitForExit (120s), or healthy sessions to slow-RE switches are torn down mid-batch.
    $BaseArgs = @("-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=10", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=NUL", "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no")
    return $BaseArgs + @("$Username@$TargetIP")
}

# Call right before Process.Start() of any process whose stdin is redirected (ssh.exe).
# .NET Framework (Windows PowerShell 5.1) builds Process.StandardInput with [Console]::InputEncoding
# and writes that encoding's preamble the moment the process starts. On a UTF-8 console (chcp 65001:
# Windows Terminal's UTF-8 setting, CI runners, a profile that sets it) that preamble is a BOM, so the
# switch received EF BB BF glued to the first line ("set cli screen-length 0" became an unknown
# command, and a closed-without-writing stdin still delivered a stray line). .NET Core strips the
# preamble itself. Here the same code page is swapped in WITHOUT a preamble: what the console reads
# and writes is unchanged, only the BOM goes. Process-wide and idempotent, so concurrent crawl
# workers calling it at once is harmless. Never throws (no console attached is fine).
function Repair-JunosStdinEncoding {
    try {
        $Enc = [Console]::InputEncoding
        if ($null -ne $Enc -and $Enc.CodePage -eq 65001 -and $Enc.GetPreamble().Length -gt 0) {
            [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
        }
    } catch {}
}

# What each ScanStatus means to the operator and what to do about it - one table, so the crawl's
# console lines and summary, a failed rescan's reason and the diag finding all say the same thing.
# The status names themselves are data (snapshots, the viewer, AgentContext.md) and never change;
# this only explains them. Returns @{ Status; Summary; NextStep } - Summary is a short clause ("the
# switch rejected the username/password"), NextStep one sentence. An unknown status gets a generic
# entry rather than $null, so a caller can always print something.
function Get-JunosScanStatusHelp {
    param([AllowNull()][AllowEmptyString()][string]$Status)
    $Table = @{
        'Ok'          = @('scanned successfully', '')
        'Partial'     = @('logged in, but the session ended before every command finished, so some data is missing',
                          'Rescan it. If it keeps happening, check the CLI idle timeout and login class for this account, and whether the routing engine is busy; RawDumps\Raw_<ip>.txt shows where the output stopped.')
        'AuthFailed'  = @('the switch answered SSH but rejected the username/password',
                          "Check the Juniper login in the viewer's Settings tab and that this account exists on the switch (local user or RADIUS/TACACS+).")
        'Refused'     = @('the switch (or a firewall in front of it) refused the SSH connection on port 22',
                          "Check that SSH is enabled on the switch ('set system services ssh') and that no firewall filter blocks this computer.")
        'NoRoute'     = @('this computer has no network route to that address',
                          "The switch may be fine: check this computer's routing or VPN (ping and tracert the address from here).")
        'DnsFailed'   = @('the name could not be resolved, so nothing was contacted',
                          'Use the management IP address instead, or fix DNS on this computer.')
        'Timeout'     = @('no answer in time; the switch may be down, filtered, or very slow',
                          'Ping it from this computer. If it answers, look for an ACL or firewall dropping SSH (port 22), or a busy routing engine.')
        'Error'       = @('the scan could not finish (no usable output, or an internal error)',
                          "Look up this device's IP in Mapper_Debug.log; RawDumps\Raw_<ip>.txt or RawErr_<ip>.txt holds what the switch and ssh sent.")
        'Aborted'     = @('not scanned - the crawl stopped before this device was finished',
                          'Fix the reason the crawl stopped, then scan again.')
    }
    $Key = [string]$Status
    if ($Key -and $Table.ContainsKey($Key)) {
        return @{ Status = $Key; Summary = $Table[$Key][0]; NextStep = $Table[$Key][1] }
    }
    $Shown = $(if ($Key) { $Key } else { '(none)' })
    return @{ Status = $Shown; Summary = 'scan status not recognised'; NextStep = "Look up this device's IP in Mapper_Debug.log." }
}

# "Anonymize logs" (lib\LogPrivacy.ps1). Every writer of the shared logs dot-sources this file, so the
# setting's functions come with it; the anonymizer engine itself (lib\LogAnonymizer.ps1 and what it
# loads) only when the setting is on in this process and it is not loaded yet. The guard stops the
# loop LogAnonymizer.ps1 -> AgentExport.ps1 -> JunosCliSession.ps1 -> this file.
. (Join-Path $PSScriptRoot 'LogPrivacy.ps1')
if ([System.Environment]::GetEnvironmentVariable('PSNM_ANONYMIZE_LOGS_MAP') -and -not $script:MapperLogAnonLoading -and
    -not (Get-Command -Name ConvertTo-AnonymizedText -CommandType Function -ErrorAction SilentlyContinue)) {
    $script:MapperLogAnonLoading = $true
    try { . (Join-Path $PSScriptRoot 'LogAnonymizer.ps1') } catch { Write-Warning "Anonymize logs is on but lib\LogAnonymizer.ps1 did not load ($_); log lines are withheld until it does." }
}

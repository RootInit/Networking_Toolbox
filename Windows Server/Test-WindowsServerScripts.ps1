<#
    Tests for Show-NpsMacAuth.ps1 and Register-MacDevice.ps1. Runs on Windows PowerShell 5.1 and
    pwsh 7 (Linux too): no AD, NPS or WinForms is needed.

        pwsh -NoProfile -File .\Test-WindowsServerScripts.ps1

    Functions are lifted out of the scripts through the parser, so neither GUI is started. The AD
    cmdlets are replaced by mocks that record what was called, and Get-WinEvent by one that serves
    synthetic NPS events. Exit code = number of failed checks.
#>

$ErrorActionPreference = 'Stop'

$script:Failed = 0
$script:Passed = 0

function Assert-True {
    param([bool]$Condition, [String]$Name)
    if ($Condition) { $script:Passed++; Write-Host "  PASS  $Name" }
    else { $script:Failed++; Write-Host "  FAIL  $Name" -ForegroundColor Red }
}

function Get-ScriptAst {
    param([String]$Path)
    $Tokens = $null; $ParseErrors = $null
    $Ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$Tokens, [ref]$ParseErrors)
    Assert-True ($ParseErrors.Count -eq 0) "$([IO.Path]::GetFileName($Path)) parses without errors"
    $Ast
}

function Get-FunctionText {
    param($Ast, [String[]]$Names)
    $Defs = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
        Where-Object { $Names -contains $_.Name })
    Assert-True ($Defs.Count -eq $Names.Count) "found functions: $($Names -join ', ')"
    ($Defs | ForEach-Object { $_.Extent.Text }) -join "`n"
}

$NpsPath = Join-Path $PSScriptRoot 'Show-NpsMacAuth.ps1'
$RegPath = Join-Path $PSScriptRoot 'Register-MacDevice.ps1'
$NpsAst = Get-ScriptAst $NpsPath
$RegAst = Get-ScriptAst $RegPath

# =================================================================================================
Write-Host 'Show-NpsMacAuth: 6272/6278 de-duplication'
. ([ScriptBlock]::Create((Get-FunctionText $NpsAst 'New-GrantDedup', 'Get-GrantDedupSlot', 'Resolve-HeldGrant', 'Step-GrantDedup', 'Complete-GrantDedup')))

# Feeds (Id, Key, Time) tuples in the given order; returns the counted payload labels.
function Invoke-Dedup {
    param([object[]]$Events)
    $State = New-GrantDedup -WindowSeconds 5
    $Counted = New-Object System.Collections.Generic.List[string]
    foreach ($E in $Events) {
        foreach ($P in @(Step-GrantDedup -State $State -Id $E[0] -Key $E[1] -Time $E[2] -Payload $E[3])) { $Counted.Add($P) }
    }
    foreach ($P in @(Complete-GrantDedup -State $State)) { $Counted.Add($P) }
    [pscustomobject]@{ Counted = $Counted.ToArray(); Suppressed = $State.Suppressed }
}

$T0 = [datetime]'2026-01-01 12:00:00'
# Newest first, as Get-WinEvent returns them: each request logs 6272 then 6278 a moment later.
$R = Invoke-Dedup @(
    @(6278, 'aa|u', $T0.AddSeconds(120.4), 'r3-6278'), @(6272, 'aa|u', $T0.AddSeconds(120.2), 'r3-6272'),
    @(6278, 'aa|u', $T0.AddSeconds(60.4),  'r2-6278'), @(6272, 'aa|u', $T0.AddSeconds(60.2),  'r2-6272'),
    @(6278, 'aa|u', $T0.AddSeconds(0.4),   'r1-6278'), @(6272, 'aa|u', $T0.AddSeconds(0.2),   'r1-6272'))
Assert-True ($R.Counted.Count -eq 3) "6272+6278 pairs count once each (counted $($R.Counted.Count))"
Assert-True (@($R.Counted | Where-Object { $_ -like '*-6278' }).Count -eq 0) 'the 6272 is the one counted'
Assert-True ($R.Suppressed -eq 3) 'three 6278 reported as duplicates'

$R = Invoke-Dedup @(
    @(6278, 'aa|u', $T0.AddSeconds(30), 'a'), @(6278, 'aa|u', $T0.AddSeconds(20), 'b'), @(6278, 'aa|u', $T0, 'c'))
Assert-True ($R.Counted.Count -eq 3 -and $R.Suppressed -eq 0) 'a server that logs only 6278 still counts every one'

$R = Invoke-Dedup @(@(6278, 'bb|u', $T0.AddSeconds(1), 'x'), @(6272, 'aa|u', $T0, 'y'))
Assert-True ($R.Counted.Count -eq 2) 'a 6272 for another station does not hide a 6278'

$R = Invoke-Dedup @(@(6278, 'aa|u', $T0.AddSeconds(30), 'x'), @(6272, 'aa|u', $T0, 'y'))
Assert-True ($R.Counted.Count -eq 2) 'a 6272 30 s away does not hide a 6278 (window is 5 s)'

$R = Invoke-Dedup @(@(6278, 'aa|u', [datetime]'2026-01-01 12:00:11.200', 'x'), @(6272, 'aa|u', [datetime]'2026-01-01 12:00:10.900', 'y'))
Assert-True ($R.Counted.Count -eq 1) 'pair straddling a second boundary is still de-duplicated'

$R = Invoke-Dedup @(@(6272, 'aa|u', $T0.AddSeconds(1), 'y'), @(6278, 'aa|u', $T0, 'x'))
Assert-True ($R.Counted.Count -eq 1) 'order does not matter: 6278 older than its 6272'

$R = Invoke-Dedup @(@(6277, 'aa|u', $T0, 'p'), @(6272, 'aa|u', $T0, 'q'))
Assert-True ($R.Counted.Count -eq 2) '6277 always counts'

# A held 6278 is released once the stream has moved on, before the end.
$State = New-GrantDedup -WindowSeconds 5
$Early = @(Step-GrantDedup -State $State -Id 6278 -Key 'aa|u' -Time $T0.AddSeconds(100) -Payload 'held')
$Later = @(Step-GrantDedup -State $State -Id 6273 -Key 'zz|u' -Time $T0 -Payload 'denied')
Assert-True ($Early.Count -eq 0 -and $Later.Count -eq 1 -and $Later[0] -eq 'held') 'held 6278 released when an older event of any id arrives'

# ---- the whole worker over synthetic events ----------------------------------------------------
Write-Host 'Show-NpsMacAuth: worker over synthetic events'
$WorkerAssign = $NpsAst.Find({ param($n)
        $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$WorkerScript' }, $true)
$Worker = $WorkerAssign.Right.Expression.ScriptBlock.GetScriptBlock()

function New-FakeNpsEvent {
    param([int]$Id, [datetime]$Time, [string]$Station, [string]$User = 'aabbccddeeff', [string]$Reason = '')
    $Xml = "<Event><EventData><Data Name='CallingStationID'>$Station</Data><Data Name='SubjectUserName'>$User</Data>" +
           "<Data Name='NetworkPolicyName'>MAB</Data><Data Name='ClientName'>sw1</Data><Data Name='Reason'>$Reason</Data></EventData></Event>"
    $E = [pscustomobject]@{ Id = $Id; TimeCreated = $Time; MachineName = 'nps01'; Xml = $Xml }
    $E | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
    $E
}

# Two devices, each authenticated 3 times, each time logged as 6272 + 6278; one device denied twice.
$script:FakeEvents = @(
    foreach ($k in 0..2) {
        $Base = $T0.AddMinutes(-10 * $k)
        New-FakeNpsEvent 6278 $Base.AddMilliseconds(300) 'AA-BB-CC-00-00-01'
        New-FakeNpsEvent 6272 $Base                       'AA-BB-CC-00-00-01'
        New-FakeNpsEvent 6278 $Base.AddSeconds(2)         'AA-BB-CC-00-00-02' 'aabbcc000002'
        New-FakeNpsEvent 6272 $Base.AddSeconds(1.5)       'AA-BB-CC-00-00-02' 'aabbcc000002'
    }
    New-FakeNpsEvent 6273 $T0.AddMinutes(-40) 'AA-BB-CC-00-00-09' 'x' '=HYPERLINK("http://evil")'
    New-FakeNpsEvent 6273 $T0.AddMinutes(-41) 'AA-BB-CC-00-00-09' 'x' '=HYPERLINK("http://evil")'
) | Sort-Object TimeCreated -Descending

function Get-WinEvent {
    param($FilterHashtable, $MaxEvents = 0, $ComputerName, $Credential, $ErrorAction)
    $All = $script:FakeEvents
    if ($MaxEvents -gt 0) { $All = @($All | Select-Object -First $MaxEvents) }
    $All
}

$Shared = [hashtable]::Synchronized(@{ Version = 0 })
$Res = & $Worker 'localhost' 24 0 'AA:BB:CC:DD:EE:FF' $true $null $Shared
$Dev1 = @($Res.Granted | Where-Object Mac -eq 'AA:BB:CC:00:00:01')
$Dev2 = @($Res.Granted | Where-Object Mac -eq 'AA:BB:CC:00:00:02')
Assert-True ($null -eq $Res.Error) "worker ran without error ($($Res.Error))"
Assert-True ($Dev1.Count -eq 1 -and $Dev1[0].Count -eq 3) "device 1 has 3 hits, not 6 (got $($Dev1[0].Count))"
Assert-True ($Dev2.Count -eq 1 -and $Dev2[0].Count -eq 3) "device 2 has 3 hits, not 6 (got $($Dev2[0].Count))"
Assert-True ($Res.Duplicates -eq 6) "6 duplicate 6278 reported (got $($Res.Duplicates))"
Assert-True (@($Res.Denied).Count -eq 1 -and $Res.Denied[0].Count -eq 2) 'denied device has 2 hits'
Assert-True (-not $Res.Truncated) 'not truncated without a cap'

$Res = & $Worker 'localhost' 24 5 'AA:BB:CC:DD:EE:FF' $true $null $Shared
Assert-True ($Res.Truncated) 'MaxEvents reached -> Truncated'
Assert-True ($Res.Oldest -eq ($script:FakeEvents[4].TimeCreated)) 'Oldest is the oldest event actually read'

# Published rows are copies: the worker's later changes do not reach rows the UI already holds.
$Published = @($Shared['Granted'])
$Same = @($Published | Where-Object { $P = $_; @($Res.Granted | Where-Object { [object]::ReferenceEquals($_, $P) }).Count })
Assert-True ($Published.Count -gt 0 -and $Same.Count -eq 0) 'published rows are copies, not the rows the worker mutates'

# ---- status line ---------------------------------------------------------------------------------
Write-Host 'Show-NpsMacAuth: status text, CSV escaping, -Hours'
. ([ScriptBlock]::Create((Get-FunctionText $NpsAst 'Format-EventSpan', 'Protect-CsvCell', 'ConvertTo-SafeCsvRow')))
$Now = [datetime]'2026-01-02 00:00:00'
$Text = Format-EventSpan -Result ([pscustomobject]@{ Total = 50000; Truncated = $true; Oldest = $Now.AddHours(-3) }) -Hours 24 -Now $Now
Assert-True ($Text -match 'capped at 50[,.]000 events' -and $Text -match '3[.,]0h') "truncated status says so: '$Text'"
$Text = Format-EventSpan -Result ([pscustomobject]@{ Total = 1234; Truncated = $false; Oldest = $Now.AddHours(-3) }) -Hours 24 -Now $Now
Assert-True ($Text -match 'in last 24h' -and $Text -notmatch 'capped') "untruncated status: '$Text'"

# ---- CSV escaping ------------------------------------------------------------------------------
foreach ($Bad in '=HYPERLINK("x")', '+1+2', '-2+3', '@SUM(A1)', "`tx", "`rx") {
    Assert-True ((Protect-CsvCell $Bad) -eq ("'" + $Bad)) ("defuses '{0}'" -f ($Bad -replace "`t", '\t' -replace "`r", '\r'))
}
foreach ($Ok in 'AA:BB:CC:DD:EE:FF', 'MAB policy', '', 'a=b') {
    Assert-True ((Protect-CsvCell $Ok) -eq $Ok) "leaves '$Ok' alone"
}
Assert-True ((Protect-CsvCell 5) -eq 5 -and (Protect-CsvCell 5) -is [int]) 'numbers pass through'
Assert-True ($null -eq (Protect-CsvCell $null)) 'null passes through'

$Row = [pscustomobject]@{ Mac = 'AA'; Count = 2; Identity = '=cmd|x'; Reason = '@evil' }
$Safe = ConvertTo-SafeCsvRow $Row
$CsvText = ($Safe | ConvertTo-Csv -NoTypeInformation) -join "`n"
Assert-True ($Safe.Identity -eq "'=cmd|x" -and $Safe.Reason -eq "'@evil" -and $Row.Identity -eq '=cmd|x') 'row copy escaped, original untouched'
Assert-True ($CsvText -notmatch '(^|,)"[=+\-@]') 'no CSV cell starts with a formula character'

# ---- -Hours validation ---------------------------------------------------------------------------
$HoursParam = $NpsAst.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'Hours' }
$Range = $HoursParam.Attributes | Where-Object { $_.TypeName.Name -eq 'ValidateRange' }
Assert-True ($null -ne $Range -and $Range.Extent.Text -match '1,\s*8760') '-Hours has ValidateRange(1, 8760)'
$BindError = $null
try { & $NpsPath -Hours 0 } catch { $BindError = $_ }
Assert-True ($null -ne $BindError -and $BindError.FullyQualifiedErrorId -like 'ParameterArgumentValidationError*') '-Hours 0 fails at parameter binding'

# =================================================================================================
Write-Host 'Register-MacDevice: random password'
. ([ScriptBlock]::Create((Get-FunctionText $RegAst 'New-RandomPassword')))
$Pw = @(1..200 | ForEach-Object { New-RandomPassword })
Assert-True (@($Pw | Where-Object { $_.Length -ne 24 }).Count -eq 0) 'default length 24'
$Distinct = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList (,[string[]]$Pw)
Assert-True ($Distinct.Count -eq 200) '200 passwords, all different'
Assert-True (@($Pw | Where-Object { $_ -cnotmatch '[A-Z]' -or $_ -cnotmatch '[a-z]' -or $_ -notmatch '[0-9]' -or $_ -notmatch '[^A-Za-z0-9]' }).Count -eq 0) 'every password has upper, lower, digit and symbol'
Assert-True (@($Pw | Where-Object { $_ -cnotmatch '^[A-Za-z0-9!#%+\-=?@_~]+$' }).Count -eq 0) 'only characters from the alphabet'
Assert-True ((New-RandomPassword 4).Length -eq 8) 'length is at least 8'
Assert-True ((Get-Content -LiteralPath $RegPath -Raw) -notmatch 'ecur3T3mp') 'no hard-coded temporary password left in the script'

# ---- account flow against mocked AD cmdlets -----------------------------------------------------
Write-Host 'Register-MacDevice: account flow (mocked AD)'
. ([ScriptBlock]::Create((Get-FunctionText $RegAst 'Set-DeviceAccountState', 'New-DeviceAccount', 'Update-DeviceAccount', 'Register-Mac')))

$OUPath = 'OU=Computers,DC=example,DC=com'
$GroupName = 'ComputerMACs'
$StripOtherGroups = $true
$ColOk = 'ok'; $ColErr = 'err'; $ColSkip = 'skip'; $ColWarn = 'warn'
$script:DC = 'dc01'
$script:Group = [pscustomobject]@{ ObjectGUID = [guid]'00000000-0000-0000-0000-0000000000aa'; PrimaryGroupToken = 1234 }
$DomainUsers = [pscustomobject]@{ ObjectGUID = [guid]'00000000-0000-0000-0000-0000000000bb' }

function Reset-FakeAd {
    $script:Calls = New-Object System.Collections.Generic.List[string]
    $script:Ad = @{}          # guid -> account
    $script:FailOn = @{}      # cmdlet name -> $true to throw
    $script:Logged = New-Object System.Collections.Generic.List[string]
}
function Invoke-Fake { param($Name) $script:Calls.Add($Name); if ($script:FailOn[$Name]) { throw "$Name failed (mock)" } }
function Write-Log { param($Text, $Color) $script:Logged.Add([string]$Text) }
function Get-ADUser { param($Filter, $Server, $ErrorAction)
    Invoke-Fake 'Get-ADUser'
    $Sam = [regex]::Match($Filter, "'([^']+)'").Groups[1].Value
    $script:Ad.Values | Where-Object { $_.SamAccountName -eq $Sam } }
function New-ADUser { param($Name, $SamAccountName, $AccountPassword, $Enabled, $Path, [switch]$PassThru, $Server)
    Invoke-Fake 'New-ADUser'
    $Acct = [pscustomobject]@{ ObjectGUID = [guid]::NewGuid(); SamAccountName = $SamAccountName; Enabled = [bool]$Enabled
                               DistinguishedName = "CN=$Name,$Path"; Groups = @($DomainUsers); CreatedPassword = $AccountPassword }
    $script:Ad[$Acct.ObjectGUID] = $Acct
    $Acct }
function Get-ADPrincipalGroupMembership { param($Identity, $Server) Invoke-Fake 'Get-ADPrincipalGroupMembership'; $script:Ad[$Identity].Groups }
function Add-ADGroupMember { param($Identity, $Members, $Server) Invoke-Fake 'Add-ADGroupMember'; $script:Ad[$Members].Groups += $script:Group }
function Set-ADAccountPassword { param($Identity, [switch]$Reset, $NewPassword, $Server) Invoke-Fake 'Set-ADAccountPassword' }
function Set-ADUser { param($Identity, $Replace, $Server) Invoke-Fake 'Set-ADUser' }
function Remove-ADPrincipalGroupMembership { param($Identity, $MemberOf, $Confirm, $Server) Invoke-Fake 'Remove-ADPrincipalGroupMembership' }
function Remove-ADUser { param($Identity, $Confirm, $Server) Invoke-Fake 'Remove-ADUser'; $script:Ad.Remove($Identity) }
function Enable-ADAccount { param($Identity, $Server) Invoke-Fake 'Enable-ADAccount'; $script:Ad[$Identity].Enabled = $true }
function Move-ADObject { param($Identity, $TargetPath, $Server) Invoke-Fake 'Move-ADObject'; $script:Ad[$Identity].DistinguishedName = "CN=x,$TargetPath" }

function Add-Existing { param($Sam, $Dn)
    $Acct = [pscustomobject]@{ ObjectGUID = [guid]::NewGuid(); SamAccountName = $Sam; Enabled = $true; DistinguishedName = $Dn; Groups = @($DomainUsers, $script:Group) }
    $script:Ad[$Acct.ObjectGUID] = $Acct
    $Acct }

# New account, everything works.
Reset-FakeAd
$S = Register-Mac 'AA:BB:CC:DD:EE:01' $false
$Acct = @($script:Ad.Values)[0]
Assert-True ($S -eq 'added') 'new account: added'
Assert-True ($script:Calls[$script:Calls.Count - 1] -eq 'Enable-ADAccount' -and $Acct.Enabled) 'new account: created disabled, enabled as the last step'
Assert-True ($script:Calls.IndexOf('Set-ADAccountPassword') -lt $script:Calls.IndexOf('Remove-ADPrincipalGroupMembership')) 'other groups are removed only after the password reset'

# Two accounts get different temporary passwords.
Reset-FakeAd
[void](Register-Mac 'aabbccddee02' $false); [void](Register-Mac 'aabbccddee03' $false)
$Plain = @($script:Ad.Values | ForEach-Object {
    [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($_.CreatedPassword)) })
Assert-True ($Plain.Count -eq 2 -and $Plain[0] -ne $Plain[1] -and $Plain[0].Length -eq 24) 'each new account gets its own random temporary password'

# New account, password reset fails: rolled back, never enabled.
Reset-FakeAd
$script:FailOn['Set-ADAccountPassword'] = $true
$S = Register-Mac 'aabbccddee04' $false
Assert-True ($S -eq 'error' -and $script:Calls.Contains('Remove-ADUser') -and $script:Ad.Count -eq 0) 'failed create is rolled back'
Assert-True (-not $script:Calls.Contains('Enable-ADAccount')) 'failed create is never enabled'

# New account, password reset AND rollback fail: the leftover stays disabled, and the log says so.
Reset-FakeAd
$script:FailOn['Set-ADAccountPassword'] = $true
$script:FailOn['Remove-ADUser'] = $true
$S = Register-Mac 'aabbccddee05' $false
$Left = @($script:Ad.Values)
Assert-True ($S -eq 'error' -and $Left.Count -eq 1 -and -not $Left[0].Enabled) 'failed rollback leaves the account DISABLED'
Assert-True (@($script:Logged | Where-Object { $_ -match 'DISABLED' }).Count -eq 1) 'failed rollback is reported'

# Overwrite: updated in place, never deleted or re-created.
Reset-FakeAd
$Old = Add-Existing 'aabbccddee06' 'CN=aabbccddee06,OU=Old,DC=example,DC=com'
$S = Register-Mac 'aa-bb-cc-dd-ee-06' $true
Assert-True ($S -eq 'added') 'overwrite: reported as added'
Assert-True (-not $script:Calls.Contains('Remove-ADUser') -and -not $script:Calls.Contains('New-ADUser')) 'overwrite: no delete, no re-create'
Assert-True ($script:Ad.ContainsKey($Old.ObjectGUID) -and $script:Calls.Contains('Set-ADAccountPassword')) 'overwrite: same account, password reset'
Assert-True ($script:Calls.Contains('Move-ADObject') -and $Old.DistinguishedName -like "*,$OUPath") 'overwrite: moved into the target OU'
Assert-True ($script:Calls[$script:Calls.Count - 1] -eq 'Enable-ADAccount') 'overwrite: enabled last'

# Overwrite in the target OU already: no move.
Reset-FakeAd
[void](Add-Existing 'aabbccddee07' "CN=aabbccddee07,$OUPath")
[void](Register-Mac 'aabbccddee07' $true)
Assert-True (-not $script:Calls.Contains('Move-ADObject')) 'overwrite: no move when already in the OU'

# Overwrite whose password reset fails: the existing account is kept as it was.
Reset-FakeAd
$Old = Add-Existing 'aabbccddee08' "CN=aabbccddee08,$OUPath"
$script:FailOn['Set-ADAccountPassword'] = $true
$S = Register-Mac 'aabbccddee08' $true
Assert-True ($S -eq 'error' -and $script:Ad.ContainsKey($Old.ObjectGUID) -and $Old.Enabled) 'failed overwrite keeps the existing (enabled) account'
Assert-True (-not $script:Calls.Contains('Remove-ADUser') -and -not $script:Calls.Contains('Remove-ADPrincipalGroupMembership')) 'failed overwrite removed nothing'
Assert-True (@($script:Logged | Where-Object { $_ -match 'existing account was kept' }).Count -eq 1) 'failed overwrite says the account was kept'

# Overwrite off: skipped.
Reset-FakeAd
[void](Add-Existing 'aabbccddee09' "CN=aabbccddee09,$OUPath")
Assert-True ((Register-Mac 'aabbccddee09' $false) -eq 'existed') 'overwrite off: existing account skipped'

Write-Host ''
Write-Host "$script:Passed passed, $script:Failed failed"
exit $script:Failed

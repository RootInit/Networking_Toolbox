<#
    Tests for Ipv4Scan.ps1 helpers. Runs on Windows PowerShell 5.1 and pwsh 7 (Linux too):

        pwsh -NoProfile -File .\Test-Ipv4Scan.ps1

    The helper functions are lifted out of Ipv4Scan.ps1 through the parser, so the script itself
    is not run except by the optional end-to-end check at the bottom (Linux only).
    Exit code = number of failed checks.
#>

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ScriptPath = Join-Path $PSScriptRoot 'Ipv4Scan.ps1'
$script:Failed = 0
$script:Passed = 0

function Assert-True {
    param([bool]$Condition, [String]$Name)
    if ($Condition) { $script:Passed++; Write-Host "  PASS  $Name" }
    else { $script:Failed++; Write-Host "  FAIL  $Name" -ForegroundColor Red }
}

# --- load the functions under test -------------------------------------------------------------
$Tokens = $null; $ParseErrors = $null
$Ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$Tokens, [ref]$ParseErrors)
Assert-True ($ParseErrors.Count -eq 0) 'Ipv4Scan.ps1 parses without errors'

$Wanted = 'ConvertTo-PrefixLength', 'ConvertFrom-ArpOutput', 'Invoke-BoundedDispatch'
$Defs = $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
    Where-Object { $Wanted -contains $_.Name }
foreach ($Def in $Defs) { . ([ScriptBlock]::Create($Def.Extent.Text)) }
Assert-True (@($Defs).Count -eq $Wanted.Count) 'all helper functions found'

# --- mask validation ---------------------------------------------------------------------------
Write-Host 'Mask validation'
$Valid = @{
    '255.255.255.0'   = 24
    '255.255.255.254' = 31
    '255.255.255.255' = 32
    '128.0.0.0'       = 1
    '0.0.0.0'         = 0
    '255.255.240.0'   = 20
    '255.254.0.0'     = 15
}
foreach ($Mask in $Valid.Keys) {
    Assert-True ((ConvertTo-PrefixLength -Mask $Mask) -eq $Valid[$Mask]) "$Mask -> /$($Valid[$Mask])"
}
foreach ($Bad in '255x255.255.0', '255.255.255', '256.255.255.0', '255.0.255.0', '255.255.255.1',
                 '0.255.255.255', '255.255.255.0.0', '', 'abc', '255.255.1000.0', '255.255.255.0 ') {
    Assert-True ($null -eq (ConvertTo-PrefixLength -Mask $Bad)) "rejects '$Bad'"
}

# --- ARP parsing -------------------------------------------------------------------------------
Write-Host 'ARP table parsing'
$ArpSample = @(
    '',
    'Interface: 192.168.1.10 --- 0x7',
    '  Internet Address      Physical Address      Type',
    '  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic',
    '  192.168.1.255         ff-ff-ff-ff-ff-ff     static',
    '? (10.0.0.1) at 00:11:22:aa:bb:cc [ether] on eth0',
    '? (10.0.0.9) at <incomplete> on eth0'
)
$Arp = ConvertFrom-ArpOutput -Lines $ArpSample
Assert-True ($Arp['192.168.1.1'] -eq 'AA-BB-CC-DD-EE-01') 'Windows layout'
Assert-True ($Arp['10.0.0.1'] -eq '00-11-22-AA-BB-CC') 'Unix layout, normalized to dashes'
Assert-True (-not $Arp.ContainsKey('10.0.0.9')) 'incomplete entry skipped'
Assert-True (-not $Arp.ContainsKey('192.168.1.10')) 'interface header line skipped'

# --- bounded dispatch on a /22 with a mocked probe ---------------------------------------------
Write-Host 'Bounded dispatch (/22 = 1024 jobs, mocked probe)'
$Count = 1024
$Limit = 16
$Pool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, 8)
$Pool.Open()
try {
    $MockProbe = {
        param($Index)
        Start-Sleep -Milliseconds (Get-Random -Minimum 0 -Maximum 15)
        [pscustomobject]@{ Index = $Index; Status = 'Up' }
    }
    $State = @{ Created = 0; Harvested = 0; MaxInFlight = 0 }
    $NewJob = {
        param([long]$Index)
        $InFlightNow = $State.Created - $State.Harvested
        if ($InFlightNow + 1 -gt $State.MaxInFlight) { $State.MaxInFlight = $InFlightNow + 1 }
        $State.Created++
        $Ps = [System.Management.Automation.PowerShell]::Create()
        $Ps.RunspacePool = $Pool
        [void]$Ps.AddScript($MockProbe).AddArgument($Index)
        $Ps
    }
    $Seen = New-Object 'System.Collections.Generic.HashSet[long]'
    $Clock = [System.Diagnostics.Stopwatch]::StartNew()
    Invoke-BoundedDispatch -Count $Count -MaxInFlight $Limit -NewJob $NewJob | ForEach-Object {
        $State.Harvested++
        [void]$Seen.Add([long]$_.Index)
    }
    $Clock.Stop()
    Assert-True ($State.Created -eq $Count) "created $Count jobs (got $($State.Created))"
    Assert-True ($State.Harvested -eq $Count) "read $Count results (got $($State.Harvested))"
    Assert-True ($Seen.Count -eq $Count) 'every index returned exactly once'
    Assert-True ($State.MaxInFlight -le $Limit) "max in flight $($State.MaxInFlight) <= $Limit"
    Assert-True ($State.MaxInFlight -ge 2) 'jobs actually overlapped'
    Write-Host ("        ({0:N1} s)" -f $Clock.Elapsed.TotalSeconds)

    # Stopping early (downstream Select-Object -First) must not hang and must not run the rest.
    $State = @{ Created = 0; Harvested = 0; MaxInFlight = 0 }
    $First = @(Invoke-BoundedDispatch -Count $Count -MaxInFlight $Limit -NewJob $NewJob | Select-Object -First 5)
    Assert-True ($First.Count -eq 5) 'early stop returns the requested results'
    Assert-True ($State.Created -le 5 + $Limit) "early stop created only $($State.Created) jobs"

    # A failing job is reported and skipped, not fatal.
    $FailJob = {
        param([long]$Index)
        $Ps = [System.Management.Automation.PowerShell]::Create()
        $Ps.RunspacePool = $Pool
        if ($Index -eq 3) { [void]$Ps.AddScript('throw "boom"') }
        else { [void]$Ps.AddScript("'ok$Index'") }
        $Ps
    }
    $Out = @(Invoke-BoundedDispatch -Count 10 -MaxInFlight 4 -NewJob $FailJob 3>$null)
    Assert-True ($Out.Count -eq 9) 'a throwing job is skipped, the others are returned'
}
finally {
    $Pool.Close()
    $Pool.Dispose()
}

# --- end to end: TCP probe, refused = Up (Linux: all of 127/8 is loopback and refuses at once) --
$OnLinux = $false
if (Get-Variable -Name IsLinux -ErrorAction SilentlyContinue) { $OnLinux = $IsLinux }
if ($OnLinux) {
    Write-Host 'End to end: -Port 1 over 127.0.0.0/22'
    $Result = @(& $ScriptPath -IPv4Address 127.0.0.0 -CIDR 22 -Port 1 -Tries 1 -Threads 64 -DisableDNSResolving 6>&1)
    $Hosts = @($Result | Where-Object { $_.PSObject.Properties['Status'] })
    $Noise = @($Result | Where-Object { $_ -is [System.Management.Automation.InformationRecord] })
    Assert-True ($Hosts.Count -eq 1024) "1024 results (got $($Hosts.Count))"
    Assert-True (@($Hosts | Where-Object Status -ne 'Up').Count -eq 0) 'a refused connection is reported Up'
    Assert-True ($Noise.Count -eq 0) "no Write-Host output from the probe (got $($Noise.Count))"
}
else {
    Write-Host 'End to end check skipped (Linux only).'
}

Write-Host ''
Write-Host "$script:Passed passed, $script:Failed failed"
exit $script:Failed

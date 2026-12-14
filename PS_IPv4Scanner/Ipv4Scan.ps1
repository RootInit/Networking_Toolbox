<#
    .SYNOPSIS
    Asynchronous IPv4 network scanner.

    .DESCRIPTION
    Scans an arbitrary IPv4 range (172.16.1.47 to 172.16.2.5) or a whole subnet given as an
    address plus mask/CIDR. Output carries IPv4-Address, Status and Hostname by default; the
    remaining columns are opt-in via parameter.

    Jobs are dispatched through a bounded window (at most 2 x Threads queued at once), so a /16 does
    not create 65k PowerShell instances up front. Results stream out as jobs finish.

    With -Port, a host that answers with a refusal (TCP RST, port closed) is reported Up: it answered.
    Only a timeout or an unreachable error counts as Down.

    With -EnableMACResolving, MAC addresses come from the local ARP table, read once per batch of
    results (up to 256, or every 2 seconds) rather than once per address. Only on-link hosts have an
    ARP entry.

    .EXAMPLE
    .\Ipv4Scan.ps1 -StartIPv4Address 192.168.178.0 -EndIPv4Address 192.168.178.20

    .EXAMPLE
    .\Ipv4Scan.ps1 -IPv4Address 192.168.178.0 -Mask 255.255.255.0 -DisableDNSResolving

    .EXAMPLE
    .\Ipv4Scan.ps1 -IPv4Address 192.168.178.0 -CIDR 25 -EnableMACResolving

    .LINK
    https://github.com/BornToBeRoot/PowerShell_IPv4NetworkScanner/blob/master/README.md
#>

[CmdletBinding(DefaultParameterSetName = 'CIDR')]
param(
[Parameter(
    ParameterSetName = 'Range',
    Position = 0,
    Mandatory = $true,
    HelpMessage = 'Start IPv4-Address like 192.168.1.10')]
[IPAddress]$StartIPv4Address,

[Parameter(
    ParameterSetName = 'Range',
    Position = 1,
    Mandatory = $true,
    HelpMessage = 'End IPv4-Address like 192.168.1.100')]
[IPAddress]$EndIPv4Address,

[Parameter(
    ParameterSetName = 'CIDR',
    Position = 0,
    Mandatory = $true,
    HelpMessage = 'IPv4-Address which is in the subnet')]
[Parameter(
    ParameterSetName = 'Mask',
    Position = 0,
    Mandatory = $true,
    HelpMessage = 'IPv4-Address which is in the subnet')]
[IPAddress]$IPv4Address,

[Parameter(
    ParameterSetName = 'CIDR',
    Position = 1,
    Mandatory = $true,
    HelpMessage = 'CIDR like /24 without "/" (1-31)')]
[ValidateRange(1,31)]
[Int32]$CIDR,

[Parameter(
    ParameterSetName = 'Mask',
    Position = 1,
    Mandatory = $true,
    HelpMessage = 'Subnetmask like 255.255.255.0')]
# Shape only here: functions from the Begin block do not exist yet while parameters are bound.
# Octet range and contiguity are checked by ConvertTo-PrefixLength at the start of Process.
[ValidateScript({
    if ($_ -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
        $true
    }
    else {
        throw "Enter a valid subnetmask (like 255.255.255.0)!"
    }
})]
[String]$Mask,

[Parameter(
    HelpMessage = 'TCP port to test. Use 0 for ICMP ping (Default=0). A host that refuses the connection is reported Up')]
[ValidateRange(0,65535)]
[Int32]$Port = 0,

[Parameter(
    HelpMessage = 'Maximum number of ICMP/TCP checks for each IPv4-Address (Default=2)')]
[Int32]$Tries = 2,

[Parameter(
    HelpMessage = 'Maximum number of threads at the same time (Default=256)')]
[ValidateRange(1,65536)]
[Int32]$Threads = 256,

[Parameter(
    HelpMessage = 'Resolve DNS for each IP (Default=Enabled)')]
[Switch]$DisableDNSResolving,

[Parameter(
    HelpMessage = 'Resolve MAC-Address for each IP (Default=Disabled)')]
[Switch]$EnableMACResolving,

[Parameter(
    HelpMessage = 'Get extended informations like BufferSize, ResponseTime and TTL (Default=Disabled)')]
[Switch]$ExtendedInformations,

[Parameter(
    HelpMessage = 'Include inactive devices in result')]
[Switch]$IncludeInactive
)

Begin {
    Write-Verbose -Message "Script started at $(Get-Date)"
    
    $OUIListPath = "$PSScriptRoot\oui.txt"

    # Dotted mask -> prefix length (0-32), or $null when it is not a valid mask: every octet must be
    # 0-255 and the set bits must be contiguous from the left (255.0.255.0 is rejected).
    function ConvertTo-PrefixLength {
        param([String]$Mask)

        if ($Mask -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') { return $null }

        [long]$Value = 0
        for ($o = 1; $o -le 4; $o++) {
            $Octet = [int]$Matches[$o]
            if ($Octet -gt 255) { return $null }
            $Value = $Value * 256 + $Octet
        }

        # A contiguous mask has all host bits set in its complement, so complement + 1 is a power of two.
        [long]$HostBits = 4294967295 - $Value
        if ((($HostBits + 1) -band $HostBits) -ne 0) { return $null }

        $Prefix = 32
        while ($HostBits -gt 0) { $Prefix--; $HostBits = [Math]::Floor($HostBits / 2) }
        return $Prefix
    }

    # Parses 'arp -a' output into a hashtable IPv4 -> MAC (XX-XX-XX-XX-XX-XX). Accepts the Windows
    # layout ("  192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic") and the Unix one ("? (192.168.1.1) at
    # aa:bb:cc:dd:ee:ff [ether] on eth0"). Incomplete entries carry no MAC and are skipped.
    function ConvertFrom-ArpOutput {
        param([String[]]$Lines)

        $Table = @{ }
        foreach ($Line in $Lines) {
            if ([String]::IsNullOrEmpty($Line)) { continue }
            $IpMatch = [Regex]::Match($Line, '(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])')
            $MacMatch = [Regex]::Match($Line, '(?i)(?<![0-9a-f])([0-9a-f]{2}[-:]){5}[0-9a-f]{2}(?![0-9a-f])')
            if ($IpMatch.Success -and $MacMatch.Success) {
                $Table[$IpMatch.Groups[1].Value] = $MacMatch.Value.ToUpper().Replace(':', '-')
            }
        }
        return $Table
    }

    # One 'arp -a' for a whole batch of results, instead of one arp.exe per scanned address.
    function Get-ArpTable {
        try {
            return (ConvertFrom-ArpOutput -Lines @(arp -a 2>$null))
        }
        catch {
            if (-not $script:ArpWarned) {
                $script:ArpWarned = $true
                Write-Warning -Message "MAC resolution via 'arp -a' failed: $($_.Exception.Message)"
            }
            return @{ }
        }
    }

    # Runs Count jobs with at most MaxInFlight started-but-unread at any time, and writes each job's
    # output to the pipeline as soon as it is read. NewJob is called with the job index (0..Count-1)
    # and must return a configured, not yet started [PowerShell] instance.
    # The in-flight list is bounded by MaxInFlight, so a pass over it costs the same for a /16 as for
    # a /24; completed jobs are compacted out of it in one go per pass.
    function Invoke-BoundedDispatch {
        param(
            [long]$Count,
            [int]$MaxInFlight,
            [ScriptBlock]$NewJob,
            [String]$Activity = 'Scanning'
        )

        if ($MaxInFlight -lt 1) { $MaxInFlight = 1 }

        $InFlight = New-Object 'System.Collections.Generic.List[object]'
        [long]$Next = 0
        [long]$Done = 0
        $ProgressClock = [System.Diagnostics.Stopwatch]::StartNew()

        try {
            while ($Next -lt $Count -or $InFlight.Count -gt 0) {
                while ($Next -lt $Count -and $InFlight.Count -lt $MaxInFlight) {
                    $Pipe = & $NewJob $Next
                    $InFlight.Add([pscustomobject] @{
                        RunNum = $Next
                        Pipe   = $Pipe
                        Handle = $Pipe.BeginInvoke()
                    })
                    $Next++
                }

                $Keep = 0
                for ($k = 0; $k -lt $InFlight.Count; $k++) {
                    $Job = $InFlight[$k]
                    if ($Job.Handle.IsCompleted) {
                        $Job_Output = $null
                        try {
                            $Job_Output = $Job.Pipe.EndInvoke($Job.Handle)
                        }
                        catch {
                            Write-Warning -Message "Scan job for run #$($Job.RunNum) failed: $($_.Exception.Message)"
                        }
                        finally {
                            $Job.Pipe.Dispose()
                        }
                        $Done++
                        if ($null -ne $Job_Output) { $Job_Output }
                    }
                    else {
                        $InFlight[$Keep] = $Job
                        $Keep++
                    }
                }

                if ($Keep -lt $InFlight.Count) {
                    $InFlight.RemoveRange($Keep, $InFlight.Count - $Keep)
                }
                elseif ($InFlight.Count -gt 0) {
                    # Nothing finished this pass: wait briefly on the oldest job rather than spin.
                    [void]$InFlight[0].Handle.AsyncWaitHandle.WaitOne(50)
                }

                if ($ProgressClock.ElapsedMilliseconds -ge 500) {
                    $ProgressClock.Restart()
                    Write-Progress -Activity $Activity -Id 1 -Status "$Done of $Count checked, $($InFlight.Count) in flight" -PercentComplete ([Math]::Min(100, [int](($Done / [Math]::Max(1, $Count)) * 100)))
                }
            }
        }
        finally {
            # Whatever is left was interrupted (Ctrl+C, an error, or a downstream Select-Object -First).
            foreach ($Pending in $InFlight) {
                try { $Pending.Pipe.Stop() } catch { }
                try { $Pending.Pipe.Dispose() } catch { }
            }
            $InFlight.Clear()
            Write-Progress -Activity $Activity -Id 1 -Completed
        }
    }

    function Convert-Subnetmask {
        [CmdLetBinding(DefaultParameterSetName = 'CIDR')]
        param( 
            [Parameter( 
                ParameterSetName = 'CIDR',       
                Position = 0,
                Mandatory = $true,
                HelpMessage = 'CIDR like /24 without "/"')]
            [ValidateRange(0, 32)]
            [Int32]$CIDR,

            [Parameter(
                ParameterSetName = 'Mask',
                Position = 0,
                Mandatory = $true,
                HelpMessage = 'Subnetmask like 255.255.255.0')]
            [ValidateScript({
                    if ($null -ne (ConvertTo-PrefixLength -Mask $_)) {
                        return $true
                    }
                    else {
                        throw "Enter a valid subnetmask (like 255.255.255.0)!"    
                    }
                })]
            [String]$Mask
        )

        Begin {

        }

        Process {
            switch ($PSCmdlet.ParameterSetName) {
                "CIDR" {                          
                    $CIDR_Bits = ('1' * $CIDR).PadRight(32, "0")
                    
                    $Octets = $CIDR_Bits -split '(.{8})' -ne ''
                    $Mask = ($Octets | ForEach-Object -Process { [Convert]::ToInt32($_, 2) }) -join '.'
                }

                "Mask" {
                    $CIDR = ConvertTo-PrefixLength -Mask $Mask
                }               
            }

            [pscustomobject] @{
                Mask = $Mask
                CIDR = $CIDR
            }
        }

        End {
            
        }
    }

    function Convert-IPv4Address {
        [CmdletBinding(DefaultParameterSetName = 'IPv4Address')]
        param(
            [Parameter(
                ParameterSetName = 'IPv4Address',
                Position = 0,
                Mandatory = $true,
                HelpMessage = 'IPv4-Address as string like "192.168.1.1"')]
            [IPaddress]$IPv4Address,

            [Parameter(
                ParameterSetName = 'Int64',
                Position = 0,
                Mandatory = $true,
                HelpMessage = 'IPv4-Address as Int64 like 2886755428')]
            [long]$Int64
        ) 

        Begin {

        }

        Process {
            switch ($PSCmdlet.ParameterSetName) {
                "IPv4Address" {
                    $Octets = $IPv4Address.ToString().Split(".") 
                    $Int64 = [long]([long]$Octets[0] * 16777216 + [long]$Octets[1] * 65536 + [long]$Octets[2] * 256 + [long]$Octets[3]) 
                }
        
                "Int64" {            
                    $IPv4Address = (([System.Math]::Truncate($Int64 / 16777216)).ToString() + "." + ([System.Math]::Truncate(($Int64 % 16777216) / 65536)).ToString() + "." + ([System.Math]::Truncate(($Int64 % 65536) / 256)).ToString() + "." + ([System.Math]::Truncate($Int64 % 256)).ToString())
                }      
            }

            [pscustomobject] @{   
                IPv4Address = $IPv4Address
                Int64       = $Int64
            }
        }

        End {

        }
    }

    function Get-IPv4Subnet {
        [CmdletBinding(DefaultParameterSetName = 'CIDR')]
        param(
            [Parameter(
                Position = 0,
                Mandatory = $true,
                HelpMessage = 'IPv4-Address which is in the subnet')]
            [IPAddress]$IPv4Address,

            [Parameter(
                ParameterSetName = 'CIDR',
                Position = 1,
                Mandatory = $true,
                HelpMessage = 'CIDR like /24 without "/"')]
            [ValidateRange(1, 31)]
            [Int32]$CIDR,

            [Parameter(
                ParameterSetName = 'Mask',
                Position = 1,
                Mandatory = $true,
                Helpmessage = 'Subnetmask like 255.255.255.0')]
            [ValidateScript({
                    if ($null -ne (ConvertTo-PrefixLength -Mask $_)) {
                        return $true
                    }
                    else {
                        throw "Enter a valid subnetmask (like 255.255.255.0)!"    
                    }
                })]
            [String]$Mask
        )

        Begin {
        
        }

        Process {
            switch ($PSCmdlet.ParameterSetName) {
                "CIDR" {                          
                    $Mask = (Convert-Subnetmask -CIDR $CIDR).Mask            
                }
                "Mask" {
                    $CIDR = (Convert-Subnetmask -Mask $Mask).CIDR          
                }                  
            }
            
            $CIDRAddress = [System.Net.IPAddress]::Parse([System.Convert]::ToUInt64(("1" * $CIDR).PadRight(32, "0"), 2))
        
            $NetworkID_bAND = $IPv4Address.Address -band $CIDRAddress.Address

            $NetworkID = [System.Net.IPAddress]::Parse([System.BitConverter]::GetBytes([UInt32]$NetworkID_bAND) -join ("."))
            
            $HostBits = ('1' * (32 - $CIDR)).PadLeft(32, "0")
            
            $AvailableIPs = [Convert]::ToInt64($HostBits, 2)

            $NetworkID_Int64 = (Convert-IPv4Address -IPv4Address $NetworkID.ToString()).Int64

            $Broadcast = [System.Net.IPAddress]::Parse((Convert-IPv4Address -Int64 ($NetworkID_Int64 + $AvailableIPs)).IPv4Address)
            
            $AvailableIPs += 1

            # Hosts = AvailableIPs - Network Address + Broadcast Address
            $Hosts = ($AvailableIPs - 2)
                
            [pscustomobject] @{
                NetworkID = $NetworkID
                Broadcast = $Broadcast
                IPs       = $AvailableIPs
           	    Hosts     = $Hosts
            }
        }

        End {

        }
    }     
}

Process {
    if ($PSCmdlet.ParameterSetName -eq 'CIDR' -or $PSCmdlet.ParameterSetName -eq 'Mask') {
        if ($PSCmdlet.ParameterSetName -eq 'Mask') {
            # Not straight into $CIDR: that variable carries the parameter's ValidateRange(1,31).
            $MaskPrefix = ConvertTo-PrefixLength -Mask $Mask
            if ($null -eq $MaskPrefix -or $MaskPrefix -lt 1 -or $MaskPrefix -gt 31) {
                Write-Error -Message "Invalid subnetmask '$Mask': every octet must be 0-255, the mask bits must be contiguous, and the prefix must be /1 to /31 (like 255.255.255.0)." -Category InvalidArgument -ErrorAction Stop
            }
            $CIDR = $MaskPrefix
        }

        $Subnet = Get-IPv4Subnet -IPv4Address $IPv4Address -CIDR $CIDR

        $StartIPv4Address = $Subnet.NetworkID
        $EndIPv4Address = $Subnet.Broadcast
    }

    $StartIPv4Address_Int64 = (Convert-IPv4Address -IPv4Address $StartIPv4Address.ToString()).Int64
    $EndIPv4Address_Int64 = (Convert-IPv4Address -IPv4Address $EndIPv4Address.ToString()).Int64

    if ($StartIPv4Address_Int64 -gt $EndIPv4Address_Int64) {
        Write-Error -Message "Invalid IP-Range... Check your input!" -Category InvalidArgument -ErrorAction Stop
    }

    $IPsToScan = ($EndIPv4Address_Int64 - $StartIPv4Address_Int64) + 1

    # Bounded dispatch: at most this many jobs exist at once, however large the range is.
    $MaxInFlight = [Math]::Max(1, 2 * $Threads)

    Write-Verbose -Message "Scanning range from $StartIPv4Address to $EndIPv4Address ($IPsToScan IPs)"
    Write-Verbose -Message "Running with max $Threads threads, at most $MaxInFlight jobs queued"
    Write-Verbose -Message "ICMP checks per IP: $Tries"

    $PropertiesToDisplay = @()
    $PropertiesToDisplay += "IPv4Address", "Status"

    if ($DisableDNSResolving -eq $false) {
        $PropertiesToDisplay += "Hostname"
    }

    if ($EnableMACResolving) {
        $PropertiesToDisplay += "MAC"
    }

    $AssignVendorToMAC = $false

    if ($EnableMACResolving) {
        if (Test-Path -Path $OUIListPath -PathType Leaf) {
            $OUIHashTable = @{ }

            Write-Verbose -Message "Read oui.txt and fill hash table..."

            foreach ($Line in Get-Content -Path $OUIListPath -Encoding UTF8) {
                if (-not([String]::IsNullOrEmpty($Line))) {
                    $HashTableData = $Line.Split('|')
                    if ($HashTableData.Count -lt 2 -or [String]::IsNullOrEmpty($HashTableData[0])) {
                        continue # Malformed line (e.g. missing '|' separator) - skip rather than insert a null vendor
                    }
                    try {
                        $OUIHashTable.Add($HashTableData[0], $HashTableData[1])
                    }
                    catch [System.ArgumentException] { } # Catch if mac is already added to hash table
                }
            }

            $AssignVendorToMAC = $true

            $PropertiesToDisplay += "Vendor"
        }
        else {
            Write-Warning -Message "No OUI-File to assign vendor with MAC-Address found! Execute the script ""getOUI.ps1"" to download the latest version. This warning does not affect the scanning procedure."
        }
    }  
    
    if ($ExtendedInformations) {
        $PropertiesToDisplay += "BufferSize", "ResponseTime", "TTL"
    }

    [System.Management.Automation.ScriptBlock]$ScriptBlock = {
        Param(
            $IPv4Address,
            $Port,
            $Tries,
            $DisableDNSResolving,
            $ExtendedInformations,
            $IncludeInactive
        )
        $Status = [String]::Empty
        $Result = $null
        $Timeout = 1000

        for ($i = 0; $i -lt $Tries; $i++) {
            if ($Port -eq 0) {
                $PingObj = New-Object System.Net.NetworkInformation.Ping
                try {
                    $Buffer = New-Object Byte[] 32
                    $Result = $PingObj.Send($IPv4Address, $Timeout, $Buffer)

                    if ($Result.Status -eq "Success") {
                        $Status = "Up"
                        break # Exit loop, if host is reachable
                    }
                    else {
                        $Status = "Down"
                    }
                }
                catch {
                    $Status = "Down"
                }
                finally {
                    ([System.IDisposable]$PingObj).Dispose()
                }
            }
            else {
                $Client = New-Object System.Net.Sockets.TcpClient
                try {
                    $Connect = $Client.BeginConnect($IPv4Address, $Port, $null, $null)

                    if ($Connect.AsyncWaitHandle.WaitOne($Timeout, $false)) {
                        try {
                            $Client.EndConnect($Connect)
                            $Status = "Up"
                        }
                        catch {
                            # A refused connection (TCP RST) means something answered: the host is up,
                            # only the port is closed. Anything else (unreachable, ...) counts as down.
                            $Ex = $_.Exception
                            while ($null -ne $Ex -and -not ($Ex -is [System.Net.Sockets.SocketException])) {
                                $Ex = $Ex.InnerException
                            }
                            if ($null -ne $Ex -and $Ex.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) {
                                $Status = "Up"
                            }
                            else {
                                $Status = "Down"
                            }
                        }
                    }
                    else {
                        $Status = "Down"
                    }
                }
                catch {
                    $Status = "Down"
                }
                finally {
                    # Always released, also when EndConnect throws (it used to be skipped on a RST).
                    $Client.Close()
                    ([System.IDisposable]$Client).Dispose()
                }

                if ($Status -eq "Up") { break }
            }
        }
             
        $Hostname = [String]::Empty     

        if ((-not($DisableDNSResolving)) -and ($Status -eq "Up" -or $IncludeInactive)) {   	
            try { 
                $Hostname = ([System.Net.Dns]::GetHostEntry($IPv4Address).HostName)
            } 
            catch { } # No DNS      
        }

        $BufferSize = [String]::Empty 
        $ResponseTime = [String]::Empty 
        $TTL = $null

        if ($ExtendedInformations -and ($Status -eq "Up") -and ($Port -eq 0)) {
            try {
                $BufferSize = $Result.Buffer.Length
                $ResponseTime = $Result.RoundtripTime
                $TTL = $Result.Options.Ttl
            }
            catch { } # Failed to get extended informations
        }	
	
        # Pool runspaces are reused for thousands of addresses: without this, every refused connect,
        # failed ping and missing PTR record stays in the runspace's $Error (up to 256 per runspace).
        $Error.Clear()

        if (($Status -eq "Up") -or ($IncludeInactive)) {
            # MAC is filled in by the caller from one ARP table read per batch.
            [pscustomobject] @{
                IPv4Address  = $IPv4Address
                Status       = $Status
                Hostname     = $Hostname
                MAC          = [String]::Empty
                BufferSize   = $BufferSize
                ResponseTime = $ResponseTime
                TTL          = $TTL
            }
        }
    } 

    # Shapes one job result for output (vendor lookup, column selection).
    function Format-ScanResult {
        param($Job_Result)

        if ($AssignVendorToMAC) {
            $Vendor = [String]::Empty

            if (-not([String]::IsNullOrEmpty($Job_Result.MAC))) {
                # Split it, so we can search the vendor (XX-XX-XX-XX-XX-XX to XXXXXX)
                $MAC_VendorSearch = $Job_Result.MAC.Replace("-", "").Substring(0, 6)

                $Vendor = $OUIHashTable.Get_Item($MAC_VendorSearch)
            }

            [pscustomobject] @{
                IPv4Address  = $Job_Result.IPv4Address
                Status       = $Job_Result.Status
                Hostname     = $Job_Result.Hostname
                MAC          = $Job_Result.MAC
                Vendor       = $Vendor
                BufferSize   = $Job_Result.BufferSize
                ResponseTime = $Job_Result.ResponseTime
                TTL          = $Job_Result.TTL
            } | Select-Object -Property $PropertiesToDisplay
        }
        else {
            $Job_Result | Select-Object -Property $PropertiesToDisplay
        }
    }

    # With -EnableMACResolving, results wait here until a batch is full (or 2 s have passed), then one
    # 'arp -a' serves the whole batch. The entry is already in the cache once a ping/connect answered.
    $MacPending = New-Object 'System.Collections.Generic.List[object]'
    $MacClock = [System.Diagnostics.Stopwatch]::StartNew()

    function Resolve-MacBatch {
        if ($MacPending.Count -eq 0) { return }
        $Arp = Get-ArpTable
        foreach ($Pending in $MacPending) {
            $Found = $Arp[[String]$Pending.IPv4Address]
            if ($Found) { $Pending.MAC = $Found }
            Format-ScanResult $Pending
        }
        $MacPending.Clear()
        $MacClock.Restart()
    }

    Write-Verbose -Message "Setting up RunspacePool..."

    $RunspacePool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, $Threads, $Host)
    $RunspacePool.Open()

    $NewJob = {
        param([long]$Index)

        $ScriptParams = @{
            IPv4Address          = (Convert-IPv4Address -Int64 ($StartIPv4Address_Int64 + $Index)).IPv4Address
            Port                 = $Port
            Tries                = $Tries
            DisableDNSResolving  = $DisableDNSResolving
            ExtendedInformations = $ExtendedInformations
            IncludeInactive      = $IncludeInactive
        }

        $Job = [System.Management.Automation.PowerShell]::Create()
        $Job.RunspacePool = $RunspacePool
        [void]$Job.AddScript($ScriptBlock).AddParameters($ScriptParams)
        $Job
    }

    try {
        Write-Verbose -Message "Dispatching jobs and processing results..."

        Invoke-BoundedDispatch -Count $IPsToScan -MaxInFlight $MaxInFlight -NewJob $NewJob -Activity "Scanning $StartIPv4Address - $EndIPv4Address ($Threads threads)" | ForEach-Object -Process {
            $Job_Result = $_
            if ($null -eq $Job_Result -or -not $Job_Result.Status) { return }

            if ($EnableMACResolving) {
                $MacPending.Add($Job_Result)
                if ($MacPending.Count -ge 256 -or $MacClock.ElapsedMilliseconds -ge 2000) {
                    Resolve-MacBatch
                }
            }
            else {
                Format-ScanResult $Job_Result
            }
        }

        Resolve-MacBatch
    }
    finally {
        Write-Verbose -Message "Closing RunspacePool and free resources..."

        $RunspacePool.Close()
        $RunspacePool.Dispose()
    }

    Write-Verbose -Message "Script finished at $(Get-Date)"
}

End {
    
}